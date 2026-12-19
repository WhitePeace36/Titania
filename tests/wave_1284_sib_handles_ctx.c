/*
 * Regression test for Wave 1284 Batch 1 sibling fixes:
 *  1. Cross-process socket sharing (WSADuplicateSocketW, CreateProcess inheritance, HB_GET DUPLICATE_CLOSE_SOURCE)
 *     suppresses spurious AFD_POLL_LOCAL_CLOSE when the exporting process closes its handle.
 *  2. WSACleanup() does not post spurious FD_CLOSE to a WSAAsyncSelect HWND.
 *  3. Pre-poisoned CONTEXT with GetThreadContext(GetCurrentThread(), &ctx) populates i386 FloatSave/ExtendedRegisters
 *     and zeros Reserved4 (bytes 464..511); x64 unaligned RtlCaptureContext zeros FltSave.Reserved4 without leaking host stack.
 *  4. Multi-threaded named NtCreateIoCompletion / NtCreateWaitCompletionPacket create/close stress.
 *  5. Overlapped NtReadFile/NtWriteFile on socket and serial port (COM7 when mapped) require valid ByteOffset.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_T;
#define ST_SUCCESS_T            ((NTSTATUS_T)0x00000000)
#define ST_PENDING_T            ((NTSTATUS_T)0x00000103)
#define ST_OBJ_NAME_EXISTS_T    ((NTSTATUS_T)0x40000000)
#define ST_INVALID_PARAM_T      ((NTSTATUS_T)0xC000000D)
#define ST_OBJ_NAME_COLLISION_T ((NTSTATUS_T)0xC0000035)
#define IOCTL_AFD_POLL_T        0x00012024u
#define WM_SOCK_T               (WM_USER + 77)

typedef struct {
    union { NTSTATUS_T Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_T;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR_T;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_T *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_T;

typedef struct {
    ULONG_PTR socket;
    ULONG flags;
    NTSTATUS_T status;
} AFD_POLL_HANDLE_T;

typedef struct {
    LONGLONG timeout;
    ULONG count;
    ULONG exclusive;
    AFD_POLL_HANDLE_T handles[1];
} AFD_POLL_INFO_T;

typedef NTSTATUS_T (WINAPI *fn_NtDeviceIoControlFile)(HANDLE, HANDLE, void *, void *, IOSB_T *, ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS_T (WINAPI *fn_NtReadFile)(HANDLE, HANDLE, void *, void *, IOSB_T *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS_T (WINAPI *fn_NtWriteFile)(HANDLE, HANDLE, void *, void *, IOSB_T *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS_T (WINAPI *fn_NtCreateIoCompletion)(HANDLE *, ACCESS_MASK, OA_T *, ULONG);
typedef NTSTATUS_T (WINAPI *fn_NtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, OA_T *);
typedef NTSTATUS_T (WINAPI *fn_NtClose)(HANDLE);
typedef void (WINAPI *fn_RtlCaptureContext)(CONTEXT *);

static fn_NtDeviceIoControlFile pNtDeviceIoControlFile;
static fn_NtReadFile pNtReadFile;
static fn_NtWriteFile pNtWriteFile;
static fn_NtCreateIoCompletion pNtCreateIoCompletion;
static fn_NtCreateWaitCompletionPacket pNtCreateWaitCompletionPacket;
static fn_NtClose pNtClose;
static fn_RtlCaptureContext pRtlCaptureContext;

static void make_tcp_pair(SOCKET *c_out, SOCKET *s_out)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = {0};
    int alen = (int)sizeof(a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(l, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(l, 1) == 0, "listen err=%d", WSAGetLastError());
    CHECK(getsockname(l, (struct sockaddr *)&a, &alen) == 0, "getsockname err=%d", WSAGetLastError());
    SOCKET c = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(c != INVALID_SOCKET && connect(c, (struct sockaddr *)&a, sizeof(a)) == 0, "connect err=%d", WSAGetLastError());
    SOCKET s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET, "accept err=%d", WSAGetLastError());
    closesocket(l);
    *c_out = c;
    *s_out = s;
}

static int run_hbget_child(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return 10;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtDeviceIoControlFile = (fn_NtDeviceIoControlFile)GetProcAddress(nt, "NtDeviceIoControlFile");
    if (!pNtDeviceIoControlFile) return 11;

    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (l == INVALID_SOCKET || bind(l, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(l, 1) != 0) return 12;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    AFD_POLL_INFO_T in_p = {0}, out_p = {0};
    in_p.timeout = -50000000LL;
    in_p.count = 1;
    in_p.handles[0].socket = (ULONG_PTR)l;
    in_p.handles[0].flags = ~0u;
    IOSB_T io;
    memset(&io, 0xcc, sizeof(io));
    NTSTATUS_T st = pNtDeviceIoControlFile((HANDLE)l, ev, NULL, NULL, &io, IOCTL_AFD_POLL_T,
                                           &in_p, sizeof(in_p), &out_p, sizeof(out_p));
    if (st != ST_PENDING_T || io.Status != (NTSTATUS_T)0xcccccccc) return 13;

    uint64_t hv = (uint64_t)(ULONG_PTR)l;
    DWORD wr = 0;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &hv, sizeof(hv), &wr, NULL) || wr != sizeof(hv)) return 14;

    char ack = 0;
    DWORD rd = 0;
    if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), &ack, 1, &rd, NULL) || rd != 1) return 15;

    Sleep(30);
    int rc = 0;
    if (io.Status != (NTSTATUS_T)0xcccccccc) rc = 20;
    if (WaitForSingleObject(ev, 0) != WAIT_TIMEOUT) rc = 21;
    CloseHandle(ev);
    WSACleanup();
    return rc;
}

static void test_xproc_socket_sharing(void)
{
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    CHECK(GetModuleFileNameA(NULL, self, sizeof(self)) > 0, "GetModuleFileNameA");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* A. WSADuplicateSocketW -> closesocket must not fire AFD_POLL_LOCAL_CLOSE */
    {
        snprintf(cmd, sizeof(cmd), "\"%s\" --sleep", self);
        STARTUPINFOA si = {0};
        PROCESS_INFORMATION pi = {0};
        si.cb = sizeof(si);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
              "spawn sleep child err=%lu", GetLastError());
        Sleep(100);

        SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(l, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(l, 1) == 0, "wsadup listen");

        AFD_POLL_INFO_T in_p = {0}, out_p = {0};
        in_p.timeout = -50000000LL;
        in_p.count = 1;
        in_p.handles[0].socket = (ULONG_PTR)l;
        in_p.handles[0].flags = ~0u;
        IOSB_T io;
        memset(&io, 0xcc, sizeof(io));
        ResetEvent(ev);
        NTSTATUS_T st = pNtDeviceIoControlFile((HANDLE)l, ev, NULL, NULL, &io, IOCTL_AFD_POLL_T,
                                               &in_p, sizeof(in_p), &out_p, sizeof(out_p));
        CHECK(st == ST_PENDING_T && io.Status == (NTSTATUS_T)0xcccccccc, "wsadup poll st=%#lx", (unsigned long)st);

        WSAPROTOCOL_INFOW pinfo;
        memset(&pinfo, 0, sizeof(pinfo));
        CHECK(WSADuplicateSocketW(l, pi.dwProcessId, &pinfo) == 0, "WSADuplicateSocketW err=%d", WSAGetLastError());
        closesocket(l);
        Sleep(30);

        CHECK(io.Status == (NTSTATUS_T)0xcccccccc, "WSADuplicateSocketW close mutated iosb=%#lx", (unsigned long)io.Status);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "WSADuplicateSocketW close fired spurious AFD_POLL_LOCAL_CLOSE");

        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* B. Inherited socket via CreateProcess(bInheritHandles=TRUE) -> closesocket must not fire AFD_POLL_LOCAL_CLOSE */
    {
        SOCKET l = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(l != INVALID_SOCKET && bind(l, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(l, 1) == 0, "inh listen");
        CHECK(SetHandleInformation((HANDLE)l, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "SetHandleInformation");

        AFD_POLL_INFO_T in_p = {0}, out_p = {0};
        in_p.timeout = -50000000LL;
        in_p.count = 1;
        in_p.handles[0].socket = (ULONG_PTR)l;
        in_p.handles[0].flags = ~0u;
        IOSB_T io;
        memset(&io, 0xcc, sizeof(io));
        ResetEvent(ev);
        NTSTATUS_T st = pNtDeviceIoControlFile((HANDLE)l, ev, NULL, NULL, &io, IOCTL_AFD_POLL_T,
                                               &in_p, sizeof(in_p), &out_p, sizeof(out_p));
        CHECK(st == ST_PENDING_T && io.Status == (NTSTATUS_T)0xcccccccc, "inh poll st=%#lx", (unsigned long)st);

        snprintf(cmd, sizeof(cmd), "\"%s\" --sleep", self);
        STARTUPINFOA si = {0};
        PROCESS_INFORMATION pi = {0};
        si.cb = sizeof(si);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi),
              "spawn inherit child err=%lu", GetLastError());
        closesocket(l);
        Sleep(30);

        CHECK(io.Status == (NTSTATUS_T)0xcccccccc, "inherit close mutated iosb=%#lx", (unsigned long)io.Status);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "inherit close fired spurious AFD_POLL_LOCAL_CLOSE");

        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* C. Remote HB_GET with DUPLICATE_CLOSE_SOURCE must mark socket shared before closing source */
    {
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
        HANDLE c2p_r = NULL, c2p_w = NULL, p2c_r = NULL, p2c_w = NULL;
        CHECK(CreatePipe(&c2p_r, &c2p_w, &sa, 0) && CreatePipe(&p2c_r, &p2c_w, &sa, 0), "CreatePipe");
        SetHandleInformation(c2p_r, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(p2c_w, HANDLE_FLAG_INHERIT, 0);

        snprintf(cmd, sizeof(cmd), "\"%s\" --hbget", self);
        STARTUPINFOA si = {0};
        PROCESS_INFORMATION pi = {0};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = p2c_r;
        si.hStdOutput = c2p_w;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi),
              "spawn hbget child err=%lu", GetLastError());
        CloseHandle(c2p_w);
        CloseHandle(p2c_r);

        uint64_t hv = 0;
        DWORD rd = 0;
        CHECK(ReadFile(c2p_r, &hv, sizeof(hv), &rd, NULL) && rd == sizeof(hv) && hv != 0, "read child sock handle");

        HANDLE local = NULL;
        CHECK(DuplicateHandle(pi.hProcess, (HANDLE)(ULONG_PTR)hv, GetCurrentProcess(), &local,
                              0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE),
              "HB_GET DuplicateHandle err=%lu", GetLastError());
        char ack = 1;
        DWORD wr = 0;
        CHECK(WriteFile(p2c_w, &ack, 1, &wr, NULL) && wr == 1, "write ack");

        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "wait hbget child");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "hbget child saw spurious AFD_POLL_LOCAL_CLOSE (exit=%lu)", (unsigned long)code);

        if (local) CloseHandle(local);
        CloseHandle(c2p_r);
        CloseHandle(p2c_w);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    CloseHandle(ev);
}

#ifdef _WIN64
__attribute__((noinline)) static void dirty_stack(void)
{
    volatile unsigned char buf[1024];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = 0xA5;
}
#endif

static void test_context_self_and_unaligned(void)
{
    __attribute__((aligned(16))) CONTEXT ctx;
    memset(&ctx, 0xCC, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_ALL;
    CHECK(GetThreadContext(GetCurrentThread(), &ctx), "GetThreadContext(self, ALL) err=%lu", GetLastError());

#ifdef _WIN64
    CHECK(ctx.FltSave.ControlWord != 0xCCCCu, "x64 self FltSave.ControlWord still poisoned");
    {
        const unsigned char *r4 = (const unsigned char *)&ctx.FltSave + 464;
        int bad = 0;
        for (int i = 0; i < 48; i++) if (r4[i] != 0) bad++;
        CHECK(bad == 0, "x64 self FltSave.Reserved4 has %d non-zero bytes", bad);
    }

    /* Unaligned RtlCaptureContext: must zero FltSave.Reserved4 (464..511), never leak host stack bytes */
    {
        __attribute__((aligned(16))) unsigned char raw[sizeof(CONTEXT) + 16];
        memset(raw, 0xCC, sizeof(raw));
        CONTEXT *u = (CONTEXT *)(raw + 8);
        dirty_stack();
        pRtlCaptureContext(u);
        const unsigned char *r4 = (const unsigned char *)&u->FltSave + 464;
        int bad = 0;
        for (int i = 0; i < 48; i++) if (r4[i] != 0) bad++;
        CHECK(bad == 0, "x64 unaligned RtlCaptureContext FltSave.Reserved4 leaked %d non-zero bytes", bad);
        CHECK(u->FltSave.ControlWord != 0xCCCCu, "x64 unaligned RtlCaptureContext FltSave.ControlWord still poisoned");
    }
#else
    CHECK(ctx.FloatSave.ControlWord != 0xCCCCCCCCu, "i386 self FloatSave.ControlWord still poisoned");
    CHECK(ctx.FloatSave.TagWord != 0xCCCCCCCCu, "i386 self FloatSave.TagWord still poisoned");
    {
        int cc_cnt = 0;
        for (int i = 0; i < 32; i++) if (ctx.ExtendedRegisters[i] == 0xCC) cc_cnt++;
        CHECK(cc_cnt < 32, "i386 self ExtendedRegisters[0..31] still all 0xCC");
        int bad = 0;
        for (int i = 464; i < 512; i++) if (ctx.ExtendedRegisters[i] != 0) bad++;
        CHECK(bad == 0, "i386 self ExtendedRegisters[464..511] has %d non-zero bytes", bad);
    }

    /* Also check CONTEXT_FLOATING_POINT and CONTEXT_EXTENDED_REGISTERS individually */
    memset(&ctx, 0xCC, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_FLOATING_POINT;
    CHECK(GetThreadContext(GetCurrentThread(), &ctx), "GetThreadContext(self, FP) err=%lu", GetLastError());
    CHECK(ctx.FloatSave.ControlWord != 0xCCCCCCCCu, "i386 self FP-only FloatSave.ControlWord poisoned");

    memset(&ctx, 0xCC, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_EXTENDED_REGISTERS;
    CHECK(GetThreadContext(GetCurrentThread(), &ctx), "GetThreadContext(self, EXT) err=%lu", GetLastError());
    {
        int bad = 0;
        for (int i = 464; i < 512; i++) if (ctx.ExtendedRegisters[i] != 0) bad++;
        CHECK(bad == 0, "i386 self EXT-only ExtendedRegisters[464..511] has %d non-zero bytes", bad);
    }
#endif
}

typedef struct {
    int tid;
    DWORD pid;
    volatile LONG failures;
} stress_arg_t;

static DWORD WINAPI named_iocp_wcp_worker(LPVOID arg)
{
    stress_arg_t *a = (stress_arg_t *)arg;
    WCHAR uname[128], sname[128];
    for (int i = 0; i < 80; i++) {
        int ulen = swprintf(uname, 128, L"\\BaseNamedObjects\\w1284_u_%lu_%d_%d", (unsigned long)a->pid, a->tid, i);
        int slen = swprintf(sname, 128, L"\\BaseNamedObjects\\w1284_s_%lu_%d", (unsigned long)a->pid, i & 3);
        USTR_T uus = { (USHORT)(ulen * 2), (USHORT)((ulen + 1) * 2), uname };
        USTR_T sus = { (USHORT)(slen * 2), (USHORT)((slen + 1) * 2), sname };
        OA_T uoa = { sizeof(OA_T), NULL, &uus, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        OA_T soa = { sizeof(OA_T), NULL, &sus, 0xC0 /* OBJ_CASE_INSENSITIVE | OBJ_OPENIF */, NULL, NULL };

        HANDLE h = NULL;
        NTSTATUS_T st = pNtCreateIoCompletion(&h, MAXIMUM_ALLOWED, &uoa, 0);
        if (st != ST_SUCCESS_T || !h) InterlockedIncrement(&a->failures);
        else pNtClose(h);

        h = NULL;
        st = pNtCreateIoCompletion(&h, MAXIMUM_ALLOWED, &soa, 0);
        if ((st != ST_SUCCESS_T && st != ST_OBJ_NAME_EXISTS_T) || !h) InterlockedIncrement(&a->failures);
        else pNtClose(h);

        if (pNtCreateWaitCompletionPacket) {
            h = NULL;
            st = pNtCreateWaitCompletionPacket(&h, MAXIMUM_ALLOWED, &uoa);
            if (st != ST_SUCCESS_T || !h) InterlockedIncrement(&a->failures);
            else pNtClose(h);

            h = NULL;
            st = pNtCreateWaitCompletionPacket(&h, MAXIMUM_ALLOWED, &soa);
            if ((st != ST_SUCCESS_T && st != ST_OBJ_NAME_EXISTS_T) || !h) InterlockedIncrement(&a->failures);
            else pNtClose(h);
        }
    }
    return 0;
}

static void test_named_iocp_wcp_stress(void)
{
    HANDLE th[4];
    stress_arg_t args[4];
    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < 4; i++) {
        args[i].tid = i;
        args[i].pid = pid;
        args[i].failures = 0;
        th[i] = CreateThread(NULL, 0, named_iocp_wcp_worker, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread stress %d", i);
    }
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) {
        CloseHandle(th[i]);
        CHECK(args[i].failures == 0, "named IOCP/WCP stress worker %d had %ld failures", i, (long)args[i].failures);
    }
}

static void test_overlapped_byteoffset(void)
{
    /* 1. Overlapped socket non-zero NtReadFile / NtWriteFile ByteOffset validation */
    {
        SOCKET c, s;
        make_tcp_pair(&c, &s);
        IOSB_T io;
        LARGE_INTEGER off;
        char buf[8] = "abcd";

        io.Status = -1;
        CHECK(pNtWriteFile((HANDLE)c, NULL, NULL, NULL, &io, buf, 4, NULL, NULL) == ST_INVALID_PARAM_T,
              "sock async NtWriteFile NULL offset");
        off.QuadPart = -2;
        CHECK(pNtWriteFile((HANDLE)c, NULL, NULL, NULL, &io, buf, 4, &off, NULL) == ST_INVALID_PARAM_T,
              "sock async NtWriteFile -2 offset");
        off.QuadPart = -1;
        CHECK(pNtReadFile((HANDLE)s, NULL, NULL, NULL, &io, buf, 4, &off, NULL) == ST_INVALID_PARAM_T,
              "sock async NtReadFile -1 offset");
        CHECK(pNtReadFile((HANDLE)s, NULL, NULL, NULL, &io, buf, 4, NULL, NULL) == ST_INVALID_PARAM_T,
              "sock async NtReadFile NULL offset");

        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        off.QuadPart = 0;
        NTSTATUS_T st = pNtWriteFile((HANDLE)c, ev, NULL, NULL, &io, buf, 4, &off, NULL);
        CHECK(st == ST_SUCCESS_T || st == ST_PENDING_T, "sock async NtWriteFile off=0 st=%#lx", (unsigned long)st);
        if (st == ST_PENDING_T) WaitForSingleObject(ev, 2000);
        CloseHandle(ev);
        closesocket(c);
        closesocket(s);
    }

    /* 2. Overlapped serial port (COM7 when mapped by serial_loop.py) non-zero ByteOffset validation */
    {
        HANDLE h = CreateFileA("\\\\.\\COM7", GENERIC_READ | GENERIC_WRITE, 0, NULL,
                               OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            COMMTIMEOUTS to = { 0, 0, 200, 0, 200 };
            SetCommTimeouts(h, &to);
            IOSB_T io;
            LARGE_INTEGER off;
            char wb[4] = "xyzw", rb[4] = {0};

            io.Status = -1; io.Information = (ULONG_PTR)-1;
            CHECK(pNtReadFile(h, NULL, NULL, NULL, &io, rb, 4, NULL, NULL) == ST_INVALID_PARAM_T && io.Status == -1,
                  "comm async NtReadFile(len=4, NULL off)");
            CHECK(pNtWriteFile(h, NULL, NULL, NULL, &io, wb, 4, NULL, NULL) == ST_INVALID_PARAM_T && io.Status == -1,
                  "comm async NtWriteFile(len=4, NULL off)");
            off.QuadPart = -2;
            CHECK(pNtWriteFile(h, NULL, NULL, NULL, &io, wb, 4, &off, NULL) == ST_INVALID_PARAM_T && io.Status == -1,
                  "comm async NtWriteFile(len=4, -2 off)");
            off.QuadPart = -1;
            CHECK(pNtReadFile(h, NULL, NULL, NULL, &io, rb, 4, &off, NULL) == ST_INVALID_PARAM_T && io.Status == -1,
                  "comm async NtReadFile(len=4, -1 off)");

            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            off.QuadPart = -1;
            NTSTATUS_T st = pNtWriteFile(h, ev, NULL, NULL, &io, wb, 4, &off, NULL);
            CHECK(st == ST_SUCCESS_T || st == ST_PENDING_T, "comm async NtWriteFile(len=4, -1 off) st=%#lx", (unsigned long)st);
            if (st == ST_PENDING_T) CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "comm write wait");
            ResetEvent(ev);
            off.QuadPart = 0;
            st = pNtReadFile(h, ev, NULL, NULL, &io, rb, 4, &off, NULL);
            CHECK(st == ST_SUCCESS_T || st == ST_PENDING_T, "comm async NtReadFile(len=4, 0 off) st=%#lx", (unsigned long)st);
            if (st == ST_PENDING_T) CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "comm read wait");
            CHECK(io.Status == ST_SUCCESS_T && io.Information == 4 && memcmp(rb, "xyzw", 4) == 0,
                  "comm loopback st=%#lx info=%lu", (unsigned long)io.Status, (unsigned long)io.Information);
            CloseHandle(ev);
            CloseHandle(h);
        }
    }
}

static void test_wsacleanup_no_fd_close(void)
{
    HWND hwnd = CreateWindowExA(0, "static", NULL, WS_POPUP, 0, 0, 0, 0, NULL, NULL, 0, NULL);
    CHECK(hwnd != NULL, "CreateWindowExA");
    SOCKET c, s;
    make_tcp_pair(&c, &s);
    CHECK(WSAAsyncSelect(c, hwnd, WM_SOCK_T, FD_READ | FD_WRITE | FD_CLOSE) == 0, "WSAAsyncSelect");
    Sleep(50);
    MSG msg;
    while (PeekMessageA(&msg, hwnd, WM_SOCK_T, WM_SOCK_T, PM_REMOVE)) {}

    CHECK(WSACleanup() == 0, "WSACleanup");
    Sleep(50);
    memset(&msg, 0, sizeof(msg));
    BOOL got = PeekMessageA(&msg, hwnd, WM_SOCK_T, WM_SOCK_T, PM_REMOVE);
    CHECK(!got, "WSACleanup must not post spurious FD_CLOSE (wp=%#Ix lp=%#Ix)", msg.wParam, msg.lParam);
    DestroyWindow(hwnd);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--sleep") == 0) {
        Sleep(15000);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--hbget") == 0) {
        return run_hbget_child();
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtDeviceIoControlFile = (fn_NtDeviceIoControlFile)GetProcAddress(nt, "NtDeviceIoControlFile");
    pNtReadFile = (fn_NtReadFile)GetProcAddress(nt, "NtReadFile");
    pNtWriteFile = (fn_NtWriteFile)GetProcAddress(nt, "NtWriteFile");
    pNtCreateIoCompletion = (fn_NtCreateIoCompletion)GetProcAddress(nt, "NtCreateIoCompletion");
    pNtCreateWaitCompletionPacket = (fn_NtCreateWaitCompletionPacket)GetProcAddress(nt, "NtCreateWaitCompletionPacket");
    pNtClose = (fn_NtClose)GetProcAddress(nt, "NtClose");
    pRtlCaptureContext = (fn_RtlCaptureContext)GetProcAddress(nt, "RtlCaptureContext");
    CHECK(pNtDeviceIoControlFile && pNtReadFile && pNtWriteFile && pNtCreateIoCompletion && pNtClose && pRtlCaptureContext,
          "ntdll exports missing");

    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    test_xproc_socket_sharing();
    test_context_self_and_unaligned();
    test_named_iocp_wcp_stress();
    test_overlapped_byteoffset();
    test_wsacleanup_no_fd_close(); /* last: calls WSACleanup() */

    if (g_fail) {
        fprintf(stderr, "WAVE_1284_SIB_HANDLES_CTX FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1284_SIB_HANDLES_CTX OK\n");
    return 0;
}
