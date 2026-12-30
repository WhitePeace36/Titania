/*
 * Regression test for H48 P0 TerminateThread pre-arm/post-disarm/unwind fixes:
 *   - H48-TER-04: src/util/retire_obj.h ObjRetireGuard atomic alloc+arm & end+free under tt_nosuspend
 *   - H48-TER-05: src/process.cpp ensure_process_init atomic CAS+arm & end+finish under tt_nosuspend
 *   - H48-TER-06: src/ntdll_alpc_internal.h + src/ntdll_alpc_ext.cpp PortWaitGuard::arm_new + NtReplyWaitReplyPort
 *   - H48-TER-07: src/msxml_http.cpp HttpRequest::send send_end_undo atomic under mu;
 *                 src/shell32_ui.cpp tt_progman_dde_ensure atomic CAS+arm & end+store;
 *                 src/dsound.cpp mixer-lifetime fx_undo & drop_jobs;
 *                 src/wgi.cpp, src/dshow_source.cpp, src/mfreader.cpp
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <msxml6.h>
#include <shlobj.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS_;
#define ST_SUCCESS ((NTSTATUS_)0x00000000)

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SD; void *SQOS; } OA_;
typedef struct { HANDLE UniqueProcess; HANDLE UniqueThread; } CID_;
typedef struct {
    union { struct { USHORT DataLength; USHORT TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type; USHORT DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    CID_ ClientId;
    ULONG MessageId;
    union { SIZE_T ClientViewSize; ULONG CallbackId; };
} PORT_MSG_;
typedef struct { PORT_MSG_ hdr; BYTE body[64]; } PORT_BUF_;
typedef struct {
    ULONG Attributes;
    ULONG GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG Pad[10];
} OBJ_BASIC_INFO_;

typedef NTSTATUS_ (WINAPI *fn_NtQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtCreatePort)(HANDLE *, const OA_ *, ULONG, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtConnectPort)(HANDLE *, const US_ *, void *, void *, void *, ULONG *, void *, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtListenPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtAcceptConnectPort)(HANDLE *, ULONG_PTR, PORT_MSG_ *, BOOLEAN, void *, void *);
typedef NTSTATUS_ (WINAPI *fn_NtCompleteConnectPort)(HANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtRequestWaitReplyPort)(HANDLE, PORT_MSG_ *, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtReplyPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtReplyWaitReplyPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtReplyWaitReceivePort)(HANDLE, ULONG_PTR *, PORT_MSG_ *, PORT_MSG_ *);

static fn_NtQueryObject pNtQueryObject;
static fn_NtCreatePort pNtCreatePort;
static fn_NtConnectPort pNtConnectPort;
static fn_NtListenPort pNtListenPort;
static fn_NtAcceptConnectPort pNtAcceptConnectPort;
static fn_NtCompleteConnectPort pNtCompleteConnectPort;
static fn_NtRequestWaitReplyPort pNtRequestWaitReplyPort;
static fn_NtReplyPort pNtReplyPort;
static fn_NtReplyWaitReplyPort pNtReplyWaitReplyPort;
static fn_NtReplyWaitReceivePort pNtReplyWaitReceivePort;

static void init_nt(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQueryObject = (fn_NtQueryObject)(void *)GetProcAddress(nt, "NtQueryObject");
    pNtCreatePort = (fn_NtCreatePort)(void *)GetProcAddress(nt, "NtCreatePort");
    pNtConnectPort = (fn_NtConnectPort)(void *)GetProcAddress(nt, "NtConnectPort");
    pNtListenPort = (fn_NtListenPort)(void *)GetProcAddress(nt, "NtListenPort");
    pNtAcceptConnectPort = (fn_NtAcceptConnectPort)(void *)GetProcAddress(nt, "NtAcceptConnectPort");
    pNtCompleteConnectPort = (fn_NtCompleteConnectPort)(void *)GetProcAddress(nt, "NtCompleteConnectPort");
    pNtRequestWaitReplyPort = (fn_NtRequestWaitReplyPort)(void *)GetProcAddress(nt, "NtRequestWaitReplyPort");
    pNtReplyPort = (fn_NtReplyPort)(void *)GetProcAddress(nt, "NtReplyPort");
    pNtReplyWaitReplyPort = (fn_NtReplyWaitReplyPort)(void *)GetProcAddress(nt, "NtReplyWaitReplyPort");
    pNtReplyWaitReceivePort = (fn_NtReplyWaitReceivePort)(void *)GetProcAddress(nt, "NtReplyWaitReceivePort");
}

static ULONG get_ptr_count(HANDLE h)
{
    OBJ_BASIC_INFO_ bi;
    memset(&bi, 0, sizeof(bi));
    ULONG rl = 0;
    if (!pNtQueryObject || pNtQueryObject(h, 0, &bi, sizeof(bi), &rl) != ST_SUCCESS) return 0;
    return bi.PointerCount;
}

/* ---- T1: ObjRetireGuard (retire_obj.h) under TerminateThread storm ---- */
typedef struct { HANDLE pipe; HANDLE ready; } PipeReadArg;
static DWORD WINAPI pipe_reader_proc(void *p)
{
    PipeReadArg *a = (PipeReadArg *)p;
    BYTE buf[16];
    DWORD got = 0;
    SetEvent(a->ready);
    ReadFile(a->pipe, buf, sizeof(buf), &got, NULL);
    return 0;
}

static void test_obj_retire_guard(void)
{
    WCHAR name[96];
    wsprintfW(name, L"\\\\.\\pipe\\h48_ter_obj_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed (%lu)", GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe failed (%lu)", GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    /* Warm up once and capture baseline PointerCount */
    DWORD bw = 0, br = 0;
    BYTE ping = 0x5A, pong = 0;
    CHECK(WriteFile(cli, &ping, 1, &bw, NULL) && bw == 1, "warmup WriteFile");
    CHECK(ReadFile(srv, &pong, 1, &br, NULL) && br == 1 && pong == 0x5A, "warmup ReadFile");
    ULONG base_ptrs = get_ptr_count(srv);

    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 40; i++) {
        PipeReadArg a = { srv, ready };
        HANDLE th = CreateThread(NULL, 0, pipe_reader_proc, &a, 0, NULL);
        if (!th) continue;
        WaitForSingleObject(ready, 2000);
        Sleep((i & 3) ? 1 : 0);
        TerminateThread(th, 0xDEAD);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "pipe reader terminate wait #%d", i);
        CloseHandle(th);
    }
    CloseHandle(ready);

    /* Trigger drain via clean round-trip and check PointerCount returned to baseline */
    ping = 0xA5; pong = 0; bw = br = 0;
    CHECK(WriteFile(cli, &ping, 1, &bw, NULL) && bw == 1, "post-storm WriteFile");
    CHECK(ReadFile(srv, &pong, 1, &br, NULL) && br == 1 && pong == 0xA5, "post-storm ReadFile");
    ULONG after_ptrs = get_ptr_count(srv);
    CHECK(after_ptrs <= base_ptrs + 1, "ObjRetireGuard pipe ptr leak: base=%lu after=%lu", base_ptrs, after_ptrs);

    CloseHandle(cli);
    CloseHandle(srv);
}

/* ---- T2: ensure_process_init (process.cpp) concurrent child startup ---- */
static DWORD WINAPI child_nop_thread(void *p) { (void)p; Sleep(5); return 0; }
static int run_child_init(void)
{
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, child_nop_thread, NULL, 0, NULL);
    for (int i = 0; i < 4; i++) {
        if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }
    }
    return 0;
}

static void test_process_init_child(void)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    DWORD n = GetModuleFileNameA(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameA");
    if (!n || n >= MAX_PATH) return;
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-init", exe);
    for (int i = 0; i < 4; i++) {
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessA child-init #%d failed (%lu)", i, GetLastError());
        if (ok) {
            DWORD wr = WaitForSingleObject(pi.hProcess, 10000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(wr == WAIT_OBJECT_0 && ec == 0, "child-init #%d wr=%lu ec=%lu", i, wr, ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

/* ---- T3: NtReplyWaitReplyPort (PortWaitGuard::arm_new) under TerminateThread ---- */
typedef struct { HANDLE listen_port; HANDLE srv_comm; } LpcAcceptArg;
static DWORD WINAPI lpc_accept_proc(void *p)
{
    LpcAcceptArg *a = (LpcAcceptArg *)p;
    PORT_BUF_ req;
    memset(&req, 0, sizeof(req));
    if (pNtListenPort(a->listen_port, &req.hdr) != ST_SUCCESS) return 1;
    if (pNtAcceptConnectPort(&a->srv_comm, 0, &req.hdr, TRUE, NULL, NULL) != ST_SUCCESS) return 2;
    if (pNtCompleteConnectPort(a->srv_comm) != ST_SUCCESS) return 3;
    return 0;
}

typedef struct { HANDLE cli_port; DWORD tag; HANDLE done; NTSTATUS_ st; } LpcCliReqArg;
static DWORD WINAPI lpc_cli_req_proc(void *p)
{
    LpcCliReqArg *a = (LpcCliReqArg *)p;
    PORT_BUF_ req, rep;
    memset(&req, 0, sizeof(req));
    memset(&rep, 0, sizeof(rep));
    req.hdr.u1.s1.DataLength = 4;
    req.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 4);
    memcpy(req.body, &a->tag, 4);
    a->st = pNtRequestWaitReplyPort(a->cli_port, &req.hdr, &rep.hdr);
    SetEvent(a->done);
    return 0;
}

typedef struct { HANDLE srv_comm; PORT_BUF_ msg; } LpcRwrArg;
static DWORD WINAPI lpc_rwr_proc(void *p)
{
    LpcRwrArg *a = (LpcRwrArg *)p;
    pNtReplyWaitReplyPort(a->srv_comm, &a->msg.hdr);
    return 0;
}

static void test_alpc_reply_wait_reply(void)
{
    if (!pNtCreatePort || !pNtConnectPort || !pNtListenPort || !pNtAcceptConnectPort ||
        !pNtCompleteConnectPort || !pNtRequestWaitReplyPort || !pNtReplyPort ||
        !pNtReplyWaitReplyPort || !pNtReplyWaitReceivePort) {
        CHECK(0, "missing LPC exports");
        return;
    }

    WCHAR pname[96];
    wsprintfW(pname, L"\\BaseNamedObjects\\H48TerPort_%lu", (unsigned long)GetCurrentProcessId());
    US_ us = { (USHORT)(wcslen(pname) * 2), (USHORT)((wcslen(pname) + 1) * 2), pname };
    OA_ oa = { sizeof(OA_), NULL, &us, 0, NULL, NULL };

    HANDLE listen_port = NULL;
    NTSTATUS_ st = pNtCreatePort(&listen_port, &oa, 64, sizeof(PORT_BUF_), NULL);
    CHECK(st == ST_SUCCESS && listen_port, "NtCreatePort st=0x%lx", (unsigned long)st);
    if (st != ST_SUCCESS || !listen_port) return;

    LpcAcceptArg aa = { listen_port, NULL };
    HANDLE ath = CreateThread(NULL, 0, lpc_accept_proc, &aa, 0, NULL);
    CHECK(ath != NULL, "CreateThread lpc_accept");

    SECURITY_QUALITY_OF_SERVICE sqos = { sizeof(sqos), SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, FALSE };
    HANDLE cli_port = NULL;
    ULONG max_msg = 0;
    st = pNtConnectPort(&cli_port, &us, &sqos, NULL, NULL, &max_msg, NULL, NULL);
    CHECK(st == ST_SUCCESS && cli_port, "NtConnectPort st=0x%lx", (unsigned long)st);
    if (ath) {
        WaitForSingleObject(ath, 5000);
        CloseHandle(ath);
    }
    HANDLE srv_comm = aa.srv_comm;
    CHECK(srv_comm != NULL, "srv_comm handle");
    if (!cli_port || !srv_comm) {
        if (cli_port) CloseHandle(cli_port);
        if (srv_comm) CloseHandle(srv_comm);
        CloseHandle(listen_port);
        return;
    }

    ULONG base_srv_ptrs = get_ptr_count(srv_comm);
    ULONG base_cli_ptrs = get_ptr_count(cli_port);
    HANDLE cli_done = CreateEventW(NULL, FALSE, FALSE, NULL);

    for (int i = 0; i < 20; i++) {
        LpcCliReqArg ca = { cli_port, (DWORD)(0x100 + i), cli_done, -1 };
        HANDLE cth = CreateThread(NULL, 0, lpc_cli_req_proc, &ca, 0, NULL);
        if (!cth) continue;

        PORT_BUF_ rec;
        memset(&rec, 0, sizeof(rec));
        ULONG_PTR ctx = 0;
        st = pNtReplyWaitReceivePort(listen_port, &ctx, NULL, &rec.hdr);
        CHECK(st == ST_SUCCESS, "NtReplyWaitReceivePort #%d st=0x%lx", i, (unsigned long)st);

        LpcRwrArg ra;
        ra.srv_comm = srv_comm;
        ra.msg = rec;
        HANDLE rth = CreateThread(NULL, 0, lpc_rwr_proc, &ra, 0, NULL);
        CHECK(rth != NULL, "CreateThread lpc_rwr #%d", i);
        if (rth) {
            /* Once client thread wakes from NtRequestWaitReplyPort, rth has sent the reply and is
             * parked inside NtReplyWaitReplyPort's wait (or transitioning right into it). */
            CHECK(WaitForSingleObject(cli_done, 5000) == WAIT_OBJECT_0, "cli_done wait #%d", i);
            TerminateThread(rth, 0xDEAD);
            CHECK(WaitForSingleObject(rth, 5000) == WAIT_OBJECT_0, "rwr terminate wait #%d", i);
            CloseHandle(rth);
        }
        WaitForSingleObject(cth, 5000);
        CloseHandle(cth);
    }

    /* Clean round-trip to drain retired PortWaitState entries and verify port health */
    LpcCliReqArg ca = { cli_port, 0x7777, cli_done, -1 };
    HANDLE cth = CreateThread(NULL, 0, lpc_cli_req_proc, &ca, 0, NULL);
    PORT_BUF_ rec;
    memset(&rec, 0, sizeof(rec));
    ULONG_PTR ctx = 0;
    st = pNtReplyWaitReceivePort(listen_port, &ctx, NULL, &rec.hdr);
    CHECK(st == ST_SUCCESS, "post-storm receive st=0x%lx", (unsigned long)st);
    st = pNtReplyPort(srv_comm, &rec.hdr);
    CHECK(st == ST_SUCCESS, "post-storm NtReplyPort st=0x%lx", (unsigned long)st);
    CHECK(WaitForSingleObject(cli_done, 5000) == WAIT_OBJECT_0 && ca.st == ST_SUCCESS, "post-storm cli st=0x%lx", (unsigned long)ca.st);
    if (cth) { WaitForSingleObject(cth, 5000); CloseHandle(cth); }

    ULONG after_srv_ptrs = get_ptr_count(srv_comm);
    ULONG after_cli_ptrs = get_ptr_count(cli_port);
    CHECK(after_srv_ptrs <= base_srv_ptrs + 1, "ALPC srv ptr leak: base=%lu after=%lu", base_srv_ptrs, after_srv_ptrs);
    CHECK(after_cli_ptrs <= base_cli_ptrs + 1, "ALPC cli ptr leak: base=%lu after=%lu", base_cli_ptrs, after_cli_ptrs);

    CloseHandle(cli_done);
    CloseHandle(cli_port);
    CloseHandle(srv_comm);
    CloseHandle(listen_port);
}

/* ---- T4: msxml_http.cpp HttpRequest::send (send_end_undo) under TerminateThread ---- */
typedef struct {
    SOCKET listen_sock;
    volatile LONG stop;
    HANDLE stall_hit;
} HttpSrvArg;

static DWORD WINAPI http_srv_proc(void *p)
{
    HttpSrvArg *a = (HttpSrvArg *)p;
    SOCKET stalled[16];
    int nstalled = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(a->listen_sock, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(a->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        char buf[512];
        int n = recv(c, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            if (strstr(buf, "GET /stall")) {
                SetEvent(a->stall_hit);
                if (nstalled < 16) stalled[nstalled++] = c;
                else closesocket(c);
                continue;
            }
            const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            send(c, resp, (int)strlen(resp), 0);
        }
        closesocket(c);
    }
    for (int i = 0; i < nstalled; i++) closesocket(stalled[i]);
    return 0;
}

typedef struct { IXMLHTTPRequest *xhr; } XhrSendArg;
static DWORD WINAPI xhr_send_proc(void *p)
{
    XhrSendArg *a = (XhrSendArg *)p;
    VARIANT ve;
    VariantInit(&ve);
    IXMLHTTPRequest_send(a->xhr, ve);
    return 0;
}

static void test_msxml_http_terminate(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) { CHECK(0, "WSAStartup"); return; }
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket");
    if (ls == INVALID_SOCKET) { WSACleanup(); return; }

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sin, sizeof(sin)) == 0 && listen(ls, 16) == 0, "bind/listen");
    int slen = sizeof(sin);
    getsockname(ls, (struct sockaddr *)&sin, &slen);
    unsigned short port = ntohs(sin.sin_port);

    HttpSrvArg srv = { ls, 0, CreateEventW(NULL, FALSE, FALSE, NULL) };
    HANDLE sth = CreateThread(NULL, 0, http_srv_proc, &srv, 0, NULL);
    CHECK(sth != NULL, "CreateThread http_srv");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    IXMLHTTPRequest *xhr = NULL;
    hr = CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&xhr);
    CHECK(hr == S_OK && xhr, "CoCreateInstance XMLHTTP60 hr=0x%lx", (unsigned long)hr);
    if (xhr) {
        WCHAR url_stall[128], url_ok[128];
        wsprintfW(url_stall, L"http://127.0.0.1:%u/stall", (unsigned)port);
        wsprintfW(url_ok, L"http://127.0.0.1:%u/ok", (unsigned)port);
        BSTR b_get = SysAllocString(L"GET");
        BSTR b_stall = SysAllocString(url_stall);
        BSTR b_ok = SysAllocString(url_ok);
        VARIANT vfalse, ve;
        VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
        VariantInit(&ve);

        for (int i = 0; i < 5; i++) {
            ResetEvent(srv.stall_hit);
            hr = IXMLHTTPRequest_open(xhr, b_get, b_stall, vfalse, ve, ve);
            CHECK(hr == S_OK, "xhr open stall #%d hr=0x%lx", i, (unsigned long)hr);
            XhrSendArg sa = { xhr };
            HANDLE th = CreateThread(NULL, 0, xhr_send_proc, &sa, 0, NULL);
            CHECK(th != NULL, "CreateThread xhr_send #%d", i);
            if (th) {
                CHECK(WaitForSingleObject(srv.stall_hit, 5000) == WAIT_OBJECT_0, "http stall accepted #%d", i);
                TerminateThread(th, 0xDEAD);
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "xhr_send terminate #%d", i);
                CloseHandle(th);
            }
            /* If send_end_undo missed clearing xfer_done, open()/send() would return 0xc00c023e or Release would hang */
            hr = IXMLHTTPRequest_open(xhr, b_get, b_ok, vfalse, ve, ve);
            CHECK(hr == S_OK, "xhr reuse open ok #%d hr=0x%lx", i, (unsigned long)hr);
            hr = IXMLHTTPRequest_send(xhr, ve);
            CHECK(hr == S_OK, "xhr reuse send ok #%d hr=0x%lx", i, (unsigned long)hr);
            long status = 0;
            hr = IXMLHTTPRequest_get_status(xhr, &status);
            CHECK(hr == S_OK && status == 200, "xhr reuse status #%d hr=0x%lx st=%ld", i, (unsigned long)hr, status);
        }

        SysFreeString(b_get);
        SysFreeString(b_stall);
        SysFreeString(b_ok);
        IXMLHTTPRequest_Release(xhr);
    }

    CoUninitialize();
    InterlockedExchange(&srv.stop, 1);
    if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }
    CloseHandle(srv.stall_hit);
    closesocket(ls);
    WSACleanup();
}

/* ---- T5: shell32_ui.cpp tt_progman_dde_ensure (undo_init) under TerminateThread ---- */
static DWORD WINAPI shell_dde_proc(void *p)
{
    (void)p;
    WCHAR path[MAX_PATH];
    for (int i = 0; i < 8; i++)
        SHGetSpecialFolderPathW(NULL, path, CSIDL_PROGRAMS, FALSE);
    return 0;
}

static void test_shell32_progman_dde(void)
{
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, shell_dde_proc, NULL, 0, NULL);
    Sleep(1);
    for (int i = 0; i < 2; i++) if (ths[i]) TerminateThread(ths[i], 0xDEAD);
    for (int i = 0; i < 4; i++) {
        if (ths[i]) {
            CHECK(WaitForSingleObject(ths[i], 5000) == WAIT_OBJECT_0, "shell_dde thread #%d", i);
            CloseHandle(ths[i]);
        }
    }
    WCHAR path[MAX_PATH];
    path[0] = 0;
    BOOL ok = SHGetSpecialFolderPathW(NULL, path, CSIDL_PROGRAMS, FALSE);
    CHECK(ok && path[0] != 0, "SHGetSpecialFolderPathW(CSIDL_PROGRAMS) post-terminate ok=%d", (int)ok);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-init") == 0) return run_child_init();
    init_nt();
    test_obj_retire_guard();
    test_process_init_child();
    test_alpc_reply_wait_reply();
    test_msxml_http_terminate();
    test_shell32_progman_dde();
    printf("TEST_H48_P0_TER_CORE_P0_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H48_P0_TER_CORE_P0_1440 OK\n");
    return g_fail == 0 ? 0 : 1;
}
