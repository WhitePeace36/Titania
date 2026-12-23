/* Who may reach an RPC server, and when: the security descriptor of an endpoint (every RpcServerUseProtseq form), the flags
 * and the largest call of an interface, calls after RpcMgmtStopServerListening.
 * Bugs: SEC-20 (the descriptor was dropped: every process could call), SNU-23 (RPC_IF_ALLOW_LOCAL_ONLY, _SECURE_ONLY and
 * MaxRpcSize were never asked), WS-15 (a server that was told to stop took new calls; RpcServerUnregisterIf(wait) waited for
 * the calls of other interfaces).
 *
 * The program starts itself: "srv N" serves until its standard input ends, "client open|restricted" makes the calls it
 * reads; the restricted one runs with a token in which BUILTIN\Users only denies, and the descriptors allow only that group. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define IS(call, want) do { LONG got_ = (LONG)(call), want_ = (want); CHECK(got_ == want_, "%s = %ld, not %ld", #call, got_, want_); } while (0)

/* ---- the interfaces: a call takes any bytes and returns none */
static const RPC_SYNTAX_IDENTIFIER ndr = { { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 } };
enum { IF_PLAIN, IF_LOCAL, IF_SECURE, IF_SIZE, IF_SLOW, IF_OTHER, IF_N };
static RPC_SERVER_INTERFACE itf[IF_N];
static HANDLE slow_in, slow_go;
static RPC_SYNTAX_IDENTIFIER id_of(int i)
{
    RPC_SYNTAX_IDENTIFIER s = { { 0x5E1A1440, 0x5EC0, 0x4C0D, { 0x9A, 0x31, 0x10, 0x17, 0x21, 0x22, 0x00, (BYTE)i } }, { 1, 0 } };
    return s;
}
static void __RPC_STUB quick(PRPC_MESSAGE m) { m->BufferLength = 0; I_RpcGetBuffer(m); }
static void __RPC_STUB slow(PRPC_MESSAGE m) { SetEvent(slow_in); WaitForSingleObject(slow_go, 10000); quick(m); }
static void make_interfaces(void)
{
    static RPC_DISPATCH_FUNCTION fq[] = { quick }, fs[] = { slow };
    static RPC_DISPATCH_TABLE tq = { 1, fq, 0 }, ts = { 1, fs, 0 };
    for (int i = 0; i < IF_N; i++) {
        itf[i].Length = sizeof itf[i]; itf[i].InterfaceId = id_of(i); itf[i].TransferSyntax = ndr;
        itf[i].DispatchTable = i == IF_SLOW ? &ts : &tq;
    }
}
static RPC_STATUS call(const char *sb, int i, unsigned size, ULONG level)
{
    RPC_CLIENT_INTERFACE ci = { .Length = sizeof ci, .InterfaceId = id_of(i), .TransferSyntax = ndr };
    RPC_MESSAGE m = { 0 };
    RPC_BINDING_HANDLE h = NULL;
    RPC_STATUS st = RpcBindingFromStringBindingA((RPC_CSTR)sb, &h);
    if (st) return st;
    if (level) RpcBindingSetAuthInfoA(h, NULL, level, RPC_C_AUTHN_WINNT, NULL, 0);
    m.Handle = h; m.RpcInterfaceInformation = &ci; m.BufferLength = size;
    st = I_RpcGetBuffer(&m);
    if (!st) { memset(m.Buffer, 1, size); st = I_RpcSendReceive(&m); }
    if (!st) I_RpcFreeBuffer(&m);
    RpcBindingFree(&h);
    return st;
}
static RPC_STATUS listens(const char *sb)
{
    RPC_BINDING_HANDLE h = NULL;
    RPC_STATUS st = RpcBindingFromStringBindingA((RPC_CSTR)sb, &h);
    if (!st) { st = RpcMgmtIsServerListening(h); RpcBindingFree(&h); }
    return st;
}
/* the string binding of the server's endpoint number i (-1: how many there are) */
static int binding(int i, char *out)
{
    RPC_BINDING_VECTOR *v = NULL;
    RPC_CSTR s = NULL;
    if (RpcServerInqBindings(&v)) return 0;
    int n = (int)v->Count;
    if (i >= 0 && i < n && !RpcBindingToStringBindingA(v->BindingH[i], &s)) { strcpy(out, (char *)s); RpcStringFreeA(&s); }
    RpcBindingVectorFree(&v);
    return n;
}
static void *sd_of(const char *sddl)
{
    void *sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &sd, NULL), "%s: error %lu", sddl, GetLastError());
    return sd;
}
#define USERS "D:(A;;GA;;;BU)"

/* ---- processes */
struct proc { HANDLE h, in, out; };
static struct proc spawn(HANDLE token, const char *args, BOOL read_out)
{
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    struct proc p = { 0 };
    HANDLE in, out = GetStdHandle(STD_OUTPUT_HANDLE);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CreatePipe(&in, &p.in, NULL, 0);
    SetHandleInformation(in, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    if (read_out) { CreatePipe(&p.out, &out, NULL, 0); SetHandleInformation(out, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT); }
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in; si.hStdOutput = out; si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    CHECK(CreateProcessAsUserA(token, self, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcessAsUser(%s): error %lu", args, GetLastError());
    CloseHandle(in);
    if (read_out) CloseHandle(out);
    CloseHandle(pi.hThread);
    p.h = pi.hProcess;
    return p;
}
static BOOL read_line(HANDLE h, char *b, size_t cap)
{
    size_t n = 0;
    DWORD r;
    while (n + 1 < cap && ReadFile(h, b + n, 1, &r, NULL) && r == 1 && b[n] != '\n') n++;
    b[n] = 0;
    if (n && b[n - 1] == '\r') b[n - 1] = 0;
    return n != 0;
}
/* its calls: "expected-open expected-restricted string-binding" */
static int client(BOOL restricted)
{
    char line[400];
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    const char *who = restricted ? "restricted" : "open";
    while (read_line(in, line, sizeof line)) {
        int o, r, at = 0;
        sscanf(line, "%d %d %n", &o, &r, &at);
        LONG want = restricted ? r : o, st = call(line + at, IF_PLAIN, 8, 0);
        CHECK(st == want, "%s client, %s: %ld, not %ld", who, line + at, st, want);
        st = listens(line + at);
        CHECK(st == want, "%s client, RpcMgmtIsServerListening of %s: %ld, not %ld", who, line + at, st, want);
    }
    return fails;
}
/* a server whose two endpoints come from one of the forms without a name; "stale" is there when it is killed */
static int server(int form)
{
    static RPC_PROTSEQ_ENDPOINT ep[2];
    static char names[2][64];
    char sb[200];
    void *sd = sd_of(USERS);
    RPC_POLICY pol = { sizeof pol };
    sprintf(names[0], "\\pipe\\rpcsec_if_%lu", GetCurrentProcessId()); sprintf(names[1], "rpcsec_if_%lu", GetCurrentProcessId());
    ep[0].RpcProtocolSequence = (unsigned char *)"ncacn_np"; ep[0].Endpoint = (unsigned char *)names[0];
    ep[1].RpcProtocolSequence = (unsigned char *)"ncalrpc"; ep[1].Endpoint = (unsigned char *)names[1];
    itf[IF_PLAIN].RpcProtseqEndpointCount = 2; itf[IF_PLAIN].RpcProtseqEndpoint = ep;
    switch (form) {
    case 0: IS(RpcServerUseProtseqA((RPC_CSTR)"ncacn_np", 10, sd), 0); IS(RpcServerUseProtseqW((RPC_WSTR)L"ncalrpc", 10, sd), 0); break;
    case 1: IS(RpcServerUseProtseqExW((RPC_WSTR)L"ncacn_np", 10, sd, &pol), 0); IS(RpcServerUseProtseqExA((RPC_CSTR)"ncalrpc", 10, sd, &pol), 0); break;
    case 2: IS(RpcServerUseProtseqIfA((RPC_CSTR)"ncacn_np", 10, &itf[IF_PLAIN], sd), 0); IS(RpcServerUseProtseqIfW((RPC_WSTR)L"ncalrpc", 10, &itf[IF_PLAIN], sd), 0); break;
    case 3: IS(RpcServerUseProtseqIfExW((RPC_WSTR)L"ncacn_np", 10, &itf[IF_PLAIN], sd, &pol), 0); IS(RpcServerUseProtseqIfExA((RPC_CSTR)"ncalrpc", 10, &itf[IF_PLAIN], sd, &pol), 0); break;
    }
    LocalFree(sd);   /* the runtime has its own copy */
    IS(RpcServerRegisterIf(&itf[IF_PLAIN], NULL, NULL), 0);
    IS(RpcServerListen(1, 10, TRUE), 0);
    if (!form) { sd = sd_of(USERS); IS(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)"rpcsec_stale", sd), 0); LocalFree(sd); }
    for (int i = 0; i < 2; i++) { strcpy(sb, "none"); binding(i, sb); printf("%s\n", sb); }
    fflush(stdout);
    char c; DWORD n;
    while (ReadFile(GetStdHandle(STD_INPUT_HANDLE), &c, 1, &n, NULL) && n) { }
    return fails;
}

/* ---- a service: LocalSystem on Windows, here the user in session 0 (RPCS-6: it could not name SYSTEM as the owner, and an
 * endpoint open to SYSTEM only refused it). What it finds wrong is its exit code */
#define SYSTEM_ONLY "O:SYG:SYD:(A;;GA;;;SY)"
#define SYS_EP "ncalrpc:[rpcsec_system]"
static HANDLE restricted_token(void);
static SERVICE_STATUS_HANDLE svc_h;
static HANDLE svc_stop;
static void svc_report(DWORD state, DWORD wrong)
{
    SERVICE_STATUS s = { SERVICE_WIN32_OWN_PROCESS, state, state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP : 0, wrong ? ERROR_SERVICE_SPECIFIC_ERROR : 0, wrong, 0, 0 };
    SetServiceStatus(svc_h, &s);
}
static void WINAPI svc_control(DWORD c) { if (c == SERVICE_CONTROL_STOP) SetEvent(svc_stop); }
/* the answer that a program with this token gets from SYS_EP */
static DWORD child_call(HANDLE token)
{
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" syscall", self);
    if (!CreateProcessAsUserA(token, self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 98;
    if (WaitForSingleObject(pi.hProcess, 5000) || !GetExitCodeProcess(pi.hProcess, &code)) code = 97;
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}
static BOOL endpoint(const char *name, const char *sddl)
{
    void *sd = sd_of(sddl);
    RPC_STATUS st = RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)name, sd);
    LocalFree(sd);
    return !st;
}
static void WINAPI svc_main(DWORD argc, WCHAR **argv)
{
    char file[MAX_PATH];
    DWORD wrong = 0;
    HANDLE token = restricted_token(), other = NULL, f;
    (void)argc; (void)argv;
    svc_stop = CreateEventA(NULL, TRUE, FALSE, NULL);
    svc_h = RegisterServiceCtrlHandlerW(L"rpcsec1440", svc_control);
    if (!endpoint("rpcsec_system", SYSTEM_ONLY)) wrong |= 1;
    if (RpcServerRegisterIf(&itf[IF_PLAIN], NULL, NULL) || RpcServerListen(1, 10, TRUE)) wrong |= 2;
    svc_report(SERVICE_RUNNING, 0);
    if (call(SYS_EP, IF_PLAIN, 8, 0)) wrong |= 4;
    /* a thread that impersonates is what its token says, and the service again afterwards */
    ImpersonateLoggedOnUser(token);
    if (call(SYS_EP, IF_PLAIN, 8, 0) != 5) wrong |= 8;
    if (endpoint("rpcsec_system2", SYSTEM_ONLY)) wrong |= 16;
    RevertToSelf();
    if (call(SYS_EP, IF_PLAIN, 8, 0)) wrong |= 32;
    /* SYSTEM gets what the descriptor gives SYSTEM, not everything (RPCS-11) */
    if (!endpoint("rpcsec_guests", "D:(A;;GA;;;BG)") || call("ncalrpc:[rpcsec_guests]", IF_PLAIN, 8, 0) != 5) wrong |= 64;
    if (!endpoint("rpcsec_not_system", "D:(D;;GA;;;SY)(A;;GA;;;WD)") || call("ncalrpc:[rpcsec_not_system]", IF_PLAIN, 8, 0) != 5) wrong |= 128;
    /* and a file that it made for SYSTEM only stays open to it */
    SECURITY_ATTRIBUTES sa = { sizeof sa, sd_of("O:SYG:SYD:(A;;FA;;;SY)") };
    GetTempPathA(MAX_PATH, file); strcat(file, "rpcsec_system.txt");
    f = CreateFileA(file, GENERIC_READ | GENERIC_WRITE, 0, &sa, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) wrong |= 256;
    CloseHandle(f);
    f = CreateFileA(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) wrong |= 512;
    CloseHandle(f);
    DeleteFileA(file);
    /* a child with a restricted token is not SYSTEM, nor is one with the token of another account (RPCS-12) */
    if (child_call(token) != 5) wrong |= 1024;
    if (!LogonUserA("LocalService", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &other) || child_call(other) != 5) wrong |= 2048;
    WaitForSingleObject(svc_stop, 10000);
    svc_report(SERVICE_STOPPED, wrong);
}
/* seconds: to STOPPED longer than the two children of the service may take */
static DWORD svc_wait(SC_HANDLE s, DWORD state, int seconds, SERVICE_STATUS *st)
{
    for (int i = 0; i < seconds * 200 && QueryServiceStatus(s, st) && st->dwCurrentState != state && st->dwCurrentState != SERVICE_STOPPED; i++) Sleep(5);
    return st->dwCurrentState;
}
static void test_service(void)
{
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
    SERVICE_STATUS st = { 0 };
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" service", self);
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    SC_HANDLE s = CreateServiceW(m, L"rpcsec1440", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE, cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(s && StartServiceW(s, 0, NULL), "the service does not start: error %lu", GetLastError());
    DeleteService(s);   /* once it has ended, also when this program does not get that far */
    CHECK(svc_wait(s, SERVICE_RUNNING, 5, &st) == SERVICE_RUNNING, "the service is in state %lu", st.dwCurrentState);
    IS(call(SYS_EP, IF_PLAIN, 8, 0), 5);   /* a program of the user is not SYSTEM */
    ControlService(s, SERVICE_CONTROL_STOP, &st);
    CHECK(svc_wait(s, SERVICE_STOPPED, 15, &st) == SERVICE_STOPPED && !st.dwWin32ExitCode, "the service: wrong %#lx", st.dwServiceSpecificExitCode);
    CloseServiceHandle(s); CloseServiceHandle(m);
    void *sd = sd_of(SYSTEM_ONLY);
    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)"rpcsec_system", sd), "a program of the user can name SYSTEM as the owner");
    LocalFree(sd);
}

/* ---- the endpoints' descriptors */
static HANDLE restricted_token(void)
{
    BYTE bu[SECURITY_MAX_SID_SIZE];
    DWORD n = sizeof bu;
    SID_AND_ATTRIBUTES off = { bu, 0 };
    HANDLE t, r = NULL;
    CreateWellKnownSid(WinBuiltinUsersSid, NULL, bu, &n);
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t);
    CHECK(CreateRestrictedToken(t, 0, 1, &off, 0, NULL, 0, NULL, &r), "CreateRestrictedToken: error %lu", GetLastError());
    CloseHandle(t);
    return r;
}
static char cases[8192];
static void add_case(int open, int restricted, const char *sb) { sprintf(cases + strlen(cases), "%d %d %s\n", open, restricted, sb); }
static void run_client(HANDLE token, const char *args)
{
    DWORD n, code = 99;
    struct proc p = spawn(token, args, FALSE);
    WriteFile(p.in, cases, (DWORD)strlen(cases), &n, NULL);
    CloseHandle(p.in);
    CHECK(WaitForSingleObject(p.h, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(p.h, &code) && !code, "%s: %lu failures", args, code);
    CloseHandle(p.h);
}
static void test_endpoints(void)
{
    /* the named forms, all in this process, in the order of RpcServerInqBindings */
    static const struct { const char *ps, *ep, *sddl; int form, restricted; } t[] = {
        { "ncacn_np", "\\pipe\\rpcsec_a", USERS, 0, 5 },
        { "ncalrpc", "rpcsec_a", USERS, 0, 5 },
        { "ncacn_np", "\\pipe\\rpcsec_w", USERS, 1, 5 },
        { "ncalrpc", "rpcsec_w", USERS, 1, 5 },
        { "ncacn_np", "\\pipe\\rpcsec_exa", USERS, 2, 5 },
        { "ncalrpc", "rpcsec_exw", USERS, 3, 5 },
        { "ncacn_np", "\\pipe\\rpcsec_everyone", "D:(A;;GRGW;;;WD)", 0, 0 },
        { "ncacn_np", "\\pipe\\rpcsec_common", "D:(A;;0x12019b;;;WD)", 0, 0 },   /* read and write without FILE_CREATE_PIPE_INSTANCE */
        { "ncacn_np", "\\pipe\\rpcsec_none", NULL, 0, 0 },            /* no descriptor: as always */
        { "ncalrpc", "rpcsec_none", NULL, 0, 0 },
        { "ncalrpc", "rpcsec_connect", "D:(A;;0x1;;;WD)", 0, 0 },     /* PORT_CONNECT is all a client needs */
        { "ncalrpc", "rpcsec_null_dacl", "D:NO_ACCESS_CONTROL", 0, 0 },
        { "ncacn_ip_tcp", "14401", USERS, 0, 0 },                     /* documented: only ncacn_np and ncalrpc use it */
    };
    char sb[200];
    WCHAR wps[32], wep[64];
    RPC_POLICY pol = { sizeof pol };
    HANDLE token = restricted_token();
    struct proc srv[4];
    for (int i = 0; i < 4; i++) { char a[16]; sprintf(a, "srv %d", i); srv[i] = spawn(NULL, a, TRUE); }
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        void *sd = t[i].sddl ? sd_of(t[i].sddl) : NULL;
        RPC_CSTR ps = (RPC_CSTR)t[i].ps, ep = (RPC_CSTR)t[i].ep;
        MultiByteToWideChar(CP_ACP, 0, t[i].ps, -1, wps, 32); MultiByteToWideChar(CP_ACP, 0, t[i].ep, -1, wep, 64);
        IS(t[i].form == 0 ? RpcServerUseProtseqEpA(ps, 10, ep, sd) : t[i].form == 1 ? RpcServerUseProtseqEpW((RPC_WSTR)wps, 10, (RPC_WSTR)wep, sd) :
           t[i].form == 2 ? RpcServerUseProtseqEpExA(ps, 10, ep, sd, &pol) : RpcServerUseProtseqEpExW((RPC_WSTR)wps, 10, (RPC_WSTR)wep, sd, &pol), 0);
        if (sd) LocalFree(sd);
        strcpy(sb, "none"); binding((int)i, sb);
        add_case(0, t[i].restricted, sb);
    }
    IS(RpcServerListen(1, 10, TRUE), 0);
    /* a descriptor that is none, or cannot be read: an error and no endpoint */
    BYTE junk[64] = { 9 };
    int n = binding(-1, NULL);
    IS(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)"rpcsec_bad", junk), RPC_S_INVALID_SECURITY_DESC);
    IS(RpcServerUseProtseqEpW((RPC_WSTR)L"ncacn_np", 10, (RPC_WSTR)L"\\pipe\\rpcsec_bad", junk), RPC_S_INVALID_SECURITY_DESC);
    IS(RpcServerUseProtseqEpExA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)"rpcsec_bad", (void *)(ULONG_PTR)0xDEAD, NULL), RPC_S_INVALID_SECURITY_DESC);
    CHECK(binding(-1, NULL) == n, "a bad descriptor left an endpoint");
    IS(call("ncalrpc:[rpcsec_bad]", IF_PLAIN, 8, 0), RPC_S_SERVER_UNAVAILABLE);

    for (int i = 0; i < 4; i++)
        for (int k = 0; k < 2; k++) { read_line(srv[i].out, sb, sizeof sb); add_case(0, 5, sb); }
    /* the restricted one first: the server goes on after a refused client */
    run_client(token, "client restricted");
    run_client(NULL, "client open");

    /* the token of the thread counts, in this process too */
    CHECK(ImpersonateLoggedOnUser(token), "ImpersonateLoggedOnUser: error %lu", GetLastError());
    IS(call("ncalrpc:[rpcsec_a]", IF_PLAIN, 8, 0), 5);
    IS(call("ncacn_np:[\\\\pipe\\\\rpcsec_a]", IF_PLAIN, 8, 0), 5);
    IS(call("ncalrpc:[rpcsec_stale]", IF_PLAIN, 8, 0), 5);
    RevertToSelf();
    IS(call("ncalrpc:[rpcsec_a]", IF_PLAIN, 8, 0), 0);
    IS(call("ncalrpc:[rpcsec_stale]", IF_PLAIN, 8, 0), 0);
    /* a killed server's descriptor does not outlive it */
    TerminateProcess(srv[0].h, 0);
    WaitForSingleObject(srv[0].h, 5000);
    IS(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)"rpcsec_stale", NULL), 0);
    ImpersonateLoggedOnUser(token);
    IS(call("ncalrpc:[rpcsec_stale]", IF_PLAIN, 8, 0), 0);
    RevertToSelf();
    for (int i = 0; i < 4; i++) {
        DWORD code = 99;
        CloseHandle(srv[i].in);
        CHECK(WaitForSingleObject(srv[i].h, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(srv[i].h, &code) && !code, "server %d ended with %lu", i, code);
        while (read_line(srv[i].out, sb, sizeof sb)) printf("server %d: %s\n", i, sb);
        CloseHandle(srv[i].h); CloseHandle(srv[i].out);
    }
    CloseHandle(token);
}

/* ---- the interfaces' flags */
#define LRPC "ncalrpc:[rpcsec_none]"
#define NP "ncacn_np:[\\\\pipe\\\\rpcsec_none]"
#define TCP "ncacn_ip_tcp:[14401]"
static void test_interfaces(void)
{
    IS(RpcServerRegisterIfEx(&itf[IF_LOCAL], NULL, NULL, RPC_IF_ALLOW_LOCAL_ONLY, 10, NULL), 0);
    RPC_STATUS (WINAPI *register3)(RPC_IF_HANDLE, UUID *, RPC_MGR_EPV *, unsigned, unsigned, unsigned, void *, void *) = (void *)GetProcAddress(GetModuleHandleA("rpcrt4.dll"), "RpcServerRegisterIf3");
    IS(register3(&itf[IF_SECURE], NULL, NULL, RPC_IF_ALLOW_SECURE_ONLY, 10, (unsigned)-1, NULL, NULL), 0);
    IS(RpcServerRegisterIf2(&itf[IF_SIZE], NULL, NULL, 0, 10, 64, NULL), 0);
    IS(call(LRPC, IF_LOCAL, 8, 0), 0);
    IS(call(NP, IF_LOCAL, 8, 0), 0);
    IS(call(TCP, IF_LOCAL, 8, 0), RPC_S_ACCESS_DENIED);
    IS(call(LRPC, IF_SECURE, 8, 0), 0);   /* LRPC always knows its client */
    IS(call(TCP, IF_SECURE, 8, 0), RPC_S_ACCESS_DENIED);
    IS(call(TCP, IF_SECURE, 8, RPC_C_AUTHN_LEVEL_CONNECT), 0);
    IS(call(NP, IF_SECURE, 8, 0), RPC_S_ACCESS_DENIED);
    IS(call(NP, IF_SECURE, 8, RPC_C_AUTHN_LEVEL_CONNECT), 0);
    IS(call(NP, IF_SIZE, 64, 0), 0);
    IS(call(NP, IF_SIZE, 72, 0), RPC_S_ACCESS_DENIED);
    IS(call(TCP, IF_SIZE, 64, 0), 0);
    IS(call(TCP, IF_SIZE, 72, 0), RPC_S_ACCESS_DENIED);
    IS(call(LRPC, IF_SIZE, 72, 0), 0);   /* documented: no effect over ncalrpc */
    IS(call(TCP, IF_PLAIN, 72, 0), 0);
}

/* ---- the end of a server */
static DWORD WINAPI call_slow(void *p) { (void)p; return (DWORD)call(LRPC, IF_SLOW, 8, 0); }
static DWORD WINAPI unregister(void *p) { return (DWORD)RpcServerUnregisterIf(&itf[(INT_PTR)p], NULL, TRUE); }
static DWORD WINAPI wait_listen(void *p) { (void)p; return (DWORD)RpcMgmtWaitServerListen(); }
static DWORD WINAPI listen_wait(void *p) { (void)p; return (DWORD)RpcServerListen(1, 10, FALSE); }
static DWORD ended(HANDLE t) { DWORD c = 0xFFFF; WaitForSingleObject(t, 5000); GetExitCodeThread(t, &c); CloseHandle(t); return c; }
static void test_stop(void)
{
    slow_in = CreateEventA(NULL, FALSE, FALSE, NULL); slow_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    IS(RpcServerRegisterIf(&itf[IF_SLOW], NULL, NULL), 0);
    IS(RpcServerRegisterIf(&itf[IF_OTHER], NULL, NULL), 0);
    IS(call(LRPC, IF_OTHER, 8, 0), 0);
    HANDLE c = CreateThread(NULL, 0, call_slow, NULL, 0, NULL);
    CHECK(WaitForSingleObject(slow_in, 5000) == WAIT_OBJECT_0, "the slow call did not start");
    /* the interface without a call of its own can go now, the busy one not yet */
    HANDLE u = CreateThread(NULL, 0, unregister, (void *)IF_OTHER, 0, NULL);
    CHECK(WaitForSingleObject(u, 1000) == WAIT_OBJECT_0, "RpcServerUnregisterIf waits for a call of another interface");
    HANDLE s = CreateThread(NULL, 0, unregister, (void *)IF_SLOW, 0, NULL);
    /* told to stop: no new call, although one still runs */
    HANDLE w = CreateThread(NULL, 0, wait_listen, NULL, 0, NULL);
    IS(call(LRPC, IF_PLAIN, 8, 0), 0);
    IS(RpcMgmtStopServerListening(NULL), 0);
    IS(call(LRPC, IF_PLAIN, 8, 0), RPC_S_SERVER_TOO_BUSY);
    CHECK(WaitForSingleObject(s, 50) == WAIT_TIMEOUT, "RpcServerUnregisterIf did not wait for its interface's call");
    CHECK(WaitForSingleObject(w, 0) == WAIT_TIMEOUT, "RpcMgmtWaitServerListen did not wait for the call");
    SetEvent(slow_go);
    IS(ended(c), 0); IS(ended(u), 0); IS(ended(s), 0); IS(ended(w), 0);
    /* and listens again */
    IS(RpcServerListen(1, 10, TRUE), 0);
    IS(call(LRPC, IF_PLAIN, 8, 0), 0);
    /* also when nobody waited for the end (RPCS-7) */
    IS(RpcMgmtStopServerListening(NULL), 0);
    IS(RpcServerListen(1, 10, TRUE), 0);
    IS(call(LRPC, IF_PLAIN, 8, 0), 0);
    /* but not while a thread still waits for it */
    IS(RpcMgmtStopServerListening(NULL), 0);
    IS(RpcMgmtWaitServerListen(), 0);
    ResetEvent(slow_go);
    IS(RpcServerRegisterIf(&itf[IF_SLOW], NULL, NULL), 0);
    w = CreateThread(NULL, 0, listen_wait, NULL, 0, NULL);
    for (int i = 0; i < 5000 && RpcMgmtIsServerListening(NULL); i++) Sleep(1);
    c = CreateThread(NULL, 0, call_slow, NULL, 0, NULL);
    CHECK(WaitForSingleObject(slow_in, 5000) == WAIT_OBJECT_0, "the second slow call did not start");
    IS(RpcMgmtStopServerListening(NULL), 0);
    IS(RpcServerListen(1, 10, TRUE), RPC_S_ALREADY_LISTENING);
    SetEvent(slow_go);
    IS(ended(c), 0); IS(ended(w), 0);
}

int main(int argc, char **argv)
{
    make_interfaces();
    if (argc > 2 && !strcmp(argv[1], "srv")) return server(atoi(argv[2]));
    if (argc > 2 && !strcmp(argv[1], "client")) return client(!strcmp(argv[2], "restricted"));
    if (argc > 1 && !strcmp(argv[1], "syscall")) return (int)call(SYS_EP, IF_PLAIN, 8, 0);
    if (argc > 1 && !strcmp(argv[1], "service")) {
        SERVICE_TABLE_ENTRYW table[] = { { (WCHAR *)L"rpcsec1440", svc_main }, { NULL, NULL } };
        return !StartServiceCtrlDispatcherW(table);
    }
    IS(RpcServerRegisterIf(&itf[IF_PLAIN], NULL, NULL), 0);
    void *sd = sd_of(USERS);
    IS(RpcServerUseProtseqA((RPC_CSTR)"bogus", 10, sd), RPC_S_PROTSEQ_NOT_SUPPORTED);
    LocalFree(sd);
    test_endpoints();
    test_service();
    test_interfaces();
    test_stop();
    if (!fails) printf("TEST_RPC_SECURITY_1440 OK\n");
    return fails != 0;
}
