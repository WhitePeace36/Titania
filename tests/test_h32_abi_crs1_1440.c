/*
 * Bug Hunt 32 P1 ABI / IPC / CRS-1 / String-Probe regression test (w1440-h32-abi-crs1):
 *  1. H32-ABI-01: Cross-process socket Security Descriptor preservation across both
 *                 CreateProcess handle inheritance and hbroker DuplicateHandle.
 *  2. H32-ABI-04: ALPC KIND_PORT_COMM security descriptor synchronization with PortChannel::sd
 *                 via NtSetSecurityObject / NtQuerySecurityObject / DuplicateHandle.
 *  3. H32-SC-11:  spawn.cpp child-IL table reaps exited children without evicting still-live
 *                 children across repeated child spawns.
 *  4. H32-UNIFY-03: dhcpcsvc.cpp unbounded snapshotted safe_read_wstr (>1024 WCHARs, bad ptr,
 *                 concurrent UTF-16 ASCII<->CJK mutation TOCTOU) and p2_web_ifaces.cpp
 *                 safe_read_wstr/safe_read_wstr_len (<64 KiB, >64 KiB, bad ptr).
 *  5. H32-UNIFY-07: proclist.cpp atomic extra-TIDs (.t2) persistence across >64 live threads
 *                 observed via CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD).
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static void ascii_to_us(const char *s, WCHAR *buf, UNICODE_STRING *us)
{
    size_t i = 0;
    for (; s[i]; i++) buf[i] = (WCHAR)(unsigned char)s[i];
    buf[i] = 0;
    us->Buffer = buf;
    us->Length = (USHORT)(i * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((i + 1) * sizeof(WCHAR));
}

/* Build a custom Security Descriptor containing a single Everyone ACCESS_ALLOWED_ACE with `mask`. */
static BOOL build_custom_dacl_sd(DWORD mask, BYTE *sd_buf, DWORD sd_cap, BYTE *acl_buf, DWORD acl_cap)
{
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    if (!AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid))
        return FALSE;
    PACL acl = (PACL)acl_buf;
    BOOL ok = InitializeAcl(acl, acl_cap, ACL_REVISION) &&
              AddAccessAllowedAce(acl, ACL_REVISION, mask, world_sid) &&
              sd_cap >= SECURITY_DESCRIPTOR_MIN_LENGTH &&
              InitializeSecurityDescriptor(sd_buf, SECURITY_DESCRIPTOR_REVISION) &&
              SetSecurityDescriptorDacl(sd_buf, TRUE, acl, FALSE);
    FreeSid(world_sid);
    return ok;
}

static BOOL check_handle_dacl_mask(HANDLE h, DWORD want_mask, const char *label)
{
    BYTE buf[512];
    DWORD need = 0;
    BOOL ok = GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)buf, sizeof buf, &need);
    CHECK(ok, "%s: GetKernelObjectSecurity failed err=%lu need=%lu", label, GetLastError(), need);
    if (!ok) return FALSE;
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = NULL;
    ok = GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)buf, &present, &dacl, &defaulted);
    CHECK(ok && present && dacl != NULL, "%s: GetSecurityDescriptorDacl ok=%d present=%d dacl=%p", label, ok, present, (void *)dacl);
    if (!ok || !present || !dacl) return FALSE;
    ACL_SIZE_INFORMATION info;
    memset(&info, 0, sizeof info);
    ok = GetAclInformation(dacl, &info, sizeof info, AclSizeInformation);
    CHECK(ok && info.AceCount == 1, "%s: expected AceCount=1 got %lu (ok=%d)", label, info.AceCount, ok);
    if (!ok || info.AceCount < 1) return FALSE;
    ACCESS_ALLOWED_ACE *ace = NULL;
    ok = GetAce(dacl, 0, (LPVOID *)&ace);
    CHECK(ok && ace && ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Mask == want_mask,
          "%s: expected ACE mask 0x%08lx got 0x%08lx (ok=%d)", label, (unsigned long)want_mask,
          ace ? (unsigned long)ace->Mask : 0ul, ok);
    return ok && ace && ace->Mask == want_mask;
}

/* ================================================================== 1. H32-ABI-01: Socket SD inheritance + DuplicateHandle */
#define SOCK_CUSTOM_MASK 0x00120089u

static int run_child_sock(const char *arg_inh, const char *arg_pipe_rd)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 10;
    SOCKET s_inh = (SOCKET)(uintptr_t)strtoull(arg_inh, NULL, 16);
    HANDLE h_rd = (HANDLE)(uintptr_t)strtoull(arg_pipe_rd, NULL, 16);

    if (!check_handle_dacl_mask((HANDLE)s_inh, SOCK_CUSTOM_MASK, "child inherited socket"))
        return 11;
    int stype = 0, slen = sizeof stype;
    if (getsockopt(s_inh, SOL_SOCKET, SO_TYPE, (char *)&stype, &slen) != 0 || stype != SOCK_STREAM)
        return 12;

    uint64_t dup_val = 0;
    DWORD got = 0;
    if (!ReadFile(h_rd, &dup_val, sizeof dup_val, &got, NULL) || got != sizeof dup_val)
        return 13;
    SOCKET s_dup = (SOCKET)(uintptr_t)dup_val;

    if (!check_handle_dacl_mask((HANDLE)s_dup, SOCK_CUSTOM_MASK, "child duplicated socket"))
        return 14;
    stype = 0; slen = sizeof stype;
    if (getsockopt(s_dup, SOL_SOCKET, SO_TYPE, (char *)&stype, &slen) != 0 || stype != SOCK_STREAM)
        return 15;

    closesocket(s_dup);
    closesocket(s_inh);
    CloseHandle(h_rd);
    WSACleanup();
    return g_fails ? 16 : 0;
}

static void test_socket_sd_xproc(const WCHAR *self_exe)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    SOCKET s_inh = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    SOCKET s_dup = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(s_inh != INVALID_SOCKET && s_dup != INVALID_SOCKET, "WSASocketW");
    if (s_inh == INVALID_SOCKET || s_dup == INVALID_SOCKET) { WSACleanup(); return; }

    BYTE sd_buf[SECURITY_DESCRIPTOR_MIN_LENGTH + 64];
    BYTE acl_buf[256];
    CHECK(build_custom_dacl_sd(SOCK_CUSTOM_MASK, sd_buf, sizeof sd_buf, acl_buf, sizeof acl_buf), "build_custom_dacl_sd");

    CHECK(SetKernelObjectSecurity((HANDLE)s_inh, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)sd_buf),
          "SetKernelObjectSecurity s_inh err=%lu", GetLastError());
    CHECK(SetKernelObjectSecurity((HANDLE)s_dup, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)sd_buf),
          "SetKernelObjectSecurity s_dup err=%lu", GetLastError());
    check_handle_dacl_mask((HANDLE)s_inh, SOCK_CUSTOM_MASK, "parent s_inh");
    check_handle_dacl_mask((HANDLE)s_dup, SOCK_CUSTOM_MASK, "parent s_dup");

    CHECK(SetHandleInformation((HANDLE)s_inh, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "inherit s_inh");
    CHECK(SetHandleInformation((HANDLE)s_dup, HANDLE_FLAG_INHERIT, 0), "no-inherit s_dup");

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE h_rd = NULL, h_wr = NULL;
    CHECK(CreatePipe(&h_rd, &h_wr, &sa, 0), "CreatePipe");
    SetHandleInformation(h_wr, HANDLE_FLAG_INHERIT, 0);

    WCHAR cmd[1024];
    _snwprintf(cmd, 1024, L"\"%ls\" --child-sock %llx %llx",
               self_exe, (unsigned long long)(uintptr_t)s_inh, (unsigned long long)(uintptr_t)h_rd);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessW(self_exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW child-sock err=%lu", GetLastError());
    CloseHandle(h_rd);

    if (ok) {
        HANDLE remote_dup = NULL;
        BOOL dok = DuplicateHandle(GetCurrentProcess(), (HANDLE)s_dup, pi.hProcess, &remote_dup,
                                   0, FALSE, DUPLICATE_SAME_ACCESS);
        CHECK(dok && remote_dup != NULL, "DuplicateHandle s_dup to child err=%lu", GetLastError());
        uint64_t val = (uint64_t)(uintptr_t)remote_dup;
        DWORD wr = 0;
        CHECK(WriteFile(h_wr, &val, sizeof val, &wr, NULL) && wr == sizeof val, "WriteFile dup handle");
        CloseHandle(h_wr);
        h_wr = NULL;

        DWORD w = WaitForSingleObject(pi.hProcess, 15000);
        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "child-sock wait=%lu exit=%lu", w, ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (h_wr) CloseHandle(h_wr);
    closesocket(s_inh);
    closesocket(s_dup);
    WSACleanup();
}

/* ================================================================== 2. H32-ABI-04: ALPC KIND_PORT_COMM SD */
#define PORT_CUSTOM_MASK 0x00020001u

typedef struct {
    union {
        struct { USHORT DataLength; USHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { USHORT Type; USHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } ClientId;
    ULONG MessageId;
    union {
        SIZE_T ClientViewSize;
        ULONG CallbackId;
    } u3;
} H32_PORT_MSG;

typedef struct {
    H32_PORT_MSG hdr;
    BYTE body[64];
} H32_PORT_BUF;

typedef NTSTATUS (WINAPI *pNtAlpcCreatePort_t)(HANDLE *, POBJECT_ATTRIBUTES, void *);
typedef NTSTATUS (WINAPI *pNtAlpcConnectPort_t)(HANDLE *, PUNICODE_STRING, POBJECT_ATTRIBUTES, void *, ULONG,
                                                PSID, H32_PORT_MSG *, SIZE_T *, void *, void *, PLARGE_INTEGER);
typedef NTSTATUS (WINAPI *pNtAlpcSendWaitReceivePort_t)(HANDLE, ULONG, H32_PORT_MSG *, void *,
                                                        H32_PORT_MSG *, SIZE_T *, void *, PLARGE_INTEGER);
typedef NTSTATUS (WINAPI *pNtAlpcAcceptConnectPort_t)(HANDLE *, HANDLE, ULONG, POBJECT_ATTRIBUTES, void *,
                                                      void *, H32_PORT_MSG *, void *, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtSetSecurityObject_t)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
typedef NTSTATUS (WINAPI *pNtQuerySecurityObject_t)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, ULONG, PULONG);

typedef struct {
    HANDLE srv;
    HANDLE comm;
    pNtAlpcSendWaitReceivePort_t pSwr;
    pNtAlpcAcceptConnectPort_t pAcc;
    NTSTATUS st_swr;
    NTSTATUS st_acc;
} AlpcAccArg;

static DWORD WINAPI alpc_accept_thread(void *p)
{
    AlpcAccArg *a = (AlpcAccArg *)p;
    H32_PORT_BUF req;
    memset(&req, 0, sizeof req);
    SIZE_T sz = sizeof req;
    a->st_swr = a->pSwr(a->srv, 0, NULL, NULL, &req.hdr, &sz, NULL, NULL);
    if (a->st_swr == 0)
        a->st_acc = a->pAcc(&a->comm, a->srv, 0, NULL, NULL, NULL, &req.hdr, NULL, TRUE);
    return 0;
}

static void check_nt_dacl_mask(pNtQuerySecurityObject_t pQso, HANDLE h, DWORD want_mask, const char *label)
{
    BYTE buf[512];
    ULONG need = 0;
    NTSTATUS st = pQso(h, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)buf, sizeof buf, &need);
    CHECK(st == 0, "%s: NtQuerySecurityObject st=0x%08lx need=%lu", label, (unsigned long)st, need);
    if (st != 0) return;
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = NULL;
    BOOL ok = GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)buf, &present, &dacl, &defaulted);
    CHECK(ok && present && dacl != NULL, "%s: DACL present=%d", label, present);
    if (!ok || !present || !dacl) return;
    ACL_SIZE_INFORMATION info;
    memset(&info, 0, sizeof info);
    ok = GetAclInformation(dacl, &info, sizeof info, AclSizeInformation);
    CHECK(ok && info.AceCount == 1, "%s: AceCount=%lu", label, info.AceCount);
    if (!ok || info.AceCount < 1) return;
    ACCESS_ALLOWED_ACE *ace = NULL;
    ok = GetAce(dacl, 0, (LPVOID *)&ace);
    CHECK(ok && ace && ace->Mask == want_mask, "%s: mask=0x%08lx want=0x%08lx",
          label, ace ? (unsigned long)ace->Mask : 0ul, (unsigned long)want_mask);
}

static void test_alpc_comm_port_sd(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtAlpcCreatePort_t pCreate = (pNtAlpcCreatePort_t)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pNtAlpcConnectPort_t pConn = (pNtAlpcConnectPort_t)(void *)GetProcAddress(nt, "NtAlpcConnectPort");
    pNtAlpcSendWaitReceivePort_t pSwr = (pNtAlpcSendWaitReceivePort_t)(void *)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    pNtAlpcAcceptConnectPort_t pAcc = (pNtAlpcAcceptConnectPort_t)(void *)GetProcAddress(nt, "NtAlpcAcceptConnectPort");
    pNtSetSecurityObject_t pSso = (pNtSetSecurityObject_t)(void *)GetProcAddress(nt, "NtSetSecurityObject");
    pNtQuerySecurityObject_t pQso = (pNtQuerySecurityObject_t)(void *)GetProcAddress(nt, "NtQuerySecurityObject");
    CHECK(pCreate && pConn && pSwr && pAcc && pSso && pQso, "ALPC/security ntdll exports");
    if (!pCreate || !pConn || !pSwr || !pAcc || !pSso || !pQso) return;

    char pname_a[96];
    snprintf(pname_a, sizeof pname_a, "\\RPC Control\\tt_h32_alpc_%lu", (unsigned long)GetCurrentProcessId());
    WCHAR pname_w[96];
    UNICODE_STRING us;
    ascii_to_us(pname_a, pname_w, &us);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, 0, NULL, NULL);

    HANDLE srv = NULL;
    NTSTATUS st = pCreate(&srv, &oa, NULL);
    CHECK(st == 0 && srv != NULL, "NtAlpcCreatePort st=0x%08lx", (unsigned long)st);
    if (st != 0 || !srv) return;

    AlpcAccArg aa = { srv, NULL, pSwr, pAcc, -1, -1 };
    HANDLE th = CreateThread(NULL, 0, alpc_accept_thread, &aa, 0, NULL);
    CHECK(th != NULL, "CreateThread alpc_accept");

    HANDLE cli = NULL;
    st = pConn(&cli, &us, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL);
    CHECK(st == 0 && cli != NULL, "NtAlpcConnectPort st=0x%08lx", (unsigned long)st);
    if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
    CHECK(aa.st_swr == 0 && aa.st_acc == 0 && aa.comm != NULL,
          "NtAlpcAcceptConnectPort swr=0x%08lx acc=0x%08lx comm=%p",
          (unsigned long)aa.st_swr, (unsigned long)aa.st_acc, aa.comm);

    if (cli && aa.comm) {
        BYTE sd_buf[SECURITY_DESCRIPTOR_MIN_LENGTH + 64];
        BYTE acl_buf[256];
        CHECK(build_custom_dacl_sd(PORT_CUSTOM_MASK, sd_buf, sizeof sd_buf, acl_buf, sizeof acl_buf), "build port SD");

        st = pSso(aa.comm, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)sd_buf);
        CHECK(st == 0, "NtSetSecurityObject(server comm) st=0x%08lx", (unsigned long)st);
        check_nt_dacl_mask(pQso, aa.comm, PORT_CUSTOM_MASK, "server comm port");

        HANDLE dup_comm = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), aa.comm, GetCurrentProcess(), &dup_comm,
                              READ_CONTROL, FALSE, 0) && dup_comm,
              "DuplicateHandle(server comm, READ_CONTROL) err=%lu", GetLastError());
        if (dup_comm) {
            check_nt_dacl_mask(pQso, dup_comm, PORT_CUSTOM_MASK, "duplicated server comm port");
            CloseHandle(dup_comm);
        }

        st = pSso(cli, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)sd_buf);
        CHECK(st == 0, "NtSetSecurityObject(client comm) st=0x%08lx", (unsigned long)st);
        check_nt_dacl_mask(pQso, cli, PORT_CUSTOM_MASK, "client comm port");
    }

    if (cli) CloseHandle(cli);
    if (aa.comm) CloseHandle(aa.comm);
    CloseHandle(srv);
}

/* ================================================================== 3. H32-SC-11: Child-IL reap & live child retention */
static int run_child_il_hold(const char *arg_go, const char *arg_done)
{
    HANDLE h_go = (HANDLE)(uintptr_t)strtoull(arg_go, NULL, 16);
    HANDLE h_done = (HANDLE)(uintptr_t)strtoull(arg_done, NULL, 16);
    DWORD w = WaitForSingleObject(h_go, 15000);
    if (w != WAIT_OBJECT_0) return 21;
    SetEvent(h_done);
    CloseHandle(h_go);
    CloseHandle(h_done);
    return 0;
}

static void test_child_il_reap(const WCHAR *self_exe)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE h_go = CreateEventW(&sa, TRUE, FALSE, NULL);
    HANDLE h_done = CreateEventW(&sa, TRUE, FALSE, NULL);
    CHECK(h_go && h_done, "CreateEvent for child-il-hold");
    if (!h_go || !h_done) return;

    WCHAR cmd[1024];
    _snwprintf(cmd, 1024, L"\"%ls\" --child-il-hold %llx %llx",
               self_exe, (unsigned long long)(uintptr_t)h_go, (unsigned long long)(uintptr_t)h_done);
    STARTUPINFOW si;
    PROCESS_INFORMATION hold_pi;
    memset(&si, 0, sizeof si);
    memset(&hold_pi, 0, sizeof hold_pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessW(self_exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &hold_pi);
    CHECK(ok, "CreateProcessW child-il-hold err=%lu", GetLastError());
    if (!ok) { CloseHandle(h_go); CloseHandle(h_done); return; }

    /* Spawn and reap a burst of short-lived children while hold_pi stays alive. */
    WCHAR noop_cmd[1024];
    _snwprintf(noop_cmd, 1024, L"\"%ls\" --child-noop", self_exe);
    int burst_ok = 0;
    for (int i = 0; i < 20; i++) {
        STARTUPINFOW nsi;
        PROCESS_INFORMATION npi;
        memset(&nsi, 0, sizeof nsi);
        memset(&npi, 0, sizeof npi);
        nsi.cb = sizeof nsi;
        if (CreateProcessW(self_exe, noop_cmd, NULL, NULL, FALSE, 0, NULL, NULL, &nsi, &npi)) {
            DWORD w = WaitForSingleObject(npi.hProcess, 10000);
            DWORD ec = 999;
            GetExitCodeProcess(npi.hProcess, &ec);
            if (w == WAIT_OBJECT_0 && ec == 0) burst_ok++;
            CloseHandle(npi.hThread);
            CloseHandle(npi.hProcess);
        }
    }
    CHECK(burst_ok == 20, "short-lived child burst ok=%d/20", burst_ok);

    /* Duplicate an event into the still-live first child via hbroker (checks child-IL lookup). */
    HANDLE local_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE remote_ev = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), local_ev, hold_pi.hProcess, &remote_ev, 0, FALSE, DUPLICATE_SAME_ACCESS) && remote_ev,
          "DuplicateHandle to live hold child after burst err=%lu", GetLastError());
    CloseHandle(local_ev);

    SetEvent(h_go);
    CHECK(WaitForSingleObject(h_done, 10000) == WAIT_OBJECT_0, "hold child signaled done");
    DWORD w = WaitForSingleObject(hold_pi.hProcess, 10000);
    DWORD ec = 999;
    GetExitCodeProcess(hold_pi.hProcess, &ec);
    CHECK(w == WAIT_OBJECT_0 && ec == 0, "hold child exit=%lu wait=%lu", ec, w);
    CloseHandle(hold_pi.hThread);
    CloseHandle(hold_pi.hProcess);
    CloseHandle(h_go);
    CloseHandle(h_done);
}

/* ================================================================== 4. H32-UNIFY-03: dhcpcsvc & p2_web_ifaces string probes */
typedef DWORD (WINAPI *pDhcpUndoRequestParams_t)(DWORD, void *, WCHAR *, WCHAR *);

typedef struct {
    WCHAR *buf;
    size_t len;
    volatile LONG stop;
} MutateArg;

static DWORD WINAPI mutate_wstr_thread(void *p)
{
    MutateArg *a = (MutateArg *)p;
    int flip = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        WCHAR ch = (flip++ & 1) ? (WCHAR)0x4E2D /* 3-byte UTF-8 */ : (WCHAR)L'A';
        for (size_t i = 0; i < a->len; i++) a->buf[i] = ch;
    }
    return 0;
}

static void test_dhcpcsvc_safe_read_wstr(void)
{
    HMODULE mod = LoadLibraryA("dhcpcsvc.dll");
    CHECK(mod != NULL, "LoadLibraryA(dhcpcsvc.dll) err=%lu", GetLastError());
    if (!mod) return;
    pDhcpUndoRequestParams_t pUndo = (pDhcpUndoRequestParams_t)(void *)GetProcAddress(mod, "DhcpUndoRequestParams");
    CHECK(pUndo != NULL, "DhcpUndoRequestParams export");
    if (!pUndo) { FreeLibrary(mod); return; }

    /* 1) >1024-WCHAR string (old cap rejected with ERROR_INVALID_PARAMETER=87; now passes probe -> ERROR_FILE_NOT_FOUND=2). */
    const size_t N = 2048;
    WCHAR *long_id = (WCHAR *)malloc((N + 1) * sizeof(WCHAR));
    CHECK(long_id != NULL, "malloc long_id");
    if (long_id) {
        for (size_t i = 0; i < N; i++) long_id[i] = (i % 7 == 0) ? (WCHAR)0x4E2D : (WCHAR)L'x';
        long_id[N - 2] = 0xD83D; /* surrogate pair */
        long_id[N - 1] = 0xDE00;
        long_id[N] = 0;
        DWORD r = pUndo(0, NULL, NULL, long_id);
        CHECK(r == ERROR_FILE_NOT_FOUND, "DhcpUndoRequestParams(>1024 WCHARs) expected 2 got %lu", r);

        /* 2) Bad/unmapped pointer -> ERROR_INVALID_PARAMETER (87), never crashes. */
        r = pUndo(0, NULL, NULL, (WCHAR *)(uintptr_t)0x1234);
        CHECK(r == ERROR_INVALID_PARAMETER, "DhcpUndoRequestParams(bad ptr) expected 87 got %lu", r);

        /* 3) Concurrent ASCII <-> 3-byte UTF-8 mutation race (TOCTOU snapshot test). */
        MutateArg ma = { long_id, N, 0 };
        HANDLE th = CreateThread(NULL, 0, mutate_wstr_thread, &ma, 0, NULL);
        int bad = 0;
        for (int i = 0; i < 300; i++) {
            DWORD rc = pUndo(0, NULL, NULL, long_id);
            if (rc != ERROR_FILE_NOT_FOUND) bad++;
        }
        InterlockedExchange(&ma.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(bad == 0, "DhcpUndoRequestParams concurrent mutation bad=%d", bad);
        free(long_id);
    }
    FreeLibrary(mod);
}

typedef struct T_ISAXXMLReader T_ISAXXMLReader;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISAXXMLReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ISAXXMLReader *);
    ULONG   (WINAPI *Release)(T_ISAXXMLReader *);
    HRESULT (WINAPI *getFeature)(T_ISAXXMLReader *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(T_ISAXXMLReader *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(T_ISAXXMLReader *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(T_ISAXXMLReader *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(T_ISAXXMLReader *, void **);
    HRESULT (WINAPI *putEntityResolver)(T_ISAXXMLReader *, void *);
    HRESULT (WINAPI *getContentHandler)(T_ISAXXMLReader *, void **);
    HRESULT (WINAPI *putContentHandler)(T_ISAXXMLReader *, void *);
    HRESULT (WINAPI *getDTDHandler)(T_ISAXXMLReader *, void **);
    HRESULT (WINAPI *putDTDHandler)(T_ISAXXMLReader *, void *);
    HRESULT (WINAPI *getErrorHandler)(T_ISAXXMLReader *, void **);
    HRESULT (WINAPI *putErrorHandler)(T_ISAXXMLReader *, void *);
    HRESULT (WINAPI *getBaseURL)(T_ISAXXMLReader *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(T_ISAXXMLReader *, const WCHAR *);
} T_ISAXXMLReaderVtbl;
struct T_ISAXXMLReader { const T_ISAXXMLReaderVtbl *lpVtbl; };

static const GUID kCLSID_SAXXMLReader60 = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kIID_ISAXXMLReader    = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81,0xC0,0xCD,0xC7,0xBD,0x2A,0x08,0x02 } };

static void test_p2_web_ifaces_safe_read_wstr(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    T_ISAXXMLReader *rdr = NULL;
    hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&rdr);
    CHECK(hr == S_OK && rdr != NULL, "CoCreateInstance(SAXXMLReader60) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && rdr) {
        /* Short (<64 KiB) round-trip */
        WCHAR short_url[512];
        for (size_t i = 0; i < 511; i++) short_url[i] = (WCHAR)(L'a' + (i % 26));
        short_url[511] = 0;
        CHECK(rdr->lpVtbl->putBaseURL(rdr, short_url) == S_OK, "putBaseURL(511 chars)");
        const WCHAR *got = NULL;
        CHECK(rdr->lpVtbl->getBaseURL(rdr, &got) == S_OK && got && wcslen(got) == 511 && !wcscmp(got, short_url),
              "getBaseURL(511 chars) round-trip");

        /* Long (>64 KiB = 40000 WCHARs = 80 KiB) round-trip */
        const size_t LN = 40000;
        WCHAR *long_url = (WCHAR *)malloc((LN + 1) * sizeof(WCHAR));
        CHECK(long_url != NULL, "malloc long_url");
        if (long_url) {
            for (size_t i = 0; i < LN; i++) long_url[i] = (WCHAR)(L'A' + (i % 26));
            long_url[LN] = 0;
            CHECK(rdr->lpVtbl->putBaseURL(rdr, long_url) == S_OK, "putBaseURL(40000 chars)");
            got = NULL;
            CHECK(rdr->lpVtbl->getBaseURL(rdr, &got) == S_OK && got && wcslen(got) == LN && !wcscmp(got, long_url),
                  "getBaseURL(40000 chars) round-trip");
            free(long_url);
        }

        /* Bad unmapped pointer -> E_INVALIDARG (no crash) */
        CHECK(rdr->lpVtbl->putBaseURL(rdr, (const WCHAR *)(uintptr_t)0x1234) == E_INVALIDARG,
              "putBaseURL(bad ptr) == E_INVALIDARG");
        CHECK(rdr->lpVtbl->putFeature(rdr, (const WCHAR *)(uintptr_t)0x1234, VARIANT_TRUE) == E_INVALIDARG,
              "putFeature(bad ptr) == E_INVALIDARG");

        rdr->lpVtbl->Release(rdr);
    }
    CoUninitialize();
}

/* ================================================================== 5. H32-UNIFY-07: proclist atomic .t2 extra-TIDs */
typedef struct {
    HANDLE ready_ev;
    HANDLE stop_ev;
    volatile LONG *ready_cnt;
} ExtraTidArg;

static DWORD WINAPI extra_tid_worker(void *p)
{
    ExtraTidArg *a = (ExtraTidArg *)p;
    InterlockedIncrement(a->ready_cnt);
    WaitForSingleObject(a->stop_ev, 15000);
    return 0;
}

static int count_own_threads_snapshot(void)
{
    DWORD pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return -1;
    THREADENTRY32 te;
    te.dwSize = sizeof te;
    int cnt = 0;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) cnt++;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return cnt;
}

static void test_proclist_extra_tids_atomic(void)
{
    const int N = 80; /* exceeds inline proclist page slots -> writes .t2 atomically */
    HANDLE stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    volatile LONG ready_cnt = 0;
    ExtraTidArg arg = { NULL, stop_ev, &ready_cnt };
    HANDLE ths[80];
    int created = 0;
    for (int i = 0; i < N; i++) {
        ths[i] = CreateThread(NULL, 65536, extra_tid_worker, &arg, 0, NULL);
        if (ths[i]) created++;
    }
    CHECK(created == N, "created %d/%d extra-tid workers", created, N);
    for (int t = 0; t < 500 && InterlockedCompareExchange(&ready_cnt, 0, 0) < created; t++)
        Sleep(10);
    CHECK(InterlockedCompareExchange(&ready_cnt, 0, 0) == created, "all %d workers ready", created);

    int snap_cnt = count_own_threads_snapshot();
    CHECK(snap_cnt >= created + 1, "TH32CS_SNAPTHREAD saw %d threads (want >= %d)", snap_cnt, created + 1);

    SetEvent(stop_ev);
    for (int i = 0; i < N; i++) {
        if (ths[i]) {
            WaitForSingleObject(ths[i], 10000);
            CloseHandle(ths[i]);
        }
    }
    CloseHandle(stop_ev);

    int after_cnt = count_own_threads_snapshot();
    CHECK(after_cnt >= 1 && after_cnt < created, "post-join TH32CS_SNAPTHREAD saw %d threads", after_cnt);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--child-noop"))
        return 0;
    if (argc >= 4 && !strcmp(argv[1], "--child-sock"))
        return run_child_sock(argv[2], argv[3]);
    if (argc >= 4 && !strcmp(argv[1], "--child-il-hold"))
        return run_child_il_hold(argv[2], argv[3]);

    WCHAR self_exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, self_exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");

    test_socket_sd_xproc(self_exe);
    test_alpc_comm_port_sd();
    test_child_il_reap(self_exe);
    test_dhcpcsvc_safe_read_wstr();
    test_p2_web_ifaces_safe_read_wstr();
    test_proclist_extra_tids_atomic();

    if (g_fails) {
        fprintf(stderr, "TEST_H32_ABI_CRS1_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H32_ABI_CRS1_1440 OK (%d checks)\n", g_checks);
    return 0;
}
