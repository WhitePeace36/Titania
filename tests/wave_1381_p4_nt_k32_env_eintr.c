/*
 * Wave 1381 (Pass-4 Core NTDLL, Kernel32, Security, Loader, Env, AFD & Syscall EINTR Siblings)
 * Dual-arch regression test pinning all 18 fixes in Wave 1381.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <winioctl.h>
#include <aclapi.h>
#include <sddl.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IOSB;
typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO;

#define ST_OK                    ((NTSTATUS)0x00000000)
#define ST_OBJECT_NAME_EXISTS    ((NTSTATUS)0x40000000)
#define ST_ACCESS_VIOLATION      ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE        ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER     ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED         ((NTSTATUS)0xC0000022)
#define ST_OBJECT_TYPE_MISMATCH  ((NTSTATUS)0xC0000024)
#define ST_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035)
#define ST_PRIVILEGE_NOT_HELD    ((NTSTATUS)0xC0000061)
#define ST_NO_MORE_ENTRIES       ((NTSTATUS)0x8000001A)

#define OBJ_CASE_INSENSITIVE_ 0x00000040u
#define OBJ_OPENIF_           0x00000080u

static void init_ustr(USTR *u, const WCHAR *s)
{
    size_t n = s ? wcslen(s) : 0;
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static void init_oa(OA *oa, USTR *name, ULONG attrs, HANDLE root, PVOID sd)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = sd;
}

typedef NTSTATUS (WINAPI *fn_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *fn_NtCreatePrivateNamespace)(PHANDLE, ACCESS_MASK, OA *, PVOID);
typedef NTSTATUS (WINAPI *fn_NtOpenPrivateNamespace)(PHANDLE, ACCESS_MASK, OA *, PVOID);
typedef NTSTATUS (WINAPI *fn_NtDeletePrivateNamespace)(HANDLE);
typedef NTSTATUS (WINAPI *fn_NtCreateEventPair)(PHANDLE, ACCESS_MASK, OA *);
typedef NTSTATUS (WINAPI *fn_NtOpenEventPair)(PHANDLE, ACCESS_MASK, OA *);
typedef NTSTATUS (WINAPI *fn_NtCreateDebugObject)(PHANDLE, ACCESS_MASK, OA *, ULONG);
typedef NTSTATUS (WINAPI *fn_NtCreateDirectoryObject)(PHANDLE, ACCESS_MASK, OA *);
typedef NTSTATUS (WINAPI *fn_NtCreateSymbolicLinkObject)(PHANDLE, ACCESS_MASK, OA *, USTR *);
typedef NTSTATUS (WINAPI *fn_NtCreateKeyedEvent)(PHANDLE, ACCESS_MASK, OA *, ULONG);
typedef NTSTATUS (WINAPI *fn_NtCreateTimer2)(PHANDLE, PVOID, OA *, ULONG, ACCESS_MASK);
typedef NTSTATUS (WINAPI *fn_NtCreateCpuPartition)(PHANDLE, ACCESS_MASK, OA *, ULONG);
typedef NTSTATUS (WINAPI *fn_NtOpenCpuPartition)(PHANDLE, ACCESS_MASK, OA *);
typedef NTSTATUS (WINAPI *fn_NtOpenSection)(PHANDLE, ACCESS_MASK, OA *);
typedef NTSTATUS (WINAPI *fn_NtCreateLowBoxToken)(PHANDLE, HANDLE, ACCESS_MASK, OA *, PSID, ULONG, PVOID, ULONG, PHANDLE);
typedef NTSTATUS (WINAPI *fn_NtGetNextProcess)(HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
typedef NTSTATUS (WINAPI *fn_NtGetNextThread)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
typedef NTSTATUS (WINAPI *fn_NtCreateMailslotFile)(PHANDLE, ACCESS_MASK, OA *, IOSB *, ULONG, ULONG, ULONG, PLARGE_INTEGER);
typedef NTSTATUS (WINAPI *fn_NtCreateFile)(PHANDLE, ACCESS_MASK, OA *, IOSB *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *fn_NtFsControlFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *fn_NtDeviceIoControlFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *fn_RtlCreateProcessParametersEx)(PVOID *, USTR *, USTR *, USTR *, USTR *, PVOID, USTR *, USTR *, USTR *, USTR *, ULONG);
typedef NTSTATUS (WINAPI *fn_RtlDestroyProcessParameters)(PVOID);
typedef NTSTATUS (WINAPI *fn_RtlQueryEnvironmentVariable_U)(PVOID, USTR *, USTR *);
typedef NTSTATUS (WINAPI *fn_RtlQueryEnvironmentVariable)(PVOID, PCWSTR, SIZE_T, PWSTR, SIZE_T, PSIZE_T);
typedef NTSTATUS (WINAPI *fn_RtlSetEnvironmentVariable)(PVOID *, USTR *, USTR *);
typedef NTSTATUS (WINAPI *fn_RtlExpandEnvironmentStrings)(PVOID, PCWSTR, SIZE_T, PWSTR, SIZE_T, PSIZE_T);
typedef NTSTATUS (WINAPI *fn_RtlExpandEnvironmentStrings_U)(PVOID, USTR *, USTR *, PULONG);
typedef NTSTATUS (WINAPI *fn_RtlSetCurrentEnvironment)(PVOID, PVOID *);
typedef NTSTATUS (WINAPI *fn_RtlQuerySecurityObject)(PSECURITY_DESCRIPTOR, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, ULONG, PULONG);
typedef NTSTATUS (WINAPI *fn_RtlSetSecurityObjectEx)(SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *, ULONG, PGENERIC_MAPPING, HANDLE);

static HMODULE g_ntdll;
static fn_NtQueryObject pNtQueryObject;

static ACCESS_MASK get_granted_access(HANDLE h)
{
    OBJ_BASIC_INFO bi;
    memset(&bi, 0, sizeof bi);
    ULONG rl = 0;
    NTSTATUS st = pNtQueryObject(h, 0 /* ObjectBasicInformation */, &bi, sizeof bi, &rl);
    return st == ST_OK ? bi.GrantedAccess : 0;
}

static BOOL set_priv(LPCWSTR priv_name, BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return FALSE;
    LUID luid;
    BOOL ok = LookupPrivilegeValueW(NULL, priv_name, &luid);
    if (ok) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

/* Build a self-relative SD with a DACL granting only `allow_mask` to Everyone */
static PSECURITY_DESCRIPTOR make_sd_with_mask(DWORD allow_mask)
{
    WCHAR sddl[128];
    _snwprintf(sddl, 128, L"D:(A;;0x%08lx;;;WD)", (unsigned long)allow_mask);
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL))
        return NULL;
    return sd;
}

/* Build an SD containing BOTH a System Audit ACE (0x02) and a Mandatory Label ACE (0x11) */
static PSECURITY_DESCRIPTOR make_sd_audit_and_label(LPCWSTR label_rid)
{
    WCHAR sddl[256];
    _snwprintf(sddl, 256, L"D:(A;;GA;;;WD)S:(AU;SAFA;GA;;;WD)(ML;;NW;;;%ls)", label_rid);
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL))
        return NULL;
    return sd;
}

static void count_sacl_aces(PSECURITY_DESCRIPTOR sd, int *audit_cnt, int *label_cnt, DWORD *label_rid_out)
{
    *audit_cnt = 0;
    *label_cnt = 0;
    if (label_rid_out) *label_rid_out = 0;
    BOOL present = FALSE, def = FALSE;
    PACL sacl = NULL;
    if (!GetSecurityDescriptorSacl(sd, &present, &sacl, &def) || !present || !sacl) return;
    ACL_SIZE_INFORMATION asi;
    if (!GetAclInformation(sacl, &asi, sizeof asi, AclSizeInformation)) return;
    for (DWORD i = 0; i < asi.AceCount; i++) {
        ACE_HEADER *ah = NULL;
        if (!GetAce(sacl, i, (LPVOID *)&ah) || !ah) continue;
        if (ah->AceType == SYSTEM_AUDIT_ACE_TYPE) (*audit_cnt)++;
        else if (ah->AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE) {
            (*label_cnt)++;
            if (label_rid_out) {
                PSID sid = (PSID)((BYTE *)ah + 8);
                PUCHAR cnt = GetSidSubAuthorityCount(sid);
                if (cnt && *cnt >= 1) *label_rid_out = *GetSidSubAuthority(sid, *cnt - 1);
            }
        }
    }
}

/* Item 1: sd_for_handle / set_handle_sd pseudo-handle guards (-2, -4, -5, -6) */
static void test_item1_security_objects_pseudo(void)
{
    HANDLE pseudos[] = {
        (HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-2,
        (HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-5, (HANDLE)(INT_PTR)-6
    };
    PSID owner = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    for (size_t i = 0; i < sizeof(pseudos) / sizeof(pseudos[0]); i++) {
        owner = NULL; sd = NULL;
        DWORD r = GetSecurityInfo(pseudos[i], SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &sd);
        CHECK(r == ERROR_INVALID_HANDLE, "GetSecurityInfo(pseudo[%u], SE_FILE_OBJECT) = %lu", (unsigned)i, (unsigned long)r);
        if (sd) LocalFree(sd);

        DWORD r2 = SetSecurityInfo(pseudos[i], SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL);
        CHECK(r2 == ERROR_INVALID_HANDLE, "SetSecurityInfo(pseudo[%u], SE_FILE_OBJECT) = %lu", (unsigned)i, (unsigned long)r2);
    }
    /* SE_KERNEL_OBJECT must still accept -2 */
    owner = NULL; sd = NULL;
    DWORD rok = GetSecurityInfo((HANDLE)(INT_PTR)-2, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &sd);
    CHECK(rok == ERROR_SUCCESS && sd != NULL, "GetSecurityInfo(-2, SE_KERNEL_OBJECT) = %lu", (unsigned long)rok);
    if (sd) LocalFree(sd);
}

/* Item 2: NtCreatePrivateNamespace / NtOpenPrivateNamespace ACCESS_SYSTEM_SECURITY & MAXIMUM_ALLOWED */
static void test_item2_private_namespace(void)
{
    fn_NtCreatePrivateNamespace pCreate = (fn_NtCreatePrivateNamespace)GetProcAddress(g_ntdll, "NtCreatePrivateNamespace");
    fn_NtOpenPrivateNamespace pOpen = (fn_NtOpenPrivateNamespace)GetProcAddress(g_ntdll, "NtOpenPrivateNamespace");
    fn_NtDeletePrivateNamespace pDel = (fn_NtDeletePrivateNamespace)GetProcAddress(g_ntdll, "NtDeletePrivateNamespace");
    CHECK(pCreate && pOpen && pDel, "Nt*PrivateNamespace missing");
    if (!pCreate || !pOpen || !pDel) return;

    WCHAR bd_name[64];
    _snwprintf(bd_name, 64, L"W1381_PNS_BD_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE bd = CreateBoundaryDescriptorW(bd_name, 0);
    CHECK(bd != NULL, "CreateBoundaryDescriptorW failed");
    BYTE sid_buf[SECURITY_MAX_SID_SIZE];
    DWORD sid_sz = sizeof sid_buf;
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, sid_buf, &sid_sz), "CreateWellKnownSid failed");
    CHECK(AddSIDToBoundaryDescriptor(&bd, sid_buf), "AddSIDToBoundaryDescriptor failed");

    OA oa;
    init_oa(&oa, NULL, 0, NULL, NULL);
    HANDLE h = NULL;
    set_priv(L"SeSecurityPrivilege", FALSE);
    NTSTATUS st = pCreate(&h, ACCESS_SYSTEM_SECURITY | 0xF000Fu, &oa, bd);
    CHECK(st == ST_PRIVILEGE_NOT_HELD && !h, "NtCreatePrivateNamespace(ACCESS_SYSTEM_SECURITY) without priv st=%#lx", (unsigned long)st);

    /* Create with restrictive DACL granting only DIRECTORY_QUERY | READ_CONTROL (0x20001) */
    PSECURITY_DESCRIPTOR sd = make_sd_with_mask(0x00020001u);
    CHECK(sd != NULL, "make_sd_with_mask failed");
    init_oa(&oa, NULL, 0, NULL, sd);
    st = pCreate(&h, 0x000F000Fu, &oa, bd);
    CHECK(st == ST_OK && h != NULL, "NtCreatePrivateNamespace restrictive sd st=%#lx", (unsigned long)st);
    if (h) {
        OA oa_open;
        init_oa(&oa_open, NULL, 0, NULL, NULL);
        HANDLE ho = NULL;
        st = pOpen(&ho, MAXIMUM_ALLOWED, &oa_open, bd);
        CHECK(st == ST_OK && ho != NULL, "NtOpenPrivateNamespace(MAXIMUM_ALLOWED) st=%#lx", (unsigned long)st);
        if (ho) {
            ACCESS_MASK ga = get_granted_access(ho);
            CHECK((ga & 0x1u) != 0 && (ga & DELETE) == 0,
                  "NtOpenPrivateNamespace(MAXIMUM_ALLOWED) GrantedAccess=%#lx expected QUERY without DELETE", (unsigned long)ga);
            NTSTATUS dst = pDel(ho);
            CHECK(dst == ST_ACCESS_DENIED, "NtDeletePrivateNamespace without DELETE st=%#lx", (unsigned long)dst);
            CloseHandle(ho);
        }
        pDel(h);
        CloseHandle(h);
    }
    LocalFree(sd);
    DeleteBoundaryDescriptor(bd);
}

/* Item 3: Mailslot async read completion barrier stress test */
typedef struct {
    HANDLE cli;
    volatile LONG stop;
} MailslotWriterCtx;

static DWORD WINAPI mailslot_writer_thread(LPVOID arg)
{
    MailslotWriterCtx *ctx = (MailslotWriterCtx *)arg;
    const char msg[] = "W1381_PING";
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        DWORD w = 0;
        WriteFile(ctx->cli, msg, sizeof msg, &w, NULL);
        Sleep(0);
    }
    return 0;
}

static void test_item3_mailslot_barrier(void)
{
    WCHAR path[128];
    _snwprintf(path, 128, L"\\\\.\\mailslot\\w1381_slot_%lu", (unsigned long)GetCurrentProcessId());
    for (int iter = 0; iter < 40; iter++) {
        HANDLE srv = CreateMailslotW(path, 0, MAILSLOT_WAIT_FOREVER, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateMailslotW iter=%d err=%lu", iter, (unsigned long)GetLastError());
        if (srv == INVALID_HANDLE_VALUE) break;
        HANDLE cli = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW mailslot client iter=%d err=%lu", iter, (unsigned long)GetLastError());
        if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); break; }

        MailslotWriterCtx ctx = { cli, 0 };
        HANDLE wt = CreateThread(NULL, 0, mailslot_writer_thread, &ctx, 0, NULL);
        for (int j = 0; j < 5; j++) {
            BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            OVERLAPPED *ov = (OVERLAPPED *)page;
            BYTE *buf = page + 128;
            ov->hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD nr = 0;
            BOOL ok = ReadFile(srv, buf, 64, &nr, ov);
            if (!ok && GetLastError() == ERROR_IO_PENDING) {
                CancelIoEx(srv, ov);
                DWORD tr = 0;
                GetOverlappedResult(srv, ov, &tr, TRUE);
            }
            CloseHandle(ov->hEvent);
            /* Immediately unmap page: if completion wasn't drained before CancelIoEx returned, this faults! */
            VirtualFree(page, 0, MEM_RELEASE);
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(wt, 5000);
        CloseHandle(wt);
        CloseHandle(cli);
        CloseHandle(srv);
    }
}

/* Item 4: AFD thread-exit race with reactor completion */
#pragma pack(push, 4)
typedef struct { ULONG_PTR socket; int flags, status; } AFD_POLL_SOCK;
typedef struct { int64_t timeout; ULONG count; BYTE exclusive, pad[3]; AFD_POLL_SOCK s[1]; } AFD_POLL_BUF;
#pragma pack(pop)

typedef struct {
    HANDLE afd;
    SOCKET sock;
    IOSB *iosb;
    AFD_POLL_BUF *pb;
} AfdWorkerCtx;

static DWORD WINAPI afd_exit_worker(LPVOID arg)
{
    AfdWorkerCtx *c = (AfdWorkerCtx *)arg;
    fn_NtDeviceIoControlFile pDevIo = (fn_NtDeviceIoControlFile)GetProcAddress(g_ntdll, "NtDeviceIoControlFile");
    if (!pDevIo) return 0;
    /* Heap/page-backed IOSB & output buffer unmapped immediately after WaitForSingleObject(th):
     * if tt_afd_thread_exit does not drain reactor completions before thread exit, VirtualFree faults! */
    memset(c->iosb, 0, sizeof *c->iosb);
    memset(c->pb, 0, sizeof *c->pb);
    c->pb->timeout = -5000000LL; /* 500ms */
    c->pb->count = 1;
    c->pb->s[0].socket = (ULONG_PTR)c->sock;
    c->pb->s[0].flags = 1 /* AFD_POLL_RECEIVE */;
    pDevIo(c->afd, NULL, NULL, NULL, c->iosb, 0x00012024u /* IOCTL_AFD_POLL */, c->pb, sizeof *c->pb, c->pb, sizeof *c->pb);
    /* Return immediately without waiting for poll completion: triggers tt_afd_thread_exit */
    return 0;
}

static void test_item4_afd_thread_exit(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return;
    fn_NtCreateFile pCreateFile = (fn_NtCreateFile)GetProcAddress(g_ntdll, "NtCreateFile");
    if (!pCreateFile) { WSACleanup(); return; }

    USTR us; init_ustr(&us, L"\\Device\\Afd\\W1381");
    OA oa; init_oa(&oa, &us, OBJ_CASE_INSENSITIVE_, NULL, NULL);
    IOSB iosb = { {0}, 0 };
    HANDLE afd = NULL;
    NTSTATUS st = pCreateFile(&afd, GENERIC_READ | GENERIC_WRITE, &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1, 0, NULL, 0);
    CHECK(st == ST_OK && afd != NULL, "NtCreateFile(\\Device\\Afd) st=%#lx", (unsigned long)st);
    if (afd) {
        SOCKET s1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET s2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof sin);
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        if (s1 != INVALID_SOCKET && s2 != INVALID_SOCKET && bind(s1, (struct sockaddr *)&sin, sizeof sin) == 0) {
            int alen = sizeof sin;
            getsockname(s1, (struct sockaddr *)&sin, &alen);
            for (int i = 0; i < 40; i++) {
                BYTE *page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                if (!page) break;
                AfdWorkerCtx ctx = { afd, s1, (IOSB *)page, (AFD_POLL_BUF *)(page + 64) };
                HANDLE th = CreateThread(NULL, 0, afd_exit_worker, &ctx, 0, NULL);
                if (i & 1) {
                    char b = 'x';
                    sendto(s2, &b, 1, 0, (struct sockaddr *)&sin, sizeof sin);
                }
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
                VirtualFree(page, 0, MEM_RELEASE);
                /* Drain UDP packet if queued */
                u_long avail = 0;
                if (ioctlsocket(s1, FIONREAD, &avail) == 0 && avail > 0) {
                    char tmp[16];
                    recv(s1, tmp, sizeof tmp, 0);
                }
            }
        }
        if (s1 != INVALID_SOCKET) closesocket(s1);
        if (s2 != INVALID_SOCKET) closesocket(s2);
        CloseHandle(afd);
    }
    WSACleanup();
}

static jmp_buf env_back; static volatile LONG env_armed; static volatile DWORD env_raised;
static LONG CALLBACK env_veh(EXCEPTION_POINTERS *x)
{
    if (!env_armed) return EXCEPTION_CONTINUE_SEARCH;
    env_armed = 0; env_raised = x->ExceptionRecord->ExceptionCode; longjmp(env_back, 1);
}
#define ENV_RAISED(call) __extension__({ env_raised = 0; if (!setjmp(env_back)) { env_armed = 1; (void)(call); } env_armed = 0; env_raised; })

/* Item 6: RtlCreateProcessParametersEx & Rtl*Environment* unprobed/TOCTOU guest env */
static void test_item6_env_probes(void)
{
    fn_RtlCreateProcessParametersEx pCreatePP = (fn_RtlCreateProcessParametersEx)GetProcAddress(g_ntdll, "RtlCreateProcessParametersEx");
    fn_RtlDestroyProcessParameters pDestroyPP = (fn_RtlDestroyProcessParameters)GetProcAddress(g_ntdll, "RtlDestroyProcessParameters");
    fn_RtlQueryEnvironmentVariable_U pQEnvU = (fn_RtlQueryEnvironmentVariable_U)GetProcAddress(g_ntdll, "RtlQueryEnvironmentVariable_U");
    fn_RtlQueryEnvironmentVariable pQEnv = (fn_RtlQueryEnvironmentVariable)GetProcAddress(g_ntdll, "RtlQueryEnvironmentVariable");
    fn_RtlSetEnvironmentVariable pSEnv = (fn_RtlSetEnvironmentVariable)GetProcAddress(g_ntdll, "RtlSetEnvironmentVariable");
    fn_RtlExpandEnvironmentStrings pExp = (fn_RtlExpandEnvironmentStrings)GetProcAddress(g_ntdll, "RtlExpandEnvironmentStrings");
    fn_RtlExpandEnvironmentStrings_U pExpU = (fn_RtlExpandEnvironmentStrings_U)GetProcAddress(g_ntdll, "RtlExpandEnvironmentStrings_U");
    fn_RtlSetCurrentEnvironment pSetCur = (fn_RtlSetCurrentEnvironment)GetProcAddress(g_ntdll, "RtlSetCurrentEnvironment");
    CHECK(pCreatePP && pDestroyPP && pQEnvU && pQEnv && pSEnv && pExp && pExpU && pSetCur, "Rtl env exports missing");
    if (!pCreatePP || !pQEnvU) return;

    /* 2 pages: first RW, second NOACCESS */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 8192 failed");
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS failed");
    /* Put "A=1\0" right at end of page 0 so the double-NUL check spills into NOACCESS page 1 */
    WCHAR *bad_env = (WCHAR *)(pages + 4096 - 4 * sizeof(WCHAR));
    bad_env[0] = L'A'; bad_env[1] = L'='; bad_env[2] = L'1'; bad_env[3] = 0;

    USTR img; init_ustr(&img, L"C:\\test.exe");
    PVOID pp = NULL;
    NTSTATUS st = pCreatePP(&pp, &img, NULL, NULL, NULL, (PVOID)(ULONG_PTR)0x100, NULL, NULL, NULL, NULL, 1);
    CHECK(st == ST_ACCESS_VIOLATION && !pp, "RtlCreateProcessParametersEx(0x100 env) st=%#lx", (unsigned long)st);

    st = pCreatePP(&pp, &img, NULL, NULL, NULL, bad_env, NULL, NULL, NULL, NULL, 1);
    CHECK(st == ST_ACCESS_VIOLATION && !pp, "RtlCreateProcessParametersEx(straddling env) st=%#lx", (unsigned long)st);

    st = pCreatePP(&pp, &img, NULL, NULL, (USTR *)(ULONG_PTR)0x100, NULL, NULL, NULL, NULL, NULL, 1);
    CHECK(st == ST_ACCESS_VIOLATION && !pp, "RtlCreateProcessParametersEx(bad cmdline) st=%#lx", (unsigned long)st);

    /* Good env still succeeds */
    WCHAR good_env[] = L"FOO=BAR\0";
    st = pCreatePP(&pp, &img, NULL, NULL, NULL, good_env, NULL, NULL, NULL, NULL, 1);
    CHECK(st == ST_OK && pp != NULL, "RtlCreateProcessParametersEx(good env) st=%#lx", (unsigned long)st);
    if (pp) pDestroyPP(pp);

    /* rtl_env probes */
    USTR nm, val;
    WCHAR vbuf[32];
    init_ustr(&nm, L"FOO");
    val.Length = 0; val.MaximumLength = sizeof vbuf; val.Buffer = vbuf;
    st = pQEnvU(bad_env, &nm, &val);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlQueryEnvironmentVariable_U(bad_env) st=%#lx", (unsigned long)st);

    SIZE_T rlen = 0;
    st = pQEnv(bad_env, L"FOO", 3, vbuf, 32, &rlen);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlQueryEnvironmentVariable(bad_env) st=%#lx", (unsigned long)st);

    PVOID env_ptr = bad_env;
    USTR vset; init_ustr(&vset, L"VAL");
    /* setting raises the access violation; expanding finds no variable and keeps the text (Win11 26100, own-tests run6, x64 and x86:
     * line 463 of this test raised, 467 and 480 gave status 0) */
    void *veh = AddVectoredExceptionHandler(1, env_veh);
    CHECK(ENV_RAISED(pSEnv(&env_ptr, &nm, &vset)) == (DWORD)ST_ACCESS_VIOLATION && env_ptr == (PVOID)bad_env, "RtlSetEnvironmentVariable(bad_env) raised %#lx", (unsigned long)env_raised);

    st = -1;
    CHECK(ENV_RAISED(st = pExp(bad_env, L"%FOO%", 5, vbuf, 32, &rlen)) == 0 && st == ST_OK && rlen == 6 && !wcscmp(vbuf, L"%FOO%"), "RtlExpandEnvironmentStrings(bad_env) st=%#lx raised %#lx", (unsigned long)st, (unsigned long)env_raised);

    /* Overflow length (SIZE_T)-1 must return STATUS_ACCESS_VIOLATION, never STATUS_SUCCESS */
    st = pQEnv(good_env, L"FOO", (SIZE_T)-1, vbuf, 32, &rlen);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlQueryEnvironmentVariable((SIZE_T)-1) st=%#lx", (unsigned long)st);
    st = pExp(good_env, L"%FOO%", (SIZE_T)-1, vbuf, 32, &rlen);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlExpandEnvironmentStrings(src_len=-1) st=%#lx", (unsigned long)st);
    st = pExp(good_env, L"%FOO%", 5, vbuf, (SIZE_T)-1, &rlen);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlExpandEnvironmentStrings(count=-1) st=%#lx", (unsigned long)st);

    USTR esrc; init_ustr(&esrc, L"%FOO%");
    ULONG elen = 0;
    st = -1; vbuf[0] = 0;
    CHECK(ENV_RAISED(st = pExpU(bad_env, &esrc, &val, &elen)) == 0 && st == ST_OK && elen == 12 && val.Length == 10 && !wcscmp(vbuf, L"%FOO%"), "RtlExpandEnvironmentStrings_U(bad_env) st=%#lx raised %#lx", (unsigned long)st, (unsigned long)env_raised);
    RemoveVectoredExceptionHandler(veh);

    PVOID old_env = NULL;
    st = pSetCur(bad_env, &old_env);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlSetCurrentEnvironment(bad_env) st=%#lx", (unsigned long)st);

    /* Good expand works */
    st = pExp(good_env, L"X=%FOO%", 7, vbuf, 32, &rlen);
    CHECK(st == ST_OK && wcscmp(vbuf, L"X=BAR") == 0, "RtlExpandEnvironmentStrings(good) st=%#lx", (unsigned long)st);

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* Item 7: GetCurrentConsoleFontEx full-struct write probe & off-lock copy */
static void test_item7_console_font_probe(void)
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    /* Ensure custom font path is also exercised if console output handle is active */
    CONSOLE_FONT_INFOEX cf;
    memset(&cf, 0, sizeof cf);
    cf.cbSize = sizeof cf;
    BOOL have_con = GetCurrentConsoleFontEx(out, FALSE, &cf);
    if (have_con) {
        SetCurrentConsoleFontEx(out, FALSE, &cf);
    }

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 8192 failed");
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS failed");

    /* Place CONSOLE_FONT_INFOEX straddling page boundary so first 4 bytes (cbSize) are readable but rest is NOACCESS */
    CONSOLE_FONT_INFOEX *partial = (CONSOLE_FONT_INFOEX *)(pages + 4096 - 8);
    partial->cbSize = sizeof(CONSOLE_FONT_INFOEX);
    SetLastError(0);
    BOOL ok = GetCurrentConsoleFontEx(out, FALSE, partial);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS,
          "GetCurrentConsoleFontEx(partial page) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    /* Read-only page with valid cbSize */
    CONSOLE_FONT_INFOEX *ro = (CONSOLE_FONT_INFOEX *)pages;
    ro->cbSize = sizeof(CONSOLE_FONT_INFOEX);
    CHECK(VirtualProtect(pages, 4096, PAGE_READONLY, &oldp), "VirtualProtect READONLY failed");
    SetLastError(0);
    ok = GetCurrentConsoleFontEx(out, FALSE, ro);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS,
          "GetCurrentConsoleFontEx(readonly) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* Item 8: OpenProcess / NtGetNextProcess / NtGetNextThread MAXIMUM_ALLOWED|explicit & DACL & SACL */
static DWORD WINAPI idle_worker(LPVOID ev)
{
    WaitForSingleObject((HANDLE)ev, 10000);
    return 0;
}

static void test_item8_proc_thread_access(void)
{
    fn_NtGetNextProcess pNextProc = (fn_NtGetNextProcess)GetProcAddress(g_ntdll, "NtGetNextProcess");
    fn_NtGetNextThread pNextThr = (fn_NtGetNextThread)GetProcAddress(g_ntdll, "NtGetNextThread");
    CHECK(pNextProc && pNextThr, "NtGetNextProcess/Thread missing");
    if (!pNextProc || !pNextThr) return;

    DWORD pid = GetCurrentProcessId();
    /* Save original process DACL */
    PACL orig_dacl = NULL;
    PSECURITY_DESCRIPTOR orig_sd = NULL;
    CHECK(GetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &orig_dacl, NULL, &orig_sd) == ERROR_SUCCESS,
          "save process DACL failed");

    /* Set restrictive process DACL: allow QUERY_INFORMATION | READ_CONTROL | WRITE_DAC, omit VM_WRITE */
    PSECURITY_DESCRIPTOR rsd = make_sd_with_mask(PROCESS_QUERY_INFORMATION | READ_CONTROL | WRITE_DAC);
    BOOL dacl_pres = FALSE, dacl_def = FALSE;
    PACL rdacl = NULL;
    CHECK(rsd && GetSecurityDescriptorDacl(rsd, &dacl_pres, &rdacl, &dacl_def), "extract rdacl failed");
    CHECK(SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, rdacl, NULL) == ERROR_SUCCESS,
          "set restrictive process DACL failed");

    /* MAXIMUM_ALLOWED | PROCESS_VM_WRITE must be DENIED (VM_WRITE not in DACL) */
    SetLastError(0);
    HANDLE hp_deny = OpenProcess(MAXIMUM_ALLOWED | PROCESS_VM_WRITE, FALSE, pid);
    CHECK(!hp_deny && GetLastError() == ERROR_ACCESS_DENIED,
          "OpenProcess(MAX|VM_WRITE) should deny: h=%p err=%lu", hp_deny, (unsigned long)GetLastError());
    if (hp_deny) CloseHandle(hp_deny);

    /* MAXIMUM_ALLOWED | PROCESS_QUERY_INFORMATION must SUCCEED with QUERY_INFORMATION and WITHOUT VM_WRITE */
    HANDLE hp_ok = OpenProcess(MAXIMUM_ALLOWED | PROCESS_QUERY_INFORMATION, FALSE, pid);
    CHECK(hp_ok != NULL, "OpenProcess(MAX|QUERY_INFO) failed err=%lu", (unsigned long)GetLastError());
    if (hp_ok) {
        ACCESS_MASK ga = get_granted_access(hp_ok);
        CHECK((ga & PROCESS_QUERY_INFORMATION) != 0 && (ga & PROCESS_VM_WRITE) == 0,
              "OpenProcess(MAX|QUERY_INFO) GrantedAccess=%#lx", (unsigned long)ga);
        CloseHandle(hp_ok);
    }

    /* NtGetNextProcess with MAXIMUM_ALLOWED | PROCESS_VM_WRITE must skip self */
    HANDLE cur = NULL, nxt = NULL;
    BOOL saw_self = FALSE;
    while (pNextProc(cur, MAXIMUM_ALLOWED | PROCESS_VM_WRITE, 0, 0, &nxt) == ST_OK) {
        if (cur) CloseHandle(cur);
        if (GetProcessId(nxt) == pid) saw_self = TRUE;
        cur = nxt;
    }
    if (cur) CloseHandle(cur);
    CHECK(!saw_self, "NtGetNextProcess(MAX|VM_WRITE) should skip self under restrictive DACL");

    /* Restore process DACL */
    CHECK(SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, orig_dacl, NULL) == ERROR_SUCCESS,
          "restore process DACL failed");
    LocalFree(rsd);
    LocalFree(orig_sd);

    /* NtGetNextProcess / NtGetNextThread ACCESS_SYSTEM_SECURITY gating & preservation */
    set_priv(L"SeSecurityPrivilege", FALSE);
    HANDLE hnp = NULL, hnt = NULL;
    CHECK(pNextProc(NULL, PROCESS_QUERY_LIMITED_INFORMATION | ACCESS_SYSTEM_SECURITY, 0, 0, &hnp) == ST_PRIVILEGE_NOT_HELD && !hnp,
          "NtGetNextProcess(ACCESS_SYSTEM_SECURITY) without priv");
    CHECK(pNextThr(GetCurrentProcess(), NULL, THREAD_QUERY_INFORMATION | ACCESS_SYSTEM_SECURITY, 0, 0, &hnt) == ST_PRIVILEGE_NOT_HELD && !hnt,
          "NtGetNextThread(ACCESS_SYSTEM_SECURITY) without priv");

    if (set_priv(L"SeSecurityPrivilege", TRUE)) {
        NTSTATUS st = pNextProc(NULL, PROCESS_QUERY_LIMITED_INFORMATION | ACCESS_SYSTEM_SECURITY, 0, 0, &hnp);
        CHECK(st == ST_OK && hnp != NULL, "NtGetNextProcess(ACCESS_SYSTEM_SECURITY) with priv st=%#lx", (unsigned long)st);
        if (hnp) {
            CHECK((get_granted_access(hnp) & ACCESS_SYSTEM_SECURITY) != 0,
                  "NtGetNextProcess GrantedAccess missing ACCESS_SYSTEM_SECURITY: %#lx", (unsigned long)get_granted_access(hnp));
            CloseHandle(hnp);
        }
        st = pNextThr(GetCurrentProcess(), NULL, THREAD_QUERY_INFORMATION | ACCESS_SYSTEM_SECURITY, 0, 0, &hnt);
        CHECK(st == ST_OK && hnt != NULL, "NtGetNextThread(ACCESS_SYSTEM_SECURITY) with priv st=%#lx", (unsigned long)st);
        if (hnt) {
            CHECK((get_granted_access(hnt) & ACCESS_SYSTEM_SECURITY) != 0,
                  "NtGetNextThread GrantedAccess missing ACCESS_SYSTEM_SECURITY: %#lx", (unsigned long)get_granted_access(hnt));
            CloseHandle(hnt);
        }
        set_priv(L"SeSecurityPrivilege", FALSE);
    }

    /* NtGetNextThread DACL enforcement on worker thread */
    HANDLE stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD wtid = 0;
    HANDLE wt = CreateThread(NULL, 0, idle_worker, stop_ev, 0, &wtid);
    CHECK(wt != NULL, "CreateThread worker failed");
    if (wt) {
        PSECURITY_DESCRIPTOR tsd = make_sd_with_mask(THREAD_QUERY_INFORMATION | READ_CONTROL | WRITE_DAC);
        PACL tdacl = NULL;
        CHECK(tsd && GetSecurityDescriptorDacl(tsd, &dacl_pres, &tdacl, &dacl_def), "extract tdacl");
        CHECK(SetSecurityInfo(wt, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, tdacl, NULL) == ERROR_SUCCESS,
              "set restrictive thread DACL");

        HANDLE tc = NULL, tn = NULL;
        BOOL saw_wt_susp = FALSE;
        while (pNextThr(GetCurrentProcess(), tc, THREAD_SUSPEND_RESUME, 0, 0, &tn) == ST_OK) {
            if (tc) CloseHandle(tc);
            if (GetThreadId(tn) == wtid) saw_wt_susp = TRUE;
            tc = tn;
        }
        if (tc) CloseHandle(tc);
        CHECK(!saw_wt_susp, "NtGetNextThread(THREAD_SUSPEND_RESUME) should skip thread with restrictive DACL");

        tc = NULL; tn = NULL;
        BOOL saw_wt_max = FALSE;
        while (pNextThr(GetCurrentProcess(), tc, MAXIMUM_ALLOWED, 0, 0, &tn) == ST_OK) {
            if (tc) CloseHandle(tc);
            if (GetThreadId(tn) == wtid) {
                saw_wt_max = TRUE;
                ACCESS_MASK ga = get_granted_access(tn);
                CHECK((ga & THREAD_QUERY_INFORMATION) != 0 && (ga & THREAD_SUSPEND_RESUME) == 0,
                      "NtGetNextThread(MAX) on restricted thread ga=%#lx", (unsigned long)ga);
            }
            tc = tn;
        }
        if (tc) CloseHandle(tc);
        CHECK(saw_wt_max, "NtGetNextThread(MAX) should still enumerate restricted thread");

        SetEvent(stop_ev);
        WaitForSingleObject(wt, 5000);
        CloseHandle(wt);
        LocalFree(tsd);
    }
    CloseHandle(stop_ev);
}

/* Item 9: NtCreateEventPair & NtCreateDebugObject OBJ_OPENIF DACL + SD + ACCESS_SYSTEM_SECURITY */
static void test_item9_eventpair_debugobj(void)
{
    fn_NtCreateEventPair pCreateEP = (fn_NtCreateEventPair)GetProcAddress(g_ntdll, "NtCreateEventPair");
    fn_NtOpenEventPair pOpenEP = (fn_NtOpenEventPair)GetProcAddress(g_ntdll, "NtOpenEventPair");
    fn_NtCreateDebugObject pCreateDbg = (fn_NtCreateDebugObject)GetProcAddress(g_ntdll, "NtCreateDebugObject");
    CHECK(pCreateEP && pOpenEP && pCreateDbg, "EventPair/DebugObject exports missing");
    if (!pCreateEP || !pOpenEP || !pCreateDbg) return;

    set_priv(L"SeSecurityPrivilege", FALSE);

    /* EventPair: ACCESS_SYSTEM_SECURITY gated */
    HANDLE h = NULL;
    OA oa;
    init_oa(&oa, NULL, 0, NULL, NULL);
    CHECK(pCreateEP(&h, ACCESS_SYSTEM_SECURITY | SYNCHRONIZE, &oa) == ST_PRIVILEGE_NOT_HELD && !h,
          "NtCreateEventPair(ACCESS_SYSTEM_SECURITY) without priv");

    /* Named EventPair with restrictive DACL (SYNCHRONIZE | READ_CONTROL only, no DELETE) */
    WCHAR ep_name[64];
    _snwprintf(ep_name, 64, L"\\BaseNamedObjects\\W1381_EP_%lu", (unsigned long)GetCurrentProcessId());
    USTR us_ep; init_ustr(&us_ep, ep_name);
    PSECURITY_DESCRIPTOR ep_sd = make_sd_with_mask(SYNCHRONIZE | READ_CONTROL);
    init_oa(&oa, &us_ep, 0, NULL, ep_sd);
    NTSTATUS st = pCreateEP(&h, STANDARD_RIGHTS_ALL | SYNCHRONIZE, &oa);
    CHECK(st == ST_OK && h != NULL, "NtCreateEventPair named st=%#lx", (unsigned long)st);
    if (h) {
        OA oa_if; init_oa(&oa_if, &us_ep, OBJ_OPENIF_, NULL, NULL);
        HANDLE h2 = NULL;
        CHECK(pCreateEP(&h2, DELETE, &oa_if) == ST_ACCESS_DENIED && !h2,
              "NtCreateEventPair(OBJ_OPENIF, DELETE) should fail DACL");
        st = pCreateEP(&h2, MAXIMUM_ALLOWED, &oa_if);
        CHECK(st == ST_OBJECT_NAME_EXISTS && h2 != NULL, "NtCreateEventPair(OBJ_OPENIF, MAX) st=%#lx", (unsigned long)st);
        if (h2) {
            ACCESS_MASK ga = get_granted_access(h2);
            CHECK((ga & SYNCHRONIZE) != 0 && (ga & DELETE) == 0, "EventPair OBJ_OPENIF MAX ga=%#lx", (unsigned long)ga);
            CloseHandle(h2);
        }
        if (set_priv(L"SeSecurityPrivilege", TRUE)) {
            HANDLE h3 = NULL;
            st = pOpenEP(&h3, ACCESS_SYSTEM_SECURITY | SYNCHRONIZE, &oa_if);
            CHECK(st == ST_OK && h3 != NULL && (get_granted_access(h3) & ACCESS_SYSTEM_SECURITY) != 0,
                  "NtOpenEventPair(ACCESS_SYSTEM_SECURITY) st=%#lx ga=%#lx", (unsigned long)st, h3 ? (unsigned long)get_granted_access(h3) : 0ul);
            if (h3) CloseHandle(h3);
            set_priv(L"SeSecurityPrivilege", FALSE);
        }
        CloseHandle(h);
    }
    LocalFree(ep_sd);

    /* DebugObject: ACCESS_SYSTEM_SECURITY gated + SD capture + OBJ_OPENIF DACL */
    init_oa(&oa, NULL, 0, NULL, NULL);
    h = NULL;
    CHECK(pCreateDbg(&h, ACCESS_SYSTEM_SECURITY | 0x0001u, &oa, 0) == ST_PRIVILEGE_NOT_HELD && !h,
          "NtCreateDebugObject(ACCESS_SYSTEM_SECURITY) without priv");

    WCHAR dbg_name[64];
    _snwprintf(dbg_name, 64, L"\\BaseNamedObjects\\W1381_DBG_%lu", (unsigned long)GetCurrentProcessId());
    USTR us_dbg; init_ustr(&us_dbg, dbg_name);
    PSECURITY_DESCRIPTOR dbg_sd = make_sd_with_mask(0x00020001u /* READ_CONTROL | DEBUG_READ_EVENT */);
    init_oa(&oa, &us_dbg, 0, NULL, dbg_sd);
    st = pCreateDbg(&h, 0x001F000Fu, &oa, 0);
    CHECK(st == ST_OK && h != NULL, "NtCreateDebugObject named st=%#lx", (unsigned long)st);
    if (h) {
        OA oa_if; init_oa(&oa_if, &us_dbg, OBJ_OPENIF_, NULL, NULL);
        HANDLE h2 = NULL;
        CHECK(pCreateDbg(&h2, 0x0002u /* DEBUG_PROCESS_ASSIGN */, &oa_if, 0) == ST_ACCESS_DENIED && !h2,
              "NtCreateDebugObject(OBJ_OPENIF, DEBUG_PROCESS_ASSIGN) should fail DACL");
        st = pCreateDbg(&h2, MAXIMUM_ALLOWED, &oa_if, 0);
        CHECK(st == ST_OBJECT_NAME_EXISTS && h2 != NULL, "NtCreateDebugObject(OBJ_OPENIF, MAX) st=%#lx", (unsigned long)st);
        if (h2) {
            ACCESS_MASK ga = get_granted_access(h2);
            CHECK((ga & 0x0001u) != 0 && (ga & 0x0002u) == 0, "DebugObject OBJ_OPENIF MAX ga=%#lx", (unsigned long)ga);
            CloseHandle(h2);
        }
        CloseHandle(h);
    }
    LocalFree(dbg_sd);
}

/* Item 10: ACCESS_SYSTEM_SECURITY gating/preservation & NtCreateTimer2 NoOpenIfGuard & pure-SACL token dup */
static void test_item10_sacl_and_timer2(void)
{
    fn_NtCreateDirectoryObject pDir = (fn_NtCreateDirectoryObject)GetProcAddress(g_ntdll, "NtCreateDirectoryObject");
    fn_NtCreateSymbolicLinkObject pSym = (fn_NtCreateSymbolicLinkObject)GetProcAddress(g_ntdll, "NtCreateSymbolicLinkObject");
    fn_NtCreateKeyedEvent pKE = (fn_NtCreateKeyedEvent)GetProcAddress(g_ntdll, "NtCreateKeyedEvent");
    fn_NtCreateTimer2 pT2 = (fn_NtCreateTimer2)GetProcAddress(g_ntdll, "NtCreateTimer2");
    fn_NtCreateCpuPartition pCpuC = (fn_NtCreateCpuPartition)GetProcAddress(g_ntdll, "NtCreateCpuPartition");
    fn_NtOpenCpuPartition pCpuO = (fn_NtOpenCpuPartition)GetProcAddress(g_ntdll, "NtOpenCpuPartition");
    fn_NtOpenSection pOpenSec = (fn_NtOpenSection)GetProcAddress(g_ntdll, "NtOpenSection");
    fn_NtCreateLowBoxToken pLowBox = (fn_NtCreateLowBoxToken)GetProcAddress(g_ntdll, "NtCreateLowBoxToken");

    set_priv(L"SeSecurityPrivilege", FALSE);
    OA oa;
    init_oa(&oa, NULL, 0, NULL, NULL);
    HANDLE h = NULL;
    if (pDir) CHECK(pDir(&h, ACCESS_SYSTEM_SECURITY | 1, &oa) == ST_PRIVILEGE_NOT_HELD && !h, "NtCreateDirectoryObject ungated");
    if (pSym) {
        USTR tgt; init_ustr(&tgt, L"\\BaseNamedObjects");
        CHECK(pSym(&h, ACCESS_SYSTEM_SECURITY | 1, &oa, &tgt) == ST_PRIVILEGE_NOT_HELD && !h, "NtCreateSymbolicLinkObject ungated");
    }
    if (pKE) CHECK(pKE(&h, ACCESS_SYSTEM_SECURITY | 1, &oa, 0) == ST_PRIVILEGE_NOT_HELD && !h, "NtCreateKeyedEvent ungated");
    if (pT2) {
        CHECK(pT2(&h, NULL, &oa, 0, ACCESS_SYSTEM_SECURITY | 1) == ST_PRIVILEGE_NOT_HELD && !h, "NtCreateTimer2 ungated");
        /* NoOpenIfGuard on NtCreateTimer2 */
        WCHAR t2n[64];
        _snwprintf(t2n, 64, L"\\BaseNamedObjects\\W1381_T2_%lu", (unsigned long)GetCurrentProcessId());
        USTR ust2; init_ustr(&ust2, t2n);
        OA oat2; init_oa(&oat2, &ust2, 0, NULL, NULL);
        HANDLE ht1 = NULL, ht2 = NULL;
        CHECK(pT2(&ht1, NULL, &oat2, 0, TIMER_ALL_ACCESS) == ST_OK && ht1 != NULL, "NtCreateTimer2 first create");
        if (ht1) {
            NTSTATUS cst = pT2(&ht2, NULL, &oat2, 0, TIMER_ALL_ACCESS);
            CHECK(cst == ST_OBJECT_NAME_COLLISION && !ht2, "NtCreateTimer2 without OBJ_OPENIF st=%#lx", (unsigned long)cst);
            CloseHandle(ht1);
        }
    }
    if (pCpuC) CHECK(pCpuC(&h, ACCESS_SYSTEM_SECURITY | 1, &oa, 0) == ST_PRIVILEGE_NOT_HELD && !h, "NtCreateCpuPartition ungated");

    /* DuplicateTokenEx ungated ACCESS_SYSTEM_SECURITY */
    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok), "OpenProcessToken");
    if (ptok) {
        HANDLE dup = NULL;
        SetLastError(0);
        CHECK(!DuplicateTokenEx(ptok, ACCESS_SYSTEM_SECURITY, NULL, SecurityImpersonation, TokenImpersonation, &dup) &&
              GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "DuplicateTokenEx(ACCESS_SYSTEM_SECURITY) without priv err=%lu", (unsigned long)GetLastError());
        CloseHandle(ptok);
    }

    /* ReOpenFile ungated ACCESS_SYSTEM_SECURITY */
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"w81", 0, tmpfile);
    HANDLE hf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp failed");
    if (hf != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        HANDLE hr = ReOpenFile(hf, ACCESS_SYSTEM_SECURITY | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
        CHECK(hr == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "ReOpenFile(ACCESS_SYSTEM_SECURITY) without priv h=%p err=%lu", hr, (unsigned long)GetLastError());
    }

    /* KnownDlls NtOpenSection without priv */
    if (pOpenSec) {
        USTR kdn; init_ustr(&kdn, L"\\KnownDlls\\ntdll.dll");
        OA oak; init_oa(&oak, &kdn, OBJ_CASE_INSENSITIVE_, NULL, NULL);
        HANDLE hs = NULL;
        CHECK(pOpenSec(&hs, ACCESS_SYSTEM_SECURITY | SECTION_QUERY, &oak) == ST_PRIVILEGE_NOT_HELD && !hs,
              "NtOpenSection(KnownDlls, ACCESS_SYSTEM_SECURITY) without priv");
    }

    /* Now enable SeSecurityPrivilege and verify preservation across all of them! */
    if (set_priv(L"SeSecurityPrivilege", TRUE)) {
        if (pOpenSec) {
            USTR kdn; init_ustr(&kdn, L"\\KnownDlls\\ntdll.dll");
            OA oak; init_oa(&oak, &kdn, OBJ_CASE_INSENSITIVE_, NULL, NULL);
            HANDLE hs = NULL;
            NTSTATUS st = pOpenSec(&hs, ACCESS_SYSTEM_SECURITY | SECTION_QUERY, &oak);
            CHECK(st == ST_OK && hs != NULL && (get_granted_access(hs) & ACCESS_SYSTEM_SECURITY) != 0,
                  "NtOpenSection(KnownDlls, ACCESS_SYSTEM_SECURITY) with priv st=%#lx ga=%#lx",
                  (unsigned long)st, hs ? (unsigned long)get_granted_access(hs) : 0ul);
            if (hs) CloseHandle(hs);
        }
        if (pCpuC && pCpuO) {
            WCHAR cpn[64];
            _snwprintf(cpn, 64, L"\\W1381_CPUP_%lu", (unsigned long)GetCurrentProcessId());
            USTR uscp; init_ustr(&uscp, cpn);
            OA oacp; init_oa(&oacp, &uscp, 0, NULL, NULL);
            HANDLE hc1 = NULL, hc2 = NULL;
            NTSTATUS st = pCpuC(&hc1, ACCESS_SYSTEM_SECURITY | 1, &oacp, 0);
            CHECK(st == ST_OK && hc1 != NULL && (get_granted_access(hc1) & ACCESS_SYSTEM_SECURITY) != 0,
                  "NtCreateCpuPartition with priv st=%#lx ga=%#lx", (unsigned long)st, hc1 ? (unsigned long)get_granted_access(hc1) : 0ul);
            if (hc1) {
                st = pCpuO(&hc2, ACCESS_SYSTEM_SECURITY | 1, &oacp);
                CHECK(st == ST_OK && hc2 != NULL && (get_granted_access(hc2) & ACCESS_SYSTEM_SECURITY) != 0,
                      "NtOpenCpuPartition with priv st=%#lx ga=%#lx", (unsigned long)st, hc2 ? (unsigned long)get_granted_access(hc2) : 0ul);
                if (hc2) CloseHandle(hc2);
                CloseHandle(hc1);
            }
        }
        /* Registry create/open with ACCESS_SYSTEM_SECURITY must preserve it */
        HKEY hk = NULL;
        WCHAR subk[64];
        _snwprintf(subk, 64, L"Software\\TitaniaW1381_%lu", (unsigned long)GetCurrentProcessId());
        LONG rr = RegCreateKeyExW(HKEY_CURRENT_USER, subk, 0, NULL, REG_OPTION_VOLATILE,
                                  KEY_READ | ACCESS_SYSTEM_SECURITY, NULL, &hk, NULL);
        CHECK(rr == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW(ACCESS_SYSTEM_SECURITY) err=%ld", (long)rr);
        if (hk) {
            PSECURITY_DESCRIPTOR ksd = NULL;
            DWORD sr = GetSecurityInfo(hk, SE_REGISTRY_KEY, SACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &ksd);
            CHECK(sr == ERROR_SUCCESS, "GetSecurityInfo(hKey, SACL) failed err=%lu", (unsigned long)sr);
            if (ksd) LocalFree(ksd);
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, subk);
        }
        /* ReOpenFile with ACCESS_SYSTEM_SECURITY must preserve it */
        if (hf != INVALID_HANDLE_VALUE) {
            HANDLE hr = ReOpenFile(hf, ACCESS_SYSTEM_SECURITY | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
            CHECK(hr != INVALID_HANDLE_VALUE && (get_granted_access(hr) & ACCESS_SYSTEM_SECURITY) != 0,
                  "ReOpenFile(ACCESS_SYSTEM_SECURITY) with priv h=%p ga=%#lx",
                  hr, hr != INVALID_HANDLE_VALUE ? (unsigned long)get_granted_access(hr) : 0ul);
            if (hr != INVALID_HANDLE_VALUE) CloseHandle(hr);
        }
        /* Pure-SACL + TOKEN_DUPLICATE token duplicated with access=0 must NOT escalate to TOKEN_ALL_ACCESS */
        HANDLE t_src = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | ACCESS_SYSTEM_SECURITY, &t_src),
              "OpenProcessToken(DUP|SACL) failed");
        if (t_src) {
            HANDLE t_dup = NULL;
            CHECK(DuplicateTokenEx(t_src, 0, NULL, SecurityImpersonation, TokenImpersonation, &t_dup) && t_dup,
                  "DuplicateTokenEx(access=0) failed err=%lu", (unsigned long)GetLastError());
            if (t_dup) {
                ACCESS_MASK ga = get_granted_access(t_dup);
                CHECK((ga & ACCESS_SYSTEM_SECURITY) != 0 && (ga & TOKEN_ADJUST_PRIVILEGES) == 0,
                      "DuplicateTokenEx(access=0) escalated! ga=%#lx", (unsigned long)ga);
                CloseHandle(t_dup);
            }
            if (pLowBox) {
                BYTE wsid[SECURITY_MAX_SID_SIZE]; DWORD wsz = sizeof wsid;
                CreateWellKnownSid(WinWorldSid, NULL, wsid, &wsz);
                HANDLE t_lb = NULL;
                NTSTATUS lbst = pLowBox(&t_lb, t_src, 0, NULL, wsid, 0, NULL, 0, NULL);
                CHECK(lbst == ST_OK && t_lb != NULL, "NtCreateLowBoxToken(access=0) st=%#lx", (unsigned long)lbst);
                if (t_lb) {
                    ACCESS_MASK ga = get_granted_access(t_lb);
                    CHECK((ga & ACCESS_SYSTEM_SECURITY) != 0 && (ga & TOKEN_ADJUST_PRIVILEGES) == 0,
                          "NtCreateLowBoxToken(access=0) escalated! ga=%#lx", (unsigned long)ga);
                    CloseHandle(t_lb);
                }
            }
            CloseHandle(t_src);
        }
        set_priv(L"SeSecurityPrivilege", FALSE);
    }

    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    DeleteFileW(tmpfile);
}

/* Item 11: LABEL_SECURITY_INFORMATION (0x10) across PrivateObjectSecurity, RtlQuery/SetSecurityObjectEx, Services, LSA, SAM */
static void test_item11_label_sec_info(void)
{
    fn_RtlQuerySecurityObject pRtlQ = (fn_RtlQuerySecurityObject)GetProcAddress(g_ntdll, "RtlQuerySecurityObject");
    fn_RtlSetSecurityObjectEx pRtlS = (fn_RtlSetSecurityObjectEx)GetProcAddress(g_ntdll, "RtlSetSecurityObjectEx");

    PSECURITY_DESCRIPTOR sd_both = make_sd_audit_and_label(L"LW"); /* audit ACE + Low label (4096) */
    PSECURITY_DESCRIPTOR sd_med = make_sd_audit_and_label(L"ME");  /* Medium label (8192) */
    CHECK(sd_both && sd_med, "make_sd_audit_and_label failed");
    if (!sd_both || !sd_med) return;

    /* 11a: GetPrivateObjectSecurity / SetPrivateObjectSecurity */
    BYTE buf[512]; DWORD need = 0;
    CHECK(GetPrivateObjectSecurity(sd_both, LABEL_SECURITY_INFORMATION, buf, sizeof buf, &need),
          "GetPrivateObjectSecurity(LABEL) failed err=%lu", (unsigned long)GetLastError());
    int ac = 0, lc = 0; DWORD rid = 0;
    count_sacl_aces(buf, &ac, &lc, &rid);
    CHECK(ac == 0 && lc == 1 && rid == 4096, "GetPrivateObjectSecurity(LABEL): audit=%d label=%d rid=%lu", ac, lc, (unsigned long)rid);

    GENERIC_MAPPING gm = { 0x20001, 0x20002, 0x20004, 0xF0007 };
    set_priv(L"SeSecurityPrivilege", TRUE);
    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &ptok) && ptok, "OpenProcessToken for CreatePrivateObjectSecurity");
    PSECURITY_DESCRIPTOR priv_obj = NULL;
    CHECK(ptok && CreatePrivateObjectSecurity(NULL, sd_both, &priv_obj, FALSE, ptok, &gm) && priv_obj,
          "CreatePrivateObjectSecurity failed err=%lu", (unsigned long)GetLastError());
    PSECURITY_DESCRIPTOR robj = NULL;
    CHECK(ptok && CreatePrivateObjectSecurity(NULL, sd_both, &robj, FALSE, ptok, &gm) && robj,
          "CreatePrivateObjectSecurity for RtlSet err=%lu", (unsigned long)GetLastError());
    set_priv(L"SeSecurityPrivilege", FALSE);

    if (priv_obj) {
        CHECK(SetPrivateObjectSecurity(LABEL_SECURITY_INFORMATION, sd_med, &priv_obj, &gm, ptok),
              "SetPrivateObjectSecurity(LABEL) failed err=%lu", (unsigned long)GetLastError());
        count_sacl_aces(priv_obj, &ac, &lc, &rid);
        CHECK(ac == 1 && lc == 1 && rid == 8192,
              "SetPrivateObjectSecurity(LABEL) corrupted audit ACE! audit=%d label=%d rid=%lu", ac, lc, (unsigned long)rid);
        DestroyPrivateObjectSecurity(&priv_obj);
    }

    /* 11b: RtlQuerySecurityObject / RtlSetSecurityObjectEx */
    if (pRtlQ && pRtlS) {
        ULONG rneed = 0;
        memset(buf, 0, sizeof buf);
        NTSTATUS st = pRtlQ(sd_both, LABEL_SECURITY_INFORMATION, buf, sizeof buf, &rneed);
        CHECK(st == ST_OK, "RtlQuerySecurityObject(LABEL) st=%#lx", (unsigned long)st);
        count_sacl_aces(buf, &ac, &lc, &rid);
        CHECK(ac == 0 && lc == 1 && rid == 4096,
              "RtlQuerySecurityObject(LABEL) leaked audit ACE! audit=%d label=%d rid=%lu", ac, lc, (unsigned long)rid);

        if (robj) {
            st = pRtlS(LABEL_SECURITY_INFORMATION, sd_med, &robj, 0, &gm, ptok);
            CHECK(st == ST_OK, "RtlSetSecurityObjectEx(LABEL) st=%#lx", (unsigned long)st);
            count_sacl_aces(robj, &ac, &lc, &rid);
            CHECK(ac == 1 && lc == 1 && rid == 8192,
                  "RtlSetSecurityObjectEx(LABEL) corrupted audit ACE! audit=%d label=%d rid=%lu", ac, lc, (unsigned long)rid);
            DestroyPrivateObjectSecurity(&robj);
        }
    } else if (robj) {
        DestroyPrivateObjectSecurity(&robj);
    }
    if (ptok) CloseHandle(ptok);

    /* 11c: Services sd_rights for LABEL_SECURITY_INFORMATION */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE); /* no READ_CONTROL, no WRITE_OWNER */
    if (scm) {
        DWORD sneed = 0;
        SetLastError(0);
        BOOL qok = QueryServiceObjectSecurity(scm, LABEL_SECURITY_INFORMATION, buf, sizeof buf, &sneed);
        CHECK(!qok && GetLastError() == ERROR_ACCESS_DENIED,
              "QueryServiceObjectSecurity(LABEL) without READ_CONTROL ok=%d err=%lu", qok, (unsigned long)GetLastError());
        SetLastError(0);
        BOOL sok = SetServiceObjectSecurity(scm, LABEL_SECURITY_INFORMATION, sd_med);
        CHECK(!sok && GetLastError() == ERROR_ACCESS_DENIED,
              "SetServiceObjectSecurity(LABEL) without WRITE_OWNER ok=%d err=%lu", sok, (unsigned long)GetLastError());
        CloseServiceHandle(scm);
    }

    /* 11d: LSA Query/SetSecurityObject with LABEL_SECURITY_INFORMATION */
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    typedef struct { ULONG Length; HANDLE RootDirectory; PVOID ObjectName; ULONG Attributes; PVOID SD; PVOID SQOS; } LSA_OA;
    typedef LONG (WINAPI *fn_LsaOpenPolicy)(PVOID, LSA_OA *, ACCESS_MASK, PHANDLE);
    typedef LONG (WINAPI *fn_LsaClose)(HANDLE);
    typedef LONG (WINAPI *fn_LsaFreeMemory)(PVOID);
    typedef LONG (WINAPI *fn_LsaQuerySecurityObject)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR *);
    typedef LONG (WINAPI *fn_LsaSetSecurityObject)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
    fn_LsaOpenPolicy pLsaOpen = (fn_LsaOpenPolicy)GetProcAddress(adv, "LsaOpenPolicy");
    fn_LsaClose pLsaClose = (fn_LsaClose)GetProcAddress(adv, "LsaClose");
    fn_LsaFreeMemory pLsaFree = (fn_LsaFreeMemory)GetProcAddress(adv, "LsaFreeMemory");
    fn_LsaQuerySecurityObject pLsaQ = (fn_LsaQuerySecurityObject)GetProcAddress(adv, "LsaQuerySecurityObject");
    fn_LsaSetSecurityObject pLsaS = (fn_LsaSetSecurityObject)GetProcAddress(adv, "LsaSetSecurityObject");
    if (pLsaOpen && pLsaClose && pLsaFree && pLsaQ && pLsaS) {
        LSA_OA loa; memset(&loa, 0, sizeof loa); loa.Length = sizeof loa;
        HANDLE pol_ro = NULL;
        /* Open without READ_CONTROL or WRITE_OWNER (POLICY_VIEW_LOCAL_INFORMATION = 1) */
        if (pLsaOpen(NULL, &loa, 1, &pol_ro) == 0 && pol_ro) {
            PSECURITY_DESCRIPTOR lsd = NULL;
            CHECK(pLsaQ(pol_ro, LABEL_SECURITY_INFORMATION, &lsd) == ST_ACCESS_DENIED,
                  "LsaQuerySecurityObject(LABEL) without READ_CONTROL should deny");
            CHECK(pLsaS(pol_ro, LABEL_SECURITY_INFORMATION, sd_med) == ST_ACCESS_DENIED,
                  "LsaSetSecurityObject(LABEL) without WRITE_OWNER should deny");
            pLsaClose(pol_ro);
        }
        HANDLE pol = NULL;
        if (pLsaOpen(NULL, &loa, READ_CONTROL | WRITE_OWNER | ACCESS_SYSTEM_SECURITY, &pol) == 0 && pol) {
            CHECK(pLsaS(pol, SACL_SECURITY_INFORMATION, sd_both) == 0, "LsaSetSecurityObject(SACL)");
            CHECK(pLsaS(pol, LABEL_SECURITY_INFORMATION, sd_med) == 0, "LsaSetSecurityObject(LABEL)");
            PSECURITY_DESCRIPTOR out_sacl = NULL, out_lbl = NULL;
            CHECK(pLsaQ(pol, SACL_SECURITY_INFORMATION, &out_sacl) == 0 && out_sacl, "LsaQuerySecurityObject(SACL)");
            if (out_sacl) {
                count_sacl_aces(out_sacl, &ac, &lc, &rid);
                CHECK(ac == 1 && lc == 1 && rid == 8192,
                      "LsaSetSecurityObject(LABEL) audit=%d label=%d rid=%lu", ac, lc, (unsigned long)rid);
                pLsaFree(out_sacl);
            }
            CHECK(pLsaQ(pol, LABEL_SECURITY_INFORMATION, &out_lbl) == 0 && out_lbl, "LsaQuerySecurityObject(LABEL)");
            if (out_lbl) {
                count_sacl_aces(out_lbl, &ac, &lc, &rid);
                CHECK(ac == 0 && lc == 1 && rid == 8192,
                      "LsaQuerySecurityObject(LABEL) audit=%d label=%d rid=%lu", ac, lc, (unsigned long)rid);
                pLsaFree(out_lbl);
            }
            pLsaClose(pol);
        }
    }

    /* 11e: SAM Query/SetSecurityObject with LABEL_SECURITY_INFORMATION */
    HMODULE sam = LoadLibraryA("samlib.dll");
    if (sam) {
        typedef NTSTATUS (WINAPI *fn_SamConnect)(PVOID, PHANDLE, ACCESS_MASK, PVOID);
        typedef NTSTATUS (WINAPI *fn_SamCloseHandle)(HANDLE);
        typedef NTSTATUS (WINAPI *fn_SamFreeMemory)(PVOID);
        typedef NTSTATUS (WINAPI *fn_SamQuerySecurityObject)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR *);
        typedef NTSTATUS (WINAPI *fn_SamSetSecurityObject)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
        fn_SamConnect pSamConn = (fn_SamConnect)GetProcAddress(sam, "SamConnect");
        fn_SamCloseHandle pSamClose = (fn_SamCloseHandle)GetProcAddress(sam, "SamCloseHandle");
        fn_SamFreeMemory pSamFree = (fn_SamFreeMemory)GetProcAddress(sam, "SamFreeMemory");
        fn_SamQuerySecurityObject pSamQ = (fn_SamQuerySecurityObject)GetProcAddress(sam, "SamQuerySecurityObject");
        fn_SamSetSecurityObject pSamS = (fn_SamSetSecurityObject)GetProcAddress(sam, "SamSetSecurityObject");
        if (pSamConn && pSamClose && pSamFree && pSamQ && pSamS) {
            HANDLE sh = NULL;
            if (pSamConn(NULL, &sh, MAXIMUM_ALLOWED, NULL) == ST_OK && sh) {
                CHECK(pSamS(sh, SACL_SECURITY_INFORMATION, sd_both) == ST_OK, "SamSetSecurityObject(SACL)");
                CHECK(pSamS(sh, LABEL_SECURITY_INFORMATION, sd_med) == ST_OK, "SamSetSecurityObject(LABEL)");
                PSECURITY_DESCRIPTOR s_all = NULL, s_lbl = NULL;
                CHECK(pSamQ(sh, SACL_SECURITY_INFORMATION, &s_all) == ST_OK && s_all, "SamQuerySecurityObject(SACL)");
                if (s_all) {
                    count_sacl_aces(s_all, &ac, &lc, &rid);
                    CHECK(ac == 1 && lc == 1 && rid == 8192, "SamSet(LABEL) audit=%d label=%d rid=%lu", ac, lc, (unsigned long)rid);
                    pSamFree(s_all);
                }
                CHECK(pSamQ(sh, LABEL_SECURITY_INFORMATION, &s_lbl) == ST_OK && s_lbl, "SamQuerySecurityObject(LABEL)");
                if (s_lbl) {
                    count_sacl_aces(s_lbl, &ac, &lc, &rid);
                    CHECK(ac == 0 && lc == 1 && rid == 8192, "SamQuery(LABEL) audit=%d label=%d rid=%lu", ac, lc, (unsigned long)rid);
                    pSamFree(s_lbl);
                }
                pSamClose(sh);
            }
        }
    }

    LocalFree(sd_both);
    LocalFree(sd_med);
}

/* Item 12: file_reparse per-handle access check (DeviceIoControl & NtFsControlFile) */
static void test_item12_reparse_handle_access(void)
{
    fn_NtFsControlFile pFsCtl = (fn_NtFsControlFile)GetProcAddress(g_ntdll, "NtFsControlFile");
    WCHAR tmpdir[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    _snwprintf(dir, MAX_PATH, L"%lsw1381_rep_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    HANDLE h_rw = CreateFileW(dir, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                              OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(h_rw != INVALID_HANDLE_VALUE, "CreateFileW dir failed err=%lu", (unsigned long)GetLastError());
    if (h_rw != INVALID_HANDLE_VALUE) {
        HANDLE h_ro = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), h_rw, GetCurrentProcess(), &h_ro, FILE_READ_ATTRIBUTES, FALSE, 0),
              "DuplicateHandle(FILE_READ_ATTRIBUTES) failed");
        if (h_ro) {
            /* Custom (non-MS) 24-byte REPARSE_GUID_DATA_BUFFER header */
            BYTE rbuf[24];
            memset(rbuf, 0, sizeof rbuf);
            DWORD tag = 0x10001234u; /* non-MS + IO_REPARSE_TAG_DIRECTORY */
            memcpy(rbuf, &tag, 4);
            DWORD bytes = 0;
            SetLastError(0);
            BOOL ok = DeviceIoControl(h_ro, FSCTL_SET_REPARSE_POINT, rbuf, sizeof rbuf, NULL, 0, &bytes, NULL);
            CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
                  "DeviceIoControl(FSCTL_SET_REPARSE_POINT) on read-only dup ok=%d err=%lu", ok, (unsigned long)GetLastError());

            if (pFsCtl) {
                IOSB iosb = { {0}, 0 };
                NTSTATUS st = pFsCtl(h_ro, NULL, NULL, NULL, &iosb, FSCTL_SET_REPARSE_POINT, rbuf, sizeof rbuf, NULL, 0);
                CHECK(st == ST_ACCESS_DENIED, "NtFsControlFile(FSCTL_SET_REPARSE_POINT) on read-only dup st=%#lx", (unsigned long)st);
            }
            CloseHandle(h_ro);
        }
        CloseHandle(h_rw);
    }
    RemoveDirectoryW(dir);
}

/* Item 13: Reject (HANDLE)-2 in non-thread APIs */
static void test_item13_pseudo_minus2_reject(void)
{
    HANDLE h2 = (HANDLE)(INT_PTR)-2;
    DWORD out_len = 0;
    SetLastError(0);
    CHECK(!DeviceIoControl(h2, 0x000900A8u, NULL, 0, NULL, 0, &out_len, NULL) && GetLastError() == ERROR_INVALID_HANDLE,
          "DeviceIoControl(-2) err=%lu", (unsigned long)GetLastError());

    BOOL on = FALSE;
    SetLastError(0);
    CHECK(!GetDevicePowerState(h2, &on) && GetLastError() == ERROR_INVALID_HANDLE,
          "GetDevicePowerState(-2) err=%lu", (unsigned long)GetLastError());

    typedef BOOL (WINAPI *fn_ReqWake)(HANDLE);
    fn_ReqWake pReqWake = (fn_ReqWake)GetProcAddress(GetModuleHandleA("kernel32.dll"), "RequestDeviceWakeup");
    if (pReqWake) {
        SetLastError(0);
        CHECK(!pReqWake(h2) && GetLastError() == ERROR_INVALID_HANDLE,
              "RequestDeviceWakeup(-2) err=%lu", (unsigned long)GetLastError());
    }

    fn_NtCreateMailslotFile pMS = (fn_NtCreateMailslotFile)GetProcAddress(g_ntdll, "NtCreateMailslotFile");
    if (pMS) {
        USTR us; init_ustr(&us, L"slot");
        OA oa; init_oa(&oa, &us, 0, h2, NULL);
        IOSB iosb = { {0}, 0 };
        HANDLE hm = NULL;
        NTSTATUS st = pMS(&hm, GENERIC_READ, &oa, &iosb, 0, 0, 0, NULL);
        CHECK(st == ST_OBJECT_TYPE_MISMATCH && !hm, "NtCreateMailslotFile(RootDirectory=-2) st=%#lx", (unsigned long)st);
    }

    HMODULE vd = LoadLibraryA("virtdisk.dll");
    if (vd) {
        typedef DWORD (WINAPI *fn_GSDI)(HANDLE, ULONG, ULONG, PVOID, PULONG);
        fn_GSDI pGSDI = (fn_GSDI)GetProcAddress(vd, "GetStorageDependencyInformation");
        if (pGSDI) {
            DWORD buf[8] = { 1, 0 };
            ULONG used = 0;
            DWORD r = pGSDI(h2, 0, sizeof buf, buf, &used);
            CHECK(r == ERROR_INVALID_HANDLE, "GetStorageDependencyInformation(-2) = %lu", (unsigned long)r);
        }
    }

    HMODULE wof = LoadLibraryA("wofutil.dll");
    if (wof) {
        typedef HRESULT (WINAPI *fn_WofVer)(HANDLE, ULONG, PULONG);
        fn_WofVer pWV = (fn_WofVer)GetProcAddress(wof, "WofGetDriverVersion");
        if (pWV) {
            ULONG ver = 0;
            HRESULT hr = pWV(h2, 1, &ver);
            CHECK(hr == (HRESULT)0x80070006u, "WofGetDriverVersion(-2) hr=%#lx", (unsigned long)hr);
        }
    }

    HMODULE cld = LoadLibraryA("cldapi.dll");
    if (cld) {
        typedef HRESULT (WINAPI *fn_CfGet)(HANDLE, DWORD, PVOID, DWORD, PDWORD);
        fn_CfGet pCf = (fn_CfGet)GetProcAddress(cld, "CfGetPlaceholderInfo");
        if (pCf) {
            BYTE b[32]; DWORD ret = 0;
            HRESULT hr = pCf(h2, 0, b, sizeof b, &ret);
            CHECK(hr == (HRESULT)0x80070006u, "CfGetPlaceholderInfo(-2) hr=%#lx", (unsigned long)hr);
        }
    }

    HMODULE cfg = LoadLibraryA("cfgmgr32.dll");
    if (cfg) {
        typedef struct {
            DWORD cbSize;
            DWORD Flags;
            DWORD FilterType;
            DWORD Reserved;
            union {
                struct { GUID ClassGuid; } DeviceInterface;
                struct { HANDLE hTarget; } DeviceHandle;
                struct { WCHAR InstanceId[200]; } DeviceInstance;
            } u;
        } CM_FILTER_;
        typedef DWORD (WINAPI *fn_CMReg)(CM_FILTER_ *, PVOID, PVOID, PHANDLE);
        fn_CMReg pCM = (fn_CMReg)GetProcAddress(cfg, "CM_Register_Notification");
        if (pCM) {
            CM_FILTER_ f; memset(&f, 0, sizeof f);
            f.cbSize = sizeof f;
            f.FilterType = 1; /* CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE */
            f.u.DeviceHandle.hTarget = h2;
            HANDLE nh = NULL;
            DWORD cr = pCM(&f, NULL, (PVOID)(ULONG_PTR)test_item13_pseudo_minus2_reject, &nh);
            CHECK(cr == 0x1F /* CR_INVALID_DATA */ && !nh, "CM_Register_Notification(hTarget=-2) cr=%#lx", (unsigned long)cr);
        }
    }
}

/* Item 17: GetModuleHandleW/A live PEB read + probe safety */
static void test_item17_gmh_peb(void)
{
    HMODULE real_base = GetModuleHandleW(NULL);
    CHECK(real_base != NULL && real_base == GetModuleHandleA(NULL), "GetModuleHandleW/A(NULL) mismatch");
#ifdef _WIN64
    BYTE *teb = (BYTE *)NtCurrentTeb();
    BYTE **peb_slot = (BYTE **)(teb + 0x60);
    BYTE *orig_peb = *peb_slot;
    HMODULE *img_slot = (HMODULE *)(orig_peb + 0x10);
#else
    BYTE *teb = (BYTE *)NtCurrentTeb();
    BYTE **peb_slot = (BYTE **)(teb + 0x30);
    BYTE *orig_peb = *peb_slot;
    HMODULE *img_slot = (HMODULE *)(orig_peb + 0x08);
#endif
    /* Canary in PEB->ImageBaseAddress is reflected live */
    HMODULE canary = (HMODULE)(ULONG_PTR)0x12340000u;
    *img_slot = canary;
    HMODULE gw = GetModuleHandleW(NULL);
    HMODULE ga = GetModuleHandleA(NULL);
    *img_slot = real_base;
    CHECK(gw == canary && ga == canary, "GetModuleHandleW/A(NULL) did not read live PEB->ImageBaseAddress");

    /* Unmapped PEB pointer must not crash (falls back cleanly to main module base) */
    *peb_slot = (BYTE *)(ULONG_PTR)0x1000u;
    HMODULE safe_w = GetModuleHandleW(NULL);
    HMODULE safe_a = GetModuleHandleA(NULL);
    *peb_slot = orig_peb;
    CHECK(safe_w == real_base && safe_a == real_base, "GetModuleHandleW/A(NULL) with bad PEB failed fallback");
}

/* Item 18: \Device\DeviceApi\CMApi handle access tracking */
static void test_item18_cmapi_access(void)
{
    fn_NtCreateFile pCreateFile = (fn_NtCreateFile)GetProcAddress(g_ntdll, "NtCreateFile");
    if (!pCreateFile) return;
    USTR us; init_ustr(&us, L"\\Device\\DeviceApi\\CMApi");
    OA oa; init_oa(&oa, &us, OBJ_CASE_INSENSITIVE_, NULL, NULL);
    IOSB iosb = { {0}, 0 };
    HANDLE h = NULL;
    NTSTATUS st = pCreateFile(&h, FILE_READ_ATTRIBUTES, &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1, 0, NULL, 0);
    CHECK(st == ST_OK && h != NULL, "NtCreateFile(CMApi) st=%#lx", (unsigned long)st);
    if (h) {
        ACCESS_MASK ga = get_granted_access(h);
        CHECK(ga == FILE_READ_ATTRIBUTES, "CMApi GrantedAccess=%#lx expected %#lx", (unsigned long)ga, (unsigned long)FILE_READ_ATTRIBUTES);
        CloseHandle(h);
    }
}

int main(void)
{
    g_ntdll = GetModuleHandleA("ntdll.dll");
    pNtQueryObject = (fn_NtQueryObject)GetProcAddress(g_ntdll, "NtQueryObject");
    CHECK(g_ntdll && pNtQueryObject, "ntdll/NtQueryObject missing");

    test_item1_security_objects_pseudo();
    test_item2_private_namespace();
    test_item3_mailslot_barrier();
    test_item4_afd_thread_exit();
    test_item6_env_probes();
    test_item7_console_font_probe();
    test_item8_proc_thread_access();
    test_item9_eventpair_debugobj();
    test_item10_sacl_and_timer2();
    test_item11_label_sec_info();
    test_item12_reparse_handle_access();
    test_item13_pseudo_minus2_reject();
    test_item17_gmh_peb();
    test_item18_cmapi_access();

    if (g_fail) {
        fprintf(stderr, "WAVE_1381_P4_NT_K32_ENV_EINTR FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("WAVE_1381_P4_NT_K32_ENV_EINTR OK\n");
    return 0;
}
