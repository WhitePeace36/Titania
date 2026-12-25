/*
 * Regression test for Hunt-9 H9H-1 (and RT-9):
 * Eliminates all remaining two-lookup tt_handle_access() ABA & token privilege
 * escalation sites across the runtime.
 *
 * Tests:
 *  1) Token privilege escalation ABA race:
 *     Closing a TOKEN_DUPLICATE-only token handle concurrently with
 *     DuplicateTokenEx(access=0), NtFilterToken, and NtCreateLowBoxToken(access=0)
 *     must NEVER escalate the resulting handle to TOKEN_ALL_ACCESS (or grant
 *     TOKEN_QUERY). Also pins ImpersonateLoggedOnUser (TOKEN_QUERY-only) and
 *     NtImpersonateAnonymousToken (SYNCHRONIZE-only thread) under close race.
 *  2) File append-only ABA race:
 *     Closing a FILE_APPEND_DATA-only file handle concurrently with SetEndOfFile
 *     and ReadFile must NEVER truncate the file or read data.
 *  3) Registry ABA race:
 *     Closing a KEY_QUERY_VALUE-only registry handle concurrently with
 *     RegSetValueExW must NEVER succeed or write the value.
 *  4) SCM / IOCP / NamedPipe / GetSecurityInfo / Dirwatch / WNF access checks
 *     and concurrent CloseHandle ABA races.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <aclapi.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#endif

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
} OBJ_BASIC_INFO_;

typedef NTSTATUS (NTAPI *pNtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *pNtFilterToken)(HANDLE, ULONG, PVOID, PVOID, PVOID, PHANDLE);
typedef NTSTATUS (NTAPI *pNtCreateLowBoxToken)(PHANDLE, HANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PSID, ULONG, PVOID, ULONG, PHANDLE);
typedef NTSTATUS (NTAPI *pNtImpersonateAnonymousToken)(HANDLE);
typedef NTSTATUS (NTAPI *pNtQueryIoCompletion)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *pNtSetWnfProcessNotificationEvent)(HANDLE);

static pNtQueryObject p_NtQueryObject;
static pNtFilterToken p_NtFilterToken;
static pNtCreateLowBoxToken p_NtCreateLowBoxToken;
static pNtImpersonateAnonymousToken p_NtImpersonateAnonymousToken;
static pNtQueryIoCompletion p_NtQueryIoCompletion;
static pNtSetWnfProcessNotificationEvent p_NtSetWnfProcessNotificationEvent;

/* Shared closer thread for tight ABA races (handle + optional SCM flag) */
static volatile LONG g_race_done = 0;
static HANDLE volatile g_race_handle = NULL;
static volatile LONG g_race_kind = 0; /* 0 = CloseHandle, 1 = RegCloseKey, 2 = CloseServiceHandle */
static volatile LONG g_race_seq = 0;

static DWORD WINAPI race_closer_thread(LPVOID arg)
{
    (void)arg;
    LONG last_seq = 0;
    while (!InterlockedCompareExchange(&g_race_done, 0, 0)) {
        LONG seq = InterlockedCompareExchange(&g_race_seq, 0, 0);
        if (seq != last_seq) {
            LONG kind = InterlockedCompareExchange(&g_race_kind, 0, 0);
            HANDLE h = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_race_handle, NULL);
            if (h) {
                if (kind == 1) RegCloseKey((HKEY)h);
                else if (kind == 2) CloseServiceHandle((SC_HANDLE)h);
                else CloseHandle(h);
            }
            last_seq = seq;
        } else {
            YieldProcessor();
        }
    }
    return 0;
}

static void race_arm(HANDLE h, LONG kind)
{
    InterlockedExchange(&g_race_kind, kind);
    InterlockedExchangePointer((PVOID volatile *)&g_race_handle, h);
    InterlockedIncrement(&g_race_seq);
}

static void race_cleanup(LONG kind)
{
    HANDLE rem = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_race_handle, NULL);
    if (rem) {
        if (kind == 1) RegCloseKey((HKEY)rem);
        else if (kind == 2) CloseServiceHandle((SC_HANDLE)rem);
        else CloseHandle(rem);
    }
}

static int token_escalated(HANDLE hDup)
{
    if (p_NtQueryObject) {
        OBJ_BASIC_INFO_ obi;
        memset(&obi, 0, sizeof obi);
        ULONG rlen = 0;
        NTSTATUS st = p_NtQueryObject(hDup, 0 /* ObjectBasicInformation */, &obi, sizeof obi, &rlen);
        if (st == STATUS_SUCCESS && (obi.GrantedAccess & (TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES)))
            return 1;
    }
    BYTE buf[128];
    DWORD need = 0;
    if (GetTokenInformation(hDup, TokenUser, buf, sizeof buf, &need))
        return 1;
    return 0;
}

/* ---- 1. Token privilege escalation & impersonation ABA races ---- */
static void test_token_aba(void)
{
    /* AppContainer package SID: S-1-15-2-1-2-3-4-5-6-7 */
    SID_IDENTIFIER_AUTHORITY app_auth = { { 0, 0, 0, 0, 0, 15 } };
    PSID pkg_sid = NULL;
    CHECK(AllocateAndInitializeSid(&app_auth, 8, 2, 1, 2, 3, 4, 5, 6, 7, &pkg_sid) && pkg_sid,
          "AllocateAndInitializeSid pkg_sid");

    const int ITERS = 3000;
    int dup_esc = 0, flt_esc = 0, lbx_esc = 0, imp_bypass = 0;

    for (int i = 0; i < ITERS; i++) {
        HANDLE hTok = NULL;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &hTok) || !hTok) continue;
        race_arm(hTok, 0);

        HANDLE hDup = NULL;
        int which = i % 3;
        if (which == 0) {
            if (DuplicateTokenEx(hTok, 0, NULL, SecurityImpersonation, TokenImpersonation, &hDup) && hDup) {
                if (token_escalated(hDup)) dup_esc++;
                CloseHandle(hDup);
            }
        } else if (which == 1 && p_NtFilterToken) {
            NTSTATUS st = p_NtFilterToken(hTok, 0, NULL, NULL, NULL, &hDup);
            if (st == STATUS_SUCCESS && hDup) {
                if (token_escalated(hDup)) flt_esc++;
                CloseHandle(hDup);
            }
        } else if (p_NtCreateLowBoxToken && pkg_sid) {
            NTSTATUS st = p_NtCreateLowBoxToken(&hDup, hTok, 0, NULL, pkg_sid, 0, NULL, 0, NULL);
            if (st == STATUS_SUCCESS && hDup) {
                if (token_escalated(hDup)) lbx_esc++;
                CloseHandle(hDup);
            }
        }

        race_cleanup(0);
    }

    /* ImpersonateLoggedOnUser on TOKEN_QUERY-only token (lacks TOKEN_DUPLICATE / TOKEN_IMPERSONATE) */
    for (int i = 0; i < 1500; i++) {
        HANDLE hTok = NULL;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok) || !hTok) continue;
        race_arm(hTok, 0);
        SetLastError(0);
        BOOL ok = ImpersonateLoggedOnUser(hTok);
        DWORD err = GetLastError();
        if (ok) {
            imp_bypass++;
            RevertToSelf();
        } else if (err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_HANDLE) {
            imp_bypass++;
        }
        race_cleanup(0);
    }

    /* NtImpersonateAnonymousToken on SYNCHRONIZE-only thread handle */
    int anon_bypass = 0;
    if (p_NtImpersonateAnonymousToken) {
        for (int i = 0; i < 1500; i++) {
            HANDLE hThr = OpenThread(SYNCHRONIZE, FALSE, GetCurrentThreadId());
            if (!hThr) continue;
            race_arm(hThr, 0);
            NTSTATUS st = p_NtImpersonateAnonymousToken(hThr);
            if (st == STATUS_SUCCESS) {
                anon_bypass++;
                RevertToSelf();
            } else if (st != STATUS_ACCESS_DENIED && st != STATUS_INVALID_HANDLE) {
                anon_bypass++;
            }
            race_cleanup(0);
        }
    }

    if (pkg_sid) FreeSid(pkg_sid);
    CHECK(dup_esc == 0, "DuplicateTokenEx(0) escalated restricted token %d times!", dup_esc);
    CHECK(flt_esc == 0, "NtFilterToken escalated restricted token %d times!", flt_esc);
    CHECK(lbx_esc == 0, "NtCreateLowBoxToken(0) escalated restricted token %d times!", lbx_esc);
    CHECK(imp_bypass == 0, "ImpersonateLoggedOnUser bypassed rights %d times!", imp_bypass);
    CHECK(anon_bypass == 0, "NtImpersonateAnonymousToken bypassed rights %d times!", anon_bypass);
}

/* ---- 2. Append-only file SetEndOfFile & ReadFile ABA race ---- */
static void test_file_aba(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW");
    swprintf(path, MAX_PATH, L"%lsh9_w2a_aba_%lu.dat", tmpdir, (unsigned long)GetCurrentProcessId());

    HANDLE hInit = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hInit != INVALID_HANDLE_VALUE, "CreateFileW init (%lu)", GetLastError());
    if (hInit == INVALID_HANDLE_VALUE) return;
    char seed[64];
    memset(seed, 'A', sizeof seed);
    DWORD wr = 0;
    CHECK(WriteFile(hInit, seed, sizeof seed, &wr, NULL) && wr == sizeof seed, "WriteFile seed");
    CloseHandle(hInit);

    const int ITERS = 2000;
    int eof_bypass = 0, rd_bypass = 0;
    for (int i = 0; i < ITERS; i++) {
        HANDLE h = CreateFileW(path, FILE_APPEND_DATA | SYNCHRONIZE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) continue;
        race_arm(h, 0);

        if ((i & 1) == 0) {
            SetLastError(0);
            BOOL ok = SetEndOfFile(h);
            DWORD err = GetLastError();
            if (ok || (err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_HANDLE))
                eof_bypass++;
        } else {
            char buf[16];
            DWORD got = 0;
            SetLastError(0);
            BOOL ok = ReadFile(h, buf, sizeof buf, &got, NULL);
            DWORD err = GetLastError();
            if (ok || (err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_HANDLE))
                rd_bypass++;
        }

        race_cleanup(0);
    }

    WIN32_FILE_ATTRIBUTE_DATA fad;
    memset(&fad, 0, sizeof fad);
    CHECK(GetFileAttributesExW(path, GetFileExInfoStandard, &fad) && fad.nFileSizeLow == sizeof seed,
          "append-only file size changed: got %lu (want %u)",
          (unsigned long)fad.nFileSizeLow, (unsigned)sizeof seed);
    DeleteFileW(path);

    CHECK(eof_bypass == 0, "SetEndOfFile bypassed append-only rights %d/%d times!", eof_bypass, ITERS / 2);
    CHECK(rd_bypass == 0, "ReadFile bypassed append-only rights %d/%d times!", rd_bypass, ITERS / 2);
}

/* ---- 3. Registry KEY_READ RegSetValueExW ABA race ---- */
static void test_registry_aba(void)
{
    const WCHAR *sub = L"Software\\TitaniaTest_H9W2A_1440";
    HKEY hCreate = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, REG_OPTION_VOLATILE,
                             KEY_ALL_ACCESS, NULL, &hCreate, NULL);
    CHECK(r == ERROR_SUCCESS && hCreate, "RegCreateKeyExW (%ld)", r);
    if (r != ERROR_SUCCESS || !hCreate) return;

    const int ITERS = 2000;
    int reg_bypass = 0;
    DWORD val = 0x12345678u;
    for (int i = 0; i < ITERS; i++) {
        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_QUERY_VALUE, &hk) != ERROR_SUCCESS || !hk)
            continue;
        race_arm((HANDLE)hk, 1);

        LONG sr = RegSetValueExW(hk, L"MustNotWrite", 0, REG_DWORD, (const BYTE *)&val, sizeof val);
        if (sr == ERROR_SUCCESS || (sr != ERROR_ACCESS_DENIED && sr != ERROR_INVALID_HANDLE))
            reg_bypass++;

        race_cleanup(1);
    }

    DWORD qtype = 0, qsize = 0;
    LONG qr = RegQueryValueExW(hCreate, L"MustNotWrite", NULL, &qtype, NULL, &qsize);
    CHECK(qr == ERROR_FILE_NOT_FOUND, "MustNotWrite value leaked into key (qr=%ld)", qr);

    /* Pin key_of_ro paths (RegGetValueW / RegQueryInfoKeyW) under concurrent close on KEY_NOTIFY-only handle */
    DWORD seed_val = 0xCAFEBABEu;
    CHECK(RegSetValueExW(hCreate, L"Seed", 0, REG_DWORD, (const BYTE *)&seed_val, sizeof seed_val) == ERROR_SUCCESS,
          "RegSetValueExW Seed");
    int ro_bypass = 0;
    for (int i = 0; i < 1500; i++) {
        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_NOTIFY, &hk) != ERROR_SUCCESS || !hk)
            continue;
        race_arm((HANDLE)hk, 1);

        LONG rr;
        if ((i & 1) == 0) {
            DWORD out_v = 0, out_sz = sizeof out_v;
            rr = RegGetValueW(hk, NULL, L"Seed", RRF_RT_REG_DWORD, NULL, &out_v, &out_sz);
        } else {
            DWORD subkeys = 0, values = 0;
            rr = RegQueryInfoKeyW(hk, NULL, NULL, NULL, &subkeys, NULL, NULL, &values, NULL, NULL, NULL, NULL);
        }
        if (rr == ERROR_SUCCESS || (rr != ERROR_ACCESS_DENIED && rr != ERROR_INVALID_HANDLE))
            ro_bypass++;

        race_cleanup(1);
    }

    RegCloseKey(hCreate);
    RegDeleteKeyW(HKEY_CURRENT_USER, sub);
    CHECK(reg_bypass == 0, "RegSetValueExW bypassed KEY_QUERY_VALUE %d/%d times!", reg_bypass, ITERS);
    CHECK(ro_bypass == 0, "RegGetValueW/RegQueryInfoKeyW bypassed KEY_NOTIFY %d/1500 times!", ro_bypass);
}

/* ---- 4. SCM / IOCP / Pipe / SecurityInfo / Dirwatch / WNF ---- */
static void test_subsystems_aba(void)
{
    /* 4a. SCM (services.cpp) */
    {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        CHECK(scm != NULL, "OpenSCManagerW(SC_MANAGER_CONNECT) (%lu)", GetLastError());
        if (scm) {
            DWORD need = 0, cnt = 0, resume = 0;
            BYTE buf[256];
            SetLastError(0);
            CHECK(!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                         buf, sizeof buf, &need, &cnt, &resume, NULL) &&
                  GetLastError() == ERROR_ACCESS_DENIED,
                  "EnumServicesStatusExW denied (err=%lu)", GetLastError());
            SetLastError(0);
            CHECK(!LockServiceDatabase(scm) && GetLastError() == ERROR_ACCESS_DENIED,
                  "LockServiceDatabase denied (err=%lu)", GetLastError());
            SetLastError(0);
            CHECK(!QueryServiceLockStatusW(scm, NULL, 0, &need) && GetLastError() == ERROR_ACCESS_DENIED,
                  "QueryServiceLockStatusW denied (err=%lu)", GetLastError());
            SetLastError(0);
            CHECK(!QueryServiceObjectSecurity(scm, OWNER_SECURITY_INFORMATION, buf, sizeof buf, &need) &&
                  GetLastError() == ERROR_ACCESS_DENIED,
                  "QueryServiceObjectSecurity denied (err=%lu)", GetLastError());
            CloseServiceHandle(scm);
        }

        int scm_bypass = 0;
        for (int i = 0; i < 1500; i++) {
            SC_HANDLE s = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
            if (!s) continue;
            race_arm((HANDLE)s, 2);
            DWORD need = 0, cnt = 0, resume = 0;
            BYTE buf[128];
            SetLastError(0);
            BOOL ok = EnumServicesStatusExW(s, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                            buf, sizeof buf, &need, &cnt, &resume, NULL);
            DWORD err = GetLastError();
            if (ok || (err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_HANDLE))
                scm_bypass++;
            race_cleanup(2);
        }
        CHECK(scm_bypass == 0, "EnumServicesStatusExW bypassed SCM rights %d times!", scm_bypass);
    }

    /* 4b. IOCP (iocp.cpp) */
    if (p_NtQueryIoCompletion) {
        HANDLE base_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(base_iocp != NULL, "CreateIoCompletionPort");
        if (base_iocp) {
            int iocp_bypass = 0;
            for (int i = 0; i < 1500; i++) {
                HANDLE hSync = NULL;
                if (!DuplicateHandle(GetCurrentProcess(), base_iocp, GetCurrentProcess(),
                                     &hSync, SYNCHRONIZE, FALSE, 0) || !hSync)
                    continue;
                race_arm(hSync, 0);
                ULONG info = 0, rlen = 0;
                NTSTATUS st = p_NtQueryIoCompletion(hSync, 0, &info, sizeof info, &rlen);
                if (st == STATUS_SUCCESS || (st != STATUS_ACCESS_DENIED && st != STATUS_INVALID_HANDLE))
                    iocp_bypass++;
                race_cleanup(0);
            }
            CloseHandle(base_iocp);
            CHECK(iocp_bypass == 0, "NtQueryIoCompletion bypassed IOCP rights %d times!", iocp_bypass);
        }
    }

    /* 4c. Named pipe (pipe.cpp) */
    {
        WCHAR pname[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\titania_h9_w2a_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                      1, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW (%lu)", GetLastError());
        if (srv != INVALID_HANDLE_VALUE) {
            HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe client (%lu)", GetLastError());
            if (cli != INVALID_HANDLE_VALUE) {
                const char msg[] = "hello";
                DWORD wr = 0;
                WriteFile(srv, msg, 5, &wr, NULL);

                int pipe_bypass = 0;
                for (int i = 0; i < 1500; i++) {
                    HANDLE hWr = NULL;
                    if (!DuplicateHandle(GetCurrentProcess(), cli, GetCurrentProcess(),
                                         &hWr, FILE_WRITE_DATA | SYNCHRONIZE, FALSE, 0) || !hWr)
                        continue;
                    race_arm(hWr, 0);
                    char buf[16];
                    DWORD got = 0, avail = 0, left = 0;
                    SetLastError(0);
                    BOOL ok = PeekNamedPipe(hWr, buf, sizeof buf, &got, &avail, &left);
                    DWORD err = GetLastError();
                    if (ok || (err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_HANDLE))
                        pipe_bypass++;
                    race_cleanup(0);
                }
                CloseHandle(cli);
                CHECK(pipe_bypass == 0, "PeekNamedPipe bypassed write-only pipe rights %d times!", pipe_bypass);
            }
            CloseHandle(srv);
        }
    }

    /* 4d. GetSecurityInfo (security_objects.cpp) */
    {
        HANDLE base_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(base_ev != NULL, "CreateEventW");
        if (base_ev) {
            int sec_bypass = 0;
            for (int i = 0; i < 1500; i++) {
                HANDLE hSync = NULL;
                if (!DuplicateHandle(GetCurrentProcess(), base_ev, GetCurrentProcess(),
                                     &hSync, SYNCHRONIZE, FALSE, 0) || !hSync)
                    continue;
                race_arm(hSync, 0);
                PSECURITY_DESCRIPTOR sd = NULL;
                DWORD rc = GetSecurityInfo(hSync, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
                                           NULL, NULL, NULL, NULL, &sd);
                if (sd) LocalFree(sd);
                if (rc == ERROR_SUCCESS || (rc != ERROR_ACCESS_DENIED && rc != ERROR_INVALID_HANDLE))
                    sec_bypass++;
                race_cleanup(0);
            }

            /* 4e. WNF event access (wnf.cpp) */
            if (p_NtSetWnfProcessNotificationEvent) {
                HANDLE hSync = NULL;
                if (DuplicateHandle(GetCurrentProcess(), base_ev, GetCurrentProcess(),
                                    &hSync, SYNCHRONIZE, FALSE, 0) && hSync) {
                    NTSTATUS st = p_NtSetWnfProcessNotificationEvent(hSync);
                    CHECK(st == STATUS_ACCESS_DENIED,
                          "NtSetWnfProcessNotificationEvent(SYNCHRONIZE): st=0x%lx", (unsigned long)st);
                    CloseHandle(hSync);
                }
            }
            CloseHandle(base_ev);
            CHECK(sec_bypass == 0, "GetSecurityInfo bypassed READ_CONTROL %d times!", sec_bypass);
        }
    }

    /* 4f. Dirwatch (dirwatch.cpp): dir opened with FILE_READ_ATTRIBUTES only */
    {
        WCHAR tmpdir[MAX_PATH];
        if (GetTempPathW(MAX_PATH, tmpdir) > 0) {
            HANDLE hDir = CreateFileW(tmpdir, FILE_READ_ATTRIBUTES,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            if (hDir != INVALID_HANDLE_VALUE) {
                DWORD buf[32];
                DWORD got = 0;
                SetLastError(0);
                BOOL ok = ReadDirectoryChangesW(hDir, buf, sizeof buf, FALSE,
                                                FILE_NOTIFY_CHANGE_FILE_NAME, &got, NULL, NULL);
                DWORD err = GetLastError();
                CHECK(!ok && err == ERROR_ACCESS_DENIED,
                      "ReadDirectoryChangesW(FILE_READ_ATTRIBUTES): ok=%d err=%lu", ok, err);
                CloseHandle(hDir);
            }
        }
    }
}

int main(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    p_NtQueryObject = (pNtQueryObject)GetProcAddress(hNt, "NtQueryObject");
    p_NtFilterToken = (pNtFilterToken)GetProcAddress(hNt, "NtFilterToken");
    p_NtCreateLowBoxToken = (pNtCreateLowBoxToken)GetProcAddress(hNt, "NtCreateLowBoxToken");
    p_NtImpersonateAnonymousToken = (pNtImpersonateAnonymousToken)GetProcAddress(hNt, "NtImpersonateAnonymousToken");
    p_NtQueryIoCompletion = (pNtQueryIoCompletion)GetProcAddress(hNt, "NtQueryIoCompletion");
    p_NtSetWnfProcessNotificationEvent = (pNtSetWnfProcessNotificationEvent)GetProcAddress(hNt, "NtSetWnfProcessNotificationEvent");

    HANDLE hCloser = CreateThread(NULL, 0, race_closer_thread, NULL, 0, NULL);
    CHECK(hCloser != NULL, "CreateThread race_closer_thread");
    if (!hCloser) return 1;

    test_token_aba();
    test_file_aba();
    test_registry_aba();
    test_subsystems_aba();

    InterlockedExchange(&g_race_done, 1);
    WaitForSingleObject(hCloser, 5000);
    CloseHandle(hCloser);

    if (g_fail) {
        fprintf(stderr, "TEST_H9_W2A_HANDLE_ABA_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H9_W2A_HANDLE_ABA_1440 OK\n");
    return 0;
}
