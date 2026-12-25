/* The descriptor that a program gives a mailslot, an LPC or ALPC port, a KTM object, a memory partition, a worker
 * factory or a composition surface handle: refused when it is damaged, kept, and asked by every later open. (Bug: these
 * creations looked at it at most, and then forgot it.) The mailslot errors are recorded (q1440.sacl.CreateMailslotW.*) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { DWORD e_ = GetLastError(); if (!(c)) { fails++; printf("FAIL line %d (error %lu): ", __LINE__, (unsigned long)e_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define DENIED ((NTSTATUS)0xC0000022)
#define NT(ret, name, args) typedef ret (NTAPI *name##_t) args; static name##_t p##name
NT(NTSTATUS, NtCreateMailslotFile, (HANDLE *, ULONG, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG, ULONG, LARGE_INTEGER *));
NT(NTSTATUS, NtCreatePort, (HANDLE *, OBJECT_ATTRIBUTES *, ULONG, ULONG, ULONG *));
NT(NTSTATUS, NtConnectPort, (HANDLE *, UNICODE_STRING *, void *, void *, void *, ULONG *, void *, ULONG *));
NT(NTSTATUS, NtAlpcCreatePort, (HANDLE *, OBJECT_ATTRIBUTES *, void *));
NT(NTSTATUS, NtAlpcConnectPort, (HANDLE *, UNICODE_STRING *, OBJECT_ATTRIBUTES *, void *, ULONG, PSID, void *, SIZE_T *, void *, void *, LARGE_INTEGER *));
NT(NTSTATUS, NtCreateTransaction, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, UNICODE_STRING *));
NT(NTSTATUS, NtOpenTransaction, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, GUID *, HANDLE));
#ifdef _WIN64
#define PART_NODE(...) , __VA_ARGS__
#else   /* x86 has four arguments (tests/conformance/windows-26100-i386-pops.tsv) */
#define PART_NODE(...)
#endif
NT(NTSTATUS, NtCreatePartition, (HANDLE, HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES * PART_NODE(ULONG)));
NT(NTSTATUS, NtOpenPartition, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *));
NT(NTSTATUS, NtCreateWorkerFactory, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T));
NT(NTSTATUS, NtCreateProcessStateChange, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, HANDLE, ULONG));
NT(NTSTATUS, NtCreateThreadStateChange, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, HANDLE, ULONG));
NT(NTSTATUS, NtCreateCpuPartition, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, ULONG, ULONG));
NT(NTSTATUS, NtOpenCpuPartition, (HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *));
NT(HANDLE, CreateTransaction, (SECURITY_ATTRIBUTES *, GUID *, DWORD, DWORD, DWORD, DWORD, WCHAR *));
NT(HANDLE, OpenTransaction, (DWORD, GUID *));
NT(BOOL, GetTransactionId, (HANDLE, GUID *));
NT(HANDLE, CreateTransactionManager, (SECURITY_ATTRIBUTES *, WCHAR *, ULONG, ULONG));
NT(HANDLE, OpenTransactionManagerById, (GUID *, ACCESS_MASK, ULONG));
NT(BOOL, GetTransactionManagerId, (HANDLE, GUID *));
NT(HRESULT, DCompositionCreateSurfaceHandle, (DWORD, SECURITY_ATTRIBUTES *, HANDLE *));
#define GET(dll, name) do { p##name = (name##_t)(void *)GetProcAddress(LoadLibraryA(dll), #name); CHECK(p##name != NULL, #name); } while (0)

static void init_ustr(UNICODE_STRING *u, const WCHAR *s)
{
    u->Buffer = (WCHAR *)s;
    u->Length = (USHORT)(s ? 2 * lstrlenW(s) : 0);
    u->MaximumLength = (USHORT)(s ? u->Length + 2 : 0);
}
static SECURITY_DESCRIPTOR sd;
static SECURITY_ATTRIBUTES *with(DWORD everybody)   /* three entries for others, one for everybody (the default DACL has three) */
{
    static SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    static DWORD acl[64];
    SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY }, world = { SECURITY_WORLD_SID_AUTHORITY };
    PSID stranger = NULL, all = NULL;
    AllocateAndInitializeSid(&nt, 2, 32, 9999, 0, 0, 0, 0, 0, 0, &stranger);
    AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &all);
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl((ACL *)acl, sizeof acl, ACL_REVISION);
    for (int i = 0; i < 3; i++) AddAccessAllowedAce((ACL *)acl, ACL_REVISION, GENERIC_ALL, stranger);
    AddAccessAllowedAce((ACL *)acl, ACL_REVISION, everybody | READ_CONTROL, all);
    SetSecurityDescriptorDacl(&sd, TRUE, (ACL *)acl, FALSE);
    FreeSid(stranger); FreeSid(all);
    return &sa;
}
static int entries(HANDLE h)   /* of its DACL; -1: it has none, -2: it cannot be read */
{
    BYTE b[1024];
    DWORD n = 0;
    BOOL present = FALSE, def;
    ACL *acl = NULL;
    if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, b, sizeof b, &n) || !GetSecurityDescriptorDacl(b, &present, &acl, &def)) return -2;
    return present && acl ? acl->AceCount : -1;
}
static OBJECT_ATTRIBUTES *oa(const WCHAR *name, SECURITY_ATTRIBUTES *sa)
{
    static OBJECT_ATTRIBUTES o;
    static UNICODE_STRING u;
    init_ustr(&u, name);
    InitializeObjectAttributes(&o, name ? &u : NULL, OBJ_CASE_INSENSITIVE, NULL, sa ? sa->lpSecurityDescriptor : NULL);
    return &o;
}

static void mailslots(void)
{
    const WCHAR *n = L"\\\\.\\mailslot\\sdports";
    HANDLE s, c;
    DWORD got;
    char b[8];

    s = CreateMailslotW(n, 0, 0, with(FILE_GENERIC_READ));
    CHECK(s != INVALID_HANDLE_VALUE, "CreateMailslotW");
    CHECK(entries(s) == 4, "mailslot: %d entries, not 4", entries(s));
    SetLastError(0xdead);
    c = CreateFileW(n, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "mailslot for everybody to read: opened for writing");
    if (c != INVALID_HANDLE_VALUE) CloseHandle(c);
    c = CreateFileW(n, MAXIMUM_ALLOWED, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c != INVALID_HANDLE_VALUE, "mailslot: MAXIMUM_ALLOWED");
    CHECK(!WriteFile(c, "x", 1, &got, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "mailslot: written with MAXIMUM_ALLOWED");
    CloseHandle(c);
    c = CreateFileW(n, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c != INVALID_HANDLE_VALUE && !WriteFile(c, "x", 1, &got, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "mailslot: written with a handle for reading");
    CloseHandle(c); CloseHandle(s);

    s = CreateMailslotW(n, 0, 0, with(FILE_GENERIC_WRITE));
    c = CreateFileW(n, GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "mailslot for everybody to write");
    CHECK(entries(c) == 4, "mailslot, the client's handle: %d entries, not 4", entries(c));
    CHECK(WriteFile(c, "hello", 5, &got, NULL) && ReadFile(s, b, sizeof b, &got, NULL) && got == 5, "a message");
    CloseHandle(c); CloseHandle(s);

    /* damaged ones: nothing is made */
    void *bad_sd = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_sd != NULL, "VirtualAlloc bad_sd");
    SECURITY_ATTRIBUTES bad = { sizeof bad, bad_sd, FALSE };
    if (bad_sd) {
        SetLastError(0xdead);
        s = CreateMailslotW(n, 0, 0, &bad);
        CHECK(s == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "mailslot, unreadable descriptor");
    }
    SECURITY_ATTRIBUTES *sa = with(FILE_GENERIC_READ);
    sd.Revision = 2;
    SetLastError(0xdead);
    s = CreateMailslotW(n, 0, 0, sa);
    CHECK(s == INVALID_HANDLE_VALUE && GetLastError() == 1305 /* ERROR_UNKNOWN_REVISION */, "mailslot, revision 2");
    DWORD sacl[32];
    SID_IDENTIFIER_AUTHORITY world = { SECURITY_WORLD_SID_AUTHORITY };
    PSID all = NULL;
    AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &all);
    InitializeAcl((ACL *)sacl, sizeof sacl, ACL_REVISION);
    AddAuditAccessAce((ACL *)sacl, ACL_REVISION, GENERIC_ALL, all, TRUE, TRUE);
    FreeSid(all);
    sa = with(FILE_GENERIC_READ);
    SetSecurityDescriptorSacl(&sd, TRUE, (ACL *)sacl, FALSE);
    SetLastError(0xdead);
    s = CreateMailslotW(n, 0, 0, sa);
    CHECK(s == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "mailslot, a SACL without the privilege");
    HANDLE h = NULL;
    IO_STATUS_BLOCK io;
    LARGE_INTEGER t; t.QuadPart = 0;
    NTSTATUS st = pNtCreateMailslotFile(&h, GENERIC_READ | SYNCHRONIZE | WRITE_DAC, oa(L"\\??\\mailslot\\sdports", sa), &io, FILE_SYNCHRONOUS_IO_NONALERT, 0, 0, &t);
    CHECK(st == (NTSTATUS)0xC0000061, "NtCreateMailslotFile, a SACL without the privilege: %08lx", (unsigned long)st);
    if (bad_sd) {
        st = pNtCreateMailslotFile(&h, GENERIC_READ | SYNCHRONIZE | WRITE_DAC, oa(L"\\??\\mailslot\\sdports", &bad), &io, FILE_SYNCHRONOUS_IO_NONALERT, 0, 0, &t);
        CHECK(st == (NTSTATUS)0xC0000005, "NtCreateMailslotFile, unreadable descriptor: %08lx", (unsigned long)st);
        VirtualFree(bad_sd, 0, MEM_RELEASE);
    }

    st = pNtCreateMailslotFile(&h, GENERIC_READ | SYNCHRONIZE | WRITE_DAC, oa(L"\\??\\mailslot\\sdports", with(FILE_GENERIC_WRITE)), &io, FILE_SYNCHRONOUS_IO_NONALERT, 0, 0, &t);
    CHECK(!st, "NtCreateMailslotFile: %08lx", (unsigned long)st);
    c = CreateFileW(n, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c != INVALID_HANDLE_VALUE, "NtCreateMailslotFile's, for everybody to write");
    CloseHandle(c);
    CHECK(SetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, with(FILE_GENERIC_READ)->lpSecurityDescriptor), "a new descriptor");
    SetLastError(0xdead);
    c = CreateFileW(n, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "after the change: opened for writing");
    if (c != INVALID_HANDLE_VALUE) CloseHandle(c);
    CloseHandle(h);
}

static NTSTATUS alpc_connect(const WCHAR *name)
{
    UNICODE_STRING u;
    HANDLE c = NULL;
    LARGE_INTEGER t; t.QuadPart = -200 * 10000LL;
    init_ustr(&u, name);
    return pNtAlpcConnectPort(&c, &u, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, &t);
}
static DWORD WINAPI lpc_connect(void *name)
{
    UNICODE_STRING u;
    HANDLE c = NULL;
    init_ustr(&u, (const WCHAR *)name);
    return (DWORD)pNtConnectPort(&c, &u, NULL, NULL, NULL, NULL, NULL, NULL);
}
static void ports(void)
{
    static const WCHAR *names[4] = { L"\\RPC Control\\sdports-lpc-0", L"\\RPC Control\\sdports-lpc-1", L"\\RPC Control\\sdports-alpc-0", L"\\RPC Control\\sdports-alpc-1" };
    for (int i = 0; i < 4; i++) {
        HANDLE p = NULL;
        SECURITY_ATTRIBUTES *sa = with(i & 1 ? 1 /* PORT_CONNECT */ : 0);
        NTSTATUS st = i < 2 ? pNtCreatePort(&p, oa(names[i], sa), 256, 256, NULL) : pNtAlpcCreatePort(&p, oa(names[i], sa), NULL);
        CHECK(!st, "port %d: %08lx", i, (unsigned long)st);
        CHECK(entries(p) == 4, "port %d: %d entries, not 4", i, entries(p));
        st = alpc_connect(names[i]);   /* (nobody answers: it can only be refused or time out) */
        CHECK(i & 1 ? st != DENIED : st == DENIED, "port %d: connecting gives %08lx", i, (unsigned long)st);
    }
    DWORD code = 0;
    HANDLE t = CreateThread(NULL, 0, lpc_connect, (void *)names[0], 0, NULL);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 0xC0000022, "NtConnectPort: %08lx", (unsigned long)code);
    HANDLE p = NULL;
    SECURITY_ATTRIBUTES *sa = with(1);
    sd.Revision = 2;
    NTSTATUS st = pNtCreatePort(&p, oa(L"\\RPC Control\\sdports-bad", sa), 256, 256, NULL);
    CHECK(st == (NTSTATUS)0xC0000058, "NtCreatePort, revision 2: %08lx", (unsigned long)st);
}

static void transactions(void)
{
    GUID id = { 0x5d9017a3, 0x1440, 0x4242, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    HANDLE tx = NULL, h = NULL;
    NTSTATUS st = pNtCreateTransaction(&tx, 0x1F003F, oa(NULL, with(1 /* TRANSACTION_QUERY_INFORMATION */)), &id, NULL, 0, 0, 0, NULL, NULL);
    CHECK(!st && entries(tx) == 4, "NtCreateTransaction: %08lx, %d entries", (unsigned long)st, entries(tx));
    st = pNtOpenTransaction(&h, 8 /* TRANSACTION_COMMIT */, NULL, &id, NULL);
    CHECK(st == DENIED, "NtOpenTransaction to commit: %08lx", (unsigned long)st);
    st = pNtOpenTransaction(&h, 1, NULL, &id, NULL);
    CHECK(!st, "NtOpenTransaction to query: %08lx", (unsigned long)st);
    if (!st) CloseHandle(h);
    SetLastError(0xdead);
    h = pOpenTransaction(8, &id);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "OpenTransaction to commit");
    CloseHandle(tx);

    tx = pCreateTransaction(with(GENERIC_READ), NULL, 0, 0, 0, 0, NULL);
    CHECK(tx != INVALID_HANDLE_VALUE && entries(tx) == 4 && pGetTransactionId(tx, &id), "CreateTransaction: %d entries", entries(tx));
    h = pOpenTransaction(0x120001 /* TRANSACTION_GENERIC_READ */, &id);
    CHECK(h != INVALID_HANDLE_VALUE, "OpenTransaction for the generic right it gives");
    CloseHandle(h);
    SetLastError(0xdead);
    h = pOpenTransaction(0x12003E /* TRANSACTION_GENERIC_WRITE */, &id);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "OpenTransaction for writing");
    CloseHandle(tx);

    HANDLE tm = pCreateTransactionManager(with(1), NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0);
    CHECK(tm != INVALID_HANDLE_VALUE && entries(tm) == 4 && pGetTransactionManagerId(tm, &id), "CreateTransactionManager: %d entries", entries(tm));
    SetLastError(0xdead);
    h = pOpenTransactionManagerById(&id, 0xF003F, 0);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "OpenTransactionManagerById for everything");
    h = pOpenTransactionManagerById(&id, 1, 0);
    CHECK(h != INVALID_HANDLE_VALUE, "OpenTransactionManagerById to query");
    CloseHandle(h); CloseHandle(tm);
}

static void others(void)
{
    const WCHAR *n = L"\\BaseNamedObjects\\sdports-partition";
    HANDLE p = NULL, h = NULL;
    NTSTATUS st = pNtCreatePartition(NULL, &p, 0x1F0003, oa(n, with(1 /* MEMORY_PARTITION_QUERY_ACCESS */)) PART_NODE(0));
    CHECK(!st && entries(p) == 4, "NtCreatePartition: %08lx, %d entries", (unsigned long)st, entries(p));
    st = pNtOpenPartition(&h, 2 /* MEMORY_PARTITION_MODIFY_ACCESS */, oa(n, NULL));
    CHECK(st == DENIED, "NtOpenPartition to change it: %08lx", (unsigned long)st);
    st = pNtOpenPartition(&h, 1, oa(n, NULL));
    CHECK(!st, "NtOpenPartition to query it: %08lx", (unsigned long)st);
    CloseHandle(h); CloseHandle(p);

    n = L"\\BaseNamedObjects\\sdports-cpu-partition";
    st = pNtCreateCpuPartition(&p, 0x1F0003, oa(n, with(1)), 0, 0);
    CHECK(!st && entries(p) == 4, "NtCreateCpuPartition: %08lx, %d entries", (unsigned long)st, entries(p));
    st = pNtOpenCpuPartition(&h, 2, oa(n, NULL));
    CHECK(st == DENIED, "NtOpenCpuPartition to change it: %08lx", (unsigned long)st);
    st = pNtOpenCpuPartition(&h, 1 | READ_CONTROL, oa(n, NULL));
    CHECK(!st && entries(h) == 4, "NtOpenCpuPartition to query it: %08lx, %d entries", (unsigned long)st, entries(h));
    CloseHandle(h); CloseHandle(p);
    st = pNtCreateProcessStateChange(&h, 0x1F0003, oa(NULL, with(1)), GetCurrentProcess(), 0);
    CHECK(!st && entries(h) == 4, "NtCreateProcessStateChange: %08lx, %d entries", (unsigned long)st, entries(h));
    CloseHandle(h);
    st = pNtCreateThreadStateChange(&h, 0x1F0003, oa(NULL, with(1)), GetCurrentThread(), 0);
    CHECK(!st && entries(h) == 4, "NtCreateThreadStateChange: %08lx, %d entries", (unsigned long)st, entries(h));
    CloseHandle(h);

    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1), wf = NULL;
    st = pNtCreateWorkerFactory(&wf, 0xF00FF, oa(NULL, with(8 /* WORKER_FACTORY_QUERY_INFORMATION */)), port, GetCurrentProcess(), (void *)lpc_connect, NULL, 1, 0, 0);
    CHECK(!st && entries(wf) == 4, "NtCreateWorkerFactory: %08lx, %d entries", (unsigned long)st, entries(wf));
    CloseHandle(wf); CloseHandle(port);

    HRESULT hr = pDCompositionCreateSurfaceHandle(3, with(1), &h);
    CHECK(hr == S_OK && entries(h) == 4, "DCompositionCreateSurfaceHandle: %08lx, %d entries", (unsigned long)hr, entries(h));
    CloseHandle(h);
}

int main(void)
{
    GET("ntdll", NtCreateMailslotFile); GET("ntdll", NtCreatePort); GET("ntdll", NtConnectPort); GET("ntdll", NtAlpcCreatePort); GET("ntdll", NtAlpcConnectPort);
    GET("ntdll", NtCreateTransaction); GET("ntdll", NtOpenTransaction); GET("ntdll", NtCreatePartition); GET("ntdll", NtOpenPartition); GET("ntdll", NtCreateWorkerFactory);
    GET("ntdll", NtCreateProcessStateChange); GET("ntdll", NtCreateThreadStateChange); GET("ntdll", NtCreateCpuPartition); GET("ntdll", NtOpenCpuPartition);
    GET("ktmw32", CreateTransaction); GET("ktmw32", OpenTransaction); GET("ktmw32", GetTransactionId);
    GET("ktmw32", CreateTransactionManager); GET("ktmw32", OpenTransactionManagerById); GET("ktmw32", GetTransactionManagerId);
    GET("dcomp", DCompositionCreateSurfaceHandle);
    mailslots();
    ports();
    transactions();
    others();
    printf(fails ? "TEST_SD_PORTS_1440 FAILED: %d\n" : "TEST_SD_PORTS_1440 OK\n", fails);
    return fails != 0;
}
