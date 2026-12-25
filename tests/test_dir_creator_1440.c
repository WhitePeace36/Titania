/* NtCreateFile for a new directory: its creator gets the access it asks for, whatever the new descriptor says (recorded
 * on Windows 11 26100: q1440.shut.NtCreateFile.directory.*), and everybody after it what the descriptor gives. (Bug: the
 * creator's own open was checked against the descriptor it had just made: C0000022, and the directory stayed behind.) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

typedef NTSTATUS (NTAPI *create_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *query_t)(HANDLE, int, void *, ULONG, ULONG *);
static create_t create;
static query_t query;
#define ACCESS (SYNCHRONIZE | FILE_LIST_DIRECTORY | FILE_ADD_FILE)

static NTSTATUS dir(const WCHAR *name, ULONG access, ULONG disposition, SECURITY_DESCRIPTOR *sd, HANDLE *h, ULONG_PTR *info)
{
    WCHAR full[MAX_PATH], nt[MAX_PATH + 8];
    GetFullPathNameW(name, MAX_PATH, full, NULL);
    wsprintfW(nt, L"\\??\\%s", full);
    UNICODE_STRING u = { (USHORT)(2 * lstrlenW(nt)), (USHORT)(2 * lstrlenW(nt) + 2), nt };
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE, NULL, sd);
    IO_STATUS_BLOCK io;
    memset(&io, 0xCC, sizeof io);
    *h = NULL;
    NTSTATUS st = create(h, access, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL, 7, disposition, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    *info = io.Information;
    return st;
}
static ULONG granted(HANDLE h)
{
    ULONG b[14] = { 0 };   /* OBJECT_BASIC_INFORMATION: Attributes, GrantedAccess, ... */
    return query(h, 0, b, sizeof b, NULL) ? 0xBAD : b[1];
}
static const char *what[] = { "no DACL entry", "only for another", "denies everyone", "read only for me" };

int main(int argc, char **argv)
{
    create = (create_t)(void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtCreateFile");
    query = (query_t)(void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtQueryObject");
    BYTE user[256];
    DWORD n;
    HANDLE tok, h;
    ULONG_PTR info;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
    GetTokenInformation(tok, TokenUser, user, sizeof user, &n);
    PSID me = ((TOKEN_USER *)user)->User.Sid, world = NULL, stranger = NULL;
    SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY }, w = { SECURITY_WORLD_SID_AUTHORITY };
    AllocateAndInitializeSid(&nt, 2, 32, 9999, 0, 0, 0, 0, 0, 0, &stranger);
    AllocateAndInitializeSid(&w, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world);
    for (int d = 0; d < 4; d++) for (int by = 0; by < 2; by++) {
        WCHAR name[40];
        wsprintfW(name, L"dircreator-%d-%d", d, by);
        if (argc > 1) {   /* the second process */
            NTSTATUS st = dir(name, ACCESS, 1 /* FILE_OPEN */, NULL, &h, &info);
            CHECK(st == (NTSTATUS)0xC0000022, "%s: opened by a second process: %08lx", what[d], (unsigned long)st);
            if (!st) CloseHandle(h);
            st = dir(name, SYNCHRONIZE | FILE_LIST_DIRECTORY, 1, NULL, &h, &info);
            CHECK(st == (d == 3 ? 0 : (NTSTATUS)0xC0000022), "%s: opened for reading by a second process: %08lx", what[d], (unsigned long)st);
            if (!st) CloseHandle(h);
            continue;
        }
        SECURITY_DESCRIPTOR sd;
        DWORD acl[64];
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        InitializeAcl((ACL *)acl, sizeof acl, ACL_REVISION);
        if (d == 1) AddAccessAllowedAce((ACL *)acl, ACL_REVISION, GENERIC_ALL, stranger);
        if (d == 2) AddAccessDeniedAce((ACL *)acl, ACL_REVISION, GENERIC_ALL, world);
        if (d == 3) AddAccessAllowedAce((ACL *)acl, ACL_REVISION, GENERIC_READ, me);
        SetSecurityDescriptorDacl(&sd, TRUE, (ACL *)acl, FALSE);
        RemoveDirectoryW(name);
        NTSTATUS st = dir(name, ACCESS, by ? 3 /* FILE_OPEN_IF */ : 2 /* FILE_CREATE */, &sd, &h, &info);
        CHECK(!st && info == 2 /* FILE_CREATED */, "%s: %08lx, information %lu", what[d], (unsigned long)st, (unsigned long)info);
        if (!st) { ULONG g = granted(h); CHECK(g == ACCESS, "%s: granted %lx", what[d], g); }
        CHECK(GetFileAttributesW(name) != INVALID_FILE_ATTRIBUTES, "%s: there is no directory", what[d]);
        HANDLE again;
        NTSTATUS st2 = dir(name, ACCESS, 3, &sd, &again, &info);   /* it is there now: opened, with a check */
        CHECK(st2 == (NTSTATUS)0xC0000022, "%s: opened once more: %08lx", what[d], (unsigned long)st2);
        if (!st2) CloseHandle(again);
        if (!st) CloseHandle(h);
    }
    if (argc > 1) return fails;
    char self[MAX_PATH], cmd[MAX_PATH + 16];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    DWORD code = 99;
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" second", self);
    if (CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 60000);
        GetExitCodeProcess(pi.hProcess, &code);
    }
    CHECK(!code, "the second process: %lu", (unsigned long)code);
    SECURITY_DESCRIPTOR rsd;
    DWORD racl[64];
    InitializeSecurityDescriptor(&rsd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl((ACL *)racl, sizeof racl, ACL_REVISION);
    AddAccessAllowedAce((ACL *)racl, ACL_REVISION, DELETE | SYNCHRONIZE, me);
    SetSecurityDescriptorDacl(&rsd, TRUE, (ACL *)racl, FALSE);
    for (int d = 0; d < 4; d++) for (int by = 0; by < 2; by++) {
        WCHAR name[40];
        wsprintfW(name, L"dircreator-%d-%d", d, by);
        if (d < 3) {
            /* Win11 26100 (run20/p34_sweep306:139, W19-98): RemoveDirectoryW requires SYNCHRONIZE on the dir SD */
            SetLastError(0xdeadbeef);
            CHECK(!RemoveDirectoryW(name) && GetLastError() == ERROR_ACCESS_DENIED, "%s: expected ACCESS_DENIED: %lu", what[d], (unsigned long)GetLastError());
            CHECK(SetFileSecurityW(name, DACL_SECURITY_INFORMATION, &rsd), "%s: restore DACL: %lu", what[d], (unsigned long)GetLastError());
        }
        CHECK(RemoveDirectoryW(name), "%s: not deleted: %lu", what[d], (unsigned long)GetLastError());
    }
    printf(fails ? "TEST_DIR_CREATOR_1440 FAILED: %d\n" : "TEST_DIR_CREATOR_1440 OK\n", fails);
    return fails != 0;
}
