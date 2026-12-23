/* Long access lists, and changes that cannot be kept or are cut short.
 * SEC-25: a new descriptor of a named object stands beside the old one until it is complete (bug: written over it, so a
 *         process killed on the way left a mixture of both for the others).
 * TITANIA_TEST_RUNDIR: the host's directory with the shared files of named objects. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { DWORD e_ = GetLastError(); if (!(c)) { fails++; printf("FAIL line %d (error %lu): ", __LINE__, (unsigned long)e_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* its owner and group are the user, and a DACL of `n` entries of 36 bytes for strangers and one with the rights of everybody */
static DWORD acl[65536 / 4];
static SECURITY_DESCRIPTOR *with(int n, DWORD everybody)
{
    static SECURITY_DESCRIPTOR sd;
    static struct { TOKEN_USER u; BYTE sid[SECURITY_MAX_SID_SIZE]; } me;
    HANDLE t = NULL;
    DWORD got;
    SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY }, world = { SECURITY_WORLD_SID_AUTHORITY };
    PSID stranger = NULL, all = NULL;
    AllocateAndInitializeSid(&nt, 5, 21, 1, 2, 3, 4, 0, 0, 0, &stranger);
    AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &all);
    BOOL ok = InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) && InitializeAcl((ACL *)acl, 65532, ACL_REVISION);
    for (int i = 0; i < n; i++) ok &= AddAccessAllowedAce((ACL *)acl, ACL_REVISION, 0x1F0000 | (n & 0xFF), stranger);
    ok &= AddAccessAllowedAce((ACL *)acl, ACL_REVISION, everybody, all);
    ((ACL *)acl)->AclSize = (WORD)(8 + 36 * n + 20);
    CHECK(ok && SetSecurityDescriptorDacl(&sd, TRUE, (ACL *)acl, FALSE), "a list of %d entries", n + 1);
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t);
    CHECK(GetTokenInformation(t, TokenUser, &me, sizeof me, &got) && SetSecurityDescriptorOwner(&sd, me.u.User.Sid, FALSE) && SetSecurityDescriptorGroup(&sd, me.u.User.Sid, FALSE), "the user");
    CloseHandle(t);
    FreeSid(stranger); FreeSid(all);
    return &sd;
}
static int entries_in(void *b)
{
    BOOL present = FALSE, def;
    ACL *a = NULL;
    return GetSecurityDescriptorDacl(b, &present, &a, &def) && present && a ? a->AceCount : -1;
}
static BYTE buf[70000];
static int entries_h(HANDLE h) { DWORD n; return GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof buf, &n) ? entries_in(buf) : -2; }

/* the file below dir whose name has `part` in it */
static BOOL find(const char *dir, const char *part, int deep, char *out)
{
    char p[MAX_PATH];
    WIN32_FIND_DATAA d;
    snprintf(p, sizeof p, "%s\\*", dir);
    HANDLE h = FindFirstFileA(p, &d);
    BOOL found = FALSE;
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    do {
        if (d.cFileName[0] == '.') continue;
        snprintf(p, sizeof p, "%s\\%s", dir, d.cFileName);
        if (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) found = deep && find(p, part, deep - 1, out);
        else if (strstr(d.cFileName, part)) { strcpy(out, p); found = TRUE; }
    } while (!found && FindNextFileA(h, &d));
    FindClose(h);
    return found;
}
static BYTE *content(const char *path, DWORD *size)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    BYTE *b = NULL;
    *size = 0;
    if (h == INVALID_HANDLE_VALUE) return NULL;
    DWORD n = GetFileSize(h, NULL);
    b = malloc(n + 1);
    if (!ReadFile(h, b, n, size, NULL)) *size = 0;
    CloseHandle(h);
    return b;
}

static void beside_the_old_one(void)
{
    char run[MAX_PATH] = "Z:", path[MAX_PATH];
    CHECK(GetEnvironmentVariableA("TITANIA_TEST_RUNDIR", run + 2, MAX_PATH - 2), "TITANIA_TEST_RUNDIR");
    HANDLE h[] = { CreateEventW(NULL, TRUE, FALSE, L"Local\\acclist-event"),
                   CreateNamedPipeW(L"\\\\.\\pipe\\acclist-pipe", PIPE_ACCESS_DUPLEX | WRITE_DAC, PIPE_TYPE_BYTE, 1, 512, 512, 0, NULL),
                   CreateJobObjectW(NULL, L"Local\\acclist-job") };
    static const char *const part[] = { "acclist-event", ".ns", ".job" };
    static const int count[] = { 3, 40, 5, 1800, 200, 7 };   /* about 160 bytes to 64 KB */
    static BYTE old[65536];
    for (int k = 0; k < 3; k++) {
        size_t old_len = 0;
        for (int i = 0; i < 6; i++) {
            DWORD n0 = 0, n1 = 0, at = 0;
            BYTE *before = NULL, *after;
            if (i) {
                CHECK(find(run, part[k], 3, path), "%s: its shared file below %s", part[k], run);
                before = content(path, &n0);
                while (at + old_len <= n0 && memcmp(before + at, old, old_len)) at++;
                CHECK(before && at + old_len <= n0, "%s, change %d: the list is not in the %lu bytes of the file", part[k], i, (unsigned long)n0);
            }
            CHECK(SetKernelObjectSecurity(h[k], DACL_SECURITY_INFORMATION, with(count[i], SYNCHRONIZE | READ_CONTROL)), "%s, change %d", part[k], i);
            if (i && at + old_len <= n0) {
                after = content(path, &n1);
                CHECK(after && at + old_len <= n1 && !memcmp(after + at, old, old_len), "%s, change %d: the new list was written over the old one", part[k], i);
                free(after);
            }
            free(before);
            int n = entries_h(h[k]);
            CHECK(n == count[i] + 1, "%s, change %d: %d entries, not %d", part[k], i, n, count[i] + 1);
            old_len = ((ACL *)acl)->AclSize;
            memcpy(old, acl, old_len);
        }
        CloseHandle(h[k]);
    }
}

int main(void)
{
    WCHAR dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    lstrcatW(dir, L"acclists1440");
    CreateDirectoryW(dir, NULL);
    CHECK(SetCurrentDirectoryW(dir), "a directory of its own");
    beside_the_old_one();
    SetCurrentDirectoryW(L"\\");
    CHECK(RemoveDirectoryW(dir), "nothing is left");
    printf(fails ? "TEST_ACCESS_LISTS_1440 FAILED: %d\n" : "TEST_ACCESS_LISTS_1440 OK\n", fails);
    return fails != 0;
}
