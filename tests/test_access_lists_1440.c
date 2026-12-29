/* Long access lists, and changes that cannot be kept or are cut short.
 * SEC-25: a new descriptor of a named object stands beside the old one until it is complete (bug: written over it, so a
 *         process killed on the way left a mixture of both for the others).
 * SEC-22: no success when nothing was kept (a read-only mount, a directory without the w bits);
 *         a file system without attributes is no error, with or without the w bits.
 * SEC-27: a file keeps a list of any legal length, through a move, a second name, ReplaceFile and a transaction; a file
 *         whose stored list is lost is one without a list (bug: ERROR_DISK_FULL).
 * SEC-26: ReplaceFile on a fiber with 60 KB of stack left (bug: a buffer of 64 KB there).
 * XDG_RUNTIME_DIR: the host's directory with the shared files of named objects (the parallel runner gives each test its own). */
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
static int entries(const WCHAR *name) { DWORD n; return GetFileSecurityW(name, DACL_SECURITY_INFORMATION, buf, sizeof buf, &n) ? entries_in(buf) : -2; }
static int entries_h(HANDLE h) { DWORD n; return GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof buf, &n) ? entries_in(buf) : -2; }
static BOOL give(const WCHAR *name, int n, DWORD everybody) { return SetFileSecurityW(name, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, with(n, everybody)); }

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
    CHECK(GetEnvironmentVariableA("XDG_RUNTIME_DIR", run + 2, MAX_PATH - 2), "XDG_RUNTIME_DIR");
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

static void nothing_kept(void)
{
    static const struct { const WCHAR *name; DWORD error; LONG status; } no[] = {
        { L"Z:\\etc\\passwd", ERROR_WRITE_PROTECT, (LONG)0xC00000A2 },   /* the sandbox has / read-only */
        { L"Z:\\proc\\version", 0, 0 } };   /* root's, without w bits for the user, on a file system without attributes: nothing to keep it in, as on FAT */
    typedef LONG (WINAPI *set_t)(HANDLE, DWORD, void *);
    set_t set = (set_t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtSetSecurityObject");
    for (int i = 0; i < 2; i++) {
        int before = entries(no[i].name);
        SetLastError(0xdead);
        BOOL ok = give(no[i].name, 3, FILE_ALL_ACCESS);
        CHECK(ok == !no[i].error && (ok || GetLastError() == no[i].error), "%ls: SetFileSecurity gave %d", no[i].name, ok);
        CHECK(entries(no[i].name) == before, "%ls: another list", no[i].name);
        HANDLE h = CreateFileW(no[i].name, READ_CONTROL | WRITE_DAC, 7, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "%ls: open", no[i].name);
        LONG st = set(h, DACL_SECURITY_INFORMATION, with(3, FILE_ALL_ACCESS));
        CHECK(st == no[i].status, "%ls: NtSetSecurityObject gave %08lx, not %08lx", no[i].name, st, no[i].status);
        CloseHandle(h);
    }
    /* a directory whose descriptor gives nobody the right to write */
    SECURITY_ATTRIBUTES sa = { sizeof sa, with(2, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | DELETE | WRITE_DAC | WRITE_OWNER), FALSE };
    ((ACE_HEADER *)((ACL *)acl + 1))->AceType = ACCESS_DENIED_ACE_TYPE;
    ((ACE_HEADER *)((BYTE *)((ACL *)acl + 1) + 36))->AceType = ACCESS_DENIED_ACE_TYPE;
    CHECK(CreateDirectoryW(L"closed", &sa) && entries(L"closed") == 3, "a closed directory");
    CHECK(give(L"closed", 4, FILE_ALL_ACCESS) && entries(L"closed") == 5, "its new list: %d entries, not 5", entries(L"closed"));
    CHECK(RemoveDirectoryW(L"closed"), "the closed directory goes");
}

#define MOST 1819   /* 65,512 bytes, with the owner and the group more than any file system keeps with a file (64 KB) */
#define READS (FILE_GENERIC_READ | DELETE | WRITE_DAC | WRITE_OWNER)
static BOOL opens(const WCHAR *n, DWORD access)
{
    HANDLE h = CreateFileW(n, access, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return h != INVALID_HANDLE_VALUE;
}
static BOOL make(const WCHAR *n)
{
    HANDLE h = CreateFileW(n, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CloseHandle(h);
    return h != INVALID_HANDLE_VALUE;
}
static void kept(const WCHAR *n, int want, const char *when)
{
    int is = entries(n);
    CHECK(is == want, "%s: %d entries, not %d", when, is, want);
    CHECK(opens(n, GENERIC_READ) && !opens(n, GENERIC_WRITE), "%s: open for reading %d, for writing %d", when, opens(n, GENERIC_READ), opens(n, GENERIC_WRITE));
}
static int lose_lists(void)   /* how many there were */
{
    char dir[MAX_PATH] = "Z:", p[MAX_PATH];
    CHECK(GetEnvironmentVariableA("TITANIA_PREFIX", dir + 2, MAX_PATH - 20), "TITANIA_PREFIX");
    strcat(dir, "\\security");
    int n = 0;
    while (n < 100 && find(dir, "", 0, p) && DeleteFileA(p)) n++;
    return n;
}
static void any_length(void)
{
    lose_lists();   /* of other tests with this prefix */
    CHECK(make(L"a.txt") && give(L"a.txt", MOST, READS), "a file with %d entries", MOST + 1);
    kept(L"a.txt", MOST + 1, "a long list");
    CHECK(MoveFileW(L"a.txt", L"b.txt"), "a move");
    kept(L"b.txt", MOST + 1, "after a move");
    CHECK(CreateHardLinkW(L"c.txt", L"b.txt", NULL), "a second name");
    kept(L"c.txt", MOST + 1, "a second name");
    CHECK(give(L"c.txt", MOST - 1, READS), "another list through the second name");
    kept(L"b.txt", MOST, "changed through the second name");
    CHECK(DeleteFileW(L"c.txt"), "the second name goes");
    kept(L"b.txt", MOST, "after the second name went");
    CHECK(make(L"new.txt") && give(L"b.txt", MOST, READS | FILE_GENERIC_WRITE) && ReplaceFileW(L"b.txt", L"new.txt", L"bak.txt", 0, NULL, NULL), "ReplaceFile");
    CHECK(entries(L"b.txt") == MOST + 1 && entries(L"bak.txt") == MOST + 1, "ReplaceFile: %d entries, the backup %d", entries(L"b.txt"), entries(L"bak.txt"));
    CHECK(give(L"b.txt", 2, READS), "a short list again");
    kept(L"b.txt", 3, "a short list");
    CHECK(CreateDirectoryW(L"d", NULL) && give(L"d", MOST, FILE_ALL_ACCESS) && entries(L"d") == MOST + 1, "a directory: %d entries", entries(L"d"));
    CHECK(RemoveDirectoryW(L"d"), "the directory goes");

    /* a list is stored once, however many files have it; somebody deletes what is stored */
    CHECK(give(L"b.txt", MOST, READS), "the long list");
    int stored = lose_lists();
    CHECK(stored == 4, "%d lists are stored, not 4", stored);   /* a.txt, c.txt, ReplaceFile, d; b.txt has a.txt's */
    CHECK(opens(L"b.txt", GENERIC_READ) && opens(L"b.txt", GENERIC_WRITE), "its list is lost: the user's own file does not open");
    CHECK(make(L"a.txt") && entries(L"b.txt") == entries(L"a.txt"), "its list is lost: %d entries, a new file has %d", entries(L"b.txt"), entries(L"a.txt"));
    DeleteFileW(L"a.txt");
    CHECK(give(L"b.txt", 1, READS), "its owner gives a new list");
    kept(L"b.txt", 2, "after the loss");
    CHECK(give(L"b.txt", MOST, READS), "the long list again");
    kept(L"b.txt", MOST + 1, "stored again");
    DeleteFileW(L"b.txt"); DeleteFileW(L"bak.txt");
}

static struct { void *back; char *volatile used; BOOL ok; } fiber;
static void WINAPI replaces(void *p)
{
    (void)p;
    /* (StackLimit, as it was: a fiber's stack grows now, and 60 KB above its StackLimit is not its end) */
    ULONG_PTR low = *(ULONG_PTR *)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C)) + 0x8000;
    fiber.used = __builtin_alloca((ULONG_PTR)&low - low - 60 * 1024);
    fiber.ok = ReplaceFileW(L"doc.txt", L"new.txt", NULL, 0, NULL, NULL);
    SwitchToFiber(fiber.back);
}
static void small_stack(void)
{
    CHECK(make(L"doc.txt") && make(L"new.txt") && give(L"doc.txt", 50, FILE_ALL_ACCESS), "two files");
    fiber.back = ConvertThreadToFiber(NULL);
    void *f = CreateFiberEx(0x40000, 0x40000, 0, replaces, NULL);
    CHECK(fiber.back && f, "a fiber");
    SwitchToFiber(f);
    CHECK(fiber.ok && entries(L"doc.txt") == 51, "ReplaceFile: %d, %d entries, not 51", fiber.ok, entries(L"doc.txt"));
    DeleteFiber(f);
    ConvertFiberToThread();
    DeleteFileW(L"doc.txt");
}

int main(void)
{
    WCHAR dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    lstrcatW(dir, L"acclists1440");
    CreateDirectoryW(dir, NULL);
    CHECK(SetCurrentDirectoryW(dir), "a directory of its own");
    beside_the_old_one();
    nothing_kept();
    any_length();
    small_stack();   /* the last: the bug ends the program */
    SetCurrentDirectoryW(L"\\");
    CHECK(RemoveDirectoryW(dir), "nothing is left");
    printf(fails ? "TEST_ACCESS_LISTS_1440 FAILED: %d\n" : "TEST_ACCESS_LISTS_1440 OK\n", fails);
    return fails != 0;
}
