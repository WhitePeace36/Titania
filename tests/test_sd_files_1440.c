/* A file, directory or saved registry key gets the descriptor that the program gives, or it is not made; and a file that
 * another one replaces keeps its descriptor. (Bug: a descriptor that did not fit was left out with success, and with it
 * the older one; SHCreateDirectoryEx and RegSaveKey never looked at it; ReplaceFile and transactions lost it.) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { DWORD e_ = GetLastError(); if (!(c)) { fails++; printf("FAIL line %d (error %lu): ", __LINE__, (unsigned long)e_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define API(ret, name, args) typedef ret (WINAPI *name##_t) args; static name##_t p##name
API(int, SHCreateDirectoryExW, (HWND, const WCHAR *, const SECURITY_ATTRIBUTES *));
API(HANDLE, CreateTransaction, (SECURITY_ATTRIBUTES *, GUID *, DWORD, DWORD, DWORD, DWORD, WCHAR *));
API(BOOL, CommitTransaction, (HANDLE));
#define GET(dll, name) do { p##name = (name##_t)(void *)GetProcAddress(LoadLibraryA(dll), #name); CHECK(p##name != NULL, #name); } while (0)

/* `n` entries that give strangers everything, one that gives everybody `everybody` */
static SECURITY_ATTRIBUTES *with(int n, DWORD everybody)
{
    static DWORD acl[65536 / 4];
    static SECURITY_DESCRIPTOR sd;
    static SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY }, world = { SECURITY_WORLD_SID_AUTHORITY };
    PSID stranger = NULL, all = NULL;
    AllocateAndInitializeSid(&nt, 5, 21, 1, 2, 3, 4, 0, 0, 0, &stranger);   /* an entry of 36 bytes */
    AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &all);
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl((ACL *)acl, 65532, ACL_REVISION);
    BOOL ok = TRUE;
    for (int i = 0; i < n; i++) ok &= AddAccessAllowedAce((ACL *)acl, ACL_REVISION, FILE_ALL_ACCESS, stranger);
    ok &= AddAccessAllowedAce((ACL *)acl, ACL_REVISION, everybody, all);
    CHECK(ok, "an ACL of %d entries", n + 1);
    ((ACL *)acl)->AclSize = (WORD)(8 + 36 * n + 20);
    SetSecurityDescriptorDacl(&sd, TRUE, (ACL *)acl, FALSE);
    static struct { TOKEN_USER u; BYTE sid[SECURITY_MAX_SID_SIZE]; } me;   /* the owner, so that the longest one is over 65,536 bytes in all */
    HANDLE t = NULL;
    DWORD got;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t);
    CHECK(GetTokenInformation(t, TokenUser, &me, sizeof me, &got), "the user");
    CloseHandle(t);
    SetSecurityDescriptorOwner(&sd, me.u.User.Sid, FALSE);
    FreeSid(stranger); FreeSid(all);
    return &sa;
}
#define MOST 1819   /* a DACL of 65,512 bytes: more than any file system here keeps beside a file */
#define SEEN (FILE_GENERIC_READ | DELETE | WRITE_DAC)
static int entries(const WCHAR *name)   /* of its DACL; -1: it has none, -2: it cannot be read */
{
    static BYTE b[70000];
    DWORD n = 0;
    BOOL present = FALSE, def;
    ACL *acl = NULL;
    if (!GetFileSecurityW(name, DACL_SECURITY_INFORMATION, b, sizeof b, &n) || !GetSecurityDescriptorDacl(b, &present, &acl, &def)) return -2;
    return present && acl ? acl->AceCount : -1;
}
static BOOL there(const WCHAR *n) { return GetFileAttributesW(n) != INVALID_FILE_ATTRIBUTES; }
static BOOL writable(const WCHAR *n)
{
    HANDLE h = CreateFileW(n, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return h != INVALID_HANDLE_VALUE;
}
static BOOL make(const WCHAR *n, const char *text, SECURITY_ATTRIBUTES *sa)
{
    DWORD got;
    HANDLE h = CreateFileW(n, GENERIC_READ | GENERIC_WRITE, 7, sa, CREATE_NEW, 0, NULL);
    BOOL ok = h != INVALID_HANDLE_VALUE && WriteFile(h, text, (DWORD)strlen(text), &got, NULL);
    CloseHandle(h);
    return ok;
}

static void too_long(void)
{
    for (int disp = CREATE_NEW; disp <= OPEN_ALWAYS; disp += disp == CREATE_ALWAYS ? 2 : 1) {
        HANDLE h = CreateFileW(L"long.txt", GENERIC_READ | GENERIC_WRITE, 7, with(MOST, SEEN), disp, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) CHECK(GetLastError() == ERROR_DISK_FULL && !there(L"long.txt"), "disposition %d: refused, the file is there: %d", disp, there(L"long.txt"));
        else { CloseHandle(h); CHECK(entries(L"long.txt") == MOST + 1, "disposition %d: made with %d entries, not %d", disp, entries(L"long.txt"), MOST + 1); }
        DeleteFileW(L"long.txt");
    }
    if (CreateDirectoryW(L"long", with(MOST, SEEN))) CHECK(entries(L"long") == MOST + 1, "CreateDirectory: made with %d entries, not %d", entries(L"long"), MOST + 1);
    else CHECK(GetLastError() == ERROR_DISK_FULL && !there(L"long"), "CreateDirectory: refused, the directory is there: %d", there(L"long"));
    RemoveDirectoryW(L"long");

    /* a change that cannot be kept fails, and what was there stays */
    CHECK(make(L"short.txt", "x", with(3, SEEN)) && entries(L"short.txt") == 4 && !writable(L"short.txt"), "a file with 4 entries");
    BOOL ok = SetFileSecurityW(L"short.txt", DACL_SECURITY_INFORMATION, with(MOST, SEEN)->lpSecurityDescriptor);
    if (!ok) CHECK(GetLastError() == ERROR_DISK_FULL, "SetFileSecurity");
    CHECK(entries(L"short.txt") == (ok ? MOST + 1 : 4), "SetFileSecurity gave %d, then %d entries", ok, entries(L"short.txt"));
    CHECK(!writable(L"short.txt"), "after SetFileSecurity: open to everybody");
    DeleteFileW(L"short.txt");
}

static void replaced(void)
{
    char b[8] = "";
    DWORD got;
    CHECK(make(L"doc.txt", "old", with(3, SEEN | FILE_GENERIC_WRITE)) && make(L"new.txt", "new", NULL), "two files");
    CHECK(ReplaceFileW(L"doc.txt", L"new.txt", L"bak.txt", 0, NULL, NULL), "ReplaceFile");
    HANDLE h = CreateFileW(L"doc.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ReadFile(h, b, 3, &got, NULL) && !memcmp(b, "new", 3), "the new content");
    CloseHandle(h);
    CHECK(entries(L"doc.txt") == 4 && entries(L"bak.txt") == 4, "ReplaceFile: %d entries, the backup %d, not 4", entries(L"doc.txt"), entries(L"bak.txt"));
    DeleteFileW(L"bak.txt");

    /* the protection of the replaced file, not the replacement's */
    CHECK(make(L"plain.txt", "old", NULL) && make(L"new.txt", "new", with(9, SEEN | FILE_GENERIC_WRITE)), "two more files");
    int before = entries(L"plain.txt");
    CHECK(ReplaceFileW(L"plain.txt", L"new.txt", NULL, 0, NULL, NULL) && entries(L"plain.txt") == before, "ReplaceFile of a plain file: %d entries, not %d", entries(L"plain.txt"), before);
    DeleteFileW(L"plain.txt");

    for (int disp = CREATE_ALWAYS; disp <= TRUNCATE_EXISTING; disp++) {   /* writing in a transaction makes a new file in the end */
        HANDLE tx = pCreateTransaction(NULL, NULL, 0, 0, 0, 0, NULL);
        h = CreateFileTransactedW(L"doc.txt", GENERIC_READ | GENERIC_WRITE, 7, NULL, disp, 0, NULL, tx, NULL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "tx", 2, &got, NULL), "CreateFileTransacted, disposition %d", disp);
        CloseHandle(h);
        CHECK(pCommitTransaction(tx) && entries(L"doc.txt") == 4, "after a transaction, disposition %d: %d entries, not 4", disp, entries(L"doc.txt"));
        CloseHandle(tx);
        h = CreateFileW(L"doc.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        DWORD size = GetFileSize(h, NULL);
        CloseHandle(h);
        CHECK(size == 2 || (size == 4 && disp == OPEN_EXISTING), "disposition %d: %lu bytes", disp, (unsigned long)size);
    }
    HANDLE tx = pCreateTransaction(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(MoveFileTransactedW(L"doc.txt", L"moved.txt", NULL, NULL, 0, tx) && pCommitTransaction(tx), "MoveFileTransacted");
    CloseHandle(tx);
    CHECK(!there(L"doc.txt") && entries(L"moved.txt") == 4, "moved in a transaction: %d entries, not 4", entries(L"moved.txt"));
    DeleteFileW(L"moved.txt");
}

static void other_makers(void)
{
    WCHAR way[MAX_PATH], mid[MAX_PATH], end[MAX_PATH];
    GetFullPathNameW(L"way", MAX_PATH, way, NULL);
    lstrcpyW(mid, way); lstrcatW(mid, L"\\mid");
    lstrcpyW(end, mid); lstrcatW(end, L"\\end");
    int r = pSHCreateDirectoryExW(NULL, end, with(3, FILE_ALL_ACCESS));
    CHECK(!r && entries(end) == 4 && entries(mid) == 4 && entries(way) == 4, "SHCreateDirectoryEx: %d, entries %d %d %d, not 4", r, entries(way), entries(mid), entries(end));
    RemoveDirectoryW(end); RemoveDirectoryW(mid); RemoveDirectoryW(way);
    r = pSHCreateDirectoryExW(NULL, way, with(MOST, SEEN));
    if (r) CHECK(r == ERROR_DISK_FULL && !there(way), "SHCreateDirectoryEx, a long one: %d, the directory is there: %d", r, there(way));
    else CHECK(entries(way) == MOST + 1, "SHCreateDirectoryEx, a long one: %d entries", entries(way));
    RemoveDirectoryW(way);
    static const SECURITY_DESCRIPTOR two = { 2 };
    SECURITY_ATTRIBUTES bad = { sizeof bad, (void *)&two, FALSE };
    r = pSHCreateDirectoryExW(NULL, way, &bad);
    CHECK(r == 1305 /* ERROR_UNKNOWN_REVISION */ && !there(way), "SHCreateDirectoryEx, a descriptor of revision 2: %d", r);
    RemoveDirectoryW(way);

    HANDLE t = NULL;
    TOKEN_PRIVILEGES tp = { 1, { { { 0, 0 }, SE_PRIVILEGE_ENABLED } } };
    HKEY k = NULL;
    LookupPrivilegeValueA(NULL, "SeBackupPrivilege", &tp.Privileges[0].Luid);
    OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &t);
    CHECK(AdjustTokenPrivileges(t, FALSE, &tp, 0, NULL, NULL) && !GetLastError(), "SeBackupPrivilege");
    CloseHandle(t);
    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\sdfiles1440", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL), "a key");
    LONG e = RegSaveKeyW(k, L"saved.hiv", with(3, SEEN));
    CHECK(!e && entries(L"saved.hiv") == 4 && !writable(L"saved.hiv"), "RegSaveKey: %ld, %d entries, not 4", (long)e, entries(L"saved.hiv"));
    DeleteFileW(L"saved.hiv");
    e = RegSaveKeyExW(k, L"saved.hiv", &bad, 2);
    CHECK(e == 1305 && !there(L"saved.hiv"), "RegSaveKeyEx, a descriptor of revision 2: %ld", (long)e);
    DeleteFileW(L"saved.hiv");
    RegCloseKey(k);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\sdfiles1440");
}

int main(void)
{
    WCHAR dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    lstrcatW(dir, L"sdfiles1440");
    CreateDirectoryW(dir, NULL);
    CHECK(SetCurrentDirectoryW(dir), "a directory of its own");
    GET("shell32", SHCreateDirectoryExW); GET("ktmw32", CreateTransaction); GET("ktmw32", CommitTransaction);
    too_long();
    replaced();
    other_makers();
    SetCurrentDirectoryW(L"\\");
    CHECK(RemoveDirectoryW(dir), "nothing is left");
    printf(fails ? "TEST_SD_FILES_1440 FAILED: %d\n" : "TEST_SD_FILES_1440 OK\n", fails);
    return fails != 0;
}
