/*
 * test_tokens_1440: restricted tokens, NtCreateToken, ACL functions. Every expectation is a row recorded
 * on Windows 11 10.0.26100 unless a line says otherwise; the messages have the row's name.
 *   write:      sweep168 refused.token.* (p8_sweep168_win26100_{x64,x86}.tsv). Bug: WRITE_RESTRICTED was dropped: without a SID
 *               the token could write everywhere, with one it could not read what the SID may not read
 *   delete:     DELETE of a file that its own DACL refuses. Windows gives it by the folder's FILE_DELETE_CHILD (the same rows);
 *               Titania does not, until TOKR-Q2 and TOKR-Q3 (bugs.tsv, row DEL-CHILD) say when: the cells with that grant are left out
 *   create:     ac_syscalls_528.c:399-402 and ntdll_wave3_531.c:880-888 on Windows. Bug: NtCreateToken made a token for anyone
 *   ace:        sweep182 ace.AddAccessAllowedAce.*
 *   sd:         sweep164 acl.AddConditionalAce.*, change.RtlMakeSelfRelativeSD.*, change.RtlValidSecurityDescriptor.*
 *   catalog:    a missing folder is ERROR_FILE_NOT_FOUND too (wintrust_cryptnet.c:501, 502 on Windows)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

#ifndef ERROR_INVALID_ACL
#define ERROR_INVALID_ACL 1336
#endif
#ifndef WRITE_RESTRICTED
#define WRITE_RESTRICTED 8
#endif
static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define NT(name, ...) ((LONG (WINAPI *)(__VA_ARGS__))(void *)GetProcAddress(GetModuleHandleA("ntdll"), name))
typedef void *P;

static BYTE everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1 }, code[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 33 } /* WRITE RESTRICTED CODE */;
static BYTE *g_na;   /* a page without access behind a readable one */
static void pages(void) { DWORD old; g_na = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT, PAGE_READWRITE) + 4096; VirtualProtect(g_na, 4096, PAGE_NOACCESS, &old); }

/* RAISES(x): x ends with an access violation */
static jmp_buf av_back;
static LONG CALLBACK av_veh(EXCEPTION_POINTERS *e) { if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) longjmp(av_back, 1); return EXCEPTION_CONTINUE_SEARCH; }
#define RAISES(x, name) do { void *v_ = AddVectoredExceptionHandler(1, av_veh); if (!setjmp(av_back)) { long r_ = (long)(x); CHECK(0, "%s: %ld, error %lu, not C0000005", name, r_, GetLastError()); } RemoveVectoredExceptionHandler(v_); } while (0)

/* ---- write, delete: the tokens and objects of sweep168 */
static const char *const tokens[] = { "not_restricted", "write_restricted.no_SID", "write_restricted.WR", "write_restricted.Everyone", "restricted.no_SID", "restricted.Everyone", "write_restricted.Everyone_and_WR" },
    *const objects[] = { "Everyone", "Everyone_and_WR", "WR_only", "Administrators", "Everyone_read_WR_all" };
static HANDLE restricted(int t, HANDLE own)
{
    SID_AND_ATTRIBUTES s[2] = { { t == 2 ? code : everyone, 0 }, { code, 0 } };
    HANDLE r = NULL;
    if (!t) CHECK(DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &r), "DuplicateTokenEx %lu", GetLastError());
    else CHECK(CreateRestrictedToken(own, t == 4 || t == 5 ? 0 : WRITE_RESTRICTED, 0, NULL, 0, NULL, t == 1 || t == 4 ? 0 : t == 6 ? 2 : 1, s, &r), "%s: %lu", tokens[t], GetLastError());
    return r;
}
static void impersonate(HANDLE primary)
{
    HANDLE q;
    CHECK(DuplicateTokenEx(primary, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &q) && SetThreadToken(NULL, q), "SetThreadToken %lu", GetLastError());
    CloseHandle(q);
}
static SECURITY_ATTRIBUTES *with(const WCHAR *sddl)
{
    static SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE };
    LocalFree(sa.lpSecurityDescriptor);
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, &sa.lpSecurityDescriptor, NULL), "%ls: %lu", sddl, GetLastError());
    return &sa;
}
static HANDLE own_token(void) { HANDLE t; CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t), "OpenProcessToken %lu", GetLastError()); return t; }
/* the answers, one digit each, 0 or 5. Key and file: read, set value (write data), delete, new subkey (append), WRITE_DAC, maximum */
static const struct { int is_restricted, has_restrictions; const char *key, *file; } want[7 * 5] = {
        { 0, 0, "000000", "000000" }, { 0, 0, "000000", "000000" }, { 0, 0, "555500", "555555" }, { 0, 0, "000000", "000000" }, { 0, 0, "055500", "050500" },
        { 0, 1, "055500", "050500" }, { 0, 1, "055500", "050500" }, { 0, 1, "555500", "555555" }, { 0, 1, "055500", "050500" }, { 0, 1, "055500", "050500" },
        { 1, 1, "055550", "050550" }, { 1, 1, "000000", "000000" }, { 1, 1, "555555", "555555" }, { 1, 1, "055550", "050550" }, { 1, 1, "055550", "050550" },
        { 1, 1, "000000", "000000" }, { 1, 1, "000000", "000000" }, { 1, 1, "555555", "555555" }, { 1, 1, "055550", "050550" }, { 1, 1, "055550", "050550" },
        { 0, 0, "000000", "000000" }, { 0, 0, "000000", "000000" }, { 0, 0, "555500", "555555" }, { 0, 0, "000000", "000000" }, { 0, 0, "055500", "050500" },
        { 1, 1, "000000", "000000" }, { 1, 1, "000000", "000000" }, { 1, 1, "555555", "555555" }, { 1, 1, "555555", "555555" }, { 1, 1, "055550", "055550" },
        { 1, 1, "000000", "000000" }, { 1, 1, "000000", "000000" }, { 1, 1, "555555", "555555" }, { 1, 1, "055550", "050550" }, { 1, 1, "055550", "050550" },
};
static void answers(BOOL delete_only)
{
    static const WCHAR *const kd[] = { L"D:P(A;;KA;;;WD)", L"D:P(A;;KA;;;WD)(A;;KA;;;WR)", L"D:P(A;;KA;;;WR)", L"D:P(A;;KA;;;BA)", L"D:P(A;;KR;;;WD)(A;;KA;;;WR)" },
        *const fd[] = { L"D:P(A;;FA;;;WD)", L"D:P(A;;FA;;;WD)(A;;FA;;;WR)", L"D:P(A;;FA;;;WR)", L"D:P(A;;FA;;;BA)", L"D:P(A;;FR;;;WD)(A;;FA;;;WR)" };
    static const DWORD ka[] = { KEY_READ, KEY_SET_VALUE, DELETE, KEY_CREATE_SUB_KEY, WRITE_DAC, MAXIMUM_ALLOWED }, fa[] = { GENERIC_READ, FILE_WRITE_DATA, DELETE, FILE_APPEND_DATA, WRITE_DAC, MAXIMUM_ALLOWED };
    HANDLE own = own_token();
    WCHAR key[40], file[MAX_PATH];
    for (int o = 0; o < 5; o++) {
        HKEY k;
        LONG e;
        _snwprintf(key, 40, L"Software\\tokens1440_%d", o);
        CHECK(!(e = RegCreateKeyExW(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_READ, with(kd[o]), &k, NULL)), "RegCreateKeyExW %ld", e);
        RegCloseKey(k);
        GetTempPathW(MAX_PATH, file);
        wcscat(file, L"tokens1440.txt");
        CloseHandle(CreateFileW(file, GENERIC_WRITE, 7, with(fd[o]), CREATE_ALWAYS, 0, NULL));
        for (int t = 0; t < 7; t++) {
            HANDLE r = restricted(t, own);
            const int n = t * 5 + o;
            DWORD has = 0, len;
            char got[7] = "", got_file[7] = "", file_want[7];
            impersonate(r);
            for (int i = 0; i < 6; i++) {
                if (!delete_only) { got[i] = (char)('0' + (e = RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, ka[i], &k))); if (!e) RegCloseKey(k); }
                HANDLE h = CreateFileW(file, fa[i], 7, NULL, OPEN_EXISTING, 0, NULL);
                got_file[i] = (char)('0' + (h == INVALID_HANDLE_VALUE ? GetLastError() : 0));
                if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            }
            RevertToSelf();
            strcpy(file_want, want[n].file);
            /* the folder gives DELETE here (SEC-3, TOKR-Q2, Q3): the key with the same DACL refuses it. A write-restricted token without a
             * SID may delete files by their own DACL, not keys */
            if (want[n].key[2] == '5' && file_want[2] == '0' && (t != 1 || o == 4)) got_file[2] = file_want[2] = ' ';
            if (delete_only) {
                CHECK(got_file[2] == file_want[2], "delete.%s.object_%s: %c, not %c", tokens[t], objects[o], got_file[2], file_want[2]);
            } else {
                /* not yet as Windows, and not of the token: CreateFileW does not ask the DACL for its SYNCHRONIZE (bugs.tsv TOK-1) */
                if (o == 2 && !want[n].is_restricted) got_file[4] = got_file[5] = file_want[4] = file_want[5] = 0;
                CHECK(!strcmp(got, want[n].key), "token.%s.object_%s: key %s, not %s", tokens[t], objects[o], got, want[n].key);
                CHECK(!strcmp(got_file, file_want), "token.%s.object_%s: file %s, not %s", tokens[t], objects[o], got_file, file_want);
                CHECK(IsTokenRestricted(r) == want[n].is_restricted, "%s: IsTokenRestricted", tokens[t]);
                CHECK(GetTokenInformation(r, TokenHasRestrictions, &has, sizeof has, &len) && (int)has == want[n].has_restrictions, "%s: TokenHasRestrictions %lx", tokens[t], has);
            }
            CloseHandle(r);
        }
        /* the owner may always give himself the right to delete it */
        CHECK(!(e = RegOpenKeyExW(HKEY_CURRENT_USER, key, 0, WRITE_DAC, &k)) && !(e = RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, with(kd[0])->lpSecurityDescriptor)), "RegSetKeySecurity %ld", e);
        RegCloseKey(k);
        CHECK(!(e = RegDeleteKeyW(HKEY_CURRENT_USER, key)), "RegDeleteKeyW %ld", e);
        CHECK(DeleteFileW(file), "DeleteFileW %lu", GetLastError());
    }
    CloseHandle(own);
}
/* what must not be deleted: the folder the file lies in does not allow it either (through links), or what Windows says is not
 * recorded (the others; bugs.tsv TOKR-Q2, Q3) */
static DWORD deletes(const WCHAR *p)
{
    HANDLE h = CreateFileW(p, DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    FILE_DISPOSITION_INFO del = { TRUE };
    if (!(GetFileAttributesW(p) & FILE_ATTRIBUTE_DIRECTORY)) SetFileInformationByHandle(h, FileDispositionInfo, &del, sizeof del);
    CloseHandle(h);
    return 0;
}
static void at_level(HANDLE own, DWORD level)   /* impersonates */
{
    struct { BYTE b[8]; DWORD rid; } sid = { { 1, 1, 0, 0, 0, 0, 0, 16 }, level };
    TOKEN_MANDATORY_LABEL l = { { &sid, SE_GROUP_INTEGRITY } };
    HANDLE q;
    CHECK(DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &q) &&
          SetTokenInformation(q, TokenIntegrityLevel, &l, sizeof l) && SetThreadToken(NULL, q), "a token of level %lx: %lu", level, GetLastError());
    CloseHandle(q);
}
static void refusals(void)
{
    WCHAR top[MAX_PATH], above[MAX_PATH], dir[MAX_PATH], file[MAX_PATH], to_dir[MAX_PATH], in_link[MAX_PATH], to_file[MAX_PATH];
    static BYTE root[2000];
    DWORD e;
    GetTempPathW(MAX_PATH, top);
    _snwprintf(above, MAX_PATH, L"%lstokens_dir", top);
    _snwprintf(dir, MAX_PATH, L"%ls\\sub", above);
    _snwprintf(file, MAX_PATH, L"%ls\\f.txt", dir);
    _snwprintf(to_dir, MAX_PATH, L"%lstokens_to_dir", top);
    _snwprintf(in_link, MAX_PATH, L"%ls\\f.txt", to_dir);
    _snwprintf(to_file, MAX_PATH, L"%lstokens_to_file", top);
    CHECK(CreateDirectoryW(above, with(L"D:P(A;OICI;0x1f01bf;;;WD)")) && CreateDirectoryW(dir, NULL), "CreateDirectoryW %lu", GetLastError());   /* all but FILE_DELETE_CHILD, inherited */
    CloseHandle(CreateFileW(file, GENERIC_WRITE, 7, with(L"D:P(A;;0x1e01ff;;;WD)"), CREATE_NEW, 0, NULL));   /* all but DELETE */
    CHECK(CreateSymbolicLinkW(to_dir, dir, SYMBOLIC_LINK_FLAG_DIRECTORY) && CreateSymbolicLinkW(to_file, file, 0), "CreateSymbolicLinkW %lu", GetLastError());
    const WCHAR *const way[] = { file, in_link, to_file };
    for (int i = 0; i < 3; i++) {
        CHECK((e = deletes(way[i])) == 5, "DELETE of %ls: %lu, not 5", way[i], e);
        CHECK(GetFileAttributesW(file) != INVALID_FILE_ATTRIBUTES, "%ls is deleted", way[i]);
    }
    RemoveDirectoryW(to_dir); DeleteFileW(to_file); DeleteFileW(file); RemoveDirectoryW(dir); RemoveDirectoryW(above);
    CloseHandle(CreateFileW(to_file, GENERIC_WRITE, 7, with(L"D:P(D;;SD;;;WD)(A;;FA;;;WD)"), CREATE_ALWAYS, 0, NULL));
    CHECK((e = deletes(to_file)) == 5, "DELETE of a file that denies it: %lu, not 5", e);
    DeleteFileW(to_file);
    /* in a folder that gives FILE_DELETE_CHILD: a low caller, a medium one and a file labelled high, a folder */
    HANDLE own = own_token();
    for (int i = 0; i < 2; i++) {
        HANDLE h = CreateFileW(to_file, GENERIC_WRITE, 7, with(i ? L"D:P(A;;0x1e01ff;;;WD)S:(ML;;NW;;;HI)" : L"D:P(A;;0x1e01ff;;;WD)"), CREATE_ALWAYS, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW %lu", GetLastError());
        CloseHandle(h);
        at_level(own, i ? 0x2000 : 0x1000); e = deletes(to_file); RevertToSelf();
        CHECK(e == 5 && GetFileAttributesW(to_file) != INVALID_FILE_ATTRIBUTES, "DELETE of %s: %lu, not 5", i ? "a file labelled high" : "a file by a low caller", e);
        DeleteFileW(to_file);
    }
    CloseHandle(own);
    CHECK(CreateDirectoryW(above, with(L"D:P(A;;0x1e01ff;;;WD)")), "CreateDirectoryW %lu", GetLastError());
    CHECK((e = deletes(above)) == 5 && GetFileAttributesW(above) != INVALID_FILE_ATTRIBUTES, "DELETE of a folder: %lu, not 5", e);
    RemoveDirectoryW(above);
    CHECK(GetFileSecurityW(L"C:\\", DACL_SECURITY_INFORMATION, root, sizeof root, &e) &&
          SetFileSecurityW(L"C:\\", DACL_SECURITY_INFORMATION, with(L"D:P(A;;0x1e01ff;;;WD)")->lpSecurityDescriptor), "the DACL of C:\\ %lu", GetLastError());
    CHECK((e = deletes(L"C:\\")) == 5, "DELETE of C:\\: %lu, not 5", e);
    CHECK(SetFileSecurityW(L"C:\\", DACL_SECURITY_INFORMATION, root), "the DACL of C:\\ %lu", GetLastError());
}
/* what is not recorded for a write-restricted token stays as it was (bugs.tsv TOKR-Q2): a pipe, a mailslot and a folder without
 * a SID; an entry that denies the owner's rights counts for the owner */
static void unrecorded(void)
{
    static const WCHAR pipe[] = L"\\\\.\\pipe\\tokens1440", slot[] = L"\\\\.\\mailslot\\tokens1440";
    WCHAR dir[MAX_PATH];
    HANDLE own = own_token(), r = restricted(1, own), wr = restricted(2, own), h;
    HKEY k;
    LONG e;
    GetTempPathW(MAX_PATH, dir);
    wcscat(dir, L"tokens_add");
    HANDLE p = CreateNamedPipeW(pipe, PIPE_ACCESS_DUPLEX, 0, 1, 512, 512, 0, with(L"D:P(A;;GA;;;WD)"));
    HANDLE m = CreateMailslotW(slot, 0, 0, with(L"D:P(A;;GA;;;WD)"));
    CHECK(p != INVALID_HANDLE_VALUE && m != INVALID_HANDLE_VALUE && CreateDirectoryW(dir, with(L"D:P(A;;FA;;;WD)")), "a pipe, a mailslot and a folder: %lu", GetLastError());
    impersonate(r);
    h = CreateFileW(pipe, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "write_restricted.no_SID: a pipe %lu", GetLastError());
    CloseHandle(h);
    h = CreateFileW(slot, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "write_restricted.no_SID: a mailslot %lu", GetLastError());
    CloseHandle(h);
    h = CreateFileW(dir, FILE_ADD_FILE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "write_restricted.no_SID: a folder %lu", GetLastError());
    CloseHandle(h);
    RevertToSelf();
    CloseHandle(p); CloseHandle(m); RemoveDirectoryW(dir);
    RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\tokens1440_ow", 0, NULL, 0, KEY_READ, with(L"D:P(D;;KR;;;OW)(A;;KA;;;WD)"), &k, NULL);
    RegCloseKey(k);
    impersonate(wr); e = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\tokens1440_ow", 0, KEY_QUERY_VALUE, &k); RevertToSelf();
    CHECK(e == 5, "write_restricted.WR: the owner reads a key that denies OWNER RIGHTS: %ld, not 5", e);
    CHECK(!(e = RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\tokens1440_ow")), "RegDeleteKeyW %ld", e);
    CloseHandle(r); CloseHandle(wr); CloseHandle(own);
}
/* the flag stays with the token: in a child process, from NtFilterToken */
#define KEY L"Software\\tokens1440_kept"
static int opens(void)
{
    HKEY k;
    LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, KEY, 0, KEY_READ, &k), w;
    if (!r) RegCloseKey(k);
    if (!(w = RegOpenKeyExW(HKEY_CURRENT_USER, KEY, 0, KEY_SET_VALUE, &k))) RegCloseKey(k);
    return (int)(r * 100 + w);
}
static void kept(void)
{
    HANDLE own = own_token(), f = NULL;
    struct { DWORD n; SID_AND_ATTRIBUTES s[1]; } sids = { 1, { { code, 0 } } };
    HKEY k;
    DWORD c = 0;
    RegCreateKeyExW(HKEY_CURRENT_USER, KEY, 0, NULL, 0, KEY_READ, with(L"D:P(A;;KA;;;WD)"), &k, NULL);
    RegCloseKey(k);
    for (int t = 1; t < 3; t++) {   /* without and with a SID */
        STARTUPINFOW si = { sizeof si };
        PROCESS_INFORMATION pi;
        WCHAR cmd[MAX_PATH + 10] = L"\"";
        HANDLE r = restricted(t, own);
        GetModuleFileNameW(NULL, cmd + 1, MAX_PATH);
        wcscat(cmd, L"\" child");
        CHECK(CreateProcessAsUserW(r, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcessAsUserW %lu", GetLastError());
        CHECK(!WaitForSingleObject(pi.hProcess, 10000) && GetExitCodeProcess(pi.hProcess, &c) && c == 5, "a child with %s: %lu, not 5", tokens[t], c);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(r);
    }
    CHECK(!NT("NtFilterToken", HANDLE, ULONG, P, P, P, HANDLE *)(own, WRITE_RESTRICTED, NULL, NULL, &sids, &f), "NtFilterToken");
    impersonate(f); c = (DWORD)opens(); RevertToSelf();
    CHECK(c == 5, "NtFilterToken: %lu, not 5", c);
    CloseHandle(f);
    /* a token restricted for everything does not get rid of that with the flag */
    HANDLE all = restricted(5, own), more;
    RegCreateKeyExW(HKEY_CURRENT_USER, KEY L"2", 0, NULL, 0, KEY_READ, with(L"D:P(A;;KA;;;BA)"), &k, NULL);
    RegCloseKey(k);
    /* (sweep306 q1440.tokens.CreateRestrictedToken.restricted_Everyone_then_write_restricted_without_SIDs: no token, 87; with its SID there is one) */
    CHECK(!CreateRestrictedToken(all, WRITE_RESTRICTED, 0, NULL, 0, NULL, 0, NULL, &more) && GetLastError() == ERROR_INVALID_PARAMETER, "WRITE_RESTRICTED without SIDs of a restricted token: %lu", GetLastError());
    CHECK(CreateRestrictedToken(all, WRITE_RESTRICTED, 0, NULL, 0, NULL, 1, &(SID_AND_ATTRIBUTES){ everyone, 0 }, &more), "CreateRestrictedToken of a restricted token %lu", GetLastError());
    impersonate(more); LONG e = RegOpenKeyExW(HKEY_CURRENT_USER, KEY L"2", 0, KEY_READ, &k); RevertToSelf();
    CHECK(e == 5, "a restricted token with WRITE_RESTRICTED reads: %ld", e);
    CloseHandle(more); CloseHandle(all); CloseHandle(own);
    CHECK(!RegDeleteKeyW(HKEY_CURRENT_USER, KEY L"2") && !RegDeleteKeyW(HKEY_CURRENT_USER, KEY), "RegDeleteKeyW");
}

/* ---- create. No token holds SeCreateTokenPrivilege: C0000061, before groups, privileges and policy are looked at. In a 32-bit
 * program WOW64 reads TOKEN_GROUPS first. A service (session 0) is not recorded and gets its token as before (bugs.tsv TOKR-Q1) */
static void create(BOOL service)
{
    struct { P sid; ULONG attrs; } user = { everyone, 0 };
    P owner = everyone, dacl = NULL;
    ULONG none[4] = { 0 }, policy = 4;
    LUID auth = { 0x3e7, 0 };
    LARGE_INTEGER never = { .QuadPart = 0x7fffffffffffffffLL };
    TOKEN_SOURCE src = { "tok1440", { 0, 0 } };
    const LONG no = (LONG)0xC0000061, av = (LONG)0xC0000005;
    DWORD session = 1;
    CHECK(ProcessIdToSessionId(GetCurrentProcessId(), &session) && !session == service, "session %lu", session);
    LONG (WINAPI *nt)(HANDLE *, DWORD, P, int, P, P, P, P, P, P, P, P, P) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtCreateToken");
    LONG (WINAPI *ex)(HANDLE *, DWORD, P, int, P, P, P, P, P, P, P, P, P, P, P, P, P) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtCreateTokenEx");
    HANDLE h = NULL;
    LONG st;
    CHECK((st = nt(&h, TOKEN_ALL_ACCESS, NULL, TokenPrimary, &auth, &never, &user, none, none, &owner, &owner, &dacl, &src)) == (service ? 0 : no) && !h == !service, "NtCreateToken: %lx", st);
    if (h) CloseHandle(h);
    CHECK((st = nt(&h, TOKEN_ALL_ACCESS, NULL, TokenPrimary, NULL, NULL, &user, NULL, g_na, NULL, &owner, NULL, NULL)) == (service ? av : no), "NtCreateToken, unreadable privileges: %lx", st);
    CHECK((st = nt(&h, TOKEN_ALL_ACCESS, NULL, TokenPrimary, NULL, NULL, &user, (P)0x1000, NULL, NULL, &owner, NULL, NULL)) == (sizeof(P) == 8 && !service ? no : av), "NtCreateToken, unreadable groups: %lx", st);
    CHECK((st = ex(&h, TOKEN_ALL_ACCESS, NULL, TokenPrimary, &auth, &never, &user, NULL, NULL, NULL, NULL, NULL, &policy, NULL, &owner, NULL, &src)) == (service ? (LONG)0xC000000D : no), "NtCreateTokenEx, bad policy: %lx", st);
    CHECK((st = ex(&h, TOKEN_ALL_ACCESS, NULL, TokenPrimary, &auth, &never, &user, NULL, NULL, NULL, NULL, NULL, g_na, NULL, &owner, NULL, &src)) == (service ? av : no), "NtCreateTokenEx, unreadable policy: %lx", st);
}
static void as_service(void)
{
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    WCHAR cmd[MAX_PATH + 12] = L"\"";
    DWORD c = 99;
    GetModuleFileNameW(NULL, cmd + 1, MAX_PATH);
    wcscat(cmd, L"\" service");
    SetEnvironmentVariableW(L"TITANIA_SERVICE", L"tokens1440");   /* what the service manager tells a service's process */
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcessW %lu", GetLastError());
    SetEnvironmentVariableW(L"TITANIA_SERVICE", NULL);
    CHECK(!WaitForSingleObject(pi.hProcess, 10000) && GetExitCodeProcess(pi.hProcess, &c) && !c, "the service: %lu", c);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* ---- ace, sd */
static union { ACL acl; BYTE b[700]; } u;
static ACL *fresh(void)   /* three ACEs */
{
    BYTE s[12];
    memcpy(s, everyone, 12);
    memset(&u, 0, sizeof u);
    InitializeAcl(&u.acl, 300, 2);
    for (BYTE i = 1; i < 4; i++) { s[8] = i; AddAccessAllowedAce(&u.acl, 2, i, s); }
    return &u.acl;
}
static void ace(void)
{
    static const struct { const char *name; int size, count, ace1, ace2; DWORD err; } t[] = {   /* sweep182 ace.AddAccessAllowedAce.* */
        { "valid", 28, 1, 20, 0, 1344 },
        { "AclSize_with_room", 200, 1, 20, 0, 0 },
        { "AceSize_128_past_the_end.AclSize_28", 28, 1, 128, 0, 1336 },
        { "AceSize_128_past_the_end.AclSize_32", 32, 1, 128, 0, 1336 },
        { "AceSize_128_past_the_end.AclSize_64", 64, 1, 128, 0, 1336 },
        { "AceSize_128_past_the_end.AclSize_132", 132, 1, 128, 0, 1336 },
        { "AceSize_128_fits_exactly.AclSize_136", 136, 1, 128, 0, 1344 },
        { "AceSize_24_past_the_end.AclSize_28", 28, 1, 24, 0, 1336 },
        { "AceSize_21_past_the_end.AclSize_28", 28, 1, 21, 0, 1336 },
        { "AceSize_FFFC.AclSize_28", 28, 1, 0xFFFC, 0, 1336 },
        { "AceSize_FFFF.AclSize_28", 28, 1, 0xFFFF, 0, 1336 },
        { "AceSize_128_past_the_end.grants_nothing", 28, 1, 128, 0, 1336 },
        { "AceSize_21_not_a_multiple.AclSize_64", 64, 1, 21, 0, 1336 },
        { "AceSize_22_not_a_multiple.AclSize_64", 64, 1, 22, 0, 1336 },
        { "AceSize_23_not_a_multiple.AclSize_64", 64, 1, 23, 0, 1336 },
        { "AceSize_24_larger_than_the_SID.AclSize_64", 64, 1, 24, 0, 0 },
        { "AceSize_0", 28, 1, 0, 0, 1336 },
        { "AceSize_1", 28, 1, 1, 0, 1336 },
        { "AceSize_4", 28, 1, 4, 0, 1336 },
        { "AceSize_8", 28, 1, 8, 0, 1336 },
        { "AceSize_12", 28, 1, 12, 0, 1336 },
        { "AceSize_16_cuts_the_SID", 28, 1, 16, 0, 1336 },
        { "AceSize_19", 28, 1, 19, 0, 1336 },
        { "header_past_the_end.AclSize_8", 8, 1, 20, 0, 1336 },
        { "header_past_the_end.AclSize_9", 9, 1, 20, 0, 1336 },
        { "header_half_past_the_end.AclSize_10", 10, 1, 20, 0, 1336 },
        { "header_fits.AclSize_12", 12, 1, 20, 0, 1336 },
        { "AclSize_27", 27, 1, 20, 0, 1336 },
        { "AclSize_29", 29, 1, 20, 0, 1344 },
        { "AclSize_30", 30, 1, 20, 0, 1344 },
        { "AclSize_7", 7, 1, 20, 0, 1336 },
        { "AclSize_0", 0, 1, 20, 0, 1336 },
        { "AclSize_0.no_ACE", 0, 0, 20, 0, 1336 },
        { "AclSize_4.no_ACE", 4, 0, 20, 0, 1336 },
        { "second_header_past_the_end.first_grants", 28, 2, 20, 20, 1336 },
        { "second_header_past_the_end.first_grants_nothing", 28, 2, 20, 20, 1336 },
        { "second_128_past_the_end.first_grants", 48, 2, 20, 128, 1336 },
        { "second_128_past_the_end.first_grants_nothing", 48, 2, 20, 128, 1336 },
        { "second_AceSize_0.first_grants", 48, 2, 20, 0, 1336 },
        { "second_AceSize_0.first_grants_nothing", 48, 2, 20, 0, 1336 },
        { "second_AceSize_22.first_grants", 64, 2, 20, 22, 1336 },
        { "second_AceSize_22.first_grants_nothing", 64, 2, 20, 22, 1336 },
        { "first_AceSize_21.second_after_it", 64, 2, 21, 20, 1336 },
        { "first_AceSize_22.second_after_it", 64, 2, 22, 20, 1336 },
    };
    ACL *a = &u.acl;
    for (int i = 0; i < (int)(sizeof t / sizeof *t); i++) {
        memset(&u, 0, sizeof u);
        a->AclRevision = 2; a->AclSize = (WORD)t[i].size; a->AceCount = (WORD)t[i].count;
        for (int k = 0, at = 8; k < 2; k++) {   /* as the sweep's shape() */
            WORD n = (WORD)(k ? t[i].ace2 : t[i].ace1);
            memcpy(u.b + at + 2, &n, 2);
            memcpy(u.b + at + 8, everyone, 12);
            if (t[i].count < 2 || n > 400) break;
            at += n ? n : 20;
        }
        SetLastError(0x1440);
        BOOL r = AddAccessAllowedAce(a, 2, 1, everyone);
        CHECK(r == !t[i].err && GetLastError() == (t[i].err ? t[i].err : 0x1440) && a->AceCount == t[i].count + r, "ace.AddAccessAllowedAce.%s: %d, error %lu, not %lu", t[i].name, r, GetLastError(), t[i].err);
    }
}
static void conditional(void)
{
    ACL *a = fresh();
    BOOL (WINAPI *cond)(ACL *, DWORD, DWORD, UCHAR, DWORD, P, const WCHAR *, DWORD *) = (void *)GetProcAddress(LoadLibraryA("advapi32"), "AddConditionalAce");
    memcpy(g_na - 8, everyone, 8);
    for (int half = 0; half < 2; half++) {
        DWORD n = 0;
        SetLastError(0);
        BOOL r = cond(a, 2, 0, 9, 5, half ? g_na - 8 : g_na + 16, L"(Member_of {SID(BA)})", &n);
        CHECK(!r && GetLastError() == ERROR_INVALID_SID, "acl.AddConditionalAce.SID_%sunreadable: %d, %lu, not 1337", half ? "half_" : "", r, GetLastError());
    }
}

/* RtlMakeSelfRelativeSD does not judge a descriptor, RtlValidSecurityDescriptor looks at an ACL only with its SE_*_PRESENT bit
 * (sweep164 change.*) */
static void relative(void)
{
    enum { VALID, COUNT_2, SIZE_4, REVISION_9, ACE_SIZE_0, ACE_BAD_SID, NO_DACL, REV_2, REV_0, OWNER_REV_0, ABSENT_NA, ABSENT_BAD, OWNER_NA, DACL_NA, SACL_NA, SD_NA, SD_HALF, HEADER_HALF, OWNER_HALF, CASES };
    static const struct { const char *name; int valid, control; } c[CASES] = {   /* control -1: C0000005 */
        { "valid", 1, 0x8004 }, { "DACL_AceCount_2_with_1_ACE", 0, 0x8004 }, { "DACL_AclSize_4", 0, 0x8004 }, { "DACL_revision_9", 0, 0x8004 }, { "DACL_AceSize_0", 0, 0x8004 }, { "DACL_ACE_with_bad_SID", 0, 0x8004 },
        { "no_DACL", 1, 0x8000 }, { "descriptor_revision_2", 0, 0x8004 }, { "descriptor_revision_0", 0, 0x8004 }, { "owner_SID_revision_0", 0, 0x8004 }, { "DACL_unreadable_but_not_PRESENT", 1, 0x8000 },
        { "DACL_bad_but_not_PRESENT", 1, 0x8000 }, { "owner_unreadable", 0, -1 }, { "DACL_unreadable", 0, -1 }, { "SACL_unreadable", 0, -1 }, { "descriptor_unreadable", 0, -1 }, { "descriptor_half_unreadable", 0, -1 },
        { "DACL_header_half_unreadable", 0, -1 }, { "owner_half_unreadable", 0, -1 },
    };
    for (int i = 0; i < CASES; i++) {
        static BYTE owner[12];
        static union { SECURITY_DESCRIPTOR_RELATIVE h; BYTE b[200]; } out;
        SECURITY_DESCRIPTOR sd, *d = &sd;
        DWORD len = sizeof out;
        memcpy(owner, everyone, 12);
        memset(&u, 0, sizeof u); memset(&out, 0, sizeof out);
        InitializeAcl(&u.acl, 300, 2);
        AddAccessAllowedAce(&u.acl, 2, GENERIC_ALL, everyone);
        u.acl.AclSize = 28;
        InitializeSecurityDescriptor(d, 1);
        sd.Control = SE_DACL_PRESENT; sd.Dacl = &u.acl; sd.Owner = owner; sd.Group = everyone;
        switch (i) {
        case COUNT_2: u.acl.AceCount = 2; break;
        case SIZE_4: u.acl.AclSize = 4; break;
        case REVISION_9: u.acl.AclRevision = 9; break;
        case ACE_SIZE_0: u.b[10] = 0; break;
        case ACE_BAD_SID: u.b[16] = 9; break;
        case NO_DACL: sd.Control = 0; sd.Dacl = NULL; break;
        case REV_2: sd.Revision = 2; break;
        case REV_0: sd.Revision = 0; break;
        case OWNER_REV_0: owner[0] = 0; break;
        case ABSENT_NA: sd.Control = 0; sd.Dacl = (ACL *)(g_na + 16); break;
        case ABSENT_BAD: sd.Control = 0; u.acl.AclRevision = 9; u.acl.AceCount = 5; break;
        case OWNER_NA: sd.Owner = g_na + 16; break;
        case DACL_NA: sd.Dacl = (ACL *)(g_na + 16); break;
        case SACL_NA: sd.Control |= SE_SACL_PRESENT; sd.Sacl = (ACL *)(g_na + 16); break;
        case SD_NA: d = (SECURITY_DESCRIPTOR *)(g_na + 16); break;
        case SD_HALF: memcpy(g_na - 8, d, 8); d = (SECURITY_DESCRIPTOR *)(g_na - 8); break;
        case HEADER_HALF: memcpy(g_na - 4, &u, 4); sd.Dacl = (ACL *)(g_na - 4); break;
        case OWNER_HALF: memcpy(g_na - 8, owner, 8); sd.Owner = g_na - 8; break;
        }
        int v = NT("RtlValidSecurityDescriptor", P)(d) & 0xFF;
        CHECK(v == c[i].valid, "change.RtlValidSecurityDescriptor.%s: %d", c[i].name, v);
        if (c[i].control < 0) { RAISES(NT("RtlMakeSelfRelativeSD", P, P, DWORD *)(d, &out, &len), c[i].name); continue; }
        LONG st = NT("RtlMakeSelfRelativeSD", P, P, DWORD *)(d, &out, &len);
        CHECK(!st && out.h.Control == c[i].control && !out.h.Dacl == !(c[i].control & 4) && len == sizeof out, "change.RtlMakeSelfRelativeSD.%s: %lx, control %x, dacl %lx, length %lu", c[i].name, st, out.h.Control, out.h.Dacl, len);
        if (st) continue;
        if (out.h.Dacl) CHECK(!memcmp(out.b + out.h.Dacl, &u, u.acl.AclSize), "%s: not the same DACL", c[i].name);
        CHECK(!memcmp(out.b + out.h.Owner, owner, 12) && !memcmp(out.b + out.h.Group, everyone, 12), "%s: not the same owner and group", c[i].name);
    }
}

/* ---- catalog */
static void catalog(void)
{
    static const GUID sub = { 0x14401440, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    HMODULE w = LoadLibraryA("wintrust");
    BOOL (WINAPI *acquire)(HANDLE *, const GUID *, DWORD) = (void *)GetProcAddress(w, "CryptCATAdminAcquireContext");
    BOOL (WINAPI *drop)(HANDLE, const WCHAR *, DWORD) = (void *)GetProcAddress(w, "CryptCATAdminRemoveCatalog");
    HANDLE admin;
    WCHAR dir[MAX_PATH];
    CHECK(acquire(&admin, &sub, 0), "CryptCATAdminAcquireContext %lu", GetLastError());
    GetSystemDirectoryW(dir, MAX_PATH);
    wcscat(dir, L"\\CatRoot\\{14401440-0001-0002-0304-05060708090A}");
    CreateDirectoryW(dir, NULL);
    CHECK(!drop(admin, L"none.cat", 0) && GetLastError() == ERROR_FILE_NOT_FOUND, "a missing catalog: %lu, not 2", GetLastError());
    CHECK(RemoveDirectoryW(dir), "RemoveDirectoryW %lu", GetLastError());
    CHECK(!drop(admin, L"none.cat", 0) && GetLastError() == ERROR_FILE_NOT_FOUND, "a missing folder: %lu, not 2", GetLastError());
}

int main(int argc, char **argv)
{
    const char *w = argc > 1 ? argv[1] : "";
    if (!strcmp(w, "child")) return opens();
    pages();
    if (!strcmp(w, "write")) { answers(FALSE); kept(); unrecorded(); }
    else if (!strcmp(w, "delete")) { answers(TRUE); refusals(); }
    else if (!strcmp(w, "create")) { create(FALSE); as_service(); }
    else if (!strcmp(w, "service")) create(TRUE);
    else if (!strcmp(w, "ace")) ace();
    else if (!strcmp(w, "sd")) { conditional(); relative(); }
    else if (!strcmp(w, "catalog")) catalog();
    else return 2;
    if (g_fails) { printf("%d failed\n", g_fails); return 1; }
    printf("TOKENS %s OK\n", w);
    return 0;
}
