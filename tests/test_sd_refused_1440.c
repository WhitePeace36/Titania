/*
 * test_sd_refused_1440: what functions answer for a security descriptor that the caller may not set, that is invalid or
 * that cannot be read. Every expectation is a row recorded on Windows 11 10.0.26100 (tools/win_probe/sweep164_oracle.c,
 * p2_sweep164_win26100_{x64,x86}.tsv; as_system.*, regcreate.*, regset.*: sweep165_oracle.c, p4_sweep165_win26100_*.tsv); the messages have
 * the row's name.
 *
 * Bugs: CreatePipe and CreateThread checked nothing (one made a pipe for everyone, the other never kept the descriptor);
 * an unreadable part was an access violation or 1338; an empty or NULL SACL needed no privilege; a bad SID was 1338;
 * AccessCheckAndAuditAlarm worked without a client token and without SeAuditPrivilege, and answered TRUE and "denied"
 * for an invalid descriptor.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

#ifndef ERROR_INVALID_ACL
#define ERROR_INVALID_ACL 1336
#endif

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static BYTE everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1 }, system_[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18 },
    foreign[28] = { 1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3 };
static BYTE me[80];
static BYTE *g_na;   /* a page without access behind a readable one */

/* one descriptor per case; err: what the creating functions answer */
enum { VALID, OWNER_SYSTEM, OWNER_FOREIGN, GROUP_FOREIGN, SACL_, SACL_EMPTY, SACL_NULL, COUNT_2, SIZE_4, REVISION_9, SIZE_LARGER, ACE_SIZE_0,
       ACE_BAD_SID, EMPTY, NULL_, NONE, REV_2, REV_0, OWNER_REV_0, OWNER_NA, GROUP_NA, DACL_NA, SACL_NA, SD_NA, SD_HALF, ACE2_NA, HEADER_HALF,
       OWNER_HALF, ABSENT_NA, ABSENT_BAD, SELF_REL, SELF_REL_ODD, CASES, NO_SD = CASES };
static const struct { const char *name; DWORD err; } cases[CASES + 1] = {
    { "valid", 0 }, { "owner_SYSTEM", ERROR_INVALID_OWNER }, { "owner_foreign", ERROR_INVALID_OWNER }, { "group_foreign", 0 },
    { "SACL", ERROR_PRIVILEGE_NOT_HELD }, { "SACL_empty", ERROR_PRIVILEGE_NOT_HELD }, { "SACL_NULL", ERROR_PRIVILEGE_NOT_HELD },
    { "DACL_AceCount_2_with_1_ACE", ERROR_INVALID_ACL }, { "DACL_AclSize_4", ERROR_INVALID_ACL }, { "DACL_revision_9", ERROR_INVALID_ACL },
    { "DACL_AclSize_larger_than_its_ACEs", 0 }, { "DACL_AceSize_0", ERROR_INVALID_ACL }, { "DACL_ACE_with_bad_SID", ERROR_INVALID_ACL },
    { "DACL_empty", 0 }, { "DACL_NULL", 0 }, { "no_DACL", 0 }, { "descriptor_revision_2", ERROR_UNKNOWN_REVISION },
    { "descriptor_revision_0", ERROR_UNKNOWN_REVISION }, { "owner_SID_revision_0", ERROR_INVALID_SID }, { "owner_unreadable", ERROR_NOACCESS },
    { "group_unreadable", ERROR_NOACCESS }, { "DACL_unreadable", ERROR_NOACCESS }, { "SACL_unreadable", ERROR_NOACCESS },
    { "descriptor_unreadable", ERROR_NOACCESS }, { "descriptor_half_unreadable", ERROR_NOACCESS }, { "DACL_second_ACE_unreadable", ERROR_NOACCESS },
    { "DACL_header_half_unreadable", ERROR_NOACCESS }, { "owner_half_unreadable", ERROR_NOACCESS }, { "DACL_unreadable_but_not_PRESENT", 0 },
    { "DACL_bad_but_not_PRESENT", 0 }, { "self_relative", 0 }, { "self_relative_odd_offsets", ERROR_NOACCESS },
    { "no_descriptor", ERROR_INVALID_SECURITY_DESCR },   /* (access checks only) */
};
static void *make(int k)
{
    static union { ACL acl; BYTE b[600]; } u, s;
    static SECURITY_DESCRIPTOR sd;
    static BYTE bad[12];
    static union { DWORD align; BYTE b[900]; } r;
    ACL *a = &u.acl;
    if (k == NO_SD) return NULL;
    memset(&u, 0, sizeof u); memset(&s, 0, sizeof s);
    InitializeSecurityDescriptor(&sd, 1);
    InitializeAcl(a, 300, 2);
    AddAccessAllowedAce(a, 2, GENERIC_ALL, everyone);
    a->AclSize = 28;
    BYTE *ace = (BYTE *)(a + 1);
    sd.Control |= SE_DACL_PRESENT;
    sd.Dacl = a; sd.Owner = me; sd.Group = me;
    if (k == SACL_ || k == SACL_EMPTY || k == SACL_NULL) {
        InitializeAcl(&s.acl, 100, 2);
        if (k == SACL_) AddAuditAccessAce(&s.acl, 2, GENERIC_ALL, everyone, TRUE, TRUE);
        sd.Control |= SE_SACL_PRESENT;
        sd.Sacl = k == SACL_NULL ? NULL : &s.acl;
    }
    switch (k) {
    case OWNER_SYSTEM: sd.Owner = system_; break;
    case OWNER_FOREIGN: sd.Owner = foreign; break;
    case GROUP_FOREIGN: sd.Group = foreign; break;
    case COUNT_2: a->AceCount = 2; break;
    case SIZE_4: a->AclSize = 4; break;
    case REVISION_9: a->AclRevision = 9; break;
    case SIZE_LARGER: a->AclSize = 400; break;
    case ACE_SIZE_0: ace[2] = 0; break;
    case ACE_BAD_SID: ace[8] = 9; break;
    case EMPTY: a->AceCount = 0; break;
    case NULL_: sd.Dacl = NULL; break;
    case NONE: sd.Dacl = NULL; sd.Control = 0; break;
    case REV_2: sd.Revision = 2; break;
    case REV_0: sd.Revision = 0; break;
    case OWNER_REV_0: memcpy(bad, everyone, 12); bad[0] = 0; sd.Owner = bad; break;
    case OWNER_NA: sd.Owner = g_na + 16; break;
    case GROUP_NA: sd.Group = g_na + 16; break;
    case DACL_NA: sd.Dacl = (ACL *)(g_na + 16); break;
    case SACL_NA: sd.Control |= SE_SACL_PRESENT; sd.Sacl = (ACL *)(g_na + 16); break;
    case SD_NA: return g_na + 16;
    case SD_HALF: memcpy(g_na - 8, &sd, 8); return g_na - 8;
    case ACE2_NA: a->AclSize = 48; a->AceCount = 2; memcpy(g_na - 28, a, 28); sd.Dacl = (ACL *)(g_na - 28); break;
    case HEADER_HALF: memcpy(g_na - 4, a, 4); sd.Dacl = (ACL *)(g_na - 4); break;
    case OWNER_HALF: memcpy(g_na - 8, me, 8); sd.Owner = g_na - 8; break;
    case ABSENT_NA: sd.Control = 0; sd.Dacl = (ACL *)(g_na + 16); break;
    case ABSENT_BAD: sd.Control = 0; a->AclRevision = 9; a->AceCount = 5; break;
    case SELF_REL: case SELF_REL_ODD: {
        DWORD l = sizeof r - 1, *dacl = (DWORD *)&r.b[16];
        CHECK(MakeSelfRelativeSD(&sd, r.b, &l), "MakeSelfRelativeSD %lu", GetLastError());
        if (k == SELF_REL_ODD) {   /* the DACL and what is behind it: one byte on */
            memmove(r.b + *dacl + 1, r.b + *dacl, sizeof r - 1 - *dacl);
            for (int i = 1; i < 3; i++) if (((DWORD *)r.b)[i] > *dacl) ((DWORD *)r.b)[i]++;
            ++*dacl;
        }
        return r.b;
    }
    }
    return &sd;
}

/* ---- the functions that create something */
#define UNTOUCHED ((HANDLE)(LONG_PTR)0x5A5A)
static DWORD WINAPI nothing(void *p) { return (DWORD)(ULONG_PTR)p; }
static WCHAR g_dir[MAX_PATH];
static const WCHAR *path(const WCHAR *n) { static WCHAR p[MAX_PATH]; wcscpy(p, g_dir); wcscat(p, n); return p; }
static BOOL c_pipe(SECURITY_ATTRIBUTES *sa, HANDLE *h)
{
    HANDLE r = UNTOUCHED, w = UNTOUCHED;
    BOOL ok = CreatePipe(&r, &w, sa, 0);
    const DWORD e = GetLastError();
    if (ok) { *h = r; CloseHandle(w); }
    else CHECK(r == UNTOUCHED && w == UNTOUCHED, "a failed CreatePipe changed the handles to %p %p", r, w);
    SetLastError(e);
    return ok;
}
static BOOL c_event(SECURITY_ATTRIBUTES *sa, HANDLE *h) { return (*h = CreateEventW(sa, TRUE, FALSE, NULL)) != NULL; }
static BOOL c_npipe(SECURITY_ATTRIBUTES *sa, HANDLE *h)
{
    WCHAR n[64];
    wsprintfW(n, L"\\\\.\\pipe\\sd_refused_%lu", GetCurrentProcessId());
    return (*h = CreateNamedPipeW(n, PIPE_ACCESS_DUPLEX, 0, 1, 100, 100, 0, sa)) != INVALID_HANDLE_VALUE;
}
static BOOL c_mapping(SECURITY_ATTRIBUTES *sa, HANDLE *h) { return (*h = CreateFileMappingW(INVALID_HANDLE_VALUE, sa, PAGE_READWRITE, 0, 4096, NULL)) != NULL; }
static BOOL c_thread(SECURITY_ATTRIBUTES *sa, HANDLE *h) { return (*h = CreateThread(sa, 0, nothing, NULL, 0, NULL)) != NULL; }
static BOOL c_file(SECURITY_ATTRIBUTES *sa, HANDLE *h)
{
    *h = CreateFileW(path(L"f"), GENERIC_READ | GENERIC_WRITE | DELETE, 7, sa, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    const DWORD e = GetLastError();
    const BOOL ok = *h != INVALID_HANDLE_VALUE;
    if (!ok) CHECK(GetFileAttributesW(path(L"f")) == INVALID_FILE_ATTRIBUTES, "a failed CreateFileW made the file");
    SetLastError(e);
    return ok;
}
static BOOL c_dir(SECURITY_ATTRIBUTES *sa, HANDLE *h)
{
    const BOOL ok = CreateDirectoryW(path(L"d"), sa);
    const DWORD e = GetLastError();
    *h = NULL;
    CHECK(RemoveDirectoryW(path(L"d")) == ok, "CreateDirectoryW gave %d, the directory is another matter", ok);
    SetLastError(e);
    return ok;
}
static const struct { const char *name; BOOL (*fn)(SECURITY_ATTRIBUTES *, HANDLE *); } creators[] = {
    { "CreatePipe", c_pipe }, { "CreateEventW", c_event }, { "CreateFileW.CREATE_ALWAYS", c_file }, { "CreateDirectoryW", c_dir },
    { "CreateNamedPipeW", c_npipe }, { "CreateFileMappingW", c_mapping }, { "CreateThread", c_thread },
};
static LONG CALLBACK on_fault(EXCEPTION_POINTERS *x)   /* a call that faults instead of answering ends the test with its name */
{
    if (x->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    printf("FAIL: an access violation instead of an answer\nTEST_SD_REFUSED_1440 FAILED\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
static void create(void)
{
    for (size_t f = 0; f < sizeof creators / sizeof *creators; f++) for (int k = 0; k < CASES; k++) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, make(k), FALSE };
        DWORD want = cases[k].err;
        if (creators[f].fn == c_thread && k == SACL_EMPTY) want = 0;
        if (creators[f].fn == c_pipe && k == EMPTY) want = ERROR_ACCESS_DENIED;
        HANDLE h = NULL;
        SetLastError(0xBAD);
        const BOOL ok = creators[f].fn(&sa, &h);
        const DWORD e = GetLastError();
        CHECK(ok == !want && (ok || e == want), "create.%s.%s: %d, error %lu, not %lu", creators[f].name, cases[k].name, ok, e, want);
        if (ok && h) {
            if (creators[f].fn == c_thread) WaitForSingleObject(h, 5000);
            CloseHandle(h);
        }
    }
}
/* SACLs without SeSecurityPrivilege: these take an empty one (sweep182, q1440.sacl.*); a NULL one nobody takes */
static void sacl(void)
{
    static const int some[] = { SACL_, SACL_EMPTY, SACL_NULL, SACL_NA };
    static const char *const fn[] = { "CreateJobObjectW", "CreateJobObjectW.named", "CreateProcessW", "DuplicateTokenEx", "CreateConsoleScreenBuffer" };
    WCHAR self[MAX_PATH];
    HANDLE t;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t), "OpenProcessToken %lu", GetLastError());
    const BOOL con = AllocConsole();
    TOKEN_PRIVILEGES on = { 1, { { { 0 }, SE_PRIVILEGE_ENABLED } } }, off = { 1 };
    CHECK(LookupPrivilegeValueW(NULL, L"SeSecurityPrivilege", &on.Privileges[0].Luid), "LookupPrivilegeValueW %lu", GetLastError());
    off.Privileges[0].Luid = on.Privileges[0].Luid;
    for (int pv = 0; pv < 2; pv++) for (int f = 0; f < 5; f++) for (int i = 0; i < 4; i++) {
        const int k = some[i];
        const DWORD want = k == SACL_EMPTY ? 0 : f == 4 && k != SACL_NA ? ERROR_ACCESS_DENIED : pv && k != SACL_NA ? 0 : cases[k].err;
        SECURITY_ATTRIBUTES sa = { sizeof sa, make(k), FALSE };
        STARTUPINFOW si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        HANDLE h = NULL;
        if (pv && (!AdjustTokenPrivileges(t, FALSE, &on, 0, NULL, NULL) || GetLastError())) { f = 5; break; }   /* not the administrator's token */
        SetLastError(0xBAD);
        switch (f) {
        case 0: h = CreateJobObjectW(&sa, NULL); break;
        case 1: h = CreateJobObjectW(&sa, L"sd_refused_1440_job"); break;
        case 2: if (CreateProcessW(self, NULL, &sa, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) h = pi.hProcess; break;
        case 3: if (!DuplicateTokenEx(t, TOKEN_ALL_ACCESS, &sa, SecurityImpersonation, TokenPrimary, &h)) h = NULL; break;
        case 4: h = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, &sa, CONSOLE_TEXTMODE_BUFFER, NULL); if (h == INVALID_HANDLE_VALUE) h = NULL; break;
        }
        const DWORD e = GetLastError();
        CHECK(!h == !!want && (h || e == want), "sacl.%s.%s.%s: %p, error %lu, not %lu", fn[f], pv ? "SeSecurityPrivilege_on" : "without_the_privilege", cases[k].name, (void *)h, e, want);
        if (pi.hProcess) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); }
        if (h) CloseHandle(h);
    }
    AdjustTokenPrivileges(t, FALSE, &off, 0, NULL, NULL);
    if (con) FreeConsole();
    CloseHandle(t);
}
/* ACLs whose sizes do not fit: what the checks say, and the two functions that take the sizes as they are (sweep182,
 * q1440.ace.*). The whole list is looked at first: a first ACE that grants does not help */
static void ace(void)
{
    static const struct { const char *name; WORD size, count, ace1, ace2; BOOL good; int at, used; } t[] = {   /* at: of the last ACE, < 0: 87; used < 0: 87 */
        { "valid", 28, 1, 20, 0, TRUE, 8, 28 }, { "AceSize_128_past_the_end.AclSize_28", 28, 1, 128, 0, FALSE, 8, 28 },
        { "AceSize_128_past_the_end.AclSize_132", 132, 1, 128, 0, FALSE, 8, 132 }, { "AceSize_128_fits_exactly.AclSize_136", 136, 1, 128, 0, TRUE, 8, 136 },
        { "AceSize_21_not_a_multiple.AclSize_64", 64, 1, 21, 0, FALSE, 8, 29 }, { "AceSize_24_larger_than_the_SID.AclSize_64", 64, 1, 24, 0, TRUE, 8, 32 },
        { "AceSize_0", 28, 1, 0, 0, FALSE, 8, 8 }, { "AceSize_16_cuts_the_SID", 28, 1, 16, 0, FALSE, 8, 24 },
        { "header_past_the_end.AclSize_8", 8, 1, 20, 0, FALSE, -8, -1 }, { "header_past_the_end.AclSize_9", 9, 1, 20, 0, FALSE, 8, 9 },
        { "AclSize_27", 27, 1, 20, 0, FALSE, 8, 27 }, { "AclSize_30", 30, 1, 20, 0, TRUE, 8, 28 }, { "AclSize_7", 7, 1, 20, 0, FALSE, -8, -1 },
        { "AclSize_0.no_ACE", 0, 0, 20, 0, FALSE, -1, 0 }, { "AclSize_4.no_ACE", 4, 0, 20, 0, FALSE, -1, 4 },
        { "second_header_past_the_end.first_grants", 28, 2, 20, 20, FALSE, -28, -1 }, { "second_128_past_the_end.first_grants", 48, 2, 20, 128, FALSE, 28, 48 },
        { "second_AceSize_0.first_grants", 48, 2, 20, 0, FALSE, 28, 28 }, { "first_AceSize_21.second_after_it", 64, 2, 21, 20, FALSE, 29, 49 },
    };
    LONG (WINAPI *nt_check)(void *, HANDLE, DWORD, GENERIC_MAPPING *, void *, DWORD *, DWORD *, LONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtAccessCheck");
    GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    HANDLE proc, imp, ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc) && DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp), "tokens %lu", GetLastError());
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        static union { ACL acl; BYTE b[400]; } u;
        const DWORD want = t[i].good ? 0 : ERROR_INVALID_ACL;
        SECURITY_DESCRIPTOR sd;
        memset(&u, 0, sizeof u);
        u.acl.AclRevision = 2; u.acl.AclSize = t[i].size; u.acl.AceCount = t[i].count;
        for (int n = 0, at = 8; n < 2; n++, at += t[i].ace1) {
            const DWORD all = FILE_ALL_ACCESS;
            if (n && t[i].count < 2) break;
            memcpy(u.b + at + 2, n ? &t[i].ace2 : &t[i].ace1, 2);
            memcpy(u.b + at + 4, &all, 4);
            memcpy(u.b + at + 8, everyone, 12);
        }
        InitializeSecurityDescriptor(&sd, 1);
        sd.Owner = sd.Group = me; sd.Control |= SE_DACL_PRESENT; sd.Dacl = &u.acl;
        for (int f = 0; f < 5; f++) {
            static const char *const fn[] = { "AccessCheck", "AccessCheckByType", "IsValidAcl", "IsValidSecurityDescriptor", "CreateEventW" };
            SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
            DWORD g = 0x5A5A5A5A, pl = 1000;
            BOOL st = 0x5A, ok = FALSE;
            BYTE ps[1000];
            HANDLE h;
            SetLastError(0xBAD);
            switch (f) {
            case 0: ok = AccessCheck(&sd, imp, FILE_READ_DATA, &gm, (PRIVILEGE_SET *)ps, &pl, &g, &st); break;
            case 1: ok = AccessCheckByType(&sd, NULL, imp, FILE_READ_DATA, NULL, 0, &gm, (PRIVILEGE_SET *)ps, &pl, &g, &st); break;
            case 2: ok = IsValidAcl(&u.acl); break;
            case 3: ok = IsValidSecurityDescriptor(&sd); break;
            case 4: ok = (h = CreateEventW(&sa, TRUE, FALSE, NULL)) != NULL; if (h) CloseHandle(h); break;
            }
            CHECK(ok == t[i].good && (ok || GetLastError() == (f == 3 ? ERROR_INVALID_SECURITY_DESCR : want)), "ace.%s.%s: %d, error %lu", fn[f], t[i].name, ok, GetLastError());
            CHECK(f > 1 || (ok ? g == FILE_READ_DATA && st == TRUE : g == 0x5A5A5A5A && st == 0x5A), "ace.%s.%s: %lx %d", fn[f], t[i].name, g, st);
        }
        DWORD g = 0x5A5A5A5A, pl = 1000;
        LONG st = 0x5A;
        BYTE ps[1000];
        const LONG r = nt_check(&sd, imp, FILE_READ_DATA, &gm, ps, &pl, &g, &st);
        CHECK(r == (t[i].good ? 0 : (LONG)0xC0000077) && (r ? g == 0x5A5A5A5A && st == 0x5A : g == FILE_READ_DATA && !st), "ace.NtAccessCheck.%s: %#lx %lx %#lx", t[i].name, r, g, st);
        SetLastError(0xBAD);
        CHECK(t[i].good || (!SetKernelObjectSecurity(ev, DACL_SECURITY_INFORMATION, &sd) && GetLastError() == want), "ace.SetKernelObjectSecurity.%s: %lu", t[i].name, GetLastError());
        void *p = NULL;
        SetLastError(0xBAD);
        BOOL ok = GetAce(&u.acl, t[i].count > 1, &p);
        CHECK(ok == (t[i].at > 0) && GetLastError() == (ok ? 0xBAD : ERROR_INVALID_PARAMETER) && p == (t[i].at == -1 ? NULL : u.b + abs(t[i].at)), "ace.GetAce.%s: %d, error %lu, %p of %p", t[i].name, ok, GetLastError(), p, (void *)&u);
        ACL_SIZE_INFORMATION z = { 77, 77, 77 };
        SetLastError(0xBAD);
        ok = GetAclInformation(&u.acl, &z, sizeof z, AclSizeInformation);
        CHECK(ok == (t[i].used >= 0) && GetLastError() == (ok ? 0xBAD : ERROR_INVALID_PARAMETER) &&
              (ok ? z.AceCount == t[i].count && z.AclBytesInUse == (DWORD)t[i].used && z.AclBytesFree == t[i].size - z.AclBytesInUse : z.AceCount == 77 && z.AclBytesInUse == 77 && z.AclBytesFree == 77),
              "ace.GetAclInformation.%s: %d, error %lu; %lu %lu %lu", t[i].name, ok, GetLastError(), z.AceCount, z.AclBytesInUse, z.AclBytesFree);
    }
    CloseHandle(imp); CloseHandle(proc); CloseHandle(ev);
}
/* the thread has the descriptor CreateThread got */
static void thread_keeps(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, make(VALID), FALSE };
    HANDLE h = CreateThread(&sa, 0, nothing, NULL, 0, NULL);
    BYTE b[400];
    DWORD n;
    ACL *acl = NULL;
    BOOL there = FALSE, def;
    CHECK(h && GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, b, sizeof b, &n) && GetSecurityDescriptorDacl(b, &there, &acl, &def), "the thread's DACL %lu", GetLastError());
    CHECK(there && acl && acl->AceCount == 1 && !memcmp((BYTE *)(acl + 1) + 8, everyone, 12), "CreateThread does not keep the DACL it got");
    WaitForSingleObject(h, 5000);
    CloseHandle(h);
}

/* ---- the functions that change something */
static void change(void)
{
    static const int some[] = { COUNT_2, SIZE_4, REVISION_9, ACE_SIZE_0, ACE_BAD_SID, REV_2, REV_0, OWNER_REV_0, OWNER_NA, GROUP_NA, DACL_NA, SD_NA, SD_HALF, ACE2_NA, HEADER_HALF, OWNER_HALF };
    const DWORD info = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE f = CreateFileW(path(L"s"), GENERIC_WRITE | DELETE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(ev && f != INVALID_HANDLE_VALUE, "an event and a file %lu", GetLastError());
    for (size_t i = 0; i < sizeof some / sizeof *some; i++) {
        const int k = some[i];
        SetLastError(0xBAD);
        BOOL ok = SetKernelObjectSecurity(ev, info, make(k));
        CHECK(!ok && GetLastError() == cases[k].err, "change.SetKernelObjectSecurity.event.%s: %d, error %lu, not %lu", cases[k].name, ok, GetLastError(), cases[k].err);
        SetLastError(0xBAD);
        ok = SetFileSecurityW(path(L"s"), info, make(k));
        CHECK(!ok && GetLastError() == cases[k].err, "change.SetFileSecurityW.%s: %d, error %lu, not %lu", cases[k].name, ok, GetLastError(), cases[k].err);
    }
    SetLastError(0xBAD);
    CHECK(!SetFileSecurityW(path(L"s"), info, make(OWNER_FOREIGN)) && GetLastError() == ERROR_INVALID_OWNER, "change.SetFileSecurityW.owner_foreign: %lu", GetLastError());
    /* the privilege comes before the descriptor */
    SetLastError(0xBAD);
    CHECK(!SetFileSecurityW(path(L"s"), info | SACL_SECURITY_INFORMATION, make(SACL_NA)) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "change.SetFileSecurityW.SACL_unreadable: %lu", GetLastError());
    CloseHandle(f); CloseHandle(ev);
}

/* ---- registry keys: answers of their own (sweep165) */
static void regcreate(void)
{
    static const int some[] = { OWNER_SYSTEM, OWNER_FOREIGN, SACL_, SACL_EMPTY, SACL_NULL, COUNT_2, SIZE_4, REVISION_9, ACE_SIZE_0, ACE_BAD_SID, REV_2, REV_0, OWNER_REV_0, OWNER_NA, GROUP_NA, DACL_NA, SACL_NA, SD_NA, SD_HALF, ACE2_NA, HEADER_HALF, OWNER_HALF, SELF_REL_ODD };
    for (size_t i = 0; i < sizeof some / sizeof *some; i++) {
        const int k = some[i];
        const BOOL sacl = k == SACL_ || k == SACL_NULL, named = k == OWNER_SYSTEM || k == OWNER_FOREIGN || k == SACL_EMPTY;   /* its own error */
        SECURITY_ATTRIBUTES sa = { sizeof sa, make(k), FALSE };
        HKEY q = (HKEY)UNTOUCHED;
        DWORD disp = 77;
        const LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\sd_refused_1440", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, &sa, &q, &disp);
        CHECK(r == (LONG)(sacl ? ERROR_ACCESS_DENIED : named ? cases[k].err : ERROR_INVALID_PARAMETER) &&
              q == (sacl || named ? NULL : (HKEY)UNTOUCHED) && disp == (named ? 2u : 77u),
              "regcreate.RegCreateKeyExW.%s: %ld, key %p, disposition %lu", cases[k].name, r, (void *)q, disp);
    }
    HKEY key;
    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\sd_refused_1440", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &key, NULL), "a key");
    for (int k = 0; k < CASES; k++) {
        const BOOL sacl = k == SACL_ || k == SACL_EMPTY || k == SACL_NULL;
        const DWORD want = sacl ? ERROR_ACCESS_DENIED : !cases[k].err || cases[k].err == ERROR_INVALID_OWNER ? cases[k].err : ERROR_INVALID_PARAMETER;
        const DWORD r = RegSetKeySecurity(key, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | (sacl || k == SACL_NA ? SACL_SECURITY_INFORMATION : 0), make(k));
        CHECK(r == want, "regset.RegSetKeySecurity.%s: %lu, not %lu", cases[k].name, r, want);
    }
    RegCloseKey(key);
    CHECK(!RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\sd_refused_1440"), "RegDeleteKey");
}

/* ---- access checks: first the token, then the descriptor; a refused call changes neither result. SYSTEM has
 * SeAuditPrivilege */
static void check(BOOL as_system)
{
    HANDLE proc, imp;
    GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc) && DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp), "tokens %lu", GetLastError());
    for (int t = 0; t < 2; t++) for (int k = 0; k <= NO_SD; k++) {
        const BOOL wow = sizeof(void *) == 4 && (k == SD_NA || k == SD_HALF);   /* recorded on x86: the header is read before anything else */
        DWORD g = 0x5A5A5A5A, pl = 1000, want = wow ? ERROR_NOACCESS : t ? cases[k].err : ERROR_NO_IMPERSONATION_TOKEN;
        BYTE ps[1000];
        BOOL st = 0x5A;
        if (t && (k == OWNER_SYSTEM || k == OWNER_FOREIGN || k == SACL_ || k == SACL_EMPTY || k == SACL_NULL)) want = 0;   /* nothing is set here */
        SetLastError(0xBAD);
        BOOL ok = AccessCheck(make(k), t ? imp : proc, FILE_READ_DATA, &gm, (PRIVILEGE_SET *)ps, &pl, &g, &st);
        CHECK(ok == !want && (ok || (GetLastError() == want && g == 0x5A5A5A5A && st == 0x5A)),
              "%s.AccessCheck.%s.%s: %d, error %lu, not %lu; %lx %d", as_system ? "as_system" : "check", t ? "impersonating" : "no_impersonation", cases[k].name, ok, GetLastError(), want, g, st);
        if (t && !as_system && !wow) want = ERROR_PRIVILEGE_NOT_HELD;
        const BOOL grant = k == NULL_ || k == NONE || k == ABSENT_NA || k == ABSENT_BAD;   /* no DACL; the others name GENERIC_ALL, which no check maps */
        for (int w = 0; w < 2; w++) {
            BOOL gc = 0x5A;
            void *sd = make(k);
            g = 0x5A5A5A5A; st = 0x5A;
            if (t) SetThreadToken(NULL, imp);
            SetLastError(0xBAD);
            ok = w ? AccessCheckAndAuditAlarmW(L"q1440", NULL, (WCHAR *)L"File", (WCHAR *)L"x", sd, FILE_READ_DATA, &gm, FALSE, &g, &st, &gc)
                   : AccessCheckAndAuditAlarmA("q1440", NULL, (char *)"File", (char *)"x", sd, FILE_READ_DATA, &gm, FALSE, &g, &st, &gc);
            const DWORD e = GetLastError();
            SetThreadToken(NULL, NULL);
            CHECK(!gc && (want ? !ok && e == want && g == 0x5A5A5A5A && st == 0x5A : ok && e == (grant ? 0xBAD : ERROR_ACCESS_DENIED) && g == (DWORD)grant && st == grant),
                  "%s.AccessCheckAndAuditAlarm%c.%s.%s: %d, error %lu, not %lu; %lx %d %d", as_system ? "as_system" : "check", w ? 'W' : 'A', t ? "impersonating" : "no_impersonation", cases[k].name, ok, e, want, g, st, gc);
        }
    }
    CloseHandle(imp); CloseHandle(proc);
}
static void check_as_system(void)
{
    HANDLE tok = NULL;
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    char self[MAX_PATH], cmd[] = "x as_system";
    DWORD code = 99;
    GetModuleFileNameA(NULL, self, sizeof self);
    CHECK(LogonUserA("SYSTEM", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &tok) &&
          CreateProcessAsUserA(tok, self, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "a process as SYSTEM: %lu", GetLastError());
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && !code, "as_system: %lu", code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(tok);
}

/* ---- the native call gives the status instead */
typedef struct { ULONG Length; HANDLE Root; void *Name; ULONG Attributes; void *Sd, *Qos; } OATTR;
static LONG status_of(DWORD err)
{
    switch (err) {
    case 0: return 0;
    case ERROR_NOACCESS: return (LONG)0xC0000005;
    case ERROR_UNKNOWN_REVISION: return (LONG)0xC0000058;
    case ERROR_INVALID_OWNER: return (LONG)0xC000005A;
    case ERROR_PRIVILEGE_NOT_HELD: return (LONG)0xC0000061;
    case ERROR_INVALID_ACL: return (LONG)0xC0000077;
    default: return (LONG)0xC0000078;   /* ERROR_INVALID_SID */
    }
}
static void native(void)
{
    LONG (WINAPI *create_event)(HANDLE *, DWORD, OATTR *, int, BOOLEAN) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtCreateEvent");
    for (int k = 0; k < CASES; k++) {
        OATTR oa = { sizeof oa, NULL, NULL, 0, make(k), NULL };
        HANDLE h = NULL;
        const LONG st = create_event(&h, EVENT_ALL_ACCESS, &oa, 0, FALSE), want = k == SELF_REL_ODD ? (LONG)0x80000002 : status_of(cases[k].err);
        CHECK(st == want, "change.NtCreateEvent.%s: %#lx, not %#lx", cases[k].name, st, want);
        if (!st) CloseHandle(h);
    }
}
/* the same statuses from the calls under CreateFileMapping, CreateFile and RegCreateKeyEx (rows of the first two:
 * their Win32 errors). Bug of the change itself: a bad SID was STATUS_NO_MEMORY or STATUS_UNSUCCESSFUL there */
static void native_others(void)
{
    typedef struct { USHORT Length, Max; WCHAR *Buffer; } USTR;
    HMODULE nt = GetModuleHandleA("ntdll");
    LONG (WINAPI *create_section)(HANDLE *, DWORD, OATTR *, LARGE_INTEGER *, ULONG, ULONG, HANDLE) = (void *)GetProcAddress(nt, "NtCreateSection");
    LONG (WINAPI *create_key)(HANDLE *, DWORD, OATTR *, ULONG, USTR *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtCreateKey");
    LONG (WINAPI *create_file)(HANDLE *, DWORD, OATTR *, void *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG) = (void *)GetProcAddress(nt, "NtCreateFile");
    LONG (WINAPI *open_user)(DWORD, HANDLE *) = (void *)GetProcAddress(nt, "RtlOpenCurrentUser");
    static const int some[] = { OWNER_FOREIGN, COUNT_2, REV_2, OWNER_REV_0, OWNER_NA };
    static WCHAR file[MAX_PATH + 8] = L"\\??\\", key[] = L"Software\\sd_refused_1440_nt";
    HANDLE user = NULL, h = NULL;
    wcscat(file, path(L"n"));
    USTR kn = { sizeof key - 2, sizeof key, key }, fn = { (USHORT)(wcslen(file) * 2), sizeof file, file };
    CHECK(!open_user(KEY_ALL_ACCESS, &user), "RtlOpenCurrentUser");
    for (size_t i = 0; i < sizeof some / sizeof *some; i++) {
        const LONG want = status_of(cases[some[i]].err);
        LARGE_INTEGER size = { .QuadPart = 4096 };
        ULONG_PTR iosb[2];
        OATTR oa = { sizeof oa, NULL, NULL, 0, make(some[i]), NULL };
        LONG st = create_section(&h, SECTION_ALL_ACCESS, &oa, &size, PAGE_READWRITE, SEC_COMMIT, NULL);
        CHECK(st == want, "NtCreateSection.%s: %#lx, not %#lx", cases[some[i]].name, st, want);
        oa.Name = &fn;
        st = create_file(&h, GENERIC_WRITE | SYNCHRONIZE, &oa, iosb, NULL, 0, 0, 2 /* FILE_CREATE */, 0x20, NULL, 0);
        CHECK(st == want, "NtCreateFile.%s: %#lx, not %#lx", cases[some[i]].name, st, want);
        oa.Name = &kn; oa.Root = user;
        st = create_key(&h, KEY_ALL_ACCESS, &oa, 0, NULL, REG_OPTION_VOLATILE, NULL);
        CHECK(st == want, "NtCreateKey.%s: %#lx, not %#lx", cases[some[i]].name, st, want);
    }
    CloseHandle(user);
}

int main(int argc, char **argv)
{
    HANDLE t;
    BYTE b[200];
    DWORD n, old;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t) && GetTokenInformation(t, TokenUser, b, sizeof b, &n) && CopySid(sizeof me, me, ((TOKEN_USER *)b)->User.Sid), "TokenUser %lu", GetLastError());
    CloseHandle(t);
    BYTE *p = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p && VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &old), "a page without access %lu", GetLastError());
    g_na = p + 4096;
    GetTempPathW(MAX_PATH - 40, g_dir);
    wsprintfW(g_dir + wcslen(g_dir), L"sd_refused_%lu_", GetCurrentProcessId());
    if (argc > 1) {
        AddVectoredExceptionHandler(1, on_fault);
        check(!strcmp(argv[1], "as_system"));
        return !!g_fails;
    }
    native();
    native_others();
    AddVectoredExceptionHandler(1, on_fault);
    create();
    sacl();
    ace();
    thread_keeps();
    change();
    regcreate();
    check(FALSE);
    check_as_system();
    if (g_fails) { printf("TEST_SD_REFUSED_1440 FAILED (%d failures)\n", g_fails); return 1; }
    printf("TEST_SD_REFUSED_1440 OK\n");
    return 0;
}
