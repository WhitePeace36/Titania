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
#include <stdlib.h>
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
    SECURITY_DESCRIPTOR *s = ok && sa ? (SECURITY_DESCRIPTOR *)sa->lpSecurityDescriptor : NULL;
    if (s && !(s->Control & SE_SELF_RELATIVE) && (s->Control & SE_DACL_PRESENT) && s->Dacl && !s->Dacl->AceCount) {
        /* Win11 (RUN20 DJ.6 q1440.delete.folder_empty): RemoveDirectoryW needs SYNCHRONIZE, so an empty DACL returns 5. */
        SetLastError(0);
        CHECK(!RemoveDirectoryW(path(L"d")) && GetLastError() == ERROR_ACCESS_DENIED, "empty-DACL RemoveDirectoryW: %lu", GetLastError());
        CHECK(SetFileSecurityW(path(L"d"), DACL_SECURITY_INFORMATION, make(VALID)) && RemoveDirectoryW(path(L"d")), "restore+RemoveDirectoryW: %lu", GetLastError());
    } else {
        CHECK(RemoveDirectoryW(path(L"d")) == ok, "CreateDirectoryW gave %d, the directory is another matter", ok);
    }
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
/* a SACL of nothing but a mandatory label is no SACL for the privilege (sweep190, q1440.labels.CreateConsoleScreenBuffer.*;
 * bug: refused with 5) */
static void label_on_console(void)
{
    static BYTE low[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 16 };
    union { ACL acl; BYTE b[100]; } l;
    SECURITY_DESCRIPTOR *sd = make(VALID);
    SECURITY_ATTRIBUTES sa = { sizeof sa, sd, FALSE };
    const BOOL con = AllocConsole();
    CHECK(InitializeAcl(&l.acl, sizeof l, 2) && AddMandatoryAce(&l.acl, 2, 0, 1, low), "a label %lu", GetLastError());
    sd->Control |= SE_SACL_PRESENT; sd->Sacl = &l.acl;
    HANDLE h = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, &sa, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer with a label: %lu", GetLastError());
    CloseHandle(h);
    if (con) FreeConsole();
}

/* ---- targets that exist, and creating calls whose descriptor has a SACL, without SeSecurityPrivilege (sweep190,
 * q1440.exists.*): an empty one does not matter, a NULL one refuses like a real one, and for files the errors of the name
 * come first. Bug: the call refused an empty one before it looked whether it makes anything. The first targets other
 * processes see too */
typedef struct { ULONG Length; HANDLE Root; void *Name; ULONG Attributes; void *Sd, *Qos; } OATTR;
typedef struct { USHORT Length, Max; WCHAR *Buffer; } USTR;
typedef void *P;
#define NT(f, ...) ((LONG (WINAPI *)(__VA_ARGS__))GetProcAddress(GetModuleHandleA("ntdll"), f))
enum { T_EVENT, T_MUTEX, T_SEMAPHORE, T_TIMER, T_MAPPING, T_FILE_MAPPING, T_JOB, T_OPEN_ALWAYS, T_CREATE_ALWAYS, T_CREATE_NEW, T_DIR, T_KEY, T_PIPE, T_NAMESPACE,
       T_NT_EVENT, T_NT_EVENT_NO_OPENIF, T_NT_SECTION, T_NT_JOB, T_NT_FILE, T_NT_DIR, T_NT_KEY, SHARED, T_OPEN_EXISTING = SHARED, T_TRUNCATE, T_NUL, T_BY_ID,
       T_DESKTOP, T_WINSTA, T_NT_DIR_OBJECT, T_NT_LINK, T_NT_KEYED, T_NT_PORT, TARGETS };
#define KEPT 0xBAD
#define ANY (-1)
#define EXISTS ((LONG)0x40000000)
#define COLLISION ((LONG)0xC0000035)
/* want: without a descriptor and with an empty SACL; refused: with a NULL one and with a real one (ANY: not recorded) */
#define NO_PRIV ((LONG)0xC0000061)
static const struct { const char *name; LONG want, refused; } targets[TARGETS] = {
    { "CreateEventW", 183, 1314 }, { "CreateMutexW", 183, 1314 }, { "CreateSemaphoreW", 183, 1314 }, { "CreateWaitableTimerW", 183, 1314 }, { "CreateFileMappingW", 183, 1314 },
    { "CreateFileMappingW.file", 183, 1314 }, { "CreateJobObjectW", 183, 1314 }, { "CreateFileW.OPEN_ALWAYS", 183, 1314 }, { "CreateFileW.CREATE_ALWAYS", 183, 1314 },
    { "CreateFileW.CREATE_NEW", 80, 80 }, { "CreateDirectoryW", 183, 183 }, { "RegCreateKeyExW", 0, 5 }, { "CreateNamedPipeW", 183, 1314 }, { "CreatePrivateNamespaceW", 183, ANY },
    { "NtCreateEvent", EXISTS, NO_PRIV }, { "NtCreateEvent.no_OPENIF", COLLISION, ANY }, { "NtCreateSection", EXISTS, NO_PRIV }, { "NtCreateJobObject", EXISTS, ANY }, { "NtCreateFile.OPEN_IF", 0, NO_PRIV },
    { "NtCreateFile.directory", 0, NO_PRIV }, { "NtCreateKey", 0, (LONG)0xC0000022 }, { "CreateFileW.OPEN_EXISTING", 0, 1314 }, { "CreateFileW.TRUNCATE_EXISTING", 0, 1314 }, { "CreateFileW.NUL", 0, 5 },
    { "OpenFileById", ANY, ANY }, { "CreateDesktopW", ANY, ANY }, { "CreateWindowStationW", ANY, ANY }, { "NtCreateDirectoryObject", EXISTS, ANY }, { "NtCreateSymbolicLinkObject", 0 /* Windows does not say that it is there */, ANY },
    { "NtCreateKeyedEvent", EXISTS, ANY }, { "NtCreateIoCompletion", EXISTS, ANY },
};
static DWORD g_owner;   /* the process whose targets these are */
static LONG target(int t, void *sd, BOOL fresh, HANDLE *h, ULONG *more)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, sd, FALSE }, *a = sd ? &sa : NULL;
    WCHAR n[MAX_PATH], nt[MAX_PATH + 8] = L"\\??\\", f[MAX_PATH];
    LARGE_INTEGER size = { .QuadPart = 4096 };
    ULONG_PTR iosb[2] = { 0 };
    USTR u = { 0, sizeof nt, nt };
    OATTR oa = { sizeof oa, NULL, &u, fresh && !sd ? 0x40 : 0x80 | 0x40 /* OBJ_CASE_INSENSITIVE, OBJ_OPENIF */, sd, NULL };
    const BOOL file = t == T_OPEN_ALWAYS || t == T_CREATE_ALWAYS || t == T_CREATE_NEW || t == T_NT_FILE || t == T_OPEN_EXISTING || t == T_TRUNCATE || t == T_FILE_MAPPING || t == T_BY_ID;
    wsprintfW(n, L"sd_refused_%lu_%d%s", g_owner, t, fresh ? L"_new" : L"");
    wcscpy(f, g_dir);
    f[wcslen(f) - 1] = 0;
    *wcsrchr(f, '\\') = 0;
    wsprintfW(f + wcslen(f), L"\\%s", file && !fresh ? t == T_FILE_MAPPING ? L"sd_refused_map" : L"sd_refused_file" : n);
    if (t == T_NT_FILE || t == T_NT_DIR) wcscat(nt, f);
    else if (t == T_NT_KEY || t == T_KEY) wsprintfW(nt, L"Software\\%s", n);
    else wsprintfW(nt, L"\\BaseNamedObjects\\%s", n);
    u.Length = (USHORT)(wcslen(nt) * 2);
    *h = NULL; *more = 77;
    SetLastError(KEPT);
    switch (t) {
    case T_EVENT: *h = CreateEventW(a, TRUE, FALSE, n); break;
    case T_MUTEX: *h = CreateMutexW(a, FALSE, n); break;
    case T_SEMAPHORE: *h = CreateSemaphoreW(a, 1, 2, n); break;
    case T_TIMER: *h = CreateWaitableTimerW(a, TRUE, n); break;
    case T_MAPPING: *h = CreateFileMappingW(INVALID_HANDLE_VALUE, a, PAGE_READWRITE, 0, 4096, n); break;
    case T_FILE_MAPPING: {
        HANDLE b = CreateFileW(fresh ? path(L"grow") : f, GENERIC_READ | GENERIC_WRITE, 7, NULL, fresh ? CREATE_ALWAYS : OPEN_EXISTING, 0, NULL);
        SetLastError(KEPT);
        *h = CreateFileMappingW(b, a, PAGE_READWRITE, 0, 4096, n);
        const DWORD e = GetLastError();
        if (fresh && !*h) *more = GetFileSize(b, NULL);   /* a refused section has not grown its file */
        CloseHandle(b);
        SetLastError(e);
        break;
    }
    case T_JOB: *h = CreateJobObjectW(a, n); break;
    case T_OPEN_ALWAYS: case T_CREATE_ALWAYS: case T_CREATE_NEW: case T_OPEN_EXISTING: case T_TRUNCATE: case T_NUL:
        if (sd && !fresh && t != T_NUL) {   /* with three bytes, which a refused call leaves there */
            HANDLE b = CreateFileW(f, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
            CHECK(WriteFile(b, "abc", 3, &size.LowPart, NULL), "WriteFile %lu", GetLastError());
            CloseHandle(b);
            SetLastError(KEPT);
        }
        *h = CreateFileW(t == T_NUL ? L"NUL" : f, GENERIC_READ | GENERIC_WRITE, 7, a, t == T_OPEN_ALWAYS ? OPEN_ALWAYS : t == T_CREATE_ALWAYS ? CREATE_ALWAYS :
                         t == T_CREATE_NEW ? CREATE_NEW : t == T_TRUNCATE ? TRUNCATE_EXISTING : OPEN_EXISTING, 0, NULL);
        if (*h == INVALID_HANDLE_VALUE) {
            const DWORD e = GetLastError();
            WIN32_FILE_ATTRIBUTE_DATA d;
            *h = NULL;
            CHECK(!sd || fresh || t == T_NUL || (GetFileAttributesExW(f, GetFileExInfoStandard, &d) && d.nFileSizeLow == 3), "%s: a refused call truncated the file", targets[t].name);
            SetLastError(e);
        }
        break;
    case T_DIR: *h = CreateDirectoryW(f, a) ? GetCurrentProcess() : NULL; break;
    case T_KEY: return RegCreateKeyExW(HKEY_CURRENT_USER, nt, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, a, (HKEY *)h, more);
    case T_PIPE:
        wsprintfW(nt, L"\\\\.\\pipe\\%s", n);
        *h = CreateNamedPipeW(nt, PIPE_ACCESS_DUPLEX, 0, 10, 100, 100, 0, a);
        if (*h == INVALID_HANDLE_VALUE) *h = NULL;
        break;
    case T_NAMESPACE: {
        HANDLE b = CreateBoundaryDescriptorW(n, 0);
        CHECK(b && AddSIDToBoundaryDescriptor(&b, everyone), "a boundary %lu", GetLastError());
        SetLastError(KEPT);
        *h = CreatePrivateNamespaceW(a, b, n);
        const DWORD e = GetLastError();
        DeleteBoundaryDescriptor(b);
        SetLastError(e);
        break;
    }
    case T_BY_ID: {
        FILE_ID_DESCRIPTOR d = { sizeof d };
        BY_HANDLE_FILE_INFORMATION i;
        HANDLE b = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(GetFileInformationByHandle(b, &i), "an id %lu", GetLastError());
        d.FileId.LowPart = i.nFileIndexLow; d.FileId.HighPart = (LONG)i.nFileIndexHigh;
        SetLastError(KEPT);
        *h = OpenFileById(b, &d, GENERIC_READ, 7, a, 0);
        const DWORD e = GetLastError();
        if (*h == INVALID_HANDLE_VALUE) *h = NULL;
        CloseHandle(b);
        SetLastError(e);
        break;
    }
    case T_DESKTOP: *h = CreateDesktopW(n, NULL, NULL, 0, GENERIC_ALL, a); break;
    case T_WINSTA: *h = CreateWindowStationW(n, 0, GENERIC_ALL, a); break;
    case T_NT_EVENT_NO_OPENIF: oa.Attributes = 0x40;   /* fall through */
    case T_NT_EVENT: return NT("NtCreateEvent", P, DWORD, P, int, BOOLEAN)(h, EVENT_ALL_ACCESS, &oa, 0, 0);
    case T_NT_SECTION: return NT("NtCreateSection", P, DWORD, P, P, ULONG, ULONG, HANDLE)(h, SECTION_ALL_ACCESS, &oa, &size, PAGE_READWRITE, SEC_COMMIT, NULL);
    case T_NT_JOB: return NT("NtCreateJobObject", P, DWORD, P)(h, JOB_OBJECT_ALL_ACCESS, &oa);
    case T_NT_FILE: return NT("NtCreateFile", P, DWORD, P, P, P, ULONG, ULONG, ULONG, ULONG, P, ULONG)(h, GENERIC_READ | SYNCHRONIZE, &oa, iosb, NULL, 0, 7, 3 /* FILE_OPEN_IF */, 0x20, NULL, 0);
    case T_NT_DIR: return NT("NtCreateFile", P, DWORD, P, P, P, ULONG, ULONG, ULONG, ULONG, P, ULONG)(h, GENERIC_READ | SYNCHRONIZE, &oa, iosb, NULL, 0, 7, 3, 0x21 /* FILE_DIRECTORY_FILE */, NULL, 0);
    case T_NT_KEY: {
        LONG st;
        CHECK(!NT("RtlOpenCurrentUser", DWORD, P)(KEY_ALL_ACCESS, &oa.Root), "RtlOpenCurrentUser");
        st = NT("NtCreateKey", P, DWORD, P, ULONG, P, ULONG, P)(h, KEY_ALL_ACCESS, &oa, 0, NULL, REG_OPTION_VOLATILE, more);
        CloseHandle(oa.Root);
        return st;
    }
    case T_NT_DIR_OBJECT: return NT("NtCreateDirectoryObject", P, DWORD, P)(h, 0xF000F, &oa);
    case T_NT_LINK: { USTR to = { 16, 18, (WCHAR *)L"\\Sess\\xy" }; return NT("NtCreateSymbolicLinkObject", P, DWORD, P, P)(h, 0xF0001, &oa, &to); }
    case T_NT_KEYED: return NT("NtCreateKeyedEvent", P, DWORD, P, ULONG)(h, 0xF0003, &oa, 0);
    case T_NT_PORT: return NT("NtCreateIoCompletion", P, DWORD, P, ULONG)(h, 0x1F0003, &oa, 0);
    }
    return *h && GetLastError() == KEPT ? 0 : (LONG)GetLastError();
}
static void target_close(int t, HANDLE h)
{
    if (!h || h == GetCurrentProcess()) return;
    if (t == T_DESKTOP) CloseDesktop((HDESK)h);
    else if (t == T_WINSTA) CloseWindowStation((HWINSTA)h);
    else if (t == T_NAMESPACE) ClosePrivateNamespace(h, 0);
    else if (t == T_KEY) RegCloseKey((HKEY)h);
    else CloseHandle(h);
}
static void existing(BOOL other_process)
{
    static const int some[] = { SACL_EMPTY, SACL_NULL, SACL_ };
    HANDLE keep[TARGETS] = { 0 }, h, f;
    ULONG more, was;
    WCHAR self[MAX_PATH], cmd[64], shared[MAX_PATH];
    wcscpy(shared, g_dir);
    shared[wcslen(shared) - 1] = 0;
    if (!other_process) {
        g_owner = GetCurrentProcessId();
        for (int i = 0; i < 2; i++) {
            wcscpy(wcsrchr(shared, '\\'), i ? L"\\sd_refused_file" : L"\\sd_refused_map");
            f = CreateFileW(shared, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
            CHECK(f != INVALID_HANDLE_VALUE, "%ls %lu", shared, GetLastError());
            CloseHandle(f);
        }
        for (int t = 0; t < TARGETS; t++) target(t, NULL, FALSE, &keep[t], &more);
    }
    for (int t = 0; t < (other_process ? SHARED : TARGETS); t++) {
        const LONG ref = target(t, NULL, FALSE, &h, &was);
        const BOOL made = h != NULL;
        CHECK((targets[t].want == ANY && made) || ref == targets[t].want, "existing.%s without a descriptor: %#lx", targets[t].name, ref);
        target_close(t, h);
        for (int i = 0; i < 3; i++) {
            if (i && targets[t].refused == ANY) continue;
            const LONG got = target(t, make(some[i]), FALSE, &h, &more), want = i ? targets[t].refused : ref;
            CHECK(got == want && (i ? !h && more == 77 : !h == !made && more == was), "existing%s.%s.%s: %#lx, not %#lx; handle %p, %lu", other_process ? ".in_another_process" : "", targets[t].name, cases[some[i]].name, got, want, (void *)h, more);
            target_close(t, h);
        }
        /* and what is not there is still refused and not made */
        if (other_process || (t > T_OPEN_EXISTING && t <= T_BY_ID)) continue;
        for (int i = 0; i < 3; i++) {
            LONG want = t >= T_NT_EVENT ? (LONG)0xC0000061 : ERROR_PRIVILEGE_NOT_HELD;
            if (t == T_DESKTOP || t == T_WINSTA) want = ERROR_PRIVILEGE_NOT_HELD;
            if ((t == T_JOB || t == T_NT_JOB) && !i) continue;   /* made (sacl) */
            if (t == T_KEY && i) want = ERROR_ACCESS_DENIED;
            if (t == T_OPEN_EXISTING) want = ERROR_FILE_NOT_FOUND;
            const LONG got = target(t, make(some[i]), TRUE, &h, &more);
            CHECK(got == want && !h && (t != T_FILE_MAPPING || !more), "new.%s.%s: %#lx, not %#lx; handle %p, %lu", targets[t].name, cases[some[i]].name, got, want, (void *)h, more);
        }
        if (t == T_NT_EVENT_NO_OPENIF || t == T_OPEN_EXISTING) continue;
        const LONG got = target(t, t == T_NAMESPACE || t == T_WINSTA ? make(VALID) : NULL, TRUE, &h, &more);
        const DWORD e = GetLastError();
        CHECK(t != T_WINSTA || !e, "sacl.CreateWindowStationW.no_SACL: last error %lu, not 0", e);
        CHECK(t != T_NAMESPACE || e == KEPT, "sacl.CreatePrivateNamespaceW.no_SACL: last error %lu, not kept", e);
        CHECK(h && got != ERROR_ALREADY_EXISTS && got != EXISTS && more != 2, "new.%s: a refused call made it: %#lx, %lu", targets[t].name, got, more);
        target_close(t, h);
    }
    if (other_process) return;
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    DWORD code = 99;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    wsprintfW(cmd, L"x existing %lu", g_owner);
    CHECK(CreateProcessW(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 &&
          GetExitCodeProcess(pi.hProcess, &code) && !code, "existing in another process: %lu", code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    for (int t = 0; t < TARGETS; t++) target_close(t, keep[t]);
    for (int t = 0; t < TARGETS; t++) for (int fresh = 0; fresh < 2; fresh++) {
        WCHAR n[MAX_PATH], k[MAX_PATH];
        wcscpy(n, shared);
        wsprintfW(wcsrchr(n, '\\'), L"\\sd_refused_%lu_%d%s", g_owner, t, fresh ? L"_new" : L"");
        if (t == T_DIR || t == T_NT_DIR) CHECK(RemoveDirectoryW(n), "a directory is left: %lu", GetLastError());
        else DeleteFileW(n);
        wsprintfW(k, L"Software%s", wcsrchr(n, '\\'));
        if (t == T_KEY || t == T_NT_KEY) CHECK(!RegDeleteKeyW(HKEY_CURRENT_USER, k), "a key is left");
    }
    DeleteFileW(path(L"grow"));
    CHECK(DeleteFileW(shared), "the file is left: %lu", GetLastError());
    wcscpy(wcsrchr(shared, '\\'), L"\\sd_refused_map");
    CHECK(DeleteFileW(shared), "the mapped file is left: %lu", GetLastError());
}
/* the native calls beside the ones of sacl(): the token and process ones answer as DuplicateTokenEx and CreateProcessW, a
 * debug object takes no SACL at all (sweep190, q1440.ntmore.*; not recorded: NtCreateLowBoxToken, NtCreateToken) */
static void sacl_native(void)
{
    static const int some[] = { SACL_, SACL_EMPTY, SACL_NULL };
    static BYTE app[16] = { 1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1 };
    static const char *const fn[] = { "NtDuplicateToken", "NtCreateLowBoxToken", "NtCreateUserProcess", "NtCreateDebugObject", "NtCreateToken" };
    WCHAR self[MAX_PATH], nt[MAX_PATH + 8] = L"\\??\\";
    HANDLE t, h;
    void *params = NULL;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    wcscat(nt, self);
    USTR us = { (USHORT)(wcslen(self) * 2), sizeof self, self };
    CHECK(!NT("RtlCreateProcessParametersEx", P, P, P, P, P, P, P, P, P, P, ULONG)(&params, &us, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 1), "process parameters");
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t), "OpenProcessToken %lu", GetLastError());
    for (int f = 0; f < 5; f++) for (int i = -1; i < 3; i++) {
        static LONG plain;
        OATTR oa = { sizeof oa, NULL, NULL, 0, i < 0 ? NULL : make(some[i]), NULL };
        LONG st = -1, want = i < 0 || (some[i] == SACL_EMPTY && f != 3) ? 0 : (LONG)0xC0000061;
        h = NULL;
        switch (f) {
        case 0: st = NT("NtDuplicateToken", HANDLE, DWORD, P, BOOLEAN, int, P)(t, TOKEN_ALL_ACCESS, &oa, 0, TokenPrimary, &h); break;
        case 1: st = NT("NtCreateLowBoxToken", P, HANDLE, DWORD, P, P, ULONG, P, ULONG, P)(&h, t, 0, &oa, app, 0, NULL, 0, NULL); break;
        case 2: {
            struct { SIZE_T size; ULONG state; BYTE rest[sizeof(void *) == 8 ? 72 : 64]; } ci;
            struct { SIZE_T total; ULONG_PTR attr; SIZE_T size; void *value; SIZE_T *ret; } al = { sizeof al, 0x20005 /* PS_ATTRIBUTE_IMAGE_NAME */, wcslen(nt) * 2, nt, NULL };
            HANDLE th = NULL;
            memset(&ci, 0, sizeof ci);
            ci.size = sizeof ci;
            st = NT("NtCreateUserProcess", P, P, DWORD, DWORD, P, P, ULONG, ULONG, P, P, P)(&h, &th, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &oa, NULL, 0, 1 /* suspended */, params, &ci, &al);
            if (!st) { TerminateProcess(h, 0); CloseHandle(th); }
            break;
        }
        case 3: st = NT("NtCreateDebugObject", P, DWORD, P, ULONG)(&h, 0x1F000F, &oa, 0); break;
        case 4: {   /* Windows wants SeCreateTokenPrivilege: an empty SACL answers what no descriptor does */
            LUID auth = { 0x3e7, 0 };
            LARGE_INTEGER never = { .QuadPart = 0x7fffffffffffffffLL };
            struct { void *sid; ULONG attrs; } user = { everyone, 0 };
            void *owner = everyone, *dacl = NULL;
            ULONG none[4] = { 0 };
            TOKEN_SOURCE src = { "sd1440", { 0, 0 } };
            st = NT("NtCreateToken", P, DWORD, P, int, P, P, P, P, P, P, P, P, P)(&h, TOKEN_ALL_ACCESS, &oa, TokenPrimary, &auth, &never, &user, none, none, &owner, &owner, &dacl, &src);
            if (i < 0) plain = st;
            if (!want) want = plain;
            break;
        }
        }
        CHECK(st == want && !h == !!st, "sacl.%s.%s: %#lx, not %#lx", fn[f], i < 0 ? "no_descriptor" : cases[some[i]].name, st, want);
        if (h && !st) CloseHandle(h);
    }
    NT("RtlDestroyProcessParameters", P)(params);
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
        if (argc > 2) { g_owner = strtoul(argv[2], NULL, 10); existing(TRUE); }
        else check(!strcmp(argv[1], "as_system"));
        return !!g_fails;
    }
    native();
    native_others();
    AddVectoredExceptionHandler(1, on_fault);
    create();
    sacl();
    label_on_console();
    sacl_native();
    existing(FALSE);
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
