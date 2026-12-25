#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

static void check_fail(const char *msg, DWORD got, int line)
{
    fprintf(stderr, "FAIL [L%d]: %s (got=%lu / 0x%08lx)\n", line, msg, (unsigned long)got, (unsigned long)got);
    g_fail++;
}

#define CHECK(cond, msg) do { if (!(cond)) check_fail((msg), GetLastError(), __LINE__); } while (0)
#define CHECK_ST(st, exp, msg) do { LONG _s = (st); if (_s != (LONG)(exp)) check_fail((msg), (DWORD)_s, __LINE__); } while (0)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;

#define OBJ_INHERIT_          0x00000002u
#define OBJ_CASE_INSENSITIVE_ 0x00000040u
#define OBJ_OPENIF_           0x00000080u
#ifndef IO_COMPLETION_QUERY_STATE
#define IO_COMPLETION_QUERY_STATE 0x0001u
#endif
#ifndef DIRECTORY_QUERY
#define DIRECTORY_QUERY       0x0001u
#endif
#ifndef DIRECTORY_ALL_ACCESS
#define DIRECTORY_ALL_ACCESS  0x000F000Fu
#endif

static void init_ustr(USTR_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * 2);
    u->MaximumLength = (USHORT)((n + 1) * 2);
    u->Buffer = (WCHAR *)s;
}

static void init_oa(OA_ *oa, USTR_ *name, ULONG attrs, void *sd)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = name;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = sd;
}

static BOOL make_empty_dacl_sd(SECURITY_DESCRIPTOR *sd, BYTE *acl_buf, DWORD acl_sz)
{
    PACL dacl = (PACL)acl_buf;
    if (!InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION)) return FALSE;
    if (!InitializeAcl(dacl, acl_sz, ACL_REVISION)) return FALSE;
    return SetSecurityDescriptorDacl(sd, TRUE, dacl, FALSE);
}

static BOOL make_large_empty_like_sd(SECURITY_DESCRIPTOR *sd, BYTE *acl_buf, DWORD acl_sz)
{
    /* > 750 B self-relative SD by adding 40 benign ACEs for a non-matching SID so caller still gets denied */
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID nobody = NULL;
    PACL dacl = (PACL)acl_buf;
    if (!AllocateAndInitializeSid(&nt_auth, 2, 32, 9999, 0, 0, 0, 0, 0, 0, &nobody)) return FALSE;
    BOOL ok = InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) &&
              InitializeAcl(dacl, acl_sz, ACL_REVISION);
    for (int i = 0; ok && i < 40; i++)
        ok = AddAccessAllowedAce(dacl, ACL_REVISION, GENERIC_READ, nobody);
    if (ok) ok = SetSecurityDescriptorDacl(sd, TRUE, dacl, FALSE);
    FreeSid(nobody);
    return ok;
}

static BOOL make_allow_mask_sd(SECURITY_DESCRIPTOR *sd, BYTE *acl_buf, DWORD acl_sz, DWORD mask)
{
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID everyone = NULL;
    PACL dacl = (PACL)acl_buf;
    if (!AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone)) return FALSE;
    BOOL ok = InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) &&
              InitializeAcl(dacl, acl_sz, ACL_REVISION) &&
              AddAccessAllowedAce(dacl, ACL_REVISION, mask, everyone) &&
              SetSecurityDescriptorDacl(sd, TRUE, dacl, FALSE);
    FreeSid(everyone);
    return ok;
}

static BOOL sd_has_empty_dacl(HANDLE h)
{
    BYTE buf[512];
    DWORD need = 0;
    BOOL pres = FALSE, def = FALSE;
    PACL dacl = NULL;
    ACL_SIZE_INFORMATION info;
    if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need)) return FALSE;
    if (!GetSecurityDescriptorDacl(buf, &pres, &dacl, &def) || !pres || !dacl) return FALSE;
    if (!GetAclInformation(dacl, &info, sizeof info, AclSizeInformation)) return FALSE;
    return info.AceCount == 0;
}

/* the DACL is one allowed ACE with this mask, for everyone (make_allow_mask_sd) */
static BOOL sd_has_allow_mask(HANDLE h, DWORD mask)
{
    BYTE buf[512];
    DWORD need = 0;
    BOOL pres = FALSE, def = FALSE;
    PACL dacl = NULL;
    ACCESS_ALLOWED_ACE *ace = NULL;
    if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need)) return FALSE;
    if (!GetSecurityDescriptorDacl(buf, &pres, &dacl, &def) || !pres || !dacl) return FALSE;
    return dacl->AceCount == 1 && GetAce(dacl, 0, (void **)&ace) && ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Mask == mask;
}
#define PIPE_WRITE_MASK (FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES)

/* ---- FLS callback verification (W3-A #9) ---- */
static DWORD g_fls_slot_under_free = 0;
static int g_fls_cb_ran = 0;
static int g_fls_reused_in_cb = 0;
static void WINAPI fls_free_cb(void *val)
{
    (void)val;
    g_fls_cb_ran++;
    /* While FlsFree is running callbacks, FlsAlloc must NOT reuse the slot being freed */
    DWORD probe = FlsAlloc(NULL);
    if (probe == g_fls_slot_under_free) g_fls_reused_in_cb = 1;
    if (probe != FLS_OUT_OF_INDEXES) FlsFree(probe);
}

static volatile LONG g_fls_race_exited = 0;
static HANDLE g_fls_race_ready = NULL, g_fls_race_go = NULL;
static DWORD g_fls_race_idx = FLS_OUT_OF_INDEXES;

static void WINAPI fls_race_cb(void *val)
{
    (void)val;
    if (g_fls_race_go) SetEvent(g_fls_race_go);
    Sleep(20);
}

static DWORD WINAPI fls_race_worker(void *arg)
{
    (void)arg;
    FlsSetValue(g_fls_race_idx, (void *)(uintptr_t)0x5678);
    SetEvent(g_fls_race_ready);
    WaitForSingleObject(g_fls_race_go, 5000);
    InterlockedExchange(&g_fls_race_exited, 1);
    return 0;
}

static DWORD WINAPI quick_exit_thread(void *arg)
{
    (void)arg;
    return 42;
}

typedef struct {
    DWORD h_pipe_ro;
    DWORD h_file_ro;
    DWORD h_anon_pipe_r;
    DWORD h_tok_empty;
    DWORD h_job_limits;
    DWORD h_proc_empty;
    DWORD h_thr_empty;
    DWORD h_ended_thr_empty;
    DWORD h_self_proc_empty;
    DWORD h_large_ev;
    DWORD h_wait_srv;
    DWORD h_nowait_srv;
    DWORD h_sec_file;
    DWORD h_csb_sec;
    WCHAR named_ev[96];
    WCHAR named_pipe_empty[96];
    WCHAR named_sec_file[96];
    WCHAR named_sec_nocache[96];
    WCHAR pns_name[64];
} child_payload;

static int run_child(int argc, char **argv)
{
    if (argc < 3) return 99;
    HANDLE h_cfg = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 16);
    child_payload *p = (child_payload *)MapViewOfFile(h_cfg, FILE_MAP_READ, 0, 0, sizeof *p);
    CHECK(p != NULL, "child: MapViewOfFile(cfg)");
    if (!p) return 1;

    HANDLE cur = GetCurrentProcess();
    HANDLE dup = NULL;

    /* 1. SIB-SD-2: cross-process CreateEventW on existing empty-DACL event must fail ERROR_ACCESS_DENIED */
    SetLastError(0);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, p->named_ev);
    CHECK(!ev && GetLastError() == ERROR_ACCESS_DENIED, "child: CreateEventW existing empty-DACL denied");
    if (ev) CloseHandle(ev);

    /* 2. SIB-SD-7: cross-process named pipe empty-DACL blocks CreateFileW + second CreateNamedPipeW */
    SetLastError(0);
    HANDLE cp = CreateFileW(p->named_pipe_empty, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cp == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "child: CreateFileW empty-DACL pipe denied");
    if (cp != INVALID_HANDLE_VALUE) CloseHandle(cp);

    SetLastError(0);
    HANDLE sp2 = CreateNamedPipeW(p->named_pipe_empty, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 4, 4096, 4096, 0, NULL);
    CHECK(sp2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "child: 2nd CreateNamedPipeW empty-DACL denied");
    if (sp2 != INVALID_HANDLE_VALUE) CloseHandle(sp2);

    /* 3. SIB-SD-8: downgraded read-only file & pipe handles stay read-only after inheritance */
    HANDLE h_file_ro = (HANDLE)(uintptr_t)p->h_file_ro;
    DWORD wr = 0;
    SetLastError(0);
    CHECK(!WriteFile(h_file_ro, "x", 1, &wr, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "child: inherited RO file WriteFile denied");

    HANDLE h_pipe_ro = (HANDLE)(uintptr_t)p->h_pipe_ro;
    BYTE outb[16];
    DWORD rdn = 0;
    SetLastError(0);
    CHECK(!TransactNamedPipe(h_pipe_ro, "a", 1, outb, sizeof outb, &rdn, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "child: inherited RO pipe TransactNamedPipe denied");

    /* 4. SIB-SD-9: inherited anonymous pipe preserves SD */
    HANDLE h_anon_r = (HANDLE)(uintptr_t)p->h_anon_pipe_r;
    CHECK(sd_has_allow_mask(h_anon_r, PIPE_WRITE_MASK), "child: inherited anon pipe kept its DACL");

    /* 5. SIB-SD-5: inherited Token, Process, Thread, and >750B SD Event preserve SDs & block escalation */
    HANDLE h_tok = (HANDLE)(uintptr_t)p->h_tok_empty;
    CHECK(sd_has_empty_dacl(h_tok), "child: inherited token kept empty DACL");
    SetLastError(0);
    CHECK(!DuplicateHandle(cur, h_tok, cur, &dup, TOKEN_ALL_ACCESS, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
          "child: inherited empty-DACL token cannot escalate");
    if (dup) { CloseHandle(dup); dup = NULL; }

    HANDLE h_proc = (HANDLE)(uintptr_t)p->h_proc_empty;
    CHECK(sd_has_empty_dacl(h_proc), "child: inherited process kept empty DACL");
    SetLastError(0);
    CHECK(!DuplicateHandle(cur, h_proc, cur, &dup, PROCESS_ALL_ACCESS, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
          "child: inherited empty-DACL process cannot escalate");
    if (dup) { CloseHandle(dup); dup = NULL; }

    HANDLE h_thr = (HANDLE)(uintptr_t)p->h_thr_empty;
    CHECK(sd_has_empty_dacl(h_thr), "child: inherited thread kept empty DACL");

    HANDLE h_ethr = (HANDLE)(uintptr_t)p->h_ended_thr_empty;
    CHECK(sd_has_empty_dacl(h_ethr), "child: inherited ended thread kept empty DACL");

    HANDLE h_sproc = (HANDLE)(uintptr_t)p->h_self_proc_empty;
    CHECK(h_sproc && sd_has_empty_dacl(h_sproc), "child: self-pid duplicated process kept empty DACL");

    HANDLE h_big = (HANDLE)(uintptr_t)p->h_large_ev;
    SetLastError(0);
    CHECK(!DuplicateHandle(cur, h_big, cur, &dup, EVENT_ALL_ACCESS, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
          "child: inherited >750B SD event cannot escalate");
    if (dup) { CloseHandle(dup); dup = NULL; }

    /* 6. W2-B #5: PIPE_NOWAIT preserved on inherited pipe */
    HANDLE h_nw = (HANDLE)(uintptr_t)p->h_nowait_srv;
    DWORD pstate = 0;
    CHECK(GetNamedPipeHandleStateW(h_nw, &pstate, NULL, NULL, NULL, NULL, 0) && (pstate & PIPE_NOWAIT),
          "child: inherited pipe preserved PIPE_NOWAIT");

    /* 7. W2-B #14: inherited Job preserves PriorityClass & SchedulingClass */
    HANDLE h_job = (HANDLE)(uintptr_t)p->h_job_limits;
    JOBOBJECT_BASIC_LIMIT_INFORMATION jbi;
    DWORD jret = 0;
    memset(&jbi, 0, sizeof jbi);
    CHECK(QueryInformationJobObject(h_job, JobObjectBasicLimitInformation, &jbi, sizeof jbi, &jret),
          "child: QueryInformationJobObject");
    CHECK(jbi.PriorityClass == BELOW_NORMAL_PRIORITY_CLASS && jbi.SchedulingClass == 3,
          "child: inherited job preserved PriorityClass & SchedulingClass");

    /* 8. W2-B #12: inherited secondary console screen buffer keeps non-primary dimensions & empty DACL */
    if (p->h_csb_sec) {
        HANDLE h_csb = (HANDLE)(uintptr_t)p->h_csb_sec;
        CONSOLE_SCREEN_BUFFER_INFO csbi;
        memset(&csbi, 0, sizeof csbi);
        CHECK(GetConsoleScreenBufferInfo(h_csb, &csbi), "child: GetConsoleScreenBufferInfo(inherited secondary)");
        CHECK(csbi.dwSize.X == 92 && csbi.dwSize.Y == 31, "child: inherited secondary CSB kept size 92x31");
        /* Win11 26100 (RUN16 sweep190 q1440.console.*.a_new_screen_buffer.*): GetKernelObjectSecurity on console
         * handles returns ERROR_NOT_SUPPORTED (50); verify both that and that the inherited empty DACL still
         * blocks DuplicateHandle privilege escalation. */
        BYTE cbuf[256]; DWORD cneed = 0;
        SetLastError(0);
        CHECK(!GetKernelObjectSecurity(h_csb, DACL_SECURITY_INFORMATION, cbuf, sizeof cbuf, &cneed) &&
              GetLastError() == ERROR_NOT_SUPPORTED,
              "child: GetKernelObjectSecurity(inherited secondary CSB) returns ERROR_NOT_SUPPORTED");
        SetLastError(0);
        CHECK(!DuplicateHandle(cur, h_csb, cur, &dup, FILE_ALL_ACCESS, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
              "child: inherited secondary CSB empty DACL blocks DuplicateHandle(FILE_ALL_ACCESS) escalation");
        if (dup) { CloseHandle(dup); dup = NULL; }
    }

    /* 9. SIB-SD-15: cross-process OpenPrivateNamespace denied by empty DACL */
    HANDLE bd = CreateBoundaryDescriptorW(p->pns_name, 0);
    if (bd) {
        SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
        PSID everyone = NULL;
        if (AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone)) {
            AddSIDToBoundaryDescriptor(&bd, everyone);
            SetLastError(0);
            HANDLE pns = OpenPrivateNamespaceW(bd, p->pns_name);
            CHECK(!pns && GetLastError() == ERROR_ACCESS_DENIED, "child: OpenPrivateNamespace empty-DACL denied");
            if (pns) ClosePrivateNamespace(pns, 0);
            FreeSid(everyone);
        }
        DeleteBoundaryDescriptor(bd);
    }

    UnmapViewOfFile(p);
    return g_fail ? 1 : 0;
}

static int run_sleeper(void)
{
    Sleep(10000);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--child")) return run_child(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "--sleep")) return run_sleeper();

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *NtCreateEvent_t)(HANDLE *, ACCESS_MASK, OA_ *, int, BOOLEAN);
    typedef LONG (WINAPI *NtCreateKeyedEvent_t)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
    typedef LONG (WINAPI *NtOpenKeyedEvent_t)(HANDLE *, ACCESS_MASK, OA_ *);
    typedef LONG (WINAPI *NtCreateDirectoryObject_t)(HANDLE *, ACCESS_MASK, OA_ *);
    typedef LONG (WINAPI *NtOpenDirectoryObject_t)(HANDLE *, ACCESS_MASK, OA_ *);
    typedef LONG (WINAPI *NtCreateSymbolicLinkObject_t)(HANDLE *, ACCESS_MASK, OA_ *, USTR_ *);
    typedef LONG (WINAPI *NtOpenSymbolicLinkObject_t)(HANDLE *, ACCESS_MASK, OA_ *);
    typedef LONG (WINAPI *NtQuerySecurityObject_t)(HANDLE, SECURITY_INFORMATION, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *NtSetSecurityObject_t)(HANDLE, SECURITY_INFORMATION, void *);
    typedef LONG (WINAPI *NtDuplicateToken_t)(HANDLE, ACCESS_MASK, OA_ *, BOOLEAN, TOKEN_TYPE, HANDLE *);
    typedef LONG (WINAPI *NtCreateLowBoxToken_t)(HANDLE *, HANDLE, ACCESS_MASK, OA_ *, PSID, ULONG, void *, ULONG, HANDLE *);
    typedef void (WINAPI *RtlAcquirePebLock_t)(void);
    typedef void (WINAPI *RtlReleasePebLock_t)(void);
    typedef BOOLEAN (WINAPI *RtlTryAcquirePebLock_t)(void);

    NtCreateEvent_t pNtCreateEvent = (NtCreateEvent_t)GetProcAddress(nt, "NtCreateEvent");
    NtCreateKeyedEvent_t pNtCreateKeyedEvent = (NtCreateKeyedEvent_t)GetProcAddress(nt, "NtCreateKeyedEvent");
    NtOpenKeyedEvent_t pNtOpenKeyedEvent = (NtOpenKeyedEvent_t)GetProcAddress(nt, "NtOpenKeyedEvent");
    NtCreateDirectoryObject_t pNtCreateDirectoryObject = (NtCreateDirectoryObject_t)GetProcAddress(nt, "NtCreateDirectoryObject");
    NtOpenDirectoryObject_t pNtOpenDirectoryObject = (NtOpenDirectoryObject_t)GetProcAddress(nt, "NtOpenDirectoryObject");
    NtCreateSymbolicLinkObject_t pNtCreateSymlink = (NtCreateSymbolicLinkObject_t)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    NtOpenSymbolicLinkObject_t pNtOpenSymlink = (NtOpenSymbolicLinkObject_t)GetProcAddress(nt, "NtOpenSymbolicLinkObject");
    NtQuerySecurityObject_t pNtQuerySec = (NtQuerySecurityObject_t)GetProcAddress(nt, "NtQuerySecurityObject");
    NtSetSecurityObject_t pNtSetSec = (NtSetSecurityObject_t)GetProcAddress(nt, "NtSetSecurityObject");
    NtDuplicateToken_t pNtDupToken = (NtDuplicateToken_t)GetProcAddress(nt, "NtDuplicateToken");
    NtCreateLowBoxToken_t pNtCreateLowBox = (NtCreateLowBoxToken_t)GetProcAddress(nt, "NtCreateLowBoxToken");
    RtlAcquirePebLock_t pAcqPeb = (RtlAcquirePebLock_t)GetProcAddress(nt, "RtlAcquirePebLock");
    RtlReleasePebLock_t pRelPeb = (RtlReleasePebLock_t)GetProcAddress(nt, "RtlReleasePebLock");
    RtlTryAcquirePebLock_t pTryPeb = (RtlTryAcquirePebLock_t)GetProcAddress(nt, "RtlTryAcquirePebLock");

    SECURITY_DESCRIPTOR sd_empty, sd_large, sd_ro_sec;
    BYTE acl_empty[64], acl_large[2048], acl_ro[128];
    CHECK(make_empty_dacl_sd(&sd_empty, acl_empty, sizeof acl_empty), "make_empty_dacl_sd");
    CHECK(make_large_empty_like_sd(&sd_large, acl_large, sizeof acl_large), "make_large_empty_like_sd");
    CHECK(make_allow_mask_sd(&sd_ro_sec, acl_ro, sizeof acl_ro, FILE_MAP_READ | SECTION_QUERY | READ_CONTROL), "make_ro_sd");
    SECURITY_ATTRIBUTES sa_empty = { sizeof sa_empty, &sd_empty, FALSE };
    SECURITY_ATTRIBUTES sa_empty_inh = { sizeof sa_empty_inh, &sd_empty, TRUE };
    SECURITY_ATTRIBUTES sa_large_inh = { sizeof sa_large_inh, &sd_large, TRUE };
    SECURITY_ATTRIBUTES sa_inh = { sizeof sa_inh, NULL, TRUE };

    DWORD pid = GetCurrentProcessId();
    HANDLE cur = GetCurrentProcess();

    /* ---- A. SIB-SD-2: Create*(existing) & NtCreateEvent(OBJ_OPENIF vs !OBJ_OPENIF) ---- */
    {
        WCHAR evn[96];
        swprintf(evn, 96, L"Local\\w1365_ev_empty_%lu", (unsigned long)pid);
        HANDLE e1 = CreateEventW(&sa_empty, TRUE, FALSE, evn);
        CHECK(e1 != NULL, "CreateEventW empty-DACL");
        SetLastError(0);
        HANDLE e2 = CreateEventW(NULL, TRUE, FALSE, evn);
        CHECK(!e2 && GetLastError() == ERROR_ACCESS_DENIED, "same-proc CreateEventW existing empty-DACL denied");
        if (e2) CloseHandle(e2);

        WCHAR nt_evn[128];
        swprintf(nt_evn, 128, L"\\Sessions\\1\\BaseNamedObjects\\w1365_ev_empty_%lu", (unsigned long)pid);
        USTR_ us; OA_ oa;
        init_ustr(&us, nt_evn);
        init_oa(&oa, &us, 0, NULL);
        HANDLE eh = NULL;
        CHECK_ST(pNtCreateEvent(&eh, EVENT_ALL_ACCESS, &oa, 0, FALSE), 0xC0000035, "NtCreateEvent !OBJ_OPENIF collision before DACL");
        init_oa(&oa, &us, OBJ_OPENIF_, NULL);
        CHECK_ST(pNtCreateEvent(&eh, EVENT_ALL_ACCESS, &oa, 0, FALSE), 0xC0000022, "NtCreateEvent OBJ_OPENIF empty-DACL denied");
        CloseHandle(e1);

        WCHAR sname[96];
        swprintf(sname, 96, L"Local\\w1365_sec_empty_%lu", (unsigned long)pid);
        HANDLE s1 = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_empty, PAGE_READWRITE, 0, 4096, sname);
        CHECK(s1 != NULL, "CreateFileMappingW empty-DACL");
        SetLastError(0);
        HANDLE s2 = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, sname);
        CHECK(!s2 && GetLastError() == ERROR_ACCESS_DENIED, "CreateFileMappingW existing empty-DACL denied");
        if (s2) CloseHandle(s2);
        CloseHandle(s1);
    }

    /* ---- B. SIB-SD-4: Win11 ObDuplicateObject ValidAccessMask masking + Token SD persistence ---- */
    {
        typedef LONG (WINAPI *pNtQueryObject_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
        pNtQueryObject_t pNtQO = (pNtQueryObject_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
        struct { ULONG attr, access, hcnt, pcnt; ULONG pad[10]; } obi;

        /* Win11 ObDuplicateObject: TargetAccess = DesiredAccess & (ValidAccessMask | ACCESS_SYSTEM_SECURITY);
         * unsupported specific bits in 0x0000FFFF are stripped, reserved high bits (0x0CE00000) fail with
         * ERROR_ACCESS_DENIED, and widening beyond SourceAccess is still checked against the object's SD. */
        HANDLE ev = CreateEventW(&sa_empty, TRUE, FALSE, NULL);
        HANDLE dup = NULL, ev_sync = NULL;
        /* Event ValidAccessMask is 0x001F0003; bit 0x00000004 is masked to 0 */
        CHECK(DuplicateHandle(cur, ev, cur, &dup, 0x00000004u, FALSE, 0) && dup,
              "DuplicateHandle(Event, invalid bit 0x4) masks to 0");
        if (dup) {
            memset(&obi, 0, sizeof obi);
            CHECK(pNtQO && pNtQO(dup, 0, &obi, sizeof obi, NULL) == 0 && obi.access == 0,
                  "Event dup 0x4 GrantedAccess == 0");
            CloseHandle(dup); dup = NULL;
        }
        SetLastError(0);
        CHECK(!DuplicateHandle(cur, ev, cur, &dup, 0x04000000u, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
              "DuplicateHandle(Event, reserved bit 0x04000000) denied");
        CHECK(DuplicateHandle(cur, ev, cur, &ev_sync, SYNCHRONIZE, FALSE, 0) && ev_sync, "downgrade Event to SYNCHRONIZE");
        SetLastError(0);
        CHECK(!DuplicateHandle(cur, ev_sync, cur, &dup, EVENT_MODIFY_STATE, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
              "empty-DACL Event cannot widen SYNCHRONIZE -> EVENT_MODIFY_STATE");
        if (ev_sync) CloseHandle(ev_sync);

        HANDLE mtx = CreateMutexW(&sa_empty, FALSE, NULL);
        HANDLE mtx_sync = NULL;
        /* Mutex ValidAccessMask is 0x001F0001; bit 0x00000002 is masked out */
        CHECK(DuplicateHandle(cur, mtx, cur, &dup, 0x00000002u, FALSE, 0) && dup,
              "DuplicateHandle(Mutex, invalid bit 0x2) masks to 0");
        if (dup) {
            memset(&obi, 0, sizeof obi);
            CHECK(pNtQO && pNtQO(dup, 0, &obi, sizeof obi, NULL) == 0 && obi.access == 0,
                  "Mutex dup 0x2 GrantedAccess == 0");
            CloseHandle(dup); dup = NULL;
        }
        CHECK(DuplicateHandle(cur, mtx, cur, &mtx_sync, 0x00100002u, FALSE, 0) && mtx_sync,
              "DuplicateHandle(Mutex, 0x100002) masks to SYNCHRONIZE");
        if (mtx_sync) {
            memset(&obi, 0, sizeof obi);
            CHECK(pNtQO && pNtQO(mtx_sync, 0, &obi, sizeof obi, NULL) == 0 && obi.access == SYNCHRONIZE,
                  "Mutex dup 0x100002 GrantedAccess == SYNCHRONIZE");
            SetLastError(0);
            CHECK(!DuplicateHandle(cur, mtx_sync, cur, &dup, MUTANT_QUERY_STATE, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
                  "empty-DACL Mutex cannot widen SYNCHRONIZE -> MUTANT_QUERY_STATE");
            CloseHandle(mtx_sync);
        }
        SetLastError(0);
        CHECK(!DuplicateHandle(cur, mtx, cur, &dup, 0x04000000u, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
              "DuplicateHandle(Mutex, reserved bit 0x04000000) denied");
        CloseHandle(mtx);
        CloseHandle(ev);

        HANDLE ptok = NULL, dtok = NULL, rtok = NULL;
        CHECK(OpenProcessToken(cur, TOKEN_DUPLICATE | TOKEN_QUERY | WRITE_DAC | READ_CONTROL, &ptok), "OpenProcessToken");
        CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, &sa_empty, SecurityImpersonation, TokenPrimary, &dtok), "DuplicateTokenEx(sa_empty)");
        CHECK(sd_has_empty_dacl(dtok), "DuplicateTokenEx applied sa_empty");
        CHECK(DuplicateHandle(cur, dtok, cur, &rtok, TOKEN_QUERY | READ_CONTROL, FALSE, 0), "downgrade token");
        SetLastError(0);
        CHECK(!DuplicateHandle(cur, rtok, cur, &dup, TOKEN_ALL_ACCESS, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
              "empty-DACL token cannot escalate via DuplicateHandle");
        if (dup) { CloseHandle(dup); dup = NULL; }
        CloseHandle(rtok);
        CloseHandle(dtok);

        /* SetKernelObjectSecurity on token persists */
        CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &dtok), "DuplicateTokenEx default");
        CHECK(SetKernelObjectSecurity(dtok, DACL_SECURITY_INFORMATION, &sd_empty), "SetKernelObjectSecurity(token)");
        CHECK(sd_has_empty_dacl(dtok), "token SetKernelObjectSecurity persisted");
        CloseHandle(dtok);
        CloseHandle(ptok);
    }

    /* ---- C. SIB-SD-5: Pseudo-handles -1/-2 SDs shared with OpenProcess/OpenThread ---- */
    {
        SECURITY_DESCRIPTOR sd_allow_query;
        BYTE acl_q[128];
        CHECK(make_allow_mask_sd(&sd_allow_query, acl_q, sizeof acl_q, PROCESS_QUERY_LIMITED_INFORMATION | READ_CONTROL | WRITE_DAC), "make_allow_query");
        BYTE saved_proc_sd[1024]; DWORD saved_sz = 0;
        CHECK(GetKernelObjectSecurity(cur, DACL_SECURITY_INFORMATION, saved_proc_sd, sizeof saved_proc_sd, &saved_sz), "save self proc SD");
        CHECK(SetKernelObjectSecurity(cur, DACL_SECURITY_INFORMATION, &sd_allow_query), "SetKernelObjectSecurity(-1)");

        /* OpenProcess(PROCESS_ALL_ACCESS, cur_pid) must be denied, PROCESS_QUERY_LIMITED_INFORMATION allowed */
        SetLastError(0);
        HANDLE op_all = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
        CHECK(!op_all && GetLastError() == ERROR_ACCESS_DENIED, "OpenProcess(self, ALL_ACCESS) denied by -1 SD");
        if (op_all) CloseHandle(op_all);
        HANDLE op_q = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | READ_CONTROL, FALSE, pid);
        CHECK(op_q != NULL, "OpenProcess(self, QUERY_LIMITED) allowed by -1 SD");
        if (op_q) CloseHandle(op_q);

        /* Restore self process DACL! */
        CHECK(SetKernelObjectSecurity(cur, DACL_SECURITY_INFORMATION, saved_proc_sd), "restore self proc SD");

        /* Thread pseudo-handle -2 */
        BYTE saved_thr_sd[1024]; DWORD saved_tsz = 0;
        HANDLE cthr = GetCurrentThread();
        CHECK(GetKernelObjectSecurity(cthr, DACL_SECURITY_INFORMATION, saved_thr_sd, sizeof saved_thr_sd, &saved_tsz), "save self thr SD");
        CHECK(SetKernelObjectSecurity(cthr, DACL_SECURITY_INFORMATION, &sd_empty), "SetKernelObjectSecurity(-2)");
        CHECK(sd_has_empty_dacl(cthr), "GetKernelObjectSecurity(-2) sees persisted empty DACL");
        CHECK(SetKernelObjectSecurity(cthr, DACL_SECURITY_INFORMATION, saved_thr_sd), "restore self thr SD");
    }

    /* ---- D. SIB-SD-6: SACL checks handle ACCESS_SYSTEM_SECURITY + Get/SetNamedSecurityInfo SE_KERNEL_OBJECT ---- */
    {
        WCHAR evn[96];
        swprintf(evn, 96, L"Local\\w1365_sacl_ev_%lu", (unsigned long)pid);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, evn);
        CHECK(ev != NULL, "CreateEventW sacl test");
        BYTE buf[256]; DWORD need = 0;
        SetLastError(0);
        CHECK(!GetKernelObjectSecurity(ev, SACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_ACCESS_DENIED,
              "GetKernelObjectSecurity(SACL) without ACCESS_SYSTEM_SECURITY -> ERROR_ACCESS_DENIED");
        PSECURITY_DESCRIPTOR gsd = NULL;
        CHECK(GetSecurityInfo(ev, SE_KERNEL_OBJECT, SACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &gsd) == ERROR_ACCESS_DENIED,
              "GetSecurityInfo(SACL) without ACCESS_SYSTEM_SECURITY -> ERROR_ACCESS_DENIED");
        ULONG nt_need = 0;
        CHECK_ST(pNtQuerySec(ev, SACL_SECURITY_INFORMATION, buf, sizeof buf, &nt_need), 0xC0000022,
                 "NtQuerySecurityObject(SACL) without ACCESS_SYSTEM_SECURITY -> STATUS_ACCESS_DENIED");
        CHECK_ST(pNtSetSec(ev, SACL_SECURITY_INFORMATION, &sd_empty), 0xC0000022,
                 "NtSetSecurityObject(SACL) without ACCESS_SYSTEM_SECURITY -> STATUS_ACCESS_DENIED");

        /* GetNamedSecurityInfo / SetNamedSecurityInfo for SE_KERNEL_OBJECT */
        CHECK(SetNamedSecurityInfoW(evn, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, (PACL)acl_empty, NULL) == ERROR_SUCCESS,
              "SetNamedSecurityInfoW(SE_KERNEL_OBJECT)");
        CHECK(sd_has_empty_dacl(ev), "SetNamedSecurityInfoW(SE_KERNEL_OBJECT) updated live event");
        PACL qdacl = NULL;
        gsd = NULL;
        CHECK(GetNamedSecurityInfoW(evn, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &qdacl, NULL, &gsd) == ERROR_SUCCESS && gsd && qdacl,
              "GetNamedSecurityInfoW(SE_KERNEL_OBJECT)");
        if (gsd) LocalFree(gsd);
        CloseHandle(ev);

        /* pseudo_self DuplicateHandle preserves ACCESS_SYSTEM_SECURITY when SeSecurityPrivilege is enabled */
        HANDLE ptok_sacl = NULL;
        if (OpenProcessToken(cur, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &ptok_sacl)) {
            LUID luid_sec;
            if (LookupPrivilegeValueW(NULL, L"SeSecurityPrivilege", &luid_sec)) {
                TOKEN_PRIVILEGES tp, prev_tp;
                DWORD prev_len = sizeof prev_tp;
                tp.PrivilegeCount = 1;
                tp.Privileges[0].Luid = luid_sec;
                tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                if (AdjustTokenPrivileges(ptok_sacl, FALSE, &tp, sizeof prev_tp, &prev_tp, &prev_len) && GetLastError() == ERROR_SUCCESS) {
                    HANDLE p_sacl = NULL;
                    CHECK(DuplicateHandle(cur, cur, cur, &p_sacl, READ_CONTROL | ACCESS_SYSTEM_SECURITY, FALSE, 0) && p_sacl,
                          "pseudo_self DuplicateHandle(ACCESS_SYSTEM_SECURITY) with SeSecurityPrivilege");
                    if (p_sacl) {
                        DWORD sn = 0;
                        BOOL ok_s = GetKernelObjectSecurity(p_sacl, SACL_SECURITY_INFORMATION, buf, sizeof buf, &sn);
                        DWORD es = GetLastError();
                        CHECK(ok_s || es == ERROR_INSUFFICIENT_BUFFER, "GetKernelObjectSecurity(SACL) on pseudo_self dup");
                        CloseHandle(p_sacl);
                    }
                    AdjustTokenPrivileges(ptok_sacl, FALSE, &prev_tp, 0, NULL, NULL);
                }
            }
            CloseHandle(ptok_sacl);
        }
    }

    /* ---- E. SIB-SD-12: CreateIoCompletionPort(file, existing) checks IO_COMPLETION_MODIFY_STATE ---- */
    {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE iocp_ro = NULL;
        CHECK(iocp && DuplicateHandle(cur, iocp, cur, &iocp_ro, IO_COMPLETION_QUERY_STATE, FALSE, 0), "downgrade IOCP");
        WCHAR fn[MAX_PATH];
        GetTempPathW(MAX_PATH, fn);
        wcscat(fn, L"w1365_iocp_test.tmp");
        HANDLE f = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW overlapped for IOCP");
        SetLastError(0);
        HANDLE bound = CreateIoCompletionPort(f, iocp_ro, 1, 0);
        CHECK(!bound && GetLastError() == ERROR_ACCESS_DENIED, "CreateIoCompletionPort without MODIFY_STATE denied");
        CloseHandle(f);
        CloseHandle(iocp_ro);
        CloseHandle(iocp);
    }

    /* ---- F. SIB-SD-13: NtDuplicateToken & NtCreateLowBoxToken apply oa->SecurityDescriptor ---- */
    {
        HANDLE ptok = NULL, nt_dtok = NULL, lbtok = NULL;
        CHECK(OpenProcessToken(cur, TOKEN_DUPLICATE | TOKEN_QUERY, &ptok), "OpenProcessToken for NT");
        OA_ oa; init_oa(&oa, NULL, 0, &sd_empty);
        CHECK_ST(pNtDupToken(ptok, TOKEN_ALL_ACCESS, &oa, FALSE, TokenPrimary, &nt_dtok), 0, "NtDuplicateToken with SD");
        if (nt_dtok) {
            CHECK(sd_has_empty_dacl(nt_dtok), "NtDuplicateToken persisted oa->SD");
            CloseHandle(nt_dtok);
        }
        if (pNtCreateLowBox) {
            SID_IDENTIFIER_AUTHORITY app_auth = { { 0, 0, 0, 0, 0, 15 } };
            PSID pkg_sid = NULL;
            if (AllocateAndInitializeSid(&app_auth, 2, 2, 12345, 0, 0, 0, 0, 0, 0, &pkg_sid)) {
                CHECK_ST(pNtCreateLowBox(&lbtok, ptok, TOKEN_ALL_ACCESS, &oa, pkg_sid, 0, NULL, 0, NULL), 0, "NtCreateLowBoxToken with SD");
                if (lbtok) {
                    CHECK(sd_has_empty_dacl(lbtok), "NtCreateLowBoxToken persisted oa->SD");
                    CloseHandle(lbtok);
                }
                FreeSid(pkg_sid);
            }
        }
        CloseHandle(ptok);
    }

    /* ---- G. SIB-SD-14 & 15: KeyedEvent, DirectoryObject, SymbolicLinkObject SD DACL ---- */
    {
        WCHAR kn[128];
        swprintf(kn, 128, L"\\Sessions\\1\\BaseNamedObjects\\w1365_ke_%lu", (unsigned long)pid);
        USTR_ us; OA_ oa;
        init_ustr(&us, kn);
        init_oa(&oa, &us, 0, &sd_empty);
        HANDLE ke1 = NULL, ke2 = NULL;
        CHECK_ST(pNtCreateKeyedEvent(&ke1, 0x001F0003u, &oa, 0), 0, "NtCreateKeyedEvent empty-DACL");
        init_oa(&oa, &us, OBJ_OPENIF_, NULL);
        CHECK_ST(pNtCreateKeyedEvent(&ke2, 0x001F0003u, &oa, 0), 0xC0000022, "NtCreateKeyedEvent OBJ_OPENIF empty-DACL denied");
        CHECK_ST(pNtOpenKeyedEvent(&ke2, 0x001F0003u, &oa), 0xC0000022, "NtOpenKeyedEvent empty-DACL denied");
        if (ke1) CloseHandle(ke1);

        WCHAR dn[128], ln[128], tgt[64];
        swprintf(dn, 128, L"\\Sessions\\1\\BaseNamedObjects\\w1365_dir_%lu", (unsigned long)pid);
        init_ustr(&us, dn);
        init_oa(&oa, &us, 0, &sd_empty);
        HANDLE d1 = NULL, d2 = NULL;
        CHECK_ST(pNtCreateDirectoryObject(&d1, DIRECTORY_ALL_ACCESS, &oa), 0, "NtCreateDirectoryObject empty-DACL");
        CHECK(sd_has_empty_dacl(d1), "NtCreateDirectoryObject persisted empty DACL");
        init_oa(&oa, &us, OBJ_OPENIF_, NULL);
        CHECK_ST(pNtCreateDirectoryObject(&d2, DIRECTORY_ALL_ACCESS, &oa), 0xC0000022, "NtCreateDirectoryObject OBJ_OPENIF empty-DACL denied");
        CHECK_ST(pNtOpenDirectoryObject(&d2, DIRECTORY_QUERY, &oa), 0xC0000022, "NtOpenDirectoryObject empty-DACL denied");
        if (d1) CloseHandle(d1);

        swprintf(ln, 128, L"\\Sessions\\1\\BaseNamedObjects\\w1365_sym_%lu", (unsigned long)pid);
        wcscpy(tgt, L"\\BaseNamedObjects");
        USTR_ lus, tus;
        init_ustr(&lus, ln); init_ustr(&tus, tgt);
        init_oa(&oa, &lus, 0, &sd_empty);
        HANDLE l1 = NULL, l2 = NULL;
        CHECK_ST(pNtCreateSymlink(&l1, 0x000F0003u, &oa, &tus), 0, "NtCreateSymbolicLinkObject empty-DACL");
        CHECK(sd_has_empty_dacl(l1), "NtCreateSymbolicLinkObject persisted empty DACL");
        init_oa(&oa, &lus, OBJ_OPENIF_, NULL);
        CHECK_ST(pNtCreateSymlink(&l2, 0x000F0003u, &oa, &tus), 0xC0000022, "NtCreateSymbolicLinkObject OBJ_OPENIF empty-DACL denied");
        CHECK_ST(pNtOpenSymlink(&l2, 0x00000001u, &oa), 0xC0000022, "NtOpenSymbolicLinkObject empty-DACL denied");
        if (l1) CloseHandle(l1);
    }

    /* ---- H. W2-B #7: File-backed named section keeps file_map_track across OpenFileMappingW ---- */
    {
        WCHAR tmp[MAX_PATH], sname[96];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(sname, 96, L"Local\\w1365_fsec_%lu", (unsigned long)pid);
        wcscat(tmp, L"w1365_fsec_track.bin");
        HANDLE f = CreateFileW(tmp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW for fsec");
        DWORD w = 0; BYTE z[4096] = { 1 };
        WriteFile(f, z, sizeof z, &w, NULL);
        HANDLE s1 = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 4096, sname);
        CHECK(s1 != NULL, "CreateFileMappingW file-backed");
        HANDLE s2 = OpenFileMappingW(FILE_MAP_READ, FALSE, sname);
        CHECK(s2 != NULL, "OpenFileMappingW file-backed");
        CloseHandle(f);
        CloseHandle(s1);
        /* s2 is still open -> file_map_track must still block a CreateFileW lacking FILE_SHARE_WRITE! */
        SetLastError(0);
        HANDLE f2 = CreateFileW(tmp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(f2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION, "OpenFileMappingW kept file_map_track");
        if (f2 != INVALID_HANDLE_VALUE) CloseHandle(f2);
        CloseHandle(s2);
        DeleteFileW(tmp);
    }

    /* ---- I. W3-A #9: FLS Free callback isolation & FlsGetValue on freed slot ---- */
    {
        DWORD idx = FlsAlloc(fls_free_cb);
        CHECK(idx != FLS_OUT_OF_INDEXES, "FlsAlloc");
        CHECK(FlsSetValue(idx, (void *)(uintptr_t)0x1234), "FlsSetValue");
        g_fls_slot_under_free = idx;
        g_fls_cb_ran = 0; g_fls_reused_in_cb = 0;
        CHECK(FlsFree(idx), "FlsFree");
        CHECK(g_fls_cb_ran == 1 && g_fls_reused_in_cb == 0, "FlsFree did not reuse slot during callback");
        /* Win11 10.0.26100 (kernel32:fiber:576-634): FlsGetValue on a freed slot <= fls_high_index returns
         * NULL and clears LastError to ERROR_SUCCESS; double FlsFree and FlsGetValue(0) fail with ERROR_INVALID_PARAMETER. */
        SetLastError(0xdeadbeef);
        void *gv = FlsGetValue(idx);
        CHECK(gv == NULL && GetLastError() == ERROR_SUCCESS, "FlsGetValue on freed slot -> NULL + ERROR_SUCCESS");
        SetLastError(0);
        CHECK(!FlsFree(idx) && GetLastError() == ERROR_INVALID_PARAMETER, "FlsFree double-free -> ERROR_INVALID_PARAMETER");
        SetLastError(0);
        CHECK(FlsGetValue(0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "FlsGetValue(0) -> ERROR_INVALID_PARAMETER");

        /* Concurrent FlsFree + exiting worker thread must skip FLS_CB_FREEING_ in fls_snapshot_locked */
        g_fls_race_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_fls_race_go = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_fls_race_exited = 0;
        g_fls_race_idx = FlsAlloc(fls_race_cb);
        CHECK(g_fls_race_idx != FLS_OUT_OF_INDEXES, "FlsAlloc race");
        CHECK(FlsSetValue(g_fls_race_idx, (void *)(uintptr_t)0x9999), "FlsSetValue race");
        HANDLE rth = CreateThread(NULL, 0, fls_race_worker, NULL, 0, NULL);
        CHECK(rth != NULL && WaitForSingleObject(g_fls_race_ready, 5000) == WAIT_OBJECT_0, "fls race worker ready");
        CHECK(FlsFree(g_fls_race_idx), "FlsFree concurrent with thread exit");
        CHECK(WaitForSingleObject(rth, 5000) == WAIT_OBJECT_0 && g_fls_race_exited == 1, "fls race worker exited cleanly");
        CloseHandle(rth);
        CloseHandle(g_fls_race_ready);
        CloseHandle(g_fls_race_go);
        g_fls_race_ready = g_fls_race_go = NULL;
    }

    /* ---- J. W4 #10 & #20: Live PEB FastPebLock & TlsGetValue NULL TlsExpansionSlots ---- */
    {
        if (pAcqPeb && pRelPeb && pTryPeb) {
            BYTE *teb = (BYTE *)NtCurrentTeb();
            BYTE *peb = *(BYTE **)(teb + (sizeof(void *) == 8 ? 0x60 : 0x30));
            CRITICAL_SECTION **peb_lock_slot = (CRITICAL_SECTION **)(peb + (sizeof(void *) == 8 ? 0x38 : 0x1C));
            CRITICAL_SECTION custom_cs;
            InitializeCriticalSection(&custom_cs);
            CRITICAL_SECTION *orig = *peb_lock_slot;
            *peb_lock_slot = &custom_cs;
            pAcqPeb();
            CHECK(custom_cs.RecursionCount == 1, "RtlAcquirePebLock locked live PEB->FastPebLock");
            CHECK(pTryPeb(), "RtlTryAcquirePebLock re-entered live PEB->FastPebLock");
            CHECK(custom_cs.RecursionCount == 2, "RtlTryAcquirePebLock recursion == 2");
            pRelPeb();
            pRelPeb();
            CHECK(custom_cs.RecursionCount == 0, "RtlReleasePebLock unlocked live PEB->FastPebLock");
            *peb_lock_slot = orig;
            DeleteCriticalSection(&custom_cs);
        }
        /* W4 #20: TlsGetValue with NULL TEB->TlsExpansionSlots must return NULL without crashing */
        BYTE *teb = (BYTE *)NtCurrentTeb();
        void ***exp_slot = (void ***)(teb + (sizeof(void *) == 8 ? 0x1780 : 0xF94));
        void **saved_exp = *exp_slot;
        *exp_slot = NULL;
        SetLastError(123);
        void *tv = TlsGetValue(70);
        CHECK(tv == NULL && GetLastError() == 0, "TlsGetValue(70) with NULL TlsExpansionSlots returns NULL/0");
        *exp_slot = saved_exp;
    }

    /* ---- K. W2-C #3 & #14: security.cpp probes ---- */
    {
        DWORD len = 64;
        SetLastError(0);
        CHECK(!CreateWellKnownSid(WinWorldSid, NULL, (void *)(uintptr_t)0x1000, &len) && GetLastError() == ERROR_NOACCESS,
              "CreateWellKnownSid unmapped sid -> ERROR_NOACCESS");
        SetLastError(0);
        CHECK(!CreateWellKnownSid(WinWorldSid, NULL, NULL, (DWORD *)(uintptr_t)0x1000) && GetLastError() == ERROR_NOACCESS,
              "CreateWellKnownSid unmapped len -> ERROR_NOACCESS");
    }

    /* ---- L. Cross-Process Suite (SIB-SD-1,2,3,5,7,8,9,15 + W2-B #4,5,12,13,14) ---- */
    {
        HANDLE h_cfg = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa_inh, PAGE_READWRITE, 0, 4096, NULL);
        CHECK(h_cfg != NULL, "CreateFileMappingW cfg");
        child_payload *p = (child_payload *)MapViewOfFile(h_cfg, FILE_MAP_WRITE, 0, 0, sizeof *p);
        memset(p, 0, sizeof *p);

        swprintf(p->named_ev, 96, L"Local\\w1365_xev_%lu", (unsigned long)pid);
        HANDLE h_xev = CreateEventW(&sa_empty, TRUE, FALSE, p->named_ev);
        CHECK(h_xev != NULL, "CreateEventW xproc empty-DACL");

        swprintf(p->named_pipe_empty, 96, L"\\\\.\\pipe\\w1365_pe_%lu", (unsigned long)pid);
        HANDLE h_pe = CreateNamedPipeW(p->named_pipe_empty, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 4, 4096, 4096, 0, &sa_empty);
        CHECK(h_pe != INVALID_HANDLE_VALUE, "CreateNamedPipeW empty-DACL");

        /* Downgraded RO file handle */
        WCHAR rfn[MAX_PATH];
        GetTempPathW(MAX_PATH, rfn);
        wcscat(rfn, L"w1365_ro_inh.tmp");
        HANDLE hf_rw = CreateFileW(rfn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        HANDLE hf_ro = NULL;
        CHECK(hf_rw != INVALID_HANDLE_VALUE && DuplicateHandle(cur, hf_rw, cur, &hf_ro, GENERIC_READ, TRUE, 0), "downgrade file RO inh");
        p->h_file_ro = (DWORD)(uintptr_t)hf_ro;

        /* Downgraded RO message pipe handle */
        WCHAR rpn[96];
        swprintf(rpn, 96, L"\\\\.\\pipe\\w1365_pro_%lu", (unsigned long)pid);
        HANDLE hp_srv = CreateNamedPipeW(rpn, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 2, 4096, 4096, 0, NULL);
        HANDLE hp_cli = CreateFileW(rpn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        DWORD rmode = PIPE_READMODE_MESSAGE;
        SetNamedPipeHandleState(hp_cli, &rmode, NULL, NULL);
        HANDLE hp_ro = NULL;
        CHECK(DuplicateHandle(cur, hp_cli, cur, &hp_ro, FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, TRUE, 0), "downgrade pipe RO inh");
        p->h_pipe_ro = (DWORD)(uintptr_t)hp_ro;

        /* Waiting server pipe (W2-B #4: child inheriting waiting server must NOT hang parent's ConnectNamedPipe!) */
        WCHAR wpn[96];
        swprintf(wpn, 96, L"\\\\.\\pipe\\w1365_wsrv_%lu", (unsigned long)pid);
        HANDLE h_wsrv = CreateNamedPipeW(wpn, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 2, 4096, 4096, 0, &sa_inh);
        CHECK(h_wsrv != INVALID_HANDLE_VALUE, "CreateNamedPipeW waiting server inh");
        p->h_wait_srv = (DWORD)(uintptr_t)h_wsrv;

        /* PIPE_NOWAIT pipe (W2-B #5) */
        WCHAR nwn[96];
        swprintf(nwn, 96, L"\\\\.\\pipe\\w1365_nw_%lu", (unsigned long)pid);
        HANDLE h_nw = CreateNamedPipeW(nwn, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_NOWAIT, 2, 4096, 4096, 0, &sa_inh);
        CHECK(h_nw != INVALID_HANDLE_VALUE, "CreateNamedPipeW NOWAIT inh");
        p->h_nowait_srv = (DWORD)(uintptr_t)h_nw;

        /* Anonymous pipe with a DACL of its own (SIB-SD-9). An empty one: Windows 11 26100 refuses the pipe, whose write end the
         * caller may not open (recorded: sweep164, q1440.create.CreatePipe.DACL_empty, x64 and x86) */
        HANDLE ar = NULL, aw = NULL;
        SetLastError(0);
        CHECK(!CreatePipe(&ar, &aw, &sa_empty_inh, 0) && GetLastError() == ERROR_ACCESS_DENIED && !ar && !aw, "CreatePipe empty-DACL -> ACCESS_DENIED");
        SECURITY_DESCRIPTOR sd_anon;
        BYTE acl_anon[128];
        CHECK(make_allow_mask_sd(&sd_anon, acl_anon, sizeof acl_anon, PIPE_WRITE_MASK), "make_anon_sd");
        SECURITY_ATTRIBUTES sa_anon_inh = { sizeof sa_anon_inh, &sd_anon, TRUE };
        CHECK(CreatePipe(&ar, &aw, &sa_anon_inh, 0), "CreatePipe with a DACL");
        SetLastError(0);
        CHECK(!SetKernelObjectSecurity(ar, DACL_SECURITY_INFORMATION, &sd_empty) && GetLastError() == ERROR_ACCESS_DENIED,
              "SetKernelObjectSecurity(anon pipe without WRITE_DAC) -> ACCESS_DENIED");
        CHECK(sd_has_allow_mask(ar, PIPE_WRITE_MASK) && sd_has_allow_mask(aw, PIPE_WRITE_MASK), "parent: both ends of the anon pipe got the DACL from SA");
        p->h_anon_pipe_r = (DWORD)(uintptr_t)ar;

        /* Token with empty DACL (SIB-SD-5) */
        HANDLE ptok = NULL, dtok = NULL, dtok_ro = NULL;
        CHECK(OpenProcessToken(cur, TOKEN_DUPLICATE | TOKEN_QUERY, &ptok), "OpenProcessToken xproc");
        CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, &sa_empty_inh, SecurityImpersonation, TokenPrimary, &dtok), "DuplicateTokenEx empty inh");
        CHECK(DuplicateHandle(cur, dtok, cur, &dtok_ro, TOKEN_QUERY | READ_CONTROL, TRUE, 0), "downgrade token inh");
        p->h_tok_empty = (DWORD)(uintptr_t)dtok_ro;

        /* >750B SD Event (SIB-SD-5) */
        HANDLE h_big_full = CreateEventW(&sa_large_inh, TRUE, FALSE, NULL);
        HANDLE h_big_ro = NULL;
        CHECK(h_big_full && DuplicateHandle(cur, h_big_full, cur, &h_big_ro, SYNCHRONIZE | READ_CONTROL, TRUE, 0), "large SD event inh");
        p->h_large_ev = (DWORD)(uintptr_t)h_big_ro;

        /* Job with PriorityClass/SchedulingClass + KILL_ON_JOB_CLOSE (W2-B #14) */
        HANDLE h_job = CreateJobObjectW(&sa_inh, NULL);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
        memset(&jeli, 0, sizeof jeli);
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PRIORITY_CLASS | JOB_OBJECT_LIMIT_SCHEDULING_CLASS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        jeli.BasicLimitInformation.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS;
        jeli.BasicLimitInformation.SchedulingClass = 3;
        CHECK(SetInformationJobObject(h_job, JobObjectExtendedLimitInformation, &jeli, sizeof jeli), "SetInformationJobObject");
        p->h_job_limits = (DWORD)(uintptr_t)h_job;

        /* Sleeper child process created with empty-DACL Process & Thread attributes (SIB-SD-5) */
        WCHAR exe[MAX_PATH], sleep_cmd[MAX_PATH + 32];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(sleep_cmd, MAX_PATH + 32, L"\"%s\" --sleep", exe);
        STARTUPINFOW si_s = { sizeof si_s };
        PROCESS_INFORMATION pi_s = { 0 };
        CHECK(CreateProcessW(exe, sleep_cmd, &sa_empty_inh, &sa_empty_inh, FALSE, 0, NULL, NULL, &si_s, &pi_s), "CreateProcessW sleeper with sa_empty");
        CHECK(sd_has_empty_dacl(pi_s.hProcess), "sleeper process got sa_empty");
        CHECK(sd_has_empty_dacl(pi_s.hThread), "sleeper thread got sa_empty");
        HANDLE h_proc_ro = NULL, h_thr_ro = NULL;
        CHECK(DuplicateHandle(cur, pi_s.hProcess, cur, &h_proc_ro, PROCESS_QUERY_LIMITED_INFORMATION | READ_CONTROL, TRUE, 0), "downgrade sleeper proc inh");
        CHECK(DuplicateHandle(cur, pi_s.hThread, cur, &h_thr_ro, THREAD_QUERY_LIMITED_INFORMATION | READ_CONTROL, TRUE, 0), "downgrade sleeper thr inh");
        p->h_proc_empty = (DWORD)(uintptr_t)h_proc_ro;
        p->h_thr_empty = (DWORD)(uintptr_t)h_thr_ro;

        /* Already-ended thread handle with empty DACL (tests TT_OBJ_THREAD ended SD import) */
        HANDLE h_ethr = CreateThread(&sa_inh, 0, quick_exit_thread, NULL, 0, NULL);
        CHECK(h_ethr != NULL && WaitForSingleObject(h_ethr, 5000) == WAIT_OBJECT_0, "quick_exit_thread ended");
        CHECK(SetKernelObjectSecurity(h_ethr, DACL_SECURITY_INFORMATION, &sd_empty), "SetKernelObjectSecurity(ended thread)");
        p->h_ended_thr_empty = (DWORD)(uintptr_t)h_ethr;

        /* Assign sleeper to job to verify parent closing job handle does not prematurely kill sleeper while child holds job */
        CHECK(AssignProcessToJobObject(h_job, pi_s.hProcess), "AssignProcessToJobObject(sleeper)");

        /* Secondary console screen buffer (W2-B #12 + SIB-SD-17) */
        HANDLE h_csb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa_empty_inh, CONSOLE_TEXTMODE_BUFFER, NULL);
        if (h_csb != INVALID_HANDLE_VALUE) {
            COORD sz = { 92, 31 };
            SetConsoleScreenBufferSize(h_csb, sz);
            p->h_csb_sec = (DWORD)(uintptr_t)h_csb;
        }

        /* PrivateNamespace with empty DACL (SIB-SD-15) */
        swprintf(p->pns_name, 64, L"w1365_pns_%lu", (unsigned long)pid);
        HANDLE bd = CreateBoundaryDescriptorW(p->pns_name, 0);
        HANDLE h_pns = NULL;
        if (bd) {
            SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
            PSID everyone = NULL;
            if (AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone)) {
                AddSIDToBoundaryDescriptor(&bd, everyone);
                h_pns = CreatePrivateNamespaceW(&sa_empty, bd, p->pns_name);
                CHECK(h_pns != NULL, "CreatePrivateNamespaceW empty-DACL");
                FreeSid(everyone);
            }
        }

        /* Spawn test child suspended so we can duplicate its own empty-DACL process handle into it (pid == getpid() import path) */
        WCHAR child_cmd[MAX_PATH + 64];
        swprintf(child_cmd, MAX_PATH + 64, L"\"%s\" --child %llx", exe, (unsigned long long)(uintptr_t)h_cfg);
        STARTUPINFOW si_c = { sizeof si_c };
        PROCESS_INFORMATION pi_c = { 0 };
        CHECK(CreateProcessW(exe, child_cmd, &sa_empty, NULL, TRUE, CREATE_SUSPENDED, NULL, NULL, &si_c, &pi_c), "CreateProcessW child");
        HANDLE h_self_in_c = NULL;
        CHECK(DuplicateHandle(cur, pi_c.hProcess, pi_c.hProcess, &h_self_in_c, PROCESS_QUERY_LIMITED_INFORMATION | READ_CONTROL, FALSE, 0) && h_self_in_c,
              "DuplicateHandle(child proc -> child proc) for self-pid SD import");
        p->h_self_proc_empty = (DWORD)(uintptr_t)h_self_in_c;
        CHECK(ResumeThread(pi_c.hThread) != (DWORD)-1, "ResumeThread child");

        /* SIB-SD-1: cross-process DuplicateHandle(cur -> child) without impersonation must refuse empty-DACL escalation! */
        HANDLE xdup = NULL;
        SetLastError(0);
        CHECK(!DuplicateHandle(cur, h_big_ro, pi_c.hProcess, &xdup, EVENT_ALL_ACCESS, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED,
              "SIB-SD-1: xproc DuplicateHandle cannot escalate empty-DACL event");
        if (xdup) DuplicateHandle(pi_c.hProcess, xdup, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);

        /* W2-B #4: While child has inherited waiting server h_wsrv, parent's ConnectNamedPipe MUST NOT hang! */
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        BOOL cn = ConnectNamedPipe(h_wsrv, &ov);
        DWORD cn_err = GetLastError();
        CHECK(cn || cn_err == ERROR_IO_PENDING || cn_err == ERROR_PIPE_CONNECTED, "ConnectNamedPipe(h_wsrv)");
        HANDLE wcli = CreateFileW(wpn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(wcli != INVALID_HANDLE_VALUE, "client CreateFileW(waiting inherited pipe)");
        if (!cn && cn_err == ERROR_IO_PENDING) {
            CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0, "parent ConnectNamedPipe completed despite child inheriting waiting server");
        }
        CloseHandle(ov.hEvent);
        if (wcli != INVALID_HANDLE_VALUE) CloseHandle(wcli);

        /* W2-B #14: Close parent's job handle while child is still alive holding inherited job handle:
         * sleeper must NOT be killed prematurely! */
        CloseHandle(h_job);
        h_job = NULL;
        DWORD scode = 0;
        CHECK(GetExitCodeProcess(pi_s.hProcess, &scode) && scode == STILL_ACTIVE, "closing parent job handle while child holds it did not kill sleeper");

        CHECK(WaitForSingleObject(pi_c.hProcess, 15000) == WAIT_OBJECT_0, "wait child");
        DWORD ccode = 99;
        GetExitCodeProcess(pi_c.hProcess, &ccode);
        CHECK(ccode == 0, "child exit code == 0");

        TerminateProcess(pi_s.hProcess, 0);
        WaitForSingleObject(pi_s.hProcess, 5000);
        /* Exercise >750B SD spill discard paths: DuplicateHandle to dead process & failed CreateProcessW */
        {
            HANDLE dead_dup = NULL;
            CHECK(!DuplicateHandle(cur, h_big_full, pi_s.hProcess, &dead_dup, 0, FALSE, DUPLICATE_SAME_ACCESS),
                  "DuplicateHandle(>750B SD event -> dead process) fails cleanly");
            STARTUPINFOW si_bad = { sizeof si_bad };
            PROCESS_INFORMATION pi_bad = { 0 };
            CHECK(!CreateProcessW(L"Z:\\nonexistent_w1365_binary_xyz.exe", NULL, NULL, NULL, TRUE, 0, NULL, NULL, &si_bad, &pi_bad),
                  "failed CreateProcessW with inherited >750B SD cleans up cleanly");
        }
        CloseHandle(h_ethr);
        CloseHandle(pi_s.hThread); CloseHandle(pi_s.hProcess);
        CloseHandle(pi_c.hThread); CloseHandle(pi_c.hProcess);
        CloseHandle(h_proc_ro); CloseHandle(h_thr_ro);
        if (h_pns) ClosePrivateNamespace(h_pns, 0);
        if (bd) DeleteBoundaryDescriptor(bd);
        if (h_csb != INVALID_HANDLE_VALUE) CloseHandle(h_csb);
        CloseHandle(h_big_ro); CloseHandle(h_big_full);
        CloseHandle(dtok_ro); CloseHandle(dtok); CloseHandle(ptok);
        CloseHandle(ar); CloseHandle(aw);
        CloseHandle(h_nw); CloseHandle(h_wsrv);
        CloseHandle(hp_ro); CloseHandle(hp_cli); CloseHandle(hp_srv);
        CloseHandle(hf_ro); CloseHandle(hf_rw);
        CloseHandle(h_pe); CloseHandle(h_xev);
        UnmapViewOfFile(p); CloseHandle(h_cfg);
    }

    if (g_fail) {
        fprintf(stderr, "WAVE_1365_SD_DACL_IPC_SIBS FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1365_SD_DACL_IPC_SIBS OK\n");
    return 0;
}
