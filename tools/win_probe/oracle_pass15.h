/*
 * oracle_pass15.h: Oracle Pass 15 — Real-Game, Anti-Cheat & LastStatusValue Invariants
 *   p15.status.*  RtlGetLastNtStatus() + GetLastError() parity (BaseSetLastNTError)
 *   p15.dbgstr.*  OutputDebugStringA/W & DbgPrint/DbgPrintEx VEH exception delivery
 *   p15.unwind.*  ntdll dispatcher .pdata/MACHINE_FRAME, VEH RtlVirtualUnwind, ProcessInstrumentationCallback
 *   p15.vol.*     Volume & device path NtOpenFile / NtCreateFile
 *   p15.mod.*     Loaded-module backing-file & PEB->Ldr integrity
 *   p15.proc.*    Process parent-chain immutability, PID/TID % 4 alignment, nonexistent PID CID
 *
 * Included by errcode_oracle.c right before main(). Entry points:
 *   p15_run_child_mode(argc, argv)
 *   probe_pass15_all()
 */

#define P15_LSV_SENTINEL 0xE0155AA5u
#define P15_N(a) (sizeof(a) / sizeof((a)[0]))

#ifdef _MSC_VER
#define P15_NOINLINE __declspec(noinline)
#else
#define P15_NOINLINE __attribute__((noinline))
#endif

typedef NTSTATUS (NTAPI *fn_p15_RtlGetLastNtStatus)(void);
typedef ULONG    (NTAPI *fn_p15_RtlSetLastErrorFromStatus)(NTSTATUS);
typedef NTSTATUS (NTAPI *fn_p15_NtQueryInfoProc)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_p15_NtSetInfoProc)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *fn_p15_NtOpenFile)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, TT_IO_STATUS_BLOCK *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *fn_p15_NtCreateFile)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, TT_IO_STATUS_BLOCK *,
                                              PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *fn_p15_NtClose)(HANDLE);
typedef NTSTATUS (NTAPI *fn_p15_NtContinue)(PCONTEXT, BOOLEAN);
typedef void     (NTAPI *fn_p15_RtlCaptureContext)(PCONTEXT);

typedef struct {
    NTSTATUS  ExitStatus;
    PVOID     PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG      BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} P15_PROCESS_BASIC_INFORMATION;

typedef struct {
    DWORD     dwSize;
    DWORD     cntUsage;
    DWORD     th32ProcessID;
    ULONG_PTR th32DefaultHeapID;
    DWORD     th32ModuleID;
    DWORD     cntThreads;
    DWORD     th32ParentProcessID;
    LONG      pcPriClassBase;
    DWORD     dwFlags;
    WCHAR     szExeFile[MAX_PATH];
} P15_PROCESSENTRY32W;

typedef HANDLE (WINAPI *fn_p15_CreateToolhelp32Snapshot)(DWORD, DWORD);
typedef BOOL   (WINAPI *fn_p15_Process32FirstW)(HANDLE, P15_PROCESSENTRY32W *);
typedef BOOL   (WINAPI *fn_p15_Process32NextW)(HANDLE, P15_PROCESSENTRY32W *);

static void p15_skip(const char *id, const char *reason)
{
    printf("%s\tSKIP\t-\t-\t%s\n", id, reason ? reason : "");
    fflush(stdout);
}

static void p15_seed_lsv(fn_p15_RtlSetLastErrorFromStatus pSetLsv, NTSTATUS st)
{
    if (pSetLsv) pSetLsv(st);
    SetLastError(GLE_SENTINEL);
}

static void p15_fmt_lsv(char *dst, size_t cap, fn_p15_RtlGetLastNtStatus pGetLsv, const char *suffix)
{
    if (!pGetLsv) {
        snprintf(dst, cap, "lsv=NOEXP%s", suffix ? suffix : "");
        return;
    }
    uint32_t lsv = (uint32_t)pGetLsv();
    if (lsv == P15_LSV_SENTINEL)
        snprintf(dst, cap, "lsv=UNCHANGED%s", suffix ? suffix : "");
    else
        snprintf(dst, cap, "lsv=0x%08lx%s", (unsigned long)lsv, suffix ? suffix : "");
}

/* Toolhelp helper: find process entry by PID and return its th32ParentProcessID */
static int p15_toolhelp_find_ppid(DWORD target_pid, DWORD *out_ppid)
{
    fn_p15_CreateToolhelp32Snapshot pSnap = (fn_p15_CreateToolhelp32Snapshot)gpa("kernel32.dll", "CreateToolhelp32Snapshot");
    fn_p15_Process32FirstW pFirst = (fn_p15_Process32FirstW)gpa("kernel32.dll", "Process32FirstW");
    fn_p15_Process32NextW pNext = (fn_p15_Process32NextW)gpa("kernel32.dll", "Process32NextW");
    if (!pSnap || !pFirst || !pNext) return -1;
    HANDLE snap = pSnap(0x00000002u /* TH32CS_SNAPPROCESS */, 0);
    if (snap == INVALID_HANDLE_VALUE || !snap) return -1;
    P15_PROCESSENTRY32W pe;
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    int found = 0;
    if (pFirst(snap, &pe)) {
        do {
            if (pe.th32ProcessID == target_pid) {
                if (out_ppid) *out_ppid = pe.th32ParentProcessID;
                found = 1;
                break;
            }
            pe.dwSize = sizeof(pe);
        } while (pNext(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

/* ------------------------------------------------------------------ Child modes */
static int p15_run_child_mode(int argc, char **argv)
{
    /* --p15-child <ready_ev> <stop_ev>: signal ready, wait for stop, exit 0 */
    if (argc >= 4 && strcmp(argv[1], "--p15-child") == 0) {
        HANDLE ev_r = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[2]);
        HANDLE ev_s = OpenEventA(SYNCHRONIZE, FALSE, argv[3]);
        if (ev_r) {
            SetEvent(ev_r);
            CloseHandle(ev_r);
        }
        if (ev_s) {
            WaitForSingleObject(ev_s, 15000);
            CloseHandle(ev_s);
        }
        return 0;
    }

    /* --p15-mid <gc_ready_ev> <mid_gone_ev> <gc_done_ev> <shm_name>:
     * spawn grandchild passing our PID, wait until grandchild is live, then exit immediately */
    if (argc >= 6 && strcmp(argv[1], "--p15-mid") == 0) {
        WCHAR self_path[MAX_PATH];
        DWORD spl = GetModuleFileNameW(NULL, self_path, MAX_PATH);
        if (spl == 0 || spl >= MAX_PATH) return 1;
        WCHAR cmd[MAX_PATH + 384];
        swprintf(cmd, P15_N(cmd), L"\"%ls\" --p15-gc %lu %hs %hs %hs %hs",
                 self_path, (unsigned long)GetCurrentProcessId(),
                 argv[2], argv[3], argv[4], argv[5]);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
            return 2;
        HANDLE ev_r = OpenEventA(SYNCHRONIZE, FALSE, argv[2]);
        if (ev_r) {
            WaitForSingleObject(ev_r, 5000);
            CloseHandle(ev_r);
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 0;
    }

    /* --p15-gc <mid_pid> <gc_ready_ev> <mid_gone_ev> <gc_done_ev> <shm_name>:
     * signal ready, wait until parent confirms mid has exited, inspect PBI & Toolhelp, write mask */
    if (argc >= 7 && strcmp(argv[1], "--p15-gc") == 0) {
        DWORD mid_pid = (DWORD)strtoul(argv[2], NULL, 10);
        HANDLE ev_r = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[3]);
        HANDLE ev_g = OpenEventA(SYNCHRONIZE, FALSE, argv[4]);
        HANDLE ev_d = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[5]);
        if (ev_r) {
            SetEvent(ev_r);
            CloseHandle(ev_r);
        }
        if (ev_g) {
            WaitForSingleObject(ev_g, 8000);
            CloseHandle(ev_g);
        }

        uint32_t mask = 0;
        fn_p15_NtQueryInfoProc pQIP = (fn_p15_NtQueryInfoProc)gpa("ntdll.dll", "NtQueryInformationProcess");
        if (pQIP) {
            P15_PROCESS_BASIC_INFORMATION pbi;
            ULONG rl = 0;
            memset(&pbi, 0, sizeof(pbi));
            if (pQIP(GetCurrentProcess(), 0, &pbi, sizeof(pbi), &rl) == 0) {
                mask |= (1u << 0);
                if (pbi.InheritedFromUniqueProcessId == (ULONG_PTR)mid_pid) mask |= (1u << 1);
                if (pbi.InheritedFromUniqueProcessId != 0) mask |= (1u << 2);
            }
        }
        DWORD th_ppid = 0;
        int th_found = p15_toolhelp_find_ppid(GetCurrentProcessId(), &th_ppid);
        if (th_found == 1) {
            mask |= (1u << 3);
            if (th_ppid == mid_pid) mask |= (1u << 4);
        }

        HANDLE hm = OpenFileMappingA(FILE_MAP_WRITE, FALSE, argv[6]);
        if (hm) {
            uint32_t *view = (uint32_t *)MapViewOfFile(hm, FILE_MAP_WRITE, 0, 0, sizeof(uint32_t));
            if (view) {
                *view = mask;
                UnmapViewOfFile(view);
            }
            CloseHandle(hm);
        }
        if (ev_d) {
            SetEvent(ev_d);
            CloseHandle(ev_d);
        }
        return 0;
    }

    return -1;
}

/* Helper to spawn --p15-child and wait until ready */
static BOOL p15_spawn_child(const WCHAR *self_path, const char *tag,
                            PROCESS_INFORMATION *pi_out, HANDLE *stop_ev_out)
{
    char ev_r_name[96], ev_s_name[96];
    DWORD pid = GetCurrentProcessId();
    snprintf(ev_r_name, sizeof(ev_r_name), "Local\\tt_p15_%s_r_%lu", tag, (unsigned long)pid);
    snprintf(ev_s_name, sizeof(ev_s_name), "Local\\tt_p15_%s_s_%lu", tag, (unsigned long)pid);
    HANDLE ev_r = CreateEventA(NULL, TRUE, FALSE, ev_r_name);
    HANDLE ev_s = CreateEventA(NULL, TRUE, FALSE, ev_s_name);
    if (!ev_r || !ev_s) {
        if (ev_r) CloseHandle(ev_r);
        if (ev_s) CloseHandle(ev_s);
        return FALSE;
    }
    WCHAR cmd[MAX_PATH + 256];
    swprintf(cmd, P15_N(cmd), L"\"%ls\" --p15-child %hs %hs", self_path, ev_r_name, ev_s_name);
    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(pi_out, 0, sizeof(*pi_out));
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi_out);
    if (ok) {
        WaitForSingleObject(ev_r, 5000);
        *stop_ev_out = ev_s;
    } else {
        CloseHandle(ev_s);
        *stop_ev_out = NULL;
    }
    CloseHandle(ev_r);
    return ok;
}

/* ------------------------------------------------------------------ 1. p15.status.* */
static P15_NOINLINE void p15_status_parity(const WCHAR *self_path)
{
    fn_p15_RtlGetLastNtStatus pGetLsv = (fn_p15_RtlGetLastNtStatus)gpa("ntdll.dll", "RtlGetLastNtStatus");
    fn_p15_RtlSetLastErrorFromStatus pSetLsv = (fn_p15_RtlSetLastErrorFromStatus)gpa("ntdll.dll", "RtlSetLastWin32ErrorAndNtStatusFromNtStatus");
    HANDLE cur = GetCurrentProcess();
    HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
    void *rw_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    /* Verify seeding LastStatusValue works independently of SetLastError */
    PROBE_BEGIN("p15.status.seed_check");
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        _ret = (pGetLsv && (uint32_t)pGetLsv() == P15_LSV_SENTINEL) ? 1u : 0u;
    PROBE_END();

    /* Spawn Child A (will be terminated) and Child B (stays alive) */
    PROCESS_INFORMATION piA, piB;
    HANDLE evStopA = NULL, evStopB = NULL;
    BOOL okA = p15_spawn_child(self_path, "dead", &piA, &evStopA);
    BOOL okB = p15_spawn_child(self_path, "live", &piB, &evStopB);

    HANDLE hChildAEv = NULL, hDeadDup = NULL, hDeadOpen = NULL;
    if (okA) {
        DuplicateHandle(cur, hEv, piA.hProcess, &hChildAEv, 0, FALSE, DUPLICATE_SAME_ACCESS);
        DuplicateHandle(cur, piA.hProcess, cur, &hDeadDup, PROCESS_ALL_ACCESS, FALSE, 0);
        hDeadOpen = OpenProcess(PROCESS_ALL_ACCESS, FALSE, piA.dwProcessId);
        TerminateProcess(piA.hProcess, 0x15);
        WaitForSingleObject(piA.hProcess, 5000);
    }

    HANDLE hLiveLim = okB ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, piB.dwProcessId) : NULL;

    /* DuplicateHandle: dead source via duplicated process handle */
    PROBE_BEGIN("p15.status.dup.dead_src_dup");
        HANDLE out = NULL;
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = hDeadDup ? DuplicateHandle(hDeadDup, hChildAEv, cur, &out, 0, FALSE, DUPLICATE_SAME_ACCESS) : FALSE;
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        DWORD w = hDeadDup ? WaitForSingleObject(hDeadDup, 0) : WAIT_FAILED;
        {
            size_t el = strlen(_extra);
            snprintf(_extra + el, sizeof(_extra) - el, " w=%lu", (unsigned long)w);
        }
        if (r && out) CloseHandle(out);
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    /* DuplicateHandle: dead source via OpenProcess handle */
    PROBE_BEGIN("p15.status.dup.dead_src_open");
        HANDLE out = NULL;
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = hDeadOpen ? DuplicateHandle(hDeadOpen, hChildAEv, cur, &out, 0, FALSE, DUPLICATE_SAME_ACCESS) : FALSE;
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        DWORD w = hDeadOpen ? WaitForSingleObject(hDeadOpen, 0) : WAIT_FAILED;
        {
            size_t el = strlen(_extra);
            snprintf(_extra + el, sizeof(_extra) - el, " w=%lu", (unsigned long)w);
        }
        if (r && out) CloseHandle(out);
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    /* DuplicateHandle: dead target process (duplicated & OpenProcess handles) */
    PROBE_BEGIN("p15.status.dup.dead_dst_dup");
        HANDLE out = NULL;
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = hDeadDup ? DuplicateHandle(cur, hEv, hDeadDup, &out, 0, FALSE, DUPLICATE_SAME_ACCESS) : FALSE;
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p15.status.dup.dead_dst_open");
        HANDLE out = NULL;
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = hDeadOpen ? DuplicateHandle(cur, hEv, hDeadOpen, &out, 0, FALSE, DUPLICATE_SAME_ACCESS) : FALSE;
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    /* DuplicateHandle: live process without PROCESS_DUP_HANDLE (src & dst) */
    PROBE_BEGIN("p15.status.dup.no_dup_access_src");
        HANDLE out = NULL;
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = hLiveLim ? DuplicateHandle(hLiveLim, hEv, cur, &out, 0, FALSE, DUPLICATE_SAME_ACCESS) : FALSE;
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        if (r && out) CloseHandle(out);
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p15.status.dup.no_dup_access_dst");
        HANDLE out = NULL;
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = hLiveLim ? DuplicateHandle(cur, hEv, hLiveLim, &out, 0, FALSE, DUPLICATE_SAME_ACCESS) : FALSE;
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    /* DuplicateHandle: invalid handle in live child & in current process */
    PROBE_BEGIN("p15.status.dup.invalid_handle_child");
        HANDLE out = NULL;
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = okB ? DuplicateHandle(piB.hProcess, g_bogus_h, cur, &out, 0, FALSE, DUPLICATE_SAME_ACCESS) : FALSE;
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        if (r && out) CloseHandle(out);
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p15.status.dup.invalid_handle_self");
        HANDLE out = NULL;
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = DuplicateHandle(cur, g_bogus_h, cur, &out, 0, FALSE, DUPLICATE_SAME_ACCESS);
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        if (r && out) CloseHandle(out);
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    /* DuplicateHandle: bad output pointer (HANDLE*)(ULONG_PTR)1 */
    PROBE_BEGIN("p15.status.dup.bad_out_ptr");
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = DuplicateHandle(cur, hEv, cur, (HANDLE *)(ULONG_PTR)1, 0, FALSE, DUPLICATE_SAME_ACCESS);
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    /* DuplicateHandle: thread token pseudo-handle -5 on non-impersonating thread */
    PROBE_BEGIN("p15.status.dup.thread_token_pseudo");
        HANDLE out = NULL;
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = DuplicateHandle(cur, (HANDLE)(LONG_PTR)-5, cur, &out, 0, FALSE, DUPLICATE_SAME_ACCESS);
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        if (r && out) CloseHandle(out);
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    /* DuplicateHandle: success immediately after failure preserves LastStatusValue */
    PROBE_BEGIN("p15.status.dup.success_preserves_lsv");
        HANDLE out = NULL;
        DuplicateHandle(cur, g_bogus_h, cur, &out, 0, FALSE, DUPLICATE_SAME_ACCESS);
        uint32_t before = pGetLsv ? (uint32_t)pGetLsv() : 0;
        SetLastError(GLE_SENTINEL);
        BOOL r = DuplicateHandle(cur, hEv, cur, &out, 0, FALSE, DUPLICATE_SAME_ACCESS);
        DWORD gle = GetLastError();
        uint32_t after = pGetLsv ? (uint32_t)pGetLsv() : 0;
        if (r && out) CloseHandle(out);
        _ret = r ? 1u : 0u;
        SetLastError(gle);
        snprintf(_extra, sizeof(_extra), "before=0x%08lx after=0x%08lx same=%d",
                 (unsigned long)before, (unsigned long)after, before == after);
    PROBE_END();

    /* Sibling kernel32 process APIs: dead process, no access, bogus handle, bad PID */
    PROBE_BEGIN("p15.status.openproc.nonexistent_pid");
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFFFFFCu);
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        if (h) CloseHandle(h);
        _ret = h ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p15.status.openproc.pid0");
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0);
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        if (h) CloseHandle(h);
        _ret = h ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p15.status.termproc.dead");
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = hDeadDup ? TerminateProcess(hDeadDup, 0x16) : FALSE;
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p15.status.termproc.no_access");
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = hLiveLim ? TerminateProcess(hLiveLim, 0x16) : FALSE;
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p15.status.termproc.bogus");
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        BOOL r = TerminateProcess(g_bogus_h, 0x16);
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        _ret = r ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    {
        DWORD val = 0x12345678u, dst = 0;
        SIZE_T nio = 0;
        void *addr = rw_page ? rw_page : (void *)&val;

        PROBE_BEGIN("p15.status.rpm.dead");
            p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
            BOOL r = hDeadDup ? ReadProcessMemory(hDeadDup, addr, &dst, sizeof(dst), &nio) : FALSE;
            DWORD gle = GetLastError();
            p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = r ? 1u : 0u;
            SetLastError(gle);
        PROBE_END();

        PROBE_BEGIN("p15.status.rpm.no_access");
            p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
            BOOL r = hLiveLim ? ReadProcessMemory(hLiveLim, addr, &dst, sizeof(dst), &nio) : FALSE;
            DWORD gle = GetLastError();
            p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = r ? 1u : 0u;
            SetLastError(gle);
        PROBE_END();

        PROBE_BEGIN("p15.status.rpm.bogus");
            p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
            BOOL r = ReadProcessMemory(g_bogus_h, addr, &dst, sizeof(dst), &nio);
            DWORD gle = GetLastError();
            p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = r ? 1u : 0u;
            SetLastError(gle);
        PROBE_END();

        PROBE_BEGIN("p15.status.wpm.dead");
            p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
            BOOL r = hDeadDup ? WriteProcessMemory(hDeadDup, addr, &val, sizeof(val), &nio) : FALSE;
            DWORD gle = GetLastError();
            p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = r ? 1u : 0u;
            SetLastError(gle);
        PROBE_END();

        PROBE_BEGIN("p15.status.wpm.no_access");
            p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
            BOOL r = hLiveLim ? WriteProcessMemory(hLiveLim, addr, &val, sizeof(val), &nio) : FALSE;
            DWORD gle = GetLastError();
            p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = r ? 1u : 0u;
            SetLastError(gle);
        PROBE_END();

        PROBE_BEGIN("p15.status.wpm.bogus");
            p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
            BOOL r = WriteProcessMemory(g_bogus_h, addr, &val, sizeof(val), &nio);
            DWORD gle = GetLastError();
            p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = r ? 1u : 0u;
            SetLastError(gle);
        PROBE_END();

        PROBE_BEGIN("p15.status.vallocex.dead");
            p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
            LPVOID p = hDeadDup ? VirtualAllocEx(hDeadDup, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) : NULL;
            DWORD gle = GetLastError();
            p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            if (p && hDeadDup) VirtualFreeEx(hDeadDup, p, 0, MEM_RELEASE);
            _ret = p ? 1u : 0u;
            SetLastError(gle);
        PROBE_END();

        PROBE_BEGIN("p15.status.vallocex.no_access");
            p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
            LPVOID p = hLiveLim ? VirtualAllocEx(hLiveLim, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) : NULL;
            DWORD gle = GetLastError();
            p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = p ? 1u : 0u;
            SetLastError(gle);
        PROBE_END();

        PROBE_BEGIN("p15.status.vallocex.bogus");
            p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
            LPVOID p = VirtualAllocEx(g_bogus_h, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            DWORD gle = GetLastError();
            p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = p ? 1u : 0u;
            SetLastError(gle);
        PROBE_END();

        {
            DWORD oldp = 0;
            PROBE_BEGIN("p15.status.vprotex.dead");
                p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
                BOOL r = hDeadDup ? VirtualProtectEx(hDeadDup, addr, 4096, PAGE_READONLY, &oldp) : FALSE;
                DWORD gle = GetLastError();
                p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
                _ret = r ? 1u : 0u;
                SetLastError(gle);
            PROBE_END();

            PROBE_BEGIN("p15.status.vprotex.no_access");
                p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
                BOOL r = hLiveLim ? VirtualProtectEx(hLiveLim, addr, 4096, PAGE_READONLY, &oldp) : FALSE;
                DWORD gle = GetLastError();
                p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
                _ret = r ? 1u : 0u;
                SetLastError(gle);
            PROBE_END();

            PROBE_BEGIN("p15.status.vprotex.bogus");
                p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
                BOOL r = VirtualProtectEx(g_bogus_h, addr, 4096, PAGE_READONLY, &oldp);
                DWORD gle = GetLastError();
                p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
                _ret = r ? 1u : 0u;
                SetLastError(gle);
            PROBE_END();
        }
    }

    if (hDeadDup) CloseHandle(hDeadDup);
    if (hDeadOpen) CloseHandle(hDeadOpen);
    if (hLiveLim) CloseHandle(hLiveLim);
    if (okA) {
        CloseHandle(piA.hThread);
        CloseHandle(piA.hProcess);
        if (evStopA) CloseHandle(evStopA);
    }
    if (okB) {
        if (evStopB) { SetEvent(evStopB); CloseHandle(evStopB); }
        WaitForSingleObject(piB.hProcess, 5000);
        CloseHandle(piB.hThread);
        CloseHandle(piB.hProcess);
    }
    if (hEv) CloseHandle(hEv);
    if (rw_page) VirtualFree(rw_page, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ 2. p15.dbgstr.* */
#define P15_DBG_PRINT_A 0x40010006u
#define P15_DBG_PRINT_W 0x4001000Au

typedef struct {
    DWORD code;
    DWORD nparams;
    unsigned long p0;
    unsigned long p2;
    int match_p1;
    int match_p3;
} P15_DBG_EV;

static volatile int g_p15_dbg_active = 0;
static volatile DWORD g_p15_dbg_tid = 0;
static volatile int g_p15_dbg_cont_exec = 0;
static volatile int g_p15_dbg_count = 0;
static P15_DBG_EV g_p15_dbg_evs[4];
static const char *g_p15_dbg_exp_a = NULL;
static const WCHAR *g_p15_dbg_exp_w = NULL;

static LONG CALLBACK p15_dbg_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_p15_dbg_active || GetCurrentThreadId() != g_p15_dbg_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    DWORD code = er->ExceptionCode;
    if (code != P15_DBG_PRINT_A && code != P15_DBG_PRINT_W && code != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;

    int idx = g_p15_dbg_count;
    if (idx < 4) {
        P15_DBG_EV *ev = &g_p15_dbg_evs[idx];
        memset(ev, 0, sizeof(*ev));
        ev->code = code;
        ev->nparams = er->NumberParameters;
        if (er->NumberParameters >= 1) ev->p0 = (unsigned long)er->ExceptionInformation[0];
        if (er->NumberParameters >= 3) ev->p2 = (unsigned long)er->ExceptionInformation[2];
        if (code == P15_DBG_PRINT_A && er->NumberParameters >= 2 && er->ExceptionInformation[1] && g_p15_dbg_exp_a) {
            ev->match_p1 = (strcmp((const char *)(uintptr_t)er->ExceptionInformation[1], g_p15_dbg_exp_a) == 0) ? 1 : 0;
        } else if (code == P15_DBG_PRINT_W && er->NumberParameters >= 2 && er->ExceptionInformation[1] && g_p15_dbg_exp_w) {
            ev->match_p1 = (wcscmp((const WCHAR *)(uintptr_t)er->ExceptionInformation[1], g_p15_dbg_exp_w) == 0) ? 1 : 0;
            if (er->NumberParameters >= 4 && er->ExceptionInformation[3] && g_p15_dbg_exp_a)
                ev->match_p3 = (strcmp((const char *)(uintptr_t)er->ExceptionInformation[3], g_p15_dbg_exp_a) == 0) ? 1 : 0;
        } else if (code == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2) {
            ULONG_PTR addr = er->ExceptionInformation[1];
            ev->match_p1 = (addr <= 0x10u) ? (int)addr : -1;
        }
    }
    g_p15_dbg_count = idx + 1;

    /* Only continue execution on software debug-print exceptions; AV must unwind to kernelbase SEH */
    if (g_p15_dbg_cont_exec && (code == P15_DBG_PRINT_A || code == P15_DBG_PRINT_W))
        return EXCEPTION_CONTINUE_EXECUTION;
    return EXCEPTION_CONTINUE_SEARCH;
}

static void p15_dbg_fmt(char *buf, size_t cap)
{
    int n = g_p15_dbg_count;
    int pos = snprintf(buf, cap, "n=%d", n);
    for (int i = 0; i < n && i < 2 && pos > 0 && (size_t)pos < cap; i++) {
        const P15_DBG_EV *e = &g_p15_dbg_evs[i];
        if (e->code == P15_DBG_PRINT_W) {
            pos += snprintf(buf + pos, cap - (size_t)pos,
                            " [%d]=0x%lx(np=%lu,l0=%lu,m1=%d,l2=%lu,m3=%d)",
                            i, (unsigned long)e->code, (unsigned long)e->nparams,
                            e->p0, e->match_p1, e->p2, e->match_p3);
        } else {
            pos += snprintf(buf + pos, cap - (size_t)pos,
                            " [%d]=0x%lx(np=%lu,p0=%lu,m1=%d)",
                            i, (unsigned long)e->code, (unsigned long)e->nparams,
                            e->p0, e->match_p1);
        }
    }
}

static P15_NOINLINE void p15_dbgstr_probes(void)
{
    g_p15_dbg_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, p15_dbg_veh);
    if (!vh) return;

    static const struct { const char *tag; LPCSTR s; const char *exp_a; int disarm_veh; } cases_a[] = {
        { "empty", "",                     "",      0 },
        { "text",  "p15_a",                "p15_a", 0 },
        { "null",  NULL,                   "",      1 },
        { "bad1",  (LPCSTR)(ULONG_PTR)1,   NULL,    0 },
    };
    static const struct { const char *tag; LPCWSTR ws; const WCHAR *exp_w; const char *exp_a; int disarm_veh; } cases_w[] = {
        { "empty", L"",                    L"",     "",      0 },
        { "text",  L"p15_w",               L"p15_w","p15_w", 0 },
        { "null",  NULL,                   L"",     "",      1 },
        { "bad1",  (LPCWSTR)(ULONG_PTR)1,  NULL,    NULL,    0 },
    };

    for (int mode = 0; mode < 2; mode++) {
        const char *mtag = mode ? "ce" : "cs";
        for (size_t i = 0; i < P15_N(cases_a); i++) {
            char id[80];
            snprintf(id, sizeof(id), "p15.dbgstr.A.%s.%s", cases_a[i].tag, mtag);
            PROBE_BEGIN(id);
                if (cases_a[i].disarm_veh) P10_DISARM(); /* disarm MinGW VEH on NULL so kernelbase SEH catches internal AV */
                g_p15_dbg_count = 0;
                g_p15_dbg_cont_exec = mode;
                g_p15_dbg_exp_a = cases_a[i].exp_a;
                g_p15_dbg_exp_w = NULL;
                g_p15_dbg_active = 1;
                OutputDebugStringA(cases_a[i].s);
                g_p15_dbg_active = 0;
                _ret = (uint32_t)g_p15_dbg_count;
                p15_dbg_fmt(_extra, sizeof(_extra));
                SetLastError(GLE_SENTINEL);
            PROBE_END();
            g_p15_dbg_active = 0;
        }
        for (size_t i = 0; i < P15_N(cases_w); i++) {
            char id[80];
            snprintf(id, sizeof(id), "p15.dbgstr.W.%s.%s", cases_w[i].tag, mtag);
            PROBE_BEGIN(id);
                if (cases_w[i].disarm_veh) P10_DISARM(); /* disarm MinGW VEH on NULL; keep armed on bad1 so AV is reported as EXC */
                g_p15_dbg_count = 0;
                g_p15_dbg_cont_exec = mode;
                g_p15_dbg_exp_w = cases_w[i].exp_w;
                g_p15_dbg_exp_a = cases_w[i].exp_a;
                g_p15_dbg_active = 1;
                OutputDebugStringW(cases_w[i].ws);
                g_p15_dbg_active = 0;
                _ret = (uint32_t)g_p15_dbg_count;
                p15_dbg_fmt(_extra, sizeof(_extra));
                SetLastError(GLE_SENTINEL);
            PROBE_END();
            g_p15_dbg_active = 0;
        }
    }

    /* DbgPrint & DbgPrintEx (cdecl in ntdll.dll) */
    typedef ULONG (__cdecl *fn_DbgPrint)(PCSTR, ...);
    typedef ULONG (__cdecl *fn_DbgPrintEx)(ULONG, ULONG, PCSTR, ...);
    fn_DbgPrint pDP = (fn_DbgPrint)gpa("ntdll.dll", "DbgPrint");
    fn_DbgPrintEx pDPEx = (fn_DbgPrintEx)gpa("ntdll.dll", "DbgPrintEx");

    for (int mode = 0; mode < 2; mode++) {
        const char *mtag = mode ? "ce" : "cs";
        char id[80];
        snprintf(id, sizeof(id), "p15.dbgstr.DbgPrint.%s", mtag);
        if (!pDP) {
            p15_skip(id, "no export");
        } else {
            PROBE_BEGIN(id);
                g_p15_dbg_count = 0;
                g_p15_dbg_cont_exec = mode;
                g_p15_dbg_exp_a = "p15_dp 42";
                g_p15_dbg_exp_w = NULL;
                g_p15_dbg_active = 1;
                _ret = (uint32_t)pDP("p15_dp %d", 42);
                g_p15_dbg_active = 0;
                p15_dbg_fmt(_extra, sizeof(_extra));
                SetLastError(GLE_SENTINEL);
            PROBE_END();
            g_p15_dbg_active = 0;
        }

        snprintf(id, sizeof(id), "p15.dbgstr.DbgPrintEx.%s", mtag);
        if (!pDPEx) {
            p15_skip(id, "no export");
        } else {
            PROBE_BEGIN(id);
                g_p15_dbg_count = 0;
                g_p15_dbg_cont_exec = mode;
                g_p15_dbg_exp_a = "p15_dpx 7";
                g_p15_dbg_exp_w = NULL;
                g_p15_dbg_active = 1;
                _ret = (uint32_t)pDPEx(0x65u, 0u, "p15_dpx %d", 7);
                g_p15_dbg_active = 0;
                p15_dbg_fmt(_extra, sizeof(_extra));
                SetLastError(GLE_SENTINEL);
            PROBE_END();
            g_p15_dbg_active = 0;
        }
    }

    RemoveVectoredExceptionHandler(vh);
}

/* ------------------------------------------------------------------ 3. p15.unwind.* */
typedef struct {
    DWORD BeginAddress;
    DWORD EndAddress;
    DWORD UnwindData;
} P15_RUNTIME_FUNCTION;

#ifdef _WIN64
typedef P15_RUNTIME_FUNCTION *(NTAPI *fn_p15_RtlLookupFE)(DWORD64, PDWORD64, PVOID);
typedef PVOID (NTAPI *fn_p15_RtlVirtUnwind)(DWORD, DWORD64, DWORD64, P15_RUNTIME_FUNCTION *, PCONTEXT, PVOID *, PDWORD64, PVOID);

static void p15_inspect_unwind(DWORD64 imgBase, const P15_RUNTIME_FUNCTION *rf,
                               int *out_mf, int *out_mf_err, uint32_t *out_alloc)
{
    *out_mf = 0;
    *out_mf_err = 0;
    *out_alloc = 0;
    for (int hop = 0; hop < 4 && rf; hop++) {
        DWORD ud = rf->UnwindData;
        if (ud & 1u) {
            rf = (const P15_RUNTIME_FUNCTION *)(uintptr_t)(imgBase + (ud & ~1u));
            continue;
        }
        const BYTE *ui = (const BYTE *)(uintptr_t)(imgBase + ud);
        BYTE ver_flags = ui[0];
        BYTE flags = (BYTE)((ver_flags >> 3) & 0x1Fu);
        BYTE count = ui[2];
        const BYTE *codes = ui + 4;
        for (unsigned i = 0; i < count; ) {
            BYTE op = (BYTE)(codes[2 * i + 1] & 0x0Fu);
            BYTE info = (BYTE)((codes[2 * i + 1] >> 4) & 0x0Fu);
            if (op == 10 /* UWOP_PUSH_MACHFRAME */) {
                *out_mf = 1;
                *out_mf_err = (int)info;
                i += 1;
            } else if (op == 2 /* UWOP_ALLOC_SMALL */) {
                *out_alloc += (uint32_t)(info + 1) * 8u;
                i += 1;
            } else if (op == 1 /* UWOP_ALLOC_LARGE */) {
                if (info == 0 && i + 1 < count) {
                    uint16_t s = 0;
                    memcpy(&s, &codes[2 * (i + 1)], 2);
                    *out_alloc += (uint32_t)s * 8u;
                    i += 2;
                } else if (i + 2 < count) {
                    uint32_t s = 0;
                    memcpy(&s, &codes[2 * (i + 1)], 4);
                    *out_alloc += s;
                    i += 3;
                } else {
                    break;
                }
            } else if (op == 4 || op == 8) {
                i += 2;
            } else if (op == 5 || op == 9) {
                i += 3;
            } else if (op == 7) {
                i += ((ver_flags & 7u) >= 2u) ? 2u : 3u;
            } else {
                i += 1;
            }
        }
        if (flags & 4u /* UNW_FLAG_CHAININFO */) {
            unsigned aligned = (count + 1u) & ~1u;
            rf = (const P15_RUNTIME_FUNCTION *)(ui + 4 + aligned * 2);
        } else {
            break;
        }
    }
}
#endif

static volatile int g_p15_av_armed = 0;
static void *g_p15_noacc_page = NULL;
static volatile DWORD g_p15_av_code = 0;
static volatile DWORD g_p15_av_np = 0;
static volatile unsigned long g_p15_av_info0 = 0;
static volatile int g_p15_av_addr_match = 0;
static volatile int g_p15_av_walk_hit_fn = 0;
static volatile int g_p15_av_walk_hit_rip = 0;
static volatile int g_p15_av_walk_saw_ntdll = 0;

/* Non-leaf so compilers always emit .pdata on x64 */
static P15_NOINLINE DWORD p15_fault_reader(const volatile DWORD *p)
{
    volatile DWORD tid = GetCurrentThreadId();
    return (*p) ^ (tid & 0u);
}

static LONG CALLBACK p15_av_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_p15_av_armed) return EXCEPTION_CONTINUE_SEARCH;
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    if (er->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    if (er->NumberParameters < 2 || er->ExceptionInformation[1] != (ULONG_PTR)g_p15_noacc_page)
        return EXCEPTION_CONTINUE_SEARCH;

    g_p15_av_armed = 0;
    g_p15_av_code = er->ExceptionCode;
    g_p15_av_np = er->NumberParameters;
    g_p15_av_info0 = (unsigned long)er->ExceptionInformation[0];
    g_p15_av_addr_match = (er->ExceptionInformation[1] == (ULONG_PTR)g_p15_noacc_page) ? 1 : 0;

#ifdef _WIN64
    {
        fn_p15_RtlCaptureContext pCap = (fn_p15_RtlCaptureContext)gpa("ntdll.dll", "RtlCaptureContext");
        fn_p15_RtlLookupFE pLFE = (fn_p15_RtlLookupFE)gpa("ntdll.dll", "RtlLookupFunctionEntry");
        fn_p15_RtlVirtUnwind pVU = (fn_p15_RtlVirtUnwind)gpa("ntdll.dll", "RtlVirtualUnwind");
        HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
        DWORD64 fault_rip = ep->ContextRecord ? ep->ContextRecord->Rip : 0;
        DWORD64 fn_base = 0;
        P15_RUNTIME_FUNCTION *fn_rf = (pLFE && fault_rip) ? pLFE(fault_rip, &fn_base, NULL) : NULL;
        DWORD64 fn_lo = fn_rf ? (fn_base + fn_rf->BeginAddress) : 0;
        DWORD64 fn_hi = fn_rf ? (fn_base + fn_rf->EndAddress) : 0;

        if (pCap && pLFE && pVU) {
            CONTEXT wc;
            memset(&wc, 0, sizeof(wc));
            pCap(&wc);
            for (int step = 0; step < 32 && wc.Rip != 0; step++) {
                DWORD64 ib = 0;
                P15_RUNTIME_FUNCTION *rf = pLFE(wc.Rip, &ib, NULL);
                if (hNtdll && ib == (DWORD64)(uintptr_t)hNtdll)
                    g_p15_av_walk_saw_ntdll = 1;
                if (fault_rip && wc.Rip == fault_rip) {
                    g_p15_av_walk_hit_rip = 1;
                    g_p15_av_walk_hit_fn = 1;
                    break;
                }
                if (fn_rf && wc.Rip >= fn_lo && wc.Rip < fn_hi) {
                    g_p15_av_walk_hit_fn = 1;
                    break;
                }
                DWORD64 prev_rsp = wc.Rsp;
                if (rf) {
                    PVOID hdata = NULL;
                    DWORD64 estab = 0;
                    pVU(0, ib, wc.Rip, rf, &wc, &hdata, &estab, NULL);
                } else {
                    if (wc.Rsp == 0) break;
                    wc.Rip = *(const DWORD64 *)(uintptr_t)wc.Rsp;
                    wc.Rsp += 8;
                }
                if (wc.Rsp < prev_rsp) break;
            }
        }
    }
#endif

    DWORD oldp = 0;
    VirtualProtect(g_p15_noacc_page, 4096, PAGE_READONLY, &oldp);
    return EXCEPTION_CONTINUE_EXECUTION;
}

typedef struct {
    ULONG Version;
    ULONG Reserved;
    PVOID Callback;
} P15_INSTR_CB_INFO;

#ifdef _WIN64
#ifdef _MSC_VER
__declspec(align(16)) static CONTEXT g_p15_ic_ctx;
#else
static CONTEXT g_p15_ic_ctx __attribute__((aligned(16)));
#endif
static volatile LONG g_p15_ic_flag = 0;

static P15_NOINLINE int p15_ntcontinue_roundtrip(fn_p15_RtlCaptureContext pCap, fn_p15_NtContinue pNtCont)
{
    memset(&g_p15_ic_ctx, 0, sizeof(g_p15_ic_ctx));
    g_p15_ic_flag = 0;
    pCap(&g_p15_ic_ctx);
    if (InterlockedExchange(&g_p15_ic_flag, 1) == 0) {
        pNtCont(&g_p15_ic_ctx, FALSE);
        return 0;
    }
    return 1;
}
#endif

static P15_NOINLINE void p15_unwind_probes(void)
{
    static const char *const dispatchers[] = {
        "KiUserExceptionDispatcher",
        "KiUserApcDispatcher",
        "KiUserCallbackDispatcher",
        "KiRaiseUserExceptionDispatcher",
        "RtlUserThreadStart",
    };

#ifdef _WIN64
    {
        fn_p15_RtlLookupFE pLFE = (fn_p15_RtlLookupFE)gpa("ntdll.dll", "RtlLookupFunctionEntry");
        for (size_t i = 0; i < P15_N(dispatchers); i++) {
            char id[96];
            snprintf(id, sizeof(id), "p15.unwind.pdata.%s", dispatchers[i]);
            void *fn = gpa("ntdll.dll", dispatchers[i]);
            if (!fn || !pLFE) {
                p15_skip(id, "no export");
                continue;
            }
            PROBE_BEGIN(id);
                DWORD64 ib = 0;
                P15_RUNTIME_FUNCTION *rf = pLFE((DWORD64)(uintptr_t)fn, &ib, NULL);
                int mf = 0, mf_err = 0;
                uint32_t alloc = 0;
                if (rf) p15_inspect_unwind(ib, rf, &mf, &mf_err, &alloc);
                int alloc_cls = (alloc == 0) ? 0 : (alloc >= 0x100u ? 2 : 1);
                _ret = rf ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "mf=%d err=%d alloc_cls=%d", mf, mf_err, alloc_cls);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }
    }
#else
    for (size_t i = 0; i < P15_N(dispatchers); i++) {
        char id[96];
        snprintf(id, sizeof(id), "p15.unwind.pdata.%s", dispatchers[i]);
        p15_skip(id, "x86");
    }
#endif

    /* Deliberate PAGE_NOACCESS read fault caught by VEH + x64 RtlVirtualUnwind walk */
    g_p15_noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (g_p15_noacc_page) {
        PVOID vh = AddVectoredExceptionHandler(1, p15_av_veh);
        g_p15_av_code = 0;
        g_p15_av_np = 0;
        g_p15_av_info0 = 99;
        g_p15_av_addr_match = 0;
        g_p15_av_walk_hit_fn = 0;
        g_p15_av_walk_hit_rip = 0;
        g_p15_av_walk_saw_ntdll = 0;

        PROBE_BEGIN("p15.unwind.veh_av_read");
            P10_DISARM(); /* let p15_av_veh handle & continue execution */
            g_p15_av_armed = 1;
            volatile DWORD v = p15_fault_reader((const volatile DWORD *)g_p15_noacc_page);
            g_p15_av_armed = 0;
            _ret = (g_p15_av_code == EXCEPTION_ACCESS_VIOLATION &&
                    g_p15_av_np == 2 && g_p15_av_info0 == 0 &&
                    g_p15_av_addr_match == 1 && v == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "code=0x%lx np=%lu rw=%lu am=%d",
                     (unsigned long)g_p15_av_code, (unsigned long)g_p15_av_np,
                     g_p15_av_info0, g_p15_av_addr_match);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

#ifdef _WIN64
        PROBE_BEGIN("p15.unwind.veh_av_walk_x64");
            _ret = (g_p15_av_walk_hit_fn && g_p15_av_walk_saw_ntdll) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "hit_fn=%d hit_rip=%d ntdll=%d",
                     g_p15_av_walk_hit_fn, g_p15_av_walk_hit_rip, g_p15_av_walk_saw_ntdll);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
#else
        p15_skip("p15.unwind.veh_av_walk_x64", "x86");
#endif

        if (vh) RemoveVectoredExceptionHandler(vh);
        VirtualFree(g_p15_noacc_page, 0, MEM_RELEASE);
        g_p15_noacc_page = NULL;
    }

    /* NtQueryInformationProcess / NtSetInformationProcess(ProcessInstrumentationCallback=40) */
    {
        fn_p15_NtQueryInfoProc pQIP = (fn_p15_NtQueryInfoProc)gpa("ntdll.dll", "NtQueryInformationProcess");
        fn_p15_NtSetInfoProc pSIP = (fn_p15_NtSetInfoProc)gpa("ntdll.dll", "NtSetInformationProcess");
        HANDLE cur = GetCurrentProcess();

        if (pQIP) {
            PROBE_BEGIN("p15.unwind.icb.query");
                P15_INSTR_CB_INFO q;
                ULONG rl = 0;
                memset(&q, 0, sizeof(q));
                _ret = (uint32_t)pQIP(cur, 40, &q, sizeof(q), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu cb_null=%d", (unsigned long)rl, q.Callback == NULL);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p15_skip("p15.unwind.icb.query", "no export");
        }

        if (pSIP) {
            PROBE_BEGIN("p15.unwind.icb.set_null");
                P15_INSTR_CB_INFO info = { 0, 0, NULL };
                _ret = (uint32_t)pSIP(cur, 40, &info, sizeof(info));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p15.unwind.icb.set_bad_len");
                P15_INSTR_CB_INFO info = { 0, 0, NULL };
                _ret = (uint32_t)pSIP(cur, 40, &info, 1);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p15.unwind.icb.set_bogus_proc");
                P15_INSTR_CB_INFO info = { 0, 0, NULL };
                _ret = (uint32_t)pSIP(g_bogus_h, 40, &info, sizeof(info));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

#ifdef _WIN64
            {
                fn_p15_RtlCaptureContext pCap = (fn_p15_RtlCaptureContext)gpa("ntdll.dll", "RtlCaptureContext");
                fn_p15_NtContinue pNtCont = (fn_p15_NtContinue)gpa("ntdll.dll", "NtContinue");
                fn_p15_NtClose pNtClose = (fn_p15_NtClose)gpa("ntdll.dll", "NtClose");
                BYTE *stub = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (stub && pCap && pNtCont && pNtClose) {
                    /* Minimal passthrough instrumentation callback: `jmp r10` (preserves all regs & flags) */
                    stub[0] = 0x41; stub[1] = 0xFF; stub[2] = 0xE2;
                    FlushInstructionCache(cur, stub, 3);
                    volatile int icb_active = 0;
                    P15_INSTR_CB_INFO clr_i = { 0, 0, NULL };
                    PROBE_BEGIN("p15.unwind.icb.set_cb_and_ntcontinue");
                        P15_INSTR_CB_INFO set_i = { 0, 0, stub };
                        NTSTATUS st_set = pSIP(cur, 40, &set_i, sizeof(set_i));
                        NTSTATUS st_sys = 0, st_clr = 0;
                        int cont_ok = 0;
                        if (st_set == 0) {
                            icb_active = 1;
                            st_sys = pNtClose(NULL);
                            cont_ok = p15_ntcontinue_roundtrip(pCap, pNtCont);
                            st_clr = pSIP(cur, 40, &clr_i, sizeof(clr_i));
                            if (st_clr == 0) icb_active = 0;
                        }
                        _ret = (uint32_t)st_set;
                        snprintf(_extra, sizeof(_extra), "sys=0x%lx cont=%d clr=0x%lx",
                                 (unsigned long)(uint32_t)st_sys, cont_ok, (unsigned long)(uint32_t)st_clr);
                        SetLastError(GLE_SENTINEL);
                    PROBE_END();
                    if (icb_active) {
                        if (pSIP(cur, 40, &clr_i, sizeof(clr_i)) == 0)
                            icb_active = 0;
                    }
                    if (!icb_active) {
                        Sleep(10);
                        VirtualFree(stub, 0, MEM_RELEASE);
                        stub = NULL;
                    }
                } else {
                    p15_skip("p15.unwind.icb.set_cb_and_ntcontinue", "no export");
                    if (stub) VirtualFree(stub, 0, MEM_RELEASE);
                }
            }
#else
            p15_skip("p15.unwind.icb.set_cb_and_ntcontinue", "x86");
#endif
        } else {
            p15_skip("p15.unwind.icb.set_null", "no export");
            p15_skip("p15.unwind.icb.set_bad_len", "no export");
            p15_skip("p15.unwind.icb.set_bogus_proc", "no export");
            p15_skip("p15.unwind.icb.set_cb_and_ntcontinue", "no export");
        }
    }
}

/* ------------------------------------------------------------------ 4. p15.vol.* */
static P15_NOINLINE void p15_vol_probes(void)
{
    fn_p15_NtOpenFile pOpen = (fn_p15_NtOpenFile)gpa("ntdll.dll", "NtOpenFile");
    fn_p15_NtCreateFile pCreate = (fn_p15_NtCreateFile)gpa("ntdll.dll", "NtCreateFile");
    fn_p15_NtClose pClose = (fn_p15_NtClose)gpa("ntdll.dll", "NtClose");
    if (!pOpen || !pCreate || !pClose) return;

    /* Resolve \??\Volume{G} and \??\Volume{G}\ from C:\ */
    WCHAR vol_guid[128], vol_guid_slash[128];
    vol_guid[0] = 0;
    vol_guid_slash[0] = 0;
    BOOL have_vol = FALSE;
    {
        WCHAR raw[128];
        memset(raw, 0, sizeof(raw));
        PROBE_BEGIN("p15.vol.get_vol_name");
            BOOL ok = GetVolumeNameForVolumeMountPointW(L"C:\\", raw, (DWORD)P15_N(raw));
            _ret = ok ? 1u : 0u;
            if (ok && raw[0] == L'\\' && raw[1] == L'\\' && raw[2] == L'?' && raw[3] == L'\\') {
                swprintf(vol_guid_slash, P15_N(vol_guid_slash), L"\\??\\%ls", raw + 4);
                swprintf(vol_guid, P15_N(vol_guid), L"\\??\\%ls", raw + 4);
                size_t gl = wcslen(vol_guid);
                if (gl > 0 && vol_guid[gl - 1] == L'\\') vol_guid[gl - 1] = 0;
                size_t vl = wcslen(vol_guid_slash);
                if (vl > 0 && vol_guid_slash[vl - 1] != L'\\' && vl + 1 < P15_N(vol_guid_slash)) {
                    vol_guid_slash[vl] = L'\\';
                    vol_guid_slash[vl + 1] = 0;
                }
                have_vol = TRUE;
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* Pick a guaranteed-unused drive letter (Y..D, avoiding Z: mapped on Titania) */
    WCHAR unused_drv[16], unused_drv_slash[16];
    WCHAR unused_ch = L'Q';
    DWORD drives = GetLogicalDrives();
    for (int c = 'Y'; c >= 'D'; c--) {
        if (!(drives & (1u << (c - 'A')))) {
            unused_ch = (WCHAR)c;
            break;
        }
    }
    swprintf(unused_drv, P15_N(unused_drv), L"\\??\\%lc:", unused_ch);
    swprintf(unused_drv_slash, P15_N(unused_drv_slash), L"\\??\\%lc:\\", unused_ch);

    struct { const char *tag; const WCHAR *path; int ready; } paths[] = {
        { "c_vol",            L"\\??\\C:",             1 },
        { "c_root",           L"\\??\\C:\\",           1 },
        { "vol_guid",         vol_guid,                have_vol ? 1 : 0 },
        { "vol_guid_slash",   vol_guid_slash,          have_vol ? 1 : 0 },
        { "physdrive0",       L"\\??\\PhysicalDrive0", 1 },
        { "nul",              L"\\??\\NUL",            1 },
        { "unused_drv",       unused_drv,              1 },
        { "unused_drv_slash", unused_drv_slash,        1 },
    };

    static const struct { const char *tag; ACCESS_MASK acc; ULONG opt; } modes[] = {
        { "nondir_attr", FILE_READ_ATTRIBUTES | SYNCHRONIZE,                 0x00000040u /* FILE_NON_DIRECTORY_FILE */ },
        { "nondir_read", GENERIC_READ | SYNCHRONIZE | FILE_READ_ATTRIBUTES,  0x00000040u /* FILE_NON_DIRECTORY_FILE */ },
        { "dir_attr",    FILE_READ_ATTRIBUTES | SYNCHRONIZE,                 0x00000001u /* FILE_DIRECTORY_FILE */ },
        { "opt0_attr",   FILE_READ_ATTRIBUTES | SYNCHRONIZE,                 0x00000000u },
    };

    const ULONG share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    for (size_t i = 0; i < P15_N(paths); i++) {
        for (size_t j = 0; j < P15_N(modes); j++) {
            char id_o[96], id_c[96];
            snprintf(id_o, sizeof(id_o), "p15.vol.open.%s.%s", paths[i].tag, modes[j].tag);
            snprintf(id_c, sizeof(id_c), "p15.vol.create.%s.%s", paths[i].tag, modes[j].tag);
            if (!paths[i].ready) {
                p15_skip(id_o, "no_vol_guid");
                p15_skip(id_c, "no_vol_guid");
                continue;
            }
            TT_UNICODE_STRING us;
            USHORT blen = (USHORT)(wcslen(paths[i].path) * sizeof(WCHAR));
            us.Length = blen;
            us.MaximumLength = (USHORT)(blen + sizeof(WCHAR));
            us.Buffer = (PWSTR)paths[i].path;
            TT_OBJECT_ATTRIBUTES oa;
            memset(&oa, 0, sizeof(oa));
            oa.Length = sizeof(oa);
            oa.ObjectName = &us;
            oa.Attributes = 0x00000040u; /* OBJ_CASE_INSENSITIVE */

            PROBE_BEGIN(id_o);
                HANDLE h = NULL;
                TT_IO_STATUS_BLOCK iosb;
                memset(&iosb, 0, sizeof(iosb));
                NTSTATUS st = pOpen(&h, modes[j].acc, &oa, &iosb, share, modes[j].opt);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "h=%d info=%lu", h != NULL, (unsigned long)iosb.Information);
                if (st >= 0 && h) pClose(h);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN(id_c);
                HANDLE h = NULL;
                TT_IO_STATUS_BLOCK iosb;
                memset(&iosb, 0, sizeof(iosb));
                NTSTATUS st = pCreate(&h, modes[j].acc, &oa, &iosb, NULL, 0, share,
                                      1u /* FILE_OPEN */, modes[j].opt, NULL, 0);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "h=%d info=%lu", h != NULL, (unsigned long)iosb.Information);
                if (st >= 0 && h) pClose(h);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }
    }
}

/* ------------------------------------------------------------------ 5. p15.mod.* */
typedef struct {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID      DllBase;
    PVOID      EntryPoint;
    ULONG      SizeOfImage;
    TT_UNICODE_STRING FullDllName;
    TT_UNICODE_STRING BaseDllName;
} P15_LDR_ENTRY;

static int p15_wcs_contains_ci(const WCHAR *hay, const WCHAR *needle)
{
    if (!hay || !needle || !*needle) return 0;
    size_t nl = wcslen(needle);
    for (size_t i = 0; hay[i]; i++) {
        size_t j = 0;
        while (j < nl && hay[i + j]) {
            WCHAR a = hay[i + j], b = needle[j];
            if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + 32);
            if (b >= L'A' && b <= L'Z') b = (WCHAR)(b + 32);
            if (a != b) break;
            j++;
        }
        if (j == nl) return 1;
    }
    return 0;
}

static int p15_wcs_endswith_ci(const WCHAR *s, const WCHAR *suf)
{
    size_t sl = wcslen(s), sufl = wcslen(suf);
    if (sufl > sl) return 0;
    return p15_wcs_contains_ci(s + (sl - sufl), suf);
}

/* Verify on-disk PE file exists, opens cleanly, has MZ + PE\0\0 and matching Machine */
static int p15_check_disk_pe(const WCHAR *path, WORD expected_machine, int *out_opened)
{
    if (out_opened) *out_opened = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (out_opened) *out_opened = 1;

    BYTE hdr[0x1000];
    DWORD nr = 0;
    BOOL ok = ReadFile(h, hdr, sizeof(hdr), &nr, NULL);
    int match = 0;
    if (ok && nr >= 0x40 && hdr[0] == 'M' && hdr[1] == 'Z') {
        DWORD lfanew = 0;
        memcpy(&lfanew, hdr + 0x3C, 4);
        if (lfanew <= nr && nr - lfanew >= 6 && memcmp(hdr + lfanew, "PE\0\0", 4) == 0) {
            WORD mach = 0;
            memcpy(&mach, hdr + lfanew + 4, 2);
            if (mach == expected_machine) match = 1;
        } else if (lfanew < 0x100000u) {
            BYTE pe[6];
            DWORD nr2 = 0;
            if (SetFilePointer(h, (LONG)lfanew, NULL, FILE_BEGIN) != INVALID_SET_FILE_POINTER &&
                ReadFile(h, pe, sizeof(pe), &nr2, NULL) && nr2 == sizeof(pe) &&
                memcmp(pe, "PE\0\0", 4) == 0) {
                WORD mach = 0;
                memcpy(&mach, pe + 4, 2);
                if (mach == expected_machine) match = 1;
            }
        }
    }
    CloseHandle(h);
    return match;
}

static P15_NOINLINE void p15_mod_probes(void)
{
    const WORD exp_mach = (sizeof(void *) == 8) ? 0x8664u : 0x014cu;

    static const struct { const char *tag; const WCHAR *name; const WCHAR *expect_sub; } dlls[] = {
        { "xinput1_4",    L"xinput1_4.dll",    L"\\xinput1_4.dll" },
        { "wbemprox",     L"wbemprox.dll",     L"\\wbem\\wbemprox.dll" },
        { "d3dcompiler47",L"d3dcompiler_47.dll",L"\\d3dcompiler_47.dll" },
        { "crypt32",      L"crypt32.dll",      L"\\crypt32.dll" },
        { "wintrust",     L"wintrust.dll",     L"\\wintrust.dll" },
    };

    HMODULE loaded[P15_N(dlls)];
    memset(loaded, 0, sizeof(loaded));

    for (size_t i = 0; i < P15_N(dlls); i++) {
        char id[80];
        snprintf(id, sizeof(id), "p15.mod.load.%s", dlls[i].tag);
        PROBE_BEGIN(id);
            HMODULE hm = LoadLibraryW(dlls[i].name);
            loaded[i] = hm;
            int has_path = 0, sub_ok = 0, opened = 0, pe_ok = 0;
            WCHAR path[MAX_PATH];
            path[0] = 0;
            if (hm) {
                DWORD n = GetModuleFileNameW(hm, path, MAX_PATH);
                if (n > 0 && n < MAX_PATH) {
                    has_path = 1;
                    sub_ok = p15_wcs_endswith_ci(path, dlls[i].expect_sub);
                    pe_ok = p15_check_disk_pe(path, exp_mach, &opened);
                }
            }
            _ret = (hm && has_path && sub_ok && opened && pe_ok) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "hm=%d sub=%d open=%d pe=%d",
                     hm != NULL, sub_ok, opened, pe_ok);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* Verify wbemprox.dll lives under system32\wbem\ (x64) or syswow64\wbem\ / system32\wbem\ (x86) */
    PROBE_BEGIN("p15.mod.wbemprox_dir");
        WCHAR path[MAX_PATH];
        path[0] = 0;
        HMODULE hm = loaded[1];
        DWORD n = hm ? GetModuleFileNameW(hm, path, MAX_PATH) : 0;
        int is_sys32 = (n > 0) ? p15_wcs_contains_ci(path, L"\\system32\\wbem\\wbemprox.dll") : 0;
        int is_wow64 = (n > 0) ? p15_wcs_contains_ci(path, L"\\syswow64\\wbem\\wbemprox.dll") : 0;
        _ret = (is_sys32 || is_wow64) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "sys32=%d wow64=%d", is_sys32, is_wow64);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* EnumProcessModules + PEB->Ldr full backing-file integrity check */
    typedef BOOL (WINAPI *fn_EnumProcessModules)(HANDLE, HMODULE *, DWORD, LPDWORD);
    fn_EnumProcessModules pEnum = (fn_EnumProcessModules)gpa("kernel32.dll", "K32EnumProcessModules");
    if (!pEnum) pEnum = (fn_EnumProcessModules)gpa("psapi.dll", "EnumProcessModules");

    HMODULE mods[512];
    DWORD needed = 0;
    unsigned mod_cnt = 0;
    if (pEnum && pEnum(GetCurrentProcess(), mods, sizeof(mods), &needed)) {
        mod_cnt = needed / (DWORD)sizeof(HMODULE);
        if (mod_cnt > P15_N(mods)) mod_cnt = (unsigned)P15_N(mods);
    }

    PROBE_BEGIN("p15.mod.enum_disk_pe");
        unsigned bad_path = 0, bad_open = 0, bad_pe = 0, bad_mem = 0;
        for (unsigned i = 0; i < mod_cnt; i++) {
            WCHAR path[MAX_PATH];
            DWORD n = GetModuleFileNameW(mods[i], path, MAX_PATH);
            if (n == 0 || n >= MAX_PATH) {
                bad_path++;
            } else {
                int opened = 0;
                int pe_ok = p15_check_disk_pe(path, exp_mach, &opened);
                if (!opened) bad_open++;
                else if (!pe_ok) bad_pe++;
            }
            const BYTE *base = (const BYTE *)mods[i];
            int mem_ok = 0;
            if (base && base[0] == 'M' && base[1] == 'Z') {
                DWORD lfanew = 0;
                memcpy(&lfanew, base + 0x3C, 4);
                if (lfanew < 0x10000u && memcmp(base + lfanew, "PE\0\0", 4) == 0) {
                    WORD mach = 0;
                    memcpy(&mach, base + lfanew + 4, 2);
                    if (mach == exp_mach) mem_ok = 1;
                }
            }
            if (!mem_ok) bad_mem++;
        }
        _ret = (mod_cnt >= 5 && bad_path == 0 && bad_open == 0 && bad_pe == 0 && bad_mem == 0) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "ge5=%d bp=%u bo=%u bpe=%u bm=%u",
                 mod_cnt >= 5, bad_path, bad_open, bad_pe, bad_mem);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* Walk PEB->Ldr->InLoadOrderModuleList and cross-check against EnumProcessModules */
    PROBE_BEGIN("p15.mod.peb_ldr_integrity");
        uintptr_t peb = read_teb_ptr(sizeof(void *) == 8 ? 0x60 : 0x30);
        uintptr_t ldr = peb ? *(const uintptr_t *)(peb + (sizeof(void *) == 8 ? 0x18 : 0x0C)) : 0;
        const LIST_ENTRY *head = ldr ? (const LIST_ENTRY *)(ldr + (sizeof(void *) == 8 ? 0x10 : 0x0C)) : NULL;
        unsigned ldr_cnt = 0, bad_name = 0, bad_sz = 0, bad_disk = 0, missing_from_ldr = 0;
        PVOID ldr_bases[512];

        if (head) {
            for (const LIST_ENTRY *cur = head->Flink; cur && cur != head && ldr_cnt < P15_N(ldr_bases); cur = cur->Flink) {
                const P15_LDR_ENTRY *e = (const P15_LDR_ENTRY *)cur;
                if (!e->DllBase) continue;
                ldr_bases[ldr_cnt++] = e->DllBase;
                if (e->SizeOfImage == 0) bad_sz++;
                if (!e->FullDllName.Buffer || e->FullDllName.Length == 0 ||
                    !e->BaseDllName.Buffer || e->BaseDllName.Length == 0) {
                    bad_name++;
                } else {
                    WCHAR fpath[MAX_PATH];
                    size_t wlen = e->FullDllName.Length / sizeof(WCHAR);
                    if (wlen >= MAX_PATH) wlen = MAX_PATH - 1;
                    memcpy(fpath, e->FullDllName.Buffer, wlen * sizeof(WCHAR));
                    fpath[wlen] = 0;
                    int opened = 0;
                    if (!p15_check_disk_pe(fpath, exp_mach, &opened)) bad_disk++;
                }
            }
            for (unsigned i = 0; i < mod_cnt; i++) {
                int found = 0;
                for (unsigned j = 0; j < ldr_cnt; j++) {
                    if (ldr_bases[j] == (PVOID)mods[i]) { found = 1; break; }
                }
                if (!found) missing_from_ldr++;
            }
        }
        _ret = (head && ldr_cnt >= 5 && bad_name == 0 && bad_sz == 0 &&
                bad_disk == 0 && missing_from_ldr == 0) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "ge5=%d bn=%u bs=%u bd=%u miss=%u",
                 ldr_cnt >= 5, bad_name, bad_sz, bad_disk, missing_from_ldr);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    for (size_t i = 0; i < P15_N(dlls); i++) {
        if (loaded[i]) FreeLibrary(loaded[i]);
    }
}

/* ------------------------------------------------------------------ 6. p15.proc.* */
static DWORD WINAPI p15_tid_thread(LPVOID p)
{
    *(DWORD *)p = GetCurrentThreadId();
    return 0;
}

static P15_NOINLINE void p15_proc_probes(const WCHAR *self_path)
{
    fn_p15_NtQueryInfoProc pQIP = (fn_p15_NtQueryInfoProc)gpa("ntdll.dll", "NtQueryInformationProcess");
    fn_p15_RtlGetLastNtStatus pGetLsv = (fn_p15_RtlGetLastNtStatus)gpa("ntdll.dll", "RtlGetLastNtStatus");
    fn_p15_RtlSetLastErrorFromStatus pSetLsv = (fn_p15_RtlSetLastErrorFromStatus)gpa("ntdll.dll", "RtlSetLastWin32ErrorAndNtStatusFromNtStatus");

    /* PID / TID alignment (% 4 == 0): check self PID, self TID, and 4 fresh threads so unaligned OSes fail deterministically */
    PROBE_BEGIN("p15.proc.pid_tid_align4");
        DWORD pid = GetCurrentProcessId();
        DWORD tid = GetCurrentThreadId();
        int all_ok = (pid != 0 && (pid % 4) == 0 && tid != 0 && (tid % 4) == 0);
        for (int i = 0; i < 4; i++) {
            DWORD ctid = 0;
            HANDLE ht = CreateThread(NULL, 0, p15_tid_thread, &ctid, 0, NULL);
            if (ht) {
                WaitForSingleObject(ht, 3000);
                CloseHandle(ht);
            }
            if (ctid == 0 || (ctid % 4) != 0) all_ok = 0;
        }
        _ret = all_ok ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* Direct child: InheritedFromUniqueProcessId == parent_pid + matches Toolhelp th32ParentProcessID */
    {
        PROCESS_INFORMATION pi;
        HANDLE evStop = NULL;
        BOOL ok = p15_spawn_child(self_path, "pchain", &pi, &evStop);

        PROBE_BEGIN("p15.proc.child_parent_chain");
            int pbi_ok = 0, pbi_uid_ok = 0, pbi_ppid_ok = 0, th_found = 0, th_ppid_ok = 0;
            if (ok) {
                DWORD my_pid = GetCurrentProcessId();
                if (pQIP) {
                    P15_PROCESS_BASIC_INFORMATION pbi;
                    ULONG rl = 0;
                    memset(&pbi, 0, sizeof(pbi));
                    if (pQIP(pi.hProcess, 0, &pbi, sizeof(pbi), &rl) == 0) {
                        pbi_ok = 1;
                        pbi_uid_ok = (pbi.UniqueProcessId == (ULONG_PTR)pi.dwProcessId);
                        pbi_ppid_ok = (pbi.InheritedFromUniqueProcessId == (ULONG_PTR)my_pid);
                    }
                }
                DWORD th_ppid = 0;
                int f = p15_toolhelp_find_ppid(pi.dwProcessId, &th_ppid);
                th_found = (f == 1);
                th_ppid_ok = (th_found && th_ppid == my_pid);
            }
            _ret = (ok && pbi_ok && pbi_uid_ok && pbi_ppid_ok && th_found && th_ppid_ok) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "pbi=%d uid=%d ppid=%d th=%d thp=%d",
                     pbi_ok, pbi_uid_ok, pbi_ppid_ok, th_found, th_ppid_ok);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (ok) {
            if (evStop) { SetEvent(evStop); CloseHandle(evStop); }
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* Grandchild whose immediate parent exits: InheritedFromUniqueProcessId must stay immutable */
    {
        DWORD my_pid = GetCurrentProcessId();
        char ev_r_name[96], ev_g_name[96], ev_d_name[96], shm_name[96];
        snprintf(ev_r_name, sizeof(ev_r_name), "Local\\tt_p15_gcr_%lu", (unsigned long)my_pid);
        snprintf(ev_g_name, sizeof(ev_g_name), "Local\\tt_p15_gcg_%lu", (unsigned long)my_pid);
        snprintf(ev_d_name, sizeof(ev_d_name), "Local\\tt_p15_gcd_%lu", (unsigned long)my_pid);
        snprintf(shm_name, sizeof(shm_name), "Local\\tt_p15_gcshm_%lu", (unsigned long)my_pid);

        HANDLE ev_r = CreateEventA(NULL, TRUE, FALSE, ev_r_name);
        HANDLE ev_g = CreateEventA(NULL, TRUE, FALSE, ev_g_name);
        HANDLE ev_d = CreateEventA(NULL, TRUE, FALSE, ev_d_name);
        HANDLE hm = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 16, shm_name);
        uint32_t *shm = hm ? (uint32_t *)MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, 16) : NULL;
        if (shm) *shm = 0;

        PROBE_BEGIN("p15.proc.grandchild_ppid_immutable");
            uint32_t mask = 0;
            int mid_exited = 0, gc_done = 0;
            if (ev_r && ev_g && ev_d && shm) {
                WCHAR cmd[MAX_PATH + 384];
                swprintf(cmd, P15_N(cmd), L"\"%ls\" --p15-mid %hs %hs %hs %hs",
                         self_path, ev_r_name, ev_g_name, ev_d_name, shm_name);
                STARTUPINFOW si;
                PROCESS_INFORMATION piMid;
                memset(&si, 0, sizeof(si));
                si.cb = sizeof(si);
                memset(&piMid, 0, sizeof(piMid));
                if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &piMid)) {
                    WaitForSingleObject(ev_r, 5000);
                    mid_exited = (WaitForSingleObject(piMid.hProcess, 5000) == WAIT_OBJECT_0);
                    CloseHandle(piMid.hThread);
                    CloseHandle(piMid.hProcess);
                    /* Signal grandchild only AFTER intermediate parent is completely dead & closed */
                    SetEvent(ev_g);
                    gc_done = (WaitForSingleObject(ev_d, 5000) == WAIT_OBJECT_0);
                    if (gc_done) mask = *shm;
                }
            }
            _ret = (mid_exited && gc_done && mask == 0x1Fu) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "mid=%d gc=%d mask=0x%lx",
                     mid_exited, gc_done, (unsigned long)mask);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (shm) UnmapViewOfFile(shm);
        if (hm) CloseHandle(hm);
        if (ev_r) CloseHandle(ev_r);
        if (ev_g) CloseHandle(ev_g);
        if (ev_d) CloseHandle(ev_d);
    }

    /* Nonexistent PID: aligned (0x7FFFFFFC) and unaligned (0x7FFFFFFD) -> NULL, GLE=87, LSV=STATUS_INVALID_CID */
    PROBE_BEGIN("p15.proc.open_nonexistent_cid_aligned");
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFFFFFCu);
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        if (h) CloseHandle(h);
        _ret = h ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p15.proc.open_nonexistent_cid_unaligned");
        p15_seed_lsv(pSetLsv, (NTSTATUS)P15_LSV_SENTINEL);
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFFFFFDu);
        DWORD gle = GetLastError();
        p15_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        if (h) CloseHandle(h);
        _ret = h ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();
}

static P15_NOINLINE void probe_pass15_all(void)
{
    WCHAR self_path[MAX_PATH];
    DWORD spl = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    if (spl == 0 || spl >= MAX_PATH) self_path[0] = 0;

    p15_status_parity(self_path);
    p15_dbgstr_probes();
    p15_unwind_probes();
    p15_vol_probes();
    p15_mod_probes();
    p15_proc_probes(self_path);
}
