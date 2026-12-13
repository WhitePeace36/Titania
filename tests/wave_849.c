/* Wave 849: Windows 10.0.26100 oracle parity for TEB.LastStatusValue core,
 * K32 Process/VM/Sync/Wait/Job/DebugStr/DbgPrintEx, XState CopyContext,
 * GetProcessInformation(ProcessAppMemoryInfo), SetThreadStackGuarantee, and WoW64 NULL faults. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL(%d): %s (gle=%lu)\n", __LINE__, msg, (unsigned long)GetLastError()); fails++; } } while (0)

#define LSV_SENTINEL 0xE0849AA9u
#define GLE_SENTINEL 0x0BAD8490u

typedef LONG  (WINAPI *fn_RtlGetLastNtStatus)(void);
typedef ULONG (WINAPI *fn_RtlSetLsv)(LONG);
typedef ULONG (__cdecl *fn_DbgPrint)(const char *, ...);
typedef ULONG (__cdecl *fn_DbgPrintEx)(ULONG, ULONG, const char *, ...);
typedef BOOL  (WINAPI *fn_InitializeContext)(PVOID, DWORD, PCONTEXT *, PDWORD);
typedef BOOL  (WINAPI *fn_CopyContext)(PCONTEXT, DWORD, PCONTEXT);
typedef BOOL  (WINAPI *fn_GetProcessInformation)(HANDLE, int, void *, DWORD);
typedef BOOL  (WINAPI *fn_SetThreadStackGuarantee)(ULONG *);
typedef BOOL  (WINAPI *fn_IsWow64Process)(HANDLE, PBOOL);
typedef BOOL  (WINAPI *fn_IsWow64Process2)(HANDLE, USHORT *, USHORT *);

static fn_RtlGetLastNtStatus pGetLsv;
static fn_RtlSetLsv pSetLsv;

static void seed_lsv(void)
{
    pSetLsv((LONG)LSV_SENTINEL);
    SetLastError(GLE_SENTINEL);
}

static uint32_t get_lsv(void) { return (uint32_t)pGetLsv(); }

/* ---- VEH helper for AV catching + DbgPrintEx observation ---- */
static jmp_buf g_jmp;
static volatile int g_catch_av;
static volatile DWORD g_av_code;
static volatile int g_dbg_watch;
static volatile int g_dbg_hits;
static volatile DWORD g_dbg_len;
static char g_dbg_buf[64];

static LONG CALLBACK w849_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_catch_av && c == EXCEPTION_ACCESS_VIOLATION) {
        g_catch_av = 0;
        g_av_code = c;
        longjmp(g_jmp, 1);
    }
    if (g_dbg_watch && c == 0x40010006u) {
        g_dbg_hits++;
        if (ep->ExceptionRecord->NumberParameters >= 2) {
            g_dbg_len = (DWORD)ep->ExceptionRecord->ExceptionInformation[0];
            const char *s = (const char *)(uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
            if (s) { strncpy(g_dbg_buf, s, sizeof(g_dbg_buf) - 1); g_dbg_buf[sizeof(g_dbg_buf) - 1] = 0; }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int run_child(const char *ev_r_name, const char *ev_s_name)
{
    HANDLE er = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_r_name);
    HANDLE es = OpenEventA(SYNCHRONIZE, FALSE, ev_s_name);
    if (er) { SetEvent(er); CloseHandle(er); }
    if (es) { WaitForSingleObject(es, 10000); CloseHandle(es); }
    return 0;
}

static void test_lsv_core(void)
{
    seed_lsv();
    CHECK(get_lsv() == LSV_SENTINEL, "RtlSetLastWin32ErrorAndNtStatusFromNtStatus writes LastStatusValue");
    CHECK(GetLastError() == GLE_SENTINEL, "SetLastError independent of LastStatusValue");

    pSetLsv((LONG)0xC0000034u); /* STATUS_OBJECT_NAME_NOT_FOUND */
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "RtlSetLsv maps STATUS_OBJECT_NAME_NOT_FOUND -> 2");
    CHECK(get_lsv() == 0xC0000034u, "RtlGetLastNtStatus reads 0xC0000034");

    /* Direct TEB.LastStatusValue offset check */
#ifdef _WIN64
    uint32_t teb_lsv = *(uint32_t *)((const BYTE *)NtCurrentTeb() + 0x1250);
#else
    uint32_t teb_lsv = *(uint32_t *)((const BYTE *)NtCurrentTeb() + 0xBF4);
#endif
    CHECK(teb_lsv == 0xC0000034u, "TEB.LastStatusValue matches RtlGetLastNtStatus");
}

static void test_close_wait_sync_lsv(void)
{
    DWORD pid = GetCurrentProcessId();
    HANDLE bogus = (HANDLE)(uintptr_t)0xdeadbeefu;

    /* CloseHandle */
    seed_lsv();
    CHECK(CloseHandle((HANDLE)(LONG_PTR)-1) && GetLastError() == GLE_SENTINEL && get_lsv() == LSV_SENTINEL, "CloseHandle(-1) preserves LSV");
    seed_lsv();
    CHECK(CloseHandle((HANDLE)(LONG_PTR)-2) && GetLastError() == GLE_SENTINEL && get_lsv() == LSV_SENTINEL, "CloseHandle(-2) preserves LSV");
    seed_lsv();
    CHECK(!CloseHandle(NULL) && GetLastError() == ERROR_INVALID_HANDLE && get_lsv() == 0xC0000008u, "CloseHandle(NULL) -> 6/0xC0000008");
    seed_lsv();
    CHECK(!CloseHandle(bogus) && GetLastError() == ERROR_INVALID_HANDLE && get_lsv() == 0xC0000008u, "CloseHandle(bogus) -> 6/0xC0000008");

    /* DuplicateHandle(-5) on non-impersonating thread */
    HANDLE out = NULL;
    seed_lsv();
    CHECK(!DuplicateHandle(GetCurrentProcess(), (HANDLE)(LONG_PTR)-5, GetCurrentProcess(), &out, 0, FALSE, DUPLICATE_SAME_ACCESS), "dup -5 fails");
    CHECK(GetLastError() == ERROR_INVALID_HANDLE && get_lsv() == 0xC0000008u, "dup -5 -> 6/0xC0000008");

    /* Sync */
    WCHAR mname[64], ename[64], miss[64];
    swprintf(mname, 64, L"Local\\tt_w849_m_%lu", (unsigned long)pid);
    swprintf(ename, 64, L"Local\\tt_w849_e_%lu", (unsigned long)pid);
    swprintf(miss,  64, L"Local\\tt_w849_none_%lu", (unsigned long)pid);

    seed_lsv();
    HANDLE hm = CreateMutexW(NULL, FALSE, mname);
    CHECK(hm != NULL && GetLastError() == 0 && get_lsv() == LSV_SENTINEL, "CreateMutexW new preserves LSV");
    seed_lsv();
    HANDLE hm2 = CreateMutexW(NULL, FALSE, mname);
    CHECK(hm2 != NULL && GetLastError() == ERROR_ALREADY_EXISTS && get_lsv() == LSV_SENTINEL, "CreateMutexW exists preserves LSV");
    if (hm2) CloseHandle(hm2);

    seed_lsv();
    CHECK(!CreateSemaphoreW(NULL, 0, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Du, "CreateSem max=0 -> 87/0xC000000D");
    seed_lsv();
    CHECK(!CreateSemaphoreW(NULL, 5, 2, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Du, "CreateSem init>max -> 87/0xC000000D");
    seed_lsv();
    CHECK(!CreateEventW(NULL, FALSE, FALSE, mname) && GetLastError() == ERROR_INVALID_HANDLE && get_lsv() == 0xC0000024u, "CreateEvent on mutex -> 6/0xC0000024");
    seed_lsv();
    CHECK(!OpenEventW(SYNCHRONIZE, FALSE, mname) && GetLastError() == ERROR_INVALID_HANDLE && get_lsv() == 0xC0000024u, "OpenEvent on mutex -> 6/0xC0000024");
    seed_lsv();
    CHECK(!OpenMutexW(SYNCHRONIZE, FALSE, miss) && GetLastError() == ERROR_FILE_NOT_FOUND && get_lsv() == 0xC0000034u, "OpenMutex missing -> 2/0xC0000034");
    seed_lsv();
    CHECK(!CreateEventW(NULL, FALSE, FALSE, L"Local\\tt_w849_bad\\sub") && GetLastError() == ERROR_PATH_NOT_FOUND && get_lsv() == 0xC000003Au, "CreateEvent backslash -> 3/0xC000003A");

    /* Wait */
    HANDLE evSig = CreateEventW(NULL, TRUE, TRUE, NULL);
    HANDLE evUnsig = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE arr65[65];
    for (int i = 0; i < 65; i++) arr65[i] = evSig;

    seed_lsv();
    CHECK(WaitForSingleObject(evSig, 0) == WAIT_OBJECT_0 && get_lsv() == LSV_SENTINEL, "WFSO signaled preserves LSV");
    seed_lsv();
    CHECK(WaitForSingleObject(evUnsig, 0) == WAIT_TIMEOUT && get_lsv() == LSV_SENTINEL, "WFSO timeout preserves LSV");
    seed_lsv();
    CHECK(WaitForSingleObject(bogus, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE && get_lsv() == 0xC0000008u, "WFSO bogus -> 6/0xC0000008");
    seed_lsv();
    CHECK(WaitForMultipleObjects(0, arr65, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC00000EFu, "WFMO count=0 -> 87/0xC00000EF");
    seed_lsv();
    CHECK(WaitForMultipleObjects(65, arr65, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Du, "WFMO count=65 -> 87/0xC000000D");

    CloseHandle(evSig);
    CloseHandle(evUnsig);
    if (hm) CloseHandle(hm);
}

static void test_vm_lsv_and_flags(void)
{
    void *c = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *r = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    MEMORY_BASIC_INFORMATION mbi;

    seed_lsv();
    CHECK(!VirtualAlloc(NULL, 4096, 0, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Du, "VA zero type -> 87/0xC000000D");
    seed_lsv();
    CHECK(!VirtualAlloc(c, 4096, 0x80000u /* MEM_RESET */ | MEM_COMMIT, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Du, "VA MEM_RESET|MEM_COMMIT -> 87/0xC000000D");
    /* MEM_RESET_UNDO must not change page protections even when PAGE_NOACCESS is passed */
    *(volatile DWORD *)c = 0x12345678u;
    CHECK(VirtualAlloc(c, 4096, 0x01000000u /* MEM_RESET_UNDO */, PAGE_NOACCESS) == c, "VA MEM_RESET_UNDO returns page");
    *(volatile DWORD *)c = 0x87654321u;
    CHECK(*(volatile DWORD *)c == 0x87654321u && VirtualQuery(c, &mbi, sizeof mbi) && mbi.Protect == PAGE_READWRITE,
          "VA MEM_RESET_UNDO leaves RW page readable/writable");
    seed_lsv();
    CHECK(!VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, 0x7777u) && GetLastError() == ERROR_NOT_SUPPORTED && get_lsv() == 0xC00000BBu, "VA bad protect -> 50/0xC00000BB");
    seed_lsv();
    CHECK(!VirtualFree(NULL, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_ADDRESS && get_lsv() == 0xC00000A0u, "VF NULL -> 487/0xC00000A0");
    seed_lsv();
    CHECK(!VirtualFree(c, 4096, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Du, "VF release nonzero -> 87/0xC000000D");
    seed_lsv();
    CHECK(!VirtualFree(c, 0, MEM_RELEASE | MEM_DECOMMIT) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC00000F2u, "VF bad type -> 87/0xC00000F2");
    seed_lsv();
    CHECK(!VirtualProtect(r, 4096, PAGE_READONLY, &oldp) && GetLastError() == ERROR_INVALID_ADDRESS && get_lsv() == 0xC000002Du, "VP uncommitted -> 487/0xC000002D");
    seed_lsv();
    CHECK(!VirtualProtect(c, 4096, 0x7777u, &oldp) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC0000045u, "VP bad protect -> 87/0xC0000045");
    seed_lsv();
    CHECK(!VirtualProtect(c, 0, PAGE_READONLY, &oldp) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Du, "VP size0 -> 87/0xC000000D");
    seed_lsv();
    CHECK(!VirtualProtect(c, 4096, PAGE_READONLY, NULL) && GetLastError() == ERROR_NOACCESS && get_lsv() == 0xC0000005u, "VP NULL oldprot -> 998/0xC0000005");
    seed_lsv();
    CHECK(!VirtualQuery(c, &mbi, 4) && GetLastError() == ERROR_BAD_LENGTH && get_lsv() == 0xC0000004u, "VQ small len -> 24/0xC0000004");
    seed_lsv();
    CHECK(!VirtualQuery((LPCVOID)(uintptr_t)-4096, &mbi, sizeof(mbi)) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Du, "VQ kernel addr -> 87/0xC000000D");

    VirtualFree(c, 0, MEM_RELEASE);
    VirtualFree(r, 0, MEM_RELEASE);
}

static void test_proc_cp_job(const WCHAR *self_path)
{
    DWORD pid = GetCurrentProcessId();

    /* OpenProcess / OpenThread */
    seed_lsv();
    CHECK(!OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Bu, "OpenProcess(0) -> 87/0xC000000B");
    seed_lsv();
    CHECK(!OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFFFFFCu) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Bu, "OpenProcess(aligned bogus) -> 87/0xC000000B");
    seed_lsv();
    CHECK(!OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFFFFFDu) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Bu, "OpenProcess(unaligned bogus) -> 87/0xC000000B");
    seed_lsv();
    CHECK(!OpenProcess(PROCESS_ALL_ACCESS, FALSE, 4) && GetLastError() == ERROR_ACCESS_DENIED && get_lsv() == 0xC0000022u, "OpenProcess(4) -> 5/0xC0000022");
    seed_lsv();
    CHECK(!OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Bu, "OpenThread(0) -> 87/0xC000000B");
    seed_lsv();
    HANDLE htSelf = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(htSelf != NULL && get_lsv() == LSV_SENTINEL, "OpenThread(self) preserves LSV");
    if (htSelf) CloseHandle(htSelf);
    DWORD ec = 0;
    seed_lsv();
    CHECK(!GetExitCodeThread((HANDLE)(uintptr_t)0xdeadbeefu, &ec) && GetLastError() == ERROR_INVALID_HANDLE && get_lsv() == 0xC0000008u,
          "GetExitCodeThread(bogus) -> 6/0xC0000008");

    /* CreateProcessW LSV */
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR empty[4] = L"";
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    seed_lsv();
    CHECK(!CreateProcessW(NULL, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC0000030u, "CP both_null -> 87/0xC0000030");
    seed_lsv();
    CHECK(!CreateProcessW(NULL, empty, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_INVALID_PARAMETER && get_lsv() == 0xC000000Du, "CP empty_cmdline -> 87/0xC000000D");
    seed_lsv();
    CHECK(!CreateProcessW(L"Z:\\tmp\\tt_w849_missing_999.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_FILE_NOT_FOUND && get_lsv() == 0xC0000034u, "CP missing -> 2/0xC0000034");
    WCHAR dirp[128];
    swprintf(dirp, 128, L"Z:\\tmp\\tt_w849_dir_%lu", (unsigned long)pid);
    CreateDirectoryW(dirp, NULL);
    seed_lsv();
    CHECK(!CreateProcessW(dirp, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_ACCESS_DENIED && get_lsv() == 0xC00000BAu, "CP dir_as_exe -> 5/0xC00000BA");
    RemoveDirectoryW(dirp);

    /* Dead & limited-access child checks for TerminateProcess, RPM, WPM, VirtualAllocEx, VirtualProtectEx */
    char er_a[64], es_a[64], er_b[64], es_b[64];
    snprintf(er_a, sizeof er_a, "Local\\w849_ra_%lu", (unsigned long)pid);
    snprintf(es_a, sizeof es_a, "Local\\w849_sa_%lu", (unsigned long)pid);
    snprintf(er_b, sizeof er_b, "Local\\w849_rb_%lu", (unsigned long)pid);
    snprintf(es_b, sizeof es_b, "Local\\w849_sb_%lu", (unsigned long)pid);
    HANDLE hErA = CreateEventA(NULL, TRUE, FALSE, er_a), hEsA = CreateEventA(NULL, TRUE, FALSE, es_a);
    HANDLE hErB = CreateEventA(NULL, TRUE, FALSE, er_b), hEsB = CreateEventA(NULL, TRUE, FALSE, es_b);
    WCHAR cmdA[MAX_PATH + 160], cmdB[MAX_PATH + 160];
    swprintf(cmdA, MAX_PATH + 160, L"\"%ls\" --child %hs %hs", self_path, er_a, es_a);
    swprintf(cmdB, MAX_PATH + 160, L"\"%ls\" --child %hs %hs", self_path, er_b, es_b);
    PROCESS_INFORMATION piA = {0}, piB = {0};
    BOOL okA = CreateProcessW(NULL, cmdA, NULL, NULL, FALSE, 0, NULL, NULL, &si, &piA);
    BOOL okB = CreateProcessW(NULL, cmdB, NULL, NULL, FALSE, 0, NULL, NULL, &si, &piB);
    CHECK(okA && okB, "spawn children");
    if (okA) { WaitForSingleObject(hErA, 5000); TerminateProcess(piA.hProcess, 1); WaitForSingleObject(piA.hProcess, 5000); }
    if (okB) WaitForSingleObject(hErB, 5000);

    HANDLE hLim = okB ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, piB.dwProcessId) : NULL;
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD v = 42, dst = 0, oldp = 0; SIZE_T nio = 0;

    if (okA) {
        seed_lsv(); CHECK(!TerminateProcess(piA.hProcess, 2) && GetLastError() == 5 && get_lsv() == 0xC000010Au, "termproc dead -> 5/0xC000010A");
        seed_lsv(); CHECK(!ReadProcessMemory(piA.hProcess, page, &dst, 4, &nio) && GetLastError() == 0x12Bu && get_lsv() == 0x8000000Du, "rpm dead -> 0x12b/0x8000000D");
        seed_lsv(); CHECK(!WriteProcessMemory(piA.hProcess, page, &v, 4, &nio) && GetLastError() == 5 && get_lsv() == 0xC000010Au, "wpm dead -> 5/0xC000010A");
        seed_lsv(); CHECK(!VirtualAllocEx(piA.hProcess, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) && GetLastError() == 5 && get_lsv() == 0xC000010Au, "vallocex dead -> 5/0xC000010A");
        seed_lsv(); CHECK(!VirtualProtectEx(piA.hProcess, page, 4096, PAGE_READONLY, &oldp) && GetLastError() == 5 && get_lsv() == 0xC000010Au, "vprotex dead -> 5/0xC000010A");
        CloseHandle(piA.hThread); CloseHandle(piA.hProcess);
    }
    if (hLim) {
        seed_lsv(); CHECK(!TerminateProcess(hLim, 2) && GetLastError() == 5 && get_lsv() == 0xC0000022u, "termproc no_access -> 5/0xC0000022");
        seed_lsv(); CHECK(!ReadProcessMemory(hLim, page, &dst, 4, &nio) && GetLastError() == 5 && get_lsv() == 0xC0000022u, "rpm no_access -> 5/0xC0000022");
        seed_lsv(); CHECK(!WriteProcessMemory(hLim, page, &v, 4, &nio) && GetLastError() == 0x3E6u && get_lsv() == 0xC0000005u, "wpm no_access -> 0x3e6/0xC0000005");
        seed_lsv(); CHECK(!VirtualAllocEx(hLim, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) && GetLastError() == 5 && get_lsv() == 0xC0000022u, "vallocex no_access -> 5/0xC0000022");
        seed_lsv(); CHECK(!VirtualProtectEx(hLim, page, 4096, PAGE_READONLY, &oldp) && GetLastError() == 5 && get_lsv() == 0xC0000022u, "vprotex no_access -> 5/0xC0000022");
        CloseHandle(hLim);
    }
    if (okB) {
        SetEvent(hEsB); WaitForSingleObject(piB.hProcess, 5000);
        CloseHandle(piB.hThread); CloseHandle(piB.hProcess);
    }
    CloseHandle(hErA); CloseHandle(hEsA); CloseHandle(hErB); CloseHandle(hEsB);
    VirtualFree(page, 0, MEM_RELEASE);

    /* Job IOCP re-association fails + ActiveProcessLimit posts msg 3 (mask bit 0x8) */
    HANDLE hJob = CreateJobObjectW(NULL, NULL);
    HANDLE hIocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(hJob && hIocp, "job & iocp created");
    if (hJob && hIocp) {
        struct { PVOID key; HANDLE port; } acp = { (PVOID)(ULONG_PTR)0x849u, hIocp };
        CHECK(SetInformationJobObject(hJob, JobObjectAssociateCompletionPortInformation, &acp, sizeof acp), "job assoc iocp 1st ok");
        CHECK(!SetInformationJobObject(hJob, JobObjectAssociateCompletionPortInformation, &acp, sizeof acp) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "job assoc iocp 2nd fails 87");

        JOBOBJECT_BASIC_LIMIT_INFORMATION lim;
        memset(&lim, 0, sizeof lim);
        lim.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        lim.ActiveProcessLimit = 1;
        CHECK(SetInformationJobObject(hJob, JobObjectBasicLimitInformation, &lim, sizeof lim), "job set active limit=1");

        PROCESS_INFORMATION j1 = {0}, j2 = {0};
        CHECK(CreateProcessW(self_path, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &j1), "spawn j1");
        CHECK(AssignProcessToJobObject(hJob, j1.hProcess), "assign j1");
        DWORD msg = 0; ULONG_PTR rk = 0; LPOVERLAPPED rov = NULL;
        CHECK(GetQueuedCompletionStatus(hIocp, &msg, &rk, &rov, 1500) && msg == 6u, "msg NEW_PROCESS");

        CHECK(CreateProcessW(self_path, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &j2), "spawn j2");
        CHECK(!AssignProcessToJobObject(hJob, j2.hProcess), "assign j2 blocked by limit");
        TerminateProcess(j2.hProcess, 0); WaitForSingleObject(j2.hProcess, 1500);
        CloseHandle(j2.hThread); CloseHandle(j2.hProcess);

        TerminateProcess(j1.hProcess, 0); WaitForSingleObject(j1.hProcess, 1500);
        unsigned mask = 0;
        for (int i = 0; i < 4; i++) {
            if (!GetQueuedCompletionStatus(hIocp, &msg, &rk, &rov, 500)) break;
            if (rk == 0x849u && msg < 32) mask |= (1u << msg);
        }
        CHECK(mask == 0x98u, "job terminate msgs mask == 0x98 (LIMIT=3 + ZERO=4 + EXIT=7)");
        CloseHandle(j1.hThread); CloseHandle(j1.hProcess);
        CloseHandle(hIocp); CloseHandle(hJob);
    }
}

static void test_dbgstr_xstate_pinfo_seh(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");

    /* OutputDebugString bad ptr raises 0xC0000005 */
    g_av_code = 0;
    if (setjmp(g_jmp) == 0) { g_catch_av = 1; OutputDebugStringA((LPCSTR)(uintptr_t)1); g_catch_av = 0; }
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "OutputDebugStringA(1) raises 0xC0000005");
    g_av_code = 0;
    if (setjmp(g_jmp) == 0) { g_catch_av = 1; OutputDebugStringW((LPCWSTR)(uintptr_t)1); g_catch_av = 0; }
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "OutputDebugStringW(1) raises 0xC0000005");

    /* DbgPrintEx raises 0x40010006 even when BeingDebugged == 0; DbgPrint stays filtered */
    fn_DbgPrint pDP = (fn_DbgPrint)GetProcAddress(nt, "DbgPrint");
    fn_DbgPrintEx pDPEx = (fn_DbgPrintEx)GetProcAddress(nt, "DbgPrintEx");
    if (pDP && pDPEx) {
        g_dbg_hits = 0; g_dbg_len = 0; g_dbg_buf[0] = 0;
        g_dbg_watch = 1;
        CHECK(pDP("w849_dp %d", 1) == 0 && g_dbg_hits == 0, "DbgPrint filtered when not debugged");
        CHECK(pDPEx(0x65u, 0u, "p15_dpx %d", 7) == 0 && g_dbg_hits == 1 && g_dbg_len == 10 && !strcmp(g_dbg_buf, "p15_dpx 7"),
              "DbgPrintEx raises DBG_PRINTEXCEPTION_C when not debugged");
        g_dbg_watch = 0;
    }

    /* CopyContext bad flags */
    fn_InitializeContext pInit = (fn_InitializeContext)GetProcAddress(k32, "InitializeContext");
    fn_CopyContext pCopy = (fn_CopyContext)GetProcAddress(k32, "CopyContext");
    if (pInit && pCopy) {
        DWORD cb = 0;
        pInit(NULL, CONTEXT_FULL, NULL, &cb);
        unsigned char *b1 = (unsigned char *)calloc(1, cb + 64), *b2 = (unsigned char *)calloc(1, cb + 64);
        PCONTEXT c1 = NULL, c2 = NULL;
        DWORD cb1 = cb, cb2 = cb;
        CHECK(pInit(b1, CONTEXT_FULL, &c1, &cb1) && pInit(b2, CONTEXT_FULL, &c2, &cb2), "InitializeContext ok");
        SetLastError(0);
        CHECK(!pCopy(c2, 0x7FFF0000u, c1) && GetLastError() == ERROR_INVALID_PARAMETER, "CopyContext bad flags -> 87");
        free(b1); free(b2);
    }

    /* GetProcessInformation(ProcessAppMemoryInfo = 2) */
    fn_GetProcessInformation pGPI = (fn_GetProcessInformation)GetProcAddress(k32, "GetProcessInformation");
    if (pGPI) {
        struct { uint64_t avail, priv, peak, tot; } ami = {0, 0, 0, 0};
        CHECK(pGPI(GetCurrentProcess(), 2, &ami, sizeof ami) && ami.tot > 0, "GetProcessInformation(ProcessAppMemoryInfo) ok");
        BYTE small_b[4] = {0};
        seed_lsv();
        CHECK(!pGPI(GetCurrentProcess(), 2, small_b, sizeof small_b) && GetLastError() == ERROR_BAD_LENGTH && get_lsv() == 0xC0000004u,
              "GetProcessInformation(ProcessAppMemoryInfo, small) -> 24/0xC0000004");
        g_av_code = 0;
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; pGPI(GetCurrentProcess(), 2, (void *)(uintptr_t)1, sizeof ami); g_catch_av = 0; }
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetProcessInformation(ProcessAppMemoryInfo, bad ptr) raises 0xC0000005");
    }

    /* SetThreadStackGuarantee(NULL), IsWow64Process(cur, NULL), IsWow64Process2(cur, NULL, &nm) -> 0xC0000005 */
    fn_SetThreadStackGuarantee pSG = (fn_SetThreadStackGuarantee)GetProcAddress(k32, "SetThreadStackGuarantee");
    fn_IsWow64Process pW1 = (fn_IsWow64Process)GetProcAddress(k32, "IsWow64Process");
    fn_IsWow64Process2 pW2 = (fn_IsWow64Process2)GetProcAddress(k32, "IsWow64Process2");
    if (pSG) {
        g_av_code = 0;
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; pSG(NULL); g_catch_av = 0; }
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "SetThreadStackGuarantee(NULL) raises 0xC0000005");
    }
    if (pW1) {
        g_av_code = 0;
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; pW1(GetCurrentProcess(), NULL); g_catch_av = 0; }
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "IsWow64Process(cur, NULL) raises 0xC0000005");
    }
    if (pW2) {
        USHORT nm = 0;
        g_av_code = 0;
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; pW2(GetCurrentProcess(), NULL, &nm); g_catch_av = 0; }
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "IsWow64Process2(cur, NULL, &nm) raises 0xC0000005");
    }
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "--child")) return run_child(argv[2], argv[3]);

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pGetLsv = (fn_RtlGetLastNtStatus)GetProcAddress(nt, "RtlGetLastNtStatus");
    pSetLsv = (fn_RtlSetLsv)GetProcAddress(nt, "RtlSetLastWin32ErrorAndNtStatusFromNtStatus");
    CHECK(pGetLsv && pSetLsv, "LSV exports present");
    if (!pGetLsv || !pSetLsv) return 1;

    PVOID vh = AddVectoredExceptionHandler(1, w849_veh);
    WCHAR self_path[MAX_PATH];
    GetModuleFileNameW(NULL, self_path, MAX_PATH);

    test_lsv_core();
    test_close_wait_sync_lsv();
    test_vm_lsv_and_flags();
    test_proc_cp_job(self_path);
    test_dbgstr_xstate_pinfo_seh();

    RemoveVectoredExceptionHandler(vh);
    if (fails) { printf("WAVE_849 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_849 OK\n");
    return 0;
}
