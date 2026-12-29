/* Bug Hunt 34/35/36 P1/P2 Spawn & Trace regression test:
 * 1. H36-ABI-02 (src/ntdll_trace_ext.cpp): AlpcRegisterCompletionList, AlpcUnregisterCompletionList,
 *    AlpcRundownCompletionList, AlpcAdjustCompletionListConcurrencyCount enforce PORT_CONNECT (0x0001).
 * 2. H36-AV-06 (src/ntdll_trace_ext.cpp): EtwNotificationRegister fault-safe writeback + rollback
 *    and OOM-safe rehash; EtwNotificationUnregister fault-safe ctx_out writeback.
 * 3. H36-UNIFY-01 (src/ntdll_trace_ext.cpp): safe_copy_cstr TOCTOU-safe guest string read via
 *    RtlApplicationVerifierStop / RtlAssert2 under concurrent PAGE_NOACCESS toggling.
 * 4. H35-SC-03 (src/spawn.cpp): Job Object lines & term_kill O(1) hash maps across multi-child
 *    KILL_ON_JOB_CLOSE toggle, TerminateJobObject (no spurious EXIT_PROCESS, ACTIVE_PROCESS_ZERO),
 *    and job_destroy kill-on-close.
 * 5. H35-ABI-07 (src/spawn.cpp): CreateJobObjectW, OpenJobObjectW (hit & miss), CloseHandle(job),
 *    and CreateProcessW with inheritable event (tt_object_export / tt_shobj_promote) preserve CRT errno.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

typedef LONG NTSTATUS_;
#define ST_OK_                ((NTSTATUS_)0x00000000)
#define ST_ACCESS_VIOLATION_  ((NTSTATUS_)0xC0000005)
#define ST_INVALID_HANDLE_    ((NTSTATUS_)0xC0000008)
#define ST_ACCESS_DENIED_     ((NTSTATUS_)0xC0000022)
#define ST_OBJ_TYPE_MISMATCH_ ((NTSTATUS_)0xC0000024)
#define PORT_CONNECT_         0x0001u

static int g_fail = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H36-ABI-02: ALPC completion list PORT_CONNECT enforcement ---- */

static void test_alpc_cl_rights(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *pCreatePort_t)(HANDLE *, void *, void *);
    typedef NTSTATUS_ (WINAPI *pReg_t)(HANDLE, void *, ULONG, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pUnreg_t)(HANDLE);
    typedef NTSTATUS_ (WINAPI *pRundown_t)(HANDLE);
    typedef NTSTATUS_ (WINAPI *pAdjust_t)(HANDLE, ULONG);

    pCreatePort_t pCreate  = (pCreatePort_t)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pReg_t        pReg     = (pReg_t)(void *)GetProcAddress(nt, "AlpcRegisterCompletionList");
    pUnreg_t      pUnreg   = (pUnreg_t)(void *)GetProcAddress(nt, "AlpcUnregisterCompletionList");
    pRundown_t    pRundown = (pRundown_t)(void *)GetProcAddress(nt, "AlpcRundownCompletionList");
    pAdjust_t     pAdjust  = (pAdjust_t)(void *)GetProcAddress(nt, "AlpcAdjustCompletionListConcurrencyCount");
    CHECK(pCreate && pReg && pUnreg && pRundown && pAdjust, "resolve ALPC CL exports");
    if (!pCreate || !pReg || !pUnreg || !pRundown || !pAdjust) return;

    struct {
        ULONG Flags;
        ULONG Qos[3];
        SIZE_T MaxMsg, MemBw, MaxPool, MaxSec, MaxView, MaxTotal;
        ULONG DupObj;
#ifdef _WIN64
        ULONG Reserved;
#endif
    } pa;
    memset(&pa, 0, sizeof pa);
    pa.MaxMsg = 512;

    HANDLE port = NULL;
    NTSTATUS_ st = pCreate(&port, NULL, &pa);
    CHECK(st == ST_OK_ && port != NULL, "NtAlpcCreatePort st=%#lx", (unsigned long)st);
    if (st != ST_OK_ || !port) return;

    HANDLE cur = GetCurrentProcess();
    HANDLE ro_port = NULL, rw_port = NULL;
    CHECK(DuplicateHandle(cur, port, cur, &ro_port, READ_CONTROL, FALSE, 0) && ro_port,
          "DuplicateHandle READ_CONTROL gle=%lu", (unsigned long)GetLastError());
    CHECK(DuplicateHandle(cur, port, cur, &rw_port, PORT_CONNECT_, FALSE, 0) && rw_port,
          "DuplicateHandle PORT_CONNECT gle=%lu", (unsigned long)GetLastError());

    BYTE cl_buf[256];
    memset(cl_buf, 0, sizeof cl_buf);

    /* Without PORT_CONNECT, all 4 completion-list APIs MUST fail with STATUS_ACCESS_DENIED */
    if (ro_port) {
        st = pReg(ro_port, cl_buf, sizeof cl_buf, 1, 0);
        CHECK(st == ST_ACCESS_DENIED_, "AlpcRegisterCompletionList(READ_CONTROL) st=%#lx", (unsigned long)st);
    }

    /* With PORT_CONNECT, register succeeds */
    if (rw_port) {
        st = pReg(rw_port, cl_buf, sizeof cl_buf, 1, 0);
        CHECK(st == ST_OK_, "AlpcRegisterCompletionList(PORT_CONNECT) st=%#lx", (unsigned long)st);

        if (ro_port) {
            st = pAdjust(ro_port, 3);
            CHECK(st == ST_ACCESS_DENIED_, "AlpcAdjust(READ_CONTROL) st=%#lx", (unsigned long)st);
            st = pRundown(ro_port);
            CHECK(st == ST_ACCESS_DENIED_, "AlpcRundown(READ_CONTROL) st=%#lx", (unsigned long)st);
            st = pUnreg(ro_port);
            CHECK(st == ST_ACCESS_DENIED_, "AlpcUnregister(READ_CONTROL) st=%#lx", (unsigned long)st);
        }

        st = pAdjust(rw_port, 3);
        CHECK(st == ST_OK_, "AlpcAdjust(PORT_CONNECT) st=%#lx", (unsigned long)st);
        st = pRundown(rw_port);
        CHECK(st == ST_OK_, "AlpcRundown(PORT_CONNECT) st=%#lx", (unsigned long)st);
        st = pUnreg(rw_port);
        CHECK(st == ST_OK_, "AlpcUnregister(PORT_CONNECT) st=%#lx", (unsigned long)st);
    }

    /* Wrong object type and NULL handle checks */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ev) {
        st = pReg(ev, cl_buf, sizeof cl_buf, 1, 0);
        CHECK(st == ST_OBJ_TYPE_MISMATCH_, "AlpcRegisterCompletionList(event) st=%#lx", (unsigned long)st);
        st = pUnreg(ev);
        CHECK(st == ST_OBJ_TYPE_MISMATCH_, "AlpcUnregister(event) st=%#lx", (unsigned long)st);
        CloseHandle(ev);
    }
    CHECK(pUnreg(NULL) == ST_INVALID_HANDLE_, "AlpcUnregister(NULL)");
    CHECK(pRundown(NULL) == ST_INVALID_HANDLE_, "AlpcRundown(NULL)");
    CHECK(pAdjust(NULL, 1) == ST_INVALID_HANDLE_, "AlpcAdjust(NULL)");

    if (ro_port) CloseHandle(ro_port);
    if (rw_port) CloseHandle(rw_port);
    CloseHandle(port);
}

/* ---- 2. H36-AV-06: EtwNotificationRegister poke + rollback & rehash ---- */

struct flip_ctx {
    void *page;
    DWORD prot_a;
    DWORD prot_b;
    volatile LONG stop;
};

static DWORD WINAPI page_flipper(void *arg)
{
    struct flip_ctx *fc = (struct flip_ctx *)arg;
    DWORD old = 0;
    int step = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        VirtualProtect(fc->page, 4096, (step++ & 1) ? fc->prot_a : fc->prot_b, &old);
        if ((step & 15) == 0) Sleep(0);
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_etw_notif_rollback(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *pReg_t)(const void *, ULONG, void *, void *, ULONG64 *);
    typedef NTSTATUS_ (WINAPI *pUnreg_t)(ULONG64, void **);
    pReg_t   pReg   = (pReg_t)(void *)GetProcAddress(nt, "EtwNotificationRegister");
    pUnreg_t pUnreg = (pUnreg_t)(void *)GetProcAddress(nt, "EtwNotificationUnregister");
    CHECK(pReg && pUnreg, "resolve EtwNotificationRegister/Unregister");
    if (!pReg || !pUnreg) return;

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc etw page");
    if (!page) return;

    /* Static read-only out-pointer fails with STATUS_ACCESS_VIOLATION */
    DWORD old = 0;
    CHECK(VirtualProtect(page, 4096, PAGE_READONLY, &old), "VirtualProtect PAGE_READONLY");
    NTSTATUS_ st = pReg(NULL, 1, (void *)test_etw_notif_rollback, (void *)(uintptr_t)0x1234, (ULONG64 *)page);
    CHECK(st == ST_ACCESS_VIOLATION_, "EtwNotificationRegister(RO) st=%#lx", (unsigned long)st);
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);

    /* Bulk register/unregister >40 entries crossing bucket rehashes */
    ULONG64 handles[48];
    memset(handles, 0, sizeof handles);
    for (int i = 0; i < 48; i++) {
        void *ctx = (void *)(uintptr_t)(0xA000u + (unsigned)i);
        st = pReg(NULL, 1, (void *)test_etw_notif_rollback, ctx, &handles[i]);
        CHECK(st == ST_OK_ && handles[i] != 0, "bulk EtwNotificationRegister #%d st=%#lx", i, (unsigned long)st);
    }
    for (int i = 0; i < 48; i++) {
        void *ctx_out = NULL;
        st = pUnreg(handles[i], &ctx_out);
        CHECK(st == ST_OK_ && ctx_out == (void *)(uintptr_t)(0xA000u + (unsigned)i),
              "bulk EtwNotificationUnregister #%d st=%#lx ctx=%p", i, (unsigned long)st, ctx_out);
        st = pUnreg(handles[i], NULL);
        CHECK(st == ST_INVALID_HANDLE_, "double EtwNotificationUnregister #%d st=%#lx", i, (unsigned long)st);
    }

    /* Concurrent RO/RW TOCTOU race: must never fault, every success unregisters cleanly */
    struct flip_ctx fc = { page, PAGE_READONLY, PAGE_READWRITE, 0 };
    HANDLE thr = CreateThread(NULL, 0, page_flipper, &fc, 0, NULL);
    CHECK(thr != NULL, "CreateThread page_flipper");
    int ok_cnt = 0, av_cnt = 0;
    for (int i = 0; i < 400; i++) {
        ULONG64 *slot = (ULONG64 *)page;
        void *tag = (void *)(uintptr_t)(0x5500u + (unsigned)i);
        st = pReg(NULL, 1, (void *)test_etw_notif_rollback, tag, slot);
        if (st == ST_OK_) {
            ok_cnt++;
            /* Read back handle safely once flipper stops? Stop or just read under RW after brief retry */
            ULONG64 h = 0;
            /* Unregister on a separate safe slot not racing with VirtualProtect?
             * Since flipper only flips RO<->RW (both readable!), *slot is always readable! */
            h = *(volatile ULONG64 *)slot;
            void *got = NULL;
            NTSTATUS_ ust = pUnreg(h, &got);
            CHECK(ust == ST_OK_ && got == tag, "race unregister #%d ust=%#lx got=%p want=%p", i, (unsigned long)ust, got, tag);
        } else if (st == ST_ACCESS_VIOLATION_) {
            av_cnt++;
        } else {
            CHECK(0, "unexpected EtwNotificationRegister race st=%#lx", (unsigned long)st);
        }
    }
    InterlockedExchange(&fc.stop, 1);
    if (thr) {
        WaitForSingleObject(thr, 5000);
        CloseHandle(thr);
    }
    CHECK(ok_cnt + av_cnt == 400, "etw race total=%d (ok=%d av=%d)", ok_cnt + av_cnt, ok_cnt, av_cnt);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- 3. H36-UNIFY-01: safe_copy_cstr TOCTOU safety ---- */

static void test_safe_copy_cstr_toctou(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef void (WINAPI *pVerStop_t)(ULONG_PTR, const char *, ULONG_PTR, const char *,
                                      ULONG_PTR, const char *, ULONG_PTR, const char *,
                                      ULONG_PTR, const char *);
    pVerStop_t pVerStop = (pVerStop_t)(void *)GetProcAddress(nt, "RtlApplicationVerifierStop");
    CHECK(pVerStop != NULL, "resolve RtlApplicationVerifierStop");
    if (!pVerStop) return;

    char *page = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc str page");
    if (!page) return;
    strcpy(page, "verifier-stop-test-message");

    /* Static NULL and PAGE_NOACCESS pointers */
    pVerStop(0x100, NULL, 1, NULL, 2, NULL, 3, NULL, 4, NULL);
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_NOACCESS, &old);
    pVerStop(0x101, page, 1, page, 2, page, 3, page, 4, page);
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);

    /* Concurrent PAGE_NOACCESS <-> PAGE_READWRITE toggling */
    struct flip_ctx fc = { page, PAGE_NOACCESS, PAGE_READWRITE, 0 };
    HANDLE thr = CreateThread(NULL, 0, page_flipper, &fc, 0, NULL);
    for (int i = 0; i < 300; i++) {
        pVerStop(0x102 + (ULONG_PTR)i, page, 1, "p1", 2, page, 3, "p3", 4, page);
    }
    InterlockedExchange(&fc.stop, 1);
    if (thr) {
        WaitForSingleObject(thr, 5000);
        CloseHandle(thr);
    }
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- 4. H35-SC-03: Job Object lines & term_kill hash containers ---- */

static void test_job_scaling_and_lifelines(const WCHAR *self_path)
{
    enum { NCHILD = 12 };
    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --sleep", self_path);

    /* Part A: TerminateJobObject with IOCP — verify term_kill suppresses EXIT_PROCESS and delivers ACTIVE_PROCESS_ZERO */
    HANDLE job = CreateJobObjectW(NULL, NULL);
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(job && iocp, "CreateJobObjectW/CreateIoCompletionPort");
    if (!job || !iocp) { if (job) CloseHandle(job); if (iocp) CloseHandle(iocp); return; }

    JOBOBJECT_ASSOCIATE_COMPLETION_PORT assoc = { (void *)(uintptr_t)0xCAFEu, iocp };
    CHECK(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &assoc, sizeof assoc),
          "associate IOCP gle=%lu", (unsigned long)GetLastError());

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION eli;
    memset(&eli, 0, sizeof eli);
    eli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &eli, sizeof eli),
          "set KILL_ON_JOB_CLOSE gle=%lu", (unsigned long)GetLastError());

    PROCESS_INFORMATION pis[NCHILD];
    memset(pis, 0, sizeof pis);
    int spawned = 0;
    for (int i = 0; i < NCHILD; i++) {
        STARTUPINFOW si;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pis[i])) {
            CHECK(AssignProcessToJobObject(job, pis[i].hProcess), "AssignProcess #%d gle=%lu", i, (unsigned long)GetLastError());
            spawned++;
        }
    }
    CHECK(spawned == NCHILD, "spawned %d/%d children for TerminateJobObject", spawned, NCHILD);

    /* Toggle KILL_ON_JOB_CLOSE off then back on to exercise j->lines map iteration & flags_set */
    eli.BasicLimitInformation.LimitFlags = 0;
    CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &eli, sizeof eli), "clear KILL_ON_JOB_CLOSE");
    eli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &eli, sizeof eli), "restore KILL_ON_JOB_CLOSE");

    CHECK(TerminateJobObject(job, 42), "TerminateJobObject gle=%lu", (unsigned long)GetLastError());
    for (int i = 0; i < spawned; i++) {
        DWORD w = WaitForSingleObject(pis[i].hProcess, 10000);
        DWORD code = 0;
        GetExitCodeProcess(pis[i].hProcess, &code);
        CHECK(w == WAIT_OBJECT_0 && code == 42, "child #%d wait=%#lx code=%lu", i, (unsigned long)w, (unsigned long)code);
        CloseHandle(pis[i].hThread);
        CloseHandle(pis[i].hProcess);
    }

    int saw_zero = 0, bad_exit_msg = 0;
    DWORD msg_id = 0;
    ULONG_PTR key = 0;
    LPOVERLAPPED ov = NULL;
    while (GetQueuedCompletionStatus(iocp, &msg_id, &key, &ov, 500)) {
        if (msg_id == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) saw_zero = 1;
        if (msg_id == JOB_OBJECT_MSG_EXIT_PROCESS || msg_id == JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS) bad_exit_msg++;
    }
    CHECK(saw_zero == 1, "expected JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO");
    CHECK(bad_exit_msg == 0, "TerminateJobObject must not post EXIT_PROCESS (got %d)", bad_exit_msg);
    CloseHandle(job);
    CloseHandle(iocp);

    /* Part B: KILL_ON_JOB_CLOSE via CloseHandle(job) terminates all attached children */
    HANDLE job2 = CreateJobObjectW(NULL, NULL);
    CHECK(job2 != NULL, "CreateJobObjectW #2");
    if (!job2) return;
    eli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    CHECK(SetInformationJobObject(job2, JobObjectExtendedLimitInformation, &eli, sizeof eli), "set KILL_ON_JOB_CLOSE #2");

    PROCESS_INFORMATION pis2[6];
    memset(pis2, 0, sizeof pis2);
    int spawned2 = 0;
    for (int i = 0; i < 6; i++) {
        STARTUPINFOW si;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pis2[i])) {
            CHECK(AssignProcessToJobObject(job2, pis2[i].hProcess), "AssignProcess2 #%d", i);
            spawned2++;
        }
    }
    CHECK(spawned2 == 6, "spawned %d/6 children for KILL_ON_JOB_CLOSE", spawned2);
    CloseHandle(job2);
    for (int i = 0; i < spawned2; i++) {
        DWORD w = WaitForSingleObject(pis2[i].hProcess, 10000);
        CHECK(w == WAIT_OBJECT_0, "KILL_ON_JOB_CLOSE child #%d wait=%#lx", i, (unsigned long)w);
        CloseHandle(pis2[i].hThread);
        CloseHandle(pis2[i].hProcess);
    }
}

/* ---- 5. H35-ABI-07: spawn/job & handle-export preserve CRT errno ---- */

static void test_spawn_keep_errno(const WCHAR *self_path)
{
    WCHAR jname[96], missing_name[96];
    DWORD pid = GetCurrentProcessId();
    swprintf(jname, 96, L"Local\\H36ErrnoJob_%lu", (unsigned long)pid);
    swprintf(missing_name, 96, L"Local\\H36NoSuchJob_%lu", (unsigned long)pid);

    errno = EACCES;
    HANDLE j1 = CreateJobObjectW(NULL, jname);
    CHECK(j1 != NULL, "CreateJobObjectW named gle=%lu", (unsigned long)GetLastError());
    CHECK(errno == EACCES, "CreateJobObjectW clobbered errno=%d (want %d)", errno, EACCES);

    errno = EACCES;
    HANDLE j2 = OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, jname);
    CHECK(j2 != NULL, "OpenJobObjectW hit gle=%lu", (unsigned long)GetLastError());
    CHECK(errno == EACCES, "OpenJobObjectW(hit) clobbered errno=%d (want %d)", errno, EACCES);

    errno = EACCES;
    HANDLE jmiss = OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, missing_name);
    CHECK(jmiss == NULL, "OpenJobObjectW(miss) unexpectedly succeeded");
    CHECK(errno == EACCES, "OpenJobObjectW(miss) clobbered errno=%d (want %d)", errno, EACCES);

    /* Inheritable event triggers tt_object_export_ref -> TT_OBJ_EVENT -> tt_shobj_promote */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE ev = CreateEventW(&sa, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW inheritable");
    if (ev) {
        WCHAR cmd[MAX_PATH + 32];
        swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child", self_path);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        errno = EACCES;
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        int err_after = errno;
        CHECK(ok, "CreateProcessW inheritable event gle=%lu", (unsigned long)GetLastError());
        CHECK(err_after == EACCES, "CreateProcessW(export event) clobbered errno=%d (want %d)", err_after, EACCES);
        if (ok) {
            WaitForSingleObject(pi.hProcess, 10000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(ev);
    }

    if (j2) {
        errno = EACCES;
        CloseHandle(j2);
        CHECK(errno == EACCES, "CloseHandle(j2) clobbered errno=%d (want %d)", errno, EACCES);
    }
    if (j1) {
        errno = EACCES;
        CloseHandle(j1);
        CHECK(errno == EACCES, "CloseHandle(j1) clobbered errno=%d (want %d)", errno, EACCES);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child") == 0)
        return 0;
    if (argc > 1 && strcmp(argv[1], "--sleep") == 0) {
        Sleep(30000);
        return 0;
    }

    WCHAR self_path[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_path, MAX_PATH);

    test_alpc_cl_rights();
    test_etw_notif_rollback();
    test_safe_copy_cstr_toctou();
    test_job_scaling_and_lifelines(self_path);
    test_spawn_keep_errno(self_path);

    if (g_fail) {
        fprintf(stderr, "TEST_H36_P1_SPAWN_TRACE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H36_P1_SPAWN_TRACE_1440 OK\n");
    return 0;
}
