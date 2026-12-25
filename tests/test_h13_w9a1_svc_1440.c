/*
 * Regression test for Hunt-13 Wave 9A-1 (Services, DbgHelp, SetupAPI-INF, WinTrust-Cat, PDH & CfgMgr32):
 *   H13D-2:  services.cpp deliver() TEB-safe tt_heap_alloc/tt_heap_free on svc_watch_thread
 *   H13D-3:  services.cpp SetServiceObjectSecurity/StartService/CreateService/OpenSCManager/OpenService/
 *            ChangeServiceConfig/StartServiceCtrlDispatcher guest pointer probes + SD/argc caps
 *   H13D-4:  services.cpp StartServiceCtrlDispatcher SEH unwind FD/socket cleanup + AppCall
 *   H13D-5:  dbghelp.cpp MiniDumpWriteDump StackBase read after SuspendThread with fault-safe peek
 *   H13D-6:  dbghelp.cpp i386 StackWalk restores thread_local g_sw32_rd/g_sw32_gmb on SEH unwind
 *   H13D-8:  setupapi_inf.cpp SetupIterateCabinetW/A closes host fd & out HANDLE on SEH unwind
 *   H13D-12: dbghelp.cpp FindDebugInfoFileExW closes opened HANDLE on SEH unwind
 *   H13D-13: dbghelp.cpp ImageDirectoryEntryToDataEx probes *size and *found
 *   H13D-14: wintrust_cat.cpp CryptCATOpen probes and snapshots pwszFileName
 *   H13D-15: setupapi_inf.cpp probes in Setup*OsComponent, SetupGetIntField, SetupGetMultiSzFieldW/A,
 *            SetupGetBinaryField, SetupGetStringFieldW/A
 *   H13D-18: services/setupapi_inf/pdh/cfgmgr32_ext nothrow allocation paths sanity
 */
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE014409Au

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int count_open_fds(void)
{
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\fd\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int n = 0;
    do {
        if (fd.cFileName[0] != '.') n++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

static size_t make_cab(BYTE *out, const char *const *names, const char *const *datas, int n)
{
    size_t hdr = 36, fold = 8, files = 0, total = 0;
    for (int i = 0; i < n; i++) { files += 16 + strlen(names[i]) + 1; total += strlen(datas[i]); }
    size_t data_off = hdr + fold + files, size = data_off + 8 + total;
    memset(out, 0, size);
    BYTE *p = out;
    memcpy(p, "MSCF", 4);
    *(DWORD *)(p + 8) = (DWORD)size;
    *(DWORD *)(p + 16) = (DWORD)(hdr + fold);
    p[24] = 3; p[25] = 1;
    *(WORD *)(p + 26) = 1; *(WORD *)(p + 28) = (WORD)n; *(WORD *)(p + 32) = 0x1234;
    p += hdr;
    *(DWORD *)p = (DWORD)data_off; *(WORD *)(p + 4) = 1; *(WORD *)(p + 6) = 0;
    p += fold;
    DWORD off = 0;
    for (int i = 0; i < n; i++) {
        *(DWORD *)p = (DWORD)strlen(datas[i]); *(DWORD *)(p + 4) = off;
        *(WORD *)(p + 10) = 0x5A21; *(WORD *)(p + 12) = 0x6000; *(WORD *)(p + 14) = 0x20;
        strcpy((char *)p + 16, names[i]);
        off += (DWORD)strlen(datas[i]);
        p += 16 + strlen(names[i]) + 1;
    }
    *(WORD *)(p + 4) = (WORD)total; *(WORD *)(p + 6) = (WORD)total;
    p += 8;
    for (int i = 0; i < n; i++) { memcpy(p, datas[i], strlen(datas[i])); p += strlen(datas[i]); }
    return size;
}

static void write_file_bytes(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, data, len, &w, NULL);
        CloseHandle(h);
    }
}

static __attribute__((noinline)) void clobber_stack(void)
{
    volatile BYTE junk[8192];
    for (size_t i = 0; i < sizeof(junk); i++) junk[i] = 0xA5;
}

static void *g_lj_buf[5];

/* ================================================================== H13D-4 child service mode */
static HANDLE g_svc_stop_ev = NULL;
static HANDLE g_svc_exited_ev = NULL;
static SERVICE_STATUS_HANDLE g_svc_ssh = NULL;

static DWORD WINAPI sehsvc_handler_ex(DWORD ctrl, DWORD ev_type, LPVOID ev_data, LPVOID ctx)
{
    (void)ev_type; (void)ev_data; (void)ctx;
    if (ctrl == 128) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (ctrl == 129) {
        __builtin_longjmp(g_lj_buf, 1);
    }
    if (ctrl == SERVICE_CONTROL_STOP) {
        SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_STOPPED, 0, 0, 0, 0, 0 };
        SetServiceStatus(g_svc_ssh, &st);
        SetEvent(g_svc_stop_ev);
        return NO_ERROR;
    }
    return NO_ERROR;
}

static VOID WINAPI sehsvc_main(DWORD argc, LPWSTR *argv)
{
    (void)argc; (void)argv;
    g_svc_ssh = RegisterServiceCtrlHandlerExW(L"", sehsvc_handler_ex, NULL);
    SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING, SERVICE_ACCEPT_STOP, 0, 0, 0, 0 };
    if (g_svc_ssh) SetServiceStatus(g_svc_ssh, &st);
    WaitForSingleObject(g_svc_stop_ev, 5000);
    SetEvent(g_svc_exited_ev);
}

struct disp_arg {
    SERVICE_TABLE_ENTRYW *table;
    BOOL ret;
};
static void call_dispatcher_fn(void *p)
{
    struct disp_arg *a = (struct disp_arg *)p;
    a->ret = StartServiceCtrlDispatcherW(a->table);
}

static int run_sehsvc_child(const char *res_path)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_svc_stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_svc_exited_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* H13D-3: dispatcher probes unmapped table cleanly */
    BOOL bad_tbl_ok = StartServiceCtrlDispatcherW((const SERVICE_TABLE_ENTRYW *)noaccess);

    int fds_before = count_open_fds();
    SERVICE_TABLE_ENTRYW table[] = { { (LPWSTR)L"", sehsvc_main }, { NULL, NULL } };
    struct disp_arg da = { table, FALSE };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_dispatcher_fn, &da, &sn);
    SetEvent(g_svc_stop_ev);
    WaitForSingleObject(g_svc_exited_ev, 3000);
    int fds_after = count_open_fds();

    /* Warmup / verify no leaked listen socket or eventfd or accepted socket (exact match or <= +0) */
    char msg[256];
    int ok = (!bad_tbl_ok && caught == 1 && sn.code == TEST_SEH_CODE &&
              fds_before > 0 && fds_after > 0 && fds_after <= fds_before);
    snprintf(msg, sizeof(msg), "%s bad_tbl=%d caught=%d code=%08lx fds=%d->%d\n",
             ok ? "OK" : "FAIL", (int)bad_tbl_ok, caught, (unsigned long)sn.code, fds_before, fds_after);
    HANDLE hf = CreateFileA(res_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, msg, (DWORD)strlen(msg), &w, NULL);
        FlushFileBuffers(hf);
        CloseHandle(hf);
    }
    CloseHandle(g_svc_stop_ev);
    CloseHandle(g_svc_exited_ev);
    VirtualFree(noaccess, 0, MEM_RELEASE);
    return ok ? 0 : 1;
}

static volatile LONG g_noop_find_hits = 0;
static BOOL WINAPI noop_find_dbg_cb(HANDLE h, const WCHAR *path, void *ctx)
{
    (void)h; (void)path; (void)ctx;
    InterlockedIncrement(&g_noop_find_hits);
    return FALSE;
}

static __attribute__((noinline)) BYTE run_dispatcher_longjmp_child(SERVICE_TABLE_ENTRYW *table)
{
    volatile BYTE pad[4096];
    pad[0] = (BYTE)StartServiceCtrlDispatcherW(table);
    return pad[0];
}

static __attribute__((noinline)) int do_dispatcher_longjmp(SERVICE_TABLE_ENTRYW *table)
{
    if (__builtin_setjmp(g_lj_buf) == 0) {
        run_dispatcher_longjmp_child(table);
        return 0;
    }
    return 1;
}

static int run_ljmpsvc_child(const char *res_path)
{
    g_svc_stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_svc_exited_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* Load dbghelp + warm up dummy file so FindDebugInfoFileExW triggers tt_undo_grow without adding new DLL FDs */
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    typedef BOOL (WINAPI *pfn_fdcb)(HANDLE, const WCHAR *, void *);
    typedef HANDLE (WINAPI *pfn_fdi)(const WCHAR *, const WCHAR *, WCHAR *, pfn_fdcb, void *);
    pfn_fdi fnFind = dh ? (pfn_fdi)GetProcAddress(dh, "FindDebugInfoFileExW") : NULL;
    WCHAR tmp_dir[MAX_PATH], dummy_path[MAX_PATH], dummy_name[64], out_p[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    size_t tl = wcslen(tmp_dir);
    while (tl > 0 && (tmp_dir[tl - 1] == L'\\' || tmp_dir[tl - 1] == L'/')) tmp_dir[--tl] = 0;
    swprintf(dummy_name, 64, L"h13_lj_%lu.dbg", (unsigned long)GetCurrentProcessId());
    swprintf(dummy_path, MAX_PATH, L"%ls\\%ls", tmp_dir, dummy_name);
    write_file_bytes(dummy_path, "LJ", 2);
    g_noop_find_hits = 0;
    if (fnFind) fnFind(dummy_name, tmp_dir, out_p, noop_find_dbg_cb, NULL);

    int fds_before = count_open_fds();
    SERVICE_TABLE_ENTRYW table[] = { { (LPWSTR)L"", sehsvc_main }, { NULL, NULL } };
    int jumped = do_dispatcher_longjmp(table);
    clobber_stack();
    /* Trigger tt_undo_grow at an outer frame so delayed disp_undo + c_undo execute after stack clobber */
    if (fnFind) fnFind(dummy_name, tmp_dir, out_p, noop_find_dbg_cb, NULL);
    SetEvent(g_svc_stop_ev);
    WaitForSingleObject(g_svc_exited_ev, 3000);
    int fds_after = count_open_fds();
    DeleteFileW(dummy_path);

    char msg[256];
    int ok = (jumped == 1 && g_noop_find_hits == 2 && fds_before > 0 && fds_after > 0 && fds_after <= fds_before);
    snprintf(msg, sizeof(msg), "%s jumped=%d hits=%ld fds=%d->%d\n",
             ok ? "OK" : "FAIL", jumped, (long)g_noop_find_hits, fds_before, fds_after);
    HANDLE hf = CreateFileA(res_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, msg, (DWORD)strlen(msg), &w, NULL);
        FlushFileBuffers(hf);
        CloseHandle(hf);
    }
    CloseHandle(g_svc_stop_ev);
    CloseHandle(g_svc_exited_ev);
    return ok ? 0 : 1;
}

/* ================================================================== H13D-2 NotifyServiceStatusChange */
typedef DWORD (WINAPI *pfn_NotifyServiceStatusChangeW)(SC_HANDLE, DWORD, void *);
struct svc_notify_2w {
    DWORD dwVersion;
    void (WINAPI *pfnNotifyCallback)(void *);
    void *pContext;
    DWORD dwNotificationStatus;
    SERVICE_STATUS_PROCESS ServiceStatus;
    DWORD dwNotificationTriggered;
    LPWSTR pszServiceNames;
};

static volatile LONG g_notify_fired = 0;
static volatile LONG g_notify_freed_ok = 0;
static void WINAPI live_notify_cb(void *p)
{
    struct svc_notify_2w *n = (struct svc_notify_2w *)p;
    if (n && (n->dwNotificationTriggered & 0x80u) && n->pszServiceNames) {
        if (LocalFree(n->pszServiceNames) == NULL)
            InterlockedExchange(&g_notify_freed_ok, 1);
        n->pszServiceNames = NULL;
    }
    InterlockedIncrement(&g_notify_fired);
}

static void WINAPI dead_notify_cb(void *p) { (void)p; }

struct dead_watch_arg {
    SC_HANDLE scm;
    pfn_NotifyServiceStatusChangeW fn;
    struct svc_notify_2w sn;
    HANDLE reg_ev;
};
static DWORD WINAPI dead_watch_thread(void *p)
{
    struct dead_watch_arg *a = (struct dead_watch_arg *)p;
    memset(&a->sn, 0, sizeof(a->sn));
    a->sn.dwVersion = 2;
    a->sn.pfnNotifyCallback = dead_notify_cb;
    a->fn(a->scm, 0x80u /* SERVICE_NOTIFY_CREATED */, &a->sn);
    SetEvent(a->reg_ev);
    return 0; /* exit immediately so watcher hits failed tt_queue_apc / finished thread */
}

static void test_services(void *noaccess, void *ro_page, const WCHAR *tmp_dir)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (!scm) return;

    /* H13D-3: OpenSCManager / OpenService unprobed pointers */
    CHECK(OpenSCManagerW((LPCWSTR)noaccess, NULL, SC_MANAGER_CONNECT) == NULL, "OpenSCManagerW bad machine");
    CHECK(OpenSCManagerW(NULL, (LPCWSTR)noaccess, SC_MANAGER_CONNECT) == NULL, "OpenSCManagerW bad db");
    CHECK(OpenSCManagerA((LPCSTR)noaccess, NULL, SC_MANAGER_CONNECT) == NULL, "OpenSCManagerA bad machine");
    CHECK(OpenSCManagerA(NULL, (LPCSTR)noaccess, SC_MANAGER_CONNECT) == NULL, "OpenSCManagerA bad db");
    CHECK(OpenServiceW(scm, (LPCWSTR)noaccess, SERVICE_QUERY_STATUS) == NULL, "OpenServiceW bad name");
    CHECK(OpenServiceA(scm, (LPCSTR)noaccess, SERVICE_QUERY_STATUS) == NULL, "OpenServiceA bad name");

    /* H13D-3: CreateService unprobed tag & strings */
    CHECK(CreateServiceW(scm, L"h13_bad_tag_w", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                         SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\nope.exe",
                         NULL, (DWORD *)ro_page, NULL, NULL, NULL) == NULL, "CreateServiceW RO tag");
    CHECK(CreateServiceA(scm, "h13_bad_tag_a", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                         SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, "C:\\nope.exe",
                         NULL, (DWORD *)ro_page, NULL, NULL, NULL) == NULL, "CreateServiceA RO tag");
    CHECK(CreateServiceW(scm, (LPCWSTR)noaccess, NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                         SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\nope.exe",
                         NULL, NULL, NULL, NULL, NULL) == NULL, "CreateServiceW bad name");
    CHECK(CreateServiceW(scm, L"h13_bad_dep", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                         SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\nope.exe",
                         NULL, NULL, NULL, (LPCWSTR)noaccess, NULL) == NULL, "CreateServiceW bad dep");
    CHECK(CreateServiceA(scm, "h13_bad_dep_a", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                         SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, "C:\\nope.exe",
                         NULL, NULL, NULL, (LPCSTR)noaccess, NULL) == NULL, "CreateServiceA bad dep");

    /* H13D-3: SetServiceObjectSecurity unprobed sd & forged huge-length self-relative SD */
    CHECK(!SetServiceObjectSecurity(scm, DACL_SECURITY_INFORMATION, noaccess), "SetServiceObjectSecurity unmapped sd");
    {
        BYTE forged[32];
        memset(forged, 0, sizeof(forged));
        forged[0] = 1; /* Revision */
        *(WORD *)(forged + 2) = 0x8004; /* SE_SELF_RELATIVE | SE_DACL_PRESENT */
        *(DWORD *)(forged + 4) = 0x40000000u; /* forged huge Owner offset */
        CHECK(!SetServiceObjectSecurity(scm, DACL_SECURITY_INFORMATION, forged),
              "SetServiceObjectSecurity forged huge-offset SD");
    }

    /* H13D-3: StartServiceW/A & ChangeServiceConfigW/A probes + argc cap */
    WCHAR svc_name[64];
    swprintf(svc_name, 64, L"h13_w9a1_probe_%lu", (unsigned long)GetCurrentProcessId());
    SC_HANDLE svc = CreateServiceW(scm, svc_name, svc_name, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                   SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\nonexistent_h13.exe",
                                   NULL, NULL, NULL, NULL, NULL);
    CHECK(svc != NULL, "CreateServiceW temp probe service");
    if (svc) {
        CHECK(!StartServiceW(svc, 0xFFFFFFFFu, (LPCWSTR *)noaccess), "StartServiceW huge argc + bad argv");
        CHECK(!StartServiceA(svc, 0xFFFFFFFFu, (LPCSTR *)noaccess), "StartServiceA huge argc + bad argv");
        CHECK(!StartServiceW(svc, 1, (LPCWSTR *)noaccess), "StartServiceW bad argv");
        CHECK(!StartServiceA(svc, 1, (LPCSTR *)noaccess), "StartServiceA bad argv");
        {
            const WCHAR *bad_elem[1] = { (const WCHAR *)noaccess };
            CHECK(!StartServiceW(svc, 1, bad_elem), "StartServiceW bad argv[0]");
            const char *bad_elema[1] = { (const char *)noaccess };
            CHECK(!StartServiceA(svc, 1, bad_elema), "StartServiceA bad argv[0]");
        }
        CHECK(!ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                                    NULL, NULL, (DWORD *)ro_page, NULL, NULL, NULL, NULL),
              "ChangeServiceConfigW RO tag");
        CHECK(!ChangeServiceConfigA(svc, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                                    NULL, NULL, (DWORD *)ro_page, NULL, NULL, NULL, NULL),
              "ChangeServiceConfigA RO tag");
        CHECK(!ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                                    (LPCWSTR)noaccess, NULL, NULL, NULL, NULL, NULL, NULL),
              "ChangeServiceConfigW bad binary");
        /* Valid self-relative & absolute SetServiceObjectSecurity round-trip (x64 & non-LAA i386) */
        {
            SECURITY_DESCRIPTOR abs_sd;
            CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION) &&
                  SetSecurityDescriptorDacl(&abs_sd, TRUE, NULL, FALSE), "init abs SD");
            CHECK(SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, &abs_sd),
                  "SetServiceObjectSecurity valid absolute SD");
            BYTE qbuf[256];
            DWORD qneed = 0;
            CHECK(QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, qbuf, sizeof(qbuf), &qneed) && qneed >= 20,
                  "QueryServiceObjectSecurity after absolute SD");
            BYTE sr_buf[256];
            DWORD sr_len = sizeof(sr_buf);
            CHECK(MakeSelfRelativeSD(&abs_sd, sr_buf, &sr_len), "MakeSelfRelativeSD");
            CHECK(SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sr_buf),
                  "SetServiceObjectSecurity valid self-relative SD");
            qneed = 0;
            CHECK(QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, qbuf, sizeof(qbuf), &qneed) && qneed >= 20,
                  "QueryServiceObjectSecurity after self-relative SD");
        }
        DeleteService(svc);
        CloseServiceHandle(svc);
    }

    /* H13D-2: NotifyServiceStatusChangeW deliver() on TEB-less svc_watch_thread */
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    pfn_NotifyServiceStatusChangeW fnNotify = adv ? (pfn_NotifyServiceStatusChangeW)GetProcAddress(adv, "NotifyServiceStatusChangeW") : NULL;
    CHECK(fnNotify != NULL, "GetProcAddress NotifyServiceStatusChangeW");
    if (fnNotify) {
        /* 1) Dead watcher thread + live watcher thread both watching SERVICE_NOTIFY_CREATED */
        SC_HANDLE scm2 = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
        if (scm2) {
            struct dead_watch_arg dwa;
            dwa.scm = scm2;
            dwa.fn = fnNotify;
            dwa.reg_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE ht = CreateThread(NULL, 0, dead_watch_thread, &dwa, 0, NULL);
            if (ht) {
                WaitForSingleObject(dwa.reg_ev, 2000);
                WaitForSingleObject(ht, 2000);
                CloseHandle(ht);
            }
            CloseHandle(dwa.reg_ev);
        }
        struct svc_notify_2w live_sn;
        memset(&live_sn, 0, sizeof(live_sn));
        live_sn.dwVersion = 2;
        live_sn.pfnNotifyCallback = live_notify_cb;
        g_notify_fired = 0;
        g_notify_freed_ok = 0;
        DWORD nrc = fnNotify(scm, 0x80u /* SERVICE_NOTIFY_CREATED */, &live_sn);
        CHECK(nrc == 0, "NotifyServiceStatusChangeW live register rc=%lu", (unsigned long)nrc);

        WCHAR nsvc_name[64];
        swprintf(nsvc_name, 64, L"h13_w9a1_ntf_%lu", (unsigned long)GetCurrentProcessId());
        SC_HANDLE ns = CreateServiceW(scm, nsvc_name, nsvc_name, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                      SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\nope_ntf.exe",
                                      NULL, NULL, NULL, NULL, NULL);
        CHECK(ns != NULL, "CreateServiceW notify trigger");
        DWORD deadline = GetTickCount() + 3000;
        while (!g_notify_fired && GetTickCount() < deadline) SleepEx(200, TRUE);
        CHECK(g_notify_fired > 0, "NotifyServiceStatusChangeW callback fired");
        CHECK(g_notify_freed_ok == 1, "NotifyServiceStatusChangeW pszServiceNames freed cleanly via LocalFree");
        if (ns) { DeleteService(ns); CloseServiceHandle(ns); }
        if (scm2) CloseServiceHandle(scm2);
    }

    /* H13D-4: StartServiceCtrlDispatcher SEH unwind FD/socket cleanup */
    {
        WCHAR self_exe[MAX_PATH], cmd[MAX_PATH * 2], sname[64];
        char res_path[MAX_PATH];
        GetModuleFileNameW(NULL, self_exe, MAX_PATH);
        char tmp_a[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, tmp_dir, -1, tmp_a, MAX_PATH, NULL, NULL);
        snprintf(res_path, sizeof(res_path), "%s\\h13_sehsvc_%lu.txt", tmp_a, (unsigned long)GetCurrentProcessId());
        DeleteFileA(res_path);
        WCHAR res_w[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, res_path, -1, res_w, MAX_PATH);
        swprintf(cmd, MAX_PATH * 2, L"\"%ls\" sehsvc \"%ls\"", self_exe, res_w);
        swprintf(sname, 64, L"h13_w9a1_seh_%lu", (unsigned long)GetCurrentProcessId());
        SC_HANDLE sh = CreateServiceW(scm, sname, sname, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                      SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd,
                                      NULL, NULL, NULL, NULL, NULL);
        CHECK(sh != NULL, "CreateServiceW sehsvc");
        if (sh) {
            BOOL started = StartServiceW(sh, 0, NULL);
            CHECK(started, "StartServiceW sehsvc");
            if (started) {
                SERVICE_STATUS_PROCESS ssp;
                DWORD need = 0;
                DWORD dl = GetTickCount() + 3000;
                memset(&ssp, 0, sizeof(ssp));
                while (GetTickCount() < dl) {
                    if (QueryServiceStatusEx(sh, SC_STATUS_PROCESS_INFO, (BYTE *)&ssp, sizeof(ssp), &need) &&
                        ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId)
                        break;
                    Sleep(15);
                }
                CHECK(ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0,
                      "sehsvc reached SERVICE_RUNNING (state=%lu pid=%lu)",
                      (unsigned long)ssp.dwCurrentState, (unsigned long)ssp.dwProcessId);
                HANDLE hproc = ssp.dwProcessId ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION, FALSE, ssp.dwProcessId) : NULL;
                SERVICE_STATUS cst;
                ControlService(sh, 128, &cst); /* triggers SEH inside HandlerEx */
                if (hproc) {
                    DWORD wr = WaitForSingleObject(hproc, 4000);
                    DWORD ec = 99;
                    GetExitCodeProcess(hproc, &ec);
                    CHECK(wr == WAIT_OBJECT_0 && ec == 0, "sehsvc exited cleanly (wr=%lu ec=%lu)",
                          (unsigned long)wr, (unsigned long)ec);
                    CloseHandle(hproc);
                }
                HANDLE hf = CreateFileA(res_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                char rbuf[256] = { 0 };
                DWORD rd = 0;
                if (hf != INVALID_HANDLE_VALUE) {
                    ReadFile(hf, rbuf, sizeof(rbuf) - 1, &rd, NULL);
                    CloseHandle(hf);
                }
                CHECK(strncmp(rbuf, "OK ", 3) == 0, "H13D-4 sehsvc result: %s", rbuf[0] ? rbuf : "<missing>");
            }
            DeleteService(sh);
            CloseServiceHandle(sh);
        }
        DeleteFileA(res_path);
    }

    /* H13D-4 R1 #2: StartServiceCtrlDispatcher non-SEH longjmp + stack clobber cleanup */
    {
        WCHAR self_exe[MAX_PATH], cmd[MAX_PATH * 2], sname[64];
        char res_path[MAX_PATH];
        GetModuleFileNameW(NULL, self_exe, MAX_PATH);
        char tmp_a[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, tmp_dir, -1, tmp_a, MAX_PATH, NULL, NULL);
        snprintf(res_path, sizeof(res_path), "%s\\h13_ljmpsvc_%lu.txt", tmp_a, (unsigned long)GetCurrentProcessId());
        DeleteFileA(res_path);
        WCHAR res_w[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, res_path, -1, res_w, MAX_PATH);
        swprintf(cmd, MAX_PATH * 2, L"\"%ls\" ljmpsvc \"%ls\"", self_exe, res_w);
        swprintf(sname, 64, L"h13_w9a1_lj_%lu", (unsigned long)GetCurrentProcessId());
        SC_HANDLE sh = CreateServiceW(scm, sname, sname, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                      SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd,
                                      NULL, NULL, NULL, NULL, NULL);
        CHECK(sh != NULL, "CreateServiceW ljmpsvc");
        if (sh) {
            BOOL started = StartServiceW(sh, 0, NULL);
            CHECK(started, "StartServiceW ljmpsvc");
            if (started) {
                SERVICE_STATUS_PROCESS ssp;
                DWORD need = 0;
                DWORD dl = GetTickCount() + 3000;
                memset(&ssp, 0, sizeof(ssp));
                while (GetTickCount() < dl) {
                    if (QueryServiceStatusEx(sh, SC_STATUS_PROCESS_INFO, (BYTE *)&ssp, sizeof(ssp), &need) &&
                        ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId)
                        break;
                    Sleep(15);
                }
                CHECK(ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0,
                      "ljmpsvc reached SERVICE_RUNNING");
                HANDLE hproc = ssp.dwProcessId ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION, FALSE, ssp.dwProcessId) : NULL;
                SERVICE_STATUS cst;
                ControlService(sh, 129, &cst); /* triggers __builtin_longjmp inside HandlerEx */
                if (hproc) {
                    DWORD wr = WaitForSingleObject(hproc, 4000);
                    DWORD ec = 99;
                    GetExitCodeProcess(hproc, &ec);
                    CHECK(wr == WAIT_OBJECT_0 && ec == 0, "ljmpsvc exited cleanly (wr=%lu ec=%lu)",
                          (unsigned long)wr, (unsigned long)ec);
                    CloseHandle(hproc);
                }
                HANDLE hf = CreateFileA(res_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                char rbuf[256] = { 0 };
                DWORD rd = 0;
                if (hf != INVALID_HANDLE_VALUE) {
                    ReadFile(hf, rbuf, sizeof(rbuf) - 1, &rd, NULL);
                    CloseHandle(hf);
                }
                CHECK(strncmp(rbuf, "OK ", 3) == 0, "H13D-4 ljmpsvc result: %s", rbuf[0] ? rbuf : "<missing>");
            }
            DeleteService(sh);
            CloseServiceHandle(sh);
        }
        DeleteFileA(res_path);
    }

    CloseServiceHandle(scm);
}

/* ================================================================== H13D-5, H13D-6, H13D-12, H13D-13 DbgHelp */
typedef BOOL (WINAPI *pfn_MiniDumpWriteDump)(HANDLE, DWORD, HANDLE, DWORD, void *, void *, void *);
typedef void *(WINAPI *pfn_ImageDirectoryEntryToDataEx)(void *, BOOLEAN, USHORT, ULONG *, PIMAGE_SECTION_HEADER *);
typedef BOOL (WINAPI *pfn_FindDbgCbW)(HANDLE, const WCHAR *, void *);
typedef HANDLE (WINAPI *pfn_FindDebugInfoFileExW)(const WCHAR *, const WCHAR *, WCHAR *, pfn_FindDbgCbW, void *);

static volatile LONG g_md_stop = 0;
static DWORD WINAPI short_lived_thread(void *p) { (void)p; return 0; }
static DWORD WINAPI thread_churn_worker(void *p)
{
    (void)p;
    while (!InterlockedCompareExchange(&g_md_stop, 0, 0)) {
        HANDLE h = CreateThread(NULL, 65536, short_lived_thread, NULL, 0, NULL);
        if (h) {
            WaitForSingleObject(h, 500);
            CloseHandle(h);
        }
    }
    return 0;
}

static BOOL WINAPI find_dbg_throw_cb(HANDLE h, const WCHAR *path, void *ctx)
{
    (void)h; (void)path; (void)ctx;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return FALSE;
}
struct find_dbg_arg {
    pfn_FindDebugInfoFileExW fn;
    const WCHAR *name;
    const WCHAR *dir;
    WCHAR out[MAX_PATH];
};
static void call_find_dbg_fn(void *p)
{
    struct find_dbg_arg *a = (struct find_dbg_arg *)p;
    a->fn(a->name, a->dir, a->out, find_dbg_throw_cb, NULL);
}

#ifndef _WIN64
typedef struct { DWORD Offset; WORD Segment; DWORD Mode; } ADDR32_;
typedef struct {
    DWORD Thread, ThCallbackStack, NextCallback, FramePointer, KiCallUserMode, KeUserCallbackDispatcher,
          SystemRangeStart, ThCallbackBStore, KiUserExceptionDispatcher, StackBase, StackLimit, Reserved[5];
} KDHELP32_;
typedef struct {
    ADDR32_ AddrPC, AddrReturn, AddrFrame, AddrStack;
    void *FuncTableEntry; DWORD Params[4]; BOOL Far, Virtual; DWORD Reserved[3];
    KDHELP32_ KdHelp; ADDR32_ AddrBStore;
} SF32_;
typedef BOOL (WINAPI *pfn_StackWalk)(DWORD, HANDLE, HANDLE, SF32_ *, void *, void *, void *, void *, void *);

static pfn_StackWalk g_fnStackWalk = NULL;
static volatile LONG g_inner_rd_calls = 0;
static volatile LONG g_outer_rd_calls = 0;
static DWORD g_sw_fake_stack[16];
static const DWORD g_sw_fake_base = 0x50002000u;

static BOOL WINAPI inner_throwing_rd32(HANDLE proc, DWORD addr, void *buf, DWORD sz, DWORD *got)
{
    (void)proc; (void)addr; (void)buf; (void)sz; (void)got;
    InterlockedIncrement(&g_inner_rd_calls);
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return FALSE;
}

static void call_inner_stackwalk(void *p)
{
    (void)p;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.Eip = 0x40100000u;
    ctx.Esp = g_sw_fake_base;
    ctx.Ebp = g_sw_fake_base;
    SF32_ sf;
    memset(&sf, 0, sizeof(sf));
    sf.AddrPC.Offset = ctx.Eip; sf.AddrPC.Mode = 3;
    sf.AddrFrame.Offset = ctx.Ebp; sf.AddrFrame.Mode = 3;
    sf.AddrStack.Offset = ctx.Esp; sf.AddrStack.Mode = 3;
    g_fnStackWalk(IMAGE_FILE_MACHINE_I386, (HANDLE)(ULONG_PTR)0x55AA7777u, (HANDLE)1,
                  &sf, &ctx, (void *)inner_throwing_rd32, NULL, NULL, NULL);
}

static BOOL WINAPI outer_rd32(HANDLE proc, DWORD addr, void *buf, DWORD sz, DWORD *got)
{
    (void)proc;
    LONG call_no = InterlockedIncrement(&g_outer_rd_calls);
    if (call_no == 1) {
        /* Nested StackWalk whose rd callback unwinds via SEH; must restore g_sw32_rd back to outer_rd32! */
        struct seh_node sn = { 0, 0 };
        seh_call(call_inner_stackwalk, NULL, &sn);
    }
    if (addr >= g_sw_fake_base && addr + sz <= g_sw_fake_base + sizeof(g_sw_fake_stack)) {
        memcpy(buf, (const BYTE *)g_sw_fake_stack + (addr - g_sw_fake_base), sz);
        if (got) *got = sz;
        return TRUE;
    }
    if (got) *got = 0;
    return FALSE;
}

static volatile LONG g_lj_rd_calls = 0;
static BOOL WINAPI inner_longjmp_rd32(HANDLE proc, DWORD addr, void *buf, DWORD sz, DWORD *got)
{
    (void)proc; (void)addr; (void)buf; (void)sz; (void)got;
    InterlockedIncrement(&g_lj_rd_calls);
    __builtin_longjmp(g_lj_buf, 1);
}

static __attribute__((noinline)) void call_inner_stackwalk_lj(void)
{
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.Eip = 0x40100000u;
    ctx.Esp = g_sw_fake_base;
    ctx.Ebp = g_sw_fake_base;
    SF32_ sf;
    memset(&sf, 0, sizeof(sf));
    sf.AddrPC.Offset = ctx.Eip; sf.AddrPC.Mode = 3;
    sf.AddrFrame.Offset = ctx.Ebp; sf.AddrFrame.Mode = 3;
    sf.AddrStack.Offset = ctx.Esp; sf.AddrStack.Mode = 3;
    g_fnStackWalk(IMAGE_FILE_MACHINE_I386, (HANDLE)(ULONG_PTR)0x55AA7777u, (HANDLE)1,
                  &sf, &ctx, (void *)inner_longjmp_rd32, NULL, NULL, NULL);
}

static BOOL WINAPI dummy_rd32(HANDLE proc, DWORD addr, void *buf, DWORD sz, DWORD *got)
{
    (void)proc; (void)addr; (void)buf; (void)sz;
    if (got) *got = 0;
    return FALSE;
}

static __attribute__((noinline)) int do_inner_stackwalk_lj(void)
{
    if (__builtin_setjmp(g_lj_buf) == 0) {
        call_inner_stackwalk_lj();
        return 0;
    }
    return 1;
}

static BOOL WINAPI outer_rd32_lj(HANDLE proc, DWORD addr, void *buf, DWORD sz, DWORD *got)
{
    (void)proc;
    LONG call_no = InterlockedIncrement(&g_outer_rd_calls);
    if (call_no == 1) {
        (void)do_inner_stackwalk_lj();
        clobber_stack();
        /* Follow-up StackWalk triggers tt_undo_grow on the delayed inner rd_undo/gmb_undo after stack clobber */
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.Eip = 0x40100000u; ctx.Esp = g_sw_fake_base; ctx.Ebp = g_sw_fake_base;
        SF32_ sf;
        memset(&sf, 0, sizeof(sf));
        sf.AddrPC.Offset = ctx.Eip; sf.AddrPC.Mode = 3;
        sf.AddrFrame.Offset = ctx.Ebp; sf.AddrFrame.Mode = 3;
        sf.AddrStack.Offset = ctx.Esp; sf.AddrStack.Mode = 3;
        g_fnStackWalk(IMAGE_FILE_MACHINE_I386, (HANDLE)(ULONG_PTR)0x55AA7777u, (HANDLE)1,
                      &sf, &ctx, (void *)dummy_rd32, NULL, NULL, NULL);
    }
    if (addr >= g_sw_fake_base && addr + sz <= g_sw_fake_base + sizeof(g_sw_fake_stack)) {
        memcpy(buf, (const BYTE *)g_sw_fake_stack + (addr - g_sw_fake_base), sz);
        if (got) *got = sz;
        return TRUE;
    }
    if (got) *got = 0;
    return FALSE;
}
#endif

static void test_dbghelp(void *noaccess, void *ro_page, const WCHAR *tmp_dir)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL, "LoadLibrary dbghelp.dll");
    if (!dh) return;

    /* H13D-13: ImageDirectoryEntryToDataEx probes *size and *found */
    pfn_ImageDirectoryEntryToDataEx fnDir = (pfn_ImageDirectoryEntryToDataEx)GetProcAddress(dh, "ImageDirectoryEntryToDataEx");
    CHECK(fnDir != NULL, "GetProcAddress ImageDirectoryEntryToDataEx");
    if (fnDir) {
        HMODULE self = GetModuleHandleW(NULL);
        ULONG sz = 0;
        PIMAGE_SECTION_HEADER sec = NULL;
        CHECK(fnDir(self, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, (ULONG *)ro_page, NULL) == NULL,
              "ImageDirectoryEntryToDataEx RO size");
        CHECK(fnDir(self, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, (ULONG *)noaccess, NULL) == NULL,
              "ImageDirectoryEntryToDataEx unmapped size");
        CHECK(fnDir(self, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &sz, (PIMAGE_SECTION_HEADER *)ro_page) == NULL,
              "ImageDirectoryEntryToDataEx RO found");
        CHECK(fnDir(self, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &sz, (PIMAGE_SECTION_HEADER *)noaccess) == NULL,
              "ImageDirectoryEntryToDataEx unmapped found");
        void *imp = fnDir(self, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &sz, &sec);
        CHECK(imp != NULL && sz > 0, "ImageDirectoryEntryToDataEx valid call still succeeds");
    }

    /* H13D-12: FindDebugInfoFileExW closes opened HANDLE on SEH unwind */
    pfn_FindDebugInfoFileExW fnFindDbg = (pfn_FindDebugInfoFileExW)GetProcAddress(dh, "FindDebugInfoFileExW");
    CHECK(fnFindDbg != NULL, "GetProcAddress FindDebugInfoFileExW");
    if (fnFindDbg) {
        WCHAR dbg_path[MAX_PATH];
        swprintf(dbg_path, MAX_PATH, L"%ls\\h13_sym_%lu.dbg", tmp_dir, (unsigned long)GetCurrentProcessId());
        write_file_bytes(dbg_path, "DBGDATA", 7);
        WCHAR dbg_name[64];
        swprintf(dbg_name, 64, L"h13_sym_%lu.dbg", (unsigned long)GetCurrentProcessId());
        int fds_before = count_open_fds();
        struct find_dbg_arg fa;
        fa.fn = fnFindDbg;
        fa.name = dbg_name;
        fa.dir = tmp_dir;
        memset(fa.out, 0, sizeof(fa.out));
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_find_dbg_fn, &fa, &sn);
        int fds_after = count_open_fds();
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13D-12 FindDebugInfoFileExW SEH caught");
        CHECK(fds_after == fds_before, "H13D-12 FindDebugInfoFileExW no FD leak (%d -> %d)", fds_before, fds_after);
        /* Also prove file handle was closed by opening exclusively and deleting */
        HANDLE hexcl = CreateFileW(dbg_path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hexcl != INVALID_HANDLE_VALUE, "H13D-12 file unlocked after SEH unwind");
        if (hexcl != INVALID_HANDLE_VALUE) CloseHandle(hexcl);
        CHECK(DeleteFileW(dbg_path), "H13D-12 DeleteFileW succeeded after SEH unwind");
    }

    /* H13D-5: MiniDumpWriteDump with concurrent exiting threads */
    pfn_MiniDumpWriteDump fnMD = (pfn_MiniDumpWriteDump)GetProcAddress(dh, "MiniDumpWriteDump");
    CHECK(fnMD != NULL, "GetProcAddress MiniDumpWriteDump");
    if (fnMD) {
        WCHAR dmp_path[MAX_PATH];
        swprintf(dmp_path, MAX_PATH, L"%ls\\h13_md_%lu.dmp", tmp_dir, (unsigned long)GetCurrentProcessId());
        g_md_stop = 0;
        HANDLE churners[2];
        for (int i = 0; i < 2; i++) churners[i] = CreateThread(NULL, 65536, thread_churn_worker, NULL, 0, NULL);
        int ok_dumps = 0;
        for (int i = 0; i < 8; i++) {
            HANDLE hf = CreateFileW(dmp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                if (fnMD(GetCurrentProcess(), GetCurrentProcessId(), hf, 0, NULL, NULL, NULL)) ok_dumps++;
                CloseHandle(hf);
            }
        }
        InterlockedExchange(&g_md_stop, 1);
        WaitForMultipleObjects(2, churners, TRUE, 3000);
        for (int i = 0; i < 2; i++) if (churners[i]) CloseHandle(churners[i]);
        DeleteFileW(dmp_path);
        CHECK(ok_dumps == 8, "H13D-5 MiniDumpWriteDump survived concurrent thread churn (%d/8)", ok_dumps);
    }

    /* H13D-6: i386 StackWalk restores thread_local g_sw32_rd/g_sw32_gmb on SEH unwind */
#ifndef _WIN64
    g_fnStackWalk = (pfn_StackWalk)GetProcAddress(dh, "StackWalk");
    CHECK(g_fnStackWalk != NULL, "GetProcAddress StackWalk");
    if (g_fnStackWalk) {
        memset(g_sw_fake_stack, 0, sizeof(g_sw_fake_stack));
        g_sw_fake_stack[0] = g_sw_fake_base + 0x20u;
        g_sw_fake_stack[1] = 0x40123456u;
        g_sw_fake_stack[2] = 0xDEADBEEFu;
        g_inner_rd_calls = 0;
        g_outer_rd_calls = 0;
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.Eip = 0x40100000u;
        ctx.Esp = g_sw_fake_base;
        ctx.Ebp = g_sw_fake_base;
        SF32_ sf;
        memset(&sf, 0, sizeof(sf));
        sf.AddrPC.Offset = ctx.Eip; sf.AddrPC.Mode = 3;
        sf.AddrFrame.Offset = ctx.Ebp; sf.AddrFrame.Mode = 3;
        sf.AddrStack.Offset = ctx.Esp; sf.AddrStack.Mode = 3;
        BOOL ok = g_fnStackWalk(IMAGE_FILE_MACHINE_I386, (HANDLE)(ULONG_PTR)0x55AA7777u, (HANDLE)1,
                                &sf, &ctx, (void *)outer_rd32, NULL, NULL, NULL);
        CHECK(ok && sf.AddrReturn.Offset == 0x40123456u && g_inner_rd_calls == 1 && g_outer_rd_calls >= 2,
              "H13D-6 i386 StackWalk restored g_sw32_rd after inner SEH unwind (ok=%d inner=%ld outer=%ld)",
              (int)ok, (long)g_inner_rd_calls, (long)g_outer_rd_calls);

        /* Non-SEH longjmp + stack clobber test for i386 StackWalk UnwindUndo */
        g_lj_rd_calls = 0;
        g_outer_rd_calls = 0;
        memset(&ctx, 0, sizeof(ctx));
        ctx.Eip = 0x40100000u; ctx.Esp = g_sw_fake_base; ctx.Ebp = g_sw_fake_base;
        memset(&sf, 0, sizeof(sf));
        sf.AddrPC.Offset = ctx.Eip; sf.AddrPC.Mode = 3;
        sf.AddrFrame.Offset = ctx.Ebp; sf.AddrFrame.Mode = 3;
        sf.AddrStack.Offset = ctx.Esp; sf.AddrStack.Mode = 3;
        BOOL ok_lj = g_fnStackWalk(IMAGE_FILE_MACHINE_I386, (HANDLE)(ULONG_PTR)0x55AA7777u, (HANDLE)1,
                                   &sf, &ctx, (void *)outer_rd32_lj, NULL, NULL, NULL);
        CHECK(ok_lj && sf.AddrReturn.Offset == 0x40123456u && g_lj_rd_calls == 1 && g_outer_rd_calls >= 2,
              "H13D-6 i386 StackWalk restored g_sw32_rd after non-SEH longjmp + stack clobber (ok=%d lj=%ld outer=%ld)",
              (int)ok_lj, (long)g_lj_rd_calls, (long)g_outer_rd_calls);
    }
#endif
}

/* ================================================================== H13D-8 & H13D-15 SetupAPI-INF */
typedef void *HINF_;
typedef struct { HINF_ Inf, CurrentInf; UINT Section, Line; } INFCONTEXT_;
typedef UINT (WINAPI *pfn_file_cb_w)(void *, UINT, UINT_PTR, UINT_PTR);
typedef BOOL (WINAPI *pfn_SetupIterateCabinetW)(const WCHAR *, DWORD, pfn_file_cb_w, void *);
typedef HINF_ (WINAPI *pfn_SetupOpenInfFileW)(const WCHAR *, const WCHAR *, DWORD, UINT *);
typedef void (WINAPI *pfn_SetupCloseInfFile)(HINF_);
typedef BOOL (WINAPI *pfn_SetupFindFirstLineW)(HINF_, const WCHAR *, const WCHAR *, INFCONTEXT_ *);
typedef BOOL (WINAPI *pfn_SetupGetIntField)(INFCONTEXT_ *, DWORD, INT *);
typedef BOOL (WINAPI *pfn_SetupGetMultiSzFieldW)(INFCONTEXT_ *, DWORD, WCHAR *, DWORD, DWORD *);
typedef BOOL (WINAPI *pfn_SetupGetMultiSzFieldA)(INFCONTEXT_ *, DWORD, char *, DWORD, DWORD *);
typedef BOOL (WINAPI *pfn_SetupGetBinaryField)(INFCONTEXT_ *, DWORD, BYTE *, DWORD, DWORD *);
typedef BOOL (WINAPI *pfn_SetupGetStringFieldW)(INFCONTEXT_ *, DWORD, WCHAR *, DWORD, DWORD *);
typedef BOOL (WINAPI *pfn_SetupGetStringFieldA)(INFCONTEXT_ *, DWORD, char *, DWORD, DWORD *);

typedef struct {
    DWORD SizeOfStruct;
    GUID ComponentGuid;
    WCHAR FriendlyName[64];
    WORD VersionMajor, VersionMinor;
    WORD BuildNumber, QFE;
} SETUP_OS_COMP_;
typedef struct {
    DWORD SizeOfStruct;
    WCHAR ExceptionInfName[MAX_PATH];
    WCHAR CatalogFileName[MAX_PATH];
} SETUP_OS_EXC_;
typedef BOOL (WINAPI *pfn_SetupRegisterOsComponent)(const SETUP_OS_COMP_ *, const SETUP_OS_EXC_ *);
typedef BOOL (WINAPI *pfn_SetupQueryRegisteredOsComponent)(const GUID *, SETUP_OS_COMP_ *, SETUP_OS_EXC_ *);
typedef BOOL (WINAPI *pfn_SetupUnRegisterOsComponent)(const GUID *);

struct FILE_IN_CABINET_INFO_W_ {
    LPCWSTR NameInCabinet;
    DWORD FileSize;
    DWORD Win32Error;
    WORD DosDate, DosTime, DosAttribs;
    WCHAR FullTargetName[MAX_PATH];
};

static WCHAR g_cab_extract_path[MAX_PATH];
static UINT WINAPI cab_seh_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    int mode = *(int *)ctx;
    (void)p2;
    if (mode == 0 && n == 16 /* SPFILENOTIFY_CABINETINFO */) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (n == 17 /* SPFILENOTIFY_FILEINCABINET */) {
        struct FILE_IN_CABINET_INFO_W_ *fi = (struct FILE_IN_CABINET_INFO_W_ *)p1;
        wcscpy(fi->FullTargetName, g_cab_extract_path);
        return 1 /* FILEOP_DOIT */;
    }
    if (mode == 1 && n == 19 /* SPFILENOTIFY_FILEEXTRACTED */) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (mode == 2 && n == 19 /* SPFILENOTIFY_FILEEXTRACTED */) {
        __builtin_longjmp(g_lj_buf, 1);
    }
    return 0;
}

static __attribute__((noinline)) void call_iter_cab_lj(pfn_SetupIterateCabinetW fn, const WCHAR *cab_path, int *mode)
{
    fn(cab_path, 0, cab_seh_cb, mode);
}

static __attribute__((noinline)) int do_iter_cab_longjmp(pfn_SetupIterateCabinetW fn, const WCHAR *cab_path)
{
    int lj_mode = 2;
    if (__builtin_setjmp(g_lj_buf) == 0) {
        call_iter_cab_lj(fn, cab_path, &lj_mode);
        return 0;
    }
    return 1;
}

struct cab_call_arg {
    pfn_SetupIterateCabinetW fn;
    const WCHAR *cab_path;
    int mode;
};
static void call_iter_cab_fn(void *p)
{
    struct cab_call_arg *a = (struct cab_call_arg *)p;
    a->fn(a->cab_path, 0, cab_seh_cb, &a->mode);
}

static void test_setupapi(void *noaccess, void *ro_page, const WCHAR *tmp_dir)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "LoadLibrary setupapi.dll");
    if (!sa) return;

    /* H13D-8: SetupIterateCabinetW SEH unwind FD & output file handle cleanup */
    pfn_SetupIterateCabinetW fnCab = (pfn_SetupIterateCabinetW)GetProcAddress(sa, "SetupIterateCabinetW");
    CHECK(fnCab != NULL, "GetProcAddress SetupIterateCabinetW");
    if (fnCab) {
        WCHAR cab_path[MAX_PATH];
        swprintf(cab_path, MAX_PATH, L"%ls\\h13_cab_%lu.cab", tmp_dir, (unsigned long)GetCurrentProcessId());
        swprintf(g_cab_extract_path, MAX_PATH, L"%ls\\h13_ext_%lu.txt", tmp_dir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(g_cab_extract_path);

        BYTE cab_buf[512];
        const char *cnames[1] = { "a.txt" };
        const char *cdatas[1] = { "hello_cab" };
        size_t csz = make_cab(cab_buf, cnames, cdatas, 1);
        write_file_bytes(cab_path, cab_buf, (DWORD)csz);

        /* Warm up one normal extraction so lazy runtime FDs (TZ/share shard for target inode) are settled */
        int normal_mode = -1;
        CHECK(fnCab(cab_path, 0, cab_seh_cb, &normal_mode), "H13D-8 warmup normal SetupIterateCabinetW");

        int fds_before = count_open_fds();
        for (int rep = 0; rep < 2; rep++) {
            for (int mode = 0; mode < 2; mode++) {
                struct cab_call_arg ca = { fnCab, cab_path, mode };
                struct seh_node sn = { 0, 0 };
                int caught = seh_call(call_iter_cab_fn, &ca, &sn);
                CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13D-8 cab rep %d mode %d SEH caught", rep, mode);
            }
        }
        int fds_after = count_open_fds();
        CHECK(fds_after == fds_before, "H13D-8 SetupIterateCabinetW no FD leak (%d -> %d)", fds_before, fds_after);

        /* Non-SEH longjmp + stack clobber + follow-up SetupIterateCabinetW triggers delayed fd_undo/out_undo */
        {
            int jumped = do_iter_cab_longjmp(fnCab, cab_path);
            clobber_stack();
            CHECK(jumped == 1, "H13D-8 non-SEH longjmp escaped SetupIterateCabinetW");
            CHECK(fnCab(cab_path, 0, cab_seh_cb, &normal_mode), "H13D-8 follow-up SetupIterateCabinetW after longjmp");
            int fds_lj = count_open_fds();
            CHECK(fds_lj == fds_before, "H13D-8 SetupIterateCabinetW no FD leak after non-SEH longjmp (%d -> %d)", fds_before, fds_lj);
        }
        HANDLE hexcl = CreateFileW(g_cab_extract_path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hexcl != INVALID_HANDLE_VALUE, "H13D-8 extracted file unlocked after SEH unwind");
        if (hexcl != INVALID_HANDLE_VALUE) CloseHandle(hexcl);
        CHECK(DeleteFileW(g_cab_extract_path), "H13D-8 DeleteFileW extracted file");
        DeleteFileW(cab_path);
    }

    /* H13D-15: Setup*OsComponent + SetupGetIntField + SetupGetMultiSzFieldW/A + SetupGetBinaryField + SetupGetStringFieldW/A */
    pfn_SetupRegisterOsComponent fnReg = (pfn_SetupRegisterOsComponent)GetProcAddress(sa, "SetupRegisterOsComponent");
    pfn_SetupQueryRegisteredOsComponent fnQry = (pfn_SetupQueryRegisteredOsComponent)GetProcAddress(sa, "SetupQueryRegisteredOsComponent");
    pfn_SetupUnRegisterOsComponent fnUnreg = (pfn_SetupUnRegisterOsComponent)GetProcAddress(sa, "SetupUnRegisterOsComponent");
    if (fnReg && fnQry && fnUnreg) {
        SETUP_OS_COMP_ comp;
        SETUP_OS_EXC_ exc;
        GUID g = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        memset(&comp, 0, sizeof(comp)); comp.SizeOfStruct = sizeof(comp); comp.ComponentGuid = g;
        memset(&exc, 0, sizeof(exc)); exc.SizeOfStruct = sizeof(exc);
        CHECK(!fnReg((const SETUP_OS_COMP_ *)noaccess, &exc), "SetupRegisterOsComponent bad comp");
        CHECK(!fnReg(&comp, (const SETUP_OS_EXC_ *)noaccess), "SetupRegisterOsComponent bad exc");
        CHECK(!fnQry((const GUID *)noaccess, &comp, &exc), "SetupQueryRegisteredOsComponent bad guid");
        CHECK(!fnQry(&g, (SETUP_OS_COMP_ *)ro_page, &exc), "SetupQueryRegisteredOsComponent RO comp");
        CHECK(!fnQry(&g, &comp, (SETUP_OS_EXC_ *)ro_page), "SetupQueryRegisteredOsComponent RO exc");
        CHECK(!fnUnreg((const GUID *)noaccess), "SetupUnRegisterOsComponent bad guid");
    }

    pfn_SetupOpenInfFileW fnOpenInf = (pfn_SetupOpenInfFileW)GetProcAddress(sa, "SetupOpenInfFileW");
    pfn_SetupCloseInfFile fnCloseInf = (pfn_SetupCloseInfFile)GetProcAddress(sa, "SetupCloseInfFile");
    pfn_SetupFindFirstLineW fnFind = (pfn_SetupFindFirstLineW)GetProcAddress(sa, "SetupFindFirstLineW");
    pfn_SetupGetIntField fnInt = (pfn_SetupGetIntField)GetProcAddress(sa, "SetupGetIntField");
    pfn_SetupGetMultiSzFieldW fnMszW = (pfn_SetupGetMultiSzFieldW)GetProcAddress(sa, "SetupGetMultiSzFieldW");
    pfn_SetupGetMultiSzFieldA fnMszA = (pfn_SetupGetMultiSzFieldA)GetProcAddress(sa, "SetupGetMultiSzFieldA");
    pfn_SetupGetBinaryField fnBin = (pfn_SetupGetBinaryField)GetProcAddress(sa, "SetupGetBinaryField");
    pfn_SetupGetStringFieldW fnStrW = (pfn_SetupGetStringFieldW)GetProcAddress(sa, "SetupGetStringFieldW");
    pfn_SetupGetStringFieldA fnStrA = (pfn_SetupGetStringFieldA)GetProcAddress(sa, "SetupGetStringFieldA");
    if (fnOpenInf && fnCloseInf && fnFind && fnInt && fnMszW && fnMszA && fnBin && fnStrW && fnStrA) {
        WCHAR inf_path[MAX_PATH];
        swprintf(inf_path, MAX_PATH, L"%ls\\h13_inf_%lu.inf", tmp_dir, (unsigned long)GetCurrentProcessId());
        const char *inf_txt = "[Version]\r\nSignature=\"$Windows NT$\"\r\n[S]\r\nk=42\r\nm=foo,bar\r\nb=01,02\r\n";
        write_file_bytes(inf_path, inf_txt, (DWORD)strlen(inf_txt));
        UINT el = 0;
        HINF_ hinf = fnOpenInf(inf_path, NULL, 2 /* INF_STYLE_WIN4 */, &el);
        CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW");
        if (hinf != INVALID_HANDLE_VALUE) {
            INFCONTEXT_ ctx;
            if (fnFind(hinf, L"S", L"k", &ctx)) {
                CHECK(!fnInt(&ctx, 1, (INT *)ro_page), "SetupGetIntField RO result");
                CHECK(!fnInt(&ctx, 1, (INT *)noaccess), "SetupGetIntField unmapped result");
                INT v = 0;
                CHECK(fnInt(&ctx, 1, &v) && v == 42, "SetupGetIntField valid");
            }
            if (fnFind(hinf, L"S", L"m", &ctx)) {
                CHECK(!fnMszW(&ctx, 1, NULL, 0, (DWORD *)ro_page), "SetupGetMultiSzFieldW RO req");
                CHECK(!fnMszW(&ctx, 1, (WCHAR *)ro_page, 64, NULL), "SetupGetMultiSzFieldW RO buf");
                CHECK(!fnMszA(&ctx, 1, NULL, 0, (DWORD *)ro_page), "SetupGetMultiSzFieldA RO req");
                CHECK(!fnMszA(&ctx, 1, (char *)ro_page, 64, NULL), "SetupGetMultiSzFieldA RO buf");
                CHECK(!fnStrW(&ctx, 1, NULL, 0, (DWORD *)ro_page), "SetupGetStringFieldW RO req");
                CHECK(!fnStrW(&ctx, 1, (WCHAR *)ro_page, 64, NULL), "SetupGetStringFieldW RO buf");
                CHECK(!fnStrA(&ctx, 1, NULL, 0, (DWORD *)ro_page), "SetupGetStringFieldA RO req");
                CHECK(!fnStrA(&ctx, 1, (char *)ro_page, 64, NULL), "SetupGetStringFieldA RO buf");
            }
            if (fnFind(hinf, L"S", L"b", &ctx)) {
                CHECK(!fnBin(&ctx, 1, NULL, 0, (DWORD *)ro_page), "SetupGetBinaryField RO req");
                CHECK(!fnBin(&ctx, 1, (BYTE *)ro_page, 64, NULL), "SetupGetBinaryField RO buf");
            }
            fnCloseInf(hinf);
        }
        DeleteFileW(inf_path);
    }
}

/* ================================================================== H13D-14 WinTrust-Cat */
typedef HANDLE (WINAPI *pfn_CryptCATOpen)(WCHAR *, DWORD, ULONG_PTR, DWORD, DWORD);
typedef BOOL (WINAPI *pfn_CryptCATClose)(HANDLE);

static void test_wintrust_cat(void *noaccess, const WCHAR *tmp_dir)
{
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "LoadLibrary wintrust.dll");
    if (!wt) return;
    pfn_CryptCATOpen fnOpen = (pfn_CryptCATOpen)GetProcAddress(wt, "CryptCATOpen");
    pfn_CryptCATClose fnClose = (pfn_CryptCATClose)GetProcAddress(wt, "CryptCATClose");
    CHECK(fnOpen && fnClose, "GetProcAddress CryptCATOpen/Close");
    if (!fnOpen || !fnClose) return;

    HANDLE hbad = fnOpen((WCHAR *)noaccess, 4 /* CRYPTCAT_OPEN_EXISTING */, 0, 0, 0);
    CHECK(hbad == INVALID_HANDLE_VALUE, "H13D-14 CryptCATOpen unmapped path returns INVALID_HANDLE_VALUE");

    WCHAR cat_path[MAX_PATH];
    swprintf(cat_path, MAX_PATH, L"%ls\\h13_cat_%lu.cat", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hok = fnOpen(cat_path, 1 /* CRYPTCAT_OPEN_CREATENEW */, 0, 0, 0);
    CHECK(hok != INVALID_HANDLE_VALUE, "H13D-14 CryptCATOpen valid CREATENEW");
    if (hok != INVALID_HANDLE_VALUE) CHECK(fnClose(hok), "H13D-14 CryptCATClose");
    DeleteFileW(cat_path);
}

/* ================================================================== H13D-18 PDH & CfgMgr32 sanity */
typedef LONG (WINAPI *pfn_PdhOpenQueryW)(const WCHAR *, ULONG_PTR, HANDLE *);
typedef LONG (WINAPI *pfn_PdhAddCounterW)(HANDLE, const WCHAR *, ULONG_PTR, HANDLE *);
typedef LONG (WINAPI *pfn_PdhCloseQuery)(HANDLE);

static void test_pdh_cfgmgr_sanity(void)
{
    HMODULE pdh = LoadLibraryA("pdh.dll");
    CHECK(pdh != NULL, "LoadLibrary pdh.dll");
    if (pdh) {
        pfn_PdhOpenQueryW fnOQ = (pfn_PdhOpenQueryW)GetProcAddress(pdh, "PdhOpenQueryW");
        pfn_PdhAddCounterW fnAC = (pfn_PdhAddCounterW)GetProcAddress(pdh, "PdhAddCounterW");
        pfn_PdhCloseQuery fnCQ = (pfn_PdhCloseQuery)GetProcAddress(pdh, "PdhCloseQuery");
        HANDLE q = NULL, c = NULL;
        if (fnOQ && fnAC && fnCQ) {
            CHECK(fnOQ(NULL, 0, &q) == 0 && q != NULL, "PdhOpenQueryW");
            if (q) {
                CHECK(fnAC(q, L"\\Processor(_Total)\\% Processor Time", 0, &c) == 0 && c != NULL, "PdhAddCounterW");
                CHECK(fnCQ(q) == 0, "PdhCloseQuery");
            }
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "sehsvc") == 0) {
        return run_sehsvc_child(argv[2]);
    }
    if (argc >= 3 && strcmp(argv[1], "ljmpsvc") == 0) {
        return run_ljmpsvc_child(argv[2]);
    }

    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (ro_page) {
        memset(ro_page, 0xCC, 4096);
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    }
    CHECK(noaccess != NULL && ro_page != NULL, "VirtualAlloc guard pages");

    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    size_t tl = wcslen(tmp_dir);
    while (tl > 0 && (tmp_dir[tl - 1] == L'\\' || tmp_dir[tl - 1] == L'/')) tmp_dir[--tl] = 0;

    test_services(noaccess, ro_page, tmp_dir);
    test_dbghelp(noaccess, ro_page, tmp_dir);
    test_setupapi(noaccess, ro_page, tmp_dir);
    test_wintrust_cat(noaccess, tmp_dir);
    test_pdh_cfgmgr_sanity();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(noaccess, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H13_W9A1_SVC_1440 OK\n");
        return 0;
    }
    printf("TEST_H13_W9A1_SVC_1440 FAILED (%d)\n", g_fails);
    return 1;
}
