/*
 * Regression tests for Hunt-6 Wave Q (w1439-wave-q-rebase-f-p0s):
 *  1. registry.cpp + sync.cpp: sync-watch heap refcounted state (no stack UAF on
 *     TerminateThread), hive_lock/ensure_loaded suspend-safety, replace_key dangling
 *     symlink refusal (lstat + RENAME_NOREPLACE), load_tree non-regular rejection.
 *  2. services.cpp: load_config path traversal blocking via display/deps/name.
 *  3. sync.cpp: InitOnceExecuteOnce / RtlRunOnceExecuteOnce fast path & DuplicateHandle ABA.
 *  4. spawn.cpp: env_block_of_parent() live PEB->ProcessParameters->Environment (plus
 *     fault-safe fallback on unreadable pointer) and CreateProcessW job rollback.
 *  5. misc.cpp: CoTaskMem* fast path + IMallocSpy slow path, SHCreateDirectoryExW
 *     symlink/non-dir hardening, OpenProcess access/rollback checks.
 *  6. kernel32.cpp: GetErrorMode / GetThreadErrorMode 0-XMM live parity.
 *  7. ntdll_obj.cpp / ntdll_sysadmin_syscalls.cpp / ntdll_syscalls_ext.cpp:
 *     NtSetInformationSymbolicLink & NtNotifyChangeSession probe-before-handle,
 *     NtAcquireCrossVmMutant & NtSubmitIoRing handle-before-optional-timeout,
 *     NtQueryOpenSubKeys, NtOpenPrivateNamespace rollback.
 *  8. ole32_propset.cpp: PROPVARIANT recursion depth cap (cyclic & deep >16)
 *     and scalar fast paths in PropVariantClear / PropVariantCopy.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <shlobj.h>
#include <objbase.h>
#include <propidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } US_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    US_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;

#define ST_SUCCESS              ((NTSTATUS)0x00000000)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE       ((NTSTATUS)0xC0000008)
#define ST_ACCESS_DENIED        ((NTSTATUS)0xC0000022)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024)
#define ST_GUARD_PAGE           ((NTSTATUS)0x80000001)

static void enable_priv(LPCWSTR name)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    LUID luid;
    if (LookupPrivilegeValueW(NULL, name, &luid)) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
    }
    CloseHandle(tok);
}

/* ---- 1. Registry: sync watch TerminateThread UAF, suspend safety, replace_key symlink ---- */

typedef struct {
    HKEY key;
    HANDLE started;
    LONG result;
} reg_watch_arg_t;

static DWORD WINAPI reg_sync_watch_thread(void *p)
{
    reg_watch_arg_t *a = (reg_watch_arg_t *)p;
    SetEvent(a->started);
    a->result = RegNotifyChangeKeyValue(a->key, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, NULL, FALSE);
    return 0;
}

static volatile LONG g_reg_stress_stop = 0;
static DWORD WINAPI reg_stress_thread(void *p)
{
    int id = (int)(intptr_t)p;
    WCHAR sub[128];
    swprintf(sub, 128, L"Software\\TitaniaWaveQ1439\\Stress%d", id);
    for (int i = 0; i < 60 && !InterlockedCompareExchange(&g_reg_stress_stop, 0, 0); i++) {
        HKEY k = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL) == ERROR_SUCCESS) {
            DWORD v = (DWORD)i;
            RegSetValueExW(k, L"V", 0, REG_DWORD, (const BYTE *)&v, sizeof v);
            RegCloseKey(k);
        }
    }
    return 0;
}

static void test_registry(void)
{
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWaveQ1439");

    /* 1a. Normal synchronous RegNotifyChangeKeyValue completes cleanly */
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWaveQ1439\\Watch", 0, NULL,
                          REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS,
          "create watch key");
    reg_watch_arg_t wa = { hk, CreateEventW(NULL, TRUE, FALSE, NULL), -1 };
    HANDLE th = CreateThread(NULL, 0, reg_sync_watch_thread, &wa, 0, NULL);
    CHECK(th != NULL, "spawn normal sync watch thread");
    WaitForSingleObject(wa.started, 3000);
    Sleep(30);
    DWORD v = 1;
    CHECK(RegSetValueExW(hk, L"Ping", 0, REG_DWORD, (const BYTE *)&v, sizeof v) == ERROR_SUCCESS, "trigger sync watch");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "normal sync watch returned");
    CHECK(wa.result == ERROR_SUCCESS, "normal sync watch result=%ld", wa.result);
    CloseHandle(th);
    CloseHandle(wa.started);

    /* 1b. TerminateThread while blocked in synchronous RegNotifyChangeKeyValue:
     * must NOT stack-UAF when key is later modified/closed/deleted. */
    for (int iter = 0; iter < 5; iter++) {
        reg_watch_arg_t ta = { hk, CreateEventW(NULL, TRUE, FALSE, NULL), -1 };
        HANDLE t = CreateThread(NULL, 0, reg_sync_watch_thread, &ta, 0, NULL);
        CHECK(t != NULL, "spawn terminated sync watch thread %d", iter);
        WaitForSingleObject(ta.started, 3000);
        Sleep(25);
        CHECK(TerminateThread(t, 0x1439), "TerminateThread sync watch %d", iter);
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "terminated sync watch joined %d", iter);
        CloseHandle(t);
        CloseHandle(ta.started);
        DWORD nv = (DWORD)(iter + 10);
        CHECK(RegSetValueExW(hk, L"AfterTerm", 0, REG_DWORD, (const BYTE *)&nv, sizeof nv) == ERROR_SUCCESS,
              "mutate key after TerminateThread %d", iter);
    }
    RegCloseKey(hk);

    /* 1c. SuspendThread/ResumeThread during concurrent registry mutations: no deadlock */
    g_reg_stress_stop = 0;
    HANDLE st[2];
    st[0] = CreateThread(NULL, 0, reg_stress_thread, (void *)0, 0, NULL);
    st[1] = CreateThread(NULL, 0, reg_stress_thread, (void *)1, 0, NULL);
    for (int i = 0; i < 20; i++) {
        if (SuspendThread(st[i & 1]) != (DWORD)-1) {
            Sleep(1);
            ResumeThread(st[i & 1]);
        }
    }
    InterlockedExchange(&g_reg_stress_stop, 1);
    CHECK(WaitForMultipleObjects(2, st, TRUE, 5000) == WAIT_OBJECT_0, "registry suspend stress did not deadlock");
    CloseHandle(st[0]);
    CloseHandle(st[1]);

    /* 1d. RegReplaceKeyW must NOT clobber a dangling symlink at oldfile + load_tree rejects dir */
    enable_priv(L"SeBackupPrivilege");
    enable_priv(L"SeRestorePrivilege");
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    WCHAR hive_f[MAX_PATH], new_f[MAX_PATH], old_link[MAX_PATH], dir_f[MAX_PATH];
    swprintf(hive_f, MAX_PATH, L"%swaveq1439_hive.dat", tmp);
    swprintf(new_f, MAX_PATH, L"%swaveq1439_new.dat", tmp);
    swprintf(old_link, MAX_PATH, L"%swaveq1439_old_dangling.lnk", tmp);
    swprintf(dir_f, MAX_PATH, L"%swaveq1439_notaregfile_dir", tmp);
    DeleteFileW(hive_f);
    DeleteFileW(new_f);
    DeleteFileW(old_link);
    CreateDirectoryW(dir_f, NULL);

    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWaveQ1439NV");
    HKEY src = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWaveQ1439NV\\Src", 0, NULL, 0,
                          KEY_ALL_ACCESS, NULL, &src, NULL) == ERROR_SUCCESS, "create src key");
    DWORD dv = 42;
    RegSetValueExW(src, L"D", 0, REG_DWORD, (const BYTE *)&dv, sizeof dv);
    CHECK(RegSaveKeyW(src, hive_f, NULL) == ERROR_SUCCESS, "RegSaveKeyW hive_f");
    CHECK(RegSaveKeyW(src, new_f, NULL) == ERROR_SUCCESS, "RegSaveKeyW new_f");
    RegCloseKey(src);

    /* load_tree on a directory must fail cleanly with ERROR_BADDB */
    LONG lr_dir = RegLoadKeyW(HKEY_LOCAL_MACHINE, L"TitaniaWaveQ1439BadDir", dir_f);
    CHECK(lr_dir != ERROR_SUCCESS, "RegLoadKeyW on directory must fail (got %ld)", lr_dir);

    RegUnLoadKeyW(HKEY_LOCAL_MACHINE, L"TitaniaWaveQ1439Loaded");
    CHECK(RegLoadKeyW(HKEY_LOCAL_MACHINE, L"TitaniaWaveQ1439Loaded", hive_f) == ERROR_SUCCESS, "RegLoadKeyW");

    /* Create a dangling symlink at old_link pointing to a nonexistent target */
    BOOL sl_ok = CreateSymbolicLinkW(old_link, L"C:\\nonexistent_waveq_1439_target.dat", 0);
    CHECK(sl_ok, "CreateSymbolicLinkW dangling symlink err=%lu", GetLastError());
    LONG rep = RegReplaceKeyW(HKEY_LOCAL_MACHINE, L"TitaniaWaveQ1439Loaded", new_f, old_link);
    CHECK(rep == ERROR_ALREADY_EXISTS, "RegReplaceKeyW over dangling symlink expected ERROR_ALREADY_EXISTS, got %ld", rep);
    /* Verify the dangling symlink itself is still intact (not overwritten with hive) */
    WIN32_FIND_DATAW fd;
    HANDLE fh = FindFirstFileW(old_link, &fd);
    CHECK(fh != INVALID_HANDLE_VALUE, "dangling symlink still exists");
    if (fh != INVALID_HANDLE_VALUE) {
        CHECK((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0,
              "dangling symlink preserved as reparse point (attrs=%#lx)", fd.dwFileAttributes);
        FindClose(fh);
    }

    RegUnLoadKeyW(HKEY_LOCAL_MACHINE, L"TitaniaWaveQ1439Loaded");
    DeleteFileW(old_link);
    DeleteFileW(new_f);
    DeleteFileW(hive_f);
    RemoveDirectoryW(dir_f);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWaveQ1439");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWaveQ1439NV");
}

/* ---- 2. Services: path traversal via display/deps/name ---- */

static void test_services(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW err=%lu", GetLastError());
    if (!scm) return;

    /* Invalid traversal names rejected */
    CHECK(OpenServiceW(scm, L"../foo", SERVICE_QUERY_CONFIG) == NULL && GetLastError() == ERROR_INVALID_NAME,
          "OpenServiceW ../foo err=%lu", GetLastError());
    CHECK(OpenServiceW(scm, L"..", SERVICE_QUERY_CONFIG) == NULL && GetLastError() == ERROR_INVALID_NAME,
          "OpenServiceW .. err=%lu", GetLastError());
    CHECK(CreateServiceW(scm, L"..", L"DotDot", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                         SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\dummy.exe",
                         NULL, NULL, NULL, NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_NAME,
          "CreateServiceW .. err=%lu", GetLastError());

    /* Cleanup any leftovers */
    SC_HANDLE oldA = OpenServiceW(scm, L"TitaniaWaveQ1439A", DELETE);
    if (oldA) { DeleteService(oldA); CloseServiceHandle(oldA); }
    SC_HANDLE oldB = OpenServiceW(scm, L"TitaniaWaveQ1439B", DELETE);
    if (oldB) { DeleteService(oldB); CloseServiceHandle(oldB); }

    SC_HANDLE svcA = CreateServiceW(scm, L"TitaniaWaveQ1439A", L"WaveQ Service A",
                                    SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                    L"C:\\Windows\\System32\\svchost.exe",
                                    NULL, NULL, L"TitaniaWaveQ1439B\0", NULL, NULL);
    CHECK(svcA != NULL, "CreateServiceW A err=%lu", GetLastError());

    /* Display name "../services/TitaniaWaveQ1439A" MUST NOT traverse into A's .conf and cause ERROR_DUPLICATE_SERVICE_NAME,
     * and dep "../services/TitaniaWaveQ1439A" MUST NOT traverse into A's .conf and trigger ERROR_CIRCULAR_DEPENDENCY! */
    SC_HANDLE svcB = CreateServiceW(scm, L"TitaniaWaveQ1439B", L"../services/TitaniaWaveQ1439A",
                                    SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                    L"C:\\Windows\\System32\\svchost.exe",
                                    NULL, NULL, L"../services/TitaniaWaveQ1439A\0", NULL, NULL);
    CHECK(svcB != NULL, "CreateServiceW B with traversal display/deps must succeed (no traversal), err=%lu", GetLastError());
    if (svcB) {
        CHECK(ChangeServiceConfigW(svcB, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                                   NULL, NULL, NULL, L"../services/TitaniaWaveQ1439A\0",
                                   NULL, NULL, NULL),
              "ChangeServiceConfigW with traversal dep must not traverse, err=%lu", GetLastError());
        DeleteService(svcB);
        CloseServiceHandle(svcB);
    }
    if (svcA) {
        DeleteService(svcA);
        CloseServiceHandle(svcA);
    }
    CloseServiceHandle(scm);
}

/* ---- 3. Sync: InitOnceExecuteOnce / RtlRunOnceExecuteOnce & DuplicateHandle / OpenProcess ---- */

static BOOL CALLBACK init_once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    if (ctx) *ctx = param;
    return TRUE;
}

typedef NTSTATUS (WINAPI *RtlRunOnceExecuteOnce_t)(PRTL_RUN_ONCE, PRTL_RUN_ONCE_INIT_FN, PVOID, PVOID *);

static void test_sync_and_openproc(void)
{
    INIT_ONCE io = INIT_ONCE_STATIC_INIT;
    void *ctx = NULL;
    CHECK(InitOnceExecuteOnce(&io, init_once_cb, (void *)(uintptr_t)0x1234, &ctx) && ctx == (void *)(uintptr_t)0x1234,
          "InitOnceExecuteOnce initial");
    /* Fast path (already initialized) */
    ctx = NULL;
    CHECK(InitOnceExecuteOnce(&io, init_once_cb, (void *)(uintptr_t)0x9999, &ctx) && ctx == (void *)(uintptr_t)0x1234,
          "InitOnceExecuteOnce fast path");

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    RtlRunOnceExecuteOnce_t pRunOnce = (RtlRunOnceExecuteOnce_t)(void *)GetProcAddress(ntdll, "RtlRunOnceExecuteOnce");
    if (pRunOnce) {
        ctx = NULL;
        CHECK(pRunOnce((PRTL_RUN_ONCE)&io, (PRTL_RUN_ONCE_INIT_FN)init_once_cb, NULL, &ctx) == 0 &&
              ctx == (void *)(uintptr_t)0x1234, "RtlRunOnceExecuteOnce fast path (tt_sync_init_once_execute)");
    }

    /* DuplicateHandle pseudo-self */
    HANDLE dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS),
          "DuplicateHandle pseudo-self");
    CHECK(dup != NULL && dup != GetCurrentProcess(), "DuplicateHandle real handle");
    if (dup) CloseHandle(dup);

    /* OpenProcess with 0 access -> ERROR_ACCESS_DENIED (exercises rollback close_if) */
    SetLastError(0);
    HANDLE op0 = OpenProcess(0, FALSE, GetCurrentProcessId());
    CHECK(op0 == NULL && GetLastError() == ERROR_ACCESS_DENIED, "OpenProcess(0) err=%lu", GetLastError());
    HANDLE op1 = OpenProcess(MAXIMUM_ALLOWED | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(op1 != NULL, "OpenProcess(MAXIMUM_ALLOWED|QUERY_LIMITED)");
    if (op1) CloseHandle(op1);
}

/* ---- 4. Spawn: live PEB->ProcessParameters->Environment + fault-safe fallback + job rollback ---- */

static PVOID *get_peb_env_slot(void)
{
#ifdef _WIN64
    BYTE *peb = (BYTE *)__readgsqword(0x60);
    BYTE *pp = *(BYTE **)(peb + 0x20);
    return (PVOID *)(pp + 0x80);
#else
    BYTE *peb = (BYTE *)__readfsdword(0x30);
    BYTE *pp = *(BYTE **)(peb + 0x10);
    return (PVOID *)(pp + 0x48);
#endif
}

static int run_child_arg(const WCHAR *arg)
{
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" %ls", self, arg);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return -1;
    DWORD w = WaitForSingleObject(pi.hProcess, 10000);
    DWORD code = 999;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (w == WAIT_OBJECT_0) ? (int)code : -2;
}

static volatile LONG g_env_race_stop = 0;
static DWORD WINAPI env_mutator_thread(void *p)
{
    (void)p;
    const WCHAR *short_v = L"S1";
    const WCHAR *long_v = L"LONG_VALUE_FOR_PEB_ENV_REALLOC_STRESS_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789";
    for (int i = 0; !InterlockedCompareExchange(&g_env_race_stop, 0, 0); i++) {
        SetEnvironmentVariableW(L"TITANIA_WAVEQ_RACE", (i & 1) ? long_v : short_v);
        if ((i & 15) == 0) SetEnvironmentVariableW(L"TITANIA_WAVEQ_RACE2", (i & 16) ? long_v : NULL);
    }
    return 0;
}

static void test_spawn_peb_env_and_job(void)
{
    /* 4a. Live PEB->ProcessParameters->Environment without touching host tt_env[] */
    PVOID *env_slot = get_peb_env_slot();
    PVOID orig_env = *env_slot;

    WCHAR *custom_env = (WCHAR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(custom_env != NULL, "VirtualAlloc custom_env");
    if (custom_env) {
        const WCHAR e1[] = L"TITANIA_WAVEQ_PEB_ENV=LIVE_PEB_OK_1439";
        const WCHAR e2[] = L"SystemRoot=C:\\Windows";
        WCHAR *dst = custom_env;
        memcpy(dst, e1, sizeof e1); dst += sizeof(e1) / sizeof(WCHAR);
        memcpy(dst, e2, sizeof e2); dst += sizeof(e2) / sizeof(WCHAR);
        *dst = 0;

        *env_slot = custom_env;
        int rc = run_child_arg(L"--check-peb-env");
        *env_slot = orig_env;
        CHECK(rc == 0, "child saw live PEB Environment (rc=%d)", rc);
        VirtualFree(custom_env, 0, MEM_RELEASE);
    }

    /* 4b. Unreadable PEB->ProcessParameters->Environment falls back safely to tt_env[] */
    SetEnvironmentVariableW(L"TITANIA_WAVEQ_FALLBACK", L"SHADOW_OK");
    *env_slot = (PVOID)(uintptr_t)0x1234;
    int rc_fb = run_child_arg(L"--check-peb-fallback");
    *env_slot = orig_env;
    CHECK(rc_fb == 0, "unreadable PEB Environment fell back cleanly (rc=%d)", rc_fb);
    SetEnvironmentVariableW(L"TITANIA_WAVEQ_FALLBACK", NULL);

    /* 4c. Concurrent SetEnvironmentVariableW + CreateProcessW (tt_env_lock serialization) */
    g_env_race_stop = 0;
    HANDLE mt = CreateThread(NULL, 0, env_mutator_thread, NULL, 0, NULL);
    CHECK(mt != NULL, "spawn env_mutator_thread");
    for (int i = 0; i < 6; i++) {
        int rc_r = run_child_arg(L"--noop");
        CHECK(rc_r == 0, "concurrent SetEnvironmentVariableW + CreateProcessW #%d (rc=%d)", i, rc_r);
    }
    InterlockedExchange(&g_env_race_stop, 1);
    if (mt) {
        CHECK(WaitForSingleObject(mt, 5000) == WAIT_OBJECT_0, "env_mutator_thread joined");
        CloseHandle(mt);
    }
    SetEnvironmentVariableW(L"TITANIA_WAVEQ_RACE", NULL);
    SetEnvironmentVariableW(L"TITANIA_WAVEQ_RACE2", NULL);

    /* 4d. CreateProcessW job assignment failure rollback (in child so our process stays unassigned) */
    int rc_job = run_child_arg(L"--check-job-rollback");
    CHECK(rc_job == 0, "CreateProcessW job-limit rollback cleanly failed & closed handles (rc=%d)", rc_job);
}

/* ---- 5. Misc: CoTaskMem* fast path + IMallocSpy slow path + SHCreateDirectoryExW ---- */

typedef struct {
    const IMallocSpyVtbl *lpVtbl;
    LONG refs;
    int pre_alloc, post_alloc, pre_realloc, post_realloc, pre_free, post_free;
} TestSpy;

static HRESULT STDMETHODCALLTYPE spy_qi(IMallocSpy *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMallocSpy)) {
        *ppv = This;
        InterlockedIncrement(&((TestSpy *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE spy_addref(IMallocSpy *This) { return (ULONG)InterlockedIncrement(&((TestSpy *)This)->refs); }
static ULONG STDMETHODCALLTYPE spy_release(IMallocSpy *This) { return (ULONG)InterlockedDecrement(&((TestSpy *)This)->refs); }
static SIZE_T STDMETHODCALLTYPE spy_pre_alloc(IMallocSpy *This, SIZE_T cb) { ((TestSpy *)This)->pre_alloc++; return cb; }
static void *STDMETHODCALLTYPE spy_post_alloc(IMallocSpy *This, void *p) { ((TestSpy *)This)->post_alloc++; return p; }
static void *STDMETHODCALLTYPE spy_pre_free(IMallocSpy *This, void *p, BOOL f) { (void)f; ((TestSpy *)This)->pre_free++; return p; }
static void STDMETHODCALLTYPE spy_post_free(IMallocSpy *This, BOOL f) { (void)f; ((TestSpy *)This)->post_free++; }
static SIZE_T STDMETHODCALLTYPE spy_pre_realloc(IMallocSpy *This, void *p, SIZE_T cb, void **ppNew, BOOL f)
{
    (void)f; ((TestSpy *)This)->pre_realloc++; *ppNew = p; return cb;
}
static void *STDMETHODCALLTYPE spy_post_realloc(IMallocSpy *This, void *p, BOOL f) { (void)f; ((TestSpy *)This)->post_realloc++; return p; }
static void *STDMETHODCALLTYPE spy_pre_getsize(IMallocSpy *This, void *p, BOOL f) { (void)This; (void)f; return p; }
static SIZE_T STDMETHODCALLTYPE spy_post_getsize(IMallocSpy *This, SIZE_T cb, BOOL f) { (void)This; (void)f; return cb; }
static void *STDMETHODCALLTYPE spy_pre_didalloc(IMallocSpy *This, void *p, BOOL f) { (void)This; (void)f; return p; }
static int STDMETHODCALLTYPE spy_post_didalloc(IMallocSpy *This, void *p, BOOL f, int r) { (void)This; (void)p; (void)f; return r; }
static void STDMETHODCALLTYPE spy_pre_min(IMallocSpy *This) { (void)This; }
static void STDMETHODCALLTYPE spy_post_min(IMallocSpy *This) { (void)This; }

static const IMallocSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release,
    spy_pre_alloc, spy_post_alloc, spy_pre_free, spy_post_free,
    spy_pre_realloc, spy_post_realloc, spy_pre_getsize, spy_post_getsize,
    spy_pre_didalloc, spy_post_didalloc, spy_pre_min, spy_post_min
};

static void test_misc_cotaskmem_and_shdir(void)
{
    /* 5a. Fast path (no spy) */
    char *p = (char *)CoTaskMemAlloc(64);
    CHECK(p != NULL, "CoTaskMemAlloc fast path");
    if (p) {
        memset(p, 0x5A, 64);
        p = (char *)CoTaskMemRealloc(p, 256);
        CHECK(p != NULL && p[0] == 0x5A && p[63] == 0x5A, "CoTaskMemRealloc grow fast path");
        CHECK(CoTaskMemRealloc(p, 0) == NULL, "CoTaskMemRealloc(p, 0) frees");
    }
    void *p2 = CoTaskMemRealloc(NULL, 32);
    CHECK(p2 != NULL, "CoTaskMemRealloc(NULL, 32)");
    CoTaskMemFree(p2);
    CoTaskMemFree(NULL);

    /* 5b. Slow path (IMallocSpy active) */
    TestSpy spy;
    memset(&spy, 0, sizeof spy);
    spy.lpVtbl = &g_spy_vtbl;
    spy.refs = 1;
    CHECK(CoRegisterMallocSpy((IMallocSpy *)&spy) == S_OK, "CoRegisterMallocSpy");
    void *sp = CoTaskMemAlloc(48);
    CHECK(sp != NULL, "CoTaskMemAlloc with spy");
    sp = CoTaskMemRealloc(sp, 96);
    CHECK(sp != NULL, "CoTaskMemRealloc with spy");
    CoTaskMemFree(sp);
    CHECK(spy.pre_alloc >= 1 && spy.post_alloc >= 1, "spy alloc callbacks fired (%d/%d)", spy.pre_alloc, spy.post_alloc);
    CHECK(spy.pre_realloc >= 1 && spy.post_realloc >= 1, "spy realloc callbacks fired (%d/%d)", spy.pre_realloc, spy.post_realloc);
    CHECK(spy.pre_free >= 1 && spy.post_free >= 1, "spy free callbacks fired (%d/%d)", spy.pre_free, spy.post_free);
    CHECK(CoRevokeMallocSpy() == S_OK, "CoRevokeMallocSpy");
    int before_a = spy.pre_alloc;
    void *p3 = CoTaskMemAlloc(32);
    CoTaskMemFree(p3);
    CHECK(spy.pre_alloc == before_a, "fast path resumed after CoRevokeMallocSpy");

    /* 5c. SHCreateDirectoryExW symlink & non-dir hardening */
    WCHAR base[MAX_PATH], regf[MAX_PATH], regf_sub[MAX_PATH], tgt[MAX_PATH], lnk[MAX_PATH], lnk_sub[MAX_PATH], tgt_sub[MAX_PATH], ok_sub[MAX_PATH];
    GetTempPathW(MAX_PATH, base);
    wcscat(base, L"waveq1439_shdir");
    swprintf(regf, MAX_PATH, L"%ls\\regfile", base);
    swprintf(regf_sub, MAX_PATH, L"%ls\\regfile\\sub", base);
    swprintf(tgt, MAX_PATH, L"%ls\\target", base);
    swprintf(lnk, MAX_PATH, L"%ls\\link", base);
    swprintf(lnk_sub, MAX_PATH, L"%ls\\link\\escaped", base);
    swprintf(tgt_sub, MAX_PATH, L"%ls\\target\\escaped", base);
    swprintf(ok_sub, MAX_PATH, L"%ls\\a\\b\\c", base);

    RemoveDirectoryW(tgt_sub); RemoveDirectoryW(lnk); RemoveDirectoryW(tgt);
    DeleteFileW(regf);
    CreateDirectoryW(base, NULL);
    CreateDirectoryW(tgt, NULL);

    HANDLE hf = CreateFileW(regf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create regfile");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    LONG r_file = SHCreateDirectoryExW(NULL, regf, NULL);
    /* Win11 26100 (S127-WO-21): existing regular file at final path returns ERROR_ALREADY_EXISTS (183). */
    CHECK(r_file == ERROR_ALREADY_EXISTS, "SHCreateDirectoryExW over regular file expected 183, got %ld", r_file);
    LONG r_fsub = SHCreateDirectoryExW(NULL, regf_sub, NULL);
    CHECK(r_fsub == ERROR_PATH_NOT_FOUND, "SHCreateDirectoryExW under regular file expected 3, got %ld", r_fsub);

    CHECK(CreateSymbolicLinkW(lnk, tgt, SYMBOLIC_LINK_FLAG_DIRECTORY), "create dir symlink err=%lu", GetLastError());
    LONG r_lsub = SHCreateDirectoryExW(NULL, lnk_sub, NULL);
    CHECK(r_lsub == ERROR_PATH_NOT_FOUND, "SHCreateDirectoryExW through symlink must fail (got %ld)", r_lsub);
    CHECK(GetFileAttributesW(tgt_sub) == INVALID_FILE_ATTRIBUTES, "symlink target must not have escaped subdir");
    LONG r_lnk = SHCreateDirectoryExW(NULL, lnk, NULL);
    CHECK(r_lnk == ERROR_PATH_NOT_FOUND, "SHCreateDirectoryExW on symlink itself must fail (got %ld)", r_lnk);

    CHECK(SHCreateDirectoryExW(NULL, ok_sub, NULL) == ERROR_SUCCESS, "SHCreateDirectoryExW recursive create");
    CHECK(SHCreateDirectoryExW(NULL, ok_sub, NULL) == ERROR_ALREADY_EXISTS, "SHCreateDirectoryExW existing real dir");

    /* 5d. Symlinked dosdevices/<letter>: drive root MUST allow SHCreateDirectoryExW inside the drive,
     * while symlinks inside that drive MUST still be blocked! */
    WCHAR pfx[MAX_PATH] = { 0 };
    DWORD drives = GetLogicalDrives();
    WCHAR drv = 0;
    for (WCHAR l = L'Y'; l >= L'Q' && !drv; l--) if (!(drives & (1u << (l - L'A')))) drv = l;
    if (GetEnvironmentVariableW(L"WAVEQ_PFX", pfx, MAX_PATH) && drv) {
        for (WCHAR *q = pfx; *q; q++) if (*q == L'/') *q = L'\\';
        WCHAR drv_tgt[MAX_PATH], dos_dir[MAX_PATH + 32], drv_lnk[MAX_PATH + 40];
        swprintf(drv_tgt, MAX_PATH, L"%ls\\drv_root", base);
        swprintf(dos_dir, MAX_PATH + 32, L"Z:%ls\\dosdevices", pfx);
        swprintf(drv_lnk, MAX_PATH + 40, L"Z:%ls\\dosdevices\\%lc:", pfx, (WCHAR)(drv + 32));
        CreateDirectoryW(drv_tgt, NULL);
        CreateDirectoryW(dos_dir, NULL);
        RemoveDirectoryW(drv_lnk);
        CHECK(CreateSymbolicLinkW(drv_lnk, drv_tgt, SYMBOLIC_LINK_FLAG_DIRECTORY),
              "CreateSymbolicLinkW dosdevices/%lc: err=%lu", (WCHAR)(drv + 32), GetLastError());
        WCHAR d_sub[64], d_in_lnk[64], d_in_tgt[64], d_esc[64], d_esc_real[64];
        swprintf(d_sub, 64, L"%lc:\\sub1\\sub2", drv);
        swprintf(d_in_tgt, 64, L"%lc:\\sub1", drv);
        swprintf(d_in_lnk, 64, L"%lc:\\inlink", drv);
        swprintf(d_esc, 64, L"%lc:\\inlink\\escaped", drv);
        swprintf(d_esc_real, 64, L"%lc:\\sub1\\escaped", drv);
        CHECK(SHCreateDirectoryExW(NULL, d_sub, NULL) == ERROR_SUCCESS,
              "SHCreateDirectoryExW under symlinked drive root %ls", d_sub);
        CHECK(SHCreateDirectoryExW(NULL, d_sub, NULL) == ERROR_ALREADY_EXISTS,
              "SHCreateDirectoryExW existing dir under symlinked drive root");
        CHECK(CreateSymbolicLinkW(d_in_lnk, d_in_tgt, SYMBOLIC_LINK_FLAG_DIRECTORY), "create inner symlink in drive");
        CHECK(SHCreateDirectoryExW(NULL, d_esc, NULL) == ERROR_PATH_NOT_FOUND,
              "SHCreateDirectoryExW through inner symlink inside drive must fail");
        CHECK(GetFileAttributesW(d_esc_real) == INVALID_FILE_ATTRIBUTES,
              "inner symlink inside drive must not be traversed");
        RemoveDirectoryW(d_in_lnk);
        RemoveDirectoryW(d_sub);
        RemoveDirectoryW(d_in_tgt);
        RemoveDirectoryW(drv_lnk);
        RemoveDirectoryW(drv_tgt);
    }

    RemoveDirectoryW(ok_sub);
    swprintf(ok_sub, MAX_PATH, L"%ls\\a\\b", base); RemoveDirectoryW(ok_sub);
    swprintf(ok_sub, MAX_PATH, L"%ls\\a", base); RemoveDirectoryW(ok_sub);
    RemoveDirectoryW(lnk); RemoveDirectoryW(tgt); DeleteFileW(regf); RemoveDirectoryW(base);
}

/* ---- 6. Kernel32: GetErrorMode / GetThreadErrorMode ---- */

static void test_error_modes(void)
{
    UINT orig_p = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    CHECK(GetErrorMode() == (SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX), "GetErrorMode round-trip");
    SetErrorMode(orig_p);
    CHECK(GetErrorMode() == orig_p, "GetErrorMode restored");

    DWORD orig_t = 0;
    CHECK(SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX, &orig_t),
          "SetThreadErrorMode set");
    CHECK(GetThreadErrorMode() == (SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX),
          "GetThreadErrorMode all flags");
    CHECK(SetThreadErrorMode(orig_t, NULL), "SetThreadErrorMode restore");
    CHECK(GetThreadErrorMode() == orig_t, "GetThreadErrorMode restored");
}

/* ---- 7. NTDLL: probe-before-handle & handle-before-optional-timeout & ABA ---- */

typedef NTSTATUS (WINAPI *pNtSetInfoSymLink_t)(HANDLE, ULONG, const void *, ULONG);
typedef NTSTATUS (WINAPI *pNtNotifyChangeSession_t)(HANDLE, ULONG, const LONGLONG *, ULONG, ULONG, ULONG, const void *, ULONG);
typedef NTSTATUS (WINAPI *pNtAcquireCrossVmMutant_t)(HANDLE, const LONGLONG *);
typedef NTSTATUS (WINAPI *pNtSubmitIoRing_t)(HANDLE, ULONG, ULONG, const LONGLONG *);
typedef NTSTATUS (WINAPI *pNtQueryOpenSubKeys_t)(const OA_ *, ULONG *);
typedef NTSTATUS (WINAPI *pNtCreatePrivateNamespace_t)(HANDLE *, ACCESS_MASK, const OA_ *, const void *);
typedef NTSTATUS (WINAPI *pNtOpenPrivateNamespace_t)(HANDLE *, ACCESS_MASK, const OA_ *, const void *);

static void test_ntdll_probes_and_aba(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtSetInfoSymLink_t pSISL = (pNtSetInfoSymLink_t)(void *)GetProcAddress(nt, "NtSetInformationSymbolicLink");
    pNtNotifyChangeSession_t pNCS = (pNtNotifyChangeSession_t)(void *)GetProcAddress(nt, "NtNotifyChangeSession");
    pNtAcquireCrossVmMutant_t pACVM = (pNtAcquireCrossVmMutant_t)(void *)GetProcAddress(nt, "NtAcquireCrossVmMutant");
    pNtSubmitIoRing_t pSub = (pNtSubmitIoRing_t)(void *)GetProcAddress(nt, "NtSubmitIoRing");
    pNtQueryOpenSubKeys_t pQOSK = (pNtQueryOpenSubKeys_t)(void *)GetProcAddress(nt, "NtQueryOpenSubKeys");

    CHECK(pSISL && pNCS && pACVM && pSub && pQOSK, "resolved ntdll syscalls");
    if (!pSISL || !pNCS || !pACVM || !pSub || !pQOSK) return;

    /* Probe-before-handle on NtSetInformationSymbolicLink */
    NTSTATUS st = pSISL((HANDLE)(ULONG_PTR)0xDEAD1234, 1, (const void *)(ULONG_PTR)0x10, 4);
    CHECK(st == ST_ACCESS_VIOLATION, "NtSetInformationSymbolicLink bad ptr + bad handle => %#lx", (unsigned long)st);
    st = pSISL((HANDLE)(LONG_PTR)-1, 1, (const void *)(ULONG_PTR)0x10, 4);
    CHECK(st == ST_ACCESS_VIOLATION, "NtSetInformationSymbolicLink bad ptr + pseudo handle => %#lx", (unsigned long)st);

    /* Probe-before-handle on NtNotifyChangeSession */
    LONGLONG ts = 12345LL;
    st = pNCS((HANDLE)(ULONG_PTR)0xDEAD1234, 1, (const LONGLONG *)(ULONG_PTR)0x10, 1, 2, 1, NULL, 0);
    CHECK(st == ST_ACCESS_VIOLATION, "NtNotifyChangeSession bad ts + bad handle => %#lx", (unsigned long)st);
    st = pNCS((HANDLE)(ULONG_PTR)0xDEAD1234, 1, &ts, 1, 2, 1, (const void *)(ULONG_PTR)0x10, 16);
    CHECK(st == ST_ACCESS_VIOLATION, "NtNotifyChangeSession bad payload + bad handle => %#lx", (unsigned long)st);

    /* Handle-before-optional-timeout preserved on NtAcquireCrossVmMutant & NtSubmitIoRing */
    st = pACVM((HANDLE)(ULONG_PTR)0xDEAD1234, (const LONGLONG *)(ULONG_PTR)0x10);
    CHECK(st == ST_INVALID_HANDLE, "NtAcquireCrossVmMutant handle-before-timeout => %#lx", (unsigned long)st);
    st = pSub((HANDLE)(ULONG_PTR)0xDEAD1234, 0, 0, (const LONGLONG *)(ULONG_PTR)0x10);
    CHECK(st == ST_INVALID_HANDLE, "NtSubmitIoRing handle-before-timeout => %#lx", (unsigned long)st);

    /* NtQueryOpenSubKeys on HKLM\SOFTWARE hive root */
    WCHAR hklm[] = L"\\REGISTRY\\MACHINE\\SOFTWARE";
    US_ us = { (USHORT)(wcslen(hklm) * 2), (USHORT)((wcslen(hklm) + 1) * 2), hklm };
    OA_ oa = { sizeof(OA_), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    ULONG cnt = 0xFFFFFFFFu;
    st = pQOSK(&oa, &cnt);
    CHECK(st == ST_SUCCESS && cnt != 0xFFFFFFFFu, "NtQueryOpenSubKeys => %#lx cnt=%lu", (unsigned long)st, cnt);
}

/* ---- 8. OLE32 Propset: depth cap (>16) & scalar fast paths ---- */

static void test_propvariant(void)
{
    /* 8a. Scalar fast paths (incl. self-copy & VT_HRESULT rejection) */
    PROPVARIANT s, d;
    PropVariantInit(&s);
    PropVariantInit(&d);
    s.vt = VT_UI8;
    s.uhVal.QuadPart = 0x1122334455667788ULL;
    CHECK(PropVariantCopy(&d, &s) == S_OK && d.vt == VT_UI8 && d.uhVal.QuadPart == 0x1122334455667788ULL,
          "PropVariantCopy VT_UI8 fast path");
    CHECK(PropVariantCopy(&d, &d) == S_OK && d.vt == VT_UI8 && d.uhVal.QuadPart == 0x1122334455667788ULL,
          "PropVariantCopy scalar self-copy");
    CHECK(PropVariantClear(&d) == S_OK && d.vt == VT_EMPTY && d.uhVal.QuadPart == 0,
          "PropVariantClear VT_UI8 fast path");

    /* VT_HRESULT (25) is NOT a valid PROPVARIANT scalar on Win11 */
    PROPVARIANT hrv;
    PropVariantInit(&hrv);
    hrv.vt = VT_HRESULT;
    hrv.scode = E_FAIL;
    PropVariantInit(&d);
    CHECK(PropVariantCopy(&d, &hrv) == DISP_E_BADVARTYPE,
          "PropVariantCopy VT_HRESULT must fail with DISP_E_BADVARTYPE (got %#lx)", (unsigned long)PropVariantCopy(&d, &hrv));
    HRESULT hr_clr = PropVariantClear(&hrv);
    CHECK(hr_clr == STG_E_INVALIDPARAMETER,
          "PropVariantClear VT_HRESULT must fail with STG_E_INVALIDPARAMETER (got %#lx)", (unsigned long)hr_clr);

    s.vt = VT_FILETIME;
    s.filetime.dwLowDateTime = 0xAABBCCDD;
    s.filetime.dwHighDateTime = 0x12345678;
    CHECK(PropVariantCopy(&d, &s) == S_OK && d.vt == VT_FILETIME &&
          d.filetime.dwLowDateTime == 0xAABBCCDD && d.filetime.dwHighDateTime == 0x12345678,
          "PropVariantCopy VT_FILETIME fast path");
    CHECK(PropVariantClear(&d) == S_OK && d.vt == VT_EMPTY, "PropVariantClear VT_FILETIME fast path");

    /* Non-scalar slow path still deep-copies */
    s.vt = VT_LPWSTR;
    s.pwszVal = (LPWSTR)L"WaveQ1439Prop";
    CHECK(PropVariantCopy(&d, &s) == S_OK && d.vt == VT_LPWSTR && d.pwszVal != s.pwszVal &&
          wcscmp(d.pwszVal, L"WaveQ1439Prop") == 0, "PropVariantCopy VT_LPWSTR slow path");
    CHECK(PropVariantClear(&d) == S_OK && d.vt == VT_EMPTY, "PropVariantClear VT_LPWSTR slow path");

    /* 8b. Cyclic VT_VECTOR | VT_VARIANT must NOT stack-overflow */
    PROPVARIANT cyc;
    PropVariantInit(&cyc);
    cyc.vt = VT_VECTOR | VT_VARIANT;
    cyc.capropvar.cElems = 1;
    cyc.capropvar.pElems = &cyc;
    PropVariantInit(&d);
    HRESULT hr_cp = PropVariantCopy(&d, &cyc);
    CHECK(FAILED(hr_cp), "PropVariantCopy cyclic must fail cleanly (hr=%#lx)", (unsigned long)hr_cp);
    HRESULT hr_cl = PropVariantClear(&cyc);
    CHECK(FAILED(hr_cl), "PropVariantClear cyclic must fail cleanly (hr=%#lx)", (unsigned long)hr_cl);

    /* 8c. Deep (>16) nested chain must fail cleanly, while depth 3 succeeds */
    PROPVARIANT chain[20];
    for (int i = 0; i < 19; i++) {
        PropVariantInit(&chain[i]);
        chain[i].vt = VT_VECTOR | VT_VARIANT;
        chain[i].capropvar.cElems = 1;
        chain[i].capropvar.pElems = &chain[i + 1];
    }
    PropVariantInit(&chain[19]);
    chain[19].vt = VT_I4;
    chain[19].lVal = 777;
    PropVariantInit(&d);
    CHECK(FAILED(PropVariantCopy(&d, &chain[0])), "PropVariantCopy depth 19 must fail");
    CHECK(FAILED(PropVariantClear(&chain[0])), "PropVariantClear depth 19 must fail");

    /* Valid depth 3 succeeds */
    PropVariantInit(&d);
    CHECK(PropVariantCopy(&d, &chain[16]) == S_OK, "PropVariantCopy depth 3 must succeed");
    CHECK(PropVariantClear(&d) == S_OK && d.vt == VT_EMPTY, "PropVariantClear depth 3 must succeed");

    /* 8d. Depth-6 nested VT_VECTOR | VT_VARIANT WriteMultiple + ReadMultiple round-trip
     * (verifies pv_probe_readable and put_value/put_elem do not double-increment depth or truncate). */
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile for depth-6 propset hr=%#lx", (unsigned long)hr);
    if (stg) {
        IPropertySetStorage *pss = NULL;
        hr = StgCreatePropSetStg(stg, 0, &pss);
        CHECK(hr == S_OK && pss != NULL, "StgCreatePropSetStg hr=%#lx", (unsigned long)hr);
        if (pss) {
            static const GUID fmtid = { 0x14391439, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };
            IPropertyStorage *ps = NULL;
            hr = IPropertySetStorage_Create(pss, &fmtid, NULL, PROPSETFLAG_DEFAULT,
                                            STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
            CHECK(hr == S_OK && ps != NULL, "IPropertySetStorage_Create hr=%#lx", (unsigned long)hr);
            if (ps) {
                PROPSPEC spec;
                spec.ulKind = PRSPEC_PROPID;
                spec.propid = 2;
                /* chain[13]..chain[19] is depth 6 (6 nested VT_VECTOR|VT_VARIANT layers around VT_I4=777) */
                hr = IPropertyStorage_WriteMultiple(ps, 1, &spec, &chain[13], 2);
                CHECK(hr == S_OK, "WriteMultiple depth-6 VT_VECTOR|VT_VARIANT hr=%#lx", (unsigned long)hr);
                hr = IPropertyStorage_Commit(ps, STGC_DEFAULT);
                CHECK(hr == S_OK, "Commit depth-6 propset hr=%#lx", (unsigned long)hr);
                PROPVARIANT out;
                PropVariantInit(&out);
                hr = IPropertyStorage_ReadMultiple(ps, 1, &spec, &out);
                CHECK(hr == S_OK, "ReadMultiple depth-6 VT_VECTOR|VT_VARIANT hr=%#lx", (unsigned long)hr);
                if (hr == S_OK) {
                    const PROPVARIANT *cur = &out;
                    int ok_depth = 1;
                    for (int lvl = 0; lvl < 6; lvl++) {
                        if (cur->vt != (VT_VECTOR | VT_VARIANT) || cur->capropvar.cElems != 1 || !cur->capropvar.pElems) {
                            ok_depth = 0;
                            break;
                        }
                        cur = &cur->capropvar.pElems[0];
                    }
                    CHECK(ok_depth && cur->vt == VT_I4 && cur->lVal == 777,
                          "depth-6 ReadMultiple round-trip intact (ok=%d vt=%u val=%ld)", ok_depth, cur->vt, cur->lVal);
                    CHECK(PropVariantClear(&out) == S_OK, "PropVariantClear depth-6 ReadMultiple output");
                }
                IPropertyStorage_Release(ps);
            }
            IPropertySetStorage_Release(pss);
        }
        IStorage_Release(stg);
    }
}

int main(void)
{
    const WCHAR *cmd = GetCommandLineW();
    if (wcsstr(cmd, L"--check-peb-env")) {
        WCHAR buf[128] = { 0 };
        DWORD n = GetEnvironmentVariableW(L"TITANIA_WAVEQ_PEB_ENV", buf, 128);
        return (n > 0 && wcscmp(buf, L"LIVE_PEB_OK_1439") == 0) ? 0 : 1;
    }
    if (wcsstr(cmd, L"--check-peb-fallback")) {
        WCHAR buf[128] = { 0 };
        DWORD n = GetEnvironmentVariableW(L"TITANIA_WAVEQ_FALLBACK", buf, 128);
        return (n > 0 && wcscmp(buf, L"SHADOW_OK") == 0) ? 0 : 2;
    }
    if (wcsstr(cmd, L"--check-job-rollback")) {
        HANDLE job = CreateJobObjectW(NULL, NULL);
        if (!job) return 10;
        JOBOBJECT_BASIC_LIMIT_INFORMATION bli;
        memset(&bli, 0, sizeof bli);
        bli.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        bli.ActiveProcessLimit = 1;
        if (!SetInformationJobObject(job, JobObjectBasicLimitInformation, &bli, sizeof bli)) return 11;
        if (!AssignProcessToJobObject(job, GetCurrentProcess())) return 12;
        WCHAR self[MAX_PATH], c[MAX_PATH + 32];
        GetModuleFileNameW(NULL, self, MAX_PATH);
        swprintf(c, MAX_PATH + 32, L"\"%ls\" --noop", self);
        STARTUPINFOW si; PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessW(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CloseHandle(job);
        if (ok) {
            TerminateProcess(pi.hProcess, 0);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return 13;
        }
        return (pi.hProcess == NULL && pi.hThread == NULL) ? 0 : 14;
    }
    if (wcsstr(cmd, L"--noop")) return 0;

    test_registry();
    test_services();
    test_sync_and_openproc();
    test_spawn_peb_env_and_job();
    test_misc_cotaskmem_and_shdir();
    test_error_modes();
    test_ntdll_probes_and_aba();
    test_propvariant();

    if (g_fail) {
        fprintf(stderr, "TEST_HUNT6_WAVE_Q_1439 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_HUNT6_WAVE_Q_1439 OK\n");
    return 0;
}
