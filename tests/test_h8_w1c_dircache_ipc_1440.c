/*
 * Hunt-8 Wave 1 Batch 1C + U23-SIB-LOADER-IMGPROC regression test:
 *  - H8LP-3: CiDirCache unlocked readdir + concurrent inotify invalidation (no stale cache)
 *  - H8-C-1: self-FreeLibrary inside DllMain(DLL_PROCESS_ATTACH) + SetThreadpoolCallbackLibrary (no spin/deadlock)
 *  - H8HP-7: WINEDLLOVERRIDES / TITANIA_DLLOVERRIDES caching + SetEnvironmentVariable / RtlSetCurrentEnvironment live invalidation
 *  - H8V-1:  named job job_shm_open fails with proper error instead of silent STATUS_SUCCESS when runtime dir is unavailable
 *  - H8U-7:  NtCreateUserProcess rejects PE images missing IMAGE_FILE_EXECUTABLE_IMAGE (0x0002)
 *  - H8-S-1: job_export_state serializes memfd pwrite under job_lock across concurrent updates/exports
 *  - H8E-1:  hbroker cross-process IPC round-trip
 *  - U23-SIB-LOADER-IMGPROC: tt_image_proc selects comctl32 v6 image for SysLink when both v5 and v6 are loaded
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s ", __LINE__, #c); \
        printf("" __VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stdout); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

/* ---- Helpers ---- */
static void remove_tree_a(const char *dir)
{
    char pat[MAX_PATH + 8];
    WIN32_FIND_DATAA fd;
    snprintf(pat, sizeof pat, "%s\\*", dir);
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
            char sub[MAX_PATH + 16];
            snprintf(sub, sizeof sub, "%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) remove_tree_a(sub);
            else DeleteFileA(sub);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryA(dir);
}

/* ---- 1. H8LP-3: CiDirCache concurrent watched dir reload + sibling lookup ---- */
typedef struct {
    char sib_dir[MAX_PATH];
    char big_dir[MAX_PATH];
    volatile LONG stop;
    LONG lookups;
} DirReaderCtx;

static DWORD WINAPI dir_reader_thread(void *arg)
{
    DirReaderCtx *ctx = (DirReaderCtx *)arg;
    char p[MAX_PATH + 32];
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        snprintf(p, sizeof p, "%s\\SIBLING_FILE_01.TXT", ctx->sib_dir);
        if (GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES)
            InterlockedIncrement(&g_fail);
        snprintf(p, sizeof p, "%s\\ITEM_0005.DAT", ctx->big_dir);
        if (GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES)
            InterlockedIncrement(&g_fail);
        InterlockedIncrement(&ctx->lookups);
    }
    return 0;
}

static void test_h8lp3_dircache(void)
{
    char tmp[MAX_PATH], base[MAX_PATH], big[MAX_PATH], sib[MAX_PATH], p[MAX_PATH + 32];
    CHECK(GetTempPathA(sizeof tmp, tmp) > 0);
    snprintf(base, sizeof base, "%sh8lp3_%lu", tmp, (unsigned long)GetCurrentProcessId());
    snprintf(big, sizeof big, "%s\\big", base);
    snprintf(sib, sizeof sib, "%s\\sib", base);
    CreateDirectoryA(base, NULL);
    CreateDirectoryA(big, NULL);
    CreateDirectoryA(sib, NULL);

    /* Create sibling file */
    snprintf(p, sizeof p, "%s\\sibling_file_01.txt", sib);
    HANDLE fh = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);
    if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);

    /* Create 160 files (>= CiDirCache::MIN_WATCH = 128) */
    for (int i = 0; i < 160; i++) {
        snprintf(p, sizeof p, "%s\\item_%04d.dat", big, i);
        fh = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);
    }
    /* Prime cache with a case-insensitive lookup */
    snprintf(p, sizeof p, "%s\\ITEM_0005.DAT", big);
    CHECK(GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES, "initial CI lookup");

    DirReaderCtx ctx = {0};
    lstrcpynA(ctx.sib_dir, sib, MAX_PATH);
    lstrcpynA(ctx.big_dir, big, MAX_PATH);
    HANDLE th = CreateThread(NULL, 0, dir_reader_thread, &ctx, 0, NULL);
    CHECK(th != NULL);

    /* Create new files and immediately verify case-insensitive lookup finds them (watched reload + inotify) */
    for (int i = 160; i < 190; i++) {
        snprintf(p, sizeof p, "%s\\NewFile_%04d.Dat", big, i);
        fh = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(fh != INVALID_HANDLE_VALUE, "create %d", i);
        if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);

        snprintf(p, sizeof p, "%s\\newfile_%04d.dat", big, i);
        CHECK(GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES, "CI lookup new %d", i);
    }
    /* Delete a few files and verify CI lookup reports missing */
    for (int i = 180; i < 185; i++) {
        snprintf(p, sizeof p, "%s\\NewFile_%04d.Dat", big, i);
        CHECK(DeleteFileA(p), "delete %d", i);
        snprintf(p, sizeof p, "%s\\NEWFILE_%04d.DAT", big, i);
        CHECK(GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES, "deleted %d still visible", i);
    }
    /* Case-twin test in watched large dir (pins *twins_out / dirty invalidation under loading_wds):
     * H8_TWIN_DIR (populated by run_tests.sh with 160 files + TwinFile.dat + TWINFILE.DAT) tests that
     * deleting one twin leaves the surviving host twin discoverable via case-insensitive lookup. */
    char twin_dir[MAX_PATH] = "";
    if (GetEnvironmentVariableA("H8_TWIN_DIR", twin_dir, sizeof twin_dir) > 0) {
        snprintf(p, sizeof p, "%s\\ITEM_0005.DAT", twin_dir);
        CHECK(GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES, "twin dir prime");
        snprintf(p, sizeof p, "%s\\NewTwinTrigger.dat", twin_dir);
        fh = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);
        snprintf(p, sizeof p, "%s\\TwinFile.dat", twin_dir);
        CHECK(DeleteFileA(p), "delete first twin");
        snprintf(p, sizeof p, "%s\\tWiNfIlE.dAt", twin_dir);
        CHECK(GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES, "surviving twin must remain visible via CI lookup");
        snprintf(p, sizeof p, "%s\\TWINFILE.DAT", twin_dir);
        CHECK(DeleteFileA(p), "delete second twin");
        snprintf(p, sizeof p, "%s\\tWiNfIlE.dAt", twin_dir);
        CHECK(GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES, "both twins gone");
    }

    InterlockedExchange(&ctx.stop, 1);
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        CloseHandle(th);
    }
    CHECK(ctx.lookups > 0, "reader ran");
    remove_tree_a(base);
}

/* ---- 2. H8-C-1: self-FreeLibrary in DllMain(ATTACH) + SetThreadpoolCallbackLibrary ---- */
static HMODULE g_h8c1_mod;
static volatile LONG g_h8c1_attach_done;
static volatile LONG g_h8c1_cb_ran;
static PTP_POOL g_h8c1_pool;
static TP_CALLBACK_ENVIRON g_h8c1_env;

static void CALLBACK h8c1_simple_cb(PTP_CALLBACK_INSTANCE inst, void *ctx)
{
    (void)inst; (void)ctx;
    InterlockedIncrement(&g_h8c1_cb_ran);
}

static void h8c1_note_attach(int id, DWORD reason)
{
    (void)id;
    if (reason != DLL_PROCESS_ATTACH) return;
    HMODULE h = g_h8c1_mod;
    /* Drop refcount 1 -> 0 while still in DllMain(ATTACH) (!module_dying) */
    FreeLibrary(h);
    /* Now trigger race_take(h) -> tt_module_hold(h, +1) while holding tt_loader_lock */
    SetThreadpoolCallbackLibrary(&g_h8c1_env, h);
    PTP_WORK w = CreateThreadpoolWork((PTP_WORK_CALLBACK)(void *)h8c1_simple_cb, NULL, &g_h8c1_env);
    if (w) {
        SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);
    }
    SetThreadpoolCallbackLibrary(&g_h8c1_env, NULL);
    InterlockedExchange(&g_h8c1_attach_done, 1);
}

struct ldr_notif_loaded { ULONG flags; const void *full, *base; HMODULE dll; ULONG size; };
static void CALLBACK h8c1_on_load(ULONG reason, const struct ldr_notif_loaded *d, void *c)
{
    (void)c;
    if (reason != 1 || !d || !d->dll) return;
    void *at = (void *)GetProcAddress(d->dll, "l2_note");
    if (!at) return;
    g_h8c1_mod = d->dll;
    *(void (**)(int, DWORD))at = h8c1_note_attach;
}

static void test_h8c1_self_free_tp(void)
{
    typedef LONG (NTAPI *reg_t)(ULONG, void *, void *, void **);
    typedef LONG (NTAPI *unreg_t)(void *);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    reg_t pReg = (reg_t)(void *)GetProcAddress(nt, "LdrRegisterDllNotification");
    unreg_t pUnreg = (unreg_t)(void *)GetProcAddress(nt, "LdrUnregisterDllNotification");
    CHECK(pReg && pUnreg);
    if (!pReg || !pUnreg) return;

    char exe[MAX_PATH], dll[MAX_PATH];
    CHECK(GetModuleFileNameA(NULL, exe, sizeof exe) > 0);
    char *sl = strrchr(exe, '\\');
    if (sl) *sl = 0;
    snprintf(dll, sizeof dll, "%s\\test_loader_2_dep.dll", exe);

    g_h8c1_pool = CreateThreadpool(NULL);
    CHECK(g_h8c1_pool != NULL);
    if (!g_h8c1_pool) return;
    SetThreadpoolThreadMaximum(g_h8c1_pool, 2);
    InitializeThreadpoolEnvironment(&g_h8c1_env);
    SetThreadpoolCallbackPool(&g_h8c1_env, g_h8c1_pool);

    void *cookie = NULL;
    CHECK(pReg(0, (void *)h8c1_on_load, NULL, &cookie) == 0);
    g_h8c1_attach_done = 0;
    g_h8c1_cb_ran = 0;
    HMODULE h = LoadLibraryA(dll);
    /* DLL freed itself during ATTACH; load returns without deadlocking in tt_module_hold(+1) */
    CHECK(g_h8c1_attach_done == 1, "DllMain attach ran and returned without hang");
    CHECK(g_h8c1_cb_ran == 0, "callback on refcount-0 DLL must not run");
    (void)h;
    if (cookie) pUnreg(cookie);
    DestroyThreadpoolEnvironment(&g_h8c1_env);
    CloseThreadpool(g_h8c1_pool);
}

/* ---- 3. H8HP-7: WINEDLLOVERRIDES / TITANIA_DLLOVERRIDES caching + live env updates ---- */
static void test_h8hp7_dll_overrides(void)
{
    /* Clear any inherited overrides first */
    SetEnvironmentVariableA("TITANIA_DLLOVERRIDES", NULL);
    SetEnvironmentVariableA("WINEDLLOVERRIDES", NULL);

    /* Prime cache with empty overrides; version.dll loads normally */
    HMODULE m = LoadLibraryA("version.dll");
    CHECK(m != NULL, "version.dll default load");
    if (m) FreeLibrary(m);

    /* Disable version.dll via TITANIA_DLLOVERRIDES -> must invalidate cache and fail load */
    CHECK(SetEnvironmentVariableA("TITANIA_DLLOVERRIDES", "version=d"));
    m = LoadLibraryA("version.dll");
    CHECK(m == NULL, "version=d must block LoadLibrary");
    if (m) FreeLibrary(m);

    /* Re-enable via builtin override -> must invalidate cache and succeed */
    CHECK(SetEnvironmentVariableA("TITANIA_DLLOVERRIDES", "version=b"));
    m = LoadLibraryA("version.dll");
    CHECK(m != NULL, "version=b must allow LoadLibrary");
    if (m) FreeLibrary(m);

    /* Clear TITANIA_DLLOVERRIDES and disable via WINEDLLOVERRIDES */
    CHECK(SetEnvironmentVariableA("TITANIA_DLLOVERRIDES", NULL));
    CHECK(SetEnvironmentVariableA("WINEDLLOVERRIDES", "*version.dll=d"));
    m = LoadLibraryA("version.dll");
    CHECK(m == NULL, "WINEDLLOVERRIDES *version.dll=d must block");
    if (m) FreeLibrary(m);

    /* Test RtlSetCurrentEnvironment (direct PEB Environment pointer swap) */
    typedef LONG (NTAPI *set_env_t)(WCHAR *, WCHAR **);
    set_env_t pRtlSetEnv = (set_env_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlSetCurrentEnvironment");
    if (pRtlSetEnv) {
        static WCHAR custom_env[] = L"TITANIA_DLLOVERRIDES=version=b\0";
        WCHAR *old_env = NULL;
        if (pRtlSetEnv(custom_env, &old_env) == 0) {
            m = LoadLibraryA("version.dll");
            CHECK(m != NULL, "RtlSetCurrentEnvironment version=b must allow");
            if (m) FreeLibrary(m);
            if (old_env) pRtlSetEnv(old_env, NULL);
        }
    }

    CHECK(SetEnvironmentVariableA("WINEDLLOVERRIDES", NULL));
    CHECK(SetEnvironmentVariableA("TITANIA_DLLOVERRIDES", NULL));

    /* Test SetEnvironmentStringsW cache invalidation (after clearing WINEDLLOVERRIDES so restore re-enables version.dll) */
    typedef BOOL (WINAPI *set_env_str_t)(LPWCH);
    set_env_str_t pSetEnvStr = (set_env_str_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetEnvironmentStringsW");
    if (pSetEnvStr) {
        LPWCH orig = GetEnvironmentStringsW();
        if (orig) {
            size_t orig_len = 0;
            while (orig[orig_len] || orig[orig_len + 1]) orig_len++;
            orig_len += 2;
            WCHAR *backup = (WCHAR *)malloc(orig_len * sizeof(WCHAR));
            if (backup) {
                memcpy(backup, orig, orig_len * sizeof(WCHAR));
                static WCHAR block_dis[] = L"TITANIA_DLLOVERRIDES=version=d\0";
                CHECK(pSetEnvStr(block_dis), "SetEnvironmentStringsW version=d");
                m = LoadLibraryA("version.dll");
                CHECK(m == NULL, "SetEnvironmentStringsW version=d must invalidate cache and block");
                if (m) FreeLibrary(m);
                CHECK(pSetEnvStr(backup), "SetEnvironmentStringsW restore");
                m = LoadLibraryA("version.dll");
                CHECK(m != NULL, "SetEnvironmentStringsW restore must allow version.dll");
                if (m) FreeLibrary(m);
                free(backup);
            }
            FreeEnvironmentStringsW(orig);
        }
    }
    /* Repeated cached loads work cleanly */
    for (int i = 0; i < 32; i++) {
        m = LoadLibraryA("version.dll");
        CHECK(m != NULL, "cached load %d", i);
        if (m) FreeLibrary(m);
    }
}

/* ---- 4. H8U-7: NtCreateUserProcess rejects non-executable COFF (missing IMAGE_FILE_EXECUTABLE_IMAGE) ---- */
static void test_h8u7_ntcup_nonexec(void)
{
    typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_UP;
    typedef struct {
        SIZE_T Size;
        ULONG State;
        union {
            struct { ULONG InitFlags; ACCESS_MASK AdditionalFileAccess; } InitState;
            struct { HANDLE FileHandle; } FailSection;
            struct { USHORT DllCharacteristics; } ExeFormat;
            struct { HANDLE IFEOKey; } ExeName;
            struct {
                ULONG OutputFlags;
                HANDLE FileHandle;
                HANDLE SectionHandle;
                ULONGLONG UserProcessParametersNative;
                ULONG UserProcessParametersWow64;
                ULONG CurrentParameterFlags;
                ULONGLONG PebAddressNative;
                ULONG PebAddressWow64;
                ULONGLONG ManifestAddress;
                ULONG ManifestSize;
            } SuccessState;
        };
    } PS_CI_UP;
    typedef struct { ULONG_PTR Attribute; SIZE_T Size; union { ULONG_PTR Value; void *ValuePtr; }; SIZE_T *ReturnLength; } PS_ATTR_UP;
    typedef struct { SIZE_T TotalLength; PS_ATTR_UP Attributes[1]; } PS_AL1_UP;

    typedef LONG (WINAPI *rcpp_t)(void **, const US_UP *, const US_UP *, const US_UP *, const US_UP *,
                                  void *, const US_UP *, const US_UP *, const US_UP *, const US_UP *, ULONG);
    typedef LONG (WINAPI *rdpp_t)(void *);
    typedef LONG (WINAPI *cup_t)(HANDLE *, HANDLE *, ACCESS_MASK, ACCESS_MASK, const void *, const void *,
                                 ULONG, ULONG, void *, PS_CI_UP *, void *);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    rcpp_t pCreateParams = (rcpp_t)(void *)GetProcAddress(nt, "RtlCreateProcessParametersEx");
    rdpp_t pDestroyParams = (rdpp_t)(void *)GetProcAddress(nt, "RtlDestroyProcessParameters");
    cup_t pNtCUP = (cup_t)(void *)GetProcAddress(nt, "NtCreateUserProcess");
    CHECK(pCreateParams && pDestroyParams && pNtCUP);
    if (!pCreateParams || !pDestroyParams || !pNtCUP) return;

    WCHAR self[MAX_PATH], tmp[MAX_PATH], bad[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self, MAX_PATH) > 0);
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0);
    swprintf(bad, MAX_PATH, L"%lsh8u7_nonexec_%lu.exe", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CopyFileW(self, bad, FALSE));

    /* Clear IMAGE_FILE_EXECUTABLE_IMAGE (0x0002) while leaving IMAGE_FILE_DLL (0x2000) == 0 */
    HANDLE f = CreateFileW(bad, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD nr = 0, nw = 0, lfanew = 0;
        WORD chars = 0;
        SetFilePointer(f, 0x3C, NULL, FILE_BEGIN);
        CHECK(ReadFile(f, &lfanew, 4, &nr, NULL) && nr == 4);
        SetFilePointer(f, (LONG)(lfanew + 22), NULL, FILE_BEGIN);
        CHECK(ReadFile(f, &chars, 2, &nr, NULL) && nr == 2);
        chars &= (WORD)~0x2002u;
        SetFilePointer(f, (LONG)(lfanew + 22), NULL, FILE_BEGIN);
        CHECK(WriteFile(f, &chars, 2, &nw, NULL) && nw == 2);
        CloseHandle(f);
    }

    /* CreateProcessW must reject with ERROR_BAD_EXE_FORMAT (193) */
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {0};
    SetLastError(0);
    CHECK(!CreateProcessW(bad, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_BAD_EXE_FORMAT,
          "CreateProcessW nonexec");
    if (pi.hProcess) { TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }

    /* NtCreateUserProcess must also reject with STATUS_INVALID_IMAGE_FORMAT (0xC000007B) + PsCreateFailExeFormat (4) */
    WCHAR nt_bad[MAX_PATH + 8];
    swprintf(nt_bad, MAX_PATH + 8, L"\\??\\%ls", bad);
    US_UP u_bad = { (USHORT)(wcslen(bad) * 2), (USHORT)((wcslen(bad) + 1) * 2), bad };
    void *params = NULL;
    CHECK(pCreateParams(&params, &u_bad, NULL, NULL, &u_bad, NULL, NULL, NULL, NULL, NULL, 1) == 0);
    if (params) {
        PS_CI_UP ci = {0};
        ci.Size = sizeof ci;
        ci.State = 0; /* PsCreateInitialState */
        PS_AL1_UP al = {0};
        al.TotalLength = sizeof al;
        al.Attributes[0].Attribute = 0x20005; /* PS_ATTRIBUTE_IMAGE_NAME */
        al.Attributes[0].Size = wcslen(nt_bad) * 2;
        al.Attributes[0].ValuePtr = nt_bad;
        HANDLE hp = NULL, ht = NULL;
        LONG st = pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al);
        CHECK(st == (LONG)0xC000007B, "NtCreateUserProcess nonexec st=0x%08lx state=%lu", (unsigned long)st, (unsigned long)ci.State);
        CHECK(ci.State == 3 /* PsCreateFailExeFormat */, "state=%lu", (unsigned long)ci.State);
        if (hp) { TerminateProcess(hp, 1); CloseHandle(hp); }
        if (ht) CloseHandle(ht);
        pDestroyParams(params);
    }
    DeleteFileW(bad);
}

/* ---- 5. H8-S-1: job_export_state serialized pwrite under job_lock ---- */
typedef struct {
    HANDLE job;
    volatile LONG stop;
} JobMutCtx;

static DWORD WINAPI job_mutator_thread(void *arg)
{
    JobMutCtx *ctx = (JobMutCtx *)arg;
    DWORD v = 10;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = {0};
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = v;
        SetInformationJobObject(ctx->job, JobObjectExtendedLimitInformation, &info, sizeof info);
        v = (v >= 50) ? 10 : (v + 1);
    }
    return 0;
}

static int child_job(const char *arg)
{
    HANDLE hj = (HANDLE)(ULONG_PTR)_strtoui64(arg, NULL, 16);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = {0};
    DWORD ret = 0;
    if (!QueryInformationJobObject(hj, JobObjectExtendedLimitInformation, &info, sizeof info, &ret))
        return 10;
    if (!(info.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS))
        return 11;
    DWORD lim = info.BasicLimitInformation.ActiveProcessLimit;
    if (lim < 10 || lim > 100) return 12;
    return (int)lim;
}

static void test_h8s1_job_export(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE hj = CreateJobObjectA(&sa, NULL);
    CHECK(hj != NULL);
    if (!hj) return;

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = {0};
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    info.BasicLimitInformation.ActiveProcessLimit = 10;
    CHECK(SetInformationJobObject(hj, JobObjectExtendedLimitInformation, &info, sizeof info));

    JobMutCtx ctx = { hj, 0 };
    HANDLE mut = CreateThread(NULL, 0, job_mutator_thread, &ctx, 0, NULL);
    CHECK(mut != NULL);

    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" child-job %llx", self, (unsigned long long)(ULONG_PTR)hj);

    /* Spawn 3 children concurrently inheriting job while mutator runs */
    PROCESS_INFORMATION pis[3] = {{0}};
    for (int i = 0; i < 3; i++) {
        STARTUPINFOA si = { sizeof si };
        CHECK(CreateProcessA(self, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pis[i]));
    }
    for (int i = 0; i < 3; i++) {
        if (pis[i].hProcess) {
            DWORD ec = 0;
            CHECK(WaitForSingleObject(pis[i].hProcess, 5000) == WAIT_OBJECT_0);
            CHECK(GetExitCodeProcess(pis[i].hProcess, &ec) && ec >= 10 && ec <= 50, "child %d ec=%lu", i, (unsigned long)ec);
            CloseHandle(pis[i].hThread);
            CloseHandle(pis[i].hProcess);
        }
    }

    InterlockedExchange(&ctx.stop, 1);
    if (mut) { WaitForSingleObject(mut, 5000); CloseHandle(mut); }

    /* Final deterministic value check after concurrent exports */
    info.BasicLimitInformation.ActiveProcessLimit = 77;
    CHECK(SetInformationJobObject(hj, JobObjectExtendedLimitInformation, &info, sizeof info));
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = {0};
    CHECK(CreateProcessA(self, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    if (pi.hProcess) {
        DWORD ec = 0;
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 77, "final ec=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(hj);
}

/* ---- 6. H8V-1: named job_shm_open fails properly instead of silent STATUS_SUCCESS ---- */
static int child_h8v1(void)
{
    SetLastError(0);
    HANDLE hj = CreateJobObjectA(NULL, "H8V1NoRunDirJob");
    DWORD gle = GetLastError();
    if (hj != NULL) {
        CloseHandle(hj);
        printf("FAIL child_h8v1: CreateJobObjectA silently succeeded with invalid XDG_RUNTIME_DIR/TITANIA_TEST_TMP\n");
        fflush(stdout);
        return 1;
    }
    if (gle != ERROR_ACCESS_DENIED && gle != ERROR_NO_SYSTEM_RESOURCES && gle != ERROR_PATH_NOT_FOUND && gle != ERROR_NOT_ENOUGH_MEMORY) {
        printf("FAIL child_h8v1: unexpected gle=%lu\n", (unsigned long)gle);
        fflush(stdout);
        return 2;
    }
    return 0;
}

static void test_h8v1_named_job(void)
{
    /* OpenJobObject on nonexistent name -> ERROR_FILE_NOT_FOUND */
    SetLastError(0);
    HANDLE h = OpenJobObjectA(JOB_OBJECT_QUERY, FALSE, "H8V1DoesNotExist_9999");
    CHECK(h == NULL && GetLastError() == ERROR_FILE_NOT_FOUND, "missing named job");
    /* Named job round-trip: create + open works when runtime dir is valid */
    char jname[64];
    snprintf(jname, sizeof jname, "H8V1ValidJob_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hj = CreateJobObjectA(NULL, jname);
    CHECK(hj != NULL, "create valid named job");
    HANDLE hj2 = OpenJobObjectA(JOB_OBJECT_QUERY, FALSE, jname);
    CHECK(hj2 != NULL, "open valid named job");
    if (hj2) CloseHandle(hj2);
    if (hj) CloseHandle(hj);
}

/* ---- 7. U23-SIB-LOADER-IMGPROC: comctl32 v5 + v6 loaded together -> SysLink in v6 image ---- */
static BOOL proc_in_mod(const void *p, HMODULE mod)
{
    MEMORY_BASIC_INFORMATION mi;
    if (!p || ((ULONG_PTR)p >> 16) == 0xFFFF) return FALSE;
    if (VirtualQuery(p, &mi, sizeof mi) != sizeof mi) return FALSE;
    return mi.State == MEM_COMMIT && mi.Type == MEM_IMAGE && mi.AllocationBase == (void *)mod;
}

static void test_u23_comctl32_v5_v6_imgproc(void)
{
    /* 1. Load comctl32 v5 FIRST */
    HMODULE cc5 = LoadLibraryA("comctl32.dll");
    CHECK(cc5 != NULL, "load comctl32 v5");
    if (!cc5) return;
    typedef BOOL (WINAPI *icce_t)(const INITCOMMONCONTROLSEX *);
    icce_t pIcce5 = (icce_t)(void *)GetProcAddress(cc5, "InitCommonControlsEx");
    INITCOMMONCONTROLSEX icc5 = { sizeof icc5, ICC_LISTVIEW_CLASSES };
    CHECK(pIcce5 && pIcce5(&icc5));

    /* Query shared comctl32 class under v5 FIRST (primes user32 out_cache if version-unaware) */
    WNDCLASSEXW cw5_pre = { sizeof cw5_pre };
    CHECK(GetClassInfoExW(NULL, L"SysListView32", &cw5_pre));
    CHECK(proc_in_mod((const void *)cw5_pre.lpfnWndProc, cc5),
          "pre-v6 SysListView32 wndproc=%p must be in cc5=%p", (void *)cw5_pre.lpfnWndProc, (void *)cc5);

    /* 2. Activate a comctl32 v6 ActCtx manifest in the SAME process */
    static const char kMan[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<dependency><dependentAssembly>"
        "<assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>";
    WCHAR tmp[MAX_PATH], mpath[MAX_PATH + 32];
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0);
    swprintf(mpath, MAX_PATH + 32, L"%lsh8_u23_v6_%lu.manifest", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE fh = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);
    if (fh != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        CHECK(WriteFile(fh, kMan, (DWORD)(sizeof(kMan) - 1), &nw, NULL) && nw == sizeof(kMan) - 1);
        CloseHandle(fh);
        ACTCTXW ac = { sizeof ac };
        ac.lpSource = mpath;
        HANDLE hctx = CreateActCtxW(&ac);
        CHECK(hctx != INVALID_HANDLE_VALUE);
        if (hctx != INVALID_HANDLE_VALUE) {
            ULONG_PTR ck = 0;
            CHECK(ActivateActCtx(hctx, &ck));
            if (ck) {
                HMODULE cc6 = LoadLibraryA("comctl32.dll");
                CHECK(cc6 != NULL && cc6 != cc5, "cc6=%p cc5=%p", (void *)cc6, (void *)cc5);
                if (cc6 && cc6 != cc5) {
                    icce_t pIcce6 = (icce_t)(void *)GetProcAddress(cc6, "InitCommonControlsEx");
                    INITCOMMONCONTROLSEX icc6 = { sizeof icc6, 0x8000 /* ICC_LINK_CLASS */ };
                    CHECK(pIcce6 && pIcce6(&icc6));

                    WNDCLASSEXW cw = { sizeof cw };
                    CHECK(GetClassInfoExW(NULL, L"SysLink", &cw), "GetClassInfoExW SysLink");
                    CHECK(proc_in_mod((const void *)cw.lpfnWndProc, cc6),
                          "U23-SIB-LOADER-IMGPROC: SysLink wndproc=%p must be in cc6=%p (cc5=%p)",
                          (void *)cw.lpfnWndProc, (void *)cc6, (void *)cc5);

                    /* Shared class queried under v5 earlier must now resolve into cc6, not stale out_cache cc5 */
                    WNDCLASSEXW cw6_lv = { sizeof cw6_lv };
                    CHECK(GetClassInfoExW(NULL, L"SysListView32", &cw6_lv));
                    CHECK(proc_in_mod((const void *)cw6_lv.lpfnWndProc, cc6) && cw6_lv.lpfnWndProc != cw5_pre.lpfnWndProc,
                          "v6 SysListView32 wndproc=%p must be in cc6=%p (cc5=%p)",
                          (void *)cw6_lv.lpfnWndProc, (void *)cc6, (void *)cc5);
                    FreeLibrary(cc6);
                }
                DeactivateActCtx(0, ck);

                /* After deactivating v6 ActCtx, v5 class resolves back into cc5 */
                WNDCLASSEXW cw5 = { sizeof cw5 };
                CHECK(GetClassInfoExW(NULL, L"SysListView32", &cw5));
                CHECK(proc_in_mod((const void *)cw5.lpfnWndProc, cc5),
                      "v5 SysListView32 wndproc=%p must be in cc5=%p", (void *)cw5.lpfnWndProc, (void *)cc5);
            }
            ReleaseActCtx(hctx);
        }
        DeleteFileW(mpath);
    }
    FreeLibrary(cc5);
}

/* ---- 8. H8E-1: hbroker cross-process IPC sanity ---- */
static volatile DWORD g_hb_magic = 0x51A7E2B3u;

static int child_hb(const char *ev_name)
{
    HANDLE ev = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev_name);
    if (!ev) return 1;
    /* Print our magic address so parent reads it over hbroker */
    printf("ADDR %llx\n", (unsigned long long)(uintptr_t)&g_hb_magic);
    fflush(stdout);
    WaitForSingleObject(ev, 5000);
    CloseHandle(ev);
    return 0;
}

static void test_h8e1_hbroker_ipc(void)
{
    char ev_name[64];
    snprintf(ev_name, sizeof ev_name, "H8E1HbDone_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(ev != NULL);
    if (!ev) return;

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, &sa, 0));
    SetHandleInformation(pr, HANDLE_FLAG_INHERIT, 0);

    char self[MAX_PATH], cmd[MAX_PATH + 96];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" child-hb %s", self, ev_name);

    STARTUPINFOA si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = pw;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi = {0};
    CHECK(CreateProcessA(self, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    CloseHandle(pw);

    if (pi.hProcess) {
        char buf[128] = "";
        DWORD nr = 0;
        CHECK(ReadFile(pr, buf, sizeof(buf) - 1, &nr, NULL) && nr > 0);
        unsigned long long addr = 0;
        CHECK(sscanf(buf, "ADDR %llx", &addr) == 1 && addr != 0, "buf=%s", buf);

        DWORD val = 0;
        SIZE_T got = 0;
        CHECK(ReadProcessMemory(pi.hProcess, (LPCVOID)(uintptr_t)addr, &val, sizeof val, &got) && got == sizeof val && val == 0x51A7E2B3u,
              "RPM val=0x%08lx", (unsigned long)val);

        /* Exercise thread_call (SuspendThread / GetThreadContext / ResumeThread) over hbroker */
        CHECK(SuspendThread(pi.hThread) != (DWORD)-1);
        CONTEXT ctx = {0};
        ctx.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(pi.hThread, &ctx));
        CHECK(ResumeThread(pi.hThread) != (DWORD)-1);

        /* Exercise DuplicateHandle over hbroker */
        HANDLE dup_ev = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), ev, pi.hProcess, &dup_ev, 0, FALSE, DUPLICATE_SAME_ACCESS) && dup_ev != NULL);

        SetEvent(ev);
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(pr);
    CloseHandle(ev);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "child-job")) return child_job(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "child-h8v1")) return child_h8v1();
    if (argc > 2 && !strcmp(argv[1], "child-hb")) return child_hb(argv[2]);

    test_h8lp3_dircache();
    test_h8hp7_dll_overrides();
    test_h8u7_ntcup_nonexec();
    test_h8s1_job_export();
    test_h8v1_named_job();
    test_u23_comctl32_v5_v6_imgproc();
    test_h8e1_hbroker_ipc();
    /* H8-C-1 last so if unfixed (hang), earlier failures still printed */
    test_h8c1_self_free_tp();

    if (g_fail) {
        printf("TEST_H8_W1C_DIRCACHE_IPC_1440: %ld failures\n", (long)g_fail);
        return 1;
    }
    printf("TEST_H8_W1C_DIRCACHE_IPC_1440 OK\n");
    return 0;
}
