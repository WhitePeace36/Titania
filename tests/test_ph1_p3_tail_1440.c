/*
 * Regression test for PerfHunt 1 P3 tail (SIB-PH1-LCK-09 + PH1-VML-18 parity):
 *   1. file.cpp get_prefix_real(): realpath(tt_prefix) off prefix_real_lock under
 *      concurrent GetFinalPathNameByHandleW + SuspendThread/ResumeThread stress.
 *   2. msi_package.cpp Package::resolve_dirs / refresh_file_targets / costing /
 *      MsiSetTargetPathW / MsiVerifyDiskSpace / MsiSetPropertyW: under_drive_c()
 *      and GetDiskFreeSpaceExW off Package::lock, preserving exact path resolution,
 *      drive_c containment, volume space properties, and MT concurrency safety.
 *   3. ntdll RtlInitializeResource: Win11 eager SharedSemaphore/ExclusiveSemaphore
 *      struct parity (documenting why PH1-VML-18 lazy semaphore init is skipped).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. file.cpp get_prefix_real off-lock MT + SuspendThread stress ---- */
typedef struct {
    WCHAR path[MAX_PATH];
    volatile LONG stop;
    volatile LONG ok_iters;
    volatile LONG bad_iters;
} FileCanonCtx;

static DWORD WINAPI file_canon_worker(void *arg)
{
    FileCanonCtx *ctx = (FileCanonCtx *)arg;
    WCHAR buf[MAX_PATH];
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        HANDLE h = CreateFileW(ctx->path, GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            InterlockedIncrement(&ctx->bad_iters);
            continue;
        }
        DWORD n = GetFinalPathNameByHandleW(h, buf, MAX_PATH, FILE_NAME_NORMALIZED);
        CloseHandle(h);
        if (n > 0 && n < MAX_PATH && wcsstr(buf, L"ph1_p3_tail_file_") != NULL)
            InterlockedIncrement(&ctx->ok_iters);
        else
            InterlockedIncrement(&ctx->bad_iters);
    }
    return 0;
}

static void test_file_prefix_real(void)
{
    WCHAR tmp_dir[MAX_PATH];
    DWORD dl = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(dl > 0 && dl < MAX_PATH, "GetTempPathW failed (%lu)", (unsigned long)dl);
    if (!dl || dl >= MAX_PATH) return;

    FileCanonCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    _snwprintf(ctx.path, MAX_PATH, L"%sph1_p3_tail_file_%lu.txt",
               tmp_dir, (unsigned long)GetCurrentProcessId());
    ctx.path[MAX_PATH - 1] = 0;

    HANDLE hf = CreateFileW(ctx.path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp file failed (err=%lu)", (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, "ok", 2, &wr, NULL);
    CloseHandle(hf);

    /* Concurrent GetFinalPathNameByHandleW across 4 threads while suspending/resuming thread 0. */
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, file_canon_worker, &ctx, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread file worker %d failed", i);
    }
    for (int round = 0; round < 30; round++) {
        if (th[0]) {
            DWORD sr = SuspendThread(th[0]);
            if (sr != (DWORD)-1) {
                Sleep(1);
                ResumeThread(th[0]);
            }
        }
        Sleep(1);
    }
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            DWORD w = WaitForSingleObject(th[i], 5000);
            CHECK(w == WAIT_OBJECT_0, "file worker %d hung (w=%lu)", i, (unsigned long)w);
            CloseHandle(th[i]);
        }
    }
    CHECK(ctx.ok_iters > 0 && ctx.bad_iters == 0,
          "file_canon_worker ok=%ld bad=%ld", (long)ctx.ok_iters, (long)ctx.bad_iters);
    DeleteFileW(ctx.path);
}

/* ---- 2. msi_package.cpp off-lock dir resolution, costing, target update, MT ---- */
typedef unsigned long MSIHANDLE_;
typedef UINT (WINAPI *fn_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *fn_MsiDatabaseOpenViewW)(MSIHANDLE_, LPCWSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *fn_MsiViewExecute)(MSIHANDLE_, MSIHANDLE_);
typedef UINT (WINAPI *fn_MsiViewClose)(MSIHANDLE_);
typedef UINT (WINAPI *fn_MsiDatabaseCommit)(MSIHANDLE_);
typedef UINT (WINAPI *fn_MsiCloseHandle)(MSIHANDLE_);
typedef UINT (WINAPI *fn_MsiOpenPackageExW)(LPCWSTR, DWORD, MSIHANDLE_ *);
typedef UINT (WINAPI *fn_MsiDoActionW)(MSIHANDLE_, LPCWSTR);
typedef UINT (WINAPI *fn_MsiGetTargetPathW)(MSIHANDLE_, LPCWSTR, LPWSTR, LPDWORD);
typedef UINT (WINAPI *fn_MsiSetTargetPathW)(MSIHANDLE_, LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *fn_MsiGetPropertyW)(MSIHANDLE_, LPCWSTR, LPWSTR, LPDWORD);
typedef UINT (WINAPI *fn_MsiSetPropertyW)(MSIHANDLE_, LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *fn_MsiVerifyDiskSpace)(MSIHANDLE_);
typedef UINT (WINAPI *fn_MsiGetSummaryInformationW)(MSIHANDLE_, LPCWSTR, UINT, MSIHANDLE_ *);
typedef UINT (WINAPI *fn_MsiSummaryInfoSetPropertyW)(MSIHANDLE_, UINT, UINT, INT, FILETIME *, LPCWSTR);
typedef UINT (WINAPI *fn_MsiSummaryInfoPersist)(MSIHANDLE_);

typedef struct {
    fn_MsiOpenDatabaseW    OpenDatabaseW;
    fn_MsiDatabaseOpenViewW OpenViewW;
    fn_MsiViewExecute      ViewExecute;
    fn_MsiViewClose        ViewClose;
    fn_MsiDatabaseCommit   DatabaseCommit;
    fn_MsiCloseHandle      CloseHandle;
    fn_MsiOpenPackageExW   OpenPackageExW;
    fn_MsiDoActionW        DoActionW;
    fn_MsiGetTargetPathW   GetTargetPathW;
    fn_MsiSetTargetPathW   SetTargetPathW;
    fn_MsiGetPropertyW     GetPropertyW;
    fn_MsiSetPropertyW     SetPropertyW;
    fn_MsiVerifyDiskSpace  VerifyDiskSpace;
    fn_MsiGetSummaryInformationW  GetSummaryInformationW;
    fn_MsiSummaryInfoSetPropertyW SummaryInfoSetPropertyW;
    fn_MsiSummaryInfoPersist      SummaryInfoPersist;
} MsiApi;

static UINT msi_sql(const MsiApi *api, MSIHANDLE_ db, LPCWSTR q)
{
    MSIHANDLE_ v = 0;
    UINT r = api->OpenViewW(db, q, &v);
    if (r) return r;
    r = api->ViewExecute(v, 0);
    api->ViewClose(v);
    api->CloseHandle(v);
    return r;
}

typedef struct {
    const MsiApi *api;
    MSIHANDLE_ pkg;
    int id;
    volatile LONG stop;
    volatile LONG errors;
    volatile LONG ops;
} MsiStressCtx;

static DWORD WINAPI msi_stress_worker(void *arg)
{
    MsiStressCtx *c = (MsiStressCtx *)arg;
    WCHAR buf[MAX_PATH];
    int iter = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        iter++;
        if (c->id == 0) {
            LPCWSTR target = (iter & 1) ? L"C:\\Ph1TailA" : L"C:\\Ph1TailB";
            UINT r = c->api->SetTargetPathW(c->pkg, L"APPDIR", target);
            if (r != ERROR_SUCCESS) InterlockedIncrement(&c->errors);
        } else if (c->id == 1) {
            DWORD len = MAX_PATH;
            UINT r = c->api->GetTargetPathW(c->pkg, L"SUBDIR", buf, &len);
            if (r != ERROR_SUCCESS || wcsstr(buf, L"Sub\\") == NULL)
                InterlockedIncrement(&c->errors);
        } else if (c->id == 2) {
            UINT r = c->api->DoActionW(c->pkg, L"CostFinalize");
            if (r != ERROR_SUCCESS) InterlockedIncrement(&c->errors);
        } else {
            UINT r = c->api->VerifyDiskSpace(c->pkg);
            if (r != ERROR_SUCCESS) InterlockedIncrement(&c->errors);
        }
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static void test_msi_offlock_costing(void)
{
    HMODULE hmsi = LoadLibraryA("msi.dll");
    CHECK(hmsi != NULL, "LoadLibraryA(msi.dll) failed (%lu)", (unsigned long)GetLastError());
    if (!hmsi) return;

    MsiApi api;
    memset(&api, 0, sizeof(api));
    api.OpenDatabaseW  = (fn_MsiOpenDatabaseW)GetProcAddress(hmsi, "MsiOpenDatabaseW");
    api.OpenViewW      = (fn_MsiDatabaseOpenViewW)GetProcAddress(hmsi, "MsiDatabaseOpenViewW");
    api.ViewExecute    = (fn_MsiViewExecute)GetProcAddress(hmsi, "MsiViewExecute");
    api.ViewClose      = (fn_MsiViewClose)GetProcAddress(hmsi, "MsiViewClose");
    api.DatabaseCommit = (fn_MsiDatabaseCommit)GetProcAddress(hmsi, "MsiDatabaseCommit");
    api.CloseHandle    = (fn_MsiCloseHandle)GetProcAddress(hmsi, "MsiCloseHandle");
    api.OpenPackageExW = (fn_MsiOpenPackageExW)GetProcAddress(hmsi, "MsiOpenPackageExW");
    api.DoActionW      = (fn_MsiDoActionW)GetProcAddress(hmsi, "MsiDoActionW");
    api.GetTargetPathW = (fn_MsiGetTargetPathW)GetProcAddress(hmsi, "MsiGetTargetPathW");
    api.SetTargetPathW = (fn_MsiSetTargetPathW)GetProcAddress(hmsi, "MsiSetTargetPathW");
    api.GetPropertyW   = (fn_MsiGetPropertyW)GetProcAddress(hmsi, "MsiGetPropertyW");
    api.SetPropertyW   = (fn_MsiSetPropertyW)GetProcAddress(hmsi, "MsiSetPropertyW");
    api.VerifyDiskSpace = (fn_MsiVerifyDiskSpace)GetProcAddress(hmsi, "MsiVerifyDiskSpace");
    api.GetSummaryInformationW  = (fn_MsiGetSummaryInformationW)GetProcAddress(hmsi, "MsiGetSummaryInformationW");
    api.SummaryInfoSetPropertyW = (fn_MsiSummaryInfoSetPropertyW)GetProcAddress(hmsi, "MsiSummaryInfoSetPropertyW");
    api.SummaryInfoPersist      = (fn_MsiSummaryInfoPersist)GetProcAddress(hmsi, "MsiSummaryInfoPersist");

    CHECK(api.OpenDatabaseW && api.OpenViewW && api.ViewExecute && api.ViewClose &&
          api.DatabaseCommit && api.CloseHandle && api.OpenPackageExW && api.DoActionW &&
          api.GetTargetPathW && api.SetTargetPathW && api.GetPropertyW && api.SetPropertyW &&
          api.VerifyDiskSpace && api.GetSummaryInformationW && api.SummaryInfoSetPropertyW &&
          api.SummaryInfoPersist, "missing msi.dll exports");
    if (!api.OpenDatabaseW || !api.OpenPackageExW) { FreeLibrary(hmsi); return; }

    WCHAR tmp_dir[MAX_PATH], db_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    _snwprintf(db_path, MAX_PATH, L"%sph1_p3_tail_%lu.msi", tmp_dir, (unsigned long)GetCurrentProcessId());
    db_path[MAX_PATH - 1] = 0;
    DeleteFileW(db_path);

    MSIHANDLE_ db = 0;
    UINT r = api.OpenDatabaseW(db_path, (LPCWSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &db);
    CHECK(r == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW CREATE failed (%u)", r);
    if (r != ERROR_SUCCESS || !db) { FreeLibrary(hmsi); return; }

    CHECK(msi_sql(&api, db, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)") == 0, "CREATE Property");
    CHECK(msi_sql(&api, db, L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)") == 0, "CREATE Directory");
    CHECK(msi_sql(&api, db, L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)") == 0, "CREATE Feature");
    CHECK(msi_sql(&api, db, L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)") == 0, "CREATE Component");
    CHECK(msi_sql(&api, db, L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)") == 0, "CREATE FeatureComponents");
    CHECK(msi_sql(&api, db, L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)") == 0, "CREATE File");

    CHECK(msi_sql(&api, db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{7E31A440-1440-4A40-9A40-144014401440}')") == 0, "INS ProductCode");
    CHECK(msi_sql(&api, db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'PH1P3TailTest')") == 0, "INS ProductName");
    CHECK(msi_sql(&api, db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')") == 0, "INS TARGETDIR");
    CHECK(msi_sql(&api, db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('APPDIR', 'TARGETDIR', 'Ph1TailApp')") == 0, "INS APPDIR");
    CHECK(msi_sql(&api, db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('SUBDIR', 'APPDIR', 'Sub')") == 0, "INS SUBDIR");
    CHECK(msi_sql(&api, db, L"INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('Main', '', 'Main', '', 1, 1, 'APPDIR', 0)") == 0, "INS Feature");
    CHECK(msi_sql(&api, db, L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('Comp1', '{7E31A440-1440-4A40-9A40-000000000001}', 'SUBDIR', 0, '', 'File1')") == 0, "INS Comp1");
    CHECK(msi_sql(&api, db, L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'Comp1')") == 0, "INS FC");
    CHECK(msi_sql(&api, db, L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Version`, `Language`, `Attributes`, `Sequence`) VALUES ('File1', 'Comp1', 'hello.txt', 4096, '', '', 0, 1)") == 0, "INS File1");
    {
        MSIHANDLE_ si = 0;
        CHECK(api.GetSummaryInformationW(db, NULL, 10, &si) == ERROR_SUCCESS && si != 0, "GetSummaryInformationW");
        if (si) {
            CHECK(api.SummaryInfoSetPropertyW(si, 1 /* PID_CODEPAGE */, 2 /* VT_I2 */, 1252, NULL, NULL) == 0, "SI codepage");
            CHECK(api.SummaryInfoSetPropertyW(si, 2 /* PID_TITLE */, 30 /* VT_LPSTR */, 0, NULL, L"PH1P3TailTest") == 0, "SI title");
            CHECK(api.SummaryInfoSetPropertyW(si, 7 /* PID_TEMPLATE */, 30 /* VT_LPSTR */, 0, NULL, L"Intel;1033") == 0, "SI template");
            CHECK(api.SummaryInfoSetPropertyW(si, 9 /* PID_REVNUMBER */, 30 /* VT_LPSTR */, 0, NULL, L"{7E31A440-1440-4A40-9A40-144014409999}") == 0, "SI rev");
            CHECK(api.SummaryInfoSetPropertyW(si, 14 /* PID_PAGECOUNT */, 3 /* VT_I4 */, 200, NULL, NULL) == 0, "SI pagecount");
            CHECK(api.SummaryInfoSetPropertyW(si, 15 /* PID_WORDCOUNT */, 3 /* VT_I4 */, 0, NULL, NULL) == 0, "SI wordcount");
            CHECK(api.SummaryInfoPersist(si) == 0, "SummaryInfoPersist");
            api.CloseHandle(si);
        }
    }
    CHECK(api.DatabaseCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit failed");
    api.CloseHandle(db);

    MSIHANDLE_ pkg = 0;
    r = api.OpenPackageExW(db_path, 1 /* MSIOPENPACKAGEFLAGS_IGNOREMACHINESTATE */, &pkg);
    CHECK(r == ERROR_SUCCESS && pkg != 0, "MsiOpenPackageExW failed (%u)", r);
    if (r == ERROR_SUCCESS && pkg) {
        WCHAR buf[MAX_PATH];
        DWORD len = MAX_PATH;

        CHECK(api.DoActionW(pkg, L"CostInitialize") == ERROR_SUCCESS, "CostInitialize failed");
        len = MAX_PATH;
        CHECK(api.GetTargetPathW(pkg, L"SUBDIR", buf, &len) == ERROR_SUCCESS, "GetTargetPathW(SUBDIR) failed");
        CHECK(_wcsicmp(buf, L"C:\\Ph1TailApp\\Sub\\") == 0, "initial SUBDIR='%ls'", buf);

        CHECK(api.DoActionW(pkg, L"ResolveSource") == ERROR_SUCCESS, "ResolveSource failed");
        CHECK(api.DoActionW(pkg, L"CostFinalize") == ERROR_SUCCESS, "CostFinalize failed");

        /* Volume space properties computed off-lock during CostFinalize */
        len = MAX_PATH;
        CHECK(api.GetPropertyW(pkg, L"PrimaryVolumeSpaceRequired", buf, &len) == ERROR_SUCCESS && wcstoul(buf, NULL, 10) >= 8,
              "PrimaryVolumeSpaceRequired='%ls'", buf);
        len = MAX_PATH;
        CHECK(api.GetPropertyW(pkg, L"PrimaryVolumeSpaceAvailable", buf, &len) == ERROR_SUCCESS && wcstoul(buf, NULL, 10) > 0,
              "PrimaryVolumeSpaceAvailable='%ls'", buf);

        /* MsiSetTargetPathW trims whitespace, collapses separators, and re-resolves child SUBDIR off-lock */
        CHECK(api.SetTargetPathW(pkg, L"APPDIR", L"C:\\\\ Ph1Moved \\\\ Inner ") == ERROR_SUCCESS, "SetTargetPathW failed");
        len = MAX_PATH;
        CHECK(api.GetTargetPathW(pkg, L"SUBDIR", buf, &len) == ERROR_SUCCESS, "GetTargetPathW after move failed");
        CHECK(_wcsicmp(buf, L"C:\\Ph1Moved\\Inner\\Sub\\") == 0, "moved SUBDIR='%ls'", buf);

        /* MsiSetPropertyW post-costing re-resolves APPDIR off-lock (child SUBDIR stays pinned until MsiSetTargetPathW) */
        CHECK(api.SetPropertyW(pkg, L"APPDIR", L"C:\\Ph1PropMoved\\") == ERROR_SUCCESS, "SetPropertyW(APPDIR) failed");
        len = MAX_PATH;
        CHECK(api.GetTargetPathW(pkg, L"APPDIR", buf, &len) == ERROR_SUCCESS, "GetTargetPathW(APPDIR) after SetPropertyW failed");
        CHECK(_wcsicmp(buf, L"C:\\Ph1PropMoved\\") == 0, "prop-moved APPDIR='%ls'", buf);

        /* Out-of-drive_c containment still enforced after off-lock refactor */
        CHECK(api.SetPropertyW(pkg, L"APPDIR", L"Z:\\tmp\\escape\\") == ERROR_SUCCESS, "SetPropertyW(escape) failed");
        len = MAX_PATH;
        r = api.GetTargetPathW(pkg, L"APPDIR", buf, &len);
        CHECK(r == ERROR_SUCCESS && buf[0] == 0, "escape APPDIR not cleared: r=%u '%ls'", r, buf);

        /* Restore valid target under C:\ and verify disk space + MT stress */
        CHECK(api.SetTargetPathW(pkg, L"APPDIR", L"C:\\Ph1TailA") == ERROR_SUCCESS, "restore APPDIR failed");
        CHECK(api.VerifyDiskSpace(pkg) == ERROR_SUCCESS, "MsiVerifyDiskSpace failed");

        MsiStressCtx wctx[4];
        HANDLE th[4];
        for (int i = 0; i < 4; i++) {
            memset(&wctx[i], 0, sizeof(wctx[i]));
            wctx[i].api = &api;
            wctx[i].pkg = pkg;
            wctx[i].id = i;
            th[i] = CreateThread(NULL, 0, msi_stress_worker, &wctx[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread msi worker %d failed", i);
        }
        for (int round = 0; round < 25; round++) {
            if (th[2]) {
                DWORD sr = SuspendThread(th[2]);
                if (sr != (DWORD)-1) {
                    Sleep(1);
                    ResumeThread(th[2]);
                }
            }
            Sleep(1);
        }
        for (int i = 0; i < 4; i++) InterlockedExchange(&wctx[i].stop, 1);
        for (int i = 0; i < 4; i++) {
            if (th[i]) {
                DWORD w = WaitForSingleObject(th[i], 5000);
                CHECK(w == WAIT_OBJECT_0, "msi worker %d hung (w=%lu)", i, (unsigned long)w);
                CloseHandle(th[i]);
            }
            CHECK(wctx[i].ops > 0 && wctx[i].errors == 0,
                  "msi worker %d ops=%ld errors=%ld", i, (long)wctx[i].ops, (long)wctx[i].errors);
        }
        api.CloseHandle(pkg);
    }
    DeleteFileW(db_path);
    FreeLibrary(hmsi);
}

/* ---- 3. PH1-VML-18 Win11 RTL_RESOURCE eager-semaphore parity check ---- */
typedef struct {
    CRITICAL_SECTION cs;
    HANDLE hSharedReleaseSemaphore;
    UINT uSharedWaiters;
    HANDLE hExclusiveReleaseSemaphore;
    UINT uExclusiveWaiters;
    INT iNumberActive;
    HANDLE hOwningThreadId;
    DWORD dwTimeoutBoost;
    void *DebugInfo;
} TT_RTL_RESOURCE;

typedef void    (WINAPI *fn_RtlInitializeResource)(TT_RTL_RESOURCE *);
typedef BOOLEAN (WINAPI *fn_RtlAcquireResourceExclusive)(TT_RTL_RESOURCE *, BOOLEAN);
typedef BOOLEAN (WINAPI *fn_RtlAcquireResourceShared)(TT_RTL_RESOURCE *, BOOLEAN);
typedef void    (WINAPI *fn_RtlReleaseResource)(TT_RTL_RESOURCE *);
typedef void    (WINAPI *fn_RtlDeleteResource)(TT_RTL_RESOURCE *);

static void test_rtl_resource_win11_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll) failed");
    if (!nt) return;
    fn_RtlInitializeResource pInit = (fn_RtlInitializeResource)GetProcAddress(nt, "RtlInitializeResource");
    fn_RtlAcquireResourceExclusive pAcqEx = (fn_RtlAcquireResourceExclusive)GetProcAddress(nt, "RtlAcquireResourceExclusive");
    fn_RtlAcquireResourceShared pAcqSh = (fn_RtlAcquireResourceShared)GetProcAddress(nt, "RtlAcquireResourceShared");
    fn_RtlReleaseResource pRel = (fn_RtlReleaseResource)GetProcAddress(nt, "RtlReleaseResource");
    fn_RtlDeleteResource pDel = (fn_RtlDeleteResource)GetProcAddress(nt, "RtlDeleteResource");
    CHECK(pInit && pAcqEx && pAcqSh && pRel && pDel, "missing Rtl*Resource exports");
    if (!pInit || !pAcqEx || !pAcqSh || !pRel || !pDel) return;

    TT_RTL_RESOURCE r;
    memset(&r, 0xCC, sizeof(r));
    pInit(&r);
    CHECK(r.hSharedReleaseSemaphore != NULL && r.hExclusiveReleaseSemaphore != NULL,
          "Win11 parity: RtlInitializeResource must eagerly allocate both semaphores");
    CHECK(pAcqEx(&r, FALSE) == TRUE, "RtlAcquireResourceExclusive failed");
    CHECK(pAcqSh(&r, FALSE) == TRUE, "RtlAcquireResourceShared recursive from owner failed");
    pRel(&r);
    pRel(&r);
    pDel(&r);
    CHECK(r.hSharedReleaseSemaphore == NULL && r.hExclusiveReleaseSemaphore == NULL,
          "RtlDeleteResource must clear semaphore handles");
}

int main(void)
{
    test_file_prefix_real();
    test_msi_offlock_costing();
    test_rtl_resource_win11_parity();
    if (g_fails) {
        printf("TEST_PH1_P3_TAIL_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_PH1_P3_TAIL_1440 OK\n");
    return 0;
}
