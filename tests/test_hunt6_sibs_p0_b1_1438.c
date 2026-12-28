/*
 * Regression test for Hunt-6 Sibling Scanwave P0 Batch 1:
 *  - msi_package: WindowsFolder escape rejection (under_drive_c) + MsiEnumPatchesExA / MsiEnableLogW
 *  - taskschd: CreateFolder symlink-escape rejection + rollback + RegisterTaskDefinition probe
 *  - ntdll: RtlCreateSystemVolumeInformationFolder rejects existing regular file
 *  - rasapi32: RasGetConnectStatusW / RasEnumConnectionsW bad/unmapped dwSize & guard-page probe
 *  - dxva2: DxvahdVideoProcessor::SetVideoProcessStreamState data & palette pEntries probe
 *  - dhcpcsvc: McastRequestAddress / McastRenewAddress / McastReleaseAddress probe & lifecycle
 *  - mscms: GetColorProfileElement size snapshot & unmapped buffer probe
 *  - crypt32: CryptBinaryToStringA / CryptStringToBinaryW size snapshot & unmapped buffer probe
 *  - httpapi: synchronous HttpReceiveHttpRequest terminated via TerminateThread + live request & close
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <dxvahd.h>
#include <ras.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fails++; } } while (0)

/* ================================================================== 1. MSI */
typedef UINT (WINAPI *pfn_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiDatabaseOpenViewW)(DWORD, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiViewExecute)(DWORD, DWORD);
typedef UINT (WINAPI *pfn_MsiDatabaseCommit)(DWORD);
typedef UINT (WINAPI *pfn_MsiCloseHandle)(DWORD);
typedef UINT (WINAPI *pfn_MsiInstallProductW)(LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *pfn_MsiOpenPackageW)(LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiDoActionW)(DWORD, LPCWSTR);
typedef UINT (WINAPI *pfn_MsiEnumPatchesExA)(LPCSTR, LPCSTR, DWORD, DWORD, DWORD, LPSTR, LPSTR, int *, LPSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiEnableLogW)(DWORD, LPCWSTR, DWORD);

typedef struct {
    pfn_MsiDoActionW pDoAction;
    DWORD pkg;
    volatile LONG stop;
} msi_log_worker_ctx_t;

static DWORD WINAPI msi_log_worker(void *arg)
{
    msi_log_worker_ctx_t *c = (msi_log_worker_ctx_t *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->pDoAction(c->pkg, L"Hunt6ConcurrentLog");
    }
    return 0;
}

static UINT msi_exec(pfn_MsiDatabaseOpenViewW pOpenView, pfn_MsiViewExecute pExec, pfn_MsiCloseHandle pClose, DWORD db, LPCWSTR sql)
{
    DWORD v = 0;
    UINT r = pOpenView(db, sql, &v);
    if (r) return r;
    r = pExec(v, 0);
    pClose(v);
    return r;
}

static void test_msi_hardening(void)
{
    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL);
    if (!msi) return;
    pfn_MsiOpenDatabaseW pOpenDb = (pfn_MsiOpenDatabaseW)(void *)GetProcAddress(msi, "MsiOpenDatabaseW");
    pfn_MsiDatabaseOpenViewW pOpenView = (pfn_MsiDatabaseOpenViewW)(void *)GetProcAddress(msi, "MsiDatabaseOpenViewW");
    pfn_MsiViewExecute pExec = (pfn_MsiViewExecute)(void *)GetProcAddress(msi, "MsiViewExecute");
    pfn_MsiDatabaseCommit pCommit = (pfn_MsiDatabaseCommit)(void *)GetProcAddress(msi, "MsiDatabaseCommit");
    pfn_MsiCloseHandle pClose = (pfn_MsiCloseHandle)(void *)GetProcAddress(msi, "MsiCloseHandle");
    pfn_MsiInstallProductW pInstall = (pfn_MsiInstallProductW)(void *)GetProcAddress(msi, "MsiInstallProductW");
    pfn_MsiOpenPackageW pOpenPkg = (pfn_MsiOpenPackageW)(void *)GetProcAddress(msi, "MsiOpenPackageW");
    pfn_MsiDoActionW pDoAction = (pfn_MsiDoActionW)(void *)GetProcAddress(msi, "MsiDoActionW");
    pfn_MsiEnumPatchesExA pEnumPatches = (pfn_MsiEnumPatchesExA)(void *)GetProcAddress(msi, "MsiEnumPatchesExA");
    pfn_MsiEnableLogW pEnableLog = (pfn_MsiEnableLogW)(void *)GetProcAddress(msi, "MsiEnableLogW");
    CHECK(pOpenDb && pOpenView && pExec && pCommit && pClose && pInstall && pOpenPkg && pDoAction && pEnumPatches && pEnableLog);
    if (!pOpenDb || !pOpenView || !pExec || !pCommit || !pClose || !pInstall || !pOpenPkg || !pDoAction || !pEnumPatches || !pEnableLog) return;

    DWORD pid = GetCurrentProcessId();
    WCHAR tmp_dir[MAX_PATH], msi_path[MAX_PATH], log_path[MAX_PATH], esc_dir[MAX_PATH], esc_sxs[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(msi_path, MAX_PATH, L"%shunt6_asm_%lu.msi", tmp_dir, (unsigned long)pid);
    swprintf(log_path, MAX_PATH, L"%shunt6_msi_%lu.log", tmp_dir, (unsigned long)pid);
    swprintf(esc_dir, MAX_PATH, L"Z:\\tmp\\tt_hunt6_msi_esc_%lu", (unsigned long)pid);
    swprintf(esc_sxs, MAX_PATH, L"Z:\\tmp\\tt_hunt6_msi_esc_%lu\\winsxs", (unsigned long)pid);
    DeleteFileW(msi_path);
    DeleteFileW(log_path);

    /* MsiEnableLogW on a regular file succeeds (off-lock O_NONBLOCK|O_NOFOLLOW + S_ISREG) */
    CHECK(pEnableLog(0x1 | 0x2, log_path, 0) == ERROR_SUCCESS);

    /* Build a minimal MSI with a Win32 assembly and attempt to redirect WindowsFolder to Z:\tmp\... */
    DWORD db = 0;
    UINT r = pOpenDb(msi_path, (LPCWSTR)(UINT_PTR)3 /* MSIDBOPEN_CREATE */, &db);
    CHECK(r == ERROR_SUCCESS && db != 0);
    if (r == ERROR_SUCCESS && db) {
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"CREATE TABLE `MsiAssembly` (`Component_` CHAR(72) NOT NULL, `Feature_` CHAR(38) NOT NULL, `File_Manifest` CHAR(72), `File_Application` CHAR(72), `Attributes` SHORT PRIMARY KEY `Component_`)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"CREATE TABLE `MsiAssemblyName` (`Component_` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL, `Value` CHAR(255) NOT NULL PRIMARY KEY `Component_`, `Name`)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)") == 0);

        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11112222-3333-4444-5555-666677778888}')") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Hunt6AsmTest')") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Hunt6')") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', NULL, 'SourceDir')") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('AppDir', 'TARGETDIR', 'Hunt6Asm')") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('Main', 1, 0)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('Comp1', '{AAAA1111-2222-3333-4444-555566667777}', 'AppDir', 0, 'F1')") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'Comp1')") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('F1', 'Comp1', 'hunt6.manifest', 16, 1)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `MsiAssembly` (`Component_`, `Feature_`, `File_Manifest`, `Attributes`) VALUES ('Comp1', 'Main', 'F1', 1)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('Comp1', 'Name', 'Hunt6.TestAsm')") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('Comp1', 'Version', '1.0.0.0')") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('Comp1', 'PublicKeyToken', '0123456789abcdef')") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('Comp1', 'ProcessorArchitecture', 'x86')") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 900)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('MsiPublishAssemblies', 6250)") == 0);
        CHECK(msi_exec(pOpenView, pExec, pClose, db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)") == 0);
        {
            typedef UINT (WINAPI *fnGetSiW)(DWORD, LPCWSTR, UINT, DWORD *);
            typedef UINT (WINAPI *fnSetSiW)(DWORD, UINT, UINT, int, FILETIME *, LPCWSTR);
            typedef UINT (WINAPI *fnPersSi)(DWORD);
            fnGetSiW pGetSi = (fnGetSiW)(void *)GetProcAddress(msi, "MsiGetSummaryInformationW");
            fnSetSiW pSetSi = (fnSetSiW)(void *)GetProcAddress(msi, "MsiSummaryInfoSetPropertyW");
            fnPersSi pPersSi = (fnPersSi)(void *)GetProcAddress(msi, "MsiSummaryInfoPersist");
            DWORD si = 0;
            if (pGetSi && pSetSi && pPersSi && pGetSi(db, NULL, 4, &si) == 0 && si) {
                pSetSi(si, 9, 30, 0, NULL, L"{11112222-3333-4444-5555-666677771438}");
                pSetSi(si, 14, 3, 200, NULL, NULL);
                pPersSi(si);
                pClose(si);
            }
        }
        CHECK(pCommit(db) == ERROR_SUCCESS);
        pClose(db);

        WCHAR cmd[512];
        swprintf(cmd, 512, L"WindowsFolder=%s\\", esc_dir);
        pInstall(msi_path, cmd);
        /* Escape to Z:\tmp\... MUST be rejected by under_drive_c() */
        CHECK(GetFileAttributesW(esc_sxs) == INVALID_FILE_ATTRIBUTES);
        CHECK(GetFileAttributesW(esc_dir) == INVALID_FILE_ATTRIBUTES);
    }

    /* MsiEnumPatchesExA: bad osid pointer with non-zero sidlen must fail cleanly, not crash */
    DWORD sidlen = 16;
    CHECK(pEnumPatches(NULL, NULL, 7 /* MSIINSTALLCONTEXT_ALL */, 0xF, 0, NULL, NULL, NULL, (LPSTR)(UINT_PTR)0x1000, &sidlen) == ERROR_INVALID_PARAMETER);
    sidlen = 0;
    UINT er = pEnumPatches(NULL, NULL, 7, 0xF, 0, NULL, NULL, NULL, NULL, &sidlen);
    CHECK(er == ERROR_NO_MORE_ITEMS || er == ERROR_SUCCESS || er == ERROR_MORE_DATA);

    /* Concurrent MsiEnableLogW toggle/switch while Package::log() runs on worker threads:
     * stale ui.log_gen snapshots (disabled / failed-open / old path) must never overwrite or wipe newer log_file.fp */
    {
        WCHAR log_a[MAX_PATH], log_b[MAX_PATH], log_bad[MAX_PATH], log_final[MAX_PATH];
        swprintf(log_a, MAX_PATH, L"%shunt6_msilog_a_%lu.log", tmp_dir, (unsigned long)pid);
        swprintf(log_b, MAX_PATH, L"%shunt6_msilog_b_%lu.log", tmp_dir, (unsigned long)pid);
        swprintf(log_bad, MAX_PATH, L"%shunt6_no_such_dir_%lu\\bad.log", tmp_dir, (unsigned long)pid);
        swprintf(log_final, MAX_PATH, L"%shunt6_msilog_final_%lu.log", tmp_dir, (unsigned long)pid);
        DeleteFileW(log_a); DeleteFileW(log_b); DeleteFileW(log_final);

        DWORD pkg = 0;
        CHECK(pOpenPkg(msi_path, &pkg) == ERROR_SUCCESS && pkg != 0);
        if (pkg) {
            msi_log_worker_ctx_t lctx = { pDoAction, pkg, 0 };
            HANDLE th[2];
            th[0] = CreateThread(NULL, 0, msi_log_worker, &lctx, 0, NULL);
            th[1] = CreateThread(NULL, 0, msi_log_worker, &lctx, 0, NULL);
            CHECK(th[0] && th[1]);
            for (int iter = 0; iter < 40; iter++) {
                CHECK(pEnableLog(0x1 | 0x2, log_a, 0) == ERROR_SUCCESS);
                CHECK(pEnableLog(0, NULL, 0) == ERROR_SUCCESS);
                CHECK(pEnableLog(0x1 | 0x2, log_bad, 0) == ERROR_SUCCESS);
                CHECK(pEnableLog(0x1 | 0x2, log_b, 0) == ERROR_SUCCESS);
            }
            /* Settle on log_final while workers are still logging, then stop workers and emit a final marker */
            CHECK(pEnableLog(0x1 | 0x2, log_final, 0) == ERROR_SUCCESS);
            Sleep(20);
            InterlockedExchange(&lctx.stop, 1);
            if (th[0]) { WaitForSingleObject(th[0], 5000); CloseHandle(th[0]); }
            if (th[1]) { WaitForSingleObject(th[1], 5000); CloseHandle(th[1]); }
            pDoAction(pkg, L"Hunt6FinalMarker");
            pClose(pkg);

            /* Verify log_final received Hunt6FinalMarker (not wiped by an earlier disabled/failed-open gen) */
            HANDLE hf = CreateFileW(log_final, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE);
            if (hf != INVALID_HANDLE_VALUE) {
                char buf[8192];
                DWORD rd = 0;
                BOOL found = FALSE;
                while (ReadFile(hf, buf, sizeof(buf) - 1, &rd, NULL) && rd > 0) {
                    buf[rd] = '\0';
                    if (strstr(buf, "Hunt6FinalMarker")) { found = TRUE; break; }
                }
                CloseHandle(hf);
                CHECK(found);
            }
        }
        pEnableLog(0, NULL, 0);
        DeleteFileW(log_a); DeleteFileW(log_b); DeleteFileW(log_final);
    }

    pEnableLog(0, NULL, 0);
    DeleteFileW(msi_path);
    DeleteFileW(log_path);
}

/* ================================================================== 2. Task Scheduler */
static const GUID CLSID_TaskScheduler_t = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };
static const GUID IID_ITaskService_t    = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };

typedef struct ITaskFolder_t ITaskFolder_t;
typedef struct ITaskService_t ITaskService_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITaskFolder_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITaskFolder_t *);
    ULONG   (WINAPI *Release)(ITaskFolder_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITaskFolder_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITaskFolder_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(ITaskFolder_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITaskFolder_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Name)(ITaskFolder_t *, BSTR *);
    HRESULT (WINAPI *get_Path)(ITaskFolder_t *, BSTR *);
    HRESULT (WINAPI *GetFolder)(ITaskFolder_t *, BSTR, ITaskFolder_t **);
    HRESULT (WINAPI *GetFolders)(ITaskFolder_t *, LONG, void **);
    HRESULT (WINAPI *CreateFolder)(ITaskFolder_t *, BSTR, VARIANT, ITaskFolder_t **);
    HRESULT (WINAPI *DeleteFolder)(ITaskFolder_t *, BSTR, LONG);
    HRESULT (WINAPI *GetTask)(ITaskFolder_t *, BSTR, void **);
    HRESULT (WINAPI *GetTasks)(ITaskFolder_t *, LONG, void **);
    HRESULT (WINAPI *DeleteTask)(ITaskFolder_t *, BSTR, LONG);
    HRESULT (WINAPI *RegisterTask)(ITaskFolder_t *, BSTR, BSTR, LONG, VARIANT, VARIANT, int, VARIANT, void **);
    HRESULT (WINAPI *RegisterTaskDefinition)(ITaskFolder_t *, BSTR, void *, LONG, VARIANT, VARIANT, int, VARIANT, void **);
} ITaskFolderVtbl_t;
struct ITaskFolder_t { ITaskFolderVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITaskService_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITaskService_t *);
    ULONG   (WINAPI *Release)(ITaskService_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITaskService_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITaskService_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(ITaskService_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITaskService_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetFolder)(ITaskService_t *, BSTR, ITaskFolder_t **);
    HRESULT (WINAPI *GetRunningTasks)(ITaskService_t *, LONG, void **);
    HRESULT (WINAPI *NewTask)(ITaskService_t *, DWORD, void **);
    HRESULT (WINAPI *Connect)(ITaskService_t *, VARIANT, VARIANT, VARIANT, VARIANT);
} ITaskServiceVtbl_t;
struct ITaskService_t { ITaskServiceVtbl_t *lpVtbl; };

static void test_taskschd_hardening(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE);
    ITaskService_t *svc = NULL;
    hr = CoCreateInstance(&CLSID_TaskScheduler_t, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService_t, (void **)&svc);
    CHECK(SUCCEEDED(hr) && svc != NULL);
    if (!svc) return;

    VARIANT empty;
    VariantInit(&empty);
    hr = svc->lpVtbl->Connect(svc, empty, empty, empty, empty);
    CHECK(SUCCEEDED(hr));

    BSTR root_b = SysAllocString(L"\\");
    ITaskFolder_t *root = NULL;
    hr = svc->lpVtbl->GetFolder(svc, root_b, &root);
    SysFreeString(root_b);
    CHECK(SUCCEEDED(hr) && root != NULL);
    if (!root) { svc->lpVtbl->Release(svc); return; }

    DWORD pid = GetCurrentProcessId();
    WCHAR ext_dir[MAX_PATH], ext_child[MAX_PATH], sym_path[MAX_PATH], base_dir[MAX_PATH], file_path[MAX_PATH];
    swprintf(ext_dir, MAX_PATH, L"Z:\\tmp\\tt_hunt6_ts_ext_%lu", (unsigned long)pid);
    swprintf(ext_child, MAX_PATH, L"Z:\\tmp\\tt_hunt6_ts_ext_%lu\\EscChild", (unsigned long)pid);
    swprintf(sym_path, MAX_PATH, L"C:\\Windows\\System32\\Tasks\\Hunt6Sym_%lu", (unsigned long)pid);
    swprintf(base_dir, MAX_PATH, L"C:\\Windows\\System32\\Tasks\\Hunt6Rb_%lu", (unsigned long)pid);
    swprintf(file_path, MAX_PATH, L"C:\\Windows\\System32\\Tasks\\Hunt6File_%lu", (unsigned long)pid);

    /* On i386 (WoW64), disable FS redirection so we place the symlink in real System32\Tasks where taskschd reads */
    typedef BOOL (WINAPI *pfn_Wow64Disable)(PVOID *);
    typedef BOOL (WINAPI *pfn_Wow64Revert)(PVOID);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_Wow64Disable pDis = k32 ? (pfn_Wow64Disable)(void *)GetProcAddress(k32, "Wow64DisableWow64FsRedirection") : NULL;
    pfn_Wow64Revert pRev = k32 ? (pfn_Wow64Revert)(void *)GetProcAddress(k32, "Wow64RevertWow64FsRedirection") : NULL;
    PVOID old_redir = NULL;
    BOOL redir_off = (sizeof(void *) == 4 && pDis && pRev) ? pDis(&old_redir) : FALSE;

    CreateDirectoryW(ext_dir, NULL);
    RemoveDirectoryW(sym_path);
    BOOL sym_ok = CreateSymbolicLinkW(sym_path, ext_dir, 1 /* SYMBOLIC_LINK_FLAG_DIRECTORY */ | 2 /* ALLOW_UNPRIVILEGED */);
    CHECK(sym_ok);
    if (sym_ok) {
        WCHAR req_name[128];
        swprintf(req_name, 128, L"\\Hunt6Sym_%lu\\EscChild", (unsigned long)pid);
        BSTR b = SysAllocString(req_name);
        ITaskFolder_t *out = NULL;
        hr = root->lpVtbl->CreateFolder(root, b, empty, &out);
        SysFreeString(b);
        CHECK(FAILED(hr) && out == NULL);
        CHECK(GetFileAttributesW(ext_child) == INVALID_FILE_ATTRIBUTES);
        RemoveDirectoryW(sym_path);
    }

    /* Regular file collision in CreateFolder returns ERROR_ALREADY_EXISTS and does not overwrite */
    HANDLE hf = CreateFileW(file_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        WCHAR req_name[128];
        swprintf(req_name, 128, L"\\Hunt6File_%lu\\Sub", (unsigned long)pid);
        BSTR b = SysAllocString(req_name);
        ITaskFolder_t *out = NULL;
        hr = root->lpVtbl->CreateFolder(root, b, empty, &out);
        SysFreeString(b);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS) && out == NULL);
        DeleteFileW(file_path);
    }

    /* Multi-level CreateFolder rollback when a symlink sits under a newly created folder */
    {
        WCHAR sub_sym[MAX_PATH], sub_req[128], rb_mid[MAX_PATH];
        CreateDirectoryW(base_dir, NULL);
        swprintf(sub_sym, MAX_PATH, L"%s\\SymLeaf", base_dir);
        swprintf(rb_mid, MAX_PATH, L"%s\\NewMid", base_dir);
        if (CreateSymbolicLinkW(sub_sym, ext_dir, 1 | 2)) {
            swprintf(sub_req, 128, L"\\Hunt6Rb_%lu\\SymLeaf\\EscChild", (unsigned long)pid);
            BSTR b = SysAllocString(sub_req);
            ITaskFolder_t *out = NULL;
            hr = root->lpVtbl->CreateFolder(root, b, empty, &out);
            SysFreeString(b);
            CHECK(FAILED(hr) && out == NULL);
            CHECK(GetFileAttributesW(ext_child) == INVALID_FILE_ATTRIBUTES);
            RemoveDirectoryW(sub_sym);
        }
        /* Also test valid create + delete */
        swprintf(sub_req, 128, L"\\Hunt6Rb_%lu\\NewMid\\Leaf", (unsigned long)pid);
        BSTR b = SysAllocString(sub_req);
        ITaskFolder_t *out = NULL;
        hr = root->lpVtbl->CreateFolder(root, b, empty, &out);
        SysFreeString(b);
        CHECK(SUCCEEDED(hr) && out != NULL);
        if (out) out->lpVtbl->Release(out);
        BSTR b1 = SysAllocString(sub_req);
        CHECK(SUCCEEDED(root->lpVtbl->DeleteFolder(root, b1, 0)));
        SysFreeString(b1);
        swprintf(sub_req, 128, L"\\Hunt6Rb_%lu\\NewMid", (unsigned long)pid);
        BSTR b2 = SysAllocString(sub_req);
        CHECK(SUCCEEDED(root->lpVtbl->DeleteFolder(root, b2, 0)));
        SysFreeString(b2);
        RemoveDirectoryW(base_dir);
    }

    if (redir_off) pRev(old_redir);

    /* RegisterTaskDefinition with unmapped guest COM pointer must fail cleanly (probed + AppCall) */
    {
        BSTR tn = SysAllocString(L"Hunt6BadTask");
        void *rt = NULL;
        hr = root->lpVtbl->RegisterTaskDefinition(root, tn, (void *)(UINT_PTR)0x1000, 6, empty, empty, 3, empty, &rt);
        SysFreeString(tn);
        CHECK(hr == E_INVALIDARG && rt == NULL);
    }

    RemoveDirectoryW(ext_dir);
    root->lpVtbl->Release(root);
    svc->lpVtbl->Release(svc);
}

/* ================================================================== 3. RtlCreateSystemVolumeInformationFolder & BootStatus concurrency */
typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } USTR_t;
typedef LONG (WINAPI *pfn_RtlCreateSVI)(const USTR_t *);
typedef LONG (WINAPI *pfn_RtlCreateBSD)(const USTR_t *);
typedef LONG (WINAPI *pfn_RtlLockBSD)(HANDLE *);
typedef LONG (WINAPI *pfn_RtlGetSetBSD)(HANDLE, BOOLEAN, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *pfn_RtlUnlockBSD)(HANDLE);

typedef struct {
    pfn_RtlLockBSD pLock;
    pfn_RtlGetSetBSD pGetSet;
    pfn_RtlUnlockBSD pUnlock;
    volatile LONG stop;
    volatile LONG errors;
} bsd_race_ctx_t;

static DWORD WINAPI bsd_locker_thread(void *arg)
{
    bsd_race_ctx_t *c = (bsd_race_ctx_t *)arg;
    BYTE prev = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE h = NULL;
        if (c->pLock(&h) != 0 || !h) { InterlockedIncrement(&c->errors); break; }
        BYTE val = 0;
        ULONG rlen = 0;
        if (c->pGetSet(h, TRUE, 2 /* AabTimeout */, &val, 1, &rlen) != 0 || rlen != 1)
            InterlockedIncrement(&c->errors);
        else if (val < prev)
            InterlockedIncrement(&c->errors);
        else
            prev = val;
        if (c->pUnlock(h) != 0) InterlockedIncrement(&c->errors);
    }
    return 0;
}

static void test_bsd_concurrent(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlCreateBSD pCreate = nt ? (pfn_RtlCreateBSD)(void *)GetProcAddress(nt, "RtlCreateBootStatusDataFile") : NULL;
    pfn_RtlLockBSD pLock = nt ? (pfn_RtlLockBSD)(void *)GetProcAddress(nt, "RtlLockBootStatusData") : NULL;
    pfn_RtlGetSetBSD pGetSet = nt ? (pfn_RtlGetSetBSD)(void *)GetProcAddress(nt, "RtlGetSetBootStatusData") : NULL;
    pfn_RtlUnlockBSD pUnlock = nt ? (pfn_RtlUnlockBSD)(void *)GetProcAddress(nt, "RtlUnlockBootStatusData") : NULL;
    CHECK(pCreate && pLock && pGetSet && pUnlock);
    if (!pCreate || !pLock || !pGetSet || !pUnlock) return;

    CHECK(pCreate(NULL) == 0);
    HANDLE h0 = NULL;
    CHECK(pLock(&h0) == 0 && h0 != NULL);
    BYTE init_v = 10;
    ULONG rl = 0;
    CHECK(pGetSet(h0, FALSE, 2 /* AabTimeout */, &init_v, 1, &rl) == 0);
    CHECK(pUnlock(h0) == 0);

    bsd_race_ctx_t ctx = { pLock, pGetSet, pUnlock, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, bsd_locker_thread, &ctx, 0, NULL);
    CHECK(th != NULL);

    /* Monotonically increment AabTimeout while bsd_locker_thread hammers RtlLockBootStatusData/Unlock:
     * stale disk reads must never clobber g_bsd_data backward and concurrent flushes must not corrupt bootstat.dat */
    BYTE last_written = init_v;
    for (int i = 1; i <= 80; i++) {
        HANDLE h = NULL;
        CHECK(pLock(&h) == 0 && h != NULL);
        if (h) {
            BYTE v = (BYTE)(10 + i);
            ULONG outl = 0;
            CHECK(pGetSet(h, FALSE, 2, &v, 1, &outl) == 0);
            BYTE rd = 0;
            CHECK(pGetSet(h, TRUE, 2, &rd, 1, &outl) == 0 && rd == v);
            last_written = v;
            CHECK(pUnlock(h) == 0);
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(ctx.errors == 0);

    /* Final value survives reload and bootstat.dat is intact (2048 bytes, not truncated) */
    HANDLE hf_bsd = NULL;
    CHECK(pLock(&hf_bsd) == 0 && hf_bsd != NULL);
    if (hf_bsd) {
        BYTE final_v = 0;
        ULONG outl = 0;
        CHECK(pGetSet(hf_bsd, TRUE, 2, &final_v, 1, &outl) == 0 && final_v == last_written);
        CHECK(pUnlock(hf_bsd) == 0);
    }
    WIN32_FILE_ATTRIBUTE_DATA fad;
    CHECK(GetFileAttributesExW(L"C:\\Windows\\bootstat.dat", GetFileExInfoStandard, &fad));
    CHECK(fad.nFileSizeHigh == 0 && fad.nFileSizeLow == 2048);
}

static void test_rtl_svi(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlCreateSVI pSVI = nt ? (pfn_RtlCreateSVI)(void *)GetProcAddress(nt, "RtlCreateSystemVolumeInformationFolder") : NULL;
    CHECK(pSVI != NULL);
    if (!pSVI) return;

    DWORD pid = GetCurrentProcessId();
    WCHAR tmp[MAX_PATH], vol[MAX_PATH], svi_path[MAX_PATH], nt_vol[MAX_PATH + 8];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(vol, MAX_PATH, L"%shunt6_svi_%lu", tmp, (unsigned long)pid);
    swprintf(svi_path, MAX_PATH, L"%s\\System Volume Information", vol);
    swprintf(nt_vol, MAX_PATH + 8, L"\\??\\%s", vol);
    CreateDirectoryW(vol, NULL);

    /* Put a regular file at System Volume Information -> MUST reject (< 0)! */
    HANDLE hf = CreateFileW(svi_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    USTR_t u;
    u.Buffer = nt_vol;
    u.Length = (USHORT)(wcslen(nt_vol) * sizeof(WCHAR));
    u.MaximumLength = (USHORT)(u.Length + sizeof(WCHAR));
    LONG st = pSVI(&u);
    CHECK(st < 0);

    /* Remove regular file -> now succeeds and creates real directory */
    DeleteFileW(svi_path);
    st = pSVI(&u);
    CHECK(st == 0);
    DWORD attr = GetFileAttributesW(svi_path);
    CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY));
    /* Calling again on existing real directory succeeds */
    CHECK(pSVI(&u) == 0);

    RemoveDirectoryW(svi_path);
    RemoveDirectoryW(vol);
}

/* ================================================================== 4. rasapi32 */
typedef DWORD (WINAPI *pfn_RasGetConnectStatusW)(HANDLE, LPRASCONNSTATUSW);
typedef DWORD (WINAPI *pfn_RasEnumConnectionsW)(LPRASCONNW, LPDWORD, LPDWORD);

static void test_rasapi32_hardening(void)
{
    HMODULE ras = LoadLibraryA("rasapi32.dll");
    CHECK(ras != NULL);
    if (!ras) return;
    pfn_RasGetConnectStatusW pStatus = (pfn_RasGetConnectStatusW)(void *)GetProcAddress(ras, "RasGetConnectStatusW");
    pfn_RasEnumConnectionsW pEnum = (pfn_RasEnumConnectionsW)(void *)GetProcAddress(ras, "RasEnumConnectionsW");
    CHECK(pStatus && pEnum);
    if (!pStatus || !pEnum) return;

    /* Unmapped pointer -> ERROR_INVALID_PARAMETER (no crash) */
    CHECK(pStatus((HANDLE)(UINT_PTR)0x1234, (LPRASCONNSTATUSW)(UINT_PTR)0x1000) == ERROR_INVALID_PARAMETER);

    /* Guard-page straddling: dwSize readable & valid, tail unmapped -> ERROR_INVALID_PARAMETER */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    SIZE_T pg = si.dwPageSize;
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, pg * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL);
    if (mem) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(mem + pg, pg, PAGE_NOACCESS, &oldp));
        RASCONNSTATUSW *straddle = (RASCONNSTATUSW *)(mem + pg - sizeof(DWORD));
        straddle->dwSize = sizeof(RASCONNSTATUSW);
        CHECK(pStatus((HANDLE)(UINT_PTR)0x1234, straddle) == ERROR_INVALID_PARAMETER);
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* Bad dwSize -> ERROR_INVALID_SIZE (632) */
    RASCONNSTATUSW st;
    memset(&st, 0, sizeof(st));
    st.dwSize = 12;
    CHECK(pStatus((HANDLE)(UINT_PTR)0x1234, &st) == 632 /* ERROR_INVALID_SIZE */);

    /* RasEnumConnectionsW unmapped / bad dwSize / valid dwSize */
    DWORD cb = sizeof(RASCONNW), cnt = 0;
    CHECK(pEnum((LPRASCONNW)(UINT_PTR)0x1000, &cb, &cnt) == 632 /* ERROR_INVALID_SIZE */);
    RASCONNW rc;
    memset(&rc, 0, sizeof(rc));
    rc.dwSize = 4;
    CHECK(pEnum(&rc, &cb, &cnt) == 632 /* ERROR_INVALID_SIZE */);
    rc.dwSize = sizeof(rc);
    cb = sizeof(rc);
    DWORD er = pEnum(&rc, &cb, &cnt);
    CHECK(er == 0 || er == 603 /* ERROR_BUFFER_TOO_SMALL */);
}

/* ================================================================== 5. dxva2 */
typedef struct { void **vtbl; LONG refs; } fake_d3d_t;
static void *g_d3d_vtbl[119];
static ULONG WINAPI fd3d_addref(fake_d3d_t *o) { return InterlockedIncrement(&o->refs); }
static ULONG WINAPI fd3d_release(fake_d3d_t *o) { return InterlockedDecrement(&o->refs); }
static HRESULT WINAPI fd3d_qi(fake_d3d_t *o, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DDevice9) || IsEqualGUID(iid, &IID_IDirect3DDevice9Ex)) {
        fd3d_addref(o); *out = o; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static void test_dxva2_hardening(void)
{
    HMODULE mod = LoadLibraryA("dxva2.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_DXVAHD_CreateDevice)(IDirect3DDevice9Ex *, const DXVAHD_CONTENT_DESC *, DXVAHD_DEVICE_USAGE, PDXVAHDSW_Plugin, IDXVAHD_Device **);
    pfn_DXVAHD_CreateDevice pCreate = (pfn_DXVAHD_CreateDevice)(void *)GetProcAddress(mod, "DXVAHD_CreateDevice");
    CHECK(pCreate != NULL);
    if (!pCreate) return;

    g_d3d_vtbl[0] = fd3d_qi;
    g_d3d_vtbl[1] = fd3d_addref;
    g_d3d_vtbl[2] = fd3d_release;
    fake_d3d_t dev = { g_d3d_vtbl, 1 };

    DXVAHD_CONTENT_DESC desc = { DXVAHD_FRAME_FORMAT_PROGRESSIVE, { 60, 1 }, 640, 480, { 60, 1 }, 640, 480 };
    IDXVAHD_Device *hd = NULL;
    CHECK(pCreate((IDirect3DDevice9Ex *)&dev, &desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, NULL, &hd) == S_OK && hd != NULL);
    if (!hd) return;

    DXVAHD_VPCAPS caps;
    memset(&caps, 0, sizeof(caps));
    CHECK(IDXVAHD_Device_GetVideoProcessorCaps(hd, 1, &caps) == S_OK);
    IDXVAHD_VideoProcessor *vp = NULL;
    CHECK(IDXVAHD_Device_CreateVideoProcessor(hd, &caps.VPGuid, &vp) == S_OK && vp != NULL);
    if (vp) {
        /* Unmapped data pointer -> E_POINTER (probed before memcpy) */
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_D3DFORMAT,
              sizeof(DXVAHD_STREAM_STATE_D3DFORMAT_DATA), (const void *)(UINT_PTR)0x1000) == E_POINTER);
        /* PALETTE with unmapped pEntries -> E_POINTER (probed before lock, no host crash) */
        DXVAHD_STREAM_STATE_PALETTE_DATA bad_pal = { 4, (D3DCOLOR *)(UINT_PTR)0x1000 };
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_PALETTE,
              sizeof(bad_pal), &bad_pal) == E_POINTER);
        /* Valid palette round-trip */
        D3DCOLOR entries[4] = { 0xFF112233u, 0xFF445566u, 0xFF778899u, 0xFFAABBCCu };
        DXVAHD_STREAM_STATE_PALETTE_DATA good_pal = { 4, entries };
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_PALETTE,
              sizeof(good_pal), &good_pal) == S_OK);
        D3DCOLOR out_entries[4] = { 0 };
        DXVAHD_STREAM_STATE_PALETTE_DATA out_pal = { 4, out_entries };
        CHECK(IDXVAHD_VideoProcessor_GetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_PALETTE,
              sizeof(out_pal), &out_pal) == S_OK);
        CHECK(memcmp(entries, out_entries, sizeof(entries)) == 0);
        IDXVAHD_VideoProcessor_Release(vp);
    }
    IDXVAHD_Device_Release(hd);
    CHECK(dev.refs == 1);
}

/* ================================================================== 6. dhcpcsvc */
typedef union { DWORD IpAddrV4; BYTE IpAddrV6[16]; } IPNG_ADDR_t;
typedef struct { BYTE *ClientUID; DWORD ClientUIDLength; } MCAST_UID_t;
typedef struct { IPNG_ADDR_t ScopeID; IPNG_ADDR_t Interface; IPNG_ADDR_t ServerID; } MCAST_SCOPE_t;
typedef struct { LONG LeaseStartTime; LONG MaxLeaseStartTime; DWORD LeaseDuration; DWORD MinLeaseDuration; IPNG_ADDR_t ServerAddress; WORD MinAddrCount; WORD AddrCount; BYTE *pAddrBuf; } MCAST_REQ_t;
typedef struct { LONG LeaseStartTime; LONG LeaseEndTime; IPNG_ADDR_t ServerAddress; WORD AddrCount; BYTE *pAddrBuf; } MCAST_RESP_t;
typedef DWORD (WINAPI *pfn_McastApiStartup)(DWORD *);
typedef VOID  (WINAPI *pfn_McastApiCleanup)(void);
typedef DWORD (WINAPI *pfn_McastRequestAddress)(USHORT, MCAST_UID_t *, MCAST_SCOPE_t *, MCAST_REQ_t *, MCAST_RESP_t *);
typedef DWORD (WINAPI *pfn_McastRenewAddress)(USHORT, MCAST_UID_t *, MCAST_REQ_t *, MCAST_RESP_t *);
typedef DWORD (WINAPI *pfn_McastReleaseAddress)(USHORT, MCAST_UID_t *, MCAST_REQ_t *);

static void test_dhcpcsvc_hardening(void)
{
    HMODULE mod = LoadLibraryA("dhcpcsvc.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    pfn_McastApiStartup pStart = (pfn_McastApiStartup)(void *)GetProcAddress(mod, "McastApiStartup");
    pfn_McastApiCleanup pClean = (pfn_McastApiCleanup)(void *)GetProcAddress(mod, "McastApiCleanup");
    pfn_McastRequestAddress pReq = (pfn_McastRequestAddress)(void *)GetProcAddress(mod, "McastRequestAddress");
    pfn_McastRenewAddress pRenew = (pfn_McastRenewAddress)(void *)GetProcAddress(mod, "McastRenewAddress");
    pfn_McastReleaseAddress pRel = (pfn_McastReleaseAddress)(void *)GetProcAddress(mod, "McastReleaseAddress");
    CHECK(pStart && pClean && pReq && pRenew && pRel);
    if (!pStart || !pClean || !pReq || !pRenew || !pRel) return;

    DWORD ver = 1;
    CHECK(pStart(&ver) == ERROR_SUCCESS);

    BYTE uid_bytes[8] = { 'h', 'u', 'n', 't', '6', 'u', 'i', 'd' };
    MCAST_UID_t bad_uid = { (BYTE *)(UINT_PTR)0x1000, 8 };
    MCAST_UID_t good_uid = { uid_bytes, sizeof(uid_bytes) };
    MCAST_SCOPE_t scope;
    memset(&scope, 0, sizeof(scope));
    scope.ScopeID.IpAddrV4 = htonl(0xEFFF0100u);
    BYTE addr_buf[16] = { 0 };
    MCAST_REQ_t req;
    memset(&req, 0, sizeof(req));
    req.AddrCount = 1; req.MinAddrCount = 1; req.LeaseDuration = 600;
    MCAST_RESP_t resp;
    memset(&resp, 0, sizeof(resp));
    resp.pAddrBuf = addr_buf;

    CHECK(pReq(AF_INET, &bad_uid, &scope, &req, &resp) == ERROR_INVALID_PARAMETER);
    CHECK(pReq(AF_INET, &good_uid, &scope, &req, &resp) == ERROR_SUCCESS && resp.AddrCount == 1);

    /* Renew & Release with unmapped pAddrBuf -> ERROR_INVALID_PARAMETER; then valid */
    MCAST_REQ_t bad_r = req;
    bad_r.pAddrBuf = (BYTE *)(UINT_PTR)0x1000;
    BYTE renew_out[16] = { 0 };
    MCAST_RESP_t rresp;
    memset(&rresp, 0, sizeof(rresp));
    rresp.pAddrBuf = renew_out;
    CHECK(pRenew(AF_INET, &good_uid, &bad_r, &rresp) == ERROR_INVALID_PARAMETER);
    req.pAddrBuf = addr_buf;
    CHECK(pRenew(AF_INET, &good_uid, &req, &rresp) == ERROR_SUCCESS);
    CHECK(memcmp(addr_buf, renew_out, 4) == 0);
    CHECK(pRel(AF_INET, &good_uid, &bad_r) == ERROR_INVALID_PARAMETER);
    CHECK(pRel(AF_INET, &good_uid, &req) == ERROR_SUCCESS);
    pClean();
}

/* ================================================================== 7. mscms */
typedef struct { DWORD dwType; PVOID pProfileData; DWORD cbDataSize; } PROFILE_t;
typedef BOOL (WINAPI *pfn_GetStdProfileA)(LPCSTR, DWORD, LPSTR, DWORD *);
typedef HANDLE (WINAPI *pfn_OpenColorProfileA)(PROFILE_t *, DWORD, DWORD, DWORD);
typedef BOOL (WINAPI *pfn_CloseColorProfile)(HANDLE);
typedef BOOL (WINAPI *pfn_GetColorProfileElement)(HANDLE, DWORD, DWORD, DWORD *, PVOID, PBOOL);

static void test_mscms_hardening(void)
{
    HMODULE mod = LoadLibraryA("mscms.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    pfn_GetStdProfileA pStd = (pfn_GetStdProfileA)(void *)GetProcAddress(mod, "GetStandardColorSpaceProfileA");
    pfn_OpenColorProfileA pOpen = (pfn_OpenColorProfileA)(void *)GetProcAddress(mod, "OpenColorProfileA");
    pfn_CloseColorProfile pClose = (pfn_CloseColorProfile)(void *)GetProcAddress(mod, "CloseColorProfile");
    pfn_GetColorProfileElement pElem = (pfn_GetColorProfileElement)(void *)GetProcAddress(mod, "GetColorProfileElement");
    CHECK(pStd && pOpen && pClose && pElem);
    if (!pStd || !pOpen || !pClose || !pElem) return;

    char path[MAX_PATH] = { 0 };
    DWORD psz = sizeof(path);
    CHECK(pStd(NULL, 0x73524742u /* LCS_sRGB */, path, &psz));
    PROFILE_t prof = { 1 /* PROFILE_FILENAME */, path, (DWORD)(strlen(path) + 1) };
    HANDLE hp = pOpen(&prof, 1 /* PROFILE_READ */, FILE_SHARE_READ, OPEN_EXISTING);
    CHECK(hp != NULL);
    if (!hp) return;

    DWORD tag = 0x64657363u; /* 'desc' */
    DWORD sz = 0;
    BOOL ref = FALSE;
    CHECK(!pElem(hp, tag, 0, &sz, NULL, &ref) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz >= 8);

    /* Unmapped buf with small size must fail with ERROR_INVALID_PARAMETER, no crash */
    DWORD bad_sz = 4;
    CHECK(!pElem(hp, tag, 0, &bad_sz, (void *)(UINT_PTR)0x1000, &ref) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* Partial copy & full copy */
    BYTE small_buf[4] = { 0 };
    DWORD part_sz = 4;
    CHECK(!pElem(hp, tag, 0, &part_sz, small_buf, &ref) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && part_sz == sz);

    BYTE *full_buf = (BYTE *)malloc(sz);
    DWORD full_sz = sz;
    CHECK(full_buf && pElem(hp, tag, 0, &full_sz, full_buf, &ref) && full_sz == sz);
    if (full_buf) {
        CHECK(memcmp(small_buf, full_buf, 4) == 0);
        free(full_buf);
    }
    CHECK(pClose(hp));
}

/* ================================================================== 8. crypt32 */
typedef BOOL (WINAPI *pfn_CryptBinaryToStringA)(const BYTE *, DWORD, DWORD, LPSTR, DWORD *);
typedef BOOL (WINAPI *pfn_CryptStringToBinaryW)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);

static void test_crypt_hardening(void)
{
    HMODULE mod = LoadLibraryA("crypt32.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    pfn_CryptBinaryToStringA pB2S = (pfn_CryptBinaryToStringA)(void *)GetProcAddress(mod, "CryptBinaryToStringA");
    pfn_CryptStringToBinaryW pS2B = (pfn_CryptStringToBinaryW)(void *)GetProcAddress(mod, "CryptStringToBinaryW");
    CHECK(pB2S && pS2B);
    if (!pB2S || !pS2B) return;

    const BYTE src[4] = { 0x41, 0x42, 0x43, 0x44 };
    DWORD cch = 64;
    /* Unmapped output pointer -> ERROR_INVALID_PARAMETER, no crash */
    CHECK(!pB2S(src, sizeof(src), 1 /* BASE64 */, (LPSTR)(UINT_PTR)0x1000, &cch) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* HEXRAW short buffer partial copy + NUL */
    char hex_short[8] = { 'X', 'X', 'X', 'X', 'X', 'X', 'X', 'X' };
    cch = 5;
    CHECK(!pB2S(src, sizeof(src), 0x0c /* HEXRAW */ | 0x40000000u /* NOCRLF */, hex_short, &cch) && GetLastError() == ERROR_MORE_DATA);
    CHECK(strcmp(hex_short, "4142") == 0);
    /* Full HEXRAW encode */
    char hex_full[16] = { 0 };
    cch = sizeof(hex_full);
    CHECK(pB2S(src, sizeof(src), 0x0c | 0x40000000u, hex_full, &cch) && cch == 8 && strcmp(hex_full, "41424344") == 0);

    /* CryptStringToBinaryW unmapped output -> ERROR_INVALID_PARAMETER, no crash */
    DWORD cb = 16;
    CHECK(!pS2B(L"41424344", 8, 0x0c /* HEXRAW */, (BYTE *)(UINT_PTR)0x1000, &cb, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* Valid round-trip */
    BYTE dec[8] = { 0 };
    cb = sizeof(dec);
    CHECK(pS2B(L"41424344", 8, 0x0c, dec, &cb, NULL, NULL) && cb == 4 && memcmp(dec, src, 4) == 0);
}

/* ================================================================== 9. httpapi TerminateThread sync UAF */
typedef struct { USHORT MajorVersion; USHORT MinorVersion; } HTTPAPI_VER_t;
typedef struct { ULONG Flags; HANDLE RequestQueueHandle; } HTTP_BINDING_t;
typedef ULONG (WINAPI *pfn_HttpInitialize)(HTTPAPI_VER_t, ULONG, void *);
typedef ULONG (WINAPI *pfn_HttpTerminate)(ULONG, void *);
typedef ULONG (WINAPI *pfn_HttpCreateServerSession)(HTTPAPI_VER_t, ULONGLONG *, ULONG);
typedef ULONG (WINAPI *pfn_HttpCloseServerSession)(ULONGLONG);
typedef ULONG (WINAPI *pfn_HttpCreateUrlGroup)(ULONGLONG, ULONGLONG *, ULONG);
typedef ULONG (WINAPI *pfn_HttpCloseUrlGroup)(ULONGLONG);
typedef ULONG (WINAPI *pfn_HttpSetUrlGroupProperty)(ULONGLONG, int, void *, ULONG);
typedef ULONG (WINAPI *pfn_HttpAddUrlToUrlGroup)(ULONGLONG, LPCWSTR, ULONGLONG, ULONG);
typedef ULONG (WINAPI *pfn_HttpCreateRequestQueue)(HTTPAPI_VER_t, LPCWSTR, void *, ULONG, HANDLE *);
typedef ULONG (WINAPI *pfn_HttpShutdownRequestQueue)(HANDLE);
typedef ULONG (WINAPI *pfn_HttpCloseRequestQueue)(HANDLE);
typedef ULONG (WINAPI *pfn_HttpReceiveHttpRequest)(HANDLE, ULONGLONG, ULONG, void *, ULONG, ULONG *, LPOVERLAPPED);

typedef struct {
    pfn_HttpReceiveHttpRequest pRecv;
    HANDLE queue;
    HANDLE started;
} http_sync_ctx_t;

static DWORD WINAPI http_sync_waiter(void *arg)
{
    http_sync_ctx_t *c = (http_sync_ctx_t *)arg;
    BYTE buf[4096];
    ULONG got = 0;
    SetEvent(c->started);
    /* Blocks synchronously with stack-local PendingOp on q->recv_ops until TerminateThread */
    c->pRecv(c->queue, 0, 0, buf, sizeof(buf), &got, NULL);
    return 0;
}

static void test_httpapi_terminate_sync(void)
{
    HMODULE mod = LoadLibraryA("httpapi.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    pfn_HttpInitialize pInit = (pfn_HttpInitialize)(void *)GetProcAddress(mod, "HttpInitialize");
    pfn_HttpTerminate pTerm = (pfn_HttpTerminate)(void *)GetProcAddress(mod, "HttpTerminate");
    pfn_HttpCreateServerSession pSess = (pfn_HttpCreateServerSession)(void *)GetProcAddress(mod, "HttpCreateServerSession");
    pfn_HttpCloseServerSession pCloseSess = (pfn_HttpCloseServerSession)(void *)GetProcAddress(mod, "HttpCloseServerSession");
    pfn_HttpCreateUrlGroup pGrp = (pfn_HttpCreateUrlGroup)(void *)GetProcAddress(mod, "HttpCreateUrlGroup");
    pfn_HttpCloseUrlGroup pCloseGrp = (pfn_HttpCloseUrlGroup)(void *)GetProcAddress(mod, "HttpCloseUrlGroup");
    pfn_HttpSetUrlGroupProperty pSetProp = (pfn_HttpSetUrlGroupProperty)(void *)GetProcAddress(mod, "HttpSetUrlGroupProperty");
    pfn_HttpAddUrlToUrlGroup pAddUrl = (pfn_HttpAddUrlToUrlGroup)(void *)GetProcAddress(mod, "HttpAddUrlToUrlGroup");
    pfn_HttpCreateRequestQueue pCreateQ = (pfn_HttpCreateRequestQueue)(void *)GetProcAddress(mod, "HttpCreateRequestQueue");
    pfn_HttpShutdownRequestQueue pShutQ = (pfn_HttpShutdownRequestQueue)(void *)GetProcAddress(mod, "HttpShutdownRequestQueue");
    pfn_HttpCloseRequestQueue pCloseQ = (pfn_HttpCloseRequestQueue)(void *)GetProcAddress(mod, "HttpCloseRequestQueue");
    pfn_HttpReceiveHttpRequest pRecv = (pfn_HttpReceiveHttpRequest)(void *)GetProcAddress(mod, "HttpReceiveHttpRequest");
    CHECK(pInit && pTerm && pSess && pCloseSess && pGrp && pCloseGrp && pSetProp && pAddUrl && pCreateQ && pShutQ && pCloseQ && pRecv);
    if (!pInit || !pTerm || !pSess || !pCloseSess || !pGrp || !pCloseGrp || !pSetProp || !pAddUrl || !pCreateQ || !pShutQ || !pCloseQ || !pRecv) return;

    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    HTTPAPI_VER_t v2 = { 2, 0 };
    CHECK(pInit(v2, 1 /* HTTP_INITIALIZE_SERVER */, NULL) == NO_ERROR);

    ULONGLONG sess = 0, grp = 0;
    HANDLE q = NULL;
    CHECK(pSess(v2, &sess, 0) == NO_ERROR && sess != 0);
    CHECK(pGrp(sess, &grp, 0) == NO_ERROR && grp != 0);
    CHECK(pCreateQ(v2, NULL, NULL, 0, &q) == NO_ERROR && q != NULL);
    HTTP_BINDING_t bind = { 1 /* Present */, q };
    CHECK(pSetProp(grp, 7 /* HttpServerBindingProperty */, &bind, sizeof(bind)) == NO_ERROR);

    int port = 0;
    for (int cand = 28410 + (int)(GetCurrentProcessId() % 500); cand < 29200; cand++) {
        WCHAR url[128];
        swprintf(url, 128, L"http://127.0.0.1:%d/hunt6/", cand);
        if (pAddUrl(grp, url, 0x6001, 0) == NO_ERROR) { port = cand; break; }
    }
    CHECK(port != 0);
    if (port) {
        /* 1. Start a thread blocked in synchronous HttpReceiveHttpRequest, then TerminateThread it */
        http_sync_ctx_t ctx = { pRecv, q, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, http_sync_waiter, &ctx, 0, NULL);
        CHECK(th != NULL);
        if (th) {
            WaitForSingleObject(ctx.started, 5000);
            Sleep(100);
            CHECK(TerminateThread(th, 0xDEAD));
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
            CloseHandle(th);
        }
        CloseHandle(ctx.started);

        /* 2. Send a live HTTP request; if dead thread's stack PendingOp remained in q->recv_ops,
         *    httpapi's I/O thread would dereference the unmapped stack and SIGSEGV! */
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(s != INVALID_SOCKET);
        if (s != INVALID_SOCKET) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_port = htons((unsigned short)port);
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            CHECK(connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0);
            const char *req_txt = "GET /hunt6/live HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
            CHECK(send(s, req_txt, (int)strlen(req_txt), 0) == (int)strlen(req_txt));

            BYTE live_buf[4096];
            ULONG got = 0;
            ULONG rr = pRecv(q, 0, 0, live_buf, sizeof(live_buf), &got, NULL);
            CHECK(rr == NO_ERROR && got > 0);
            closesocket(s);
        }
    }

    CHECK(pShutQ(q) == NO_ERROR);
    CHECK(pCloseQ(q) == NO_ERROR);
    CHECK(pCloseGrp(grp) == NO_ERROR);
    CHECK(pCloseSess(sess) == NO_ERROR);
    CHECK(pTerm(1, NULL) == NO_ERROR);
    WSACleanup();
}

int main(void)
{
    test_msi_hardening();
    test_taskschd_hardening();
    test_bsd_concurrent();
    test_rtl_svi();
    test_rasapi32_hardening();
    test_dxva2_hardening();
    test_dhcpcsvc_hardening();
    test_mscms_hardening();
    test_crypt_hardening();
    test_httpapi_terminate_sync();

    if (fails) {
        printf("TEST_HUNT6_SIBS_P0_B1_1438 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_HUNT6_SIBS_P0_B1_1438 OK\n");
    return 0;
}
