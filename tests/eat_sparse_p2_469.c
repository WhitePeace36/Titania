/*
 * Topic 469: Sparse Satellite Synthetic PE EAT Parity Sweep #3 (13 DLLs -> 100% Wine .spec)
 * + COM QueryInterface (QI-2, QI-3) & IShellItem2::GetPropertyStore (PS-2) Siblings.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <propkey.h>
#include <propsys.h>
#include <urlmon.h>
#include <msxml2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <math.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

static HMODULE must_load(const char *dll)
{
    HMODULE h = LoadLibraryA(dll);
    CHECK(h != NULL, "LoadLibraryA(%s) failed (err=%lu)", dll, GetLastError());
    return h;
}

static FARPROC must_proc(HMODULE h, const char *dll, const char *name)
{
    FARPROC p = h ? GetProcAddress(h, name) : NULL;
    CHECK(p != NULL, "GetProcAddress(%s, %s) failed", dll, name);
    return p;
}

static void check_export_list(HMODULE h, const char *dll, const char *const *names, size_t count)
{
    for (size_t i = 0; i < count; i++)
        must_proc(h, dll, names[i]);
}

/* ================================================================ 1. winsta.dll (95/95) */
static void test_winsta(void)
{
    HMODULE m = must_load("winsta.dll");
    if (!m) return;

    static const char *const exports[] = {
        "LogonIdFromWinStationNameA", "LogonIdFromWinStationNameW",
        "RemoteAssistancePrepareSystemRestore",
        "ServerGetInternetConnectorStatus", "ServerLicensingClose",
        "ServerLicensingDeactivateCurrentPolicy", "ServerLicensingFreePolicyInformation",
        "ServerLicensingGetAvailablePolicyIds", "ServerLicensingGetPolicy",
        "ServerLicensingGetPolicyInformationA", "ServerLicensingGetPolicyInformationW",
        "ServerLicensingLoadPolicy", "ServerLicensingOpenA", "ServerLicensingOpenW",
        "ServerLicensingSetPolicy", "ServerLicensingUnloadPolicy",
        "ServerQueryInetConnectorInformationA", "ServerQueryInetConnectorInformationW",
        "ServerSetInternetConnectorStatus", "WinStationActivateLicense",
        "WinStationAutoReconnect", "WinStationBroadcastSystemMessage",
        "WinStationCheckLoopBack", "WinStationCloseServer",
        "WinStationConnectA", "WinStationConnectCallback", "WinStationConnectW",
        "WinStationDisconnect", "WinStationEnumerateA", "WinStationEnumerateLicenses",
        "WinStationEnumerateProcesses", "WinStationEnumerateW",
        "WinStationEnumerate_IndexedA", "WinStationEnumerate_IndexedW",
        "WinStationFreeGAPMemory", "WinStationFreeMemory", "WinStationGenerateLicense",
        "WinStationGetAllProcesses", "WinStationGetLanAdapterNameA",
        "WinStationGetLanAdapterNameW", "WinStationGetMachinePolicy",
        "WinStationGetProcessSid", "WinStationGetTermSrvCountersValue",
        "WinStationInstallLicense", "WinStationIsHelpAssistantSession",
        "WinStationNameFromLogonIdA", "WinStationNameFromLogonIdW",
        "WinStationNtsdDebug", "WinStationOpenServerA", "WinStationOpenServerW",
        "WinStationQueryInformationA", "WinStationQueryInformationW",
        "WinStationQueryLicense", "WinStationQueryLogonCredentialsW",
        "WinStationQueryUpdateRequired", "WinStationRegisterConsoleNotification",
        "WinStationRemoveLicense", "WinStationRenameA", "WinStationRenameW",
        "WinStationReset", "WinStationSendMessageA", "WinStationSendMessageW",
        "WinStationSendWindowMessage", "WinStationServerPing",
        "WinStationSetInformationA", "WinStationSetInformationW",
        "WinStationSetPoolCount", "WinStationShadow", "WinStationShadowStop",
        "WinStationShutdownSystem", "WinStationTerminateProcess",
        "WinStationUnRegisterConsoleNotification", "WinStationVirtualOpen",
        "WinStationWaitSystemEvent", "_NWLogonQueryAdmin", "_NWLogonSetAdmin",
        "_WinStationAnnoyancePopup", "_WinStationBeepOpen", "_WinStationBreakPoint",
        "_WinStationCallback", "_WinStationCheckForApplicationName",
        "_WinStationFUSCanRemoteUserDisconnect", "_WinStationGetApplicationInfo",
        "_WinStationNotifyDisconnectPipe", "_WinStationNotifyLogoff",
        "_WinStationNotifyLogon", "_WinStationNotifyNewSession",
        "_WinStationReInitializeSecurity", "_WinStationReadRegistry",
        "_WinStationShadowTarget", "_WinStationShadowTargetSetup",
        "_WinStationUpdateClientCachedCredentials", "_WinStationUpdateSettings",
        "_WinStationUpdateUserConfig", "_WinStationWaitForConnect"
    };
    check_export_list(m, "winsta", exports, sizeof(exports) / sizeof(exports[0]));

    typedef HANDLE  (WINAPI *pOpenW)(const WCHAR *);
    typedef BOOLEAN (WINAPI *pClose)(HANDLE);
    typedef BOOLEAN (WINAPI *pPing)(HANDLE);
    typedef BOOLEAN (WINAPI *pEnumA)(HANDLE, void **, DWORD *);
    typedef BOOLEAN (WINAPI *pFree)(void *);
    typedef BOOLEAN (WINAPI *pIdFromW)(HANDLE, const WCHAR *, DWORD *);
    typedef BOOLEAN (WINAPI *pIdFromA)(HANDLE, const char *, DWORD *);
    typedef BOOLEAN (WINAPI *pNameFromW)(HANDLE, DWORD, WCHAR *);
    typedef BOOLEAN (WINAPI *pNameFromA)(HANDLE, DWORD, char *);
    typedef BOOLEAN (WINAPI *pEnumProc)(HANDLE, void **);
    typedef BOOLEAN (WINAPI *pHelp)(HANDLE, ULONG);
    typedef BOOLEAN (WINAPI *pLoop)(HANDLE, ULONG, ULONG, const WCHAR *);
    typedef BOOLEAN (WINAPI *pUpd)(HANDLE, ULONG *);

    HANDLE srv = ((pOpenW)GetProcAddress(m, "WinStationOpenServerW"))(NULL);
    CHECK(srv != NULL, "WinStationOpenServerW(NULL)");
    CHECK(((pPing)GetProcAddress(m, "WinStationServerPing"))(srv), "WinStationServerPing");

    void *sids = NULL; DWORD cnt = 0;
    CHECK(((pEnumA)GetProcAddress(m, "WinStationEnumerateA"))(srv, &sids, &cnt) && sids && cnt == 1, "WinStationEnumerateA");
    if (sids) ((pFree)GetProcAddress(m, "WinStationFreeMemory"))(sids);

    DWORD lid = 99;
    CHECK(((pIdFromW)GetProcAddress(m, "LogonIdFromWinStationNameW"))(srv, L"Console", &lid) && lid == 1, "LogonIdFromWinStationNameW");
    lid = 99;
    CHECK(((pIdFromA)GetProcAddress(m, "LogonIdFromWinStationNameA"))(srv, "console", &lid) && lid == 1, "LogonIdFromWinStationNameA");
    WCHAR wname[64] = {0}; char aname[64] = {0};
    CHECK(((pNameFromW)GetProcAddress(m, "WinStationNameFromLogonIdW"))(srv, 1, wname) && wcscmp(wname, L"Console") == 0, "WinStationNameFromLogonIdW");
    CHECK(((pNameFromA)GetProcAddress(m, "WinStationNameFromLogonIdA"))(srv, 1, aname) && strcmp(aname, "Console") == 0, "WinStationNameFromLogonIdA");

    void *pbuf = NULL;
    CHECK(((pEnumProc)GetProcAddress(m, "WinStationEnumerateProcesses"))(srv, &pbuf) && pbuf != NULL, "WinStationEnumerateProcesses");
    if (pbuf) ((pFree)GetProcAddress(m, "WinStationFreeMemory"))(pbuf);

    CHECK(!((pHelp)GetProcAddress(m, "WinStationIsHelpAssistantSession"))(srv, 1), "WinStationIsHelpAssistantSession");
    CHECK(!((pLoop)GetProcAddress(m, "WinStationCheckLoopBack"))(srv, 1, 1, NULL), "WinStationCheckLoopBack");
    ULONG uflags = 99;
    CHECK(((pUpd)GetProcAddress(m, "WinStationQueryUpdateRequired"))(srv, &uflags) && uflags == 0, "WinStationQueryUpdateRequired");

    /* H3: TS_COUNTER exact 24-byte layout (dwCounterID preserved across multi-element array) */
    {
        typedef struct {
            DWORD dwCounterID;
            BOOLEAN bResult;
            BYTE _pad1[3];
            DWORD dwValue;
            DWORD _pad2;
            LONGLONG StartTime;
        } TS_COUNTER_TEST;
        typedef BOOLEAN (WINAPI *pGetCnt)(HANDLE, ULONG, TS_COUNTER_TEST *);
        CHECK(sizeof(TS_COUNTER_TEST) == 24 && offsetof(TS_COUNTER_TEST, dwValue) == 8 && offsetof(TS_COUNTER_TEST, StartTime) == 16,
              "H3 TS_COUNTER_TEST 24-byte layout");
        TS_COUNTER_TEST ctrs[2];
        memset(ctrs, 0xCC, sizeof(ctrs));
        ctrs[0].dwCounterID = 101;
        ctrs[1].dwCounterID = 202;
        CHECK(((pGetCnt)GetProcAddress(m, "WinStationGetTermSrvCountersValue"))(srv, 2, ctrs), "H3 WinStationGetTermSrvCountersValue(2)");
        CHECK(ctrs[0].dwCounterID == 101 && ctrs[0].bResult == FALSE && ctrs[0].dwValue == 0 && ctrs[0].StartTime == 0,
              "H3 TS_COUNTER[0] preserved dwCounterID and zeroed fields");
        CHECK(ctrs[1].dwCounterID == 202 && ctrs[1].bResult == FALSE && ctrs[1].dwValue == 0 && ctrs[1].StartTime == 0,
              "H3 TS_COUNTER[1] preserved dwCounterID and zeroed fields");
    }

    /* H5: WinStationOpenServerA rejects unmapped pointer safely */
    {
        typedef HANDLE (WINAPI *pOpenA)(const char *);
        SetLastError(0);
        HANDLE bad_s = ((pOpenA)GetProcAddress(m, "WinStationOpenServerA"))((const char *)(uintptr_t)0x1000);
        CHECK(bad_s == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "H5 WinStationOpenServerA(unmapped) -> ERROR_INVALID_PARAMETER");
    }

    /* M4: WinStationGetLanAdapterNameW exact 6-arg (@24) signature without clobbering arg 4 */
    {
        typedef BOOLEAN (WINAPI *pLanW)(HANDLE, ULONG, ULONG, WCHAR *, ULONG *, ULONG);
        WCHAR lanbuf[8] = { L'A', L'B', L'C', 0 };
        ULONG buflen = sizeof(lanbuf);
        SetLastError(0);
        BOOLEAN lr = ((pLanW)GetProcAddress(m, "WinStationGetLanAdapterNameW"))(srv, 0, sizeof(lanbuf), lanbuf, &buflen, 0);
        CHECK(!lr && GetLastError() == ERROR_NOT_SUPPORTED && lanbuf[0] == L'A' && buflen == 0,
              "M4 WinStationGetLanAdapterNameW 6-arg ABI & zeros out-len without clobbering arg 4");
    }

    /* L2: WinStationEnumerate_IndexedW splits size check (ERROR_INSUFFICIENT_BUFFER) vs unwritable (ERROR_INVALID_PARAMETER) */
    {
        typedef BOOLEAN (WINAPI *pEnumIdxW)(HANDLE, DWORD *, void *, DWORD *, DWORD *);
        pEnumIdxW fIdx = (pEnumIdxW)GetProcAddress(m, "WinStationEnumerate_IndexedW");
        DWORD ents = 1, bcnt = 4, idx = 0;
        SetLastError(0);
        CHECK(!fIdx(srv, &ents, NULL, &bcnt, &idx) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && bcnt > 4,
              "L2 WinStationEnumerate_IndexedW small/NULL buf -> ERROR_INSUFFICIENT_BUFFER");
        ents = 1; idx = 0;
        SetLastError(0);
        CHECK(!fIdx(srv, &ents, (void *)(uintptr_t)0x1000, &bcnt, &idx) && GetLastError() == ERROR_INVALID_PARAMETER,
              "L2 WinStationEnumerate_IndexedW unwritable buf -> ERROR_INVALID_PARAMETER");
    }

    CHECK(((pClose)GetProcAddress(m, "WinStationCloseServer"))(srv), "WinStationCloseServer");
    CHECK(!((pClose)GetProcAddress(m, "WinStationCloseServer"))(srv), "WinStationCloseServer double-close rejected");

    /* M3: Pre-existing winsta APIs validate hServer handle and reject closed handle with ERROR_INVALID_HANDLE */
    {
        typedef BOOLEAN (WINAPI *pEnumW)(HANDLE, void **, DWORD *);
        typedef BOOLEAN (WINAPI *pQryW)(HANDLE, ULONG, int, void *, ULONG, ULONG *);
        typedef BOOLEAN (WINAPI *pGetProcs)(HANDLE, ULONG, ULONG *, void **);
        void *outp = NULL; DWORD outc = 0; ULONG retlen = 0, nproc = 0;
        SetLastError(0);
        CHECK(!((pEnumW)GetProcAddress(m, "WinStationEnumerateW"))(srv, &outp, &outc) && GetLastError() == ERROR_INVALID_HANDLE,
              "M3 WinStationEnumerateW rejects closed handle");
        SetLastError(0);
        CHECK(!((pQryW)GetProcAddress(m, "WinStationQueryInformationW"))(srv, 1, 8, NULL, 0, &retlen) && GetLastError() == ERROR_INVALID_HANDLE,
              "M3 WinStationQueryInformationW rejects closed handle");
        SetLastError(0);
        CHECK(!((pGetProcs)GetProcAddress(m, "WinStationGetAllProcesses"))(srv, 0, &nproc, &outp) && GetLastError() == ERROR_INVALID_HANDLE,
              "M3 WinStationGetAllProcesses rejects closed handle");
    }
}

/* ================================================================ 2. virtdisk.dll (21/21) */
static void test_virtdisk(void)
{
    HMODULE m = must_load("virtdisk.dll");
    if (!m) return;

    static const char *const exports[] = {
        "AddVirtualDiskParent", "AttachVirtualDisk", "BreakMirrorVirtualDisk",
        "CompactVirtualDisk", "CreateVirtualDisk", "DeleteVirtualDiskMetadata",
        "DetachVirtualDisk", "EnumerateVirtualDiskMetadata", "ExpandVirtualDisk",
        "GetAllAttachedVirtualDiskPhysicalPaths", "GetStorageDependencyInformation",
        "GetVirtualDiskInformation", "GetVirtualDiskMetadata",
        "GetVirtualDiskOperationProgress", "GetVirtualDiskPhysicalPath",
        "MergeVirtualDisk", "MirrorVirtualDisk", "OpenVirtualDisk",
        "ResizeVirtualDisk", "SetVirtualDiskInformation", "SetVirtualDiskMetadata"
    };
    check_export_list(m, "virtdisk", exports, sizeof(exports) / sizeof(exports[0]));

    typedef struct { ULONG DeviceId; GUID VendorId; } VST;
    typedef DWORD (WINAPI *pOpen)(VST *, const WCHAR *, DWORD, DWORD, void *, HANDLE *);
    typedef DWORD (WINAPI *pGetAll)(ULONG *, WCHAR *);
    typedef DWORD (WINAPI *pGetInfo)(HANDLE, ULONG *, void *, ULONG *);
    typedef DWORD (WINAPI *pSetMeta)(HANDLE, const GUID *, ULONG, const void *);
    typedef DWORD (WINAPI *pGetMeta)(HANDLE, const GUID *, ULONG *, void *);
    typedef DWORD (WINAPI *pEnumMeta)(HANDLE, ULONG *, GUID *);
    typedef DWORD (WINAPI *pDelMeta)(HANDLE, const GUID *);

    WCHAR all_paths[16] = { 'X', 0 };
    ULONG all_sz = sizeof(all_paths);
    CHECK(((pGetAll)GetProcAddress(m, "GetAllAttachedVirtualDiskPhysicalPaths"))(&all_sz, all_paths) == ERROR_SUCCESS && all_paths[0] == 0,
          "GetAllAttachedVirtualDiskPhysicalPaths");

    WCHAR tmpdir[MAX_PATH], vdpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(vdpath, L"%seat469.vhdx", tmpdir);
    HANDLE hf = CreateFileW(vdpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, "vhdxfile01234567", 16, &w, NULL); CloseHandle(hf); }

    VST vst = { 3, { 0xEC984AEC, 0xA0F9, 0x47E9, { 0x90, 0x1F, 0x71, 0x41, 0x5A, 0x66, 0x34, 0x5B } } };
    HANDLE hvd = INVALID_HANDLE_VALUE;
    CHECK(((pOpen)GetProcAddress(m, "OpenVirtualDisk"))(&vst, vdpath, 0, 0, NULL, &hvd) == 0 && hvd != INVALID_HANDLE_VALUE, "OpenVirtualDisk");

    /* H2: GET_VIRTUAL_DISK_INFO exact 32-byte layout (Version @ 0, 4-byte union pad, VirtualStorageType @ 8) */
    struct { DWORD Version; DWORD Reserved; VST Type; DWORD Pad; } vinfo;
    CHECK(sizeof(vinfo) == 32 && offsetof(typeof(vinfo), Type) == 8, "H2 GET_VIRTUAL_DISK_INFO 32-byte layout");
    memset(&vinfo, 0, sizeof(vinfo));
    vinfo.Version = 6;
    ULONG isz = 24, used = 0;
    CHECK(((pGetInfo)GetProcAddress(m, "GetVirtualDiskInformation"))(hvd, &isz, &vinfo, &used) == ERROR_INSUFFICIENT_BUFFER && used == 32,
          "H2 GetVirtualDiskInformation(<32B) returns ERROR_INSUFFICIENT_BUFFER used=%lu", used);
    isz = sizeof(vinfo); used = 0;
    CHECK(((pGetInfo)GetProcAddress(m, "GetVirtualDiskInformation"))(hvd, &isz, &vinfo, &used) == 0 && vinfo.Type.DeviceId == 3 && used == 32,
          "H2 GetVirtualDiskInformation(32B) DeviceId=%lu used=%lu", vinfo.Type.DeviceId, used);

    GUID mk = { 0x46900001, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    const char payload[] = "meta469";
    CHECK(((pSetMeta)GetProcAddress(m, "SetVirtualDiskMetadata"))(hvd, &mk, 7, payload) == 0, "SetVirtualDiskMetadata");
    GUID keys[4]; ULONG nkeys = 4;
    CHECK(((pEnumMeta)GetProcAddress(m, "EnumerateVirtualDiskMetadata"))(hvd, &nkeys, keys) == 0 && nkeys == 1 && memcmp(&keys[0], &mk, sizeof(GUID)) == 0,
          "EnumerateVirtualDiskMetadata");
    char mbuf[16] = {0}; ULONG msz = sizeof(mbuf);
    CHECK(((pGetMeta)GetProcAddress(m, "GetVirtualDiskMetadata"))(hvd, &mk, &msz, mbuf) == 0 && msz == 7 && memcmp(mbuf, "meta469", 7) == 0,
          "GetVirtualDiskMetadata");
    CHECK(((pDelMeta)GetProcAddress(m, "DeleteVirtualDiskMetadata"))(hvd, &mk) == 0, "DeleteVirtualDiskMetadata");
    CHECK(((pGetMeta)GetProcAddress(m, "GetVirtualDiskMetadata"))(hvd, &mk, &msz, mbuf) == ERROR_FILE_NOT_FOUND, "GetVirtualDiskMetadata after delete");

    CloseHandle(hvd);
    DeleteFileW(vdpath);
}

/* ================================================================ 3. cldapi.dll (51/51) */
static void test_cldapi(void)
{
    HMODULE m = must_load("cldapi.dll");
    if (!m) return;

    static const char *const exports[] = {
        "CfAbortOperation", "CfCloseAppPolicy", "CfCloseHandle",
        "CfConnectSyncRoot", "CfConvertToPlaceholder", "CfCreatePlaceholders",
        "CfDehydratePlaceholder", "CfDehydratePlaceholderEx", "CfDisconnectSyncRoot",
        "CfEnumAppPolicy", "CfExecute", "CfGetCorrelationVector",
        "CfGetLastSyncStatus", "CfGetPlaceholderInfo", "CfGetPlaceholderRangeInfo",
        "CfGetPlaceholderRangeInfoForHydration", "CfGetPlaceholderStateFromAttributeTag",
        "CfGetPlaceholderStateFromFileInfo", "CfGetPlaceholderStateFromFindData",
        "CfGetPlatformInfo", "CfGetSyncRootInfoByHandle", "CfGetSyncRootInfoByPath",
        "CfGetTransferKey", "CfGetWin32HandleFromProtectedHandle",
        "CfHydratePlaceholder", "CfHydratePlaceholderWithAttributionPrivate",
        "CfLockProperties", "CfOpenAppPolicy", "CfOpenFileWithOplock",
        "CfOpenProgressEvent", "CfQueryProgress", "CfQuerySyncProviderStatus",
        "CfReferenceProtectedHandle", "CfRegisterSyncRoot", "CfReleaseProtectedHandle",
        "CfReleaseTransferKey", "CfReportProviderProgress", "CfReportProviderProgress2",
        "CfReportSyncStatus", "CfRetrieveProperties", "CfRevertPlaceholder",
        "CfSetAppPolicy", "CfSetCorrelationVector", "CfSetInSyncState",
        "CfSetPinState", "CfStoreProperties", "CfTestToggleSyncMsgThreadWaitEvent",
        "CfUnlockProperties", "CfUnregisterSyncRoot", "CfUpdatePlaceholder",
        "CfUpdateSyncProviderStatus"
    };
    check_export_list(m, "cldapi", exports, sizeof(exports) / sizeof(exports[0]));

    typedef DWORD   (WINAPI *pStateAttr)(DWORD, DWORD);
    typedef DWORD   (WINAPI *pStateFind)(const WIN32_FIND_DATAW *);
    typedef HRESULT (WINAPI *pDisconn)(LONGLONG);
    typedef HRESULT (WINAPI *pProg)(LONGLONG, LONGLONG, LONGLONG, LONGLONG);

    pStateAttr fAttr = (pStateAttr)GetProcAddress(m, "CfGetPlaceholderStateFromAttributeTag");
    CHECK(fAttr(FILE_ATTRIBUTE_NORMAL, 0) == 0, "CfGetPlaceholderStateFromAttributeTag normal");
    CHECK(fAttr(FILE_ATTRIBUTE_REPARSE_POINT, 0x9000001Au) == 1, "CfGetPlaceholderStateFromAttributeTag cloud");

    WIN32_FIND_DATAW fd;
    memset(&fd, 0, sizeof(fd));
    fd.dwFileAttributes = FILE_ATTRIBUTE_REPARSE_POINT;
    fd.dwReserved0 = 0x9000001Au;
    CHECK(((pStateFind)GetProcAddress(m, "CfGetPlaceholderStateFromFindData"))(&fd) == 1, "CfGetPlaceholderStateFromFindData");
    CHECK(((pDisconn)GetProcAddress(m, "CfDisconnectSyncRoot"))(0) == E_INVALIDARG, "CfDisconnectSyncRoot i386 64-bit arg");
    CHECK(((pProg)GetProcAddress(m, "CfReportProviderProgress"))(1, 2, 100, 50) == (HRESULT)0x8007017Cu, "CfReportProviderProgress i386 4x64-bit args (unknown conn -> ERROR_CLOUD_FILE_INVALID_REQUEST)");
    CHECK(((pProg)GetProcAddress(m, "CfReportProviderProgress"))(0, 2, 100, 50) == E_INVALIDARG, "CfReportProviderProgress i386 4x64-bit args (conn=0 -> E_INVALIDARG)");

    /* L1 & L7: CfGetCorrelationVector/CfSetCorrelationVector 130-byte probe & CfConnectSyncRoot unwritable conn_key */
    {
        typedef HRESULT (WINAPI *pConn)(const WCHAR *, const void *, const void *, DWORD, LONGLONG *);
        typedef HRESULT (WINAPI *pGetCV)(HANDLE, void *);
        CHECK(((pConn)GetProcAddress(m, "CfConnectSyncRoot"))(L"C:\\", NULL, NULL, 0, (LONGLONG *)(uintptr_t)0x1000) == E_INVALIDARG,
              "L7 CfConnectSyncRoot(unwritable conn_key) -> E_INVALIDARG");
        WCHAR ctmp[MAX_PATH], cpath[MAX_PATH];
        GetTempPathW(MAX_PATH, ctmp);
        wsprintfW(cpath, L"%scld469.tmp", ctmp);
        HANDLE hcf = CreateFileW(cpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hcf != INVALID_HANDLE_VALUE, "L1 create temp file for CfGetCorrelationVector");
        if (hcf != INVALID_HANDLE_VALUE) {
            BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
            if (pg && VirtualAlloc(pg, 4096, MEM_COMMIT, PAGE_READWRITE)) {
                /* 129 writable bytes followed by unmapped page -> must fail 130-byte probe! */
                CHECK(((pGetCV)GetProcAddress(m, "CfGetCorrelationVector"))(hcf, pg + 4096 - 129) == E_INVALIDARG,
                      "L1 CfGetCorrelationVector(129B before guard page) -> E_INVALIDARG");
                /* Full 130 writable bytes -> passes probe and returns ERROR_CLOUD_FILE_NOT_A_CLOUD_FILE (0x80070178) */
                CHECK(((pGetCV)GetProcAddress(m, "CfGetCorrelationVector"))(hcf, pg + 4096 - 130) == (HRESULT)0x80070178u,
                      "L1 CfGetCorrelationVector(130B writable) -> 0x80070178");
            }
            if (pg) VirtualFree(pg, 0, MEM_RELEASE);
            CloseHandle(hcf);
            DeleteFileW(cpath);
        }
    }
}

/* ================================================================ 4. wofutil.dll (11/11) */
static void test_wofutil(void)
{
    HMODULE m = must_load("wofutil.dll");
    if (!m) return;

    static const char *const exports[] = {
        "WofEnumEntries", "WofFileEnumFiles", "WofGetDriverVersion",
        "WofIsExternalFile", "WofSetFileDataLocation", "WofShouldCompressBinaries",
        "WofWimAddEntry", "WofWimEnumFiles", "WofWimRemoveEntry",
        "WofWimSuspendEntry", "WofWimUpdateEntry"
    };
    check_export_list(m, "wofutil", exports, sizeof(exports) / sizeof(exports[0]));

    typedef HRESULT (WINAPI *pVer)(HANDLE, ULONG, ULONG *);
    typedef HRESULT (WINAPI *pEnum)(const WCHAR *, ULONG, void *, void *);
    typedef HRESULT (WINAPI *pWimEnum)(const WCHAR *, ULONGLONG, void *, void *);
    typedef HRESULT (WINAPI *pWimRem)(const WCHAR *, ULONGLONG);

    /* M5: WofGetDriverVersion validates real handle vs invalid handle (HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE)) */
    ULONG ver = 0;
    WCHAR wtmp[MAX_PATH], wpath[MAX_PATH];
    GetTempPathW(MAX_PATH, wtmp);
    wsprintfW(wpath, L"%swof469.tmp", wtmp);
    HANDLE hwf = CreateFileW(wpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hwf != INVALID_HANDLE_VALUE, "M5 create temp file for WofGetDriverVersion");
    if (hwf != INVALID_HANDLE_VALUE) {
        CHECK(((pVer)GetProcAddress(m, "WofGetDriverVersion"))(hwf, 1, &ver) == S_OK && ver == 1, "M5 WofGetDriverVersion(valid handle)");
        CloseHandle(hwf);
        DeleteFileW(wpath);
    }
    ver = 99;
    CHECK(((pVer)GetProcAddress(m, "WofGetDriverVersion"))((HANDLE)(uintptr_t)0x1234, 1, &ver) == (HRESULT)0x80070006u,
          "M5 WofGetDriverVersion(invalid handle) -> 0x80070006");
    CHECK(((pEnum)GetProcAddress(m, "WofEnumEntries"))(L"C:\\", 1, (void *)(uintptr_t)1, NULL) == S_OK, "WofEnumEntries");
    CHECK(((pWimEnum)GetProcAddress(m, "WofWimEnumFiles"))(L"C:\\", 0, (void *)(uintptr_t)1, NULL) == S_OK, "WofWimEnumFiles ULONGLONG ABI");
    CHECK(((pWimRem)GetProcAddress(m, "WofWimRemoveEntry"))(L"C:\\", 1) == (HRESULT)0x80070002u, "WofWimRemoveEntry ULONGLONG ABI");
}

/* ================================================================ 5. vssapi.dll (82/82) */
static void test_vssapi(void)
{
    HMODULE m = must_load("vssapi.dll");
    if (!m) return;

    static const char *const c_exports[] = {
        "CreateVssBackupComponentsInternal", "CreateVssExamineWriterMetadataInternal",
        "CreateVssExpressWriterInternal", "CreateWriter", "CreateWriterEx",
        "DllCanUnloadNow", "DllGetClassObject",
        "GetProviderMgmtInterface", "GetProviderMgmtInterfaceInternal",
        "IsVolumeSnapshotted", "IsVolumeSnapshottedInternal",
        "ShouldBlockRevert", "ShouldBlockRevertInternal",
        "VssFreeSnapshotProperties", "VssFreeSnapshotPropertiesInternal"
    };
    check_export_list(m, "vssapi", c_exports, sizeof(c_exports) / sizeof(c_exports[0]));

#ifdef _WIN64
    static const char *const cpp_exports[] = {
        "??0CVssJetWriter@@QEAA@XZ", "??0CVssWriter@@QEAA@XZ",
        "??1CVssJetWriter@@UEAA@XZ", "??1CVssWriter@@UEAA@XZ",
        "?AreComponentsSelected@CVssJetWriter@@IEBA_NXZ", "?AreComponentsSelected@CVssWriter@@IEBA_NXZ",
        "?CreateVssBackupComponents@@YAJPEAPEAVIVssBackupComponents@@@Z",
        "?CreateVssExamineWriterMetadata@@YAJPEAGPEAPEAVIVssExamineWriterMetadata@@@Z",
        "?CreateVssSnapshotSetDescription@@YAJU_GUID@@JPEAPEAVIVssSnapshotSetDescription@@@Z",
        "?CreateVssSnapshotSetDescription@@YGJU_GUID@@JPAPAVIVssSnapshotSetDescription@@@Z",
        "?GetBackupType@CVssJetWriter@@IEBA?AW4_VSS_BACKUP_TYPE@@XZ",
        "?GetBackupType@CVssWriter@@IEBA?AW4_VSS_BACKUP_TYPE@@XZ",
        "?GetContext@CVssJetWriter@@IEBAJXZ", "?GetContext@CVssWriter@@IEBAJXZ",
        "?GetCurrentLevel@CVssJetWriter@@IEBA?AW4_VSS_APPLICATION_LEVEL@@XZ",
        "?GetCurrentLevel@CVssWriter@@IEBA?AW4_VSS_APPLICATION_LEVEL@@XZ",
        "?GetCurrentSnapshotSetId@CVssJetWriter@@IEBA?AU_GUID@@XZ",
        "?GetCurrentSnapshotSetId@CVssWriter@@IEBA?AU_GUID@@XZ",
        "?GetCurrentVolumeArray@CVssJetWriter@@IEBAPEAPEBGXZ",
        "?GetCurrentVolumeArray@CVssWriter@@IEBAPEAPEBGXZ",
        "?GetCurrentVolumeCount@CVssJetWriter@@IEBAIXZ",
        "?GetCurrentVolumeCount@CVssWriter@@IEBAIXZ",
        "?GetRestoreType@CVssJetWriter@@IEBA?AW4_VSS_RESTORE_TYPE@@XZ",
        "?GetRestoreType@CVssWriter@@IEBA?AW4_VSS_RESTORE_TYPE@@XZ",
        "?GetSnapshotDeviceName@CVssJetWriter@@IEBAJPEBGPEAPEBG@Z",
        "?GetSnapshotDeviceName@CVssWriter@@IEBAJPEBGPEAPEBG@Z",
        "?Initialize@CVssJetWriter@@QEAAJU_GUID@@PEBG_N211K@Z",
        "?Initialize@CVssWriter@@QEAAJU_GUID@@PEBGW4VSS_USAGE_TYPE@@W4VSS_SOURCE_TYPE@@W4_VSS_APPLICATION_LEVEL@@KW4VSS_ALTERNATE_WRITER_STATE@@_N1@Z",
        "?InstallAlternateWriter@CVssWriter@@QEAAJU_GUID@@0@Z",
        "?IsBootableSystemStateBackedUp@CVssJetWriter@@IEBA_NXZ",
        "?IsBootableSystemStateBackedUp@CVssWriter@@IEBA_NXZ",
        "?IsPartialFileSupportEnabled@CVssJetWriter@@IEBA_NXZ",
        "?IsPartialFileSupportEnabled@CVssWriter@@IEBA_NXZ",
        "?IsPathAffected@CVssJetWriter@@IEBA_NPEBG@Z",
        "?IsPathAffected@CVssWriter@@IEBA_NPEBG@Z",
        "?LoadVssSnapshotSetDescription@@YAJPEBGPEAPEAVIVssSnapshotSetDescription@@U_GUID@@@Z",
        "?LoadVssSnapshotSetDescription@@YGJPBGPAPAVIVssSnapshotSetDescription@@U_GUID@@@Z",
        "?OnAbortBegin@CVssJetWriter@@UEAAXXZ", "?OnAbortEnd@CVssJetWriter@@UEAAXXZ",
        "?OnBackOffIOOnVolume@CVssWriter@@UEAA_NPEAGU_GUID@@1@Z",
        "?OnBackupComplete@CVssWriter@@UEAA_NPEAVIVssWriterComponents@@@Z",
        "?OnBackupCompleteBegin@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@@Z",
        "?OnBackupCompleteEnd@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@_N@Z",
        "?OnBackupShutdown@CVssWriter@@UEAA_NU_GUID@@@Z",
        "?OnContinueIOOnVolume@CVssWriter@@UEAA_NPEAGU_GUID@@1@Z",
        "?OnFreezeBegin@CVssJetWriter@@UEAA_NXZ", "?OnFreezeEnd@CVssJetWriter@@UEAA_N_N@Z",
        "?OnIdentify@CVssJetWriter@@UEAA_NPEAVIVssCreateWriterMetadata@@@Z",
        "?OnIdentify@CVssWriter@@UEAA_NPEAVIVssCreateWriterMetadata@@@Z",
        "?OnPostRestore@CVssWriter@@UEAA_NPEAVIVssWriterComponents@@@Z",
        "?OnPostRestoreBegin@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@@Z",
        "?OnPostRestoreEnd@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@_N@Z",
        "?OnPostSnapshot@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@@Z",
        "?OnPostSnapshot@CVssWriter@@UEAA_NPEAVIVssWriterComponents@@@Z",
        "?OnPreRestore@CVssWriter@@UEAA_NPEAVIVssWriterComponents@@@Z",
        "?OnPreRestoreBegin@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@@Z",
        "?OnPreRestoreEnd@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@_N@Z",
        "?OnPrepareBackup@CVssWriter@@UEAA_NPEAVIVssWriterComponents@@@Z",
        "?OnPrepareBackupBegin@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@@Z",
        "?OnPrepareBackupEnd@CVssJetWriter@@UEAA_NPEAVIVssWriterComponents@@_N@Z",
        "?OnPrepareSnapshotBegin@CVssJetWriter@@UEAA_NXZ",
        "?OnPrepareSnapshotEnd@CVssJetWriter@@UEAA_N_N@Z",
        "?OnThawBegin@CVssJetWriter@@UEAA_NXZ", "?OnThawEnd@CVssJetWriter@@UEAA_N_N@Z",
        "?OnVSSApplicationStartup@CVssWriter@@UEAA_NXZ", "?OnVSSShutdown@CVssWriter@@UEAA_NXZ",
        "?SetWriterFailure@CVssJetWriter@@IEAAJJ@Z", "?SetWriterFailure@CVssWriter@@IEAAJJ@Z",
        "?Subscribe@CVssWriter@@QEAAJK@Z", "?Uninitialize@CVssJetWriter@@QEAAXXZ",
        "?Unsubscribe@CVssWriter@@QEAAJXZ"
    };
#else
    static const char *const cpp_exports[] = {
        "??0CVssJetWriter@@QAE@XZ", "??0CVssWriter@@QAE@XZ",
        "??1CVssJetWriter@@UAE@XZ", "??1CVssWriter@@UAE@XZ",
        "?AreComponentsSelected@CVssJetWriter@@IBG_NXZ", "?AreComponentsSelected@CVssWriter@@IBG_NXZ",
        "?CreateVssBackupComponents@@YGJPAPAVIVssBackupComponents@@@Z",
        "?CreateVssExamineWriterMetadata@@YGJPAGPAPAVIVssExamineWriterMetadata@@@Z",
        "?CreateVssSnapshotSetDescription@@YGJU_GUID@@JPAPAVIVssSnapshotSetDescription@@@Z",
        "?GetBackupType@CVssJetWriter@@IBG?AW4_VSS_BACKUP_TYPE@@XZ",
        "?GetBackupType@CVssWriter@@IBG?AW4_VSS_BACKUP_TYPE@@XZ",
        "?GetContext@CVssJetWriter@@IBGJXZ", "?GetContext@CVssWriter@@IBGJXZ",
        "?GetCurrentLevel@CVssJetWriter@@IBG?AW4_VSS_APPLICATION_LEVEL@@XZ",
        "?GetCurrentLevel@CVssWriter@@IBG?AW4_VSS_APPLICATION_LEVEL@@XZ",
        "?GetCurrentSnapshotSetId@CVssJetWriter@@IBG?AU_GUID@@XZ",
        "?GetCurrentSnapshotSetId@CVssWriter@@IBG?AU_GUID@@XZ",
        "?GetCurrentVolumeArray@CVssJetWriter@@IBGPAPBGXZ",
        "?GetCurrentVolumeArray@CVssWriter@@IBGPAPBGXZ",
        "?GetCurrentVolumeCount@CVssJetWriter@@IBGIXZ",
        "?GetCurrentVolumeCount@CVssWriter@@IBGIXZ",
        "?GetRestoreType@CVssJetWriter@@IBG?AW4_VSS_RESTORE_TYPE@@XZ",
        "?GetRestoreType@CVssWriter@@IBG?AW4_VSS_RESTORE_TYPE@@XZ",
        "?GetSnapshotDeviceName@CVssJetWriter@@IBGJPBGPAPBG@Z",
        "?GetSnapshotDeviceName@CVssWriter@@IBGJPBGPAPBG@Z",
        "?Initialize@CVssJetWriter@@QAGJU_GUID@@PBG_N211K@Z",
        "?Initialize@CVssWriter@@QAGJU_GUID@@PBGW4VSS_USAGE_TYPE@@W4VSS_SOURCE_TYPE@@W4_VSS_APPLICATION_LEVEL@@KW4VSS_ALTERNATE_WRITER_STATE@@_N1@Z",
        "?InstallAlternateWriter@CVssWriter@@QAGJU_GUID@@0@Z",
        "?IsBootableSystemStateBackedUp@CVssJetWriter@@IBG_NXZ",
        "?IsBootableSystemStateBackedUp@CVssWriter@@IBG_NXZ",
        "?IsPartialFileSupportEnabled@CVssJetWriter@@IBG_NXZ",
        "?IsPartialFileSupportEnabled@CVssWriter@@IBG_NXZ",
        "?IsPathAffected@CVssJetWriter@@IBG_NPBG@Z",
        "?IsPathAffected@CVssWriter@@IBG_NPBG@Z",
        "?LoadVssSnapshotSetDescription@@YGJPBGPAPAVIVssSnapshotSetDescription@@U_GUID@@@Z",
        "?OnAbortBegin@CVssJetWriter@@UAGXXZ", "?OnAbortEnd@CVssJetWriter@@UAGXXZ",
        "?OnBackOffIOOnVolume@CVssWriter@@UAG_NPAGU_GUID@@1@Z",
        "?OnBackupComplete@CVssWriter@@UAG_NPAVIVssWriterComponents@@@Z",
        "?OnBackupCompleteBegin@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@@Z",
        "?OnBackupCompleteEnd@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@_N@Z",
        "?OnBackupShutdown@CVssWriter@@UAG_NU_GUID@@@Z",
        "?OnContinueIOOnVolume@CVssWriter@@UAG_NPAGU_GUID@@1@Z",
        "?OnFreezeBegin@CVssJetWriter@@UAG_NXZ", "?OnFreezeEnd@CVssJetWriter@@UAG_N_N@Z",
        "?OnIdentify@CVssJetWriter@@UAG_NPAVIVssCreateWriterMetadata@@@Z",
        "?OnIdentify@CVssWriter@@UAG_NPAVIVssCreateWriterMetadata@@@Z",
        "?OnPostRestore@CVssWriter@@UAG_NPAVIVssWriterComponents@@@Z",
        "?OnPostRestoreBegin@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@@Z",
        "?OnPostRestoreEnd@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@_N@Z",
        "?OnPostSnapshot@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@@Z",
        "?OnPostSnapshot@CVssWriter@@UAG_NPAVIVssWriterComponents@@@Z",
        "?OnPreRestore@CVssWriter@@UAG_NPAVIVssWriterComponents@@@Z",
        "?OnPreRestoreBegin@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@@Z",
        "?OnPreRestoreEnd@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@_N@Z",
        "?OnPrepareBackup@CVssWriter@@UAG_NPAVIVssWriterComponents@@@Z",
        "?OnPrepareBackupBegin@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@@Z",
        "?OnPrepareBackupEnd@CVssJetWriter@@UAG_NPAVIVssWriterComponents@@_N@Z",
        "?OnPrepareSnapshotBegin@CVssJetWriter@@UAG_NXZ",
        "?OnPrepareSnapshotEnd@CVssJetWriter@@UAG_N_N@Z",
        "?OnThawBegin@CVssJetWriter@@UAG_NXZ", "?OnThawEnd@CVssJetWriter@@UAG_N_N@Z",
        "?OnVSSApplicationStartup@CVssWriter@@UAG_NXZ", "?OnVSSShutdown@CVssWriter@@UAG_NXZ",
        "?SetWriterFailure@CVssJetWriter@@IAGJJ@Z", "?SetWriterFailure@CVssWriter@@IAGJJ@Z",
        "?Subscribe@CVssWriter@@QAGJK@Z", "?Uninitialize@CVssJetWriter@@QAGXXZ",
        "?Unsubscribe@CVssWriter@@QAGJXZ"
    };
#endif
    check_export_list(m, "vssapi", cpp_exports, sizeof(cpp_exports) / sizeof(cpp_exports[0]));

    typedef HRESULT (WINAPI *pIsSnap)(WCHAR *, BOOL *, LONG *);
    typedef HRESULT (WINAPI *pBlock)(const WCHAR *, BOOLEAN *);
    typedef GUID *(WINAPI *pGetSnapId)(const void *, GUID *);

    BOOL present = TRUE; LONG cap = 99;
    CHECK(((pIsSnap)GetProcAddress(m, "IsVolumeSnapshotted"))(L"C:\\", &present, &cap) == S_OK && !present && cap == 0,
          "IsVolumeSnapshotted");
    BOOLEAN blk = TRUE;
    CHECK(((pBlock)GetProcAddress(m, "ShouldBlockRevert"))(L"C:\\", &blk) == S_OK && !blk, "ShouldBlockRevert");

    void *wbuf[4] = {0};
    GUID out_g; memset(&out_g, 0xAA, sizeof(out_g));
#ifdef _WIN64
    pGetSnapId fSnapId = (pGetSnapId)GetProcAddress(m, "?GetCurrentSnapshotSetId@CVssWriter@@IEBA?AU_GUID@@XZ");
#else
    pGetSnapId fSnapId = (pGetSnapId)GetProcAddress(m, "?GetCurrentSnapshotSetId@CVssWriter@@IBG?AU_GUID@@XZ");
#endif
    GUID *ret_g = fSnapId(wbuf, &out_g);
    CHECK(ret_g == &out_g && out_g.Data1 == 0, "CVssWriter::GetCurrentSnapshotSetId sret ABI");

    /* H4: CVssWriter::Initialize & CVssJetWriter::Initialize probe wszWriterName before taking lock */
    {
        typedef HRESULT (WINAPI *pWInit)(void *, GUID, const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, const WCHAR *);
        typedef HRESULT (WINAPI *pJetInit)(void *, GUID, const WCHAR *, bool, bool, const WCHAR *, const WCHAR *, DWORD);
        GUID wid = { 0x12345678, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
#ifdef _WIN64
        pWInit fWInit = (pWInit)GetProcAddress(m, "?Initialize@CVssWriter@@QEAAJU_GUID@@PEBGW4VSS_USAGE_TYPE@@W4VSS_SOURCE_TYPE@@W4_VSS_APPLICATION_LEVEL@@KW4VSS_ALTERNATE_WRITER_STATE@@_N1@Z");
        pJetInit fJInit = (pJetInit)GetProcAddress(m, "?Initialize@CVssJetWriter@@QEAAJU_GUID@@PEBG_N211K@Z");
#else
        pWInit fWInit = (pWInit)GetProcAddress(m, "?Initialize@CVssWriter@@QAGJU_GUID@@PBGW4VSS_USAGE_TYPE@@W4VSS_SOURCE_TYPE@@W4_VSS_APPLICATION_LEVEL@@KW4VSS_ALTERNATE_WRITER_STATE@@_N1@Z");
        pJetInit fJInit = (pJetInit)GetProcAddress(m, "?Initialize@CVssJetWriter@@QAGJU_GUID@@PBG_N211K@Z");
#endif
        CHECK(fWInit && fWInit(wbuf, wid, (const WCHAR *)(uintptr_t)0x1000, 0, 0, 0, 0, 0, 0, NULL) == E_INVALIDARG,
              "H4 CVssWriter::Initialize(unmapped name) -> E_INVALIDARG");
        CHECK(fJInit && fJInit(wbuf, wid, (const WCHAR *)(uintptr_t)0x1000, false, false, NULL, NULL, 0) == E_INVALIDARG,
              "H4 CVssJetWriter::Initialize(unmapped name) -> E_INVALIDARG");
        CHECK(fWInit && fWInit(wbuf, wid, L"TestWriter469", 1, 2, 3, 60000, 0, 0, NULL) == S_OK,
              "H4 CVssWriter::Initialize(valid name) succeeds after rejected call (lock intact)");
    }
}

/* ================================================================ 6. srclient.dll (13/13) */
static void test_srclient(void)
{
    HMODULE m = must_load("srclient.dll");
    if (!m) return;

    static const char *const exports[] = {
        "DisableSR", "DisableSRInternal", "EnableSR", "EnableSREx",
        "EnableSRInternal", "SRNewSystemId", "SRRemoveRestorePoint",
        "SRSetRestorePointA", "SRSetRestorePointInternal", "SRSetRestorePointW",
        "SetSRStateAfterSetup", "SysprepCleanup", "SysprepGeneralize"
    };
    check_export_list(m, "srclient", exports, sizeof(exports) / sizeof(exports[0]));

#pragma pack(push, 1)
    typedef struct { DWORD dwEventType, dwRestorePtType; int64_t llSequenceNumber; WCHAR szDescription[256]; } RPINFOW;
    typedef struct { DWORD nStatus; int64_t llSequenceNumber; } SMGRSTATUS;
#pragma pack(pop)
    typedef BOOL  (WINAPI *pSetInt)(RPINFOW *, SMGRSTATUS *, BOOL);
    typedef DWORD (WINAPI *pRem)(DWORD);
    typedef DWORD (WINAPI *pEn)(const WCHAR *);

    RPINFOW rp; memset(&rp, 0, sizeof(rp));
    rp.dwEventType = 100;
    SMGRSTATUS st = { 99, 0 };
    CHECK(((pSetInt)GetProcAddress(m, "SRSetRestorePointInternal"))(&rp, &st, FALSE) && st.llSequenceNumber > 0, "SRSetRestorePointInternal");
    CHECK(((pRem)GetProcAddress(m, "SRRemoveRestorePoint"))((DWORD)st.llSequenceNumber) == ERROR_SUCCESS, "SRRemoveRestorePoint created");
    CHECK(((pRem)GetProcAddress(m, "SRRemoveRestorePoint"))((DWORD)st.llSequenceNumber) == ERROR_INVALID_DATA, "SRRemoveRestorePoint removed");
    CHECK(((pEn)GetProcAddress(m, "EnableSR"))(L"C:\\") == ERROR_SUCCESS, "EnableSR");

    /* L3: srclient ordinals 1 (SysprepCleanup) & 2 (SysprepGeneralize) */
    {
        FARPROC o1 = GetProcAddress(m, MAKEINTRESOURCEA(1));
        FARPROC o2 = GetProcAddress(m, MAKEINTRESOURCEA(2));
        CHECK(o1 != NULL && o1 == GetProcAddress(m, "SysprepCleanup"), "L3 srclient ordinal 1 == SysprepCleanup");
        CHECK(o2 != NULL && o2 == GetProcAddress(m, "SysprepGeneralize"), "L3 srclient ordinal 2 == SysprepGeneralize");
    }
}

/* ================================================================ 7. vdmdbg.dll (19/19) */
static void test_vdmdbg(void)
{
    HMODULE m = must_load("vdmdbg.dll");
    if (!m) return;

    static const char *const exports[] = {
        "VDMBreakThread", "VDMDetectWOW", "VDMEnumProcessWOW",
        "VDMEnumTaskWOW", "VDMEnumTaskWOWEx", "VDMGetModuleSelector",
        "VDMGetPointer", "VDMGetSelectorModule", "VDMGetThreadContext",
        "VDMGetThreadSelectorEntry", "VDMGlobalFirst", "VDMGlobalNext",
        "VDMKillWOW", "VDMModuleFirst", "VDMModuleNext",
        "VDMProcessException", "VDMSetThreadContext", "VDMStartTaskInWOW",
        "VDMTerminateTaskWOW"
    };
    check_export_list(m, "vdmdbg", exports, sizeof(exports) / sizeof(exports[0]));

    typedef BOOL (WINAPI *pDet)(void);
    typedef INT  (WINAPI *pEnumEx)(DWORD, void *, LPARAM);
    typedef BOOL (WINAPI *pGetCtx)(HANDLE, void *);
    CHECK(!((pDet)GetProcAddress(m, "VDMDetectWOW"))(), "VDMDetectWOW");
    CHECK(((pEnumEx)GetProcAddress(m, "VDMEnumTaskWOWEx"))(GetCurrentProcessId(), NULL, 0) == 0, "VDMEnumTaskWOWEx");
    CHECK(!((pGetCtx)GetProcAddress(m, "VDMGetThreadContext"))(GetCurrentThread(), NULL), "VDMGetThreadContext");
}

/* Minimal COM objects for M1 (UiaPatternObj COM IUnknown vtable + VariantClear) */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyPatUnk;

static HRESULT WINAPI dummy_pat_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) { *ppv = self; IUnknown_AddRef(self); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_pat_addref(IUnknown *self) { return InterlockedIncrement(&((DummyPatUnk *)self)->refs); }
static ULONG WINAPI dummy_pat_release(IUnknown *self) { return InterlockedDecrement(&((DummyPatUnk *)self)->refs); }
static const IUnknownVtbl g_dummy_pat_vtbl = { dummy_pat_qi, dummy_pat_addref, dummy_pat_release };

typedef struct DummyRawProvVtbl {
    HRESULT (WINAPI *QueryInterface)(void *self, REFIID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *self);
    ULONG   (WINAPI *Release)(void *self);
    HRESULT (WINAPI *get_ProviderOptions)(void *self, int *pRetVal);
    HRESULT (WINAPI *GetPatternProvider)(void *self, int patternId, IUnknown **pRetVal);
    HRESULT (WINAPI *GetPropertyValue)(void *self, int propertyId, VARIANT *pRetVal);
    HRESULT (WINAPI *get_HostRawElementProvider)(void *self, void **pRetVal);
} DummyRawProvVtbl;

typedef struct {
    const DummyRawProvVtbl *lpVtbl;
    LONG refs;
    DummyPatUnk *pat;
} DummyRawProv;

static HRESULT WINAPI dummy_prov_qi(void *self, REFIID riid, void **ppv)
{
    (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = self;
    InterlockedIncrement(&((DummyRawProv *)self)->refs);
    return S_OK;
}
static ULONG WINAPI dummy_prov_addref(void *self) { return InterlockedIncrement(&((DummyRawProv *)self)->refs); }
static ULONG WINAPI dummy_prov_release(void *self) { return InterlockedDecrement(&((DummyRawProv *)self)->refs); }
static HRESULT WINAPI dummy_prov_opts(void *self, int *pRetVal) { (void)self; if (pRetVal) *pRetVal = 2; return S_OK; }
static HRESULT WINAPI dummy_prov_getpat(void *self, int patternId, IUnknown **pRetVal)
{
    (void)patternId;
    DummyRawProv *p = (DummyRawProv *)self;
    if (!pRetVal) return E_POINTER;
    *pRetVal = (IUnknown *)p->pat;
    IUnknown_AddRef(*pRetVal);
    return S_OK;
}
static HRESULT WINAPI dummy_prov_getprop(void *self, int propertyId, VARIANT *pRetVal)
{
    (void)self; (void)propertyId;
    if (pRetVal) VariantInit(pRetVal);
    return S_OK;
}
static HRESULT WINAPI dummy_prov_host(void *self, void **pRetVal) { (void)self; if (pRetVal) *pRetVal = NULL; return S_OK; }
static const DummyRawProvVtbl g_dummy_prov_vtbl = {
    dummy_prov_qi, dummy_prov_addref, dummy_prov_release,
    dummy_prov_opts, dummy_prov_getpat, dummy_prov_getprop, dummy_prov_host
};

/* ================================================================ 8. uiautomationcore.dll */
static void test_uiautomationcore(void)
{
    HMODULE m = must_load("uiautomationcore.dll");
    if (!m) return;

    static const char *const exports[] = {
        "DllCanUnloadNow", "DllGetClassObject", "DllRegisterServer", "DllUnregisterServer",
        "DockPattern_SetDockPosition", "ExpandCollapsePattern_Collapse", "ExpandCollapsePattern_Expand",
        "GridPattern_GetItem", "InvokePattern_Invoke", "ItemContainerPattern_FindItemByProperty",
        "LegacyIAccessiblePattern_DoDefaultAction", "LegacyIAccessiblePattern_GetIAccessible",
        "LegacyIAccessiblePattern_Select", "LegacyIAccessiblePattern_SetValue",
        "MultipleViewPattern_GetViewName", "MultipleViewPattern_SetCurrentView",
        "RangeValuePattern_SetValue", "ScrollItemPattern_ScrollIntoView",
        "ScrollPattern_Scroll", "ScrollPattern_SetScrollPercent",
        "SelectionItemPattern_AddToSelection", "SelectionItemPattern_RemoveFromSelection",
        "SelectionItemPattern_Select", "SynchronizedInputPattern_Cancel",
        "SynchronizedInputPattern_StartListening", "TextPattern_GetSelection",
        "TextPattern_GetVisibleRanges", "TextPattern_RangeFromChild",
        "TextPattern_RangeFromPoint", "TextPattern_get_DocumentRange",
        "TextPattern_get_SupportedTextSelection", "TextRange_AddToSelection",
        "TextRange_Clone", "TextRange_Compare", "TextRange_CompareEndpoints",
        "TextRange_ExpandToEnclosingUnit", "TextRange_FindAttribute", "TextRange_FindText",
        "TextRange_GetAttributeValue", "TextRange_GetBoundingRectangles", "TextRange_GetChildren",
        "TextRange_GetEnclosingElement", "TextRange_GetText", "TextRange_Move",
        "TextRange_MoveEndpointByRange", "TextRange_MoveEndpointByUnit",
        "TextRange_RemoveFromSelection", "TextRange_ScrollIntoView", "TextRange_Select",
        "TogglePattern_Toggle", "TransformPattern_Move", "TransformPattern_Resize",
        "TransformPattern_Rotate", "UiaAddEvent", "UiaClientsAreListening",
        "UiaDisconnectAllProviders", "UiaDisconnectProvider", "UiaEventAddWindow",
        "UiaEventRemoveWindow", "UiaFind", "UiaGetErrorDescription", "UiaGetPatternProvider",
        "UiaGetPropertyValue", "UiaGetReservedMixedAttributeValue", "UiaGetReservedNotSupportedValue",
        "UiaGetRootNode", "UiaGetRuntimeId", "UiaGetUpdatedCache",
        "UiaHPatternObjectFromVariant", "UiaHTextRangeFromVariant", "UiaHUiaNodeFromVariant",
        "UiaHasServerSideProvider", "UiaHostProviderFromHwnd", "UiaIAccessibleFromProvider",
        "UiaLookupId", "UiaNavigate", "UiaNodeFromFocus", "UiaNodeFromHandle",
        "UiaNodeFromPoint", "UiaNodeFromProvider", "UiaNodeRelease", "UiaPatternRelease",
        "UiaProviderForNonClient", "UiaProviderFromIAccessible",
        "UiaRaiseActiveTextPositionChangedEvent", "UiaRaiseAsyncContentLoadedEvent",
        "UiaRaiseAutomationEvent", "UiaRaiseAutomationPropertyChangedEvent",
        "UiaRaiseChangesEvent", "UiaRaiseNotificationEvent", "UiaRaiseStructureChangedEvent",
        "UiaRaiseTextEditTextChangedEvent", "UiaRegisterProviderCallback", "UiaRemoveEvent",
        "UiaReturnRawElementProvider", "UiaSetFocus", "UiaTextRangeRelease",
        "ValuePattern_SetValue", "VirtualizedItemPattern_Realize",
        "WindowPattern_Close", "WindowPattern_SetWindowVisualState", "WindowPattern_WaitForInputIdle"
    };
    check_export_list(m, "uiautomationcore", exports, sizeof(exports) / sizeof(exports[0]));

    typedef HRESULT (WINAPI *pReg)(void);
    typedef BOOL    (WINAPI *pErrDesc)(BSTR *);
    typedef HRESULT (WINAPI *pInvoke)(void *);
    typedef HRESULT (WINAPI *pRangeSet)(void *, double);
    typedef HRESULT (WINAPI *pScrollPct)(void *, double, double);
    typedef HRESULT (WINAPI *pFindAttr)(void *, int, VARIANT, BOOL, void **);

    CHECK(((pReg)GetProcAddress(m, "DllRegisterServer"))() == S_OK, "uia DllRegisterServer");
    BSTR desc = (BSTR)(uintptr_t)1;
    CHECK(!((pErrDesc)GetProcAddress(m, "UiaGetErrorDescription"))(&desc) && desc == NULL, "UiaGetErrorDescription");
    CHECK(((pInvoke)GetProcAddress(m, "InvokePattern_Invoke"))(NULL) == E_INVALIDARG, "InvokePattern_Invoke(NULL)");
    CHECK(((pRangeSet)GetProcAddress(m, "RangeValuePattern_SetValue"))(NULL, 1.5) == E_INVALIDARG, "RangeValuePattern_SetValue double ABI");
    CHECK(((pScrollPct)GetProcAddress(m, "ScrollPattern_SetScrollPercent"))(NULL, 0.5, 0.5) == E_INVALIDARG, "ScrollPattern_SetScrollPercent 2x double ABI");
    VARIANT v; VariantInit(&v); void *out_tr = (void *)(uintptr_t)1;
    CHECK(((pFindAttr)GetProcAddress(m, "TextRange_FindAttribute"))(NULL, 40000, v, FALSE, &out_tr) == E_INVALIDARG && out_tr == NULL,
          "TextRange_FindAttribute VARIANT ABI");

    /* H1: TextPattern_RangeFromPoint passes 16-byte UiaPoint struct by value (R8 on x64 ms_abi, @24 on i386) */
    {
        typedef struct { double x; double y; } TEST_UIA_POINT;
        typedef HRESULT (WINAPI *pRangeFromPt)(void *, TEST_UIA_POINT, void **);
        TEST_UIA_POINT pt = { 12.5, 34.5 };
        void *out_r = (void *)(uintptr_t)0x1234;
        HRESULT hr = ((pRangeFromPt)GetProcAddress(m, "TextPattern_RangeFromPoint"))(NULL, pt, &out_r);
        CHECK(hr == E_INVALIDARG && out_r == NULL, "H1 TextPattern_RangeFromPoint 16-byte struct ABI (hr=0x%lx, out=%p)", (unsigned long)hr, out_r);
    }

    /* M1: UiaPatternObj is a real COM IUnknown object safe to store in VT_UNKNOWN VARIANT & VariantClear */
    {
        typedef HRESULT (WINAPI *pNodeFromProv)(void *, void **);
        typedef HRESULT (WINAPI *pGetPat)(void *, int, void **);
        typedef HRESULT (WINAPI *pPatFromVar)(VARIANT *, void **);
        typedef BOOL    (WINAPI *pPatRel)(void *);
        typedef BOOL    (WINAPI *pNodeRel)(void *);

        DummyPatUnk dpat = { &g_dummy_pat_vtbl, 1 };
        DummyRawProv dprov = { &g_dummy_prov_vtbl, 1, &dpat };
        void *hnode = NULL, *hpat = NULL, *hpat2 = NULL;
        CHECK(((pNodeFromProv)GetProcAddress(m, "UiaNodeFromProvider"))(&dprov, &hnode) == S_OK && hnode != NULL, "M1 UiaNodeFromProvider");
        if (hnode) {
            CHECK(((pGetPat)GetProcAddress(m, "UiaGetPatternProvider"))(hnode, 10000, &hpat) == S_OK && hpat != NULL, "M1 UiaGetPatternProvider");
            if (hpat) {
                VARIANT vp;
                VariantInit(&vp);
                vp.vt = VT_UNKNOWN;
                vp.punkVal = (IUnknown *)hpat;
                CHECK(((pPatFromVar)GetProcAddress(m, "UiaHPatternObjectFromVariant"))(&vp, &hpat2) == S_OK && hpat2 == hpat,
                      "M1 UiaHPatternObjectFromVariant(VT_UNKNOWN)");
                /* VariantClear invokes IUnknown::Release() through UiaPatternObj's COM vtable! */
                CHECK(VariantClear(&vp) == S_OK, "M1 VariantClear(VT_UNKNOWN UiaPatternObj) succeeds cleanly");
                CHECK(((pPatRel)GetProcAddress(m, "UiaPatternRelease"))(hpat2), "M1 UiaPatternRelease drops final ref");
                CHECK(dpat.refs == 1, "M1 underlying pattern provider refcount restored (%ld)", dpat.refs);
            }
            CHECK(((pNodeRel)GetProcAddress(m, "UiaNodeRelease"))(hnode), "M1 UiaNodeRelease");
        }
    }

    /* M2: Out-pointer writability probed before zeroing in Pattern/TextRange APIs */
    {
        typedef HRESULT (WINAPI *pGridItem)(void *, int, int, void **);
        typedef HRESULT (WINAPI *pDocRange)(void *, void **);
        typedef HRESULT (WINAPI *pClone)(void *, void **);
        void **bad_out = (void **)(uintptr_t)0x1000;
        CHECK(((pGridItem)GetProcAddress(m, "GridPattern_GetItem"))(NULL, 0, 0, bad_out) == E_INVALIDARG, "M2 GridPattern_GetItem unwritable out");
        CHECK(((pDocRange)GetProcAddress(m, "TextPattern_get_DocumentRange"))(NULL, bad_out) == E_INVALIDARG, "M2 TextPattern_get_DocumentRange unwritable out");
        CHECK(((pClone)GetProcAddress(m, "TextRange_Clone"))(NULL, bad_out) == E_INVALIDARG, "M2 TextRange_Clone unwritable out");
    }

    /* L4: UiaNodeFromPoint rejects NaN/Inf cleanly */
    {
        typedef HRESULT (WINAPI *pNodePt)(double, double, void *, void **, SAFEARRAY **, BSTR *);
        void *hn = (void *)(uintptr_t)1;
        CHECK(((pNodePt)GetProcAddress(m, "UiaNodeFromPoint"))(NAN, 0.0, NULL, &hn, NULL, NULL) == E_INVALIDARG && hn == NULL,
              "L4 UiaNodeFromPoint(NaN) -> E_INVALIDARG");
        hn = (void *)(uintptr_t)1;
        CHECK(((pNodePt)GetProcAddress(m, "UiaNodeFromPoint"))(INFINITY, 0.0, NULL, &hn, NULL, NULL) == E_INVALIDARG && hn == NULL,
              "L4 UiaNodeFromPoint(Inf) -> E_INVALIDARG");
    }
}

/* ================================================================ 9. gamingtcui.dll (26/26) */
static HRESULT g_gt_hr = 0x12345678;
static int g_gt_hits = 0;
static void WINAPI gt_cb(HRESULT hr, void *ctx)
{
    (void)ctx;
    g_gt_hr = hr;
    g_gt_hits++;
}

static void test_gamingtcui(void)
{
    HMODULE m = must_load("gamingtcui.dll");
    if (!m) return;

    static const char *const exports[] = {
        "CheckGamingPrivilegeSilently", "CheckGamingPrivilegeSilentlyForUser",
        "CheckGamingPrivilegeWithUI", "CheckGamingPrivilegeWithUIForUser",
        "ProcessPendingGameUI",
        "ShowChangeFriendRelationshipUI", "ShowChangeFriendRelationshipUIForUser",
        "ShowCustomizeUserProfileUI", "ShowCustomizeUserProfileUIForUser",
        "ShowFindFriendsUI", "ShowFindFriendsUIForUser",
        "ShowGameInfoUI", "ShowGameInfoUIForUser",
        "ShowGameInviteUI", "ShowGameInviteUIForUser",
        "ShowGameInviteUIWithContext", "ShowGameInviteUIWithContextForUser",
        "ShowPlayerPickerUI", "ShowPlayerPickerUIForUser",
        "ShowProfileCardUI", "ShowProfileCardUIForUser",
        "ShowTitleAchievementsUI", "ShowTitleAchievementsUIForUser",
        "ShowUserSettingsUI", "ShowUserSettingsUIForUser",
        "TryCancelPendingGameUI"
    };
    check_export_list(m, "gamingtcui", exports, sizeof(exports) / sizeof(exports[0]));

    typedef HRESULT (WINAPI *pSilUser)(void *, UINT32, void *, void *, BOOL *);
    typedef HRESULT (WINAPI *pWithUI)(UINT32, void *, void *, void *, void (WINAPI *)(HRESULT, void *), void *);
    typedef HRESULT (WINAPI *pProc)(BOOL);
    typedef HRESULT (WINAPI *pCancel)(void);
    typedef HRESULT (WINAPI *pAch)(UINT32, void (WINAPI *)(HRESULT, void *), void *);

    BOOL has_priv = TRUE;
    /* Win11 26100 (p8r6 sat_com/gamingtcui_nonui): NULL scope/policy -> E_INVALIDARG leaving has_priv untouched. */
    CHECK(((pSilUser)GetProcAddress(m, "CheckGamingPrivilegeSilentlyForUser"))(NULL, 254, NULL, NULL, &has_priv) == E_INVALIDARG && has_priv == TRUE,
          "CheckGamingPrivilegeSilentlyForUser NULL scope/policy -> E_INVALIDARG");
    {
        HMODULE cb = LoadLibraryA("combase.dll");
        typedef HRESULT (WINAPI *pWcs)(LPCWSTR, UINT32, void **);
        typedef HRESULT (WINAPI *pWds)(void *);
        pWcs wcs = cb ? (pWcs)GetProcAddress(cb, "WindowsCreateString") : NULL;
        pWds wds = cb ? (pWds)GetProcAddress(cb, "WindowsDeleteString") : NULL;
        void *hScope = NULL, *hPolicy = NULL;
        if (wcs && wds && wcs(L"Multiplayer", 11, &hScope) == S_OK && wcs(L"Default", 7, &hPolicy) == S_OK) {
            CHECK(((pSilUser)GetProcAddress(m, "CheckGamingPrivilegeSilentlyForUser"))(NULL, 254, hScope, hPolicy, &has_priv) == S_OK && !has_priv,
                  "CheckGamingPrivilegeSilentlyForUser non-empty scope/policy");
            wds(hScope);
            wds(hPolicy);
        }
        if (cb) FreeLibrary(cb);
    }

    g_gt_hits = 0; g_gt_hr = S_OK;
    CHECK(((pWithUI)GetProcAddress(m, "CheckGamingPrivilegeWithUI"))(254, NULL, NULL, NULL, gt_cb, NULL) == S_OK, "CheckGamingPrivilegeWithUI");
    CHECK(((pProc)GetProcAddress(m, "ProcessPendingGameUI"))(TRUE) == S_OK, "ProcessPendingGameUI");
    CHECK(g_gt_hits == 1 && g_gt_hr == E_ACCESSDENIED, "CheckGamingPrivilegeWithUI callback E_ACCESSDENIED (hr=0x%lx)", (unsigned long)g_gt_hr);

    g_gt_hits = 0; g_gt_hr = S_OK;
    CHECK(((pAch)GetProcAddress(m, "ShowTitleAchievementsUI"))(12345, gt_cb, NULL) == S_OK, "ShowTitleAchievementsUI");
    CHECK(((pCancel)GetProcAddress(m, "TryCancelPendingGameUI"))() == S_OK, "TryCancelPendingGameUI");
    CHECK(g_gt_hits == 1 && g_gt_hr == E_ABORT, "TryCancelPendingGameUI callback E_ABORT (hr=0x%lx)", (unsigned long)g_gt_hr);
}

/* ================================================================ 10. dcomp.dll (16/16) */
static void test_dcomp(HWND hwnd)
{
    HMODULE m = must_load("dcomp.dll");
    if (!m) return;

    static const char *const exports[] = {
        "CompileEffectDescription", "CreateEffectDescription",
        "DCompositionAttachMouseDragToHwnd", "DCompositionAttachMouseWheelToHwnd",
        "DCompositionCreateDevice", "DCompositionCreateDevice2",
        "DCompositionCreateDevice3", "DCompositionCreateSurfaceHandle",
        "DeserializeEffectDescription", "DllCanUnloadNow",
        "DllGetActivationFactory", "DllGetClassObject",
        "DwmEnableMMCSS", "DwmFlush", "DwmpEnableDDASupport",
        "SerializeEffectDescription"
    };
    check_export_list(m, "dcomp", exports, sizeof(exports) / sizeof(exports[0]));

    typedef HRESULT (WINAPI *pAttach)(void *, HWND, BOOL);
    typedef HRESULT (WINAPI *pNoArg)(void);
    typedef HRESULT (WINAPI *pMMCSS)(BOOL);

    int dummy_vis = 0;
    CHECK(((pAttach)GetProcAddress(m, "DCompositionAttachMouseDragToHwnd"))(&dummy_vis, hwnd, TRUE) == S_OK, "DCompositionAttachMouseDragToHwnd");
    CHECK(((pAttach)GetProcAddress(m, "DCompositionAttachMouseWheelToHwnd"))(&dummy_vis, hwnd, TRUE) == S_OK, "DCompositionAttachMouseWheelToHwnd");
    CHECK(((pMMCSS)GetProcAddress(m, "DwmEnableMMCSS"))(TRUE) == S_OK, "dcomp!DwmEnableMMCSS");
    CHECK(((pNoArg)GetProcAddress(m, "DwmpEnableDDASupport"))() == S_OK, "dcomp!DwmpEnableDDASupport");
    CHECK(((pNoArg)GetProcAddress(m, "DllCanUnloadNow"))() == S_FALSE, "dcomp!DllCanUnloadNow");
}

/* ================================================================ 11. dwmapi.dll (61/61) */
static void test_dwmapi(HWND hwnd, HWND hwnd2)
{
    HMODULE m = must_load("dwmapi.dll");
    if (!m) return;

    static const char *const exports[] = {
        "DwmAttachMilContent", "DwmDefWindowProc", "DwmDetachMilContent",
        "DwmEnableBlurBehindWindow", "DwmEnableComposition", "DwmEnableMMCSS",
        "DwmExtendFrameIntoClientArea", "DwmFlush", "DwmGetColorizationColor",
        "DwmGetCompositionTimingInfo", "DwmGetGraphicsStreamClient",
        "DwmGetGraphicsStreamTransformHint", "DwmGetTransportAttributes",
        "DwmGetWindowAttribute", "DwmInvalidateIconicBitmaps",
        "DwmIsCompositionEnabled", "DwmModifyPreviousDxFrameDuration",
        "DwmQueryThumbnailSourceSize", "DwmRegisterThumbnail",
        "DwmRenderGesture", "DwmSetDxFrameDuration",
        "DwmSetIconicLivePreviewBitmap", "DwmSetIconicThumbnail",
        "DwmSetPresentParameters", "DwmSetWindowAttribute", "DwmShowContact",
        "DwmTetherContact", "DwmTetherTextContact", "DwmTransitionOwnedWindow",
        "DwmUnregisterThumbnail", "DwmUpdateThumbnailProperties",
        "DwmpAllocateSecurityDescriptor", "DwmpDxBindSwapChain",
        "DwmpDxGetWindowSharedSurface", "DwmpDxUnbindSwapChain",
        "DwmpDxUpdateWindowRedirectionBltSurface", "DwmpDxUpdateWindowSharedSurface",
        "DwmpDxgiIsThreadDesktopComposited", "DwmpEnableDDASupport",
        "DwmpFreeSecurityDescriptor", "DwmpRenderFlick",
        "DwmpGetColorizationParameters", "DwmpSetColorizationParameters"
    };
    check_export_list(m, "dwmapi", exports, sizeof(exports) / sizeof(exports[0]));

    /* Verify ordinal 127 (DwmpGetColorizationParameters) lookup works! */
    typedef HRESULT (WINAPI *pGetCol)(void *);
    typedef HRESULT (WINAPI *pSetCol)(const void *, UINT);
    typedef HRESULT (WINAPI *pRegThumb)(HWND, HWND, HANDLE *);
    typedef HRESULT (WINAPI *pQrySz)(HANDLE, SIZE *);
    typedef HRESULT (WINAPI *pUnregThumb)(HANDLE);
    typedef HRESULT (WINAPI *pTether)(DWORD, BOOL, POINT);
    typedef HRESULT (WINAPI *pIsComp)(BOOL *);

    pGetCol fOrd127 = (pGetCol)GetProcAddress(m, MAKEINTRESOURCEA(127));
    CHECK(fOrd127 != NULL, "dwmapi ordinal 127 (DwmpGetColorizationParameters)");
    if (fOrd127) {
        DWORD cp[7] = {0};
        CHECK(fOrd127(cp) == S_OK && cp[0] != 0, "DwmpGetColorizationParameters via ordinal 127");
        cp[0] = 0xFF112233u;
        CHECK(((pSetCol)GetProcAddress(m, "DwmpSetColorizationParameters"))(cp, 0) == S_OK, "DwmpSetColorizationParameters");
        DWORD cp2[7] = {0};
        CHECK(fOrd127(cp2) == S_OK && cp2[0] == 0xFF112233u, "DwmpColorizationParameters round-trip");
    }

    HANDLE ht = NULL;
    CHECK(((pRegThumb)GetProcAddress(m, "DwmRegisterThumbnail"))(hwnd, hwnd2, &ht) == S_OK && ht != NULL, "DwmRegisterThumbnail");
    if (ht) {
        SIZE sz = { -1, -1 };
        CHECK(((pQrySz)GetProcAddress(m, "DwmQueryThumbnailSourceSize"))(ht, &sz) == S_OK && sz.cx > 0 && sz.cy > 0,
              "DwmQueryThumbnailSourceSize (%ldx%ld)", sz.cx, sz.cy);
        CHECK(((pUnregThumb)GetProcAddress(m, "DwmUnregisterThumbnail"))(ht) == S_OK, "DwmUnregisterThumbnail");
    }
    POINT pt = { 10, 20 };
    CHECK(((pTether)GetProcAddress(m, "DwmTetherContact"))(1, TRUE, pt) == S_OK, "DwmTetherContact POINT ABI");
    BOOL is_comp = FALSE;
    CHECK(((pIsComp)GetProcAddress(m, "DwmpDxgiIsThreadDesktopComposited"))(&is_comp) == S_OK && is_comp, "DwmpDxgiIsThreadDesktopComposited");
}

/* ================================================================ 12. magnification.dll (21/21) */
static void test_magnification(HWND hwnd)
{
    HMODULE m = must_load("magnification.dll");
    if (!m) return;

    static const char *const exports[] = {
        "MagGetColorEffect", "MagGetFullscreenColorEffect", "MagGetFullscreenTransform",
        "MagGetImageScalingCallback", "MagGetInputTransform", "MagGetWindowFilterList",
        "MagGetWindowSource", "MagGetWindowTransform", "MagInitialize",
        "MagSetColorEffect", "MagSetFullscreenColorEffect", "MagSetFullscreenTransform",
        "MagSetFullscreenUseBitmapSmoothing", "MagSetImageScalingCallback",
        "MagSetInputTransform", "MagSetLensUseBitmapSmoothing",
        "MagSetWindowFilterList", "MagSetWindowSource", "MagSetWindowTransform",
        "MagShowSystemCursor", "MagUninitialize"
    };
    check_export_list(m, "magnification", exports, sizeof(exports) / sizeof(exports[0]));

    typedef BOOL (WINAPI *pInit)(void);
    typedef BOOL (WINAPI *pSetSrc)(HWND, RECT);
    typedef BOOL (WINAPI *pGetSrc)(HWND, RECT *);
    typedef BOOL (WINAPI *pSetFs)(float, int, int);
    typedef BOOL (WINAPI *pGetFs)(float *, int *, int *);
    typedef BOOL (WINAPI *pSetIn)(BOOL, const RECT *, const RECT *);
    typedef BOOL (WINAPI *pGetIn)(BOOL *, RECT *, RECT *);

    CHECK(((pInit)GetProcAddress(m, "MagInitialize"))(), "MagInitialize");
    RECT rset = { 10, 20, 310, 220 }, rgot = {0};
    CHECK(((pSetSrc)GetProcAddress(m, "MagSetWindowSource"))(hwnd, rset), "MagSetWindowSource");
    CHECK(((pGetSrc)GetProcAddress(m, "MagGetWindowSource"))(hwnd, &rgot) && rgot.left == 10 && rgot.right == 310, "MagGetWindowSource round-trip");

    CHECK(((pSetFs)GetProcAddress(m, "MagSetFullscreenTransform"))(2.5f, 15, 25), "MagSetFullscreenTransform");
    float lvl = 0.0f; int xo = 0, yo = 0;
    CHECK(((pGetFs)GetProcAddress(m, "MagGetFullscreenTransform"))(&lvl, &xo, &yo) && lvl == 2.5f && xo == 15 && yo == 25,
          "MagGetFullscreenTransform round-trip");

    RECT isrc = { 0, 0, 100, 100 }, idst = { 0, 0, 200, 200 }, osrc = {0}, odst = {0};
    BOOL en = FALSE;
    CHECK(((pSetIn)GetProcAddress(m, "MagSetInputTransform"))(TRUE, &isrc, &idst), "MagSetInputTransform");
    CHECK(((pGetIn)GetProcAddress(m, "MagGetInputTransform"))(&en, &osrc, &odst) && en && odst.right == 200, "MagGetInputTransform round-trip");

    /* L6: MagSetWindowFilterList(count=0, NULL) & MagGetWindowFilterList(count>0, NULL) */
    {
        typedef BOOL (WINAPI *pSetFlt)(HWND, DWORD, int, HWND *);
        typedef int  (WINAPI *pGetFlt)(HWND, DWORD *, int, HWND *);
        CHECK(((pSetFlt)GetProcAddress(m, "MagSetWindowFilterList"))(hwnd, 0, 0, NULL), "L6 MagSetWindowFilterList(count=0, NULL)");
        SetLastError(0);
        CHECK(((pGetFlt)GetProcAddress(m, "MagGetWindowFilterList"))(hwnd, NULL, 1, NULL) == -1 && GetLastError() == ERROR_INVALID_PARAMETER,
              "L6 MagGetWindowFilterList(count>0, NULL) -> -1");
    }
    CHECK(((pInit)GetProcAddress(m, "MagUninitialize"))(), "MagUninitialize");
}

/* ================================================================ 13. dciman32.dll (21/21) */
static void test_dciman32(HWND hwnd)
{
    HMODULE m = must_load("dciman32.dll");
    if (!m) return;

    static const char *const exports[] = {
        "DCIBeginAccess", "DCICloseProvider", "DCICreateOffscreen", "DCICreateOverlay",
        "DCICreatePrimary", "DCIDestroy", "DCIDraw", "DCIEndAccess", "DCIEnum",
        "DCIOpenProvider", "DCISetClipList", "DCISetDestination", "DCISetSrcDestClip",
        "DllEntryPoint", "GetDCRegionData", "GetWindowRegionData",
        "WinWatchClose", "WinWatchDidStatusChange", "WinWatchGetClipList",
        "WinWatchNotify", "WinWatchOpen"
    };
    check_export_list(m, "dciman32", exports, sizeof(exports) / sizeof(exports[0]));

    typedef HANDLE (WINAPI *pWWOpen)(HWND);
    typedef void   (WINAPI *pWWClose)(HANDLE);
    typedef UINT   (WINAPI *pWWClip)(HANDLE, RECT *, UINT, void *);
    typedef BOOL   (WINAPI *pWWStat)(HANDLE);
    typedef DWORD  (WINAPI *pWinRgn)(HWND, DWORD, void *);

    DWORD need = ((pWinRgn)GetProcAddress(m, "GetWindowRegionData"))(hwnd, 0, NULL);
    CHECK(need == sizeof(RGNDATAHEADER) + sizeof(RECT), "GetWindowRegionData size=%lu", need);
    BYTE rbuf[64] = {0};
    CHECK(((pWinRgn)GetProcAddress(m, "GetWindowRegionData"))(hwnd, sizeof(rbuf), rbuf) == need, "GetWindowRegionData fill");

    HANDLE ww = ((pWWOpen)GetProcAddress(m, "WinWatchOpen"))(hwnd);
    CHECK(ww != NULL, "WinWatchOpen");
    if (ww) {
        CHECK(!((pWWStat)GetProcAddress(m, "WinWatchDidStatusChange"))(ww), "WinWatchDidStatusChange");
        CHECK(((pWWClip)GetProcAddress(m, "WinWatchGetClipList"))(ww, NULL, sizeof(rbuf), rbuf) == need, "WinWatchGetClipList");
        ((pWWClose)GetProcAddress(m, "WinWatchClose"))(ww);
    }
}

/* ================================================================ Part B: PS-2, QI-2, QI-3 */
static void test_part_b_com(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* PS-2: IShellItem2::GetPropertyStore & SHGetPropertyStoreFromParsingName real filesystem properties */
    {
        WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(fpath, L"%sps2_test_469.txt", tmpdir);
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "PS-2 create temp file");
        if (hf != INVALID_HANDLE_VALUE) {
            const char msg[] = "Hello PS-2!!\n";
            DWORD nw = 0;
            WriteFile(hf, msg, 13, &nw, NULL);
            CloseHandle(hf);
        }

        typedef HRESULT (WINAPI *pCreateItem)(PCWSTR, IBindCtx *, REFIID, void **);
        typedef HRESULT (WINAPI *pGetPS)(PCWSTR, IBindCtx *, GETPROPERTYSTOREFLAGS, REFIID, void **);
        typedef HRESULT (WINAPI *pSetTemp)(IShellItem *, REFPROPERTYKEY, REFPROPVARIANT);
        HMODULE mshell = must_load("shell32.dll");
        pCreateItem fCreate = (pCreateItem)GetProcAddress(mshell, "SHCreateItemFromParsingName");
        pGetPS      fGetPS  = (pGetPS)GetProcAddress(mshell, "SHGetPropertyStoreFromParsingName");
        pSetTemp    fSetTmp = (pSetTemp)GetProcAddress(mshell, "SHSetTemporaryPropertyForItem");

        IShellItem2 *si2 = NULL;
        HRESULT hr = fCreate ? fCreate(fpath, NULL, &IID_IShellItem2, (void **)&si2) : E_FAIL;
        CHECK(hr == S_OK && si2 != NULL, "PS-2 SHCreateItemFromParsingName(IShellItem2) hr=0x%lx", (unsigned long)hr);
        if (si2) {
            ULONGLONG fsz = 0;
            CHECK(IShellItem2_GetUInt64(si2, &PKEY_Size, &fsz) == S_OK && fsz == 13, "PS-2 IShellItem2::GetUInt64(PKEY_Size) got=%llu", (unsigned long long)fsz);
            ULONG attrs = 0;
            CHECK(IShellItem2_GetUInt32(si2, &PKEY_FileAttributes, &attrs) == S_OK && attrs != 0, "PS-2 GetUInt32(PKEY_FileAttributes)");
            FILETIME ft = {0, 0};
            CHECK(IShellItem2_GetFileTime(si2, &PKEY_DateModified, &ft) == S_OK && (ft.dwLowDateTime || ft.dwHighDateTime), "PS-2 GetFileTime(PKEY_DateModified)");
            WCHAR *fname = NULL;
            CHECK(IShellItem2_GetString(si2, &PKEY_FileName, &fname) == S_OK && fname && wcscmp(fname, L"ps2_test_469.txt") == 0, "PS-2 GetString(PKEY_FileName)");
            if (fname) CoTaskMemFree(fname);
            WCHAR *ftype = NULL;
            CHECK(IShellItem2_GetString(si2, &PKEY_ItemType, &ftype) == S_OK && ftype && wcscmp(ftype, L".txt") == 0, "PS-2 GetString(PKEY_ItemType)");
            if (ftype) CoTaskMemFree(ftype);

            /* L5: IShellItem2::GetProperty rejects NULL/unreadable REFPROPERTYKEY safely */
            {
                PROPVARIANT pv_bad; PropVariantInit(&pv_bad);
                CHECK(IShellItem2_GetProperty(si2, NULL, &pv_bad) == E_INVALIDARG, "L5 IShellItem2::GetProperty(NULL) -> E_INVALIDARG");
                CHECK(IShellItem2_GetProperty(si2, (const PROPERTYKEY *)(uintptr_t)0x1000, &pv_bad) == E_INVALIDARG,
                      "L5 IShellItem2::GetProperty(unmapped) -> E_INVALIDARG");
            }

            IPropertyStore *ps = NULL;
            CHECK(IShellItem2_GetPropertyStore(si2, GPS_DEFAULT, &IID_IPropertyStore, (void **)&ps) == S_OK && ps != NULL, "PS-2 GetPropertyStore");
            if (ps) {
                DWORD nprops = 0;
                CHECK(IPropertyStore_GetCount(ps, &nprops) == S_OK && nprops >= 8, "PS-2 IPropertyStore::GetCount=%lu", nprops);
                PROPVARIANT pv;
                PropVariantInit(&pv);
                CHECK(IPropertyStore_GetValue(ps, &PKEY_Size, &pv) == S_OK && pv.vt == VT_UI8 && pv.uhVal.QuadPart == 13, "PS-2 IPropertyStore::GetValue(PKEY_Size)");
                PropVariantClear(&pv);
                CHECK(IPropertyStore_GetValue(ps, &PKEY_ItemPathDisplay, &pv) == S_OK && pv.vt == VT_LPWSTR && pv.pwszVal && wcsstr(pv.pwszVal, L"ps2_test_469.txt") != NULL,
                      "PS-2 IPropertyStore::GetValue(PKEY_ItemPathDisplay)");
                PropVariantClear(&pv);
                /* Pointer probing on GetValue */
                CHECK(IPropertyStore_GetValue(ps, NULL, &pv) == E_INVALIDARG, "PS-2 GetValue(NULL key) returns E_INVALIDARG");
                CHECK(IPropertyStore_GetValue(ps, &PKEY_Size, NULL) == E_POINTER, "PS-2 GetValue(NULL pv) returns E_POINTER");

                /* Verify SHSetTemporaryPropertyForItem overlay overrides synthesized property */
                if (fSetTmp) {
                    PROPVARIANT ov;
                    ov.vt = VT_LPWSTR;
                    ov.pwszVal = L"CustomOverlay469";
                    CHECK(fSetTmp((IShellItem *)si2, &PKEY_ItemNameDisplay, &ov) == S_OK, "PS-2 SHSetTemporaryPropertyForItem");
                    PropVariantInit(&pv);
                    CHECK(IPropertyStore_GetValue(ps, &PKEY_ItemNameDisplay, &pv) == S_OK && pv.vt == VT_LPWSTR && wcscmp(pv.pwszVal, L"CustomOverlay469") == 0,
                          "PS-2 temp overlay takes precedence");
                    PropVariantClear(&pv);
                }
                IPropertyStore_Release(ps);
            }
            IShellItem2_Release(si2);
        }

        IPropertyStore *ps2 = NULL;
        CHECK(fGetPS && fGetPS(fpath, NULL, GPS_DEFAULT, &IID_IPropertyStore, (void **)&ps2) == S_OK && ps2 != NULL, "PS-2 SHGetPropertyStoreFromParsingName");
        if (ps2) {
            PROPVARIANT pv; PropVariantInit(&pv);
            CHECK(IPropertyStore_GetValue(ps2, &PKEY_Size, &pv) == S_OK && pv.vt == VT_UI8 && pv.uhVal.QuadPart == 13, "PS-2 SHGetPropertyStoreFromParsingName PKEY_Size");
            PropVariantClear(&pv);
            IPropertyStore_Release(ps2);
        }
        DeleteFileW(fpath);
    }

    /* QI-2: COM QueryInterface NULL guards across msxml, shell_ext, shlwapi */
    {
        /* msxml: NodeList, AttrMap, ParseError, Implementation */
        static const GUID CLSID_DOMDoc_t = { 0x2933BF90, 0x7B36, 0x11D2, { 0xB2, 0x0E, 0x00, 0xC0, 0x4F, 0x98, 0x3E, 0x60 } };
        static const GUID IID_IXMLDOMDoc_t = { 0x2933BF81, 0x7B36, 0x11D2, { 0xB2, 0x0E, 0x00, 0xC0, 0x4F, 0x98, 0x3E, 0x60 } };
        IXMLDOMDocument *doc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_DOMDoc_t, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDoc_t, (void **)&doc);
        CHECK(hr == S_OK && doc != NULL, "QI-2 CoCreateInstance(DOMDocument) hr=0x%lx", (unsigned long)hr);
        if (doc) {
            VARIANT_BOOL ok = VARIANT_FALSE;
            BSTR xml = SysAllocString(L"<root a=\"1\"><child/></root>");
            IXMLDOMDocument_loadXML(doc, xml, &ok);
            SysFreeString(xml);

            IXMLDOMNodeList *nl = NULL;
            if (IXMLDOMDocument_get_childNodes(doc, &nl) == S_OK && nl) {
                CHECK(IXMLDOMNodeList_QueryInterface(nl, &IID_IUnknown, NULL) == E_POINTER, "QI-2 msxml NodeList::QI(NULL)");
                IXMLDOMNodeList_Release(nl);
            }
            IXMLDOMElement *root = NULL;
            if (IXMLDOMDocument_get_documentElement(doc, &root) == S_OK && root) {
                IXMLDOMNamedNodeMap *am = NULL;
                if (IXMLDOMElement_get_attributes(root, &am) == S_OK && am) {
                    CHECK(IXMLDOMNamedNodeMap_QueryInterface(am, &IID_IUnknown, NULL) == E_POINTER, "QI-2 msxml AttrMap::QI(NULL)");
                    IXMLDOMNamedNodeMap_Release(am);
                }
                IXMLDOMElement_Release(root);
            }
            IXMLDOMParseError *pe = NULL;
            if (IXMLDOMDocument_get_parseError(doc, &pe) == S_OK && pe) {
                CHECK(IXMLDOMParseError_QueryInterface(pe, &IID_IUnknown, NULL) == E_POINTER, "QI-2 msxml ParseError::QI(NULL)");
                IXMLDOMParseError_Release(pe);
            }
            IXMLDOMImplementation *imp = NULL;
            if (IXMLDOMDocument_get_implementation(doc, &imp) == S_OK && imp) {
                CHECK(IXMLDOMImplementation_QueryInterface(imp, &IID_IUnknown, NULL) == E_POINTER, "QI-2 msxml Implementation::QI(NULL)");
                IXMLDOMImplementation_Release(imp);
            }
            IXMLDOMDocument_Release(doc);
        }

        /* shell_ext: TaskMalloc & AgileRef */
        IMalloc *pm = NULL;
        CHECK(SHGetMalloc(&pm) == S_OK && pm != NULL, "QI-2 SHGetMalloc");
        if (pm) {
            CHECK(IMalloc_QueryInterface(pm, &IID_IUnknown, NULL) == E_POINTER, "QI-2 TaskMalloc::QI(NULL)");
            typedef HRESULT (WINAPI *pAgile)(int, REFIID, IUnknown *, void **);
            HMODULE mcb = LoadLibraryA("combase.dll");
            pAgile fAgile = mcb ? (pAgile)GetProcAddress(mcb, "RoGetAgileReference") : NULL;
            IUnknown *ar = NULL;
            if (fAgile && fAgile(0, &IID_IUnknown, (IUnknown *)pm, (void **)&ar) == S_OK && ar) {
                CHECK(IUnknown_QueryInterface(ar, &IID_IUnknown, NULL) == E_POINTER, "QI-2 AgileRef::QI(NULL)");
                IUnknown_Release(ar);
            }
            IMalloc_Release(pm);
        }

        /* shlwapi: MemStream */
        IStream *ms = SHCreateMemStream((const BYTE *)"abc", 3);
        CHECK(ms != NULL, "QI-2 SHCreateMemStream");
        if (ms) {
            CHECK(IStream_QueryInterface(ms, &IID_IUnknown, NULL) == E_POINTER, "QI-2 MemStream::QI(NULL)");
            IStream_Release(ms);
        }
    }

    /* QI-3: urlmon UrlMonikerUriContainer::QueryInterface NULL guard + *out = NULL on E_NOINTERFACE */
    {
        IMoniker *mk = NULL;
        HRESULT hr = CreateURLMonikerEx(NULL, L"https://example.com/test", &mk, URL_MK_UNIFORM);
        CHECK(hr == S_OK && mk != NULL, "QI-3 CreateURLMonikerEx hr=0x%lx", (unsigned long)hr);
        if (mk) {
            static const GUID IID_IUriContainer_t = { 0xA158A630, 0xED6F, 0x45FB, { 0xB9, 0x87, 0xF6, 0x86, 0x76, 0xF5, 0x77, 0x52 } };
            static const GUID IID_Bogus_t = { 0xdeadbeef, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            IUnknown *uc = NULL;
            hr = IMoniker_QueryInterface(mk, &IID_IUriContainer_t, (void **)&uc);
            CHECK(hr == S_OK && uc != NULL, "QI-3 QI(IUriContainer) hr=0x%lx", (unsigned long)hr);
            if (uc) {
                CHECK(IUnknown_QueryInterface(uc, &IID_IUnknown, NULL) == E_POINTER, "QI-3 UrlMonikerUriContainer::QI(NULL)");
                void *sentinel = (void *)(uintptr_t)0xDEADBEEF;
                CHECK(IUnknown_QueryInterface(uc, &IID_Bogus_t, &sentinel) == E_NOINTERFACE && sentinel == NULL,
                      "QI-3 UrlMonikerUriContainer::QI(bogus) zeros *out");
                IUnknown_Release(uc);
            }
            IMoniker_Release(mk);
        }
    }

    CoUninitialize();
}

int main(void)
{
    HWND hwnd1 = CreateWindowExW(0, L"STATIC", L"Eat469A", WS_OVERLAPPEDWINDOW, 10, 10, 200, 150, NULL, NULL, NULL, NULL);
    HWND hwnd2 = CreateWindowExW(0, L"STATIC", L"Eat469B", WS_OVERLAPPEDWINDOW, 30, 30, 320, 240, NULL, NULL, NULL, NULL);
    CHECK(hwnd1 != NULL && hwnd2 != NULL, "CreateWindowExW for UI satellite tests");

    test_winsta();
    test_virtdisk();
    test_cldapi();
    test_wofutil();
    test_vssapi();
    test_srclient();
    test_vdmdbg();
    test_uiautomationcore();
    test_gamingtcui();
    if (hwnd1) test_dcomp(hwnd1);
    if (hwnd1 && hwnd2) test_dwmapi(hwnd1, hwnd2);
    if (hwnd1) test_magnification(hwnd1);
    if (hwnd1) test_dciman32(hwnd1);
    test_part_b_com();

    if (hwnd2) DestroyWindow(hwnd2);
    if (hwnd1) DestroyWindow(hwnd1);

    if (g_failures) {
        fprintf(stderr, "EAT_SPARSE_P2_469 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("EAT_SPARSE_P2_469 OK\n");
    return 0;
}
