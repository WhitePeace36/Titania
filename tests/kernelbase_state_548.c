/*
 * Topic 548: kernelbase.dll Wave KB-3 — 95 kernelbase-only exports
 * (State Repository & Roaming 52, Bem 5, Stm 8, Quirks 8, Group Policy Internal 22).
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails = 0;
static void *g_bad_page = NULL;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt " (err=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

typedef struct {
    DWORD  ItemType;
    DWORD  ValueType;
    UINT32 DataSize;
    WCHAR *Name;
} T_STATE_ENUM_ITEM;

typedef struct {
    ULONG  Magic;
    ULONG  TotalSize;
    ULONG  ChunkSize;
    ULONG  MaxSize;
    void  *Head;
    void  *Tail;
    void  *FlatBuffer;
    ULONG  FlatSize;
    ULONG  Flags;
} T_STM_STREAM;

typedef struct {
    DWORD Reason;
    DWORD Mode;
} T_POLICY_REFRESH_INFO;

typedef struct _T_GPO_A {
    DWORD  dwOptions;
    DWORD  dwVersion;
    char  *lpDSPath;
    char  *lpFileSysPath;
    char  *lpDisplayName;
    char   szGPOName[50];
    DWORD  GPOLink;
    INT_PTR lParam;
    struct _T_GPO_A *pNext;
    struct _T_GPO_A *pPrev;
    char  *lpExtensions;
    INT_PTR lParam2;
    char  *lpLink;
} T_GPO_A;

typedef struct _T_GPO_W {
    DWORD  dwOptions;
    DWORD  dwVersion;
    WCHAR *lpDSPath;
    WCHAR *lpFileSysPath;
    WCHAR *lpDisplayName;
    WCHAR  szGPOName[50];
    DWORD  GPOLink;
    INT_PTR lParam;
    struct _T_GPO_W *pNext;
    struct _T_GPO_W *pPrev;
    WCHAR *lpExtensions;
    INT_PTR lParam2;
    WCHAR *lpLink;
} T_GPO_W;

static HMODULE g_kb = NULL;
static HMODULE g_k32 = NULL;

static void *get_kb(const char *name)
{
    return (void *)GetProcAddress(g_kb, name);
}

static volatile LONG g_state_cb_hits = 0;
static void *volatile g_state_cb_ctx = NULL;
static void WINAPI on_state_change(void *ctx)
{
    InterlockedIncrement(&g_state_cb_hits);
    g_state_cb_ctx = ctx;
}

static volatile LONG g_bem_free_hits = 0;
static void *volatile g_bem_free_arg = NULL;
static void WINAPI on_bem_free(void *iface)
{
    InterlockedIncrement(&g_bem_free_hits);
    g_bem_free_arg = iface;
}

typedef struct {
    HANDLE lock;
    BOOL (WINAPI *pAcquire)(HANDLE, DWORD);
    DWORD timeout_ms;
    HANDLE started_ev;
    BOOL acquired;
    DWORD err;
} LOCK_TEST_ARG;

static DWORD WINAPI lock_contender_thread(LPVOID param)
{
    LOCK_TEST_ARG *a = (LOCK_TEST_ARG *)param;
    if (a->started_ev) SetEvent(a->started_ev);
    SetLastError(0);
    a->acquired = a->pAcquire(a->lock, a->timeout_ms);
    a->err = GetLastError();
    return 0;
}

static void test_resolution_and_hygiene(void)
{
    printf("1. Export resolution & kernelbase_only hygiene (all 95 KB-3 exports)\n");
    static const char *const kb3_names[95] = {
        /* State Repository & Roaming (52) */
        "AcquireStateLock", "CheckIfStateChangeNotificationExists", "CloseState",
        "CloseStateAtom", "CloseStateChangeNotification", "CloseStateContainer",
        "CloseStateLock", "CommitStateAtom", "CreateStateAtom",
        "CreateStateChangeNotification", "CreateStateContainer", "CreateStateLock",
        "CreateStateSubcontainer", "DeleteStateAtomValue", "DeleteStateContainer",
        "DeleteStateContainerValue", "DuplicateStateContainerHandle",
        "EnumerateStateAtomValues", "EnumerateStateContainerItems",
        "GetRoamingLastObservedChangeTime", "GetStateContainerDepth",
        "GetStateFolder", "GetStateRootFolder", "GetStateRootFolderBase",
        "GetStateSettingsFolder", "GetStateVersion", "GetSystemStateRootFolder",
        "OpenState", "OpenStateAtom", "OpenStateExplicit",
        "OpenStateExplicitForUserSid", "OpenStateExplicitForUserSidString",
        "OverrideRoamingDataModificationTimesInRange",
        "PublishStateChangeNotification", "QueryStateAtomValueInfo",
        "QueryStateContainerCreatedNew", "QueryStateContainerItemInfo",
        "ReadStateAtomValue", "ReadStateContainerValue",
        "RegisterStateChangeNotification", "RegisterStateLock", "ReleaseStateLock",
        "ResetState", "SaveStateRootFolderPath", "SetRoamingLastObservedChangeTime",
        "SetStateVersion", "SubscribeStateChangeNotification",
        "UnregisterStateChangeNotification", "UnregisterStateLock",
        "UnsubscribeStateChangeNotification", "WriteStateAtomValue",
        "WriteStateContainerValue",
        /* Bem (5) */
        "BemCopyReference", "BemCreateContractFrom", "BemCreateReference",
        "BemFreeContract", "BemFreeReference",
        /* Stm (8) */
        "StmAlignSize", "StmAllocateFlat", "StmCoalesceChunks", "StmDeinitialize",
        "StmInitialize", "StmReduceSize", "StmReserve", "StmWrite",
        /* Quirks (8) */
        "QuirkGetData", "QuirkGetData2", "QuirkIsEnabled2",
        "QuirkIsEnabledForPackage", "QuirkIsEnabledForPackage2",
        "QuirkIsEnabledForPackage3", "QuirkIsEnabledForPackage4",
        "QuirkIsEnabledForProcess",
        /* Group Policy Internal (22) */
        "AreThereVisibleLogoffScriptsInternal",
        "AreThereVisibleShutdownScriptsInternal",
        "EnterCriticalPolicySectionInternal", "ForceSyncFgPolicyInternal",
        "FreeGPOListInternalA", "FreeGPOListInternalW",
        "GenerateGPNotificationInternal", "GetAppliedGPOListInternalA",
        "GetAppliedGPOListInternalW", "GetGPOListInternalA", "GetGPOListInternalW",
        "GetNextFgPolicyRefreshInfoInternal",
        "GetPreviousFgPolicyRefreshInfoInternal",
        "HasPolicyForegroundProcessingCompletedInternal",
        "IsSyncForegroundPolicyRefresh", "LeaveCriticalPolicySectionInternal",
        "RefreshPolicyExInternal", "RefreshPolicyInternal",
        "RegisterGPNotificationInternal", "UnregisterGPNotificationInternal",
        "WaitForMachinePolicyForegroundProcessingInternal",
        "WaitForUserPolicyForegroundProcessingInternal"
    };

    for (int i = 0; i < 95; i++) {
        void *p_kb  = (void *)GetProcAddress(g_kb, kb3_names[i]);
        void *p_k32 = (void *)GetProcAddress(g_k32, kb3_names[i]);
        CHECK(p_kb != NULL, "kernelbase missing %s", kb3_names[i]);
        /* recorded on 26100 (q1440_exports_x64/x86.tsv): kernel32 exports these four, and none of the others */
        BOOL shared = !strcmp(kb3_names[i], "CloseState") || !strcmp(kb3_names[i], "GetStateFolder") ||
                      !strcmp(kb3_names[i], "OpenState") || !strcmp(kb3_names[i], "OpenStateExplicit");
        CHECK(shared ? p_k32 != NULL : p_k32 == NULL, "kernel32 %s %s", shared ? "misses" : "unexpectedly exports kernelbase-only", kb3_names[i]);
    }
}

static void test_state_repository(void)
{
    printf("2. State Repository & Roaming (52 exports)\n");
    HANDLE (WINAPI *pOpenState)(void) = get_kb("OpenState");
    HANDLE (WINAPI *pOpenStateExplicit)(HANDLE, LPCWSTR) = get_kb("OpenStateExplicit");
    HANDLE (WINAPI *pOpenStateForSid)(void *, LPCWSTR) = get_kb("OpenStateExplicitForUserSid");
    HANDLE (WINAPI *pOpenStateForSidStr)(LPCWSTR, LPCWSTR) = get_kb("OpenStateExplicitForUserSidString");
    BOOL   (WINAPI *pCloseState)(HANDLE) = get_kb("CloseState");
    BOOL   (WINAPI *pResetState)(HANDLE) = get_kb("ResetState");
    BOOL   (WINAPI *pGetVer)(HANDLE, UINT32 *) = get_kb("GetStateVersion");
    BOOL   (WINAPI *pSetVer)(HANDLE, UINT32) = get_kb("SetStateVersion");
    BOOL   (WINAPI *pGetFolder)(HANDLE, DWORD, LPWSTR, UINT32 *) = get_kb("GetStateFolder");
    BOOL   (WINAPI *pGetRoot)(HANDLE, LPWSTR, UINT32 *) = get_kb("GetStateRootFolder");
    BOOL   (WINAPI *pGetRootBase)(HANDLE, LPWSTR, UINT32 *) = get_kb("GetStateRootFolderBase");
    BOOL   (WINAPI *pGetSettings)(HANDLE, LPWSTR, UINT32 *) = get_kb("GetStateSettingsFolder");
    BOOL   (WINAPI *pGetSysRoot)(HANDLE, LPWSTR, UINT32 *) = get_kb("GetSystemStateRootFolder");
    BOOL   (WINAPI *pSaveRoot)(HANDLE, LPCWSTR) = get_kb("SaveStateRootFolderPath");
    BOOL   (WINAPI *pGetRoamTime)(HANDLE, FILETIME *) = get_kb("GetRoamingLastObservedChangeTime");
    BOOL   (WINAPI *pSetRoamTime)(HANDLE, const FILETIME *) = get_kb("SetRoamingLastObservedChangeTime");
    BOOL   (WINAPI *pOverrideRoam)(HANDLE, const FILETIME *, const FILETIME *, const FILETIME *) =
        get_kb("OverrideRoamingDataModificationTimesInRange");

    HANDLE (WINAPI *pCreateCtr)(HANDLE, DWORD, LPCWSTR, DWORD) = get_kb("CreateStateContainer");
    HANDLE (WINAPI *pCreateSub)(HANDLE, LPCWSTR, DWORD) = get_kb("CreateStateSubcontainer");
    BOOL   (WINAPI *pCloseCtr)(HANDLE) = get_kb("CloseStateContainer");
    BOOL   (WINAPI *pDeleteCtr)(HANDLE, DWORD, LPCWSTR) = get_kb("DeleteStateContainer");
    HANDLE (WINAPI *pDupCtr)(HANDLE) = get_kb("DuplicateStateContainerHandle");
    BOOL   (WINAPI *pGetDepth)(HANDLE, UINT32 *) = get_kb("GetStateContainerDepth");
    BOOL   (WINAPI *pQueryCreated)(HANDLE, BOOL *) = get_kb("QueryStateContainerCreatedNew");
    BOOL   (WINAPI *pWriteVal)(HANDLE, LPCWSTR, DWORD, const void *, UINT32) = get_kb("WriteStateContainerValue");
    BOOL   (WINAPI *pReadVal)(HANDLE, LPCWSTR, DWORD *, void *, UINT32 *) = get_kb("ReadStateContainerValue");
    BOOL   (WINAPI *pDelVal)(HANDLE, LPCWSTR) = get_kb("DeleteStateContainerValue");
    BOOL   (WINAPI *pQueryItem)(HANDLE, LPCWSTR, DWORD *, DWORD *, UINT32 *) = get_kb("QueryStateContainerItemInfo");
    BOOL   (WINAPI *pEnumItems)(HANDLE, DWORD, void *, UINT32 *) = get_kb("EnumerateStateContainerItems");

    HANDLE (WINAPI *pCreateAtom)(HANDLE, LPCWSTR) = get_kb("CreateStateAtom");
    HANDLE (WINAPI *pOpenAtom)(HANDLE, LPCWSTR) = get_kb("OpenStateAtom");
    BOOL   (WINAPI *pCloseAtom)(HANDLE) = get_kb("CloseStateAtom");
    BOOL   (WINAPI *pCommitAtom)(HANDLE) = get_kb("CommitStateAtom");
    BOOL   (WINAPI *pWriteAtom)(HANDLE, LPCWSTR, DWORD, const void *, UINT32) = get_kb("WriteStateAtomValue");
    BOOL   (WINAPI *pReadAtom)(HANDLE, LPCWSTR, DWORD *, void *, UINT32 *) = get_kb("ReadStateAtomValue");
    BOOL   (WINAPI *pDelAtom)(HANDLE, LPCWSTR) = get_kb("DeleteStateAtomValue");
    BOOL   (WINAPI *pQueryAtom)(HANDLE, LPCWSTR, DWORD *, UINT32 *) = get_kb("QueryStateAtomValueInfo");
    BOOL   (WINAPI *pEnumAtom)(HANDLE, void *, UINT32 *) = get_kb("EnumerateStateAtomValues");

    BOOL   (WINAPI *pRegLock)(HANDLE, LPCWSTR) = get_kb("RegisterStateLock");
    BOOL   (WINAPI *pUnregLock)(HANDLE, LPCWSTR) = get_kb("UnregisterStateLock");
    HANDLE (WINAPI *pCreateLock)(HANDLE, LPCWSTR) = get_kb("CreateStateLock");
    BOOL   (WINAPI *pAcquireLock)(HANDLE, DWORD) = get_kb("AcquireStateLock");
    BOOL   (WINAPI *pReleaseLock)(HANDLE) = get_kb("ReleaseStateLock");
    BOOL   (WINAPI *pCloseLock)(HANDLE) = get_kb("CloseStateLock");

    BOOL   (WINAPI *pRegNotif)(HANDLE, LPCWSTR) = get_kb("RegisterStateChangeNotification");
    BOOL   (WINAPI *pUnregNotif)(HANDLE, LPCWSTR) = get_kb("UnregisterStateChangeNotification");
    BOOL   (WINAPI *pCheckNotif)(HANDLE, LPCWSTR, BOOL *) = get_kb("CheckIfStateChangeNotificationExists");
    HANDLE (WINAPI *pCreateNotif)(HANDLE, LPCWSTR) = get_kb("CreateStateChangeNotification");
    BOOL   (WINAPI *pCloseNotif)(HANDLE) = get_kb("CloseStateChangeNotification");
    BOOL   (WINAPI *pSubNotif)(HANDLE, void *, void *, HANDLE *) = get_kb("SubscribeStateChangeNotification");
    BOOL   (WINAPI *pUnsubNotif)(HANDLE) = get_kb("UnsubscribeStateChangeNotification");
    BOOL   (WINAPI *pPubNotif)(HANDLE) = get_kb("PublishStateChangeNotification");

    /* Open / Close / Explicit variants (Win11 26100: OpenState fails APPMODEL_ERROR_NO_PACKAGE in unpackaged processes) */
    SetLastError(0x55AA1234u);
    HANDLE st0 = pOpenState();
    CHECK(st0 == NULL && GetLastError() == 15700u /* APPMODEL_ERROR_NO_PACKAGE */,
          "OpenState should fail APPMODEL_ERROR_NO_PACKAGE in unpackaged process, got %p gle=%lu",
          st0, (unsigned long)GetLastError());

    HANDLE st_tag = pOpenStateExplicit(NULL, L"Titania.TagApp_1234567890abc");
    CHECK(st_tag != NULL, "OpenStateExplicit(tag) failed");
    CHECK(((uintptr_t)st_tag >> 24) == 0xA1, "OpenStateExplicit handle should be opaque tagged, got %p", st_tag);
    CHECK(pCloseState(st_tag), "CloseState failed");
    CHECK(!pCloseState(st_tag) && GetLastError() == ERROR_INVALID_HANDLE, "double CloseState must fail INVALID_HANDLE");

    HANDLE st = pOpenStateExplicit(NULL, L"Titania.TestApp_1234567890abc");
    CHECK(st != NULL, "OpenStateExplicit failed");
    CHECK(pOpenStateExplicit(NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "NULL pfn");
    CHECK(pOpenStateExplicit(NULL, (LPCWSTR)g_bad_page) == NULL && GetLastError() == ERROR_NOACCESS, "bad pfn ptr");

    BYTE fake_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }; /* S-1-5-18 */
    HANDLE st_sid = pOpenStateForSid(fake_sid, L"Titania.SidApp_1234567890abc");
    CHECK(st_sid != NULL, "OpenStateExplicitForUserSid failed");
    CHECK(pCloseState(st_sid), "CloseState sid failed");
    BYTE bad_sid[8] = { 99, 1, 0, 0, 0, 0, 0, 5 };
    CHECK(pOpenStateForSid(bad_sid, L"Titania.SidApp_1234567890abc") == NULL && GetLastError() == ERROR_INVALID_SID,
          "bad sid rev");

    HANDLE st_sstr = pOpenStateForSidStr(L"S-1-5-21-1-2-3-1001", L"Titania.SidStrApp_1234567890abc");
    CHECK(st_sstr != NULL, "OpenStateExplicitForUserSidString failed");
    CHECK(pCloseState(st_sstr), "CloseState sidstr failed");

    /* Version & Roaming timestamps */
    UINT32 ver = 999;
    CHECK(pGetVer(st, &ver) && ver == 0, "initial version 0");
    CHECK(pSetVer(st, 42), "SetStateVersion");
    CHECK(pGetVer(st, &ver) && ver == 42, "updated version 42");
    CHECK(!pGetVer(st, (UINT32 *)g_bad_page) && GetLastError() == ERROR_NOACCESS, "bad ver ptr");

    FILETIME ft_in = { 0x11223344u, 0x01D90000u }, ft_out = { 0, 0 };
    CHECK(pSetRoamTime(st, &ft_in), "SetRoamingLastObservedChangeTime");
    CHECK(pGetRoamTime(st, &ft_out) && ft_out.dwLowDateTime == ft_in.dwLowDateTime && ft_out.dwHighDateTime == ft_in.dwHighDateTime,
          "GetRoamingLastObservedChangeTime roundtrip");

    /* Folder paths & two-call ERROR_INSUFFICIENT_BUFFER + SaveStateRootFolderPath */
    WCHAR fbuf[512];
    UINT32 fcch = 0;
    CHECK(!pGetRootBase(st, NULL, &fcch) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && fcch > 5, "GetStateRootFolderBase size");
    CHECK(pGetRootBase(st, fbuf, &fcch) && wcsstr(fbuf, L"Packages") != NULL, "GetStateRootFolderBase data");

    fcch = 0;
    CHECK(!pGetSysRoot(st, NULL, &fcch) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && fcch > 5, "GetSystemStateRootFolder size");
    CHECK(pGetSysRoot(st, fbuf, &fcch) && wcsstr(fbuf, L"Titania.TestApp") != NULL, "GetSystemStateRootFolder data");

    CHECK(pSaveRoot(st, L"C:\\CustomStateRoot\\App1\\"), "SaveStateRootFolderPath");
    fcch = 512;
    CHECK(pGetRoot(st, fbuf, &fcch) && wcscmp(fbuf, L"C:\\CustomStateRoot\\App1") == 0, "GetStateRootFolder override");
    fcch = 512;
    CHECK(pGetSettings(st, fbuf, &fcch) && wcscmp(fbuf, L"C:\\CustomStateRoot\\App1\\Settings") == 0, "GetStateSettingsFolder");
    fcch = 512;
    CHECK(pGetFolder(st, 2, fbuf, &fcch) && wcscmp(fbuf, L"C:\\CustomStateRoot\\App1\\RoamingState") == 0, "GetStateFolder Roaming");
    fcch = 1;
    CHECK(!pGetFolder(st, 1, (WCHAR *)g_bad_page, &fcch) && GetLastError() == ERROR_NOACCESS, "GetStateFolder bad buf");

    /* Containers, subcontainers, depth, created_new, duplicate, values, query, enumerate, delete */
    HANDLE root = pCreateCtr(st, 1, NULL, 1);
    CHECK(root != NULL, "CreateStateContainer root");
    UINT32 depth = 99;
    BOOL cnew = FALSE;
    CHECK(pGetDepth(root, &depth) && depth == 0, "root depth == 0");
    CHECK(pQueryCreated(root, &cnew) && cnew == TRUE, "root created_new == TRUE");

    /* OPEN_EXISTING on missing subcontainer must fail */
    CHECK(pCreateSub(root, L"MissingSub", 2) == NULL && GetLastError() == ERROR_FILE_NOT_FOUND, "OPEN_EXISTING missing");

    HANDLE sub = pCreateSub(root, L"Prefs\\Audio", 3 /* CREATE_NEW */);
    CHECK(sub != NULL, "CreateStateSubcontainer Prefs\\Audio");
    CHECK(pGetDepth(sub, &depth) && depth == 2, "sub depth == 2");
    CHECK(pQueryCreated(sub, &cnew) && cnew == TRUE, "sub created_new == TRUE");
    CHECK(pCreateSub(root, L"Prefs\\Audio", 3 /* CREATE_NEW */) == NULL && GetLastError() == ERROR_ALREADY_EXISTS,
          "CREATE_NEW existing must fail");

    HANDLE dup = pDupCtr(sub);
    CHECK(dup != NULL && dup != sub, "DuplicateStateContainerHandle");
    DWORD vol = 75;
    CHECK(pWriteVal(sub, L"Volume", 4, &vol, sizeof(vol)), "WriteStateContainerValue");
    CHECK(pCloseCtr(sub), "CloseStateContainer sub");
    /* Duplicate handle stays alive after closing original */
    DWORD rtype = 0, rvol = 0;
    UINT32 rsz = sizeof(rvol);
    CHECK(pReadVal(dup, L"Volume", &rtype, &rvol, &rsz) && rtype == 4 && rvol == 75 && rsz == sizeof(rvol),
          "ReadStateContainerValue via dup");
    /* Pre-probe bad output buffer before ERROR_FILE_NOT_FOUND */
    rsz = 4;
    CHECK(!pReadVal(dup, L"NoSuchKey", NULL, g_bad_page, &rsz) && GetLastError() == ERROR_NOACCESS,
          "ReadStateContainerValue bad out ptr before NOT_FOUND");
    rsz = 0;
    CHECK(!pReadVal(dup, L"Volume", &rtype, NULL, &rsz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && rsz == 4,
          "ReadStateContainerValue two-call size");

    DWORD itype = 0, ivtype = 0;
    UINT32 isz = 0;
    CHECK(pQueryItem(dup, L"Volume", &itype, &ivtype, &isz) && itype == 1 && ivtype == 4 && isz == 4,
          "QueryStateContainerItemInfo value");
    HANDLE leaf = pCreateSub(dup, L"Eq", 1);
    CHECK(leaf != NULL, "CreateStateSubcontainer Eq");
    CHECK(pQueryItem(dup, L"Eq", &itype, &ivtype, &isz) && itype == 2 && isz == 0,
          "QueryStateContainerItemInfo subcontainer");

    UINT32 esz = 0;
    CHECK(!pEnumItems(dup, 3, NULL, &esz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && esz > sizeof(T_STATE_ENUM_ITEM),
          "EnumerateStateContainerItems size");
    BYTE ebuf[512];
    esz = sizeof(ebuf);
    CHECK(pEnumItems(dup, 3, ebuf, &esz) && esz >= 2 * sizeof(T_STATE_ENUM_ITEM), "EnumerateStateContainerItems data");
    T_STATE_ENUM_ITEM *eitems = (T_STATE_ENUM_ITEM *)ebuf;
    /* Verify Name pointers reside INSIDE ebuf (zero host heap pointers!) */
    for (int k = 0; k < 2; k++) {
        uintptr_t p = (uintptr_t)eitems[k].Name;
        CHECK(p >= (uintptr_t)ebuf && p < (uintptr_t)(ebuf + esz), "enum item %d Name ptr inside guest buf", k);
    }

    /* Atoms: create, write, read, query, enum, delete, commit, open */
    HANDLE atom = pCreateAtom(dup, L"AudioBundle");
    CHECK(atom != NULL, "CreateStateAtom");
    DWORD k1 = 0xCAFEBABEu, k2 = 0x12345678u;
    CHECK(pWriteAtom(atom, L"Bass", 4, &k1, sizeof(k1)), "WriteStateAtomValue Bass");
    CHECK(pWriteAtom(atom, L"Treble", 4, &k2, sizeof(k2)), "WriteStateAtomValue Treble");
    DWORD atype = 0, aval = 0;
    UINT32 asz = sizeof(aval);
    CHECK(pReadAtom(atom, L"Bass", &atype, &aval, &asz) && atype == 4 && aval == 0xCAFEBABEu, "ReadStateAtomValue");
    CHECK(pQueryAtom(atom, L"Treble", &atype, &asz) && atype == 4 && asz == 4, "QueryStateAtomValueInfo");
    UINT32 aesz = sizeof(ebuf);
    CHECK(pEnumAtom(atom, ebuf, &aesz) && aesz >= 2 * sizeof(T_STATE_ENUM_ITEM), "EnumerateStateAtomValues");
    CHECK(pDelAtom(atom, L"Treble"), "DeleteStateAtomValue");
    CHECK(!pDelAtom(atom, L"Treble") && GetLastError() == ERROR_FILE_NOT_FOUND, "DeleteStateAtomValue missing");
    CHECK(pCommitAtom(atom), "CommitStateAtom");
    CHECK(pCloseAtom(atom), "CloseStateAtom");

    HANDLE atom2 = pOpenAtom(dup, L"AudioBundle");
    CHECK(atom2 != NULL, "OpenStateAtom committed");
    asz = sizeof(aval);
    aval = 0;
    CHECK(pReadAtom(atom2, L"Bass", &atype, &aval, &asz) && aval == 0xCAFEBABEu, "OpenStateAtom read Bass");
    CHECK(!pReadAtom(atom2, L"Treble", &atype, &aval, &asz) && GetLastError() == ERROR_FILE_NOT_FOUND, "Treble deleted");
    CHECK(pCloseAtom(atom2), "CloseStateAtom atom2");

    CHECK(pDelVal(dup, L"Volume"), "DeleteStateContainerValue");
    CHECK(pCloseCtr(leaf), "CloseStateContainer leaf");
    CHECK(pCloseCtr(dup), "CloseStateContainer dup");
    CHECK(pCloseCtr(root), "CloseStateContainer root");
    CHECK(pDeleteCtr(st, 1, L"Prefs"), "DeleteStateContainer Prefs");
    CHECK(!pDeleteCtr(st, 1, L"Prefs") && GetLastError() == ERROR_FILE_NOT_FOUND, "DeleteStateContainer again");

    /* Roaming container + OverrideRoamingDataModificationTimesInRange */
    HANDLE rctr = pCreateCtr(st, 2, L"Sync", 1);
    CHECK(rctr != NULL, "CreateStateContainer Roaming");
    CHECK(pWriteVal(rctr, L"Tag", 4, &vol, sizeof(vol)), "Write roaming val");
    FILETIME ft_zero = { 0, 0 }, ft_max = { 0xFFFFFFFFu, 0x7FFFFFFFu }, ft_ov = { 0x1000u, 0x01D80000u };
    CHECK(pOverrideRoam(st, &ft_zero, &ft_max, &ft_ov), "OverrideRoamingDataModificationTimesInRange");
    CHECK(pCloseCtr(rctr), "CloseStateContainer rctr");

    /* State Locks + cross-thread timeout contention */
    CHECK(pRegLock(st, L"ConfigLock"), "RegisterStateLock");
    HANDLE lck = pCreateLock(st, L"ConfigLock");
    CHECK(lck != NULL, "CreateStateLock");
    CHECK(pAcquireLock(lck, 100), "AcquireStateLock");
    CHECK(pAcquireLock(lck, 0), "AcquireStateLock re-entrant");

    HANDLE lck2 = pCreateLock(st, L"ConfigLock");
    LOCK_TEST_ARG lta = { lck2, pAcquireLock, 25, NULL, TRUE, 0 };
    HANDLE th = CreateThread(NULL, 0, lock_contender_thread, &lta, 0, NULL);
    CHECK(th != NULL, "CreateThread lock contender");
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CHECK(lta.acquired == FALSE && lta.err == ERROR_TIMEOUT, "contender timed out (acq=%d err=%lu)", lta.acquired, (unsigned long)lta.err);

    /* R1 M1 regression: closing an unheld lock handle while another thread blocks in AcquireStateLock(INFINITE) wakes it */
    HANDLE lck_wait = pCreateLock(st, L"ConfigLock");
    HANDLE started_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    LOCK_TEST_ARG lta_inf = { lck_wait, pAcquireLock, INFINITE, started_ev, TRUE, 0 };
    HANDLE th_inf = CreateThread(NULL, 0, lock_contender_thread, &lta_inf, 0, NULL);
    CHECK(th_inf != NULL, "CreateThread infinite lock waiter");
    WaitForSingleObject(started_ev, 2000);
    Sleep(20);
    CHECK(pCloseLock(lck_wait), "CloseStateLock wakes INFINITE waiter");
    DWORD wr = WaitForSingleObject(th_inf, 3000);
    CHECK(wr == WAIT_OBJECT_0, "INFINITE lock waiter woke cleanly on CloseStateLock (wr=%lu)", (unsigned long)wr);
    CHECK(lta_inf.acquired == FALSE && lta_inf.err == ERROR_INVALID_HANDLE,
          "INFINITE lock waiter got INVALID_HANDLE (acq=%d err=%lu)", lta_inf.acquired, (unsigned long)lta_inf.err);
    CloseHandle(th_inf);
    CloseHandle(started_ev);

    CHECK(pReleaseLock(lck), "ReleaseStateLock 1");
    CHECK(pReleaseLock(lck), "ReleaseStateLock 2");
    CHECK(!pReleaseLock(lck) && GetLastError() == ERROR_NOT_OWNER, "extra ReleaseStateLock fails NOT_OWNER");
    CHECK(pCloseLock(lck2), "CloseStateLock lck2");
    CHECK(pCloseLock(lck), "CloseStateLock lck");
    CHECK(pUnregLock(st, L"ConfigLock"), "UnregisterStateLock");
    CHECK(!pUnregLock(st, L"ConfigLock") && GetLastError() == ERROR_FILE_NOT_FOUND, "UnregisterStateLock again");

    /* State Change Notifications */
    BOOL exists = TRUE;
    CHECK(pCheckNotif(st, L"DataChanged", &exists) && exists == FALSE, "notif does not exist yet");
    CHECK(pRegNotif(st, L"DataChanged"), "RegisterStateChangeNotification");
    CHECK(pCheckNotif(st, L"DataChanged", &exists) && exists == TRUE, "notif exists after register");
    HANDLE nh = pCreateNotif(st, L"DataChanged");
    CHECK(nh != NULL, "CreateStateChangeNotification");
    HANDLE subh = NULL;
    void *sentinel_ctx = (void *)(uintptr_t)0x55AA1234u;
    g_state_cb_hits = 0;
    g_state_cb_ctx = NULL;
    CHECK(pSubNotif(nh, (void *)on_state_change, sentinel_ctx, &subh) && subh != NULL, "SubscribeStateChangeNotification");
    CHECK(pPubNotif(nh), "PublishStateChangeNotification");
    CHECK(g_state_cb_hits == 1 && g_state_cb_ctx == sentinel_ctx, "callback invoked with ctx");
    CHECK(pUnsubNotif(subh), "UnsubscribeStateChangeNotification");
    CHECK(pPubNotif(nh) && g_state_cb_hits == 1, "no callback after unsubscribe");
    /* R1 Minor 2 regression: Publish after Unregister must NOT re-insert the notification name */
    CHECK(pUnregNotif(st, L"DataChanged"), "UnregisterStateChangeNotification");
    CHECK(pPubNotif(nh), "PublishStateChangeNotification on unregistered name");
    exists = TRUE;
    CHECK(pCheckNotif(st, L"DataChanged", &exists) && exists == FALSE,
          "Publish must not re-insert unregistered notification");
    CHECK(pCloseNotif(nh), "CloseStateChangeNotification");

    /* ResetState */
    CHECK(pResetState(st), "ResetState");
    CHECK(pGetVer(st, &ver) && ver == 0, "ResetState resets version");
    CHECK(pCloseState(st), "CloseState st");
}

static void test_bem(void)
{
    printf("3. Bem* (5 exports)\n");
    HRESULT (WINAPI *pCreateRef)(const GUID *, void *, void (WINAPI *)(void *), void **) = get_kb("BemCreateReference");
    HRESULT (WINAPI *pCopyRef)(void *, void **) = get_kb("BemCopyReference");
    void    (WINAPI *pFreeRef)(void *) = get_kb("BemFreeReference");
    HRESULT (WINAPI *pCreateCtr)(LPCWSTR, const GUID *, const void *, void *, void **) = get_kb("BemCreateContractFrom");
    void    (WINAPI *pFreeCtr)(void *) = get_kb("BemFreeContract");

    static const GUID iid = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    int dummy_iface = 1234;
    void *ref1 = NULL, *ref2 = NULL, *ctr = NULL;
    g_bem_free_hits = 0;
    g_bem_free_arg = NULL;

    SetLastError(0x13579u);
    CHECK(pCreateRef(&iid, &dummy_iface, on_bem_free, &ref1) == S_OK && ref1 != NULL, "BemCreateReference");
    CHECK(GetLastError() == 0x13579u, "BemCreateReference preserves LastError");
    CHECK(pCopyRef(ref1, &ref2) == S_OK && ref2 != NULL && ref2 != ref1, "BemCopyReference");
    CHECK(GetLastError() == 0x13579u, "BemCopyReference preserves LastError");

    pFreeRef(ref1);
    CHECK(g_bem_free_hits == 0, "freeCallback must NOT fire while copy alive");
    CHECK(GetLastError() == 0x13579u, "BemFreeReference preserves LastError");
    pFreeRef(ref2);
    CHECK(g_bem_free_hits == 1 && g_bem_free_arg == &dummy_iface, "freeCallback fires on last release");
    pFreeRef(NULL); /* safe no-op */
    pFreeRef(ref1); /* safe double-free no-op */

    DWORD desc_stub = 1;
    CHECK(pCreateCtr(L"ext.dll", &iid, &desc_stub, NULL, &ctr) == S_OK && ctr != NULL, "BemCreateContractFrom");
    CHECK(GetLastError() == 0x13579u, "BemCreateContractFrom preserves LastError");
    pFreeCtr(ctr);
    pFreeCtr(NULL);
    CHECK(GetLastError() == 0x13579u, "BemFreeContract preserves LastError");

    /* Bad pointers */
    CHECK(pCreateRef(&iid, &dummy_iface, NULL, NULL) == E_POINTER, "BemCreateReference NULL out");
    CHECK(pCreateRef(NULL, &dummy_iface, NULL, &ref1) == E_INVALIDARG, "BemCreateReference NULL iid");
    CHECK(pCreateRef(&iid, &dummy_iface, NULL, (void **)g_bad_page) == E_POINTER, "BemCreateReference bad out");
    CHECK(pCopyRef((void *)(uintptr_t)0xDEAD, &ref2) == E_INVALIDARG, "BemCopyReference invalid handle");
    CHECK(pCreateCtr(L"ext.dll", &iid, (const void *)g_bad_page, NULL, &ctr) == E_POINTER, "BemCreateContractFrom bad desc");
    CHECK(GetLastError() == 0x13579u, "Bem* error paths preserve LastError");
}

static void test_stm(void)
{
    printf("4. Stm* (8 exports — guest-heap chunked stream buffer)\n");
    LONG  (WINAPI *pInit)(T_STM_STREAM *, void *, ULONG, ULONG, ULONG) = get_kb("StmInitialize");
    void  (WINAPI *pDeinit)(T_STM_STREAM *) = get_kb("StmDeinitialize");
    void *(WINAPI *pAllocFlat)(T_STM_STREAM *, ULONG) = get_kb("StmAllocateFlat");
    void *(WINAPI *pReserve)(T_STM_STREAM *, ULONG, ULONG) = get_kb("StmReserve");
    LONG  (WINAPI *pWrite)(T_STM_STREAM *, const void *, ULONG) = get_kb("StmWrite");
    LONG  (WINAPI *pCoalesce)(T_STM_STREAM *, void *, ULONG) = get_kb("StmCoalesceChunks");
    LONG  (WINAPI *pReduce)(T_STM_STREAM *, ULONG) = get_kb("StmReduceSize");
    LONG  (WINAPI *pAlign)(T_STM_STREAM *) = get_kb("StmAlignSize");

    T_STM_STREAM s;
    memset(&s, 0xCC, sizeof(s));
    SetLastError(0x2468Au);

    /* Chunked mode: small 16-byte chunks so multiple chunks are allocated on guest heap */
    CHECK(pInit(&s, NULL, 0, 16, 4096) == 0, "StmInitialize");
    CHECK(GetLastError() == 0x2468Au, "StmInitialize preserves LastError");

    const char *p1 = "Hello, ";
    const char *p2 = "chunked ";
    const char *p3 = "guest-heap stream!";
    CHECK(pWrite(&s, p1, (ULONG)strlen(p1)) == 0, "StmWrite 1");
    CHECK(pWrite(&s, p2, (ULONG)strlen(p2)) == 0, "StmWrite 2");
    CHECK(pWrite(&s, p3, (ULONG)strlen(p3)) == 0, "StmWrite 3");
    CHECK(s.TotalSize == (ULONG)(strlen(p1) + strlen(p2) + strlen(p3)), "TotalSize matches writes");
    CHECK(s.Head != NULL && s.Tail != NULL && s.Head != s.Tail, "multiple guest-heap chunks allocated");

    /* Verify Head pointer is in committed guest memory (NOT host heap!) */
    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery(s.Head, &mbi, sizeof(mbi)) != 0 && mbi.State == MEM_COMMIT,
          "Stm chunk resides in committed guest heap");

    /* Align to 8 bytes */
    ULONG pre_align = s.TotalSize;
    CHECK(pAlign(&s) == 0 && (s.TotalSize & 7u) == 0 && s.TotalSize >= pre_align, "StmAlignSize");

    /* Reserve 4 aligned bytes and write a marker */
    DWORD *res = (DWORD *)pReserve(&s, sizeof(DWORD), 4);
    CHECK(res != NULL, "StmReserve");
    *res = 0xA1B2C3D4u;

    /* Reduce back to exact string length (strips padding + reserved DWORD + frees tail chunk) */
    CHECK(pReduce(&s, pre_align) == 0 && s.TotalSize == pre_align, "StmReduceSize");

    /* Coalesce into external buffer */
    char out[128] = { 0 };
    CHECK(pCoalesce(&s, out, 4) == (LONG)0xC0000023, "StmCoalesceChunks too small");
    CHECK(pCoalesce(&s, out, sizeof(out)) == 0, "StmCoalesceChunks external");
    CHECK(memcmp(out, "Hello, chunked guest-heap stream!", pre_align) == 0, "coalesced data matches");

    /* R1 M2 & Minor 1 regressions: corrupt Head/Tail mismatch & oversized TotalSize rejected cleanly */
    void *saved_tail = s.Tail;
    s.Tail = NULL;
    CHECK(pWrite(&s, "boom", 4) == (LONG)0xC000000D, "StmWrite rejects Head!=NULL && Tail==NULL");
    CHECK(pReserve(&s, 4, 1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "StmReserve rejects Head!=NULL && Tail==NULL");
    CHECK(pCoalesce(&s, NULL, 0) == (LONG)0xC000000D, "StmCoalesceChunks rejects Head!=NULL && Tail==NULL");
    s.Tail = saved_tail;
    void *saved_head = s.Head;
    s.Head = NULL;
    CHECK(pWrite(&s, "boom", 4) == (LONG)0xC000000D, "StmWrite rejects Head==NULL && Tail!=NULL");
    s.Head = saved_head;

    ULONG saved_total = s.TotalSize;
    s.TotalSize = 128u * 1024u * 1024u;
    CHECK(pCoalesce(&s, NULL, 0) == (LONG)0x80000005, "StmCoalesceChunks caps TotalSize > 64 MiB");
    s.TotalSize = saved_total;

    /* StmAllocateFlat rejects size smaller than existing stream data */
    CHECK(pAllocFlat(&s, 4) == NULL && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "StmAllocateFlat rejects size < TotalSize");
    SetLastError(0x2468Au);

    /* Coalesce internally into a single guest-heap FlatBuffer */
    CHECK(pCoalesce(&s, NULL, 0) == 0 && s.Head == NULL && s.FlatBuffer != NULL, "StmCoalesceChunks internal");
    CHECK(memcmp(s.FlatBuffer, "Hello, chunked guest-heap stream!", pre_align) == 0, "internal flat data matches");

    /* Allocate larger flat buffer preserving existing stream bytes */
    void *flat2 = pAllocFlat(&s, 256);
    CHECK(flat2 != NULL && s.FlatSize == 256 && memcmp(flat2, "Hello, chunked guest-heap stream!", pre_align) == 0,
          "StmAllocateFlat preserves content");
    CHECK(VirtualQuery(flat2, &mbi, sizeof(mbi)) != 0 && mbi.State == MEM_COMMIT, "StmAllocateFlat in guest heap");

    pDeinit(&s);
    CHECK(s.Magic == 0 && s.Head == NULL && s.FlatBuffer == NULL, "StmDeinitialize zeroes stream");
    CHECK(GetLastError() == 0x2468Au, "Stm* preserves LastError");

    /* Bad pointer checks */
    CHECK(pInit(NULL, NULL, 0, 0, 0) == (LONG)0xC000000D, "StmInitialize NULL");
    CHECK(pInit((T_STM_STREAM *)g_bad_page, NULL, 0, 0, 0) == (LONG)0xC0000005, "StmInitialize bad ptr");
    CHECK(pWrite(&s, "x", 1) == (LONG)0xC000000D, "StmWrite after deinit");
}

static void test_quirks(void)
{
    printf("5. Quirks (8 exports)\n");
    LONG (WINAPI *pGetData)(ULONG, void *) = get_kb("QuirkGetData");
    LONG (WINAPI *pGetData2)(const void *, void *) = get_kb("QuirkGetData2");
    BOOL (WINAPI *pIsEn2)(ULONG_PTR, const void *, BOOL *) = get_kb("QuirkIsEnabled2");
    LONG (WINAPI *pForPkg)(LPCWSTR, ULONG_PTR, ULONG, BOOL *) = get_kb("QuirkIsEnabledForPackage");
    LONG (WINAPI *pForPkg2)(HANDLE, LPCWSTR, LPCWSTR, ULONG_PTR, ULONG, BOOL *) = get_kb("QuirkIsEnabledForPackage2");
    LONG (WINAPI *pForPkg3)(HANDLE, LPCWSTR, ULONG_PTR, ULONG, BOOL *) = get_kb("QuirkIsEnabledForPackage3");
    LONG (WINAPI *pForPkg4)(HANDLE, LPCWSTR, const void *, ULONG, BOOL *) = get_kb("QuirkIsEnabledForPackage4");
    LONG (WINAPI *pForProc)(HANDLE, ULONG_PTR, BOOL *) = get_kb("QuirkIsEnabledForProcess");

    SetLastError(0x369CFu);
    DWORD data = 0xDEADBEEFu, desc = 42;
    BOOL en = TRUE;
    CHECK(pGetData(1, &data) == ERROR_SUCCESS && data == 0, "QuirkGetData");
    data = 0xDEADBEEFu;
    CHECK(pGetData2(&desc, &data) == ERROR_SUCCESS && data == 0, "QuirkGetData2");
    CHECK(pGetData(1, NULL) == ERROR_INVALID_PARAMETER, "QuirkGetData NULL");
    CHECK(pGetData(1, g_bad_page) == ERROR_NOACCESS, "QuirkGetData bad ptr");
    CHECK(pGetData2((const void *)g_bad_page, &data) == ERROR_NOACCESS, "QuirkGetData2 bad desc");

    en = TRUE;
    CHECK(pIsEn2(7, &desc, &en) == FALSE && en == FALSE, "QuirkIsEnabled2");
    en = TRUE;
    CHECK(pForProc(GetCurrentProcess(), 7, &en) == ERROR_SUCCESS && en == FALSE, "QuirkIsEnabledForProcess current");
    CHECK(pForProc((HANDLE)(uintptr_t)0xDEAD, 7, &en) == ERROR_INVALID_HANDLE, "QuirkIsEnabledForProcess bad handle");
    en = TRUE;
    CHECK(pForPkg(L"App_1.0.0.0_x64__1234567890abc", 7, 0, &en) == ERROR_SUCCESS && en == FALSE, "QuirkIsEnabledForPackage");
    en = TRUE;
    CHECK(pForPkg2(NULL, L"App_1.0.0.0_x64__1234567890abc", L"App", 7, 0, &en) == ERROR_SUCCESS && en == FALSE, "QuirkIsEnabledForPackage2");
    en = TRUE;
    CHECK(pForPkg3(NULL, L"App_1.0.0.0_x64__1234567890abc", 7, 0, &en) == ERROR_SUCCESS && en == FALSE, "QuirkIsEnabledForPackage3");
    en = TRUE;
    CHECK(pForPkg4(NULL, L"App_1.0.0.0_x64__1234567890abc", &desc, 0, &en) == ERROR_SUCCESS && en == FALSE, "QuirkIsEnabledForPackage4");
    CHECK(pForPkg4(NULL, L"App_1.0.0.0_x64__1234567890abc", (const void *)g_bad_page, 0, &en) == ERROR_NOACCESS,
          "QuirkIsEnabledForPackage4 bad info");
    CHECK(GetLastError() == 0x369CFu, "Quirk* DWORD-returning APIs preserve LastError");
}

static void test_gp_internal(void)
{
    printf("6. Group Policy Internal (22 exports)\n");
    DWORD  (WINAPI *pVisLogoff)(BOOL *) = get_kb("AreThereVisibleLogoffScriptsInternal");
    DWORD  (WINAPI *pVisShut)(BOOL *) = get_kb("AreThereVisibleShutdownScriptsInternal");
    HANDLE (WINAPI *pEnterCS)(BOOL) = get_kb("EnterCriticalPolicySectionInternal");
    BOOL   (WINAPI *pLeaveCS)(HANDLE) = get_kb("LeaveCriticalPolicySectionInternal");
    DWORD  (WINAPI *pForceSync)(LPCWSTR) = get_kb("ForceSyncFgPolicyInternal");
    BOOL   (WINAPI *pFreeGpoA)(void *) = get_kb("FreeGPOListInternalA");
    BOOL   (WINAPI *pFreeGpoW)(void *) = get_kb("FreeGPOListInternalW");
    DWORD  (WINAPI *pGenNotif)(BOOL, LPCWSTR, DWORD) = get_kb("GenerateGPNotificationInternal");
    DWORD  (WINAPI *pGetAppliedA)(DWORD, LPCSTR, void *, const GUID *, void **) = get_kb("GetAppliedGPOListInternalA");
    DWORD  (WINAPI *pGetAppliedW)(DWORD, LPCWSTR, void *, const GUID *, void **) = get_kb("GetAppliedGPOListInternalW");
    BOOL   (WINAPI *pGetGpoA)(HANDLE, LPCSTR, LPCSTR, LPCSTR, DWORD, void **) = get_kb("GetGPOListInternalA");
    BOOL   (WINAPI *pGetGpoW)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, DWORD, void **) = get_kb("GetGPOListInternalW");
    DWORD  (WINAPI *pGetNextFg)(LPCWSTR, T_POLICY_REFRESH_INFO *) = get_kb("GetNextFgPolicyRefreshInfoInternal");
    DWORD  (WINAPI *pGetPrevFg)(LPCWSTR, T_POLICY_REFRESH_INFO *) = get_kb("GetPreviousFgPolicyRefreshInfoInternal");
    DWORD  (WINAPI *pHasComp)(BOOL, HANDLE, LPCWSTR, BOOL *, DWORD *) = get_kb("HasPolicyForegroundProcessingCompletedInternal");
    BOOL   (WINAPI *pIsSync)(HANDLE, BOOL) = get_kb("IsSyncForegroundPolicyRefresh");
    BOOL   (WINAPI *pRefresh)(BOOL) = get_kb("RefreshPolicyInternal");
    BOOL   (WINAPI *pRefreshEx)(BOOL, DWORD) = get_kb("RefreshPolicyExInternal");
    BOOL   (WINAPI *pRegGP)(HANDLE, BOOL) = get_kb("RegisterGPNotificationInternal");
    BOOL   (WINAPI *pUnregGP)(HANDLE) = get_kb("UnregisterGPNotificationInternal");
    DWORD  (WINAPI *pWaitMach)(void) = get_kb("WaitForMachinePolicyForegroundProcessingInternal");
    DWORD  (WINAPI *pWaitUser)(void) = get_kb("WaitForUserPolicyForegroundProcessingInternal");

    /* Critical policy section */
    HANDLE cs1 = pEnterCS(TRUE);
    HANDLE cs2 = pEnterCS(TRUE); /* re-entrant on same thread */
    CHECK(cs1 != NULL && cs2 != NULL && cs1 != cs2, "EnterCriticalPolicySectionInternal re-entrant");
    CHECK(((uintptr_t)cs1 >> 24) == 0xC1, "GP critsec handle is opaque tagged");
    CHECK(pLeaveCS(cs2), "LeaveCriticalPolicySectionInternal cs2");
    CHECK(pLeaveCS(cs1), "LeaveCriticalPolicySectionInternal cs1");
    CHECK(!pLeaveCS(cs1) && GetLastError() == ERROR_INVALID_HANDLE, "double LeaveCriticalPolicySectionInternal");

    /* Event registration + signaling via RefreshPolicyInternal / RefreshPolicyExInternal / GenerateGPNotificationInternal */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    CHECK(pRegGP(ev, TRUE), "RegisterGPNotificationInternal");
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "event initially unsignaled");
    CHECK(pRefresh(TRUE), "RefreshPolicyInternal");
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "RefreshPolicyInternal signaled event");
    ResetEvent(ev);
    CHECK(pRefreshEx(TRUE, 1), "RefreshPolicyExInternal");
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "RefreshPolicyExInternal signaled event");
    ResetEvent(ev);

    SetLastError(0x48C01u);
    CHECK(pGenNotif(TRUE, L"TestProduct", 0) == ERROR_SUCCESS, "GenerateGPNotificationInternal");
    CHECK(GetLastError() == 0x48C01u, "GenerateGPNotificationInternal preserves LastError");
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "GenerateGPNotificationInternal signaled event");
    CHECK(pUnregGP(ev), "UnregisterGPNotificationInternal");
    CHECK(!pUnregGP(ev) && GetLastError() == ERROR_INVALID_HANDLE, "double UnregisterGPNotificationInternal");
    CloseHandle(ev);

    /* R1 M3 regression: closing a registered GP event and recycling its handle value must NOT signal or unregister the new event */
    HANDLE ev_old = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev_old != NULL, "CreateEventW ev_old");
    CHECK(pRegGP(ev_old, TRUE), "RegisterGPNotificationInternal ev_old");
    CloseHandle(ev_old);
    HANDLE ev_new = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev_new != NULL, "CreateEventW ev_new");
    CHECK(pRefresh(TRUE), "RefreshPolicyInternal after ev_old closed");
    CHECK(WaitForSingleObject(ev_new, 0) == WAIT_TIMEOUT,
          "recycled handle ev_new must NOT be spuriously signaled (old=%p new=%p)", ev_old, ev_new);
    CHECK(!pUnregGP(ev_new) && GetLastError() == ERROR_INVALID_HANDLE,
          "UnregisterGPNotificationInternal must reject unregistered recycled handle ev_new");
    CHECK(pRegGP(ev_new, TRUE), "RegisterGPNotificationInternal ev_new succeeds");
    CHECK(pRefresh(TRUE), "RefreshPolicyInternal signals registered ev_new");
    CHECK(WaitForSingleObject(ev_new, 0) == WAIT_OBJECT_0, "ev_new signaled after explicit registration");
    CHECK(pUnregGP(ev_new), "UnregisterGPNotificationInternal ev_new");
    CloseHandle(ev_new);

    /* Foreground policy status & refresh info + LastError preservation */
    SetLastError(0x5A5A5u);
    BOOL vis = TRUE;
    CHECK(pVisLogoff(&vis) == ERROR_SUCCESS && vis == FALSE, "AreThereVisibleLogoffScriptsInternal");
    vis = TRUE;
    CHECK(pVisShut(&vis) == ERROR_SUCCESS && vis == FALSE, "AreThereVisibleShutdownScriptsInternal");
    CHECK(pVisLogoff((BOOL *)g_bad_page) == ERROR_NOACCESS, "AreThereVisibleLogoffScriptsInternal bad ptr");

    T_POLICY_REFRESH_INFO ri = { 99, 99 };
    CHECK(pGetPrevFg(NULL, &ri) == ERROR_SUCCESS && ri.Reason == 0 && ri.Mode == 0, "GetPreviousFgPolicyRefreshInfoInternal");
    CHECK(pIsSync(NULL, TRUE) == FALSE, "IsSyncForegroundPolicyRefresh initially FALSE");
    CHECK(pForceSync(NULL) == ERROR_SUCCESS, "ForceSyncFgPolicyInternal");
    CHECK(pGetNextFg(NULL, &ri) == ERROR_SUCCESS && ri.Mode == 1, "GetNextFgPolicyRefreshInfoInternal reflects ForceSync");
    CHECK(pIsSync(NULL, TRUE) == TRUE, "IsSyncForegroundPolicyRefresh TRUE after ForceSync");

    BOOL comp = FALSE;
    DWORD st_code = 99;
    CHECK(pHasComp(TRUE, NULL, NULL, &comp, &st_code) == ERROR_SUCCESS && comp == TRUE && st_code == ERROR_SUCCESS,
          "HasPolicyForegroundProcessingCompletedInternal");
    CHECK(pWaitMach() == ERROR_SUCCESS, "WaitForMachinePolicyForegroundProcessingInternal");
    CHECK(pWaitUser() == ERROR_SUCCESS, "WaitForUserPolicyForegroundProcessingInternal");

    /* GPO lists A/W + guest-heap FreeGPOListInternalA/W */
    static const GUID ext_guid = { 0x35378eac, 0x683f, 0x11d2, { 0xa8, 0x9a, 0, 0xc0, 0x4f, 0xbb, 0xcf, 0xa2 } };
    void *list_a = (void *)1, *list_w = (void *)1;
    CHECK(pGetAppliedA(0, NULL, NULL, &ext_guid, &list_a) == ERROR_SUCCESS && list_a == NULL, "GetAppliedGPOListInternalA");
    CHECK(pGetAppliedW(0, NULL, NULL, &ext_guid, &list_w) == ERROR_SUCCESS && list_w == NULL, "GetAppliedGPOListInternalW");
    CHECK(pGetAppliedW(0, NULL, NULL, NULL, &list_w) == ERROR_INVALID_PARAMETER, "GetAppliedGPOListInternalW NULL guid");
    CHECK(GetLastError() == 0x5A5A5u, "GP DWORD-returning APIs preserve LastError");

    list_a = (void *)1;
    list_w = (void *)1;
    CHECK(pGetGpoA(NULL, NULL, NULL, NULL, 1, &list_a) && list_a == NULL, "GetGPOListInternalA");
    CHECK(pGetGpoW(NULL, NULL, NULL, NULL, 1, &list_w) && list_w == NULL, "GetGPOListInternalW");
    CHECK(pFreeGpoA(NULL), "FreeGPOListInternalA NULL");
    CHECK(pFreeGpoW(NULL), "FreeGPOListInternalW NULL");

    /* Guest-heap allocated GPO nodes freed via FreeGPOListInternalA/W */
    T_GPO_A *ga = (T_GPO_A *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(T_GPO_A));
    ga->lpDisplayName = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 16);
    CHECK(pFreeGpoA(ga), "FreeGPOListInternalA guest heap node");

    T_GPO_W *gw = (T_GPO_W *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(T_GPO_W));
    gw->lpDisplayName = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 32);
    CHECK(pFreeGpoW(gw), "FreeGPOListInternalW guest heap node");
    CHECK(!pFreeGpoW(g_bad_page) && GetLastError() == ERROR_NOACCESS, "FreeGPOListInternalW bad ptr");
}

#if defined(__i386__)
static __attribute__((noinline)) int check_stdcall_pop(void *fn, int nargs, uintptr_t a0, uintptr_t a1,
                                                       uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5)
{
    uintptr_t esp_before = 0, esp_after = 0;
    uintptr_t args[6] = { a0, a1, a2, a3, a4, a5 };
    __asm__ volatile(
        "movl %%esp, %0\n\t"
        "movl %3, %%ecx\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jz 2f\n\t"
        "1:\n\t"
        "decl %%ecx\n\t"
        "pushl (%4,%%ecx,4)\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jnz 1b\n\t"
        "2:\n\t"
        "call *%2\n\t"
        "movl %%esp, %1\n\t"
        "movl %0, %%esp\n\t"
        : "=&m"(esp_before), "=&m"(esp_after)
        : "r"(fn), "m"(nargs), "r"(args)
        : "eax", "ecx", "edx", "cc", "memory"
    );
    return (int)(esp_after - esp_before);
}

static void test_i386_stdcall_arity(void)
{
    printf("7. i386 stdcall ESP-pop arity verification\n");
    DWORD dummy = 0;
    BOOL b = FALSE;
    T_STM_STREAM stm;
    memset(&stm, 0, sizeof(stm));
    T_POLICY_REFRESH_INFO ri = { 0, 0 };
    static const GUID g = { 1, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
    void *outp = NULL;

    /* State */
    CHECK(check_stdcall_pop(get_kb("CloseState"), 1, 0, 0, 0, 0, 0, 0) == 0, "CloseState@4");
    CHECK(check_stdcall_pop(get_kb("OpenStateExplicit"), 2, 0, 0, 0, 0, 0, 0) == 0, "OpenStateExplicit@8");
    CHECK(check_stdcall_pop(get_kb("GetStateFolder"), 4, 0, 1, 0, (uintptr_t)&dummy, 0, 0) == 0, "GetStateFolder@16");
    CHECK(check_stdcall_pop(get_kb("WriteStateContainerValue"), 5, 0, 0, 4, 0, 0, 0) == 0, "WriteStateContainerValue@20");
    /* Bem */
    CHECK(check_stdcall_pop(get_kb("BemCreateReference"), 4, 0, 0, 0, (uintptr_t)&outp, 0, 0) == 0, "BemCreateReference@16");
    CHECK(check_stdcall_pop(get_kb("BemCreateContractFrom"), 5, 0, 0, 0, 0, (uintptr_t)&outp, 0) == 0, "BemCreateContractFrom@20");
    CHECK(check_stdcall_pop(get_kb("BemCopyReference"), 2, 0, (uintptr_t)&outp, 0, 0, 0, 0) == 0, "BemCopyReference@8");
    CHECK(check_stdcall_pop(get_kb("BemFreeReference"), 1, 0, 0, 0, 0, 0, 0) == 0, "BemFreeReference@4");
    CHECK(check_stdcall_pop(get_kb("BemFreeContract"), 1, 0, 0, 0, 0, 0, 0) == 0, "BemFreeContract@4");
    /* Stm */
    CHECK(check_stdcall_pop(get_kb("StmInitialize"), 5, (uintptr_t)&stm, 0, 0, 64, 1024, 0) == 0, "StmInitialize@20");
    CHECK(check_stdcall_pop(get_kb("StmReserve"), 3, (uintptr_t)&stm, 8, 4, 0, 0, 0) == 0, "StmReserve@12");
    CHECK(check_stdcall_pop(get_kb("StmWrite"), 3, (uintptr_t)&stm, (uintptr_t)&dummy, 4, 0, 0, 0) == 0, "StmWrite@12");
    CHECK(check_stdcall_pop(get_kb("StmAlignSize"), 1, (uintptr_t)&stm, 0, 0, 0, 0, 0) == 0, "StmAlignSize@4");
    CHECK(check_stdcall_pop(get_kb("StmReduceSize"), 2, (uintptr_t)&stm, 4, 0, 0, 0, 0) == 0, "StmReduceSize@8");
    CHECK(check_stdcall_pop(get_kb("StmCoalesceChunks"), 3, (uintptr_t)&stm, 0, 0, 0, 0, 0) == 0, "StmCoalesceChunks@12");
    CHECK(check_stdcall_pop(get_kb("StmAllocateFlat"), 2, (uintptr_t)&stm, 64, 0, 0, 0, 0) == 0, "StmAllocateFlat@8");
    CHECK(check_stdcall_pop(get_kb("StmDeinitialize"), 1, (uintptr_t)&stm, 0, 0, 0, 0, 0) == 0, "StmDeinitialize@4");
    /* Quirks */
    CHECK(check_stdcall_pop(get_kb("QuirkGetData"), 2, 1, (uintptr_t)&dummy, 0, 0, 0, 0) == 0, "QuirkGetData@8");
    CHECK(check_stdcall_pop(get_kb("QuirkGetData2"), 2, (uintptr_t)&dummy, (uintptr_t)&dummy, 0, 0, 0, 0) == 0, "QuirkGetData2@8");
    CHECK(check_stdcall_pop(get_kb("QuirkIsEnabled2"), 3, 1, 0, (uintptr_t)&b, 0, 0, 0) == 0, "QuirkIsEnabled2@12");
    CHECK(check_stdcall_pop(get_kb("QuirkIsEnabledForProcess"), 3, 0, 1, (uintptr_t)&b, 0, 0, 0) == 0, "QuirkIsEnabledForProcess@12");
    CHECK(check_stdcall_pop(get_kb("QuirkIsEnabledForPackage"), 4, (uintptr_t)L"Pkg", 1, 0, (uintptr_t)&b, 0, 0) == 0, "QuirkIsEnabledForPackage@16");
    CHECK(check_stdcall_pop(get_kb("QuirkIsEnabledForPackage2"), 6, 0, (uintptr_t)L"Pkg", 0, 1, 0, (uintptr_t)&b) == 0, "QuirkIsEnabledForPackage2@24");
    CHECK(check_stdcall_pop(get_kb("QuirkIsEnabledForPackage3"), 5, 0, (uintptr_t)L"Pkg", 1, 0, (uintptr_t)&b, 0) == 0, "QuirkIsEnabledForPackage3@20");
    CHECK(check_stdcall_pop(get_kb("QuirkIsEnabledForPackage4"), 5, 0, (uintptr_t)L"Pkg", 0, 0, (uintptr_t)&b, 0) == 0, "QuirkIsEnabledForPackage4@20");
    /* GP Internal */
    CHECK(check_stdcall_pop(get_kb("AreThereVisibleLogoffScriptsInternal"), 1, (uintptr_t)&b, 0, 0, 0, 0, 0) == 0, "AreThereVisibleLogoffScriptsInternal@4");
    CHECK(check_stdcall_pop(get_kb("ForceSyncFgPolicyInternal"), 1, 0, 0, 0, 0, 0, 0) == 0, "ForceSyncFgPolicyInternal@4");
    CHECK(check_stdcall_pop(get_kb("GenerateGPNotificationInternal"), 3, 1, 0, 0, 0, 0, 0) == 0, "GenerateGPNotificationInternal@12");
    CHECK(check_stdcall_pop(get_kb("GetAppliedGPOListInternalW"), 5, 0, 0, 0, (uintptr_t)&g, (uintptr_t)&outp, 0) == 0, "GetAppliedGPOListInternalW@20");
    CHECK(check_stdcall_pop(get_kb("GetGPOListInternalW"), 6, 0, 0, 0, 0, 1, (uintptr_t)&outp) == 0, "GetGPOListInternalW@24");
    CHECK(check_stdcall_pop(get_kb("GetNextFgPolicyRefreshInfoInternal"), 2, 0, (uintptr_t)&ri, 0, 0, 0, 0) == 0, "GetNextFgPolicyRefreshInfoInternal@8");
    CHECK(check_stdcall_pop(get_kb("HasPolicyForegroundProcessingCompletedInternal"), 5, 1, 0, 0, (uintptr_t)&b, (uintptr_t)&dummy, 0) == 0, "HasPolicyForegroundProcessingCompletedInternal@20");
    CHECK(check_stdcall_pop(get_kb("WaitForMachinePolicyForegroundProcessingInternal"), 0, 0, 0, 0, 0, 0, 0) == 0, "WaitForMachinePolicyForegroundProcessingInternal@0");
    CHECK(check_stdcall_pop(get_kb("WaitForUserPolicyForegroundProcessingInternal"), 0, 0, 0, 0, 0, 0, 0) == 0, "WaitForUserPolicyForegroundProcessingInternal@0");
}
#endif

int main(void)
{
    g_kb  = GetModuleHandleA("kernelbase.dll");
    g_k32 = GetModuleHandleA("kernel32.dll");
    g_bad_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(g_kb != NULL && g_k32 != NULL && g_bad_page != NULL && (uintptr_t)g_bad_page > 0xFFFF, "base modules + guard page loaded");
    if (!g_kb || !g_k32 || !g_bad_page) { if (g_bad_page) VirtualFree(g_bad_page, 0, MEM_RELEASE); return 1; }

    test_resolution_and_hygiene();
    test_state_repository();
    test_bem();
    test_stm();
    test_quirks();
    test_gp_internal();
#if defined(__i386__)
    test_i386_stdcall_arity();
#endif

    VirtualFree(g_bad_page, 0, MEM_RELEASE);

    if (fails) {
        printf("KERNELBASE_STATE_548 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("KERNELBASE_STATE_548 OK\n");
    return 0;
}
