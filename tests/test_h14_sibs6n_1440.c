/*
 * Regression tests for Hunt-14 SIB-P6-13 & SIB-P6-14 (NT/KBase/OLE32/MSI-DB/RPC/SetupAPI/Toolbar/Env):
 * Verifies full lifecycle (alloc, share/weak_ptr/refcount, mutate, revert, teardown) across all 12
 * hardened runtime files after replacing throwing make_shared/make_unique/shared_ptr(new(nothrow))
 * with truly non-throwing allocation under -fno-exceptions:
 *   1. src/msi_db.cpp            (MsiOpenDatabaseW, CREATE/INSERT/SELECT/WHERE/virtual tables/SumInfo/Commit)
 *   2. src/ntdll_syscalls_ext.cpp (NtAlpcCreatePort, NtAlpcConnectPort, NtAlpcSendWaitReceivePort, NtAlpcAcceptConnectPort)
 *   3. src/ntdll_rtl_range.cpp   (RtlCreate/Allocate/Free/Reset/DestroyMemoryBlockLookaside & MemoryZone)
 *   4. src/ntdll_obj.cpp         (NtOpenDirectoryObject + NtQueryDirectoryObject snapshot)
 *   5. src/kernelbase_state_ext.cpp (OpenStateExplicit, CreateStateContainer/Subcontainer, BemCreate/Copy/FreeReference)
 *   6. src/ole32_storage.cpp     (StgCreateDocfile transacted CreateStorage/Revert/Commit)
 *   7. src/ole32_propset.cpp     (IPropertySetStorage Create/WriteMultiple/ReadMultiple/Enum/reopen parse_section)
 *   8. src/rpcrt4_ext.cpp        (RpcSs/RpcSm allocator thread state & I_RpcRequest/Clear/DeleteMutex)
 *   9. src/rpc_rt.cpp            (RpcServerRegisterIfEx + RpcServerUnregisterIf)
 *  10. src/setupapi_inf.cpp      (SetupOpenInfFileW + SetupOpenAppendInfFileW + SetupOpenFileQueue + QueueCopy)
 *  11. src/toolbar.cpp           (TB_ADDBUTTONSW + TB_SETBUTTONINFOW + TB_GETBUTTONINFOW text allocations)
 *  12. src/process_env.cpp       (GetShortPathNameW + 8.3 short-name directory cache resolution)
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

typedef LONG NTSTATUS;

typedef struct _TT_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} TT_UNICODE_STRING;

typedef struct _TT_OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    TT_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} TT_OBJECT_ATTRIBUTES;

typedef struct _TT_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} TT_CLIENT_ID;

typedef struct _TT_PORT_MESSAGE {
    union {
        struct { USHORT DataLength; USHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { USHORT Type; USHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    TT_CLIENT_ID ClientId;
    ULONG MessageId;
    union {
        SIZE_T ClientViewSize;
        ULONG CallbackId;
    };
} TT_PORT_MESSAGE;

typedef struct _TT_ALPC_PORT_ATTRIBUTES {
    ULONG Flags;
    SECURITY_QUALITY_OF_SERVICE SecurityQos;
    SIZE_T MaxMessageLength;
    SIZE_T MemoryBandwidth;
    SIZE_T MaxPoolUsage;
    SIZE_T MaxSectionSize;
    SIZE_T MaxViewSize;
    SIZE_T MaxTotalSectionSize;
    ULONG DupObjectTypes;
    ULONG Reserved;
} TT_ALPC_PORT_ATTRIBUTES;

static void init_us(TT_UNICODE_STRING *us, const WCHAR *s)
{
    SIZE_T len = wcslen(s) * sizeof(WCHAR);
    us->Length = (USHORT)len;
    us->MaximumLength = (USHORT)(len + sizeof(WCHAR));
    us->Buffer = (PWSTR)s;
}

static void init_oa(TT_OBJECT_ATTRIBUTES *oa, TT_UNICODE_STRING *name)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->ObjectName = name;
}

static WCHAR g_tmp_dir[MAX_PATH];

static void make_tmp_dir(void)
{
    WCHAR base[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed");
    swprintf(g_tmp_dir, MAX_PATH, L"%stt_sibs6n_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_tmp_dir, NULL);
}

/* 1. src/msi_db.cpp */
static void test_msi_db(void)
{
    HMODULE h = LoadLibraryA("msi.dll");
    CHECK(h != NULL, "LoadLibrary(msi.dll) failed");
    if (!h) return;

    typedef UINT (WINAPI *pMsiOpenDatabaseW)(LPCWSTR, LPCWSTR, ULONG *);
    typedef UINT (WINAPI *pMsiDatabaseOpenViewW)(ULONG, LPCWSTR, ULONG *);
    typedef UINT (WINAPI *pMsiViewExecute)(ULONG, ULONG);
    typedef UINT (WINAPI *pMsiViewFetch)(ULONG, ULONG *);
    typedef UINT (WINAPI *pMsiViewModify)(ULONG, LONG, ULONG);
    typedef UINT (WINAPI *pMsiViewClose)(ULONG);
    typedef ULONG (WINAPI *pMsiCreateRecord)(UINT);
    typedef UINT (WINAPI *pMsiRecordSetStringW)(ULONG, UINT, LPCWSTR);
    typedef UINT (WINAPI *pMsiRecordSetInteger)(ULONG, UINT, INT);
    typedef UINT (WINAPI *pMsiRecordGetStringW)(ULONG, UINT, LPWSTR, DWORD *);
    typedef UINT (WINAPI *pMsiGetSummaryInformationW)(ULONG, LPCWSTR, UINT, ULONG *);
    typedef UINT (WINAPI *pMsiSummaryInfoSetPropertyW)(ULONG, UINT, UINT, INT, FILETIME *, LPCWSTR);
    typedef UINT (WINAPI *pMsiSummaryInfoPersist)(ULONG);
    typedef UINT (WINAPI *pMsiDatabaseCommit)(ULONG);
    typedef UINT (WINAPI *pMsiCloseHandle)(ULONG);

    pMsiOpenDatabaseW fOpen = (pMsiOpenDatabaseW)(void *)GetProcAddress(h, "MsiOpenDatabaseW");
    pMsiDatabaseOpenViewW fOpenView = (pMsiDatabaseOpenViewW)(void *)GetProcAddress(h, "MsiDatabaseOpenViewW");
    pMsiViewExecute fExec = (pMsiViewExecute)(void *)GetProcAddress(h, "MsiViewExecute");
    pMsiViewFetch fFetch = (pMsiViewFetch)(void *)GetProcAddress(h, "MsiViewFetch");
    pMsiViewModify fModify = (pMsiViewModify)(void *)GetProcAddress(h, "MsiViewModify");
    pMsiViewClose fVClose = (pMsiViewClose)(void *)GetProcAddress(h, "MsiViewClose");
    pMsiCreateRecord fCreateRec = (pMsiCreateRecord)(void *)GetProcAddress(h, "MsiCreateRecord");
    pMsiRecordSetStringW fSetStr = (pMsiRecordSetStringW)(void *)GetProcAddress(h, "MsiRecordSetStringW");
    pMsiRecordSetInteger fSetInt = (pMsiRecordSetInteger)(void *)GetProcAddress(h, "MsiRecordSetInteger");
    pMsiRecordGetStringW fGetStr = (pMsiRecordGetStringW)(void *)GetProcAddress(h, "MsiRecordGetStringW");
    pMsiGetSummaryInformationW fGetSum = (pMsiGetSummaryInformationW)(void *)GetProcAddress(h, "MsiGetSummaryInformationW");
    pMsiSummaryInfoSetPropertyW fSumSet = (pMsiSummaryInfoSetPropertyW)(void *)GetProcAddress(h, "MsiSummaryInfoSetPropertyW");
    pMsiSummaryInfoPersist fSumPersist = (pMsiSummaryInfoPersist)(void *)GetProcAddress(h, "MsiSummaryInfoPersist");
    pMsiDatabaseCommit fCommit = (pMsiDatabaseCommit)(void *)GetProcAddress(h, "MsiDatabaseCommit");
    pMsiCloseHandle fClose = (pMsiCloseHandle)(void *)GetProcAddress(h, "MsiCloseHandle");
    CHECK(fOpen && fOpenView && fExec && fFetch && fModify && fClose, "msi.dll exports missing");
    if (!fOpen || !fOpenView || !fExec || !fFetch || !fModify || !fClose) { FreeLibrary(h); return; }

    WCHAR dbpath[MAX_PATH];
    swprintf(dbpath, MAX_PATH, L"%s\\test.msi", g_tmp_dir);
    DeleteFileW(dbpath);

    ULONG db = 0, view = 0, rec = 0, si = 0;
    UINT r = fOpen(dbpath, (LPCWSTR)(ULONG_PTR)4 /* MSIDBOPEN_CREATEDIRECT */, &db);
    CHECK(r == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW CREATE failed: %u", r);
    if (r != ERROR_SUCCESS) { FreeLibrary(h); return; }

    /* CREATE TABLE + INSERT + SELECT with WHERE expression parser + MsiViewModify */
    r = fOpenView(db, L"CREATE TABLE `Items` (`Id` CHAR(32) NOT NULL, `Val` SHORT PRIMARY KEY `Id`)", &view);
    CHECK(r == ERROR_SUCCESS, "CREATE TABLE view failed: %u", r);
    if (r == ERROR_SUCCESS) {
        CHECK(fExec(view, 0) == ERROR_SUCCESS, "CREATE TABLE exec failed");
        fVClose(view); fClose(view); view = 0;
    }

    r = fOpenView(db, L"INSERT INTO `Items` (`Id`, `Val`) VALUES ('alpha', 10)", &view);
    CHECK(r == ERROR_SUCCESS, "INSERT view failed: %u", r);
    if (r == ERROR_SUCCESS) {
        CHECK(fExec(view, 0) == ERROR_SUCCESS, "INSERT exec failed");
        fVClose(view); fClose(view); view = 0;
    }

    /* MsiViewModify INSERT + SELECT WHERE with AND/OR/NOT expressions */
    r = fOpenView(db, L"SELECT `Id`, `Val` FROM `Items` WHERE `Val` >= 10 AND NOT `Id` IS NULL", &view);
    CHECK(r == ERROR_SUCCESS, "SELECT WHERE view failed: %u", r);
    if (r == ERROR_SUCCESS) {
        CHECK(fExec(view, 0) == ERROR_SUCCESS, "SELECT exec failed");
        ULONG mrec = fCreateRec(2);
        fSetStr(mrec, 1, L"beta");
        fSetInt(mrec, 2, 20);
        CHECK(fModify(view, 1 /* MSIMODIFY_INSERT */, mrec) == ERROR_SUCCESS, "MsiViewModify INSERT failed");
        fClose(mrec);
        CHECK(fFetch(view, &rec) == ERROR_SUCCESS && rec != 0, "SELECT fetch failed");
        if (rec) {
            WCHAR buf[64] = {0}; DWORD cch = 64;
            CHECK(fGetStr(rec, 1, buf, &cch) == ERROR_SUCCESS && wcscmp(buf, L"alpha") == 0, "row1 mismatch");
            fClose(rec); rec = 0;
        }
        fVClose(view); fClose(view); view = 0;
    }

    /* Virtual tables (_Tables, _Columns, _Streams) */
    const WCHAR *vtabs[3] = { L"SELECT `Name` FROM `_Tables`", L"SELECT `Table`, `Name` FROM `_Columns`", L"SELECT `Name` FROM `_Streams`" };
    for (int i = 0; i < 3; i++) {
        r = fOpenView(db, vtabs[i], &view);
        CHECK(r == ERROR_SUCCESS, "virtual table %d open failed: %u", i, r);
        if (r == ERROR_SUCCESS) {
            CHECK(fExec(view, 0) == ERROR_SUCCESS, "virtual table %d exec failed", i);
            while (fFetch(view, &rec) == ERROR_SUCCESS) { fClose(rec); rec = 0; }
            fVClose(view); fClose(view); view = 0;
        }
    }

    /* SummaryInfo + Commit */
    if (fGetSum && fSumSet && fSumPersist) {
        r = fGetSum(db, NULL, 4, &si);
        CHECK(r == ERROR_SUCCESS && si != 0, "MsiGetSummaryInformationW failed: %u", r);
        if (r == ERROR_SUCCESS) {
            CHECK(fSumSet(si, 2 /* PID_TITLE */, VT_LPSTR, 0, NULL, L"SibS6N") == ERROR_SUCCESS, "SumInfo set failed");
            CHECK(fSumPersist(si) == ERROR_SUCCESS, "SumInfo persist failed");
            fClose(si); si = 0;
        }
    }
    CHECK(fCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit failed");
    fClose(db); db = 0;

    /* Re-open READONLY to exercise Database::open suminfo + table load + stream */
    r = fOpen(dbpath, (LPCWSTR)(ULONG_PTR)0 /* MSIDBOPEN_READONLY */, &db);
    CHECK(r == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW READONLY reopen failed: %u", r);
    if (r == ERROR_SUCCESS) {
        r = fOpenView(db, L"SELECT `Id` FROM `Items` WHERE `Id` = 'beta'", &view);
        CHECK(r == ERROR_SUCCESS, "reopen SELECT failed: %u", r);
        if (r == ERROR_SUCCESS) {
            CHECK(fExec(view, 0) == ERROR_SUCCESS, "reopen exec failed");
            CHECK(fFetch(view, &rec) == ERROR_SUCCESS && rec != 0, "reopen fetch failed");
            if (rec) {
                WCHAR buf[64] = {0}; DWORD cch = 64;
                CHECK(fGetStr(rec, 1, buf, &cch) == ERROR_SUCCESS && wcscmp(buf, L"beta") == 0, "reopen row mismatch");
                fClose(rec);
            }
            fVClose(view); fClose(view);
        }
        fClose(db);
    }
    DeleteFileW(dbpath);
    FreeLibrary(h);
}

/* 2. src/ntdll_syscalls_ext.cpp (ALPC port create / connect / accept) */
typedef NTSTATUS (WINAPI *pNtAlpcCreatePort)(HANDLE *, TT_OBJECT_ATTRIBUTES *, TT_ALPC_PORT_ATTRIBUTES *);
typedef NTSTATUS (WINAPI *pNtAlpcConnectPort)(HANDLE *, TT_UNICODE_STRING *, TT_OBJECT_ATTRIBUTES *, TT_ALPC_PORT_ATTRIBUTES *,
                                              ULONG, PVOID, TT_PORT_MESSAGE *, SIZE_T *, PVOID, PVOID, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtAlpcSendWaitReceivePort)(HANDLE, ULONG, TT_PORT_MESSAGE *, PVOID, TT_PORT_MESSAGE *, SIZE_T *, PVOID, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtAlpcAcceptConnectPort)(HANDLE *, HANDLE, ULONG, TT_OBJECT_ATTRIBUTES *, TT_ALPC_PORT_ATTRIBUTES *,
                                                    PVOID, TT_PORT_MESSAGE *, PVOID, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtClose)(HANDLE);

struct AlpcClientArg {
    pNtAlpcConnectPort fConnect;
    pNtClose fClose;
    WCHAR port_name[96];
    NTSTATUS status;
};

static DWORD WINAPI alpc_client_thread(LPVOID param)
{
    struct AlpcClientArg *a = (struct AlpcClientArg *)param;
    TT_UNICODE_STRING us;
    init_us(&us, a->port_name);
    HANDLE cli = NULL;
    TT_PORT_MESSAGE msg;
    memset(&msg, 0, sizeof(msg));
    msg.u1.s1.TotalLength = sizeof(TT_PORT_MESSAGE);
    SIZE_T sz = sizeof(msg);
    LARGE_INTEGER to;
    to.QuadPart = -30000000LL; /* 3s relative */
    a->status = a->fConnect(&cli, &us, NULL, NULL, 0, NULL, &msg, &sz, NULL, NULL, &to);
    if (cli) a->fClose(cli);
    return 0;
}

static void test_ntdll_alpc_and_rtl_and_obj(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll.dll) failed");
    if (!nt) return;

    pNtAlpcCreatePort fCreate = (pNtAlpcCreatePort)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pNtAlpcConnectPort fConnect = (pNtAlpcConnectPort)(void *)GetProcAddress(nt, "NtAlpcConnectPort");
    pNtAlpcSendWaitReceivePort fSWR = (pNtAlpcSendWaitReceivePort)(void *)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    pNtAlpcAcceptConnectPort fAccept = (pNtAlpcAcceptConnectPort)(void *)GetProcAddress(nt, "NtAlpcAcceptConnectPort");
    pNtClose fClose = (pNtClose)(void *)GetProcAddress(nt, "NtClose");
    CHECK(fCreate && fConnect && fSWR && fAccept && fClose, "ALPC exports missing");
    if (fCreate && fConnect && fSWR && fAccept && fClose) {
        WCHAR pname[96];
        swprintf(pname, 96, L"\\RPC Control\\tt_sibs6n_alpc_%lu", (unsigned long)GetCurrentProcessId());
        TT_UNICODE_STRING us;
        TT_OBJECT_ATTRIBUTES oa;
        init_us(&us, pname);
        init_oa(&oa, &us);
        TT_ALPC_PORT_ATTRIBUTES pa;
        memset(&pa, 0, sizeof(pa));
        pa.MaxMessageLength = 256;

        HANDLE srv = NULL, dup = NULL;
        NTSTATUS st = fCreate(&srv, &oa, &pa);
        CHECK(st == 0 && srv != NULL, "NtAlpcCreatePort failed: 0x%08x", (unsigned)st);
        NTSTATUS st_dup = fCreate(&dup, &oa, &pa);
        CHECK(st_dup == (NTSTATUS)0xC0000035L, "duplicate ALPC port expected COLLISION, got 0x%08x", (unsigned)st_dup);

        if (srv) {
            struct AlpcClientArg arg;
            memset(&arg, 0, sizeof(arg));
            arg.fConnect = fConnect;
            arg.fClose = fClose;
            wcscpy(arg.port_name, pname);
            arg.status = (NTSTATUS)0xC0000001L;
            HANDLE th = CreateThread(NULL, 0, alpc_client_thread, &arg, 0, NULL);
            CHECK(th != NULL, "CreateThread for ALPC client failed");

            BYTE rbuf[256];
            memset(rbuf, 0, sizeof(rbuf));
            SIZE_T rlen = sizeof(rbuf);
            LARGE_INTEGER to;
            to.QuadPart = -30000000LL;
            st = fSWR(srv, 0, NULL, NULL, (TT_PORT_MESSAGE *)rbuf, &rlen, NULL, &to);
            CHECK(st == 0, "NtAlpcSendWaitReceivePort listen failed: 0x%08x", (unsigned)st);
            HANDLE comm = NULL;
            if (st == 0) {
                st = fAccept(&comm, srv, 0, NULL, &pa, NULL, (TT_PORT_MESSAGE *)rbuf, NULL, TRUE);
                CHECK(st == 0 && comm != NULL, "NtAlpcAcceptConnectPort failed: 0x%08x", (unsigned)st);
            }
            if (th) {
                WaitForSingleObject(th, 3000);
                CloseHandle(th);
            }
            if (comm) fClose(comm);
            CHECK(arg.status == 0, "ALPC client connect failed: 0x%08x", (unsigned)arg.status);
            fClose(srv);
        }
    }

    /* 3. src/ntdll_rtl_range.cpp */
    typedef NTSTATUS (WINAPI *pRtlCreateMla)(void **, ULONG, ULONG, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *pRtlAllocMla)(void *, ULONG, void **);
    typedef NTSTATUS (WINAPI *pRtlFreeMla)(void *, void *);
    typedef NTSTATUS (WINAPI *pRtlResetMla)(void *);
    typedef NTSTATUS (WINAPI *pRtlDestroyMla)(void *);
    typedef NTSTATUS (WINAPI *pRtlCreateZone)(void **, SIZE_T, ULONG);
    typedef NTSTATUS (WINAPI *pRtlAllocZone)(void *, SIZE_T, void **);
    typedef NTSTATUS (WINAPI *pRtlResetZone)(void *);
    typedef NTSTATUS (WINAPI *pRtlDestroyZone)(void *);

    pRtlCreateMla fCMla = (pRtlCreateMla)(void *)GetProcAddress(nt, "RtlCreateMemoryBlockLookaside");
    pRtlAllocMla fAMla = (pRtlAllocMla)(void *)GetProcAddress(nt, "RtlAllocateMemoryBlockLookaside");
    pRtlFreeMla fFMla = (pRtlFreeMla)(void *)GetProcAddress(nt, "RtlFreeMemoryBlockLookaside");
    pRtlResetMla fRMla = (pRtlResetMla)(void *)GetProcAddress(nt, "RtlResetMemoryBlockLookaside");
    pRtlDestroyMla fDMla = (pRtlDestroyMla)(void *)GetProcAddress(nt, "RtlDestroyMemoryBlockLookaside");
    CHECK(fCMla && fAMla && fFMla && fRMla && fDMla, "Rtl*MemoryBlockLookaside exports missing");
    if (fCMla && fAMla && fFMla && fRMla && fDMla) {
        void *mla = NULL, *blk = NULL;
        CHECK(fCMla(&mla, 0, 1024, 64, 128) == 0 && mla != NULL, "RtlCreateMemoryBlockLookaside failed");
        CHECK(fAMla(mla, 64, &blk) == 0 && blk != NULL, "RtlAllocateMemoryBlockLookaside failed");
        CHECK(fFMla(mla, blk) == 0, "RtlFreeMemoryBlockLookaside failed");
        CHECK(fRMla(mla) == 0, "RtlResetMemoryBlockLookaside failed");
        CHECK(fDMla(mla) == 0, "RtlDestroyMemoryBlockLookaside failed");
        CHECK(fDMla(mla) == (NTSTATUS)0xC000000DL, "double destroy MLA should fail INVALID_PARAMETER");
    }

    pRtlCreateZone fCZone = (pRtlCreateZone)(void *)GetProcAddress(nt, "RtlCreateMemoryZone");
    pRtlAllocZone fAZone = (pRtlAllocZone)(void *)GetProcAddress(nt, "RtlAllocateMemoryZone");
    pRtlResetZone fRZone = (pRtlResetZone)(void *)GetProcAddress(nt, "RtlResetMemoryZone");
    pRtlDestroyZone fDZone = (pRtlDestroyZone)(void *)GetProcAddress(nt, "RtlDestroyMemoryZone");
    CHECK(fCZone && fAZone && fRZone && fDZone, "Rtl*MemoryZone exports missing");
    if (fCZone && fAZone && fRZone && fDZone) {
        void *zone = NULL, *blk = NULL;
        CHECK(fCZone(&zone, 4096, 0) == 0 && zone != NULL, "RtlCreateMemoryZone failed");
        CHECK(fAZone(zone, 128, &blk) == 0 && blk != NULL, "RtlAllocateMemoryZone failed");
        CHECK(fRZone(zone) == 0, "RtlResetMemoryZone failed");
        CHECK(fDZone(zone) == 0, "RtlDestroyMemoryZone failed");
        CHECK(fDZone(zone) == (NTSTATUS)0xC000000DL, "double destroy Zone should fail INVALID_PARAMETER");
    }

    /* 4. src/ntdll_obj.cpp */
    typedef NTSTATUS (WINAPI *pNtOpenDirectoryObject)(HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
    typedef NTSTATUS (WINAPI *pNtQueryDirectoryObject)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
    pNtOpenDirectoryObject fOpenDir = (pNtOpenDirectoryObject)(void *)GetProcAddress(nt, "NtOpenDirectoryObject");
    pNtQueryDirectoryObject fQueryDir = (pNtQueryDirectoryObject)(void *)GetProcAddress(nt, "NtQueryDirectoryObject");
    CHECK(fOpenDir && fQueryDir && fClose, "Nt*DirectoryObject exports missing");
    if (fOpenDir && fQueryDir && fClose) {
        TT_UNICODE_STRING dus;
        TT_OBJECT_ATTRIBUTES doa;
        init_us(&dus, L"\\BaseNamedObjects");
        init_oa(&doa, &dus);
        HANDLE dh = NULL;
        NTSTATUS st = fOpenDir(&dh, 0x0001 /* DIRECTORY_QUERY */, &doa);
        CHECK(st == 0 && dh != NULL, "NtOpenDirectoryObject failed: 0x%08x", (unsigned)st);
        if (dh) {
            BYTE buf[1024];
            ULONG ctx = 0, retlen = 0;
            st = fQueryDir(dh, buf, sizeof(buf), TRUE, TRUE, &ctx, &retlen);
            CHECK(st == 0 || st == (NTSTATUS)0x8000001AL /* NO_MORE_ENTRIES */, "NtQueryDirectoryObject #1 failed: 0x%08x", (unsigned)st);
            st = fQueryDir(dh, buf, sizeof(buf), TRUE, FALSE, &ctx, &retlen);
            CHECK(st == 0 || st == (NTSTATUS)0x8000001AL, "NtQueryDirectoryObject #2 failed: 0x%08x", (unsigned)st);
            fClose(dh);
        }
    }
}

/* 5. src/kernelbase_state_ext.cpp */
static int g_bem_freed = 0;
static void WINAPI bem_free_cb(void *iface)
{
    (void)iface;
    g_bem_freed++;
}

static void test_kernelbase_state(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase.dll missing");
    if (!kb) return;

    typedef HANDLE (WINAPI *pOpenStateExplicit)(HANDLE, LPCWSTR);
    typedef BOOL (WINAPI *pCloseState)(HANDLE);
    typedef HANDLE (WINAPI *pCreateStateContainer)(HANDLE, DWORD, LPCWSTR, DWORD);
    typedef HANDLE (WINAPI *pCreateStateSubcontainer)(HANDLE, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *pCloseStateContainer)(HANDLE);
    typedef HRESULT (WINAPI *pBemCreateReference)(const GUID *, void *, void (WINAPI *)(void *), void **);
    typedef HRESULT (WINAPI *pBemCopyReference)(void *, void **);
    typedef void (WINAPI *pBemFreeReference)(void *);

    pOpenStateExplicit fOpen = (pOpenStateExplicit)(void *)GetProcAddress(kb, "OpenStateExplicit");
    pCloseState fClose = (pCloseState)(void *)GetProcAddress(kb, "CloseState");
    pCreateStateContainer fCreateCtr = (pCreateStateContainer)(void *)GetProcAddress(kb, "CreateStateContainer");
    pCreateStateSubcontainer fCreateSub = (pCreateStateSubcontainer)(void *)GetProcAddress(kb, "CreateStateSubcontainer");
    pCloseStateContainer fCloseCtr = (pCloseStateContainer)(void *)GetProcAddress(kb, "CloseStateContainer");
    pBemCreateReference fBemCreate = (pBemCreateReference)(void *)GetProcAddress(kb, "BemCreateReference");
    pBemCopyReference fBemCopy = (pBemCopyReference)(void *)GetProcAddress(kb, "BemCopyReference");
    pBemFreeReference fBemFree = (pBemFreeReference)(void *)GetProcAddress(kb, "BemFreeReference");

    CHECK(fOpen && fClose && fCreateCtr && fCreateSub && fCloseCtr, "State container exports missing");
    if (fOpen && fClose && fCreateCtr && fCreateSub && fCloseCtr) {
        HANDLE st = fOpen(NULL, L"TitaniaSibS6N_1234567890abc");
        CHECK(st != NULL, "OpenStateExplicit failed: %lu", (unsigned long)GetLastError());
        if (st) {
            HANDLE ctr = fCreateCtr(st, 1 /* LOCAL */, L"RootBox", 0 /* OPEN_ALWAYS */);
            CHECK(ctr != NULL, "CreateStateContainer failed: %lu", (unsigned long)GetLastError());
            if (ctr) {
                HANDLE sub = fCreateSub(ctr, L"Child\\Leaf", 0);
                CHECK(sub != NULL, "CreateStateSubcontainer failed: %lu", (unsigned long)GetLastError());
                if (sub) CHECK(fCloseCtr(sub), "CloseStateContainer(sub) failed");
                CHECK(fCloseCtr(ctr), "CloseStateContainer(ctr) failed");
            }
            CHECK(fClose(st), "CloseState failed");
        }
    }

    CHECK(fBemCreate && fBemCopy && fBemFree, "BEM exports missing");
    if (fBemCreate && fBemCopy && fBemFree) {
        static const GUID kBemId = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
        int dummy = 42;
        void *ref1 = NULL, *ref2 = NULL;
        g_bem_freed = 0;
        CHECK(fBemCreate(&kBemId, &dummy, bem_free_cb, &ref1) == S_OK && ref1 != NULL, "BemCreateReference failed");
        CHECK(fBemCopy(ref1, &ref2) == S_OK && ref2 != NULL, "BemCopyReference failed");
        fBemFree(ref1);
        CHECK(g_bem_freed == 0, "BemFreeReference freed early while copy alive");
        fBemFree(ref2);
        CHECK(g_bem_freed == 1, "BemFreeReference did not invoke free_cb on last drop (got %d)", g_bem_freed);
    }
}

/* 6 & 7. src/ole32_storage.cpp & src/ole32_propset.cpp */
static void test_ole32_storage_and_propset(void)
{
    WCHAR stgpath[MAX_PATH];
    swprintf(stgpath, MAX_PATH, L"%s\\test_stg.compound", g_tmp_dir);
    DeleteFileW(stgpath);

    IStorage *root = NULL;
    HRESULT hr = StgCreateDocfile(stgpath, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, 0, &root);
    CHECK(SUCCEEDED(hr) && root != NULL, "StgCreateDocfile failed: 0x%08x", (unsigned)hr);
    if (!root) return;

    /* Transacted child storage + Revert (exercises Storage::create Scope + Storage::Revert fresh Scope) */
    IStorage *sub = NULL;
    hr = IStorage_CreateStorage(root, L"SubTx", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, 0, 0, &sub);
    CHECK(SUCCEEDED(hr) && sub != NULL, "CreateStorage(SubTx) failed: 0x%08x", (unsigned)hr);
    if (sub) {
        IStream *stm = NULL;
        hr = IStorage_CreateStream(sub, L"TmpStream", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStream failed: 0x%08x", (unsigned)hr);
        if (stm) IStream_Release(stm);
        hr = IStorage_Revert(sub);
        CHECK(SUCCEEDED(hr), "IStorage::Revert failed: 0x%08x", (unsigned)hr);
        IStorage_Release(sub);
    }

    /* PropertySetStorage: Create + WriteMultiple + Enum + Commit + IPropertySetStorage::Enum + Reopen parse_section */
    IPropertySetStorage *pss = NULL;
    hr = IStorage_QueryInterface(root, &IID_IPropertySetStorage, (void **)&pss);
    CHECK(SUCCEEDED(hr) && pss != NULL, "QI(IPropertySetStorage) failed: 0x%08x", (unsigned)hr);
    if (pss) {
        IPropertyStorage *ps = NULL;
        hr = IPropertySetStorage_Create(pss, &FMTID_SummaryInformation, NULL, PROPSETFLAG_DEFAULT,
                                        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "IPropertySetStorage::Create failed: 0x%08x", (unsigned)hr);
        if (ps) {
            PROPSPEC spec;
            spec.ulKind = PRSPEC_PROPID;
            spec.propid = 2 /* PIDSI_TITLE */;
            PROPVARIANT val;
            PropVariantInit(&val);
            val.vt = VT_LPSTR;
            val.pszVal = (LPSTR)"HelloSibS6N";
            hr = IPropertyStorage_WriteMultiple(ps, 1, &spec, &val, 2);
            CHECK(SUCCEEDED(hr), "WriteMultiple failed: 0x%08x", (unsigned)hr);

            IEnumSTATPROPSTG *pen = NULL;
            hr = IPropertyStorage_Enum(ps, &pen);
            CHECK(SUCCEEDED(hr) && pen != NULL, "IPropertyStorage::Enum failed: 0x%08x", (unsigned)hr);
            if (pen) {
                STATPROPSTG sp;
                ULONG got = 0;
                memset(&sp, 0, sizeof(sp));
                hr = IEnumSTATPROPSTG_Next(pen, 1, &sp, &got);
                CHECK(hr == S_OK && got == 1 && sp.propid == 2, "IEnumSTATPROPSTG::Next mismatch");
                if (sp.lpwstrName) CoTaskMemFree(sp.lpwstrName);
                IEnumSTATPROPSTG_Release(pen);
            }
            CHECK(SUCCEEDED(IPropertyStorage_Commit(ps, STGC_DEFAULT)), "IPropertyStorage::Commit failed");
            IPropertyStorage_Release(ps);
        }

        IEnumSTATPROPSETSTG *psen = NULL;
        hr = IPropertySetStorage_Enum(pss, &psen);
        CHECK(SUCCEEDED(hr) && psen != NULL, "IPropertySetStorage::Enum failed: 0x%08x", (unsigned)hr);
        if (psen) {
            STATPROPSETSTG sps;
            ULONG got = 0;
            memset(&sps, 0, sizeof(sps));
            hr = IEnumSTATPROPSETSTG_Next(psen, 1, &sps, &got);
            CHECK(hr == S_OK && got == 1, "IEnumSTATPROPSETSTG::Next failed: hr=0x%08x got=%lu", (unsigned)hr, (unsigned long)got);
            IEnumSTATPROPSETSTG_Release(psen);
        }

        /* Reopen property storage to exercise parse_section OwnedPV allocation */
        IPropertyStorage *ps2 = NULL;
        hr = IPropertySetStorage_Open(pss, &FMTID_SummaryInformation, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps2);
        CHECK(SUCCEEDED(hr) && ps2 != NULL, "IPropertySetStorage::Open failed: 0x%08x", (unsigned)hr);
        if (ps2) {
            PROPSPEC spec;
            spec.ulKind = PRSPEC_PROPID;
            spec.propid = 2;
            PROPVARIANT outv;
            PropVariantInit(&outv);
            hr = IPropertyStorage_ReadMultiple(ps2, 1, &spec, &outv);
            CHECK(SUCCEEDED(hr) && outv.vt == VT_LPSTR && outv.pszVal && strcmp(outv.pszVal, "HelloSibS6N") == 0,
                  "ReadMultiple after reopen mismatch: hr=0x%08x vt=%u", (unsigned)hr, (unsigned)outv.vt);
            PropVariantClear(&outv);
            IPropertyStorage_Release(ps2);
        }
        IPropertySetStorage_Release(pss);
    }

    CHECK(SUCCEEDED(IStorage_Commit(root, STGC_DEFAULT)), "root IStorage::Commit failed");
    IStorage_Release(root);
    DeleteFileW(stgpath);
}

/* 8 & 9. src/rpcrt4_ext.cpp & src/rpc_rt.cpp */
typedef struct _TT_RPC_SYNTAX_ID {
    GUID SyntaxGUID;
    USHORT MajorVersion;
    USHORT MinorVersion;
} TT_RPC_SYNTAX_ID;

typedef struct _TT_RPC_SERVER_IF {
    UINT Length;
    TT_RPC_SYNTAX_ID InterfaceId;
    TT_RPC_SYNTAX_ID TransferSyntax;
    PVOID DispatchTable;
    UINT RpcProtseqEndpointCount;
    PVOID RpcProtseqEndpoint;
    PVOID DefaultManagerEpv;
    const void *InterpreterInfo;
    UINT Flags;
} TT_RPC_SERVER_IF;

static int g_custom_rpc_allocs = 0, g_custom_rpc_frees = 0;
static void *WINAPI custom_rpc_alloc(SIZE_T sz)
{
    g_custom_rpc_allocs++;
    return HeapAlloc(GetProcessHeap(), 0, sz ? sz : 1);
}
static void WINAPI custom_rpc_free(void *p)
{
    g_custom_rpc_frees++;
    if (p) HeapFree(GetProcessHeap(), 0, p);
}

static void test_rpc(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary(rpcrt4.dll) failed");
    if (!rpc) return;

    typedef void (WINAPI *pRpcSsEnable)(void);
    typedef void (WINAPI *pRpcSsDisable)(void);
    typedef void *(WINAPI *pRpcSsAlloc)(SIZE_T);
    typedef void (WINAPI *pRpcSsFree)(void *);
    typedef void *(WINAPI *pRpcSsGetTh)(void);
    typedef LONG (WINAPI *pRpcSmEnable)(void);
    typedef LONG (WINAPI *pRpcSmDisable)(void);
    typedef void *(WINAPI *pRpcSmAlloc)(SIZE_T, LONG *);
    typedef void *(WINAPI *pRpcSmGetTh)(LONG *);
    typedef LONG (WINAPI *pRpcSmSetAF)(void *(WINAPI *)(SIZE_T), void (WINAPI *)(void *));
    typedef LONG (WINAPI *pRpcSmSwapAF)(void *(WINAPI *)(SIZE_T), void (WINAPI *)(void *),
                                        void *(WINAPI **)(SIZE_T), void (WINAPI **)(void *));
    typedef void (WINAPI *pIRpcReqMu)(void **);
    typedef void (WINAPI *pIRpcClrMu)(void *);
    typedef void (WINAPI *pIRpcDelMu)(void *);
    typedef LONG (WINAPI *pRpcSrvRegIfEx)(const void *, const GUID *, void *, UINT, UINT, void *);
    typedef LONG (WINAPI *pRpcSrvUnregIf)(const void *, const GUID *, UINT);

    pRpcSsEnable fSsEn = (pRpcSsEnable)(void *)GetProcAddress(rpc, "RpcSsEnableAllocate");
    pRpcSsDisable fSsDis = (pRpcSsDisable)(void *)GetProcAddress(rpc, "RpcSsDisableAllocate");
    pRpcSsAlloc fSsAl = (pRpcSsAlloc)(void *)GetProcAddress(rpc, "RpcSsAllocate");
    pRpcSsFree fSsFr = (pRpcSsFree)(void *)GetProcAddress(rpc, "RpcSsFree");
    pRpcSsGetTh fSsTh = (pRpcSsGetTh)(void *)GetProcAddress(rpc, "RpcSsGetThreadHandle");
    pRpcSmEnable fSmEn = (pRpcSmEnable)(void *)GetProcAddress(rpc, "RpcSmEnableAllocate");
    pRpcSmDisable fSmDis = (pRpcSmDisable)(void *)GetProcAddress(rpc, "RpcSmDisableAllocate");
    pRpcSmAlloc fSmAl = (pRpcSmAlloc)(void *)GetProcAddress(rpc, "RpcSmAllocate");
    pRpcSmGetTh fSmTh = (pRpcSmGetTh)(void *)GetProcAddress(rpc, "RpcSmGetThreadHandle");
    pRpcSmSetAF fSmSetAF = (pRpcSmSetAF)(void *)GetProcAddress(rpc, "RpcSmSetClientAllocFree");
    pRpcSmSwapAF fSmSwapAF = (pRpcSmSwapAF)(void *)GetProcAddress(rpc, "RpcSmSwapClientAllocFree");
    pIRpcReqMu fReqMu = (pIRpcReqMu)(void *)GetProcAddress(rpc, "I_RpcRequestMutex");
    pIRpcClrMu fClrMu = (pIRpcClrMu)(void *)GetProcAddress(rpc, "I_RpcClearMutex");
    pIRpcDelMu fDelMu = (pIRpcDelMu)(void *)GetProcAddress(rpc, "I_RpcDeleteMutex");
    pRpcSrvRegIfEx fRegIf = (pRpcSrvRegIfEx)(void *)GetProcAddress(rpc, "RpcServerRegisterIfEx");
    pRpcSrvUnregIf fUnregIf = (pRpcSrvUnregIf)(void *)GetProcAddress(rpc, "RpcServerUnregisterIf");

    CHECK(fSsEn && fSsDis && fSsAl && fSsFr && fSsTh, "RpcSs exports missing");
    if (fSsEn && fSsDis && fSsAl && fSsFr && fSsTh) {
        fSsEn();
        CHECK(fSsTh() != NULL, "RpcSsGetThreadHandle returned NULL");
        void *p = fSsAl(64);
        CHECK(p != NULL, "RpcSsAllocate failed");
        if (p) { memset(p, 0x5A, 64); fSsFr(p); }
        fSsDis();
    }
    if (fSmEn && fSmDis && fSmAl && fSmTh) {
        LONG st = -1;
        CHECK(fSmEn() == 0, "RpcSmEnableAllocate failed");
        CHECK(fSmTh(&st) != NULL && st == 0, "RpcSmGetThreadHandle failed: %ld", (long)st);
        void *p = fSmAl(32, &st);
        CHECK(p != NULL && st == 0, "RpcSmAllocate failed: %ld", (long)st);
        if (fSmSetAF && fSmSwapAF) {
            g_custom_rpc_allocs = 0;
            g_custom_rpc_frees = 0;
            CHECK(fSmSetAF(custom_rpc_alloc, custom_rpc_free) == 0, "RpcSmSetClientAllocFree failed");
            void *cp = fSmAl(48, &st);
            CHECK(cp != NULL && st == 0 && g_custom_rpc_allocs == 1, "custom RpcSmAllocate failed");
            if (cp) fSsFr(cp);
            CHECK(g_custom_rpc_frees == 1, "custom RpcSsFree not invoked (got %d)", g_custom_rpc_frees);
            void *(WINAPI *old_a)(SIZE_T) = NULL;
            void (WINAPI *old_f)(void *) = NULL;
            CHECK(fSmSwapAF(NULL, NULL, &old_a, &old_f) == 0, "RpcSmSwapClientAllocFree failed");
            CHECK(old_a == custom_rpc_alloc && old_f == custom_rpc_free, "RpcSmSwapClientAllocFree old pointers mismatch");
        }
        CHECK(fSmDis() == 0, "RpcSmDisableAllocate failed");
    }
    CHECK(fReqMu && fClrMu && fDelMu, "I_Rpc*Mutex exports missing");
    if (fReqMu && fClrMu && fDelMu) {
        void *mu = NULL;
        fReqMu(&mu);
        CHECK(mu != NULL, "I_RpcRequestMutex did not initialize mutex");
        if (mu) { fClrMu(mu); fDelMu(mu); }
    }
    CHECK(fRegIf && fUnregIf, "RpcServerRegisterIfEx/UnregisterIf missing");
    if (fRegIf && fUnregIf) {
        TT_RPC_SERVER_IF iface;
        memset(&iface, 0, sizeof(iface));
        iface.Length = sizeof(iface);
        iface.InterfaceId.SyntaxGUID.Data1 = 0x51B56E01u;
        iface.InterfaceId.MajorVersion = 1;
        LONG r = fRegIf(&iface, NULL, NULL, 0, 1234, NULL);
        CHECK(r == 0, "RpcServerRegisterIfEx failed: %ld", (long)r);
        r = fUnregIf(&iface, NULL, 1);
        CHECK(r == 0, "RpcServerUnregisterIf failed: %ld", (long)r);
    }
    FreeLibrary(rpc);
}

/* 10. src/setupapi_inf.cpp */
static void test_setupapi_inf(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "LoadLibrary(setupapi.dll) failed");
    if (!sa) return;

    typedef HANDLE (WINAPI *pOpenInfW)(LPCWSTR, LPCWSTR, DWORD, UINT *);
    typedef BOOL (WINAPI *pAppendInfW)(LPCWSTR, HANDLE, UINT *);
    typedef BOOL (WINAPI *pGetInfInfoW)(LPCVOID, DWORD, PVOID, DWORD, PDWORD);
    typedef void (WINAPI *pCloseInf)(HANDLE);
    typedef HANDLE (WINAPI *pOpenQueue)(void);
    typedef BOOL (WINAPI *pQueueCopyW)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *pCloseQueue)(HANDLE);

    pOpenInfW fOpenInf = (pOpenInfW)(void *)GetProcAddress(sa, "SetupOpenInfFileW");
    pAppendInfW fAppendInf = (pAppendInfW)(void *)GetProcAddress(sa, "SetupOpenAppendInfFileW");
    pGetInfInfoW fInfInfo = (pGetInfInfoW)(void *)GetProcAddress(sa, "SetupGetInfInformationW");
    pCloseInf fCloseInf = (pCloseInf)(void *)GetProcAddress(sa, "SetupCloseInfFile");
    pOpenQueue fOpenQ = (pOpenQueue)(void *)GetProcAddress(sa, "SetupOpenFileQueue");
    pQueueCopyW fQCopy = (pQueueCopyW)(void *)GetProcAddress(sa, "SetupQueueCopyW");
    pCloseQueue fCloseQ = (pCloseQueue)(void *)GetProcAddress(sa, "SetupCloseFileQueue");
    CHECK(fOpenInf && fAppendInf && fInfInfo && fCloseInf && fOpenQ && fQCopy && fCloseQ, "setupapi exports missing");

    WCHAR inf1[MAX_PATH], inf2[MAX_PATH];
    swprintf(inf1, MAX_PATH, L"%s\\a.inf", g_tmp_dir);
    swprintf(inf2, MAX_PATH, L"%s\\b.inf", g_tmp_dir);
    const char *body1 = "[Version]\r\nSignature=\"$Windows NT$\"\r\n[SecA]\r\nKeyA=ValA\r\n";
    const char *body2 = "[Version]\r\nSignature=\"$Windows NT$\"\r\n[SecB]\r\nKeyB=ValB\r\n";
    HANDLE f = CreateFileW(inf1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(f, body1, (DWORD)strlen(body1), &w, NULL); CloseHandle(f); }
    f = CreateFileW(inf2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(f, body2, (DWORD)strlen(body2), &w, NULL); CloseHandle(f); }

    if (fOpenInf && fAppendInf && fInfInfo && fCloseInf) {
        UINT err_line = 0;
        HANDLE hinf = fOpenInf(inf1, NULL, 2 /* INF_STYLE_WIN4 */, &err_line);
        CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW failed: %lu (line %u)", (unsigned long)GetLastError(), err_line);
        if (hinf != INVALID_HANDLE_VALUE) {
            CHECK(fAppendInf(inf2, hinf, &err_line), "SetupOpenAppendInfFileW failed: %lu", (unsigned long)GetLastError());
            DWORD req = 0;
            CHECK(fInfInfo(hinf, 1 /* INFINFO_INF_SPEC_IS_HINF */, NULL, 0, &req) && req > 0, "SetupGetInfInformationW failed");
            fCloseInf(hinf);
        }
    }
    if (fOpenQ && fQCopy && fCloseQ) {
        HANDLE q = fOpenQ();
        CHECK(q != INVALID_HANDLE_VALUE, "SetupOpenFileQueue failed: %lu", (unsigned long)GetLastError());
        if (q != INVALID_HANDLE_VALUE) {
            CHECK(fQCopy(q, g_tmp_dir, L"", L"a.inf", L"Disk1", L"tag1", g_tmp_dir, L"c.inf", 0), "SetupQueueCopyW failed");
            CHECK(fCloseQ(q), "SetupCloseFileQueue failed");
        }
    }
    DeleteFileW(inf1);
    DeleteFileW(inf2);
    FreeLibrary(sa);
}

/* 11. src/toolbar.cpp */
static void test_toolbar(void)
{
    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_BAR_CLASSES;
    InitCommonControlsEx(&icc);

    HWND tb = CreateWindowExW(0, TOOLBARCLASSNAMEW, L"", WS_POPUP, 0, 0, 200, 32, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(tb != NULL, "CreateWindowExW(ToolbarWindow32) failed: %lu", (unsigned long)GetLastError());
    if (!tb) return;

    SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    TBBUTTON btns[2];
    memset(btns, 0, sizeof(btns));
    btns[0].idCommand = 101;
    btns[0].fsState = TBSTATE_ENABLED;
    btns[0].fsStyle = BTNS_BUTTON;
    btns[0].iString = (INT_PTR)L"FirstBtn";
    btns[1].idCommand = 102;
    btns[1].fsState = TBSTATE_ENABLED;
    btns[1].fsStyle = BTNS_BUTTON;
    btns[1].iString = (INT_PTR)L"SecondBtn";
    CHECK(SendMessageW(tb, TB_ADDBUTTONSW, 2, (LPARAM)btns) != 0, "TB_ADDBUTTONSW failed");

    TBBUTTONINFOW bi;
    memset(&bi, 0, sizeof(bi));
    bi.cbSize = sizeof(bi);
    bi.dwMask = TBIF_TEXT;
    bi.pszText = (LPWSTR)L"UpdatedBtn";
    CHECK(SendMessageW(tb, TB_SETBUTTONINFOW, 101, (LPARAM)&bi) != 0, "TB_SETBUTTONINFOW failed");

    WCHAR got[64] = {0};
    memset(&bi, 0, sizeof(bi));
    bi.cbSize = sizeof(bi);
    bi.dwMask = TBIF_TEXT;
    bi.pszText = got;
    bi.cchText = 64;
    CHECK(SendMessageW(tb, TB_GETBUTTONINFOW, 101, (LPARAM)&bi) >= 0 && wcscmp(got, L"UpdatedBtn") == 0,
          "TB_GETBUTTONINFOW mismatch");

    /* Combined TBIF_COMMAND | TBIF_TEXT update */
    memset(&bi, 0, sizeof(bi));
    bi.cbSize = sizeof(bi);
    bi.dwMask = TBIF_COMMAND | TBIF_TEXT;
    bi.idCommand = 201;
    bi.pszText = (LPWSTR)L"RenamedBtn";
    CHECK(SendMessageW(tb, TB_SETBUTTONINFOW, 101, (LPARAM)&bi) != 0, "combined TBIF_COMMAND|TBIF_TEXT failed");
    memset(got, 0, sizeof(got));
    memset(&bi, 0, sizeof(bi));
    bi.cbSize = sizeof(bi);
    bi.dwMask = TBIF_TEXT;
    bi.pszText = got;
    bi.cchText = 64;
    CHECK(SendMessageW(tb, TB_GETBUTTONINFOW, 201, (LPARAM)&bi) >= 0 && wcscmp(got, L"RenamedBtn") == 0,
          "combined TBIF_COMMAND|TBIF_TEXT get mismatch");
    DestroyWindow(tb);
}

/* 12. src/process_env.cpp (8.3 short-name directory cache) */
static void test_process_env_short_names(void)
{
    WCHAR longp[MAX_PATH], shortp[MAX_PATH];
    swprintf(longp, MAX_PATH, L"%s\\LongFileNameForSibS6NShortCache.txt", g_tmp_dir);
    HANDLE f = CreateFileW(longp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW(long name) failed");
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);

    DWORD n = GetShortPathNameW(longp, shortp, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetShortPathNameW failed: %lu", (unsigned long)GetLastError());
    if (n > 0 && n < MAX_PATH) {
        DWORD attrs = GetFileAttributesW(shortp);
        CHECK(attrs != INVALID_FILE_ATTRIBUTES, "GetFileAttributesW(short path) failed: %lu", (unsigned long)GetLastError());
    }
    DeleteFileW(longp);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08x", (unsigned)hr);

    make_tmp_dir();
    test_msi_db();
    test_ntdll_alpc_and_rtl_and_obj();
    test_kernelbase_state();
    test_ole32_storage_and_propset();
    test_rpc();
    test_setupapi_inf();
    test_toolbar();
    test_process_env_short_names();
    RemoveDirectoryW(g_tmp_dir);

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H14_SIBS6N_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H14_SIBS6N_1440 OK (%d checks)\n", g_checks);
    return 0;
}
