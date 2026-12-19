/*
 * advapi32_etw_elf_537.c: Wave ADV-2 (Topic 537) unit tests covering all 82 new
 * advapi32-only exports on both x86_64 and i386.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s (gle=%lu)\n", __FILE__, __LINE__, #cond, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;

typedef struct _TT_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} TT_UNICODE_STRING;

typedef struct _TT_ANSI_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PSTR   Buffer;
} TT_ANSI_STRING;

static TT_UNICODE_STRING make_us(WCHAR *s)
{
    TT_UNICODE_STRING u;
    size_t n = wcslen(s);
    u.Length = (USHORT)(n * sizeof(WCHAR));
    u.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u.Buffer = s;
    return u;
}

static TT_ANSI_STRING make_as(char *s)
{
    TT_ANSI_STRING a;
    size_t n = strlen(s);
    a.Length = (USHORT)n;
    a.MaximumLength = (USHORT)(n + 1);
    a.Buffer = s;
    return a;
}

typedef struct _TT_OP_START {
    ULONG Version;
    ULONG OperationId;
    ULONG Flags;
} TT_OP_START;

typedef struct _TT_OP_END {
    ULONG Version;
    ULONG OperationId;
    ULONG Flags;
} TT_OP_END;

typedef struct _TT_EVENT_DESCRIPTOR {
    USHORT Id;
    UCHAR Version;
    UCHAR Channel;
    UCHAR Level;
    UCHAR Opcode;
    USHORT Task;
    ULONGLONG Keyword;
} TT_EVENT_DESCRIPTOR;

typedef struct _TT_EVENT_DATA_DESCRIPTOR {
    ULONGLONG Ptr;
    ULONG Size;
    ULONG Reserved;
} TT_EVENT_DATA_DESCRIPTOR;

typedef struct _TT_PERF_DATA_BLOCK {
    WCHAR Signature[4];
    DWORD LittleEndian;
    DWORD Version;
    DWORD Revision;
    DWORD TotalByteLength;
    DWORD HeaderLength;
    DWORD NumObjectTypes;
    LONG DefaultObject;
    SYSTEMTIME SystemTime;
    LARGE_INTEGER PerfTime;
    LARGE_INTEGER PerfFreq;
    LARGE_INTEGER PerfTime100nSec;
    DWORD SystemNameLength;
    DWORD SystemNameOffset;
} TT_PERF_DATA_BLOCK;

typedef struct _TT_EVENT_TRACE_HEADER {
    USHORT Size;
    USHORT FieldTypeFlags;
    ULONG Version;
    ULONG ThreadId;
    ULONG ProcessId;
    LARGE_INTEGER TimeStamp;
    GUID Guid;
    ULONGLONG ProcessorTime;
} TT_EVENT_TRACE_HEADER;

typedef struct _TT_EVENT_TRACE {
    TT_EVENT_TRACE_HEADER Header;
    ULONG InstanceId;
    ULONG ParentInstanceId;
    GUID ParentGuid;
    PVOID MofData;
    ULONG MofLength;
    ULONG ClientContext;
} TT_EVENT_TRACE;

typedef struct _TT_TRACE_LOGFILE_HEADER {
    ULONG BufferSize;
    ULONG Version;
    ULONG ProviderVersion;
    ULONG NumberOfProcessors;
    LARGE_INTEGER EndTime;
    ULONG TimerResolution;
    ULONG MaximumFileSize;
    ULONG LogFileMode;
    ULONG BuffersWritten;
    ULONG StartBuffers;
    ULONG PointerSize;
    ULONG EventsLost;
    ULONG CpuSpeedInMHz;
    LPWSTR LoggerName;
    LPWSTR LogFileName;
    TIME_ZONE_INFORMATION TimeZone;
    LARGE_INTEGER BootTime;
    LARGE_INTEGER PerfFreq;
    LARGE_INTEGER StartTime;
    ULONG ReservedFlags;
    ULONG BuffersLost;
} TT_TRACE_LOGFILE_HEADER;

typedef struct _TT_EVENT_TRACE_LOGFILEW {
    LPWSTR LogFileName;
    LPWSTR LoggerName;
    LONGLONG CurrentTime;
    ULONG BuffersRead;
    ULONG ProcessTraceMode;
    TT_EVENT_TRACE CurrentEvent;
    TT_TRACE_LOGFILE_HEADER LogfileHeader;
    PVOID BufferCallback;
    ULONG BufferSize;
    ULONG Filled;
    ULONG EventsLost;
    PVOID EventCallback;
    ULONG IsKernelTrace;
    PVOID Context;
} TT_EVENT_TRACE_LOGFILEW;

static void test_all_82_exports_present(HMODULE adv)
{
    static const char *const kExports[82] = {
        /* 1. Documented (3) */
        "OperationEnd", "OperationStart", "RegDeleteKeyTransactedA",
        /* 2. P1-6 ETW / PerfReg / WMI Trace (13) */
        "EventWriteEndScenario", "EventWriteStartScenario",
        "PerfRegCloseKey", "PerfRegEnumKey", "PerfRegEnumValue",
        "PerfRegQueryInfoKey", "PerfRegQueryValue", "PerfRegSetValue",
        "WmiCloseTraceWithCursor", "WmiGetFirstTraceOffset", "WmiGetTraceHeader",
        "WmiOpenTraceWithCursor", "WmiParseTraceEvent",
        /* 3. WMI Extra (9) */
        "WdmWmiServiceMain", "WmiConvertTimestamp", "WmiGetNextEvent",
        "WmiQueryAllDataMultipleA", "WmiQueryAllDataMultipleW",
        "WmiQuerySingleInstanceMultipleA", "WmiQuerySingleInstanceMultipleW",
        "WmiReceiveNotificationsA", "WmiReceiveNotificationsW",
        /* 4. EventLog RPC Client Elf* + NamedPipe User (23) */
        "ElfBackupEventLogFileA", "ElfBackupEventLogFileW", "ElfChangeNotify",
        "ElfClearEventLogFileA", "ElfClearEventLogFileW", "ElfCloseEventLog",
        "ElfDeregisterEventSource", "ElfDeregisterEventSourceW", "ElfFlushEventLog",
        "ElfNumberOfRecords", "ElfOldestRecord",
        "ElfOpenBackupEventLogA", "ElfOpenBackupEventLogW",
        "ElfOpenEventLogA", "ElfOpenEventLogW",
        "ElfReadEventLogA", "ElfReadEventLogW",
        "ElfRegisterEventSourceA", "ElfRegisterEventSourceW",
        "ElfReportEventA", "ElfReportEventAndSourceW", "ElfReportEventW",
        "NpGetUserName",
        /* 5. Registry Internals BaseReg* / RemoteReg* (21) */
        "BaseRegCloseKey", "BaseRegCreateKey", "BaseRegDeleteKeyEx",
        "BaseRegDeleteValue", "BaseRegFlushKey", "BaseRegGetVersion",
        "BaseRegLoadKey", "BaseRegOpenKey", "BaseRegRestoreKey",
        "BaseRegSaveKeyEx", "BaseRegSetKeySecurity", "BaseRegSetValue",
        "BaseRegUnLoadKey", "RegConnectRegistryExA", "RegConnectRegistryExW",
        "RegRemapPreDefKey", "RemoteRegEnumKeyWrapper", "RemoteRegEnumValueWrapper",
        "RemoteRegQueryInfoKeyWrapper", "RemoteRegQueryValueWrapper",
        "SafeBaseRegGetKeySecurity",
        /* 6. SCM / Idle Tasks / Misc Internal (13) */
        "ADVAPI32_1000", "CheckForHiberboot", "CreateProcessAsUserSecure",
        "EnumServiceGroupA", "EnumServiceGroupW", "I_ScGetCurrentGroupStateW",
        "I_ScSetServiceBit", "MIDL_user_free_Ext", "ProcessIdleTasks",
        "ProcessIdleTasksW", "RegisterIdleTask", "UnregisterIdleTask",
        "Wow64Win32ApiEntry",
    };

    for (int i = 0; i < 82; i++) {
        FARPROC p = GetProcAddress(adv, kExports[i]);
        if (!p) {
            fprintf(stderr, "FAIL: missing export advapi32!%s\n", kExports[i]);
            g_fail++;
        }
    }
}

static void test_family1_documented(HMODULE adv)
{
    typedef BOOL (WINAPI *OpStart_t)(TT_OP_START *);
    typedef BOOL (WINAPI *OpEnd_t)(TT_OP_END *);
    typedef LONG (WINAPI *RegDelTxA_t)(HKEY, LPCSTR, REGSAM, DWORD, HANDLE, PVOID);

    OpStart_t pStart = (OpStart_t)GetProcAddress(adv, "OperationStart");
    OpEnd_t   pEnd   = (OpEnd_t)GetProcAddress(adv, "OperationEnd");
    RegDelTxA_t pDel = (RegDelTxA_t)GetProcAddress(adv, "RegDeleteKeyTransactedA");
    CHECK(pStart && pEnd && pDel);

    /* Invalid calls */
    CHECK(!pStart(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!pEnd(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

    TT_OP_START st = { 99, 1, 0 };
    CHECK(!pStart(&st) && GetLastError() == ERROR_INVALID_PARAMETER);
    st.Version = 1; st.Flags = 0xFF;
    CHECK(!pStart(&st) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* Valid start/end */
    st.Version = 1; st.OperationId = 42; st.Flags = 1; /* OPERATION_START_TRACE_CURRENT_THREAD */
    CHECK(pStart(&st));
    TT_OP_END en = { 1, 42, 0 };
    CHECK(pEnd(&en));
    en.Flags = 1; /* OPERATION_END_DISCARD */
    CHECK(pEnd(&en));
    en.Flags = 2;
    CHECK(!pEnd(&en) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* RegDeleteKeyTransactedA */
    HKEY hk = NULL;
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Adv537TxKey", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS);
    RegCloseKey(hk);
    CHECK(pDel(HKEY_CURRENT_USER, "Software\\Adv537TxKey", 0, 1, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pDel(HKEY_CURRENT_USER, "Software\\Adv537TxKey", 0, 0, NULL, (PVOID)1) == ERROR_INVALID_PARAMETER);
    CHECK(pDel(HKEY_CURRENT_USER, "Software\\Adv537TxKey", 0, 0, NULL, NULL) == ERROR_SUCCESS);
    hk = NULL;
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Adv537TxKey", 0, KEY_READ, &hk) == ERROR_FILE_NOT_FOUND);
}

static void test_family2_etw_perf_cursor(HMODULE adv)
{
    /* ETW Scenario */
    typedef ULONG (WINAPI *EvReg_t)(const GUID *, PVOID, PVOID, ULONGLONG *);
    typedef ULONG (WINAPI *EvUnreg_t)(ULONGLONG);
    typedef ULONG (WINAPI *EvScen_t)(ULONGLONG, const TT_EVENT_DESCRIPTOR *, ULONG, TT_EVENT_DATA_DESCRIPTOR *);

    EvReg_t pReg = (EvReg_t)GetProcAddress(adv, "EventRegister");
    EvUnreg_t pUnreg = (EvUnreg_t)GetProcAddress(adv, "EventUnregister");
    EvScen_t pStartSc = (EvScen_t)GetProcAddress(adv, "EventWriteStartScenario");
    EvScen_t pEndSc   = (EvScen_t)GetProcAddress(adv, "EventWriteEndScenario");
    CHECK(pReg && pUnreg && pStartSc && pEndSc);

    GUID prov = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    ULONGLONG hProv = 0;
    CHECK(pReg(&prov, NULL, NULL, &hProv) == ERROR_SUCCESS && hProv != 0);

    TT_EVENT_DESCRIPTOR desc = { 1, 0, 0, 4, 1, 0, 1ULL };
    DWORD payload = 0x12345678;
    TT_EVENT_DATA_DESCRIPTOR dd = { (ULONGLONG)(uintptr_t)&payload, sizeof(payload), 0 };
    CHECK(pStartSc(hProv, &desc, 1, &dd) == ERROR_SUCCESS);
    CHECK(pEndSc(hProv, &desc, 0, NULL) == ERROR_SUCCESS);
    CHECK(pStartSc(hProv, NULL, 0, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pEndSc(hProv, &desc, 200, &dd) == ERROR_INVALID_PARAMETER);
    CHECK(pStartSc(0xDEADULL, &desc, 0, NULL) == ERROR_INVALID_HANDLE);
    CHECK(pUnreg(hProv) == ERROR_SUCCESS);

    /* PerfReg* */
    typedef LONG (WINAPI *PerfClose_t)(HKEY *);
    typedef LONG (WINAPI *PerfEnumKey_t)(HKEY, DWORD, TT_UNICODE_STRING *, LPDWORD, TT_UNICODE_STRING *, PFILETIME);
    typedef LONG (WINAPI *PerfEnumVal_t)(HKEY, DWORD, TT_UNICODE_STRING *, LPDWORD, LPDWORD, LPBYTE, LPDWORD, LPDWORD);
    typedef LONG (WINAPI *PerfQInfo_t)(HKEY, TT_UNICODE_STRING *, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, PFILETIME);
    typedef LONG (WINAPI *PerfQVal_t)(HKEY, TT_UNICODE_STRING *, LPDWORD, LPDWORD, LPBYTE, LPDWORD, LPDWORD);
    typedef LONG (WINAPI *PerfSVal_t)(HKEY, TT_UNICODE_STRING *, DWORD, DWORD, const BYTE *, DWORD);

    PerfClose_t   pPClose = (PerfClose_t)GetProcAddress(adv, "PerfRegCloseKey");
    PerfEnumKey_t pPEKey  = (PerfEnumKey_t)GetProcAddress(adv, "PerfRegEnumKey");
    PerfEnumVal_t pPEVal  = (PerfEnumVal_t)GetProcAddress(adv, "PerfRegEnumValue");
    PerfQInfo_t   pPQInfo = (PerfQInfo_t)GetProcAddress(adv, "PerfRegQueryInfoKey");
    PerfQVal_t    pPQVal  = (PerfQVal_t)GetProcAddress(adv, "PerfRegQueryValue");
    PerfSVal_t    pPSVal  = (PerfSVal_t)GetProcAddress(adv, "PerfRegSetValue");

    WCHAR nameBuf[64] = {0};
    TT_UNICODE_STRING usName = { 0, sizeof(nameBuf), nameBuf };
    CHECK(pPEKey(HKEY_PERFORMANCE_DATA, 0, &usName, NULL, NULL, NULL) == ERROR_NO_MORE_ITEMS);

    DWORD nSub = 99, nVal = 0, maxVn = 0, maxVd = 0;
    FILETIME ft = {0, 0};
    SetLastError(0x13579BDFu);
    CHECK(pPQInfo(HKEY_PERFORMANCE_DATA, NULL, NULL, &nSub, NULL, NULL, &nVal, &maxVn, &maxVd, NULL, &ft) == ERROR_SUCCESS);
    CHECK(GetLastError() == 0x13579BDFu); /* M3: LastError preserved */
    CHECK(nSub == 0 && nVal == 1 && maxVn == 6 && maxVd >= sizeof(TT_PERF_DATA_BLOCK)); /* M5: WCHAR units */

    maxVn = 0;
    CHECK(pPQInfo(HKEY_PERFORMANCE_TEXT, NULL, NULL, &nSub, NULL, NULL, &nVal, &maxVn, &maxVd, NULL, &ft) == ERROR_SUCCESS);
    CHECK(nVal == 2 && maxVn == 7); /* M5: WCHAR count for "Counter" */

    WCHAR globalStr[] = L"Global";
    TT_UNICODE_STRING usGlobal = make_us(globalStr);
    DWORD vtype = 0, cbData = 8, cbLen = 0;
    BYTE smallBuf[8] = {0};
    CHECK(pPQVal(HKEY_PERFORMANCE_DATA, &usGlobal, NULL, &vtype, smallBuf, NULL, &cbLen) == ERROR_INVALID_PARAMETER); /* Minor: lpData && !lpcbData */
    CHECK(pPQVal(HKEY_PERFORMANCE_DATA, &usGlobal, NULL, &vtype, smallBuf, &cbData, &cbLen) == ERROR_MORE_DATA);
    CHECK(cbData >= sizeof(TT_PERF_DATA_BLOCK));

    DWORD bufCap = cbData > 65536 ? cbData + 4096 : 65536;
    BYTE *perfBuf = (BYTE *)calloc(1, bufCap);
    CHECK(perfBuf != NULL);
    cbData = bufCap;
    SetLastError(0x13579BDFu);
    CHECK(pPQVal(HKEY_PERFORMANCE_DATA, &usGlobal, NULL, &vtype, perfBuf, &cbData, &cbLen) == ERROR_SUCCESS);
    CHECK(GetLastError() == 0x13579BDFu); /* M3: LastError preserved */
    CHECK(vtype == REG_BINARY && cbData == cbLen && cbData >= sizeof(TT_PERF_DATA_BLOCK));
    TT_PERF_DATA_BLOCK *pdb = (TT_PERF_DATA_BLOCK *)perfBuf;
    CHECK(pdb->Signature[0] == L'P' && pdb->Signature[1] == L'E' &&
          pdb->Signature[2] == L'R' && pdb->Signature[3] == L'F');
    CHECK(pdb->LittleEndian == 1 && pdb->Version == 1 && pdb->TotalByteLength == cbData);
    CHECK(pdb->SystemNameOffset == sizeof(TT_PERF_DATA_BLOCK) && pdb->SystemNameLength >= 4);

    /* HKEY_PERFORMANCE_TEXT Counter query: exact double-NUL REG_MULTI_SZ (not triple-NUL) */
    WCHAR cntStr[] = L"Counter";
    TT_UNICODE_STRING usCnt = make_us(cntStr);
    cbData = bufCap;
    CHECK(pPQVal(HKEY_PERFORMANCE_TEXT, &usCnt, NULL, &vtype, perfBuf, &cbData, &cbLen) == ERROR_SUCCESS);
    CHECK(vtype == REG_MULTI_SZ && cbData >= 6);
    {
        const WCHAR *ws = (const WCHAR *)perfBuf;
        size_t wn = cbData / sizeof(WCHAR);
        CHECK(wn >= 3 && ws[wn - 1] == 0 && ws[wn - 2] == 0 && ws[wn - 3] != 0);
    }

    /* PerfRegEnumValue */
    usName.Length = 0;
    cbData = bufCap;
    CHECK(pPEVal(HKEY_PERFORMANCE_DATA, 0, &usName, NULL, &vtype, perfBuf, &cbData, &cbLen) == ERROR_SUCCESS);
    CHECK(wcscmp(nameBuf, L"Global") == 0 && vtype == REG_BINARY);
    CHECK(pPEVal(HKEY_PERFORMANCE_DATA, 1, &usName, NULL, NULL, NULL, NULL, NULL) == ERROR_NO_MORE_ITEMS);

    /* PerfRegSetValue denied on HKEY_PERFORMANCE_DATA */
    CHECK(pPSVal(HKEY_PERFORMANCE_DATA, &usGlobal, 0, REG_BINARY, perfBuf, 8) == ERROR_ACCESS_DENIED);
    free(perfBuf);

    /* PerfRegCloseKey */
    HKEY hPerf = HKEY_PERFORMANCE_DATA;
    CHECK(pPClose(&hPerf) == ERROR_SUCCESS && hPerf == NULL);
    CHECK(pPClose((HKEY *)HKEY_PERFORMANCE_DATA) == ERROR_SUCCESS);
    CHECK(pPClose(NULL) == ERROR_INVALID_PARAMETER);

    /* WMI Trace Cursor lifecycle + synthetic ETL file parsing */
    typedef ULONGLONG (WINAPI *WmiOpenCur_t)(void *);
    typedef ULONG (WINAPI *WmiCloseCur_t)(ULONGLONG);
    typedef ULONG (WINAPI *WmiFirstOff_t)(ULONGLONG);
    typedef ULONG (WINAPI *WmiGetHdr_t)(ULONGLONG, ULONG, void *);
    typedef ULONG (WINAPI *WmiParseEv_t)(const void *, ULONG, ULONG, void *);
    typedef ULONG (WINAPI *WmiNextEv_t)(ULONGLONG, void *);

    WmiOpenCur_t  pOpenCur  = (WmiOpenCur_t)GetProcAddress(adv, "WmiOpenTraceWithCursor");
    WmiCloseCur_t pCloseCur = (WmiCloseCur_t)GetProcAddress(adv, "WmiCloseTraceWithCursor");
    WmiFirstOff_t pFirstOff = (WmiFirstOff_t)GetProcAddress(adv, "WmiGetFirstTraceOffset");
    WmiGetHdr_t   pGetHdr   = (WmiGetHdr_t)GetProcAddress(adv, "WmiGetTraceHeader");
    WmiParseEv_t  pParseEv  = (WmiParseEv_t)GetProcAddress(adv, "WmiParseTraceEvent");
    WmiNextEv_t   pNextEv   = (WmiNextEv_t)GetProcAddress(adv, "WmiGetNextEvent");

    CHECK(pOpenCur(NULL) == ~0ULL && GetLastError() == ERROR_INVALID_PARAMETER);

    /* Create synthetic ETL buffer file in temp dir: 0x48 header + 2 events */
    WCHAR tmpDir[MAX_PATH] = {0}, etlPath[MAX_PATH] = {0};
    CHECK(GetTempPathW(MAX_PATH, tmpDir) > 0);
    swprintf(etlPath, MAX_PATH, L"%sadv537_cursor_%lu.etl", tmpDir, (unsigned long)GetCurrentProcessId());

    BYTE etlBuf[256];
    memset(etlBuf, 0, sizeof(etlBuf));
    TT_EVENT_TRACE_HEADER h1;
    memset(&h1, 0, sizeof(h1));
    h1.Size = sizeof(TT_EVENT_TRACE_HEADER) + 8; /* 56 bytes */
    h1.ThreadId = 101;
    h1.ProcessId = 202;
    h1.TimeStamp.QuadPart = 1000000LL;
    memcpy(etlBuf + 0x48, &h1, sizeof(h1));
    memcpy(etlBuf + 0x48 + sizeof(h1), "PAYLOAD1", 8);

    TT_EVENT_TRACE_HEADER h2;
    memset(&h2, 0, sizeof(h2));
    h2.Size = sizeof(TT_EVENT_TRACE_HEADER) + 4; /* 52 bytes */
    h2.ThreadId = 303;
    h2.ProcessId = 404;
    h2.TimeStamp.QuadPart = 2000000LL;
    memcpy(etlBuf + 0x48 + 56, &h2, sizeof(h2));
    memcpy(etlBuf + 0x48 + 56 + sizeof(h2), "EV02", 4);

    HANDLE hf = CreateFileW(etlPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    DWORD wr = 0;
    CHECK(WriteFile(hf, etlBuf, 0x48 + 56 + 52, &wr, NULL) && wr == 0x48 + 56 + 52);
    CloseHandle(hf);

    TT_EVENT_TRACE_LOGFILEW lf;
    memset(&lf, 0, sizeof(lf));
    lf.LogFileName = etlPath;
    ULONGLONG hCur = pOpenCur(&lf);
    CHECK(hCur != 0 && hCur != ~0ULL);
    CHECK(lf.LogfileHeader.PointerSize == sizeof(void *));

    ULONG firstOff = pFirstOff(hCur);
    CHECK(firstOff == 0x48);
    CHECK(pFirstOff(0x9999ULL) == 0 && GetLastError() == ERROR_INVALID_HANDLE);

    TT_EVENT_TRACE_HEADER outHdr;
    memset(&outHdr, 0, sizeof(outHdr));
    CHECK(pGetHdr(hCur, firstOff, &outHdr) == ERROR_SUCCESS);
    CHECK(outHdr.ThreadId == 101 && outHdr.ProcessId == 202);
    CHECK(pGetHdr(hCur, firstOff, NULL) == ERROR_INVALID_PARAMETER);

    /* Direct buffer parse */
    TT_EVENT_TRACE parsed;
    memset(&parsed, 0, sizeof(parsed));
    CHECK(pParseEv(etlBuf, 0x48 + 56 + 52, firstOff, &parsed) == ERROR_SUCCESS);
    CHECK(parsed.Header.ThreadId == 101 && parsed.MofLength == 8 && memcmp(parsed.MofData, "PAYLOAD1", 8) == 0);
    CHECK(pParseEv(NULL, 64, 0, &parsed) == ERROR_INVALID_PARAMETER);

    /* Cursor iteration via WmiGetNextEvent + M1 guest heap pointer verification */
    TT_EVENT_TRACE ev1, ev2, ev3;
    memset(&ev1, 0, sizeof(ev1));
    memset(&ev2, 0, sizeof(ev2));
    CHECK(pNextEv(hCur, &ev1) == ERROR_SUCCESS && ev1.Header.ThreadId == 101 && ev1.MofLength == 8);
    CHECK(ev1.MofData != NULL && memcmp(ev1.MofData, "PAYLOAD1", 8) == 0);
    {
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        CHECK(VirtualQuery(ev1.MofData, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.State == MEM_COMMIT);
    }
    CHECK(pNextEv(hCur, &ev2) == ERROR_SUCCESS && ev2.Header.ThreadId == 303 && ev2.MofLength == 4);
    CHECK(pNextEv(hCur, &ev3) == ERROR_NO_MORE_ITEMS);

    CHECK(pCloseCur(hCur) == ERROR_SUCCESS);
    CHECK(pCloseCur(hCur) == ERROR_INVALID_HANDLE);
    DeleteFileW(etlPath);
}

static void WINAPI dummy_wmi_cb(void *wnode, ULONG_PTR ctx) { (void)wnode; (void)ctx; }

static void test_family3_wmi_extra(HMODULE adv)
{
    typedef void  (WINAPI *WdmMain_t)(DWORD, LPWSTR *);
    typedef ULONG (WINAPI *WmiConvTs_t)(const LONGLONG *, LONGLONG *);
    typedef ULONG (WINAPI *WmiOpenBlk_t)(GUID *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *WmiCloseBlk_t)(HANDLE);
    typedef ULONG (WINAPI *WmiQAllM_t)(HANDLE *, ULONG, ULONG *, void *);
    typedef ULONG (WINAPI *WmiQSingleMA_t)(HANDLE *, LPCSTR *, ULONG, ULONG *, void *);
    typedef ULONG (WINAPI *WmiQSingleMW_t)(HANDLE *, LPCWSTR *, ULONG, ULONG *, void *);
    typedef ULONG (WINAPI *WmiRecv_t)(ULONG, HANDLE *, void *, ULONG_PTR);

    WdmMain_t      pWdm     = (WdmMain_t)GetProcAddress(adv, "WdmWmiServiceMain");
    WmiConvTs_t    pConv    = (WmiConvTs_t)GetProcAddress(adv, "WmiConvertTimestamp");
    WmiOpenBlk_t   pOpen    = (WmiOpenBlk_t)GetProcAddress(adv, "WmiOpenBlock");
    WmiCloseBlk_t  pClose   = (WmiCloseBlk_t)GetProcAddress(adv, "WmiCloseBlock");
    WmiQAllM_t     pQAllA   = (WmiQAllM_t)GetProcAddress(adv, "WmiQueryAllDataMultipleA");
    WmiQAllM_t     pQAllW   = (WmiQAllM_t)GetProcAddress(adv, "WmiQueryAllDataMultipleW");
    WmiQSingleMA_t pQSngA   = (WmiQSingleMA_t)GetProcAddress(adv, "WmiQuerySingleInstanceMultipleA");
    WmiQSingleMW_t pQSngW   = (WmiQSingleMW_t)GetProcAddress(adv, "WmiQuerySingleInstanceMultipleW");
    WmiRecv_t      pRecvA   = (WmiRecv_t)GetProcAddress(adv, "WmiReceiveNotificationsA");
    WmiRecv_t      pRecvW   = (WmiRecv_t)GetProcAddress(adv, "WmiReceiveNotificationsW");

    pWdm(0, NULL);

    LONGLONG inTs = 10000000LL, outTs = 0;
    CHECK(pConv(&inTs, &outTs) == ERROR_SUCCESS && outTs > 0);
    LONGLONG ftIn = 133000000000000000LL;
    CHECK(pConv(&ftIn, &outTs) == ERROR_SUCCESS && outTs == ftIn);
    LONGLONG negTs = -1;
    CHECK(pConv(&negTs, &outTs) == ERROR_INVALID_PARAMETER);
    CHECK(pConv(NULL, &outTs) == ERROR_INVALID_PARAMETER);

    GUID g = { 0xAABBCCDD, 0x1122, 0x3344, { 9, 8, 7, 6, 5, 4, 3, 2 } };
    HANDLE hBlk = NULL;
    CHECK(pOpen(&g, 0x1 /* WMIGUID_QUERY */, &hBlk) == ERROR_SUCCESS && hBlk != NULL);

    ULONG bsz = 64;
    BYTE buf[64] = {0};
    HANDLE list[1] = { hBlk };
    HANDLE badList[1] = { (HANDLE)(uintptr_t)0x1234 };
    CHECK(pQAllA(list, 1, &bsz, buf) == 4201 /* ERROR_WMI_INSTANCE_NOT_FOUND */);
    CHECK(pQAllW(list, 1, &bsz, buf) == 4201);
    CHECK(pQAllA(badList, 1, &bsz, buf) == ERROR_INVALID_HANDLE);
    CHECK(pQAllW(NULL, 1, &bsz, buf) == ERROR_INVALID_PARAMETER);

    LPCSTR namesA[1] = { "Inst0" };
    LPCWSTR namesW[1] = { L"Inst0" };
    CHECK(pQSngA(list, namesA, 1, &bsz, buf) == 4201);
    CHECK(pQSngW(list, namesW, 1, &bsz, buf) == 4201);
    CHECK(pQSngA(badList, namesA, 1, &bsz, buf) == ERROR_INVALID_HANDLE);
    CHECK(pQSngW(list, NULL, 1, &bsz, buf) == ERROR_INVALID_PARAMETER);

    CHECK(pRecvA(1, list, (void *)dummy_wmi_cb, 0) == ERROR_SUCCESS);
    CHECK(pRecvW(1, list, (void *)dummy_wmi_cb, 0) == ERROR_SUCCESS);
    CHECK(pRecvA(1, badList, (void *)dummy_wmi_cb, 0) == ERROR_INVALID_HANDLE);
    CHECK(pRecvW(1, list, NULL, 0) == ERROR_INVALID_PARAMETER);

    CHECK(pClose(hBlk) == ERROR_SUCCESS);
}

static void test_family4_elf_and_np(HMODULE adv)
{
    typedef NTSTATUS (WINAPI *ElfOpenW_t)(const TT_UNICODE_STRING *, const TT_UNICODE_STRING *, HANDLE *);
    typedef NTSTATUS (WINAPI *ElfOpenA_t)(const TT_ANSI_STRING *, const TT_ANSI_STRING *, HANDLE *);
    typedef NTSTATUS (WINAPI *ElfClose_t)(HANDLE);
    typedef NTSTATUS (WINAPI *ElfCount_t)(HANDLE, ULONG *);
    typedef NTSTATUS (WINAPI *ElfNotify_t)(HANDLE, HANDLE);
    typedef NTSTATUS (WINAPI *ElfRead_t)(HANDLE, ULONG, ULONG, void *, ULONG, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *ElfRepW_t)(HANDLE, USHORT, USHORT, ULONG, void *, USHORT, ULONG, TT_UNICODE_STRING **, void *, USHORT, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *ElfRepA_t)(HANDLE, USHORT, USHORT, ULONG, void *, USHORT, ULONG, TT_ANSI_STRING **, void *, USHORT, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *ElfRepSrcW_t)(HANDLE, ULONG, const TT_UNICODE_STRING *, USHORT, USHORT, ULONG, void *, const TT_UNICODE_STRING *, USHORT, ULONG, TT_UNICODE_STRING **, void *, USHORT, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *ElfBakW_t)(HANDLE, const TT_UNICODE_STRING *);
    typedef NTSTATUS (WINAPI *ElfBakA_t)(HANDLE, const TT_ANSI_STRING *);
    typedef ULONG (WINAPI *NpGetUser_t)(HANDLE, LPWSTR, DWORD);

    ElfOpenW_t   pOpenW     = (ElfOpenW_t)GetProcAddress(adv, "ElfOpenEventLogW");
    ElfOpenA_t   pOpenA     = (ElfOpenA_t)GetProcAddress(adv, "ElfOpenEventLogA");
    ElfOpenW_t   pRegW      = (ElfOpenW_t)GetProcAddress(adv, "ElfRegisterEventSourceW");
    ElfOpenA_t   pRegA      = (ElfOpenA_t)GetProcAddress(adv, "ElfRegisterEventSourceA");
    ElfClose_t   pClose     = (ElfClose_t)GetProcAddress(adv, "ElfCloseEventLog");
    ElfClose_t   pDereg     = (ElfClose_t)GetProcAddress(adv, "ElfDeregisterEventSource");
    ElfClose_t   pDeregW    = (ElfClose_t)GetProcAddress(adv, "ElfDeregisterEventSourceW");
    ElfClose_t   pFlush     = (ElfClose_t)GetProcAddress(adv, "ElfFlushEventLog");
    ElfCount_t   pNumRec    = (ElfCount_t)GetProcAddress(adv, "ElfNumberOfRecords");
    ElfCount_t   pOldest    = (ElfCount_t)GetProcAddress(adv, "ElfOldestRecord");
    ElfNotify_t  pNotify    = (ElfNotify_t)GetProcAddress(adv, "ElfChangeNotify");
    ElfRead_t    pReadW     = (ElfRead_t)GetProcAddress(adv, "ElfReadEventLogW");
    ElfRead_t    pReadA     = (ElfRead_t)GetProcAddress(adv, "ElfReadEventLogA");
    ElfRepW_t    pRepW      = (ElfRepW_t)GetProcAddress(adv, "ElfReportEventW");
    ElfRepA_t    pRepA      = (ElfRepA_t)GetProcAddress(adv, "ElfReportEventA");
    ElfRepSrcW_t pRepSrcW   = (ElfRepSrcW_t)GetProcAddress(adv, "ElfReportEventAndSourceW");
    ElfBakW_t    pBackupW   = (ElfBakW_t)GetProcAddress(adv, "ElfBackupEventLogFileW");
    ElfBakA_t    pBackupA   = (ElfBakA_t)GetProcAddress(adv, "ElfBackupEventLogFileA");
    ElfOpenW_t   pOpenBakW  = (ElfOpenW_t)GetProcAddress(adv, "ElfOpenBackupEventLogW");
    ElfOpenA_t   pOpenBakA  = (ElfOpenA_t)GetProcAddress(adv, "ElfOpenBackupEventLogA");
    ElfBakW_t    pClearW    = (ElfBakW_t)GetProcAddress(adv, "ElfClearEventLogFileW");
    ElfBakA_t    pClearA    = (ElfBakA_t)GetProcAddress(adv, "ElfClearEventLogFileA");
    NpGetUser_t  pNpUser    = (NpGetUser_t)GetProcAddress(adv, "NpGetUserName");

    WCHAR logNameW[] = L"Adv537TestLog";
    char  logNameA[] = "Adv537TestLog";
    TT_UNICODE_STRING usLog = make_us(logNameW);
    TT_ANSI_STRING asLog = make_as(logNameA);

    HANDLE hLog = NULL, hSrcW = NULL, hSrcA = NULL;
    CHECK(pOpenW(NULL, &usLog, &hLog) == 0 && hLog != NULL);
    CHECK(pClearW(hLog, NULL) == 0);

    /* Register notify event */
    HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(hEv != NULL);
    CHECK(pNotify(hLog, hEv) == 0);

    CHECK(pRegW(NULL, &usLog, &hSrcW) == 0 && hSrcW != NULL);
    CHECK(pRegA(NULL, &asLog, &hSrcA) == 0 && hSrcA != NULL);

    WCHAR msg1W[] = L"WideEvent537";
    TT_UNICODE_STRING usMsg1 = make_us(msg1W);
    TT_UNICODE_STRING *strsW[1] = { &usMsg1 };
    ULONG recNum = 0, tw = 0;
    CHECK(pRepW(hSrcW, EVENTLOG_INFORMATION_TYPE, 1, 1001, NULL, 1, 4, strsW, (void *)"ABCD", 0, &recNum, &tw) == 0);
    CHECK(recNum > 0 && tw > 0);
    CHECK(WaitForSingleObject(hEv, 1000) == WAIT_OBJECT_0);

    char msg2A[] = "AnsiEvent537";
    TT_ANSI_STRING asMsg2 = make_as(msg2A);
    TT_ANSI_STRING *strsA[1] = { &asMsg2 };
    CHECK(pRepA(hSrcA, EVENTLOG_WARNING_TYPE, 2, 1002, NULL, 1, 0, strsA, NULL, 0, &recNum, &tw) == 0);

    WCHAR srcOverride[] = L"Adv537Override";
    TT_UNICODE_STRING usSrc = make_us(srcOverride);
    CHECK(pRepSrcW(hSrcW, 0, NULL, EVENTLOG_INFORMATION_TYPE, 3, 1003, NULL, &usSrc, 1, 0, strsW, NULL, 0, &recNum, &tw) == 0);

    ULONG count = 0, oldest = 0;
    CHECK(pFlush(hLog) == 0);
    CHECK(pNumRec(hLog, &count) == 0 && count >= 3);
    CHECK(pOldest(hLog, &oldest) == 0 && oldest >= 1);

    /* ReadEventLogW & ReadEventLogA */
    BYTE rbuf[4096];
    ULONG nread = 0, nneed = 0;
    CHECK(pReadW(hLog, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, rbuf, 8, &nread, &nneed) == (NTSTATUS)0xC0000023u);
    CHECK(nneed > 8);
    CHECK(pReadW(hLog, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, rbuf, sizeof(rbuf), &nread, &nneed) == 0 && nread > 0);

    HANDLE hLogA = NULL;
    CHECK(pOpenA(NULL, &asLog, &hLogA) == 0 && hLogA != NULL);
    CHECK(pReadA(hLogA, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, rbuf, sizeof(rbuf), &nread, &nneed) == 0 && nread > 0);

    /* Backup & OpenBackup (W and A) */
    WCHAR tmpDirW[MAX_PATH] = {0}, bakW[MAX_PATH] = {0};
    char  tmpDirA[MAX_PATH] = {0}, bakA[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpDirW);
    GetTempPathA(MAX_PATH, tmpDirA);
    swprintf(bakW, MAX_PATH, L"%sadv537_w_%lu.evt", tmpDirW, (unsigned long)GetCurrentProcessId());
    snprintf(bakA, MAX_PATH, "%sadv537_a_%lu.evt", tmpDirA, (unsigned long)GetCurrentProcessId());
    DeleteFileW(bakW);
    DeleteFileA(bakA);

    TT_UNICODE_STRING usBakW = make_us(bakW);
    TT_ANSI_STRING    asBakA = make_as(bakA);
    CHECK(pBackupW(hLog, &usBakW) == 0);
    CHECK(pBackupA(hLogA, &asBakA) == 0);

    HANDLE hBakW = NULL, hBakA = NULL;
    ULONG bakCnt = 0;
    CHECK(pOpenBakW(NULL, &usBakW, &hBakW) == 0 && hBakW != NULL);
    CHECK(pNumRec(hBakW, &bakCnt) == 0 && bakCnt >= 3);
    CHECK(pClose(hBakW) == 0);

    CHECK(pOpenBakA(NULL, &asBakA, &hBakA) == 0 && hBakA != NULL);
    CHECK(pNumRec(hBakA, &bakCnt) == 0 && bakCnt >= 3);
    CHECK(pClose(hBakA) == 0);

    CHECK(pClearA(hLogA, NULL) == 0);
    CHECK(pNumRec(hLog, &count) == 0 && count == 0);

    /* Error paths + M2 bad UserSid probing + M3 LastError preservation */
    SetLastError(0x13579BDFu);
    CHECK(pFlush((HANDLE)(uintptr_t)0xBADF00D) == (NTSTATUS)0xC0000008u);
    CHECK(GetLastError() == 0x13579BDFu);
    CHECK(pNumRec(hLog, NULL) == (NTSTATUS)0xC000000Du);
    CHECK(pOpenW(NULL, NULL, &hLog) == (NTSTATUS)0xC000000Du);
    CHECK(GetLastError() == 0x13579BDFu);

    /* M2: unmapped & invalid UserSid must fail cleanly without crashing (Elf* + ReportEventW/A) */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL);
    BYTE badSid[16] = { 2, 1, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0 }; /* invalid revision=2 */
    SetLastError(0x13579BDFu);
    CHECK(pRepW(hSrcW, EVENTLOG_INFORMATION_TYPE, 1, 1010, noacc, 0, 0, NULL, NULL, 0, NULL, NULL) == (NTSTATUS)0xC0000005u);
    CHECK(pRepA(hSrcA, EVENTLOG_INFORMATION_TYPE, 1, 1011, noacc, 0, 0, NULL, NULL, 0, NULL, NULL) == (NTSTATUS)0xC0000005u);
    CHECK(pRepW(hSrcW, EVENTLOG_INFORMATION_TYPE, 1, 1012, badSid, 0, 0, NULL, NULL, 0, NULL, NULL) == (NTSTATUS)0xC0000078u);
    CHECK(GetLastError() == 0x13579BDFu);
    CHECK(!ReportEventW(hSrcW, EVENTLOG_INFORMATION_TYPE, 1, 1013, noacc, 0, 0, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!ReportEventA(hSrcA, EVENTLOG_INFORMATION_TYPE, 1, 1014, badSid, 0, 0, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_SID);
    VirtualFree(noacc, 0, MEM_RELEASE);

    CHECK(pDereg(hSrcA) == 0);
    CHECK(pDeregW(hSrcW) == 0);
    CHECK(pClose(hLogA) == 0);
    CHECK(pClose(hLog) == 0);
    CloseHandle(hEv);
    DeleteFileW(bakW);
    DeleteFileA(bakA);

    /* NpGetUserName + M3 LastError preservation */
    WCHAR pipeName[128];
    swprintf(pipeName, 128, L"\\\\.\\pipe\\adv537_np_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hPipe = CreateNamedPipeW(pipeName, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 512, 512, 0, NULL);
    CHECK(hPipe != INVALID_HANDLE_VALUE);
    WCHAR userBuf[128] = {0};
    SetLastError(0x13579BDFu);
    CHECK(pNpUser(hPipe, userBuf, 128) == ERROR_SUCCESS && userBuf[0] != 0);
    CHECK(GetLastError() == 0x13579BDFu);
    CHECK(pNpUser(hPipe, userBuf, 1) == ERROR_INSUFFICIENT_BUFFER);
    CHECK(pNpUser(INVALID_HANDLE_VALUE, userBuf, 128) == ERROR_INVALID_HANDLE);
    CHECK(pNpUser(hPipe, NULL, 128) == ERROR_INVALID_PARAMETER);
    CHECK(GetLastError() == 0x13579BDFu);
    CloseHandle(hPipe);
}

static void test_family5_basereg_remotereg(HMODULE adv)
{
    typedef LONG (WINAPI *BRClose_t)(HKEY *);
    typedef LONG (WINAPI *BRCreate_t)(HKEY, const TT_UNICODE_STRING *, const TT_UNICODE_STRING *, DWORD, REGSAM, void *, HKEY *, LPDWORD);
    typedef LONG (WINAPI *BROpen_t)(HKEY, const TT_UNICODE_STRING *, DWORD, REGSAM, HKEY *);
    typedef LONG (WINAPI *BRDelKeyEx_t)(HKEY, const TT_UNICODE_STRING *, REGSAM, DWORD);
    typedef LONG (WINAPI *BRDelVal_t)(HKEY, const TT_UNICODE_STRING *);
    typedef LONG (WINAPI *BRFlush_t)(HKEY);
    typedef LONG (WINAPI *BRVer_t)(HKEY, LPDWORD);
    typedef LONG (WINAPI *BRSetVal_t)(HKEY, const TT_UNICODE_STRING *, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *BRSaveEx_t)(HKEY, const TT_UNICODE_STRING *, void *, DWORD);
    typedef LONG (WINAPI *BRRestore_t)(HKEY, const TT_UNICODE_STRING *, DWORD);
    typedef LONG (WINAPI *BRLoad_t)(HKEY, const TT_UNICODE_STRING *, const TT_UNICODE_STRING *);
    typedef LONG (WINAPI *BRUnload_t)(HKEY, const TT_UNICODE_STRING *);
    typedef LONG (WINAPI *BRSetSec_t)(HKEY, SECURITY_INFORMATION, const void *);
    typedef LONG (WINAPI *SafeGetSec_t)(HKEY, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, LPDWORD);
    typedef LONG (WINAPI *RegConnExA_t)(LPCSTR, HKEY, ULONG, PHKEY);
    typedef LONG (WINAPI *RegConnExW_t)(LPCWSTR, HKEY, ULONG, PHKEY);
    typedef LONG (WINAPI *RegRemap_t)(HKEY, HKEY);
    typedef LONG (WINAPI *RREnumKey_t)(HKEY, DWORD, TT_UNICODE_STRING *, TT_UNICODE_STRING *, PFILETIME);
    typedef LONG (WINAPI *RREnumVal_t)(HKEY, DWORD, TT_UNICODE_STRING *, LPDWORD, LPBYTE, LPDWORD, LPDWORD);
    typedef LONG (WINAPI *RRQInfo_t)(HKEY, TT_UNICODE_STRING *, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, PFILETIME);
    typedef LONG (WINAPI *RRQVal_t)(HKEY, TT_UNICODE_STRING *, LPDWORD, LPBYTE, LPDWORD, LPDWORD);

    BRClose_t    pClose    = (BRClose_t)GetProcAddress(adv, "BaseRegCloseKey");
    BRCreate_t   pCreate   = (BRCreate_t)GetProcAddress(adv, "BaseRegCreateKey");
    BROpen_t     pOpen     = (BROpen_t)GetProcAddress(adv, "BaseRegOpenKey");
    BRDelKeyEx_t pDelKey   = (BRDelKeyEx_t)GetProcAddress(adv, "BaseRegDeleteKeyEx");
    BRDelVal_t   pDelVal   = (BRDelVal_t)GetProcAddress(adv, "BaseRegDeleteValue");
    BRFlush_t    pFlush    = (BRFlush_t)GetProcAddress(adv, "BaseRegFlushKey");
    BRVer_t      pVer      = (BRVer_t)GetProcAddress(adv, "BaseRegGetVersion");
    BRSetVal_t   pSetVal   = (BRSetVal_t)GetProcAddress(adv, "BaseRegSetValue");
    BRSaveEx_t   pSaveEx   = (BRSaveEx_t)GetProcAddress(adv, "BaseRegSaveKeyEx");
    BRRestore_t  pRestore  = (BRRestore_t)GetProcAddress(adv, "BaseRegRestoreKey");
    BRLoad_t     pLoad     = (BRLoad_t)GetProcAddress(adv, "BaseRegLoadKey");
    BRUnload_t   pUnload   = (BRUnload_t)GetProcAddress(adv, "BaseRegUnLoadKey");
    BRSetSec_t   pSetSec   = (BRSetSec_t)GetProcAddress(adv, "BaseRegSetKeySecurity");
    SafeGetSec_t pGetSec   = (SafeGetSec_t)GetProcAddress(adv, "SafeBaseRegGetKeySecurity");
    RegConnExA_t pConnA    = (RegConnExA_t)GetProcAddress(adv, "RegConnectRegistryExA");
    RegConnExW_t pConnW    = (RegConnExW_t)GetProcAddress(adv, "RegConnectRegistryExW");
    RegRemap_t   pRemap    = (RegRemap_t)GetProcAddress(adv, "RegRemapPreDefKey");
    RREnumKey_t  pREnumKey = (RREnumKey_t)GetProcAddress(adv, "RemoteRegEnumKeyWrapper");
    RREnumVal_t  pREnumVal = (RREnumVal_t)GetProcAddress(adv, "RemoteRegEnumValueWrapper");
    RRQInfo_t    pRQInfo   = (RRQInfo_t)GetProcAddress(adv, "RemoteRegQueryInfoKeyWrapper");
    RRQVal_t     pRQVal    = (RRQVal_t)GetProcAddress(adv, "RemoteRegQueryValueWrapper");

    WCHAR rootSub[] = L"Software\\Adv537BaseReg";
    WCHAR childSub[] = L"ChildA";
    WCHAR valName[] = L"TestVal";
    TT_UNICODE_STRING usRoot = make_us(rootSub);
    TT_UNICODE_STRING usChild = make_us(childSub);
    TT_UNICODE_STRING usVal = make_us(valName);

    HKEY hRoot = NULL, hChild = NULL, hOpen = NULL;
    DWORD disp = 0;
    CHECK(pCreate(HKEY_CURRENT_USER, &usRoot, NULL, 0, KEY_ALL_ACCESS, NULL, &hRoot, &disp) == ERROR_SUCCESS && hRoot != NULL);
    CHECK(pCreate(hRoot, &usChild, NULL, 0, KEY_ALL_ACCESS, NULL, &hChild, &disp) == ERROR_SUCCESS && hChild != NULL);
    CHECK(pClose(&hChild) == ERROR_SUCCESS && hChild == NULL);

    DWORD ver = 0;
    CHECK(pVer(hRoot, &ver) == ERROR_SUCCESS && ver == 5);
    CHECK(pVer(hRoot, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pFlush(hRoot) == ERROR_SUCCESS);

    DWORD vdata = 0xCAFEBABEu;
    CHECK(pSetVal(hRoot, &usVal, REG_DWORD, (const BYTE *)&vdata, sizeof(vdata)) == ERROR_SUCCESS);

    /* RemoteRegQueryValueWrapper */
    DWORD outType = 0, outVal = 0, outCb = sizeof(outVal), outLen = 0;
    CHECK(pRQVal(hRoot, &usVal, &outType, (BYTE *)&outVal, &outCb, &outLen) == ERROR_SUCCESS);
    CHECK(outType == REG_DWORD && outVal == 0xCAFEBABEu && outCb == 4 && outLen == 4);

    /* RemoteRegQueryInfoKeyWrapper (including M5 empty-class with MaximumLength == 0) */
    DWORD nsub = 0, nval = 0;
    TT_UNICODE_STRING emptyCls = { 10, 0, NULL };
    CHECK(pRQInfo(hRoot, &emptyCls, &nsub, NULL, NULL, &nval, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
    CHECK(nsub == 1 && nval == 1 && emptyCls.Length == 0);

    /* M4: BaseRegCreateKey must reject invalid/unreadable RPC_SECURITY_DESCRIPTOR without creating key */
    {
        typedef struct { BYTE *lpSD; DWORD cbIn; DWORD cbOut; } TT_RPC_SD;
        typedef struct { DWORD nLength; TT_RPC_SD sd; BOOLEAN bInherit; } TT_RPC_SA;
        WCHAR badSdSub[] = L"BadSdShouldNotExist";
        TT_UNICODE_STRING usBadSd = make_us(badSdSub);
        HKEY hBad = NULL;
        TT_RPC_SA rsa;
        memset(&rsa, 0, sizeof(rsa));
        rsa.nLength = sizeof(rsa);
        rsa.sd.lpSD = NULL;
        rsa.sd.cbIn = 32;
        CHECK(pCreate(hRoot, &usBadSd, NULL, 0, KEY_ALL_ACCESS, &rsa, &hBad, NULL) == ERROR_INVALID_PARAMETER);
        BYTE shortSd[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
        rsa.sd.lpSD = shortSd;
        rsa.sd.cbIn = 8;
        CHECK(pCreate(hRoot, &usBadSd, NULL, 0, KEY_ALL_ACCESS, &rsa, &hBad, NULL) == ERROR_INVALID_SECURITY_DESCR);
        BYTE badRevSd[24];
        memset(badRevSd, 0, sizeof(badRevSd));
        badRevSd[0] = 2;
        rsa.sd.lpSD = badRevSd;
        rsa.sd.cbIn = sizeof(badRevSd);
        CHECK(pCreate(hRoot, &usBadSd, NULL, 0, KEY_ALL_ACCESS, &rsa, &hBad, NULL) == ERROR_INVALID_SECURITY_DESCR);
        CHECK(pOpen(hRoot, &usBadSd, 0, KEY_READ, &hBad) == ERROR_FILE_NOT_FOUND);
    }

    /* RemoteRegEnumKeyWrapper */
    WCHAR kbuf[64] = {0};
    TT_UNICODE_STRING usK = { 0, sizeof(kbuf), kbuf };
    CHECK(pREnumKey(hRoot, 0, &usK, NULL, NULL) == ERROR_SUCCESS && wcscmp(kbuf, L"ChildA") == 0);
    CHECK(pREnumKey(hRoot, 1, &usK, NULL, NULL) == ERROR_NO_MORE_ITEMS);

    /* RemoteRegEnumValueWrapper */
    WCHAR vbuf[64] = {0};
    TT_UNICODE_STRING usV = { 0, sizeof(vbuf), vbuf };
    outVal = 0; outCb = sizeof(outVal); outLen = 0;
    CHECK(pREnumVal(hRoot, 0, &usV, &outType, (BYTE *)&outVal, &outCb, &outLen) == ERROR_SUCCESS);
    CHECK(wcscmp(vbuf, L"TestVal") == 0 && outVal == 0xCAFEBABEu);
    CHECK(pREnumVal(hRoot, 1, &usV, NULL, NULL, NULL, NULL) == ERROR_NO_MORE_ITEMS);

    /* SafeBaseRegGetKeySecurity & BaseRegSetKeySecurity */
    DWORD sdCb = 0;
    CHECK(pGetSec(hRoot, OWNER_SECURITY_INFORMATION, NULL, &sdCb) == ERROR_INSUFFICIENT_BUFFER && sdCb >= 20);
    BYTE sdBuf[1024];
    CHECK(sdCb <= sizeof(sdBuf));
    CHECK(pGetSec(hRoot, OWNER_SECURITY_INFORMATION, sdBuf, &sdCb) == ERROR_SUCCESS);
    CHECK(pSetSec(hRoot, DACL_SECURITY_INFORMATION, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pGetSec(hRoot, OWNER_SECURITY_INFORMATION, NULL, NULL) == ERROR_INVALID_PARAMETER);

    /* BaseRegSaveKeyEx / Restore / Load / UnLoad error probing */
    CHECK(pSaveEx(hRoot, NULL, NULL, 1) == ERROR_INVALID_PARAMETER);
    CHECK(pRestore(hRoot, NULL, 0) == ERROR_INVALID_PARAMETER);
    CHECK(pLoad(HKEY_USERS, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pUnload(HKEY_USERS, NULL) == ERROR_INVALID_PARAMETER);

    /* BaseRegOpenKey / DeleteValue / DeleteKeyEx / CloseKey */
    CHECK(pOpen(HKEY_CURRENT_USER, &usRoot, 0, KEY_ALL_ACCESS, &hOpen) == ERROR_SUCCESS && hOpen != NULL);
    CHECK(pDelVal(hOpen, &usVal) == ERROR_SUCCESS);
    CHECK(pDelKey(hOpen, &usChild, 0, 0) == ERROR_SUCCESS);
    CHECK(pClose(&hOpen) == ERROR_SUCCESS && hOpen == NULL);
    CHECK(pClose(&hRoot) == ERROR_SUCCESS && hRoot == NULL);
    CHECK(pDelKey(HKEY_CURRENT_USER, &usRoot, 0, 0) == ERROR_SUCCESS);

    /* RegConnectRegistryExA/W & RegRemapPreDefKey */
    HKEY hConn = NULL;
    CHECK(pConnA(NULL, HKEY_CURRENT_USER, 0, &hConn) == ERROR_INVALID_HANDLE);
    CHECK(pConnW(NULL, HKEY_CURRENT_USER, 0, &hConn) == ERROR_INVALID_HANDLE);
    CHECK(pConnA(NULL, HKEY_LOCAL_MACHINE, 0, &hConn) == ERROR_SUCCESS && hConn == HKEY_LOCAL_MACHINE);
    CHECK(pConnW(NULL, HKEY_LOCAL_MACHINE, 0, &hConn) == ERROR_SUCCESS && hConn == HKEY_LOCAL_MACHINE);
    CHECK(pConnA(NULL, HKEY_LOCAL_MACHINE, 1, &hConn) == ERROR_INVALID_PARAMETER);
    CHECK(pConnW(L"\\\\nonexistent-host-537", HKEY_LOCAL_MACHINE, 0, &hConn) == ERROR_BAD_NETPATH);
    CHECK(pRemap((HANDLE)(uintptr_t)0x1234, NULL) == ERROR_INVALID_HANDLE);
}

static void test_family6_scm_idle_misc(HMODULE adv)
{
    typedef DWORD (WINAPI *Adv1000_t)(void);
    typedef DWORD (WINAPI *ChkHib_t)(BOOLEAN *, BOOLEAN);
    typedef BOOL  (WINAPI *CpauSec_t)(HANDLE, LPCWSTR, LPWSTR, void *, void *, BOOL, DWORD, void *, LPCWSTR, void *, void *);
    typedef BOOL  (WINAPI *EnumGrpA_t)(SC_HANDLE, DWORD, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD, LPDWORD, LPCSTR);
    typedef BOOL  (WINAPI *EnumGrpW_t)(SC_HANDLE, DWORD, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD, LPDWORD, LPCWSTR);
    typedef DWORD (WINAPI *GetGrpSt_t)(SC_HANDLE, LPWSTR, LPDWORD);
    typedef BOOL  (WINAPI *SetSvcBit_t)(HANDLE, DWORD, BOOL, BOOL, LPCWSTR);
    typedef void  (WINAPI *MidlFree_t)(void *);
    typedef DWORD (WINAPI *ProcIdle_t)(void);
    typedef void  (WINAPI *ProcIdleW_t)(HWND, HINSTANCE, LPWSTR, int);
    typedef DWORD (WINAPI *RegIdle_t)(DWORD, HANDLE *, HANDLE *, HANDLE *);
    typedef void  (WINAPI *UnregIdle_t)(HANDLE, HANDLE, HANDLE);
    typedef LONG  (WINAPI *Wow64Api_t)(DWORD, DWORD, DWORD);

    Adv1000_t   p1000     = (Adv1000_t)GetProcAddress(adv, "ADVAPI32_1000");
    ChkHib_t    pHib      = (ChkHib_t)GetProcAddress(adv, "CheckForHiberboot");
    CpauSec_t   pCpau     = (CpauSec_t)GetProcAddress(adv, "CreateProcessAsUserSecure");
    EnumGrpA_t  pEnumA    = (EnumGrpA_t)GetProcAddress(adv, "EnumServiceGroupA");
    EnumGrpW_t  pEnumW    = (EnumGrpW_t)GetProcAddress(adv, "EnumServiceGroupW");
    GetGrpSt_t  pGrpSt    = (GetGrpSt_t)GetProcAddress(adv, "I_ScGetCurrentGroupStateW");
    SetSvcBit_t pSetBit   = (SetSvcBit_t)GetProcAddress(adv, "I_ScSetServiceBit");
    MidlFree_t  pMidlFree = (MidlFree_t)GetProcAddress(adv, "MIDL_user_free_Ext");
    ProcIdle_t  pIdle     = (ProcIdle_t)GetProcAddress(adv, "ProcessIdleTasks");
    ProcIdleW_t pIdleW    = (ProcIdleW_t)GetProcAddress(adv, "ProcessIdleTasksW");
    RegIdle_t   pRegIdle  = (RegIdle_t)GetProcAddress(adv, "RegisterIdleTask");
    UnregIdle_t pUnregId  = (UnregIdle_t)GetProcAddress(adv, "UnregisterIdleTask");
    Wow64Api_t  pWow64    = (Wow64Api_t)GetProcAddress(adv, "Wow64Win32ApiEntry");

    CHECK(p1000() == ERROR_CALL_NOT_IMPLEMENTED);

    BOOLEAN hib = TRUE;
    CHECK(pHib(&hib, TRUE) == ERROR_SUCCESS && hib == FALSE);
    CHECK(pHib(NULL, FALSE) == ERROR_INVALID_PARAMETER);

    CHECK(!pCpau(NULL, NULL, NULL, NULL, NULL, FALSE, 0, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER);

    /* SCM EnumServiceGroupA/W + I_ScGetCurrentGroupStateW + I_ScSetServiceBit */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    CHECK(scm != NULL);
    BYTE sbuf[16384];
    DWORD need = 0, ret = 0, res = 0;
    CHECK(pEnumW(scm, SERVICE_WIN32 | SERVICE_DRIVER, SERVICE_STATE_ALL, sbuf, sizeof(sbuf), &need, &ret, &res, NULL));
    CHECK(ret > 0);
    res = 0; need = 0; ret = 0;
    CHECK(pEnumA(scm, SERVICE_WIN32 | SERVICE_DRIVER, SERVICE_STATE_ALL, sbuf, sizeof(sbuf), &need, &ret, &res, NULL));
    CHECK(ret > 0);
    /* Unknown group returns FALSE + ERROR_SERVICE_DOES_NOT_EXIST */
    CHECK(!pEnumW(scm, SERVICE_WIN32, SERVICE_STATE_ALL, sbuf, sizeof(sbuf), &need, &ret, NULL, L"NoSuchGroup537") &&
          GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
    CHECK(!pEnumA(scm, SERVICE_WIN32, SERVICE_STATE_ALL, sbuf, sizeof(sbuf), &need, &ret, NULL, "NoSuchGroup537") &&
          GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
    CHECK(!pEnumW(scm, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, NULL, &ret, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER);

    DWORD gstate = 99;
    SetLastError(0x13579BDFu);
    CHECK(pGrpSt(scm, NULL, &gstate) == ERROR_SUCCESS && (gstate == 0 || gstate == 1));
    CHECK(GetLastError() == 0x13579BDFu); /* M3: LastError preserved even after EnumServicesStatusExW ERROR_MORE_DATA */
    CHECK(pGrpSt(scm, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pGrpSt((SC_HANDLE)(uintptr_t)0xBAD, NULL, &gstate) != ERROR_SUCCESS);
    CHECK(GetLastError() == 0x13579BDFu);
    CloseServiceHandle(scm);

    /* I_ScSetServiceBit callable */
    (void)pSetBit(NULL, 0, FALSE, FALSE, NULL);

    /* MIDL_user_free_Ext */
    void *mem = HeapAlloc(GetProcessHeap(), 0, 64);
    CHECK(mem != NULL);
    pMidlFree(mem);
    pMidlFree(NULL);

    /* Idle tasks lifecycle + M3 LastError preservation */
    HANDLE hIt = NULL, hStart = NULL, hStop = NULL;
    SetLastError(0x13579BDFu);
    CHECK(pRegIdle(1, &hIt, &hStart, &hStop) == ERROR_SUCCESS && hIt && hStart && hStop);
    CHECK(GetLastError() == 0x13579BDFu);
    CHECK(WaitForSingleObject(hStart, 0) == WAIT_TIMEOUT);
    SetLastError(0x13579BDFu);
    CHECK(pIdle() == ERROR_SUCCESS);
    CHECK(GetLastError() == 0x13579BDFu);
    CHECK(WaitForSingleObject(hStart, 500) == WAIT_OBJECT_0);
    ResetEvent(hStart);
    CHECK(WaitForSingleObject(hStart, 0) == WAIT_TIMEOUT);
    SetLastError(0x13579BDFu);
    pIdleW(NULL, NULL, NULL, 0);
    CHECK(GetLastError() == 0x13579BDFu);
    CHECK(WaitForSingleObject(hStart, 500) == WAIT_OBJECT_0);
    SetLastError(0x13579BDFu);
    pUnregId(hIt, hStart, hStop);
    CHECK(GetLastError() == 0x13579BDFu);
    CHECK(pRegIdle(1, NULL, &hStart, &hStop) == ERROR_INVALID_PARAMETER);

    /* Wow64Win32ApiEntry */
    CHECK(pWow64(0, 0, 0) == ERROR_CALL_NOT_IMPLEMENTED);
    CHECK(pWow64(0, 0, 1) == ERROR_INVALID_PARAMETER);
}

int main(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL);
    if (adv) {
        test_all_82_exports_present(adv);
        test_family1_documented(adv);
        test_family2_etw_perf_cursor(adv);
        test_family3_wmi_extra(adv);
        test_family4_elf_and_np(adv);
        test_family5_basereg_remotereg(adv);
        test_family6_scm_idle_misc(adv);
    }
    if (g_fail == 0) {
        printf("ADVAPI32_ETW_ELF_537 OK\n");
        return 0;
    }
    fprintf(stderr, "ADVAPI32_ETW_ELF_537 FAILED (%d failures)\n", g_fail);
    return 1;
}
