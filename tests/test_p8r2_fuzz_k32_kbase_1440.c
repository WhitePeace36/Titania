/*
 * Phase 8 Pass 2 Suite 2 (p8r2): 3-Stage Win11 26100 vs Titania Differential Fuzzer
 * Kernel32 / KernelBase / NLS / PathCch / Profile / Comm / Version / Perflib / AppModel
 * (30 target src/ files from scans/fuzzer-coverage-plan.md section 1C P2-2).
 *
 * Pools:
 *   kbase_app - AppModel / PackageId (PackageIdFromFullName, PackageFullNameFromId,
 *               PackageFamilyNameFromId, ParseApplicationUserModelId,
 *               FormatApplicationUserModelId, GetCurrentPackage*, OpenPackageInfoByFullName),
 *               kernelbase_state_ext (OpenState / CloseState), kernelbase_internal_ext (Pcw*),
 *               kernelbase_p3_ext (DeriveCapabilitySidsFromName, DnsHostnameToComputerNameExW),
 *               kernelbase_win10_sec (GetCachedSigningLevel, SetProcessValidCallTargets),
 *               kernel32_sysinfo / kernel32_more / kuser, perflib (PerfStartProvider /
 *               PerfSetCounterSetInfo / PerfCreateInstance / PerfSet/Inc/DecCounterValue /
 *               PerfDeleteInstance / PerfStopProvider / PerfOpenQueryHandle),
 *               version (GetFileVersionInfoSizeExW / GetFileVersionInfoExW / VerQueryValueW /
 *               VerLanguageNameW), shobj (BoundaryDescriptor / PrivateNamespace),
 *               loader / loader_builtin (ApiSetQueryApiSetPresence, IsApiSetImplemented) /
 *               builtin_programs safe queries.
 *   k32_nls   - CompareStringEx, CompareStringOrdinal, LCMapStringEx, GetCalendarInfoEx,
 *               GetLocaleInfoEx, EnumCalendarInfoExEx, kernel32_nls_cal_ext (GetDurationFormatEx,
 *               GetCalendarDaysInMonth, ConvertSystemTimeToCalDateTime), IdnToAscii / IdnToUnicode /
 *               IdnToNameprepUnicode, MultiByteToWideChar / WideCharToMultiByte (UTF-8 / CP932 /
 *               CP936 / CP1252 / surrogates / invalid bytes), codepage / ansi_compat (CharNextExA,
 *               CharUpperBuffA, PackDDElParam), GetTimeZoneInformation /
 *               EnumDynamicTimeZoneInformation / SystemTimeToTzSpecificLocalTimeEx,
 *               FormatMessageW, PathCch* (PathCchCombineEx, PathCchCanonicalizeEx,
 *               PathCchAddExtension, PathCchRenameExtension, PathCchRemoveFileSpec,
 *               PathCchSkipRoot, PathCchAddBackslashEx, PathCchRemoveBackslashEx).
 *   k32_io    - Get/WritePrivateProfileStringW, GetPrivateProfileIntW,
 *               Get/WritePrivateProfileSectionW, GetPrivateProfileSectionNamesW,
 *               Get/WritePrivateProfileStructW (mutated INI blobs in Stage 3A),
 *               BuildCommDCBW / BuildCommDCBAndTimeoutsW / GetCommConfig / SetCommConfig /
 *               GetCommState / SetCommState / PurgeComm edge probes,
 *               CreateFileMappingW / MapViewOfFile / LockFileEx / UnlockFileEx byte-range locks
 *               (shared/exclusive overlap & unlock), process_env (Set/GetEnvironmentVariableW,
 *               ExpandEnvironmentStringsW), console_input / console_output /
 *               kernel32_console_vdm_ext headless-safe invalid/file-handle probes,
 *               debugapi (IsDebuggerPresent, OutputDebugStringW, CheckRemoteDebuggerPresent,
 *               WaitForDebugEvent / ContinueDebugEvent invalid-arg probes).
 *
 * Stages:
 *   Stage 1 (seed=0):     Deterministic parameter & boundary sweeps (SF_TRY wrapped).
 *   Stage 2 (seeds=16):   Stateful handle/object lifecycles (24 steps/seed default).
 *   Stage 3A (seeds=16):  Mutated self-contained blobs via sf_mutate_blob.
 *   Stage 3B (step=9999): 120ms multi-threaded concurrency stress per pool.
 */

#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u

#include "seq_fuzz_common.h"

#include <dde.h>
#include <wchar.h>

/* =========================================================================
 * Portable Types (x64 & i386 & MSVC)
 * ========================================================================= */

typedef LONG P8_NTSTATUS;

typedef struct P8_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} P8_UNICODE_STRING;

#pragma pack(push, 4)
typedef struct P8_PACKAGE_VERSION {
    USHORT Revision;
    USHORT Build;
    USHORT Minor;
    USHORT Major;
} P8_PACKAGE_VERSION;

typedef struct P8_PACKAGE_ID {
    UINT32             reserved;
    UINT32             processorArchitecture;
    P8_PACKAGE_VERSION version;
    PWSTR              name;
    PWSTR              publisher;
    PWSTR              resourceId;
    PWSTR              publisherId;
} P8_PACKAGE_ID;
#pragma pack(pop)

typedef struct P8_PERF_COUNTERSET_INFO {
    GUID  CounterSetGuid;
    GUID  ProviderGuid;
    ULONG NumCounters;
    ULONG InstanceType;
} P8_PERF_COUNTERSET_INFO;

#if defined(_MSC_VER)
#define P8_ALIGN8 __declspec(align(8))
#else
#define P8_ALIGN8 __attribute__((aligned(8)))
#endif

typedef struct P8_PERF_COUNTER_INFO {
    ULONG                CounterId;
    ULONG                Type;
    P8_ALIGN8 ULONGLONG  Attrib;
    ULONG                Size;
    ULONG                DetailLevel;
    LONG                 Scale;
    ULONG                Offset;
} P8_PERF_COUNTER_INFO;

typedef struct P8_PERF_COUNTERSET_INSTANCE {
    GUID  CounterSetGuid;
    ULONG dwSize;
    ULONG InstanceId;
    ULONG InstanceNameOffset;
    ULONG InstanceNameSize;
} P8_PERF_COUNTERSET_INSTANCE;

typedef struct P8_PERF_TEMPLATE_2 {
    P8_PERF_COUNTERSET_INFO hdr;
    P8_PERF_COUNTER_INFO    c[2];
} P8_PERF_TEMPLATE_2;

typedef struct P8_CALDATETIME {
    UINT  CalId;
    UINT  Era;
    UINT  Year;
    UINT  Month;
    UINT  Day;
    UINT  DayOfWeek;
    UINT  Hour;
    UINT  Minute;
    UINT  Second;
    ULONG Tick;
} P8_CALDATETIME;

typedef struct P8_CFG_CALL_TARGET_INFO {
    ULONG_PTR Offset;
    ULONG_PTR Flags;
} P8_CFG_CALL_TARGET_INFO;

typedef struct P8_CONSOLE_HISTORY_INFO {
    UINT  cbSize;
    UINT  HistoryBufferSize;
    UINT  NumberOfHistoryBuffers;
    DWORD dwFlags;
} P8_CONSOLE_HISTORY_INFO;

#ifndef APPMODEL_ERROR_NO_PACKAGE
#define APPMODEL_ERROR_NO_PACKAGE 15700L
#endif
#ifndef PACKAGE_INFORMATION_BASIC
#define PACKAGE_INFORMATION_BASIC 0x00000000u
#endif
#ifndef PACKAGE_INFORMATION_FULL
#define PACKAGE_INFORMATION_FULL  0x00000100u
#endif
#ifndef PERF_COUNTERSET_MULTI_INSTANCES
#define PERF_COUNTERSET_MULTI_INSTANCES 0x00000002u
#endif
#ifndef PERF_COUNTER_RAWCOUNT
#define PERF_COUNTER_RAWCOUNT     0x00010000u
#endif
#ifndef PERF_COUNTER_LARGE_RAWCOUNT
#define PERF_COUNTER_LARGE_RAWCOUNT 0x00010100u
#endif
#ifndef PERF_DETAIL_NOVICE
#define PERF_DETAIL_NOVICE        100u
#endif
#ifndef PERF_ATTRIB_BY_REFERENCE
#define PERF_ATTRIB_BY_REFERENCE  0x0000000000000001ULL
#endif
#ifndef PRIVATE_NAMESPACE_FLAG_DESTROY
#define PRIVATE_NAMESPACE_FLAG_DESTROY 0x00000001u
#endif
#ifndef PATHCCH_NONE
#define PATHCCH_NONE                  0x00000000u
#endif
#ifndef PATHCCH_ALLOW_LONG_PATHS
#define PATHCCH_ALLOW_LONG_PATHS      0x00000001u
#endif
#ifndef PATHCCH_FORCE_ENABLE_LONG_NAME_PROCESS
#define PATHCCH_FORCE_ENABLE_LONG_NAME_PROCESS 0x00000002u
#endif
#ifndef PATHCCH_ENSURE_IS_EXTENDED_LENGTH_PATH
#define PATHCCH_ENSURE_IS_EXTENDED_LENGTH_PATH 0x00000010u
#endif
#ifndef PATHCCH_DO_NOT_NORMALIZE_SEGMENTS
#define PATHCCH_DO_NOT_NORMALIZE_SEGMENTS 0x00000008u
#endif
#ifndef IDN_ALLOW_UNASSIGNED
#define IDN_ALLOW_UNASSIGNED          0x01u
#endif
#ifndef IDN_USE_STD3_ASCII_RULES
#define IDN_USE_STD3_ASCII_RULES      0x02u
#endif
#ifndef FILE_VER_GET_LOCALISED
#define FILE_VER_GET_LOCALISED        0x01u
#endif
#ifndef FILE_VER_GET_NEUTRAL
#define FILE_VER_GET_NEUTRAL          0x02u
#endif
#ifndef WC_ERR_INVALID_CHARS
#define WC_ERR_INVALID_CHARS          0x00000080u
#endif

/* =========================================================================
 * Dynamic API Table (LoadLibraryA + GetProcAddress; skip=1 when absent)
 * ========================================================================= */

typedef LONG        (WINAPI *pfn_PackageIdFromFullName)(PCWSTR, UINT32, UINT32 *, BYTE *);
typedef LONG        (WINAPI *pfn_PackageFullNameFromId)(const P8_PACKAGE_ID *, UINT32 *, PWSTR);
typedef LONG        (WINAPI *pfn_PackageFamilyNameFromId)(const P8_PACKAGE_ID *, UINT32 *, PWSTR);
typedef LONG        (WINAPI *pfn_ParseAumid)(PCWSTR, UINT32 *, PWSTR, UINT32 *, PWSTR);
typedef LONG        (WINAPI *pfn_FormatAumid)(PCWSTR, PCWSTR, UINT32 *, PWSTR);
typedef LONG        (WINAPI *pfn_GetCurrentPackageFullName)(UINT32 *, PWSTR);
typedef LONG        (WINAPI *pfn_GetCurrentPackageFamilyName)(UINT32 *, PWSTR);
typedef LONG        (WINAPI *pfn_GetCurrentAumid)(UINT32 *, PWSTR);
typedef LONG        (WINAPI *pfn_OpenPackageInfoByFullName)(PCWSTR, UINT32, void **);
typedef LONG        (WINAPI *pfn_ClosePackageInfo)(void *);
typedef HANDLE      (WINAPI *pfn_OpenState)(void);
typedef BOOL        (WINAPI *pfn_CloseState)(HANDLE);
typedef P8_NTSTATUS (WINAPI *pfn_PcwCreateQuery)(HANDLE *, const void *);
typedef P8_NTSTATUS (WINAPI *pfn_PcwRemoveQueryItem)(HANDLE, ULONG);
typedef BOOL        (WINAPI *pfn_DeriveCapabilitySidsFromName)(LPCWSTR, PSID **, DWORD *, PSID **, DWORD *);
typedef BOOL        (WINAPI *pfn_DnsHostnameToComputerNameExW)(LPCWSTR, LPWSTR, LPDWORD);
typedef BOOL        (WINAPI *pfn_GetCachedSigningLevel)(HANDLE, PULONG, PULONG, PUCHAR, PULONG, PULONG);
typedef BOOL        (WINAPI *pfn_SetProcessValidCallTargets)(HANDLE, PVOID, SIZE_T, ULONG, P8_CFG_CALL_TARGET_INFO *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlGetVersion)(OSVERSIONINFOEXW *);
typedef BOOL        (WINAPI *pfn_GetFirmwareType)(DWORD *);
typedef BOOL        (WINAPI *pfn_QueryUnbiasedInterruptTime)(ULONGLONG *);
typedef ULONG       (WINAPI *pfn_PerfStartProvider)(GUID *, void *, HANDLE *);
typedef ULONG       (WINAPI *pfn_PerfStopProvider)(HANDLE);
typedef ULONG       (WINAPI *pfn_PerfSetCounterSetInfo)(HANDLE, P8_PERF_COUNTERSET_INFO *, ULONG);
typedef P8_PERF_COUNTERSET_INSTANCE *(WINAPI *pfn_PerfCreateInstance)(HANDLE, const GUID *, LPCWSTR, ULONG);
typedef P8_PERF_COUNTERSET_INSTANCE *(WINAPI *pfn_PerfQueryInstance)(HANDLE, const GUID *, LPCWSTR, ULONG);
typedef ULONG       (WINAPI *pfn_PerfDeleteInstance)(HANDLE, P8_PERF_COUNTERSET_INSTANCE *);
typedef ULONG       (WINAPI *pfn_PerfSetULongCounterValue)(HANDLE, P8_PERF_COUNTERSET_INSTANCE *, ULONG, ULONG);
typedef ULONG       (WINAPI *pfn_PerfIncrementULongCounterValue)(HANDLE, P8_PERF_COUNTERSET_INSTANCE *, ULONG, ULONG);
typedef ULONG       (WINAPI *pfn_PerfDecrementULongCounterValue)(HANDLE, P8_PERF_COUNTERSET_INSTANCE *, ULONG, ULONG);
typedef ULONG       (WINAPI *pfn_PerfSetULongLongCounterValue)(HANDLE, P8_PERF_COUNTERSET_INSTANCE *, ULONG, ULONGLONG);
typedef ULONG       (WINAPI *pfn_PerfOpenQueryHandle)(LPCWSTR, HANDLE *);
typedef ULONG       (WINAPI *pfn_PerfCloseQueryHandle)(HANDLE);
typedef DWORD       (WINAPI *pfn_GetFileVersionInfoSizeExW)(DWORD, LPCWSTR, LPDWORD);
typedef BOOL        (WINAPI *pfn_VerQueryValueW)(LPCVOID, LPCWSTR, LPVOID *, PUINT);
typedef DWORD       (WINAPI *pfn_VerLanguageNameW)(DWORD, LPWSTR, DWORD);
typedef HANDLE      (WINAPI *pfn_CreateBoundaryDescriptorW)(LPCWSTR, ULONG);
typedef BOOL        (WINAPI *pfn_AddSIDToBoundaryDescriptor)(HANDLE *, PSID);
typedef VOID        (WINAPI *pfn_DeleteBoundaryDescriptor)(HANDLE);
typedef HANDLE      (WINAPI *pfn_CreatePrivateNamespaceW)(LPSECURITY_ATTRIBUTES, LPVOID, LPCWSTR);
typedef HANDLE      (WINAPI *pfn_OpenPrivateNamespaceW)(LPVOID, LPCWSTR);
typedef BOOLEAN     (WINAPI *pfn_ClosePrivateNamespace)(HANDLE, ULONG);
typedef BOOL        (WINAPI *pfn_IsApiSetImplemented)(LPCSTR);
typedef P8_NTSTATUS (WINAPI *pfn_ApiSetQueryApiSetPresence)(const P8_UNICODE_STRING *, BOOLEAN *);

typedef int         (WINAPI *pfn_CompareStringEx)(LPCWSTR, DWORD, LPCWCH, int, LPCWCH, int, void *, LPVOID, LPARAM);
typedef int         (WINAPI *pfn_CompareStringOrdinal)(LPCWCH, int, LPCWCH, int, BOOL);
typedef int         (WINAPI *pfn_LCMapStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, void *, LPVOID, LPARAM);
typedef int         (WINAPI *pfn_GetCalendarInfoEx)(LPCWSTR, CALID, LPCWSTR, CALTYPE, LPWSTR, int, LPDWORD);
typedef int         (WINAPI *pfn_GetLocaleInfoEx)(LPCWSTR, LCTYPE, LPWSTR, int);
typedef BOOL        (WINAPI *pfn_EnumCalendarInfoExEx)(CALINFO_ENUMPROCEXEX, LPCWSTR, CALID, LPCWSTR, CALTYPE, LPARAM);
typedef int         (WINAPI *pfn_GetDurationFormatEx)(LPCWSTR, DWORD, const SYSTEMTIME *, ULONGLONG, LPCWSTR, LPWSTR, int);
typedef UINT        (WINAPI *pfn_GetCalendarDaysInMonth)(DWORD, UINT, UINT, UINT);
typedef BOOL        (WINAPI *pfn_ConvertSystemTimeToCalDateTime)(const SYSTEMTIME *, UINT, P8_CALDATETIME *);
typedef BOOL        (WINAPI *pfn_ConvertCalDateTimeToSystemTime)(const P8_CALDATETIME *, SYSTEMTIME *);
typedef int         (WINAPI *pfn_IdnToAscii)(DWORD, LPCWSTR, int, LPWSTR, int);
typedef int         (WINAPI *pfn_IdnToUnicode)(DWORD, LPCWSTR, int, LPWSTR, int);
typedef int         (WINAPI *pfn_IdnToNameprepUnicode)(DWORD, LPCWSTR, int, LPWSTR, int);
typedef DWORD       (WINAPI *pfn_EnumDynamicTimeZoneInformation)(DWORD, PDYNAMIC_TIME_ZONE_INFORMATION);
typedef BOOL        (WINAPI *pfn_SystemTimeToTzSpecificLocalTimeEx)(const DYNAMIC_TIME_ZONE_INFORMATION *, const SYSTEMTIME *, LPSYSTEMTIME);
typedef BOOL        (WINAPI *pfn_TzSpecificLocalTimeToSystemTimeEx)(const DYNAMIC_TIME_ZONE_INFORMATION *, const SYSTEMTIME *, LPSYSTEMTIME);
typedef HRESULT     (WINAPI *pfn_PathCchCombineEx)(PWSTR, size_t, PCWSTR, PCWSTR, ULONG);
typedef HRESULT     (WINAPI *pfn_PathCchCanonicalizeEx)(PWSTR, size_t, PCWSTR, ULONG);
typedef HRESULT     (WINAPI *pfn_PathCchAddExtension)(PWSTR, size_t, PCWSTR);
typedef HRESULT     (WINAPI *pfn_PathCchRenameExtension)(PWSTR, size_t, PCWSTR);
typedef HRESULT     (WINAPI *pfn_PathCchRemoveFileSpec)(PWSTR, size_t);
typedef HRESULT     (WINAPI *pfn_PathCchSkipRoot)(PCWSTR, PCWSTR *);
typedef HRESULT     (WINAPI *pfn_PathCchAddBackslashEx)(PWSTR, size_t, PWSTR *, size_t *);
typedef HRESULT     (WINAPI *pfn_PathCchRemoveBackslashEx)(PWSTR, size_t, PWSTR *, size_t *);

typedef BOOL        (WINAPI *pfn_GetConsoleHistoryInfo)(P8_CONSOLE_HISTORY_INFO *);

static struct {
    /* kbase_app */
    pfn_PackageIdFromFullName           PackageIdFromFullName;
    pfn_PackageFullNameFromId           PackageFullNameFromId;
    pfn_PackageFamilyNameFromId         PackageFamilyNameFromId;
    pfn_ParseAumid                      ParseApplicationUserModelId;
    pfn_FormatAumid                     FormatApplicationUserModelId;
    pfn_GetCurrentPackageFullName       GetCurrentPackageFullName;
    pfn_GetCurrentPackageFamilyName     GetCurrentPackageFamilyName;
    pfn_GetCurrentAumid                 GetCurrentApplicationUserModelId;
    pfn_OpenPackageInfoByFullName       OpenPackageInfoByFullName;
    pfn_ClosePackageInfo                ClosePackageInfo;
    pfn_OpenState                       OpenState;
    pfn_CloseState                      CloseState;
    pfn_PcwCreateQuery                  PcwCreateQuery;
    pfn_PcwRemoveQueryItem              PcwRemoveQueryItem;
    pfn_DeriveCapabilitySidsFromName    DeriveCapabilitySidsFromName;
    pfn_DnsHostnameToComputerNameExW    DnsHostnameToComputerNameExW;
    pfn_GetCachedSigningLevel           GetCachedSigningLevel;
    pfn_SetProcessValidCallTargets      SetProcessValidCallTargets;
    pfn_RtlGetVersion                   RtlGetVersion;
    pfn_GetFirmwareType                 GetFirmwareType;
    pfn_QueryUnbiasedInterruptTime      QueryUnbiasedInterruptTime;
    pfn_PerfStartProvider               PerfStartProvider;
    pfn_PerfStopProvider                PerfStopProvider;
    pfn_PerfSetCounterSetInfo           PerfSetCounterSetInfo;
    pfn_PerfCreateInstance              PerfCreateInstance;
    pfn_PerfQueryInstance               PerfQueryInstance;
    pfn_PerfDeleteInstance              PerfDeleteInstance;
    pfn_PerfSetULongCounterValue        PerfSetULongCounterValue;
    pfn_PerfIncrementULongCounterValue  PerfIncrementULongCounterValue;
    pfn_PerfDecrementULongCounterValue  PerfDecrementULongCounterValue;
    pfn_PerfSetULongLongCounterValue    PerfSetULongLongCounterValue;
    pfn_PerfOpenQueryHandle             PerfOpenQueryHandle;
    pfn_PerfCloseQueryHandle            PerfCloseQueryHandle;
    pfn_GetFileVersionInfoSizeExW       GetFileVersionInfoSizeExW;
    pfn_VerQueryValueW                  VerQueryValueW;
    pfn_VerLanguageNameW                VerLanguageNameW;
    pfn_CreateBoundaryDescriptorW       CreateBoundaryDescriptorW;
    pfn_AddSIDToBoundaryDescriptor      AddSIDToBoundaryDescriptor;
    pfn_DeleteBoundaryDescriptor        DeleteBoundaryDescriptor;
    pfn_CreatePrivateNamespaceW         CreatePrivateNamespaceW;
    pfn_OpenPrivateNamespaceW           OpenPrivateNamespaceW;
    pfn_ClosePrivateNamespace           ClosePrivateNamespace;
    pfn_IsApiSetImplemented             IsApiSetImplemented;
    pfn_ApiSetQueryApiSetPresence       ApiSetQueryApiSetPresence;
    /* k32_nls */
    pfn_CompareStringEx                 CompareStringEx;
    pfn_CompareStringOrdinal            CompareStringOrdinal;
    pfn_LCMapStringEx                   LCMapStringEx;
    pfn_GetCalendarInfoEx               GetCalendarInfoEx;
    pfn_GetLocaleInfoEx                 GetLocaleInfoEx;
    pfn_EnumCalendarInfoExEx            EnumCalendarInfoExEx;
    pfn_GetDurationFormatEx             GetDurationFormatEx;
    pfn_GetCalendarDaysInMonth          GetCalendarDaysInMonth;
    pfn_ConvertSystemTimeToCalDateTime  ConvertSystemTimeToCalDateTime;
    pfn_ConvertCalDateTimeToSystemTime  ConvertCalDateTimeToSystemTime;
    pfn_IdnToAscii                      IdnToAscii;
    pfn_IdnToUnicode                    IdnToUnicode;
    pfn_IdnToNameprepUnicode            IdnToNameprepUnicode;
    pfn_EnumDynamicTimeZoneInformation  EnumDynamicTimeZoneInformation;
    pfn_SystemTimeToTzSpecificLocalTimeEx SystemTimeToTzSpecificLocalTimeEx;
    pfn_TzSpecificLocalTimeToSystemTimeEx TzSpecificLocalTimeToSystemTimeEx;
    pfn_PathCchCombineEx                PathCchCombineEx;
    pfn_PathCchCanonicalizeEx           PathCchCanonicalizeEx;
    pfn_PathCchAddExtension             PathCchAddExtension;
    pfn_PathCchRenameExtension          PathCchRenameExtension;
    pfn_PathCchRemoveFileSpec           PathCchRemoveFileSpec;
    pfn_PathCchSkipRoot                 PathCchSkipRoot;
    pfn_PathCchAddBackslashEx           PathCchAddBackslashEx;
    pfn_PathCchRemoveBackslashEx        PathCchRemoveBackslashEx;
    /* k32_io */
    pfn_GetConsoleHistoryInfo           GetConsoleHistoryInfo;
} g_api;

static void *load_sym2(HMODULE m1, HMODULE m2, const char *name) {
    FARPROC p = m1 ? GetProcAddress(m1, name) : NULL;
    if (!p && m2) p = GetProcAddress(m2, name);
    return (void *)(uintptr_t)p;
}

static void init_apis(void) {
    HMODULE k32   = GetModuleHandleA("kernel32.dll");
    HMODULE kb    = LoadLibraryA("kernelbase.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE adv   = LoadLibraryA("advapi32.dll");
    HMODULE ver   = LoadLibraryA("version.dll");
    HMODULE norm  = LoadLibraryA("normaliz.dll");
    HMODULE pathm = LoadLibraryA("api-ms-win-core-path-l1-1-0.dll");
    HMODULE apisetm = LoadLibraryA("api-ms-win-core-apiquery-l1-1-0.dll");

    g_api.PackageIdFromFullName         = (pfn_PackageIdFromFullName)load_sym2(kb, k32, "PackageIdFromFullName");
    g_api.PackageFullNameFromId         = (pfn_PackageFullNameFromId)load_sym2(kb, k32, "PackageFullNameFromId");
    g_api.PackageFamilyNameFromId       = (pfn_PackageFamilyNameFromId)load_sym2(kb, k32, "PackageFamilyNameFromId");
    g_api.ParseApplicationUserModelId   = (pfn_ParseAumid)load_sym2(kb, k32, "ParseApplicationUserModelId");
    g_api.FormatApplicationUserModelId  = (pfn_FormatAumid)load_sym2(kb, k32, "FormatApplicationUserModelId");
    g_api.GetCurrentPackageFullName     = (pfn_GetCurrentPackageFullName)load_sym2(kb, k32, "GetCurrentPackageFullName");
    g_api.GetCurrentPackageFamilyName   = (pfn_GetCurrentPackageFamilyName)load_sym2(kb, k32, "GetCurrentPackageFamilyName");
    g_api.GetCurrentApplicationUserModelId = (pfn_GetCurrentAumid)load_sym2(kb, k32, "GetCurrentApplicationUserModelId");
    g_api.OpenPackageInfoByFullName     = (pfn_OpenPackageInfoByFullName)load_sym2(kb, k32, "OpenPackageInfoByFullName");
    g_api.ClosePackageInfo              = (pfn_ClosePackageInfo)load_sym2(kb, k32, "ClosePackageInfo");
    g_api.OpenState                     = (pfn_OpenState)load_sym2(kb, k32, "OpenState");
    g_api.CloseState                    = (pfn_CloseState)load_sym2(kb, k32, "CloseState");
    g_api.PcwCreateQuery                = (pfn_PcwCreateQuery)load_sym2(kb, ntdll, "PcwCreateQuery");
    g_api.PcwRemoveQueryItem            = (pfn_PcwRemoveQueryItem)load_sym2(kb, ntdll, "PcwRemoveQueryItem");
    g_api.DeriveCapabilitySidsFromName  = (pfn_DeriveCapabilitySidsFromName)load_sym2(kb, k32, "DeriveCapabilitySidsFromName");
    g_api.DnsHostnameToComputerNameExW  = (pfn_DnsHostnameToComputerNameExW)load_sym2(kb, k32, "DnsHostnameToComputerNameExW");
    g_api.GetCachedSigningLevel         = (pfn_GetCachedSigningLevel)load_sym2(kb, k32, "GetCachedSigningLevel");
    g_api.SetProcessValidCallTargets    = (pfn_SetProcessValidCallTargets)load_sym2(kb, k32, "SetProcessValidCallTargets");
    g_api.RtlGetVersion                 = (pfn_RtlGetVersion)load_sym2(ntdll, NULL, "RtlGetVersion");
    g_api.GetFirmwareType               = (pfn_GetFirmwareType)load_sym2(k32, kb, "GetFirmwareType");
    g_api.QueryUnbiasedInterruptTime    = (pfn_QueryUnbiasedInterruptTime)load_sym2(k32, kb, "QueryUnbiasedInterruptTime");
    g_api.PerfStartProvider             = (pfn_PerfStartProvider)load_sym2(adv, kb, "PerfStartProvider");
    g_api.PerfStopProvider              = (pfn_PerfStopProvider)load_sym2(adv, kb, "PerfStopProvider");
    g_api.PerfSetCounterSetInfo         = (pfn_PerfSetCounterSetInfo)load_sym2(adv, kb, "PerfSetCounterSetInfo");
    g_api.PerfCreateInstance            = (pfn_PerfCreateInstance)load_sym2(adv, kb, "PerfCreateInstance");
    g_api.PerfQueryInstance             = (pfn_PerfQueryInstance)load_sym2(adv, kb, "PerfQueryInstance");
    g_api.PerfDeleteInstance            = (pfn_PerfDeleteInstance)load_sym2(adv, kb, "PerfDeleteInstance");
    g_api.PerfSetULongCounterValue      = (pfn_PerfSetULongCounterValue)load_sym2(adv, kb, "PerfSetULongCounterValue");
    g_api.PerfIncrementULongCounterValue= (pfn_PerfIncrementULongCounterValue)load_sym2(adv, kb, "PerfIncrementULongCounterValue");
    g_api.PerfDecrementULongCounterValue= (pfn_PerfDecrementULongCounterValue)load_sym2(adv, kb, "PerfDecrementULongCounterValue");
    g_api.PerfSetULongLongCounterValue  = (pfn_PerfSetULongLongCounterValue)load_sym2(adv, kb, "PerfSetULongLongCounterValue");
    g_api.PerfOpenQueryHandle           = (pfn_PerfOpenQueryHandle)load_sym2(adv, kb, "PerfOpenQueryHandle");
    g_api.PerfCloseQueryHandle          = (pfn_PerfCloseQueryHandle)load_sym2(adv, kb, "PerfCloseQueryHandle");
    g_api.GetFileVersionInfoSizeExW     = (pfn_GetFileVersionInfoSizeExW)load_sym2(ver, kb, "GetFileVersionInfoSizeExW");
    g_api.VerQueryValueW                = (pfn_VerQueryValueW)load_sym2(ver, kb, "VerQueryValueW");
    g_api.VerLanguageNameW              = (pfn_VerLanguageNameW)load_sym2(ver, kb, "VerLanguageNameW");
    g_api.CreateBoundaryDescriptorW     = (pfn_CreateBoundaryDescriptorW)load_sym2(k32, kb, "CreateBoundaryDescriptorW");
    g_api.AddSIDToBoundaryDescriptor    = (pfn_AddSIDToBoundaryDescriptor)load_sym2(k32, kb, "AddSIDToBoundaryDescriptor");
    g_api.DeleteBoundaryDescriptor      = (pfn_DeleteBoundaryDescriptor)load_sym2(k32, kb, "DeleteBoundaryDescriptor");
    g_api.CreatePrivateNamespaceW       = (pfn_CreatePrivateNamespaceW)load_sym2(k32, kb, "CreatePrivateNamespaceW");
    g_api.OpenPrivateNamespaceW         = (pfn_OpenPrivateNamespaceW)load_sym2(k32, kb, "OpenPrivateNamespaceW");
    g_api.ClosePrivateNamespace         = (pfn_ClosePrivateNamespace)load_sym2(k32, kb, "ClosePrivateNamespace");
    g_api.IsApiSetImplemented           = (pfn_IsApiSetImplemented)load_sym2(k32, kb, "IsApiSetImplemented");
    g_api.ApiSetQueryApiSetPresence     = (pfn_ApiSetQueryApiSetPresence)load_sym2(ntdll, apisetm, "ApiSetQueryApiSetPresence");

    g_api.CompareStringEx               = (pfn_CompareStringEx)load_sym2(k32, kb, "CompareStringEx");
    g_api.CompareStringOrdinal          = (pfn_CompareStringOrdinal)load_sym2(k32, kb, "CompareStringOrdinal");
    g_api.LCMapStringEx                 = (pfn_LCMapStringEx)load_sym2(k32, kb, "LCMapStringEx");
    g_api.GetCalendarInfoEx             = (pfn_GetCalendarInfoEx)load_sym2(k32, kb, "GetCalendarInfoEx");
    g_api.GetLocaleInfoEx               = (pfn_GetLocaleInfoEx)load_sym2(k32, kb, "GetLocaleInfoEx");
    g_api.EnumCalendarInfoExEx          = (pfn_EnumCalendarInfoExEx)load_sym2(k32, kb, "EnumCalendarInfoExEx");
    g_api.GetDurationFormatEx           = (pfn_GetDurationFormatEx)load_sym2(k32, kb, "GetDurationFormatEx");
    g_api.GetCalendarDaysInMonth        = (pfn_GetCalendarDaysInMonth)load_sym2(k32, kb, "GetCalendarDaysInMonth");
    g_api.ConvertSystemTimeToCalDateTime= (pfn_ConvertSystemTimeToCalDateTime)load_sym2(k32, kb, "ConvertSystemTimeToCalDateTime");
    g_api.ConvertCalDateTimeToSystemTime= (pfn_ConvertCalDateTimeToSystemTime)load_sym2(k32, kb, "ConvertCalDateTimeToSystemTime");
    g_api.IdnToAscii                    = (pfn_IdnToAscii)load_sym2(norm, k32, "IdnToAscii");
    g_api.IdnToUnicode                  = (pfn_IdnToUnicode)load_sym2(norm, k32, "IdnToUnicode");
    g_api.IdnToNameprepUnicode          = (pfn_IdnToNameprepUnicode)load_sym2(norm, k32, "IdnToNameprepUnicode");
    g_api.EnumDynamicTimeZoneInformation= (pfn_EnumDynamicTimeZoneInformation)load_sym2(adv, kb, "EnumDynamicTimeZoneInformation");
    g_api.SystemTimeToTzSpecificLocalTimeEx = (pfn_SystemTimeToTzSpecificLocalTimeEx)load_sym2(k32, kb, "SystemTimeToTzSpecificLocalTimeEx");
    g_api.TzSpecificLocalTimeToSystemTimeEx = (pfn_TzSpecificLocalTimeToSystemTimeEx)load_sym2(k32, kb, "TzSpecificLocalTimeToSystemTimeEx");
    g_api.PathCchCombineEx              = (pfn_PathCchCombineEx)load_sym2(kb, pathm, "PathCchCombineEx");
    g_api.PathCchCanonicalizeEx         = (pfn_PathCchCanonicalizeEx)load_sym2(kb, pathm, "PathCchCanonicalizeEx");
    g_api.PathCchAddExtension           = (pfn_PathCchAddExtension)load_sym2(kb, pathm, "PathCchAddExtension");
    g_api.PathCchRenameExtension        = (pfn_PathCchRenameExtension)load_sym2(kb, pathm, "PathCchRenameExtension");
    g_api.PathCchRemoveFileSpec         = (pfn_PathCchRemoveFileSpec)load_sym2(kb, pathm, "PathCchRemoveFileSpec");
    g_api.PathCchSkipRoot               = (pfn_PathCchSkipRoot)load_sym2(kb, pathm, "PathCchSkipRoot");
    g_api.PathCchAddBackslashEx         = (pfn_PathCchAddBackslashEx)load_sym2(kb, pathm, "PathCchAddBackslashEx");
    g_api.PathCchRemoveBackslashEx      = (pfn_PathCchRemoveBackslashEx)load_sym2(kb, pathm, "PathCchRemoveBackslashEx");

    g_api.GetConsoleHistoryInfo         = (pfn_GetConsoleHistoryInfo)load_sym2(k32, kb, "GetConsoleHistoryInfo");
}

static WCHAR g_tmp_dir[MAX_PATH];

static int write_all_file(const WCHAR *path, const void *data, DWORD len) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : WriteFile(h, data, len, &wr, NULL);
    CloseHandle(h);
    return ok && wr == len;
}

static void make_tmp_path(WCHAR *out, size_t cap, const WCHAR *leaf) {
    _snwprintf(out, cap, L"%ls\\%ls", g_tmp_dir, leaf);
    out[cap - 1] = L'\0';
}

/* =========================================================================
 * Minimal Valid VS_VERSION_INFO Binary Blob Builder (Self-Contained)
 * ========================================================================= */

typedef struct VerBuf {
    uint8_t data[1024];
    size_t  len;
} VerBuf;

static void vb_pad4(VerBuf *b) {
    while ((b->len & 3u) != 0 && b->len < sizeof(b->data))
        b->data[b->len++] = 0;
}

static void vb_u16(VerBuf *b, uint16_t v) {
    if (b->len + 2 <= sizeof(b->data)) {
        memcpy(b->data + b->len, &v, 2);
        b->len += 2;
    }
}

static void vb_u32(VerBuf *b, uint32_t v) {
    if (b->len + 4 <= sizeof(b->data)) {
        memcpy(b->data + b->len, &v, 4);
        b->len += 4;
    }
}

static void vb_wstr(VerBuf *b, const WCHAR *s) {
    size_t n = wcslen(s) + 1;
    if (b->len + n * 2 <= sizeof(b->data)) {
        memcpy(b->data + b->len, s, n * 2);
        b->len += n * 2;
    }
}

static void vb_patch_u16(VerBuf *b, size_t off, uint16_t v) {
    if (off + 2 <= sizeof(b->data))
        memcpy(b->data + off, &v, 2);
}

static size_t build_seed_vs_version_info(uint8_t *out, size_t cap) {
    VerBuf b;
    memset(&b, 0, sizeof(b));

    /* Root VS_VERSION_INFO */
    size_t root_off = b.len;
    vb_u16(&b, 0);    /* wLength (patched) */
    vb_u16(&b, 52);   /* wValueLength = sizeof(VS_FIXEDFILEINFO) */
    vb_u16(&b, 0);    /* wType = binary */
    vb_wstr(&b, L"VS_VERSION_INFO");
    vb_pad4(&b);

    /* VS_FIXEDFILEINFO (13 DWORDs) */
    vb_u32(&b, 0xFEEF04BDu); /* dwSignature */
    vb_u32(&b, 0x00010000u); /* dwStrucVersion */
    vb_u32(&b, 0x000A0000u); /* dwFileVersionMS: 10.0 */
    vb_u32(&b, 0x65F40001u); /* dwFileVersionLS: 26100.1 */
    vb_u32(&b, 0x000A0000u); /* dwProductVersionMS */
    vb_u32(&b, 0x65F40001u); /* dwProductVersionLS */
    vb_u32(&b, 0x0000003Fu); /* dwFileFlagsMask */
    vb_u32(&b, 0x00000000u); /* dwFileFlags */
    vb_u32(&b, 0x00040004u); /* dwFileOS = VOS_NT_WINDOWS32 */
    vb_u32(&b, 0x00000002u); /* dwFileType = VFT_DLL */
    vb_u32(&b, 0x00000000u); /* dwFileSubtype */
    vb_u32(&b, 0x00000000u); /* dwFileDateMS */
    vb_u32(&b, 0x00000000u); /* dwFileDateLS */
    vb_pad4(&b);

    /* StringFileInfo */
    size_t sfi_off = b.len;
    vb_u16(&b, 0);
    vb_u16(&b, 0);
    vb_u16(&b, 1);
    vb_wstr(&b, L"StringFileInfo");
    vb_pad4(&b);

    /* StringTable 040904b0 */
    size_t st_off = b.len;
    vb_u16(&b, 0);
    vb_u16(&b, 0);
    vb_u16(&b, 1);
    vb_wstr(&b, L"040904b0");
    vb_pad4(&b);

    /* String: CompanyName = "TitaniaFuzz" */
    size_t s1_off = b.len;
    vb_u16(&b, 0);
    vb_u16(&b, (uint16_t)(wcslen(L"TitaniaFuzz") + 1));
    vb_u16(&b, 1);
    vb_wstr(&b, L"CompanyName");
    vb_pad4(&b);
    vb_wstr(&b, L"TitaniaFuzz");
    vb_patch_u16(&b, s1_off, (uint16_t)(b.len - s1_off));
    vb_pad4(&b);

    /* String: FileVersion = "10.0.26100.1" */
    size_t s2_off = b.len;
    vb_u16(&b, 0);
    vb_u16(&b, (uint16_t)(wcslen(L"10.0.26100.1") + 1));
    vb_u16(&b, 1);
    vb_wstr(&b, L"FileVersion");
    vb_pad4(&b);
    vb_wstr(&b, L"10.0.26100.1");
    vb_patch_u16(&b, s2_off, (uint16_t)(b.len - s2_off));
    vb_patch_u16(&b, st_off, (uint16_t)(b.len - st_off));
    vb_patch_u16(&b, sfi_off, (uint16_t)(b.len - sfi_off));
    vb_pad4(&b);

    /* VarFileInfo -> Translation (0x0409, 0x04B0) */
    size_t vfi_off = b.len;
    vb_u16(&b, 0);
    vb_u16(&b, 0);
    vb_u16(&b, 1);
    vb_wstr(&b, L"VarFileInfo");
    vb_pad4(&b);

    size_t tr_off = b.len;
    vb_u16(&b, 0);
    vb_u16(&b, 4);
    vb_u16(&b, 0);
    vb_wstr(&b, L"Translation");
    vb_pad4(&b);
    vb_u16(&b, 0x0409u);
    vb_u16(&b, 0x04B0u);
    vb_patch_u16(&b, tr_off, (uint16_t)(b.len - tr_off));
    vb_patch_u16(&b, vfi_off, (uint16_t)(b.len - vfi_off));
    vb_patch_u16(&b, root_off, (uint16_t)(b.len - root_off));

    size_t n = b.len < cap ? b.len : cap;
    memcpy(out, b.data, n);
    return n;
}

static void init_perf_template(P8_PERF_TEMPLATE_2 *tpl, const GUID *prov, const GUID *cset) {
    memset(tpl, 0, sizeof(*tpl));
    tpl->hdr.CounterSetGuid = *cset;
    tpl->hdr.ProviderGuid   = *prov;
    tpl->hdr.NumCounters    = 2;
    tpl->hdr.InstanceType   = PERF_COUNTERSET_MULTI_INSTANCES;
    tpl->c[0].CounterId     = 1;
    tpl->c[0].Type          = PERF_COUNTER_RAWCOUNT;
    tpl->c[0].Attrib        = 0;
    tpl->c[0].Size          = 4;
    tpl->c[0].DetailLevel   = PERF_DETAIL_NOVICE;
    tpl->c[0].Scale         = 0;
    tpl->c[0].Offset        = 0;
    tpl->c[1].CounterId     = 2;
    tpl->c[1].Type          = PERF_COUNTER_LARGE_RAWCOUNT;
    tpl->c[1].Attrib        = 0;
    tpl->c[1].Size          = 8;
    tpl->c[1].DetailLevel   = PERF_DETAIL_NOVICE;
    tpl->c[1].Scale         = 0;
    tpl->c[1].Offset        = 8;
}

/* Deterministic test GUIDs (never conflict across pools/seeds) */
static GUID make_test_guid(uint32_t tag, uint32_t idx) {
    GUID g;
    g.Data1    = 0x7A144000u ^ (tag * 0x100u) ^ idx;
    g.Data2    = (USHORT)(0x5232u + tag);
    g.Data3    = (USHORT)(0x4000u | (idx & 0x0FFFu));
    g.Data4[0] = 0x8Au;
    g.Data4[1] = (BYTE)(tag & 0xFFu);
    g.Data4[2] = (BYTE)(idx & 0xFFu);
    g.Data4[3] = 0x42u;
    g.Data4[4] = 0x50u;
    g.Data4[5] = 0x38u;
    g.Data4[6] = 0x52u;
    g.Data4[7] = 0x32u;
    return g;
}

/* =========================================================================
 * POOL 1: kbase_app
 * ========================================================================= */

static void kbase_app_stage1(sf_config_t *cfg) {
    const char *P = "kbase_app";
    uint32_t step = 0;

    /* 1. AppModel PackageIdFromFullName / FullNameFromId / FamilyNameFromId */
    static const WCHAR *const kPkgNames[] = {
        L"Contoso.App_1.2.3.4_x64__8wekyb3d8bbwe",
        L"Contoso.App_1.2.3.4_neutral_split.scale-100_8wekyb3d8bbwe",
        L"Ab_1.0.0.0_x64__8wekyb3d8bbwe",              /* too short name (<3) */
        L"Bad..Name_1.0.0.0_x64__8wekyb3d8bbwe",      /* double dot */
        L"Contoso.App_1.2.3_x64__8wekyb3d8bbwe",      /* 3-part version */
        L"Contoso.App_1.2.3.4_bogus__8wekyb3d8bbwe",  /* bad arch */
        L"Contoso.App_1.2.3.4_x64__badpubid",         /* short publisherId */
        L"",
        NULL
    };
    for (size_t i = 0; i < sizeof(kPkgNames) / sizeof(kPkgNames[0]); i++) {
        step++;
        sf_set_ctx(cfg, P, 0, step, "pkg_id_from_full");
        if (!g_api.PackageIdFromFullName) {
            sf_log_step(cfg, P, 0, step, "pkg_id_from_full", 0, 0, "skip=1");
            continue;
        }
        BYTE buf[512];
        memset(buf, 0, sizeof(buf));
        UINT32 blen = (i == 0) ? 4u : (UINT32)sizeof(buf);
        volatile LONG rc = 0;
        volatile DWORD seh = 0;
        sf_gle_arm();
        SF_TRY {
            rc = g_api.PackageIdFromFullName(kPkgNames[i], PACKAGE_INFORMATION_BASIC, &blen, buf);
        } SF_CATCH(seh) {
            rc = -1;
        } SF_TRY_END;
        DWORD gle = sf_gle_read();
        uint64_t h = 0;
        if (rc == ERROR_SUCCESS && seh == 0) {
            const P8_PACKAGE_ID *pid = (const P8_PACKAGE_ID *)buf;
            uint32_t meta[5] = {
                pid->processorArchitecture,
                pid->version.Major, pid->version.Minor,
                pid->version.Build, pid->version.Revision
            };
            h = sf_hash_bytes(meta, sizeof(meta));
            if (pid->name) h ^= sf_hash_bytes(pid->name, wcslen(pid->name) * 2);
            if (pid->publisherId) h ^= sf_hash_bytes(pid->publisherId, wcslen(pid->publisherId) * 2);
        }
        sf_log_step(cfg, P, 0, step, "pkg_id_from_full", rc, gle,
                    "i=%u,bl=%u,h=%016llx,seh=0x%08lx",
                    (unsigned)i, (unsigned)(rc == ERROR_SUCCESS ? 1 : (blen > 0 ? 1 : 0)),
                    (unsigned long long)h, (unsigned long)seh);
    }

    /* Full valid roundtrip: PackageIdFromFullName -> PackageFullNameFromId / FamilyNameFromId */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "pkg_id_roundtrip");
        if (!g_api.PackageIdFromFullName || !g_api.PackageFullNameFromId || !g_api.PackageFamilyNameFromId) {
            sf_log_step(cfg, P, 0, step, "pkg_id_roundtrip", 0, 0, "skip=1");
        } else {
            BYTE buf[512];
            UINT32 blen = sizeof(buf);
            LONG r1 = g_api.PackageIdFromFullName(L"Contoso.Sample_10.2.3.4_x64_res1_8wekyb3d8bbwe",
                                                  PACKAGE_INFORMATION_BASIC, &blen, buf);
            WCHAR full_out[256] = { 0 }, fam_out[256] = { 0 };
            UINT32 flen = 256, mlen = 256;
            LONG r2 = -1, r3 = -1;
            if (r1 == ERROR_SUCCESS) {
                r2 = g_api.PackageFullNameFromId((const P8_PACKAGE_ID *)buf, &flen, full_out);
                r3 = g_api.PackageFamilyNameFromId((const P8_PACKAGE_ID *)buf, &mlen, fam_out);
            }
            uint64_t h = sf_hash_bytes(full_out, wcslen(full_out) * 2) ^
                         sf_hash_bytes(fam_out, wcslen(fam_out) * 2);
            sf_log_step(cfg, P, 0, step, "pkg_id_roundtrip", r1, 0,
                        "r2=%ld,r3=%ld,fl=%u,ml=%u,h=%016llx",
                        (long)r2, (long)r3, (unsigned)flen, (unsigned)mlen, (unsigned long long)h);
        }
    }

    /* PackageFullNameFromId with publisher string (SHA-256 Crockford base32 publisherId) */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "pkg_full_from_pub");
        if (!g_api.PackageFullNameFromId || !g_api.PackageFamilyNameFromId) {
            sf_log_step(cfg, P, 0, step, "pkg_full_from_pub", 0, 0, "skip=1");
        } else {
            P8_PACKAGE_ID pid;
            memset(&pid, 0, sizeof(pid));
            pid.processorArchitecture = 9; /* x64 */
            pid.version.Major = 1;
            pid.version.Minor = 2;
            pid.version.Build = 3;
            pid.version.Revision = 4;
            pid.name = (PWSTR)L"Titania.TestApp";
            pid.publisher = (PWSTR)L"CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US";
            WCHAR out[256] = { 0 };
            UINT32 len = 256;
            LONG rc = g_api.PackageFullNameFromId(&pid, &len, out);
            uint64_t h = (rc == ERROR_SUCCESS) ? sf_hash_bytes(out, wcslen(out) * 2) : 0;
            sf_log_step(cfg, P, 0, step, "pkg_full_from_pub", rc, 0,
                        "len=%u,h=%016llx", (unsigned)len, (unsigned long long)h);
        }
    }

    /* 2. ParseApplicationUserModelId & FormatApplicationUserModelId */
    static const WCHAR *const kAumids[] = {
        L"Contoso.App_8wekyb3d8bbwe!AppId1",
        L"NoBangHere",
        L"!EmptyFamily",
        L"Contoso.App_8wekyb3d8bbwe!",
        L"",
        NULL
    };
    for (size_t i = 0; i < sizeof(kAumids) / sizeof(kAumids[0]); i++) {
        step++;
        sf_set_ctx(cfg, P, 0, step, "parse_aumid");
        if (!g_api.ParseApplicationUserModelId) {
            sf_log_step(cfg, P, 0, step, "parse_aumid", 0, 0, "skip=1");
            continue;
        }
        WCHAR pfn[128] = { 0 }, aid[128] = { 0 };
        UINT32 pfn_len = 128, aid_len = 128;
        volatile LONG rc = 0;
        volatile DWORD seh = 0;
        sf_gle_arm();
        SF_TRY {
            rc = g_api.ParseApplicationUserModelId(kAumids[i], &pfn_len, pfn, &aid_len, aid);
        } SF_CATCH(seh) {
            rc = -1;
        } SF_TRY_END;
        uint64_t h = (rc == ERROR_SUCCESS)
            ? (sf_hash_bytes(pfn, wcslen(pfn) * 2) ^ sf_hash_bytes(aid, wcslen(aid) * 2))
            : 0;
        sf_log_step(cfg, P, 0, step, "parse_aumid", rc, sf_gle_read(),
                    "i=%u,pl=%u,al=%u,h=%016llx,seh=0x%08lx",
                    (unsigned)i, (unsigned)pfn_len, (unsigned)aid_len,
                    (unsigned long long)h, (unsigned long)seh);
    }

    /* FormatApplicationUserModelId boundary & valid */
    {
        static const struct { LPCWSTR fam; LPCWSTR app; UINT32 cap; } kFmt[] = {
            { L"Contoso.App_8wekyb3d8bbwe", L"MainApp", 128 },
            { L"Contoso.App_8wekyb3d8bbwe", L"MainApp", 4   },
            { NULL, L"MainApp", 128 },
            { L"Contoso.App_8wekyb3d8bbwe", NULL, 128 },
            { L"", L"MainApp", 128 },
        };
        for (size_t i = 0; i < sizeof(kFmt) / sizeof(kFmt[0]); i++) {
            step++;
            sf_set_ctx(cfg, P, 0, step, "format_aumid");
            if (!g_api.FormatApplicationUserModelId) {
                sf_log_step(cfg, P, 0, step, "format_aumid", 0, 0, "skip=1");
                continue;
            }
            WCHAR out[128] = { 0 };
            UINT32 len = kFmt[i].cap;
            volatile LONG rc = 0;
            volatile DWORD seh = 0;
            SF_TRY {
                rc = g_api.FormatApplicationUserModelId(kFmt[i].fam, kFmt[i].app, &len, out);
            } SF_CATCH(seh) { rc = -1; } SF_TRY_END;
            uint64_t h = (rc == ERROR_SUCCESS) ? sf_hash_bytes(out, wcslen(out) * 2) : 0;
            sf_log_step(cfg, P, 0, step, "format_aumid", rc, 0,
                        "i=%u,len=%u,h=%016llx,seh=0x%08lx",
                        (unsigned)i, (unsigned)len, (unsigned long long)h, (unsigned long)seh);
        }
    }

    /* 3. GetCurrentPackage* & OpenPackageInfoByFullName (unpackaged process) */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "current_pkg");
        if (!g_api.GetCurrentPackageFullName || !g_api.GetCurrentPackageFamilyName || !g_api.GetCurrentApplicationUserModelId) {
            sf_log_step(cfg, P, 0, step, "current_pkg", 0, 0, "skip=1");
        } else {
            WCHAR b[64];
            UINT32 l1 = 64, l2 = 64, l3 = 64;
            LONG r1 = g_api.GetCurrentPackageFullName(&l1, b);
            LONG r2 = g_api.GetCurrentPackageFamilyName(&l2, b);
            LONG r3 = g_api.GetCurrentApplicationUserModelId(&l3, b);
            volatile LONG r4 = 0;
            volatile DWORD seh4 = 0;
            SF_TRY {
                r4 = g_api.GetCurrentPackageFullName(NULL, NULL);
            } SF_CATCH(seh4) { r4 = -1; } SF_TRY_END;
            sf_log_step(cfg, P, 0, step, "current_pkg", r1, 0,
                        "r2=%ld,r3=%ld,r4=%ld,s4=0x%lx",
                        (long)r2, (long)r3, (long)r4, (unsigned long)seh4);
        }

        step++;
        sf_set_ctx(cfg, P, 0, step, "open_pkg_info");
        if (!g_api.OpenPackageInfoByFullName || !g_api.ClosePackageInfo) {
            sf_log_step(cfg, P, 0, step, "open_pkg_info", 0, 0, "skip=1");
        } else {
            void *ref = NULL;
            LONG r1 = g_api.OpenPackageInfoByFullName(L"NonExistent.Pkg_1.0.0.0_x64__8wekyb3d8bbwe", 0, &ref);
            if (r1 == ERROR_SUCCESS && ref) g_api.ClosePackageInfo(ref);
            volatile LONG r2 = 0, r3 = 0, r4 = 0;
            volatile DWORD s2 = 0, s4 = 0;
            SF_TRY { r2 = g_api.OpenPackageInfoByFullName(NULL, 0, &ref); } SF_CATCH(s2) { r2 = -1; } SF_TRY_END;
            r3 = g_api.OpenPackageInfoByFullName(L"Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe", 1u, &ref);
            SF_TRY { r4 = g_api.ClosePackageInfo(NULL); } SF_CATCH(s4) { r4 = -1; } SF_TRY_END;
            sf_log_step(cfg, P, 0, step, "open_pkg_info", r1, 0,
                        "r2=%ld,s2=0x%lx,r3=%ld,r4=%ld,s4=0x%lx",
                        (long)r2, (unsigned long)s2, (long)r3, (long)r4, (unsigned long)s4);
        }
    }

    /* 4. kernelbase_state_ext: OpenState / CloseState / GetStateVersion */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "state_ext");
        if (!g_api.OpenState || !g_api.CloseState) {
            sf_log_step(cfg, P, 0, step, "state_ext", 0, 0, "skip=1");
        } else {
            sf_gle_arm();
            HANDLE hs = g_api.OpenState();
            DWORD g1 = sf_gle_read();
            if (hs) g_api.CloseState(hs);
            volatile BOOL bc = FALSE;
            volatile DWORD g2 = 0, seh2 = 0;
            sf_gle_arm();
            SF_TRY {
                bc = g_api.CloseState(NULL);
                g2 = sf_gle_read();
            } SF_CATCH(seh2) { bc = FALSE; } SF_TRY_END;
            sf_log_step(cfg, P, 0, step, "state_ext", hs != NULL ? 1 : 0, g1,
                        "cnull=%d,g2=%lu,s2=0x%lx", bc ? 1 : 0, (unsigned long)g2, (unsigned long)seh2);
        }
    }

    /* 5. kernelbase_internal_ext: PcwCreateQuery / PcwRemoveQueryItem */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "pcw_query");
        if (!g_api.PcwCreateQuery) {
            sf_log_step(cfg, P, 0, step, "pcw_query", 0, 0, "skip=1");
        } else {
            HANDLE hq = NULL;
            volatile P8_NTSTATUS st1 = 0, st2 = 0;
            volatile DWORD seh = 0;
            SF_TRY {
                st1 = g_api.PcwCreateQuery(&hq, NULL);
                if (st1 == 0 && hq) {
                    if (g_api.PcwRemoveQueryItem) st2 = g_api.PcwRemoveQueryItem(hq, 1u);
                    CloseHandle(hq);
                }
            } SF_CATCH(seh) { st1 = -1; } SF_TRY_END;
            sf_log_step(cfg, P, 0, step, "pcw_query", st1, 0,
                        "st2=0x%08lx,seh=0x%08lx", (unsigned long)st2, (unsigned long)seh);
        }
    }

    /* 6. kernelbase_p3_ext: DeriveCapabilitySidsFromName & DnsHostnameToComputerNameExW */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "derive_cap_sid");
        if (!g_api.DeriveCapabilitySidsFromName) {
            sf_log_step(cfg, P, 0, step, "derive_cap_sid", 0, 0, "skip=1");
        } else {
            PSID *g_sids = NULL, *c_sids = NULL;
            DWORD g_cnt = 0, c_cnt = 0;
            sf_gle_arm();
            BOOL ok1 = g_api.DeriveCapabilitySidsFromName(L"internetClient", &g_sids, &g_cnt, &c_sids, &c_cnt);
            DWORD gle1 = sf_gle_read();
            uint64_t h = 0;
            if (ok1) {
                for (DWORD i = 0; i < c_cnt && c_sids; i++) {
                    if (c_sids[i]) {
                        h ^= sf_hash_bytes(c_sids[i], GetLengthSid(c_sids[i]));
                        LocalFree(c_sids[i]);
                    }
                }
                for (DWORD i = 0; i < g_cnt && g_sids; i++) {
                    if (g_sids[i]) {
                        h ^= sf_hash_bytes(g_sids[i], GetLengthSid(g_sids[i]));
                        LocalFree(g_sids[i]);
                    }
                }
                if (g_sids) LocalFree(g_sids);
                if (c_sids) LocalFree(c_sids);
            }
            PSID *g_s2 = NULL, *c_s2 = NULL;
            DWORD gc2 = 0, cc2 = 0;
            volatile BOOL ok2 = FALSE;
            volatile DWORD gle2 = 0, seh2 = 0;
            sf_gle_arm();
            SF_TRY {
                ok2 = g_api.DeriveCapabilitySidsFromName(NULL, &g_s2, &gc2, &c_s2, &cc2);
                gle2 = sf_gle_read();
            } SF_CATCH(seh2) { ok2 = FALSE; } SF_TRY_END;
            if (ok2) {
                for (DWORD i = 0; i < cc2 && c_s2; i++) if (c_s2[i]) LocalFree(c_s2[i]);
                for (DWORD i = 0; i < gc2 && g_s2; i++) if (g_s2[i]) LocalFree(g_s2[i]);
                if (g_s2) LocalFree(g_s2);
                if (c_s2) LocalFree(c_s2);
            }
            sf_log_step(cfg, P, 0, step, "derive_cap_sid", ok1 ? 1 : 0, gle1,
                        "gc=%lu,cc=%lu,h=%016llx,ok2=%d,g2=%lu,s2=0x%lx",
                        (unsigned long)g_cnt, (unsigned long)c_cnt,
                        (unsigned long long)h, ok2 ? 1 : 0, (unsigned long)gle2, (unsigned long)seh2);
        }

        step++;
        sf_set_ctx(cfg, P, 0, step, "dns_to_compname");
        if (!g_api.DnsHostnameToComputerNameExW) {
            sf_log_step(cfg, P, 0, step, "dns_to_compname", 0, 0, "skip=1");
        } else {
            WCHAR nb[32] = { 0 };
            DWORD sz = 32;
            sf_gle_arm();
            BOOL ok1 = g_api.DnsHostnameToComputerNameExW(L"my-host.example.com", nb, &sz);
            DWORD g1 = sf_gle_read();
            uint64_t h = ok1 ? sf_hash_bytes(nb, wcslen(nb) * 2) : 0;
            DWORD small_sz = 2;
            sf_gle_arm();
            BOOL ok2 = g_api.DnsHostnameToComputerNameExW(L"my-host.example.com", nb, &small_sz);
            DWORD g2 = sf_gle_read();
            sf_log_step(cfg, P, 0, step, "dns_to_compname", ok1 ? 1 : 0, g1,
                        "sz=%lu,h=%016llx,ok2=%d,g2=%lu,need=%lu",
                        (unsigned long)sz, (unsigned long long)h,
                        ok2 ? 1 : 0, (unsigned long)g2, (unsigned long)small_sz);
        }
    }

    /* 7. kernelbase_win10_sec: GetCachedSigningLevel & SetProcessValidCallTargets */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "win10_sec");
        if (!g_api.GetCachedSigningLevel || !g_api.SetProcessValidCallTargets) {
            sf_log_step(cfg, P, 0, step, "win10_sec", 0, 0, "skip=1");
        } else {
            ULONG flags = 0, level = 0;
            sf_gle_arm();
            BOOL ok1 = g_api.GetCachedSigningLevel(INVALID_HANDLE_VALUE, &flags, &level, NULL, NULL, NULL);
            DWORD g1 = sf_gle_read();
            P8_CFG_CALL_TARGET_INFO ci = { 0, 1 };
            volatile BOOL ok2 = FALSE;
            volatile DWORD g2 = 0, seh2 = 0;
            sf_gle_arm();
            SF_TRY {
                ok2 = g_api.SetProcessValidCallTargets(INVALID_HANDLE_VALUE, NULL, 0, 1, &ci);
                g2 = sf_gle_read();
            } SF_CATCH(seh2) { ok2 = FALSE; } SF_TRY_END;
            sf_log_step(cfg, P, 0, step, "win10_sec", ok1 ? 1 : 0, g1,
                        "ok2=%d,g2=%lu,s2=0x%lx", ok2 ? 1 : 0, (unsigned long)g2, (unsigned long)seh2);
        }
    }

    /* 8. kernel32_sysinfo & kuser (deterministic normalized checks only!) */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "sysinfo_kuser");
        SYSTEM_INFO si;
        memset(&si, 0, sizeof(si));
        GetSystemInfo(&si);
        int page_ok = (si.dwPageSize == 4096u) ? 1 : 0;
        int pf_cmpx = IsProcessorFeaturePresent(PF_COMPARE_EXCHANGE_DOUBLE) ? 1 : 0;
        int pf_bogus = IsProcessorFeaturePresent(250) ? 1 : 0;
        ULONGLONG t1 = GetTickCount64();
        ULONGLONG t2 = GetTickCount64();
        int mono = (t2 >= t1) ? 1 : 0;
        int uit_ok = 0;
        volatile DWORD uit_null_gle = 0, uit_seh = 0;
        if (g_api.QueryUnbiasedInterruptTime) {
            ULONGLONG u1 = 0, u2 = 0;
            BOOL b1 = g_api.QueryUnbiasedInterruptTime(&u1);
            BOOL b2 = g_api.QueryUnbiasedInterruptTime(&u2);
            uit_ok = (b1 && b2 && u2 >= u1) ? 1 : 0;
            sf_gle_arm();
            SF_TRY {
                BOOL b3 = g_api.QueryUnbiasedInterruptTime(NULL);
                uit_null_gle = b3 ? 0 : sf_gle_read();
            } SF_CATCH(uit_seh) { uit_null_gle = 0; } SF_TRY_END;
        }
        int rtl_ver_ok = 0;
        if (g_api.RtlGetVersion) {
            OSVERSIONINFOEXW rv;
            memset(&rv, 0, sizeof(rv));
            rv.dwOSVersionInfoSize = sizeof(rv);
            if (g_api.RtlGetVersion(&rv) == 0 && rv.dwMajorVersion >= 10)
                rtl_ver_ok = 1;
        }
        OSVERSIONINFOEXW vi;
        memset(&vi, 0, sizeof(vi));
        vi.dwOSVersionInfoSize = sizeof(vi);
        vi.dwMajorVersion = 6;
        vi.dwMinorVersion = 0;
        ULONGLONG cm = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
        cm = VerSetConditionMask(cm, VER_MINORVERSION, VER_GREATER_EQUAL);
        BOOL v_ok = VerifyVersionInfoW(&vi, VER_MAJORVERSION | VER_MINORVERSION, cm);
        vi.dwMajorVersion = 99;
        sf_gle_arm();
        BOOL v_hi = VerifyVersionInfoW(&vi, VER_MAJORVERSION, VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL));
        DWORD v_hi_gle = sf_gle_read();
        volatile BOOL fw_null = FALSE;
        volatile DWORD fw_gle = 0, fw_seh = 0;
        if (g_api.GetFirmwareType) {
            sf_gle_arm();
            SF_TRY {
                fw_null = g_api.GetFirmwareType(NULL);
                fw_gle = sf_gle_read();
            } SF_CATCH(fw_seh) { fw_null = FALSE; } SF_TRY_END;
        }
        sf_log_step(cfg, P, 0, step, "sysinfo_kuser", page_ok, v_hi_gle,
                    "cmpx=%d,bog=%d,mono=%d,uit=%d,un=%lu,us=0x%lx,rv=%d,vok=%d,vhi=%d,fwn=%d,fwg=%lu,fws=0x%lx",
                    pf_cmpx, pf_bogus, mono, uit_ok, (unsigned long)uit_null_gle, (unsigned long)uit_seh,
                    rtl_ver_ok, v_ok ? 1 : 0, v_hi ? 1 : 0, fw_null ? 1 : 0,
                    (unsigned long)fw_gle, (unsigned long)fw_seh);
    }

    /* 9. kernel32_more: GetFinalPathNameByHandleW & ReOpenFile boundary */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "k32_more_file");
        WCHAR fp[MAX_PATH], outp[MAX_PATH];
        make_tmp_path(fp, MAX_PATH, L"k32more_s1.bin");
        write_all_file(fp, "abcd", 4);
        HANDLE hf = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD fp_len = 0, fp_bad_gle = 0;
        int reopen_ok = 0, suffix_ok = 0;
        if (hf != INVALID_HANDLE_VALUE) {
            fp_len = GetFinalPathNameByHandleW(hf, outp, MAX_PATH, FILE_NAME_NORMALIZED);
            if (fp_len > 0 && fp_len < MAX_PATH && wcsstr(outp, L"k32more_s1.bin") != NULL)
                suffix_ok = 1;
            HANDLE h2 = ReOpenFile(hf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
            if (h2 != INVALID_HANDLE_VALUE) {
                char rd[4] = { 0 };
                DWORD nr = 0;
                reopen_ok = (ReadFile(h2, rd, 4, &nr, NULL) && nr == 4 && memcmp(rd, "abcd", 4) == 0) ? 1 : 0;
                CloseHandle(h2);
            }
            CloseHandle(hf);
        }
        sf_gle_arm();
        DWORD bad_r = GetFinalPathNameByHandleW(INVALID_HANDLE_VALUE, outp, MAX_PATH, 0);
        fp_bad_gle = sf_gle_read();
        DeleteFileW(fp);
        sf_log_step(cfg, P, 0, step, "k32_more_file", suffix_ok, fp_bad_gle,
                    "reopen=%d,badr=%lu", reopen_ok, (unsigned long)bad_r);
    }

    /* 10. perflib: PerfStartProvider / SetCounterSetInfo / Create/Query/Set/DeleteInstance / Stop */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "perflib_s1");
        if (!g_api.PerfStartProvider || !g_api.PerfStopProvider || !g_api.PerfSetCounterSetInfo ||
            !g_api.PerfCreateInstance || !g_api.PerfDeleteInstance || !g_api.PerfSetULongCounterValue) {
            sf_log_step(cfg, P, 0, step, "perflib_s1", 0, 0, "skip=1");
        } else {
            GUID prov = make_test_guid(1, 1);
            GUID cset = make_test_guid(1, 2);
            HANDLE hp = NULL;
            volatile ULONG r_null = 0;
            volatile DWORD seh_n = 0;
            SF_TRY { r_null = g_api.PerfStartProvider(NULL, NULL, &hp); } SF_CATCH(seh_n) { r_null = 9998u; } SF_TRY_END;
            ULONG r_start = g_api.PerfStartProvider(&prov, NULL, &hp);
            P8_PERF_TEMPLATE_2 tpl;
            init_perf_template(&tpl, &prov, &cset);
            ULONG r_short = (r_start == ERROR_SUCCESS)
                ? g_api.PerfSetCounterSetInfo(hp, &tpl.hdr, 8u) : 9999u;
            ULONG r_set = (r_start == ERROR_SUCCESS)
                ? g_api.PerfSetCounterSetInfo(hp, &tpl.hdr, (ULONG)sizeof(tpl)) : 9999u;
            P8_PERF_COUNTERSET_INSTANCE *inst = (r_set == ERROR_SUCCESS)
                ? g_api.PerfCreateInstance(hp, &cset, L"inst0", 10u) : NULL;
            ULONG r_val = inst ? g_api.PerfSetULongCounterValue(hp, inst, 1u, 42u) : 9999u;
            ULONG r_inc = (inst && g_api.PerfIncrementULongCounterValue)
                ? g_api.PerfIncrementULongCounterValue(hp, inst, 1u, 5u) : 9999u;
            ULONG r_dec = (inst && g_api.PerfDecrementULongCounterValue)
                ? g_api.PerfDecrementULongCounterValue(hp, inst, 1u, 2u) : 9999u;
            ULONG r_badid = inst ? g_api.PerfSetULongCounterValue(hp, inst, 999u, 1u) : 9999u;
            P8_PERF_COUNTERSET_INSTANCE *q = (inst && g_api.PerfQueryInstance)
                ? g_api.PerfQueryInstance(hp, &cset, L"inst0", 10u) : NULL;
            int q_match = (inst && q == inst) ? 1 : 0;
            ULONG r_del = inst ? g_api.PerfDeleteInstance(hp, inst) : 9999u;
            ULONG r_stop = (r_start == ERROR_SUCCESS) ? g_api.PerfStopProvider(hp) : 9999u;
            volatile ULONG r_stop_bad = 0;
            volatile DWORD seh_sb = 0;
            SF_TRY { r_stop_bad = g_api.PerfStopProvider(NULL); } SF_CATCH(seh_sb) { r_stop_bad = 9998u; } SF_TRY_END;
            sf_log_step(cfg, P, 0, step, "perflib_s1", r_start, 0,
                        "rn=%lu,sn=0x%lx,rs=%lu,rset=%lu,in=%d,rv=%lu,ri=%lu,rc=%lu,rb=%lu,qm=%d,rd=%lu,rp=%lu,rpb=%lu,ssb=0x%lx",
                        (unsigned long)r_null, (unsigned long)seh_n, (unsigned long)r_short, (unsigned long)r_set,
                        inst != NULL ? 1 : 0, (unsigned long)r_val, (unsigned long)r_inc, (unsigned long)r_dec,
                        (unsigned long)r_badid, q_match, (unsigned long)r_del,
                        (unsigned long)r_stop, (unsigned long)r_stop_bad, (unsigned long)seh_sb);
        }
    }

    /* 11. version: VerQueryValueW on valid synthetic VS_VERSION_INFO & VerLanguageNameW */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "version_s1");
        if (!g_api.VerQueryValueW || !g_api.VerLanguageNameW || !g_api.GetFileVersionInfoSizeExW) {
            sf_log_step(cfg, P, 0, step, "version_s1", 0, 0, "skip=1");
        } else {
            uint8_t vblob[1024];
            memset(vblob, 0, sizeof(vblob));
            size_t vlen = build_seed_vs_version_info(vblob, sizeof(vblob));
            (void)vlen;
            void *p1 = NULL, *p2 = NULL, *p3 = NULL;
            UINT l1 = 0, l2 = 0, l3 = 0;
            BOOL ok1 = g_api.VerQueryValueW(vblob, L"\\", &p1, &l1);
            BOOL ok2 = g_api.VerQueryValueW(vblob, L"\\StringFileInfo\\040904b0\\CompanyName", &p2, &l2);
            BOOL ok3 = g_api.VerQueryValueW(vblob, L"\\VarFileInfo\\Translation", &p3, &l3);
            BOOL ok_miss = g_api.VerQueryValueW(vblob, L"\\StringFileInfo\\040904b0\\NoSuchKey", &p3, &l3);
            uint64_t h = 0;
            if (ok1 && p1 && l1 == 52u) h ^= sf_hash_bytes(p1, l1);
            if (ok2 && p2 && l2 > 0 && l2 < 64u) h ^= sf_hash_bytes(p2, l2 * 2u);
            WCHAR lang[64] = { 0 };
            DWORD lret = g_api.VerLanguageNameW(0x0409u, lang, 64);
            DWORD hdummy = 0;
            sf_gle_arm();
            DWORD missing_sz = g_api.GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL,
                                                               L"C:\\no_such_p8r2_file_xyz.dll", &hdummy);
            DWORD missing_gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step, "version_s1", ok1 && ok2 && ok3 ? 1 : 0, missing_gle,
                        "l1=%u,l2=%u,miss=%d,lret=%d,msz=%lu,h=%016llx",
                        (unsigned)l1, (unsigned)l2, ok_miss ? 1 : 0,
                        lret > 0 ? 1 : 0, (unsigned long)missing_sz, (unsigned long long)h);
        }
    }

    /* 12. shobj: CreateBoundaryDescriptorW / AddSIDToBoundaryDescriptor / PrivateNamespace */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "shobj_ns");
        if (!g_api.CreateBoundaryDescriptorW || !g_api.AddSIDToBoundaryDescriptor ||
            !g_api.DeleteBoundaryDescriptor || !g_api.CreatePrivateNamespaceW ||
            !g_api.OpenPrivateNamespaceW || !g_api.ClosePrivateNamespace) {
            sf_log_step(cfg, P, 0, step, "shobj_ns", 0, 0, "skip=1");
        } else {
            WCHAR bd_name[64], ns_name[64];
            DWORD pid = GetCurrentProcessId();
            _snwprintf(bd_name, 64, L"P8R2_BD_%lu", (unsigned long)pid);
            _snwprintf(ns_name, 64, L"P8R2_NS_%lu", (unsigned long)pid);
            sf_gle_arm();
            HANDLE bd_bad = g_api.CreateBoundaryDescriptorW(L"", 0);
            DWORD g_bad = sf_gle_read();
            if (bd_bad) g_api.DeleteBoundaryDescriptor(bd_bad);
            HANDLE bd = g_api.CreateBoundaryDescriptorW(bd_name, 0);
            BYTE sid[SECURITY_MAX_SID_SIZE];
            DWORD sid_sz = sizeof(sid);
            BOOL sid_ok = CreateWellKnownSid(WinWorldSid, NULL, sid, &sid_sz);
            BOOL add_ok = (bd && sid_ok) ? g_api.AddSIDToBoundaryDescriptor(&bd, sid) : FALSE;
            HANDLE ns1 = (bd && add_ok) ? g_api.CreatePrivateNamespaceW(NULL, bd, ns_name) : NULL;
            HANDLE ns2 = (ns1) ? g_api.OpenPrivateNamespaceW(bd, ns_name) : NULL;
            int open_ok = (ns2 != NULL) ? 1 : 0;
            if (ns2) g_api.ClosePrivateNamespace(ns2, 0);
            if (ns1) g_api.ClosePrivateNamespace(ns1, PRIVATE_NAMESPACE_FLAG_DESTROY);
            if (bd) g_api.DeleteBoundaryDescriptor(bd);
            sf_log_step(cfg, P, 0, step, "shobj_ns", ns1 != NULL ? 1 : 0, g_bad,
                        "bdbad=%d,add=%d,open=%d", bd_bad != NULL ? 1 : 0,
                        add_ok ? 1 : 0, open_ok);
        }
    }

    /* 13. loader / loader_builtin / builtin_programs safe queries */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "loader_apiset");
        HMODULE hm = NULL;
        BOOL gm_ok = GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCWSTR)(uintptr_t)kbase_app_stage1, &hm);
        sf_gle_arm();
        FARPROC bad_proc = GetProcAddress(GetModuleHandleA("kernel32.dll"), "NoSuchExport_P8R2_1440");
        DWORD bad_proc_gle = sf_gle_read();
        int apiset_k32 = -1, apiset_bog = -1;
        if (g_api.ApiSetQueryApiSetPresence) {
            static WCHAR kKnown[] = L"api-ms-win-core-synch-l1-2-0";
            static WCHAR kBogus[] = L"api-ms-win-nonexistent-p8r2-l1-1-0";
            P8_UNICODE_STRING u1 = { (USHORT)(wcslen(kKnown) * 2), (USHORT)((wcslen(kKnown) + 1) * 2), kKnown };
            P8_UNICODE_STRING u2 = { (USHORT)(wcslen(kBogus) * 2), (USHORT)((wcslen(kBogus) + 1) * 2), kBogus };
            BOOLEAN p1 = 0, p2 = 0;
            if (g_api.ApiSetQueryApiSetPresence(&u1, &p1) == 0) apiset_k32 = p1 ? 1 : 0;
            if (g_api.ApiSetQueryApiSetPresence(&u2, &p2) == 0) apiset_bog = p2 ? 1 : 0;
        }
        int impl_k32 = -1;
        if (g_api.IsApiSetImplemented)
            impl_k32 = g_api.IsApiSetImplemented("api-ms-win-core-synch-l1-2-0") ? 1 : 0;
        /* Safe non-spawning builtin_programs probe: LoadLibraryExW on nonexistent builtin */
        sf_gle_arm();
        HMODULE bad_dll = LoadLibraryExW(L"no_such_p8r2_builtin_1440.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
        DWORD bad_dll_gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step, "loader_apiset", gm_ok && hm != NULL ? 1 : 0, bad_proc_gle,
                    "bp=%d,as1=%d,as2=%d,imp=%d,bd=%d,bdg=%lu",
                    bad_proc != NULL ? 1 : 0, apiset_k32, apiset_bog, impl_k32,
                    bad_dll != NULL ? 1 : 0, (unsigned long)bad_dll_gle);
    }
}

static void kbase_app_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "kbase_app";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0xA001ULL);

    HANDLE prov_slots[4] = { NULL, NULL, NULL, NULL };
    GUID   prov_guids[4];
    GUID   cset_guids[4];
    int    cset_ready[4] = { 0, 0, 0, 0 };
    P8_PERF_COUNTERSET_INSTANCE *inst_slots[4] = { NULL, NULL, NULL, NULL };
    HANDLE q_slots[2] = { NULL, NULL };

    for (uint32_t i = 0; i < 4; i++) {
        prov_guids[i] = make_test_guid(10u + (uint32_t)seed, i * 2u);
        cset_guids[i] = make_test_guid(10u + (uint32_t)seed, i * 2u + 1u);
    }

    for (uint32_t step = 1; step <= cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 7u;
        uint32_t s  = sf_rng_u32(&rng) % 4u;

        if (op == 0) {
            /* Start provider + set counterset */
            sf_set_ctx(cfg, P, seed, step, "perf_start");
            if (!g_api.PerfStartProvider || !g_api.PerfSetCounterSetInfo) {
                sf_log_step(cfg, P, seed, step, "perf_start", 0, 0, "skip=1");
                continue;
            }
            if (!prov_slots[s]) {
                ULONG r1 = g_api.PerfStartProvider(&prov_guids[s], NULL, &prov_slots[s]);
                ULONG r2 = 9999u;
                if (r1 == ERROR_SUCCESS && prov_slots[s]) {
                    P8_PERF_TEMPLATE_2 tpl;
                    init_perf_template(&tpl, &prov_guids[s], &cset_guids[s]);
                    r2 = g_api.PerfSetCounterSetInfo(prov_slots[s], &tpl.hdr, (ULONG)sizeof(tpl));
                    if (r2 == ERROR_SUCCESS) cset_ready[s] = 1;
                }
                sf_log_step(cfg, P, seed, step, "perf_start", r1, 0, "s=%u,r2=%lu", s, (unsigned long)r2);
            } else {
                /* Duplicate start on same GUID */
                HANDLE dup = NULL;
                ULONG r1 = g_api.PerfStartProvider(&prov_guids[s], NULL, &dup);
                if (r1 == ERROR_SUCCESS && dup && g_api.PerfStopProvider) g_api.PerfStopProvider(dup);
                sf_log_step(cfg, P, seed, step, "perf_start", r1, 0, "s=%u,dup=1", s);
            }
        } else if (op == 1) {
            /* Create instance */
            sf_set_ctx(cfg, P, seed, step, "perf_create_inst");
            if (!g_api.PerfCreateInstance || !g_api.PerfDeleteInstance) {
                sf_log_step(cfg, P, seed, step, "perf_create_inst", 0, 0, "skip=1");
                continue;
            }
            if (prov_slots[s] && cset_ready[s] && !inst_slots[s]) {
                WCHAR iname[32];
                _snwprintf(iname, 32, L"i_%u_%u", (unsigned)s, (unsigned)(step & 7u));
                sf_gle_arm();
                inst_slots[s] = g_api.PerfCreateInstance(prov_slots[s], &cset_guids[s], iname, 100u + s);
                sf_log_step(cfg, P, seed, step, "perf_create_inst",
                            inst_slots[s] != NULL ? 1 : 0, sf_gle_read(), "s=%u", s);
            } else {
                sf_log_step(cfg, P, seed, step, "perf_create_inst", -1, 0, "s=%u,st=0", s);
            }
        } else if (op == 2) {
            /* Mutate counter value */
            sf_set_ctx(cfg, P, seed, step, "perf_set_val");
            if (!g_api.PerfSetULongCounterValue || !g_api.PerfSetULongLongCounterValue) {
                sf_log_step(cfg, P, seed, step, "perf_set_val", 0, 0, "skip=1");
                continue;
            }
            if (prov_slots[s] && inst_slots[s]) {
                ULONG cid = (sf_rng_u32(&rng) % 3u) + 1u; /* 1, 2, or invalid 3 */
                ULONG rc = (cid == 2u)
                    ? g_api.PerfSetULongLongCounterValue(prov_slots[s], inst_slots[s], cid, sf_rng_u64(&rng))
                    : g_api.PerfSetULongCounterValue(prov_slots[s], inst_slots[s], cid, sf_rng_u32(&rng));
                sf_log_step(cfg, P, seed, step, "perf_set_val", rc, 0, "s=%u,cid=%lu", s, (unsigned long)cid);
            } else {
                sf_log_step(cfg, P, seed, step, "perf_set_val", -1, 0, "s=%u,st=0", s);
            }
        } else if (op == 3) {
            /* Delete instance or stop provider (including post-delete query) */
            sf_set_ctx(cfg, P, seed, step, "perf_teardown");
            if (!g_api.PerfDeleteInstance || !g_api.PerfStopProvider) {
                sf_log_step(cfg, P, seed, step, "perf_teardown", 0, 0, "skip=1");
                continue;
            }
            if (prov_slots[s] && inst_slots[s]) {
                ULONG rc = g_api.PerfDeleteInstance(prov_slots[s], inst_slots[s]);
                inst_slots[s] = NULL;
                sf_log_step(cfg, P, seed, step, "perf_teardown", rc, 0, "s=%u,k=inst", s);
            } else if (prov_slots[s]) {
                ULONG rc = g_api.PerfStopProvider(prov_slots[s]);
                prov_slots[s] = NULL;
                cset_ready[s] = 0;
                sf_log_step(cfg, P, seed, step, "perf_teardown", rc, 0, "s=%u,k=prov", s);
            } else {
                sf_log_step(cfg, P, seed, step, "perf_teardown", -1, 0, "s=%u,k=none", s);
            }
        } else if (op == 4) {
            /* Open / close PerfQueryHandle */
            uint32_t qs = s & 1u;
            sf_set_ctx(cfg, P, seed, step, "perf_query_h");
            if (!g_api.PerfOpenQueryHandle || !g_api.PerfCloseQueryHandle) {
                sf_log_step(cfg, P, seed, step, "perf_query_h", 0, 0, "skip=1");
                continue;
            }
            if (!q_slots[qs]) {
                ULONG rc = g_api.PerfOpenQueryHandle(NULL, &q_slots[qs]);
                sf_log_step(cfg, P, seed, step, "perf_query_h", rc, 0, "qs=%u,act=open", qs);
            } else {
                ULONG rc = g_api.PerfCloseQueryHandle(q_slots[qs]);
                q_slots[qs] = NULL;
                sf_log_step(cfg, P, seed, step, "perf_query_h", rc, 0, "qs=%u,act=close", qs);
            }
        } else if (op == 5) {
            /* AppModel Format -> Parse roundtrip with seeded identifiers */
            sf_set_ctx(cfg, P, seed, step, "aumid_rt");
            if (!g_api.FormatApplicationUserModelId || !g_api.ParseApplicationUserModelId) {
                sf_log_step(cfg, P, seed, step, "aumid_rt", 0, 0, "skip=1");
                continue;
            }
            WCHAR fam[64], app[32], aumid[128] = { 0 }, pf2[128] = { 0 }, ap2[128] = { 0 };
            _snwprintf(fam, 64, L"Pkg.%u_8wekyb3d8bbwe", (unsigned)(sf_rng_u32(&rng) % 100u));
            _snwprintf(app, 32, L"App.%u", (unsigned)(sf_rng_u32(&rng) % 100u));
            UINT32 l = 128, lp = 128, la = 128;
            LONG r1 = g_api.FormatApplicationUserModelId(fam, app, &l, aumid);
            LONG r2 = (r1 == ERROR_SUCCESS)
                ? g_api.ParseApplicationUserModelId(aumid, &lp, pf2, &la, ap2) : -1;
            int eq = (r2 == ERROR_SUCCESS && wcscmp(fam, pf2) == 0 && wcscmp(app, ap2) == 0) ? 1 : 0;
            sf_log_step(cfg, P, seed, step, "aumid_rt", r1, 0, "r2=%ld,eq=%d", (long)r2, eq);
        } else {
            /* BoundaryDescriptor create/add/delete */
            sf_set_ctx(cfg, P, seed, step, "bd_cycle");
            if (!g_api.CreateBoundaryDescriptorW || !g_api.AddSIDToBoundaryDescriptor || !g_api.DeleteBoundaryDescriptor) {
                sf_log_step(cfg, P, seed, step, "bd_cycle", 0, 0, "skip=1");
                continue;
            }
            WCHAR nm[48];
            _snwprintf(nm, 48, L"BD_%u_%u", (unsigned)seed, (unsigned)step);
            HANDLE bd = g_api.CreateBoundaryDescriptorW(nm, 0);
            BYTE sid[SECURITY_MAX_SID_SIZE];
            DWORD ssz = sizeof(sid);
            BOOL add_ok = FALSE;
            if (bd && CreateWellKnownSid(WinWorldSid, NULL, sid, &ssz))
                add_ok = g_api.AddSIDToBoundaryDescriptor(&bd, sid);
            if (bd) g_api.DeleteBoundaryDescriptor(bd);
            sf_log_step(cfg, P, seed, step, "bd_cycle", bd != NULL ? 1 : 0, 0, "add=%d", add_ok ? 1 : 0);
        }
    }

    /* Deterministic teardown with 0 leaked handles */
    for (uint32_t i = 0; i < 4; i++) {
        if (inst_slots[i] && prov_slots[i] && g_api.PerfDeleteInstance)
            g_api.PerfDeleteInstance(prov_slots[i], inst_slots[i]);
        if (prov_slots[i] && g_api.PerfStopProvider)
            g_api.PerfStopProvider(prov_slots[i]);
    }
    for (uint32_t i = 0; i < 2; i++) {
        if (q_slots[i] && g_api.PerfCloseQueryHandle)
            g_api.PerfCloseQueryHandle(q_slots[i]);
    }
}

static void kbase_app_stage3a(sf_config_t *cfg) {
    const char *P = "kbase_app";
    uint8_t base_ver[1024];
    memset(base_ver, 0, sizeof(base_ver));
    size_t base_len = build_seed_vs_version_info(base_ver, sizeof(base_ver));
    static const WCHAR *const kSub[] = {
        L"\\",
        L"\\StringFileInfo\\040904b0\\CompanyName",
        L"\\StringFileInfo\\040904b0\\FileVersion",
        L"\\VarFileInfo\\Translation"
    };

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A01ULL);

        for (uint32_t m = 0; m < 4; m++) {
            uint32_t step = 3000u + m;
            sf_set_ctx(cfg, P, seed, step, "mut_vs_ver");
            if (!g_api.VerQueryValueW) {
                sf_log_step(cfg, P, seed, step, "mut_vs_ver", 0, 0, "skip=1");
                continue;
            }
            /* Guarded buffer with zeroed truncation tail so valid lengths never read OOB */
            uint8_t buf[1024];
            memset(buf, 0, sizeof(buf));
            memcpy(buf, base_ver, base_len);
            size_t mlen = sf_mutate_blob(&rng, buf, base_len, 768);
            if (mlen < sizeof(buf))
                memset(buf + mlen, 0, sizeof(buf) - mlen);
            /* Always clamp root wLength to buffer cap so real Win11 VerQueryValueW cannot walk past stack */
            {
                uint16_t wl = 0;
                memcpy(&wl, buf, 2);
                if (wl > 768u) { wl = (uint16_t)mlen; memcpy(buf, &wl, 2); }
            }
            const WCHAR *sub = kSub[m & 3u];
            void *out = NULL;
            UINT olen = 0;
            volatile BOOL ok = FALSE;
            volatile DWORD seh = 0;
            SF_TRY {
                ok = g_api.VerQueryValueW(buf, sub, &out, &olen);
            } SF_CATCH(seh) {
                ok = FALSE;
            } SF_TRY_END;
            uint64_t h = 0;
            if (ok && seh == 0 && out && olen > 0) {
                uintptr_t p = (uintptr_t)out, lo = (uintptr_t)buf, hi = (uintptr_t)(buf + sizeof(buf));
                if (p >= lo && p < hi) {
                    size_t bytes = (m == 1 || m == 2) ? (size_t)olen * 2u : (size_t)olen;
                    size_t avail = (size_t)(hi - p);
                    if (bytes > avail) bytes = avail;
                    if (bytes > 256u) bytes = 256u;
                    h = sf_hash_bytes(out, bytes);
                }
            }
            sf_log_step(cfg, P, seed, step, "mut_vs_ver", ok ? 1 : 0, 0,
                        "m=%u,ol=%u,h=%016llx,seh=0x%08lx",
                        (unsigned)m, (unsigned)(ok ? olen : 0u),
                        (unsigned long long)h, (unsigned long)seh);
        }
    }
}

typedef struct KBaseMtCtx {
    volatile LONG stop;
    HANDLE        prov;
    GUID          cset;
} KBaseMtCtx;

static DWORD WINAPI kbase_mt_worker(LPVOID arg) {
    KBaseMtCtx *c = (KBaseMtCtx *)arg;
    DWORD tid = GetCurrentThreadId();
    WCHAR iname[32];
    _snwprintf(iname, 32, L"mt_%lu", (unsigned long)(tid & 0xFFFFu));
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (c->prov && g_api.PerfCreateInstance && g_api.PerfDeleteInstance && g_api.PerfSetULongCounterValue) {
            P8_PERF_COUNTERSET_INSTANCE *inst = g_api.PerfCreateInstance(c->prov, &c->cset, iname, tid);
            if (inst) {
                g_api.PerfSetULongCounterValue(c->prov, inst, 1u, 7u);
                g_api.PerfDeleteInstance(c->prov, inst);
            }
        }
        if (g_api.PackageIdFromFullName) {
            BYTE buf[256];
            UINT32 bl = sizeof(buf);
            g_api.PackageIdFromFullName(L"Contoso.Mt_1.0.0.0_x64__8wekyb3d8bbwe",
                                        PACKAGE_INFORMATION_BASIC, &bl, buf);
        }
    }
    return 0;
}

static void kbase_app_stage3b(sf_config_t *cfg) {
    KBaseMtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    GUID prov = make_test_guid(99, 1);
    ctx.cset  = make_test_guid(99, 2);
    if (g_api.PerfStartProvider && g_api.PerfSetCounterSetInfo) {
        if (g_api.PerfStartProvider(&prov, NULL, &ctx.prov) == ERROR_SUCCESS && ctx.prov) {
            P8_PERF_TEMPLATE_2 tpl;
            init_perf_template(&tpl, &prov, &ctx.cset);
            g_api.PerfSetCounterSetInfo(ctx.prov, &tpl.hdr, (ULONG)sizeof(tpl));
        }
    }
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, kbase_mt_worker, &ctx, 0, NULL);
    Sleep(100);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    if (ctx.prov && g_api.PerfStopProvider) g_api.PerfStopProvider(ctx.prov);
    sf_log_step(cfg, "kbase_app", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * POOL 2: k32_nls
 * ========================================================================= */

typedef struct CalEnumCtx {
    uint32_t count;
    uint64_t hash;
} CalEnumCtx;

static BOOL CALLBACK p8_cal_enum_cb(LPWSTR str, CALID calid, LPWSTR reserved, LPARAM lparam) {
    (void)reserved;
    CalEnumCtx *c = (CalEnumCtx *)lparam;
    c->count++;
    c->hash ^= (uint64_t)calid * 0x9E3779B9ULL;
    if (str) c->hash ^= sf_hash_bytes(str, wcslen(str) * 2u);
    return TRUE;
}

static void k32_nls_stage1(sf_config_t *cfg) {
    const char *P = "k32_nls";
    uint32_t step = 0;

    /* 1. CompareStringEx & CompareStringOrdinal */
    {
        static const struct { LPCWSTR loc; DWORD fl; LPCWSTR a; LPCWSTR b; } kCmp[] = {
            { L"en-US", 0,              L"apple",   L"Apple"   },
            { L"en-US", NORM_IGNORECASE,L"apple",   L"Apple"   },
            { L"en-US", NORM_IGNORECASE,L"caf\x00e9", L"CAFE"  },
            { L"en-US", NORM_IGNORENONSPACE | NORM_IGNORECASE, L"caf\x00e9", L"CAFE" },
            { L"tr-TR", NORM_IGNORECASE,L"I",       L"\x0131"  },
            { L"de-DE", 0,              L"strasse", L"stra\x00dfe" },
            { L"",      0,              L"abc",     L"abc"     },
            { L"xx-INVALID-99", 0,      L"a",       L"b"       },
        };
        for (size_t i = 0; i < sizeof(kCmp) / sizeof(kCmp[0]); i++) {
            step++;
            sf_set_ctx(cfg, P, 0, step, "cmp_str_ex");
            if (!g_api.CompareStringEx) {
                sf_log_step(cfg, P, 0, step, "cmp_str_ex", 0, 0, "skip=1");
                continue;
            }
            sf_gle_arm();
            int r = g_api.CompareStringEx(kCmp[i].loc, kCmp[i].fl, kCmp[i].a, -1, kCmp[i].b, -1, NULL, NULL, 0);
            sf_log_step(cfg, P, 0, step, "cmp_str_ex", r, sf_gle_read(), "i=%u", (unsigned)i);
        }

        step++;
        sf_set_ctx(cfg, P, 0, step, "cmp_ordinal");
        if (!g_api.CompareStringOrdinal) {
            sf_log_step(cfg, P, 0, step, "cmp_ordinal", 0, 0, "skip=1");
        } else {
            int r1 = g_api.CompareStringOrdinal(L"AbC", -1, L"abc", -1, FALSE);
            int r2 = g_api.CompareStringOrdinal(L"AbC", -1, L"abc", -1, TRUE);
            int r3 = g_api.CompareStringOrdinal(L"abc", 2, L"abz", 2, FALSE);
            volatile int r4 = 0;
            volatile DWORD g4 = 0, s4 = 0;
            sf_gle_arm();
            SF_TRY {
                r4 = g_api.CompareStringOrdinal(NULL, 1, L"a", 1, FALSE);
                g4 = sf_gle_read();
            } SF_CATCH(s4) { r4 = -1; } SF_TRY_END;
            sf_log_step(cfg, P, 0, step, "cmp_ordinal", r1, g4,
                        "r2=%d,r3=%d,r4=%d,s4=0x%lx", r2, r3, r4, (unsigned long)s4);
        }
    }

    /* 2. LCMapStringEx */
    {
        static const struct { LPCWSTR loc; DWORD fl; LPCWSTR src; } kMap[] = {
            { L"en-US", LCMAP_UPPERCASE, L"Hello World 123" },
            { L"en-US", LCMAP_LOWERCASE, L"HELLO WORLD 123" },
            { L"tr-TR", LCMAP_UPPERCASE, L"istanbul"        },
            { L"ja-JP", LCMAP_HALFWIDTH, L"\xFF21\xFF22\xFF11" },
            { L"en-US", LCMAP_SORTKEY,   L"Alpha"           },
            { L"en-US", LCMAP_UPPERCASE | LCMAP_LOWERCASE, L"x" }, /* invalid flag combo */
        };
        for (size_t i = 0; i < sizeof(kMap) / sizeof(kMap[0]); i++) {
            step++;
            sf_set_ctx(cfg, P, 0, step, "lcmap_ex");
            if (!g_api.LCMapStringEx) {
                sf_log_step(cfg, P, 0, step, "lcmap_ex", 0, 0, "skip=1");
                continue;
            }
            WCHAR dst[128];
            memset(dst, 0, sizeof(dst));
            sf_gle_arm();
            int r = g_api.LCMapStringEx(kMap[i].loc, kMap[i].fl, kMap[i].src, -1,
                                        dst, (kMap[i].fl & LCMAP_SORTKEY) ? (int)sizeof(dst) : 128,
                                        NULL, NULL, 0);
            DWORD g = sf_gle_read();
            uint64_t h = (r > 0)
                ? sf_hash_bytes(dst, (kMap[i].fl & LCMAP_SORTKEY) ? (size_t)r : (size_t)r * 2u)
                : 0;
            sf_log_step(cfg, P, 0, step, "lcmap_ex", r, g, "i=%u,h=%016llx",
                        (unsigned)i, (unsigned long long)h);
        }
    }

    /* 3. GetLocaleInfoEx / GetCalendarInfoEx / EnumCalendarInfoExEx / kernel32_nls_cal_ext */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "locale_cal_info");
        if (!g_api.GetLocaleInfoEx || !g_api.GetCalendarInfoEx || !g_api.EnumCalendarInfoExEx) {
            sf_log_step(cfg, P, 0, step, "locale_cal_info", 0, 0, "skip=1");
        } else {
            WCHAR loc_out[64] = { 0 }, cal_out[64] = { 0 };
            int r1 = g_api.GetLocaleInfoEx(L"en-US", LOCALE_SISO639LANGNAME, loc_out, 64);
            int r2 = g_api.GetCalendarInfoEx(L"en-US", CAL_GREGORIAN, NULL, CAL_SMONTHNAME1, cal_out, 64, NULL);
            CalEnumCtx ectx = { 0, 0 };
            BOOL r3 = g_api.EnumCalendarInfoExEx(p8_cal_enum_cb, L"en-US", CAL_GREGORIAN, NULL,
                                                 CAL_SMONTHNAME1, (LPARAM)&ectx);
            uint64_t h = sf_hash_bytes(loc_out, r1 > 0 ? (size_t)r1 * 2u : 0) ^
                         sf_hash_bytes(cal_out, r2 > 0 ? (size_t)r2 * 2u : 0) ^ ectx.hash;
            sf_log_step(cfg, P, 0, step, "locale_cal_info", r1, 0,
                        "r2=%d,r3=%d,ec=%u,h=%016llx",
                        r2, r3 ? 1 : 0, (unsigned)ectx.count, (unsigned long long)h);
        }

        step++;
        sf_set_ctx(cfg, P, 0, step, "cal_ext");
        if (!g_api.GetDurationFormatEx || !g_api.GetCalendarDaysInMonth ||
            !g_api.ConvertSystemTimeToCalDateTime || !g_api.ConvertCalDateTimeToSystemTime) {
            sf_log_step(cfg, P, 0, step, "cal_ext", 0, 0, "skip=1");
        } else {
            WCHAR dur[64] = { 0 };
            int dr = g_api.GetDurationFormatEx(L"en-US", 0, NULL, 36610000000ULL, L"hh:mm:ss", dur, 64);
            UINT d_feb24 = g_api.GetCalendarDaysInMonth(CAL_GREGORIAN, 2, 2024, 1);
            UINT d_feb23 = g_api.GetCalendarDaysInMonth(CAL_GREGORIAN, 2, 2023, 1);
            SYSTEMTIME st = { 2024, 2, 4, 29, 12, 30, 45, 0 }, st2;
            P8_CALDATETIME cdt;
            memset(&cdt, 0, sizeof(cdt));
            memset(&st2, 0, sizeof(st2));
            BOOL c1 = g_api.ConvertSystemTimeToCalDateTime(&st, CAL_GREGORIAN, &cdt);
            BOOL c2 = c1 ? g_api.ConvertCalDateTimeToSystemTime(&cdt, &st2) : FALSE;
            int rt_eq = (c2 && st2.wYear == 2024 && st2.wMonth == 2 && st2.wDay == 29) ? 1 : 0;
            uint64_t h = (dr > 0) ? sf_hash_bytes(dur, (size_t)dr * 2u) : 0;
            sf_log_step(cfg, P, 0, step, "cal_ext", dr, 0,
                        "f24=%u,f23=%u,rt=%d,h=%016llx",
                        d_feb24, d_feb23, rt_eq, (unsigned long long)h);
        }
    }

    /* 4. IdnToAscii / IdnToUnicode / IdnToNameprepUnicode */
    {
        static const WCHAR *const kIdn[] = {
            L"m\x00fcnchen.de",
            L"xn--mnchen-3ya.de",
            L"example.com",
            L"\x65E5\x672C\x8A9E.jp",
            L"-bad-.example",
            L""
        };
        for (size_t i = 0; i < sizeof(kIdn) / sizeof(kIdn[0]); i++) {
            step++;
            sf_set_ctx(cfg, P, 0, step, "idn_conv");
            if (!g_api.IdnToAscii || !g_api.IdnToUnicode || !g_api.IdnToNameprepUnicode) {
                sf_log_step(cfg, P, 0, step, "idn_conv", 0, 0, "skip=1");
                continue;
            }
            WCHAR asc[128] = { 0 }, uni[128] = { 0 }, np[128] = { 0 };
            DWORD fl = (i == 4) ? IDN_USE_STD3_ASCII_RULES : 0u;
            sf_gle_arm();
            int ra = g_api.IdnToAscii(fl, kIdn[i], -1, asc, 128);
            DWORD ga = sf_gle_read();
            int ru = (ra > 0) ? g_api.IdnToUnicode(0, asc, -1, uni, 128) : 0;
            int rn = g_api.IdnToNameprepUnicode(0, kIdn[i], -1, np, 128);
            uint64_t h = (ra > 0 ? sf_hash_bytes(asc, (size_t)ra * 2u) : 0) ^
                         (ru > 0 ? sf_hash_bytes(uni, (size_t)ru * 2u) : 0) ^
                         (rn > 0 ? sf_hash_bytes(np, (size_t)rn * 2u) : 0);
            sf_log_step(cfg, P, 0, step, "idn_conv", ra, ga,
                        "i=%u,ru=%d,rn=%d,h=%016llx",
                        (unsigned)i, ru, rn, (unsigned long long)h);
        }
    }

    /* 5. MultiByteToWideChar / WideCharToMultiByte (UTF-8 / CP932 / CP936 / CP1252 / surrogates) */
    {
        static const struct { UINT cp; DWORD fl; const uint8_t bytes[12]; int len; } kMb[] = {
            { CP_UTF8, 0,                    { 'A', 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x98, 0x80 }, 10 },
            { CP_UTF8, MB_ERR_INVALID_CHARS, { 0xC0, 0xAF, 'x' }, 3 },                   /* overlong */
            { CP_UTF8, MB_ERR_INVALID_CHARS, { 0xED, 0xA0, 0x80 }, 3 },                  /* UTF-8 surrogate */
            { CP_UTF8, 0,                    { 0xFF, 0xFE, 'A' }, 3 },                   /* replacement */
            { 932,     0,                    { 0x82, 0xA0, 0x82, 0xA2, '!' }, 5 },       /* Shift-JIS */
            { 936,     0,                    { 0xD6, 0xD0, 0xCE, 0xC4 }, 4 },            /* GBK */
            { 1252,    0,                    { 0x80, 0x93, 0xE9, 0xFF }, 4 },            /* CP1252 */
            { 99999,   0,                    { 'a', 'b' }, 2 },                          /* invalid CP */
        };
        for (size_t i = 0; i < sizeof(kMb) / sizeof(kMb[0]); i++) {
            step++;
            sf_set_ctx(cfg, P, 0, step, "mb_wc");
            WCHAR wbuf[32] = { 0 };
            char  mbuf[64] = { 0 };
            sf_gle_arm();
            int nw = MultiByteToWideChar(kMb[i].cp, kMb[i].fl, (const char *)kMb[i].bytes, kMb[i].len, wbuf, 32);
            DWORD gw = sf_gle_read();
            int nm = 0;
            if (nw > 0) {
                DWORD wfl = (kMb[i].cp == CP_UTF8 && (kMb[i].fl & MB_ERR_INVALID_CHARS)) ? WC_ERR_INVALID_CHARS : 0;
                nm = WideCharToMultiByte(kMb[i].cp, wfl, wbuf, nw, mbuf, 64, NULL, NULL);
            }
            uint64_t h = (nw > 0 ? sf_hash_bytes(wbuf, (size_t)nw * 2u) : 0) ^
                         (nm > 0 ? sf_hash_bytes(mbuf, (size_t)nm) : 0);
            sf_log_step(cfg, P, 0, step, "mb_wc", nw, gw, "i=%u,nm=%d,h=%016llx",
                        (unsigned)i, nm, (unsigned long long)h);
        }

        /* Lone UTF-16 surrogate with WC_ERR_INVALID_CHARS */
        step++;
        sf_set_ctx(cfg, P, 0, step, "wc_lone_surr");
        const WCHAR bad_surr[2] = { 0xD800u, L'A' };
        char mb[16];
        sf_gle_arm();
        int r_err = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, bad_surr, 2, mb, 16, NULL, NULL);
        DWORD g_err = sf_gle_read();
        int r_rep = WideCharToMultiByte(CP_UTF8, 0, bad_surr, 2, mb, 16, NULL, NULL);
        uint64_t h = r_rep > 0 ? sf_hash_bytes(mb, (size_t)r_rep) : 0;
        sf_log_step(cfg, P, 0, step, "wc_lone_surr", r_err, g_err, "rep=%d,h=%016llx",
                    r_rep, (unsigned long long)h);
    }

    /* 6. codepage / ansi_compat: CharNextExA, CharUpperBuffA, Pack/UnpackDDElParam */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "codepage_ansi");
        const char sjis[] = { (char)0x82, (char)0xA0, 'Z', '\0' };
        const char *p1 = CharNextExA(932, sjis, 0);
        ptrdiff_t d1 = p1 - sjis;
        char ca[16] = "AbCd123";
        DWORD up = CharUpperBuffA(ca, 7);
        int al = IsCharAlphaA('G') ? 1 : 0;
        int dg = IsCharAlphaNumericA('7') ? 1 : 0;
        LPARAM dp = PackDDElParam(WM_DDE_POKE, 0x1234u, 0x5678u);
        UINT_PTR lo = 0, hi = 0;
        BOOL upk = UnpackDDElParam(WM_DDE_POKE, dp, &lo, &hi);
        FreeDDElParam(WM_DDE_POKE, dp);
        uint64_t h = sf_hash_bytes(ca, 7);
        sf_log_step(cfg, P, 0, step, "codepage_ansi", (int64_t)d1, 0,
                    "up=%lu,al=%d,dg=%d,upk=%d,lo=%lu,hi=%lu,h=%016llx",
                    (unsigned long)up, al, dg, upk ? 1 : 0,
                    (unsigned long)lo, (unsigned long)hi, (unsigned long long)h);
    }

    /* 7. timezones: GetTimeZoneInformation (range/NULL only!) + deterministic SystemTimeToTzSpecificLocalTimeEx */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "tz_convert");
        TIME_ZONE_INFORMATION tzi;
        DWORD tz_id = GetTimeZoneInformation(&tzi);
        int tz_valid = (tz_id == TIME_ZONE_ID_UNKNOWN || tz_id == TIME_ZONE_ID_STANDARD ||
                        tz_id == TIME_ZONE_ID_DAYLIGHT) ? 1 : 0;
        DYNAMIC_TIME_ZONE_INFORMATION dtz;
        memset(&dtz, 0, sizeof(dtz));
        dtz.Bias         = 300; /* UTC-5 */
        dtz.StandardBias = 0;
        dtz.DaylightBias = -60;
        dtz.StandardDate.wMonth = 11; dtz.StandardDate.wDay = 1; dtz.StandardDate.wHour = 2;
        dtz.DaylightDate.wMonth = 3;  dtz.DaylightDate.wDay = 2; dtz.DaylightDate.wHour = 2;
        dtz.DynamicDaylightTimeDisabled = TRUE;
        SYSTEMTIME utc1 = { 2024, 1, 1, 15, 18, 30, 0, 0 }; /* winter -> EST UTC-5 */
        SYSTEMTIME utc2 = { 2024, 7, 1, 15, 18, 30, 0, 0 }; /* summer -> EDT UTC-4 */
        SYSTEMTIME loc1, loc2, rt1;
        memset(&loc1, 0, sizeof(loc1));
        memset(&loc2, 0, sizeof(loc2));
        memset(&rt1, 0, sizeof(rt1));
        BOOL ok1 = FALSE, ok2 = FALSE, ok3 = FALSE;
        if (g_api.SystemTimeToTzSpecificLocalTimeEx && g_api.TzSpecificLocalTimeToSystemTimeEx) {
            ok1 = g_api.SystemTimeToTzSpecificLocalTimeEx(&dtz, &utc1, &loc1);
            ok2 = g_api.SystemTimeToTzSpecificLocalTimeEx(&dtz, &utc2, &loc2);
            ok3 = g_api.TzSpecificLocalTimeToSystemTimeEx(&dtz, &loc1, &rt1);
        }
        int enum_ok = -1;
        if (g_api.EnumDynamicTimeZoneInformation) {
            DYNAMIC_TIME_ZONE_INFORMATION ed;
            memset(&ed, 0, sizeof(ed));
            enum_ok = (g_api.EnumDynamicTimeZoneInformation(0, &ed) == ERROR_SUCCESS) ? 1 : 0;
        }
        uint64_t h = (ok1 ? sf_hash_bytes(&loc1, sizeof(loc1)) : 0) ^
                     (ok2 ? sf_hash_bytes(&loc2, sizeof(loc2)) : 0) ^
                     (ok3 ? sf_hash_bytes(&rt1, sizeof(rt1)) : 0);
        sf_log_step(cfg, P, 0, step, "tz_convert", tz_valid, 0,
                    "ok=%d%d%d,en=%d,h=%016llx",
                    ok1 ? 1 : 0, ok2 ? 1 : 0, ok3 ? 1 : 0, enum_ok, (unsigned long long)h);
    }

    /* 8. FormatMessageW */
    {
        static const WCHAR *const kFmts[] = {
            L"Hello %1!ls! count=%2!04u!",
            L"Escaped %% %1%0trailing",
            L"No inserts here",
            L"Bad %1!unterminated"
        };
        DWORD_PTR args[2] = { (DWORD_PTR)L"World", (DWORD_PTR)42u };
        for (size_t i = 0; i < sizeof(kFmts) / sizeof(kFmts[0]); i++) {
            step++;
            sf_set_ctx(cfg, P, 0, step, "format_msg");
            WCHAR out[128] = { 0 };
            sf_gle_arm();
            DWORD r = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY,
                                     kFmts[i], 0, 0, out, 128, (va_list *)args);
            DWORD g = sf_gle_read();
            uint64_t h = (r > 0) ? sf_hash_bytes(out, r * 2u) : 0;
            sf_log_step(cfg, P, 0, step, "format_msg", r, g, "i=%u,h=%016llx",
                        (unsigned)i, (unsigned long long)h);
        }
        step++;
        sf_set_ctx(cfg, P, 0, step, "format_msg_sys");
        LPWSTR alloc_buf = NULL;
        sf_gle_arm();
        DWORD r_ok = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER |
                                    FORMAT_MESSAGE_IGNORE_INSERTS,
                                    NULL, ERROR_FILE_NOT_FOUND,
                                    MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
                                    (LPWSTR)&alloc_buf, 0, NULL);
        if (alloc_buf) LocalFree(alloc_buf);
        WCHAR sb[64];
        sf_gle_arm();
        DWORD r_bad = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                                     NULL, 0x0BADF00Du, 0, sb, 64, NULL);
        DWORD g_bad = sf_gle_read();
        sf_log_step(cfg, P, 0, step, "format_msg_sys", r_ok > 0 ? 1 : 0, g_bad,
                    "rbad=%lu", (unsigned long)r_bad);
    }

    /* 9. PathCch* deterministic boundary sweep */
    {
        static const struct { LPCWSTR a; LPCWSTR b; ULONG fl; } kComb[] = {
            { L"C:\\alpha\\beta",  L"..\\gamma\\file.txt", PATHCCH_NONE },
            { L"C:\\a",            L"D:\\abs\\x",          PATHCCH_NONE },
            { L"\\\\srv\\share\\a",L"..\\..\\b",           PATHCCH_NONE },
            { L"C:\\a\\b\\.",      L"c",                   PATHCCH_ALLOW_LONG_PATHS },
            { NULL,                L"rel",                 PATHCCH_NONE },
            { L"C:\\a",            NULL,                   PATHCCH_NONE },
        };
        for (size_t i = 0; i < sizeof(kComb) / sizeof(kComb[0]); i++) {
            step++;
            sf_set_ctx(cfg, P, 0, step, "pathcch_comb");
            if (!g_api.PathCchCombineEx) {
                sf_log_step(cfg, P, 0, step, "pathcch_comb", 0, 0, "skip=1");
                continue;
            }
            WCHAR out[MAX_PATH] = { 0 };
            volatile HRESULT hr = 0;
            volatile DWORD seh = 0;
            SF_TRY {
                hr = g_api.PathCchCombineEx(out, MAX_PATH, kComb[i].a, kComb[i].b, kComb[i].fl);
            } SF_CATCH(seh) { hr = E_FAIL; } SF_TRY_END;
            uint64_t h = SUCCEEDED(hr) ? sf_hash_bytes(out, wcslen(out) * 2u) : 0;
            sf_log_step(cfg, P, 0, step, "pathcch_comb", hr, 0, "i=%u,h=%016llx,seh=0x%08lx",
                        (unsigned)i, (unsigned long long)h, (unsigned long)seh);
        }

        step++;
        sf_set_ctx(cfg, P, 0, step, "pathcch_ops");
        if (!g_api.PathCchCanonicalizeEx || !g_api.PathCchAddExtension ||
            !g_api.PathCchRenameExtension || !g_api.PathCchRemoveFileSpec || !g_api.PathCchSkipRoot) {
            sf_log_step(cfg, P, 0, step, "pathcch_ops", 0, 0, "skip=1");
        } else {
            WCHAR p[MAX_PATH] = { 0 };
            HRESULT h1 = g_api.PathCchCanonicalizeEx(p, MAX_PATH, L"C:\\dir1\\dir2\\..\\file", PATHCCH_NONE);
            HRESULT h2 = g_api.PathCchAddExtension(p, MAX_PATH, L".txt");
            HRESULT h3 = g_api.PathCchRenameExtension(p, MAX_PATH, L".log");
            uint64_t hv = sf_hash_bytes(p, wcslen(p) * 2u);
            PCWSTR after_root = NULL;
            HRESULT h4 = g_api.PathCchSkipRoot(p, &after_root);
            ptrdiff_t roff = (SUCCEEDED(h4) && after_root) ? (after_root - p) : -1;
            HRESULT h5 = g_api.PathCchRemoveFileSpec(p, MAX_PATH);
            HRESULT h6 = g_api.PathCchAddBackslashEx ? g_api.PathCchAddBackslashEx(p, MAX_PATH, NULL, NULL) : S_OK;
            HRESULT h7 = g_api.PathCchRemoveBackslashEx ? g_api.PathCchRemoveBackslashEx(p, MAX_PATH, NULL, NULL) : S_OK;
            hv ^= sf_hash_bytes(p, wcslen(p) * 2u);
            sf_log_step(cfg, P, 0, step, "pathcch_ops", h1, 0,
                        "h2=%lx,h3=%lx,h4=%lx,ro=%ld,h5=%lx,h6=%lx,h7=%lx,h=%016llx",
                        (unsigned long)h2, (unsigned long)h3, (unsigned long)h4,
                        (long)roff, (unsigned long)h5, (unsigned long)h6, (unsigned long)h7,
                        (unsigned long long)hv);
        }
    }
}

static void k32_nls_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "k32_nls";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0xB002ULL);

    static const LPCWSTR kLocs[4] = { L"en-US", L"de-DE", L"tr-TR", L"" };
    static const LPCWSTR kSegs[6] = { L"alpha", L"..", L".", L"sub\\item", L"caf\x00e9", L"file.dat" };
    WCHAR cur_path[MAX_PATH];
    wcscpy(cur_path, L"C:\\root");

    for (uint32_t step = 1; step <= cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 5u;

        if (op == 0) {
            /* Stateful PathCch evolution */
            sf_set_ctx(cfg, P, seed, step, "path_step");
            if (!g_api.PathCchCombineEx || !g_api.PathCchRemoveFileSpec ||
                !g_api.PathCchAddExtension || !g_api.PathCchRenameExtension) {
                sf_log_step(cfg, P, seed, step, "path_step", 0, 0, "skip=1");
                continue;
            }
            uint32_t subop = sf_rng_u32(&rng) % 4u;
            HRESULT hr = S_OK;
            WCHAR next[MAX_PATH];
            if (subop == 0) {
                hr = g_api.PathCchCombineEx(next, MAX_PATH, cur_path, kSegs[sf_rng_u32(&rng) % 6u], PATHCCH_NONE);
                if (SUCCEEDED(hr)) wcscpy(cur_path, next);
            } else if (subop == 1) {
                hr = g_api.PathCchAddExtension(cur_path, MAX_PATH, L".bin");
            } else if (subop == 2) {
                hr = g_api.PathCchRenameExtension(cur_path, MAX_PATH, L".tmp");
            } else {
                hr = g_api.PathCchRemoveFileSpec(cur_path, MAX_PATH);
            }
            sf_log_step(cfg, P, seed, step, "path_step", hr, 0, "so=%u,h=%016llx",
                        (unsigned)subop, (unsigned long long)sf_hash_bytes(cur_path, wcslen(cur_path) * 2u));
        } else if (op == 1) {
            /* Seeded CompareStringEx + LCMapStringEx */
            sf_set_ctx(cfg, P, seed, step, "nls_cmp_map");
            if (!g_api.CompareStringEx || !g_api.LCMapStringEx) {
                sf_log_step(cfg, P, seed, step, "nls_cmp_map", 0, 0, "skip=1");
                continue;
            }
            LPCWSTR loc = kLocs[sf_rng_u32(&rng) & 3u];
            WCHAR a[20], b[20], mapped[40] = { 0 };
            uint32_t la = 1u + (sf_rng_u32(&rng) % 12u);
            uint32_t lb = 1u + (sf_rng_u32(&rng) % 12u);
            for (uint32_t j = 0; j < la; j++) a[j] = (WCHAR)(L'A' + (sf_rng_u32(&rng) % 58u));
            for (uint32_t j = 0; j < lb; j++) b[j] = (WCHAR)(L'A' + (sf_rng_u32(&rng) % 58u));
            a[la] = 0; b[lb] = 0;
            DWORD fl = (sf_rng_u32(&rng) & 1u) ? NORM_IGNORECASE : 0u;
            int cr = g_api.CompareStringEx(loc, fl, a, (int)la, b, (int)lb, NULL, NULL, 0);
            int mr = g_api.LCMapStringEx(loc, (sf_rng_u32(&rng) & 1u) ? LCMAP_UPPERCASE : LCMAP_LOWERCASE,
                                         a, (int)la, mapped, 40, NULL, NULL, 0);
            uint64_t h = mr > 0 ? sf_hash_bytes(mapped, (size_t)mr * 2u) : 0;
            sf_log_step(cfg, P, seed, step, "nls_cmp_map", cr, 0, "mr=%d,h=%016llx",
                        mr, (unsigned long long)h);
        } else if (op == 2) {
            /* Seeded UTF-8/CP1252 roundtrip */
            sf_set_ctx(cfg, P, seed, step, "cp_rt");
            UINT cp = (sf_rng_u32(&rng) & 1u) ? CP_UTF8 : 1252u;
            WCHAR ws[16];
            uint32_t n = 1u + (sf_rng_u32(&rng) % 12u);
            for (uint32_t j = 0; j < n; j++) {
                uint32_t v = sf_rng_u32(&rng) % 96u;
                ws[j] = (WCHAR)(0x20u + v);
            }
            char mb[64] = { 0 };
            WCHAR rt[32] = { 0 };
            int nm = WideCharToMultiByte(cp, 0, ws, (int)n, mb, 64, NULL, NULL);
            int nw = nm > 0 ? MultiByteToWideChar(cp, 0, mb, nm, rt, 32) : 0;
            int eq = (nw == (int)n && memcmp(ws, rt, n * 2u) == 0) ? 1 : 0;
            sf_log_step(cfg, P, seed, step, "cp_rt", nm, 0, "nw=%d,eq=%d", nw, eq);
        } else if (op == 3) {
            /* Seeded TZ conversion on deterministic rule */
            sf_set_ctx(cfg, P, seed, step, "tz_step");
            if (!g_api.SystemTimeToTzSpecificLocalTimeEx) {
                sf_log_step(cfg, P, seed, step, "tz_step", 0, 0, "skip=1");
                continue;
            }
            DYNAMIC_TIME_ZONE_INFORMATION dtz;
            memset(&dtz, 0, sizeof(dtz));
            dtz.Bias = (LONG)((int32_t)(sf_rng_u32(&rng) % 25u) - 12) * 60;
            dtz.DynamicDaylightTimeDisabled = TRUE;
            SYSTEMTIME utc = { 2024, (WORD)(1 + (sf_rng_u32(&rng) % 12u)), 0,
                               (WORD)(1 + (sf_rng_u32(&rng) % 28u)),
                               (WORD)(sf_rng_u32(&rng) % 24u), (WORD)(sf_rng_u32(&rng) % 60u), 0, 0 };
            SYSTEMTIME loc;
            memset(&loc, 0, sizeof(loc));
            BOOL ok = g_api.SystemTimeToTzSpecificLocalTimeEx(&dtz, &utc, &loc);
            sf_log_step(cfg, P, seed, step, "tz_step", ok ? 1 : 0, 0, "h=%016llx",
                        (unsigned long long)(ok ? sf_hash_bytes(&loc, sizeof(loc)) : 0));
        } else {
            /* FormatMessageW seeded format */
            sf_set_ctx(cfg, P, seed, step, "fmt_step");
            WCHAR out[96] = { 0 };
            DWORD_PTR av[2] = { (DWORD_PTR)(sf_rng_u32(&rng) % 1000u), (DWORD_PTR)L"tok" };
            DWORD r = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY,
                                     L"[%1!u!:%2!ls!]", 0, 0, out, 96, (va_list *)av);
            sf_log_step(cfg, P, seed, step, "fmt_step", r, 0, "h=%016llx",
                        (unsigned long long)(r > 0 ? sf_hash_bytes(out, r * 2u) : 0));
        }
    }
}

static void k32_nls_stage3a(sf_config_t *cfg) {
    const char *P = "k32_nls";
    static const uint8_t kUtf8Seed[] = { 'h', 'i', 0xC3, 0xA9, 0xE6, 0x97, 0xA5, 0xF0, 0x9F, 0x98, 0x80, '!' };
    static const uint8_t kSjisSeed[] = { 0x82, 0xA0, 0x82, 0xA2, 0x93, 0xFA, 0x96, 0x7B, 'A', 'B' };
    static const WCHAR   kPathSeed[] = L"C:\\alpha\\..\\beta\\.\\sub\\file.ext";
    static const WCHAR   kIdnSeed[]  = L"m\x00fcnchen.example.org";

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A02ULL);

        /* Mutated UTF-8 & CP932 buffers */
        for (uint32_t m = 0; m < 2; m++) {
            uint32_t step = 3100u + m;
            sf_set_ctx(cfg, P, seed, step, "mut_cp");
            uint8_t buf[48];
            UINT cp = (m == 0) ? CP_UTF8 : 932u;
            size_t slen = (m == 0) ? sizeof(kUtf8Seed) : sizeof(kSjisSeed);
            memcpy(buf, (m == 0) ? kUtf8Seed : kSjisSeed, slen);
            size_t mlen = sf_mutate_blob(&rng, buf, slen, sizeof(buf));
            WCHAR wout[64] = { 0 };
            sf_gle_arm();
            int nw = (mlen > 0)
                ? MultiByteToWideChar(cp, (m == 0) ? MB_ERR_INVALID_CHARS : 0u,
                                      (const char *)buf, (int)mlen, wout, 64)
                : 0;
            DWORD g = sf_gle_read();
            uint64_t h = nw > 0 ? sf_hash_bytes(wout, (size_t)nw * 2u) : 0;
            sf_log_step(cfg, P, seed, step, "mut_cp", nw, g, "m=%u,h=%016llx",
                        (unsigned)m, (unsigned long long)h);
        }

        /* Mutated PathCch path */
        {
            uint32_t step = 3102u;
            sf_set_ctx(cfg, P, seed, step, "mut_pathcch");
            if (!g_api.PathCchCanonicalizeEx) {
                sf_log_step(cfg, P, seed, step, "mut_pathcch", 0, 0, "skip=1");
            } else {
                WCHAR pbuf[64];
                memset(pbuf, 0, sizeof(pbuf));
                wcscpy(pbuf, kPathSeed);
                size_t blen = sf_mutate_blob(&rng, (uint8_t *)pbuf, wcslen(kPathSeed) * 2u, 110u);
                size_t wlen = blen / 2u;
                if (wlen >= 63u) wlen = 63u;
                pbuf[wlen] = L'\0';
                /* Keep printable/path-safe ASCII/BMP non-NUL range stable across mutations */
                for (size_t k = 0; k < wlen; k++) {
                    if (pbuf[k] == 0) pbuf[k] = L'x';
                }
                WCHAR out[MAX_PATH] = { 0 };
                HRESULT hr = g_api.PathCchCanonicalizeEx(out, MAX_PATH, pbuf, PATHCCH_ALLOW_LONG_PATHS);
                uint64_t h = SUCCEEDED(hr) ? sf_hash_bytes(out, wcslen(out) * 2u) : 0;
                sf_log_step(cfg, P, seed, step, "mut_pathcch", hr, 0, "h=%016llx", (unsigned long long)h);
            }
        }

        /* Mutated IDN buffer */
        {
            uint32_t step = 3103u;
            sf_set_ctx(cfg, P, seed, step, "mut_idn");
            if (!g_api.IdnToAscii) {
                sf_log_step(cfg, P, seed, step, "mut_idn", 0, 0, "skip=1");
            } else {
                WCHAR ibuf[48];
                memset(ibuf, 0, sizeof(ibuf));
                wcscpy(ibuf, kIdnSeed);
                size_t blen = sf_mutate_blob(&rng, (uint8_t *)ibuf, wcslen(kIdnSeed) * 2u, 80u);
                size_t wlen = blen / 2u;
                if (wlen >= 47u) wlen = 47u;
                ibuf[wlen] = L'\0';
                WCHAR out[128] = { 0 };
                sf_gle_arm();
                int r = g_api.IdnToAscii(0, ibuf, (int)wlen, out, 128);
                DWORD g = sf_gle_read();
                uint64_t h = r > 0 ? sf_hash_bytes(out, (size_t)r * 2u) : 0;
                sf_log_step(cfg, P, seed, step, "mut_idn", r, g, "h=%016llx", (unsigned long long)h);
            }
        }
    }
}

static DWORD WINAPI nls_mt_worker(LPVOID arg) {
    volatile LONG *stop = (volatile LONG *)arg;
    WCHAR out[128];
    char  mb[128];
    while (!InterlockedCompareExchange(stop, 0, 0)) {
        if (g_api.CompareStringEx)
            g_api.CompareStringEx(L"en-US", NORM_IGNORECASE, L"Alpha", 5, L"alpha", 5, NULL, NULL, 0);
        if (g_api.LCMapStringEx)
            g_api.LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"hello", 5, out, 128, NULL, NULL, 0);
        if (g_api.PathCchCanonicalizeEx)
            g_api.PathCchCanonicalizeEx(out, 128, L"C:\\a\\b\\..\\c", PATHCCH_NONE);
        if (g_api.IdnToAscii)
            g_api.IdnToAscii(0, L"m\x00fcnchen.de", -1, out, 128);
        WideCharToMultiByte(CP_UTF8, 0, L"hello\x00e9", 6, mb, sizeof(mb), NULL, NULL);
    }
    return 0;
}

static void k32_nls_stage3b(sf_config_t *cfg) {
    volatile LONG stop = 0;
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, nls_mt_worker, (LPVOID)&stop, 0, NULL);
    Sleep(100);
    InterlockedExchange(&stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "k32_nls", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * POOL 3: k32_io
 * ========================================================================= */

static void k32_io_stage1(sf_config_t *cfg) {
    const char *P = "k32_io";
    uint32_t step = 0;

    /* 1. PrivateProfile String / Int / Section / SectionNames / Struct */
    {
        WCHAR ini[MAX_PATH];
        make_tmp_path(ini, MAX_PATH, L"s1_prof.ini");
        DeleteFileW(ini);

        step++;
        sf_set_ctx(cfg, P, 0, step, "prof_str_int");
        BOOL w1 = WritePrivateProfileStringW(L"SecA", L"Key1", L"ValOne", ini);
        BOOL w2 = WritePrivateProfileStringW(L"SecA", L"Num1", L"12345", ini);
        BOOL w3 = WritePrivateProfileStringW(L"SecB", L"Key2", L"  trimmed  ", ini);
        WCHAR v1[64] = { 0 }, v2[64] = { 0 }, vdef[64] = { 0 };
        DWORD g1 = GetPrivateProfileStringW(L"SecA", L"Key1", L"DEF", v1, 64, ini);
        DWORD g2 = GetPrivateProfileStringW(L"SecB", L"Key2", L"DEF", v2, 64, ini);
        DWORD gd = GetPrivateProfileStringW(L"SecA", L"Missing", L"DEF", vdef, 64, ini);
        UINT  ni = GetPrivateProfileIntW(L"SecA", L"Num1", -1, ini);
        UINT  nd = GetPrivateProfileIntW(L"SecA", L"Missing", 77, ini);
        uint64_t h = sf_hash_bytes(v1, g1 * 2u) ^ sf_hash_bytes(v2, g2 * 2u) ^ sf_hash_bytes(vdef, gd * 2u);
        sf_log_step(cfg, P, 0, step, "prof_str_int", (w1 && w2 && w3) ? 1 : 0, 0,
                    "g1=%lu,g2=%lu,gd=%lu,ni=%u,nd=%u,h=%016llx",
                    (unsigned long)g1, (unsigned long)g2, (unsigned long)gd,
                    (unsigned)ni, (unsigned)nd, (unsigned long long)h);

        step++;
        sf_set_ctx(cfg, P, 0, step, "prof_sec_struct");
        WCHAR sbuf[256] = { 0 }, nbuf[128] = { 0 };
        DWORD sl = GetPrivateProfileSectionW(L"SecA", sbuf, 256, ini);
        DWORD nl = GetPrivateProfileSectionNamesW(nbuf, 128, ini);
        const uint8_t blob_in[8] = { 0x11, 0x22, 0x33, 0x44, 0xAA, 0xBB, 0xCC, 0xDD };
        uint8_t blob_out[8] = { 0 }, blob_bad[12] = { 0 };
        BOOL ws = WritePrivateProfileStructW(L"SecA", L"Bin1", (LPVOID)blob_in, sizeof(blob_in), ini);
        BOOL gs = GetPrivateProfileStructW(L"SecA", L"Bin1", blob_out, sizeof(blob_out), ini);
        BOOL gbad = GetPrivateProfileStructW(L"SecA", L"Bin1", blob_bad, sizeof(blob_bad), ini);
        int eq = (gs && memcmp(blob_in, blob_out, sizeof(blob_in)) == 0) ? 1 : 0;
        uint64_t h2 = sf_hash_bytes(sbuf, sl * 2u) ^ sf_hash_bytes(nbuf, nl * 2u);
        WritePrivateProfileStringW(NULL, NULL, NULL, ini);
        DeleteFileW(ini);
        sf_log_step(cfg, P, 0, step, "prof_sec_struct", (ws && gs && eq && !gbad) ? 1 : 0, 0,
                    "sl=%lu,nl=%lu,h=%016llx", (unsigned long)sl, (unsigned long)nl, (unsigned long long)h2);
    }

    /* 2. BuildCommDCBW / BuildCommDCBAndTimeoutsW / SetCommConfig edge parsing */
    {
        static const WCHAR *const kDcb[] = {
            L"baud=9600 parity=n data=8 stop=1",
            L"baud=115200 parity=e data=7 stop=2 to=on xon=off octs=on",
            L"96,n,8,1",
            L"19200,o,7,2,p",
            L"baud=9600 parity=z data=8 stop=1", /* invalid parity */
            L"baud=9600 data=9",                 /* invalid data bits */
            L"COM1:9600,n,8,1",
            L""
        };
        for (size_t i = 0; i < sizeof(kDcb) / sizeof(kDcb[0]); i++) {
            step++;
            sf_set_ctx(cfg, P, 0, step, "build_dcb");
            DCB dcb;
            COMMTIMEOUTS to;
            memset(&dcb, 0, sizeof(dcb));
            memset(&to, 0, sizeof(to));
            dcb.DCBlength = sizeof(dcb);
            sf_gle_arm();
            BOOL ok = BuildCommDCBAndTimeoutsW(kDcb[i], &dcb, &to);
            DWORD g = sf_gle_read();
            uint64_t h = ok ? (sf_hash_bytes(&dcb, sizeof(dcb)) ^ sf_hash_bytes(&to, sizeof(to))) : 0;
            sf_log_step(cfg, P, 0, step, "build_dcb", ok ? 1 : 0, g,
                        "i=%u,h=%016llx", (unsigned)i, (unsigned long long)h);
        }

        step++;
        sf_set_ctx(cfg, P, 0, step, "comm_bad_h");
        COMMCONFIG cc;
        memset(&cc, 0, sizeof(cc));
        cc.dwSize = sizeof(cc);
        DWORD ccsz = sizeof(cc);
        sf_gle_arm();
        BOOL g1 = GetCommConfig(INVALID_HANDLE_VALUE, &cc, &ccsz);
        DWORD e1 = sf_gle_read();
        sf_gle_arm();
        BOOL s1 = SetCommConfig(INVALID_HANDLE_VALUE, &cc, sizeof(cc));
        DWORD e2 = sf_gle_read();
        DCB dcb;
        memset(&dcb, 0, sizeof(dcb));
        sf_gle_arm();
        BOOL st = GetCommState(INVALID_HANDLE_VALUE, &dcb);
        DWORD e3 = sf_gle_read();
        sf_log_step(cfg, P, 0, step, "comm_bad_h", g1 ? 1 : 0, e1,
                    "s1=%d,e2=%lu,st=%d,e3=%lu", s1 ? 1 : 0, (unsigned long)e2,
                    st ? 1 : 0, (unsigned long)e3);
    }

    /* 3. CreateFileMappingW / MapViewOfFile / LockFileEx / UnlockFileEx */
    {
        WCHAR lf[MAX_PATH];
        make_tmp_path(lf, MAX_PATH, L"s1_lock.bin");
        uint8_t init_data[4096];
        for (size_t i = 0; i < sizeof(init_data); i++) init_data[i] = (uint8_t)(i * 13u + 7u);
        write_all_file(lf, init_data, sizeof(init_data));

        step++;
        sf_set_ctx(cfg, P, 0, step, "map_and_lock");
        HANDLE h1 = CreateFileW(lf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE h2 = CreateFileW(lf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        int map_ok = 0;
        BOOL l_sh1 = FALSE, l_sh2 = FALSE, l_ex_fail = FALSE, u1 = FALSE, u2 = FALSE, l_ex_ok = FALSE, u3 = FALSE;
        DWORD g_ex_fail = 0;
        if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
            HANDLE hm = CreateFileMappingW(h1, NULL, PAGE_READWRITE, 0, 4096, NULL);
            if (hm) {
                BYTE *v = (BYTE *)MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
                if (v) {
                    map_ok = (memcmp(v, init_data, 64) == 0) ? 1 : 0;
                    v[0] = 0x5Au;
                    UnmapViewOfFile(v);
                }
                CloseHandle(hm);
            }
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.Offset = 100;
            /* Two shared locks on overlapping ranges succeed */
            l_sh1 = LockFileEx(h1, LOCKFILE_FAIL_IMMEDIATELY, 0, 50, 0, &ov);
            l_sh2 = LockFileEx(h2, LOCKFILE_FAIL_IMMEDIATELY, 0, 50, 0, &ov);
            /* Exclusive lock on h2 while h1 holds shared lock fails with ERROR_LOCK_VIOLATION */
            sf_gle_arm();
            l_ex_fail = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 50, 0, &ov);
            g_ex_fail = sf_gle_read();
            u1 = UnlockFileEx(h1, 0, 50, 0, &ov);
            u2 = UnlockFileEx(h2, 0, 50, 0, &ov);
            /* Now exclusive lock succeeds */
            l_ex_ok = LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 50, 0, &ov);
            u3 = UnlockFileEx(h1, 0, 50, 0, &ov);
        }
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        DeleteFileW(lf);
        sf_log_step(cfg, P, 0, step, "map_and_lock", map_ok, g_ex_fail,
                    "s1=%d,s2=%d,ef=%d,u1=%d,u2=%d,eo=%d,u3=%d",
                    l_sh1 ? 1 : 0, l_sh2 ? 1 : 0, l_ex_fail ? 1 : 0,
                    u1 ? 1 : 0, u2 ? 1 : 0, l_ex_ok ? 1 : 0, u3 ? 1 : 0);
    }

    /* 4. process_env: Set/GetEnvironmentVariableW & ExpandEnvironmentStringsW */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "proc_env");
        BOOL s1 = SetEnvironmentVariableW(L"TT_P8R2_ENV_A", L"Alpha42");
        BOOL s2 = SetEnvironmentVariableW(L"TT_P8R2_ENV_B", L"Beta99");
        WCHAR gbuf[64] = { 0 }, ebuf[128] = { 0 };
        DWORD gl = GetEnvironmentVariableW(L"TT_P8R2_ENV_A", gbuf, 64);
        DWORD gshort = GetEnvironmentVariableW(L"TT_P8R2_ENV_A", gbuf, 3);
        DWORD el = ExpandEnvironmentStringsW(L"pre-%TT_P8R2_ENV_A%-%TT_P8R2_ENV_B%-%NO_SUCH_P8R2%", ebuf, 128);
        SetEnvironmentVariableW(L"TT_P8R2_ENV_A", NULL);
        SetEnvironmentVariableW(L"TT_P8R2_ENV_B", NULL);
        sf_gle_arm();
        DWORD gdel = GetEnvironmentVariableW(L"TT_P8R2_ENV_A", gbuf, 64);
        DWORD e_del = sf_gle_read();
        uint64_t h = sf_hash_bytes(ebuf, el > 0 ? (size_t)el * 2u : 0);
        sf_log_step(cfg, P, 0, step, "proc_env", (s1 && s2) ? 1 : 0, e_del,
                    "gl=%lu,gs=%lu,el=%lu,gd=%lu,h=%016llx",
                    (unsigned long)gl, (unsigned long)gshort, (unsigned long)el,
                    (unsigned long)gdel, (unsigned long long)h);
    }

    /* 5. console_input / console_output / kernel32_console_vdm_ext (headless-safe invalid-handle probes) */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "console_edges");
        CONSOLE_SCREEN_BUFFER_INFO csbi;
        memset(&csbi, 0, sizeof(csbi));
        sf_gle_arm();
        BOOL b1 = GetConsoleScreenBufferInfo(INVALID_HANDLE_VALUE, &csbi);
        DWORD e1 = sf_gle_read();
        DWORD nev = 0;
        sf_gle_arm();
        BOOL b2 = GetNumberOfConsoleInputEvents(INVALID_HANDLE_VALUE, &nev);
        DWORD e2 = sf_gle_read();
        INPUT_RECORD ir;
        DWORD nread = 0;
        sf_gle_arm();
        BOOL b3 = PeekConsoleInputW(INVALID_HANDLE_VALUE, &ir, 1, &nread);
        DWORD e3 = sf_gle_read();
        sf_gle_arm();
        BOOL b4 = FlushConsoleInputBuffer(INVALID_HANDLE_VALUE);
        DWORD e4 = sf_gle_read();
        DWORD nwr = 0;
        COORD pos = { 0, 0 };
        sf_gle_arm();
        BOOL b5 = FillConsoleOutputCharacterW(INVALID_HANDLE_VALUE, L'A', 4, pos, &nwr);
        DWORD e5 = sf_gle_read();
        int hi_bad = -1;
        DWORD e6 = 0;
        if (g_api.GetConsoleHistoryInfo) {
            P8_CONSOLE_HISTORY_INFO hi;
            memset(&hi, 0, sizeof(hi));
            hi.cbSize = 1; /* invalid cbSize */
            sf_gle_arm();
            hi_bad = g_api.GetConsoleHistoryInfo(&hi) ? 1 : 0;
            e6 = sf_gle_read();
        }
        sf_log_step(cfg, P, 0, step, "console_edges", b1 ? 1 : 0, e1,
                    "b=%d%d%d%d,e2=%lu,e3=%lu,e4=%lu,e5=%lu,hi=%d,e6=%lu",
                    b2 ? 1 : 0, b3 ? 1 : 0, b4 ? 1 : 0, b5 ? 1 : 0,
                    (unsigned long)e2, (unsigned long)e3, (unsigned long)e4, (unsigned long)e5,
                    hi_bad, (unsigned long)e6);
    }

    /* 6. debugapi safe probes */
    {
        step++;
        sf_set_ctx(cfg, P, 0, step, "debugapi_safe");
        BOOL dbg = IsDebuggerPresent();
        BOOL rem = TRUE;
        BOOL cr_ok = CheckRemoteDebuggerPresent(GetCurrentProcess(), &rem);
        volatile BOOL cr_null = FALSE, wde = FALSE;
        volatile DWORD e_cr = 0, e_wde = 0, seh1 = 0, seh2 = 0;
        sf_gle_arm();
        SF_TRY {
            cr_null = CheckRemoteDebuggerPresent(GetCurrentProcess(), NULL);
            e_cr = sf_gle_read();
        } SF_CATCH(seh1) { cr_null = FALSE; } SF_TRY_END;
        OutputDebugStringW(L"p8r2_debug_probe");
        sf_gle_arm();
        SF_TRY {
            wde = WaitForDebugEvent(NULL, 0);
            e_wde = sf_gle_read();
        } SF_CATCH(seh2) { wde = FALSE; } SF_TRY_END;
        sf_gle_arm();
        BOOL cde = ContinueDebugEvent(0, 0, DBG_CONTINUE);
        DWORD e_cde = sf_gle_read();
        sf_gle_arm();
        BOOL das = DebugActiveProcessStop(0);
        DWORD e_das = sf_gle_read();
        sf_log_step(cfg, P, 0, step, "debugapi_safe", dbg ? 1 : 0, e_cr,
                    "crok=%d,rem=%d,crn=%d,s1=0x%lx,wde=%d,ew=%lu,s2=0x%lx,cde=%d,ec=%lu,das=%d,ed=%lu",
                    cr_ok ? 1 : 0, rem ? 1 : 0, cr_null ? 1 : 0, (unsigned long)seh1,
                    wde ? 1 : 0, (unsigned long)e_wde, (unsigned long)seh2,
                    cde ? 1 : 0, (unsigned long)e_cde,
                    das ? 1 : 0, (unsigned long)e_das);
    }
}

static void k32_io_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "k32_io";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0xC003ULL);

    WCHAR ini_path[MAX_PATH], lock_path[MAX_PATH];
    WCHAR ini_leaf[48], lock_leaf[48];
    _snwprintf(ini_leaf, 48, L"s2_%llu.ini", (unsigned long long)seed);
    _snwprintf(lock_leaf, 48, L"s2_%llu.lck", (unsigned long long)seed);
    make_tmp_path(ini_path, MAX_PATH, ini_leaf);
    make_tmp_path(lock_path, MAX_PATH, lock_leaf);
    DeleteFileW(ini_path);

    uint8_t zbuf[4096];
    memset(zbuf, 0x33, sizeof(zbuf));
    write_all_file(lock_path, zbuf, sizeof(zbuf));

    HANDLE fh[2] = {
        CreateFileW(lock_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL),
        CreateFileW(lock_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)
    };
    HANDLE maps[2] = { NULL, NULL };
    BYTE  *views[2] = { NULL, NULL };

    /* Track active locks per (handle, slot) to cleanly unlock on teardown */
    struct { int held; DWORD off; DWORD len; } locks[2][4];
    memset(locks, 0, sizeof(locks));

    static const LPCWSTR kEnvNames[4] = {
        L"TT_P8R2_S2_0", L"TT_P8R2_S2_1", L"TT_P8R2_S2_2", L"TT_P8R2_S2_3"
    };

    for (uint32_t step = 1; step <= cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 6u;

        if (op == 0) {
            /* Write/read PrivateProfile key */
            sf_set_ctx(cfg, P, seed, step, "ini_rw");
            WCHAR sec[16], key[16], val[32], out[64] = { 0 };
            _snwprintf(sec, 16, L"S%u", (unsigned)(sf_rng_u32(&rng) % 3u));
            _snwprintf(key, 16, L"K%u", (unsigned)(sf_rng_u32(&rng) % 4u));
            int del = (sf_rng_u32(&rng) % 5u) == 0;
            _snwprintf(val, 32, L"V%u", (unsigned)(sf_rng_u32(&rng) % 1000u));
            BOOL wok = WritePrivateProfileStringW(sec, key, del ? NULL : val, ini_path);
            DWORD rlen = GetPrivateProfileStringW(sec, key, L"NONE", out, 64, ini_path);
            sf_log_step(cfg, P, seed, step, "ini_rw", wok ? 1 : 0, 0,
                        "del=%d,rl=%lu,h=%016llx", del, (unsigned long)rlen,
                        (unsigned long long)sf_hash_bytes(out, rlen * 2u));
        } else if (op == 1) {
            /* PrivateProfileStruct roundtrip */
            sf_set_ctx(cfg, P, seed, step, "ini_struct");
            uint8_t s_in[8], s_out[8] = { 0 };
            for (int j = 0; j < 8; j++) s_in[j] = (uint8_t)(sf_rng_u32(&rng) & 0xFFu);
            WCHAR key[16];
            _snwprintf(key, 16, L"B%u", (unsigned)(sf_rng_u32(&rng) & 3u));
            BOOL w = WritePrivateProfileStructW(L"Bin", key, s_in, sizeof(s_in), ini_path);
            BOOL r = GetPrivateProfileStructW(L"Bin", key, s_out, sizeof(s_out), ini_path);
            int eq = (r && memcmp(s_in, s_out, sizeof(s_in)) == 0) ? 1 : 0;
            sf_log_step(cfg, P, seed, step, "ini_struct", (w && r) ? 1 : 0, 0, "eq=%d", eq);
        } else if (op == 2) {
            /* LockFileEx on handle slot 0 or 1 */
            sf_set_ctx(cfg, P, seed, step, "file_lock");
            uint32_t hi = sf_rng_u32(&rng) & 1u;
            uint32_t ls = sf_rng_u32(&rng) & 3u;
            if (fh[hi] != INVALID_HANDLE_VALUE && !locks[hi][ls].held) {
                DWORD off = (sf_rng_u32(&rng) % 4u) * 32u;
                DWORD len = 32u + (sf_rng_u32(&rng) % 2u) * 32u;
                DWORD fl  = LOCKFILE_FAIL_IMMEDIATELY | ((sf_rng_u32(&rng) & 1u) ? LOCKFILE_EXCLUSIVE_LOCK : 0u);
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.Offset = off;
                sf_gle_arm();
                BOOL ok = LockFileEx(fh[hi], fl, 0, len, 0, &ov);
                DWORD g = sf_gle_read();
                if (ok) {
                    locks[hi][ls].held = 1;
                    locks[hi][ls].off = off;
                    locks[hi][ls].len = len;
                }
                sf_log_step(cfg, P, seed, step, "file_lock", ok ? 1 : 0, g,
                            "hi=%u,off=%lu,len=%lu,ex=%u", hi, (unsigned long)off,
                            (unsigned long)len, (fl & LOCKFILE_EXCLUSIVE_LOCK) ? 1u : 0u);
            } else {
                sf_log_step(cfg, P, seed, step, "file_lock", -1, 0, "hi=%u,ls=%u", hi, ls);
            }
        } else if (op == 3) {
            /* UnlockFileEx (valid or double-unlock) */
            sf_set_ctx(cfg, P, seed, step, "file_unlock");
            uint32_t hi = sf_rng_u32(&rng) & 1u;
            uint32_t ls = sf_rng_u32(&rng) & 3u;
            if (fh[hi] != INVALID_HANDLE_VALUE) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.Offset = locks[hi][ls].held ? locks[hi][ls].off : 256u;
                DWORD len = locks[hi][ls].held ? locks[hi][ls].len : 16u;
                sf_gle_arm();
                BOOL ok = UnlockFileEx(fh[hi], 0, len, 0, &ov);
                DWORD g = sf_gle_read();
                if (locks[hi][ls].held && ok) locks[hi][ls].held = 0;
                sf_log_step(cfg, P, seed, step, "file_unlock", ok ? 1 : 0, g, "hi=%u,ls=%u", hi, ls);
            } else {
                sf_log_step(cfg, P, seed, step, "file_unlock", -1, 0, "hi=%u", hi);
            }
        } else if (op == 4) {
            /* FileMapping + MapViewOfFile lifecycle */
            sf_set_ctx(cfg, P, seed, step, "file_map");
            uint32_t mi = sf_rng_u32(&rng) & 1u;
            if (!maps[mi] && fh[mi] != INVALID_HANDLE_VALUE) {
                maps[mi] = CreateFileMappingW(fh[mi], NULL, PAGE_READWRITE, 0, 4096, NULL);
                if (maps[mi]) views[mi] = (BYTE *)MapViewOfFile(maps[mi], FILE_MAP_ALL_ACCESS, 0, 0, 4096);
                if (views[mi]) views[mi][mi] = (BYTE)(step & 0xFFu);
                sf_log_step(cfg, P, seed, step, "file_map", views[mi] != NULL ? 1 : 0, 0, "mi=%u,act=map", mi);
            } else {
                if (views[mi]) { UnmapViewOfFile(views[mi]); views[mi] = NULL; }
                if (maps[mi]) { CloseHandle(maps[mi]); maps[mi] = NULL; }
                sf_log_step(cfg, P, seed, step, "file_map", 1, 0, "mi=%u,act=unmap", mi);
            }
        } else {
            /* Process env mutate + expand */
            sf_set_ctx(cfg, P, seed, step, "env_step");
            uint32_t ei = sf_rng_u32(&rng) & 3u;
            WCHAR val[24], out[64] = { 0 };
            int clear = (sf_rng_u32(&rng) % 4u) == 0;
            _snwprintf(val, 24, L"E%u", (unsigned)(sf_rng_u32(&rng) % 500u));
            BOOL ok = SetEnvironmentVariableW(kEnvNames[ei], clear ? NULL : val);
            DWORD el = ExpandEnvironmentStringsW(L"%TT_P8R2_S2_0%:%TT_P8R2_S2_1%", out, 64);
            sf_log_step(cfg, P, seed, step, "env_step", ok ? 1 : 0, 0, "el=%lu,h=%016llx",
                        (unsigned long)el, (unsigned long long)sf_hash_bytes(out, el > 0 ? el * 2u : 0));
        }
    }

    /* Teardown: unmap, unlock, close handles, remove temp files & env vars */
    for (int i = 0; i < 2; i++) {
        if (views[i]) UnmapViewOfFile(views[i]);
        if (maps[i]) CloseHandle(maps[i]);
        if (fh[i] != INVALID_HANDLE_VALUE) {
            for (int j = 0; j < 4; j++) {
                if (locks[i][j].held) {
                    OVERLAPPED ov;
                    memset(&ov, 0, sizeof(ov));
                    ov.Offset = locks[i][j].off;
                    UnlockFileEx(fh[i], 0, locks[i][j].len, 0, &ov);
                }
            }
            CloseHandle(fh[i]);
        }
    }
    for (int i = 0; i < 4; i++) SetEnvironmentVariableW(kEnvNames[i], NULL);
    WritePrivateProfileStringW(NULL, NULL, NULL, ini_path);
    DeleteFileW(ini_path);
    DeleteFileW(lock_path);
}

static void k32_io_stage3a(sf_config_t *cfg) {
    const char *P = "k32_io";
    static const char kIniSeed[] =
        "[Sec1]\r\nKeyA=Hello\r\nNum=42\r\n;comment\r\n[Sec2]\r\nKeyB=World\r\n";
    static const char kDcbSeed[] =
        "baud=9600 parity=n data=8 stop=1 xon=on to=off";

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A03ULL);

        /* Mutated INI blobs (unique filename per mutation to bypass Win11 profile cache) */
        for (uint32_t m = 0; m < 2; m++) {
            uint32_t step = 3200u + m;
            sf_set_ctx(cfg, P, seed, step, "mut_ini");
            uint8_t buf[160];
            size_t slen = sizeof(kIniSeed) - 1;
            memcpy(buf, kIniSeed, slen);
            size_t mlen = sf_mutate_blob(&rng, buf, slen, sizeof(buf));
            /* Keep ASCII-clean bytes (strip 0x00 and high bytes > 0x7E) so host ACP never alters decoding */
            for (size_t k = 0; k < mlen; k++) {
                if (buf[k] == 0 || buf[k] > 0x7Eu) buf[k] = (uint8_t)('a' + (buf[k] % 26u));
            }
            WCHAR leaf[48], path[MAX_PATH];
            _snwprintf(leaf, 48, L"mi_%llu_%u.ini", (unsigned long long)seed, (unsigned)m);
            make_tmp_path(path, MAX_PATH, leaf);
            write_all_file(path, buf, (DWORD)mlen);

            WCHAR v1[64] = { 0 }, sn[128] = { 0 };
            DWORD r1 = GetPrivateProfileStringW(L"Sec1", L"KeyA", L"D", v1, 64, path);
            UINT  ri = GetPrivateProfileIntW(L"Sec1", L"Num", -1, path);
            DWORD rn = GetPrivateProfileSectionNamesW(sn, 128, path);
            WritePrivateProfileStringW(NULL, NULL, NULL, path);
            DeleteFileW(path);
            uint64_t h = sf_hash_bytes(v1, r1 * 2u) ^ sf_hash_bytes(sn, rn * 2u);
            sf_log_step(cfg, P, seed, step, "mut_ini", r1, 0,
                        "ri=%u,rn=%lu,h=%016llx", (unsigned)ri, (unsigned long)rn, (unsigned long long)h);
        }

        /* Mutated DCB strings */
        for (uint32_t m = 0; m < 2; m++) {
            uint32_t step = 3202u + m;
            sf_set_ctx(cfg, P, seed, step, "mut_dcb");
            uint8_t abuf[96];
            size_t slen = sizeof(kDcbSeed) - 1;
            memcpy(abuf, kDcbSeed, slen);
            size_t mlen = sf_mutate_blob(&rng, abuf, slen, sizeof(abuf) - 1);
            WCHAR wbuf[96];
            for (size_t k = 0; k < mlen; k++) {
                uint8_t c = abuf[k];
                if (c < 0x20u || c > 0x7Eu) c = (uint8_t)('0' + (c % 10u));
                wbuf[k] = (WCHAR)c;
            }
            wbuf[mlen] = L'\0';
            DCB dcb;
            COMMTIMEOUTS to;
            memset(&dcb, 0, sizeof(dcb));
            memset(&to, 0, sizeof(to));
            dcb.DCBlength = sizeof(dcb);
            sf_gle_arm();
            BOOL ok = BuildCommDCBAndTimeoutsW(wbuf, &dcb, &to);
            DWORD g = sf_gle_read();
            uint64_t h = ok ? (sf_hash_bytes(&dcb, sizeof(dcb)) ^ sf_hash_bytes(&to, sizeof(to))) : 0;
            sf_log_step(cfg, P, seed, step, "mut_dcb", ok ? 1 : 0, g,
                        "m=%u,h=%016llx", (unsigned)m, (unsigned long long)h);
        }
    }
}

typedef struct IoMtCtx {
    volatile LONG stop;
    WCHAR         ini_path[MAX_PATH];
    WCHAR         lock_path[MAX_PATH];
} IoMtCtx;

static DWORD WINAPI io_mt_worker(LPVOID arg) {
    IoMtCtx *c = (IoMtCtx *)arg;
    DWORD tid = GetCurrentThreadId();
    WCHAR key[24], out[64];
    _snwprintf(key, 24, L"K_%lu", (unsigned long)(tid & 0xFFu));
    HANDLE hf = CreateFileW(c->lock_path, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        WritePrivateProfileStringW(L"MT", key, L"123", c->ini_path);
        GetPrivateProfileStringW(L"MT", key, L"0", out, 64, c->ini_path);
        DCB dcb;
        memset(&dcb, 0, sizeof(dcb));
        dcb.DCBlength = sizeof(dcb);
        BuildCommDCBW(L"baud=9600 parity=n data=8 stop=1", &dcb);
        if (hf != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.Offset = (tid & 3u) * 32u;
            if (LockFileEx(hf, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov))
                UnlockFileEx(hf, 0, 16, 0, &ov);
        }
    }
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    return 0;
}

static void k32_io_stage3b(sf_config_t *cfg) {
    IoMtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    make_tmp_path(ctx.ini_path, MAX_PATH, L"mt_prof.ini");
    make_tmp_path(ctx.lock_path, MAX_PATH, L"mt_lock.bin");
    uint8_t z[1024];
    memset(z, 0, sizeof(z));
    write_all_file(ctx.lock_path, z, sizeof(z));

    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, io_mt_worker, &ctx, 0, NULL);
    Sleep(100);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    WritePrivateProfileStringW(NULL, NULL, NULL, ctx.ini_path);
    DeleteFileW(ctx.ini_path);
    DeleteFileW(ctx.lock_path);
    sf_log_step(cfg, "k32_io", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * Main Entry
 * ========================================================================= */

int main(int argc, char **argv) {
    sf_config_t cfg;
    int pr = sf_parse_args(&cfg, argc, argv);
    if (pr != 0) return pr > 0 ? 0 : 2;

    init_apis();
    if (!sf_make_temp_dir(g_tmp_dir, MAX_PATH, L"p8r2_k32")) {
        fprintf(stderr, "TEST_P8R2_FUZZ_K32_KBASE_1440 FAILED: temp dir\n");
        return 1;
    }

    HANDLE wd = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, "kbase_app")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) kbase_app_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                kbase_app_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            kbase_app_stage3a(&cfg);
            kbase_app_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "k32_nls")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) k32_nls_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                k32_nls_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            k32_nls_stage3a(&cfg);
            k32_nls_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "k32_io")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) k32_io_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                k32_io_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            k32_io_stage3a(&cfg);
            k32_io_stage3b(&cfg);
        }
    }

    sf_watchdog_stop(wd);
    sf_veh_end();
    sf_rm_tree(g_tmp_dir);

    if (cfg.failures == 0) {
        if (!cfg.diff_log) {
            printf("TEST_P8R2_FUZZ_K32_KBASE_1440 OK (seeds=%llu steps=%llu)\n",
                   (unsigned long long)cfg.total_seeds, (unsigned long long)cfg.total_steps);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P8R2_FUZZ_K32_KBASE_1440 FAILED (failures=%u steps=%llu)\n",
            (unsigned)cfg.failures, (unsigned long long)cfg.total_steps);
    return 1;
}
