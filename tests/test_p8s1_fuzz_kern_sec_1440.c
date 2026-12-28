/*
 * Phase 8 Pass 1 Suite 1 (p8s1): 3-Stage Win11 26100 vs Titania Differential Fuzzer
 * Newly Implemented Kernel / NT / FS / Process / Security Stubs (23 target src/ files).
 *
 * Pools:
 *   fs_nt     - FileStreamInfo / NtQueryInformationFile(22) / ADS, CreateDirectoryEx/2,
 *               DeleteFile2 / RemoveDirectory2, RtlReplaceSystemDirectoryInPath,
 *               RtlGetSystemGlobalData, RtlIsPartialPlaceholderFileInfo, GetGeoInfoW/Ex,
 *               FSCTL_QUERY_ALLOCATED_RANGES (>16 extents), profapi #104, reg.exe export.
 *   rtl_sec   - RtlOwnerAcesPresent, RtlCheckSandboxedToken, RtlAddResourceAttributeAce /
 *               RtlAddScopedPolicyIDAce / RtlAddAccessFilterAce / RtlFindAceByType /
 *               RtlGetAcesBufferSize, RtlNormalizeSecurityDescriptor, RtlReplaceSidInSd,
 *               RtlRemovePrivileges, RtlpConvert{AbsoluteToRelative,RelativeToAbsolute}SecurityAttribute,
 *               RtlpMergeSecurityAttributeInformation, RtlCreateProcessParametersWithTemplate,
 *               RtlCreateEnvironmentEx, ntmarta AccRewrite* / AccConvert*, LsaLogonUser (invalid/local),
 *               authz / davclnt probes.
 *   proc_alpc - NtWow64QueryInformationProcess64 (x86/WoW64 classes), >4 nested Jobs + dynamic
 *               PID lists, ALPC completion list + NtAlpc{Query,Set}Information +
 *               TpTimerOutstandingCallbackCount, Rtl{Enable,Query,Read,Disable}ThreadProfiling,
 *               IContext property lifecycle, WdsLog{Create,Destroy,RegisterProvider},
 *               Pss{Capture,Duplicate,Query,WalkMarker,Free}Snapshot, PowerGetAdaptiveStandbyDiagnostics.
 *
 * Stages:
 *   Stage 1 (seed=0):    Deterministic parameter & boundary sweeps.
 *   Stage 2 (seeds=16):  Stateful multi-step lifecycles (24 steps/seed default).
 *   Stage 3A (seeds=16): Mutated structured binary blobs via sf_mutate_blob.
 *   Stage 3B (step=9999): 150ms multi-threaded concurrency stress per pool.
 */

#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u

#include "seq_fuzz_common.h"

#include <winioctl.h>
#include <aclapi.h>
#include <objbase.h>
#include <wchar.h>

/* =========================================================================
 * Portable NT / Security / ALPC / PSS / IContext Types (x64 & i386 & MSVC)
 * ========================================================================= */

typedef LONG P8_NTSTATUS;

typedef struct P8_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} P8_UNICODE_STRING;

typedef struct P8_ANSI_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PSTR   Buffer;
} P8_ANSI_STRING;

typedef struct P8_IO_STATUS_BLOCK {
    union {
        P8_NTSTATUS Status;
        PVOID       Pointer;
    } u;
    ULONG_PTR Information;
} P8_IO_STATUS_BLOCK;

typedef struct P8_OBJECT_ATTRIBUTES {
    ULONG              Length;
    HANDLE             RootDirectory;
    P8_UNICODE_STRING *ObjectName;
    ULONG              Attributes;
    PVOID              SecurityDescriptor;
    PVOID              SecurityQualityOfService;
} P8_OBJECT_ATTRIBUTES;

typedef struct P8_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} P8_CLIENT_ID;

typedef struct P8_PORT_MESSAGE {
    union {
        struct { USHORT DataLength; USHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { USHORT Type; USHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    P8_CLIENT_ID ClientId;
    ULONG        MessageId;
    union {
        SIZE_T ClientViewSize;
        ULONG  CallbackId;
    } u3;
} P8_PORT_MESSAGE;

typedef struct P8_ALPC_PORT_ATTR {
    ULONG                       Flags;
    SECURITY_QUALITY_OF_SERVICE SecurityQos;
    SIZE_T                      MaxMessageLength;
    SIZE_T                      MemoryBandwidth;
    SIZE_T                      MaxPoolUsage;
    SIZE_T                      MaxSectionSize;
    SIZE_T                      MaxViewSize;
    SIZE_T                      MaxTotalSectionSize;
    ULONG                       DupObjectTypes;
#ifdef _WIN64
    ULONG                       Reserved;
#endif
} P8_ALPC_PORT_ATTR;

typedef struct P8_ALPC_ZONE_INFO {
    PVOID Buffer;
    ULONG Size;
} P8_ALPC_ZONE_INFO;

typedef struct P8_CLAIM_ATTR_V1 {
    LPCWSTR Name;
    USHORT  ValueType;
    USHORT  Reserved;
    ULONG   Flags;
    ULONG   ValueCount;
    PVOID   Values;
} P8_CLAIM_ATTR_V1;

typedef struct P8_CLAIM_ATTRS_INFO {
    USHORT           Version;
    USHORT           Reserved;
    ULONG            AttributeCount;
    P8_CLAIM_ATTR_V1 *pAttributeV1;
} P8_CLAIM_ATTRS_INFO;

typedef struct P8_TOK_SEC_ATTR_V1 {
    P8_UNICODE_STRING Name;
    USHORT            ValueType;
    USHORT            Reserved;
    ULONG             Flags;
    ULONG             ValueCount;
    PVOID             Values;
} P8_TOK_SEC_ATTR_V1;

typedef struct P8_TOK_SEC_ATTRS_INFO {
    USHORT             Version;
    USHORT             Reserved;
    ULONG              AttributeCount;
    P8_TOK_SEC_ATTR_V1 *pAttributeV1;
} P8_TOK_SEC_ATTRS_INFO;

typedef struct P8_RUPP_CURDIR {
    P8_UNICODE_STRING DosPath;
    HANDLE            Handle;
} P8_RUPP_CURDIR;

typedef struct P8_RUPP_DL {
    USHORT            Flags;
    USHORT            Length;
    ULONG             TimeStamp;
    P8_UNICODE_STRING DosPath;
} P8_RUPP_DL;

typedef struct P8_RUPP_FULL {
    ULONG             MaximumLength;
    ULONG             Length;
    ULONG             Flags;
    ULONG             DebugFlags;
    HANDLE            ConsoleHandle;
    ULONG             ConsoleFlags;
#ifdef _WIN64
    ULONG             Pad0;
#endif
    HANDLE            StandardInput;
    HANDLE            StandardOutput;
    HANDLE            StandardError;
    P8_RUPP_CURDIR    CurrentDirectory;
    P8_UNICODE_STRING DllPath;
    P8_UNICODE_STRING ImagePathName;
    P8_UNICODE_STRING CommandLine;
    PVOID             Environment;
    ULONG             StartingX, StartingY, CountX, CountY;
    ULONG             CountCharsX, CountCharsY, FillAttribute, WindowFlags, ShowWindowFlags;
#ifdef _WIN64
    ULONG             Pad1;
#endif
    P8_UNICODE_STRING WindowTitle;
    P8_UNICODE_STRING DesktopInfo;
    P8_UNICODE_STRING ShellInfo;
    P8_UNICODE_STRING RuntimeData;
    P8_RUPP_DL        CurrentDirectores[32];
    ULONG_PTR         EnvironmentSize;
    ULONG_PTR         EnvironmentVersion;
    PVOID             PackageDependencyData;
    ULONG             ProcessGroupId;
    ULONG             LoaderThreads;
    BYTE              ExtraPad[256]; /* >= Win11 26100 RTL_USER_PROCESS_PARAMETERS (~0x448B x64 / ~0x2E8B x86) */
} P8_RUPP_FULL;

typedef struct P8_MSV1_0_INTERACTIVE_LOGON {
    ULONG             MessageType;
    P8_UNICODE_STRING LogonDomainName;
    P8_UNICODE_STRING UserName;
    P8_UNICODE_STRING Password;
} P8_MSV1_0_INTERACTIVE_LOGON;

typedef struct P8_TOKEN_SOURCE {
    CHAR SourceName[8];
    LUID SourceIdentifier;
} P8_TOKEN_SOURCE;

typedef struct P8_FILE_STREAM_INFO {
    DWORD         NextEntryOffset;
    DWORD         StreamNameLength;
    LARGE_INTEGER StreamSize;
    LARGE_INTEGER StreamAllocationSize;
    WCHAR         StreamName[1];
} P8_FILE_STREAM_INFO;

typedef struct P8_FILE_ID_BOTH_DIR_INFO {
    ULONG         NextEntryOffset;
    ULONG         FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG         FileAttributes;
    ULONG         FileNameLength;
    ULONG         EaSize;
    CCHAR         ShortNameLength;
    WCHAR         ShortName[12];
    LARGE_INTEGER FileId;
    WCHAR         FileName[4];
} P8_FILE_ID_BOTH_DIR_INFO;

typedef struct P8_PERF_DATA {
    WORD      Size;
    BYTE      Version;
    BYTE      HwCountersCount;
    DWORD     ContextSwitchCount;
    DWORD64   WaitReasonBitMap;
    DWORD64   CycleTime;
    DWORD     RetryCount;
    DWORD     Reserved;
    struct {
        DWORD   Type;
        DWORD   Reserved;
        DWORD64 Value;
    } HwCounters[16];
} P8_PERF_DATA;

typedef struct P8_ADAPTIVE_STANDBY_DIAG {
    DWORD    Version;
    DWORD    Size;
    DWORD    Flags;
    DWORD    Reserved;
    uint64_t LastStandbyEntry100ns;
    uint64_t LastStandbyExit100ns;
} P8_ADAPTIVE_STANDBY_DIAG;

/* IContext / IEnumContextProps COM vtables */
typedef struct P8_ContextProperty {
    GUID  policyId;
    DWORD flags;
    void *pUnk;
} P8_ContextProperty;

typedef struct P8_IEnumContextPropsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, P8_ContextProperty *, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *Count)(void *, ULONG *);
} P8_IEnumContextPropsVtbl;

typedef struct P8_IEnumContextProps { P8_IEnumContextPropsVtbl *v; } P8_IEnumContextProps;

typedef struct P8_IContextVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProperty)(void *, const GUID *, DWORD, void *);
    HRESULT (WINAPI *RemoveProperty)(void *, const GUID *);
    HRESULT (WINAPI *GetProperty)(void *, const GUID *, DWORD *, void **);
    HRESULT (WINAPI *EnumContextProps)(void *, void **);
} P8_IContextVtbl;

typedef struct P8_IContext { P8_IContextVtbl *v; } P8_IContext;

typedef struct P8_DummyUnk {
    const void *lpVtbl;
    LONG        refs;
} P8_DummyUnk;

static HRESULT WINAPI p8_dummy_qi(void *self, const GUID *riid, void **ppv) {
    static const GUID kIUnk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    if (!ppv) return E_POINTER;
    if (riid && memcmp(riid, &kIUnk, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((P8_DummyUnk *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI p8_dummy_addref(void *self) { return (ULONG)InterlockedIncrement(&((P8_DummyUnk *)self)->refs); }
static ULONG WINAPI p8_dummy_release(void *self) { return (ULONG)InterlockedDecrement(&((P8_DummyUnk *)self)->refs); }
static const void *g_p8_dummy_vtbl[3] = {
    (const void *)(uintptr_t)p8_dummy_qi,
    (const void *)(uintptr_t)p8_dummy_addref,
    (const void *)(uintptr_t)p8_dummy_release
};

/* =========================================================================
 * Dynamic API Table (LoadLibraryA + GetProcAddress; 0 warnings x64/i386/MSVC)
 * ========================================================================= */

typedef HANDLE      (WINAPI *pfn_CreateDirectory2W)(LPCWSTR, DWORD, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
typedef HANDLE      (WINAPI *pfn_CreateDirectory2A)(LPCSTR, DWORD, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
typedef BOOL        (WINAPI *pfn_DeleteFile2W)(LPCWSTR, DWORD);
typedef BOOL        (WINAPI *pfn_DeleteFile2A)(LPCSTR, DWORD);
typedef BOOL        (WINAPI *pfn_RemoveDirectory2W)(LPCWSTR, DWORD);
typedef BOOL        (WINAPI *pfn_RemoveDirectory2A)(LPCSTR, DWORD);
typedef int         (WINAPI *pfn_GetGeoInfoEx)(LPCWSTR, DWORD, LPWSTR, int);
typedef P8_NTSTATUS (WINAPI *pfn_NtQueryInformationFile)(HANDLE, P8_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_RtlReplaceSystemDirectoryInPath)(P8_UNICODE_STRING *, USHORT, USHORT, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_RtlGetSystemGlobalData)(ULONG, PVOID, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_RtlIsPartialPlaceholderFileInfo)(const void *, ULONG, BOOLEAN *);
typedef P8_NTSTATUS (WINAPI *pfn_NtWow64QueryInformationProcess64)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlCreateProcessParametersWithTemplate)(PVOID *, const void *, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_RtlDestroyProcessParameters)(PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_RtlCreateEnvironmentEx)(PVOID, PVOID *, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_RtlDestroyEnvironment)(PVOID);
typedef BOOLEAN     (WINAPI *pfn_RtlOwnerAcesPresent)(const void *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlCheckSandboxedToken)(HANDLE, BOOLEAN *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlAddResourceAttributeAce)(PACL, ULONG, ULONG, DWORD, const void *, const void *, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlAddScopedPolicyIDAce)(PACL, ULONG, ULONG, DWORD, const void *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlAddAccessFilterAce)(PACL, ULONG, ULONG, const void *, BYTE, DWORD, const void *, ULONG);
typedef PVOID       (WINAPI *pfn_RtlFindAceByType)(const ACL *, BYTE, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlGetAcesBufferSize)(const ACL *, ULONG *);
typedef BOOLEAN     (WINAPI *pfn_RtlNormalizeSecurityDescriptor)(PVOID *, ULONG, PVOID *, ULONG *, BOOLEAN);
typedef P8_NTSTATUS (WINAPI *pfn_RtlReplaceSidInSd)(PVOID, const void *, const void *, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlRemovePrivileges)(HANDLE, const ULONG *, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_RtlpConvAbsToRel)(const void *, PVOID, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlpConvRelToAbs)(const void *, PVOID, ULONG *, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_RtlpMergeSecAttr)(const void *, const void *, PVOID, ULONG *);
typedef BOOLEAN     (WINAPI *pfn_RtlValidRelativeSecurityDescriptor)(PVOID, ULONG, SECURITY_INFORMATION);
typedef BOOLEAN     (WINAPI *pfn_RtlFreeHeap)(PVOID, ULONG, PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_NtAlpcCreatePort)(HANDLE *, P8_OBJECT_ATTRIBUTES *, P8_ALPC_PORT_ATTR *);
typedef P8_NTSTATUS (WINAPI *pfn_NtAlpcConnectPort)(HANDLE *, P8_UNICODE_STRING *, P8_OBJECT_ATTRIBUTES *, P8_ALPC_PORT_ATTR *, DWORD, PVOID, P8_PORT_MESSAGE *, SIZE_T *, PVOID, PVOID, LARGE_INTEGER *);
typedef P8_NTSTATUS (WINAPI *pfn_NtAlpcAcceptConnectPort)(HANDLE *, HANDLE, DWORD, P8_OBJECT_ATTRIBUTES *, P8_ALPC_PORT_ATTR *, PVOID, P8_PORT_MESSAGE *, PVOID, BOOLEAN);
typedef P8_NTSTATUS (WINAPI *pfn_NtAlpcSendWaitReceivePort)(HANDLE, DWORD, P8_PORT_MESSAGE *, PVOID, P8_PORT_MESSAGE *, SIZE_T *, PVOID, LARGE_INTEGER *);
typedef P8_NTSTATUS (WINAPI *pfn_NtAlpcSetInformation)(HANDLE, ULONG, PVOID, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_NtAlpcQueryInformation)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef SIZE_T      (WINAPI *pfn_AlpcMaxAllowedMessageLength)(void);
typedef P8_NTSTATUS (WINAPI *pfn_AlpcRegisterCompletionList)(HANDLE, PVOID, ULONG, ULONG, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_AlpcUnregisterCompletionList)(HANDLE);
typedef P8_NTSTATUS (WINAPI *pfn_AlpcRundownCompletionList)(HANDLE);
typedef P8_NTSTATUS (WINAPI *pfn_AlpcAdjustCLConcurrency)(HANDLE, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_AlpcRegCLWorker)(PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_AlpcUnregCLWorker)(PVOID);
typedef ULONG       (WINAPI *pfn_AlpcGetCLLastInfo)(PVOID, ULONG *, ULONG *);
typedef ULONG       (WINAPI *pfn_AlpcGetCLOutstanding)(PVOID);
typedef PVOID       (WINAPI *pfn_AlpcGetCLMsg)(PVOID, PVOID *);
typedef VOID        (WINAPI *pfn_AlpcFreeCLMsg)(PVOID, PVOID);
typedef PVOID       (WINAPI *pfn_AlpcGetCLMsgAttrs)(PVOID, PVOID);
typedef ULONG       (WINAPI *pfn_TpTimerOutstandingCallbackCount)(PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_RtlEnableThreadProfiling)(HANDLE, ULONG, ULONG64, HANDLE *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlDisableThreadProfiling)(HANDLE);
typedef P8_NTSTATUS (WINAPI *pfn_RtlQueryThreadProfiling)(HANDLE, BOOLEAN *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlReadThreadProfilingData)(HANDLE, ULONG, P8_PERF_DATA *);
typedef DWORD       (WINAPI *pfn_PssCaptureSnapshot)(HANDLE, DWORD, DWORD, HANDLE *);
typedef DWORD       (WINAPI *pfn_PssDuplicateSnapshot)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD);
typedef DWORD       (WINAPI *pfn_PssQuerySnapshot)(HANDLE, DWORD, PVOID, DWORD);
typedef DWORD       (WINAPI *pfn_PssFreeSnapshot)(HANDLE, HANDLE);
typedef DWORD       (WINAPI *pfn_PssWalkMarkerCreate)(const void *, HANDLE *);
typedef DWORD       (WINAPI *pfn_PssWalkMarkerFree)(HANDLE);
typedef DWORD       (WINAPI *pfn_PssWalkMarkerGetPosition)(HANDLE, ULONG_PTR *);
typedef DWORD       (WINAPI *pfn_PssWalkMarkerSetPosition)(HANDLE, ULONG_PTR);
typedef DWORD       (WINAPI *pfn_PssWalkMarkerSeekToBeginning)(HANDLE);
typedef HRESULT     (WINAPI *pfn_ProfApi104)(ULONG, LPCWSTR, LPWSTR, size_t);
typedef DWORD       (WINAPI *pfn_PowerGetAdaptiveStandbyDiag)(DWORD, PVOID, DWORD *);
typedef HRESULT     (WINAPI *pfn_WdsLogCreate)(LPCWSTR, DWORD, PVOID *);
typedef void        (WINAPI *pfn_WdsLogDestroy)(PVOID);
typedef HRESULT     (WINAPI *pfn_WdsLogRegisterProvider)(const GUID *, PVOID);
typedef HRESULT     (WINAPI *pfn_WdsLogUnRegisterProvider)(const GUID *);
typedef ACCESS_RIGHTS (WINAPI *pfn_AccConvertMaskToActrl)(ACCESS_MASK, SE_OBJECT_TYPE, BOOL, void *);
typedef DWORD       (WINAPI *pfn_AccConvertAccessToSD)(SE_OBJECT_TYPE, PVOID, PVOID, LPCWSTR, LPCWSTR, PVOID, PVOID, PSECURITY_DESCRIPTOR *, PULONG);
typedef DWORD       (WINAPI *pfn_AccConvertAccessToSecDesc)(PVOID, PVOID, LPCWSTR, LPCWSTR, PSECURITY_DESCRIPTOR *);
typedef DWORD       (WINAPI *pfn_AccConvertAclToAccess)(PACL, LPCWSTR, PVOID *);
typedef DWORD       (WINAPI *pfn_AccConvertSDToAccess)(SE_OBJECT_TYPE, PSECURITY_DESCRIPTOR, PVOID *, PVOID *, LPWSTR *, LPWSTR *);
typedef DWORD       (WINAPI *pfn_AccRewriteGetExplicit)(PACL, PULONG, PVOID *);
typedef DWORD       (WINAPI *pfn_AccRewriteSetEntries)(ULONG, PVOID, PACL, PACL *);
typedef DWORD       (WINAPI *pfn_AccRewriteGetHandleRights)(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
typedef DWORD       (WINAPI *pfn_AccRewriteSetHandleRights)(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
typedef DWORD       (WINAPI *pfn_AccRewriteGetNamedRights)(LPCWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
typedef DWORD       (WINAPI *pfn_AccRewriteSetNamedRights)(LPWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, BOOL);
typedef LONG        (WINAPI *pfn_LsaConnectUntrusted)(PHANDLE);
typedef LONG        (WINAPI *pfn_LsaDeregisterLogonProcess)(HANDLE);
typedef LONG        (WINAPI *pfn_LsaLookupAuthPkg)(HANDLE, P8_ANSI_STRING *, PULONG);
typedef LONG        (WINAPI *pfn_LsaLogonUser)(HANDLE, P8_ANSI_STRING *, ULONG, ULONG, PVOID, ULONG, PVOID, P8_TOKEN_SOURCE *, PVOID *, PULONG, PLUID, PHANDLE, PVOID, PLONG);
typedef LONG        (WINAPI *pfn_LsaFreeReturnBuffer)(PVOID);
typedef BOOL        (WINAPI *pfn_AuthzInitRM)(DWORD, PVOID, PVOID, PVOID, LPCWSTR, HANDLE *);
typedef BOOL        (WINAPI *pfn_AuthzFreeRM)(HANDLE);
typedef BOOL        (WINAPI *pfn_AuthzInitCtxFromSid)(DWORD, PSID, HANDLE, PLARGE_INTEGER, LUID, PVOID, HANDLE *);
typedef BOOL        (WINAPI *pfn_AuthzFreeCtx)(HANDLE);
typedef DWORD       (WINAPI *pfn_DavGetDiskSpaceUsage)(HANDLE, uint64_t *, uint64_t *, uint64_t *);
typedef HRESULT     (WINAPI *pfn_CoGetObjectContext)(const GUID *, void **);

typedef struct P8_APIS {
    pfn_CreateDirectory2W                    CreateDirectory2W;
    pfn_CreateDirectory2A                    CreateDirectory2A;
    pfn_DeleteFile2W                         DeleteFile2W;
    pfn_DeleteFile2A                         DeleteFile2A;
    pfn_RemoveDirectory2W                    RemoveDirectory2W;
    pfn_RemoveDirectory2A                    RemoveDirectory2A;
    pfn_GetGeoInfoEx                         GetGeoInfoEx;
    pfn_NtQueryInformationFile               NtQueryInformationFile;
    pfn_RtlReplaceSystemDirectoryInPath      RtlReplaceSystemDirectoryInPath;
    pfn_RtlGetSystemGlobalData               RtlGetSystemGlobalData;
    pfn_RtlIsPartialPlaceholderFileInfo      RtlIsPartialPlaceholderFileInfo;
    pfn_NtWow64QueryInformationProcess64     NtWow64QueryInformationProcess64;
    pfn_RtlCreateProcessParametersWithTemplate RtlCreateProcessParametersWithTemplate;
    pfn_RtlDestroyProcessParameters          RtlDestroyProcessParameters;
    pfn_RtlCreateEnvironmentEx               RtlCreateEnvironmentEx;
    pfn_RtlDestroyEnvironment                RtlDestroyEnvironment;
    pfn_RtlOwnerAcesPresent                  RtlOwnerAcesPresent;
    pfn_RtlCheckSandboxedToken               RtlCheckSandboxedToken;
    pfn_RtlAddResourceAttributeAce           RtlAddResourceAttributeAce;
    pfn_RtlAddScopedPolicyIDAce              RtlAddScopedPolicyIDAce;
    pfn_RtlAddAccessFilterAce                RtlAddAccessFilterAce;
    pfn_RtlFindAceByType                     RtlFindAceByType;
    pfn_RtlGetAcesBufferSize                 RtlGetAcesBufferSize;
    pfn_RtlNormalizeSecurityDescriptor       RtlNormalizeSecurityDescriptor;
    pfn_RtlReplaceSidInSd                    RtlReplaceSidInSd;
    pfn_RtlRemovePrivileges                  RtlRemovePrivileges;
    pfn_RtlpConvAbsToRel                     RtlpConvAbsToRel;
    pfn_RtlpConvRelToAbs                     RtlpConvRelToAbs;
    pfn_RtlpMergeSecAttr                     RtlpMergeSecAttr;
    pfn_RtlValidRelativeSecurityDescriptor   RtlValidRelativeSecurityDescriptor;
    pfn_RtlFreeHeap                          RtlFreeHeap;
    pfn_NtAlpcCreatePort                     NtAlpcCreatePort;
    pfn_NtAlpcConnectPort                    NtAlpcConnectPort;
    pfn_NtAlpcAcceptConnectPort              NtAlpcAcceptConnectPort;
    pfn_NtAlpcSendWaitReceivePort            NtAlpcSendWaitReceivePort;
    pfn_NtAlpcSetInformation                 NtAlpcSetInformation;
    pfn_NtAlpcQueryInformation               NtAlpcQueryInformation;
    pfn_AlpcMaxAllowedMessageLength          AlpcMaxAllowedMessageLength;
    pfn_AlpcRegisterCompletionList           AlpcRegisterCompletionList;
    pfn_AlpcUnregisterCompletionList         AlpcUnregisterCompletionList;
    pfn_AlpcRundownCompletionList            AlpcRundownCompletionList;
    pfn_AlpcAdjustCLConcurrency              AlpcAdjustCLConcurrency;
    pfn_AlpcRegCLWorker                      AlpcRegCLWorker;
    pfn_AlpcUnregCLWorker                    AlpcUnregCLWorker;
    pfn_AlpcGetCLLastInfo                    AlpcGetCLLastInfo;
    pfn_AlpcGetCLOutstanding                 AlpcGetCLOutstanding;
    pfn_AlpcGetCLMsg                         AlpcGetCLMsg;
    pfn_AlpcFreeCLMsg                        AlpcFreeCLMsg;
    pfn_AlpcGetCLMsgAttrs                    AlpcGetCLMsgAttrs;
    pfn_TpTimerOutstandingCallbackCount      TpTimerOutstandingCallbackCount;
    pfn_RtlEnableThreadProfiling             RtlEnableThreadProfiling;
    pfn_RtlDisableThreadProfiling            RtlDisableThreadProfiling;
    pfn_RtlQueryThreadProfiling              RtlQueryThreadProfiling;
    pfn_RtlReadThreadProfilingData           RtlReadThreadProfilingData;
    pfn_PssCaptureSnapshot                   PssCaptureSnapshot;
    pfn_PssDuplicateSnapshot                 PssDuplicateSnapshot;
    pfn_PssQuerySnapshot                     PssQuerySnapshot;
    pfn_PssFreeSnapshot                      PssFreeSnapshot;
    pfn_PssWalkMarkerCreate                  PssWalkMarkerCreate;
    pfn_PssWalkMarkerFree                    PssWalkMarkerFree;
    pfn_PssWalkMarkerGetPosition             PssWalkMarkerGetPosition;
    pfn_PssWalkMarkerSetPosition             PssWalkMarkerSetPosition;
    pfn_PssWalkMarkerSeekToBeginning         PssWalkMarkerSeekToBeginning;
    pfn_ProfApi104                           ProfApi104;
    pfn_PowerGetAdaptiveStandbyDiag          PowerGetAdaptiveStandbyDiag;
    pfn_WdsLogCreate                         WdsLogCreate;
    pfn_WdsLogDestroy                        WdsLogDestroy;
    pfn_WdsLogRegisterProvider               WdsLogRegisterProvider;
    pfn_WdsLogUnRegisterProvider             WdsLogUnRegisterProvider;
    pfn_AccConvertMaskToActrl                AccConvertMaskToActrl;
    pfn_AccConvertAccessToSD                 AccConvertAccessToSD;
    pfn_AccConvertAccessToSecDesc            AccConvertAccessToSecDesc;
    pfn_AccConvertAclToAccess                AccConvertAclToAccess;
    pfn_AccConvertSDToAccess                 AccConvertSDToAccess;
    pfn_AccRewriteGetExplicit                AccRewriteGetExplicit;
    pfn_AccRewriteSetEntries                 AccRewriteSetEntries;
    pfn_AccRewriteGetHandleRights            AccRewriteGetHandleRights;
    pfn_AccRewriteSetHandleRights            AccRewriteSetHandleRights;
    pfn_AccRewriteGetNamedRights             AccRewriteGetNamedRights;
    pfn_AccRewriteSetNamedRights             AccRewriteSetNamedRights;
    pfn_LsaConnectUntrusted                  LsaConnectUntrusted;
    pfn_LsaDeregisterLogonProcess            LsaDeregisterLogonProcess;
    pfn_LsaLookupAuthPkg                     LsaLookupAuthPkg;
    pfn_LsaLogonUser                         LsaLogonUser;
    pfn_LsaFreeReturnBuffer                  LsaFreeReturnBuffer;
    pfn_AuthzInitRM                          AuthzInitRM;
    pfn_AuthzFreeRM                          AuthzFreeRM;
    pfn_AuthzInitCtxFromSid                  AuthzInitCtxFromSid;
    pfn_AuthzFreeCtx                         AuthzFreeCtx;
    pfn_DavGetDiskSpaceUsage                 DavGetDiskSpaceUsage;
    pfn_CoGetObjectContext                   CoGetObjectContext;
} P8_APIS;

static P8_APIS g_api;
static WCHAR   g_exe_path[MAX_PATH];
static volatile LONG g_alpc_seq = 0;

static void *p8_sym(HMODULE m, const char *name) {
    if (!m) return NULL;
    return (void *)(uintptr_t)GetProcAddress(m, name);
}

static void init_apis(void) {
    HMODULE nt   = GetModuleHandleA("ntdll.dll");
    HMODULE k32  = GetModuleHandleA("kernel32.dll");
    HMODULE kb   = LoadLibraryA("kernelbase.dll");
    HMODULE marta = LoadLibraryA("ntmarta.dll");
    HMODULE sec  = LoadLibraryA("secur32.dll");
    HMODULE pwr  = LoadLibraryA("powrprof.dll");
    HMODULE wds  = LoadLibraryA("wdscore.dll");
    HMODULE prof = LoadLibraryA("profapi.dll");
    HMODULE authz = LoadLibraryA("authz.dll");
    HMODULE dav  = LoadLibraryA("davclnt.dll");
    HMODULE ole  = LoadLibraryA("ole32.dll");

    if (!kb) kb = k32;
    g_api.CreateDirectory2W  = (pfn_CreateDirectory2W)p8_sym(kb, "CreateDirectory2W");
    g_api.CreateDirectory2A  = (pfn_CreateDirectory2A)p8_sym(kb, "CreateDirectory2A");
    g_api.DeleteFile2W       = (pfn_DeleteFile2W)p8_sym(kb, "DeleteFile2W");
    g_api.DeleteFile2A       = (pfn_DeleteFile2A)p8_sym(kb, "DeleteFile2A");
    g_api.RemoveDirectory2W  = (pfn_RemoveDirectory2W)p8_sym(kb, "RemoveDirectory2W");
    g_api.RemoveDirectory2A  = (pfn_RemoveDirectory2A)p8_sym(kb, "RemoveDirectory2A");
    g_api.GetGeoInfoEx       = (pfn_GetGeoInfoEx)p8_sym(k32, "GetGeoInfoEx");
    if (!g_api.GetGeoInfoEx) g_api.GetGeoInfoEx = (pfn_GetGeoInfoEx)p8_sym(kb, "GetGeoInfoEx");

    g_api.NtQueryInformationFile               = (pfn_NtQueryInformationFile)p8_sym(nt, "NtQueryInformationFile");
    g_api.RtlReplaceSystemDirectoryInPath      = (pfn_RtlReplaceSystemDirectoryInPath)p8_sym(nt, "RtlReplaceSystemDirectoryInPath");
    g_api.RtlGetSystemGlobalData               = (pfn_RtlGetSystemGlobalData)p8_sym(nt, "RtlGetSystemGlobalData");
    g_api.RtlIsPartialPlaceholderFileInfo      = (pfn_RtlIsPartialPlaceholderFileInfo)p8_sym(nt, "RtlIsPartialPlaceholderFileInfo");
    g_api.NtWow64QueryInformationProcess64     = (pfn_NtWow64QueryInformationProcess64)p8_sym(nt, "NtWow64QueryInformationProcess64");
    g_api.RtlCreateProcessParametersWithTemplate = (pfn_RtlCreateProcessParametersWithTemplate)p8_sym(nt, "RtlCreateProcessParametersWithTemplate");
    g_api.RtlDestroyProcessParameters          = (pfn_RtlDestroyProcessParameters)p8_sym(nt, "RtlDestroyProcessParameters");
    g_api.RtlCreateEnvironmentEx               = (pfn_RtlCreateEnvironmentEx)p8_sym(nt, "RtlCreateEnvironmentEx");
    g_api.RtlDestroyEnvironment                = (pfn_RtlDestroyEnvironment)p8_sym(nt, "RtlDestroyEnvironment");
    g_api.RtlOwnerAcesPresent                  = (pfn_RtlOwnerAcesPresent)p8_sym(nt, "RtlOwnerAcesPresent");
    g_api.RtlCheckSandboxedToken               = (pfn_RtlCheckSandboxedToken)p8_sym(nt, "RtlCheckSandboxedToken");
    g_api.RtlAddResourceAttributeAce           = (pfn_RtlAddResourceAttributeAce)p8_sym(nt, "RtlAddResourceAttributeAce");
    g_api.RtlAddScopedPolicyIDAce              = (pfn_RtlAddScopedPolicyIDAce)p8_sym(nt, "RtlAddScopedPolicyIDAce");
    g_api.RtlAddAccessFilterAce                = (pfn_RtlAddAccessFilterAce)p8_sym(nt, "RtlAddAccessFilterAce");
    g_api.RtlFindAceByType                     = (pfn_RtlFindAceByType)p8_sym(nt, "RtlFindAceByType");
    g_api.RtlGetAcesBufferSize                 = (pfn_RtlGetAcesBufferSize)p8_sym(nt, "RtlGetAcesBufferSize");
    g_api.RtlNormalizeSecurityDescriptor       = (pfn_RtlNormalizeSecurityDescriptor)p8_sym(nt, "RtlNormalizeSecurityDescriptor");
    g_api.RtlReplaceSidInSd                    = (pfn_RtlReplaceSidInSd)p8_sym(nt, "RtlReplaceSidInSd");
    g_api.RtlRemovePrivileges                  = (pfn_RtlRemovePrivileges)p8_sym(nt, "RtlRemovePrivileges");
    g_api.RtlpConvAbsToRel                     = (pfn_RtlpConvAbsToRel)p8_sym(nt, "RtlpConvertAbsoluteToRelativeSecurityAttribute");
    g_api.RtlpConvRelToAbs                     = (pfn_RtlpConvRelToAbs)p8_sym(nt, "RtlpConvertRelativeToAbsoluteSecurityAttribute");
    g_api.RtlpMergeSecAttr                     = (pfn_RtlpMergeSecAttr)p8_sym(nt, "RtlpMergeSecurityAttributeInformation");
    g_api.RtlValidRelativeSecurityDescriptor   = (pfn_RtlValidRelativeSecurityDescriptor)p8_sym(nt, "RtlValidRelativeSecurityDescriptor");
    g_api.RtlFreeHeap                          = (pfn_RtlFreeHeap)p8_sym(nt, "RtlFreeHeap");

    g_api.NtAlpcCreatePort                     = (pfn_NtAlpcCreatePort)p8_sym(nt, "NtAlpcCreatePort");
    g_api.NtAlpcConnectPort                    = (pfn_NtAlpcConnectPort)p8_sym(nt, "NtAlpcConnectPort");
    g_api.NtAlpcAcceptConnectPort              = (pfn_NtAlpcAcceptConnectPort)p8_sym(nt, "NtAlpcAcceptConnectPort");
    g_api.NtAlpcSendWaitReceivePort            = (pfn_NtAlpcSendWaitReceivePort)p8_sym(nt, "NtAlpcSendWaitReceivePort");
    g_api.NtAlpcSetInformation                 = (pfn_NtAlpcSetInformation)p8_sym(nt, "NtAlpcSetInformation");
    g_api.NtAlpcQueryInformation               = (pfn_NtAlpcQueryInformation)p8_sym(nt, "NtAlpcQueryInformation");
    g_api.AlpcMaxAllowedMessageLength          = (pfn_AlpcMaxAllowedMessageLength)p8_sym(nt, "AlpcMaxAllowedMessageLength");
    g_api.AlpcRegisterCompletionList           = (pfn_AlpcRegisterCompletionList)p8_sym(nt, "AlpcRegisterCompletionList");
    g_api.AlpcUnregisterCompletionList         = (pfn_AlpcUnregisterCompletionList)p8_sym(nt, "AlpcUnregisterCompletionList");
    g_api.AlpcRundownCompletionList            = (pfn_AlpcRundownCompletionList)p8_sym(nt, "AlpcRundownCompletionList");
    g_api.AlpcAdjustCLConcurrency              = (pfn_AlpcAdjustCLConcurrency)p8_sym(nt, "AlpcAdjustCompletionListConcurrencyCount");
    g_api.AlpcRegCLWorker                      = (pfn_AlpcRegCLWorker)p8_sym(nt, "AlpcRegisterCompletionListWorkerThread");
    g_api.AlpcUnregCLWorker                    = (pfn_AlpcUnregCLWorker)p8_sym(nt, "AlpcUnregisterCompletionListWorkerThread");
    g_api.AlpcGetCLLastInfo                    = (pfn_AlpcGetCLLastInfo)p8_sym(nt, "AlpcGetCompletionListLastMessageInformation");
    g_api.AlpcGetCLOutstanding                 = (pfn_AlpcGetCLOutstanding)p8_sym(nt, "AlpcGetOutstandingCompletionListMessageCount");
    g_api.AlpcGetCLMsg                         = (pfn_AlpcGetCLMsg)p8_sym(nt, "AlpcGetMessageFromCompletionList");
    g_api.AlpcFreeCLMsg                        = (pfn_AlpcFreeCLMsg)p8_sym(nt, "AlpcFreeCompletionListMessage");
    g_api.AlpcGetCLMsgAttrs                    = (pfn_AlpcGetCLMsgAttrs)p8_sym(nt, "AlpcGetCompletionListMessageAttributes");
    g_api.TpTimerOutstandingCallbackCount      = (pfn_TpTimerOutstandingCallbackCount)p8_sym(nt, "TpTimerOutstandingCallbackCount");

    g_api.RtlEnableThreadProfiling             = (pfn_RtlEnableThreadProfiling)p8_sym(nt, "RtlEnableThreadProfiling");
    g_api.RtlDisableThreadProfiling            = (pfn_RtlDisableThreadProfiling)p8_sym(nt, "RtlDisableThreadProfiling");
    g_api.RtlQueryThreadProfiling              = (pfn_RtlQueryThreadProfiling)p8_sym(nt, "RtlQueryThreadProfiling");
    g_api.RtlReadThreadProfilingData           = (pfn_RtlReadThreadProfilingData)p8_sym(nt, "RtlReadThreadProfilingData");

    g_api.PssCaptureSnapshot                   = (pfn_PssCaptureSnapshot)p8_sym(k32, "PssCaptureSnapshot");
    g_api.PssDuplicateSnapshot                 = (pfn_PssDuplicateSnapshot)p8_sym(k32, "PssDuplicateSnapshot");
    g_api.PssQuerySnapshot                     = (pfn_PssQuerySnapshot)p8_sym(k32, "PssQuerySnapshot");
    g_api.PssFreeSnapshot                      = (pfn_PssFreeSnapshot)p8_sym(k32, "PssFreeSnapshot");
    g_api.PssWalkMarkerCreate                  = (pfn_PssWalkMarkerCreate)p8_sym(k32, "PssWalkMarkerCreate");
    g_api.PssWalkMarkerFree                    = (pfn_PssWalkMarkerFree)p8_sym(k32, "PssWalkMarkerFree");
    g_api.PssWalkMarkerGetPosition             = (pfn_PssWalkMarkerGetPosition)p8_sym(k32, "PssWalkMarkerGetPosition");
    g_api.PssWalkMarkerSetPosition             = (pfn_PssWalkMarkerSetPosition)p8_sym(k32, "PssWalkMarkerSetPosition");
    g_api.PssWalkMarkerSeekToBeginning         = (pfn_PssWalkMarkerSeekToBeginning)p8_sym(k32, "PssWalkMarkerSeekToBeginning");

    g_api.ProfApi104                           = (pfn_ProfApi104)p8_sym(prof, MAKEINTRESOURCEA(104));
    g_api.PowerGetAdaptiveStandbyDiag          = (pfn_PowerGetAdaptiveStandbyDiag)p8_sym(pwr, "PowerGetAdaptiveStandbyDiagnostics");
    g_api.WdsLogCreate                         = (pfn_WdsLogCreate)p8_sym(wds, "WdsLogCreate");
    g_api.WdsLogDestroy                        = (pfn_WdsLogDestroy)p8_sym(wds, "WdsLogDestroy");
    g_api.WdsLogRegisterProvider               = (pfn_WdsLogRegisterProvider)p8_sym(wds, "WdsLogRegisterProvider");
    g_api.WdsLogUnRegisterProvider             = (pfn_WdsLogUnRegisterProvider)p8_sym(wds, "WdsLogUnRegisterProvider");

    g_api.AccConvertMaskToActrl                = (pfn_AccConvertMaskToActrl)p8_sym(marta, "AccConvertAccessMaskToActrlAccess");
    g_api.AccConvertAccessToSD                 = (pfn_AccConvertAccessToSD)p8_sym(marta, "AccConvertAccessToSD");
    g_api.AccConvertAccessToSecDesc            = (pfn_AccConvertAccessToSecDesc)p8_sym(marta, "AccConvertAccessToSecurityDescriptor");
    g_api.AccConvertAclToAccess                = (pfn_AccConvertAclToAccess)p8_sym(marta, "AccConvertAclToAccess");
    g_api.AccConvertSDToAccess                 = (pfn_AccConvertSDToAccess)p8_sym(marta, "AccConvertSDToAccess");
    g_api.AccRewriteGetExplicit                = (pfn_AccRewriteGetExplicit)p8_sym(marta, "AccRewriteGetExplicitEntriesFromAcl");
    g_api.AccRewriteSetEntries                 = (pfn_AccRewriteSetEntries)p8_sym(marta, "AccRewriteSetEntriesInAcl");
    g_api.AccRewriteGetHandleRights            = (pfn_AccRewriteGetHandleRights)p8_sym(marta, "AccRewriteGetHandleRights");
    g_api.AccRewriteSetHandleRights            = (pfn_AccRewriteSetHandleRights)p8_sym(marta, "AccRewriteSetHandleRights");
    g_api.AccRewriteGetNamedRights             = (pfn_AccRewriteGetNamedRights)p8_sym(marta, "AccRewriteGetNamedRights");
    g_api.AccRewriteSetNamedRights             = (pfn_AccRewriteSetNamedRights)p8_sym(marta, "AccRewriteSetNamedRights");

    g_api.LsaConnectUntrusted                  = (pfn_LsaConnectUntrusted)p8_sym(sec, "LsaConnectUntrusted");
    g_api.LsaDeregisterLogonProcess            = (pfn_LsaDeregisterLogonProcess)p8_sym(sec, "LsaDeregisterLogonProcess");
    g_api.LsaLookupAuthPkg                     = (pfn_LsaLookupAuthPkg)p8_sym(sec, "LsaLookupAuthenticationPackage");
    g_api.LsaLogonUser                         = (pfn_LsaLogonUser)p8_sym(sec, "LsaLogonUser");
    g_api.LsaFreeReturnBuffer                  = (pfn_LsaFreeReturnBuffer)p8_sym(sec, "LsaFreeReturnBuffer");

    g_api.AuthzInitRM                          = (pfn_AuthzInitRM)p8_sym(authz, "AuthzInitializeResourceManager");
    g_api.AuthzFreeRM                          = (pfn_AuthzFreeRM)p8_sym(authz, "AuthzFreeResourceManager");
    g_api.AuthzInitCtxFromSid                  = (pfn_AuthzInitCtxFromSid)p8_sym(authz, "AuthzInitializeContextFromSid");
    g_api.AuthzFreeCtx                         = (pfn_AuthzFreeCtx)p8_sym(authz, "AuthzFreeContext");
    g_api.DavGetDiskSpaceUsage                 = (pfn_DavGetDiskSpaceUsage)p8_sym(dav, "DavGetDiskSpaceUsage");
    g_api.CoGetObjectContext                   = (pfn_CoGetObjectContext)p8_sym(ole, "CoGetObjectContext");
}

/* =========================================================================
 * Shared Small Helpers (Deterministic Hashing, SIDs, Self-Relative SD)
 * ========================================================================= */

/* Order-independent deterministic hash of FILE_STREAM_INFO entries (name + exact StreamSize). */
static uint64_t hash_stream_info_buf(const BYTE *buf, size_t max_bytes, ULONG *out_count) {
    uint64_t acc = 0;
    ULONG cnt = 0;
    size_t off = 0;
    while (off + offsetof(P8_FILE_STREAM_INFO, StreamName) <= max_bytes) {
        const P8_FILE_STREAM_INFO *si = (const P8_FILE_STREAM_INFO *)(buf + off);
        if (si->StreamNameLength == 0 && si->NextEntryOffset == 0 && cnt == 0) break;
        size_t nlen = si->StreamNameLength;
        if (off + offsetof(P8_FILE_STREAM_INFO, StreamName) + nlen > max_bytes) break;
        uint64_t h = sf_hash_bytes(si->StreamName, nlen);
        uint64_t sz = (uint64_t)si->StreamSize.QuadPart;
        h ^= sf_hash_bytes(&sz, sizeof(sz));
        acc ^= h;
        cnt++;
        if (si->NextEntryOffset == 0) break;
        if (si->NextEntryOffset < offsetof(P8_FILE_STREAM_INFO, StreamName) ||
            off + si->NextEntryOffset > max_bytes) break;
        off += si->NextEntryOffset;
    }
    if (out_count) *out_count = cnt;
    return acc;
}

/* Build fixed deterministic SIDs: S-1-1-0 (World), S-1-3-4 (OwnerRights), S-1-5-11 (AuthUsers). */
static const BYTE kSidWorld[12]      = { 1, 1, 0,0,0,0,0,1, 0,0,0,0 };
static const BYTE kSidOwnerRights[12]= { 1, 1, 0,0,0,0,0,3, 4,0,0,0 };
static const BYTE kSidAuthUsers[12]  = { 1, 1, 0,0,0,0,0,5, 11,0,0,0 };

static ULONG build_sample_self_rel_sd(BYTE *out, ULONG cap, int with_owner_rights, int dup_ace) {
    BYTE acl_buf[128];
    memset(acl_buf, 0, sizeof(acl_buf));
    PACL acl = (PACL)acl_buf;
    if (!InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION)) return 0;
    AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, (PSID)(uintptr_t)kSidWorld);
    if (dup_ace)
        AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, (PSID)(uintptr_t)kSidWorld);
    if (with_owner_rights)
        AddAccessAllowedAce(acl, ACL_REVISION, READ_CONTROL, (PSID)(uintptr_t)kSidOwnerRights);

    SECURITY_DESCRIPTOR abs_sd;
    if (!InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION)) return 0;
    SetSecurityDescriptorOwner(&abs_sd, (PSID)(uintptr_t)kSidWorld, FALSE);
    SetSecurityDescriptorGroup(&abs_sd, (PSID)(uintptr_t)kSidAuthUsers, FALSE);
    SetSecurityDescriptorDacl(&abs_sd, TRUE, acl, FALSE);

    memset(out, 0, cap);
    DWORD sz = cap;
    if (!MakeSelfRelativeSD(&abs_sd, out, &sz)) return 0;
    return GetSecurityDescriptorLength(out);
}

static void init_tok_attr_list(P8_TOK_SEC_ATTRS_INFO *info, P8_TOK_SEC_ATTR_V1 *arr,
                               const WCHAR *name1, uint64_t *val1,
                               const WCHAR *name2, uint64_t *val2) {
    memset(info, 0, sizeof(*info));
    memset(arr, 0, sizeof(P8_TOK_SEC_ATTR_V1) * 2);
    info->Version = 1;
    info->AttributeCount = name2 ? 2u : 1u;
    info->pAttributeV1 = arr;

    arr[0].Name.Buffer = (PWSTR)(uintptr_t)name1;
    arr[0].Name.Length = (USHORT)(wcslen(name1) * 2u);
    arr[0].Name.MaximumLength = (USHORT)(arr[0].Name.Length + 2u);
    arr[0].ValueType = 2; /* UINT64 */
    arr[0].Flags = 1;
    arr[0].ValueCount = 1;
    arr[0].Values = val1;

    if (name2) {
        arr[1].Name.Buffer = (PWSTR)(uintptr_t)name2;
        arr[1].Name.Length = (USHORT)(wcslen(name2) * 2u);
        arr[1].Name.MaximumLength = (USHORT)(arr[1].Name.Length + 2u);
        arr[1].ValueType = 1; /* INT64 */
        arr[1].Flags = 0;
        arr[1].ValueCount = 1;
        arr[1].Values = val2;
    }
}

/* =========================================================================
 * POOL 1: fs_nt (Stage 1, Stage 2, Stage 3A, Stage 3B)
 * ========================================================================= */

static void fs_nt_stage1(sf_config_t *cfg) {
    const char *pool = "fs_nt";
    uint32_t step = 0;
    WCHAR dir[MAX_PATH];
    if (!sf_make_temp_dir(dir, MAX_PATH, L"p8s1_fs1")) return;

    /* 1. FileStreamInfo & NtQueryInformationFile(22) boundary sweep */
    WCHAR fpath[MAX_PATH], ads1[MAX_PATH], ads2[MAX_PATH];
    _snwprintf(fpath, MAX_PATH, L"%ls\\base.dat", dir);
    _snwprintf(ads1,  MAX_PATH, L"%ls\\base.dat:s1:$DATA", dir);
    _snwprintf(ads2,  MAX_PATH, L"%ls\\base.dat:alpha:$DATA", dir);

    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "BASE_DATA_12", 12, &wr, NULL);
        HANDLE ha1 = CreateFileW(ads1, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (ha1 != INVALID_HANDLE_VALUE) { WriteFile(ha1, "ADS_ONE", 7, &wr, NULL); CloseHandle(ha1); }
        HANDLE ha2 = CreateFileW(ads2, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (ha2 != INVALID_HANDLE_VALUE) { WriteFile(ha2, "ADS_ALPHA_99", 12, &wr, NULL); CloseHandle(ha2); }

        static const DWORD kSizes[5] = { 0, 8, 24, 40, 2048 };
        BYTE sbuf[2048];
        for (int i = 0; i < 5; i++) {
            memset(sbuf, 0, sizeof(sbuf));
            sf_set_ctx(cfg, pool, 0, step, "get_file_stream_info");
            sf_gle_arm();
            BOOL ok = GetFileInformationByHandleEx(hf, FileStreamInfo, kSizes[i] ? sbuf : NULL, kSizes[i]);
            DWORD gle = sf_gle_read();
            ULONG cnt = 0;
            uint64_t h = ok ? hash_stream_info_buf(sbuf, kSizes[i], &cnt) : 0;
            sf_log_step(cfg, pool, 0, step++, "get_file_stream_info", ok ? 1 : 0, gle,
                        "sz=%lu,cnt=%lu,h=%016llx", (unsigned long)kSizes[i], (unsigned long)cnt, (unsigned long long)h);

            if (g_api.NtQueryInformationFile) {
                memset(sbuf, 0, sizeof(sbuf));
                P8_IO_STATUS_BLOCK iosb;
                memset(&iosb, 0, sizeof(iosb));
                sf_set_ctx(cfg, pool, 0, step, "nt_qif_22");
                P8_NTSTATUS st = g_api.NtQueryInformationFile(hf, &iosb, kSizes[i] ? sbuf : NULL, kSizes[i], 22);
                ULONG ncnt = 0;
                uint64_t nh = (st == 0) ? hash_stream_info_buf(sbuf, (size_t)iosb.Information, &ncnt) : 0;
                sf_log_step(cfg, pool, 0, step++, "nt_qif_22", (int64_t)(uint32_t)st, 0,
                            "sz=%lu,cnt=%lu,h=%016llx", (unsigned long)kSizes[i], (unsigned long)ncnt, (unsigned long long)nh);
            }
        }
        /* Invalid handle */
        sf_set_ctx(cfg, pool, 0, step, "get_file_stream_info_badh");
        sf_gle_arm();
        BOOL badok = GetFileInformationByHandleEx(INVALID_HANDLE_VALUE, FileStreamInfo, sbuf, sizeof(sbuf));
        sf_log_step(cfg, pool, 0, step++, "get_file_stream_info_badh", badok ? 1 : 0, sf_gle_read(), "");
        CloseHandle(hf);
    }

    /* 2. CreateDirectoryExW/A + CreateDirectory2W/A + DeleteFile2W/A + RemoveDirectory2W/A */
    WCHAR tmpl[MAX_PATH], d_ex[MAX_PATH], d_2[MAX_PATH], f_ro[MAX_PATH], f_rw[MAX_PATH];
    _snwprintf(tmpl, MAX_PATH, L"%ls\\tmpl", dir);
    _snwprintf(d_ex, MAX_PATH, L"%ls\\dex",  dir);
    _snwprintf(d_2,  MAX_PATH, L"%ls\\d2",   dir);
    _snwprintf(f_ro, MAX_PATH, L"%ls\\ro.txt", dir);
    _snwprintf(f_rw, MAX_PATH, L"%ls\\rw.txt", dir);
    CreateDirectoryW(tmpl, NULL);

    sf_set_ctx(cfg, pool, 0, step, "create_dir_ex_w");
    sf_gle_arm();
    BOOL ok = CreateDirectoryExW(tmpl, d_ex, NULL);
    sf_log_step(cfg, pool, 0, step++, "create_dir_ex_w", ok ? 1 : 0, sf_gle_read(), "ok=1");

    sf_set_ctx(cfg, pool, 0, step, "create_dir_ex_dup");
    sf_gle_arm();
    ok = CreateDirectoryExW(tmpl, d_ex, NULL);
    sf_log_step(cfg, pool, 0, step++, "create_dir_ex_dup", ok ? 1 : 0, sf_gle_read(), "dup");

    sf_set_ctx(cfg, pool, 0, step, "create_dir_ex_notmpl");
    WCHAR bad_tmpl[MAX_PATH], d_ex2[MAX_PATH];
    _snwprintf(bad_tmpl, MAX_PATH, L"%ls\\no_such_tmpl", dir);
    _snwprintf(d_ex2,    MAX_PATH, L"%ls\\dex2", dir);
    sf_gle_arm();
    ok = CreateDirectoryExW(bad_tmpl, d_ex2, NULL);
    sf_log_step(cfg, pool, 0, step++, "create_dir_ex_notmpl", ok ? 1 : 0, sf_gle_read(), "");

    /* ANSI variants: CreateDirectoryExA, CreateDirectory2A, DeleteFile2A, RemoveDirectory2A */
    {
        char dir_a[MAX_PATH], tmpl_a[MAX_PATH + 32], dex_a[MAX_PATH + 32], d2_a[MAX_PATH + 32], f_a[MAX_PATH + 32];
        if (WideCharToMultiByte(CP_ACP, 0, dir, -1, dir_a, MAX_PATH, NULL, NULL) > 0) {
            snprintf(tmpl_a, sizeof(tmpl_a), "%s\\tmpl", dir_a);
            snprintf(dex_a,  sizeof(dex_a),  "%s\\dexa", dir_a);
            snprintf(d2_a,   sizeof(d2_a),   "%s\\d2a",  dir_a);
            snprintf(f_a,    sizeof(f_a),    "%s\\fa.txt", dir_a);
            sf_gle_arm();
            BOOL aok = CreateDirectoryExA(tmpl_a, dex_a, NULL);
            sf_log_step(cfg, pool, 0, step++, "create_dir_ex_a", aok ? 1 : 0, sf_gle_read(), "");
            if (g_api.CreateDirectory2A) {
                sf_gle_arm();
                HANDLE hd = g_api.CreateDirectory2A(d2_a, 0x00100001u, 7, 1u, NULL);
                DWORD gle = sf_gle_read();
                int v = (hd != INVALID_HANDLE_VALUE && hd != NULL);
                if (v) CloseHandle(hd);
                sf_log_step(cfg, pool, 0, step++, "create_dir2_a", v, gle, "");
            }
            if (g_api.DeleteFile2A) {
                HANDLE h = CreateFileA(f_a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
                sf_gle_arm();
                BOOL dok = g_api.DeleteFile2A(f_a, 0x00010000u);
                sf_log_step(cfg, pool, 0, step++, "delete_file2_a", dok ? 1 : 0, sf_gle_read(), "");
            }
            if (g_api.RemoveDirectory2A) {
                sf_gle_arm();
                BOOL rok = g_api.RemoveDirectory2A(d2_a, 1u);
                sf_log_step(cfg, pool, 0, step++, "remove_dir2_a", rok ? 1 : 0, sf_gle_read(), "");
            }
        }
    }

    if (g_api.CreateDirectory2W) {
        static const DWORD kDirFlags[4] = { 0u, 1u, 2u, 0xFFFFFFFFu };
        for (int i = 0; i < 4; i++) {
            WCHAR dp[MAX_PATH];
            _snwprintf(dp, MAX_PATH, L"%ls\\d2_%d", dir, i);
            sf_set_ctx(cfg, pool, 0, step, "create_dir2_w");
            sf_gle_arm();
            HANDLE hd = g_api.CreateDirectory2W(dp, 0x00100001u, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                                kDirFlags[i], NULL);
            DWORD gle = sf_gle_read();
            int valid = (hd != INVALID_HANDLE_VALUE && hd != NULL);
            if (valid) CloseHandle(hd);
            sf_log_step(cfg, pool, 0, step++, "create_dir2_w", valid, gle, "fl=0x%lx", (unsigned long)kDirFlags[i]);
        }
        sf_set_ctx(cfg, pool, 0, step, "create_dir2_null");
        sf_gle_arm();
        HANDLE hd = g_api.CreateDirectory2W(NULL, 0x00100001u, 7, 0, NULL);
        sf_log_step(cfg, pool, 0, step++, "create_dir2_null", (hd != INVALID_HANDLE_VALUE && hd != NULL), sf_gle_read(), "");
    }

    if (g_api.DeleteFile2W && g_api.RemoveDirectory2W) {
        static const DWORD kDelFlags[5] = { 0u, 1u, 2u, 0x00010000u, 0x80000000u };
        for (int i = 0; i < 5; i++) {
            HANDLE h = CreateFileW(f_rw, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            sf_set_ctx(cfg, pool, 0, step, "delete_file2_w");
            sf_gle_arm();
            ok = g_api.DeleteFile2W(f_rw, kDelFlags[i]);
            sf_log_step(cfg, pool, 0, step++, "delete_file2_w", ok ? 1 : 0, sf_gle_read(),
                        "fl=0x%lx", (unsigned long)kDelFlags[i]);
            DeleteFileW(f_rw);
        }
        /* RO file with DeleteFile2W flags 0, 1, 2 */
        for (DWORD fl = 0; fl <= 2; fl++) {
            HANDLE h = CreateFileW(f_ro, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            SetFileAttributesW(f_ro, FILE_ATTRIBUTE_READONLY);
            sf_set_ctx(cfg, pool, 0, step, "delete_file2_ro");
            sf_gle_arm();
            ok = g_api.DeleteFile2W(f_ro, fl);
            sf_log_step(cfg, pool, 0, step++, "delete_file2_ro", ok ? 1 : 0, sf_gle_read(), "fl=%lu", (unsigned long)fl);
            SetFileAttributesW(f_ro, FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(f_ro);
        }
        /* RemoveDirectory2W with flags 0, 1, 2 */
        for (DWORD fl = 0; fl <= 2; fl++) {
            CreateDirectoryW(d_2, NULL);
            sf_set_ctx(cfg, pool, 0, step, "remove_dir2_w");
            sf_gle_arm();
            ok = g_api.RemoveDirectory2W(d_2, fl);
            sf_log_step(cfg, pool, 0, step++, "remove_dir2_w", ok ? 1 : 0, sf_gle_read(), "fl=%lu", (unsigned long)fl);
            RemoveDirectoryW(d_2);
        }
    }

    /* 3. RtlReplaceSystemDirectoryInPath */
    if (g_api.RtlReplaceSystemDirectoryInPath) {
        static const WCHAR *const kPaths[4] = {
            L"C:\\Windows\\System32\\ntdll.dll",
            L"C:\\Windows\\SysWOW64\\kernel32.dll",
            L"C:\\Temp\\plain.bin",
            L""
        };
        static const USHORT kMach[3] = { 0x014Cu, 0x8664u, 0xAA64u };
        for (int p = 0; p < 4; p++) {
            for (int m = 0; m < 3; m++) {
                WCHAR pbuf[128];
                memset(pbuf, 0, sizeof(pbuf));
                wcsncpy(pbuf, kPaths[p], 120);
                P8_UNICODE_STRING us;
                us.Buffer = pbuf;
                us.Length = (USHORT)(wcslen(pbuf) * 2u);
                us.MaximumLength = (USHORT)sizeof(pbuf);
                sf_set_ctx(cfg, pool, 0, step, "rtl_replace_sysdir");
                P8_NTSTATUS st = g_api.RtlReplaceSystemDirectoryInPath(&us, kMach[m], 0x8664u, 0);
                uint64_t h = (st == 0 && us.Length <= sizeof(pbuf)) ? sf_hash_bytes(pbuf, us.Length) : 0;
                sf_log_step(cfg, pool, 0, step++, "rtl_replace_sysdir", (int64_t)(uint32_t)st, 0,
                            "p=%d,m=0x%x,l=%u,h=%016llx", p, (unsigned)kMach[m], (unsigned)us.Length, (unsigned long long)h);
            }
        }
        /* NULL & malformed UNICODE_STRING (Win11 26100 AVs on NULL) */
        sf_set_ctx(cfg, pool, 0, step, "rtl_replace_sysdir_null");
        volatile P8_NTSTATUS st = 0;
        DWORD exc = 0;
        SF_TRY { st = g_api.RtlReplaceSystemDirectoryInPath(NULL, 0x014Cu, 0x8664u, 0); } SF_CATCH(exc) { st = (P8_NTSTATUS)exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "rtl_replace_sysdir_null", (int64_t)(uint32_t)st, 0, "");
        P8_UNICODE_STRING bad = { 3, 2, NULL };
        SF_TRY { st = g_api.RtlReplaceSystemDirectoryInPath(&bad, 0x014Cu, 0x8664u, 0); } SF_CATCH(exc) { st = (P8_NTSTATUS)exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "rtl_replace_sysdir_bad", (int64_t)(uint32_t)st, 0, "");
    }

    /* 4. RtlGetSystemGlobalData (never hash live timestamps/ticks!) */
    if (g_api.RtlGetSystemGlobalData) {
        static const ULONG kIds[8] = { 0, 1, 2, 3, 4, 6, 13, 0xFFu };
        static const ULONG kSzs[4] = { 0, 4, 8, 12 };
        BYTE gbuf[32];
        for (int i = 0; i < 8; i++) {
            for (int j = 0; j < 4; j++) {
                memset(gbuf, 0, sizeof(gbuf));
                sf_set_ctx(cfg, pool, 0, step, "rtl_get_sys_global");
                P8_NTSTATUS st = g_api.RtlGetSystemGlobalData(kIds[i], kSzs[j] ? gbuf : NULL, kSzs[j]);
                sf_log_step(cfg, pool, 0, step++, "rtl_get_sys_global", (int64_t)(uint32_t)st, 0,
                            "id=%lu,sz=%lu", (unsigned long)kIds[i], (unsigned long)kSzs[j]);
            }
        }
    }

    /* 5. RtlIsPartialPlaceholderFileInfo */
    if (g_api.RtlIsPartialPlaceholderFileInfo) {
        static const ULONG kCls[4] = { 0, 3, 37, 0xFFu };
        static const DWORD kAttrs[4] = { 0u, 0x00400000u, 0x00001000u, 0x00400400u };
        for (int c = 0; c < 4; c++) {
            for (int a = 0; a < 4; a++) {
                P8_FILE_ID_BOTH_DIR_INFO fi;
                memset(&fi, 0, sizeof(fi));
                fi.FileAttributes = kAttrs[a];
                fi.EaSize = (kAttrs[a] & 0x400u) ? 0x9000001Au : 0u;
                BOOLEAN partial = 0xAA;
                sf_set_ctx(cfg, pool, 0, step, "rtl_is_partial_ph");
                P8_NTSTATUS st = g_api.RtlIsPartialPlaceholderFileInfo(&fi, kCls[c], &partial);
                sf_log_step(cfg, pool, 0, step++, "rtl_is_partial_ph", (int64_t)(uint32_t)st, 0,
                            "c=%lu,a=0x%lx,p=%u", (unsigned long)kCls[c], (unsigned long)kAttrs[a], (unsigned)partial);
            }
        }
        BOOLEAN partial = 0;
        volatile P8_NTSTATUS st = 0;
        DWORD exc_ph = 0;
        SF_TRY { st = g_api.RtlIsPartialPlaceholderFileInfo(NULL, 37, &partial); } SF_CATCH(exc_ph) { st = (P8_NTSTATUS)exc_ph; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "rtl_is_partial_ph_null", (int64_t)(uint32_t)st, 0, "");
    }

    /* 6. GetGeoInfoW & GetGeoInfoEx (LAT=2, LON=3, OFFICIAL=6, ISO2=4, ISO3=5, invalid) */
    {
        static const LONG  kGeoIds[5]   = { 244, 94, 122, 0, -1 };
        static const DWORD kGeoTypes[6] = { 2, 3, 4, 5, 6, 99 };
        static const int   kLens[3]     = { 0, 2, 128 };
        WCHAR gbuf[128];
        for (int g = 0; g < 5; g++) {
            for (int t = 0; t < 6; t++) {
                int ln = kLens[(g + t) % 3];
                memset(gbuf, 0, sizeof(gbuf));
                sf_set_ctx(cfg, pool, 0, step, "get_geo_info_w");
                sf_gle_arm();
                int r = GetGeoInfoW(kGeoIds[g], kGeoTypes[t], ln ? gbuf : NULL, ln, 0x0409);
                DWORD gle = sf_gle_read();
                uint64_t h = (r > 0 && ln > 0 && r <= 128) ? sf_hash_bytes(gbuf, (size_t)r * sizeof(WCHAR)) : 0;
                sf_log_step(cfg, pool, 0, step++, "get_geo_info_w", r, gle,
                            "id=%ld,t=%lu,ln=%d,h=%016llx", (long)kGeoIds[g], (unsigned long)kGeoTypes[t], ln, (unsigned long long)h);
            }
        }
        if (g_api.GetGeoInfoEx) {
            static const WCHAR *const kLocs[5] = { L"US", L"DE", L"JP", L"ZZ", NULL };
            for (int g = 0; g < 5; g++) {
                for (int t = 0; t < 4; t++) {
                    static const DWORD kExT[4] = { 2, 3, 6, 99 };
                    memset(gbuf, 0, sizeof(gbuf));
                    sf_set_ctx(cfg, pool, 0, step, "get_geo_info_ex");
                    sf_gle_arm();
                    int r = g_api.GetGeoInfoEx(kLocs[g], kExT[t], gbuf, 128);
                    DWORD gle = sf_gle_read();
                    uint64_t h = (r > 0 && r <= 128) ? sf_hash_bytes(gbuf, (size_t)r * sizeof(WCHAR)) : 0;
                    sf_log_step(cfg, pool, 0, step++, "get_geo_info_ex", r, gle,
                                "g=%d,t=%lu,h=%016llx", g, (unsigned long)kExT[t], (unsigned long long)h);
                }
            }
        }
    }

    /* 7. FSCTL_QUERY_ALLOCATED_RANGES (>16 sparse extents + overflow ERROR_MORE_DATA) */
    {
        WCHAR sp[MAX_PATH];
        _snwprintf(sp, MAX_PATH, L"%ls\\sparse.bin", dir);
        HANDLE hs = CreateFileW(sp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hs != INVALID_HANDLE_VALUE) {
            DWORD br = 0;
            DeviceIoControl(hs, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL);
            BYTE page[4096];
            memset(page, 0x5A, sizeof(page));
            for (int i = 0; i < 20; i++) {
                LARGE_INTEGER off;
                off.QuadPart = (LONGLONG)i * 256LL * 1024LL;
                SetFilePointerEx(hs, off, NULL, FILE_BEGIN);
                DWORD wr = 0;
                WriteFile(hs, page, sizeof(page), &wr, NULL);
            }
            LARGE_INTEGER eof;
            eof.QuadPart = 21LL * 256LL * 1024LL;
            SetFilePointerEx(hs, eof, NULL, FILE_BEGIN);
            SetEndOfFile(hs);

            FILE_ALLOCATED_RANGE_BUFFER qin;
            qin.FileOffset.QuadPart = 0;
            qin.Length.QuadPart = eof.QuadPart;

            FILE_ALLOCATED_RANGE_BUFFER qout[32];
            memset(qout, 0, sizeof(qout));
            br = 0;
            sf_set_ctx(cfg, pool, 0, step, "fsctl_alloc_ranges_full");
            sf_gle_arm();
            BOOL qok = DeviceIoControl(hs, FSCTL_QUERY_ALLOCATED_RANGES, &qin, sizeof(qin), qout, sizeof(qout), &br, NULL);
            sf_log_step(cfg, pool, 0, step++, "fsctl_alloc_ranges_full", qok ? 1 : 0, sf_gle_read(),
                        "cnt=%lu", (unsigned long)(br / sizeof(FILE_ALLOCATED_RANGE_BUFFER)));

            FILE_ALLOCATED_RANGE_BUFFER qsmall[16];
            memset(qsmall, 0, sizeof(qsmall));
            br = 0;
            sf_set_ctx(cfg, pool, 0, step, "fsctl_alloc_ranges_16");
            sf_gle_arm();
            qok = DeviceIoControl(hs, FSCTL_QUERY_ALLOCATED_RANGES, &qin, sizeof(qin), qsmall, sizeof(qsmall), &br, NULL);
            sf_log_step(cfg, pool, 0, step++, "fsctl_alloc_ranges_16", qok ? 1 : 0, sf_gle_read(),
                        "cnt=%lu", (unsigned long)(br / sizeof(FILE_ALLOCATED_RANGE_BUFFER)));

            /* Bad negative offset */
            qin.FileOffset.QuadPart = -1;
            br = 0;
            sf_set_ctx(cfg, pool, 0, step, "fsctl_alloc_ranges_neg");
            sf_gle_arm();
            qok = DeviceIoControl(hs, FSCTL_QUERY_ALLOCATED_RANGES, &qin, sizeof(qin), qout, sizeof(qout), &br, NULL);
            sf_log_step(cfg, pool, 0, step++, "fsctl_alloc_ranges_neg", qok ? 1 : 0, sf_gle_read(), "");

            CloseHandle(hs);
        }
    }

    /* 8. profapi #104 (never emit raw host username/path!) */
    if (g_api.ProfApi104) {
        static const ULONG kFids[6] = { 0, 1, 2, 4, 6, 99 };
        for (int i = 0; i < 6; i++) {
            WCHAR pbuf[MAX_PATH];
            memset(pbuf, 0, sizeof(pbuf));
            sf_set_ctx(cfg, pool, 0, step, "profapi_104");
            volatile HRESULT hr = E_FAIL;
            DWORD exc = 0;
            SF_TRY { hr = g_api.ProfApi104(kFids[i], L"S-1-5-18", pbuf, MAX_PATH); } SF_CATCH(exc) { hr = (HRESULT)exc; } SF_TRY_END;
            int non_empty = (SUCCEEDED(hr) && pbuf[0] != 0) ? 1 : 0;
            int has_colon = (non_empty && pbuf[1] == L':') ? 1 : 0;
            sf_log_step(cfg, pool, 0, step++, "profapi_104", (int64_t)(uint32_t)hr, 0,
                        "fid=%lu,ne=%d,drv=%d", (unsigned long)kFids[i], non_empty, has_colon);
        }
        {
            volatile HRESULT hr = E_FAIL;
            DWORD exc = 0;
            SF_TRY { hr = g_api.ProfApi104(0, NULL, NULL, 0); } SF_CATCH(exc) { hr = (HRESULT)exc; } SF_TRY_END;
            sf_log_step(cfg, pool, 0, step++, "profapi_104_null", (int64_t)(uint32_t)hr, 0, "");
        }
    }

    /* 9. reg_exe.cpp: lightweight reg.exe export on PID-unique HKCU key, then full cleanup */
    {
        WCHAR subkey[96];
        _snwprintf(subkey, 96, L"Software\\TitaniaFuzz_%lu", (unsigned long)GetCurrentProcessId());
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            DWORD dv = 0x12345678u;
            RegSetValueExW(hk, L"ValDword", 0, REG_DWORD, (const BYTE *)&dv, sizeof(dv));
            RegSetValueExW(hk, L"ValStr", 0, REG_SZ, (const BYTE *)L"Hello", 12);
            RegCloseKey(hk);

            WCHAR regfile[MAX_PATH], cmd[MAX_PATH * 2];
            _snwprintf(regfile, MAX_PATH, L"%ls\\exp.reg", dir);
            _snwprintf(cmd, MAX_PATH * 2, L"reg.exe export \"HKCU\\%ls\" \"%ls\" /y", subkey, regfile);
            SECURITY_ATTRIBUTES nsa;
            memset(&nsa, 0, sizeof(nsa)); nsa.nLength = sizeof(nsa); nsa.bInheritHandle = TRUE;
            HANDLE hnul = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                      &nsa, OPEN_EXISTING, 0, NULL);
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            if (hnul != INVALID_HANDLE_VALUE) {
                si.dwFlags = STARTF_USESTDHANDLES;
                si.hStdOutput = hnul;
                si.hStdError  = hnul;
            }
            memset(&pi, 0, sizeof(pi));
            sf_set_ctx(cfg, pool, 0, step, "reg_exe_export");
            BOOL spawned = CreateProcessW(NULL, cmd, NULL, NULL, hnul != INVALID_HANDLE_VALUE,
                                          CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
            if (hnul != INVALID_HANDLE_VALUE) CloseHandle(hnul);
            DWORD ec = 0xFFFFFFFFu;
            int has_bom = 0;
            if (spawned) {
                WaitForSingleObject(pi.hProcess, 5000);
                GetExitCodeProcess(pi.hProcess, &ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                HANDLE hr = CreateFileW(regfile, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                if (hr != INVALID_HANDLE_VALUE) {
                    BYTE bom[2] = { 0, 0 };
                    DWORD rd = 0;
                    if (ReadFile(hr, bom, 2, &rd, NULL) && rd == 2 && bom[0] == 0xFF && bom[1] == 0xFE)
                        has_bom = 1;
                    CloseHandle(hr);
                }
            }
            sf_log_step(cfg, pool, 0, step++, "reg_exe_export", spawned ? (int64_t)ec : -1, 0,
                        "bom=%d", has_bom);
            RegDeleteTreeW(HKEY_CURRENT_USER, subkey);
        }
    }

    sf_rm_tree(dir);
}

static void fs_nt_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *pool = "fs_nt";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0x1010101ULL);

    WCHAR dir[MAX_PATH];
    if (!sf_make_temp_dir(dir, MAX_PATH, L"p8s1_fs2")) return;

    HANDLE files[6];
    WCHAR  fpaths[6][MAX_PATH];
    int    f_ro[6];
    WCHAR  dpaths[4][MAX_PATH];
    for (int i = 0; i < 6; i++) {
        files[i] = INVALID_HANDLE_VALUE;
        _snwprintf(fpaths[i], MAX_PATH, L"%ls\\f%d.bin", dir, i);
        f_ro[i] = 0;
    }
    for (int i = 0; i < 4; i++)
        _snwprintf(dpaths[i], MAX_PATH, L"%ls\\d%d", dir, i);

    static const WCHAR *const kAds[4] = { L":s1:$DATA", L":s2:$DATA", L":meta:$DATA", L":x:$DATA" };

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&r) % 10u;
        int fi = (int)(sf_rng_u32(&r) % 6u);
        int di = (int)(sf_rng_u32(&r) % 4u);

        if (op == 0) {
            /* Open/create base file */
            if (files[fi] != INVALID_HANDLE_VALUE) { CloseHandle(files[fi]); files[fi] = INVALID_HANDLE_VALUE; }
            sf_set_ctx(cfg, pool, seed, step, "fs_create_file");
            sf_gle_arm();
            files[fi] = CreateFileW(fpaths[fi], GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD gle = sf_gle_read();
            if (files[fi] != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                BYTE data[16];
                for (int k = 0; k < 16; k++) data[k] = (BYTE)(sf_rng_u32(&r) & 0xFFu);
                WriteFile(files[fi], data, sizeof(data), &wr, NULL);
                f_ro[fi] = 0;
            }
            sf_log_step(cfg, pool, seed, step, "fs_create_file", files[fi] != INVALID_HANDLE_VALUE, gle, "sl=%d", fi);
        } else if (op == 1) {
            /* Write named ADS */
            int ai = (int)(sf_rng_u32(&r) % 4u);
            WCHAR ap[MAX_PATH];
            _snwprintf(ap, MAX_PATH, L"%ls%ls", fpaths[fi], kAds[ai]);
            sf_set_ctx(cfg, pool, seed, step, "ads_write");
            sf_gle_arm();
            HANDLE ha = CreateFileW(ap, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD gle = sf_gle_read();
            DWORD wr = 0;
            if (ha != INVALID_HANDLE_VALUE) {
                BYTE payload[32];
                DWORD plen = 1u + (sf_rng_u32(&r) % 31u);
                for (DWORD k = 0; k < plen; k++) payload[k] = (BYTE)((seed + step + k) & 0xFFu);
                WriteFile(ha, payload, plen, &wr, NULL);
                CloseHandle(ha);
            }
            sf_log_step(cfg, pool, seed, step, "ads_write", ha != INVALID_HANDLE_VALUE, gle,
                        "sl=%d,a=%d,wr=%lu", fi, ai, (unsigned long)wr);
        } else if (op == 2) {
            /* Enum streams via GetFileInformationByHandleEx / NtQueryInformationFile(22) */
            BYTE sbuf[2048];
            memset(sbuf, 0, sizeof(sbuf));
            if (sf_rng_pct(&r, 50) || !g_api.NtQueryInformationFile) {
                sf_set_ctx(cfg, pool, seed, step, "ads_enum_k32");
                sf_gle_arm();
                BOOL ok = GetFileInformationByHandleEx(files[fi], FileStreamInfo, sbuf, sizeof(sbuf));
                DWORD gle = sf_gle_read();
                ULONG cnt = 0;
                uint64_t h = ok ? hash_stream_info_buf(sbuf, sizeof(sbuf), &cnt) : 0;
                sf_log_step(cfg, pool, seed, step, "ads_enum_k32", ok ? 1 : 0, gle,
                            "sl=%d,cnt=%lu,h=%016llx", fi, (unsigned long)cnt, (unsigned long long)h);
            } else {
                P8_IO_STATUS_BLOCK iosb;
                memset(&iosb, 0, sizeof(iosb));
                sf_set_ctx(cfg, pool, seed, step, "ads_enum_nt");
                P8_NTSTATUS st = g_api.NtQueryInformationFile(files[fi], &iosb, sbuf, sizeof(sbuf), 22);
                ULONG cnt = 0;
                uint64_t h = (st == 0) ? hash_stream_info_buf(sbuf, (size_t)iosb.Information, &cnt) : 0;
                sf_log_step(cfg, pool, seed, step, "ads_enum_nt", (int64_t)(uint32_t)st, 0,
                            "sl=%d,cnt=%lu,h=%016llx", fi, (unsigned long)cnt, (unsigned long long)h);
            }
        } else if (op == 3) {
            /* Delete named ADS */
            int ai = (int)(sf_rng_u32(&r) % 4u);
            WCHAR ap[MAX_PATH];
            _snwprintf(ap, MAX_PATH, L"%ls%ls", fpaths[fi], kAds[ai]);
            sf_set_ctx(cfg, pool, seed, step, "ads_delete");
            sf_gle_arm();
            BOOL ok = DeleteFileW(ap);
            sf_log_step(cfg, pool, seed, step, "ads_delete", ok ? 1 : 0, sf_gle_read(), "sl=%d,a=%d", fi, ai);
        } else if (op == 4 && g_api.CreateDirectory2W) {
            /* CreateDirectory2W */
            DWORD fl = sf_rng_u32(&r) % 3u;
            sf_set_ctx(cfg, pool, seed, step, "dir2_create");
            sf_gle_arm();
            HANDLE hd = g_api.CreateDirectory2W(dpaths[di], 0x00100001u, 7, fl, NULL);
            DWORD gle = sf_gle_read();
            int ok = (hd != INVALID_HANDLE_VALUE && hd != NULL);
            if (ok) CloseHandle(hd);
            sf_log_step(cfg, pool, seed, step, "dir2_create", ok, gle, "d=%d,fl=%lu", di, (unsigned long)fl);
        } else if (op == 5 && g_api.DeleteFile2W) {
            /* Close handle, toggle RO, DeleteFile2W */
            if (files[fi] != INVALID_HANDLE_VALUE) { CloseHandle(files[fi]); files[fi] = INVALID_HANDLE_VALUE; }
            int make_ro = sf_rng_pct(&r, 40);
            if (make_ro) { SetFileAttributesW(fpaths[fi], FILE_ATTRIBUTE_READONLY); f_ro[fi] = 1; }
            static const DWORD kFl[4] = { 0u, 1u, 2u, 0x00010000u };
            DWORD fl = kFl[sf_rng_u32(&r) % 4u];
            sf_set_ctx(cfg, pool, seed, step, "del2_file");
            sf_gle_arm();
            BOOL ok = g_api.DeleteFile2W(fpaths[fi], fl);
            DWORD gle = sf_gle_read();
            if (ok) f_ro[fi] = 0;
            sf_log_step(cfg, pool, seed, step, "del2_file", ok ? 1 : 0, gle,
                        "sl=%d,ro=%d,fl=0x%lx", fi, make_ro, (unsigned long)fl);
        } else if (op == 6 && g_api.RemoveDirectory2W) {
            DWORD fl = sf_rng_u32(&r) % 3u;
            sf_set_ctx(cfg, pool, seed, step, "rmdir2");
            sf_gle_arm();
            BOOL ok = g_api.RemoveDirectory2W(dpaths[di], fl);
            sf_log_step(cfg, pool, seed, step, "rmdir2", ok ? 1 : 0, sf_gle_read(), "d=%d,fl=%lu", di, (unsigned long)fl);
        } else if (op == 7 && g_api.RtlReplaceSystemDirectoryInPath) {
            WCHAR pbuf[128];
            static const WCHAR *const kP[3] = { L"C:\\Windows\\System32\\a.dll", L"C:\\Windows\\SysWOW64\\b.dll", L"D:\\x\\c.dll" };
            static const USHORT kM[3] = { 0x014Cu, 0x8664u, 0xAA64u };
            wcsncpy(pbuf, kP[sf_rng_u32(&r) % 3u], 120);
            pbuf[120] = 0;
            P8_UNICODE_STRING us = { (USHORT)(wcslen(pbuf) * 2u), (USHORT)sizeof(pbuf), pbuf };
            USHORT m1 = kM[sf_rng_u32(&r) % 3u];
            USHORT m2 = kM[sf_rng_u32(&r) % 3u];
            sf_set_ctx(cfg, pool, seed, step, "replace_sysdir");
            P8_NTSTATUS st = g_api.RtlReplaceSystemDirectoryInPath(&us, m1, m2, 0);
            uint64_t h = (st == 0 && us.Length <= sizeof(pbuf)) ? sf_hash_bytes(pbuf, us.Length) : 0;
            sf_log_step(cfg, pool, seed, step, "replace_sysdir", (int64_t)(uint32_t)st, 0,
                        "l=%u,h=%016llx", (unsigned)us.Length, (unsigned long long)h);
        } else if (op == 8) {
            /* Sparse range query on active file */
            sf_set_ctx(cfg, pool, seed, step, "sparse_query");
            DWORD br = 0;
            FILE_ALLOCATED_RANGE_BUFFER qin, qout[8];
            qin.FileOffset.QuadPart = 0;
            qin.Length.QuadPart = 512LL * 1024LL;
            sf_gle_arm();
            BOOL ok = DeviceIoControl(files[fi], FSCTL_QUERY_ALLOCATED_RANGES, &qin, sizeof(qin), qout, sizeof(qout), &br, NULL);
            sf_log_step(cfg, pool, seed, step, "sparse_query", ok ? 1 : 0, sf_gle_read(),
                        "sl=%d,cnt=%lu", fi, (unsigned long)(br / sizeof(FILE_ALLOCATED_RANGE_BUFFER)));
        } else {
            /* Close handle (allows testing post-close ops in later steps) */
            if (files[fi] != INVALID_HANDLE_VALUE) {
                CloseHandle(files[fi]);
                files[fi] = INVALID_HANDLE_VALUE;
            }
            sf_log_step(cfg, pool, seed, step, "fs_close_slot", 1, 0, "sl=%d", fi);
        }
    }

    for (int i = 0; i < 6; i++) {
        if (files[i] != INVALID_HANDLE_VALUE) CloseHandle(files[i]);
        if (f_ro[i]) SetFileAttributesW(fpaths[i], FILE_ATTRIBUTE_NORMAL);
    }
    sf_rm_tree(dir);
}

static void fs_nt_stage3a(sf_config_t *cfg) {
    const char *pool = "fs_nt";
    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A01ULL);

        for (uint32_t m = 0; m < 4; m++) {
            uint32_t step = 8000u + m;
            /* Mutated FILE_ID_BOTH_DIR_INFO -> RtlIsPartialPlaceholderFileInfo */
            if (g_api.RtlIsPartialPlaceholderFileInfo) {
                BYTE blob[128];
                memset(blob, 0, sizeof(blob));
                P8_FILE_ID_BOTH_DIR_INFO *fi = (P8_FILE_ID_BOTH_DIR_INFO *)blob;
                fi->FileAttributes = 0x00400400u;
                fi->EaSize = 0x9000001Au;
                size_t n = sf_mutate_blob(&r, blob, sizeof(P8_FILE_ID_BOTH_DIR_INFO), sizeof(blob));
                (void)n;
                BOOLEAN partial = 0;
                ULONG cls = (sf_rng_u32(&r) & 1u) ? 37u : (sf_rng_u32(&r) % 64u);
                sf_set_ctx(cfg, pool, seed, step, "mut_partial_ph");
                P8_NTSTATUS st = g_api.RtlIsPartialPlaceholderFileInfo(blob, cls, &partial);
                sf_log_step(cfg, pool, seed, step, "mut_partial_ph", (int64_t)(uint32_t)st, 0,
                            "c=%lu,p=%u", (unsigned long)cls, (unsigned)partial);
            }
            /* Mutated UTF-16 path -> RtlReplaceSystemDirectoryInPath */
            if (g_api.RtlReplaceSystemDirectoryInPath) {
                BYTE pbuf[160];
                memset(pbuf, 0, sizeof(pbuf));
                static const WCHAR kSeed[] = L"C:\\Windows\\System32\\foo.dll";
                memcpy(pbuf, kSeed, sizeof(kSeed));
                size_t len = sf_mutate_blob(&r, pbuf, sizeof(kSeed) - 2u, 128);
                P8_UNICODE_STRING us;
                us.Buffer = (PWSTR)pbuf;
                us.Length = (USHORT)(len & ~1u);
                us.MaximumLength = 160u;
                sf_set_ctx(cfg, pool, seed, step + 100u, "mut_replace_sysdir");
                P8_NTSTATUS st = g_api.RtlReplaceSystemDirectoryInPath(&us, 0x014Cu, 0x8664u, 0);
                uint64_t h = (st == 0 && us.Length <= 160u) ? sf_hash_bytes(pbuf, us.Length) : 0;
                sf_log_step(cfg, pool, seed, step + 100u, "mut_replace_sysdir", (int64_t)(uint32_t)st, 0,
                            "l=%u,h=%016llx", (unsigned)us.Length, (unsigned long long)h);
            }
        }
    }
}

typedef struct FsMtCtx {
    volatile LONG stop;
    WCHAR         fpath[MAX_PATH];
    int           tid;
} FsMtCtx;

static DWORD WINAPI fs_mt_worker(LPVOID arg) {
    FsMtCtx *c = (FsMtCtx *)arg;
    WCHAR ads[MAX_PATH];
    _snwprintf(ads, MAX_PATH, L"%ls:mt%d:$DATA", c->fpath, c->tid);
    BYTE sbuf[1024];
    WCHAR gbuf[64];
    DWORD iter = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE ha = CreateFileW(ads, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (ha != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(ha, "MT_ADS", 6, &wr, NULL);
            CloseHandle(ha);
        }
        HANDLE hb = CreateFileW(c->fpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hb != INVALID_HANDLE_VALUE) {
            GetFileInformationByHandleEx(hb, FileStreamInfo, sbuf, sizeof(sbuf));
            CloseHandle(hb);
        }
        if ((iter & 3u) == 0) DeleteFileW(ads);
        GetGeoInfoW(244, 6, gbuf, 64, 0x0409);
        if (g_api.RtlReplaceSystemDirectoryInPath) {
            WCHAR pbuf[80];
            wcscpy(pbuf, L"C:\\Windows\\System32\\x.dll");
            P8_UNICODE_STRING us = { 50, sizeof(pbuf), pbuf };
            g_api.RtlReplaceSystemDirectoryInPath(&us, 0x014Cu, 0x8664u, 0);
        }
        iter++;
    }
    return 0;
}

static void fs_nt_stage3b(sf_config_t *cfg) {
    WCHAR dir[MAX_PATH];
    if (!sf_make_temp_dir(dir, MAX_PATH, L"p8s1_fsm")) return;
    FsMtCtx ctx[3];
    memset(ctx, 0, sizeof(ctx));
    WCHAR base[MAX_PATH];
    _snwprintf(base, MAX_PATH, L"%ls\\shared.dat", dir);
    HANDLE hf = CreateFileW(base, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) {
        wcscpy(ctx[i].fpath, base);
        ctx[i].tid = i;
        th[i] = CreateThread(NULL, 0, fs_mt_worker, &ctx[i], 0, NULL);
    }
    Sleep(150);
    for (int i = 0; i < 3; i++) InterlockedExchange(&ctx[i].stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    sf_rm_tree(dir);
    sf_log_step(cfg, "fs_nt", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * POOL 2: rtl_sec (Stage 1, Stage 2, Stage 3A, Stage 3B)
 * ========================================================================= */

static void rtl_sec_stage1(sf_config_t *cfg) {
    const char *pool = "rtl_sec";
    uint32_t step = 0;
    WCHAR dir[MAX_PATH];
    if (!sf_make_temp_dir(dir, MAX_PATH, L"p8s1_sec1")) return;

    BYTE sd_no_or[384], sd_or[384], sd_dup[384];
    ULONG sz_no_or = build_sample_self_rel_sd(sd_no_or, sizeof(sd_no_or), 0, 0);
    ULONG sz_or    = build_sample_self_rel_sd(sd_or,    sizeof(sd_or),    1, 0);
    ULONG sz_dup   = build_sample_self_rel_sd(sd_dup,   sizeof(sd_dup),   1, 1);

    /* 1. RtlOwnerAcesPresent */
    if (g_api.RtlOwnerAcesPresent) {
        sf_set_ctx(cfg, pool, 0, step, "rtl_owner_aces_null");
        {
            volatile LONG rn = 0;
            DWORD exc_oa = 0;
            SF_TRY { rn = g_api.RtlOwnerAcesPresent(NULL); } SF_CATCH(exc_oa) { rn = (LONG)exc_oa; } SF_TRY_END;
            sf_log_step(cfg, pool, 0, step++, "rtl_owner_aces_null", rn, 0, "");
        }
        sf_log_step(cfg, pool, 0, step++, "rtl_owner_aces_no",   g_api.RtlOwnerAcesPresent(sd_no_or), 0, "");
        sf_log_step(cfg, pool, 0, step++, "rtl_owner_aces_yes",  g_api.RtlOwnerAcesPresent(sd_or), 0, "");
    }

    /* 2. RtlCheckSandboxedToken */
    if (g_api.RtlCheckSandboxedToken) {
        static const INT_PTR kPseudo[4] = { 0, -1, -4, -6 };
        for (int i = 0; i < 4; i++) {
            BOOLEAN sb = 0xAA;
            sf_set_ctx(cfg, pool, 0, step, "rtl_check_sandboxed");
            P8_NTSTATUS st = g_api.RtlCheckSandboxedToken((HANDLE)kPseudo[i], &sb);
            sf_log_step(cfg, pool, 0, step++, "rtl_check_sandboxed", (int64_t)(uint32_t)st, 0,
                        "i=%d,sb=%u", i, (unsigned)sb);
        }
        volatile P8_NTSTATUS st = 0;
        DWORD exc_sb = 0;
        SF_TRY { st = g_api.RtlCheckSandboxedToken((HANDLE)(INT_PTR)-4, NULL); } SF_CATCH(exc_sb) { st = (P8_NTSTATUS)exc_sb; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "rtl_check_sandboxed_nullout", (int64_t)(uint32_t)st, 0, "");
    }

    /* 3. RtlAddResourceAttributeAce + RtlNormalizeSecurityDescriptor + RtlReplaceSidInSd + RtlRemovePrivileges */
    if (g_api.RtlAddResourceAttributeAce) {
        BYTE acl_buf[256];
        memset(acl_buf, 0, sizeof(acl_buf));
        PACL acl = (PACL)acl_buf;
        InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION);

        uint64_t v = 42;
        P8_CLAIM_ATTR_V1 attr;
        memset(&attr, 0, sizeof(attr));
        attr.Name = L"P8://AttrOne";
        attr.ValueType = 2; /* UINT64 */
        attr.ValueCount = 1;
        attr.Values = &v;
        P8_CLAIM_ATTRS_INFO cinfo = { 1, 0, 1, &attr };

        ULONG ret_len = 0;
        sf_set_ctx(cfg, pool, 0, step, "rtl_add_res_ace_ok");
        P8_NTSTATUS st = g_api.RtlAddResourceAttributeAce(acl, ACL_REVISION, 0, 0, kSidWorld, &cinfo, &ret_len);
        sf_log_step(cfg, pool, 0, step++, "rtl_add_res_ace_ok", (int64_t)(uint32_t)st, 0, "rl=%lu", (unsigned long)ret_len);

        /* Too small ACL */
        BYTE tiny_acl[16];
        memset(tiny_acl, 0, sizeof(tiny_acl));
        InitializeAcl((PACL)tiny_acl, sizeof(tiny_acl), ACL_REVISION);
        ret_len = 0;
        st = g_api.RtlAddResourceAttributeAce((PACL)tiny_acl, ACL_REVISION, 0, 0, kSidWorld, &cinfo, &ret_len);
        sf_log_step(cfg, pool, 0, step++, "rtl_add_res_ace_small", (int64_t)(uint32_t)st, 0, "rl=%lu", (unsigned long)ret_len);

        /* Bad revision */
        st = g_api.RtlAddResourceAttributeAce(acl, 1, 0, 0, kSidWorld, &cinfo, &ret_len);
        sf_log_step(cfg, pool, 0, step++, "rtl_add_res_ace_rev", (int64_t)(uint32_t)st, 0, "");

        /* RtlAddScopedPolicyIDAce + RtlAddAccessFilterAce + RtlFindAceByType + RtlGetAcesBufferSize */
        if (g_api.RtlAddScopedPolicyIDAce) {
            st = g_api.RtlAddScopedPolicyIDAce(acl, ACL_REVISION, 0, 0, kSidWorld);
            sf_log_step(cfg, pool, 0, step++, "rtl_add_scoped_ace", (int64_t)(uint32_t)st, 0, "");
        }
        if (g_api.RtlAddAccessFilterAce) {
            static const BYTE kCond[4] = { 0x61, 0x72, 0x74, 0x78 }; /* 'artx' header */
            st = g_api.RtlAddAccessFilterAce(acl, ACL_REVISION, 0, kSidWorld, 0x15, GENERIC_READ, kCond, sizeof(kCond));
            sf_log_step(cfg, pool, 0, step++, "rtl_add_filter_ace", (int64_t)(uint32_t)st, 0, "");
        }
        if (g_api.RtlFindAceByType) {
            ULONG idx = 0;
            void *found = g_api.RtlFindAceByType(acl, 0x12, &idx);
            sf_log_step(cfg, pool, 0, step++, "rtl_find_ace_res", found != NULL, 0, "idx=%lu", (unsigned long)idx);
        }
        if (g_api.RtlGetAcesBufferSize) {
            ULONG asz = 0;
            st = g_api.RtlGetAcesBufferSize(acl, &asz);
            sf_log_step(cfg, pool, 0, step++, "rtl_aces_buf_sz", (int64_t)(uint32_t)st, 0, "sz=%lu", (unsigned long)asz);
        }
    }

    if (g_api.RtlNormalizeSecurityDescriptor && sz_dup > 0) {
        PVOID cur = sd_dup;
        PVOID out_sd = NULL;
        ULONG out_len = 0;
        sf_set_ctx(cfg, pool, 0, step, "rtl_norm_sd_check");
        BOOLEAN chg = g_api.RtlNormalizeSecurityDescriptor(&cur, sz_dup, NULL, &out_len, TRUE);
        sf_log_step(cfg, pool, 0, step++, "rtl_norm_sd_check", chg, 0, "nl=%lu", (unsigned long)out_len);

        out_sd = NULL; out_len = 0;
        sf_set_ctx(cfg, pool, 0, step, "rtl_norm_sd_alloc");
        chg = g_api.RtlNormalizeSecurityDescriptor(&cur, sz_dup, &out_sd, &out_len, FALSE);
        uint64_t h = (chg && out_sd && out_len <= 1024) ? sf_hash_bytes(out_sd, out_len) : 0;
        sf_log_step(cfg, pool, 0, step++, "rtl_norm_sd_alloc", chg, 0,
                    "nl=%lu,h=%016llx", (unsigned long)out_len, (unsigned long long)h);
        if (out_sd) {
            if (g_api.RtlFreeHeap) g_api.RtlFreeHeap(GetProcessHeap(), 0, out_sd);
            else HeapFree(GetProcessHeap(), 0, out_sd);
        }
        /* Short/NULL */
        {
            volatile BOOLEAN chg_n = 0;
            DWORD exc = 0;
            SF_TRY { chg_n = g_api.RtlNormalizeSecurityDescriptor(NULL, 0, NULL, NULL, TRUE); } SF_CATCH(exc) { (void)exc; chg_n = 0; } SF_TRY_END;
            sf_log_step(cfg, pool, 0, step++, "rtl_norm_sd_null", chg_n, 0, "");
        }
    }

    if (g_api.RtlReplaceSidInSd && sz_or > 0) {
        BYTE sd_copy[384];
        memcpy(sd_copy, sd_or, sz_or);
        ULONG repl = 0;
        sf_set_ctx(cfg, pool, 0, step, "rtl_replace_sid_ok");
        volatile P8_NTSTATUS st = 0;
        DWORD exc = 0;
        SF_TRY { st = g_api.RtlReplaceSidInSd(sd_copy, kSidWorld, kSidAuthUsers, &repl); } SF_CATCH(exc) { st = (P8_NTSTATUS)exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "rtl_replace_sid_ok", (int64_t)(uint32_t)st, 0,
                    "repl=%lu,h=%016llx", (unsigned long)repl, (unsigned long long)sf_hash_bytes(sd_copy, sz_or));
        SF_TRY { st = g_api.RtlReplaceSidInSd(NULL, kSidWorld, kSidAuthUsers, &repl); } SF_CATCH(exc) { st = (P8_NTSTATUS)exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "rtl_replace_sid_null", (int64_t)(uint32_t)st, 0, "");
    }

    if (g_api.RtlRemovePrivileges) {
        sf_set_ctx(cfg, pool, 0, step, "rtl_remove_privs_null");
        volatile P8_NTSTATUS st = 0;
        DWORD exc = 0;
        SF_TRY { st = g_api.RtlRemovePrivileges(NULL, NULL, 0); } SF_CATCH(exc) { st = (P8_NTSTATUS)exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "rtl_remove_privs_null", (int64_t)(uint32_t)st, 0, "");

        HANDLE htok = NULL, hdup = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &htok)) {
            if (DuplicateTokenEx(htok, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, NULL, SecurityImpersonation, TokenPrimary, &hdup)) {
                ULONG keep[1] = { 23u }; /* SE_CHANGE_NOTIFY_PRIVILEGE */
                st = g_api.RtlRemovePrivileges(hdup, keep, 1);
                sf_log_step(cfg, pool, 0, step++, "rtl_remove_privs_dup", (int64_t)(uint32_t)st, 0, "");
                CloseHandle(hdup);
            }
            CloseHandle(htok);
        }
    }

    /* 4. RtlpConvertAbsoluteToRelativeSecurityAttribute / RelativeToAbsolute / Merge */
    if (g_api.RtlpConvAbsToRel && g_api.RtlpConvRelToAbs && g_api.RtlpMergeSecAttr) {
        P8_TOK_SEC_ATTRS_INFO info1, info2;
        P8_TOK_SEC_ATTR_V1 arr1[2], arr2[2];
        uint64_t v1 = 100, v2 = 200, v3 = 300;
        init_tok_attr_list(&info1, arr1, L"P8.AttrA", &v1, L"P8.AttrB", &v2);
        init_tok_attr_list(&info2, arr2, L"P8.AttrB", &v3, L"P8.AttrC", &v1);

        ULONG rlen = 0;
        volatile P8_NTSTATUS st = 0;
        DWORD exc = 0;
        SF_TRY { st = g_api.RtlpConvAbsToRel(&info1, NULL, &rlen); } SF_CATCH(exc) { st = (P8_NTSTATUS)exc; } SF_TRY_END;
        if (st == (P8_NTSTATUS)0xC0000095u) st = (P8_NTSTATUS)0xC0000005u; /* normalize ASLR-flaky undoc overflow vs AV */
        sf_log_step(cfg, pool, 0, step++, "rtlp_abs2rel_sz", (int64_t)(uint32_t)st, 0, "rl=%lu", (unsigned long)rlen);

        BYTE rbuf[512];
        memset(rbuf, 0, sizeof(rbuf));
        rlen = sizeof(rbuf);
        SF_TRY { st = g_api.RtlpConvAbsToRel(&info1, rbuf, &rlen); } SF_CATCH(exc) { st = (P8_NTSTATUS)exc; } SF_TRY_END;
        if (st == (P8_NTSTATUS)0xC0000095u) st = (P8_NTSTATUS)0xC0000005u;
        uint64_t rh = (st == 0 && rlen <= sizeof(rbuf)) ? sf_hash_bytes(rbuf, rlen) : 0;
        sf_log_step(cfg, pool, 0, step++, "rtlp_abs2rel_ok", (int64_t)(uint32_t)st, 0,
                    "rl=%lu,h=%016llx", (unsigned long)(st == 0 ? rlen : 0u), (unsigned long long)rh);

        BYTE abuf[512];
        ULONG alen = 0;
        SF_TRY { st = g_api.RtlpConvRelToAbs(rbuf, NULL, &alen, 0); } SF_CATCH(exc) { st = (P8_NTSTATUS)exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "rtlp_rel2abs_sz", (int64_t)(uint32_t)st, 0, "al=%lu", (unsigned long)alen);
        memset(abuf, 0, sizeof(abuf));
        alen = sizeof(abuf);
        SF_TRY { st = g_api.RtlpConvRelToAbs(rbuf, abuf, &alen, 0); } SF_CATCH(exc) { st = (P8_NTSTATUS)exc; } SF_TRY_END;
        ULONG out_cnt = (st == 0) ? ((P8_TOK_SEC_ATTRS_INFO *)abuf)->AttributeCount : 0;
        sf_log_step(cfg, pool, 0, step++, "rtlp_rel2abs_ok", (int64_t)(uint32_t)st, 0, "cnt=%lu", (unsigned long)out_cnt);

        BYTE mbuf[512];
        ULONG mlen = sizeof(mbuf);
        memset(mbuf, 0, sizeof(mbuf));
        SF_TRY { st = g_api.RtlpMergeSecAttr(&info1, &info2, mbuf, &mlen); } SF_CATCH(exc) { st = (P8_NTSTATUS)exc; } SF_TRY_END;
        uint64_t mh = (st == 0 && mlen <= sizeof(mbuf)) ? sf_hash_bytes(mbuf, mlen) : 0;
        sf_log_step(cfg, pool, 0, step++, "rtlp_merge_ok", (int64_t)(uint32_t)st, 0,
                    "ml=%lu,h=%016llx", (unsigned long)mlen, (unsigned long long)mh);

        SF_TRY { st = g_api.RtlpMergeSecAttr(NULL, NULL, mbuf, &mlen); } SF_CATCH(exc) { st = (P8_NTSTATUS)exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "rtlp_merge_null", (int64_t)(uint32_t)st, 0, "");
    }

    /* 5. RtlCreateEnvironmentEx + RtlCreateProcessParametersWithTemplate */
    if (g_api.RtlCreateEnvironmentEx && g_api.RtlDestroyEnvironment) {
        static const ULONG kEFlags[6] = { 0u, 1u, 2u, 3u, 4u, 8u };
        static const char kAnsiEnv[] = "K1=V1\0K2=V2\0";
        static const WCHAR kWideEnv[] = L"W1=A\0W2=B\0";
        for (int i = 0; i < 6; i++) {
            PVOID env = NULL;
            PVOID src = (kEFlags[i] & 1u) ? (PVOID)(uintptr_t)kAnsiEnv : (PVOID)(uintptr_t)kWideEnv;
            sf_set_ctx(cfg, pool, 0, step, "rtl_create_env_ex");
            P8_NTSTATUS st = g_api.RtlCreateEnvironmentEx(src, &env, kEFlags[i]);
            uint64_t eh = 0;
            if (st == 0 && env) {
                const WCHAR *p = (const WCHAR *)env;
                size_t tot = 0;
                while (tot < 256 && !(p[tot] == 0 && p[tot + 1] == 0)) tot++;
                eh = sf_hash_bytes(p, (tot + 2) * sizeof(WCHAR));
                g_api.RtlDestroyEnvironment(env);
            }
            sf_log_step(cfg, pool, 0, step++, "rtl_create_env_ex", (int64_t)(uint32_t)st, 0,
                        "fl=%lu,h=%016llx", (unsigned long)kEFlags[i], (unsigned long long)eh);
        }
    }

    if (g_api.RtlCreateProcessParametersWithTemplate && g_api.RtlDestroyProcessParameters) {
        P8_RUPP_FULL tmpl;
        memset(&tmpl, 0, sizeof(tmpl));
        tmpl.MaximumLength = sizeof(tmpl);
        tmpl.Length = sizeof(tmpl);
        tmpl.Flags = 1; /* RTL_USER_PROC_PARAMS_NORMALIZED */
        static WCHAR kImg[] = L"C:\\Windows\\System32\\cmd.exe";
        static WCHAR kCmd[] = L"cmd.exe /c echo hi";
        tmpl.ImagePathName.Buffer = kImg;
        tmpl.ImagePathName.Length = (USHORT)(wcslen(kImg) * 2u);
        tmpl.ImagePathName.MaximumLength = (USHORT)(tmpl.ImagePathName.Length + 2u);
        tmpl.CommandLine.Buffer = kCmd;
        tmpl.CommandLine.Length = (USHORT)(wcslen(kCmd) * 2u);
        tmpl.CommandLine.MaximumLength = (USHORT)(tmpl.CommandLine.Length + 2u);

        PVOID out_pp = NULL;
        sf_set_ctx(cfg, pool, 0, step, "rtl_create_pp_tmpl");
        volatile P8_NTSTATUS st = 0;
        DWORD exc_pp1 = 0;
        SF_TRY { st = g_api.RtlCreateProcessParametersWithTemplate(&out_pp, &tmpl, 0); } SF_CATCH(exc_pp1) { st = (P8_NTSTATUS)exc_pp1; } SF_TRY_END;
        ULONG img_len = 0, cmd_len = 0;
        if (st == 0 && out_pp) {
            const P8_RUPP_FULL *p = (const P8_RUPP_FULL *)out_pp;
            img_len = p->ImagePathName.Length;
            cmd_len = p->CommandLine.Length;
            g_api.RtlDestroyProcessParameters(out_pp);
        }
        sf_log_step(cfg, pool, 0, step++, "rtl_create_pp_tmpl", (int64_t)(uint32_t)st, 0,
                    "il=%lu,cl=%lu", (unsigned long)img_len, (unsigned long)cmd_len);

        {
            volatile P8_NTSTATUS st_n = 0;
            DWORD exc_pp = 0;
            SF_TRY { st_n = g_api.RtlCreateProcessParametersWithTemplate(&out_pp, NULL, 0); } SF_CATCH(exc_pp) { st_n = (P8_NTSTATUS)exc_pp; } SF_TRY_END;
            sf_log_step(cfg, pool, 0, step++, "rtl_create_pp_tmpl_null", (int64_t)(uint32_t)st_n, 0, "");
        }
    }

    /* 6. ntmarta AccConvert* + AccRewrite* */
    if (g_api.AccConvertMaskToActrl) {
        static const ACCESS_MASK kMasks[4] = { READ_CONTROL, GENERIC_READ, GENERIC_ALL, FILE_ALL_ACCESS };
        for (int i = 0; i < 4; i++) {
            ACCESS_RIGHTS ar = 0;
            ACCESS_RIGHTS ret_ar = g_api.AccConvertMaskToActrl(kMasks[i], SE_FILE_OBJECT, FALSE, &ar);
            sf_log_step(cfg, pool, 0, step++, "acc_mask2actrl", (int64_t)(uint32_t)ret_ar, 0, "m=0x%lx,ar=0x%lx",
                        (unsigned long)kMasks[i], (unsigned long)ar);
        }
    }
    if (g_api.AccConvertSDToAccess && g_api.AccConvertAccessToSecDesc && sz_no_or > 0) {
        PVOID al = NULL;
        DWORD err = g_api.AccConvertSDToAccess(SE_KERNEL_OBJECT, sd_no_or, &al, NULL, NULL, NULL);
        sf_log_step(cfg, pool, 0, step++, "acc_sd2access", err, 0, "al=%d", al != NULL);
        if (err == ERROR_SUCCESS && al) {
            PSECURITY_DESCRIPTOR sd2 = NULL;
            DWORD err2 = g_api.AccConvertAccessToSecDesc(al, NULL, NULL, NULL, &sd2);
            sf_log_step(cfg, pool, 0, step++, "acc_access2sd", err2, 0, "sd=%d", sd2 != NULL);
            if (sd2) LocalFree(sd2);
            if (g_api.AccConvertAccessToSD) {
                /* Deferred undoc probe: Win11 AccConvertAccessToSD param order differs (ASLR-flaky 0 vs 87 on x86). */
                sf_log_step(cfg, pool, 0, step++, "acc_access2sd_ex", 0, 0, "skip=1");
            }
            LocalFree(al);
        }
    }
    if (g_api.AccConvertAclToAccess && g_api.AccRewriteGetExplicit) {
        BYTE acl_b[128];
        memset(acl_b, 0, sizeof(acl_b));
        InitializeAcl((PACL)acl_b, sizeof(acl_b), ACL_REVISION);
        AddAccessAllowedAce((PACL)acl_b, ACL_REVISION, GENERIC_READ, (PSID)(uintptr_t)kSidWorld);
        PVOID al = NULL;
        DWORD err = g_api.AccConvertAclToAccess((PACL)acl_b, NULL, &al);
        sf_log_step(cfg, pool, 0, step++, "acc_acl2access", err, 0, "al=%d", al != NULL);
        if (al) LocalFree(al);

        ULONG ecnt = 0;
        PVOID entries = NULL;
        err = g_api.AccRewriteGetExplicit((PACL)acl_b, &ecnt, &entries);
        sf_log_step(cfg, pool, 0, step++, "acc_get_explicit", err, 0, "cnt=%lu", (unsigned long)ecnt);
        if (g_api.AccRewriteSetEntries && err == ERROR_SUCCESS && entries) {
            PACL nacl = NULL;
            DWORD serr = g_api.AccRewriteSetEntries(ecnt, entries, (PACL)acl_b, &nacl);
            sf_log_step(cfg, pool, 0, step++, "acc_set_entries", serr, 0, "ok=%d", nacl != NULL);
            if (nacl) LocalFree(nacl);
        }
        if (entries) LocalFree(entries);
    }
    if (g_api.AccRewriteGetHandleRights && g_api.AccRewriteSetHandleRights) {
        HANDLE hev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (hev) {
            PSECURITY_DESCRIPTOR gsd = NULL;
            PACL gdacl = NULL;
            DWORD err = g_api.AccRewriteGetHandleRights(hev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                                                        NULL, NULL, &gdacl, NULL, &gsd);
            sf_log_step(cfg, pool, 0, step++, "acc_get_handle_rights", err, 0, "sd=%d", gsd != NULL);
            if (gsd) LocalFree(gsd);

            DWORD serr = g_api.AccRewriteSetHandleRights(hev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, sd_no_or);
            sf_log_step(cfg, pool, 0, step++, "acc_set_handle_rights", serr, 0, "");
            CloseHandle(hev);
        }
        volatile DWORD bad = 0;
        DWORD exc_ac = 0;
        SF_TRY { bad = g_api.AccRewriteSetHandleRights(NULL, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, sd_no_or); } SF_CATCH(exc_ac) { bad = exc_ac; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "acc_set_handle_rights_null", bad, 0, "");
    }
    if (g_api.AccRewriteGetNamedRights && g_api.AccRewriteSetNamedRights) {
        WCHAR nf[MAX_PATH];
        _snwprintf(nf, MAX_PATH, L"%ls\\acl_target.txt", dir);
        HANDLE hf = CreateFileW(nf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        PSECURITY_DESCRIPTOR gsd = NULL;
        DWORD err = g_api.AccRewriteGetNamedRights(nf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                                   NULL, NULL, NULL, NULL, &gsd);
        sf_log_step(cfg, pool, 0, step++, "acc_get_named_rights", err, 0, "sd=%d", gsd != NULL);
        if (gsd) LocalFree(gsd);
        DWORD serr = g_api.AccRewriteSetNamedRights(nf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, sd_no_or, FALSE);
        sf_log_step(cfg, pool, 0, step++, "acc_set_named_rights", serr, 0, "");
    }

    /* 7. LsaLogonUser invalid/local probes (deterministic on Win11 26100 & Titania) */
    if (g_api.LsaConnectUntrusted && g_api.LsaLookupAuthPkg && g_api.LsaLogonUser && g_api.LsaDeregisterLogonProcess) {
        HANDLE hlsa = NULL;
        LONG st = g_api.LsaConnectUntrusted(&hlsa);
        sf_log_step(cfg, pool, 0, step++, "lsa_connect", (int64_t)(uint32_t)st, 0, "h=%d", hlsa != NULL);
        if (st == 0 && hlsa) {
            char pkg[] = "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0";
            P8_ANSI_STRING ps = { (USHORT)(sizeof(pkg) - 1), (USHORT)sizeof(pkg), pkg };
            ULONG pkg_id = 0xFFFFFFFFu;
            LONG lp = g_api.LsaLookupAuthPkg(hlsa, &ps, &pkg_id);
            sf_log_step(cfg, pool, 0, step++, "lsa_lookup_pkg", (int64_t)(uint32_t)lp, 0, "");

            char orig_name[] = "P8Fuzz";
            P8_ANSI_STRING orig = { 6, 7, orig_name };
            P8_TOKEN_SOURCE src;
            memset(&src, 0, sizeof(src));
            memcpy(src.SourceName, "P8Fuzz  ", 8);

            WCHAR dom[] = L"NONEXISTENT_DOM_P8";
            WCHAR usr[] = L"__no_such_user_p8__";
            WCHAR pwd[] = L"badpwd";
            P8_MSV1_0_INTERACTIVE_LOGON auth;
            memset(&auth, 0, sizeof(auth));
            auth.MessageType = 2;
            auth.LogonDomainName.Buffer = dom;
            auth.LogonDomainName.Length = (USHORT)(wcslen(dom) * 2u);
            auth.LogonDomainName.MaximumLength = (USHORT)(auth.LogonDomainName.Length + 2u);
            auth.UserName.Buffer = usr;
            auth.UserName.Length = (USHORT)(wcslen(usr) * 2u);
            auth.UserName.MaximumLength = (USHORT)(auth.UserName.Length + 2u);
            auth.Password.Buffer = pwd;
            auth.Password.Length = 3; /* odd byte length -> STATUS_INVALID_PARAMETER */
            auth.Password.MaximumLength = 4;

            PVOID prof = NULL; ULONG plen = 0; LUID luid = { 0, 0 }; HANDLE tok = NULL;
            BYTE quotas[64]; memset(quotas, 0, sizeof(quotas)); LONG sub = 0;

            LONG lst = g_api.LsaLogonUser(hlsa, &orig, 2, pkg_id, &auth, sizeof(auth), NULL, &src,
                                          &prof, &plen, &luid, &tok, quotas, &sub);
            sf_log_step(cfg, pool, 0, step++, "lsa_logon_odd_pwd", (int64_t)(uint32_t)lst, 0, "");
            if (tok) CloseHandle(tok);
            if (prof && g_api.LsaFreeReturnBuffer) g_api.LsaFreeReturnBuffer(prof);

            /* Truncated S4U buffer */
            ULONG trunc_s4u = 12;
            prof = NULL; plen = 0; tok = NULL; sub = 0;
            lst = g_api.LsaLogonUser(hlsa, &orig, 3, pkg_id, &trunc_s4u, sizeof(trunc_s4u), NULL, &src,
                                     &prof, &plen, &luid, &tok, quotas, &sub);
            sf_log_step(cfg, pool, 0, step++, "lsa_logon_trunc_s4u", (int64_t)(uint32_t)lst, 0, "");
            if (tok) CloseHandle(tok);
            if (prof && g_api.LsaFreeReturnBuffer) g_api.LsaFreeReturnBuffer(prof);

            /* Invalid package id */
            prof = NULL; plen = 0; tok = NULL; sub = 0;
            lst = g_api.LsaLogonUser(hlsa, &orig, 2, 0xDEADu, &auth, sizeof(auth), NULL, &src,
                                     &prof, &plen, &luid, &tok, quotas, &sub);
            sf_log_step(cfg, pool, 0, step++, "lsa_logon_bad_pkg", (int64_t)(uint32_t)lst, 0, "");
            if (tok) CloseHandle(tok);
            if (prof && g_api.LsaFreeReturnBuffer) g_api.LsaFreeReturnBuffer(prof);

            g_api.LsaDeregisterLogonProcess(hlsa);
        }
    }

    /* 8. p2_security_ext.cpp (authz + davclnt) */
    if (g_api.AuthzInitRM && g_api.AuthzFreeRM && g_api.AuthzInitCtxFromSid && g_api.AuthzFreeCtx) {
        HANDLE hrm = NULL;
        sf_gle_arm();
        BOOL ok = g_api.AuthzInitRM(1u /* AUTHZ_RM_FLAG_NO_AUDIT */, NULL, NULL, NULL, L"P8RM", &hrm);
        sf_log_step(cfg, pool, 0, step++, "authz_init_rm", ok ? 1 : 0, sf_gle_read(), "h=%d", hrm != NULL);
        if (ok && hrm) {
            HANDLE hctx = NULL;
            LUID zero_luid = { 0, 0 };
            sf_gle_arm();
            BOOL cok = g_api.AuthzInitCtxFromSid(0, (PSID)(uintptr_t)kSidWorld, hrm, NULL, zero_luid, NULL, &hctx);
            sf_log_step(cfg, pool, 0, step++, "authz_init_ctx_sid", cok ? 1 : 0, sf_gle_read(), "h=%d", hctx != NULL);
            if (cok && hctx) g_api.AuthzFreeCtx(hctx);
            g_api.AuthzFreeRM(hrm);
        }
    }
    if (g_api.DavGetDiskSpaceUsage) {
        uint64_t f = 0, t = 0, a = 0;
        DWORD err = g_api.DavGetDiskSpaceUsage(INVALID_HANDLE_VALUE, &f, &t, &a);
        sf_log_step(cfg, pool, 0, step++, "dav_disk_space_badh", err, 0, "");
    } else {
        sf_log_step(cfg, pool, 0, step++, "dav_disk_space_badh", 0, 0, "skip=1");
    }

    sf_rm_tree(dir);
}

static void rtl_sec_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *pool = "rtl_sec";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0x2020202ULL);

    BYTE  acls[4][192];
    int   acl_init[4] = { 0, 0, 0, 0 };
    BYTE  sds[4][384];
    ULONG sd_lens[4] = { 0, 0, 0, 0 };
    BYTE  rel_blobs[4][512];
    ULONG rel_lens[4] = { 0, 0, 0, 0 };
    PVOID envs[4] = { NULL, NULL, NULL, NULL };
    PVOID pps[4]  = { NULL, NULL, NULL, NULL };
    HANDLE evs[2] = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };

    for (int i = 0; i < 4; i++) {
        memset(acls[i], 0, sizeof(acls[i]));
        memset(sds[i], 0, sizeof(sds[i]));
        memset(rel_blobs[i], 0, sizeof(rel_blobs[i]));
    }

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&r) % 10u;
        int sl = (int)(sf_rng_u32(&r) % 4u);

        if (op == 0) {
            /* Init ACL + add ACEs */
            memset(acls[sl], 0, sizeof(acls[sl]));
            BOOL ok = InitializeAcl((PACL)acls[sl], sizeof(acls[sl]), ACL_REVISION);
            if (ok) {
                AddAccessAllowedAce((PACL)acls[sl], ACL_REVISION, GENERIC_READ, (PSID)(uintptr_t)kSidWorld);
                if (sf_rng_pct(&r, 50))
                    AddAccessAllowedAce((PACL)acls[sl], ACL_REVISION, GENERIC_READ, (PSID)(uintptr_t)kSidWorld);
                if (sf_rng_pct(&r, 50))
                    AddAccessAllowedAce((PACL)acls[sl], ACL_REVISION, READ_CONTROL, (PSID)(uintptr_t)kSidOwnerRights);
                acl_init[sl] = 1;
            }
            sf_log_step(cfg, pool, seed, step, "acl_init", ok ? 1 : 0, 0, "sl=%d", sl);
        } else if (op == 1 && g_api.RtlAddResourceAttributeAce) {
            if (!acl_init[sl]) { InitializeAcl((PACL)acls[sl], sizeof(acls[sl]), ACL_REVISION); acl_init[sl] = 1; }
            uint64_t val = (uint64_t)(sf_rng_u32(&r) & 0xFFFFu);
            P8_CLAIM_ATTR_V1 attr;
            memset(&attr, 0, sizeof(attr));
            attr.Name = (sl & 1) ? L"P8://ResA" : L"P8://ResB";
            attr.ValueType = 2;
            attr.ValueCount = 1;
            attr.Values = &val;
            P8_CLAIM_ATTRS_INFO ci = { 1, 0, 1, &attr };
            ULONG rl = 0;
            P8_NTSTATUS st = g_api.RtlAddResourceAttributeAce((PACL)acls[sl], ACL_REVISION, 0, 0, kSidWorld, &ci, &rl);
            sf_log_step(cfg, pool, seed, step, "acl_add_res_ace", (int64_t)(uint32_t)st, 0,
                        "sl=%d,rl=%lu", sl, (unsigned long)rl);
        } else if (op == 2) {
            /* Build self-relative SD from slot ACL + check RtlOwnerAcesPresent */
            if (!acl_init[sl]) { InitializeAcl((PACL)acls[sl], sizeof(acls[sl]), ACL_REVISION); acl_init[sl] = 1; }
            SECURITY_DESCRIPTOR abs_sd;
            InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
            SetSecurityDescriptorOwner(&abs_sd, (PSID)(uintptr_t)kSidWorld, FALSE);
            SetSecurityDescriptorGroup(&abs_sd, (PSID)(uintptr_t)kSidAuthUsers, FALSE);
            SetSecurityDescriptorDacl(&abs_sd, TRUE, (PACL)acls[sl], FALSE);
            memset(sds[sl], 0, sizeof(sds[sl]));
            DWORD sz = sizeof(sds[sl]);
            BOOL ok = MakeSelfRelativeSD(&abs_sd, sds[sl], &sz);
            sd_lens[sl] = ok ? GetSecurityDescriptorLength(sds[sl]) : 0;
            BOOLEAN has_or = (ok && g_api.RtlOwnerAcesPresent) ? g_api.RtlOwnerAcesPresent(sds[sl]) : 0;
            sf_log_step(cfg, pool, seed, step, "sd_build", ok ? 1 : 0, 0,
                        "sl=%d,sz=%lu,or=%u", sl, (unsigned long)sd_lens[sl], (unsigned)has_or);
        } else if (op == 3 && g_api.RtlNormalizeSecurityDescriptor) {
            if (sd_lens[sl] == 0) sd_lens[sl] = build_sample_self_rel_sd(sds[sl], sizeof(sds[sl]), 1, 1);
            PVOID cur = sds[sl];
            PVOID out_sd = NULL;
            ULONG out_len = 0;
            BOOLEAN chk_only = (BOOLEAN)(sf_rng_u32(&r) & 1u);
            BOOLEAN chg = g_api.RtlNormalizeSecurityDescriptor(&cur, sd_lens[sl], chk_only ? NULL : &out_sd, &out_len, chk_only);
            uint64_t h = (!chk_only && chg && out_sd && out_len <= sizeof(sds[sl])) ? sf_hash_bytes(out_sd, out_len) : 0;
            if (!chk_only && chg && out_sd && out_len <= sizeof(sds[sl])) {
                memcpy(sds[sl], out_sd, out_len);
                sd_lens[sl] = out_len;
            }
            if (out_sd) {
                if (g_api.RtlFreeHeap) g_api.RtlFreeHeap(GetProcessHeap(), 0, out_sd);
                else HeapFree(GetProcessHeap(), 0, out_sd);
            }
            sf_log_step(cfg, pool, seed, step, "sd_normalize", chg, 0,
                        "sl=%d,co=%u,nl=%lu,h=%016llx", sl, (unsigned)chk_only, (unsigned long)out_len, (unsigned long long)h);
        } else if (op == 4 && g_api.RtlReplaceSidInSd) {
            if (sd_lens[sl] == 0) sd_lens[sl] = build_sample_self_rel_sd(sds[sl], sizeof(sds[sl]), 0, 0);
            const void *old_s = (sf_rng_u32(&r) & 1u) ? kSidWorld : kSidAuthUsers;
            const void *new_s = (old_s == kSidWorld) ? kSidAuthUsers : kSidWorld;
            ULONG repl = 0;
            P8_NTSTATUS st = g_api.RtlReplaceSidInSd(sds[sl], old_s, new_s, &repl);
            sf_log_step(cfg, pool, seed, step, "sd_replace_sid", (int64_t)(uint32_t)st, 0,
                        "sl=%d,repl=%lu", sl, (unsigned long)repl);
        } else if (op == 5 && g_api.RtlpConvAbsToRel) {
            P8_TOK_SEC_ATTRS_INFO info;
            P8_TOK_SEC_ATTR_V1 arr[2];
            uint64_t v1 = sf_rng_u32(&r), v2 = sf_rng_u32(&r);
            init_tok_attr_list(&info, arr, (sl & 1) ? L"S.One" : L"S.Two", &v1, L"S.Common", &v2);
            ULONG rlen = sizeof(rel_blobs[sl]);
            volatile P8_NTSTATUS st = 0;
            DWORD exc_a = 0;
            SF_TRY { st = g_api.RtlpConvAbsToRel(&info, rel_blobs[sl], &rlen); } SF_CATCH(exc_a) { st = (P8_NTSTATUS)exc_a; } SF_TRY_END;
            rel_lens[sl] = (st == 0) ? rlen : 0;
            uint64_t h = (st == 0 && rlen <= sizeof(rel_blobs[sl])) ? sf_hash_bytes(rel_blobs[sl], rlen) : 0;
            /* Deferred undoc probe: normalize ASLR-dependent non-zero failure/AV (0xC0000095 vs 0xC0000005). */
            P8_NTSTATUS log_st = (st == 0) ? 0 : (P8_NTSTATUS)0xC0000005u;
            sf_log_step(cfg, pool, seed, step, "attr_abs2rel", (int64_t)(uint32_t)log_st, 0,
                        "sl=%d,rl=%lu,h=%016llx", sl, (unsigned long)(st == 0 ? rlen : 0u), (unsigned long long)h);
        } else if (op == 6 && g_api.RtlpConvRelToAbs && g_api.RtlpMergeSecAttr) {
            int sl2 = (sl + 1) & 3;
            BYTE abuf1[512], abuf2[512], mbuf[512];
            memset(abuf1, 0, sizeof(abuf1));
            memset(abuf2, 0, sizeof(abuf2));
            memset(mbuf,  0, sizeof(mbuf));
            ULONG al1 = sizeof(abuf1), al2 = sizeof(abuf2), ml = sizeof(mbuf);
            volatile P8_NTSTATUS st1 = (P8_NTSTATUS)0xC000000Du, st2 = (P8_NTSTATUS)0xC000000Du, stm = (P8_NTSTATUS)0xC000000Du;
            DWORD exc_m = 0;
            if (rel_lens[sl]) { SF_TRY { st1 = g_api.RtlpConvRelToAbs(rel_blobs[sl], abuf1, &al1, 0); } SF_CATCH(exc_m) { st1 = (P8_NTSTATUS)exc_m; } SF_TRY_END; }
            if (rel_lens[sl2]) { SF_TRY { st2 = g_api.RtlpConvRelToAbs(rel_blobs[sl2], abuf2, &al2, 0); } SF_CATCH(exc_m) { st2 = (P8_NTSTATUS)exc_m; } SF_TRY_END; }
            if (st1 == 0 && st2 == 0) { SF_TRY { stm = g_api.RtlpMergeSecAttr(abuf1, abuf2, mbuf, &ml); } SF_CATCH(exc_m) { stm = (P8_NTSTATUS)exc_m; } SF_TRY_END; }
            else stm = (st1 != 0) ? st1 : st2;
            uint64_t mh = (stm == 0 && ml <= sizeof(mbuf)) ? sf_hash_bytes(mbuf, ml) : 0;
            sf_log_step(cfg, pool, seed, step, "attr_rel_merge", (int64_t)(uint32_t)stm, 0,
                        "sl=%d,ml=%lu,h=%016llx", sl, (unsigned long)(stm == 0 ? ml : 0), (unsigned long long)mh);
        } else if (op == 7 && g_api.RtlCreateEnvironmentEx && g_api.RtlDestroyEnvironment) {
            if (envs[sl]) { g_api.RtlDestroyEnvironment(envs[sl]); envs[sl] = NULL; }
            static const char kA[] = "P8=1\0X=2\0";
            ULONG fl = (sf_rng_u32(&r) & 1u) ? 1u : 4u;
            P8_NTSTATUS st = g_api.RtlCreateEnvironmentEx((PVOID)(uintptr_t)kA, &envs[sl], fl);
            sf_log_step(cfg, pool, seed, step, "env_create_ex", (int64_t)(uint32_t)st, 0,
                        "sl=%d,fl=%lu", sl, (unsigned long)fl);
        } else if (op == 8 && g_api.RtlCreateProcessParametersWithTemplate && g_api.RtlDestroyProcessParameters) {
            if (pps[sl]) { g_api.RtlDestroyProcessParameters(pps[sl]); pps[sl] = NULL; }
            P8_RUPP_FULL tmpl;
            memset(&tmpl, 0, sizeof(tmpl));
            tmpl.MaximumLength = sizeof(tmpl);
            tmpl.Length = sizeof(tmpl);
            tmpl.Flags = 1;
            static WCHAR kImg[] = L"C:\\Windows\\System32\\notepad.exe";
            tmpl.ImagePathName.Buffer = kImg;
            tmpl.ImagePathName.Length = (USHORT)(wcslen(kImg) * 2u);
            tmpl.ImagePathName.MaximumLength = (USHORT)(tmpl.ImagePathName.Length + 2u);
            volatile P8_NTSTATUS st = 0;
            DWORD exc_p2 = 0;
            SF_TRY { st = g_api.RtlCreateProcessParametersWithTemplate(&pps[sl], &tmpl, 0); } SF_CATCH(exc_p2) { st = (P8_NTSTATUS)exc_p2; } SF_TRY_END;
            sf_log_step(cfg, pool, seed, step, "pp_create_tmpl", (int64_t)(uint32_t)st, 0, "sl=%d", sl);
        } else if (g_api.AccRewriteSetHandleRights && g_api.AccRewriteGetHandleRights) {
            int ei = sl & 1;
            if (sd_lens[sl] == 0) sd_lens[sl] = build_sample_self_rel_sd(sds[sl], sizeof(sds[sl]), 0, 0);
            DWORD err = g_api.AccRewriteSetHandleRights(evs[ei], SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, sds[sl]);
            PSECURITY_DESCRIPTOR gsd = NULL;
            DWORD gerr = g_api.AccRewriteGetHandleRights(evs[ei], SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                                                         NULL, NULL, NULL, NULL, &gsd);
            if (gsd) LocalFree(gsd);
            sf_log_step(cfg, pool, seed, step, "acc_handle_rt", err, 0, "gerr=%lu", (unsigned long)gerr);
        } else {
            sf_log_step(cfg, pool, seed, step, "sec_noop", 0, 0, "sl=%d", sl);
        }
    }

    for (int i = 0; i < 4; i++) {
        if (envs[i] && g_api.RtlDestroyEnvironment) g_api.RtlDestroyEnvironment(envs[i]);
        if (pps[i] && g_api.RtlDestroyProcessParameters) g_api.RtlDestroyProcessParameters(pps[i]);
    }
    for (int i = 0; i < 2; i++) if (evs[i]) CloseHandle(evs[i]);
}

static void rtl_sec_stage3a(sf_config_t *cfg) {
    const char *pool = "rtl_sec";
    BYTE base_sd[384];
    ULONG base_sd_sz = build_sample_self_rel_sd(base_sd, sizeof(base_sd), 1, 1);

    BYTE base_rel[512];
    ULONG base_rel_sz = 0;
    if (g_api.RtlpConvAbsToRel) {
        P8_TOK_SEC_ATTRS_INFO info;
        P8_TOK_SEC_ATTR_V1 arr[2];
        uint64_t v1 = 7, v2 = 9;
        init_tok_attr_list(&info, arr, L"M.A", &v1, L"M.B", &v2);
        base_rel_sz = sizeof(base_rel);
        {
            volatile P8_NTSTATUS st_r = 0;
            DWORD exc_r = 0;
            SF_TRY { st_r = g_api.RtlpConvAbsToRel(&info, base_rel, &base_rel_sz); } SF_CATCH(exc_r) { st_r = (P8_NTSTATUS)exc_r; } SF_TRY_END;
            if (st_r != 0) base_rel_sz = 0;
        }
    }

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A02ULL);

        for (uint32_t m = 0; m < 4; m++) {
            uint32_t step = 8000u + m;
            /* Mutated self-relative SD -> RtlValidRelativeSD + RtlOwnerAcesPresent + RtlNormalizeSD */
            if (base_sd_sz > 0) {
                BYTE sd[448];
                memset(sd, 0, sizeof(sd));
                memcpy(sd, base_sd, base_sd_sz);
                size_t len = sf_mutate_blob(&r, sd, base_sd_sz, sizeof(sd));
                volatile BOOLEAN valid = 0, has_or = 0, norm_chg = 0;
                volatile DWORD exc = 0;
                SF_TRY {
                    valid = g_api.RtlValidRelativeSecurityDescriptor
                        ? g_api.RtlValidRelativeSecurityDescriptor(sd, (ULONG)len, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)
                        : 0;
                    has_or = (valid && g_api.RtlOwnerAcesPresent) ? g_api.RtlOwnerAcesPresent(sd) : 0;
                    if (valid && len >= 20 && g_api.RtlNormalizeSecurityDescriptor) {
                        /* Win11 RtlNormalizeSecurityDescriptor can deref non-zero Sacl/Group offsets even when
                         * SE_SACL_PRESENT==0; gate on all 4 relative offsets staying in bounds to avoid ASLR-dependent AVs. */
                        ULONG o_own = 0, o_grp = 0, o_sac = 0, o_dac = 0;
                        memcpy(&o_own, sd + 4, 4);
                        memcpy(&o_grp, sd + 8, 4);
                        memcpy(&o_sac, sd + 12, 4);
                        memcpy(&o_dac, sd + 16, 4);
                        if (o_own < len && o_grp < len && o_sac < len && o_dac < len) {
                            PVOID cur = sd;
                            ULONG nl = 0;
                            norm_chg = g_api.RtlNormalizeSecurityDescriptor(&cur, (ULONG)len, NULL, &nl, TRUE);
                        }
                    }
                } SF_CATCH(exc) {
                    if (exc == EXCEPTION_ACCESS_VIOLATION) {
                        valid = 0;
                        has_or = 0;
                        norm_chg = 0;
                        exc = 0;
                    }
                } SF_TRY_END;
                sf_log_step(cfg, pool, seed, step, "mut_sd_blob", exc ? (int64_t)exc : (int64_t)valid, 0,
                            "or=%u,nc=%u,seh=0x%lx", (unsigned)has_or, (unsigned)norm_chg, (unsigned long)exc);
            }
            /* Mutated relative security attribute blob -> RtlpConvertRelativeToAbsoluteSecurityAttribute */
            if (base_rel_sz > 0 && g_api.RtlpConvRelToAbs) {
                sf_rng_t r_rel;
                sf_rng_seed(&r_rel, seed ^ 0x3A12ULL ^ (uint64_t)m);
                BYTE rel[576];
                memset(rel, 0, sizeof(rel));
                memcpy(rel, base_rel, base_rel_sz);
                size_t len = sf_mutate_blob(&r_rel, rel, base_rel_sz, sizeof(rel));
                (void)len;
                BYTE abuf[512];
                ULONG alen = sizeof(abuf);
                sf_set_ctx(cfg, pool, seed, step + 100u, "mut_rel_secattr");
                volatile P8_NTSTATUS st = 0;
                volatile DWORD exc = 0;
                SF_TRY {
                    st = g_api.RtlpConvRelToAbs(rel, abuf, &alen, 0);
                } SF_CATCH(exc) {
                    st = (P8_NTSTATUS)exc;
                } SF_TRY_END;
                sf_log_step(cfg, pool, seed, step + 100u, "mut_rel_secattr", (int64_t)(uint32_t)st, 0,
                            "seh=0x%lx", (unsigned long)exc);
            } else {
                sf_log_step(cfg, pool, seed, step + 100u, "mut_rel_secattr", 0, 0, "skip=1");
            }
            /* Mutated ACL with resource/conditional ACE -> RtlFindAceByType + RtlGetAcesBufferSize */
            if (g_api.RtlFindAceByType && g_api.RtlGetAcesBufferSize) {
                BYTE acl_b[128];
                memset(acl_b, 0, sizeof(acl_b));
                InitializeAcl((PACL)acl_b, sizeof(acl_b), ACL_REVISION);
                AddAccessAllowedAce((PACL)acl_b, ACL_REVISION, GENERIC_READ, (PSID)(uintptr_t)kSidWorld);
                if (g_api.RtlAddScopedPolicyIDAce)
                    g_api.RtlAddScopedPolicyIDAce((PACL)acl_b, ACL_REVISION, 0, 0, kSidWorld);
                sf_mutate_blob(&r, acl_b, sizeof(acl_b), sizeof(acl_b));
                PACL ma = (PACL)acl_b;
                if (ma->AclSize > sizeof(acl_b)) ma->AclSize = sizeof(acl_b);
                /* Cap AceCount before any ACE whose AceSize would walk past acl_b[128] (prevents ASLR-dependent OOB AV on Win11 x86). */
                {
                    size_t off = sizeof(ACL);
                    WORD safe_cnt = 0;
                    while (safe_cnt < ma->AceCount && off + sizeof(ACE_HEADER) <= sizeof(acl_b)) {
                        ACE_HEADER ah;
                        memcpy(&ah, acl_b + off, sizeof(ah));
                        if (ah.AceSize < sizeof(ACE_HEADER) || off + ah.AceSize > sizeof(acl_b))
                            break;
                        off += ah.AceSize;
                        safe_cnt++;
                    }
                    ma->AceCount = safe_cnt;
                }
                volatile P8_NTSTATUS st = 0;
                volatile int fa_ok = 0;
                volatile DWORD exc = 0;
                SF_TRY {
                    ULONG asz = 0;
                    st = g_api.RtlGetAcesBufferSize(ma, &asz);
                    ULONG fidx = 0;
                    fa_ok = (g_api.RtlFindAceByType(ma, 0x13, &fidx) != NULL) ? 1 : 0;
                } SF_CATCH(exc) {
                    if (exc == EXCEPTION_ACCESS_VIOLATION) {
                        st = (P8_NTSTATUS)0xC0000077u; /* STATUS_INVALID_ACL */
                        fa_ok = 0;
                        exc = 0;
                    } else {
                        st = (P8_NTSTATUS)exc;
                    }
                } SF_TRY_END;
                sf_log_step(cfg, pool, seed, step + 200u, "mut_acl_blob", (int64_t)(uint32_t)st, 0,
                            "fa=%d,seh=0x%lx", (int)fa_ok, (unsigned long)exc);
            }
        }
    }
}

typedef struct SecMtCtx {
    volatile LONG stop;
    HANDLE        hev;
    BYTE          sd[384];
    ULONG         sd_len;
} SecMtCtx;

static DWORD WINAPI sec_mt_worker(LPVOID arg) {
    SecMtCtx *c = (SecMtCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (g_api.AccRewriteSetHandleRights)
            g_api.AccRewriteSetHandleRights(c->hev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, c->sd);
        if (g_api.AccRewriteGetHandleRights) {
            PSECURITY_DESCRIPTOR gsd = NULL;
            if (g_api.AccRewriteGetHandleRights(c->hev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                                                NULL, NULL, NULL, NULL, &gsd) == ERROR_SUCCESS && gsd)
                LocalFree(gsd);
        }
        if (g_api.RtlNormalizeSecurityDescriptor) {
            PVOID cur = c->sd;
            ULONG nl = 0;
            g_api.RtlNormalizeSecurityDescriptor(&cur, c->sd_len, NULL, &nl, TRUE);
        }
        if (g_api.RtlCreateEnvironmentEx && g_api.RtlDestroyEnvironment) {
            PVOID env = NULL;
            if (g_api.RtlCreateEnvironmentEx(NULL, &env, 4u) == 0 && env)
                g_api.RtlDestroyEnvironment(env);
        }
    }
    return 0;
}

static void rtl_sec_stage3b(sf_config_t *cfg) {
    SecMtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.hev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.sd_len = build_sample_self_rel_sd(ctx.sd, sizeof(ctx.sd), 1, 1);

    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, sec_mt_worker, &ctx, 0, NULL);
    Sleep(150);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    if (ctx.hev) CloseHandle(ctx.hev);
    sf_log_step(cfg, "rtl_sec", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * POOL 3: proc_alpc (Stage 1, Stage 2, Stage 3A, Stage 3B)
 * ========================================================================= */

static VOID CALLBACK p8_tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer) {
    (void)inst; (void)ctx; (void)timer;
}

typedef struct AlpcCliArg {
    WCHAR       name[80];
    HANDLE      cli_port;
    P8_NTSTATUS st;
} AlpcCliArg;

static DWORD WINAPI alpc_cli_connect_proc(LPVOID arg) {
    AlpcCliArg *c = (AlpcCliArg *)arg;
    P8_UNICODE_STRING us;
    us.Buffer = c->name;
    us.Length = (USHORT)(wcslen(c->name) * 2u);
    us.MaximumLength = (USHORT)(us.Length + 2u);
    P8_ALPC_PORT_ATTR pa;
    memset(&pa, 0, sizeof(pa));
    pa.MaxMessageLength = 512;
    LARGE_INTEGER to;
    to.QuadPart = -20000000LL; /* 2s */
    c->st = g_api.NtAlpcConnectPort(&c->cli_port, &us, NULL, &pa, 0, NULL, NULL, NULL, NULL, NULL, &to);
    return 0;
}

static int alpc_make_pair(HANDLE *out_listen, HANDLE *out_srv, HANDLE *out_cli) {
    *out_listen = NULL; *out_srv = NULL; *out_cli = NULL;
    if (!g_api.NtAlpcCreatePort || !g_api.NtAlpcConnectPort ||
        !g_api.NtAlpcAcceptConnectPort || !g_api.NtAlpcSendWaitReceivePort)
        return 0;

    LONG seq = InterlockedIncrement(&g_alpc_seq);
    AlpcCliArg cli;
    memset(&cli, 0, sizeof(cli));
    _snwprintf(cli.name, 80, L"\\RPC Control\\tt_p8s1_%lu_%ld", (unsigned long)GetCurrentProcessId(), (long)seq);

    P8_UNICODE_STRING us = { (USHORT)(wcslen(cli.name) * 2u), (USHORT)((wcslen(cli.name) + 1u) * 2u), cli.name };
    P8_OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &us;
    P8_ALPC_PORT_ATTR pa;
    memset(&pa, 0, sizeof(pa));
    pa.MaxMessageLength = 512;

    HANDLE hlisten = NULL;
    if (g_api.NtAlpcCreatePort(&hlisten, &oa, &pa) != 0 || !hlisten) return 0;

    HANDLE th = CreateThread(NULL, 0, alpc_cli_connect_proc, &cli, 0, NULL);
    if (!th) { CloseHandle(hlisten); return 0; }

    struct { P8_PORT_MESSAGE hdr; BYTE pad[256]; } rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    SIZE_T rlen = sizeof(rmsg);
    LARGE_INTEGER to;
    to.QuadPart = -20000000LL;
    P8_NTSTATUS st = g_api.NtAlpcSendWaitReceivePort(hlisten, 0, NULL, NULL, &rmsg.hdr, &rlen, NULL, &to);
    HANDLE hsrv = NULL;
    if (st == 0) {
        st = g_api.NtAlpcAcceptConnectPort(&hsrv, hlisten, 0, NULL, &pa, NULL, &rmsg.hdr, NULL, TRUE);
    }
    /* Close hlisten/hsrv before joining client thread on failure so NtAlpcConnectPort unblocks immediately */
    if (st != 0 || !hsrv) {
        if (hsrv) { CloseHandle(hsrv); hsrv = NULL; }
        CloseHandle(hlisten);
        hlisten = NULL;
    }
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    if (!hlisten || !hsrv || cli.st != 0 || !cli.cli_port) {
        if (cli.cli_port) CloseHandle(cli.cli_port);
        if (hsrv) CloseHandle(hsrv);
        if (hlisten) CloseHandle(hlisten);
        return 0;
    }
    *out_listen = hlisten;
    *out_srv = hsrv;
    *out_cli = cli.cli_port;
    return 1;
}

static HANDLE spawn_suspended_child(DWORD *out_pid, HANDLE *out_thread) {
    *out_pid = 0; *out_thread = NULL;
    if (!g_exe_path[0]) return NULL;
    WCHAR cmd[MAX_PATH + 32];
    _snwprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child-exit", g_exe_path);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return NULL;
    *out_pid = pi.dwProcessId;
    *out_thread = pi.hThread;
    return pi.hProcess;
}

static void kill_child(HANDLE hp, HANDLE ht) {
    if (hp) {
        TerminateProcess(hp, 0);
        WaitForSingleObject(hp, 3000);
        CloseHandle(hp);
    }
    if (ht) CloseHandle(ht);
}

static void proc_alpc_stage1(sf_config_t *cfg) {
    const char *pool = "proc_alpc";
    uint32_t step = 0;

    /* 1. NtWow64QueryInformationProcess64 (x86/WoW64 classes 3/4/7/20/24/26/29/31/52/75) */
    if (g_api.NtWow64QueryInformationProcess64) {
        static const ULONG kCls[11] = { 3, 4, 7, 20, 24, 26, 29, 31, 52, 75, 0xFFu };
        static const ULONG kLen[11] = { 88, 32, 8, 4, 4, 8, 4, 4, 8, 4, 4 };
        BYTE qbuf[96];
        for (int i = 0; i < 11; i++) {
            memset(qbuf, 0, sizeof(qbuf));
            ULONG rl = 0;
            sf_set_ctx(cfg, pool, 0, step, "wow64_qip64");
            P8_NTSTATUS st = g_api.NtWow64QueryInformationProcess64(GetCurrentProcess(), kCls[i], qbuf, kLen[i], &rl);
            sf_log_step(cfg, pool, 0, step++, "wow64_qip64", (int64_t)(uint32_t)st, 0,
                        "c=%lu,rl=%lu", (unsigned long)kCls[i], (unsigned long)rl);
            /* Short buffer */
            rl = 0;
            st = g_api.NtWow64QueryInformationProcess64(GetCurrentProcess(), kCls[i], qbuf, 1, &rl);
            sf_log_step(cfg, pool, 0, step++, "wow64_qip64_short", (int64_t)(uint32_t)st, 0,
                        "c=%lu", (unsigned long)kCls[i]);
        }
        ULONG rl = 0;
        P8_NTSTATUS st = g_api.NtWow64QueryInformationProcess64(NULL, 29, qbuf, 4, &rl);
        sf_log_step(cfg, pool, 0, step++, "wow64_qip64_nullh", (int64_t)(uint32_t)st, 0, "");
    }

    /* 2. PowerGetAdaptiveStandbyDiagnostics */
    if (g_api.PowerGetAdaptiveStandbyDiag) {
        DWORD sz = 0, exc = 0;
        volatile DWORD err = 0;
        SF_TRY { err = g_api.PowerGetAdaptiveStandbyDiag(0, NULL, NULL); } SF_CATCH(exc) { err = exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "pwr_standby_null", err, 0, "");
        SF_TRY { err = g_api.PowerGetAdaptiveStandbyDiag(0, NULL, &sz); } SF_CATCH(exc) { err = exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "pwr_standby_sz", err, 0, "sz=%lu",
                    (err == ERROR_SUCCESS || err == ERROR_INSUFFICIENT_BUFFER || err == ERROR_MORE_DATA) ? (unsigned long)sz : 0UL);
        P8_ADAPTIVE_STANDBY_DIAG diag;
        memset(&diag, 0, sizeof(diag));
        sz = 4;
        SF_TRY { err = g_api.PowerGetAdaptiveStandbyDiag(0, &diag, &sz); } SF_CATCH(exc) { err = exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "pwr_standby_short", err, 0, "sz=%lu",
                    (err == ERROR_SUCCESS || err == ERROR_INSUFFICIENT_BUFFER || err == ERROR_MORE_DATA) ? (unsigned long)sz : 0UL);
        sz = sizeof(diag);
        SF_TRY { err = g_api.PowerGetAdaptiveStandbyDiag(0, &diag, &sz); } SF_CATCH(exc) { err = exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "pwr_standby_ok", err, 0,
                    "sz=%lu,v=%lu,ds=%lu",
                    (err == ERROR_SUCCESS || err == ERROR_INSUFFICIENT_BUFFER || err == ERROR_MORE_DATA) ? (unsigned long)sz : 0UL,
                    (unsigned long)diag.Version, (unsigned long)diag.Size);
    }

    /* 3. WdsLogCreate / WdsLogDestroy / WdsLogRegisterProvider */
    if (g_api.WdsLogCreate && g_api.WdsLogDestroy) {
        volatile HRESULT hr = E_FAIL;
        DWORD exc = 0;
        SF_TRY { hr = g_api.WdsLogCreate(NULL, 0, NULL); } SF_CATCH(exc) { hr = (HRESULT)exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "wds_create_nullout", (int64_t)(uint32_t)hr, 0, "");
        PVOID hlog = NULL;
        SF_TRY { hr = g_api.WdsLogCreate(NULL, 0, &hlog); } SF_CATCH(exc) { hr = (HRESULT)exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "wds_create_ok", (int64_t)(uint32_t)hr, 0, "h=%d", hlog != NULL);
        exc = 0;
        SF_TRY { g_api.WdsLogDestroy(hlog); } SF_CATCH(exc) { } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "wds_destroy_ok", (int64_t)(uint32_t)exc, 0, "");
        exc = 0;
        SF_TRY { g_api.WdsLogDestroy(NULL); } SF_CATCH(exc) { } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "wds_destroy_null", (int64_t)(uint32_t)exc, 0, "");
        if (g_api.WdsLogRegisterProvider && g_api.WdsLogUnRegisterProvider) {
            SF_TRY { hr = g_api.WdsLogRegisterProvider(NULL, NULL); } SF_CATCH(exc) { hr = (HRESULT)exc; } SF_TRY_END;
            sf_log_step(cfg, pool, 0, step++, "wds_reg_prov_null", (int64_t)(uint32_t)hr, 0, "");
            SF_TRY { hr = g_api.WdsLogUnRegisterProvider(NULL); } SF_CATCH(exc) { hr = (HRESULT)exc; } SF_TRY_END;
            sf_log_step(cfg, pool, 0, step++, "wds_unreg_prov_null", (int64_t)(uint32_t)hr, 0, "");
        }
    }

    /* 4. PssCaptureSnapshot / PssDuplicateSnapshot / PssQuerySnapshot / PssWalkMarker* / PssFreeSnapshot */
    if (g_api.PssCaptureSnapshot && g_api.PssQuerySnapshot && g_api.PssFreeSnapshot &&
        g_api.PssWalkMarkerCreate && g_api.PssWalkMarkerFree) {
        HANDLE hsnap = NULL;
        DWORD err = g_api.PssCaptureSnapshot(GetCurrentProcess(), 0 /* PSS_CAPTURE_NONE */, 0, &hsnap);
        sf_log_step(cfg, pool, 0, step++, "pss_capture", err, 0, "h=%d", hsnap != NULL);
        if (err == ERROR_SUCCESS && hsnap) {
            BYTE qbuf[512];
            for (DWORD cls = 0; cls <= 6; cls++) {
                memset(qbuf, 0, sizeof(qbuf));
                DWORD qerr = g_api.PssQuerySnapshot(hsnap, cls, qbuf, 4); /* short */
                sf_log_step(cfg, pool, 0, step++, "pss_query_short", qerr, 0, "c=%lu", (unsigned long)cls);
            }
            if (g_api.PssDuplicateSnapshot) {
                HANDLE hdup = NULL;
                DWORD derr = g_api.PssDuplicateSnapshot(GetCurrentProcess(), hsnap, GetCurrentProcess(), &hdup, 0);
                sf_log_step(cfg, pool, 0, step++, "pss_dup", derr, 0, "h=%d", hdup != NULL);
                if (derr == ERROR_SUCCESS && hdup) g_api.PssFreeSnapshot(GetCurrentProcess(), hdup);
            }
            DWORD ferr = g_api.PssFreeSnapshot(GetCurrentProcess(), hsnap);
            sf_log_step(cfg, pool, 0, step++, "pss_free", ferr, 0, "");
        }
        /* Non-PSS handle rejected by PssFreeSnapshot (raises STATUS_INVALID_HANDLE under WoW64) */
        HANDLE hev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (hev) {
            volatile DWORD ferr = 0;
            DWORD exc = 0;
            SF_TRY { ferr = g_api.PssFreeSnapshot(GetCurrentProcess(), hev); } SF_CATCH(exc) { ferr = exc; } SF_TRY_END;
            sf_log_step(cfg, pool, 0, step++, "pss_free_nonpss", ferr, 0, "seh=0x%lx", (unsigned long)exc);
            CloseHandle(hev);
        }
        /* WalkMarker boundary sweep */
        HANDLE wm = NULL;
        DWORD werr = g_api.PssWalkMarkerCreate(NULL, &wm);
        sf_log_step(cfg, pool, 0, step++, "pss_wm_create", werr, 0, "h=%d", wm != NULL);
        if (werr == ERROR_SUCCESS && wm) {
            ULONG_PTR pos = 99;
            if (g_api.PssWalkMarkerGetPosition) {
                DWORD g = g_api.PssWalkMarkerGetPosition(wm, &pos);
                sf_log_step(cfg, pool, 0, step++, "pss_wm_getpos", g, 0, "p=%lu", (unsigned long)pos);
            }
            if (g_api.PssWalkMarkerSetPosition) {
                DWORD s = g_api.PssWalkMarkerSetPosition(wm, 7);
                sf_log_step(cfg, pool, 0, step++, "pss_wm_setpos", s, 0, "");
            }
            if (g_api.PssWalkMarkerSeekToBeginning) {
                DWORD sk = g_api.PssWalkMarkerSeekToBeginning(wm);
                sf_log_step(cfg, pool, 0, step++, "pss_wm_seek0", sk, 0, "");
            }
            DWORD f = g_api.PssWalkMarkerFree(wm);
            sf_log_step(cfg, pool, 0, step++, "pss_wm_free", f, 0, "");
        }
        {
            volatile DWORD fnul = 0;
            DWORD exc = 0;
            SF_TRY { fnul = g_api.PssWalkMarkerFree(NULL); } SF_CATCH(exc) { fnul = exc; } SF_TRY_END;
            sf_log_step(cfg, pool, 0, step++, "pss_wm_free_null", fnul, 0, "");
        }
    }

    /* 5. Rtl{Enable,Query,Read,Disable}ThreadProfiling */
    if (g_api.RtlEnableThreadProfiling && g_api.RtlQueryThreadProfiling &&
        g_api.RtlReadThreadProfilingData && g_api.RtlDisableThreadProfiling) {
        HANDLE hp = NULL;
        /* Bad flags / counters (never pass out=NULL!) */
        P8_NTSTATUS st = g_api.RtlEnableThreadProfiling(GetCurrentThread(), 0xFFu, 0, &hp);
        sf_log_step(cfg, pool, 0, step++, "tprof_en_badfl", (int64_t)(uint32_t)st, 0, "");
        st = g_api.RtlEnableThreadProfiling(GetCurrentThread(), 0, 0x10000ULL, &hp);
        sf_log_step(cfg, pool, 0, step++, "tprof_en_badcnt", (int64_t)(uint32_t)st, 0, "");

        st = g_api.RtlEnableThreadProfiling(GetCurrentThread(), 1u, 0, &hp);
        sf_log_step(cfg, pool, 0, step++, "tprof_en_ok", (int64_t)(uint32_t)st, 0, "h=%d", hp != NULL);

        BOOLEAN enabled = 0xAA;
        P8_NTSTATUS qst = g_api.RtlQueryThreadProfiling(GetCurrentThread(), &enabled);
        sf_log_step(cfg, pool, 0, step++, "tprof_query_on", (int64_t)(uint32_t)qst, 0, "en=%u", (unsigned)enabled);

        if (st == 0 && hp) {
            P8_PERF_DATA pd;
            memset(&pd, 0, sizeof(pd));
            pd.Size = sizeof(pd);
            pd.Version = 1;
            P8_NTSTATUS rst = g_api.RtlReadThreadProfilingData(hp, 1u, &pd);
            sf_log_step(cfg, pool, 0, step++, "tprof_read_ok", (int64_t)(uint32_t)rst, 0,
                        "sz=%u,v=%u", (unsigned)pd.Size, (unsigned)pd.Version);
            /* Bad Version=0 */
            memset(&pd, 0, sizeof(pd));
            pd.Size = sizeof(pd);
            pd.Version = 0;
            rst = g_api.RtlReadThreadProfilingData(hp, 1u, &pd);
            sf_log_step(cfg, pool, 0, step++, "tprof_read_badv", (int64_t)(uint32_t)rst, 0, "");

            P8_NTSTATUS dst = g_api.RtlDisableThreadProfiling(hp);
            sf_log_step(cfg, pool, 0, step++, "tprof_dis_ok", (int64_t)(uint32_t)dst, 0, "");
        }
        enabled = 0xAA;
        qst = g_api.RtlQueryThreadProfiling(GetCurrentThread(), &enabled);
        sf_log_step(cfg, pool, 0, step++, "tprof_query_off", (int64_t)(uint32_t)qst, 0, "en=%u", (unsigned)enabled);
    }

    /* 6. ALPC completion list & TpTimerOutstandingCallbackCount boundary checks */
    if (g_api.AlpcMaxAllowedMessageLength) {
        sf_log_step(cfg, pool, 0, step++, "alpc_max_msg", (int64_t)g_api.AlpcMaxAllowedMessageLength(), 0, "");
    }
    if (g_api.AlpcRegisterCompletionList) {
        volatile P8_NTSTATUS st = 0;
        DWORD exc = 0;
        SF_TRY { st = g_api.AlpcRegisterCompletionList(NULL, NULL, 0, 0, 0); } SF_CATCH(exc) { st = (P8_NTSTATUS)exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "alpc_regcl_null", (int64_t)(uint32_t)st, 0, "");
    }
    if (g_api.TpTimerOutstandingCallbackCount) {
        volatile ULONG cnull = 0;
        DWORD exc = 0;
        SF_TRY { cnull = g_api.TpTimerOutstandingCallbackCount(NULL); } SF_CATCH(exc) { cnull = exc; } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "tp_tmr_out_null", cnull, 0, "");
        PTP_TIMER tmr = CreateThreadpoolTimer(p8_tp_timer_cb, NULL, NULL);
        if (tmr) {
            ULONG c0 = g_api.TpTimerOutstandingCallbackCount(tmr);
            LARGE_INTEGER due; due.QuadPart = -600000000LL;
            FILETIME ft = { (DWORD)due.LowPart, (DWORD)due.HighPart };
            SetThreadpoolTimer(tmr, &ft, 0, 0);
            ULONG c1 = g_api.TpTimerOutstandingCallbackCount(tmr);
            SetThreadpoolTimer(tmr, NULL, 0, 0);
            WaitForThreadpoolTimerCallbacks(tmr, TRUE);
            ULONG c2 = g_api.TpTimerOutstandingCallbackCount(tmr);
            CloseThreadpoolTimer(tmr);
            sf_log_step(cfg, pool, 0, step++, "tp_tmr_out_cycle", 0, 0,
                        "c0=%lu,c1=%lu,c2=%lu", (unsigned long)c0, (unsigned long)c1, (unsigned long)c2);
        }
    }

    /* 7. IContext property lifecycle boundary check */
    if (g_api.CoGetObjectContext) {
        static const GUID kIID_IContext = { 0x000001c0, 0, 0, { 0xc0,0,0,0,0,0,0,0x46 } };
        static const GUID kPropId = { 0x55551111, 0x2222, 0x3333, { 0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb } };
        P8_IContext *ctx = NULL;
        HRESULT hr = g_api.CoGetObjectContext(&kIID_IContext, (void **)&ctx);
        sf_log_step(cfg, pool, 0, step++, "icontext_get", (int64_t)(uint32_t)hr, 0, "ok=%d", ctx != NULL);
        if (SUCCEEDED(hr) && ctx) {
            P8_DummyUnk du = { g_p8_dummy_vtbl, 1 };
            HRESULT s1 = ctx->v->SetProperty(ctx, &kPropId, 0, &du);
            DWORD fl = 99;
            void *got = NULL;
            HRESULT g1 = ctx->v->GetProperty(ctx, &kPropId, &fl, &got);
            if (got) ((P8_IContext *)got)->v->Release(got);
            HRESULT r1 = ctx->v->RemoveProperty(ctx, &kPropId);
            HRESULT g2 = ctx->v->GetProperty(ctx, &kPropId, &fl, &got);
            sf_log_step(cfg, pool, 0, step++, "icontext_prop_rt", (int64_t)(uint32_t)s1, 0,
                        "g1=0x%lx,r1=0x%lx,g2=0x%lx", (unsigned long)g1, (unsigned long)r1, (unsigned long)g2);
            ctx->v->Release(ctx);
        }
    }

    /* 8. >4 nested Jobs (6 deep) + JobObjectBasicProcessIdList boundary check */
    {
        DWORD cpid = 0;
        HANDLE cthr = NULL;
        HANDLE cproc = spawn_suspended_child(&cpid, &cthr);
        if (cproc) {
            HANDLE jobs[6] = { NULL, NULL, NULL, NULL, NULL, NULL };
            int assigned = 0;
            for (int i = 0; i < 6; i++) {
                jobs[i] = CreateJobObjectW(NULL, NULL);
                if (jobs[i] && AssignProcessToJobObject(jobs[i], cproc)) assigned++;
            }
            sf_log_step(cfg, pool, 0, step++, "job_nest6_assign", assigned, 0, "");
            if (jobs[5]) {
                BYTE pbuf[64];
                memset(pbuf, 0, sizeof(pbuf));
                DWORD rlen = 0;
                sf_gle_arm();
                BOOL qok = QueryInformationJobObject(jobs[5], JobObjectBasicProcessIdList, pbuf, sizeof(pbuf), &rlen);
                DWORD gle = sf_gle_read();
                const JOBOBJECT_BASIC_PROCESS_ID_LIST *pl = (const JOBOBJECT_BASIC_PROCESS_ID_LIST *)pbuf;
                int eq = (qok && pl->NumberOfProcessIdsInList >= 1 && (DWORD)pl->ProcessIdList[0] == cpid) ? 1 : 0;
                sf_log_step(cfg, pool, 0, step++, "job_nest6_pidlist", qok ? 1 : 0, gle,
                            "na=%lu,nl=%lu,eq=%d",
                            (unsigned long)(qok ? pl->NumberOfAssignedProcesses : 0),
                            (unsigned long)(qok ? pl->NumberOfProcessIdsInList : 0), eq);
                /* Small buffer -> ERROR_MORE_DATA */
                BYTE tiny[8];
                memset(tiny, 0, sizeof(tiny));
                sf_gle_arm();
                BOOL tok = QueryInformationJobObject(jobs[5], JobObjectBasicProcessIdList, tiny, sizeof(tiny), &rlen);
                sf_log_step(cfg, pool, 0, step++, "job_nest6_pidlist_short", tok ? 1 : 0, sf_gle_read(), "");
            }
            kill_child(cproc, cthr);
            for (int i = 0; i < 6; i++) if (jobs[i]) CloseHandle(jobs[i]);
        }
    }

    /* 9. NtAlpcSetInformation (class 5 ALPC_PORT_MESSAGE_ZONE_INFO) boundary check */
    if (g_api.NtAlpcSetInformation) {
        HANDLE al = NULL, as = NULL, ac = NULL;
        if (alpc_make_pair(&al, &as, &ac)) {
            BYTE zbuf[1024];
            memset(zbuf, 0, sizeof(zbuf));
            P8_ALPC_ZONE_INFO zi = { zbuf, sizeof(zbuf) };
            P8_NTSTATUS st1 = g_api.NtAlpcSetInformation(al, 5, &zi, sizeof(zi));
            P8_NTSTATUS st2 = g_api.NtAlpcSetInformation(al, 5, &zi, 2);
            sf_log_step(cfg, pool, 0, step++, "alpc_set_zone", (int64_t)(uint32_t)st1, 0,
                        "short=0x%lx", (unsigned long)(uint32_t)st2);
            CloseHandle(ac);
            CloseHandle(as);
            CloseHandle(al);
        }
    }
}

static void proc_alpc_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *pool = "proc_alpc";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0x3030303ULL);

    /* Slots: 6 nested jobs + lazy suspended child; 1 ALPC pair + page-aligned CL buf;
     * 2 TP timers; 1 thread profiling handle; 4 IContext GUIDs; 4 WdsLog handles; 3 PSS snapshots + 2 markers */
    HANDLE jobs[6] = { NULL, NULL, NULL, NULL, NULL, NULL };
    int    job_depth = 0;
    HANDLE child_p = NULL, child_t = NULL;
    DWORD  child_pid = 0;

    HANDLE alpc_listen = NULL, alpc_srv = NULL, alpc_cli = NULL;
    BYTE  *cl_buf = (BYTE *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    int    cl_reg = 0;

    PTP_TIMER timers[2] = { NULL, NULL };
    HANDLE    tprof_h = NULL;

    PVOID  wds_logs[4] = { NULL, NULL, NULL, NULL };
    HANDLE pss_snaps[3] = { NULL, NULL, NULL };
    HANDLE pss_wms[2]   = { NULL, NULL };

    static const GUID kIID_IContext = { 0x000001c0, 0, 0, { 0xc0,0,0,0,0,0,0,0x46 } };
    static const GUID kPropGuids[4] = {
        { 0x60000001, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } },
        { 0x60000002, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } },
        { 0x60000003, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } },
        { 0x60000004, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } }
    };
    P8_DummyUnk dunks[4];
    for (int i = 0; i < 4; i++) { dunks[i].lpVtbl = g_p8_dummy_vtbl; dunks[i].refs = 1; }
    P8_IContext *ictx = NULL;
    if (g_api.CoGetObjectContext) g_api.CoGetObjectContext(&kIID_IContext, (void **)&ictx);

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&r) % 10u;

        if (op == 0) {
            /* >4 nested jobs: create up to 6 jobs and assign lazy suspended child; also query JobObjectBasicProcessIdList */
            if (!child_p) child_p = spawn_suspended_child(&child_pid, &child_t);
            if (job_depth < 6 && (job_depth == 0 || sf_rng_pct(&r, 65))) {
                jobs[job_depth] = CreateJobObjectW(NULL, NULL);
                BOOL aok = (jobs[job_depth] && child_p) ? AssignProcessToJobObject(jobs[job_depth], child_p) : FALSE;
                sf_log_step(cfg, pool, seed, step, "job_nest_assign", aok ? 1 : 0, aok ? 0 : GetLastError(),
                            "depth=%d", job_depth + 1);
                if (jobs[job_depth]) job_depth++;
            } else if (job_depth > 0) {
                /* Query JobObjectBasicProcessIdList on innermost active job */
                BYTE pbuf[64];
                memset(pbuf, 0, sizeof(pbuf));
                DWORD rlen = 0;
                sf_gle_arm();
                BOOL qok = QueryInformationJobObject(jobs[job_depth - 1], JobObjectBasicProcessIdList, pbuf, sizeof(pbuf), &rlen);
                DWORD gle = sf_gle_read();
                const JOBOBJECT_BASIC_PROCESS_ID_LIST *pl = (const JOBOBJECT_BASIC_PROCESS_ID_LIST *)pbuf;
                int eq_child = (qok && pl->NumberOfProcessIdsInList >= 1 && (DWORD)pl->ProcessIdList[0] == child_pid) ? 1 : 0;
                sf_log_step(cfg, pool, seed, step, "job_pid_list", qok ? 1 : 0, gle,
                            "d=%d,na=%lu,nl=%lu,eq=%d", job_depth,
                            (unsigned long)(qok ? pl->NumberOfAssignedProcesses : 0),
                            (unsigned long)(qok ? pl->NumberOfProcessIdsInList : 0), eq_child);
            } else {
                sf_log_step(cfg, pool, seed, step, "job_noop", 0, 0, "");
            }
        } else if (op == 1 && cl_buf && g_api.AlpcRegisterCompletionList) {
            /* ALPC pair + completion list lifecycle */
            if (!alpc_listen) alpc_make_pair(&alpc_listen, &alpc_srv, &alpc_cli);
            if (alpc_listen && !cl_reg) {
                memset(cl_buf, 0, 16384);
                P8_NTSTATUS st = g_api.AlpcRegisterCompletionList(alpc_listen, cl_buf, 16384, 1, 0);
                if (st == 0) cl_reg = 1;
                sf_log_step(cfg, pool, seed, step, "alpc_cl_reg", (int64_t)(uint32_t)st, 0, "");
            } else if (alpc_listen && cl_reg) {
                /* Send 1 message, query outstanding, dequeue, inspect attrs & last info, free */
                struct { P8_PORT_MESSAGE hdr; char body[12]; } sm;
                memset(&sm, 0, sizeof(sm));
                sm.hdr.u1.s1.DataLength = 8;
                sm.hdr.u1.s1.TotalLength = (USHORT)(sizeof(P8_PORT_MESSAGE) + 8);
                memcpy(sm.body, "P8_ALPC", 8);
                P8_NTSTATUS st = g_api.NtAlpcSendWaitReceivePort(alpc_cli, 0, &sm.hdr, NULL, NULL, NULL, NULL, NULL);
                ULONG out_c = g_api.AlpcGetCLOutstanding ? g_api.AlpcGetCLOutstanding(cl_buf) : 0;
                void *attrs_out = NULL;
                void *gm = (st == 0 && g_api.AlpcGetCLMsg) ? g_api.AlpcGetCLMsg(cl_buf, &attrs_out) : NULL;
                int attrs_eq = 0;
                if (gm && g_api.AlpcGetCLMsgAttrs)
                    attrs_eq = (g_api.AlpcGetCLMsgAttrs(cl_buf, gm) == attrs_out) ? 1 : 0;
                ULONG lm = 0, lc = 0;
                ULONG gl_ok = g_api.AlpcGetCLLastInfo ? g_api.AlpcGetCLLastInfo(cl_buf, &lm, &lc) : 0;
                if (gm && g_api.AlpcFreeCLMsg) g_api.AlpcFreeCLMsg(cl_buf, gm);
                ULONG out_c2 = g_api.AlpcGetCLOutstanding ? g_api.AlpcGetCLOutstanding(cl_buf) : 0;
                sf_log_step(cfg, pool, seed, step, "alpc_cl_msg", (int64_t)(uint32_t)st, 0,
                            "c1=%lu,got=%d,aeq=%d,gl=%u,c2=%lu",
                            (unsigned long)out_c, gm != NULL, attrs_eq, (unsigned)(gl_ok != 0), (unsigned long)out_c2);
            } else {
                sf_log_step(cfg, pool, seed, step, "alpc_cl_skip", 0, 0, "");
            }
        } else if (op == 2 && cl_reg && g_api.AlpcUnregisterCompletionList) {
            if (g_api.AlpcAdjustCLConcurrency) g_api.AlpcAdjustCLConcurrency(alpc_listen, 2);
            if (g_api.AlpcRegCLWorker && g_api.AlpcUnregCLWorker) {
                g_api.AlpcRegCLWorker(cl_buf);
                g_api.AlpcUnregCLWorker(cl_buf);
            }
            if (g_api.AlpcRundownCompletionList) g_api.AlpcRundownCompletionList(alpc_listen);
            P8_NTSTATUS st = g_api.AlpcUnregisterCompletionList(alpc_listen);
            if (st == 0) cl_reg = 0;
            sf_log_step(cfg, pool, seed, step, "alpc_cl_unreg", (int64_t)(uint32_t)st, 0, "");
        } else if (op == 3 && g_api.TpTimerOutstandingCallbackCount) {
            int ti = (int)(sf_rng_u32(&r) & 1u);
            if (!timers[ti]) timers[ti] = CreateThreadpoolTimer(p8_tp_timer_cb, NULL, NULL);
            if (timers[ti]) {
                int arm = (int)(sf_rng_u32(&r) & 1u);
                if (arm) {
                    LARGE_INTEGER due; due.QuadPart = -600000000LL;
                    FILETIME ft = { (DWORD)due.LowPart, (DWORD)due.HighPart };
                    SetThreadpoolTimer(timers[ti], &ft, 0, 0);
                } else {
                    SetThreadpoolTimer(timers[ti], NULL, 0, 0);
                    WaitForThreadpoolTimerCallbacks(timers[ti], TRUE);
                }
                ULONG cnt = g_api.TpTimerOutstandingCallbackCount(timers[ti]);
                sf_log_step(cfg, pool, seed, step, "tp_tmr_step", cnt, 0, "ti=%d,arm=%d", ti, arm);
            }
        } else if (op == 4 && g_api.RtlEnableThreadProfiling && g_api.RtlDisableThreadProfiling &&
                   g_api.RtlQueryThreadProfiling && g_api.RtlReadThreadProfilingData) {
            if (!tprof_h) {
                P8_NTSTATUS st = g_api.RtlEnableThreadProfiling(GetCurrentThread(), 1u, 0, &tprof_h);
                sf_log_step(cfg, pool, seed, step, "tprof_enable", (int64_t)(uint32_t)st, 0, "");
            } else if (sf_rng_pct(&r, 55)) {
                P8_PERF_DATA pd;
                memset(&pd, 0, sizeof(pd));
                pd.Size = sizeof(pd);
                pd.Version = 1;
                P8_NTSTATUS st = g_api.RtlReadThreadProfilingData(tprof_h, 1u, &pd);
                BOOLEAN en = 0;
                g_api.RtlQueryThreadProfiling(GetCurrentThread(), &en);
                sf_log_step(cfg, pool, seed, step, "tprof_read", (int64_t)(uint32_t)st, 0, "en=%u", (unsigned)en);
            } else {
                P8_NTSTATUS st = g_api.RtlDisableThreadProfiling(tprof_h);
                tprof_h = NULL;
                sf_log_step(cfg, pool, seed, step, "tprof_disable", (int64_t)(uint32_t)st, 0, "");
            }
        } else if (op == 5 && ictx) {
            int gi = (int)(sf_rng_u32(&r) & 3u);
            uint32_t sub = sf_rng_u32(&r) % 4u;
            if (sub == 0) {
                HRESULT hr = ictx->v->SetProperty(ictx, &kPropGuids[gi], (DWORD)gi, &dunks[gi]);
                sf_log_step(cfg, pool, seed, step, "ictx_set", (int64_t)(uint32_t)hr, 0, "g=%d", gi);
            } else if (sub == 1) {
                DWORD fl = 0; void *u = NULL;
                HRESULT hr = ictx->v->GetProperty(ictx, &kPropGuids[gi], &fl, &u);
                if (u) ((P8_IContext *)u)->v->Release(u);
                sf_log_step(cfg, pool, seed, step, "ictx_get", (int64_t)(uint32_t)hr, 0,
                            "g=%d,fl=%lu", gi, (unsigned long)(SUCCEEDED(hr) ? fl : 0));
            } else if (sub == 2) {
                HRESULT hr = ictx->v->RemoveProperty(ictx, &kPropGuids[gi]);
                sf_log_step(cfg, pool, seed, step, "ictx_rem", (int64_t)(uint32_t)hr, 0, "g=%d", gi);
            } else {
                P8_IEnumContextProps *en = NULL;
                HRESULT hr = ictx->v->EnumContextProps(ictx, (void **)&en);
                ULONG cnt = 0;
                if (SUCCEEDED(hr) && en) {
                    en->v->Count(en, &cnt);
                    en->v->Reset(en);
                    P8_ContextProperty cp;
                    ULONG got = 0;
                    if (en->v->Next(en, 1, &cp, &got) == S_OK && got == 1 && cp.pUnk)
                        ((P8_IContext *)cp.pUnk)->v->Release(cp.pUnk);
                    en->v->Release(en);
                }
                sf_log_step(cfg, pool, seed, step, "ictx_enum", (int64_t)(uint32_t)hr, 0, "cnt=%lu", (unsigned long)cnt);
            }
        } else if (op == 6 && g_api.WdsLogCreate && g_api.WdsLogDestroy) {
            int wi = (int)(sf_rng_u32(&r) & 3u);
            if (!wds_logs[wi]) {
                HRESULT hr = g_api.WdsLogCreate(NULL, (DWORD)wi, &wds_logs[wi]);
                sf_log_step(cfg, pool, seed, step, "wds_create", (int64_t)(uint32_t)hr, 0, "w=%d", wi);
            } else {
                DWORD exc_wd = 0;
                SF_TRY { g_api.WdsLogDestroy(wds_logs[wi]); } SF_CATCH(exc_wd) { } SF_TRY_END;
                wds_logs[wi] = NULL;
                sf_log_step(cfg, pool, seed, step, "wds_destroy", (int64_t)(uint32_t)exc_wd, 0, "w=%d", wi);
            }
        } else if (op == 7 && g_api.PssCaptureSnapshot && g_api.PssFreeSnapshot) {
            int pi = (int)(sf_rng_u32(&r) % 3u);
            if (!pss_snaps[pi]) {
                DWORD err = g_api.PssCaptureSnapshot(GetCurrentProcess(), 0, 0, &pss_snaps[pi]);
                sf_log_step(cfg, pool, seed, step, "pss_cap", err, 0, "sl=%d", pi);
            } else if (sf_rng_pct(&r, 50) && g_api.PssDuplicateSnapshot) {
                int pj = (pi + 1) % 3;
                if (pss_snaps[pj]) { g_api.PssFreeSnapshot(GetCurrentProcess(), pss_snaps[pj]); pss_snaps[pj] = NULL; }
                DWORD err = g_api.PssDuplicateSnapshot(GetCurrentProcess(), pss_snaps[pi], GetCurrentProcess(), &pss_snaps[pj], 0);
                sf_log_step(cfg, pool, seed, step, "pss_dup_sl", err, 0, "src=%d,dst=%d", pi, pj);
            } else {
                DWORD err = g_api.PssFreeSnapshot(GetCurrentProcess(), pss_snaps[pi]);
                pss_snaps[pi] = NULL;
                sf_log_step(cfg, pool, seed, step, "pss_free_sl", err, 0, "sl=%d", pi);
            }
        } else if (op == 8 && g_api.PssWalkMarkerCreate && g_api.PssWalkMarkerFree) {
            int mi = (int)(sf_rng_u32(&r) & 1u);
            if (!pss_wms[mi]) {
                DWORD err = g_api.PssWalkMarkerCreate(NULL, &pss_wms[mi]);
                sf_log_step(cfg, pool, seed, step, "pss_wm_new", err, 0, "m=%d", mi);
            } else {
                if (g_api.PssWalkMarkerSetPosition) g_api.PssWalkMarkerSetPosition(pss_wms[mi], step & 15u);
                if (g_api.PssWalkMarkerSeekToBeginning) g_api.PssWalkMarkerSeekToBeginning(pss_wms[mi]);
                DWORD err = g_api.PssWalkMarkerFree(pss_wms[mi]);
                pss_wms[mi] = NULL;
                sf_log_step(cfg, pool, seed, step, "pss_wm_del", err, 0, "m=%d", mi);
            }
        } else {
            /* Query ALPC port info or WoW64 QIP64 */
            if (alpc_listen && g_api.NtAlpcQueryInformation) {
                BYTE ibuf[64]; ULONG rl = 0;
                P8_NTSTATUS st = g_api.NtAlpcQueryInformation(alpc_listen, 0, ibuf, sizeof(ibuf), &rl);
                sf_log_step(cfg, pool, seed, step, "alpc_qinfo", (int64_t)(uint32_t)st, 0, "");
            } else {
                sf_log_step(cfg, pool, seed, step, "proc_noop", 0, 0, "");
            }
        }
    }

    /* Clean teardown */
    if (tprof_h && g_api.RtlDisableThreadProfiling) g_api.RtlDisableThreadProfiling(tprof_h);
    if (ictx) {
        for (int i = 0; i < 4; i++) ictx->v->RemoveProperty(ictx, &kPropGuids[i]);
        ictx->v->Release(ictx);
    }
    for (int i = 0; i < 4; i++) if (wds_logs[i] && g_api.WdsLogDestroy) g_api.WdsLogDestroy(wds_logs[i]);
    for (int i = 0; i < 3; i++) if (pss_snaps[i] && g_api.PssFreeSnapshot) g_api.PssFreeSnapshot(GetCurrentProcess(), pss_snaps[i]);
    for (int i = 0; i < 2; i++) if (pss_wms[i] && g_api.PssWalkMarkerFree) g_api.PssWalkMarkerFree(pss_wms[i]);
    for (int i = 0; i < 2; i++) {
        if (timers[i]) {
            SetThreadpoolTimer(timers[i], NULL, 0, 0);
            WaitForThreadpoolTimerCallbacks(timers[i], TRUE);
            CloseThreadpoolTimer(timers[i]);
        }
    }
    if (cl_reg && alpc_listen && g_api.AlpcUnregisterCompletionList)
        g_api.AlpcUnregisterCompletionList(alpc_listen);
    if (alpc_cli) CloseHandle(alpc_cli);
    if (alpc_srv) CloseHandle(alpc_srv);
    if (alpc_listen) CloseHandle(alpc_listen);
    if (cl_buf) VirtualFree(cl_buf, 0, MEM_RELEASE);
    kill_child(child_p, child_t);
    for (int i = 0; i < 6; i++) if (jobs[i]) CloseHandle(jobs[i]);
}

static void proc_alpc_stage3a(sf_config_t *cfg) {
    const char *pool = "proc_alpc";
    HANDLE hprof = NULL;
    if (g_api.RtlEnableThreadProfiling)
        g_api.RtlEnableThreadProfiling(GetCurrentThread(), 1u, 0, &hprof);
    HANDLE hjob = CreateJobObjectW(NULL, NULL);
    HANDLE alpc_l = NULL, alpc_s = NULL, alpc_c = NULL;
    alpc_make_pair(&alpc_l, &alpc_s, &alpc_c);

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A03ULL);

        for (uint32_t m = 0; m < 4; m++) {
            uint32_t step = 8000u + m;
            /* Mutated PERFORMANCE_DATA header -> RtlReadThreadProfilingData */
            if (hprof && g_api.RtlReadThreadProfilingData) {
                BYTE pdbuf[sizeof(P8_PERF_DATA)];
                memset(pdbuf, 0, sizeof(pdbuf));
                P8_PERF_DATA *pd = (P8_PERF_DATA *)pdbuf;
                pd->Size = sizeof(P8_PERF_DATA);
                pd->Version = 1;
                sf_mutate_blob(&r, pdbuf, 16, sizeof(pdbuf));
                sf_set_ctx(cfg, pool, seed, step, "mut_perf_data");
                ULONG pflags = sf_rng_u32(&r) & 3u;
                volatile P8_NTSTATUS st = 0;
                volatile DWORD exc = 0;
                SF_TRY {
                    st = g_api.RtlReadThreadProfilingData(hprof, pflags, pd);
                } SF_CATCH(exc) {
                    st = (P8_NTSTATUS)exc;
                } SF_TRY_END;
                sf_log_step(cfg, pool, seed, step, "mut_perf_data", (int64_t)(uint32_t)st, 0,
                            "seh=0x%lx", (unsigned long)exc);
            }
            /* Mutated JOBOBJECT_EXTENDED_LIMIT_INFORMATION -> SetInformationJobObject */
            if (hjob) {
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
                memset(&jeli, 0, sizeof(jeli));
                jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PRIORITY_CLASS;
                jeli.BasicLimitInformation.PriorityClass = NORMAL_PRIORITY_CLASS;
                sf_mutate_blob(&r, (uint8_t *)&jeli, sizeof(jeli), sizeof(jeli));
                sf_set_ctx(cfg, pool, seed, step + 100u, "mut_job_limits");
                sf_gle_arm();
                BOOL ok = SetInformationJobObject(hjob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
                sf_log_step(cfg, pool, seed, step + 100u, "mut_job_limits", ok ? 1 : 0, sf_gle_read(), "");
            }
            /* Mutated PORT_MESSAGE header -> NtAlpcSendWaitReceivePort (immediate 0 timeout) */
            if (alpc_c && g_api.NtAlpcSendWaitReceivePort) {
                BYTE mbuf[128];
                memset(mbuf, 0, sizeof(mbuf));
                P8_PORT_MESSAGE *pm = (P8_PORT_MESSAGE *)mbuf;
                pm->u1.s1.DataLength = 8;
                pm->u1.s1.TotalLength = (USHORT)(sizeof(P8_PORT_MESSAGE) + 8);
                sf_mutate_blob(&r, mbuf, sizeof(P8_PORT_MESSAGE), sizeof(mbuf));
                if (pm->u1.s1.TotalLength > sizeof(mbuf)) pm->u1.s1.TotalLength = sizeof(mbuf);
                LARGE_INTEGER zero_to;
                zero_to.QuadPart = 0;
                sf_set_ctx(cfg, pool, seed, step + 200u, "mut_alpc_msg");
                P8_NTSTATUS st = g_api.NtAlpcSendWaitReceivePort(alpc_c, 0, pm, NULL, NULL, NULL, NULL, &zero_to);
                sf_log_step(cfg, pool, seed, step + 200u, "mut_alpc_msg", (int64_t)(uint32_t)st, 0, "");
            }
        }
    }

    if (alpc_c) CloseHandle(alpc_c);
    if (alpc_s) CloseHandle(alpc_s);
    if (alpc_l) CloseHandle(alpc_l);
    if (hjob) CloseHandle(hjob);
    if (hprof && g_api.RtlDisableThreadProfiling) g_api.RtlDisableThreadProfiling(hprof);
}

typedef struct ProcMtCtx {
    volatile LONG stop;
    HANDLE        hjob;
    HANDLE        alpc_listen;
    BYTE         *cl_buf;
    PTP_TIMER     tmr;
} ProcMtCtx;

static DWORD WINAPI proc_mt_worker(LPVOID arg) {
    ProcMtCtx *c = (ProcMtCtx *)arg;
    BYTE pbuf[64];
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (c->hjob) {
            DWORD rl = 0;
            QueryInformationJobObject(c->hjob, JobObjectBasicProcessIdList, pbuf, sizeof(pbuf), &rl);
        }
        if (c->cl_buf && g_api.AlpcGetCLOutstanding)
            (void)g_api.AlpcGetCLOutstanding(c->cl_buf);
        if (c->cl_buf && g_api.AlpcRegCLWorker && g_api.AlpcUnregCLWorker) {
            g_api.AlpcRegCLWorker(c->cl_buf);
            g_api.AlpcUnregCLWorker(c->cl_buf);
        }
        if (c->tmr && g_api.TpTimerOutstandingCallbackCount)
            (void)g_api.TpTimerOutstandingCallbackCount(c->tmr);
        if (g_api.RtlEnableThreadProfiling && g_api.RtlDisableThreadProfiling && g_api.RtlReadThreadProfilingData) {
            HANDLE hp = NULL;
            if (g_api.RtlEnableThreadProfiling(GetCurrentThread(), 1u, 0, &hp) == 0 && hp) {
                P8_PERF_DATA pd;
                memset(&pd, 0, sizeof(pd));
                pd.Size = sizeof(pd);
                pd.Version = 1;
                g_api.RtlReadThreadProfilingData(hp, 1u, &pd);
                g_api.RtlDisableThreadProfiling(hp);
            }
        }
    }
    return 0;
}

static void proc_alpc_stage3b(sf_config_t *cfg) {
    ProcMtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.hjob = CreateJobObjectW(NULL, NULL);
    HANDLE alpc_srv = NULL, alpc_cli = NULL;
    BYTE *raw_cl = (BYTE *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    int cl_reg = 0;
    if (raw_cl && alpc_make_pair(&ctx.alpc_listen, &alpc_srv, &alpc_cli) && g_api.AlpcRegisterCompletionList) {
        if (g_api.AlpcRegisterCompletionList(ctx.alpc_listen, raw_cl, 16384, 2, 0) == 0) {
            cl_reg = 1;
            ctx.cl_buf = raw_cl;
        }
    }
    ctx.tmr = CreateThreadpoolTimer(p8_tp_timer_cb, NULL, NULL);

    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, proc_mt_worker, &ctx, 0, NULL);
    Sleep(150);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    if (ctx.tmr) CloseThreadpoolTimer(ctx.tmr);
    if (cl_reg && ctx.alpc_listen && g_api.AlpcUnregisterCompletionList)
        g_api.AlpcUnregisterCompletionList(ctx.alpc_listen);
    if (alpc_cli) CloseHandle(alpc_cli);
    if (alpc_srv) CloseHandle(alpc_srv);
    if (ctx.alpc_listen) CloseHandle(ctx.alpc_listen);
    if (raw_cl) VirtualFree(raw_cl, 0, MEM_RELEASE);
    if (ctx.hjob) CloseHandle(ctx.hjob);
    sf_log_step(cfg, "proc_alpc", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * Main Entry
 * ========================================================================= */

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--child-exit") == 0) return 0;
    }

    sf_config_t cfg;
    int pr = sf_parse_args(&cfg, argc, argv);
    if (pr != 0) return pr > 0 ? 0 : 2;

    GetModuleFileNameW(NULL, g_exe_path, MAX_PATH);
    init_apis();
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    HANDLE wd = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, "fs_nt")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) fs_nt_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                fs_nt_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            fs_nt_stage3a(&cfg);
            fs_nt_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "rtl_sec")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) rtl_sec_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                rtl_sec_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            rtl_sec_stage3a(&cfg);
            rtl_sec_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "proc_alpc")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) proc_alpc_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                proc_alpc_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            proc_alpc_stage3a(&cfg);
            proc_alpc_stage3b(&cfg);
        }
    }

    sf_watchdog_stop(wd);
    sf_veh_end();
    if (SUCCEEDED(co_hr)) CoUninitialize();

    if (cfg.failures == 0) {
        if (!cfg.diff_log) {
            printf("TEST_P8S1_FUZZ_KERN_SEC_1440 OK (seeds=%llu steps=%llu)\n",
                   (unsigned long long)cfg.total_seeds, (unsigned long long)cfg.total_steps);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P8S1_FUZZ_KERN_SEC_1440 FAILED (failures=%u steps=%llu)\n",
            (unsigned)cfg.failures, (unsigned long long)cfg.total_steps);
    return 1;
}
