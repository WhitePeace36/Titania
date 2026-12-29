/*
 * Topic 529: ntdll.dll Wave 2 (65 non-syscall exports across Loader/Resource/SxS,
 * Debug/EH/Verifier/StackTrace/TraceDB, and Rtl Process/Thread/Heap/Lock/Timer/SecureMem).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS                   ((NTSTATUS)0x00000000)
#endif
#define STATUS_UNSUCCESSFUL              ((NTSTATUS)0xC0000001)
#define STATUS_INFO_LENGTH_MISMATCH      ((NTSTATUS)0xC0000004)
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION          ((NTSTATUS)0xC0000005)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE            ((NTSTATUS)0xC0000008)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER         ((NTSTATUS)0xC000000D)
#endif
#define STATUS_BUFFER_TOO_SMALL          ((NTSTATUS)0xC0000023)
#define STATUS_OBJECT_TYPE_MISMATCH      ((NTSTATUS)0xC0000024)
#define STATUS_PRIVILEGE_NOT_HELD        ((NTSTATUS)0xC0000061)
#define STATUS_INVALID_IMAGE_FORMAT      ((NTSTATUS)0xC000007B)
#define STATUS_RESOURCE_DATA_NOT_FOUND   ((NTSTATUS)0xC0000089)
#define STATUS_NOT_SUPPORTED             ((NTSTATUS)0xC00000BB)
#define STATUS_INVALID_PARAMETER_1       ((NTSTATUS)0xC00000EF)
#define STATUS_IMAGE_CHECKSUM_MISMATCH   ((NTSTATUS)0xC0000221)
#define STATUS_RESOURCE_NOT_OWNED        ((NTSTATUS)0xC0000264)
#define STATUS_MUI_FILE_NOT_FOUND        ((NTSTATUS)0xC00B0001)
#define STATUS_SXS_KEY_NOT_FOUND         ((NTSTATUS)0xC0150008)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;

typedef struct {
    void (WINAPI *ImportCallbackRoutine)(void *, const char *);
    void *ImportCallbackParameter;
} LDR_IMPORT_CALLBACK_INFO_T;

typedef struct {
    HANDLE SectionHandle;
    DWORD DesiredAccess;
    void *ObjA;
    ULONG SectionPageProtection;
    ULONG AllocationAttributes;
} LDR_SECTION_INFO_T;

typedef struct {
    ULONG Size;
    ULONG Flags;
    LDR_IMPORT_CALLBACK_INFO_T CallbackInfo;
    LDR_SECTION_INFO_T SectionInfo;
    USHORT ImageCharacteristics;
} LDR_VERIFY_IMAGE_INFO_T;

typedef struct {
    union {
        ULONG_PTR NameOrId;
        void *Name;
        struct { USHORT Id; USHORT NameIsPresent; };
    } Path[3];
    void *Data;
    ULONG Size;
    ULONG Reserved;
} LDR_ENUM_RESOURCE_ENTRY_T;

typedef struct {
    BYTE *Buffer;
    BYTE *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    void *ReservedForIMalloc;
} RTL_BUFFER_T;

typedef struct {
    RTL_BUFFER_T HeadersBuffer;
    HANDLE ProcessHandle;
    ULONGLONG DllHandle;
    ULONG Flags;
} LDR_OUT_OF_PROCESS_IMAGE_T;

typedef struct {
    ULONG_PTR Address;
    ULONG_PTR Data;
} RTL_STACK_CONTEXT_ENTRY_T;

typedef struct {
    ULONG NumberOfFrames;
    RTL_STACK_CONTEXT_ENTRY_T Entry[16];
} RTL_STACK_CONTEXT_T;

typedef struct _RTL_TRACE_BLOCK_T {
    ULONG Magic;
    ULONG Count;
    ULONG Size;
    ULONG UserCount;
    ULONG UserSize;
    void *UserContext;
    struct _RTL_TRACE_BLOCK_T *Next;
    void **Trace;
} RTL_TRACE_BLOCK_T;

typedef struct {
    void *Database;
    ULONG_PTR Index;
    RTL_TRACE_BLOCK_T *Block;
} RTL_TRACE_ENUMERATE_T;

typedef struct {
    HANDLE    SectionHandleClient;
    void     *ViewBaseClient;
    void     *ViewBaseTarget;
    ULONG_PTR ViewBaseDelta;
    HANDLE    EventPairClient;
    HANDLE    EventPairTarget;
    HANDLE    TargetProcessId;
    HANDLE    TargetThreadHandle;
    ULONG     Flags;
    SIZE_T    OffsetFree;
    SIZE_T    CommitSize;
    SIZE_T    ViewSize;
    void     *Modules;
    void     *BackTraces;
    void     *Heaps;
    void     *Locks;
    void     *SpecificHeap;
    HANDLE    TargetProcessHandle;
    void     *VerifierOptions;
    void     *ProcessHeap;
    HANDLE    CriticalSectionHandle;
    HANDLE    CriticalSectionOwnerThread;
    void     *Reserved[4];
} RTL_DEBUG_INFO_T;

typedef struct {
    void  *SymbolicBackTrace;
    ULONG  TraceCount;
    USHORT Index;
    USHORT Depth;
    void  *BackTrace[32];
} RTL_PROCESS_BACKTRACE_INFO_T;

typedef struct {
    ULONG CommittedMemory;
    ULONG ReservedMemory;
    ULONG NumberOfBackTraceLookups;
    ULONG NumberOfBackTraces;
    RTL_PROCESS_BACKTRACE_INFO_T BackTraces[1];
} RTL_PROCESS_BACKTRACES_T;

typedef struct _RTL_HEAP_USAGE_ENTRY_T {
    struct _RTL_HEAP_USAGE_ENTRY_T *Next;
    void *Address;
    SIZE_T Size;
    USHORT AllocatorBackTraceIndex;
    USHORT TagIndex;
} RTL_HEAP_USAGE_ENTRY_T;

typedef struct {
    ULONG Length;
    SIZE_T BytesAllocated;
    SIZE_T BytesCommitted;
    SIZE_T BytesReserved;
    SIZE_T BytesReservedMaximum;
    RTL_HEAP_USAGE_ENTRY_T *Entries;
    RTL_HEAP_USAGE_ENTRY_T *AddedEntries;
    RTL_HEAP_USAGE_ENTRY_T *RemovedEntries;
    ULONG_PTR Reserved[8];
} RTL_HEAP_USAGE_T;

typedef struct {
    ULONG NumberOfAllocations;
    ULONG NumberOfFrees;
    SIZE_T BytesAllocated;
} RTL_HEAP_TAG_INFO_T;

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static HMODULE g_ntdll;
#define RESOLVE(ret, cc, name, args) \
    typedef ret (cc *name##_fn) args; \
    static name##_fn p_##name;

/* Group 1 */
RESOLVE(NTSTATUS, WINAPI, LdrVerifyImageMatchesChecksum, (HANDLE, void (WINAPI *)(void *, const char *), void *, USHORT *))
RESOLVE(NTSTATUS, WINAPI, LdrVerifyImageMatchesChecksumEx, (HANDLE, LDR_VERIFY_IMAGE_INFO_T *))
RESOLVE(NTSTATUS, WINAPI, LdrFindResourceEx_U, (ULONG, HMODULE, const ULONG_PTR *, ULONG, void **))
RESOLVE(NTSTATUS, WINAPI, LdrEnumResources, (HMODULE, const ULONG_PTR *, ULONG, ULONG *, LDR_ENUM_RESOURCE_ENTRY_T *))
RESOLVE(NTSTATUS, WINAPI, LdrAccessOutOfProcessResource, (ULONG, LDR_OUT_OF_PROCESS_IMAGE_T *, const IMAGE_RESOURCE_DATA_ENTRY *, ULONGLONG *, ULONG *))
RESOLVE(NTSTATUS, WINAPI, LdrCreateOutOfProcessImage, (ULONG, HANDLE, ULONGLONG, LDR_OUT_OF_PROCESS_IMAGE_T *))
RESOLVE(void,     WINAPI, LdrDestroyOutOfProcessImage, (LDR_OUT_OF_PROCESS_IMAGE_T *))
RESOLVE(NTSTATUS, WINAPI, LdrFindCreateProcessManifest, (ULONG, LDR_OUT_OF_PROCESS_IMAGE_T *, const ULONG_PTR *, ULONG, IMAGE_RESOURCE_DATA_ENTRY *))
RESOLVE(BOOLEAN,  WINAPI, LdrFlushAlternateResourceModules, (void))
RESOLVE(NTSTATUS, WINAPI, LdrLoadAlternateResourceModule, (HMODULE, void **, SIZE_T *, ULONG))
RESOLVE(NTSTATUS, WINAPI, LdrLoadAlternateResourceModuleEx, (HMODULE, USHORT, void **, SIZE_T *, ULONG))
RESOLVE(BOOLEAN,  WINAPI, LdrUnloadAlternateResourceModule, (HMODULE))
RESOLVE(BOOLEAN,  WINAPI, LdrUnloadAlternateResourceModuleEx, (HMODULE, ULONG))
RESOLVE(NTSTATUS, WINAPI, LdrHotPatchRoutine, (void *))
RESOLVE(BOOLEAN,  WINAPI, LdrInitShimEngineDynamic, (void *, ULONG))
RESOLVE(NTSTATUS, WINAPI, LdrSetAppCompatDllRedirectionCallback, (ULONG, void *, void *))
RESOLVE(void,     WINAPI, LdrSetDllManifestProber, (void *, void *, void *))
RESOLVE(BOOLEAN,  WINAPI, RtlIsThreadWithinLoaderCallout, (void))
RESOLVE(NTSTATUS, WINAPI, RtlComputeImportTableHash, (HANDLE, char *, ULONG))
RESOLVE(NTSTATUS, WINAPI, RtlComputePrivatizedDllName_U, (const USTR *, USTR *, USTR *))
RESOLVE(NTSTATUS, WINAPI, RtlDosApplyFileIsolationRedirection_Ustr, (ULONG, const USTR *, const USTR *, USTR *, USTR *, USTR **, ULONG *, SIZE_T *, SIZE_T *))

/* Group 2 */
RESOLVE(NTSTATUS, WINAPI, DbgQueryDebugFilterState, (ULONG, ULONG))
RESOLVE(NTSTATUS, WINAPI, DbgSetDebugFilterState, (ULONG, ULONG, BOOLEAN))
RESOLVE(ULONG,    __cdecl, DbgPrintReturnControlC, (const char *, ...))
RESOLVE(LONG,     WINAPI, RtlUnhandledExceptionFilter, (EXCEPTION_POINTERS *))
RESOLVE(LONG,     WINAPI, RtlUnhandledExceptionFilter2, (EXCEPTION_POINTERS *, ULONG))
RESOLVE(ULONG,    WINAPI, RtlCaptureStackContext, (ULONG_PTR *, void *, RTL_STACK_CONTEXT_T *))
RESOLVE(void,     WINAPI, RtlAssert2, (void *, void *, ULONG, const char *, ULONG))
RESOLVE(void,     WINAPI, RtlApplicationVerifierStop, (ULONG_PTR, const char *, ULONG_PTR, const char *, ULONG_PTR, const char *, ULONG_PTR, const char *, ULONG_PTR, const char *))
RESOLVE(BOOLEAN,  WINAPI, RtlDebugPrintTimes, (void))
RESOLVE(NTSTATUS, WINAPI, RtlInitializeStackTraceDataBase, (void *, SIZE_T, SIZE_T))
RESOLVE(USHORT,   WINAPI, RtlLogStackBackTrace, (void))
RESOLVE(NTSTATUS, WINAPI, RtlQueryProcessBackTraceInformation, (RTL_DEBUG_INFO_T *))
RESOLVE(void *,   WINAPI, RtlTraceDatabaseCreate, (ULONG, SIZE_T, ULONG, ULONG, ULONG (WINAPI *)(ULONG, void **)))
RESOLVE(BOOLEAN,  WINAPI, RtlTraceDatabaseDestroy, (void *))
RESOLVE(BOOLEAN,  WINAPI, RtlTraceDatabaseAdd, (void *, ULONG, void **, RTL_TRACE_BLOCK_T **))
RESOLVE(BOOLEAN,  WINAPI, RtlTraceDatabaseFind, (void *, ULONG, void **, RTL_TRACE_BLOCK_T **))
RESOLVE(BOOLEAN,  WINAPI, RtlTraceDatabaseEnumerate, (void *, RTL_TRACE_ENUMERATE_T *, RTL_TRACE_BLOCK_T **))
RESOLVE(BOOLEAN,  WINAPI, RtlTraceDatabaseLock, (void *))
RESOLVE(BOOLEAN,  WINAPI, RtlTraceDatabaseUnlock, (void *))
RESOLVE(BOOLEAN,  WINAPI, RtlTraceDatabaseValidate, (void *))

/* Group 3 */
RESOLVE(NTSTATUS, WINAPI, RtlSetProcessIsCritical, (BOOLEAN, BOOLEAN *, BOOLEAN))
RESOLVE(NTSTATUS, WINAPI, RtlSetThreadIsCritical, (BOOLEAN, BOOLEAN *, BOOLEAN))
RESOLVE(NTSTATUS, WINAPI, RtlSetThreadPoolStartFunc, (void *, void *))
RESOLVE(NTSTATUS, WINAPI, RtlCheckProcessParameters, (void *, const WCHAR *, ULONG *, ULONG))
RESOLVE(NTSTATUS, WINAPI, RtlInitializeContext, (HANDLE, CONTEXT *, void *, void *, void *))
RESOLVE(NTSTATUS, WINAPI, RtlRemoteCall, (HANDLE, HANDLE, void *, ULONG, ULONG_PTR *, BOOLEAN, BOOLEAN))
RESOLVE(NTSTATUS, WINAPI, RtlQueueApcWow64Thread, (HANDLE, void *, void *, void *, void *))
RESOLVE(NTSTATUS, WINAPI, RtlEnumProcessHeaps, (NTSTATUS (WINAPI *)(HANDLE, void *), void *))
RESOLVE(BOOLEAN,  WINAPI, RtlValidateProcessHeaps, (void))
RESOLVE(NTSTATUS, WINAPI, RtlExtendHeap, (HANDLE, ULONG, void *, SIZE_T))
RESOLVE(void,     WINAPI, RtlProtectHeap, (HANDLE, BOOLEAN))
RESOLVE(BOOLEAN,  WINAPI, RtlZeroHeap, (HANDLE, ULONG))
RESOLVE(NTSTATUS, WINAPI, RtlUsageHeap, (HANDLE, ULONG, RTL_HEAP_USAGE_T *))
RESOLVE(ULONG,    WINAPI, RtlCreateTagHeap, (HANDLE, ULONG, const WCHAR *, const WCHAR *))
RESOLVE(WCHAR *,  WINAPI, RtlQueryTagHeap, (HANDLE, ULONG, USHORT, BOOLEAN, RTL_HEAP_TAG_INFO_T *))
RESOLVE(NTSTATUS, WINAPI, RtlQueryProcessLockInformation, (RTL_DEBUG_INFO_T *))
RESOLVE(void,     WINAPI, RtlCheckForOrphanedCriticalSections, (HANDLE))
RESOLVE(void,     WINAPI, RtlEnableEarlyCriticalSectionEventCreation, (void))
RESOLVE(void,     WINAPI, RtlpNotOwnerCriticalSection, (void *))
RESOLVE(NTSTATUS, WINAPI, RtlCancelTimer, (HANDLE, HANDLE))
RESOLVE(NTSTATUS, WINAPI, RtlSetTimer, (HANDLE, HANDLE *, WAITORTIMERCALLBACK, void *, DWORD, DWORD, ULONG))
RESOLVE(NTSTATUS, WINAPI, RtlDeleteTimerQueue, (HANDLE))
RESOLVE(NTSTATUS, WINAPI, RtlRegisterSecureMemoryCacheCallback, (NTSTATUS (WINAPI *)(void *, SIZE_T)))
RESOLVE(BOOLEAN,  WINAPI, RtlFlushSecureMemoryCache, (void *, SIZE_T))

/* Existing helpers */
RESOLVE(NTSTATUS, WINAPI, LdrLockLoaderLock, (ULONG, ULONG *, ULONG_PTR *))
RESOLVE(NTSTATUS, WINAPI, LdrUnlockLoaderLock, (ULONG, ULONG_PTR))
RESOLVE(RTL_DEBUG_INFO_T *, WINAPI, RtlCreateQueryDebugBuffer, (ULONG, BOOLEAN))
RESOLVE(NTSTATUS, WINAPI, RtlDestroyQueryDebugBuffer, (RTL_DEBUG_INFO_T *))
RESOLVE(NTSTATUS, WINAPI, RtlCreateTimerQueue, (HANDLE *))
RESOLVE(void *,   WINAPI, RtlGetCurrentPeb, (void))

#define LOAD(name) do { \
    p_##name = (name##_fn)(void *)GetProcAddress(g_ntdll, #name); \
    CHECK(p_##name != NULL, "GetProcAddress(%s) failed", #name); \
} while (0)

static void resolve_all(void)
{
    g_ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(g_ntdll != NULL, "GetModuleHandle(ntdll)");
    /* Group 1 (21) */
    LOAD(LdrVerifyImageMatchesChecksum); LOAD(LdrVerifyImageMatchesChecksumEx);
    LOAD(LdrFindResourceEx_U); LOAD(LdrEnumResources);
    LOAD(LdrAccessOutOfProcessResource); LOAD(LdrCreateOutOfProcessImage);
    LOAD(LdrDestroyOutOfProcessImage); LOAD(LdrFindCreateProcessManifest);
    LOAD(LdrFlushAlternateResourceModules); LOAD(LdrLoadAlternateResourceModule);
    LOAD(LdrLoadAlternateResourceModuleEx); LOAD(LdrUnloadAlternateResourceModule);
    LOAD(LdrUnloadAlternateResourceModuleEx);
    LOAD(LdrHotPatchRoutine); LOAD(LdrInitShimEngineDynamic);
    LOAD(LdrSetAppCompatDllRedirectionCallback); LOAD(LdrSetDllManifestProber);
    LOAD(RtlIsThreadWithinLoaderCallout); LOAD(RtlComputeImportTableHash);
    LOAD(RtlComputePrivatizedDllName_U); LOAD(RtlDosApplyFileIsolationRedirection_Ustr);
    /* Group 2 (20) */
    LOAD(DbgQueryDebugFilterState); LOAD(DbgSetDebugFilterState); LOAD(DbgPrintReturnControlC);
    LOAD(RtlUnhandledExceptionFilter); LOAD(RtlUnhandledExceptionFilter2);
    LOAD(RtlCaptureStackContext); LOAD(RtlAssert2); LOAD(RtlApplicationVerifierStop);
    LOAD(RtlDebugPrintTimes);
    LOAD(RtlInitializeStackTraceDataBase); LOAD(RtlLogStackBackTrace);
    LOAD(RtlQueryProcessBackTraceInformation);
    LOAD(RtlTraceDatabaseCreate); LOAD(RtlTraceDatabaseDestroy);
    LOAD(RtlTraceDatabaseAdd); LOAD(RtlTraceDatabaseFind);
    LOAD(RtlTraceDatabaseEnumerate); LOAD(RtlTraceDatabaseLock);
    LOAD(RtlTraceDatabaseUnlock); LOAD(RtlTraceDatabaseValidate);
    /* Group 3 (24) */
    LOAD(RtlSetProcessIsCritical); LOAD(RtlSetThreadIsCritical);
    LOAD(RtlSetThreadPoolStartFunc); LOAD(RtlCheckProcessParameters);
    LOAD(RtlInitializeContext); LOAD(RtlRemoteCall); LOAD(RtlQueueApcWow64Thread);
    LOAD(RtlEnumProcessHeaps); LOAD(RtlValidateProcessHeaps);
    LOAD(RtlExtendHeap); LOAD(RtlProtectHeap); LOAD(RtlZeroHeap);
    LOAD(RtlUsageHeap); LOAD(RtlCreateTagHeap); LOAD(RtlQueryTagHeap);
    LOAD(RtlQueryProcessLockInformation); LOAD(RtlCheckForOrphanedCriticalSections);
    LOAD(RtlEnableEarlyCriticalSectionEventCreation); LOAD(RtlpNotOwnerCriticalSection);
    LOAD(RtlCancelTimer); LOAD(RtlSetTimer); LOAD(RtlDeleteTimerQueue);
    LOAD(RtlRegisterSecureMemoryCacheCallback); LOAD(RtlFlushSecureMemoryCache);
    /* Helpers */
    LOAD(LdrLockLoaderLock); LOAD(LdrUnlockLoaderLock);
    LOAD(RtlCreateQueryDebugBuffer); LOAD(RtlDestroyQueryDebugBuffer);
    LOAD(RtlCreateTimerQueue); LOAD(RtlGetCurrentPeb);
}

/* ---- Build a minimal synthetic PE32/PE32+ image with .rsrc and .idata ---- */
static uint32_t calc_pe_sum(const uint8_t *buf, size_t len, size_t csum_off)
{
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        if (i == csum_off || i == csum_off + 2) continue;
        sum += (uint32_t)buf[i] | ((uint32_t)buf[i + 1] << 8);
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    if (len & 1u) {
        sum += buf[len - 1];
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (sum & 0xFFFFu) + (uint32_t)len;
}

static const char kManifestPayload[] = "<assembly manifestVersion=\"1.0\"/>";
static const char kCustomResPayload[] = "WAVE2_RES_DATA";

static uint8_t *build_test_pe(size_t *out_len)
{
    /* 0x3000 byte image: 0x000..0xFFF headers, 0x1000..0x1FFF .idata, 0x2000..0x2FFF .rsrc
     * File layout == virtual layout (SectionAlignment == FileAlignment == 0x1000) so it works
     * both on disk (LdrVerifyImageMatchesChecksum/RtlComputeImportTableHash) and in memory (.rsrc)! */
    size_t sz = 0x3000;
    uint8_t *img = (uint8_t *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(img != NULL, "VirtualAlloc test PE");
    memset(img, 0, sz);

    /* DOS header */
    img[0] = 'M'; img[1] = 'Z';
    *(uint32_t *)(img + 0x3C) = 0x80;

    /* NT headers at 0x80 */
    uint8_t *nt = img + 0x80;
    memcpy(nt, "PE\0\0", 4);
    *(uint16_t *)(nt + 4) = 0x8664; /* Machine */
    *(uint16_t *)(nt + 6) = 2;      /* NumberOfSections */
    *(uint16_t *)(nt + 20) = 0xF0;  /* SizeOfOptionalHeader (PE32+) */
    *(uint16_t *)(nt + 22) = 0x2022;/* Characteristics: EXECUTABLE | LARGE_ADDRESS | DLL */

    uint8_t *opt = nt + 24;
    *(uint16_t *)(opt + 0) = 0x020B;  /* PE32+ */
    *(uint32_t *)(opt + 32) = 0x1000; /* SectionAlignment */
    *(uint32_t *)(opt + 36) = 0x1000; /* FileAlignment */
    *(uint32_t *)(opt + 56) = (uint32_t)sz; /* SizeOfImage */
    *(uint32_t *)(opt + 60) = 0x1000; /* SizeOfHeaders */
    *(uint32_t *)(opt + 108) = 16;    /* NumberOfRvaAndSizes */
    /* DataDirectory[1] = Import */
    *(uint32_t *)(opt + 112 + 8)  = 0x1000;
    *(uint32_t *)(opt + 112 + 12) = 0x200;
    /* DataDirectory[2] = Resource */
    *(uint32_t *)(opt + 112 + 16) = 0x2000;
    *(uint32_t *)(opt + 112 + 20) = 0x1000;

    /* Section headers */
    uint8_t *sec = opt + 0xF0;
    memcpy(sec, ".idata\0\0", 8);
    *(uint32_t *)(sec + 8) = 0x1000; *(uint32_t *)(sec + 12) = 0x1000;
    *(uint32_t *)(sec + 16) = 0x1000; *(uint32_t *)(sec + 20) = 0x1000;
    sec += 40;
    memcpy(sec, ".rsrc\0\0\0", 8);
    *(uint32_t *)(sec + 8) = 0x1000; *(uint32_t *)(sec + 12) = 0x2000;
    *(uint32_t *)(sec + 16) = 0x1000; *(uint32_t *)(sec + 20) = 0x2000;

    /* .idata at 0x1000: 1 descriptor importing "kernel32.dll" -> "ExitProcess" */
    uint8_t *id = img + 0x1000;
    *(uint32_t *)(id + 0)  = 0x1040; /* OriginalFirstThunk */
    *(uint32_t *)(id + 12) = 0x1080; /* Name RVA */
    *(uint32_t *)(id + 16) = 0x1040; /* FirstThunk */
    *(uint64_t *)(id + 0x40) = 0x10A0; /* ImportByName RVA */
    strcpy((char *)(id + 0x80), "KERNEL32.dll");
    *(uint16_t *)(id + 0xA0) = 0;
    strcpy((char *)(id + 0xA2), "ExitProcess");

    /* .rsrc at 0x2000:
     * Root dir (off 0x000): 2 ID entries:
     *   - Type=10 (RT_RCDATA) -> Name dir at 0x040
     *   - Type=24 (RT_MANIFEST) -> Name dir at 0x080
     * Name dir for RT_RCDATA (off 0x040): 1 ID entry: Name=100 -> Lang dir at 0x0C0
     * Name dir for RT_MANIFEST (off 0x080): 1 ID entry: Name=1 -> Lang dir at 0x100
     * Lang dir 0x0C0: 1 ID entry: Lang=0x0409 -> DataEntry at 0x140
     * Lang dir 0x100: 1 ID entry: Lang=0x0409 -> DataEntry at 0x150
     * Payloads at 0x2200 (RVA 0x2200) and 0x2240 (RVA 0x2240)
     */
    uint8_t *rs = img + 0x2000;
    /* Root */
    *(uint16_t *)(rs + 0x000 + 14) = 2; /* NumberOfIdEntries */
    *(uint32_t *)(rs + 0x010) = 10; *(uint32_t *)(rs + 0x014) = 0x80000040u;
    *(uint32_t *)(rs + 0x018) = 24; *(uint32_t *)(rs + 0x01C) = 0x80000080u;
    /* Type 10 -> Name 100 */
    *(uint16_t *)(rs + 0x040 + 14) = 1;
    *(uint32_t *)(rs + 0x050) = 100; *(uint32_t *)(rs + 0x054) = 0x800000C0u;
    /* Type 24 -> Name 1 */
    *(uint16_t *)(rs + 0x080 + 14) = 1;
    *(uint32_t *)(rs + 0x090) = 1; *(uint32_t *)(rs + 0x094) = 0x80000100u;
    /* Lang for Type 10/Name 100 */
    *(uint16_t *)(rs + 0x0C0 + 14) = 1;
    *(uint32_t *)(rs + 0x0D0) = 0x0409; *(uint32_t *)(rs + 0x0D4) = 0x00000140u;
    /* Lang for Type 24/Name 1 */
    *(uint16_t *)(rs + 0x100 + 14) = 1;
    *(uint32_t *)(rs + 0x110) = 0x0409; *(uint32_t *)(rs + 0x114) = 0x00000150u;
    /* Data entries */
    *(uint32_t *)(rs + 0x140) = 0x2200; *(uint32_t *)(rs + 0x144) = (uint32_t)sizeof(kCustomResPayload) - 1;
    *(uint32_t *)(rs + 0x150) = 0x2240; *(uint32_t *)(rs + 0x154) = (uint32_t)sizeof(kManifestPayload) - 1;
    memcpy(rs + 0x200, kCustomResPayload, sizeof(kCustomResPayload) - 1);
    memcpy(rs + 0x240, kManifestPayload, sizeof(kManifestPayload) - 1);

    /* Fill PE checksum */
    size_t csum_off = 0x80 + 24 + 64;
    *(uint32_t *)(img + csum_off) = calc_pe_sum(img, sz, csum_off);

    *out_len = sz;
    return img;
}

static int g_imp_cb_hits = 0;
static char g_imp_cb_dll[64];
static void WINAPI test_import_cb(void *ctx, const char *dll_name)
{
    if (ctx == (void *)0x1234 && dll_name) {
        g_imp_cb_hits++;
        snprintf(g_imp_cb_dll, sizeof(g_imp_cb_dll), "%s", dll_name);
    }
}

static void test_group1(void)
{
    size_t pe_len = 0;
    uint8_t *pe = build_test_pe(&pe_len);

    /* Write PE to temp file for LdrVerifyImageMatchesChecksum / RtlComputeImportTableHash */
    char tmp_path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_path);
    char pe_file[MAX_PATH];
    snprintf(pe_file, sizeof(pe_file), "%s\\w2_test_%lu.dll", tmp_path, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(pe_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFile test PE");
    DWORD wr = 0;
    WriteFile(hf, pe, (DWORD)pe_len, &wr, NULL);
    CHECK(wr == pe_len, "WriteFile test PE");

    USHORT chars = 0;
    g_imp_cb_hits = 0;
    NTSTATUS st = p_LdrVerifyImageMatchesChecksum(hf, test_import_cb, (void *)0x1234, &chars);
    CHECK(st == STATUS_SUCCESS, "LdrVerifyImageMatchesChecksum expected 0 got 0x%lx", (unsigned long)st);
    CHECK(chars == 0x2022, "LdrVerifyImageMatchesChecksum chars=0x%x", chars);
    CHECK(g_imp_cb_hits == 1 && strcmp(g_imp_cb_dll, "KERNEL32.dll") == 0,
          "import cb hits=%d dll=%s", g_imp_cb_hits, g_imp_cb_dll);

    /* LdrVerifyImageMatchesChecksumEx */
    LDR_VERIFY_IMAGE_INFO_T vi = {};
    vi.Size = sizeof(vi);
    vi.CallbackInfo.ImportCallbackRoutine = test_import_cb;
    vi.CallbackInfo.ImportCallbackParameter = (void *)0x1234;
    g_imp_cb_hits = 0;
    st = p_LdrVerifyImageMatchesChecksumEx(hf, &vi);
    CHECK(st == STATUS_SUCCESS && vi.ImageCharacteristics == 0x2022 && g_imp_cb_hits == 1,
          "LdrVerifyImageMatchesChecksumEx st=0x%lx chars=0x%x hits=%d", (unsigned long)st, vi.ImageCharacteristics, g_imp_cb_hits);
    vi.Size = 4;
    CHECK(p_LdrVerifyImageMatchesChecksumEx(hf, &vi) == STATUS_INVALID_PARAMETER, "VerifyEx small Size");
    CHECK(p_LdrVerifyImageMatchesChecksumEx(hf, NULL) == STATUS_INVALID_PARAMETER, "VerifyEx NULL");

    /* Invalid handle / pseudo-handle / bad ptr */
    CHECK(p_LdrVerifyImageMatchesChecksum(INVALID_HANDLE_VALUE, NULL, NULL, NULL) == STATUS_OBJECT_TYPE_MISMATCH, "Verify pseudo -1");
    CHECK(p_LdrVerifyImageMatchesChecksum((HANDLE)0xDEADBEEF, NULL, NULL, NULL) == STATUS_INVALID_HANDLE, "Verify bad handle");
    CHECK(p_LdrVerifyImageMatchesChecksum(hf, NULL, NULL, (USHORT *)0x10) == STATUS_ACCESS_VIOLATION, "Verify bad out ptr");

    /* RtlComputeImportTableHash */
    char h1[16] = {}, h2[16] = {};
    st = p_RtlComputeImportTableHash(hf, h1, 1);
    CHECK(st == STATUS_SUCCESS, "RtlComputeImportTableHash st=0x%lx", (unsigned long)st);
    st = p_RtlComputeImportTableHash(hf, h2, 1);
    CHECK(st == STATUS_SUCCESS && memcmp(h1, h2, 16) == 0, "RtlComputeImportTableHash deterministic");
    int nonzero = 0; for (int i = 0; i < 16; i++) if (h1[i]) nonzero = 1;
    CHECK(nonzero, "RtlComputeImportTableHash non-zero");
    CHECK(p_RtlComputeImportTableHash(hf, h1, 2) == STATUS_INVALID_PARAMETER, "ImportHash bad rev");
    CHECK(p_RtlComputeImportTableHash(hf, NULL, 1) == STATUS_INVALID_PARAMETER, "ImportHash NULL");
    CHECK(p_RtlComputeImportTableHash(hf, (char *)0x10, 1) == STATUS_ACCESS_VIOLATION, "ImportHash bad ptr");

    /* Corrupt checksum -> STATUS_IMAGE_CHECKSUM_MISMATCH */
    SetFilePointer(hf, 0x80 + 24 + 64, NULL, FILE_BEGIN);
    uint32_t bad_sum = 0x12345678u;
    WriteFile(hf, &bad_sum, 4, &wr, NULL);
    st = p_LdrVerifyImageMatchesChecksum(hf, NULL, NULL, NULL);
    CHECK(st == STATUS_IMAGE_CHECKSUM_MISMATCH, "Verify corrupt checksum got 0x%lx", (unsigned long)st);

    CloseHandle(hf);
    DeleteFileA(pe_file);

    /* LdrFindResourceEx_U & LdrEnumResources on our in-memory PE */
    ULONG_PTR rpath[3] = { 10, 100, 0x0409 };
    void *res_entry = NULL;
    st = p_LdrFindResourceEx_U(0, (HMODULE)pe, rpath, 3, &res_entry);
    CHECK(st == STATUS_SUCCESS && res_entry != NULL, "LdrFindResourceEx_U st=0x%lx", (unsigned long)st);
    st = p_LdrFindResourceEx_U(4 /* exact lang */, (HMODULE)pe, rpath, 3, &res_entry);
    CHECK(st == STATUS_SUCCESS, "LdrFindResourceEx_U exact lang st=0x%lx", (unsigned long)st);
    rpath[2] = 0x040C; /* French -> fails exact */
    st = p_LdrFindResourceEx_U(4, (HMODULE)pe, rpath, 3, &res_entry);
    CHECK(st != STATUS_SUCCESS, "LdrFindResourceEx_U exact mismatch");
    CHECK(p_LdrFindResourceEx_U(0, (HMODULE)pe, rpath, 4, &res_entry) == STATUS_INVALID_PARAMETER, "LdrFindResourceEx_U level>3");
    CHECK(p_LdrFindResourceEx_U(0, (HMODULE)pe, rpath, 3, NULL) == STATUS_ACCESS_VIOLATION, "LdrFindResourceEx_U NULL out");

    ULONG rcount = 0;
    st = p_LdrEnumResources((HMODULE)pe, NULL, 0, &rcount, NULL);
    CHECK(st == STATUS_INFO_LENGTH_MISMATCH && rcount == 2, "LdrEnumResources count query st=0x%lx n=%lu", (unsigned long)st, (unsigned long)rcount);
    LDR_ENUM_RESOURCE_ENTRY_T ents[4] = {};
    rcount = 4;
    st = p_LdrEnumResources((HMODULE)pe, NULL, 0, &rcount, ents);
    CHECK(st == STATUS_SUCCESS && rcount == 2, "LdrEnumResources full st=0x%lx n=%lu", (unsigned long)st, (unsigned long)rcount);
    CHECK(ents[0].Path[0].NameOrId == 10 && ents[0].Path[1].NameOrId == 100 && ents[0].Size == sizeof(kCustomResPayload) - 1,
          "LdrEnumResources entry 0 mismatch");
    CHECK(ents[1].Path[0].NameOrId == 24 && ents[1].Path[1].NameOrId == 1 && ents[1].Size == sizeof(kManifestPayload) - 1,
          "LdrEnumResources entry 1 mismatch");
    /* Filtered by type 24 */
    ULONG_PTR fpath[1] = { 24 };
    rcount = 4;
    st = p_LdrEnumResources((HMODULE)pe, fpath, 1, &rcount, ents);
    CHECK(st == STATUS_SUCCESS && rcount == 1 && ents[0].Path[0].NameOrId == 24, "LdrEnumResources filtered");

    /* Out-of-process image + manifest + resource access */
    LDR_OUT_OF_PROCESS_IMAGE_T oop = {};
    st = p_LdrCreateOutOfProcessImage(0, GetCurrentProcess(), (ULONGLONG)(uintptr_t)pe, &oop);
    CHECK(st == STATUS_SUCCESS && oop.HeadersBuffer.Buffer != NULL, "LdrCreateOutOfProcessImage st=0x%lx", (unsigned long)st);
    IMAGE_RESOURCE_DATA_ENTRY mde = {};
    ULONG_PTR mpath[3] = { 24, 1, 0 };
    st = p_LdrFindCreateProcessManifest(0, &oop, mpath, 3, &mde);
    CHECK(st == STATUS_SUCCESS && mde.Size == sizeof(kManifestPayload) - 1, "LdrFindCreateProcessManifest st=0x%lx sz=%lu", (unsigned long)st, (unsigned long)mde.Size);
    ULONGLONG res_addr = 0;
    ULONG res_sz = 0;
    st = p_LdrAccessOutOfProcessResource(0, &oop, &mde, &res_addr, &res_sz);
    CHECK(st == STATUS_SUCCESS && res_sz == sizeof(kManifestPayload) - 1 &&
          memcmp((const void *)(uintptr_t)res_addr, kManifestPayload, res_sz) == 0,
          "LdrAccessOutOfProcessResource st=0x%lx", (unsigned long)st);
    p_LdrDestroyOutOfProcessImage(&oop);
    CHECK(oop.HeadersBuffer.Buffer == NULL, "LdrDestroyOutOfProcessImage zeroed");
    CHECK(p_LdrCreateOutOfProcessImage(0, GetCurrentProcess(), 0, &oop) == STATUS_INVALID_PARAMETER, "CreateOOP 0 handle");
#ifndef _WIN64
    CHECK(p_LdrCreateOutOfProcessImage(0, GetCurrentProcess(), 0x100000000ULL | (ULONGLONG)(uintptr_t)pe, &oop) == STATUS_INVALID_PARAMETER,
          "CreateOOP high32 rejected on i386");
#endif

    /* Alternate resource modules */
    void *alt_base = (void *)0x1;
    SIZE_T alt_sz = 99;
    st = p_LdrLoadAlternateResourceModule(GetModuleHandleA(NULL), &alt_base, &alt_sz, 0);
    CHECK(st == STATUS_MUI_FILE_NOT_FOUND && alt_base == NULL && alt_sz == 0, "LdrLoadAltRes missing st=0x%lx", (unsigned long)st);
    st = p_LdrLoadAlternateResourceModuleEx(GetModuleHandleA(NULL), 0x0409, &alt_base, &alt_sz, 0);
    CHECK(st == STATUS_MUI_FILE_NOT_FOUND, "LdrLoadAltResEx missing");
    CHECK(p_LdrLoadAlternateResourceModule(NULL, &alt_base, &alt_sz, 0) == STATUS_INVALID_PARAMETER, "LdrLoadAltRes NULL");
    CHECK(p_LdrUnloadAlternateResourceModule(GetModuleHandleA(NULL)) == FALSE, "LdrUnloadAltRes not loaded");
    CHECK(p_LdrUnloadAlternateResourceModuleEx(GetModuleHandleA(NULL), 0) == FALSE, "LdrUnloadAltResEx not loaded");
    CHECK(p_LdrFlushAlternateResourceModules() == TRUE, "LdrFlushAltRes");

    /* HotPatch / Shim / Callbacks / LoaderCallout */
    ULONG dummy_hp = 0;
    CHECK(p_LdrHotPatchRoutine(&dummy_hp) == STATUS_NOT_SUPPORTED, "LdrHotPatchRoutine");
    CHECK(p_LdrHotPatchRoutine(NULL) == STATUS_INVALID_PARAMETER, "LdrHotPatchRoutine NULL");
    CHECK(p_LdrHotPatchRoutine((void *)0x10) == STATUS_ACCESS_VIOLATION, "LdrHotPatchRoutine bad ptr");
    CHECK(p_LdrInitShimEngineDynamic(NULL, 0) == FALSE, "LdrInitShimEngineDynamic NULL");
    CHECK(p_LdrInitShimEngineDynamic(g_ntdll, 0) == TRUE, "LdrInitShimEngineDynamic ntdll");
    CHECK(p_LdrSetAppCompatDllRedirectionCallback(0, NULL, NULL) == STATUS_SUCCESS, "LdrSetAppCompat ok");
    CHECK(p_LdrSetAppCompatDllRedirectionCallback(1, NULL, NULL) == STATUS_INVALID_PARAMETER, "LdrSetAppCompat bad flags");
    p_LdrSetDllManifestProber(NULL, NULL, NULL);

    CHECK(p_RtlIsThreadWithinLoaderCallout() == FALSE, "RtlIsThreadWithinLoaderCallout outside lock");
    ULONG disp = 0; ULONG_PTR cookie = 0;
    if (p_LdrLockLoaderLock(0, &disp, &cookie) == STATUS_SUCCESS) {
        CHECK(p_RtlIsThreadWithinLoaderCallout() == FALSE, "RtlIsThreadWithinLoaderCallout inside lock outside callout");
        p_LdrUnlockLoaderLock(0, cookie);
    }
    CHECK(p_RtlIsThreadWithinLoaderCallout() == FALSE, "RtlIsThreadWithinLoaderCallout after unlock");

    /* RtlComputePrivatizedDllName_U & RtlDosApplyFileIsolationRedirection_Ustr */
    WCHAR dll_w[] = L"mytest.dll";
    USTR in_u = { (USHORT)(wcslen(dll_w) * 2), (USHORT)((wcslen(dll_w) + 1) * 2), dll_w };
    WCHAR real_buf[512], local_buf[512];
    USTR real_u = { 0, sizeof(real_buf), real_buf };
    USTR local_u = { 0, sizeof(local_buf), local_buf };
    st = p_RtlComputePrivatizedDllName_U(&in_u, &real_u, &local_u);
    CHECK(st == STATUS_SUCCESS && real_u.Length > 0 && local_u.Length > 0, "RtlComputePrivatizedDllName_U st=0x%lx", (unsigned long)st);
    CHECK(wcsstr(local_u.Buffer, L".Local\\mytest.dll") != NULL, "local_u missing .Local suffix");
    USTR tiny_u = { 0, 4, real_buf };
    CHECK(p_RtlComputePrivatizedDllName_U(&in_u, &tiny_u, &local_u) == STATUS_BUFFER_TOO_SMALL, "PrivatizedDllName too small");

    WCHAR sxs_w[] = L"no_such_sxs_dll_529.dll";
    USTR sxs_u = { (USHORT)(wcslen(sxs_w) * 2), (USHORT)((wcslen(sxs_w) + 1) * 2), sxs_w };
    USTR dyn_u = { 0, 0, NULL };
    USTR *new_u = NULL;
    st = p_RtlDosApplyFileIsolationRedirection_Ustr(0, &sxs_u, NULL, NULL, &dyn_u, &new_u, NULL, NULL, NULL);
    CHECK(st == STATUS_SXS_KEY_NOT_FOUND, "RtlDosApplyFileIsolationRedirection_Ustr expected SXS_KEY_NOT_FOUND got 0x%lx", (unsigned long)st);
    CHECK(p_RtlDosApplyFileIsolationRedirection_Ustr(0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == STATUS_INVALID_PARAMETER, "FileIsolation NULL");

    VirtualFree(pe, 0, MEM_RELEASE);
}

/* ---- Group 2 tests ---- */
static LONG WINAPI custom_top_filter(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static ULONG g_custom_hash_calls = 0;
static ULONG WINAPI custom_trace_hash(ULONG count, void **trace)
{
    InterlockedIncrement((LONG *)&g_custom_hash_calls);
    ULONG h = 0x55AA1234u;
    for (ULONG i = 0; i < count; i++) h ^= (ULONG)(uintptr_t)trace[i] * 31u;
    return h;
}

typedef struct {
    void *db;
    int tid_idx;
    int ok;
} TRACEDB_THR_CTX;

static DWORD WINAPI tracedb_worker(void *arg)
{
    TRACEDB_THR_CTX *c = (TRACEDB_THR_CTX *)arg;
    c->ok = 1;
    for (int i = 0; i < 64; i++) {
        void *frames[3] = {
            (void *)(uintptr_t)(0x10000 + c->tid_idx * 0x100 + i),
            (void *)(uintptr_t)(0x20000 + i),
            (void *)(uintptr_t)(0x30000 + c->tid_idx)
        };
        RTL_TRACE_BLOCK_T *b1 = NULL, *b2 = NULL;
        if (!p_RtlTraceDatabaseAdd(c->db, 3, frames, &b1) || !b1) { c->ok = 0; break; }
        if (!p_RtlTraceDatabaseFind(c->db, 3, frames, &b2) || b2 != b1) { c->ok = 0; break; }
    }
    return 0;
}

static USHORT __attribute__((noinline)) log_backtrace_helper(void)
{
    return p_RtlLogStackBackTrace();
}

static DWORD WINAPI non_owner_unlock_worker(void *arg)
{
    return p_RtlTraceDatabaseUnlock(arg) ? 1u : 0u;
}

static void test_group2(void)
{
    /* Debug filter state */
    NTSTATUS st = p_DbgSetDebugFilterState(10, 3, TRUE);
    CHECK(st == STATUS_SUCCESS, "DbgSetDebugFilterState TRUE st=0x%lx", (unsigned long)st);
    CHECK(p_DbgQueryDebugFilterState(10, 3) == 1, "DbgQueryDebugFilterState enabled");
    st = p_DbgSetDebugFilterState(10, 3, FALSE);
    CHECK(st == STATUS_SUCCESS, "DbgSetDebugFilterState FALSE");
    CHECK(p_DbgQueryDebugFilterState(10, 3) == 0, "DbgQueryDebugFilterState disabled");
    CHECK(p_DbgQueryDebugFilterState(9999, 0) == STATUS_INVALID_PARAMETER_1, "DbgQueryDebugFilterState invalid comp");
    CHECK(p_DbgSetDebugFilterState(9999, 0, TRUE) == STATUS_INVALID_PARAMETER_1, "DbgSetDebugFilterState invalid comp");

    /* DbgPrintReturnControlC */
    ULONG dr = p_DbgPrintReturnControlC("wave2 dbgprint %d %s\n", 529, "ok");
    CHECK(dr == 0, "DbgPrintReturnControlC returned 0x%lx", (unsigned long)dr);

    /* RtlUnhandledExceptionFilter / 2 */
    CHECK(p_RtlUnhandledExceptionFilter(NULL) == EXCEPTION_CONTINUE_SEARCH, "RtlUEF NULL");
    CHECK(p_RtlUnhandledExceptionFilter((EXCEPTION_POINTERS *)0x10) == EXCEPTION_CONTINUE_SEARCH, "RtlUEF bad ptr");
    LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(custom_top_filter);
    EXCEPTION_RECORD er = {}; er.ExceptionCode = 0xE0000529u;
    CONTEXT ctx = {};
    EXCEPTION_POINTERS ep = { &er, &ctx };
    CHECK(p_RtlUnhandledExceptionFilter(&ep) == EXCEPTION_CONTINUE_EXECUTION, "RtlUEF custom filter");
    CHECK(p_RtlUnhandledExceptionFilter2(&ep, 0) == EXCEPTION_CONTINUE_EXECUTION, "RtlUEF2 custom filter");
    SetUnhandledExceptionFilter(prev);

    /* RtlCaptureStackContext */
    RTL_STACK_CONTEXT_T sctx = {};
    sctx.NumberOfFrames = 16;
    ULONG_PTR cap_ip = 0;
    ULONG nframes = p_RtlCaptureStackContext(&cap_ip, NULL, &sctx);
    CHECK(nframes > 0 && sctx.NumberOfFrames == nframes && cap_ip != 0,
          "RtlCaptureStackContext n=%lu ip=%p", (unsigned long)nframes, (void *)cap_ip);
    CHECK(p_RtlCaptureStackContext(NULL, NULL, NULL) == 0, "RtlCaptureStackContext NULL");

    /* RtlAssert2, RtlApplicationVerifierStop, RtlDebugPrintTimes */
    p_RtlAssert2((void *)"1 == 1", (void *)__FILE__, __LINE__, "wave2 assert2 test", 0);
    p_RtlAssert2(NULL, NULL, 0, NULL, 0);
    p_RtlApplicationVerifierStop(0x529, "wave2 verifier test", 1, "p1", 2, "p2", 3, "p3", 4, "p4");
    CHECK(p_RtlDebugPrintTimes() == TRUE, "RtlDebugPrintTimes");

    /* StackTrace DB */
    st = p_RtlInitializeStackTraceDataBase(NULL, 65536, 262144);
    CHECK(st == STATUS_SUCCESS, "RtlInitializeStackTraceDataBase st=0x%lx", (unsigned long)st);
    CHECK(p_RtlInitializeStackTraceDataBase(NULL, 65536, 1024) == STATUS_INVALID_PARAMETER, "InitSTDB commit>reserve");
    USHORT idxs[2] = { 0, 0 };
    volatile int loop_n = 2;
    for (int i = 0; i < loop_n; i++) idxs[i] = log_backtrace_helper();
    USHORT idx_diff = log_backtrace_helper();
    CHECK(idxs[0] != 0 && idxs[0] == idxs[1] && idx_diff != 0 && idx_diff != idxs[0],
          "RtlLogStackBackTrace dedup idx0=%u idx1=%u diff=%u", idxs[0], idxs[1], idx_diff);

    RTL_DEBUG_INFO_T *dbg = p_RtlCreateQueryDebugBuffer(0, FALSE);
    CHECK(dbg != NULL, "RtlCreateQueryDebugBuffer");
    st = p_RtlQueryProcessBackTraceInformation(dbg);
    CHECK(st == STATUS_SUCCESS && dbg->BackTraces != NULL, "RtlQueryProcessBackTraceInformation st=0x%lx", (unsigned long)st);
    RTL_PROCESS_BACKTRACES_T *bts = (RTL_PROCESS_BACKTRACES_T *)dbg->BackTraces;
    CHECK(bts->NumberOfBackTraces >= 1 && bts->NumberOfBackTraceLookups >= 2,
          "BackTraces n=%lu lookups=%lu", (unsigned long)bts->NumberOfBackTraces, (unsigned long)bts->NumberOfBackTraceLookups);
    p_RtlDestroyQueryDebugBuffer(dbg);
    CHECK(p_RtlQueryProcessBackTraceInformation(NULL) == STATUS_INVALID_PARAMETER, "QueryBT NULL");

    /* TraceDatabase: default hash, custom hash, dedup, enum, lock/unlock, validate, max_size, MT */
    CHECK(p_RtlTraceDatabaseCreate(0, 0, 0, 0, NULL) == NULL, "TraceDB 0 buckets");
    void *db = p_RtlTraceDatabaseCreate(17, 0, 0, 0x54444231u, custom_trace_hash);
    CHECK(db != NULL, "RtlTraceDatabaseCreate");
    CHECK(p_RtlTraceDatabaseValidate(db) == TRUE, "TraceDB validate empty");

    void *t1[3] = { (void *)0x1111, (void *)0x2222, (void *)0x3333 };
    void *t2[2] = { (void *)0x4444, (void *)0x5555 };
    void *t3[2] = { (void *)0x9999, (void *)0xAAAA };
    RTL_TRACE_BLOCK_T *b1 = NULL, *b1_dup = NULL, *b2 = NULL, *bfind = NULL;
    CHECK(p_RtlTraceDatabaseAdd(db, 3, t1, &b1) == TRUE && b1 != NULL && b1->Count == 1 && b1->Size == 3, "TraceDB add t1");
    CHECK(p_RtlTraceDatabaseAdd(db, 3, t1, &b1_dup) == TRUE && b1_dup == b1 && b1->Count == 2, "TraceDB dup t1");
    CHECK(p_RtlTraceDatabaseAdd(db, 2, t2, &b2) == TRUE && b2 != NULL && b2 != b1, "TraceDB add t2");
    CHECK(g_custom_hash_calls >= 3, "custom hash invoked");

    CHECK(p_RtlTraceDatabaseFind(db, 3, t1, &bfind) == TRUE && bfind == b1, "TraceDB find t1");
    CHECK(p_RtlTraceDatabaseFind(db, 2, t3, &bfind) == FALSE && bfind == NULL, "TraceDB find absent");

    /* Lock / Enumerate / Unlock */
    CHECK(p_RtlTraceDatabaseLock(db) == TRUE, "TraceDB lock");
    RTL_TRACE_ENUMERATE_T en = {};
    RTL_TRACE_BLOCK_T *eb = NULL;
    int seen = 0, seen_b1 = 0, seen_b2 = 0;
    while (p_RtlTraceDatabaseEnumerate(db, &en, &eb)) {
        seen++;
        if (eb == b1) seen_b1++;
        if (eb == b2) seen_b2++;
    }
    CHECK(seen == 2 && seen_b1 == 1 && seen_b2 == 1, "TraceDB enum seen=%d b1=%d b2=%d", seen, seen_b1, seen_b2);
    /* Bad enumerator->Block pointer must not crash */
    RTL_TRACE_ENUMERATE_T bad_en = { db, 0, (RTL_TRACE_BLOCK_T *)0x10 };
    CHECK(p_RtlTraceDatabaseEnumerate(db, &bad_en, &eb) == FALSE, "TraceDB enum bad Block ptr");

    /* Non-owner thread must NOT unlock or corrupt owner's lock depth */
    HANDLE uthr = CreateThread(NULL, 0, non_owner_unlock_worker, db, 0, NULL);
    WaitForSingleObject(uthr, 5000);
    DWORD ures = 99;
    GetExitCodeThread(uthr, &ures);
    CloseHandle(uthr);
    CHECK(ures == 0, "TraceDB non-owner unlock must return FALSE");

    CHECK(p_RtlTraceDatabaseUnlock(db) == TRUE, "TraceDB unlock");
    CHECK(p_RtlTraceDatabaseUnlock(db) == FALSE, "TraceDB extra unlock");

    /* Concurrent multi-thread stress */
    HANDLE thrs[4];
    TRACEDB_THR_CTX tctx[4];
    for (int i = 0; i < 4; i++) {
        tctx[i].db = db; tctx[i].tid_idx = i; tctx[i].ok = 0;
        thrs[i] = CreateThread(NULL, 0, tracedb_worker, &tctx[i], 0, NULL);
    }
    WaitForMultipleObjects(4, thrs, TRUE, 10000);
    for (int i = 0; i < 4; i++) {
        CloseHandle(thrs[i]);
        CHECK(tctx[i].ok == 1, "TraceDB MT worker %d", i);
    }
    CHECK(p_RtlTraceDatabaseValidate(db) == TRUE, "TraceDB validate post-MT");
    CHECK(p_RtlTraceDatabaseDestroy(db) == TRUE, "TraceDB destroy");

    /* Budget cap test */
    void *small_db = p_RtlTraceDatabaseCreate(4, 256, 0, 0, NULL);
    CHECK(small_db != NULL, "TraceDB small create");
    int capped = 0;
    for (int i = 0; i < 32; i++) {
        void *f[4] = { (void *)(uintptr_t)(i + 1), (void *)2, (void *)3, (void *)4 };
        if (!p_RtlTraceDatabaseAdd(small_db, 4, f, NULL)) { capped = 1; break; }
    }
    CHECK(capped == 1, "TraceDB max_size cap enforced");
    CHECK(p_RtlTraceDatabaseDestroy(small_db) == TRUE, "TraceDB small destroy");
}

/* ---- Group 3 tests ---- */
static int g_enum_heap_count = 0;
static int g_enum_heap_saw_priv = 0;
static HANDLE g_enum_target_heap = NULL;

static NTSTATUS WINAPI enum_heap_cb(HANDLE h, void *param)
{
    g_enum_heap_count++;
    if (h == g_enum_target_heap) g_enum_heap_saw_priv = 1;
    if (param == (void *)0x99 && g_enum_heap_count == 1) return (NTSTATUS)0x12345678;
    return STATUS_SUCCESS;
}

static volatile LONG g_apc_fired = 0;
static ULONG_PTR g_apc_a1 = 0, g_apc_a2 = 0, g_apc_a3 = 0;
static void WINAPI test_apc_fn(void *a1, void *a2, void *a3)
{
    g_apc_a1 = (ULONG_PTR)a1;
    g_apc_a2 = (ULONG_PTR)a2;
    g_apc_a3 = (ULONG_PTR)a3;
    InterlockedExchange(&g_apc_fired, 1);
}

static DWORD WINAPI apc_wait_thread(void *arg)
{
    HANDLE ready = (HANDLE)arg;
    SetEvent(ready);
    SleepEx(5000, TRUE);
    return 0;
}

static volatile LONG g_remote_called = 0;
static ULONG_PTR g_remote_arg1 = 0, g_remote_arg2 = 0;
static HANDLE g_remote_done_ev = NULL;
static void WINAPI remote_target_fn(ULONG_PTR a1, ULONG_PTR a2)
{
    g_remote_arg1 = a1;
    g_remote_arg2 = a2;
    InterlockedExchange(&g_remote_called, 1);
    SetEvent(g_remote_done_ev);
    ExitThread(0);
}

static DWORD WINAPI remote_victim_thread(void *arg)
{
    (void)arg;
    Sleep(10000);
    return 0;
}

static volatile LONG g_timer_fired = 0;
static HANDLE g_timer_ev = NULL;
static void WINAPI test_timer_cb(void *ctx, BOOLEAN fired)
{
    if (ctx == (void *)0x529 && fired) {
        InterlockedIncrement(&g_timer_fired);
        SetEvent(g_timer_ev);
    }
}

static volatile LONG g_sec_cb1_hits = 0, g_sec_cb2_hits = 0;
static void *g_sec_last_addr = NULL;
static SIZE_T g_sec_last_len = 0;
static NTSTATUS WINAPI sec_mem_cb_fail(void *addr, SIZE_T len)
{
    (void)addr; (void)len;
    InterlockedIncrement(&g_sec_cb2_hits);
    return (NTSTATUS)0xC0000022; /* STATUS_ACCESS_DENIED (non-success) */
}
static NTSTATUS WINAPI sec_mem_cb_ok(void *addr, SIZE_T len)
{
    g_sec_last_addr = addr;
    g_sec_last_len = len;
    InterlockedIncrement(&g_sec_cb1_hits);
    return STATUS_SUCCESS;
}

static volatile LONG g_not_owner_caught = 0;
static ULONG_PTR g_not_owner_param = 0;
static LONG WINAPI not_owner_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == (DWORD)STATUS_RESOURCE_NOT_OWNED) {
        InterlockedExchange(&g_not_owner_caught, 1);
        if (ep->ExceptionRecord->NumberParameters >= 1)
            g_not_owner_param = ep->ExceptionRecord->ExceptionInformation[0];
        /* Return to caller cleanly by skipping? No — test via longjmp/setjmp or just catch! */
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#include <setjmp.h>
static jmp_buf g_not_owner_jmp;
static LONG WINAPI not_owner_veh_jmp(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == (DWORD)STATUS_RESOURCE_NOT_OWNED) {
        InterlockedExchange(&g_not_owner_caught, 1);
        if (ep->ExceptionRecord->NumberParameters >= 1)
            g_not_owner_param = ep->ExceptionRecord->ExceptionInformation[0];
        longjmp(g_not_owner_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_group3(void)
{
    /* Process / Thread critical */
    BOOLEAN old_v = TRUE;
    NTSTATUS st = p_RtlSetProcessIsCritical(TRUE, &old_v, TRUE /* need breaks */);
    CHECK(st == STATUS_UNSUCCESSFUL && old_v == FALSE, "RtlSetProcessIsCritical check_flag st=0x%lx", (unsigned long)st);
    st = p_RtlSetThreadIsCritical(TRUE, &old_v, TRUE);
    CHECK(st == STATUS_UNSUCCESSFUL && old_v == FALSE, "RtlSetThreadIsCritical check_flag st=0x%lx", (unsigned long)st);
    st = p_RtlSetProcessIsCritical(FALSE, &old_v, FALSE);
    CHECK(st == STATUS_SUCCESS || st == STATUS_PRIVILEGE_NOT_HELD, "RtlSetProcessIsCritical st=0x%lx", (unsigned long)st);
    st = p_RtlSetThreadIsCritical(FALSE, &old_v, FALSE);
    CHECK(st == STATUS_SUCCESS || st == STATUS_PRIVILEGE_NOT_HELD, "RtlSetThreadIsCritical st=0x%lx", (unsigned long)st);

    /* ThreadPoolStartFunc */
    CHECK(p_RtlSetThreadPoolStartFunc(NULL, NULL) == STATUS_SUCCESS, "RtlSetThreadPoolStartFunc");

    /* RtlCheckProcessParameters */
    void *peb = p_RtlGetCurrentPeb();
    void *upp = *(void **)((BYTE *)peb + (sizeof(void *) == 8 ? 0x20 : 0x10));
    ULONG pp_flags = 0xDEAD;
    CHECK(p_RtlCheckProcessParameters(upp, NULL, &pp_flags, 0) == STATUS_SUCCESS, "RtlCheckProcessParameters PEB");
    CHECK(p_RtlCheckProcessParameters(NULL, NULL, NULL, 0) == STATUS_INVALID_PARAMETER, "RtlCheckProcessParameters NULL");
    ULONG bad_pp[4] = { 16, 32, 0, 0 }; /* Length > MaximumLength */
    CHECK(p_RtlCheckProcessParameters(bad_pp, NULL, NULL, 0) == STATUS_INVALID_PARAMETER, "RtlCheckProcessParameters bad len");

    /* RtlInitializeContext */
    CONTEXT ictx = {};
    BYTE fake_stack[256];
    void *sp_top = fake_stack + sizeof(fake_stack);
    st = p_RtlInitializeContext(GetCurrentProcess(), &ictx, (void *)0xCAFEBABE, (void *)0x401000, sp_top);
    CHECK(st == STATUS_SUCCESS, "RtlInitializeContext st=0x%lx", (unsigned long)st);
#ifdef _WIN64
    CHECK(ictx.Rip == 0x401000 && ictx.Rcx == 0xCAFEBABE && ictx.Rsp < (DWORD64)(uintptr_t)sp_top && ictx.SegCs == 0x33,
          "RtlInitializeContext x64 Rip=%llx Rcx=%llx Rsp=%llx", (unsigned long long)ictx.Rip, (unsigned long long)ictx.Rcx, (unsigned long long)ictx.Rsp);
#else
    CHECK(ictx.Eip == 0x401000 && ictx.Ebx == 0xCAFEBABE && ictx.Esp < (DWORD)(uintptr_t)sp_top && ictx.SegCs == 0x23,
          "RtlInitializeContext i386 Eip=%lx Ebx=%lx Esp=%lx", (unsigned long)ictx.Eip, (unsigned long)ictx.Ebx, (unsigned long)ictx.Esp);
#endif
    CHECK(p_RtlInitializeContext(GetCurrentProcess(), NULL, NULL, NULL, NULL) == STATUS_INVALID_PARAMETER, "InitCtx NULL");
    CHECK(p_RtlInitializeContext((HANDLE)0xDEADBEEF, &ictx, NULL, NULL, NULL) == STATUS_INVALID_HANDLE, "InitCtx bad proc");

    /* RtlQueueApcWow64Thread */
    HANDLE apc_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE apc_thr = CreateThread(NULL, 0, apc_wait_thread, apc_ready, 0, NULL);
    WaitForSingleObject(apc_ready, 5000);
    st = p_RtlQueueApcWow64Thread(apc_thr, (void *)test_apc_fn, (void *)0x11, (void *)0x22, (void *)0x33);
    CHECK(st == STATUS_SUCCESS, "RtlQueueApcWow64Thread st=0x%lx", (unsigned long)st);
    WaitForSingleObject(apc_thr, 5000);
    CHECK(g_apc_fired == 1 && g_apc_a1 == 0x11 && g_apc_a2 == 0x22 && g_apc_a3 == 0x33,
          "APC fired=%ld args=%p/%p/%p", (long)g_apc_fired, (void *)g_apc_a1, (void *)g_apc_a2, (void *)g_apc_a3);
    CloseHandle(apc_thr);
    CloseHandle(apc_ready);

    /* RtlRemoteCall */
    CHECK(p_RtlRemoteCall(GetCurrentProcess(), GetCurrentThread(), (void *)remote_target_fn, 0, NULL, FALSE, FALSE) == STATUS_INVALID_PARAMETER,
          "RtlRemoteCall self thread");
    g_remote_done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE rthr = CreateThread(NULL, 0, remote_victim_thread, NULL, CREATE_SUSPENDED, NULL);
    ULONG_PTR rargs[2] = { 0x12345u, 0x6789Au };
    st = p_RtlRemoteCall(GetCurrentProcess(), rthr, (void *)remote_target_fn, 2, rargs, FALSE, TRUE);
    CHECK(st == STATUS_SUCCESS, "RtlRemoteCall st=0x%lx", (unsigned long)st);
    ResumeThread(rthr);
    DWORD wr = WaitForSingleObject(g_remote_done_ev, 5000);
    CHECK(wr == WAIT_OBJECT_0 && g_remote_called == 1 && g_remote_arg1 == 0x12345u && g_remote_arg2 == 0x6789Au,
          "RtlRemoteCall executed wr=%lu called=%ld args=%lx/%lx", (unsigned long)wr, (long)g_remote_called, (unsigned long)g_remote_arg1, (unsigned long)g_remote_arg2);
    WaitForSingleObject(rthr, 5000);
    CloseHandle(rthr);
    CloseHandle(g_remote_done_ev);

    /* Heap APIs */
    HANDLE priv = HeapCreate(0, 0x10000, 0);
    CHECK(priv != NULL, "HeapCreate");
    void *blk = HeapAlloc(priv, HEAP_ZERO_MEMORY, 1024);
    CHECK(blk != NULL, "HeapAlloc");

    g_enum_heap_count = 0; g_enum_heap_saw_priv = 0; g_enum_target_heap = priv;
    CHECK(p_RtlEnumProcessHeaps(enum_heap_cb, NULL) == STATUS_SUCCESS && g_enum_heap_count >= 2 && g_enum_heap_saw_priv == 1,
          "RtlEnumProcessHeaps count=%d saw=%d", g_enum_heap_count, g_enum_heap_saw_priv);
    g_enum_heap_count = 0;
    CHECK(p_RtlEnumProcessHeaps(enum_heap_cb, (void *)0x99) == (NTSTATUS)0x12345678 && g_enum_heap_count == 1,
          "RtlEnumProcessHeaps early stop");
    CHECK(p_RtlEnumProcessHeaps(NULL, NULL) == STATUS_INVALID_PARAMETER, "RtlEnumProcessHeaps NULL");
    CHECK(p_RtlValidateProcessHeaps() == TRUE, "RtlValidateProcessHeaps");

    BYTE ext_buf[4096];
    CHECK(p_RtlExtendHeap(priv, 0, ext_buf, sizeof(ext_buf)) == STATUS_NOT_SUPPORTED, "RtlExtendHeap");
    CHECK(p_RtlExtendHeap((HANDLE)0xDEADBEEF, 0, ext_buf, sizeof(ext_buf)) == STATUS_INVALID_HANDLE, "RtlExtendHeap bad heap");
    p_RtlProtectHeap(priv, TRUE);
    p_RtlProtectHeap(priv, FALSE);
    CHECK(p_RtlZeroHeap(priv, 0) == TRUE, "RtlZeroHeap valid");
    CHECK(p_RtlZeroHeap(NULL, 0) == FALSE, "RtlZeroHeap NULL");

    RTL_HEAP_USAGE_T hu = {};
    hu.Length = sizeof(hu);
    st = p_RtlUsageHeap(priv, 0, &hu);
    CHECK(st == STATUS_SUCCESS && hu.BytesAllocated >= 1024 && hu.BytesCommitted >= 1024,
          "RtlUsageHeap st=0x%lx alloc=%llu commit=%llu", (unsigned long)st, (unsigned long long)hu.BytesAllocated, (unsigned long long)hu.BytesCommitted);
    hu.Length = 4;
    CHECK(p_RtlUsageHeap(priv, 0, &hu) == STATUS_INVALID_PARAMETER, "RtlUsageHeap bad len");

    static const WCHAR kTagNames[] = L"Wave2Alpha\0Wave2Beta\0";
    ULONG tag = p_RtlCreateTagHeap(priv, 0, L"W2_", kTagNames);
    USHORT tag_idx = (USHORT)(tag >> 18);
    CHECK(tag != 0 && tag_idx >= 1, "RtlCreateTagHeap tag=0x%lx idx=%u", (unsigned long)tag, tag_idx);
    CHECK(p_RtlCreateTagHeap(priv, 0, NULL, (const WCHAR *)0x10) == 0, "RtlCreateTagHeap bad tag_names ptr");
    RTL_HEAP_TAG_INFO_T ti;
    memset(&ti, 0xCC, sizeof(ti));
    WCHAR *tname1 = p_RtlQueryTagHeap(priv, 0, tag_idx, FALSE, &ti);
    CHECK(ti.NumberOfAllocations == 0 && ti.NumberOfFrees == 0 && ti.BytesAllocated == 0,
          "RtlQueryTagHeap full SIZE_T BytesAllocated zeroed");
    WCHAR *tname2 = p_RtlQueryTagHeap(priv, 0, (USHORT)(tag_idx + 1), TRUE, &ti);
    CHECK(tname1 && wcscmp(tname1, L"W2_Wave2Alpha") == 0, "RtlQueryTagHeap tag1");
    CHECK(tname2 && wcscmp(tname2, L"W2_Wave2Beta") == 0, "RtlQueryTagHeap tag2");
    /* Pointer stability across growth of tag table (std::deque) */
    for (int k = 0; k < 64; k++) p_RtlCreateTagHeap(priv, 0, L"G_", L"Item\0");
    CHECK(wcscmp(tname1, L"W2_Wave2Alpha") == 0 && wcscmp(tname2, L"W2_Wave2Beta") == 0,
          "RtlQueryTagHeap pointer stable across growth");
    CHECK(p_RtlQueryTagHeap(priv, 0, 999, FALSE, NULL) == NULL, "RtlQueryTagHeap absent");

    /* >256-tag single multi-SZ call (old 256-tag loop cap removed) */
    {
        enum { N_MANY = 300 };
        WCHAR *multi = (WCHAR *)calloc((size_t)N_MANY * 12u + 2u, sizeof(WCHAR));
        CHECK(multi != NULL, "calloc multi-SZ tags");
        if (multi) {
            WCHAR *wp = multi;
            for (int k = 0; k < N_MANY; k++) {
                int len = _snwprintf(wp, 12, L"T%03d", k);
                wp += len + 1;
            }
            *wp = 0;
            ULONG mtag = p_RtlCreateTagHeap(priv, 0, L"B_", multi);
            USHORT midx = (USHORT)(mtag >> 18);
            CHECK(mtag != 0 && midx >= 67, "RtlCreateTagHeap 300 tags mtag=0x%lx midx=%u", (unsigned long)mtag, midx);
            if (mtag != 0) {
                WCHAR *n0 = p_RtlQueryTagHeap(priv, 0, midx, FALSE, NULL);
                WCHAR *n256 = p_RtlQueryTagHeap(priv, 0, (USHORT)(midx + 256), FALSE, NULL);
                WCHAR *n299 = p_RtlQueryTagHeap(priv, 0, (USHORT)(midx + 299), FALSE, NULL);
                CHECK(n0 && wcscmp(n0, L"B_T000") == 0, "RtlQueryTagHeap >256 first");
                CHECK(n256 && wcscmp(n256, L"B_T256") == 0, "RtlQueryTagHeap >256 #257");
                CHECK(n299 && wcscmp(n299, L"B_T299") == 0, "RtlQueryTagHeap >256 #300");
                CHECK(p_RtlQueryTagHeap(priv, 0, (USHORT)(midx + 300), FALSE, NULL) == NULL, "RtlQueryTagHeap >256 past end");
                CHECK(wcscmp(tname1, L"W2_Wave2Alpha") == 0 && wcscmp(tname2, L"W2_Wave2Beta") == 0,
                      "RtlQueryTagHeap earlier pointers stable after 300-tag growth");
            }
            free(multi);
        }
    }

    HeapFree(priv, 0, blk);
    HeapDestroy(priv);

    /* Locks & CS */
    RTL_DEBUG_INFO_T *dbg = p_RtlCreateQueryDebugBuffer(0, FALSE);
    CHECK(dbg != NULL, "RtlCreateQueryDebugBuffer locks");
    st = p_RtlQueryProcessLockInformation(dbg);
    CHECK(st == STATUS_SUCCESS && dbg->Locks != NULL, "RtlQueryProcessLockInformation st=0x%lx", (unsigned long)st);
    p_RtlDestroyQueryDebugBuffer(dbg);
    CHECK(p_RtlQueryProcessLockInformation(NULL) == STATUS_INVALID_PARAMETER, "QueryLocks NULL");

    p_RtlCheckForOrphanedCriticalSections(GetCurrentThread());
    p_RtlEnableEarlyCriticalSectionEventCreation();

    /* RtlpNotOwnerCriticalSection raises STATUS_RESOURCE_NOT_OWNED */
    (void)not_owner_veh;
    PVOID veh = AddVectoredExceptionHandler(1, not_owner_veh_jmp);
    CRITICAL_SECTION dummy_cs = {};
    if (setjmp(g_not_owner_jmp) == 0) {
        p_RtlpNotOwnerCriticalSection(&dummy_cs);
    }
    RemoveVectoredExceptionHandler(veh);
    CHECK(g_not_owner_caught == 1 && g_not_owner_param == (ULONG_PTR)&dummy_cs,
          "RtlpNotOwnerCriticalSection caught=%ld param=%p", (long)g_not_owner_caught, (void *)g_not_owner_param);

    /* Legacy Timer Queue */
    HANDLE tq = NULL, tmr = NULL;
    CHECK(p_RtlCreateTimerQueue(&tq) == STATUS_SUCCESS && tq != NULL, "RtlCreateTimerQueue");
    g_timer_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    st = p_RtlSetTimer(tq, &tmr, test_timer_cb, (void *)0x529, 20, 0, 0);
    CHECK(st == STATUS_SUCCESS && tmr != NULL, "RtlSetTimer st=0x%lx", (unsigned long)st);
    CHECK(WaitForSingleObject(g_timer_ev, 5000) == WAIT_OBJECT_0 && g_timer_fired >= 1,
          "RtlSetTimer fired=%ld", (long)g_timer_fired);
    CHECK(p_RtlCancelTimer(tq, tmr) == STATUS_SUCCESS, "RtlCancelTimer");
    CHECK(p_RtlDeleteTimerQueue(tq) == STATUS_SUCCESS, "RtlDeleteTimerQueue");
    CloseHandle(g_timer_ev);

    /* Secure Memory Cache Callbacks (NTSTATUS semantics) */
    CHECK(p_RtlFlushSecureMemoryCache((void *)0x1000, 4096) == FALSE, "FlushSecMem before reg");
    CHECK(p_RtlRegisterSecureMemoryCacheCallback(NULL) == STATUS_INVALID_PARAMETER, "RegSecMem NULL");
    CHECK(p_RtlRegisterSecureMemoryCacheCallback(sec_mem_cb_fail) == STATUS_SUCCESS, "RegSecMem fail cb");
    CHECK(p_RtlFlushSecureMemoryCache((void *)0x1000, 4096) == FALSE, "FlushSecMem only failing cb -> FALSE");
    CHECK(p_RtlRegisterSecureMemoryCacheCallback(sec_mem_cb_ok) == STATUS_SUCCESS, "RegSecMem ok cb");
    CHECK(p_RtlRegisterSecureMemoryCacheCallback(sec_mem_cb_ok) == STATUS_SUCCESS, "RegSecMem ok cb dup");
    CHECK(p_RtlFlushSecureMemoryCache((void *)0xABC000, 8192) == TRUE, "FlushSecMem with NT_SUCCESS cb -> TRUE");
    CHECK(g_sec_cb1_hits == 1 && g_sec_cb2_hits == 2 && g_sec_last_addr == (void *)0xABC000 && g_sec_last_len == 8192,
          "SecMem hits=%ld/%ld addr=%p len=%llu", (long)g_sec_cb1_hits, (long)g_sec_cb2_hits, g_sec_last_addr, (unsigned long long)g_sec_last_len);
}

int main(void)
{
    resolve_all();
    if (g_fail) return 1;
    test_group1();
    test_group2();
    test_group3();
    if (g_fail) {
        printf("NTDLL_WAVE2_529 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("NTDLL_WAVE2_529 OK\n");
    return 0;
}
