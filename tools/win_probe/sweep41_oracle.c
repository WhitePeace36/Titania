/*
 * sweep41_oracle.c - Sweep Pack 41: Deterministic-Seed Multi-Step Native Nt* Fuzzer
 *
 * Covers 5 core native NT syscall domains via ntdll.dll exports (200 steps x 5 = 1,000):
 *   1. fuzz.ntfile  (200 steps): NtCreateFile / NtOpenFile (RootDirectory + NT paths),
 *                                NtReadFile / NtWriteFile / NtFlushBuffersFile,
 *                                NtQueryInformationFile / NtSetInformationFile /
 *                                NtQueryAttributesFile / NtClose (IO_STATUS_BLOCK & access)
 *   2. fuzz.ntvm    (200 steps): NtAllocateVirtualMemory / NtProtectVirtualMemory /
 *                                NtReadVirtualMemory / NtWriteVirtualMemory /
 *                                NtQueryVirtualMemory / NtFreeVirtualMemory /
 *                                NtCreateSection / NtQuerySection / NtExtendSection /
 *                                NtMapViewOfSection / NtUnmapViewOfSection
 *   3. fuzz.ntobj   (200 steps): NtCreateEvent / NtSetEvent / NtClearEvent / NtResetEvent /
 *                                NtPulseEvent / NtQueryEvent / NtCreateMutant /
 *                                NtReleaseMutant / NtQueryMutant / NtCreateSemaphore /
 *                                NtReleaseSemaphore / NtQuerySemaphore /
 *                                NtWaitForSingleObject / NtDuplicateObject /
 *                                NtQueryObject / NtSetInformationObject /
 *                                NtCreateDirectoryObject / NtCreateSymbolicLinkObject /
 *                                NtOpenSymbolicLinkObject / NtQuerySymbolicLinkObject
 *   4. fuzz.ntreg   (200 steps): RtlFormatCurrentUserKeyPath / NtOpenKey / NtCreateKey /
 *                                NtOpenKeyEx / NtSetValueKey / NtQueryValueKey /
 *                                NtDeleteValueKey / NtQueryKey / NtEnumerateKey /
 *                                NtEnumerateValueKey / NtDeleteKey / NtClose
 *   5. fuzz.ntproc  (200 steps): NtQueryInformationProcess / NtQueryInformationThread /
 *                                NtOpenProcessTokenEx / NtDuplicateToken /
 *                                NtQueryInformationToken / NtQuerySystemInformation /
 *                                NtCreateIoCompletion / NtSetIoCompletion /
 *                                NtRemoveIoCompletion / NtQueryIoCompletion /
 *                                NtAllocateLocallyUniqueId
 *
 * Static imports: ONLY kernel32.dll + CRT (ntdll loaded via GetModuleHandleA).
 * All rng_u32() calls are explicitly sequenced across statements for MSVC/GCC parity.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494141ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

/* =========================================================================
 * Native NT definitions (self-contained for MSVC + MinGW)
 * ========================================================================= */
typedef LONG NTSTATUS;
#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)

typedef struct _UNICODE_STRING_T {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_T;

typedef struct _OBJECT_ATTRIBUTES_T {
    ULONG           Length;
    HANDLE          RootDirectory;
    UNICODE_STRING_T *ObjectName;
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES_T;

typedef struct _IO_STATUS_BLOCK_T {
    union {
        NTSTATUS Status;
        PVOID    Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_T;

typedef struct _FILE_BASIC_INFO_T {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    ULONG         FileAttributes;
} FILE_BASIC_INFO_T;

typedef struct _FILE_STANDARD_INFO_T {
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG         NumberOfLinks;
    BOOLEAN       DeletePending;
    BOOLEAN       Directory;
} FILE_STANDARD_INFO_T;

typedef struct _FILE_POSITION_INFO_T {
    LARGE_INTEGER CurrentByteOffset;
} FILE_POSITION_INFO_T;

typedef struct _FILE_END_OF_FILE_INFO_T {
    LARGE_INTEGER EndOfFile;
} FILE_END_OF_FILE_INFO_T;

typedef struct _FILE_DISPOSITION_INFO_T {
    BOOLEAN DeleteFile;
} FILE_DISPOSITION_INFO_T;

typedef struct _FILE_ACCESS_INFO_T {
    ACCESS_MASK AccessFlags;
} FILE_ACCESS_INFO_T;

typedef struct _FILE_MODE_INFO_T {
    ULONG Mode;
} FILE_MODE_INFO_T;

typedef struct _SECTION_BASIC_INFO_T {
    PVOID         BaseAddress;
    ULONG         AllocationAttributes;
    LARGE_INTEGER MaximumSize;
} SECTION_BASIC_INFO_T;

typedef struct _EVENT_BASIC_INFO_T {
    ULONG EventType;
    LONG  EventState;
} EVENT_BASIC_INFO_T;

typedef struct _MUTANT_BASIC_INFO_T {
    LONG    CurrentCount;
    BOOLEAN OwnedByCaller;
    BOOLEAN AbandonedState;
} MUTANT_BASIC_INFO_T;

typedef struct _SEMAPHORE_BASIC_INFO_T {
    LONG CurrentCount;
    LONG MaximumCount;
} SEMAPHORE_BASIC_INFO_T;

typedef struct _OBJECT_HANDLE_FLAG_INFO_T {
    BOOLEAN Inherit;
    BOOLEAN ProtectFromClose;
} OBJECT_HANDLE_FLAG_INFO_T;

typedef struct _OBJECT_BASIC_INFO_T {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJECT_BASIC_INFO_T;

typedef struct _KEY_BASIC_INFO_T {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex;
    ULONG NameLength;
    WCHAR Name[1];
} KEY_BASIC_INFO_T;

typedef struct _KEY_FULL_INFO_T {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex;
    ULONG ClassOffset;
    ULONG ClassLength;
    ULONG SubKeys;
    ULONG MaxNameLen;
    ULONG MaxClassLen;
    ULONG Values;
    ULONG MaxValueNameLen;
    ULONG MaxValueDataLen;
    WCHAR Class[1];
} KEY_FULL_INFO_T;

typedef struct _KEY_VALUE_BASIC_INFO_T {
    ULONG TitleIndex;
    ULONG Type;
    ULONG NameLength;
    WCHAR Name[1];
} KEY_VALUE_BASIC_INFO_T;

typedef struct _KEY_VALUE_PARTIAL_INFO_T {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
} KEY_VALUE_PARTIAL_INFO_T;

typedef struct _PROCESS_BASIC_INFO_T {
    NTSTATUS  ExitStatus;
    PVOID     PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG      BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFO_T;

typedef struct _CLIENT_ID_T {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CLIENT_ID_T;

typedef struct _THREAD_BASIC_INFO_T {
    NTSTATUS    ExitStatus;
    PVOID       TebBaseAddress;
    CLIENT_ID_T ClientId;
    ULONG_PTR   AffinityMask;
    LONG        Priority;
    LONG        BasePriority;
} THREAD_BASIC_INFO_T;

typedef struct _SYSTEM_BASIC_INFO_T {
    ULONG     Reserved;
    ULONG     TimerResolution;
    ULONG     PageSize;
    ULONG     NumberOfPhysicalPages;
    ULONG     LowestPhysicalPageNumber;
    ULONG     HighestPhysicalPageNumber;
    ULONG     AllocationGranularity;
    ULONG_PTR MinimumUserModeAddress;
    ULONG_PTR MaximumUserModeAddress;
    ULONG_PTR ActiveProcessorsAffinityMask;
    CCHAR     NumberOfProcessors;
} SYSTEM_BASIC_INFO_T;

typedef struct _IO_COMPLETION_BASIC_INFO_T {
    LONG Depth;
} IO_COMPLETION_BASIC_INFO_T;

#ifndef OBJ_INHERIT
#define OBJ_INHERIT           0x00000002L
#define OBJ_CASE_INSENSITIVE  0x00000040L
#endif

#ifndef FILE_SUPERSEDE
#define FILE_SUPERSEDE        0x00000000
#define FILE_OPEN             0x00000001
#define FILE_CREATE           0x00000002
#define FILE_OPEN_IF          0x00000003
#define FILE_OVERWRITE        0x00000004
#define FILE_OVERWRITE_IF     0x00000005
#endif

#ifndef FILE_DIRECTORY_FILE
#define FILE_DIRECTORY_FILE             0x00000001
#define FILE_SYNCHRONOUS_IO_NONALERT    0x00000020
#define FILE_NON_DIRECTORY_FILE         0x00000040
#define FILE_DELETE_ON_CLOSE            0x00001000
#endif

#ifndef DIRECTORY_ALL_ACCESS
#define DIRECTORY_ALL_ACCESS     0x000F000FL
#endif
#ifndef SYMBOLIC_LINK_QUERY
#define SYMBOLIC_LINK_QUERY      0x00000001L
#endif
#ifndef SYMBOLIC_LINK_ALL_ACCESS
#define SYMBOLIC_LINK_ALL_ACCESS 0x000F0001L
#endif
#ifndef IO_COMPLETION_ALL_ACCESS
#define IO_COMPLETION_ALL_ACCESS 0x001F0003L
#endif
#ifndef MUTANT_ALL_ACCESS
#define MUTANT_ALL_ACCESS        0x001F0001L
#endif
#ifndef SEMAPHORE_ALL_ACCESS
#define SEMAPHORE_ALL_ACCESS     0x001F0003L
#endif
#ifndef EVENT_ALL_ACCESS
#define EVENT_ALL_ACCESS         0x001F0003L
#endif
#ifndef SECTION_ALL_ACCESS
#define SECTION_ALL_ACCESS       0x000F001FL
#endif

static void init_us(UNICODE_STRING_T *u, WCHAR *buf)
{
    size_t n = wcslen(buf);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = buf;
}

static void init_oa(OBJECT_ATTRIBUTES_T *oa, HANDLE root, UNICODE_STRING_T *name, ULONG attrs)
{
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = NULL;
    oa->SecurityQualityOfService = NULL;
}

/* Function pointer types */
typedef NTSTATUS (NTAPI *PFN_NtClose)(HANDLE);
typedef NTSTATUS (NTAPI *PFN_NtCreateFile)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, IO_STATUS_BLOCK_T *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtOpenFile)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, IO_STATUS_BLOCK_T *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtReadFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_T *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtWriteFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_T *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtFlushBuffersFile)(HANDLE, IO_STATUS_BLOCK_T *);
typedef NTSTATUS (NTAPI *PFN_NtQueryInformationFile)(HANDLE, IO_STATUS_BLOCK_T *, PVOID, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtSetInformationFile)(HANDLE, IO_STATUS_BLOCK_T *, PVOID, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtQueryAttributesFile)(OBJECT_ATTRIBUTES_T *, FILE_BASIC_INFO_T *);

typedef NTSTATUS (NTAPI *PFN_NtAllocateVirtualMemory)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtProtectVirtualMemory)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtReadVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *PFN_NtWriteVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *PFN_NtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *PFN_NtFreeVirtualMemory)(HANDLE, PVOID *, PSIZE_T, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtCreateSection)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI *PFN_NtQuerySection)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *PFN_NtExtendSection)(HANDLE, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *PFN_NtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtUnmapViewOfSection)(HANDLE, PVOID);

typedef NTSTATUS (NTAPI *PFN_NtCreateEvent)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, ULONG, BOOLEAN);
typedef NTSTATUS (NTAPI *PFN_NtSetEvent)(HANDLE, PLONG);
typedef NTSTATUS (NTAPI *PFN_NtClearEvent)(HANDLE);
typedef NTSTATUS (NTAPI *PFN_NtResetEvent)(HANDLE, PLONG);
typedef NTSTATUS (NTAPI *PFN_NtPulseEvent)(HANDLE, PLONG);
typedef NTSTATUS (NTAPI *PFN_NtQueryEvent)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtCreateMutant)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, BOOLEAN);
typedef NTSTATUS (NTAPI *PFN_NtReleaseMutant)(HANDLE, PLONG);
typedef NTSTATUS (NTAPI *PFN_NtQueryMutant)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtCreateSemaphore)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, LONG, LONG);
typedef NTSTATUS (NTAPI *PFN_NtReleaseSemaphore)(HANDLE, LONG, PLONG);
typedef NTSTATUS (NTAPI *PFN_NtQuerySemaphore)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtWaitForSingleObject)(HANDLE, BOOLEAN, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *PFN_NtDuplicateObject)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtSetInformationObject)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtCreateDirectoryObject)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *);
typedef NTSTATUS (NTAPI *PFN_NtCreateSymbolicLinkObject)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, UNICODE_STRING_T *);
typedef NTSTATUS (NTAPI *PFN_NtOpenSymbolicLinkObject)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *);
typedef NTSTATUS (NTAPI *PFN_NtQuerySymbolicLinkObject)(HANDLE, UNICODE_STRING_T *, PULONG);

typedef NTSTATUS (NTAPI *PFN_RtlFormatCurrentUserKeyPath)(UNICODE_STRING_T *);
typedef VOID     (NTAPI *PFN_RtlFreeUnicodeString)(UNICODE_STRING_T *);
typedef NTSTATUS (NTAPI *PFN_NtCreateKey)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, ULONG, UNICODE_STRING_T *, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtOpenKey)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *);
typedef NTSTATUS (NTAPI *PFN_NtOpenKeyEx)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtSetValueKey)(HANDLE, UNICODE_STRING_T *, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtQueryValueKey)(HANDLE, UNICODE_STRING_T *, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtDeleteValueKey)(HANDLE, UNICODE_STRING_T *);
typedef NTSTATUS (NTAPI *PFN_NtQueryKey)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtEnumerateKey)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtEnumerateValueKey)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtDeleteKey)(HANDLE);

typedef NTSTATUS (NTAPI *PFN_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtOpenProcessTokenEx)(HANDLE, ACCESS_MASK, ULONG, PHANDLE);
typedef NTSTATUS (NTAPI *PFN_NtDuplicateToken)(HANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, BOOLEAN, TOKEN_TYPE, PHANDLE);
typedef NTSTATUS (NTAPI *PFN_NtQueryInformationToken)(HANDLE, TOKEN_INFORMATION_CLASS, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtCreateIoCompletion)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtSetIoCompletion)(HANDLE, ULONG_PTR, PVOID, NTSTATUS, ULONG_PTR);
typedef NTSTATUS (NTAPI *PFN_NtRemoveIoCompletion)(HANDLE, PULONG_PTR, PVOID *, IO_STATUS_BLOCK_T *, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *PFN_NtQueryIoCompletion)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PFN_NtAllocateLocallyUniqueId)(PLUID);

static HMODULE g_ntdll;
#define NTFN(name) static PFN_##name p##name
NTFN(NtClose);
NTFN(NtCreateFile); NTFN(NtOpenFile); NTFN(NtReadFile); NTFN(NtWriteFile);
NTFN(NtFlushBuffersFile); NTFN(NtQueryInformationFile); NTFN(NtSetInformationFile);
NTFN(NtQueryAttributesFile);
NTFN(NtAllocateVirtualMemory); NTFN(NtProtectVirtualMemory); NTFN(NtReadVirtualMemory);
NTFN(NtWriteVirtualMemory); NTFN(NtQueryVirtualMemory); NTFN(NtFreeVirtualMemory);
NTFN(NtCreateSection); NTFN(NtQuerySection); NTFN(NtExtendSection);
NTFN(NtMapViewOfSection); NTFN(NtUnmapViewOfSection);
NTFN(NtCreateEvent); NTFN(NtSetEvent); NTFN(NtClearEvent); NTFN(NtResetEvent);
NTFN(NtPulseEvent); NTFN(NtQueryEvent); NTFN(NtCreateMutant); NTFN(NtReleaseMutant);
NTFN(NtQueryMutant); NTFN(NtCreateSemaphore); NTFN(NtReleaseSemaphore);
NTFN(NtQuerySemaphore); NTFN(NtWaitForSingleObject); NTFN(NtDuplicateObject);
NTFN(NtQueryObject); NTFN(NtSetInformationObject); NTFN(NtCreateDirectoryObject);
NTFN(NtCreateSymbolicLinkObject); NTFN(NtOpenSymbolicLinkObject); NTFN(NtQuerySymbolicLinkObject);
NTFN(RtlFormatCurrentUserKeyPath); NTFN(RtlFreeUnicodeString);
NTFN(NtCreateKey); NTFN(NtOpenKey); NTFN(NtOpenKeyEx); NTFN(NtSetValueKey);
NTFN(NtQueryValueKey); NTFN(NtDeleteValueKey); NTFN(NtQueryKey);
NTFN(NtEnumerateKey); NTFN(NtEnumerateValueKey); NTFN(NtDeleteKey);
NTFN(NtQueryInformationProcess); NTFN(NtQueryInformationThread);
NTFN(NtOpenProcessTokenEx); NTFN(NtDuplicateToken); NTFN(NtQueryInformationToken);
NTFN(NtQuerySystemInformation); NTFN(NtCreateIoCompletion); NTFN(NtSetIoCompletion);
NTFN(NtRemoveIoCompletion); NTFN(NtQueryIoCompletion); NTFN(NtAllocateLocallyUniqueId);

#define LOADNT(name) p##name = (PFN_##name)GetProcAddress(g_ntdll, #name)

static void load_ntdll(void)
{
    g_ntdll = GetModuleHandleA("ntdll.dll");
    LOADNT(NtClose);
    LOADNT(NtCreateFile); LOADNT(NtOpenFile); LOADNT(NtReadFile); LOADNT(NtWriteFile);
    LOADNT(NtFlushBuffersFile); LOADNT(NtQueryInformationFile); LOADNT(NtSetInformationFile);
    LOADNT(NtQueryAttributesFile);
    LOADNT(NtAllocateVirtualMemory); LOADNT(NtProtectVirtualMemory); LOADNT(NtReadVirtualMemory);
    LOADNT(NtWriteVirtualMemory); LOADNT(NtQueryVirtualMemory); LOADNT(NtFreeVirtualMemory);
    LOADNT(NtCreateSection); LOADNT(NtQuerySection); LOADNT(NtExtendSection);
    LOADNT(NtMapViewOfSection); LOADNT(NtUnmapViewOfSection);
    LOADNT(NtCreateEvent); LOADNT(NtSetEvent); LOADNT(NtClearEvent); LOADNT(NtResetEvent);
    LOADNT(NtPulseEvent); LOADNT(NtQueryEvent); LOADNT(NtCreateMutant); LOADNT(NtReleaseMutant);
    LOADNT(NtQueryMutant); LOADNT(NtCreateSemaphore); LOADNT(NtReleaseSemaphore);
    LOADNT(NtQuerySemaphore); LOADNT(NtWaitForSingleObject); LOADNT(NtDuplicateObject);
    LOADNT(NtQueryObject); LOADNT(NtSetInformationObject); LOADNT(NtCreateDirectoryObject);
    LOADNT(NtCreateSymbolicLinkObject); LOADNT(NtOpenSymbolicLinkObject); LOADNT(NtQuerySymbolicLinkObject);
    LOADNT(RtlFormatCurrentUserKeyPath); LOADNT(RtlFreeUnicodeString);
    LOADNT(NtCreateKey); LOADNT(NtOpenKey); LOADNT(NtOpenKeyEx); LOADNT(NtSetValueKey);
    LOADNT(NtQueryValueKey); LOADNT(NtDeleteValueKey); LOADNT(NtQueryKey);
    LOADNT(NtEnumerateKey); LOADNT(NtEnumerateValueKey); LOADNT(NtDeleteKey);
    LOADNT(NtQueryInformationProcess); LOADNT(NtQueryInformationThread);
    LOADNT(NtOpenProcessTokenEx); LOADNT(NtDuplicateToken); LOADNT(NtQueryInformationToken);
    LOADNT(NtQuerySystemInformation); LOADNT(NtCreateIoCompletion); LOADNT(NtSetIoCompletion);
    LOADNT(NtRemoveIoCompletion); LOADNT(NtQueryIoCompletion); LOADNT(NtAllocateLocallyUniqueId);
}

/* =========================================================================
 * DOMAIN 1: Native File & IO (200 steps)
 * ========================================================================= */
static void fuzz_ntfile(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], ntdir[MAX_PATH + 16];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    if (!n || n > MAX_PATH - 40) return;
    _snwprintf(dir, MAX_PATH, L"%sttf41_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    _snwprintf(ntdir, MAX_PATH + 16, L"\\??\\%s", dir);

    HANDLE dir_h = NULL;
    UNICODE_STRING_T dir_us;
    init_us(&dir_us, ntdir);
    OBJECT_ATTRIBUTES_T dir_oa;
    init_oa(&dir_oa, NULL, &dir_us, OBJ_CASE_INSENSITIVE);
    IO_STATUS_BLOCK_T iosb;
    memset(&iosb, 0, sizeof(iosb));
    pNtCreateFile(&dir_h, FILE_LIST_DIRECTORY | FILE_ADD_FILE | SYNCHRONIZE, &dir_oa, &iosb,
                  NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  FILE_OPEN, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);

    HANDLE fh[4] = { NULL, NULL, NULL, NULL };
    static const WCHAR *names[3] = { L"f0.bin", L"f1.bin", L"F0.BIN" };
    static const ULONG disps[6] = {
        FILE_CREATE, FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_SUPERSEDE
    };
    static const ACCESS_MASK accs[4] = {
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE,
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
        FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE
    };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.ntfile.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t sl = rng_u32(4);

        if (op == 0) {
            /* NtCreateFile relative to dir_h */
            if (fh[sl]) { pNtClose(fh[sl]); fh[sl] = NULL; }
            uint32_t ni = rng_u32(3);
            uint32_t di = rng_u32(6);
            uint32_t ai = rng_u32(4);
            uint32_t ci = rng_u32(2);
            WCHAR nbuf[32];
            wcscpy(nbuf, names[ni]);
            UNICODE_STRING_T us;
            init_us(&us, nbuf);
            OBJECT_ATTRIBUTES_T oa;
            init_oa(&oa, dir_h, &us, ci ? OBJ_CASE_INSENSITIVE : 0);
            IO_STATUS_BLOCK_T io;
            io.Status = 0x12345678;
            io.Information = 0x55;
            HANDLE h = NULL;
            NTSTATUS st = pNtCreateFile(&h, accs[ai], &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        disps[di], FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                                        NULL, 0);
            if (NT_SUCCESS(st)) fh[sl] = h;
            snprintf(val, sizeof(val), "cr:%d:%u:%u", sl, di, ai);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d,info=%lu", h != NULL,
                     NT_SUCCESS(st) ? (unsigned long)io.Information : 0UL);
        } else if (op == 1) {
            /* NtOpenFile relative to dir_h */
            if (fh[sl]) { pNtClose(fh[sl]); fh[sl] = NULL; }
            uint32_t ni = rng_u32(3);
            uint32_t ai = rng_u32(4);
            WCHAR nbuf[32];
            wcscpy(nbuf, names[ni]);
            UNICODE_STRING_T us;
            init_us(&us, nbuf);
            OBJECT_ATTRIBUTES_T oa;
            init_oa(&oa, dir_h, &us, OBJ_CASE_INSENSITIVE);
            IO_STATUS_BLOCK_T io;
            memset(&io, 0, sizeof(io));
            HANDLE h = NULL;
            NTSTATUS st = pNtOpenFile(&h, accs[ai], &oa, &io,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
            if (NT_SUCCESS(st)) fh[sl] = h;
            snprintf(val, sizeof(val), "op:%d:%u", sl, ai);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d,info=%lu", h != NULL,
                     NT_SUCCESS(st) ? (unsigned long)io.Information : 0UL);
        } else if (op == 2) {
            /* NtWriteFile */
            uint32_t len = 1 + rng_u32(48);
            uint32_t use_off = rng_u32(2);
            uint32_t offv = rng_u32(64);
            uint8_t buf[64];
            for (uint32_t i = 0; i < len; i++) buf[i] = (uint8_t)(rng_u32(256));
            LARGE_INTEGER off;
            off.QuadPart = (LONGLONG)offv;
            IO_STATUS_BLOCK_T io;
            memset(&io, 0, sizeof(io));
            HANDLE h = fh[sl] ? fh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtWriteFile(h, NULL, NULL, NULL, &io, buf, len, use_off ? &off : NULL, NULL);
            snprintf(val, sizeof(val), "wr:%d:%u", sl, len);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "info=%lu", NT_SUCCESS(st) ? (unsigned long)io.Information : 0UL);
        } else if (op == 3) {
            /* NtReadFile */
            uint32_t len = 1 + rng_u32(48);
            uint32_t use_off = rng_u32(2);
            uint32_t offv = rng_u32(64);
            uint8_t buf[64];
            memset(buf, 0xCC, sizeof(buf));
            LARGE_INTEGER off;
            off.QuadPart = (LONGLONG)offv;
            IO_STATUS_BLOCK_T io;
            memset(&io, 0, sizeof(io));
            HANDLE h = fh[sl] ? fh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtReadFile(h, NULL, NULL, NULL, &io, buf, len, use_off ? &off : NULL, NULL);
            uint32_t crc = (NT_SUCCESS(st) && io.Information <= sizeof(buf))
                               ? crc32_buf(buf, (size_t)io.Information) : 0u;
            snprintf(val, sizeof(val), "rd:%d:%u", sl, len);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "info=%lu,crc=%08X",
                     NT_SUCCESS(st) ? (unsigned long)io.Information : 0UL, crc);
        } else if (op == 4) {
            /* NtQueryInformationFile: Standard(5), Position(14), Access(8), Mode(16) */
            uint32_t kind = rng_u32(5);
            uint8_t qbuf[64];
            memset(qbuf, 0, sizeof(qbuf));
            IO_STATUS_BLOCK_T io;
            memset(&io, 0, sizeof(io));
            HANDLE h = fh[sl] ? fh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            ULONG cls = (kind == 0) ? 5 : (kind == 1) ? 14 : (kind == 2) ? 8 : (kind == 3) ? 16 : 5;
            ULONG qlen = (kind == 4) ? 4 :
                         (kind == 0) ? (ULONG)sizeof(FILE_STANDARD_INFO_T) :
                         (kind == 1) ? (ULONG)sizeof(FILE_POSITION_INFO_T) :
                         (kind == 2) ? (ULONG)sizeof(FILE_ACCESS_INFO_T) :
                                       (ULONG)sizeof(FILE_MODE_INFO_T);
            NTSTATUS st = pNtQueryInformationFile(h, &io, qbuf, qlen, cls);
            snprintf(val, sizeof(val), "qf:%d:%u", sl, kind);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            if (NT_SUCCESS(st) && kind == 0) {
                FILE_STANDARD_INFO_T *si = (FILE_STANDARD_INFO_T *)qbuf;
                snprintf(extra, sizeof(extra), "eof=%lld,del=%u,dir=%u",
                         (long long)si->EndOfFile.QuadPart, (unsigned)si->DeletePending, (unsigned)si->Directory);
            } else if (NT_SUCCESS(st) && kind == 1) {
                FILE_POSITION_INFO_T *pi = (FILE_POSITION_INFO_T *)qbuf;
                snprintf(extra, sizeof(extra), "pos=%lld", (long long)pi->CurrentByteOffset.QuadPart);
            } else if (NT_SUCCESS(st) && kind == 2) {
                FILE_ACCESS_INFO_T *ai2 = (FILE_ACCESS_INFO_T *)qbuf;
                snprintf(extra, sizeof(extra), "acc=0x%08lX", (unsigned long)ai2->AccessFlags);
            } else if (NT_SUCCESS(st) && kind == 3) {
                FILE_MODE_INFO_T *mi = (FILE_MODE_INFO_T *)qbuf;
                snprintf(extra, sizeof(extra), "mode=0x%08lX", (unsigned long)mi->Mode);
            } else {
                snprintf(extra, sizeof(extra), "info=%lu", NT_SUCCESS(st) ? (unsigned long)io.Information : 0UL);
            }
        } else if (op == 5) {
            /* NtSetInformationFile: Position(14) or EndOfFile(20) */
            uint32_t kind = rng_u32(2);
            uint32_t v = rng_u32(96);
            IO_STATUS_BLOCK_T io;
            memset(&io, 0, sizeof(io));
            HANDLE h = fh[sl] ? fh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st;
            if (kind == 0) {
                FILE_POSITION_INFO_T pi;
                pi.CurrentByteOffset.QuadPart = (LONGLONG)v;
                st = pNtSetInformationFile(h, &io, &pi, sizeof(pi), 14);
            } else {
                FILE_END_OF_FILE_INFO_T ei;
                ei.EndOfFile.QuadPart = (LONGLONG)v;
                st = pNtSetInformationFile(h, &io, &ei, sizeof(ei), 20);
            }
            snprintf(val, sizeof(val), "sf:%d:%u:%u", sl, kind, v);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        } else if (op == 6) {
            /* NtSetInformationFile(FileDispositionInformation = 13) */
            uint32_t del = rng_u32(2);
            FILE_DISPOSITION_INFO_T di;
            di.DeleteFile = (BOOLEAN)del;
            IO_STATUS_BLOCK_T io;
            memset(&io, 0, sizeof(io));
            HANDLE h = fh[sl] ? fh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtSetInformationFile(h, &io, &di, sizeof(di), 13);
            snprintf(val, sizeof(val), "disp:%d:%u", sl, del);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        } else if (op == 7) {
            /* NtFlushBuffersFile */
            IO_STATUS_BLOCK_T io;
            memset(&io, 0, sizeof(io));
            HANDLE h = fh[sl] ? fh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtFlushBuffersFile(h, &io);
            snprintf(val, sizeof(val), "fl:%d", sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        } else if (op == 8) {
            /* NtQueryAttributesFile */
            uint32_t ni = rng_u32(3);
            WCHAR nbuf[32];
            wcscpy(nbuf, names[ni]);
            UNICODE_STRING_T us;
            init_us(&us, nbuf);
            OBJECT_ATTRIBUTES_T oa;
            init_oa(&oa, dir_h, &us, OBJ_CASE_INSENSITIVE);
            FILE_BASIC_INFO_T bi;
            memset(&bi, 0, sizeof(bi));
            NTSTATUS st = pNtQueryAttributesFile(&oa, &bi);
            snprintf(val, sizeof(val), "qa:%u", ni);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "dir=%d",
                     NT_SUCCESS(st) ? ((bi.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0) : -1);
        } else {
            /* NtClose */
            HANDLE h = fh[sl];
            fh[sl] = NULL;
            NTSTATUS st = h ? pNtClose(h) : pNtClose((HANDLE)(uintptr_t)0xBAD0);
            snprintf(val, sizeof(val), "cl:%d", sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "had=%d", h != NULL);
        }
        emit(key, val, err, extra);
    }

    for (int i = 0; i < 4; i++) if (fh[i]) pNtClose(fh[i]);
    if (dir_h) pNtClose(dir_h);
    for (int i = 0; i < 2; i++) {
        WCHAR fp[MAX_PATH];
        _snwprintf(fp, MAX_PATH, L"%s\\%s", dir, names[i]);
        DeleteFileW(fp);
    }
    RemoveDirectoryW(dir);
}

/* =========================================================================
 * DOMAIN 2: Native VM & Sections (200 steps)
 * ========================================================================= */
static void fuzz_ntvm(void)
{
    PVOID vm[3] = { NULL, NULL, NULL };
    SIZE_T vmsz[3] = { 0, 0, 0 };
    HANDLE sec[2] = { NULL, NULL };
    PVOID view[2] = { NULL, NULL };
    SIZE_T vsz[2] = { 0, 0 };
    static const ULONG prots[4] = { PAGE_READWRITE, PAGE_READONLY, PAGE_NOACCESS, PAGE_WRITECOPY };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.ntvm.%03d", step);
        uint32_t op = rng_u32(10);

        if (op == 0) {
            /* NtAllocateVirtualMemory */
            uint32_t sl = rng_u32(3);
            uint32_t pages = 1 + rng_u32(3);
            uint32_t pi = rng_u32(3);
            uint32_t reserve_only = rng_u32(2);
            if (vm[sl]) {
                SIZE_T rz = 0;
                pNtFreeVirtualMemory(GetCurrentProcess(), &vm[sl], &rz, MEM_RELEASE);
                vm[sl] = NULL; vmsz[sl] = 0;
            }
            PVOID base = NULL;
            SIZE_T sz = (SIZE_T)pages * 4096;
            ULONG atype = reserve_only ? MEM_RESERVE : (MEM_RESERVE | MEM_COMMIT);
            NTSTATUS st = pNtAllocateVirtualMemory(GetCurrentProcess(), &base, 0, &sz, atype, prots[pi]);
            if (NT_SUCCESS(st)) { vm[sl] = base; vmsz[sl] = sz; }
            snprintf(val, sizeof(val), "alloc:%u:%u:%u", sl, pages, reserve_only);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "sz=%lu", NT_SUCCESS(st) ? (unsigned long)sz : 0UL);
        } else if (op == 1) {
            /* NtProtectVirtualMemory */
            uint32_t sl = rng_u32(3);
            uint32_t pi = rng_u32(3);
            PVOID base = vm[sl];
            SIZE_T sz = 4096;
            ULONG oldp = 0;
            NTSTATUS st = base ? pNtProtectVirtualMemory(GetCurrentProcess(), &base, &sz, prots[pi], &oldp)
                               : pNtProtectVirtualMemory(GetCurrentProcess(), &base, &sz, prots[pi], &oldp);
            snprintf(val, sizeof(val), "prot:%u:%u", sl, pi);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "old=0x%lX", NT_SUCCESS(st) ? (unsigned long)oldp : 0UL);
        } else if (op == 2) {
            /* NtWriteVirtualMemory + NtReadVirtualMemory */
            uint32_t sl = rng_u32(3);
            uint32_t do_rd = rng_u32(2);
            uint32_t off = rng_u32(128);
            uint32_t len = 1 + rng_u32(32);
            uint8_t buf[64];
            for (uint32_t i = 0; i < len; i++) buf[i] = (uint8_t)rng_u32(256);
            SIZE_T xfer = 0;
            PVOID target = vm[sl] ? (PVOID)((uint8_t *)vm[sl] + off) : (PVOID)(uintptr_t)0x1000;
            NTSTATUS st;
            if (!do_rd) {
                st = pNtWriteVirtualMemory(GetCurrentProcess(), target, buf, len, &xfer);
                snprintf(val, sizeof(val), "wvm:%u:%u", sl, len);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "x=%lu", NT_SUCCESS(st) ? (unsigned long)xfer : 0UL);
            } else {
                memset(buf, 0xAA, sizeof(buf));
                st = pNtReadVirtualMemory(GetCurrentProcess(), target, buf, len, &xfer);
                uint32_t crc = (NT_SUCCESS(st) && xfer <= sizeof(buf)) ? crc32_buf(buf, xfer) : 0u;
                snprintf(val, sizeof(val), "rvm:%u:%u", sl, len);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "x=%lu,crc=%08X", NT_SUCCESS(st) ? (unsigned long)xfer : 0UL, crc);
            }
        } else if (op == 3) {
            /* NtQueryVirtualMemory (MemoryBasicInformation) */
            uint32_t sl = rng_u32(3);
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            SIZE_T ret = 0;
            PVOID addr = vm[sl] ? vm[sl] : (view[0] ? view[0] : (PVOID)(uintptr_t)0x1000);
            NTSTATUS st = pNtQueryVirtualMemory(GetCurrentProcess(), addr, 0, &mbi, sizeof(mbi), &ret);
            snprintf(val, sizeof(val), "qvm:%u", sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "st=0x%lX,pr=0x%lX,ty=0x%lX,ap=0x%lX",
                     (unsigned long)mbi.State, (unsigned long)mbi.Protect,
                     (unsigned long)mbi.Type, (unsigned long)mbi.AllocationProtect);
        } else if (op == 4) {
            /* Commit or Decommit */
            uint32_t sl = rng_u32(3);
            uint32_t decommit = rng_u32(2);
            PVOID base = vm[sl];
            SIZE_T sz = 4096;
            NTSTATUS st;
            if (!base) {
                st = pNtFreeVirtualMemory(GetCurrentProcess(), &base, &sz, MEM_DECOMMIT);
            } else if (decommit) {
                st = pNtFreeVirtualMemory(GetCurrentProcess(), &base, &sz, MEM_DECOMMIT);
            } else {
                st = pNtAllocateVirtualMemory(GetCurrentProcess(), &base, 0, &sz, MEM_COMMIT, PAGE_READWRITE);
            }
            snprintf(val, sizeof(val), "cd:%u:%u", sl, decommit);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        } else if (op == 5) {
            /* NtCreateSection (pagefile-backed) */
            uint32_t si = rng_u32(2);
            uint32_t pages = 1 + rng_u32(3);
            if (sec[si]) { pNtClose(sec[si]); sec[si] = NULL; }
            LARGE_INTEGER maxsz;
            maxsz.QuadPart = (LONGLONG)pages * 4096;
            HANDLE sh = NULL;
            NTSTATUS st = pNtCreateSection(&sh, SECTION_ALL_ACCESS, NULL, &maxsz,
                                           PAGE_READWRITE, SEC_COMMIT, NULL);
            if (NT_SUCCESS(st)) sec[si] = sh;
            snprintf(val, sizeof(val), "csec:%u:%u", si, pages);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d", sh != NULL);
        } else if (op == 6) {
            /* NtMapViewOfSection */
            uint32_t si = rng_u32(2);
            uint32_t vi = rng_u32(2);
            uint32_t pi = rng_u32(4);
            if (view[vi]) { pNtUnmapViewOfSection(GetCurrentProcess(), view[vi]); view[vi] = NULL; vsz[vi] = 0; }
            PVOID base = NULL;
            SIZE_T sz = 0;
            HANDLE sh = sec[si] ? sec[si] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtMapViewOfSection(sh, GetCurrentProcess(), &base, 0, 0, NULL, &sz, 2, 0, prots[pi]);
            if (NT_SUCCESS(st)) { view[vi] = base; vsz[vi] = sz; }
            snprintf(val, sizeof(val), "map:%u:%u:%u", si, vi, pi);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "sz=%lu", NT_SUCCESS(st) ? (unsigned long)sz : 0UL);
        } else if (op == 7) {
            /* NtWriteVirtualMemory / NtReadVirtualMemory on mapped view (tests COW + cross-view) */
            uint32_t vi = rng_u32(2);
            uint32_t wr = rng_u32(2);
            uint32_t off = rng_u32(64);
            uint8_t buf[16];
            for (int i = 0; i < 16; i++) buf[i] = (uint8_t)rng_u32(256);
            SIZE_T xfer = 0;
            PVOID target = view[vi] ? (PVOID)((uint8_t *)view[vi] + off) : (PVOID)(uintptr_t)0x1000;
            NTSTATUS st;
            if (wr) {
                st = pNtWriteVirtualMemory(GetCurrentProcess(), target, buf, 16, &xfer);
                snprintf(val, sizeof(val), "vwr:%u", vi);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "x=%lu", NT_SUCCESS(st) ? (unsigned long)xfer : 0UL);
            } else {
                memset(buf, 0x55, sizeof(buf));
                st = pNtReadVirtualMemory(GetCurrentProcess(), target, buf, 16, &xfer);
                uint32_t crc = (NT_SUCCESS(st) && xfer == 16) ? crc32_buf(buf, 16) : 0u;
                snprintf(val, sizeof(val), "vrd:%u", vi);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "x=%lu,crc=%08X", NT_SUCCESS(st) ? (unsigned long)xfer : 0UL, crc);
            }
        } else if (op == 8) {
            /* NtQuerySection / NtExtendSection */
            uint32_t si = rng_u32(2);
            uint32_t ext = rng_u32(2);
            HANDLE sh = sec[si] ? sec[si] : (HANDLE)(uintptr_t)0xBAD0;
            if (!ext) {
                SECTION_BASIC_INFO_T sbi;
                memset(&sbi, 0, sizeof(sbi));
                SIZE_T ret = 0;
                NTSTATUS st = pNtQuerySection(sh, 0, &sbi, sizeof(sbi), &ret);
                snprintf(val, sizeof(val), "qsec:%u", si);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "attr=0x%lX,max=%lld",
                         NT_SUCCESS(st) ? (unsigned long)sbi.AllocationAttributes : 0UL,
                         NT_SUCCESS(st) ? (long long)sbi.MaximumSize.QuadPart : 0LL);
            } else {
                uint32_t pages = 2 + rng_u32(4);
                LARGE_INTEGER ns;
                ns.QuadPart = (LONGLONG)pages * 4096;
                NTSTATUS st = pNtExtendSection(sh, &ns);
                snprintf(val, sizeof(val), "esec:%u:%u", si, pages);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "sz=%lld", NT_SUCCESS(st) ? (long long)ns.QuadPart : 0LL);
            }
        } else {
            /* NtUnmapViewOfSection */
            uint32_t vi = rng_u32(2);
            PVOID b = view[vi];
            view[vi] = NULL; vsz[vi] = 0;
            NTSTATUS st = pNtUnmapViewOfSection(GetCurrentProcess(), b ? b : (PVOID)(uintptr_t)0x1000);
            snprintf(val, sizeof(val), "umap:%u", vi);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "had=%d", b != NULL);
        }
        emit(key, val, err, extra);
    }

    for (int i = 0; i < 2; i++) {
        if (view[i]) pNtUnmapViewOfSection(GetCurrentProcess(), view[i]);
        if (sec[i]) pNtClose(sec[i]);
    }
    for (int i = 0; i < 3; i++) {
        if (vm[i]) {
            SIZE_T rz = 0;
            pNtFreeVirtualMemory(GetCurrentProcess(), &vm[i], &rz, MEM_RELEASE);
        }
    }
}

/* =========================================================================
 * DOMAIN 3: Native Sync, Handles & Object Namespace (200 steps)
 * ========================================================================= */
static void fuzz_ntobj(void)
{
    HANDLE oh[6] = { NULL, NULL, NULL, NULL, NULL, NULL };
    uint8_t otype[6] = { 0, 0, 0, 0, 0, 0 }; /* 1=event, 2=mutant, 3=sem */
    uint8_t oprot[6] = { 0, 0, 0, 0, 0, 0 };

    HANDLE dir_h = NULL;
    OBJECT_ATTRIBUTES_T doa;
    init_oa(&doa, NULL, NULL, OBJ_CASE_INSENSITIVE);
    pNtCreateDirectoryObject(&dir_h, DIRECTORY_ALL_ACCESS, &doa);
    HANDLE sym[2] = { NULL, NULL };
    static const WCHAR *sym_names[2] = { L"SymA", L"SymB" };
    static const WCHAR *sym_targets[2] = { L"\\Device\\Null", L"\\??\\C:" };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.ntobj.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t sl = rng_u32(6);

        if (op == 0) {
            /* Create Event / Mutant / Semaphore */
            if (oh[sl]) {
                if (oprot[sl]) {
                    OBJECT_HANDLE_FLAG_INFO_T fi = { FALSE, FALSE };
                    pNtSetInformationObject(oh[sl], 4, &fi, sizeof(fi));
                    oprot[sl] = 0;
                }
                pNtClose(oh[sl]); oh[sl] = NULL; otype[sl] = 0;
            }
            uint32_t kind = rng_u32(3);
            uint32_t p1 = rng_u32(2);
            uint32_t p2 = rng_u32(3);
            HANDLE h = NULL;
            NTSTATUS st;
            if (kind == 0) {
                st = pNtCreateEvent(&h, EVENT_ALL_ACCESS, NULL, p1, (BOOLEAN)(p2 & 1));
            } else if (kind == 1) {
                st = pNtCreateMutant(&h, MUTANT_ALL_ACCESS, NULL, (BOOLEAN)p1);
            } else {
                LONG maxc = (LONG)(1 + p2);
                LONG initc = (LONG)(p1 ? maxc : 0);
                st = pNtCreateSemaphore(&h, SEMAPHORE_ALL_ACCESS, NULL, initc, maxc);
            }
            if (NT_SUCCESS(st)) { oh[sl] = h; otype[sl] = (uint8_t)(kind + 1); }
            snprintf(val, sizeof(val), "mk:%u:%u", sl, kind);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d", h != NULL);
        } else if (op == 1) {
            /* Signal/Release/Reset/Clear/Pulse depending on slot or cross-type! */
            uint32_t sub = rng_u32(5);
            HANDLE h = oh[sl] ? oh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            LONG prev = -99;
            NTSTATUS st;
            if (sub == 0) st = pNtSetEvent(h, &prev);
            else if (sub == 1) st = pNtClearEvent(h);
            else if (sub == 2) st = pNtResetEvent(h, &prev);
            else if (sub == 3) st = pNtReleaseMutant(h, &prev);
            else st = pNtReleaseSemaphore(h, 1, &prev);
            snprintf(val, sizeof(val), "sig:%u:%u", sl, sub);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "prev=%ld", NT_SUCCESS(st) ? (long)prev : -99L);
        } else if (op == 2) {
            /* QueryEvent / QueryMutant / QuerySemaphore */
            uint32_t sub = rng_u32(3);
            HANDLE h = oh[sl] ? oh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            ULONG rlen = 0;
            if (sub == 0) {
                EVENT_BASIC_INFO_T ebi; memset(&ebi, 0, sizeof(ebi));
                NTSTATUS st = pNtQueryEvent(h, 0, &ebi, sizeof(ebi), &rlen);
                snprintf(val, sizeof(val), "qe:%u", sl);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "ty=%lu,st=%ld,rl=%lu",
                         NT_SUCCESS(st) ? (unsigned long)ebi.EventType : 0UL,
                         NT_SUCCESS(st) ? (long)ebi.EventState : -1L, (unsigned long)rlen);
            } else if (sub == 1) {
                MUTANT_BASIC_INFO_T mbi; memset(&mbi, 0, sizeof(mbi));
                NTSTATUS st = pNtQueryMutant(h, 0, &mbi, sizeof(mbi), &rlen);
                snprintf(val, sizeof(val), "qm:%u", sl);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "c=%ld,own=%u,ab=%u",
                         NT_SUCCESS(st) ? (long)mbi.CurrentCount : -99L,
                         NT_SUCCESS(st) ? (unsigned)mbi.OwnedByCaller : 0U,
                         NT_SUCCESS(st) ? (unsigned)mbi.AbandonedState : 0U);
            } else {
                SEMAPHORE_BASIC_INFO_T sbi; memset(&sbi, 0, sizeof(sbi));
                NTSTATUS st = pNtQuerySemaphore(h, 0, &sbi, sizeof(sbi), &rlen);
                snprintf(val, sizeof(val), "qs:%u", sl);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "c=%ld,m=%ld",
                         NT_SUCCESS(st) ? (long)sbi.CurrentCount : -1L,
                         NT_SUCCESS(st) ? (long)sbi.MaximumCount : -1L);
            }
        } else if (op == 3) {
            /* NtWaitForSingleObject with 0 timeout */
            LARGE_INTEGER zero;
            zero.QuadPart = 0;
            HANDLE h = oh[sl] ? oh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtWaitForSingleObject(h, FALSE, &zero);
            snprintf(val, sizeof(val), "wt:%u", sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", st == 0 ? 1 : 0);
        } else if (op == 4) {
            /* NtDuplicateObject with restricted access */
            uint32_t dst = rng_u32(6);
            uint32_t same = rng_u32(2);
            ACCESS_MASK acc = same ? 0 : SYNCHRONIZE;
            ULONG opts = same ? DUPLICATE_SAME_ACCESS : 0;
            HANDLE src = oh[sl] ? oh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            HANDLE nh = NULL;
            NTSTATUS st = pNtDuplicateObject(GetCurrentProcess(), src, GetCurrentProcess(),
                                             &nh, acc, 0, opts);
            if (NT_SUCCESS(st)) {
                if (oh[dst]) {
                    if (oprot[dst]) {
                        OBJECT_HANDLE_FLAG_INFO_T fi = { FALSE, FALSE };
                        pNtSetInformationObject(oh[dst], 4, &fi, sizeof(fi));
                        oprot[dst] = 0;
                    }
                    pNtClose(oh[dst]);
                }
                oh[dst] = nh;
                otype[dst] = otype[sl];
                oprot[dst] = 0;
            }
            snprintf(val, sizeof(val), "dup:%u:%u:%u", sl, dst, same);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d", nh != NULL);
        } else if (op == 5) {
            /* NtSetInformationObject(ObjectHandleFlagInformation = 4) + NtQueryObject(4) */
            uint32_t inh = rng_u32(2);
            uint32_t prt = rng_u32(2);
            OBJECT_HANDLE_FLAG_INFO_T fi = { (BOOLEAN)inh, (BOOLEAN)prt };
            HANDLE h = oh[sl] ? oh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtSetInformationObject(h, 4, &fi, sizeof(fi));
            if (NT_SUCCESS(st) && oh[sl]) oprot[sl] = (uint8_t)prt;
            OBJECT_HANDLE_FLAG_INFO_T qfi = { 0, 0 };
            ULONG rlen = 0;
            NTSTATUS qst = pNtQueryObject(h, 4, &qfi, sizeof(qfi), &rlen);
            snprintf(val, sizeof(val), "hfl:%u:%u:%u", sl, inh, prt);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "q=0x%08lX,i=%u,p=%u",
                     (unsigned long)qst, (unsigned)qfi.Inherit, (unsigned)qfi.ProtectFromClose);
        } else if (op == 6) {
            /* NtQueryObject(ObjectBasicInformation = 0) */
            OBJECT_BASIC_INFO_T obi;
            memset(&obi, 0, sizeof(obi));
            ULONG rlen = 0;
            HANDLE h = oh[sl] ? oh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtQueryObject(h, 0, &obi, sizeof(obi), &rlen);
            snprintf(val, sizeof(val), "qob:%u", sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "acc=0x%08lX,rl=%lu",
                     NT_SUCCESS(st) ? (unsigned long)obi.GrantedAccess : 0UL, (unsigned long)rlen);
        } else if (op == 7) {
            /* NtCreateSymbolicLinkObject inside dir_h */
            uint32_t si = rng_u32(2);
            uint32_t ti = rng_u32(2);
            if (sym[si]) { pNtClose(sym[si]); sym[si] = NULL; }
            WCHAR nbuf[32], tbuf[32];
            wcscpy(nbuf, sym_names[si]);
            wcscpy(tbuf, sym_targets[ti]);
            UNICODE_STRING_T nus, tus;
            init_us(&nus, nbuf);
            init_us(&tus, tbuf);
            OBJECT_ATTRIBUTES_T oa;
            init_oa(&oa, dir_h, &nus, OBJ_CASE_INSENSITIVE);
            HANDLE sh = NULL;
            NTSTATUS st = pNtCreateSymbolicLinkObject(&sh, SYMBOLIC_LINK_ALL_ACCESS, &oa, &tus);
            if (NT_SUCCESS(st)) sym[si] = sh;
            snprintf(val, sizeof(val), "csym:%u:%u", si, ti);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d", sh != NULL);
        } else if (op == 8) {
            /* NtOpenSymbolicLinkObject + NtQuerySymbolicLinkObject */
            uint32_t si = rng_u32(2);
            WCHAR nbuf[32];
            wcscpy(nbuf, sym_names[si]);
            UNICODE_STRING_T nus;
            init_us(&nus, nbuf);
            OBJECT_ATTRIBUTES_T oa;
            init_oa(&oa, dir_h, &nus, OBJ_CASE_INSENSITIVE);
            HANDLE sh = NULL;
            NTSTATUS st = pNtOpenSymbolicLinkObject(&sh, SYMBOLIC_LINK_QUERY, &oa);
            WCHAR outbuf[64];
            memset(outbuf, 0, sizeof(outbuf));
            UNICODE_STRING_T outus = { 0, sizeof(outbuf), outbuf };
            ULONG rlen = 0;
            NTSTATUS qst = 0;
            uint32_t crc = 0;
            if (NT_SUCCESS(st) && sh) {
                qst = pNtQuerySymbolicLinkObject(sh, &outus, &rlen);
                if (NT_SUCCESS(qst) && outus.Length <= sizeof(outbuf))
                    crc = crc32_buf(outus.Buffer, outus.Length);
                pNtClose(sh);
            }
            snprintf(val, sizeof(val), "qsym:%u", si);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "q=0x%08lX,len=%u,crc=%08X",
                     (unsigned long)qst, (unsigned)outus.Length, crc);
        } else {
            /* NtClose (respecting ProtectFromClose test!) */
            HANDLE h = oh[sl];
            NTSTATUS st = h ? pNtClose(h) : pNtClose((HANDLE)(uintptr_t)0xBAD0);
            if (NT_SUCCESS(st)) { oh[sl] = NULL; otype[sl] = 0; oprot[sl] = 0; }
            snprintf(val, sizeof(val), "cl:%u", sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "had=%d", h != NULL);
        }
        emit(key, val, err, extra);
    }

    for (int i = 0; i < 6; i++) {
        if (oh[i]) {
            if (oprot[i]) {
                OBJECT_HANDLE_FLAG_INFO_T fi = { FALSE, FALSE };
                pNtSetInformationObject(oh[i], 4, &fi, sizeof(fi));
            }
            pNtClose(oh[i]);
        }
    }
    for (int i = 0; i < 2; i++) if (sym[i]) pNtClose(sym[i]);
    if (dir_h) pNtClose(dir_h);
}

/* =========================================================================
 * DOMAIN 4: Native Registry (200 steps)
 * ========================================================================= */
static void fuzz_ntreg(void)
{
    UNICODE_STRING_T cu = { 0, 0, NULL };
    if (!pRtlFormatCurrentUserKeyPath || !NT_SUCCESS(pRtlFormatCurrentUserKeyPath(&cu))) return;

    HANDLE hkcu = NULL;
    OBJECT_ATTRIBUTES_T oa0;
    init_oa(&oa0, NULL, &cu, OBJ_CASE_INSENSITIVE);
    pNtOpenKey(&hkcu, KEY_ALL_ACCESS, &oa0);
    if (pRtlFreeUnicodeString) pRtlFreeUnicodeString(&cu);

    WCHAR root_name[96];
    _snwprintf(root_name, 96, L"Software\\TitaniaFuzz41_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING_T rus;
    init_us(&rus, root_name);
    OBJECT_ATTRIBUTES_T roa;
    init_oa(&roa, hkcu, &rus, OBJ_CASE_INSENSITIVE);
    HANDLE root = NULL;
    ULONG disp0 = 0;
    pNtCreateKey(&root, KEY_ALL_ACCESS, &roa, 0, NULL, REG_OPTION_VOLATILE, &disp0);

    HANDLE kh[4] = { NULL, NULL, NULL, NULL };
    static const WCHAR *knames[3] = { L"Sub0", L"Sub1", L"Sub0\\Leaf" };
    static const WCHAR *vnames[3] = { L"ValA", L"ValB", L"" };
    static const ACCESS_MASK kaccs[4] = {
        KEY_ALL_ACCESS, KEY_READ, KEY_WRITE | DELETE, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS
    };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.ntreg.%03d", step);
        uint32_t op = rng_u32(9);
        uint32_t sl = rng_u32(4);

        if (op == 0) {
            /* NtCreateKey */
            if (kh[sl]) { pNtClose(kh[sl]); kh[sl] = NULL; }
            uint32_t ki = rng_u32(3);
            uint32_t ai = rng_u32(4);
            WCHAR nb[64];
            wcscpy(nb, knames[ki]);
            UNICODE_STRING_T us;
            init_us(&us, nb);
            OBJECT_ATTRIBUTES_T oa;
            init_oa(&oa, root, &us, OBJ_CASE_INSENSITIVE);
            HANDLE h = NULL;
            ULONG disp = 0;
            NTSTATUS st = pNtCreateKey(&h, kaccs[ai], &oa, 0, NULL, REG_OPTION_VOLATILE, &disp);
            if (NT_SUCCESS(st)) kh[sl] = h;
            snprintf(val, sizeof(val), "ck:%u:%u:%u", sl, ki, ai);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "disp=%lu", NT_SUCCESS(st) ? (unsigned long)disp : 0UL);
        } else if (op == 1) {
            /* NtOpenKeyEx */
            if (kh[sl]) { pNtClose(kh[sl]); kh[sl] = NULL; }
            uint32_t ki = rng_u32(3);
            uint32_t ai = rng_u32(4);
            WCHAR nb[64];
            wcscpy(nb, knames[ki]);
            UNICODE_STRING_T us;
            init_us(&us, nb);
            OBJECT_ATTRIBUTES_T oa;
            init_oa(&oa, root, &us, OBJ_CASE_INSENSITIVE);
            HANDLE h = NULL;
            NTSTATUS st = pNtOpenKeyEx(&h, kaccs[ai], &oa, 0);
            if (NT_SUCCESS(st)) kh[sl] = h;
            snprintf(val, sizeof(val), "ok:%u:%u:%u", sl, ki, ai);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d", h != NULL);
        } else if (op == 2) {
            /* NtSetValueKey */
            uint32_t vi = rng_u32(3);
            uint32_t ty = rng_u32(3);
            uint32_t dlen = (ty == 0) ? 4 : (1 + rng_u32(20));
            uint8_t data[32];
            for (uint32_t i = 0; i < dlen; i++) data[i] = (uint8_t)rng_u32(256);
            ULONG rtype = (ty == 0) ? REG_DWORD : (ty == 1) ? REG_BINARY : REG_SZ;
            if (rtype == REG_SZ) {
                dlen = (dlen & ~1u) + 2;
                for (uint32_t i = 0; i + 2 < dlen; i += 2) { data[i] = (uint8_t)('A' + (data[i] % 26)); data[i + 1] = 0; }
                data[dlen - 2] = 0; data[dlen - 1] = 0;
            }
            WCHAR vn[32];
            wcscpy(vn, vnames[vi]);
            UNICODE_STRING_T vus;
            init_us(&vus, vn);
            HANDLE h = kh[sl] ? kh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtSetValueKey(h, &vus, 0, rtype, data, dlen);
            snprintf(val, sizeof(val), "sv:%u:%u:%lu", sl, vi, (unsigned long)rtype);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        } else if (op == 3) {
            /* NtQueryValueKey (Partial=2 or Basic=0, normal or undersized) */
            uint32_t vi = rng_u32(3);
            uint32_t small = rng_u32(3);
            WCHAR vn[32];
            wcscpy(vn, vnames[vi]);
            UNICODE_STRING_T vus;
            init_us(&vus, vn);
            uint8_t qbuf[128];
            memset(qbuf, 0, sizeof(qbuf));
            ULONG buflen = (small == 0) ? 8 : (ULONG)sizeof(qbuf);
            ULONG rlen = 0;
            HANDLE h = kh[sl] ? kh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtQueryValueKey(h, &vus, 2, qbuf, buflen, &rlen);
            uint32_t crc = 0;
            ULONG rty = 0, dlen = 0;
            if (NT_SUCCESS(st)) {
                KEY_VALUE_PARTIAL_INFO_T *pi = (KEY_VALUE_PARTIAL_INFO_T *)qbuf;
                rty = pi->Type;
                dlen = pi->DataLength;
                if (dlen <= 96) crc = crc32_buf(pi->Data, dlen);
            }
            snprintf(val, sizeof(val), "qv:%u:%u:%u", sl, vi, small == 0);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "rl=%lu,ty=%lu,dl=%lu,crc=%08X",
                     (unsigned long)rlen, (unsigned long)rty, (unsigned long)dlen, crc);
        } else if (op == 4) {
            /* NtDeleteValueKey */
            uint32_t vi = rng_u32(3);
            WCHAR vn[32];
            wcscpy(vn, vnames[vi]);
            UNICODE_STRING_T vus;
            init_us(&vus, vn);
            HANDLE h = kh[sl] ? kh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtDeleteValueKey(h, &vus);
            snprintf(val, sizeof(val), "dv:%u:%u", sl, vi);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        } else if (op == 5) {
            /* NtQueryKey (KeyFullInformation = 2) */
            uint8_t qbuf[128];
            memset(qbuf, 0, sizeof(qbuf));
            ULONG rlen = 0;
            HANDLE h = kh[sl] ? kh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtQueryKey(h, 2, qbuf, sizeof(qbuf), &rlen);
            KEY_FULL_INFO_T *fi = (KEY_FULL_INFO_T *)qbuf;
            snprintf(val, sizeof(val), "qk:%u", sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "sk=%lu,v=%lu",
                     NT_SUCCESS(st) ? (unsigned long)fi->SubKeys : 0UL,
                     NT_SUCCESS(st) ? (unsigned long)fi->Values : 0UL);
        } else if (op == 6) {
            /* NtEnumerateKey / NtEnumerateValueKey */
            uint32_t do_val = rng_u32(2);
            uint32_t idx = rng_u32(3);
            uint8_t qbuf[128];
            memset(qbuf, 0, sizeof(qbuf));
            ULONG rlen = 0;
            HANDLE h = kh[sl] ? kh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            if (!do_val) {
                NTSTATUS st = pNtEnumerateKey(h, idx, 0, qbuf, sizeof(qbuf), &rlen);
                KEY_BASIC_INFO_T *bi = (KEY_BASIC_INFO_T *)qbuf;
                uint32_t crc = (NT_SUCCESS(st) && bi->NameLength <= 64) ? crc32_buf(bi->Name, bi->NameLength) : 0u;
                snprintf(val, sizeof(val), "ek:%u:%u", sl, idx);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "nl=%lu,crc=%08X", NT_SUCCESS(st) ? (unsigned long)bi->NameLength : 0UL, crc);
            } else {
                NTSTATUS st = pNtEnumerateValueKey(h, idx, 0, qbuf, sizeof(qbuf), &rlen);
                KEY_VALUE_BASIC_INFO_T *bi = (KEY_VALUE_BASIC_INFO_T *)qbuf;
                uint32_t crc = (NT_SUCCESS(st) && bi->NameLength <= 64) ? crc32_buf(bi->Name, bi->NameLength) : 0u;
                snprintf(val, sizeof(val), "ev:%u:%u", sl, idx);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "ty=%lu,nl=%lu,crc=%08X",
                         NT_SUCCESS(st) ? (unsigned long)bi->Type : 0UL,
                         NT_SUCCESS(st) ? (unsigned long)bi->NameLength : 0UL, crc);
            }
        } else if (op == 7) {
            /* NtDeleteKey */
            HANDLE h = kh[sl] ? kh[sl] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtDeleteKey(h);
            snprintf(val, sizeof(val), "dk:%u", sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        } else {
            /* NtClose */
            HANDLE h = kh[sl];
            kh[sl] = NULL;
            NTSTATUS st = h ? pNtClose(h) : pNtClose((HANDLE)(uintptr_t)0xBAD0);
            snprintf(val, sizeof(val), "cl:%u", sl);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "had=%d", h != NULL);
        }
        emit(key, val, err, extra);
    }

    for (int i = 0; i < 4; i++) if (kh[i]) pNtClose(kh[i]);
    /* Clean up Sub0\Leaf, Sub0, Sub1, root */
    static const WCHAR *del_order[3] = { L"Sub0\\Leaf", L"Sub0", L"Sub1" };
    for (int i = 0; i < 3; i++) {
        WCHAR nb[64]; wcscpy(nb, del_order[i]);
        UNICODE_STRING_T us; init_us(&us, nb);
        OBJECT_ATTRIBUTES_T oa; init_oa(&oa, root, &us, OBJ_CASE_INSENSITIVE);
        HANDLE dh = NULL;
        if (NT_SUCCESS(pNtOpenKey(&dh, DELETE, &oa)) && dh) {
            pNtDeleteKey(dh);
            pNtClose(dh);
        }
    }
    if (root) { pNtDeleteKey(root); pNtClose(root); }
    if (hkcu) pNtClose(hkcu);
}

/* =========================================================================
 * DOMAIN 5: Native Process, Thread, Token, System & IOCP (200 steps)
 * ========================================================================= */
static void fuzz_ntproc(void)
{
    HANDLE iocp[2] = { NULL, NULL };
    HANDLE tok[2] = { NULL, NULL };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.ntproc.%03d", step);
        uint32_t op = rng_u32(9);

        if (op == 0) {
            /* NtQueryInformationProcess */
            uint32_t kind = rng_u32(6);
            uint8_t buf[128];
            memset(buf, 0, sizeof(buf));
            ULONG rlen = 0;
            ULONG cls = (kind == 0) ? 0  /* ProcessBasicInformation */
                      : (kind == 1) ? 7  /* ProcessDebugPort */
                      : (kind == 2) ? 26 /* ProcessWow64Information */
                      : (kind == 3) ? 31 /* ProcessDebugFlags */
                      : (kind == 4) ? 0  /* undersized BasicInfo */
                                    : 9999; /* invalid class */
            ULONG blen = (kind == 0) ? (ULONG)sizeof(PROCESS_BASIC_INFO_T)
                       : (kind == 1) ? (ULONG)sizeof(ULONG_PTR)
                       : (kind == 2) ? (ULONG)sizeof(ULONG_PTR)
                       : (kind == 3) ? (ULONG)sizeof(ULONG)
                       : (kind == 4) ? 8
                                     : 16;
            NTSTATUS st = pNtQueryInformationProcess(GetCurrentProcess(), cls, buf, blen, &rlen);
            snprintf(val, sizeof(val), "qip:%u", kind);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            if (NT_SUCCESS(st) && kind == 0) {
                PROCESS_BASIC_INFO_T *pbi = (PROCESS_BASIC_INFO_T *)buf;
                snprintf(extra, sizeof(extra), "ex=0x%lX,peb=%d,rl=%lu",
                         (unsigned long)pbi->ExitStatus, pbi->PebBaseAddress != NULL, (unsigned long)rlen);
            } else if (NT_SUCCESS(st) && kind == 1) {
                snprintf(extra, sizeof(extra), "dp=%d,rl=%lu", (*(ULONG_PTR *)buf) != 0, (unsigned long)rlen);
            } else if (NT_SUCCESS(st) && kind == 2) {
                snprintf(extra, sizeof(extra), "w64=%d,rl=%lu", (*(ULONG_PTR *)buf) != 0, (unsigned long)rlen);
            } else if (NT_SUCCESS(st) && kind == 3) {
                snprintf(extra, sizeof(extra), "df=%lu,rl=%lu", (unsigned long)(*(ULONG *)buf), (unsigned long)rlen);
            } else {
                snprintf(extra, sizeof(extra), "rl=%lu", (unsigned long)rlen);
            }
        } else if (op == 1) {
            /* NtQueryInformationThread */
            uint32_t kind = rng_u32(4);
            uint8_t buf[128];
            memset(buf, 0, sizeof(buf));
            ULONG rlen = 0;
            ULONG cls = (kind == 0) ? 0  /* ThreadBasicInformation */
                      : (kind == 1) ? 16 /* ThreadIsIoPending */
                      : (kind == 2) ? 0  /* undersized */
                                    : 9999;
            ULONG blen = (kind == 0) ? (ULONG)sizeof(THREAD_BASIC_INFO_T)
                       : (kind == 1) ? (ULONG)sizeof(ULONG)
                       : (kind == 2) ? 8
                                     : 16;
            NTSTATUS st = pNtQueryInformationThread(GetCurrentThread(), cls, buf, blen, &rlen);
            snprintf(val, sizeof(val), "qit:%u", kind);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            if (NT_SUCCESS(st) && kind == 0) {
                THREAD_BASIC_INFO_T *tbi = (THREAD_BASIC_INFO_T *)buf;
                snprintf(extra, sizeof(extra), "ex=0x%lX,teb=%d,rl=%lu",
                         (unsigned long)tbi->ExitStatus, tbi->TebBaseAddress != NULL, (unsigned long)rlen);
            } else if (NT_SUCCESS(st) && kind == 1) {
                snprintf(extra, sizeof(extra), "iop=%lu,rl=%lu", (unsigned long)(*(ULONG *)buf), (unsigned long)rlen);
            } else {
                snprintf(extra, sizeof(extra), "rl=%lu", (unsigned long)rlen);
            }
        } else if (op == 2) {
            /* NtOpenProcessTokenEx + NtDuplicateToken */
            uint32_t ti = rng_u32(2);
            uint32_t dup = rng_u32(2);
            if (tok[ti]) { pNtClose(tok[ti]); tok[ti] = NULL; }
            HANDLE h = NULL;
            NTSTATUS st;
            if (!dup || !tok[1 - ti]) {
                st = pNtOpenProcessTokenEx(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, 0, &h);
            } else {
                SECURITY_QUALITY_OF_SERVICE sqos;
                memset(&sqos, 0, sizeof(sqos));
                sqos.Length = sizeof(sqos);
                sqos.ImpersonationLevel = SecurityImpersonation;
                sqos.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING;
                OBJECT_ATTRIBUTES_T oa;
                init_oa(&oa, NULL, NULL, 0);
                oa.SecurityQualityOfService = &sqos;
                st = pNtDuplicateToken(tok[1 - ti], TOKEN_QUERY, &oa, FALSE, TokenImpersonation, &h);
            }
            if (NT_SUCCESS(st)) tok[ti] = h;
            snprintf(val, sizeof(val), "tok:%u:%u", ti, dup);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d", h != NULL);
        } else if (op == 3) {
            /* NtQueryInformationToken */
            uint32_t ti = rng_u32(2);
            uint32_t kind = rng_u32(4);
            uint8_t buf[128];
            memset(buf, 0, sizeof(buf));
            ULONG rlen = 0;
            HANDLE h = tok[ti] ? tok[ti] : (HANDLE)(uintptr_t)0xBAD0;
            TOKEN_INFORMATION_CLASS cls = (kind == 0) ? TokenType
                                        : (kind == 1) ? TokenImpersonationLevel
                                        : (kind == 2) ? TokenType
                                                      : TokenStatistics;
            ULONG blen = (kind == 2) ? 2 : (kind == 3) ? (ULONG)sizeof(TOKEN_STATISTICS) : (ULONG)sizeof(ULONG);
            NTSTATUS st = pNtQueryInformationToken(h, cls, buf, blen, &rlen);
            snprintf(val, sizeof(val), "qtk:%u:%u", ti, kind);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            if (NT_SUCCESS(st) && (kind == 0 || kind == 1)) {
                snprintf(extra, sizeof(extra), "v=%lu,rl=%lu", (unsigned long)(*(ULONG *)buf), (unsigned long)rlen);
            } else if (NT_SUCCESS(st) && kind == 3) {
                TOKEN_STATISTICS *ts = (TOKEN_STATISTICS *)buf;
                snprintf(extra, sizeof(extra), "ty=%u,rl=%lu", (unsigned)ts->TokenType, (unsigned long)rlen);
            } else {
                snprintf(extra, sizeof(extra), "rl=%lu", (unsigned long)rlen);
            }
        } else if (op == 4) {
            /* NtQuerySystemInformation (SystemBasicInformation=0, undersized, invalid) */
            uint32_t kind = rng_u32(3);
            uint8_t buf[128];
            memset(buf, 0, sizeof(buf));
            ULONG rlen = 0;
            ULONG cls = (kind == 2) ? 9999 : 0;
            ULONG blen = (kind == 0) ? (ULONG)sizeof(SYSTEM_BASIC_INFO_T) : (kind == 1) ? 8 : 16;
            NTSTATUS st = pNtQuerySystemInformation(cls, buf, blen, &rlen);
            snprintf(val, sizeof(val), "qsi:%u", kind);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            if (NT_SUCCESS(st) && kind == 0) {
                SYSTEM_BASIC_INFO_T *sbi = (SYSTEM_BASIC_INFO_T *)buf;
                snprintf(extra, sizeof(extra), "pg=%lu,ag=%lu,rl=%lu",
                         (unsigned long)sbi->PageSize, (unsigned long)sbi->AllocationGranularity, (unsigned long)rlen);
            } else {
                snprintf(extra, sizeof(extra), "rl=%lu", (unsigned long)rlen);
            }
        } else if (op == 5) {
            /* NtCreateIoCompletion */
            uint32_t ii = rng_u32(2);
            if (iocp[ii]) { pNtClose(iocp[ii]); iocp[ii] = NULL; }
            HANDLE h = NULL;
            NTSTATUS st = pNtCreateIoCompletion(&h, IO_COMPLETION_ALL_ACCESS, NULL, 1);
            if (NT_SUCCESS(st)) iocp[ii] = h;
            snprintf(val, sizeof(val), "ciocp:%u", ii);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "h=%d", h != NULL);
        } else if (op == 6) {
            /* NtSetIoCompletion */
            uint32_t ii = rng_u32(2);
            uint32_t k = rng_u32(1000);
            uint32_t inf = rng_u32(1000);
            HANDLE h = iocp[ii] ? iocp[ii] : (HANDLE)(uintptr_t)0xBAD0;
            NTSTATUS st = pNtSetIoCompletion(h, (ULONG_PTR)k, (PVOID)(uintptr_t)(k + 1), 0, (ULONG_PTR)inf);
            snprintf(val, sizeof(val), "siocp:%u", ii);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
            snprintf(extra, sizeof(extra), "ok=%d", NT_SUCCESS(st) ? 1 : 0);
        } else if (op == 7) {
            /* NtRemoveIoCompletion (0 timeout) + NtQueryIoCompletion */
            uint32_t ii = rng_u32(2);
            uint32_t do_q = rng_u32(2);
            HANDLE h = iocp[ii] ? iocp[ii] : (HANDLE)(uintptr_t)0xBAD0;
            if (!do_q) {
                ULONG_PTR ck = 0;
                PVOID apc = NULL;
                IO_STATUS_BLOCK_T io;
                memset(&io, 0, sizeof(io));
                LARGE_INTEGER zero;
                zero.QuadPart = 0;
                NTSTATUS st = pNtRemoveIoCompletion(h, &ck, &apc, &io, &zero);
                snprintf(val, sizeof(val), "riocp:%u", ii);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "k=%lu,inf=%lu",
                         st == 0 ? (unsigned long)ck : 0UL, st == 0 ? (unsigned long)io.Information : 0UL);
            } else {
                IO_COMPLETION_BASIC_INFO_T cbi = { -1 };
                ULONG rlen = 0;
                NTSTATUS st = pNtQueryIoCompletion(h, 0, &cbi, sizeof(cbi), &rlen);
                snprintf(val, sizeof(val), "qiocp:%u", ii);
                snprintf(err, sizeof(err), "0x%08lX", (unsigned long)st);
                snprintf(extra, sizeof(extra), "d=%ld,rl=%lu",
                         NT_SUCCESS(st) ? (long)cbi.Depth : -1L, (unsigned long)rlen);
            }
        } else {
            /* NtAllocateLocallyUniqueId: verify monotonic uniqueness across two calls */
            LUID a = { 0, 0 }, b = { 0, 0 };
            NTSTATUS s1 = pNtAllocateLocallyUniqueId(&a);
            NTSTATUS s2 = pNtAllocateLocallyUniqueId(&b);
            int diff = (a.LowPart != b.LowPart || a.HighPart != b.HighPart) ? 1 : 0;
            snprintf(val, sizeof(val), "luid");
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)(NT_SUCCESS(s1) ? s2 : s1));
            snprintf(extra, sizeof(extra), "diff=%d", diff);
        }
        emit(key, val, err, extra);
    }

    for (int i = 0; i < 2; i++) {
        if (iocp[i]) pNtClose(iocp[i]);
        if (tok[i]) pNtClose(tok[i]);
    }
}

int main(void)
{
    load_ntdll();
    fuzz_ntfile();
    fuzz_ntvm();
    fuzz_ntobj();
    fuzz_ntreg();
    fuzz_ntproc();
    return 0;
}
