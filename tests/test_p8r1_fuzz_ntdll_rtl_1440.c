/*
 * Phase 8 Pass 2 Suite 1 (p8r1): 3-Stage Win11 26100 vs Titania Differential Fuzzer
 * Uncovered / Shallow NTDLL RTL / NT Objects / KTM / TxF / IoRing / WNF (30 target src/ files).
 *
 * Pools:
 *   rtl_ds  - RTL AVL/Splay/Generic/RB trees, RangeLists, BitMaps, Atom/Prefix tables,
 *             RTL_MEMORY_STREAM, Rtl*PropertySet, LZNT1 compression, HandleTable,
 *             rtl_path / ntdll_rtl_str_ext / rtl_env / rtl_sync / rtl_ext / ntdll_largeint / ntdll_crt.
 *   nt_obj  - NtCreate/Open/QueryDirectoryObject, NtCreate/Open/QuerySymbolicLinkObject,
 *             NtCreate/Open/Extend/Query/Map/UnmapSection, NtAllocate/Query/FreeVirtualMemory,
 *             NtCreate/Set/CancelTimer2, NtCreate/SetIRTimer, NtCreate/Query/Set/ShutdownWorkerFactory,
 *             NtQuerySystemInformation(Ex), NtPowerInformation, ntdll_thread, ntdll_ldr,
 *             ntdll_sec_ext (SID/ACL/access), ntdll_csr, ntdll_sysadmin_syscalls.
 *   ktm_txf - ktmw32 (Create/Commit/Rollback/Get/SetTransactionInformation/Id/Open, CreateTM) +
 *             ntdll_ktm_syscalls (NtCreate/Query/Commit/RollbackTransaction, NtCreateTM/RM),
 *             TxF (CreateFileTransactedW / CreateDirectoryTransactedW / DeleteFileTransactedW),
 *             IoRing (QueryIoRingCapabilities / CreateIoRing / BuildIoRingReadFile / WriteFile /
 *             SubmitIoRing / PopIoRingCompletion / CloseIoRing) + FILE_FLAG_OVERLAPPED I/O (uring),
 *             WNF (NtCreate/Query/Update/DeleteWnfStateName/Data), ntdll_prof_enclave & instrcb/syscall probes.
 *
 * Stages:
 *   Stage 1 (seed=0):     Deterministic parameter & boundary sweeps (all bad-ptr probes in SF_TRY).
 *   Stage 2 (seeds=16):   Stateful multi-step lifecycles (24 steps/seed default, 0 leaks).
 *   Stage 3A (seeds=16):  Mutated structured blobs via sf_mutate_blob.
 *   Stage 3B (step=9999): Short MT concurrency burst (3 threads, 100ms, single ok=1 DIFF line).
 */

#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u

#include "seq_fuzz_common.h"
#include <wchar.h>

/* =========================================================================
 * Portable ABI Structs (x64 & i386 & MSVC)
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

typedef struct P8_OBJECT_ATTRIBUTES {
    ULONG              Length;
    HANDLE             RootDirectory;
    P8_UNICODE_STRING *ObjectName;
    ULONG              Attributes;
    PVOID              SecurityDescriptor;
    PVOID              SecurityQualityOfService;
} P8_OBJECT_ATTRIBUTES;

typedef struct P8_IO_STATUS_BLOCK {
    union { P8_NTSTATUS Status; PVOID Pointer; } u;
    ULONG_PTR Information;
} P8_IO_STATUS_BLOCK;

typedef struct P8_TIME_FIELDS {
    SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday;
} P8_TIME_FIELDS;

/* RTL Splay / Generic / AVL / RB Trees */
typedef struct P8_SPLAY_LINKS {
    struct P8_SPLAY_LINKS *Parent;
    struct P8_SPLAY_LINKS *LeftChild;
    struct P8_SPLAY_LINKS *RightChild;
} P8_SPLAY_LINKS;

typedef struct P8_GENERIC_TABLE P8_GENERIC_TABLE;
typedef int   (WINAPI *pfn_GenCmp)(P8_GENERIC_TABLE *, PVOID, PVOID);
typedef PVOID (WINAPI *pfn_GenAlloc)(P8_GENERIC_TABLE *, ULONG);
typedef VOID  (WINAPI *pfn_GenFree)(P8_GENERIC_TABLE *, PVOID);

struct P8_GENERIC_TABLE {
    P8_SPLAY_LINKS *TableRoot;
    LIST_ENTRY      InsertOrderList;
    LIST_ENTRY     *OrderedPointer;
    ULONG           WhichOrderedElement;
    ULONG           NumberGenericTableElements;
    pfn_GenCmp      CompareRoutine;
    pfn_GenAlloc    AllocateRoutine;
    pfn_GenFree     FreeRoutine;
    PVOID           TableContext;
};

typedef struct P8_BALANCED_LINKS {
    struct P8_BALANCED_LINKS *Parent;
    struct P8_BALANCED_LINKS *LeftChild;
    struct P8_BALANCED_LINKS *RightChild;
    CHAR                      Balance;
    UCHAR                     Reserved[3];
} P8_BALANCED_LINKS;

typedef struct P8_AVL_TABLE P8_AVL_TABLE;
typedef int   (WINAPI *pfn_AvlCmp)(P8_AVL_TABLE *, PVOID, PVOID);
typedef PVOID (WINAPI *pfn_AvlAlloc)(P8_AVL_TABLE *, ULONG);
typedef VOID  (WINAPI *pfn_AvlFree)(P8_AVL_TABLE *, PVOID);

struct P8_AVL_TABLE {
    P8_BALANCED_LINKS BalancedRoot;
    PVOID             OrderedPointer;
    ULONG             WhichOrderedElement;
    ULONG             NumberGenericTableElements;
    ULONG             DepthOfTree;
    P8_BALANCED_LINKS *RestartKey;
    ULONG             DeleteCount;
    pfn_AvlCmp        CompareRoutine;
    pfn_AvlAlloc      AllocateRoutine;
    pfn_AvlFree       FreeRoutine;
    PVOID             TableContext;
};

typedef struct P8_RB_NODE {
    struct P8_RB_NODE *Left;
    struct P8_RB_NODE *Right;
    ULONG_PTR          ParentValue;
} P8_RB_NODE;

typedef struct P8_RB_TREE {
    P8_RB_NODE *Root;
    P8_RB_NODE *Min;
} P8_RB_TREE;

/* RangeList */
typedef struct P8_RTL_RANGE {
    ULONGLONG Start;
    ULONGLONG End;
    PVOID     UserData;
    PVOID     Owner;
    UCHAR     Attributes;
    UCHAR     Flags;
    UCHAR     Pad[6];
} P8_RTL_RANGE;

typedef struct P8_RTL_RANGE_LIST {
    LIST_ENTRY ListHead;
    ULONG      Flags;
    ULONG      Count;
    ULONG      Stamp;
} P8_RTL_RANGE_LIST;

typedef struct P8_RTL_RANGE_ITER {
    LIST_ENTRY *RangeListHead;
    LIST_ENTRY *MergedHead;
    PVOID       Current;
    ULONG       Stamp;
} P8_RTL_RANGE_ITER;

typedef struct P8_RTL_BITMAP {
    ULONG  SizeOfBitMap;
    ULONG *Buffer;
} P8_RTL_BITMAP;

/* PrefixTable */
typedef struct P8_PREFIX_ENTRY {
    SHORT                    NodeTypeCode;
    SHORT                    NameLength;
    struct P8_PREFIX_ENTRY  *NextPrefixTree;
    P8_SPLAY_LINKS           Links;
    P8_ANSI_STRING          *Prefix;
} P8_PREFIX_ENTRY;

typedef struct P8_PREFIX_TABLE {
    SHORT            NodeTypeCode;
    SHORT            NameLength;
    P8_PREFIX_ENTRY *NextPrefixTree;
} P8_PREFIX_TABLE;

/* HandleTable */
typedef struct P8_RTL_HANDLE_ENTRY {
    struct P8_RTL_HANDLE_ENTRY *NextFree;
} P8_RTL_HANDLE_ENTRY;

typedef struct P8_RTL_HANDLE_TABLE {
    ULONG                MaximumNumberOfHandles;
    ULONG                SizeOfHandleTableEntry;
    ULONG                Reserved[2];
    P8_RTL_HANDLE_ENTRY *FreeHandles;
    P8_RTL_HANDLE_ENTRY *CommittedHandles;
    P8_RTL_HANDLE_ENTRY *UnCommittedHandles;
    P8_RTL_HANDLE_ENTRY *MaxReservedHandles;
} P8_RTL_HANDLE_TABLE;

/* RTL_RESOURCE */
typedef struct P8_RTL_RESOURCE {
    RTL_CRITICAL_SECTION Lock;
    HANDLE               SharedSemaphore;
    ULONG                SharedWaiters;
    HANDLE               ExclusiveSemaphore;
    ULONG                ExclusiveWaiters;
    LONG                 NumberActive;
    HANDLE               OwningThread;
    ULONG                TimeoutBoost;
    PVOID                DebugInfo;
} P8_RTL_RESOURCE;

/* RTL_MEMORY_STREAM & IStream */
typedef struct P8_STATSTG {
    WCHAR   *pwcsName;
    DWORD    type;
    uint64_t cbSize;
    FILETIME mtime;
    FILETIME ctime;
    FILETIME atime;
    DWORD    grfMode;
    DWORD    grfLocksSupported;
    GUID     clsid;
    DWORD    grfStateBits;
    DWORD    reserved;
} P8_STATSTG;

typedef struct P8_ISTREAM P8_ISTREAM;
typedef struct P8_ISTREAM_VTBL {
    HRESULT (WINAPI *QueryInterface)(P8_ISTREAM *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(P8_ISTREAM *);
    ULONG   (WINAPI *Release)(P8_ISTREAM *);
    HRESULT (WINAPI *Read)(P8_ISTREAM *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(P8_ISTREAM *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(P8_ISTREAM *, int64_t, DWORD, uint64_t *);
    HRESULT (WINAPI *SetSize)(P8_ISTREAM *, uint64_t);
    HRESULT (WINAPI *CopyTo)(P8_ISTREAM *, P8_ISTREAM *, uint64_t, uint64_t *, uint64_t *);
    HRESULT (WINAPI *Commit)(P8_ISTREAM *, DWORD);
    HRESULT (WINAPI *Revert)(P8_ISTREAM *);
    HRESULT (WINAPI *LockRegion)(P8_ISTREAM *, uint64_t, uint64_t, DWORD);
    HRESULT (WINAPI *UnlockRegion)(P8_ISTREAM *, uint64_t, uint64_t, DWORD);
    HRESULT (WINAPI *Stat)(P8_ISTREAM *, P8_STATSTG *, DWORD);
    HRESULT (WINAPI *Clone)(P8_ISTREAM *, P8_ISTREAM **);
} P8_ISTREAM_VTBL;

struct P8_ISTREAM { const P8_ISTREAM_VTBL *lpVtbl; };

typedef struct P8_RTL_MEMORY_STREAM {
    const P8_ISTREAM_VTBL *Vtbl;
    LONG                   RefCount;
    ULONG                  Flags;
    BYTE                  *Current;
    BYTE                  *Begin;
    BYTE                  *End;
    void                  *FinalRelease;
    HANDLE                 ProcessHandle;
} P8_RTL_MEMORY_STREAM;

/* PropertySet */
typedef struct P8_PROPVARIANT {
    USHORT vt, r1, r2, r3;
    union {
        LONG     lVal;
        ULONG    ulVal;
        uint64_t uhVal;
        char    *pszVal;
        WCHAR   *pwszVal;
        struct { ULONG cb; BYTE *p; } blob;
    } u;
} P8_PROPVARIANT;

/* NT Object / Timer2 / Section / WorkerFactory */
typedef struct P8_T2_SET_PARAMS {
    ULONG    Version;
    ULONG    Reserved;
    LONGLONG NoWakeTolerance;
} P8_T2_SET_PARAMS;

typedef struct P8_T2_CANCEL_PARAMS {
    ULONG Version;
    ULONG Reserved;
} P8_T2_CANCEL_PARAMS;

typedef struct P8_SECTION_BASIC_INFO {
    PVOID         BaseAddress;
    ULONG         AllocationAttributes;
    LARGE_INTEGER MaximumSize;
} P8_SECTION_BASIC_INFO;

typedef struct P8_WF_BASIC_INFO {
    LONGLONG Timeout;
    LONGLONG RetryTimeout;
    LONGLONG IdleTimeout;
    BOOLEAN  Paused;
    BOOLEAN  TimerSet;
    BOOLEAN  QueuedToExWorker;
    BOOLEAN  MayCreate;
    BOOLEAN  CreateInProgress;
    BOOLEAN  InsertedIntoQueue;
    BOOLEAN  Shutdown;
    ULONG    BindingCount;
    ULONG    ThreadMinimum;
    ULONG    ThreadMaximum;
    ULONG    PendingWorkerCount;
    ULONG    WaitingWorkerCount;
    ULONG    TotalWorkerCount;
    ULONG    ReleaseCount;
    LONGLONG InfiniteWaitGoal;
    PVOID    StartRoutine;
    PVOID    StartParameter;
    HANDLE   ProcessId;
    SIZE_T   StackReserve;
    SIZE_T   StackCommit;
    P8_NTSTATUS LastThreadCreationStatus;
} P8_WF_BASIC_INFO;

/* KTM / IoRing / InstrCb */
typedef struct P8_TX_BASIC_INFO {
    GUID  TransactionId;
    ULONG State;
    ULONG Outcome;
} P8_TX_BASIC_INFO;

typedef struct P8_IORING_CREATE_FLAGS {
    DWORD Required;
    DWORD Advisory;
} P8_IORING_CREATE_FLAGS;

typedef struct P8_IORING_CAPABILITIES {
    DWORD  MaxVersion;
    UINT32 MaxSubmissionQueueSize;
    UINT32 MaxCompletionQueueSize;
    DWORD  FeatureFlags;
} P8_IORING_CAPABILITIES;

typedef struct P8_IORING_INFO {
    DWORD                  IoRingVersion;
    P8_IORING_CREATE_FLAGS Flags;
    UINT32                 SubmissionQueueSize;
    UINT32                 CompletionQueueSize;
} P8_IORING_INFO;

typedef struct P8_IORING_HANDLE_REF {
    DWORD Kind;
    union { HANDLE Handle; UINT32 Index; } Handle;
} P8_IORING_HANDLE_REF;

typedef struct P8_IORING_BUFFER_REF {
    DWORD Kind;
    union { PVOID Address; struct { UINT32 Index; UINT32 Offset; } IndexAndOffset; } Buffer;
} P8_IORING_BUFFER_REF;

typedef struct P8_IORING_CQE {
    UINT_PTR  UserData;
    HRESULT   ResultCode;
    ULONG_PTR Information;
} P8_IORING_CQE;

typedef struct P8_INSTR_CB_INFO {
    ULONG Version;
    ULONG Reserved;
    PVOID Callback;
} P8_INSTR_CB_INFO;

/* Compile-time ABI sanity checks */
typedef char p8_chk_rg[(sizeof(P8_RTL_RANGE) == (sizeof(void *) == 8 ? 40 : 32)) ? 1 : -1];
typedef char p8_chk_rl[(sizeof(P8_RTL_RANGE_LIST) == (sizeof(void *) == 8 ? 32 : 20)) ? 1 : -1];
typedef char p8_chk_ri[(sizeof(P8_RTL_RANGE_ITER) == (sizeof(void *) == 8 ? 32 : 16)) ? 1 : -1];
typedef char p8_chk_ms[(sizeof(P8_RTL_MEMORY_STREAM) == (sizeof(void *) == 8 ? 56 : 32)) ? 1 : -1];
typedef char p8_chk_wf[(sizeof(P8_WF_BASIC_INFO) == (sizeof(void *) == 8 ? 120 : 96)) ? 1 : -1];
typedef char p8_chk_pv[(sizeof(P8_PROPVARIANT) == (sizeof(void *) == 8 ? 24 : 16)) ? 1 : -1];

/* =========================================================================
 * Dynamic API Table (LoadLibraryA + GetProcAddress; skip=1 if absent)
 * ========================================================================= */

typedef P8_SPLAY_LINKS *(WINAPI *pfn_RtlSplay)(P8_SPLAY_LINKS *);
typedef P8_SPLAY_LINKS *(WINAPI *pfn_RtlDelete)(P8_SPLAY_LINKS *);
typedef P8_SPLAY_LINKS *(WINAPI *pfn_RtlRealSuccessor)(P8_SPLAY_LINKS *);
typedef P8_SPLAY_LINKS *(WINAPI *pfn_RtlRealPredecessor)(P8_SPLAY_LINKS *);
typedef VOID            (WINAPI *pfn_RtlInitGen)(P8_GENERIC_TABLE *, pfn_GenCmp, pfn_GenAlloc, pfn_GenFree, PVOID);
typedef PVOID           (WINAPI *pfn_RtlInsGen)(P8_GENERIC_TABLE *, PVOID, ULONG, BOOLEAN *);
typedef PVOID           (WINAPI *pfn_RtlLkpGen)(P8_GENERIC_TABLE *, PVOID);
typedef BOOLEAN         (WINAPI *pfn_RtlDelGen)(P8_GENERIC_TABLE *, PVOID);
typedef ULONG           (WINAPI *pfn_RtlNumGen)(P8_GENERIC_TABLE *);
typedef PVOID           (WINAPI *pfn_RtlGetGen)(P8_GENERIC_TABLE *, ULONG);
typedef VOID            (WINAPI *pfn_RtlInitAvl)(P8_AVL_TABLE *, pfn_AvlCmp, pfn_AvlAlloc, pfn_AvlFree, PVOID);
typedef PVOID           (WINAPI *pfn_RtlInsAvl)(P8_AVL_TABLE *, PVOID, ULONG, BOOLEAN *);
typedef PVOID           (WINAPI *pfn_RtlLkpAvl)(P8_AVL_TABLE *, PVOID);
typedef BOOLEAN         (WINAPI *pfn_RtlDelAvl)(P8_AVL_TABLE *, PVOID);
typedef ULONG           (WINAPI *pfn_RtlNumAvl)(P8_AVL_TABLE *);
typedef BOOLEAN         (WINAPI *pfn_RtlEmptyAvl)(P8_AVL_TABLE *);
typedef PVOID           (WINAPI *pfn_RtlGetAvl)(P8_AVL_TABLE *, ULONG);
typedef VOID            (WINAPI *pfn_RtlRbInsertNodeEx)(P8_RB_TREE *, P8_RB_NODE *, BOOLEAN, P8_RB_NODE *);
typedef VOID            (WINAPI *pfn_RtlRbRemoveNode)(P8_RB_TREE *, P8_RB_NODE *);

typedef VOID        (WINAPI *pfn_RtlInitRangeList)(P8_RTL_RANGE_LIST *);
typedef VOID        (WINAPI *pfn_RtlFreeRangeList)(P8_RTL_RANGE_LIST *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlCopyRangeList)(P8_RTL_RANGE_LIST *, P8_RTL_RANGE_LIST *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlAddRange)(P8_RTL_RANGE_LIST *, ULONGLONG, ULONGLONG, UCHAR, ULONG, PVOID, PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_RtlDeleteRange)(P8_RTL_RANGE_LIST *, ULONGLONG, ULONGLONG, PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_RtlDeleteOwnersRanges)(P8_RTL_RANGE_LIST *, PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_RtlFindRange)(P8_RTL_RANGE_LIST *, ULONGLONG, ULONGLONG, ULONG, ULONG, ULONG, UCHAR, PVOID, PVOID, ULONGLONG *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlIsRangeAvailable)(P8_RTL_RANGE_LIST *, ULONGLONG, ULONGLONG, ULONG, UCHAR, PVOID, PVOID, BOOLEAN *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlInvertRangeList)(P8_RTL_RANGE_LIST *, P8_RTL_RANGE_LIST *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlMergeRangeLists)(P8_RTL_RANGE_LIST *, P8_RTL_RANGE_LIST *, P8_RTL_RANGE_LIST *, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_RtlGetFirstRange)(P8_RTL_RANGE_LIST *, P8_RTL_RANGE_ITER *, P8_RTL_RANGE **);
typedef P8_NTSTATUS (WINAPI *pfn_RtlGetNextRange)(P8_RTL_RANGE_ITER *, P8_RTL_RANGE **, BOOLEAN);

typedef VOID    (WINAPI *pfn_RtlInitializeBitMap)(P8_RTL_BITMAP *, ULONG *, ULONG);
typedef ULONG   (WINAPI *pfn_RtlFindClearBitsAndSet)(P8_RTL_BITMAP *, ULONG, ULONG);
typedef BOOLEAN (WINAPI *pfn_RtlAreBitsSet)(const P8_RTL_BITMAP *, ULONG, ULONG);
typedef ULONG   (WINAPI *pfn_RtlNumberOfSetBits)(const P8_RTL_BITMAP *);
typedef VOID    (WINAPI *pfn_RtlSetBit)(P8_RTL_BITMAP *, ULONG);
typedef VOID    (WINAPI *pfn_RtlClearBit)(P8_RTL_BITMAP *, ULONG);
typedef BOOLEAN (WINAPI *pfn_RtlTestBit)(const P8_RTL_BITMAP *, ULONG);

typedef P8_NTSTATUS (WINAPI *pfn_RtlCreateAtomTable)(ULONG, PVOID *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlDestroyAtomTable)(PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_RtlAddAtomToAtomTable)(PVOID, LPCWSTR, USHORT *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlLookupAtomInAtomTable)(PVOID, LPCWSTR, USHORT *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlDeleteAtomFromAtomTable)(PVOID, USHORT);

typedef VOID             (WINAPI *pfn_PfxInitialize)(P8_PREFIX_TABLE *);
typedef BOOLEAN          (WINAPI *pfn_PfxInsertPrefix)(P8_PREFIX_TABLE *, P8_ANSI_STRING *, P8_PREFIX_ENTRY *);
typedef P8_PREFIX_ENTRY *(WINAPI *pfn_PfxFindPrefix)(P8_PREFIX_TABLE *, P8_ANSI_STRING *);
typedef VOID             (WINAPI *pfn_PfxRemovePrefix)(P8_PREFIX_TABLE *, P8_PREFIX_ENTRY *);

typedef VOID    (WINAPI *pfn_RtlInitMemoryStream)(P8_RTL_MEMORY_STREAM *);

typedef ULONG       (WINAPI *pfn_RtlGuidToPropertySetName)(const GUID *, WCHAR *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlPropertySetNameToGuid)(ULONG, const WCHAR *, GUID *);
typedef ULONG       (WINAPI *pfn_PropertyLengthAsVariant)(const void *, ULONG, USHORT, BYTE);
typedef PVOID       (WINAPI *pfn_RtlConvertVariantToProperty)(const P8_PROPVARIANT *, USHORT, void *, ULONG *, ULONG, BOOLEAN, ULONG *);
typedef BOOLEAN     (WINAPI *pfn_RtlConvertPropertyToVariant)(const void *, USHORT, P8_PROPVARIANT *, void *);

typedef P8_NTSTATUS (WINAPI *pfn_RtlGetCompWS)(USHORT, ULONG *, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlCompressBuffer)(USHORT, const BYTE *, ULONG, BYTE *, ULONG, ULONG, ULONG *, PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_RtlDecompressBuffer)(USHORT, BYTE *, ULONG, const BYTE *, ULONG, ULONG *);
typedef VOID        (WINAPI *pfn_RtlInitHandleTable)(ULONG, ULONG, P8_RTL_HANDLE_TABLE *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlDestroyHandleTable)(P8_RTL_HANDLE_TABLE *);
typedef P8_RTL_HANDLE_ENTRY *(WINAPI *pfn_RtlAllocateHandle)(P8_RTL_HANDLE_TABLE *, ULONG *);
typedef BOOLEAN     (WINAPI *pfn_RtlFreeHandle)(P8_RTL_HANDLE_TABLE *, P8_RTL_HANDLE_ENTRY *);
typedef BOOLEAN     (WINAPI *pfn_RtlIsValidHandle)(const P8_RTL_HANDLE_TABLE *, const P8_RTL_HANDLE_ENTRY *);

typedef ULONG       (WINAPI *pfn_RtlComputeCrc32)(ULONG, const BYTE *, SIZE_T);
typedef P8_NTSTATUS (WINAPI *pfn_RtlHashUnicodeString)(const P8_UNICODE_STRING *, BOOLEAN, ULONG, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlGUIDFromString)(const P8_UNICODE_STRING *, GUID *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlStringFromGUID)(const GUID *, P8_UNICODE_STRING *);
typedef VOID        (WINAPI *pfn_RtlFreeUnicodeString)(P8_UNICODE_STRING *);
typedef BOOLEAN     (WINAPI *pfn_RtlTimeToSecondsSince1970)(const LARGE_INTEGER *, ULONG *);
typedef VOID        (WINAPI *pfn_RtlSecondsSince1970ToTime)(ULONG, LARGE_INTEGER *);
typedef VOID        (WINAPI *pfn_RtlTimeToTimeFields)(const LARGE_INTEGER *, P8_TIME_FIELDS *);
typedef BOOLEAN     (WINAPI *pfn_RtlTimeFieldsToTime)(const P8_TIME_FIELDS *, LARGE_INTEGER *);
typedef ULONG       (WINAPI *pfn_RtlRandomEx)(ULONG *);

typedef ULONG       (WINAPI *pfn_RtlDetermineDosPathNameType_U)(LPCWSTR);
typedef ULONG       (WINAPI *pfn_RtlIsDosDeviceName_U)(LPCWSTR);
typedef ULONG       (WINAPI *pfn_RtlGetFullPathName_U)(LPCWSTR, ULONG, LPWSTR, LPWSTR *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlDosPathToNtPathWithStatus)(LPCWSTR, P8_UNICODE_STRING *, LPWSTR *, PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_RtlGetLenNoTrailSep)(ULONG, const P8_UNICODE_STRING *, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlGetLenNoLastElem)(ULONG, const P8_UNICODE_STRING *, ULONG *);

typedef LONG        (WINAPI *pfn_RtlCompareUnicodeStrings)(LPCWSTR, SIZE_T, LPCWSTR, SIZE_T, BOOLEAN);
typedef BOOLEAN     (WINAPI *pfn_RtlPrefixUnicodeString)(const P8_UNICODE_STRING *, const P8_UNICODE_STRING *, BOOLEAN);
typedef P8_NTSTATUS (WINAPI *pfn_RtlFindCharInUnicodeString)(ULONG, const P8_UNICODE_STRING *, const P8_UNICODE_STRING *, USHORT *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlUnicodeStringToInteger)(const P8_UNICODE_STRING *, ULONG, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlInt64ToUnicodeString)(ULONGLONG, ULONG, P8_UNICODE_STRING *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlCharToInteger)(LPCSTR, ULONG, ULONG *);
typedef BOOLEAN     (WINAPI *pfn_RtlEqualDomainName)(const P8_UNICODE_STRING *, const P8_UNICODE_STRING *);

typedef P8_NTSTATUS (WINAPI *pfn_RtlCreateEnvironment)(BOOLEAN, PVOID *);
typedef VOID        (WINAPI *pfn_RtlDestroyEnvironment)(PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_RtlSetEnvironmentVariable)(PVOID *, const P8_UNICODE_STRING *, const P8_UNICODE_STRING *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlQueryEnvironmentVariable_U)(PVOID, const P8_UNICODE_STRING *, P8_UNICODE_STRING *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlExpandEnvironmentStrings_U)(PVOID, const P8_UNICODE_STRING *, P8_UNICODE_STRING *, ULONG *);

typedef VOID    (WINAPI *pfn_RtlInitializeResource)(P8_RTL_RESOURCE *);
typedef BOOLEAN (WINAPI *pfn_RtlAcquireResourceExclusive)(P8_RTL_RESOURCE *, BOOLEAN);
typedef BOOLEAN (WINAPI *pfn_RtlAcquireResourceShared)(P8_RTL_RESOURCE *, BOOLEAN);
typedef VOID    (WINAPI *pfn_RtlConvertExclusiveToShared)(P8_RTL_RESOURCE *);
typedef VOID    (WINAPI *pfn_RtlConvertSharedToExclusive)(P8_RTL_RESOURCE *);
typedef VOID    (WINAPI *pfn_RtlReleaseResource)(P8_RTL_RESOURCE *);
typedef VOID    (WINAPI *pfn_RtlDeleteResource)(P8_RTL_RESOURCE *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlRunOnceBeginInitialize)(PVOID *, ULONG, PVOID *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlRunOnceComplete)(PVOID *, ULONG, PVOID);

/* i386-only largeint / byteswap */
typedef LONGLONG  (WINAPI *pfn_RtlLargeIntAdd)(LONGLONG, LONGLONG);
typedef LONGLONG  (WINAPI *pfn_RtlLargeIntSub)(LONGLONG, LONGLONG);
typedef LONGLONG  (WINAPI *pfn_RtlLargeIntDiv)(LONGLONG, LONGLONG, LONGLONG *);
typedef LONGLONG  (WINAPI *pfn_RtlEnlargedIntMul)(LONG, LONG);
#if defined(_MSC_VER)
typedef USHORT    (__fastcall *pfn_RtlUshortByteSwap)(USHORT);
typedef ULONG     (__fastcall *pfn_RtlUlongByteSwap)(ULONG);
typedef ULONGLONG (__fastcall *pfn_RtlUlonglongByteSwap)(ULONGLONG);
#elif defined(__i386__)
typedef USHORT    (__attribute__((fastcall)) *pfn_RtlUshortByteSwap)(USHORT);
typedef ULONG     (__attribute__((fastcall)) *pfn_RtlUlongByteSwap)(ULONG);
typedef ULONGLONG (__attribute__((fastcall)) *pfn_RtlUlonglongByteSwap)(ULONGLONG);
#else
typedef USHORT    (WINAPI *pfn_RtlUshortByteSwap)(USHORT);
typedef ULONG     (WINAPI *pfn_RtlUlongByteSwap)(ULONG);
typedef ULONGLONG (WINAPI *pfn_RtlUlonglongByteSwap)(ULONGLONG);
#endif

/* ntdll CRT (__cdecl) */
typedef int   (__cdecl *pfn_nt_wcsicmp)(const WCHAR *, const WCHAR *);
typedef int   (__cdecl *pfn_nt_stricmp)(const char *, const char *);
typedef int   (__cdecl *pfn_nt_wcslwr_s)(WCHAR *, size_t);
typedef int   (__cdecl *pfn_nt_wcsupr_s)(WCHAR *, size_t);
typedef int   (__cdecl *pfn_nt_strlwr_s)(char *, size_t);
typedef int   (__cdecl *pfn_nt_strupr_s)(char *, size_t);
typedef int   (__cdecl *pfn_nt_strnset_s)(char *, size_t, int, size_t);
typedef int   (__cdecl *pfn_nt_iswctype)(WCHAR, WORD);
typedef WCHAR (__cdecl *pfn_nt_towlower)(WCHAR);
typedef WCHAR (__cdecl *pfn_nt_towupper)(WCHAR);
typedef int   (__cdecl *pfn_nt_tolower)(int);
typedef int   (__cdecl *pfn_nt_toupper)(int);

/* Pool 2: NT Objects / VM / WorkerFactory / SysInfo / Thread / Ldr / SecExt / CSR / SysAdmin */
typedef P8_NTSTATUS (WINAPI *pfn_NtClose)(HANDLE);
typedef P8_NTSTATUS (WINAPI *pfn_NtCreateDirectoryObject)(HANDLE *, ACCESS_MASK, const P8_OBJECT_ATTRIBUTES *);
typedef P8_NTSTATUS (WINAPI *pfn_NtOpenDirectoryObject)(HANDLE *, ACCESS_MASK, const P8_OBJECT_ATTRIBUTES *);
typedef P8_NTSTATUS (WINAPI *pfn_NtQueryDirectoryObject)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtCreateSymbolicLinkObject)(HANDLE *, ACCESS_MASK, const P8_OBJECT_ATTRIBUTES *, P8_UNICODE_STRING *);
typedef P8_NTSTATUS (WINAPI *pfn_NtQuerySymbolicLinkObject)(HANDLE, P8_UNICODE_STRING *, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtCreateSection)(HANDLE *, ACCESS_MASK, const P8_OBJECT_ATTRIBUTES *, const LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef P8_NTSTATUS (WINAPI *pfn_NtExtendSection)(HANDLE, LARGE_INTEGER *);
typedef P8_NTSTATUS (WINAPI *pfn_NtQuerySection)(HANDLE, ULONG, PVOID, SIZE_T, SIZE_T *);
typedef P8_NTSTATUS (WINAPI *pfn_NtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_NtUnmapViewOfSection)(HANDLE, PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_NtAllocateVirtualMemory)(HANDLE, PVOID *, ULONG_PTR, SIZE_T *, ULONG, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_NtFreeVirtualMemory)(HANDLE, PVOID *, SIZE_T *, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_NtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, SIZE_T *);
typedef P8_NTSTATUS (WINAPI *pfn_NtFlushVirtualMemory)(HANDLE, PVOID *, SIZE_T *, P8_IO_STATUS_BLOCK *);
typedef P8_NTSTATUS (WINAPI *pfn_NtCreateTimer2)(HANDLE *, PVOID, const P8_OBJECT_ATTRIBUTES *, ULONG, ACCESS_MASK);
typedef P8_NTSTATUS (WINAPI *pfn_NtSetTimer2)(HANDLE, const LONGLONG *, const LONGLONG *, const P8_T2_SET_PARAMS *);
typedef P8_NTSTATUS (WINAPI *pfn_NtCancelTimer2)(HANDLE, const P8_T2_CANCEL_PARAMS *);
typedef P8_NTSTATUS (WINAPI *pfn_NtCreateIRTimer)(HANDLE *, PVOID, ACCESS_MASK);
typedef P8_NTSTATUS (WINAPI *pfn_NtSetIRTimer)(HANDLE, const LONGLONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtCreateWorkerFactory)(HANDLE *, DWORD, const P8_OBJECT_ATTRIBUTES *, HANDLE, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T);
typedef P8_NTSTATUS (WINAPI *pfn_NtQueryInformationWorkerFactory)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtSetInformationWorkerFactory)(HANDLE, ULONG, PVOID, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_NtShutdownWorkerFactory)(HANDLE, LONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtCreateEvent)(HANDLE *, ACCESS_MASK, const P8_OBJECT_ATTRIBUTES *, ULONG, BOOLEAN);
typedef P8_NTSTATUS (WINAPI *pfn_NtSetEvent)(HANDLE, LONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtResetEvent)(HANDLE, LONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtQueryEvent)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtSignalAndWaitForSingleObject)(HANDLE, HANDLE, BOOLEAN, const LONGLONG *);

typedef P8_NTSTATUS (WINAPI *pfn_NtQuerySystemInformation)(ULONG, PVOID, ULONG, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtQuerySystemInformationEx)(ULONG, PVOID, ULONG, PVOID, ULONG, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtPowerInformation)(ULONG, PVOID, ULONG, PVOID, ULONG);

typedef P8_NTSTATUS (WINAPI *pfn_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtSuspendThread)(HANDLE, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtResumeThread)(HANDLE, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtTestAlert)(void);
typedef VOID        (WINAPI *pfn_NtFlushProcessWriteBuffers)(void);
typedef BOOLEAN     (WINAPI *pfn_RtlIsCurrentProcess)(HANDLE);
typedef BOOLEAN     (WINAPI *pfn_RtlIsCurrentThread)(HANDLE);

typedef P8_NTSTATUS (WINAPI *pfn_LdrFindEntryForAddress)(PVOID, PVOID *);
typedef P8_NTSTATUS (WINAPI *pfn_LdrLockLoaderLock)(ULONG, ULONG *, ULONG_PTR *);
typedef P8_NTSTATUS (WINAPI *pfn_LdrUnlockLoaderLock)(ULONG, ULONG_PTR);
typedef P8_NTSTATUS (WINAPI *pfn_LdrGetDllHandleEx)(ULONG, LPCWSTR, ULONG *, const P8_UNICODE_STRING *, PVOID *);

typedef BOOLEAN     (WINAPI *pfn_RtlValidSid)(PVOID);
typedef ULONG       (WINAPI *pfn_RtlLengthSid)(PVOID);
typedef BOOLEAN     (WINAPI *pfn_RtlEqualSid)(PVOID, PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_RtlConvertSidToUnicodeString)(P8_UNICODE_STRING *, PVOID, BOOLEAN);
typedef P8_NTSTATUS (WINAPI *pfn_RtlCreateServiceSid)(const P8_UNICODE_STRING *, PVOID, ULONG *);
typedef BOOLEAN     (WINAPI *pfn_RtlAreAllAccessesGranted)(ACCESS_MASK, ACCESS_MASK);
typedef BOOLEAN     (WINAPI *pfn_RtlAreAnyAccessesGranted)(ACCESS_MASK, ACCESS_MASK);
typedef VOID        (WINAPI *pfn_RtlMapGenericMask)(ACCESS_MASK *, const GENERIC_MAPPING *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlCreateAcl)(PACL, ULONG, ULONG);
typedef BOOLEAN     (WINAPI *pfn_RtlValidAcl)(PACL);
typedef P8_NTSTATUS (WINAPI *pfn_RtlAddAccessAllowedAce)(PACL, ULONG, ACCESS_MASK, PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_RtlGetAce)(PACL, ULONG, PVOID *);
typedef P8_NTSTATUS (WINAPI *pfn_RtlDeleteAce)(PACL, ULONG);

typedef PVOID       (WINAPI *pfn_CsrAllocateCaptureBuffer)(ULONG, ULONG);
typedef VOID        (WINAPI *pfn_CsrFreeCaptureBuffer)(PVOID);
typedef ULONG       (WINAPI *pfn_CsrAllocateMessagePointer)(PVOID, ULONG, PVOID *);
typedef VOID        (WINAPI *pfn_CsrCaptureMessageBuffer)(PVOID, PVOID, ULONG, PVOID *);

typedef P8_NTSTATUS (WINAPI *pfn_NtCompactKeys)(ULONG, HANDLE *);

/* Pool 3: KTM / TxF / IoRing / WNF / ProfEnclave / InstrCb / Syscall */
typedef HANDLE (WINAPI *pfn_CreateTransaction)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
typedef BOOL   (WINAPI *pfn_CommitTransaction)(HANDLE);
typedef BOOL   (WINAPI *pfn_RollbackTransaction)(HANDLE);
typedef BOOL   (WINAPI *pfn_GetTransactionInformation)(HANDLE, PDWORD, PDWORD, PDWORD, PDWORD, DWORD, LPWSTR);
typedef BOOL   (WINAPI *pfn_SetTransactionInformation)(HANDLE, DWORD, DWORD, DWORD, LPWSTR);
typedef BOOL   (WINAPI *pfn_GetTransactionId)(HANDLE, LPGUID);

typedef P8_NTSTATUS (WINAPI *pfn_NtCreateTransaction)(HANDLE *, ACCESS_MASK, const P8_OBJECT_ATTRIBUTES *, const GUID *, HANDLE, ULONG, ULONG, ULONG, const LARGE_INTEGER *, const P8_UNICODE_STRING *);
typedef P8_NTSTATUS (WINAPI *pfn_NtQueryInformationTransaction)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtCommitTransaction)(HANDLE, BOOLEAN);
typedef P8_NTSTATUS (WINAPI *pfn_NtRollbackTransaction)(HANDLE, BOOLEAN);
typedef P8_NTSTATUS (WINAPI *pfn_NtCreateTransactionManager)(HANDLE *, ACCESS_MASK, const P8_OBJECT_ATTRIBUTES *, const P8_UNICODE_STRING *, ULONG, ULONG);

typedef HANDLE (WINAPI *pfn_CreateFileTransactedW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE, HANDLE, PUSHORT, PVOID);
typedef P8_NTSTATUS (WINAPI *pfn_NtCreateJobSet)(ULONG, PVOID, ULONG);

typedef HRESULT (WINAPI *pfn_QueryIoRingCapabilities)(P8_IORING_CAPABILITIES *);
typedef HRESULT (WINAPI *pfn_CreateIoRing)(DWORD, P8_IORING_CREATE_FLAGS, UINT32, UINT32, HANDLE *);
typedef HRESULT (WINAPI *pfn_CloseIoRing)(HANDLE);
typedef BOOL    (WINAPI *pfn_IsIoRingOpSupported)(HANDLE, int);
typedef HRESULT (WINAPI *pfn_GetIoRingInfo)(HANDLE, P8_IORING_INFO *);
typedef HRESULT (WINAPI *pfn_BuildIoRingReadFile)(HANDLE, P8_IORING_HANDLE_REF, P8_IORING_BUFFER_REF, UINT32, UINT64, UINT_PTR, DWORD);
typedef HRESULT (WINAPI *pfn_SubmitIoRing)(HANDLE, UINT32, UINT32, UINT32 *);
typedef HRESULT (WINAPI *pfn_PopIoRingCompletion)(HANDLE, P8_IORING_CQE *);

typedef P8_NTSTATUS (WINAPI *pfn_NtCreateWnfStateName)(ULONG64 *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
typedef P8_NTSTATUS (WINAPI *pfn_NtQueryWnfStateData)(const ULONG64 *, const void *, const void *, ULONG *, PVOID, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtUpdateWnfStateData)(const ULONG64 *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_NtQueryWnfStateNameInformation)(const ULONG64 *, ULONG, const void *, PVOID, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_NtDeleteWnfStateData)(const ULONG64 *, const void *);
typedef P8_NTSTATUS (WINAPI *pfn_NtDeleteWnfStateName)(const ULONG64 *);

typedef P8_NTSTATUS (WINAPI *pfn_NtQueryAuxiliaryCounterFrequency)(ULONG64 *);
typedef P8_NTSTATUS (WINAPI *pfn_NtCreateEnclave)(HANDLE, PVOID *, ULONG_PTR, SIZE_T, SIZE_T, ULONG, PVOID, ULONG, ULONG *);
typedef P8_NTSTATUS (WINAPI *pfn_NtCreateProfile)(HANDLE *, HANDLE, PVOID, SIZE_T, ULONG, ULONG *, ULONG, ULONG, ULONG_PTR);
typedef P8_NTSTATUS (WINAPI *pfn_NtStartProfile)(HANDLE);
typedef P8_NTSTATUS (WINAPI *pfn_NtStopProfile)(HANDLE);

typedef P8_NTSTATUS (WINAPI *pfn_NtSetInformationProcess)(HANDLE, ULONG, PVOID, ULONG);
typedef P8_NTSTATUS (WINAPI *pfn_NtQuerySystemTime)(LARGE_INTEGER *);
typedef VOID        (WINAPI *pfn_RtlCaptureContext)(CONTEXT *);
typedef BOOLEAN     (WINAPI *pfn_NtWow64IsProcessorFeaturePresent)(ULONG);

typedef struct P8R1_APIS {
    /* Pool 1 */
    pfn_RtlSplay                      RtlSplay;
    pfn_RtlDelete                     RtlDelete;
    pfn_RtlRealSuccessor              RtlRealSuccessor;
    pfn_RtlRealPredecessor            RtlRealPredecessor;
    pfn_RtlInitGen                    RtlInitializeGenericTable;
    pfn_RtlInsGen                     RtlInsertElementGenericTable;
    pfn_RtlLkpGen                     RtlLookupElementGenericTable;
    pfn_RtlDelGen                     RtlDeleteElementGenericTable;
    pfn_RtlNumGen                     RtlNumberGenericTableElements;
    pfn_RtlGetGen                     RtlGetElementGenericTable;
    pfn_RtlInitAvl                    RtlInitializeGenericTableAvl;
    pfn_RtlInsAvl                     RtlInsertElementGenericTableAvl;
    pfn_RtlLkpAvl                     RtlLookupElementGenericTableAvl;
    pfn_RtlDelAvl                     RtlDeleteElementGenericTableAvl;
    pfn_RtlNumAvl                     RtlNumberGenericTableElementsAvl;
    pfn_RtlEmptyAvl                   RtlIsGenericTableEmptyAvl;
    pfn_RtlGetAvl                     RtlGetElementGenericTableAvl;
    pfn_RtlRbInsertNodeEx             RtlRbInsertNodeEx;
    pfn_RtlRbRemoveNode               RtlRbRemoveNode;

    pfn_RtlInitRangeList              RtlInitializeRangeList;
    pfn_RtlFreeRangeList              RtlFreeRangeList;
    pfn_RtlCopyRangeList              RtlCopyRangeList;
    pfn_RtlAddRange                   RtlAddRange;
    pfn_RtlDeleteRange                RtlDeleteRange;
    pfn_RtlDeleteOwnersRanges         RtlDeleteOwnersRanges;
    pfn_RtlFindRange                  RtlFindRange;
    pfn_RtlIsRangeAvailable           RtlIsRangeAvailable;
    pfn_RtlInvertRangeList            RtlInvertRangeList;
    pfn_RtlMergeRangeLists            RtlMergeRangeLists;
    pfn_RtlGetFirstRange              RtlGetFirstRange;
    pfn_RtlGetNextRange               RtlGetNextRange;

    pfn_RtlInitializeBitMap           RtlInitializeBitMap;
    pfn_RtlFindClearBitsAndSet        RtlFindClearBitsAndSet;
    pfn_RtlAreBitsSet                 RtlAreBitsSet;
    pfn_RtlNumberOfSetBits            RtlNumberOfSetBits;
    pfn_RtlSetBit                     RtlSetBit;
    pfn_RtlClearBit                   RtlClearBit;
    pfn_RtlTestBit                    RtlTestBit;

    pfn_RtlCreateAtomTable            RtlCreateAtomTable;
    pfn_RtlDestroyAtomTable           RtlDestroyAtomTable;
    pfn_RtlAddAtomToAtomTable         RtlAddAtomToAtomTable;
    pfn_RtlLookupAtomInAtomTable      RtlLookupAtomInAtomTable;
    pfn_RtlDeleteAtomFromAtomTable    RtlDeleteAtomFromAtomTable;

    pfn_PfxInitialize                 PfxInitialize;
    pfn_PfxInsertPrefix               PfxInsertPrefix;
    pfn_PfxFindPrefix                 PfxFindPrefix;
    pfn_PfxRemovePrefix               PfxRemovePrefix;

    pfn_RtlInitMemoryStream           RtlInitMemoryStream;

    pfn_RtlGuidToPropertySetName      RtlGuidToPropertySetName;
    pfn_RtlPropertySetNameToGuid      RtlPropertySetNameToGuid;
    pfn_PropertyLengthAsVariant       PropertyLengthAsVariant;
    pfn_RtlConvertVariantToProperty   RtlConvertVariantToProperty;
    pfn_RtlConvertPropertyToVariant   RtlConvertPropertyToVariant;

    pfn_RtlGetCompWS                  RtlGetCompressionWorkSpaceSize;
    pfn_RtlCompressBuffer             RtlCompressBuffer;
    pfn_RtlDecompressBuffer           RtlDecompressBuffer;
    pfn_RtlInitHandleTable            RtlInitializeHandleTable;
    pfn_RtlDestroyHandleTable         RtlDestroyHandleTable;
    pfn_RtlAllocateHandle             RtlAllocateHandle;
    pfn_RtlFreeHandle                 RtlFreeHandle;
    pfn_RtlIsValidHandle              RtlIsValidHandle;

    pfn_RtlComputeCrc32               RtlComputeCrc32;
    pfn_RtlHashUnicodeString          RtlHashUnicodeString;
    pfn_RtlGUIDFromString             RtlGUIDFromString;
    pfn_RtlStringFromGUID             RtlStringFromGUID;
    pfn_RtlFreeUnicodeString          RtlFreeUnicodeString;
    pfn_RtlTimeToSecondsSince1970     RtlTimeToSecondsSince1970;
    pfn_RtlSecondsSince1970ToTime     RtlSecondsSince1970ToTime;
    pfn_RtlTimeToTimeFields           RtlTimeToTimeFields;
    pfn_RtlTimeFieldsToTime           RtlTimeFieldsToTime;
    pfn_RtlRandomEx                   RtlRandomEx;

    pfn_RtlDetermineDosPathNameType_U RtlDetermineDosPathNameType_U;
    pfn_RtlIsDosDeviceName_U          RtlIsDosDeviceName_U;
    pfn_RtlGetFullPathName_U          RtlGetFullPathName_U;
    pfn_RtlDosPathToNtPathWithStatus  RtlDosPathNameToNtPathName_U_WithStatus;
    pfn_RtlGetLenNoTrailSep           RtlGetLengthWithoutTrailingPathSeperators;
    pfn_RtlGetLenNoLastElem           RtlGetLengthWithoutLastFullDosOrNtPathElement;

    pfn_RtlCompareUnicodeStrings      RtlCompareUnicodeStrings;
    pfn_RtlPrefixUnicodeString        RtlPrefixUnicodeString;
    pfn_RtlFindCharInUnicodeString    RtlFindCharInUnicodeString;
    pfn_RtlUnicodeStringToInteger     RtlUnicodeStringToInteger;
    pfn_RtlInt64ToUnicodeString       RtlInt64ToUnicodeString;
    pfn_RtlCharToInteger              RtlCharToInteger;
    pfn_RtlEqualDomainName            RtlEqualDomainName;

    pfn_RtlCreateEnvironment          RtlCreateEnvironment;
    pfn_RtlDestroyEnvironment         RtlDestroyEnvironment;
    pfn_RtlSetEnvironmentVariable     RtlSetEnvironmentVariable;
    pfn_RtlQueryEnvironmentVariable_U RtlQueryEnvironmentVariable_U;
    pfn_RtlExpandEnvironmentStrings_U RtlExpandEnvironmentStrings_U;

    pfn_RtlInitializeResource         RtlInitializeResource;
    pfn_RtlAcquireResourceExclusive   RtlAcquireResourceExclusive;
    pfn_RtlAcquireResourceShared      RtlAcquireResourceShared;
    pfn_RtlConvertExclusiveToShared   RtlConvertExclusiveToShared;
    pfn_RtlConvertSharedToExclusive   RtlConvertSharedToExclusive;
    pfn_RtlReleaseResource            RtlReleaseResource;
    pfn_RtlDeleteResource             RtlDeleteResource;
    pfn_RtlRunOnceBeginInitialize     RtlRunOnceBeginInitialize;
    pfn_RtlRunOnceComplete            RtlRunOnceComplete;

    pfn_RtlLargeIntAdd                RtlLargeIntegerAdd;
    pfn_RtlLargeIntSub                RtlLargeIntegerSubtract;
    pfn_RtlLargeIntDiv                RtlLargeIntegerDivide;
    pfn_RtlEnlargedIntMul             RtlEnlargedIntegerMultiply;
    pfn_RtlUshortByteSwap             RtlUshortByteSwap;
    pfn_RtlUlongByteSwap              RtlUlongByteSwap;
    pfn_RtlUlonglongByteSwap          RtlUlonglongByteSwap;

    pfn_nt_wcsicmp                    nt_wcsicmp;
    pfn_nt_stricmp                    nt_stricmp;
    pfn_nt_wcslwr_s                   nt_wcslwr_s;
    pfn_nt_wcsupr_s                   nt_wcsupr_s;
    pfn_nt_strlwr_s                   nt_strlwr_s;
    pfn_nt_strupr_s                   nt_strupr_s;
    pfn_nt_strnset_s                  nt_strnset_s;
    pfn_nt_iswctype                   nt_iswctype;
    pfn_nt_towlower                   nt_towlower;
    pfn_nt_towupper                   nt_towupper;
    pfn_nt_tolower                    nt_tolower;
    pfn_nt_toupper                    nt_toupper;

    /* Pool 2 */
    pfn_NtClose                       NtClose;
    pfn_NtCreateDirectoryObject       NtCreateDirectoryObject;
    pfn_NtOpenDirectoryObject         NtOpenDirectoryObject;
    pfn_NtQueryDirectoryObject        NtQueryDirectoryObject;
    pfn_NtCreateSymbolicLinkObject    NtCreateSymbolicLinkObject;
    pfn_NtQuerySymbolicLinkObject     NtQuerySymbolicLinkObject;
    pfn_NtQueryObject                 NtQueryObject;
    pfn_NtCreateSection               NtCreateSection;
    pfn_NtExtendSection               NtExtendSection;
    pfn_NtQuerySection                NtQuerySection;
    pfn_NtMapViewOfSection            NtMapViewOfSection;
    pfn_NtUnmapViewOfSection          NtUnmapViewOfSection;
    pfn_NtAllocateVirtualMemory       NtAllocateVirtualMemory;
    pfn_NtFreeVirtualMemory           NtFreeVirtualMemory;
    pfn_NtQueryVirtualMemory          NtQueryVirtualMemory;
    pfn_NtFlushVirtualMemory          NtFlushVirtualMemory;
    pfn_NtCreateTimer2                NtCreateTimer2;
    pfn_NtSetTimer2                   NtSetTimer2;
    pfn_NtCancelTimer2                NtCancelTimer2;
    pfn_NtCreateIRTimer               NtCreateIRTimer;
    pfn_NtSetIRTimer                  NtSetIRTimer;
    pfn_NtCreateWorkerFactory         NtCreateWorkerFactory;
    pfn_NtQueryInformationWorkerFactory NtQueryInformationWorkerFactory;
    pfn_NtSetInformationWorkerFactory NtSetInformationWorkerFactory;
    pfn_NtShutdownWorkerFactory       NtShutdownWorkerFactory;
    pfn_NtCreateEvent                 NtCreateEvent;
    pfn_NtSetEvent                    NtSetEvent;
    pfn_NtResetEvent                  NtResetEvent;
    pfn_NtQueryEvent                  NtQueryEvent;
    pfn_NtSignalAndWaitForSingleObject NtSignalAndWaitForSingleObject;
    pfn_NtQuerySystemInformation      NtQuerySystemInformation;
    pfn_NtQuerySystemInformationEx    NtQuerySystemInformationEx;
    pfn_NtPowerInformation            NtPowerInformation;
    pfn_NtQueryInformationThread      NtQueryInformationThread;
    pfn_NtSuspendThread               NtSuspendThread;
    pfn_NtResumeThread                NtResumeThread;
    pfn_NtTestAlert                   NtTestAlert;
    pfn_NtFlushProcessWriteBuffers    NtFlushProcessWriteBuffers;
    pfn_RtlIsCurrentProcess           RtlIsCurrentProcess;
    pfn_RtlIsCurrentThread            RtlIsCurrentThread;
    pfn_LdrFindEntryForAddress        LdrFindEntryForAddress;
    pfn_LdrLockLoaderLock             LdrLockLoaderLock;
    pfn_LdrUnlockLoaderLock           LdrUnlockLoaderLock;
    pfn_LdrGetDllHandleEx             LdrGetDllHandleEx;
    pfn_RtlValidSid                   RtlValidSid;
    pfn_RtlLengthSid                  RtlLengthSid;
    pfn_RtlEqualSid                   RtlEqualSid;
    pfn_RtlConvertSidToUnicodeString  RtlConvertSidToUnicodeString;
    pfn_RtlCreateServiceSid           RtlCreateServiceSid;
    pfn_RtlAreAllAccessesGranted      RtlAreAllAccessesGranted;
    pfn_RtlAreAnyAccessesGranted      RtlAreAnyAccessesGranted;
    pfn_RtlMapGenericMask             RtlMapGenericMask;
    pfn_RtlCreateAcl                  RtlCreateAcl;
    pfn_RtlValidAcl                   RtlValidAcl;
    pfn_RtlAddAccessAllowedAce        RtlAddAccessAllowedAce;
    pfn_RtlGetAce                     RtlGetAce;
    pfn_RtlDeleteAce                  RtlDeleteAce;
    pfn_CsrAllocateCaptureBuffer      CsrAllocateCaptureBuffer;
    pfn_CsrFreeCaptureBuffer          CsrFreeCaptureBuffer;
    pfn_CsrAllocateMessagePointer     CsrAllocateMessagePointer;
    pfn_CsrCaptureMessageBuffer       CsrCaptureMessageBuffer;
    pfn_NtCompactKeys                 NtCompactKeys;

    /* Pool 3 */
    pfn_CreateTransaction             CreateTransaction;
    pfn_CommitTransaction             CommitTransaction;
    pfn_RollbackTransaction           RollbackTransaction;
    pfn_GetTransactionInformation     GetTransactionInformation;
    pfn_SetTransactionInformation     SetTransactionInformation;
    pfn_GetTransactionId              GetTransactionId;
    pfn_NtCreateTransaction           NtCreateTransaction;
    pfn_NtQueryInformationTransaction NtQueryInformationTransaction;
    pfn_NtCommitTransaction           NtCommitTransaction;
    pfn_NtRollbackTransaction         NtRollbackTransaction;
    pfn_NtCreateTransactionManager    NtCreateTransactionManager;
    pfn_CreateFileTransactedW         CreateFileTransactedW;
    pfn_NtCreateJobSet                NtCreateJobSet;
    pfn_QueryIoRingCapabilities       QueryIoRingCapabilities;
    pfn_CreateIoRing                  CreateIoRing;
    pfn_CloseIoRing                   CloseIoRing;
    pfn_IsIoRingOpSupported           IsIoRingOpSupported;
    pfn_GetIoRingInfo                 GetIoRingInfo;
    pfn_BuildIoRingReadFile           BuildIoRingReadFile;
    pfn_SubmitIoRing                  SubmitIoRing;
    pfn_PopIoRingCompletion           PopIoRingCompletion;
    pfn_NtCreateWnfStateName          NtCreateWnfStateName;
    pfn_NtQueryWnfStateData           NtQueryWnfStateData;
    pfn_NtUpdateWnfStateData          NtUpdateWnfStateData;
    pfn_NtQueryWnfStateNameInformation NtQueryWnfStateNameInformation;
    pfn_NtDeleteWnfStateData          NtDeleteWnfStateData;
    pfn_NtDeleteWnfStateName          NtDeleteWnfStateName;
    pfn_NtQueryAuxiliaryCounterFrequency NtQueryAuxiliaryCounterFrequency;
    pfn_NtCreateEnclave               NtCreateEnclave;
    pfn_NtCreateProfile               NtCreateProfile;
    pfn_NtStartProfile                NtStartProfile;
    pfn_NtStopProfile                 NtStopProfile;
    pfn_NtSetInformationProcess       NtSetInformationProcess;
    pfn_NtQuerySystemTime             NtQuerySystemTime;
    pfn_RtlCaptureContext             RtlCaptureContext;
    pfn_NtWow64IsProcessorFeaturePresent NtWow64IsProcessorFeaturePresent;
} P8R1_APIS;

static P8R1_APIS g_api;

static void *p8_sym(HMODULE m, const char *name) {
    if (!m) return NULL;
    return (void *)(uintptr_t)GetProcAddress(m, name);
}

#define LOAD_SYM(mod, field, symname) g_api.field = (pfn_##field)p8_sym((mod), (symname))
#define LOAD_NT(field)  g_api.field = (pfn_##field)p8_sym(nt, #field)

static void init_apis(void) {
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb  = LoadLibraryA("kernelbase.dll");
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    if (!kb) kb = k32;

    /* Pool 1 */
    g_api.RtlSplay                         = (pfn_RtlSplay)p8_sym(nt, "RtlSplay");
    g_api.RtlDelete                        = (pfn_RtlDelete)p8_sym(nt, "RtlDelete");
    g_api.RtlRealSuccessor                 = (pfn_RtlRealSuccessor)p8_sym(nt, "RtlRealSuccessor");
    g_api.RtlRealPredecessor               = (pfn_RtlRealPredecessor)p8_sym(nt, "RtlRealPredecessor");
    g_api.RtlInitializeGenericTable        = (pfn_RtlInitGen)p8_sym(nt, "RtlInitializeGenericTable");
    g_api.RtlInsertElementGenericTable     = (pfn_RtlInsGen)p8_sym(nt, "RtlInsertElementGenericTable");
    g_api.RtlLookupElementGenericTable     = (pfn_RtlLkpGen)p8_sym(nt, "RtlLookupElementGenericTable");
    g_api.RtlDeleteElementGenericTable     = (pfn_RtlDelGen)p8_sym(nt, "RtlDeleteElementGenericTable");
    g_api.RtlNumberGenericTableElements    = (pfn_RtlNumGen)p8_sym(nt, "RtlNumberGenericTableElements");
    g_api.RtlGetElementGenericTable        = (pfn_RtlGetGen)p8_sym(nt, "RtlGetElementGenericTable");
    g_api.RtlInitializeGenericTableAvl     = (pfn_RtlInitAvl)p8_sym(nt, "RtlInitializeGenericTableAvl");
    g_api.RtlInsertElementGenericTableAvl  = (pfn_RtlInsAvl)p8_sym(nt, "RtlInsertElementGenericTableAvl");
    g_api.RtlLookupElementGenericTableAvl  = (pfn_RtlLkpAvl)p8_sym(nt, "RtlLookupElementGenericTableAvl");
    g_api.RtlDeleteElementGenericTableAvl  = (pfn_RtlDelAvl)p8_sym(nt, "RtlDeleteElementGenericTableAvl");
    g_api.RtlNumberGenericTableElementsAvl = (pfn_RtlNumAvl)p8_sym(nt, "RtlNumberGenericTableElementsAvl");
    g_api.RtlIsGenericTableEmptyAvl        = (pfn_RtlEmptyAvl)p8_sym(nt, "RtlIsGenericTableEmptyAvl");
    g_api.RtlGetElementGenericTableAvl     = (pfn_RtlGetAvl)p8_sym(nt, "RtlGetElementGenericTableAvl");
    g_api.RtlRbInsertNodeEx                = (pfn_RtlRbInsertNodeEx)p8_sym(nt, "RtlRbInsertNodeEx");
    g_api.RtlRbRemoveNode                  = (pfn_RtlRbRemoveNode)p8_sym(nt, "RtlRbRemoveNode");

    g_api.RtlInitializeRangeList           = (pfn_RtlInitRangeList)p8_sym(nt, "RtlInitializeRangeList");
    g_api.RtlFreeRangeList                 = (pfn_RtlFreeRangeList)p8_sym(nt, "RtlFreeRangeList");
    g_api.RtlCopyRangeList                 = (pfn_RtlCopyRangeList)p8_sym(nt, "RtlCopyRangeList");
    g_api.RtlAddRange                      = (pfn_RtlAddRange)p8_sym(nt, "RtlAddRange");
    g_api.RtlDeleteRange                   = (pfn_RtlDeleteRange)p8_sym(nt, "RtlDeleteRange");
    g_api.RtlDeleteOwnersRanges            = (pfn_RtlDeleteOwnersRanges)p8_sym(nt, "RtlDeleteOwnersRanges");
    g_api.RtlFindRange                     = (pfn_RtlFindRange)p8_sym(nt, "RtlFindRange");
    g_api.RtlIsRangeAvailable              = (pfn_RtlIsRangeAvailable)p8_sym(nt, "RtlIsRangeAvailable");
    g_api.RtlInvertRangeList               = (pfn_RtlInvertRangeList)p8_sym(nt, "RtlInvertRangeList");
    g_api.RtlMergeRangeLists               = (pfn_RtlMergeRangeLists)p8_sym(nt, "RtlMergeRangeLists");
    g_api.RtlGetFirstRange                 = (pfn_RtlGetFirstRange)p8_sym(nt, "RtlGetFirstRange");
    g_api.RtlGetNextRange                  = (pfn_RtlGetNextRange)p8_sym(nt, "RtlGetNextRange");

    LOAD_NT(RtlInitializeBitMap);
    LOAD_NT(RtlFindClearBitsAndSet);
    LOAD_NT(RtlAreBitsSet);
    LOAD_NT(RtlNumberOfSetBits);
    LOAD_NT(RtlSetBit);
    LOAD_NT(RtlClearBit);
    LOAD_NT(RtlTestBit);

    LOAD_NT(RtlCreateAtomTable);
    LOAD_NT(RtlDestroyAtomTable);
    LOAD_NT(RtlAddAtomToAtomTable);
    LOAD_NT(RtlLookupAtomInAtomTable);
    LOAD_NT(RtlDeleteAtomFromAtomTable);

    LOAD_NT(PfxInitialize);
    LOAD_NT(PfxInsertPrefix);
    LOAD_NT(PfxFindPrefix);
    LOAD_NT(PfxRemovePrefix);

    LOAD_NT(RtlInitMemoryStream);

    LOAD_NT(RtlGuidToPropertySetName);
    LOAD_NT(RtlPropertySetNameToGuid);
    LOAD_NT(PropertyLengthAsVariant);
    LOAD_NT(RtlConvertVariantToProperty);
    LOAD_NT(RtlConvertPropertyToVariant);

    g_api.RtlGetCompressionWorkSpaceSize = (pfn_RtlGetCompWS)p8_sym(nt, "RtlGetCompressionWorkSpaceSize");
    LOAD_NT(RtlCompressBuffer);
    LOAD_NT(RtlDecompressBuffer);
    g_api.RtlInitializeHandleTable       = (pfn_RtlInitHandleTable)p8_sym(nt, "RtlInitializeHandleTable");
    LOAD_NT(RtlDestroyHandleTable);
    LOAD_NT(RtlAllocateHandle);
    LOAD_NT(RtlFreeHandle);
    LOAD_NT(RtlIsValidHandle);

    LOAD_NT(RtlComputeCrc32);
    LOAD_NT(RtlHashUnicodeString);
    LOAD_NT(RtlGUIDFromString);
    LOAD_NT(RtlStringFromGUID);
    LOAD_NT(RtlFreeUnicodeString);
    LOAD_NT(RtlTimeToSecondsSince1970);
    LOAD_NT(RtlSecondsSince1970ToTime);
    LOAD_NT(RtlTimeToTimeFields);
    LOAD_NT(RtlTimeFieldsToTime);
    LOAD_NT(RtlRandomEx);

    LOAD_NT(RtlDetermineDosPathNameType_U);
    LOAD_NT(RtlIsDosDeviceName_U);
    LOAD_NT(RtlGetFullPathName_U);
    g_api.RtlDosPathNameToNtPathName_U_WithStatus = (pfn_RtlDosPathToNtPathWithStatus)p8_sym(nt, "RtlDosPathNameToNtPathName_U_WithStatus");
    g_api.RtlGetLengthWithoutTrailingPathSeperators = (pfn_RtlGetLenNoTrailSep)p8_sym(nt, "RtlGetLengthWithoutTrailingPathSeperators");
    g_api.RtlGetLengthWithoutLastFullDosOrNtPathElement = (pfn_RtlGetLenNoLastElem)p8_sym(nt, "RtlGetLengthWithoutLastFullDosOrNtPathElement");

    LOAD_NT(RtlCompareUnicodeStrings);
    LOAD_NT(RtlPrefixUnicodeString);
    LOAD_NT(RtlFindCharInUnicodeString);
    LOAD_NT(RtlUnicodeStringToInteger);
    LOAD_NT(RtlInt64ToUnicodeString);
    LOAD_NT(RtlCharToInteger);
    LOAD_NT(RtlEqualDomainName);

    LOAD_NT(RtlCreateEnvironment);
    LOAD_NT(RtlDestroyEnvironment);
    LOAD_NT(RtlSetEnvironmentVariable);
    LOAD_NT(RtlQueryEnvironmentVariable_U);
    LOAD_NT(RtlExpandEnvironmentStrings_U);

    LOAD_NT(RtlInitializeResource);
    LOAD_NT(RtlAcquireResourceExclusive);
    LOAD_NT(RtlAcquireResourceShared);
    LOAD_NT(RtlConvertExclusiveToShared);
    LOAD_NT(RtlConvertSharedToExclusive);
    LOAD_NT(RtlReleaseResource);
    LOAD_NT(RtlDeleteResource);
    LOAD_NT(RtlRunOnceBeginInitialize);
    LOAD_NT(RtlRunOnceComplete);

    g_api.RtlLargeIntegerAdd       = (pfn_RtlLargeIntAdd)p8_sym(nt, "RtlLargeIntegerAdd");
    g_api.RtlLargeIntegerSubtract  = (pfn_RtlLargeIntSub)p8_sym(nt, "RtlLargeIntegerSubtract");
    g_api.RtlLargeIntegerDivide    = (pfn_RtlLargeIntDiv)p8_sym(nt, "RtlLargeIntegerDivide");
    g_api.RtlEnlargedIntegerMultiply = (pfn_RtlEnlargedIntMul)p8_sym(nt, "RtlEnlargedIntegerMultiply");
    LOAD_NT(RtlUshortByteSwap);
    LOAD_NT(RtlUlongByteSwap);
    LOAD_NT(RtlUlonglongByteSwap);

    g_api.nt_wcsicmp  = (pfn_nt_wcsicmp)p8_sym(nt, "_wcsicmp");
    g_api.nt_stricmp  = (pfn_nt_stricmp)p8_sym(nt, "_stricmp");
    g_api.nt_wcslwr_s = (pfn_nt_wcslwr_s)p8_sym(nt, "_wcslwr_s");
    g_api.nt_wcsupr_s = (pfn_nt_wcsupr_s)p8_sym(nt, "_wcsupr_s");
    g_api.nt_strlwr_s = (pfn_nt_strlwr_s)p8_sym(nt, "_strlwr_s");
    g_api.nt_strupr_s = (pfn_nt_strupr_s)p8_sym(nt, "_strupr_s");
    g_api.nt_strnset_s = (pfn_nt_strnset_s)p8_sym(nt, "_strnset_s");
    g_api.nt_iswctype = (pfn_nt_iswctype)p8_sym(nt, "iswctype");
    g_api.nt_towlower = (pfn_nt_towlower)p8_sym(nt, "towlower");
    g_api.nt_towupper = (pfn_nt_towupper)p8_sym(nt, "towupper");
    g_api.nt_tolower  = (pfn_nt_tolower)p8_sym(nt, "tolower");
    g_api.nt_toupper  = (pfn_nt_toupper)p8_sym(nt, "toupper");

    /* Pool 2 */
    LOAD_NT(NtClose);
    LOAD_NT(NtCreateDirectoryObject);
    LOAD_NT(NtOpenDirectoryObject);
    LOAD_NT(NtQueryDirectoryObject);
    LOAD_NT(NtCreateSymbolicLinkObject);
    LOAD_NT(NtQuerySymbolicLinkObject);
    LOAD_NT(NtQueryObject);
    LOAD_NT(NtCreateSection);
    LOAD_NT(NtExtendSection);
    LOAD_NT(NtQuerySection);
    LOAD_NT(NtMapViewOfSection);
    LOAD_NT(NtUnmapViewOfSection);
    LOAD_NT(NtAllocateVirtualMemory);
    LOAD_NT(NtFreeVirtualMemory);
    LOAD_NT(NtQueryVirtualMemory);
    LOAD_NT(NtFlushVirtualMemory);
    LOAD_NT(NtCreateTimer2);
    LOAD_NT(NtSetTimer2);
    LOAD_NT(NtCancelTimer2);
    LOAD_NT(NtCreateIRTimer);
    LOAD_NT(NtSetIRTimer);
    LOAD_NT(NtCreateWorkerFactory);
    LOAD_NT(NtQueryInformationWorkerFactory);
    LOAD_NT(NtSetInformationWorkerFactory);
    LOAD_NT(NtShutdownWorkerFactory);
    LOAD_NT(NtCreateEvent);
    LOAD_NT(NtSetEvent);
    LOAD_NT(NtResetEvent);
    LOAD_NT(NtQueryEvent);
    LOAD_NT(NtSignalAndWaitForSingleObject);
    LOAD_NT(NtQuerySystemInformation);
    LOAD_NT(NtQuerySystemInformationEx);
    LOAD_NT(NtPowerInformation);
    LOAD_NT(NtQueryInformationThread);
    LOAD_NT(NtSuspendThread);
    LOAD_NT(NtResumeThread);
    LOAD_NT(NtTestAlert);
    LOAD_NT(NtFlushProcessWriteBuffers);
    LOAD_NT(RtlIsCurrentProcess);
    LOAD_NT(RtlIsCurrentThread);
    LOAD_NT(LdrFindEntryForAddress);
    LOAD_NT(LdrLockLoaderLock);
    LOAD_NT(LdrUnlockLoaderLock);
    LOAD_NT(LdrGetDllHandleEx);
    LOAD_NT(RtlValidSid);
    LOAD_NT(RtlLengthSid);
    LOAD_NT(RtlEqualSid);
    LOAD_NT(RtlConvertSidToUnicodeString);
    LOAD_NT(RtlCreateServiceSid);
    LOAD_NT(RtlAreAllAccessesGranted);
    LOAD_NT(RtlAreAnyAccessesGranted);
    LOAD_NT(RtlMapGenericMask);
    LOAD_NT(RtlCreateAcl);
    LOAD_NT(RtlValidAcl);
    LOAD_NT(RtlAddAccessAllowedAce);
    LOAD_NT(RtlGetAce);
    LOAD_NT(RtlDeleteAce);
    LOAD_NT(CsrAllocateCaptureBuffer);
    LOAD_NT(CsrFreeCaptureBuffer);
    LOAD_NT(CsrAllocateMessagePointer);
    LOAD_NT(CsrCaptureMessageBuffer);
    LOAD_NT(NtCompactKeys);

    /* Pool 3 */
    LOAD_SYM(ktm, CreateTransaction, "CreateTransaction");
    LOAD_SYM(ktm, CommitTransaction, "CommitTransaction");
    LOAD_SYM(ktm, RollbackTransaction, "RollbackTransaction");
    LOAD_SYM(ktm, GetTransactionInformation, "GetTransactionInformation");
    LOAD_SYM(ktm, SetTransactionInformation, "SetTransactionInformation");
    LOAD_SYM(ktm, GetTransactionId, "GetTransactionId");

    LOAD_NT(NtCreateTransaction);
    LOAD_NT(NtQueryInformationTransaction);
    LOAD_NT(NtCommitTransaction);
    LOAD_NT(NtRollbackTransaction);
    LOAD_NT(NtCreateTransactionManager);

    LOAD_SYM(k32, CreateFileTransactedW, "CreateFileTransactedW");
    LOAD_NT(NtCreateJobSet);

    LOAD_SYM(kb, QueryIoRingCapabilities, "QueryIoRingCapabilities");
    LOAD_SYM(kb, CreateIoRing, "CreateIoRing");
    LOAD_SYM(kb, CloseIoRing, "CloseIoRing");
    LOAD_SYM(kb, IsIoRingOpSupported, "IsIoRingOpSupported");
    LOAD_SYM(kb, GetIoRingInfo, "GetIoRingInfo");
    LOAD_SYM(kb, BuildIoRingReadFile, "BuildIoRingReadFile");
    LOAD_SYM(kb, SubmitIoRing, "SubmitIoRing");
    LOAD_SYM(kb, PopIoRingCompletion, "PopIoRingCompletion");

    LOAD_NT(NtCreateWnfStateName);
    LOAD_NT(NtQueryWnfStateData);
    LOAD_NT(NtUpdateWnfStateData);
    LOAD_NT(NtQueryWnfStateNameInformation);
    LOAD_NT(NtDeleteWnfStateData);
    LOAD_NT(NtDeleteWnfStateName);

    LOAD_NT(NtQueryAuxiliaryCounterFrequency);
    LOAD_NT(NtCreateEnclave);
    LOAD_NT(NtCreateProfile);
    LOAD_NT(NtStartProfile);
    LOAD_NT(NtStopProfile);

    LOAD_NT(NtSetInformationProcess);
    LOAD_NT(NtQuerySystemTime);
    LOAD_NT(RtlCaptureContext);
    LOAD_NT(NtWow64IsProcessorFeaturePresent);
}

/* =========================================================================
 * Shared Helpers
 * ========================================================================= */

static void p8_init_us(P8_UNICODE_STRING *us, const WCHAR *s) {
    us->Buffer = (PWSTR)(uintptr_t)s;
    us->Length = s ? (USHORT)(wcslen(s) * sizeof(WCHAR)) : 0;
    us->MaximumLength = s ? (USHORT)(us->Length + sizeof(WCHAR)) : 0;
}

static void p8_init_as(P8_ANSI_STRING *as, const char *s) {
    as->Buffer = (PSTR)(uintptr_t)s;
    as->Length = s ? (USHORT)strlen(s) : 0;
    as->MaximumLength = s ? (USHORT)(as->Length + 1u) : 0;
}

static void p8_init_oa(P8_OBJECT_ATTRIBUTES *oa, HANDLE root, P8_UNICODE_STRING *name, ULONG attrs) {
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

/* Deterministic SIDs: World (S-1-1-0) and AuthUsers (S-1-5-11) */
static const BYTE kSidWorld[12]     = { 1, 1, 0,0,0,0,0,1, 0,0,0,0 };
static const BYTE kSidAuthUsers[12] = { 1, 1, 0,0,0,0,0,5, 11,0,0,0 };

static ULONG build_null_dacl_self_rel_sd(BYTE *out, ULONG cap) {
    SECURITY_DESCRIPTOR abs_sd;
    if (!InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION)) return 0;
    if (!SetSecurityDescriptorDacl(&abs_sd, TRUE, NULL, FALSE)) return 0;
    DWORD sz = cap;
    memset(out, 0, cap);
    if (!MakeSelfRelativeSD(&abs_sd, out, &sz)) return 0;
    return GetSecurityDescriptorLength(out);
}

/* Generic / AVL table callbacks */
typedef struct P8_TBL_ELEM {
    uint32_t key;
    uint32_t val;
} P8_TBL_ELEM;

static int WINAPI p8_gen_cmp(P8_GENERIC_TABLE *t, PVOID a, PVOID b) {
    (void)t;
    uint32_t ka = ((const P8_TBL_ELEM *)a)->key;
    uint32_t kb = ((const P8_TBL_ELEM *)b)->key;
    return (ka < kb) ? 0 : (ka > kb) ? 1 : 2; /* LessThan=0, GreaterThan=1, Equal=2 */
}
static PVOID WINAPI p8_gen_alloc(P8_GENERIC_TABLE *t, ULONG sz) { (void)t; return HeapAlloc(GetProcessHeap(), 0, sz); }
static VOID  WINAPI p8_gen_free(P8_GENERIC_TABLE *t, PVOID p) { (void)t; HeapFree(GetProcessHeap(), 0, p); }

static int WINAPI p8_avl_cmp(P8_AVL_TABLE *t, PVOID a, PVOID b) {
    (void)t;
    uint32_t ka = ((const P8_TBL_ELEM *)a)->key;
    uint32_t kb = ((const P8_TBL_ELEM *)b)->key;
    return (ka < kb) ? 0 : (ka > kb) ? 1 : 2;
}
static PVOID WINAPI p8_avl_alloc(P8_AVL_TABLE *t, ULONG sz) { (void)t; return HeapAlloc(GetProcessHeap(), 0, sz); }
static VOID  WINAPI p8_avl_free(P8_AVL_TABLE *t, PVOID p) { (void)t; HeapFree(GetProcessHeap(), 0, p); }

typedef struct P8_RB_ITEM {
    P8_RB_NODE node;
    uint32_t   key;
} P8_RB_ITEM;

static void rb_insert_key(P8_RB_TREE *tree, P8_RB_ITEM *item) {
    P8_RB_NODE *parent = tree->Root;
    BOOLEAN right = FALSE;
    while (parent) {
        P8_RB_ITEM *pi = (P8_RB_ITEM *)parent;
        if (item->key < pi->key) {
            if (!parent->Left) { right = FALSE; break; }
            parent = parent->Left;
        } else {
            if (!parent->Right) { right = TRUE; break; }
            parent = parent->Right;
        }
    }
    g_api.RtlRbInsertNodeEx(tree, parent, right, &item->node);
}

static uint64_t hash_range_list(P8_RTL_RANGE_LIST *rl) {
    if (!g_api.RtlGetFirstRange || !g_api.RtlGetNextRange) return 0;
    P8_RTL_RANGE_ITER it;
    P8_RTL_RANGE *r = NULL;
    uint64_t h = 0xCBF29CE484222325ULL;
    P8_NTSTATUS st = g_api.RtlGetFirstRange(rl, &it, &r);
    int guard = 0;
    while (st == 0 && r && guard++ < 256) {
        uint64_t pair[3] = { r->Start, r->End, ((uint64_t)r->Attributes << 8) | r->Flags };
        h ^= sf_hash_bytes(pair, sizeof(pair));
        h *= 0x100000001B3ULL;
        st = g_api.RtlGetNextRange(&it, &r, TRUE);
    }
    return h;
}

/* =========================================================================
 * POOL 1: rtl_ds (Stage 1, Stage 2, Stage 3A, Stage 3B)
 * ========================================================================= */

/* Catch both standard SEH faults and RtlRaiseStatus codes thrown by ntdll PropertySet routines on Win11. */
static int propset_exc_catchable(DWORD c) {
    if (sf_exc_catchable(c)) return 1;
    if (c == 0xC00000FDUL || c == 0xC0000409UL || c == 0x80000003UL || c == 0x80000004UL)
        return 0;
    return (c & 0x80000000UL) != 0;
}

static void rtl_ds_stage1(sf_config_t *cfg) {
    const char *pool = "rtl_ds";
    uint32_t step = 0;

    /* 1. AVL & Generic & Splay & RB trees */
    if (g_api.RtlInitializeGenericTableAvl && g_api.RtlInsertElementGenericTableAvl &&
        g_api.RtlLookupElementGenericTableAvl && g_api.RtlDeleteElementGenericTableAvl &&
        g_api.RtlNumberGenericTableElementsAvl && g_api.RtlGetElementGenericTableAvl) {
        P8_AVL_TABLE avl;
        g_api.RtlInitializeGenericTableAvl(&avl, p8_avl_cmp, p8_avl_alloc, p8_avl_free, NULL);
        static const uint32_t keys[8] = { 50, 20, 80, 10, 30, 70, 90, 20 };
        uint64_t h = 0;
        for (int i = 0; i < 8; i++) {
            P8_TBL_ELEM e = { keys[i], keys[i] * 7u };
            BOOLEAN nw = FALSE;
            P8_TBL_ELEM *ins = (P8_TBL_ELEM *)g_api.RtlInsertElementGenericTableAvl(&avl, &e, sizeof(e), &nw);
            uint32_t rec[2] = { ins ? ins->val : 0u, (uint32_t)nw };
            h ^= sf_hash_bytes(rec, sizeof(rec));
        }
        ULONG cnt = g_api.RtlNumberGenericTableElementsAvl(&avl);
        P8_TBL_ELEM *e0 = (P8_TBL_ELEM *)g_api.RtlGetElementGenericTableAvl(&avl, 0);
        P8_TBL_ELEM *e99 = (P8_TBL_ELEM *)g_api.RtlGetElementGenericTableAvl(&avl, 99);
        P8_TBL_ELEM q30 = { 30, 0 };
        P8_TBL_ELEM *lk30 = (P8_TBL_ELEM *)g_api.RtlLookupElementGenericTableAvl(&avl, &q30);
        P8_TBL_ELEM miss = { 999, 0 };
        BOOLEAN del_miss = g_api.RtlDeleteElementGenericTableAvl(&avl, &miss);
        sf_log_step(cfg, pool, 0, step++, "avl_basic", (int64_t)cnt, 0,
                    "e0=%u,e99=%d,lk=%u,dm=%d,h=%016llx", e0 ? e0->key : 0u, e99 ? 1 : 0,
                    lk30 ? lk30->val : 0u, (int)del_miss, (unsigned long long)h);
        for (int i = 0; i < 7; i++) {
            P8_TBL_ELEM e = { keys[i], 0 };
            g_api.RtlDeleteElementGenericTableAvl(&avl, &e);
        }
        sf_log_step(cfg, pool, 0, step++, "avl_empty", (int64_t)g_api.RtlNumberGenericTableElementsAvl(&avl), 0,
                    "empty=%d", g_api.RtlIsGenericTableEmptyAvl ? (int)g_api.RtlIsGenericTableEmptyAvl(&avl) : -1);
    } else {
        sf_log_step(cfg, pool, 0, step++, "avl_basic", 0, 0, "skip=1");
        sf_log_step(cfg, pool, 0, step++, "avl_empty", 0, 0, "skip=1");
    }

    if (g_api.RtlInitializeGenericTable && g_api.RtlInsertElementGenericTable &&
        g_api.RtlLookupElementGenericTable && g_api.RtlDeleteElementGenericTable &&
        g_api.RtlNumberGenericTableElements && g_api.RtlGetElementGenericTable) {
        P8_GENERIC_TABLE gt;
        g_api.RtlInitializeGenericTable(&gt, p8_gen_cmp, p8_gen_alloc, p8_gen_free, NULL);
        for (uint32_t k = 1; k <= 6; k++) {
            P8_TBL_ELEM e = { k * 11u, k + 100u };
            BOOLEAN nw = FALSE;
            g_api.RtlInsertElementGenericTable(&gt, &e, sizeof(e), &nw);
        }
        P8_TBL_ELEM *g2 = (P8_TBL_ELEM *)g_api.RtlGetElementGenericTable(&gt, 2);
        P8_TBL_ELEM q = { 33u, 0 };
        P8_TBL_ELEM *lk = (P8_TBL_ELEM *)g_api.RtlLookupElementGenericTable(&gt, &q);
        sf_log_step(cfg, pool, 0, step++, "gen_basic", (int64_t)g_api.RtlNumberGenericTableElements(&gt), 0,
                    "g2=%u,lk=%u", g2 ? g2->key : 0u, lk ? lk->val : 0u);
        for (uint32_t k = 1; k <= 6; k++) {
            P8_TBL_ELEM e = { k * 11u, 0 };
            g_api.RtlDeleteElementGenericTable(&gt, &e);
        }
    } else {
        sf_log_step(cfg, pool, 0, step++, "gen_basic", 0, 0, "skip=1");
    }

    if (g_api.RtlSplay && g_api.RtlDelete && g_api.RtlRealSuccessor && g_api.RtlRealPredecessor &&
        g_api.RtlRbInsertNodeEx && g_api.RtlRbRemoveNode) {
        P8_SPLAY_LINKS n[3];
        memset(n, 0, sizeof(n));
        n[1].Parent = &n[1]; n[1].LeftChild = &n[0]; n[1].RightChild = &n[2];
        n[0].Parent = &n[1]; n[2].Parent = &n[1];
        P8_SPLAY_LINKS *s0 = g_api.RtlRealSuccessor(&n[0]);
        P8_SPLAY_LINKS *p2 = g_api.RtlRealPredecessor(&n[2]);
        P8_SPLAY_LINKS *rt = g_api.RtlSplay(&n[0]);
        P8_SPLAY_LINKS *rt2 = g_api.RtlDelete(&n[1]);

        P8_RB_TREE rbt = { NULL, NULL };
        P8_RB_ITEM rbi[5];
        memset(rbi, 0, sizeof(rbi));
        static const uint32_t rbk[5] = { 40, 10, 30, 50, 20 };
        for (int i = 0; i < 5; i++) { rbi[i].key = rbk[i]; rb_insert_key(&rbt, &rbi[i]); }
        uint32_t min1 = rbt.Min ? ((P8_RB_ITEM *)rbt.Min)->key : 0u;
        g_api.RtlRbRemoveNode(&rbt, &rbi[1].node); /* remove 10 */
        uint32_t min2 = rbt.Min ? ((P8_RB_ITEM *)rbt.Min)->key : 0u;
        sf_log_step(cfg, pool, 0, step++, "splay_rb", (int64_t)((s0 == &n[1]) + (p2 == &n[1]) + (rt == &n[0]) + (rt2 != NULL)), 0,
                    "min1=%u,min2=%u", min1, min2);
    } else {
        sf_log_step(cfg, pool, 0, step++, "splay_rb", 0, 0, "skip=1");
    }

    /* 2. RangeList boundary sweep */
    if (g_api.RtlInitializeRangeList && g_api.RtlAddRange && g_api.RtlFindRange &&
        g_api.RtlInvertRangeList && g_api.RtlCopyRangeList && g_api.RtlDeleteRange &&
        g_api.RtlMergeRangeLists && g_api.RtlFreeRangeList && g_api.RtlIsRangeAvailable) {
        P8_RTL_RANGE_LIST rl, rl2, inv, mrg;
        g_api.RtlInitializeRangeList(&rl);
        g_api.RtlInitializeRangeList(&rl2);
        g_api.RtlInitializeRangeList(&inv);
        g_api.RtlInitializeRangeList(&mrg);
        void *ownA = (void *)(uintptr_t)0x1000;
        void *ownB = (void *)(uintptr_t)0x2000;

        P8_NTSTATUS s1 = g_api.RtlAddRange(&rl, 0x1000, 0x1FFF, 1, 0, NULL, ownA);
        P8_NTSTATUS s2 = g_api.RtlAddRange(&rl, 0x3000, 0x3FFF, 2, 0, NULL, ownB);
        P8_NTSTATUS s3 = g_api.RtlAddRange(&rl, 0x1500, 0x2500, 0, 0, NULL, ownB); /* conflict */
        P8_NTSTATUS s4 = g_api.RtlAddRange(&rl, 0x2000, 0x1000, 0, 0, NULL, ownA); /* invalid */
        BOOLEAN avail = FALSE;
        P8_NTSTATUS s5 = g_api.RtlIsRangeAvailable(&rl, 0x2000, 0x2FFF, 0, 0, NULL, NULL, &avail);
        ULONGLONG found = 0;
        P8_NTSTATUS s6 = g_api.RtlFindRange(&rl, 0x1000, 0x5000, 0x1000, 0x1000, 0, 0, NULL, NULL, &found);
        P8_NTSTATUS s7 = g_api.RtlInvertRangeList(&inv, &rl);
        P8_NTSTATUS s8 = g_api.RtlCopyRangeList(&rl2, &rl);
        P8_NTSTATUS s9 = g_api.RtlDeleteRange(&rl, 0x1400, 0x17FF, ownA); /* split */
        P8_NTSTATUS s10 = g_api.RtlMergeRangeLists(&rl, &rl, &rl2, 0); /* alias invalid */
        P8_NTSTATUS s10b = g_api.RtlMergeRangeLists(&mrg, &rl, &rl2, 1 /* MERGE_IF_CONFLICT */);
        P8_NTSTATUS s11 = g_api.RtlDeleteOwnersRanges ? g_api.RtlDeleteOwnersRanges(&rl, ownA) : 0;
        sf_log_step(cfg, pool, 0, step++, "rangelist_sweep", (int64_t)(uint32_t)s1, 0,
                    "c=%08lx,inv=%08lx,av=%d,f=%llx,ih=%016llx,sp=%08lx,al=%08lx,mg=%08lx/%lu,do=%08lx,cnt=%lu",
                    (unsigned long)(uint32_t)s3, (unsigned long)(uint32_t)s4, (int)avail,
                    (unsigned long long)found, (unsigned long long)hash_range_list(&inv),
                    (unsigned long)(uint32_t)s9, (unsigned long)(uint32_t)s10,
                    (unsigned long)(uint32_t)s10b, (unsigned long)mrg.Count,
                    (unsigned long)(uint32_t)s11, (unsigned long)rl.Count);
        (void)s2; (void)s5; (void)s6; (void)s7; (void)s8;
        g_api.RtlFreeRangeList(&rl);
        g_api.RtlFreeRangeList(&rl2);
        g_api.RtlFreeRangeList(&inv);
        g_api.RtlFreeRangeList(&mrg);
    } else {
        sf_log_step(cfg, pool, 0, step++, "rangelist_sweep", 0, 0, "skip=1");
    }

    /* 3. BitMap boundary sweep */
    if (g_api.RtlInitializeBitMap && g_api.RtlFindClearBitsAndSet &&
        g_api.RtlAreBitsSet && g_api.RtlNumberOfSetBits) {
        ULONG bits[4] = { 0, 0, 0, 0 };
        P8_RTL_BITMAP bm;
        g_api.RtlInitializeBitMap(&bm, bits, 128);
        ULONG p1 = g_api.RtlFindClearBitsAndSet(&bm, 5, 0);
        ULONG p2 = g_api.RtlFindClearBitsAndSet(&bm, 10, 3);
        ULONG p3 = g_api.RtlFindClearBitsAndSet(&bm, 200, 0); /* ~0 */
        BOOLEAN a1 = g_api.RtlAreBitsSet(&bm, 0, 15);
        BOOLEAN a2 = g_api.RtlAreBitsSet(&bm, 14, 3);
        if (g_api.RtlSetBit) g_api.RtlSetBit(&bm, 64);
        if (g_api.RtlClearBit) g_api.RtlClearBit(&bm, 2);
        BOOLEAN t64 = g_api.RtlTestBit ? g_api.RtlTestBit(&bm, 64) : FALSE;
        ULONG nset = g_api.RtlNumberOfSetBits(&bm);
        sf_log_step(cfg, pool, 0, step++, "bitmap_sweep", (int64_t)nset, 0,
                    "p1=%lu,p2=%lu,p3=%lx,a1=%d,a2=%d,t64=%d,h=%016llx",
                    (unsigned long)p1, (unsigned long)p2, (unsigned long)p3, (int)a1, (int)a2, (int)t64,
                    (unsigned long long)sf_hash_bytes(bits, sizeof(bits)));
    } else {
        sf_log_step(cfg, pool, 0, step++, "bitmap_sweep", 0, 0, "skip=1");
    }

    /* 4. Atom table & Prefix table */
    if (g_api.RtlCreateAtomTable && g_api.RtlAddAtomToAtomTable &&
        g_api.RtlLookupAtomInAtomTable && g_api.RtlDeleteAtomFromAtomTable &&
        g_api.RtlDestroyAtomTable) {
        PVOID at = NULL;
        P8_NTSTATUS st1 = g_api.RtlCreateAtomTable(37, &at);
        USHORT a1 = 0, a2 = 0, a3 = 0;
        P8_NTSTATUS st2 = at ? g_api.RtlAddAtomToAtomTable(at, L"AlphaAtom", &a1) : -1;
        P8_NTSTATUS st3 = at ? g_api.RtlLookupAtomInAtomTable(at, L"alphaatom", &a2) : -1;
        P8_NTSTATUS st4 = at ? g_api.RtlLookupAtomInAtomTable(at, L"NoSuchAtom", &a3) : -1;
        P8_NTSTATUS st5 = at ? g_api.RtlDeleteAtomFromAtomTable(at, a1) : -1;
        P8_NTSTATUS st6 = at ? g_api.RtlDestroyAtomTable(at) : -1;
        sf_log_step(cfg, pool, 0, step++, "atom_table", (int64_t)(uint32_t)st1, 0,
                    "add=%08lx,eq=%d,miss=%08lx,del=%08lx,dst=%08lx",
                    (unsigned long)(uint32_t)st2, (a1 != 0 && a1 == a2) ? 1 : 0,
                    (unsigned long)(uint32_t)st4, (unsigned long)(uint32_t)st5, (unsigned long)(uint32_t)st6);
        (void)st3;
    } else {
        sf_log_step(cfg, pool, 0, step++, "atom_table", 0, 0, "skip=1");
    }

    if (g_api.PfxInitialize && g_api.PfxInsertPrefix && g_api.PfxFindPrefix && g_api.PfxRemovePrefix) {
        P8_PREFIX_TABLE pt;
        g_api.PfxInitialize(&pt);
        P8_ANSI_STRING s1, s2, q1, q2;
        p8_init_as(&s1, "\\Device");
        p8_init_as(&s2, "\\Device\\Harddisk");
        p8_init_as(&q1, "\\Device\\Harddisk\\Vol1");
        p8_init_as(&q2, "\\Other");
        P8_PREFIX_ENTRY e1, e2;
        memset(&e1, 0, sizeof(e1));
        memset(&e2, 0, sizeof(e2));
        BOOLEAN i1 = g_api.PfxInsertPrefix(&pt, &s1, &e1);
        BOOLEAN i2 = g_api.PfxInsertPrefix(&pt, &s2, &e2);
        P8_PREFIX_ENTRY *f1 = g_api.PfxFindPrefix(&pt, &q1);
        P8_PREFIX_ENTRY *f2 = g_api.PfxFindPrefix(&pt, &q2);
        g_api.PfxRemovePrefix(&pt, &e2);
        P8_PREFIX_ENTRY *f3 = g_api.PfxFindPrefix(&pt, &q1);
        g_api.PfxRemovePrefix(&pt, &e1);
        sf_log_step(cfg, pool, 0, step++, "pfx_table", (int64_t)(i1 + i2), 0,
                    "f1=%d,f2=%d,f3=%d", f1 == &e2 ? 1 : 0, f2 == NULL ? 1 : 0, f3 == &e1 ? 1 : 0);
    } else {
        sf_log_step(cfg, pool, 0, step++, "pfx_table", 0, 0, "skip=1");
    }

    /* 5. RTL_MEMORY_STREAM */
    if (g_api.RtlInitMemoryStream) {
        P8_RTL_MEMORY_STREAM ms;
        memset(&ms, 0, sizeof(ms));
        BYTE backing[32];
        for (int i = 0; i < 32; i++) backing[i] = (BYTE)(0x40 + i);
        BYTE rbuf[16];
        memset(rbuf, 0, sizeof(rbuf));
        P8_STATSTG stg;
        memset(&stg, 0, sizeof(stg));
        volatile ULONG r1 = 0, r2 = 0, got = 0;
        volatile uint64_t pos = 0;
        volatile HRESULT hr_rd = E_FAIL, hr_sk = E_FAIL, hr_wr = E_FAIL, hr_st = E_FAIL;
        volatile DWORD exc = 0;
        SF_TRY {
            g_api.RtlInitMemoryStream(&ms);
            ms.Begin = backing;
            ms.Current = backing;
            ms.End = backing + sizeof(backing);
            P8_ISTREAM *stm = (P8_ISTREAM *)&ms;
            r1 = stm->lpVtbl->AddRef(stm);
            ULONG lgot = 0;
            hr_rd = stm->lpVtbl->Read(stm, rbuf, 12, &lgot);
            got = lgot;
            uint64_t lpos = 0;
            hr_sk = stm->lpVtbl->Seek(stm, -4, 1 /* CUR */, &lpos);
            pos = lpos;
            hr_wr = stm->lpVtbl->Write(stm, "ABCD", 4, &lgot);
            hr_st = stm->lpVtbl->Stat(stm, &stg, 1 /* STATFLAG_NONAME */);
            r2 = stm->lpVtbl->Release(stm);
        } SF_CATCH(exc) {
            hr_rd = (HRESULT)exc;
        } SF_TRY_END;
        (void)got;
        sf_log_step(cfg, pool, 0, step++, "memstream_basic", (int64_t)(uint32_t)hr_rd, 0,
                    "r=%lu/%lu,sk=%lx,pos=%llu,wr=%lx,st=%lx,cb=%llu,h=%016llx,seh=%lx",
                    (unsigned long)r1, (unsigned long)r2, (unsigned long)(uint32_t)hr_sk,
                    (unsigned long long)pos, (unsigned long)(uint32_t)hr_wr,
                    (unsigned long)(uint32_t)hr_st, (unsigned long long)stg.cbSize,
                    (unsigned long long)sf_hash_bytes(rbuf, 12), (unsigned long)exc);
    } else {
        sf_log_step(cfg, pool, 0, step++, "memstream_basic", 0, 0, "skip=1");
    }

    /* 6. Rtl*PropertySet (Guid <-> Name + Variant <-> Property, wrapped in SF_TRY) */
    if (g_api.RtlGuidToPropertySetName && g_api.RtlPropertySetNameToGuid &&
        g_api.RtlConvertVariantToProperty && g_api.PropertyLengthAsVariant &&
        g_api.RtlConvertPropertyToVariant) {
        static const GUID kFmt = { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB,0x91,0x08,0x00,0x2B,0x27,0xB3,0xD9 } };
        WCHAR nbuf[32];
        memset(nbuf, 0, sizeof(nbuf));
        GUID g_out;
        memset(&g_out, 0, sizeof(g_out));
        volatile ULONG nlen = 0;
        volatile P8_NTSTATUS st_n2g = 0;
        volatile DWORD exc = 0;
        SF_TRY_FILTER(propset_exc_catchable) {
            nlen = g_api.RtlGuidToPropertySetName(&kFmt, nbuf);
            st_n2g = g_api.RtlPropertySetNameToGuid(nlen, nbuf, &g_out);
        } SF_CATCH(exc) {
            st_n2g = (P8_NTSTATUS)exc;
        } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "propset_guid", (int64_t)(uint32_t)st_n2g, 0,
                    "len=%lu,eq=%d,seh=%lx", (unsigned long)nlen,
                    memcmp(&g_out, &kFmt, sizeof(GUID)) == 0 ? 1 : 0, (unsigned long)exc);

        ULONG ser_words[32];
        BYTE *ser = (BYTE *)ser_words;
        memset(ser_words, 0, sizeof(ser_words));
        P8_PROPVARIANT vin;
        memset(&vin, 0, sizeof(vin));
        vin.vt = 19 /* VT_UI4 */;
        vin.u.ulVal = 0x12345678u;
        ULONG cb = sizeof(ser_words);
        volatile ULONG vlen = 0;
        volatile int ok_ser = 0, ok_p2v = 0;
        volatile ULONG out_val = 0;
        exc = 0;
        SF_TRY_FILTER(propset_exc_catchable) {
            void *ep = g_api.RtlConvertVariantToProperty(&vin, 1200, ser, &cb, 2, FALSE, NULL);
            ok_ser = (ep != NULL);
            if (ok_ser) {
                vlen = g_api.PropertyLengthAsVariant(ser, cb, 1200, 0);
                P8_PROPVARIANT vout;
                memset(&vout, 0, sizeof(vout));
                ok_p2v = g_api.RtlConvertPropertyToVariant(ser, 1200, &vout, NULL) ? 1 : 0;
                out_val = vout.u.ulVal;
            }
        } SF_CATCH(exc) {
            ok_ser = -1;
        } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "propset_conv", (int64_t)ok_ser, 0,
                    "cb=%lu,vl=%lu,p2v=%d,v=%lx,seh=%lx",
                    (unsigned long)cb, (unsigned long)vlen, (int)ok_p2v,
                    (unsigned long)out_val, (unsigned long)exc);
    } else {
        sf_log_step(cfg, pool, 0, step++, "propset_guid", 0, 0, "skip=1");
        sf_log_step(cfg, pool, 0, step++, "propset_conv", 0, 0, "skip=1");
    }

    /* 7. LZNT1 compression + RTL HandleTable */
    if (g_api.RtlGetCompressionWorkSpaceSize && g_api.RtlCompressBuffer && g_api.RtlDecompressBuffer) {
        ULONG ws_c = 0, ws_f = 0;
        P8_NTSTATUS sw = g_api.RtlGetCompressionWorkSpaceSize(2 /* LZNT1 */, &ws_c, &ws_f);
        BYTE src[128], cmp[256], dst[128];
        for (int i = 0; i < 128; i++) src[i] = (BYTE)((i % 8) + 'A');
        ULONG csz = 0, dsz = 0;
        P8_NTSTATUS sc = -1, sd = -1;
        void *ws = (sw == 0 && ws_c > 0 && ws_c < (1u << 20)) ? HeapAlloc(GetProcessHeap(), 0, ws_c) : NULL;
        if (ws) {
            sc = g_api.RtlCompressBuffer(2, src, sizeof(src), cmp, sizeof(cmp), 4096, &csz, ws);
            if (sc == 0) sd = g_api.RtlDecompressBuffer(2, dst, sizeof(dst), cmp, csz, &dsz);
            HeapFree(GetProcessHeap(), 0, ws);
        }
        sf_log_step(cfg, pool, 0, step++, "rtl_lznt1", (int64_t)(uint32_t)sw, 0,
                    "sc=%08lx,sd=%08lx,eq=%d", (unsigned long)(uint32_t)sc, (unsigned long)(uint32_t)sd,
                    (sd == 0 && dsz == sizeof(src) && memcmp(src, dst, sizeof(src)) == 0) ? 1 : 0);
    } else {
        sf_log_step(cfg, pool, 0, step++, "rtl_lznt1", 0, 0, "skip=1");
    }

    if (g_api.RtlInitializeHandleTable && g_api.RtlAllocateHandle &&
        g_api.RtlIsValidHandle && g_api.RtlFreeHandle && g_api.RtlDestroyHandleTable) {
        P8_RTL_HANDLE_TABLE ht;
        memset(&ht, 0, sizeof(ht));
        g_api.RtlInitializeHandleTable(16, 16, &ht);
        ULONG idx = 0;
        P8_RTL_HANDLE_ENTRY *e = g_api.RtlAllocateHandle(&ht, &idx);
        BOOLEAN v1 = e ? g_api.RtlIsValidHandle(&ht, e) : FALSE;
        BOOLEAN fr = e ? g_api.RtlFreeHandle(&ht, e) : FALSE;
        BOOLEAN v2 = e ? g_api.RtlIsValidHandle(&ht, e) : FALSE;
        P8_NTSTATUS dst = g_api.RtlDestroyHandleTable(&ht);
        sf_log_step(cfg, pool, 0, step++, "rtl_htbl", (int64_t)(uint32_t)dst, 0,
                    "idx=%lu,v1=%d,fr=%d,v2=%d", (unsigned long)idx, (int)v1, (int)fr, (int)v2);
    } else {
        sf_log_step(cfg, pool, 0, step++, "rtl_htbl", 0, 0, "skip=1");
    }

    /* 8. RTL core utilities (CRC32, Hash, GUID, Time, RandomEx) */
    if (g_api.RtlComputeCrc32 && g_api.RtlHashUnicodeString &&
        g_api.RtlGUIDFromString && g_api.RtlStringFromGUID && g_api.RtlFreeUnicodeString &&
        g_api.RtlTimeToSecondsSince1970 && g_api.RtlSecondsSince1970ToTime &&
        g_api.RtlTimeToTimeFields && g_api.RtlTimeFieldsToTime) {
        ULONG crc = g_api.RtlComputeCrc32(0, (const BYTE *)"123456789", 9);
        P8_UNICODE_STRING us;
        p8_init_us(&us, L"TitaniaHash");
        ULONG hv = 0;
        P8_NTSTATUS sh = g_api.RtlHashUnicodeString(&us, TRUE, 0 /* X65599 */, &hv);
        P8_UNICODE_STRING gus;
        p8_init_us(&gus, L"{12345678-9ABC-DEF0-1122-334455667788}");
        GUID g;
        memset(&g, 0, sizeof(g));
        P8_NTSTATUS sg1 = g_api.RtlGUIDFromString(&gus, &g);
        P8_UNICODE_STRING gstr;
        memset(&gstr, 0, sizeof(gstr));
        P8_NTSTATUS sg2 = g_api.RtlStringFromGUID(&g, &gstr);
        uint64_t gh = (sg2 == 0 && gstr.Buffer) ? sf_hash_bytes(gstr.Buffer, gstr.Length) : 0;
        if (sg2 == 0 && gstr.Buffer) g_api.RtlFreeUnicodeString(&gstr);

        LARGE_INTEGER ft, ft2;
        g_api.RtlSecondsSince1970ToTime(1700000000u, &ft);
        ULONG sec_back = 0;
        BOOLEAN tb = g_api.RtlTimeToSecondsSince1970(&ft, &sec_back);
        P8_TIME_FIELDS tf;
        memset(&tf, 0, sizeof(tf));
        g_api.RtlTimeToTimeFields(&ft, &tf);
        BOOLEAN tfb = g_api.RtlTimeFieldsToTime(&tf, &ft2);
        ULONG rseed = 0x12345u;
        ULONG rval = g_api.RtlRandomEx ? g_api.RtlRandomEx(&rseed) : 0;
        int r_ok = (g_api.RtlRandomEx && (rval != 0 || rseed != 0x12345u)) ? 1 : 0;
        sf_log_step(cfg, pool, 0, step++, "rtl_core_util", (int64_t)crc, 0,
                    "sh=%08lx,hv=%lx,g1=%08lx,gh=%016llx,tb=%d,s=%lu,tf=%d,eq=%d,r_ok=%d",
                    (unsigned long)(uint32_t)sh, (unsigned long)hv, (unsigned long)(uint32_t)sg1,
                    (unsigned long long)gh, (int)tb, (unsigned long)sec_back, (int)tfb,
                    ft.QuadPart == ft2.QuadPart ? 1 : 0, r_ok);
    } else {
        sf_log_step(cfg, pool, 0, step++, "rtl_core_util", 0, 0, "skip=1");
    }

    /* 9. Path & String Ext & Env & Resource/RunOnce */
    if (g_api.RtlDetermineDosPathNameType_U && g_api.RtlIsDosDeviceName_U &&
        g_api.RtlGetFullPathName_U && g_api.RtlDosPathNameToNtPathName_U_WithStatus &&
        g_api.RtlFreeUnicodeString) {
        static const WCHAR *kPaths[5] = {
            L"C:\\Windows\\System32\\ntdll.dll",
            L"\\\\server\\share\\file.txt",
            L"\\\\?\\C:\\dir\\sub\\",
            L"CON",
            L"C:\\dir\\..\\a\\b.txt"
        };
        uint64_t ph = 0;
        for (int i = 0; i < 5; i++) {
            ULONG pt = g_api.RtlDetermineDosPathNameType_U(kPaths[i]);
            ULONG dd = g_api.RtlIsDosDeviceName_U(kPaths[i]);
            WCHAR fbuf[128];
            WCHAR *fp = NULL;
            ULONG fl = g_api.RtlGetFullPathName_U(kPaths[i], sizeof(fbuf), fbuf, &fp);
            ULONG rec[3] = { pt, dd, fl };
            ph ^= sf_hash_bytes(rec, sizeof(rec));
            ph *= 0x100000001B3ULL;
        }
        P8_UNICODE_STRING ntu;
        memset(&ntu, 0, sizeof(ntu));
        P8_NTSTATUS sn = g_api.RtlDosPathNameToNtPathName_U_WithStatus(L"C:\\Temp\\foo.bin", &ntu, NULL, NULL);
        uint64_t nh = (sn == 0 && ntu.Buffer) ? sf_hash_bytes(ntu.Buffer, ntu.Length) : 0;
        if (sn == 0 && ntu.Buffer) g_api.RtlFreeUnicodeString(&ntu);

        ULONG tlen = 0, llen = 0;
        P8_UNICODE_STRING sp;
        p8_init_us(&sp, L"C:\\alpha\\beta\\\\");
        P8_NTSTATUS st_tr = g_api.RtlGetLengthWithoutTrailingPathSeperators
            ? g_api.RtlGetLengthWithoutTrailingPathSeperators(0, &sp, &tlen) : -1;
        P8_NTSTATUS st_la = g_api.RtlGetLengthWithoutLastFullDosOrNtPathElement
            ? g_api.RtlGetLengthWithoutLastFullDosOrNtPathElement(0, &sp, &llen) : -1;
        sf_log_step(cfg, pool, 0, step++, "rtl_path_sweep", (int64_t)(uint32_t)sn, 0,
                    "ph=%016llx,nh=%016llx,tr=%08lx/%lu,la=%08lx/%lu",
                    (unsigned long long)ph, (unsigned long long)nh,
                    (unsigned long)(uint32_t)st_tr, (unsigned long)tlen,
                    (unsigned long)(uint32_t)st_la, (unsigned long)llen);
    } else {
        sf_log_step(cfg, pool, 0, step++, "rtl_path_sweep", 0, 0, "skip=1");
    }

    if (g_api.RtlCompareUnicodeStrings && g_api.RtlPrefixUnicodeString &&
        g_api.RtlFindCharInUnicodeString && g_api.RtlUnicodeStringToInteger &&
        g_api.RtlInt64ToUnicodeString && g_api.RtlCharToInteger) {
        LONG cmp = g_api.RtlCompareUnicodeStrings(L"AbC", 3, L"abc", 3, TRUE);
        P8_UNICODE_STRING pre, full, set;
        p8_init_us(&pre, L"Win"); p8_init_us(&full, L"Windows11"); p8_init_us(&set, L"1d");
        BOOLEAN ip = g_api.RtlPrefixUnicodeString(&pre, &full, TRUE);
        USHORT fpos = 0;
        P8_NTSTATUS sf1 = g_api.RtlFindCharInUnicodeString(0, &full, &set, &fpos);
        P8_UNICODE_STRING num;
        p8_init_us(&num, L"0x1A2B");
        ULONG iv = 0, cv = 0;
        P8_NTSTATUS si1 = g_api.RtlUnicodeStringToInteger(&num, 0, &iv);
        P8_NTSTATUS sc1 = g_api.RtlCharToInteger("-42", 10, &cv);
        WCHAR ibuf[32];
        P8_UNICODE_STRING ius = { 0, sizeof(ibuf), ibuf };
        P8_NTSTATUS si2 = g_api.RtlInt64ToUnicodeString(0x123456789ABCDEF0ULL, 16, &ius);
        BOOLEAN eqd = g_api.RtlEqualDomainName ? g_api.RtlEqualDomainName(&pre, &pre) : FALSE;
        sf_log_step(cfg, pool, 0, step++, "rtl_str_ext", (int64_t)cmp, 0,
                    "ip=%d,sf=%08lx/%u,iv=%08lx/%lx,cv=%08lx/%lx,i64=%08lx,ed=%d,h=%016llx",
                    (int)ip, (unsigned long)(uint32_t)sf1, (unsigned)fpos,
                    (unsigned long)(uint32_t)si1, (unsigned long)iv,
                    (unsigned long)(uint32_t)sc1, (unsigned long)cv,
                    (unsigned long)(uint32_t)si2, (int)eqd,
                    (unsigned long long)sf_hash_bytes(ibuf, ius.Length));
    } else {
        sf_log_step(cfg, pool, 0, step++, "rtl_str_ext", 0, 0, "skip=1");
    }

    if (g_api.RtlCreateEnvironment && g_api.RtlSetEnvironmentVariable &&
        g_api.RtlQueryEnvironmentVariable_U && g_api.RtlExpandEnvironmentStrings_U &&
        g_api.RtlDestroyEnvironment) {
        PVOID env = NULL;
        P8_NTSTATUS se1 = g_api.RtlCreateEnvironment(FALSE, &env);
        P8_UNICODE_STRING k, v, qv, src, dst;
        p8_init_us(&k, L"P8R1_VAR");
        p8_init_us(&v, L"HELLO_26100");
        P8_NTSTATUS se2 = (se1 == 0) ? g_api.RtlSetEnvironmentVariable(&env, &k, &v) : -1;
        WCHAR qbuf[64], ebuf[64];
        memset(qbuf, 0, sizeof(qbuf)); memset(ebuf, 0, sizeof(ebuf));
        qv.Buffer = qbuf; qv.Length = 0; qv.MaximumLength = sizeof(qbuf);
        P8_NTSTATUS se3 = (se1 == 0) ? g_api.RtlQueryEnvironmentVariable_U(env, &k, &qv) : -1;
        p8_init_us(&src, L"[%P8R1_VAR%]");
        dst.Buffer = ebuf; dst.Length = 0; dst.MaximumLength = sizeof(ebuf);
        ULONG req = 0;
        P8_NTSTATUS se4 = (se1 == 0) ? g_api.RtlExpandEnvironmentStrings_U(env, &src, &dst, &req) : -1;
        if (se1 == 0 && env) g_api.RtlDestroyEnvironment(env);
        sf_log_step(cfg, pool, 0, step++, "rtl_env", (int64_t)(uint32_t)se1, 0,
                    "s=%08lx,q=%08lx,e=%08lx,qh=%016llx,eh=%016llx",
                    (unsigned long)(uint32_t)se2, (unsigned long)(uint32_t)se3,
                    (unsigned long)(uint32_t)se4,
                    (unsigned long long)sf_hash_bytes(qbuf, qv.Length),
                    (unsigned long long)sf_hash_bytes(ebuf, dst.Length));
    } else {
        sf_log_step(cfg, pool, 0, step++, "rtl_env", 0, 0, "skip=1");
    }

    if (g_api.RtlInitializeResource && g_api.RtlAcquireResourceExclusive &&
        g_api.RtlConvertExclusiveToShared && g_api.RtlConvertSharedToExclusive &&
        g_api.RtlReleaseResource && g_api.RtlDeleteResource) {
        P8_RTL_RESOURCE res;
        memset(&res, 0, sizeof(res));
        g_api.RtlInitializeResource(&res);
        BOOLEAN a1 = g_api.RtlAcquireResourceExclusive(&res, TRUE);
        g_api.RtlConvertExclusiveToShared(&res);
        g_api.RtlConvertSharedToExclusive(&res);
        g_api.RtlReleaseResource(&res);
        g_api.RtlDeleteResource(&res);
        PVOID ro = NULL, ctx = NULL;
        P8_NTSTATUS sr1 = g_api.RtlRunOnceBeginInitialize ? g_api.RtlRunOnceBeginInitialize(&ro, 0, &ctx) : -1;
        P8_NTSTATUS sr2 = g_api.RtlRunOnceComplete ? g_api.RtlRunOnceComplete(&ro, 0, (PVOID)(uintptr_t)0x1234) : -1;
        P8_NTSTATUS sr3 = g_api.RtlRunOnceBeginInitialize ? g_api.RtlRunOnceBeginInitialize(&ro, 0, &ctx) : -1;
        sf_log_step(cfg, pool, 0, step++, "rtl_sync", (int64_t)a1, 0,
                    "ro=%08lx/%08lx/%08lx,eq=%d",
                    (unsigned long)(uint32_t)sr1, (unsigned long)(uint32_t)sr2,
                    (unsigned long)(uint32_t)sr3, ctx == (PVOID)(uintptr_t)0x1234 ? 1 : 0);
    } else {
        sf_log_step(cfg, pool, 0, step++, "rtl_sync", 0, 0, "skip=1");
    }

    /* 10. ntdll_largeint (i386-only; skip=1 on x64!) */
    if (g_api.RtlLargeIntegerAdd && g_api.RtlLargeIntegerSubtract &&
        g_api.RtlLargeIntegerDivide && g_api.RtlEnlargedIntegerMultiply &&
        g_api.RtlUshortByteSwap && g_api.RtlUlongByteSwap && g_api.RtlUlonglongByteSwap) {
        LONGLONG a = g_api.RtlLargeIntegerAdd(0x100000001LL, 0x200000002LL);
        LONGLONG s = g_api.RtlLargeIntegerSubtract(a, 0x5LL);
        LONGLONG rem = 0;
        LONGLONG q = g_api.RtlLargeIntegerDivide(1000000007LL, 17LL, &rem);
        LONGLONG m = g_api.RtlEnlargedIntegerMultiply(-100000, 300000);
        USHORT bs16 = g_api.RtlUshortByteSwap(0x1234u);
        ULONG  bs32 = g_api.RtlUlongByteSwap(0x12345678u);
        ULONGLONG bs64 = g_api.RtlUlonglongByteSwap(0x0102030405060708ULL);
        volatile DWORD exc = 0;
        SF_TRY {
            (void)g_api.RtlLargeIntegerDivide(10, 0, &rem);
        } SF_CATCH(exc) {
        } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "rtl_largeint", (int64_t)q, 0,
                    "s=%lld,r=%lld,m=%lld,b=%x/%lx/%llx,dz=%lx",
                    (long long)s, (long long)rem, (long long)m,
                    (unsigned)bs16, (unsigned long)bs32, (unsigned long long)bs64, (unsigned long)exc);
    } else {
        sf_log_step(cfg, pool, 0, step++, "rtl_largeint", 0, 0, "skip=1");
    }

    /* 11. ntdll_crt (__cdecl) */
    if (g_api.nt_wcsicmp && g_api.nt_stricmp && g_api.nt_wcslwr_s && g_api.nt_wcsupr_s &&
        g_api.nt_strlwr_s && g_api.nt_strupr_s && g_api.nt_strnset_s &&
        g_api.nt_iswctype && g_api.nt_towlower && g_api.nt_towupper &&
        g_api.nt_tolower && g_api.nt_toupper) {
        WCHAR wb[16] = L"AbCd123";
        char  ab[16] = "XyZ_99";
        int c1 = g_api.nt_wcsicmp(L"Alpha", L"alpha");
        int c2 = g_api.nt_stricmp("beta", "BETA");
        int r1 = g_api.nt_wcslwr_s(wb, 16);
        int r2 = g_api.nt_wcsupr_s(wb, 3); /* too small -> EINVAL (22) */
        int r3 = g_api.nt_strlwr_s(ab, 16);
        int r3u = g_api.nt_strupr_s(ab, 16);
        int r4 = g_api.nt_strnset_s(ab, 16, '*', 3);
        int ct = g_api.nt_iswctype(L'A', 0x101);
        WCHAR tl = g_api.nt_towlower(0x00C4);
        WCHAR tu = g_api.nt_towupper(L'z');
        int nl = g_api.nt_tolower('Z');
        int nu = g_api.nt_toupper('a');
        sf_log_step(cfg, pool, 0, step++, "ntdll_crt", (int64_t)(c1 == 0 && c2 == 0), 0,
                    "r=%d/%d/%d/%d/%d,ct=%d,t=%x/%x,n=%x/%x,h=%016llx",
                    r1, r2, r3, r3u, r4, ct ? 1 : 0, (unsigned)tl, (unsigned)tu,
                    (unsigned)nl, (unsigned)nu,
                    (unsigned long long)sf_hash_bytes(ab, 6));
    } else {
        sf_log_step(cfg, pool, 0, step++, "ntdll_crt", 0, 0, "skip=1");
    }
}

static void rtl_ds_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *pool = "rtl_ds";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0x1101ULL);

    P8_AVL_TABLE avl;
    P8_GENERIC_TABLE gt;
    int has_avl = (g_api.RtlInitializeGenericTableAvl && g_api.RtlInsertElementGenericTableAvl &&
                   g_api.RtlLookupElementGenericTableAvl && g_api.RtlDeleteElementGenericTableAvl &&
                   g_api.RtlNumberGenericTableElementsAvl);
    int has_gt  = (g_api.RtlInitializeGenericTable && g_api.RtlInsertElementGenericTable &&
                   g_api.RtlLookupElementGenericTable && g_api.RtlDeleteElementGenericTable &&
                   g_api.RtlNumberGenericTableElements);
    int has_rl  = (g_api.RtlInitializeRangeList && g_api.RtlAddRange && g_api.RtlDeleteRange &&
                   g_api.RtlFindRange && g_api.RtlInvertRangeList && g_api.RtlCopyRangeList &&
                   g_api.RtlFreeRangeList);
    int has_bm  = (g_api.RtlInitializeBitMap && g_api.RtlFindClearBitsAndSet &&
                   g_api.RtlNumberOfSetBits && g_api.RtlSetBit && g_api.RtlClearBit);
    int has_at  = (g_api.RtlCreateAtomTable && g_api.RtlAddAtomToAtomTable &&
                   g_api.RtlLookupAtomInAtomTable && g_api.RtlDeleteAtomFromAtomTable &&
                   g_api.RtlDestroyAtomTable);

    if (has_avl) g_api.RtlInitializeGenericTableAvl(&avl, p8_avl_cmp, p8_avl_alloc, p8_avl_free, NULL);
    if (has_gt)  g_api.RtlInitializeGenericTable(&gt, p8_gen_cmp, p8_gen_alloc, p8_gen_free, NULL);

    P8_RTL_RANGE_LIST rl[2];
    if (has_rl) {
        g_api.RtlInitializeRangeList(&rl[0]);
        g_api.RtlInitializeRangeList(&rl[1]);
    }

    ULONG bm_buf[8];
    memset(bm_buf, 0, sizeof(bm_buf));
    P8_RTL_BITMAP bm;
    if (has_bm) g_api.RtlInitializeBitMap(&bm, bm_buf, 256);

    PVOID atom_tbl = NULL;
    USHORT atoms[6] = { 0, 0, 0, 0, 0, 0 };
    if (has_at) g_api.RtlCreateAtomTable(19, &atom_tbl);

    PVOID env = NULL;
    if (g_api.RtlCreateEnvironment) g_api.RtlCreateEnvironment(FALSE, &env);

    BYTE ms_buf[64];
    for (int i = 0; i < 64; i++) ms_buf[i] = (BYTE)(i ^ (seed & 0xFF));
    P8_RTL_MEMORY_STREAM ms;
    memset(&ms, 0, sizeof(ms));
    volatile int ms_ready = 0;
    if (g_api.RtlInitMemoryStream) {
        volatile DWORD ms_exc = 0;
        SF_TRY {
            g_api.RtlInitMemoryStream(&ms);
            ms.Begin = ms_buf;
            ms.Current = ms_buf;
            ms.End = ms_buf + sizeof(ms_buf);
            ms_ready = 1;
        } SF_CATCH(ms_exc) {
            ms_ready = 0;
        } SF_TRY_END;
        (void)ms_exc;
    }

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&r) % 10u;
        if (op == 0) {
            sf_set_ctx(cfg, pool, seed, step, "avl_ins");
            uint32_t k = sf_rng_u32(&r) % 16u;
            if (!has_avl) { sf_log_step(cfg, pool, seed, step, "avl_ins", 0, 0, "skip=1"); continue; }
            P8_TBL_ELEM e = { k, k * 13u + 1u };
            BOOLEAN nw = FALSE;
            P8_TBL_ELEM *ins = (P8_TBL_ELEM *)g_api.RtlInsertElementGenericTableAvl(&avl, &e, sizeof(e), &nw);
            sf_log_step(cfg, pool, seed, step, "avl_ins", (int64_t)nw, 0,
                        "cnt=%lu,v=%u", (unsigned long)g_api.RtlNumberGenericTableElementsAvl(&avl),
                        ins ? ins->val : 0u);
        } else if (op == 1) {
            sf_set_ctx(cfg, pool, seed, step, "avl_del");
            uint32_t k = sf_rng_u32(&r) % 16u;
            if (!has_avl) { sf_log_step(cfg, pool, seed, step, "avl_del", 0, 0, "skip=1"); continue; }
            P8_TBL_ELEM e = { k, 0 };
            BOOLEAN ok = g_api.RtlDeleteElementGenericTableAvl(&avl, &e);
            sf_log_step(cfg, pool, seed, step, "avl_del", (int64_t)ok, 0,
                        "cnt=%lu", (unsigned long)g_api.RtlNumberGenericTableElementsAvl(&avl));
        } else if (op == 2) {
            sf_set_ctx(cfg, pool, seed, step, "gt_op");
            uint32_t k = sf_rng_u32(&r) % 16u;
            int do_ins = sf_rng_pct(&r, 60);
            if (!has_gt) { sf_log_step(cfg, pool, seed, step, "gt_op", 0, 0, "skip=1"); continue; }
            P8_TBL_ELEM e = { k, k * 5u };
            if (do_ins) {
                BOOLEAN nw = FALSE;
                g_api.RtlInsertElementGenericTable(&gt, &e, sizeof(e), &nw);
                sf_log_step(cfg, pool, seed, step, "gt_op", (int64_t)nw, 0,
                            "cnt=%lu", (unsigned long)g_api.RtlNumberGenericTableElements(&gt));
            } else {
                BOOLEAN ok = g_api.RtlDeleteElementGenericTable(&gt, &e);
                sf_log_step(cfg, pool, seed, step, "gt_op", (int64_t)ok, 0,
                            "cnt=%lu", (unsigned long)g_api.RtlNumberGenericTableElements(&gt));
            }
        } else if (op == 3) {
            sf_set_ctx(cfg, pool, seed, step, "rl_add");
            int idx = (int)(sf_rng_u32(&r) & 1u);
            ULONGLONG st = (ULONGLONG)(sf_rng_u32(&r) % 64u) * 0x100ULL;
            ULONGLONG len = (ULONGLONG)(1u + (sf_rng_u32(&r) % 8u)) * 0x100ULL;
            ULONG fl = sf_rng_u32(&r) % 3u;
            void *own = (void *)(uintptr_t)(0x1000u + (sf_rng_u32(&r) & 3u) * 0x100u);
            UCHAR attr = (UCHAR)(sf_rng_u32(&r) & 7u);
            if (!has_rl) { sf_log_step(cfg, pool, seed, step, "rl_add", 0, 0, "skip=1"); continue; }
            P8_NTSTATUS nt = g_api.RtlAddRange(&rl[idx], st, st + len - 1u, attr, fl, NULL, own);
            sf_log_step(cfg, pool, seed, step, "rl_add", (int64_t)(uint32_t)nt, 0,
                        "cnt=%lu,h=%016llx", (unsigned long)rl[idx].Count, (unsigned long long)hash_range_list(&rl[idx]));
        } else if (op == 4) {
            sf_set_ctx(cfg, pool, seed, step, "rl_del_find");
            int idx = (int)(sf_rng_u32(&r) & 1u);
            int do_del = sf_rng_pct(&r, 50);
            ULONGLONG st = do_del ? ((ULONGLONG)(sf_rng_u32(&r) % 64u) * 0x100ULL) : 0ULL;
            void *own = do_del ? (void *)(uintptr_t)(0x1000u + (sf_rng_u32(&r) & 3u) * 0x100u) : NULL;
            if (!has_rl) { sf_log_step(cfg, pool, seed, step, "rl_del_find", 0, 0, "skip=1"); continue; }
            if (do_del) {
                P8_NTSTATUS nt = g_api.RtlDeleteRange(&rl[idx], st, st + 0x3FFULL, own);
                sf_log_step(cfg, pool, seed, step, "rl_del_find", (int64_t)(uint32_t)nt, 0,
                            "cnt=%lu", (unsigned long)rl[idx].Count);
            } else {
                ULONGLONG found = 0;
                P8_NTSTATUS nt = g_api.RtlFindRange(&rl[idx], 0, 0xFFFF, 0x200, 0x100, 0, 0, NULL, NULL, &found);
                sf_log_step(cfg, pool, seed, step, "rl_del_find", (int64_t)(uint32_t)nt, 0,
                            "f=%llx", (unsigned long long)found);
            }
        } else if (op == 5) {
            sf_set_ctx(cfg, pool, seed, step, "rl_copy_inv");
            int do_inv = sf_rng_pct(&r, 50);
            if (!has_rl) { sf_log_step(cfg, pool, seed, step, "rl_copy_inv", 0, 0, "skip=1"); continue; }
            P8_RTL_RANGE_LIST tmp;
            g_api.RtlInitializeRangeList(&tmp);
            P8_NTSTATUS nt = do_inv
                ? g_api.RtlInvertRangeList(&tmp, &rl[0])
                : g_api.RtlCopyRangeList(&tmp, &rl[0]);
            sf_log_step(cfg, pool, seed, step, "rl_copy_inv", (int64_t)(uint32_t)nt, 0,
                        "cnt=%lu,h=%016llx", (unsigned long)tmp.Count, (unsigned long long)hash_range_list(&tmp));
            g_api.RtlFreeRangeList(&tmp);
        } else if (op == 6) {
            sf_set_ctx(cfg, pool, seed, step, "bitmap_op");
            ULONG pos = sf_rng_u32(&r) % 256u;
            uint32_t sub = sf_rng_u32(&r) % 3u;
            ULONG nbits = (sub == 0) ? (1u + (sf_rng_u32(&r) % 12u)) : 0u;
            if (!has_bm) { sf_log_step(cfg, pool, seed, step, "bitmap_op", 0, 0, "skip=1"); continue; }
            ULONG res = 0;
            if (sub == 0) res = g_api.RtlFindClearBitsAndSet(&bm, nbits, pos);
            else if (sub == 1) g_api.RtlSetBit(&bm, pos);
            else g_api.RtlClearBit(&bm, pos);
            sf_log_step(cfg, pool, seed, step, "bitmap_op", (int64_t)res, 0,
                        "n=%lu,h=%016llx", (unsigned long)g_api.RtlNumberOfSetBits(&bm),
                        (unsigned long long)sf_hash_bytes(bm_buf, sizeof(bm_buf)));
        } else if (op == 7) {
            sf_set_ctx(cfg, pool, seed, step, "atom_op");
            uint32_t slot = sf_rng_u32(&r) % 6u;
            int do_add = sf_rng_pct(&r, 60);
            if (!atom_tbl) { sf_log_step(cfg, pool, seed, step, "atom_op", 0, 0, "skip=1"); continue; }
            WCHAR name[24];
            _snwprintf(name, 24, L"Atm_%u", (unsigned)slot);
            if (do_add) {
                USHORT a = 0;
                P8_NTSTATUS nt = g_api.RtlAddAtomToAtomTable(atom_tbl, name, &a);
                if (nt == 0) atoms[slot] = a;
                sf_log_step(cfg, pool, seed, step, "atom_op", (int64_t)(uint32_t)nt, 0, "nz=%d", a != 0 ? 1 : 0);
            } else {
                USHORT a = atoms[slot];
                P8_NTSTATUS nt = a ? g_api.RtlDeleteAtomFromAtomTable(atom_tbl, a) : (P8_NTSTATUS)0xC0000008;
                if (nt == 0) atoms[slot] = 0;
                sf_log_step(cfg, pool, seed, step, "atom_op", (int64_t)(uint32_t)nt, 0, "del=1");
            }
        } else if (op == 8) {
            sf_set_ctx(cfg, pool, seed, step, "env_op");
            uint32_t ki = sf_rng_u32(&r) % 4u;
            uint32_t vi = sf_rng_u32(&r) % 100u;
            int do_set = sf_rng_pct(&r, 55);
            int has_val = do_set ? sf_rng_pct(&r, 80) : 0;
            if (!env || !g_api.RtlSetEnvironmentVariable || !g_api.RtlQueryEnvironmentVariable_U) {
                sf_log_step(cfg, pool, seed, step, "env_op", 0, 0, "skip=1"); continue;
            }
            WCHAR kn[16], vn[16], qb[32];
            _snwprintf(kn, 16, L"K%u", (unsigned)ki);
            _snwprintf(vn, 16, L"V%u", (unsigned)vi);
            P8_UNICODE_STRING uk, uv, uq;
            p8_init_us(&uk, kn); p8_init_us(&uv, vn);
            if (do_set) {
                P8_NTSTATUS nt = g_api.RtlSetEnvironmentVariable(&env, &uk, has_val ? &uv : NULL);
                sf_log_step(cfg, pool, seed, step, "env_op", (int64_t)(uint32_t)nt, 0, "set=1");
            } else {
                memset(qb, 0, sizeof(qb));
                uq.Buffer = qb; uq.Length = 0; uq.MaximumLength = sizeof(qb);
                P8_NTSTATUS nt = g_api.RtlQueryEnvironmentVariable_U(env, &uk, &uq);
                sf_log_step(cfg, pool, seed, step, "env_op", (int64_t)(uint32_t)nt, 0,
                            "h=%016llx", (unsigned long long)sf_hash_bytes(qb, uq.Length));
            }
        } else {
            sf_set_ctx(cfg, pool, seed, step, "mstream_op");
            uint32_t sub = sf_rng_u32(&r) % 3u;
            ULONG rd_len = (sub == 0) ? (1u + (sf_rng_u32(&r) % 16u)) : 0u;
            int64_t off = (sub == 1) ? ((int64_t)(sf_rng_u32(&r) % 80u) - 16) : 0;
            DWORD org = (sub == 1) ? (sf_rng_u32(&r) % 3u) : 0u;
            if (!g_api.RtlInitMemoryStream) { sf_log_step(cfg, pool, seed, step, "mstream_op", 0, 0, "skip=1"); continue; }
            P8_ISTREAM *stm = (P8_ISTREAM *)&ms;
            if (sub == 0) {
                BYTE out[16]; memset(out, 0, sizeof(out));
                volatile ULONG got = 0;
                volatile HRESULT hr = E_FAIL;
                volatile DWORD exc = 0;
                if (ms_ready) {
                    SF_TRY {
                        ULONG lgot = 0;
                        hr = stm->lpVtbl->Read(stm, out, rd_len, &lgot);
                        got = lgot;
                    } SF_CATCH(exc) {
                        hr = (HRESULT)exc;
                    } SF_TRY_END;
                }
                sf_log_step(cfg, pool, seed, step, "mstream_op", (int64_t)(uint32_t)hr, 0,
                            "got=%lu,h=%016llx,seh=%lx", (unsigned long)got,
                            (unsigned long long)sf_hash_bytes(out, got <= sizeof(out) ? got : 0),
                            (unsigned long)exc);
            } else if (sub == 1) {
                volatile uint64_t np = 0;
                volatile HRESULT hr = E_FAIL;
                volatile DWORD exc = 0;
                if (ms_ready) {
                    SF_TRY {
                        uint64_t lnp = 0;
                        hr = stm->lpVtbl->Seek(stm, off, org, &lnp);
                        np = lnp;
                    } SF_CATCH(exc) {
                        hr = (HRESULT)exc;
                    } SF_TRY_END;
                }
                sf_log_step(cfg, pool, seed, step, "mstream_op", (int64_t)(uint32_t)hr, 0,
                            "pos=%llu,seh=%lx", (unsigned long long)np, (unsigned long)exc);
            } else {
                BYTE w[4] = { (BYTE)step, 0x5A, 0xA5, 0x11 };
                volatile ULONG wr = 0;
                volatile HRESULT hr = E_FAIL;
                volatile DWORD exc = 0;
                if (ms_ready) {
                    SF_TRY {
                        ULONG lwr = 0;
                        hr = stm->lpVtbl->Write(stm, w, 4, &lwr);
                        wr = lwr;
                    } SF_CATCH(exc) {
                        hr = (HRESULT)exc;
                    } SF_TRY_END;
                }
                sf_log_step(cfg, pool, seed, step, "mstream_op", (int64_t)(uint32_t)hr, 0,
                            "wr=%lu,seh=%lx", (unsigned long)wr, (unsigned long)exc);
            }
        }
    }

    /* Teardown with 0 leaked allocations */
    if (has_avl) {
        for (uint32_t k = 0; k < 16; k++) {
            P8_TBL_ELEM e = { k, 0 };
            g_api.RtlDeleteElementGenericTableAvl(&avl, &e);
        }
    }
    if (has_gt) {
        for (uint32_t k = 0; k < 16; k++) {
            P8_TBL_ELEM e = { k, 0 };
            g_api.RtlDeleteElementGenericTable(&gt, &e);
        }
    }
    if (has_rl) {
        g_api.RtlFreeRangeList(&rl[0]);
        g_api.RtlFreeRangeList(&rl[1]);
    }
    if (atom_tbl && g_api.RtlDestroyAtomTable) g_api.RtlDestroyAtomTable(atom_tbl);
    if (env && g_api.RtlDestroyEnvironment) g_api.RtlDestroyEnvironment(env);
}

static void rtl_ds_stage3a(sf_config_t *cfg) {
    const char *pool = "rtl_ds";
    /* Seed blobs: minimal valid SERIALIZEDPROPERTYVALUE (VT_UI4) and LZNT1 stream */
    static const uint8_t kSpvSeed[8] = { 19, 0, 0, 0, 0x78, 0x56, 0x34, 0x12 };
    static const uint8_t kLzSeed[10] = { 0x07, 0x30, 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H' };

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A01ULL);

        for (uint32_t m = 0; m < 4; m++) {
            uint32_t step = 8000u + m;
            /* Mutated SERIALIZEDPROPERTYVALUE -> PropertyLengthAsVariant (hoist PRNG for Win11/Titania lockstep) */
            {
                ULONG buf_words[16];
                uint8_t *buf = (uint8_t *)buf_words;
                memset(buf_words, 0, sizeof(buf_words));
                memcpy(buf, kSpvSeed, sizeof(kSpvSeed));
                size_t len = sf_mutate_blob(&r, buf, sizeof(kSpvSeed), sizeof(buf_words));
                sf_set_ctx(cfg, pool, seed, step, "mut_prop_len");
                if (g_api.PropertyLengthAsVariant) {
                    volatile ULONG plen = 0;
                    volatile DWORD exc = 0;
                    SF_TRY_FILTER(propset_exc_catchable) {
                        plen = g_api.PropertyLengthAsVariant(buf, (ULONG)len, 1200, 0);
                    } SF_CATCH(exc) {
                        plen = 0xFFFFFFFFu;
                    } SF_TRY_END;
                    sf_log_step(cfg, pool, seed, step, "mut_prop_len", (int64_t)plen, 0,
                                "seh=%lx", (unsigned long)exc);
                } else {
                    sf_log_step(cfg, pool, seed, step, "mut_prop_len", 0, 0, "skip=1");
                }
            }

            /* Mutated LZNT1 stream -> RtlDecompressBuffer */
            {
                uint8_t cbuf[64], out[128];
                memset(cbuf, 0, sizeof(cbuf));
                memcpy(cbuf, kLzSeed, sizeof(kLzSeed));
                size_t clen = sf_mutate_blob(&r, cbuf, sizeof(kLzSeed), sizeof(cbuf));
                sf_set_ctx(cfg, pool, seed, step + 100u, "mut_lznt1");
                if (g_api.RtlDecompressBuffer) {
                    ULONG dsz = 0;
                    volatile P8_NTSTATUS st = 0;
                    volatile DWORD exc = 0;
                    SF_TRY {
                        st = g_api.RtlDecompressBuffer(2, out, sizeof(out), cbuf, (ULONG)clen, &dsz);
                    } SF_CATCH(exc) {
                        st = (P8_NTSTATUS)exc;
                    } SF_TRY_END;
                    sf_log_step(cfg, pool, seed, step + 100u, "mut_lznt1", (int64_t)(uint32_t)st, 0,
                                "dsz=%lu,seh=%lx", (unsigned long)(st == 0 ? dsz : 0u), (unsigned long)exc);
                } else {
                    sf_log_step(cfg, pool, seed, step + 100u, "mut_lznt1", 0, 0, "skip=1");
                }
            }

            /* Mutated UTF-16 path -> RtlDetermineDosPathNameType_U + RtlIsDosDeviceName_U */
            {
                static const WCHAR kPathSeed[] = L"C:\\dir\\sub\\file.txt";
                WCHAR pbuf[32];
                memset(pbuf, 0, sizeof(pbuf));
                memcpy(pbuf, kPathSeed, sizeof(kPathSeed));
                sf_mutate_blob(&r, (uint8_t *)pbuf, sizeof(kPathSeed) - 2, sizeof(pbuf) - 2);
                pbuf[31] = 0;
                sf_set_ctx(cfg, pool, seed, step + 200u, "mut_dos_path");
                if (g_api.RtlDetermineDosPathNameType_U && g_api.RtlIsDosDeviceName_U) {
                    ULONG pt = g_api.RtlDetermineDosPathNameType_U(pbuf);
                    ULONG dd = g_api.RtlIsDosDeviceName_U(pbuf);
                    sf_log_step(cfg, pool, seed, step + 200u, "mut_dos_path", (int64_t)pt, 0,
                                "dd=%lx", (unsigned long)dd);
                } else {
                    sf_log_step(cfg, pool, seed, step + 200u, "mut_dos_path", 0, 0, "skip=1");
                }
            }
        }
    }
}

typedef struct RtlMtCtx {
    volatile LONG   stop;
    P8_RTL_RESOURCE res;
    PVOID           atom_tbl;
} RtlMtCtx;

static DWORD WINAPI rtl_mt_worker(LPVOID arg) {
    RtlMtCtx *c = (RtlMtCtx *)arg;
    sf_rng_t r;
    sf_rng_seed(&r, (uint64_t)(uintptr_t)&r ^ 0xA55AULL);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (g_api.RtlAcquireResourceShared && g_api.RtlReleaseResource) {
            g_api.RtlAcquireResourceShared(&c->res, TRUE);
            g_api.RtlReleaseResource(&c->res);
        }
        if (g_api.RtlAcquireResourceExclusive && g_api.RtlReleaseResource && (sf_rng_u32(&r) & 7u) == 0) {
            g_api.RtlAcquireResourceExclusive(&c->res, TRUE);
            g_api.RtlReleaseResource(&c->res);
        }
        if (c->atom_tbl && g_api.RtlAddAtomToAtomTable && g_api.RtlDeleteAtomFromAtomTable) {
            USHORT a = 0;
            if (g_api.RtlAddAtomToAtomTable(c->atom_tbl, L"SharedMtAtom", &a) == 0 && a)
                g_api.RtlDeleteAtomFromAtomTable(c->atom_tbl, a);
        }
        if (g_api.RtlInitializeRangeList && g_api.RtlAddRange && g_api.RtlFreeRangeList) {
            P8_RTL_RANGE_LIST rl;
            g_api.RtlInitializeRangeList(&rl);
            g_api.RtlAddRange(&rl, 0x100, 0x1FF, 0, 0, NULL, NULL);
            g_api.RtlAddRange(&rl, 0x300, 0x3FF, 0, 0, NULL, NULL);
            g_api.RtlFreeRangeList(&rl);
        }
    }
    return 0;
}

static void rtl_ds_stage3b(sf_config_t *cfg) {
    RtlMtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (g_api.RtlInitializeResource) g_api.RtlInitializeResource(&ctx.res);
    if (g_api.RtlCreateAtomTable) g_api.RtlCreateAtomTable(17, &ctx.atom_tbl);

    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, rtl_mt_worker, &ctx, 0, NULL);
    Sleep(100);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    if (ctx.atom_tbl && g_api.RtlDestroyAtomTable) g_api.RtlDestroyAtomTable(ctx.atom_tbl);
    if (g_api.RtlDeleteResource) g_api.RtlDeleteResource(&ctx.res);
    sf_log_step(cfg, "rtl_ds", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * POOL 2: nt_obj (Stage 1, Stage 2, Stage 3A, Stage 3B)
 * ========================================================================= */

static DWORD WINAPI p8_idle_thread(LPVOID arg) {
    HANDLE ev = (HANDLE)arg;
    WaitForSingleObject(ev, 3000);
    return 0;
}

static void nt_obj_stage1(sf_config_t *cfg) {
    const char *pool = "nt_obj";
    uint32_t step = 0;

    /* 1. Unnamed DirectoryObject + child SubDir + SymbolicLink + QueryDirectoryObject */
    if (g_api.NtCreateDirectoryObject && g_api.NtOpenDirectoryObject &&
        g_api.NtQueryDirectoryObject && g_api.NtCreateSymbolicLinkObject &&
        g_api.NtQuerySymbolicLinkObject && g_api.NtClose) {
        P8_OBJECT_ATTRIBUTES oa;
        p8_init_oa(&oa, NULL, NULL, 0);
        HANDLE hroot = NULL;
        P8_NTSTATUS s1 = g_api.NtCreateDirectoryObject(&hroot, 0x000F000Fu /* DIRECTORY_ALL_ACCESS */, &oa);

        /* Bad-pointer probe in SF_TRY */
        volatile P8_NTSTATUS s_bad = 0;
        volatile DWORD exc = 0;
        SF_TRY {
            s_bad = g_api.NtCreateDirectoryObject(NULL, 0x000F000Fu, &oa);
        } SF_CATCH(exc) {
            s_bad = (P8_NTSTATUS)exc;
        } SF_TRY_END;

        HANDLE hsub = NULL, hlnk = NULL, hopn = NULL;
        P8_NTSTATUS s_sub = -1, s_lnk = -1, s_ql = -1, s_qd = -1, s_op = -1;
        uint64_t lh = 0;
        if (s1 == 0 && hroot) {
            P8_UNICODE_STRING nsub, nlnk, tgt;
            p8_init_us(&nsub, L"SubDirA");
            p8_init_oa(&oa, hroot, &nsub, 0x40 /* OBJ_CASE_INSENSITIVE */);
            s_sub = g_api.NtCreateDirectoryObject(&hsub, 0x000F000Fu, &oa);

            p8_init_us(&nlnk, L"LinkA");
            p8_init_us(&tgt, L"\\Device\\Null");
            p8_init_oa(&oa, hroot, &nlnk, 0x40);
            s_lnk = g_api.NtCreateSymbolicLinkObject(&hlnk, 0x000F0001u /* SYMBOLIC_LINK_ALL_ACCESS */, &oa, &tgt);

            if (s_lnk == 0 && hlnk) {
                WCHAR tbuf[64];
                memset(tbuf, 0, sizeof(tbuf));
                P8_UNICODE_STRING qstr = { 0, sizeof(tbuf), tbuf };
                ULONG rlen = 0;
                s_ql = g_api.NtQuerySymbolicLinkObject(hlnk, &qstr, &rlen);
                if (s_ql == 0) lh = sf_hash_bytes(tbuf, qstr.Length);
            }

            p8_init_oa(&oa, hroot, &nsub, 0x40);
            s_op = g_api.NtOpenDirectoryObject(&hopn, 1 /* DIRECTORY_QUERY */, &oa);

            BYTE qbuf[512];
            memset(qbuf, 0, sizeof(qbuf));
            ULONG ctx = 0, rlen = 0;
            s_qd = g_api.NtQueryDirectoryObject(hroot, qbuf, sizeof(qbuf), FALSE, TRUE, &ctx, &rlen);
        }
        sf_log_step(cfg, pool, 0, step++, "dirobj_symlink", (int64_t)(uint32_t)s1, 0,
                    "bad=%08lx,seh=%lx,sub=%08lx,lnk=%08lx,ql=%08lx,lh=%016llx,op=%08lx,qd=%08lx",
                    (unsigned long)(uint32_t)s_bad, (unsigned long)exc,
                    (unsigned long)(uint32_t)s_sub, (unsigned long)(uint32_t)s_lnk,
                    (unsigned long)(uint32_t)s_ql, (unsigned long long)lh,
                    (unsigned long)(uint32_t)s_op, (unsigned long)(uint32_t)s_qd);
        if (hopn) g_api.NtClose(hopn);
        if (hlnk) g_api.NtClose(hlnk);
        if (hsub) g_api.NtClose(hsub);
        if (hroot) g_api.NtClose(hroot);
    } else {
        sf_log_step(cfg, pool, 0, step++, "dirobj_symlink", 0, 0, "skip=1");
    }

    /* 2. Section + Extend + Query + Map/Unmap + VirtualMemory */
    if (g_api.NtCreateSection && g_api.NtExtendSection && g_api.NtQuerySection &&
        g_api.NtMapViewOfSection && g_api.NtUnmapViewOfSection && g_api.NtClose) {
        HANDLE hsec = NULL;
        LARGE_INTEGER maxsz;
        maxsz.QuadPart = 4096;
        P8_NTSTATUS s1 = g_api.NtCreateSection(&hsec, SECTION_ALL_ACCESS, NULL, &maxsz,
                                               PAGE_READWRITE, SEC_COMMIT, NULL);
        P8_NTSTATUS s_ext = -1, s_qry = -1, s_map = -1, s_unm = -1;
        ULONGLONG qsz = 0;
        if (s1 == 0 && hsec) {
            LARGE_INTEGER newsz;
            newsz.QuadPart = 8192;
            s_ext = g_api.NtExtendSection(hsec, &newsz);
            P8_SECTION_BASIC_INFO sbi;
            memset(&sbi, 0, sizeof(sbi));
            SIZE_T rl = 0;
            s_qry = g_api.NtQuerySection(hsec, 0 /* SectionBasicInformation */, &sbi, sizeof(sbi), &rl);
            qsz = (ULONGLONG)sbi.MaximumSize.QuadPart;

            PVOID base = NULL;
            SIZE_T vsz = 0;
            s_map = g_api.NtMapViewOfSection(hsec, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2 /* ViewUnmap */, 0, PAGE_READWRITE);
            if (s_map == 0 && base) {
                memset(base, 0x3C, 4096);
                s_unm = g_api.NtUnmapViewOfSection(GetCurrentProcess(), base);
            }
            g_api.NtClose(hsec);
        }
        sf_log_step(cfg, pool, 0, step++, "section_sweep", (int64_t)(uint32_t)s1, 0,
                    "ext=%08lx,qry=%08lx,sz=%llu,map=%08lx,unm=%08lx",
                    (unsigned long)(uint32_t)s_ext, (unsigned long)(uint32_t)s_qry,
                    (unsigned long long)qsz, (unsigned long)(uint32_t)s_map, (unsigned long)(uint32_t)s_unm);
    } else {
        sf_log_step(cfg, pool, 0, step++, "section_sweep", 0, 0, "skip=1");
    }

    if (g_api.NtAllocateVirtualMemory && g_api.NtQueryVirtualMemory &&
        g_api.NtFlushVirtualMemory && g_api.NtFreeVirtualMemory) {
        PVOID base = NULL;
        SIZE_T sz = 4096;
        P8_NTSTATUS sa = g_api.NtAllocateVirtualMemory(GetCurrentProcess(), &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        SIZE_T rl = 0;
        P8_NTSTATUS sq = (sa == 0) ? g_api.NtQueryVirtualMemory(GetCurrentProcess(), base, 0, &mbi, sizeof(mbi), &rl) : -1;
        P8_IO_STATUS_BLOCK iosb;
        memset(&iosb, 0, sizeof(iosb));
        P8_NTSTATUS sfl = (sa == 0) ? g_api.NtFlushVirtualMemory(GetCurrentProcess(), &base, &sz, &iosb) : -1;
        SIZE_T fsz = 0;
        P8_NTSTATUS sfr = (sa == 0) ? g_api.NtFreeVirtualMemory(GetCurrentProcess(), &base, &fsz, MEM_RELEASE) : -1;
        sf_log_step(cfg, pool, 0, step++, "nt_vm_sweep", (int64_t)(uint32_t)sa, 0,
                    "q=%08lx,st=%lx,pr=%lx,fl=%08lx,fr=%08lx",
                    (unsigned long)(uint32_t)sq, (unsigned long)mbi.State, (unsigned long)mbi.Protect,
                    (unsigned long)(uint32_t)sfl, (unsigned long)(uint32_t)sfr);
    } else {
        sf_log_step(cfg, pool, 0, step++, "nt_vm_sweep", 0, 0, "skip=1");
    }

    /* 3. Timer2 & IRTimer */
    if (g_api.NtCreateTimer2 && g_api.NtSetTimer2 && g_api.NtCancelTimer2 && g_api.NtClose) {
        HANDLE ht2 = NULL;
        P8_NTSTATUS s1 = g_api.NtCreateTimer2(&ht2, NULL, NULL, 0, TIMER_ALL_ACCESS);
        LONGLONG due = -600000000LL; /* 60s relative */
        LONGLONG per = 0;
        P8_T2_SET_PARAMS sp = { 0, 0, 0 };
        P8_T2_CANCEL_PARAMS cp = { 0, 0 };
        P8_T2_SET_PARAMS bad_sp = { 99, 0, 0 };
        P8_NTSTATUS s2 = (s1 == 0) ? g_api.NtSetTimer2(ht2, &due, &per, &sp) : -1;
        P8_NTSTATUS s3 = (s1 == 0) ? g_api.NtSetTimer2(ht2, &due, &per, &bad_sp) : -1;
        P8_NTSTATUS s4 = (s1 == 0) ? g_api.NtCancelTimer2(ht2, &cp) : -1;
        if (ht2) g_api.NtClose(ht2);
        P8_NTSTATUS s_ir = -1, s_irs = -1;
        if (g_api.NtCreateIRTimer && g_api.NtSetIRTimer) {
            HANDLE hir = NULL;
            s_ir = g_api.NtCreateIRTimer(&hir, NULL, TIMER_ALL_ACCESS);
            if (s_ir == 0 && hir) {
                s_irs = g_api.NtSetIRTimer(hir, &due);
                g_api.NtSetIRTimer(hir, NULL);
                g_api.NtClose(hir);
            }
        }
        sf_log_step(cfg, pool, 0, step++, "timer2_sweep", (int64_t)(uint32_t)s1, 0,
                    "set=%08lx,bad=%08lx,can=%08lx,ir=%08lx/%08lx",
                    (unsigned long)(uint32_t)s2, (unsigned long)(uint32_t)s3, (unsigned long)(uint32_t)s4,
                    (unsigned long)(uint32_t)s_ir, (unsigned long)(uint32_t)s_irs);
    } else {
        sf_log_step(cfg, pool, 0, step++, "timer2_sweep", 0, 0, "skip=1");
    }

    if (g_api.NtCreateEvent && g_api.NtSetEvent && g_api.NtResetEvent &&
        g_api.NtQueryEvent && g_api.NtSignalAndWaitForSingleObject && g_api.NtQueryObject && g_api.NtClose) {
        HANDLE hev = NULL;
        P8_NTSTATUS s1 = g_api.NtCreateEvent(&hev, EVENT_ALL_ACCESS, NULL, 0 /* Notification */, FALSE);
        LONG prev = 0;
        P8_NTSTATUS s2 = (s1 == 0) ? g_api.NtSetEvent(hev, &prev) : -1;
        ULONG evinfo[2] = { 0, 0 }, rl = 0;
        P8_NTSTATUS s3 = (s1 == 0) ? g_api.NtQueryEvent(hev, 0, evinfo, sizeof(evinfo), &rl) : -1;
        P8_NTSTATUS s4 = (s1 == 0) ? g_api.NtResetEvent(hev, &prev) : -1;
        LONGLONG zto = 0;
        P8_NTSTATUS s5 = (s1 == 0) ? g_api.NtSignalAndWaitForSingleObject(hev, hev, FALSE, &zto) : -1;
        BYTE obuf[64]; memset(obuf, 0, sizeof(obuf));
        P8_NTSTATUS s6 = (s1 == 0) ? g_api.NtQueryObject(hev, 0 /* BasicInfo */, obuf, sizeof(obuf), &rl) : -1;
        if (hev) g_api.NtClose(hev);
        sf_log_step(cfg, pool, 0, step++, "nt_event_obj", (int64_t)(uint32_t)s1, 0,
                    "s=%08lx,q=%08lx/%lu,r=%08lx,sw=%08lx,qo=%08lx",
                    (unsigned long)(uint32_t)s2, (unsigned long)(uint32_t)s3, (unsigned long)evinfo[1],
                    (unsigned long)(uint32_t)s4, (unsigned long)(uint32_t)s5, (unsigned long)(uint32_t)s6);
    } else {
        sf_log_step(cfg, pool, 0, step++, "nt_event_obj", 0, 0, "skip=1");
    }

    /* 4. WorkerFactory */
    if (g_api.NtCreateWorkerFactory && g_api.NtQueryInformationWorkerFactory &&
        g_api.NtSetInformationWorkerFactory && g_api.NtShutdownWorkerFactory && g_api.NtClose) {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE wf = NULL;
        P8_NTSTATUS s1 = iocp ? g_api.NtCreateWorkerFactory(&wf, 0x000F003Fu, NULL, iocp,
                                                             GetCurrentProcess(), (PVOID)(uintptr_t)p8_idle_thread,
                                                             NULL, 4, 0, 0) : -1;
        P8_WF_BASIC_INFO bi;
        memset(&bi, 0, sizeof(bi));
        ULONG rl = 0;
        P8_NTSTATUS s2 = (s1 == 0) ? g_api.NtQueryInformationWorkerFactory(wf, 7 /* BasicInfo */, &bi, sizeof(bi), &rl) : -1;
        ULONG tmax = 8;
        P8_NTSTATUS s3 = (s1 == 0) ? g_api.NtSetInformationWorkerFactory(wf, 5 /* ThreadMaximum */, &tmax, sizeof(tmax)) : -1;
        P8_NTSTATUS s4 = (s1 == 0) ? g_api.NtQueryInformationWorkerFactory(wf, 7, &bi, sizeof(bi), &rl) : -1;
        LONG pend = 0;
        P8_NTSTATUS s5 = (s1 == 0) ? g_api.NtShutdownWorkerFactory(wf, &pend) : -1;
        P8_NTSTATUS s_bad = g_api.NtQueryInformationWorkerFactory((HANDLE)(LONG_PTR)-1, 7, &bi, sizeof(bi), &rl);
        if (wf) g_api.NtClose(wf);
        if (iocp) CloseHandle(iocp);
        sf_log_step(cfg, pool, 0, step++, "workerfactory_sweep", (int64_t)(uint32_t)s1, 0,
                    "q1=%08lx,s=%08lx,q2=%08lx,tmax=%lu,sh=%08lx,bad=%08lx",
                    (unsigned long)(uint32_t)s2, (unsigned long)(uint32_t)s3,
                    (unsigned long)(uint32_t)s4, (unsigned long)bi.ThreadMaximum,
                    (unsigned long)(uint32_t)s5, (unsigned long)(uint32_t)s_bad);
    } else {
        sf_log_step(cfg, pool, 0, step++, "workerfactory_sweep", 0, 0, "skip=1");
    }

    /* 5. SysInfo & PowerInfo (deterministic status + PageSize only; NO volatile counts/timestamps) */
    if (g_api.NtQuerySystemInformation && g_api.NtQuerySystemInformationEx && g_api.NtPowerInformation) {
        ULONG sbi_words[16];
        BYTE *sbi = (BYTE *)sbi_words;
        memset(sbi_words, 0, sizeof(sbi_words));
        ULONG sbi_len = (sizeof(void *) == 8) ? 64u : 44u;
        ULONG rl = 0;
        P8_NTSTATUS s1 = g_api.NtQuerySystemInformation(0 /* SystemBasicInformation */, sbi, sbi_len, &rl);
        ULONG pagesz = 0;
        if (s1 == 0) memcpy(&pagesz, sbi + 8, 4);
        P8_NTSTATUS s2 = g_api.NtQuerySystemInformation(0, sbi, 4, &rl); /* too small */
        P8_NTSTATUS s3 = g_api.NtQuerySystemInformation(0x7FFF, sbi, sbi_len, &rl); /* invalid class */
        P8_NTSTATUS s4 = g_api.NtQuerySystemInformationEx(0x7FFF, NULL, 0, sbi, sbi_len, &rl);
        P8_NTSTATUS s5 = g_api.NtPowerInformation(0x7FFF, NULL, 0, sbi, sbi_len);
        sf_log_step(cfg, pool, 0, step++, "sysinfo_power", (int64_t)(uint32_t)s1, 0,
                    "pg=%lu,s2=%08lx,s3=%08lx,s4=%08lx,s5=%08lx",
                    (unsigned long)pagesz, (unsigned long)(uint32_t)s2, (unsigned long)(uint32_t)s3,
                    (unsigned long)(uint32_t)s4, (unsigned long)(uint32_t)s5);
    } else {
        sf_log_step(cfg, pool, 0, step++, "sysinfo_power", 0, 0, "skip=1");
    }

    /* 6. Thread & Loader helpers */
    if (g_api.NtTestAlert && g_api.RtlIsCurrentProcess && g_api.RtlIsCurrentThread &&
        g_api.NtQueryInformationThread && g_api.NtSuspendThread && g_api.NtResumeThread) {
        P8_NTSTATUS sa = g_api.NtTestAlert();
        BOOLEAN ip = g_api.RtlIsCurrentProcess(GetCurrentProcess());
        BOOLEAN it = g_api.RtlIsCurrentThread(GetCurrentThread());
        if (g_api.NtFlushProcessWriteBuffers) g_api.NtFlushProcessWriteBuffers();
        BYTE tb[64]; ULONG rl = 0;
        P8_NTSTATUS sq = g_api.NtQueryInformationThread(GetCurrentThread(), 0x7FFF, tb, sizeof(tb), &rl);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = ev ? CreateThread(NULL, 0, p8_idle_thread, ev, 0, NULL) : NULL;
        P8_NTSTATUS ss = -1, sr = -1;
        ULONG sc = 0, rc = 0;
        if (th) {
            ss = g_api.NtSuspendThread(th, &sc);
            sr = g_api.NtResumeThread(th, &rc);
            SetEvent(ev);
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
        }
        if (ev) CloseHandle(ev);
        sf_log_step(cfg, pool, 0, step++, "nt_thread", (int64_t)(uint32_t)sa, 0,
                    "ip=%d,it=%d,sq=%08lx,ss=%08lx/%lu,sr=%08lx/%lu",
                    (int)ip, (int)it, (unsigned long)(uint32_t)sq,
                    (unsigned long)(uint32_t)ss, (unsigned long)sc,
                    (unsigned long)(uint32_t)sr, (unsigned long)rc);
    } else {
        sf_log_step(cfg, pool, 0, step++, "nt_thread", 0, 0, "skip=1");
    }

    if (g_api.LdrFindEntryForAddress && g_api.LdrLockLoaderLock &&
        g_api.LdrUnlockLoaderLock && g_api.LdrGetDllHandleEx) {
        PVOID ent = NULL;
        P8_NTSTATUS s1 = g_api.LdrFindEntryForAddress(GetModuleHandleA("ntdll.dll"), &ent);
        PVOID ent2 = NULL;
        P8_NTSTATUS s2 = g_api.LdrFindEntryForAddress((PVOID)(uintptr_t)0x1234, &ent2);
        ULONG disp = 0;
        ULONG_PTR cookie = 0;
        P8_NTSTATUS s3 = g_api.LdrLockLoaderLock(0, &disp, &cookie);
        P8_NTSTATUS s4 = (s3 == 0) ? g_api.LdrUnlockLoaderLock(0, cookie) : -1;
        P8_UNICODE_STRING badmod;
        p8_init_us(&badmod, L"nonexistent_p8r1_dll_xyz.dll");
        PVOID hmod = NULL;
        P8_NTSTATUS s5 = g_api.LdrGetDllHandleEx(2 /* GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT */, NULL, NULL, &badmod, &hmod);
        sf_log_step(cfg, pool, 0, step++, "nt_ldr", (int64_t)(uint32_t)s1, 0,
                    "nz=%d,s2=%08lx,lk=%08lx/%lu,ul=%08lx,s5=%08lx",
                    ent != NULL ? 1 : 0, (unsigned long)(uint32_t)s2,
                    (unsigned long)(uint32_t)s3, (unsigned long)disp,
                    (unsigned long)(uint32_t)s4, (unsigned long)(uint32_t)s5);
    } else {
        sf_log_step(cfg, pool, 0, step++, "nt_ldr", 0, 0, "skip=1");
    }

    /* 7. ntdll_sec_ext (SID/ACL/GenericMask/ServiceSid) */
    if (g_api.RtlValidSid && g_api.RtlLengthSid && g_api.RtlEqualSid &&
        g_api.RtlConvertSidToUnicodeString && g_api.RtlFreeUnicodeString &&
        g_api.RtlCreateAcl && g_api.RtlValidAcl && g_api.RtlAddAccessAllowedAce &&
        g_api.RtlGetAce && g_api.RtlDeleteAce && g_api.RtlMapGenericMask) {
        BYTE s1[12], s2[12];
        memcpy(s1, kSidWorld, 12);
        memcpy(s2, kSidAuthUsers, 12);
        BOOLEAN v1 = g_api.RtlValidSid(s1);
        ULONG l1 = g_api.RtlLengthSid(s1);
        BOOLEAN eq1 = g_api.RtlEqualSid(s1, s1);
        BOOLEAN eq2 = g_api.RtlEqualSid(s1, s2);
        P8_UNICODE_STRING sus = { 0, 0, NULL };
        P8_NTSTATUS sc = g_api.RtlConvertSidToUnicodeString(&sus, s1, TRUE);
        uint64_t sh = (sc == 0 && sus.Buffer) ? sf_hash_bytes(sus.Buffer, sus.Length) : 0;
        if (sc == 0 && sus.Buffer) g_api.RtlFreeUnicodeString(&sus);

        BYTE acl_buf[128];
        memset(acl_buf, 0, sizeof(acl_buf));
        PACL acl = (PACL)acl_buf;
        P8_NTSTATUS sa1 = g_api.RtlCreateAcl(acl, sizeof(acl_buf), ACL_REVISION);
        P8_NTSTATUS sa2 = g_api.RtlAddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ, s1);
        P8_NTSTATUS sa3 = g_api.RtlAddAccessAllowedAce(acl, ACL_REVISION, GENERIC_WRITE, s2);
        PVOID ace = NULL;
        P8_NTSTATUS sa4 = g_api.RtlGetAce(acl, 0, &ace);
        P8_NTSTATUS sa5 = g_api.RtlDeleteAce(acl, 0);
        BOOLEAN vacl = g_api.RtlValidAcl(acl);
        ACCESS_MASK m = GENERIC_READ | GENERIC_WRITE;
        GENERIC_MAPPING gm = { 0x01, 0x02, 0x04, 0x0F };
        g_api.RtlMapGenericMask(&m, &gm);
        BOOLEAN allg = g_api.RtlAreAllAccessesGranted ? g_api.RtlAreAllAccessesGranted(0x03, 0x03) : FALSE;
        BOOLEAN anyg = g_api.RtlAreAnyAccessesGranted ? g_api.RtlAreAnyAccessesGranted(0x01, 0x03) : FALSE;
        BYTE svcsid[64]; ULONG svclen = sizeof(svcsid);
        P8_UNICODE_STRING svcn; p8_init_us(&svcn, L"TitaniaSvc");
        P8_NTSTATUS s_svc = g_api.RtlCreateServiceSid ? g_api.RtlCreateServiceSid(&svcn, svcsid, &svclen) : -1;
        sf_log_step(cfg, pool, 0, step++, "rtl_sec_ext", (int64_t)(uint32_t)sa1, 0,
                    "vs=%d,ls=%lu,eq=%d/%d,sh=%016llx,a=%08lx/%08lx/%08lx/%08lx,va=%d,gm=%lx,ag=%d/%d,sv=%08lx",
                    (int)v1, (unsigned long)l1, (int)eq1, (int)eq2, (unsigned long long)sh,
                    (unsigned long)(uint32_t)sa2, (unsigned long)(uint32_t)sa3,
                    (unsigned long)(uint32_t)sa4, (unsigned long)(uint32_t)sa5,
                    (int)vacl, (unsigned long)m, (int)allg, (int)anyg, (unsigned long)(uint32_t)s_svc);
    } else {
        sf_log_step(cfg, pool, 0, step++, "rtl_sec_ext", 0, 0, "skip=1");
    }

    /* 8. CSR capture buffer + sysadmin safe invalid-handle probes */
    if (g_api.CsrAllocateCaptureBuffer && g_api.CsrAllocateMessagePointer &&
        g_api.CsrCaptureMessageBuffer && g_api.CsrFreeCaptureBuffer) {
        volatile int ok_csr = 0;
        volatile ULONG rem = 0;
        volatile DWORD exc = 0;
        PVOID volatile cb = NULL;
        SF_TRY {
            cb = g_api.CsrAllocateCaptureBuffer(2, 128);
            if (cb) {
                PVOID p1 = NULL, p2 = NULL;
                rem = g_api.CsrAllocateMessagePointer(cb, 32, &p1);
                g_api.CsrCaptureMessageBuffer(cb, (PVOID)"hello_csr", 10, &p2);
                ok_csr = (p1 != NULL && p2 != NULL && memcmp(p2, "hello_csr", 10) == 0) ? 1 : 0;
            }
        } SF_CATCH(exc) {
            ok_csr = -1;
        } SF_TRY_END;
        if (cb) g_api.CsrFreeCaptureBuffer(cb);
        sf_log_step(cfg, pool, 0, step++, "nt_csr", (int64_t)ok_csr, 0,
                    "rem=%lu,seh=%lx", (unsigned long)rem, (unsigned long)exc);
    } else {
        sf_log_step(cfg, pool, 0, step++, "nt_csr", 0, 0, "skip=1");
    }

    if (g_api.NtCompactKeys) {
        HANDLE bad = (HANDLE)(uintptr_t)0x7FF0;
        P8_NTSTATUS st = g_api.NtCompactKeys(1, &bad);
        sf_log_step(cfg, pool, 0, step++, "nt_sysadmin_probe", (int64_t)(uint32_t)st, 0, "");
    } else {
        sf_log_step(cfg, pool, 0, step++, "nt_sysadmin_probe", 0, 0, "skip=1");
    }
}

static void nt_obj_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *pool = "nt_obj";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0x2202ULL);

    enum { NSLOTS = 4 };
    HANDLE root_dir = NULL;
    if (g_api.NtCreateDirectoryObject) {
        P8_OBJECT_ATTRIBUTES oa;
        p8_init_oa(&oa, NULL, NULL, 0);
        g_api.NtCreateDirectoryObject(&root_dir, 0x000F000Fu, &oa);
    }

    HANDLE links[NSLOTS] = { 0 };
    HANDLE secs[NSLOTS]  = { 0 };
    PVOID  views[NSLOTS] = { 0 };
    HANDLE tmr2[NSLOTS]  = { 0 };
    HANDLE wfs[NSLOTS]   = { 0 };
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&r) % 9u;
        int sl = (int)(sf_rng_u32(&r) % NSLOTS);

        if (op == 0) {
            sf_set_ctx(cfg, pool, seed, step, "obj_symlink");
            if (!root_dir || !g_api.NtCreateSymbolicLinkObject || !g_api.NtClose) {
                sf_log_step(cfg, pool, seed, step, "obj_symlink", 0, 0, "skip=1"); continue;
            }
            if (links[sl]) { g_api.NtClose(links[sl]); links[sl] = NULL; }
            WCHAR lname[24];
            _snwprintf(lname, 24, L"L%d", sl);
            P8_UNICODE_STRING un, ut;
            p8_init_us(&un, lname);
            p8_init_us(&ut, L"\\Device\\Null");
            P8_OBJECT_ATTRIBUTES oa;
            p8_init_oa(&oa, root_dir, &un, 0x40);
            P8_NTSTATUS st = g_api.NtCreateSymbolicLinkObject(&links[sl], 0x000F0001u, &oa, &ut);
            sf_log_step(cfg, pool, seed, step, "obj_symlink", (int64_t)(uint32_t)st, 0, "sl=%d", sl);
        } else if (op == 1) {
            sf_set_ctx(cfg, pool, seed, step, "obj_qlink");
            if (!g_api.NtQuerySymbolicLinkObject) {
                sf_log_step(cfg, pool, seed, step, "obj_qlink", 0, 0, "skip=1"); continue;
            }
            HANDLE h = links[sl] ? links[sl] : (HANDLE)(uintptr_t)0x7FF4;
            WCHAR tb[64]; memset(tb, 0, sizeof(tb));
            P8_UNICODE_STRING qs = { 0, sizeof(tb), tb };
            ULONG rl = 0;
            P8_NTSTATUS st = g_api.NtQuerySymbolicLinkObject(h, &qs, &rl);
            sf_log_step(cfg, pool, seed, step, "obj_qlink", (int64_t)(uint32_t)st, 0,
                        "h=%016llx", (unsigned long long)(st == 0 ? sf_hash_bytes(tb, qs.Length) : 0ULL));
        } else if (op == 2) {
            sf_set_ctx(cfg, pool, seed, step, "sec_create");
            LARGE_INTEGER msz;
            msz.QuadPart = (LONGLONG)(1u + (sf_rng_u32(&r) % 4u)) * 4096LL;
            if (!g_api.NtCreateSection || !g_api.NtClose) {
                sf_log_step(cfg, pool, seed, step, "sec_create", 0, 0, "skip=1"); continue;
            }
            if (views[sl] && g_api.NtUnmapViewOfSection) { g_api.NtUnmapViewOfSection(GetCurrentProcess(), views[sl]); views[sl] = NULL; }
            if (secs[sl]) { g_api.NtClose(secs[sl]); secs[sl] = NULL; }
            P8_NTSTATUS st = g_api.NtCreateSection(&secs[sl], SECTION_ALL_ACCESS, NULL, &msz, PAGE_READWRITE, SEC_COMMIT, NULL);
            sf_log_step(cfg, pool, seed, step, "sec_create", (int64_t)(uint32_t)st, 0, "sl=%d", sl);
        } else if (op == 3) {
            sf_set_ctx(cfg, pool, seed, step, "sec_map_ext");
            if (!g_api.NtExtendSection || !g_api.NtMapViewOfSection || !g_api.NtUnmapViewOfSection) {
                sf_log_step(cfg, pool, seed, step, "sec_map_ext", 0, 0, "skip=1"); continue;
            }
            if (!secs[sl]) {
                P8_SECTION_BASIC_INFO bi; SIZE_T rl = 0;
                P8_NTSTATUS st = g_api.NtQuerySection ? g_api.NtQuerySection((HANDLE)(uintptr_t)0x7FF8, 0, &bi, sizeof(bi), &rl) : -1;
                sf_log_step(cfg, pool, seed, step, "sec_map_ext", (int64_t)(uint32_t)st, 0, "empty=1");
            } else if (!views[sl]) {
                LARGE_INTEGER esz; esz.QuadPart = 16384;
                P8_NTSTATUS se = g_api.NtExtendSection(secs[sl], &esz);
                SIZE_T vsz = 0;
                P8_NTSTATUS sm = g_api.NtMapViewOfSection(secs[sl], GetCurrentProcess(), &views[sl], 0, 0, NULL, &vsz, 2, 0, PAGE_READWRITE);
                sf_log_step(cfg, pool, seed, step, "sec_map_ext", (int64_t)(uint32_t)sm, 0,
                            "ext=%08lx", (unsigned long)(uint32_t)se);
            } else {
                P8_NTSTATUS su = g_api.NtUnmapViewOfSection(GetCurrentProcess(), views[sl]);
                views[sl] = NULL;
                sf_log_step(cfg, pool, seed, step, "sec_map_ext", (int64_t)(uint32_t)su, 0, "unmap=1");
            }
        } else if (op == 4) {
            sf_set_ctx(cfg, pool, seed, step, "tmr2_create");
            if (!g_api.NtCreateTimer2 || !g_api.NtClose) {
                sf_log_step(cfg, pool, seed, step, "tmr2_create", 0, 0, "skip=1"); continue;
            }
            if (tmr2[sl]) { g_api.NtClose(tmr2[sl]); tmr2[sl] = NULL; }
            P8_NTSTATUS st = g_api.NtCreateTimer2(&tmr2[sl], NULL, NULL, 0, TIMER_ALL_ACCESS);
            sf_log_step(cfg, pool, seed, step, "tmr2_create", (int64_t)(uint32_t)st, 0, "sl=%d", sl);
        } else if (op == 5) {
            sf_set_ctx(cfg, pool, seed, step, "tmr2_set_can");
            int do_set = sf_rng_pct(&r, 60);
            if (!g_api.NtSetTimer2 || !g_api.NtCancelTimer2) {
                sf_log_step(cfg, pool, seed, step, "tmr2_set_can", 0, 0, "skip=1"); continue;
            }
            HANDLE h = tmr2[sl] ? tmr2[sl] : (HANDLE)(uintptr_t)0x7FFC;
            if (do_set) {
                LONGLONG due = -500000000LL;
                LONGLONG per = 0;
                P8_T2_SET_PARAMS sp = { 0, 0, 0 };
                P8_NTSTATUS st = g_api.NtSetTimer2(h, &due, &per, &sp);
                sf_log_step(cfg, pool, seed, step, "tmr2_set_can", (int64_t)(uint32_t)st, 0, "set=1");
            } else {
                P8_T2_CANCEL_PARAMS cp = { 0, 0 };
                P8_NTSTATUS st = g_api.NtCancelTimer2(h, &cp);
                sf_log_step(cfg, pool, seed, step, "tmr2_set_can", (int64_t)(uint32_t)st, 0, "can=1");
            }
        } else if (op == 6) {
            sf_set_ctx(cfg, pool, seed, step, "wf_create");
            ULONG mx = 1u + (sf_rng_u32(&r) % 8u);
            if (!iocp || !g_api.NtCreateWorkerFactory || !g_api.NtClose) {
                sf_log_step(cfg, pool, seed, step, "wf_create", 0, 0, "skip=1"); continue;
            }
            if (wfs[sl]) { g_api.NtClose(wfs[sl]); wfs[sl] = NULL; }
            P8_NTSTATUS st = g_api.NtCreateWorkerFactory(&wfs[sl], 0x000F003Fu, NULL, iocp,
                                                         GetCurrentProcess(), (PVOID)(uintptr_t)p8_idle_thread,
                                                         NULL, mx, 0, 0);
            sf_log_step(cfg, pool, seed, step, "wf_create", (int64_t)(uint32_t)st, 0, "mx=%lu", (unsigned long)mx);
        } else if (op == 7) {
            sf_set_ctx(cfg, pool, seed, step, "wf_ctl");
            uint32_t sub = sf_rng_u32(&r) % 3u;
            ULONG nv = (sub == 1) ? (2u + (sf_rng_u32(&r) % 6u)) : 0u;
            if (!g_api.NtQueryInformationWorkerFactory || !g_api.NtSetInformationWorkerFactory || !g_api.NtShutdownWorkerFactory) {
                sf_log_step(cfg, pool, seed, step, "wf_ctl", 0, 0, "skip=1"); continue;
            }
            HANDLE h = wfs[sl] ? wfs[sl] : (HANDLE)(uintptr_t)0x7FE0;
            if (sub == 0) {
                P8_WF_BASIC_INFO bi; memset(&bi, 0, sizeof(bi)); ULONG rl = 0;
                P8_NTSTATUS st = g_api.NtQueryInformationWorkerFactory(h, 7, &bi, sizeof(bi), &rl);
                sf_log_step(cfg, pool, seed, step, "wf_ctl", (int64_t)(uint32_t)st, 0,
                            "sh=%d,mx=%lu", (int)bi.Shutdown, (unsigned long)bi.ThreadMaximum);
            } else if (sub == 1) {
                P8_NTSTATUS st = g_api.NtSetInformationWorkerFactory(h, 5, &nv, sizeof(nv));
                sf_log_step(cfg, pool, seed, step, "wf_ctl", (int64_t)(uint32_t)st, 0, "setmax=%lu", (unsigned long)nv);
            } else {
                LONG p = 0;
                P8_NTSTATUS st = g_api.NtShutdownWorkerFactory(h, &p);
                sf_log_step(cfg, pool, seed, step, "wf_ctl", (int64_t)(uint32_t)st, 0, "shut=1");
            }
        } else {
            /* Close + post-close use (double-close guarded by SF_TRY) */
            sf_set_ctx(cfg, pool, seed, step, "obj_close");
            if (!g_api.NtClose) { sf_log_step(cfg, pool, seed, step, "obj_close", 0, 0, "skip=1"); continue; }
            HANDLE h = tmr2[sl];
            if (h) {
                P8_NTSTATUS s1 = g_api.NtClose(h);
                tmr2[sl] = NULL;
                volatile P8_NTSTATUS s2 = 0;
                volatile DWORD exc = 0;
                SF_TRY {
                    P8_T2_CANCEL_PARAMS cp = { 0, 0 };
                    s2 = g_api.NtCancelTimer2 ? g_api.NtCancelTimer2(h, &cp) : -1;
                } SF_CATCH(exc) {
                    s2 = (P8_NTSTATUS)exc;
                } SF_TRY_END;
                sf_log_step(cfg, pool, seed, step, "obj_close", (int64_t)(uint32_t)s1, 0,
                            "post=%08lx,seh=%lx", (unsigned long)(uint32_t)s2, (unsigned long)exc);
            } else {
                sf_log_step(cfg, pool, seed, step, "obj_close", 0, 0, "noop=1");
            }
        }
    }

    for (int i = 0; i < NSLOTS; i++) {
        if (views[i] && g_api.NtUnmapViewOfSection) g_api.NtUnmapViewOfSection(GetCurrentProcess(), views[i]);
        if (secs[i] && g_api.NtClose) g_api.NtClose(secs[i]);
        if (links[i] && g_api.NtClose) g_api.NtClose(links[i]);
        if (tmr2[i] && g_api.NtClose) g_api.NtClose(tmr2[i]);
        if (wfs[i] && g_api.NtClose) g_api.NtClose(wfs[i]);
    }
    if (root_dir && g_api.NtClose) g_api.NtClose(root_dir);
    if (iocp) CloseHandle(iocp);
}

static void nt_obj_stage3a(sf_config_t *cfg) {
    const char *pool = "nt_obj";
    /* Build minimal valid ACL blob as seed */
    BYTE acl_seed[64];
    memset(acl_seed, 0, sizeof(acl_seed));
    if (g_api.RtlCreateAcl && g_api.RtlAddAccessAllowedAce) {
        g_api.RtlCreateAcl((PACL)acl_seed, sizeof(acl_seed), ACL_REVISION);
        g_api.RtlAddAccessAllowedAce((PACL)acl_seed, ACL_REVISION, GENERIC_READ, (PVOID)(uintptr_t)kSidWorld);
    }

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A02ULL);

        for (uint32_t m = 0; m < 4; m++) {
            uint32_t step = 8000u + m;
            /* Mutated SID -> RtlValidSid / RtlConvertSidToUnicodeString */
            {
                ULONG sid_words[17];
                uint8_t *sbuf = (uint8_t *)sid_words;
                memset(sid_words, 0, sizeof(sid_words));
                memcpy(sbuf, kSidWorld, 12);
                sf_mutate_blob(&r, sbuf, 12, 32);
                if (sbuf[1] > 15) sbuf[1] &= 15; /* avoid OOB read beyond sid_words */
                sf_set_ctx(cfg, pool, seed, step, "mut_sid");
                if (g_api.RtlValidSid && g_api.RtlConvertSidToUnicodeString && g_api.RtlFreeUnicodeString) {
                    volatile BOOLEAN valid = FALSE;
                    volatile P8_NTSTATUS st = 0;
                    volatile DWORD exc = 0;
                    SF_TRY {
                        valid = g_api.RtlValidSid(sbuf);
                        if (valid) {
                            P8_UNICODE_STRING us = { 0, 0, NULL };
                            st = g_api.RtlConvertSidToUnicodeString(&us, sbuf, TRUE);
                            if (st == 0 && us.Buffer) g_api.RtlFreeUnicodeString(&us);
                        }
                    } SF_CATCH(exc) {
                        st = (P8_NTSTATUS)exc;
                    } SF_TRY_END;
                    sf_log_step(cfg, pool, seed, step, "mut_sid", (int64_t)valid, 0,
                                "st=%08lx,seh=%lx", (unsigned long)(uint32_t)st, (unsigned long)exc);
                } else {
                    sf_log_step(cfg, pool, seed, step, "mut_sid", 0, 0, "skip=1");
                }
            }

            /* Mutated ACL -> RtlValidAcl + RtlGetAce */
            {
                ULONG acl_words[32];
                uint8_t *abuf = (uint8_t *)acl_words;
                memset(acl_words, 0, sizeof(acl_words));
                memcpy(abuf, acl_seed, sizeof(acl_seed));
                sf_mutate_blob(&r, abuf, sizeof(acl_seed), 64);
                /* Clamp AclSize so mutated header never causes wild read past acl_words */
                USHORT asz = 0;
                memcpy(&asz, abuf + 2, 2);
                if (asz > sizeof(acl_words)) { asz = sizeof(acl_words); memcpy(abuf + 2, &asz, 2); }
                sf_set_ctx(cfg, pool, seed, step + 100u, "mut_acl");
                if (g_api.RtlValidAcl && g_api.RtlGetAce) {
                    volatile BOOLEAN va = FALSE;
                    volatile P8_NTSTATUS sa = 0;
                    volatile DWORD exc = 0;
                    SF_TRY {
                        va = g_api.RtlValidAcl((PACL)abuf);
                        if (va) {
                            PVOID ace = NULL;
                            sa = g_api.RtlGetAce((PACL)abuf, 0, &ace);
                        }
                    } SF_CATCH(exc) {
                        sa = (P8_NTSTATUS)exc;
                    } SF_TRY_END;
                    sf_log_step(cfg, pool, seed, step + 100u, "mut_acl", (int64_t)va, 0,
                                "sa=%08lx,seh=%lx", (unsigned long)(uint32_t)sa, (unsigned long)exc);
                } else {
                    sf_log_step(cfg, pool, seed, step + 100u, "mut_acl", 0, 0, "skip=1");
                }
            }

            /* Mutated T2_SET_PARAMS -> NtSetTimer2 (properly aligned struct) */
            {
                P8_T2_SET_PARAMS tp;
                memset(&tp, 0, sizeof(tp));
                sf_mutate_blob(&r, (uint8_t *)&tp, sizeof(tp), sizeof(tp));
                sf_set_ctx(cfg, pool, seed, step + 200u, "mut_t2_params");
                if (g_api.NtCreateTimer2 && g_api.NtSetTimer2 && g_api.NtClose) {
                    HANDLE ht = NULL;
                    if (g_api.NtCreateTimer2(&ht, NULL, NULL, 0, TIMER_ALL_ACCESS) == 0 && ht) {
                        LONGLONG due = -600000000LL;
                        P8_NTSTATUS st = g_api.NtSetTimer2(ht, &due, NULL, &tp);
                        g_api.NtClose(ht);
                        sf_log_step(cfg, pool, seed, step + 200u, "mut_t2_params", (int64_t)(uint32_t)st, 0, "");
                    } else {
                        sf_log_step(cfg, pool, seed, step + 200u, "mut_t2_params", -1, 0, "");
                    }
                } else {
                    sf_log_step(cfg, pool, seed, step + 200u, "mut_t2_params", 0, 0, "skip=1");
                }
            }
        }
    }
}

typedef struct ObjMtCtx {
    volatile LONG stop;
    HANDLE        iocp;
    HANDLE        root_dir;
} ObjMtCtx;

static DWORD WINAPI obj_mt_worker(LPVOID arg) {
    ObjMtCtx *c = (ObjMtCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (g_api.NtCreateSection && g_api.NtMapViewOfSection && g_api.NtUnmapViewOfSection && g_api.NtClose) {
            HANDLE hs = NULL;
            LARGE_INTEGER sz; sz.QuadPart = 4096;
            if (g_api.NtCreateSection(&hs, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, NULL) == 0 && hs) {
                PVOID base = NULL; SIZE_T vsz = 0;
                if (g_api.NtMapViewOfSection(hs, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2, 0, PAGE_READWRITE) == 0 && base)
                    g_api.NtUnmapViewOfSection(GetCurrentProcess(), base);
                g_api.NtClose(hs);
            }
        }
        if (g_api.NtCreateTimer2 && g_api.NtSetTimer2 && g_api.NtCancelTimer2 && g_api.NtClose) {
            HANDLE ht = NULL;
            if (g_api.NtCreateTimer2(&ht, NULL, NULL, 0, TIMER_ALL_ACCESS) == 0 && ht) {
                LONGLONG due = -600000000LL;
                g_api.NtSetTimer2(ht, &due, NULL, NULL);
                g_api.NtCancelTimer2(ht, NULL);
                g_api.NtClose(ht);
            }
        }
        if (c->iocp && g_api.NtCreateWorkerFactory && g_api.NtShutdownWorkerFactory && g_api.NtClose) {
            HANDLE wf = NULL;
            if (g_api.NtCreateWorkerFactory(&wf, 0x000F003Fu, NULL, c->iocp, GetCurrentProcess(),
                                            (PVOID)(uintptr_t)p8_idle_thread, NULL, 2, 0, 0) == 0 && wf) {
                LONG p = 0;
                g_api.NtShutdownWorkerFactory(wf, &p);
                g_api.NtClose(wf);
            }
        }
        if (c->root_dir && g_api.NtQueryDirectoryObject) {
            BYTE qb[256]; ULONG ctx = 0, rl = 0;
            g_api.NtQueryDirectoryObject(c->root_dir, qb, sizeof(qb), FALSE, TRUE, &ctx, &rl);
        }
    }
    return 0;
}

static void nt_obj_stage3b(sf_config_t *cfg) {
    ObjMtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    if (g_api.NtCreateDirectoryObject) {
        P8_OBJECT_ATTRIBUTES oa;
        p8_init_oa(&oa, NULL, NULL, 0);
        g_api.NtCreateDirectoryObject(&ctx.root_dir, 0x000F000Fu, &oa);
    }

    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, obj_mt_worker, &ctx, 0, NULL);
    Sleep(100);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    if (ctx.root_dir && g_api.NtClose) g_api.NtClose(ctx.root_dir);
    if (ctx.iocp) CloseHandle(ctx.iocp);
    sf_log_step(cfg, "nt_obj", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * POOL 3: ktm_txf (Stage 1, Stage 2, Stage 3A, Stage 3B)
 * ========================================================================= */

/* RtlCaptureContext on Win11 i386 walks the caller's EBP frame; preserve EBP under -O2. */
#if defined(__GNUC__) && !defined(__clang__) && defined(__i386__)
__attribute__((noinline, optimize("no-omit-frame-pointer")))
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void p8_capture_context_safe(CONTEXT *ctx) {
    g_api.RtlCaptureContext(ctx);
}

static void ktm_txf_stage1(sf_config_t *cfg) {
    const char *pool = "ktm_txf";
    uint32_t step = 0;
    WCHAR dir[MAX_PATH];
    if (!sf_make_temp_dir(dir, MAX_PATH, L"p8r1_ktm1")) return;

    /* 1. ktmw32 Transaction lifecycle + invalid params */
    if (g_api.CreateTransaction && g_api.CommitTransaction && g_api.RollbackTransaction &&
        g_api.GetTransactionInformation && g_api.SetTransactionInformation && g_api.GetTransactionId) {
        sf_gle_arm();
        HANDLE tx1 = g_api.CreateTransaction(NULL, NULL, 0, 0, 0, 0, (LPWSTR)L"p8r1_tx_commit");
        DWORD g_cr = sf_gle_read();
        DWORD outcome1 = 0, iso1 = 0, to1 = 0;
        WCHAR dsc[64]; memset(dsc, 0, sizeof(dsc));
        BOOL gi1 = (tx1 != INVALID_HANDLE_VALUE) ? g_api.GetTransactionInformation(tx1, &outcome1, &iso1, NULL, &to1, 64, dsc) : FALSE;
        GUID tid; memset(&tid, 0, sizeof(tid));
        BOOL gtid = (tx1 != INVALID_HANDLE_VALUE && g_api.GetTransactionId) ? g_api.GetTransactionId(tx1, &tid) : FALSE;
        BOOL si1 = (tx1 != INVALID_HANDLE_VALUE) ? g_api.SetTransactionInformation(tx1, 0, 0, 5000, (LPWSTR)L"p8r1_upd") : FALSE;
        BOOL cm1 = (tx1 != INVALID_HANDLE_VALUE) ? g_api.CommitTransaction(tx1) : FALSE;
        sf_gle_arm();
        BOOL rb_after_cm = (tx1 != INVALID_HANDLE_VALUE) ? g_api.RollbackTransaction(tx1) : FALSE;
        DWORD g_rb = sf_gle_read();
        if (tx1 != INVALID_HANDLE_VALUE) CloseHandle(tx1);

        /* Bad options */
        sf_gle_arm();
        HANDLE tx_bad = g_api.CreateTransaction(NULL, NULL, 0xFFFF0000u, 0, 0, 0, NULL);
        DWORD g_bad = sf_gle_read();
        if (tx_bad != INVALID_HANDLE_VALUE) CloseHandle(tx_bad);

        sf_log_step(cfg, pool, 0, step++, "ktm_basic", (int64_t)(tx1 != INVALID_HANDLE_VALUE), g_cr,
                    "gi=%d,id=%d,o=%lu,si=%d,cm=%d,rb=%d/%lu,bad=%d/%lu",
                    (int)gi1, (int)gtid, (unsigned long)outcome1, (int)si1, (int)cm1,
                    (int)rb_after_cm, (unsigned long)g_rb, tx_bad != INVALID_HANDLE_VALUE ? 1 : 0, (unsigned long)g_bad);
    } else {
        sf_log_step(cfg, pool, 0, step++, "ktm_basic", 0, 0, "skip=1");
    }

    /* 2. ntdll KTM syscalls (NtCreateTransactionManager volatile + NtCreateTransaction + Query + Rollback) */
    if (g_api.NtCreateTransactionManager && g_api.NtCreateTransaction &&
        g_api.NtQueryInformationTransaction && g_api.NtRollbackTransaction && g_api.NtClose) {
        HANDLE htm = NULL, htx = NULL;
        P8_OBJECT_ATTRIBUTES oa;
        p8_init_oa(&oa, NULL, NULL, 0);
        P8_NTSTATUS s_tm = g_api.NtCreateTransactionManager(&htm, 0x000F003Fu, &oa, NULL, 1 /* VOLATILE */, 0);
        P8_UNICODE_STRING desc;
        p8_init_us(&desc, L"nt_tx_1");
        P8_NTSTATUS s_tx = (s_tm == 0) ? g_api.NtCreateTransaction(&htx, 0x0012003Fu, &oa, NULL, htm, 0, 0, 0, NULL, &desc) : -1;
        P8_TX_BASIC_INFO tbi;
        memset(&tbi, 0, sizeof(tbi));
        ULONG rl = 0;
        P8_NTSTATUS s_q1 = (s_tx == 0) ? g_api.NtQueryInformationTransaction(htx, 0 /* Basic */, &tbi, sizeof(tbi), &rl) : -1;
        ULONG st1 = tbi.State, oc1 = tbi.Outcome;
        P8_NTSTATUS s_rb = (s_tx == 0) ? g_api.NtRollbackTransaction(htx, TRUE) : -1;
        P8_NTSTATUS s_cm = (s_tx == 0 && g_api.NtCommitTransaction) ? g_api.NtCommitTransaction(htx, TRUE) : -1;
        P8_NTSTATUS s_q2 = (s_tx == 0) ? g_api.NtQueryInformationTransaction(htx, 0, &tbi, sizeof(tbi), &rl) : -1;
        if (htx) g_api.NtClose(htx);
        if (htm) g_api.NtClose(htm);
        sf_log_step(cfg, pool, 0, step++, "nt_ktm_syscalls", (int64_t)(uint32_t)s_tm, 0,
                    "tx=%08lx,q1=%08lx/%lu/%lu,rb=%08lx,cm=%08lx,q2=%08lx/%lu/%lu",
                    (unsigned long)(uint32_t)s_tx, (unsigned long)(uint32_t)s_q1,
                    (unsigned long)st1, (unsigned long)oc1,
                    (unsigned long)(uint32_t)s_rb, (unsigned long)(uint32_t)s_cm,
                    (unsigned long)(uint32_t)s_q2,
                    (unsigned long)tbi.State, (unsigned long)tbi.Outcome);
    } else {
        sf_log_step(cfg, pool, 0, step++, "nt_ktm_syscalls", 0, 0, "skip=1");
    }

    /* 3. TxF: CreateFileTransactedW commit vs rollback visibility */
    if (g_api.CreateTransaction && g_api.CommitTransaction && g_api.RollbackTransaction &&
        g_api.CreateFileTransactedW) {
        WCHAR fc[MAX_PATH], fr[MAX_PATH];
        _snwprintf(fc, MAX_PATH, L"%ls\\tx_commit.bin", dir);
        _snwprintf(fr, MAX_PATH, L"%ls\\tx_rollback.bin", dir);
        HANDLE txc = g_api.CreateTransaction(NULL, NULL, 0, 0, 0, 0, NULL);
        int c_ok = 0, c_vis = 0, r_ok = 0, r_gone = 0;
        if (txc != INVALID_HANDLE_VALUE) {
            HANDLE hf = g_api.CreateFileTransactedW(fc, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                                    FILE_ATTRIBUTE_NORMAL, NULL, txc, NULL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0; WriteFile(hf, "TX_DATA", 7, &wr, NULL); CloseHandle(hf);
                c_ok = g_api.CommitTransaction(txc) ? 1 : 0;
            }
            CloseHandle(txc);
            c_vis = (GetFileAttributesW(fc) != INVALID_FILE_ATTRIBUTES) ? 1 : 0;
        }
        HANDLE txr = g_api.CreateTransaction(NULL, NULL, 0, 0, 0, 0, NULL);
        if (txr != INVALID_HANDLE_VALUE) {
            HANDLE hf = g_api.CreateFileTransactedW(fr, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                                    FILE_ATTRIBUTE_NORMAL, NULL, txr, NULL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0; WriteFile(hf, "RB_DATA", 7, &wr, NULL); CloseHandle(hf);
                r_ok = g_api.RollbackTransaction(txr) ? 1 : 0;
            }
            CloseHandle(txr);
            r_gone = (GetFileAttributesW(fr) == INVALID_FILE_ATTRIBUTES) ? 1 : 0;
        }
        sf_log_step(cfg, pool, 0, step++, "txf_commit_rb", (int64_t)(c_ok && c_vis && r_ok && r_gone), 0,
                    "c=%d/%d,r=%d/%d", c_ok, c_vis, r_ok, r_gone);
    } else {
        sf_log_step(cfg, pool, 0, step++, "txf_commit_rb", 0, 0, "skip=1");
    }

    /* 4. IoRing (kernelbase.dll, skip=1 if absent) + Overlapped file I/O (uring.cpp) */
    WCHAR iofile[MAX_PATH];
    _snwprintf(iofile, MAX_PATH, L"%ls\\ioring_src.bin", dir);
    {
        HANDLE hf = CreateFileW(iofile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
        BYTE wdata[64], rdata[64];
        for (int i = 0; i < 64; i++) wdata[i] = (BYTE)(0x20 + i);
        memset(rdata, 0, sizeof(rdata));
        int ov_ok = 0;
        if (hf != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD tr = 0;
            if (!WriteFile(hf, wdata, sizeof(wdata), &tr, &ov) && GetLastError() == ERROR_IO_PENDING)
                GetOverlappedResult(hf, &ov, &tr, TRUE);
            ResetEvent(ov.hEvent);
            ov.Offset = 0; ov.OffsetHigh = 0;
            DWORD rd = 0;
            if (!ReadFile(hf, rdata, sizeof(rdata), &rd, &ov) && GetLastError() == ERROR_IO_PENDING)
                GetOverlappedResult(hf, &ov, &rd, TRUE);
            ov_ok = (rd == sizeof(wdata) && memcmp(wdata, rdata, sizeof(wdata)) == 0) ? 1 : 0;
            if (ov.hEvent) CloseHandle(ov.hEvent);
            CloseHandle(hf);
        }
        sf_log_step(cfg, pool, 0, step++, "overlapped_uring", (int64_t)ov_ok, 0,
                    "h=%016llx", (unsigned long long)sf_hash_bytes(rdata, sizeof(rdata)));
    }

    if (g_api.QueryIoRingCapabilities && g_api.CreateIoRing && g_api.BuildIoRingReadFile &&
        g_api.SubmitIoRing && g_api.PopIoRingCompletion && g_api.CloseIoRing) {
        P8_IORING_CAPABILITIES caps;
        memset(&caps, 0, sizeof(caps));
        HRESULT hr_cap = g_api.QueryIoRingCapabilities(&caps);
        P8_IORING_CREATE_FLAGS fl = { 0, 0 };
        P8_IORING_CREATE_FLAGS bad_fl = { 0x80, 0 };
        HANDLE ring = NULL, bad_r = NULL;
        HRESULT hr_badv = g_api.CreateIoRing(9999, fl, 8, 16, &bad_r);
        HRESULT hr_badf = g_api.CreateIoRing(300, bad_fl, 8, 16, &bad_r);
        HRESULT hr_cr = g_api.CreateIoRing(300, fl, 16, 32, &ring);
        HRESULT hr_rd = E_FAIL, hr_sub = E_FAIL, hr_pop = E_FAIL, hr_inf = E_FAIL;
        BOOL sup1 = FALSE;
        BYTE ibuf[64]; memset(ibuf, 0, sizeof(ibuf));
        P8_IORING_CQE cqe; memset(&cqe, 0, sizeof(cqe));
        if (SUCCEEDED(hr_cr) && ring) {
            if (g_api.IsIoRingOpSupported) sup1 = g_api.IsIoRingOpSupported(ring, 1);
            if (g_api.GetIoRingInfo) {
                P8_IORING_INFO info; memset(&info, 0, sizeof(info));
                hr_inf = g_api.GetIoRingInfo(ring, &info);
            }
            HANDLE hf = CreateFileW(iofile, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                P8_IORING_HANDLE_REF href; memset(&href, 0, sizeof(href));
                href.Kind = 0; href.Handle.Handle = hf;
                P8_IORING_BUFFER_REF bref; memset(&bref, 0, sizeof(bref));
                bref.Kind = 0; bref.Buffer.Address = ibuf;
                hr_rd = g_api.BuildIoRingReadFile(ring, href, bref, 64, 0, 0x42, 0);
                UINT32 sub = 0;
                hr_sub = g_api.SubmitIoRing(ring, 1, 2000, &sub);
                hr_pop = g_api.PopIoRingCompletion(ring, &cqe);
                CloseHandle(hf);
            }
            g_api.CloseIoRing(ring);
        }
        sf_log_step(cfg, pool, 0, step++, "ioring_sweep", (int64_t)(uint32_t)hr_cr, 0,
                    "cap=%lx,bv=%lx,bf=%lx,sup=%d,inf=%lx,rd=%lx,sb=%lx,pp=%lx,rc=%lx,len=%llu,h=%016llx",
                    (unsigned long)(uint32_t)hr_cap, (unsigned long)(uint32_t)hr_badv,
                    (unsigned long)(uint32_t)hr_badf, (int)sup1, (unsigned long)(uint32_t)hr_inf,
                    (unsigned long)(uint32_t)hr_rd, (unsigned long)(uint32_t)hr_sub,
                    (unsigned long)(uint32_t)hr_pop, (unsigned long)(uint32_t)cqe.ResultCode,
                    (unsigned long long)cqe.Information, (unsigned long long)sf_hash_bytes(ibuf, 64));
    } else {
        sf_log_step(cfg, pool, 0, step++, "ioring_sweep", 0, 0, "skip=1");
    }

    /* 5. WNF pub/sub (temporary process-scoped state name) */
    if (g_api.NtCreateWnfStateName && g_api.NtUpdateWnfStateData &&
        g_api.NtQueryWnfStateData && g_api.NtQueryWnfStateNameInformation &&
        g_api.NtDeleteWnfStateData && g_api.NtDeleteWnfStateName) {
        BYTE sd_buf[64];
        ULONG sd_len = build_null_dacl_self_rel_sd(sd_buf, sizeof(sd_buf));
        ULONG64 sname = 0;
        P8_NTSTATUS s_bad = g_api.NtCreateWnfStateName(&sname, 3, 3, FALSE, NULL, 128, NULL); /* NULL SD */
        P8_NTSTATUS s_cr  = sd_len ? g_api.NtCreateWnfStateName(&sname, 3 /* Temp */, 3 /* Process */, FALSE, NULL, 256, sd_buf) : -1;
        ULONG exists = 0;
        P8_NTSTATUS s_qi = (s_cr == 0) ? g_api.NtQueryWnfStateNameInformation(&sname, 0, NULL, &exists, sizeof(exists)) : -1;
        static const BYTE kPay[12] = "WNF_P8R1_OK";
        P8_NTSTATUS s_up = (s_cr == 0) ? g_api.NtUpdateWnfStateData(&sname, kPay, sizeof(kPay), NULL, NULL, 0, 0) : -1;
        ULONG stamp = 0, qsz = 64;
        BYTE qbuf[64]; memset(qbuf, 0, sizeof(qbuf));
        P8_NTSTATUS s_qr = (s_cr == 0) ? g_api.NtQueryWnfStateData(&sname, NULL, NULL, &stamp, qbuf, &qsz) : -1;
        P8_NTSTATUS s_dd = (s_cr == 0) ? g_api.NtDeleteWnfStateData(&sname, NULL) : -1;
        P8_NTSTATUS s_dn = (s_cr == 0) ? g_api.NtDeleteWnfStateName(&sname) : -1;
        sf_log_step(cfg, pool, 0, step++, "wnf_sweep", (int64_t)(uint32_t)s_cr, 0,
                    "bad=%08lx,ex=%08lx/%lu,up=%08lx,qr=%08lx/%lu,h=%016llx,dd=%08lx,dn=%08lx",
                    (unsigned long)(uint32_t)s_bad, (unsigned long)(uint32_t)s_qi, (unsigned long)exists,
                    (unsigned long)(uint32_t)s_up, (unsigned long)(uint32_t)s_qr, (unsigned long)qsz,
                    (unsigned long long)sf_hash_bytes(qbuf, qsz <= 64 ? qsz : 0),
                    (unsigned long)(uint32_t)s_dd, (unsigned long)(uint32_t)s_dn);
    } else {
        sf_log_step(cfg, pool, 0, step++, "wnf_sweep", 0, 0, "skip=1");
    }

    /* 6. ntdll_prof_enclave + instrcb + syscall safe non-crashing probes */
    if (g_api.NtQueryAuxiliaryCounterFrequency && g_api.NtCreateEnclave &&
        g_api.NtStartProfile && g_api.NtStopProfile) {
        ULONG64 freq = 0;
        P8_NTSTATUS s_af = g_api.NtQueryAuxiliaryCounterFrequency(&freq);
        PVOID ebase = NULL;
        ULONG eerr = 0;
        P8_NTSTATUS s_en = g_api.NtCreateEnclave(GetCurrentProcess(), &ebase, 0, 0, 0, 0x9999 /* invalid type */, NULL, 0, &eerr);
        HANDLE hpr = NULL;
        P8_NTSTATUS s_cp = g_api.NtCreateProfile ? g_api.NtCreateProfile(&hpr, (HANDLE)(uintptr_t)0x7FF0, NULL, 0, 0, NULL, 0, 0, 0) : -1;
        P8_NTSTATUS s_sp = g_api.NtStartProfile((HANDLE)(uintptr_t)0x7FF0);
        P8_NTSTATUS s_tp = g_api.NtStopProfile((HANDLE)(uintptr_t)0x7FF0);
        sf_log_step(cfg, pool, 0, step++, "prof_enclave_probe", (int64_t)(uint32_t)s_af, 0,
                    "en=%08lx,cp=%08lx,sp=%08lx,tp=%08lx",
                    (unsigned long)(uint32_t)s_en, (unsigned long)(uint32_t)s_cp,
                    (unsigned long)(uint32_t)s_sp, (unsigned long)(uint32_t)s_tp);
    } else {
        sf_log_step(cfg, pool, 0, step++, "prof_enclave_probe", 0, 0, "skip=1");
    }

    if (g_api.NtSetInformationProcess && g_api.NtQuerySystemTime && g_api.RtlCaptureContext) {
        /* Safe ProcessInstrumentationCallback (40) invalid-length probe — NEVER installs non-NULL callback */
        P8_INSTR_CB_INFO icb = { 0, 0, NULL };
        P8_NTSTATUS s_icb_bad = g_api.NtSetInformationProcess(GetCurrentProcess(), 40, &icb, 1 /* invalid len */);
        LARGE_INTEGER stime; stime.QuadPart = 0;
        P8_NTSTATUS s_tm = g_api.NtQuerySystemTime(&stime);
        CONTEXT ctx; memset(&ctx, 0, sizeof(ctx));
        p8_capture_context_safe(&ctx);
        P8_NTSTATUS s_js = g_api.NtCreateJobSet ? g_api.NtCreateJobSet(0, NULL, 0) : 0;
        int wpf = g_api.NtWow64IsProcessorFeaturePresent ? (int)g_api.NtWow64IsProcessorFeaturePresent(0xFFFFu) : -1;
        sf_log_step(cfg, pool, 0, step++, "instrcb_syscall", (int64_t)(uint32_t)s_icb_bad, 0,
                    "tm=%08lx,nz=%d,js=%08lx,wpf=%d", (unsigned long)(uint32_t)s_tm,
                    stime.QuadPart > 0 ? 1 : 0, (unsigned long)(uint32_t)s_js, wpf);
    } else {
        sf_log_step(cfg, pool, 0, step++, "instrcb_syscall", 0, 0, "skip=1");
    }

    sf_rm_tree(dir);
}

static void ktm_txf_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *pool = "ktm_txf";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0x3303ULL);

    WCHAR dir[MAX_PATH];
    if (!sf_make_temp_dir(dir, MAX_PATH, L"p8r1_ktm2")) return;

    /* Shared read file for IoRing & overlapped ops */
    WCHAR srcf[MAX_PATH];
    _snwprintf(srcf, MAX_PATH, L"%ls\\data.bin", dir);
    {
        HANDLE hf = CreateFileW(srcf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE b[256]; for (int i = 0; i < 256; i++) b[i] = (BYTE)(i ^ (seed & 0xFF));
            DWORD wr = 0; WriteFile(hf, b, sizeof(b), &wr, NULL); CloseHandle(hf);
        }
    }

    enum { NSLOTS = 4 };
    HANDLE txs[NSLOTS];
    for (int i = 0; i < NSLOTS; i++) txs[i] = INVALID_HANDLE_VALUE;
    ULONG64 wnfs[NSLOTS] = { 0, 0, 0, 0 };
    HANDLE ring = NULL;
    if (g_api.CreateIoRing) {
        P8_IORING_CREATE_FLAGS fl = { 0, 0 };
        g_api.CreateIoRing(300, fl, 16, 32, &ring);
    }
    BYTE sd_buf[64];
    ULONG sd_len = build_null_dacl_self_rel_sd(sd_buf, sizeof(sd_buf));

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&r) % 8u;
        int sl = (int)(sf_rng_u32(&r) % NSLOTS);

        if (op == 0) {
            sf_set_ctx(cfg, pool, seed, step, "tx_create");
            if (!g_api.CreateTransaction) { sf_log_step(cfg, pool, seed, step, "tx_create", 0, 0, "skip=1"); continue; }
            if (txs[sl] != INVALID_HANDLE_VALUE) { CloseHandle(txs[sl]); txs[sl] = INVALID_HANDLE_VALUE; }
            sf_gle_arm();
            txs[sl] = g_api.CreateTransaction(NULL, NULL, 0, 0, 0, 0, NULL);
            sf_log_step(cfg, pool, seed, step, "tx_create", txs[sl] != INVALID_HANDLE_VALUE ? 1 : 0, sf_gle_read(), "sl=%d", sl);
        } else if (op == 1) {
            sf_set_ctx(cfg, pool, seed, step, "tx_file");
            if (!g_api.CreateFileTransactedW) { sf_log_step(cfg, pool, seed, step, "tx_file", 0, 0, "skip=1"); continue; }
            if (txs[sl] == INVALID_HANDLE_VALUE) { sf_log_step(cfg, pool, seed, step, "tx_file", 0, 0, "empty=1"); continue; }
            WCHAR fp[MAX_PATH];
            _snwprintf(fp, MAX_PATH, L"%ls\\tf_%d_%u.bin", dir, sl, (unsigned)step);
            sf_gle_arm();
            HANDLE hf = g_api.CreateFileTransactedW(fp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                                    FILE_ATTRIBUTE_NORMAL, NULL, txs[sl], NULL, NULL);
            DWORD gle = sf_gle_read();
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0; WriteFile(hf, "TXF", 3, &wr, NULL); CloseHandle(hf);
            }
            sf_log_step(cfg, pool, seed, step, "tx_file", hf != INVALID_HANDLE_VALUE ? 1 : 0, gle, "sl=%d", sl);
        } else if (op == 2) {
            sf_set_ctx(cfg, pool, seed, step, "tx_finish");
            int do_cm = sf_rng_pct(&r, 50);
            if (!g_api.CommitTransaction || !g_api.RollbackTransaction) {
                sf_log_step(cfg, pool, seed, step, "tx_finish", 0, 0, "skip=1"); continue;
            }
            if (txs[sl] == INVALID_HANDLE_VALUE) { sf_log_step(cfg, pool, seed, step, "tx_finish", 0, 0, "empty=1"); continue; }
            sf_gle_arm();
            BOOL ok = do_cm ? g_api.CommitTransaction(txs[sl]) : g_api.RollbackTransaction(txs[sl]);
            DWORD gle = sf_gle_read();
            sf_log_step(cfg, pool, seed, step, "tx_finish", ok ? 1 : 0, gle, "cm=%d", do_cm);
        } else if (op == 3) {
            sf_set_ctx(cfg, pool, seed, step, "tx_query");
            if (!g_api.GetTransactionInformation) { sf_log_step(cfg, pool, seed, step, "tx_query", 0, 0, "skip=1"); continue; }
            if (txs[sl] == INVALID_HANDLE_VALUE) { sf_log_step(cfg, pool, seed, step, "tx_query", 0, 0, "empty=1"); continue; }
            DWORD oc = 0;
            sf_gle_arm();
            BOOL ok = g_api.GetTransactionInformation(txs[sl], &oc, NULL, NULL, NULL, 0, NULL);
            sf_log_step(cfg, pool, seed, step, "tx_query", ok ? 1 : 0, sf_gle_read(), "oc=%lu", (unsigned long)oc);
        } else if (op == 4) {
            sf_set_ctx(cfg, pool, seed, step, "wnf_create");
            ULONG maxsz = 32u + (sf_rng_u32(&r) % 256u);
            if (!g_api.NtCreateWnfStateName || !g_api.NtDeleteWnfStateName || !sd_len) {
                sf_log_step(cfg, pool, seed, step, "wnf_create", 0, 0, "skip=1"); continue;
            }
            if (wnfs[sl]) { g_api.NtDeleteWnfStateName(&wnfs[sl]); wnfs[sl] = 0; }
            P8_NTSTATUS st = g_api.NtCreateWnfStateName(&wnfs[sl], 3, 3, FALSE, NULL, maxsz, sd_buf);
            sf_log_step(cfg, pool, seed, step, "wnf_create", (int64_t)(uint32_t)st, 0, "sl=%d", sl);
        } else if (op == 5) {
            sf_set_ctx(cfg, pool, seed, step, "wnf_upd_qry");
            BYTE pay[24];
            ULONG plen = 1u + (sf_rng_u32(&r) % 24u);
            for (ULONG i = 0; i < plen; i++) pay[i] = (BYTE)(sf_rng_u32(&r) & 0xFFu);
            if (!g_api.NtUpdateWnfStateData || !g_api.NtQueryWnfStateData) {
                sf_log_step(cfg, pool, seed, step, "wnf_upd_qry", 0, 0, "skip=1"); continue;
            }
            if (!wnfs[sl]) { sf_log_step(cfg, pool, seed, step, "wnf_upd_qry", 0, 0, "empty=1"); continue; }
            P8_NTSTATUS su = g_api.NtUpdateWnfStateData(&wnfs[sl], pay, plen, NULL, NULL, 0, 0);
            BYTE qb[64]; ULONG qsz = sizeof(qb), stamp = 0;
            P8_NTSTATUS sq = g_api.NtQueryWnfStateData(&wnfs[sl], NULL, NULL, &stamp, qb, &qsz);
            sf_log_step(cfg, pool, seed, step, "wnf_upd_qry", (int64_t)(uint32_t)su, 0,
                        "sq=%08lx,qsz=%lu,h=%016llx", (unsigned long)(uint32_t)sq, (unsigned long)qsz,
                        (unsigned long long)(sq == 0 ? sf_hash_bytes(qb, qsz <= 64 ? qsz : 0) : 0ULL));
        } else if (op == 6) {
            sf_set_ctx(cfg, pool, seed, step, "ioring_read");
            UINT32 off = (sf_rng_u32(&r) % 192u);
            UINT32 nrd = 1u + (sf_rng_u32(&r) % 64u);
            if (!ring || !g_api.BuildIoRingReadFile || !g_api.SubmitIoRing || !g_api.PopIoRingCompletion) {
                sf_log_step(cfg, pool, seed, step, "ioring_read", 0, 0, "skip=1"); continue;
            }
            HANDLE hf = CreateFileW(srcf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            BYTE rbuf[64]; memset(rbuf, 0, sizeof(rbuf));
            HRESULT hr_b = E_FAIL, hr_s = E_FAIL, hr_p = E_FAIL;
            P8_IORING_CQE cqe; memset(&cqe, 0, sizeof(cqe));
            if (hf != INVALID_HANDLE_VALUE) {
                P8_IORING_HANDLE_REF href; memset(&href, 0, sizeof(href));
                href.Kind = 0; href.Handle.Handle = hf;
                P8_IORING_BUFFER_REF bref; memset(&bref, 0, sizeof(bref));
                bref.Kind = 0; bref.Buffer.Address = rbuf;
                hr_b = g_api.BuildIoRingReadFile(ring, href, bref, nrd, off, (UINT_PTR)step, 0);
                UINT32 sub = 0;
                hr_s = g_api.SubmitIoRing(ring, 1, 2000, &sub);
                hr_p = g_api.PopIoRingCompletion(ring, &cqe);
                CloseHandle(hf);
            }
            sf_log_step(cfg, pool, seed, step, "ioring_read", (int64_t)(uint32_t)hr_b, 0,
                        "s=%lx,p=%lx,rc=%lx,inf=%llu,h=%016llx",
                        (unsigned long)(uint32_t)hr_s, (unsigned long)(uint32_t)hr_p,
                        (unsigned long)(uint32_t)cqe.ResultCode, (unsigned long long)cqe.Information,
                        (unsigned long long)sf_hash_bytes(rbuf, cqe.Information <= 64 ? (size_t)cqe.Information : 0));
        } else {
            sf_set_ctx(cfg, pool, seed, step, "ov_uring_read");
            DWORD ov_off = sf_rng_u32(&r) % 192u;
            HANDLE hf = CreateFileW(srcf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
            BYTE rbuf[64]; memset(rbuf, 0, sizeof(rbuf));
            DWORD got = 0;
            if (hf != INVALID_HANDLE_VALUE) {
                OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
                ov.Offset = ov_off;
                ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                if (!ReadFile(hf, rbuf, 32, &got, &ov) && GetLastError() == ERROR_IO_PENDING)
                    GetOverlappedResult(hf, &ov, &got, TRUE);
                if (ov.hEvent) CloseHandle(ov.hEvent);
                CloseHandle(hf);
            }
            sf_log_step(cfg, pool, seed, step, "ov_uring_read", (int64_t)got, 0,
                        "h=%016llx", (unsigned long long)sf_hash_bytes(rbuf, got <= 64 ? got : 0));
        }
    }

    for (int i = 0; i < NSLOTS; i++) {
        if (txs[i] != INVALID_HANDLE_VALUE) CloseHandle(txs[i]);
        if (wnfs[i] && g_api.NtDeleteWnfStateName) g_api.NtDeleteWnfStateName(&wnfs[i]);
    }
    if (ring && g_api.CloseIoRing) g_api.CloseIoRing(ring);
    sf_rm_tree(dir);
}

static void ktm_txf_stage3a(sf_config_t *cfg) {
    const char *pool = "ktm_txf";
    ULONG sd_seed_words[16];
    BYTE *sd_seed = (BYTE *)sd_seed_words;
    ULONG sd_len = build_null_dacl_self_rel_sd(sd_seed, sizeof(sd_seed_words));

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A03ULL);

        for (uint32_t m = 0; m < 4; m++) {
            uint32_t step = 8000u + m;
            /* Mutated self-relative SD passed to NtCreateWnfStateName (bounded inside sd_words) */
            {
                ULONG sd_words[32];
                uint8_t *sbuf = (uint8_t *)sd_words;
                memset(sd_words, 0, sizeof(sd_words));
                if (sd_len > 0) memcpy(sbuf, sd_seed, sd_len);
                sf_mutate_blob(&r, sbuf, sd_len > 0 ? sd_len : 20u, 64);
                sf_set_ctx(cfg, pool, seed, step, "mut_wnf_sd");
                if (g_api.NtCreateWnfStateName && g_api.NtDeleteWnfStateName && sd_len > 0) {
                    /* Keep SE_SELF_RELATIVE set and bound all sub-structures inside sd_words[32] (128B). */
                    USHORT ctrl = 0;
                    memcpy(&ctrl, sbuf + 2, 2);
                    ctrl |= 0x8000u; /* SE_SELF_RELATIVE */
                    memcpy(sbuf + 2, &ctrl, 2);
                    for (int fi = 1; fi <= 4; fi++) {
                        if (sd_words[fi] > 48u) sd_words[fi] = (sd_words[fi] & 31u) + 20u;
                        ULONG off = sd_words[fi];
                        if (off >= 20u) {
                            if (fi <= 2) {
                                /* SID at off: SubAuthorityCount <= 4 => max 24 bytes (off+24 <= 72 < 128). */
                                if (sbuf[off + 1] > 4u) sbuf[off + 1] &= 3u;
                            } else {
                                /* ACL at off: clamp AclSize into remaining sd_words buffer. */
                                USHORT asz = 0;
                                memcpy(&asz, sbuf + off + 2, 2);
                                USHORT max_asz = (USHORT)(sizeof(sd_words) - off);
                                if (asz > max_asz) { asz = max_asz; memcpy(sbuf + off + 2, &asz, 2); }
                            }
                        }
                    }
                    ULONG64 sn = 0;
                    volatile P8_NTSTATUS st = 0;
                    volatile DWORD exc = 0;
                    SF_TRY {
                        st = g_api.NtCreateWnfStateName(&sn, 3, 3, FALSE, NULL, 128, sbuf);
                    } SF_CATCH(exc) {
                        st = (P8_NTSTATUS)exc;
                    } SF_TRY_END;
                    if (st == 0 && sn) g_api.NtDeleteWnfStateName(&sn);
                    sf_log_step(cfg, pool, seed, step, "mut_wnf_sd", (int64_t)(uint32_t)st, 0,
                                "seh=%lx", (unsigned long)exc);
                } else {
                    sf_log_step(cfg, pool, seed, step, "mut_wnf_sd", 0, 0, "skip=1");
                }
            }

            /* Mutated WNF data payload + change-stamp check */
            {
                uint8_t pbuf[96];
                memset(pbuf, 0x41, sizeof(pbuf));
                size_t plen = sf_mutate_blob(&r, pbuf, 16, sizeof(pbuf));
                ULONG chk = sf_rng_u32(&r) & 1u;
                ULONG mst = sf_rng_u32(&r) % 3u;
                sf_set_ctx(cfg, pool, seed, step + 100u, "mut_wnf_data");
                if (g_api.NtCreateWnfStateName && g_api.NtUpdateWnfStateData && g_api.NtDeleteWnfStateName && sd_len > 0) {
                    ULONG64 sn = 0;
                    if (g_api.NtCreateWnfStateName(&sn, 3, 3, FALSE, NULL, 64, sd_seed) == 0 && sn) {
                        P8_NTSTATUS st = g_api.NtUpdateWnfStateData(&sn, pbuf, (ULONG)plen, NULL, NULL, mst, chk);
                        g_api.NtDeleteWnfStateName(&sn);
                        sf_log_step(cfg, pool, seed, step + 100u, "mut_wnf_data", (int64_t)(uint32_t)st, 0,
                                    "pl=%lu", (unsigned long)plen);
                    } else {
                        sf_log_step(cfg, pool, seed, step + 100u, "mut_wnf_data", -1, 0, "");
                    }
                } else {
                    sf_log_step(cfg, pool, seed, step + 100u, "mut_wnf_data", 0, 0, "skip=1");
                }
            }

            /* Mutated IoRing create flags/version */
            {
                uint8_t ibuf[16];
                memset(ibuf, 0, sizeof(ibuf));
                DWORD ver = 300;
                memcpy(ibuf, &ver, 4);
                sf_mutate_blob(&r, ibuf, 12, sizeof(ibuf));
                sf_set_ctx(cfg, pool, seed, step + 200u, "mut_ioring_cr");
                if (g_api.CreateIoRing && g_api.CloseIoRing) {
                    DWORD mv = 0; P8_IORING_CREATE_FLAGS mf = { 0, 0 };
                    memcpy(&mv, ibuf, 4);
                    memcpy(&mf, ibuf + 4, 8);
                    HANDLE hr_ring = NULL;
                    HRESULT hr = g_api.CreateIoRing(mv, mf, 8, 16, &hr_ring);
                    if (SUCCEEDED(hr) && hr_ring) g_api.CloseIoRing(hr_ring);
                    sf_log_step(cfg, pool, seed, step + 200u, "mut_ioring_cr", (int64_t)(uint32_t)hr, 0, "");
                } else {
                    sf_log_step(cfg, pool, seed, step + 200u, "mut_ioring_cr", 0, 0, "skip=1");
                }
            }
        }
    }
}

typedef struct KtmMtCtx {
    volatile LONG stop;
    ULONG64       wnf_name;
    WCHAR         src_file[MAX_PATH];
} KtmMtCtx;

static DWORD WINAPI ktm_mt_worker(LPVOID arg) {
    KtmMtCtx *c = (KtmMtCtx *)arg;
    BYTE buf[32];
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (g_api.CreateTransaction && g_api.RollbackTransaction) {
            HANDLE tx = g_api.CreateTransaction(NULL, NULL, 0, 0, 0, 0, NULL);
            if (tx != INVALID_HANDLE_VALUE) {
                g_api.RollbackTransaction(tx);
                CloseHandle(tx);
            }
        }
        if (c->wnf_name && g_api.NtUpdateWnfStateData && g_api.NtQueryWnfStateData) {
            DWORD v = 0x12345678u;
            g_api.NtUpdateWnfStateData(&c->wnf_name, &v, sizeof(v), NULL, NULL, 0, 0);
            ULONG st = 0, sz = sizeof(buf);
            g_api.NtQueryWnfStateData(&c->wnf_name, NULL, NULL, &st, buf, &sz);
        }
        if (g_api.CreateIoRing && g_api.BuildIoRingReadFile && g_api.SubmitIoRing &&
            g_api.PopIoRingCompletion && g_api.CloseIoRing) {
            P8_IORING_CREATE_FLAGS fl = { 0, 0 };
            HANDLE ring = NULL;
            if (SUCCEEDED(g_api.CreateIoRing(300, fl, 8, 16, &ring)) && ring) {
                HANDLE hf = CreateFileW(c->src_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    P8_IORING_HANDLE_REF href; memset(&href, 0, sizeof(href));
                    href.Kind = 0; href.Handle.Handle = hf;
                    P8_IORING_BUFFER_REF bref; memset(&bref, 0, sizeof(bref));
                    bref.Kind = 0; bref.Buffer.Address = buf;
                    g_api.BuildIoRingReadFile(ring, href, bref, 16, 0, 1, 0);
                    UINT32 sub = 0;
                    g_api.SubmitIoRing(ring, 1, 1000, &sub);
                    P8_IORING_CQE cqe;
                    g_api.PopIoRingCompletion(ring, &cqe);
                    CloseHandle(hf);
                }
                g_api.CloseIoRing(ring);
            }
        }
    }
    return 0;
}

static void ktm_txf_stage3b(sf_config_t *cfg) {
    KtmMtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    WCHAR dir[MAX_PATH];
    if (!sf_make_temp_dir(dir, MAX_PATH, L"p8r1_ktm3b")) {
        sf_log_step(cfg, "ktm_txf", 0, 9999, "mt_stress", 0, 0, "ok=1");
        return;
    }
    _snwprintf(ctx.src_file, MAX_PATH, L"%ls\\mt.bin", dir);
    {
        HANDLE hf = CreateFileW(ctx.src_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0; WriteFile(hf, "0123456789ABCDEF0123456789ABCDEF", 32, &wr, NULL); CloseHandle(hf);
        }
    }
    BYTE sd_buf[64];
    ULONG sd_len = build_null_dacl_self_rel_sd(sd_buf, sizeof(sd_buf));
    if (sd_len && g_api.NtCreateWnfStateName)
        g_api.NtCreateWnfStateName(&ctx.wnf_name, 3, 3, FALSE, NULL, 64, sd_buf);

    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, ktm_mt_worker, &ctx, 0, NULL);
    Sleep(100);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    if (ctx.wnf_name && g_api.NtDeleteWnfStateName) g_api.NtDeleteWnfStateName(&ctx.wnf_name);
    sf_rm_tree(dir);
    sf_log_step(cfg, "ktm_txf", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * Main Entry
 * ========================================================================= */

int main(int argc, char **argv) {
    sf_config_t cfg;
    int pr = sf_parse_args(&cfg, argc, argv);
    if (pr != 0) return pr > 0 ? 0 : 2;

    init_apis();
    HANDLE wd = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, "rtl_ds")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) rtl_ds_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                rtl_ds_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            rtl_ds_stage3a(&cfg);
            rtl_ds_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "nt_obj")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) nt_obj_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                nt_obj_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            nt_obj_stage3a(&cfg);
            nt_obj_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "ktm_txf")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) ktm_txf_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                ktm_txf_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            ktm_txf_stage3a(&cfg);
            ktm_txf_stage3b(&cfg);
        }
    }

    sf_watchdog_stop(wd);
    sf_veh_end();

    if (cfg.failures == 0) {
        if (!cfg.diff_log) {
            printf("TEST_P8R1_FUZZ_NTDLL_RTL_1440 OK (seeds=%llu steps=%llu)\n",
                   (unsigned long long)cfg.total_seeds, (unsigned long long)cfg.total_steps);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P8R1_FUZZ_NTDLL_RTL_1440 FAILED (failures=%u steps=%llu)\n",
            (unsigned)cfg.failures, (unsigned long long)cfg.total_steps);
    return 1;
}
