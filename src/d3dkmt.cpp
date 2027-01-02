/*
 * Display kernel-mode thunks (gdi32!D3DKMT*, forwarded by win32u!NtGdiDdDDI* in syscall.cpp):
 * adapter handle table and queries backed by src/display.cpp (/sys/class/drm), per-adapter
 * VidPn source ownership, window occlusion, queued present limits, statistics, video memory
 * info, vblank/scanline pacing, monitored-fence synchronization objects, keyed mutexes,
 * allocations/resources, and D3DKMTShareObjects NT-handle sharing.
 */
#include "user.h"
#include "util/nested_suspend.h"
#include "util/guest_copy.h"
#include "util/guest_array.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/sa_copy.h"
#include "util/clock_sync.h"
#include "util/display_guid.h"
#include "util/fd_io.h"
#include "util/fd_pass.h"
#include "util/filetime.h"
#include "nt_due.h"
#include "util/flock_ns.h"
#include "util/fnv1a.h"
#include "util/handle_rights.h"
#include "util/open_eintr.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/named_object.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
#include "util/readdir.h"
#include "xwindow.h"
#include "com.h"
#include "gdi.h"
#include "display.h"
#include "frame_trace.h"
#define TT_NOSP __attribute__((no_stack_protector))
#ifdef __x86_64__
extern "C" WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall6_ms(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
#endif
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#define KMT_STATUS_SUCCESS                   ((NTSTATUS)0x00000000)
#define KMT_STATUS_ABANDONED_WAIT_0          ((NTSTATUS)0x00000080)
#define KMT_STATUS_TIMEOUT                   ((NTSTATUS)0x00000102)
#define KMT_STATUS_UNSUCCESSFUL              ((NTSTATUS)0xC0000001)
#define KMT_STATUS_NOT_IMPLEMENTED           ((NTSTATUS)0xC0000002)
#define KMT_STATUS_ACCESS_VIOLATION          ((NTSTATUS)0xC0000005)
#define KMT_STATUS_INVALID_HANDLE            ((NTSTATUS)0xC0000008)
#define KMT_STATUS_INVALID_PARAMETER         ((NTSTATUS)0xC000000D)
#define KMT_STATUS_NO_MEMORY                 ((NTSTATUS)0xC0000017)
#define KMT_STATUS_ACCESS_DENIED             ((NTSTATUS)0xC0000022)
#define KMT_STATUS_BUFFER_TOO_SMALL          ((NTSTATUS)0xC0000023)
#define KMT_STATUS_OBJECT_TYPE_MISMATCH      ((NTSTATUS)0xC0000024)
#define KMT_STATUS_OBJECT_NAME_INVALID       ((NTSTATUS)0xC0000033)
#define KMT_STATUS_OBJECT_NAME_NOT_FOUND     ((NTSTATUS)0xC0000034)
#define KMT_STATUS_OBJECT_NAME_COLLISION     ((NTSTATUS)0xC0000035)
#define KMT_STATUS_OBJECT_PATH_NOT_FOUND     ((NTSTATUS)0xC000003A)
#define KMT_STATUS_OBJECT_PATH_SYNTAX_BAD    ((NTSTATUS)0xC000003B)
#define KMT_STATUS_NOT_SUPPORTED             ((NTSTATUS)0xC00000BB)
#define KMT_STATUS_NOT_FOUND                 ((NTSTATUS)0xC0000225)
#define KMT_STATUS_GRAPHICS_PRESENT_OCCLUDED ((NTSTATUS)0xC01E0006)
#define KMT_STATUS_GRAPHICS_VIDPN_IN_USE     ((NTSTATUS)0xC01E0342)

/* On Win11 (26100), D3DKMT kernel thunks map probe failures to STATUS_INVALID_PARAMETER. */
static inline bool kmt_probe_read(const void *p, size_t len, NTSTATUS *st)
{
    if (tt_probe_read_range(p, len, st)) return true;
    if (st && *st == KMT_STATUS_ACCESS_VIOLATION) *st = KMT_STATUS_INVALID_PARAMETER;
    return false;
}
static inline bool kmt_probe_write(void *p, size_t len, NTSTATUS *st)
{
    if (tt_probe_write_range(p, len, st)) return true;
    if (st && *st == KMT_STATUS_ACCESS_VIOLATION) *st = KMT_STATUS_INVALID_PARAMETER;
    return false;
}
template <typename M1, typename M2>
static inline bool kmt_try_hash_insert2(const M1 &m1, const M2 &m2) noexcept
{
    size_t b1 = 0, b2 = 0, tot = 0;
    return tt::hash_insert_probe_bytes(m1, &b1) &&
           tt::hash_insert_probe_bytes(m2, &b2) &&
           !__builtin_add_overflow(b1, b2, &tot) &&
           tt::try_alloc_probe(tot);
}

/* D3DKMTCreateDCFromMemory / D3DKMTDestroyDCFromMemory are GDI objects: gdi_dc.cpp */

extern NTSTATUS tt_nt_object_name(const void *oa, std::u16string &out, bool need_name);
extern uint64_t tt_proc_start(pid_t pid);
extern bool tt_proc_alive(pid_t pid, uint64_t start);
extern bool tt_pid_alive(pid_t pid);
extern const char *tt_rt_dir(void);
extern uint64_t tt_pidns_id(void);
extern bool tt_object_sd_export(tt_object *o, std::string *out);
extern void tt_object_sd_set_raw(tt_object *o, const BYTE *data, size_t len);
extern bool tt_sa_build_sd_for_type(int obj_type, int custom_kind, const void *sa, std::vector<BYTE> *out);
extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
extern tt_object *tt_hbroker_kmt_fetch(pid_t pid, uint64_t expected_start, uint32_t is_global, uint32_t handle,
                                       uint32_t want_kind, uint64_t prefix_hash, const char *canon_name);
static void kmt_reg_unpublish_global(UINT h);
static void kmt_reg_unpublish_name(const std::string &lc);
struct kmt_state;
static void kmt_multi_waiter_drain_retired(kmt_state *st);
#if TT_64
extern "C" {
WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall6_ms(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
}
#endif

/* ---- WDDM / D3DKMT ABI structures (pinned for x64 and i386) ---- */

struct KMT_LUID { DWORD LowPart; LONG HighPart; };
static_assert(sizeof(KMT_LUID) == 8);

struct KMT_ADAPTERINFO {
    UINT hAdapter;
    KMT_LUID AdapterLuid;
    ULONG NumOfSources;
    BOOL bPrecisePresentRegionsPreferred;
};
static_assert(sizeof(KMT_ADAPTERINFO) == 20);

static constexpr UINT KMT_MAX_ENUM_ADAPTERS = 16;
struct KMT_ENUMADAPTERS {
    ULONG NumAdapters;
    KMT_ADAPTERINFO Adapters[KMT_MAX_ENUM_ADAPTERS];
};
static_assert(sizeof(KMT_ENUMADAPTERS) == 4 + 16 * 20);

struct KMT_ENUMADAPTERS2 {
    ULONG NumAdapters;
    KMT_ADAPTERINFO *pAdapters;
};
static_assert(sizeof(KMT_ENUMADAPTERS2) == (TT_64 ? 16 : 8));
static_assert(offsetof(KMT_ENUMADAPTERS2, pAdapters) == (TT_64 ? 8 : 4));

struct KMT_OPENADAPTERFROMGDIDISPLAYNAME {
    WCHAR DeviceName[32];
    UINT hAdapter;
    KMT_LUID AdapterLuid;
    UINT VidPnSourceId;
};
static_assert(sizeof(KMT_OPENADAPTERFROMGDIDISPLAYNAME) == 80);

struct KMT_OPENADAPTERFROMHDC {
    HDC hDc;
    UINT hAdapter;
    KMT_LUID AdapterLuid;
    UINT VidPnSourceId;
};
static_assert(sizeof(KMT_OPENADAPTERFROMHDC) == (TT_64 ? 24 : 20));
static_assert(offsetof(KMT_OPENADAPTERFROMHDC, hAdapter) == (TT_64 ? 8 : 4));

struct KMT_OPENADAPTERFROMLUID {
    KMT_LUID AdapterLuid;
    UINT hAdapter;
};
static_assert(sizeof(KMT_OPENADAPTERFROMLUID) == 12);

struct KMT_OPENADAPTERFROMDEVICENAME {
    const WCHAR *pDeviceName;
    UINT hAdapter;
    KMT_LUID AdapterLuid;
};
static_assert(sizeof(KMT_OPENADAPTERFROMDEVICENAME) == (TT_64 ? 24 : 16));
static_assert(offsetof(KMT_OPENADAPTERFROMDEVICENAME, hAdapter) == (TT_64 ? 8 : 4));
static_assert(offsetof(KMT_OPENADAPTERFROMDEVICENAME, AdapterLuid) == (TT_64 ? 12 : 8));

struct KMT_CREATEDEVICE {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags;
    UINT hDevice;
    void *pCommandBuffer;
    UINT CommandBufferSize;
    void *pAllocationList;
    UINT AllocationListSize;
    void *pPatchLocationList;
    UINT PatchLocationListSize;
};
static_assert(sizeof(KMT_CREATEDEVICE) == (TT_64 ? 64 : 36));
static_assert(offsetof(KMT_CREATEDEVICE, Flags) == (TT_64 ? 8 : 4));
static_assert(offsetof(KMT_CREATEDEVICE, hDevice) == (TT_64 ? 12 : 8));

struct KMT_SETVIDPNSOURCEOWNER {
    UINT hDevice;
    const UINT *pType;
    const UINT *pVidPnSourceId;
    UINT VidPnSourceCount;
};
static_assert(sizeof(KMT_SETVIDPNSOURCEOWNER) == (TT_64 ? 32 : 16));

struct KMT_CHECKVIDPNEXCLUSIVEOWNERSHIP {
    UINT hAdapter;
    UINT VidPnSourceId;
};
static_assert(sizeof(KMT_CHECKVIDPNEXCLUSIVEOWNERSHIP) == 8);

struct KMT_CHECKOCCLUSION {
    HWND hWnd;
};
static_assert(sizeof(KMT_CHECKOCCLUSION) == (TT_64 ? 8 : 4));

struct KMT_SETQUEUEDLIMIT {
    UINT hDevice;
    UINT Type;
    union {
        UINT QueuedPresentLimit;
        struct {
            UINT VidPnSourceId;
            UINT QueuedPendingFlipLimit;
        };
    };
};
static_assert(sizeof(KMT_SETQUEUEDLIMIT) == 16);

struct KMT_QUERYADAPTERINFO {
    UINT hAdapter;
    UINT Type;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
};
static_assert(sizeof(KMT_QUERYADAPTERINFO) == (TT_64 ? 24 : 16));
static_assert(offsetof(KMT_QUERYADAPTERINFO, pPrivateDriverData) == 8);

struct KMT_UMDFILENAMEINFO {
    UINT Version;
    WCHAR UmdFileName[MAX_PATH];
};
static_assert(sizeof(KMT_UMDFILENAMEINFO) == 524);

struct KMT_OPENGLINFO {
    WCHAR UMOpenglICDFileName[MAX_PATH];
    UINT Version;
    UINT Flags;
};
static_assert(sizeof(KMT_OPENGLINFO) == 528);

struct KMT_SEGMENTSIZEINFO {
    ULONGLONG DedicatedVideoMemorySize;
    ULONGLONG DedicatedSystemMemorySize;
    ULONGLONG SharedSystemMemorySize;
};
static_assert(sizeof(KMT_SEGMENTSIZEINFO) == 24 && alignof(KMT_SEGMENTSIZEINFO) == 8);

struct KMT_ADAPTERADDRESS {
    UINT BusNumber;
    UINT DeviceNumber;
    UINT FunctionNumber;
};
static_assert(sizeof(KMT_ADAPTERADDRESS) == 12);

struct KMT_ADAPTERREGISTRYINFO {
    WCHAR AdapterString[MAX_PATH];
    WCHAR BiosString[MAX_PATH];
    WCHAR DacType[MAX_PATH];
    WCHAR ChipType[MAX_PATH];
};
static_assert(sizeof(KMT_ADAPTERREGISTRYINFO) == 2080);

struct KMT_WDDM_1_2_CAPS {
    UINT GraphicsPreemptionGranularity;
    UINT ComputePreemptionGranularity;
    UINT Value;
};
static_assert(sizeof(KMT_WDDM_1_2_CAPS) == 12);

struct KMT_QUERY_DEVICE_IDS {
    UINT PhysicalAdapterIndex;
    UINT VendorID;
    UINT DeviceID;
    UINT SubVendorID;
    UINT SubSystemID;
    UINT RevisionID;
    UINT BusType;
};
static_assert(sizeof(KMT_QUERY_DEVICE_IDS) == 28);

struct KMT_QUERYVIDEOMEMORYINFO {
    HANDLE hProcess;
    UINT hAdapter;
    UINT MemorySegmentGroup;
    ULONGLONG Budget;
    ULONGLONG CurrentUsage;
    ULONGLONG CurrentReservation;
    ULONGLONG AvailableForReservation;
    UINT PhysicalAdapterIndex;
};
static_assert(sizeof(KMT_QUERYVIDEOMEMORYINFO) == 56 && alignof(KMT_QUERYVIDEOMEMORYINFO) == 8);
static_assert(offsetof(KMT_QUERYVIDEOMEMORYINFO, Budget) == 16);

struct KMT_QS_MEMORY {
    ULONGLONG TotalBytesEvicted;
    ULONG AllocsCommitted;
    ULONG AllocsResident;
};
static_assert(sizeof(KMT_QS_MEMORY) == 16 && alignof(KMT_QS_MEMORY) == 8);

struct KMT_QS_ADAPTER_INFO {
    ULONG NbSegments;
    ULONG NodeCount;
    ULONG VidPnSourceCount;
    ULONG VSyncEnabled;
    ULONG TdrDetectedCount;
    LONGLONG ZeroLengthDmaBuffers;
    ULONGLONG RestartedPeriod;
    BYTE Rest[776 - 40];
};
static_assert(sizeof(KMT_QS_ADAPTER_INFO) == 776 && offsetof(KMT_QS_ADAPTER_INFO, ZeroLengthDmaBuffers) == 24);

struct KMT_QS_SEGMENT_INFO {
    ULONGLONG CommitLimit;
    ULONGLONG BytesCommitted;
    ULONGLONG BytesResident;
    KMT_QS_MEMORY Memory;
    ULONG Aperture;
    ULONGLONG TotalBytesEvictedByPriority[5];
    ULONG64 SystemMemoryEndAddress;
    ULONG64 PowerFlags;
    ULONG64 Reserved[6];
};
static_assert(sizeof(KMT_QS_SEGMENT_INFO) == 152 && offsetof(KMT_QS_SEGMENT_INFO, Aperture) == 40);

struct KMT_QS_PROCESS_INFO {
    ULONG NodeCount;
    ULONG VidPnSourceCount;
    ULONGLONG BytesAllocated;
    ULONGLONG BytesReserved;
    ULONG SmallAllocationBlocks;
    ULONG LargeAllocationBlocks;
    ULONGLONG WriteCombinedBytesAllocated;
    ULONGLONG WriteCombinedBytesReserved;
    ULONGLONG CachedBytesAllocated;
    ULONGLONG CachedBytesReserved;
    ULONGLONG SectionBytesAllocated;
    ULONGLONG SectionBytesReserved;
    ULONG64 Reserved[8];
};
static_assert(sizeof(KMT_QS_PROCESS_INFO) == 144);

struct KMT_QS_PROCESS_ADAPTER_INFO {
    ULONG NbSegments;
    ULONG NodeCount;
    ULONG VidPnSourceCount;
    ULONG VirtualMemoryUsage;
    BYTE Rest[256 - 16];
};
static_assert(sizeof(KMT_QS_PROCESS_ADAPTER_INFO) == 256);

struct KMT_QS_PROCESS_SEGMENT_INFO {
    ULONGLONG BytesCommitted;
    ULONGLONG MaximumWorkingSet;
    ULONGLONG MinimumWorkingSet;
    ULONG NbReferencedAllocationEvictedInPeriod;
    BYTE Rest[216 - 28];
};
static_assert(sizeof(KMT_QS_PROCESS_SEGMENT_INFO) == 216);

union KMT_QS_RESULT {
    KMT_QS_ADAPTER_INFO AdapterInformation;
    KMT_QS_SEGMENT_INFO SegmentInformation;
    KMT_QS_PROCESS_INFO ProcessInformation;
    KMT_QS_PROCESS_ADAPTER_INFO ProcessAdapterInformation;
    KMT_QS_PROCESS_SEGMENT_INFO ProcessSegmentInformation;
    ULONG64 Raw[97];
};
static_assert(sizeof(KMT_QS_RESULT) == 776 && alignof(KMT_QS_RESULT) == 8);

struct KMT_QUERYSTATISTICS {
    UINT Type;
    KMT_LUID AdapterLuid;
    HANDLE hProcess;
    KMT_QS_RESULT QueryResult;
    union {
        struct { ULONG SegmentId; } QuerySegment;
        struct { ULONG SegmentId; } QueryProcessSegment;
        struct { ULONG NodeId; } QueryNode;
        struct { ULONG NodeId; } QueryProcessNode;
        struct { ULONG VidPnSourceId; } QueryVidPnSource;
        struct { ULONG VidPnSourceId; } QueryProcessVidPnSource;
    };
};
static_assert(offsetof(KMT_QUERYSTATISTICS, QueryResult) == (TT_64 ? 24 : 16));
static_assert(offsetof(KMT_QUERYSTATISTICS, QuerySegment) == (TT_64 ? 800 : 792));
static_assert(sizeof(KMT_QUERYSTATISTICS) == (TT_64 ? 808 : 800));

struct KMT_GETSCANLINE {
    UINT hAdapter;
    UINT VidPnSourceId;
    BOOLEAN InVerticalBlank;
    UINT ScanLine;
};
static_assert(sizeof(KMT_GETSCANLINE) == 16);

struct KMT_WAITVBLANK {
    UINT hAdapter;
    UINT hDevice;
    UINT VidPnSourceId;
};
static_assert(sizeof(KMT_WAITVBLANK) == 12);

struct KMT_WAITVBLANK2 {
    UINT hAdapter;
    UINT hDevice;
    UINT VidPnSourceId;
    UINT NumObjects;
    HANDLE ObjectHandleArray[8];
};
static_assert(sizeof(KMT_WAITVBLANK2) == (TT_64 ? 80 : 48));

/* ---- WDDM sync, keyed mutex, allocation & resource ABI structures ---- */

struct KMT_OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
};
static_assert(sizeof(KMT_OBJECT_ATTRIBUTES) == (TT_64 ? 48 : 24));
static_assert(offsetof(KMT_OBJECT_ATTRIBUTES, RootDirectory) == (TT_64 ? 8 : 4));
static_assert(offsetof(KMT_OBJECT_ATTRIBUTES, ObjectName) == (TT_64 ? 16 : 8));
static_assert(offsetof(KMT_OBJECT_ATTRIBUTES, Attributes) == (TT_64 ? 24 : 12));
static_assert(offsetof(KMT_OBJECT_ATTRIBUTES, SecurityDescriptor) == (TT_64 ? 32 : 16));

enum {
    KMT_SYNC_MUTEX = 1,
    KMT_SYNC_SEMAPHORE = 2,
    KMT_SYNC_FENCE = 3,
    KMT_SYNC_CPU_NOTIFICATION = 4,
    KMT_SYNC_MONITORED_FENCE = 5,
    KMT_SYNC_PERIODIC_MONITORED_FENCE = 6,
};
static constexpr UINT KMT_SYNC_FLAG_SHARED = 1u << 0;
static constexpr UINT KMT_SYNC_FLAG_NT_SECURITY = 1u << 1;
static constexpr UINT KMT_SYNC_FLAG_NO_SIGNAL = 1u << 4;
static constexpr UINT KMT_SYNC_FLAG_NO_WAIT = 1u << 5;
static constexpr UINT KMT_SYNC_FLAG_NO_GPU_ACCESS = 1u << 7;
static constexpr UINT KMT_SIGNAL_FLAG_ALLOW_REWIND = 1u << 2;
static constexpr UINT KMT_WAIT_FLAG_WAIT_ANY = 1u << 0;

struct KMT_SYNCHRONIZATIONOBJECTINFO {
    UINT Type;
    union {
        struct { BOOL InitialState; } SynchronizationMutex;
        struct { UINT MaxCount; UINT InitialCount; } Semaphore;
        struct { UINT Reserved[16]; } Reserved;
    };
};
static_assert(sizeof(KMT_SYNCHRONIZATIONOBJECTINFO) == 68);

struct KMT_CREATESYNCHRONIZATIONOBJECT {
    UINT hDevice;
    KMT_SYNCHRONIZATIONOBJECTINFO Info;
    UINT hSyncObject;
};
static_assert(sizeof(KMT_CREATESYNCHRONIZATIONOBJECT) == 76);

struct KMT_SYNCHRONIZATIONOBJECTINFO2 {
    UINT Type;
    UINT Flags;
    union {
        struct { BOOL InitialState; } SynchronizationMutex;
        struct { UINT MaxCount; UINT InitialCount; } Semaphore;
        struct { UINT64 FenceValue; } Fence;
        struct { HANDLE Event; } CPUNotification;
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        struct {
            UINT hAdapter;
            UINT VidPnTargetId;
            UINT64 Time;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } PeriodicMonitoredFence;
        struct { UINT64 Reserved[8]; } Reserved;
    };
    UINT SharedHandle;
};
static_assert(sizeof(KMT_SYNCHRONIZATIONOBJECTINFO2) == 80 && alignof(KMT_SYNCHRONIZATIONOBJECTINFO2) == 8);
static_assert(offsetof(KMT_SYNCHRONIZATIONOBJECTINFO2, MonitoredFence.InitialFenceValue) == 8);
static_assert(offsetof(KMT_SYNCHRONIZATIONOBJECTINFO2, MonitoredFence.FenceValueCPUVirtualAddress) == 16);
static_assert(offsetof(KMT_SYNCHRONIZATIONOBJECTINFO2, MonitoredFence.FenceValueGPUVirtualAddress) == 24);
static_assert(offsetof(KMT_SYNCHRONIZATIONOBJECTINFO2, MonitoredFence.EngineAffinity) == 32);
static_assert(offsetof(KMT_SYNCHRONIZATIONOBJECTINFO2, SharedHandle) == 72);

struct KMT_CREATESYNCHRONIZATIONOBJECT2 {
    UINT hDevice;
    KMT_SYNCHRONIZATIONOBJECTINFO2 Info;
    UINT hSyncObject;
};
static_assert(sizeof(KMT_CREATESYNCHRONIZATIONOBJECT2) == 96 && alignof(KMT_CREATESYNCHRONIZATIONOBJECT2) == 8);
static_assert(offsetof(KMT_CREATESYNCHRONIZATIONOBJECT2, Info) == 8);
static_assert(offsetof(KMT_CREATESYNCHRONIZATIONOBJECT2, hSyncObject) == 88);

struct KMT_DESTROYSYNCHRONIZATIONOBJECT {
    UINT hSyncObject;
};
static_assert(sizeof(KMT_DESTROYSYNCHRONIZATIONOBJECT) == 4);

struct KMT_OPENSYNCHRONIZATIONOBJECT {
    UINT hSharedHandle;
    UINT hSyncObject;
    UINT64 Reserved[8];
};
static_assert(sizeof(KMT_OPENSYNCHRONIZATIONOBJECT) == 72 && alignof(KMT_OPENSYNCHRONIZATIONOBJECT) == 8);

struct KMT_OPENSYNCOBJECTFROMNTHANDLE {
    HANDLE hNtHandle;
    UINT hSyncObject;
};
static_assert(sizeof(KMT_OPENSYNCOBJECTFROMNTHANDLE) == (TT_64 ? 16 : 8));
static_assert(offsetof(KMT_OPENSYNCOBJECTFROMNTHANDLE, hSyncObject) == (TT_64 ? 8 : 4));

struct KMT_OPENSYNCOBJECTFROMNTHANDLE2 {
    HANDLE hNtHandle;
    UINT hDevice;
    UINT Flags;
    UINT hSyncObject;
    union {
        struct {
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        UINT64 Reserved[8];
    };
};
static_assert(sizeof(KMT_OPENSYNCOBJECTFROMNTHANDLE2) == (TT_64 ? 88 : 80) && alignof(KMT_OPENSYNCOBJECTFROMNTHANDLE2) == 8);
static_assert(offsetof(KMT_OPENSYNCOBJECTFROMNTHANDLE2, MonitoredFence.FenceValueCPUVirtualAddress) == (TT_64 ? 24 : 16));
static_assert(offsetof(KMT_OPENSYNCOBJECTFROMNTHANDLE2, MonitoredFence.FenceValueGPUVirtualAddress) == (TT_64 ? 32 : 24));
static_assert(offsetof(KMT_OPENSYNCOBJECTFROMNTHANDLE2, MonitoredFence.EngineAffinity) == (TT_64 ? 40 : 32));

struct KMT_OPENNTHANDLEFROMNAME {
    DWORD dwDesiredAccess;
    void *pObjAttrib;
    HANDLE hNtHandle;
};
static_assert(sizeof(KMT_OPENNTHANDLEFROMNAME) == (TT_64 ? 24 : 12));
static_assert(offsetof(KMT_OPENNTHANDLEFROMNAME, pObjAttrib) == (TT_64 ? 8 : 4));
static_assert(offsetof(KMT_OPENNTHANDLEFROMNAME, hNtHandle) == (TT_64 ? 16 : 8));

struct KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
};
static_assert(sizeof(KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU) == (TT_64 ? 32 : 20));
static_assert(offsetof(KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU, ObjectHandleArray) == 8);
static_assert(offsetof(KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU, FenceValueArray) == (TT_64 ? 16 : 12));
static_assert(offsetof(KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU, Flags) == (TT_64 ? 24 : 16));

struct KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
};
static_assert(sizeof(KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU) == (TT_64 ? 40 : 24));
static_assert(offsetof(KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU, ObjectHandleArray) == 8);
static_assert(offsetof(KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU, FenceValueArray) == (TT_64 ? 16 : 12));
static_assert(offsetof(KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU, hAsyncEvent) == (TT_64 ? 24 : 16));
static_assert(offsetof(KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU, Flags) == (TT_64 ? 32 : 20));

struct KMT_CREATEKEYEDMUTEX {
    UINT64 InitialValue;
    UINT hSharedHandle;
    UINT hKeyedMutex;
};
static_assert(sizeof(KMT_CREATEKEYEDMUTEX) == 16 && alignof(KMT_CREATEKEYEDMUTEX) == 8);

struct KMT_CREATEKEYEDMUTEX2 {
    UINT64 InitialValue;
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT Flags;
};
static_assert(sizeof(KMT_CREATEKEYEDMUTEX2) == 32 && alignof(KMT_CREATEKEYEDMUTEX2) == 8);
static_assert(offsetof(KMT_CREATEKEYEDMUTEX2, pPrivateRuntimeData) == 16);
static_assert(offsetof(KMT_CREATEKEYEDMUTEX2, PrivateRuntimeDataSize) == (TT_64 ? 24 : 20));
static_assert(offsetof(KMT_CREATEKEYEDMUTEX2, Flags) == (TT_64 ? 28 : 24));

struct KMT_DESTROYKEYEDMUTEX {
    UINT hKeyedMutex;
};
static_assert(sizeof(KMT_DESTROYKEYEDMUTEX) == 4);

struct KMT_OPENKEYEDMUTEX {
    UINT hSharedHandle;
    UINT hKeyedMutex;
};
static_assert(sizeof(KMT_OPENKEYEDMUTEX) == 8);

struct KMT_OPENKEYEDMUTEX2 {
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
};
static_assert(sizeof(KMT_OPENKEYEDMUTEX2) == (TT_64 ? 24 : 16));
static_assert(offsetof(KMT_OPENKEYEDMUTEX2, pPrivateRuntimeData) == 8);
static_assert(offsetof(KMT_OPENKEYEDMUTEX2, PrivateRuntimeDataSize) == (TT_64 ? 16 : 12));

struct KMT_OPENKEYEDMUTEXFROMNTHANDLE {
    HANDLE hNtHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
};
static_assert(sizeof(KMT_OPENKEYEDMUTEXFROMNTHANDLE) == (TT_64 ? 32 : 16));
static_assert(offsetof(KMT_OPENKEYEDMUTEXFROMNTHANDLE, hKeyedMutex) == (TT_64 ? 8 : 4));
static_assert(offsetof(KMT_OPENKEYEDMUTEXFROMNTHANDLE, pPrivateRuntimeData) == (TT_64 ? 16 : 8));
static_assert(offsetof(KMT_OPENKEYEDMUTEXFROMNTHANDLE, PrivateRuntimeDataSize) == (TT_64 ? 24 : 12));

struct KMT_ACQUIREKEYEDMUTEX {
    UINT hKeyedMutex;
    UINT64 Key;
    const LONGLONG *pTimeout;
    UINT64 FenceValue;
};
static_assert(sizeof(KMT_ACQUIREKEYEDMUTEX) == 32 && alignof(KMT_ACQUIREKEYEDMUTEX) == 8);
static_assert(offsetof(KMT_ACQUIREKEYEDMUTEX, Key) == 8);
static_assert(offsetof(KMT_ACQUIREKEYEDMUTEX, pTimeout) == 16);
static_assert(offsetof(KMT_ACQUIREKEYEDMUTEX, FenceValue) == 24);

struct KMT_RELEASEKEYEDMUTEX {
    UINT hKeyedMutex;
    UINT64 Key;
    UINT64 FenceValue;
};
static_assert(sizeof(KMT_RELEASEKEYEDMUTEX) == 24 && alignof(KMT_RELEASEKEYEDMUTEX) == 8);
static_assert(offsetof(KMT_RELEASEKEYEDMUTEX, Key) == 8);
static_assert(offsetof(KMT_RELEASEKEYEDMUTEX, FenceValue) == 16);

struct KMT_ACQUIREKEYEDMUTEX2 {
    UINT hKeyedMutex;
    UINT64 Key;
    const LONGLONG *pTimeout;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
};
static_assert(sizeof(KMT_ACQUIREKEYEDMUTEX2) == (TT_64 ? 48 : 40) && alignof(KMT_ACQUIREKEYEDMUTEX2) == 8);
static_assert(offsetof(KMT_ACQUIREKEYEDMUTEX2, Key) == 8);
static_assert(offsetof(KMT_ACQUIREKEYEDMUTEX2, pTimeout) == 16);
static_assert(offsetof(KMT_ACQUIREKEYEDMUTEX2, FenceValue) == 24);
static_assert(offsetof(KMT_ACQUIREKEYEDMUTEX2, pPrivateRuntimeData) == 32);
static_assert(offsetof(KMT_ACQUIREKEYEDMUTEX2, PrivateRuntimeDataSize) == (TT_64 ? 40 : 36));

struct KMT_RELEASEKEYEDMUTEX2 {
    UINT hKeyedMutex;
    UINT64 Key;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
};
static_assert(sizeof(KMT_RELEASEKEYEDMUTEX2) == (TT_64 ? 40 : 32) && alignof(KMT_RELEASEKEYEDMUTEX2) == 8);
static_assert(offsetof(KMT_RELEASEKEYEDMUTEX2, Key) == 8);
static_assert(offsetof(KMT_RELEASEKEYEDMUTEX2, FenceValue) == 16);
static_assert(offsetof(KMT_RELEASEKEYEDMUTEX2, pPrivateRuntimeData) == 24);
static_assert(offsetof(KMT_RELEASEKEYEDMUTEX2, PrivateRuntimeDataSize) == (TT_64 ? 32 : 28));

static constexpr UINT KMT_ALLOC_FLAG_CREATE_RESOURCE = 1u << 0;
static constexpr UINT KMT_ALLOC_FLAG_CREATE_SHARED = 1u << 1;
static constexpr UINT KMT_ALLOC_FLAG_EXISTING_SYSMEM = 1u << 5;
static constexpr UINT KMT_ALLOC_FLAG_NT_SECURITY = 1u << 6;
static constexpr UINT KMT_ALLOC_FLAG_STANDARD_ALLOC = 1u << 16;

struct KMT_CREATESTANDARDALLOCATION {
    UINT Type;
    union {
        SIZE_T Size;
    } ExistingHeapData;
    UINT Flags;
};
static_assert(sizeof(KMT_CREATESTANDARDALLOCATION) == (TT_64 ? 24 : 12));
static_assert(offsetof(KMT_CREATESTANDARDALLOCATION, ExistingHeapData) == (TT_64 ? 8 : 4));
static_assert(offsetof(KMT_CREATESTANDARDALLOCATION, Flags) == (TT_64 ? 16 : 8));

struct KMT_ALLOCATIONINFO {
    UINT hAllocation;
    const void *pSystemMem;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
};
static_assert(sizeof(KMT_ALLOCATIONINFO) == (TT_64 ? 40 : 24));

struct KMT_ALLOCATIONINFO2 {
    UINT hAllocation;
    union {
        HANDLE hSection;
        const void *pSystemMem;
    };
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
    UINT64 GpuVirtualAddress;
    union {
        UINT Priority;
        ULONG_PTR Unused;
    };
    ULONG_PTR Reserved[5];
};
static_assert(sizeof(KMT_ALLOCATIONINFO2) == (TT_64 ? 96 : 56) && alignof(KMT_ALLOCATIONINFO2) == 8);
static_assert(offsetof(KMT_ALLOCATIONINFO2, GpuVirtualAddress) == (TT_64 ? 40 : 24));

struct KMT_CREATEALLOCATION {
    UINT hDevice;
    UINT hResource;
    UINT hGlobalShare;
    const void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    union {
        KMT_CREATESTANDARDALLOCATION *pStandardAllocation;
        const void *pPrivateDriverData;
    };
    UINT PrivateDriverDataSize;
    UINT NumAllocations;
    union {
        KMT_ALLOCATIONINFO *pAllocationInfo;
        KMT_ALLOCATIONINFO2 *pAllocationInfo2;
    };
    UINT Flags;
    HANDLE hPrivateRuntimeResourceHandle;
};
static_assert(sizeof(KMT_CREATEALLOCATION) == (TT_64 ? 72 : 44));
static_assert(offsetof(KMT_CREATEALLOCATION, pPrivateRuntimeData) == (TT_64 ? 16 : 12));
static_assert(offsetof(KMT_CREATEALLOCATION, pPrivateDriverData) == (TT_64 ? 32 : 20));
static_assert(offsetof(KMT_CREATEALLOCATION, pAllocationInfo) == (TT_64 ? 48 : 32));
static_assert(offsetof(KMT_CREATEALLOCATION, Flags) == (TT_64 ? 56 : 36));
static_assert(offsetof(KMT_CREATEALLOCATION, hPrivateRuntimeResourceHandle) == (TT_64 ? 64 : 40));

struct KMT_DESTROYALLOCATION {
    UINT hDevice;
    UINT hResource;
    const UINT *phAllocationList;
    UINT AllocationCount;
};
static_assert(sizeof(KMT_DESTROYALLOCATION) == (TT_64 ? 24 : 16));

struct KMT_DESTROYALLOCATION2 {
    UINT hDevice;
    UINT hResource;
    const UINT *phAllocationList;
    UINT AllocationCount;
    UINT Flags;
};
static_assert(sizeof(KMT_DESTROYALLOCATION2) == (TT_64 ? 24 : 20));
static_assert(offsetof(KMT_DESTROYALLOCATION2, Flags) == (TT_64 ? 20 : 16));

struct KMT_OPENALLOCATIONINFO {
    UINT hAllocation;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
};
static_assert(sizeof(KMT_OPENALLOCATIONINFO) == (TT_64 ? 24 : 12));

struct KMT_OPENALLOCATIONINFO2 {
    UINT hAllocation;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT64 GpuVirtualAddress;
    ULONG_PTR Reserved[6];
};
static_assert(sizeof(KMT_OPENALLOCATIONINFO2) == (TT_64 ? 80 : 48) && alignof(KMT_OPENALLOCATIONINFO2) == 8);
static_assert(offsetof(KMT_OPENALLOCATIONINFO2, GpuVirtualAddress) == (TT_64 ? 24 : 16));

struct KMT_OPENRESOURCE {
    UINT hDevice;
    UINT hGlobalShare;
    UINT NumAllocations;
    union {
        KMT_OPENALLOCATIONINFO *pOpenAllocationInfo;
        KMT_OPENALLOCATIONINFO2 *pOpenAllocationInfo2;
    };
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    void *pResourcePrivateDriverData;
    UINT ResourcePrivateDriverDataSize;
    void *pTotalPrivateDriverDataBuffer;
    UINT TotalPrivateDriverDataBufferSize;
    UINT hResource;
};
static_assert(sizeof(KMT_OPENRESOURCE) == (TT_64 ? 72 : 44));
static_assert(offsetof(KMT_OPENRESOURCE, hResource) == (TT_64 ? 68 : 40));

struct KMT_OPENRESOURCEFROMNTHANDLE {
    UINT hDevice;
    HANDLE hNtHandle;
    UINT NumAllocations;
    KMT_OPENALLOCATIONINFO2 *pOpenAllocationInfo2;
    UINT PrivateRuntimeDataSize;
    void *pPrivateRuntimeData;
    UINT ResourcePrivateDriverDataSize;
    void *pResourcePrivateDriverData;
    UINT TotalPrivateDriverDataBufferSize;
    void *pTotalPrivateDriverDataBuffer;
    UINT hResource;
    UINT hKeyedMutex;
    void *pKeyedMutexPrivateRuntimeData;
    UINT KeyedMutexPrivateRuntimeDataSize;
    UINT hSyncObject;
};
static_assert(sizeof(KMT_OPENRESOURCEFROMNTHANDLE) == (TT_64 ? 104 : 60));
static_assert(offsetof(KMT_OPENRESOURCEFROMNTHANDLE, hResource) == (TT_64 ? 80 : 40));
static_assert(offsetof(KMT_OPENRESOURCEFROMNTHANDLE, hKeyedMutex) == (TT_64 ? 84 : 44));
static_assert(offsetof(KMT_OPENRESOURCEFROMNTHANDLE, hSyncObject) == (TT_64 ? 100 : 56));

struct KMT_QUERYRESOURCEINFO {
    UINT hDevice;
    UINT hGlobalShare;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize;
    UINT ResourcePrivateDriverDataSize;
    UINT NumAllocations;
};
static_assert(sizeof(KMT_QUERYRESOURCEINFO) == (TT_64 ? 32 : 28));

struct KMT_QUERYRESOURCEINFOFROMNTHANDLE {
    UINT hDevice;
    HANDLE hNtHandle;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize;
    UINT ResourcePrivateDriverDataSize;
    UINT NumAllocations;
};
static_assert(sizeof(KMT_QUERYRESOURCEINFOFROMNTHANDLE) == (TT_64 ? 40 : 28));

struct KMT_ESCAPE {
    UINT hAdapter;
    UINT hDevice;
    UINT Type;
    UINT Flags;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT hContext;
};
static_assert(sizeof(KMT_ESCAPE) == (TT_64 ? 32 : 28));
static_assert(offsetof(KMT_ESCAPE, pPrivateDriverData) == 16);
static_assert(offsetof(KMT_ESCAPE, PrivateDriverDataSize) == (TT_64 ? 24 : 20));
static_assert(offsetof(KMT_ESCAPE, hContext) == (TT_64 ? 28 : 24));

/* ---- immortal process-lifetime KMT handle & ownership tables ---- */

enum { VIDPN_UNOWNED, VIDPN_SHARED, VIDPN_EXCLUSIVE, VIDPN_EXCLUSIVEGDI, VIDPN_EMULATED };
enum { KMT_SET_QUEUEDLIMIT_PRESENT = 1, KMT_GET_QUEUEDLIMIT_PRESENT = 2 };
static constexpr UINT KMT_DRIVERVERSION_WDDM_3_1 = 3100;
static constexpr UINT KMT_DEFAULT_QUEUED_PRESENT_LIMIT = 3;
static constexpr UINT KMT_MAX_QUEUED_PRESENT_LIMIT = 16;
static constexpr UINT KMT_HANDLE_BIT = 0x40000000u;
static constexpr int KMT_NT_KIND = TT_KMT_NT_KIND; /* "KMTS": D3DKMTShareObjects TT_OBJ_CUSTOM kind */

/* An NT-shared fence's value lives in a sealed memfd page that every process holding the object maps
 * (one layout on x64 and i386): FenceValueCPUVirtualAddress points into it, a signal stores the value and
 * bumps 'seq', and each process's watcher thread (kmt_fence_watch_main) sleeps on 'seq' and wakes its
 * local CPU waiters, so a signal in one process ends a wait in another. */
static constexpr uint32_t KMT_FS_MAGIC = 0x53464B54u; /* "TKFS" */
static constexpr size_t   KMT_FS_SIZE  = 4096u;
struct kmt_fence_shm {
    uint32_t magic;
    uint32_t seq;        /* futex word (shared): +2 per value change; bit 0 = waiter mark (WS-27) */
    uint32_t sleepers;   /* reserved/zero (formerly waiter count, replaced by bit 0 of seq) */
    uint32_t reserved;
    uint64_t fence_value;
};
static_assert(offsetof(kmt_fence_shm, seq) == 4 && offsetof(kmt_fence_shm, fence_value) == 16 && sizeof(kmt_fence_shm) == 24);
struct kmt_multi_waiter;
struct kmt_mw_link {
    kmt_multi_waiter *mw = nullptr;
    kmt_mw_link *prev = nullptr;
    kmt_mw_link *next = nullptr;
};
struct kmt_async_waiter;

struct kmt_fence_map {
    kmt_fence_shm *p = nullptr;
    int fd = -1;
    uint32_t wake_seq = 0;         /* per-shared-fence futex word: +2 per wake, bit 0 = waiter mark (WT-2b) */
    kmt_mw_link *multi_waiter_head = nullptr; /* intrusive DLL guarded by st->sync_lock */
    std::vector<kmt_async_waiter *> async_waiter_list; /* guarded by st->sync_lock */
    uint32_t watch_seen = 0;       /* owned by kmt_fence_watch_main */
    bool watch_inited = false;     /* owned by kmt_fence_watch_main */
    ~kmt_fence_map() { if (p) munmap(p, KMT_FS_SIZE); if (fd >= 0) close(fd); }
};
static void kmt_fence_watch_kick(void);
static inline uint32_t kmt_my_pid(void);
static inline uint64_t kmt_my_start(void);
static void kmt_gsync_unlink(const char *path, uint32_t pid, uint64_t start);

struct kmt_sync_obj {
    alignas(8) UINT64 fence_value = 0; /* process-local fences: FenceValueCPUVirtualAddress */
    std::shared_ptr<kmt_fence_map> shm; /* NT-shared fences: the value is shm->p->fence_value */
    uint32_t wake_seq = 0;             /* per-object futex word: +2 per wake, bit 0 = waiter mark (WT-2b) */
    uint32_t multi_waiters = 0;        /* atomic count of multi-object waiters referencing this sync */
    uint32_t async_waiters = 0;        /* atomic count of async event waiters referencing this sync */
    kmt_mw_link *multi_waiter_head = nullptr; /* intrusive DLL guarded by st->sync_lock */
    std::vector<kmt_async_waiter *> async_waiter_list; /* guarded by st->sync_lock */
    UINT type = 0;
    bool shared = false;
    bool nt_shared = false;
    UINT global_handle = 0;
    BOOL mutex_initial = FALSE;
    UINT sem_max = 0;
    UINT sem_initial = 0;
    int sem_fd = -1;
    bool sw_sem = false;
    std::string global_file;

    UINT64 *fence() { return shm ? &shm->p->fence_value : &fence_value; }
    uint32_t *wake_seq_ptr() { return shm ? &shm->wake_seq : &wake_seq; }
    ~kmt_sync_obj()
    {
        if (sem_fd >= 0) close(sem_fd);
        if (!global_file.empty()) kmt_gsync_unlink(global_file.c_str(), kmt_my_pid(), kmt_my_start());
        if (global_handle) kmt_reg_unpublish_global(global_handle);
        if (shm) {   /* our reference first: then the kicked watcher drops its own and the page goes */
            shm.reset();
            kmt_fence_watch_kick();
        }
    }
};

struct kmt_sync_local {
    UINT handle = 0;
    UINT device = 0;
    UINT flags = 0;
    std::shared_ptr<kmt_sync_obj> obj;
    std::shared_ptr<bool> alive;
};

struct kmt_async_waiter {
    std::vector<std::weak_ptr<kmt_sync_obj>> objs;
    std::vector<std::weak_ptr<kmt_sync_obj>> linked_objs;
    std::vector<std::weak_ptr<kmt_fence_map>> linked_shms;
    std::vector<uint64_t> targets;
    size_t all_idx = 0;
    bool wait_any = false;
    bool linked = false;
    bool signal_event = false;
    tt_object *event = nullptr; /* owned reference */
    kmt_async_waiter *next_done = nullptr;
};

static constexpr uint32_t KMT_KM_SHM_MAGIC    = 0x4D4B544Bu; /* "KTKM" */
static constexpr uint32_t KMT_KM_SHM_VERSION  = 1u;
static constexpr size_t   KMT_KM_SHM_SIZE     = 4096u;
static constexpr uint32_t KMT_KM_INLINE_MAX   = 3968u;
static constexpr uint32_t KMT_KM_LOCK_WAITERS = 0x80000000u;
static constexpr uint32_t KMT_KM_LOCK_LATE    = 0x40000000u;
static constexpr uint32_t KMT_KM_LOCK_TIDMASK = 0x3FFFFFFFu;

/* Architecture-independent (identical layout on x64 and i386) shared state page for kmt_mutex_obj,
 * backed by a sealed memfd so IDXGIKeyedMutex / D3DKMT / VK_KHR_win32_keyed_mutex synchronize live
 * across processes (including x64 <-> i386) and detect remote owner crashes as STATUS_ABANDONED_WAIT_0. */
struct kmt_mutex_shm {
    uint32_t magic;
    uint32_t version;
    uint32_t lock_futex;
    uint32_t wait_seq;

    uint32_t lock_pid;
    uint32_t lock_tid;
    uint64_t lock_start;

    uint64_t key;
    uint64_t fence_value;

    uint32_t held;
    uint32_t abandoned;
    uint32_t owner_pid;
    uint32_t owner_tid;
    uint64_t owner_start;
    uint32_t owner_local;
    uint32_t waiters;

    uint32_t priv_inline_valid;
    uint32_t priv_size;
    uint32_t releasing;       /* with held: a Vulkan submission of the owner releases it when the card has finished */
    uint32_t reserved0;
    uint64_t reserved[4];

    uint8_t  priv_inline[KMT_KM_INLINE_MAX];
};
static_assert(sizeof(kmt_mutex_shm) == KMT_KM_SHM_SIZE);
static_assert(offsetof(kmt_mutex_shm, lock_futex) == 0x08);
static_assert(offsetof(kmt_mutex_shm, wait_seq) == 0x0C);
static_assert(offsetof(kmt_mutex_shm, lock_start) == 0x18);
static_assert(offsetof(kmt_mutex_shm, key) == 0x20);
static_assert(offsetof(kmt_mutex_shm, fence_value) == 0x28);
static_assert(offsetof(kmt_mutex_shm, held) == 0x30);
static_assert(offsetof(kmt_mutex_shm, owner_start) == 0x40);
static_assert(offsetof(kmt_mutex_shm, priv_inline) == 0x80);

static __thread uint32_t g_kmt_tid = 0;
static void kmt_tid_forget(void) { g_kmt_tid = 0; }
__attribute__((constructor)) static void kmt_tid_init(void) { pthread_atfork(nullptr, nullptr, kmt_tid_forget); }

static inline uint32_t kmt_my_tid(void)
{
    uint32_t t = g_kmt_tid;
    if (__builtin_expect(!t, 0)) g_kmt_tid = t = (uint32_t)syscall(SYS_gettid);
    return t;
}

static inline uint32_t kmt_my_pid(void)
{
    return tt_self_pid();
}

static inline uint64_t kmt_my_start(void)
{
    return tt_proc_start((pid_t)tt_self_pid());
}

static inline bool kmt_owner_is_dead(uint32_t pid, uint64_t start)
{
    if (!pid) return true;
    if (start) return !tt_proc_alive((pid_t)pid, start);
    return !tt_pid_alive((pid_t)pid);
}

static inline long kmt_futex_wait_rel(uint32_t *word, uint32_t val, const struct timespec *rel)
{
#ifdef SYS_futex_time64
    long nr = (rel && sizeof(rel->tv_sec) > sizeof(long)) ? SYS_futex_time64 : SYS_futex;
#else
    long nr = SYS_futex;
#endif
    return syscall(nr, word, FUTEX_WAIT, val, rel, nullptr, 0);
}

static inline long kmt_futex_wait_abs_mono(uint32_t *word, uint32_t val, const struct timespec *abs_mono)
{
#ifdef SYS_futex_time64
    long nr = (abs_mono && sizeof(abs_mono->tv_sec) > sizeof(long)) ? SYS_futex_time64 : SYS_futex;
#else
    long nr = SYS_futex;
#endif
    return syscall(nr, word, FUTEX_WAIT_BITSET, val, abs_mono, nullptr, FUTEX_BITSET_MATCH_ANY);
}

static inline void kmt_futex_wake(uint32_t *word, int count)
{
    syscall(SYS_futex, word, FUTEX_WAKE, count, nullptr, nullptr, 0);
}

static inline void kmt_futex_wait_priv(uint32_t *word, uint32_t val)
{
    tt_nosuspend_enter();
    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, val, nullptr, nullptr, 0);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    tt_nosuspend_leave();
}

static inline long kmt_futex_wait_priv_abs_mono(uint32_t *word, uint32_t val, const struct timespec *abs_mono)
{
#ifdef SYS_futex_time64
    long nr = (abs_mono && sizeof(abs_mono->tv_sec) > sizeof(long)) ? SYS_futex_time64 : SYS_futex;
#else
    long nr = SYS_futex;
#endif
    tt_nosuspend_enter();
    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    long r = syscall(nr, word, abs_mono ? FUTEX_WAIT_BITSET_PRIVATE : FUTEX_WAIT_PRIVATE,
                     val, abs_mono, nullptr, abs_mono ? FUTEX_BITSET_MATCH_ANY : 0);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    tt_nosuspend_leave();
    return r;
}

static inline void kmt_wake_priv_seq(uint32_t *seq)
{
    uint32_t cur = __atomic_load_n(seq, __ATOMIC_SEQ_CST);
    for (;;) {
        uint32_t next = (cur + 2u) & ~1u;
        if (__atomic_compare_exchange_n(seq, &cur, next, true, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) break;
    }
    if (cur & 1u)
        syscall(SYS_futex, seq, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
}

static inline void kmt_sync_wake_single(kmt_sync_obj *o)
{
    kmt_wake_priv_seq(o->wake_seq_ptr());
}

static inline void kmt_fence_map_wake_single(kmt_fence_map *m)
{
    kmt_wake_priv_seq(&m->wake_seq);
}

static inline void kmt_shm_publish_owner(kmt_mutex_shm *shm, uint32_t tid, uint32_t pid, uint64_t start)
{
    __atomic_store_n(&shm->lock_tid, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&shm->lock_pid, pid, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->lock_start, start, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->lock_tid, tid, __ATOMIC_RELEASE);
}

static inline int64_t kmt_mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static __attribute__((noinline)) void kmt_shm_lock_slow(kmt_mutex_shm *shm, uint32_t tid, uint32_t pid, uint64_t start)
{
    uint32_t *w = &shm->lock_futex;
    for (int i = 0; i < 64; i++) {
        uint32_t cur = __atomic_load_n(w, __ATOMIC_RELAXED);
        if (cur & (KMT_KM_LOCK_WAITERS | KMT_KM_LOCK_LATE)) break;
        if (!cur &&
            __atomic_compare_exchange_n(w, &cur, tid, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            kmt_shm_publish_owner(shm, tid, pid, start);
            return;
        }
        __builtin_ia32_pause();
    }
    uint32_t suspect = 0;
    unsigned waits = 0;
    int64_t next_check_ns = 0, wait_start_ns = 0;
    bool slept = false;
    for (;;) {
        uint32_t v = __atomic_load_n(w, __ATOMIC_RELAXED);
        if (!(v & KMT_KM_LOCK_TIDMASK)) {
            if (slept || !(v & KMT_KM_LOCK_LATE)) {
                if (__atomic_compare_exchange_n(w, &v, tid | KMT_KM_LOCK_WAITERS, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    kmt_shm_publish_owner(shm, tid, pid, start);
                    return;
                }
                continue;
            }
        }
        int64_t now = kmt_mono_ns();
        if (!wait_start_ns) wait_start_ns = now;
        if (v & KMT_KM_LOCK_TIDMASK) {
            uint32_t want = KMT_KM_LOCK_WAITERS | (slept && now - wait_start_ns >= 1000000LL ? KMT_KM_LOCK_LATE : 0u);
            if ((v & want) != want) {
                if (!__atomic_compare_exchange_n(w, &v, v | want, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                    continue;
                v |= want;
            }
        }
        uint32_t key = (v & KMT_KM_LOCK_TIDMASK) ? (v & KMT_KM_LOCK_TIDMASK) : v;
        if (suspect != key) {
            suspect = key;
            waits = 0;
            next_check_ns = now + ((v & KMT_KM_LOCK_TIDMASK) ? 50000000LL : 100000LL);
        }
        if (now < next_check_ns) {
            struct timespec abs_ts = { (time_t)(next_check_ns / 1000000000LL), (long)(next_check_ns % 1000000000LL) };
            tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_promote_nested_suspend();
            long fr = kmt_futex_wait_abs_mono(w, v, &abs_ts);
            int ferr = errno;
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
            if (fr == 0) { slept = true; continue; }
            if (ferr != ETIMEDOUT && ferr != EINTR) continue;
            if (ferr == EINTR && kmt_mono_ns() < next_check_ns) continue;
        }
        if (__atomic_load_n(w, __ATOMIC_ACQUIRE) != v) continue;
        if (!(v & KMT_KM_LOCK_TIDMASK)) { slept = true; continue; }
        waits++;
        next_check_ns = kmt_mono_ns() + 50000000LL;
        if (waits < 2) continue;
        uint32_t ltid = v & KMT_KM_LOCK_TIDMASK;
        uint32_t seen_ltid = __atomic_load_n(&shm->lock_tid, __ATOMIC_ACQUIRE);
        bool dead = false;
        if (seen_ltid == ltid && ltid != 0) {
            uint32_t lp = __atomic_load_n(&shm->lock_pid, __ATOMIC_RELAXED);
            uint64_t ls = __atomic_load_n(&shm->lock_start, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&shm->lock_tid, __ATOMIC_ACQUIRE) != ltid ||
                __atomic_load_n(w, __ATOMIC_ACQUIRE) != v)
                continue;
            if (lp == pid) {
                if (syscall(SYS_tgkill, (pid_t)pid, (pid_t)ltid, 0) < 0 && errno == ESRCH)
                    dead = true;
            } else if (lp != 0) {
                dead = kmt_owner_is_dead(lp, ls);
            }
        } else if (waits >= 3 && ltid != 0) {
            dead = !tt_pid_alive((pid_t)ltid);
        }
        if (!dead) continue;
        if (__atomic_compare_exchange_n(w, &v, tid | KMT_KM_LOCK_WAITERS, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            kmt_shm_publish_owner(shm, tid, pid, start);
            return;
        }
    }
}

static inline void kmt_shm_lock(kmt_mutex_shm *shm)
{
    tt_nosuspend_enter();
    uint32_t tid = kmt_my_tid() & KMT_KM_LOCK_TIDMASK;
    uint32_t pid = kmt_my_pid();
    uint64_t start = kmt_my_start();
    uint32_t v = 0;
    if (__builtin_expect(__atomic_compare_exchange_n(&shm->lock_futex, &v, tid, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1)) {
        kmt_shm_publish_owner(shm, tid, pid, start);
        return;
    }
    kmt_shm_lock_slow(shm, tid, pid, start);
}

static inline void kmt_shm_unlock(kmt_mutex_shm *shm)
{
    uint32_t tid = kmt_my_tid() & KMT_KM_LOCK_TIDMASK;
    __atomic_store_n(&shm->lock_tid, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&shm->lock_pid, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->lock_start, 0ull, __ATOMIC_RELAXED);
    uint32_t v = tid;
    if (__builtin_expect(__atomic_compare_exchange_n(&shm->lock_futex, &v, 0u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED), 1)) {
        tt_nosuspend_leave();
        return;
    }
    while ((v & KMT_KM_LOCK_TIDMASK) == tid) {
        uint32_t next = (v & KMT_KM_LOCK_LATE) ? (KMT_KM_LOCK_WAITERS | KMT_KM_LOCK_LATE) : 0u;
        if (__atomic_compare_exchange_n(&shm->lock_futex, &v, next, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            kmt_futex_wake(&shm->lock_futex, 1);
            break;
        }
    }
    tt_nosuspend_leave();
}

static inline void kmt_shm_bump_seq_locked(kmt_mutex_shm *shm)
{
    __atomic_add_fetch(&shm->wait_seq, 1u, __ATOMIC_RELEASE);
}

static inline void kmt_shm_wake_all(kmt_mutex_shm *shm)
{
    kmt_futex_wake(&shm->wait_seq, INT_MAX);
}

struct KmtShmGuard {
    kmt_mutex_shm *shm;
    bool locked;
    explicit KmtShmGuard(kmt_mutex_shm *s) : shm(s), locked(true) { kmt_shm_lock(shm); }
    ~KmtShmGuard() { if (locked) kmt_shm_unlock(shm); }
    void unlock() { if (locked) { kmt_shm_unlock(shm); locked = false; } }
    void relock() { if (!locked) { kmt_shm_lock(shm); locked = true; } }
};

struct kmt_mutex_obj {
    int shm_fd = -1;
    kmt_mutex_shm *shm = nullptr;
    size_t shm_map_size = 0;
    bool nt_shared = false;
    UINT global_handle = 0;

    size_t priv_cap() const {
        size_t hdr = offsetof(kmt_mutex_shm, priv_inline);
        return shm_map_size > hdr ? shm_map_size - hdr : 0;
    }

    size_t priv_size_locked() const {
        if (!shm) return 0;
        size_t sz = (size_t)shm->priv_size;
        size_t cap = priv_cap();
        return sz <= cap ? sz : cap;
    }

    bool read_priv_locked(tt::TryBuf &out) const {
        out = tt::TryBuf();
        size_t sz = priv_size_locked();
        if (!sz) return true;
        return out.append(shm->priv_inline, sz);
    }

    bool write_priv_locked(const void *buf, size_t sz) {
        if (!shm) return false;
        size_t cur = priv_size_locked();
        if (sz != cur) return false;
        if (sz) memcpy(shm->priv_inline, buf, sz);
        return true;
    }

    ~kmt_mutex_obj() {
        if (shm) {
            uint32_t pid = kmt_my_pid();
            uint64_t start = kmt_my_start();
            bool wake = false;
            {
                KmtShmGuard g(shm);
                /* (releasing: whoever releases it has a reference of his own, this is another one of the same mutex) */
                if (shm->held && !shm->releasing && shm->owner_local == 0 && shm->owner_pid == pid && shm->owner_start == start) {
                    __atomic_store_n(&shm->held, 0u, __ATOMIC_RELEASE);
                    shm->owner_pid = 0;
                    shm->owner_tid = 0;
                    shm->owner_start = 0;
                    shm->abandoned = 1;
                    kmt_shm_bump_seq_locked(shm);
                    wake = shm->waiters != 0;
                    shm->waiters = 0;
                }
            }
            if (wake) kmt_shm_wake_all(shm);
            munmap(shm, shm_map_size);
            shm = nullptr;
        }
        if (shm_fd >= 0) {
            close(shm_fd);
            shm_fd = -1;
        }
        if (global_handle) kmt_reg_unpublish_global(global_handle);
    }
};

/* A zeroed shared memfd page sealed against grow/shrink (another process maps it: no SIGBUS), or nullptr. */
static void *kmt_page_create(const char *name, size_t size, int *fd_out)
{
    *fd_out = -1;
    int fd = memfd_create(name, MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) return nullptr;
    void *map = MAP_FAILED;
    if (tt_fd_fill(fd, size) && fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) == 0)
        map = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        close(fd);
        return nullptr;
    }
    memset(map, 0, size);
    *fd_out = fd;
    return map;
}

/* An imported page fd (another process's): sealed against grow/shrink, writable, exact size (or >= min_size page-aligned when mapped_out != nullptr).
 * nullptr (and the fd closed) otherwise. */
static void *kmt_page_attach(int fd, size_t size, size_t *mapped_out = nullptr)
{
    if (fd < 0) return nullptr;
    int seals = fcntl(fd, F_GET_SEALS);
    int bad_write_seals = F_SEAL_WRITE
#ifdef F_SEAL_FUTURE_WRITE
                        | F_SEAL_FUTURE_WRITE
#endif
                        ;
    struct stat st = {};
    void *map = MAP_FAILED;
    size_t map_sz = size;
    if (seals >= 0 && (seals & (F_SEAL_SHRINK | F_SEAL_GROW)) == (F_SEAL_SHRINK | F_SEAL_GROW) &&
        (seals & bad_write_seals) == 0 &&
        fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        bool sz_ok = false;
        if (mapped_out) {
            if (st.st_size >= (off_t)size && (uint64_t)st.st_size <= (uint64_t)SIZE_MAX &&
                ((uint64_t)st.st_size & 4095u) == 0) {
                map_sz = (size_t)st.st_size;
                sz_ok = true;
            }
        } else {
            sz_ok = st.st_size == (off_t)size;
        }
        if (sz_ok) map = mmap(nullptr, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    }
    if (map == MAP_FAILED) {
        close(fd);
        return nullptr;
    }
    if (mapped_out) *mapped_out = map_sz;
    return map;
}

static std::shared_ptr<kmt_mutex_obj> kmt_mutex_create_shm(uint64_t initial_key, bool nt_shared,
                                                           const void *guest_priv, size_t priv_size,
                                                           NTSTATUS *err_out = nullptr)
{
    if (priv_size > UINT32_MAX) {
        if (err_out) *err_out = KMT_STATUS_INVALID_PARAMETER;
        return nullptr;
    }
    size_t need = 0;
    if (__builtin_add_overflow((size_t)offsetof(kmt_mutex_shm, priv_inline), priv_size, &need)) {
        if (err_out) *err_out = KMT_STATUS_NO_MEMORY;
        return nullptr;
    }
    if (need < KMT_KM_SHM_SIZE) need = KMT_KM_SHM_SIZE;
    size_t map_size = (need + 4095u) & ~(size_t)4095u;
    if (map_size < need) {
        if (err_out) *err_out = KMT_STATUS_NO_MEMORY;
        return nullptr;
    }

    int fd = -1;
    void *map = kmt_page_create("kmt_km", map_size, &fd);
    if (!map) {
        if (err_out) *err_out = KMT_STATUS_NO_MEMORY;
        return nullptr;
    }
    auto *shm = (kmt_mutex_shm *)map;
    shm->key = initial_key;
    shm->priv_inline_valid = 1u;
    shm->priv_size = (uint32_t)priv_size;
    if (priv_size && guest_priv && !tt_peek_copy(shm->priv_inline, guest_priv, priv_size)) {
        munmap(map, map_size);
        close(fd);
        if (err_out) *err_out = KMT_STATUS_ACCESS_VIOLATION;
        return nullptr;
    }
    __atomic_store_n(&shm->version, KMT_KM_SHM_VERSION, __ATOMIC_RELEASE);
    __atomic_store_n(&shm->magic, KMT_KM_SHM_MAGIC, __ATOMIC_RELEASE);

    auto obj = tt::try_make_shared<kmt_mutex_obj>();
    if (!obj) {
        munmap(map, map_size);
        close(fd);
        if (err_out) *err_out = KMT_STATUS_NO_MEMORY;
        return nullptr;
    }
    obj->shm_fd = fd;
    obj->shm = shm;
    obj->shm_map_size = map_size;
    obj->nt_shared = nt_shared;
    return obj;
}

static std::shared_ptr<kmt_mutex_obj> kmt_mutex_attach_shm(int fd)
{
    size_t map_size = 0;
    void *map = kmt_page_attach(fd, KMT_KM_SHM_SIZE, &map_size);
    if (!map) return nullptr;
    auto *shm = (kmt_mutex_shm *)map;
    if (__atomic_load_n(&shm->magic, __ATOMIC_ACQUIRE) != KMT_KM_SHM_MAGIC ||
        __atomic_load_n(&shm->version, __ATOMIC_ACQUIRE) != KMT_KM_SHM_VERSION) {
        munmap(map, map_size);
        close(fd);
        return nullptr;
    }
    uint32_t piv = __atomic_load_n(&shm->priv_inline_valid, __ATOMIC_ACQUIRE);
    uint32_t psz = __atomic_load_n(&shm->priv_size, __ATOMIC_ACQUIRE);
    size_t max_priv = map_size - offsetof(kmt_mutex_shm, priv_inline);
    if (piv != 1u || (size_t)psz > max_priv) {
        munmap(map, map_size);
        close(fd);
        return nullptr;
    }
    auto obj = tt::try_make_shared<kmt_mutex_obj>();
    if (!obj) {
        munmap(map, map_size);
        close(fd);
        return nullptr;
    }
    obj->shm_fd = fd;
    obj->shm = shm;
    obj->shm_map_size = map_size;
    obj->nt_shared = true;
    return obj;
}

static std::shared_ptr<kmt_fence_map> kmt_fence_map_create(uint64_t initial)
{
    auto m = tt::try_make_shared<kmt_fence_map>();
    if (!m) return nullptr;
    m->p = (kmt_fence_shm *)kmt_page_create("kmt_fence", KMT_FS_SIZE, &m->fd);
    if (!m->p) return nullptr;
    m->p->fence_value = initial;
    __atomic_store_n(&m->p->magic, KMT_FS_MAGIC, __ATOMIC_RELEASE);
    return m;
}

static std::shared_ptr<kmt_fence_map> kmt_fence_map_attach(int fd)
{
    void *p = kmt_page_attach(fd, KMT_FS_SIZE);
    if (!p) return nullptr;
    auto m = tt::try_make_shared<kmt_fence_map>();
    if (!m) {
        munmap(p, KMT_FS_SIZE);
        close(fd);
        return nullptr;
    }
    m->p = (kmt_fence_shm *)p;
    m->fd = fd;
    if (__atomic_load_n(&m->p->magic, __ATOMIC_ACQUIRE) != KMT_FS_MAGIC) return nullptr;
    return m;
}

struct kmt_mutex_local {
    UINT handle = 0;
    std::shared_ptr<kmt_mutex_obj> obj;
    std::shared_ptr<bool> alive;
};

static __attribute__((noinline)) bool kmt_peek_copy_guest(void *dst, const void *src, size_t n)
{
    return tt_peek_copy(dst, src, n);
}

struct kmt_blob {
    std::unique_ptr<BYTE[]> buf;
    size_t len = 0;
    kmt_blob() = default;
    kmt_blob(kmt_blob &&) noexcept = default;
    kmt_blob &operator=(kmt_blob &&) noexcept = default;
    kmt_blob(const kmt_blob &) = delete;
    kmt_blob &operator=(const kmt_blob &) = delete;
    UINT alloc_handle = 0;
    BYTE *data() { return buf.get(); }
    const BYTE *data() const { return buf.get(); }
    size_t size() const { return len; }
    bool empty() const { return len == 0; }
    bool alloc(size_t n) {
        if (!n) { buf.reset(); len = 0; return true; }
        std::unique_ptr<BYTE[]> p(new (std::nothrow) BYTE[n]);
        if (!p) return false;
        buf = std::move(p);
        len = n;
        return true;
    }
    bool copy_from(const kmt_blob &o) {
        if (!alloc(o.len)) return false;
        if (len) memcpy(buf.get(), o.buf.get(), len);
        return true;
    }
    bool copy_guest(const void *src, size_t n, NTSTATUS *st) {
        if (!n) { buf.reset(); len = 0; return true; }
        if (!kmt_probe_read(src, n, st)) return false;
        if (!alloc(n)) { if (st) *st = KMT_STATUS_NO_MEMORY; return false; }
        if (!kmt_peek_copy_guest(buf.get(), src, n)) {
            buf.reset(); len = 0;
            if (st) *st = KMT_STATUS_ACCESS_VIOLATION;
            return false;
        }
        return true;
    }
};

template <typename T>
struct kmt_vec {
    std::unique_ptr<T[]> ptr;
    size_t n = 0;
    kmt_vec() = default;
    kmt_vec(kmt_vec &&) noexcept = default;
    kmt_vec &operator=(kmt_vec &&) noexcept = default;
    kmt_vec(const kmt_vec &) = delete;
    kmt_vec &operator=(const kmt_vec &) = delete;
    T *data() { return ptr.get(); }
    const T *data() const { return ptr.get(); }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
    T *begin() { return ptr.get(); }
    T *end() { return ptr.get() + n; }
    const T *begin() const { return ptr.get(); }
    const T *end() const { return ptr.get() + n; }
    T &operator[](size_t i) { return ptr[i]; }
    const T &operator[](size_t i) const { return ptr[i]; }
    bool alloc(size_t cnt) {
        if (!cnt) { ptr.reset(); n = 0; return true; }
        size_t bytes = 0;
        if (!tt::checked_mul(cnt, sizeof(T), &bytes)) return false;
        std::unique_ptr<T[]> p(new (std::nothrow) T[cnt]());
        if (!p) return false;
        ptr = std::move(p);
        n = cnt;
        return true;
    }
    bool copy_triv_from(const kmt_vec &o) {
        if (!alloc(o.n)) return false;
        if (n) memcpy(ptr.get(), o.ptr.get(), n * sizeof(T));
        return true;
    }
    bool append_move(kmt_vec &src) {
        if (!src.n) return true;
        size_t tot = 0, bytes = 0;
        if (!tt::checked_add(n, src.n, &tot) || !tt::checked_mul(tot, sizeof(T), &bytes)) return false;
        std::unique_ptr<T[]> p(new (std::nothrow) T[tot]());
        if (!p) return false;
        for (size_t i = 0; i < n; i++) p[i] = std::move(ptr[i]);
        for (size_t i = 0; i < src.n; i++) p[n + i] = std::move(src.ptr[i]);
        ptr = std::move(p);
        n = tot;
        src.ptr.reset();
        src.n = 0;
        return true;
    }
    void erase_value(const T &val) {
        size_t dst = 0;
        for (size_t i = 0; i < n; i++)
            if (!(ptr[i] == val)) ptr[dst++] = std::move(ptr[i]);
        n = dst;
    }
    void erase_range(size_t pos, size_t cnt) {
        if (!cnt || pos >= n) return;
        if (cnt > n - pos) cnt = n - pos;
        for (size_t i = pos + cnt; i < n; i++) ptr[i - cnt] = std::move(ptr[i]);
        for (size_t i = n - cnt; i < n; i++) ptr[i] = T();
        n -= cnt;
    }
};

struct kmt_resource_obj {
    bool shared = false;
    bool nt_shared = false;
    bool escape_rt_data = false;
    UINT global_handle = 0;
    KMT_LUID adapter_luid = {};
    int opaque_fd = -1;
    std::shared_ptr<kmt_mutex_obj> keyed_mutex;
    kmt_blob private_runtime_data;
    kmt_blob resource_driver_data;
    kmt_vec<kmt_blob> alloc_driver_data;

    ~kmt_resource_obj() { if (opaque_fd >= 0) close(opaque_fd); if (global_handle) kmt_reg_unpublish_global(global_handle); }
};

struct kmt_fence_obj {
    bool nt_shared = false;
    UINT global_handle = 0;
    int fence_fd = -1;

    ~kmt_fence_obj() { if (fence_fd >= 0) close(fence_fd); if (global_handle) kmt_reg_unpublish_global(global_handle); }
};

struct kmt_resource_local {
    UINT handle = 0;
    UINT device = 0;
    std::shared_ptr<kmt_resource_obj> obj;
    kmt_vec<UINT> allocations;
};

struct kmt_alloc_local {
    UINT handle = 0;
    UINT device = 0;
    UINT resource = 0; /* local hResource if owned by one */
};

struct kmt_nt_bundle {
    std::shared_ptr<kmt_resource_obj> resource;
    std::shared_ptr<kmt_mutex_obj> mutex;
    std::shared_ptr<kmt_sync_obj> sync;
    std::shared_ptr<kmt_fence_obj> fence;
    std::string ci_key;
};

static void kmt_nt_bundle_destroy(void *p);

struct kmt_adapter_entry {
    UINT handle;
    UINT adapter_idx;
    bool has_integrated_peer;
    tt_display_adapter ad;
    bool hwmon_probed;
    char hwmon_temp[384];
    char hwmon_fan[384];
};
struct kmt_device {
    UINT handle;
    UINT adapter_idx;
    KMT_LUID adapter_luid;
    UINT num_sources;
    UINT queued_present_limit;
    std::shared_ptr<bool> alive;
};
struct vidpn_owner {
    UINT device;
    UINT adapter_idx;
    UINT source;
    UINT type;
};

/* 0-spill inline reader / cold futex writer RW lock for hot D3DKMT fast paths (H11G-7, H32-CONT-02).
 * Cacheline-padded to eliminate false sharing with st->lock and fast_adapters; bitset futex wakes avoid
 * rdunlock waking sleeping readers and gate wrunlock wakes on active waiter bits.
 * Lock order: st->lock (wr) -> st->fast_lock (wr). Hot readers take ONLY st->fast_lock (rd). */
struct alignas(64) KmtFastRwLock {
    static constexpr uint32_t BIT_WR_ACTIVE = 0x80000000u;
    static constexpr uint32_t BIT_WR_WAIT   = 0x40000000u;
    static constexpr uint32_t BIT_RD_WAIT   = 0x20000000u;
    static constexpr uint32_t RD_MASK       = 0x1FFFFFFFu;
    static constexpr uint32_t BITSET_WR     = 1u;
    static constexpr uint32_t BITSET_RD     = 2u;

    uint32_t w = 0;
    uint32_t wr_waiters = 0; /* writers currently in wrlock() slow path */
    static void promote_nested_suspend()
    {
        tt_promote_nested_suspend();
    }
    WINAPI __attribute__((noinline, cold)) void rdlock_slow()
    {
        for (;;) {
            uint32_t cur = __atomic_load_n(&w, __ATOMIC_RELAXED);
            if ((cur & (BIT_WR_ACTIVE | BIT_WR_WAIT)) == 0 && (cur & RD_MASK) < RD_MASK) {
                if (__atomic_compare_exchange_n(&w, &cur, cur + 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
                continue;
            }
            uint32_t want = cur | BIT_RD_WAIT;
            if (want != cur && !__atomic_compare_exchange_n(&w, &cur, want, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                continue;
            tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
                tt_ns_blocked--; __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_nosuspend_leave(); tt_nosuspend_enter();
                continue;
            }
            promote_nested_suspend();
            syscall(SYS_futex, &w, FUTEX_WAIT_BITSET_PRIVATE, want, nullptr, nullptr, BITSET_RD);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        }
    }
#ifdef __x86_64__
    static WINAPI __attribute__((noinline, cold)) void wake_writer_slow(uint32_t *addr)
    {
        tt_wake_syscall(SYS_futex, addr, FUTEX_WAKE_BITSET_PRIVATE, 1, nullptr, nullptr, BITSET_WR);
    }
#endif
    WINAPI TT_NOSP __attribute__((noinline, cold)) void wake_writer()
    {
#ifdef __x86_64__
        if (__builtin_expect(tt_wake_syscall == syscall, 1)) {
            tt_host_syscall6_ms(SYS_futex, (long)(uintptr_t)&w, FUTEX_WAKE_BITSET_PRIVATE, 1, 0, 0, (long)BITSET_WR);
            return;
        }
        wake_writer_slow(&w);
#else
        tt_wake_syscall(SYS_futex, &w, FUTEX_WAKE_BITSET_PRIVATE, 1, nullptr, nullptr, BITSET_WR);
#endif
    }
    __attribute__((always_inline)) void rdlock()
    {
        tt_nosuspend_enter();
        uint32_t cur = __atomic_load_n(&w, __ATOMIC_RELAXED);
        if (__builtin_expect((cur & (BIT_WR_ACTIVE | BIT_WR_WAIT)) == 0 && (cur & RD_MASK) < RD_MASK &&
                             __atomic_compare_exchange_n(&w, &cur, cur + 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1))
            return;
        rdlock_slow();
    }
    __attribute__((always_inline)) void rdunlock()
    {
        uint32_t prev = __atomic_fetch_sub(&w, 1u, __ATOMIC_RELEASE);
        if (__builtin_expect((prev & RD_MASK) == 1u && (prev & BIT_WR_WAIT) != 0, 0))
            wake_writer();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(--tt_nosuspend == 0, 1)) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0))
                tt_unwind_leave_ms();
        }
    }
    void wrlock()
    {
        tt_nosuspend_enter();
        uint32_t cur = __atomic_load_n(&w, __ATOMIC_RELAXED);
        if (__builtin_expect((cur & (BIT_WR_ACTIVE | RD_MASK)) == 0 &&
                             __atomic_compare_exchange_n(&w, &cur, BIT_WR_ACTIVE | (cur & BIT_RD_WAIT), false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1))
            return;
        __atomic_fetch_add(&wr_waiters, 1u, __ATOMIC_SEQ_CST);
        for (;;) {
            cur = __atomic_load_n(&w, __ATOMIC_SEQ_CST);
            if ((cur & (BIT_WR_ACTIVE | RD_MASK)) == 0) {
                uint32_t next = BIT_WR_ACTIVE | (cur & BIT_RD_WAIT);
                if (__atomic_compare_exchange_n(&w, &cur, next, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    __atomic_fetch_sub(&wr_waiters, 1u, __ATOMIC_RELAXED);
                    return;
                }
                continue;
            }
            uint32_t want = cur | BIT_WR_WAIT;
            if (want != cur && !__atomic_compare_exchange_n(&w, &cur, want, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) continue;
            /* Nested tt_nosuspend_enter: wrlock() is called under st->lock (tt_nosuspend >= 1). */
            tt_nosuspend_enter();
            tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            promote_nested_suspend();
            syscall(SYS_futex, &w, FUTEX_WAIT_BITSET_PRIVATE, want, nullptr, nullptr, BITSET_WR);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
            tt_nosuspend_leave();
        }
    }
    void wrunlock()
    {
        uint32_t prev = __atomic_exchange_n(&w, 0u, __ATOMIC_SEQ_CST);
        bool wake_wr = (prev & BIT_WR_WAIT) != 0 || __atomic_load_n(&wr_waiters, __ATOMIC_SEQ_CST) != 0;
        bool wake_rd = (prev & BIT_RD_WAIT) != 0;
        if (__builtin_expect(wake_wr || wake_rd, 0)) {
            if (wake_wr)
                syscall(SYS_futex, &w, FUTEX_WAKE_BITSET_PRIVATE, 1, nullptr, nullptr, BITSET_WR);
            if (wake_rd)
                syscall(SYS_futex, &w, FUTEX_WAKE_BITSET_PRIVATE, INT_MAX, nullptr, nullptr, BITSET_RD);
        }
        tt_nosuspend_leave();
    }
};
struct KmtFastRdGuard {
    KmtFastRwLock &l;
    __attribute__((always_inline)) explicit KmtFastRdGuard(KmtFastRwLock &m) : l(m) { l.rdlock(); }
    __attribute__((always_inline)) ~KmtFastRdGuard() { l.rdunlock(); }
    KmtFastRdGuard(const KmtFastRdGuard &) = delete;
    KmtFastRdGuard &operator=(const KmtFastRdGuard &) = delete;
};

struct kmt_fast_adapter {
    UINT handle;
    UINT adapter_idx;
    bool has_integrated_peer;
    bool pci;
    bool integrated;
    UINT ven, dev, sven, sdev, rev;
    UINT pci_bus, pci_dev, pci_func, num_sources;
    DWORD luid_lo;
    LONG luid_hi;
    ULONGLONG vram_total, shared_mem;
    GUID guid;
};
struct kmt_fast_sync {
    UINT handle;
    UINT type;
    UINT flags;
    bool is_shm;
    UINT64 *fence;
    uint32_t *wake_seq;
    uint32_t *multi_waiters;
    uint32_t *async_waiters;
};

struct alignas(64) kmt_state {
    pthread_mutex_t name_reg_lock = PTHREAD_MUTEX_INITIALIZER; /* ordered outside lock; serializes named_ci_map + kmt_reg_* */
    pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    alignas(64) KmtFastRwLock fast_lock;
    static constexpr uint32_t FAST_ADAPTER_CAP = 16;
    static constexpr uint32_t FAST_DEV_CAP = 64;
    static constexpr uint32_t FAST_SYNC_INIT_CAP = 256;
    alignas(64) kmt_fast_adapter fast_adapters[FAST_ADAPTER_CAP] = {};
    char fast_adapter_sysfs[FAST_ADAPTER_CAP][256] = {};
    uint32_t fast_adapter_n = 0;
    bool fast_adapter_overflow = false;
    UINT fast_devices[FAST_DEV_CAP] = {};
    uint32_t fast_device_n = 0;
    bool fast_device_overflow = false;
    kmt_fast_sync fast_syncs_inline[FAST_SYNC_INIT_CAP] = {};
    kmt_fast_sync *fast_syncs = fast_syncs_inline;
    uint32_t fast_sync_cap = FAST_SYNC_INIT_CAP;
    uint32_t fast_sync_n = 0;
    bool fast_sync_overflow = false;
    alignas(64) uint32_t wait_entering = 0;      /* Dekker-ordered with fast-path Signal for async_waiters */
    alignas(64) UINT next_seq = 1;
    UINT next_global_seq = 1;
    std::unordered_map<std::string, std::pair<std::string, const kmt_nt_bundle *>> named_ci_map;
    std::vector<kmt_adapter_entry> adapters;
    std::unordered_map<UINT, kmt_device> devices;
    std::vector<vidpn_owner> vidpn_owners;
    std::unordered_map<UINT, kmt_sync_local> syncs;
    std::unordered_map<UINT, kmt_mutex_local> mutexes;
    std::unordered_map<UINT, kmt_resource_local> resources;
    std::unordered_map<UINT, kmt_alloc_local> allocations;
    std::unordered_map<UINT, std::weak_ptr<kmt_sync_obj>> global_syncs;
    std::unordered_map<UINT, std::weak_ptr<kmt_mutex_obj>> global_mutexes;
    std::unordered_map<UINT, std::weak_ptr<kmt_resource_obj>> global_resources;
    std::unordered_map<UINT, std::weak_ptr<kmt_fence_obj>> global_fences;
    /* Strong refs keeping Vulkan-exported KMT global handles alive until vkFreeMemory/vkDestroy* */
    std::unordered_map<UINT, std::shared_ptr<kmt_resource_obj>> vk_kmt_resources;
    std::unordered_map<UINT, std::shared_ptr<kmt_sync_obj>> vk_kmt_syncs;
    std::unordered_map<UINT, std::shared_ptr<kmt_fence_obj>> vk_kmt_fences;

    /* Separate lock for monitored-fence waits (never nested with lock). */
    pthread_mutex_t sync_lock = PTHREAD_MUTEX_INITIALIZER;
    UINT sync_waiters = 0;
    uint32_t single_shm_waiters = 0; /* atomic count of single-object waiters on NT-shared fences */
    kmt_multi_waiter *multi_waiters_all = nullptr; /* intrusive DLL guarded by sync_lock; rare device-destroy / shm wakes */
    kmt_multi_waiter *retired_multi_waiters = nullptr; /* lock-free retired stack for at_end / tt_nosuspend drops */
    std::vector<kmt_async_waiter *> async_waiters;
    /* NT-shared fence pages this process maps (under sync_lock), watched by kmt_fence_watch_main */
    std::vector<std::weak_ptr<kmt_fence_map>> fence_maps;
    bool fence_watch_running = false;
    bool fence_watch_idle = false;   /* the watcher sleeps on fence_ctl only: a new waiter kicks it */
    uint32_t fence_ctl = 0;   /* futex word: bumped when fence_maps changes or a waiter needs the watcher */
    uint32_t fence_wake = 0;  /* futex word: bumped by overflow futex_waitv shards without rebuilding fence_maps */
    ~kmt_state() { if (fast_syncs != fast_syncs_inline) free(fast_syncs); }
};

static pthread_once_t kmt_once = PTHREAD_ONCE_INIT;
static kmt_state *g_kmt = nullptr;
static void init_kmt_state(void)
{
    kmt_state *s = new (std::nothrow) kmt_state();
    if (!s) return;
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint32_t seed = ((uint32_t)getpid() * 2654435761u) ^ (uint32_t)ts.tv_nsec ^ ((uint32_t)ts.tv_sec << 12) ^
                    (uint32_t)((uintptr_t)s >> 4);
    seed &= 0x00FFFFFFu;
    if (!seed) seed = 1u;
    s->next_global_seq = seed;
    __atomic_store_n(&g_kmt, s, __ATOMIC_RELEASE);
}
static kmt_state *kmt(void) { pthread_once(&kmt_once, init_kmt_state); return __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE); }
static WINAPI __attribute__((noinline, cold)) kmt_state *kmt_init_slow_ms(void) { return kmt(); }
static inline __attribute__((always_inline)) kmt_state *kmt_fast_ms(void)
{
    kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
    return __builtin_expect(st != nullptr, 1) ? st : kmt_init_slow_ms();
}

static GUID kmt_adapter_guid(const tt_display_adapter &a);

static void kmt_fast_adapters_rebuild_locked(kmt_state *st)
{
    st->fast_lock.wrlock();
    uint32_t n = 0;
    bool ov = st->adapters.size() > kmt_state::FAST_ADAPTER_CAP;
    for (const auto &e : st->adapters) {
        if (n >= kmt_state::FAST_ADAPTER_CAP) break;
        st->fast_adapters[n] = {
            e.handle, e.adapter_idx, e.has_integrated_peer, e.ad.pci, e.ad.integrated,
            e.ad.ven, e.ad.dev, e.ad.sven, e.ad.sdev, e.ad.rev,
            e.ad.pci_bus, e.ad.pci_dev, e.ad.pci_func, e.ad.num_sources,
            e.ad.luid_low, e.ad.luid_high,
            e.ad.vram_total, e.ad.shared_mem, kmt_adapter_guid(e.ad)
        };
        memcpy(st->fast_adapter_sysfs[n], e.ad.sysfs_dev, sizeof st->fast_adapter_sysfs[n]);
        n++;
    }
    st->fast_adapter_n = n;
    st->fast_adapter_overflow = ov;
    st->fast_lock.wrunlock();
}
static void kmt_fast_devices_rebuild_locked(kmt_state *st)
{
    st->fast_lock.wrlock();
    uint32_t n = 0;
    bool ov = st->devices.size() > kmt_state::FAST_DEV_CAP;
    for (const auto &kv : st->devices) {
        if (n >= kmt_state::FAST_DEV_CAP) break;
        st->fast_devices[n++] = kv.first;
    }
    st->fast_device_n = n;
    st->fast_device_overflow = ov;
    st->fast_lock.wrunlock();
}
static inline __attribute__((always_inline)) uint32_t kmt_sync_slot(UINT h, uint32_t mask)
{
    return (h * 2654435761u) & mask;
}
static inline kmt_fast_sync kmt_fast_sync_make(UINT h, UINT flags, const std::shared_ptr<kmt_sync_obj> &obj)
{
    return { h, obj->type, flags, obj->shm != nullptr, obj->fence(), obj->wake_seq_ptr(), &obj->multi_waiters, &obj->async_waiters };
}
static inline void kmt_fast_sync_put(kmt_fast_sync *tbl, uint32_t mask, const kmt_fast_sync &entry, uint32_t *n_io)
{
    uint32_t idx = kmt_sync_slot(entry.handle, mask);
    while (tbl[idx].handle != 0 && tbl[idx].handle != entry.handle) idx = (idx + 1u) & mask;
    if (tbl[idx].handle == 0) (*n_io)++;
    tbl[idx] = entry;
}
static void kmt_fast_sync_erase_slot(kmt_fast_sync *tbl, uint32_t mask, uint32_t hole)
{
    uint32_t cur = (hole + 1u) & mask;
    for (;;) {
        UINT ch = tbl[cur].handle;
        if (ch == 0) {
            tbl[hole].handle = 0;
            return;
        }
        uint32_t home = kmt_sync_slot(ch, mask);
        if (((hole - home) & mask) < ((cur - home) & mask)) {
            tbl[hole] = tbl[cur];
            hole = cur;
        }
        cur = (cur + 1u) & mask;
    }
}
static void kmt_fast_sync_erase_one(kmt_fast_sync *tbl, uint32_t mask, UINT h, uint32_t *n_io)
{
    uint32_t idx = kmt_sync_slot(h, mask);
    for (uint32_t probe = 0; probe <= mask; probe++) {
        UINT sh = tbl[idx].handle;
        if (sh == h) {
            kmt_fast_sync_erase_slot(tbl, mask, idx);
            if (*n_io) (*n_io)--;
            return;
        }
        if (sh == 0) return;
        idx = (idx + 1u) & mask;
    }
}
/* Full rebuild from st->syncs; only used to recover from OOM overflow or batch fallback. Caller holds st->lock (wrlock). */
static void kmt_fast_sync_rebuild_from_map_locked(kmt_state *st)
{
    size_t need = st->syncs.size();
    uint32_t cap = kmt_state::FAST_SYNC_INIT_CAP;
    while ((size_t)cap < need * 2u || (need > 0 && (size_t)(cap / 2u) < need)) {
        if (cap > (UINT32_MAX / 2u)) {
            st->fast_lock.wrlock();
            st->fast_sync_overflow = true;
            st->fast_lock.wrunlock();
            return;
        }
        cap *= 2u;
    }
    kmt_fast_sync *new_tbl = nullptr;
    if (cap > kmt_state::FAST_SYNC_INIT_CAP) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cap, sizeof(kmt_fast_sync), &bytes)) {
            st->fast_lock.wrlock();
            st->fast_sync_overflow = true;
            st->fast_lock.wrunlock();
            return;
        }
        new_tbl = (kmt_fast_sync *)calloc(cap, sizeof(kmt_fast_sync));
        if (!new_tbl) {
            st->fast_lock.wrlock();
            st->fast_sync_overflow = true;
            st->fast_lock.wrunlock();
            return;
        }
    }
    kmt_fast_sync *old_tbl = nullptr;
    uint32_t mask = cap - 1u;
    uint32_t n = 0;
    if (new_tbl) {
        for (const auto &kv : st->syncs) {
            if (!kv.second.obj) continue;
            kmt_fast_sync_put(new_tbl, mask, kmt_fast_sync_make(kv.first, kv.second.flags, kv.second.obj), &n);
        }
        st->fast_lock.wrlock();
        old_tbl = st->fast_syncs;
        st->fast_syncs = new_tbl;
        st->fast_sync_cap = cap;
        st->fast_sync_n = n;
        st->fast_sync_overflow = false;
        st->fast_lock.wrunlock();
        if (old_tbl != st->fast_syncs_inline) free(old_tbl);
    } else {
        st->fast_lock.wrlock();
        old_tbl = st->fast_syncs;
        memset(st->fast_syncs_inline, 0, sizeof st->fast_syncs_inline);
        for (const auto &kv : st->syncs) {
            if (!kv.second.obj) continue;
            kmt_fast_sync_put(st->fast_syncs_inline, mask, kmt_fast_sync_make(kv.first, kv.second.flags, kv.second.obj), &n);
        }
        st->fast_syncs = st->fast_syncs_inline;
        st->fast_sync_cap = kmt_state::FAST_SYNC_INIT_CAP;
        st->fast_sync_n = n;
        st->fast_sync_overflow = false;
        st->fast_lock.wrunlock();
        if (old_tbl != st->fast_syncs_inline) free(old_tbl);
    }
}
/* O(1) amortized incremental insert under st->lock (wrlock); grows dynamically with no 512 cliff. */
static void kmt_fast_sync_insert_locked(kmt_state *st, UINT h, UINT flags, const std::shared_ptr<kmt_sync_obj> &obj)
{
    if (!h || !obj) return;
    if (__builtin_expect(st->fast_sync_overflow, 0)) {
        kmt_fast_sync_rebuild_from_map_locked(st);
        return;
    }
    kmt_fast_sync entry = kmt_fast_sync_make(h, flags, obj);
    if (__builtin_expect((st->fast_sync_n + 1u) * 2u > st->fast_sync_cap, 0)) {
        uint32_t new_cap = st->fast_sync_cap <= (UINT32_MAX / 2u) ? (st->fast_sync_cap * 2u) : 0u;
        size_t bytes = 0;
        kmt_fast_sync *new_tbl = (new_cap && tt::checked_mul((size_t)new_cap, sizeof(kmt_fast_sync), &bytes))
            ? (kmt_fast_sync *)calloc(new_cap, sizeof(kmt_fast_sync)) : nullptr;
        if (!new_tbl) {
            st->fast_lock.wrlock();
            st->fast_sync_overflow = true;
            st->fast_lock.wrunlock();
            return;
        }
        uint32_t new_mask = new_cap - 1u;
        uint32_t new_n = 0;
        const kmt_fast_sync *cur_tbl = st->fast_syncs;
        uint32_t cur_cap = st->fast_sync_cap;
        for (uint32_t i = 0; i < cur_cap; i++) {
            if (cur_tbl[i].handle != 0) kmt_fast_sync_put(new_tbl, new_mask, cur_tbl[i], &new_n);
        }
        kmt_fast_sync_put(new_tbl, new_mask, entry, &new_n);
        st->fast_lock.wrlock();
        kmt_fast_sync *old_tbl = st->fast_syncs;
        st->fast_syncs = new_tbl;
        st->fast_sync_cap = new_cap;
        st->fast_sync_n = new_n;
        st->fast_lock.wrunlock();
        if (old_tbl != st->fast_syncs_inline) free(old_tbl);
        return;
    }
    st->fast_lock.wrlock();
    kmt_fast_sync_put(st->fast_syncs, st->fast_sync_cap - 1u, entry, &st->fast_sync_n);
    st->fast_lock.wrunlock();
}
/* O(1) backward-shift delete under st->lock (wrlock). */
static void kmt_fast_sync_erase_locked(kmt_state *st, UINT h)
{
    if (!h) return;
    if (__builtin_expect(st->fast_sync_overflow, 0)) {
        kmt_fast_sync_rebuild_from_map_locked(st);
        return;
    }
    st->fast_lock.wrlock();
    kmt_fast_sync_erase_one(st->fast_syncs, st->fast_sync_cap - 1u, h, &st->fast_sync_n);
    st->fast_lock.wrunlock();
}
static void kmt_fast_sync_erase_batch_locked(kmt_state *st, const std::vector<UINT> &hs)
{
    if (hs.empty()) return;
    if (__builtin_expect(st->fast_sync_overflow, 0)) {
        kmt_fast_sync_rebuild_from_map_locked(st);
        return;
    }
    st->fast_lock.wrlock();
    uint32_t mask = st->fast_sync_cap - 1u;
    for (UINT h : hs) kmt_fast_sync_erase_one(st->fast_syncs, mask, h, &st->fast_sync_n);
    st->fast_lock.wrunlock();
}
static inline __attribute__((always_inline)) bool kmt_fast_has_device(const kmt_state *st, UINT hdev)
{
    if (__builtin_expect(!hdev || st->fast_device_overflow, 0)) return false;
    for (uint32_t i = 0; i < st->fast_device_n; i++)
        if (st->fast_devices[i] == hdev) return true;
    return false;
}
static inline __attribute__((always_inline)) const kmt_fast_sync *kmt_fast_find_sync(const kmt_state *st, UINT h)
{
    if (__builtin_expect(!h || st->fast_sync_overflow, 0)) return nullptr;
    const kmt_fast_sync *tbl = st->fast_syncs;
    uint32_t mask = st->fast_sync_cap - 1u;
    uint32_t idx = kmt_sync_slot(h, mask);
    for (uint32_t probe = 0; probe <= mask; probe++) {
        const kmt_fast_sync &s = tbl[idx];
        if (s.handle == h) return &s;
        if (s.handle == 0) return nullptr;
        idx = (idx + 1u) & mask;
    }
    return nullptr;
}
static inline __attribute__((always_inline)) const kmt_fast_adapter *kmt_fast_find_adapter(const kmt_state *st, UINT h)
{
    if (__builtin_expect(!h || st->fast_adapter_overflow, 0)) return nullptr;
    for (uint32_t i = 0; i < st->fast_adapter_n; i++)
        if (st->fast_adapters[i].handle == h) return &st->fast_adapters[i];
    return nullptr;
}

static void kmt_nt_bundle_destroy(void *p)
{
    auto *b = (kmt_nt_bundle *)p;
    if (b && !b->ci_key.empty() && g_kmt) {
        tt::SysvScopedLock nl(g_kmt->name_reg_lock);
        bool unpub = false;
        {
            tt::SysvScopedWrLock l(g_kmt->lock);
            auto it = g_kmt->named_ci_map.find(b->ci_key);
            if (it != g_kmt->named_ci_map.end() && it->second.second == b) {
                unpub = true;
                g_kmt->named_ci_map.erase(it);
            }
        }
        if (unpub) kmt_reg_unpublish_name(b->ci_key);
    }
    delete b;
}

/* Cross-process KMT global-handle & named-NT rendezvous in tt_rt_dir() (prefix + pidns scoped). */
static constexpr uint32_t KMT_REG_MAGIC = 0x52544D4Bu; /* "KMTR" */
struct kmt_reg_entry {
    uint32_t magic;
    uint32_t pid;
    uint64_t start;
    uint64_t prefix_hash;
};
static_assert(sizeof(kmt_reg_entry) == 24);

static uint64_t kmt_prefix_hash(void)
{
    const char *pfx = tt_prefix ? tt_prefix : "";
    return tt_fnv1a_64(pfx, strlen(pfx));
}

/* Returns an open, validated dirfd (0700, owned by getuid(), O_NOFOLLOW) or -1. */
static int kmt_reg_open_dir(void)
{
    const char *rt = tt_rt_dir();
    if (!rt || !*rt) return -1;
    char dir[160];
    int n = snprintf(dir, sizeof dir, "%s/kmt-%08llx-%llx", rt,
                     (unsigned long long)(kmt_prefix_hash() & 0xFFFFFFFFull),
                     (unsigned long long)tt_pidns_id());
    if (n <= 0 || (size_t)n >= sizeof dir) return -1;
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) return -1;
    int fd = tt_open_eintr(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 077) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

struct KmtRegDirLock {
    int dirfd;
    bool locked;
    explicit KmtRegDirLock(int fd) : dirfd(fd), locked(false) {
        if (dirfd >= 0 && tt_flock_lock_ns(dirfd, LOCK_EX) == 0)
            locked = true;
    }
    ~KmtRegDirLock() {
        if (locked) tt_flock_unlock_ns(dirfd);
    }
};

static bool kmt_reg_read_at(int dirfd, const char *leaf, kmt_reg_entry *out)
{
    int fd = tt_openat_eintr(dirfd, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_size != (off_t)sizeof(*out)) {
        close(fd);
        return false;
    }
    bool ok = tt_read_all_fd(fd, out, sizeof(*out));
    close(fd);
    if (!ok) return false;
    return out->magic == KMT_REG_MAGIC && out->prefix_hash == kmt_prefix_hash() && out->pid != 0 && out->start != 0;
}

/* Returns 0 if newly published, 2 if already owned by this process, 1 if owned by a live peer, -1 on I/O error. */
static int kmt_reg_publish_file(const char *leaf)
{
    int dirfd = kmt_reg_open_dir();
    if (dirfd < 0) return -1;
    static uint32_t tmp_seq;
    uint32_t seq = __atomic_add_fetch(&tmp_seq, 1u, __ATOMIC_RELAXED);
    uint32_t my_pid = kmt_my_pid();
    uint64_t my_start = kmt_my_start();
    if (!my_pid || !my_start) { close(dirfd); return -1; }
    char tmp[48];
    if (snprintf(tmp, sizeof tmp, ".t-%u-%u", my_pid, seq) >= (int)sizeof tmp) { close(dirfd); return -1; }

    int fd = tt_openat_eintr(dirfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { close(dirfd); return -1; }
    kmt_reg_entry rec = { KMT_REG_MAGIC, my_pid, my_start, kmt_prefix_hash() };
    bool wrote = tt_write_all_fd(fd, &rec, sizeof rec);
    if (close(fd) != 0 || !wrote) { unlinkat(dirfd, tmp, 0); close(dirfd); return -1; }

    int res = -1;
    {
        KmtRegDirLock lk(dirfd);
        for (int attempt = 0; attempt < 2; attempt++) {
            if (linkat(dirfd, tmp, dirfd, leaf, 0) == 0) { res = 0; break; }
            if (errno != EEXIST) break;
            kmt_reg_entry ex = {};
            if (kmt_reg_read_at(dirfd, leaf, &ex) && tt_proc_alive((pid_t)ex.pid, ex.start)) {
                res = (ex.pid == my_pid && ex.start == my_start) ? 2 : 1;
                break;
            }
            unlinkat(dirfd, leaf, 0);
        }
    }
    unlinkat(dirfd, tmp, 0);
    close(dirfd);
    return res;
}

static void kmt_reg_unpublish_file(const char *leaf)
{
    int dirfd = kmt_reg_open_dir();
    if (dirfd < 0) return;
    {
        KmtRegDirLock lk(dirfd);
        kmt_reg_entry ex = {};
        if (kmt_reg_read_at(dirfd, leaf, &ex) && ex.pid == kmt_my_pid() && ex.start == kmt_my_start())
            unlinkat(dirfd, leaf, 0);
    }
    close(dirfd);
}

static bool kmt_reg_lookup_file(const char *leaf, pid_t *out_pid, uint64_t *out_start)
{
    int dirfd = kmt_reg_open_dir();
    if (dirfd < 0) return false;
    kmt_reg_entry ex = {};
    if (!kmt_reg_read_at(dirfd, leaf, &ex)) { close(dirfd); return false; }
    bool stale = false;
    if (!tt_proc_alive((pid_t)ex.pid, ex.start)) {
        KmtRegDirLock lk(dirfd);
        kmt_reg_entry ex2 = {};
        if (!kmt_reg_read_at(dirfd, leaf, &ex2) || !tt_proc_alive((pid_t)ex2.pid, ex2.start)) {
            unlinkat(dirfd, leaf, 0);
            stale = true;
        } else {
            ex = ex2;
        }
    }
    close(dirfd);
    if (stale) return false;
    if (ex.pid == kmt_my_pid() && ex.start == kmt_my_start()) return false;
    *out_pid = (pid_t)ex.pid;
    *out_start = ex.start;
    return true;
}

static int kmt_reg_publish_global(UINT h)
{
    char leaf[24];
    snprintf(leaf, sizeof leaf, "g-%08x", h);
    return kmt_reg_publish_file(leaf);
}

static void kmt_reg_unpublish_global(UINT h)
{
    char leaf[24];
    snprintf(leaf, sizeof leaf, "g-%08x", h);
    kmt_reg_unpublish_file(leaf);
}

static bool kmt_reg_lookup_global(UINT h, pid_t *out_pid, uint64_t *out_start)
{
    char leaf[24];
    snprintf(leaf, sizeof leaf, "g-%08x", h);
    return kmt_reg_lookup_file(leaf, out_pid, out_start);
}

static int kmt_reg_publish_name(const std::string &lc)
{
    char leaf[32];
    snprintf(leaf, sizeof leaf, "n-%016llx", (unsigned long long)tt_fnv1a_64(lc.data(), lc.size()));
    return kmt_reg_publish_file(leaf);
}

static void kmt_reg_unpublish_name(const std::string &lc)
{
    char leaf[32];
    snprintf(leaf, sizeof leaf, "n-%016llx", (unsigned long long)tt_fnv1a_64(lc.data(), lc.size()));
    kmt_reg_unpublish_file(leaf);
}

static bool kmt_reg_lookup_name(const std::string &lc, pid_t *out_pid, uint64_t *out_start)
{
    char leaf[32];
    snprintf(leaf, sizeof leaf, "n-%016llx", (unsigned long long)tt_fnv1a_64(lc.data(), lc.size()));
    return kmt_reg_lookup_file(leaf, out_pid, out_start);
}

static tt_object *kmt_fetch_remote_global(UINT h_global, uint32_t want_kind)
{
    pid_t pid = 0;
    uint64_t start = 0;
    if (!kmt_reg_lookup_global(h_global, &pid, &start)) return nullptr;
    return tt_hbroker_kmt_fetch(pid, start, 1u, h_global, want_kind, kmt_prefix_hash(), nullptr);
}

static bool kmt_gsync_dir(char *out, size_t cap)
{
    snprintf(out, cap, "/tmp/titania-%u", (unsigned)getuid());
    struct stat st = {};
    if (lstat(out, &st) != 0) {
        if (mkdir(out, 0700) != 0 && errno != EEXIST) return false;
        if (lstat(out, &st) != 0) return false;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != getuid()) return false;
    if ((st.st_mode & 0777) != 0700 && chmod(out, 0700) != 0) return false;
    return true;
}

struct kmt_gsync_rec {
    uint32_t magic;
    uint32_t pid;
    uint64_t proc_start;
    uint32_t type;
    uint32_t pad;
};

/* The .kmt_gsync_<handle> files of all the user's prefixes lie in one directory; they appear and go under its lock. A
 * process stopped while it holds the lock does not hold up the others for long: they then go on without it (bug: a
 * record to be removed stayed, and the destroyed object could still be opened) */
constexpr unsigned KMT_GSYNC_LOCK_MS = 100;
static int kmt_gsync_open_dir(void)
{
    char dir[64];
    return kmt_gsync_dir(dir, sizeof dir) ? tt_open_eintr(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
}
static bool kmt_gsync_read(const char *path, kmt_gsync_rec *rec)
{
    int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st = {};
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == getuid() && st.st_size == (off_t)sizeof *rec && tt_read_all_fd(fd, rec, sizeof *rec);
    close(fd);
    return ok && rec->magic == 0x544B5359u && rec->pid != 0;
}
static bool kmt_gsync_write(const char *path, const kmt_gsync_rec &rec)
{
    tt::ScopedFlockFd lk(kmt_gsync_open_dir());
    lk.lock_for(LOCK_EX, KMT_GSYNC_LOCK_MS);
    return tt_write_file_atomic(path, &rec, sizeof rec, 0600, false);
}
/* removes the record of that process, never one that another process has put there since (bug: whatever had the name) */
static void kmt_gsync_unlink(const char *path, uint32_t pid, uint64_t start)
{
    tt::ScopedFlockFd lk(kmt_gsync_open_dir());
    kmt_gsync_rec rec = {};
    /* (without the lock only our own: a dead process's name may get a new record right now) */
    if (lk.lock_for(LOCK_EX, KMT_GSYNC_LOCK_MS) && (pid != kmt_my_pid() || start != kmt_my_start())) return;
    if (kmt_gsync_read(path, &rec) && rec.pid == pid && rec.proc_start == start) unlink(path);
}

static inline bool is_kmt_global(UINT h) { return (h & 0xC0000000u) != 0 && (h & 0x3Fu) == 2u; }

/* Local D3DKMT handle encoding matches Windows ((seq << 6) | 0x40000000) so h + 1 is never valid. */
static UINT alloc_handle_locked(kmt_state *st)
{
    for (UINT tries = 0; tries < 0x00100000u; tries++) {
        UINT seq = st->next_seq++ & 0x00FFFFFFu;
        if (!seq) seq = st->next_seq++ & 0x00FFFFFFu;
        UINT h = KMT_HANDLE_BIT | (seq << 6);
        bool used = false;
        for (const auto &a : st->adapters) if (a.handle == h) { used = true; break; }
        if (!used && st->devices.find(h) != st->devices.end()) used = true;
        if (!used && st->syncs.find(h) != st->syncs.end()) used = true;
        if (!used && st->mutexes.find(h) != st->mutexes.end()) used = true;
        if (!used && st->resources.find(h) != st->resources.end()) used = true;
        if (!used && st->allocations.find(h) != st->allocations.end()) used = true;
        if (!used) return h;
    }
    return 0;
}

/* Global shared D3DKMT handles carry low bits == 2 (separate counter so local handles increment by +0x40). */
static UINT alloc_global_handle_locked(kmt_state *st)
{
    for (UINT tries = 0; tries < 0x00100000u; tries++) {
        UINT seq = st->next_global_seq++ & 0x00FFFFFFu;
        if (!seq) seq = st->next_global_seq++ & 0x00FFFFFFu;
        UINT h = 0x80000000u | (seq << 6) | 2u;
        if (st->global_syncs.find(h) != st->global_syncs.end()) continue;
        if (st->global_mutexes.find(h) != st->global_mutexes.end()) continue;
        if (st->global_resources.find(h) != st->global_resources.end()) continue;
        if (st->global_fences.find(h) != st->global_fences.end()) continue;
        return h;
    }
    return 0;
}

/* Allocate a global KMT handle and publish it cross-process, retrying on 24-bit live-peer collision. */
static UINT kmt_alloc_global_published(kmt_state *st)
{
    for (int attempt = 0; attempt < 64; attempt++) {
        UINT h = 0;
        {
            tt::SysvScopedWrLock l(st->lock);
            h = alloc_global_handle_locked(st);
        }
        if (!h) return 0;
        if (kmt_reg_publish_global(h) != 1) return h;
    }
    return 0;
}

static bool try_to_lower_ascii(const std::string &in, std::string &out)
{
    out.clear();
    if (!tt::try_str_reserve(out, in.size())) return false;
    out.assign(in);
    for (char &c : out) c = (char)tolower((unsigned char)c);
    return true;
}

static NTSTATUS kmt_insert_named_bundle(tt_object *o, kmt_nt_bundle *b, const std::string &canon)
{
    std::string lc;
    if (!try_to_lower_ascii(canon, lc)) return KMT_STATUS_NO_MEMORY;
    o->name = strdup(canon.c_str());
    if (!o->name) return KMT_STATUS_NO_MEMORY;
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    tt_object *drop_ex = nullptr;
    NTSTATUS status = KMT_STATUS_SUCCESS;
    {
        tt::SysvScopedLock nl(st->name_reg_lock);
        {
            tt::SysvScopedRdLock l(st->lock);
            auto it = st->named_ci_map.find(lc);
            if (it != st->named_ci_map.end()) {
                drop_ex = tt_named_open(it->second.first.c_str());
            }
        }
        if (drop_ex) {
            status = KMT_STATUS_OBJECT_NAME_COLLISION;
        } else if ((drop_ex = tt_named_open(canon.c_str())) != nullptr) {
            status = KMT_STATUS_OBJECT_NAME_COLLISION;
        } else {
            /* Publish cross-process name BEFORE tt_named_insert(o) so a live-peer collision never leaves o in tt_named. */
            int pr = kmt_reg_publish_name(lc);
            if (pr == 1) {
                status = KMT_STATUS_OBJECT_NAME_COLLISION;
            } else {
                std::string ci_copy, map_key, map_canon;
                if (!tt::try_str_reserve(ci_copy, lc.size()) ||
                    !tt::try_str_reserve(map_key, lc.size()) ||
                    !tt::try_str_reserve(map_canon, canon.size())) {
                    if (pr == 0) kmt_reg_unpublish_name(lc);
                    status = KMT_STATUS_NO_MEMORY;
                } else {
                    ci_copy = lc;
                    map_key = lc;
                    map_canon = canon;
                    bool map_oom = false;
                    {
                        tt::SysvScopedWrLock l(st->lock);
                        auto it = st->named_ci_map.find(lc);
                        if (it != st->named_ci_map.end() && it->second.first != canon) {
                            drop_ex = tt_named_open(it->second.first.c_str());
                        }
                        if (!drop_ex) {
                            if (it == st->named_ci_map.end() && !tt::try_hash_insert_probe(st->named_ci_map)) {
                                map_oom = true;
                            } else {
                                drop_ex = tt_named_insert(o);
                                if (!drop_ex) {
                                    b->ci_key = std::move(ci_copy);
                                    if (it != st->named_ci_map.end())
                                        it->second = { std::move(map_canon), b };
                                    else
                                        st->named_ci_map.emplace(std::move(map_key), std::make_pair(std::move(map_canon), b));
                                }
                            }
                        }
                    }
                    if (map_oom) {
                        if (pr == 0) kmt_reg_unpublish_name(lc);
                        status = KMT_STATUS_NO_MEMORY;
                    } else if (drop_ex) {
                        if (pr == 0) kmt_reg_unpublish_name(lc);
                        status = KMT_STATUS_OBJECT_NAME_COLLISION;
                    }
                }
            }
        }
    }
    if (drop_ex) tt_object_handle_unpin(drop_ex);
    return status;
}

static inline void kmt_named_drop(tt_object *o, bool counted)
{
    if (!o) return;
    if (counted) tt_object_handle_unpin(o);
    else tt_object_release(o);
}

static tt_object *kmt_lookup_named_bundle_ci(const std::string &canon, bool allow_remote = true, bool *out_counted = nullptr)
{
    if (out_counted) *out_counted = false;
    if (tt_object *o = tt_named_open(canon.c_str())) {
        if (out_counted) *out_counted = true;
        return o;
    }
    std::string lc;
    if (!try_to_lower_ascii(canon, lc)) return nullptr;
    std::string exact;
    {
        kmt_state *st = kmt();
        if (!st) return nullptr;
        tt::SysvScopedRdLock l(st->lock);
        auto it = st->named_ci_map.find(lc);
        if (it != st->named_ci_map.end()) {
            if (!tt::try_str_reserve(exact, it->second.first.size())) return nullptr;
            exact.assign(it->second.first);
        }
    }
    if (!exact.empty()) {
        if (tt_object *o = tt_named_open(exact.c_str())) {
            if (out_counted) *out_counted = true;
            return o;
        }
    }
    if (allow_remote) {
        pid_t pid = 0;
        uint64_t start = 0;
        if (kmt_reg_lookup_name(lc, &pid, &start))
            return tt_hbroker_kmt_fetch(pid, start, 0u, 0u, 0u, kmt_prefix_hash(), canon.c_str());
    }
    return nullptr;
}

static bool has_integrated_gpu(const std::vector<tt_display_adapter> &list)
{
    for (const auto &a : list) if (a.integrated) return true;
    return false;
}

static UINT kmt_open_adapter_entry(const std::vector<tt_display_adapter> &list, size_t idx)
{
    kmt_state *st = kmt();
    if (!st) return 0;
    bool has_igpu = has_integrated_gpu(list);
    tt::SysvScopedWrLock l(st->lock);
    if (!tt::try_vec_grow(st->adapters, st->adapters.size() + 1u)) return 0;
    UINT h = alloc_handle_locked(st);
    if (!h) return 0;
    st->adapters.push_back({ h, (UINT)idx, has_igpu, list[idx], false, {}, {} });
    kmt_fast_adapters_rebuild_locked(st);
    return h;
}

static void kmt_close_adapter_handle(UINT h)
{
    if (!h) return;
    kmt_state *st = kmt();
    if (!st) return;
    tt::SysvScopedWrLock l(st->lock);
    auto it = std::find_if(st->adapters.begin(), st->adapters.end(),
                           [h](const kmt_adapter_entry &e) { return e.handle == h; });
    if (it != st->adapters.end()) {
        st->adapters.erase(it);
        kmt_fast_adapters_rebuild_locked(st);
    }
}

static void kmt_close_adapter_infos(const KMT_ADAPTERINFO *infos, size_t n)
{
    if (!n) return;
    kmt_state *st = kmt();
    if (!st) return;
    tt::SysvScopedWrLock l(st->lock);
    bool removed = false;
    for (size_t i = 0; i < n; i++) {
        UINT h = infos[i].hAdapter;
        if (!h) continue;
        auto it = std::find_if(st->adapters.begin(), st->adapters.end(),
                               [h](const kmt_adapter_entry &e) { return e.handle == h; });
        if (it != st->adapters.end()) {
            st->adapters.erase(it);
            removed = true;
        }
    }
    if (removed) kmt_fast_adapters_rebuild_locked(st);
}

static bool kmt_find_open_adapter(UINT hAdapter, kmt_adapter_entry *out)
{
    if (!hAdapter) return false;
    kmt_state *st = kmt();
    if (!st) return false;
    tt::SysvScopedRdLock l(st->lock);
    for (const auto &e : st->adapters) {
        if (e.handle == hAdapter) {
            if (out) *out = e;
            return true;
        }
    }
    return false;
}

static int kmt_find_adapter_by_luid(DWORD lo, LONG hi, tt_display_adapter *out,
                                    std::vector<tt_display_adapter> *all_out = nullptr)
{
    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    int found = -1;
    for (size_t i = 0; i < adapters.size(); i++) {
        if (adapters[i].luid_low == lo && adapters[i].luid_high == hi) {
            if (out) *out = adapters[i];
            found = (int)i;
            break;
        }
    }
    if (all_out) *all_out = std::move(adapters);
    return found;
}

static KMT_LUID kmt_default_adapter_luid()
{
    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    if (!adapters.empty()) return { adapters[0].luid_low, adapters[0].luid_high };
    return { 0, 0 };
}

static GUID kmt_adapter_guid(const tt_display_adapter &a)
{
    return {
        a.hash, a.ven, a.dev,
        { 0x54, 0x54, (BYTE)(a.sven >> 8), (BYTE)(a.sven & 0xff),
          (BYTE)(a.sdev >> 8), (BYTE)(a.sdev & 0xff), 0, a.rev }
    };
}

static void kmt_utf8_to_wbuf(WCHAR *dst, int cap, const char *src)
{
    if (cap <= 0) return;
    int n = tt_utf8_to_utf16(src ? src : "", -1, dst, cap);
    if (n <= 0 || n > cap) dst[cap - 1] = 0;
}

static NTSTATUS kmt_validate_process(HANDLE h, bool require_query_info)
{
    if (!h || h == (HANDLE)(LONG_PTR)-1) return KMT_STATUS_SUCCESS;
    DWORD rights = 0;
    if (!tt_ref_rights(h, TT_OBJ_PROCESS, &rights)) return KMT_STATUS_INVALID_HANDLE;
    if (require_query_info && !tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION */))
        return KMT_STATUS_ACCESS_DENIED;
    return KMT_STATUS_SUCCESS;
}

/* ---- adapter enumeration & open/close ---- */

static NTSTATUS kmt_enum_adapters2_core(KMT_ENUMADAPTERS2 &d, std::vector<KMT_ADAPTERINFO> &out)
{
    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    ULONG count = (ULONG)adapters.size();
    if (!d.pAdapters) {
        d.NumAdapters = 34u;   /* Win11 returns 34 max adapter slots when querying allocation size */
        return KMT_STATUS_SUCCESS;
    }
    if (d.NumAdapters < count) {
        d.NumAdapters = count;
        return KMT_STATUS_BUFFER_TOO_SMALL;
    }
    if ((size_t)count > SIZE_MAX / sizeof(KMT_ADAPTERINFO) ||
        !tt_mem_writable(d.pAdapters, (size_t)count * sizeof(KMT_ADAPTERINFO)))
        return KMT_STATUS_INVALID_PARAMETER;

    if (!tt::try_vec_grow(out, count)) return KMT_STATUS_NO_MEMORY;
    out.resize(count);
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    bool has_igpu = has_integrated_gpu(adapters);
    {
        tt::SysvScopedWrLock l(st->lock);
        size_t base_sz = st->adapters.size();
        if (count > SIZE_MAX - base_sz || !tt::try_vec_grow(st->adapters, base_sz + count)) {
            out.clear();
            return KMT_STATUS_NO_MEMORY;
        }
        for (ULONG i = 0; i < count; i++) {
            UINT h = alloc_handle_locked(st);
            if (!h) {
                st->adapters.resize(base_sz);
                out.clear();
                return KMT_STATUS_NO_MEMORY;
            }
            st->adapters.push_back({ h, (UINT)i, has_igpu, adapters[i] });
            out[i].hAdapter = h;
            out[i].AdapterLuid = { adapters[i].luid_low, adapters[i].luid_high };
            out[i].NumOfSources = adapters[i].num_sources;
            out[i].bPrecisePresentRegionsPreferred = FALSE;
        }
        kmt_fast_adapters_rebuild_locked(st);
    }
    if (count && !tt_poke_copy(d.pAdapters, out.data(), (size_t)count * sizeof(KMT_ADAPTERINFO))) {
        kmt_close_adapter_infos(out.data(), out.size());
        out.clear();
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    d.NumAdapters = count;
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTEnumAdapters2(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    if (!tt_mem_writable(p, sizeof(KMT_ENUMADAPTERS2))) return KMT_STATUS_INVALID_PARAMETER;
    KMT_ENUMADAPTERS2 d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;

    std::vector<KMT_ADAPTERINFO> out;
    NTSTATUS st = kmt_enum_adapters2_core(d, out);
    if ((st == KMT_STATUS_SUCCESS || st == KMT_STATUS_BUFFER_TOO_SMALL) && !tt_poke_copy(p, &d, sizeof d)) {
        if (st == KMT_STATUS_SUCCESS && !out.empty()) kmt_close_adapter_infos(out.data(), out.size());
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return st;
}

static WINAPI NTSTATUS tt_D3DKMTEnumAdapters(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    if (!tt_mem_writable(p, sizeof(KMT_ENUMADAPTERS))) return KMT_STATUS_INVALID_PARAMETER;

    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    ULONG count = (ULONG)std::min<size_t>(adapters.size(), KMT_MAX_ENUM_ADAPTERS);
    KMT_ENUMADAPTERS d = {};
    d.NumAdapters = count;

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    bool has_igpu = has_integrated_gpu(adapters);
    {
        tt::SysvScopedWrLock l(st->lock);
        size_t base_sz = st->adapters.size();
        if (count > SIZE_MAX - base_sz || !tt::try_vec_grow(st->adapters, base_sz + count))
            return KMT_STATUS_NO_MEMORY;
        for (ULONG i = 0; i < count; i++) {
            UINT h = alloc_handle_locked(st);
            if (!h) {
                st->adapters.resize(base_sz);
                return KMT_STATUS_NO_MEMORY;
            }
            st->adapters.push_back({ h, (UINT)i, has_igpu, adapters[i] });
            d.Adapters[i].hAdapter = h;
            d.Adapters[i].AdapterLuid = { adapters[i].luid_low, adapters[i].luid_high };
            d.Adapters[i].NumOfSources = adapters[i].num_sources;
            d.Adapters[i].bPrecisePresentRegionsPreferred = FALSE;
        }
        kmt_fast_adapters_rebuild_locked(st);
    }
    if (!tt_poke_copy(p, &d, sizeof d)) {
        kmt_close_adapter_infos(d.Adapters, count);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromGdiDisplayName(void *p)
{
    if (!p) return KMT_STATUS_UNSUCCESSFUL;
    if (!tt_mem_writable(p, sizeof(KMT_OPENADAPTERFROMGDIDISPLAYNAME))) return KMT_STATUS_UNSUCCESSFUL;
    KMT_OPENADAPTERFROMGDIDISPLAYNAME d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_UNSUCCESSFUL;
    /* "\\.\DISPLAYn" (case-insensitive) */
    const WCHAR *n = d.DeviceName;
    int idx = 0;
    static const char pre[] = "\\\\.\\DISPLAY";
    for (int i = 0; pre[i]; i++) {
        WCHAR ch = n[i];
        if (ch >= 'a' && ch <= 'z') ch = (WCHAR)(ch - 'a' + 'A');
        if (ch != (WCHAR)pre[i]) return KMT_STATUS_UNSUCCESSFUL;
    }
    const WCHAR *c = n + 11, *end = n + 32;
    if (c >= end || *c < '0' || *c > '9') return KMT_STATUS_UNSUCCESSFUL;
    for (; c < end && *c >= '0' && *c <= '9'; c++) {
        if (idx > 100000) return KMT_STATUS_UNSUCCESSFUL;
        idx = idx * 10 + (*c - '0');
    }
    if (c >= end || *c != 0) return KMT_STATUS_UNSUCCESSFUL;
    if (idx < 1 || idx > tt_wl_monitor_count()) return KMT_STATUS_UNSUCCESSFUL;

    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    UINT h = kmt_open_adapter_entry(adapters, 0);
    if (!h) return KMT_STATUS_NO_MEMORY;
    d.hAdapter = h;
    d.AdapterLuid = { adapters[0].luid_low, adapters[0].luid_high };
    d.VidPnSourceId = (UINT)(idx - 1);
    if (!tt_poke_copy(p, &d, sizeof d)) {
        kmt_close_adapter_handle(h);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}

/* the monitor a window is on: the output the compositor shows its surface on (wl_surface.enter),
 * else its fullscreen monitor, else the primary; child windows use their toplevel */
static WINAPI __attribute__((noinline)) bool kmt_find_open_adapter_ms(UINT hAdapter, kmt_adapter_entry *out)
{
    return kmt_find_open_adapter(hAdapter, out);
}
static __attribute__((noinline)) int window_monitor(HWND h)
{
    tt_window *w = tt_window_get(h), *slow = w;
    bool step_slow = false;
    while (w && !w->wl && w->parent) {
        w = tt_window_get(w->parent);
        if (step_slow && slow && slow->parent) slow = tt_window_get(slow->parent);
        step_slow = !step_slow;
        if (w && w == slow) break;
    }
    if (!w) return 0;
    int i = w->wl ? tt_wl_window_monitor(w->wl) : -1;
    if (i < 0 && w->fullscreen) i = w->fs_monitor;
    return i >= 0 && i < tt_wl_monitor_count() ? i : 0;
}
static WINAPI __attribute__((noinline)) int window_monitor_ms(HWND h) { return window_monitor(h); }

/* D3DKMT_OPENADAPTERFROMHDC: the source of the monitor the DC belongs to (display DCs: theirs;
 * window DCs: their window's; memory DCs: the primary). Not a DC: STATUS_INVALID_PARAMETER. */
static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromHdc(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    if (!tt_mem_writable(p, sizeof(KMT_OPENADAPTERFROMHDC))) return KMT_STATUS_INVALID_PARAMETER;
    KMT_OPENADAPTERFROMHDC d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    int kind = -1, mon = 0;
    HWND hwnd = nullptr;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(d.hDc);
        if (dc) { kind = dc->kind; mon = dc->monitor; hwnd = dc->hwnd; }
    }
    if (kind < 0) return KMT_STATUS_INVALID_PARAMETER;
    if (kind == 1 && hwnd) mon = window_monitor(hwnd);
    else if (kind != 2 || mon < 0 || mon >= tt_wl_monitor_count()) mon = 0;

    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    UINT h = kmt_open_adapter_entry(adapters, 0);
    if (!h) return KMT_STATUS_NO_MEMORY;
    d.hAdapter = h;
    d.AdapterLuid = { adapters[0].luid_low, adapters[0].luid_high };
    d.VidPnSourceId = (UINT)mon;
    if (!tt_poke_copy(p, &d, sizeof d)) {
        kmt_close_adapter_handle(h);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromLuid(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    if (!tt_mem_writable(p, sizeof(KMT_OPENADAPTERFROMLUID))) return KMT_STATUS_INVALID_PARAMETER;
    KMT_OPENADAPTERFROMLUID d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    std::vector<tt_display_adapter> adapters;
    int idx = kmt_find_adapter_by_luid(d.AdapterLuid.LowPart, d.AdapterLuid.HighPart, nullptr, &adapters);
    if (idx < 0) return KMT_STATUS_INVALID_PARAMETER;
    UINT h = kmt_open_adapter_entry(adapters, (size_t)idx);
    if (!h) return KMT_STATUS_NO_MEMORY;
    d.hAdapter = h;
    if (!tt_poke_copy(p, &d, sizeof d)) {
        kmt_close_adapter_handle(h);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}

static bool prefix_with_delim(const char *body, size_t blen, const char *pref)
{
    size_t plen = strlen(pref);
    if (blen < plen || memcmp(body, pref, plen)) return false;
    if (blen == plen) return true;
    char next = body[plen];
    return next == '&' || next == '\\';
}

static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromDeviceName(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    if (!tt_mem_writable(p, sizeof(KMT_OPENADAPTERFROMDEVICENAME))) return KMT_STATUS_INVALID_PARAMETER;
    KMT_OPENADAPTERFROMDEVICENAME d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    if (!d.pDeviceName) return KMT_STATUS_INVALID_PARAMETER;

    std::u16string wdev;
    bool oom = false;
    if (!tt_peek_guest_wstr(d.pDeviceName, wdev, false, &oom))
        return oom ? KMT_STATUS_NO_MEMORY : KMT_STATUS_INVALID_PARAMETER;
    if (wdev.empty()) return KMT_STATUS_INVALID_PARAMETER;
    if (wdev.size() > (size_t)INT_MAX) return KMT_STATUS_NO_MEMORY;

    char *u_raw = tt_w2u((const WCHAR *)wdev.c_str(), (int)wdev.size());
    if (!u_raw) return KMT_STATUS_NO_MEMORY;
    std::unique_ptr<char, decltype(&free)> u_guard(u_raw, &free);
    size_t ulen = strlen(u_raw);
    for (size_t i = 0; i < ulen; i++) u_raw[i] = (char)toupper((unsigned char)u_raw[i]);

    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    int matched = -1;

    /* 1. GDI display name: \\.\DISPLAYn (or \??\DISPLAYn / \\?\DISPLAYn) */
    if (!strncmp(u_raw, "\\\\.\\DISPLAY", 11) || !strncmp(u_raw, "\\??\\DISPLAY", 11) || !strncmp(u_raw, "\\\\?\\DISPLAY", 11)) {
        if (ulen > 11 && isdigit((unsigned char)u_raw[11])) {
            int idx = 0;
            bool ok = true;
            for (size_t i = 11; i < ulen; i++) {
                if (!isdigit((unsigned char)u_raw[i]) || idx > 100000) { ok = false; break; }
                idx = idx * 10 + (u_raw[i] - '0');
            }
            if (ok && idx >= 1 && idx <= tt_wl_monitor_count()) matched = 0;
        } else if (ulen > 12 && u_raw[11] == '#' &&
                   (!strncmp(u_raw, "\\??\\", 4) || !strncmp(u_raw, "\\\\?\\", 4))) {
            /* PnP display/monitor interface path: \??\DISPLAY#... or \\?\DISPLAY#... */
            matched = 0;
        }
    }
    /* 2. PCI display adapter PnP interface path: \\?\PCI#... or \??\PCI#...
     * Pass 1 checks exact instance IDs (so identical multi-GPU cards resolve to the right instance);
     * Pass 2 falls back to HWID or VEN/DEV prefixes bounded by a delimiter (\0, '&', or '\'). */
    if (matched < 0 && (!strncmp(u_raw, "\\\\?\\PCI#", 8) || !strncmp(u_raw, "\\??\\PCI#", 8))) {
        char *body = u_raw + 4;
        size_t blen = ulen - 4;
        for (size_t i = 0; i < blen; i++) if (body[i] == '#') body[i] = '\\';
        char *last_bs = strrchr(body, '\\');
        if (last_bs && last_bs[1] == '{') {
            /* Win11 rejects GUID_DEVINTERFACE_DISPLAY_ADAPTER ({5B45201D-...}); only GUID_DISPLAY_DEVICE_ARRIVAL opens */
            if (!strcmp(last_bs + 1, "{5B45201D-F2F2-4F3B-85BB-30FF1F953599}"))
                return KMT_STATUS_INVALID_PARAMETER;
            *last_bs = '\0';
            blen = (size_t)(last_bs - body);
        }
        for (size_t i = 0; i < adapters.size(); i++) {
            char aid[128];
            snprintf(aid, sizeof aid, "PCI\\VEN_%04X&DEV_%04X&SUBSYS_%04X%04X&REV_%02X\\3&%08X&0&10",
                     adapters[i].ven, adapters[i].dev, adapters[i].sdev, adapters[i].sven, adapters[i].rev, adapters[i].hash);
            if (!strcmp(body, aid)) {
                matched = (int)i;
                break;
            }
        }
        if (matched < 0) {
            for (size_t i = 0; i < adapters.size(); i++) {
                char hwid[96], vd[32];
                snprintf(hwid, sizeof hwid, "PCI\\VEN_%04X&DEV_%04X&SUBSYS_%04X%04X&REV_%02X",
                         adapters[i].ven, adapters[i].dev, adapters[i].sdev, adapters[i].sven, adapters[i].rev);
                snprintf(vd, sizeof vd, "PCI\\VEN_%04X&DEV_%04X", adapters[i].ven, adapters[i].dev);
                if (prefix_with_delim(body, blen, hwid) || prefix_with_delim(body, blen, vd)) {
                    matched = (int)i;
                    break;
                }
            }
        }
    }

    if (matched < 0) return KMT_STATUS_INVALID_PARAMETER;
    UINT h = kmt_open_adapter_entry(adapters, (size_t)matched);
    if (!h) return KMT_STATUS_NO_MEMORY;
    d.hAdapter = h;
    d.AdapterLuid = { adapters[matched].luid_low, adapters[matched].luid_high };
    if (!tt_poke_copy(p, &d, sizeof d)) {
        kmt_close_adapter_handle(h);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTCloseAdapter(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    UINT hAdapter = 0;
    if (!tt_peek_copy(&hAdapter, p, sizeof hAdapter)) return KMT_STATUS_INVALID_PARAMETER;
    if (!hAdapter) return KMT_STATUS_INVALID_PARAMETER;
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    tt::SysvScopedWrLock l(st->lock);
    auto it = std::find_if(st->adapters.begin(), st->adapters.end(),
                           [hAdapter](const kmt_adapter_entry &e) { return e.handle == hAdapter; });
    if (it == st->adapters.end()) return KMT_STATUS_INVALID_PARAMETER;
    st->adapters.erase(it);
    kmt_fast_adapters_rebuild_locked(st);
    return KMT_STATUS_SUCCESS;
}

/* ---- devices, VidPn source ownership, queued limits, occlusion ---- */

static void kmt_sync_mark_dead(kmt_state *st, const std::vector<std::shared_ptr<bool>> &dead_alives,
                               const std::vector<std::shared_ptr<kmt_sync_obj>> &dead_objs = {});

static WINAPI kmt_device *find_device_locked(kmt_state *st, UINT hDevice)
{
    if (!hDevice) return nullptr;
    auto it = st->devices.find(hDevice);
    return it != st->devices.end() ? &it->second : nullptr;
}

static void vidpn_release_locked(kmt_state *st, UINT device)
{
    auto &v = st->vidpn_owners;
    for (size_t i = 0; i < v.size(); ) {
        if (v[i].device == device) { v[i] = v.back(); v.pop_back(); }
        else i++;
    }
}

static NTSTATUS vidpn_check_locked(const kmt_state *st, UINT device, UINT adapter_idx, UINT source, UINT type)
{
    for (const auto &o : st->vidpn_owners) {
        if (!o.device || o.adapter_idx != adapter_idx || o.source != source) continue;
        if (o.device == device) {
            if ((o.type == VIDPN_EXCLUSIVE && (type == VIDPN_SHARED || type == VIDPN_EMULATED)) ||
                (o.type == VIDPN_EMULATED && type == VIDPN_EXCLUSIVE))
                return KMT_STATUS_INVALID_PARAMETER;
        } else if ((o.type == VIDPN_EXCLUSIVE || o.type == VIDPN_EMULATED) &&
                   (type == VIDPN_EXCLUSIVE || type == VIDPN_EMULATED))
            return KMT_STATUS_GRAPHICS_VIDPN_IN_USE;
    }
    if (type == VIDPN_SHARED) return KMT_STATUS_GRAPHICS_VIDPN_IN_USE;
    if (type == VIDPN_EXCLUSIVEGDI || type > VIDPN_EMULATED) return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}

static bool vidpn_set_locked(kmt_state *st, UINT device, UINT adapter_idx, UINT source, UINT type)
{
    for (auto it = st->vidpn_owners.begin(); it != st->vidpn_owners.end(); ++it) {
        if (it->device == device && it->adapter_idx == adapter_idx && it->source == source) {
            if (type == VIDPN_UNOWNED) st->vidpn_owners.erase(it);
            else it->type = type;
            return true;
        }
    }
    if (type != VIDPN_UNOWNED) {
        if (!tt::try_vec_grow(st->vidpn_owners, st->vidpn_owners.size() + 1u)) return false;
        st->vidpn_owners.push_back({ device, adapter_idx, source, type });
    }
    return true;
}

static WINAPI NTSTATUS tt_D3DKMTCreateDevice(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    if (!tt_mem_writable(p, sizeof(KMT_CREATEDEVICE))) return KMT_STATUS_INVALID_PARAMETER;
    KMT_CREATEDEVICE d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    kmt_adapter_entry ent;
    if (!kmt_find_open_adapter(d.hAdapter, &ent)) return KMT_STATUS_INVALID_PARAMETER;

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    auto alive = tt::try_make_shared<bool>(true);
    if (!alive) return KMT_STATUS_NO_MEMORY;
    UINT hdev = 0;
    {
        tt::SysvScopedWrLock l(st->lock);
        hdev = alloc_handle_locked(st);
        if (!hdev) return KMT_STATUS_NO_MEMORY;
        if (!tt::try_hash_insert_probe(st->devices)) return KMT_STATUS_NO_MEMORY;
        st->devices.emplace(hdev, kmt_device{ hdev, ent.adapter_idx, { ent.ad.luid_low, ent.ad.luid_high }, ent.ad.num_sources, KMT_DEFAULT_QUEUED_PRESENT_LIMIT, std::move(alive) });
        kmt_fast_devices_rebuild_locked(st);
    }
    d.hDevice = hdev;
    d.pCommandBuffer = nullptr;
    d.CommandBufferSize = 0;
    d.pAllocationList = nullptr;
    d.AllocationListSize = 0;
    d.pPatchLocationList = nullptr;
    d.PatchLocationListSize = 0;
    if (!tt_poke_copy(p, &d, sizeof d)) {
        tt::SysvScopedWrLock l(st->lock);
        auto it = st->devices.find(hdev);
        if (it != st->devices.end()) {
            if (it->second.alive) __atomic_store_n(it->second.alive.get(), false, __ATOMIC_SEQ_CST);
            st->devices.erase(it);
            kmt_fast_devices_rebuild_locked(st);
        }
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}

static void kmt_aux_purge_device(UINT hDevice);

static WINAPI NTSTATUS tt_D3DKMTDestroyDevice(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    UINT hDevice = 0;
    if (!tt_peek_copy(&hDevice, p, sizeof hDevice)) return KMT_STATUS_INVALID_PARAMETER;
    if (!hDevice) return KMT_STATUS_INVALID_PARAMETER;
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    kmt_multi_waiter_drain_retired(st);
    std::vector<std::shared_ptr<bool>> dead_alives;
    std::vector<std::shared_ptr<kmt_sync_obj>> dead_objs;
    {
        tt::SysvScopedWrLock l(st->lock);
        auto it = st->devices.find(hDevice);
        if (it == st->devices.end()) return KMT_STATUS_INVALID_PARAMETER;
        if (it->second.alive) {
            __atomic_store_n(it->second.alive.get(), false, __ATOMIC_SEQ_CST);
            if (tt::try_vec_grow(dead_alives, dead_alives.size() + 1u))
                dead_alives.push_back(std::move(it->second.alive));
        }
        st->devices.erase(it);
        kmt_fast_devices_rebuild_locked(st);
        vidpn_release_locked(st, hDevice);
        /* Clean up local device-owned resources, allocations, and sync handles; drop shared_ptrs after releasing st->lock. */
        std::vector<std::shared_ptr<kmt_resource_obj>> drop_res;
        std::vector<std::shared_ptr<kmt_sync_obj>> drop_sync;
        std::vector<UINT> res_ghs, sync_ghs;
        bool res_ghs_oom = false, sync_ghs_oom = false;
        for (auto rit = st->resources.begin(); rit != st->resources.end(); ) {
            if (rit->second.device == hDevice) {
                if (rit->second.obj && rit->second.obj->global_handle && !res_ghs_oom) {
                    if (tt::try_vec_grow(res_ghs, res_ghs.size() + 1u)) res_ghs.push_back(rit->second.obj->global_handle);
                    else res_ghs_oom = true;
                }
                if (tt::try_vec_grow(drop_res, drop_res.size() + 1u)) drop_res.push_back(std::move(rit->second.obj));
                rit = st->resources.erase(rit);
            } else ++rit;
        }
        for (auto ait = st->allocations.begin(); ait != st->allocations.end(); ) {
            if (ait->second.device == hDevice) ait = st->allocations.erase(ait);
            else ++ait;
        }
        std::vector<UINT> erased_syncs;
        bool erased_syncs_oom = false;
        for (auto sit = st->syncs.begin(); sit != st->syncs.end(); ) {
            if (sit->second.device == hDevice) {
                UINT sh = sit->first;
                if (sit->second.obj && sit->second.obj->global_handle && !sync_ghs_oom) {
                    if (tt::try_vec_grow(sync_ghs, sync_ghs.size() + 1u)) sync_ghs.push_back(sit->second.obj->global_handle);
                    else sync_ghs_oom = true;
                }
                if (sit->second.alive) {
                    __atomic_store_n(sit->second.alive.get(), false, __ATOMIC_SEQ_CST);
                    if (tt::try_vec_grow(dead_alives, dead_alives.size() + 1u))
                        dead_alives.push_back(std::move(sit->second.alive));
                }
                if (sit->second.obj && ((__atomic_load_n(sit->second.obj->wake_seq_ptr(), __ATOMIC_SEQ_CST) & 1u) ||
                                        __atomic_load_n(&sit->second.obj->multi_waiters, __ATOMIC_SEQ_CST) != 0)) {
                    if (tt::try_vec_grow(dead_objs, dead_objs.size() + 1u))
                        dead_objs.push_back(sit->second.obj);
                }
                if (tt::try_vec_grow(drop_sync, drop_sync.size() + 1u))
                    drop_sync.push_back(std::move(sit->second.obj));
                sit = st->syncs.erase(sit);
                if (!erased_syncs_oom) {
                    if (tt::try_vec_grow(erased_syncs, erased_syncs.size() + 1u)) erased_syncs.push_back(sh);
                    else erased_syncs_oom = true;
                }
            } else {
                if (sit->second.obj && ((__atomic_load_n(sit->second.obj->wake_seq_ptr(), __ATOMIC_SEQ_CST) & 1u) ||
                                        __atomic_load_n(&sit->second.obj->multi_waiters, __ATOMIC_SEQ_CST) != 0)) {
                    if (tt::try_vec_grow(dead_objs, dead_objs.size() + 1u))
                        dead_objs.push_back(sit->second.obj);
                }
                ++sit;
            }
        }
        if (erased_syncs_oom) kmt_fast_sync_rebuild_from_map_locked(st);
        else kmt_fast_sync_erase_batch_locked(st, erased_syncs);
        l.unlock();
        drop_res.clear();
        drop_sync.clear();
        if (!res_ghs.empty() || !sync_ghs.empty() || res_ghs_oom || sync_ghs_oom) {
            tt::SysvScopedWrLock l2(st->lock);
            if (res_ghs_oom) {
                for (auto git = st->global_resources.begin(); git != st->global_resources.end(); )
                    git = git->second.expired() ? st->global_resources.erase(git) : std::next(git);
            } else {
                for (UINT gh : res_ghs) {
                    auto git = st->global_resources.find(gh);
                    if (git != st->global_resources.end() && git->second.expired()) st->global_resources.erase(git);
                }
            }
            if (sync_ghs_oom) {
                for (auto git = st->global_syncs.begin(); git != st->global_syncs.end(); )
                    git = git->second.expired() ? st->global_syncs.erase(git) : std::next(git);
            } else {
                for (UINT gh : sync_ghs) {
                    auto git = st->global_syncs.find(gh);
                    if (git != st->global_syncs.end() && git->second.expired()) st->global_syncs.erase(git);
                }
            }
        }
    }
    kmt_aux_purge_device(hDevice);
    kmt_sync_mark_dead(st, dead_alives, dead_objs);
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTSetVidPnSourceOwner(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_SETVIDPNSOURCEOWNER d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    if (!d.hDevice) return KMT_STATUS_INVALID_PARAMETER;

    if (d.VidPnSourceCount == 0) {
        if (d.pType || d.pVidPnSourceId) return KMT_STATUS_INVALID_PARAMETER;
        kmt_state *st = kmt();
        if (!st) return KMT_STATUS_NO_MEMORY;
        tt::SysvScopedWrLock l(st->lock);
        if (!find_device_locked(st, d.hDevice)) return KMT_STATUS_INVALID_PARAMETER;
        vidpn_release_locked(st, d.hDevice);
        return KMT_STATUS_SUCCESS;
    }

    if (!d.pType || !d.pVidPnSourceId)
        return KMT_STATUS_INVALID_PARAMETER;
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)d.VidPnSourceCount, sizeof(UINT), &bytes))
        return KMT_STATUS_INVALID_PARAMETER;
    if (!tt_mem_readable(d.pType, bytes) || !tt_mem_readable(d.pVidPnSourceId, bytes))
        return KMT_STATUS_INVALID_PARAMETER;

    /* Snapshot caller arrays outside kmt_lock (no lock-held fault, no double-fetch TOCTOU). */
    tt::guest_array<UINT, 64> types(d.VidPnSourceCount), sources(d.VidPnSourceCount);
    if (!types.p || !sources.p) return KMT_STATUS_NO_MEMORY;
    if (!types.read(d.pType, d.VidPnSourceCount) || !sources.read(d.pVidPnSourceId, d.VidPnSourceCount))
        return KMT_STATUS_INVALID_PARAMETER;
    if (d.VidPnSourceCount <= 64u) {
        for (UINT i = 0; i < d.VidPnSourceCount; i++)
            for (UINT j = 0; j < i; j++)
                if (sources.p[i] == sources.p[j]) return KMT_STATUS_INVALID_PARAMETER;
    } else {
        tt::guest_array<UINT, 64> sorted(d.VidPnSourceCount);
        if (!sorted.p) return KMT_STATUS_NO_MEMORY;
        memcpy(sorted.p, sources.p, bytes);
        std::sort(sorted.p, sorted.p + d.VidPnSourceCount);
        for (UINT i = 1; i < d.VidPnSourceCount; i++)
            if (sorted.p[i] == sorted.p[i - 1]) return KMT_STATUS_INVALID_PARAMETER;
    }

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    tt::SysvScopedWrLock l(st->lock);
    kmt_device *dev = find_device_locked(st, d.hDevice);
    if (!dev) return KMT_STATUS_INVALID_PARAMETER;
    UINT need_add = 0;
    for (UINT i = 0; i < d.VidPnSourceCount; i++) {
        if (sources.p[i] >= dev->num_sources) return KMT_STATUS_INVALID_PARAMETER;
        if (NTSTATUS err = vidpn_check_locked(st, d.hDevice, dev->adapter_idx, sources.p[i], types.p[i]))
            return err;
        if (types.p[i] != VIDPN_UNOWNED) need_add++;
    }
    if (need_add && (need_add > SIZE_MAX - st->vidpn_owners.size() ||
                     !tt::try_vec_grow(st->vidpn_owners, st->vidpn_owners.size() + need_add)))
        return KMT_STATUS_NO_MEMORY;
    for (UINT i = 0; i < d.VidPnSourceCount; i++)
        if (!vidpn_set_locked(st, d.hDevice, dev->adapter_idx, sources.p[i], types.p[i]))
            return KMT_STATUS_NO_MEMORY;
    return KMT_STATUS_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCheckVidPnExclusiveOwnership(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_CHECKVIDPNEXCLUSIVEOWNERSHIP d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    if (!d.hAdapter) return KMT_STATUS_INVALID_PARAMETER;
    kmt_state *st = kmt_fast_ms();
    if (!st) return KMT_STATUS_NO_MEMORY;
    tt::ScopedRdLock l(st->lock);
    UINT adapter_idx = 0;
    bool found = false;
    for (const auto &e : st->adapters)
        if (e.handle == d.hAdapter) { adapter_idx = e.adapter_idx; found = true; break; }
    if (!found) return KMT_STATUS_INVALID_PARAMETER;
    for (const auto &o : st->vidpn_owners)
        if (o.device && o.adapter_idx == adapter_idx && o.source == d.VidPnSourceId && o.type == VIDPN_EXCLUSIVE)
            return KMT_STATUS_GRAPHICS_PRESENT_OCCLUDED;
    return KMT_STATUS_SUCCESS;
}

static WINAPI __attribute__((noinline, cold)) bool kmt_xwin_monitor_ms(HWND h, int *mon_out)
{
    tt_xwin_info xi;
    if (!tt_xwin_query(h, &xi)) return false;
    *mon_out = xi.monitor >= 0 ? xi.monitor : 0;
    return true;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCheckOcclusion(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_CHECKOCCLUSION d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    if (!d.hWnd) return KMT_STATUS_INVALID_PARAMETER;
    int mon = 0;
    tt_window *w = tt_window_get(d.hWnd);
    if (!w) {
        if (!kmt_xwin_monitor_ms(d.hWnd, &mon)) return KMT_STATUS_INVALID_PARAMETER;
    } else {
        if (w->destroyed) return KMT_STATUS_INVALID_PARAMETER;
        mon = window_monitor_ms(d.hWnd);
    }
    kmt_state *st = kmt_fast_ms();
    if (!st) return KMT_STATUS_NO_MEMORY;
    tt::ScopedRdLock l(st->lock);
    for (const auto &o : st->vidpn_owners)
        if (o.device && o.adapter_idx == 0 && o.source == (UINT)mon && o.type == VIDPN_EXCLUSIVE)
            return KMT_STATUS_GRAPHICS_PRESENT_OCCLUDED;
    return KMT_STATUS_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTSetQueuedLimit(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_SETQUEUEDLIMIT d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    if (d.Type != KMT_SET_QUEUEDLIMIT_PRESENT && d.Type != KMT_GET_QUEUEDLIMIT_PRESENT)
        return KMT_STATUS_INVALID_PARAMETER;
    if (d.Type == KMT_SET_QUEUEDLIMIT_PRESENT && d.QueuedPresentLimit > KMT_MAX_QUEUED_PRESENT_LIMIT)
        return KMT_STATUS_INVALID_PARAMETER;
    if (d.Type == KMT_GET_QUEUEDLIMIT_PRESENT && !tt_mem_writable(p, sizeof(KMT_SETQUEUEDLIMIT)))
        return KMT_STATUS_INVALID_PARAMETER;

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    if (d.Type == KMT_SET_QUEUEDLIMIT_PRESENT) {
        tt::ScopedWrLock l(st->lock);
        kmt_device *dev = find_device_locked(st, d.hDevice);
        if (!dev) return KMT_STATUS_INVALID_PARAMETER;
        dev->queued_present_limit = d.QueuedPresentLimit ? d.QueuedPresentLimit : KMT_DEFAULT_QUEUED_PRESENT_LIMIT;
        return KMT_STATUS_SUCCESS;
    }
    {
        tt::ScopedRdLock l(st->lock);
        kmt_device *dev = find_device_locked(st, d.hDevice);
        if (!dev) return KMT_STATUS_INVALID_PARAMETER;
        d.QueuedPresentLimit = dev->queued_present_limit;
    }
    return tt_poke_copy(p, &d, sizeof d) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
}

/* ---- adapter & memory queries ---- */

struct KMT_DISPLAYMODE {
    UINT Width;
    UINT Height;
    UINT Format;
    UINT IntegerRefreshRate;
    UINT RefreshRateNum;
    UINT RefreshRateDen;
    UINT ScanLineOrdering;
    UINT DisplayOrientation;
    UINT DisplayFixedOutput;
    UINT Flags;
};
static_assert(sizeof(KMT_DISPLAYMODE) == 40, "D3DKMT_DISPLAYMODE ABI");

static size_t kmt_build_display_modes(const tt_display_adapter &ad, UINT src_id, KMT_DISPLAYMODE *out, size_t cap)
{
    size_t n = 0;
    int mc = tt_wl_monitor_count();
    if (ad.num_sources > 0 && src_id >= ad.num_sources) return 0;
    if (ad.num_sources == 0 && src_id > 0) return 0;
    int mon_idx = (mc > 0 && (int)src_id < mc) ? (int)src_id : 0;
    tt_monitor *m = tt_wl_monitor(mon_idx);
    UINT nw = (m && m->emu_w > 0) ? (UINT)m->emu_w : (m && m->native_w > 0) ? (UINT)m->native_w : 1920u;
    UINT nh = (m && m->emu_h > 0) ? (UINT)m->emu_h : (m && m->native_h > 0) ? (UINT)m->native_h : 1080u;
    UINT rnum = (m && m->refresh_mhz > 0) ? (UINT)m->refresh_mhz : 60000u;
    UINT rden = 1000u;
    UINT rhz = (rnum + 500u) / 1000u;
    if (!rhz) rhz = 60u;

    auto push_mode = [&](UINT w, UINT h, UINT fmt, bool pref) {
        if (n >= cap) return;
        KMT_DISPLAYMODE dm = {};
        dm.Width = w;
        dm.Height = h;
        dm.Format = fmt;
        dm.IntegerRefreshRate = rhz;
        dm.RefreshRateNum = rnum;
        dm.RefreshRateDen = rden;
        dm.ScanLineOrdering = 1u;   /* D3DDDI_SCANLINEORDERING_PROGRESSIVE */
        dm.DisplayOrientation = 1u; /* D3DDDI_ROTATION_IDENTITY */
        dm.DisplayFixedOutput = 0u;
        dm.Flags = 1u /* ValidatedAgainstMonitorCaps */ | (pref ? (1u << 8) /* PreferredTiming */ : 0u);
        out[n++] = dm;
    };
    push_mode(nw, nh, 22u /* D3DDDIFMT_X8R8G8B8 */, true);
    push_mode(nw, nh, 21u /* D3DDDIFMT_A8R8G8B8 */, false);
    static const UINT std_res[][2] = { { 1920, 1080 }, { 1280, 720 }, { 1024, 768 }, { 800, 600 }, { 640, 480 } };
    for (const auto &r : std_res) {
        if (r[0] <= nw && r[1] <= nh && !(r[0] == nw && r[1] == nh))
            push_mode(r[0], r[1], 22u, false);
    }
    return n;
}

struct KmtHwmonCacheSlot {
    uint32_t seq = 0;       /* seqlock: odd = writing, even = stable */
    uint64_t at_100ns = 0;  /* 0 = uninitialized */
    UINT32 temp = 450u;
    UINT32 fan = 0u;
};
static constexpr UINT KMT_HWMON_SLOTS = 16u;
static constexpr uint64_t KMT_HWMON_TTL_100NS = 2000000ull; /* 200 ms monotonic TTL */
static KmtHwmonCacheSlot g_kmt_hwmon_cache[KMT_HWMON_SLOTS];
static pthread_mutex_t g_kmt_hwmon_mu = PTHREAD_MUTEX_INITIALIZER;

struct KMT_ADAPTER_PERFDATA {
    UINT32 PhysicalAdapterIndex;
    UINT32 _pad0;
    alignas(8) UINT64 MemoryFrequency;
    alignas(8) UINT64 MaxMemoryFrequency;
    alignas(8) UINT64 MaxMemoryFrequencyOC;
    alignas(8) UINT64 MemoryBandwidth;
    alignas(8) UINT64 PCIEBandwidth;
    UINT32 FanRPM;
    UINT32 Power;
    UINT32 Temperature;
    BYTE   PowerStateOverride;
    BYTE   _pad1[3];
};
static_assert(sizeof(KMT_ADAPTER_PERFDATA) == 64 && offsetof(KMT_ADAPTER_PERFDATA, Temperature) == 56, "D3DKMT_ADAPTER_PERFDATA ABI");

static bool kmt_read_sysfs_u64(const char *path, uint64_t *out, int *err_out = nullptr)
{
    int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { if (err_out) *err_out = errno; return false; }
    char buf[64] = {};
    ssize_t n = tt_read_some_fd(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) { if (err_out) *err_out = EIO; return false; }
    buf[n] = '\0';
    char *end = nullptr;
    unsigned long long v = strtoull(buf, &end, 10);
    if (end == buf) { if (err_out) *err_out = EINVAL; return false; }
    *out = (uint64_t)v;
    return true;
}

static WINAPI __attribute__((noinline, cold)) NTSTATUS kmt_query_adapter_info_slow(const KMT_QUERYADAPTERINFO *dp)
{
    KMT_QUERYADAPTERINFO d = *dp;
    kmt_adapter_entry ent;
    if (!kmt_find_open_adapter(d.hAdapter, &ent) || !d.pPrivateDriverData)
        return KMT_STATUS_INVALID_PARAMETER;
    const tt_display_adapter &ad = ent.ad;

    switch (d.Type) {
    case 0: /* KMTQAITYPE_UMDRIVERPRIVATE */ {
        if (!d.PrivateDriverDataSize) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, d.PrivateDriverDataSize)) return KMT_STATUS_INVALID_PARAMETER;
        if (__builtin_expect(tt_debug >= 2, 0))
            TT_TRACE("d3dkmt: QueryAdapterInfo UMDRIVERPRIVATE size=%u -> NOT_SUPPORTED\n", d.PrivateDriverDataSize);
        return KMT_STATUS_NOT_SUPPORTED;
    }
    case 1: /* KMTQAITYPE_UMDRIVERNAME */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_UMDFILENAMEINFO)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(KMT_UMDFILENAMEINFO))) return KMT_STATUS_INVALID_PARAMETER;
        KMT_UMDFILENAMEINFO info = {};
        if (!tt_peek_copy(&info.Version, d.pPrivateDriverData, sizeof info.Version)) return KMT_STATUS_INVALID_PARAMETER;
        if (info.Version >= 6 /* NUM_KMTUMDVERSIONS */) return KMT_STATUS_INVALID_PARAMETER;
        const char *dll = "C:\\Windows\\System32\\d3d12.dll";
        if (info.Version == 0) dll = "C:\\Windows\\System32\\d3d9.dll";
        else if (info.Version == 1) dll = "C:\\Windows\\System32\\d3d10.dll";
        else if (info.Version == 2) dll = "C:\\Windows\\System32\\d3d11.dll";
        else if (ad.ven == 0x1002) dll = TT_64 ? "C:\\Windows\\System32\\amdxc64.dll" : "C:\\Windows\\System32\\amdxc32.dll";
        kmt_utf8_to_wbuf(info.UmdFileName, MAX_PATH, dll);
        return tt_poke_copy(d.pPrivateDriverData, &info, sizeof info) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 2: /* KMTQAITYPE_UMOPENGLINFO */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_OPENGLINFO)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(KMT_OPENGLINFO))) return KMT_STATUS_INVALID_PARAMETER;
        KMT_OPENGLINFO info = {};
        kmt_utf8_to_wbuf(info.UMOpenglICDFileName, MAX_PATH, "opengl32.dll");
        info.Version = 5;
        info.Flags = 0;
        return tt_poke_copy(d.pPrivateDriverData, &info, sizeof info) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 3: /* KMTQAITYPE_GETSEGMENTSIZE */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_SEGMENTSIZEINFO)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(KMT_SEGMENTSIZEINFO))) return KMT_STATUS_INVALID_PARAMETER;
        KMT_SEGMENTSIZEINFO info = { ad.vram_total, 0, ad.shared_mem };
        return tt_poke_copy(d.pPrivateDriverData, &info, sizeof info) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 4:  /* KMTQAITYPE_ADAPTERGUID */
    case 52: /* KMTQAITYPE_ADAPTERGUID_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(GUID)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(GUID))) return KMT_STATUS_INVALID_PARAMETER;
        GUID g = kmt_adapter_guid(ad);
        return tt_poke_copy(d.pPrivateDriverData, &g, sizeof g) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 6:  /* KMTQAITYPE_ADAPTERADDRESS */
    case 53: /* KMTQAITYPE_ADAPTERADDRESS_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_ADAPTERADDRESS)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(KMT_ADAPTERADDRESS))) return KMT_STATUS_INVALID_PARAMETER;
        KMT_ADAPTERADDRESS addr = { ad.pci_bus, ad.pci_dev, ad.pci_func };
        return tt_poke_copy(d.pPrivateDriverData, &addr, sizeof addr) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 8:  /* KMTQAITYPE_ADAPTERREGISTRYINFO */
    case 54: /* KMTQAITYPE_ADAPTERREGISTRYINFO_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_ADAPTERREGISTRYINFO)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(KMT_ADAPTERREGISTRYINFO))) return KMT_STATUS_INVALID_PARAMETER;
        KMT_ADAPTERREGISTRYINFO *reg = (KMT_ADAPTERREGISTRYINFO *)calloc(1, sizeof *reg);
        if (!reg) return KMT_STATUS_NO_MEMORY;
        kmt_utf8_to_wbuf(reg->AdapterString, MAX_PATH, ad.name);
        kmt_utf8_to_wbuf(reg->ChipType, MAX_PATH, ad.name);
        kmt_utf8_to_wbuf(reg->BiosString, MAX_PATH, ad.name);
        kmt_utf8_to_wbuf(reg->DacType, MAX_PATH, "Internal DAC(400MHz)");
        bool ok = tt_poke_copy(d.pPrivateDriverData, reg, sizeof *reg);
        free(reg);
        return ok ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 9: /* KMTQAITYPE_CURRENTDISPLAYMODE */ {
        struct KMT_CURRENTDISPLAYMODE { UINT VidPnSourceId; KMT_DISPLAYMODE DisplayMode; };
        static_assert(sizeof(KMT_CURRENTDISPLAYMODE) == 44, "D3DKMT_CURRENTDISPLAYMODE ABI");
        if (d.PrivateDriverDataSize < sizeof(KMT_CURRENTDISPLAYMODE)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(KMT_CURRENTDISPLAYMODE))) return KMT_STATUS_INVALID_PARAMETER;
        KMT_CURRENTDISPLAYMODE cur = {};
        if (!tt_peek_copy(&cur.VidPnSourceId, d.pPrivateDriverData, sizeof cur.VidPnSourceId)) return KMT_STATUS_INVALID_PARAMETER;
        KMT_DISPLAYMODE modes[8];
        size_t nmodes = kmt_build_display_modes(ad, cur.VidPnSourceId, modes, 8);
        if (!nmodes) return KMT_STATUS_INVALID_PARAMETER;
        cur.DisplayMode = modes[0];
        return tt_poke_copy(d.pPrivateDriverData, &cur, sizeof cur) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 10: /* KMTQAITYPE_MODELIST */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_DISPLAYMODE)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, d.PrivateDriverDataSize)) return KMT_STATUS_INVALID_PARAMETER;
        KMT_DISPLAYMODE modes[8];
        size_t nmodes = kmt_build_display_modes(ad, 0, modes, 8);
        if (!nmodes) return KMT_STATUS_INVALID_PARAMETER;
        size_t cap = d.PrivateDriverDataSize / sizeof(KMT_DISPLAYMODE);
        size_t n = std::min(cap, nmodes);
        size_t copy_bytes = n * sizeof(KMT_DISPLAYMODE);
        if (!tt_poke_copy(d.pPrivateDriverData, modes, copy_bytes)) return KMT_STATUS_INVALID_PARAMETER;
        if (d.PrivateDriverDataSize > copy_bytes &&
            !tt_poke_zero((BYTE *)d.pPrivateDriverData + copy_bytes, d.PrivateDriverDataSize - copy_bytes))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    case 11: /* KMTQAITYPE_CHECKDRIVERUPDATESTATUS */
    case 55: /* KMTQAITYPE_CHECKDRIVERUPDATESTATUS_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(BOOL)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(BOOL))) return KMT_STATUS_INVALID_PARAMETER;
        BOOL updating = FALSE;
        return tt_poke_copy(d.pPrivateDriverData, &updating, sizeof updating) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 13: /* KMTQAITYPE_DRIVERVERSION */
    case 56: /* KMTQAITYPE_DRIVERVERSION_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(UINT)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(UINT))) return KMT_STATUS_INVALID_PARAMETER;
        UINT ver = KMT_DRIVERVERSION_WDDM_3_1;
        return tt_poke_copy(d.pPrivateDriverData, &ver, sizeof ver) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 15: /* KMTQAITYPE_ADAPTERTYPE */
    case 57: /* KMTQAITYPE_ADAPTERTYPE_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(UINT)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(UINT))) return KMT_STATUS_INVALID_PARAMETER;
        UINT val = 1u /* RenderSupported */ | (1u << 8) /* ACGSupported */;
        if (ad.num_sources > 0) val |= (1u << 1) /* DisplaySupported */;
        if (!ad.pci && ad.ven == TT_DISPLAY_FALLBACK_VEN) val |= (1u << 2) /* SoftwareDevice */;
        if (ent.adapter_idx == 0) val |= (1u << 3) /* PostDevice */;
        if (ad.integrated) val |= (1u << 5) /* HybridIntegrated */;
        else if (ent.has_integrated_peer) val |= (1u << 4) /* HybridDiscrete */;
        return tt_poke_copy(d.pPrivateDriverData, &val, sizeof val) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 17: /* KMTQAITYPE_WDDM_1_2_CAPS */
    case 58: /* KMTQAITYPE_WDDM_1_2_CAPS_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_WDDM_1_2_CAPS)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(KMT_WDDM_1_2_CAPS))) return KMT_STATUS_INVALID_PARAMETER;
        KMT_WDDM_1_2_CAPS caps = { 100 /* DMA_BUFFER */, 100 /* DMA_BUFFER */, 0x1DFu };
        return tt_poke_copy(d.pPrivateDriverData, &caps, sizeof caps) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 18: /* KMTQAITYPE_UMD_DRIVER_VERSION */
    case 49: /* KMTQAITYPE_KMD_DRIVER_VERSION */ {
        if (d.PrivateDriverDataSize < sizeof(ULONGLONG)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(ULONGLONG))) return KMT_STATUS_INVALID_PARAMETER;
        ULONGLONG ver = TT_DISPLAY_DRIVER_VERSION;
        return tt_poke_copy(d.pPrivateDriverData, &ver, sizeof ver) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 22: /* KMTQAITYPE_WDDM_1_3_CAPS */
    case 59: /* KMTQAITYPE_WDDM_1_3_CAPS_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(UINT)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(UINT))) return KMT_STATUS_INVALID_PARAMETER;
        UINT caps = (1u << 4) /* SupportVirtualModes */;
        if (ad.integrated) caps |= (1u << 1) /* IsHybridIntegratedGPU */;
        else if (ent.has_integrated_peer) caps |= (1u << 2) /* IsHybridDiscreteGPU */;
        return tt_poke_copy(d.pPrivateDriverData, &caps, sizeof caps) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 24: /* KMTQAITYPE_WDDM_2_0_CAPS */ {
        if (d.PrivateDriverDataSize < sizeof(UINT)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(UINT))) return KMT_STATUS_INVALID_PARAMETER;
        /* Support64BitAtomics (0) | GpuMmuSupported (1) | SupportContextlessPresent (4) */
        UINT caps = 0x13u;
        return tt_poke_copy(d.pPrivateDriverData, &caps, sizeof caps) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 30: /* KMTQAITYPE_PHYSICALADAPTERCOUNT */ {
        if (d.PrivateDriverDataSize < sizeof(UINT)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(UINT))) return KMT_STATUS_INVALID_PARAMETER;
        UINT count = 1;
        return tt_poke_copy(d.pPrivateDriverData, &count, sizeof count) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 31: /* KMTQAITYPE_PHYSICALADAPTERDEVICEIDS */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_QUERY_DEVICE_IDS)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(KMT_QUERY_DEVICE_IDS))) return KMT_STATUS_INVALID_PARAMETER;
        KMT_QUERY_DEVICE_IDS ids = {};
        if (!tt_peek_copy(&ids.PhysicalAdapterIndex, d.pPrivateDriverData, sizeof ids.PhysicalAdapterIndex)) return KMT_STATUS_INVALID_PARAMETER;
        if (ids.PhysicalAdapterIndex != 0) return KMT_STATUS_INVALID_PARAMETER;
        ids.VendorID = ad.ven;
        ids.DeviceID = ad.dev;
        ids.SubVendorID = ad.sven;
        ids.SubSystemID = ad.sdev;
        ids.RevisionID = ad.rev;
        ids.BusType = ad.pci ? 5u /* PCIe */ : 0u;
        return tt_poke_copy(d.pPrivateDriverData, &ids, sizeof ids) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 60: /* KMTQAITYPE_QUERY_ADAPTER_UNIQUE_GUID */ {
        if (d.PrivateDriverDataSize < 40 * sizeof(WCHAR)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, 40 * sizeof(WCHAR))) return KMT_STATUS_INVALID_PARAMETER;
        char buf[40];
        tt_display_video_guid_fmt(buf, sizeof buf, ad.hash, ad.ven, ad.dev, ad.sven, ad.sdev, ad.rev);
        WCHAR wbuf[40] = {};
        kmt_utf8_to_wbuf(wbuf, 40, buf);
        return tt_poke_copy(d.pPrivateDriverData, wbuf, sizeof wbuf) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 48: /* KMTQAITYPE_QUERYREGISTRY */ {
        struct KMT_QUERYREGISTRY_INFO {
            UINT      QueryType;            /* 0=SERVICEKEY, 1=ADAPTERKEY, 2=DRIVERSTOREPATH, 3=DRIVERIMAGEPATH */
            UINT      QueryFlags;
            WCHAR     ValueName[MAX_PATH];
            ULONG     ValueType;
            ULONG     PhysicalAdapterIndex;
            ULONG     OutputValueSize;
            UINT      Status;               /* 0=SUCCESS, 1=BUFFER_OVERFLOW, 2=FAIL */
            ULONGLONG OutputQword;          /* union OutputDword/OutputQword/OutputString/OutputBinary */
        };
        static_assert(offsetof(KMT_QUERYREGISTRY_INFO, OutputQword) == 0x220 && sizeof(KMT_QUERYREGISTRY_INFO) == 0x228,
                      "D3DDDI_QUERYREGISTRY_INFO ABI");
        constexpr ULONG hdr_sz = (ULONG)offsetof(KMT_QUERYREGISTRY_INFO, OutputQword);
        if (d.PrivateDriverDataSize < sizeof(KMT_QUERYREGISTRY_INFO)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, d.PrivateDriverDataSize)) return KMT_STATUS_INVALID_PARAMETER;
        KMT_QUERYREGISTRY_INFO info = {};
        if (!tt_peek_copy(&info, d.pPrivateDriverData, hdr_sz)) return KMT_STATUS_INVALID_PARAMETER;
        if (info.PhysicalAdapterIndex != 0 || info.QueryType >= 4) return KMT_STATUS_INVALID_PARAMETER;
        ULONG avail = d.PrivateDriverDataSize - hdr_sz;
        auto finish_out = [&](ULONG vtype, const void *data, ULONG sz) -> NTSTATUS {
            info.ValueType = vtype;
            info.OutputValueSize = sz;
            if (sz > avail) {
                info.Status = 1; /* D3DDDI_QUERYREGISTRY_STATUS_BUFFER_OVERFLOW */
                return tt_poke_copy(d.pPrivateDriverData, &info, hdr_sz) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
            }
            info.Status = 0; /* D3DDDI_QUERYREGISTRY_STATUS_SUCCESS */
            if (sz && data && !tt_poke_copy((BYTE *)d.pPrivateDriverData + hdr_sz, data, sz))
                return KMT_STATUS_INVALID_PARAMETER;
            return tt_poke_copy(d.pPrivateDriverData, &info, hdr_sz) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
        };
        auto finish_wstr = [&](const char *utf8) -> NTSTATUS {
            WCHAR tmp[MAX_PATH];
            kmt_utf8_to_wbuf(tmp, MAX_PATH, utf8);
            ULONG n = (ULONG)(tt_wcslen(tmp) + 1) * (ULONG)sizeof(WCHAR);
            return finish_out(1 /* REG_SZ */, tmp, n);
        };
        const char *drv_sys = ad.ven == 0x10DE ? "nvlddmkm.sys" : ad.ven == 0x1002 ? "amdkmdag.sys" :
                              ad.ven == 0x8086 ? "igdkmd64.sys" : "BasicDisplay.sys";
        const char *drv_svc = ad.ven == 0x10DE ? "nvlddmkm" : ad.ven == 0x1002 ? "amdkmdag" :
                              ad.ven == 0x8086 ? "igfx" : "BasicDisplay";
        if (info.QueryType == 2 /* D3DDDI_QUERYREGISTRY_DRIVERSTOREPATH */) {
            return finish_wstr(TT_64
                ? "C:\\Windows\\System32\\DriverStore\\FileRepository\\display.inf_amd64_0000000000000000"
                : "C:\\Windows\\System32\\DriverStore\\FileRepository\\display.inf_x86_0000000000000000");
        }
        if (info.QueryType == 3 /* D3DDDI_QUERYREGISTRY_DRIVERIMAGEPATH */) {
            char path[MAX_PATH];
            snprintf(path, sizeof path, "C:\\Windows\\System32\\drivers\\%s", drv_sys);
            return finish_wstr(path);
        }
        /* ADAPTERKEY (1) / SERVICEKEY (0): read ValueName from the adapter's registry key. */
        WCHAR vname[MAX_PATH + 1];
        memcpy(vname, info.ValueName, sizeof info.ValueName);
        vname[MAX_PATH] = 0;
        typedef LONG (WINAPI *reg_open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
        typedef LONG (WINAPI *reg_query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
        typedef LONG (WINAPI *reg_close_t)(HANDLE);
        auto fn_open  = (reg_open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
        auto fn_query = (reg_query_t)tt_builtin_lookup("advapi32", "RegQueryValueExW");
        auto fn_close = (reg_close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
        char subkeys[2][256];
        size_t nsubkeys = 0;
        if (info.QueryType == 1 /* D3DDDI_QUERYREGISTRY_ADAPTERKEY */) {
            char guid[40];
            tt_display_video_guid_fmt(guid, sizeof guid, ad.hash, ad.ven, ad.dev, ad.sven, ad.sdev, ad.rev);
            snprintf(subkeys[nsubkeys++], sizeof subkeys[0],
                     "SYSTEM\\CurrentControlSet\\Control\\Video\\%s\\0000", guid);
            snprintf(subkeys[nsubkeys++], sizeof subkeys[0],
                     "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000");
        } else {
            snprintf(subkeys[nsubkeys++], sizeof subkeys[0],
                     "SYSTEM\\CurrentControlSet\\Services\\%s", drv_svc);
        }
        if (fn_open && fn_query && fn_close) {
            for (size_t si = 0; si < nsubkeys; si++) {
                WCHAR wsk[MAX_PATH];
                kmt_utf8_to_wbuf(wsk, MAX_PATH, subkeys[si]);
                HANDLE hk = nullptr;
                if (fn_open((HANDLE)(uintptr_t)0x80000002u /* HKEY_LOCAL_MACHINE */, wsk, 0, 0x20019 /* KEY_READ */, &hk) != 0 || !hk)
                    continue;
                DWORD rtype = 0, rsz = 0;
                LONG rc = fn_query(hk, vname, nullptr, &rtype, nullptr, &rsz);
                if (rc == 0) {
                    if (rsz > avail) {
                        fn_close(hk);
                        return finish_out(rtype, nullptr, rsz);
                    }
                    size_t alloc_sz = rsz ? rsz : 1;
                    std::unique_ptr<BYTE, decltype(&free)> rbuf((BYTE *)malloc(alloc_sz), &free);
                    if (!rbuf) {
                        fn_close(hk);
                        return KMT_STATUS_NO_MEMORY;
                    }
                    DWORD rsz2 = rsz;
                    rc = fn_query(hk, vname, nullptr, &rtype, rbuf.get(), &rsz2);
                    fn_close(hk);
                    if (rc == 0) return finish_out(rtype, rbuf.get(), rsz2);
                    continue;
                }
                fn_close(hk);
            }
        }
        info.Status = 2; /* D3DDDI_QUERYREGISTRY_STATUS_FAIL */
        info.OutputValueSize = 0;
        return tt_poke_copy(d.pPrivateDriverData, &info, hdr_sz) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 61: /* KMTQAITYPE_NODEPERFDATA */ {
        struct KMT_NODE_PERFDATA {
            UINT32 NodeOrdinal;
            UINT32 PhysicalAdapterIndex;
            alignas(8) UINT64 Frequency;
            alignas(8) UINT64 MaxFrequency;
            alignas(8) UINT64 MaxFrequencyOC;
            UINT32 Voltage;
            UINT32 VoltageMax;
            UINT32 VoltageMaxOC;
            UINT32 _pad;
            alignas(8) UINT64 MaxTransitionLatency;
        };
        static_assert(sizeof(KMT_NODE_PERFDATA) == 56 && offsetof(KMT_NODE_PERFDATA, MaxTransitionLatency) == 48, "D3DKMT_NODE_PERFDATA ABI");
        if (d.PrivateDriverDataSize < sizeof(KMT_NODE_PERFDATA)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(KMT_NODE_PERFDATA))) return KMT_STATUS_INVALID_PARAMETER;
        KMT_NODE_PERFDATA np = {};
        if (!tt_peek_copy(&np, d.pPrivateDriverData, 8)) return KMT_STATUS_INVALID_PARAMETER;
        if (np.PhysicalAdapterIndex != 0) return KMT_STATUS_INVALID_PARAMETER;
        np.Frequency = 1200000000ULL;
        np.MaxFrequency = 2000000000ULL;
        np.MaxFrequencyOC = 2000000000ULL;
        np.Voltage = 1000u;
        np.VoltageMax = 1150u;
        np.VoltageMaxOC = 1150u;
        np.MaxTransitionLatency = 10000ULL;
        return tt_poke_copy(d.pPrivateDriverData, &np, sizeof np) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 62: /* KMTQAITYPE_ADAPTERPERFDATA */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_ADAPTER_PERFDATA)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(KMT_ADAPTER_PERFDATA))) return KMT_STATUS_INVALID_PARAMETER;
        KMT_ADAPTER_PERFDATA ap = {};
        if (!tt_peek_copy(&ap.PhysicalAdapterIndex, d.pPrivateDriverData, sizeof ap.PhysicalAdapterIndex)) return KMT_STATUS_INVALID_PARAMETER;
        if (ap.PhysicalAdapterIndex != 0) return KMT_STATUS_INVALID_PARAMETER;
        ap.MemoryFrequency = 1000000000ULL;
        ap.MaxMemoryFrequency = 2000000000ULL;
        ap.MaxMemoryFrequencyOC = 2000000000ULL;
        ap.MemoryBandwidth = 0;
        ap.PCIEBandwidth = 0;
        ap.FanRPM = 0;
        ap.Power = 0;
        ap.Temperature = 450u; /* 45.0 C in deci-Celsius */
        if (ad.pci && ad.sysfs_dev[0]) {
            bool paths_changed = false;
            if (!ent.hwmon_probed) {
                char hwdir[288];
                snprintf(hwdir, sizeof hwdir, "%s/hwmon", ad.sysfs_dev);
                DIR *d_hw = opendir(hwdir);
                if (d_hw) {
                    struct dirent *de;
                    while ((de = tt_readdir(d_hw)) != nullptr) {
                        if (strncmp(de->d_name, "hwmon", 5) != 0) continue;
                        char p_temp[384], p_fan[384];
                        snprintf(p_temp, sizeof p_temp, "%s/%s/temp1_input", hwdir, de->d_name);
                        snprintf(p_fan, sizeof p_fan, "%s/%s/fan1_input", hwdir, de->d_name);
                        if (access(p_temp, R_OK) == 0) memcpy(ent.hwmon_temp, p_temp, sizeof ent.hwmon_temp);
                        if (access(p_fan, R_OK) == 0) memcpy(ent.hwmon_fan, p_fan, sizeof ent.hwmon_fan);
                        break;
                    }
                    closedir(d_hw);
                }
                ent.hwmon_probed = true;
                paths_changed = true;
            }
            if (ent.hwmon_temp[0]) {
                uint64_t val = 0;
                int err = 0;
                if (kmt_read_sysfs_u64(ent.hwmon_temp, &val, &err)) {
                    if (val > 0 && val < 200000) ap.Temperature = (UINT32)(val / 100);
                } else if (err == ENOENT) {
                    ent.hwmon_temp[0] = '\0';
                    paths_changed = true;
                }
            }
            if (ent.hwmon_fan[0]) {
                uint64_t val = 0;
                int err = 0;
                if (kmt_read_sysfs_u64(ent.hwmon_fan, &val, &err)) {
                    if (val <= UINT32_MAX) ap.FanRPM = (UINT32)val;
                } else if (err == ENOENT) {
                    ent.hwmon_fan[0] = '\0';
                    paths_changed = true;
                }
            }
            if (paths_changed) {
                if (kmt_state *st = kmt()) {
                    tt::SysvScopedWrLock l(st->lock);
                    for (auto &ae : st->adapters) {
                        if (ae.handle == d.hAdapter) {
                            ae.hwmon_probed = true;
                            memcpy(ae.hwmon_temp, ent.hwmon_temp, sizeof ae.hwmon_temp);
                            memcpy(ae.hwmon_fan, ent.hwmon_fan, sizeof ae.hwmon_fan);
                            break;
                        }
                    }
                }
            }
        }
        if (ent.adapter_idx < KMT_HWMON_SLOTS) {
            uint64_t now = tt_qpc_fast_100ns();
            if (!now) now = 1u;
            tt::SysvScopedLock hl(g_kmt_hwmon_mu);
            KmtHwmonCacheSlot &slot = g_kmt_hwmon_cache[ent.adapter_idx];
            uint32_t s = __atomic_load_n(&slot.seq, __ATOMIC_RELAXED);
            __atomic_store_n(&slot.seq, s + 1u, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            __atomic_store_n(&slot.temp, ap.Temperature, __ATOMIC_RELAXED);
            __atomic_store_n(&slot.fan, ap.FanRPM, __ATOMIC_RELAXED);
            __atomic_store_n(&slot.at_100ns, now, __ATOMIC_RELAXED);
            __atomic_store_n(&slot.seq, s + 2u, __ATOMIC_RELEASE);
        }
        return tt_poke_copy(d.pPrivateDriverData, &ap, sizeof ap) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 63: /* KMTQAITYPE_ADAPTERPERFDATA_CAPS */ {
        struct KMT_ADAPTER_PERFDATACAPS {
            UINT32 PhysicalAdapterIndex;
            UINT32 _pad0;
            alignas(8) UINT64 MaxMemoryBandwidth;
            alignas(8) UINT64 MaxPCIEBandwidth;
            UINT32 MaxFanRPM;
            UINT32 TemperatureMax;
            UINT32 TemperatureWarning;
            UINT32 _pad1;
        };
        static_assert(sizeof(KMT_ADAPTER_PERFDATACAPS) == 40 && offsetof(KMT_ADAPTER_PERFDATACAPS, TemperatureWarning) == 32, "D3DKMT_ADAPTER_PERFDATACAPS ABI");
        if (d.PrivateDriverDataSize < sizeof(KMT_ADAPTER_PERFDATACAPS)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(KMT_ADAPTER_PERFDATACAPS))) return KMT_STATUS_INVALID_PARAMETER;
        KMT_ADAPTER_PERFDATACAPS caps = {};
        if (!tt_peek_copy(&caps.PhysicalAdapterIndex, d.pPrivateDriverData, sizeof caps.PhysicalAdapterIndex)) return KMT_STATUS_INVALID_PARAMETER;
        if (caps.PhysicalAdapterIndex != 0) return KMT_STATUS_INVALID_PARAMETER;
        caps.MaxMemoryBandwidth = 256000000000ULL;
        caps.MaxPCIEBandwidth = 16000000000ULL;
        caps.MaxFanRPM = 3500u;
        caps.TemperatureMax = 1050u;     /* 105.0 C */
        caps.TemperatureWarning = 900u;  /* 90.0 C */
        return tt_poke_copy(d.pPrivateDriverData, &caps, sizeof caps) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 64: /* KMTQAITYPE_GPUVERSION */ {
        struct KMT_GPUVERSION {
            UINT32 PhysicalAdapterIndex;
            WCHAR  BiosVersion[32];
            WCHAR  GpuArchitecture[32];
        };
        static_assert(sizeof(KMT_GPUVERSION) == 132, "D3DKMT_GPUVERSION ABI");
        if (d.PrivateDriverDataSize < sizeof(KMT_GPUVERSION)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(KMT_GPUVERSION))) return KMT_STATUS_INVALID_PARAMETER;
        KMT_GPUVERSION gv = {};
        if (!tt_peek_copy(&gv.PhysicalAdapterIndex, d.pPrivateDriverData, sizeof gv.PhysicalAdapterIndex)) return KMT_STATUS_INVALID_PARAMETER;
        if (gv.PhysicalAdapterIndex != 0) return KMT_STATUS_INVALID_PARAMETER;
        kmt_utf8_to_wbuf(gv.BiosVersion, 32, "Titania-VBIOS-1.0");
        kmt_utf8_to_wbuf(gv.GpuArchitecture, 32, ad.name[0] ? ad.name : "WDDM-3.1");
        return tt_poke_copy(d.pPrivateDriverData, &gv, sizeof gv) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 65: /* KMTQAITYPE_DRIVER_DESCRIPTION */
    case 66: /* KMTQAITYPE_DRIVER_DESCRIPTION_RENDER */ {
        if (d.PrivateDriverDataSize < 4096 * sizeof(WCHAR)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, 4096 * sizeof(WCHAR))) return KMT_STATUS_INVALID_PARAMETER;
        WCHAR *wbuf = (WCHAR *)calloc(4096, sizeof(WCHAR));
        if (!wbuf) return KMT_STATUS_NO_MEMORY;
        kmt_utf8_to_wbuf(wbuf, 4096, ad.name);
        bool ok = tt_poke_copy(d.pPrivateDriverData, wbuf, 4096 * sizeof(WCHAR));
        free(wbuf);
        return ok ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 45: /* KMTQAITYPE_WDDM_2_4_CAPS */
    case 46: /* KMTQAITYPE_WDDM_2_5_CAPS */
    case 68: /* KMTQAITYPE_WDDM_2_6_CAPS */
    case 70: /* KMTQAITYPE_WDDM_2_7_CAPS */
    case 75: /* KMTQAITYPE_WDDM_2_9_CAPS */
    case 77: /* KMTQAITYPE_WDDM_3_0_CAPS */
    case 80: /* KMTQAITYPE_WDDM_3_1_CAPS */
    case 85: /* KMTQAITYPE_WDDM_3_2_CAPS */ {
        if (d.PrivateDriverDataSize < sizeof(UINT)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt_mem_writable(d.pPrivateDriverData, sizeof(UINT))) return KMT_STATUS_INVALID_PARAMETER;
        UINT caps = 0;
        return tt_poke_copy(d.pPrivateDriverData, &caps, sizeof caps) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    default:
        if (__builtin_expect(tt_debug >= 2, 0))
            TT_TRACE("d3dkmt: QueryAdapterInfo unhandled type %u\n", d.Type);
        return KMT_STATUS_NOT_IMPLEMENTED;
    }
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTQueryAdapterInfo(void *p)
{
    NTSTATUS pst = 0;
    KMT_QUERYADAPTERINFO d;
    if (__builtin_expect(!p || !tt_probe_read_val((const KMT_QUERYADAPTERINFO *)p, &d, &pst), 0))
        return KMT_STATUS_INVALID_PARAMETER;
    if (__builtin_expect(!d.pPrivateDriverData, 0)) return KMT_STATUS_INVALID_PARAMETER;
    kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!st, 0)) return kmt_query_adapter_info_slow(&d);
    kmt_fast_adapter fa{};
    bool found = false;
    {
        KmtFastRdGuard l(st->fast_lock);
        if (const kmt_fast_adapter *a = kmt_fast_find_adapter(st, d.hAdapter)) {
            fa = *a;
            found = true;
        }
    }
    if (__builtin_expect(!found, 0)) return kmt_query_adapter_info_slow(&d);
    switch (d.Type) {
    case 3: /* KMTQAITYPE_GETSEGMENTSIZE */ {
        KMT_SEGMENTSIZEINFO info = { fa.vram_total, 0, fa.shared_mem };
        if (d.PrivateDriverDataSize < sizeof(info) || !tt_probe_write_val((KMT_SEGMENTSIZEINFO *)d.pPrivateDriverData, info, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    case 4:  /* KMTQAITYPE_ADAPTERGUID */
    case 52: /* KMTQAITYPE_ADAPTERGUID_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(GUID) || !tt_probe_write_val((GUID *)d.pPrivateDriverData, fa.guid, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    case 6:  /* KMTQAITYPE_ADAPTERADDRESS */
    case 53: /* KMTQAITYPE_ADAPTERADDRESS_RENDER */ {
        KMT_ADAPTERADDRESS addr = { fa.pci_bus, fa.pci_dev, fa.pci_func };
        if (d.PrivateDriverDataSize < sizeof(addr) || !tt_probe_write_val((KMT_ADAPTERADDRESS *)d.pPrivateDriverData, addr, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    case 11: /* KMTQAITYPE_CHECKDRIVERUPDATESTATUS */
    case 55: /* KMTQAITYPE_CHECKDRIVERUPDATESTATUS_RENDER */ {
        BOOL updating = FALSE;
        if (d.PrivateDriverDataSize < sizeof(updating) || !tt_probe_write_val((BOOL *)d.pPrivateDriverData, updating, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    case 13: /* KMTQAITYPE_DRIVERVERSION */
    case 56: /* KMTQAITYPE_DRIVERVERSION_RENDER */ {
        UINT ver = KMT_DRIVERVERSION_WDDM_3_1;
        if (d.PrivateDriverDataSize < sizeof(ver) || !tt_probe_write_val((UINT *)d.pPrivateDriverData, ver, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    case 15: /* KMTQAITYPE_ADAPTERTYPE */
    case 57: /* KMTQAITYPE_ADAPTERTYPE_RENDER */ {
        UINT val = 1u /* RenderSupported */ | (1u << 8) /* ACGSupported */;
        if (fa.num_sources > 0) val |= (1u << 1) /* DisplaySupported */;
        if (!fa.pci && fa.ven == TT_DISPLAY_FALLBACK_VEN) val |= (1u << 2) /* SoftwareDevice */;
        if (fa.adapter_idx == 0) val |= (1u << 3) /* PostDevice */;
        if (fa.integrated) val |= (1u << 5) /* HybridIntegrated */;
        else if (fa.has_integrated_peer) val |= (1u << 4) /* HybridDiscrete */;
        if (d.PrivateDriverDataSize < sizeof(val) || !tt_probe_write_val((UINT *)d.pPrivateDriverData, val, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    case 17: /* KMTQAITYPE_WDDM_1_2_CAPS */
    case 58: /* KMTQAITYPE_WDDM_1_2_CAPS_RENDER */ {
        KMT_WDDM_1_2_CAPS caps = { 100 /* DMA_BUFFER */, 100 /* DMA_BUFFER */, 0x1DFu };
        if (d.PrivateDriverDataSize < sizeof(caps) || !tt_probe_write_val((KMT_WDDM_1_2_CAPS *)d.pPrivateDriverData, caps, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    case 18: /* KMTQAITYPE_UMD_DRIVER_VERSION */
    case 49: /* KMTQAITYPE_KMD_DRIVER_VERSION */ {
        ULONGLONG ver = TT_DISPLAY_DRIVER_VERSION;
        if (d.PrivateDriverDataSize < sizeof(ver) || !tt_probe_write_val((ULONGLONG *)d.pPrivateDriverData, ver, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    case 22: /* KMTQAITYPE_WDDM_1_3_CAPS */
    case 59: /* KMTQAITYPE_WDDM_1_3_CAPS_RENDER */ {
        UINT caps = (1u << 4) /* SupportVirtualModes */;
        if (fa.integrated) caps |= (1u << 1) /* IsHybridIntegratedGPU */;
        else if (fa.has_integrated_peer) caps |= (1u << 2) /* IsHybridDiscreteGPU */;
        if (d.PrivateDriverDataSize < sizeof(caps) || !tt_probe_write_val((UINT *)d.pPrivateDriverData, caps, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    case 24: /* KMTQAITYPE_WDDM_2_0_CAPS */ {
        UINT caps = 0x13u;
        if (d.PrivateDriverDataSize < sizeof(caps) || !tt_probe_write_val((UINT *)d.pPrivateDriverData, caps, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    case 30: /* KMTQAITYPE_PHYSICALADAPTERCOUNT */ {
        UINT count = 1;
        if (d.PrivateDriverDataSize < sizeof(count) || !tt_probe_write_val((UINT *)d.pPrivateDriverData, count, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    case 31: /* KMTQAITYPE_PHYSICALADAPTERDEVICEIDS */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_QUERY_DEVICE_IDS) || !tt_probe_write_range(d.pPrivateDriverData, sizeof(KMT_QUERY_DEVICE_IDS), &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        KMT_QUERY_DEVICE_IDS ids = {};
        if (!tt_probe_read_val((const UINT *)d.pPrivateDriverData, &ids.PhysicalAdapterIndex, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        if (ids.PhysicalAdapterIndex != 0) return KMT_STATUS_INVALID_PARAMETER;
        ids.VendorID = fa.ven;
        ids.DeviceID = fa.dev;
        ids.SubVendorID = fa.sven;
        ids.SubSystemID = fa.sdev;
        ids.RevisionID = fa.rev;
        ids.BusType = fa.pci ? 5u /* PCIe */ : 0u;
        return tt_probe_write_val((KMT_QUERY_DEVICE_IDS *)d.pPrivateDriverData, ids, &pst)
            ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
    }
    case 62: /* KMTQAITYPE_ADAPTERPERFDATA */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_ADAPTER_PERFDATA) ||
            !tt_probe_write_range(d.pPrivateDriverData, sizeof(KMT_ADAPTER_PERFDATA), &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        UINT32 pad_idx = 0;
        if (!tt_probe_read_val((const UINT32 *)d.pPrivateDriverData, &pad_idx, &pst) || pad_idx != 0)
            return KMT_STATUS_INVALID_PARAMETER;
        if (fa.adapter_idx < KMT_HWMON_SLOTS) {
            const KmtHwmonCacheSlot &slot = g_kmt_hwmon_cache[fa.adapter_idx];
            uint32_t s1 = __atomic_load_n(&slot.seq, __ATOMIC_ACQUIRE);
            if (!(s1 & 1u)) {
                uint64_t at = __atomic_load_n(&slot.at_100ns, __ATOMIC_RELAXED);
                UINT32 temp = __atomic_load_n(&slot.temp, __ATOMIC_RELAXED);
                UINT32 fan = __atomic_load_n(&slot.fan, __ATOMIC_RELAXED);
                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                uint32_t s2 = __atomic_load_n(&slot.seq, __ATOMIC_RELAXED);
                if (s1 == s2 && at != 0) {
                    uint64_t now = tt_qpc_fast_100ns();
                    if (now - at < KMT_HWMON_TTL_100NS) {
                        KMT_ADAPTER_PERFDATA ap = {};
                        ap.MemoryFrequency = 1000000000ULL;
                        ap.MaxMemoryFrequency = 2000000000ULL;
                        ap.MaxMemoryFrequencyOC = 2000000000ULL;
                        ap.FanRPM = fan;
                        ap.Temperature = temp;
                        return tt_probe_write_val((KMT_ADAPTER_PERFDATA *)d.pPrivateDriverData, ap, &pst)
                            ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
                    }
                }
            }
        }
        return kmt_query_adapter_info_slow(&d);
    }
    case 70: /* KMTQAITYPE_WDDM_2_7_CAPS */
    case 75: /* KMTQAITYPE_WDDM_2_9_CAPS */
    case 77: /* KMTQAITYPE_WDDM_3_0_CAPS */
    case 80: /* KMTQAITYPE_WDDM_3_1_CAPS */
    case 85: /* KMTQAITYPE_WDDM_3_2_CAPS */ {
        UINT caps = 0;
        if (d.PrivateDriverDataSize < sizeof(caps) || !tt_probe_write_val((UINT *)d.pPrivateDriverData, caps, &pst))
            return KMT_STATUS_INVALID_PARAMETER;
        return KMT_STATUS_SUCCESS;
    }
    default:
        return kmt_query_adapter_info_slow(&d);
    }
}

static WINAPI TT_NOSP __attribute__((noinline)) NTSTATUS kmt_validate_process_ms(HANDLE h, bool require_query_info)
{
    return kmt_validate_process(h, require_query_info);
}

static WINAPI __attribute__((noinline, cold)) NTSTATUS kmt_query_video_memory_info_slow(KMT_QUERYVIDEOMEMORYINFO *d, void *p)
{
    kmt_adapter_entry ent;
    if (!kmt_find_open_adapter(d->hAdapter, &ent)) return KMT_STATUS_INVALID_PARAMETER;
    if (d->MemorySegmentGroup == 0) {
        d->Budget = ent.ad.vram_total;
        d->CurrentUsage = tt_display_adapter_vram_used(ent.ad);
    } else {
        d->Budget = ent.ad.shared_mem;
        d->CurrentUsage = 0;
    }
    d->CurrentReservation = 0;
    d->AvailableForReservation = d->Budget / 2;
    return tt_poke_copy(p, d, sizeof *d) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
}

extern "C" WINAPI uint64_t tt_display_vram_used_sysfs_ms(const char *sysfs_dev, uint64_t vram_total);

static WINAPI TT_NOSP __attribute__((noinline, optimize("no-tree-loop-distribute-patterns")))
ULONGLONG kmt_fast_vram_used_ms(kmt_state *st, UINT hAdapter, ULONGLONG *vram_total_out, bool *found_out)
{
    bool found = false, need_vram = false;
    ULONGLONG vram_total = 0;
    char sysfs_dev[256];
    {
        KmtFastRdGuard l(st->fast_lock);
        if (const kmt_fast_adapter *a = kmt_fast_find_adapter(st, hAdapter)) {
            found = true;
            vram_total = a->vram_total;
            if (a->pci) {
                const char *src = st->fast_adapter_sysfs[a - st->fast_adapters];
                if (src[0]) {
                    need_vram = true;
                    size_t n = 0;
                    while (n + 1 < sizeof sysfs_dev && src[n]) { sysfs_dev[n] = src[n]; n++; }
                    sysfs_dev[n] = 0;
                }
            }
        }
    }
    *found_out = found;
    *vram_total_out = vram_total;
    return need_vram ? tt_display_vram_used_sysfs_ms(sysfs_dev, vram_total) : 0;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTQueryVideoMemoryInfo(void *p)
{
    NTSTATUS pst = 0;
    if (__builtin_expect(!p || !tt_probe_write_range(p, sizeof(KMT_QUERYVIDEOMEMORYINFO), &pst), 0))
        return KMT_STATUS_INVALID_PARAMETER;
    KMT_QUERYVIDEOMEMORYINFO d;
    if (__builtin_expect(!tt_peek_copy(&d, p, sizeof d), 0))
        return KMT_STATUS_INVALID_PARAMETER;
    if (__builtin_expect(d.MemorySegmentGroup > 1 || d.PhysicalAdapterIndex > 0, 0))
        return KMT_STATUS_INVALID_PARAMETER;
    if (__builtin_expect(d.hProcess != nullptr && d.hProcess != (HANDLE)(LONG_PTR)-1, 0)) {
        if (NTSTATUS st = kmt_validate_process_ms(d.hProcess, true)) return st;
    }
    kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!st, 0)) return kmt_query_video_memory_info_slow(&d, p);
    bool found = false;
    if (d.MemorySegmentGroup == 0) {
        ULONGLONG vram_total = 0;
        ULONGLONG used = kmt_fast_vram_used_ms(st, d.hAdapter, &vram_total, &found);
        if (__builtin_expect(!found, 0)) return kmt_query_video_memory_info_slow(&d, p);
        d.Budget = vram_total;
        d.CurrentUsage = used;
    } else {
        ULONGLONG shared_mem = 0;
        {
            KmtFastRdGuard l(st->fast_lock);
            if (const kmt_fast_adapter *a = kmt_fast_find_adapter(st, d.hAdapter)) {
                found = true;
                shared_mem = a->shared_mem;
            }
        }
        if (__builtin_expect(!found, 0)) return kmt_query_video_memory_info_slow(&d, p);
        d.Budget = shared_mem;
        d.CurrentUsage = 0;
    }
    d.CurrentReservation = 0;
    d.AvailableForReservation = d.Budget / 2;
    if (__builtin_expect(!tt_poke_copy(p, &d, sizeof d), 0))
        return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}

static __attribute__((noinline, cold)) bool kmt_stats_lookup_sysv(DWORD lo, LONG hi, bool *pci, UINT *num_sources, uint64_t *vram_total, uint64_t *shared_mem)
{
    tt_display_adapter ad;
    if (tt_display_adapter_by_luid(lo, hi, &ad, false) < 0) return false;
    *pci = ad.pci;
    *num_sources = ad.num_sources;
    *vram_total = ad.vram_total;
    *shared_mem = ad.shared_mem;
    return true;
}

static WINAPI __attribute__((noinline, cold)) bool kmt_stats_lookup_ms(DWORD lo, LONG hi, bool *pci, UINT *num_sources, uint64_t *vram_total, uint64_t *shared_mem)
{
    return kmt_stats_lookup_sysv(lo, hi, pci, num_sources, vram_total, shared_mem);
}

static WINAPI __attribute__((noinline, cold)) uint64_t kmt_stats_vram_used_slow_ms(DWORD lo, LONG hi, uint64_t vram_total)
{
    tt_display_adapter ad;
    if (tt_display_adapter_by_luid(lo, hi, &ad, false) < 0) return 0;
    return (ad.pci && ad.sysfs_dev[0]) ? tt_display_vram_used_sysfs_ms(ad.sysfs_dev, vram_total) : 0;
}

static WINAPI TT_NOSP __attribute__((noinline, optimize("no-tree-loop-distribute-patterns")))
uint64_t kmt_fast_vram_used_luid_ms(kmt_state *st, DWORD lo, LONG hi, uint64_t vram_total)
{
    char sysfs_dev[256];
    bool found = false, need_vram = false;
    if (__builtin_expect(st != nullptr, 1)) {
        KmtFastRdGuard l(st->fast_lock);
        uint32_t n = st->fast_adapter_n;
        for (uint32_t i = 0; i < n; i++) {
            const kmt_fast_adapter &a = st->fast_adapters[i];
            if (a.luid_lo == lo && a.luid_hi == hi) {
                found = true;
                if (a.pci) {
                    const char *src = st->fast_adapter_sysfs[i];
                    if (src[0]) {
                        need_vram = true;
                        size_t k = 0;
                        while (k + 1 < sizeof sysfs_dev && src[k]) { sysfs_dev[k] = src[k]; k++; }
                        sysfs_dev[k] = 0;
                    }
                }
                break;
            }
        }
    }
    if (__builtin_expect(!found, 0)) return kmt_stats_vram_used_slow_ms(lo, hi, vram_total);
    return need_vram ? tt_display_vram_used_sysfs_ms(sysfs_dev, vram_total) : 0;
}

static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns"))) NTSTATUS tt_D3DKMTQueryStatistics(void *p)
{
    if (__builtin_expect(!p, 0))
        return KMT_STATUS_INVALID_PARAMETER;
    uint8_t hdr[offsetof(KMT_QUERYSTATISTICS, QueryResult)];
    if (__builtin_expect(!tt_peek_copy(hdr, p, sizeof hdr), 0))
        return KMT_STATUS_INVALID_PARAMETER;
    UINT type = 0;
    KMT_LUID luid = {};
    HANDLE hProcess = nullptr;
    memcpy(&type, hdr, sizeof type);
    memcpy(&luid, hdr + offsetof(KMT_QUERYSTATISTICS, AdapterLuid), sizeof luid);
    memcpy(&hProcess, hdr + offsetof(KMT_QUERYSTATISTICS, hProcess), sizeof hProcess);

    kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
    bool found = false, pci = false;
    UINT num_sources = 0;
    uint64_t vram_total = 0, shared_mem = 0;
    if (__builtin_expect(st != nullptr, 1)) {
        KmtFastRdGuard l(st->fast_lock);
        uint32_t n = st->fast_adapter_n;
        for (uint32_t i = 0; i < n; i++) {
            const kmt_fast_adapter &a = st->fast_adapters[i];
            if (a.luid_lo == luid.LowPart && a.luid_hi == luid.HighPart) {
                found = true;
                pci = a.pci;
                num_sources = a.num_sources;
                vram_total = a.vram_total;
                shared_mem = a.shared_mem;
                break;
            }
        }
    }
    if (__builtin_expect(!found && !kmt_stats_lookup_ms(luid.LowPart, luid.HighPart, &pci, &num_sources, &vram_total, &shared_mem), 0))
        return KMT_STATUS_INVALID_PARAMETER;

    bool need_proc = (type == 1 || type == 2 || type == 4 || type == 6 || type == 8);
    if (need_proc && hProcess != nullptr && hProcess != (HANDLE)(LONG_PTR)-1) {
        if (NTSTATUS vst = kmt_validate_process_ms(hProcess, true)) return vst;
    }

    ULONG sub_id = 0;
    if (type >= 3 && type <= 8) {
        if (__builtin_expect(!tt_peek_copy(&sub_id, (const char *)p + offsetof(KMT_QUERYSTATISTICS, QuerySegment), sizeof sub_id), 0))
            return KMT_STATUS_INVALID_PARAMETER;
    }

    KMT_QS_RESULT res;
    for (size_t i = 0; i < sizeof(res.Raw) / sizeof(res.Raw[0]); i++) res.Raw[i] = 0;
    switch (type) {
    case 0: /* D3DKMT_QUERYSTATISTICS_ADAPTER */
        res.AdapterInformation.NbSegments = 2;
        res.AdapterInformation.NodeCount = 1;
        res.AdapterInformation.VidPnSourceCount = num_sources;
        res.AdapterInformation.VSyncEnabled = 1;
        break;
    case 1: /* D3DKMT_QUERYSTATISTICS_PROCESS */
        res.ProcessInformation.NodeCount = 1;
        res.ProcessInformation.VidPnSourceCount = num_sources;
        break;
    case 2: /* D3DKMT_QUERYSTATISTICS_PROCESS_ADAPTER */
        res.ProcessAdapterInformation.NbSegments = 2;
        res.ProcessAdapterInformation.NodeCount = 1;
        res.ProcessAdapterInformation.VidPnSourceCount = num_sources;
        break;
    case 3: /* D3DKMT_QUERYSTATISTICS_SEGMENT */
        if (sub_id >= 2) return KMT_STATUS_INVALID_PARAMETER;
        if (sub_id == 0) {
            uint64_t used = pci ? kmt_fast_vram_used_luid_ms(st, luid.LowPart, luid.HighPart, vram_total) : 0;
            res.SegmentInformation.CommitLimit = vram_total;
            res.SegmentInformation.BytesCommitted = used;
            res.SegmentInformation.BytesResident = used;
            res.SegmentInformation.Aperture = 0;
        } else {
            res.SegmentInformation.CommitLimit = shared_mem;
            res.SegmentInformation.BytesCommitted = 0;
            res.SegmentInformation.BytesResident = 0;
            res.SegmentInformation.Aperture = 1;
        }
        break;
    case 4: /* D3DKMT_QUERYSTATISTICS_PROCESS_SEGMENT */
        if (sub_id >= 2) return KMT_STATUS_INVALID_PARAMETER;
        res.ProcessSegmentInformation.BytesCommitted = 0;
        res.ProcessSegmentInformation.MaximumWorkingSet = sub_id == 0 ? vram_total : shared_mem;
        res.ProcessSegmentInformation.MinimumWorkingSet = 0;
        break;
    case 5: /* D3DKMT_QUERYSTATISTICS_NODE */
    case 6: /* D3DKMT_QUERYSTATISTICS_PROCESS_NODE */
        if (sub_id >= 1) return KMT_STATUS_INVALID_PARAMETER;
        break;
    case 7: /* D3DKMT_QUERYSTATISTICS_VIDPNSOURCE */
    case 8: /* D3DKMT_QUERYSTATISTICS_PROCESS_VIDPNSOURCE */
        if (sub_id >= num_sources) return KMT_STATUS_INVALID_PARAMETER;
        break;
    default:
        return KMT_STATUS_INVALID_PARAMETER;
    }

    char *out_res = (char *)p + offsetof(KMT_QUERYSTATISTICS, QueryResult);
    if (__builtin_expect(!tt_poke_copy(out_res, &res, sizeof res), 0)) return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}

/* ---- scanline & vertical blank waits ---- */

static WINAPI TT_NOSP NTSTATUS vblank_args(UINT adapter, UINT source)
{
    kmt_adapter_entry ent;
    if (!kmt_find_open_adapter_ms(adapter, &ent) || ent.adapter_idx != 0 || source >= (UINT)tt_wl_monitor_count())
        return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}

extern WINAPI bool tt_vblank_scanline_ms(int mon, uint32_t *line, bool *in_vb);

static WINAPI TT_NOSP __attribute__((noinline, cold)) NTSTATUS kmt_get_scanline_slow(KMT_GETSCANLINE *d)
{
    if (NTSTATUS st = vblank_args(d->hAdapter, d->VidPnSourceId)) return st;
    uint32_t line = 0;
    bool in_vb = false;
    if (!tt_vblank_scanline_ms((int)d->VidPnSourceId, &line, &in_vb)) return KMT_STATUS_INVALID_PARAMETER;
    d->InVerticalBlank = in_vb ? 1 : 0;
    d->ScanLine = line;
    return KMT_STATUS_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTGetScanLine(void *p)
{
    NTSTATUS pst = 0;
    if (__builtin_expect(!p || !tt_probe_write_range(p, sizeof(KMT_GETSCANLINE), &pst), 0))
        return KMT_STATUS_INVALID_PARAMETER;
    KMT_GETSCANLINE d;
    if (__builtin_expect(!tt_peek_copy(&d, p, sizeof d), 0))
        return KMT_STATUS_INVALID_PARAMETER;
    kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
    bool adapter_ok = false;
    if (__builtin_expect(st != nullptr, 1)) {
        KmtFastRdGuard l(st->fast_lock);
        const kmt_fast_adapter *fa = kmt_fast_find_adapter(st, d.hAdapter);
        if (fa) {
            if (__builtin_expect(fa->adapter_idx != 0, 0)) return KMT_STATUS_INVALID_PARAMETER;
            adapter_ok = true;
        } else if (!st->fast_adapter_overflow) {
            return KMT_STATUS_INVALID_PARAMETER;
        }
    }
    if (__builtin_expect(!adapter_ok, 0)) {
        NTSTATUS r = kmt_get_scanline_slow(&d);
        if (r == KMT_STATUS_SUCCESS && !tt_poke_copy(p, &d, sizeof d))
            return KMT_STATUS_INVALID_PARAMETER;
        return r;
    }
    uint32_t line = 0;
    bool in_vb = false;
    if (__builtin_expect(!tt_vblank_scanline_ms((int)d.VidPnSourceId, &line, &in_vb), 0))
        return KMT_STATUS_INVALID_PARAMETER;
    d.InVerticalBlank = in_vb ? 1 : 0;
    d.ScanLine = line;
    if (__builtin_expect(!tt_poke_copy(p, &d, sizeof d), 0))
        return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}

static WINAPI __attribute__((noinline, cold)) NTSTATUS kmt_wait_vblank_slow(UINT adapter, UINT source)
{
    if (NTSTATUS st = vblank_args(adapter, source)) return st;
    tt_vblank_wait((int)source, tt_vblank_now());
    return KMT_STATUS_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTWaitForVerticalBlankEvent(void *p)
{
    KMT_WAITVBLANK d;
    if (__builtin_expect(!p || !tt_peek_copy(&d, p, sizeof d), 0))
        return KMT_STATUS_INVALID_PARAMETER;
    kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
    if (__builtin_expect(st != nullptr, 1)) {
        KmtFastRdGuard l(st->fast_lock);
        const kmt_fast_adapter *fa = kmt_fast_find_adapter(st, d.hAdapter);
        if (fa && fa->adapter_idx != 0) return KMT_STATUS_INVALID_PARAMETER;
        if (!fa && !st->fast_adapter_overflow) return KMT_STATUS_INVALID_PARAMETER;
    }
    return kmt_wait_vblank_slow(d.hAdapter, d.VidPnSourceId);
}

extern bool tt_process_is_shutting_down(void);
extern NTSTATUS tt_wait_multi_nt_extra(DWORD count, const HANDLE *hs, tt_object *extra_obj, const LONGLONG *timeout);

struct KmtVblank2Cleanup {
    tt_vblank_ev_reg reg;
    tt_object *ev_obj;
    KmtVblank2Cleanup *next_retired;
};

static constexpr unsigned KMT_VB2_POOL_CAP = 64;
static KmtVblank2Cleanup *g_kmt_vb2_pool[KMT_VB2_POOL_CAP];
static int32_t g_kmt_vb2_pool_n = 0;
static uint32_t g_kmt_vb2_pool_hint = 0;

static KmtVblank2Cleanup *kmt_vb2_pool_try_pop(void)
{
    if (__atomic_load_n(&g_kmt_vb2_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_kmt_vb2_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < KMT_VB2_POOL_CAP; i++) {
        unsigned idx = (start + i) & (KMT_VB2_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_kmt_vb2_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (KmtVblank2Cleanup *c = __atomic_exchange_n(&g_kmt_vb2_pool[idx], (KmtVblank2Cleanup *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_kmt_vb2_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_kmt_vb2_pool_hint, idx, __ATOMIC_RELAXED);
            return c;
        }
    }
    return nullptr;
}

static bool kmt_vb2_pool_try_push(KmtVblank2Cleanup *c)
{
    if (!c || !c->ev_obj || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_kmt_vb2_pool_n, __ATOMIC_RELAXED) >= (int32_t)KMT_VB2_POOL_CAP) return false;
    c->reg = {};
    c->next_retired = nullptr;
    unsigned start = __atomic_load_n(&g_kmt_vb2_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < KMT_VB2_POOL_CAP; i++) {
        unsigned idx = (start + i) & (KMT_VB2_POOL_CAP - 1u);
        if (__atomic_load_n(&g_kmt_vb2_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        KmtVblank2Cleanup *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_kmt_vb2_pool[idx], &exp, c, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_kmt_vb2_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_kmt_vb2_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}

static KmtVblank2Cleanup *g_kmt_vb2_retired = nullptr;
static void kmt_vb2_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_kmt_vb2_drain_hook, kmt_vb2_drain_retired)

static void kmt_vb2_retire_push_list(KmtVblank2Cleanup *list)
{
    if (!list) return;
    KmtVblank2Cleanup *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    KmtVblank2Cleanup *h = __atomic_load_n(&g_kmt_vb2_retired, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_kmt_vb2_retired, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_kmt_vb2_drain_hook);
}

static void kmt_vb2_destroy(KmtVblank2Cleanup *c)
{
    tt_object *o = c->ev_obj;
    c->ev_obj = nullptr;
    if (o) tt_object_release(o);
    delete c;
}

static void kmt_vb2_recycle(KmtVblank2Cleanup *c)
{
    if (!c) return;
    if (c->ev_obj) tt_event_reset(c->ev_obj);
    if (!kmt_vb2_pool_try_push(c)) kmt_vb2_destroy(c);
}

static void kmt_vb2_drain_retired(void)
{
    if (__builtin_expect(__atomic_load_n(&g_kmt_vb2_retired, __ATOMIC_RELAXED) == nullptr, 1))
        return;
    if (tt_unwind_ending || tt_nosuspend || !tt_thread_has_teb()) {
        tt_retire_drain_mark(&g_kmt_vb2_drain_hook);
        return;
    }
    tt::UnwindUndo repush((void *)nullptr,
        [](void *p) { kmt_vb2_retire_push_list(static_cast<KmtVblank2Cleanup *>(p)); },
        /*at_end=*/true);
    KmtVblank2Cleanup *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_kmt_vb2_retired, (KmtVblank2Cleanup *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        KmtVblank2Cleanup *c = list;
        KmtVblank2Cleanup *nxt = c->next_retired;
        {
            tt::NoStop ns;
            repush.held(nxt);
            c->next_retired = nullptr;
        }
        list = nxt;
        kmt_vb2_recycle(c);
    }
    repush.end();
}

extern void tt_vblank_ev_unregister_plain(tt_vblank_ev_reg *node);

/* at_end=true callback: PlainLock unlink + lock-free retire only (no handle close/release/delete under NoStop). */
static void kmt_vblank2_cleanup(void *p)
{
    auto *c = static_cast<KmtVblank2Cleanup *>(p);
    if (!c) return;
    tt_vblank_ev_unregister_plain(&c->reg);
    c->next_retired = nullptr;
    kmt_vb2_retire_push_list(c);
}

/* T-5: Wait simultaneously on ObjectHandleArray and the wp_presentation-anchored vblank grid at
 * 100 ns precision without integer-ms truncation, double wakeups, or missed earlier re-anchors. */
static WINAPI __attribute__((noinline, cold)) NTSTATUS kmt_wait_vblank2_slow(const KMT_WAITVBLANK2 *dp)
{
    KMT_WAITVBLANK2 d = *dp;
    if (NTSTATUS st = vblank_args(d.hAdapter, d.VidPnSourceId)) return st;
    int mon = (int)d.VidPnSourceId;
    int64_t now = tt_vblank_now();
    if (!d.NumObjects) {
        tt_vblank_wait(mon, now);
        return KMT_STATUS_SUCCESS;
    }
    tt::GuestScratch<long long> due_sc;
    if (!due_sc) return KMT_STATUS_NO_MEMORY;

    /* Fast non-blocking check: validates caller handles and satisfies any already-signaled object. */
    *due_sc.get() = 0;
    NTSTATUS st = tt_wait_multi_nt(d.NumObjects, d.ObjectHandleArray, false, false, (const LONGLONG *)due_sc.get());
    if (st != 0x102 /* STATUS_TIMEOUT */) return st < 0 ? st : KMT_STATUS_SUCCESS;

    void *orig_out = __atomic_load_n(&tt_wl_monitor(mon)->output, __ATOMIC_ACQUIRE);
    tt_vblank_info v;
    tt_vblank_query(mon, now, &v);
    const uint64_t count0 = v.count;

    kmt_vb2_drain_retired();
    tt::UnwindUndo undo((void *)nullptr, kmt_vblank2_cleanup, /*at_end=*/true);
    KmtVblank2Cleanup *cl = nullptr;
    {
        tt::NoStop ns;
        cl = kmt_vb2_pool_try_pop();
        if (!cl) {
            cl = new (std::nothrow) KmtVblank2Cleanup{};
            if (cl) {
                tt_object *ev = tt_object_new(TT_OBJ_EVENT);
                if (ev) {
                    ev->u.event.manual = true;
                    ev->u.event.signaled = false;
                    cl->ev_obj = ev;
                }
            }
        }
        if (cl) undo.held(cl);
    }
    if (!cl || !cl->ev_obj) {
        if (cl) {
            {
                tt::NoStop ns;
                undo.end();
            }
            kmt_vb2_destroy(cl);
        }
        return KMT_STATUS_NO_MEMORY;
    }
    tt_vblank_ev_register(&cl->reg, cl->ev_obj);

    NTSTATUS ret = KMT_STATUS_SUCCESS;
    for (;;) {
        tt_event_reset(cl->ev_obj);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (__atomic_load_n(&tt_wl_monitor(mon)->output, __ATOMIC_ACQUIRE) != orig_out) break;
        now = tt_vblank_now();
        tt_vblank_query(mon, now, &v);
        if (v.count > count0) break;
        int64_t next = v.last_ns + v.period_ns;
        int64_t rem_ns = next > now ? next - now : 0;
        *due_sc.get() = rem_ns > 0 ? -((rem_ns + 99) / 100) : -1;
        st = tt_wait_multi_nt_extra(d.NumObjects, d.ObjectHandleArray, cl->ev_obj, (const LONGLONG *)due_sc.get());
        if (st < 0) { ret = st; break; }
        if (st == 0x102 /* STATUS_TIMEOUT */ || (UINT)st == d.NumObjects) continue;
        break;
    }
    tt_vblank_ev_unregister(&cl->reg);
    tt_event_reset(cl->ev_obj);
    {
        tt::NoStop ns;
        undo.end();
        if (kmt_vb2_pool_try_push(cl)) cl = nullptr;
    }
    if (cl) kmt_vb2_destroy(cl);
    return ret;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTWaitForVerticalBlankEvent2(void *p)
{
    KMT_WAITVBLANK2 d;
    if (__builtin_expect(!p || !tt_peek_copy(&d, p, sizeof d), 0))
        return KMT_STATUS_INVALID_PARAMETER;
    if (__builtin_expect(d.NumObjects > 8, 0)) return KMT_STATUS_INVALID_PARAMETER;
    kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
    if (__builtin_expect(st != nullptr, 1)) {
        KmtFastRdGuard l(st->fast_lock);
        const kmt_fast_adapter *fa = kmt_fast_find_adapter(st, d.hAdapter);
        if (fa && fa->adapter_idx != 0) return KMT_STATUS_INVALID_PARAMETER;
        if (!fa && !st->fast_adapter_overflow) return KMT_STATUS_INVALID_PARAMETER;
    }
    return kmt_wait_vblank2_slow(&d);
}

/* ---- NT-handle helpers, timeout math, and shared-object namespace ---- */

static DWORD map_kmt_nt_access(DWORD a)
{
    DWORD g = a & 0x001F0003u;
    if (a & 0x80000000u) g |= 0x00020001u; /* GENERIC_READ / DXGI_SHARED_RESOURCE_READ */
    if (a & 0x40000000u) g |= 0x00020002u; /* GENERIC_WRITE */
    if (a & 0x20000000u) g |= 0x00120000u; /* GENERIC_EXECUTE */
    if (a & 0x10000000u) g |= 0x001F0003u; /* GENERIC_ALL */
    if (a & 0x02000000u) g |= 0x001F0003u; /* MAXIMUM_ALLOWED */
    return g ? g : 0x00800000u;            /* non-zero sentinel only when no rights granted */
}
DWORD tt_kmt_nt_rights(DWORD access) { return map_kmt_nt_access(access); }

static bool kmt_prefix_ci(const WCHAR *s, size_t n, const char *lit, size_t *out_len)
{
    size_t i = 0;
    for (; lit[i]; i++) {
        if (i >= n) return false;
        WCHAR a = s[i], b = (WCHAR)(unsigned char)lit[i];
        if (a >= 'a' && a <= 'z') a = (WCHAR)(a - 'a' + 'A');
        if (b >= 'a' && b <= 'z') b = (WCHAR)(b - 'a' + 'A');
        if (a != b) return false;
    }
    *out_len = i;
    return true;
}

/* Parse OBJECT_ATTRIBUTES for D3DKMTShareObjects / D3DKMTOpen*NtHandleFromName.
 * Accepts both full NT paths (\BaseNamedObjects\Name, RootDirectory+Name) via tt_nt_object_name
 * and Win32-style names (Name, Global\Name, Local\Name) passed by DXGI/D3D11/D3D12. */
static NTSTATUS kmt_parse_oa(const void *oa_ptr, bool need_name, KMT_OBJECT_ATTRIBUTES *oa_out,
                             std::string *canon_out, bool *has_name_out)
{
    *oa_out = {};
    canon_out->clear();
    *has_name_out = false;
    if (!oa_ptr) return need_name ? KMT_STATUS_INVALID_PARAMETER : KMT_STATUS_SUCCESS;

    NTSTATUS pst = 0;
    if (!tt_peek_copy(oa_out, oa_ptr, sizeof *oa_out)) return KMT_STATUS_INVALID_PARAMETER;
    if (!tt_oa_header_ok(oa_out->Length, oa_out->Attributes)) return KMT_STATUS_INVALID_PARAMETER;
    if (oa_out->SecurityDescriptor) {
        if (!kmt_probe_read(oa_out->SecurityDescriptor, 4, &pst)) return pst;
    }
    if (!oa_out->ObjectName) return need_name ? KMT_STATUS_INVALID_PARAMETER : KMT_STATUS_SUCCESS;

    UNICODE_STRING us = {};
    if (!tt_peek_copy(&us, oa_out->ObjectName, sizeof us)) return KMT_STATUS_INVALID_PARAMETER;
    if ((us.Length & 1) || us.Length > us.MaximumLength) return KMT_STATUS_OBJECT_NAME_INVALID;
    if (!us.Length) {
        if (!oa_out->RootDirectory) return need_name ? KMT_STATUS_OBJECT_NAME_INVALID : KMT_STATUS_SUCCESS;
    } else {
        if (!us.Buffer || !kmt_probe_read(us.Buffer, us.Length, &pst))
            return us.Buffer ? pst : KMT_STATUS_OBJECT_NAME_INVALID;
    }

    std::u16string u16;
    WCHAR first = 0;
    if (us.Length >= sizeof(WCHAR) && !tt_peek_copy(&first, us.Buffer, sizeof first))
        return KMT_STATUS_INVALID_PARAMETER;

    if (oa_out->RootDirectory || first == (WCHAR)'\\') {
        NTSTATUS st = tt_nt_object_name(oa_ptr, u16, need_name);
        if (st) return st;
    } else {
        size_t n = us.Length / sizeof(WCHAR);
        tt::guest_array<WCHAR, 256> raw(n);
        if (n && !raw.p) return KMT_STATUS_NO_MEMORY;
        if (n && !raw.read(us.Buffer, n)) return KMT_STATUS_ACCESS_VIOLATION;
        const WCHAR *s = raw.p;
        bool is_global = false;
        size_t plen = 0;
        if (kmt_prefix_ci(s, n, "Global\\", &plen)) { is_global = true; s += plen; n -= plen; }
        else if (kmt_prefix_ci(s, n, "Local\\", &plen)) { s += plen; n -= plen; }
        if (!n) return KMT_STATUS_OBJECT_NAME_INVALID;
        size_t extra = 0;
        for (size_t i = 0; i < n; i++) {
            if (s[i] == (WCHAR)'\\') return KMT_STATUS_OBJECT_PATH_NOT_FOUND;
            if (!s[i] || s[i] == 0xFFFF) extra++;
        }
        const char16_t *pre = is_global ? u"Global\\" : u"Session\\1\\";
        size_t pre_len = is_global ? 7u : 10u;
        if (!tt::try_str_reserve(u16, pre_len + n + extra)) return KMT_STATUS_NO_MEMORY;
        u16.assign(pre, pre_len);
        for (size_t i = 0; i < n; i++) {
            if (!s[i]) { u16.push_back((char16_t)0xFFFF); u16.push_back((char16_t)1); }
            else if (s[i] == 0xFFFF) { u16.push_back((char16_t)0xFFFF); u16.push_back((char16_t)0xFFFF); }
            else u16.push_back((char16_t)s[i]);
        }
    }

    if (u16.empty()) return need_name ? KMT_STATUS_OBJECT_NAME_INVALID : KMT_STATUS_SUCCESS;
    char *utf8 = tt_w2u((const WCHAR *)u16.data(), (int)u16.size());
    if (!utf8) return KMT_STATUS_NO_MEMORY;
    DWORD err = 0;
    char *cn = tt_pns_translate(utf8, &err);
    if (err) {
        free(cn);
        free(utf8);
        return KMT_STATUS_OBJECT_PATH_NOT_FOUND;
    }
    *canon_out = cn ? cn : utf8;
    free(cn);
    free(utf8);
    *has_name_out = true;
    return KMT_STATUS_SUCCESS;
}

static NTSTATUS kmt_resolve_nt_bundle(HANDLE hNt, tt::Ref &ref_out, kmt_nt_bundle **bundle_out)
{
    if (!hNt) return KMT_STATUS_INVALID_HANDLE;
    if (tt_is_pseudo_handle(hNt)) return KMT_STATUS_OBJECT_TYPE_MISMATCH;
    tt::Ref o = tt::handle(hNt, 0);
    if (!o) return KMT_STATUS_INVALID_HANDLE;
    if (o->type != TT_OBJ_CUSTOM || o->u.custom.kind != KMT_NT_KIND || !o->u.custom.data)
        return KMT_STATUS_OBJECT_TYPE_MISMATCH;
    *bundle_out = (kmt_nt_bundle *)o->u.custom.data;
    ref_out = std::move(o);
    return KMT_STATUS_SUCCESS;
}

static bool kmt_compute_deadline(LONGLONG timeout_100ns, struct timespec *out_ts, bool *immediate)
{
    *immediate = false;
    if (timeout_100ns == 0) {
        *immediate = true;
        return true;
    }
    uint64_t ticks = timeout_100ns < 0
        ? tt_due_100ns(timeout_100ns, 0)
        : tt_kuser_until_100ns((uint64_t)timeout_100ns);
    if (ticks == 0) {
        *immediate = true;
        return true;
    }
    if (ticks >= (uint64_t)INT64_MAX / 100u) return false;
    int64_t rel_ns = (int64_t)(ticks * 100u);
    struct timespec mono;
    clock_gettime(CLOCK_MONOTONIC, &mono);
    int64_t sec_add = rel_ns / 1000000000LL;
    int64_t nsec_add = rel_ns % 1000000000LL;
    int64_t total_nsec = (int64_t)mono.tv_nsec + nsec_add;
    if (total_nsec >= 1000000000LL) {
        total_nsec -= 1000000000LL;
        sec_add++;
    }
    constexpr int64_t max_sec = (sizeof(time_t) == 4) ? (int64_t)INT32_MAX : (int64_t)INT64_MAX;
    if (sec_add > max_sec - (int64_t)mono.tv_sec) return false;
    out_ts->tv_sec = (time_t)((int64_t)mono.tv_sec + sec_add);
    out_ts->tv_nsec = (long)total_nsec;
    return true;
}

/* ---- monitored-fence & synchronization objects ---- */

static bool kmt_sync_is_fence(UINT type)
{
    return type == KMT_SYNC_FENCE || type == KMT_SYNC_MONITORED_FENCE || type == KMT_SYNC_PERIODIC_MONITORED_FENCE;
}

static bool kmt_sync_condition_met(const std::shared_ptr<kmt_sync_obj> *objs,
                                   const uint64_t *targets, size_t count, bool wait_any)
{
    if (wait_any) {
        for (size_t i = 0; i < count; i++)
            if (__atomic_load_n(objs[i]->fence(), __ATOMIC_ACQUIRE) >= targets[i]) return true;
        return false;
    }
    for (size_t i = 0; i < count; i++)
        if (__atomic_load_n(objs[i]->fence(), __ATOMIC_ACQUIRE) < targets[i]) return false;
    return true;
}

static int kmt_check_async_waiter_locked(const kmt_async_waiter *aw)
{
    bool satisfied = !aw->wait_any;
    bool any_alive = false;
    bool any_dead = false;
    for (size_t j = 0; j < aw->objs.size(); j++) {
        auto sp = aw->objs[j].lock();
        if (!sp) {
            any_dead = true;
            if (!aw->wait_any) { satisfied = false; break; }
            continue;
        }
        any_alive = true;
        bool reached = __atomic_load_n(sp->fence(), __ATOMIC_ACQUIRE) >= aw->targets[j];
        if (aw->wait_any && reached) { satisfied = true; break; }
        if (!aw->wait_any && !reached) satisfied = false;
    }
    if (satisfied) return 1;
    if ((!aw->wait_any && any_dead) || (aw->wait_any && !any_alive)) return -1;
    return 0;
}

static void kmt_async_waiter_unlink_locked(kmt_state *st, kmt_async_waiter *aw,
                                           std::vector<kmt_async_waiter *> *already_removed)
{
    if (!aw->linked) return;
    aw->linked = false;
    if (&st->async_waiters != already_removed) {
        size_t idx = aw->all_idx;
        if (idx < st->async_waiters.size() && st->async_waiters[idx] == aw) {
            kmt_async_waiter *back = st->async_waiters.back();
            st->async_waiters[idx] = back;
            st->async_waiters.pop_back();
            if (idx < st->async_waiters.size()) back->all_idx = idx;
        }
    }
    for (const auto &wp : aw->linked_objs) {
        auto sp = wp.lock();
        if (!sp) continue;
        if (&sp->async_waiter_list != already_removed) {
            auto &v = sp->async_waiter_list;
            if (!v.empty() && v.back() == aw) {
                v.pop_back();
            } else {
                for (size_t i = 0; i < v.size(); i++) {
                    if (v[i] == aw) { v[i] = v.back(); v.pop_back(); break; }
                }
            }
        }
        __atomic_sub_fetch(&sp->async_waiters, 1u, __ATOMIC_SEQ_CST);
    }
    for (const auto &swp : aw->linked_shms) {
        auto ssp = swp.lock();
        if (!ssp) continue;
        if (&ssp->async_waiter_list != already_removed) {
            auto &sv = ssp->async_waiter_list;
            if (!sv.empty() && sv.back() == aw) {
                sv.pop_back();
            } else {
                for (size_t i = 0; i < sv.size(); i++) {
                    if (sv[i] == aw) { sv[i] = sv.back(); sv.pop_back(); break; }
                }
            }
        }
    }
}

static void kmt_eval_async_list_locked(kmt_state *st, std::vector<kmt_async_waiter *> &list,
                                       kmt_async_waiter **done_head)
{
    for (size_t i = list.size(); i-- > 0; ) {
        kmt_async_waiter *aw = list[i];
        int res = kmt_check_async_waiter_locked(aw);
        if (res == 0) continue;
        kmt_async_waiter *back = list.back();
        list[i] = back;
        list.pop_back();
        if (&list == &st->async_waiters && i < list.size()) back->all_idx = i;
        kmt_async_waiter_unlink_locked(st, aw, &list);
        aw->signal_event = (res > 0);
        aw->next_done = *done_head;
        *done_head = aw;
    }
}

static void kmt_finish_async_waiters(kmt_async_waiter *head)
{
    while (head) {
        kmt_async_waiter *aw = head;
        head = aw->next_done;
        if (aw->event) {
            if (aw->signal_event) tt_event_set(aw->event);
            tt_object_release(aw->event);
        }
        delete aw;
    }
}

struct kmt_mw_entry {
    std::shared_ptr<kmt_sync_obj> obj;
    kmt_mw_link obj_link;
    kmt_mw_link shm_link;
};

struct kmt_multi_waiter {
    kmt_state *st = nullptr;
    std::vector<kmt_mw_entry> entries;
    uint32_t seq = 0; /* per-waiter futex word: +2 per wake, bit 0 = waiter sleeping */
    bool registered = false;
    kmt_multi_waiter *all_prev = nullptr;
    kmt_multi_waiter *all_next = nullptr;
    kmt_multi_waiter *next_retired = nullptr;
};

static inline void kmt_mw_link_push(kmt_mw_link **head, kmt_mw_link *node, kmt_multi_waiter *mw)
{
    node->mw = mw;
    node->prev = nullptr;
    kmt_mw_link *h = *head;
    node->next = h;
    if (h) h->prev = node;
    *head = node;
}

static inline void kmt_mw_link_remove(kmt_mw_link **head, kmt_mw_link *node)
{
    if (node->prev) node->prev->next = node->next;
    else *head = node->next;
    if (node->next) node->next->prev = node->prev;
    node->prev = nullptr;
    node->next = nullptr;
}

static inline void kmt_wake_multi_locked(kmt_sync_obj *o)
{
    if (!o) return;
    for (kmt_mw_link *l = o->multi_waiter_head; l; l = l->next)
        kmt_wake_priv_seq(&l->mw->seq);
}

static void kmt_multi_waiter_unregister_locked(kmt_multi_waiter *mw)
{
    if (!mw->registered) return;
    mw->registered = false;
    for (auto &e : mw->entries) {
        kmt_mw_link_remove(&e.obj->multi_waiter_head, &e.obj_link);
        if (e.obj->shm)
            kmt_mw_link_remove(&e.obj->shm->multi_waiter_head, &e.shm_link);
        __atomic_sub_fetch(&e.obj->multi_waiters, 1u, __ATOMIC_SEQ_CST);
    }
    kmt_state *st = mw->st;
    if (mw->all_prev) mw->all_prev->all_next = mw->all_next;
    else st->multi_waiters_all = mw->all_next;
    if (mw->all_next) mw->all_next->all_prev = mw->all_prev;
    mw->all_prev = nullptr;
    mw->all_next = nullptr;
    __atomic_sub_fetch(&st->sync_waiters, 1u, __ATOMIC_SEQ_CST);
}

static void kmt_multi_waiter_drain_retired(kmt_state *st);
static void kmt_multi_waiter_drain_hook_fn(void)
{
    kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
    if (st) kmt_multi_waiter_drain_retired(st);
}
TT_RETIRE_DRAIN_HOOK(g_kmt_mw_drain_hook, kmt_multi_waiter_drain_hook_fn)

static void kmt_multi_waiter_drain_retired(kmt_state *st)
{
    if (!st || __builtin_expect(__atomic_load_n(&st->retired_multi_waiters, __ATOMIC_ACQUIRE) == nullptr, 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_kmt_mw_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<kmt_multi_waiter *>(p);
        if (!rem) return;
        kmt_state *s = rem->st;
        kmt_multi_waiter *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        kmt_multi_waiter *h = __atomic_load_n(&s->retired_multi_waiters, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&s->retired_multi_waiters, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_kmt_mw_drain_hook);
    }, /*at_end=*/true);
    kmt_multi_waiter *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&st->retired_multi_waiters, (kmt_multi_waiter *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        kmt_multi_waiter *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush.end();
}

static void kmt_multi_waiter_drop(void *p)
{
    auto *mw = static_cast<kmt_multi_waiter *>(p);
    if (!mw) return;
    kmt_state *st = mw->st;
    {
        tt::PlainLock l(st->sync_lock);
        kmt_multi_waiter_unregister_locked(mw);
    }
    if (tt_unwind_ending || tt_nosuspend) {
        kmt_multi_waiter *h = __atomic_load_n(&st->retired_multi_waiters, __ATOMIC_RELAXED);
        do { mw->next_retired = h; }
        while (!__atomic_compare_exchange_n(&st->retired_multi_waiters, &h, mw, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_kmt_mw_drain_hook);
        return;
    }
    delete mw;
}

static kmt_multi_waiter *kmt_multi_waiter_alloc(kmt_state *st, const std::shared_ptr<kmt_sync_obj> *objs, size_t count, bool *out_has_shm)
{
    kmt_multi_waiter_drain_retired(st);
    auto *mw = new (std::nothrow) kmt_multi_waiter();
    if (!mw) return nullptr;
    mw->st = st;
    if (!tt::try_vec_grow(mw->entries, count)) { delete mw; return nullptr; }
    bool has_shm = false;
    for (size_t i = 0; i < count; i++) {
        bool dup = false;
        for (const auto &e : mw->entries) if (e.obj.get() == objs[i].get()) { dup = true; break; }
        if (!dup) {
            if (objs[i]->shm) has_shm = true;
            mw->entries.push_back({ objs[i], {}, {} });
        }
    }
    if (out_has_shm) *out_has_shm = has_shm;
    return mw;
}

static bool kmt_multi_waiter_register_locked(kmt_multi_waiter *mw)
{
    kmt_state *st = mw->st;
    for (auto &e : mw->entries) {
        kmt_mw_link_push(&e.obj->multi_waiter_head, &e.obj_link, mw);
        if (e.obj->shm)
            kmt_mw_link_push(&e.obj->shm->multi_waiter_head, &e.shm_link, mw);
        __atomic_add_fetch(&e.obj->multi_waiters, 1u, __ATOMIC_SEQ_CST);
    }
    mw->all_prev = nullptr;
    mw->all_next = st->multi_waiters_all;
    if (st->multi_waiters_all) st->multi_waiters_all->all_prev = mw;
    st->multi_waiters_all = mw;
    __atomic_add_fetch(&st->sync_waiters, 1u, __ATOMIC_SEQ_CST);
    mw->registered = true;
    return true;
}

static void kmt_sync_mark_dead(kmt_state *st, const std::vector<std::shared_ptr<bool>> &dead_alives,
                               const std::vector<std::shared_ptr<kmt_sync_obj>> &dead_objs)
{
    kmt_async_waiter *done_head = nullptr;
    {
        tt::SysvScopedLock l(st->sync_lock);
        for (const auto &a : dead_alives) if (a) __atomic_store_n(a.get(), false, __ATOMIC_RELEASE);
        if (!st->async_waiters.empty()) kmt_eval_async_list_locked(st, st->async_waiters, &done_head);
        if (dead_objs.empty() || dead_alives.size() > 1u) {
            for (kmt_multi_waiter *mw = st->multi_waiters_all; mw; mw = mw->all_next)
                kmt_wake_priv_seq(&mw->seq);
        } else {
            for (const auto &o : dead_objs) kmt_wake_multi_locked(o.get());
        }
    }
    for (const auto &o : dead_objs) if (o) kmt_sync_wake_single(o.get());
    kmt_finish_async_waiters(done_head);
}

/* ---- cross-process fence wakes ----
 * One thread per process (started with its first NT-shared fence) sleeps on the 'seq' word of every
 * shared fence page it maps (futex_waitv) plus fence_ctl, and on any change lets this process's CPU
 * waiters re-check (cond broadcast, async waiter events), so the wait and signal paths stay process-local. */
struct kmt_futex_waitv { uint64_t val, uaddr; uint32_t flags, reserved; };   /* one layout on i386 and x64 */
static constexpr uint32_t KMT_FUTEX2_SIZE_U32 = 0x02;   /* shared (no FUTEX2_PRIVATE): the pages are MAP_SHARED */
static constexpr size_t KMT_FUTEX_WAITV_MAX = 128;
static constexpr size_t KMT_FUTEX_MAIN_MAX  = KMT_FUTEX_WAITV_MAX - 2u; /* fence_ctl + fence_wake + 126 maps */
static constexpr size_t KMT_FUTEX_SHARD_MAX = KMT_FUTEX_WAITV_MAX - 1u; /* shard state + 127 maps */

static void kmt_fence_watch_kick(void)
{
    kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
    if (!st) return;
    __atomic_add_fetch(&st->fence_ctl, 1u, __ATOMIC_SEQ_CST);
    kmt_futex_wake(&st->fence_ctl, 1);
}

/* after a fence page's value changed: other processes' watchers re-check (WS-27: bit 0 is a self-clearing waiter mark) */
static void kmt_fence_shm_bump(kmt_fence_shm *p)
{
    uint32_t cur = __atomic_load_n(&p->seq, __ATOMIC_SEQ_CST);
    for (;;) {
        uint32_t next = (cur + 2u) & ~1u;
        if (__atomic_compare_exchange_n(&p->seq, &cur, next, true, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) break;
    }
    if (cur & 1u) kmt_futex_wake(&p->seq, INT_MAX);
}

static void kmt_fence_watch_notify(kmt_state *st, const std::vector<kmt_fence_map *> &changed, bool wake_all)
{
    kmt_async_waiter *done_head = nullptr;
    {
        tt::SysvScopedLock l(st->sync_lock);
        if (wake_all) {
            if (!st->async_waiters.empty()) kmt_eval_async_list_locked(st, st->async_waiters, &done_head);
            for (kmt_multi_waiter *mw = st->multi_waiters_all; mw; mw = mw->all_next)
                kmt_wake_priv_seq(&mw->seq);
        } else {
            for (kmt_fence_map *m : changed) {
                if (!m->async_waiter_list.empty())
                    kmt_eval_async_list_locked(st, m->async_waiter_list, &done_head);
                for (kmt_mw_link *l = m->multi_waiter_head; l; l = l->next)
                    kmt_wake_priv_seq(&l->mw->seq);
            }
        }
    }
    kmt_finish_async_waiters(done_head);
}

enum : uint32_t { KMT_SHARD_IDLE = 0, KMT_SHARD_ARMED = 1, KMT_SHARD_CANCEL = 2, KMT_SHARD_STOP = 3 };
struct kmt_fence_shard {
    pthread_t th = {};
    uint32_t state = KMT_SHARD_IDLE;
    uint32_t waitv_err = 0;
    uint32_t *wake_word = nullptr;
    std::vector<kmt_futex_waitv> w;
};
static void *kmt_fence_shard_main(void *p)
{
    pthread_setname_np(pthread_self(), "tt-kmt-fshard");
    auto *s = (kmt_fence_shard *)p;
    for (;;) {
        uint32_t stv = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
        while (stv == KMT_SHARD_IDLE) {
            kmt_futex_wait_rel(&s->state, KMT_SHARD_IDLE, nullptr);
            stv = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
        }
        if (stv == KMT_SHARD_STOP) break;
        if (stv == KMT_SHARD_ARMED) {
            long r = syscall(SYS_futex_waitv, s->w.data(), (unsigned)s->w.size(), 0u, nullptr, CLOCK_MONOTONIC);
            if (r < 0 && (errno == ENOSYS || errno == EPERM))
                __atomic_store_n(&s->waitv_err, 1u, __ATOMIC_RELEASE);
            if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == KMT_SHARD_ARMED) {
                __atomic_add_fetch(s->wake_word, 1u, __ATOMIC_SEQ_CST);
                kmt_futex_wake(s->wake_word, 1);
            }
        }
        uint32_t cur = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
        while (cur != KMT_SHARD_STOP) {
            if (__atomic_compare_exchange_n(&s->state, &cur, KMT_SHARD_IDLE, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {
                kmt_futex_wake(&s->state, INT_MAX);
                break;
            }
        }
    }
    return nullptr;
}
static void kmt_fence_shards_trim(std::vector<kmt_fence_shard *> &shards, size_t keep)
{
    while (shards.size() > keep) {
        kmt_fence_shard *s = shards.back();
        shards.pop_back();
        __atomic_store_n(&s->state, KMT_SHARD_STOP, __ATOMIC_SEQ_CST);
        kmt_futex_wake(&s->state, INT_MAX);
        pthread_join(s->th, nullptr);
        delete s;
    }
}

static void *kmt_fence_watch_main(void *)
{
    pthread_setname_np(pthread_self(), "tt-kmt-fence");
    kmt_state *st = g_kmt;
    std::vector<std::shared_ptr<kmt_fence_map>> maps;
    std::vector<uint32_t> seen;
    std::vector<kmt_fence_map *> changed;
    std::vector<kmt_futex_waitv> w;
    std::vector<kmt_fence_shard *> shards;
    bool have_waitv = true;
    bool rebuild = true;
    uint32_t ctl_seen = 0;
    for (;;) {
        bool notify = false;
        bool changed_oom = false;
        changed.clear();
        if (rebuild) {   /* the set changed: drop our references first, so a destroyed fence's page goes */
            rebuild = false;
            ctl_seen = __atomic_load_n(&st->fence_ctl, __ATOMIC_SEQ_CST);
            maps.clear();
            {
                tt::SysvScopedLock l(st->sync_lock);
                auto &v = st->fence_maps;
                for (size_t i = 0; i < v.size();) {
                    if (auto sp = v[i].lock()) {
                        if (tt::try_vec_grow(maps, maps.size() + 1u)) maps.push_back(std::move(sp));
                        i++;
                    } else {
                        v[i] = std::move(v.back());
                        v.pop_back();
                    }
                }
            }
            if (tt::try_vec_grow(seen, maps.size())) {
                seen.resize(maps.size());
            } else {
                maps.resize(seen.capacity());
                seen.resize(maps.size());
            }
            for (size_t i = 0; i < maps.size(); i++) {
                uint32_t q = __atomic_load_n(&maps[i]->p->seq, __ATOMIC_SEQ_CST);
                seen[i] = q;
                if (!maps[i]->watch_inited || (q & ~1u) != (maps[i]->watch_seen & ~1u)) {
                    maps[i]->watch_inited = true;
                    maps[i]->watch_seen = q;
                    kmt_fence_map_wake_single(maps[i].get());
                    if (!changed_oom) {
                        if (tt::try_vec_grow(changed, changed.size() + 1u)) changed.push_back(maps[i].get());
                        else changed_oom = true;
                    }
                    notify = true;   /* a signal before this snapshot: affected waiters re-check */
                }
            }
        }
        for (size_t i = 0; i < maps.size(); i++) {
            uint32_t q = __atomic_load_n(&maps[i]->p->seq, __ATOMIC_SEQ_CST);
            if ((q & ~1u) != (seen[i] & ~1u)) {
                seen[i] = q;
                maps[i]->watch_seen = q;
                kmt_fence_map_wake_single(maps[i].get());
                if (!changed_oom) {
                    if (tt::try_vec_grow(changed, changed.size() + 1u)) changed.push_back(maps[i].get());
                    else changed_oom = true;
                }
                notify = true;
            }
        }
        if (notify) {
            kmt_fence_watch_notify(st, changed, changed_oom);
            continue;
        }
        bool idle;
        {
            tt::SysvScopedLock l(st->sync_lock);
            __atomic_store_n(&st->fence_watch_idle, true, __ATOMIC_SEQ_CST);
            idle = __atomic_load_n(&st->sync_waiters, __ATOMIC_SEQ_CST) == 0 && st->async_waiters.empty() &&
                   __atomic_load_n(&st->single_shm_waiters, __ATOMIC_SEQ_CST) == 0;
            if (!idle) __atomic_store_n(&st->fence_watch_idle, false, __ATOMIC_RELEASE);
        }
        if (idle) {   /* nobody here waits: no wake per signal until a waiter kicks fence_ctl */
            if (!shards.empty()) kmt_fence_shards_trim(shards, 0);
            kmt_futex_wait_rel(&st->fence_ctl, ctl_seen, nullptr);
            if (__atomic_load_n(&st->fence_ctl, __ATOMIC_SEQ_CST) != ctl_seen) rebuild = true;
            continue;
        }
        bool quiet = __atomic_load_n(&st->fence_ctl, __ATOMIC_SEQ_CST) == ctl_seen;
        for (size_t i = 0; quiet && i < maps.size(); i++) {
            uint32_t s = __atomic_load_n(&maps[i]->p->seq, __ATOMIC_SEQ_CST);
            if ((s & ~1u) != (seen[i] & ~1u)) { quiet = false; break; }
            if (!(s & 1u)) {
                if (!__atomic_compare_exchange_n(&maps[i]->p->seq, &s, s | 1u, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
                    if ((s & ~1u) != (seen[i] & ~1u)) { quiet = false; break; }
                } else {
                    s |= 1u;
                }
            }
            seen[i] = s;
        }
        if (quiet && __atomic_load_n(&st->fence_ctl, __ATOMIC_SEQ_CST) == ctl_seen) {
            bool waited = false;
            if (have_waitv && maps.size() < KMT_FUTEX_WAITV_MAX) {
                if (!shards.empty()) kmt_fence_shards_trim(shards, 0);
                if (tt::try_vec_grow(w, maps.size() + 1u)) {
                    w.resize(maps.size() + 1u);
                    w[0] = { ctl_seen, (uint64_t)(uintptr_t)&st->fence_ctl, KMT_FUTEX2_SIZE_U32, 0 };
                    for (size_t i = 0; i < maps.size(); i++)
                        w[i + 1u] = { seen[i], (uint64_t)(uintptr_t)&maps[i]->p->seq, KMT_FUTEX2_SIZE_U32, 0 };
                    long r = syscall(SYS_futex_waitv, w.data(), (unsigned)w.size(), 0u, nullptr, CLOCK_MONOTONIC);
                    if (r < 0 && (errno == ENOSYS || errno == EPERM)) have_waitv = false;   /* kernel < 5.16, seccomp */
                    else waited = true;
                }
            } else if (have_waitv && maps.size() >= KMT_FUTEX_WAITV_MAX) {
                size_t rem = maps.size() - KMT_FUTEX_MAIN_MAX;
                size_t need_shards = (rem + KMT_FUTEX_SHARD_MAX - 1u) / KMT_FUTEX_SHARD_MAX;
                if (shards.size() > need_shards) kmt_fence_shards_trim(shards, need_shards);
                bool shards_ok = tt::try_vec_grow(w, KMT_FUTEX_WAITV_MAX) && tt::try_vec_grow(shards, need_shards);
                while (shards_ok && shards.size() < need_shards) {
                    auto *sh = new (std::nothrow) kmt_fence_shard();
                    if (!sh || !tt::try_vec_grow(sh->w, KMT_FUTEX_WAITV_MAX)) {
                        delete sh;
                        shards_ok = false;
                        break;
                    }
                    sh->wake_word = &st->fence_wake;
                    sigset_t all, old;
                    sigfillset(&all);
                    pthread_sigmask(SIG_SETMASK, &all, &old);
                    int cr = pthread_create(&sh->th, nullptr, kmt_fence_shard_main, sh);
                    pthread_sigmask(SIG_SETMASK, &old, nullptr);
                    if (cr) { delete sh; shards_ok = false; break; }
                    shards.push_back(sh);
                }
                for (size_t c = 0; shards_ok && c < need_shards; c++) {
                    size_t off = KMT_FUTEX_MAIN_MAX + c * KMT_FUTEX_SHARD_MAX;
                    size_t cnt = maps.size() - off;
                    if (cnt > KMT_FUTEX_SHARD_MAX) cnt = KMT_FUTEX_SHARD_MAX;
                    if (!tt::try_vec_grow(shards[c]->w, cnt + 1u)) shards_ok = false;
                }
                if (shards_ok && !tt::try_vec_grow(w, KMT_FUTEX_MAIN_MAX + 2u)) shards_ok = false;
                if (shards_ok) {
                    uint32_t wake_seen = __atomic_load_n(&st->fence_wake, __ATOMIC_SEQ_CST);
                    for (size_t c = 0; c < need_shards; c++) {
                        size_t off = KMT_FUTEX_MAIN_MAX + c * KMT_FUTEX_SHARD_MAX;
                        size_t cnt = maps.size() - off;
                        if (cnt > KMT_FUTEX_SHARD_MAX) cnt = KMT_FUTEX_SHARD_MAX;
                        kmt_fence_shard *sh = shards[c];
                        sh->w.resize(cnt + 1u);
                        sh->w[0] = { KMT_SHARD_ARMED, (uint64_t)(uintptr_t)&sh->state, KMT_FUTEX2_SIZE_U32, 0 };
                        for (size_t j = 0; j < cnt; j++)
                            sh->w[j + 1u] = { seen[off + j], (uint64_t)(uintptr_t)&maps[off + j]->p->seq, KMT_FUTEX2_SIZE_U32, 0 };
                        __atomic_store_n(&sh->state, KMT_SHARD_ARMED, __ATOMIC_RELEASE);
                        kmt_futex_wake(&sh->state, 1);
                    }
                    w.resize(KMT_FUTEX_MAIN_MAX + 2u);
                    w[0] = { ctl_seen, (uint64_t)(uintptr_t)&st->fence_ctl, KMT_FUTEX2_SIZE_U32, 0 };
                    w[1] = { wake_seen, (uint64_t)(uintptr_t)&st->fence_wake, KMT_FUTEX2_SIZE_U32, 0 };
                    for (size_t i = 0; i < KMT_FUTEX_MAIN_MAX; i++)
                        w[i + 2u] = { seen[i], (uint64_t)(uintptr_t)&maps[i]->p->seq, KMT_FUTEX2_SIZE_U32, 0 };
                    long r = syscall(SYS_futex_waitv, w.data(), (unsigned)w.size(), 0u, nullptr, CLOCK_MONOTONIC);
                    if (r < 0 && (errno == ENOSYS || errno == EPERM)) have_waitv = false;
                    else waited = true;
                    for (size_t c = 0; c < need_shards; c++) {
                        kmt_fence_shard *sh = shards[c];
                        uint32_t cur = KMT_SHARD_ARMED;
                        if (__atomic_compare_exchange_n(&sh->state, &cur, KMT_SHARD_CANCEL, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE))
                            kmt_futex_wake(&sh->state, INT_MAX);
                        while ((cur = __atomic_load_n(&sh->state, __ATOMIC_ACQUIRE)) != KMT_SHARD_IDLE)
                            kmt_futex_wait_rel(&sh->state, cur, nullptr);
                        if (__atomic_load_n(&sh->waitv_err, __ATOMIC_ACQUIRE)) {
                            have_waitv = false;
                            waited = false;
                        }
                    }
                    if (!have_waitv) kmt_fence_shards_trim(shards, 0);
                }
            }
            if (!waited) {   /* kernel < 5.16 / seccomp / shard spawn OOM fallback */
                struct timespec ts = { 0, 2000000 };
                kmt_futex_wait_rel(&st->fence_ctl, ctl_seen, &ts);
            }
        }
        if (__atomic_load_n(&st->fence_ctl, __ATOMIC_SEQ_CST) != ctl_seen) rebuild = true;
    }
    return nullptr;
}

/* under sync_lock, before a CPU waiter sleeps: an idle watcher starts watching the shared pages */
static void kmt_fence_watch_need_locked(kmt_state *st, const std::shared_ptr<kmt_sync_obj> *objs, size_t count)
{
    if (!__atomic_load_n(&st->fence_watch_idle, __ATOMIC_ACQUIRE)) return;
    for (size_t i = 0; i < count; i++) {
        if (!objs[i]->shm) continue;
        __atomic_store_n(&st->fence_watch_idle, false, __ATOMIC_RELEASE);
        kmt_fence_watch_kick();
        return;
    }
}

/* a shared fence page this process maps: watched from now on. false: no watcher thread (a cross-process
 * signal would never wake a waiter here, so the caller fails instead) */
static bool kmt_fence_watch_add(const std::shared_ptr<kmt_fence_map> &m)
{
    kmt_state *st = kmt();
    if (!st) return false;
    {
        tt::SysvScopedLock l(st->sync_lock);
        if (!st->fence_watch_running) {
            pthread_t th;
            pthread_attr_t a;
            pthread_attr_init(&a);
            pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
            sigset_t all, old;
            sigfillset(&all);
            pthread_sigmask(SIG_SETMASK, &all, &old);   /* process-directed signals go to Windows threads */
            int r = pthread_create(&th, &a, kmt_fence_watch_main, nullptr);
            pthread_sigmask(SIG_SETMASK, &old, nullptr);
            pthread_attr_destroy(&a);
            if (r) return false;
            st->fence_watch_running = true;
        }
        if (!tt::try_vec_grow(st->fence_maps, st->fence_maps.size() + 1u)) return false;
        st->fence_maps.push_back(m);
    }
    kmt_fence_watch_kick();
    return true;
}

static __attribute__((noinline)) NTSTATUS kmt_create_sync_sysv(KMT_CREATESYNCHRONIZATIONOBJECT2 &d)
{
    if (d.Info.Type < KMT_SYNC_MUTEX || d.Info.Type > KMT_SYNC_PERIODIC_MONITORED_FENCE)
        return KMT_STATUS_INVALID_PARAMETER;
    bool shared = (d.Info.Flags & KMT_SYNC_FLAG_SHARED) != 0;
    bool nt_shared = (d.Info.Flags & KMT_SYNC_FLAG_NT_SECURITY) != 0;
    if (nt_shared && !shared) return KMT_STATUS_INVALID_PARAMETER;

    if (d.Info.Type == KMT_SYNC_SEMAPHORE) {
        if (d.Info.Semaphore.InitialCount > d.Info.Semaphore.MaxCount)
            return KMT_STATUS_INVALID_PARAMETER;
    } else if (d.Info.Type == KMT_SYNC_CPU_NOTIFICATION) {
        HANDLE ev = d.Info.CPUNotification.Event;
        if (!ev) return KMT_STATUS_INVALID_HANDLE;
        if (tt_is_pseudo_handle(ev)) return KMT_STATUS_OBJECT_TYPE_MISMATCH;
        tt::Ref r = tt::handle(ev, 0);
        if (!r) return KMT_STATUS_INVALID_HANDLE;
        if (r->type != TT_OBJ_EVENT) return KMT_STATUS_OBJECT_TYPE_MISMATCH;
    } else if (d.Info.Type == KMT_SYNC_PERIODIC_MONITORED_FENCE) {
        if (!kmt_find_open_adapter(d.Info.PeriodicMonitoredFence.hAdapter, nullptr))
            return KMT_STATUS_INVALID_PARAMETER;
    }

    auto obj = tt::try_make_shared<kmt_sync_obj>();
    if (!obj) return KMT_STATUS_NO_MEMORY;
    obj->type = d.Info.Type;
    obj->shared = shared;
    obj->nt_shared = nt_shared;
    if (d.Info.Type == KMT_SYNC_MUTEX) obj->mutex_initial = d.Info.SynchronizationMutex.InitialState;
    else if (d.Info.Type == KMT_SYNC_SEMAPHORE) {
        obj->sem_max = d.Info.Semaphore.MaxCount;
        obj->sem_initial = d.Info.Semaphore.InitialCount;
    } else if (d.Info.Type == KMT_SYNC_FENCE) {
        obj->fence_value = d.Info.Fence.FenceValue;
    } else if (d.Info.Type == KMT_SYNC_MONITORED_FENCE) {
        obj->fence_value = d.Info.MonitoredFence.InitialFenceValue;
    }
    if (shared && kmt_sync_is_fence(d.Info.Type)) {   /* other processes open it (NT or global KMT): the value goes in a page */
        obj->shm = kmt_fence_map_create(obj->fence_value);
        if (!obj->shm || !kmt_fence_watch_add(obj->shm)) return KMT_STATUS_NO_MEMORY;
    }

    auto alive = tt::try_make_shared<bool>(true);
    if (!alive) return KMT_STATUS_NO_MEMORY;
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    UINT h_local = 0, h_global = 0;
    if (shared && !nt_shared) {
        h_global = kmt_alloc_global_published(st);
        if (!h_global) return KMT_STATUS_NO_MEMORY;
    }
    NTSTATUS ins_err = KMT_STATUS_SUCCESS;
    {
        tt::SysvScopedWrLock l(st->lock);
        bool probe_ok = h_global ? kmt_try_hash_insert2(st->global_syncs, st->syncs)
                                 : tt::try_hash_insert_probe(st->syncs);
        if (!find_device_locked(st, d.hDevice)) ins_err = KMT_STATUS_INVALID_PARAMETER;
        else if (!probe_ok || !(h_local = alloc_handle_locked(st))) ins_err = KMT_STATUS_NO_MEMORY;
        else {
            if (h_global) {
                obj->global_handle = h_global;
                st->global_syncs[h_global] = obj;
            }
            st->syncs[h_local] = { h_local, d.hDevice, d.Info.Flags, obj, std::move(alive) };
            kmt_fast_sync_insert_locked(st, h_local, d.Info.Flags, obj);
        }
    }
    if (ins_err != KMT_STATUS_SUCCESS) {
        if (h_global) kmt_reg_unpublish_global(h_global);
        return ins_err;
    }
    if (h_global) {
        char dir[64];
        if (kmt_gsync_dir(dir, sizeof dir)) {
            char path[128];
            snprintf(path, sizeof path, "%s/.kmt_gsync_%08x", dir, h_global);
            kmt_gsync_rec rec = { 0x544B5359u, kmt_my_pid(), kmt_my_start(), d.Info.Type, 0u };
            if (kmt_gsync_write(path, rec)) obj->global_file = path;
        }
    }

    if (d.Info.Type == KMT_SYNC_MONITORED_FENCE) {
        d.Info.MonitoredFence.FenceValueCPUVirtualAddress = obj->fence();
        d.Info.MonitoredFence.FenceValueGPUVirtualAddress =
            (d.Info.Flags & KMT_SYNC_FLAG_NO_GPU_ACCESS) ? 0 : (UINT64)(uintptr_t)obj->fence();
    } else if (d.Info.Type == KMT_SYNC_PERIODIC_MONITORED_FENCE) {
        d.Info.PeriodicMonitoredFence.FenceValueCPUVirtualAddress = obj->fence();
        d.Info.PeriodicMonitoredFence.FenceValueGPUVirtualAddress =
            (d.Info.Flags & KMT_SYNC_FLAG_NO_GPU_ACCESS) ? 0 : (UINT64)(uintptr_t)obj->fence();
    }
    d.Info.SharedHandle = h_global;
    d.hSyncObject = h_local;
    return KMT_STATUS_SUCCESS;
}

static __attribute__((noinline)) NTSTATUS kmt_destroy_sync_handle_sysv(UINT hSyncObject);
static WINAPI __attribute__((noinline)) NTSTATUS kmt_destroy_sync_handle(UINT hSyncObject);

static WINAPI __attribute__((noinline)) NTSTATUS kmt_create_sync_and_poke(void *p, KMT_CREATESYNCHRONIZATIONOBJECT2 &d2, KMT_CREATESYNCHRONIZATIONOBJECT *d1)
{
    NTSTATUS st = kmt_create_sync_sysv(d2);
    if (st != KMT_STATUS_SUCCESS) return st;
    bool ok = d1 ? (d1->hSyncObject = d2.hSyncObject, tt_poke_copy(p, d1, sizeof *d1))
                 : tt_poke_copy(p, &d2, sizeof d2);
    if (!ok) {
        kmt_destroy_sync_handle_sysv(d2.hSyncObject);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCreateSynchronizationObject2(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_CREATESYNCHRONIZATIONOBJECT2), &pst)) return pst;
    KMT_CREATESYNCHRONIZATIONOBJECT2 d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_create_sync_and_poke(p, d, nullptr);
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCreateSynchronizationObject(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_CREATESYNCHRONIZATIONOBJECT), &pst)) return pst;
    KMT_CREATESYNCHRONIZATIONOBJECT d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    if (d.Info.Type != KMT_SYNC_MUTEX && d.Info.Type != KMT_SYNC_SEMAPHORE)
        return KMT_STATUS_INVALID_PARAMETER;

    KMT_CREATESYNCHRONIZATIONOBJECT2 d2 = {};
    d2.hDevice = d.hDevice;
    d2.Info.Type = d.Info.Type;
    d2.Info.Flags = 0;
    if (d.Info.Type == KMT_SYNC_MUTEX) d2.Info.SynchronizationMutex.InitialState = d.Info.SynchronizationMutex.InitialState;
    else {
        d2.Info.Semaphore.MaxCount = d.Info.Semaphore.MaxCount;
        d2.Info.Semaphore.InitialCount = d.Info.Semaphore.InitialCount;
    }
    return kmt_create_sync_and_poke(p, d2, &d);
}

static __attribute__((noinline)) NTSTATUS kmt_destroy_sync_handle_sysv(UINT hSyncObject)
{
    kmt_state *st = kmt();
    if (st) kmt_multi_waiter_drain_retired(st);
    if (!hSyncObject) return KMT_STATUS_INVALID_PARAMETER;
    if (!st) return KMT_STATUS_NO_MEMORY;
    std::shared_ptr<kmt_sync_obj> dropped;
    std::shared_ptr<kmt_sync_obj> wake_obj;
    std::shared_ptr<bool> dead_alive;
    UINT gh = 0;
    {
        tt::SysvScopedWrLock l(st->lock);
        auto it = st->syncs.find(hSyncObject);
        if (it == st->syncs.end()) return KMT_STATUS_INVALID_PARAMETER;
        dropped = std::move(it->second.obj);
        dead_alive = std::move(it->second.alive);
        if (dead_alive) __atomic_store_n(dead_alive.get(), false, __ATOMIC_SEQ_CST);
        gh = dropped ? dropped->global_handle : 0;
        if (dropped && ((__atomic_load_n(dropped->wake_seq_ptr(), __ATOMIC_SEQ_CST) & 1u) ||
                        __atomic_load_n(&dropped->multi_waiters, __ATOMIC_SEQ_CST) != 0))
            wake_obj = dropped;
        st->syncs.erase(it);
        kmt_fast_sync_erase_locked(st, hSyncObject);
    }
    std::weak_ptr<kmt_sync_obj> wp = dropped;
    dropped.reset();
    kmt_sync_mark_dead(st, { dead_alive }, wake_obj ? std::vector<std::shared_ptr<kmt_sync_obj>>{ wake_obj } : std::vector<std::shared_ptr<kmt_sync_obj>>{});
    wake_obj.reset();
    if (gh && wp.expired()) {
        tt::SysvScopedWrLock l(st->lock);
        auto git = st->global_syncs.find(gh);
        if (git != st->global_syncs.end() && git->second.expired()) st->global_syncs.erase(git);
    }
    return KMT_STATUS_SUCCESS;
}

template <typename Obj>
static std::shared_ptr<Obj> kmt_lookup_global_weak(kmt_state *st,
                                                   std::unordered_map<UINT, std::weak_ptr<Obj>> &map,
                                                   UINT h_global)
{
    std::shared_ptr<Obj> obj;
    bool stale = false;
    {
        tt::SysvScopedRdLock l(st->lock);
        auto git = map.find(h_global);
        if (git != map.end()) {
            obj = git->second.lock();
            if (!obj) stale = true;
        }
    }
    if (stale) {
        tt::SysvScopedWrLock l(st->lock);
        auto git = map.find(h_global);
        if (git != map.end()) {
            obj = git->second.lock();
            if (!obj) map.erase(git);
        }
    }
    return obj;
}

static WINAPI __attribute__((noinline)) NTSTATUS kmt_destroy_sync_handle(UINT hSyncObject)
{
    return kmt_destroy_sync_handle_sysv(hSyncObject);
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTDestroySynchronizationObject(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_DESTROYSYNCHRONIZATIONOBJECT d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_destroy_sync_handle(d.hSyncObject);
}

static WINAPI NTSTATUS tt_D3DKMTOpenSynchronizationObject(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_OPENSYNCHRONIZATIONOBJECT), &pst)) return pst;
    KMT_OPENSYNCHRONIZATIONOBJECT d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    if (!is_kmt_global(d.hSharedHandle)) return KMT_STATUS_INVALID_PARAMETER;

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    std::shared_ptr<kmt_sync_obj> obj = kmt_lookup_global_weak(st, st->global_syncs, d.hSharedHandle);
    if (!obj) {
        if (tt_object *ro = kmt_fetch_remote_global(d.hSharedHandle, 2u)) {
            if (ro->type == TT_OBJ_CUSTOM && ro->u.custom.kind == KMT_NT_KIND && ro->u.custom.data) {
                obj = ((kmt_nt_bundle *)ro->u.custom.data)->sync;
                if (obj) obj->nt_shared = false;
            }
            tt_object_release(ro);
        }
    }
    if (!obj) {
        /* Never fabricate an unlinked kmt_sync_obj from legacy .kmt_gsync_* files (live global syncs
         * are fetched via kmt_fetch_remote_global with real fence_shm_fd/sem_fd); only reap dead files. */
        char dir[64];
        if (kmt_gsync_dir(dir, sizeof dir)) {
            char path[128];
            snprintf(path, sizeof path, "%s/.kmt_gsync_%08x", dir, d.hSharedHandle);
            kmt_gsync_rec rec = {};
            if (kmt_gsync_read(path, &rec) && rec.type >= KMT_SYNC_MUTEX && rec.type <= KMT_SYNC_PERIODIC_MONITORED_FENCE &&
                !tt_proc_alive((pid_t)rec.pid, rec.proc_start)) {
                kmt_gsync_unlink(path, rec.pid, rec.proc_start);
            }
        }
    }
    if (!obj) return KMT_STATUS_INVALID_PARAMETER;
    auto alive = tt::try_make_shared<bool>(true);
    if (!alive) return KMT_STATUS_NO_MEMORY;
    UINT h_local = 0;
    {
        tt::SysvScopedWrLock l(st->lock);
        if (!tt::try_hash_insert_probe(st->syncs)) return KMT_STATUS_NO_MEMORY;
        h_local = alloc_handle_locked(st);
        if (!h_local) return KMT_STATUS_NO_MEMORY;
        st->syncs[h_local] = { h_local, 0, KMT_SYNC_FLAG_SHARED, obj, std::move(alive) };
        kmt_fast_sync_insert_locked(st, h_local, KMT_SYNC_FLAG_SHARED, obj);
    }
    d.hSyncObject = h_local;
    if (!tt_poke_copy(p, &d, sizeof d)) {
        kmt_destroy_sync_handle_sysv(h_local);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTOpenSyncObjectFromNtHandle(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_OPENSYNCOBJECTFROMNTHANDLE), &pst)) return pst;
    KMT_OPENSYNCOBJECTFROMNTHANDLE d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;

    tt::Ref ref;
    kmt_nt_bundle *bundle = nullptr;
    if (NTSTATUS err = kmt_resolve_nt_bundle(d.hNtHandle, ref, &bundle)) return err;
    if (!bundle->sync) return KMT_STATUS_OBJECT_TYPE_MISMATCH;

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    auto alive = tt::try_make_shared<bool>(true);
    if (!alive) return KMT_STATUS_NO_MEMORY;
    UINT h_local = 0;
    {
        tt::SysvScopedWrLock l(st->lock);
        if (!tt::try_hash_insert_probe(st->syncs)) return KMT_STATUS_NO_MEMORY;
        h_local = alloc_handle_locked(st);
        if (!h_local) return KMT_STATUS_NO_MEMORY;
        st->syncs[h_local] = { h_local, 0, KMT_SYNC_FLAG_SHARED | KMT_SYNC_FLAG_NT_SECURITY, bundle->sync, std::move(alive) };
        kmt_fast_sync_insert_locked(st, h_local, KMT_SYNC_FLAG_SHARED | KMT_SYNC_FLAG_NT_SECURITY, bundle->sync);
    }
    d.hSyncObject = h_local;
    if (!tt_poke_copy(p, &d, sizeof d)) {
        kmt_destroy_sync_handle_sysv(h_local);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTOpenSyncObjectFromNtHandle2(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_OPENSYNCOBJECTFROMNTHANDLE2), &pst)) return pst;
    KMT_OPENSYNCOBJECTFROMNTHANDLE2 d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    if (!d.hDevice) return KMT_STATUS_INVALID_PARAMETER;

    tt::Ref ref;
    kmt_nt_bundle *bundle = nullptr;
    if (NTSTATUS err = kmt_resolve_nt_bundle(d.hNtHandle, ref, &bundle)) return err;
    if (!bundle->sync) return KMT_STATUS_OBJECT_TYPE_MISMATCH;

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    auto alive = tt::try_make_shared<bool>(true);
    if (!alive) return KMT_STATUS_NO_MEMORY;
    UINT h_local = 0;
    {
        tt::SysvScopedWrLock l(st->lock);
        if (!find_device_locked(st, d.hDevice)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt::try_hash_insert_probe(st->syncs)) return KMT_STATUS_NO_MEMORY;
        h_local = alloc_handle_locked(st);
        if (!h_local) return KMT_STATUS_NO_MEMORY;
        UINT flags = d.Flags | KMT_SYNC_FLAG_SHARED | KMT_SYNC_FLAG_NT_SECURITY;
        st->syncs[h_local] = { h_local, d.hDevice, flags, bundle->sync, std::move(alive) };
        kmt_fast_sync_insert_locked(st, h_local, flags, bundle->sync);
    }
    d.hSyncObject = h_local;
    if (bundle->sync->type == KMT_SYNC_MONITORED_FENCE || bundle->sync->type == KMT_SYNC_PERIODIC_MONITORED_FENCE) {
        d.MonitoredFence.FenceValueCPUVirtualAddress = bundle->sync->fence();
        d.MonitoredFence.FenceValueGPUVirtualAddress =
            (d.Flags & KMT_SYNC_FLAG_NO_GPU_ACCESS) ? 0 : (UINT64)(uintptr_t)bundle->sync->fence();
    } else {
        d.MonitoredFence.FenceValueCPUVirtualAddress = nullptr;
        d.MonitoredFence.FenceValueGPUVirtualAddress = 0;
    }
    if (!tt_poke_copy(p, &d, sizeof d)) {
        kmt_destroy_sync_handle_sysv(h_local);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}

static NTSTATUS kmt_open_nt_handle_from_name(void *p, bool want_sync)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_OPENNTHANDLEFROMNAME), &pst)) return pst;
    KMT_OPENNTHANDLEFROMNAME d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    d.hNtHandle = nullptr;
    if (!tt_poke_copy(p, &d, sizeof d)) return KMT_STATUS_ACCESS_VIOLATION;

    KMT_OBJECT_ATTRIBUTES oa = {};
    std::string canon;
    bool has_name = false;
    if (NTSTATUS err = kmt_parse_oa(d.pObjAttrib, true, &oa, &canon, &has_name)) return err;
    if (!has_name) return KMT_STATUS_OBJECT_NAME_INVALID;

    bool counted = false;
    tt_object *o = kmt_lookup_named_bundle_ci(canon, true, &counted);
    if (!o) return KMT_STATUS_OBJECT_NAME_NOT_FOUND;
    if (o->type != TT_OBJ_CUSTOM || o->u.custom.kind != KMT_NT_KIND || !o->u.custom.data) {
        kmt_named_drop(o, counted);
        return KMT_STATUS_OBJECT_TYPE_MISMATCH;
    }
    kmt_nt_bundle *b = (kmt_nt_bundle *)o->u.custom.data;
    if (want_sync ? !b->sync : (!b->resource && !b->mutex)) {
        kmt_named_drop(o, counted);
        return KMT_STATUS_OBJECT_TYPE_MISMATCH;
    }
    if (!d.dwDesiredAccess) {
        kmt_named_drop(o, counted);
        return KMT_STATUS_ACCESS_DENIED;
    }
    DWORD mapped = map_kmt_nt_access(d.dwDesiredAccess);
    DWORD req = mapped & ~0x00800000u;
    if (!req && !(d.dwDesiredAccess & 0x01000000u /* ACCESS_SYSTEM_SECURITY */)) {
        kmt_named_drop(o, counted);
        return KMT_STATUS_ACCESS_DENIED;
    }
    DWORD check_mask = (d.dwDesiredAccess & 0x02000000u)
        ? d.dwDesiredAccess
        : (req | (d.dwDesiredAccess & 0x0DE00000u) | (d.dwDesiredAccess & ~0x001F0003u & 0x00FFFFFFu));
    DWORD granted_sd = 0;
    if (DWORD se = tt_object_access_check(o, check_mask, false, &granted_sd)) {
        kmt_named_drop(o, counted);
        return se == 1314 /* ERROR_PRIVILEGE_NOT_HELD */ ? (NTSTATUS)0xC0000061 : KMT_STATUS_ACCESS_DENIED;
    }
    if ((d.dwDesiredAccess & 0x02000000u) && granted_sd) mapped = granted_sd | 0x00800000u;
    else if (d.dwDesiredAccess & 0x01000000u) mapped |= 0x01000000u;
    tt::Ref hold(tt_object_try_ref(o) ? o : nullptr);
    HANDLE h = tt_handle_alloc_counted(o, mapped, (oa.Attributes & 2 /* OBJ_INHERIT */) != 0, counted);
    if (!h) {
        tt_object_release(o);
        return KMT_STATUS_NO_MEMORY;
    }
    d.hNtHandle = h;
    if (!tt_poke_copy(p, &d, sizeof d)) {
        tt_handle_close_if(h, hold.get());
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTOpenSyncObjectNtHandleFromName(void *p)
{
    return kmt_open_nt_handle_from_name(p, true);
}

static WINAPI NTSTATUS tt_D3DKMTOpenNtHandleFromName(void *p)
{
    return kmt_open_nt_handle_from_name(p, false);
}

static WINAPI __attribute__((noinline, cold)) void kmt_signal_wake_slow(kmt_state *st, UINT handle)
{
    std::shared_ptr<kmt_sync_obj> obj;
    {
        tt::SysvScopedRdLock l(st->lock);
        auto it = st->syncs.find(handle);
        if (it != st->syncs.end()) obj = it->second.obj;
    }
    kmt_async_waiter *done_head = nullptr;
    if (obj && (__atomic_load_n(&st->wait_entering, __ATOMIC_SEQ_CST) != 0 ||
                __atomic_load_n(&obj->async_waiters, __ATOMIC_SEQ_CST) != 0 ||
                __atomic_load_n(&obj->multi_waiters, __ATOMIC_SEQ_CST) != 0)) {
        tt::SysvScopedLock l(st->sync_lock);
        if (!obj->async_waiter_list.empty()) kmt_eval_async_list_locked(st, obj->async_waiter_list, &done_head);
        if (obj->multi_waiter_head) kmt_wake_multi_locked(obj.get());
    }
    if (obj) {
        kmt_sync_wake_single(obj.get());
        if (obj->shm) kmt_fence_shm_bump(obj->shm->p);
    }
    kmt_finish_async_waiters(done_head);
}

static WINAPI __attribute__((noinline, cold)) NTSTATUS kmt_signal_sync_slow(const KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU *dp)
{
    KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU d = *dp;
    NTSTATUS pst = 0;
    size_t count = d.ObjectCount;
    size_t hbytes = 0, vbytes = 0;
    if (__builtin_mul_overflow(count, sizeof(UINT), &hbytes) ||
        __builtin_mul_overflow(count, sizeof(UINT64), &vbytes))
        return KMT_STATUS_INVALID_PARAMETER;
    if (!kmt_probe_read(d.ObjectHandleArray, hbytes, &pst)) return pst;
    if (!kmt_probe_read(d.FenceValueArray, vbytes, &pst)) return pst;

    tt::guest_array<UINT, 8> h_arr(count);
    tt::guest_array<uint64_t, 8> v_arr(count);
    tt::guest_array<std::shared_ptr<kmt_sync_obj>, 8> o_arr(count);
    if (!h_arr.p || !v_arr.p || !o_arr.p) return KMT_STATUS_NO_MEMORY;
    UINT *handles = h_arr.p;
    uint64_t *values = v_arr.p;
    std::shared_ptr<kmt_sync_obj> *objs = o_arr.p;
    if (!h_arr.read(d.ObjectHandleArray, count) || !v_arr.read(d.FenceValueArray, count))
        return KMT_STATUS_ACCESS_VIOLATION;

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    {
        tt::SysvScopedRdLock l(st->lock);
        if (!find_device_locked(st, d.hDevice)) return KMT_STATUS_INVALID_PARAMETER;
        for (size_t i = 0; i < count; i++) {
            auto it = st->syncs.find(handles[i]);
            if (it == st->syncs.end() || !it->second.obj) return KMT_STATUS_INVALID_PARAMETER;
            UINT ty = it->second.obj->type;
            if ((it->second.flags & KMT_SYNC_FLAG_NO_SIGNAL) ||
                (ty != KMT_SYNC_MONITORED_FENCE && ty != KMT_SYNC_PERIODIC_MONITORED_FENCE))
                return KMT_STATUS_INVALID_PARAMETER;
            objs[i] = it->second.obj;
        }
    }

    bool allow_rewind = (d.Flags & KMT_SIGNAL_FLAG_ALLOW_REWIND) != 0;
    kmt_async_waiter *done_head = nullptr;
    {
        tt::SysvScopedLock l(st->sync_lock);
        if (!allow_rewind) {
            for (size_t i = 0; i < count; i++) {
                UINT64 cur = __atomic_load_n(objs[i]->fence(), __ATOMIC_ACQUIRE);
                if (values[i] < cur) return KMT_STATUS_INVALID_PARAMETER;
            }
        }
        for (size_t i = 0; i < count; i++) {
            UINT64 *fv = objs[i]->fence();
            if (allow_rewind) {
                __atomic_store_n(fv, values[i], __ATOMIC_RELEASE);
                continue;
            }
            /* a CAS: another process may raise a shared fence at the same time (sync_lock is ours only) */
            UINT64 cur = __atomic_load_n(fv, __ATOMIC_RELAXED);
            while (values[i] > cur && !__atomic_compare_exchange_n(fv, &cur, values[i], false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
        }
        for (size_t i = 0; i < count; i++) {
            if (!objs[i]->async_waiter_list.empty())
                kmt_eval_async_list_locked(st, objs[i]->async_waiter_list, &done_head);
            kmt_wake_multi_locked(objs[i].get());
        }
    }
    for (size_t i = 0; i < count; i++) {
        kmt_sync_wake_single(objs[i].get());
        if (objs[i]->shm) kmt_fence_shm_bump(objs[i]->shm->p);
    }
    kmt_finish_async_waiters(done_head);
    return KMT_STATUS_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTSignalSynchronizationObjectFromCpu(void *p)
{
    KMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU d;
    if (__builtin_expect(!p || !tt_peek_copy(&d, p, sizeof d), 0)) return KMT_STATUS_INVALID_PARAMETER;
    if (__builtin_expect(!d.ObjectCount || !d.ObjectHandleArray || !d.FenceValueArray, 0))
        return KMT_STATUS_INVALID_PARAMETER;
    if (__builtin_expect(d.ObjectCount == 1 && !(d.Flags & KMT_SIGNAL_FLAG_ALLOW_REWIND), 1)) {
        UINT h = 0;
        int64_t val_i = 0;
        if (__builtin_expect(!tt_peek_u32(d.ObjectHandleArray, &h) ||
                             !tt_peek_i64(d.FenceValueArray, &val_i), 0))
            return KMT_STATUS_INVALID_PARAMETER;
        UINT64 val = (UINT64)val_i;
        kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
        if (__builtin_expect(st != nullptr, 1)) {
            bool need_wake = false;
            bool fallback = false;
            {
                KmtFastRdGuard l(st->fast_lock);
                if (!st->fast_device_overflow && !st->fast_sync_overflow) {
                    if (__builtin_expect(!kmt_fast_has_device(st, d.hDevice), 0)) return KMT_STATUS_INVALID_PARAMETER;
                    const kmt_fast_sync *fs = kmt_fast_find_sync(st, h);
                    if (__builtin_expect(!fs, 0)) return KMT_STATUS_INVALID_PARAMETER;
                    if (__builtin_expect((fs->flags & KMT_SYNC_FLAG_NO_SIGNAL) ||
                                         (fs->type != KMT_SYNC_MONITORED_FENCE && fs->type != KMT_SYNC_PERIODIC_MONITORED_FENCE), 0))
                        return KMT_STATUS_INVALID_PARAMETER;
                    if (__builtin_expect(fs->is_shm, 0)) {
                        fallback = true;
                    } else {
                        UINT64 *fv = fs->fence;
                        UINT64 cur = __atomic_load_n(fv, __ATOMIC_ACQUIRE);
                        if (__builtin_expect(val < cur, 0)) return KMT_STATUS_INVALID_PARAMETER;
                        while (val > cur && !__atomic_compare_exchange_n(fv, &cur, val, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {
                            if (__builtin_expect(val < cur, 0)) return KMT_STATUS_INVALID_PARAMETER;
                        }
                        if (val == cur) __atomic_thread_fence(__ATOMIC_SEQ_CST);
                        uint32_t w = __atomic_load_n(&st->wait_entering, __ATOMIC_SEQ_CST);
                        w |= __atomic_load_n(fs->async_waiters, __ATOMIC_SEQ_CST);
                        w |= __atomic_load_n(fs->multi_waiters, __ATOMIC_SEQ_CST);
                        w |= (__atomic_load_n(fs->wake_seq, __ATOMIC_SEQ_CST) & 1u);
                        if (__builtin_expect(w == 0, 1)) return KMT_STATUS_SUCCESS;
                        need_wake = true;
                    }
                } else {
                    fallback = true;
                }
            }
            if (need_wake) { kmt_signal_wake_slow(st, h); return KMT_STATUS_SUCCESS; }
            if (!fallback) return KMT_STATUS_SUCCESS;
        }
    }
    return kmt_signal_sync_slow(&d);
}

static WINAPI __attribute__((noinline, cold)) NTSTATUS kmt_wait_sync_slow(const KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU *dp)
{
    KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU d = *dp;
    NTSTATUS pst = 0;
    size_t count = d.ObjectCount;
    size_t hbytes = 0, vbytes = 0;
    if (__builtin_mul_overflow(count, sizeof(UINT), &hbytes) ||
        __builtin_mul_overflow(count, sizeof(UINT64), &vbytes))
        return KMT_STATUS_INVALID_PARAMETER;
    if (!kmt_probe_read(d.ObjectHandleArray, hbytes, &pst)) return pst;
    if (!kmt_probe_read(d.FenceValueArray, vbytes, &pst)) return pst;

    tt::guest_array<UINT, 8> h_arr(count);
    tt::guest_array<uint64_t, 8> t_arr(count);
    tt::guest_array<std::shared_ptr<kmt_sync_obj>, 8> o_arr(count);
    tt::guest_array<std::shared_ptr<bool>, 8> a_arr(count);
    if (!h_arr.p || !t_arr.p || !o_arr.p || !a_arr.p) return KMT_STATUS_NO_MEMORY;
    UINT *handles = h_arr.p;
    uint64_t *targets = t_arr.p;
    std::shared_ptr<kmt_sync_obj> *objs = o_arr.p;
    std::shared_ptr<bool> *alives = a_arr.p;
    if (!h_arr.read(d.ObjectHandleArray, count) || !t_arr.read(d.FenceValueArray, count))
        return KMT_STATUS_ACCESS_VIOLATION;

    tt::Ref async_ev;
    if (d.hAsyncEvent) {
        if (tt_is_pseudo_handle(d.hAsyncEvent)) return KMT_STATUS_OBJECT_TYPE_MISMATCH;
        async_ev = tt::handle(d.hAsyncEvent, 0);
        if (!async_ev) return KMT_STATUS_INVALID_HANDLE;
        if (async_ev->type != TT_OBJ_EVENT) return KMT_STATUS_OBJECT_TYPE_MISMATCH;
    }

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    std::shared_ptr<bool> dev_alive;
    {
        tt::SysvScopedRdLock l(st->lock);
        kmt_device *dev = find_device_locked(st, d.hDevice);
        if (!dev) return KMT_STATUS_INVALID_PARAMETER;
        dev_alive = dev->alive;
        for (size_t i = 0; i < count; i++) {
            auto it = st->syncs.find(handles[i]);
            if (it == st->syncs.end() || !it->second.obj) return KMT_STATUS_INVALID_PARAMETER;
            UINT ty = it->second.obj->type;
            if ((it->second.flags & KMT_SYNC_FLAG_NO_WAIT) ||
                (ty != KMT_SYNC_MONITORED_FENCE && ty != KMT_SYNC_PERIODIC_MONITORED_FENCE))
                return KMT_STATUS_INVALID_PARAMETER;
            objs[i] = it->second.obj;
            alives[i] = it->second.alive;
        }
    }

    bool wait_any = (d.Flags & KMT_WAIT_FLAG_WAIT_ANY) != 0;
    /* Lock-free fast path when the fence condition is already satisfied. */
    if (kmt_sync_condition_met(objs, targets, count, wait_any)) {
        if (async_ev) tt_event_set(async_ev.get());
        return KMT_STATUS_SUCCESS;
    }

    auto is_dead = [&]() -> bool {
        if (dev_alive && !__atomic_load_n(dev_alive.get(), __ATOMIC_ACQUIRE)) return true;
        bool any_dead = false, any_alive = false;
        for (size_t i = 0; i < count; i++) {
            if (!alives[i] || !__atomic_load_n(alives[i].get(), __ATOMIC_ACQUIRE)) any_dead = true;
            else any_alive = true;
        }
        return (!wait_any && any_dead) || (wait_any && !any_alive);
    };
    if (async_ev) {
        kmt_async_waiter *aw = new (std::nothrow) kmt_async_waiter();
        if (!aw) return KMT_STATUS_NO_MEMORY;
        std::vector<kmt_sync_obj *> uniq_objs;
        std::vector<kmt_fence_map *> uniq_shms;
        bool prep_ok = tt::try_vec_grow(aw->objs, count) &&
                       tt::try_vec_grow(aw->targets, count) &&
                       tt::try_vec_grow(uniq_objs, count) &&
                       tt::try_vec_grow(aw->linked_objs, count);
        if (prep_ok) {
            for (size_t i = 0; i < count; i++) {
                aw->objs.push_back(objs[i]);
                aw->targets.push_back(targets[i]);
                uniq_objs.push_back(objs[i].get());
            }
            if (count > 1u) {
                std::sort(uniq_objs.begin(), uniq_objs.end());
                uniq_objs.erase(std::unique(uniq_objs.begin(), uniq_objs.end()), uniq_objs.end());
            }
            for (size_t i = 0; i < count; i++) {
                if (objs[i]->shm) {
                    if (!tt::try_vec_grow(uniq_shms, uniq_shms.size() + 1u)) { prep_ok = false; break; }
                    uniq_shms.push_back(objs[i]->shm.get());
                }
            }
            if (prep_ok && uniq_shms.size() > 1u) {
                std::sort(uniq_shms.begin(), uniq_shms.end());
                uniq_shms.erase(std::unique(uniq_shms.begin(), uniq_shms.end()), uniq_shms.end());
            }
            if (prep_ok && !uniq_shms.empty())
                prep_ok = tt::try_vec_grow(aw->linked_shms, uniq_shms.size());
        }
        if (!prep_ok) { delete aw; return KMT_STATUS_NO_MEMORY; }
        for (kmt_sync_obj *uo : uniq_objs) {
            for (size_t i = 0; i < count; i++) {
                if (objs[i].get() == uo) { aw->linked_objs.push_back(objs[i]); break; }
            }
        }
        for (kmt_fence_map *um : uniq_shms) {
            for (size_t i = 0; i < count; i++) {
                if (objs[i]->shm.get() == um) { aw->linked_shms.push_back(objs[i]->shm); break; }
            }
        }
        aw->wait_any = wait_any;

        bool met = false;
        bool dead_now = false;
        bool oom_now = false;
        struct WaitEnterGuard : tt_unwind_entry {
            uint32_t *cnt;
            static void drop(void *p) { if (p) __atomic_sub_fetch((uint32_t *)p, 1u, __ATOMIC_RELEASE); }
            __attribute__((always_inline)) explicit WaitEnterGuard(uint32_t *c) : tt_unwind_entry(nullptr, drop), cnt(c) {
                tt_nosuspend_enter();
                __atomic_add_fetch(cnt, 1u, __ATOMIC_SEQ_CST);
                if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) tt_unwind_locks.e[at].obj = cnt;
                tt_nosuspend_leave();
            }
            __attribute__((always_inline)) ~WaitEnterGuard() {
                tt_nosuspend_enter();
                if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) tt_unwind_locks.e[at].obj = nullptr;
                __atomic_sub_fetch(cnt, 1u, __ATOMIC_RELEASE);
                tt_nosuspend_leave();
            }
        };
        {
            WaitEnterGuard eg(&st->wait_entering);
            tt::SysvScopedLock l(st->sync_lock);
            met = kmt_sync_condition_met(objs, targets, count, wait_any);
            if (!met) {
                if (is_dead()) {
                    dead_now = true;
                } else {
                    bool grow_ok = tt::try_vec_grow(st->async_waiters, st->async_waiters.size() + 1u);
                    for (size_t i = 0; grow_ok && i < uniq_objs.size(); i++)
                        grow_ok = tt::try_vec_grow(uniq_objs[i]->async_waiter_list, uniq_objs[i]->async_waiter_list.size() + 1u);
                    for (size_t i = 0; grow_ok && i < uniq_shms.size(); i++)
                        grow_ok = tt::try_vec_grow(uniq_shms[i]->async_waiter_list, uniq_shms[i]->async_waiter_list.size() + 1u);
                    if (!grow_ok) {
                        oom_now = true;
                    } else {
                        aw->event = async_ev.release();
                        aw->all_idx = st->async_waiters.size();
                        aw->linked = true;
                        st->async_waiters.push_back(aw);
                        for (kmt_sync_obj *uo : uniq_objs) {
                            uo->async_waiter_list.push_back(aw);
                            __atomic_add_fetch(&uo->async_waiters, 1u, __ATOMIC_SEQ_CST);
                        }
                        for (kmt_fence_map *um : uniq_shms) um->async_waiter_list.push_back(aw);
                        kmt_fence_watch_need_locked(st, objs, count);
                        aw = nullptr;
                    }
                }
            }
        }
        delete aw;
        if (dead_now) return KMT_STATUS_INVALID_HANDLE;
        if (oom_now) return KMT_STATUS_NO_MEMORY;
        if (met) tt_event_set(async_ev.get());
        return KMT_STATUS_SUCCESS;
    }

    /* Per-object futex wait for single fences (local and NT-shared) avoids process-wide sync_cond broadcasts. */
    if (count == 1) {
        kmt_sync_obj *o = objs[0].get();
        uint64_t target = targets[0];
        bool *da = dev_alive.get();
        bool *sa = alives[0].get();
        struct ShmWaiterGuard : tt_unwind_entry {
            uint32_t *cnt;
            static void drop(void *p) { if (p) __atomic_sub_fetch((uint32_t *)p, 1u, __ATOMIC_SEQ_CST); }
            __attribute__((always_inline)) explicit ShmWaiterGuard(uint32_t *c) : tt_unwind_entry(nullptr, drop), cnt(c) {
                if (cnt) {
                    tt_nosuspend_enter();
                    __atomic_add_fetch(cnt, 1u, __ATOMIC_SEQ_CST);
                    if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) tt_unwind_locks.e[at].obj = cnt;
                    tt_nosuspend_leave();
                }
            }
            __attribute__((always_inline)) ~ShmWaiterGuard() {
                if (cnt) {
                    tt_nosuspend_enter();
                    if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
                    __atomic_sub_fetch(cnt, 1u, __ATOMIC_SEQ_CST);
                    tt_nosuspend_leave();
                }
            }
        } shm_guard{ o->shm ? &st->single_shm_waiters : nullptr };
        if (o->shm && __atomic_load_n(&st->fence_watch_idle, __ATOMIC_SEQ_CST)) {
            tt::SysvScopedLock l(st->sync_lock);
            kmt_fence_watch_need_locked(st, objs, 1);
        }
        uint32_t *wseq = o->wake_seq_ptr();
        for (;;) {
            if (__atomic_load_n(o->fence(), __ATOMIC_ACQUIRE) >= target) return KMT_STATUS_SUCCESS;
            if ((da && !__atomic_load_n(da, __ATOMIC_ACQUIRE)) || (sa && !__atomic_load_n(sa, __ATOMIC_ACQUIRE)))
                return KMT_STATUS_INVALID_HANDLE;
            uint32_t seq = __atomic_load_n(wseq, __ATOMIC_SEQ_CST);
            if (!(seq & 1u)) {
                if (!__atomic_compare_exchange_n(wseq, &seq, seq | 1u, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) continue;
                seq |= 1u;
            }
            if (__atomic_load_n(o->fence(), __ATOMIC_ACQUIRE) >= target) return KMT_STATUS_SUCCESS;
            if ((da && !__atomic_load_n(da, __ATOMIC_ACQUIRE)) || (sa && !__atomic_load_n(sa, __ATOMIC_ACQUIRE)))
                return KMT_STATUS_INVALID_HANDLE;
            kmt_futex_wait_priv(wseq, seq);
        }
    }

    bool has_shm = false;
    kmt_multi_waiter_drain_retired(st);
    tt::UnwindUndo mw_undo(nullptr, kmt_multi_waiter_drop, /*at_end=*/true);
    kmt_multi_waiter *mw = nullptr;
    {
        tt::NoStop ns;
        mw = kmt_multi_waiter_alloc(st, objs, count, &has_shm);
        if (mw) mw_undo.held(mw);
    }
    if (!mw) return KMT_STATUS_NO_MEMORY;
    bool reg_ok = false;
    {
        tt::SysvScopedLock l(st->sync_lock);
        reg_ok = kmt_multi_waiter_register_locked(mw);
        if (reg_ok) {
            if (has_shm) kmt_fence_watch_need_locked(st, objs, count);
        } else {
            mw_undo.end();
            delete mw;
            mw = nullptr;
        }
    }
    if (!reg_ok) return KMT_STATUS_NO_MEMORY;
    NTSTATUS ret = KMT_STATUS_SUCCESS;
    for (;;) {
        if (kmt_sync_condition_met(objs, targets, count, wait_any)) { ret = KMT_STATUS_SUCCESS; break; }
        if (is_dead()) { ret = KMT_STATUS_INVALID_HANDLE; break; }
        if (has_shm && __atomic_load_n(&st->fence_watch_idle, __ATOMIC_SEQ_CST)) {
            tt::SysvScopedLock l(st->sync_lock);
            kmt_fence_watch_need_locked(st, objs, count);
        }
        uint32_t seq = __atomic_load_n(&mw->seq, __ATOMIC_SEQ_CST);
        if (!(seq & 1u)) {
            if (!__atomic_compare_exchange_n(&mw->seq, &seq, seq | 1u, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) continue;
            seq |= 1u;
        }
        if (kmt_sync_condition_met(objs, targets, count, wait_any)) { ret = KMT_STATUS_SUCCESS; break; }
        if (is_dead()) { ret = KMT_STATUS_INVALID_HANDLE; break; }
        kmt_futex_wait_priv(&mw->seq, seq);
    }
    {
        tt::SysvScopedLock l(st->sync_lock);
        kmt_multi_waiter_unregister_locked(mw);
        mw_undo.end();
        delete mw;
    }
    return ret;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTWaitForSynchronizationObjectFromCpu(void *p)
{
    KMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU d;
    if (__builtin_expect(!p || !tt_peek_copy(&d, p, sizeof d), 0)) return KMT_STATUS_INVALID_PARAMETER;
    if (__builtin_expect(!d.ObjectCount || !d.ObjectHandleArray || !d.FenceValueArray, 0))
        return KMT_STATUS_INVALID_PARAMETER;
    if (__builtin_expect((d.Flags & ~KMT_WAIT_FLAG_WAIT_ANY) != 0, 0)) return KMT_STATUS_INVALID_PARAMETER;
    if (__builtin_expect(d.ObjectCount == 1 && !d.hAsyncEvent, 1)) {
        UINT h = 0;
        int64_t target_i = 0;
        if (__builtin_expect(!tt_peek_u32(d.ObjectHandleArray, &h) ||
                             !tt_peek_i64(d.FenceValueArray, &target_i), 0))
            return KMT_STATUS_INVALID_PARAMETER;
        UINT64 target = (UINT64)target_i;
        kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
        if (__builtin_expect(st != nullptr, 1)) {
            KmtFastRdGuard l(st->fast_lock);
            if (!st->fast_device_overflow && !st->fast_sync_overflow) {
                if (__builtin_expect(!kmt_fast_has_device(st, d.hDevice), 0)) return KMT_STATUS_INVALID_PARAMETER;
                const kmt_fast_sync *fs = kmt_fast_find_sync(st, h);
                if (__builtin_expect(!fs, 0)) return KMT_STATUS_INVALID_PARAMETER;
                if (__builtin_expect((fs->flags & KMT_SYNC_FLAG_NO_WAIT) ||
                                     (fs->type != KMT_SYNC_MONITORED_FENCE && fs->type != KMT_SYNC_PERIODIC_MONITORED_FENCE), 0))
                    return KMT_STATUS_INVALID_PARAMETER;
                if (__builtin_expect(__atomic_load_n(fs->fence, __ATOMIC_ACQUIRE) >= target, 1))
                    return KMT_STATUS_SUCCESS;
            }
        }
    }
    return kmt_wait_sync_slow(&d);
}

/* ---- keyed mutexes ---- */

static WINAPI NTSTATUS kmt_create_mutex_impl(KMT_CREATEKEYEDMUTEX2 &d)
{
    if (d.PrivateRuntimeDataSize && !d.pPrivateRuntimeData) return KMT_STATUS_INVALID_PARAMETER;
    if (d.PrivateRuntimeDataSize) {
        NTSTATUS pst = 0;
        if (!kmt_probe_read(d.pPrivateRuntimeData, d.PrivateRuntimeDataSize, &pst)) return pst;
    }

    bool nt_shared = (d.Flags & 1u) != 0;
    NTSTATUS shm_err = KMT_STATUS_NO_MEMORY;
    auto obj = kmt_mutex_create_shm(d.InitialValue, nt_shared,
                                    d.PrivateRuntimeDataSize ? d.pPrivateRuntimeData : nullptr,
                                    d.PrivateRuntimeDataSize, &shm_err);
    if (!obj) return shm_err;

    auto alive = tt::try_make_shared<bool>(true);
    if (!alive) return KMT_STATUS_NO_MEMORY;
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    UINT h_local = 0, h_global = 0;
    if (!nt_shared) {
        h_global = kmt_alloc_global_published(st);
        if (!h_global) return KMT_STATUS_NO_MEMORY;
    }
    {
        tt::SysvScopedWrLock l(st->lock);
        bool probe_ok = h_global ? kmt_try_hash_insert2(st->global_mutexes, st->mutexes)
                                 : tt::try_hash_insert_probe(st->mutexes);
        if (!probe_ok || !(h_local = alloc_handle_locked(st))) {
            l.unlock();
            if (h_global) kmt_reg_unpublish_global(h_global);
            return KMT_STATUS_NO_MEMORY;
        }
        if (h_global) {
            obj->global_handle = h_global;
            st->global_mutexes[h_global] = obj;
        }
        st->mutexes[h_local] = { h_local, obj, std::move(alive) };
    }
    d.hSharedHandle = h_global;
    d.hKeyedMutex = h_local;
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS kmt_destroy_mutex_handle(UINT hKeyedMutex);

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCreateKeyedMutex2(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_CREATEKEYEDMUTEX2), &pst)) return pst;
    KMT_CREATEKEYEDMUTEX2 d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS st = kmt_create_mutex_impl(d);
    if (st == KMT_STATUS_SUCCESS && !tt_poke_copy(p, &d, sizeof d)) {
        kmt_destroy_mutex_handle(d.hKeyedMutex);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return st;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCreateKeyedMutex(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_CREATEKEYEDMUTEX), &pst)) return pst;
    KMT_CREATEKEYEDMUTEX d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;

    KMT_CREATEKEYEDMUTEX2 d2 = {};
    d2.InitialValue = d.InitialValue;
    NTSTATUS st = kmt_create_mutex_impl(d2);
    if (st == KMT_STATUS_SUCCESS) {
        d.hSharedHandle = d2.hSharedHandle;
        d.hKeyedMutex = d2.hKeyedMutex;
        if (!tt_poke_copy(p, &d, sizeof d)) {
            kmt_destroy_mutex_handle(d.hKeyedMutex);
            return KMT_STATUS_ACCESS_VIOLATION;
        }
    }
    return st;
}

static WINAPI NTSTATUS kmt_destroy_mutex_handle(UINT hKeyedMutex)
{
    if (!hKeyedMutex) return KMT_STATUS_INVALID_PARAMETER;

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    std::shared_ptr<kmt_mutex_obj> obj;
    std::shared_ptr<bool> alive;
    UINT gh = 0;
    {
        tt::SysvScopedWrLock l(st->lock);
        auto it = st->mutexes.find(hKeyedMutex);
        if (it == st->mutexes.end()) return KMT_STATUS_INVALID_PARAMETER;
        obj = std::move(it->second.obj);
        alive = std::move(it->second.alive);
        gh = obj ? obj->global_handle : 0;
        st->mutexes.erase(it);
    }
    if (obj && obj->shm) {
        uint32_t my_pid = kmt_my_pid();
        uint64_t my_start = kmt_my_start();
        bool wake = false;
        {
            KmtShmGuard g(obj->shm);
            if (alive) *alive = false;
            if (obj->shm->held && obj->shm->owner_pid == my_pid &&
                obj->shm->owner_start == my_start && obj->shm->owner_local == hKeyedMutex) {
                __atomic_store_n(&obj->shm->held, 0u, __ATOMIC_RELEASE);
                obj->shm->owner_pid = 0;
                obj->shm->owner_tid = 0;
                obj->shm->owner_start = 0;
                obj->shm->owner_local = 0;
                obj->shm->abandoned = 1;
            }
            kmt_shm_bump_seq_locked(obj->shm);
            wake = obj->shm->waiters != 0;
            obj->shm->waiters = 0;
        }
        if (wake) kmt_shm_wake_all(obj->shm);
    }
    std::weak_ptr<kmt_mutex_obj> wp = obj;
    obj.reset();
    if (gh && wp.expired()) {
        tt::SysvScopedWrLock l(st->lock);
        auto git = st->global_mutexes.find(gh);
        if (git != st->global_mutexes.end() && git->second.expired()) st->global_mutexes.erase(git);
    }
    return KMT_STATUS_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTDestroyKeyedMutex(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_DESTROYKEYEDMUTEX d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_destroy_mutex_handle(d.hKeyedMutex);
}

static NTSTATUS kmt_open_mutex_common(const std::shared_ptr<kmt_mutex_obj> &obj,
                                      void *priv_buf, UINT *priv_size, bool write_size_out, UINT *out_local)
{
    if (*priv_size && !priv_buf) return KMT_STATUS_INVALID_PARAMETER;
    if (!obj || !obj->shm) return KMT_STATUS_INVALID_HANDLE;
    tt::TryBuf data_copy;
    {
        KmtShmGuard g(obj->shm);
        if (!obj->read_priv_locked(data_copy)) return KMT_STATUS_NO_MEMORY;
    }
    UINT actual = (UINT)data_copy.size();
    if (priv_buf) {
        if (*priv_size < actual) {
            if (write_size_out) { *priv_size = actual; return KMT_STATUS_BUFFER_TOO_SMALL; }
            return KMT_STATUS_INVALID_PARAMETER;
        }
        if (write_size_out && actual) {
            NTSTATUS pst = 0;
            if (!kmt_probe_write(priv_buf, actual, &pst)) return pst;
        }
    }

    auto alive = tt::try_make_shared<bool>(true);
    if (!alive) return KMT_STATUS_NO_MEMORY;
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    UINT h_local = 0;
    {
        tt::SysvScopedWrLock l(st->lock);
        if (!tt::try_hash_insert_probe(st->mutexes)) return KMT_STATUS_NO_MEMORY;
        h_local = alloc_handle_locked(st);
        if (!h_local) return KMT_STATUS_NO_MEMORY;
        st->mutexes[h_local] = { h_local, obj, std::move(alive) };
    }
    if (write_size_out && priv_buf && actual && !tt_poke_copy(priv_buf, data_copy.data(), actual)) {
        kmt_destroy_mutex_handle(h_local);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    if (write_size_out) *priv_size = actual;
    *out_local = h_local;
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS kmt_open_mutex_global_impl(UINT hSharedHandle, void *priv_buf, UINT *priv_size, UINT *out_local)
{
    if (!is_kmt_global(hSharedHandle)) return KMT_STATUS_INVALID_PARAMETER;
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    std::shared_ptr<kmt_mutex_obj> obj;
    bool stale_m = false, stale_r = false;
    {
        tt::SysvScopedRdLock l(st->lock);
        auto git = st->global_mutexes.find(hSharedHandle);
        if (git != st->global_mutexes.end()) {
            obj = git->second.lock();
            if (!obj) stale_m = true;
        }
        if (!obj) {
            auto grit = st->global_resources.find(hSharedHandle);
            if (grit != st->global_resources.end()) {
                if (auto res = grit->second.lock()) obj = res->keyed_mutex;
                else stale_r = true;
            }
        }
    }
    if (!obj && (stale_m || stale_r)) {
        tt::SysvScopedWrLock l(st->lock);
        if (stale_m) {
            auto git = st->global_mutexes.find(hSharedHandle);
            if (git != st->global_mutexes.end()) {
                obj = git->second.lock();
                if (!obj) st->global_mutexes.erase(git);
            }
        }
        if (!obj && stale_r) {
            auto grit = st->global_resources.find(hSharedHandle);
            if (grit != st->global_resources.end()) {
                if (auto res = grit->second.lock()) obj = res->keyed_mutex;
                else st->global_resources.erase(grit);
            }
        }
    }
    if (!obj) {
        if (tt_object *ro = kmt_fetch_remote_global(hSharedHandle, 4u)) {
            if (ro->type == TT_OBJ_CUSTOM && ro->u.custom.kind == KMT_NT_KIND && ro->u.custom.data) {
                kmt_nt_bundle *b = (kmt_nt_bundle *)ro->u.custom.data;
                obj = b->mutex ? b->mutex : (b->resource ? b->resource->keyed_mutex : nullptr);
                if (obj) obj->nt_shared = false;
            }
            tt_object_release(ro);
        }
    }
    if (!obj) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_open_mutex_common(obj, priv_buf, priv_size, false, out_local);
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTOpenKeyedMutex2(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_OPENKEYEDMUTEX2), &pst)) return pst;
    KMT_OPENKEYEDMUTEX2 d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS err = kmt_open_mutex_global_impl(d.hSharedHandle, d.pPrivateRuntimeData, &d.PrivateRuntimeDataSize, &d.hKeyedMutex);
    if (err == KMT_STATUS_SUCCESS && !tt_poke_copy(p, &d, sizeof d)) {
        kmt_destroy_mutex_handle(d.hKeyedMutex);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return err;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTOpenKeyedMutex(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_OPENKEYEDMUTEX), &pst)) return pst;
    KMT_OPENKEYEDMUTEX d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;

    UINT zero_sz = 0;
    NTSTATUS st = kmt_open_mutex_global_impl(d.hSharedHandle, nullptr, &zero_sz, &d.hKeyedMutex);
    if (st == KMT_STATUS_SUCCESS && !tt_poke_copy(p, &d, sizeof d)) {
        kmt_destroy_mutex_handle(d.hKeyedMutex);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return st;
}

static WINAPI NTSTATUS tt_D3DKMTOpenKeyedMutexFromNtHandle(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_OPENKEYEDMUTEXFROMNTHANDLE), &pst)) return pst;
    KMT_OPENKEYEDMUTEXFROMNTHANDLE d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;

    tt::Ref ref;
    kmt_nt_bundle *bundle = nullptr;
    if (NTSTATUS err = kmt_resolve_nt_bundle(d.hNtHandle, ref, &bundle)) return err;
    if (bundle->resource || !bundle->mutex) return KMT_STATUS_OBJECT_TYPE_MISMATCH;

    NTSTATUS err = kmt_open_mutex_common(bundle->mutex, d.pPrivateRuntimeData, &d.PrivateRuntimeDataSize, true, &d.hKeyedMutex);
    if (err == KMT_STATUS_SUCCESS || err == KMT_STATUS_BUFFER_TOO_SMALL) {
        if (!tt_poke_copy(p, &d, sizeof d)) {
            if (err == KMT_STATUS_SUCCESS) kmt_destroy_mutex_handle(d.hKeyedMutex);
            return KMT_STATUS_ACCESS_VIOLATION;
        }
    }
    return err;
}

static inline bool kmt_ts_ge(const struct timespec &a, const struct timespec &b)
{
    return (a.tv_sec > b.tv_sec) || (a.tv_sec == b.tv_sec && a.tv_nsec >= b.tv_nsec);
}

static inline struct timespec kmt_ts_add_ms(const struct timespec &t, uint32_t ms)
{
    struct timespec r = t;
    uint64_t nsec = (uint64_t)r.tv_nsec + (uint64_t)ms * 1000000ull;
    r.tv_sec += (time_t)(nsec / 1000000000ull);
    r.tv_nsec = (long)(nsec % 1000000000ull);
    return r;
}

static int g_kmt_shm_die_ms = -1;
static WINAPI __attribute__((noinline, cold)) int kmt_shm_die_ms_init(void)
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    int ms = 0;
    if (h && h[0] == '1') {
        char *d = tt_env_get("TT_TEST_KMT_SHM_DIE_MS");
        ms = d ? atoi(d) : 0;
        free(d);
        if (ms < 0) ms = 0;
    }
    __atomic_store_n(&g_kmt_shm_die_ms, ms, __ATOMIC_RELAXED);
    return ms;
}

static NTSTATUS kmt_acquire_mutex_shm(const std::shared_ptr<kmt_mutex_obj> &obj,
                                      const std::shared_ptr<bool> &local_alive,
                                      UINT owner_local, UINT64 key,
                                      bool timed, bool immediate, const struct timespec &deadline,
                                      UINT64 *out_fence, tt::TryBuf *out_priv)
{
    if (!obj || !obj->shm) return KMT_STATUS_INVALID_HANDLE;
    kmt_mutex_shm *shm = obj->shm;
    uint32_t my_pid = kmt_my_pid();
    uint32_t my_tid = kmt_my_tid();
    uint64_t my_start = kmt_my_start();

    bool flushed = false;
    KmtShmGuard g(shm);
    int shm_die_ms = __atomic_load_n(&g_kmt_shm_die_ms, __ATOMIC_RELAXED);
    if (__builtin_expect(shm_die_ms < 0, 0)) shm_die_ms = kmt_shm_die_ms_init();
    if (__builtin_expect(shm_die_ms > 0, 0)) { usleep((useconds_t)shm_die_ms * 1000u); _exit(3); }
    for (;;) {
        if (local_alive && !*local_alive) return KMT_STATUS_INVALID_HANDLE;
        if (shm->abandoned) {
            if (out_priv && !obj->read_priv_locked(*out_priv)) return KMT_STATUS_NO_MEMORY;
            return KMT_STATUS_ABANDONED_WAIT_0;
        }
        if (!shm->held && shm->key == key) {
            if (out_priv && !obj->read_priv_locked(*out_priv)) return KMT_STATUS_NO_MEMORY;
            shm->owner_pid = my_pid;
            shm->owner_tid = my_tid;
            shm->owner_start = my_start;
            shm->owner_local = owner_local;
            __atomic_store_n(&shm->held, 1u, __ATOMIC_RELEASE);
            if (out_fence) *out_fence = shm->fence_value;
            return KMT_STATUS_SUCCESS;
        }

        if (shm->held && shm->owner_pid != 0 && shm->owner_pid != my_pid) {
            uint32_t opid = shm->owner_pid;
            uint64_t ostart = shm->owner_start;
            g.unlock();
            bool dead = kmt_owner_is_dead(opid, ostart);
            g.relock();
            if (dead) {
                if (shm->held && shm->owner_pid == opid && shm->owner_start == ostart) {
                    __atomic_store_n(&shm->held, 0u, __ATOMIC_RELEASE);
                    shm->owner_pid = 0;
                    shm->owner_tid = 0;
                    shm->owner_start = 0;
                    shm->owner_local = 0;
                    shm->abandoned = 1;
                    kmt_shm_bump_seq_locked(shm);
                    if (shm->waiters) {
                        shm->waiters = 0;
                        g.unlock();
                        kmt_shm_wake_all(shm);
                        g.relock();
                    }
                }
                continue;
            }
            if (local_alive && !*local_alive) return KMT_STATUS_INVALID_HANDLE;
            if (shm->abandoned) {
                if (out_priv && !obj->read_priv_locked(*out_priv)) return KMT_STATUS_NO_MEMORY;
                return KMT_STATUS_ABANDONED_WAIT_0;
            }
            if (!shm->held && shm->key == key) continue;
        }

        if (!flushed && shm->held && shm->releasing && shm->owner_pid == my_pid) {
            flushed = true;
            g.unlock();
            tt_vk_km_flush();
            g.relock();
            continue;
        }
        if (immediate) return KMT_STATUS_TIMEOUT;

        struct timespec now = {};
        if (timed) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (kmt_ts_ge(now, deadline)) return KMT_STATUS_TIMEOUT;
        }

        bool use_abs = timed;
        struct timespec wait_until = deadline;
        if (obj->nt_shared || (shm->held && shm->owner_pid != 0 && shm->owner_pid != my_pid)) {
            if (!timed) clock_gettime(CLOCK_MONOTONIC, &now);
            struct timespec probe_until = kmt_ts_add_ms(now, 50);
            if (!use_abs || kmt_ts_ge(wait_until, probe_until)) {
                wait_until = probe_until;
                use_abs = true;
            }
        }

        uint32_t seq = __atomic_load_n(&shm->wait_seq, __ATOMIC_RELAXED);
        shm->waiters = 1;
        g.unlock();
        if (use_abs) kmt_futex_wait_abs_mono(&shm->wait_seq, seq, &wait_until);
        else         kmt_futex_wait_rel(&shm->wait_seq, seq, nullptr);
        g.relock();
    }
}

static void kmt_rollback_acquired_mutex(const std::shared_ptr<kmt_mutex_obj> &obj, UINT hKeyedMutex)
{
    if (!obj || !obj->shm) return;
    uint32_t my_pid = kmt_my_pid();
    uint64_t my_start = kmt_my_start();
    bool wake = false;
    {
        KmtShmGuard g(obj->shm);
        if (obj->shm->held && !obj->shm->releasing &&
            obj->shm->owner_pid == my_pid && obj->shm->owner_start == my_start &&
            obj->shm->owner_local == hKeyedMutex) {
            __atomic_store_n(&obj->shm->held, 0u, __ATOMIC_RELEASE);
            obj->shm->owner_pid = 0;
            obj->shm->owner_tid = 0;
            obj->shm->owner_start = 0;
            obj->shm->owner_local = 0;
            kmt_shm_bump_seq_locked(obj->shm);
            wake = obj->shm->waiters != 0;
            obj->shm->waiters = 0;
        }
    }
    if (wake) kmt_shm_wake_all(obj->shm);
}

static WINAPI NTSTATUS kmt_acquire_mutex_impl(UINT hKeyedMutex, UINT64 key, const LONGLONG *pTimeout,
                                       UINT64 *out_fence, void *priv_buf, UINT *priv_size, bool has_priv,
                                       void *guest_p, const void *local_d, size_t d_size)
{
    if (!hKeyedMutex) return KMT_STATUS_INVALID_PARAMETER;

    /* Validate handle BEFORE probing optional timeout or private runtime buffer. */
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    std::shared_ptr<kmt_mutex_obj> obj;
    std::shared_ptr<bool> local_alive;
    {
        tt::SysvScopedRdLock l(st->lock);
        auto it = st->mutexes.find(hKeyedMutex);
        if (it == st->mutexes.end() || !it->second.obj || !it->second.obj->shm) return KMT_STATUS_INVALID_PARAMETER;
        obj = it->second.obj;
        local_alive = it->second.alive;
    }

    if (has_priv) {
        if (*priv_size && !priv_buf) return KMT_STATUS_INVALID_PARAMETER;
        UINT expected_sz = 0;
        {
            KmtShmGuard g(obj->shm);
            expected_sz = (UINT)obj->priv_size_locked();
        }
        if (priv_buf) {
            if (*priv_size < expected_sz) {
                *priv_size = expected_sz;
                if (!tt_poke_copy(guest_p, local_d, d_size)) return KMT_STATUS_ACCESS_VIOLATION;
                return KMT_STATUS_BUFFER_TOO_SMALL;
            }
            if (expected_sz) {
                NTSTATUS pst = 0;
                if (!kmt_probe_write(priv_buf, expected_sz, &pst)) return pst;
            }
        }
    }

    bool has_timeout = false;
    LONGLONG timeout_val = 0;
    if (pTimeout) {
        NTSTATUS pst = 0;
        if (!tt_probe_read_i64(pTimeout, &timeout_val, &pst)) return pst;
        has_timeout = true;
    }

    struct timespec deadline = {};
    bool timed = false, immediate = false;
    if (has_timeout) timed = kmt_compute_deadline(timeout_val, &deadline, &immediate);

    UINT64 fence_out = 0;
    tt::TryBuf data_copy;
    NTSTATUS result = kmt_acquire_mutex_shm(obj, local_alive, hKeyedMutex, key,
                                            timed, immediate, deadline,
                                            &fence_out, has_priv ? &data_copy : nullptr);
    if (result == KMT_STATUS_TIMEOUT && has_timeout && timeout_val > 0)
        tt_kuser_reach(timeout_val);

    bool acquired = (result == KMT_STATUS_SUCCESS);
    if (result == KMT_STATUS_SUCCESS) *out_fence = fence_out;
    else if (result == KMT_STATUS_TIMEOUT || result == KMT_STATUS_ABANDONED_WAIT_0) *out_fence = 0;
    if (has_priv && (result == KMT_STATUS_SUCCESS || result == KMT_STATUS_ABANDONED_WAIT_0)) {
        UINT actual = (UINT)data_copy.size();
        if (priv_buf) {
            if (*priv_size < actual) {
                *priv_size = actual;
                if (acquired) kmt_rollback_acquired_mutex(obj, hKeyedMutex);
                if (!tt_poke_copy(guest_p, local_d, d_size)) return KMT_STATUS_ACCESS_VIOLATION;
                return KMT_STATUS_BUFFER_TOO_SMALL;
            }
            if (actual && !tt_poke_copy(priv_buf, data_copy.data(), actual)) {
                if (acquired) kmt_rollback_acquired_mutex(obj, hKeyedMutex);
                return KMT_STATUS_ACCESS_VIOLATION;
            }
        }
        *priv_size = actual;
    }
    if (result == KMT_STATUS_SUCCESS || result == KMT_STATUS_TIMEOUT || result == KMT_STATUS_ABANDONED_WAIT_0) {
        if (!tt_poke_copy(guest_p, local_d, d_size)) {
            if (acquired) kmt_rollback_acquired_mutex(obj, hKeyedMutex);
            return KMT_STATUS_ACCESS_VIOLATION;
        }
    }
    return result;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTAcquireKeyedMutex2(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_ACQUIREKEYEDMUTEX2), &pst)) return pst;
    KMT_ACQUIREKEYEDMUTEX2 d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_acquire_mutex_impl(d.hKeyedMutex, d.Key, d.pTimeout, &d.FenceValue,
                                  d.pPrivateRuntimeData, &d.PrivateRuntimeDataSize, true,
                                  p, &d, sizeof d);
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTAcquireKeyedMutex(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_ACQUIREKEYEDMUTEX), &pst)) return pst;
    KMT_ACQUIREKEYEDMUTEX d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    UINT dummy_sz = 0;
    return kmt_acquire_mutex_impl(d.hKeyedMutex, d.Key, d.pTimeout, &d.FenceValue,
                                  nullptr, &dummy_sz, false, p, &d, sizeof d);
}

static WINAPI NTSTATUS kmt_release_mutex_impl(UINT hKeyedMutex, UINT64 key, UINT64 fence,
                                              const void *priv_buf, UINT priv_size)
{
    if (!hKeyedMutex) return KMT_STATUS_INVALID_PARAMETER;
    if (priv_size && !priv_buf) return KMT_STATUS_INVALID_PARAMETER;

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    std::shared_ptr<kmt_mutex_obj> obj;
    {
        tt::SysvScopedRdLock l(st->lock);
        auto it = st->mutexes.find(hKeyedMutex);
        if (it == st->mutexes.end() || !it->second.obj || !it->second.obj->shm) return KMT_STATUS_INVALID_PARAMETER;
        obj = it->second.obj;
    }

    std::unique_ptr<BYTE[]> new_priv;
    if (priv_buf && priv_size) {
        NTSTATUS pst = 0;
        if (!kmt_probe_read(priv_buf, priv_size, &pst)) return pst;
        size_t expected = 0;
        {
            KmtShmGuard g(obj->shm);
            expected = obj->priv_size_locked();
        }
        if (priv_size != expected) return KMT_STATUS_INVALID_PARAMETER;
        new_priv.reset(new (std::nothrow) BYTE[priv_size]);
        if (!new_priv) return KMT_STATUS_NO_MEMORY;
        if (!tt_peek_copy(new_priv.get(), priv_buf, priv_size)) return KMT_STATUS_ACCESS_VIOLATION;
    }

    uint32_t my_pid = kmt_my_pid();
    uint64_t my_start = kmt_my_start();
    bool wake = false;
    {
        KmtShmGuard g(obj->shm);
        if (obj->shm->abandoned) return KMT_STATUS_ABANDONED_WAIT_0;
        if (!obj->shm->held || obj->shm->owner_pid != my_pid ||
            obj->shm->owner_start != my_start || obj->shm->owner_local != hKeyedMutex)
            return KMT_STATUS_INVALID_PARAMETER;
        if (priv_buf && !obj->write_priv_locked(new_priv.get(), priv_size))
            return KMT_STATUS_INVALID_PARAMETER;
        obj->shm->key = key;
        obj->shm->fence_value = fence;
        __atomic_store_n(&obj->shm->held, 0u, __ATOMIC_RELEASE);
        obj->shm->owner_pid = 0;
        obj->shm->owner_tid = 0;
        obj->shm->owner_start = 0;
        obj->shm->owner_local = 0;
        kmt_shm_bump_seq_locked(obj->shm);
        wake = obj->shm->waiters != 0;
        obj->shm->waiters = 0;
    }
    if (wake) kmt_shm_wake_all(obj->shm);
    return KMT_STATUS_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTReleaseKeyedMutex2(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_RELEASEKEYEDMUTEX2 d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_release_mutex_impl(d.hKeyedMutex, d.Key, d.FenceValue, d.pPrivateRuntimeData, d.PrivateRuntimeDataSize);
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTReleaseKeyedMutex(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_RELEASEKEYEDMUTEX d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_release_mutex_impl(d.hKeyedMutex, d.Key, d.FenceValue, nullptr, 0);
}

/* ---- allocations, resources, and D3DKMTShareObjects ---- */

static WINAPI NTSTATUS kmt_create_allocation_impl(void *p, bool is_v2)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_CREATEALLOCATION), &pst)) return pst;
    KMT_CREATEALLOCATION d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_ACCESS_VIOLATION;

    bool create_res = (d.Flags & KMT_ALLOC_FLAG_CREATE_RESOURCE) != 0;
    bool create_shared = (d.Flags & KMT_ALLOC_FLAG_CREATE_SHARED) != 0;
    bool nt_shared = (d.Flags & KMT_ALLOC_FLAG_NT_SECURITY) != 0;
    bool std_alloc = (d.Flags & KMT_ALLOC_FLAG_STANDARD_ALLOC) != 0;
    bool existing_sysmem = (d.Flags & KMT_ALLOC_FLAG_EXISTING_SYSMEM) != 0;

    if (create_shared && !create_res) return KMT_STATUS_INVALID_PARAMETER;
    if (nt_shared && !create_shared) return KMT_STATUS_INVALID_PARAMETER;
    if (d.NumAllocations == 0) return KMT_STATUS_INVALID_PARAMETER;
    if (!d.pAllocationInfo) return KMT_STATUS_INVALID_PARAMETER;
    if (std_alloc && d.NumAllocations > 1) return KMT_STATUS_INVALID_PARAMETER;
    if (std_alloc != existing_sysmem) return KMT_STATUS_INVALID_PARAMETER;
    if (create_res && d.hResource != 0) return KMT_STATUS_INVALID_HANDLE;
    if (d.PrivateRuntimeDataSize && !d.pPrivateRuntimeData) return KMT_STATUS_INVALID_PARAMETER;

    if (std_alloc) {
        if (d.PrivateDriverDataSize != 0 || !d.pStandardAllocation) return KMT_STATUS_INVALID_PARAMETER;
        if (!kmt_probe_read(d.pStandardAllocation, sizeof(KMT_CREATESTANDARDALLOCATION), &pst)) return pst;
        KMT_CREATESTANDARDALLOCATION sa = {};
        if (!tt_peek_copy(&sa, d.pStandardAllocation, sizeof sa)) return KMT_STATUS_ACCESS_VIOLATION;
        if (sa.Type != 1 /* EXISTINGHEAP */ || (sa.ExistingHeapData.Size & 0xfffu) != 0)
            return KMT_STATUS_INVALID_PARAMETER;
    } else {
        if (d.PrivateDriverDataSize && !d.pPrivateDriverData) return KMT_STATUS_INVALID_PARAMETER;
    }

    size_t elem_sz = is_v2 ? sizeof(KMT_ALLOCATIONINFO2) : sizeof(KMT_ALLOCATIONINFO);
    size_t arr_bytes = 0;
    if (__builtin_mul_overflow((size_t)d.NumAllocations, elem_sz, &arr_bytes)) return KMT_STATUS_INVALID_PARAMETER;
    if (arr_bytes && !kmt_probe_write(d.pAllocationInfo, arr_bytes, &pst)) return pst;

    kmt_blob rt_data;
    if (d.PrivateRuntimeDataSize && !rt_data.copy_guest(d.pPrivateRuntimeData, d.PrivateRuntimeDataSize, &pst))
        return pst;

    kmt_blob res_drv_data;
    if (!std_alloc && d.PrivateDriverDataSize && !res_drv_data.copy_guest(d.pPrivateDriverData, d.PrivateDriverDataSize, &pst))
        return pst;

    kmt_vec<kmt_blob> alloc_drv_data;
    if (!alloc_drv_data.alloc(d.NumAllocations)) return KMT_STATUS_NO_MEMORY;
    UINT total_drv = 0;
    for (UINT i = 0; i < d.NumAllocations; i++) {
        const void *sysmem = nullptr;
        const void *pdrv = nullptr;
        UINT drv_sz = 0;
        if (is_v2) {
            KMT_ALLOCATIONINFO2 ai2;
            if (!tt_peek_copy(&ai2, d.pAllocationInfo2 + i, sizeof ai2)) return KMT_STATUS_ACCESS_VIOLATION;
            sysmem = ai2.pSystemMem;
            pdrv = ai2.pPrivateDriverData;
            drv_sz = ai2.PrivateDriverDataSize;
        } else {
            KMT_ALLOCATIONINFO ai;
            if (!tt_peek_copy(&ai, d.pAllocationInfo + i, sizeof ai)) return KMT_STATUS_ACCESS_VIOLATION;
            sysmem = ai.pSystemMem;
            pdrv = ai.pPrivateDriverData;
            drv_sz = ai.PrivateDriverDataSize;
        }
        if (existing_sysmem && !sysmem) return KMT_STATUS_INVALID_PARAMETER;
        if (drv_sz && !pdrv) return KMT_STATUS_INVALID_PARAMETER;
        UINT next_total = 0;
        if (__builtin_add_overflow(total_drv, drv_sz, &next_total))
            return KMT_STATUS_INVALID_PARAMETER;
        total_drv = next_total;
        if (drv_sz && !alloc_drv_data[i].copy_guest(pdrv, drv_sz, &pst)) return pst;
    }

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    kmt_vec<UINT> new_allocs;
    if (!new_allocs.alloc(d.NumAllocations)) return KMT_STATUS_NO_MEMORY;
    UINT h_res = 0, h_global = 0;
    if (create_res && create_shared && !nt_shared) {
        h_global = kmt_alloc_global_published(st);
        if (!h_global) return KMT_STATUS_NO_MEMORY;
    }
    NTSTATUS ca_err = KMT_STATUS_SUCCESS;
    std::shared_ptr<kmt_resource_obj> committed_obj;
    {
        tt::SysvScopedWrLock l(st->lock);
        kmt_device *dev = find_device_locked(st, d.hDevice);
        if (!dev) { ca_err = KMT_STATUS_INVALID_PARAMETER; }
        else {
            kmt_resource_local *existing_res = nullptr;
            if (!create_res && d.hResource) {
                auto rit = st->resources.find(d.hResource);
                if (rit == st->resources.end() || rit->second.device != d.hDevice)
                    ca_err = KMT_STATUS_INVALID_HANDLE;
                else if (std_alloc || (rit->second.obj && rit->second.obj->shared))
                    ca_err = KMT_STATUS_INVALID_PARAMETER;
                else {
                    existing_res = &rit->second;
                    h_res = d.hResource;
                }
            }

            std::shared_ptr<kmt_resource_obj> res_obj;
            if (ca_err == KMT_STATUS_SUCCESS && create_res) {
                if (!(res_obj = tt::try_make_shared<kmt_resource_obj>())) ca_err = KMT_STATUS_NO_MEMORY;
                else if (!(h_global ? kmt_try_hash_insert2(st->global_resources, st->resources)
                                    : tt::try_hash_insert_probe(st->resources))) ca_err = KMT_STATUS_NO_MEMORY;
                else if (!(h_res = alloc_handle_locked(st))) ca_err = KMT_STATUS_NO_MEMORY;
                else {
                    res_obj->shared = create_shared;
                    res_obj->nt_shared = nt_shared;
                    res_obj->adapter_luid = dev->adapter_luid;
                    res_obj->private_runtime_data = std::move(rt_data);
                    res_obj->resource_driver_data = std::move(res_drv_data);
                    res_obj->alloc_driver_data = std::move(alloc_drv_data);
                    if (h_global) {
                        res_obj->global_handle = h_global;
                        st->global_resources[h_global] = res_obj;
                    }
                    st->resources[h_res] = { h_res, d.hDevice, res_obj, {} };
                }
            }

            if (ca_err == KMT_STATUS_SUCCESS) {
                bool alloc_ok = true;
                UINT made = 0;
                for (UINT i = 0; i < d.NumAllocations; i++) {
                    if (!tt::try_hash_insert_probe(st->allocations)) { alloc_ok = false; break; }
                    UINT ha = alloc_handle_locked(st);
                    if (!ha) { alloc_ok = false; break; }
                    st->allocations[ha] = { ha, d.hDevice, h_res };
                    new_allocs[made++] = ha;
                }
                if (alloc_ok && create_res) {
                    if (!st->resources[h_res].allocations.copy_triv_from(new_allocs)) alloc_ok = false;
                    else for (UINT i = 0; i < made; i++) res_obj->alloc_driver_data[i].alloc_handle = new_allocs[i];
                } else if (alloc_ok && existing_res) {
                    for (UINT i = 0; i < made; i++) alloc_drv_data[i].alloc_handle = new_allocs[i];
                    kmt_vec<UINT> add_allocs;
                    if (!add_allocs.copy_triv_from(new_allocs) ||
                        !existing_res->allocations.append_move(add_allocs)) {
                        alloc_ok = false;
                    } else if (!existing_res->obj->alloc_driver_data.append_move(alloc_drv_data)) {
                        for (UINT i = 0; i < made; i++) existing_res->allocations.erase_value(new_allocs[i]);
                        alloc_ok = false;
                    }
                }
                if (!alloc_ok) {
                    for (UINT i = 0; i < made; i++) st->allocations.erase(new_allocs[i]);
                    if (create_res) {
                        if (res_obj) res_obj->global_handle = 0; /* unpublish below outside st->lock */
                        st->resources.erase(h_res);
                        if (h_global) st->global_resources.erase(h_global);
                    }
                    ca_err = KMT_STATUS_NO_MEMORY;
                } else {
                    committed_obj = create_res ? res_obj : (existing_res ? existing_res->obj : nullptr);
                }
            }
        }
    }
    if (ca_err != KMT_STATUS_SUCCESS) {
        if (h_global) kmt_reg_unpublish_global(h_global);
        return ca_err;
    }

    auto rollback_commit = [&]() {
        {
            tt::SysvScopedWrLock l(st->lock);
            for (UINT i = 0; i < d.NumAllocations; i++) {
                auto ait = st->allocations.find(new_allocs[i]);
                if (ait != st->allocations.end() && ait->second.device == d.hDevice && ait->second.resource == h_res)
                    st->allocations.erase(ait);
            }
            if (create_res) {
                auto rit = st->resources.find(h_res);
                if (rit != st->resources.end() && rit->second.obj == committed_obj)
                    st->resources.erase(rit);
                if (h_global) {
                    auto git = st->global_resources.find(h_global);
                    if (git != st->global_resources.end() && git->second.lock() == committed_obj)
                        st->global_resources.erase(git);
                }
            } else if (h_res) {
                auto rit = st->resources.find(h_res);
                if (rit != st->resources.end() && rit->second.obj == committed_obj) {
                    for (UINT i = 0; i < d.NumAllocations; i++) {
                        rit->second.allocations.erase_value(new_allocs[i]);
                        if (rit->second.obj) {
                            auto &drv = rit->second.obj->alloc_driver_data;
                            for (size_t j = 0; j < drv.size(); j++) {
                                if (drv[j].alloc_handle == new_allocs[i]) {
                                    drv.erase_range(j, 1);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        committed_obj.reset();
    };

    for (UINT i = 0; i < d.NumAllocations; i++) {
        if (is_v2) {
            KMT_ALLOCATIONINFO2 ai2;
            if (!tt_peek_copy(&ai2, d.pAllocationInfo2 + i, sizeof ai2)) { rollback_commit(); return KMT_STATUS_ACCESS_VIOLATION; }
            ai2.hAllocation = new_allocs[i];
            if (!tt_poke_copy(d.pAllocationInfo2 + i, &ai2, sizeof ai2)) { rollback_commit(); return KMT_STATUS_ACCESS_VIOLATION; }
        } else {
            KMT_ALLOCATIONINFO ai;
            if (!tt_peek_copy(&ai, d.pAllocationInfo + i, sizeof ai)) { rollback_commit(); return KMT_STATUS_ACCESS_VIOLATION; }
            ai.hAllocation = new_allocs[i];
            if (!tt_poke_copy(d.pAllocationInfo + i, &ai, sizeof ai)) { rollback_commit(); return KMT_STATUS_ACCESS_VIOLATION; }
        }
    }
    if (create_res) {
        d.hResource = h_res;
        d.hGlobalShare = h_global;
    } else {
        d.hGlobalShare = 0;
    }
    if (!tt_poke_copy(p, &d, sizeof d)) { rollback_commit(); return KMT_STATUS_ACCESS_VIOLATION; }
    return KMT_STATUS_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCreateAllocation(void *p) { return kmt_create_allocation_impl(p, false); }
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCreateAllocation2(void *p) { return kmt_create_allocation_impl(p, true); }

static __attribute__((noinline)) NTSTATUS kmt_destroy_allocation_sysv(UINT hDevice, UINT hResource, const UINT *list, UINT count)
{
    if (!hDevice) return KMT_STATUS_INVALID_PARAMETER;
    if (count && !list) return KMT_STATUS_INVALID_PARAMETER;

    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(UINT), &bytes))
        return KMT_STATUS_INVALID_PARAMETER;
    if (count) {
        NTSTATUS pst = 0;
        if (!kmt_probe_read(list, bytes, &pst)) return pst;
    }
    tt::guest_array<UINT, 64> handles(count);
    if (count) {
        if (!handles.p) return KMT_STATUS_NO_MEMORY;
        if (!handles.read(list, count)) return KMT_STATUS_ACCESS_VIOLATION;
    }

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    std::shared_ptr<kmt_resource_obj> dropped_res;
    UINT dropped_gh = 0;
    {
        tt::SysvScopedWrLock l(st->lock);
        if (!find_device_locked(st, hDevice)) return KMT_STATUS_INVALID_PARAMETER;

        auto rit = st->resources.end();
        if (hResource) {
            rit = st->resources.find(hResource);
            if (rit == st->resources.end() || rit->second.device != hDevice)
                return KMT_STATUS_INVALID_PARAMETER;
        }
        for (UINT i = 0; i < count; i++) {
            UINT ha = handles.p[i];
            auto ait = st->allocations.find(ha);
            if (ait == st->allocations.end() || ait->second.device != hDevice)
                return KMT_STATUS_INVALID_PARAMETER;
        }

        if (hResource) {
            kmt_vec<UINT> owned = std::move(rit->second.allocations);
            dropped_res = std::move(rit->second.obj);
            dropped_gh = dropped_res ? dropped_res->global_handle : 0;
            st->resources.erase(rit);
            for (UINT ha : owned) st->allocations.erase(ha);
        }
        for (UINT i = 0; i < count; i++) {
            UINT ha = handles.p[i];
            auto ait = st->allocations.find(ha);
            if (ait == st->allocations.end()) continue;
            UINT owner_res = ait->second.resource;
            st->allocations.erase(ait);
            if (owner_res) {
                auto orit = st->resources.find(owner_res);
                if (orit != st->resources.end())
                    orit->second.allocations.erase_value(ha);
            }
        }
    }
    std::weak_ptr<kmt_resource_obj> wp = dropped_res;
    dropped_res.reset();
    if (dropped_gh && wp.expired()) {
        tt::SysvScopedWrLock l(st->lock);
        auto git = st->global_resources.find(dropped_gh);
        if (git != st->global_resources.end() && git->second.expired()) st->global_resources.erase(git);
    }
    return KMT_STATUS_SUCCESS;
}

static WINAPI __attribute__((noinline)) NTSTATUS kmt_destroy_allocation_impl(UINT hDevice, UINT hResource, const UINT *list, UINT count)
{
    return kmt_destroy_allocation_sysv(hDevice, hResource, list, count);
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTDestroyAllocation(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_DESTROYALLOCATION d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_destroy_allocation_impl(d.hDevice, d.hResource, d.phAllocationList, d.AllocationCount);
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTDestroyAllocation2(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_DESTROYALLOCATION2 d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_destroy_allocation_impl(d.hDevice, d.hResource, d.phAllocationList, d.AllocationCount);
}

static UINT kmt_resource_total_drv_size(const kmt_resource_obj &res)
{
    UINT total = 0;
    for (const auto &v : res.alloc_driver_data) total += (UINT)v.size();
    return total;
}

static NTSTATUS kmt_query_resource_common(const std::shared_ptr<kmt_resource_obj> &res,
                                          UINT *PrivateRuntimeDataSize,
                                          UINT *TotalPrivateDriverDataSize, UINT *ResourcePrivateDriverDataSize,
                                          UINT *NumAllocations)
{
    UINT rt_sz = 0, tot_drv = 0, res_drv = 0, n_allocs = 0;
    {
        kmt_state *st = kmt();
        if (!st) return KMT_STATUS_NO_MEMORY;
        tt::SysvScopedRdLock l(st->lock);
        rt_sz = (UINT)res->private_runtime_data.size();
        tot_drv = kmt_resource_total_drv_size(*res);
        res_drv = (UINT)res->resource_driver_data.size();
        n_allocs = (UINT)res->alloc_driver_data.size();
    }
    *TotalPrivateDriverDataSize = tot_drv;
    *ResourcePrivateDriverDataSize = res_drv;
    *NumAllocations = n_allocs;
    *PrivateRuntimeDataSize = rt_sz;
    return KMT_STATUS_SUCCESS;
}

static std::shared_ptr<kmt_resource_obj> kmt_lookup_global_resource(kmt_state *st, UINT h_global, UINT check_device = 0, bool *dev_ok = nullptr)
{
    std::shared_ptr<kmt_resource_obj> res;
    bool stale = false;
    {
        tt::SysvScopedRdLock l(st->lock);
        if (dev_ok) {
            *dev_ok = find_device_locked(st, check_device) != nullptr;
            if (!*dev_ok) return nullptr;
        }
        auto git = st->global_resources.find(h_global);
        if (git != st->global_resources.end()) {
            res = git->second.lock();
            if (!res) stale = true;
        }
    }
    if (stale) {
        tt::SysvScopedWrLock l(st->lock);
        auto git = st->global_resources.find(h_global);
        if (git != st->global_resources.end()) {
            res = git->second.lock();
            if (!res) st->global_resources.erase(git);
        }
    }
    return res;
}

static WINAPI __attribute__((noinline)) NTSTATUS kmt_query_resource_info_impl(void *p, KMT_QUERYRESOURCEINFO &d)
{
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    bool dev_ok = false;
    std::shared_ptr<kmt_resource_obj> res = kmt_lookup_global_resource(st, d.hGlobalShare, d.hDevice, &dev_ok);
    if (!dev_ok) return KMT_STATUS_INVALID_PARAMETER;
    if (!res) {
        if (tt_object *ro = kmt_fetch_remote_global(d.hGlobalShare, 1u)) {
            if (ro->type == TT_OBJ_CUSTOM && ro->u.custom.kind == KMT_NT_KIND && ro->u.custom.data) {
                res = ((kmt_nt_bundle *)ro->u.custom.data)->resource;
                if (res) res->nt_shared = false;
            }
            tt_object_release(ro);
        }
    }
    if (!res) return KMT_STATUS_INVALID_HANDLE;
    NTSTATUS err = kmt_query_resource_common(res, &d.PrivateRuntimeDataSize,
                                             &d.TotalPrivateDriverDataSize, &d.ResourcePrivateDriverDataSize,
                                             &d.NumAllocations);
    if (err == KMT_STATUS_SUCCESS || err == KMT_STATUS_BUFFER_TOO_SMALL) {
        if (!tt_poke_copy(p, &d, sizeof d)) return KMT_STATUS_ACCESS_VIOLATION;
    }
    return err;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTQueryResourceInfo(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_QUERYRESOURCEINFO), &pst)) return pst;
    KMT_QUERYRESOURCEINFO d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    if (!is_kmt_global(d.hGlobalShare)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_query_resource_info_impl(p, d);
}

static WINAPI __attribute__((noinline)) NTSTATUS kmt_query_resource_info_nt_impl(void *p, KMT_QUERYRESOURCEINFOFROMNTHANDLE &d)
{
    {
        kmt_state *st = kmt();
        if (!st) return KMT_STATUS_NO_MEMORY;
        tt::SysvScopedRdLock l(st->lock);
        if (!find_device_locked(st, d.hDevice)) return KMT_STATUS_INVALID_PARAMETER;
    }

    tt::Ref ref;
    kmt_nt_bundle *bundle = nullptr;
    if (NTSTATUS err = kmt_resolve_nt_bundle(d.hNtHandle, ref, &bundle)) return err;
    if (!bundle->resource) return KMT_STATUS_OBJECT_TYPE_MISMATCH;

    NTSTATUS err = kmt_query_resource_common(bundle->resource, &d.PrivateRuntimeDataSize,
                                             &d.TotalPrivateDriverDataSize, &d.ResourcePrivateDriverDataSize,
                                             &d.NumAllocations);
    if (err == KMT_STATUS_SUCCESS || err == KMT_STATUS_BUFFER_TOO_SMALL) {
        if (!tt_poke_copy(p, &d, sizeof d)) return KMT_STATUS_ACCESS_VIOLATION;
    }
    return err;
}

static WINAPI TT_NOSP NTSTATUS tt_D3DKMTQueryResourceInfoFromNtHandle(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_QUERYRESOURCEINFOFROMNTHANDLE), &pst)) return pst;
    KMT_QUERYRESOURCEINFOFROMNTHANDLE d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_query_resource_info_nt_impl(p, d);
}

static NTSTATUS kmt_open_resource_common(UINT hDevice, const std::shared_ptr<kmt_resource_obj> &res,
                                         bool is_v2, bool from_nt, UINT num_allocs, void *open_alloc_ptr,
                                         void *pRt, UINT *rt_sz,
                                         void *pResDrv, UINT *res_drv_sz,
                                         void *pTotDrv, UINT *tot_drv_sz,
                                         const std::shared_ptr<kmt_mutex_obj> &opt_mutex,
                                         void *pKmRt, UINT *km_rt_sz, UINT *out_km,
                                         const std::shared_ptr<kmt_sync_obj> &opt_sync, UINT *out_sync,
                                         UINT *out_res)
{
    kmt_blob rt_copy, res_drv_copy;
    kmt_vec<kmt_blob> alloc_drv_copy;
    bool escape_rt = false;
    UINT need_tot_drv = 0;
    {
        kmt_state *st = kmt();
        if (!st) return KMT_STATUS_NO_MEMORY;
        tt::SysvScopedRdLock l(st->lock);
        UINT expected_allocs = (UINT)res->alloc_driver_data.size();
        if (num_allocs != expected_allocs) return KMT_STATUS_INVALID_PARAMETER;
        if (num_allocs > 0 && !open_alloc_ptr) return KMT_STATUS_INVALID_PARAMETER;
        if (!rt_copy.copy_from(res->private_runtime_data) ||
            !res_drv_copy.copy_from(res->resource_driver_data) ||
            !alloc_drv_copy.alloc(expected_allocs))
            return KMT_STATUS_NO_MEMORY;
        for (UINT i = 0; i < expected_allocs; i++) {
            if (!alloc_drv_copy[i].copy_from(res->alloc_driver_data[i]))
                return KMT_STATUS_NO_MEMORY;
            need_tot_drv += (UINT)alloc_drv_copy[i].size();
        }
        escape_rt = res->escape_rt_data;
    }

    NTSTATUS pst = 0;
    size_t elem_sz = is_v2 ? sizeof(KMT_OPENALLOCATIONINFO2) : sizeof(KMT_OPENALLOCATIONINFO);
    size_t arr_bytes = 0;
    if (__builtin_mul_overflow((size_t)num_allocs, elem_sz, &arr_bytes)) return KMT_STATUS_INVALID_PARAMETER;
    if (arr_bytes && !kmt_probe_write(open_alloc_ptr, arr_bytes, &pst)) return pst;

    UINT need_rt = (UINT)rt_copy.size();
    UINT need_res_drv = (UINT)res_drv_copy.size();

    /* DXVK opens Wine-escape-annotated Vulkan shared resources with PrivateRuntimeDataSize == 0. */
    bool skip_rt = escape_rt && *rt_sz == 0;
    if (!skip_rt && (*rt_sz != need_rt || (need_rt && !pRt))) return KMT_STATUS_INVALID_PARAMETER;
    if (*res_drv_sz != need_res_drv || (need_res_drv && !pResDrv)) return KMT_STATUS_INVALID_PARAMETER;
    if (need_tot_drv && !pTotDrv) return KMT_STATUS_INVALID_PARAMETER;
    if (*tot_drv_sz && !pTotDrv) return KMT_STATUS_INVALID_PARAMETER;
    if (pTotDrv && *tot_drv_sz < need_tot_drv) {
        *tot_drv_sz = need_tot_drv;
        return from_nt ? KMT_STATUS_NO_MEMORY : KMT_STATUS_BUFFER_TOO_SMALL;
    }

    if (!skip_rt && pRt && need_rt && !kmt_probe_write(pRt, need_rt, &pst)) return pst;
    if (pResDrv && need_res_drv && !kmt_probe_write(pResDrv, need_res_drv, &pst)) return pst;
    if (pTotDrv && need_tot_drv && !kmt_probe_write(pTotDrv, need_tot_drv, &pst)) return pst;

    tt::TryBuf km_copy;
    if (opt_mutex) {
        if (!opt_mutex->shm) return KMT_STATUS_INVALID_HANDLE;
        if (km_rt_sz && *km_rt_sz && !pKmRt) return KMT_STATUS_INVALID_PARAMETER;
        {
            KmtShmGuard g(opt_mutex->shm);
            if (!opt_mutex->read_priv_locked(km_copy)) return KMT_STATUS_NO_MEMORY;
        }
        if (pKmRt && km_rt_sz && *km_rt_sz < km_copy.size()) {
            *km_rt_sz = (UINT)km_copy.size();
            return KMT_STATUS_BUFFER_TOO_SMALL;
        }
        if (pKmRt && km_copy.size() && !kmt_probe_write(pKmRt, km_copy.size(), &pst)) return pst;
    }

    std::shared_ptr<bool> km_alive, sync_alive;
    if (opt_mutex) {
        km_alive = tt::try_make_shared<bool>(true);
        if (!km_alive) return KMT_STATUS_NO_MEMORY;
    }
    if (opt_sync) {
        sync_alive = tt::try_make_shared<bool>(true);
        if (!sync_alive) return KMT_STATUS_NO_MEMORY;
    }
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    UINT h_res = 0, h_km = 0, h_sync = 0;
    kmt_vec<UINT> new_allocs, res_allocs;
    if (!new_allocs.alloc(num_allocs) || !res_allocs.alloc(num_allocs)) return KMT_STATUS_NO_MEMORY;
    {
        tt::SysvScopedWrLock l(st->lock);
        if (!find_device_locked(st, hDevice)) return KMT_STATUS_INVALID_PARAMETER;
        if (!tt::try_hash_insert_probe(st->resources)) return KMT_STATUS_NO_MEMORY;
        h_res = alloc_handle_locked(st);
        if (!h_res) return KMT_STATUS_NO_MEMORY;
        st->resources[h_res] = { h_res, hDevice, res, {} };

        bool ok = true;
        UINT made = 0;
        for (UINT i = 0; i < num_allocs; i++) {
            if (!tt::try_hash_insert_probe(st->allocations)) { ok = false; break; }
            UINT ha = alloc_handle_locked(st);
            if (!ha) { ok = false; break; }
            st->allocations[ha] = { ha, hDevice, h_res };
            new_allocs[made] = ha;
            res_allocs[made] = ha;
            made++;
        }
        if (ok && opt_mutex) {
            if (!tt::try_hash_insert_probe(st->mutexes) || !(h_km = alloc_handle_locked(st))) ok = false;
            else st->mutexes[h_km] = { h_km, opt_mutex, std::move(km_alive) };
        }
        if (ok && opt_sync) {
            if (!tt::try_hash_insert_probe(st->syncs) || !(h_sync = alloc_handle_locked(st))) ok = false;
            else st->syncs[h_sync] = { h_sync, hDevice, KMT_SYNC_FLAG_SHARED | KMT_SYNC_FLAG_NT_SECURITY, opt_sync, std::move(sync_alive) };
        }
        if (!ok) {
            if (h_sync) st->syncs.erase(h_sync);
            if (h_km) st->mutexes.erase(h_km);
            for (UINT i = 0; i < made; i++) st->allocations.erase(new_allocs[i]);
            st->resources.erase(h_res);
            return KMT_STATUS_NO_MEMORY;
        }
        if (h_sync) kmt_fast_sync_insert_locked(st, h_sync, KMT_SYNC_FLAG_SHARED | KMT_SYNC_FLAG_NT_SECURITY, opt_sync);
        st->resources[h_res].allocations = std::move(res_allocs);
    }

    auto rollback_open = [&]() {
        if (h_sync) kmt_destroy_sync_handle_sysv(h_sync);
        if (h_km) kmt_destroy_mutex_handle(h_km);
        kmt_destroy_allocation_sysv(hDevice, h_res, nullptr, 0);
    };

    if (!skip_rt && pRt && need_rt && !tt_poke_copy(pRt, rt_copy.data(), need_rt)) {
        rollback_open();
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    *rt_sz = skip_rt ? 0 : need_rt;
    if (pResDrv && need_res_drv && !tt_poke_copy(pResDrv, res_drv_copy.data(), need_res_drv)) {
        rollback_open();
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    *res_drv_sz = need_res_drv;

    BYTE *drv_cursor = (BYTE *)pTotDrv;
    for (UINT i = 0; i < num_allocs; i++) {
        const auto &ad = alloc_drv_copy[i];
        const void *slot_ptr = nullptr;
        if (drv_cursor && !ad.empty()) {
            if (!tt_poke_copy(drv_cursor, ad.data(), ad.size())) {
                rollback_open();
                return KMT_STATUS_ACCESS_VIOLATION;
            }
            slot_ptr = drv_cursor;
            drv_cursor += ad.size();
        }
        if (is_v2) {
            KMT_OPENALLOCATIONINFO2 oi2 = {};
            oi2.hAllocation = new_allocs[i];
            oi2.pPrivateDriverData = slot_ptr;
            oi2.PrivateDriverDataSize = slot_ptr ? (UINT)ad.size() : 0;
            if (!tt_poke_copy((KMT_OPENALLOCATIONINFO2 *)open_alloc_ptr + i, &oi2, sizeof oi2)) {
                rollback_open();
                return KMT_STATUS_ACCESS_VIOLATION;
            }
        } else {
            KMT_OPENALLOCATIONINFO oi = {};
            oi.hAllocation = new_allocs[i];
            oi.pPrivateDriverData = slot_ptr;
            oi.PrivateDriverDataSize = slot_ptr ? (UINT)ad.size() : 0;
            if (!tt_poke_copy((KMT_OPENALLOCATIONINFO *)open_alloc_ptr + i, &oi, sizeof oi)) {
                rollback_open();
                return KMT_STATUS_ACCESS_VIOLATION;
            }
        }
    }
    if (km_rt_sz && opt_mutex) {
        if (pKmRt && km_copy.size() && !tt_poke_copy(pKmRt, km_copy.data(), km_copy.size())) {
            rollback_open();
            return KMT_STATUS_ACCESS_VIOLATION;
        }
        *km_rt_sz = (UINT)km_copy.size();
    }
    *tot_drv_sz = need_tot_drv;
    *out_res = h_res;
    if (out_km) *out_km = h_km;
    if (out_sync) *out_sync = h_sync;
    return KMT_STATUS_SUCCESS;
}

static NTSTATUS kmt_open_resource_global(void *p, bool is_v2)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_OPENRESOURCE), &pst)) return pst;
    KMT_OPENRESOURCE d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    if (!is_kmt_global(d.hGlobalShare)) return KMT_STATUS_INVALID_PARAMETER;

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    bool dev_ok = false;
    std::shared_ptr<kmt_resource_obj> res = kmt_lookup_global_resource(st, d.hGlobalShare, d.hDevice, &dev_ok);
    if (!dev_ok) return KMT_STATUS_INVALID_PARAMETER;
    if (!res) {
        if (tt_object *ro = kmt_fetch_remote_global(d.hGlobalShare, 1u)) {
            if (ro->type == TT_OBJ_CUSTOM && ro->u.custom.kind == KMT_NT_KIND && ro->u.custom.data) {
                res = ((kmt_nt_bundle *)ro->u.custom.data)->resource;
                if (res) res->nt_shared = false;
            }
            tt_object_release(ro);
        }
    }
    if (!res) return KMT_STATUS_INVALID_HANDLE;
    NTSTATUS err = kmt_open_resource_common(d.hDevice, res, is_v2, false, d.NumAllocations,
                                            is_v2 ? (void *)d.pOpenAllocationInfo2 : (void *)d.pOpenAllocationInfo,
                                            d.pPrivateRuntimeData, &d.PrivateRuntimeDataSize,
                                            d.pResourcePrivateDriverData, &d.ResourcePrivateDriverDataSize,
                                            d.pTotalPrivateDriverDataBuffer, &d.TotalPrivateDriverDataBufferSize,
                                            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &d.hResource);
    if (err == KMT_STATUS_SUCCESS || err == KMT_STATUS_BUFFER_TOO_SMALL) {
        if (!tt_poke_copy(p, &d, sizeof d)) {
            if (err == KMT_STATUS_SUCCESS) kmt_destroy_allocation_sysv(d.hDevice, d.hResource, nullptr, 0);
            return KMT_STATUS_ACCESS_VIOLATION;
        }
    }
    return err;
}

static WINAPI NTSTATUS tt_D3DKMTOpenResource(void *p) { return kmt_open_resource_global(p, false); }
static WINAPI NTSTATUS tt_D3DKMTOpenResource2(void *p) { return kmt_open_resource_global(p, true); }

static WINAPI NTSTATUS tt_D3DKMTOpenResourceFromNtHandle(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_OPENRESOURCEFROMNTHANDLE), &pst)) return pst;
    KMT_OPENRESOURCEFROMNTHANDLE d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;

    tt::Ref ref;
    kmt_nt_bundle *bundle = nullptr;
    if (NTSTATUS err = kmt_resolve_nt_bundle(d.hNtHandle, ref, &bundle)) return err;
    if (!bundle->resource) return KMT_STATUS_OBJECT_TYPE_MISMATCH;

    NTSTATUS err = kmt_open_resource_common(d.hDevice, bundle->resource, true, true, d.NumAllocations,
                                            d.pOpenAllocationInfo2,
                                            d.pPrivateRuntimeData, &d.PrivateRuntimeDataSize,
                                            d.pResourcePrivateDriverData, &d.ResourcePrivateDriverDataSize,
                                            d.pTotalPrivateDriverDataBuffer, &d.TotalPrivateDriverDataBufferSize,
                                            bundle->mutex, d.pKeyedMutexPrivateRuntimeData,
                                            &d.KeyedMutexPrivateRuntimeDataSize, &d.hKeyedMutex,
                                            bundle->sync, &d.hSyncObject, &d.hResource);
    if (err == KMT_STATUS_SUCCESS || err == KMT_STATUS_BUFFER_TOO_SMALL) {
        if (!tt_poke_copy(p, &d, sizeof d)) {
            if (err == KMT_STATUS_SUCCESS) {
                if (d.hSyncObject) kmt_destroy_sync_handle_sysv(d.hSyncObject);
                if (d.hKeyedMutex) kmt_destroy_mutex_handle(d.hKeyedMutex);
                kmt_destroy_allocation_sysv(d.hDevice, d.hResource, nullptr, 0);
            }
            return KMT_STATUS_ACCESS_VIOLATION;
        }
    }
    return err;
}

/* D3DKMTShareObjects takes 5 stdcall arguments (20 bytes on i386). */
static WINAPI NTSTATUS tt_D3DKMTShareObjects(UINT count, const UINT *objects, void *attr, DWORD access, HANDLE *shared)
{
    if (!shared) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(shared, sizeof(HANDLE), &pst)) return pst;
    if (!tt_poke(shared, (HANDLE)nullptr)) return KMT_STATUS_ACCESS_VIOLATION;

    if (count != 1 && count != 3) return KMT_STATUS_INVALID_PARAMETER;
    if (!objects) return KMT_STATUS_INVALID_PARAMETER;

    UINT handles[3] = {};
    if (!tt_peek_copy(handles, objects, (size_t)count * sizeof(UINT)))
        return KMT_STATUS_INVALID_PARAMETER;

    KMT_OBJECT_ATTRIBUTES oa = {};
    std::string canon;
    bool has_name = false;
    if (NTSTATUS err = kmt_parse_oa(attr, false, &oa, &canon, &has_name)) return err;

    std::shared_ptr<kmt_resource_obj> res;
    std::shared_ptr<kmt_mutex_obj> km;
    std::shared_ptr<kmt_sync_obj> sync;
    {
        kmt_state *st = kmt();
        if (!st) return KMT_STATUS_NO_MEMORY;
        tt::SysvScopedRdLock l(st->lock);
        if (count == 1) {
            UINT h = handles[0];
            if (!h) return KMT_STATUS_INVALID_PARAMETER;
            if (auto rit = st->resources.find(h); rit != st->resources.end()) {
                if (!rit->second.obj || !rit->second.obj->nt_shared) return KMT_STATUS_INVALID_PARAMETER;
                res = rit->second.obj;
            } else if (auto sit = st->syncs.find(h); sit != st->syncs.end()) {
                if (!sit->second.obj || !sit->second.obj->nt_shared) return KMT_STATUS_INVALID_PARAMETER;
                sync = sit->second.obj;
            } else {
                return KMT_STATUS_INVALID_PARAMETER;   /* keyed mutex alone cannot be shared */
            }
        } else {
            /* count == 3: Win11 requires exact order [resource, keyed_mutex, sync] */
            auto rit = st->resources.find(handles[0]);
            auto mit = st->mutexes.find(handles[1]);
            auto sit = st->syncs.find(handles[2]);
            if (rit == st->resources.end() || !rit->second.obj || !rit->second.obj->nt_shared ||
                mit == st->mutexes.end() || !mit->second.obj || !mit->second.obj->nt_shared ||
                sit == st->syncs.end() || !sit->second.obj || !sit->second.obj->nt_shared)
                return KMT_STATUS_INVALID_PARAMETER;
            res = rit->second.obj;
            km = mit->second.obj;
            sync = sit->second.obj;
        }
    }

    std::vector<BYTE> init_sd;
    if (oa.SecurityDescriptor) {
        struct KMT_SA_ { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; };
        static_assert(sizeof(KMT_SA_) == (TT_64 ? 24 : 12));
        KMT_SA_ sa_ = { (DWORD)sizeof(KMT_SA_), oa.SecurityDescriptor, (oa.Attributes & 2) ? TRUE : FALSE };
        tt_sa_copy own;
        const void *sa_p = &sa_;
        if (DWORD se = own.check(sa_p)) return tt_sa_status(se, KMT_STATUS_INVALID_PARAMETER);
        tt_sa_build_sd_for_type(TT_OBJ_CUSTOM, KMT_NT_KIND, sa_p, &init_sd);
    }

    kmt_nt_bundle *bundle = new (std::nothrow) kmt_nt_bundle{ std::move(res), std::move(km), std::move(sync), nullptr };
    if (!bundle) return KMT_STATUS_NO_MEMORY;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete bundle; return KMT_STATUS_NO_MEMORY; }
    o->u.custom.kind = KMT_NT_KIND;
    o->u.custom.data = bundle;
    o->u.custom.destroy = kmt_nt_bundle_destroy;
    if (init_sd.size() >= 20) tt_object_sd_set_raw(o, init_sd.data(), init_sd.size());

    if (has_name) {
        NTSTATUS ierr = kmt_insert_named_bundle(o, bundle, canon);
        if (ierr != KMT_STATUS_SUCCESS) {
            tt_object_release(o);
            return ierr;
        }
    }

    tt::Ref hold(tt_object_try_ref(o) ? o : nullptr);
    HANDLE h = tt_handle_alloc_counted(o, map_kmt_nt_access(access), attr && (oa.Attributes & 2 /* OBJ_INHERIT */), has_name);
    if (!h) {
        tt_object_release(o);
        return KMT_STATUS_NO_MEMORY;
    }
    if (!tt_poke_copy(shared, &h, sizeof h)) {
        tt_handle_close_if(h, hold.get());
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}

static constexpr UINT KMT_ESCAPE_UPDATE_RESOURCE_DATA = 0x80000000u;
static constexpr UINT KMT_ESCAPE_UPDATE_SWAPCHAIN_RECT = 0x80000001u;

static WINAPI NTSTATUS tt_D3DKMTEscape(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_read(p, sizeof(KMT_ESCAPE), &pst)) return pst;
    KMT_ESCAPE d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_ACCESS_VIOLATION;
    if (d.Type == KMT_ESCAPE_UPDATE_SWAPCHAIN_RECT) {
        /* Wine/DXVK swapchain rect escape: 16B RECT payload, hContext = HWND. */
        if (d.PrivateDriverDataSize != sizeof(RECT) || !d.pPrivateDriverData || !d.hContext)
            return KMT_STATUS_INVALID_PARAMETER;
        if (!kmt_probe_read(d.pPrivateDriverData, sizeof(RECT), &pst)) return pst;
        RECT rc;
        if (!tt_peek_copy(&rc, d.pPrivateDriverData, sizeof rc)) return KMT_STATUS_ACCESS_VIOLATION;
        tt_window *w = tt_window_get((HWND)(uintptr_t)d.hContext);
        if (!w || w->destroyed) return KMT_STATUS_INVALID_PARAMETER;
        if (d.hDevice) {
            kmt_state *st = kmt();
            if (!st) return KMT_STATUS_NO_MEMORY;
            tt::SysvScopedRdLock l(st->lock);
            if (!find_device_locked(st, d.hDevice)) return KMT_STATUS_INVALID_PARAMETER;
        }
        return KMT_STATUS_SUCCESS;
    }
    if (d.Type != KMT_ESCAPE_UPDATE_RESOURCE_DATA) return KMT_STATUS_INVALID_PARAMETER;
    if (d.PrivateDriverDataSize && !d.pPrivateDriverData) return KMT_STATUS_INVALID_PARAMETER;
    if (!d.hContext) return KMT_STATUS_INVALID_PARAMETER;

    kmt_blob data;
    if (d.PrivateDriverDataSize && !data.copy_guest(d.pPrivateDriverData, d.PrivateDriverDataSize, &pst))
        return pst;

    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    tt::SysvScopedWrLock l(st->lock);
    if (d.hDevice && !find_device_locked(st, d.hDevice)) return KMT_STATUS_INVALID_PARAMETER;
    auto rit = st->resources.find(d.hContext);
    if (rit == st->resources.end() || !rit->second.obj) return KMT_STATUS_INVALID_PARAMETER;
    if (d.hDevice && rit->second.device != d.hDevice) return KMT_STATUS_INVALID_PARAMETER;
    rit->second.obj->private_runtime_data = std::move(data);
    rit->second.obj->escape_rt_data = !rit->second.obj->private_runtime_data.empty();
    /* When DXGI/D3D10/D3D11 attaches dxgi_runtime_desc with a global keyed mutex handle,
     * bind the resource's keyed_mutex to that global mutex so Vulkan VK_KHR_win32_keyed_mutex
     * imports and D3DKMTOpenKeyedMutex(desc->mutex_handle) operate on the same shm object. */
    const auto &rt = rit->second.obj->private_runtime_data;
    if (rt.size() >= 56) {
        UINT desc_sz = 0, desc_ver = 0, km_flag = 0, km_h = 0, nt_flag = 0;
        memcpy(&desc_sz, rt.data() + 0, sizeof desc_sz);
        memcpy(&desc_ver, rt.data() + 4, sizeof desc_ver);
        memcpy(&km_flag, rt.data() + 28, sizeof km_flag);
        memcpy(&km_h, rt.data() + 32, sizeof km_h);
        memcpy(&nt_flag, rt.data() + 40, sizeof nt_flag);
        if (desc_sz == rt.size() && (desc_ver == 1 || desc_ver == 4) &&
            km_flag == 1 && nt_flag == 0 && is_kmt_global(km_h)) {
            auto mit = st->global_mutexes.find(km_h);
            if (mit != st->global_mutexes.end()) {
                if (auto km = mit->second.lock())
                    rit->second.obj->keyed_mutex = std::move(km);
            }
        }
    }
    return KMT_STATUS_SUCCESS;
}

/* ---- Vulkan external-Win32 handle <-> D3DKMT bridge ---- */

static bool kmt_canon_win32_name_buf(const WCHAR *wbuf, size_t wlen, std::string *canon_out)
{
    canon_out->clear();
    if (!wbuf || !wlen) return false;

    const WCHAR *s = wbuf;
    size_t n = wlen;
    std::u16string prefix;
    const char16_t *pfx_p = u"Session\\1\\";
    size_t pfx_n = 10u;
    size_t plen = 0;

    if (s[0] == (WCHAR)'\\') {
        if (kmt_prefix_ci(s, n, "\\BaseNamedObjects\\", &plen)) {
            pfx_p = u"Global\\"; pfx_n = 7u;
            s += plen; n -= plen;
        } else if (kmt_prefix_ci(s, n, "\\Sessions\\", &plen)) {
            s += plen; n -= plen;
            size_t d = 0;
            while (d < n && s[d] >= (WCHAR)'0' && s[d] <= (WCHAR)'9') d++;
            if (!d || d >= n || s[d] != (WCHAR)'\\') return false;
            const WCHAR *sess = s;
            s += d; n -= d;
            if (!kmt_prefix_ci(s, n, "\\BaseNamedObjects\\", &plen)) return false;
            s += plen; n -= plen;
            size_t pneed = 0;
            if (!tt::checked_add(d, (size_t)9u, &pneed) || !tt::try_str_reserve(prefix, pneed)) return false;
            prefix.assign(u"Session\\");
            prefix.append((const char16_t *)sess, d);
            prefix.push_back(u'\\');
            pfx_p = prefix.data();
            pfx_n = prefix.size();
        } else {
            return false;
        }
    } else if (kmt_prefix_ci(s, n, "Global\\", &plen)) {
        pfx_p = u"Global\\"; pfx_n = 7u; s += plen; n -= plen;
    } else if (kmt_prefix_ci(s, n, "Local\\", &plen)) {
        s += plen; n -= plen;
    }

    if (!n) return false;
    size_t extra = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] == (WCHAR)'\\') return false;
        if (!s[i] || s[i] == 0xFFFF) extra++;
    }

    std::u16string u16;
    size_t un = 0;
    if (!tt::checked_add(pfx_n, n, &un) || !tt::checked_add(un, extra, &un) ||
        un > (size_t)INT_MAX || !tt::try_str_reserve(u16, un))
        return false;
    u16.assign(pfx_p, pfx_n);
    if (!extra) {
        u16.append((const char16_t *)s, n);
    } else {
        for (size_t i = 0; i < n; i++) {
            if (!s[i]) { u16.push_back((char16_t)0xFFFF); u16.push_back((char16_t)1); }
            else if (s[i] == 0xFFFF) { u16.push_back((char16_t)0xFFFF); u16.push_back((char16_t)0xFFFF); }
            else u16.push_back((char16_t)s[i]);
        }
    }

    char *utf8 = tt_w2u((const WCHAR *)u16.data(), (int)u16.size());
    if (!utf8) return false;
    DWORD err = 0;
    char *cn = tt_pns_translate(utf8, &err);
    if (err) { free(cn); free(utf8); return false; }
    const char *src_c = cn ? cn : utf8;
    size_t clen = strlen(src_c);
    bool ok = tt::try_str_reserve(*canon_out, clen);
    if (ok) canon_out->assign(src_c, clen);
    free(cn);
    free(utf8);
    return ok && !canon_out->empty();
}

static bool kmt_canon_win32_name_guest(const WCHAR *name, std::string *canon_out)
{
    canon_out->clear();
    if (!name) return false;
    std::u16string wbuf;
    if (tt_peek_cstr_u16(name, wbuf, SIZE_MAX, false) != TT_PROBE_STR_OK || wbuf.empty()) return false;
    return kmt_canon_win32_name_buf((const WCHAR *)wbuf.data(), wbuf.size(), canon_out);
}

static bool kmt_canon_win32_name_host(const WCHAR *name, std::string *canon_out)
{
    canon_out->clear();
    if (!name) return false;
    size_t wlen = 0;
    while (name[wlen]) wlen++;
    if (!wlen) return false;
    return kmt_canon_win32_name_buf(name, wlen, canon_out);
}

static bool kmt_same_fd_inode(int a, int b)
{
    if (a < 0 || b < 0) return false;
    struct stat sa{}, sb{};
    return !fstat(a, &sa) && !fstat(b, &sb) && sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

static NTSTATUS kmt_create_nt_bundle_handle_st(kmt_nt_bundle *bundle, const std::string *canon_name, DWORD access, bool inherit,
                                               HANDLE *out_handle, const BYTE *sd_raw, size_t sd_len, tt_object **out_obj,
                                               bool allow_same_inode_dup)
{
    if (out_obj) *out_obj = nullptr;
    bool has_name = canon_name && !canon_name->empty();
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete bundle; return KMT_STATUS_NO_MEMORY; }
    o->u.custom.kind = KMT_NT_KIND;
    o->u.custom.data = bundle;
    o->u.custom.destroy = kmt_nt_bundle_destroy;
    if (sd_raw && sd_len >= 20) tt_object_sd_set_raw(o, sd_raw, sd_len);
    DWORD eff_access = access ? access : 0x10000000u /* GENERIC_ALL */;
    if (has_name) {
        NTSTATUS ins = kmt_insert_named_bundle(o, bundle, *canon_name);
        if (ins == KMT_STATUS_OBJECT_NAME_COLLISION && allow_same_inode_dup) {
            /* Re-exporting an already-named Vulkan object with the same name duplicates the existing named object. */
            bool ex_counted = false;
            tt_object *ex = kmt_lookup_named_bundle_ci(*canon_name, false, &ex_counted);
            if (ex && ex->type == TT_OBJ_CUSTOM && ex->u.custom.kind == KMT_NT_KIND && ex->u.custom.data) {
                const kmt_nt_bundle *eb = (const kmt_nt_bundle *)ex->u.custom.data;
                bool same = (bundle->resource && eb->resource && kmt_same_fd_inode(bundle->resource->opaque_fd, eb->resource->opaque_fd)) ||
                            (bundle->sync && eb->sync && kmt_same_fd_inode(bundle->sync->sem_fd, eb->sync->sem_fd)) ||
                            (bundle->fence && eb->fence && kmt_same_fd_inode(bundle->fence->fence_fd, eb->fence->fence_fd));
                if (same) {
                    tt_object_release(o);
                    tt_object *hold = (out_obj && tt_object_try_ref(ex)) ? ex : nullptr;
                    HANDLE h = tt_handle_alloc_counted(ex, map_kmt_nt_access(eff_access), inherit, ex_counted);
                    if (!h) {
                        if (hold) tt_object_release(hold);
                        tt_object_release(ex);
                        return KMT_STATUS_NO_MEMORY;
                    }
                    *out_handle = h;
                    if (out_obj) *out_obj = hold;
                    return KMT_STATUS_SUCCESS;
                }
            }
            kmt_named_drop(ex, ex_counted);
            tt_object_release(o);
            return KMT_STATUS_OBJECT_NAME_COLLISION;
        }
        if (ins != KMT_STATUS_SUCCESS) {
            tt_object_release(o);
            return ins;
        }
    }
    tt_object *hold = (out_obj && tt_object_try_ref(o)) ? o : nullptr;
    HANDLE h = tt_handle_alloc_counted(o, map_kmt_nt_access(eff_access), inherit, has_name);
    if (!h) {
        if (hold) tt_object_release(hold);
        tt_object_release(o);
        return KMT_STATUS_NO_MEMORY;
    }
    *out_handle = h;
    if (out_obj) *out_obj = hold;
    return KMT_STATUS_SUCCESS;
}

static bool kmt_create_nt_bundle_handle(kmt_nt_bundle *bundle, const WCHAR *host_name, DWORD access, bool inherit, HANDLE *out_handle,
                                        const BYTE *sd_raw = nullptr, size_t sd_len = 0, tt_object **out_obj = nullptr)
{
    std::string canon;
    bool has_name = false;
    if (host_name && host_name[0]) {
        if (!kmt_canon_win32_name_host(host_name, &canon)) { delete bundle; return false; }
        has_name = true;
    }
    return kmt_create_nt_bundle_handle_st(bundle, has_name ? &canon : nullptr, access, inherit, out_handle,
                                          sd_raw, sd_len, out_obj, true) == KMT_STATUS_SUCCESS;
}

static int kmt_dup_cloexec(int fd)
{
    return fd >= 0 ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}

std::shared_ptr<kmt_mutex_obj> tt_kmt_create_vk_keyed_mutex(uint64_t initial_key)
{
    return kmt_mutex_create_shm(initial_key, true, nullptr, 0);
}

int tt_kmt_vk_keyed_mutex_acquire(const std::shared_ptr<kmt_mutex_obj> &km, uint64_t key, uint32_t timeout_ms)
{
    if (!km || !km->shm) return -1;
    bool immediate = (timeout_ms == 0);
    bool timed = (timeout_ms != 0 && timeout_ms != 0xFFFFFFFFu);
    struct timespec deadline = {};
    if (timed) {
        clock_gettime(CLOCK_MONOTONIC, &deadline);
        deadline = kmt_ts_add_ms(deadline, timeout_ms);
    }
    {
        uint32_t my_pid = kmt_my_pid();
        uint64_t my_start = kmt_my_start();
        kmt_mutex_shm *shm = km->shm;
        bool flushed = false;
        KmtShmGuard g(shm);
        while (shm->held && shm->owner_pid == my_pid && shm->owner_start == my_start && shm->owner_local == 0) {
            if (!shm->releasing) return -2;   /* Win11: double-acquiring a Vulkan-owned keyed mutex fails with VK_ERROR_UNKNOWN */
            if (!flushed) {
                flushed = true;
                g.unlock();
                tt_vk_km_flush();
                g.relock();
                continue;
            }
            if (immediate) return 1;
            struct timespec now = {};
            if (timed) {
                clock_gettime(CLOCK_MONOTONIC, &now);
                if (kmt_ts_ge(now, deadline)) return 1;
            }
            uint32_t seq = __atomic_load_n(&shm->wait_seq, __ATOMIC_RELAXED);
            shm->waiters = 1;
            g.unlock();
            if (timed) kmt_futex_wait_abs_mono(&shm->wait_seq, seq, &deadline);
            else       kmt_futex_wait_rel(&shm->wait_seq, seq, nullptr);
            g.relock();
        }
    }
    NTSTATUS st = kmt_acquire_mutex_shm(km, nullptr, 0, key, timed, immediate, deadline, nullptr, nullptr);
    if (st == KMT_STATUS_SUCCESS) return 0;
    if (st == KMT_STATUS_TIMEOUT) return 1;
    return -1;
}

void tt_kmt_vk_keyed_mutex_release(const std::shared_ptr<kmt_mutex_obj> &km, uint64_t key)
{
    if (!km || !km->shm) return;
    uint32_t my_pid = kmt_my_pid();
    uint64_t my_start = kmt_my_start();
    bool wake = false;
    {
        KmtShmGuard g(km->shm);
        if (km->shm->abandoned) return;
        if (!km->shm->held || km->shm->owner_pid != my_pid ||
            km->shm->owner_start != my_start || km->shm->owner_local != 0)
            return;
        km->shm->key = key;
        km->shm->fence_value++;
        __atomic_store_n(&km->shm->held, 0u, __ATOMIC_RELEASE);
        km->shm->owner_pid = 0;
        km->shm->owner_tid = 0;
        km->shm->owner_start = 0;
        km->shm->owner_local = 0;
        km->shm->releasing = 0;
        kmt_shm_bump_seq_locked(km->shm);
        wake = km->shm->waiters != 0;
        km->shm->waiters = 0;
    }
    if (wake) kmt_shm_wake_all(km->shm);
}

void tt_kmt_vk_keyed_mutex_releasing(const std::shared_ptr<kmt_mutex_obj> &km)
{
    if (!km || !km->shm) return;
    KmtShmGuard g(km->shm);
    if (km->shm->held && km->shm->owner_local == 0 && km->shm->owner_pid == kmt_my_pid() && km->shm->owner_start == kmt_my_start()) km->shm->releasing = 1;
}

static std::shared_ptr<kmt_mutex_obj> kmt_resource_get_km(const std::shared_ptr<kmt_resource_obj> &res,
                                                          const std::shared_ptr<kmt_mutex_obj> &bundle_km)
{
    if (bundle_km) return bundle_km;
    if (!res) return nullptr;
    kmt_state *st = kmt();
    if (!st) return nullptr;
    tt::SysvScopedRdLock l(st->lock);
    return res->keyed_mutex;
}

bool tt_kmt_export_vk_memory_sd(int fd, bool nt_handle, const WCHAR *name, DWORD access, bool inherit,
                                const std::shared_ptr<kmt_mutex_obj> &km, const BYTE *sd_raw, size_t sd_len,
                                HANDLE *out_handle, UINT *out_global_kmt, tt_object **out_obj = nullptr)
{
    if (out_global_kmt) *out_global_kmt = 0;
    if (out_obj) *out_obj = nullptr;
    if (fd < 0 || !out_handle) {
        if (fd >= 0) close(fd);
        return false;
    }
    auto res = tt::try_make_shared<kmt_resource_obj>();
    if (!res) {
        close(fd);
        return false;
    }
    res->shared = true;
    res->nt_shared = nt_handle;
    res->adapter_luid = kmt_default_adapter_luid();
    res->opaque_fd = fd; /* owned by res; closed automatically by ~kmt_resource_obj on any error */
    res->keyed_mutex = km;
    if (!res->alloc_driver_data.alloc(1)) return false; /* 1 default allocation slot for D3DKMTOpenResourceFromNtHandle */

    if (nt_handle) {
        std::shared_ptr<kmt_sync_obj> sync;
        std::shared_ptr<kmt_mutex_obj> bundle_km;
        if (res->keyed_mutex) {
            sync = tt::try_make_shared<kmt_sync_obj>();
            if (!sync) return false;
            sync->type = KMT_SYNC_MUTEX;
            sync->shared = true;
            sync->nt_shared = true;
            bundle_km = res->keyed_mutex;
        }
        kmt_nt_bundle *bundle = new (std::nothrow) kmt_nt_bundle{ std::move(res), std::move(bundle_km), std::move(sync), nullptr };
        if (!bundle) return false;
        return kmt_create_nt_bundle_handle(bundle, name, access, inherit, out_handle, sd_raw, sd_len, out_obj);
    }

    kmt_state *st = kmt();
    if (!st) return false;
    UINT h_global = kmt_alloc_global_published(st);
    if (!h_global) return false;
    {
        tt::SysvScopedWrLock l(st->lock);
        if (!kmt_try_hash_insert2(st->global_resources, st->vk_kmt_resources)) {
            l.unlock();
            kmt_reg_unpublish_global(h_global);
            return false;
        }
        res->global_handle = h_global;
        st->global_resources[h_global] = res;
        st->vk_kmt_resources[h_global] = std::move(res);
    }
    *out_handle = (HANDLE)(uintptr_t)h_global;
    if (out_global_kmt) *out_global_kmt = h_global;
    return true;
}

bool tt_kmt_export_vk_memory(int fd, bool nt_handle, const WCHAR *name, DWORD access, bool inherit,
                             const std::shared_ptr<kmt_mutex_obj> &km, HANDLE *out_handle, UINT *out_global_kmt)
{
    return tt_kmt_export_vk_memory_sd(fd, nt_handle, name, access, inherit, km, nullptr, 0, out_handle, out_global_kmt);
}

int tt_kmt_dup_vk_memory_fd(HANDLE handle, const WCHAR *name, bool nt_handle,
                            std::shared_ptr<kmt_mutex_obj> *out_km, tt_object **out_nt_obj)
{
    if (out_km) out_km->reset();
    if (out_nt_obj) *out_nt_obj = nullptr;
    if ((handle != nullptr) == (name != nullptr)) return -1;
    if (!nt_handle) {
        if (!handle) return -1;
        uintptr_t raw = (uintptr_t)handle;
        UINT h_global = (UINT)raw;
        if ((uintptr_t)h_global != raw || !is_kmt_global(h_global)) return -1;
        kmt_state *st = kmt();
        if (!st) return -1;
        std::shared_ptr<kmt_resource_obj> res = kmt_lookup_global_resource(st, h_global);
        if (!res) {
            if (tt_object *ro = kmt_fetch_remote_global(h_global, 1u)) {
                if (ro->type == TT_OBJ_CUSTOM && ro->u.custom.kind == KMT_NT_KIND && ro->u.custom.data)
                    res = ((kmt_nt_bundle *)ro->u.custom.data)->resource;
                tt_object_release(ro);
            }
        }
        if (!res) return -1;
        int fd = kmt_dup_cloexec(res->opaque_fd);
        if (fd >= 0 && out_km) *out_km = kmt_resource_get_km(res, nullptr);
        return fd;
    }
    if (handle) {
        tt::Ref ref;
        kmt_nt_bundle *bundle = nullptr;
        if (kmt_resolve_nt_bundle(handle, ref, &bundle) != KMT_STATUS_SUCCESS || !bundle->resource) return -1;
        int fd = kmt_dup_cloexec(bundle->resource->opaque_fd);
        if (fd >= 0) {
            if (out_km) *out_km = kmt_resource_get_km(bundle->resource, bundle->mutex);
            if (out_nt_obj && tt_object_handle_pin(ref.get())) *out_nt_obj = ref.get();
        }
        return fd;
    }
    std::string canon;
    if (!kmt_canon_win32_name_guest(name, &canon)) return -1;
    bool counted = false;
    tt_object *o = kmt_lookup_named_bundle_ci(canon, true, &counted);
    if (!o) return -1;
    if (tt_object_access_check(o, 0x80000000u /* GENERIC_READ / DXGI_SHARED_RESOURCE_READ */, false, nullptr) != 0) {
        kmt_named_drop(o, counted);
        return -1;
    }
    int fd = -1;
    if (o->type == TT_OBJ_CUSTOM && o->u.custom.kind == KMT_NT_KIND && o->u.custom.data) {
        kmt_nt_bundle *b = (kmt_nt_bundle *)o->u.custom.data;
        if (b->resource) {
            fd = kmt_dup_cloexec(b->resource->opaque_fd);
            if (fd >= 0) {
                if (out_km) *out_km = kmt_resource_get_km(b->resource, b->mutex);
                if (out_nt_obj) {
                    if (counted) { *out_nt_obj = o; o = nullptr; }
                    else if (tt_object_handle_pin(o)) *out_nt_obj = o;
                }
            }
        }
    }
    kmt_named_drop(o, counted);
    return fd;
}

/* ---- Cross-process KMT_NT_KIND NT bundle transfer (spawn.cpp / hbroker.cpp) ---- */

static constexpr uint32_t KMT_BUNDLE_MAGIC = 0x4B4D5442u; /* "KMTB" */
enum : uint32_t {
    KMT_BF_HAS_RES       = 1u << 0,
    KMT_BF_HAS_MUTEX     = 1u << 1,
    KMT_BF_HAS_SYNC      = 1u << 2,
    KMT_BF_HAS_FENCE     = 1u << 3,
    KMT_BF_FD_OPAQUE     = 1u << 4,
    KMT_BF_FD_SEM        = 1u << 5,
    KMT_BF_FD_FENCE      = 1u << 6,
    KMT_BF_FD_BLOB       = 1u << 7,
    KMT_BF_RES_SHARED    = 1u << 8,
    KMT_BF_SYNC_SHARED   = 1u << 9,
    KMT_BF_MUTEX_ABAND   = 1u << 10, /* legacy unused; live state is in kmt_mutex_shm */
    KMT_BF_RES_HAS_KM    = 1u << 11,
    KMT_BF_FD_MUTEX_SHM  = 1u << 12,
    KMT_BF_FD_RES_KM_SHM = 1u << 13,
    KMT_BF_RES_KM_SAME   = 1u << 14,
    KMT_BF_FD_FENCE_SHM  = 1u << 15, /* the sync object's fence page (kmt_fence_shm) */
    KMT_BF_SYNC_SW_SEM   = 1u << 16, /* software-emulated Vulkan/GL semaphore (no host opaque syncobj fd) */
};

struct kmt_wire_hdr {
    uint32_t magic;
    uint32_t flags;
    uint32_t sync_type;
    uint32_t sync_mutex_initial;
    uint32_t sync_sem_max;
    uint32_t sync_sem_initial;
    uint64_t sync_fence_value;
    uint64_t mutex_current_key;
    uint64_t mutex_fence_value;
    uint64_t res_km_key;
    uint32_t blob_size;
    uint32_t res_priv_rt_size;
    uint32_t res_drv_size;
    uint32_t res_alloc_count;
    uint32_t mutex_priv_size;
    uint32_t reserved;
};
static_assert(sizeof(kmt_wire_hdr) == 80);

bool tt_kmt_nt_bundle_is_resource(const tt_object *o)
{
    return o && o->type == TT_OBJ_CUSTOM && o->u.custom.kind == KMT_NT_KIND &&
           o->u.custom.data && static_cast<const kmt_nt_bundle *>(o->u.custom.data)->resource != nullptr;
}

bool tt_kmt_nt_bundle_export(tt_object *o, int *fd_out, uint32_t *flags_out)
{
    if (!fd_out || !flags_out) return false;
    *fd_out = -1;
    *flags_out = 0;
    if (!o || o->type != TT_OBJ_CUSTOM || o->u.custom.kind != KMT_NT_KIND || !o->u.custom.data)
        return false;

    const kmt_nt_bundle *b = (const kmt_nt_bundle *)o->u.custom.data;
    kmt_wire_hdr hdr = {};
    hdr.magic = KMT_BUNDLE_MAGIC;

    int opaque_fd = -1, sem_fd = -1, fence_fd = -1, mutex_shm_fd = -1, res_km_shm_fd = -1, fence_shm_fd = -1;
    std::shared_ptr<kmt_mutex_obj> res_km;
    kmt_blob res_priv_rt, res_drv;
    kmt_vec<kmt_blob> res_allocs;

    if (b->resource) {
        hdr.flags |= KMT_BF_HAS_RES;
        if (b->resource->shared) hdr.flags |= KMT_BF_RES_SHARED;
        opaque_fd = b->resource->opaque_fd;
        if (opaque_fd >= 0) hdr.flags |= KMT_BF_FD_OPAQUE;
        bool copy_ok = true;
        {
            kmt_state *st = kmt();
            if (!st) return false;
            tt::SysvScopedRdLock l(st->lock);
            if (!res_priv_rt.copy_from(b->resource->private_runtime_data) ||
                !res_drv.copy_from(b->resource->resource_driver_data) ||
                !res_allocs.alloc(b->resource->alloc_driver_data.size())) {
                copy_ok = false;
            } else {
                for (size_t i = 0; i < b->resource->alloc_driver_data.size(); i++) {
                    if (!res_allocs[i].copy_from(b->resource->alloc_driver_data[i])) { copy_ok = false; break; }
                }
            }
            res_km = b->resource->keyed_mutex;
            /* Carry 64-bit resource adapter_luid in the unused 64-bit resource wire slot (res_km_key),
             * keeping kmt_wire_hdr at 80 bytes (old bundles send 0 -> fallback to default adapter LUID). */
            hdr.res_km_key = (uint64_t)b->resource->adapter_luid.LowPart |
                             ((uint64_t)(uint32_t)b->resource->adapter_luid.HighPart << 32);
        }
        if (!copy_ok) return false;
        if (res_km) {
            if (!res_km->shm || res_km->shm_fd < 0) return false;
            hdr.flags |= KMT_BF_RES_HAS_KM;
            if (b->mutex && res_km.get() == b->mutex.get()) {
                hdr.flags |= KMT_BF_RES_KM_SAME;
            } else {
                res_km_shm_fd = res_km->shm_fd;
                hdr.flags |= KMT_BF_FD_RES_KM_SHM;
            }
        }
        if (res_priv_rt.size() > UINT32_MAX || res_drv.size() > UINT32_MAX ||
            res_allocs.size() > UINT32_MAX)
            return false;
        hdr.res_priv_rt_size = (uint32_t)res_priv_rt.size();
        hdr.res_drv_size = (uint32_t)res_drv.size();
        hdr.res_alloc_count = (uint32_t)res_allocs.size();
    }

    if (b->mutex) {
        if (!b->mutex->shm || b->mutex->shm_fd < 0) return false;
        hdr.flags |= KMT_BF_HAS_MUTEX | KMT_BF_FD_MUTEX_SHM;
        mutex_shm_fd = b->mutex->shm_fd;
        hdr.mutex_priv_size = 0; /* all keyed-mutex private runtime data lives in mutex_shm_fd */
    }

    if (b->sync) {
        hdr.flags |= KMT_BF_HAS_SYNC;
        if (b->sync->shared) hdr.flags |= KMT_BF_SYNC_SHARED;
        if (b->sync->sw_sem) hdr.flags |= KMT_BF_SYNC_SW_SEM;
        hdr.sync_type = b->sync->type;
        hdr.sync_mutex_initial = (uint32_t)(b->sync->mutex_initial ? 1u : 0u);
        hdr.sync_sem_max = b->sync->sem_max;
        hdr.sync_sem_initial = b->sync->sem_initial;
        hdr.sync_fence_value = __atomic_load_n(b->sync->fence(), __ATOMIC_ACQUIRE);
        sem_fd = b->sync->sem_fd;
        if (sem_fd >= 0) hdr.flags |= KMT_BF_FD_SEM;
        if (b->sync->shm) {
            fence_shm_fd = b->sync->shm->fd;
            hdr.flags |= KMT_BF_FD_FENCE_SHM;
        }
    }

    if (b->fence) {
        hdr.flags |= KMT_BF_HAS_FENCE;
        fence_fd = b->fence->fence_fd;
        if (fence_fd >= 0) hdr.flags |= KMT_BF_FD_FENCE;
    }

    bool any_alloc_data = false;
    for (const auto &ad : res_allocs) {
        if (ad.size() > UINT32_MAX) return false;
        if (!ad.empty()) any_alloc_data = true;
    }
    bool need_blob = !res_priv_rt.empty() || !res_drv.empty() || any_alloc_data;

    int blob_fd = -1;
    if (need_blob) {
        uint64_t total = (uint64_t)res_priv_rt.size() + (uint64_t)res_drv.size();
        if (any_alloc_data) {
            total += (uint64_t)res_allocs.size() * sizeof(uint32_t);
            for (const auto &ad : res_allocs) {
                if (__builtin_add_overflow(total, (uint64_t)ad.size(), &total)) return false;
            }
        }
        blob_fd = memfd_create("kmt-bundle", MFD_CLOEXEC);
        if (blob_fd < 0) {
            if (errno == EMFILE || errno == ENFILE || errno == ENOMEM) *fd_out = -2;
            return false;
        }
        auto write_part = [&](const void *p, size_t n) -> bool {
            if (!n) return true;
            if (!tt_write_all_fd(blob_fd, p, n)) {
                int e = errno;
                if (e == ENOMEM || e == ENOSPC) *fd_out = -2;
                return false;
            }
            return true;
        };
        bool wok = write_part(res_priv_rt.data(), res_priv_rt.size()) &&
                   write_part(res_drv.data(), res_drv.size());
        if (wok && any_alloc_data) {
            for (const auto &ad : res_allocs) {
                uint32_t sz = (uint32_t)ad.size();
                if (!write_part(&sz, sizeof sz)) { wok = false; break; }
            }
            for (const auto &ad : res_allocs) {
                if (!wok) break;
                if (!write_part(ad.data(), ad.size())) { wok = false; break; }
            }
        }
        if (!wok) {
            close(blob_fd);
            return false;
        }
        hdr.blob_size = total <= UINT32_MAX ? (uint32_t)total : UINT32_MAX;
        hdr.flags |= KMT_BF_FD_BLOB;
    }

    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv) != 0) {
        int e = errno;
        if (blob_fd >= 0) close(blob_fd);
        if (e == EMFILE || e == ENFILE || e == ENOMEM) *fd_out = -2;
        return false;
    }

    int fds[7];
    int nfds = 0;
    if (opaque_fd >= 0)     fds[nfds++] = opaque_fd;
    if (sem_fd >= 0)        fds[nfds++] = sem_fd;
    if (fence_fd >= 0)      fds[nfds++] = fence_fd;
    if (blob_fd >= 0)       fds[nfds++] = blob_fd;
    if (mutex_shm_fd >= 0)  fds[nfds++] = mutex_shm_fd;
    if (res_km_shm_fd >= 0) fds[nfds++] = res_km_shm_fd;
    if (fence_shm_fd >= 0)  fds[nfds++] = fence_shm_fd;

    struct iovec iov = { &hdr, sizeof hdr };
    ssize_t r = tt_send_fds(sv[0], &iov, 1, fds, nfds, MSG_NOSIGNAL);
    int send_err = r < 0 ? errno : 0;
    close(sv[0]);
    if (blob_fd >= 0) close(blob_fd);
    if (r != (ssize_t)sizeof hdr) {
        close(sv[1]);
        if (send_err == ENOMEM || send_err == ENOBUFS) *fd_out = -2;
        return false;
    }

    *fd_out = sv[1];
    *flags_out = hdr.flags;
    return true;
}

tt_object *tt_kmt_nt_bundle_import(int bundle_fd, uint32_t flags)
{
    if (bundle_fd < 0) return nullptr;

    kmt_wire_hdr hdr = {};
    struct iovec iov = { &hdr, sizeof hdr };
    int rx_fds[7] = { -1, -1, -1, -1, -1, -1, -1 };
    int rx_n = 0;
    ssize_t r = tt_recv_fds(bundle_fd, &iov, 1, rx_fds, 7, &rx_n, MSG_DONTWAIT | MSG_TRUNC);
    close(bundle_fd);

    auto close_rx = [&]() {
        for (int i = 0; i < rx_n; i++) {
            if (rx_fds[i] >= 0) { close(rx_fds[i]); rx_fds[i] = -1; }
        }
    };

    if (r != (ssize_t)sizeof hdr) {
        close_rx();
        return nullptr;
    }
    if (hdr.magic != KMT_BUNDLE_MAGIC || hdr.flags != flags) {
        close_rx();
        return nullptr;
    }

    int expect_n = 0;
    int idx_opaque = -1, idx_sem = -1, idx_fence = -1, idx_blob = -1, idx_mutex_shm = -1, idx_res_km_shm = -1, idx_fence_shm = -1;
    if (hdr.flags & KMT_BF_FD_OPAQUE)     idx_opaque     = expect_n++;
    if (hdr.flags & KMT_BF_FD_SEM)        idx_sem        = expect_n++;
    if (hdr.flags & KMT_BF_FD_FENCE)      idx_fence      = expect_n++;
    if (hdr.flags & KMT_BF_FD_BLOB)       idx_blob       = expect_n++;
    if (hdr.flags & KMT_BF_FD_MUTEX_SHM)  idx_mutex_shm  = expect_n++;
    if (hdr.flags & KMT_BF_FD_RES_KM_SHM) idx_res_km_shm = expect_n++;
    if (hdr.flags & KMT_BF_FD_FENCE_SHM)  idx_fence_shm  = expect_n++;
    if (rx_n != expect_n) {
        close_rx();
        return nullptr;
    }

    static constexpr uint32_t KMT_BF_ALL_MASK =
        KMT_BF_HAS_RES | KMT_BF_HAS_MUTEX | KMT_BF_HAS_SYNC | KMT_BF_HAS_FENCE |
        KMT_BF_FD_OPAQUE | KMT_BF_FD_SEM | KMT_BF_FD_FENCE | KMT_BF_FD_BLOB |
        KMT_BF_RES_SHARED | KMT_BF_SYNC_SHARED | KMT_BF_RES_HAS_KM |
        KMT_BF_FD_MUTEX_SHM | KMT_BF_FD_RES_KM_SHM | KMT_BF_RES_KM_SAME | KMT_BF_FD_FENCE_SHM |
        KMT_BF_SYNC_SW_SEM;
    bool has_res      = (hdr.flags & KMT_BF_HAS_RES) != 0;
    bool has_mutex    = (hdr.flags & KMT_BF_HAS_MUTEX) != 0;
    bool has_sync     = (hdr.flags & KMT_BF_HAS_SYNC) != 0;
    bool has_fence    = (hdr.flags & KMT_BF_HAS_FENCE) != 0;
    bool res_has_km   = (hdr.flags & KMT_BF_RES_HAS_KM) != 0;
    bool fd_mutex_shm = (hdr.flags & KMT_BF_FD_MUTEX_SHM) != 0;
    bool fd_res_km    = (hdr.flags & KMT_BF_FD_RES_KM_SHM) != 0;
    bool res_km_same  = (hdr.flags & KMT_BF_RES_KM_SAME) != 0;

    if ((hdr.flags & ~KMT_BF_ALL_MASK) != 0 ||
        hdr.mutex_current_key != 0 || hdr.mutex_fence_value != 0 || hdr.reserved != 0 ||
        hdr.mutex_priv_size != 0 ||
        (has_mutex != fd_mutex_shm) ||
        (!has_res &&
         (hdr.res_priv_rt_size || hdr.res_drv_size || hdr.res_alloc_count || hdr.res_km_key != 0 ||
          (hdr.flags & (KMT_BF_FD_OPAQUE | KMT_BF_RES_HAS_KM | KMT_BF_RES_SHARED | KMT_BF_FD_RES_KM_SHM | KMT_BF_RES_KM_SAME)))) ||
        (!has_mutex && res_km_same) ||
        (res_has_km && (fd_res_km == res_km_same)) ||
        (!res_has_km && (fd_res_km || res_km_same)) ||
        (!has_sync &&
         (hdr.sync_type || hdr.sync_mutex_initial || hdr.sync_sem_max || hdr.sync_sem_initial ||
          hdr.sync_fence_value || (hdr.flags & (KMT_BF_FD_SEM | KMT_BF_SYNC_SHARED | KMT_BF_SYNC_SW_SEM)))) ||
        (!has_fence && (hdr.flags & KMT_BF_FD_FENCE)) ||
        ((hdr.flags & KMT_BF_FD_FENCE_SHM) && (!has_sync || !kmt_sync_is_fence(hdr.sync_type)))) {
        close_rx();
        return nullptr;
    }

    kmt_blob res_priv_rt, res_drv;
    kmt_vec<kmt_blob> res_allocs;
    auto try_resize_allocs = [&]() -> bool {
        if (!has_res || !hdr.res_alloc_count) return true;
        return res_allocs.alloc(hdr.res_alloc_count);
    };

    if (idx_blob >= 0) {
        int bfd = rx_fds[idx_blob];
        rx_fds[idx_blob] = -1;
        struct stat bst = {};
        if (fstat(bfd, &bst) != 0 || !S_ISREG(bst.st_mode) || bst.st_size < 0) {
            close(bfd);
            close_rx();
            return nullptr;
        }
        uint64_t blob_total = (uint64_t)bst.st_size;
        uint32_t expect_hdr_sz = blob_total <= UINT32_MAX ? (uint32_t)blob_total : UINT32_MAX;
        if (hdr.blob_size != expect_hdr_sz) {
            close(bfd);
            close_rx();
            return nullptr;
        }
        uint64_t pos = 0;
        auto take = [&](uint32_t n, kmt_blob *dst) -> bool {
            if ((uint64_t)n > blob_total - pos) return false;
            if (n) {
                if (!dst->alloc(n)) return false;
                if (!tt_pread_all(bfd, dst->data(), n, (off_t)pos)) return false;
                pos += n;
            }
            return true;
        };
        if (!take(hdr.res_priv_rt_size, &res_priv_rt) || !take(hdr.res_drv_size, &res_drv)) {
            close(bfd);
            close_rx();
            return nullptr;
        }
        if (pos < blob_total) {
            if (!has_res || !hdr.res_alloc_count) {
                close(bfd);
                close_rx();
                return nullptr;
            }
            size_t sz_table_sz = 0;
            uint64_t sz_table = (uint64_t)hdr.res_alloc_count * sizeof(uint32_t);
            if (sz_table > blob_total - pos ||
                !tt::checked_mul((size_t)hdr.res_alloc_count, sizeof(uint32_t), &sz_table_sz) ||
                (uint64_t)sz_table_sz != sz_table) {
                close(bfd);
                close_rx();
                return nullptr;
            }
            std::unique_ptr<uint32_t[]> asizes(new (std::nothrow) uint32_t[hdr.res_alloc_count]);
            if (!asizes || !tt_pread_all(bfd, asizes.get(), sz_table_sz, (off_t)pos)) {
                close(bfd);
                close_rx();
                return nullptr;
            }
            pos += sz_table;
            if (!try_resize_allocs()) { close(bfd); close_rx(); return nullptr; }
            for (uint32_t i = 0; i < hdr.res_alloc_count; i++) {
                if (!take(asizes[i], &res_allocs[i])) { close(bfd); close_rx(); return nullptr; }
            }
        } else if (!try_resize_allocs()) {
            close(bfd);
            close_rx();
            return nullptr;
        }
        close(bfd);
        if (pos != blob_total) {
            close_rx();
            return nullptr;
        }
    } else if (hdr.res_priv_rt_size || hdr.res_drv_size || hdr.blob_size) {
        close_rx();
        return nullptr;
    } else if (!try_resize_allocs()) {
        close_rx();
        return nullptr;
    }

    std::shared_ptr<kmt_resource_obj> res;
    std::shared_ptr<kmt_mutex_obj> km;
    std::shared_ptr<kmt_sync_obj> sync;
    std::shared_ptr<kmt_fence_obj> fence;

    if (has_mutex) {
        int mfd = rx_fds[idx_mutex_shm];
        rx_fds[idx_mutex_shm] = -1;
        km = kmt_mutex_attach_shm(mfd);
        if (!km) {
            close_rx();
            return nullptr;
        }
    }
    if (has_res) {
        res = tt::try_make_shared<kmt_resource_obj>();
        if (!res) { close_rx(); return nullptr; }
        res->shared = (hdr.flags & KMT_BF_RES_SHARED) != 0;
        res->nt_shared = true;
        res->adapter_luid.LowPart = (DWORD)(hdr.res_km_key & 0xFFFFFFFFu);
        res->adapter_luid.HighPart = (LONG)(uint32_t)(hdr.res_km_key >> 32);
        if (idx_opaque >= 0) { res->opaque_fd = rx_fds[idx_opaque]; rx_fds[idx_opaque] = -1; }
        res->private_runtime_data = std::move(res_priv_rt);
        res->resource_driver_data = std::move(res_drv);
        res->alloc_driver_data = std::move(res_allocs);
        /* Vulkan external-memory resources only gain private_runtime_data via Wine D3DKMTEscape. */
        res->escape_rt_data = (res->opaque_fd >= 0 && !res->private_runtime_data.empty());
        if (res_has_km) {
            if (res_km_same) {
                res->keyed_mutex = km;
            } else {
                int rfd = rx_fds[idx_res_km_shm];
                rx_fds[idx_res_km_shm] = -1;
                res->keyed_mutex = kmt_mutex_attach_shm(rfd);
                if (!res->keyed_mutex) {
                    close_rx();
                    return nullptr;
                }
            }
        }
    }
    if (has_sync) {
        sync = tt::try_make_shared<kmt_sync_obj>();
        if (!sync) { close_rx(); return nullptr; }
        sync->type = hdr.sync_type;
        sync->shared = (hdr.flags & KMT_BF_SYNC_SHARED) != 0;
        sync->sw_sem = (hdr.flags & KMT_BF_SYNC_SW_SEM) != 0;
        sync->nt_shared = true;
        sync->mutex_initial = hdr.sync_mutex_initial ? TRUE : FALSE;
        sync->sem_max = hdr.sync_sem_max;
        sync->sem_initial = hdr.sync_sem_initial;
        sync->fence_value = hdr.sync_fence_value;
        if (idx_sem >= 0) { sync->sem_fd = rx_fds[idx_sem]; rx_fds[idx_sem] = -1; }
        if (idx_fence_shm >= 0) {   /* the live value: signals here and there meet in the page */
            int ffd = rx_fds[idx_fence_shm];
            rx_fds[idx_fence_shm] = -1;
            sync->shm = kmt_fence_map_attach(ffd);
            if (!sync->shm || !kmt_fence_watch_add(sync->shm)) {
                close_rx();
                return nullptr;
            }
        }
    }
    if (has_fence) {
        fence = tt::try_make_shared<kmt_fence_obj>();
        if (!fence) { close_rx(); return nullptr; }
        fence->nt_shared = true;
        if (idx_fence >= 0) { fence->fence_fd = rx_fds[idx_fence]; rx_fds[idx_fence] = -1; }
    }

    close_rx();

    kmt_nt_bundle *bundle = new (std::nothrow) kmt_nt_bundle{ std::move(res), std::move(km), std::move(sync), std::move(fence) };
    if (!bundle) return nullptr;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete bundle; return nullptr; }
    o->u.custom.kind = KMT_NT_KIND;
    o->u.custom.data = bundle;
    o->u.custom.destroy = kmt_nt_bundle_destroy;
    return o;
}

void tt_kmt_release_vk_memory_kmt(UINT global_kmt)
{
    if (!global_kmt) return;
    kmt_state *st = kmt();
    if (!st) return;
    std::shared_ptr<kmt_resource_obj> drop;
    {
        tt::SysvScopedWrLock l(st->lock);
        auto vit = st->vk_kmt_resources.find(global_kmt);
        if (vit != st->vk_kmt_resources.end()) {
            drop = std::move(vit->second);
            st->vk_kmt_resources.erase(vit);
        }
    }
    bool had = (bool)drop;
    std::weak_ptr<kmt_resource_obj> wp = drop;
    drop.reset();
    if (had && wp.expired()) {
        tt::SysvScopedWrLock l(st->lock);
        auto git = st->global_resources.find(global_kmt);
        if (git != st->global_resources.end() && git->second.expired()) st->global_resources.erase(git);
    }
}

std::shared_ptr<kmt_sync_obj> tt_kmt_sync_create_sw(uint64_t initial_value, bool is_timeline = true)
{
    auto sync = tt::try_make_shared<kmt_sync_obj>();
    if (!sync) return nullptr;
    sync->type = is_timeline ? KMT_SYNC_MONITORED_FENCE : KMT_SYNC_FENCE;
    sync->shared = true;
    sync->sw_sem = true;
    sync->fence_value = initial_value;
    sync->shm = kmt_fence_map_create(initial_value);
    if (!sync->shm || !kmt_fence_watch_add(sync->shm)) return nullptr;
    return sync;
}

uint64_t tt_kmt_sync_get_value(const std::shared_ptr<kmt_sync_obj> &sync)
{
    return sync ? __atomic_load_n(sync->fence(), __ATOMIC_ACQUIRE) : 0ull;
}

void tt_kmt_sync_signal(const std::shared_ptr<kmt_sync_obj> &sync, uint64_t value, bool allow_rewind)
{
    if (!sync) return;
    kmt_state *st = kmt();
    if (!st) return;
    UINT64 *fv = sync->fence();
    if (allow_rewind) {
        __atomic_store_n(fv, value, __ATOMIC_SEQ_CST);
    } else {
        UINT64 cur = __atomic_load_n(fv, __ATOMIC_ACQUIRE);
        while (value > cur && !__atomic_compare_exchange_n(fv, &cur, value, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {}
        if (value <= cur) __atomic_thread_fence(__ATOMIC_SEQ_CST);
    }
    kmt_async_waiter *done_head = nullptr;
    uint32_t w = __atomic_load_n(&st->wait_entering, __ATOMIC_SEQ_CST) |
                 __atomic_load_n(&sync->async_waiters, __ATOMIC_SEQ_CST) |
                 __atomic_load_n(&sync->multi_waiters, __ATOMIC_SEQ_CST);
    if (w) {
        tt::SysvScopedLock l(st->sync_lock);
        if (!sync->async_waiter_list.empty()) kmt_eval_async_list_locked(st, sync->async_waiter_list, &done_head);
        if (sync->multi_waiter_head) kmt_wake_multi_locked(sync.get());
    }
    kmt_sync_wake_single(sync.get());
    if (sync->shm) kmt_fence_shm_bump(sync->shm->p);
    kmt_finish_async_waiters(done_head);
}

int tt_kmt_sync_wait(const std::shared_ptr<kmt_sync_obj> *syncs, const uint64_t *values, uint32_t count,
                     bool wait_any, uint64_t timeout_ns, bool consume_binary)
{
    if (!count) return 0;
    if (!syncs || !values) return -1;
    for (uint32_t i = 0; i < count; i++) if (!syncs[i]) return -1;

    auto try_meet = [&]() -> bool {
        if (consume_binary && count == 1 && !wait_any &&
            syncs[0]->type != KMT_SYNC_MONITORED_FENCE && syncs[0]->type != KMT_SYNC_PERIODIC_MONITORED_FENCE) {
            UINT64 *fv = syncs[0]->fence();
            UINT64 cur = __atomic_load_n(fv, __ATOMIC_ACQUIRE);
            while (cur >= values[0]) {
                if (__atomic_compare_exchange_n(fv, &cur, 0ull, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE))
                    return true;
            }
            return false;
        }
        return kmt_sync_condition_met(syncs, values, count, wait_any);
    };

    if (try_meet()) return 0;
    if (timeout_ns == 0) return 1;

    bool has_deadline = (timeout_ns != UINT64_MAX);
    struct timespec deadline = {};
    if (has_deadline) {
        struct timespec now = {};
        clock_gettime(CLOCK_MONOTONIC, &now);
        uint64_t add_sec = timeout_ns / 1000000000ull;
        uint64_t add_nsec = timeout_ns % 1000000000ull;
        uint64_t nsec = (uint64_t)now.tv_nsec + add_nsec;
        if (nsec >= 1000000000ull) { nsec -= 1000000000ull; add_sec++; }
        constexpr uint64_t max_sec = sizeof(time_t) >= 8 ? (uint64_t)(INT64_MAX / 2) : (uint64_t)(INT32_MAX / 2);
        if (add_sec > max_sec || now.tv_sec < 0 || (uint64_t)now.tv_sec > max_sec - add_sec) {
            has_deadline = false;
        } else {
            deadline.tv_sec = (time_t)((uint64_t)now.tv_sec + add_sec);
            deadline.tv_nsec = (long)nsec;
        }
    }

    kmt_state *st = kmt();
    if (!st) return -1;

    if (count == 1) {
        kmt_sync_obj *o = syncs[0].get();
        struct ShmWaiterGuard : tt_unwind_entry {
            uint32_t *cnt;
            static void drop(void *p) { if (p) __atomic_sub_fetch((uint32_t *)p, 1u, __ATOMIC_SEQ_CST); }
            __attribute__((always_inline)) explicit ShmWaiterGuard(uint32_t *c) : tt_unwind_entry(nullptr, drop), cnt(c) {
                if (cnt) {
                    tt_nosuspend_enter();
                    __atomic_add_fetch(cnt, 1u, __ATOMIC_SEQ_CST);
                    if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) tt_unwind_locks.e[at].obj = cnt;
                    tt_nosuspend_leave();
                }
            }
            __attribute__((always_inline)) ~ShmWaiterGuard() {
                if (cnt) {
                    tt_nosuspend_enter();
                    if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
                    __atomic_sub_fetch(cnt, 1u, __ATOMIC_SEQ_CST);
                    tt_nosuspend_leave();
                }
            }
        } shm_guard{ o->shm ? &st->single_shm_waiters : nullptr };
        if (o->shm && __atomic_load_n(&st->fence_watch_idle, __ATOMIC_SEQ_CST)) {
            tt::SysvScopedLock l(st->sync_lock);
            kmt_fence_watch_need_locked(st, syncs, 1);
        }
        uint32_t *wseq = o->wake_seq_ptr();
        for (;;) {
            if (try_meet()) return 0;
            uint32_t seq = __atomic_load_n(wseq, __ATOMIC_SEQ_CST);
            if (!(seq & 1u)) {
                if (!__atomic_compare_exchange_n(wseq, &seq, seq | 1u, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) continue;
                seq |= 1u;
            }
            if (try_meet()) return 0;
            long r = kmt_futex_wait_priv_abs_mono(wseq, seq, has_deadline ? &deadline : nullptr);
            if (r < 0) {
                if (errno == ETIMEDOUT) return try_meet() ? 0 : 1;
                if (errno == EINVAL) return -1;
            }
        }
    }

    bool has_shm = false;
    kmt_multi_waiter_drain_retired(st);
    tt::UnwindUndo mw_undo(nullptr, kmt_multi_waiter_drop, /*at_end=*/true);
    kmt_multi_waiter *mw = nullptr;
    {
        tt::NoStop ns;
        mw = kmt_multi_waiter_alloc(st, syncs, count, &has_shm);
        if (mw) mw_undo.held(mw);
    }
    if (!mw) return -1;
    bool reg_ok = false;
    {
        tt::SysvScopedLock l(st->sync_lock);
        reg_ok = kmt_multi_waiter_register_locked(mw);
        if (reg_ok) {
            if (has_shm) kmt_fence_watch_need_locked(st, syncs, count);
        } else {
            mw_undo.end();
            delete mw;
            mw = nullptr;
        }
    }
    if (!reg_ok) return -1;
    int ret = 0;
    for (;;) {
        if (try_meet()) { ret = 0; break; }
        if (has_shm && __atomic_load_n(&st->fence_watch_idle, __ATOMIC_SEQ_CST)) {
            tt::SysvScopedLock l(st->sync_lock);
            kmt_fence_watch_need_locked(st, syncs, count);
        }
        uint32_t seq = __atomic_load_n(&mw->seq, __ATOMIC_SEQ_CST);
        if (!(seq & 1u)) {
            if (!__atomic_compare_exchange_n(&mw->seq, &seq, seq | 1u, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) continue;
            seq |= 1u;
        }
        if (try_meet()) { ret = 0; break; }
        long r = kmt_futex_wait_priv_abs_mono(&mw->seq, seq, has_deadline ? &deadline : nullptr);
        if (r < 0) {
            if (errno == ETIMEDOUT) { ret = try_meet() ? 0 : 1; break; }
            if (errno == EINVAL) { ret = -1; break; }
        }
    }
    {
        tt::SysvScopedLock l(st->sync_lock);
        kmt_multi_waiter_unregister_locked(mw);
        mw_undo.end();
        delete mw;
    }
    return ret;
}

bool tt_kmt_export_vk_semaphore_sd(int fd, bool nt_handle, const WCHAR *name, DWORD access, bool inherit,
                                   const BYTE *sd_raw, size_t sd_len, HANDLE *out_handle, UINT *out_global_kmt,
                                   bool sw_sem = false, uint64_t initial_value = 0,
                                   std::shared_ptr<kmt_sync_obj> *out_sync = nullptr,
                                   const std::shared_ptr<kmt_sync_obj> &existing_sync = nullptr,
                                   bool is_timeline = true, tt_object **out_obj = nullptr)
{
    if (out_global_kmt) *out_global_kmt = 0;
    if (out_sync) out_sync->reset();
    if (out_obj) *out_obj = nullptr;
    if ((!sw_sem && fd < 0) || !out_handle) {
        if (fd >= 0) close(fd);
        return false;
    }
    std::shared_ptr<kmt_sync_obj> sync = existing_sync;
    if (sync) {
        if (fd >= 0) close(fd);
        sync->shared = true;
        if (nt_handle) sync->nt_shared = true;
        sync->sw_sem = sync->sw_sem || sw_sem;
    } else {
        sync = tt::try_make_shared<kmt_sync_obj>();
        if (!sync) {
            if (fd >= 0) close(fd);
            return false;
        }
        sync->type = is_timeline ? KMT_SYNC_MONITORED_FENCE : KMT_SYNC_FENCE;
        sync->shared = true;
        sync->nt_shared = nt_handle;
        sync->sem_fd = fd; /* owned by sync; closed automatically by ~kmt_sync_obj on any error */
        sync->sw_sem = sw_sem;
        sync->fence_value = initial_value;
        if (sw_sem) {
            sync->shm = kmt_fence_map_create(initial_value);
            if (!sync->shm || !kmt_fence_watch_add(sync->shm)) return false;
        }
    }

    if (nt_handle) {
        std::shared_ptr<kmt_sync_obj> keep = out_sync ? sync : nullptr;
        kmt_nt_bundle *bundle = new (std::nothrow) kmt_nt_bundle{ nullptr, nullptr, std::move(sync), nullptr };
        if (!bundle) return false;
        if (!kmt_create_nt_bundle_handle(bundle, name, access, inherit, out_handle, sd_raw, sd_len, out_obj)) return false;
        if (out_sync) *out_sync = std::move(keep);
        return true;
    }

    kmt_state *st = kmt();
    if (!st) return false;
    UINT h_global = kmt_alloc_global_published(st);
    if (!h_global) return false;
    {
        tt::SysvScopedWrLock l(st->lock);
        if (!kmt_try_hash_insert2(st->global_syncs, st->vk_kmt_syncs)) {
            l.unlock();
            kmt_reg_unpublish_global(h_global);
            return false;
        }
        if (!sync->global_handle) sync->global_handle = h_global;
        st->global_syncs[h_global] = sync;
        st->vk_kmt_syncs[h_global] = sync;
    }
    if (out_sync) *out_sync = std::move(sync);
    *out_handle = (HANDLE)(uintptr_t)h_global;
    if (out_global_kmt) *out_global_kmt = h_global;
    return true;
}

bool tt_kmt_export_vk_semaphore(int fd, bool nt_handle, const WCHAR *name, DWORD access, bool inherit, HANDLE *out_handle, UINT *out_global_kmt)
{
    return tt_kmt_export_vk_semaphore_sd(fd, nt_handle, name, access, inherit, nullptr, 0, out_handle, out_global_kmt);
}

static bool kmt_resolve_sync_sem(const std::shared_ptr<kmt_sync_obj> &sync, int *out_fd, bool *out_sw_sem,
                                 std::shared_ptr<kmt_sync_obj> *out_sync, bool *out_is_timeline)
{
    if (!sync) return false;
    if (out_is_timeline)
        *out_is_timeline = (sync->type == KMT_SYNC_MONITORED_FENCE || sync->type == KMT_SYNC_PERIODIC_MONITORED_FENCE);
    if (sync->sem_fd >= 0 && !sync->sw_sem) {
        int fd = kmt_dup_cloexec(sync->sem_fd);
        if (fd < 0) return false;
        if (out_fd) *out_fd = fd;
        if (out_sw_sem) *out_sw_sem = false;
        if (out_sync) out_sync->reset();
        return true;
    }
    /* Native D3DKMT sync object or software-backed Vulkan semaphore: expose the live kmt_sync_obj
     * directly so Vulkan/GL waits & signals synchronize with D3DKMT (no throwaway eventfd). */
    if (out_fd) *out_fd = -1;
    if (out_sw_sem) *out_sw_sem = true;
    if (out_sync) *out_sync = sync;
    return true;
}

bool tt_kmt_resolve_vk_semaphore(HANDLE handle, const WCHAR *name, bool nt_handle, int *out_fd, bool *out_sw_sem,
                                 std::shared_ptr<kmt_sync_obj> *out_sync, bool *out_is_timeline = nullptr)
{
    if (out_fd) *out_fd = -1;
    if (out_sw_sem) *out_sw_sem = false;
    if (out_sync) out_sync->reset();
    if (out_is_timeline) *out_is_timeline = false;
    if ((handle != nullptr) == (name != nullptr)) return false;
    if (!nt_handle) {
        if (!handle) return false;
        uintptr_t raw = (uintptr_t)handle;
        UINT h_global = (UINT)raw;
        if ((uintptr_t)h_global != raw || !is_kmt_global(h_global)) return false;
        kmt_state *st = kmt();
        if (!st) return false;
        std::shared_ptr<kmt_sync_obj> sync = kmt_lookup_global_weak(st, st->global_syncs, h_global);
        if (!sync) {
            if (tt_object *ro = kmt_fetch_remote_global(h_global, 2u)) {
                if (ro->type == TT_OBJ_CUSTOM && ro->u.custom.kind == KMT_NT_KIND && ro->u.custom.data)
                    sync = ((kmt_nt_bundle *)ro->u.custom.data)->sync;
                tt_object_release(ro);
            }
        }
        return kmt_resolve_sync_sem(sync, out_fd, out_sw_sem, out_sync, out_is_timeline);
    }
    if (handle) {
        tt::Ref ref;
        kmt_nt_bundle *bundle = nullptr;
        if (kmt_resolve_nt_bundle(handle, ref, &bundle) != KMT_STATUS_SUCCESS || !bundle->sync) return false;
        return kmt_resolve_sync_sem(bundle->sync, out_fd, out_sw_sem, out_sync, out_is_timeline);
    }
    std::string canon;
    if (!kmt_canon_win32_name_guest(name, &canon)) return false;
    bool counted = false;
    tt_object *o = kmt_lookup_named_bundle_ci(canon, true, &counted);
    if (!o) return false;
    if (tt_object_access_check(o, 0x80000000u /* GENERIC_READ / DXGI_SHARED_RESOURCE_READ */, false, nullptr) != 0) {
        kmt_named_drop(o, counted);
        return false;
    }
    bool ok = false;
    if (o->type == TT_OBJ_CUSTOM && o->u.custom.kind == KMT_NT_KIND && o->u.custom.data) {
        kmt_nt_bundle *b = (kmt_nt_bundle *)o->u.custom.data;
        if (b->sync) ok = kmt_resolve_sync_sem(b->sync, out_fd, out_sw_sem, out_sync, out_is_timeline);
    }
    kmt_named_drop(o, counted);
    return ok;
}

int tt_kmt_dup_vk_semaphore_fd(HANDLE handle, const WCHAR *name, bool nt_handle, bool *out_sw_sem)
{
    int fd = -1;
    bool sw = false;
    if (!tt_kmt_resolve_vk_semaphore(handle, name, nt_handle, &fd, &sw, nullptr)) return -1;
    if (out_sw_sem) *out_sw_sem = sw;
    if (sw && fd < 0) fd = eventfd(0, EFD_CLOEXEC);
    return fd;
}

void tt_kmt_release_vk_semaphore_kmt(UINT global_kmt)
{
    if (!global_kmt) return;
    kmt_state *st = kmt();
    if (!st) return;
    std::shared_ptr<kmt_sync_obj> drop;
    bool unpub_alias = false;
    {
        tt::SysvScopedWrLock l(st->lock);
        auto vit = st->vk_kmt_syncs.find(global_kmt);
        if (vit != st->vk_kmt_syncs.end()) {
            drop = std::move(vit->second);
            st->vk_kmt_syncs.erase(vit);
            if (drop && drop->global_handle != global_kmt) {
                st->global_syncs.erase(global_kmt);
                unpub_alias = true;
            }
        }
    }
    bool had = (bool)drop;
    std::weak_ptr<kmt_sync_obj> wp = drop;
    drop.reset();
    if (unpub_alias) kmt_reg_unpublish_global(global_kmt);
    if (had && !unpub_alias && wp.expired()) {
        tt::SysvScopedWrLock l(st->lock);
        auto git = st->global_syncs.find(global_kmt);
        if (git != st->global_syncs.end() && git->second.expired()) st->global_syncs.erase(git);
    }
}

bool tt_kmt_export_vk_fence_sd(int fd, bool nt_handle, const WCHAR *name, DWORD access, bool inherit,
                               const BYTE *sd_raw, size_t sd_len, HANDLE *out_handle, UINT *out_global_kmt,
                               tt_object **out_obj = nullptr)
{
    if (out_global_kmt) *out_global_kmt = 0;
    if (out_obj) *out_obj = nullptr;
    if (fd < 0 || !out_handle) {
        if (fd >= 0) close(fd);
        return false;
    }
    auto fence = tt::try_make_shared<kmt_fence_obj>();
    if (!fence) {
        close(fd);
        return false;
    }
    fence->nt_shared = nt_handle;
    fence->fence_fd = fd; /* owned by fence; closed automatically by ~kmt_fence_obj on any error */

    if (nt_handle) {
        kmt_nt_bundle *bundle = new (std::nothrow) kmt_nt_bundle{ nullptr, nullptr, nullptr, std::move(fence) };
        if (!bundle) return false;
        return kmt_create_nt_bundle_handle(bundle, name, access, inherit, out_handle, sd_raw, sd_len, out_obj);
    }

    kmt_state *st = kmt();
    if (!st) return false;
    UINT h_global = kmt_alloc_global_published(st);
    if (!h_global) return false;
    {
        tt::SysvScopedWrLock l(st->lock);
        if (!kmt_try_hash_insert2(st->global_fences, st->vk_kmt_fences)) {
            l.unlock();
            kmt_reg_unpublish_global(h_global);
            return false;
        }
        fence->global_handle = h_global;
        st->global_fences[h_global] = fence;
        st->vk_kmt_fences[h_global] = std::move(fence);
    }
    *out_handle = (HANDLE)(uintptr_t)h_global;
    if (out_global_kmt) *out_global_kmt = h_global;
    return true;
}

bool tt_kmt_export_vk_fence(int fd, bool nt_handle, const WCHAR *name, DWORD access, bool inherit, HANDLE *out_handle, UINT *out_global_kmt)
{
    return tt_kmt_export_vk_fence_sd(fd, nt_handle, name, access, inherit, nullptr, 0, out_handle, out_global_kmt);
}

int tt_kmt_dup_vk_fence_fd(HANDLE handle, const WCHAR *name, bool nt_handle)
{
    if ((handle != nullptr) == (name != nullptr)) return -1;
    if (!nt_handle) {
        if (!handle) return -1;
        uintptr_t raw = (uintptr_t)handle;
        UINT h_global = (UINT)raw;
        if ((uintptr_t)h_global != raw || !is_kmt_global(h_global)) return -1;
        kmt_state *st = kmt();
        if (!st) return -1;
        std::shared_ptr<kmt_fence_obj> fence = kmt_lookup_global_weak(st, st->global_fences, h_global);
        if (!fence) {
            if (tt_object *ro = kmt_fetch_remote_global(h_global, 3u)) {
                if (ro->type == TT_OBJ_CUSTOM && ro->u.custom.kind == KMT_NT_KIND && ro->u.custom.data)
                    fence = ((kmt_nt_bundle *)ro->u.custom.data)->fence;
                tt_object_release(ro);
            }
        }
        if (!fence) return -1;
        return kmt_dup_cloexec(fence->fence_fd);
    }
    if (handle) {
        tt::Ref ref;
        kmt_nt_bundle *bundle = nullptr;
        if (kmt_resolve_nt_bundle(handle, ref, &bundle) != KMT_STATUS_SUCCESS || !bundle->fence) return -1;
        return kmt_dup_cloexec(bundle->fence->fence_fd);
    }
    std::string canon;
    if (!kmt_canon_win32_name_guest(name, &canon)) return -1;
    bool counted = false;
    tt_object *o = kmt_lookup_named_bundle_ci(canon, true, &counted);
    if (!o) return -1;
    if (tt_object_access_check(o, 0x80000000u /* GENERIC_READ / DXGI_SHARED_RESOURCE_READ */, false, nullptr) != 0) {
        kmt_named_drop(o, counted);
        return -1;
    }
    int fd = -1;
    if (o->type == TT_OBJ_CUSTOM && o->u.custom.kind == KMT_NT_KIND && o->u.custom.data) {
        kmt_nt_bundle *b = (kmt_nt_bundle *)o->u.custom.data;
        if (b->fence) fd = kmt_dup_cloexec(b->fence->fence_fd);
    }
    kmt_named_drop(o, counted);
    return fd;
}

void tt_kmt_release_vk_fence_kmt(UINT global_kmt)
{
    if (!global_kmt) return;
    kmt_state *st = kmt();
    if (!st) return;
    std::shared_ptr<kmt_fence_obj> drop;
    {
        tt::SysvScopedWrLock l(st->lock);
        auto vit = st->vk_kmt_fences.find(global_kmt);
        if (vit != st->vk_kmt_fences.end()) {
            drop = std::move(vit->second);
            st->vk_kmt_fences.erase(vit);
        }
    }
    bool had = (bool)drop;
    std::weak_ptr<kmt_fence_obj> wp = drop;
    drop.reset();
    if (had && wp.expired()) {
        tt::SysvScopedWrLock l(st->lock);
        auto git = st->global_fences.find(global_kmt);
        if (git != st->global_fences.end() && git->second.expired()) st->global_fences.erase(git);
    }
}

/* Broker handler (hbroker.cpp HB_KMT): runs on the TEB-less listener thread, never touches TEB. */
DWORD tt_kmt_serve_broker(uint32_t is_global, uint32_t handle, uint32_t want_kind, uint64_t prefix_hash,
                          const char *canon_name, int *out_fd, uint32_t *out_bflags, std::string *sd_path)
{
    if (!out_fd || !out_bflags || !sd_path) return 87 /* ERROR_INVALID_PARAMETER */;
    *out_fd = -1;
    *out_bflags = 0;
    sd_path->clear();
    if (prefix_hash != kmt_prefix_hash()) return 5 /* ERROR_ACCESS_DENIED */;

    if (!is_global) {
        if (!canon_name || !canon_name[0]) return 87 /* ERROR_INVALID_PARAMETER */;
        bool counted = false;
        tt_object *o = kmt_lookup_named_bundle_ci(canon_name, false, &counted);
        if (!o) return 2 /* ERROR_FILE_NOT_FOUND */;
        int bfd = -1;
        uint32_t bflags = 0;
        bool ok = tt_kmt_nt_bundle_export(o, &bfd, &bflags);
        if (ok) {
            tt_object_sd_export(o, sd_path);
            *out_fd = bfd;
            *out_bflags = bflags;
        }
        kmt_named_drop(o, counted);
        return ok ? 0u : (bfd == -2 ? 4u /* ERROR_TOO_MANY_OPEN_FILES */ : 8u /* ERROR_NOT_ENOUGH_MEMORY */);
    }

    if (!is_kmt_global(handle)) return 6 /* ERROR_INVALID_HANDLE */;
    kmt_state *st = kmt();
    if (!st) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    std::shared_ptr<kmt_resource_obj> res;
    std::shared_ptr<kmt_mutex_obj> mtx;
    std::shared_ptr<kmt_sync_obj> sync;
    std::shared_ptr<kmt_fence_obj> fence;
    {
        tt::SysvScopedRdLock l(st->lock);
        if (want_kind == 0u || want_kind == 1u) {
            auto it = st->global_resources.find(handle);
            if (it != st->global_resources.end()) res = it->second.lock();
        }
        if (!res && (want_kind == 0u || want_kind == 2u)) {
            auto it = st->global_syncs.find(handle);
            if (it != st->global_syncs.end()) sync = it->second.lock();
        }
        if (!res && !sync && (want_kind == 0u || want_kind == 3u)) {
            auto it = st->global_fences.find(handle);
            if (it != st->global_fences.end()) fence = it->second.lock();
        }
        if (!res && !sync && !fence && (want_kind == 0u || want_kind == 4u)) {
            auto it = st->global_mutexes.find(handle);
            if (it != st->global_mutexes.end()) mtx = it->second.lock();
            if (!mtx) {
                auto rit = st->global_resources.find(handle);
                if (rit != st->global_resources.end()) {
                    if (auto r = rit->second.lock()) mtx = r->keyed_mutex;
                }
            }
        }
    }
    if (!res && !mtx && !sync && !fence) return 6 /* ERROR_INVALID_HANDLE */;
    kmt_nt_bundle tmp_bundle{ std::move(res), std::move(mtx), std::move(sync), std::move(fence), {} };
    tt_object tmp_obj = {};
    tmp_obj.type = TT_OBJ_CUSTOM;
    tmp_obj.u.custom.kind = KMT_NT_KIND;
    tmp_obj.u.custom.data = &tmp_bundle;
    int bfd = -1;
    uint32_t bflags = 0;
    if (!tt_kmt_nt_bundle_export(&tmp_obj, &bfd, &bflags))
        return bfd == -2 ? 4u /* ERROR_TOO_MANY_OPEN_FILES */ : 8u /* ERROR_NOT_ENOUGH_MEMORY */;
    *out_fd = bfd;
    *out_bflags = bflags;
    return 0u;
}

/* ==================================================================
 * Windows 10/11/26100 D3DKMT completion (189 exports)
 * ================================================================== */
namespace {
pthread_mutex_t g_kmt_ext_lock = PTHREAD_MUTEX_INITIALIZER;
uint32_t g_kmt_ext_next_h = 0x50000001u;
struct kmt_aux_entry { uint32_t kind; uint32_t device; uint32_t sync; };
std::unordered_map<uint32_t, kmt_aux_entry> g_kmt_aux_handles; /* handle -> {kind, hDevice, hSync} */
std::unordered_map<uint32_t, int> g_kmt_ctx_prio;
std::unordered_map<uint32_t, int> g_kmt_ctx_inproc_prio;
uint64_t g_kmt_next_gpu_va = 0x0000001000000000ull;
int g_kmt_proc_sched_class = 2; /* D3DKMT_SCHEDULINGPRIORITYCLASS_NORMAL */
int g_kmt_proc_sched_band = 0;
uint32_t g_kmt_yield_pct = 0;
uint32_t g_kmt_mem_budget_target = 0;
BOOL g_kmt_stereo_enabled = FALSE;

static __attribute__((noinline)) uint32_t kmt_aux_alloc_sysv(uint32_t kind, uint32_t device = 0, uint32_t sync = 0)
{
    tt::SysvScopedLock l(g_kmt_ext_lock);
    if (!tt::try_hash_insert_probe(g_kmt_aux_handles)) return 0;
    uint32_t h = ++g_kmt_ext_next_h;
    if (!h) h = ++g_kmt_ext_next_h;
    g_kmt_aux_handles[h] = { kind, device, sync };
    return h;
}
static __attribute__((noinline)) bool kmt_aux_free_sysv(uint32_t h)
{
    tt::SysvScopedLock l(g_kmt_ext_lock);
    g_kmt_ctx_prio.erase(h);
    g_kmt_ctx_inproc_prio.erase(h);
    return g_kmt_aux_handles.erase(h) != 0;
}
static WINAPI __attribute__((noinline)) NTSTATUS kmt_aux_alloc_and_poke(uint32_t kind, uint32_t hDev, void *out_field)
{
    uint32_t h = kmt_aux_alloc_sysv(kind, hDev);
    if (!h) return KMT_STATUS_NO_MEMORY;
    if (!tt_poke_copy(out_field, &h, sizeof h)) {
        kmt_aux_free_sysv(h);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}
static WINAPI __attribute__((noinline)) bool kmt_aux_free(uint32_t h)
{
    return kmt_aux_free_sysv(h);
}
static WINAPI TT_NOSP NTSTATUS kmt_probe_ok_4(void *p)
{
    uint32_t v = 0;
    return (p && tt_peek_u32(p, &v)) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
}
static WINAPI TT_NOSP NTSTATUS kmt_probe_unsup_4(void *p)
{
    uint32_t v = 0;
    return (p && tt_peek_u32(p, &v)) ? KMT_STATUS_NOT_SUPPORTED : KMT_STATUS_INVALID_PARAMETER;
}
static inline NTSTATUS kmt_probe_ok(void *p, size_t min_sz = 4)
{
    uint32_t v = 0;
    if (!p || !tt_peek_u32(p, &v)) return KMT_STATUS_INVALID_PARAMETER;
    if (min_sz > 4 && !tt_peek_u32((const char *)p + min_sz - 4, &v)) return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}
static inline NTSTATUS kmt_probe_unsup(void *p, size_t min_sz = 4)
{
    uint32_t v = 0;
    if (!p || !tt_peek_u32(p, &v)) return KMT_STATUS_INVALID_PARAMETER;
    if (min_sz > 4 && !tt_peek_u32((const char *)p + min_sz - 4, &v)) return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_NOT_SUPPORTED;
}
} // namespace

static void kmt_aux_purge_device(UINT hDevice)
{
    if (!hDevice) return;
    tt::SysvScopedLock l(g_kmt_ext_lock);
    for (auto it = g_kmt_aux_handles.begin(); it != g_kmt_aux_handles.end(); ) {
        if (it->second.device == hDevice) {
            g_kmt_ctx_prio.erase(it->first);
            g_kmt_ctx_inproc_prio.erase(it->first);
            it = g_kmt_aux_handles.erase(it);
        } else {
            ++it;
        }
    }
}

/* Adapters, ownership, priority, stereo, budget, clock, features */
static WINAPI NTSTATUS tt_D3DKMTEnumAdapters3(void *p)
{
    struct KMT_ENUMADAPTERS3_ {
        alignas(8) uint64_t Filter;
        ULONG NumAdapters;
        KMT_ADAPTERINFO *pAdapters;
    };
    static_assert(offsetof(KMT_ENUMADAPTERS3_, NumAdapters) == 8);
    static_assert(offsetof(KMT_ENUMADAPTERS3_, pAdapters) == (TT_64 ? 16 : 12));
    if (!p || !tt_mem_writable(p, sizeof(KMT_ENUMADAPTERS3_))) return KMT_STATUS_INVALID_PARAMETER;
    KMT_ENUMADAPTERS3_ e3{};
    if (!tt_peek_copy(&e3, p, sizeof e3)) return KMT_STATUS_INVALID_PARAMETER;
    KMT_ENUMADAPTERS2 e2{};
    e2.NumAdapters = e3.NumAdapters;
    e2.pAdapters   = e3.pAdapters;
    std::vector<KMT_ADAPTERINFO> out;
    NTSTATUS st = kmt_enum_adapters2_core(e2, out);
    e3.NumAdapters = e2.NumAdapters;
    e3.pAdapters   = e2.pAdapters;
    if ((st == KMT_STATUS_SUCCESS || st == KMT_STATUS_BUFFER_TOO_SMALL) && !tt_poke_copy(p, &e3, sizeof e3)) {
        if (st == KMT_STATUS_SUCCESS && !out.empty()) kmt_close_adapter_infos(out.data(), out.size());
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return st;
}
static WINAPI NTSTATUS tt_D3DKMTSetVidPnSourceOwner1(void *p) { return tt_D3DKMTSetVidPnSourceOwner(p); }
static WINAPI NTSTATUS tt_D3DKMTSetVidPnSourceOwner2(void *p) { return tt_D3DKMTSetVidPnSourceOwner(p); }
static WINAPI BOOLEAN  tt_D3DKMTCheckExclusiveOwnership(void)
{
    kmt_state *st = kmt();
    if (!st) return FALSE;
    tt::ScopedRdLock l(st->lock);
    for (const auto &o : st->vidpn_owners)
        if (o.type == VIDPN_EXCLUSIVE || o.type == VIDPN_EMULATED) return TRUE;
    return FALSE;
}
static WINAPI NTSTATUS tt_D3DKMTReleaseProcessVidPnSourceOwners(HANDLE hProc)
{
    bool is_self = (hProc == (HANDLE)(LONG_PTR)-1);
    if (!is_self) {
        extern DWORD tt_spawn_pid(HANDLE h);
        DWORD pid = tt_spawn_pid(hProc);
        if (!pid) return (NTSTATUS)0xC0000008 /* STATUS_INVALID_HANDLE */;
        is_self = (pid == (DWORD)getpid());
    }
    if (is_self) {
        kmt_state *st = kmt();
        if (!st) return KMT_STATUS_NO_MEMORY;
        tt::SysvScopedWrLock l(st->lock);
        st->vidpn_owners.clear();
    }
    return KMT_STATUS_SUCCESS;
}
static WINAPI NTSTATUS tt_D3DKMTSetStereoEnabled(BOOL bEnabled)
{ __atomic_store_n(&g_kmt_stereo_enabled, bEnabled ? TRUE : FALSE, __ATOMIC_RELEASE); return KMT_STATUS_SUCCESS; }
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTGetProcessSchedulingPriorityClass(HANDLE hProc, int *pClass)
{
    (void)hProc;
    if (!pClass || !tt_mem_writable(pClass, sizeof(int))) return KMT_STATUS_INVALID_PARAMETER;
    int cls = __atomic_load_n(&g_kmt_proc_sched_class, __ATOMIC_ACQUIRE);
    return tt_poke_copy(pClass, &cls, sizeof cls) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
}
static WINAPI NTSTATUS tt_D3DKMTSetProcessSchedulingPriorityClass(HANDLE hProc, int cls)
{
    (void)hProc;
    if (cls < 0 || cls > 5) return KMT_STATUS_INVALID_PARAMETER;
    __atomic_store_n(&g_kmt_proc_sched_class, cls, __ATOMIC_RELEASE);
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTGetProcessSchedulingPriorityBand(void *p)
{
    struct ARG_ { HANDLE hProcess; int PriorityBand; };
    if (!p || !tt_mem_writable(p, sizeof(ARG_))) return KMT_STATUS_INVALID_PARAMETER;
    ARG_ a{};
    if (!tt_peek_copy(&a, p, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    a.PriorityBand = __atomic_load_n(&g_kmt_proc_sched_band, __ATOMIC_ACQUIRE);
    return tt_poke_copy(p, &a, sizeof a) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTSetProcessSchedulingPriorityBand(void *p)
{
    struct ARG_ { HANDLE hProcess; int PriorityBand; };
    ARG_ a{};
    if (!p || !tt_peek_copy(&a, p, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    if (a.PriorityBand < 0 || a.PriorityBand > 3) return KMT_STATUS_INVALID_PARAMETER;
    __atomic_store_n(&g_kmt_proc_sched_band, a.PriorityBand, __ATOMIC_RELEASE);
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTGetContextSchedulingPriority(void *p)
{
    struct ARG_ { uint32_t hContext; int Priority; };
    ARG_ a{};
    if (!p || !tt_peek_copy(&a, p, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    {
        tt::ScopedLock l(g_kmt_ext_lock);
        auto it = g_kmt_ctx_prio.find(a.hContext);
        a.Priority = (it != g_kmt_ctx_prio.end()) ? it->second : 0;
    }
    if (!tt_poke_copy(p, &a, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}
static WINAPI __attribute__((noinline)) NTSTATUS kmt_set_ctx_prio_ms(std::unordered_map<uint32_t, int> &m, uint32_t hContext, int prio)
{
    tt::SysvScopedLock l(g_kmt_ext_lock);
    if (!m.count(hContext) && !tt::try_hash_insert_probe(m))
        return KMT_STATUS_NO_MEMORY;
    m[hContext] = prio;
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTSetContextSchedulingPriority(void *p)
{
    struct ARG_ { uint32_t hContext; int Priority; };
    if (!p || !tt_mem_readable(p, sizeof(ARG_))) return KMT_STATUS_INVALID_PARAMETER;
    ARG_ a{}; if (!tt_peek_copy(&a, p, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_set_ctx_prio_ms(g_kmt_ctx_prio, a.hContext, a.Priority);
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTGetContextInProcessSchedulingPriority(void *p)
{
    struct ARG_ { uint32_t hContext; int Priority; };
    ARG_ a{};
    if (!p || !tt_peek_copy(&a, p, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    {
        tt::ScopedLock l(g_kmt_ext_lock);
        auto it = g_kmt_ctx_inproc_prio.find(a.hContext);
        a.Priority = (it != g_kmt_ctx_inproc_prio.end()) ? it->second : 0;
    }
    if (!tt_poke_copy(p, &a, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTSetContextInProcessSchedulingPriority(void *p)
{
    struct ARG_ { uint32_t hContext; int Priority; };
    if (!p || !tt_mem_readable(p, sizeof(ARG_))) return KMT_STATUS_INVALID_PARAMETER;
    ARG_ a{}; if (!tt_peek_copy(&a, p, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_set_ctx_prio_ms(g_kmt_ctx_inproc_prio, a.hContext, a.Priority);
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTGetMemoryBudgetTarget(void *p)
{
    struct ARG_ { HANDLE hProcess; uint32_t Target; };
    if (!p || !tt_mem_writable(p, sizeof(ARG_))) return KMT_STATUS_INVALID_PARAMETER;
    ARG_ a{}; if (!tt_peek_copy(&a, p, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    a.Target = __atomic_load_n(&g_kmt_mem_budget_target, __ATOMIC_ACQUIRE);
    if (!tt_poke_copy(p, &a, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTSetMemoryBudgetTarget(void *p)
{
    struct ARG_ { HANDLE hProcess; uint32_t Target; };
    if (!p || !tt_mem_readable(p, sizeof(ARG_))) return KMT_STATUS_INVALID_PARAMETER;
    ARG_ a{}; if (!tt_peek_copy(&a, p, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    __atomic_store_n(&g_kmt_mem_budget_target, a.Target, __ATOMIC_RELEASE);
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTGetYieldPercentage(void *p)
{
    struct ARG_ { HANDLE hProcess; uint32_t Pct; };
    if (!p || !tt_mem_writable(p, sizeof(ARG_))) return KMT_STATUS_INVALID_PARAMETER;
    ARG_ a{}; if (!tt_peek_copy(&a, p, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    a.Pct = __atomic_load_n(&g_kmt_yield_pct, __ATOMIC_ACQUIRE);
    if (!tt_poke_copy(p, &a, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTSetYieldPercentage(void *p)
{
    struct ARG_ { HANDLE hProcess; uint32_t Pct; };
    if (!p || !tt_mem_readable(p, sizeof(ARG_))) return KMT_STATUS_INVALID_PARAMETER;
    ARG_ a{}; if (!tt_peek_copy(&a, p, sizeof a)) return KMT_STATUS_INVALID_PARAMETER;
    if (a.Pct > 100u) return KMT_STATUS_INVALID_PARAMETER;
    __atomic_store_n(&g_kmt_yield_pct, a.Pct, __ATOMIC_RELEASE);
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTGetDeviceState(void *p)
{
    if (!p || !tt_mem_writable(p, 16)) return KMT_STATUS_INVALID_PARAMETER;
    uint32_t dw[4] = {};
    if (!tt_peek_copy(dw, p, sizeof dw)) return KMT_STATUS_INVALID_PARAMETER;
    if (dw[1] == 1u /* EXECUTION */) dw[2] = 1u /* ACTIVE */;
    else if (dw[1] == 2u /* PRESENT */) dw[2] = 0u;
    else if (dw[1] == 3u /* RESET */) dw[2] = 0u;
    else return KMT_STATUS_SUCCESS;
    if (!tt_poke_copy((uint32_t *)p + 2, &dw[2], sizeof dw[2])) return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTQueryClockCalibration(void *p)
{
    struct KMT_CLOCK_CAL_ {
        uint32_t hAdapter;
        uint32_t NodeOrdinal;
        uint32_t PhysicalAdapterIndex;
        uint32_t _pad;
        alignas(8) uint64_t GpuFrequency;
        alignas(8) uint64_t GpuClockCounter;
        alignas(8) uint64_t CpuClockCounter;
    };
    static_assert(sizeof(KMT_CLOCK_CAL_) == 40 && offsetof(KMT_CLOCK_CAL_, GpuFrequency) == 16);
    if (!p || !tt_mem_writable(p, sizeof(KMT_CLOCK_CAL_))) return KMT_STATUS_INVALID_PARAMETER;
    KMT_CLOCK_CAL_ c{};
    if (!tt_peek_copy(&c, p, sizeof c)) return KMT_STATUS_INVALID_PARAMETER;
    uint64_t t = tt_qpc_fast_100ns();
    c.GpuFrequency = 10000000ull;
    c.GpuClockCounter = t;
    c.CpuClockCounter = t;
    if (!tt_poke_copy(p, &c, sizeof c)) return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTIsFeatureEnabled(void *p)
{
    struct KMT_IS_FEAT_ { uint32_t hAdapter; uint32_t FeatureId; uint32_t Result; };
    static_assert(sizeof(KMT_IS_FEAT_) == 12);
    if (!p || !tt_mem_writable(p, sizeof(KMT_IS_FEAT_))) return KMT_STATUS_INVALID_PARAMETER;
    uint32_t zero = 0;
    if (!tt_poke_copy((BYTE *)p + offsetof(KMT_IS_FEAT_, Result), &zero, sizeof zero)) return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTReserveGpuVirtualAddress(void *p)
{
    struct KMT_RESERVE_VA_ {
        uint32_t hPagingQueue;
        uint32_t _pad0;
        alignas(8) uint64_t BaseAddress;
        alignas(8) uint64_t MinimumAddress;
        alignas(8) uint64_t MaximumAddress;
        alignas(8) uint64_t Size;
        uint32_t ReservationType;
        uint32_t _pad1;
        alignas(8) uint64_t DriverProtection;
        alignas(8) uint64_t VirtualAddress;
        alignas(8) uint64_t PagingFenceValue;
    };
    static_assert(sizeof(KMT_RESERVE_VA_) == 72 && offsetof(KMT_RESERVE_VA_, VirtualAddress) == 56);
    if (!p || !tt_mem_writable(p, sizeof(KMT_RESERVE_VA_))) return KMT_STATUS_INVALID_PARAMETER;
    uint64_t va = __atomic_fetch_add(&g_kmt_next_gpu_va, 0x10000000ull, __ATOMIC_RELAXED);
    uint64_t fence = 0;
    if (!tt_poke_copy((BYTE *)p + offsetof(KMT_RESERVE_VA_, VirtualAddress), &va, sizeof va) ||
        !tt_poke_copy((BYTE *)p + offsetof(KMT_RESERVE_VA_, PagingFenceValue), &fence, sizeof fence))
        return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTFreeGpuVirtualAddress(void *p) { return kmt_probe_ok(p, 16); }
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTMapGpuVirtualAddress(void *p) { return kmt_probe_ok(p, 16); }
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTUpdateGpuVirtualAddress(void *p) { return kmt_probe_ok(p, 16); }

/* Context / HwContext / HwQueue / PagingQueue / Fence / Doorbell / Overlay */
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCreateContext(void *p)
{
    struct KMT_CREATE_CTX_ {
        uint32_t hDevice;
        uint32_t NodeOrdinal;
        uint32_t EngineAffinity;
        uint32_t Flags;
        void    *pPrivateDriverData;
        uint32_t PrivateDriverDataSize;
        uint32_t ClientHint;
        uint32_t hContext;
    };
    static_assert(offsetof(KMT_CREATE_CTX_, hContext) == (TT_64 ? 32 : 28));
    if (!p || !tt_mem_writable(p, sizeof(KMT_CREATE_CTX_))) return KMT_STATUS_INVALID_PARAMETER;
    uint32_t hDev = 0;
    if (!tt_peek_copy(&hDev, p, sizeof hDev)) return KMT_STATUS_ACCESS_VIOLATION;
    return kmt_aux_alloc_and_poke(1u, hDev, (BYTE *)p + offsetof(KMT_CREATE_CTX_, hContext));
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCreateContextVirtual(void *p) { return tt_D3DKMTCreateContext(p); }
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTDestroyContext(void *p)
{
    if (!p || !tt_mem_readable(p, 4)) return KMT_STATUS_INVALID_PARAMETER;
    uint32_t h = 0; if (!tt_peek_copy(&h, p, 4)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_aux_free(h) ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCreateHwContext(void *p)
{
    struct KMT_CREATE_HWCTX_ {
        uint32_t hDevice;
        uint32_t NodeOrdinal;
        uint32_t EngineAffinity;
        uint32_t Flags;
        uint32_t PrivateDriverDataSize;
        void    *pPrivateDriverData;
        uint32_t hHwContext;
    };
    static_assert(offsetof(KMT_CREATE_HWCTX_, hHwContext) == (TT_64 ? 32 : 24));
    if (!p || !tt_mem_writable(p, sizeof(KMT_CREATE_HWCTX_))) return KMT_STATUS_INVALID_PARAMETER;
    uint32_t hDev = 0;
    if (!tt_peek_copy(&hDev, p, sizeof hDev)) return KMT_STATUS_ACCESS_VIOLATION;
    return kmt_aux_alloc_and_poke(2u, hDev, (BYTE *)p + offsetof(KMT_CREATE_HWCTX_, hHwContext));
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTDestroyHwContext(void *p) { return tt_D3DKMTDestroyContext(p); }
static WINAPI NTSTATUS tt_D3DKMTCreateHwQueue(void *p)
{
    struct KMT_CREATE_HWQ_ {
        uint32_t hHwContext;
        uint32_t Flags;
        uint32_t PrivateDriverDataSize;
        void    *pPrivateDriverData;
        uint32_t hHwQueue;
    };
    static_assert(offsetof(KMT_CREATE_HWQ_, hHwQueue) == (TT_64 ? 24 : 16));
    if (!p || !tt_mem_writable(p, sizeof(KMT_CREATE_HWQ_))) return KMT_STATUS_INVALID_PARAMETER;
    uint32_t hHwCtx = 0;
    if (!tt_peek_copy(&hHwCtx, p, sizeof hHwCtx)) return KMT_STATUS_INVALID_PARAMETER;
    uint32_t h = 0;
    {
        tt::SysvScopedLock l(g_kmt_ext_lock);
        if (!tt::try_hash_insert_probe(g_kmt_aux_handles)) return KMT_STATUS_NO_MEMORY;
        auto it = g_kmt_aux_handles.find(hHwCtx);
        uint32_t hDev = (it != g_kmt_aux_handles.end()) ? it->second.device : 0u;
        h = ++g_kmt_ext_next_h;
        if (!h) h = ++g_kmt_ext_next_h;
        g_kmt_aux_handles[h] = { 3u, hDev, 0u };
    }
    if (!tt_poke_copy((BYTE *)p + offsetof(KMT_CREATE_HWQ_, hHwQueue), &h, sizeof h)) {
        kmt_aux_free_sysv(h);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTDestroyHwQueue(void *p) { return tt_D3DKMTDestroyContext(p); }
struct KMT_CREATE_PQ_ {
    uint32_t hDevice;
    uint32_t Priority;
    uint32_t hPagingQueue;
    uint32_t hSyncObject;
    void    *FenceValueCPUVirtualAddress;
    uint32_t PhysicalAdapterIndex;
};
static_assert(offsetof(KMT_CREATE_PQ_, hPagingQueue) == 8);
static_assert(offsetof(KMT_CREATE_PQ_, hSyncObject) == 12);
static_assert(offsetof(KMT_CREATE_PQ_, FenceValueCPUVirtualAddress) == 16);
static_assert(offsetof(KMT_CREATE_PQ_, PhysicalAdapterIndex) == (TT_64 ? 24 : 20));
static_assert(sizeof(KMT_CREATE_PQ_) == (TT_64 ? 32 : 24));
static WINAPI __attribute__((noinline)) NTSTATUS kmt_create_paging_queue_ms(void *p, KMT_CREATE_PQ_ *dp)
{
    KMT_CREATE_PQ_ d = *dp;
    KMT_CREATESYNCHRONIZATIONOBJECT2 sd = {};
    sd.hDevice = d.hDevice;
    sd.Info.Type = KMT_SYNC_MONITORED_FENCE;
    NTSTATUS st = kmt_create_sync_sysv(sd);
    if (st != KMT_STATUS_SUCCESS) return st;
    uint32_t h = kmt_aux_alloc_sysv(4u, d.hDevice, sd.hSyncObject);
    if (!h) { kmt_destroy_sync_handle_sysv(sd.hSyncObject); return KMT_STATUS_NO_MEMORY; }
    {
        kmt_state *kst = kmt();
        if (!kst) { kmt_aux_free_sysv(h); kmt_destroy_sync_handle_sysv(sd.hSyncObject); return KMT_STATUS_NO_MEMORY; }
        tt::SysvScopedRdLock l(kst->lock);
        if (!find_device_locked(kst, d.hDevice)) {
            l.unlock();
            kmt_aux_free_sysv(h);
            kmt_destroy_sync_handle_sysv(sd.hSyncObject);
            return KMT_STATUS_INVALID_PARAMETER;
        }
    }
    d.hPagingQueue = h;
    d.hSyncObject = sd.hSyncObject;
    d.FenceValueCPUVirtualAddress = sd.Info.MonitoredFence.FenceValueCPUVirtualAddress;
    if (!tt_poke_copy(p, &d, sizeof d)) {
        kmt_aux_free_sysv(h);
        kmt_destroy_sync_handle_sysv(sd.hSyncObject);
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCreatePagingQueue(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_CREATE_PQ_), &pst)) return pst;
    KMT_CREATE_PQ_ d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_create_paging_queue_ms(p, &d);
}
static WINAPI __attribute__((noinline)) NTSTATUS kmt_destroy_paging_queue_ms(uint32_t h)
{
    uint32_t hSync = 0;
    {
        tt::SysvScopedLock l(g_kmt_ext_lock);
        auto it = g_kmt_aux_handles.find(h);
        if (it == g_kmt_aux_handles.end() || it->second.kind != 4u)
            return KMT_STATUS_INVALID_PARAMETER;
        hSync = it->second.sync;
        g_kmt_aux_handles.erase(it);
    }
    if (hSync) kmt_destroy_sync_handle_sysv(hSync);
    return KMT_STATUS_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTDestroyPagingQueue(void *p)
{
    uint32_t h = 0;
    if (!p || !tt_peek_copy(&h, p, sizeof h)) return KMT_STATUS_INVALID_PARAMETER;
    return kmt_destroy_paging_queue_ms(h);
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCreateOverlay(void *p) { return kmt_probe_unsup(p, 16); }
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTDestroyOverlay(void *p) { return kmt_probe_unsup(p, 8); }
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTCreateDoorbell(void *p) { return kmt_probe_unsup(p, 16); }
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTDestroyDoorbell(void *p) { return kmt_probe_unsup(p, 8); }
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTConnectDoorbell(void *p) { return kmt_probe_unsup(p, 4); }

/* Remaining probe-safe D3DKMT operational / display / sync / swapchain / netdisp / vail APIs */
#define KMT_OK_1(name)    static WINAPI TT_NOSP NTSTATUS tt_##name(void *p) { return kmt_probe_ok_4(p); }
#define KMT_UNSUP_1(name) static WINAPI TT_NOSP NTSTATUS tt_##name(void *p) { return kmt_probe_unsup_4(p); }

KMT_OK_1(D3DKMTAdjustFullscreenGamma)
KMT_OK_1(D3DKMTCacheHybridQueryValue)
KMT_OK_1(D3DKMTCancelPresents)
KMT_OK_1(D3DKMTChangeVideoMemoryReservation)
KMT_OK_1(D3DKMTCheckMonitorPowerState)
KMT_OK_1(D3DKMTCheckMultiPlaneOverlaySupport)
KMT_OK_1(D3DKMTCheckMultiPlaneOverlaySupport2)
KMT_OK_1(D3DKMTCheckMultiPlaneOverlaySupport3)
KMT_OK_1(D3DKMTCheckSharedResourceAccess)
KMT_OK_1(D3DKMTCheckSinglePlaneForMultiPlaneOverlaySupport)
KMT_OK_1(D3DKMTConfigureSharedResource)
KMT_OK_1(D3DKMTEvict)
KMT_OK_1(D3DKMTFlipOverlay)
KMT_OK_1(D3DKMTFlushHeapTransitions)
KMT_OK_1(D3DKMTGetAllocationPriority)
KMT_OK_1(D3DKMTGetCachedHybridQueryValue)
KMT_OK_1(D3DKMTGetMultiPlaneOverlayCaps)
KMT_OK_1(D3DKMTGetOverlayState)
KMT_OK_1(D3DKMTGetPostCompositionCaps)
KMT_OK_1(D3DKMTGetPresentHistory)
KMT_OK_1(D3DKMTGetProcessDeviceRemovalSupport)
KMT_OK_1(D3DKMTGetProperties)
KMT_OK_1(D3DKMTGetResourcePresentPrivateDriverData)
KMT_OK_1(D3DKMTGetRuntimeData)
KMT_OK_1(D3DKMTGetSharedPrimaryHandle)
static WINAPI NTSTATUS tt_D3DKMTGetSharedResourceAdapterLuid(void *p)
{
    struct KMT_GETSHAREDRESOURCEADAPTERLUID {
        UINT     hGlobalShare;
        HANDLE   hNtHandle;
        KMT_LUID AdapterLuid;
    };
    static_assert(offsetof(KMT_GETSHAREDRESOURCEADAPTERLUID, hNtHandle) == (TT_64 ? 8 : 4));
    static_assert(offsetof(KMT_GETSHAREDRESOURCEADAPTERLUID, AdapterLuid) == (TT_64 ? 16 : 8));
    static_assert(sizeof(KMT_GETSHAREDRESOURCEADAPTERLUID) == (TT_64 ? 24 : 16));
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_GETSHAREDRESOURCEADAPTERLUID), &pst)) return pst;
    KMT_GETSHAREDRESOURCEADAPTERLUID d{};
    if (!tt_probe_peek_copy(&d, p, sizeof d)) return KMT_STATUS_ACCESS_VIOLATION;
    bool has_global = d.hGlobalShare != 0;
    bool has_nt = d.hNtHandle != nullptr;
    if (has_global == has_nt) return KMT_STATUS_INVALID_PARAMETER;

    std::shared_ptr<kmt_resource_obj> res;
    if (has_global) {
        if (!is_kmt_global(d.hGlobalShare)) return KMT_STATUS_INVALID_PARAMETER;
        kmt_state *st = kmt();
        if (!st) return KMT_STATUS_NO_MEMORY;
        res = kmt_lookup_global_resource(st, d.hGlobalShare);
        if (!res) {
            if (tt_object *ro = kmt_fetch_remote_global(d.hGlobalShare, 1u)) {
                if (ro->type == TT_OBJ_CUSTOM && ro->u.custom.kind == KMT_NT_KIND && ro->u.custom.data) {
                    res = ((kmt_nt_bundle *)ro->u.custom.data)->resource;
                    if (res) res->nt_shared = false;
                }
                tt_object_release(ro);
            }
        }
        if (!res) return KMT_STATUS_INVALID_HANDLE;
    } else {
        tt::Ref ref;
        kmt_nt_bundle *bundle = nullptr;
        if (NTSTATUS err = kmt_resolve_nt_bundle(d.hNtHandle, ref, &bundle)) return err;
        if (!bundle->resource) return KMT_STATUS_OBJECT_TYPE_MISMATCH;
        res = bundle->resource;
    }
    KMT_LUID luid = res->adapter_luid;
    if (!luid.LowPart && !luid.HighPart) luid = kmt_default_adapter_luid();
    d.AdapterLuid = luid;
    return tt_probe_poke_copy(p, &d, sizeof d) ? KMT_STATUS_SUCCESS : KMT_STATUS_ACCESS_VIOLATION;
}
KMT_OK_1(D3DKMTInvalidateActiveVidPn)
KMT_OK_1(D3DKMTInvalidateCache)
KMT_OK_1(D3DKMTLock)
KMT_OK_1(D3DKMTLock2)
KMT_OK_1(D3DKMTMakeResident)
KMT_OK_1(D3DKMTMarkDeviceAsError)
KMT_OK_1(D3DKMTNotifyWorkSubmission)
KMT_OK_1(D3DKMTOfferAllocations)
KMT_OK_1(D3DKMTPinDirectFlipResources)
KMT_OK_1(D3DKMTPinResources)
KMT_OK_1(D3DKMTPollDisplayChildren)
KMT_OK_1(D3DKMTPresent)
KMT_OK_1(D3DKMTPresentMultiPlaneOverlay)
KMT_OK_1(D3DKMTPresentMultiPlaneOverlay2)
KMT_OK_1(D3DKMTPresentMultiPlaneOverlay3)
KMT_OK_1(D3DKMTPresentRedirected)
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTQueryAllocationResidency(void *p)
{
    struct KMT_QUERYALLOCATIONRESIDENCY {
        UINT hDevice;
        UINT hResource;
        const UINT *phAllocationList;
        UINT AllocationCount;
        UINT *pResidencyStatus;
    };
    static_assert(sizeof(KMT_QUERYALLOCATIONRESIDENCY) == (TT_64 ? 32 : 20), "D3DKMT_QUERYALLOCATIONRESIDENCY ABI");
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    KMT_QUERYALLOCATIONRESIDENCY d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    if (!d.pResidencyStatus) return KMT_STATUS_INVALID_PARAMETER;
    bool by_res = d.hResource != 0;
    bool by_list = d.phAllocationList != nullptr && d.AllocationCount > 0;
    if (by_res == by_list) return KMT_STATUS_INVALID_PARAMETER;
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    {
        tt::ScopedRdLock l(st->lock);
        if (!find_device_locked(st, d.hDevice)) return KMT_STATUS_INVALID_PARAMETER;
    }
    UINT count = by_res ? 1u : d.AllocationCount;
    size_t sbytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(UINT), &sbytes)) return KMT_STATUS_INVALID_PARAMETER;
    if (by_list && !kmt_probe_read(d.phAllocationList, sbytes, &pst)) return pst;
    if (!kmt_probe_write(d.pResidencyStatus, sbytes, &pst)) return pst;
    for (UINT i = 0; i < count; i++) {
        UINT v = 1u; /* D3DKMT_ALLOCATIONRESIDENCYSTATUS_RESIDENTINGPUMEMORY */
        if (!tt_poke(d.pResidencyStatus + i, v)) return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}
KMT_OK_1(D3DKMTQueryFSEBlock)
KMT_OK_1(D3DKMTQueryProcessOfferInfo)
KMT_OK_1(D3DKMTQueryVidPnExclusiveOwnership)
KMT_OK_1(D3DKMTReclaimAllocations)
KMT_OK_1(D3DKMTReclaimAllocations2)
KMT_OK_1(D3DKMTRegisterTrimNotification)
KMT_OK_1(D3DKMTRender)
KMT_OK_1(D3DKMTSetAllocationPriority)
KMT_OK_1(D3DKMTSetDisplayMode)
KMT_OK_1(D3DKMTSetDisplayPrivateDriverFormat)
KMT_OK_1(D3DKMTSetFSEBlock)
KMT_OK_1(D3DKMTSetGammaRamp)
KMT_OK_1(D3DKMTSetHwProtectionTeardownRecovery)
KMT_OK_1(D3DKMTSetMonitorColorSpaceTransform)
KMT_OK_1(D3DKMTSetProcessDeviceRemovalSupport)
KMT_OK_1(D3DKMTSetProperties)
KMT_OK_1(D3DKMTSetStablePowerState)
KMT_OK_1(D3DKMTSetSyncRefreshCountWaitTarget)
KMT_OK_1(D3DKMTSetVidPnSourceHwProtection)
KMT_OK_1(D3DKMTSharedPrimaryLockNotification)
KMT_OK_1(D3DKMTSharedPrimaryUnLockNotification)
static WINAPI __attribute__((noinline, cold)) void kmt_signal_wake_ctx_slow(kmt_state *st, UINT count, const UINT *handles)
{
    std::shared_ptr<kmt_sync_obj> objs[32];
    UINT n = 0;
    {
        tt::SysvScopedRdLock l(st->lock);
        for (UINT i = 0; i < count; i++) {
            auto it = st->syncs.find(handles[i]);
            if (it != st->syncs.end() && it->second.obj) objs[n++] = it->second.obj;
        }
    }
    kmt_async_waiter *done_head = nullptr;
    bool need_sync_lock = (__atomic_load_n(&st->wait_entering, __ATOMIC_SEQ_CST) != 0);
    for (UINT i = 0; !need_sync_lock && i < n; i++) {
        if (__atomic_load_n(&objs[i]->async_waiters, __ATOMIC_SEQ_CST) != 0 ||
            __atomic_load_n(&objs[i]->multi_waiters, __ATOMIC_SEQ_CST) != 0)
            need_sync_lock = true;
    }
    if (need_sync_lock) {
        tt::SysvScopedLock l(st->sync_lock);
        for (UINT i = 0; i < n; i++) {
            if (!objs[i]->async_waiter_list.empty())
                kmt_eval_async_list_locked(st, objs[i]->async_waiter_list, &done_head);
            kmt_wake_multi_locked(objs[i].get());
        }
    }
    for (UINT i = 0; i < n; i++) {
        kmt_sync_wake_single(objs[i].get());
        if (objs[i]->shm) kmt_fence_shm_bump(objs[i]->shm->p);
    }
    kmt_finish_async_waiters(done_head);
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS kmt_signal_sync_ctx_impl(UINT count, const UINT *handles, UINT flags, bool is_v2, UINT64 fence_val, HANDLE cpu_ev)
{
    const bool enqueue_ev = is_v2 && ((flags & 2u /* EnqueueCpuEvent */) != 0);
    if (count > 32u || (!count && !enqueue_ev)) return KMT_STATUS_INVALID_PARAMETER;
    tt::Ref ev_ref;
    if (enqueue_ev) {
        if (!cpu_ev || cpu_ev == (HANDLE)(uintptr_t)-1 || cpu_ev == (HANDLE)(uintptr_t)-2)
            return KMT_STATUS_INVALID_HANDLE;
        ev_ref = tt::handle(cpu_ev, TT_OBJ_EVENT);
        if (!ev_ref) return KMT_STATUS_INVALID_HANDLE;
    }
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    std::shared_ptr<kmt_sync_obj> objs[32];
    if (count) {
        tt::SysvScopedRdLock l(st->lock);
        for (UINT i = 0; i < count; i++) {
            auto it = st->syncs.find(handles[i]);
            if (it == st->syncs.end() || !it->second.obj) return KMT_STATUS_INVALID_PARAMETER;
            if (it->second.flags & KMT_SYNC_FLAG_NO_SIGNAL) return KMT_STATUS_INVALID_PARAMETER;
            objs[i] = it->second.obj;
        }
    }
    kmt_async_waiter *done_head = nullptr;
    if (count) {
        for (UINT i = 0; i < count; i++) {
            UINT64 *fv = objs[i]->fence();
            UINT ty = objs[i]->type;
            if (is_v2 && !enqueue_ev && (ty == KMT_SYNC_FENCE || ty == KMT_SYNC_MONITORED_FENCE || ty == KMT_SYNC_PERIODIC_MONITORED_FENCE)) {
                UINT64 cur = __atomic_load_n(fv, __ATOMIC_ACQUIRE);
                while (fence_val > cur && !__atomic_compare_exchange_n(fv, &cur, fence_val, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {}
                if (fence_val <= cur) __atomic_thread_fence(__ATOMIC_SEQ_CST);
            } else {
                __atomic_add_fetch(fv, 1ULL, __ATOMIC_SEQ_CST);
            }
        }
        bool need_sync_lock = (__atomic_load_n(&st->wait_entering, __ATOMIC_SEQ_CST) != 0);
        for (UINT i = 0; !need_sync_lock && i < count; i++) {
            if (__atomic_load_n(&objs[i]->async_waiters, __ATOMIC_SEQ_CST) != 0 ||
                __atomic_load_n(&objs[i]->multi_waiters, __ATOMIC_SEQ_CST) != 0)
                need_sync_lock = true;
        }
        if (need_sync_lock) {
            tt::SysvScopedLock l(st->sync_lock);
            for (UINT i = 0; i < count; i++) {
                if (!objs[i]->async_waiter_list.empty())
                    kmt_eval_async_list_locked(st, objs[i]->async_waiter_list, &done_head);
                kmt_wake_multi_locked(objs[i].get());
            }
        }
    }
    for (UINT i = 0; i < count; i++) {
        kmt_sync_wake_single(objs[i].get());
        if (objs[i]->shm) kmt_fence_shm_bump(objs[i]->shm->p);
    }
    if (ev_ref) tt_event_set(ev_ref.get());
    kmt_finish_async_waiters(done_head);
    return KMT_STATUS_SUCCESS;
}
static inline __attribute__((always_inline)) NTSTATUS kmt_signal_sync_ctx_fast(UINT count, const UINT *handles, UINT flags, bool is_v2, UINT64 fence_val, HANDLE cpu_ev)
{
    const bool enqueue_ev = is_v2 && ((flags & 2u /* EnqueueCpuEvent */) != 0);
    if (__builtin_expect(count > 32u || (!count && !enqueue_ev), 0)) return KMT_STATUS_INVALID_PARAMETER;
    if (__builtin_expect(!enqueue_ev && count > 0u, 1)) {
        kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
        if (__builtin_expect(st != nullptr, 1)) {
            bool need_wake = false;
            bool fallback = false;
            {
                KmtFastRdGuard l(st->fast_lock);
                if (__builtin_expect(!st->fast_sync_overflow, 1)) {
                    const kmt_fast_sync *fss[32];
                    for (UINT i = 0; i < count; i++) {
                        const kmt_fast_sync *fs = kmt_fast_find_sync(st, handles[i]);
                        if (__builtin_expect(!fs || (fs->flags & KMT_SYNC_FLAG_NO_SIGNAL), 0))
                            return KMT_STATUS_INVALID_PARAMETER;
                        if (__builtin_expect(fs->is_shm, 0)) { fallback = true; break; }
                        fss[i] = fs;
                    }
                    if (__builtin_expect(!fallback, 1)) {
                        for (UINT i = 0; i < count; i++) {
                            UINT64 *fv = fss[i]->fence;
                            UINT ty = fss[i]->type;
                            if (is_v2 && (ty == KMT_SYNC_FENCE || ty == KMT_SYNC_MONITORED_FENCE || ty == KMT_SYNC_PERIODIC_MONITORED_FENCE)) {
                                UINT64 cur = __atomic_load_n(fv, __ATOMIC_ACQUIRE);
                                while (fence_val > cur && !__atomic_compare_exchange_n(fv, &cur, fence_val, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {}
                                if (fence_val <= cur) __atomic_thread_fence(__ATOMIC_SEQ_CST);
                            } else {
                                __atomic_add_fetch(fv, 1ULL, __ATOMIC_SEQ_CST);
                            }
                        }
                        uint32_t w = __atomic_load_n(&st->wait_entering, __ATOMIC_SEQ_CST);
                        for (UINT i = 0; i < count; i++) {
                            w |= __atomic_load_n(fss[i]->async_waiters, __ATOMIC_SEQ_CST);
                            w |= __atomic_load_n(fss[i]->multi_waiters, __ATOMIC_SEQ_CST);
                            w |= (__atomic_load_n(fss[i]->wake_seq, __ATOMIC_SEQ_CST) & 1u);
                        }
                        if (__builtin_expect(w == 0, 1)) return KMT_STATUS_SUCCESS;
                        need_wake = true;
                    }
                } else {
                    fallback = true;
                }
            }
            if (need_wake) { kmt_signal_wake_ctx_slow(st, count, handles); return KMT_STATUS_SUCCESS; }
            if (!fallback) return KMT_STATUS_SUCCESS;
        }
    }
    return kmt_signal_sync_ctx_impl(count, handles, flags, is_v2, fence_val, cpu_ev);
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTSignalSynchronizationObject(void *p)
{
    struct KMT_SIGNALSYNC1 { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; UINT Flags; };
    static_assert(sizeof(KMT_SIGNALSYNC1) == 140 && offsetof(KMT_SIGNALSYNC1, ObjectCount) == 4 &&
                  offsetof(KMT_SIGNALSYNC1, ObjectHandleArray) == 8 && offsetof(KMT_SIGNALSYNC1, Flags) == 136,
                  "D3DKMT_SIGNALSYNCHRONIZATIONOBJECT ABI");
    if (__builtin_expect(!p, 0)) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (__builtin_expect(!kmt_probe_read(p, sizeof(KMT_SIGNALSYNC1), &pst), 0)) return pst;
    const uint8_t *bp = (const uint8_t *)p;
    uint32_t count = 0, flags = 0;
    if (__builtin_expect(!tt_peek_u32(bp + 4, &count) || !tt_peek_u32(bp + 136, &flags), 0)) return KMT_STATUS_ACCESS_VIOLATION;
    if (__builtin_expect(!count || count > 32u, 0)) return KMT_STATUS_INVALID_PARAMETER;
    UINT handles[32];
    for (UINT i = 0; i < count; i++) {
        uint32_t h = 0;
        if (__builtin_expect(!tt_peek_u32(bp + 8 + i * 4u, &h), 0)) return KMT_STATUS_ACCESS_VIOLATION;
        handles[i] = h;
    }
    return kmt_signal_sync_ctx_fast(count, handles, flags, false, 0, nullptr);
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTSignalSynchronizationObject2(void *p)
{
    struct KMT_SIGNALSYNC2 {
        UINT hContext;
        UINT ObjectCount;
        UINT ObjectHandleArray[32];
        UINT Flags;
        UINT BroadcastContextCount;
        UINT BroadcastContext[64];
        union { alignas(8) UINT64 FenceValue; HANDLE CpuEventHandle; UINT64 Reserved[8]; };
    };
    static_assert(sizeof(KMT_SIGNALSYNC2) == 464 && offsetof(KMT_SIGNALSYNC2, ObjectCount) == 4 &&
                  offsetof(KMT_SIGNALSYNC2, ObjectHandleArray) == 8 && offsetof(KMT_SIGNALSYNC2, Flags) == 136 &&
                  offsetof(KMT_SIGNALSYNC2, FenceValue) == 400, "D3DKMT_SIGNALSYNCHRONIZATIONOBJECT2 ABI");
    if (__builtin_expect(!p, 0)) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (__builtin_expect(!kmt_probe_read(p, sizeof(KMT_SIGNALSYNC2), &pst), 0)) return pst;
    const uint8_t *bp = (const uint8_t *)p;
    uint32_t count = 0, flags = 0;
    int64_t fval = 0;
    if (__builtin_expect(!tt_peek_u32(bp + 4, &count) || !tt_peek_u32(bp + 136, &flags) || !tt_peek_i64(bp + 400, &fval), 0))
        return KMT_STATUS_ACCESS_VIOLATION;
    if (__builtin_expect(count > 32u || (!count && !(flags & 2u)), 0)) return KMT_STATUS_INVALID_PARAMETER;
    UINT handles[32];
    for (UINT i = 0; i < count; i++) {
        uint32_t h = 0;
        if (__builtin_expect(!tt_peek_u32(bp + 8 + i * 4u, &h), 0)) return KMT_STATUS_ACCESS_VIOLATION;
        handles[i] = h;
    }
    return kmt_signal_sync_ctx_fast(count, handles, flags, true, (UINT64)fval, (HANDLE)(uintptr_t)(UINT64)fval);
}
KMT_OK_1(D3DKMTSignalSynchronizationObjectFromGpu)
KMT_OK_1(D3DKMTSignalSynchronizationObjectFromGpu2)
KMT_OK_1(D3DKMTSubmitCommand)
KMT_OK_1(D3DKMTSubmitCommandToHwQueue)
KMT_OK_1(D3DKMTSubmitPresentBltToHwQueue)
KMT_OK_1(D3DKMTSubmitPresentToHwQueue)
KMT_OK_1(D3DKMTSubmitSignalSyncObjectsToHwQueue)
KMT_OK_1(D3DKMTSubmitWaitForSyncObjectsToHwQueue)
KMT_OK_1(D3DKMTTrimProcessCommitment)
KMT_OK_1(D3DKMTUnlock)
KMT_OK_1(D3DKMTUnlock2)
KMT_OK_1(D3DKMTUnpinDirectFlipResources)
KMT_OK_1(D3DKMTUnpinResources)
KMT_OK_1(D3DKMTUnregisterTrimNotification)
KMT_OK_1(D3DKMTUpdateAllocationProperty)
KMT_OK_1(D3DKMTUpdateOverlay)
KMT_OK_1(D3DKMTWaitForIdle)
static WINAPI __attribute__((noinline, cold)) NTSTATUS kmt_wait_sync_ctx_impl(UINT count, const UINT *handles, bool is_v2, UINT64 fence_val)
{
    if (!count || count > 32u) return KMT_STATUS_INVALID_PARAMETER;
    kmt_state *st = kmt();
    if (!st) return KMT_STATUS_NO_MEMORY;
    struct SpBuf {
        alignas(std::shared_ptr<kmt_sync_obj>) unsigned char obj_raw[32 * sizeof(std::shared_ptr<kmt_sync_obj>)];
        alignas(std::shared_ptr<bool>) unsigned char alive_raw[32 * sizeof(std::shared_ptr<bool>)];
        UINT n = 0;
        std::shared_ptr<kmt_sync_obj> *objs() { return reinterpret_cast<std::shared_ptr<kmt_sync_obj> *>(obj_raw); }
        std::shared_ptr<bool> *alives() { return reinterpret_cast<std::shared_ptr<bool> *>(alive_raw); }
        void emplace(const std::shared_ptr<kmt_sync_obj> &o, const std::shared_ptr<bool> &a) {
            new (objs() + n) std::shared_ptr<kmt_sync_obj>(o);
            new (alives() + n) std::shared_ptr<bool>(a);
            n++;
        }
        ~SpBuf() {
            auto *os = objs();
            auto *as = alives();
            for (UINT i = 0; i < n; i++) {
                os[i].~shared_ptr();
                as[i].~shared_ptr();
            }
        }
    } buf;
    {
        tt::SysvScopedRdLock l(st->lock);
        bool need_wait = false;
        const kmt_sync_local *found[32];
        for (UINT i = 0; i < count; i++) {
            auto it = st->syncs.find(handles[i]);
            if (it == st->syncs.end() || !it->second.obj) return KMT_STATUS_INVALID_PARAMETER;
            if (it->second.flags & KMT_SYNC_FLAG_NO_WAIT) return KMT_STATUS_INVALID_PARAMETER;
            found[i] = &it->second;
            if (is_v2 && !need_wait) {
                UINT ty = it->second.obj->type;
                if ((ty == KMT_SYNC_FENCE || ty == KMT_SYNC_MONITORED_FENCE || ty == KMT_SYNC_PERIODIC_MONITORED_FENCE) &&
                    __atomic_load_n(it->second.obj->fence(), __ATOMIC_ACQUIRE) < fence_val)
                    need_wait = true;
            }
        }
        if (!is_v2 || !need_wait) return KMT_STATUS_SUCCESS;
        for (UINT i = 0; i < count; i++) buf.emplace(found[i]->obj, found[i]->alive);
    }
    auto *objs = buf.objs();
    auto *alives = buf.alives();
    auto all_ready = [&]() -> bool {
        for (UINT i = 0; i < count; i++) {
            UINT ty = objs[i]->type;
            if (ty == KMT_SYNC_FENCE || ty == KMT_SYNC_MONITORED_FENCE || ty == KMT_SYNC_PERIODIC_MONITORED_FENCE) {
                if (__atomic_load_n(objs[i]->fence(), __ATOMIC_ACQUIRE) < fence_val) return false;
            }
        }
        return true;
    };
    if (all_ready()) return KMT_STATUS_SUCCESS;
    bool has_shm = false;
    kmt_multi_waiter_drain_retired(st);
    tt::UnwindUndo mw_undo(nullptr, kmt_multi_waiter_drop, /*at_end=*/true);
    kmt_multi_waiter *mw = nullptr;
    {
        tt::NoStop ns;
        mw = kmt_multi_waiter_alloc(st, objs, count, &has_shm);
        if (mw) mw_undo.held(mw);
    }
    if (!mw) return KMT_STATUS_NO_MEMORY;
    bool reg_ok = false;
    {
        tt::SysvScopedLock l(st->sync_lock);
        reg_ok = kmt_multi_waiter_register_locked(mw);
        if (reg_ok) {
            if (has_shm) kmt_fence_watch_need_locked(st, objs, count);
        } else {
            mw_undo.end();
            delete mw;
            mw = nullptr;
        }
    }
    if (!reg_ok) return KMT_STATUS_NO_MEMORY;
    NTSTATUS ret = KMT_STATUS_SUCCESS;
    while (!all_ready()) {
        bool dead = false;
        for (UINT i = 0; i < count; i++) {
            if (alives[i] && !__atomic_load_n(alives[i].get(), __ATOMIC_ACQUIRE)) { dead = true; break; }
        }
        if (dead) { ret = KMT_STATUS_INVALID_HANDLE; break; }
        if (has_shm && __atomic_load_n(&st->fence_watch_idle, __ATOMIC_SEQ_CST)) {
            tt::SysvScopedLock l(st->sync_lock);
            kmt_fence_watch_need_locked(st, objs, count);
        }
        uint32_t seq = __atomic_load_n(&mw->seq, __ATOMIC_SEQ_CST);
        if (!(seq & 1u)) {
            if (!__atomic_compare_exchange_n(&mw->seq, &seq, seq | 1u, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) continue;
            seq |= 1u;
        }
        if (all_ready()) break;
        for (UINT i = 0; i < count; i++) {
            if (alives[i] && !__atomic_load_n(alives[i].get(), __ATOMIC_ACQUIRE)) { dead = true; break; }
        }
        if (dead) { ret = KMT_STATUS_INVALID_HANDLE; break; }
        kmt_futex_wait_priv(&mw->seq, seq);
    }
    {
        tt::SysvScopedLock l(st->sync_lock);
        kmt_multi_waiter_unregister_locked(mw);
        mw_undo.end();
        delete mw;
    }
    return ret;
}
static inline __attribute__((always_inline)) NTSTATUS kmt_wait_sync_ctx_fast(UINT count, const UINT *handles, bool is_v2, UINT64 fence_val)
{
    if (__builtin_expect(!count || count > 32u, 0)) return KMT_STATUS_INVALID_PARAMETER;
    kmt_state *st = __atomic_load_n(&g_kmt, __ATOMIC_ACQUIRE);
    if (__builtin_expect(st != nullptr, 1)) {
        KmtFastRdGuard l(st->fast_lock);
        if (__builtin_expect(!st->fast_sync_overflow, 1)) {
            bool need_wait = false;
            for (UINT i = 0; i < count; i++) {
                const kmt_fast_sync *fs = kmt_fast_find_sync(st, handles[i]);
                if (__builtin_expect(!fs || (fs->flags & KMT_SYNC_FLAG_NO_WAIT), 0))
                    return KMT_STATUS_INVALID_PARAMETER;
                if (is_v2 && !need_wait) {
                    UINT ty = fs->type;
                    if ((ty == KMT_SYNC_FENCE || ty == KMT_SYNC_MONITORED_FENCE || ty == KMT_SYNC_PERIODIC_MONITORED_FENCE) &&
                        __atomic_load_n(fs->fence, __ATOMIC_ACQUIRE) < fence_val)
                        need_wait = true;
                }
            }
            if (__builtin_expect(!is_v2 || !need_wait, 1)) return KMT_STATUS_SUCCESS;
        }
    }
    return kmt_wait_sync_ctx_impl(count, handles, is_v2, fence_val);
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTWaitForSynchronizationObject(void *p)
{
    struct KMT_WAITSYNC1 { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; };
    static_assert(sizeof(KMT_WAITSYNC1) == 136 && offsetof(KMT_WAITSYNC1, ObjectCount) == 4 &&
                  offsetof(KMT_WAITSYNC1, ObjectHandleArray) == 8, "D3DKMT_WAITFORSYNCHRONIZATIONOBJECT ABI");
    if (__builtin_expect(!p, 0)) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (__builtin_expect(!kmt_probe_read(p, sizeof(KMT_WAITSYNC1), &pst), 0)) return pst;
    const uint8_t *bp = (const uint8_t *)p;
    uint32_t count = 0;
    if (__builtin_expect(!tt_peek_u32(bp + 4, &count), 0)) return KMT_STATUS_ACCESS_VIOLATION;
    if (__builtin_expect(!count || count > 32u, 0)) return KMT_STATUS_INVALID_PARAMETER;
    UINT handles[32];
    for (UINT i = 0; i < count; i++) {
        uint32_t h = 0;
        if (__builtin_expect(!tt_peek_u32(bp + 8 + i * 4u, &h), 0)) return KMT_STATUS_ACCESS_VIOLATION;
        handles[i] = h;
    }
    return kmt_wait_sync_ctx_fast(count, handles, false, 0);
}
static WINAPI TT_NOSP NTSTATUS tt_D3DKMTWaitForSynchronizationObject2(void *p)
{
    struct KMT_WAITSYNC2 {
        UINT hContext;
        UINT ObjectCount;
        UINT ObjectHandleArray[32];
        union { struct { alignas(8) UINT64 FenceValue; } Fence; UINT64 Reserved[8]; };
    };
    static_assert(sizeof(KMT_WAITSYNC2) == 200 && offsetof(KMT_WAITSYNC2, ObjectCount) == 4 &&
                  offsetof(KMT_WAITSYNC2, ObjectHandleArray) == 8 && offsetof(KMT_WAITSYNC2, Fence.FenceValue) == 136,
                  "D3DKMT_WAITFORSYNCHRONIZATIONOBJECT2 ABI");
    if (__builtin_expect(!p, 0)) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (__builtin_expect(!kmt_probe_read(p, sizeof(KMT_WAITSYNC2), &pst), 0)) return pst;
    const uint8_t *bp = (const uint8_t *)p;
    uint32_t count = 0;
    int64_t fval = 0;
    if (__builtin_expect(!tt_peek_u32(bp + 4, &count) || !tt_peek_i64(bp + 136, &fval), 0))
        return KMT_STATUS_ACCESS_VIOLATION;
    if (__builtin_expect(!count || count > 32u, 0)) return KMT_STATUS_INVALID_PARAMETER;
    UINT handles[32];
    for (UINT i = 0; i < count; i++) {
        uint32_t h = 0;
        if (__builtin_expect(!tt_peek_u32(bp + 8 + i * 4u, &h), 0)) return KMT_STATUS_ACCESS_VIOLATION;
        handles[i] = h;
    }
    return kmt_wait_sync_ctx_fast(count, handles, true, (UINT64)fval);
}
KMT_OK_1(D3DKMTWaitForSynchronizationObjectFromGpu)

KMT_UNSUP_1(D3DKMTAbandonSwapChain)
KMT_UNSUP_1(D3DKMTAcquireSwapChain)
KMT_UNSUP_1(D3DKMTAddSurfaceToSwapChain)
KMT_UNSUP_1(D3DKMTCreateBundleObject)
KMT_UNSUP_1(D3DKMTCreateNativeFence)
KMT_UNSUP_1(D3DKMTCreateOutputDupl)
KMT_UNSUP_1(D3DKMTCreateProtectedSession)
KMT_UNSUP_1(D3DKMTCreateSwapChain)
KMT_UNSUP_1(D3DKMTCreateTrackedWorkload)
KMT_UNSUP_1(D3DKMTDDisplayEnum)
KMT_UNSUP_1(D3DKMTDestroyOutputDupl)
KMT_UNSUP_1(D3DKMTDestroyProtectedSession)
KMT_UNSUP_1(D3DKMTDestroyTrackedWorkload)
KMT_UNSUP_1(D3DKMTDispMgrCreate)
KMT_UNSUP_1(D3DKMTDispMgrOperation)
KMT_UNSUP_1(D3DKMTDispMgrSourceOperation)
KMT_UNSUP_1(D3DKMTDispMgrTargetOperation)
KMT_UNSUP_1(D3DKMTDisplayMuxSwitchExecute)
KMT_UNSUP_1(D3DKMTDisplayMuxSwitchFinish)
KMT_UNSUP_1(D3DKMTDisplayMuxSwitchPrepare)
KMT_UNSUP_1(D3DKMTDisplayPortOperation)
KMT_UNSUP_1(D3DKMTDuplicateHandle)
static WINAPI NTSTATUS tt_D3DKMTEnumProcesses(void *p)
{
    struct KMT_ENUMPROCESSES { KMT_LUID AdapterLuid; void *pBuffer; alignas(8) ULONGLONG BufferCount; };
    static_assert(sizeof(KMT_ENUMPROCESSES) == 24 && offsetof(KMT_ENUMPROCESSES, BufferCount) == 16, "D3DKMT_ENUMPROCESSES ABI");
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_ENUMPROCESSES), &pst)) return pst;
    KMT_ENUMPROCESSES d{};
    if (!tt_probe_peek_copy(&d, p, sizeof d)) return KMT_STATUS_ACCESS_VIOLATION;
    tt_display_adapter ad = {};
    if (kmt_find_adapter_by_luid(d.AdapterLuid.LowPart, d.AdapterLuid.HighPart, &ad) < 0)
        return KMT_STATUS_INVALID_PARAMETER;
    ULONG pid = tt_win_id(tt_self_pid());
    if (!d.pBuffer || d.BufferCount == 0) {
        d.BufferCount = 1;
        return tt_probe_poke_copy(p, &d, sizeof d) ? KMT_STATUS_SUCCESS : KMT_STATUS_ACCESS_VIOLATION;
    }
    if (!kmt_probe_write(d.pBuffer, sizeof(ULONG), &pst)) return pst;
    if (!tt_probe_poke_copy(d.pBuffer, &pid, sizeof pid)) return KMT_STATUS_ACCESS_VIOLATION;
    d.BufferCount = 1;
    return tt_probe_poke_copy(p, &d, sizeof d) ? KMT_STATUS_SUCCESS : KMT_STATUS_ACCESS_VIOLATION;
}
KMT_UNSUP_1(D3DKMTExtractBundleObject)
KMT_UNSUP_1(D3DKMTGetAvailableTrackedWorkloadIndex)
static WINAPI NTSTATUS tt_D3DKMTGetDWMVerticalBlankEvent(void *p)
{
    /* Official WDK D3DKMT_GETVERTICALBLANKEVENT (d3dkmthk.h) */
    struct KMT_GETDWMVBLANKEVENT { UINT hAdapter; UINT hDevice; UINT VidPnSourceId; HANDLE *phEvent; };
    static_assert(sizeof(KMT_GETDWMVBLANKEVENT) == (TT_64 ? 24 : 16) &&
                  offsetof(KMT_GETDWMVBLANKEVENT, phEvent) == (TT_64 ? 16 : 12),
                  "D3DKMT_GETDWMVERTICALBLANKEVENT ABI");
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    KMT_GETDWMVBLANKEVENT d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_INVALID_PARAMETER;
    if (!d.phEvent) return KMT_STATUS_INVALID_PARAMETER;
    if (!kmt_probe_write(d.phEvent, sizeof(HANDLE), &pst)) return pst;
    kmt_adapter_entry ent;
    if (!kmt_find_open_adapter(d.hAdapter, &ent)) return KMT_STATUS_INVALID_PARAMETER;
    if (d.hDevice != 0) {
        kmt_state *st = kmt();
        if (!st) return KMT_STATUS_NO_MEMORY;
        tt::SysvScopedRdLock l(st->lock);
        if (!find_device_locked(st, d.hDevice)) return KMT_STATUS_INVALID_PARAMETER;
    }
    if (ent.ad.num_sources > 0 && d.VidPnSourceId >= ent.ad.num_sources) return KMT_STATUS_INVALID_PARAMETER;
    typedef HANDLE (WINAPI *create_ev_t)(void *, BOOL, BOOL, const WCHAR *);
    static void *create_ev_slot = nullptr;
    auto fn = (create_ev_t)tt_cached_builtin(&create_ev_slot, "kernel32", "CreateEventW");
    if (!fn) return KMT_STATUS_UNSUCCESSFUL;
    HANDLE ev = fn(nullptr, FALSE, TRUE, nullptr);
    if (!ev) return KMT_STATUS_NO_MEMORY;
    tt::Ref ev_obj = tt::handle(ev, TT_OBJ_EVENT);
    if (!tt_poke(d.phEvent, ev)) {
        if (ev_obj) tt_handle_close_if(ev, ev_obj.get());
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}
static WINAPI NTSTATUS tt_D3DKMTGetDisplayModeList(void *p)
{
    struct KMT_GETDISPLAYMODELIST { UINT hAdapter; UINT VidPnSourceId; KMT_DISPLAYMODE *pModeList; UINT ModeCount; };
    static_assert(sizeof(KMT_GETDISPLAYMODELIST) == (TT_64 ? 24 : 16), "D3DKMT_GETDISPLAYMODELIST ABI");
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_GETDISPLAYMODELIST), &pst)) return pst;
    KMT_GETDISPLAYMODELIST d{};
    if (!tt_probe_peek_copy(&d, p, sizeof d)) return KMT_STATUS_ACCESS_VIOLATION;
    kmt_adapter_entry ent;
    if (!kmt_find_open_adapter(d.hAdapter, &ent)) return KMT_STATUS_INVALID_PARAMETER;
    KMT_DISPLAYMODE modes[8];
    size_t nmodes = kmt_build_display_modes(ent.ad, d.VidPnSourceId, modes, 8);
    if (!nmodes) return KMT_STATUS_INVALID_PARAMETER;
    if (!d.pModeList) {
        d.ModeCount = (UINT)nmodes;
        return tt_probe_poke_copy(p, &d, sizeof d) ? KMT_STATUS_SUCCESS : KMT_STATUS_ACCESS_VIOLATION;
    }
    if (d.ModeCount < nmodes) {
        d.ModeCount = (UINT)nmodes;
        return tt_probe_poke_copy(p, &d, sizeof d) ? KMT_STATUS_BUFFER_TOO_SMALL : KMT_STATUS_ACCESS_VIOLATION;
    }
    size_t bytes = nmodes * sizeof(KMT_DISPLAYMODE);
    if (!kmt_probe_write(d.pModeList, bytes, &pst)) return pst;
    if (!tt_probe_poke_copy(d.pModeList, modes, bytes)) return KMT_STATUS_ACCESS_VIOLATION;
    d.ModeCount = (UINT)nmodes;
    return tt_probe_poke_copy(p, &d, sizeof d) ? KMT_STATUS_SUCCESS : KMT_STATUS_ACCESS_VIOLATION;
}
static WINAPI NTSTATUS tt_D3DKMTGetMultisampleMethodList(void *p)
{
    struct KMT_MULTISAMPLEMETHOD { UINT NumSamples; UINT NumQualityLevels; UINT Reserved; };
    struct KMT_GETMULTISAMPLEMETHODLIST {
        UINT hAdapter; UINT VidPnSourceId; UINT Width; UINT Height; UINT Format;
        KMT_MULTISAMPLEMETHOD *pMethodList; UINT MethodCount;
    };
    static_assert(sizeof(KMT_MULTISAMPLEMETHOD) == 12 && sizeof(KMT_GETMULTISAMPLEMETHODLIST) == (TT_64 ? 40 : 28),
                  "D3DKMT_GETMULTISAMPLEMETHODLIST ABI");
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_GETMULTISAMPLEMETHODLIST), &pst)) return pst;
    KMT_GETMULTISAMPLEMETHODLIST d{};
    if (!tt_probe_peek_copy(&d, p, sizeof d)) return KMT_STATUS_ACCESS_VIOLATION;
    kmt_adapter_entry ent;
    if (!kmt_find_open_adapter(d.hAdapter, &ent) || !d.Width || !d.Height) return KMT_STATUS_INVALID_PARAMETER;
    static const KMT_MULTISAMPLEMETHOD methods[4] = { { 1, 1, 0 }, { 2, 1, 0 }, { 4, 1, 0 }, { 8, 1, 0 } };
    if (!d.pMethodList) {
        d.MethodCount = 4u;
        return tt_probe_poke_copy(p, &d, sizeof d) ? KMT_STATUS_SUCCESS : KMT_STATUS_ACCESS_VIOLATION;
    }
    if (d.MethodCount < 4u) {
        d.MethodCount = 4u;
        return tt_probe_poke_copy(p, &d, sizeof d) ? KMT_STATUS_BUFFER_TOO_SMALL : KMT_STATUS_ACCESS_VIOLATION;
    }
    if (!kmt_probe_write(d.pMethodList, sizeof methods, &pst)) return pst;
    if (!tt_probe_poke_copy(d.pMethodList, methods, sizeof methods)) return KMT_STATUS_ACCESS_VIOLATION;
    d.MethodCount = 4u;
    return tt_probe_poke_copy(p, &d, sizeof d) ? KMT_STATUS_SUCCESS : KMT_STATUS_ACCESS_VIOLATION;
}
KMT_UNSUP_1(D3DKMTGetNativeFenceLogDetail)
static WINAPI NTSTATUS tt_D3DKMTGetPresentQueueEvent(uint32_t hAdapter, HANDLE *phEvent)
{
    (void)hAdapter;
    if (phEvent) (void)tt_poke(phEvent, (HANDLE)nullptr);
    return KMT_STATUS_NOT_SUPPORTED;
}
static WINAPI NTSTATUS tt_D3DKMTGetProcessList(void *p)
{
    struct KMT_GETPROCESSLIST { KMT_LUID AdapterLuid; UINT Flags; HANDLE *pProcessList; UINT ProcessCount; };
    static_assert(sizeof(KMT_GETPROCESSLIST) == (TT_64 ? 32 : 20), "D3DKMT_GETPROCESSLIST ABI");
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!kmt_probe_write(p, sizeof(KMT_GETPROCESSLIST), &pst)) return pst;
    KMT_GETPROCESSLIST d;
    if (!tt_peek_copy(&d, p, sizeof d)) return KMT_STATUS_ACCESS_VIOLATION;
    tt_display_adapter ad = {};
    if (kmt_find_adapter_by_luid(d.AdapterLuid.LowPart, d.AdapterLuid.HighPart, &ad) < 0)
        return KMT_STATUS_INVALID_PARAMETER;
    if (!d.pProcessList) {
        d.ProcessCount = 1u;
        return tt_poke_copy(p, &d, sizeof d) ? KMT_STATUS_SUCCESS : KMT_STATUS_ACCESS_VIOLATION;
    }
    if (d.ProcessCount < 1u) {
        d.ProcessCount = 1u;
        return tt_poke_copy(p, &d, sizeof d) ? KMT_STATUS_BUFFER_TOO_SMALL : KMT_STATUS_ACCESS_VIOLATION;
    }
    if (!kmt_probe_write(d.pProcessList, sizeof(HANDLE), &pst)) return pst;
    typedef HANDLE (WINAPI *open_proc_t)(DWORD, BOOL, DWORD);
    static void *open_proc_slot = nullptr;
    auto fn = (open_proc_t)tt_cached_builtin(&open_proc_slot, "kernel32", "OpenProcess");
    HANDLE hp = fn ? fn(0x1000u /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, tt_win_id(tt_self_pid())) : nullptr;
    if (!hp) return KMT_STATUS_UNSUCCESSFUL;
    tt::Ref hp_obj = tt::handle(hp, TT_OBJ_PROCESS);
    d.ProcessCount = 1u;
    bool wrote_list = tt_poke_copy(d.pProcessList, &hp, sizeof hp);
    if (!wrote_list || !tt_poke_copy(p, &d, sizeof d)) {
        if (wrote_list) {
            HANDLE z = nullptr;
            tt_poke_copy(d.pProcessList, &z, sizeof z);
        }
        if (hp_obj) tt_handle_close_if(hp, hp_obj.get());
        return KMT_STATUS_ACCESS_VIOLATION;
    }
    return KMT_STATUS_SUCCESS;
}
KMT_UNSUP_1(D3DKMTGetSetSwapChainMetadata)
KMT_UNSUP_1(D3DKMTGetSwapChainSurfacePhysicalAddress)
KMT_UNSUP_1(D3DKMTGetTrackedWorkloadStatistics)
static WINAPI NTSTATUS tt_D3DKMTNetDispGetNextChunkInfo(HANDLE a, UINT b, UINT c, void *d, UINT e, void *f, UINT *g)
{ (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; return KMT_STATUS_NOT_SUPPORTED; }
static WINAPI NTSTATUS tt_D3DKMTNetDispQueryMiracastDisplayDeviceStatus(HANDLE a, void *b)
{ (void)a; (void)b; return KMT_STATUS_NOT_SUPPORTED; }
KMT_UNSUP_1(D3DKMTNetDispQueryMiracastDisplayDeviceSupport)
static WINAPI NTSTATUS tt_D3DKMTNetDispStartMiracastDisplayDevice(void *a, void *b)
{ (void)a; (void)b; return KMT_STATUS_NOT_SUPPORTED; }
static WINAPI NTSTATUS tt_D3DKMTNetDispStartMiracastDisplayDevice2(void *a, void *b, void *c)
{ (void)a; (void)b; (void)c; return KMT_STATUS_NOT_SUPPORTED; }
KMT_UNSUP_1(D3DKMTNetDispStartMiracastDisplayDeviceEx)
static WINAPI NTSTATUS tt_D3DKMTNetDispStopMiracastDisplayDevice(HANDLE a, UINT b)
{ (void)a; (void)b; return KMT_STATUS_NOT_SUPPORTED; }
KMT_UNSUP_1(D3DKMTOpenBundleObjectNtHandleFromName)
KMT_UNSUP_1(D3DKMTOpenNativeFenceFromNtHandle)
KMT_UNSUP_1(D3DKMTOpenProtectedSessionFromNtHandle)
KMT_UNSUP_1(D3DKMTOpenSwapChain)
KMT_UNSUP_1(D3DKMTOutputDuplGetFrameInfo)
KMT_UNSUP_1(D3DKMTOutputDuplGetMetaData)
KMT_UNSUP_1(D3DKMTOutputDuplGetPointerShapeData)
KMT_UNSUP_1(D3DKMTOutputDuplPresent)
KMT_UNSUP_1(D3DKMTOutputDuplPresentToHwQueue)
KMT_UNSUP_1(D3DKMTOutputDuplReleaseFrame)
KMT_UNSUP_1(D3DKMTQueryProtectedSessionInfoFromNtHandle)
KMT_UNSUP_1(D3DKMTQueryProtectedSessionStatus)
KMT_UNSUP_1(D3DKMTQueryRemoteVidPnSourceFromGdiDisplayName)
KMT_UNSUP_1(D3DKMTRegisterVailProcess)
KMT_UNSUP_1(D3DKMTReleaseSwapChain)
KMT_UNSUP_1(D3DKMTRemoveSurfaceFromSwapChain)
KMT_UNSUP_1(D3DKMTResetTrackedWorkloadStatistics)
KMT_UNSUP_1(D3DKMTSetDodIndirectSwapchain)
KMT_UNSUP_1(D3DKMTUnOrderedPresentSwapChain)
KMT_UNSUP_1(D3DKMTUpdateTrackedWorkload)
static WINAPI NTSTATUS tt_D3DKMTVailConnect(void) { return KMT_STATUS_NOT_SUPPORTED; }
static WINAPI NTSTATUS tt_D3DKMTVailDisconnect(void) { return KMT_STATUS_NOT_SUPPORTED; }
static WINAPI NTSTATUS tt_D3DKMTVailPromoteCompositionSurface(HANDLE a, HANDLE b)
{ (void)a; (void)b; return KMT_STATUS_NOT_SUPPORTED; }
#undef KMT_OK_1
#undef KMT_UNSUP_1

TT_EXPORTS("gdi32", gdi32_d3dkmt,
    TT_X(D3DKMTAcquireKeyedMutex), TT_X(D3DKMTAcquireKeyedMutex2), TT_X(D3DKMTCheckOcclusion),
    TT_X(D3DKMTCheckVidPnExclusiveOwnership), TT_X(D3DKMTCloseAdapter), TT_X(D3DKMTCreateAllocation),
    TT_X(D3DKMTCreateAllocation2), TT_X(D3DKMTCreateDevice),
    TT_X(D3DKMTCreateKeyedMutex), TT_X(D3DKMTCreateKeyedMutex2), TT_X(D3DKMTCreateSynchronizationObject),
    TT_X(D3DKMTCreateSynchronizationObject2), TT_X(D3DKMTDestroyAllocation), TT_X(D3DKMTDestroyAllocation2),
    TT_X(D3DKMTDestroyDevice), TT_X(D3DKMTDestroyKeyedMutex),
    TT_X(D3DKMTDestroySynchronizationObject), TT_X(D3DKMTEnumAdapters), TT_X(D3DKMTEnumAdapters2),
    TT_X(D3DKMTEscape), TT_X(D3DKMTGetScanLine), TT_X(D3DKMTOpenAdapterFromDeviceName),
    TT_X(D3DKMTOpenAdapterFromGdiDisplayName), TT_X(D3DKMTOpenAdapterFromHdc), TT_X(D3DKMTOpenAdapterFromLuid),
    TT_X(D3DKMTOpenKeyedMutex), TT_X(D3DKMTOpenKeyedMutex2), TT_X(D3DKMTOpenKeyedMutexFromNtHandle),
    TT_X(D3DKMTOpenNtHandleFromName), TT_X(D3DKMTOpenResource), TT_X(D3DKMTOpenResource2),
    TT_X(D3DKMTOpenResourceFromNtHandle), TT_X(D3DKMTOpenSyncObjectFromNtHandle),
    TT_X(D3DKMTOpenSyncObjectFromNtHandle2), TT_X(D3DKMTOpenSyncObjectNtHandleFromName),
    TT_X(D3DKMTOpenSynchronizationObject), TT_X(D3DKMTQueryAdapterInfo), TT_X(D3DKMTQueryResourceInfo),
    TT_X(D3DKMTQueryResourceInfoFromNtHandle), TT_X(D3DKMTQueryStatistics), TT_X(D3DKMTQueryVideoMemoryInfo),
    TT_X(D3DKMTReleaseKeyedMutex), TT_X(D3DKMTReleaseKeyedMutex2), TT_X(D3DKMTSetQueuedLimit),
    TT_X(D3DKMTSetVidPnSourceOwner), TT_X(D3DKMTShareObjects), TT_X(D3DKMTSignalSynchronizationObjectFromCpu),
    TT_X(D3DKMTWaitForSynchronizationObjectFromCpu), TT_X(D3DKMTWaitForVerticalBlankEvent),
    TT_X(D3DKMTWaitForVerticalBlankEvent2),
    /* Windows 10/11/26100 D3DKMT completion (189) */
    TT_X(D3DKMTAbandonSwapChain), TT_X(D3DKMTAcquireSwapChain), TT_X(D3DKMTAddSurfaceToSwapChain), TT_X(D3DKMTAdjustFullscreenGamma),
    TT_X(D3DKMTCacheHybridQueryValue), TT_X(D3DKMTCancelPresents), TT_X(D3DKMTChangeVideoMemoryReservation), TT_X(D3DKMTCheckExclusiveOwnership),
    TT_X(D3DKMTCheckMonitorPowerState), TT_X(D3DKMTCheckMultiPlaneOverlaySupport), TT_X(D3DKMTCheckMultiPlaneOverlaySupport2), TT_X(D3DKMTCheckMultiPlaneOverlaySupport3),
    TT_X(D3DKMTCheckSharedResourceAccess), TT_X(D3DKMTCheckSinglePlaneForMultiPlaneOverlaySupport), TT_X(D3DKMTConfigureSharedResource), TT_X(D3DKMTConnectDoorbell),
    TT_X(D3DKMTCreateBundleObject), TT_X(D3DKMTCreateContext), TT_X(D3DKMTCreateContextVirtual), TT_X(D3DKMTCreateDoorbell),
    TT_X(D3DKMTCreateHwContext), TT_X(D3DKMTCreateHwQueue), TT_X(D3DKMTCreateNativeFence), TT_X(D3DKMTCreateOutputDupl),
    TT_X(D3DKMTCreateOverlay), TT_X(D3DKMTCreatePagingQueue), TT_X(D3DKMTCreateProtectedSession), TT_X(D3DKMTCreateSwapChain),
    TT_X(D3DKMTCreateTrackedWorkload), TT_X(D3DKMTDDisplayEnum), TT_X(D3DKMTDestroyContext), TT_X(D3DKMTDestroyDoorbell),
    TT_X(D3DKMTDestroyHwContext), TT_X(D3DKMTDestroyHwQueue), TT_X(D3DKMTDestroyOutputDupl), TT_X(D3DKMTDestroyOverlay),
    TT_X(D3DKMTDestroyPagingQueue), TT_X(D3DKMTDestroyProtectedSession), TT_X(D3DKMTDestroyTrackedWorkload), TT_X(D3DKMTDispMgrCreate),
    TT_X(D3DKMTDispMgrOperation), TT_X(D3DKMTDispMgrSourceOperation), TT_X(D3DKMTDispMgrTargetOperation), TT_X(D3DKMTDisplayMuxSwitchExecute),
    TT_X(D3DKMTDisplayMuxSwitchFinish), TT_X(D3DKMTDisplayMuxSwitchPrepare), TT_X(D3DKMTDisplayPortOperation), TT_X(D3DKMTDuplicateHandle),
    TT_X(D3DKMTEnumAdapters3), TT_X(D3DKMTEnumProcesses), TT_X(D3DKMTEvict), TT_X(D3DKMTExtractBundleObject),
    TT_X(D3DKMTFlipOverlay), TT_X(D3DKMTFlushHeapTransitions), TT_X(D3DKMTFreeGpuVirtualAddress), TT_X(D3DKMTGetAllocationPriority),
    TT_X(D3DKMTGetAvailableTrackedWorkloadIndex), TT_X(D3DKMTGetCachedHybridQueryValue), TT_X(D3DKMTGetContextInProcessSchedulingPriority), TT_X(D3DKMTGetContextSchedulingPriority),
    TT_X(D3DKMTGetDWMVerticalBlankEvent), TT_X(D3DKMTGetDeviceState), TT_X(D3DKMTGetDisplayModeList), TT_X(D3DKMTGetMemoryBudgetTarget),
    TT_X(D3DKMTGetMultiPlaneOverlayCaps), TT_X(D3DKMTGetMultisampleMethodList), TT_X(D3DKMTGetNativeFenceLogDetail), TT_X(D3DKMTGetOverlayState),
    TT_X(D3DKMTGetPostCompositionCaps), TT_X(D3DKMTGetPresentHistory), TT_X(D3DKMTGetPresentQueueEvent), TT_X(D3DKMTGetProcessDeviceRemovalSupport),
    TT_X(D3DKMTGetProcessList), TT_X(D3DKMTGetProcessSchedulingPriorityBand), TT_X(D3DKMTGetProcessSchedulingPriorityClass), TT_X(D3DKMTGetProperties),
    TT_X(D3DKMTGetResourcePresentPrivateDriverData), TT_X(D3DKMTGetRuntimeData), TT_X(D3DKMTGetSetSwapChainMetadata), TT_X(D3DKMTGetSharedPrimaryHandle),
    TT_X(D3DKMTGetSharedResourceAdapterLuid), TT_X(D3DKMTGetSwapChainSurfacePhysicalAddress), TT_X(D3DKMTGetTrackedWorkloadStatistics), TT_X(D3DKMTGetYieldPercentage),
    TT_X(D3DKMTInvalidateActiveVidPn), TT_X(D3DKMTInvalidateCache), TT_X(D3DKMTIsFeatureEnabled), TT_X(D3DKMTLock),
    TT_X(D3DKMTLock2), TT_X(D3DKMTMakeResident), TT_X(D3DKMTMapGpuVirtualAddress), TT_X(D3DKMTMarkDeviceAsError),
    TT_X(D3DKMTNetDispGetNextChunkInfo), TT_X(D3DKMTNetDispQueryMiracastDisplayDeviceStatus), TT_X(D3DKMTNetDispQueryMiracastDisplayDeviceSupport), TT_X(D3DKMTNetDispStartMiracastDisplayDevice),
    TT_X(D3DKMTNetDispStartMiracastDisplayDevice2), TT_X(D3DKMTNetDispStartMiracastDisplayDeviceEx), TT_X(D3DKMTNetDispStopMiracastDisplayDevice), TT_X(D3DKMTNotifyWorkSubmission),
    TT_X(D3DKMTOfferAllocations), TT_X(D3DKMTOpenBundleObjectNtHandleFromName), TT_X(D3DKMTOpenNativeFenceFromNtHandle), TT_X(D3DKMTOpenProtectedSessionFromNtHandle),
    TT_X(D3DKMTOpenSwapChain), TT_X(D3DKMTOutputDuplGetFrameInfo), TT_X(D3DKMTOutputDuplGetMetaData), TT_X(D3DKMTOutputDuplGetPointerShapeData),
    TT_X(D3DKMTOutputDuplPresent), TT_X(D3DKMTOutputDuplPresentToHwQueue), TT_X(D3DKMTOutputDuplReleaseFrame), TT_X(D3DKMTPinDirectFlipResources),
    TT_X(D3DKMTPinResources), TT_X(D3DKMTPollDisplayChildren), TT_X(D3DKMTPresent), TT_X(D3DKMTPresentMultiPlaneOverlay),
    TT_X(D3DKMTPresentMultiPlaneOverlay2), TT_X(D3DKMTPresentMultiPlaneOverlay3), TT_X(D3DKMTPresentRedirected), TT_X(D3DKMTQueryAllocationResidency),
    TT_X(D3DKMTQueryClockCalibration), TT_X(D3DKMTQueryFSEBlock), TT_X(D3DKMTQueryProcessOfferInfo), TT_X(D3DKMTQueryProtectedSessionInfoFromNtHandle),
    TT_X(D3DKMTQueryProtectedSessionStatus), TT_X(D3DKMTQueryRemoteVidPnSourceFromGdiDisplayName), TT_X(D3DKMTQueryVidPnExclusiveOwnership), TT_X(D3DKMTReclaimAllocations),
    TT_X(D3DKMTReclaimAllocations2), TT_X(D3DKMTRegisterTrimNotification), TT_X(D3DKMTRegisterVailProcess), TT_X(D3DKMTReleaseProcessVidPnSourceOwners),
    TT_X(D3DKMTReleaseSwapChain), TT_X(D3DKMTRemoveSurfaceFromSwapChain), TT_X(D3DKMTRender), TT_X(D3DKMTReserveGpuVirtualAddress),
    TT_X(D3DKMTResetTrackedWorkloadStatistics), TT_X(D3DKMTSetAllocationPriority), TT_X(D3DKMTSetContextInProcessSchedulingPriority), TT_X(D3DKMTSetContextSchedulingPriority),
    TT_X(D3DKMTSetDisplayMode), TT_X(D3DKMTSetDisplayPrivateDriverFormat), TT_X(D3DKMTSetDodIndirectSwapchain), TT_X(D3DKMTSetFSEBlock),
    TT_X(D3DKMTSetGammaRamp), TT_X(D3DKMTSetHwProtectionTeardownRecovery), TT_X(D3DKMTSetMemoryBudgetTarget), TT_X(D3DKMTSetMonitorColorSpaceTransform),
    TT_X(D3DKMTSetProcessDeviceRemovalSupport), TT_X(D3DKMTSetProcessSchedulingPriorityBand), TT_X(D3DKMTSetProcessSchedulingPriorityClass), TT_X(D3DKMTSetProperties),
    TT_X(D3DKMTSetStablePowerState), TT_X(D3DKMTSetStereoEnabled), TT_X(D3DKMTSetSyncRefreshCountWaitTarget), TT_X(D3DKMTSetVidPnSourceHwProtection),
    TT_X(D3DKMTSetVidPnSourceOwner1), TT_X(D3DKMTSetVidPnSourceOwner2), TT_X(D3DKMTSetYieldPercentage), TT_X(D3DKMTSharedPrimaryLockNotification),
    TT_X(D3DKMTSharedPrimaryUnLockNotification), TT_X(D3DKMTSignalSynchronizationObject), TT_X(D3DKMTSignalSynchronizationObject2), TT_X(D3DKMTSignalSynchronizationObjectFromGpu),
    TT_X(D3DKMTSignalSynchronizationObjectFromGpu2), TT_X(D3DKMTSubmitCommand), TT_X(D3DKMTSubmitCommandToHwQueue), TT_X(D3DKMTSubmitPresentBltToHwQueue),
    TT_X(D3DKMTSubmitPresentToHwQueue), TT_X(D3DKMTSubmitSignalSyncObjectsToHwQueue), TT_X(D3DKMTSubmitWaitForSyncObjectsToHwQueue), TT_X(D3DKMTTrimProcessCommitment),
    TT_X(D3DKMTUnOrderedPresentSwapChain), TT_X(D3DKMTUnlock), TT_X(D3DKMTUnlock2), TT_X(D3DKMTUnpinDirectFlipResources),
    TT_X(D3DKMTUnpinResources), TT_X(D3DKMTUnregisterTrimNotification), TT_X(D3DKMTUpdateAllocationProperty), TT_X(D3DKMTUpdateGpuVirtualAddress),
    TT_X(D3DKMTUpdateOverlay), TT_X(D3DKMTUpdateTrackedWorkload), TT_X(D3DKMTVailConnect), TT_X(D3DKMTVailDisconnect),
    TT_X(D3DKMTVailPromoteCompositionSurface), TT_X(D3DKMTWaitForIdle), TT_X(D3DKMTWaitForSynchronizationObject), TT_X(D3DKMTWaitForSynchronizationObject2),
    TT_X(D3DKMTWaitForSynchronizationObjectFromGpu))

/* Test hook (TITANIA_TEST_HOOKS=1, called via tt_xp_test(NULL, 12)): H14A-4 non-default adapter_luid wire round-trip. */
int tt_kmt_h14a_test(void)
{
    auto res = tt::try_make_shared<kmt_resource_obj>();
    if (!res) return 0;
    res->shared = true;
    res->nt_shared = true;
    res->adapter_luid = { 0xCAFEBABEu, 0x12345678 };
    kmt_nt_bundle *b = new (std::nothrow) kmt_nt_bundle{ std::move(res), nullptr, nullptr, nullptr };
    if (!b) return 0;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete b; return 0; }
    o->u.custom.kind = KMT_NT_KIND;
    o->u.custom.data = b;
    o->u.custom.destroy = kmt_nt_bundle_destroy;
    int fd = -1;
    uint32_t flags = 0;
    int ok = 0;
    if (tt_kmt_nt_bundle_export(o, &fd, &flags) && fd >= 0) {
        if (tt_object *imp = tt_kmt_nt_bundle_import(fd, flags)) {
            if (imp->type == TT_OBJ_CUSTOM && imp->u.custom.kind == KMT_NT_KIND && imp->u.custom.data) {
                auto *ib = (kmt_nt_bundle *)imp->u.custom.data;
                if (ib->resource && ib->resource->adapter_luid.LowPart == 0xCAFEBABEu &&
                    ib->resource->adapter_luid.HighPart == 0x12345678)
                    ok = 1;
            }
            tt_object_release(imp);
        }
    }
    tt_object_release(o);
    return ok;
}

static NTSTATUS kmt_peek_guest_wstr(const uint16_t *src, std::u16string *out)
{
    out->clear();
    if (!src) return KMT_STATUS_INVALID_PARAMETER;
    uintptr_t a = (uintptr_t)src;
    for (;;) {
        if (a + sizeof(uint16_t) < a) return KMT_STATUS_ACCESS_VIOLATION;
        uint16_t ch = 0;
        if (!tt_peek_copy(&ch, (const void *)a, sizeof ch)) return KMT_STATUS_ACCESS_VIOLATION;
        if (!ch) return KMT_STATUS_SUCCESS;
        if (out->size() == out->capacity()) {
            size_t want = out->capacity() ? out->capacity() * 2u : 64u;
            if (want < out->size() + 1u || !tt::try_str_reserve(*out, want))
                return KMT_STATUS_NO_MEMORY;
        }
        out->push_back((char16_t)ch);
        a += sizeof(uint16_t);
    }
}

/* Native-Host D3D bridge (include/titania_d3d_host.h): share/open opaque fds + metadata via D3DKMT tables. */
extern "C" int32_t tt_d3dkmt_host_share_fd_ex(int fd, uint32_t kind, const void *meta, size_t meta_sz,
                                              const void *sec_attr, uint32_t access, const uint16_t *name,
                                              void **out_nt_or_kmt)
{
    tt_ensure_thread();
    if (fd < 0 || !out_nt_or_kmt || (meta_sz && !meta) || kind < 1u || kind > 6u)
        return (int32_t)KMT_STATUS_INVALID_PARAMETER;
    *out_nt_or_kmt = nullptr;

    bool is_nt = (kind == 1u || kind == 3u || kind == 5u);
    bool inherit = false;
    std::vector<BYTE> init_sd;
    if (sec_attr) {
        struct KMT_SA_ { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; };
        static_assert(sizeof(KMT_SA_) == (TT_64 ? 24 : 12));
        KMT_SA_ sa_snap = {};
        if (!tt_peek_copy(&sa_snap, sec_attr, sizeof sa_snap))
            return (int32_t)KMT_STATUS_ACCESS_VIOLATION;
        tt_sa_copy own;
        const void *sa_p = &sa_snap;
        if (DWORD se = own.check(sa_p))
            return (int32_t)tt_sa_status(se, KMT_STATUS_INVALID_PARAMETER);
        inherit = own.own.inherit != 0;
        if (own.own.sd)
            tt_sa_build_sd_for_type(TT_OBJ_CUSTOM, KMT_NT_KIND, sa_p, &init_sd);
    }

    std::string canon;
    bool has_name = false;
    if (name) {
        std::u16string wname;
        if (NTSTATUS st = kmt_peek_guest_wstr(name, &wname)) return (int32_t)st;
        if (!wname.empty()) {
            if (!is_nt) return (int32_t)KMT_STATUS_INVALID_PARAMETER;
            if (!kmt_canon_win32_name_buf((const WCHAR *)wname.data(), wname.size(), &canon))
                return (int32_t)KMT_STATUS_OBJECT_NAME_INVALID;
            has_name = true;
        }
    }

    int dup_fd = kmt_dup_cloexec(fd);
    if (dup_fd < 0) return (int32_t)0xC0000008u; /* STATUS_INVALID_HANDLE */
    DWORD eff_access = access ? (DWORD)access : 0x10000000u /* GENERIC_ALL */;
    HANDLE h = nullptr;
    switch (kind) {
    case 1u: /* TT_D3D_SHARE_MEM_NT */
    case 2u: /* TT_D3D_SHARE_MEM_KMT */ {
        bool nt_handle = (kind == 1u);
        auto res = tt::try_make_shared<kmt_resource_obj>();
        if (!res) { close(dup_fd); return (int32_t)KMT_STATUS_NO_MEMORY; }
        res->shared = true;
        res->nt_shared = nt_handle;
        res->adapter_luid = kmt_default_adapter_luid();
        res->opaque_fd = dup_fd;
        if (!res->alloc_driver_data.alloc(1)) return (int32_t)KMT_STATUS_NO_MEMORY;
        if (meta_sz) {
            if (!res->private_runtime_data.alloc(meta_sz)) return (int32_t)KMT_STATUS_NO_MEMORY;
            memcpy(res->private_runtime_data.data(), meta, meta_sz);
            res->escape_rt_data = true;
        }
        if (nt_handle) {
            kmt_nt_bundle *bundle = new (std::nothrow) kmt_nt_bundle{ std::move(res), nullptr, nullptr, nullptr };
            if (!bundle) return (int32_t)KMT_STATUS_NO_MEMORY;
            NTSTATUS st = kmt_create_nt_bundle_handle_st(bundle, has_name ? &canon : nullptr, eff_access, inherit, &h,
                                                         init_sd.data(), init_sd.size(), nullptr, false);
            if (st != KMT_STATUS_SUCCESS) return (int32_t)st;
        } else {
            kmt_state *st = kmt();
            if (!st) return (int32_t)KMT_STATUS_NO_MEMORY;
            UINT h_global = kmt_alloc_global_published(st);
            if (!h_global) return (int32_t)KMT_STATUS_NO_MEMORY;
            bool inserted = false;
            {
                tt::SysvScopedWrLock l(st->lock);
                size_t n1 = 0, n2 = 0, total = 0;
                if (tt::hash_insert_probe_bytes(st->global_resources, &n1) &&
                    tt::hash_insert_probe_bytes(st->vk_kmt_resources, &n2) &&
                    !__builtin_add_overflow(n1, n2, &total) &&
                    tt::try_alloc_probe(total)) {
                    res->global_handle = h_global;
                    st->global_resources[h_global] = res;
                    st->vk_kmt_resources[h_global] = std::move(res);
                    inserted = true;
                }
            }
            if (!inserted) {
                kmt_reg_unpublish_global(h_global);
                return (int32_t)KMT_STATUS_NO_MEMORY;
            }
            h = (HANDLE)(uintptr_t)h_global;
        }
        *out_nt_or_kmt = (void *)h;
        return 0;
    }
    case 3u: /* TT_D3D_SHARE_SEM_NT */ {
        auto sync = tt::try_make_shared<kmt_sync_obj>();
        if (!sync) { close(dup_fd); return (int32_t)KMT_STATUS_NO_MEMORY; }
        sync->type = KMT_SYNC_MONITORED_FENCE;
        sync->shared = true;
        sync->nt_shared = true;
        sync->sem_fd = dup_fd;
        kmt_nt_bundle *bundle = new (std::nothrow) kmt_nt_bundle{ nullptr, nullptr, std::move(sync), nullptr };
        if (!bundle) return (int32_t)KMT_STATUS_NO_MEMORY;
        NTSTATUS st = kmt_create_nt_bundle_handle_st(bundle, has_name ? &canon : nullptr, eff_access, inherit, &h,
                                                     init_sd.data(), init_sd.size(), nullptr, false);
        if (st != KMT_STATUS_SUCCESS) return (int32_t)st;
        *out_nt_or_kmt = (void *)h;
        return 0;
    }
    case 4u: /* TT_D3D_SHARE_SEM_KMT */
        if (!tt_kmt_export_vk_semaphore(dup_fd, false, nullptr, 0x10000000u, false, &h, nullptr))
            return (int32_t)KMT_STATUS_NO_MEMORY;
        *out_nt_or_kmt = (void *)h;
        return 0;
    case 5u: /* TT_D3D_SHARE_FENCE_NT */ {
        auto fence = tt::try_make_shared<kmt_fence_obj>();
        if (!fence) { close(dup_fd); return (int32_t)KMT_STATUS_NO_MEMORY; }
        fence->nt_shared = true;
        fence->fence_fd = dup_fd;
        kmt_nt_bundle *bundle = new (std::nothrow) kmt_nt_bundle{ nullptr, nullptr, nullptr, std::move(fence) };
        if (!bundle) return (int32_t)KMT_STATUS_NO_MEMORY;
        NTSTATUS st = kmt_create_nt_bundle_handle_st(bundle, has_name ? &canon : nullptr, eff_access, inherit, &h,
                                                     init_sd.data(), init_sd.size(), nullptr, false);
        if (st != KMT_STATUS_SUCCESS) return (int32_t)st;
        *out_nt_or_kmt = (void *)h;
        return 0;
    }
    case 6u: /* TT_D3D_SHARE_FENCE_KMT */
        if (!tt_kmt_export_vk_fence(dup_fd, false, nullptr, 0x10000000u, false, &h, nullptr))
            return (int32_t)KMT_STATUS_NO_MEMORY;
        *out_nt_or_kmt = (void *)h;
        return 0;
    default:
        close(dup_fd);
        return (int32_t)KMT_STATUS_INVALID_PARAMETER;
    }
}

extern "C" int32_t tt_d3dkmt_host_share_fd(int fd, uint32_t kind, const void *meta, size_t meta_sz, void **out_nt_or_kmt)
{
    return tt_d3dkmt_host_share_fd_ex(fd, kind, meta, meta_sz, nullptr, 0x10000000u, nullptr, out_nt_or_kmt);
}

extern "C" int32_t tt_d3dkmt_host_open_nt_handle_from_name(const uint16_t *name, uint32_t access, void **out_handle)
{
    tt_ensure_thread();
    if (!out_handle) return (int32_t)KMT_STATUS_INVALID_PARAMETER;
    *out_handle = nullptr;
    if (!name) return (int32_t)KMT_STATUS_INVALID_PARAMETER;

    std::u16string wname;
    if (NTSTATUS st = kmt_peek_guest_wstr(name, &wname)) return (int32_t)st;
    if (wname.empty()) return (int32_t)KMT_STATUS_OBJECT_NAME_INVALID;
    std::string canon;
    if (!kmt_canon_win32_name_buf((const WCHAR *)wname.data(), wname.size(), &canon))
        return (int32_t)KMT_STATUS_OBJECT_NAME_INVALID;

    bool counted = false;
    tt_object *o = kmt_lookup_named_bundle_ci(canon, true, &counted);
    if (!o) return (int32_t)KMT_STATUS_OBJECT_NAME_NOT_FOUND;
    if (o->type != TT_OBJ_CUSTOM || o->u.custom.kind != KMT_NT_KIND || !o->u.custom.data) {
        kmt_named_drop(o, counted);
        return (int32_t)KMT_STATUS_OBJECT_TYPE_MISMATCH;
    }
    const kmt_nt_bundle *b = (const kmt_nt_bundle *)o->u.custom.data;
    if (!b->resource && !b->sync && !b->fence && !b->mutex) {
        kmt_named_drop(o, counted);
        return (int32_t)KMT_STATUS_OBJECT_TYPE_MISMATCH;
    }
    if (!access) {
        kmt_named_drop(o, counted);
        return (int32_t)KMT_STATUS_ACCESS_DENIED;
    }
    DWORD mapped = map_kmt_nt_access((DWORD)access);
    DWORD req = mapped & ~0x00800000u;
    if (!req && !(access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */)) {
        kmt_named_drop(o, counted);
        return (int32_t)KMT_STATUS_ACCESS_DENIED;
    }
    DWORD check_mask = (access & 0x02000000u)
        ? (DWORD)access
        : (req | ((DWORD)access & 0x0DE00000u) | ((DWORD)access & ~0x001F0003u & 0x00FFFFFFu));
    DWORD granted_sd = 0;
    if (DWORD se = tt_object_access_check(o, check_mask, false, &granted_sd)) {
        kmt_named_drop(o, counted);
        return (int32_t)(se == 1314 /* ERROR_PRIVILEGE_NOT_HELD */ ? (NTSTATUS)0xC0000061 : KMT_STATUS_ACCESS_DENIED);
    }
    if ((access & 0x02000000u) && granted_sd) mapped = granted_sd | 0x00800000u;
    else if (access & 0x01000000u) mapped |= 0x01000000u;
    HANDLE h = tt_handle_alloc_counted(o, mapped, false, counted);
    if (!h) {
        tt_object_release(o);
        return (int32_t)KMT_STATUS_NO_MEMORY;
    }
    *out_handle = (void *)h;
    return 0;
}

extern "C" int tt_d3dkmt_host_open_fd(void *nt_or_kmt, void *meta_out, size_t *meta_sz)
{
    if (!nt_or_kmt) return -1;
    HANDLE h = (HANDLE)nt_or_kmt;
    auto copy_meta = [&](const kmt_blob &blob) {
        if (!meta_sz) return;
        kmt_state *st = kmt();
        if (!st) { *meta_sz = 0; return; }
        tt::SysvScopedRdLock l(st->lock);
        size_t cap = *meta_sz;
        size_t n = blob.size();
        *meta_sz = n;
        if (meta_out && cap && n)
            memcpy(meta_out, blob.data(), cap < n ? cap : n);
    };
    /* Try NT handle bundle first (covers resource, semaphore, and fence NT handles). */
    {
        tt::Ref ref;
        kmt_nt_bundle *bundle = nullptr;
        if (kmt_resolve_nt_bundle(h, ref, &bundle) == KMT_STATUS_SUCCESS && bundle) {
            if (bundle->resource && bundle->resource->opaque_fd >= 0) {
                int fd = kmt_dup_cloexec(bundle->resource->opaque_fd);
                if (fd >= 0) copy_meta(bundle->resource->private_runtime_data);
                return fd;
            }
            if (bundle->sync) {
                int fd = bundle->sync->sem_fd >= 0 ? kmt_dup_cloexec(bundle->sync->sem_fd)
                                                   : (bundle->sync->sw_sem ? eventfd(0, EFD_CLOEXEC) : -1);
                if (fd >= 0 && meta_sz) *meta_sz = 0;
                return fd;
            }
            if (bundle->fence && bundle->fence->fence_fd >= 0) {
                int fd = kmt_dup_cloexec(bundle->fence->fence_fd);
                if (fd >= 0 && meta_sz) *meta_sz = 0;
                return fd;
            }
            return -1;
        }
    }
    /* Otherwise check global KMT handles (resource -> sync -> fence). */
    uintptr_t raw = (uintptr_t)h;
    UINT h_global = (UINT)raw;
    if ((uintptr_t)h_global != raw || !is_kmt_global(h_global)) return -1;
    if (kmt_state *st = kmt()) {
        std::shared_ptr<kmt_resource_obj> res = kmt_lookup_global_resource(st, h_global);
        if (!res) {
            if (tt_object *ro = kmt_fetch_remote_global(h_global, 1u)) {
                if (ro->type == TT_OBJ_CUSTOM && ro->u.custom.kind == KMT_NT_KIND && ro->u.custom.data)
                    res = ((kmt_nt_bundle *)ro->u.custom.data)->resource;
                tt_object_release(ro);
            }
        }
        if (res && res->opaque_fd >= 0) {
            int fd = kmt_dup_cloexec(res->opaque_fd);
            if (fd >= 0) copy_meta(res->private_runtime_data);
            return fd;
        }
    }
    int fd = tt_kmt_dup_vk_semaphore_fd(h, nullptr, false, nullptr);
    if (fd >= 0) {
        if (meta_sz) *meta_sz = 0;
        return fd;
    }
    fd = tt_kmt_dup_vk_fence_fd(h, nullptr, false);
    if (fd >= 0 && meta_sz) *meta_sz = 0;
    return fd;
}

extern "C" void tt_d3dkmt_host_release_kmt(void *kmt_handle)
{
    if (!kmt_handle) return;
    uintptr_t raw = (uintptr_t)kmt_handle;
    UINT h_global = (UINT)raw;
    if ((uintptr_t)h_global != raw || !is_kmt_global(h_global)) return;
    tt_kmt_release_vk_memory_kmt(h_global);
    tt_kmt_release_vk_semaphore_kmt(h_global);
    tt_kmt_release_vk_fence_kmt(h_global);
}
