/*
 * DirectStorage 1.2+ implementation (dstorage.dll / dstoragecore.dll):
 *   - Real batched Linux io_uring async file I/O (raw syscalls, automatic pread fallback)
 *   - Real Microsoft DirectStorage GDeflate compression & multi-threaded decompression
 *   - Memory + D3D12 resource destinations (BUFFER, TEXTURE_REGION, MULTIPLE_SUBRESOURCES, TILES)
 *   - Custom decompression queue (IDStorageCustomDecompressionQueue / 1) for formats >= 0x80
 *   - Full status arrays, D3D12 fence signals, Win32 event notifications, tag cancellation,
 *     and DSTORAGE_ERROR_RECORD error reporting.
 */
#include "titania.h"
#include "com.h"
#include "util/call_refs.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/gdeflate.h"
#include "util/guest_copy.h"
#include "util/poke_rollback.h"
#include "util/guest_probe.h"
#include "util/live_com.h"
#include "util/str_conv.h"
#include "util/file_stamp.h"
#include "util/filetime.h"
#include "util/fd_io.h"
#include "util/io_threads.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include "util/plain_lock.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <algorithm>
#include <deque>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
extern WINAPI tt_object *tt_handle_get_ms(HANDLE h, int type, DWORD *access_out);   /* sync.cpp */

HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);
extern bool tt_process_is_shutting_down(void);

int tt_ds_result_pause_ms;   /* test hook: TitaniaRegionTest op 65 */

using UINT8  = uint8_t;
using INT8   = int8_t;
using UINT16 = uint16_t;
using UINT32 = uint32_t;
using INT32  = int32_t;

namespace tt_ds {

/* ---- DirectStorage Constants & HRESULTs ---- */

constexpr UINT64 DS_SOURCE_FILE   = 0;
constexpr UINT64 DS_SOURCE_MEMORY = 1;

constexpr UINT8 DS_DST_MEMORY                 = 0;
constexpr UINT8 DS_DST_BUFFER                 = 1;
constexpr UINT8 DS_DST_TEXTURE_REGION         = 2;
constexpr UINT8 DS_DST_MULTIPLE_SUBRESOURCES  = 3;
constexpr UINT8 DS_DST_TILES                  = 4;

constexpr UINT8 DS_COMP_NONE     = 0;
constexpr UINT8 DS_COMP_GDEFLATE = 1;
constexpr UINT8 DS_COMP_CUSTOM_0 = 0x80;

constexpr UINT16 DS_MIN_QUEUE_CAP = 0x80;
constexpr UINT16 DS_MAX_QUEUE_CAP = 0x2000;

constexpr INT8 DS_PRIO_LOW      = -1;
constexpr INT8 DS_PRIO_NORMAL   = 0;
constexpr INT8 DS_PRIO_HIGH     = 1;
constexpr INT8 DS_PRIO_REALTIME = 2;

constexpr INT32 DS_CMD_REQUEST = 0;
constexpr INT32 DS_CMD_STATUS  = 1;
constexpr INT32 DS_CMD_SIGNAL  = 2;
constexpr INT32 DS_CMD_EVENT   = 3;

constexpr UINT32 DS_COMP_SUPPORT_NONE          = 0x00;
constexpr UINT32 DS_COMP_SUPPORT_CPU_FALLBACK  = 0x04;

constexpr UINT32 DS_GET_REQ_SELECT_CUSTOM  = 0x01;
constexpr UINT32 DS_GET_REQ_SELECT_BUILTIN = 0x02;

constexpr HRESULT E_DS_INVALID_QUEUE_CAPACITY     = (HRESULT)0x89240003u;
constexpr HRESULT E_DS_END_OF_FILE                = (HRESULT)0x89240007u;
constexpr HRESULT E_DS_REQUEST_TOO_LARGE          = (HRESULT)0x89240008u;
constexpr HRESULT E_DS_FILE_NOT_OPEN              = (HRESULT)0x8924000Au;
constexpr HRESULT E_DS_INVALID_DESTINATION_SIZE   = (HRESULT)0x8924000Fu;
constexpr HRESULT E_DS_QUEUE_CLOSED               = (HRESULT)0x89240010u;
constexpr HRESULT E_DS_INVALID_QUEUE_PRIORITY     = (HRESULT)0x89240013u;
constexpr HRESULT E_DS_INVALID_SOURCE_TYPE        = (HRESULT)0x89240015u;
constexpr HRESULT E_DS_INDEX_BOUND                = (HRESULT)0x89240016u;
constexpr HRESULT E_DS_INVALID_DESTINATION_TYPE   = (HRESULT)0x8924001Bu;
constexpr HRESULT E_DS_STAGING_BUFFER_LOCKED      = (HRESULT)0x8924001Fu;
constexpr HRESULT E_DS_INVALID_STAGING_BUFFER_SZ  = (HRESULT)0x89240020u;
constexpr HRESULT E_DS_DECOMPRESSION_ERROR        = (HRESULT)0x89240030u;
constexpr HRESULT E_DS_ACCESS_VIOLATION           = (HRESULT)0x89240038u;
constexpr HRESULT E_DS_PENDING                    = (HRESULT)0x8000000Au;

static inline HRESULT hr_from_win32(DWORD e)
{
    return e ? (HRESULT)(0x80070000u | (e & 0xFFFFu)) : S_OK;
}

/* ---- DirectStorage IIDs ---- */

TT_GUID(IID_IDStorageFactory,
        0x6924ea0c, 0xc3cd, 0x4826, 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1);
TT_GUID(IID_IDStorageFile,
        0x5de95e7b, 0x955a, 0x4868, 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda);
TT_GUID(IID_IDStorageQueue,
        0xcfdbd83f, 0x9e06, 0x4fda, 0x8e, 0xa5, 0x69, 0x04, 0x21, 0x37, 0xf4, 0x9b);
TT_GUID(IID_IDStorageQueue1,
        0xdd2f482c, 0x5eff, 0x41e8, 0x9c, 0x9e, 0xd2, 0x37, 0x4b, 0x27, 0x81, 0x28);
TT_GUID(IID_IDStorageQueue2,
        0xb1c9d643, 0x3a49, 0x44a2, 0xb4, 0x6f, 0x65, 0x36, 0x49, 0x47, 0x0d, 0x18);
TT_GUID(IID_IDStorageStatusArray,
        0x82397587, 0x7cd5, 0x453b, 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56);
TT_GUID(IID_IDStorageCompressionCodec,
        0x84ef5121, 0x9b43, 0x4d03, 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d);
TT_GUID(IID_IDStorageCustomDecompressionQueue,
        0x97179b2f, 0x2c21, 0x49ca, 0x82, 0x91, 0x4e, 0x1b, 0xf4, 0xa1, 0x60, 0xdf);
TT_GUID(IID_IDStorageCustomDecompressionQueue1,
        0x0d47c6c9, 0xe61a, 0x4706, 0x93, 0xb4, 0x68, 0xbf, 0xe3, 0xf4, 0xaa, 0x4a);

/* D3D12 IIDs for upload command recording */
TT_GUID(IID_ID3D12CommandQueue,
        0x0ec870a6, 0x5d7e, 0x4c22, 0x8c, 0xfc, 0x5b, 0xaa, 0xe0, 0x76, 0x16, 0xed);
TT_GUID(IID_ID3D12CommandAllocator,
        0x6102dee4, 0xaf59, 0x4b09, 0xb9, 0x99, 0xb4, 0x4d, 0x73, 0xf0, 0x9b, 0x24);
TT_GUID(IID_ID3D12GraphicsCommandList,
        0x5b160d0f, 0xac1b, 0x4185, 0x8b, 0xa8, 0xb3, 0xae, 0x42, 0xa5, 0xa4, 0x55);
TT_GUID(IID_ID3D12Resource,
        0x696442be, 0xa72e, 0x4059, 0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad);
TT_GUID(IID_ID3D12Fence,
        0x0a753dcf, 0xc4d8, 0x4b91, 0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76);

/* ---- ABI Structs (Windows 8-byte 64-bit alignment pinned on x64 and i386) ---- */

struct DS_FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};

struct DS_BY_HANDLE_FILE_INFORMATION {
    DWORD dwFileAttributes;
    DS_FILETIME ftCreationTime;
    DS_FILETIME ftLastAccessTime;
    DS_FILETIME ftLastWriteTime;
    DWORD dwVolumeSerialNumber;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD nNumberOfLinks;
    DWORD nFileIndexHigh;
    DWORD nFileIndexLow;
};
static_assert(sizeof(DS_BY_HANDLE_FILE_INFORMATION) == 52);

struct DSTORAGE_CONFIGURATION {
    UINT32 NumSubmitThreads;
    INT32  NumBuiltInCpuDecompressionThreads;
    BOOL   ForceMappingLayer;
    BOOL   DisableBypassIO;
    BOOL   DisableTelemetry;
    BOOL   DisableGpuDecompressionMetacommand;
    BOOL   DisableGpuDecompression;
};
static_assert(sizeof(DSTORAGE_CONFIGURATION) == 28);

struct DSTORAGE_CONFIGURATION1 {
    UINT32 NumSubmitThreads;
    INT32  NumBuiltInCpuDecompressionThreads;
    BOOL   ForceMappingLayer;
    BOOL   DisableBypassIO;
    BOOL   DisableTelemetry;
    BOOL   DisableGpuDecompressionMetacommand;
    BOOL   DisableGpuDecompression;
    BOOL   ForceFileBuffering;
};
static_assert(sizeof(DSTORAGE_CONFIGURATION1) == 32);

struct DSTORAGE_QUEUE_DESC {
    alignas(8) UINT64 SourceType;
    UINT16 Capacity;
    INT8   Priority;
    const char *Name;
    tt::IUnknown *Device;
};
static_assert(sizeof(DSTORAGE_QUEUE_DESC) == (TT_64 ? 32 : 24));

struct DSTORAGE_QUEUE_INFO {
    DSTORAGE_QUEUE_DESC Desc;
    UINT16 EmptySlotCount;
    UINT16 RequestCountUntilAutoSubmit;
};
static_assert(sizeof(DSTORAGE_QUEUE_INFO) == (TT_64 ? 40 : 32));

struct DSTORAGE_REQUEST_OPTIONS {
    UINT8  CompressionFormat;
    UINT8  GaclTransformType;
    UINT8  Reserved1[6];
    alignas(8) UINT64 Types; /* bit 0: SourceType; bits 1..7: DestinationType */
};
static_assert(sizeof(DSTORAGE_REQUEST_OPTIONS) == 16);

struct DSTORAGE_SOURCE_MEMORY {
    const void *Source;
    UINT32 Size;
};

struct DSTORAGE_SOURCE_FILE {
    tt::IUnknown *Source;
    alignas(8) UINT64 Offset;
    UINT32 Size;
};

union DSTORAGE_SOURCE {
    DSTORAGE_SOURCE_MEMORY Memory;
    DSTORAGE_SOURCE_FILE File;
};
static_assert(sizeof(DSTORAGE_SOURCE) == 24);

struct DS_D3D12_BOX {
    UINT32 left, top, front, right, bottom, back;
};
struct DS_D3D12_TILED_COORD {
    UINT32 X, Y, Z, Subresource;
};
struct DS_D3D12_TILE_REGION_SIZE {
    UINT32 NumTiles;
    BOOL   UseBox;
    UINT32 Width;
    UINT16 Height;
    UINT16 Depth;
};

struct DSTORAGE_DESTINATION_MEMORY {
    void  *Buffer;
    UINT32 Size;
};
struct DSTORAGE_DESTINATION_BUFFER {
    tt::IUnknown *Resource;
    alignas(8) UINT64 Offset;
    UINT32 Size;
};
struct DSTORAGE_DESTINATION_TEXTURE_REGION {
    tt::IUnknown *Resource;
    UINT32 SubresourceIndex;
    DS_D3D12_BOX Region;
};
struct DSTORAGE_DESTINATION_MULTIPLE_SUBRESOURCES {
    tt::IUnknown *Resource;
    UINT32 FirstSubresource;
};
struct DSTORAGE_DESTINATION_TILES {
    tt::IUnknown *Resource;
    DS_D3D12_TILED_COORD TiledRegionStartCoordinate;
    DS_D3D12_TILE_REGION_SIZE TileRegionSize;
};

union DSTORAGE_DESTINATION {
    DSTORAGE_DESTINATION_MEMORY Memory;
    DSTORAGE_DESTINATION_BUFFER Buffer;
    DSTORAGE_DESTINATION_TEXTURE_REGION Texture;
    DSTORAGE_DESTINATION_MULTIPLE_SUBRESOURCES MultipleSubresources;
    DSTORAGE_DESTINATION_TILES Tiles;
};
static_assert(sizeof(DSTORAGE_DESTINATION) == 40);

struct DSTORAGE_REQUEST {
    DSTORAGE_REQUEST_OPTIONS Options;
    DSTORAGE_SOURCE          Source;
    DSTORAGE_DESTINATION     Destination;
    UINT32                   UncompressedSize;
    alignas(8) UINT64        CancellationTag;
    const char              *Name;
};
static_assert(sizeof(DSTORAGE_REQUEST) == 104);

struct DSTORAGE_ERROR_PARAMETERS_REQUEST {
    WCHAR Filename[260];
    char  RequestName[64];
    DSTORAGE_REQUEST Request;
};
struct DSTORAGE_ERROR_PARAMETERS_STATUS {
    tt::IUnknown *StatusArray;
    UINT32 Index;
};
struct DSTORAGE_ERROR_PARAMETERS_SIGNAL {
    tt::IUnknown *Fence;
    alignas(8) UINT64 Value;
};
struct DSTORAGE_ERROR_PARAMETERS_EVENT {
    HANDLE Handle;
};

struct DSTORAGE_ERROR_FIRST_FAILURE {
    HRESULT HResult;
    INT32   CommandType;
    union {
        DSTORAGE_ERROR_PARAMETERS_REQUEST Request;
        DSTORAGE_ERROR_PARAMETERS_STATUS  Status;
        DSTORAGE_ERROR_PARAMETERS_SIGNAL  Signal;
        DSTORAGE_ERROR_PARAMETERS_EVENT   Event;
    };
};

struct DSTORAGE_ERROR_RECORD {
    UINT32 FailureCount;
    DSTORAGE_ERROR_FIRST_FAILURE FirstFailure;
};
static_assert(sizeof(DSTORAGE_ERROR_RECORD) == 704);

struct DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST {
    alignas(8) UINT64 Id;
    UINT8  CompressionFormat;
    UINT8  Reserved[3];
    UINT32 Flags;
    alignas(8) UINT64 SrcSize;
    const void *SrcBuffer;
    alignas(8) UINT64 DstSize;
    void *DstBuffer;
};
static_assert(sizeof(DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST) == 48);

struct DSTORAGE_CUSTOM_DECOMPRESSION_RESULT {
    alignas(8) UINT64 Id;
    HRESULT Result;
};
static_assert(sizeof(DSTORAGE_CUSTOM_DECOMPRESSION_RESULT) == 16);

/* ---- Minimal D3D12 ABI structs for upload staging ---- */

struct DS_D3D12_COMMAND_QUEUE_DESC {
    INT32  Type;
    INT32  Priority;
    INT32  Flags;
    UINT32 NodeMask;
};
struct DS_D3D12_HEAP_PROPERTIES {
    INT32  Type;
    INT32  CPUPageProperty;
    INT32  MemoryPoolPreference;
    UINT32 CreationNodeMask;
    UINT32 VisibleNodeMask;
};
struct DS_DXGI_SAMPLE_DESC { UINT32 Count, Quality; };
struct DS_D3D12_RESOURCE_DESC {
    INT32  Dimension;
    alignas(8) UINT64 Alignment;
    alignas(8) UINT64 Width;
    UINT32 Height;
    UINT16 DepthOrArraySize;
    UINT16 MipLevels;
    UINT32 Format;
    DS_DXGI_SAMPLE_DESC SampleDesc;
    INT32  Layout;
    INT32  Flags;
};
static_assert(sizeof(DS_D3D12_RESOURCE_DESC) == 56);

struct DS_D3D12_RANGE { SIZE_T Begin, End; };
struct DS_D3D12_SUBRESOURCE_FOOTPRINT {
    UINT32 Format;
    UINT32 Width;
    UINT32 Height;
    UINT32 Depth;
    UINT32 RowPitch;
};
struct DS_D3D12_PLACED_FOOTPRINT {
    alignas(8) UINT64 Offset;
    DS_D3D12_SUBRESOURCE_FOOTPRINT Footprint;
};
struct DS_D3D12_TEXTURE_COPY_LOCATION {
    tt::IUnknown *pResource;
    INT32 Type; /* 0 = SUBRESOURCE_INDEX, 1 = PLACED_FOOTPRINT */
    union {
        DS_D3D12_PLACED_FOOTPRINT PlacedFootprint;
        UINT32 SubresourceIndex;
    };
};

/* ---- Kernel32 dynamic lookup helpers ---- */

#define DS_CACHED_API(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

static inline HANDLE (WINAPI *k32_create_event())(void *, BOOL, BOOL, LPCWSTR)
{
    return (HANDLE (WINAPI *)(void *, BOOL, BOOL, LPCWSTR))DS_CACHED_API("kernel32", "CreateEventW");
}
static inline DWORD (WINAPI *k32_wfso())(HANDLE, DWORD)
{
    return (DWORD (WINAPI *)(HANDLE, DWORD))DS_CACHED_API("kernel32", "WaitForSingleObject");
}
static inline BOOL (WINAPI *k32_close_handle())(HANDLE)
{
    return (BOOL (WINAPI *)(HANDLE))DS_CACHED_API("kernel32", "CloseHandle");
}

/* ---- Guest COM safe helpers (always off-lock, under tt::AppCall) ---- */

static inline void *com_vslot(const void *obj, size_t idx, bool check_iunk = true)
{
    void *fn = nullptr;
    return tt_peek_com_slot(obj, idx, &fn, check_iunk) ? fn : nullptr;
}

/* Non-COMDAT wrappers so tt_peek_table relocs stay in .text rather than COMDAT class methods. */
[[gnu::noinline, gnu::noipa]] static bool ds_probe_read(const void *p, size_t n) { return tt_probe_read(p, n); }
[[gnu::noinline, gnu::noipa]] static bool ds_probe_write(void *p, size_t n) { return tt_probe_write(p, n); }

static inline bool ds_in_user_range(const void *p, size_t n)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p;
    uintptr_t max = tt_probe_user_max();
    uintptr_t last = a + n - 1u;
    return a && a <= max && last >= a && last <= max;
}

static inline WINAPI TT_NOSP void safe_guest_addref(tt::IUnknown *p)
{
    auto fn = (ULONG (WINAPI *)(tt::IUnknown *))com_vslot(p, 1);
    if (!fn) return;
    tt::AppCall app;
    fn(p);
}

static inline WINAPI TT_NOSP void safe_guest_release(tt::IUnknown *p)
{
    auto fn = (ULONG (WINAPI *)(tt::IUnknown *))com_vslot(p, 2);
    if (!fn) return;
    tt::AppCall app;
    fn(p);
}

/* ---- COM Interfaces ---- */

struct IDStorageFile : tt::IUnknown {
    virtual void    WINAPI Close() = 0;
    virtual HRESULT WINAPI GetFileInformation(DS_BY_HANDLE_FILE_INFORMATION *info) = 0;
};

struct IDStorageStatusArray : tt::IUnknown {
    virtual bool    WINAPI IsComplete(UINT32 index) = 0;
    virtual HRESULT WINAPI GetHResult(UINT32 index) = 0;
};

struct IDStorageQueue : tt::IUnknown {
    virtual void   WINAPI EnqueueRequest(const DSTORAGE_REQUEST *request) = 0;
    virtual void   WINAPI EnqueueStatus(IDStorageStatusArray *statusArray, UINT32 index) = 0;
    virtual void   WINAPI EnqueueSignal(tt::IUnknown *fence, UINT64 value) = 0;
    virtual void   WINAPI Submit() = 0;
    virtual void   WINAPI CancelRequestsWithTag(UINT64 mask, UINT64 value) = 0;
    virtual void   WINAPI Close() = 0;
    virtual HANDLE WINAPI GetErrorEvent() = 0;
    virtual void   WINAPI RetrieveErrorRecord(DSTORAGE_ERROR_RECORD *record) = 0;
    virtual void   WINAPI Query(DSTORAGE_QUEUE_INFO *info) = 0;
};

struct IDStorageQueue1 : IDStorageQueue {
    virtual void WINAPI EnqueueSetEvent(HANDLE handle) = 0;
};

struct IDStorageQueue2 : IDStorageQueue1 {
    virtual UINT32 WINAPI GetCompressionSupport(UINT8 format) = 0;
};

struct IDStorageFactory : tt::IUnknown {
    virtual HRESULT WINAPI CreateQueue(const DSTORAGE_QUEUE_DESC *desc, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI OpenFile(const WCHAR *path, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI CreateStatusArray(UINT32 capacity, const char *name, const GUID &riid, void **ppv) = 0;
    virtual void    WINAPI SetDebugFlags(UINT32 flags) = 0;
    virtual HRESULT WINAPI SetStagingBufferSize(UINT32 size) = 0;
};

struct IDStorageCompressionCodec : tt::IUnknown {
    virtual HRESULT WINAPI CompressBuffer(const void *uncompressedData, SIZE_T uncompressedDataSize,
                                          INT32 compressionSetting, void *compressedBuffer,
                                          SIZE_T compressedBufferSize, SIZE_T *compressedDataSize) = 0;
    virtual HRESULT WINAPI DecompressBuffer(const void *compressedData, SIZE_T compressedDataSize,
                                            void *uncompressedBuffer, SIZE_T uncompressedBufferSize,
                                            SIZE_T *uncompressedDataSize) = 0;
    virtual SIZE_T  WINAPI CompressBufferBound(SIZE_T uncompressedDataSize) = 0;
};

struct IDStorageCustomDecompressionQueue : tt::IUnknown {
    virtual HANDLE  WINAPI GetEvent() = 0;
    virtual HRESULT WINAPI GetRequests(UINT32 maxRequests, DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST *requests,
                                       UINT32 *numRequests) = 0;
    virtual HRESULT WINAPI SetRequestResults(UINT32 numResults,
                                             const DSTORAGE_CUSTOM_DECOMPRESSION_RESULT *results) = 0;
};

struct IDStorageCustomDecompressionQueue1 : IDStorageCustomDecompressionQueue {
    virtual HRESULT WINAPI GetRequests1(UINT32 flags, UINT32 maxRequests,
                                        DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST *requests,
                                        UINT32 *numRequests) = 0;
};

/* ---- Global Configuration & Active Counters ---- */

struct GlobalState {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    DSTORAGE_CONFIGURATION1 cfg = {};
    INT32 decomp_threads = 0;
    UINT32 debug_flags = 0;
    UINT32 staging_size = 32u * 1024u * 1024u;
    uint32_t active_files = 0;
    uint32_t active_queues = 0;
};

static GlobalState g_state;
static GlobalState &gstate() { return g_state; }

[[gnu::noinline, gnu::cold]] static uint32_t ds_hw_threads_slow()
{
    long c = sysconf(_SC_NPROCESSORS_ONLN);
    return c > 1 ? (uint32_t)c : 1u;
}

static inline uint32_t cpu_decomp_threads()
{
    INT32 n = __atomic_load_n(&gstate().decomp_threads, __ATOMIC_ACQUIRE);
    if (n > 0) return (uint32_t)n;
    static std::atomic<uint32_t> s_hw{0};
    uint32_t hw = s_hw.load(std::memory_order_acquire);
    if (__builtin_expect(hw == 0, 0)) {
        hw = ds_hw_threads_slow();
        s_hw.store(hw, std::memory_order_release);
    }
    return hw;
}

/* Fallible RAII byte buffer (never aborts on OOM under -fno-exceptions) */
struct DsBuf {
    uint8_t *ptr = nullptr;
    size_t   len = 0;
    size_t   cap = 0;

    DsBuf() = default;
    ~DsBuf() { reset(); }
    DsBuf(const DsBuf &) = delete;
    DsBuf &operator=(const DsBuf &) = delete;
    DsBuf(DsBuf &&o) noexcept : ptr(o.ptr), len(o.len), cap(o.cap) { o.ptr = nullptr; o.len = 0; o.cap = 0; }
    DsBuf &operator=(DsBuf &&o) noexcept
    {
        if (this != &o) { reset(); ptr = o.ptr; len = o.len; cap = o.cap; o.ptr = nullptr; o.len = 0; o.cap = 0; }
        return *this;
    }
    void reset() { if (ptr) { tt_heap_free(ptr); ptr = nullptr; } len = 0; cap = 0; }
    void trim(size_t max_keep) { if (cap > max_keep) reset(); else len = 0; }
    bool alloc(size_t n)
    {
        reset();
        if (n == 0) return true;
        uint8_t *p = static_cast<uint8_t *>(tt_heap_alloc(n, false));
        if (!p) return false;
        ptr = p;
        len = n;
        cap = n;
        return true;
    }
    bool ensure(size_t n)
    {
        if (n == 0) { len = 0; return true; }
        if (ptr && cap >= n) { len = n; return true; }
        return alloc(n);
    }
};

/* ---- Real Linux io_uring Batched File Read Engine (with automatic pread fallback) ---- */

struct DsReadJob {
    int fd;
    uint64_t off;
    uint8_t *dst;
    uint32_t len;
    uint32_t done;
    HRESULT hr;
};

class DsUring {
    int fd_ = -1;
    uint8_t *sq_ptr_ = nullptr;
    size_t sq_sz_ = 0;
    uint8_t *cq_ptr_ = nullptr;
    size_t cq_sz_ = 0;
    io_uring_sqe *sqes_ = nullptr;
    size_t sqes_sz_ = 0;
    bool single_mmap_ = false;

    unsigned *sq_head_ = nullptr;
    unsigned *sq_tail_ = nullptr;
    unsigned  sq_mask_ = 0;
    unsigned  sq_entries_ = 0;
    unsigned *sq_array_ = nullptr;

    unsigned *cq_head_ = nullptr;
    unsigned *cq_tail_ = nullptr;
    unsigned  cq_mask_ = 0;
    io_uring_cqe *cqes_ = nullptr;

    std::vector<size_t> active_;
    std::vector<size_t> retry_;
    std::vector<size_t> next_active_;

public:
    bool init(uint32_t entries = 128)
    {
        if (fd_ >= 0) return true;
        const char *env = getenv("TITANIA_IO_URING");
        if (env && !strcmp(env, "0")) return false;

        io_uring_params p = {};
        int fd = (int)syscall(SYS_io_uring_setup, entries, &p);
        if (fd < 0) return false; /* ENOSYS / EPERM / EINVAL -> clean pread fallback */
        (void)fcntl(fd, F_SETFD, FD_CLOEXEC);

        size_t sq_sz = (size_t)p.sq_off.array + (size_t)p.sq_entries * sizeof(unsigned);
        size_t cq_sz = (size_t)p.cq_off.cqes + (size_t)p.cq_entries * sizeof(io_uring_cqe);
        bool single = (p.features & IORING_FEAT_SINGLE_MMAP) != 0;
        if (single && cq_sz > sq_sz) sq_sz = cq_sz;
        size_t sqes_sz = (size_t)p.sq_entries * sizeof(io_uring_sqe);

        uint8_t *sq = (uint8_t *)mmap(nullptr, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
        uint8_t *cq = single ? sq : (uint8_t *)mmap(nullptr, cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_CQ_RING);
        io_uring_sqe *sqes = (io_uring_sqe *)mmap(nullptr, sqes_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
        if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED) {
            if (sqes != MAP_FAILED) munmap(sqes, sqes_sz);
            if (!single && cq != MAP_FAILED) munmap(cq, cq_sz);
            if (sq != MAP_FAILED) munmap(sq, sq_sz);
            close(fd);
            return false;
        }
        {
            tt::NoStop ns;
            fd_ = fd;
            sq_ptr_ = sq; sq_sz_ = sq_sz;
            cq_ptr_ = cq; cq_sz_ = cq_sz;
            sqes_ = sqes; sqes_sz_ = sqes_sz;
            single_mmap_ = single;
        }
        sq_head_ = (unsigned *)(sq + p.sq_off.head);
        sq_tail_ = (unsigned *)(sq + p.sq_off.tail);
        sq_mask_ = *(unsigned *)(sq + p.sq_off.ring_mask);
        sq_entries_ = p.sq_entries;
        sq_array_ = (unsigned *)(sq + p.sq_off.array);
        cq_head_ = (unsigned *)(cq + p.cq_off.head);
        cq_tail_ = (unsigned *)(cq + p.cq_off.tail);
        cq_mask_ = *(unsigned *)(cq + p.cq_off.ring_mask);
        cqes_ = (io_uring_cqe *)(cq + p.cq_off.cqes);
        return true;
    }

    void destroy()
    {
        io_uring_sqe *sqes; size_t sqes_sz;
        uint8_t *cq, *sq; size_t cq_sz, sq_sz;
        bool single; int fd;
        auto detach = [&] {
            sqes = sqes_; sqes_sz = sqes_sz_; sqes_ = nullptr;
            single = single_mmap_;
            cq = cq_ptr_; cq_sz = cq_sz_; cq_ptr_ = nullptr;
            sq = sq_ptr_; sq_sz = sq_sz_; sq_ptr_ = nullptr;
            fd = fd_; fd_ = -1;
        };
        if (tt_unwind_ending) detach();
        else { tt::NoStop ns; detach(); }
        if (sqes) munmap(sqes, sqes_sz);
        if (!single && cq) munmap(cq, cq_sz);
        if (sq) munmap(sq, sq_sz);
        if (fd >= 0) close(fd);
    }

    ~DsUring() { destroy(); }

    bool ready() const { return fd_ >= 0; }
    uint32_t capacity() const { return sq_entries_ ? sq_entries_ : 64u; }

    static void pread_job(DsReadJob &j)
    {
        if (j.off > (uint64_t)INT64_MAX || j.len > (uint64_t)INT64_MAX - j.off) {
            j.hr = E_DS_END_OF_FILE;
            return;
        }
        while (j.done < j.len) {
            uint64_t pos = j.off + j.done;
            ssize_t r;
            do { r = pread(j.fd, j.dst + j.done, j.len - j.done, (off_t)pos); }
            while (r < 0 && errno == EINTR);
            if (r == 0) { j.hr = E_DS_END_OF_FILE; return; }
            if (r < 0) { j.hr = (errno == EFAULT) ? E_DS_ACCESS_VIOLATION : hr_from_win32(tt_errno_to_win(errno)); return; }
            j.done += (uint32_t)r;
        }
        j.hr = S_OK;
    }

    void read_batch(DsReadJob *jobs, size_t count)
    {
        if (!count) return;
        if (fd_ < 0 || !tt::try_vec_grow(active_, count)) {
            for (size_t i = 0; i < count; i++) pread_job(jobs[i]);
            return;
        }

        /* Process jobs in chunks bounded by sq_entries_; handle short reads/EINTR/EOF cleanly */
        active_.clear();
        for (size_t i = 0; i < count; i++) {
            if (jobs[i].off > (uint64_t)INT64_MAX || jobs[i].len > (uint64_t)INT64_MAX - jobs[i].off) {
                jobs[i].hr = E_DS_END_OF_FILE;
                continue;
            }
            if (jobs[i].done < jobs[i].len) active_.push_back(i);
            else jobs[i].hr = S_OK;
        }

        while (!active_.empty()) {
            size_t batch = active_.size() < sq_entries_ ? active_.size() : (size_t)sq_entries_;
            if (!tt::try_vec_grow(retry_, batch)) {
                for (size_t i = 0; i < active_.size(); i++) {
                    DsReadJob &j = jobs[active_[i]];
                    if (j.done < j.len && j.hr == E_DS_PENDING) pread_job(j);
                }
                active_.clear();
                return;
            }
            unsigned tail = *sq_tail_;
            for (size_t k = 0; k < batch; k++) {
                DsReadJob &j = jobs[active_[k]];
                unsigned idx = tail & sq_mask_;
                io_uring_sqe *sqe = &sqes_[idx];
                memset(sqe, 0, sizeof *sqe);
                sqe->opcode = IORING_OP_READ;
                sqe->flags = 0u; /* let io_uring serve page-cache hits inline and auto-offload misses to io-wq */
                sqe->fd = j.fd;
                sqe->off = j.off + j.done;
                sqe->addr = (uint64_t)(uintptr_t)(j.dst + j.done);
                sqe->len = j.len - j.done;
                sqe->user_data = (uint64_t)active_[k];
                sq_array_[idx] = idx;
                tail++;
            }
            __atomic_store_n(sq_tail_, tail, __ATOMIC_RELEASE);

            size_t completed = 0;
            bool ring_broken = false;
            retry_.clear();

            auto drain_cqes = [&]() {
                unsigned head = *cq_head_;
                unsigned ctail = __atomic_load_n(cq_tail_, __ATOMIC_ACQUIRE);
                while (head != ctail) {
                    io_uring_cqe cqe = cqes_[head & cq_mask_];
                    head++;
                    completed++;
                    size_t ji = (size_t)cqe.user_data;
                    if (ji >= count) continue;
                    DsReadJob &j = jobs[ji];
                    if (cqe.res > 0) {
                        uint32_t got = (uint32_t)cqe.res;
                        if (got > j.len - j.done) got = j.len - j.done;
                        j.done += got;
                        if (j.done < j.len) retry_.push_back(ji);
                        else j.hr = S_OK;
                    } else if (cqe.res == 0) {
                        j.hr = E_DS_END_OF_FILE;
                    } else if (cqe.res == -EINTR || cqe.res == -EAGAIN) {
                        retry_.push_back(ji);
                    } else {
                        j.hr = (cqe.res == -EFAULT) ? E_DS_ACCESS_VIOLATION : hr_from_win32(tt_errno_to_win(-cqe.res));
                    }
                }
                __atomic_store_n(cq_head_, head, __ATOMIC_RELEASE);
            };

            while (completed < batch) {
                unsigned unsubmitted = tail - __atomic_load_n(sq_head_, __ATOMIC_ACQUIRE);
                unsigned need = (unsigned)(batch - completed);
                int r = (int)syscall(SYS_io_uring_enter, fd_, unsubmitted, need,
                                     IORING_ENTER_GETEVENTS, nullptr, 0);
                drain_cqes();
                if (r < 0) {
                    int e = errno;
                    if (e == EINTR || e == EAGAIN || e == EBUSY) continue;
                    ring_broken = true;
                    break;
                }
            }

            if (ring_broken) {
                destroy();
                for (size_t i = 0; i < active_.size(); i++) {
                    DsReadJob &j = jobs[active_[i]];
                    if (j.done < j.len && j.hr == E_DS_PENDING) pread_job(j);
                }
                active_.clear();
                return;
            }

            if (retry_.empty() && batch == active_.size()) {
                active_.clear();
                break;
            }
            size_t next_n = retry_.size() + (active_.size() - batch);
            if (!tt::try_vec_grow(next_active_, next_n)) {
                for (size_t ji : retry_) {
                    DsReadJob &j = jobs[ji];
                    if (j.done < j.len && j.hr == E_DS_PENDING) pread_job(j);
                }
                for (size_t k = batch; k < active_.size(); k++) {
                    DsReadJob &j = jobs[active_[k]];
                    if (j.done < j.len && j.hr == E_DS_PENDING) pread_job(j);
                }
                active_.clear();
                return;
            }
            next_active_.clear();
            for (size_t ji : retry_) next_active_.push_back(ji);
            for (size_t k = batch; k < active_.size(); k++) next_active_.push_back(active_[k]);
            active_.swap(next_active_);
        }
    }
};

/* ---- IDStorageFile ---- */

static void WINAPI __attribute__((noinline, cold)) ds_close_fd_ms(int fd) { close(fd); }

class DsFile final : public tt::LiveCom<DsFile, IDStorageFile> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    int fd_ = -1;
    uint32_t inflight_ = 0;
    bool closed_ = false;
    bool counted_ = false;
    std::u16string win_path_;

public:
    DsFile(int fd, std::u16string path) : fd_(fd), win_path_(std::move(path))
    {
        tt::SysvScopedLock l(gstate().lock);
        gstate().active_files++;
        counted_ = true;
    }

    ~DsFile()
    {
        Close();
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override;

    void WINAPI Close() override
    {
        int to_close = -1;
        bool dec_global = false;
        {
            tt::ScopedLock l(lock_);
            if (!closed_) {
                closed_ = true;
                dec_global = counted_;
                counted_ = false;
            }
            if (inflight_ == 0 && fd_ >= 0) {
                to_close = fd_;
                fd_ = -1;
            }
        }
        if (to_close >= 0) ds_close_fd_ms(to_close);
        if (dec_global) {
            tt::ScopedLock gl(gstate().lock);
            if (gstate().active_files > 0) gstate().active_files--;
        }
    }

    HRESULT WINAPI GetFileInformation(DS_BY_HANDLE_FILE_INFORMATION *info) override
    {
        if (!tt_probe_write_obj(info)) return E_POINTER;
        int fd = acquire_fd();
        if (fd < 0) return E_DS_FILE_NOT_OPEN;
        struct stat st = {};
        int r = fstat(fd, &st);
        int err = errno;
        release_fd();
        if (r != 0) return hr_from_win32(tt_errno_to_win(err));

        DS_BY_HANDLE_FILE_INFORMATION bi = {};
        bi.dwFileAttributes = S_ISDIR(st.st_mode) ? 0x10u /* DIRECTORY */ : 0x20u /* ARCHIVE */;
        bi.ftCreationTime   = tt_ft100_to_filetime<DS_FILETIME>(tt_file_stamp_ft100(st.st_ctim));
        bi.ftLastAccessTime = tt_ft100_to_filetime<DS_FILETIME>(tt_file_stamp_ft100(st.st_atim));
        bi.ftLastWriteTime  = tt_ft100_to_filetime<DS_FILETIME>(tt_file_stamp_ft100(st.st_mtim));
        bi.dwVolumeSerialNumber = (DWORD)st.st_dev;
        uint64_t fsz = st.st_size > 0 ? (uint64_t)st.st_size : 0u;
        bi.nFileSizeHigh = (DWORD)(fsz >> 32);
        bi.nFileSizeLow  = (DWORD)(fsz & 0xFFFFFFFFu);
        bi.nNumberOfLinks = (DWORD)st.st_nlink;
        uint64_t ino = (uint64_t)st.st_ino;
        bi.nFileIndexHigh = (DWORD)(ino >> 32);
        bi.nFileIndexLow  = (DWORD)(ino & 0xFFFFFFFFu);
        if (!tt_probe_poke_copy(info, &bi, sizeof bi)) return E_POINTER;
        return S_OK;
    }

    int acquire_fd()
    {
        tt::SysvScopedLock l(lock_);
        if (closed_ || fd_ < 0) return -1;
        inflight_++;
        return fd_;
    }

    void release_fd()
    {
        int to_close = -1;
        {
            tt::SysvScopedLock l(lock_);
            if (inflight_ > 0) inflight_--;
            if (closed_ && inflight_ == 0 && fd_ >= 0) {
                to_close = fd_;
                fd_ = -1;
            }
        }
        if (to_close >= 0) ds_close_fd_ms(to_close);
    }

    void release_fd_plain()
    {
        int to_close = -1;
        {
            tt::PlainLock l(lock_);
            if (inflight_ > 0) inflight_--;
            if (closed_ && inflight_ == 0 && fd_ >= 0) {
                to_close = fd_;
                fd_ = -1;
            }
        }
        if (to_close >= 0) ds_close_fd_ms(to_close);
    }

    void copy_filename(WCHAR dst[260]) const
    {
        memset(dst, 0, 260 * sizeof(WCHAR));
        size_t n = win_path_.size() < 259 ? win_path_.size() : 259;
        if (n) memcpy(dst, win_path_.data(), n * sizeof(WCHAR));
    }
};

/* ---- IDStorageStatusArray ---- */

class DsStatusArray final : public tt::LiveCom<DsStatusArray, IDStorageStatusArray> {
    struct alignas(64) Slot {
        uint8_t pending; /* 0 = complete, 1 = pending (zero-inited to complete + S_OK) */
        HRESULT hr;
    };
    static_assert(sizeof(Slot) == 64 && alignof(Slot) == 64);
    Slot *slots_ = nullptr;
    UINT32 cap_ = 0;

    DsStatusArray(Slot *slots, UINT32 cap) : slots_(slots), cap_(cap) {}

public:
    static DsStatusArray *create(UINT32 cap)
    {
        if (cap == 0) return nullptr;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cap, sizeof(Slot), &bytes) || !tt::can_alloc_hw(bytes)) return nullptr;
        void *raw = nullptr;
        if (posix_memalign(&raw, alignof(Slot), bytes) != 0 || !raw) return nullptr;
        memset(raw, 0, bytes);
        Slot *p = static_cast<Slot *>(raw);
        DsStatusArray *sa = new (std::nothrow) DsStatusArray(p, cap);
        if (!sa) { free(p); return nullptr; }
        return sa;
    }

    ~DsStatusArray() { free(slots_); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override;

    bool WINAPI IsComplete(UINT32 index) override
    {
        if (index >= cap_) return false;
        return __atomic_load_n(&slots_[index].pending, __ATOMIC_ACQUIRE) == 0;
    }

    HRESULT WINAPI GetHResult(UINT32 index) override
    {
        if (index >= cap_) return E_DS_INDEX_BOUND;
        if (__atomic_load_n(&slots_[index].pending, __ATOMIC_ACQUIRE) != 0) return E_DS_PENDING;
        return __atomic_load_n(&slots_[index].hr, __ATOMIC_ACQUIRE);
    }

    UINT32 capacity() const { return cap_; }

    void mark_pending(UINT32 index)
    {
        if (index >= cap_) return;
        __atomic_store_n(&slots_[index].hr, S_OK, __ATOMIC_RELAXED);
        __atomic_store_n(&slots_[index].pending, 1u, __ATOMIC_RELEASE);
    }

    void complete(UINT32 index, HRESULT hr)
    {
        if (index >= cap_) return;
        __atomic_store_n(&slots_[index].hr, hr, __ATOMIC_RELAXED);
        __atomic_store_n(&slots_[index].pending, 0u, __ATOMIC_RELEASE);
    }
};

/* ---- IDStorageCompressionCodec (GDeflate) ---- */

class DsGDeflateCodec final : public tt::Com<DsGDeflateCodec, IDStorageCompressionCodec> {
    uint32_t num_threads_;

public:
    explicit DsGDeflateCodec(UINT32 threads) : num_threads_(threads ? threads : cpu_decomp_threads()) {}

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override;

    HRESULT WINAPI TT_NOSP CompressBuffer(const void *uncompressedData, SIZE_T uncompressedDataSize,
                                          INT32 compressionSetting, void *compressedBuffer,
                                          SIZE_T compressedBufferSize, SIZE_T *compressedDataSize) override;

    HRESULT WINAPI TT_NOSP DecompressBuffer(const void *compressedData, SIZE_T compressedDataSize,
                                            void *uncompressedBuffer, SIZE_T uncompressedBufferSize,
                                            SIZE_T *uncompressedDataSize) override;

    SIZE_T WINAPI CompressBufferBound(SIZE_T uncompressedDataSize) override
    {
        return tt_gdeflate::compress_bound(uncompressedDataSize);
    }
};

/* ---- IDStorageCustomDecompressionQueue / 1 ---- */

class DsCustomDecompQueue final : public IDStorageCustomDecompressionQueue1 {
    static constexpr size_t kMaxPooledJobs = 256u;

    struct Job {
        DsCustomDecompQueue *owner = nullptr;
        DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST req = {};
        DsBuf owned_src;
        DsBuf owned_dst;
        bool dequeued = false;
        bool done = false;
        HRESULT hr = E_DS_PENDING;
        uint32_t refs = 2; /* 1 for queue waiter, 1 for map while pending/in-flight */
        Job() { memset(&req, 0, sizeof req); }

        void release()
        {
            if (__atomic_sub_fetch(&refs, 1u, __ATOMIC_ACQ_REL) == 0) {
                DsCustomDecompQueue *q = owner;
                if (q) q->recycle_job(this);
                else delete this;
            }
        }
    };

    tt::IUnknown *owner_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t wait_cv_;
    HANDLE ev_handle_ = nullptr;
    tt_object *ev_obj_ = nullptr;
    uint64_t next_id_ = 0;
    std::deque<Job *> pending_;
    std::unordered_map<uint64_t, Job *> inflight_;
    size_t pending_cnt_ = 0;
    size_t inflight_cnt_ = 0;
    uint8_t ev_signaled_ = 0;
    void sync_counts_locked()
    {
        __atomic_store_n(&pending_cnt_, pending_.size(), __ATOMIC_RELEASE);
        __atomic_store_n(&inflight_cnt_, inflight_.size(), __ATOMIC_RELEASE);
    }
    std::vector<Job *> job_pool_;
    bool destroying_ = false;

    Job *acquire_job_locked()
    {
        Job *j = nullptr;
        if (!job_pool_.empty()) {
            j = job_pool_.back();
            job_pool_.pop_back();
            memset(&j->req, 0, sizeof j->req);
            j->dequeued = false;
            j->done = false;
            j->hr = E_DS_PENDING;
            j->refs = 2;
        } else {
            j = new (std::nothrow) Job();
            if (j) j->owner = this;
        }
        return j;
    }

    void recycle_job(Job *j)
    {
        j->owned_src.reset();
        j->owned_dst.reset();
        tt::SysvScopedLock l(lock_);
        if (!destroying_ && job_pool_.size() < kMaxPooledJobs &&
            tt::try_vec_grow(job_pool_, job_pool_.size() + 1u)) {
            job_pool_.push_back(j);
            return;
        }
        l.unlock();
        delete j;
    }

    void ensure_event_locked()
    {
        if (ev_handle_) return;
        auto ce = k32_create_event();
        HANDLE h = ce ? ce(nullptr, TRUE, FALSE, nullptr) : nullptr;
        if (h) {
            ev_handle_ = h;
            ev_obj_ = tt_handle_get(h, TT_OBJ_EVENT);
        }
    }

public:
    struct BatchItem {
        UINT8 fmt = 0;
        DsBuf owned_src;
        const void *src_ptr = nullptr;
        uint64_t src_sz = 0;
        DsBuf owned_dst;
        bool has_owned_dst = false;
        void *dst_ptr = nullptr;
        uint64_t dst_sz = 0;
        HRESULT hr = E_DS_PENDING;
    };

    explicit DsCustomDecompQueue(tt::IUnknown *owner) : owner_(owner)
    {
        pthread_condattr_t a;
        pthread_condattr_init(&a);
        pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
        pthread_cond_init(&wait_cv_, &a);
        pthread_condattr_destroy(&a);
    }

    ~DsCustomDecompQueue()
    {
        {
            tt::SysvScopedLock l(lock_);
            destroying_ = true;
            pending_.clear();
            for (auto &kv : inflight_) {
                Job *j = kv.second;
                if (j) {
                    j->owner = nullptr;
                    if (__atomic_sub_fetch(&j->refs, 1u, __ATOMIC_ACQ_REL) == 0) delete j;
                }
            }
            inflight_.clear();
            sync_counts_locked();
            for (Job *j : job_pool_) delete j;
            job_pool_.clear();
        }
        if (ev_handle_) { tt_handle_close_if(ev_handle_, ev_obj_); ev_handle_ = nullptr; }
        if (ev_obj_) { tt_object_release(ev_obj_); ev_obj_ = nullptr; }
        pthread_cond_destroy(&wait_cv_);
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
    ULONG   WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG   WINAPI Release() override { return owner_->Release(); }

    HANDLE WINAPI GetEvent() override
    {
        HANDLE src = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            ensure_event_locked();
            src = ev_handle_;
        }
        if (!src) return nullptr;
        HANDLE dup = nullptr;
        if (tt_duplicate_handle_internal((HANDLE)(INT_PTR)-1, src, (HANDLE)(INT_PTR)-1, &dup, 0, FALSE, 2u /* DUPLICATE_SAME_ACCESS */))
            return dup;
        return nullptr;
    }

    HRESULT WINAPI TT_NOSP GetRequests(UINT32 maxRequests, DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST *requests,
                                       UINT32 *numRequests) override;

    [[gnu::noinline]] HRESULT WINAPI get_requests1_drain_ms(bool want_custom, bool want_builtin, UINT32 maxRequests,
                                                              DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST *requests,
                                                              UINT32 *numRequests);

    [[gnu::noinline]] HRESULT WINAPI get_requests1_ms(UINT32 flags, UINT32 maxRequests,
                                                        DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST *requests,
                                                        UINT32 *numRequests);

    HRESULT WINAPI TT_NOSP GetRequests1(UINT32 flags, UINT32 maxRequests,
                                        DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST *requests,
                                        UINT32 *numRequests) override;

    [[gnu::noinline, gnu::cold]] void WINAPI set_request_results_paused_ms(
        const DSTORAGE_CUSTOM_DECOMPRESSION_RESULT *chunk, UINT32 take, int pause_ms)
    {
        bool any_inflight = false;
        {
            tt::SysvScopedLock l(lock_);
            any_inflight = !inflight_.empty();
        }
        if (!any_inflight) return;
        for (UINT32 i = 0; i < take; ++i) {
            const auto &res = chunk[i];
            Job *j = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                auto it = inflight_.find(res.Id);
                if (it != inflight_.end()) {
                    j = it->second;
                    inflight_.erase(it);
                    sync_counts_locked();
                    /* done before lock_ goes: this thread may be terminated or suspended right there, and wake_waiters no longer
                     * finds the request (bug: Close waited for ever) */
                    j->hr = res.Result;
                    j->done = true;
                    pthread_cond_broadcast(&wait_cv_);
                }
            }
            usleep((useconds_t)pause_ms * 1000u);
            if (j) j->release();
        }
    }

    [[gnu::noinline]] HRESULT WINAPI set_request_results_ms(UINT32 numResults,
                                                            const DSTORAGE_CUSTOM_DECOMPRESSION_RESULT *results)
    {
        DSTORAGE_CUSTOM_DECOMPRESSION_RESULT chunk[64];
        const int pause_ms = __atomic_load_n(&tt_ds_result_pause_ms, __ATOMIC_RELAXED);
        for (UINT32 off = 0; off < numResults; ) {
            UINT32 take = std::min<UINT32>(numResults - off, (UINT32)(sizeof(chunk) / sizeof(chunk[0])));
            if (!tt_probe_peek_copy(chunk, results + off, (size_t)take * sizeof(*results))) return E_POINTER;
            off += take;
            if (__builtin_expect(pause_ms == 0, 1)) {
                Job *done_jobs[64];
                UINT32 ndone = 0;
                {
                    tt::SysvScopedLock l(lock_);
                    if (inflight_.empty()) continue;
                    for (UINT32 i = 0; i < take; ++i) {
                        auto it = inflight_.find(chunk[i].Id);
                        if (it != inflight_.end()) {
                            Job *j = it->second;
                            inflight_.erase(it);
                            j->hr = chunk[i].Result;
                            j->done = true;
                            done_jobs[ndone++] = j;
                        }
                    }
                    if (ndone > 0) {
                        sync_counts_locked();
                        pthread_cond_broadcast(&wait_cv_);
                    }
                }
                for (UINT32 i = 0; i < ndone; ++i) done_jobs[i]->release();
            } else {
                set_request_results_paused_ms(chunk, take, pause_ms);
            }
        }
        return S_OK;
    }

    HRESULT WINAPI SetRequestResults(UINT32 numResults,
                                     const DSTORAGE_CUSTOM_DECOMPRESSION_RESULT *results) override
    {
        if (numResults == 0) return S_OK;
        if (!tt_probe_read_array(results, numResults, sizeof(*results))) return E_POINTER;
        if (__builtin_expect(__atomic_load_n(&inflight_cnt_, __ATOMIC_ACQUIRE) == 0, 0)) return S_OK;
        return set_request_results_ms(numResults, results);
    }

    /* a queue closes: its thread in submit_batch_and_wait looks at its abort_flag, which is set already */
    void wake_waiters()
    {
        tt::SysvScopedLock l(lock_);
        pthread_cond_broadcast(&wait_cv_);
    }

    /* Submit a batch of custom decompression requests under one lock + one event signal,
     * allowing multi-threaded guest decompression pools to dequeue >1 request concurrently. */
    void submit_batch_and_wait(BatchItem *items, size_t count, const bool *abort_flag)
    {
        if (count == 0) return;
        Job *sbo_jobs[128];
        std::unique_ptr<Job *[]> heap_jobs;
        Job **jobs = sbo_jobs;
        if (count > 128u) {
            heap_jobs.reset(new (std::nothrow) Job *[count]());
            if (!heap_jobs) {
                for (size_t i = 0; i < count; i++) items[i].hr = E_OUTOFMEMORY;
                return;
            }
            jobs = heap_jobs.get();
        }
        size_t enqueued = 0;
        {
            tt::SysvScopedLock l(lock_);
            ensure_event_locked();
            for (size_t i = 0; i < count; i++) {
                Job *j = acquire_job_locked();
                if (!j) {
                    items[i].hr = E_OUTOFMEMORY;
                    jobs[i] = nullptr;
                    continue;
                }
                size_t map_need = 0, deq_need = 0, total_need = 0;
                if (!tt::hash_insert_probe_bytes(inflight_, &map_need) ||
                    !tt::deque_push_probe_bytes(pending_, 1u, &deq_need) ||
                    !tt::checked_add(map_need, deq_need, &total_need) ||
                    !tt::try_alloc_probe(total_need)) {
                    if (!destroying_ && job_pool_.size() < kMaxPooledJobs && job_pool_.size() < job_pool_.capacity())
                        job_pool_.push_back(j);
                    else
                        delete j;
                    items[i].hr = E_OUTOFMEMORY;
                    jobs[i] = nullptr;
                    continue;
                }
                j->owned_src = std::move(items[i].owned_src);
                if (items[i].has_owned_dst) j->owned_dst = std::move(items[i].owned_dst);
                if (++next_id_ == 0) ++next_id_;
                uint64_t id = next_id_;
                j->req.Id = id;
                j->req.CompressionFormat = items[i].fmt;
                j->req.Flags = 0;
                j->req.SrcSize = items[i].src_sz;
                j->req.SrcBuffer = items[i].src_ptr;
                j->req.DstSize = items[i].dst_sz;
                j->req.DstBuffer = items[i].dst_ptr;
                inflight_[id] = j;
                pending_.push_back(j);
                jobs[i] = j;
                enqueued++;
            }
            sync_counts_locked();
            if (enqueued > 0 && ev_obj_) {
                __atomic_store_n(&ev_signaled_, (uint8_t)1, __ATOMIC_RELEASE);
                tt_event_set(ev_obj_);
            }

            /* Wait under lock_ until all enqueued jobs complete or queue aborts */
            size_t rem = enqueued;
            while (rem > 0) {
                if ((abort_flag && __atomic_load_n(abort_flag, __ATOMIC_ACQUIRE)) ||
                    tt_process_only_exiter() || tt_process_is_terminating()) {
                    break;
                }
                tt_cond_wait_look(&wait_cv_, &lock_);   /* wake_waiters: the queue closes */
                rem = 0;
                for (size_t i = 0; i < count; i++) {
                    if (jobs[i] && !jobs[i]->done) rem++;
                }
            }

            /* Harvest completed results and reclaim any non-dequeued jobs on abort */
            bool any_reclaimed = false;
            for (size_t i = 0; i < count; i++) {
                Job *j = jobs[i];
                if (!j) continue;
                if (j->done) {
                    items[i].hr = j->hr;
                    if (items[i].has_owned_dst) items[i].owned_dst = std::move(j->owned_dst);
                } else {
                    items[i].hr = hr_from_win32(995u /* ERROR_OPERATION_ABORTED */);
                    if (!j->dequeued) {
                        auto it = inflight_.find(j->req.Id);
                        if (it != inflight_.end()) {
                            Job *ej = it->second;
                            inflight_.erase(it);
                            /* jobs[i] holds the caller ref (refs 2 -> 1); final release runs off-lock below. */
                            __atomic_sub_fetch(&ej->refs, 1u, __ATOMIC_ACQ_REL);
                        }
                        any_reclaimed = true;
                    }
                }
            }
            if (any_reclaimed) {
                if (!pending_.empty()) {
                    size_t w = 0;
                    for (size_t k = 0; k < pending_.size(); k++) {
                        Job *pj = pending_[k];
                        if (inflight_.find(pj->req.Id) != inflight_.end()) pending_[w++] = pj;
                    }
                    pending_.resize(w);
                    if (pending_.empty() && ev_obj_) {
                        tt_event_reset(ev_obj_);
                        __atomic_store_n(&ev_signaled_, (uint8_t)0, __ATOMIC_RELEASE);
                    }
                }
                sync_counts_locked();
            }
        }
        for (size_t i = 0; i < count; i++) {
            if (jobs[i]) jobs[i]->release();
        }
    }

    /* Single-item helper backed by submit_batch_and_wait */
    HRESULT submit_and_wait(UINT8 fmt, DsBuf &&src_owner, const void *src_ptr, uint64_t src_sz,
                            DsBuf *dst_inout, void *dst_ptr, uint64_t dst_sz, const bool *abort_flag)
    {
        BatchItem item;
        item.fmt = fmt;
        item.owned_src = std::move(src_owner);
        item.src_ptr = src_ptr;
        item.src_sz = src_sz;
        if (dst_inout) {
            item.owned_dst = std::move(*dst_inout);
            item.has_owned_dst = true;
        }
        item.dst_ptr = dst_ptr;
        item.dst_sz = dst_sz;
        submit_batch_and_wait(&item, 1u, abort_flag);
        if (dst_inout && item.hr >= 0) *dst_inout = std::move(item.owned_dst);
        return item.hr;
    }
};

/* ---- D3D12 Upload Engine (Worker-thread-only, off-lock under tt::AppCall) ---- */

class DsD3D12Uploader {
public:
    static constexpr uint32_t kRingSlots = 2u;

private:
    struct RingSlot {
        tt::IUnknown *ca = nullptr;
        tt::IUnknown *staging = nullptr;
        void *mapped = nullptr;
        uint64_t cap = 0;
        uint64_t fence_val = 0;
    };

    tt::IUnknown *dev_ = nullptr;
    tt::IUnknown *cq_ = nullptr;
    tt::IUnknown *cl_ = nullptr;
    tt::IUnknown *fence_ = nullptr;
    RingSlot slots_[kRingSlots];
    uint32_t cur_slot_ = 0;
    uint64_t staging_used_ = 0;
    uint64_t fence_val_ = 0;
    uint64_t completed_val_ = 0;
    HANDLE ev_ = nullptr;
    bool inited_ = false;
    bool cmd_open_ = false;
    DsBuf fp_scratch_;

    [[gnu::noinline, gnu::cold]] static DWORD gpu_wait_ms_slow()
    {
        const char *h = getenv("TITANIA_TEST_HOOKS");
        const char *m = getenv("TT_TEST_DS_GPU_WAIT_MS");
        int v = (h && h[0] == '1' && m) ? atoi(m) : 0;
        return v > 0 ? (DWORD)v : 30000u;
    }

    static DWORD gpu_wait_ms()
    {
        static std::atomic<DWORD> s_ms{ 0 };
        DWORD ms = s_ms.load(std::memory_order_acquire);
        if (__builtin_expect(ms == 0, 0)) {
            ms = gpu_wait_ms_slow();
            s_ms.store(ms, std::memory_order_release);
        }
        return ms;
    }

    bool ensure_init()
    {
        if (inited_) return cq_ != nullptr;
        inited_ = true;
        auto create_cq = (HRESULT (WINAPI *)(tt::IUnknown *, const DS_D3D12_COMMAND_QUEUE_DESC *, const GUID *, void **))com_vslot(dev_, 8);
        auto create_ca = (HRESULT (WINAPI *)(tt::IUnknown *, INT32, const GUID *, void **))com_vslot(dev_, 9, false);
        auto create_cl = (HRESULT (WINAPI *)(tt::IUnknown *, UINT32, INT32, tt::IUnknown *, tt::IUnknown *, const GUID *, void **))com_vslot(dev_, 12, false);
        auto create_fe = (HRESULT (WINAPI *)(tt::IUnknown *, UINT64, INT32, const GUID *, void **))com_vslot(dev_, 36, false);
        if (!create_cq || !create_ca || !create_cl || !create_fe) return false;

        INT32 list_type = 3; /* D3D12_COMMAND_LIST_TYPE_COPY */
        DS_D3D12_COMMAND_QUEUE_DESC qd = { list_type, 0, 0, 0 };
        HRESULT hr;
        tt::IUnknown *tmp = nullptr;
        GUID iid_cq = IID_ID3D12CommandQueue;
        { tt::AppCall app; hr = create_cq(dev_, &qd, &iid_cq, (void **)&tmp); }
        if (hr < 0 || !tmp) {
            tmp = nullptr;
            list_type = 0; /* fallback DIRECT */
            qd.Type = 0;
            { tt::AppCall app; hr = create_cq(dev_, &qd, &iid_cq, (void **)&tmp); }
        }
        if (hr < 0 || !tmp) return false;
        cq_ = tmp;

        GUID iid_ca = IID_ID3D12CommandAllocator;
        for (uint32_t s = 0; s < kRingSlots; s++) {
            tmp = nullptr;
            { tt::AppCall app; hr = create_ca(dev_, list_type, &iid_ca, (void **)&tmp); }
            if (hr < 0 || !tmp) { cleanup(); return false; }
            slots_[s].ca = tmp;
        }

        tmp = nullptr;
        GUID iid_cl = IID_ID3D12GraphicsCommandList;
        { tt::AppCall app; hr = create_cl(dev_, 0, list_type, slots_[0].ca, nullptr, &iid_cl, (void **)&tmp); }
        if (hr < 0 || !tmp) { cleanup(); return false; }
        cl_ = tmp;

        if (auto cl_close = (HRESULT (WINAPI *)(tt::IUnknown *))com_vslot(cl_, 9)) {
            tt::AppCall app;
            cl_close(cl_);
        }
        tmp = nullptr;
        GUID iid_fe = IID_ID3D12Fence;
        { tt::AppCall app; hr = create_fe(dev_, 0, 0, &iid_fe, (void **)&tmp); }
        if (hr < 0 || !tmp) { cleanup(); return false; }
        fence_ = tmp;

        auto ce = k32_create_event();
        ev_ = ce ? ce(nullptr, FALSE, FALSE, nullptr) : nullptr;
        if (!ev_) { cleanup(); return false; }
        return true;
    }

    tt::IUnknown *ensure_staging(RingSlot &slot, uint64_t bytes)
    {
        if (bytes == 0) bytes = 256;
        if (slot.staging && slot.cap >= bytes) return slot.staging;
        if (slot.staging) {
            if (slot.mapped) {
                slot.mapped = nullptr;
                unmap_staging(slot.staging);
            }
            tt::IUnknown *p = slot.staging;
            slot.staging = nullptr; slot.cap = 0;
            safe_guest_release(p);
        }
        auto create_res = (HRESULT (WINAPI *)(tt::IUnknown *, const DS_D3D12_HEAP_PROPERTIES *, INT32,
                                              const DS_D3D12_RESOURCE_DESC *, INT32, const void *,
                                              const GUID *, void **))com_vslot(dev_, 27);
        if (!create_res) return nullptr;

        /* Honor SetStagingBufferSize (split across ring slots so total staging matches configured budget). */
        uint64_t cfg_sz = __atomic_load_n(&gstate().staging_size, __ATOMIC_ACQUIRE);
        if (cfg_sz < 256ull) cfg_sz = 256ull;
        uint64_t slot_budget = (cfg_sz >= (2ull << 20)) ? (cfg_sz / kRingSlots) : cfg_sz;
        uint64_t alloc_sz = bytes > slot_budget ? bytes : slot_budget;
        DS_D3D12_HEAP_PROPERTIES hp = { 2 /* UPLOAD */, 0, 0, 1, 1 };
        DS_D3D12_RESOURCE_DESC rd = { 1 /* BUFFER */, 0, alloc_sz, 1, 1, 1, 0, { 1, 0 }, 1 /* ROW_MAJOR */, 0 };
        HRESULT hr;
        tt::IUnknown *tmp = nullptr;
        GUID iid_res = IID_ID3D12Resource;
        { tt::AppCall app; hr = create_res(dev_, &hp, 0, &rd, 0xAC3 /* GENERIC_READ */, nullptr, &iid_res, (void **)&tmp); }
        if ((hr < 0 || !tmp) && alloc_sz > bytes) {
            alloc_sz = (bytes < (1ull << 20) && alloc_sz > (1ull << 20)) ? (1ull << 20) : bytes;
            rd.Width = alloc_sz;
            tmp = nullptr;
            { tt::AppCall app; hr = create_res(dev_, &hp, 0, &rd, 0xAC3 /* GENERIC_READ */, nullptr, &iid_res, (void **)&tmp); }
            if ((hr < 0 || !tmp) && alloc_sz > bytes) {
                alloc_sz = bytes;
                rd.Width = alloc_sz;
                tmp = nullptr;
                { tt::AppCall app; hr = create_res(dev_, &hp, 0, &rd, 0xAC3 /* GENERIC_READ */, nullptr, &iid_res, (void **)&tmp); }
            }
        }
        if (hr < 0 || !tmp) return nullptr;
        slot.staging = tmp;
        slot.cap = alloc_sz;
        return slot.staging;
    }

    HRESULT wait_value(uint64_t target)
    {
        if (target == 0 || completed_val_ >= target) return S_OK;
        auto wfso = k32_wfso();
        if (!fence_ || !ev_ || !wfso)
            return E_FAIL;
        auto f_done = (UINT64 (WINAPI *)(tt::IUnknown *))com_vslot(fence_, 8);
        auto f_ev = (HRESULT (WINAPI *)(tt::IUnknown *, UINT64, HANDLE))com_vslot(fence_, 9, false);
        if (!f_done || !f_ev) return E_FAIL;
        uint64_t cur = 0;
        { tt::AppCall app; cur = f_done(fence_); }
        if (cur >= target) { completed_val_ = cur; return S_OK; }
        HRESULT hr;
        { tt::AppCall app; hr = f_ev(fence_, target, ev_); }
        if (hr < 0) return hr;
        struct timespec ts = {};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        const uint64_t deadline = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec +
                                  (uint64_t)gpu_wait_ms() * 1000000ull;
        for (;;) {
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t now = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
            if (now >= deadline) return hr_from_win32(1460u /* ERROR_TIMEOUT */);
            uint64_t rem_ms = (deadline - now + 999999ull) / 1000000ull;
            DWORD wr = wfso(ev_, rem_ms > 0x7FFFFFFFull ? 0x7FFFFFFFu : (DWORD)rem_ms);
            if (wr != 0u /* WAIT_OBJECT_0 */)
                return hr_from_win32(wr == 0x00000102u ? 1460u /* ERROR_TIMEOUT */ : 6u /* ERROR_INVALID_HANDLE */);
            { tt::AppCall app; cur = f_done(fence_); }
            if (cur >= target) { completed_val_ = cur; return S_OK; }
        }
    }

    HRESULT submit_async_impl()
    {
        auto cl_close = (HRESULT (WINAPI *)(tt::IUnknown *))com_vslot(cl_, 9);
        auto cq_exec  = (void (WINAPI *)(tt::IUnknown *, UINT32, tt::IUnknown **))com_vslot(cq_, 10);
        auto cq_sig   = (HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown *, UINT64))com_vslot(cq_, 14, false);
        if (!cl_close || !cq_exec || !cq_sig || !com_vslot(fence_, 8))
            return E_FAIL;

        HRESULT hr;
        { tt::AppCall app; hr = cl_close(cl_); }
        if (hr < 0) return hr;
        tt::IUnknown *lists[1] = { cl_ };
        { tt::AppCall app; cq_exec(cq_, 1, lists); }
        uint64_t val = ++fence_val_;
        { tt::AppCall app; hr = cq_sig(cq_, fence_, val); }
        if (hr < 0) { fence_val_--; return hr; }
        slots_[cur_slot_].fence_val = val;
        cur_slot_ = (cur_slot_ + 1u) % kRingSlots;
        return S_OK;
    }

    bool reset_cmd()
    {
        tt::IUnknown *ca = slots_[cur_slot_].ca;
        auto ca_reset = (HRESULT (WINAPI *)(tt::IUnknown *))com_vslot(ca, 8);
        auto cl_reset = (HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown *, tt::IUnknown *))com_vslot(cl_, 10);
        if (!ca_reset || !cl_reset) return false;
        HRESULT hr;
        { tt::AppCall app; hr = ca_reset(ca); }
        if (hr < 0) return false;
        { tt::AppCall app; hr = cl_reset(cl_, ca, nullptr); }
        return hr >= 0;
    }

    bool map_staging(tt::IUnknown *stg, void **ptr, uint64_t cap)
    {
        if (cap > SIZE_MAX) return false;
        auto fn_map = (HRESULT (WINAPI *)(tt::IUnknown *, UINT32, const DS_D3D12_RANGE *, void **))com_vslot(stg, 8);
        if (!fn_map) return false;
        DS_D3D12_RANGE r = { 0, 0 };
        void *p = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = fn_map(stg, 0, &r, &p); }
        if (hr < 0 || !p) return false;
        /* SIB-PH1-ALC-10: Never run tt_mem_writable() (lock addb $0 per 4 KiB) on Write-Combined
         * GPU BAR upload memory; check address wrap only and guard copies with tt_poke_copy_raw(). */
        uintptr_t base = (uintptr_t)p;
        if (cap > 0 && base + (size_t)cap < base) {
            unmap_staging(stg);
            return false;
        }
        *ptr = p;
        return true;
    }

    void unmap_staging(tt::IUnknown *stg)
    {
        auto fn_unmap = (void (WINAPI *)(tt::IUnknown *, UINT32, const DS_D3D12_RANGE *))com_vslot(stg, 9);
        if (!fn_unmap) return;
        tt::AppCall app;
        fn_unmap(stg, 0, nullptr);
    }

public:
    using SubmitFn = HRESULT (*)(void *);
    using ReapSlotFn = HRESULT (*)(void *, uint32_t);

    void set_device(tt::IUnknown *dev)
    {
        dev_ = dev;
        if (dev_) safe_guest_addref(dev_);
    }

    bool has_queue() const { return cq_ != nullptr; }
    bool has_pending() const { return cmd_open_; }
    bool has_inflight() const { return cmd_open_ || completed_val_ < fence_val_; }
    uint32_t cur_slot() const { return cur_slot_; }

    /* Submit open command list on copy queue without blocking CPU; advances cur_slot_. */
    HRESULT submit_async()
    {
        if (!cmd_open_) return S_OK;
        cmd_open_ = false;
        staging_used_ = 0;
        return submit_async_impl();
    }

    /* Wait until the given ring slot's last submitted fence value has completed on GPU. */
    HRESULT wait_slot(uint32_t slot_idx)
    {
        if (slot_idx >= kRingSlots) return S_OK;
        HRESULT hr = wait_value(slots_[slot_idx].fence_val);
        if (hr >= 0) slots_[slot_idx].fence_val = 0;
        return hr;
    }

    /* Queue an ID3D12Fence signal directly on the copy queue (no CPU fence stall). */
    HRESULT signal_fence_async(tt::IUnknown *fence, uint64_t val)
    {
        if (!cq_ || !fence) return E_NOTIMPL;
        if (cmd_open_) {
            HRESULT shr = submit_async();
            if (shr < 0) return shr;
        }
        auto cq_sig = (HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown *, UINT64))com_vslot(cq_, 14, false);
        if (!cq_sig) return E_NOTIMPL;
        HRESULT hr;
        { tt::AppCall app; hr = cq_sig(cq_, fence, val); }
        return hr;
    }

    static void cleanup_unwind(void *p)
    {
        if (p && !tt_unwind_ending) static_cast<DsD3D12Uploader *>(p)->cleanup();
    }

    void cleanup()
    {
        tt::UnwindUndo cont(this, cleanup_unwind, /*at_end=*/false);
        for (uint32_t s = 0; s < kRingSlots; s++) {
            if (slots_[s].staging) {
                if (slots_[s].mapped) {
                    slots_[s].mapped = nullptr;
                    unmap_staging(slots_[s].staging);
                }
                tt::IUnknown *p = slots_[s].staging;
                slots_[s].staging = nullptr; slots_[s].cap = 0; slots_[s].fence_val = 0;
                safe_guest_release(p);
            }
            if (slots_[s].ca) {
                tt::IUnknown *p = slots_[s].ca;
                slots_[s].ca = nullptr;
                safe_guest_release(p);
            }
        }
        if (fence_)   { tt::IUnknown *p = fence_;   fence_   = nullptr; safe_guest_release(p); }
        if (cl_)      { tt::IUnknown *p = cl_;      cl_      = nullptr; safe_guest_release(p); }
        if (cq_)      { tt::IUnknown *p = cq_;      cq_      = nullptr; safe_guest_release(p); }
        if (ev_)      { HANDLE h = ev_; ev_ = nullptr; if (auto ch = k32_close_handle()) ch(h); }
        if (dev_)     { tt::IUnknown *p = dev_;     dev_     = nullptr; safe_guest_release(p); }
        fp_scratch_.reset();
        cur_slot_ = 0;
        staging_used_ = 0;
        fence_val_ = 0;
        completed_val_ = 0;
        inited_ = false;
        cmd_open_ = false;
        cont.end();
    }

private:
    bool ensure_cmd_open()
    {
        if (cmd_open_) return true;
        if (!reset_cmd()) return false;
        cmd_open_ = true;
        return true;
    }

    HRESULT begin_copy_slot(uint64_t need_bytes, tt::IUnknown **out_stg, void **out_ptr, uint64_t *out_off,
                            SubmitFn submit_fn, ReapSlotFn reap_fn, void *cb_ctx)
    {
        if (!ensure_init()) return E_FAIL;
        if (need_bytes > SIZE_MAX) return E_OUTOFMEMORY;
        if (cmd_open_) {
            RingSlot &slot = slots_[cur_slot_];
            uint64_t off = (staging_used_ + 511ull) & ~511ull;
            if (slot.staging && slot.mapped && off <= slot.cap && need_bytes <= slot.cap - off) {
                *out_stg = slot.staging;
                *out_ptr = static_cast<uint8_t *>(slot.mapped) + (size_t)off;
                *out_off = off;
                return S_OK;
            }
            /* Submit full ring slot asynchronously (no CPU stall) and switch to the next slot */
            HRESULT shr = submit_fn ? submit_fn(cb_ctx) : submit_async();
            if (shr < 0) return shr;
        }
        /* Only wait if the next ring slot is still busy on the GPU */
        HRESULT whr = reap_fn ? reap_fn(cb_ctx, cur_slot_) : wait_slot(cur_slot_);
        if (whr < 0) return whr;
        RingSlot &slot = slots_[cur_slot_];
        tt::IUnknown *stg = ensure_staging(slot, need_bytes);
        if (!stg) return E_OUTOFMEMORY;
        if (!slot.mapped) {
            if (!map_staging(stg, &slot.mapped, slot.cap)) return E_FAIL;
        }
        *out_stg = stg;
        *out_ptr = slot.mapped;
        *out_off = 0;
        return S_OK;
    }

public:
    HRESULT upload_buffer(tt::IUnknown *dst_res, uint64_t dst_off, const uint8_t *data, uint32_t size,
                          SubmitFn submit_fn, ReapSlotFn reap_fn, void *cb_ctx)
    {
        if (!dst_res || !tt_probe_com_iface(dst_res, 11, true)) return E_INVALIDARG;
        tt::IUnknown *stg = nullptr;
        void *mapped = nullptr;
        uint64_t base_off = 0;
        HRESULT bhr = begin_copy_slot(size, &stg, &mapped, &base_off, submit_fn, reap_fn, cb_ctx);
        if (bhr < 0) return bhr;
        if (size && !tt_poke_copy_raw(mapped, data, size)) return E_DS_ACCESS_VIOLATION;
        auto copy_buf = (void (WINAPI *)(tt::IUnknown *, tt::IUnknown *, UINT64, tt::IUnknown *, UINT64, UINT64))com_vslot(cl_, 15);
        if (!copy_buf) return E_FAIL;
        if (!ensure_cmd_open()) return E_FAIL;
        { tt::AppCall app; copy_buf(cl_, dst_res, dst_off, stg, base_off, size); }
        staging_used_ = base_off + size;
        return S_OK;
    }

    HRESULT upload_texture_region(tt::IUnknown *dst_res, UINT32 subres, const DS_D3D12_BOX &box,
                                  const uint8_t *data, uint32_t size, SubmitFn submit_fn, ReapSlotFn reap_fn, void *cb_ctx)
    {
        if (!dst_res || !tt_probe_com_iface(dst_res, 11, true)) return E_INVALIDARG;
        if (box.right <= box.left || box.bottom <= box.top || box.back <= box.front) return E_INVALIDARG;
        if (!ensure_init()) return E_FAIL;

        DS_D3D12_RESOURCE_DESC desc = {};
        auto get_desc = (DS_D3D12_RESOURCE_DESC *(WINAPI *)(tt::IUnknown *, DS_D3D12_RESOURCE_DESC *))com_vslot(dst_res, 10);
        if (!get_desc) return E_INVALIDARG;
        { tt::AppCall app; get_desc(dst_res, &desc); }

        DS_D3D12_RESOURCE_DESC rdesc = desc;
        rdesc.Width = (UINT64)(box.right - box.left);
        rdesc.Height = box.bottom - box.top;
        rdesc.DepthOrArraySize = (desc.Dimension == 4 /* TEXTURE3D */) ? (UINT16)(box.back - box.front) : (UINT16)1;
        rdesc.MipLevels = 1;

        auto get_fp = (void (WINAPI *)(tt::IUnknown *, const DS_D3D12_RESOURCE_DESC *, UINT32, UINT32, UINT64,
                                       DS_D3D12_PLACED_FOOTPRINT *, UINT32 *, UINT64 *, UINT64 *))com_vslot(dev_, 38);
        if (!get_fp) return E_FAIL;
        DS_D3D12_PLACED_FOOTPRINT fp = {};
        UINT32 num_rows = 0;
        UINT64 row_bytes = 0, total_bytes = 0;
        { tt::AppCall app; get_fp(dev_, &rdesc, 0, 1, 0, &fp, &num_rows, &row_bytes, &total_bytes); }
        if (total_bytes == 0 || total_bytes == UINT64_MAX || total_bytes > SIZE_MAX || row_bytes == 0 || row_bytes > SIZE_MAX) return E_INVALIDARG;
        if (fp.Offset > total_bytes) return E_INVALIDARG;

        tt::IUnknown *stg = nullptr;
        void *mapped = nullptr;
        uint64_t base_off = 0;
        HRESULT bhr = begin_copy_slot(total_bytes, &stg, &mapped, &base_off, submit_fn, reap_fn, cb_ctx);
        if (bhr < 0) return bhr;

        /* Streaming WC-safe fault-guarded writes via tt_poke_copy_raw (zero lock addb $0 RMWs). */
        uint8_t *dst_base = static_cast<uint8_t *>(mapped);
        uint32_t depth = fp.Footprint.Depth ? fp.Footprint.Depth : 1u;
        uint64_t total_rows = (uint64_t)depth * num_rows;
        HRESULT copy_hr = S_OK;
        if ((uint64_t)fp.Footprint.RowPitch == row_bytes && total_rows > 0) {
            uint64_t span = 0;
            if (!tt::checked_mul(total_rows, row_bytes, &span)) copy_hr = E_INVALIDARG;
            else {
                size_t copy_n = span < size ? (size_t)span : (size_t)size;
                if (copy_n > total_bytes - fp.Offset) copy_hr = E_INVALIDARG;
                else if (copy_n && !tt_poke_copy_raw(dst_base + (size_t)fp.Offset, data, copy_n))
                    copy_hr = E_DS_ACCESS_VIOLATION;
            }
        } else {
            size_t src_off = 0;
            for (uint64_t row_idx = 0; row_idx < total_rows && src_off < size; row_idx++) {
                uint64_t dst_off = 0;
                if (!tt::checked_mul(row_idx, (uint64_t)fp.Footprint.RowPitch, &dst_off)) { copy_hr = E_INVALIDARG; break; }
                size_t rem = size - src_off;
                size_t copy_n = row_bytes < rem ? (size_t)row_bytes : rem;
                uint64_t abs_off = 0;
                if (!tt::checked_add(fp.Offset, dst_off, &abs_off) || abs_off > total_bytes ||
                    copy_n > total_bytes - abs_off) { copy_hr = E_INVALIDARG; break; }
                if (copy_n && !tt_poke_copy_raw(dst_base + (size_t)abs_off, data + src_off, copy_n)) {
                    copy_hr = E_DS_ACCESS_VIOLATION;
                    break;
                }
                if (!tt::checked_add(src_off, (size_t)row_bytes, &src_off)) src_off = size;
            }
        }
        if (copy_hr < 0) return copy_hr;

        if (!tt::checked_add(fp.Offset, base_off, &fp.Offset)) return E_INVALIDARG;
        auto copy_tex = (void (WINAPI *)(tt::IUnknown *, const DS_D3D12_TEXTURE_COPY_LOCATION *, UINT32, UINT32, UINT32,
                                         const DS_D3D12_TEXTURE_COPY_LOCATION *, const DS_D3D12_BOX *))com_vslot(cl_, 16);
        if (!copy_tex) return E_FAIL;
        if (!ensure_cmd_open()) return E_FAIL;
        DS_D3D12_TEXTURE_COPY_LOCATION dloc = {};
        dloc.pResource = dst_res; dloc.Type = 0; dloc.SubresourceIndex = subres;
        DS_D3D12_TEXTURE_COPY_LOCATION sloc = {};
        sloc.pResource = stg; sloc.Type = 1; sloc.PlacedFootprint = fp;
        { tt::AppCall app; copy_tex(cl_, &dloc, box.left, box.top, box.front, &sloc, nullptr); }
        staging_used_ = base_off + total_bytes;
        return S_OK;
    }

    HRESULT upload_multiple_subresources(tt::IUnknown *dst_res, UINT32 first_sub, const uint8_t *data, uint32_t size,
                                         SubmitFn submit_fn, ReapSlotFn reap_fn, void *cb_ctx)
    {
        if (!dst_res || !tt_probe_com_iface(dst_res, 11, true)) return E_INVALIDARG;
        if (!ensure_init()) return E_FAIL;

        DS_D3D12_RESOURCE_DESC desc = {};
        auto get_desc = (DS_D3D12_RESOURCE_DESC *(WINAPI *)(tt::IUnknown *, DS_D3D12_RESOURCE_DESC *))com_vslot(dst_res, 10);
        if (!get_desc) return E_INVALIDARG;
        { tt::AppCall app; get_desc(dst_res, &desc); }

        uint32_t mips = desc.MipLevels ? desc.MipLevels : 1u;
        uint32_t arr  = (desc.Dimension == 4 /* TEXTURE3D */) ? 1u : (desc.DepthOrArraySize ? desc.DepthOrArraySize : 1u);
        uint64_t total_subs = (uint64_t)mips * arr;
        if (first_sub >= total_subs) return E_INVALIDARG;
        uint64_t count64 = total_subs - first_sub;
        if (count64 == 0 || count64 > UINT32_MAX) return E_INVALIDARG;
        uint32_t count = (uint32_t)count64;

        auto get_fp = (void (WINAPI *)(tt::IUnknown *, const DS_D3D12_RESOURCE_DESC *, UINT32, UINT32, UINT64,
                                       DS_D3D12_PLACED_FOOTPRINT *, UINT32 *, uint64_t *, UINT64 *))com_vslot(dev_, 38);
        if (!get_fp) return E_FAIL;
        size_t fps_sz = 0, rbytes_sz = 0, rows_sz = 0, gbuf_sz = 0;
        if (!tt::checked_mul((size_t)count, sizeof(DS_D3D12_PLACED_FOOTPRINT), &fps_sz) ||
            !tt::checked_mul((size_t)count, sizeof(uint64_t), &rbytes_sz) ||
            !tt::checked_mul((size_t)count, sizeof(UINT32), &rows_sz) ||
            !tt::checked_add(fps_sz, rbytes_sz, &gbuf_sz) ||
            !tt::checked_add(gbuf_sz, rows_sz, &gbuf_sz))
            return E_OUTOFMEMORY;
        if (!fp_scratch_.ensure(gbuf_sz)) return E_OUTOFMEMORY;
        memset(fp_scratch_.ptr, 0, gbuf_sz);
        auto *fps = reinterpret_cast<DS_D3D12_PLACED_FOOTPRINT *>(fp_scratch_.ptr);
        auto *rbytes = reinterpret_cast<uint64_t *>(fp_scratch_.ptr + fps_sz);
        auto *rows = reinterpret_cast<UINT32 *>(fp_scratch_.ptr + fps_sz + rbytes_sz);
        UINT64 total_bytes = 0;
        { tt::AppCall app; get_fp(dev_, &desc, first_sub, count, 0, fps, rows, rbytes, &total_bytes); }
        if (total_bytes == 0 || total_bytes == UINT64_MAX || total_bytes > SIZE_MAX) { fp_scratch_.trim(1ull << 20); return E_INVALIDARG; }

        tt::IUnknown *stg = nullptr;
        void *mapped = nullptr;
        uint64_t base_off = 0;
        HRESULT bhr = begin_copy_slot(total_bytes, &stg, &mapped, &base_off, submit_fn, reap_fn, cb_ctx);
        if (bhr < 0) { fp_scratch_.trim(1ull << 20); return bhr; }

        uint8_t *dst_base = static_cast<uint8_t *>(mapped);
        size_t src_off = 0;
        HRESULT copy_hr = S_OK;
        for (uint32_t i = 0; i < count && copy_hr == S_OK && src_off < size; i++) {
            if (rbytes[i] > SIZE_MAX || fps[i].Offset > total_bytes) { copy_hr = E_INVALIDARG; break; }
            uint32_t depth = fps[i].Footprint.Depth ? fps[i].Footprint.Depth : 1u;
            uint64_t sub_rows = (uint64_t)depth * rows[i];
            if ((uint64_t)fps[i].Footprint.RowPitch == rbytes[i] && sub_rows > 0) {
                uint64_t span = 0;
                if (!tt::checked_mul(sub_rows, rbytes[i], &span)) { copy_hr = E_INVALIDARG; break; }
                size_t rem = size - src_off;
                size_t copy_n = span < rem ? (size_t)span : rem;
                if (copy_n > total_bytes - fps[i].Offset) { copy_hr = E_INVALIDARG; break; }
                if (copy_n && !tt_poke_copy_raw(dst_base + (size_t)fps[i].Offset, data + src_off, copy_n)) {
                    copy_hr = E_DS_ACCESS_VIOLATION;
                    break;
                }
                if (span > rem || !tt::checked_add(src_off, (size_t)span, &src_off)) src_off = size;
            } else {
                for (uint64_t row_idx = 0; row_idx < sub_rows && src_off < size; row_idx++) {
                    uint64_t dst_off = 0;
                    if (!tt::checked_mul(row_idx, (uint64_t)fps[i].Footprint.RowPitch, &dst_off)) { copy_hr = E_INVALIDARG; break; }
                    size_t rem = size - src_off;
                    size_t copy_n = rbytes[i] < rem ? (size_t)rbytes[i] : rem;
                    uint64_t abs_off = 0;
                    if (!tt::checked_add(fps[i].Offset, dst_off, &abs_off) || abs_off > total_bytes ||
                        copy_n > total_bytes - abs_off) { copy_hr = E_INVALIDARG; break; }
                    if (copy_n && !tt_poke_copy_raw(dst_base + (size_t)abs_off, data + src_off, copy_n)) {
                        copy_hr = E_DS_ACCESS_VIOLATION;
                        break;
                    }
                    if (!tt::checked_add(src_off, (size_t)rbytes[i], &src_off)) src_off = size;
                }
            }
        }
        if (copy_hr < 0) { fp_scratch_.trim(1ull << 20); return copy_hr; }

        for (uint32_t i = 0; i < count; i++) {
            if (!tt::checked_add(fps[i].Offset, base_off, &fps[i].Offset)) { fp_scratch_.trim(1ull << 20); return E_INVALIDARG; }
        }
        auto copy_tex = (void (WINAPI *)(tt::IUnknown *, const DS_D3D12_TEXTURE_COPY_LOCATION *, UINT32, UINT32, UINT32,
                                         const DS_D3D12_TEXTURE_COPY_LOCATION *, const DS_D3D12_BOX *))com_vslot(cl_, 16);
        if (!copy_tex) { fp_scratch_.trim(1ull << 20); return E_FAIL; }
        if (!ensure_cmd_open()) { fp_scratch_.trim(1ull << 20); return E_FAIL; }
        for (uint32_t i = 0; i < count; i++) {
            DS_D3D12_TEXTURE_COPY_LOCATION dloc = {};
            dloc.pResource = dst_res; dloc.Type = 0; dloc.SubresourceIndex = first_sub + i;
            DS_D3D12_TEXTURE_COPY_LOCATION sloc = {};
            sloc.pResource = stg; sloc.Type = 1; sloc.PlacedFootprint = fps[i];
            tt::AppCall app;
            copy_tex(cl_, &dloc, 0, 0, 0, &sloc, nullptr);
        }
        fp_scratch_.trim(1ull << 20);
        staging_used_ = base_off + total_bytes;
        return S_OK;
    }

    HRESULT upload_tiles(tt::IUnknown *dst_res, const DS_D3D12_TILED_COORD &coord,
                         const DS_D3D12_TILE_REGION_SIZE &rsize, const uint8_t *data, uint32_t size,
                         SubmitFn submit_fn, ReapSlotFn reap_fn, void *cb_ctx)
    {
        if (!dst_res || !tt_probe_com_iface(dst_res, 11, true)) return E_INVALIDARG;
        tt::IUnknown *stg = nullptr;
        void *mapped = nullptr;
        uint64_t base_off = 0;
        HRESULT bhr = begin_copy_slot(size, &stg, &mapped, &base_off, submit_fn, reap_fn, cb_ctx);
        if (bhr < 0) return bhr;
        if (size && !tt_poke_copy_raw(mapped, data, size)) return E_DS_ACCESS_VIOLATION;

        auto copy_tiles = (void (WINAPI *)(tt::IUnknown *, tt::IUnknown *, const DS_D3D12_TILED_COORD *,
                                           const DS_D3D12_TILE_REGION_SIZE *, tt::IUnknown *, UINT64, INT32))com_vslot(cl_, 18);
        if (!copy_tiles) return E_FAIL;
        if (!ensure_cmd_open()) return E_FAIL;
        { tt::AppCall app; copy_tiles(cl_, dst_res, &coord, &rsize, stg, base_off, 2 /* LINEAR_BUFFER_TO_SWIZZLED_TILED_RESOURCE */); }
        staging_used_ = base_off + size;
        return S_OK;
    }
};

/* ---- IDStorageQueue / 1 / 2 ---- */

class DsQueue final : public IDStorageQueue2 {
    LONG com_refs_ = 1;
    LONG alive_refs_ = 1;

    DsQueue *next_retired_ = nullptr;
    bool cleanup_pending_ = false;
    struct CloseState;
    static inline DsQueue *g_retired_queues_ = nullptr;
    static inline CloseState *g_retired_close_states_ = nullptr;
    static void retire_queue_host(DsQueue *q);

    void drop_alive_ref()
    {
        if (__atomic_sub_fetch(&alive_refs_, 1, __ATOMIC_ACQ_REL) == 0) {
            if (tt_unwind_ending || tt_nosuspend != 0) retire_queue_host(this);
            else destroy_queue(this);
        }
    }

    struct Cmd {
        INT32 type = DS_CMD_REQUEST;
        bool cancelled = false;

        /* Request */
        DSTORAGE_REQUEST req = {};
        char req_name[64] = {};
        DsFile *file = nullptr;
        tt::IUnknown *d3d_res = nullptr;

        /* Status */
        DsStatusArray *status_arr = nullptr;
        UINT32 status_idx = 0;

        /* Signal */
        tt::IUnknown *fence = nullptr;
        UINT64 fence_val = 0;

        /* SetEvent */
        tt_object *ev_obj = nullptr;
    };
    static_assert(std::is_trivially_copyable_v<Cmd>, "Cmd must be trivially copyable for CmdVec");

    struct CmdVec {
        Cmd *p = nullptr;
        size_t len = 0, cap = 0;
        CmdVec() = default;
        ~CmdVec() { free(p); }
        CmdVec(const CmdVec &) = delete;
        CmdVec &operator=(const CmdVec &) = delete;
        size_t size() const { return len; }
        bool empty() const { return len == 0; }
        Cmd *begin() { return p; }
        Cmd *end() { return p + len; }
        Cmd &back() { return p[len - 1]; }
        Cmd &operator[](size_t i) { return p[i]; }
        void pop_back() { len--; }
        void clear() { len = 0; }
        void swap(CmdVec &o) { std::swap(p, o.p); std::swap(len, o.len); std::swap(cap, o.cap); }
        [[gnu::noinline, gnu::cold]] bool WINAPI reserve_cold(size_t need)
        {
            if (need <= cap) return true;
            size_t nc = cap ? cap : 16u;
            while (nc < need) {
                if (nc > SIZE_MAX / 2u) { nc = need; break; }
                nc *= 2u;
            }
            size_t bytes = 0;
            if (!tt::checked_mul(nc, sizeof(Cmd), &bytes) || !tt::try_alloc_probe(bytes)) return false;
            Cmd *np = (Cmd *)realloc(p, bytes);
            if (!np) return false;
            p = np;
            cap = nc;
            return true;
        }
        [[gnu::noinline, gnu::cold]] bool WINAPI push_cold(const Cmd &c)
        {
            if (!reserve_cold(len + 1u)) return false;
            p[len++] = c;
            return true;
        }
        inline bool push_fast(const Cmd &c)
        {
            if (__builtin_expect(len < cap, 1)) { p[len++] = c; return true; }
            return push_cold(c);
        }
    };

    DSTORAGE_QUEUE_DESC desc_ = {};
    std::string name_copy_;
    DsCustomDecompQueue *custom_q_ = nullptr;
    tt::IUnknown *factory_ref_ = nullptr;

    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv_;
    CmdVec staged_;
    CmdVec submitted_;
    uint32_t staged_count_ = 0;
    uint32_t queued_reqs_ = 0; /* staged + submitted request slots in use */
    bool closed_ = false;
    bool abort_flag_ = false;
    bool counted_ = false;
    bool worker_started_ = false;
    bool worker_done_ = false;
    pid_t worker_tid_ = 0;
    pid_t closer_tid_ = 0;

    pthread_mutex_t err_lock_ = PTHREAD_MUTEX_INITIALIZER;
    DSTORAGE_ERROR_RECORD err_rec_ = {};
    HANDLE err_ev_handle_ = nullptr;
    tt_object *err_ev_obj_ = nullptr;

    HANDLE worker_thread_ = nullptr;
    tt_object *worker_thread_obj_ = nullptr;
    DsD3D12Uploader uploader_;

    static WINAPI __attribute__((noinline)) void release_cmd_refs(Cmd &c)
    {
        if (c.file)       { DsFile *f = c.file; c.file = nullptr; f->Release(); }
        if (c.status_arr) { DsStatusArray *s = c.status_arr; c.status_arr = nullptr; s->Release(); }
        if (c.d3d_res)    { tt::IUnknown *r = c.d3d_res; c.d3d_res = nullptr; safe_guest_release(r); }
        if (c.fence)      { tt::IUnknown *fe = c.fence; c.fence = nullptr; safe_guest_release(fe); }
        if (c.ev_obj)     { tt_object *ev = c.ev_obj; c.ev_obj = nullptr; tt_object_release(ev); }
    }

    void record_error(HRESULT hr, const Cmd &c)
    {
        tt::SysvScopedLock l(err_lock_);
        if (err_rec_.FailureCount == 0) {
            memset(&err_rec_.FirstFailure, 0, sizeof err_rec_.FirstFailure);
            err_rec_.FirstFailure.HResult = hr;
            err_rec_.FirstFailure.CommandType = c.type;
            if (c.type == DS_CMD_REQUEST) {
                if (c.file) c.file->copy_filename(err_rec_.FirstFailure.Request.Filename);
                memcpy(err_rec_.FirstFailure.Request.RequestName, c.req_name, sizeof c.req_name);
                err_rec_.FirstFailure.Request.Request = c.req;
            } else if (c.type == DS_CMD_STATUS) {
                err_rec_.FirstFailure.Status.StatusArray = c.status_arr;
                err_rec_.FirstFailure.Status.Index = c.status_idx;
            } else if (c.type == DS_CMD_SIGNAL) {
                err_rec_.FirstFailure.Signal.Fence = c.fence;
                err_rec_.FirstFailure.Signal.Value = c.fence_val;
            }
        }
        __atomic_store_n(&err_rec_.FailureCount, err_rec_.FailureCount + 1u, __ATOMIC_RELEASE);
        if (err_ev_obj_) tt_event_set(err_ev_obj_);
    }

    HRESULT deliver_payload(const Cmd &c, const uint8_t *data, uint32_t size,
                            DsD3D12Uploader::SubmitFn submit_fn, DsD3D12Uploader::ReapSlotFn reap_fn,
                            void *cb_ctx, bool *deferred_gpu)
    {
        UINT8 dst_type = (UINT8)((c.req.Options.Types >> 1) & 0x7Fu);
        if (dst_type == DS_DST_MEMORY) {
            if (size == 0) return S_OK;
            if (!ds_in_user_range(c.req.Destination.Memory.Buffer, size) ||
                !tt_probe_poke_copy(c.req.Destination.Memory.Buffer, data, size))
                return E_DS_ACCESS_VIOLATION;
            return S_OK;
        }
        HRESULT hr = E_DS_INVALID_DESTINATION_TYPE;
        if (dst_type == DS_DST_BUFFER) {
            hr = uploader_.upload_buffer(c.d3d_res, c.req.Destination.Buffer.Offset, data, size, submit_fn, reap_fn, cb_ctx);
        } else if (dst_type == DS_DST_TEXTURE_REGION) {
            hr = uploader_.upload_texture_region(c.d3d_res, c.req.Destination.Texture.SubresourceIndex,
                                                 c.req.Destination.Texture.Region, data, size, submit_fn, reap_fn, cb_ctx);
        } else if (dst_type == DS_DST_MULTIPLE_SUBRESOURCES) {
            hr = uploader_.upload_multiple_subresources(c.d3d_res, c.req.Destination.MultipleSubresources.FirstSubresource,
                                                        data, size, submit_fn, reap_fn, cb_ctx);
        } else if (dst_type == DS_DST_TILES) {
            hr = uploader_.upload_tiles(c.d3d_res, c.req.Destination.Tiles.TiledRegionStartCoordinate,
                                        c.req.Destination.Tiles.TileRegionSize, data, size, submit_fn, reap_fn, cb_ctx);
        }
        if (hr >= 0 && deferred_gpu) *deferred_gpu = true;
        return hr;
    }

    HRESULT execute_single_request(Cmd &c, DsBuf *pre_buf, bool direct_mem_done, uint32_t pre_read_len, HRESULT pre_hr,
                                   DsBuf &src_scratch, DsBuf &decomp_scratch,
                                   DsD3D12Uploader::SubmitFn submit_fn, DsD3D12Uploader::ReapSlotFn reap_fn,
                                   void *cb_ctx, bool *deferred_gpu)
    {
        if (deferred_gpu) *deferred_gpu = false;
        if (c.cancelled) return hr_from_win32(995u /* ERROR_OPERATION_ABORTED */);
        if (pre_hr < 0) return pre_hr;

        UINT8 src_type = (UINT8)(c.req.Options.Types & 1u);
        UINT8 dst_type = (UINT8)((c.req.Options.Types >> 1) & 0x7Fu);
        UINT8 fmt      = c.req.Options.CompressionFormat;
        uint32_t usize = c.req.UncompressedSize;

        if ((uint64_t)src_type != desc_.SourceType) return E_DS_INVALID_SOURCE_TYPE;
        if (dst_type == DS_DST_MEMORY && c.req.Destination.Memory.Size != usize)
            return E_DS_INVALID_DESTINATION_SIZE;
        if (dst_type == DS_DST_BUFFER && c.req.Destination.Buffer.Size != usize)
            return E_DS_INVALID_DESTINATION_SIZE;

        /* Uncompressed FILE -> MEMORY already zero-copy read directly into guest memory! */
        if (direct_mem_done && src_type == DS_SOURCE_FILE && dst_type == DS_DST_MEMORY && fmt == DS_COMP_NONE)
            return S_OK;

        const bool is_custom = (fmt >= DS_COMP_CUSTOM_0 && custom_q_ != nullptr);
        DsBuf src_owner;
        const uint8_t *src_ptr = nullptr;
        uint32_t src_sz = pre_read_len;
        if (src_type == DS_SOURCE_FILE) {
            if (pre_buf) {
                if (is_custom) {
                    src_owner = std::move(*pre_buf);
                    src_ptr = src_owner.ptr;
                } else {
                    src_ptr = pre_buf->ptr;
                }
            }
        } else if (src_type == DS_SOURCE_MEMORY) {
            src_sz = c.req.Source.Memory.Size;
            if (src_sz > 0) {
                if (!ds_probe_read(c.req.Source.Memory.Source, src_sz)) return E_DS_ACCESS_VIOLATION;
                DsBuf &dst_src = is_custom ? src_owner : src_scratch;
                if (!dst_src.ensure(src_sz)) return E_OUTOFMEMORY;
                if (!tt_probe_peek_copy(dst_src.ptr, c.req.Source.Memory.Source, src_sz))
                    return E_DS_ACCESS_VIOLATION;
                src_ptr = dst_src.ptr;
            }
        }

        if (fmt == DS_COMP_NONE) {
            if (src_sz != usize) return E_DS_INVALID_DESTINATION_SIZE;
            return deliver_payload(c, src_ptr, usize, submit_fn, reap_fn, cb_ctx, deferred_gpu);
        }

        if (fmt == DS_COMP_GDEFLATE) {
            uint16_t nt = 0; uint32_t ts = 0, lts = 0; size_t parsed_u = 0;
            if (!tt_gdeflate::parse_header(src_ptr, src_sz, nt, ts, lts, parsed_u) || parsed_u != usize)
                return E_DS_DECOMPRESSION_ERROR;
            if (dst_type == DS_DST_MEMORY && usize > 0 && !ds_probe_write(c.req.Destination.Memory.Buffer, usize))
                return E_DS_ACCESS_VIOLATION;
            if (!decomp_scratch.ensure(usize)) return E_OUTOFMEMORY;
            size_t got = 0;
            if (!tt_gdeflate::decompress(src_ptr, src_sz, decomp_scratch.ptr, usize, &got, cpu_decomp_threads()) || got != usize)
                return E_DS_DECOMPRESSION_ERROR;
            return deliver_payload(c, decomp_scratch.ptr, usize, submit_fn, reap_fn, cb_ctx, deferred_gpu);
        }

        if (is_custom) {
            if (dst_type == DS_DST_MEMORY) {
                if (usize > 0 && !ds_probe_write(c.req.Destination.Memory.Buffer, usize))
                    return E_DS_ACCESS_VIOLATION;
                return custom_q_->submit_and_wait(fmt, std::move(src_owner), src_ptr, src_sz,
                                                  nullptr, c.req.Destination.Memory.Buffer, usize, &abort_flag_);
            }
            DsBuf decomp;
            if (!decomp.alloc(usize)) return E_OUTOFMEMORY;
            void *dst_p = decomp.ptr;
            HRESULT chr = custom_q_->submit_and_wait(fmt, std::move(src_owner), src_ptr, src_sz,
                                                     &decomp, dst_p, usize, &abort_flag_);
            if (chr < 0) return chr;
            return deliver_payload(c, decomp.ptr, usize, submit_fn, reap_fn, cb_ctx, deferred_gpu);
        }

        return E_INVALIDARG;
    }

    struct WorkerState {
        DsQueue *q = nullptr;
        DsUring ring;
        CmdVec work;
        std::vector<DsReadJob> jobs;
        std::vector<DsBuf> bufs;
        DsBuf src_scratch;
        DsBuf decomp_scratch;
        size_t slot_pending[DsD3D12Uploader::kRingSlots][128] = {};
        size_t slot_pending_n[DsD3D12Uploader::kRingSlots] = {};
        std::vector<DsCustomDecompQueue::BatchItem> custom_batch;
        std::vector<size_t> custom_work_idx;
        std::vector<uint8_t> direct_mem;
        std::vector<uint8_t> acquired_fd;
        std::vector<HRESULT> prep_hr;
        std::vector<size_t> valid_jobs;
        std::vector<DsReadJob> compact;
        size_t work_idx = 0;
        size_t reqs_accounted = 0;
        size_t batch_start = 0;
        size_t batch_n = 0;

        bool any_gpu_pending() const
        {
            for (uint32_t s = 0; s < DsD3D12Uploader::kRingSlots; s++)
                if (slot_pending_n[s] > 0) return true;
            return false;
        }
    };

    struct GpuFlushCtx {
        DsQueue *q;
        WorkerState *ws;
        HRESULT *batch_first_err;
    };

    void release_slot_pending(WorkerState *ws, uint32_t slot_idx, HRESULT err_hr, HRESULT &batch_first_err)
    {
        size_t *arr = ws->slot_pending[slot_idx];
        size_t &cnt = ws->slot_pending_n[slot_idx];
        if (err_hr < 0) {
            if (batch_first_err == S_OK) batch_first_err = err_hr;
            for (size_t j = 0; j < cnt; j++) {
                size_t gi = arr[j];
                if (gi < ws->work.size() && !ws->work[gi].cancelled)
                    record_error(err_hr, ws->work[gi]);
            }
        }
        while (cnt > 0) {
            size_t gi = arr[--cnt];
            if (gi < ws->work.size()) release_cmd_refs(ws->work[gi]);
        }
    }

    HRESULT submit_gpu_slot_async(WorkerState *ws, HRESULT &batch_first_err)
    {
        if (!uploader_.has_pending()) return S_OK;
        uint32_t slot_idx = uploader_.cur_slot();
        HRESULT shr = uploader_.submit_async();
        if (shr < 0) release_slot_pending(ws, slot_idx, shr, batch_first_err);
        return shr;
    }

    HRESULT reap_gpu_slot(WorkerState *ws, uint32_t slot_idx, HRESULT &batch_first_err)
    {
        HRESULT whr = uploader_.wait_slot(slot_idx);
        release_slot_pending(ws, slot_idx, whr, batch_first_err);
        return whr;
    }

    void flush_gpu_batch(WorkerState *ws, HRESULT &batch_first_err)
    {
        if (!uploader_.has_inflight() && !ws->any_gpu_pending()) return;
        if (uploader_.has_pending()) (void)submit_gpu_slot_async(ws, batch_first_err);
        for (uint32_t s = 0; s < DsD3D12Uploader::kRingSlots; s++) {
            (void)reap_gpu_slot(ws, s, batch_first_err);
        }
    }

    static HRESULT submit_gpu_slot_cb(void *ctx)
    {
        auto *fc = static_cast<GpuFlushCtx *>(ctx);
        return fc->q->submit_gpu_slot_async(fc->ws, *fc->batch_first_err);
    }

    static HRESULT reap_gpu_slot_cb(void *ctx, uint32_t slot_idx)
    {
        auto *fc = static_cast<GpuFlushCtx *>(ctx);
        return fc->q->reap_gpu_slot(fc->ws, slot_idx, *fc->batch_first_err);
    }

    void track_deferred_gpu(WorkerState *ws, size_t wi)
    {
        uint32_t s = uploader_.cur_slot();
        if (ws->slot_pending_n[s] < 128u) {
            ws->slot_pending[s][ws->slot_pending_n[s]++] = wi;
        } else {
            release_cmd_refs(ws->work[wi]);
        }
    }

    void account_completed_reqs(WorkerState *ws, size_t up_to)
    {
        if (up_to <= ws->reqs_accounted) return;
        uint32_t done_reqs = 0;
        for (size_t j = ws->reqs_accounted; j < up_to && j < ws->work.size(); j++) {
            if (ws->work[j].type == DS_CMD_REQUEST) done_reqs++;
        }
        if (done_reqs) {
            tt::SysvScopedLock l(lock_);
            uint32_t cur = queued_reqs_;
            __atomic_store_n(&queued_reqs_, cur >= done_reqs ? cur - done_reqs : 0u, __ATOMIC_RELEASE);
            ws->reqs_accounted = up_to;
        } else {
            ws->reqs_accounted = up_to;
        }
    }

    static void worker_state_unwind_end(void *p)
    {
        auto *ws = static_cast<WorkerState *>(p);
        if (!ws) return;
        for (size_t k = 0; k < ws->batch_n && k < ws->acquired_fd.size(); k++) {
            if (ws->acquired_fd[k]) {
                ws->acquired_fd[k] = 0;
                size_t wi = ws->batch_start + k;
                if (wi < ws->work.size() && ws->work[wi].file)
                    ws->work[wi].file->release_fd_plain();
            }
        }
        ws->batch_n = 0;
        if (ws->reqs_accounted < ws->work.size()) {
            uint32_t dropped = 0;
            for (size_t j = ws->reqs_accounted; j < ws->work.size(); j++) {
                if (ws->work[j].type == DS_CMD_REQUEST) dropped++;
            }
            ws->reqs_accounted = ws->work.size();
            if (dropped) {
                tt::PlainLock l(ws->q->lock_);
                uint32_t cur = ws->q->queued_reqs_;
                __atomic_store_n(&ws->q->queued_reqs_, cur >= dropped ? cur - dropped : 0u, __ATOMIC_RELEASE);
            }
        }
        ws->ring.destroy();
    }

    static void worker_state_unwind_seh(void *p)
    {
        auto *ws = static_cast<WorkerState *>(p);
        if (!ws) return;
        for (size_t k = 0; k < ws->batch_n && k < ws->acquired_fd.size(); k++) {
            if (ws->acquired_fd[k]) {
                ws->acquired_fd[k] = 0;
                size_t wi = ws->batch_start + k;
                if (wi < ws->work.size() && ws->work[wi].file)
                    ws->work[wi].file->release_fd();
            }
        }
        ws->batch_n = 0;
        if (ws->reqs_accounted < ws->work.size()) {
            uint32_t dropped = 0;
            for (size_t j = ws->reqs_accounted; j < ws->work.size(); j++) {
                if (ws->work[j].type == DS_CMD_REQUEST) dropped++;
            }
            if (dropped) {
                tt::SysvScopedLock l(ws->q->lock_);
                ws->reqs_accounted = ws->work.size();
                uint32_t cur = ws->q->queued_reqs_;
                __atomic_store_n(&ws->q->queued_reqs_, cur >= dropped ? cur - dropped : 0u, __ATOMIC_RELEASE);
            } else {
                ws->reqs_accounted = ws->work.size();
            }
        }
        ws->bufs.clear();
        ws->src_scratch.reset();
        ws->decomp_scratch.reset();
        ws->ring.destroy();
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(ws, worker_state_unwind_seh, /*at_end=*/false);
            for (uint32_t s = 0; s < DsD3D12Uploader::kRingSlots; s++) {
                while (ws->slot_pending_n[s] > 0) {
                    size_t gi = ws->slot_pending[s][--ws->slot_pending_n[s]];
                    if (gi < ws->work.size()) release_cmd_refs(ws->work[gi]);
                }
            }
            while (ws->work_idx < ws->work.size()) {
                release_cmd_refs(ws->work[ws->work_idx]);
                ws->work_idx++;
            }
            ws->q->uploader_.cleanup();
            cont.end();
        }
        {
            tt::NoStop ns;
            for (auto *e = tt_undos.top; e-- != tt_undos.e;)
                if (e->obj == ws && e->undo == worker_state_unwind_end) { e->obj = nullptr; break; }
        }
        delete ws;
    }

    static void worker_entry_unwind_end(void *p)
    {
        DsQueue *q = static_cast<DsQueue *>(p);
        if (!q) return;
        {
            tt::PlainLock l(q->lock_);
            q->worker_done_ = true;
            q->worker_tid_ = 0;
            pthread_cond_broadcast(&q->cv_);
        }
        if (__atomic_sub_fetch(&q->alive_refs_, 1, __ATOMIC_ACQ_REL) == 0)
            retire_queue_host(q);
    }

    static void worker_entry_unwind_seh(void *p)
    {
        DsQueue *q = static_cast<DsQueue *>(p);
        if (!q) return;
        bool last = false;
        {
            tt::NoStop ns;
            {
                tt::SysvScopedLock l(q->lock_);
                q->worker_done_ = true;
                q->worker_tid_ = 0;
                pthread_cond_broadcast(&q->cv_);
                for (auto *e = tt_undos.top; e-- != tt_undos.e;)
                    if (e->obj == q && e->undo == worker_entry_unwind_end) { e->obj = nullptr; break; }
            }
            if (__atomic_sub_fetch(&q->alive_refs_, 1, __ATOMIC_ACQ_REL) == 0) {
                retire_queue_host(q);
                last = true;
            }
        }
        if (last && !tt_unwind_ending) drain_retired_queues();
    }

    void worker_loop()
    {
        tt::UnwindUndo ws_end(nullptr, worker_state_unwind_end, /*at_end=*/true);
        tt::UnwindUndo ws_seh(nullptr, worker_state_unwind_seh, /*at_end=*/false);
        WorkerState *ws = new (std::nothrow) WorkerState();
        if (!ws) return;
        ws->q = this;
        {
            tt::NoStop ns;
            ws_end.held(ws);
            ws_seh.held(ws);
        }
        ws->ring.init(128);

        HRESULT batch_first_err = S_OK;
        GpuFlushCtx flush_ctx = { this, ws, &batch_first_err };

        DsUring &ring = ws->ring;
        auto &work = ws->work;
        auto &jobs = ws->jobs;
        auto &bufs = ws->bufs;
        auto &direct_mem = ws->direct_mem;
        auto &acquired_fd = ws->acquired_fd;
        auto &prep_hr = ws->prep_hr;
        auto &valid_jobs = ws->valid_jobs;
        auto &compact = ws->compact;

        for (;;) {
            work.clear();
            {
                tt::SysvScopedLock l(lock_);
                ws->work_idx = 0;
                ws->reqs_accounted = 0;
                ws->batch_n = 0;
                while (submitted_.empty() && !closed_ && !tt_process_only_exiter() && !tt_process_is_terminating())
                    tt_cond_wait_look(&cv_, &lock_);
                if (submitted_.empty() && (closed_ || tt_process_only_exiter() || tt_process_is_terminating())) break;
                work.swap(submitted_);
            }

            size_t i = 0;
            while (i < work.size()) {
                /* Collect consecutive eligible FILE requests only on FILE-source queues */
                if (desc_.SourceType == DS_SOURCE_FILE &&
                    work[i].type == DS_CMD_REQUEST && !work[i].cancelled &&
                    (work[i].req.Options.Types & 1u) == DS_SOURCE_FILE) {
                    size_t run_end = i;
                    size_t max_batch = ring.capacity();
                    while (run_end < work.size() && (run_end - i) < max_batch &&
                           work[run_end].type == DS_CMD_REQUEST && !work[run_end].cancelled &&
                           (work[run_end].req.Options.Types & 1u) == DS_SOURCE_FILE) {
                        run_end++;
                    }

                    size_t n = run_end - i;
                    if (!tt::try_vec_grow(jobs, n) || !tt::try_vec_grow(bufs, n) ||
                        !tt::try_vec_grow(direct_mem, n) || !tt::try_vec_grow(acquired_fd, n) ||
                        !tt::try_vec_grow(prep_hr, n) || !tt::try_vec_grow(valid_jobs, n) ||
                        !tt::try_vec_grow(compact, n)) {
                        flush_gpu_batch(ws, batch_first_err);
                        for (size_t k = 0; k < n; k++) {
                            ws->work_idx = i + k;
                            Cmd &c = work[i + k];
                            if (batch_first_err == S_OK) batch_first_err = E_OUTOFMEMORY;
                            if (!c.cancelled) record_error(E_OUTOFMEMORY, c);
                            release_cmd_refs(c);
                            ws->work_idx = i + k + 1;
                        }
                        account_completed_reqs(ws, run_end);
                        i = run_end;
                        continue;
                    }
                    jobs.assign(n, DsReadJob{});
                    if (bufs.size() < n) bufs.resize(n);
                    direct_mem.assign(n, 0);
                    acquired_fd.assign(n, 0);
                    prep_hr.assign(n, S_OK);
                    valid_jobs.clear();
                    ws->batch_start = i;
                    ws->batch_n = n;

                    for (size_t k = 0; k < n; k++) {
                        Cmd &c = work[i + k];
                        UINT8 dst_type = (UINT8)((c.req.Options.Types >> 1) & 0x7Fu);
                        UINT8 fmt = c.req.Options.CompressionFormat;
                        uint32_t rsize = c.req.Source.File.Size;
                        uint32_t usize = c.req.UncompressedSize;

                        if (!c.file) { prep_hr[k] = E_DS_FILE_NOT_OPEN; continue; }
                        if (dst_type == DS_DST_MEMORY && c.req.Destination.Memory.Size != usize) {
                            prep_hr[k] = E_DS_INVALID_DESTINATION_SIZE; continue;
                        }
                        if (dst_type == DS_DST_BUFFER && c.req.Destination.Buffer.Size != usize) {
                            prep_hr[k] = E_DS_INVALID_DESTINATION_SIZE; continue;
                        }
                        if (fmt == DS_COMP_NONE && rsize != usize) {
                            prep_hr[k] = E_DS_INVALID_DESTINATION_SIZE; continue;
                        }
                        int fd = c.file->acquire_fd();
                        if (fd < 0) { prep_hr[k] = E_DS_FILE_NOT_OPEN; continue; }
                        acquired_fd[k] = 1;

                        uint8_t *target = nullptr;
                        if (dst_type == DS_DST_MEMORY && fmt == DS_COMP_NONE) {
                            if (rsize > 0 && !ds_probe_write(c.req.Destination.Memory.Buffer, rsize)) {
                                prep_hr[k] = E_DS_ACCESS_VIOLATION;
                                continue;
                            }
                            direct_mem[k] = 1;
                            target = static_cast<uint8_t *>(c.req.Destination.Memory.Buffer);
                        } else {
                            if (!bufs[k].ensure(rsize)) {
                                prep_hr[k] = E_OUTOFMEMORY;
                                continue;
                            }
                            target = bufs[k].ptr;
                        }
                        jobs[k] = { fd, c.req.Source.File.Offset, target, rsize, 0, E_DS_PENDING };
                        valid_jobs.push_back(k);
                    }

                    /* Compact valid jobs and execute one batched io_uring_enter pass */
                    if (!valid_jobs.empty()) {
                        compact.clear();
                        for (size_t m = 0; m < valid_jobs.size(); m++) compact.push_back(jobs[valid_jobs[m]]);
                        ring.read_batch(compact.data(), compact.size());
                        for (size_t m = 0; m < valid_jobs.size(); m++) jobs[valid_jobs[m]] = compact[m];
                    }

                    for (size_t k = 0; k < n; ) {
                        /* Batch consecutive eligible custom-decompression FILE requests so guest
                         * decompression workers see queue depth > 1 in a single GetRequests call. */
                        auto is_custom_ready = [&](size_t idx) -> bool {
                            const Cmd &cc = work[i + idx];
                            HRESULT rhr0 = prep_hr[idx] < 0 ? prep_hr[idx] : jobs[idx].hr;
                            return !cc.cancelled && rhr0 >= 0 && custom_q_ != nullptr &&
                                   cc.req.Options.CompressionFormat >= DS_COMP_CUSTOM_0;
                        };
                        if (is_custom_ready(k)) {
                            size_t run_k = k + 1u;
                            while (run_k < n && is_custom_ready(run_k)) run_k++;
                            if (run_k - k > 1u) {
                                ws->custom_batch.clear();
                                ws->custom_work_idx.clear();
                                bool batch_alloc_ok = tt::try_vec_grow(ws->custom_batch, run_k - k) &&
                                                      tt::try_vec_grow(ws->custom_work_idx, run_k - k);
                                if (batch_alloc_ok) {
                                    for (size_t m = k; m < run_k; m++) {
                                        Cmd &cm = work[i + m];
                                        UINT8 dst_type = (UINT8)((cm.req.Options.Types >> 1) & 0x7Fu);
                                        uint32_t usize = cm.req.UncompressedSize;
                                        DsCustomDecompQueue::BatchItem bi;
                                        if (dst_type == DS_DST_MEMORY) {
                                            if (usize > 0 && !ds_probe_write(cm.req.Destination.Memory.Buffer, usize)) {
                                                run_k = m;
                                                break;
                                            }
                                            bi.dst_ptr = cm.req.Destination.Memory.Buffer;
                                        } else {
                                            if (!bi.owned_dst.alloc(usize)) {
                                                run_k = m;
                                                break;
                                            }
                                            bi.has_owned_dst = true;
                                            bi.dst_ptr = bi.owned_dst.ptr;
                                        }
                                        if (acquired_fd[m]) {
                                            acquired_fd[m] = 0;
                                            cm.file->release_fd();
                                        }
                                        bi.fmt = cm.req.Options.CompressionFormat;
                                        bi.owned_src = std::move(bufs[m]);
                                        bi.src_ptr = bi.owned_src.ptr;
                                        bi.src_sz = cm.req.Source.File.Size;
                                        bi.dst_sz = usize;
                                        ws->custom_batch.push_back(std::move(bi));
                                        ws->custom_work_idx.push_back(i + m);
                                    }
                                    if (!ws->custom_batch.empty()) {
                                        custom_q_->submit_batch_and_wait(ws->custom_batch.data(), ws->custom_batch.size(), &abort_flag_);
                                        for (size_t bi_i = 0; bi_i < ws->custom_batch.size(); bi_i++) {
                                            size_t wi = ws->custom_work_idx[bi_i];
                                            ws->work_idx = wi;
                                            Cmd &cm = work[wi];
                                            auto &bi = ws->custom_batch[bi_i];
                                            bool deferred_gpu = false;
                                            HRESULT hr = bi.hr;
                                            if (hr >= 0 && bi.has_owned_dst) {
                                                if (ws->slot_pending_n[uploader_.cur_slot()] >= 128u)
                                                    (void)submit_gpu_slot_async(ws, batch_first_err);
                                                hr = deliver_payload(cm, bi.owned_dst.ptr, cm.req.UncompressedSize,
                                                                     submit_gpu_slot_cb, reap_gpu_slot_cb, &flush_ctx, &deferred_gpu);
                                            }
                                            bi.owned_dst.reset();
                                            if (hr < 0) {
                                                flush_gpu_batch(ws, batch_first_err);
                                                if (batch_first_err == S_OK) batch_first_err = hr;
                                                if (!cm.cancelled) record_error(hr, cm);
                                            }
                                            if (deferred_gpu) track_deferred_gpu(ws, wi);
                                            else release_cmd_refs(cm);
                                            ws->work_idx = wi + 1u;
                                        }
                                        ws->custom_batch.clear();
                                        ws->custom_work_idx.clear();
                                        ws->work_idx = i + run_k;
                                        k = run_k;
                                        continue;
                                    }
                                }
                            }
                        }

                        ws->work_idx = i + k;
                        Cmd &c = work[i + k];
                        if (acquired_fd[k]) {
                            acquired_fd[k] = 0;
                            c.file->release_fd();
                        }
                        if (ws->slot_pending_n[uploader_.cur_slot()] >= 128u)
                            (void)submit_gpu_slot_async(ws, batch_first_err);
                        HRESULT rhr = prep_hr[k] < 0 ? prep_hr[k] : jobs[k].hr;
                        bool deferred_gpu = false;
                        HRESULT hr = execute_single_request(c, direct_mem[k] ? nullptr : &bufs[k],
                                                            direct_mem[k] != 0, c.req.Source.File.Size, rhr,
                                                            ws->src_scratch, ws->decomp_scratch,
                                                            submit_gpu_slot_cb, reap_gpu_slot_cb, &flush_ctx, &deferred_gpu);
                        if (hr < 0) {
                            flush_gpu_batch(ws, batch_first_err);
                            if (batch_first_err == S_OK) batch_first_err = hr;
                            if (!c.cancelled) record_error(hr, c);
                        }
                        if (deferred_gpu) {
                            track_deferred_gpu(ws, i + k);
                        } else {
                            release_cmd_refs(c);
                        }
                        ws->work_idx = i + k + 1;
                        k++;
                    }
                    ws->batch_n = 0;
                    for (size_t k = 0; k < n; k++) bufs[k].trim(1ull << 20);
                    if (bufs.size() > 128) bufs.resize(128);
                    ws->src_scratch.trim(4ull << 20);
                    ws->decomp_scratch.trim(4ull << 20);
                    if (!ws->any_gpu_pending()) account_completed_reqs(ws, run_end);
                    i = run_end;
                    continue;
                }

                /* Batch consecutive MEMORY-source custom-decompression requests too (queue depth > 1). */
                auto is_mem_custom = [&](size_t wi) -> bool {
                    const Cmd &cc = work[wi];
                    return desc_.SourceType == DS_SOURCE_MEMORY &&
                           cc.type == DS_CMD_REQUEST && !cc.cancelled &&
                           (cc.req.Options.Types & 1u) == DS_SOURCE_MEMORY &&
                           custom_q_ != nullptr && cc.req.Options.CompressionFormat >= DS_COMP_CUSTOM_0;
                };
                if (is_mem_custom(i)) {
                    size_t run_end = i + 1u;
                    while (run_end < work.size() && (run_end - i) < 128u && is_mem_custom(run_end)) run_end++;
                    if (run_end - i > 1u) {
                        ws->custom_batch.clear();
                        ws->custom_work_idx.clear();
                        if (tt::try_vec_grow(ws->custom_batch, run_end - i) &&
                            tt::try_vec_grow(ws->custom_work_idx, run_end - i)) {
                            for (size_t wi = i; wi < run_end; wi++) {
                                Cmd &cm = work[wi];
                                UINT8 dst_type = (UINT8)((cm.req.Options.Types >> 1) & 0x7Fu);
                                uint32_t usize = cm.req.UncompressedSize;
                                uint32_t ssz = cm.req.Source.Memory.Size;
                                DsCustomDecompQueue::BatchItem bi;
                                bi.fmt = cm.req.Options.CompressionFormat;
                                bi.src_sz = ssz;
                                bi.dst_sz = usize;
                                bool ok = true;
                                if ((dst_type == DS_DST_MEMORY && cm.req.Destination.Memory.Size != usize) ||
                                    (dst_type == DS_DST_BUFFER && cm.req.Destination.Buffer.Size != usize)) {
                                    ok = false;
                                } else if (ssz > 0) {
                                    if (!ds_probe_read(cm.req.Source.Memory.Source, ssz) ||
                                        !bi.owned_src.alloc(ssz) ||
                                        !tt_probe_peek_copy(bi.owned_src.ptr, cm.req.Source.Memory.Source, ssz))
                                        ok = false;
                                    else
                                        bi.src_ptr = bi.owned_src.ptr;
                                }
                                if (ok) {
                                    if (dst_type == DS_DST_MEMORY) {
                                        if (usize > 0 && !ds_probe_write(cm.req.Destination.Memory.Buffer, usize))
                                            ok = false;
                                        else
                                            bi.dst_ptr = cm.req.Destination.Memory.Buffer;
                                    } else {
                                        if (!bi.owned_dst.alloc(usize)) ok = false;
                                        else { bi.has_owned_dst = true; bi.dst_ptr = bi.owned_dst.ptr; }
                                    }
                                }
                                if (!ok) {
                                    run_end = wi;
                                    break;
                                }
                                ws->custom_batch.push_back(std::move(bi));
                                ws->custom_work_idx.push_back(wi);
                            }
                            if (!ws->custom_batch.empty()) {
                                custom_q_->submit_batch_and_wait(ws->custom_batch.data(), ws->custom_batch.size(), &abort_flag_);
                                for (size_t bi_i = 0; bi_i < ws->custom_batch.size(); bi_i++) {
                                    size_t wi = ws->custom_work_idx[bi_i];
                                    ws->work_idx = wi;
                                    Cmd &cm = work[wi];
                                    auto &bi = ws->custom_batch[bi_i];
                                    bool deferred_gpu = false;
                                    HRESULT hr = bi.hr;
                                    if (hr >= 0 && bi.has_owned_dst) {
                                        if (ws->slot_pending_n[uploader_.cur_slot()] >= 128u)
                                            (void)submit_gpu_slot_async(ws, batch_first_err);
                                        hr = deliver_payload(cm, bi.owned_dst.ptr, cm.req.UncompressedSize,
                                                             submit_gpu_slot_cb, reap_gpu_slot_cb, &flush_ctx, &deferred_gpu);
                                    }
                                    bi.owned_dst.reset();
                                    if (hr < 0) {
                                        flush_gpu_batch(ws, batch_first_err);
                                        if (batch_first_err == S_OK) batch_first_err = hr;
                                        if (!cm.cancelled) record_error(hr, cm);
                                    }
                                    if (deferred_gpu) track_deferred_gpu(ws, wi);
                                    else release_cmd_refs(cm);
                                    ws->work_idx = wi + 1u;
                                }
                                ws->custom_batch.clear();
                                ws->custom_work_idx.clear();
                                ws->work_idx = run_end;
                                if (!ws->any_gpu_pending()) account_completed_reqs(ws, run_end);
                                i = run_end;
                                continue;
                            }
                        }
                    }
                }

                ws->work_idx = i;
                Cmd &c = work[i++];
                if (c.type == DS_CMD_REQUEST) {
                    if (ws->slot_pending_n[uploader_.cur_slot()] >= 128u)
                        (void)submit_gpu_slot_async(ws, batch_first_err);
                    bool deferred_gpu = false;
                    HRESULT hr = execute_single_request(c, nullptr, false, 0, S_OK,
                                                        ws->src_scratch, ws->decomp_scratch,
                                                        submit_gpu_slot_cb, reap_gpu_slot_cb, &flush_ctx, &deferred_gpu);
                    if (hr < 0) {
                        flush_gpu_batch(ws, batch_first_err);
                        if (batch_first_err == S_OK) batch_first_err = hr;
                        if (!c.cancelled) record_error(hr, c);
                    }
                    if (deferred_gpu) {
                        track_deferred_gpu(ws, i - 1);
                    } else {
                        release_cmd_refs(c);
                    }
                    ws->work_idx = i;
                    if (!ws->any_gpu_pending()) account_completed_reqs(ws, i);
                } else if (c.type == DS_CMD_STATUS) {
                    flush_gpu_batch(ws, batch_first_err);
                    if (c.status_arr) c.status_arr->complete(c.status_idx, batch_first_err);
                    batch_first_err = S_OK;
                    release_cmd_refs(c);
                    ws->work_idx = i;
                    account_completed_reqs(ws, i);
                } else if (c.type == DS_CMD_SIGNAL) {
                    HRESULT shr = S_OK;
                    if (uploader_.has_queue()) {
                        if (uploader_.has_pending()) (void)submit_gpu_slot_async(ws, batch_first_err);
                        shr = uploader_.signal_fence_async(c.fence, c.fence_val);
                    } else {
                        flush_gpu_batch(ws, batch_first_err);
                        if (auto fn_sig = (HRESULT (WINAPI *)(tt::IUnknown *, UINT64))com_vslot(c.fence, 10)) {
                            tt::AppCall app;
                            shr = fn_sig(c.fence, c.fence_val);
                        }
                    }
                    if (shr < 0) {
                        if (batch_first_err == S_OK) batch_first_err = shr;
                        record_error(shr, c);
                    }
                    release_cmd_refs(c);
                    ws->work_idx = i;
                    if (!ws->any_gpu_pending()) account_completed_reqs(ws, i);
                } else if (c.type == DS_CMD_EVENT) {
                    flush_gpu_batch(ws, batch_first_err);
                    if (c.ev_obj) tt_event_set(c.ev_obj);
                    release_cmd_refs(c);
                    ws->work_idx = i;
                    account_completed_reqs(ws, i);
                }
            }
            flush_gpu_batch(ws, batch_first_err);
            account_completed_reqs(ws, work.size());
            ws->src_scratch.trim(4ull << 20);
            ws->decomp_scratch.trim(4ull << 20);
        }

        ring.destroy();
        uploader_.cleanup();
        {
            tt::NoStop ns;
            ws_seh.end();
            ws_end.end();
        }
        delete ws;
    }

    static DWORD WINAPI worker_entry(void *arg)
    {
        DsQueue *q = static_cast<DsQueue *>(arg);
        tt::UnwindUndo entry_end(q, worker_entry_unwind_end, /*at_end=*/true);
        tt::UnwindUndo entry_seh(q, worker_entry_unwind_seh, /*at_end=*/false);
        tt::UnwindUndo pin_undo(nullptr, [](void *p) { if (p) tt_pin_drop(p); }, /*at_end=*/true);
        {
            tt::NoStop ns;
            if (tt_pin_add(&q->worker_tid_)) pin_undo.held(&q->worker_tid_);
        }
        const pid_t tid = (pid_t)syscall(SYS_gettid);
        {
            tt::SysvScopedLock l(q->lock_);
            q->worker_tid_ = tid;
        }
        q->worker_loop();
        bool need_drain = false;
        {
            tt::NoStop ns;
            {
                tt::SysvScopedLock l(q->lock_);
                q->worker_done_ = true;
                q->worker_tid_ = 0;
                pthread_cond_broadcast(&q->cv_);
            }
            tt_pin_drop(&q->worker_tid_);
            pin_undo.end();
            entry_seh.end();
            entry_end.end();
            if (__atomic_sub_fetch(&q->alive_refs_, 1, __ATOMIC_ACQ_REL) == 0) {
                retire_queue_host(q);
                need_drain = true;
            }
        }
        if (need_drain) drain_retired_queues();
        return 0;
    }

public:
    static inline bool has_retired_queues()
    {
        return __builtin_expect(
            __atomic_load_n(&g_retired_close_states_, __ATOMIC_ACQUIRE) != nullptr ||
            __atomic_load_n(&g_retired_queues_, __ATOMIC_ACQUIRE) != nullptr, 0);
    }
    [[gnu::noinline]] static void WINAPI drain_retired_queues();
    static inline void drain_retired_if_needed()
    {
        if (has_retired_queues()) drain_retired_queues();
    }
    DsQueue(const DSTORAGE_QUEUE_DESC &desc, std::string name, DsCustomDecompQueue *cq, tt::IUnknown *factory_ref)
        : desc_(desc), name_copy_(std::move(name)), custom_q_(cq), factory_ref_(factory_ref)
    {
        memset(&err_rec_, 0, sizeof err_rec_);
        desc_.Name = name_copy_.empty() ? nullptr : name_copy_.c_str();
        pthread_condattr_t a;
        pthread_condattr_init(&a);
        pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
        pthread_cond_init(&cv_, &a);
        pthread_condattr_destroy(&a);

        if (factory_ref_) factory_ref_->AddRef();
        auto ce = k32_create_event();
        err_ev_handle_ = ce ? ce(nullptr, TRUE, FALSE, nullptr) : nullptr;
        if (err_ev_handle_) err_ev_obj_ = tt_handle_get(err_ev_handle_, TT_OBJ_EVENT);

        {
            tt::SysvScopedLock gl(gstate().lock);
            gstate().active_queues++;
            counted_ = true;
        }
    }

    void init_device()
    {
        if (desc_.Device) uploader_.set_device(desc_.Device);
    }

    bool start_worker()
    {
        __atomic_add_fetch(&alive_refs_, 1, __ATOMIC_ACQ_REL);
        DWORD err = 0;
        HANDLE th = tt_thread_create_native((void *)worker_entry, this, &err);
        if (!th) {
            __atomic_sub_fetch(&alive_refs_, 1, __ATOMIC_ACQ_REL);
            return false;
        }
        tt_object *th_obj = tt_handle_get(th, TT_OBJ_THREAD);
        tt::SysvScopedLock l(lock_);
        worker_thread_ = th;
        worker_thread_obj_ = th_obj;
        worker_started_ = true;
        return true;
    }

    ~DsQueue()
    {
        if (worker_thread_) { tt_handle_close_if(worker_thread_, worker_thread_obj_); worker_thread_ = nullptr; }
        if (worker_thread_obj_) { tt_object_release(worker_thread_obj_); worker_thread_obj_ = nullptr; }
        if (err_ev_handle_) { tt_handle_close_if(err_ev_handle_, err_ev_obj_); err_ev_handle_ = nullptr; }
        if (err_ev_obj_) { tt_object_release(err_ev_obj_); err_ev_obj_ = nullptr; }
        pthread_cond_destroy(&cv_);
        pthread_mutex_destroy(&lock_);
        pthread_mutex_destroy(&err_lock_);
    }

    static void destroy_queue(DsQueue *q)
    {
        if (!q) return;
        if (!__atomic_load_n(&q->closed_, __ATOMIC_ACQUIRE)) {
            tt::UnwindUndo retry(q, [](void *p) {
                if (p && !tt_unwind_ending) destroy_queue(static_cast<DsQueue *>(p));
            });
            tt::UnwindUndo retry_end(q, [](void *p) {
                if (p && tt_unwind_ending) retire_queue_host(static_cast<DsQueue *>(p));
            }, /*at_end=*/true);
            q->close_impl(false);
            retry_end.end();
            retry.end();
        }
        tt::IUnknown *fac = std::exchange(q->factory_ref_, nullptr);
        delete q;
        if (fac) fac->Release();
    }

    static void drop_alive_ref_at_end(void *p)
    {
        if (!p || !tt_unwind_ending) return;
        auto *q = static_cast<DsQueue *>(p);
        if (__atomic_sub_fetch(&q->alive_refs_, 1, __ATOMIC_ACQ_REL) == 0)
            retire_queue_host(q);
    }

    [[gnu::noinline, gnu::cold]] void WINAPI release_zero_slow()
    {
        tt::UnwindUndo drop_undo(this, [](void *p) {
            if (p && !tt_unwind_ending) static_cast<DsQueue *>(p)->drop_alive_ref();
        });
        tt::UnwindUndo drop_end(this, drop_alive_ref_at_end, /*at_end=*/true);
        close_impl(false);
        bool last = false;
        {
            tt::NoStop ns;
            last = (__atomic_sub_fetch(&alive_refs_, 1, __ATOMIC_ACQ_REL) == 0);
            drop_end.end();
            drop_undo.end();
        }
        if (last) destroy_queue(this);
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&com_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&com_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) release_zero_slow();
        drain_retired_if_needed();
        return (ULONG)r;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override;

    static WINAPI __attribute__((noinline, cold)) void copy_req_name_cold(const char *src, char dst[64])
    {
        std::string nm;
        if (tt_probe_copy_astr(src, nm, 63)) {
            size_t l = nm.size() < 63 ? nm.size() : 63;
            memcpy(dst, nm.data(), l);
            dst[l] = '\0';
        }
    }

    void WINAPI TT_NOSP EnqueueRequest(const DSTORAGE_REQUEST *request) override
    {
        drain_retired_if_needed();
        Cmd c;
        c.type = DS_CMD_REQUEST;
        if (__builtin_expect(!request || !tt_probe_peek_copy(&c.req, request, sizeof c.req), 0)) return;

        tt::CallRefs self;
        AddRef();
        self.hold(this);

        if (__builtin_expect(c.req.Name != nullptr, 0)) copy_req_name_cold(c.req.Name, c.req_name);
        UINT8 src_type = (UINT8)(c.req.Options.Types & 1u);
        UINT8 dst_type = (UINT8)((c.req.Options.Types >> 1) & 0x7Fu);
        if (dst_type == DS_DST_BUFFER || dst_type == DS_DST_TEXTURE_REGION ||
            dst_type == DS_DST_MULTIPLE_SUBRESOURCES || dst_type == DS_DST_TILES) {
            tt::IUnknown *res = (dst_type == DS_DST_BUFFER) ? c.req.Destination.Buffer.Resource
                              : (dst_type == DS_DST_TEXTURE_REGION) ? c.req.Destination.Texture.Resource
                              : (dst_type == DS_DST_MULTIPLE_SUBRESOURCES) ? c.req.Destination.MultipleSubresources.Resource
                              : c.req.Destination.Tiles.Resource;
            if (res && tt_probe_com_iface(res, 11, true)) {
                safe_guest_addref(res);
                c.d3d_res = res;
            }
        }
        if (src_type == DS_SOURCE_FILE) {
            tt::ComPtr<DsFile> f = DsFile::acquire(c.req.Source.File.Source);
            if (f) { f->AddRef(); c.file = f.get(); }
        }

        bool auto_submit = false;
        bool dropped = false;
        {
            tt::ScopedLock l(lock_);
            if (__builtin_expect(closed_ || !staged_.push_fast(c), 0)) {
                dropped = true;
            } else {
                __atomic_store_n(&staged_count_, (uint32_t)staged_.size(), __ATOMIC_RELEASE);
                __atomic_store_n(&queued_reqs_, queued_reqs_ + 1u, __ATOMIC_RELEASE);
                if (staged_.size() >= desc_.Capacity) auto_submit = true;
            }
        }
        if (__builtin_expect(dropped, 0)) { release_cmd_refs(c); return; }
        if (__builtin_expect(auto_submit, 0)) Submit();
    }

    void WINAPI TT_NOSP EnqueueStatus(IDStorageStatusArray *statusArray, UINT32 index) override
    {
        drain_retired_if_needed();
        tt::ComPtr<DsStatusArray> sa = DsStatusArray::acquire(statusArray);
        if (__builtin_expect(!sa || index >= sa->capacity(), 0)) return;

        Cmd c;
        c.type = DS_CMD_STATUS;
        sa->AddRef();
        c.status_arr = sa.get();
        c.status_idx = index;

        bool dropped = false;
        {
            tt::ScopedLock l(lock_);
            if (__builtin_expect(closed_ || !staged_.push_fast(c), 0)) {
                dropped = true;
            } else {
                c.status_arr->mark_pending(index);
                __atomic_store_n(&staged_count_, (uint32_t)staged_.size(), __ATOMIC_RELEASE);
            }
        }
        if (__builtin_expect(dropped, 0)) release_cmd_refs(c);
    }

    void WINAPI TT_NOSP EnqueueSignal(tt::IUnknown *fence, UINT64 value) override
    {
        drain_retired_if_needed();
        if (__builtin_expect(!fence || !tt_probe_com_iface(fence, 11, true), 0)) return;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        safe_guest_addref(fence);

        Cmd c;
        c.type = DS_CMD_SIGNAL;
        c.fence = fence;
        c.fence_val = value;

        bool dropped = false;
        {
            tt::ScopedLock l(lock_);
            if (__builtin_expect(closed_ || !staged_.push_fast(c), 0)) dropped = true;
            else __atomic_store_n(&staged_count_, (uint32_t)staged_.size(), __ATOMIC_RELEASE);
        }
        if (__builtin_expect(dropped, 0)) release_cmd_refs(c);
    }

    void WINAPI TT_NOSP EnqueueSetEvent(HANDLE handle) override
    {
        drain_retired_if_needed();
        tt_object *ev = tt_handle_get_ms(handle, TT_OBJ_EVENT, nullptr);
        if (__builtin_expect(!ev, 0)) return;

        Cmd c;
        c.type = DS_CMD_EVENT;
        c.ev_obj = ev;

        bool dropped = false;
        {
            tt::ScopedLock l(lock_);
            if (__builtin_expect(closed_ || !staged_.push_fast(c), 0)) dropped = true;
            else __atomic_store_n(&staged_count_, (uint32_t)staged_.size(), __ATOMIC_RELEASE);
        }
        if (__builtin_expect(dropped, 0)) release_cmd_refs(c);
    }

    [[gnu::noinline]] void WINAPI submit_slow()
    {
        tt::ScopedLock l(lock_);
        if (closed_ || staged_.empty()) return;
        if (submitted_.empty()) {
            submitted_.swap(staged_);
        } else {
            size_t total = 0;
            if (!tt::checked_add(submitted_.size(), staged_.size(), &total) || !submitted_.reserve_cold(total)) return;
            for (auto &c : staged_) submitted_.p[submitted_.len++] = c;
            staged_.clear();
        }
        __atomic_store_n(&staged_count_, 0u, __ATOMIC_RELEASE);
        pthread_cond_signal(&cv_);
    }

    void WINAPI TT_NOSP Submit() override
    {
        drain_retired_if_needed();
        if (__builtin_expect(__atomic_load_n(&closed_, __ATOMIC_ACQUIRE) ||
                             __atomic_load_n(&staged_count_, __ATOMIC_ACQUIRE) == 0, 0))
            return;
        submit_slow();
    }

    [[gnu::noinline]] void WINAPI cancel_slow(UINT64 mask, UINT64 value)
    {
        tt::ScopedLock l(lock_);
        for (auto &c : staged_) {
            if (c.type == DS_CMD_REQUEST && (c.req.CancellationTag & mask) == value)
                c.cancelled = true;
        }
        for (auto &c : submitted_) {
            if (c.type == DS_CMD_REQUEST && (c.req.CancellationTag & mask) == value)
                c.cancelled = true;
        }
    }

    void WINAPI TT_NOSP CancelRequestsWithTag(UINT64 mask, UINT64 value) override
    {
        drain_retired_if_needed();
        if (__builtin_expect(__atomic_load_n(&queued_reqs_, __ATOMIC_ACQUIRE) == 0, 0))
            return;
        cancel_slow(mask, value);
    }

private:
    struct CloseState {
        DsQueue *q;
        CmdVec leftover;
        size_t idx = 0;
        bool cleanup_here = false;
        bool retire_ref = false;
        CloseState *next_retired = nullptr;
    };
public:

    static void join_closer_undo(void *p)
    {
        auto *q = static_cast<DsQueue *>(p);
        if (!q) return;
        tt::PlainLock l(q->lock_);
        q->closer_tid_ = 0;
        pthread_cond_broadcast(&q->cv_);
    }

    [[gnu::noinline]] void join_worker()
    {
        tt_undo_left();
        if (tt_pin_count(&worker_tid_)) return;
        const pid_t me = (pid_t)syscall(SYS_gettid);
        tt::UnwindUndo closer_undo(nullptr, join_closer_undo, /*at_end=*/true);
        HANDLE th = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (tt_pin_count(&worker_tid_)) return;
            while (worker_started_ && !worker_done_ && !tt_process_is_shutting_down()) {
                if (tt_pin_count(&worker_tid_)) return;
                if (!closer_tid_) {
                    closer_tid_ = me;
                    closer_undo.held(this);
                    th = worker_thread_;
                    break;
                }
                tt_cond_wait_look(&cv_, &lock_);
            }
        }
        if (th) {
            bool joined = false;
            auto wfso = k32_wfso();
            if (wfso && !tt_process_is_shutting_down())
                joined = (wfso(th, INFINITE) == 0);
            HANDLE close_th = nullptr;
            tt_object *close_th_obj = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                if (closer_tid_ == me) {
                    if (joined || worker_done_) {
                        close_th = worker_thread_;
                        close_th_obj = worker_thread_obj_;
                        worker_thread_ = nullptr;
                        worker_thread_obj_ = nullptr;
                        worker_done_ = true;
                    }
                    closer_tid_ = 0;
                    pthread_cond_broadcast(&cv_);
                }
                closer_undo.end();
            }
            if (close_th) tt_handle_close_if(close_th, close_th_obj);
            if (close_th_obj) tt_object_release(close_th_obj);
        }
    }

    static void close_state_retire_at_end(void *p);

    static void close_state_drain(void *p)
    {
        auto *cs = static_cast<CloseState *>(p);
        if (!cs) return;
        if (!tt_unwind_ending) {
            if (cs->idx < cs->leftover.size()) {
                tt::UnwindUndo cont(cs, close_state_drain);
                while (cs->idx < cs->leftover.size()) {
                    release_cmd_refs(cs->leftover[cs->idx]);
                    cs->idx++;
                }
                cont.end();
            }
            DsQueue *q = cs->q;
            bool cleanup = cs->cleanup_here;
            DsQueue *drop_q = cs->retire_ref ? cs->q : nullptr;
            delete cs;
            q->join_worker();
            if (cleanup) q->uploader_.cleanup();
            if (drop_q) drop_q->drop_alive_ref();
            return;
        }
        DsQueue *drop_q = cs->retire_ref ? cs->q : nullptr;
        delete cs;
        if (drop_q) drop_q->drop_alive_ref();
    }

    static void drain_staged_oom(void *p)
    {
        if (!p || tt_unwind_ending) return;
        auto *q = static_cast<DsQueue *>(p);
        tt::UnwindUndo cont(q, drain_staged_oom, /*at_end=*/false);
        for (;;) {
            Cmd *back = nullptr;
            {
                tt::SysvScopedLock l(q->lock_);
                if (!q->staged_.empty()) back = &q->staged_.back();
            }
            if (!back) break;
            release_cmd_refs(*back);
            {
                tt::SysvScopedLock l(q->lock_);
                if (!q->staged_.empty()) q->staged_.pop_back();
            }
        }
        q->join_worker();
        bool do_cleanup = false;
        {
            tt::SysvScopedLock l(q->lock_);
            do_cleanup = q->cleanup_pending_;
            q->cleanup_pending_ = false;
        }
        if (do_cleanup) q->uploader_.cleanup();
        cont.end();
    }

    [[gnu::noinline]] void WINAPI close_impl(bool pin_self)
    {
        tt::UnwindUndo self_pin(nullptr, [](void *p) {
            if (p && !tt_unwind_ending) static_cast<DsQueue *>(p)->drop_alive_ref();
        });
        tt::UnwindUndo self_pin_end(nullptr, drop_alive_ref_at_end, /*at_end=*/true);
        if (pin_self) {
            tt::NoStop ns;
            __atomic_add_fetch(&alive_refs_, 1, __ATOMIC_ACQ_REL);
            self_pin.held(this);
            self_pin_end.held(this);
        }

        auto *cs = new (std::nothrow) CloseState{ this, {}, 0, false, false, nullptr };
        bool first_close = false;
        bool dec_global = false;
        {
            tt::SysvScopedLock l(lock_);
            if (!closed_) {
                first_close = true;
                __atomic_store_n(&closed_, true, __ATOMIC_RELEASE);
                __atomic_store_n(&abort_flag_, true, __ATOMIC_RELEASE);
                if (cs) cs->leftover.swap(staged_);
                __atomic_store_n(&staged_count_, 0u, __ATOMIC_RELEASE);
                dec_global = counted_;
                counted_ = false;
                pthread_cond_broadcast(&cv_);
            }
            if (!worker_started_ && dec_global) {
                if (cs) cs->cleanup_here = true;
                else cleanup_pending_ = true;
            }
        }
        if (custom_q_) custom_q_->wake_waiters();
        if (dec_global) {
            tt::SysvScopedLock gl(gstate().lock);
            if (gstate().active_queues > 0) gstate().active_queues--;
        }
        if (cs) {
            bool cleanup = false;
            {
                tt::UnwindUndo cs_undo(cs, close_state_drain);
                tt::UnwindUndo cs_end(cs, close_state_retire_at_end, /*at_end=*/true);
                while (cs->idx < cs->leftover.size()) {
                    release_cmd_refs(cs->leftover[cs->idx]);
                    cs->idx++;
                }
                cleanup = cs->cleanup_here;
                {
                    tt::NoStop ns;
                    cs_end.end();
                    cs_undo.end();
                }
                delete cs;
            }
            join_worker();
            if (cleanup) uploader_.cleanup();
        } else {
            if (first_close) drain_staged_oom(this);
            else join_worker();
        }
        if (pin_self) {
            bool last = false;
            {
                tt::NoStop ns;
                last = (__atomic_sub_fetch(&alive_refs_, 1, __ATOMIC_ACQ_REL) == 0);
                self_pin_end.end();
                self_pin.end();
            }
            if (last) destroy_queue(this);
        }
    }

    void WINAPI TT_NOSP Close() override
    {
        drain_retired_if_needed();
        close_impl(true);
    }

    [[gnu::noinline]] HANDLE WINAPI get_error_event_slow()
    {
        HANDLE dup = nullptr;
        if (tt_duplicate_handle_internal((HANDLE)(INT_PTR)-1, err_ev_handle_, (HANDLE)(INT_PTR)-1,
                                         &dup, 0, FALSE, 2u /* DUPLICATE_SAME_ACCESS */))
            return dup;
        return nullptr;
    }

    HANDLE WINAPI TT_NOSP GetErrorEvent() override
    {
        drain_retired_if_needed();
        if (!err_ev_handle_) return nullptr;
        return get_error_event_slow();
    }

    [[gnu::noinline]] void WINAPI retrieve_error_slow(DSTORAGE_ERROR_RECORD *record);

    void WINAPI TT_NOSP RetrieveErrorRecord(DSTORAGE_ERROR_RECORD *record) override;

    void WINAPI TT_NOSP Query(DSTORAGE_QUEUE_INFO *info) override;

    UINT32 WINAPI GetCompressionSupport(UINT8 format) override
    {
        if (format == DS_COMP_GDEFLATE) return DS_COMP_SUPPORT_CPU_FALLBACK;
        return DS_COMP_SUPPORT_NONE;
    }
};

void DsQueue::retire_queue_host(DsQueue *q)
{
    DsQueue *h = __atomic_load_n(&g_retired_queues_, __ATOMIC_RELAXED);
    do { q->next_retired_ = h; }
    while (!__atomic_compare_exchange_n(&g_retired_queues_, &h, q, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

void DsQueue::close_state_retire_at_end(void *p)
{
    if (!p || !tt_unwind_ending) return;
    auto *cs = static_cast<CloseState *>(p);
    if (cs->q) {
        __atomic_add_fetch(&cs->q->alive_refs_, 1, __ATOMIC_ACQ_REL);
        cs->retire_ref = true;
    }
    CloseState *h = __atomic_load_n(&g_retired_close_states_, __ATOMIC_RELAXED);
    do { cs->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_close_states_, &h, cs, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

/* Drained strictly from unlocked DirectStorage entry points (never inside TT_RETIRE_DRAIN_HOOK, as close_state_drain / ~DsQueue invoke guest D3D12 COM and wfso). */
[[gnu::noinline]] void WINAPI DsQueue::drain_retired_queues()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_close_states_, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&g_retired_queues_, __ATOMIC_ACQUIRE), 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo rest_cs(nullptr, [](void *p) {
        auto *rem = static_cast<CloseState *>(p);
        if (!rem) return;
        CloseState *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        CloseState *h = __atomic_load_n(&g_retired_close_states_, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_retired_close_states_, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    tt::UnwindUndo rest_u(nullptr, [](void *p) {
        auto *rem = static_cast<DsQueue *>(p);
        if (!rem) return;
        DsQueue *tail = rem;
        while (tail->next_retired_) tail = tail->next_retired_;
        DsQueue *h = __atomic_load_n(&g_retired_queues_, __ATOMIC_RELAXED);
        do { tail->next_retired_ = h; }
        while (!__atomic_compare_exchange_n(&g_retired_queues_, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    CloseState *cs_list = nullptr;
    DsQueue *list = nullptr;
    {
        tt::NoStop ns;
        cs_list = __atomic_exchange_n(&g_retired_close_states_, (CloseState *)nullptr, __ATOMIC_ACQ_REL);
        rest_cs.held(cs_list);
        list = __atomic_exchange_n(&g_retired_queues_, (DsQueue *)nullptr, __ATOMIC_ACQ_REL);
        rest_u.held(list);
    }
    while (cs_list) {
        CloseState *cur = cs_list;
        {
            tt::NoStop ns;
            cs_list = cur->next_retired;
            rest_cs.held(cs_list);
            cur->next_retired = nullptr;
        }
        close_state_drain(cur);
    }
    rest_cs.end();
    while (list) {
        DsQueue *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired_;
            rest_u.held(list);
            cur->next_retired_ = nullptr;
        }
        destroy_queue(cur);
    }
    rest_u.end();
}

/* ---- IDStorageFactory ---- */

class DsFactory final : public tt::Com<DsFactory, IDStorageFactory> {
    DsCustomDecompQueue custom_q_;

public:
    DsFactory() : custom_q_(static_cast<IDStorageFactory *>(this)) {}

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **ppv) override;

    HRESULT WINAPI CreateQueue(const DSTORAGE_QUEUE_DESC *desc, const GUID &riid, void **ppv) override
    {
        DsQueue::drain_retired_if_needed();
        GUID iid = {};
        if (!tt_com_qi_begin(tt_refiid_ptr(riid), ppv, &iid)) return E_POINTER;
        if (!tt_probe_read_obj(desc)) return E_POINTER;

        DSTORAGE_QUEUE_DESC snap = {};
        if (!tt_probe_peek_copy(&snap, desc, sizeof snap)) return E_POINTER;
        if (snap.SourceType != DS_SOURCE_FILE && snap.SourceType != DS_SOURCE_MEMORY)
            return E_DS_INVALID_SOURCE_TYPE;
        if (snap.Capacity < DS_MIN_QUEUE_CAP || snap.Capacity > DS_MAX_QUEUE_CAP)
            return E_DS_INVALID_QUEUE_CAPACITY;
        if (snap.Priority < DS_PRIO_LOW || snap.Priority > DS_PRIO_REALTIME)
            return E_DS_INVALID_QUEUE_PRIORITY;
        if (snap.Device && !tt_probe_com_iface(snap.Device, 3, true))
            return E_INVALIDARG;

        std::string name;
        if (snap.Name) {
            bool oom = false;
            if (!tt_peek_guest_astr(snap.Name, name, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        }

        DsQueue *q = new (std::nothrow) DsQueue(snap, std::move(name), &custom_q_, static_cast<IDStorageFactory *>(this));
        if (!q) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(q);
        q->init_device();
        if (!q->start_worker()) return E_FAIL;
        return q->QueryInterface(iid, ppv);
    }

    HRESULT WINAPI OpenFile(const WCHAR *path, const GUID &riid, void **ppv) override
    {
        DsQueue::drain_retired_if_needed();
        GUID iid = {};
        if (!tt_com_qi_begin(tt_refiid_ptr(riid), ppv, &iid)) return E_POINTER;

        std::u16string wpath;
        DWORD perr = 0;
        if (!tt_probe_copy_wstr_err(path, wpath, SIZE_MAX, &perr))
            return perr == 8u ? E_OUTOFMEMORY : (perr == 998u ? E_POINTER : E_INVALIDARG);
        if (wpath.empty()) return E_INVALIDARG;

        std::string u8 = tt_u16_to_utf8(wpath);
        char *unix_p = tt_win_to_unix(u8.c_str());
        if (!unix_p) return hr_from_win32(3u /* ERROR_PATH_NOT_FOUND */);

        int fd = tt_open_regular_ro(unix_p);
        if (fd < 0) {
            int e = errno;
            DWORD win_err = (e == EISDIR) ? 5u /* ERROR_ACCESS_DENIED */ : tt_errno_to_win(e);
            if (e == ENOENT) {
                /* Distinguish missing file (ERROR_FILE_NOT_FOUND) vs missing parent dir (ERROR_PATH_NOT_FOUND) */
                std::string pstr(unix_p);
                size_t slash = pstr.find_last_of('/');
                if (slash != std::string::npos && slash > 0) {
                    std::string parent = pstr.substr(0, slash);
                    struct stat pst = {};
                    if (stat(parent.c_str(), &pst) != 0) win_err = 3u; /* ERROR_PATH_NOT_FOUND */
                    else win_err = 2u; /* ERROR_FILE_NOT_FOUND */
                } else {
                    win_err = 2u;
                }
            }
            free(unix_p);
            return hr_from_win32(win_err);
        }
        free(unix_p);

        DsFile *f = new (std::nothrow) DsFile(fd, std::move(wpath));
        if (!f) { close(fd); return E_OUTOFMEMORY; }
        f->publish();
        HRESULT hr = f->QueryInterface(iid, ppv);
        f->Release();
        return hr;
    }

    HRESULT WINAPI CreateStatusArray(UINT32 capacity, const char *name, const GUID &riid, void **ppv) override
    {
        DsQueue::drain_retired_if_needed();
        GUID iid = {};
        if (!tt_com_qi_begin(tt_refiid_ptr(riid), ppv, &iid)) return E_POINTER;
        if (capacity == 0) return E_INVALIDARG;
        if (name) {
            std::string nm;
            bool oom = false;
            if (!tt_peek_guest_astr(name, nm, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        }
        DsStatusArray *sa = DsStatusArray::create(capacity);
        if (!sa) return E_OUTOFMEMORY;
        sa->publish();
        HRESULT hr = sa->QueryInterface(iid, ppv);
        sa->Release();
        return hr;
    }

    void WINAPI TT_NOSP SetDebugFlags(UINT32 flags) override
    {
        DsQueue::drain_retired_if_needed();
        __atomic_store_n(&gstate().debug_flags, flags, __ATOMIC_RELEASE);
    }

    HRESULT WINAPI SetStagingBufferSize(UINT32 size) override
    {
        DsQueue::drain_retired_if_needed();
        tt::ScopedLock l(gstate().lock);
        if (gstate().active_queues > 0) return E_DS_STAGING_BUFFER_LOCKED;
        if (size == 0) return E_DS_INVALID_STAGING_BUFFER_SZ;
        __atomic_store_n(&gstate().staging_size, size, __ATOMIC_RELEASE);
        return S_OK;
    }
};

/* Out-of-line non-COMDAT COM methods so inline tt_poke / tt_poke_copy / tt_peek_copy stay in .text (0 COMDAT tt_peek_table relocs) and 0 BB0 XMM6-15 spills. */

HRESULT WINAPI TT_NOSP DsFile::QueryInterface(const GUID &riid, void **ppv)
{
    GUID iid{};
    if (!tt_com_qi_begin(tt_refiid_ptr(riid), ppv, &iid)) return E_POINTER;
    if (iid == IID_IUnknown || iid == IID_IDStorageFile) {
        AddRef();
        return tt_com_qi_publish_ref(ppv, static_cast<IDStorageFile *>(this), static_cast<IDStorageFile *>(this));
    }
    return E_NOINTERFACE;
}

HRESULT WINAPI TT_NOSP DsStatusArray::QueryInterface(const GUID &riid, void **ppv)
{
    GUID iid{};
    if (!tt_com_qi_begin(tt_refiid_ptr(riid), ppv, &iid)) return E_POINTER;
    if (iid == IID_IUnknown || iid == IID_IDStorageStatusArray) {
        AddRef();
        return tt_com_qi_publish_ref(ppv, static_cast<IDStorageStatusArray *>(this), static_cast<IDStorageStatusArray *>(this));
    }
    return E_NOINTERFACE;
}

HRESULT WINAPI TT_NOSP DsGDeflateCodec::QueryInterface(const GUID &riid, void **ppv)
{
    GUID iid{};
    if (!tt_com_qi_begin(tt_refiid_ptr(riid), ppv, &iid)) return E_POINTER;
    if (iid == IID_IUnknown || iid == IID_IDStorageCompressionCodec) {
        AddRef();
        return tt_com_qi_publish_ref(ppv, static_cast<IDStorageCompressionCodec *>(this), static_cast<IDStorageCompressionCodec *>(this));
    }
    return E_NOINTERFACE;
}

[[gnu::noinline]] static WINAPI HRESULT ds_gdeflate_compress_ms(
    const void *uncompressedData, SIZE_T uncompressedDataSize,
    INT32 compressionSetting, void *compressedBuffer,
    SIZE_T compressedBufferSize, SIZE_T *compressedDataSize)
{
    if (uncompressedDataSize > 0 && !ds_probe_read(uncompressedData, uncompressedDataSize))
        return E_POINTER;
    if (compressedBufferSize > 0 && !ds_probe_write(compressedBuffer, compressedBufferSize))
        return E_POINTER;
    size_t bound = tt_gdeflate::compress_bound(uncompressedDataSize);
    if (bound == 0 || compressedBufferSize < 8u || !compressedBuffer)
        return E_INVALIDARG;

    DsBuf src_buf;
    if (uncompressedDataSize > 0) {
        if (!src_buf.alloc(uncompressedDataSize)) return E_OUTOFMEMORY;
        if (!tt_peek_copy(src_buf.ptr, uncompressedData, uncompressedDataSize))
            return E_POINTER;
    }

    size_t stage_cap = compressedBufferSize < bound ? compressedBufferSize : bound;
    DsBuf dst_buf;
    if (!dst_buf.alloc(stage_cap)) return E_OUTOFMEMORY;

    size_t out_sz = 0;
    if (!tt_gdeflate::compress(src_buf.ptr, uncompressedDataSize, compressionSetting,
                               dst_buf.ptr, stage_cap, &out_sz)) {
        return E_INVALIDARG;
    }
    if (out_sz > 0 && !tt_poke_copy(compressedBuffer, dst_buf.ptr, out_sz))
        return E_POINTER;
    if (!tt_poke(compressedDataSize, (SIZE_T)out_sz))
        return E_POINTER;
    return S_OK;
}

HRESULT WINAPI TT_NOSP DsGDeflateCodec::CompressBuffer(
    const void *uncompressedData, SIZE_T uncompressedDataSize,
    INT32 compressionSetting, void *compressedBuffer,
    SIZE_T compressedBufferSize, SIZE_T *compressedDataSize)
{
    SIZE_T z = 0;
    if (!compressedDataSize || !tt_poke(compressedDataSize, z)) return E_POINTER;
    if (uncompressedDataSize > 0 && !uncompressedData) return E_POINTER;
    if (compressedBufferSize > 0 && !compressedBuffer) return E_POINTER;
    return ds_gdeflate_compress_ms(uncompressedData, uncompressedDataSize, compressionSetting,
                                   compressedBuffer, compressedBufferSize, compressedDataSize);
}

[[gnu::noinline]] static WINAPI HRESULT ds_gdeflate_decompress_ms(
    const void *compressedData, SIZE_T compressedDataSize,
    void *uncompressedBuffer, SIZE_T uncompressedBufferSize,
    SIZE_T *uncompressedDataSize, uint32_t num_threads)
{
    if (compressedDataSize > 0 && !ds_probe_read(compressedData, compressedDataSize))
        return E_POINTER;
    if (uncompressedBufferSize > 0 && !ds_probe_write(uncompressedBuffer, uncompressedBufferSize))
        return E_POINTER;
    if (compressedDataSize < 8u)
        return E_DS_DECOMPRESSION_ERROR;

    DsBuf src_buf;
    if (!src_buf.alloc(compressedDataSize)) return E_OUTOFMEMORY;
    if (!tt_peek_copy(src_buf.ptr, compressedData, compressedDataSize))
        return E_POINTER;

    uint16_t nt = 0;
    uint32_t ts = 0, lts = 0;
    size_t parsed_u = 0;
    if (!tt_gdeflate::parse_header(src_buf.ptr, compressedDataSize, nt, ts, lts, parsed_u) ||
        parsed_u > uncompressedBufferSize) {
        return E_DS_DECOMPRESSION_ERROR;
    }

    DsBuf dst_buf;
    if (parsed_u > 0 && !dst_buf.alloc(parsed_u)) return E_OUTOFMEMORY;

    size_t out_sz = 0;
    if (!tt_gdeflate::decompress(src_buf.ptr, compressedDataSize,
                                 dst_buf.ptr, parsed_u, &out_sz, num_threads,
                                 &src_buf.ptr, &dst_buf.ptr, tt_heap_free)) {
        return E_DS_DECOMPRESSION_ERROR;
    }
    if (out_sz > 0 && !tt_poke_copy(uncompressedBuffer, dst_buf.ptr, out_sz))
        return E_POINTER;
    if (uncompressedDataSize && !tt_poke(uncompressedDataSize, (SIZE_T)out_sz))
        return E_POINTER;
    return S_OK;
}

HRESULT WINAPI TT_NOSP DsGDeflateCodec::DecompressBuffer(
    const void *compressedData, SIZE_T compressedDataSize,
    void *uncompressedBuffer, SIZE_T uncompressedBufferSize,
    SIZE_T *uncompressedDataSize)
{
    if (uncompressedDataSize) {
        SIZE_T z = 0;
        if (!tt_poke(uncompressedDataSize, z)) return E_POINTER;
    }
    if (!compressedData) return E_POINTER;
    if (uncompressedBufferSize > 0 && !uncompressedBuffer) return E_POINTER;
    return ds_gdeflate_decompress_ms(compressedData, compressedDataSize,
                                     uncompressedBuffer, uncompressedBufferSize,
                                     uncompressedDataSize, num_threads_);
}

[[gnu::noinline]] HRESULT WINAPI DsCustomDecompQueue::get_requests1_drain_ms(
    bool want_custom, bool want_builtin, UINT32 maxRequests,
    DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST *requests,
    UINT32 *numRequests)
{
    std::vector<DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST> matched;
    std::vector<Job *> taken;
    {
        tt::SysvScopedLock l(lock_);
        size_t n_match = 0;
        for (Job *j : pending_) {
            bool is_custom = j->req.CompressionFormat >= DS_COMP_CUSTOM_0;
            bool match = is_custom ? want_custom : want_builtin;
            if (match && n_match < maxRequests) ++n_match;
        }
        if (n_match > 0) {
            if (!tt::try_vec_grow(matched, n_match) || !tt::try_vec_grow(taken, n_match)) return E_OUTOFMEMORY;
            size_t w = 0;
            for (size_t i = 0; i < pending_.size(); ++i) {
                Job *j = pending_[i];
                bool is_custom = j->req.CompressionFormat >= DS_COMP_CUSTOM_0;
                bool match = is_custom ? want_custom : want_builtin;
                if (match && matched.size() < maxRequests) {
                    j->dequeued = true;
                    __atomic_add_fetch(&j->refs, 1u, __ATOMIC_ACQ_REL);
                    taken.push_back(j);
                    matched.push_back(j->req);
                } else {
                    pending_[w++] = j;
                }
            }
            pending_.resize(w);
            sync_counts_locked();
        }
        if (pending_.empty() && ev_obj_) {
            tt_event_reset(ev_obj_);
            __atomic_store_n(&ev_signaled_, (uint8_t)0, __ATOMIC_RELEASE);
        }
    }
    /* Write to guest buffers strictly off-lock with fault-safe copy; re-queue taken jobs on fault. */
    UINT32 nout = (UINT32)matched.size();
    bool ok = tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(numRequests), nout);
    bool poked_out = false;
    if (ok && nout) {
        poked_out = true;
        ok = tt_poke_copy(requests, matched.data(), (size_t)nout * sizeof(*requests));
    }
    if (!ok) {
        if (poked_out) tt_poke_zero_rollback(requests, (size_t)nout * sizeof(*requests));
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(numRequests), 0);
        if (!taken.empty()) {
            tt::SysvScopedLock l(lock_);
            if (!destroying_) {
                bool wake_waiters = false;
                for (size_t i = taken.size(); i-- > 0; ) {
                    Job *j = taken[i];
                    if (j->done) continue;
                    auto it = inflight_.find(j->req.Id);
                    if (it == inflight_.end()) continue;
                    if (tt::try_deque_push_ok(pending_)) {
                        j->dequeued = false;
                        pending_.push_front(j);
                    } else {
                        inflight_.erase(it);
                        j->hr = E_OUTOFMEMORY;
                        j->done = true;
                        /* Drop inflight_ map ref; taken[i] still holds >= 1 ref until off-lock release below. */
                        __atomic_sub_fetch(&j->refs, 1u, __ATOMIC_ACQ_REL);
                        wake_waiters = true;
                    }
                }
                sync_counts_locked();
                if (!pending_.empty() && ev_obj_) {
                    __atomic_store_n(&ev_signaled_, (uint8_t)1, __ATOMIC_RELEASE);
                    tt_event_set(ev_obj_);
                }
                if (wake_waiters) pthread_cond_broadcast(&wait_cv_);
            }
        }
    }
    for (Job *j : taken) j->release();
    return ok ? S_OK : E_POINTER;
}

[[gnu::noinline]] HRESULT WINAPI DsCustomDecompQueue::get_requests1_ms(
    UINT32 flags, UINT32 maxRequests,
    DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST *requests,
    UINT32 *numRequests)
{
    if (!tt_mem_writable(numRequests, sizeof(*numRequests))) return E_POINTER;
    if (maxRequests > 0 && !tt_probe_write_array(requests, maxRequests, sizeof(*requests)))
        return E_POINTER;

    bool want_custom  = (flags == 0) || ((flags & DS_GET_REQ_SELECT_CUSTOM) != 0);
    bool want_builtin = (flags == 0) || ((flags & DS_GET_REQ_SELECT_BUILTIN) != 0);
    if (!want_custom && !want_builtin) return E_INVALIDARG;

    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(numRequests), 0))
        return E_POINTER;

    if (__builtin_expect(__atomic_load_n(&pending_cnt_, __ATOMIC_ACQUIRE) == 0 &&
                         !__atomic_load_n(&ev_signaled_, __ATOMIC_ACQUIRE), 1))
        return S_OK;

    return get_requests1_drain_ms(want_custom, want_builtin, maxRequests, requests, numRequests);
}

HRESULT WINAPI TT_NOSP DsCustomDecompQueue::GetRequests(
    UINT32 maxRequests, DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST *requests,
    UINT32 *numRequests)
{
    return GetRequests1(DS_GET_REQ_SELECT_CUSTOM, maxRequests, requests, numRequests);
}

HRESULT WINAPI TT_NOSP DsCustomDecompQueue::GetRequests1(
    UINT32 flags, UINT32 maxRequests,
    DSTORAGE_CUSTOM_DECOMPRESSION_REQUEST *requests,
    UINT32 *numRequests)
{
    if (!numRequests) return E_POINTER;
    return get_requests1_ms(flags, maxRequests, requests, numRequests);
}

HRESULT WINAPI TT_NOSP DsQueue::QueryInterface(const GUID &riid, void **ppv)
{
    GUID iid{};
    if (!tt_com_qi_begin(tt_refiid_ptr(riid), ppv, &iid)) return E_POINTER;
    if (iid == IID_IUnknown || iid == IID_IDStorageQueue ||
        iid == IID_IDStorageQueue1 || iid == IID_IDStorageQueue2) {
        AddRef();
        return tt_com_qi_publish_ref(ppv, static_cast<IDStorageQueue2 *>(this), static_cast<IDStorageQueue2 *>(this));
    }
    return E_NOINTERFACE;
}

[[gnu::noinline]] void WINAPI DsQueue::retrieve_error_slow(DSTORAGE_ERROR_RECORD *record)
{
    if (!tt_probe_write_obj(record)) return;
    DSTORAGE_ERROR_RECORD snap;
    memset(&snap, 0, sizeof snap);
    {
        tt::SysvScopedLock l(err_lock_);
        memcpy(&snap, &err_rec_, sizeof snap);
        memset(&err_rec_, 0, sizeof err_rec_);
        if (err_ev_obj_) tt_event_reset(err_ev_obj_);
    }
    (void)tt_poke_copy(record, &snap, sizeof snap);
}

void WINAPI TT_NOSP DsQueue::RetrieveErrorRecord(DSTORAGE_ERROR_RECORD *record)
{
    drain_retired_if_needed();
    if (!record) return;
    if (__builtin_expect(__atomic_load_n(&err_rec_.FailureCount, __ATOMIC_ACQUIRE) == 0, 1)) {
        (void)tt_poke_zero(record, sizeof *record);
        return;
    }
    retrieve_error_slow(record);
}

void WINAPI TT_NOSP DsQueue::Query(DSTORAGE_QUEUE_INFO *info)
{
    drain_retired_if_needed();
    if (!info) return;
    DSTORAGE_QUEUE_INFO qi;
    memset(&qi, 0, sizeof qi);
    qi.Desc.SourceType = desc_.SourceType;
    qi.Desc.Capacity = desc_.Capacity;
    qi.Desc.Priority = desc_.Priority;
    qi.Desc.Name = desc_.Name;
    qi.Desc.Device = desc_.Device;
    uint32_t used = __atomic_load_n(&queued_reqs_, __ATOMIC_ACQUIRE);
    qi.EmptySlotCount = (used < desc_.Capacity) ? (UINT16)(desc_.Capacity - used) : (UINT16)0;
    uint32_t half = desc_.Capacity / 2u;
    uint32_t st = __atomic_load_n(&staged_count_, __ATOMIC_ACQUIRE);
    qi.RequestCountUntilAutoSubmit = (st < half) ? (UINT16)(half - st) : (UINT16)1;
    (void)tt_poke_copy(info, &qi, sizeof qi);
}

HRESULT WINAPI TT_NOSP DsFactory::QueryInterface(const GUID &riid, void **ppv)
{
    GUID iid{};
    if (!tt_com_qi_begin(tt_refiid_ptr(riid), ppv, &iid)) return E_POINTER;
    if (iid == IID_IUnknown || iid == IID_IDStorageFactory) {
        AddRef();
        return tt_com_qi_publish_ref(ppv, static_cast<IDStorageFactory *>(this), static_cast<IDStorageFactory *>(this));
    }
    if (iid == IID_IDStorageCustomDecompressionQueue || iid == IID_IDStorageCustomDecompressionQueue1) {
        AddRef();
        return tt_com_qi_publish_ref(ppv, static_cast<IDStorageCustomDecompressionQueue1 *>(&custom_q_), static_cast<IDStorageFactory *>(this));
    }
    return E_NOINTERFACE;
}

static DsFactory *g_factory_singleton = nullptr;

[[gnu::noinline, gnu::cold]] static WINAPI DsFactory *singleton_factory_slow()
{
    constexpr size_t fac_probe = sizeof(DsFactory) + ((sizeof(void *) > 512u ? sizeof(void *) : 512u) + 16u * sizeof(void *));
    if (!tt::try_alloc_probe(fac_probe)) return nullptr;
    tt::SysvScopedLock l(gstate().lock);
    DsFactory *cur = __atomic_load_n(&g_factory_singleton, __ATOMIC_RELAXED);
    if (!cur) {
        cur = new (std::nothrow) DsFactory();
        if (cur) __atomic_store_n(&g_factory_singleton, cur, __ATOMIC_RELEASE);
    }
    return cur;
}

static inline DsFactory *singleton_factory()
{
    DsFactory *cur = __atomic_load_n(&g_factory_singleton, __ATOMIC_ACQUIRE);
    return __builtin_expect(cur != nullptr, 1) ? cur : singleton_factory_slow();
}

} // namespace tt_ds

/* ---- Exported C Entry Points (dstorage.dll & dstoragecore.dll) ---- */

static WINAPI TT_NOSP HRESULT tt_DStorageGetFactory(const GUID *riid, void **ppv)
{
    tt_ds::DsQueue::drain_retired_if_needed();
    GUID iid{};
    if (!tt_com_qi_begin(riid, ppv, &iid)) return E_POINTER;
    tt_ds::DsFactory *f = tt_ds::singleton_factory();
    if (!f) return E_OUTOFMEMORY;
    return f->QueryInterface(iid, ppv);
}

static WINAPI HRESULT tt_DStorageSetConfiguration(const tt_ds::DSTORAGE_CONFIGURATION *configuration)
{
    tt_ds::DsQueue::drain_retired_if_needed();
    tt_ds::DSTORAGE_CONFIGURATION1 cfg1 = {};
    if (configuration) {
        if (!tt_probe_read_obj(configuration) || !tt_probe_peek_copy(&cfg1, configuration, sizeof(*configuration)))
            return E_POINTER;
    }
    tt::SysvScopedLock l(tt_ds::gstate().lock);
    if (tt_ds::gstate().active_queues > 0 || tt_ds::gstate().active_files > 0)
        return tt_ds::E_DS_STAGING_BUFFER_LOCKED;
    tt_ds::gstate().cfg = cfg1;
    __atomic_store_n(&tt_ds::gstate().decomp_threads, cfg1.NumBuiltInCpuDecompressionThreads, __ATOMIC_RELEASE);
    return S_OK;
}

static WINAPI HRESULT tt_DStorageSetConfiguration1(const tt_ds::DSTORAGE_CONFIGURATION1 *configuration)
{
    tt_ds::DsQueue::drain_retired_if_needed();
    tt_ds::DSTORAGE_CONFIGURATION1 cfg1 = {};
    if (configuration) {
        if (!tt_probe_read_obj(configuration) || !tt_probe_peek_copy(&cfg1, configuration, sizeof(cfg1)))
            return E_POINTER;
        if (cfg1.ForceFileBuffering && !cfg1.DisableBypassIO) return E_INVALIDARG;
    }
    tt::SysvScopedLock l(tt_ds::gstate().lock);
    if (tt_ds::gstate().active_queues > 0 || tt_ds::gstate().active_files > 0)
        return tt_ds::E_DS_STAGING_BUFFER_LOCKED;
    tt_ds::gstate().cfg = cfg1;
    __atomic_store_n(&tt_ds::gstate().decomp_threads, cfg1.NumBuiltInCpuDecompressionThreads, __ATOMIC_RELEASE);
    return S_OK;
}

static WINAPI HRESULT tt_DStorageCreateCompressionCodec(UINT8 format, UINT32 numThreads, const GUID *riid, void **ppv)
{
    tt_ds::DsQueue::drain_retired_if_needed();
    GUID iid = {};
    if (!tt_com_qi_begin(riid, ppv, &iid)) return E_POINTER;
    if (format != tt_ds::DS_COMP_GDEFLATE) return E_INVALIDARG;
    tt_ds::DsGDeflateCodec *codec = new (std::nothrow) tt_ds::DsGDeflateCodec(numThreads);
    if (!codec) return E_OUTOFMEMORY;
    HRESULT hr = codec->QueryInterface(iid, ppv);
    codec->Release();
    return hr;
}

TT_EXPORTS("dstorage", dstorage,
    TT_X(DStorageGetFactory),
    TT_X(DStorageSetConfiguration),
    TT_X(DStorageSetConfiguration1),
    TT_X(DStorageCreateCompressionCodec)
)

TT_EXPORTS("dstoragecore", dstoragecore,
    TT_X(DStorageGetFactory),
    TT_X(DStorageSetConfiguration),
    TT_X(DStorageSetConfiguration1),
    TT_X(DStorageCreateCompressionCodec)
)
