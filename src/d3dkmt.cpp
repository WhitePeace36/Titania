/*
 * Display kernel-mode thunks (gdi32!D3DKMT*, forwarded by win32u!NtGdiDdDDI* in syscall.cpp):
 * adapter enumeration and queries backed by src/display.cpp (/sys/class/drm), VidPn source
 * ownership, window occlusion, queued present limits, statistics, video memory info, and
 * vblank/scanline pacing. Cross-process shared resources and keyed mutexes remain honest
 * STATUS_NOT_SUPPORTED.
 */
#include "user.h"
#include "xwindow.h"
#include "com.h"
#include "gdi.h"
#include "display.h"
#include <ctype.h>
#include <algorithm>
#include <vector>

#define KMT_STATUS_SUCCESS                   ((NTSTATUS)0x00000000)
#define KMT_STATUS_NOT_IMPLEMENTED           ((NTSTATUS)0xC0000002)
#define KMT_STATUS_INVALID_HANDLE            ((NTSTATUS)0xC0000008)
#define KMT_STATUS_INVALID_PARAMETER         ((NTSTATUS)0xC000000D)
#define KMT_STATUS_NO_MEMORY                 ((NTSTATUS)0xC0000017)
#define KMT_STATUS_ACCESS_DENIED             ((NTSTATUS)0xC0000022)
#define KMT_STATUS_BUFFER_TOO_SMALL          ((NTSTATUS)0xC0000023)
#define KMT_STATUS_OBJECT_NAME_NOT_FOUND     ((NTSTATUS)0xC0000034)
#define KMT_STATUS_NOT_SUPPORTED             ((NTSTATUS)0xC00000BB)
#define KMT_STATUS_NOT_FOUND                 ((NTSTATUS)0xC0000225)
#define KMT_STATUS_GRAPHICS_PRESENT_OCCLUDED ((NTSTATUS)0xC01E0006)
#define KMT_STATUS_GRAPHICS_VIDPN_IN_USE     ((NTSTATUS)0xC01E0342)

/* Cross-process shared resources / keyed mutexes / private escape: honestly unsupported. */
#define KMT_UNSUPPORTED(name) static WINAPI NTSTATUS tt_##name(void *p) { (void)p; return KMT_STATUS_NOT_SUPPORTED; }
KMT_UNSUPPORTED(D3DKMTCreateDCFromMemory)
KMT_UNSUPPORTED(D3DKMTCreateKeyedMutex2)
KMT_UNSUPPORTED(D3DKMTDestroyAllocation)
KMT_UNSUPPORTED(D3DKMTDestroyDCFromMemory)
KMT_UNSUPPORTED(D3DKMTDestroyKeyedMutex)
KMT_UNSUPPORTED(D3DKMTDestroySynchronizationObject)
KMT_UNSUPPORTED(D3DKMTEscape)
KMT_UNSUPPORTED(D3DKMTOpenKeyedMutex)
KMT_UNSUPPORTED(D3DKMTOpenResource2)
KMT_UNSUPPORTED(D3DKMTOpenResourceFromNtHandle)
KMT_UNSUPPORTED(D3DKMTOpenSyncObjectFromNtHandle)
KMT_UNSUPPORTED(D3DKMTOpenSynchronizationObject)
KMT_UNSUPPORTED(D3DKMTQueryResourceInfo)
KMT_UNSUPPORTED(D3DKMTQueryResourceInfoFromNtHandle)
KMT_UNSUPPORTED(D3DKMTAcquireKeyedMutex)
KMT_UNSUPPORTED(D3DKMTReleaseKeyedMutex)

/* D3DKMTShareObjects takes 5 arguments (20 bytes on i386), unlike the 1-pointer D3DKMT_* calls above */
static WINAPI NTSTATUS tt_D3DKMTShareObjects(UINT count, const UINT *objects, void *attr, DWORD access, HANDLE *shared)
{
    (void)count; (void)objects; (void)attr; (void)access; (void)shared;
    return KMT_STATUS_NOT_SUPPORTED;
}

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
};
static_assert(sizeof(KMT_OPENGLINFO) == 524);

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

/* ---- adapter helpers ---- */

static constexpr UINT KMT_ADAPTER_BASE = 0x40000001u;
static constexpr UINT KMT_DRIVERVERSION_WDDM_3_1 = 3100;

static int kmt_find_adapter(UINT hAdapter, tt_display_adapter *out, size_t *total_out = nullptr)
{
    if (hAdapter < KMT_ADAPTER_BASE) return -1;
    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    if (total_out) *total_out = adapters.size();
    UINT idx = hAdapter - KMT_ADAPTER_BASE;
    if (idx >= adapters.size()) return -1;
    if (out) *out = adapters[idx];
    return (int)idx;
}

static int kmt_find_adapter_by_luid(DWORD lo, LONG hi, tt_display_adapter *out)
{
    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    for (size_t i = 0; i < adapters.size(); i++) {
        if (adapters[i].luid_low == lo && adapters[i].luid_high == hi) {
            if (out) *out = adapters[i];
            return (int)i;
        }
    }
    return -1;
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
    if (!tt::handle(h, TT_OBJ_PROCESS)) return KMT_STATUS_INVALID_HANDLE;
    if (require_query_info && !tt_process_access_ok(h, 0x0400 /* PROCESS_QUERY_INFORMATION */))
        return KMT_STATUS_ACCESS_DENIED;
    return KMT_STATUS_SUCCESS;
}

/* ---- adapter enumeration & open/close ---- */

static WINAPI NTSTATUS tt_D3DKMTEnumAdapters2(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_ENUMADAPTERS2 d;
    memcpy(&d, p, sizeof d);
    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    ULONG count = (ULONG)adapters.size();
    if (!d.pAdapters) {
        d.NumAdapters = count;
        memcpy(p, &d, sizeof d);
        return KMT_STATUS_SUCCESS;
    }
    if (d.NumAdapters < count) {
        d.NumAdapters = count;
        memcpy(p, &d, sizeof d);
        return KMT_STATUS_BUFFER_TOO_SMALL;
    }
    for (ULONG i = 0; i < count; i++) {
        KMT_ADAPTERINFO info = {};
        info.hAdapter = KMT_ADAPTER_BASE + i;
        info.AdapterLuid = { adapters[i].luid_low, adapters[i].luid_high };
        info.NumOfSources = adapters[i].num_sources;
        info.bPrecisePresentRegionsPreferred = FALSE;
        memcpy((char *)d.pAdapters + (size_t)i * sizeof info, &info, sizeof info);
    }
    d.NumAdapters = count;
    memcpy(p, &d, sizeof d);
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTEnumAdapters(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    ULONG count = (ULONG)std::min<size_t>(adapters.size(), KMT_MAX_ENUM_ADAPTERS);
    KMT_ENUMADAPTERS d = {};
    d.NumAdapters = count;
    for (ULONG i = 0; i < count; i++) {
        d.Adapters[i].hAdapter = KMT_ADAPTER_BASE + i;
        d.Adapters[i].AdapterLuid = { adapters[i].luid_low, adapters[i].luid_high };
        d.Adapters[i].NumOfSources = adapters[i].num_sources;
        d.Adapters[i].bPrecisePresentRegionsPreferred = FALSE;
    }
    memcpy(p, &d, sizeof d);
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromGdiDisplayName(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_OPENADAPTERFROMGDIDISPLAYNAME d;
    memcpy(&d, p, sizeof d);
    /* "\\.\DISPLAYn" */
    const WCHAR *n = d.DeviceName;
    int idx = 0;
    static const char pre[] = "\\\\.\\DISPLAY";
    for (int i = 0; pre[i]; i++)
        if (n[i] != (WCHAR)pre[i]) return KMT_STATUS_OBJECT_NAME_NOT_FOUND;
    const WCHAR *c = n + 11, *end = n + 32;
    if (c >= end || *c < '0' || *c > '9') return KMT_STATUS_OBJECT_NAME_NOT_FOUND;
    for (; c < end && *c >= '0' && *c <= '9'; c++) {
        if (idx > 100000) return KMT_STATUS_OBJECT_NAME_NOT_FOUND;
        idx = idx * 10 + (*c - '0');
    }
    if (c >= end || *c != 0) return KMT_STATUS_OBJECT_NAME_NOT_FOUND;
    if (idx < 1 || idx > tt_wl_monitor_count()) return KMT_STATUS_OBJECT_NAME_NOT_FOUND;
    tt_display_adapter a;
    tt_display_adapter_info(&a);
    d.hAdapter = KMT_ADAPTER_BASE;
    d.AdapterLuid = { a.luid_low, a.luid_high };
    d.VidPnSourceId = (UINT)(idx - 1);
    memcpy(p, &d, sizeof d);
    return KMT_STATUS_SUCCESS;
}

/* the monitor a window is on: the output the compositor shows its surface on (wl_surface.enter),
 * else its fullscreen monitor, else the primary; child windows use their toplevel */
static int window_monitor(HWND h)
{
    tt_window *w = tt_window_get(h);
    for (int depth = 0; w && !w->wl && w->parent && depth < 64; depth++) w = tt_window_get(w->parent);
    if (!w) return 0;
    int i = w->wl ? tt_wl_window_monitor(w->wl) : -1;
    if (i < 0 && w->fullscreen) i = w->fs_monitor;
    return i >= 0 && i < tt_wl_monitor_count() ? i : 0;
}

/* D3DKMT_OPENADAPTERFROMHDC: the source of the monitor the DC belongs to (display DCs: theirs;
 * window DCs: their window's; memory DCs: the primary). Not a DC: STATUS_INVALID_PARAMETER. */
static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromHdc(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_OPENADAPTERFROMHDC d;
    memcpy(&d, p, sizeof d);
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
    tt_display_adapter a;
    tt_display_adapter_info(&a);
    d.hAdapter = KMT_ADAPTER_BASE;
    d.AdapterLuid = { a.luid_low, a.luid_high };
    d.VidPnSourceId = (UINT)mon;
    memcpy(p, &d, sizeof d);
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromLuid(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_OPENADAPTERFROMLUID d;
    memcpy(&d, p, sizeof d);
    int idx = kmt_find_adapter_by_luid(d.AdapterLuid.LowPart, d.AdapterLuid.HighPart, nullptr);
    if (idx < 0) return KMT_STATUS_NOT_FOUND;
    d.hAdapter = KMT_ADAPTER_BASE + (UINT)idx;
    memcpy(p, &d, sizeof d);
    return KMT_STATUS_SUCCESS;
}

static std::string to_upper_ascii(const std::string &in)
{
    std::string s = in;
    for (char &c : s) c = (char)toupper((unsigned char)c);
    return s;
}

static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromDeviceName(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_OPENADAPTERFROMDEVICENAME d;
    memcpy(&d, p, sizeof d);
    if (!d.pDeviceName || !d.pDeviceName[0]) return KMT_STATUS_INVALID_PARAMETER;
    char *u = tt_w2u(d.pDeviceName, -1);
    if (!u) return KMT_STATUS_NO_MEMORY;
    std::string raw(u);
    free(u);

    std::string up = to_upper_ascii(raw);
    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    int matched = -1;

    /* 1. GDI display name: \\.\DISPLAYn (or \??\DISPLAYn / \\?\DISPLAYn) */
    if (!up.compare(0, 11, "\\\\.\\DISPLAY") || !up.compare(0, 11, "\\??\\DISPLAY") || !up.compare(0, 11, "\\\\?\\DISPLAY")) {
        if (up.size() > 11 && isdigit((unsigned char)up[11])) {
            int idx = 0;
            bool ok = true;
            for (size_t i = 11; i < up.size(); i++) {
                if (!isdigit((unsigned char)up[i]) || idx > 100000) { ok = false; break; }
                idx = idx * 10 + (up[i] - '0');
            }
            if (ok && idx >= 1 && idx <= tt_wl_monitor_count()) matched = 0;
        } else if (up.size() > 12 && up[11] == '#' &&
                   (!up.compare(0, 4, "\\??\\") || !up.compare(0, 4, "\\\\?\\"))) {
            /* PnP display/monitor interface path: \??\DISPLAY#... or \\?\DISPLAY#... */
            matched = 0;
        }
    }
    /* 2. PCI display adapter PnP interface path: \\?\PCI#... or \??\PCI#... */
    if (matched < 0 && (!up.compare(0, 8, "\\\\?\\PCI#") || !up.compare(0, 8, "\\??\\PCI#"))) {
        std::string body = up.substr(4);
        for (char &c : body) if (c == '#') c = '\\';
        /* Strip trailing \{interface-guid} suffix if present */
        size_t last_bs = body.rfind('\\');
        if (last_bs != std::string::npos && last_bs + 1 < body.size() && body[last_bs + 1] == '{')
            body.resize(last_bs);
        for (size_t i = 0; i < adapters.size(); i++) {
            std::string aid = to_upper_ascii(tt_display_adapter_id(adapters[i]));
            std::string hwid = to_upper_ascii(tt_display_adapter_hwid(adapters[i]));
            char vd[32];
            snprintf(vd, sizeof vd, "PCI\\VEN_%04X&DEV_%04X", adapters[i].ven, adapters[i].dev);
            if (body == aid || body == hwid || !body.compare(0, hwid.size(), hwid) || !body.compare(0, strlen(vd), vd)) {
                matched = (int)i;
                break;
            }
        }
    }

    if (matched < 0) return KMT_STATUS_INVALID_PARAMETER;
    d.hAdapter = KMT_ADAPTER_BASE + (UINT)matched;
    d.AdapterLuid = { adapters[matched].luid_low, adapters[matched].luid_high };
    memcpy(p, &d, sizeof d);
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTCloseAdapter(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    UINT hAdapter = 0;
    memcpy(&hAdapter, p, sizeof hAdapter);
    return kmt_find_adapter(hAdapter, nullptr) >= 0 ? KMT_STATUS_SUCCESS : KMT_STATUS_INVALID_PARAMETER;
}

/* ---- devices, VidPn source ownership, queued limits, occlusion ---- */

enum { VIDPN_UNOWNED, VIDPN_SHARED, VIDPN_EXCLUSIVE, VIDPN_EXCLUSIVEGDI, VIDPN_EMULATED };
enum { KMT_SET_QUEUEDLIMIT_PRESENT = 1, KMT_GET_QUEUEDLIMIT_PRESENT = 2 };
static constexpr UINT KMT_DEFAULT_QUEUED_PRESENT_LIMIT = 3;
static constexpr UINT KMT_MAX_QUEUED_PRESENT_LIMIT = 16;

struct kmt_device { UINT handle; UINT adapter; UINT queued_present_limit; };
struct vidpn_owner { UINT device, source, type; };

static pthread_mutex_t kmt_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<kmt_device> kmt_devices;
static std::vector<vidpn_owner> vidpn_owners;

static kmt_device *find_device_locked(UINT hDevice)
{
    if (!hDevice) return nullptr;
    for (auto &dev : kmt_devices) if (dev.handle == hDevice) return &dev;
    return nullptr;
}

static void vidpn_release_locked(UINT device)
{
    vidpn_owners.erase(std::remove_if(vidpn_owners.begin(), vidpn_owners.end(),
                                      [device](const vidpn_owner &o) { return o.device == device; }),
                       vidpn_owners.end());
}

static NTSTATUS vidpn_check_locked(UINT device, UINT source, UINT type)
{
    for (const auto &o : vidpn_owners) {
        if (!o.device || o.source != source) continue;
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

static NTSTATUS vidpn_set_locked(UINT device, UINT source, UINT type)
{
    for (auto &o : vidpn_owners) {
        if (o.device == device && o.source == source) { o.type = type; return KMT_STATUS_SUCCESS; }
    }
    vidpn_owners.push_back({ device, source, type });
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTCreateDevice(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_CREATEDEVICE d;
    memcpy(&d, p, sizeof d);
    if (kmt_find_adapter(d.hAdapter, nullptr) < 0) return KMT_STATUS_INVALID_PARAMETER;
    static UINT next_dev = 0x40000100u;
    UINT hdev = __atomic_add_fetch(&next_dev, 1, __ATOMIC_RELAXED);
    if (!hdev) hdev = __atomic_add_fetch(&next_dev, 1, __ATOMIC_RELAXED);
    {
        tt::ScopedLock l(kmt_lock);
        kmt_devices.push_back({ hdev, d.hAdapter, KMT_DEFAULT_QUEUED_PRESENT_LIMIT });
    }
    d.hDevice = hdev;
    d.pCommandBuffer = nullptr;
    d.CommandBufferSize = 0;
    d.pAllocationList = nullptr;
    d.AllocationListSize = 0;
    d.pPatchLocationList = nullptr;
    d.PatchLocationListSize = 0;
    memcpy(p, &d, sizeof d);
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTDestroyDevice(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    UINT hDevice = 0;
    memcpy(&hDevice, p, sizeof hDevice);
    if (!hDevice) return KMT_STATUS_INVALID_PARAMETER;
    tt::ScopedLock l(kmt_lock);
    auto it = std::find_if(kmt_devices.begin(), kmt_devices.end(),
                           [hDevice](const kmt_device &d) { return d.handle == hDevice; });
    if (it == kmt_devices.end()) return KMT_STATUS_INVALID_PARAMETER;
    kmt_devices.erase(it);
    vidpn_release_locked(hDevice);
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTSetVidPnSourceOwner(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_SETVIDPNSOURCEOWNER d;
    memcpy(&d, p, sizeof d);
    if (!d.hDevice || (d.VidPnSourceCount && (!d.pType || !d.pVidPnSourceId)))
        return KMT_STATUS_INVALID_PARAMETER;
    tt::ScopedLock l(kmt_lock);
    if (!find_device_locked(d.hDevice)) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS st = KMT_STATUS_SUCCESS;
    for (UINT i = 0; i < d.VidPnSourceCount && !st; i++) {
        UINT src = 0, ty = 0;
        memcpy(&src, d.pVidPnSourceId + i, sizeof src);
        memcpy(&ty, d.pType + i, sizeof ty);
        st = vidpn_check_locked(d.hDevice, src, ty);
    }
    if (!st && !d.VidPnSourceCount && !d.pType && !d.pVidPnSourceId) vidpn_release_locked(d.hDevice);
    for (UINT i = 0; i < d.VidPnSourceCount && !st; i++) {
        UINT src = 0, ty = 0;
        memcpy(&src, d.pVidPnSourceId + i, sizeof src);
        memcpy(&ty, d.pType + i, sizeof ty);
        st = vidpn_set_locked(d.hDevice, src, ty);
    }
    return st;
}

static WINAPI NTSTATUS tt_D3DKMTCheckVidPnExclusiveOwnership(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_CHECKVIDPNEXCLUSIVEOWNERSHIP d;
    memcpy(&d, p, sizeof d);
    if (kmt_find_adapter(d.hAdapter, nullptr) < 0) return KMT_STATUS_INVALID_PARAMETER;
    NTSTATUS st = KMT_STATUS_SUCCESS;
    tt::ScopedLock l(kmt_lock);
    for (const auto &o : vidpn_owners)
        if (o.device && o.source == d.VidPnSourceId && o.type == VIDPN_EXCLUSIVE)
            st = KMT_STATUS_GRAPHICS_PRESENT_OCCLUDED;
    return st;
}

static WINAPI NTSTATUS tt_D3DKMTCheckOcclusion(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_CHECKOCCLUSION d;
    memcpy(&d, p, sizeof d);
    if (!d.hWnd) return KMT_STATUS_INVALID_PARAMETER;
    int mon = 0;
    tt_window *w = tt_window_get(d.hWnd);
    if (!w) {
        tt_xwin_info xi;
        if (!tt_xwin_query(d.hWnd, &xi)) return KMT_STATUS_INVALID_PARAMETER;
        if (!xi.visible || xi.iconic) return KMT_STATUS_GRAPHICS_PRESENT_OCCLUDED;
    } else {
        if (w->destroyed) return KMT_STATUS_INVALID_PARAMETER;
        for (int depth = 0; w && depth < 64; depth++) {
            if (!w->visible || w->minimized || w->message_only)
                return KMT_STATUS_GRAPHICS_PRESENT_OCCLUDED;
            if (!w->parent || w->parent == (HWND)(LONG_PTR)-3 /* HWND_MESSAGE */) break;
            w = tt_window_get(w->parent);
        }
        mon = window_monitor(d.hWnd);
    }
    tt::ScopedLock l(kmt_lock);
    for (const auto &o : vidpn_owners)
        if (o.device && o.source == (UINT)mon && o.type == VIDPN_EXCLUSIVE)
            return KMT_STATUS_GRAPHICS_PRESENT_OCCLUDED;
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTSetQueuedLimit(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_SETQUEUEDLIMIT d;
    memcpy(&d, p, sizeof d);
    tt::ScopedLock l(kmt_lock);
    kmt_device *dev = find_device_locked(d.hDevice);
    if (!dev) return KMT_STATUS_INVALID_PARAMETER;
    if (d.Type == KMT_SET_QUEUEDLIMIT_PRESENT) {
        if (d.QueuedPresentLimit > KMT_MAX_QUEUED_PRESENT_LIMIT) return KMT_STATUS_INVALID_PARAMETER;
        dev->queued_present_limit = d.QueuedPresentLimit ? d.QueuedPresentLimit : KMT_DEFAULT_QUEUED_PRESENT_LIMIT;
        return KMT_STATUS_SUCCESS;
    }
    if (d.Type == KMT_GET_QUEUEDLIMIT_PRESENT) {
        d.QueuedPresentLimit = dev->queued_present_limit;
        memcpy(p, &d, sizeof d);
        return KMT_STATUS_SUCCESS;
    }
    return KMT_STATUS_INVALID_PARAMETER;
}

/* ---- adapter & memory queries ---- */

static WINAPI NTSTATUS tt_D3DKMTQueryAdapterInfo(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_QUERYADAPTERINFO d;
    memcpy(&d, p, sizeof d);
    tt_display_adapter ad;
    size_t total = 0;
    int idx = kmt_find_adapter(d.hAdapter, &ad, &total);
    if (idx < 0 || !d.pPrivateDriverData) return KMT_STATUS_INVALID_PARAMETER;

    switch (d.Type) {
    case 1: /* KMTQAITYPE_UMDRIVERNAME */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_UMDFILENAMEINFO)) return KMT_STATUS_INVALID_PARAMETER;
        KMT_UMDFILENAMEINFO info = {};
        memcpy(&info.Version, d.pPrivateDriverData, sizeof info.Version);
        if (info.Version >= 6 /* NUM_KMTUMDVERSIONS */) return KMT_STATUS_INVALID_PARAMETER;
        const char *dll = "C:\\Windows\\System32\\d3d12.dll";
        if (info.Version == 0) dll = "C:\\Windows\\System32\\d3d9.dll";
        else if (info.Version == 1) dll = "C:\\Windows\\System32\\d3d10.dll";
        else if (info.Version == 2) dll = "C:\\Windows\\System32\\d3d11.dll";
        else if (ad.ven == 0x1002) dll = TT_64 ? "C:\\Windows\\System32\\amdxc64.dll" : "C:\\Windows\\System32\\amdxc32.dll";
        kmt_utf8_to_wbuf(info.UmdFileName, MAX_PATH, dll);
        memcpy(d.pPrivateDriverData, &info, sizeof info);
        return KMT_STATUS_SUCCESS;
    }
    case 2: /* KMTQAITYPE_UMOPENGLINFO */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_OPENGLINFO)) return KMT_STATUS_INVALID_PARAMETER;
        KMT_OPENGLINFO info = {};
        kmt_utf8_to_wbuf(info.UMOpenglICDFileName, MAX_PATH, "opengl32.dll");
        info.Version = 5;
        memcpy(d.pPrivateDriverData, &info, sizeof info);
        return KMT_STATUS_SUCCESS;
    }
    case 3: /* KMTQAITYPE_GETSEGMENTSIZE */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_SEGMENTSIZEINFO)) return KMT_STATUS_INVALID_PARAMETER;
        KMT_SEGMENTSIZEINFO info = { ad.vram_total, 0, ad.shared_mem };
        memcpy(d.pPrivateDriverData, &info, sizeof info);
        return KMT_STATUS_SUCCESS;
    }
    case 4:  /* KMTQAITYPE_ADAPTERGUID */
    case 52: /* KMTQAITYPE_ADAPTERGUID_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(GUID)) return KMT_STATUS_INVALID_PARAMETER;
        GUID g = kmt_adapter_guid(ad);
        memcpy(d.pPrivateDriverData, &g, sizeof g);
        return KMT_STATUS_SUCCESS;
    }
    case 6:  /* KMTQAITYPE_ADAPTERADDRESS */
    case 53: /* KMTQAITYPE_ADAPTERADDRESS_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_ADAPTERADDRESS)) return KMT_STATUS_INVALID_PARAMETER;
        KMT_ADAPTERADDRESS addr = { ad.pci_bus, ad.pci_dev, ad.pci_func };
        memcpy(d.pPrivateDriverData, &addr, sizeof addr);
        return KMT_STATUS_SUCCESS;
    }
    case 8:  /* KMTQAITYPE_ADAPTERREGISTRYINFO */
    case 54: /* KMTQAITYPE_ADAPTERREGISTRYINFO_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_ADAPTERREGISTRYINFO)) return KMT_STATUS_INVALID_PARAMETER;
        KMT_ADAPTERREGISTRYINFO *reg = (KMT_ADAPTERREGISTRYINFO *)calloc(1, sizeof *reg);
        if (!reg) return KMT_STATUS_NO_MEMORY;
        kmt_utf8_to_wbuf(reg->AdapterString, MAX_PATH, ad.name);
        kmt_utf8_to_wbuf(reg->ChipType, MAX_PATH, ad.name);
        kmt_utf8_to_wbuf(reg->BiosString, MAX_PATH, ad.name);
        kmt_utf8_to_wbuf(reg->DacType, MAX_PATH, "Internal DAC(400MHz)");
        memcpy(d.pPrivateDriverData, reg, sizeof *reg);
        free(reg);
        return KMT_STATUS_SUCCESS;
    }
    case 11: /* KMTQAITYPE_CHECKDRIVERUPDATESTATUS */
    case 55: /* KMTQAITYPE_CHECKDRIVERUPDATESTATUS_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(BOOL)) return KMT_STATUS_INVALID_PARAMETER;
        BOOL updating = FALSE;
        memcpy(d.pPrivateDriverData, &updating, sizeof updating);
        return KMT_STATUS_SUCCESS;
    }
    case 13: /* KMTQAITYPE_DRIVERVERSION */
    case 56: /* KMTQAITYPE_DRIVERVERSION_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(UINT)) return KMT_STATUS_INVALID_PARAMETER;
        UINT ver = KMT_DRIVERVERSION_WDDM_3_1;
        memcpy(d.pPrivateDriverData, &ver, sizeof ver);
        return KMT_STATUS_SUCCESS;
    }
    case 15: /* KMTQAITYPE_ADAPTERTYPE */
    case 57: /* KMTQAITYPE_ADAPTERTYPE_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(UINT)) return KMT_STATUS_INVALID_PARAMETER;
        UINT val = 1u /* RenderSupported */ | (1u << 8) /* ACGSupported */;
        if (ad.num_sources > 0) val |= (1u << 1) /* DisplaySupported */;
        if (idx == 0) val |= (1u << 3) /* PostDevice */;
        if (ad.integrated) val |= (1u << 5) /* HybridIntegrated */;
        else if (total > 1) val |= (1u << 4) /* HybridDiscrete */;
        memcpy(d.pPrivateDriverData, &val, sizeof val);
        return KMT_STATUS_SUCCESS;
    }
    case 17: /* KMTQAITYPE_WDDM_1_2_CAPS */
    case 58: /* KMTQAITYPE_WDDM_1_2_CAPS_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_WDDM_1_2_CAPS)) return KMT_STATUS_INVALID_PARAMETER;
        KMT_WDDM_1_2_CAPS caps = { 100 /* DMA_BUFFER */, 100 /* DMA_BUFFER */, 0x1DFu };
        memcpy(d.pPrivateDriverData, &caps, sizeof caps);
        return KMT_STATUS_SUCCESS;
    }
    case 18: /* KMTQAITYPE_UMD_DRIVER_VERSION */
    case 49: /* KMTQAITYPE_KMD_DRIVER_VERSION */ {
        if (d.PrivateDriverDataSize < sizeof(ULONGLONG)) return KMT_STATUS_INVALID_PARAMETER;
        ULONGLONG ver = TT_DISPLAY_DRIVER_VERSION;
        memcpy(d.pPrivateDriverData, &ver, sizeof ver);
        return KMT_STATUS_SUCCESS;
    }
    case 22: /* KMTQAITYPE_WDDM_1_3_CAPS */
    case 59: /* KMTQAITYPE_WDDM_1_3_CAPS_RENDER */ {
        if (d.PrivateDriverDataSize < sizeof(UINT)) return KMT_STATUS_INVALID_PARAMETER;
        UINT caps = (1u << 4) /* SupportVirtualModes */;
        if (ad.integrated) caps |= (1u << 1) /* IsHybridIntegratedGPU */;
        else if (total > 1) caps |= (1u << 2) /* IsHybridDiscreteGPU */;
        memcpy(d.pPrivateDriverData, &caps, sizeof caps);
        return KMT_STATUS_SUCCESS;
    }
    case 24: /* KMTQAITYPE_WDDM_2_0_CAPS */ {
        if (d.PrivateDriverDataSize < sizeof(UINT)) return KMT_STATUS_INVALID_PARAMETER;
        /* Support64BitAtomics (0) | GpuMmuSupported (1) | SupportContextlessPresent (4) */
        UINT caps = 0x13u;
        memcpy(d.pPrivateDriverData, &caps, sizeof caps);
        return KMT_STATUS_SUCCESS;
    }
    case 30: /* KMTQAITYPE_PHYSICALADAPTERCOUNT */ {
        if (d.PrivateDriverDataSize < sizeof(UINT)) return KMT_STATUS_INVALID_PARAMETER;
        UINT count = 1;
        memcpy(d.pPrivateDriverData, &count, sizeof count);
        return KMT_STATUS_SUCCESS;
    }
    case 31: /* KMTQAITYPE_PHYSICALADAPTERDEVICEIDS */ {
        if (d.PrivateDriverDataSize < sizeof(KMT_QUERY_DEVICE_IDS)) return KMT_STATUS_INVALID_PARAMETER;
        KMT_QUERY_DEVICE_IDS ids = {};
        memcpy(&ids.PhysicalAdapterIndex, d.pPrivateDriverData, sizeof ids.PhysicalAdapterIndex);
        if (ids.PhysicalAdapterIndex != 0) return KMT_STATUS_INVALID_PARAMETER;
        ids.VendorID = ad.ven;
        ids.DeviceID = ad.dev;
        ids.SubVendorID = ad.sven;
        ids.SubSystemID = ad.sdev;
        ids.RevisionID = ad.rev;
        ids.BusType = ad.pci ? 5u /* PCIe */ : 0u;
        memcpy(d.pPrivateDriverData, &ids, sizeof ids);
        return KMT_STATUS_SUCCESS;
    }
    case 60: /* KMTQAITYPE_QUERY_ADAPTER_UNIQUE_GUID */ {
        if (d.PrivateDriverDataSize < 40 * sizeof(WCHAR)) return KMT_STATUS_INVALID_PARAMETER;
        char buf[40];
        snprintf(buf, sizeof buf, "{%08X-%04X-%04X-%04X-%04X%08X}",
                 ad.hash, ad.ven, ad.dev, 0x5454u, ad.sven, (unsigned)ad.sdev << 16 | ad.rev);
        WCHAR wbuf[40] = {};
        kmt_utf8_to_wbuf(wbuf, 40, buf);
        memcpy(d.pPrivateDriverData, wbuf, sizeof wbuf);
        return KMT_STATUS_SUCCESS;
    }
    case 65: /* KMTQAITYPE_DRIVER_DESCRIPTION */
    case 66: /* KMTQAITYPE_DRIVER_DESCRIPTION_RENDER */ {
        if (d.PrivateDriverDataSize < 4096 * sizeof(WCHAR)) return KMT_STATUS_INVALID_PARAMETER;
        WCHAR *wbuf = (WCHAR *)calloc(4096, sizeof(WCHAR));
        if (!wbuf) return KMT_STATUS_NO_MEMORY;
        kmt_utf8_to_wbuf(wbuf, 4096, ad.name);
        memcpy(d.pPrivateDriverData, wbuf, 4096 * sizeof(WCHAR));
        free(wbuf);
        return KMT_STATUS_SUCCESS;
    }
    case 70: /* KMTQAITYPE_WDDM_2_7_CAPS */
    case 75: /* KMTQAITYPE_WDDM_2_9_CAPS */
    case 77: /* KMTQAITYPE_WDDM_3_0_CAPS */
    case 80: /* KMTQAITYPE_WDDM_3_1_CAPS */ {
        if (d.PrivateDriverDataSize < sizeof(UINT)) return KMT_STATUS_INVALID_PARAMETER;
        UINT caps = 0;
        memcpy(d.pPrivateDriverData, &caps, sizeof caps);
        return KMT_STATUS_SUCCESS;
    }
    default:
        TT_TRACE("d3dkmt: QueryAdapterInfo unhandled type %u\n", d.Type);
        return KMT_STATUS_NOT_IMPLEMENTED;
    }
}

static WINAPI NTSTATUS tt_D3DKMTQueryVideoMemoryInfo(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_QUERYVIDEOMEMORYINFO d;
    memcpy(&d, p, sizeof d);
    if (d.MemorySegmentGroup > 1 || d.PhysicalAdapterIndex > 0) return KMT_STATUS_INVALID_PARAMETER;
    if (NTSTATUS st = kmt_validate_process(d.hProcess, true)) return st;
    tt_display_adapter ad;
    if (kmt_find_adapter(d.hAdapter, &ad) < 0) return KMT_STATUS_INVALID_PARAMETER;
    if (d.MemorySegmentGroup == 0) {
        d.Budget = ad.vram_total;
        d.CurrentUsage = std::min<uint64_t>(ad.vram_used, d.Budget);
    } else {
        d.Budget = ad.shared_mem;
        d.CurrentUsage = 0;
    }
    d.CurrentReservation = 0;
    d.AvailableForReservation = d.Budget / 2;
    memcpy(p, &d, sizeof d);
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTQueryStatistics(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    UINT type = 0;
    KMT_LUID luid = {};
    HANDLE hProcess = nullptr;
    memcpy(&type, p, sizeof type);
    memcpy(&luid, (const char *)p + offsetof(KMT_QUERYSTATISTICS, AdapterLuid), sizeof luid);
    memcpy(&hProcess, (const char *)p + offsetof(KMT_QUERYSTATISTICS, hProcess), sizeof hProcess);

    tt_display_adapter ad;
    if (kmt_find_adapter_by_luid(luid.LowPart, luid.HighPart, &ad) < 0)
        return KMT_STATUS_INVALID_PARAMETER;

    bool need_proc = (type == 1 || type == 2 || type == 4 || type == 6 || type == 8);
    if (need_proc) {
        if (NTSTATUS st = kmt_validate_process(hProcess, false)) return st;
    }

    KMT_QS_RESULT res = {};
    ULONG sub_id = 0;
    if (type >= 3 && type <= 8)
        memcpy(&sub_id, (const char *)p + offsetof(KMT_QUERYSTATISTICS, QuerySegment), sizeof sub_id);

    switch (type) {
    case 0: /* D3DKMT_QUERYSTATISTICS_ADAPTER */
        res.AdapterInformation.NbSegments = 2;
        res.AdapterInformation.NodeCount = 1;
        res.AdapterInformation.VidPnSourceCount = ad.num_sources;
        res.AdapterInformation.VSyncEnabled = 1;
        break;
    case 1: /* D3DKMT_QUERYSTATISTICS_PROCESS */
        res.ProcessInformation.NodeCount = 1;
        res.ProcessInformation.VidPnSourceCount = ad.num_sources;
        break;
    case 2: /* D3DKMT_QUERYSTATISTICS_PROCESS_ADAPTER */
        res.ProcessAdapterInformation.NbSegments = 2;
        res.ProcessAdapterInformation.NodeCount = 1;
        res.ProcessAdapterInformation.VidPnSourceCount = ad.num_sources;
        break;
    case 3: /* D3DKMT_QUERYSTATISTICS_SEGMENT */
        if (sub_id >= 2) return KMT_STATUS_INVALID_PARAMETER;
        if (sub_id == 0) {
            res.SegmentInformation.CommitLimit = ad.vram_total;
            res.SegmentInformation.BytesCommitted = ad.vram_used;
            res.SegmentInformation.BytesResident = ad.vram_used;
            res.SegmentInformation.Aperture = 0;
        } else {
            res.SegmentInformation.CommitLimit = ad.shared_mem;
            res.SegmentInformation.BytesCommitted = 0;
            res.SegmentInformation.BytesResident = 0;
            res.SegmentInformation.Aperture = 1;
        }
        break;
    case 4: /* D3DKMT_QUERYSTATISTICS_PROCESS_SEGMENT */
        if (sub_id >= 2) return KMT_STATUS_INVALID_PARAMETER;
        res.ProcessSegmentInformation.BytesCommitted = 0;
        res.ProcessSegmentInformation.MaximumWorkingSet = sub_id == 0 ? ad.vram_total : ad.shared_mem;
        res.ProcessSegmentInformation.MinimumWorkingSet = 0;
        break;
    case 5: /* D3DKMT_QUERYSTATISTICS_NODE */
    case 6: /* D3DKMT_QUERYSTATISTICS_PROCESS_NODE */
        if (sub_id >= 1) return KMT_STATUS_INVALID_PARAMETER;
        break;
    case 7: /* D3DKMT_QUERYSTATISTICS_VIDPNSOURCE */
    case 8: /* D3DKMT_QUERYSTATISTICS_PROCESS_VIDPNSOURCE */
        if (sub_id >= ad.num_sources) return KMT_STATUS_INVALID_PARAMETER;
        break;
    default:
        return KMT_STATUS_INVALID_PARAMETER;
    }

    memcpy((char *)p + offsetof(KMT_QUERYSTATISTICS, QueryResult), &res, sizeof res);
    return KMT_STATUS_SUCCESS;
}

/* ---- scanline & vertical blank waits ---- */

/* the vertical timing of monitor mon's current mode, for the beam position: the EDID's preferred
 * detailed timing when the monitor runs that mode, else a CVT reduced-blanking estimate (vblank
 * >= 460 us, >= 13 lines; what most panels at non-native modes use). Cached per monitor: the
 * EDID comes from sysfs, too slow for a scanline spin loop. Packed in one word (no torn reads):
 * vactive 16 | vtotal 16 | mode refresh mHz 20 | name hash 12. */
static uint64_t vtiming_cache[16];
static void kmt_vtiming(int mon, UINT *vactive, UINT *vtotal)
{
    tt_monitor *m = tt_wl_monitor(mon);
    int h = m->native_h > 0 ? m->native_h : 1080, mhz = m->refresh_mhz > 0 ? m->refresh_mhz : 60000;
    uint32_t nh = 0;
    for (const char *c = m->name; *c; c++) nh = nh * 31 + (uint8_t)*c;
    uint64_t key = (uint64_t)(h & 0xffff) | (uint64_t)(mhz & 0xfffff) << 32 | (uint64_t)(nh & 0xfff) << 52;
    const uint64_t key_mask = 0xffff | 0xfffffull << 32 | 0xfffull << 52;
    uint64_t c = mon >= 0 && mon < 16 ? __atomic_load_n(&vtiming_cache[mon], __ATOMIC_RELAXED) : 0;
    if (c && (c & key_mask) == key) { *vactive = (UINT)h; *vtotal = (UINT)(c >> 16 & 0xffff); return; }
    tt_display_mon dm;
    tt_display_monitor(mon, &dm);
    uint64_t vt = 0;
    if (dm.pref_w == m->native_w && dm.pref_h == h && dm.pref_pixel_rate && dm.pref_htotal > 0 && dm.pref_vtotal > h) {
        /* only when the EDID timing gives the mode's refresh (within 0.5%) */
        uint64_t r = dm.pref_pixel_rate * 1000 / ((uint64_t)dm.pref_htotal * dm.pref_vtotal);
        if (r * 200 >= (uint64_t)mhz * 199 && r * 200 <= (uint64_t)mhz * 201) vt = (uint64_t)dm.pref_vtotal;
    }
    if (!vt) {
        int64_t frame_ns = 1000000000000LL / mhz, active_ns = frame_ns - 460000;
        vt = active_ns > frame_ns / 4 ? (uint64_t)((h * frame_ns + active_ns - 1) / active_ns) : (uint64_t)h * 4 / 3;
        if (vt < (uint64_t)h + 13) vt = (uint64_t)h + 13;
    }
    if (vt > 0xffff) vt = 0xffff;
    *vactive = (UINT)h; *vtotal = (UINT)vt;
    if (mon >= 0 && mon < 16) __atomic_store_n(&vtiming_cache[mon], key | vt << 16, __ATOMIC_RELAXED);
}

static NTSTATUS vblank_args(UINT adapter, UINT source)
{
    if (adapter != KMT_ADAPTER_BASE || source >= (UINT)tt_wl_monitor_count()) return KMT_STATUS_INVALID_PARAMETER;
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTGetScanLine(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_GETSCANLINE d;
    memcpy(&d, p, sizeof d);
    if (NTSTATUS st = vblank_args(d.hAdapter, d.VidPnSourceId)) return st;
    int mon = (int)d.VidPnSourceId;
    UINT vactive, vtotal;
    kmt_vtiming(mon, &vactive, &vtotal);
    tt_vblank_info v;
    int64_t now = tt_vblank_now();
    tt_vblank_query(mon, now, &v);
    UINT line = (UINT)((uint64_t)(now - v.last_ns) * vtotal / (uint64_t)v.period_ns);
    if (line >= vtotal) line = vtotal - 1;
    d.InVerticalBlank = line >= vactive;
    d.ScanLine = line;
    memcpy(p, &d, sizeof d);
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTWaitForVerticalBlankEvent(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_WAITVBLANK d;
    memcpy(&d, p, sizeof d);
    if (NTSTATUS st = vblank_args(d.hAdapter, d.VidPnSourceId)) return st;
    tt_vblank_wait((int)d.VidPnSourceId, tt_vblank_now());
    return KMT_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_D3DKMTWaitForVerticalBlankEvent2(void *p)
{
    if (!p) return KMT_STATUS_INVALID_PARAMETER;
    KMT_WAITVBLANK2 d;
    memcpy(&d, p, sizeof d);
    if (d.NumObjects > 8) return KMT_STATUS_INVALID_PARAMETER;
    if (NTSTATUS st = vblank_args(d.hAdapter, d.VidPnSourceId)) return st;
    int mon = (int)d.VidPnSourceId;
    int64_t now = tt_vblank_now(), next = tt_vblank_next(mon, now);
    if (d.NumObjects) {
        DWORD r = tt_wait(d.NumObjects, d.ObjectHandleArray, false, (DWORD)((next - now) / 1000000), false);
        if (r == 0xFFFFFFFF) return KMT_STATUS_INVALID_HANDLE;
        if (r != 0x102 /* WAIT_TIMEOUT */) return KMT_STATUS_SUCCESS;
    }
    tt_vblank_wait(mon, now);
    return KMT_STATUS_SUCCESS;
}

TT_EXPORTS("gdi32", gdi32_d3dkmt,
    TT_X(D3DKMTAcquireKeyedMutex), TT_X(D3DKMTCheckOcclusion), TT_X(D3DKMTCheckVidPnExclusiveOwnership),
    TT_X(D3DKMTCloseAdapter), TT_X(D3DKMTCreateDCFromMemory), TT_X(D3DKMTCreateDevice), TT_X(D3DKMTCreateKeyedMutex2),
    TT_X(D3DKMTDestroyAllocation), TT_X(D3DKMTDestroyDCFromMemory), TT_X(D3DKMTDestroyDevice),
    TT_X(D3DKMTDestroyKeyedMutex), TT_X(D3DKMTDestroySynchronizationObject), TT_X(D3DKMTEnumAdapters),
    TT_X(D3DKMTEnumAdapters2), TT_X(D3DKMTEscape), TT_X(D3DKMTGetScanLine), TT_X(D3DKMTOpenAdapterFromDeviceName),
    TT_X(D3DKMTOpenAdapterFromGdiDisplayName), TT_X(D3DKMTOpenAdapterFromHdc), TT_X(D3DKMTOpenAdapterFromLuid),
    TT_X(D3DKMTOpenKeyedMutex), TT_X(D3DKMTOpenResource2), TT_X(D3DKMTOpenResourceFromNtHandle),
    TT_X(D3DKMTOpenSyncObjectFromNtHandle), TT_X(D3DKMTOpenSynchronizationObject), TT_X(D3DKMTQueryAdapterInfo),
    TT_X(D3DKMTQueryResourceInfo), TT_X(D3DKMTQueryResourceInfoFromNtHandle), TT_X(D3DKMTQueryStatistics),
    TT_X(D3DKMTQueryVideoMemoryInfo), TT_X(D3DKMTReleaseKeyedMutex), TT_X(D3DKMTSetQueuedLimit),
    TT_X(D3DKMTSetVidPnSourceOwner), TT_X(D3DKMTShareObjects), TT_X(D3DKMTWaitForVerticalBlankEvent),
    TT_X(D3DKMTWaitForVerticalBlankEvent2))
