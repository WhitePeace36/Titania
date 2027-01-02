/* etw.cpp: unified ETW engine (providers, sessions/controllers, consumers, security ACLs, legacy WMI data-blocks)
 * exported across advapi32, sechost, wmi, and ntdll.
 *
 * Fast path: disabled providers do lock-free atomic tag + enable_count loads in EventEnabled / EventProviderEnabled /
 * EventWrite*, keeping zero-overhead behavior when no session listens.
 * Control plane: real in-process sessions (up to 64, matching Windows) with StartTrace/ControlTrace/QueryAllTraces,
 * EnableTrace/Ex/Ex2 invoking registered provider callbacks OUTSIDE internal locks, EnumerateTraceGuids(Ex),
 * TraceQueryInformation/TraceSetInformation, OpenTrace/ProcessTrace/CloseTrace real-time delivery, and
 * EventAccessControl/Query/Remove security descriptors. */
#include "titania.h"
#include "util/box_vec.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/plain_lock.h"
#include "util/code_ptr.h"
#include "util/fd_io.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/keep_errno.h"
#include "util/read_once.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "com.h"
#include "etw_int.h"
#include "security_internal.h"
#include <ctype.h>
#include <deque>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <time.h>
#include <unistd.h>
#include <vector>

extern bool tt_process_is_shutting_down(void);   /* process_thread.cpp: ExitProcess; the other threads have ended or are about to */

#ifndef ERROR_FILE_NOT_FOUND
#define ERROR_FILE_NOT_FOUND 2
#endif
#ifndef ERROR_BAD_LENGTH
#define ERROR_BAD_LENGTH 24
#endif
#ifndef ERROR_NOT_SUPPORTED
#define ERROR_NOT_SUPPORTED 50
#endif
#ifndef ERROR_CALL_NOT_IMPLEMENTED
#define ERROR_CALL_NOT_IMPLEMENTED 120
#endif
#ifndef ERROR_INSUFFICIENT_BUFFER
#define ERROR_INSUFFICIENT_BUFFER 122
#endif
#ifndef ERROR_ALREADY_EXISTS
#define ERROR_ALREADY_EXISTS 183
#endif
#ifndef ERROR_MORE_DATA
#define ERROR_MORE_DATA 234
#endif
#ifndef ERROR_NOACCESS
#define ERROR_NOACCESS 998
#endif
#ifndef ERROR_CANCELLED
#define ERROR_CANCELLED 1223
#endif
#ifndef ERROR_INVALID_ACL
#define ERROR_INVALID_ACL 1336
#endif
#ifndef ERROR_WMI_GUID_NOT_FOUND
#define ERROR_WMI_GUID_NOT_FOUND 4200
#endif
#ifndef ERROR_WMI_INSTANCE_NOT_FOUND
#define ERROR_WMI_INSTANCE_NOT_FOUND 4201
#endif
#ifndef ERROR_CTX_CLOSE_PENDING
#define ERROR_CTX_CLOSE_PENDING 7007
#endif

namespace {

/* ------------------------------------------------------------------ Windows ABI structs (x64 & i386 pinned) */

struct etw_wnode_header {
    ULONG BufferSize;
    ULONG ProviderId;
    alignas(8) ULONG64 HistoricalContext;
    alignas(8) LONGLONG TimeStamp;
    GUID Guid;
    ULONG ClientContext;
    ULONG Flags;
};
static_assert(sizeof(etw_wnode_header) == 48 && alignof(etw_wnode_header) == 8, "WNODE_HEADER");

struct etw_trace_properties {
    etw_wnode_header Wnode;
    ULONG BufferSize;
    ULONG MinimumBuffers;
    ULONG MaximumBuffers;
    ULONG MaximumFileSize;
    ULONG LogFileMode;
    ULONG FlushTimer;
    ULONG EnableFlags;
    LONG AgeLimit;
    ULONG NumberOfBuffers;
    ULONG FreeBuffers;
    ULONG EventsLost;
    ULONG BuffersWritten;
    ULONG LogBuffersLost;
    ULONG RealTimeBuffersLost;
    HANDLE LoggerThreadId;
    ULONG LogFileNameOffset;
    ULONG LoggerNameOffset;
};
static_assert(sizeof(etw_trace_properties) == 120 && alignof(etw_trace_properties) == 8, "EVENT_TRACE_PROPERTIES");
static_assert(offsetof(etw_trace_properties, LoggerThreadId) == 104, "EVENT_TRACE_PROPERTIES.LoggerThreadId");
static_assert(offsetof(etw_trace_properties, LogFileNameOffset) == (TT_64 ? 112 : 108), "EVENT_TRACE_PROPERTIES.LogFileNameOffset");
static_assert(offsetof(etw_trace_properties, LoggerNameOffset) == (TT_64 ? 116 : 112), "EVENT_TRACE_PROPERTIES.LoggerNameOffset");

struct etw_event_descriptor {
    USHORT Id;
    UCHAR Version;
    UCHAR Channel;
    UCHAR Level;
    UCHAR Opcode;
    USHORT Task;
    alignas(8) ULONGLONG Keyword;
};
static_assert(sizeof(etw_event_descriptor) == 16 && offsetof(etw_event_descriptor, Keyword) == 8, "EVENT_DESCRIPTOR");

struct etw_event_data_descriptor {
    alignas(8) ULONGLONG Ptr;
    ULONG Size;
    ULONG Reserved;
};
static_assert(sizeof(etw_event_data_descriptor) == 16, "EVENT_DATA_DESCRIPTOR");

struct etw_event_filter_descriptor {
    alignas(8) ULONGLONG Ptr;
    ULONG Size;
    ULONG Type;
};
static_assert(sizeof(etw_event_filter_descriptor) == 16, "EVENT_FILTER_DESCRIPTOR");

struct etw_enable_trace_params_v1 {
    ULONG Version;
    ULONG EnableProperty;
    ULONG ControlFlags;
    GUID SourceId;
    etw_event_filter_descriptor *EnableFilterDesc;
};
struct etw_enable_trace_params {
    ULONG Version;
    ULONG EnableProperty;
    ULONG ControlFlags;
    GUID SourceId;
    etw_event_filter_descriptor *EnableFilterDesc;
    ULONG FilterDescCount;
};
static_assert(sizeof(etw_enable_trace_params_v1) == (TT_64 ? 40 : 32), "ENABLE_TRACE_PARAMETERS_V1");
static_assert(sizeof(etw_enable_trace_params) == (TT_64 ? 48 : 36), "ENABLE_TRACE_PARAMETERS");

struct etw_buffer_context {
    UCHAR ProcessorNumber;
    UCHAR Alignment;
    USHORT LoggerId;
};
static_assert(sizeof(etw_buffer_context) == 4, "ETW_BUFFER_CONTEXT");

struct etw_event_header {
    USHORT Size;
    USHORT HeaderType;
    USHORT Flags;
    USHORT EventProperty;
    ULONG ThreadId;
    ULONG ProcessId;
    alignas(8) LONGLONG TimeStamp;
    GUID ProviderId;
    etw_event_descriptor EventDescriptor;
    alignas(8) ULONG64 ProcessorTime;
    GUID ActivityId;
};
static_assert(sizeof(etw_event_header) == 80 && alignof(etw_event_header) == 8, "EVENT_HEADER");

struct etw_event_record {
    etw_event_header EventHeader;
    etw_buffer_context BufferContext;
    USHORT ExtendedDataCount;
    USHORT UserDataLength;
    void *ExtendedData;
    void *UserData;
    void *UserContext;
};
static_assert(sizeof(etw_event_record) == (TT_64 ? 112 : 104) && alignof(etw_event_record) == 8, "EVENT_RECORD");

struct etw_event_trace_header {
    USHORT Size;
    USHORT FieldTypeFlags;
    ULONG Version;
    ULONG ThreadId;
    ULONG ProcessId;
    alignas(8) LONGLONG TimeStamp;
    GUID Guid;
    alignas(8) ULONG64 ProcessorTime;
};
static_assert(sizeof(etw_event_trace_header) == 48, "EVENT_TRACE_HEADER");

struct etw_event_trace {
    etw_event_trace_header Header;
    ULONG InstanceId;
    ULONG ParentInstanceId;
    GUID ParentGuid;
    void *MofData;
    ULONG MofLength;
    ULONG ClientContext;
};
static_assert(sizeof(etw_event_trace) == 88, "EVENT_TRACE");

struct etw_tz_info {
    LONG Bias;
    WCHAR StandardName[32];
    WORD StandardDate[8];
    LONG StandardBias;
    WCHAR DaylightName[32];
    WORD DaylightDate[8];
    LONG DaylightBias;
};
static_assert(sizeof(etw_tz_info) == 172, "TIME_ZONE_INFORMATION");

struct etw_trace_logfile_header {
    ULONG BufferSize;
    ULONG Version;
    ULONG ProviderVersion;
    ULONG NumberOfProcessors;
    alignas(8) LONGLONG EndTime;
    ULONG TimerResolution;
    ULONG MaximumFileSize;
    ULONG LogFileMode;
    ULONG BuffersWritten;
    ULONG StartBuffers;
    ULONG PointerSize;
    ULONG EventsLost;
    ULONG CpuSpeedInMHz;
    void *LoggerName;
    void *LogFileName;
    etw_tz_info TimeZone;
    alignas(8) LONGLONG BootTime;
    alignas(8) LONGLONG PerfFreq;
    alignas(8) LONGLONG StartTime;
    ULONG ReservedFlags;
    ULONG BuffersLost;
};
static_assert(sizeof(etw_trace_logfile_header) == (TT_64 ? 280 : 272), "TRACE_LOGFILE_HEADER");

struct etw_trace_logfile {
    void *LogFileName;
    void *LoggerName;
    alignas(8) LONGLONG CurrentTime;
    ULONG BuffersRead;
    ULONG ProcessTraceMode;
    etw_event_trace CurrentEvent;
    etw_trace_logfile_header LogfileHeader;
    void *BufferCallback;
    ULONG BufferSize;
    ULONG Filled;
    ULONG EventsLost;
    void *EventCallback;   /* union with EventRecordCallback */
    ULONG IsKernelTrace;
    void *Context;
};
static_assert(sizeof(etw_trace_logfile) == (TT_64 ? 448 : 416), "EVENT_TRACE_LOGFILE");
static_assert(offsetof(etw_trace_logfile, BufferCallback) == (TT_64 ? 400 : 384), "EVENT_TRACE_LOGFILE.BufferCallback");
static_assert(offsetof(etw_trace_logfile, EventCallback) == (TT_64 ? 424 : 400), "EVENT_TRACE_LOGFILE.EventCallback");
static_assert(offsetof(etw_trace_logfile, Context) == (TT_64 ? 440 : 408), "EVENT_TRACE_LOGFILE.Context");

struct etw_trace_guid_properties {
    GUID Guid;
    ULONG GuidType;
    ULONG LoggerId;
    ULONG EnableLevel;
    ULONG EnableFlags;
    BOOLEAN IsEnable;
};
static_assert(sizeof(etw_trace_guid_properties) == 36, "TRACE_GUID_PROPERTIES");

struct etw_trace_guid_info {
    ULONG InstanceCount;
    ULONG Reserved;
};
static_assert(sizeof(etw_trace_guid_info) == 8, "TRACE_GUID_INFO");

struct etw_trace_provider_instance_info {
    ULONG NextOffset;
    ULONG EnableCount;
    ULONG Pid;
    ULONG Flags;
};
static_assert(sizeof(etw_trace_provider_instance_info) == 16, "TRACE_PROVIDER_INSTANCE_INFO");

struct etw_trace_enable_info {
    ULONG IsEnabled;
    UCHAR Level;
    UCHAR Reserved1;
    USHORT LoggerId;
    ULONG EnableProperty;
    ULONG Reserved2;
    alignas(8) ULONGLONG MatchAnyKeyword;
    alignas(8) ULONGLONG MatchAllKeyword;
};
static_assert(sizeof(etw_trace_enable_info) == 32 && offsetof(etw_trace_enable_info, MatchAnyKeyword) == 16, "TRACE_ENABLE_INFO");

struct etw_trace_partition_info {
    GUID PartitionId;
    GUID ParentId;
    alignas(8) LONGLONG QpcOffsetFromRoot;
    ULONG PartitionType;
};
static_assert(sizeof(etw_trace_partition_info) == 48, "ETW_TRACE_PARTITION_INFORMATION");

struct trace_guid_reg_ { const GUID *guid; HANDLE reg; };
struct event_instance_info_ { HANDLE reg; ULONG id; };
struct wmi_guid_info_ { ULONG size; BOOLEAN expensive; BOOLEAN event_only; };

typedef void (WINAPI *etw_enable_cb_t)(const GUID *SourceId, ULONG IsEnabled, UCHAR Level, ULONGLONG MatchAnyKeyword,
                                       ULONGLONG MatchAllKeyword, etw_event_filter_descriptor *FilterData, void *Context);
typedef ULONG (WINAPI *etw_wmi_request_t)(ULONG RequestCode, void *RequestContext, ULONG *BufferSize, void *Buffer);
typedef ULONG (WINAPI *etw_buffer_cb_t)(etw_trace_logfile *Logfile);
typedef void (WINAPI *etw_event_cb_t)(etw_event_trace *pEvent);
typedef void (WINAPI *etw_record_cb_t)(etw_event_record *EventRecord);
struct etw_filetime { DWORD dwLowDateTime, dwHighDateTime; };

constexpr ULONG ETP_SIZE = sizeof(etw_trace_properties);
constexpr ULONG MAX_PROVIDERS = 2048;           /* Win11 per-process EventRegister limit (ERROR_NO_SYSTEM_RESOURCES) */
constexpr ULONG MAX_SESSIONS = 64;
constexpr ULONG MAX_PROCESS_TRACE_HANDLES = 64; /* Win11 ProcessTrace documented per-call limit */
constexpr ULONG MAX_EVENT_DATA_DESCRIPTORS = 128;
constexpr ULONG64 INVALID_PROCESSTRACE = (ULONG64)(uintptr_t)-1; /* Win11 <evntrace.h>: 0xFFFFFFFF on i386, ~0ULL on x64 */

constexpr ULONG ETW_REAL_TIME_MODE = 0x00000100;
constexpr ULONG ETW_PROC_REAL_TIME = 0x00000100;
constexpr ULONG ETW_PROC_EVENT_RECORD = 0x10000000;
constexpr ULONG ETW_WNODE_TRACED_GUID = 0x00020000;
constexpr USHORT ETW_HDR_FLAG_STRING_ONLY = 0x0004;
constexpr USHORT ETW_HDR_FLAG_32BIT = 0x0020;
constexpr USHORT ETW_HDR_FLAG_64BIT = 0x0040;
constexpr ULONG ETW_PROVIDER_FLAG_LEGACY = 0x00000001;
constexpr ULONG ETW_CTRL_DISABLE = 0;
constexpr ULONG ETW_CTRL_ENABLE = 1;
constexpr ULONG ETW_CTRL_CAPTURE_STATE = 2;
constexpr ULONG WMI_REQ_ENABLE_EVENTS = 4;
constexpr ULONG WMI_REQ_DISABLE_EVENTS = 5;
constexpr ULONG WMI_REQ_CAPTURE_STATE = 10;

/* ------------------------------------------------------------------ helpers */

static inline bool guid_is_zero(const GUID &g)
{
    GUID z = {};
    return !memcmp(&g, &z, sizeof g);
}
static inline ULONG current_pid(void)
{
    ULONG_PTR v = 0;
    memcpy(&v, tt_teb() + TEB_ClientId, sizeof v);
    return (ULONG)v;
}
static inline ULONG current_tid(void)
{
    ULONG_PTR v = 0;
    memcpy(&v, tt_teb() + TEB_ClientId + sizeof(ULONG_PTR), sizeof v);
    return (ULONG)v;
}
static LONGLONG now_filetime(void)
{
    return (LONGLONG)tt_now_ft100();
}
static pthread_once_t etw_guid_salt_once = PTHREAD_ONCE_INIT;
static uint64_t etw_guid_salt_val = 0;
static bool etw_guid_salt_ready = false;
static void etw_guid_salt_init(void)
{
    uint64_t s = 0;
    if (syscall(SYS_getrandom, &s, sizeof s, 0) != (long)sizeof s) s = ((uint64_t)getpid() << 32) ^ (uintptr_t)&s;
    etw_guid_salt_val = s;
    __atomic_store_n(&etw_guid_salt_ready, true, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static WINAPI uint64_t etw_guid_salt_slow(void)
{
    pthread_once(&etw_guid_salt_once, etw_guid_salt_init);
    return etw_guid_salt_val;
}
static inline uint64_t etw_guid_salt(void)
{
    return __builtin_expect(__atomic_load_n(&etw_guid_salt_ready, __ATOMIC_ACQUIRE), 1)
           ? etw_guid_salt_val : etw_guid_salt_slow();
}
static void new_unique_guid(GUID *id)
{
    uint64_t salt = etw_guid_salt();
    static uint64_t counter;
    uint64_t n = __atomic_add_fetch(&counter, 1, __ATOMIC_RELAXED);
    memcpy(id, &n, 8);
    memcpy((BYTE *)id + 8, &salt, 8);
}
static bool str_ieq(const std::string &a, const std::string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
    return true;
}
static std::string acp_to_u8(const char *s, int len = -1)
{
    if (!s || len == 0) return {};
    char *u = tt_a2u(s, len, tt_acp);
    std::string r = u ? u : "";
    free(u);
    return r;
}
static std::string u8_to_acp(const std::string &s)
{
    if (s.empty()) return {};
    char *a = tt_u2a(s.c_str(), (int)s.size(), tt_acp);
    std::string r = a ? a : "";
    free(a);
    return r;
}

/* ------------------------------------------------------------------ unified ETW state */

pthread_mutex_t etw_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t etw_cb_done = PTHREAD_COND_INITIALIZER;
pthread_cond_t etw_trace_cv = PTHREAD_COND_INITIALIZER;
uint32_t etw_multi_waiters = 0; /* under etw_lock: multi-session ProcessTrace waiters on etw_trace_cv */

struct ActiveClassicCb {
    bool active = false;
    ULONG64 session_handle = 0;
    ULONG flags = 0;
    UCHAR level = 0;
};
static tt::FiberObj<ActiveClassicCb> tls_classic_cb;

struct ProviderSlot {
    uint32_t tag;             /* atomic: 0 = free */
    uint32_t enable_count;    /* atomic: count of active sessions enabling this provider */
    uint32_t enable_seq;      /* seqlock (odd while updating single-session fast-path filter fields) */
    UCHAR enable_level;       /* single-session fast-path level (valid when enable_count == 1) */
    ULONGLONG enable_any;     /* single-session fast-path match_any */
    ULONGLONG enable_all;     /* single-session fast-path match_all */
    uint32_t cb_active;       /* under etw_lock: number of in-flight callbacks on this slot */
    GUID guid;
    bool classic;
    void *callback;
    void *context;
    char *name;               /* optional TraceLogging provider name from EventProviderSetTraits (heap-allocated on demand: ST2-4) */
};
static_assert(std::is_trivially_constructible_v<ProviderSlot> && std::is_trivially_destructible_v<ProviderSlot>,
              "ProviderSlot must have no static ctor/dtor (ST2-4)");
ProviderSlot providers[MAX_PROVIDERS];
ULONG providers_hwm;          /* under etw_lock: exclusive upper bound of live/cb_active provider slots */
ULONG providers_next_hint;    /* under etw_lock: next candidate free slot */
uint32_t reg_next_tag;

static inline void provider_clear_name_locked(ProviderSlot &p)
{
    free(p.name);
    p.name = nullptr;
}

static inline void providers_release_hint_locked(ULONG idx)
{
    if (providers[idx].tag == 0 && providers[idx].cb_active == 0) {
        if (idx < providers_next_hint) providers_next_hint = idx;
        while (providers_hwm > 0 && providers[providers_hwm - 1].tag == 0 && providers[providers_hwm - 1].cb_active == 0)
            providers_hwm--;
    }
}
static inline void provider_publish_enable_locked(ProviderSlot &p, uint32_t cnt, UCHAR lvl, ULONGLONG any, ULONGLONG all)
{
    uint32_t sq = __atomic_load_n(&p.enable_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&p.enable_seq, sq + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&p.enable_level, lvl, __ATOMIC_RELAXED);
    __atomic_store_n(&p.enable_any, any, __ATOMIC_RELAXED);
    __atomic_store_n(&p.enable_all, all, __ATOMIC_RELAXED);
    __atomic_store_n(&p.enable_count, cnt, __ATOMIC_RELAXED);
    __atomic_store_n(&p.enable_seq, sq + 2, __ATOMIC_RELEASE);
}

struct ProviderEnable {
    GUID provider_guid;
    GUID source_id;
    UCHAR level;
    ULONG flags;              /* classic EnableTrace flags */
    ULONG enable_property;
    ULONGLONG match_any;
    ULONGLONG match_all;
};

struct BufferedEvent {
    etw_event_header hdr;
    USHORT logger_id;
    std::vector<BYTE> data;
};

struct TraceSessionMeta {
    USHORT logger_id;         /* 1..MAX_SESSIONS */
    ULONG64 handle;           /* ((gen << 16) | logger_id), always non-zero */
    std::string name;
    std::string log_file;
    GUID guid;
    ULONG buffer_size;
    ULONG min_buffers;
    ULONG max_buffers;
    ULONG max_file_size;
    ULONG log_file_mode;
    ULONG flush_timer;
    ULONG enable_flags;
    ULONG last_enable_flags;
    UCHAR last_enable_level;
    LONG age_limit;
    ULONG client_context;
    ULONG events_written;
    ULONG buffers_written;
    ULONG events_lost;
    ULONG64 start_time;
};

struct EtlFlushNode {
    std::vector<BYTE> buf;
    EtlFlushNode *next = nullptr;
};

struct TraceSession : TraceSessionMeta {
    bool active;
    bool system;
    std::vector<ProviderEnable> enables;
    std::deque<BufferedEvent> events;
    /* Per-session real-time condvar (avoids waking unrelated sessions on EventWrite) */
    pthread_cond_t rt_cv = PTHREAD_COND_INITIALIZER;
    uint32_t rt_waiters = 0;      /* under etw_lock */
    /* File-mode (.etl) backing state: etl_io_lock is ordered strictly OUTSIDE etw_lock */
    pthread_mutex_t etl_io_lock = PTHREAD_MUTEX_INITIALIZER;
    bool etl_closing = false;     /* under etw_lock: pins slot while off-lock close runs */
    int etl_fd = -1;
    std::vector<BYTE> etl_buf;
    std::vector<BYTE> etl_spare;
    EtlFlushNode *etl_flush_head = nullptr;
    EtlFlushNode *etl_flush_tail = nullptr;
    ULONG etl_pos = 0;
    uint64_t etl_seq = 0;
    /* TraceSetInformation persisted state */
    ULONG group_mask[8] = {};
    std::vector<BYTE> stack_tracing;
    std::vector<BYTE> pmc_events;
    std::vector<ULONG> pmc_counters;
    std::vector<GUID> disallow_list;
    std::vector<BYTE> periodic_capture;
    ULONG compression_mode = 0;
    ULONG binary_tracking = 0;
    ULONG session_options = 0;
    BYTE stack_caching[16] = {};
};
ULONG g_profile_interval = 10000;
std::vector<ULONG> g_profile_sources;

/* Standard Windows .etl binary buffer/record helpers (WMI_BUFFER_HEADER 0x48 bytes) */
constexpr ULONG ETL_WMI_HDR_SZ = 0x48u;
constexpr ULONG ETL_SYS_HDR_SZ = 32u;
constexpr ULONG ETL_HDR_MARKER = 0xC0020000u; /* SYSTEM_TRACE_HEADER header event */
constexpr ULONG ETL_EV_MARKER64 = 0xC0110002u;
constexpr ULONG ETL_EV_MARKER32 = 0xC0110001u;

struct etl_wmi_buf_hdr {
    ULONG BufferSize;
    ULONG SavedOffset;
    ULONG CurrentOffset;
    LONG ReferenceCount;
    alignas(8) LONGLONG TimeStamp;
    alignas(8) LONGLONG SequenceNumber;
    alignas(8) ULONG64 ClientContext;
    USHORT LoggerId;
    USHORT Flags;
    ULONG Offset;
    ULONG BufferFlag;
    ULONG BufferType;
    ULONG Padding[4];
};
static_assert(sizeof(etl_wmi_buf_hdr) == ETL_WMI_HDR_SZ, "WMI_BUFFER_HEADER layout");

struct etl_sys_trace_hdr {
    ULONG Marker;
    USHORT Size;
    USHORT HeaderType;
    ULONG ThreadId;
    ULONG ProcessId;
    alignas(8) LONGLONG TimeStamp;
    ULONG KernelTime;
    ULONG UserTime;
};
static_assert(sizeof(etl_sys_trace_hdr) == ETL_SYS_HDR_SZ, "SYSTEM_TRACE_HEADER layout");

static bool etl_init_buf_locked(TraceSession &s)
{
    ULONG bsz = s.buffer_size * 1024u;
    if (bsz < 4096u) bsz = 4096u;
    if (s.etl_spare.size() == bsz) {
        s.etl_buf.swap(s.etl_spare);
        s.etl_spare.clear();
        memset(s.etl_buf.data(), 0, bsz);
    } else {
        s.etl_buf.clear();
        if (!tt::try_vec_grow(s.etl_buf, bsz)) { s.etl_pos = 0; return false; }
        s.etl_buf.assign(bsz, 0);
    }
    etl_wmi_buf_hdr wh = {};
    wh.BufferSize = bsz;
    wh.SavedOffset = ETL_WMI_HDR_SZ;
    wh.CurrentOffset = ETL_WMI_HDR_SZ;
    wh.TimeStamp = now_filetime();
    wh.SequenceNumber = (LONGLONG)s.etl_seq++;
    wh.ClientContext = s.client_context;
    wh.LoggerId = s.logger_id;
    wh.Offset = ETL_WMI_HDR_SZ;
    memcpy(s.etl_buf.data(), &wh, sizeof wh);
    s.etl_pos = ETL_WMI_HDR_SZ;
    return true;
}

/* Open a regular .etl file off-lock without following symlinks or blocking on FIFOs. */
static int etl_open_regular_file(const char *win_path)
{
    if (!win_path || !*win_path) return -1;
    tt::KeepErrno keep;
    char *u = tt_win_to_unix(win_path);
    if (!u) return -1;
    int fd;
    do fd = open(u, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644);
    while (fd < 0 && errno == EINTR);
    free(u);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    int tr;
    do tr = ftruncate(fd, 0); while (tr < 0 && errno == EINTR);
    if (tr != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool etl_attach_fd_locked(TraceSession &s, int fd, long ncpu)
{
    s.etl_buf.clear();
    s.etl_spare.clear();
    s.etl_pos = 0;
    s.etl_seq = 0;
    if (!etl_init_buf_locked(s)) return false;
    s.etl_fd = fd;
    /* Write Buffer 0 header event: SYSTEM_TRACE_HEADER + TRACE_LOGFILE_HEADER */
    etw_trace_logfile_header lh = {};
    lh.BufferSize = (ULONG)s.etl_buf.size();
    lh.Version = 0x000A0000u;
    lh.NumberOfProcessors = ncpu > 0 ? (ULONG)ncpu : 1u;
    lh.MaximumFileSize = s.max_file_size;
    lh.LogFileMode = s.log_file_mode;
    lh.BuffersWritten = 1;
    lh.StartBuffers = 1;
    lh.PointerSize = sizeof(void *);
    lh.PerfFreq = 10000000LL;
    lh.StartTime = (LONGLONG)s.start_time;
    ULONG rec_sz = (ULONG)((ETL_SYS_HDR_SZ + sizeof(lh) + 7u) & ~7u);
    if (s.etl_pos <= s.etl_buf.size() && (size_t)rec_sz <= s.etl_buf.size() - s.etl_pos) {
        etl_sys_trace_hdr sh = {};
        sh.Marker = ETL_HDR_MARKER;
        sh.Size = (USHORT)rec_sz;
        sh.TimeStamp = (LONGLONG)s.start_time;
        memcpy(s.etl_buf.data() + s.etl_pos, &sh, sizeof sh);
        memcpy(s.etl_buf.data() + s.etl_pos + ETL_SYS_HDR_SZ, &lh, sizeof lh);
        s.etl_pos += rec_sz;
    }
    return true;
}

static bool etl_stage_flush_locked(TraceSession &s)
{
    if (s.etl_fd < 0 || s.etl_buf.size() < ETL_WMI_HDR_SZ) return false;
    etl_wmi_buf_hdr wh = {};
    memcpy(&wh, s.etl_buf.data(), sizeof wh);
    wh.SavedOffset = s.etl_pos;
    wh.CurrentOffset = s.etl_pos;
    wh.Offset = s.etl_pos;
    wh.TimeStamp = now_filetime();
    memcpy(s.etl_buf.data(), &wh, sizeof wh);
    auto *node = new (std::nothrow) EtlFlushNode();
    if (!node) {
        s.events_lost++;
        etl_init_buf_locked(s);
        return false;
    }
    node->buf = std::move(s.etl_buf);
    node->next = nullptr;
    if (s.etl_flush_tail) s.etl_flush_tail->next = node;
    else s.etl_flush_head = node;
    s.etl_flush_tail = node;
    etl_init_buf_locked(s);
    return true;
}

static void etl_drain_flushes(TraceSession &s, ULONG64 expected_handle)
{
    tt::KeepErrno keep;
    tt::SysvScopedLock io_lk(s.etl_io_lock);
    for (;;) {
        EtlFlushNode *node = nullptr;
        int fd = -1;
        {
            tt::SysvScopedLock lock(etw_lock);
            if ((expected_handle && s.handle != expected_handle) || s.etl_fd < 0 || !s.etl_flush_head)
                break;
            node = s.etl_flush_head;
            s.etl_flush_head = node->next;
            if (!s.etl_flush_head) s.etl_flush_tail = nullptr;
            node->next = nullptr;
            fd = s.etl_fd;
        }
        bool ok = tt_write_all_fd(fd, node->buf.data(), node->buf.size());
        {
            tt::SysvScopedLock lock(etw_lock);
            if (ok && (!expected_handle || s.handle == expected_handle) && s.etl_fd == fd)
                s.buffers_written++;
            if (s.etl_spare.empty() && s.etl_fd == fd && s.active)
                s.etl_spare = std::move(node->buf);
        }
        delete node;
    }
}

static bool etl_append_event_locked(TraceSession &s, const BufferedEvent &ev)
{
    if (s.etl_fd < 0 || s.etl_buf.size() < ETL_WMI_HDR_SZ) return false;
    size_t pay = ev.data.size() > 65000 ? 65000 : ev.data.size();
    size_t raw_sz = 8u + sizeof(etw_event_header) + pay;
    size_t rec_sz = (raw_sz + 7u) & ~(size_t)7u;
    if (rec_sz > 65535u || ETL_WMI_HDR_SZ + rec_sz > s.etl_buf.size()) return false;
    bool staged = false;
    if (s.etl_pos + rec_sz > s.etl_buf.size()) staged = etl_stage_flush_locked(s);
    if (s.etl_buf.size() < ETL_WMI_HDR_SZ || s.etl_pos + rec_sz > s.etl_buf.size()) return staged;
    BYTE *dst = s.etl_buf.data() + s.etl_pos;
    memset(dst, 0, rec_sz);
    ULONG marker = TT_64 ? ETL_EV_MARKER64 : ETL_EV_MARKER32;
    USHORT total_sz = (USHORT)rec_sz;
    USHORT pay_len = (USHORT)pay;
    memcpy(dst, &marker, 4);
    memcpy(dst + 4, &total_sz, 2);
    memcpy(dst + 6, &pay_len, 2);
    memcpy(dst + 8, &ev.hdr, sizeof ev.hdr);
    if (pay) memcpy(dst + 8 + sizeof(ev.hdr), ev.data.data(), pay);
    s.etl_pos += (ULONG)rec_sz;
    return staged;
}

static void etl_finish_close(TraceSession &s, ULONG64 expected_handle)
{
    tt::KeepErrno keep;
    tt::SysvScopedLock io_lk(s.etl_io_lock);
    for (;;) {
        EtlFlushNode *node = nullptr;
        int fd = -1;
        {
            tt::SysvScopedLock lock(etw_lock);
            if (s.handle != expected_handle || s.etl_fd < 0 || !s.etl_flush_head) break;
            node = s.etl_flush_head;
            s.etl_flush_head = node->next;
            if (!s.etl_flush_head) s.etl_flush_tail = nullptr;
            node->next = nullptr;
            fd = s.etl_fd;
        }
        bool ok = tt_write_all_fd(fd, node->buf.data(), node->buf.size());
        if (ok) {
            tt::SysvScopedLock lock(etw_lock);
            if (s.handle == expected_handle && s.etl_fd == fd) s.buffers_written++;
        }
        delete node;
    }
    int fd = -1;
    ULONG bw = 0, lost = 0;
    {
        tt::SysvScopedLock lock(etw_lock);
        if (s.handle == expected_handle) {
            fd = s.etl_fd;
            bw = s.buffers_written;
            lost = s.events_lost;
        }
    }
    if (fd >= 0) {
        /* Update EndTime and BuffersWritten in Buffer 0 TRACE_LOGFILE_HEADER */
        etw_trace_logfile_header lh = {};
        off_t lh_off = (off_t)(ETL_WMI_HDR_SZ + ETL_SYS_HDR_SZ);
        if (tt_pread_all(fd, &lh, sizeof lh, lh_off)) {
            lh.EndTime = now_filetime();
            lh.BuffersWritten = bw;
            lh.EventsLost = lost;
            (void)tt_pwrite_all(fd, &lh, sizeof lh, lh_off);
        }
        close(fd);
    }
    {
        tt::SysvScopedLock lock(etw_lock);
        if (s.handle == expected_handle) {
            s.etl_fd = -1;
            s.etl_buf.clear();
            s.etl_spare.clear();
            s.etl_pos = 0;
            s.etl_closing = false;
        }
    }
}
TraceSession sessions[MAX_SESSIONS];
uint32_t session_next_gen;
uint32_t active_user_sessions;   /* atomic count of active non-system sessions */
bool system_sessions_seeded;
constexpr ULONG64 SYSTEM_SESSION_HANDLE = ((ULONG64)1u << 16) | 1u;

[[gnu::noinline, gnu::cold]] static WINAPI void ensure_system_sessions_slow_ms()
{
    system_sessions_seeded = true;
    TraceSession &s = sessions[0];
    s.active = true;
    s.system = true;
    s.logger_id = 1;
    s.handle = ((ULONG64)1u << 16) | 1u;
    if (!session_next_gen) session_next_gen = 1;
    s.name = "EventLog-System";
    s.log_file.clear();
    s.guid = { 0x89401297, 0x2278, 0x436a, { 0x8f, 0x16, 0x3b, 0x5c, 0x91, 0x19, 0x86, 0x31 } };
    s.buffer_size = 64;
    s.min_buffers = 2;
    s.max_buffers = 16;
    s.max_file_size = 0;
    s.log_file_mode = ETW_REAL_TIME_MODE;
    s.flush_timer = 1;
    s.enable_flags = 0;
    s.last_enable_flags = 0;
    s.last_enable_level = 0;
    s.age_limit = 0;
    s.client_context = 1;
    s.events_written = 0;
    s.buffers_written = 0;
    s.events_lost = 0;
    s.start_time = (ULONG64)now_filetime();
    s.enables.clear();
    s.events.clear();
}

static inline void ensure_system_sessions_locked()
{
    if (__builtin_expect(!system_sessions_seeded, 0))
        ensure_system_sessions_slow_ms();
}

struct TraceConsumer {
    bool active;
    uint32_t closing;         /* atomic: 1 = CloseTrace requested while ProcessTrace active */
    uint32_t in_process;      /* under etw_lock: count of active ProcessTrace calls */
    ULONG64 handle;           /* ((0x80000000 | gen) << 32) | (slot + 1) */
    ULONG64 session_handle;
    std::string logger_name;
    std::vector<WCHAR> owned_logger_w;
    std::vector<WCHAR> owned_logfile_w;
    std::string owned_logger_a;
    std::string owned_logfile_a;
    ULONG process_mode;
    bool is_wide;
    bool is_buffer_stream;
    bool is_file;
    bool needs_clear = false;
    int etl_fd = -1;
    ULONG etl_buf_size = 0;
    uint64_t etl_file_size = 0;
    void *buffer_cb;
    void *event_cb;
    void *context;
    etw_trace_logfile logfile_copy;
    std::deque<BufferedEvent> final_events;
};
std::deque<TraceConsumer> consumers;
uint32_t consumer_next_gen;

struct PendingCallback {
    uint32_t slot_idx;
    uint32_t slot_tag;
    GUID provider_guid;
    GUID source_id;
    ULONG control;
    UCHAR level;
    ULONG classic_flags;
    ULONGLONG match_any;
    ULONGLONG match_all;
    ULONG64 session_handle;
    etw_event_filter_descriptor filter_copy;
    bool has_filter;
};

struct EtwAce {
    BYTE type;    /* 0 allowed, 1 denied, 2 audit */
    BYTE flags;
    ULONG rights;
    std::vector<BYTE> sid;
};
struct EtwAclEntry {
    GUID guid;
    bool has_dacl;
    bool has_sacl;
    std::vector<EtwAce> dacl;
    std::vector<EtwAce> sacl;
};
std::vector<EtwAclEntry> etw_acls;

struct trace_cb_entry_ { GUID guid; void *cb; };
pthread_mutex_t trace_cb_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<trace_cb_entry_> trace_cbs;

static void *lookup_trace_cb(const GUID &guid)
{
    tt::SysvScopedLock lock(trace_cb_lock);
    for (const auto &e : trace_cbs)
        if (e.guid == guid) return e.cb;
    return nullptr;
}

static inline bool reg_valid_fast(ULONGLONG h, uint32_t *out_idx = nullptr, uint32_t *out_tag = nullptr)
{
    uint32_t idx = (uint32_t)h - 1, tag = (uint32_t)(h >> 32);
    if (idx >= MAX_PROVIDERS || !tag) return false;
    if (__atomic_load_n(&providers[idx].tag, __ATOMIC_ACQUIRE) != tag) return false;
    if (out_idx) *out_idx = idx;
    if (out_tag) *out_tag = tag;
    return true;
}

/* a callback returned, or an exception or the thread's end left it: EventUnregister waits for this; etw_lock held */
static void callback_done_locked(ProviderSlot *p)
{
    tt_pin_drop(p);
    p->cb_active--;
    providers_release_hint_locked((uint32_t)(p - providers));
    pthread_cond_broadcast(&etw_cb_done);
}
static void invoke_callbacks(const std::vector<PendingCallback> &cbs)
{
    for (const PendingCallback &c : cbs) {
        if (c.slot_idx >= MAX_PROVIDERS || !c.slot_tag) continue;
        void *cb = nullptr;
        void *ctx = nullptr;
        bool classic = false;
        ProviderSlot &p = providers[c.slot_idx];
        tt::UnwindUndo slot_unwind(nullptr, [](void *slot) { if (slot) { tt_mutex_lock_plain(&etw_lock); callback_done_locked((ProviderSlot *)slot); tt_mutex_unlock_plain(&etw_lock); } }, true);
        {
            tt::SysvScopedLock lock(etw_lock);
            if (p.tag != c.slot_tag || !p.callback) continue;
            cb = p.callback;
            ctx = p.context;
            classic = p.classic;
            if (!tt_pin_add(&p)) continue;
            p.cb_active++;
            slot_unwind.held(&p);
        }

        if (!classic) {
            etw_event_filter_descriptor f = c.filter_copy;
            if (tt_code_callable(cb)) {
                tt::AppCall app;
                ((etw_enable_cb_t)cb)(&c.source_id, c.control, c.level, c.match_any, c.match_all,
                                      c.has_filter ? &f : nullptr, ctx);
            }
        } else {
            ActiveClassicCb prev_classic{}, *outer = nullptr;
            tt::UnwindUndo classic_unwind([&] {
                if (auto *cur = tls_classic_cb.peek()) prev_classic = *cur;
                return (void *)(outer = new (std::nothrow) ActiveClassicCb(prev_classic));   /* (nothing on the stack for the undo) */
            }, [](void *p) {
                auto *o = (ActiveClassicCb *)p;
                if (auto *cur = (o && o->active) ? tls_classic_cb.get() : tls_classic_cb.peek())
                    *cur = o ? *o : ActiveClassicCb{};
                delete o;
            });
            if (auto *cur = tls_classic_cb.get()) {
                cur->active = true;
                cur->session_handle = c.session_handle;
                cur->flags = c.classic_flags;
                cur->level = c.level;
            }

            etw_wnode_header w = {};
            w.BufferSize = sizeof w;
            w.HistoricalContext = c.session_handle;
            w.Guid = c.provider_guid;
            w.Flags = ETW_WNODE_TRACED_GUID;
            ULONG len = sizeof w;
            ULONG req = c.control == ETW_CTRL_DISABLE ? WMI_REQ_DISABLE_EVENTS
                      : c.control == ETW_CTRL_CAPTURE_STATE ? WMI_REQ_CAPTURE_STATE
                      : WMI_REQ_ENABLE_EVENTS;
            if (tt_code_callable(cb)) {
                tt::AppCall app;
                ((etw_wmi_request_t)cb)(req, ctx, &len, &w);
            }

            classic_unwind.back();
            if (auto *cur = prev_classic.active ? tls_classic_cb.get() : tls_classic_cb.peek())
                *cur = prev_classic;
            classic_unwind.end();
            delete outer;
        }

        tt::SysvScopedLock lock(etw_lock);
        callback_done_locked(&p);
        slot_unwind.end();
    }
}

/* Recompute enable_count and single-session filter state for every provider slot matching guid; etw_lock held. */
static void refresh_provider_enables_locked(const GUID &guid)
{
    uint32_t cnt = 0;
    UCHAR lvl = 0;
    ULONGLONG any = 0, all = 0;
    for (ULONG s = 0; s < MAX_SESSIONS; s++) {
        if (!sessions[s].active) continue;
        for (const auto &e : sessions[s].enables) {
            if (e.provider_guid == guid) {
                if (cnt == 0) { lvl = e.level; any = e.match_any; all = e.match_all; }
                cnt++;
                break;
            }
        }
    }
    for (ULONG i = 0; i < providers_hwm; i++) {
        if (providers[i].tag && providers[i].guid == guid)
            provider_publish_enable_locked(providers[i], cnt, lvl, any, all);
    }
}

static inline __attribute__((always_inline)) bool enable_matches(const ProviderEnable &e, UCHAR level, ULONGLONG keyword)
{
    if (level != 0 && e.level != 0 && level > e.level) return false;
    if (keyword != 0) {
        if (e.match_any != 0 && (keyword & e.match_any) == 0) return false;
        if ((keyword & e.match_all) != e.match_all) return false;
    }
    return true;
}

static TraceSession *find_session_by_handle_locked(ULONG64 h)
{
    ensure_system_sessions_locked();
    if (!h) return nullptr;
    USHORT id = (USHORT)(h & 0xFFFFu);
    if (id < 1 || id > MAX_SESSIONS) return nullptr;
    TraceSession &s = sessions[id - 1];
    return (s.active && s.handle == h) ? &s : nullptr;
}

static TraceSession *find_session_by_name_locked(const std::string &name)
{
    ensure_system_sessions_locked();
    if (name.empty()) return nullptr;
    for (ULONG i = 0; i < MAX_SESSIONS; i++)
        if (sessions[i].active && str_ieq(sessions[i].name, name)) return &sessions[i];
    return nullptr;
}

static WINAPI TraceConsumer *find_consumer_by_handle_locked(ULONG64 h)
{
    if (!h || h == INVALID_PROCESSTRACE || h == ~0ull) return nullptr;
    uint32_t idx = (uint32_t)(h & 0xFFFFFFFFu);
    if (idx < 1 || idx > consumers.size()) return nullptr;
    TraceConsumer &c = consumers[idx - 1];
    return (c.active && !c.closing && c.handle == h) ? &c : nullptr;
}

static void clear_consumer_slot_locked(TraceConsumer &c)
{
    c.active = false;
    __atomic_store_n(&c.closing, 0u, __ATOMIC_RELEASE);
    c.handle = 0;
    c.session_handle = 0;
    c.logger_name.clear();
    c.owned_logger_w.clear();
    c.owned_logfile_w.clear();
    c.owned_logger_a.clear();
    c.owned_logfile_a.clear();
    c.buffer_cb = nullptr;
    c.event_cb = nullptr;
    c.context = nullptr;
    c.final_events.clear();
    if (c.etl_fd >= 0) { close(c.etl_fd); c.etl_fd = -1; }
    c.is_file = false;
    c.needs_clear = false;
    c.etl_buf_size = 0;
    c.etl_file_size = 0;
}

static void reap_consumer_slots_locked()
{
    for (auto &c : consumers) {
        if (c.needs_clear && c.in_process == 0) clear_consumer_slot_locked(c);
    }
}

static bool props_range_valid(const void *props, size_t off, size_t bytes)
{
    if (!props) return false;
    uintptr_t base = (uintptr_t)props;
    if (off > (~(uintptr_t)0) - base) return false;
    uintptr_t start = base + off;
    if (bytes > (~(uintptr_t)0) - start) return false;
    return true;
}

static ULONG trace_props_check(const void *props, ULONG *out_bufsize = nullptr)
{
    ULONG size = 0;
    if (!props || !tt_mem_readable(props, sizeof(etw_trace_properties)) || !tt_peek_u32(props, &size /* Wnode.BufferSize */)) return ERROR_INVALID_PARAMETER;
    if (size < ETP_SIZE || (size_t)size > (~(uintptr_t)0) - (uintptr_t)props) return ERROR_BAD_LENGTH;
    if (out_bufsize) *out_bufsize = size;
    return ERROR_SUCCESS;
}

static ULONG plan_session_props_layout(ULONG total_sz, ULONG orig_name_off, ULONG orig_log_off,
                                       ULONG name_bytes, ULONG log_bytes,
                                       ULONG &out_name_off, ULONG &out_log_off)
{
    auto fits = [&](ULONG off, ULONG len) -> bool {
        return off >= ETP_SIZE && off <= total_sz && len <= total_sz - off;
    };
    auto overlaps = [](ULONG a_off, ULONG a_len, ULONG b_off, ULONG b_len) -> bool {
        if (!a_len || !b_len) return false;
        uint64_t a0 = a_off, a1 = a0 + a_len, b0 = b_off, b1 = b0 + b_len;
        return a0 < b1 && b0 < a1;
    };

    if (orig_name_off && (orig_name_off < ETP_SIZE || orig_name_off >= total_sz))
        return ERROR_INVALID_PARAMETER;
    if (orig_log_off && (orig_log_off < ETP_SIZE || orig_log_off >= total_sz))
        return ERROR_INVALID_PARAMETER;

    if (log_bytes == 0) {
        out_log_off = 0;
        ULONG off = orig_name_off ? orig_name_off : ETP_SIZE;
        if (!fits(off, name_bytes)) return ERROR_BAD_LENGTH;
        out_name_off = off;
        return ERROR_SUCCESS;
    }

    if (!orig_name_off && !orig_log_off) {
        if (!fits(ETP_SIZE, name_bytes)) return ERROR_BAD_LENGTH;
        out_name_off = ETP_SIZE;
        uint64_t next = (uint64_t)ETP_SIZE + name_bytes;
        if (next > total_sz || !fits((ULONG)next, log_bytes)) return ERROR_BAD_LENGTH;
        out_log_off = (ULONG)next;
        return ERROR_SUCCESS;
    }
    if (!orig_name_off && orig_log_off) {
        if (!fits(orig_log_off, log_bytes)) return ERROR_BAD_LENGTH;
        out_log_off = orig_log_off;
        uint64_t after_log = (uint64_t)orig_log_off + log_bytes;
        if (after_log <= total_sz && fits((ULONG)after_log, name_bytes)) {
            out_name_off = (ULONG)after_log;
            return ERROR_SUCCESS;
        }
        if (fits(ETP_SIZE, name_bytes) && !overlaps(ETP_SIZE, name_bytes, orig_log_off, log_bytes)) {
            out_name_off = ETP_SIZE;
            return ERROR_SUCCESS;
        }
        return ERROR_BAD_LENGTH;
    }
    if (orig_name_off && !orig_log_off) {
        if (!fits(orig_name_off, name_bytes)) return ERROR_BAD_LENGTH;
        out_name_off = orig_name_off;
        uint64_t after_name = (uint64_t)orig_name_off + name_bytes;
        if (after_name <= total_sz && fits((ULONG)after_name, log_bytes)) {
            out_log_off = (ULONG)after_name;
            return ERROR_SUCCESS;
        }
        if (fits(ETP_SIZE, log_bytes) && !overlaps(orig_name_off, name_bytes, ETP_SIZE, log_bytes)) {
            out_log_off = ETP_SIZE;
            return ERROR_SUCCESS;
        }
        return ERROR_BAD_LENGTH;
    }

    if (!fits(orig_name_off, name_bytes) || !fits(orig_log_off, log_bytes))
        return ERROR_BAD_LENGTH;
    if (overlaps(orig_name_off, name_bytes, orig_log_off, log_bytes))
        return ERROR_BAD_LENGTH;
    out_name_off = orig_name_off;
    out_log_off = orig_log_off;
    return ERROR_SUCCESS;
}

static void encode_prop_string(const std::string &u8, bool wide, std::vector<BYTE> &out)
{
    out.clear();
    if (wide) {
        tt::U16 w(u8.c_str());
        size_t wl = w.c_str() ? tt_wcslen(w.c_str()) : 0;
        size_t bytes = (wl + 1) * sizeof(WCHAR);
        out.resize(bytes, 0);
        if (w.c_str() && wl) memcpy(out.data(), w.c_str(), wl * sizeof(WCHAR));
    } else {
        std::string a = u8_to_acp(u8);
        out.resize(a.size() + 1, 0);
        if (!a.empty()) memcpy(out.data(), a.data(), a.size());
    }
}

/* etw_lock held: another thread may take props_ptr's memory away at any time (bug: that ended the process) */
static ULONG write_session_props(const TraceSessionMeta &s, void *props_ptr, bool wide)
{
    etw_trace_properties p;
    if (!props_ptr || !tt_mem_writable(props_ptr, sizeof p) || !tt_peek_copy(&p, props_ptr, sizeof p)) return ERROR_INVALID_PARAMETER;
    ULONG total_sz = p.Wnode.BufferSize;
    if (total_sz < ETP_SIZE || (size_t)total_sz > (~(uintptr_t)0) - (uintptr_t)props_ptr) return ERROR_BAD_LENGTH;

    ULONG orig_log_off = p.LogFileNameOffset;
    ULONG orig_name_off = p.LoggerNameOffset;

    std::vector<BYTE> name_buf, log_buf;
    encode_prop_string(s.name, wide, name_buf);
    if (!s.log_file.empty()) encode_prop_string(s.log_file, wide, log_buf);

    ULONG name_off = 0, log_off = 0;
    if (ULONG err = plan_session_props_layout(total_sz, orig_name_off, orig_log_off,
                                              (ULONG)name_buf.size(), (ULONG)log_buf.size(),
                                              name_off, log_off))
        return err;

    BYTE *base = (BYTE *)props_ptr;
    if (!props_range_valid(props_ptr, name_off, name_buf.size()) ||
        !tt_mem_writable(base + name_off, name_buf.size()))
        return ERROR_BAD_LENGTH;
    if (!log_buf.empty() &&
        (!props_range_valid(props_ptr, log_off, log_buf.size()) ||
         !tt_mem_writable(base + log_off, log_buf.size())))
        return ERROR_BAD_LENGTH;

    p.Wnode.HistoricalContext = s.handle;
    p.Wnode.Guid = s.guid;
    p.Wnode.ClientContext = s.client_context;
    p.Wnode.Flags = ETW_WNODE_TRACED_GUID;
    p.BufferSize = s.buffer_size;
    p.MinimumBuffers = s.min_buffers;
    p.MaximumBuffers = s.max_buffers;
    p.MaximumFileSize = s.max_file_size;
    p.LogFileMode = s.log_file_mode;
    p.FlushTimer = s.flush_timer;
    p.EnableFlags = s.enable_flags;
    p.AgeLimit = s.age_limit;
    p.NumberOfBuffers = s.min_buffers ? s.min_buffers : 2;
    p.FreeBuffers = p.NumberOfBuffers;
    p.EventsLost = s.events_lost;
    p.BuffersWritten = s.buffers_written;
    p.LogBuffersLost = 0;
    p.RealTimeBuffersLost = 0;
    p.LoggerThreadId = (HANDLE)(uintptr_t)current_tid();
    p.LoggerNameOffset = name_off;
    p.LogFileNameOffset = log_off;

    return tt_poke_copy(base + name_off, name_buf.data(), name_buf.size()) && tt_poke_copy(base + log_off, log_buf.data(), log_buf.size()) &&
           tt_poke_copy(props_ptr, &p, sizeof p) ? ERROR_SUCCESS : ERROR_NOACCESS;
}

static std::string read_prop_string(const void *props_ptr, ULONG total_sz, ULONG off, bool wide, bool *ok = nullptr)
{
    if (ok) *ok = true;
    if (!props_ptr || !off || off < ETP_SIZE || off >= total_sz) return {};
    if ((size_t)total_sz > (~(uintptr_t)0) - (uintptr_t)props_ptr) {
        if (ok) *ok = false;
        return {};
    }
    ULONG avail = total_sz - off;
    if (avail > 65536u) avail = 65536u;
    if (!props_range_valid(props_ptr, off, avail)) {
        if (ok) *ok = false;
        return {};
    }
    const BYTE *base = (const BYTE *)props_ptr + off;
    if (wide) {
        size_t max_w = avail / sizeof(WCHAR);
        if (!max_w) return {};
        std::u16string wbuf;
        tt_probe_str_status st = tt_peek_cstr_u16((const WCHAR *)base, wbuf, max_w, false);
        if (st == TT_PROBE_STR_TOO_LONG) {
            if (!tt_peek_guest_wstr_n((const WCHAR *)base, max_w, wbuf)) {
                if (ok) *ok = false;
                return {};
            }
            size_t nul = wbuf.find(u'\0');
            if (nul != std::u16string::npos) wbuf.resize(nul);
        } else if (st != TT_PROBE_STR_OK) {
            if (ok) *ok = false;
            return {};
        }
        if (wbuf.empty()) return {};
        char *u = tt_w2u(reinterpret_cast<const WCHAR *>(wbuf.data()), (int)wbuf.size());
        std::string r = u ? u : "";
        free(u);
        return r;
    }
    if (!avail) return {};
    std::string abuf;
    tt_probe_str_status st = tt_peek_cstr_u8((const char *)base, abuf, avail, false);
    if (st == TT_PROBE_STR_TOO_LONG) {
        if (!tt::try_str_reset_resize(abuf, avail) || !tt_peek_copy(&abuf[0], base, avail)) {
            if (ok) *ok = false;
            return {};
        }
        size_t nul = abuf.find('\0');
        if (nul != std::string::npos) abuf.resize(nul);
    } else if (st != TT_PROBE_STR_OK) {
        if (ok) *ok = false;
        return {};
    }
    return acp_to_u8(abuf.c_str(), (int)abuf.size());
}

static ULONG register_provider(const GUID *guid, bool classic, void *cb, void *ctx, ULONGLONG *h)
{
    if (!guid || !h || !tt_mem_readable(guid, sizeof(*guid)) || !tt_mem_writable(h, sizeof(*h)) ||
        (cb && !tt_code_callable(cb)))
        return ERROR_INVALID_PARAMETER;
    GUID g = *guid;
    tt::BoxVec<PendingCallback> pending_box;
    if (!pending_box.v) return ERROR_NOT_ENOUGH_MEMORY;
    std::vector<PendingCallback> &pending = *pending_box.v;
    {
        tt::SysvScopedLock lock(etw_lock);
        uint32_t tag;
        do { tag = __atomic_add_fetch(&reg_next_tag, 1, __ATOMIC_RELAXED); } while (!tag);
        ULONG slot = MAX_PROVIDERS;
        for (ULONG k = 0; k < MAX_PROVIDERS; k++) {
            ULONG i = (providers_next_hint + k) % MAX_PROVIDERS;
            if (providers[i].tag == 0 && providers[i].cb_active == 0) { slot = i; break; }
        }
        const ULONGLONG handle = slot == MAX_PROVIDERS ? 0 : ((ULONGLONG)tag << 32) | (slot + 1);
        if (!handle) {
            if (!tt_poke_copy(h, &handle, sizeof handle)) return ERROR_INVALID_PARAMETER;
            return ERROR_NO_SYSTEM_RESOURCES;
        }
        if (cb) {
            size_t need_cb = 0;
            for (ULONG s = 0; s < MAX_SESSIONS; s++) {
                if (!sessions[s].active) continue;
                for (const auto &e : sessions[s].enables) {
                    if (e.provider_guid == g) need_cb++;
                }
            }
            if (need_cb && !tt::try_vec_grow(pending, need_cb)) return ERROR_NOT_ENOUGH_MEMORY;
        }
        if (!tt_poke_copy(h, &handle, sizeof handle)) return ERROR_INVALID_PARAMETER;
        providers_next_hint = (slot + 1) % MAX_PROVIDERS;
        if (slot + 1 > providers_hwm) providers_hwm = slot + 1;
        ProviderSlot &p = providers[slot];
        p.guid = g;
        p.classic = classic;
        p.callback = cb;
        p.context = ctx;
        provider_clear_name_locked(p);
        uint32_t ecnt = 0;
        UCHAR elvl = 0;
        ULONGLONG eany = 0, eall = 0;
        for (ULONG s = 0; s < MAX_SESSIONS; s++) {
            if (!sessions[s].active) continue;
            for (const auto &e : sessions[s].enables) {
                if (e.provider_guid == g) {
                    if (ecnt == 0) { elvl = e.level; eany = e.match_any; eall = e.match_all; }
                    ecnt++;
                    if (cb) {
                        PendingCallback pc = {};
                        pc.slot_idx = slot;
                        pc.slot_tag = tag;
                        pc.provider_guid = g;
                        pc.source_id = e.source_id;
                        pc.control = ETW_CTRL_ENABLE;
                        pc.level = e.level;
                        pc.classic_flags = e.flags;
                        pc.match_any = e.match_any;
                        pc.match_all = e.match_all;
                        pc.session_handle = sessions[s].handle;
                        if (tt::try_vec_grow(pending, pending.size() + 1u)) pending.push_back(pc);
                    }
                }
            }
        }
        provider_publish_enable_locked(p, ecnt, elvl, eany, eall);
        __atomic_store_n(&p.tag, tag, __ATOMIC_RELEASE);
    }
    if (!pending.empty()) invoke_callbacks(pending);
    return ERROR_SUCCESS;
}

static bool unregister_provider(ULONGLONG h)
{
    uint32_t idx = (uint32_t)h - 1, tag = (uint32_t)(h >> 32);
    if (idx >= MAX_PROVIDERS || !tag) return false;
    tt_undo_left();
    tt::SysvScopedLock lock(etw_lock);
    if (providers[idx].tag != tag) return false;
    __atomic_store_n(&providers[idx].tag, 0, __ATOMIC_RELEASE);
    provider_publish_enable_locked(providers[idx], 0, 0, 0, 0);
    providers[idx].callback = nullptr;
    providers[idx].context = nullptr;
    provider_clear_name_locked(providers[idx]);
    uint32_t self_depth = tt_pin_count(&providers[idx]);
    while (providers[idx].cb_active > self_depth && !tt_process_is_shutting_down())   /* (ExitProcess ended the others: UNDO-2) */
        tt_cond_wait_look(&etw_cb_done, &etw_lock);
    providers_release_hint_locked(idx);
    return true;
}

/* Record an event into every active session enabling this provider and matching (level, keyword). */
static ULONG write_event_impl(ULONGLONG h, const etw_event_descriptor *desc, const GUID *activity,
                              ULONG data_cnt, const etw_event_data_descriptor *data,
                              const WCHAR *str_only, UCHAR str_level, ULONGLONG str_kw)
{
    uint32_t idx = 0, tag = 0;
    if (!reg_valid_fast(h, &idx, &tag)) return ERROR_INVALID_HANDLE;
    if (!str_only && (!desc || data_cnt > MAX_EVENT_DATA_DESCRIPTORS || (data_cnt && !data)))
        return ERROR_INVALID_PARAMETER;
    if (!__atomic_load_n(&providers[idx].enable_count, __ATOMIC_ACQUIRE))
        return ERROR_SUCCESS;   /* fast path: no session enables this provider */

    /* Read and validate all caller-supplied memory OUTSIDE etw_lock so bad pointers never fault under lock. */
    etw_event_descriptor ed = {};
    if (str_only) {
        ed.Level = str_level;
        ed.Keyword = str_kw;
    } else {
        if (!tt_mem_readable(desc, sizeof ed) || !tt_peek_copy(&ed, desc, sizeof ed)) return ERROR_NOACCESS;
        if (data_cnt && !tt_mem_readable(data, (size_t)data_cnt * sizeof(etw_event_data_descriptor)))
            return ERROR_NOACCESS;
    }

    GUID act = {};
    if (activity) {
        if (!tt_mem_readable(activity, sizeof act) || !tt_peek_copy(&act, activity, sizeof act)) return ERROR_NOACCESS;
    } else {
        memcpy(&act, tt_teb() + TEB_ActivityId, sizeof act);
    }

    std::vector<BYTE> payload;
    if (str_only) {
        constexpr size_t MAX_STR_WCHARS = 32766; /* leaves room for trailing NUL within 65534 bytes */
        std::u16string ws;
        tt_probe_str_status st = tt_peek_cstr_u16((const WCHAR *)str_only, ws, MAX_STR_WCHARS + 1u, false);
        if (st == TT_PROBE_STR_TOO_LONG) {
            bool oom = false;
            if (!tt_peek_guest_wstr_n((const WCHAR *)str_only, MAX_STR_WCHARS, ws, &oom))
                return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS;
            size_t nul = ws.find(u'\0');
            if (nul != std::u16string::npos) ws.resize(nul);
        } else if (st == TT_PROBE_STR_OOM) {
            return ERROR_NOT_ENOUGH_MEMORY;
        } else if (st != TT_PROBE_STR_OK) {
            return ERROR_NOACCESS;
        }
        size_t nb = (ws.size() + 1u) * sizeof(WCHAR);
        if (!tt::try_vec_grow(payload, nb)) return ERROR_NOT_ENOUGH_MEMORY;
        payload.resize(nb, 0);
        if (!ws.empty()) memcpy(payload.data(), ws.data(), ws.size() * sizeof(WCHAR));
    } else {
        size_t total = 0;
        for (ULONG k = 0; k < data_cnt; k++) {
            etw_event_data_descriptor dd{};
            if (!tt_peek_copy(&dd, &data[k], sizeof dd)) return ERROR_NOACCESS;
            if (!dd.Size) continue;
            if (!dd.Ptr) return ERROR_INVALID_PARAMETER;
            if (!TT_64 && (dd.Ptr >> 32) != 0) return ERROR_NOACCESS;
            size_t avail = 65535u - total;
            if (!avail) break;
            size_t take = dd.Size > avail ? avail : (size_t)dd.Size;
            const BYTE *src = (const BYTE *)(uintptr_t)dd.Ptr;
            if (!tt_mem_readable(src, take)) return ERROR_NOACCESS;
            size_t old_sz = payload.size();
            if (!tt::try_vec_grow(payload, old_sz + take)) return ERROR_NOT_ENOUGH_MEMORY;
            payload.resize(old_sz + take);
            if (!tt_peek_copy(payload.data() + old_sz, src, take)) return ERROR_NOACCESS;
            total += take;
        }
    }

    struct FlushTarget { ULONG slot; ULONG64 handle; } flush_list[MAX_SESSIONS];
    ULONG flush_n = 0;
    {
        tt::SysvScopedLock lock(etw_lock);
        if (providers[idx].tag != tag) return ERROR_INVALID_HANDLE;
        const GUID pguid = providers[idx].guid;

        LONGLONG ts = 0;
        ULONG pid = 0, tid = 0;
        bool got_meta = false;
        bool wake_multi = false;

        for (ULONG s = 0; s < MAX_SESSIONS; s++) {
            TraceSession &sess = sessions[s];
            if (!sess.active) continue;
            bool matched = false;
            for (const auto &e : sess.enables) {
                if (e.provider_guid == pguid && enable_matches(e, ed.Level, ed.Keyword)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) continue;
            sess.events_written++;
            bool want_rt = (sess.log_file_mode & ETW_REAL_TIME_MODE) != 0;
            bool want_file = sess.etl_fd >= 0;
            if (!want_rt && !want_file) continue;
            if (!got_meta) {
                ts = now_filetime();
                pid = current_pid();
                tid = current_tid();
                got_meta = true;
            }
            BufferedEvent ev;
            memset(&ev.hdr, 0, sizeof ev.hdr);
            ev.hdr.Size = sizeof ev.hdr;
            ev.hdr.Flags = (TT_64 ? ETW_HDR_FLAG_64BIT : ETW_HDR_FLAG_32BIT) | (str_only ? ETW_HDR_FLAG_STRING_ONLY : 0);
            ev.hdr.ThreadId = tid;
            ev.hdr.ProcessId = pid;
            ev.hdr.TimeStamp = ts;
            ev.hdr.ProviderId = pguid;
            ev.hdr.EventDescriptor = ed;
            ev.hdr.ActivityId = act;
            ev.logger_id = sess.logger_id;
            if (!payload.empty()) {
                if (!tt::try_vec_grow(ev.data, payload.size())) {
                    sess.events_lost++;
                    continue;
                }
                ev.data = payload;
            }
            if (want_file && etl_append_event_locked(sess, ev)) {
                flush_list[flush_n++] = { s, sess.handle };
            }
            if (want_rt) {
                if (!tt::try_deque_push_ok(sess.events)) {
                    sess.events_lost++;
                } else {
                    bool was_empty = sess.events.empty();
                    sess.events.push_back(std::move(ev));
                    if (was_empty) {
                        if (sess.rt_waiters > 0) pthread_cond_broadcast(&sess.rt_cv);
                        if (etw_multi_waiters > 0) wake_multi = true;
                    }
                }
            }
        }
        if (wake_multi) pthread_cond_broadcast(&etw_trace_cv);
    }
    for (ULONG i = 0; i < flush_n; i++)
        etl_drain_flushes(sessions[flush_list[i].slot], flush_list[i].handle);
    return ERROR_SUCCESS;
}

static WINAPI __attribute__((noinline, cold)) ULONG write_event_slow_ms(
    ULONGLONG h, const etw_event_descriptor *desc, const GUID *activity,
    ULONG data_cnt, const etw_event_data_descriptor *data,
    const WCHAR *str_only, UCHAR str_level, ULONGLONG str_kw)
{
    return write_event_impl(h, desc, activity, data_cnt, data, str_only, str_level, str_kw);
}

static WINAPI __attribute__((noinline, cold)) BOOLEAN provider_enabled_slow_ms(ULONGLONG h, UCHAR level, ULONGLONG keyword)
{
    uint32_t idx = 0, tag = 0;
    if (!reg_valid_fast(h, &idx, &tag)) return FALSE;
    ProviderSlot &ps = providers[idx];
    tt::SysvScopedLock lock(etw_lock);
    if (ps.tag != tag) return FALSE;
    const GUID pguid = ps.guid;
    for (ULONG s = 0; s < MAX_SESSIONS; s++) {
        if (!sessions[s].active) continue;
        for (const auto &e : sessions[s].enables) {
            if (e.provider_guid == pguid && enable_matches(e, level, keyword)) return TRUE;
        }
    }
    return FALSE;
}

static inline __attribute__((always_inline)) BOOLEAN provider_enabled_fast(ULONGLONG h, UCHAR level, ULONGLONG keyword)
{
    uint32_t idx = 0, tag = 0;
    if (!reg_valid_fast(h, &idx, &tag)) return FALSE;
    ProviderSlot &ps = providers[idx];
    uint32_t ec = __atomic_load_n(&ps.enable_count, __ATOMIC_ACQUIRE);
    if (!ec) return FALSE;
    /* Lock-free seqlock fast path for single-session enabled providers (no etw_lock contention, 0 XMM spills). */
    if (ec == 1) {
        uint32_t s0 = __atomic_load_n(&ps.enable_seq, __ATOMIC_ACQUIRE);
        if (!(s0 & 1)) {
            uint32_t t0 = __atomic_load_n(&ps.tag, __ATOMIC_RELAXED);
            uint32_t c0 = __atomic_load_n(&ps.enable_count, __ATOMIC_RELAXED);
            ProviderEnable snap = {};
            snap.level = __atomic_load_n(&ps.enable_level, __ATOMIC_RELAXED);
            snap.match_any = __atomic_load_n(&ps.enable_any, __ATOMIC_RELAXED);
            snap.match_all = __atomic_load_n(&ps.enable_all, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&ps.enable_seq, __ATOMIC_RELAXED) == s0) {
                if (t0 != tag) return FALSE;
                if (c0 == 0) return FALSE;
                if (c0 == 1) return enable_matches(snap, level, keyword) ? TRUE : FALSE;
            }
        }
    }
    return provider_enabled_slow_ms(h, level, keyword);
}

static ULONG start_trace_impl(ULONG64 *h, const std::string &name_u8, void *props_ptr, bool wide)
{
    if (!h || !tt_mem_writable(h, sizeof *h)) return ERROR_NOACCESS;
    ULONG total_sz = 0;
    if (ULONG e = trace_props_check(props_ptr, &total_sz)) return e;
    etw_trace_properties p;
    memcpy(&p, props_ptr, sizeof p);

    if (p.LoggerNameOffset && (p.LoggerNameOffset < ETP_SIZE || p.LoggerNameOffset >= total_sz))
        return ERROR_INVALID_PARAMETER;
    if (p.LogFileNameOffset && (p.LogFileNameOffset < ETP_SIZE || p.LogFileNameOffset >= total_sz))
        return ERROR_INVALID_PARAMETER;
    /* SEQUENTIAL (0x1) and CIRCULAR (0x2) are mutually exclusive */
    if ((p.LogFileMode & 0x3u) == 0x3u)
        return ERROR_INVALID_PARAMETER;
    /* SystemTraceControlGuid is reserved exclusively for "NT Kernel Logger" */
    static const GUID kSystemTraceControlGuid = {
        0x9e814aad, 0x3204, 0x11d2, { 0x9a, 0x82, 0x00, 0x60, 0x08, 0xa8, 0x69, 0x39 }
    };
    if (memcmp(&p.Wnode.Guid, &kSystemTraceControlGuid, sizeof kSystemTraceControlGuid) == 0 &&
        strcasecmp(name_u8.c_str(), "NT Kernel Logger") != 0)
        return ERROR_INVALID_PARAMETER;

    bool lf_ok = true;
    std::string log_file = read_prop_string(props_ptr, total_sz, p.LogFileNameOffset, wide, &lf_ok);
    if (!lf_ok) return ERROR_NOACCESS;

    /* Validate space and non-overlapping offsets before allocating a session slot. */
    std::vector<BYTE> name_buf, log_buf;
    encode_prop_string(name_u8, wide, name_buf);
    if (!log_file.empty()) encode_prop_string(log_file, wide, log_buf);
    ULONG chk_name_off = 0, chk_log_off = 0;
    if (ULONG err = plan_session_props_layout(total_sz, p.LoggerNameOffset, p.LogFileNameOffset,
                                              (ULONG)name_buf.size(), (ULONG)log_buf.size(),
                                              chk_name_off, chk_log_off))
        return err;
    if (!props_range_valid(props_ptr, chk_name_off, name_buf.size()) ||
        !tt_mem_writable((BYTE *)props_ptr + chk_name_off, name_buf.size()) ||
        (!log_buf.empty() &&
         (!props_range_valid(props_ptr, chk_log_off, log_buf.size()) ||
          !tt_mem_writable((BYTE *)props_ptr + chk_log_off, log_buf.size()))))
        return ERROR_BAD_LENGTH;
    /* File-backed trace (not REAL_TIME / BUFFERING / PRIVATE_LOGGER) requires a log file path */
    if (log_file.empty() && !(p.LogFileMode & (0x100u | 0x400u | 0x800u)))
        return 161 /* ERROR_BAD_PATHNAME */;

    ULONG64 out_h = 0;
    ULONG out_slot = MAX_SESSIONS;
    ULONG rc = ERROR_SUCCESS;
    long ncpu = log_file.empty() ? 1 : sysconf(_SC_NPROCESSORS_ONLN);
    {
        tt::SysvScopedLock lock(etw_lock);
        ensure_system_sessions_locked();
        if (find_session_by_name_locked(name_u8)) {
            rc = ERROR_ALREADY_EXISTS;
        } else {
            ULONG slot = MAX_SESSIONS;
            for (ULONG i = 0; i < MAX_SESSIONS; i++) {
                if (!sessions[i].active && !sessions[i].etl_closing) { slot = i; break; }
            }
            if (slot == MAX_SESSIONS) {
                rc = ERROR_NO_SYSTEM_RESOURCES;
            } else {
                uint32_t gen;
                do { gen = __atomic_add_fetch(&session_next_gen, 1, __ATOMIC_RELAXED) & 0x7FFFFFFFu; } while (!gen);
                TraceSession &s = sessions[slot];
                s.active = true;
                s.system = false;
                s.logger_id = (USHORT)(slot + 1);
                s.handle = ((ULONG64)gen << 16) | s.logger_id;
                s.name = name_u8;
                s.log_file = log_file;
                s.guid = guid_is_zero(p.Wnode.Guid) ? [&] { GUID g; new_unique_guid(&g); return g; }() : p.Wnode.Guid;
                ULONG bsz = p.BufferSize ? p.BufferSize : 64;
                if (bsz > 1024) bsz = 1024;
                s.buffer_size = bsz;
                s.min_buffers = p.MinimumBuffers ? p.MinimumBuffers : 2;
                s.max_buffers = p.MaximumBuffers >= s.min_buffers ? p.MaximumBuffers : s.min_buffers + 20;
                s.max_file_size = p.MaximumFileSize;
                s.log_file_mode = p.LogFileMode;
                s.flush_timer = p.FlushTimer;
                s.enable_flags = p.EnableFlags;
                memset(s.group_mask, 0, sizeof s.group_mask);
                s.group_mask[0] = p.EnableFlags;
                s.stack_tracing.clear();
                s.pmc_events.clear();
                s.pmc_counters.clear();
                s.disallow_list.clear();
                s.periodic_capture.clear();
                s.compression_mode = 0;
                s.binary_tracking = 0;
                s.session_options = 0;
                memset(s.stack_caching, 0, sizeof s.stack_caching);
                s.last_enable_flags = p.EnableFlags;
                s.last_enable_level = 0;
                s.age_limit = p.AgeLimit;
                s.client_context = p.Wnode.ClientContext ? p.Wnode.ClientContext : 1;
                s.events_written = 0;
                s.buffers_written = 0;
                s.events_lost = 0;
                s.start_time = (ULONG64)now_filetime();
                s.enables.clear();
                s.events.clear();
                s.etl_fd = -1;
                s.etl_buf.clear();
                s.etl_spare.clear();
                s.etl_pos = 0;
                s.etl_seq = 0;

                if (ULONG we = write_session_props(s, props_ptr, wide)) {
                    s.active = false;
                    rc = we;
                } else {
                    __atomic_add_fetch(&active_user_sessions, 1u, __ATOMIC_RELEASE);
                    out_h = s.handle;
                    out_slot = slot;
                }
            }
        }
    }
    if (rc == ERROR_SUCCESS && out_slot < MAX_SESSIONS && !log_file.empty()) {
        int fd = etl_open_regular_file(log_file.c_str());
        if (fd >= 0) {
            int drop_fd = -1;
            {
                TraceSession &s = sessions[out_slot];
                tt::SysvScopedLock io_lk(s.etl_io_lock);
                tt::SysvScopedLock lock(etw_lock);
                if (!(s.active && s.handle == out_h && s.etl_fd < 0 && etl_attach_fd_locked(s, fd, ncpu)))
                    drop_fd = fd;
            }
            if (drop_fd >= 0) close(drop_fd);
        }
    }
    *h = out_h;
    return rc;
}

static ULONG control_trace_impl(ULONG64 h, std::string name_u8, bool has_name, void *props_ptr, ULONG code, bool wide)
{
    ULONG total_sz = 0;
    if (ULONG e = trace_props_check(props_ptr, &total_sz)) return e;
    if (code > 5) return ERROR_INVALID_PARAMETER;
    if (!h && !has_name) return ERROR_INVALID_PARAMETER;

    etw_trace_properties upd_props = {};
    std::string upd_lf;
    if (code == 2) {
        memcpy(&upd_props, props_ptr, sizeof upd_props);
        bool lf_ok = true;
        upd_lf = read_prop_string(props_ptr, total_sz, upd_props.LogFileNameOffset, wide, &lf_ok);
        if (!lf_ok) return ERROR_NOACCESS;
    }

    tt::BoxVec<PendingCallback> disable_cbs_box;
    if (!disable_cbs_box.v) return ERROR_NOT_ENOUGH_MEMORY;
    std::vector<PendingCallback> &disable_cbs = *disable_cbs_box.v;
    ULONG rc = ERROR_SUCCESS;
    ULONG close_slot = MAX_SESSIONS, flush_slot = MAX_SESSIONS;
    ULONG64 close_h = 0, flush_h = 0;
    {
        tt::SysvScopedLock lock(etw_lock);
        TraceSession *s = h ? find_session_by_handle_locked(h) : find_session_by_name_locked(name_u8);
        if (!s) return ERROR_WMI_INSTANCE_NOT_FOUND;
        if (s->system && code != 0) return ERROR_ACCESS_DENIED;

        switch (code) {
        case 0:   /* EVENT_TRACE_CONTROL_QUERY */
            rc = write_session_props(*s, props_ptr, wide);
            break;
        case 1: { /* EVENT_TRACE_CONTROL_STOP */
            rc = write_session_props(*s, props_ptr, wide);
            if (rc != ERROR_SUCCESS) break;
            std::vector<ProviderEnable> old_enables = std::move(s->enables);
            ULONG64 sh = s->handle;
            if (!s->events.empty()) {
                for (auto &c : consumers) {
                    if (c.active && c.session_handle == sh &&
                        !__atomic_load_n(&c.closing, __ATOMIC_ACQUIRE)) {
                        for (const auto &ev : s->events) {
                            BufferedEvent copy;
                            copy.hdr = ev.hdr;
                            copy.logger_id = ev.logger_id;
                            if (!ev.data.empty()) {
                                if (!tt::try_vec_grow(copy.data, ev.data.size())) break;
                                copy.data.assign(ev.data.begin(), ev.data.end());
                            }
                            if (!tt::try_deque_push_ok(c.final_events)) break;
                            c.final_events.push_back(std::move(copy));
                        }
                    }
                }
            }
            if (s->etl_fd >= 0) {
                if (s->etl_pos > ETL_WMI_HDR_SZ || (s->buffers_written == 0 && !s->etl_flush_head)) etl_stage_flush_locked(*s);
                s->etl_closing = true;
                close_slot = (ULONG)(s - sessions);
                close_h = sh;
            }
            s->active = false;
            __atomic_sub_fetch(&active_user_sessions, 1u, __ATOMIC_RELEASE);
            s->enables.clear();
            s->events.clear();
            if (s->rt_waiters > 0) pthread_cond_broadcast(&s->rt_cv);
            if (etw_multi_waiters > 0) pthread_cond_broadcast(&etw_trace_cv);
            for (const auto &e : old_enables) {
                refresh_provider_enables_locked(e.provider_guid);
                for (ULONG i = 0; i < providers_hwm; i++) {
                    if (providers[i].tag && providers[i].guid == e.provider_guid && providers[i].callback) {
                        PendingCallback pc = {};
                        pc.slot_idx = i;
                        pc.slot_tag = providers[i].tag;
                        pc.provider_guid = e.provider_guid;
                        pc.source_id = e.source_id;
                        pc.control = ETW_CTRL_DISABLE;
                        pc.level = 0;
                        pc.classic_flags = 0;
                        pc.match_any = 0;
                        pc.match_all = 0;
                        pc.session_handle = sh;
                        if (tt::try_vec_grow(disable_cbs, disable_cbs.size() + 1u))
                            disable_cbs.push_back(pc);
                    }
                }
            }
            break;
        }
        case 2: { /* EVENT_TRACE_CONTROL_UPDATE */
            TraceSessionMeta updated = *s;
            updated.enable_flags = upd_props.EnableFlags;
            if (upd_props.FlushTimer) updated.flush_timer = upd_props.FlushTimer;
            if (upd_props.MaximumBuffers) updated.max_buffers = upd_props.MaximumBuffers;
            if (upd_props.LogFileMode) updated.log_file_mode = upd_props.LogFileMode;
            if (!upd_lf.empty()) updated.log_file = std::move(upd_lf);
            rc = write_session_props(updated, props_ptr, wide);
            if (rc == ERROR_SUCCESS) {
                s->enable_flags = updated.enable_flags;
                s->flush_timer = updated.flush_timer;
                s->max_buffers = updated.max_buffers;
                s->log_file_mode = updated.log_file_mode;
                s->log_file = std::move(updated.log_file);
            }
            break;
        }
        case 3:   /* EVENT_TRACE_CONTROL_FLUSH */
            if (s->etl_fd >= 0 && (s->etl_pos > ETL_WMI_HDR_SZ || s->etl_flush_head)) {
                if (s->etl_pos > ETL_WMI_HDR_SZ) etl_stage_flush_locked(*s);
                flush_slot = (ULONG)(s - sessions);
                flush_h = s->handle;
            } else {
                if (!s->events.empty()) s->buffers_written++;
                rc = write_session_props(*s, props_ptr, wide);
            }
            break;
        case 4:   /* EVENT_TRACE_CONTROL_INCREMENT_FILE */
            rc = write_session_props(*s, props_ptr, wide);
            break;
        case 5:   /* EVENT_TRACE_CONTROL_CONVERT_TO_REALTIME */
            s->log_file_mode |= ETW_REAL_TIME_MODE;
            rc = write_session_props(*s, props_ptr, wide);
            break;
        }
    }
    if (close_slot < MAX_SESSIONS) etl_finish_close(sessions[close_slot], close_h);
    if (flush_slot < MAX_SESSIONS) {
        etl_drain_flushes(sessions[flush_slot], flush_h);
        tt::SysvScopedLock lock(etw_lock);
        TraceSession *s = find_session_by_handle_locked(flush_h);
        rc = s ? write_session_props(*s, props_ptr, wide) : ERROR_WMI_INSTANCE_NOT_FOUND;
    }
    std::string().swap(name_u8);
    std::string().swap(upd_lf);
    if (!disable_cbs.empty()) invoke_callbacks(disable_cbs);
    return rc;
}

static WINAPI ULONG enable_trace_impl(ULONG64 session_h, const GUID *provider, ULONG control, UCHAR level,
                               ULONG classic_flags, ULONGLONG match_any, ULONGLONG match_all,
                               const etw_enable_trace_params *params)
{
    if (!session_h || !provider || control > 2) return ERROR_INVALID_PARAMETER;
    GUID source_id = {};
    ULONG enable_prop = 0;
    etw_event_filter_descriptor filter_copy = {};
    bool has_filter = false;
    if (params) {
        if (!tt_mem_readable(params, sizeof(ULONG))) return ERROR_INVALID_PARAMETER;
        ULONG ver = 0;
        memcpy(&ver, params, sizeof ver);
        if (ver == 1) {
            if (!tt_mem_readable(params, sizeof(etw_enable_trace_params_v1))) return ERROR_INVALID_PARAMETER;
            etw_enable_trace_params_v1 p1;
            memcpy(&p1, params, sizeof p1);
            enable_prop = p1.EnableProperty;
            source_id = p1.SourceId;
            if (p1.EnableFilterDesc) {
                if (!tt_mem_readable(p1.EnableFilterDesc, sizeof filter_copy)) return ERROR_INVALID_PARAMETER;
                memcpy(&filter_copy, p1.EnableFilterDesc, sizeof filter_copy);
                has_filter = true;
            }
        } else if (ver == 2) {
            if (!tt_mem_readable(params, sizeof(etw_enable_trace_params))) return ERROR_INVALID_PARAMETER;
            etw_enable_trace_params p2;
            memcpy(&p2, params, sizeof p2);
            if (p2.FilterDescCount > 13) return ERROR_INVALID_PARAMETER;
            if (p2.FilterDescCount > 0 && !p2.EnableFilterDesc) return ERROR_INVALID_PARAMETER;
            enable_prop = p2.EnableProperty;
            source_id = p2.SourceId;
            if (p2.FilterDescCount > 0) {
                if (!tt_mem_readable(p2.EnableFilterDesc, sizeof filter_copy)) return ERROR_INVALID_PARAMETER;
                memcpy(&filter_copy, p2.EnableFilterDesc, sizeof filter_copy);
                has_filter = true;
            }
        } else {
            return ERROR_INVALID_PARAMETER;
        }
    }

    GUID guid;
    tt_read_once(guid, provider);   /* a bad pointer faults here, not under the lock */
    provider = &guid;
    tt::BoxVec<PendingCallback> cbs_box;
    if (!cbs_box.v) return ERROR_NOT_ENOUGH_MEMORY;
    std::vector<PendingCallback> &cbs = *cbs_box.v;
    {
        tt::SysvScopedLock lock(etw_lock);
        TraceSession *s = find_session_by_handle_locked(session_h);
        if (!s) return ERROR_INVALID_HANDLE;
        if (s->system) return ERROR_ACCESS_DENIED;

        if (control == ETW_CTRL_DISABLE) {
            for (auto it = s->enables.begin(); it != s->enables.end(); ++it) {
                if (it->provider_guid == *provider) { s->enables.erase(it); break; }
            }
        } else if (control == ETW_CTRL_ENABLE) {
            bool found = false;
            for (auto &e : s->enables) {
                if (e.provider_guid == *provider) {
                    e.source_id = source_id;
                    e.level = level;
                    e.flags = classic_flags;
                    e.enable_property = enable_prop;
                    e.match_any = match_any;
                    e.match_all = match_all;
                    found = true;
                    break;
                }
            }
            if (!found) {
                if (!tt::try_vec_grow(s->enables, s->enables.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
                ProviderEnable pe = {};
                pe.provider_guid = *provider;
                pe.source_id = source_id;
                pe.level = level;
                pe.flags = classic_flags;
                pe.enable_property = enable_prop;
                pe.match_any = match_any;
                pe.match_all = match_all;
                s->enables.push_back(pe);
            }
            s->last_enable_flags = classic_flags;
            s->last_enable_level = level;
        }
        /* CAPTURE_STATE (2) preserves current enable entries and invokes callbacks */
        refresh_provider_enables_locked(*provider);

        for (ULONG i = 0; i < providers_hwm; i++) {
            if (providers[i].tag && providers[i].guid == *provider && providers[i].callback) {
                if (!tt::try_vec_grow(cbs, cbs.size() + 1u)) break;
                PendingCallback pc = {};
                pc.slot_idx = i;
                pc.slot_tag = providers[i].tag;
                pc.provider_guid = *provider;
                pc.source_id = source_id;
                pc.control = control;
                pc.level = level;
                pc.classic_flags = classic_flags;
                pc.match_any = match_any;
                pc.match_all = match_all;
                pc.session_handle = session_h;
                pc.filter_copy = filter_copy;
                pc.has_filter = has_filter;
                cbs.push_back(pc);
            }
        }
    }
    if (!cbs.empty()) invoke_callbacks(cbs);
    return ERROR_SUCCESS;
}

static ULONG64 open_trace_impl(etw_trace_logfile *lf, bool wide)
{
    if (!lf || !tt_mem_readable(lf, sizeof *lf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_PROCESSTRACE; }
    etw_trace_logfile copy, *const program_lf = lf;
    tt_read_once(copy, lf);   /* the program's struct is not read under the lock */
    lf = &copy;
    if ((lf->BufferCallback && !tt_code_callable(lf->BufferCallback)) ||
        (lf->EventCallback && !tt_code_callable(lf->EventCallback))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_PROCESSTRACE;
    }
    if (lf->ProcessTraceMode & ETW_PROC_REAL_TIME) {
        if (!tt_mem_writable(program_lf, sizeof *lf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_PROCESSTRACE; }
        std::string lname;
        std::vector<WCHAR> owned_logger_w, owned_logfile_w;
        std::string owned_logger_a, owned_logfile_a;
        if (wide) {
            std::u16string ln_w;
            if (!lf->LoggerName || !tt_peek_guest_wstr((const WCHAR *)lf->LoggerName, ln_w) || ln_w.empty()) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return INVALID_PROCESSTRACE;
            }
            if (!tt::try_vec_grow(owned_logger_w, ln_w.size() + 1u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return INVALID_PROCESSTRACE;
            }
            owned_logger_w.assign(ln_w.begin(), ln_w.end());
            owned_logger_w.push_back(0);
            char *u = tt_w2u(owned_logger_w.data(), (int)ln_w.size());
            if (u) { lname = u; free(u); }
            if (lf->LogFileName) {
                std::u16string lf_w;
                if (!tt_peek_guest_wstr((const WCHAR *)lf->LogFileName, lf_w)) {
                    tt_set_last_error(ERROR_INVALID_PARAMETER);
                    return INVALID_PROCESSTRACE;
                }
                if (!tt::try_vec_grow(owned_logfile_w, lf_w.size() + 1u)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return INVALID_PROCESSTRACE;
                }
                owned_logfile_w.assign(lf_w.begin(), lf_w.end());
                owned_logfile_w.push_back(0);
            }
        } else {
            if (!lf->LoggerName || !tt_peek_guest_astr((const char *)lf->LoggerName, owned_logger_a) || owned_logger_a.empty()) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return INVALID_PROCESSTRACE;
            }
            lname = acp_to_u8(owned_logger_a.c_str(), -1);
            if (lf->LogFileName && !tt_peek_guest_astr((const char *)lf->LogFileName, owned_logfile_a)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return INVALID_PROCESSTRACE;
            }
        }
        tt::SysvScopedLock lock(etw_lock);
        reap_consumer_slots_locked();
        TraceSession *s = find_session_by_name_locked(lname);
        if (!s) {
            tt_set_last_error(ERROR_WMI_INSTANCE_NOT_FOUND);
            return INVALID_PROCESSTRACE;
        }
        size_t slot = consumers.size();
        for (size_t i = 0; i < consumers.size(); i++) {
            if (!consumers[i].active && consumers[i].in_process == 0) { slot = i; break; }
        }
        if (slot == consumers.size()) {
            if (consumers.size() >= UINT32_MAX - 1u) {
                tt_set_last_error(ERROR_NO_SYSTEM_RESOURCES);
                return INVALID_PROCESSTRACE;
            }
            constexpr size_t ev_dq_bytes = (sizeof(BufferedEvent) > 512u ? sizeof(BufferedEvent) : 512u) + 32u * sizeof(void *);
            if (!tt::try_deque_push_ok(consumers, ev_dq_bytes)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return INVALID_PROCESSTRACE;
            }
            consumers.emplace_back();
        }
        uint32_t gen;
        do { gen = __atomic_add_fetch(&consumer_next_gen, 1, __ATOMIC_RELAXED) & 0x7FFFFFFFu; } while (!gen);
        ULONG64 ch = ((ULONG64)(0x80000000u | gen) << 32) | (uint32_t)(slot + 1u);

        long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
        lf->LogfileHeader.BufferSize = s->buffer_size * 1024u;
        lf->LogfileHeader.NumberOfProcessors = ncpu > 0 ? (ULONG)ncpu : 1u;
        lf->LogfileHeader.LogFileMode = s->log_file_mode;
        lf->LogfileHeader.PointerSize = sizeof(void *);
        lf->LogfileHeader.PerfFreq = 10000000LL;
        lf->LogfileHeader.StartTime = (LONGLONG)s->start_time;
        lf->BufferSize = s->buffer_size * 1024u;
        if (!tt_poke_copy(program_lf, lf, sizeof *lf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_PROCESSTRACE; }

        TraceConsumer &c = consumers[slot];
        c.active = true;
        __atomic_store_n(&c.closing, 0u, __ATOMIC_RELEASE);
        c.in_process = 0;
        c.handle = ch;
        c.session_handle = s->handle;
        c.is_buffer_stream = false;
        c.logger_name = std::move(lname);
        c.owned_logger_w = std::move(owned_logger_w);
        c.owned_logfile_w = std::move(owned_logfile_w);
        c.owned_logger_a = std::move(owned_logger_a);
        c.owned_logfile_a = std::move(owned_logfile_a);
        c.process_mode = lf->ProcessTraceMode;
        c.is_wide = wide;
        c.buffer_cb = lf->BufferCallback;
        c.event_cb = lf->EventCallback;
        c.context = lf->Context;
        memcpy(&c.logfile_copy, lf, sizeof c.logfile_copy);
        if (wide) {
            c.logfile_copy.LoggerName = c.owned_logger_w.empty() ? nullptr : c.owned_logger_w.data();
            c.logfile_copy.LogFileName = c.owned_logfile_w.empty() ? nullptr : c.owned_logfile_w.data();
        } else {
            c.logfile_copy.LoggerName = c.owned_logger_a.empty() ? nullptr : (void *)c.owned_logger_a.c_str();
            c.logfile_copy.LogFileName = c.owned_logfile_a.empty() ? nullptr : (void *)c.owned_logfile_a.c_str();
        }
        c.logfile_copy.LogfileHeader.LoggerName = c.logfile_copy.LoggerName;
        c.logfile_copy.LogfileHeader.LogFileName = c.logfile_copy.LogFileName;

        tt_set_last_error(ERROR_SUCCESS);
        return ch;
    }

    /* File mode (.etl): open and parse Buffer 0 WMI_BUFFER_HEADER + TRACE_LOGFILE_HEADER */
    if (!tt_mem_writable(program_lf, sizeof *lf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_PROCESSTRACE; }
    std::string fname;
    std::vector<WCHAR> owned_logfile_w;
    std::string owned_logfile_a;
    if (wide) {
        std::u16string lf_w;
        if (!lf->LogFileName || !tt_peek_guest_wstr((const WCHAR *)lf->LogFileName, lf_w) || lf_w.empty()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_PROCESSTRACE;
        }
        if (!tt::try_vec_grow(owned_logfile_w, lf_w.size() + 1u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return INVALID_PROCESSTRACE;
        }
        owned_logfile_w.assign(lf_w.begin(), lf_w.end());
        owned_logfile_w.push_back(0);
        char *u = tt_w2u(owned_logfile_w.data(), (int)lf_w.size());
        if (u) { fname = u; free(u); }
    } else {
        if (!lf->LogFileName || !tt_peek_guest_astr((const char *)lf->LogFileName, owned_logfile_a) || owned_logfile_a.empty()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_PROCESSTRACE;
        }
        fname = acp_to_u8(owned_logfile_a.c_str(), -1);
    }
    char *u = tt_win_to_unix(fname.c_str());
    int fd = u ? tt_open_regular_ro(u) : -1;
    free(u);
    if (fd < 0) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_PROCESSTRACE;
    }
    struct stat st = {};
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)(ETL_WMI_HDR_SZ + ETL_SYS_HDR_SZ + sizeof(etw_trace_logfile_header))) {
        close(fd);
        tt_set_last_error(1392u /* ERROR_FILE_CORRUPT */);
        return INVALID_PROCESSTRACE;
    }
    etl_wmi_buf_hdr wh = {};
    etl_sys_trace_hdr sh = {};
    etw_trace_logfile_header lh = {};
    if (!tt_pread_all(fd, &wh, sizeof wh, 0) ||
        !tt_pread_all(fd, &sh, sizeof sh, ETL_WMI_HDR_SZ) ||
        !tt_pread_all(fd, &lh, sizeof lh, ETL_WMI_HDR_SZ + ETL_SYS_HDR_SZ) ||
        wh.BufferSize < 4096u || !tt::try_alloc_probe(wh.BufferSize) ||
        wh.SavedOffset < ETL_WMI_HDR_SZ || wh.SavedOffset > wh.BufferSize ||
        sh.Marker != ETL_HDR_MARKER) {
        close(fd);
        tt_set_last_error(1392u /* ERROR_FILE_CORRUPT */);
        return INVALID_PROCESSTRACE;
    }
    lf->LogfileHeader = lh;
    lf->LogfileHeader.LoggerName = lf->LoggerName;
    lf->LogfileHeader.LogFileName = lf->LogFileName;
    lf->BufferSize = wh.BufferSize;
    lf->CurrentTime = lh.StartTime;
    lf->EventsLost = lh.EventsLost;
    if (!tt_poke_copy(program_lf, lf, sizeof *lf)) {
        close(fd);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_PROCESSTRACE;
    }
    tt::SysvScopedLock lock(etw_lock);
    reap_consumer_slots_locked();
    size_t slot = consumers.size();
    for (size_t i = 0; i < consumers.size(); i++) {
        if (!consumers[i].active && consumers[i].in_process == 0) { slot = i; break; }
    }
    if (slot == consumers.size()) {
        if (consumers.size() >= UINT32_MAX - 1u) {
            close(fd);
            tt_set_last_error(ERROR_NO_SYSTEM_RESOURCES);
            return INVALID_PROCESSTRACE;
        }
        constexpr size_t ev_dq_bytes = (sizeof(BufferedEvent) > 512u ? sizeof(BufferedEvent) : 512u) + 32u * sizeof(void *);
        if (!tt::try_deque_push_ok(consumers, ev_dq_bytes)) {
            close(fd);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return INVALID_PROCESSTRACE;
        }
        consumers.emplace_back();
    }
    uint32_t gen;
    do { gen = __atomic_add_fetch(&consumer_next_gen, 1, __ATOMIC_RELAXED) & 0x7FFFFFFFu; } while (!gen);
    ULONG64 ch = ((ULONG64)(0x80000000u | gen) << 32) | (uint32_t)(slot + 1u);
    TraceConsumer &c = consumers[slot];
    c.active = true;
    __atomic_store_n(&c.closing, 0u, __ATOMIC_RELEASE);
    c.in_process = 0;
    c.handle = ch;
    c.session_handle = 0;
    c.is_buffer_stream = false;
    c.is_file = true;
    c.etl_fd = fd;
    c.etl_buf_size = wh.BufferSize;
    c.etl_file_size = (uint64_t)st.st_size;
    c.logger_name.clear();
    c.owned_logger_w.clear();
    c.owned_logfile_w = std::move(owned_logfile_w);
    c.owned_logger_a.clear();
    c.owned_logfile_a = std::move(owned_logfile_a);
    c.process_mode = lf->ProcessTraceMode;
    c.is_wide = wide;
    c.buffer_cb = lf->BufferCallback;
    c.event_cb = lf->EventCallback;
    c.context = lf->Context;
    memcpy(&c.logfile_copy, lf, sizeof c.logfile_copy);
    if (wide) c.logfile_copy.LogFileName = c.owned_logfile_w.empty() ? nullptr : c.owned_logfile_w.data();
    else c.logfile_copy.LogFileName = c.owned_logfile_a.empty() ? nullptr : (void *)c.owned_logfile_a.c_str();
    c.logfile_copy.LogfileHeader.LogFileName = c.logfile_copy.LogFileName;
    tt_set_last_error(ERROR_SUCCESS);
    return ch;
}

static std::vector<EtwAce> default_etw_dacl(void)
{
    std::vector<EtwAce> aces;
    tt_sec::sid_buf owner = tt_sec::user_sid();
    tt_sec::sid_buf admins = tt_sec::make_sid(5, { 32, 544 });
    tt_sec::sid_buf sys = tt_sec::make_sid(5, { 18 });
    auto push_allow = [&](const tt_sec::sid_buf &sb, ULONG mask) {
        DWORD sl = tt_sec::sid_len(sb.b);
        aces.push_back({ 0, 0, mask, std::vector<BYTE>(sb.b, sb.b + sl) });
    };
    push_allow(admins, 0x00120FFFu);
    push_allow(sys, 0x00120FFFu);
    push_allow(owner, 0x00120FFFu);
    return aces;
}

static size_t etw_acl_bytes(const std::vector<EtwAce> &list)
{
    size_t total = 0;
    for (const EtwAce &a : list) {
        if (a.sid.empty()) continue;
        total += 8 + a.sid.size();
    }
    return total;
}

static std::vector<BYTE> build_etw_acl(const std::vector<EtwAce> &list, bool &overflowed)
{
    std::vector<BYTE> aces;
    WORD count = 0;
    for (const EtwAce &a : list) {
        if (a.sid.empty()) continue;
        if (count == 0xFFFFu || a.sid.size() > 0xFFFFu - 8u) { overflowed = true; return {}; }
        WORD sz = (WORD)(8 + a.sid.size());
        if (aces.size() > 0xFFFFu - 8u || sz > (0xFFFFu - 8u) - aces.size()) {
            overflowed = true;
            return {};
        }
        size_t pos = aces.size();
        aces.resize(pos + sz);
        aces[pos + 0] = a.type;
        aces[pos + 1] = a.flags;
        memcpy(aces.data() + pos + 2, &sz, 2);
        memcpy(aces.data() + pos + 4, &a.rights, 4);
        if (!a.sid.empty()) memcpy(aces.data() + pos + 8, a.sid.data(), a.sid.size());
        count++;
    }
    bool prev_ovf = tt_sec::acl_overflow;
    tt_sec::acl_overflow = false;
    std::vector<BYTE> out = tt_sec::make_acl(aces, count);
    if (tt_sec::acl_overflow) overflowed = true;
    tt_sec::acl_overflow = prev_ovf;
    return out;
}

} /* anonymous namespace */

/* ------------------------------------------------------------------ internal helpers for src/tdh.cpp */

std::vector<tt_etw_provider_info> tt_etw_snapshot_providers(void)
{
    std::vector<tt_etw_provider_info> out;
    tt::SysvScopedLock lock(etw_lock);
    for (ULONG i = 0; i < providers_hwm; i++) {
        if (!providers[i].tag) continue;
        bool dup = false;
        for (auto &x : out) {
            if (x.guid == providers[i].guid) {
                if (x.name.empty() && providers[i].name && providers[i].name[0]) {
                    size_t nlen = strlen(providers[i].name);
                    if (tt::try_str_reserve(x.name, nlen)) x.name.assign(providers[i].name, nlen);
                }
                dup = true;
                break;
            }
        }
        if (!dup) {
            std::string nm;
            if (providers[i].name && providers[i].name[0]) {
                size_t nlen = strlen(providers[i].name);
                if (!tt::try_str_reserve(nm, nlen)) break;
                nm.assign(providers[i].name, nlen);
            }
            if (!tt::try_vec_grow(out, out.size() + 1u)) break;
            out.push_back({ providers[i].guid, std::move(nm), providers[i].classic });
        }
    }
    return out;
}

bool tt_etw_find_provider(const GUID &guid, tt_etw_provider_info *out)
{
    tt::SysvScopedLock lock(etw_lock);
    for (ULONG i = 0; i < providers_hwm; i++) {
        if (providers[i].tag && providers[i].guid == guid) {
            if (out) {
                std::string nm;
                if (providers[i].name && providers[i].name[0]) {
                    size_t nlen = strlen(providers[i].name);
                    if (!tt::try_str_reserve(nm, nlen)) return false;
                    nm.assign(providers[i].name, nlen);
                }
                *out = { providers[i].guid, std::move(nm), providers[i].classic };
            }
            return true;
        }
    }
    return false;
}

/* ------------------------------------------------------------------ manifest and TraceLogging providers */

static WINAPI ULONG tt_EventRegister(const GUID *provider, void *callback, void *ctx, ULONGLONG *h)
{
    if (!provider || !h) return ERROR_INVALID_PARAMETER;
    return register_provider(provider, false, callback, ctx, h);
}
static WINAPI ULONG tt_EventUnregister(ULONGLONG h) { return unregister_provider(h) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE; }

static WINAPI __attribute__((no_stack_protector)) ULONG tt_EventWrite(ULONGLONG h, const etw_event_descriptor *desc, ULONG n, etw_event_data_descriptor *data)
{
    uint32_t idx = 0, tag = 0;
    if (!reg_valid_fast(h, &idx, &tag)) return ERROR_INVALID_HANDLE;
    if (!desc || n > MAX_EVENT_DATA_DESCRIPTORS || (n && !data)) return ERROR_INVALID_PARAMETER;
    if (__builtin_expect(!__atomic_load_n(&providers[idx].enable_count, __ATOMIC_ACQUIRE), 1))
        return ERROR_SUCCESS;
    return write_event_slow_ms(h, desc, nullptr, n, data, nullptr, 0, 0);
}
static WINAPI __attribute__((no_stack_protector)) ULONG tt_EventWriteTransfer(ULONGLONG h, const etw_event_descriptor *desc, const GUID *activity, const GUID *related, ULONG n, etw_event_data_descriptor *data)
{
    (void)related;
    uint32_t idx = 0, tag = 0;
    if (!reg_valid_fast(h, &idx, &tag)) return ERROR_INVALID_HANDLE;
    if (!desc || n > MAX_EVENT_DATA_DESCRIPTORS || (n && !data)) return ERROR_INVALID_PARAMETER;
    if (__builtin_expect(!__atomic_load_n(&providers[idx].enable_count, __ATOMIC_ACQUIRE), 1))
        return ERROR_SUCCESS;
    return write_event_slow_ms(h, desc, activity, n, data, nullptr, 0, 0);
}
static WINAPI __attribute__((no_stack_protector)) ULONG tt_EventWriteEx(ULONGLONG h, const etw_event_descriptor *desc, ULONG64 filter, ULONG flags, const GUID *activity, const GUID *related, ULONG n, etw_event_data_descriptor *data)
{
    (void)filter; (void)flags; (void)related;
    uint32_t idx = 0, tag = 0;
    if (!reg_valid_fast(h, &idx, &tag)) return ERROR_INVALID_HANDLE;
    if (!desc || n > MAX_EVENT_DATA_DESCRIPTORS || (n && !data)) return ERROR_INVALID_PARAMETER;
    if (__builtin_expect(!__atomic_load_n(&providers[idx].enable_count, __ATOMIC_ACQUIRE), 1))
        return ERROR_SUCCESS;
    return write_event_slow_ms(h, desc, activity, n, data, nullptr, 0, 0);
}
static WINAPI __attribute__((no_stack_protector)) ULONG tt_EventWriteString(ULONGLONG h, UCHAR level, ULONGLONG keyword, const WCHAR *s)
{
    uint32_t idx = 0, tag = 0;
    if (!reg_valid_fast(h, &idx, &tag)) return ERROR_INVALID_HANDLE;
    if (!s) return ERROR_INVALID_PARAMETER;
    if (__builtin_expect(!__atomic_load_n(&providers[idx].enable_count, __ATOMIC_ACQUIRE), 1))
        return ERROR_SUCCESS;
    return write_event_slow_ms(h, nullptr, nullptr, 0, nullptr, s, level, keyword);
}
static WINAPI __attribute__((no_stack_protector)) BOOLEAN tt_EventEnabled(ULONGLONG h, const etw_event_descriptor *desc)
{
    if (!h || !desc) return FALSE;
    uint32_t idx = 0, tag = 0;
    if (!reg_valid_fast(h, &idx, &tag)) return FALSE;
    if (__builtin_expect(!__atomic_load_n(&providers[idx].enable_count, __ATOMIC_ACQUIRE), 1))
        return FALSE;
    uint8_t b0 = 0, b1 = 0, lvl = 0;
    int64_t kw = 0;
    if (!tt_peek_u8(desc, &b0) || !tt_peek_u8((const uint8_t *)desc + sizeof(*desc) - 1, &b1) ||
        !tt_peek_u8(&desc->Level, &lvl) || !tt_peek_i64(&desc->Keyword, &kw))
        return FALSE;
    return provider_enabled_fast(h, lvl, (ULONGLONG)kw);
}
static WINAPI __attribute__((no_stack_protector)) BOOLEAN tt_EventProviderEnabled(ULONGLONG h, UCHAR level, ULONGLONG keyword)
{
    return provider_enabled_fast(h, level, keyword);
}

/* EVENT_INFO_CLASS: EventProviderBinaryTrackInfo 0, EventProviderSetReserved1 1, EventProviderSetTraits 2,
 * EventProviderUseDescriptorType 3. Traits (TraceLogging's provider name and group) start with their UINT16
 * total size followed by NUL-terminated UTF-8 provider name. */
static WINAPI ULONG tt_EventSetInformation(ULONGLONG h, int cls, void *info, ULONG len)
{
    /* the information is checked before the handle (Windows 10.0.26100: short traits on handle 0 are ERROR_INVALID_PARAMETER) */
    uint16_t size = 0;
    if (cls == 2) {
        if (!info || len < sizeof size) return ERROR_INVALID_PARAMETER;
        if (!tt_peek_copy(&size, info, sizeof size)) return ERROR_NOACCESS;
        if (size < sizeof size || size > len) return ERROR_INVALID_PARAMETER;
    }
    if (cls == 3) {
        if (!info || len < sizeof(BOOLEAN)) return ERROR_INVALID_PARAMETER;
        BOOLEAN b = 0;
        if (!tt_peek_copy(&b, info, sizeof b)) return ERROR_NOACCESS;
    }
    uint32_t idx = 0, tag = 0;
    if (!reg_valid_fast(h, &idx, &tag)) return ERROR_INVALID_HANDLE;
    switch (cls) {
    case 0: return ERROR_SUCCESS;
    case 2: {
        size_t max_n = size - sizeof size;
        char *copy = nullptr;
        if (max_n) {
            char stack_buf[512];
            char *tmp = max_n <= sizeof stack_buf ? stack_buf : (char *)malloc(max_n);
            if (!tmp) return ERROR_NOT_ENOUGH_MEMORY;
            if (!tt_peek_copy(tmp, (const char *)info + sizeof size, max_n)) {
                if (tmp != stack_buf) free(tmp);
                return ERROR_NOACCESS;
            }
            size_t n = strnlen(tmp, max_n);
            if (n) {
                copy = (char *)malloc(n + 1);
                if (!copy) {
                    if (tmp != stack_buf) free(tmp);
                    return ERROR_NOT_ENOUGH_MEMORY;
                }
                memcpy(copy, tmp, n);
                copy[n] = '\0';
            }
            if (tmp != stack_buf) free(tmp);
        }
        tt::SysvScopedLock lock(etw_lock);
        if (providers[idx].tag != tag) {
            free(copy);
            return ERROR_INVALID_HANDLE;
        }
        provider_clear_name_locked(providers[idx]);
        providers[idx].name = copy;
        return ERROR_SUCCESS;
    }
    case 3: return ERROR_SUCCESS;
    default: return ERROR_NOT_SUPPORTED;
    }
}

/* ------------------------------------------------------------------ the thread's activity ID (TEB.ActivityId) */

static WINAPI TT_NOSP ULONG tt_EventActivityIdControl(ULONG code, GUID *id)
{
    if (!id || code < 1 || code > 5) return ERROR_INVALID_PARAMETER;
    BYTE *cur = tt_teb() + TEB_ActivityId;
    GUID old;
    memcpy(&old, cur, sizeof old);
    switch (code) {
    case 1:
        return tt_poke_copy(id, &old, sizeof old) ? ERROR_SUCCESS : ERROR_NOACCESS;
    case 2: {
        GUID in;
        if (!tt_peek_copy(&in, id, sizeof in)) return ERROR_NOACCESS;
        memcpy(cur, &in, sizeof in);
        return ERROR_SUCCESS;
    }
    case 3: {
        GUID n;
        new_unique_guid(&n);
        return tt_poke_copy(id, &n, sizeof n) ? ERROR_SUCCESS : ERROR_NOACCESS;
    }
    case 4: {
        GUID in;
        if (!tt_peek_copy(&in, id, sizeof in)) return ERROR_NOACCESS;
        if (!tt_poke_copy(id, &old, sizeof old)) return ERROR_NOACCESS;
        memcpy(cur, &in, sizeof in);
        return ERROR_SUCCESS;
    }
    case 5: {
        GUID n;
        new_unique_guid(&n);
        if (!tt_poke_copy(id, &old, sizeof old)) return ERROR_NOACCESS;
        memcpy(cur, &n, sizeof n);
        return ERROR_SUCCESS;
    }
    }
    return ERROR_INVALID_PARAMETER;
}

/* ------------------------------------------------------------------ classic (MOF/WPP) providers */

static ULONG register_trace_guids(void *cb, void *ctx, const GUID *control, ULONG n, trace_guid_reg_ *regs, ULONG64 *h)
{
    size_t rbytes = 0;
    if (!cb || !control || !h || (n && (!regs || !tt::checked_mul((size_t)n, sizeof(*regs), &rbytes) || !tt_mem_writable(regs, rbytes))))
        return ERROR_INVALID_PARAMETER;
    ULONG e = register_provider(control, true, cb, ctx, h);
    if (e) return e;
    for (ULONG i = 0; i < n; i++) regs[i].reg = (HANDLE)(uintptr_t)*h;
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_RegisterTraceGuidsW(void *cb, void *ctx, const GUID *g, ULONG n, trace_guid_reg_ *regs, const WCHAR *mof, const WCHAR *res, ULONG64 *h)
{ (void)mof; (void)res; return register_trace_guids(cb, ctx, g, n, regs, h); }
static WINAPI ULONG tt_RegisterTraceGuidsA(void *cb, void *ctx, const GUID *g, ULONG n, trace_guid_reg_ *regs, const char *mof, const char *res, ULONG64 *h)
{ (void)mof; (void)res; return register_trace_guids(cb, ctx, g, n, regs, h); }
static WINAPI ULONG tt_UnregisterTraceGuids(ULONG64 h)
{
    if (!h) return ERROR_INVALID_PARAMETER;
    return unregister_provider(h) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI __attribute__((noinline, cold)) ULONG trace_event_slow_ms(ULONG64 logger)
{
    tt::SysvScopedLock lock(etw_lock);
    TraceSession *s = find_session_by_handle_locked(logger);
    if (!s) return ERROR_INVALID_HANDLE;
    s->events_written++;
    return ERROR_SUCCESS;
}
static WINAPI __attribute__((no_stack_protector)) ULONG tt_TraceEvent(ULONG64 logger, void *hdr)
{
    if (!hdr) return ERROR_INVALID_PARAMETER;
    if (!logger) return ERROR_INVALID_HANDLE;
    if (__builtin_expect(!__atomic_load_n(&active_user_sessions, __ATOMIC_ACQUIRE) && logger != SYSTEM_SESSION_HANDLE, 1))
        return ERROR_INVALID_HANDLE;
    return trace_event_slow_ms(logger);
}
static WINAPI __attribute__((no_stack_protector)) ULONG64 tt_GetTraceLoggerHandle(void *buf)
{
    if (!buf) { tt_set_last_error(ERROR_INVALID_HANDLE); return (ULONG64)-1; }
    etw_wnode_header w;
    memcpy(&w, buf, sizeof w);
    if (w.BufferSize < sizeof w) { tt_set_last_error(ERROR_INVALID_HANDLE); return (ULONG64)-1; }
    tt::ScopedLock lock(etw_lock);
    TraceSession *s = find_session_by_handle_locked(w.HistoricalContext);
    if (!s) { tt_set_last_error(ERROR_INVALID_HANDLE); return (ULONG64)-1; }
    tt_set_last_error(ERROR_SUCCESS);
    return s->handle;
}
static WINAPI ULONG tt_GetTraceEnableFlags(ULONG64 logger)
{
    if (auto *c = tls_classic_cb.peek(); c && c->active && c->session_handle == logger) {
        tt_set_last_error(ERROR_SUCCESS);
        return c->flags;
    }
    tt::ScopedLock lock(etw_lock);
    TraceSession *s = find_session_by_handle_locked(logger);
    if (!s) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    tt_set_last_error(ERROR_SUCCESS);
    return !s->enables.empty() ? s->last_enable_flags : s->enable_flags;
}
static WINAPI UCHAR tt_GetTraceEnableLevel(ULONG64 logger)
{
    if (auto *c = tls_classic_cb.peek(); c && c->active && c->session_handle == logger) {
        tt_set_last_error(ERROR_SUCCESS);
        return c->level;
    }
    tt::ScopedLock lock(etw_lock);
    TraceSession *s = find_session_by_handle_locked(logger);
    if (!s) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    tt_set_last_error(ERROR_SUCCESS);
    return !s->enables.empty() ? s->last_enable_level : 0;
}
/* WPP's TraceMessage (varargs: cdecl) and TraceMessageVa (WMIAPI == stdcall: pops 24 bytes on x86) */
static CDECL ULONG tt_TraceMessage(ULONG64 logger, ULONG flags, const GUID *g, USHORT num)
{
    (void)flags; (void)g; (void)num;
    tt::ScopedLock lock(etw_lock);
    TraceSession *s = find_session_by_handle_locked(logger);
    if (!s) return ERROR_INVALID_HANDLE;
    s->events_written++;
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_TraceMessageVa(ULONG64 logger, ULONG flags, const GUID *g, USHORT num, void *args)
{
    (void)flags; (void)g; (void)num; (void)args;
    tt::ScopedLock lock(etw_lock);
    TraceSession *s = find_session_by_handle_locked(logger);
    if (!s) return ERROR_INVALID_HANDLE;
    s->events_written++;
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ controllers & sessions */

static WINAPI ULONG tt_StartTraceW(ULONG64 *h, const WCHAR *name, void *props)
{
    std::u16string nw;
    if (!h || !name || !tt_peek_guest_wstr(name, nw) || nw.empty()) return ERROR_INVALID_PARAMETER;
    char *u = tt_w2u(reinterpret_cast<const WCHAR *>(nw.c_str()), (int)nw.size());
    std::string ns = u ? u : "";
    free(u);
    if (ns.empty()) return ERROR_INVALID_PARAMETER;
    return start_trace_impl(h, ns, props, true);
}
static WINAPI ULONG tt_StartTraceA(ULONG64 *h, const char *name, void *props)
{
    std::string na;
    if (!h || !name || !tt_peek_guest_astr(name, na) || na.empty()) return ERROR_INVALID_PARAMETER;
    std::string ns = acp_to_u8(na.c_str(), (int)na.size());
    if (ns.empty()) return ERROR_INVALID_PARAMETER;
    return start_trace_impl(h, ns, props, false);
}
static WINAPI ULONG tt_ControlTraceW(ULONG64 h, const WCHAR *name, void *props, ULONG code)
{
    std::u16string nw;
    if (name && !tt_peek_guest_wstr(name, nw)) return ERROR_NOACCESS;
    bool has = !nw.empty();
    std::string ns;
    if (has) { char *u = tt_w2u(reinterpret_cast<const WCHAR *>(nw.c_str()), (int)nw.size()); if (u) { ns = u; free(u); } }
    return control_trace_impl(h, std::move(ns), has, props, code, true);
}
static WINAPI ULONG tt_ControlTraceA(ULONG64 h, const char *name, void *props, ULONG code)
{
    std::string na;
    if (name && !tt_peek_guest_astr(name, na)) return ERROR_NOACCESS;
    bool has = !na.empty();
    return control_trace_impl(h, has ? acp_to_u8(na.c_str(), (int)na.size()) : std::string(), has, props, code, false);
}
static WINAPI ULONG tt_QueryTraceW(ULONG64 h, const WCHAR *name, void *props) { return tt_ControlTraceW(h, name, props, 0); }
static WINAPI ULONG tt_QueryTraceA(ULONG64 h, const char *name, void *props) { return tt_ControlTraceA(h, name, props, 0); }
static WINAPI ULONG tt_StopTraceW(ULONG64 h, const WCHAR *name, void *props) { return tt_ControlTraceW(h, name, props, 1); }
static WINAPI ULONG tt_StopTraceA(ULONG64 h, const char *name, void *props) { return tt_ControlTraceA(h, name, props, 1); }
static WINAPI ULONG tt_UpdateTraceW(ULONG64 h, const WCHAR *name, void *props) { return tt_ControlTraceW(h, name, props, 2); }
static WINAPI ULONG tt_UpdateTraceA(ULONG64 h, const char *name, void *props) { return tt_ControlTraceA(h, name, props, 2); }
static WINAPI ULONG tt_FlushTraceW(ULONG64 h, const WCHAR *name, void *props) { return tt_ControlTraceW(h, name, props, 3); }
static WINAPI ULONG tt_FlushTraceA(ULONG64 h, const char *name, void *props) { return tt_ControlTraceA(h, name, props, 3); }

static ULONG query_all_traces_impl(void **props, ULONG count, ULONG *ret, bool wide)
{
    if (!ret || !tt_mem_writable(ret, sizeof(*ret)) || (count && !props))
        return ERROR_INVALID_PARAMETER;
    size_t arr_bytes = 0;
    if (count && !tt::checked_mul<size_t>(count, sizeof *props, &arr_bytes))
        return ERROR_NOACCESS;
    void *copy[MAX_SESSIONS];
    ULONG staged = count < MAX_SESSIONS ? count : (ULONG)MAX_SESSIONS;
    if (staged && !tt_peek_copy(copy, props, staged * sizeof *props)) return ERROR_NOACCESS;
    for (ULONG i = 0; i < staged; i++)
        if (!copy[i]) return ERROR_INVALID_PARAMETER;
    for (ULONG base = staged; base < count; ) {
        ULONG chunk = (count - base) < MAX_SESSIONS ? (count - base) : (ULONG)MAX_SESSIONS;
        void *tmp[MAX_SESSIONS];
        if (!tt_peek_copy(tmp, props + base, chunk * sizeof *props)) return ERROR_NOACCESS;
        for (ULONG i = 0; i < chunk; i++)
            if (!tmp[i]) return ERROR_INVALID_PARAMETER;
        base += chunk;
    }
    props = copy;
    tt::SysvScopedLock lock(etw_lock);
    ensure_system_sessions_locked();
    if (!count) {
        ULONG active = 0;
        for (ULONG i = 0; i < MAX_SESSIONS; i++)
            if (sessions[i].active) active++;
        if (!tt_poke(ret, active)) return ERROR_INVALID_PARAMETER;
        return active ? ERROR_MORE_DATA : ERROR_SUCCESS;
    }
    ULONG written = 0, total = 0;
    for (ULONG i = 0; i < MAX_SESSIONS; i++) {
        if (!sessions[i].active) continue;
        if (written < staged) {
            if (trace_props_check(props[written]) != ERROR_SUCCESS) continue;
            ULONG we = write_session_props(sessions[i], props[written], wide);
            if (we == ERROR_BAD_LENGTH) continue;
            if (we != ERROR_SUCCESS) {
                return tt_poke(ret, written) ? we : ERROR_INVALID_PARAMETER;
            }
            written++;
        }
        total++;
    }
    if (!tt_poke(ret, written)) return ERROR_INVALID_PARAMETER;
    return total > count ? ERROR_MORE_DATA : ERROR_SUCCESS;
}
static WINAPI ULONG tt_QueryAllTracesW(void **props, ULONG count, ULONG *ret) { return query_all_traces_impl(props, count, ret, true); }
static WINAPI ULONG tt_QueryAllTracesA(void **props, ULONG count, ULONG *ret) { return query_all_traces_impl(props, count, ret, false); }

static WINAPI ULONG tt_EnableTrace(ULONG enable, ULONG flags, ULONG level, const GUID *g, ULONG64 session)
{
    if (enable > 1 || !g || !session) return ERROR_INVALID_PARAMETER;
    return enable_trace_impl(session, g, enable ? ETW_CTRL_ENABLE : ETW_CTRL_DISABLE, (UCHAR)level, flags, flags, 0, nullptr);
}
static WINAPI __attribute__((no_stack_protector)) ULONG tt_EnableTraceEx(const GUID *g, const GUID *src, ULONG64 session, ULONG enable, UCHAR level,
                                     ULONG64 any, ULONG64 all, ULONG prop, etw_event_filter_descriptor *filter)
{
    if (enable > 2 || !g || !session) return ERROR_INVALID_PARAMETER;
    etw_enable_trace_params p = {};
    p.Version = 1;
    p.EnableProperty = prop;
    if (src) p.SourceId = *src;
    p.EnableFilterDesc = filter;
    return enable_trace_impl(session, g, enable, level, (ULONG)any, any, all, &p);
}
static WINAPI ULONG tt_EnableTraceEx2(ULONG64 session, const GUID *g, ULONG control, UCHAR level,
                                      ULONG64 any, ULONG64 all, ULONG timeout, etw_enable_trace_params *params)
{
    (void)timeout;
    if (control > 2 || !g || !session) return ERROR_INVALID_PARAMETER;
    return enable_trace_impl(session, g, control, level, (ULONG)any, any, all, params);
}

/* ------------------------------------------------------------------ provider enumeration & trace info */

static WINAPI ULONG tt_EnumerateTraceGuids(etw_trace_guid_properties **arr, ULONG count, ULONG *ret)
{
    if (!ret || !tt_mem_writable(ret, sizeof(*ret)) || (count && !arr)) return ERROR_INVALID_PARAMETER;
    std::vector<etw_trace_guid_properties> list;
    {
        tt::SysvScopedLock lock(etw_lock);
        for (ULONG i = 0; i < providers_hwm; i++) {
            if (!providers[i].tag) continue;
            bool dup = false;
            for (const auto &x : list) if (x.Guid == providers[i].guid) { dup = true; break; }
            if (dup) continue;
            etw_trace_guid_properties gp = {};
            gp.Guid = providers[i].guid;
            gp.GuidType = 0;
            for (ULONG s = 0; s < MAX_SESSIONS; s++) {
                if (!sessions[s].active) continue;
                for (const auto &e : sessions[s].enables) {
                    if (e.provider_guid == providers[i].guid) {
                        gp.IsEnable = TRUE;
                        gp.LoggerId = sessions[s].logger_id;
                        gp.EnableLevel = e.level;
                        gp.EnableFlags = e.flags;
                        break;
                    }
                }
                if (gp.IsEnable) break;
            }
            if (!tt::try_vec_grow(list, list.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
            list.push_back(gp);
        }
    }
    ULONG n = (ULONG)list.size() < count ? (ULONG)list.size() : count;
    std::vector<etw_trace_guid_properties *> snap;
    if (n) {
        if (!tt::try_vec_grow(snap, n)) return ERROR_NOT_ENOUGH_MEMORY;
        snap.resize(n);
        if (!tt_peek_copy(snap.data(), arr, (size_t)n * sizeof(*arr))) return ERROR_INVALID_PARAMETER;
    }
    for (ULONG i = 0; i < n; i++) {
        if (!snap[i] || !tt_mem_writable(snap[i], sizeof(etw_trace_guid_properties))) return ERROR_INVALID_PARAMETER;
    }
    if (!tt_poke(ret, (ULONG)list.size())) return ERROR_INVALID_PARAMETER;
    for (ULONG i = 0; i < n; i++) {
        if (!tt_poke_copy(snap[i], &list[i], sizeof(etw_trace_guid_properties))) return ERROR_INVALID_PARAMETER;
    }
    return list.size() > count ? ERROR_MORE_DATA : ERROR_SUCCESS;
}

static WINAPI ULONG tt_EnumerateTraceGuidsEx(ULONG cls, void *in, ULONG in_size, void *out, ULONG out_size, ULONG *ret)
{
    if (!ret || !tt_mem_writable(ret, sizeof(*ret))) return ERROR_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (in && in_size && !tt_probe_read_range(in, in_size, &pst)) return ERROR_INVALID_PARAMETER;
    if (out && out_size && !tt_probe_write_range(out, out_size, &pst)) return ERROR_INVALID_PARAMETER;
    *ret = 0;
    GUID target = {};
    if (cls == 1 /* TraceGuidQueryInfo */) {
        if (!in || in_size < sizeof target) return ERROR_INVALID_PARAMETER;
        tt_read_once(target, in);
    }
    tt::SysvScopedLock lock(etw_lock);
    if (cls == 0 /* TraceGuidQueryList */ || cls == 2 /* TraceGuidQueryProcess */) {
        std::vector<GUID> guids;
        for (ULONG i = 0; i < providers_hwm; i++) {
            if (!providers[i].tag) continue;
            bool dup = false;
            for (const auto &g : guids) if (g == providers[i].guid) { dup = true; break; }
            if (!dup) {
                if (!tt::try_vec_grow(guids, guids.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
                guids.push_back(providers[i].guid);
            }
        }
        ULONG need = (ULONG)(guids.size() * sizeof(GUID));
        if (!tt_poke(ret, need)) return ERROR_INVALID_PARAMETER;
        if (need > out_size || (need && !out)) return ERROR_INSUFFICIENT_BUFFER;
        return tt_poke_copy(out, guids.data(), need) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
    }
    if (cls == 1 /* TraceGuidQueryInfo */) {
        bool reg = false, classic = false;
        for (ULONG i = 0; i < providers_hwm; i++) {
            if (providers[i].tag && providers[i].guid == target) {
                reg = true;
                if (providers[i].classic) classic = true;
            }
        }
        std::vector<etw_trace_enable_info> enables;
        for (ULONG s = 0; s < MAX_SESSIONS; s++) {
            if (!sessions[s].active) continue;
            for (const auto &e : sessions[s].enables) {
                if (e.provider_guid == target) {
                    etw_trace_enable_info ti = {};
                    ti.IsEnabled = 1;
                    ti.Level = e.level;
                    ti.LoggerId = sessions[s].logger_id;
                    ti.EnableProperty = e.enable_property;
                    ti.MatchAnyKeyword = e.match_any;
                    ti.MatchAllKeyword = e.match_all;
                    if (!tt::try_vec_grow(enables, enables.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
                    enables.push_back(ti);
                }
            }
        }
        bool has_inst = reg || !enables.empty();
        ULONG need = sizeof(etw_trace_guid_info);
        if (has_inst) need += sizeof(etw_trace_provider_instance_info) + (ULONG)(enables.size() * sizeof(etw_trace_enable_info));
        if (!tt_poke(ret, need)) return ERROR_INVALID_PARAMETER;
        if (!out || out_size < need) return ERROR_INSUFFICIENT_BUFFER;
        std::vector<BYTE> all;
        if (!tt::try_vec_grow(all, need)) return ERROR_NOT_ENOUGH_MEMORY;
        all.resize(need);
        BYTE *p = all.data();
        etw_trace_guid_info gi = { has_inst ? 1u : 0u, 0 };
        memcpy(p, &gi, sizeof gi);
        p += sizeof gi;
        if (has_inst) {
            etw_trace_provider_instance_info pi = {};
            pi.NextOffset = 0;
            pi.EnableCount = (ULONG)enables.size();
            pi.Pid = current_pid();
            pi.Flags = classic ? ETW_PROVIDER_FLAG_LEGACY : 0;
            memcpy(p, &pi, sizeof pi);
            p += sizeof pi;
            if (!enables.empty()) memcpy(p, enables.data(), enables.size() * sizeof(etw_trace_enable_info));
        }
        return tt_poke_copy(out, all.data(), need) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
    }
    return ERROR_NOT_SUPPORTED;
}

static WINAPI ULONG tt_TraceSetInformation(ULONG64 h, int cls, void *info, ULONG len)
{
    if (!info && len) return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> snap;
    if (info && len) {
        if (!tt_mem_readable(info, len)) return ERROR_NOACCESS;
        if (!tt::try_vec_grow(snap, len)) return ERROR_NOT_ENOUGH_MEMORY;
        snap.resize(len);
        if (!tt_peek_copy(snap.data(), info, len)) return ERROR_NOACCESS;
    }
    tt::SysvScopedLock lock(etw_lock);
    if (!h) {
        switch (cls) {
        case 5: { /* TraceSampledProfileIntervalInfo */
            if (snap.size() != 8) return ERROR_BAD_LENGTH;
            ULONG iv = 0;
            memcpy(&iv, snap.data() + 4, 4);
            if (iv < 1221) iv = 1221;
            g_profile_interval = iv;
            return ERROR_SUCCESS;
        }
        case 6: { /* TraceProfileSourceConfigInfo */
            if (snap.size() % sizeof(ULONG) != 0) return ERROR_BAD_LENGTH;
            size_t cnt = snap.size() / sizeof(ULONG);
            if (!tt::try_vec_grow(g_profile_sources, cnt)) return ERROR_NOT_ENOUGH_MEMORY;
            g_profile_sources.resize(cnt);
            if (!snap.empty()) memcpy(g_profile_sources.data(), snap.data(), snap.size());
            return ERROR_SUCCESS;
        }
        default:
            return ERROR_NOT_SUPPORTED;
        }
    }
    TraceSession *s = find_session_by_handle_locked(h);
    if (!s) return ERROR_INVALID_HANDLE;
    switch (cls) {
    case 3:  /* TraceStackTracingInfo: array of CLASSIC_EVENT_ID (24B each) */
        if (snap.size() % 24u != 0) return ERROR_BAD_LENGTH;
        s->stack_tracing = std::move(snap);
        return ERROR_SUCCESS;
    case 4:  /* TraceSystemTraceEnableFlagsInfo: PERFINFO_GROUPMASK (ULONG[8] or ULONG) */
        if (snap.size() < sizeof(ULONG) || (snap.size() % sizeof(ULONG)) != 0) return ERROR_BAD_LENGTH;
        memset(s->group_mask, 0, sizeof s->group_mask);
        memcpy(s->group_mask, snap.data(), std::min<size_t>(snap.size(), sizeof s->group_mask));
        s->enable_flags = s->group_mask[0];
        return ERROR_SUCCESS;
    case 8:  /* TracePmcEventListInfo: array of CLASSIC_EVENT_ID (24B each) */
        if (snap.size() % 24u != 0) return ERROR_BAD_LENGTH;
        s->pmc_events = std::move(snap);
        return ERROR_SUCCESS;
    case 9: { /* TracePmcCounterListInfo: array of ULONG */
        if (snap.size() % sizeof(ULONG) != 0) return ERROR_BAD_LENGTH;
        size_t cnt = snap.size() / sizeof(ULONG);
        if (!tt::try_vec_grow(s->pmc_counters, cnt)) return ERROR_NOT_ENOUGH_MEMORY;
        s->pmc_counters.resize(cnt);
        if (!snap.empty()) memcpy(s->pmc_counters.data(), snap.data(), snap.size());
        return ERROR_SUCCESS;
    }
    case 12: { /* TraceSetDisallowList: array of GUID (16B each) */
        if (snap.size() % sizeof(GUID) != 0) return ERROR_BAD_LENGTH;
        size_t cnt = snap.size() / sizeof(GUID);
        if (!tt::try_vec_grow(s->disallow_list, cnt)) return ERROR_NOT_ENOUGH_MEMORY;
        s->disallow_list.resize(cnt);
        if (!snap.empty()) memcpy(s->disallow_list.data(), snap.data(), snap.size());
        return ERROR_SUCCESS;
    }
    case 15: /* TraceCompressionInfo */
        if (snap.size() < sizeof(ULONG)) return ERROR_BAD_LENGTH;
        memcpy(&s->compression_mode, snap.data(), sizeof(ULONG));
        return ERROR_SUCCESS;
    case 16: /* TracePeriodicCaptureStateListInfo */
    case 17: /* TracePeriodicCaptureStateInfo */
        if (snap.size() < 12u) return ERROR_BAD_LENGTH;
        s->periodic_capture = std::move(snap);
        return ERROR_SUCCESS;
    case 18: /* TraceProviderBinaryTracking */
        if (snap.empty()) return ERROR_BAD_LENGTH;
        s->binary_tracking = snap[0] ? 1u : 0u;
        return ERROR_SUCCESS;
    case 26: /* TraceStackCachingInfo */
        if (snap.size() < sizeof s->stack_caching) return ERROR_BAD_LENGTH;
        memcpy(s->stack_caching, snap.data(), sizeof s->stack_caching);
        return ERROR_SUCCESS;
    case 28: /* TraceSessionOptions */
        if (snap.size() != sizeof(ULONG)) return ERROR_BAD_LENGTH;
        memcpy(&s->session_options, snap.data(), sizeof(ULONG));
        return ERROR_SUCCESS;
    default:
        return ERROR_NOT_SUPPORTED;
    }
}

static WINAPI ULONG tt_TraceQueryInformation(ULONG64 h, int cls, void *info, ULONG len, ULONG *ret)
{
    if (!info && len) return ERROR_INVALID_PARAMETER;
    if (ret && !tt_mem_writable(ret, sizeof(*ret))) return ERROR_NOACCESS;
    if (info && len && !tt_mem_writable(info, len)) return ERROR_NOACCESS;

    switch (cls) {
    case 4: { /* TraceSystemTraceEnableFlagsInfo: PERFINFO_GROUPMASK (ULONG[8] = 32 bytes) */
        const ULONG need = 8u * sizeof(ULONG);
        if (ret) *ret = need;
        if (!info || len < need) return ERROR_BAD_LENGTH;
        tt::SysvScopedLock lock(etw_lock);
        TraceSession *s = h ? find_session_by_handle_locked(h) : nullptr;
        if (!s) return ERROR_WMI_INSTANCE_NOT_FOUND;
        ULONG mask[8];
        memcpy(mask, s->group_mask, sizeof mask);
        mask[0] = s->enable_flags;
        return tt_poke_copy(info, mask, need) ? ERROR_SUCCESS : ERROR_NOACCESS;
    }
    case 5: { /* TraceSampledProfileIntervalInfo: exact TRACE_PROFILE_INTERVAL (8 bytes), SessionHandle == 0 */
        if (h) return ERROR_INVALID_PARAMETER;
        ULONG iv = 10000;
        { tt::SysvScopedLock lock(etw_lock); iv = g_profile_interval; }
        struct { ULONG source; ULONG interval; } pi = { 0, iv };
        if (ret) *ret = sizeof pi;
        if (!info || len != sizeof pi) return ERROR_BAD_LENGTH;
        memcpy(info, &pi, sizeof pi);
        return ERROR_SUCCESS;
    }
    case 6: { /* TraceProfileSourceConfigInfo: SessionHandle == 0 */
        if (h) return ERROR_INVALID_PARAMETER;
        std::vector<ULONG> srcs;
        {
            tt::SysvScopedLock lock(etw_lock);
            if (!g_profile_sources.empty()) {
                size_t nb = g_profile_sources.size() * sizeof(ULONG);
                if (!tt::try_alloc_probe(nb)) return ERROR_NOT_ENOUGH_MEMORY;
                srcs = g_profile_sources;
            }
        }
        if (srcs.empty()) {
            if (ret) *ret = 0;
            return ERROR_INSUFFICIENT_BUFFER;
        }
        ULONG need = (ULONG)(srcs.size() * sizeof(ULONG));
        if (ret) *ret = need;
        if (!info || len < need) return ERROR_INSUFFICIENT_BUFFER;
        return tt_poke_copy(info, srcs.data(), need) ? ERROR_SUCCESS : ERROR_NOACCESS;
    }
    case 7: { /* TraceProfileSourceListInfo: SessionHandle == 0, PROFILE_SOURCE_INFO */
        if (h) return ERROR_INVALID_PARAMETER;
        struct { ULONG next_off; ULONG source; ULONG min_iv; ULONG max_iv; ULONG reserved; WCHAR desc[6]; } psi = {
            0, 0, 1221, 10000000, 0, { 'T', 'i', 'm', 'e', 'r', 0 }
        };
        const ULONG need = sizeof psi;
        if (!info || !len) { if (ret) *ret = need; return ERROR_BAD_LENGTH; }
        if (len < need) { if (ret) *ret = 0; return ERROR_BAD_LENGTH; }
        memcpy(info, &psi, need);
        if (ret) *ret = need;
        return ERROR_SUCCESS;
    }
    case 11: { /* TraceVersionInfo: exact TRACE_VERSION_INFO (8 bytes), SessionHandle == 0 */
        if (h) return ERROR_INVALID_PARAMETER;
        struct { ULONG ver; ULONG res; } v = { 2, 0 };
        if (ret) *ret = sizeof v;
        if (!info || len != sizeof v) return ERROR_BAD_LENGTH;
        memcpy(info, &v, sizeof v);
        return ERROR_SUCCESS;
    }
    case 14: { /* TraceDisallowListQuery */
        if (ret) *ret = info ? len : 0u;
        return ERROR_INVALID_PARAMETER;
    }
    case 15: /* TraceInfoReserved15 / TraceCompressionInfo */
        return ERROR_BAD_LENGTH;
    case 17: { /* TracePeriodicCaptureStateInfo */
        if (!info || !len) return ERROR_INVALID_PARAMETER;
        const ULONG need = 12u;
        if (len < need) return 1462 /* ERROR_INCORRECT_SIZE */;
        memset(info, 0, need);
        if (ret) *ret = need;
        return ERROR_SUCCESS;
    }
    case 22: { /* TraceMaxPmcCounterQuery: exact ULONG (4 bytes) */
        if (!info || len != sizeof(ULONG)) return ERROR_INVALID_PARAMETER;
        ULONG val = 4;
        memcpy(info, &val, sizeof val);
        if (ret) *ret = sizeof val;
        return ERROR_SUCCESS;
    }
    case 23: { /* TraceStreamCount: exact ULONG (4 bytes) */
        if (!info || len != sizeof(ULONG)) return ERROR_INVALID_PARAMETER;
        if (ret) *ret = 0;
        tt::SysvScopedLock lock(etw_lock);
        TraceSession *s = h ? find_session_by_handle_locked(h) : nullptr;
        if (!s) return ERROR_INVALID_PARAMETER;
        return tt_poke((ULONG *)info, (ULONG)1) && (!ret || tt_poke(ret, (ULONG)sizeof(ULONG))) ? ERROR_SUCCESS : ERROR_NOACCESS;
    }
    case 25: { /* TracePmcCounterOwners: SessionHandle == 0 */
        if (h || !info || len < 16u) return ERROR_INVALID_PARAMETER;
        if (ret) *ret = 0;
        return 1314 /* ERROR_PRIVILEGE_NOT_HELD */;
    }
    case 27: { /* TracePmcSessionInformation: SessionHandle == 0 */
        if (h) return ERROR_INVALID_PARAMETER;
        if (ret) *ret = 0;
        return ERROR_SUCCESS;
    }
    default:
        return ERROR_NOT_SUPPORTED;
    }
}

/* ------------------------------------------------------------------ consumers */

static WINAPI ULONG64 tt_OpenTraceW(etw_trace_logfile *lf) { return open_trace_impl(lf, true); }
static WINAPI ULONG64 tt_OpenTraceA(etw_trace_logfile *lf) { return open_trace_impl(lf, false); }

struct ProcessTraceUndo {
    std::vector<TraceConsumer *> cs;
    int active_etl_fd = -1;
    TraceSession *wait_sess = nullptr;
    bool wait_multi = false;
    ProcessTraceUndo *next_retired = nullptr;
};
static ProcessTraceUndo *retired_ptus = nullptr;
static void drain_retired_ptus(void);
TT_RETIRE_DRAIN_HOOK(g_etw_ptu_drain_hook, drain_retired_ptus)
static void drain_retired_ptus(void)
{
    if (__builtin_expect(!__atomic_load_n(&retired_ptus, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_etw_ptu_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<ProcessTraceUndo *>(p);
        if (!rem) return;
        ProcessTraceUndo *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        ProcessTraceUndo *h = __atomic_load_n(&retired_ptus, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_ptus, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_etw_ptu_drain_hook);
    }, /*at_end=*/true);
    ProcessTraceUndo *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_ptus, (ProcessTraceUndo *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        ProcessTraceUndo *cur = list;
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

static WINAPI ULONG tt_ProcessTrace(ULONG64 *handles, ULONG count, const etw_filetime *start, const etw_filetime *end)
{
    if (!count || count > MAX_PROCESS_TRACE_HANDLES) return ERROR_BAD_LENGTH;   /* documented; checked before the array */
    if (!handles) return ERROR_INVALID_PARAMETER;
    ULONG64 hcopy[MAX_PROCESS_TRACE_HANDLES];
    if (!tt_peek_copy(hcopy, handles, (size_t)count * sizeof(ULONG64))) return ERROR_NOACCESS;
    LONGLONG ts_start = 0, ts_end = 0;
    if (start) {
        etw_filetime ft;
        if (!tt_peek_copy(&ft, start, sizeof ft)) return ERROR_NOACCESS;
        ts_start = (LONGLONG)(((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime);
    }
    if (end) {
        etw_filetime ft;
        if (!tt_peek_copy(&ft, end, sizeof ft)) return ERROR_NOACCESS;
        ts_end = (LONGLONG)(((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime);
    }

    struct ConsumerBatch {
        TraceConsumer *consumer;
        ULONG64 session_handle;
        ULONG process_mode;
        bool is_wide;
        void *buffer_cb;
        void *event_cb;
        void *context;
        std::vector<WCHAR> owned_logger_w;
        std::vector<WCHAR> owned_logfile_w;
        std::string owned_logger_a;
        std::string owned_logfile_a;
        etw_trace_logfile lf;
        std::vector<BufferedEvent> events;
    };
    drain_retired_ptus();
    auto *ptu = new (std::nothrow) ProcessTraceUndo();
    if (!ptu) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt::try_vec_grow(ptu->cs, count)) { delete ptu; return ERROR_NOT_ENOUGH_MEMORY; }
    tt::UnwindUndo proc_undo(nullptr, [](void *p) {
        auto *u = (ProcessTraceUndo *)p;
        if (!u) return;
        if (u->active_etl_fd >= 0) {
            close(u->active_etl_fd);
            u->active_etl_fd = -1;
        }
        {
            tt::PlainLock lock(etw_lock);
            if (u->wait_sess) { u->wait_sess->rt_waiters--; u->wait_sess = nullptr; }
            if (u->wait_multi) { etw_multi_waiters--; u->wait_multi = false; }
            for (TraceConsumer *c : u->cs) {
                c->in_process--;
                if (c->closing && c->in_process == 0) {
                    c->active = false;
                    __atomic_store_n(&c->closing, 0u, __ATOMIC_RELEASE);
                    c->handle = 0;
                    c->session_handle = 0;
                    if (c->etl_fd >= 0) { close(c->etl_fd); c->etl_fd = -1; }
                    c->needs_clear = true;
                }
            }
        }
        ProcessTraceUndo *h = __atomic_load_n(&retired_ptus, __ATOMIC_RELAXED);
        do { u->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_ptus, &h, u, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_etw_ptu_drain_hook);
    }, true);
    tt::BoxVec<ConsumerBatch> batches_box;
    if (!batches_box.v || !tt::try_vec_grow(*batches_box.v, count) || !tt::try_vec_grow(ptu->cs, count)) { delete ptu; return ERROR_NOT_ENOUGH_MEMORY; }
    std::vector<ConsumerBatch> &batches = *batches_box.v;
    {
        tt::SysvScopedLock lock(etw_lock);
        /* Pre-validate ALL handles before draining any session. */
        for (ULONG i = 0; i < count; i++) {
            if (!find_consumer_by_handle_locked(hcopy[i])) { delete ptu; return ERROR_INVALID_HANDLE; }
        }
        for (ULONG i = 0; i < count; i++) {
            TraceConsumer *c = find_consumer_by_handle_locked(hcopy[i]);
            ConsumerBatch b = {};
            if (!tt::try_vec_grow(b.owned_logger_w, c->owned_logger_w.size()) ||
                !tt::try_vec_grow(b.owned_logfile_w, c->owned_logfile_w.size()) ||
                !tt::try_str_reserve(b.owned_logger_a, c->owned_logger_a.size()) ||
                !tt::try_str_reserve(b.owned_logfile_a, c->owned_logfile_a.size())) {
                for (TraceConsumer *rc_c : ptu->cs) rc_c->in_process--;
                ptu->cs.clear();
                batches.clear();
                delete ptu;
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            c->in_process++;
            ptu->cs.push_back(c);
            b.consumer = c;
            b.session_handle = c->session_handle;
            b.process_mode = c->process_mode;
            b.is_wide = c->is_wide;
            b.buffer_cb = c->buffer_cb;
            b.event_cb = c->event_cb;
            b.context = c->context;
            b.owned_logger_w.assign(c->owned_logger_w.begin(), c->owned_logger_w.end());
            b.owned_logfile_w.assign(c->owned_logfile_w.begin(), c->owned_logfile_w.end());
            b.owned_logger_a.assign(c->owned_logger_a);
            b.owned_logfile_a.assign(c->owned_logfile_a);
            b.lf = c->logfile_copy;
            batches.push_back(std::move(b));
        }
        proc_undo.held(ptu);
    }
    /* Fix up owned string pointers after batches vector stops moving. */
    for (auto &b : batches) {
        if (b.is_wide) {
            b.lf.LoggerName = b.owned_logger_w.empty() ? nullptr : b.owned_logger_w.data();
            b.lf.LogFileName = b.owned_logfile_w.empty() ? nullptr : b.owned_logfile_w.data();
        } else {
            b.lf.LoggerName = b.owned_logger_a.empty() ? nullptr : (void *)b.owned_logger_a.c_str();
            b.lf.LogFileName = b.owned_logfile_a.empty() ? nullptr : (void *)b.owned_logfile_a.c_str();
        }
        b.lf.LogfileHeader.LoggerName = b.lf.LoggerName;
        b.lf.LogfileHeader.LogFileName = b.lf.LogFileName;
    }

    ULONG rc = ERROR_SUCCESS;
    /* File-mode (.etl) streaming playback: read one WMI buffer at a time (no whole-file RAM load) */
    for (auto &b : batches) {
        if (!b.consumer->is_file) continue;
        int fd = -1;
        ULONG bsz = 0;
        uint64_t fsz = 0;
        {
            tt::SysvScopedLock lock(etw_lock);
            fd = b.consumer->etl_fd >= 0 ? fcntl(b.consumer->etl_fd, F_DUPFD_CLOEXEC, 0) : -1;
            bsz = b.consumer->etl_buf_size;
            fsz = b.consumer->etl_file_size;
        }
        if (fd < 0 || bsz < 4096u) { if (fd >= 0) close(fd); continue; }
        ptu->active_etl_fd = fd;
        tt::BoxVec<BYTE> buf_box;
        if (!buf_box.v || !tt::try_vec_grow(*buf_box.v, bsz)) {
            ptu->active_etl_fd = -1;
            close(fd);
            rc = ERROR_NOT_ENOUGH_MEMORY;
            break;
        }
        buf_box.v->resize(bsz);
        std::vector<BYTE> &buf = *buf_box.v;
        for (uint64_t off = 0; off < fsz && rc == ERROR_SUCCESS; ) {
            if (__atomic_load_n(&b.consumer->closing, __ATOMIC_ACQUIRE)) { rc = ERROR_CANCELLED; break; }
            size_t chunk = (fsz - off) < bsz ? (size_t)(fsz - off) : (size_t)bsz;
            if (chunk < ETL_WMI_HDR_SZ) break;
            if (!tt_pread_all(fd, buf.data(), chunk, (off_t)off)) break;
            etl_wmi_buf_hdr wh = {};
            memcpy(&wh, buf.data(), sizeof wh);
            size_t used = wh.SavedOffset;
            if (used < ETL_WMI_HDR_SZ || used > chunk) used = chunk;
            size_t pos = ETL_WMI_HDR_SZ;
            while (pos + 8u <= used) {
                if (__atomic_load_n(&b.consumer->closing, __ATOMIC_ACQUIRE)) { rc = ERROR_CANCELLED; break; }
                ULONG marker = 0;
                USHORT rsz = 0, pay_len = 0;
                memcpy(&marker, buf.data() + pos, 4);
                memcpy(&rsz, buf.data() + pos + 4, 2);
                memcpy(&pay_len, buf.data() + pos + 6, 2);
                if (rsz < 8u || pos + rsz > used) break;
                if (marker == ETL_EV_MARKER64 || marker == ETL_EV_MARKER32) {
                    if (rsz >= 8u + sizeof(etw_event_header) && (size_t)pay_len <= (size_t)rsz - 8u - sizeof(etw_event_header)) {
                        etw_event_header eh = {};
                        memcpy(&eh, buf.data() + pos + 8u, sizeof eh);
                        const BYTE *pdata = pay_len ? (buf.data() + pos + 8u + sizeof(eh)) : nullptr;
                        if ((!start || eh.TimeStamp >= ts_start) && (!end || eh.TimeStamp <= ts_end)) {
                            b.lf.CurrentTime = eh.TimeStamp;
                            if (b.process_mode & ETW_PROC_EVENT_RECORD) {
                                if (b.event_cb && tt_code_callable(b.event_cb)) {
                                    etw_event_record rec = {};
                                    rec.EventHeader = eh;
                                    rec.BufferContext.Alignment = 8;
                                    rec.BufferContext.LoggerId = wh.LoggerId;
                                    rec.UserDataLength = pay_len;
                                    rec.UserData = (void *)pdata;
                                    rec.UserContext = b.context;
                                    tt::AppCall app;
                                    ((etw_record_cb_t)b.event_cb)(&rec);
                                }
                            } else {
                                void *cb = lookup_trace_cb(eh.ProviderId);
                                if (!cb) cb = b.event_cb;
                                if (cb && tt_code_callable(cb)) {
                                    etw_event_trace et = {};
                                    et.Header.Size = sizeof et.Header;
                                    et.Header.ThreadId = eh.ThreadId;
                                    et.Header.ProcessId = eh.ProcessId;
                                    et.Header.TimeStamp = eh.TimeStamp;
                                    et.Header.Guid = eh.ProviderId;
                                    et.MofData = (void *)pdata;
                                    et.MofLength = pay_len;
                                    tt::AppCall app;
                                    ((etw_event_cb_t)cb)(&et);
                                }
                            }
                        }
                    }
                }
                pos += (size_t)((rsz + 7u) & ~7u);
            }
            if (rc != ERROR_SUCCESS) break;
            b.lf.BuffersRead++;
            b.lf.Filled = (ULONG)used;
            if (b.buffer_cb && tt_code_callable(b.buffer_cb)) {
                ULONG cont;
                { tt::AppCall app; cont = ((etw_buffer_cb_t)b.buffer_cb)(&b.lf); }
                if (!cont) { rc = ERROR_CANCELLED; break; }
            }
            if (off > UINT64_MAX - bsz) break;
            off += bsz;
        }
        ptu->active_etl_fd = -1;
        close(fd);
    }

    bool any_non_file = false;
    for (auto &b : batches) if (!b.consumer->is_file) { any_non_file = true; break; }
    bool first_pass = true;
    for (; rc == ERROR_SUCCESS && any_non_file;) {
        bool any_events = false;
        bool any_rt_active = false;
        bool cancelled = false;
        bool oom = false;
        {
            tt::SysvScopedLock lock(etw_lock);
            for (;;) {
                any_events = false;
                any_rt_active = false;
                TraceSession *only_sess = nullptr;
                ULONG rt_cnt = 0;
                for (auto &b : batches) {
                    if (__atomic_load_n(&b.consumer->closing, __ATOMIC_ACQUIRE)) {
                        cancelled = true;
                        break;
                    }
                    if (!b.consumer->final_events.empty()) {
                        size_t need = 0;
                        if (!tt::checked_add(b.events.size(), b.consumer->final_events.size(), &need) ||
                            !tt::try_vec_grow(b.events, need)) {
                            oom = true;
                            break;
                        }
                        b.events.insert(b.events.end(),
                                        std::make_move_iterator(b.consumer->final_events.begin()),
                                        std::make_move_iterator(b.consumer->final_events.end()));
                        b.consumer->final_events.clear();
                        any_events = true;
                    }
                    TraceSession *s = find_session_by_handle_locked(b.session_handle);
                    if (s) {
                        b.lf.EventsLost = s->events_lost;
                        b.lf.LogfileHeader.EventsLost = s->events_lost;
                        if (!s->events.empty()) {
                            size_t need = 0;
                            if (!tt::checked_add(b.events.size(), s->events.size(), &need) ||
                                !tt::try_vec_grow(b.events, need)) {
                                oom = true;
                                break;
                            }
                            b.events.insert(b.events.end(),
                                            std::make_move_iterator(s->events.begin()),
                                            std::make_move_iterator(s->events.end()));
                            s->events.clear();
                            s->buffers_written++;
                            any_events = true;
                        }
                        if (b.process_mode & ETW_PROC_REAL_TIME) {
                            any_rt_active = true;
                            only_sess = s;
                            rt_cnt++;
                        }
                    }
                }
                if (cancelled || oom || any_events || !any_rt_active)
                    break;
                if (batches.size() == 1 && rt_cnt == 1 && only_sess) {
                    only_sess->rt_waiters++;
                    ptu->wait_sess = only_sess;
                    tt_cond_wait_look(&only_sess->rt_cv, &etw_lock);
                    ptu->wait_sess = nullptr;
                    only_sess->rt_waiters--;
                } else {
                    etw_multi_waiters++;
                    ptu->wait_multi = true;
                    tt_cond_wait_look(&etw_trace_cv, &etw_lock);
                    ptu->wait_multi = false;
                    etw_multi_waiters--;
                }
            }
        }
        if (cancelled) { rc = ERROR_CANCELLED; break; }
        if (oom) { rc = ERROR_NOT_ENOUGH_MEMORY; break; }
        if (!any_events) {
            if (first_pass) {
                for (auto &b : batches) {
                    if (b.process_mode & ETW_PROC_REAL_TIME) continue;
                    if (__atomic_load_n(&b.consumer->closing, __ATOMIC_ACQUIRE)) { rc = ERROR_CANCELLED; break; }
                    b.lf.BuffersRead++;
                    if (b.buffer_cb && tt_code_callable(b.buffer_cb)) {
                        ULONG cont;
                        { tt::AppCall app; cont = ((etw_buffer_cb_t)b.buffer_cb)(&b.lf); }
                        if (!cont) { rc = ERROR_CANCELLED; break; }
                    }
                }
            }
            break;
        }
        first_pass = false;
        for (auto &b : batches) {
            if (b.events.empty()) continue;
            if (__atomic_load_n(&b.consumer->closing, __ATOMIC_ACQUIRE)) { rc = ERROR_CANCELLED; break; }
            for (auto &ev : b.events) {
                if (__atomic_load_n(&b.consumer->closing, __ATOMIC_ACQUIRE)) { rc = ERROR_CANCELLED; break; }
                if (start && ev.hdr.TimeStamp < ts_start) continue;
                if (end && ev.hdr.TimeStamp > ts_end) continue;
                b.lf.CurrentTime = ev.hdr.TimeStamp;
                if (b.process_mode & ETW_PROC_EVENT_RECORD) {
                    if (b.event_cb && tt_code_callable(b.event_cb)) {
                        etw_event_record rec = {};
                        rec.EventHeader = ev.hdr;
                        rec.BufferContext.Alignment = 8;
                        rec.BufferContext.LoggerId = ev.logger_id;
                        rec.UserDataLength = (USHORT)(ev.data.size() > 65535 ? 65535 : ev.data.size());
                        rec.UserData = ev.data.empty() ? nullptr : ev.data.data();
                        rec.UserContext = b.context;
                        tt::AppCall app;
                        ((etw_record_cb_t)b.event_cb)(&rec);
                    }
                } else {
                    void *cb = lookup_trace_cb(ev.hdr.ProviderId);
                    if (!cb) cb = b.event_cb;
                    if (cb && tt_code_callable(cb)) {
                        etw_event_trace et = {};
                        et.Header.Size = sizeof et.Header;
                        et.Header.ThreadId = ev.hdr.ThreadId;
                        et.Header.ProcessId = ev.hdr.ProcessId;
                        et.Header.TimeStamp = ev.hdr.TimeStamp;
                        et.Header.Guid = ev.hdr.ProviderId;
                        et.MofData = ev.data.empty() ? nullptr : ev.data.data();
                        et.MofLength = (ULONG)ev.data.size();
                        tt::AppCall app;
                        ((etw_event_cb_t)cb)(&et);
                    }
                }
            }
            b.events.clear();
            if (rc != ERROR_SUCCESS) break;
            if (__atomic_load_n(&b.consumer->closing, __ATOMIC_ACQUIRE)) { rc = ERROR_CANCELLED; break; }
            b.lf.BuffersRead++;
            if (b.buffer_cb && tt_code_callable(b.buffer_cb)) {
                ULONG cont;
                { tt::AppCall app; cont = ((etw_buffer_cb_t)b.buffer_cb)(&b.lf); }
                if (!cont) { rc = ERROR_CANCELLED; break; }
            }
        }
        if (rc != ERROR_SUCCESS || !any_rt_active) break;
    }

    {
        tt::SysvScopedLock lock(etw_lock);
        for (auto &b : batches) {
            TraceConsumer *c = b.consumer;
            c->logfile_copy.BuffersRead = b.lf.BuffersRead;
            c->logfile_copy.EventsLost = b.lf.EventsLost;
            c->logfile_copy.CurrentTime = b.lf.CurrentTime;
            c->in_process--;
            if (c->closing && c->in_process == 0)
                clear_consumer_slot_locked(*c);
        }
        proc_undo.end();
    }
    delete ptu;
    return rc;
}

static WINAPI ULONG tt_CloseTrace(ULONG64 h)
{
    tt_undo_left();
    tt::SysvScopedLock lock(etw_lock);
    reap_consumer_slots_locked();
    TraceConsumer *c = find_consumer_by_handle_locked(h);
    if (!c) return ERROR_INVALID_HANDLE;
    __atomic_store_n(&c->closing, 1u, __ATOMIC_RELEASE);
    USHORT lid = (USHORT)(c->session_handle & 0xFFFFu);
    if (lid >= 1 && lid <= MAX_SESSIONS && sessions[lid - 1].rt_waiters > 0)
        pthread_cond_broadcast(&sessions[lid - 1].rt_cv);
    if (etw_multi_waiters > 0) pthread_cond_broadcast(&etw_trace_cv);
    if (c->in_process > 0) return ERROR_CTX_CLOSE_PENDING;
    clear_consumer_slot_locked(*c);
    return ERROR_SUCCESS;
}

static WINAPI __attribute__((no_stack_protector)) ULONG tt_QueryTraceProcessingHandle(ULONG64 h, ULONG cls, void *in, ULONG in_len, void *out, ULONG out_len, ULONG *ret)
{
    (void)in; (void)in_len;
    if (ret && !tt_poke(ret, (ULONG)0)) return ERROR_NOACCESS;
    {
        tt::ScopedLock lock(etw_lock);
        if (!find_consumer_by_handle_locked(h)) return ERROR_INVALID_HANDLE;
    }
    if (cls == 1 /* EtwQueryPartitionInformation */) {
        if (ret && !tt_poke(ret, (ULONG)sizeof(etw_trace_partition_info))) return ERROR_NOACCESS;
        if (!out || out_len < sizeof(etw_trace_partition_info)) return ERROR_INSUFFICIENT_BUFFER;
        etw_trace_partition_info pi = {};
        pi.PartitionType = 1;
        if (!tt_poke_copy(out, &pi, sizeof pi)) return ERROR_NOACCESS;
        return ERROR_SUCCESS;
    }
    return ERROR_NOT_SUPPORTED;
}

/* ------------------------------------------------------------------ EventAccessControl / Query / Remove */

static WINAPI ULONG tt_EventAccessControl(GUID *guid, ULONG op, void *sid, ULONG rights, BOOLEAN allow)
{
    if (!guid || !sid || op >= 4) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(guid, sizeof(GUID))) return ERROR_NOACCESS;
    tt_sec::sid_buf sb;
    NTSTATUS st = 0;
    if (!tt_sec::sid_copy(sb, sid, &st)) return st ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    GUID g = {};
    memcpy(&g, guid, sizeof g);
    EtwAce ace;
    ace.type = (op == 1 || op == 3) ? 2 /* SYSTEM_AUDIT_ACE_TYPE */ : (allow ? 0 /* ALLOWED */ : 1 /* DENIED */);
    ace.flags = (op == 1 || op == 3) ? (allow ? 0x40 /* SUCCESSFUL_ACCESS_ACE_FLAG */ : 0x80 /* FAILED_ACCESS_ACE_FLAG */) : 0;
    ace.rights = rights;
    ace.sid.assign(sb.b, sb.b + tt_sec::sid_len(sb.b));
    size_t add_bytes = 8 + ace.sid.size();
    std::vector<EtwAce> def_dacl;
    if (op == 2) def_dacl = default_etw_dacl();

    tt::SysvScopedLock lock(etw_lock);
    EtwAclEntry *ent = nullptr;
    for (auto &e : etw_acls) if (e.guid == g) { ent = &e; break; }
    bool created = false;
    if (!ent) {
        if (!tt::try_vec_grow(etw_acls, etw_acls.size() + 1))
            return ERROR_NOT_ENOUGH_MEMORY;
        etw_acls.push_back({});
        ent = &etw_acls.back();
        ent->guid = g;
        ent->has_dacl = false;
        ent->has_sacl = false;
        created = true;
    }
    auto rollback_new = [&]() { if (created) etw_acls.pop_back(); };
    switch (op) {
    case 0: /* EventSecuritySetDACL */
        if (ent->dacl.capacity() < 1 && !tt::try_vec_grow(ent->dacl, 1)) {
            rollback_new();
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        ent->has_dacl = true;
        ent->dacl.clear();
        ent->dacl.push_back(std::move(ace));
        break;
    case 1: /* EventSecuritySetSACL */
        if (ent->sacl.capacity() < 1 && !tt::try_vec_grow(ent->sacl, 1)) {
            rollback_new();
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        ent->has_sacl = true;
        ent->sacl.clear();
        ent->sacl.push_back(std::move(ace));
        break;
    case 2: { /* EventSecurityAddDACL */
        if (!ent->has_dacl) {
            if (def_dacl.size() >= 0xFFFFu || etw_acl_bytes(def_dacl) + add_bytes > 0xFFFFu - 8u) {
                rollback_new();
                return ERROR_INVALID_ACL;
            }
            if (!tt::try_vec_grow(def_dacl, def_dacl.size() + 1)) {
                rollback_new();
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            def_dacl.push_back(std::move(ace));
            ent->dacl = std::move(def_dacl);
            ent->has_dacl = true;
        } else {
            if (ent->dacl.size() >= 0xFFFFu || etw_acl_bytes(ent->dacl) + add_bytes > 0xFFFFu - 8u)
                return ERROR_INVALID_ACL;
            if (!tt::try_vec_grow(ent->dacl, ent->dacl.size() + 1))
                return ERROR_NOT_ENOUGH_MEMORY;
            ent->dacl.push_back(std::move(ace));
        }
        break;
    }
    case 3: /* EventSecurityAddSACL */
        if (ent->sacl.size() >= 0xFFFFu || etw_acl_bytes(ent->sacl) + add_bytes > 0xFFFFu - 8u) {
            rollback_new();
            return ERROR_INVALID_ACL;
        }
        if (!tt::try_vec_grow(ent->sacl, ent->sacl.size() + 1)) {
            rollback_new();
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        ent->has_sacl = true;
        ent->sacl.push_back(std::move(ace));
        break;
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_EventAccessQuery(GUID *guid, void *buf, ULONG *buf_size)
{
    if (!buf_size) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(buf_size, sizeof *buf_size)) return ERROR_NOACCESS;
    GUID g = {};
    if (guid) {
        if (!tt_mem_readable(guid, sizeof(GUID))) return ERROR_NOACCESS;
        memcpy(&g, guid, sizeof g);
    }
    std::vector<EtwAce> dacl_aces, sacl_aces;
    bool has_dacl = false, has_sacl = false;
    {
        tt::SysvScopedLock lock(etw_lock);
        if (guid) {
            for (const auto &e : etw_acls) {
                if (e.guid == g) {
                    has_dacl = e.has_dacl;
                    has_sacl = e.has_sacl;
                    dacl_aces = e.dacl;
                    sacl_aces = e.sacl;
                    break;
                }
            }
        }
    }
    tt_sec::sid_buf owner = tt_sec::user_sid();
    tt_sec::sid_buf group = tt_sec::none_group_sid();
    if (!has_dacl) dacl_aces = default_etw_dacl();
    bool overflowed = false;
    std::vector<BYTE> dacl_bin = build_etw_acl(dacl_aces, overflowed);
    std::vector<BYTE> sacl_bin = has_sacl ? build_etw_acl(sacl_aces, overflowed) : std::vector<BYTE>();
    if (overflowed) return ERROR_INVALID_ACL;

    sd_view v = {};
    v.part[0] = owner.b;
    v.part[1] = group.b;
    v.part[2] = has_sacl ? sacl_bin.data() : nullptr;
    v.part[3] = dacl_bin.data();
    v.ctrl = 0x0004 /* SE_DACL_PRESENT */ | (has_sacl ? 0x0010 /* SE_SACL_PRESENT */ : 0);
    DWORD what = 0x07 | (has_sacl ? 0x08 : 0);
    std::vector<BYTE> sd = tt_sec::build_sd(v, what);

    if (!buf || *buf_size < sd.size()) {
        *buf_size = (ULONG)sd.size();
        return ERROR_MORE_DATA;
    }
    if (!tt_mem_writable(buf, sd.size())) return ERROR_NOACCESS;
    memcpy(buf, sd.data(), sd.size());
    *buf_size = (ULONG)sd.size();
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_EventAccessRemove(GUID *guid)
{
    if (!guid) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(guid, sizeof(GUID))) return ERROR_NOACCESS;
    GUID g = {};
    memcpy(&g, guid, sizeof g);
    tt::SysvScopedLock lock(etw_lock);
    for (auto it = etw_acls.begin(); it != etw_acls.end(); ++it) {
        if (it->guid == g) { etw_acls.erase(it); break; }
    }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ ETW instance IDs & consumer callbacks */

static ULONG trace_instance_seq;
static WINAPI ULONG tt_CreateTraceInstanceId(HANDLE reg, event_instance_info_ *info)
{
    if (!reg || !info) return ERROR_INVALID_PARAMETER;
    info->reg = reg;
    info->id = __atomic_add_fetch(&trace_instance_seq, 1, __ATOMIC_RELAXED);
    return ERROR_SUCCESS;
}
ULONG tt_etw_trace_event_instance(ULONG64 logger, const void *hdr, const void *inst, const void *parent)
{
    (void)parent;
    if (!hdr || !inst) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lock(etw_lock);
    TraceSession *s = find_session_by_handle_locked(logger);
    if (!s) return ERROR_INVALID_HANDLE;
    s->events_written++;
    return ERROR_SUCCESS;
}

namespace {
union etw_wli_ustr {
    UNICODE_STRING us;
    struct {
        USHORT  Length;
        USHORT  MaximumLength;
        ULONG   Pad;
        ULONG64 Buffer64;
    } us64;
};
static_assert(sizeof(etw_wli_ustr) == 16, "WMI_LOGGER_INFORMATION UNICODE_STRING slot");
static_assert(offsetof(UNICODE_STRING, Buffer) == (TT_64 ? 8 : 4), "UNICODE_STRING.Buffer");

struct etw_wmi_logger_info {
    etw_wnode_header Wnode;
    ULONG BufferSize;
    ULONG MinimumBuffers;
    ULONG MaximumBuffers;
    ULONG MaximumFileSize;
    ULONG LogFileMode;
    ULONG FlushTimer;
    ULONG EnableFlags;
    LONG  AgeLimit;
    ULONG Wow;
    ULONG Pad0;
    union {
        HANDLE  LogFileHandle;
        ULONG64 LogFileHandle64;
    };
    ULONG NumberOfBuffers;
    ULONG FreeBuffers;
    ULONG EventsLost;
    ULONG BuffersWritten;
    ULONG LogBuffersLost;
    ULONG RealTimeBuffersLost;
    union {
        HANDLE  LoggerThreadId;
        ULONG64 LoggerThreadId64;
    };
    etw_wli_ustr LogFileName;
    etw_wli_ustr LoggerName;
};
static_assert(sizeof(etw_wmi_logger_info) == 160, "WMI_LOGGER_INFORMATION size");
static_assert(offsetof(etw_wmi_logger_info, LogFileHandle) == 0x58, "WMI_LOGGER_INFORMATION.LogFileHandle");
static_assert(offsetof(etw_wmi_logger_info, LoggerThreadId) == 0x78, "WMI_LOGGER_INFORMATION.LoggerThreadId");
static_assert(offsetof(etw_wmi_logger_info, LogFileName) == 0x80, "WMI_LOGGER_INFORMATION.LogFileName");
static_assert(offsetof(etw_wmi_logger_info, LoggerName) == 0x90, "WMI_LOGGER_INFORMATION.LoggerName");

static NTSTATUS etw_win32_to_ntstatus(ULONG e)
{
    switch (e) {
    case ERROR_SUCCESS:               return 0x00000000u;
    case ERROR_ACCESS_DENIED:         return 0xC0000022u;
    case ERROR_BAD_LENGTH:
    case ERROR_INSUFFICIENT_BUFFER:   return 0xC0000023u;
    case ERROR_MORE_DATA:             return 0x80000005u; /* STATUS_BUFFER_OVERFLOW */
    case ERROR_ALREADY_EXISTS:        return 0xC0000035u;
    case ERROR_NOACCESS:              return 0xC0000005u;
    case ERROR_WMI_INSTANCE_NOT_FOUND:return 0xC0000296u;
    case ERROR_NO_SYSTEM_RESOURCES:   return 0xC000009Au;
    default:                          return 0xC000000Du;
    }
}

static bool read_wli_unicode(const void *base, ULONG total_len, const etw_wli_ustr &u, std::string &out)
{
    out.clear();
    USHORT len = u.us.Length;
    if (!len) return true;
    if (len & 1) return false;
    ULONG64 raw64 = u.us.Buffer ? (ULONG64)(uintptr_t)u.us.Buffer : u.us64.Buffer64;
    if (!raw64) return false;
#if !TT_64
    if (raw64 >> 32) return false;
#endif
    uintptr_t raw = (uintptr_t)raw64;
    const WCHAR *src = nullptr;
    NTSTATUS pst = 0;
    if (raw >= sizeof(etw_wmi_logger_info) && raw <= total_len && len <= total_len - raw)
        src = (const WCHAR *)((const BYTE *)base + raw);
    else if (tt_probe_read_range((const void *)raw, len, &pst))
        src = (const WCHAR *)raw;
    else
        return false;
    int chars = (int)(len / sizeof(WCHAR));
    while (chars > 0 && src[chars - 1] == 0) chars--;
    if (!chars) return true;
    char *s = tt_w2u(src, chars);
    if (!s) return false;
    out = s;
    free(s);
    return true;
}

static bool write_wli_session(const TraceSessionMeta &s, void *out_buf, ULONG out_len, ULONG *ret_len)
{
    if (out_len < sizeof(etw_wmi_logger_info)) return false;
    etw_wmi_logger_info wli;
    if (!tt_peek_copy(&wli, out_buf, sizeof wli)) return false;
    etw_wli_ustr caller_log = wli.LogFileName;
    etw_wli_ustr caller_name = wli.LoggerName;
    memset(&wli, 0, sizeof wli);
    wli.Wnode.BufferSize = out_len;
    wli.Wnode.HistoricalContext = s.handle;
    wli.Wnode.TimeStamp = (LONGLONG)s.start_time;
    wli.Wnode.Guid = s.guid;
    wli.Wnode.ClientContext = s.client_context;
    wli.Wnode.Flags = ETW_WNODE_TRACED_GUID;
    wli.BufferSize = s.buffer_size;
    wli.MinimumBuffers = s.min_buffers;
    wli.MaximumBuffers = s.max_buffers;
    wli.MaximumFileSize = s.max_file_size;
    wli.LogFileMode = s.log_file_mode;
    wli.FlushTimer = s.flush_timer;
    wli.EnableFlags = s.enable_flags;
    wli.AgeLimit = s.age_limit;
    wli.NumberOfBuffers = s.min_buffers ? s.min_buffers : 2;
    wli.FreeBuffers = wli.NumberOfBuffers;
    wli.EventsLost = s.events_lost;
    wli.BuffersWritten = s.buffers_written;
    wli.LoggerThreadId64 = (ULONG64)(uintptr_t)current_tid();

    uintptr_t hdr_lo = (uintptr_t)out_buf;
    uintptr_t hdr_hi = hdr_lo + sizeof(etw_wmi_logger_info);
    ULONG cursor = (ULONG)sizeof(etw_wmi_logger_info);
    auto set_wli_ustr = [](etw_wli_ustr &dst, USHORT len, USHORT max_len, WCHAR *ptr) {
        memset(&dst, 0, sizeof dst);
        dst.us.Length = len;
        dst.us.MaximumLength = max_len;
        dst.us.Buffer = ptr;
#if !TT_64
        dst.us64.Buffer64 = (ULONG64)(uintptr_t)ptr;
#endif
    };
    auto place_str = [&](const std::string &u8, const etw_wli_ustr &caller_us, etw_wli_ustr &dst_us) -> bool {
        if (u8.empty()) return true;
        std::vector<BYTE> enc;
        encode_prop_string(u8, true, enc);
        ULONG bytes_no_nul = enc.size() >= 2 ? (ULONG)(enc.size() - 2) : 0;
        ULONG64 raw64 = caller_us.us.Buffer ? (ULONG64)(uintptr_t)caller_us.us.Buffer : caller_us.us64.Buffer64;
        bool raw_in_range = raw64 >= 0x10000ull;
#if !TT_64
        if (raw64 >> 32) raw_in_range = false;
#endif
        if (raw_in_range && caller_us.us.MaximumLength >= enc.size()) {
            uintptr_t cb_lo = (uintptr_t)raw64;
            bool no_wrap = enc.size() <= (~(uintptr_t)0) - cb_lo;
            bool overlaps_hdr = !no_wrap || (cb_lo < hdr_hi && cb_lo + enc.size() > hdr_lo);
            NTSTATUS pst = 0;
            if (!overlaps_hdr && tt_probe_write_range((void *)cb_lo, enc.size(), &pst)) {
                if (!tt_poke_copy((void *)cb_lo, enc.data(), enc.size())) return false;
                set_wli_ustr(dst_us, (USHORT)bytes_no_nul, caller_us.us.MaximumLength, (WCHAR *)cb_lo);
                return true;
            }
        }
        if (cursor <= out_len && enc.size() <= out_len - cursor) {
            BYTE *dst = (BYTE *)out_buf + cursor;
            if (!tt_poke_copy(dst, enc.data(), enc.size())) return false;
            set_wli_ustr(dst_us, (USHORT)bytes_no_nul, (USHORT)enc.size(), (WCHAR *)dst);
            cursor += (ULONG)enc.size();
            return true;
        }
        return false;
    };
    if (!place_str(s.log_file, caller_log, wli.LogFileName)) return false;
    if (!place_str(s.name, caller_name, wli.LoggerName)) return false;
    wli.Wnode.BufferSize = cursor;
    return tt_poke_copy(out_buf, &wli, sizeof wli) && (!ret_len || tt_poke(ret_len, cursor));
}

static TraceSession *find_session_nt_locked(ULONG64 h, const std::string &name, const GUID &guid)
{
    ensure_system_sessions_locked();
    if (h) {
        if (TraceSession *s = find_session_by_handle_locked(h)) return s;
        if (h >= 1 && h <= MAX_SESSIONS && sessions[h - 1].active) return &sessions[h - 1];
    }
    if (!name.empty()) {
        if (TraceSession *s = find_session_by_name_locked(name)) return s;
    }
    if (!guid_is_zero(guid)) {
        for (ULONG i = 0; i < MAX_SESSIONS; i++)
            if (sessions[i].active && sessions[i].guid == guid) return &sessions[i];
    }
    return nullptr;
}
}

NTSTATUS tt_etw_nt_trace_control(ULONG code, const void *in_buf, ULONG in_len,
                                 void *out_buf, ULONG out_len, ULONG *ret_len)
{
    if (ret_len) { ULONG z = 0; memcpy(ret_len, &z, sizeof z); }
    if (code == 0 || code > 46) return 0xC000000Du; /* STATUS_INVALID_PARAMETER */
    if (code == 42 /* EtwMaxLoggers */) {
        if (!out_buf || out_len < sizeof(ULONG)) return 0xC0000004u; /* STATUS_INFO_LENGTH_MISMATCH */
        ULONG v = MAX_SESSIONS;
        memcpy(out_buf, &v, sizeof v);
        if (ret_len) { ULONG rl = sizeof v; memcpy(ret_len, &rl, sizeof rl); }
        return 0;
    }
    if (code > 6) return 0xC00000BBu; /* STATUS_NOT_SUPPORTED */

    if (!in_buf || !out_buf) return 0xC000000Du;
    if (in_len < ETP_SIZE || out_len < ETP_SIZE) return 0xC0000206u; /* STATUS_INVALID_BUFFER_SIZE (sweep261 q1440.nt.NtTraceControl.query.logger_63_short_buffer) */

    /* Detect WMI_LOGGER_INFORMATION vs EVENT_TRACE_PROPERTIES layout before mutating out_buf (may alias in_buf). */
    etw_trace_properties etp;
    memcpy(&etp, in_buf, sizeof etp);
    bool etp_has_offsets = (etp.LoggerNameOffset >= ETP_SIZE && etp.LoggerNameOffset < in_len) ||
                           (etp.LogFileNameOffset >= ETP_SIZE && etp.LogFileNameOffset < in_len);
    if (code == 3 && !etp_has_offsets && in_len > ETP_SIZE && in_len < sizeof(etw_wmi_logger_info)) return 0xC0000206u;   /* (the same rows, x86, size_98) */
    if (code == 3 && etp.Wnode.HistoricalContext == 0xFFF0) return 0xC0000008u; /* STATUS_INVALID_HANDLE: no logger's number (.logger_FFF0) */
    bool wli_has_names = false;
    etw_wmi_logger_info wli_in = {};
    if (in_len >= sizeof(etw_wmi_logger_info)) {
        memcpy(&wli_in, in_buf, sizeof wli_in);
        wli_has_names = (wli_in.LoggerName.us.Length != 0 || wli_in.LogFileName.us.Length != 0);
    }
    bool use_wli = (in_len >= sizeof(etw_wmi_logger_info) && out_len >= sizeof(etw_wmi_logger_info) &&
                    (wli_has_names || !etp_has_offsets));

    etw_wnode_header wnode = etp.Wnode;
    ULONG cfg_bufsz = etp.BufferSize;
    ULONG cfg_minb = etp.MinimumBuffers;
    ULONG cfg_maxb = etp.MaximumBuffers;
    ULONG cfg_maxfsz = etp.MaximumFileSize;
    ULONG cfg_mode = etp.LogFileMode;
    ULONG cfg_flush = etp.FlushTimer;
    ULONG cfg_flags = etp.EnableFlags;
    LONG  cfg_age = etp.AgeLimit;
    std::string name_u8, log_file;

    if (use_wli) {
        if (!read_wli_unicode(in_buf, in_len, wli_in.LoggerName, name_u8)) return 0xC0000005u;
        if (!read_wli_unicode(in_buf, in_len, wli_in.LogFileName, log_file)) return 0xC0000005u;
    } else {
        ULONG total_sz = (etp.Wnode.BufferSize >= ETP_SIZE && etp.Wnode.BufferSize <= in_len) ? etp.Wnode.BufferSize : in_len;
        bool ok = true;
        name_u8 = read_prop_string(in_buf, total_sz, etp.LoggerNameOffset, true, &ok);
        if (!ok) return 0xC0000005u;
        log_file = read_prop_string(in_buf, total_sz, etp.LogFileNameOffset, true, &ok);
        if (!ok) return 0xC0000005u;
    }

    auto write_out = [&](const TraceSessionMeta &meta) -> NTSTATUS {
        if (use_wli) {
            return write_wli_session(meta, out_buf, out_len, ret_len) ? 0u : 0xC0000023u;
        }
        etw_trace_properties tmp;
        if (!tt_peek_copy(&tmp, out_buf, sizeof tmp)) return 0xC0000005u;
        if (tmp.Wnode.BufferSize < ETP_SIZE || tmp.Wnode.BufferSize > out_len) {
            tmp.Wnode.BufferSize = out_len;
            if (!tt_poke_copy(out_buf, &tmp, sizeof tmp)) return 0xC0000005u;
        }
        ULONG we = write_session_props(meta, out_buf, true);
        if (we != ERROR_SUCCESS) return etw_win32_to_ntstatus(we);
        return !ret_len || tt_poke(ret_len, tmp.Wnode.BufferSize) ? 0u : 0xC0000005u;
    };

    tt::BoxVec<PendingCallback> disable_cbs_box;
    if (!disable_cbs_box.v) return 0xC0000017u; /* STATUS_NO_MEMORY */
    std::vector<PendingCallback> &disable_cbs = *disable_cbs_box.v;
    NTSTATUS st = 0;
    ULONG close_slot = MAX_SESSIONS, flush_slot = MAX_SESSIONS;
    ULONG64 close_h = 0, flush_h = 0;
    {
        tt::SysvScopedLock lock(etw_lock);
        ensure_system_sessions_locked();
        if (code == 1 /* EtwStartLoggerCode */) {
            if (name_u8.empty()) return 0xC000000Du;
            if ((cfg_mode & 0x3u) == 0x3u) return 0xC000000Du;
            if (find_session_by_name_locked(name_u8)) return 0xC0000035u;
            ULONG slot = MAX_SESSIONS;
            for (ULONG i = 0; i < MAX_SESSIONS; i++)
                if (!sessions[i].active && !sessions[i].etl_closing) { slot = i; break; }
            if (slot == MAX_SESSIONS) return 0xC000009Au;
            uint32_t gen;
            do { gen = __atomic_add_fetch(&session_next_gen, 1, __ATOMIC_RELAXED) & 0x7FFFFFFFu; } while (!gen);
            TraceSession &s = sessions[slot];
            s.active = true;
            s.system = false;
            s.logger_id = (USHORT)(slot + 1);
            s.handle = ((ULONG64)gen << 16) | s.logger_id;
            s.name = name_u8;
            s.log_file = log_file;
            s.guid = guid_is_zero(wnode.Guid) ? [&] { GUID g; new_unique_guid(&g); return g; }() : wnode.Guid;
            ULONG bsz = cfg_bufsz ? cfg_bufsz : 64;
            if (bsz > 1024) bsz = 1024;
            s.buffer_size = bsz;
            s.min_buffers = cfg_minb ? cfg_minb : 2;
            s.max_buffers = cfg_maxb >= s.min_buffers ? cfg_maxb : s.min_buffers + 20;
            s.max_file_size = cfg_maxfsz;
            s.log_file_mode = cfg_mode;
            s.flush_timer = cfg_flush;
            s.enable_flags = cfg_flags;
            s.last_enable_flags = cfg_flags;
            s.last_enable_level = 0;
            s.age_limit = cfg_age;
            s.client_context = wnode.ClientContext ? wnode.ClientContext : 1;
            s.events_written = 0;
            s.buffers_written = 0;
            s.events_lost = 0;
            s.start_time = (ULONG64)now_filetime();
            s.enables.clear();
            s.events.clear();
            s.etl_fd = -1;
            s.etl_buf.clear();
            s.etl_spare.clear();
            s.etl_pos = 0;
            s.etl_seq = 0;
            st = write_out(s);
            if (st != 0) s.active = false;
            else __atomic_add_fetch(&active_user_sessions, 1u, __ATOMIC_RELEASE);
        } else {
            TraceSession *s = find_session_nt_locked(wnode.HistoricalContext, name_u8, wnode.Guid);
            if (!s) return 0xC0000296u; /* STATUS_WMI_INSTANCE_NOT_FOUND */
            if (s->system && code != 3) return 0xC0000022u; /* STATUS_ACCESS_DENIED */
            switch (code) {
            case 2: { /* EtwStopLoggerCode */
                st = write_out(*s);
                if (st != 0) break;
                std::vector<ProviderEnable> old_enables = std::move(s->enables);
                ULONG64 sh = s->handle;
                if (!s->events.empty()) {
                    for (auto &c : consumers) {
                        if (c.active && c.session_handle == sh &&
                            !__atomic_load_n(&c.closing, __ATOMIC_ACQUIRE)) {
                            for (const auto &ev : s->events) {
                                BufferedEvent copy;
                                copy.hdr = ev.hdr;
                                copy.logger_id = ev.logger_id;
                                if (!ev.data.empty()) {
                                    if (!tt::try_vec_grow(copy.data, ev.data.size())) break;
                                    copy.data.assign(ev.data.begin(), ev.data.end());
                                }
                                if (!tt::try_deque_push_ok(c.final_events)) break;
                                c.final_events.push_back(std::move(copy));
                            }
                        }
                    }
                }
                if (s->etl_fd >= 0) {
                    if (s->etl_pos > ETL_WMI_HDR_SZ || (s->buffers_written == 0 && !s->etl_flush_head)) etl_stage_flush_locked(*s);
                    s->etl_closing = true;
                    close_slot = (ULONG)(s - sessions);
                    close_h = sh;
                }
                s->active = false;
                __atomic_sub_fetch(&active_user_sessions, 1u, __ATOMIC_RELEASE);
                s->enables.clear();
                s->events.clear();
                if (s->rt_waiters > 0) pthread_cond_broadcast(&s->rt_cv);
                if (etw_multi_waiters > 0) pthread_cond_broadcast(&etw_trace_cv);
                for (const auto &e : old_enables) {
                    refresh_provider_enables_locked(e.provider_guid);
                    for (ULONG i = 0; i < providers_hwm; i++) {
                        if (providers[i].tag && providers[i].guid == e.provider_guid && providers[i].callback) {
                            PendingCallback pc = {};
                            pc.slot_idx = i;
                            pc.slot_tag = providers[i].tag;
                            pc.provider_guid = e.provider_guid;
                            pc.source_id = e.source_id;
                            pc.control = ETW_CTRL_DISABLE;
                            pc.session_handle = sh;
                            if (tt::try_vec_grow(disable_cbs, disable_cbs.size() + 1u))
                                disable_cbs.push_back(pc);
                        }
                    }
                }
                break;
            }
            case 3: /* EtwQueryLoggerCode */
                st = write_out(*s);
                break;
            case 4: { /* EtwUpdateLoggerCode */
                TraceSessionMeta updated = *s;
                updated.enable_flags = cfg_flags;
                if (cfg_flush) updated.flush_timer = cfg_flush;
                if (cfg_maxb) updated.max_buffers = cfg_maxb;
                if (cfg_mode) updated.log_file_mode = cfg_mode;
                if (!log_file.empty()) updated.log_file = log_file;
                st = write_out(updated);
                if (st == 0) {
                    s->enable_flags = updated.enable_flags;
                    s->flush_timer = updated.flush_timer;
                    s->max_buffers = updated.max_buffers;
                    s->log_file_mode = updated.log_file_mode;
                    s->log_file = std::move(updated.log_file);
                }
                break;
            }
            case 5: /* EtwFlushLoggerCode */
                if (s->etl_fd >= 0 && (s->etl_pos > ETL_WMI_HDR_SZ || s->etl_flush_head)) {
                    if (s->etl_pos > ETL_WMI_HDR_SZ) etl_stage_flush_locked(*s);
                    flush_slot = (ULONG)(s - sessions);
                    flush_h = s->handle;
                } else {
                    if (!s->events.empty()) s->buffers_written++;
                    st = write_out(*s);
                }
                break;
            case 6: /* EtwIncrementLoggerFile */
                st = write_out(*s);
                break;
            }
        }
    }
    if (close_slot < MAX_SESSIONS) etl_finish_close(sessions[close_slot], close_h);
    if (flush_slot < MAX_SESSIONS) {
        etl_drain_flushes(sessions[flush_slot], flush_h);
        tt::SysvScopedLock lock(etw_lock);
        TraceSession *s = find_session_by_handle_locked(flush_h);
        st = s ? write_out(*s) : 0xC0000296u;
    }
    std::string().swap(name_u8);
    std::string().swap(log_file);
    if (!disable_cbs.empty()) invoke_callbacks(disable_cbs);
    return st;
}
static WINAPI ULONG tt_TraceEventInstance(ULONG64 logger, void *hdr, void *inst, void *parent)
{
    return tt_etw_trace_event_instance(logger, hdr, inst, parent);
}

static WINAPI ULONG tt_SetTraceCallback(const GUID *guid, void *cb)
{
    if (!guid || !cb || !tt_mem_readable(guid, sizeof(*guid)) || !tt_code_callable(cb)) return ERROR_INVALID_PARAMETER;
    GUID g = *guid;
    tt::SysvScopedLock lock(trace_cb_lock);
    for (auto &e : trace_cbs) {
        if (e.guid == g) { e.cb = cb; return ERROR_SUCCESS; }
    }
    if (!tt::try_vec_grow(trace_cbs, trace_cbs.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    trace_cbs.push_back({ g, cb });
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_RemoveTraceCallback(const GUID *guid)
{
    if (!guid || !tt_mem_readable(guid, sizeof(*guid))) return ERROR_INVALID_PARAMETER;
    GUID g = *guid;
    tt::SysvScopedLock lock(trace_cb_lock);
    for (auto it = trace_cbs.begin(); it != trace_cbs.end(); ++it) {
        if (it->guid == g) { trace_cbs.erase(it); return ERROR_SUCCESS; }
    }
    return ERROR_WMI_GUID_NOT_FOUND;
}

/* ------------------------------------------------------------------ legacy WMI data-block APIs (advapi32 + wmi) */

static pthread_mutex_t wmi_block_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uintptr_t, GUID> wmi_blocks;
static uintptr_t wmi_block_next = 0x574D0001u;

template <bool Sysv = false>
static bool wmi_block_lookup(HANDLE h, GUID *out_guid = nullptr)
{
    uintptr_t v = (uintptr_t)h;
    if (!v) return false;
    std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> lock(wmi_block_lock);
    auto it = wmi_blocks.find(v);
    if (it == wmi_blocks.end()) return false;
    if (out_guid) *out_guid = it->second;
    return true;
}
static bool wmi_block_valid(HANDLE h) { return wmi_block_lookup(h, nullptr); }
static WINAPI ULONG tt_WmiOpenBlock(GUID *guid, ULONG access, HANDLE *handle)
{
    (void)access;
    GUID g = {};
    if (!guid || !handle || !tt_mem_writable(handle, sizeof *handle) || !tt_probe_peek_copy(&g, guid, sizeof g)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    uintptr_t v = 0;
    {
        tt::SysvScopedLock lock(wmi_block_lock);
        if (!tt::try_hash_insert_probe(wmi_blocks)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        do {
            v = wmi_block_next++;
            if (!v) v = wmi_block_next++;
        } while (wmi_blocks.count(v));
        wmi_blocks[v] = g;
    }
    HANDLE hv = (HANDLE)v;
    if (!tt_probe_poke_copy(handle, &hv, sizeof hv)) {
        tt::SysvScopedLock lock(wmi_block_lock);
        auto it = wmi_blocks.find(v);
        if (it != wmi_blocks.end() && memcmp(&it->second, &g, sizeof g) == 0) wmi_blocks.erase(it);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_WmiCloseBlock(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (!v) return ERROR_INVALID_HANDLE;
    tt::SysvScopedLock lock(wmi_block_lock);
    return wmi_blocks.erase(v) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI void tt_WmiFreeBuffer(void *buf) { if (buf) tt_heap_free(buf); }
static WINAPI ULONG tt_WmiQueryAllDataA(HANDLE h, ULONG *size, void *buf)
{
    (void)buf;
    if (!size) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiQueryAllDataW(HANDLE h, ULONG *size, void *buf) { return tt_WmiQueryAllDataA(h, size, buf); }
static WINAPI ULONG tt_WmiQuerySingleInstanceA(HANDLE h, const char *name, ULONG *size, void *buf)
{
    (void)buf;
    if (!name || !size) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiQuerySingleInstanceW(HANDLE h, const WCHAR *name, ULONG *size, void *buf)
{
    (void)buf;
    if (!name || !size) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiQueryGuidInformation(HANDLE h, wmi_guid_info_ *info)
{
    if (!info) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    wmi_guid_info_ gi = {};
    gi.size = sizeof gi;
    gi.expensive = FALSE;
    gi.event_only = FALSE;
    if (!tt_poke_copy(info, &gi, sizeof gi)) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_WmiNotificationRegistrationA(GUID *guid, BOOLEAN enable, void *info, ULONG_PTR ctx, ULONG flags)
{
    (void)enable; (void)info; (void)ctx; (void)flags;
    if (!guid) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_WmiNotificationRegistrationW(GUID *guid, BOOLEAN enable, void *info, ULONG_PTR ctx, ULONG flags)
{
    return tt_WmiNotificationRegistrationA(guid, enable, info, ctx, flags);
}
static WINAPI ULONG tt_WmiMofEnumerateResourcesA(HANDLE h, ULONG *count, void **res)
{
    (void)h;
    if (!count || !res || !tt_mem_writable(count, sizeof *count) || !tt_mem_writable(res, sizeof *res)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    *count = 0; *res = nullptr;
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_WmiMofEnumerateResourcesW(HANDLE h, ULONG *count, void **res) { return tt_WmiMofEnumerateResourcesA(h, count, res); }
struct etw_wnode_method_item {
    etw_wnode_header WnodeHeader;
    ULONG OffsetInstanceName;
    ULONG InstanceIndex;
    ULONG MethodId;
    ULONG DataBlockOffset;
    ULONG SizeDataBlock;
};
static ULONG wmi_exec_method_impl(HANDLE h, std::u16string inst_w, ULONG method, ULONG in_sz, void *in_buf, ULONG *out_sz, void *out_buf)
{
    if (in_sz && !in_buf) return ERROR_INVALID_PARAMETER;
    if (in_sz && !tt_mem_readable(in_buf, in_sz)) return ERROR_NOACCESS;
    ULONG out_cap = 0;
    if (out_sz) {
        if (!tt_mem_writable(out_sz, sizeof *out_sz)) return ERROR_NOACCESS;
        tt_read_once(out_cap, out_sz);
        if (out_cap && (!out_buf || !tt_mem_writable(out_buf, out_cap))) return out_buf ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    }
    GUID g = {};
    if (!wmi_block_lookup<true>(h, &g)) return ERROR_INVALID_HANDLE;

    void *cb = nullptr;
    void *ctx = nullptr;
    ProviderSlot *slot_ptr = nullptr;
    tt::UnwindUndo slot_unwind(nullptr, [](void *vp) {
        auto *sp = (ProviderSlot *)vp;
        if (!sp) return;
        tt_mutex_lock_plain(&etw_lock);
        callback_done_locked(sp);
        tt_mutex_unlock_plain(&etw_lock);
    }, /*at_end=*/true);
    {
        tt::SysvScopedLock lock(etw_lock);
        for (ULONG i = 0; i < providers_hwm; i++) {
            if (providers[i].tag && providers[i].classic && providers[i].guid == g && providers[i].callback) {
                if (!tt_pin_add(&providers[i])) continue;
                providers[i].cb_active++;
                slot_ptr = &providers[i];
                cb = providers[i].callback;
                ctx = providers[i].context;
                slot_unwind.held(slot_ptr);
                break;
            }
        }
    }
    if (!slot_ptr || !tt_code_callable(cb)) {
        if (slot_ptr) {
            tt::SysvScopedLock lock(etw_lock);
            callback_done_locked(slot_ptr);
            slot_unwind.end();
        }
        return ERROR_WMI_INSTANCE_NOT_FOUND;
    }
    size_t name_bytes = inst_w.size() * sizeof(WCHAR);
    if (name_bytes > 0xFFFEu) name_bytes = 0xFFFEu;
    size_t name_off = sizeof(etw_wnode_method_item);
    size_t data_off = (name_off + 2u + name_bytes + 7u) & ~(size_t)7u;
    size_t payload_cap = std::max<size_t>(in_sz, out_cap);
    size_t total_sz = 0;
    BYTE *buf = nullptr;
    if (!tt::checked_add(data_off, payload_cap, &total_sz) || total_sz > 0xFFFFFFFFu ||
        !(buf = (BYTE *)tt_heap_alloc(total_sz, true))) {
        tt::SysvScopedLock lock(etw_lock);
        callback_done_locked(slot_ptr);
        slot_unwind.end();
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    tt::UnwindUndo buf_undo(buf, [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
    auto *mi = (etw_wnode_method_item *)buf;
    mi->WnodeHeader.BufferSize = (ULONG)total_sz;
    mi->WnodeHeader.Guid = g;
    mi->WnodeHeader.Flags = 0x00000008u /* WNODE_FLAG_METHOD_ITEM */;
    mi->OffsetInstanceName = (ULONG)name_off;
    mi->MethodId = method;
    mi->DataBlockOffset = (ULONG)data_off;
    mi->SizeDataBlock = in_sz;
    USHORT nb16 = (USHORT)name_bytes;
    memcpy(buf + name_off, &nb16, 2);
    if (name_bytes) memcpy(buf + name_off + 2, inst_w.data(), name_bytes);
    std::u16string().swap(inst_w);
    if (in_sz && !tt_peek_copy(buf + data_off, in_buf, in_sz)) {
        buf_undo.end();
        tt_heap_free(buf);
        tt::SysvScopedLock lock(etw_lock);
        callback_done_locked(slot_ptr);
        slot_unwind.end();
        return ERROR_NOACCESS;
    }
    ULONG io_sz = (ULONG)total_sz;
    ULONG st;
    {
        tt::AppCall app;
        st = ((etw_wmi_request_t)cb)(9 /* WMI_EXECUTE_METHOD */, ctx, &io_sz, buf);
    }
    {
        tt::SysvScopedLock lock(etw_lock);
        callback_done_locked(slot_ptr);
        slot_unwind.end();
    }
    ULONG ret = st;
    if (out_sz && (st == ERROR_SUCCESS || st == ERROR_INSUFFICIENT_BUFFER)) {
        ULONG ret_data = mi->SizeDataBlock;
        if (st == ERROR_INSUFFICIENT_BUFFER || ret_data > out_cap) {
            (void)tt_poke(out_sz, ret_data);
            ret = ERROR_INSUFFICIENT_BUFFER;
        } else if (mi->DataBlockOffset <= total_sz && ret_data <= total_sz - mi->DataBlockOffset) {
            if (ret_data && !tt_poke_copy(out_buf, buf + mi->DataBlockOffset, ret_data))
                ret = ERROR_NOACCESS;
            else
                (void)tt_poke(out_sz, ret_data);
        } else {
            (void)tt_poke(out_sz, (ULONG)0);
        }
    }
    buf_undo.end();
    tt_heap_free(buf);
    return ret;
}
static WINAPI ULONG tt_WmiExecuteMethodA(HANDLE h, const char *name, ULONG method, ULONG in_sz, void *in_buf, ULONG *out_sz, void *out_buf)
{
    std::string a;
    bool oom = false;
    if (!name || !tt_peek_guest_astr(name, a, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    std::u16string iw;
    {
        std::string u8 = acp_to_u8(a.c_str(), (int)a.size());
        tt::U16 w(u8.c_str());
        if (w.c_str()) iw = (const char16_t *)w.c_str();
    }
    return wmi_exec_method_impl(h, std::move(iw), method, in_sz, in_buf, out_sz, out_buf);
}
static WINAPI ULONG tt_WmiExecuteMethodW(HANDLE h, const WCHAR *name, ULONG method, ULONG in_sz, void *in_buf, ULONG *out_sz, void *out_buf)
{
    std::u16string iw;
    bool oom = false;
    if (!name || !tt_peek_guest_wstr(name, iw, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    return wmi_exec_method_impl(h, std::move(iw), method, in_sz, in_buf, out_sz, out_buf);
}
static WINAPI ULONG tt_WmiSetSingleInstanceA(HANDLE h, const char *name, ULONG reserved, ULONG sz, void *buf)
{
    (void)reserved; (void)sz; (void)buf;
    if (!name || (sz && !buf)) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiSetSingleInstanceW(HANDLE h, const WCHAR *name, ULONG reserved, ULONG sz, void *buf)
{
    (void)reserved; (void)sz; (void)buf;
    if (!name || (sz && !buf)) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiSetSingleItemA(HANDLE h, const char *name, ULONG id, ULONG reserved, ULONG sz, void *buf)
{
    (void)id; (void)reserved; (void)sz; (void)buf;
    if (!name || (sz && !buf)) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiSetSingleItemW(HANDLE h, const WCHAR *name, ULONG id, ULONG reserved, ULONG sz, void *buf)
{
    (void)id; (void)reserved; (void)sz; (void)buf;
    if (!name || (sz && !buf)) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiDevInstToInstanceNameA(char *out, ULONG out_len, char *devinst, ULONG idx)
{
    std::string snap;
    bool oom = false;
    if (!devinst || !tt_peek_guest_astr(devinst, snap, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return 0;
    }
    char tmp[32]; int n = snprintf(tmp, sizeof tmp, "_%lu", (unsigned long)idx);
    size_t need = snap.size() + (size_t)n + 1;
    if (!out || out_len < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (ULONG)need; }
    if (!tt::try_str_reserve(snap, need)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    snap.append(tmp, (size_t)n + 1);
    if (!tt_poke_copy(out, snap.data(), need)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return (ULONG)need;
}
static WINAPI ULONG tt_WmiDevInstToInstanceNameW(WCHAR *out, ULONG out_len, WCHAR *devinst, ULONG idx)
{
    std::u16string src;
    bool oom = false;
    if (!devinst || !tt_peek_guest_wstr(devinst, src, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return 0;
    }
    char tmp[32]; int n = snprintf(tmp, sizeof tmp, "_%lu", (unsigned long)idx);
    size_t dl = src.size();
    size_t need = dl + (size_t)n + 1;
    if (!out || out_len < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (ULONG)need; }
    std::vector<WCHAR> snap;
    if (!tt::try_vec_grow(snap, need)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    snap.resize(need);
    if (dl) memcpy(snap.data(), src.data(), dl * sizeof(WCHAR));
    for (int i = 0; i <= n; i++) snap[dl + (size_t)i] = (WCHAR)tmp[i];
    if (!tt_poke_copy(out, snap.data(), need * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return (ULONG)need;
}
static WINAPI ULONG tt_WmiEnumerateGuids(GUID *guids, ULONG *count)
{
    (void)guids;
    if (!count) return ERROR_INVALID_PARAMETER;
    if (!tt_poke(count, (ULONG)0)) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_WmiFileHandleToInstanceNameA(HANDLE h, HANDLE file, ULONG *len, char *out)
{
    (void)file; (void)out;
    if (!len) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiFileHandleToInstanceNameW(HANDLE h, HANDLE file, ULONG *len, WCHAR *out)
{
    (void)file; (void)out;
    if (!len) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}

/* ---- Win11 modern ETW consumer APIs (sechost.dll) sharing consumers[] ---- */
static std::unordered_map<uintptr_t, uint32_t> g_etw_buf_refs;

static ULONG64 etw_alloc_consumer_slot(bool buffer_stream, std::vector<WCHAR> &&name_w, bool is_logger)
{
    tt::SysvScopedLock lock(etw_lock);
    reap_consumer_slots_locked();
    size_t slot = consumers.size();
    for (size_t i = 0; i < consumers.size(); i++) {
        if (!consumers[i].active && consumers[i].in_process == 0) { slot = i; break; }
    }
    constexpr size_t ev_dq_bytes = (sizeof(BufferedEvent) > 512u ? sizeof(BufferedEvent) : 512u) + 32u * sizeof(void *);
    if (slot == consumers.size()) {
        if (consumers.size() >= UINT32_MAX - 1u) {
            tt_set_last_error(ERROR_NO_SYSTEM_RESOURCES);
            return INVALID_PROCESSTRACE;
        }
        if (!tt::try_deque_push_ok(consumers, 2u * ev_dq_bytes)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return INVALID_PROCESSTRACE;
        }
        consumers.emplace_back();
    } else if (!tt::try_alloc_probe(ev_dq_bytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_PROCESSTRACE;
    }
    uint32_t gen;
    do { gen = __atomic_add_fetch(&consumer_next_gen, 1, __ATOMIC_RELAXED) & 0x7FFFFFFFu; } while (!gen);
    ULONG64 ch = ((ULONG64)(0x80000000u | gen) << 32) | (uint32_t)(slot + 1u);
    TraceConsumer &c = consumers[slot];
    c = TraceConsumer{};
    c.active = true;
    __atomic_store_n(&c.closing, 0u, __ATOMIC_RELEASE);
    c.handle = ch;
    c.is_wide = true;
    c.is_buffer_stream = buffer_stream;
    c.process_mode = ETW_PROC_EVENT_RECORD | (is_logger ? ETW_PROC_REAL_TIME : 0u);
    if (is_logger) c.owned_logger_w = std::move(name_w);
    else c.owned_logfile_w = std::move(name_w);
    tt_set_last_error(ERROR_SUCCESS);
    return ch;
}

static WINAPI ULONG64 tt_OpenTraceFromFile(const WCHAR *file, const void *opts, const void *ctx)
{
    (void)opts; (void)ctx;
    std::u16string fs;
    if (!file || !tt_peek_guest_wstr(file, fs) || fs.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_PROCESSTRACE;
    }
    std::vector<WCHAR> fw;
    if (!tt::try_vec_grow(fw, fs.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_PROCESSTRACE;
    }
    fw.assign(fs.begin(), fs.end());
    fw.push_back(0);
    return etw_alloc_consumer_slot(false, std::move(fw), false);
}

static WINAPI ULONG64 tt_OpenTraceFromRealTimeLogger(const WCHAR *logger, const void *opts, const void *ctx)
{
    (void)opts; (void)ctx;
    std::u16string ls;
    if (!logger || !tt_peek_guest_wstr(logger, ls) || ls.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_PROCESSTRACE;
    }
    etw_trace_logfile lf = {};
    lf.LoggerName = (void *)ls.c_str();
    lf.ProcessTraceMode = ETW_PROC_REAL_TIME | ETW_PROC_EVENT_RECORD;
    ULONG64 h = open_trace_impl(&lf, true);
    if (h != INVALID_PROCESSTRACE) return h;
    std::vector<WCHAR> lw;
    if (!tt::try_vec_grow(lw, ls.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_PROCESSTRACE;
    }
    lw.assign(ls.begin(), ls.end());
    lw.push_back(0);
    return etw_alloc_consumer_slot(false, std::move(lw), true);
}

static WINAPI ULONG64 tt_OpenTraceFromRealTimeLoggerWithAllocationOptions(const WCHAR *logger, const void *opts,
                                                                          ULONG_PTR alloc_sz, HANDLE alloc_h, const void *ctx)
{
    (void)alloc_sz; (void)alloc_h;
    return tt_OpenTraceFromRealTimeLogger(logger, opts, ctx);
}

static WINAPI ULONG64 tt_OpenTraceFromBufferStream(const void *opts, void *free_cb, const void *ctx)
{
    (void)opts; (void)free_cb; (void)ctx;
    std::vector<WCHAR> empty;
    return etw_alloc_consumer_slot(true, std::move(empty), false);
}

static WINAPI ULONG tt_ProcessTraceAddBufferToBufferStream(ULONG64 handle, const void *buf, ULONG len)
{
    if (!buf || !len || !tt_mem_readable(buf, len)) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lock(etw_lock);
    TraceConsumer *c = find_consumer_by_handle_locked(handle);
    if (!c || !c->is_buffer_stream)
        return ERROR_INVALID_HANDLE;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_ProcessTraceBufferIncrementReference(ULONG64 handle, const void *buf)
{
    if (!buf || !tt_mem_readable(buf, sizeof(ULONG))) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lock(etw_lock);
    TraceConsumer *c = find_consumer_by_handle_locked(handle);
    if (!c)
        return ERROR_INVALID_HANDLE;
    auto it = g_etw_buf_refs.find((uintptr_t)buf);
    if (it != g_etw_buf_refs.end()) {
        it->second++;
    } else {
        if (!tt::try_hash_insert_probe(g_etw_buf_refs)) return ERROR_NOT_ENOUGH_MEMORY;
        g_etw_buf_refs.emplace((uintptr_t)buf, 1u);
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_ProcessTraceBufferDecrementReference(const void *buf)
{
    if (!buf) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lock(etw_lock);
    auto it = g_etw_buf_refs.find((uintptr_t)buf);
    if (it == g_etw_buf_refs.end()) return ERROR_INVALID_PARAMETER;
    if (it->second <= 1u) g_etw_buf_refs.erase(it);
    else it->second--;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TraceConfigureLastBranchRecord(ULONG64 handle, ULONG flags, const void *guids, ULONG count)
{
    if (!handle || handle == INVALID_PROCESSTRACE || handle == ~0ull) return ERROR_INVALID_HANDLE;
    if (count > 0) {
        size_t bytes = 0;
        if (!guids || __builtin_mul_overflow((size_t)count, sizeof(GUID), &bytes) || !tt_mem_readable(guids, bytes))
            return ERROR_INVALID_PARAMETER;
    }
    return flags == 0 ? ERROR_SUCCESS : ERROR_NOT_SUPPORTED;
}

/* ------------------------------------------------------------------ exports */

TT_EXPORTS("advapi32", etw_provider,
    TT_X(EventRegister), TT_X(EventUnregister), TT_X(EventWrite), TT_X(EventWriteTransfer),
    TT_X(EventWriteEx), TT_X(EventWriteString), TT_X(EventEnabled), TT_X(EventProviderEnabled), TT_X(EventSetInformation),
    TT_X(EventActivityIdControl), TT_X(RegisterTraceGuidsW), TT_X(RegisterTraceGuidsA), TT_X(UnregisterTraceGuids), TT_X(TraceEvent),
    TT_X(GetTraceLoggerHandle), TT_X(GetTraceEnableFlags), TT_X(GetTraceEnableLevel), TT_X(TraceMessage), TT_X(TraceMessageVa),
    TT_X(CreateTraceInstanceId), TT_X(TraceEventInstance), TT_X(SetTraceCallback), TT_X(RemoveTraceCallback),
    TT_X(StartTraceW), TT_X(StartTraceA), TT_X(ControlTraceW), TT_X(ControlTraceA), TT_X(QueryTraceW), TT_X(QueryTraceA),
    TT_X(StopTraceW), TT_X(StopTraceA), TT_X(UpdateTraceW), TT_X(UpdateTraceA), TT_X(FlushTraceW), TT_X(FlushTraceA),
    TT_X(QueryAllTracesW), TT_X(QueryAllTracesA), TT_X(EnableTrace), TT_X(EnableTraceEx), TT_X(EnableTraceEx2),
    TT_X(EnumerateTraceGuids), TT_X(EnumerateTraceGuidsEx), TT_X(OpenTraceW), TT_X(OpenTraceA), TT_X(ProcessTrace),
    TT_X(CloseTrace), TT_X(TraceSetInformation), TT_X(TraceQueryInformation), TT_X(QueryTraceProcessingHandle),
    TT_X(EventAccessControl), TT_X(EventAccessQuery), TT_X(EventAccessRemove),
    TT_X(WmiOpenBlock), TT_X(WmiCloseBlock), TT_X(WmiFreeBuffer), TT_X(WmiQueryAllDataA), TT_X(WmiQueryAllDataW),
    TT_X(WmiQuerySingleInstanceA), TT_X(WmiQuerySingleInstanceW), TT_X(WmiQueryGuidInformation),
    TT_X(WmiNotificationRegistrationA), TT_X(WmiNotificationRegistrationW), TT_X(WmiMofEnumerateResourcesA),
    TT_X(WmiMofEnumerateResourcesW), TT_X(WmiExecuteMethodA), TT_X(WmiExecuteMethodW),
    TT_X(WmiSetSingleInstanceA), TT_X(WmiSetSingleInstanceW), TT_X(WmiSetSingleItemA), TT_X(WmiSetSingleItemW),
    TT_X(WmiDevInstToInstanceNameA), TT_X(WmiDevInstToInstanceNameW), TT_X(WmiEnumerateGuids),
    TT_X(WmiFileHandleToInstanceNameA), TT_X(WmiFileHandleToInstanceNameW))

/* sechost.dll ETW exports (Windows 7+ host for ETW control/consumer APIs; advapi32 forwards to sechost) */
TT_EXPORTS("sechost", sechost_etw,
    TT_X(CloseTrace), TT_X(ControlTraceA), TT_X(ControlTraceW), TT_X(EnableTraceEx2),
    TT_X(EnumerateTraceGuidsEx), TT_X(EventAccessControl), TT_X(EventAccessQuery), TT_X(EventAccessRemove),
    TT_X(OpenTraceA), TT_X(OpenTraceW), TT_X(ProcessTrace), TT_X(QueryAllTracesA), TT_X(QueryAllTracesW),
    TT_X(QueryTraceProcessingHandle), TT_X(RegisterTraceGuidsA), TT_X(RegisterTraceGuidsW),
    TT_X(RemoveTraceCallback), TT_X(SetTraceCallback), TT_X(StartTraceA), TT_X(StartTraceW),
    TT_X(StopTraceA), TT_X(StopTraceW), TT_X(TraceQueryInformation), TT_X(TraceSetInformation),
    TT_X(UnregisterTraceGuids),
    TT_X(OpenTraceFromBufferStream), TT_X(OpenTraceFromFile),
    TT_X(OpenTraceFromRealTimeLogger), TT_X(OpenTraceFromRealTimeLoggerWithAllocationOptions),
    TT_X(ProcessTraceAddBufferToBufferStream), TT_X(ProcessTraceBufferDecrementReference),
    TT_X(ProcessTraceBufferIncrementReference), TT_X(TraceConfigureLastBranchRecord))

/* wmi.dll forwards ETW provider, controller/consumer & legacy WMI exports to advapi32 on Windows */
TT_EXPORTS("wmi", wmi_etw_provider,
    TT_X(RegisterTraceGuidsW), TT_X(RegisterTraceGuidsA), TT_X(UnregisterTraceGuids), TT_X(TraceEvent),
    TT_X(GetTraceLoggerHandle), TT_X(GetTraceEnableFlags), TT_X(GetTraceEnableLevel),
    TT_X(CreateTraceInstanceId), TT_X(TraceEventInstance), TT_X(SetTraceCallback), TT_X(RemoveTraceCallback),
    TT_X(StartTraceW), TT_X(StartTraceA), TT_X(ControlTraceW), TT_X(ControlTraceA),
    TT_X(QueryAllTracesW), TT_X(QueryAllTracesA), TT_X(EnableTrace), TT_X(OpenTraceW), TT_X(OpenTraceA),
    TT_X(ProcessTrace), TT_X(CloseTrace),
    TT_X(WmiOpenBlock), TT_X(WmiCloseBlock), TT_X(WmiFreeBuffer), TT_X(WmiQueryAllDataA), TT_X(WmiQueryAllDataW),
    TT_X(WmiQuerySingleInstanceA), TT_X(WmiQuerySingleInstanceW), TT_X(WmiQueryGuidInformation),
    TT_X(WmiNotificationRegistrationA), TT_X(WmiNotificationRegistrationW), TT_X(WmiMofEnumerateResourcesA),
    TT_X(WmiMofEnumerateResourcesW), TT_X(WmiExecuteMethodA), TT_X(WmiExecuteMethodW),
    TT_X(WmiSetSingleInstanceA), TT_X(WmiSetSingleInstanceW), TT_X(WmiSetSingleItemA), TT_X(WmiSetSingleItemW),
    TT_X(WmiDevInstToInstanceNameA), TT_X(WmiDevInstToInstanceNameW), TT_X(WmiEnumerateGuids),
    TT_X(WmiFileHandleToInstanceNameA), TT_X(WmiFileHandleToInstanceNameW))

/* ntdll's names: advapi32 and kernelbase forward these to them on Windows */
#define TT_ETW(n) { "Etw" #n, (void *)tt_##n }
TT_EXPORTS("ntdll", etw_ntdll,
    TT_ETW(EventRegister), TT_ETW(EventUnregister), TT_ETW(EventWrite), TT_ETW(EventWriteTransfer),
    TT_ETW(EventWriteEx), TT_ETW(EventWriteString), TT_ETW(EventEnabled), TT_ETW(EventProviderEnabled), TT_ETW(EventSetInformation),
    TT_ETW(EventActivityIdControl), TT_ETW(RegisterTraceGuidsW), TT_ETW(RegisterTraceGuidsA), TT_ETW(UnregisterTraceGuids),
    { "EtwLogTraceEvent", (void *)tt_TraceEvent }, TT_ETW(GetTraceLoggerHandle), TT_ETW(GetTraceEnableFlags), TT_ETW(GetTraceEnableLevel),
    TT_ETW(TraceMessage), TT_ETW(TraceMessageVa))
