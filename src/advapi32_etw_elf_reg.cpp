/*
 * advapi32_etw_elf_reg.cpp: Wave ADV-2 (Topic 537) — 82 advapi32-only exports:
 *   1. Documented (3): OperationStart, OperationEnd, RegDeleteKeyTransactedA
 *   2. P1-6 ETW / PerfReg / WMI Trace Cursor (13): EventWriteStartScenario, EventWriteEndScenario,
 *      PerfRegCloseKey/EnumKey/EnumValue/QueryInfoKey/QueryValue/SetValue,
 *      WmiOpenTraceWithCursor/CloseTraceWithCursor/GetFirstTraceOffset/GetTraceHeader/ParseTraceEvent
 *   3. WMI Extra (9): WdmWmiServiceMain, WmiConvertTimestamp, WmiGetNextEvent,
 *      WmiQueryAllDataMultipleA/W, WmiQuerySingleInstanceMultipleA/W, WmiReceiveNotificationsA/W
 *   4. EventLog RPC Client Elf* + NamedPipe User (23): Elf* (22) + NpGetUserName
 *   5. Registry Internals BaseReg* / RemoteReg* (21): BaseReg* (13), RegConnectRegistryExA/W,
 *      RegRemapPreDefKey, RemoteReg*Wrapper (4), SafeBaseRegGetKeySecurity
 *   6. SCM / Idle Tasks / Misc Internal (13): ADVAPI32_1000, CheckForHiberboot,
 *      CreateProcessAsUserSecure, EnumServiceGroupA/W, I_ScGetCurrentGroupStateW, I_ScSetServiceBit,
 *      MIDL_user_free_Ext, ProcessIdleTasks, ProcessIdleTasksW, RegisterIdleTask, UnregisterIdleTask,
 *      Wow64Win32ApiEntry
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "util/fd_io.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/reg_list.h"
#include "util/sd_probe.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "com.h"
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <new>
#include <pthread.h>
#include <string>
#include <unistd.h>
#include <vector>

extern std::vector<BYTE> tt_perf_key_value(const char16_t *name, DWORD *type); /* pdh.cpp */

namespace {

/* ------------------------------------------------------------------ error & status constants */

constexpr DWORD ERR_SUCCESS_              = 0;
constexpr DWORD ERR_FILE_NOT_FOUND_       = 2;
constexpr DWORD ERR_PATH_NOT_FOUND_       = 3;
constexpr DWORD ERR_ACCESS_DENIED_        = 5;
constexpr DWORD ERR_INVALID_HANDLE_       = 6;
constexpr DWORD ERR_NOT_ENOUGH_MEMORY_    = 8;
constexpr DWORD ERR_INVALID_DATA_         = 13;
constexpr DWORD ERR_OUTOFMEMORY_          = 14;
constexpr DWORD ERR_HANDLE_EOF_           = 38;
constexpr DWORD ERR_FILE_EXISTS_          = 80;
constexpr DWORD ERR_INVALID_PARAMETER_    = 87;
constexpr DWORD ERR_CALL_NOT_IMPL_        = 120;
constexpr DWORD ERR_INSUFFICIENT_BUFFER_  = 122;
constexpr DWORD ERR_ALREADY_EXISTS_       = 183;
constexpr DWORD ERR_MORE_DATA_            = 234;
constexpr DWORD ERR_NO_MORE_ITEMS_        = 259;
constexpr DWORD ERR_NO_SYSTEM_RESOURCES_  = 1450;
constexpr DWORD ERR_SERVICE_NOT_EXIST_    = 1060;
constexpr DWORD ERR_REVISION_MISMATCH_    = 1306;
constexpr DWORD ERR_WMI_INSTANCE_NOT_FND_ = 4201;
constexpr DWORD ERR_INVALID_SID_          = 1337;
constexpr DWORD ERR_INVALID_SEC_DESCR_    = 1338;
constexpr DWORD ERR_EVENTLOG_CORRUPT_     = 1500;
constexpr DWORD ERR_EVENTLOG_FULL_        = 1502;
constexpr DWORD ERR_RPC_SERVER_UNAVAIL_   = 1722;
constexpr DWORD ERR_RPC_NULL_REF_PTR_     = 1780;

constexpr NTSTATUS ST_SUCCESS_            = (NTSTATUS)0x00000000u;
constexpr NTSTATUS ST_UNSUCCESSFUL_       = (NTSTATUS)0xC0000001u;
constexpr NTSTATUS ST_NOT_IMPLEMENTED_    = (NTSTATUS)0xC0000002u;
constexpr NTSTATUS ST_ACCESS_VIOLATION_   = (NTSTATUS)0xC0000005u;
constexpr NTSTATUS ST_INVALID_HANDLE_     = (NTSTATUS)0xC0000008u;
constexpr NTSTATUS ST_INVALID_PARAMETER_  = (NTSTATUS)0xC000000Du;
constexpr NTSTATUS ST_END_OF_FILE_        = (NTSTATUS)0xC0000011u;
constexpr NTSTATUS ST_NO_MEMORY_          = (NTSTATUS)0xC0000017u;
constexpr NTSTATUS ST_ACCESS_DENIED_      = (NTSTATUS)0xC0000022u;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL_   = (NTSTATUS)0xC0000023u;
constexpr NTSTATUS ST_OBJ_NAME_NOT_FOUND_ = (NTSTATUS)0xC0000034u;
constexpr NTSTATUS ST_OBJ_NAME_COLLISION_ = (NTSTATUS)0xC0000035u;
constexpr NTSTATUS ST_OBJ_PATH_NOT_FOUND_ = (NTSTATUS)0xC000003Au;
constexpr NTSTATUS ST_INVALID_SID_        = (NTSTATUS)0xC0000078u;
constexpr NTSTATUS ST_LOG_FILE_FULL_      = (NTSTATUS)0xC0000188u;
constexpr NTSTATUS ST_EVENTLOG_CORRUPT_   = (NTSTATUS)0xC000018Eu;
constexpr NTSTATUS ST_BUFFER_OVERFLOW_    = (NTSTATUS)0x80000005u;
constexpr NTSTATUS ST_RPC_SERVER_UNAVAIL_ = (NTSTATUS)0xC0020017u;
constexpr NTSTATUS ST_RPC_NULL_REF_PTR_   = (NTSTATUS)0xC0030009u;

using SaveLastError = tt::KeepLastError;

constexpr ULONG OPERATION_API_VERSION_             = 1;
constexpr ULONG OPERATION_START_TRACE_CUR_THREAD_  = 0x1;
constexpr ULONG OPERATION_END_DISCARD_             = 0x1;

constexpr ULONG REG_NONE_     = 0;
constexpr ULONG REG_SZ_       = 1;
constexpr ULONG REG_BINARY_   = 3;
constexpr ULONG REG_MULTI_SZ_ = 7;

constexpr ULONG MAX_ETW_DATA_DESCS_ = 128; /* [MS-ETW] MAX_EVENT_DATA_DESCRIPTORS (evntprov.h) */

template <typename Fn>
static Fn lookup_api(const char *dll, const char *name)
{
    return reinterpret_cast<Fn>(tt_builtin_lookup(dll, name));
}

static NTSTATUS win32_to_ntstatus(DWORD err)
{
    switch (err) {
    case ERR_SUCCESS_:             return ST_SUCCESS_;
    case ERR_FILE_NOT_FOUND_:      return ST_OBJ_NAME_NOT_FOUND_;
    case ERR_PATH_NOT_FOUND_:      return ST_OBJ_PATH_NOT_FOUND_;
    case ERR_ACCESS_DENIED_:       return ST_ACCESS_DENIED_;
    case ERR_INVALID_HANDLE_:      return ST_INVALID_HANDLE_;
    case ERR_NOT_ENOUGH_MEMORY_:
    case ERR_OUTOFMEMORY_:         return ST_NO_MEMORY_;
    case ERR_HANDLE_EOF_:          return ST_END_OF_FILE_;
    case ERR_INVALID_PARAMETER_:   return ST_INVALID_PARAMETER_;
    case ERR_CALL_NOT_IMPL_:       return ST_NOT_IMPLEMENTED_;
    case ERR_INSUFFICIENT_BUFFER_: return ST_BUFFER_TOO_SMALL_;
    case ERR_MORE_DATA_:           return ST_BUFFER_OVERFLOW_;
    case ERR_ALREADY_EXISTS_:
    case ERR_FILE_EXISTS_:         return ST_OBJ_NAME_COLLISION_;
    case ERR_INVALID_SID_:         return ST_INVALID_SID_;
    case ERR_EVENTLOG_CORRUPT_:    return ST_EVENTLOG_CORRUPT_;
    case ERR_EVENTLOG_FULL_:       return ST_LOG_FILE_FULL_;
    case ERR_RPC_SERVER_UNAVAIL_:  return ST_RPC_SERVER_UNAVAIL_;
    case ERR_RPC_NULL_REF_PTR_:    return ST_RPC_NULL_REF_PTR_;
    default:                       return ST_UNSUCCESSFUL_;
    }
}

static bool copy_user_sid(const void *sid, std::vector<BYTE> &out, NTSTATUS *out_st)
{
    out.clear();
    if (!sid) return true;
    DWORD err = 0;
    if (!tt_sid_probe_copy(sid, out, &err)) {
        if (out_st) *out_st = (err == 998u) ? ST_ACCESS_VIOLATION_ : ST_INVALID_SID_;
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------ ABI-pinned Windows structs */

struct OPERATION_START_PARAMETERS_ {
    ULONG Version;
    ULONG OperationId;
    ULONG Flags;
};
static_assert(sizeof(OPERATION_START_PARAMETERS_) == 12, "OPERATION_START_PARAMETERS");

struct OPERATION_END_PARAMETERS_ {
    ULONG Version;
    ULONG OperationId;
    ULONG Flags;
};
static_assert(sizeof(OPERATION_END_PARAMETERS_) == 12, "OPERATION_END_PARAMETERS");

struct ANSI_STRING_ {
    USHORT Length;
    USHORT MaximumLength;
    char *Buffer;
};
static_assert(sizeof(ANSI_STRING_) == (TT_64 ? 16 : 8), "ANSI_STRING");

struct FILETIME_ {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};
static_assert(sizeof(FILETIME_) == 8, "FILETIME");

struct SYSTEMTIME_ {
    WORD wYear;
    WORD wMonth;
    WORD wDayOfWeek;
    WORD wDay;
    WORD wHour;
    WORD wMinute;
    WORD wSecond;
    WORD wMilliseconds;
};
static_assert(sizeof(SYSTEMTIME_) == 16, "SYSTEMTIME");

struct EVENT_DESCRIPTOR_ {
    USHORT Id;
    UCHAR Version;
    UCHAR Channel;
    UCHAR Level;
    UCHAR Opcode;
    USHORT Task;
    alignas(8) ULONGLONG Keyword;
};
static_assert(sizeof(EVENT_DESCRIPTOR_) == 16 && offsetof(EVENT_DESCRIPTOR_, Keyword) == 8, "EVENT_DESCRIPTOR");

struct EVENT_DATA_DESCRIPTOR_ {
    alignas(8) ULONGLONG Ptr;
    ULONG Size;
    ULONG Reserved;
};
static_assert(sizeof(EVENT_DATA_DESCRIPTOR_) == 16 && offsetof(EVENT_DATA_DESCRIPTOR_, Size) == 8, "EVENT_DATA_DESCRIPTOR");

struct ETW_EVENT_TRACE_HEADER_ {
    USHORT Size;
    USHORT FieldTypeFlags;
    ULONG Version;
    ULONG ThreadId;
    ULONG ProcessId;
    alignas(8) LONGLONG TimeStamp;
    GUID Guid;
    alignas(8) ULONG64 ProcessorTime;
};
static_assert(sizeof(ETW_EVENT_TRACE_HEADER_) == 48 && offsetof(ETW_EVENT_TRACE_HEADER_, TimeStamp) == 16, "EVENT_TRACE_HEADER");

struct ETW_EVENT_TRACE_ {
    ETW_EVENT_TRACE_HEADER_ Header;
    ULONG InstanceId;
    ULONG ParentInstanceId;
    GUID ParentGuid;
    void *MofData;
    ULONG MofLength;
    ULONG ClientContext;
};
static_assert(sizeof(ETW_EVENT_TRACE_) == 88, "EVENT_TRACE");

struct ETW_TZ_INFO_ {
    LONG Bias;
    WCHAR StandardName[32];
    WORD StandardDate[8];
    LONG StandardBias;
    WCHAR DaylightName[32];
    WORD DaylightDate[8];
    LONG DaylightBias;
};
static_assert(sizeof(ETW_TZ_INFO_) == 172, "TIME_ZONE_INFORMATION");

struct ETW_TRACE_LOGFILE_HEADER_ {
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
    ETW_TZ_INFO_ TimeZone;
    alignas(8) LONGLONG BootTime;
    alignas(8) LONGLONG PerfFreq;
    alignas(8) LONGLONG StartTime;
    ULONG ReservedFlags;
    ULONG BuffersLost;
};
static_assert(sizeof(ETW_TRACE_LOGFILE_HEADER_) == (TT_64 ? 280 : 272), "TRACE_LOGFILE_HEADER");

struct ETW_TRACE_LOGFILE_ {
    void *LogFileName;
    void *LoggerName;
    alignas(8) LONGLONG CurrentTime;
    ULONG BuffersRead;
    ULONG ProcessTraceMode;
    ETW_EVENT_TRACE_ CurrentEvent;
    ETW_TRACE_LOGFILE_HEADER_ LogfileHeader;
    void *BufferCallback;
    ULONG BufferSize;
    ULONG Filled;
    ULONG EventsLost;
    void *EventCallback;
    ULONG IsKernelTrace;
    void *Context;
};
static_assert(sizeof(ETW_TRACE_LOGFILE_) == (TT_64 ? 448 : 416), "EVENT_TRACE_LOGFILE");

struct WMI_GUID_INFO_ {
    ULONG InstanceCount;
    ULONG Reserved;
};
static_assert(sizeof(WMI_GUID_INFO_) == 8, "WMI_GUID_INFO");

struct RPC_SECURITY_DESCRIPTOR_ {
    BYTE *lpSecurityDescriptor;
    DWORD cbInSecurityDescriptor;
    DWORD cbOutSecurityDescriptor;
};
static_assert(sizeof(RPC_SECURITY_DESCRIPTOR_) == (TT_64 ? 16 : 12), "RPC_SECURITY_DESCRIPTOR");

struct RPC_SECURITY_ATTRIBUTES_ {
    DWORD nLength;
    RPC_SECURITY_DESCRIPTOR_ RpcSecurityDescriptor;
    BOOLEAN bInheritHandle;
};
static_assert(sizeof(RPC_SECURITY_ATTRIBUTES_) == (TT_64 ? 32 : 20), "RPC_SECURITY_ATTRIBUTES");

struct WIN32_SECURITY_ATTRIBUTES_ {
    DWORD nLength;
    void *lpSecurityDescriptor;
    BOOL bInheritHandle;
};
static_assert(sizeof(WIN32_SECURITY_ATTRIBUTES_) == (TT_64 ? 24 : 12), "SECURITY_ATTRIBUTES");

/* ------------------------------------------------------------------ safe string/struct probing */

static bool read_ansi_string(const ANSI_STRING_ *as, std::string &out, bool allow_null)
{
    out.clear();
    if (!as) return allow_null;
    if (!tt_mem_readable(as, sizeof(ANSI_STRING_))) return false;
    ANSI_STRING_ s;
    if (!tt_probe_peek_copy(&s, as, sizeof(s))) return false;
    if (s.Length == 0) return true;
    if (!s.Buffer || !tt_mem_readable(s.Buffer, s.Length)) return false;
    if (!tt::try_str_reset_resize(out, s.Length)) return false;
    if (!tt_probe_peek_copy(&out[0], s.Buffer, s.Length)) { out.clear(); return false; }
    while (!out.empty() && out.back() == '\0') out.pop_back();
    return true;
}

static bool read_unicode_string(const UNICODE_STRING *us, std::u16string &out, bool allow_null)
{
    out.clear();
    if (!us) return allow_null;
    if (!tt_mem_readable(us, sizeof(UNICODE_STRING))) return false;
    UNICODE_STRING u;
    if (!tt_probe_peek_copy(&u, us, sizeof(u))) return false;
    if (u.Length == 0) return true;
    if ((u.Length & 1u) != 0 || !u.Buffer) return false;
    if (!tt_peek_guest_wstr_n(u.Buffer, u.Length / sizeof(WCHAR), out)) return false;
    while (!out.empty() && out.back() == 0) out.pop_back();
    return true;
}

static LONG write_unicode_string(UNICODE_STRING *us, const std::u16string &src, bool include_nul_in_len)
{
    if (!us || !tt_mem_writable(us, sizeof(UNICODE_STRING))) return (LONG)ERR_INVALID_PARAMETER_;
    UNICODE_STRING u;
    if (!tt_probe_peek_copy(&u, us, sizeof(u))) return (LONG)ERR_INVALID_PARAMETER_;
    size_t cch_with_nul = src.size() + 1;
    size_t need_bytes = 0;
    if (!tt::checked_mul(cch_with_nul, sizeof(WCHAR), &need_bytes) || need_bytes > 0xFFFEu)
        return (LONG)ERR_MORE_DATA_;
    if (u.MaximumLength < need_bytes) return (LONG)ERR_MORE_DATA_;
    if (!u.Buffer || !tt_mem_writable(u.Buffer, need_bytes)) return (LONG)ERR_INVALID_PARAMETER_;
    if (!src.empty() && !tt_probe_poke_copy(u.Buffer, src.data(), src.size() * sizeof(WCHAR)))
        return (LONG)ERR_INVALID_PARAMETER_;
    WCHAR nul = 0;
    if (!tt_probe_poke_copy(reinterpret_cast<BYTE *>(u.Buffer) + src.size() * sizeof(WCHAR), &nul, sizeof(WCHAR)))
        return (LONG)ERR_INVALID_PARAMETER_;
    u.Length = static_cast<USHORT>(include_nul_in_len ? need_bytes : (src.size() * sizeof(WCHAR)));
    if (!tt_probe_poke_copy(us, &u, sizeof(u))) return (LONG)ERR_INVALID_PARAMETER_;
    return (LONG)ERR_SUCCESS_;
}

/* ================================================================== 1. OperationRecorder & RegDeleteKeyTransactedA */

struct OpRecord {
    ULONG id;
    DWORD tid;
    ULONG flags;
    LONGLONG start_qpc;
};
static pthread_mutex_t op_lock = PTHREAD_MUTEX_INITIALIZER;
struct OpTable {
    OpRecord *data = nullptr;
    size_t size = 0;
    size_t cap = 0;
    bool push(const OpRecord &rec)
    {
        if (size == cap) {
            size_t next = cap ? (cap + cap / 2) : 16;
            size_t bytes = 0;
            if (next < size + 1) next = size + 1;
            if (!tt::checked_mul(next, sizeof(OpRecord), &bytes)) return false;
            OpRecord *q = static_cast<OpRecord *>(realloc(data, bytes));
            if (!q) return false;
            data = q;
            cap = next;
        }
        data[size++] = rec;
        return true;
    }
    void erase_at(size_t idx)
    {
        if (idx + 1 < size) memmove(data + idx, data + idx + 1, (size - idx - 1) * sizeof(OpRecord));
        size--;
    }
};
static OpTable active_ops;

static LONGLONG query_qpc_now()
{
    typedef BOOL (WINAPI *qpc_t)(LONGLONG *);
    auto qpc = lookup_api<qpc_t>("kernel32", "QueryPerformanceCounter");
    LONGLONG v = 0;
    if (qpc) qpc(&v);
    return v;
}

static DWORD current_tid()
{
    typedef DWORD (WINAPI *gtid_t)(void);
    auto gtid = lookup_api<gtid_t>("kernel32", "GetCurrentThreadId");
    return gtid ? gtid() : 0;
}

/* ================================================================== 2. PerfReg helpers */

static int perf_hkey_kind(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
#if TT_64
    uint64_t hi = (uint64_t)v >> 32;
    if (hi != 0 && hi != 0xFFFFFFFFull) return 0;
#endif
    uint32_t lo = (uint32_t)v;
    if (lo == 0x80000004u) return 1; /* HKEY_PERFORMANCE_DATA */
    if (lo == 0x80000050u) return 2; /* HKEY_PERFORMANCE_TEXT */
    if (lo == 0x80000060u) return 3; /* HKEY_PERFORMANCE_NLSTEXT */
    return 0;
}

static std::vector<BYTE> perf_query_payload(const char16_t *name, DWORD *out_type)
{
    std::vector<BYTE> raw = tt_perf_key_value(name, out_type);
    if (*out_type == REG_MULTI_SZ_) {
        std::vector<BYTE> wide(raw.size() * sizeof(WCHAR), 0);
        for (size_t i = 0; i < raw.size(); i++) {
            WCHAR wc = raw[i];
            memcpy(wide.data() + i * sizeof(WCHAR), &wc, sizeof(WCHAR));
        }
        return wide;
    }
    return raw;
}

/* ================================================================== 2b. WMI Trace Cursor Table */

constexpr ULONG WMI_BUFFER_HDR_SIZE_ = 0x48u; /* sizeof(WMI_BUFFER_HEADER) */
constexpr ULONGLONG INVALID_TRACE_HANDLE_ = ~0ULL;
constexpr size_t ETL_EVENT_BUF_BYTES_ = 65536u; /* ETW_EVENT_TRACE_HEADER_.Size is USHORT (<= 65535) */

struct TraceCursorSlot {
    ULONG buf_size = 65536;
    ULONG first_offset = WMI_BUFFER_HDR_SIZE_;
    uint64_t cursor_pos = WMI_BUFFER_HDR_SIZE_;
    LONGLONG perf_freq = 10000000LL;
    LONGLONG start_time = 0;
    int etl_fd = -1;
    uint64_t etl_size = 0;
    BYTE *event_buf = nullptr; /* Guest Win32 heap allocation (64 KiB streaming window) */
    pthread_mutex_t io_lock = PTHREAD_MUTEX_INITIALIZER;
    ~TraceCursorSlot()
    {
        if (etl_fd >= 0) close(etl_fd);
        if (event_buf) tt_heap_free(event_buf);
        pthread_mutex_destroy(&io_lock);
    }
};

static pthread_mutex_t cursor_lock = PTHREAD_MUTEX_INITIALIZER;
struct TraceCursorEntry {
    uint64_t handle;
    std::shared_ptr<TraceCursorSlot> *sp;
};
struct TraceCursorTable {
    TraceCursorEntry *data = nullptr;
    size_t size = 0;
    size_t cap = 0;
    bool contains(uint64_t h) const
    {
        for (size_t i = 0; i < size; i++) if (data[i].handle == h) return true;
        return false;
    }
    bool insert(uint64_t h, std::shared_ptr<TraceCursorSlot> slot)
    {
        auto *sp = new (std::nothrow) std::shared_ptr<TraceCursorSlot>(std::move(slot));
        if (!sp) return false;
        if (size == cap) {
            size_t next = cap ? (cap + cap / 2) : 16;
            size_t bytes = 0;
            if (next < size + 1) next = size + 1;
            if (!tt::checked_mul(next, sizeof(TraceCursorEntry), &bytes)) { delete sp; return false; }
            auto *q = static_cast<TraceCursorEntry *>(realloc(data, bytes));
            if (!q) { delete sp; return false; }
            data = q;
            cap = next;
        }
        data[size++] = { h, sp };
        return true;
    }
    std::shared_ptr<TraceCursorSlot> find(uint64_t h) const
    {
        for (size_t i = 0; i < size; i++) if (data[i].handle == h) return *data[i].sp;
        return {};
    }
    bool take(uint64_t h, std::shared_ptr<TraceCursorSlot> &out)
    {
        for (size_t i = 0; i < size; i++) {
            if (data[i].handle == h) {
                out = std::move(*data[i].sp);
                delete data[i].sp;
                if (i + 1 < size) data[i] = data[size - 1];
                size--;
                return true;
            }
        }
        return false;
    }
};
static TraceCursorTable trace_cursors;
static uint64_t cursor_handle_seq = 1;

static std::shared_ptr<TraceCursorSlot> find_cursor(ULONGLONG h)
{
    if (h == 0 || h == INVALID_TRACE_HANDLE_) return {};
    tt::ScopedLock l(cursor_lock);
    return trace_cursors.find(h);
}

static bool open_etl_file_if_present(const WCHAR *path, int *out_fd, uint64_t *out_size)
{
    *out_fd = -1;
    *out_size = 0;
    if (!path) return false;
    size_t plen = 0, pbytes = 0;
    if (!tt_peek_len(path, &plen) || plen == 0 || !tt::checked_mul(plen, sizeof(WCHAR), &pbytes))
        return false;
    tt::TryBuf wbuf;
    uint8_t chunk[512];
    size_t done = 0;
    while (done < pbytes) {
        size_t take = std::min(sizeof(chunk), pbytes - done);
        if (!tt_peek_copy(chunk, reinterpret_cast<const uint8_t *>(path) + done, take) ||
            !wbuf.append(chunk, take))
            return false;
        done += take;
    }
    tt::TryBuf u8;
    if (!tt_u16_to_utf8_trybuf(reinterpret_cast<const WCHAR *>(wbuf.data()), plen, u8)) return false;
    char *upath = tt_win_to_unix(u8.data());
    if (!upath) return false;
    struct stat st{};
    int fd = tt_open_regular_ro(upath, &st);
    free(upath);
    if (fd < 0) return false;
    if (st.st_size <= 0) {
        close(fd);
        return false;
    }
    *out_fd = fd;
    *out_size = (uint64_t)st.st_size;
    return true;
}

static ULONG parse_event_from_buffer(const BYTE *buf, ULONG buf_size, ULONG offset, ETW_EVENT_TRACE_ *out_ev, ULONG *out_event_size)
{
    if (!buf || !out_ev) return ERR_INVALID_PARAMETER_;
    if (offset > buf_size || buf_size - offset < sizeof(ETW_EVENT_TRACE_HEADER_))
        return ERR_MORE_DATA_;

    ETW_EVENT_TRACE_HEADER_ hdr{};
    if (!tt_probe_peek_copy(&hdr, buf + offset, sizeof(hdr))) return ERR_INVALID_PARAMETER_;
    if (hdr.Size < sizeof(ETW_EVENT_TRACE_HEADER_)) return ERR_INVALID_DATA_;
    if ((ULONG)hdr.Size > buf_size - offset) return ERR_MORE_DATA_;

    ETW_EVENT_TRACE_ ev{};
    ev.Header = hdr;
    ev.MofLength = (ULONG)hdr.Size - (ULONG)sizeof(ETW_EVENT_TRACE_HEADER_);
    ev.MofData = ev.MofLength ? const_cast<BYTE *>(buf + offset + sizeof(ETW_EVENT_TRACE_HEADER_)) : nullptr;
    if (!tt_probe_poke_copy(out_ev, &ev, sizeof(ev))) return ERR_INVALID_PARAMETER_;
    if (out_event_size) *out_event_size = hdr.Size;
    return ERR_SUCCESS_;
}

/* ================================================================== 3. WMI block handle validator */

static bool wmi_handle_is_valid(HANDLE h)
{
    if (!h) return false;
    typedef ULONG (WINAPI *qgi_t)(HANDLE, WMI_GUID_INFO_ *);
    auto qgi = lookup_api<qgi_t>("advapi32", "WmiQueryGuidInformation");
    if (!qgi) return false;
    WMI_GUID_INFO_ info{};
    return qgi(h, &info) == ERR_SUCCESS_;
}

/* ================================================================== 6. Idle Task Registry */

struct IdleTaskSlot {
    DWORD task_id = 0;
    HANDLE own_start_ev = nullptr;
    HANDLE caller_start_ev = nullptr;
    HANDLE caller_stop_ev = nullptr;
};
struct IdleTaskEntry {
    HANDLE handle;
    IdleTaskSlot slot;
};
struct IdleTaskTable {
    IdleTaskEntry *data = nullptr;
    size_t size = 0;
    size_t cap = 0;
    bool contains(HANDLE h) const
    {
        for (size_t i = 0; i < size; i++) if (data[i].handle == h) return true;
        return false;
    }
    bool insert(HANDLE h, const IdleTaskSlot &s)
    {
        if (size == cap) {
            size_t next = cap ? (cap + cap / 2) : 16;
            size_t bytes = 0;
            if (next < size + 1) next = size + 1;
            if (!tt::checked_mul(next, sizeof(IdleTaskEntry), &bytes)) return false;
            auto *q = static_cast<IdleTaskEntry *>(realloc(data, bytes));
            if (!q) return false;
            data = q;
            cap = next;
        }
        data[size++] = { h, s };
        return true;
    }
    bool erase(HANDLE h, HANDLE *own_ev_out)
    {
        for (size_t i = 0; i < size; i++) {
            if (data[i].handle == h) {
                if (own_ev_out) *own_ev_out = data[i].slot.own_start_ev;
                if (i + 1 < size) data[i] = data[size - 1];
                size--;
                return true;
            }
        }
        return false;
    }
};
static pthread_mutex_t idle_lock = PTHREAD_MUTEX_INITIALIZER;
static IdleTaskTable idle_tasks;
static uintptr_t idle_handle_seq = 1;

} /* anonymous namespace */

/* ==================================================================
 * Family 1: Documented (3)
 * ================================================================== */

static WINAPI BOOL tt_OperationStart(OPERATION_START_PARAMETERS_ *params)
{
    OPERATION_START_PARAMETERS_ p{};
    if (!params || !tt_mem_readable(params, sizeof(OPERATION_START_PARAMETERS_)) ||
        !tt_probe_peek_copy(&p, params, sizeof(p))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (p.Version != OPERATION_API_VERSION_) {
        tt_set_last_error(ERR_REVISION_MISMATCH_);
        return FALSE;
    }
    if ((p.Flags & ~OPERATION_START_TRACE_CUR_THREAD_) != 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    DWORD tid = (p.Flags & OPERATION_START_TRACE_CUR_THREAD_) ? current_tid() : 0;
    LONGLONG now = query_qpc_now();
    bool oom = false;
    {
        tt::ScopedLock l(op_lock);
        bool updated = false;
        for (size_t i = 0; i < active_ops.size; i++) {
            OpRecord &rec = active_ops.data[i];
            if (rec.id == p.OperationId && rec.tid == tid) {
                rec.flags = p.Flags;
                rec.start_qpc = now;
                updated = true;
                break;
            }
        }
        if (!updated) {
            if (!active_ops.push({ p.OperationId, tid, p.Flags, now })) oom = true;
        }
    }
    if (oom) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_OperationEnd(OPERATION_END_PARAMETERS_ *params)
{
    OPERATION_END_PARAMETERS_ p{};
    if (!params || !tt_mem_readable(params, sizeof(OPERATION_END_PARAMETERS_)) ||
        !tt_probe_peek_copy(&p, params, sizeof(p))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (p.Version != OPERATION_API_VERSION_) {
        tt_set_last_error(ERR_REVISION_MISMATCH_);
        return FALSE;
    }
    if ((p.Flags & ~OPERATION_END_DISCARD_) != 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    DWORD tid = current_tid();
    {
        tt::ScopedLock l(op_lock);
        for (size_t i = 0; i < active_ops.size; i++) {
            if (active_ops.data[i].id == p.OperationId && (active_ops.data[i].tid == 0 || active_ops.data[i].tid == tid)) {
                active_ops.erase_at(i);
                break;
            }
        }
    }
    return TRUE;
}

static WINAPI LONG tt_RegDeleteKeyTransactedA(
    HANDLE hKey, LPCSTR lpSubKey, DWORD samDesired, DWORD Reserved, HANDLE hTransaction, void *pExtendedParameter)
{
    (void)hTransaction;
    if (Reserved != 0 || pExtendedParameter != nullptr) return (LONG)ERR_INVALID_PARAMETER_;
    if (lpSubKey) {
        size_t slen = 0;
        if (!tt_peek_len(lpSubKey, &slen)) return (LONG)ERR_INVALID_PARAMETER_;
    }
    typedef LONG (WINAPI *rdka_t)(HANDLE, LPCSTR, DWORD, DWORD);
    auto fn = lookup_api<rdka_t>("advapi32", "RegDeleteKeyExA");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(hKey, lpSubKey, samDesired, Reserved);
}

/* ==================================================================
 * Family 2: P1-6 ETW / PerfReg / WMI Trace Cursor (13)
 * ================================================================== */

static ULONG write_scenario_common(
    ULONGLONG reg_handle, const EVENT_DESCRIPTOR_ *desc, ULONG count, EVENT_DATA_DESCRIPTOR_ *data)
{
    if (!desc || !tt_mem_readable(desc, sizeof(EVENT_DESCRIPTOR_))) return ERR_INVALID_PARAMETER_;
    if (count > MAX_ETW_DATA_DESCS_) return ERR_INVALID_PARAMETER_;
    if (count > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)count, sizeof(EVENT_DATA_DESCRIPTOR_), &bytes) ||
            !data || !tt_mem_readable(data, bytes))
            return ERR_INVALID_PARAMETER_;
    }
    typedef ULONG (WINAPI *ew_t)(ULONGLONG, const EVENT_DESCRIPTOR_ *, ULONG, EVENT_DATA_DESCRIPTOR_ *);
    auto fn = lookup_api<ew_t>("advapi32", "EventWrite");
    if (!fn) return ERR_CALL_NOT_IMPL_;
    return fn(reg_handle, desc, count, data);
}

static WINAPI ULONG tt_EventWriteStartScenario(
    ULONGLONG reg_handle, const EVENT_DESCRIPTOR_ *desc, ULONG count, EVENT_DATA_DESCRIPTOR_ *data)
{
    return write_scenario_common(reg_handle, desc, count, data);
}

static WINAPI ULONG tt_EventWriteEndScenario(
    ULONGLONG reg_handle, const EVENT_DESCRIPTOR_ *desc, ULONG count, EVENT_DATA_DESCRIPTOR_ *data)
{
    return write_scenario_common(reg_handle, desc, count, data);
}

static WINAPI LONG tt_PerfRegCloseKey(HANDLE *phKey)
{
    if (!phKey) return (LONG)ERR_INVALID_PARAMETER_;
    /* Accept direct predefined performance key handles as well as PHKEY (MS-RRP style). */
    if (perf_hkey_kind(reinterpret_cast<HANDLE>(phKey))) return (LONG)ERR_SUCCESS_;
    HANDLE h = nullptr;
    if (!tt_mem_writable(phKey, sizeof(HANDLE)) || !tt_probe_peek_copy(&h, phKey, sizeof(h)))
        return (LONG)ERR_INVALID_HANDLE_;
    if (!h) return (LONG)ERR_INVALID_HANDLE_;
    if (perf_hkey_kind(h)) {
        HANDLE zero = nullptr;
        if (!tt_probe_poke_copy(phKey, &zero, sizeof(zero))) return (LONG)ERR_INVALID_HANDLE_;
        return (LONG)ERR_SUCCESS_;
    }
    typedef LONG (WINAPI *rck_t)(HANDLE);
    auto fn = lookup_api<rck_t>("advapi32", "RegCloseKey");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    LONG r = fn(h);
    if (r == (LONG)ERR_SUCCESS_) {
        HANDLE zero = nullptr;
        if (!tt_probe_poke_copy(phKey, &zero, sizeof(zero))) return (LONG)ERR_INVALID_HANDLE_;
    }
    return r;
}

static WINAPI LONG tt_PerfRegEnumKey(
    HANDLE hKey, DWORD dwIndex, UNICODE_STRING *lpName, DWORD *lpReserved,
    UNICODE_STRING *lpClass, FILETIME_ *lpftLastWriteTime)
{
    (void)lpReserved;
    if (!lpName || !tt_mem_writable(lpName, sizeof(UNICODE_STRING))) return (LONG)ERR_INVALID_PARAMETER_;
    if (lpftLastWriteTime && !tt_mem_writable(lpftLastWriteTime, sizeof(FILETIME_)))
        return (LONG)ERR_INVALID_PARAMETER_;

    if (perf_hkey_kind(hKey)) {
        /* Performance data pseudo-keys expose values only, never subkeys. */
        return (LONG)ERR_NO_MORE_ITEMS_;
    }

    if (!lpClass && !lpftLastWriteTime) {
        std::vector<std::u16string> names;
        LONG r = tt_reg_list_keys(hKey, names);
        if (r != (LONG)ERR_SUCCESS_) return r;
        if (dwIndex >= names.size()) return (LONG)ERR_NO_MORE_ITEMS_;
        return write_unicode_string(lpName, names[dwIndex], true);
    }

    typedef LONG (WINAPI *rekw_t)(HANDLE, DWORD, LPWSTR, DWORD *, DWORD *, LPWSTR, DWORD *, void *);
    auto fn = lookup_api<rekw_t>("advapi32", "RegEnumKeyExW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;

    std::vector<WCHAR> name_buf(260, 0);
    std::vector<WCHAR> cls_buf(lpClass ? 260 : 0, 0);
    DWORD name_cch = 0, cls_cch = 0;
    FILETIME_ ft{};
    LONG r = (LONG)ERR_MORE_DATA_;
    for (;;) {
        name_cch = (DWORD)name_buf.size();
        cls_cch = (DWORD)cls_buf.size();
        r = fn(hKey, dwIndex, name_buf.data(), &name_cch, nullptr,
               lpClass ? cls_buf.data() : nullptr, lpClass ? &cls_cch : nullptr,
               lpftLastWriteTime ? &ft : nullptr);
        if (r != (LONG)ERR_MORE_DATA_) break;
        size_t next_name = name_buf.size() * 2;
        if (next_name > UINT32_MAX || !tt::try_vec_grow(name_buf, next_name))
            return (LONG)ERR_NOT_ENOUGH_MEMORY_;
        name_buf.resize(next_name, 0);
        if (lpClass) {
            size_t next_cls = cls_buf.size() * 2;
            if (next_cls > UINT32_MAX || !tt::try_vec_grow(cls_buf, next_cls))
                return (LONG)ERR_NOT_ENOUGH_MEMORY_;
            cls_buf.resize(next_cls, 0);
        }
    }
    if (r != (LONG)ERR_SUCCESS_) return r;

    std::u16string wname(reinterpret_cast<const char16_t *>(name_buf.data()), name_cch);
    LONG wr = write_unicode_string(lpName, wname, true);
    if (wr != (LONG)ERR_SUCCESS_) return wr;
    if (lpClass) {
        std::u16string wcls(reinterpret_cast<const char16_t *>(cls_buf.data()), cls_cch);
        wr = write_unicode_string(lpClass, wcls, true);
        if (wr != (LONG)ERR_SUCCESS_) return wr;
    }
    if (lpftLastWriteTime && !tt_probe_poke_copy(lpftLastWriteTime, &ft, sizeof(ft)))
        return (LONG)ERR_INVALID_PARAMETER_;
    return (LONG)ERR_SUCCESS_;
}

static WINAPI LONG tt_PerfRegQueryValue(
    HANDLE hKey, UNICODE_STRING *lpValueName, DWORD *lpReserved,
    DWORD *lpType, BYTE *lpData, DWORD *lpcbData, DWORD *lpcbLen)
{
    (void)lpReserved;
    SaveLastError save_le;
    if (lpData && !lpcbData) return (LONG)ERR_INVALID_PARAMETER_;
    if (lpType && !tt_mem_writable(lpType, sizeof(DWORD))) return (LONG)ERR_INVALID_PARAMETER_;
    if (lpcbData && !tt_mem_writable(lpcbData, sizeof(DWORD))) return (LONG)ERR_INVALID_PARAMETER_;
    if (lpcbLen && !tt_mem_writable(lpcbLen, sizeof(DWORD))) return (LONG)ERR_INVALID_PARAMETER_;

    std::u16string vname;
    if (!read_unicode_string(lpValueName, vname, true)) return (LONG)ERR_INVALID_PARAMETER_;

    int pk = perf_hkey_kind(hKey);
    if (pk != 0) {
        if (!lpcbData) return (LONG)ERR_INVALID_PARAMETER_;
        DWORD avail = 0;
        if (!tt_probe_peek_copy(&avail, lpcbData, sizeof(avail))) return (LONG)ERR_INVALID_PARAMETER_;
        if (lpData && avail > 0 && !tt_mem_writable(lpData, avail)) return (LONG)ERR_INVALID_PARAMETER_;

        DWORD vtype = REG_BINARY_;
        std::vector<BYTE> payload = perf_query_payload(vname.c_str(), &vtype);
        DWORD need = (DWORD)payload.size();
        if (lpType && !tt_probe_poke_copy(lpType, &vtype, sizeof(vtype))) return (LONG)ERR_INVALID_PARAMETER_;
        if (!lpData || avail < need) {
            if (!tt_probe_poke_copy(lpcbData, &need, sizeof(need))) return (LONG)ERR_INVALID_PARAMETER_;
            if (lpcbLen) {
                DWORD z = 0;
                if (!tt_probe_poke_copy(lpcbLen, &z, sizeof(z))) return (LONG)ERR_INVALID_PARAMETER_;
            }
            return (LONG)ERR_MORE_DATA_;
        }
        if (need && !tt_probe_poke_copy(lpData, payload.data(), need)) return (LONG)ERR_INVALID_PARAMETER_;
        if (!tt_probe_poke_copy(lpcbData, &need, sizeof(need))) return (LONG)ERR_INVALID_PARAMETER_;
        if (lpcbLen && !tt_probe_poke_copy(lpcbLen, &need, sizeof(need))) return (LONG)ERR_INVALID_PARAMETER_;
        return (LONG)ERR_SUCCESS_;
    }

    DWORD cb = 0;
    if (lpcbData) {
        if (!tt_probe_peek_copy(&cb, lpcbData, sizeof(cb))) return (LONG)ERR_INVALID_PARAMETER_;
        if (lpData && cb > 0 && !tt_mem_writable(lpData, cb)) return (LONG)ERR_INVALID_PARAMETER_;
    }

    typedef LONG (WINAPI *rqvw_t)(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
    auto fn = lookup_api<rqvw_t>("advapi32", "RegQueryValueExW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    DWORD ty = 0;
    LONG r = fn(hKey, reinterpret_cast<LPCWSTR>(vname.c_str()), nullptr,
                lpType ? &ty : nullptr, lpData, lpcbData ? &cb : nullptr);
    if (lpType && (r == (LONG)ERR_SUCCESS_ || r == (LONG)ERR_MORE_DATA_) &&
        !tt_probe_poke_copy(lpType, &ty, sizeof(ty)))
        return (LONG)ERR_INVALID_PARAMETER_;
    if (lpcbData && !tt_probe_poke_copy(lpcbData, &cb, sizeof(cb)))
        return (LONG)ERR_INVALID_PARAMETER_;
    if (lpcbLen) {
        DWORD out_len = (r == (LONG)ERR_SUCCESS_ && lpData) ? cb : 0;
        if (!tt_probe_poke_copy(lpcbLen, &out_len, sizeof(out_len)))
            return (LONG)ERR_INVALID_PARAMETER_;
    }
    return r;
}

static WINAPI LONG tt_PerfRegEnumValue(
    HANDLE hKey, DWORD dwIndex, UNICODE_STRING *lpValueName, DWORD *lpReserved,
    DWORD *lpType, BYTE *lpData, DWORD *lpcbData, DWORD *lpcbLen)
{
    (void)lpReserved;
    SaveLastError save_le;
    if (lpData && !lpcbData) return (LONG)ERR_INVALID_PARAMETER_;
    if (!lpValueName || !tt_mem_writable(lpValueName, sizeof(UNICODE_STRING)))
        return (LONG)ERR_INVALID_PARAMETER_;
    if (lpType && !tt_mem_writable(lpType, sizeof(DWORD))) return (LONG)ERR_INVALID_PARAMETER_;
    if (lpcbData && !tt_mem_writable(lpcbData, sizeof(DWORD))) return (LONG)ERR_INVALID_PARAMETER_;
    if (lpcbLen && !tt_mem_writable(lpcbLen, sizeof(DWORD))) return (LONG)ERR_INVALID_PARAMETER_;

    int pk = perf_hkey_kind(hKey);
    if (pk != 0) {
        if (pk == 1) {
            if (dwIndex > 0) return (LONG)ERR_NO_MORE_ITEMS_;
            LONG wr = write_unicode_string(lpValueName, u"Global", true);
            if (wr != (LONG)ERR_SUCCESS_) return wr;
            if (lpType || lpData || lpcbData) {
                UNICODE_STRING vn{};
                std::u16string g = u"Global";
                vn.Length = (USHORT)(g.size() * sizeof(WCHAR));
                vn.MaximumLength = (USHORT)((g.size() + 1) * sizeof(WCHAR));
                vn.Buffer = reinterpret_cast<WCHAR *>(const_cast<char16_t *>(g.c_str()));
                if (!lpcbData) {
                    if (lpType) {
                        DWORD ty = REG_BINARY_;
                        if (!tt_probe_poke_copy(lpType, &ty, sizeof(ty))) return (LONG)ERR_INVALID_PARAMETER_;
                    }
                    if (lpcbLen) {
                        DWORD z = 0;
                        if (!tt_probe_poke_copy(lpcbLen, &z, sizeof(z))) return (LONG)ERR_INVALID_PARAMETER_;
                    }
                    return (LONG)ERR_SUCCESS_;
                }
                return tt_PerfRegQueryValue(hKey, &vn, nullptr, lpType, lpData, lpcbData, lpcbLen);
            }
            if (lpcbLen) {
                DWORD z = 0;
                if (!tt_probe_poke_copy(lpcbLen, &z, sizeof(z))) return (LONG)ERR_INVALID_PARAMETER_;
            }
            return (LONG)ERR_SUCCESS_;
        } else {
            if (dwIndex > 1) return (LONG)ERR_NO_MORE_ITEMS_;
            std::u16string vname = (dwIndex == 0) ? u"Counter" : u"Help";
            LONG wr = write_unicode_string(lpValueName, vname, true);
            if (wr != (LONG)ERR_SUCCESS_) return wr;
            if (lpType) {
                DWORD ty = REG_MULTI_SZ_;
                if (!tt_probe_poke_copy(lpType, &ty, sizeof(ty))) return (LONG)ERR_INVALID_PARAMETER_;
            }
            if (lpcbData) {
                UNICODE_STRING vn{};
                vn.Length = (USHORT)(vname.size() * sizeof(WCHAR));
                vn.MaximumLength = (USHORT)((vname.size() + 1) * sizeof(WCHAR));
                vn.Buffer = reinterpret_cast<WCHAR *>(const_cast<char16_t *>(vname.c_str()));
                return tt_PerfRegQueryValue(hKey, &vn, nullptr, lpType, lpData, lpcbData, lpcbLen);
            }
            if (lpcbLen) {
                DWORD z = 0;
                if (!tt_probe_poke_copy(lpcbLen, &z, sizeof(z))) return (LONG)ERR_INVALID_PARAMETER_;
            }
            return (LONG)ERR_SUCCESS_;
        }
    }

    DWORD avail = 0;
    if (lpcbData) {
        if (!tt_probe_peek_copy(&avail, lpcbData, sizeof(avail))) return (LONG)ERR_INVALID_PARAMETER_;
        if (lpData && avail > 0 && !tt_mem_writable(lpData, avail)) return (LONG)ERR_INVALID_PARAMETER_;
    }

    std::vector<tt_reg_item> items;
    LONG r = tt_reg_list_values(hKey, items);
    if (r != (LONG)ERR_SUCCESS_) return r;
    if (dwIndex >= items.size()) {
        if (lpType) {
            DWORD z = 0;
            if (!tt_probe_poke_copy(lpType, &z, sizeof(z))) return (LONG)ERR_INVALID_PARAMETER_;
        }
        return (LONG)ERR_NO_MORE_ITEMS_;
    }
    const tt_reg_item &it = items[dwIndex];
    DWORD ty = it.type;
    DWORD need = (DWORD)it.data.size();
    if (lpData && avail < need) {
        if (lpType && !tt_probe_poke_copy(lpType, &ty, sizeof(ty))) return (LONG)ERR_INVALID_PARAMETER_;
        if (!tt_probe_poke_copy(lpcbData, &need, sizeof(need))) return (LONG)ERR_INVALID_PARAMETER_;
        if (lpcbLen) {
            DWORD z = 0;
            if (!tt_probe_poke_copy(lpcbLen, &z, sizeof(z))) return (LONG)ERR_INVALID_PARAMETER_;
        }
        return (LONG)ERR_MORE_DATA_;
    }
    LONG wr = write_unicode_string(lpValueName, it.name, true);
    if (wr != (LONG)ERR_SUCCESS_) return wr;
    if (lpData && need > 0 && !tt_probe_poke_copy(lpData, it.data.data(), need))
        return (LONG)ERR_INVALID_PARAMETER_;
    if (lpType && !tt_probe_poke_copy(lpType, &ty, sizeof(ty))) return (LONG)ERR_INVALID_PARAMETER_;
    if (lpcbData && !tt_probe_poke_copy(lpcbData, &need, sizeof(need))) return (LONG)ERR_INVALID_PARAMETER_;
    if (lpcbLen) {
        DWORD out_len = lpData ? need : 0;
        if (!tt_probe_poke_copy(lpcbLen, &out_len, sizeof(out_len))) return (LONG)ERR_INVALID_PARAMETER_;
    }
    return (LONG)ERR_SUCCESS_;
}

static LONG write_optional_class_string(UNICODE_STRING *lpClass, const std::u16string &wcls)
{
    if (!lpClass) return (LONG)ERR_SUCCESS_;
    if (!tt_mem_writable(lpClass, sizeof(UNICODE_STRING))) return (LONG)ERR_INVALID_PARAMETER_;
    if (wcls.empty()) {
        UNICODE_STRING u{};
        if (!tt_probe_peek_copy(&u, lpClass, sizeof(u))) return (LONG)ERR_INVALID_PARAMETER_;
        if (u.MaximumLength < sizeof(WCHAR)) {
            u.Length = 0;
            if (!tt_probe_poke_copy(lpClass, &u, sizeof(u))) return (LONG)ERR_INVALID_PARAMETER_;
            return (LONG)ERR_SUCCESS_;
        }
        return write_unicode_string(lpClass, u"", false);
    }
    return write_unicode_string(lpClass, wcls, true);
}

static WINAPI LONG tt_PerfRegQueryInfoKey(
    HANDLE hKey, UNICODE_STRING *lpClass, DWORD *lpReserved,
    DWORD *lpcSubKeys, DWORD *lpcbMaxSubKeyLen, DWORD *lpcbMaxClassLen,
    DWORD *lpcValues, DWORD *lpcbMaxValueNameLen, DWORD *lpcbMaxValueLen,
    DWORD *lpcbSecurityDescriptor, FILETIME_ *lpftLastWriteTime)
{
    (void)lpReserved;
    SaveLastError save_le;
    auto probe_opt_dw = [](DWORD *p) -> bool { return !p || tt_mem_writable(p, sizeof(DWORD)); };
    if (!probe_opt_dw(lpcSubKeys) || !probe_opt_dw(lpcbMaxSubKeyLen) || !probe_opt_dw(lpcbMaxClassLen) ||
        !probe_opt_dw(lpcValues) || !probe_opt_dw(lpcbMaxValueNameLen) || !probe_opt_dw(lpcbMaxValueLen) ||
        !probe_opt_dw(lpcbSecurityDescriptor))
        return (LONG)ERR_INVALID_PARAMETER_;
    if (lpftLastWriteTime && !tt_mem_writable(lpftLastWriteTime, sizeof(FILETIME_)))
        return (LONG)ERR_INVALID_PARAMETER_;

    auto set_dw = [](DWORD *p, DWORD v) -> bool { return !p || tt_probe_poke_copy(p, &v, sizeof(v)); };

    int pk = perf_hkey_kind(hKey);
    if (pk != 0) {
        LONG wr = write_optional_class_string(lpClass, u"");
        if (wr != (LONG)ERR_SUCCESS_) return wr;
        if (!set_dw(lpcSubKeys, 0) || !set_dw(lpcbMaxSubKeyLen, 0) || !set_dw(lpcbMaxClassLen, 0))
            return (LONG)ERR_INVALID_PARAMETER_;
        if (pk == 1) {
            DWORD vt = 0;
            std::vector<BYTE> blk = perf_query_payload(u"Global", &vt);
            if (!set_dw(lpcValues, 1) ||
                !set_dw(lpcbMaxValueNameLen, 6) || /* WCHAR count for "Global" per [MS-RRP] */
                !set_dw(lpcbMaxValueLen, (DWORD)blk.size()))
                return (LONG)ERR_INVALID_PARAMETER_;
        } else {
            DWORD vt = 0;
            std::vector<BYTE> cnt = perf_query_payload(u"Counter", &vt);
            std::vector<BYTE> hlp = perf_query_payload(u"Help", &vt);
            if (!set_dw(lpcValues, 2) ||
                !set_dw(lpcbMaxValueNameLen, 7) || /* WCHAR count for "Counter" per [MS-RRP] */
                !set_dw(lpcbMaxValueLen, (DWORD)(cnt.size() > hlp.size() ? cnt.size() : hlp.size())))
                return (LONG)ERR_INVALID_PARAMETER_;
        }
        if (!set_dw(lpcbSecurityDescriptor, 0)) return (LONG)ERR_INVALID_PARAMETER_;
        if (lpftLastWriteTime) {
            FILETIME_ ft{};
            typedef void (WINAPI *gsft_t)(FILETIME_ *);
            if (auto gsft = lookup_api<gsft_t>("kernel32", "GetSystemTimeAsFileTime")) gsft(&ft);
            if (!tt_probe_poke_copy(lpftLastWriteTime, &ft, sizeof(ft))) return (LONG)ERR_INVALID_PARAMETER_;
        }
        return (LONG)ERR_SUCCESS_;
    }

    typedef LONG (WINAPI *rqik_t)(HANDLE, LPWSTR, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, void *);
    auto fn = lookup_api<rqik_t>("advapi32", "RegQueryInfoKeyW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;

    WCHAR cls_buf[260] = {};
    DWORD cls_cch = 260;
    DWORD nsub = 0, maxsub = 0, maxcls = 0, nval = 0, maxvn = 0, maxvd = 0, sd = 0;
    FILETIME_ ft{};
    LONG r = fn(hKey, lpClass ? cls_buf : nullptr, lpClass ? &cls_cch : nullptr, nullptr,
                &nsub, &maxsub, &maxcls, &nval, &maxvn, &maxvd, &sd, &ft);
    if (r != (LONG)ERR_SUCCESS_) return r;

    if (lpClass) {
        std::u16string wcls(reinterpret_cast<const char16_t *>(cls_buf), cls_cch);
        LONG wr = write_optional_class_string(lpClass, wcls);
        if (wr != (LONG)ERR_SUCCESS_) return wr;
    }
    if (!set_dw(lpcSubKeys, nsub) || !set_dw(lpcbMaxSubKeyLen, maxsub) || !set_dw(lpcbMaxClassLen, maxcls) ||
        !set_dw(lpcValues, nval) || !set_dw(lpcbMaxValueNameLen, maxvn) || !set_dw(lpcbMaxValueLen, maxvd) ||
        !set_dw(lpcbSecurityDescriptor, sd))
        return (LONG)ERR_INVALID_PARAMETER_;
    if (lpftLastWriteTime && !tt_probe_poke_copy(lpftLastWriteTime, &ft, sizeof(ft)))
        return (LONG)ERR_INVALID_PARAMETER_;
    return (LONG)ERR_SUCCESS_;
}

static WINAPI LONG tt_PerfRegSetValue(
    HANDLE hKey, UNICODE_STRING *lpValueName, DWORD Reserved,
    DWORD dwType, const BYTE *lpData, DWORD cbData)
{
    (void)Reserved;
    if (cbData > 0 && (!lpData || !tt_mem_readable(lpData, cbData))) return (LONG)ERR_INVALID_PARAMETER_;
    if (perf_hkey_kind(hKey)) return (LONG)ERR_ACCESS_DENIED_;
    std::u16string vname;
    if (!read_unicode_string(lpValueName, vname, true)) return (LONG)ERR_INVALID_PARAMETER_;
    typedef LONG (WINAPI *rsvw_t)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    auto fn = lookup_api<rsvw_t>("advapi32", "RegSetValueExW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(hKey, reinterpret_cast<LPCWSTR>(vname.c_str()), 0, dwType, lpData, cbData);
}

static WINAPI ULONGLONG tt_WmiOpenTraceWithCursor(void *Logfile)
{
    ETW_TRACE_LOGFILE_ lf{};
    if (!Logfile || !tt_mem_writable(Logfile, sizeof(ETW_TRACE_LOGFILE_)) ||
        !tt_probe_peek_copy(&lf, Logfile, sizeof(lf))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return INVALID_TRACE_HANDLE_;
    }

    int etl_fd = -1;
    uint64_t etl_size = 0;
    BYTE *ev_buf = nullptr;
    if (lf.LogFileName) {
        size_t flen = 0;
        if (!tt_peek_len(reinterpret_cast<const WCHAR *>(lf.LogFileName), &flen)) {
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return INVALID_TRACE_HANDLE_;
        }
        if (open_etl_file_if_present(reinterpret_cast<const WCHAR *>(lf.LogFileName), &etl_fd, &etl_size)) {
            ev_buf = static_cast<BYTE *>(tt_heap_alloc(ETL_EVENT_BUF_BYTES_, false));
            if (!ev_buf) {
                close(etl_fd);
                tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
                return INVALID_TRACE_HANDLE_;
            }
        }
    }
    if (lf.LoggerName) {
        size_t llen = 0;
        if (!tt_peek_len(reinterpret_cast<const WCHAR *>(lf.LoggerName), &llen)) {
            if (etl_fd >= 0) close(etl_fd);
            if (ev_buf) tt_heap_free(ev_buf);
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return INVALID_TRACE_HANDLE_;
        }
    }

    FILETIME_ ft{};
    typedef void (WINAPI *gsft_t)(FILETIME_ *);
    if (auto gsft = lookup_api<gsft_t>("kernel32", "GetSystemTimeAsFileTime")) gsft(&ft);
    LONGLONG now_ft = ((LONGLONG)ft.dwHighDateTime << 32) | (LONGLONG)ft.dwLowDateTime;

    auto slot = tt::try_make_shared<TraceCursorSlot>();
    if (!slot) {
        if (etl_fd >= 0) close(etl_fd);
        if (ev_buf) tt_heap_free(ev_buf);
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return INVALID_TRACE_HANDLE_;
    }
    slot->buf_size = lf.LogfileHeader.BufferSize ? lf.LogfileHeader.BufferSize : 65536u;
    slot->first_offset = WMI_BUFFER_HDR_SIZE_;
    slot->cursor_pos = WMI_BUFFER_HDR_SIZE_;
    slot->perf_freq = 10000000LL;
    slot->start_time = now_ft;
    slot->etl_fd = etl_fd;
    slot->etl_size = etl_size;
    slot->event_buf = ev_buf;

    ULONGLONG handle = INVALID_TRACE_HANDLE_;
    bool inserted = false;
    {
        tt::ScopedLock l(cursor_lock);
        for (;;) {
            ULONGLONG cand = (cursor_handle_seq++ << 16) | 1ULL;
            if (cand != 0 && cand != INVALID_TRACE_HANDLE_ && !trace_cursors.contains(cand)) {
                inserted = trace_cursors.insert(cand, slot);
                if (inserted) handle = cand;
                break;
            }
        }
    }
    if (!inserted) {
        /* `slot` destructs off `cursor_lock`, closing etl_fd and freeing event_buf cleanly. */
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return INVALID_TRACE_HANDLE_;
    }

    lf.LogfileHeader.BufferSize = lf.LogfileHeader.BufferSize ? lf.LogfileHeader.BufferSize : 65536u;
    lf.LogfileHeader.Version = 0x00010001u;
    lf.LogfileHeader.NumberOfProcessors = 1;
    lf.LogfileHeader.PointerSize = sizeof(void *);
    lf.LogfileHeader.PerfFreq = 10000000LL;
    lf.LogfileHeader.StartTime = now_ft;
    lf.LogfileHeader.EndTime = now_ft;
    lf.CurrentTime = now_ft;
    if (!tt_probe_poke_copy(Logfile, &lf, sizeof(lf))) {
        std::shared_ptr<TraceCursorSlot> gone;
        {
            tt::ScopedLock l(cursor_lock);
            trace_cursors.take(handle, gone);
        }
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return INVALID_TRACE_HANDLE_;
    }
    tt_set_last_error(ERR_SUCCESS_);
    return handle;
}

static WINAPI ULONG tt_WmiCloseTraceWithCursor(ULONGLONG TraceHandle)
{
    if (TraceHandle == 0 || TraceHandle == INVALID_TRACE_HANDLE_) return ERR_INVALID_HANDLE_;
    std::shared_ptr<TraceCursorSlot> gone;
    {
        tt::ScopedLock l(cursor_lock);
        if (!trace_cursors.take(TraceHandle, gone)) return ERR_INVALID_HANDLE_;
    }
    /* `gone` destructs off `cursor_lock` so tt_heap_free(event_buf) never runs under a host lock. */
    return ERR_SUCCESS_;
}

static WINAPI ULONG tt_WmiGetFirstTraceOffset(ULONGLONG TraceHandle)
{
    auto slot = find_cursor(TraceHandle);
    if (!slot) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return 0;
    }
    tt_set_last_error(ERR_SUCCESS_);
    return slot->first_offset;
}

static WINAPI ULONG tt_WmiGetTraceHeader(ULONGLONG TraceHandle, ULONG BufferOffset, void *EventHeader)
{
    if (!EventHeader || !tt_mem_writable(EventHeader, sizeof(ETW_EVENT_TRACE_HEADER_)))
        return ERR_INVALID_PARAMETER_;
    auto slot = find_cursor(TraceHandle);
    if (!slot) return ERR_INVALID_HANDLE_;
    uint64_t off = (uint64_t)BufferOffset;
    if (slot->etl_fd < 0 || off >= slot->etl_size ||
        slot->etl_size - off < sizeof(ETW_EVENT_TRACE_HEADER_))
        return ERR_NO_MORE_ITEMS_;
    ETW_EVENT_TRACE_HEADER_ hdr{};
    if (!tt_pread_all(slot->etl_fd, &hdr, sizeof(hdr), off))
        return ERR_INVALID_DATA_;
    if (hdr.Size < sizeof(ETW_EVENT_TRACE_HEADER_) || (uint64_t)hdr.Size > slot->etl_size - off)
        return ERR_INVALID_DATA_;
    if (!tt_poke_copy(EventHeader, &hdr, sizeof(hdr)))
        return ERR_INVALID_PARAMETER_;
    return ERR_SUCCESS_;
}

static WINAPI ULONG tt_WmiParseTraceEvent(const void *Buffer, ULONG BufferSize, ULONG Offset, void *EventTrace)
{
    if (!Buffer || !EventTrace || BufferSize < sizeof(ETW_EVENT_TRACE_HEADER_))
        return ERR_INVALID_PARAMETER_;
    if (!tt_mem_readable(Buffer, BufferSize) || !tt_mem_writable(EventTrace, sizeof(ETW_EVENT_TRACE_)))
        return ERR_INVALID_PARAMETER_;
    return parse_event_from_buffer(reinterpret_cast<const BYTE *>(Buffer), BufferSize, Offset,
                                   reinterpret_cast<ETW_EVENT_TRACE_ *>(EventTrace), nullptr);
}

/* ==================================================================
 * Family 3: WMI Extra (9)
 * ================================================================== */

static WINAPI void tt_WdmWmiServiceMain(DWORD dwArgc, LPWSTR *lpszArgv)
{
    SaveLastError save_le;
    LPWSTR svc_name = nullptr;
    if (dwArgc > 0 && lpszArgv && tt_mem_readable(lpszArgv, sizeof(LPWSTR)) &&
        tt_probe_peek_copy(&svc_name, lpszArgv, sizeof(svc_name))) {
        size_t len = 0;
        if (svc_name) (void)tt_peek_len(svc_name, &len);
    }
}

static WINAPI ULONG tt_WmiConvertTimestamp(const LONGLONG *InTime, LONGLONG *OutTime)
{
    SaveLastError save_le;
    LONGLONG ts = 0;
    if (!InTime || !OutTime ||
        !tt_mem_readable(InTime, sizeof(LONGLONG)) ||
        !tt_mem_writable(OutTime, sizeof(LONGLONG)) ||
        !tt_probe_peek_copy(&ts, InTime, sizeof(ts)))
        return ERR_INVALID_PARAMETER_;

    if (ts < 0) return ERR_INVALID_PARAMETER_;

    LONGLONG res = ts;
    if (ts < (LONGLONG)TT_FT_EPOCH_100NS) {
        typedef BOOL (WINAPI *qpf_t)(LONGLONG *);
        LONGLONG freq = 10000000LL;
        if (auto qpf = lookup_api<qpf_t>("kernel32", "QueryPerformanceFrequency")) {
            LONGLONG f = 0;
            if (qpf(&f) && f > 0) freq = f;
        }
        /* Convert QPC ticks to 100ns units without 64-bit overflow. */
        uint64_t q = (uint64_t)ts / (uint64_t)freq;
        uint64_t r = (uint64_t)ts % (uint64_t)freq;
        uint64_t ns100 = q * 10000000ULL + (r * 10000000ULL) / (uint64_t)freq;
        res = (LONGLONG)ns100;
    }
    if (!tt_probe_poke_copy(OutTime, &res, sizeof(res))) return ERR_INVALID_PARAMETER_;
    return ERR_SUCCESS_;
}

static WINAPI ULONG tt_WmiGetNextEvent(ULONGLONG TraceHandle, void *EventTrace)
{
    if (!EventTrace || !tt_mem_writable(EventTrace, sizeof(ETW_EVENT_TRACE_)))
        return ERR_INVALID_PARAMETER_;
    auto slot = find_cursor(TraceHandle);
    if (!slot) return ERR_INVALID_HANDLE_;
    ETW_EVENT_TRACE_ ev{};
    {
        tt::ScopedLock l(slot->io_lock);
        if (slot->etl_fd < 0 || !slot->event_buf || slot->cursor_pos >= slot->etl_size ||
            slot->etl_size - slot->cursor_pos < sizeof(ETW_EVENT_TRACE_HEADER_))
            return ERR_NO_MORE_ITEMS_;

        ETW_EVENT_TRACE_HEADER_ hdr{};
        if (!tt_pread_all(slot->etl_fd, &hdr, sizeof(hdr), slot->cursor_pos))
            return ERR_INVALID_DATA_;
        if (hdr.Size < sizeof(ETW_EVENT_TRACE_HEADER_)) return ERR_INVALID_DATA_;
        if ((uint64_t)hdr.Size > slot->etl_size - slot->cursor_pos) return ERR_MORE_DATA_;

        ULONG mof_len = (ULONG)hdr.Size - (ULONG)sizeof(ETW_EVENT_TRACE_HEADER_);
        if (mof_len > 0) {
            if (!tt_pread_all(slot->etl_fd, slot->event_buf, mof_len,
                              slot->cursor_pos + sizeof(ETW_EVENT_TRACE_HEADER_)))
                return ERR_INVALID_DATA_;
        }
        ev.Header = hdr;
        ev.MofLength = mof_len;
        ev.MofData = mof_len ? slot->event_buf : nullptr;

        uint64_t step = ((uint64_t)hdr.Size + 7u) & ~7ull;
        if (step == 0 || step > slot->etl_size - slot->cursor_pos)
            slot->cursor_pos = slot->etl_size;
        else
            slot->cursor_pos += step;
    }
    if (!tt_poke_copy(EventTrace, &ev, sizeof(ev)))
        return ERR_INVALID_PARAMETER_;
    return ERR_SUCCESS_;
}

static ULONG wmi_query_all_multi_common(HANDLE *handles, ULONG count, ULONG *buf_size, void *out_buf)
{
    if (!handles || count == 0 || !buf_size || !tt_mem_writable(buf_size, sizeof(ULONG)))
        return ERR_INVALID_PARAMETER_;
    size_t hbytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(HANDLE), &hbytes) || !tt_mem_readable(handles, hbytes))
        return ERR_INVALID_PARAMETER_;
    ULONG sz = 0;
    if (!tt_probe_peek_copy(&sz, buf_size, sizeof(sz))) return ERR_INVALID_PARAMETER_;
    if (out_buf && sz > 0 && !tt_mem_writable(out_buf, sz))
        return ERR_INVALID_PARAMETER_;
    for (ULONG i = 0; i < count; i++) {
        HANDLE h = nullptr;
        if (!tt_probe_peek_copy(&h, handles + i, sizeof(h))) return ERR_INVALID_PARAMETER_;
        if (!wmi_handle_is_valid(h)) return ERR_INVALID_HANDLE_;
    }
    return ERR_WMI_INSTANCE_NOT_FND_;
}

static WINAPI ULONG tt_WmiQueryAllDataMultipleA(HANDLE *HandleList, ULONG HandleCount, ULONG *InOutBufferSize, void *OutBuffer)
{
    return wmi_query_all_multi_common(HandleList, HandleCount, InOutBufferSize, OutBuffer);
}

static WINAPI ULONG tt_WmiQueryAllDataMultipleW(HANDLE *HandleList, ULONG HandleCount, ULONG *InOutBufferSize, void *OutBuffer)
{
    return wmi_query_all_multi_common(HandleList, HandleCount, InOutBufferSize, OutBuffer);
}

static WINAPI ULONG tt_WmiQuerySingleInstanceMultipleA(
    HANDLE *HandleList, LPCSTR *InstanceNames, ULONG HandleCount, ULONG *InOutBufferSize, void *OutBuffer)
{
    if (!HandleList || !InstanceNames || HandleCount == 0 || !InOutBufferSize ||
        !tt_mem_writable(InOutBufferSize, sizeof(ULONG)))
        return ERR_INVALID_PARAMETER_;
    size_t hbytes = 0, nbytes = 0;
    if (!tt::checked_mul((size_t)HandleCount, sizeof(HANDLE), &hbytes) ||
        !tt::checked_mul((size_t)HandleCount, sizeof(LPCSTR), &nbytes) ||
        !tt_mem_readable(HandleList, hbytes) || !tt_mem_readable(InstanceNames, nbytes))
        return ERR_INVALID_PARAMETER_;
    ULONG sz = 0;
    if (!tt_probe_peek_copy(&sz, InOutBufferSize, sizeof(sz))) return ERR_INVALID_PARAMETER_;
    if (OutBuffer && sz > 0 && !tt_mem_writable(OutBuffer, sz))
        return ERR_INVALID_PARAMETER_;
    for (ULONG i = 0; i < HandleCount; i++) {
        LPCSTR nm = nullptr;
        if (!tt_probe_peek_copy(&nm, InstanceNames + i, sizeof(nm))) return ERR_INVALID_PARAMETER_;
        size_t len = 0;
        if (!nm || !tt_peek_len(nm, &len)) return ERR_INVALID_PARAMETER_;
    }
    for (ULONG i = 0; i < HandleCount; i++) {
        HANDLE h = nullptr;
        if (!tt_probe_peek_copy(&h, HandleList + i, sizeof(h))) return ERR_INVALID_PARAMETER_;
        if (!wmi_handle_is_valid(h)) return ERR_INVALID_HANDLE_;
    }
    return ERR_WMI_INSTANCE_NOT_FND_;
}

static WINAPI ULONG tt_WmiQuerySingleInstanceMultipleW(
    HANDLE *HandleList, LPCWSTR *InstanceNames, ULONG HandleCount, ULONG *InOutBufferSize, void *OutBuffer)
{
    if (!HandleList || !InstanceNames || HandleCount == 0 || !InOutBufferSize ||
        !tt_mem_writable(InOutBufferSize, sizeof(ULONG)))
        return ERR_INVALID_PARAMETER_;
    size_t hbytes = 0, nbytes = 0;
    if (!tt::checked_mul((size_t)HandleCount, sizeof(HANDLE), &hbytes) ||
        !tt::checked_mul((size_t)HandleCount, sizeof(LPCWSTR), &nbytes) ||
        !tt_mem_readable(HandleList, hbytes) || !tt_mem_readable(InstanceNames, nbytes))
        return ERR_INVALID_PARAMETER_;
    ULONG sz = 0;
    if (!tt_probe_peek_copy(&sz, InOutBufferSize, sizeof(sz))) return ERR_INVALID_PARAMETER_;
    if (OutBuffer && sz > 0 && !tt_mem_writable(OutBuffer, sz))
        return ERR_INVALID_PARAMETER_;
    for (ULONG i = 0; i < HandleCount; i++) {
        LPCWSTR nm = nullptr;
        if (!tt_probe_peek_copy(&nm, InstanceNames + i, sizeof(nm))) return ERR_INVALID_PARAMETER_;
        size_t len = 0;
        if (!nm || !tt_peek_len(nm, &len)) return ERR_INVALID_PARAMETER_;
    }
    for (ULONG i = 0; i < HandleCount; i++) {
        HANDLE h = nullptr;
        if (!tt_probe_peek_copy(&h, HandleList + i, sizeof(h))) return ERR_INVALID_PARAMETER_;
        if (!wmi_handle_is_valid(h)) return ERR_INVALID_HANDLE_;
    }
    return ERR_WMI_INSTANCE_NOT_FND_;
}

static ULONG wmi_receive_notifications_common(ULONG HandleCount, HANDLE *HandleList, void *Callback, ULONG_PTR DeliveryContext)
{
    (void)DeliveryContext;
    if (HandleCount == 0 || !HandleList || !Callback) return ERR_INVALID_PARAMETER_;
    size_t hbytes = 0;
    if (!tt::checked_mul((size_t)HandleCount, sizeof(HANDLE), &hbytes) || !tt_mem_readable(HandleList, hbytes))
        return ERR_INVALID_PARAMETER_;
    for (ULONG i = 0; i < HandleCount; i++) {
        HANDLE h = nullptr;
        if (!tt_probe_peek_copy(&h, HandleList + i, sizeof(h))) return ERR_INVALID_PARAMETER_;
        if (!wmi_handle_is_valid(h)) return ERR_INVALID_HANDLE_;
    }
    return ERR_SUCCESS_;
}

static WINAPI ULONG tt_WmiReceiveNotificationsA(ULONG HandleCount, HANDLE *HandleList, void *Callback, ULONG_PTR DeliveryContext)
{
    return wmi_receive_notifications_common(HandleCount, HandleList, Callback, DeliveryContext);
}

static WINAPI ULONG tt_WmiReceiveNotificationsW(ULONG HandleCount, HANDLE *HandleList, void *Callback, ULONG_PTR DeliveryContext)
{
    return wmi_receive_notifications_common(HandleCount, HandleList, Callback, DeliveryContext);
}

/* ==================================================================
 * Family 4: EventLog RPC Client Elf* + NamedPipe User (23)
 * ================================================================== */

static WINAPI NTSTATUS tt_ElfBackupEventLogFileA(HANDLE LogHandle, const ANSI_STRING_ *BackupFileName)
{
    SaveLastError save_le;
    std::string file;
    if (!read_ansi_string(BackupFileName, file, false) || file.empty()) return ST_INVALID_PARAMETER_;
    typedef BOOL (WINAPI *bela_t)(HANDLE, const char *);
    auto fn = lookup_api<bela_t>("advapi32", "BackupEventLogA");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    return fn(LogHandle, file.c_str()) ? ST_SUCCESS_ : win32_to_ntstatus(tt_get_last_error());
}

static WINAPI NTSTATUS tt_ElfBackupEventLogFileW(HANDLE LogHandle, const UNICODE_STRING *BackupFileName)
{
    SaveLastError save_le;
    std::u16string file;
    if (!read_unicode_string(BackupFileName, file, false) || file.empty()) return ST_INVALID_PARAMETER_;
    typedef BOOL (WINAPI *belw_t)(HANDLE, const WCHAR *);
    auto fn = lookup_api<belw_t>("advapi32", "BackupEventLogW");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    return fn(LogHandle, reinterpret_cast<const WCHAR *>(file.c_str())) ? ST_SUCCESS_ : win32_to_ntstatus(tt_get_last_error());
}

static WINAPI NTSTATUS tt_ElfChangeNotify(HANDLE LogHandle, HANDLE Event)
{
    SaveLastError save_le;
    typedef BOOL (WINAPI *ncel_t)(HANDLE, HANDLE);
    auto fn = lookup_api<ncel_t>("advapi32", "NotifyChangeEventLog");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    return fn(LogHandle, Event) ? ST_SUCCESS_ : win32_to_ntstatus(tt_get_last_error());
}

static WINAPI NTSTATUS tt_ElfClearEventLogFileA(HANDLE LogHandle, const ANSI_STRING_ *BackupFileName)
{
    SaveLastError save_le;
    std::string file;
    if (!read_ansi_string(BackupFileName, file, true)) return ST_INVALID_PARAMETER_;
    typedef BOOL (WINAPI *cela_t)(HANDLE, const char *);
    auto fn = lookup_api<cela_t>("advapi32", "ClearEventLogA");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    return fn(LogHandle, file.empty() ? nullptr : file.c_str()) ? ST_SUCCESS_ : win32_to_ntstatus(tt_get_last_error());
}

static WINAPI NTSTATUS tt_ElfClearEventLogFileW(HANDLE LogHandle, const UNICODE_STRING *BackupFileName)
{
    SaveLastError save_le;
    std::u16string file;
    if (!read_unicode_string(BackupFileName, file, true)) return ST_INVALID_PARAMETER_;
    typedef BOOL (WINAPI *celw_t)(HANDLE, const WCHAR *);
    auto fn = lookup_api<celw_t>("advapi32", "ClearEventLogW");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    return fn(LogHandle, file.empty() ? nullptr : reinterpret_cast<const WCHAR *>(file.c_str()))
        ? ST_SUCCESS_ : win32_to_ntstatus(tt_get_last_error());
}

static WINAPI NTSTATUS tt_ElfCloseEventLog(HANDLE LogHandle)
{
    SaveLastError save_le;
    typedef BOOL (WINAPI *cel_t)(HANDLE);
    auto fn = lookup_api<cel_t>("advapi32", "CloseEventLog");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    return fn(LogHandle) ? ST_SUCCESS_ : win32_to_ntstatus(tt_get_last_error());
}

static WINAPI NTSTATUS tt_ElfDeregisterEventSource(HANDLE LogHandle)
{
    SaveLastError save_le;
    typedef BOOL (WINAPI *des_t)(HANDLE);
    auto fn = lookup_api<des_t>("advapi32", "DeregisterEventSource");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    return fn(LogHandle) ? ST_SUCCESS_ : win32_to_ntstatus(tt_get_last_error());
}

static WINAPI NTSTATUS tt_ElfDeregisterEventSourceW(HANDLE LogHandle)
{
    return tt_ElfDeregisterEventSource(LogHandle);
}

static WINAPI NTSTATUS tt_ElfFlushEventLog(HANDLE LogHandle)
{
    SaveLastError save_le;
    /* Verify handle validity via GetNumberOfEventLogRecords; Titania writes records synchronously. */
    typedef BOOL (WINAPI *gnr_t)(HANDLE, DWORD *);
    auto fn = lookup_api<gnr_t>("advapi32", "GetNumberOfEventLogRecords");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    DWORD cnt = 0;
    return fn(LogHandle, &cnt) ? ST_SUCCESS_ : win32_to_ntstatus(tt_get_last_error());
}

static WINAPI NTSTATUS tt_ElfNumberOfRecords(HANDLE LogHandle, ULONG *NumberOfRecords)
{
    SaveLastError save_le;
    if (!NumberOfRecords || !tt_mem_writable(NumberOfRecords, sizeof(ULONG))) return ST_INVALID_PARAMETER_;
    typedef BOOL (WINAPI *gnr_t)(HANDLE, DWORD *);
    auto fn = lookup_api<gnr_t>("advapi32", "GetNumberOfEventLogRecords");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    DWORD cnt = 0;
    if (!fn(LogHandle, &cnt)) return win32_to_ntstatus(tt_get_last_error());
    if (!tt_probe_poke_copy(NumberOfRecords, &cnt, sizeof(cnt))) return ST_INVALID_PARAMETER_;
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_ElfOldestRecord(HANDLE LogHandle, ULONG *OldestRecordNumber)
{
    SaveLastError save_le;
    if (!OldestRecordNumber || !tt_mem_writable(OldestRecordNumber, sizeof(ULONG))) return ST_INVALID_PARAMETER_;
    typedef BOOL (WINAPI *gor_t)(HANDLE, DWORD *);
    auto fn = lookup_api<gor_t>("advapi32", "GetOldestEventLogRecord");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    DWORD oldest = 0;
    if (!fn(LogHandle, &oldest)) return win32_to_ntstatus(tt_get_last_error());
    if (!tt_probe_poke_copy(OldestRecordNumber, &oldest, sizeof(oldest))) return ST_INVALID_PARAMETER_;
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_ElfOpenBackupEventLogA(
    const ANSI_STRING_ *UNCServerName, const ANSI_STRING_ *BackupFileName, HANDLE *LogHandle)
{
    SaveLastError save_le;
    if (!LogHandle || !tt_mem_writable(LogHandle, sizeof(HANDLE))) return ST_INVALID_PARAMETER_;
    std::string srv, file;
    if (!read_ansi_string(UNCServerName, srv, true) ||
        !read_ansi_string(BackupFileName, file, false) || file.empty())
        return ST_INVALID_PARAMETER_;
    typedef HANDLE (WINAPI *obela_t)(const char *, const char *);
    auto fn = lookup_api<obela_t>("advapi32", "OpenBackupEventLogA");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    HANDLE h = fn(srv.empty() ? nullptr : srv.c_str(), file.c_str());
    if (!h) return win32_to_ntstatus(tt_get_last_error());
    if (!tt_probe_poke_copy(LogHandle, &h, sizeof(h))) {
        if (auto cel = lookup_api<BOOL (WINAPI *)(HANDLE)>("advapi32", "CloseEventLog")) cel(h);
        return ST_INVALID_PARAMETER_;
    }
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_ElfOpenBackupEventLogW(
    const UNICODE_STRING *UNCServerName, const UNICODE_STRING *BackupFileName, HANDLE *LogHandle)
{
    SaveLastError save_le;
    if (!LogHandle || !tt_mem_writable(LogHandle, sizeof(HANDLE))) return ST_INVALID_PARAMETER_;
    std::u16string srv, file;
    if (!read_unicode_string(UNCServerName, srv, true) ||
        !read_unicode_string(BackupFileName, file, false) || file.empty())
        return ST_INVALID_PARAMETER_;
    typedef HANDLE (WINAPI *obelw_t)(const WCHAR *, const WCHAR *);
    auto fn = lookup_api<obelw_t>("advapi32", "OpenBackupEventLogW");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    HANDLE h = fn(srv.empty() ? nullptr : reinterpret_cast<const WCHAR *>(srv.c_str()),
                  reinterpret_cast<const WCHAR *>(file.c_str()));
    if (!h) return win32_to_ntstatus(tt_get_last_error());
    if (!tt_probe_poke_copy(LogHandle, &h, sizeof(h))) {
        if (auto cel = lookup_api<BOOL (WINAPI *)(HANDLE)>("advapi32", "CloseEventLog")) cel(h);
        return ST_INVALID_PARAMETER_;
    }
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_ElfOpenEventLogA(
    const ANSI_STRING_ *UNCServerName, const ANSI_STRING_ *SourceName, HANDLE *LogHandle)
{
    SaveLastError save_le;
    if (!LogHandle || !tt_mem_writable(LogHandle, sizeof(HANDLE))) return ST_INVALID_PARAMETER_;
    std::string srv, src;
    if (!read_ansi_string(UNCServerName, srv, true) ||
        !read_ansi_string(SourceName, src, false) || src.empty())
        return ST_INVALID_PARAMETER_;
    typedef HANDLE (WINAPI *oela_t)(const char *, const char *);
    auto fn = lookup_api<oela_t>("advapi32", "OpenEventLogA");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    HANDLE h = fn(srv.empty() ? nullptr : srv.c_str(), src.c_str());
    if (!h) return win32_to_ntstatus(tt_get_last_error());
    if (!tt_probe_poke_copy(LogHandle, &h, sizeof(h))) {
        if (auto cel = lookup_api<BOOL (WINAPI *)(HANDLE)>("advapi32", "CloseEventLog")) cel(h);
        return ST_INVALID_PARAMETER_;
    }
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_ElfOpenEventLogW(
    const UNICODE_STRING *UNCServerName, const UNICODE_STRING *SourceName, HANDLE *LogHandle)
{
    SaveLastError save_le;
    if (!LogHandle || !tt_mem_writable(LogHandle, sizeof(HANDLE))) return ST_INVALID_PARAMETER_;
    std::u16string srv, src;
    if (!read_unicode_string(UNCServerName, srv, true) ||
        !read_unicode_string(SourceName, src, false) || src.empty())
        return ST_INVALID_PARAMETER_;
    typedef HANDLE (WINAPI *oelw_t)(const WCHAR *, const WCHAR *);
    auto fn = lookup_api<oelw_t>("advapi32", "OpenEventLogW");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    HANDLE h = fn(srv.empty() ? nullptr : reinterpret_cast<const WCHAR *>(srv.c_str()),
                  reinterpret_cast<const WCHAR *>(src.c_str()));
    if (!h) return win32_to_ntstatus(tt_get_last_error());
    if (!tt_probe_poke_copy(LogHandle, &h, sizeof(h))) {
        if (auto cel = lookup_api<BOOL (WINAPI *)(HANDLE)>("advapi32", "CloseEventLog")) cel(h);
        return ST_INVALID_PARAMETER_;
    }
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_ElfReadEventLogA(
    HANDLE LogHandle, ULONG ReadFlags, ULONG RecordOffset,
    void *Buffer, ULONG NumberOfBytesToRead, ULONG *NumberOfBytesRead, ULONG *MinNumberOfBytesNeeded)
{
    SaveLastError save_le;
    if (!NumberOfBytesRead || !MinNumberOfBytesNeeded ||
        !tt_mem_writable(NumberOfBytesRead, sizeof(ULONG)) ||
        !tt_mem_writable(MinNumberOfBytesNeeded, sizeof(ULONG)))
        return ST_INVALID_PARAMETER_;
    if (NumberOfBytesToRead > 0 && (!Buffer || !tt_mem_writable(Buffer, NumberOfBytesToRead)))
        return ST_INVALID_PARAMETER_;
    typedef BOOL (WINAPI *rela_t)(HANDLE, DWORD, DWORD, void *, DWORD, DWORD *, DWORD *);
    auto fn = lookup_api<rela_t>("advapi32", "ReadEventLogA");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    DWORD rd = 0, need = 0;
    BOOL ok = fn(LogHandle, ReadFlags, RecordOffset, Buffer, NumberOfBytesToRead, &rd, &need);
    if (!tt_probe_poke_copy(NumberOfBytesRead, &rd, sizeof(rd)) ||
        !tt_probe_poke_copy(MinNumberOfBytesNeeded, &need, sizeof(need)))
        return ST_INVALID_PARAMETER_;
    return ok ? ST_SUCCESS_ : win32_to_ntstatus(tt_get_last_error());
}

static WINAPI NTSTATUS tt_ElfReadEventLogW(
    HANDLE LogHandle, ULONG ReadFlags, ULONG RecordOffset,
    void *Buffer, ULONG NumberOfBytesToRead, ULONG *NumberOfBytesRead, ULONG *MinNumberOfBytesNeeded)
{
    SaveLastError save_le;
    if (!NumberOfBytesRead || !MinNumberOfBytesNeeded ||
        !tt_mem_writable(NumberOfBytesRead, sizeof(ULONG)) ||
        !tt_mem_writable(MinNumberOfBytesNeeded, sizeof(ULONG)))
        return ST_INVALID_PARAMETER_;
    if (NumberOfBytesToRead > 0 && (!Buffer || !tt_mem_writable(Buffer, NumberOfBytesToRead)))
        return ST_INVALID_PARAMETER_;
    typedef BOOL (WINAPI *relw_t)(HANDLE, DWORD, DWORD, void *, DWORD, DWORD *, DWORD *);
    auto fn = lookup_api<relw_t>("advapi32", "ReadEventLogW");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    DWORD rd = 0, need = 0;
    BOOL ok = fn(LogHandle, ReadFlags, RecordOffset, Buffer, NumberOfBytesToRead, &rd, &need);
    if (!tt_probe_poke_copy(NumberOfBytesRead, &rd, sizeof(rd)) ||
        !tt_probe_poke_copy(MinNumberOfBytesNeeded, &need, sizeof(need)))
        return ST_INVALID_PARAMETER_;
    return ok ? ST_SUCCESS_ : win32_to_ntstatus(tt_get_last_error());
}

static WINAPI NTSTATUS tt_ElfRegisterEventSourceA(
    const ANSI_STRING_ *UNCServerName, const ANSI_STRING_ *SourceName, HANDLE *LogHandle)
{
    SaveLastError save_le;
    if (!LogHandle || !tt_mem_writable(LogHandle, sizeof(HANDLE))) return ST_INVALID_PARAMETER_;
    std::string srv, src;
    if (!read_ansi_string(UNCServerName, srv, true) ||
        !read_ansi_string(SourceName, src, false) || src.empty())
        return ST_INVALID_PARAMETER_;
    typedef HANDLE (WINAPI *resa_t)(const char *, const char *);
    auto fn = lookup_api<resa_t>("advapi32", "RegisterEventSourceA");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    HANDLE h = fn(srv.empty() ? nullptr : srv.c_str(), src.c_str());
    if (!h) return win32_to_ntstatus(tt_get_last_error());
    if (!tt_probe_poke_copy(LogHandle, &h, sizeof(h))) {
        if (auto des = lookup_api<BOOL (WINAPI *)(HANDLE)>("advapi32", "DeregisterEventSource")) des(h);
        return ST_INVALID_PARAMETER_;
    }
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_ElfRegisterEventSourceW(
    const UNICODE_STRING *UNCServerName, const UNICODE_STRING *SourceName, HANDLE *LogHandle)
{
    SaveLastError save_le;
    if (!LogHandle || !tt_mem_writable(LogHandle, sizeof(HANDLE))) return ST_INVALID_PARAMETER_;
    std::u16string srv, src;
    if (!read_unicode_string(UNCServerName, srv, true) ||
        !read_unicode_string(SourceName, src, false) || src.empty())
        return ST_INVALID_PARAMETER_;
    typedef HANDLE (WINAPI *resw_t)(const WCHAR *, const WCHAR *);
    auto fn = lookup_api<resw_t>("advapi32", "RegisterEventSourceW");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    HANDLE h = fn(srv.empty() ? nullptr : reinterpret_cast<const WCHAR *>(srv.c_str()),
                  reinterpret_cast<const WCHAR *>(src.c_str()));
    if (!h) return win32_to_ntstatus(tt_get_last_error());
    if (!tt_probe_poke_copy(LogHandle, &h, sizeof(h))) {
        if (auto des = lookup_api<BOOL (WINAPI *)(HANDLE)>("advapi32", "DeregisterEventSource")) des(h);
        return ST_INVALID_PARAMETER_;
    }
    return ST_SUCCESS_;
}

static bool fill_elf_report_out(HANDLE h, ULONG *RecordNumber, ULONG *TimeWritten)
{
    if (RecordNumber) {
        typedef BOOL (WINAPI *gnr_t)(HANDLE, DWORD *);
        auto gnr = lookup_api<gnr_t>("advapi32", "GetNumberOfEventLogRecords");
        auto gor = lookup_api<gnr_t>("advapi32", "GetOldestEventLogRecord");
        DWORD cnt = 0, oldest = 0;
        ULONG rec = 0;
        if (gnr && gor && gnr(h, &cnt) && gor(h, &oldest) && cnt > 0)
            rec = oldest + cnt - 1;
        if (!tt_probe_poke_copy(RecordNumber, &rec, sizeof(rec))) return false;
    }
    if (TimeWritten) {
        ULONG now = (ULONG)time(nullptr);
        if (!tt_probe_poke_copy(TimeWritten, &now, sizeof(now))) return false;
    }
    return true;
}

static WINAPI NTSTATUS tt_ElfReportEventA(
    HANDLE LogHandle, USHORT EventType, USHORT EventCategory, ULONG EventID,
    void *UserSid, USHORT NumStrings, ULONG DataSize, ANSI_STRING_ **Strings,
    void *Data, USHORT Flags, ULONG *RecordNumber, ULONG *TimeWritten)
{
    (void)Flags;
    SaveLastError save_le;
    if (RecordNumber && !tt_mem_writable(RecordNumber, sizeof(ULONG))) return ST_ACCESS_VIOLATION_;
    if (TimeWritten && !tt_mem_writable(TimeWritten, sizeof(ULONG))) return ST_ACCESS_VIOLATION_;
    std::vector<BYTE> sid_copy;
    NTSTATUS sid_st = ST_SUCCESS_;
    if (!copy_user_sid(UserSid, sid_copy, &sid_st)) return sid_st;
    if (DataSize > 0 && (!Data || !tt_mem_readable(Data, DataSize))) return ST_INVALID_PARAMETER_;
    if (NumStrings > 0 && !Strings) return ST_INVALID_PARAMETER_;

    std::vector<std::string> storage;
    std::vector<const char *> ptrs;
    if (NumStrings > 0) {
        size_t pbytes = 0;
        if (!tt::checked_mul((size_t)NumStrings, sizeof(ANSI_STRING_ *), &pbytes) ||
            !tt_mem_readable(Strings, pbytes))
            return ST_INVALID_PARAMETER_;
        if (!tt::try_vec_grow(storage, NumStrings) || !tt::try_vec_grow(ptrs, NumStrings))
            return ST_NO_MEMORY_;
        storage.resize(NumStrings);
        ptrs.resize(NumStrings);
        for (USHORT i = 0; i < NumStrings; i++) {
            ANSI_STRING_ *elem = nullptr;
            if (!tt_probe_peek_copy(&elem, Strings + i, sizeof(elem))) return ST_INVALID_PARAMETER_;
            if (!read_ansi_string(elem, storage[i], true)) return ST_INVALID_PARAMETER_;
            ptrs[i] = storage[i].c_str();
        }
    }

    typedef BOOL (WINAPI *rea_t)(HANDLE, WORD, WORD, DWORD, void *, WORD, DWORD, const char **, void *);
    auto fn = lookup_api<rea_t>("advapi32", "ReportEventA");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    if (!fn(LogHandle, EventType, EventCategory, EventID,
            sid_copy.empty() ? nullptr : sid_copy.data(), NumStrings, DataSize,
            ptrs.empty() ? nullptr : ptrs.data(), Data))
        return win32_to_ntstatus(tt_get_last_error());
    if (!fill_elf_report_out(LogHandle, RecordNumber, TimeWritten)) return ST_ACCESS_VIOLATION_;
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_ElfReportEventW(
    HANDLE LogHandle, USHORT EventType, USHORT EventCategory, ULONG EventID,
    void *UserSid, USHORT NumStrings, ULONG DataSize, UNICODE_STRING **Strings,
    void *Data, USHORT Flags, ULONG *RecordNumber, ULONG *TimeWritten)
{
    (void)Flags;
    SaveLastError save_le;
    if (RecordNumber && !tt_mem_writable(RecordNumber, sizeof(ULONG))) return ST_ACCESS_VIOLATION_;
    if (TimeWritten && !tt_mem_writable(TimeWritten, sizeof(ULONG))) return ST_ACCESS_VIOLATION_;
    std::vector<BYTE> sid_copy;
    NTSTATUS sid_st = ST_SUCCESS_;
    if (!copy_user_sid(UserSid, sid_copy, &sid_st)) return sid_st;
    if (DataSize > 0 && (!Data || !tt_mem_readable(Data, DataSize))) return ST_INVALID_PARAMETER_;
    if (NumStrings > 0 && !Strings) return ST_INVALID_PARAMETER_;

    std::vector<std::u16string> storage;
    std::vector<const WCHAR *> ptrs;
    if (NumStrings > 0) {
        size_t pbytes = 0;
        if (!tt::checked_mul((size_t)NumStrings, sizeof(UNICODE_STRING *), &pbytes) ||
            !tt_mem_readable(Strings, pbytes))
            return ST_INVALID_PARAMETER_;
        if (!tt::try_vec_grow(storage, NumStrings) || !tt::try_vec_grow(ptrs, NumStrings))
            return ST_NO_MEMORY_;
        storage.resize(NumStrings);
        ptrs.resize(NumStrings);
        for (USHORT i = 0; i < NumStrings; i++) {
            UNICODE_STRING *elem = nullptr;
            if (!tt_probe_peek_copy(&elem, Strings + i, sizeof(elem))) return ST_INVALID_PARAMETER_;
            if (!read_unicode_string(elem, storage[i], true)) return ST_INVALID_PARAMETER_;
            ptrs[i] = reinterpret_cast<const WCHAR *>(storage[i].c_str());
        }
    }

    typedef BOOL (WINAPI *rew_t)(HANDLE, WORD, WORD, DWORD, void *, WORD, DWORD, const WCHAR **, void *);
    auto fn = lookup_api<rew_t>("advapi32", "ReportEventW");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    if (!fn(LogHandle, EventType, EventCategory, EventID,
            sid_copy.empty() ? nullptr : sid_copy.data(), NumStrings, DataSize,
            ptrs.empty() ? nullptr : ptrs.data(), Data))
        return win32_to_ntstatus(tt_get_last_error());
    if (!fill_elf_report_out(LogHandle, RecordNumber, TimeWritten)) return ST_ACCESS_VIOLATION_;
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_ElfReportEventAndSourceW(
    HANDLE LogHandle, ULONG Time, const UNICODE_STRING *ComputerName,
    USHORT EventType, USHORT EventCategory, ULONG EventID, void *UserSid,
    const UNICODE_STRING *SourceName, USHORT NumStrings, ULONG DataSize,
    UNICODE_STRING **Strings, void *Data, USHORT Flags, ULONG *RecordNumber, ULONG *TimeWritten)
{
    (void)Time;
    std::u16string comp, src;
    if (!read_unicode_string(ComputerName, comp, true)) return ST_INVALID_PARAMETER_;
    if (!read_unicode_string(SourceName, src, true)) return ST_INVALID_PARAMETER_;
    return tt_ElfReportEventW(LogHandle, EventType, EventCategory, EventID,
                              UserSid, NumStrings, DataSize, Strings, Data, Flags,
                              RecordNumber, TimeWritten);
}

static WINAPI ULONG tt_NpGetUserName(HANDLE hNamedPipe, LPWSTR lpUserName, DWORD nMaxUserNameSize)
{
    SaveLastError save_le;
    if (!hNamedPipe || hNamedPipe == (HANDLE)(intptr_t)-1) return ERR_INVALID_HANDLE_;
    if (!lpUserName || nMaxUserNameSize == 0) return ERR_INVALID_PARAMETER_;
    size_t out_bytes = 0;
    if (!tt::checked_mul((size_t)nMaxUserNameSize, sizeof(WCHAR), &out_bytes) ||
        !tt_mem_writable(lpUserName, out_bytes))
        return ERR_INVALID_PARAMETER_;

    typedef DWORD (WINAPI *gft_t)(HANDLE);
    auto gft = lookup_api<gft_t>("kernel32", "GetFileType");
    if (gft && gft(hNamedPipe) == 0 /* FILE_TYPE_UNKNOWN */ && tt_get_last_error() != ERR_SUCCESS_)
        return ERR_INVALID_HANDLE_;

    typedef BOOL (WINAPI *gunw_t)(LPWSTR, DWORD *);
    auto gun = lookup_api<gunw_t>("advapi32", "GetUserNameW");
    WCHAR tmp[256] = {};
    DWORD len = 256;
    if (!gun || !gun(tmp, &len) || len == 0) {
        const char16_t *fb = u"User";
        size_t need = 5;
        if (nMaxUserNameSize < need) return ERR_INSUFFICIENT_BUFFER_;
        if (!tt_probe_poke_copy(lpUserName, fb, need * sizeof(WCHAR))) return ERR_INVALID_PARAMETER_;
        return ERR_SUCCESS_;
    }
    if (nMaxUserNameSize < len) return ERR_INSUFFICIENT_BUFFER_;
    if (!tt_probe_poke_copy(lpUserName, tmp, len * sizeof(WCHAR))) return ERR_INVALID_PARAMETER_;
    return ERR_SUCCESS_;
}

/* ==================================================================
 * Family 5: Registry Internals BaseReg* / RemoteReg* (21)
 * ================================================================== */

static WINAPI LONG tt_BaseRegCloseKey(HANDLE *phKey)
{
    HANDLE h = nullptr;
    if (!phKey || !tt_mem_writable(phKey, sizeof(HANDLE)) || !tt_probe_peek_copy(&h, phKey, sizeof(h)))
        return (LONG)ERR_INVALID_PARAMETER_;
    if (!h) return (LONG)ERR_INVALID_HANDLE_;
    if (perf_hkey_kind(h)) {
        HANDLE zero = nullptr;
        if (!tt_probe_poke_copy(phKey, &zero, sizeof(zero))) return (LONG)ERR_INVALID_PARAMETER_;
        return (LONG)ERR_SUCCESS_;
    }
    typedef LONG (WINAPI *rck_t)(HANDLE);
    auto fn = lookup_api<rck_t>("advapi32", "RegCloseKey");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    LONG r = fn(h);
    if (r == (LONG)ERR_SUCCESS_) {
        HANDLE zero = nullptr;
        if (!tt_probe_poke_copy(phKey, &zero, sizeof(zero))) return (LONG)ERR_INVALID_PARAMETER_;
    }
    return r;
}

static WINAPI LONG tt_BaseRegCreateKey(
    HANDLE hKey, const UNICODE_STRING *lpSubKey, const UNICODE_STRING *lpClass,
    DWORD dwOptions, DWORD samDesired, const RPC_SECURITY_ATTRIBUTES_ *lpSecurityAttributes,
    HANDLE *phkResult, DWORD *lpdwDisposition)
{
    if (!phkResult || !tt_mem_writable(phkResult, sizeof(HANDLE))) return (LONG)ERR_INVALID_PARAMETER_;
    if (lpdwDisposition && !tt_mem_writable(lpdwDisposition, sizeof(DWORD))) return (LONG)ERR_INVALID_PARAMETER_;
    std::u16string sub, cls;
    if (!read_unicode_string(lpSubKey, sub, false)) return (LONG)ERR_INVALID_PARAMETER_;
    if (!read_unicode_string(lpClass, cls, true)) return (LONG)ERR_INVALID_PARAMETER_;

    WIN32_SECURITY_ATTRIBUTES_ sa{};
    WIN32_SECURITY_ATTRIBUTES_ *psa = nullptr;
    if (lpSecurityAttributes) {
        RPC_SECURITY_ATTRIBUTES_ rsa{};
        if (!tt_mem_readable(lpSecurityAttributes, sizeof(RPC_SECURITY_ATTRIBUTES_)) ||
            !tt_probe_peek_copy(&rsa, lpSecurityAttributes, sizeof(rsa)))
            return (LONG)ERR_INVALID_PARAMETER_;
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = rsa.bInheritHandle ? TRUE : FALSE;
        if (rsa.RpcSecurityDescriptor.lpSecurityDescriptor != nullptr ||
            rsa.RpcSecurityDescriptor.cbInSecurityDescriptor != 0) {
            if (!rsa.RpcSecurityDescriptor.lpSecurityDescriptor)
                return (LONG)ERR_INVALID_PARAMETER_;
            if (rsa.RpcSecurityDescriptor.cbInSecurityDescriptor < 20)
                return (LONG)ERR_INVALID_SEC_DESCR_;
            if (!tt_mem_readable(rsa.RpcSecurityDescriptor.lpSecurityDescriptor,
                                 rsa.RpcSecurityDescriptor.cbInSecurityDescriptor))
                return (LONG)ERR_INVALID_PARAMETER_;
            BYTE hdr[2] = {};
            if (!tt_probe_peek_copy(hdr, rsa.RpcSecurityDescriptor.lpSecurityDescriptor, sizeof(hdr)))
                return (LONG)ERR_INVALID_PARAMETER_;
            if (hdr[0] != 1 || hdr[1] != 0)
                return (LONG)ERR_INVALID_SEC_DESCR_;
            sa.lpSecurityDescriptor = rsa.RpcSecurityDescriptor.lpSecurityDescriptor;
        }
        psa = &sa;
    }

    typedef LONG (WINAPI *rckw_t)(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HANDLE *, DWORD *);
    auto fn = lookup_api<rckw_t>("advapi32", "RegCreateKeyExW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    HANDLE out_h = nullptr;
    DWORD disp = 0;
    LONG r = fn(hKey, reinterpret_cast<LPCWSTR>(sub.c_str()), 0,
                cls.empty() ? nullptr : reinterpret_cast<LPWSTR>(const_cast<char16_t *>(cls.c_str())),
                dwOptions, samDesired, psa, &out_h, lpdwDisposition ? &disp : nullptr);
    if (r == (LONG)ERR_SUCCESS_) {
        if (!tt_probe_poke_copy(phkResult, &out_h, sizeof(out_h)) ||
            (lpdwDisposition && !tt_probe_poke_copy(lpdwDisposition, &disp, sizeof(disp)))) {
            if (auto rck = lookup_api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey")) rck(out_h);
            return (LONG)ERR_INVALID_PARAMETER_;
        }
    }
    return r;
}

static WINAPI LONG tt_BaseRegDeleteKeyEx(HANDLE hKey, const UNICODE_STRING *lpSubKey, DWORD samDesired, DWORD Reserved)
{
    std::u16string sub;
    if (!read_unicode_string(lpSubKey, sub, false)) return (LONG)ERR_INVALID_PARAMETER_;
    typedef LONG (WINAPI *rdkw_t)(HANDLE, LPCWSTR, DWORD, DWORD);
    auto fn = lookup_api<rdkw_t>("advapi32", "RegDeleteKeyExW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(hKey, reinterpret_cast<LPCWSTR>(sub.c_str()), samDesired, Reserved);
}

static WINAPI LONG tt_BaseRegDeleteValue(HANDLE hKey, const UNICODE_STRING *lpValueName)
{
    std::u16string val;
    if (!read_unicode_string(lpValueName, val, true)) return (LONG)ERR_INVALID_PARAMETER_;
    typedef LONG (WINAPI *rdvw_t)(HANDLE, LPCWSTR);
    auto fn = lookup_api<rdvw_t>("advapi32", "RegDeleteValueW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(hKey, reinterpret_cast<LPCWSTR>(val.c_str()));
}

static WINAPI LONG tt_BaseRegFlushKey(HANDLE hKey)
{
    if (perf_hkey_kind(hKey)) return (LONG)ERR_SUCCESS_;
    typedef LONG (WINAPI *rfk_t)(HANDLE);
    auto fn = lookup_api<rfk_t>("advapi32", "RegFlushKey");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(hKey);
}

static WINAPI LONG tt_BaseRegGetVersion(HANDLE hKey, DWORD *lpdwVersion)
{
    if (!lpdwVersion || !tt_mem_writable(lpdwVersion, sizeof(DWORD))) return (LONG)ERR_INVALID_PARAMETER_;
    if (!perf_hkey_kind(hKey)) {
        typedef LONG (WINAPI *rqik_t)(HANDLE, LPWSTR, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, void *);
        auto fn = lookup_api<rqik_t>("advapi32", "RegQueryInfoKeyW");
        if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
        LONG r = fn(hKey, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        if (r != (LONG)ERR_SUCCESS_) return r;
    }
    DWORD ver = 5; /* Standard Windows NT5/Win10 remote registry protocol version per [MS-RRP] */
    if (!tt_probe_poke_copy(lpdwVersion, &ver, sizeof(ver))) return (LONG)ERR_INVALID_PARAMETER_;
    return (LONG)ERR_SUCCESS_;
}

static WINAPI LONG tt_BaseRegLoadKey(HANDLE hKey, const UNICODE_STRING *lpSubKey, const UNICODE_STRING *lpFile)
{
    std::u16string sub, file;
    if (!read_unicode_string(lpSubKey, sub, false) || !read_unicode_string(lpFile, file, false))
        return (LONG)ERR_INVALID_PARAMETER_;
    typedef LONG (WINAPI *rlkw_t)(HANDLE, LPCWSTR, LPCWSTR);
    auto fn = lookup_api<rlkw_t>("advapi32", "RegLoadKeyW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(hKey, reinterpret_cast<LPCWSTR>(sub.c_str()), reinterpret_cast<LPCWSTR>(file.c_str()));
}

static WINAPI LONG tt_BaseRegOpenKey(
    HANDLE hKey, const UNICODE_STRING *lpSubKey, DWORD dwOptions, DWORD samDesired, HANDLE *phkResult)
{
    if (!phkResult || !tt_mem_writable(phkResult, sizeof(HANDLE))) return (LONG)ERR_INVALID_PARAMETER_;
    std::u16string sub;
    if (!read_unicode_string(lpSubKey, sub, true)) return (LONG)ERR_INVALID_PARAMETER_;
    typedef LONG (WINAPI *rokw_t)(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
    auto fn = lookup_api<rokw_t>("advapi32", "RegOpenKeyExW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    HANDLE out_h = nullptr;
    LONG r = fn(hKey, sub.empty() ? nullptr : reinterpret_cast<LPCWSTR>(sub.c_str()), dwOptions, samDesired, &out_h);
    if (r == (LONG)ERR_SUCCESS_) {
        if (!tt_probe_poke_copy(phkResult, &out_h, sizeof(out_h))) {
            if (auto rck = lookup_api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey")) rck(out_h);
            return (LONG)ERR_INVALID_PARAMETER_;
        }
    }
    return r;
}

static WINAPI LONG tt_BaseRegRestoreKey(HANDLE hKey, const UNICODE_STRING *lpFile, DWORD Flags)
{
    std::u16string file;
    if (!read_unicode_string(lpFile, file, false)) return (LONG)ERR_INVALID_PARAMETER_;
    typedef LONG (WINAPI *rrkw_t)(HANDLE, LPCWSTR, DWORD);
    auto fn = lookup_api<rrkw_t>("advapi32", "RegRestoreKeyW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(hKey, reinterpret_cast<LPCWSTR>(file.c_str()), Flags);
}

static WINAPI LONG tt_BaseRegSaveKeyEx(
    HANDLE hKey, const UNICODE_STRING *lpFile, const RPC_SECURITY_ATTRIBUTES_ *pSecurityAttributes, DWORD Flags)
{
    (void)pSecurityAttributes;
    std::u16string file;
    if (!read_unicode_string(lpFile, file, false)) return (LONG)ERR_INVALID_PARAMETER_;
    typedef LONG (WINAPI *rskw_t)(HANDLE, LPCWSTR, void *, DWORD);
    auto fn = lookup_api<rskw_t>("advapi32", "RegSaveKeyExW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(hKey, reinterpret_cast<LPCWSTR>(file.c_str()), nullptr, Flags);
}

static WINAPI LONG tt_BaseRegSetKeySecurity(
    HANDLE hKey, DWORD SecurityInformation, const void *pSecurityDescriptor)
{
    if (!pSecurityDescriptor) return (LONG)ERR_INVALID_PARAMETER_;
    typedef LONG (WINAPI *rsks_t)(HANDLE, DWORD, void *);
    auto fn = lookup_api<rsks_t>("advapi32", "RegSetKeySecurity");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;

    /* Support both MS-RRP PRPC_SECURITY_DESCRIPTOR wrapper and direct PSECURITY_DESCRIPTOR. */
    if (tt_mem_readable(pSecurityDescriptor, sizeof(RPC_SECURITY_DESCRIPTOR_))) {
        RPC_SECURITY_DESCRIPTOR_ rsd{};
        if (tt_probe_peek_copy(&rsd, pSecurityDescriptor, sizeof(rsd)) &&
            rsd.lpSecurityDescriptor && rsd.cbInSecurityDescriptor >= 20 &&
            tt_mem_readable(rsd.lpSecurityDescriptor, rsd.cbInSecurityDescriptor)) {
            BYTE rsd_hdr[2] = {};
            if (tt_probe_peek_copy(rsd_hdr, rsd.lpSecurityDescriptor, sizeof(rsd_hdr)) &&
                rsd_hdr[0] == 1 && rsd_hdr[1] == 0) {
                return fn(hKey, SecurityInformation, rsd.lpSecurityDescriptor);
            }
        }
    }
    BYTE hdr[2] = {};
    if (!tt_mem_readable(pSecurityDescriptor, 20) ||
        !tt_probe_peek_copy(hdr, pSecurityDescriptor, sizeof(hdr)))
        return (LONG)ERR_INVALID_PARAMETER_;
    if (hdr[0] != 1 || hdr[1] != 0) return 1338 /* ERROR_INVALID_SECURITY_DESCR */;
    return fn(hKey, SecurityInformation, const_cast<void *>(pSecurityDescriptor));
}

static WINAPI LONG tt_BaseRegSetValue(
    HANDLE hKey, const UNICODE_STRING *lpValueName, DWORD dwType, const BYTE *lpData, DWORD cbData)
{
    if (cbData > 0 && (!lpData || !tt_mem_readable(lpData, cbData))) return (LONG)ERR_INVALID_PARAMETER_;
    std::u16string val;
    if (!read_unicode_string(lpValueName, val, true)) return (LONG)ERR_INVALID_PARAMETER_;
    typedef LONG (WINAPI *rsvw_t)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    auto fn = lookup_api<rsvw_t>("advapi32", "RegSetValueExW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(hKey, reinterpret_cast<LPCWSTR>(val.c_str()), 0, dwType, lpData, cbData);
}

static WINAPI LONG tt_BaseRegUnLoadKey(HANDLE hKey, const UNICODE_STRING *lpSubKey)
{
    std::u16string sub;
    if (!read_unicode_string(lpSubKey, sub, false)) return (LONG)ERR_INVALID_PARAMETER_;
    typedef LONG (WINAPI *rukw_t)(HANDLE, LPCWSTR);
    auto fn = lookup_api<rukw_t>("advapi32", "RegUnLoadKeyW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(hKey, reinterpret_cast<LPCWSTR>(sub.c_str()));
}

static WINAPI LONG tt_RegConnectRegistryExA(LPCSTR lpMachineName, HANDLE hKey, ULONG Flags, HANDLE *phkResult)
{
    SaveLastError save_le;
    if (Flags != 0 || !phkResult || !tt_mem_writable(phkResult, sizeof(HANDLE)))
        return (LONG)ERR_INVALID_PARAMETER_;
    if (lpMachineName) {
        size_t len = 0;
        if (!tt_peek_len(lpMachineName, &len)) return (LONG)ERR_INVALID_PARAMETER_;
    }
    typedef LONG (WINAPI *rcra_t)(LPCSTR, HANDLE, HANDLE *);
    auto fn = lookup_api<rcra_t>("advapi32", "RegConnectRegistryA");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(lpMachineName, hKey, phkResult);
}

static WINAPI LONG tt_RegConnectRegistryExW(LPCWSTR lpMachineName, HANDLE hKey, ULONG Flags, HANDLE *phkResult)
{
    SaveLastError save_le;
    if (Flags != 0 || !phkResult || !tt_mem_writable(phkResult, sizeof(HANDLE)))
        return (LONG)ERR_INVALID_PARAMETER_;
    if (lpMachineName) {
        size_t len = 0;
        if (!tt_peek_len(lpMachineName, &len)) return (LONG)ERR_INVALID_PARAMETER_;
    }
    typedef LONG (WINAPI *rcrw_t)(LPCWSTR, HANDLE, HANDLE *);
    auto fn = lookup_api<rcrw_t>("advapi32", "RegConnectRegistryW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(lpMachineName, hKey, phkResult);
}

static WINAPI LONG tt_RegRemapPreDefKey(HANDLE hKey, HANDLE hRootKey)
{
    typedef LONG (WINAPI *ropk_t)(HANDLE, HANDLE);
    auto fn = lookup_api<ropk_t>("advapi32", "RegOverridePredefKey");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    return fn(hKey, hRootKey);
}

static WINAPI LONG tt_RemoteRegEnumKeyWrapper(
    HANDLE hKey, DWORD dwIndex, UNICODE_STRING *lpName, UNICODE_STRING *lpClass, FILETIME_ *lpftLastWriteTime)
{
    return tt_PerfRegEnumKey(hKey, dwIndex, lpName, nullptr, lpClass, lpftLastWriteTime);
}

static WINAPI LONG tt_RemoteRegEnumValueWrapper(
    HANDLE hKey, DWORD dwIndex, UNICODE_STRING *lpValueName,
    DWORD *lpType, BYTE *lpData, DWORD *lpcbData, DWORD *lpcbLen)
{
    return tt_PerfRegEnumValue(hKey, dwIndex, lpValueName, nullptr, lpType, lpData, lpcbData, lpcbLen);
}

static WINAPI LONG tt_RemoteRegQueryInfoKeyWrapper(
    HANDLE hKey, UNICODE_STRING *lpClass,
    DWORD *lpcSubKeys, DWORD *lpcbMaxSubKeyLen, DWORD *lpcbMaxClassLen,
    DWORD *lpcValues, DWORD *lpcbMaxValueNameLen, DWORD *lpcbMaxValueLen,
    DWORD *lpcbSecurityDescriptor, FILETIME_ *lpftLastWriteTime)
{
    return tt_PerfRegQueryInfoKey(hKey, lpClass, nullptr,
                                  lpcSubKeys, lpcbMaxSubKeyLen, lpcbMaxClassLen,
                                  lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
                                  lpcbSecurityDescriptor, lpftLastWriteTime);
}

static WINAPI LONG tt_RemoteRegQueryValueWrapper(
    HANDLE hKey, UNICODE_STRING *lpValueName, DWORD *lpType, BYTE *lpData, DWORD *lpcbData, DWORD *lpcbLen)
{
    return tt_PerfRegQueryValue(hKey, lpValueName, nullptr, lpType, lpData, lpcbData, lpcbLen);
}

static WINAPI LONG tt_SafeBaseRegGetKeySecurity(
    HANDLE hKey, DWORD SecurityInformation, void *pSecurityDescriptor, DWORD *lpcbSecurityDescriptor)
{
    DWORD cb = 0;
    if (!lpcbSecurityDescriptor || !tt_mem_writable(lpcbSecurityDescriptor, sizeof(DWORD)) ||
        !tt_probe_peek_copy(&cb, lpcbSecurityDescriptor, sizeof(cb)))
        return (LONG)ERR_INVALID_PARAMETER_;
    if (pSecurityDescriptor && cb > 0 && !tt_mem_writable(pSecurityDescriptor, cb))
        return (LONG)ERR_INVALID_PARAMETER_;
    typedef LONG (WINAPI *rgks_t)(HANDLE, DWORD, void *, DWORD *);
    auto fn = lookup_api<rgks_t>("advapi32", "RegGetKeySecurity");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    LONG r = fn(hKey, SecurityInformation, pSecurityDescriptor, &cb);
    if (!tt_probe_poke_copy(lpcbSecurityDescriptor, &cb, sizeof(cb)))
        return (LONG)ERR_INVALID_PARAMETER_;
    return r;
}

/* ==================================================================
 * Family 6: SCM / Idle Tasks / Misc Internal (13)
 * ================================================================== */

static WINAPI DWORD tt_ADVAPI32_1000(void)
{
    tt_set_last_error(ERR_CALL_NOT_IMPL_);
    return ERR_CALL_NOT_IMPL_;
}

static WINAPI DWORD tt_CheckForHiberboot(BOOLEAN *pHiberboot, BOOLEAN bClearFlag)
{
    (void)bClearFlag;
    if (!pHiberboot || !tt_mem_writable(pHiberboot, sizeof(BOOLEAN)))
        return ERR_INVALID_PARAMETER_;
    BOOLEAN val = FALSE;
    if (!tt_probe_poke_copy(pHiberboot, &val, sizeof(val))) return ERR_INVALID_PARAMETER_;
    return ERR_SUCCESS_;
}

static WINAPI BOOL tt_CreateProcessAsUserSecure(
    HANDLE hToken, LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    void *lpProcessAttributes, void *lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, void *lpEnvironment,
    LPCWSTR lpCurrentDirectory, void *lpStartupInfo, void *lpProcessInformation)
{
    constexpr size_t STARTUPINFO_MIN_SIZE = TT_64 ? 104u : 68u;
    if (!lpStartupInfo || !tt_mem_readable(lpStartupInfo, STARTUPINFO_MIN_SIZE) ||
        !lpProcessInformation || !tt_mem_writable(lpProcessInformation, 2 * sizeof(HANDLE) + 2 * sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t slen = 0;
    if ((lpApplicationName && !tt_peek_len(lpApplicationName, &slen)) ||
        (lpCommandLine && !tt_peek_len(lpCommandLine, &slen)) ||
        (lpCurrentDirectory && !tt_peek_len(lpCurrentDirectory, &slen))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    typedef BOOL (WINAPI *cpau_t)(HANDLE, LPCWSTR, LPWSTR, void *, void *, BOOL, DWORD, void *, LPCWSTR, void *, void *);
    auto fn = lookup_api<cpau_t>("advapi32", "CreateProcessAsUserW");
    if (!fn) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }
    return fn(hToken, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
              bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
              lpStartupInfo, lpProcessInformation);
}

BOOL tt_enum_service_group(bool wide, HANDLE scm, DWORD type, DWORD state, BYTE *buf, DWORD size, DWORD *need, DWORD *count, DWORD *resume, const void *group);   /* services.cpp */
static WINAPI BOOL tt_EnumServiceGroupA(
    HANDLE hSCManager, DWORD dwServiceType, DWORD dwServiceState,
    BYTE *lpServices, DWORD cbBufSize, DWORD *pcbBytesNeeded,
    DWORD *lpServicesReturned, DWORD *lpResumeHandle, LPCSTR pszGroupName)
{
    if (!pcbBytesNeeded || !lpServicesReturned ||
        !tt_mem_writable(pcbBytesNeeded, sizeof(DWORD)) ||
        !tt_mem_writable(lpServicesReturned, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (lpResumeHandle && !tt_mem_writable(lpResumeHandle, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (lpServices && cbBufSize > 0 && !tt_mem_writable(lpServices, cbBufSize)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t glen = 0;
    if (pszGroupName && !tt_peek_len(pszGroupName, &glen)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }

    return tt_enum_service_group(false, hSCManager, dwServiceType, dwServiceState, lpServices, cbBufSize,
                                 pcbBytesNeeded, lpServicesReturned, lpResumeHandle, pszGroupName);
}

static WINAPI BOOL tt_EnumServiceGroupW(
    HANDLE hSCManager, DWORD dwServiceType, DWORD dwServiceState,
    BYTE *lpServices, DWORD cbBufSize, DWORD *pcbBytesNeeded,
    DWORD *lpServicesReturned, DWORD *lpResumeHandle, LPCWSTR pszGroupName)
{
    if (!pcbBytesNeeded || !lpServicesReturned ||
        !tt_mem_writable(pcbBytesNeeded, sizeof(DWORD)) ||
        !tt_mem_writable(lpServicesReturned, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (lpResumeHandle && !tt_mem_writable(lpResumeHandle, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (lpServices && cbBufSize > 0 && !tt_mem_writable(lpServices, cbBufSize)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t glen = 0;
    if (pszGroupName && !tt_peek_len(pszGroupName, &glen)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }

    return tt_enum_service_group(true, hSCManager, dwServiceType, dwServiceState, lpServices, cbBufSize,
                                 pcbBytesNeeded, lpServicesReturned, lpResumeHandle, pszGroupName);
}

static WINAPI DWORD tt_I_ScGetCurrentGroupStateW(HANDLE hSCManager, LPWSTR pszGroupName, DWORD *pdwGroupState)
{
    SaveLastError save_le;
    if (!pdwGroupState || !tt_mem_writable(pdwGroupState, sizeof(DWORD)))
        return ERR_INVALID_PARAMETER_;
    if (pszGroupName) {
        size_t glen = 0;
        if (!tt_peek_len(pszGroupName, &glen))
            return ERR_INVALID_PARAMETER_;
    }

    typedef BOOL (WINAPI *essex_t)(HANDLE, int, DWORD, DWORD, BYTE *, DWORD, DWORD *, DWORD *, DWORD *, LPCWSTR);
    auto fn = lookup_api<essex_t>("advapi32", "EnumServicesStatusExW");
    if (!fn) return ERR_CALL_NOT_IMPL_;

    /* First validate hSCManager + group existence against SERVICE_STATE_ALL (3). */
    DWORD need = 0, cnt = 0, res = 0;
    BOOL ok = fn(hSCManager, 0, 0x33u /* SERVICE_TYPE_ALL */, 3 /* SERVICE_STATE_ALL */,
                 nullptr, 0, &need, &cnt, &res, pszGroupName);
    if (!ok) {
        DWORD err = tt_get_last_error();
        if (err != ERR_MORE_DATA_) return err ? err : ERR_INVALID_HANDLE_;
    }

    /* Check if any service in the group is currently active (SERVICE_ACTIVE = 1). */
    need = 0; cnt = 0; res = 0;
    BOOL ok_act = fn(hSCManager, 0, 0x33u, 1 /* SERVICE_ACTIVE */,
                     nullptr, 0, &need, &cnt, &res, pszGroupName);
    DWORD state = 0; /* GROUP_NOT_STARTED */
    if (!ok_act && tt_get_last_error() == ERR_MORE_DATA_ && need > 0)
        state = 1;   /* GROUP_RUNNING */
    if (!tt_probe_poke_copy(pdwGroupState, &state, sizeof(state))) return ERR_INVALID_PARAMETER_;
    return ERR_SUCCESS_;
}

static WINAPI BOOL tt_I_ScSetServiceBit(
    HANDLE hServiceStatus, DWORD dwServiceBits, BOOL bSetBitsOn, BOOL bUpdateImmediately, LPCWSTR pszTransportName)
{
    typedef BOOL (WINAPI *issbw_t)(HANDLE, DWORD, BOOL, BOOL, LPCWSTR);
    auto fn = lookup_api<issbw_t>("advapi32", "I_ScSetServiceBitsW");
    if (!fn) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }
    return fn(hServiceStatus, dwServiceBits, bSetBitsOn, bUpdateImmediately, pszTransportName);
}

static WINAPI void tt_MIDL_user_free_Ext(void *p)
{
    if (p) tt_heap_free(p);
}

static WINAPI DWORD tt_ProcessIdleTasks(void)
{
    SaveLastError save_le;
    typedef BOOL (WINAPI *se_t)(HANDLE);
    auto se = lookup_api<se_t>("kernel32", "SetEvent");
    tt::ScopedLock l(idle_lock);
    for (size_t i = 0; i < idle_tasks.size; i++) {
        if (idle_tasks.data[i].slot.own_start_ev && se) {
            se(idle_tasks.data[i].slot.own_start_ev);
        }
    }
    return ERR_SUCCESS_;
}

static WINAPI void tt_ProcessIdleTasksW(HANDLE hwnd, HANDLE hinst, LPWSTR lpszCmdLine, int nCmdShow)
{
    (void)hwnd; (void)hinst; (void)lpszCmdLine; (void)nCmdShow;
    tt_ProcessIdleTasks();
}

static WINAPI DWORD tt_RegisterIdleTask(
    DWORD TaskId, HANDLE *ItHandle, HANDLE *StartEvent, HANDLE *StopEvent)
{
    SaveLastError save_le;
    if (!ItHandle || !StartEvent || !StopEvent ||
        !tt_mem_writable(ItHandle, sizeof(HANDLE)) ||
        !tt_mem_writable(StartEvent, sizeof(HANDLE)) ||
        !tt_mem_writable(StopEvent, sizeof(HANDLE)))
        return ERR_INVALID_PARAMETER_;

    typedef HANDLE (WINAPI *ce_t)(void *, BOOL, BOOL, LPCWSTR);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto ce = lookup_api<ce_t>("kernel32", "CreateEventW");
    auto ch = lookup_api<ch_t>("kernel32", "CloseHandle");
    if (!ce || !ch) return ERR_CALL_NOT_IMPL_;

    HANDLE ev_start = ce(nullptr, TRUE, FALSE, nullptr);
    if (!ev_start) return ERR_NOT_ENOUGH_MEMORY_;
    tt::Ref ev_start_obj = tt::handle(ev_start, TT_OBJ_EVENT);
    HANDLE ev_stop = ce(nullptr, TRUE, FALSE, nullptr);
    if (!ev_stop) {
        if (ev_start_obj) tt_handle_close_if(ev_start, ev_start_obj.get());
        return ERR_NOT_ENOUGH_MEMORY_;
    }
    tt::Ref ev_stop_obj = tt::handle(ev_stop, TT_OBJ_EVENT);

    HANDLE cur_proc = (HANDLE)(intptr_t)-1;
    HANDLE own_start = nullptr;
    if (!tt_duplicate_handle_internal(cur_proc, ev_start, cur_proc, &own_start, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */)) {
        if (ev_stop_obj) tt_handle_close_if(ev_stop, ev_stop_obj.get());
        if (ev_start_obj) tt_handle_close_if(ev_start, ev_start_obj.get());
        return ERR_NOT_ENOUGH_MEMORY_;
    }
    tt::Ref own_start_obj = tt::handle(own_start, TT_OBJ_EVENT);

    HANDLE h_out = nullptr;
    {
        tt::ScopedLock l(idle_lock);
        for (;;) {
            uintptr_t raw = 0x20000u + (idle_handle_seq++ << 2);
            HANDLE cand = reinterpret_cast<HANDLE>(raw);
            if (cand && cand != (HANDLE)(intptr_t)-1 && !idle_tasks.contains(cand)) {
                if (idle_tasks.insert(cand, IdleTaskSlot{ TaskId, own_start, ev_start, ev_stop }))
                    h_out = cand;
                break;
            }
        }
    }
    if (!h_out) {
        if (own_start_obj) tt_handle_close_if(own_start, own_start_obj.get());
        if (ev_stop_obj) tt_handle_close_if(ev_stop, ev_stop_obj.get());
        if (ev_start_obj) tt_handle_close_if(ev_start, ev_start_obj.get());
        return ERR_NO_SYSTEM_RESOURCES_;
    }

    if (!tt_probe_poke_copy(StartEvent, &ev_start, sizeof(ev_start)) ||
        !tt_probe_poke_copy(StopEvent, &ev_stop, sizeof(ev_stop)) ||
        !tt_probe_poke_copy(ItHandle, &h_out, sizeof(h_out))) {
        HANDLE own_ev = nullptr;
        bool erased = false;
        {
            tt::ScopedLock l(idle_lock);
            erased = idle_tasks.erase(h_out, &own_ev);
        }
        if (erased) {
            if (own_ev && own_start_obj) tt_handle_close_if(own_ev, own_start_obj.get());
            if (ev_stop_obj) tt_handle_close_if(ev_stop, ev_stop_obj.get());
            if (ev_start_obj) tt_handle_close_if(ev_start, ev_start_obj.get());
        }
        return ERR_INVALID_PARAMETER_;
    }
    return ERR_SUCCESS_;
}

static WINAPI void tt_UnregisterIdleTask(HANDLE ItHandle, HANDLE StartEvent, HANDLE StopEvent)
{
    SaveLastError save_le;
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto ch = lookup_api<ch_t>("kernel32", "CloseHandle");
    HANDLE own_ev = nullptr;
    if (ItHandle && ItHandle != (HANDLE)(intptr_t)-1) {
        tt::ScopedLock l(idle_lock);
        idle_tasks.erase(ItHandle, &own_ev);
    }
    if (ch) {
        if (own_ev) ch(own_ev);
        if (StartEvent) ch(StartEvent);
        if (StopEvent && StopEvent != StartEvent) ch(StopEvent);
    }
}

static WINAPI LONG tt_Wow64Win32ApiEntry(DWORD dwFuncNumber, DWORD dwFlag, DWORD dwRes)
{
    (void)dwFuncNumber;
    (void)dwFlag;
    if (dwRes != 0) return (LONG)ERR_INVALID_PARAMETER_;
    return (LONG)ERR_CALL_NOT_IMPL_;
}

/* ==================================================================
 * Export Table — 82 advapi32-only exports (Wave ADV-2, Topic 537)
 * ================================================================== */

TT_EXPORTS("advapi32", advapi32_etw_elf_reg,
    /* 1. Documented (3) */
    TT_X(OperationEnd),
    TT_X(OperationStart),
    TT_X(RegDeleteKeyTransactedA),
    /* 2. P1-6 ETW / PerfReg / WMI Trace (13) */
    TT_X(EventWriteEndScenario),
    TT_X(EventWriteStartScenario),
    TT_X(PerfRegCloseKey),
    TT_X(PerfRegEnumKey),
    TT_X(PerfRegEnumValue),
    TT_X(PerfRegQueryInfoKey),
    TT_X(PerfRegQueryValue),
    TT_X(PerfRegSetValue),
    TT_X(WmiCloseTraceWithCursor),
    TT_X(WmiGetFirstTraceOffset),
    TT_X(WmiGetTraceHeader),
    TT_X(WmiOpenTraceWithCursor),
    TT_X(WmiParseTraceEvent),
    /* 3. WMI Extra (9) */
    TT_X(WdmWmiServiceMain),
    TT_X(WmiConvertTimestamp),
    TT_X(WmiGetNextEvent),
    TT_X(WmiQueryAllDataMultipleA),
    TT_X(WmiQueryAllDataMultipleW),
    TT_X(WmiQuerySingleInstanceMultipleA),
    TT_X(WmiQuerySingleInstanceMultipleW),
    TT_X(WmiReceiveNotificationsA),
    TT_X(WmiReceiveNotificationsW),
    /* 4. EventLog RPC Client Elf* + NamedPipe User (23) */
    TT_X(ElfBackupEventLogFileA),
    TT_X(ElfBackupEventLogFileW),
    TT_X(ElfChangeNotify),
    TT_X(ElfClearEventLogFileA),
    TT_X(ElfClearEventLogFileW),
    TT_X(ElfCloseEventLog),
    TT_X(ElfDeregisterEventSource),
    TT_X(ElfDeregisterEventSourceW),
    TT_X(ElfFlushEventLog),
    TT_X(ElfNumberOfRecords),
    TT_X(ElfOldestRecord),
    TT_X(ElfOpenBackupEventLogA),
    TT_X(ElfOpenBackupEventLogW),
    TT_X(ElfOpenEventLogA),
    TT_X(ElfOpenEventLogW),
    TT_X(ElfReadEventLogA),
    TT_X(ElfReadEventLogW),
    TT_X(ElfRegisterEventSourceA),
    TT_X(ElfRegisterEventSourceW),
    TT_X(ElfReportEventA),
    TT_X(ElfReportEventAndSourceW),
    TT_X(ElfReportEventW),
    TT_X(NpGetUserName),
    /* 5. Registry Internals BaseReg* / RemoteReg* (21) */
    TT_X(BaseRegCloseKey),
    TT_X(BaseRegCreateKey),
    TT_X(BaseRegDeleteKeyEx),
    TT_X(BaseRegDeleteValue),
    TT_X(BaseRegFlushKey),
    TT_X(BaseRegGetVersion),
    TT_X(BaseRegLoadKey),
    TT_X(BaseRegOpenKey),
    TT_X(BaseRegRestoreKey),
    TT_X(BaseRegSaveKeyEx),
    TT_X(BaseRegSetKeySecurity),
    TT_X(BaseRegSetValue),
    TT_X(BaseRegUnLoadKey),
    TT_X(RegConnectRegistryExA),
    TT_X(RegConnectRegistryExW),
    TT_X(RegRemapPreDefKey),
    TT_X(RemoteRegEnumKeyWrapper),
    TT_X(RemoteRegEnumValueWrapper),
    TT_X(RemoteRegQueryInfoKeyWrapper),
    TT_X(RemoteRegQueryValueWrapper),
    TT_X(SafeBaseRegGetKeySecurity),
    /* 6. SCM / Idle Tasks / Misc Internal (13) */
    TT_X(ADVAPI32_1000),
    TT_X(CheckForHiberboot),
    TT_X(CreateProcessAsUserSecure),
    TT_X(EnumServiceGroupA),
    TT_X(EnumServiceGroupW),
    TT_X(I_ScGetCurrentGroupStateW),
    TT_X(I_ScSetServiceBit),
    TT_X(MIDL_user_free_Ext),
    TT_X(ProcessIdleTasks),
    TT_X(ProcessIdleTasksW),
    TT_X(RegisterIdleTask),
    TT_X(UnregisterIdleTask),
    TT_X(Wow64Win32ApiEntry))
