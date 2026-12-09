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
#include "com.h"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <pthread.h>
#include <string>
#include <vector>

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

struct SaveLastError {
    DWORD saved;
    SaveLastError() : saved(tt_get_last_error()) {}
    ~SaveLastError() { tt_set_last_error(saved); }
    SaveLastError(const SaveLastError &) = delete;
    SaveLastError &operator=(const SaveLastError &) = delete;
};

constexpr ULONG OPERATION_API_VERSION_             = 1;
constexpr ULONG OPERATION_START_TRACE_CUR_THREAD_  = 0x1;
constexpr ULONG OPERATION_END_DISCARD_             = 0x1;

constexpr ULONG REG_NONE_     = 0;
constexpr ULONG REG_SZ_       = 1;
constexpr ULONG REG_BINARY_   = 3;
constexpr ULONG REG_MULTI_SZ_ = 7;

constexpr ULONG MAX_ETW_DATA_DESCS_ = 128;
constexpr size_t MAX_STR_CHARS_     = 32768;
constexpr size_t MAX_ETL_FILE_BYTES_ = 64u << 20;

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

static bool probe_user_sid(const void *sid, NTSTATUS *out_st)
{
    if (!sid) return true;
    if (!tt_mem_readable(sid, 8)) {
        if (out_st) *out_st = ST_ACCESS_VIOLATION_;
        return false;
    }
    BYTE hdr[2] = {};
    memcpy(hdr, sid, sizeof(hdr));
    if (hdr[0] != 1 || hdr[1] > 15) {
        if (out_st) *out_st = ST_INVALID_SID_;
        return false;
    }
    size_t full_len = 8u + 4u * (size_t)hdr[1];
    if (!tt_mem_readable(sid, full_len)) {
        if (out_st) *out_st = ST_ACCESS_VIOLATION_;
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

struct PERF_DATA_BLOCK_ {
    WCHAR Signature[4];
    DWORD LittleEndian;
    DWORD Version;
    DWORD Revision;
    DWORD TotalByteLength;
    DWORD HeaderLength;
    DWORD NumObjectTypes;
    LONG DefaultObject;
    SYSTEMTIME_ SystemTime;
    alignas(8) LONGLONG PerfTime;
    alignas(8) LONGLONG PerfFreq;
    alignas(8) LONGLONG PerfTime100nSec;
    DWORD SystemNameLength;
    DWORD SystemNameOffset;
};
static_assert(sizeof(PERF_DATA_BLOCK_) == 88 && offsetof(PERF_DATA_BLOCK_, PerfTime) == 56 &&
              offsetof(PERF_DATA_BLOCK_, SystemNameOffset) == 84, "PERF_DATA_BLOCK");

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

struct ENUM_SERVICE_STATUSA_ {
    char *lpServiceName;
    char *lpDisplayName;
    DWORD ServiceStatus[7];
};
static_assert(sizeof(ENUM_SERVICE_STATUSA_) == (TT_64 ? 48 : 36), "ENUM_SERVICE_STATUSA");

struct ENUM_SERVICE_STATUSW_ {
    WCHAR *lpServiceName;
    WCHAR *lpDisplayName;
    DWORD ServiceStatus[7];
};
static_assert(sizeof(ENUM_SERVICE_STATUSW_) == (TT_64 ? 48 : 36), "ENUM_SERVICE_STATUSW");

struct ENUM_SERVICE_STATUS_PROCESSA_ {
    char *lpServiceName;
    char *lpDisplayName;
    DWORD ServiceStatusProcess[9];
};
static_assert(sizeof(ENUM_SERVICE_STATUS_PROCESSA_) == (TT_64 ? 56 : 44), "ENUM_SERVICE_STATUS_PROCESSA");

struct ENUM_SERVICE_STATUS_PROCESSW_ {
    WCHAR *lpServiceName;
    WCHAR *lpDisplayName;
    DWORD ServiceStatusProcess[9];
};
static_assert(sizeof(ENUM_SERVICE_STATUS_PROCESSW_) == (TT_64 ? 56 : 44), "ENUM_SERVICE_STATUS_PROCESSW");

/* ------------------------------------------------------------------ safe string/struct probing */

static bool read_ansi_string(const ANSI_STRING_ *as, std::string &out, bool allow_null)
{
    out.clear();
    if (!as) return allow_null;
    if (!tt_mem_readable(as, sizeof(ANSI_STRING_))) return false;
    ANSI_STRING_ s;
    memcpy(&s, as, sizeof(s));
    if (s.Length == 0) return true;
    if (!s.Buffer || !tt_mem_readable(s.Buffer, s.Length)) return false;
    size_t len = s.Length;
    while (len > 0 && s.Buffer[len - 1] == '\0') len--;
    out.assign(s.Buffer, len);
    return true;
}

static bool read_unicode_string(const UNICODE_STRING *us, std::u16string &out, bool allow_null)
{
    out.clear();
    if (!us) return allow_null;
    if (!tt_mem_readable(us, sizeof(UNICODE_STRING))) return false;
    UNICODE_STRING u;
    memcpy(&u, us, sizeof(u));
    if (u.Length == 0) return true;
    if ((u.Length & 1u) != 0 || !u.Buffer || !tt_mem_readable(u.Buffer, u.Length)) return false;
    size_t n = u.Length / sizeof(WCHAR);
    out.resize(n);
    memcpy(out.data(), u.Buffer, u.Length);
    while (!out.empty() && out.back() == 0) out.pop_back();
    return true;
}

static LONG write_unicode_string(UNICODE_STRING *us, const std::u16string &src, bool include_nul_in_len)
{
    if (!us || !tt_mem_writable(us, sizeof(UNICODE_STRING))) return (LONG)ERR_INVALID_PARAMETER_;
    UNICODE_STRING u;
    memcpy(&u, us, sizeof(u));
    size_t cch_with_nul = src.size() + 1;
    size_t need_bytes = 0;
    if (!tt::checked_mul(cch_with_nul, sizeof(WCHAR), &need_bytes) || need_bytes > 0xFFFEu)
        return (LONG)ERR_MORE_DATA_;
    if (u.MaximumLength < need_bytes) return (LONG)ERR_MORE_DATA_;
    if (!u.Buffer || !tt_mem_writable(u.Buffer, need_bytes)) return (LONG)ERR_INVALID_PARAMETER_;
    if (!src.empty()) memcpy(u.Buffer, src.data(), src.size() * sizeof(WCHAR));
    WCHAR nul = 0;
    memcpy(reinterpret_cast<BYTE *>(u.Buffer) + src.size() * sizeof(WCHAR), &nul, sizeof(WCHAR));
    u.Length = static_cast<USHORT>(include_nul_in_len ? need_bytes : (src.size() * sizeof(WCHAR)));
    memcpy(us, &u, sizeof(u));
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
static std::vector<OpRecord> active_ops;
constexpr size_t MAX_ACTIVE_OPS_ = 256;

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

static std::vector<BYTE> build_perf_data_block()
{
    SaveLastError save_le;
    WCHAR comp_buf[64] = {};
    DWORD comp_len = 64;
    typedef BOOL (WINAPI *gcn_t)(WCHAR *, DWORD *);
    auto gcn = lookup_api<gcn_t>("kernel32", "GetComputerNameW");
    std::u16string host;
    if (gcn && gcn(comp_buf, &comp_len) && comp_len > 0 && comp_len < 64) {
        host.assign(reinterpret_cast<const char16_t *>(comp_buf), comp_len);
    } else {
        host = u"LOCALHOST";
    }

    size_t name_bytes = (host.size() + 1) * sizeof(WCHAR);
    size_t total = (sizeof(PERF_DATA_BLOCK_) + name_bytes + 7u) & ~size_t(7);

    PERF_DATA_BLOCK_ hdr{};
    hdr.Signature[0] = 'P';
    hdr.Signature[1] = 'E';
    hdr.Signature[2] = 'R';
    hdr.Signature[3] = 'F';
    hdr.LittleEndian = 1;
    hdr.Version = 1;
    hdr.Revision = 1;
    hdr.TotalByteLength = (DWORD)total;
    hdr.HeaderLength = (DWORD)total;
    hdr.NumObjectTypes = 0;
    hdr.DefaultObject = -1;

    typedef void (WINAPI *gst_t)(SYSTEMTIME_ *);
    typedef void (WINAPI *gsft_t)(FILETIME_ *);
    typedef BOOL (WINAPI *qp_t)(LONGLONG *);
    if (auto gst = lookup_api<gst_t>("kernel32", "GetSystemTime")) gst(&hdr.SystemTime);
    if (auto qpc = lookup_api<qp_t>("kernel32", "QueryPerformanceCounter")) qpc(&hdr.PerfTime);
    if (auto qpf = lookup_api<qp_t>("kernel32", "QueryPerformanceFrequency")) qpf(&hdr.PerfFreq);
    if (hdr.PerfFreq == 0) hdr.PerfFreq = 10000000LL;
    FILETIME_ ft{};
    if (auto gsft = lookup_api<gsft_t>("kernel32", "GetSystemTimeAsFileTime")) gsft(&ft);
    hdr.PerfTime100nSec = ((LONGLONG)ft.dwHighDateTime << 32) | (LONGLONG)ft.dwLowDateTime;
    hdr.SystemNameLength = (DWORD)name_bytes;
    hdr.SystemNameOffset = (DWORD)sizeof(PERF_DATA_BLOCK_);

    std::vector<BYTE> out(total, 0);
    memcpy(out.data(), &hdr, sizeof(hdr));
    memcpy(out.data() + sizeof(hdr), host.data(), host.size() * sizeof(WCHAR));
    return out;
}

static std::vector<BYTE> build_perf_text_multi_sz(bool help)
{
    static const char16_t kCounter[] = u"1\0" u"1847\0" u"2\0" u"System\0" u"4\0" u"Memory\0" u"238\0" u"Processor\0";
    static const char16_t kHelp[]    = u"1\0" u"1847\0" u"3\0" u"System performance counters\0"
                                       u"5\0" u"Memory performance counters\0" u"239\0" u"Processor performance counters\0";
    const char16_t *p = help ? kHelp : kCounter;
    /* Literals end with explicit '\0' plus the compiler's implicit '\0' (double-NUL REG_MULTI_SZ). */
    size_t units = help ? (sizeof(kHelp) / sizeof(char16_t)) : (sizeof(kCounter) / sizeof(char16_t));
    std::vector<BYTE> out(units * sizeof(WCHAR), 0);
    memcpy(out.data(), p, units * sizeof(WCHAR));
    return out;
}

/* ================================================================== 2b. WMI Trace Cursor Table */

constexpr ULONG MAX_TRACE_CURSORS_ = 256;
constexpr ULONG WMI_BUFFER_HDR_SIZE_ = 0x48u; /* sizeof(WMI_BUFFER_HEADER) */
constexpr ULONGLONG INVALID_TRACE_HANDLE_ = ~0ULL;

struct TraceCursorSlot {
    uint32_t gen = 0;
    ULONG buf_size = 65536;
    ULONG first_offset = WMI_BUFFER_HDR_SIZE_;
    ULONG cursor_pos = WMI_BUFFER_HDR_SIZE_;
    LONGLONG perf_freq = 10000000LL;
    LONGLONG start_time = 0;
    BYTE *etl_data = nullptr; /* Guest Win32 heap allocation (tt_heap_alloc / tt_heap_free) */
    size_t etl_size = 0;
};

static pthread_mutex_t cursor_lock = PTHREAD_MUTEX_INITIALIZER;
static TraceCursorSlot trace_cursors[MAX_TRACE_CURSORS_];
static uint32_t cursor_gen_seq = 1;

static TraceCursorSlot *find_cursor_locked(ULONGLONG h)
{
    if (h == 0 || h == INVALID_TRACE_HANDLE_) return nullptr;
    uint32_t idx = (uint32_t)(h & 0xFFFFu);
    uint32_t gen = (uint32_t)(h >> 16);
    if (idx >= MAX_TRACE_CURSORS_ || gen == 0) return nullptr;
    if ((h >> 48) != 0) return nullptr;
    if (trace_cursors[idx].gen != gen) return nullptr;
    return &trace_cursors[idx];
}

static bool load_etl_file_if_present(const WCHAR *path, BYTE **out_buf, size_t *out_size)
{
    *out_buf = nullptr;
    *out_size = 0;
    if (!path) return false;
    size_t plen = 0;
    if (!tt_safe_cwcsnlen(path, MAX_STR_CHARS_, &plen) || plen == 0) return false;
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *gfs_t)(HANDLE, LONGLONG *);
    typedef BOOL (WINAPI *rf_t)(HANDLE, void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto cf  = lookup_api<cf_t>("kernel32", "CreateFileW");
    auto gfs = lookup_api<gfs_t>("kernel32", "GetFileSizeEx");
    auto rf  = lookup_api<rf_t>("kernel32", "ReadFile");
    auto ch  = lookup_api<ch_t>("kernel32", "CloseHandle");
    if (!cf || !gfs || !rf || !ch) return false;
    HANDLE f = cf(path, 0x80000000u /* GENERIC_READ */, 7 /* FILE_SHARE_R/W/D */, nullptr, 3 /* OPEN_EXISTING */, 0x80, nullptr);
    if (f == (HANDLE)(intptr_t)-1 || !f) return false;
    LONGLONG fsz = 0;
    bool ok = false;
    if (gfs(f, &fsz) && fsz > 0 && (uint64_t)fsz <= MAX_ETL_FILE_BYTES_) {
        BYTE *buf = static_cast<BYTE *>(tt_heap_alloc((size_t)fsz, false));
        if (buf) {
            DWORD total = 0;
            ok = true;
            while (total < (DWORD)fsz) {
                DWORD chunk = 0;
                if (!rf(f, buf + total, (DWORD)fsz - total, &chunk, nullptr) || chunk == 0) {
                    ok = false;
                    break;
                }
                total += chunk;
            }
            if (ok) {
                *out_buf = buf;
                *out_size = (size_t)fsz;
            } else {
                tt_heap_free(buf);
            }
        }
    }
    ch(f);
    return ok;
}

static ULONG parse_event_from_buffer(const BYTE *buf, ULONG buf_size, ULONG offset, ETW_EVENT_TRACE_ *out_ev, ULONG *out_event_size)
{
    if (!buf || !out_ev) return ERR_INVALID_PARAMETER_;
    if (offset > buf_size || buf_size - offset < sizeof(ETW_EVENT_TRACE_HEADER_))
        return ERR_MORE_DATA_;

    ETW_EVENT_TRACE_HEADER_ hdr{};
    memcpy(&hdr, buf + offset, sizeof(hdr));
    if (hdr.Size < sizeof(ETW_EVENT_TRACE_HEADER_)) return ERR_INVALID_DATA_;
    if ((ULONG)hdr.Size > buf_size - offset) return ERR_MORE_DATA_;

    ETW_EVENT_TRACE_ ev{};
    ev.Header = hdr;
    ev.MofLength = (ULONG)hdr.Size - (ULONG)sizeof(ETW_EVENT_TRACE_HEADER_);
    ev.MofData = ev.MofLength ? const_cast<BYTE *>(buf + offset + sizeof(ETW_EVENT_TRACE_HEADER_)) : nullptr;
    memcpy(out_ev, &ev, sizeof(ev));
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

constexpr ULONG MAX_IDLE_TASKS_ = 256;
struct IdleTaskSlot {
    uint32_t gen = 0;
    DWORD task_id = 0;
    HANDLE own_start_ev = nullptr;
    HANDLE caller_start_ev = nullptr;
    HANDLE caller_stop_ev = nullptr;
};
static pthread_mutex_t idle_lock = PTHREAD_MUTEX_INITIALIZER;
static IdleTaskSlot idle_slots[MAX_IDLE_TASKS_];
static uint32_t idle_gen_seq = 1;

/* ================================================================== 6b. Service Group Packing */

template <typename CharT, typename DstRecT, typename SrcRecT>
static BOOL pack_service_group_entries(
    const BYTE *src_buf, DWORD src_count,
    BYTE *dst_buf, DWORD dst_size,
    DWORD *pcbBytesNeeded, DWORD *lpServicesReturned, DWORD *lpResumeHandle)
{
    DWORD start = 0;
    if (lpResumeHandle) memcpy(&start, lpResumeHandle, sizeof(start));
    if (start > src_count) start = src_count;

    auto str_len_z = [](const CharT *s) -> size_t {
        if (!s) return 1;
        size_t n = 0;
        while (s[n]) n++;
        return n + 1;
    };

    const SrcRecT *src = reinterpret_cast<const SrcRecT *>(src_buf);
    size_t used = 0;
    DWORD fit = 0;
    for (DWORD i = start; i < src_count; i++) {
        size_t n1 = str_len_z(src[i].lpServiceName);
        size_t n2 = str_len_z(src[i].lpDisplayName);
        size_t add = sizeof(DstRecT) + (n1 + n2) * sizeof(CharT);
        if (!dst_buf || used + add > dst_size) break;
        used += add;
        fit++;
    }

    if (fit > 0 && dst_buf) {
        DstRecT *dst = reinterpret_cast<DstRecT *>(dst_buf);
        BYTE *str_cursor = dst_buf + fit * sizeof(DstRecT);
        for (DWORD k = 0; k < fit; k++) {
            const SrcRecT &s = src[start + k];
            size_t n1 = str_len_z(s.lpServiceName);
            size_t n2 = str_len_z(s.lpDisplayName);
            CharT *p1 = reinterpret_cast<CharT *>(str_cursor);
            if (s.lpServiceName) memcpy(p1, s.lpServiceName, n1 * sizeof(CharT));
            else *p1 = 0;
            str_cursor += n1 * sizeof(CharT);

            CharT *p2 = reinterpret_cast<CharT *>(str_cursor);
            if (s.lpDisplayName) memcpy(p2, s.lpDisplayName, n2 * sizeof(CharT));
            else *p2 = 0;
            str_cursor += n2 * sizeof(CharT);

            DstRecT rec{};
            rec.lpServiceName = p1;
            rec.lpDisplayName = p2;
            memcpy(rec.ServiceStatus, s.ServiceStatusProcess, sizeof(rec.ServiceStatus));
            memcpy(&dst[k], &rec, sizeof(rec));
        }
    }

    memcpy(lpServicesReturned, &fit, sizeof(fit));
    if (start + fit < src_count) {
        size_t rest = 0;
        for (DWORD i = start + fit; i < src_count; i++) {
            size_t n1 = str_len_z(src[i].lpServiceName);
            size_t n2 = str_len_z(src[i].lpDisplayName);
            rest += sizeof(DstRecT) + (n1 + n2) * sizeof(CharT);
        }
        DWORD need_dw = (DWORD)rest;
        memcpy(pcbBytesNeeded, &need_dw, sizeof(need_dw));
        if (lpResumeHandle) {
            DWORD next_res = start + fit;
            memcpy(lpResumeHandle, &next_res, sizeof(next_res));
        }
        tt_set_last_error(ERR_MORE_DATA_);
        return FALSE;
    }

    DWORD zero = 0;
    memcpy(pcbBytesNeeded, &zero, sizeof(zero));
    if (lpResumeHandle) memcpy(lpResumeHandle, &zero, sizeof(zero));
    return TRUE;
}

} /* anonymous namespace */

/* ==================================================================
 * Family 1: Documented (3)
 * ================================================================== */

static WINAPI BOOL tt_OperationStart(OPERATION_START_PARAMETERS_ *params)
{
    if (!params || !tt_mem_readable(params, sizeof(OPERATION_START_PARAMETERS_))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    OPERATION_START_PARAMETERS_ p{};
    memcpy(&p, params, sizeof(p));
    if (p.Version != OPERATION_API_VERSION_ || (p.Flags & ~OPERATION_START_TRACE_CUR_THREAD_) != 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    DWORD tid = (p.Flags & OPERATION_START_TRACE_CUR_THREAD_) ? current_tid() : 0;
    LONGLONG now = query_qpc_now();
    {
        tt::ScopedLock l(op_lock);
        bool updated = false;
        for (auto &rec : active_ops) {
            if (rec.id == p.OperationId && rec.tid == tid) {
                rec.flags = p.Flags;
                rec.start_qpc = now;
                updated = true;
                break;
            }
        }
        if (!updated) {
            if (active_ops.size() >= MAX_ACTIVE_OPS_) active_ops.erase(active_ops.begin());
            active_ops.push_back({ p.OperationId, tid, p.Flags, now });
        }
    }
    tt_set_last_error(ERR_SUCCESS_);
    return TRUE;
}

static WINAPI BOOL tt_OperationEnd(OPERATION_END_PARAMETERS_ *params)
{
    if (!params || !tt_mem_readable(params, sizeof(OPERATION_END_PARAMETERS_))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    OPERATION_END_PARAMETERS_ p{};
    memcpy(&p, params, sizeof(p));
    if (p.Version != OPERATION_API_VERSION_ || (p.Flags & ~OPERATION_END_DISCARD_) != 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    DWORD tid = current_tid();
    {
        tt::ScopedLock l(op_lock);
        for (auto it = active_ops.begin(); it != active_ops.end(); ++it) {
            if (it->id == p.OperationId && (it->tid == 0 || it->tid == tid)) {
                active_ops.erase(it);
                break;
            }
        }
    }
    tt_set_last_error(ERR_SUCCESS_);
    return TRUE;
}

static WINAPI LONG tt_RegDeleteKeyTransactedA(
    HANDLE hKey, LPCSTR lpSubKey, DWORD samDesired, DWORD Reserved, HANDLE hTransaction, void *pExtendedParameter)
{
    (void)hTransaction;
    if (Reserved != 0 || pExtendedParameter != nullptr) return (LONG)ERR_INVALID_PARAMETER_;
    if (lpSubKey) {
        size_t slen = 0;
        if (!tt_safe_cstrnlen(lpSubKey, MAX_STR_CHARS_, &slen)) return (LONG)ERR_INVALID_PARAMETER_;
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
    if (!tt_mem_writable(phKey, sizeof(HANDLE))) return (LONG)ERR_INVALID_HANDLE_;
    HANDLE h = nullptr;
    memcpy(&h, phKey, sizeof(h));
    if (!h) return (LONG)ERR_INVALID_HANDLE_;
    if (perf_hkey_kind(h)) {
        HANDLE zero = nullptr;
        memcpy(phKey, &zero, sizeof(zero));
        return (LONG)ERR_SUCCESS_;
    }
    typedef LONG (WINAPI *rck_t)(HANDLE);
    auto fn = lookup_api<rck_t>("advapi32", "RegCloseKey");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    LONG r = fn(h);
    if (r == (LONG)ERR_SUCCESS_) {
        HANDLE zero = nullptr;
        memcpy(phKey, &zero, sizeof(zero));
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

    typedef LONG (WINAPI *rekw_t)(HANDLE, DWORD, LPWSTR, DWORD *, DWORD *, LPWSTR, DWORD *, void *);
    auto fn = lookup_api<rekw_t>("advapi32", "RegEnumKeyExW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;

    WCHAR name_buf[260] = {};
    DWORD name_cch = 260;
    WCHAR cls_buf[260] = {};
    DWORD cls_cch = 260;
    FILETIME_ ft{};
    LONG r = fn(hKey, dwIndex, name_buf, &name_cch, nullptr,
                lpClass ? cls_buf : nullptr, lpClass ? &cls_cch : nullptr,
                lpftLastWriteTime ? &ft : nullptr);
    if (r != (LONG)ERR_SUCCESS_) return r;

    std::u16string wname(reinterpret_cast<const char16_t *>(name_buf), name_cch);
    LONG wr = write_unicode_string(lpName, wname, true);
    if (wr != (LONG)ERR_SUCCESS_) return wr;
    if (lpClass) {
        std::u16string wcls(reinterpret_cast<const char16_t *>(cls_buf), cls_cch);
        wr = write_unicode_string(lpClass, wcls, true);
        if (wr != (LONG)ERR_SUCCESS_) return wr;
    }
    if (lpftLastWriteTime) memcpy(lpftLastWriteTime, &ft, sizeof(ft));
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
        memcpy(&avail, lpcbData, sizeof(avail));
        if (lpData && avail > 0 && !tt_mem_writable(lpData, avail)) return (LONG)ERR_INVALID_PARAMETER_;

        std::vector<BYTE> payload;
        DWORD vtype = REG_BINARY_;
        if (pk == 1) {
            payload = build_perf_data_block();
            vtype = REG_BINARY_;
        } else {
            bool want_help = (vname.size() == 4 &&
                              (vname[0] == 'H' || vname[0] == 'h') &&
                              (vname[1] == 'E' || vname[1] == 'e') &&
                              (vname[2] == 'L' || vname[2] == 'l') &&
                              (vname[3] == 'P' || vname[3] == 'p'));
            payload = build_perf_text_multi_sz(want_help);
            vtype = REG_MULTI_SZ_;
        }
        DWORD need = (DWORD)payload.size();
        if (lpType) memcpy(lpType, &vtype, sizeof(vtype));
        if (!lpData || avail < need) {
            memcpy(lpcbData, &need, sizeof(need));
            if (lpcbLen) { DWORD z = 0; memcpy(lpcbLen, &z, sizeof(z)); }
            return (LONG)ERR_MORE_DATA_;
        }
        memcpy(lpData, payload.data(), need);
        memcpy(lpcbData, &need, sizeof(need));
        if (lpcbLen) memcpy(lpcbLen, &need, sizeof(need));
        return (LONG)ERR_SUCCESS_;
    }

    if (lpData && lpcbData) {
        DWORD avail = 0;
        memcpy(&avail, lpcbData, sizeof(avail));
        if (avail > 0 && !tt_mem_writable(lpData, avail)) return (LONG)ERR_INVALID_PARAMETER_;
    }

    typedef LONG (WINAPI *rqvw_t)(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
    auto fn = lookup_api<rqvw_t>("advapi32", "RegQueryValueExW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    DWORD ty = 0;
    DWORD cb = 0;
    if (lpcbData) memcpy(&cb, lpcbData, sizeof(cb));
    LONG r = fn(hKey, reinterpret_cast<LPCWSTR>(vname.c_str()), nullptr,
                lpType ? &ty : nullptr, lpData, lpcbData ? &cb : nullptr);
    if (lpType && (r == (LONG)ERR_SUCCESS_ || r == (LONG)ERR_MORE_DATA_)) memcpy(lpType, &ty, sizeof(ty));
    if (lpcbData) memcpy(lpcbData, &cb, sizeof(cb));
    if (lpcbLen) {
        DWORD out_len = (r == (LONG)ERR_SUCCESS_ && lpData) ? cb : 0;
        memcpy(lpcbLen, &out_len, sizeof(out_len));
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
                    if (lpType) { DWORD ty = REG_BINARY_; memcpy(lpType, &ty, sizeof(ty)); }
                    if (lpcbLen) { DWORD z = 0; memcpy(lpcbLen, &z, sizeof(z)); }
                    return (LONG)ERR_SUCCESS_;
                }
                return tt_PerfRegQueryValue(hKey, &vn, nullptr, lpType, lpData, lpcbData, lpcbLen);
            }
            if (lpcbLen) { DWORD z = 0; memcpy(lpcbLen, &z, sizeof(z)); }
            return (LONG)ERR_SUCCESS_;
        } else {
            if (dwIndex > 1) return (LONG)ERR_NO_MORE_ITEMS_;
            std::u16string vname = (dwIndex == 0) ? u"Counter" : u"Help";
            LONG wr = write_unicode_string(lpValueName, vname, true);
            if (wr != (LONG)ERR_SUCCESS_) return wr;
            if (lpType) { DWORD ty = REG_MULTI_SZ_; memcpy(lpType, &ty, sizeof(ty)); }
            if (lpcbData) {
                UNICODE_STRING vn{};
                vn.Length = (USHORT)(vname.size() * sizeof(WCHAR));
                vn.MaximumLength = (USHORT)((vname.size() + 1) * sizeof(WCHAR));
                vn.Buffer = reinterpret_cast<WCHAR *>(const_cast<char16_t *>(vname.c_str()));
                return tt_PerfRegQueryValue(hKey, &vn, nullptr, lpType, lpData, lpcbData, lpcbLen);
            }
            if (lpcbLen) { DWORD z = 0; memcpy(lpcbLen, &z, sizeof(z)); }
            return (LONG)ERR_SUCCESS_;
        }
    }

    if (lpData && lpcbData) {
        DWORD avail = 0;
        memcpy(&avail, lpcbData, sizeof(avail));
        if (avail > 0 && !tt_mem_writable(lpData, avail)) return (LONG)ERR_INVALID_PARAMETER_;
    }

    typedef LONG (WINAPI *revw_t)(HANDLE, DWORD, LPWSTR, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *);
    auto fn = lookup_api<revw_t>("advapi32", "RegEnumValueW");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;

    std::vector<WCHAR> nbuf(16384, 0);
    DWORD ncch = (DWORD)nbuf.size();
    DWORD ty = 0;
    DWORD cb = 0;
    if (lpcbData) memcpy(&cb, lpcbData, sizeof(cb));
    LONG r = fn(hKey, dwIndex, nbuf.data(), &ncch, nullptr,
                lpType ? &ty : nullptr, lpData, lpcbData ? &cb : nullptr);
    if (r != (LONG)ERR_SUCCESS_) {
        if (r == (LONG)ERR_MORE_DATA_) {
            if (lpType) memcpy(lpType, &ty, sizeof(ty));
            if (lpcbData) memcpy(lpcbData, &cb, sizeof(cb));
            if (lpcbLen) { DWORD z = 0; memcpy(lpcbLen, &z, sizeof(z)); }
        }
        return r;
    }
    std::u16string wname(reinterpret_cast<const char16_t *>(nbuf.data()), ncch);
    LONG wr = write_unicode_string(lpValueName, wname, true);
    if (wr != (LONG)ERR_SUCCESS_) return wr;
    if (lpType) memcpy(lpType, &ty, sizeof(ty));
    if (lpcbData) memcpy(lpcbData, &cb, sizeof(cb));
    if (lpcbLen) {
        DWORD out_len = lpData ? cb : 0;
        memcpy(lpcbLen, &out_len, sizeof(out_len));
    }
    return (LONG)ERR_SUCCESS_;
}

static LONG write_optional_class_string(UNICODE_STRING *lpClass, const std::u16string &wcls)
{
    if (!lpClass) return (LONG)ERR_SUCCESS_;
    if (!tt_mem_writable(lpClass, sizeof(UNICODE_STRING))) return (LONG)ERR_INVALID_PARAMETER_;
    if (wcls.empty()) {
        UNICODE_STRING u{};
        memcpy(&u, lpClass, sizeof(u));
        if (u.MaximumLength < sizeof(WCHAR)) {
            u.Length = 0;
            memcpy(lpClass, &u, sizeof(u));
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

    int pk = perf_hkey_kind(hKey);
    if (pk != 0) {
        LONG wr = write_optional_class_string(lpClass, u"");
        if (wr != (LONG)ERR_SUCCESS_) return wr;
        auto set_dw = [](DWORD *p, DWORD v) { if (p) memcpy(p, &v, sizeof(v)); };
        set_dw(lpcSubKeys, 0);
        set_dw(lpcbMaxSubKeyLen, 0);
        set_dw(lpcbMaxClassLen, 0);
        if (pk == 1) {
            std::vector<BYTE> blk = build_perf_data_block();
            set_dw(lpcValues, 1);
            set_dw(lpcbMaxValueNameLen, 6); /* WCHAR count for "Global" per [MS-RRP] */
            set_dw(lpcbMaxValueLen, (DWORD)blk.size());
        } else {
            std::vector<BYTE> txt = build_perf_text_multi_sz(true);
            set_dw(lpcValues, 2);
            set_dw(lpcbMaxValueNameLen, 7); /* WCHAR count for "Counter" per [MS-RRP] */
            set_dw(lpcbMaxValueLen, (DWORD)txt.size());
        }
        set_dw(lpcbSecurityDescriptor, 0);
        if (lpftLastWriteTime) {
            FILETIME_ ft{};
            typedef void (WINAPI *gsft_t)(FILETIME_ *);
            if (auto gsft = lookup_api<gsft_t>("kernel32", "GetSystemTimeAsFileTime")) gsft(&ft);
            memcpy(lpftLastWriteTime, &ft, sizeof(ft));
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
    auto set_dw = [](DWORD *p, DWORD v) { if (p) memcpy(p, &v, sizeof(v)); };
    set_dw(lpcSubKeys, nsub);
    set_dw(lpcbMaxSubKeyLen, maxsub);
    set_dw(lpcbMaxClassLen, maxcls);
    set_dw(lpcValues, nval);
    set_dw(lpcbMaxValueNameLen, maxvn);
    set_dw(lpcbMaxValueLen, maxvd);
    set_dw(lpcbSecurityDescriptor, sd);
    if (lpftLastWriteTime) memcpy(lpftLastWriteTime, &ft, sizeof(ft));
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
    if (!Logfile || !tt_mem_writable(Logfile, sizeof(ETW_TRACE_LOGFILE_))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return INVALID_TRACE_HANDLE_;
    }
    ETW_TRACE_LOGFILE_ lf{};
    memcpy(&lf, Logfile, sizeof(lf));

    BYTE *file_bytes = nullptr;
    size_t file_size = 0;
    if (lf.LogFileName) {
        size_t flen = 0;
        if (!tt_safe_cwcsnlen(reinterpret_cast<const WCHAR *>(lf.LogFileName), MAX_STR_CHARS_, &flen)) {
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return INVALID_TRACE_HANDLE_;
        }
        load_etl_file_if_present(reinterpret_cast<const WCHAR *>(lf.LogFileName), &file_bytes, &file_size);
    }
    if (lf.LoggerName) {
        size_t llen = 0;
        if (!tt_safe_cwcsnlen(reinterpret_cast<const WCHAR *>(lf.LoggerName), MAX_STR_CHARS_, &llen)) {
            if (file_bytes) tt_heap_free(file_bytes);
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return INVALID_TRACE_HANDLE_;
        }
    }

    FILETIME_ ft{};
    typedef void (WINAPI *gsft_t)(FILETIME_ *);
    if (auto gsft = lookup_api<gsft_t>("kernel32", "GetSystemTimeAsFileTime")) gsft(&ft);
    LONGLONG now_ft = ((LONGLONG)ft.dwHighDateTime << 32) | (LONGLONG)ft.dwLowDateTime;

    ULONGLONG handle = INVALID_TRACE_HANDLE_;
    {
        tt::ScopedLock l(cursor_lock);
        for (ULONG i = 0; i < MAX_TRACE_CURSORS_; i++) {
            if (trace_cursors[i].gen == 0) {
                uint32_t g = cursor_gen_seq++;
                if (g == 0) g = cursor_gen_seq++;
                trace_cursors[i].gen = g;
                trace_cursors[i].buf_size = lf.LogfileHeader.BufferSize ? lf.LogfileHeader.BufferSize : 65536u;
                trace_cursors[i].first_offset = WMI_BUFFER_HDR_SIZE_;
                trace_cursors[i].cursor_pos = WMI_BUFFER_HDR_SIZE_;
                trace_cursors[i].perf_freq = 10000000LL;
                trace_cursors[i].start_time = now_ft;
                trace_cursors[i].etl_data = file_bytes;
                trace_cursors[i].etl_size = file_size;
                handle = ((ULONGLONG)g << 16) | (ULONGLONG)i;
                break;
            }
        }
    }
    if (handle == INVALID_TRACE_HANDLE_) {
        if (file_bytes) tt_heap_free(file_bytes);
        tt_set_last_error(ERR_NO_SYSTEM_RESOURCES_);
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
    memcpy(Logfile, &lf, sizeof(lf));
    tt_set_last_error(ERR_SUCCESS_);
    return handle;
}

static WINAPI ULONG tt_WmiCloseTraceWithCursor(ULONGLONG TraceHandle)
{
    BYTE *old_buf = nullptr;
    {
        tt::ScopedLock l(cursor_lock);
        TraceCursorSlot *slot = find_cursor_locked(TraceHandle);
        if (!slot) return ERR_INVALID_HANDLE_;
        old_buf = slot->etl_data;
        slot->gen = 0;
        slot->etl_data = nullptr;
        slot->etl_size = 0;
    }
    if (old_buf) tt_heap_free(old_buf);
    return ERR_SUCCESS_;
}

static WINAPI ULONG tt_WmiGetFirstTraceOffset(ULONGLONG TraceHandle)
{
    tt::ScopedLock l(cursor_lock);
    TraceCursorSlot *slot = find_cursor_locked(TraceHandle);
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
    tt::ScopedLock l(cursor_lock);
    TraceCursorSlot *slot = find_cursor_locked(TraceHandle);
    if (!slot) return ERR_INVALID_HANDLE_;
    if (!slot->etl_data || BufferOffset >= slot->etl_size ||
        slot->etl_size - BufferOffset < sizeof(ETW_EVENT_TRACE_HEADER_))
        return ERR_NO_MORE_ITEMS_;
    ETW_EVENT_TRACE_HEADER_ hdr{};
    memcpy(&hdr, slot->etl_data + BufferOffset, sizeof(hdr));
    if (hdr.Size < sizeof(ETW_EVENT_TRACE_HEADER_) || hdr.Size > slot->etl_size - BufferOffset)
        return ERR_INVALID_DATA_;
    memcpy(EventHeader, &hdr, sizeof(hdr));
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
    if (dwArgc > 0 && lpszArgv && tt_mem_readable(lpszArgv, sizeof(LPWSTR))) {
        LPWSTR svc_name = nullptr;
        memcpy(&svc_name, lpszArgv, sizeof(svc_name));
        size_t len = 0;
        if (svc_name) tt_safe_wcsnlen(svc_name, 260, &len);
    }
}

static WINAPI ULONG tt_WmiConvertTimestamp(const LONGLONG *InTime, LONGLONG *OutTime)
{
    SaveLastError save_le;
    if (!InTime || !OutTime ||
        !tt_mem_readable(InTime, sizeof(LONGLONG)) ||
        !tt_mem_writable(OutTime, sizeof(LONGLONG)))
        return ERR_INVALID_PARAMETER_;

    LONGLONG ts = 0;
    memcpy(&ts, InTime, sizeof(ts));
    if (ts < 0) return ERR_INVALID_PARAMETER_;

    constexpr LONGLONG EPOCH_1970_FT = 116444736000000000LL;
    LONGLONG res = ts;
    if (ts < EPOCH_1970_FT) {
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
    memcpy(OutTime, &res, sizeof(res));
    return ERR_SUCCESS_;
}

static WINAPI ULONG tt_WmiGetNextEvent(ULONGLONG TraceHandle, void *EventTrace)
{
    if (!EventTrace || !tt_mem_writable(EventTrace, sizeof(ETW_EVENT_TRACE_)))
        return ERR_INVALID_PARAMETER_;
    tt::ScopedLock l(cursor_lock);
    TraceCursorSlot *slot = find_cursor_locked(TraceHandle);
    if (!slot) return ERR_INVALID_HANDLE_;
    if (!slot->etl_data || slot->cursor_pos >= slot->etl_size ||
        slot->etl_size - slot->cursor_pos < sizeof(ETW_EVENT_TRACE_HEADER_))
        return ERR_NO_MORE_ITEMS_;

    ULONG ev_size = 0;
    ULONG st = parse_event_from_buffer(slot->etl_data, (ULONG)slot->etl_size,
                                       slot->cursor_pos, reinterpret_cast<ETW_EVENT_TRACE_ *>(EventTrace),
                                       &ev_size);
    if (st != ERR_SUCCESS_) return st;
    ULONG step = (ev_size + 7u) & ~7u;
    if (step == 0 || step > slot->etl_size - slot->cursor_pos)
        slot->cursor_pos = (ULONG)slot->etl_size;
    else
        slot->cursor_pos += step;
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
    memcpy(&sz, buf_size, sizeof(sz));
    if (out_buf && sz > 0 && !tt_mem_writable(out_buf, sz))
        return ERR_INVALID_PARAMETER_;
    for (ULONG i = 0; i < count; i++) {
        HANDLE h = nullptr;
        memcpy(&h, handles + i, sizeof(h));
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
    memcpy(&sz, InOutBufferSize, sizeof(sz));
    if (OutBuffer && sz > 0 && !tt_mem_writable(OutBuffer, sz))
        return ERR_INVALID_PARAMETER_;
    for (ULONG i = 0; i < HandleCount; i++) {
        LPCSTR nm = nullptr;
        memcpy(&nm, InstanceNames + i, sizeof(nm));
        size_t len = 0;
        if (!nm || !tt_safe_cstrnlen(nm, MAX_STR_CHARS_, &len)) return ERR_INVALID_PARAMETER_;
    }
    for (ULONG i = 0; i < HandleCount; i++) {
        HANDLE h = nullptr;
        memcpy(&h, HandleList + i, sizeof(h));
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
    memcpy(&sz, InOutBufferSize, sizeof(sz));
    if (OutBuffer && sz > 0 && !tt_mem_writable(OutBuffer, sz))
        return ERR_INVALID_PARAMETER_;
    for (ULONG i = 0; i < HandleCount; i++) {
        LPCWSTR nm = nullptr;
        memcpy(&nm, InstanceNames + i, sizeof(nm));
        size_t len = 0;
        if (!nm || !tt_safe_cwcsnlen(nm, MAX_STR_CHARS_, &len)) return ERR_INVALID_PARAMETER_;
    }
    for (ULONG i = 0; i < HandleCount; i++) {
        HANDLE h = nullptr;
        memcpy(&h, HandleList + i, sizeof(h));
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
        memcpy(&h, HandleList + i, sizeof(h));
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
    memcpy(NumberOfRecords, &cnt, sizeof(cnt));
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
    memcpy(OldestRecordNumber, &oldest, sizeof(oldest));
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
    memcpy(LogHandle, &h, sizeof(h));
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
    memcpy(LogHandle, &h, sizeof(h));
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
    memcpy(LogHandle, &h, sizeof(h));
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
    memcpy(LogHandle, &h, sizeof(h));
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
    memcpy(NumberOfBytesRead, &rd, sizeof(rd));
    memcpy(MinNumberOfBytesNeeded, &need, sizeof(need));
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
    memcpy(NumberOfBytesRead, &rd, sizeof(rd));
    memcpy(MinNumberOfBytesNeeded, &need, sizeof(need));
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
    memcpy(LogHandle, &h, sizeof(h));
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
    memcpy(LogHandle, &h, sizeof(h));
    return ST_SUCCESS_;
}

static void fill_elf_report_out(HANDLE h, ULONG *RecordNumber, ULONG *TimeWritten)
{
    if (RecordNumber) {
        typedef BOOL (WINAPI *gnr_t)(HANDLE, DWORD *);
        auto gnr = lookup_api<gnr_t>("advapi32", "GetNumberOfEventLogRecords");
        auto gor = lookup_api<gnr_t>("advapi32", "GetOldestEventLogRecord");
        DWORD cnt = 0, oldest = 0;
        ULONG rec = 0;
        if (gnr && gor && gnr(h, &cnt) && gor(h, &oldest) && cnt > 0)
            rec = oldest + cnt - 1;
        memcpy(RecordNumber, &rec, sizeof(rec));
    }
    if (TimeWritten) {
        ULONG now = (ULONG)time(nullptr);
        memcpy(TimeWritten, &now, sizeof(now));
    }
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
    NTSTATUS sid_st = ST_SUCCESS_;
    if (!probe_user_sid(UserSid, &sid_st)) return sid_st;
    if (DataSize > 0 && (!Data || !tt_mem_readable(Data, DataSize))) return ST_INVALID_PARAMETER_;
    if (NumStrings > 0 && !Strings) return ST_INVALID_PARAMETER_;

    std::vector<std::string> storage;
    std::vector<const char *> ptrs;
    if (NumStrings > 0) {
        size_t pbytes = 0;
        if (!tt::checked_mul((size_t)NumStrings, sizeof(ANSI_STRING_ *), &pbytes) ||
            !tt_mem_readable(Strings, pbytes))
            return ST_INVALID_PARAMETER_;
        storage.resize(NumStrings);
        ptrs.resize(NumStrings);
        for (USHORT i = 0; i < NumStrings; i++) {
            ANSI_STRING_ *elem = nullptr;
            memcpy(&elem, Strings + i, sizeof(elem));
            if (!read_ansi_string(elem, storage[i], true)) return ST_INVALID_PARAMETER_;
            ptrs[i] = storage[i].c_str();
        }
    }

    typedef BOOL (WINAPI *rea_t)(HANDLE, WORD, WORD, DWORD, void *, WORD, DWORD, const char **, void *);
    auto fn = lookup_api<rea_t>("advapi32", "ReportEventA");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    if (!fn(LogHandle, EventType, EventCategory, EventID, UserSid, NumStrings, DataSize,
            ptrs.empty() ? nullptr : ptrs.data(), Data))
        return win32_to_ntstatus(tt_get_last_error());
    fill_elf_report_out(LogHandle, RecordNumber, TimeWritten);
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
    NTSTATUS sid_st = ST_SUCCESS_;
    if (!probe_user_sid(UserSid, &sid_st)) return sid_st;
    if (DataSize > 0 && (!Data || !tt_mem_readable(Data, DataSize))) return ST_INVALID_PARAMETER_;
    if (NumStrings > 0 && !Strings) return ST_INVALID_PARAMETER_;

    std::vector<std::u16string> storage;
    std::vector<const WCHAR *> ptrs;
    if (NumStrings > 0) {
        size_t pbytes = 0;
        if (!tt::checked_mul((size_t)NumStrings, sizeof(UNICODE_STRING *), &pbytes) ||
            !tt_mem_readable(Strings, pbytes))
            return ST_INVALID_PARAMETER_;
        storage.resize(NumStrings);
        ptrs.resize(NumStrings);
        for (USHORT i = 0; i < NumStrings; i++) {
            UNICODE_STRING *elem = nullptr;
            memcpy(&elem, Strings + i, sizeof(elem));
            if (!read_unicode_string(elem, storage[i], true)) return ST_INVALID_PARAMETER_;
            ptrs[i] = reinterpret_cast<const WCHAR *>(storage[i].c_str());
        }
    }

    typedef BOOL (WINAPI *rew_t)(HANDLE, WORD, WORD, DWORD, void *, WORD, DWORD, const WCHAR **, void *);
    auto fn = lookup_api<rew_t>("advapi32", "ReportEventW");
    if (!fn) return ST_NOT_IMPLEMENTED_;
    if (!fn(LogHandle, EventType, EventCategory, EventID, UserSid, NumStrings, DataSize,
            ptrs.empty() ? nullptr : ptrs.data(), Data))
        return win32_to_ntstatus(tt_get_last_error());
    fill_elf_report_out(LogHandle, RecordNumber, TimeWritten);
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
        memcpy(lpUserName, fb, need * sizeof(WCHAR));
        return ERR_SUCCESS_;
    }
    if (nMaxUserNameSize < len) return ERR_INSUFFICIENT_BUFFER_;
    memcpy(lpUserName, tmp, len * sizeof(WCHAR));
    return ERR_SUCCESS_;
}

/* ==================================================================
 * Family 5: Registry Internals BaseReg* / RemoteReg* (21)
 * ================================================================== */

static WINAPI LONG tt_BaseRegCloseKey(HANDLE *phKey)
{
    if (!phKey || !tt_mem_writable(phKey, sizeof(HANDLE))) return (LONG)ERR_INVALID_PARAMETER_;
    HANDLE h = nullptr;
    memcpy(&h, phKey, sizeof(h));
    if (!h) return (LONG)ERR_INVALID_HANDLE_;
    if (perf_hkey_kind(h)) {
        HANDLE zero = nullptr;
        memcpy(phKey, &zero, sizeof(zero));
        return (LONG)ERR_SUCCESS_;
    }
    typedef LONG (WINAPI *rck_t)(HANDLE);
    auto fn = lookup_api<rck_t>("advapi32", "RegCloseKey");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    LONG r = fn(h);
    if (r == (LONG)ERR_SUCCESS_) {
        HANDLE zero = nullptr;
        memcpy(phKey, &zero, sizeof(zero));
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
        if (!tt_mem_readable(lpSecurityAttributes, sizeof(RPC_SECURITY_ATTRIBUTES_)))
            return (LONG)ERR_INVALID_PARAMETER_;
        RPC_SECURITY_ATTRIBUTES_ rsa{};
        memcpy(&rsa, lpSecurityAttributes, sizeof(rsa));
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = rsa.bInheritHandle ? TRUE : FALSE;
        if (rsa.RpcSecurityDescriptor.lpSecurityDescriptor != nullptr ||
            rsa.RpcSecurityDescriptor.cbInSecurityDescriptor != 0) {
            if (!rsa.RpcSecurityDescriptor.lpSecurityDescriptor)
                return (LONG)ERR_INVALID_PARAMETER_;
            if (rsa.RpcSecurityDescriptor.cbInSecurityDescriptor < 20 ||
                rsa.RpcSecurityDescriptor.cbInSecurityDescriptor > (1u << 20))
                return (LONG)ERR_INVALID_SEC_DESCR_;
            if (!tt_mem_readable(rsa.RpcSecurityDescriptor.lpSecurityDescriptor,
                                 rsa.RpcSecurityDescriptor.cbInSecurityDescriptor))
                return (LONG)ERR_INVALID_PARAMETER_;
            BYTE hdr[2] = {};
            memcpy(hdr, rsa.RpcSecurityDescriptor.lpSecurityDescriptor, sizeof(hdr));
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
        memcpy(phkResult, &out_h, sizeof(out_h));
        if (lpdwDisposition) memcpy(lpdwDisposition, &disp, sizeof(disp));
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
    memcpy(lpdwVersion, &ver, sizeof(ver));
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
    if (r == (LONG)ERR_SUCCESS_) memcpy(phkResult, &out_h, sizeof(out_h));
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
        memcpy(&rsd, pSecurityDescriptor, sizeof(rsd));
        if (rsd.lpSecurityDescriptor && rsd.cbInSecurityDescriptor >= 20 &&
            rsd.cbInSecurityDescriptor <= (1u << 20) &&
            tt_mem_readable(rsd.lpSecurityDescriptor, rsd.cbInSecurityDescriptor) &&
            rsd.lpSecurityDescriptor[0] == 1 && rsd.lpSecurityDescriptor[1] == 0) {
            return fn(hKey, SecurityInformation, rsd.lpSecurityDescriptor);
        }
    }
    if (!tt_mem_readable(pSecurityDescriptor, 20)) return (LONG)ERR_INVALID_PARAMETER_;
    BYTE hdr[2] = {};
    memcpy(hdr, pSecurityDescriptor, sizeof(hdr));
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
        if (!tt_safe_cstrnlen(lpMachineName, MAX_STR_CHARS_, &len)) return (LONG)ERR_INVALID_PARAMETER_;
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
        if (!tt_safe_cwcsnlen(lpMachineName, MAX_STR_CHARS_, &len)) return (LONG)ERR_INVALID_PARAMETER_;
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
    if (!lpcbSecurityDescriptor || !tt_mem_writable(lpcbSecurityDescriptor, sizeof(DWORD)))
        return (LONG)ERR_INVALID_PARAMETER_;
    DWORD cb = 0;
    memcpy(&cb, lpcbSecurityDescriptor, sizeof(cb));
    if (pSecurityDescriptor && cb > 0 && !tt_mem_writable(pSecurityDescriptor, cb))
        return (LONG)ERR_INVALID_PARAMETER_;
    typedef LONG (WINAPI *rgks_t)(HANDLE, DWORD, void *, DWORD *);
    auto fn = lookup_api<rgks_t>("advapi32", "RegGetKeySecurity");
    if (!fn) return (LONG)ERR_CALL_NOT_IMPL_;
    LONG r = fn(hKey, SecurityInformation, pSecurityDescriptor, &cb);
    memcpy(lpcbSecurityDescriptor, &cb, sizeof(cb));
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
    memcpy(pHiberboot, &val, sizeof(val));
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
    if ((lpApplicationName && !tt_safe_cwcsnlen(lpApplicationName, MAX_STR_CHARS_, &slen)) ||
        (lpCommandLine && !tt_safe_cwcsnlen(lpCommandLine, MAX_STR_CHARS_, &slen)) ||
        (lpCurrentDirectory && !tt_safe_cwcsnlen(lpCurrentDirectory, MAX_STR_CHARS_, &slen))) {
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
    if (pszGroupName && !tt_safe_cstrnlen(pszGroupName, MAX_STR_CHARS_, &glen)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }

    if (!pszGroupName) {
        typedef BOOL (WINAPI *essa_t)(HANDLE, DWORD, DWORD, BYTE *, DWORD, DWORD *, DWORD *, DWORD *);
        auto fn = lookup_api<essa_t>("advapi32", "EnumServicesStatusA");
        if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPL_); return FALSE; }
        return fn(hSCManager, dwServiceType, dwServiceState, lpServices, cbBufSize,
                  pcbBytesNeeded, lpServicesReturned, lpResumeHandle);
    }

    typedef BOOL (WINAPI *essexa_t)(HANDLE, int, DWORD, DWORD, BYTE *, DWORD, DWORD *, DWORD *, DWORD *, LPCSTR);
    auto fn = lookup_api<essexa_t>("advapi32", "EnumServicesStatusExA");
    if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPL_); return FALSE; }

    DWORD need = 0, cnt = 0, res = 0;
    std::vector<BYTE> tmp;
    if (!fn(hSCManager, 0 /* SC_ENUM_PROCESS_INFO */, dwServiceType, dwServiceState,
            nullptr, 0, &need, &cnt, &res, pszGroupName)) {
        DWORD err = tt_get_last_error();
        if (err != ERR_MORE_DATA_ || need == 0 || need > (4u << 20)) return FALSE;
        tmp.resize(need);
        res = 0; cnt = 0; need = 0;
        if (!fn(hSCManager, 0, dwServiceType, dwServiceState, tmp.data(), (DWORD)tmp.size(),
                &need, &cnt, &res, pszGroupName))
            return FALSE;
    }
    return pack_service_group_entries<char, ENUM_SERVICE_STATUSA_, ENUM_SERVICE_STATUS_PROCESSA_>(
        tmp.data(), cnt, lpServices, cbBufSize, pcbBytesNeeded, lpServicesReturned, lpResumeHandle);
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
    if (pszGroupName && !tt_safe_cwcsnlen(pszGroupName, MAX_STR_CHARS_, &glen)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }

    if (!pszGroupName) {
        typedef BOOL (WINAPI *essw_t)(HANDLE, DWORD, DWORD, BYTE *, DWORD, DWORD *, DWORD *, DWORD *);
        auto fn = lookup_api<essw_t>("advapi32", "EnumServicesStatusW");
        if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPL_); return FALSE; }
        return fn(hSCManager, dwServiceType, dwServiceState, lpServices, cbBufSize,
                  pcbBytesNeeded, lpServicesReturned, lpResumeHandle);
    }

    typedef BOOL (WINAPI *essex_t)(HANDLE, int, DWORD, DWORD, BYTE *, DWORD, DWORD *, DWORD *, DWORD *, LPCWSTR);
    auto fn = lookup_api<essex_t>("advapi32", "EnumServicesStatusExW");
    if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPL_); return FALSE; }

    DWORD need = 0, cnt = 0, res = 0;
    std::vector<BYTE> tmp;
    if (!fn(hSCManager, 0 /* SC_ENUM_PROCESS_INFO */, dwServiceType, dwServiceState,
            nullptr, 0, &need, &cnt, &res, pszGroupName)) {
        DWORD err = tt_get_last_error();
        if (err != ERR_MORE_DATA_ || need == 0 || need > (4u << 20)) return FALSE;
        tmp.resize(need);
        res = 0; cnt = 0; need = 0;
        if (!fn(hSCManager, 0, dwServiceType, dwServiceState, tmp.data(), (DWORD)tmp.size(),
                &need, &cnt, &res, pszGroupName))
            return FALSE;
    }
    return pack_service_group_entries<WCHAR, ENUM_SERVICE_STATUSW_, ENUM_SERVICE_STATUS_PROCESSW_>(
        tmp.data(), cnt, lpServices, cbBufSize, pcbBytesNeeded, lpServicesReturned, lpResumeHandle);
}

static WINAPI DWORD tt_I_ScGetCurrentGroupStateW(HANDLE hSCManager, LPWSTR pszGroupName, DWORD *pdwGroupState)
{
    SaveLastError save_le;
    if (!pdwGroupState || !tt_mem_writable(pdwGroupState, sizeof(DWORD)))
        return ERR_INVALID_PARAMETER_;
    if (pszGroupName) {
        size_t glen = 0;
        if (!tt_safe_cwcsnlen(pszGroupName, MAX_STR_CHARS_, &glen))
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
    memcpy(pdwGroupState, &state, sizeof(state));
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
    for (ULONG i = 0; i < MAX_IDLE_TASKS_; i++) {
        if (idle_slots[i].gen != 0 && idle_slots[i].own_start_ev && se) {
            se(idle_slots[i].own_start_ev);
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
    typedef BOOL (WINAPI *dh_t)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto ce = lookup_api<ce_t>("kernel32", "CreateEventW");
    auto dh = lookup_api<dh_t>("kernel32", "DuplicateHandle");
    auto ch = lookup_api<ch_t>("kernel32", "CloseHandle");
    if (!ce || !dh || !ch) return ERR_CALL_NOT_IMPL_;

    HANDLE ev_start = ce(nullptr, TRUE, FALSE, nullptr);
    if (!ev_start) return ERR_NOT_ENOUGH_MEMORY_;
    HANDLE ev_stop = ce(nullptr, TRUE, FALSE, nullptr);
    if (!ev_stop) { ch(ev_start); return ERR_NOT_ENOUGH_MEMORY_; }

    HANDLE cur_proc = (HANDLE)(intptr_t)-1;
    HANDLE own_start = nullptr;
    if (!dh(cur_proc, ev_start, cur_proc, &own_start, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */)) {
        ch(ev_stop);
        ch(ev_start);
        return ERR_NOT_ENOUGH_MEMORY_;
    }

    HANDLE h_out = nullptr;
    {
        tt::ScopedLock l(idle_lock);
        for (ULONG i = 0; i < MAX_IDLE_TASKS_; i++) {
            if (idle_slots[i].gen == 0) {
                uint32_t g = (idle_gen_seq++) & 0x7FFFu;
                if (g == 0) g = (idle_gen_seq++) & 0x7FFFu;
                if (g == 0) g = 1;
                idle_slots[i].gen = g;
                idle_slots[i].task_id = TaskId;
                idle_slots[i].own_start_ev = own_start;
                idle_slots[i].caller_start_ev = ev_start;
                idle_slots[i].caller_stop_ev = ev_stop;
                h_out = reinterpret_cast<HANDLE>((uintptr_t)(((uintptr_t)g << 16) | i));
                break;
            }
        }
    }
    if (!h_out) {
        ch(own_start);
        ch(ev_stop);
        ch(ev_start);
        return ERR_NO_SYSTEM_RESOURCES_;
    }

    memcpy(ItHandle, &h_out, sizeof(h_out));
    memcpy(StartEvent, &ev_start, sizeof(ev_start));
    memcpy(StopEvent, &ev_stop, sizeof(ev_stop));
    return ERR_SUCCESS_;
}

static WINAPI void tt_UnregisterIdleTask(HANDLE ItHandle, HANDLE StartEvent, HANDLE StopEvent)
{
    SaveLastError save_le;
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto ch = lookup_api<ch_t>("kernel32", "CloseHandle");
    HANDLE own_ev = nullptr;
    uintptr_t v = (uintptr_t)ItHandle;
    if (v != 0 && ((uint64_t)v >> 31) == 0) {
        uint32_t idx = (uint32_t)(v & 0xFFFFu);
        uint32_t gen = (uint32_t)(v >> 16);
        if (idx < MAX_IDLE_TASKS_ && gen != 0) {
            tt::ScopedLock l(idle_lock);
            if (idle_slots[idx].gen == gen) {
                own_ev = idle_slots[idx].own_start_ev;
                idle_slots[idx] = IdleTaskSlot{};
            }
        }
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
