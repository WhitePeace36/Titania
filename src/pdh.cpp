/*
 * Performance Data Helper (pdh.dll) backed by real Linux /proc metrics.
 *
 * Supported objects & counters:
 *   \Processor(<_Total|0..N-1|*>)\% Processor Time | % Processor Utility | % Idle Time |
 *                                 % User Time | % Privileged Time | % Interrupt Time |
 *                                 % DPC Time | Interrupts/sec
 *   \Processor Information(<0,_Total|_Total|0..N-1|*>)  (alias for Processor)
 *   \Memory\Available Bytes | Available KBytes | Available MBytes | Committed Bytes |
 *           Commit Limit | Pool Paged Bytes | Pool Nonpaged Bytes | Page Faults/sec | Pages/sec
 *   \System\Processor Queue Length | Processes | Threads | System Up Time |
 *           Context Switches/sec | System Calls/sec
 *   \Process(<_Total|<name>|*>)\ID Process | Working Set | Working Set - Private |
 *                               Private Bytes | Virtual Bytes | Page File Bytes |
 *                               Thread Count | Handle Count | % Processor Time | Elapsed Time
 *   \PhysicalDisk(<_Total|<dev>|*>) / \LogicalDisk(<_Total|<dev>|*>)
 *   \Network Interface(<iface|*>)
 */
#include "titania.h"
#include "util/handle_rights.h"
#include "util/ascii.h"
#include "util/clock_sync.h"
#include "util/fd_io.h"
#include "util/filetime.h"
#include "util/guest_probe.h"
#include "util/keep_errno.h"
#include "util/proc_numbers.h"
#include "util/readlink_str.h"
#include "util/str_conv.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/win_id.h"
#include <fcntl.h>
#include "proclist.h"
#include "rpc_server_flag.h"
#include "fingerprint.h"
#include "util/sysv_lock.h"
#include <stddef.h>
#include <algorithm>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <memory>
#include <pthread.h>
#define PDH_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <string>
#include <time.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <new>

extern void tt_commit_kb(unsigned long long *charge, unsigned long long *limit); /* ntdll_sysinfo.cpp */
extern uint64_t tt_proclist_create_time_ft(DWORD pid); /* proclist.cpp */
extern DWORD tt_path_error(const char *unix_path, int e); /* file.cpp */

namespace {

typedef LONG PDH_STATUS;

constexpr PDH_STATUS PDH_CSTATUS_VALID_DATA_    = (PDH_STATUS)0x00000000;
constexpr PDH_STATUS PDH_CSTATUS_NEW_DATA_      = (PDH_STATUS)0x00000001;
constexpr PDH_STATUS PDH_CSTATUS_NO_MACHINE_    = (PDH_STATUS)0x800007D0;
constexpr PDH_STATUS PDH_CSTATUS_NO_INSTANCE_   = (PDH_STATUS)0x800007D1;
constexpr PDH_STATUS PDH_MORE_DATA_             = (PDH_STATUS)0x800007D2;
constexpr PDH_STATUS PDH_NO_DATA_               = (PDH_STATUS)0x800007D5;
constexpr PDH_STATUS PDH_CSTATUS_NO_OBJECT_     = (PDH_STATUS)0xC0000BB8;
constexpr PDH_STATUS PDH_CSTATUS_NO_COUNTER_    = (PDH_STATUS)0xC0000BB9;
constexpr PDH_STATUS PDH_CSTATUS_INVALID_DATA_  = (PDH_STATUS)0xC0000BBA;
constexpr PDH_STATUS PDH_INVALID_HANDLE_        = (PDH_STATUS)0xC0000BBC;
constexpr PDH_STATUS PDH_INVALID_ARGUMENT_      = (PDH_STATUS)0xC0000BBD;
constexpr PDH_STATUS PDH_CSTATUS_BAD_COUNTERNAME_ = (PDH_STATUS)0xC0000BC0;
constexpr PDH_STATUS PDH_INVALID_PATH_          = (PDH_STATUS)0xC0000BC4;
constexpr PDH_STATUS PDH_INVALID_DATA_          = (PDH_STATUS)0xC0000BC6;
constexpr PDH_STATUS PDH_FILE_NOT_FOUND_        = (PDH_STATUS)0xC0000BD1;
constexpr PDH_STATUS PDH_STRING_NOT_FOUND_      = (PDH_STATUS)0xC0000BD4;
constexpr PDH_STATUS PDH_UNKNOWN_LOG_FORMAT_    = (PDH_STATUS)0xC0000BD6;
constexpr PDH_STATUS PDH_ACCESS_DENIED_         = (PDH_STATUS)0xC0000BDB;
constexpr PDH_STATUS PDH_INVALID_DATASOURCE_    = (PDH_STATUS)0xC0000BDD;

constexpr DWORD PDH_CVERSION_WIN50_ = 0x0500;
constexpr DWORD PDH_VERSION_        = 0x0503;

enum : DWORD {
    PDH_FMT_RAW_      = 0x0010,
    PDH_FMT_ANSI_     = 0x0020,
    PDH_FMT_UNICODE_  = 0x0040,
    PDH_FMT_LONG_     = 0x0100,
    PDH_FMT_DOUBLE_   = 0x0200,
    PDH_FMT_LARGE_    = 0x0400,
    PDH_FMT_NOSCALE_  = 0x1000,
    PDH_FMT_1000_     = 0x2000,
    PDH_FMT_NODATA_   = 0x4000,
    PDH_FMT_NOCAP100_ = 0x8000,
};

constexpr DWORD PDH_NOEXPANDCOUNTERS_  = 1;
constexpr DWORD PDH_NOEXPANDINSTANCES_ = 2;
constexpr DWORD PDH_REFRESHCOUNTERS_   = 4;

constexpr DWORD DATA_SOURCE_REGISTRY_  = 1;
constexpr DWORD DATA_SOURCE_LOGFILE_   = 2;
constexpr DWORD DATA_SOURCE_WBEM_      = 4;

constexpr DWORD PDH_LOG_TYPE_UNDEFINED_     = 0;
constexpr DWORD PDH_LOG_TYPE_CSV_           = 1;
constexpr DWORD PDH_LOG_TYPE_TSV_           = 2;
constexpr DWORD PDH_LOG_TYPE_TRACE_GENERIC_ = 5;
constexpr DWORD PDH_LOG_TYPE_PERFMON_       = 6;
constexpr DWORD PDH_LOG_TYPE_BINARY_        = 8;

constexpr LONG PDH_MIN_SCALE_ = -7;
constexpr LONG PDH_MAX_SCALE_ = 7;

/* WinPerf counter types */
constexpr DWORD PERF_COUNTER_RAWCOUNT_       = 0x00010000;
constexpr DWORD PERF_COUNTER_LARGE_RAWCOUNT_ = 0x00010100;
constexpr DWORD PERF_COUNTER_COUNTER_        = 0x10410400;
constexpr DWORD PERF_COUNTER_BULK_COUNT_     = 0x10410500;
constexpr DWORD PERF_100NSEC_TIMER_          = 0x20510500;
constexpr DWORD PERF_100NSEC_TIMER_INV_      = 0x21510500;
constexpr DWORD PERF_ELAPSED_TIME_           = 0x30240500;
constexpr DWORD PERF_DETAIL_NOVICE_          = 100;
constexpr LONG  PERF_NO_INSTANCES_           = -1;
constexpr LONG  PERF_NO_UNIQUE_ID_           = -1;

/* Windows ABI structures (8-byte aligned 64-bit fields on both x64 and i386) */
struct PDH_FILETIME_ {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};
static_assert(sizeof(PDH_FILETIME_) == 8, "PDH_FILETIME");

struct PDH_RAW_COUNTER_ {
    DWORD CStatus;
    PDH_FILETIME_ TimeStamp;
    LONGLONG FirstValue;
    LONGLONG SecondValue;
    DWORD MultiCount;
};
static_assert(sizeof(PDH_RAW_COUNTER_) == 40, "PDH_RAW_COUNTER");

struct PDH_FMT_COUNTERVALUE_ {
    DWORD CStatus;
    union {
        LONG longValue;
        DOUBLE doubleValue;
        LONGLONG largeValue;
        const char *AnsiStringValue;
        const WCHAR *WideStringValue;
    };
};
static_assert(sizeof(PDH_FMT_COUNTERVALUE_) == 16, "PDH_FMT_COUNTERVALUE");

template <class C> struct PDH_FMT_COUNTERVALUE_ITEM_T {
    C *szName;
    PDH_FMT_COUNTERVALUE_ FmtValue;
};
static_assert(sizeof(PDH_FMT_COUNTERVALUE_ITEM_T<char>) == 24, "PDH_FMT_COUNTERVALUE_ITEM_A");
static_assert(sizeof(PDH_FMT_COUNTERVALUE_ITEM_T<WCHAR>) == 24, "PDH_FMT_COUNTERVALUE_ITEM_W");

template <class C> struct PDH_RAW_COUNTER_ITEM_T {
    C *szName;
    PDH_RAW_COUNTER_ RawValue;
};
static_assert(sizeof(PDH_RAW_COUNTER_ITEM_T<char>) == 48, "PDH_RAW_COUNTER_ITEM_A");
static_assert(sizeof(PDH_RAW_COUNTER_ITEM_T<WCHAR>) == 48, "PDH_RAW_COUNTER_ITEM_W");

struct PDH_STATISTICS_ {
    DWORD dwFormat;
    DWORD count;
    PDH_FMT_COUNTERVALUE_ min;
    PDH_FMT_COUNTERVALUE_ max;
    PDH_FMT_COUNTERVALUE_ mean;
};
static_assert(sizeof(PDH_STATISTICS_) == 56, "PDH_STATISTICS");

template <class C> struct PDH_COUNTER_PATH_ELEMENTS_T {
    C *szMachineName;
    C *szObjectName;
    C *szInstanceName;
    C *szParentInstance;
    DWORD dwInstanceIndex;
    C *szCounterName;
};
static_assert(sizeof(PDH_COUNTER_PATH_ELEMENTS_T<char>) == (TT_64 ? 48 : 24), "PDH_COUNTER_PATH_ELEMENTS_A");
static_assert(sizeof(PDH_COUNTER_PATH_ELEMENTS_T<WCHAR>) == (TT_64 ? 48 : 24), "PDH_COUNTER_PATH_ELEMENTS_W");

struct PDH_GUID_ {
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
};
static_assert(sizeof(PDH_GUID_) == 16, "PDH_GUID");

template <class C> struct PDH_DATA_ITEM_PATH_ELEMENTS_T {
    C *szMachineName;
    PDH_GUID_ ObjectGUID;
    DWORD dwItemId;
    C *szInstanceName;
};
static_assert(sizeof(PDH_DATA_ITEM_PATH_ELEMENTS_T<char>) == (TT_64 ? 40 : 28), "PDH_DATA_ITEM_PATH_ELEMENTS_A");

template <class C> struct PDH_COUNTER_INFO_T {
    DWORD dwLength;
    DWORD dwType;
    DWORD CVersion;
    DWORD CStatus;
    LONG lScale;
    LONG lDefaultScale;
    DWORD_PTR dwUserData;
    DWORD_PTR dwQueryUserData;
    C *szFullPath;
    union {
        PDH_DATA_ITEM_PATH_ELEMENTS_T<C> DataItemPath;
        PDH_COUNTER_PATH_ELEMENTS_T<C> CounterPath;
    };
    C *szExplainText;
    DWORD DataBuffer[1];
};
static_assert(sizeof(PDH_COUNTER_INFO_T<char>) == (TT_64 ? 112 : 72), "PDH_COUNTER_INFO_A");
static_assert(sizeof(PDH_COUNTER_INFO_T<WCHAR>) == (TT_64 ? 112 : 72), "PDH_COUNTER_INFO_W");

/* ---- Guest pointer/string probing helpers: texts are UTF-8 in here, the A functions take and give them in the ANSI code page ---- */
constexpr size_t PDH_MAX_STR = (size_t)INT_MAX;

bool read_guest_str_a(const char *p, std::string &out)
{
    if (!tt_read_guest_astr(p, out, PDH_MAX_STR)) return false;
    if (!tt_au_same(out.c_str(), tt_acp)) out = tt_u16_to_utf8(tt_acp_to_u16(out));
    return true;
}

bool read_guest_str_w(const WCHAR *p, std::string &out)
{
    std::u16string tmp;
    if (!tt_read_guest_wstr(p, tmp, PDH_MAX_STR)) { out.clear(); return false; }
    out = tt_u16_to_utf8(tmp);
    return true;
}

bool read_opt_guest_str_a(const char *p, bool &present, std::string &out)
{
    if (!p) { present = false; out.clear(); return true; }
    present = true;
    return read_guest_str_a(p, out);
}

bool read_opt_guest_str_w(const WCHAR *p, bool &present, std::string &out)
{
    if (!p) { present = false; out.clear(); return true; }
    present = true;
    return read_guest_str_w(p, out);
}

std::basic_string<WCHAR> to_u16(const std::string &s)
{
    if (s.empty()) return {};
    int n = tt_utf8_to_utf16(s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::basic_string<WCHAR> w((size_t)n, 0);
    tt_utf8_to_utf16(s.c_str(), (int)s.size(), w.data(), n);
    return w;
}

std::string to_acp(const std::string &s)
{
    return tt_au_same(s.c_str(), tt_acp) ? s : tt_u16_to_acp(tt_utf8_to_u16(s));
}

size_t encoded_len_chars(const std::string &s, bool wide)
{
    if (!wide) return tt_au_same(s.c_str(), tt_acp) ? s.size() : to_acp(s).size();
    if (s.empty()) return 0;
    int n = tt_utf8_to_utf16(s.c_str(), (int)s.size(), nullptr, 0);
    return n > 0 ? (size_t)n : 0;
}

PDH_STATUS copy_string_out_a(const std::string &text, char *buf, DWORD *pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    const std::string src = to_acp(text);
    DWORD cap = *pcch;
    DWORD need = (DWORD)(src.size() + 1);
    if (!buf || cap < need) {
        *pcch = need;
        return PDH_MORE_DATA_;
    }
    if (!tt_mem_writable(buf, need)) return PDH_INVALID_ARGUMENT_;
    memcpy(buf, src.c_str(), need);
    *pcch = need;
    return PDH_CSTATUS_VALID_DATA_;
}

PDH_STATUS copy_string_out_w(const std::string &src, WCHAR *buf, DWORD *pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    std::basic_string<WCHAR> w = to_u16(src);
    DWORD cap = *pcch;
    DWORD need = (DWORD)(w.size() + 1);
    if (!buf || cap < need) {
        *pcch = need;
        return PDH_MORE_DATA_;
    }
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return PDH_INVALID_ARGUMENT_;
    if (!w.empty()) memcpy(buf, w.data(), w.size() * sizeof(WCHAR));
    buf[w.size()] = 0;
    *pcch = need;
    return PDH_CSTATUS_VALID_DATA_;
}

PDH_STATUS copy_multistr_out_a(const std::vector<std::string> &items, char *buf, DWORD *pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    size_t need = 1; /* trailing double-NUL */
    if (items.empty()) need = 2;
    else {
        for (const auto &s : items) {
            if (__builtin_add_overflow(need, encoded_len_chars(s, false) + 1, &need)) return PDH_INVALID_ARGUMENT_;
        }
    }
    if (need > UINT32_MAX) return PDH_INVALID_ARGUMENT_;
    DWORD cap = *pcch;
    if (!buf || cap < (DWORD)need) {
        *pcch = (DWORD)need;
        return PDH_MORE_DATA_;
    }
    if (!tt_mem_writable(buf, need)) return PDH_INVALID_ARGUMENT_;
    char *p = buf;
    if (items.empty()) {
        p[0] = 0;
        p[1] = 0;
    } else {
        for (const auto &item : items) {
            const std::string s = to_acp(item);
            memcpy(p, s.c_str(), s.size() + 1);
            p += s.size() + 1;
        }
        *p = 0;
    }
    *pcch = (DWORD)need;
    return PDH_CSTATUS_VALID_DATA_;
}

PDH_STATUS copy_multistr_out_w(const std::vector<std::string> &items, WCHAR *buf, DWORD *pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    std::vector<std::basic_string<WCHAR>> witems;
    witems.reserve(items.size());
    size_t need = 1;
    if (items.empty()) need = 2;
    else {
        for (const auto &s : items) {
            witems.push_back(to_u16(s));
            if (__builtin_add_overflow(need, witems.back().size() + 1, &need)) return PDH_INVALID_ARGUMENT_;
        }
    }
    if (need > UINT32_MAX) return PDH_INVALID_ARGUMENT_;
    DWORD cap = *pcch;
    if (!buf || cap < (DWORD)need) {
        *pcch = (DWORD)need;
        return PDH_MORE_DATA_;
    }
    size_t bytes = 0;
    if (__builtin_mul_overflow(need, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return PDH_INVALID_ARGUMENT_;
    WCHAR *p = buf;
    if (witems.empty()) {
        p[0] = 0;
        p[1] = 0;
    } else {
        for (const auto &w : witems) {
            if (!w.empty()) memcpy(p, w.data(), w.size() * sizeof(WCHAR));
            p[w.size()] = 0;
            p += w.size() + 1;
        }
        *p = 0;
    }
    *pcch = (DWORD)need;
    return PDH_CSTATUS_VALID_DATA_;
}

/* ---- Local machine & time helpers ---- */
bool is_local_machine(const std::string &m)
{
    if (m.empty()) return true;
    const char *p = m.c_str();
    if (p[0] == '\\' && p[1] == '\\') p += 2;
    if (!*p || !strcmp(p, ".") || !strcasecmp(p, "localhost")) return true;
    std::string cn = tt_fp::computer_name();
    if (!cn.empty() && !strcasecmp(p, cn.c_str())) return true;
    std::string dn = tt_fp::dns_host_name();
    if (!dn.empty() && !strcasecmp(p, dn.c_str())) return true;
    return false;
}

LONGLONG now_filetime_100ns()
{
    return (LONGLONG)tt_now_ft100();
}

PDH_FILETIME_ to_pdh_filetime(LONGLONG t)
{
    PDH_FILETIME_ ft;
    ft.dwLowDateTime = (DWORD)(t & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)((ULONGLONG)t >> 32);
    return ft;
}

bool wild_match_ci(const char *pat, const char *s)
{
    const char *star = nullptr, *back = nullptr;
    while (*s) {
        if (*pat == '*') {
            while (*pat == '*') pat++;
            if (!*pat) return true;
            star = pat;
            back = s;
        } else if (*pat == '?' || tolower((unsigned char)*pat) == tolower((unsigned char)*s)) {
            pat++;
            s++;
        } else if (star) {
            pat = star;
            s = ++back;
        } else {
            return false;
        }
    }
    while (*pat == '*') pat++;
    return *pat == 0;
}

/* ---- Windows English Performance Counter Index Table (Perflib 009) ---- */
struct perf_index_entry {
    DWORD index;
    const char *name;
    const char *help;
};

static const perf_index_entry kPerfIndexTable[] = {
    {    2, "System",                      "The System performance object consists of counters that apply to more than one instance of a component processors on the computer." },
    {    4, "Memory",                      "The Memory performance object consists of counters that describe the behavior of physical and virtual memory on the computer." },
    {    6, "% Processor Time",            "Percentage of elapsed time that the processor spends to execute a non-Idle thread." },
    {   10, "File Read Operations/sec",    "Combined rate of file system read requests to all devices on the computer." },
    {   12, "File Write Operations/sec",   "Combined rate of file system write requests to all devices on the computer." },
    {   14, "File Control Operations/sec", "Combined rate of file system operations that are neither reads nor writes." },
    {   24, "Available Bytes",             "Amount of physical memory, in bytes, immediately available for allocation to a process or for system use." },
    {   26, "Committed Bytes",             "Amount of committed virtual memory, in bytes." },
    {   28, "Page Faults/sec",             "Average number of pages faulted per second." },
    {   30, "Commit Limit",                "Amount of virtual memory, in bytes, that can be committed without having to extend the paging file." },
    {   36, "Write Copies/sec",            "Rate at which page faults are caused by attempts to write that have been satisfied by copying the page from elsewhere in physical memory." },
    {   40, "Pages/sec",                   "Rate at which pages are read from or written to disk to resolve hard page faults." },
    {   44, "Processor Queue Length",      "Number of threads in the processor queue." },
    {   56, "Pool Paged Bytes",            "Size, in bytes, of the paged pool, an area of the system virtual memory that is used for objects that can be written to disk when they are not being used." },
    {   58, "Pool Nonpaged Bytes",         "Size, in bytes, of the nonpaged pool, an area of the system virtual memory that is used for objects that cannot be written to disk." },
    {   64, "Pool Paged Allocs",           "Number of calls to allocate space in the paged pool." },
    {  142, "% User Time",                 "Percentage of elapsed time the processor spends in user mode." },
    {  144, "% Privileged Time",           "Percentage of elapsed time that the process threads spent executing code in privileged mode." },
    {  148, "Interrupts/sec",              "Average rate, in incidents per second, at which the processor received and serviced hardware interrupts." },
    {  150, "Context Switches/sec",        "Combined rate at which all processors on the computer are switched from one thread to another." },
    {  152, "System Calls/sec",            "Combined rate of calls to operating system service routines by all processes running on the computer." },
    {  172, "Virtual Bytes Peak",          "Maximum size, in bytes, of virtual address space the process has used at any one time." },
    {  174, "Virtual Bytes",               "Current size, in bytes, of the virtual address space the process is using." },
    {  178, "Working Set Peak",            "Maximum size, in bytes, in the Working Set of this process at any point in time." },
    {  180, "Working Set",                 "Current size, in bytes, of the Working Set of this process." },
    {  182, "Page File Bytes Peak",        "Maximum amount of virtual memory, in bytes, that this process has reserved for use in the paging file." },
    {  184, "Page File Bytes",             "Current amount of virtual memory, in bytes, that this process has reserved for use in the paging file." },
    {  186, "Private Bytes",               "Current size, in bytes, that this process has allocated that cannot be shared with other processes." },
    {  198, "Current Disk Queue Length",   "Number of requests outstanding on the disk at the time the performance data is collected." },
    {  200, "% Disk Time",                 "Percentage of elapsed time that the selected disk drive was busy servicing read or write requests." },
    {  202, "% Disk Read Time",            "Percentage of elapsed time that the selected disk drive was busy servicing read requests." },
    {  204, "% Disk Write Time",           "Percentage of elapsed time that the selected disk drive was busy servicing write requests." },
    {  212, "Disk Transfers/sec",          "Rate of read and write operations on the disk." },
    {  214, "Disk Reads/sec",              "Rate of read operations on the disk." },
    {  216, "Disk Writes/sec",             "Rate of write operations on the disk." },
    {  218, "Disk Bytes/sec",              "Rate bytes are transferred to or from the disk during write or read operations." },
    {  220, "Disk Read Bytes/sec",         "Rate at which bytes are transferred from the disk during read operations." },
    {  222, "Disk Write Bytes/sec",        "Rate at which bytes are transferred to the disk during write operations." },
    {  230, "Process",                     "The Process performance object consists of counters that monitor running application program and system processes." },
    {  232, "Thread",                      "The Thread performance object consists of counters that measure aspects of thread behavior." },
    {  234, "PhysicalDisk",                "The Physical Disk performance object consists of counters that monitor hard or fixed disk drive on the computer." },
    {  236, "LogicalDisk",                 "The Logical Disk performance object consists of counters that monitor logical partitions of a hard or fixed disk drives." },
    {  238, "Processor",                   "The Processor performance object consists of counters that measure aspects of processor activity." },
    {  248, "Processes",                   "Number of processes in the computer at the time of data collection." },
    {  250, "Threads",                     "Number of threads in the computer at the time of data collection." },
    {  264, "Bytes Received/sec",          "Rate at which bytes are received over each network adapter, including framing characters." },
    {  388, "Bytes Total/sec",             "Rate at which bytes are sent and received over each network adapter, including framing characters." },
    {  506, "Bytes Sent/sec",              "Rate at which bytes are sent over each network adapter, including framing characters." },
    {  510, "Network Interface",           "The Network Interface performance object consists of counters that measure the rates at which bytes and packets are sent and received over a TCP/IP network connection." },
    {  674, "System Up Time",              "Elapsed time (in seconds) that the computer has been running since it was last started." },
    {  680, "Thread Count",                "Number of threads currently active in this process." },
    {  684, "Elapsed Time",                "Total elapsed time, in seconds, that this process has been running." },
    {  696, "% DPC Time",                  "Percentage of time that the processor spent receiving and servicing deferred procedure calls (DPCs)." },
    {  698, "% Interrupt Time",            "Percentage of time the processor spends receiving and servicing hardware interrupts." },
    {  784, "ID Process",                  "Unique identifier of this process." },
    {  786, "Creating Process ID",         "Process ID of the process that created this process." },
    {  804, "ID Thread",                   "Unique identifier of this thread." },
    {  952, "Handle Count",                "Total number of handles currently open by this process." },
    { 1380, "Available KBytes",            "Amount of physical memory, in Kilobytes, immediately available for allocation to a process or for system use." },
    { 1382, "Available MBytes",            "Amount of physical memory, in Megabytes, immediately available for allocation to a process or for system use." },
    { 1408, "Working Set - Private",       "Size of working set, in bytes, that is use for this process only and not shared nor shareable by other processes." },
    { 1482, "% Idle Time",                 "Percentage of time during the sample interval that the disk was idle." },
    { 1746, "% Idle Time",                 "Percentage of time the processor is idle." },
    { 1846, "Processor Information",       "The Processor Information performance object consists of counters that measure aspects of processor activity." },
    { 1848, "% Processor Utility",         "Amount of work a processor is completing, as a percentage of the amount of work the processor could complete if it were running at its nominal performance and never idle." },
};

/* ---- HKEY_PERFORMANCE_DATA, _TEXT, _NLSTEXT (RegQueryValueEx, registry.cpp) ---- */
/* winperf.h: alignas because i386 Linux aligns 64-bit fields to 4; Title pointers are DWORD on Win64 & Win32 */
struct perf_data_block {
    WCHAR Signature[4];
    DWORD LittleEndian, Version, Revision, TotalByteLength, HeaderLength, NumObjectTypes;
    LONG DefaultObject;
    WORD SystemTime[8];
    alignas(8) LONGLONG PerfTime;
    alignas(8) LONGLONG PerfFreq;
    alignas(8) LONGLONG PerfTime100nSec;
    DWORD SystemNameLength, SystemNameOffset;
};
static_assert(sizeof(perf_data_block) == 88 && offsetof(perf_data_block, PerfTime) == 56 &&
              offsetof(perf_data_block, SystemNameOffset) == 84);

struct perf_object_type {
    DWORD TotalByteLength, DefinitionLength, HeaderLength;
    DWORD ObjectNameTitleIndex, ObjectNameTitle;
    DWORD ObjectHelpTitleIndex, ObjectHelpTitle;
    DWORD DetailLevel, NumCounters;
    LONG DefaultCounter, NumInstances;
    DWORD CodePage;
    alignas(8) LONGLONG PerfTime;
    alignas(8) LONGLONG PerfFreq;
};
static_assert(sizeof(perf_object_type) == 64 && offsetof(perf_object_type, PerfTime) == 48 &&
              offsetof(perf_object_type, PerfFreq) == 56);

struct perf_counter_definition {
    DWORD ByteLength;
    DWORD CounterNameTitleIndex, CounterNameTitle;
    DWORD CounterHelpTitleIndex, CounterHelpTitle;
    LONG DefaultScale;
    DWORD DetailLevel, CounterType, CounterSize, CounterOffset;
};
static_assert(sizeof(perf_counter_definition) == 40);

struct perf_instance_definition {
    DWORD ByteLength, ParentObjectTitleIndex, ParentObjectInstance;
    LONG UniqueID;
    DWORD NameOffset, NameLength;
};
static_assert(sizeof(perf_instance_definition) == 24);

struct perf_counter_block {
    DWORD ByteLength;
};
static_assert(sizeof(perf_counter_block) == 4);

/* "Counter [language]" and "Help [language]" start with that word, whatever follows */
static bool perf_value_is(const char16_t *name, const char *word)
{
    for (; name && *word; name++, word++)
        if (*name > 0x7F || (char)tt_ascii_tolower((char)*name) != *word) return false;
    return name != nullptr;
}
/* Perflib 009 sorted index/text pairs; 1846/1847 End Marker required by Windows & Wine advapi32:registry */
static std::string perf_texts(bool help)
{
    std::string out;
    out.reserve(help ? 8192 : 2048);
    auto add = [&](const std::string &index, const char *text) { out += index; out += '\0'; out += text; out += '\0'; };
    add("1", "1847");
    for (const perf_index_entry &e : kPerfIndexTable) {
        if (e.index > 1 && e.index < 1846)
            add(std::to_string(help ? (e.index + 1) : e.index), help ? e.help : e.name);
    }
    add(help ? "1847" : "1846", "End Marker");
    out += '\0';
    return out;
}

/* ---- Counter catalog & Linux /proc samplers ---- */
enum counter_kind {
    K_CPU_TIME,
    K_CPU_IDLE,
    K_CPU_USER,
    K_CPU_PRIV,
    K_CPU_IRQ,
    K_CPU_DPC,
    K_CPU_INTR_RATE,
    K_MEM_AVAIL,
    K_MEM_COMMITTED,
    K_MEM_COMMIT_LIMIT,
    K_MEM_POOL_PAGED,
    K_MEM_POOL_NONPAGED,
    K_MEM_PAGE_FAULTS,
    K_SYS_QUEUE,
    K_SYS_PROCESSES,
    K_SYS_THREADS,
    K_SYS_UPTIME,
    K_SYS_CTXT_RATE,
    K_SYS_SYSCALL_RATE,
    K_PROC_PID,
    K_PROC_WS,
    K_PROC_WS_PRIV,
    K_PROC_PRIV_BYTES,
    K_PROC_VIRT_BYTES,
    K_PROC_PF_BYTES,
    K_PROC_THREADS,
    K_PROC_HANDLES,
    K_PROC_CPU_TIME,
    K_PROC_ELAPSED,
    K_DISK_TIME,
    K_DISK_IDLE,
    K_DISK_READ_BYTES,
    K_DISK_WRITE_BYTES,
    K_DISK_TOTAL_BYTES,
    K_DISK_READS,
    K_DISK_WRITES,
    K_DISK_TRANSFERS,
    K_DISK_QUEUE,
    K_NET_TOTAL_BYTES,
    K_NET_RECV_BYTES,
    K_NET_SENT_BYTES,
};

struct counter_desc {
    const char *name;
    counter_kind kind;
    DWORD perf_type;
    double base_scale;
    bool is_percent;
    bool needs_two_samples;
    const char *explain;
};

struct object_desc {
    const char *name;
    bool has_instances;
    const char *default_counter;
    const counter_desc *counters;
    size_t num_counters;
};

static const counter_desc kProcessorCounters[] = {
    { "% Processor Time",    K_CPU_TIME,      PERF_100NSEC_TIMER_INV_, 1.0, true,  true,  "Percentage of elapsed time that the processor spends to execute a non-Idle thread." },
    { "% Processor Utility", K_CPU_TIME,      PERF_100NSEC_TIMER_INV_, 1.0, true,  true,  "Amount of work a processor is completing, as a percentage of nominal capacity." },
    { "% Idle Time",         K_CPU_IDLE,      PERF_100NSEC_TIMER_,     1.0, true,  true,  "Percentage of time the processor is idle." },
    { "% User Time",         K_CPU_USER,      PERF_100NSEC_TIMER_,     1.0, true,  true,  "Percentage of non-idle processor time spent in user mode." },
    { "% Privileged Time",   K_CPU_PRIV,      PERF_100NSEC_TIMER_,     1.0, true,  true,  "Percentage of non-idle processor time spent in privileged mode." },
    { "% Interrupt Time",    K_CPU_IRQ,       PERF_100NSEC_TIMER_,     1.0, true,  true,  "Percentage of time the processor spends receiving and servicing hardware interrupts." },
    { "% DPC Time",          K_CPU_DPC,       PERF_100NSEC_TIMER_,     1.0, true,  true,  "Percentage of time the processor spends servicing deferred procedure calls." },
    { "Interrupts/sec",      K_CPU_INTR_RATE, PERF_COUNTER_COUNTER_,   1.0, false, true,  "Average rate, in incidents per second, at which the processor received and serviced hardware interrupts." },
};

static const counter_desc kMemoryCounters[] = {
    { "Available Bytes",     K_MEM_AVAIL,         PERF_COUNTER_LARGE_RAWCOUNT_, 1.0,                 false, false, "Amount of physical memory immediately available for allocation." },
    { "Available KBytes",    K_MEM_AVAIL,         PERF_COUNTER_LARGE_RAWCOUNT_, 1.0 / 1024.0,        false, false, "Amount of physical memory immediately available, in kilobytes." },
    { "Available MBytes",    K_MEM_AVAIL,         PERF_COUNTER_LARGE_RAWCOUNT_, 1.0 / (1024.0*1024), false, false, "Amount of physical memory immediately available, in megabytes." },
    { "Committed Bytes",     K_MEM_COMMITTED,     PERF_COUNTER_LARGE_RAWCOUNT_, 1.0,                 false, false, "Amount of committed virtual memory, in bytes." },
    { "Commit Limit",        K_MEM_COMMIT_LIMIT,  PERF_COUNTER_LARGE_RAWCOUNT_, 1.0,                 false, false, "Amount of virtual memory that can be committed without having to extend the paging file." },
    { "Pool Paged Bytes",    K_MEM_POOL_PAGED,    PERF_COUNTER_LARGE_RAWCOUNT_, 1.0,                 false, false, "Size, in bytes, of the paged kernel pool." },
    { "Pool Nonpaged Bytes", K_MEM_POOL_NONPAGED, PERF_COUNTER_LARGE_RAWCOUNT_, 1.0,                 false, false, "Size, in bytes, of the nonpaged kernel pool." },
    { "Page Faults/sec",     K_MEM_PAGE_FAULTS,   PERF_COUNTER_COUNTER_,        1.0,                 false, true,  "Average number of pages faulted per second." },
    { "Pages/sec",           K_MEM_PAGE_FAULTS,   PERF_COUNTER_COUNTER_,        1.0,                 false, true,  "Rate at which pages are read from or written to disk." },
};

static const counter_desc kSystemCounters[] = {
    { "Processor Queue Length", K_SYS_QUEUE,        PERF_COUNTER_RAWCOUNT_, 1.0, false, false, "Number of threads in the processor queue." },
    { "Processes",              K_SYS_PROCESSES,    PERF_COUNTER_RAWCOUNT_, 1.0, false, false, "Number of processes in the computer at the time of data collection." },
    { "Threads",                K_SYS_THREADS,      PERF_COUNTER_RAWCOUNT_, 1.0, false, false, "Number of threads in the computer at the time of data collection." },
    { "System Up Time",         K_SYS_UPTIME,       PERF_ELAPSED_TIME_,     1.0, false, false, "Elapsed time (in seconds) that the computer has been running since it was last started." },
    { "Context Switches/sec",   K_SYS_CTXT_RATE,    PERF_COUNTER_COUNTER_,  1.0, false, true,  "Combined rate at which all processors on the computer are switched from one thread to another." },
    { "System Calls/sec",       K_SYS_SYSCALL_RATE, PERF_COUNTER_COUNTER_,  1.0, false, true,  "Combined rate of calls to operating system service routines by all processes." },
};

static const counter_desc kProcessCounters[] = {
    { "% Processor Time",      K_PROC_CPU_TIME,   PERF_100NSEC_TIMER_,          1.0, true,  true,  "Percentage of elapsed time that all of the threads of this process used the processor." },
    { "ID Process",            K_PROC_PID,        PERF_COUNTER_RAWCOUNT_,       1.0, false, false, "Unique identifier of this process." },
    { "Working Set",           K_PROC_WS,         PERF_COUNTER_LARGE_RAWCOUNT_, 1.0, false, false, "Current size, in bytes, of the Working Set of this process." },
    { "Working Set - Private", K_PROC_WS_PRIV,    PERF_COUNTER_LARGE_RAWCOUNT_, 1.0, false, false, "Size of working set, in bytes, that is use for this process only." },
    { "Private Bytes",         K_PROC_PRIV_BYTES, PERF_COUNTER_LARGE_RAWCOUNT_, 1.0, false, false, "Current size, in bytes, that this process has allocated that cannot be shared." },
    { "Virtual Bytes",         K_PROC_VIRT_BYTES, PERF_COUNTER_LARGE_RAWCOUNT_, 1.0, false, false, "Current size, in bytes, of the virtual address space the process is using." },
    { "Page File Bytes",       K_PROC_PF_BYTES,   PERF_COUNTER_LARGE_RAWCOUNT_, 1.0, false, false, "Current amount of virtual memory, in bytes, that this process has reserved for use in the paging file." },
    { "Thread Count",          K_PROC_THREADS,    PERF_COUNTER_RAWCOUNT_,       1.0, false, false, "Number of threads currently active in this process." },
    { "Handle Count",          K_PROC_HANDLES,    PERF_COUNTER_RAWCOUNT_,       1.0, false, false, "Total number of handles currently open by this process." },
    { "Elapsed Time",          K_PROC_ELAPSED,    PERF_ELAPSED_TIME_,           1.0, false, false, "Total elapsed time, in seconds, that this process has been running." },
};

static const counter_desc kDiskCounters[] = {
    { "% Disk Time",               K_DISK_TIME,        PERF_100NSEC_TIMER_,    1.0, true,  true,  "Percentage of elapsed time that the selected disk drive was busy servicing read or write requests." },
    { "% Idle Time",               K_DISK_IDLE,        PERF_100NSEC_TIMER_,    1.0, true,  true,  "Percentage of time during the sample interval that the disk was idle." },
    { "Disk Read Bytes/sec",       K_DISK_READ_BYTES,  PERF_COUNTER_COUNTER_,  1.0, false, true,  "Rate at which bytes are transferred from the disk during read operations." },
    { "Disk Write Bytes/sec",      K_DISK_WRITE_BYTES, PERF_COUNTER_COUNTER_,  1.0, false, true,  "Rate at which bytes are transferred to the disk during write operations." },
    { "Disk Bytes/sec",            K_DISK_TOTAL_BYTES, PERF_COUNTER_COUNTER_,  1.0, false, true,  "Rate bytes are transferred to or from the disk during write or read operations." },
    { "Disk Reads/sec",            K_DISK_READS,       PERF_COUNTER_COUNTER_,  1.0, false, true,  "Rate of read operations on the disk." },
    { "Disk Writes/sec",           K_DISK_WRITES,      PERF_COUNTER_COUNTER_,  1.0, false, true,  "Rate of write operations on the disk." },
    { "Disk Transfers/sec",        K_DISK_TRANSFERS,   PERF_COUNTER_COUNTER_,  1.0, false, true,  "Rate of read and write operations on the disk." },
    { "Current Disk Queue Length", K_DISK_QUEUE,       PERF_COUNTER_RAWCOUNT_, 1.0, false, false, "Number of requests outstanding on the disk at the time the performance data is collected." },
};

static const counter_desc kNetCounters[] = {
    { "Bytes Total/sec",    K_NET_TOTAL_BYTES, PERF_COUNTER_COUNTER_, 1.0, false, true, "Rate at which bytes are sent and received over each network adapter." },
    { "Bytes Received/sec", K_NET_RECV_BYTES,  PERF_COUNTER_COUNTER_, 1.0, false, true, "Rate at which bytes are received over each network adapter." },
    { "Bytes Sent/sec",     K_NET_SENT_BYTES,  PERF_COUNTER_COUNTER_, 1.0, false, true, "Rate at which bytes are sent over each network adapter." },
};

static const object_desc kObjects[] = {
    { "Processor",             true,  "% Processor Time",       kProcessorCounters, sizeof(kProcessorCounters) / sizeof(kProcessorCounters[0]) },
    { "Processor Information", true,  "% Processor Time",       kProcessorCounters, sizeof(kProcessorCounters) / sizeof(kProcessorCounters[0]) },
    { "Memory",                false, "Available Bytes",        kMemoryCounters,    sizeof(kMemoryCounters) / sizeof(kMemoryCounters[0]) },
    { "System",                false, "Processor Queue Length", kSystemCounters,    sizeof(kSystemCounters) / sizeof(kSystemCounters[0]) },
    { "Process",               true,  "% Processor Time",       kProcessCounters,   sizeof(kProcessCounters) / sizeof(kProcessCounters[0]) },
    { "PhysicalDisk",          true,  "% Disk Time",            kDiskCounters,      sizeof(kDiskCounters) / sizeof(kDiskCounters[0]) },
    { "LogicalDisk",           true,  "% Disk Time",            kDiskCounters,      sizeof(kDiskCounters) / sizeof(kDiskCounters[0]) },
    { "Network Interface",     true,  "Bytes Total/sec",        kNetCounters,       sizeof(kNetCounters) / sizeof(kNetCounters[0]) },
};

const object_desc *find_object(const std::string &name)
{
    for (const auto &o : kObjects)
        if (!strcasecmp(o.name, name.c_str())) return &o;
    return nullptr;
}

const counter_desc *find_counter(const object_desc *obj, const std::string &name)
{
    if (!obj) return nullptr;
    for (size_t i = 0; i < obj->num_counters; i++)
        if (!strcasecmp(obj->counters[i].name, name.c_str())) return &obj->counters[i];
    return nullptr;
}

/* ---- Linux /proc readers ---- */
struct cpu_times {
    uint64_t user = 0, nice = 0, sys = 0, idle = 0, iowait = 0, irq = 0, softirq = 0, steal = 0;
    uint64_t total() const { return user + nice + sys + idle + iowait + irq + softirq + steal; }
    uint64_t busy() const { return total() - (idle + iowait); }
};

struct proc_stat_snapshot {
    cpu_times total_cpu;
    std::vector<cpu_times> per_cpu;
    uint64_t intr_total = 0;
    uint64_t ctxt_total = 0;
    bool valid = false;
};

proc_stat_snapshot read_proc_stat()
{
    proc_stat_snapshot snap;
    alignas(8) static uint64_t stat_kept;
    tt::ProcReadBuf buf;
    if (!buf.read(tt_proc_kept_fd(&stat_kept, "/proc/stat"))) return snap;
    buf.for_each_line([&](const char *s, size_t) {
        if (!strncmp(s, "cpu ", 4)) {
            unsigned long long v[8] = {};
            int n = sscanf(s + 4, "%llu %llu %llu %llu %llu %llu %llu %llu",
                           &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]);
            if (n >= 4) {
                snap.total_cpu = { v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7] };
                snap.valid = true;
            }
        } else if (!strncmp(s, "cpu", 3) && isdigit((unsigned char)s[3])) {
            unsigned idx = 0;
            unsigned long long v[8] = {};
            int n = sscanf(s + 3, "%u %llu %llu %llu %llu %llu %llu %llu %llu",
                           &idx, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]);
            if (n >= 5 && idx < 4096) {
                if (snap.per_cpu.size() <= idx) snap.per_cpu.resize(idx + 1);
                snap.per_cpu[idx] = { v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7] };
            }
        } else if (!strncmp(s, "intr ", 5)) {
            snap.intr_total = strtoull(s + 5, nullptr, 10);
        } else if (!strncmp(s, "ctxt ", 5)) {
            snap.ctxt_total = strtoull(s + 5, nullptr, 10);
        }
        return true;
    });
    return snap;
}

uint64_t read_vmstat_val(const char *key)
{
    alignas(8) static uint64_t vmstat_kept;
    tt::ProcReadBuf buf;
    if (!buf.read(tt_proc_kept_fd(&vmstat_kept, "/proc/vmstat"))) return 0;
    uint64_t r = 0;
    size_t kl = strlen(key);
    buf.for_each_line([&](const char *s, size_t n) {
        if (n > kl && !memcmp(s, key, kl) && s[kl] == ' ') {
            r = strtoull(s + kl + 1, nullptr, 10);
            return false;
        }
        return true;
    });
    return r;
}

double read_uptime_sec()
{
    alignas(8) static uint64_t uptime_kept;
    tt::ProcReadBuf buf;
    if (!buf.read(tt_proc_kept_fd(&uptime_kept, "/proc/uptime"))) return 0.0;
    double up = 0.0;
    if (sscanf(buf.data, "%lf", &up) != 1) up = 0.0;
    return up;
}

void read_loadavg_tasks(int *running, int *total)
{
    *running = 0;
    *total = 0;
    alignas(8) static uint64_t loadavg_kept;
    tt::ProcReadBuf buf;
    if (!buf.read(tt_proc_kept_fd(&loadavg_kept, "/proc/loadavg"))) return;
    double a, b, c;
    int r = 0, t = 0;
    if (sscanf(buf.data, "%lf %lf %lf %d/%d", &a, &b, &c, &r, &t) == 5) {
        *running = r;
        *total = t;
    }
}

struct proc_info {
    pid_t pid = 0;
    DWORD ppid = 0;
    std::string name; /* instance name (deduplicated) */
    uint64_t vm_size = 0;
    uint64_t vm_rss = 0;
    uint64_t rss_anon = 0;
    uint64_t vm_data = 0;
    uint64_t vm_swap = 0;
    uint64_t utime = 0;
    uint64_t stime = 0;
    uint64_t start_ticks = 0;
    uint32_t threads = 1;
    uint32_t handles = 0;
};

/* an instance is named by its image's base name without .exe (bug: other processes' by their Linux task name) */
std::string image_instance(const std::string &image)
{
    size_t s = image.find_last_of("\\/");
    std::string n = s == std::string::npos ? image : image.substr(s + 1);
    if (n.size() > 4 && !strcasecmp(n.c_str() + n.size() - 4, ".exe")) n.resize(n.size() - 4);
    return n.empty() ? "System" : n;
}

bool read_single_proc(const tt_procinfo &listed, proc_info &pi)
{
    pid_t pid = (pid_t)listed.pid;
    pi.ppid = listed.ppid;
    if (listed.kernel) {   /* Idle and System: Windows' instances "Idle" and "System"; no /proc of theirs */
        pi.pid = pid;
        pi.name = pid ? "System" : "Idle";
        DWORD handles;
        pi.threads = (uint32_t)tt_process_threads(listed, &handles).size();
        pi.handles = handles;
        return true;
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    FILE *f = fopen(path, "re");
    if (!f) return false;
    char buf[1024];
    size_t nr = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (!nr) return false;
    buf[nr] = 0;

    char *lp = strchr(buf, '(');
    char *rp = strrchr(buf, ')');
    if (!lp || !rp || rp <= lp) return false;
    pi.pid = pid;
    pi.name = image_instance(listed.image);

    /* Fields after ') ': state(3), ppid(4), pgrp(5), session(6), tty(7), tpgid(8), flags(9),
     * minflt(10), cminflt(11), majflt(12), cmajflt(13), utime(14), stime(15), cutime(16), cstime(17),
     * priority(18), nice(19), num_threads(20), itrealvalue(21), starttime(22), vsize(23), rss(24) */
    const char *p = rp + 1;
    while (*p == ' ') p++;
    unsigned long long ut = 0, st = 0, nthr = 1, startt = 0, vsize = 0;
    long rss_pages = 0;
    int field = 3;
    while (*p && field <= 24) {
        char *end = nullptr;
        if (field == 3) {
            while (*p && *p != ' ') p++;
        } else {
            unsigned long long val = strtoull(p, &end, 10);
            if (end == p) break;
            if (field == 14) ut = val;
            else if (field == 15) st = val;
            else if (field == 20) nthr = val;
            else if (field == 22) startt = val;
            else if (field == 23) vsize = val;
            else if (field == 24) rss_pages = (long)val;
            p = end;
        }
        while (*p == ' ') p++;
        field++;
    }
    long pgsz = sysconf(_SC_PAGESIZE);
    if (pgsz <= 0) pgsz = 4096;
    pi.utime = ut;
    pi.stime = st;
    pi.threads = (uint32_t)(nthr ? nthr : 1);
    pi.start_ticks = startt;
    pi.vm_size = vsize;
    pi.vm_rss = rss_pages > 0 ? (uint64_t)rss_pages * (uint64_t)pgsz : 0;

    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    FILE *sf = fopen(path, "re");
    if (sf) {
        std::string line;
        while (tt_getline_str(sf, line)) {
            const char *s = line.c_str();
            if (!strncmp(s, "RssAnon:", 8)) pi.rss_anon = strtoull(s + 8, nullptr, 10) * 1024ULL;
            else if (!strncmp(s, "VmData:", 7)) pi.vm_data = strtoull(s + 7, nullptr, 10) * 1024ULL;
            else if (!strncmp(s, "VmSwap:", 7)) pi.vm_swap = strtoull(s + 7, nullptr, 10) * 1024ULL;
        }
        fclose(sf);
    }
    if (!pi.rss_anon) pi.rss_anon = pi.vm_rss;
    if (!pi.vm_data) pi.vm_data = pi.rss_anon;

    DWORD handles;
    pi.threads = (uint32_t)tt_process_threads(listed, &handles).size();
    pi.handles = handles;
    return true;
}

/* the processes a program can see, Idle and System first (bug, topic 581: every process of the host was an instance) */
std::vector<proc_info> enumerate_procs()
{
    std::vector<proc_info> out;
    std::unordered_map<std::string, int> name_counts;
    for (const tt_procinfo &p : tt_visible_processes()) {
        proc_info pi;
        if (!read_single_proc(p, pi)) continue;
        std::string lower = pi.name;
        for (char &ch : lower) ch = (char)tolower((unsigned char)ch);
        int idx = name_counts[lower]++;
        if (idx > 0) pi.name += "#" + std::to_string(idx);
        out.push_back(std::move(pi));
    }
    return out;
}

struct disk_stat {
    std::string name;
    uint64_t reads = 0, writes = 0, read_bytes = 0, write_bytes = 0, io_ms = 0, in_flight = 0;
};

std::vector<disk_stat> read_diskstats()
{
    std::vector<disk_stat> out;
    alignas(8) static uint64_t diskstats_kept;
    tt::ProcReadBuf buf;
    if (!buf.read(tt_proc_kept_fd(&diskstats_kept, "/proc/diskstats"))) return out;
    buf.for_each_line([&](const char *s, size_t) {
        unsigned maj = 0, min = 0;
        char dev[64] = {};
        unsigned long long rd = 0, rdm = 0, rds = 0, rdt = 0, wr = 0, wrm = 0, wrs = 0, wrt = 0, infl = 0, iot = 0;
        int n = sscanf(s, " %u %u %63s %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                       &maj, &min, dev, &rd, &rdm, &rds, &rdt, &wr, &wrm, &wrs, &wrt, &infl, &iot);
        if (n >= 13 && strncmp(dev, "loop", 4) != 0 && strncmp(dev, "ram", 3) != 0) {
            disk_stat ds;
            ds.name = dev;
            ds.reads = rd;
            ds.writes = wr;
            ds.read_bytes = rds * 512ULL;
            ds.write_bytes = wrs * 512ULL;
            ds.in_flight = infl;
            ds.io_ms = iot;
            out.push_back(std::move(ds));
        }
        return true;
    });
    return out;
}

struct net_stat {
    std::string name;
    uint64_t rx_bytes = 0, tx_bytes = 0;
};

std::vector<net_stat> read_netdev()
{
    std::vector<net_stat> out;
    alignas(8) static uint64_t netdev_kept;
    tt::ProcReadBuf buf;
    if (!buf.read(tt_proc_kept_fd(&netdev_kept, "/proc/net/dev"))) return out;
    int lineno = 0;
    buf.for_each_line([&](const char *s, size_t n) {
        if (++lineno <= 2) return true;
        const char *colon = (const char *)memchr(s, ':', n);
        if (!colon) return true;
        const char *nm = s;
        while (nm < colon && (*nm == ' ' || *nm == '\t')) nm++;
        unsigned long long rx_b = 0, rx_p = 0, rx_e = 0, rx_d = 0, rx_f = 0, rx_fr = 0, rx_c = 0, rx_m = 0;
        unsigned long long tx_b = 0;
        if (sscanf(colon + 1, " %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &rx_b, &rx_p, &rx_e, &rx_d, &rx_f, &rx_fr, &rx_c, &rx_m, &tx_b) == 9) {
            net_stat ns;
            ns.name.assign(nm, (size_t)(colon - nm));
            ns.rx_bytes = rx_b;
            ns.tx_bytes = tx_b;
            out.push_back(std::move(ns));
        }
        return true;
    });
    if (out.empty()) out.push_back({ "Loopback", 0, 0 });
    return out;
}

/* ---- HKEY_PERFORMANCE_DATA PERF_DATA_BLOCK builder (100% lazy on-demand) ---- */
struct perf_cdef_spec {
    DWORD title_idx;
    DWORD type;
    DWORD size;
};

struct perf_inst_row {
    std::string name;
    uint64_t vals[12];
};

struct meminfo_snapshot {
    uint64_t avail = 0, sreclaim = 0, sunreclaim = 0;
};

meminfo_snapshot read_meminfo_snapshot()
{
    meminfo_snapshot m;
    alignas(8) static uint64_t meminfo_kept;
    tt::ProcReadBuf buf;
    if (!buf.read(tt_proc_kept_fd(&meminfo_kept, "/proc/meminfo"))) return m;
    int left = 3;
    buf.for_each_line([&](const char *s, size_t) {
        if (!strncmp(s, "MemAvailable:", 13)) { m.avail = strtoull(s + 13, nullptr, 10) * 1024ULL; left--; }
        else if (!strncmp(s, "SReclaimable:", 13)) { m.sreclaim = strtoull(s + 13, nullptr, 10) * 1024ULL; left--; }
        else if (!strncmp(s, "SUnreclaim:", 11)) { m.sunreclaim = strtoull(s + 11, nullptr, 10) * 1024ULL; left--; }
        return left > 0;
    });
    return m;
}

bool perf_supported_object(DWORD id)
{
    return id == 2 || id == 4 || id == 238 || id == 230 || id == 234 || id == 510;
}

std::vector<DWORD> parse_perf_query(const char16_t *name)
{
    static constexpr DWORD kGlobalObjects[] = { 2, 4, 238, 230, 234, 510 };
    if (!name) return std::vector<DWORD>(kGlobalObjects, kGlobalObjects + 6);
    while (*name == u' ' || *name == u'\t') name++;
    if (!*name) return std::vector<DWORD>(kGlobalObjects, kGlobalObjects + 6);
    const char16_t *end = name;
    while (*end) end++;
    while (end > name && (end[-1] == u' ' || end[-1] == u'\t')) end--;
    size_t len = (size_t)(end - name);
    auto eq_word = [&](const char *w) -> bool {
        size_t wl = strlen(w);
        if (len != wl) return false;
        for (size_t i = 0; i < wl; i++)
            if (name[i] > 0x7F || (char)tt_ascii_tolower((char)name[i]) != w[i]) return false;
        return true;
    };
    if (eq_word("global") || eq_word("costly"))
        return std::vector<DWORD>(kGlobalObjects, kGlobalObjects + 6);

    std::vector<DWORD> wanted;
    const char16_t *p = name;
    while (p < end) {
        while (p < end && (*p == u' ' || *p == u'\t')) p++;
        if (p >= end) break;
        if (*p < u'0' || *p > u'9') return {};
        uint64_t val = 0;
        bool overflow = false;
        while (p < end && *p >= u'0' && *p <= u'9') {
            val = val * 10 + (uint64_t)(*p - u'0');
            if (val > 0xFFFFFFFFull) overflow = true;
            p++;
        }
        if (p < end && *p != u' ' && *p != u'\t') return {};
        if (!overflow && perf_supported_object((DWORD)val)) {
            DWORD id = (DWORD)val;
            if (std::find(wanted.begin(), wanted.end(), id) == wanted.end()) wanted.push_back(id);
        }
    }
    return wanted;
}

void append_perf_object(std::vector<BYTE> &out, DWORD obj_idx, LONG default_counter,
                        LONGLONG perf_time, LONGLONG perf_freq,
                        const perf_cdef_spec *defs, size_t ndefs,
                        bool has_instances, const uint64_t *single_vals,
                        const std::vector<perf_inst_row> *insts)
{
    DWORD offsets[12] = {};
    DWORD cb_off = sizeof(perf_counter_block);
    for (size_t i = 0; i < ndefs; i++) {
        if (defs[i].size == 8) cb_off = (cb_off + 7u) & ~7u;
        offsets[i] = cb_off;
        cb_off += defs[i].size;
    }
    DWORD cb_len = (cb_off + 7u) & ~7u;

    size_t obj_start = out.size();
    DWORD def_len = (DWORD)(sizeof(perf_object_type) + ndefs * sizeof(perf_counter_definition));
    perf_object_type obj{};
    obj.DefinitionLength = def_len;
    obj.HeaderLength = sizeof(perf_object_type);
    obj.ObjectNameTitleIndex = obj_idx;
    obj.ObjectHelpTitleIndex = obj_idx + 1;
    obj.DetailLevel = PERF_DETAIL_NOVICE_;
    obj.NumCounters = (DWORD)ndefs;
    obj.DefaultCounter = default_counter;
    obj.NumInstances = has_instances ? (LONG)insts->size() : PERF_NO_INSTANCES_;
    obj.CodePage = 0; /* Unicode instance names */
    obj.PerfTime = perf_time;
    obj.PerfFreq = perf_freq;

    out.resize(obj_start + def_len, 0);
    memcpy(out.data() + obj_start, &obj, sizeof(obj));
    for (size_t i = 0; i < ndefs; i++) {
        perf_counter_definition cd{};
        cd.ByteLength = sizeof(perf_counter_definition);
        cd.CounterNameTitleIndex = defs[i].title_idx;
        cd.CounterHelpTitleIndex = defs[i].title_idx + 1;
        cd.DefaultScale = 0;
        cd.DetailLevel = PERF_DETAIL_NOVICE_;
        cd.CounterType = defs[i].type;
        cd.CounterSize = defs[i].size;
        cd.CounterOffset = offsets[i];
        memcpy(out.data() + obj_start + sizeof(perf_object_type) + i * sizeof(perf_counter_definition), &cd, sizeof(cd));
    }

    auto append_cb = [&](const uint64_t *vals) {
        size_t cb_start = out.size();
        out.resize(cb_start + cb_len, 0);
        perf_counter_block cb{ cb_len };
        memcpy(out.data() + cb_start, &cb, sizeof(cb));
        for (size_t i = 0; i < ndefs; i++) {
            if (defs[i].size == 8) {
                uint64_t v = vals[i];
                memcpy(out.data() + cb_start + offsets[i], &v, 8);
            } else {
                DWORD v = (DWORD)vals[i];
                memcpy(out.data() + cb_start + offsets[i], &v, 4);
            }
        }
    };

    if (!has_instances) {
        append_cb(single_vals);
    } else {
        for (const perf_inst_row &row : *insts) {
            std::u16string u16name = tt_utf8_to_u16(row.name);
            DWORD name_bytes = (DWORD)((u16name.size() + 1) * sizeof(WCHAR));
            DWORD inst_len = (DWORD)((sizeof(perf_instance_definition) + name_bytes + 7u) & ~7u);
            size_t inst_start = out.size();
            out.resize(inst_start + inst_len, 0);
            perf_instance_definition id{};
            id.ByteLength = inst_len;
            id.UniqueID = PERF_NO_UNIQUE_ID_;
            id.NameOffset = sizeof(perf_instance_definition);
            id.NameLength = name_bytes;
            memcpy(out.data() + inst_start, &id, sizeof(id));
            if (!u16name.empty())
                memcpy(out.data() + inst_start + sizeof(perf_instance_definition), u16name.data(), u16name.size() * sizeof(WCHAR));
            append_cb(row.vals);
        }
    }

    DWORD total_obj = (DWORD)(out.size() - obj_start);
    memcpy(out.data() + obj_start, &total_obj, sizeof(total_obj));
}

std::vector<BYTE> perf_block(const char16_t *query)
{
    typedef BOOL (WINAPI *name_t)(LPWSTR, DWORD *);
    typedef BOOL (WINAPI *qpc_t)(LONGLONG *);
    typedef void (WINAPI *time_t_)(LONGLONG *);
    typedef BOOL (WINAPI *conv_t)(const LONGLONG *, WORD *);
    WCHAR comp_name[256] = {};
    DWORD n = 255;
    if (!((name_t)PDH_CACHED_BUILTIN("kernel32", "GetComputerNameW"))(comp_name, &n)) n = 0;

    perf_data_block b = {};
    memcpy(b.Signature, u"PERF", sizeof b.Signature);
    b.LittleEndian = b.Version = b.Revision = 1;
    b.SystemNameLength = (n + 1) * sizeof(WCHAR);
    b.SystemNameOffset = sizeof b;
    b.HeaderLength = (DWORD)((sizeof b + b.SystemNameLength + 7) & ~(size_t)7);
    b.DefaultObject = 238;   /* Processor */
    ((qpc_t)PDH_CACHED_BUILTIN("kernel32", "QueryPerformanceFrequency"))(&b.PerfFreq);
    ((qpc_t)PDH_CACHED_BUILTIN("kernel32", "QueryPerformanceCounter"))(&b.PerfTime);
    ((time_t_)PDH_CACHED_BUILTIN("kernel32", "GetSystemTimeAsFileTime"))(&b.PerfTime100nSec);
    ((conv_t)PDH_CACHED_BUILTIN("kernel32", "FileTimeToSystemTime"))(&b.PerfTime100nSec, b.SystemTime);

    std::vector<DWORD> wanted = parse_perf_query(query);
    std::vector<BYTE> out(b.HeaderLength, 0);
    out.reserve(b.HeaderLength + wanted.size() * 2048);
    memcpy(out.data() + sizeof b, comp_name, b.SystemNameLength);

    long hz_l = sysconf(_SC_CLK_TCK);
    uint64_t ticks_to_100ns = hz_l > 0 ? (10000000ULL / (uint64_t)hz_l) : 100000ULL;
    LONGLONG now_ft = b.PerfTime100nSec;
    LONGLONG qpc_freq = b.PerfFreq ? b.PerfFreq : 10000000LL;

    bool have_stat = false;
    proc_stat_snapshot st;
    auto ensure_stat = [&]() { if (!have_stat) { st = read_proc_stat(); have_stat = true; } };
    uint64_t boot_ft = tt_boot_filetime_100ns();

    DWORD emitted = 0;
    for (DWORD oid : wanted) {
        if (oid == 2) { /* System */
            static constexpr perf_cdef_spec kSysDefs[] = {
                { 150, PERF_COUNTER_COUNTER_,  4 }, /* Context Switches/sec */
                { 152, PERF_COUNTER_COUNTER_,  4 }, /* System Calls/sec */
                { 248, PERF_COUNTER_RAWCOUNT_, 4 }, /* Processes */
                { 250, PERF_COUNTER_RAWCOUNT_, 4 }, /* Threads */
                { 674, PERF_ELAPSED_TIME_,     8 }, /* System Up Time */
                {  44, PERF_COUNTER_RAWCOUNT_, 4 }, /* Processor Queue Length */
            };
            ensure_stat();
            int running = 0, total_t = 0;
            read_loadavg_tasks(&running, &total_t);
            long cpus = sysconf(_SC_NPROCESSORS_ONLN);
            uint64_t qlen = (running > cpus && cpus > 0) ? (uint64_t)(running - cpus) : 0;
            DWORD nprocs = 0, nthreads = 0, nhandles = 0;
            tt_visible_totals(&nprocs, &nthreads, &nhandles);
            uint64_t vals[] = { st.ctxt_total, 0, nprocs, nthreads, boot_ft, qlen };
            append_perf_object(out, 2, 0, now_ft, 10000000LL, kSysDefs, 6, false, vals, nullptr);
            emitted++;
        } else if (oid == 4) { /* Memory */
            static constexpr perf_cdef_spec kMemDefs[] = {
                {   24, PERF_COUNTER_LARGE_RAWCOUNT_, 8 }, /* Available Bytes */
                {   26, PERF_COUNTER_LARGE_RAWCOUNT_, 8 }, /* Committed Bytes */
                {   30, PERF_COUNTER_LARGE_RAWCOUNT_, 8 }, /* Commit Limit */
                {   28, PERF_COUNTER_COUNTER_,        4 }, /* Page Faults/sec */
                {   56, PERF_COUNTER_LARGE_RAWCOUNT_, 8 }, /* Pool Paged Bytes */
                {   58, PERF_COUNTER_LARGE_RAWCOUNT_, 8 }, /* Pool Nonpaged Bytes */
                { 1380, PERF_COUNTER_LARGE_RAWCOUNT_, 8 }, /* Available KBytes */
                { 1382, PERF_COUNTER_LARGE_RAWCOUNT_, 8 }, /* Available MBytes */
            };
            meminfo_snapshot mi = read_meminfo_snapshot();
            unsigned long long cch = 0, clim = 0;
            tt_commit_kb(&cch, &clim);
            uint64_t pgf = read_vmstat_val("pgfault");
            uint64_t vals[] = {
                mi.avail, cch * 1024ULL, clim * 1024ULL, pgf,
                mi.sreclaim, mi.sunreclaim, mi.avail / 1024ULL, mi.avail / (1024ULL * 1024ULL)
            };
            append_perf_object(out, 4, 0, b.PerfTime, qpc_freq, kMemDefs, 8, false, vals, nullptr);
            emitted++;
        } else if (oid == 238) { /* Processor */
            static constexpr perf_cdef_spec kCpuDefs[] = {
                {    6, PERF_100NSEC_TIMER_INV_, 8 }, /* % Processor Time */
                {  142, PERF_100NSEC_TIMER_,     8 }, /* % User Time */
                {  144, PERF_100NSEC_TIMER_,     8 }, /* % Privileged Time */
                { 1746, PERF_100NSEC_TIMER_,     8 }, /* % Idle Time */
                {  148, PERF_COUNTER_COUNTER_,   4 }, /* Interrupts/sec */
                {  696, PERF_100NSEC_TIMER_,     8 }, /* % DPC Time */
                {  698, PERF_100NSEC_TIMER_,     8 }, /* % Interrupt Time */
            };
            ensure_stat();
            size_t ncpu = st.per_cpu.size();
            if (!ncpu) {
                long n_onln = sysconf(_SC_NPROCESSORS_ONLN);
                ncpu = n_onln > 0 ? (size_t)n_onln : 1;
            }
            std::vector<perf_inst_row> rows;
            rows.reserve(ncpu + 1);
            auto make_cpu_row = [&](std::string rname, const cpu_times &ct, uint64_t div, uint64_t intr) {
                perf_inst_row r{};
                r.name = std::move(rname);
                uint64_t idle_t = (ct.idle + ct.iowait) * ticks_to_100ns / div;
                uint64_t user_t = (ct.user + ct.nice) * ticks_to_100ns / div;
                uint64_t priv_t = (ct.sys + ct.irq + ct.softirq) * ticks_to_100ns / div;
                r.vals[0] = idle_t; /* PERF_100NSEC_TIMER_INV takes idle ticks */
                r.vals[1] = user_t;
                r.vals[2] = priv_t;
                r.vals[3] = idle_t;
                r.vals[4] = intr;
                r.vals[5] = ct.softirq * ticks_to_100ns / div;
                r.vals[6] = ct.irq * ticks_to_100ns / div;
                rows.push_back(std::move(r));
            };
            make_cpu_row("_Total", st.total_cpu, ncpu, st.intr_total);
            for (size_t i = 0; i < ncpu; i++) {
                cpu_times ct = i < st.per_cpu.size() ? st.per_cpu[i] : cpu_times{};
                make_cpu_row(std::to_string(i), ct, 1, st.intr_total / ncpu);
            }
            append_perf_object(out, 238, 0, b.PerfTime, qpc_freq, kCpuDefs, 7, true, nullptr, &rows);
            emitted++;
        } else if (oid == 230) { /* Process */
            static constexpr perf_cdef_spec kProcDefs[] = {
                {    6, PERF_100NSEC_TIMER_,          8 }, /* % Processor Time */
                {  784, PERF_COUNTER_RAWCOUNT_,       4 }, /* ID Process */
                {  786, PERF_COUNTER_RAWCOUNT_,       4 }, /* Creating Process ID */
                {  680, PERF_COUNTER_RAWCOUNT_,       4 }, /* Thread Count */
                {  952, PERF_COUNTER_RAWCOUNT_,       4 }, /* Handle Count */
                {  180, PERF_COUNTER_LARGE_RAWCOUNT_, 8 }, /* Working Set */
                {  186, PERF_COUNTER_LARGE_RAWCOUNT_, 8 }, /* Private Bytes */
                {  174, PERF_COUNTER_LARGE_RAWCOUNT_, 8 }, /* Virtual Bytes */
                {  184, PERF_COUNTER_LARGE_RAWCOUNT_, 8 }, /* Page File Bytes */
                { 1408, PERF_COUNTER_LARGE_RAWCOUNT_, 8 }, /* Working Set - Private */
                {  684, PERF_ELAPSED_TIME_,           8 }, /* Elapsed Time */
            };
            std::vector<proc_info> procs = enumerate_procs();
            std::vector<perf_inst_row> rows;
            rows.reserve(procs.size() + 1);
            perf_inst_row tot{};
            tot.name = "_Total";
            tot.vals[10] = boot_ft;
            for (const proc_info &p : procs) {
                tot.vals[0] += (p.utime + p.stime) * ticks_to_100ns;
                tot.vals[3] += p.threads;
                tot.vals[4] += p.handles;
                tot.vals[5] += p.vm_rss;
                tot.vals[6] += p.vm_data;
                tot.vals[7] += p.vm_size;
                tot.vals[8] += p.vm_swap;
                tot.vals[9] += p.rss_anon;
            }
            rows.push_back(std::move(tot));
            for (const proc_info &p : procs) {
                perf_inst_row r{};
                r.name = p.name;
                r.vals[0] = (p.utime + p.stime) * ticks_to_100ns;
                r.vals[1] = tt_win_id(p.pid);
                r.vals[2] = tt_win_id(p.ppid);
                r.vals[3] = p.threads;
                r.vals[4] = p.handles;
                r.vals[5] = p.vm_rss;
                r.vals[6] = p.vm_data;
                r.vals[7] = p.vm_size;
                r.vals[8] = p.vm_swap;
                r.vals[9] = p.rss_anon;
                uint64_t start_ft = tt_proclist_create_time_ft((DWORD)p.pid);
                if (!start_ft) start_ft = p.start_ticks ? boot_ft + p.start_ticks * ticks_to_100ns : boot_ft;
                if (start_ft > (uint64_t)now_ft) start_ft = (uint64_t)now_ft;
                r.vals[10] = start_ft;
                rows.push_back(std::move(r));
            }
            append_perf_object(out, 230, 0, now_ft, 10000000LL, kProcDefs, 11, true, nullptr, &rows);
            emitted++;
        } else if (oid == 234) { /* PhysicalDisk */
            static constexpr perf_cdef_spec kDiskDefs[] = {
                {  198, PERF_COUNTER_RAWCOUNT_,  4 }, /* Current Disk Queue Length */
                {  200, PERF_100NSEC_TIMER_,     8 }, /* % Disk Time */
                {  212, PERF_COUNTER_COUNTER_,   4 }, /* Disk Transfers/sec */
                {  214, PERF_COUNTER_COUNTER_,   4 }, /* Disk Reads/sec */
                {  216, PERF_COUNTER_COUNTER_,   4 }, /* Disk Writes/sec */
                {  218, PERF_COUNTER_BULK_COUNT_, 8 }, /* Disk Bytes/sec */
                {  220, PERF_COUNTER_BULK_COUNT_, 8 }, /* Disk Read Bytes/sec */
                {  222, PERF_COUNTER_BULK_COUNT_, 8 }, /* Disk Write Bytes/sec */
                { 1482, PERF_100NSEC_TIMER_INV_, 8 }, /* % Idle Time */
            };
            std::vector<disk_stat> disks = read_diskstats();
            std::vector<perf_inst_row> rows;
            rows.reserve(disks.size() + 1);
            perf_inst_row tot{};
            tot.name = "_Total";
            for (const disk_stat &d : disks) {
                tot.vals[0] += d.in_flight;
                tot.vals[1] += d.io_ms * 10000ULL;
                tot.vals[2] += d.reads + d.writes;
                tot.vals[3] += d.reads;
                tot.vals[4] += d.writes;
                tot.vals[5] += d.read_bytes + d.write_bytes;
                tot.vals[6] += d.read_bytes;
                tot.vals[7] += d.write_bytes;
                tot.vals[8] += d.io_ms * 10000ULL;
            }
            rows.push_back(std::move(tot));
            for (const disk_stat &d : disks) {
                perf_inst_row r{};
                r.name = d.name;
                r.vals[0] = d.in_flight;
                r.vals[1] = d.io_ms * 10000ULL;
                r.vals[2] = d.reads + d.writes;
                r.vals[3] = d.reads;
                r.vals[4] = d.writes;
                r.vals[5] = d.read_bytes + d.write_bytes;
                r.vals[6] = d.read_bytes;
                r.vals[7] = d.write_bytes;
                r.vals[8] = d.io_ms * 10000ULL;
                rows.push_back(std::move(r));
            }
            append_perf_object(out, 234, 1, b.PerfTime, qpc_freq, kDiskDefs, 9, true, nullptr, &rows);
            emitted++;
        } else if (oid == 510) { /* Network Interface */
            static constexpr perf_cdef_spec kNetDefs[] = {
                { 388, PERF_COUNTER_BULK_COUNT_, 8 }, /* Bytes Total/sec */
                { 264, PERF_COUNTER_BULK_COUNT_, 8 }, /* Bytes Received/sec */
                { 506, PERF_COUNTER_BULK_COUNT_, 8 }, /* Bytes Sent/sec */
            };
            std::vector<net_stat> nets = read_netdev();
            std::vector<perf_inst_row> rows;
            rows.reserve(nets.size());
            for (const net_stat &ns : nets) {
                perf_inst_row r{};
                r.name = ns.name;
                r.vals[0] = ns.rx_bytes + ns.tx_bytes;
                r.vals[1] = ns.rx_bytes;
                r.vals[2] = ns.tx_bytes;
                rows.push_back(std::move(r));
            }
            append_perf_object(out, 510, 0, b.PerfTime, qpc_freq, kNetDefs, 3, true, nullptr, &rows);
            emitted++;
        }
    }

    b.TotalByteLength = (DWORD)out.size();
    b.NumObjectTypes = emitted;
    memcpy(out.data(), &b, sizeof b);
    return out;
}

std::vector<std::string> enumerate_instances_for_object(const std::string &obj_name)
{
    std::vector<std::string> insts;
    if (!strcasecmp(obj_name.c_str(), "Processor") || !strcasecmp(obj_name.c_str(), "Processor Information")) {
        insts.push_back("_Total");
        proc_stat_snapshot st = read_proc_stat();
        size_t ncpu = st.per_cpu.size();
        if (!ncpu) {
            long n = sysconf(_SC_NPROCESSORS_ONLN);
            ncpu = n > 0 ? (size_t)n : 1;
        }
        for (size_t i = 0; i < ncpu; i++) insts.push_back(std::to_string(i));
    } else if (!strcasecmp(obj_name.c_str(), "Process")) {
        insts.push_back("_Total");
        auto procs = enumerate_procs();
        for (const auto &p : procs) insts.push_back(p.name);
    } else if (!strcasecmp(obj_name.c_str(), "PhysicalDisk") || !strcasecmp(obj_name.c_str(), "LogicalDisk")) {
        insts.push_back("_Total");
        auto disks = read_diskstats();
        for (const auto &dk : disks) insts.push_back(dk.name);
    } else if (!strcasecmp(obj_name.c_str(), "Network Interface")) {
        auto nets = read_netdev();
        for (const auto &nt : nets) insts.push_back(nt.name);
    }
    return insts;
}

/* ---- Counter path parsing & formatting ---- */
struct parsed_path {
    std::string machine;
    std::string object;
    std::string instance;
    std::string parent;
    DWORD instance_index = 0;
    bool has_instance = false;
    std::string counter;
};

/* Parses "\\machine\Object(parent/inst#idx)\Counter" or "\Object(inst)\Counter" */
bool parse_counter_path_syntax(const std::string &path, parsed_path &out)
{
    out = parsed_path{};
    if (path.empty() || path[0] != '\\') return false;
    size_t pos = 0;
    if (path.size() >= 2 && path[1] == '\\') {
        size_t next = path.find('\\', 2);
        if (next == std::string::npos || next == 2) return false;
        out.machine = path.substr(0, next); /* includes leading \\ */
        pos = next + 1;
    } else {
        pos = 1;
    }
    if (pos >= path.size()) return false;

    /* Find the separator between Object[(Instance)] and Counter.
     * Parentheses may enclose '/' (parent/instance), but '\' separates object and counter. */
    size_t lp = path.find('(', pos);
    size_t slash = path.find('\\', pos);
    /* an unclosed '(' is part of the object name (no such object, as on Windows) */
    size_t rp = lp != std::string::npos && (slash == std::string::npos || lp < slash) ? path.find(')', lp + 1) : std::string::npos;
    if (rp != std::string::npos) {
        if (rp == lp + 1) return false; /* empty () */
        slash = path.find('\\', rp + 1);
        if (slash != rp + 1) return false; /* must be immediately followed by '\' */
        out.object = path.substr(pos, lp - pos);
        std::string inst_raw = path.substr(lp + 1, rp - lp - 1);
        out.has_instance = true;
        size_t fslash = inst_raw.find('/');
        if (fslash != std::string::npos) {
            out.parent = inst_raw.substr(0, fslash);
            inst_raw = inst_raw.substr(fslash + 1);
        }
        size_t hash = inst_raw.rfind('#');
        if (hash != std::string::npos && hash > 0 && hash + 1 < inst_raw.size() &&
            isdigit((unsigned char)inst_raw[hash + 1])) {
            char *end = nullptr;
            unsigned long idx = strtoul(inst_raw.c_str() + hash + 1, &end, 10);
            if (end && *end == 0 && idx <= UINT32_MAX) {
                out.instance_index = (DWORD)idx;
                inst_raw.resize(hash);
            }
        }
        out.instance = inst_raw;
    } else {
        if (slash == std::string::npos) return false;
        out.object = path.substr(pos, slash - pos);
    }

    if (out.object.empty() || slash + 1 >= path.size()) return false;
    out.counter = path.substr(slash + 1);
    if (out.counter.empty() || out.counter.find('\\') != std::string::npos) return false;
    return true;
}

std::string build_counter_path_str(const std::string &machine, const std::string &object,
                                   const std::string &parent, const std::string &instance,
                                   DWORD idx, const std::string &counter)
{
    std::string r;
    if (!machine.empty()) {
        if (machine.size() < 2 || machine[0] != '\\' || machine[1] != '\\') r += "\\\\";
        r += machine;
    }
    r += "\\";
    r += object;
    if (!instance.empty()) {
        r += "(";
        if (!parent.empty()) { r += parent; r += "/"; }
        r += instance;
        if (idx > 0 && idx != 0xFFFFFFFFu) { r += "#"; r += std::to_string(idx); }
        r += ")";
    }
    r += "\\";
    r += counter;
    return r;
}

/* ---- Query & Counter objects ---- */
struct inst_sample {
    std::string name;
    PDH_RAW_COUNTER_ prev = {};
    PDH_RAW_COUNTER_ cur = {};
    int samples = 0;
};

struct query;
struct counter {
    uint32_t magic = 0;
    query *q = nullptr;
    const object_desc *obj = nullptr;
    const counter_desc *desc = nullptr;
    parsed_path path;
    std::string full_path;
    uint64_t id = 0;
    DWORD_PTR user_data = 0;
    LONG scale_factor = 0;
    bool is_wildcard_inst = false;
    std::vector<inst_sample> instances;
};

struct query {
    uint32_t magic = 0;
    uint64_t id = 0;
    DWORD_PTR user_data = 0;
    std::vector<counter *> counters;
    /* Background collection thread for PdhCollectQueryDataEx */
    bool has_bg = false;
    bool stop_bg = false;
    DWORD bg_interval_sec = 0;
    uint64_t bg_gen = 0;
    tt_object *bg_event_obj = nullptr;
    pthread_t bg_thread = 0;
    pthread_cond_t bg_cond = PTHREAD_COND_INITIALIZER;
};

constexpr uint32_t QMAGIC = 0x51484450u;
constexpr uint32_t CMAGIC = 0x43484450u;

static pthread_mutex_t pdh_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<query *> live_queries;
static std::unordered_set<counter *> live_counters;
static uint64_t next_query_id = 0;
static uint64_t next_counter_id = 0;
static DWORD default_realtime_source = DATA_SOURCE_REGISTRY_;

query *as_query_locked(void *h)
{
    if (!h) return nullptr;
    auto it = live_queries.find((query *)h);
    return it != live_queries.end() && (*it)->magic == QMAGIC ? *it : nullptr;
}

counter *as_counter_locked(void *h)
{
    if (!h) return nullptr;
    auto it = live_counters.find((counter *)h);
    return it != live_counters.end() && (*it)->magic == CMAGIC ? *it : nullptr;
}

/* ---- Sampling & raw/formatted calculation ---- */
struct collect_cache {
    LONGLONG now_ft = 0;
    bool have_stat = false;
    proc_stat_snapshot stat;
    bool have_procs = false;
    std::vector<proc_info> procs;
    bool have_disks = false;
    std::vector<disk_stat> disks;
    bool have_nets = false;
    std::vector<net_stat> nets;
    bool have_commit = false;
    unsigned long long commit_ch = 0, commit_lim = 0;
    bool have_meminfo = false;
    meminfo_snapshot meminfo;
    bool have_uptime = false;
    double uptime = 0.0;
};

bool sample_one_instance(const counter_desc *desc, const std::string &inst_name, collect_cache &cache, PDH_RAW_COUNTER_ &raw)
{
    raw = {};
    raw.CStatus = PDH_CSTATUS_VALID_DATA_;
    raw.TimeStamp = to_pdh_filetime(cache.now_ft);
    raw.MultiCount = 1;

    switch (desc->kind) {
    case K_CPU_TIME:
    case K_CPU_IDLE:
    case K_CPU_USER:
    case K_CPU_PRIV:
    case K_CPU_IRQ:
    case K_CPU_DPC:
    case K_CPU_INTR_RATE: {
        if (!cache.have_stat) { cache.stat = read_proc_stat(); cache.have_stat = true; }
        if (!cache.stat.valid) { raw.CStatus = PDH_CSTATUS_INVALID_DATA_; return false; }
        if (desc->kind == K_CPU_INTR_RATE) {
            raw.FirstValue = (LONGLONG)cache.stat.intr_total;
            raw.SecondValue = cache.now_ft;
            return true;
        }
        const cpu_times *ct = &cache.stat.total_cpu;
        if (!inst_name.empty() && strcasecmp(inst_name.c_str(), "_Total") != 0 && strcasecmp(inst_name.c_str(), "0,_Total") != 0) {
            const char *s = inst_name.c_str();
            const char *comma = strchr(s, ',');
            if (comma) s = comma + 1;
            if (!*s || !isdigit((unsigned char)*s)) {
                raw.CStatus = PDH_CSTATUS_NO_INSTANCE_;
                return false;
            }
            char *end = nullptr;
            unsigned long idx = strtoul(s, &end, 10);
            if (!end || *end != 0 || idx >= cache.stat.per_cpu.size()) {
                raw.CStatus = PDH_CSTATUS_NO_INSTANCE_;
                return false;
            }
            ct = &cache.stat.per_cpu[idx];
        }
        uint64_t num = 0;
        if (desc->kind == K_CPU_TIME) num = ct->busy();
        else if (desc->kind == K_CPU_IDLE) num = ct->idle + ct->iowait;
        else if (desc->kind == K_CPU_USER) num = ct->user + ct->nice;
        else if (desc->kind == K_CPU_PRIV) num = ct->sys + ct->irq + ct->softirq;
        else if (desc->kind == K_CPU_IRQ) num = ct->irq;
        else if (desc->kind == K_CPU_DPC) num = ct->softirq;
        raw.FirstValue = (LONGLONG)num;
        raw.SecondValue = (LONGLONG)ct->total();
        return true;
    }
    case K_MEM_AVAIL:
        if (!cache.have_meminfo) { cache.meminfo = read_meminfo_snapshot(); cache.have_meminfo = true; }
        raw.FirstValue = (LONGLONG)cache.meminfo.avail;
        return true;
    case K_MEM_COMMITTED:
        if (!cache.have_commit) { tt_commit_kb(&cache.commit_ch, &cache.commit_lim); cache.have_commit = true; }
        raw.FirstValue = (LONGLONG)(cache.commit_ch * 1024ULL);
        return true;
    case K_MEM_COMMIT_LIMIT:
        if (!cache.have_commit) { tt_commit_kb(&cache.commit_ch, &cache.commit_lim); cache.have_commit = true; }
        raw.FirstValue = (LONGLONG)(cache.commit_lim * 1024ULL);
        return true;
    case K_MEM_POOL_PAGED:
        if (!cache.have_meminfo) { cache.meminfo = read_meminfo_snapshot(); cache.have_meminfo = true; }
        raw.FirstValue = (LONGLONG)cache.meminfo.sreclaim;
        return true;
    case K_MEM_POOL_NONPAGED:
        if (!cache.have_meminfo) { cache.meminfo = read_meminfo_snapshot(); cache.have_meminfo = true; }
        raw.FirstValue = (LONGLONG)cache.meminfo.sunreclaim;
        return true;
    case K_MEM_PAGE_FAULTS:
        raw.FirstValue = (LONGLONG)read_vmstat_val("pgfault");
        raw.SecondValue = cache.now_ft;
        return true;
    case K_SYS_QUEUE: {
        int running = 0, total = 0;
        read_loadavg_tasks(&running, &total);
        long cpus = sysconf(_SC_NPROCESSORS_ONLN);
        raw.FirstValue = (running > cpus && cpus > 0) ? (LONGLONG)(running - cpus) : 0;
        return true;
    }
    case K_SYS_PROCESSES:
    case K_SYS_THREADS: {
        DWORD processes, threads, handles;
        tt_visible_totals(&processes, &threads, &handles);
        raw.FirstValue = (LONGLONG)(desc->kind == K_SYS_THREADS ? threads : processes);
        return true;
    }
    case K_SYS_UPTIME:
        if (!cache.have_uptime) { cache.uptime = read_uptime_sec(); cache.have_uptime = true; }
        raw.FirstValue = (LONGLONG)cache.uptime;
        return true;
    case K_SYS_CTXT_RATE:
        if (!cache.have_stat) { cache.stat = read_proc_stat(); cache.have_stat = true; }
        raw.FirstValue = (LONGLONG)cache.stat.ctxt_total;
        raw.SecondValue = cache.now_ft;
        return true;
    case K_SYS_SYSCALL_RATE:
        raw.FirstValue = 0;
        raw.SecondValue = cache.now_ft;
        return true;
    case K_PROC_PID:
    case K_PROC_WS:
    case K_PROC_WS_PRIV:
    case K_PROC_PRIV_BYTES:
    case K_PROC_VIRT_BYTES:
    case K_PROC_PF_BYTES:
    case K_PROC_THREADS:
    case K_PROC_HANDLES:
    case K_PROC_CPU_TIME:
    case K_PROC_ELAPSED: {
        if (!cache.have_procs) { cache.procs = enumerate_procs(); cache.have_procs = true; }
        proc_info agg;
        bool is_total = inst_name.empty() || !strcasecmp(inst_name.c_str(), "_Total");
        bool matched = false;
        if (is_total) {
            matched = true;
            for (const auto &p : cache.procs) {
                agg.vm_rss += p.vm_rss;
                agg.rss_anon += p.rss_anon;
                agg.vm_data += p.vm_data;
                agg.vm_size += p.vm_size;
                agg.vm_swap += p.vm_swap;
                agg.threads += p.threads;
                agg.handles += p.handles;
                agg.utime += p.utime;
                agg.stime += p.stime;
            }
        } else {
            for (const auto &p : cache.procs) {
                if (!strcasecmp(p.name.c_str(), inst_name.c_str())) {
                    agg = p;
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) { raw.CStatus = PDH_CSTATUS_NO_INSTANCE_; return false; }
        switch (desc->kind) {
        case K_PROC_PID:        raw.FirstValue = tt_win_id(agg.pid); break;
        case K_PROC_WS:         raw.FirstValue = (LONGLONG)agg.vm_rss; break;
        case K_PROC_WS_PRIV:    raw.FirstValue = (LONGLONG)agg.rss_anon; break;
        case K_PROC_PRIV_BYTES: raw.FirstValue = (LONGLONG)agg.vm_data; break;
        case K_PROC_VIRT_BYTES: raw.FirstValue = (LONGLONG)agg.vm_size; break;
        case K_PROC_PF_BYTES:   raw.FirstValue = (LONGLONG)agg.vm_swap; break;
        case K_PROC_THREADS:    raw.FirstValue = (LONGLONG)agg.threads; break;
        case K_PROC_HANDLES:    raw.FirstValue = (LONGLONG)agg.handles; break;
        case K_PROC_CPU_TIME: {
            if (!cache.have_stat) { cache.stat = read_proc_stat(); cache.have_stat = true; }
            raw.FirstValue = (LONGLONG)(agg.utime + agg.stime);
            raw.SecondValue = (LONGLONG)cache.stat.total_cpu.total();
            break;
        }
        case K_PROC_ELAPSED: {
            long hz = sysconf(_SC_CLK_TCK);
            if (hz <= 0) hz = 100;
            if (!cache.have_uptime) { cache.uptime = read_uptime_sec(); cache.have_uptime = true; }
            double start_s = (double)agg.start_ticks / (double)hz;
            raw.FirstValue = (LONGLONG)(cache.uptime > start_s ? cache.uptime - start_s : 0.0);
            break;
        }
        default: break;
        }
        return true;
    }
    case K_DISK_TIME:
    case K_DISK_IDLE:
    case K_DISK_READ_BYTES:
    case K_DISK_WRITE_BYTES:
    case K_DISK_TOTAL_BYTES:
    case K_DISK_READS:
    case K_DISK_WRITES:
    case K_DISK_TRANSFERS:
    case K_DISK_QUEUE: {
        if (!cache.have_disks) { cache.disks = read_diskstats(); cache.have_disks = true; }
        disk_stat agg;
        bool is_total = inst_name.empty() || !strcasecmp(inst_name.c_str(), "_Total");
        bool matched = is_total;
        for (const auto &dk : cache.disks) {
            if (is_total || !strcasecmp(dk.name.c_str(), inst_name.c_str())) {
                agg.reads += dk.reads;
                agg.writes += dk.writes;
                agg.read_bytes += dk.read_bytes;
                agg.write_bytes += dk.write_bytes;
                agg.io_ms += dk.io_ms;
                agg.in_flight += dk.in_flight;
                matched = true;
                if (!is_total) break;
            }
        }
        if (!matched) { raw.CStatus = PDH_CSTATUS_NO_INSTANCE_; return false; }
        switch (desc->kind) {
        case K_DISK_TIME:        raw.FirstValue = (LONGLONG)agg.io_ms * 10000LL; raw.SecondValue = cache.now_ft; break;
        case K_DISK_IDLE:        raw.FirstValue = (LONGLONG)agg.io_ms * 10000LL; raw.SecondValue = cache.now_ft; break;
        case K_DISK_READ_BYTES:  raw.FirstValue = (LONGLONG)agg.read_bytes;  raw.SecondValue = cache.now_ft; break;
        case K_DISK_WRITE_BYTES: raw.FirstValue = (LONGLONG)agg.write_bytes; raw.SecondValue = cache.now_ft; break;
        case K_DISK_TOTAL_BYTES: raw.FirstValue = (LONGLONG)(agg.read_bytes + agg.write_bytes); raw.SecondValue = cache.now_ft; break;
        case K_DISK_READS:       raw.FirstValue = (LONGLONG)agg.reads;  raw.SecondValue = cache.now_ft; break;
        case K_DISK_WRITES:      raw.FirstValue = (LONGLONG)agg.writes; raw.SecondValue = cache.now_ft; break;
        case K_DISK_TRANSFERS:   raw.FirstValue = (LONGLONG)(agg.reads + agg.writes); raw.SecondValue = cache.now_ft; break;
        case K_DISK_QUEUE:       raw.FirstValue = (LONGLONG)agg.in_flight; break;
        default: break;
        }
        return true;
    }
    case K_NET_TOTAL_BYTES:
    case K_NET_RECV_BYTES:
    case K_NET_SENT_BYTES: {
        if (!cache.have_nets) { cache.nets = read_netdev(); cache.have_nets = true; }
        net_stat agg;
        bool matched = false;
        for (const auto &nt : cache.nets) {
            if (inst_name.empty() || !strcasecmp(nt.name.c_str(), inst_name.c_str())) {
                agg = nt;
                matched = true;
                break;
            }
        }
        if (!matched) { raw.CStatus = PDH_CSTATUS_NO_INSTANCE_; return false; }
        if (desc->kind == K_NET_RECV_BYTES) raw.FirstValue = (LONGLONG)agg.rx_bytes;
        else if (desc->kind == K_NET_SENT_BYTES) raw.FirstValue = (LONGLONG)agg.tx_bytes;
        else raw.FirstValue = (LONGLONG)(agg.rx_bytes + agg.tx_bytes);
        raw.SecondValue = cache.now_ft;
        return true;
    }
    }
    return false;
}

bool valid_fmt_type(DWORD fmt)
{
    DWORD tb = fmt & (PDH_FMT_LONG_ | PDH_FMT_DOUBLE_ | PDH_FMT_LARGE_);
    return tb == PDH_FMT_LONG_ || tb == PDH_FMT_DOUBLE_ || tb == PDH_FMT_LARGE_;
}

void store_fmt_value(DWORD fmt, double x, PDH_FMT_COUNTERVALUE_ *out)
{
    out->CStatus = PDH_CSTATUS_VALID_DATA_;
    out->largeValue = 0;
    if (fmt & PDH_FMT_DOUBLE_) {
        out->doubleValue = x;
    } else if (fmt & PDH_FMT_LARGE_) {
        if (x >= (double)INT64_MAX) out->largeValue = INT64_MAX;
        else if (x <= (double)INT64_MIN) out->largeValue = INT64_MIN;
        else out->largeValue = (LONGLONG)x;
    } else {
        if (x >= (double)INT32_MAX) out->longValue = INT32_MAX;
        else if (x <= (double)INT32_MIN) out->longValue = INT32_MIN;
        else out->longValue = (LONG)x;
    }
}

PDH_STATUS compute_formatted_from_raw(const counter_desc *desc, LONG scale_factor, DWORD fmt,
                                      const PDH_RAW_COUNTER_ *r1, const PDH_RAW_COUNTER_ *r2,
                                      PDH_FMT_COUNTERVALUE_ *out)
{
    if (!desc || !r1 || !out || !valid_fmt_type(fmt)) return PDH_INVALID_ARGUMENT_;
    if (r1->CStatus != PDH_CSTATUS_VALID_DATA_ && r1->CStatus != PDH_CSTATUS_NEW_DATA_) {
        out->CStatus = r1->CStatus;
        out->largeValue = 0;
        return PDH_INVALID_DATA_;
    }

    double x = 0.0;
    if (desc->needs_two_samples) {
        if (!r2 || (r2->CStatus != PDH_CSTATUS_VALID_DATA_ && r2->CStatus != PDH_CSTATUS_NEW_DATA_)) {
            out->CStatus = (DWORD)PDH_CSTATUS_INVALID_DATA_;
            out->largeValue = 0;
            return PDH_INVALID_DATA_;
        }
        double dn = (double)r1->FirstValue - (double)r2->FirstValue;
        double dd = (double)r1->SecondValue - (double)r2->SecondValue;
        if (!(dd > 0.0)) {
            out->CStatus = (DWORD)PDH_CSTATUS_INVALID_DATA_;
            out->largeValue = 0;
            return PDH_INVALID_DATA_;
        }
        if (desc->is_percent) {
            if (desc->kind == K_DISK_IDLE) {
                double busy = 100.0 * dn / dd;
                x = 100.0 - busy;
            } else {
                x = 100.0 * dn / dd;
            }
            if (!(fmt & PDH_FMT_NOCAP100_) && x > 100.0) x = 100.0;
            if (x < 0.0) x = 0.0;
        } else {
            /* Per-second rate: SecondValue holds 100ns FILETIME ticks */
            double dt_sec = dd / 10000000.0;
            x = dt_sec > 0.0 ? dn / dt_sec : 0.0;
            if (x < 0.0) x = 0.0;
        }
    } else {
        x = (double)r1->FirstValue * desc->base_scale;
    }

    if (!(fmt & PDH_FMT_NOSCALE_) && scale_factor != 0) {
        x *= pow(10.0, (double)scale_factor);
    }
    if (fmt & PDH_FMT_1000_) {
        x *= 1000.0;
    }
    if (!isfinite(x)) {
        out->CStatus = (DWORD)PDH_CSTATUS_INVALID_DATA_;
        out->largeValue = 0;
        return PDH_INVALID_DATA_;
    }

    store_fmt_value(fmt, x, out);
    return PDH_CSTATUS_VALID_DATA_;
}

struct collect_job {
    counter *c = nullptr;
    uint64_t counter_id = 0;
    const object_desc *obj = nullptr;
    const counter_desc *desc = nullptr;
    bool is_wildcard_inst = false;
    std::string inst_pattern;
};
struct collect_result {
    counter *c = nullptr;
    uint64_t counter_id = 0;
    bool is_wildcard_inst = false;
    std::string inst_name;
    PDH_RAW_COUNTER_ raw = {};
    std::vector<std::pair<std::string, PDH_RAW_COUNTER_>> wild_samples;
};

PDH_STATUS snapshot_query_locked(query *q, std::vector<collect_job> &jobs)
{
    jobs.clear();
    if (q->counters.empty()) return PDH_NO_DATA_;
    if (!tt::try_vec_grow(jobs, q->counters.size()))
        return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
    for (counter *c : q->counters) {
        collect_job j;
        j.c = c;
        j.counter_id = c->id;
        j.obj = c->obj;
        j.desc = c->desc;
        j.is_wildcard_inst = c->is_wildcard_inst;
        if (c->is_wildcard_inst) {
            j.inst_pattern = c->path.instance;
        } else if (!c->instances.empty()) {
            j.inst_pattern = c->instances[0].name;
        } else if (c->path.has_instance) {
            j.inst_pattern = c->path.instance;
            if (c->path.instance_index > 0) {
                j.inst_pattern += "#";
                j.inst_pattern += std::to_string(c->path.instance_index);
            }
        }
        jobs.push_back(std::move(j));
    }
    return PDH_CSTATUS_VALID_DATA_;
}

/* Runs all /proc reads & process enumeration completely off pdh_lock. */
PDH_STATUS run_collect_jobs(const std::vector<collect_job> &jobs, std::vector<collect_result> &results, LONGLONG *out_time)
{
    LONGLONG now = now_filetime_100ns();
    if (out_time) *out_time = now;
    results.clear();
    if (!tt::try_vec_grow(results, jobs.size()))
        return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;

    collect_cache cache;
    cache.now_ft = now;

    for (const collect_job &j : jobs) {
        collect_result res;
        res.c = j.c;
        res.counter_id = j.counter_id;
        res.is_wildcard_inst = j.is_wildcard_inst;
        if (j.is_wildcard_inst) {
            std::vector<std::string> insts = enumerate_instances_for_object(j.obj->name);
            if (!tt::try_vec_grow(res.wild_samples, insts.size()))
                return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
            for (const auto &nm : insts) {
                if (!wild_match_ci(j.inst_pattern.c_str(), nm.c_str())) continue;
                PDH_RAW_COUNTER_ r = {};
                sample_one_instance(j.desc, nm, cache, r);
                res.wild_samples.push_back({ nm, r });
            }
        } else {
            res.inst_name = j.inst_pattern;
            sample_one_instance(j.desc, j.inst_pattern, cache, res.raw);
        }
        results.push_back(std::move(res));
    }
    return PDH_CSTATUS_VALID_DATA_;
}

void commit_collect_locked(query *q, const std::vector<collect_result> &results)
{
    for (const collect_result &res : results) {
        counter *c = as_counter_locked(res.c);
        if (!c || c->id != res.counter_id || c->q != q) continue;
        if (res.is_wildcard_inst) {
            std::unordered_map<std::string_view, size_t> prev_idx;
            bool ok = true;
            for (size_t i = 0; i < c->instances.size(); i++) {
                std::string_view nm = c->instances[i].name;
                if (prev_idx.find(nm) == prev_idx.end() && !tt::try_hash_insert_probe(prev_idx)) {
                    ok = false;
                    break;
                }
                prev_idx[nm] = i;
            }
            if (!ok) continue;
            std::vector<inst_sample> updated;
            if (!tt::try_vec_grow(updated, res.wild_samples.size())) continue;
            for (const auto &pr : res.wild_samples) {
                inst_sample is;
                if (!tt::try_str_reserve(is.name, pr.first.size())) { ok = false; break; }
                auto it = prev_idx.find(pr.first);
                if (it != prev_idx.end()) {
                    const inst_sample &old = c->instances[it->second];
                    is.prev = old.cur;
                    is.samples = old.samples;
                }
                is.name.assign(pr.first.data(), pr.first.size());
                is.cur = pr.second;
                is.samples++;
                updated.push_back(std::move(is));
            }
            if (ok) c->instances = std::move(updated);
        } else {
            if (c->instances.empty()) {
                inst_sample is;
                if (!tt::try_str_reserve(is.name, res.inst_name.size()) ||
                    !tt::try_vec_grow(c->instances, 1))
                    continue;
                is.name.assign(res.inst_name.data(), res.inst_name.size());
                c->instances.push_back(std::move(is));
            }
            inst_sample &is = c->instances[0];
            is.prev = is.cur;
            is.cur = res.raw;
            is.samples++;
        }
    }
}

void *bg_collect_thread_fn(void *arg)
{
    query *q = (query *)arg;
    for (;;) {
        std::vector<collect_job> jobs;
        PDH_STATUS st = PDH_CSTATUS_VALID_DATA_;
        {
            tt::SysvScopedLock l(pdh_lock);
            if (q->stop_bg) break;
            if (q->bg_interval_sec == 0) {
                pthread_cond_wait(&q->bg_cond, &pdh_lock);
                continue;
            }
            uint64_t gen = q->bg_gen;
            struct timespec ts = {};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            DWORD secs = std::min<DWORD>(q->bg_interval_sec, 86400u);
            ts.tv_sec += (time_t)secs;
            int rc = 0;
            while (!q->stop_bg && q->bg_interval_sec != 0 && q->bg_gen == gen) {
                rc = pthread_cond_clockwait(&q->bg_cond, &pdh_lock, CLOCK_MONOTONIC, &ts);
                if (rc == ETIMEDOUT) break;
            }
            if (rc != ETIMEDOUT || q->stop_bg || q->bg_interval_sec == 0 || q->bg_gen != gen) continue;
            st = snapshot_query_locked(q, jobs);
        }

        std::vector<collect_result> results;
        if (st == PDH_CSTATUS_VALID_DATA_)
            st = run_collect_jobs(jobs, results, nullptr);

        tt_object *ev = nullptr;
        {
            tt::SysvScopedLock l(pdh_lock);
            if (q->stop_bg) break;
            if (st == PDH_CSTATUS_VALID_DATA_) commit_collect_locked(q, results);
            ev = q->bg_event_obj;
            if (ev) __atomic_add_fetch(&ev->refs, 1, __ATOMIC_RELAXED);
        }
        if (ev) {
            tt_event_set(ev);
            tt_object_release(ev);
        }
    }
    return nullptr;
}

/* ---- Path validation helper ---- */
PDH_STATUS validate_path_str(const std::string &path_str, const object_desc **out_obj,
                             const counter_desc **out_desc, parsed_path *out_pp)
{
    if (path_str.empty()) return PDH_INVALID_ARGUMENT_;
    parsed_path pp;
    if (!parse_counter_path_syntax(path_str, pp)) return PDH_CSTATUS_BAD_COUNTERNAME_;
    if (!is_local_machine(pp.machine)) return PDH_CSTATUS_NO_MACHINE_;
    const object_desc *obj = find_object(pp.object);
    if (!obj) return PDH_CSTATUS_NO_OBJECT_;
    const counter_desc *desc = find_counter(obj, pp.counter);
    if (!desc) return PDH_CSTATUS_NO_COUNTER_;
    if (pp.has_instance && !obj->has_instances) return PDH_CSTATUS_NO_INSTANCE_;
    if (out_obj) *out_obj = obj;
    if (out_desc) *out_desc = desc;
    if (out_pp) *out_pp = std::move(pp);
    return PDH_CSTATUS_VALID_DATA_;
}

} // namespace

/* ================================================================== Exported PDH APIs */

static WINAPI PDH_STATUS tt_PdhGetDllVersion(DWORD *ver)
{
    if (!ver) return PDH_CSTATUS_VALID_DATA_;   /* nothing to write (Windows 10.0.26100) */
    if (!tt_mem_writable(ver, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    *ver = PDH_VERSION_;
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS open_query_impl(bool has_src, const std::string &s, DWORD_PTR user, void **out)
{
    if (has_src) {
        if (s.empty()) return PDH_INVALID_ARGUMENT_;
        if (s.find('\\') != std::string::npos || s.find('/') != std::string::npos || s.find(':') != std::string::npos) {
            char *u = tt_win_to_unix(s.c_str());
            struct stat st;
            if (!u || stat(u, &st) != 0) {
                DWORD err = u ? tt_path_error(u, errno) : 3 /* ERROR_PATH_NOT_FOUND */;
                free(u);
                tt_set_last_error(err);
                return err == 2 /* ERROR_FILE_NOT_FOUND */ ? PDH_FILE_NOT_FOUND_
                                                           : (PDH_STATUS)0xC0000BCAu /* PDH_LOG_FILE_OPEN_ERROR */;
            }
            free(u);
            return (PDH_STATUS)0xC0000BCAu /* PDH_LOG_FILE_OPEN_ERROR */;
        }
        return PDH_CSTATUS_NO_MACHINE_;
    }
    query *q = new (std::nothrow) query();
    if (!q) return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
    q->magic = QMAGIC;
    q->user_data = user;
    {
        tt::SysvScopedLock l(pdh_lock);
        if (!tt::try_hash_insert_probe(live_queries)) {
            delete q;
            return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
        }
        q->id = ++next_query_id;
        live_queries.insert(q);
    }
    if (!tt_probe_poke_copy(out, &q, sizeof q)) {
        bool erased = false;
        {
            tt::SysvScopedLock l(pdh_lock);
            erased = live_queries.erase(q) > 0;
        }
        if (erased) delete q;
        return PDH_INVALID_ARGUMENT_;
    }
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhOpenQueryW(const WCHAR *src, DWORD_PTR user, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return PDH_INVALID_ARGUMENT_;
    std::string s;
    if (src && !read_guest_str_w(src, s)) return PDH_INVALID_ARGUMENT_;
    return open_query_impl(src != nullptr, s, user, out);
}

static WINAPI PDH_STATUS tt_PdhOpenQueryA(const char *src, DWORD_PTR user, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return PDH_INVALID_ARGUMENT_;
    std::string s;
    if (src && !read_guest_str_a(src, s)) return PDH_INVALID_ARGUMENT_;
    return open_query_impl(src != nullptr, s, user, out);
}

static PDH_STATUS add_counter_impl(void *hq, const std::string &path_str, DWORD_PTR user, void **out, bool check_syntax_first = false)
{
    void *z = nullptr;
    if (!out || !tt_probe_poke_copy(out, &z, sizeof z)) return PDH_INVALID_ARGUMENT_;
    if (path_str.empty()) return PDH_INVALID_ARGUMENT_;
    if (check_syntax_first) {
        parsed_path tmp_pp;
        if (!parse_counter_path_syntax(path_str, tmp_pp)) return PDH_CSTATUS_BAD_COUNTERNAME_;
    }
    counter *c = nullptr;
    uint64_t my_id = 0;
    {
        tt::SysvScopedLock l(pdh_lock);
        query *q = as_query_locked(hq);
        if (!q) return PDH_INVALID_HANDLE_;

        const object_desc *obj = nullptr;
        const counter_desc *desc = nullptr;
        parsed_path pp;
        PDH_STATUS st = validate_path_str(path_str, &obj, &desc, &pp);
        if (st != PDH_CSTATUS_VALID_DATA_) return st;

        c = new (std::nothrow) counter();
        if (!c) return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
        if (!tt::try_str_reserve(c->full_path, path_str.size()) ||
            !tt::try_vec_grow(q->counters, q->counters.size() + 1u) ||
            !tt::try_hash_insert_probe(live_counters)) {
            l.unlock();
            delete c;
            return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
        }
        c->magic = CMAGIC;
        my_id = c->id = ++next_counter_id;
        c->q = q;
        c->obj = obj;
        c->desc = desc;
        c->path = std::move(pp);
        c->full_path = path_str;
        c->user_data = user;
        c->is_wildcard_inst = c->path.has_instance &&
            (c->path.instance.find('*') != std::string::npos || c->path.instance.find('?') != std::string::npos);
        if (!c->is_wildcard_inst) {
            if (!tt::try_vec_grow(c->instances, 1u)) {
                l.unlock();
                delete c;
                return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
            }
            inst_sample is;
            if (c->path.has_instance) {
                if (!tt::try_str_reserve(is.name, c->path.instance.size() + 16u)) {
                    l.unlock();
                    delete c;
                    return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
                }
                is.name = c->path.instance;
                if (c->path.instance_index > 0) {
                    is.name += "#";
                    is.name += std::to_string(c->path.instance_index);
                }
            }
            is.cur.CStatus = PDH_CSTATUS_VALID_DATA_;
            is.cur.MultiCount = 1;
            c->instances.push_back(std::move(is));
        }
        q->counters.push_back(c);
        live_counters.insert(c);
    }
    void *pub = c;
    if (!tt_probe_poke_copy(out, &pub, sizeof pub)) {
        counter *doomed = nullptr;
        {
            tt::SysvScopedLock l(pdh_lock);
            auto it = live_counters.find(c);
            if (it != live_counters.end() && (*it)->id == my_id) {
                doomed = *it;
                live_counters.erase(it);
                if (doomed->q) {
                    auto &vc = doomed->q->counters;
                    for (size_t i = 0; i < vc.size(); i++) {
                        if (vc[i] == doomed) { vc.erase(vc.begin() + (ptrdiff_t)i); break; }
                    }
                }
            }
        }
        delete doomed;
        return PDH_INVALID_ARGUMENT_;
    }
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhAddCounterW(void *q, const WCHAR *path, DWORD_PTR user, void **out)
{
    std::string s;
    if (!read_guest_str_w(path, s)) return PDH_INVALID_ARGUMENT_;
    return add_counter_impl(q, s, user, out);
}

static WINAPI PDH_STATUS tt_PdhAddCounterA(void *q, const char *path, DWORD_PTR user, void **out)
{
    std::string s;
    if (!read_guest_str_a(path, s)) return PDH_INVALID_ARGUMENT_;
    return add_counter_impl(q, s, user, out);
}

static WINAPI PDH_STATUS tt_PdhAddEnglishCounterW(void *q, const WCHAR *path, DWORD_PTR user, void **out)
{
    std::string s;
    if (!read_guest_str_w(path, s)) return PDH_INVALID_ARGUMENT_;
    return add_counter_impl(q, s, user, out, true);
}

static WINAPI PDH_STATUS tt_PdhAddEnglishCounterA(void *q, const char *path, DWORD_PTR user, void **out)
{
    std::string s;
    if (!read_guest_str_a(path, s)) return PDH_INVALID_ARGUMENT_;
    return add_counter_impl(q, s, user, out, true);
}

static WINAPI PDH_STATUS tt_PdhValidatePathW(const WCHAR *path)
{
    std::string s;
    if (!read_guest_str_w(path, s)) return PDH_INVALID_ARGUMENT_;
    return validate_path_str(s, nullptr, nullptr, nullptr);
}

static WINAPI PDH_STATUS tt_PdhValidatePathA(const char *path)
{
    std::string s;
    if (!read_guest_str_a(path, s)) return PDH_INVALID_ARGUMENT_;
    return validate_path_str(s, nullptr, nullptr, nullptr);
}

static WINAPI PDH_STATUS tt_PdhValidatePathExW(void *hDataSource, const WCHAR *path)
{
    std::string s;
    if (!read_guest_str_w(path, s) || s.empty()) return PDH_INVALID_ARGUMENT_;
    parsed_path pp;
    if (!parse_counter_path_syntax(s, pp)) return PDH_CSTATUS_BAD_COUNTERNAME_;
    if (hDataSource != nullptr && hDataSource != (void *)(LONG_PTR)-1) return PDH_INVALID_HANDLE_;
    return validate_path_str(s, nullptr, nullptr, nullptr);
}

static WINAPI PDH_STATUS tt_PdhValidatePathExA(void *hDataSource, const char *path)
{
    std::string s;
    if (!read_guest_str_a(path, s) || s.empty()) return PDH_INVALID_ARGUMENT_;
    parsed_path pp;
    if (!parse_counter_path_syntax(s, pp)) return PDH_CSTATUS_BAD_COUNTERNAME_;
    if (hDataSource != nullptr && hDataSource != (void *)(LONG_PTR)-1) return PDH_INVALID_HANDLE_;
    return validate_path_str(s, nullptr, nullptr, nullptr);
}

static WINAPI PDH_STATUS tt_PdhBindInputDataSourceA(void **phDataSource, const char *log_list)
{
    if (!phDataSource || !tt_mem_writable(phDataSource, sizeof(void *))) return PDH_INVALID_ARGUMENT_;
    bool present = false;
    std::string s;
    if (!read_opt_guest_str_a(log_list, present, s)) return PDH_INVALID_ARGUMENT_;
    if (!present || s.empty()) {
        *phDataSource = nullptr; /* H_REALTIME_DATASOURCE */
        return PDH_CSTATUS_VALID_DATA_;
    }
    char *u = tt_win_to_unix(s.c_str());
    bool exists = u && access(u, F_OK) == 0;
    free(u);
    return exists ? PDH_UNKNOWN_LOG_FORMAT_ : PDH_FILE_NOT_FOUND_;
}

static WINAPI PDH_STATUS tt_PdhBindInputDataSourceW(void **phDataSource, const WCHAR *log_list)
{
    if (!phDataSource || !tt_mem_writable(phDataSource, sizeof(void *))) return PDH_INVALID_ARGUMENT_;
    bool present = false;
    std::string s;
    if (!read_opt_guest_str_w(log_list, present, s)) return PDH_INVALID_ARGUMENT_;
    if (!present || s.empty()) {
        *phDataSource = nullptr;
        return PDH_CSTATUS_VALID_DATA_;
    }
    char *u = tt_win_to_unix(s.c_str());
    bool exists = u && access(u, F_OK) == 0;
    free(u);
    return exists ? PDH_UNKNOWN_LOG_FORMAT_ : PDH_FILE_NOT_FOUND_;
}

static WINAPI PDH_STATUS tt_PdhConnectMachineA(const char *machine)
{
    bool present = false;
    std::string s;
    if (!read_opt_guest_str_a(machine, present, s)) return PDH_INVALID_ARGUMENT_;
    if (present && s.empty()) return PDH_INVALID_ARGUMENT_;
    if (is_local_machine(s)) return PDH_CSTATUS_VALID_DATA_;
    tt_set_last_error(53 /* ERROR_BAD_NETPATH */);
    return PDH_CSTATUS_NO_MACHINE_;
}

static WINAPI PDH_STATUS tt_PdhConnectMachineW(const WCHAR *machine)
{
    bool present = false;
    std::string s;
    if (!read_opt_guest_str_w(machine, present, s)) return PDH_INVALID_ARGUMENT_;
    if (present && s.empty()) return PDH_INVALID_ARGUMENT_;
    if (is_local_machine(s)) return PDH_CSTATUS_VALID_DATA_;
    tt_set_last_error(53 /* ERROR_BAD_NETPATH */);
    return PDH_CSTATUS_NO_MACHINE_;
}

static WINAPI PDH_STATUS tt_PdhSetDefaultRealTimeDataSource(DWORD src_id)
{
    if (src_id != DATA_SOURCE_REGISTRY_ && src_id != DATA_SOURCE_WBEM_) return PDH_INVALID_ARGUMENT_;
    tt::ScopedLock l(pdh_lock);
    default_realtime_source = src_id;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhMakeCounterPathA(PDH_COUNTER_PATH_ELEMENTS_T<char> *el, char *buf, DWORD *pcch, DWORD flags)
{
    (void)flags;   /* Win11 26100 ignores unknown dwFlags */
    if (!el || !pcch || !tt_mem_readable(el, sizeof(*el))) return PDH_INVALID_ARGUMENT_;
    bool hm = false, hi = false, hp = false;
    std::string mach, obj, inst, parent, ctr;
    if (!read_opt_guest_str_a(el->szMachineName, hm, mach) ||
        !read_guest_str_a(el->szObjectName, obj) || obj.empty() ||
        !read_opt_guest_str_a(el->szInstanceName, hi, inst) ||
        !read_opt_guest_str_a(el->szParentInstance, hp, parent) ||
        !read_guest_str_a(el->szCounterName, ctr) || ctr.empty())
        return PDH_INVALID_ARGUMENT_;
    std::string full = build_counter_path_str(mach, obj, parent, inst, el->dwInstanceIndex, ctr);
    return copy_string_out_a(full, buf, pcch);
}

static WINAPI PDH_STATUS tt_PdhMakeCounterPathW(PDH_COUNTER_PATH_ELEMENTS_T<WCHAR> *el, WCHAR *buf, DWORD *pcch, DWORD flags)
{
    (void)flags;   /* Win11 26100 ignores unknown dwFlags */
    if (!el || !pcch || !tt_mem_readable(el, sizeof(*el))) return PDH_INVALID_ARGUMENT_;
    bool hm = false, hi = false, hp = false;
    std::string mach, obj, inst, parent, ctr;
    if (!read_opt_guest_str_w(el->szMachineName, hm, mach) ||
        !read_guest_str_w(el->szObjectName, obj) || obj.empty() ||
        !read_opt_guest_str_w(el->szInstanceName, hi, inst) ||
        !read_opt_guest_str_w(el->szParentInstance, hp, parent) ||
        !read_guest_str_w(el->szCounterName, ctr) || ctr.empty())
        return PDH_INVALID_ARGUMENT_;
    std::string full = build_counter_path_str(mach, obj, parent, inst, el->dwInstanceIndex, ctr);
    return copy_string_out_w(full, buf, pcch);
}

template <class C>
static PDH_STATUS parse_counter_path_impl(const std::string &path_str, PDH_COUNTER_PATH_ELEMENTS_T<C> *el,
                                          DWORD *pdwBufferSize, DWORD flags)
{
    (void)flags;   /* Win11 26100 ignores dwFlags */
    if (!pdwBufferSize || !tt_mem_writable(pdwBufferSize, sizeof(DWORD)))
        return PDH_INVALID_ARGUMENT_;
    parsed_path pp;
    if (path_str.empty()) return PDH_INVALID_ARGUMENT_;   /* Win11: "" is an argument error, not a bad path */
    if (!parse_counter_path_syntax(path_str, pp)) return PDH_INVALID_PATH_;
    if (pp.machine.empty()) {   /* Win11 names the local machine when the path has none */
        std::string host = tt_fp::computer_name();
        pp.machine = "\\\\" + (host.empty() ? std::string("DESKTOP-PC") : host);
    }

    constexpr bool wide = (sizeof(C) == sizeof(WCHAR));
    auto str_bytes = [&](const std::string &s, bool include) -> size_t {
        if (!include) return 0;
        return (encoded_len_chars(s, wide) + 1) * sizeof(C);
    };
    size_t need = sizeof(PDH_COUNTER_PATH_ELEMENTS_T<C>);
    need += str_bytes(pp.machine, !pp.machine.empty());
    need += str_bytes(pp.object, true);
    need += str_bytes(pp.instance, pp.has_instance);
    need += str_bytes(pp.parent, !pp.parent.empty());
    need += str_bytes(pp.counter, true);
    if (need > UINT32_MAX) return PDH_INVALID_ARGUMENT_;

    DWORD cap = *pdwBufferSize;
    if (el && cap < sizeof(PDH_COUNTER_PATH_ELEMENTS_T<C>)) return PDH_INVALID_ARGUMENT_;
    if (!el || cap < (DWORD)need) {
        *pdwBufferSize = (DWORD)need;
        return PDH_MORE_DATA_;
    }
    if (!tt_mem_writable(el, need)) return PDH_INVALID_ARGUMENT_;

    memset(el, 0, sizeof(*el));
    el->dwInstanceIndex = pp.has_instance ? pp.instance_index : 0xFFFFFFFFu;   /* Win11: -1 without an instance */
    uint8_t *dst = (uint8_t *)(el + 1);
    auto emit = [&](const std::string &s, bool include) -> C * {
        if (!include) return nullptr;
        C *ret = (C *)dst;
        if constexpr (sizeof(C) == 1) {
            const std::string a = to_acp(s);
            memcpy(dst, a.c_str(), a.size() + 1);
            dst += a.size() + 1;
        } else {
            std::basic_string<WCHAR> w = to_u16(s);
            if (!w.empty()) memcpy(dst, w.data(), w.size() * sizeof(WCHAR));
            ((WCHAR *)dst)[w.size()] = 0;
            dst += (w.size() + 1) * sizeof(WCHAR);
        }
        return ret;
    };
    el->szMachineName    = emit(pp.machine, !pp.machine.empty());
    el->szObjectName     = emit(pp.object, true);
    el->szInstanceName   = emit(pp.instance, pp.has_instance);
    el->szParentInstance = emit(pp.parent, !pp.parent.empty());
    el->szCounterName    = emit(pp.counter, true);
    *pdwBufferSize = (DWORD)need;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhParseCounterPathA(const char *path, PDH_COUNTER_PATH_ELEMENTS_T<char> *el, DWORD *sz, DWORD flags)
{
    std::string s;
    if (!read_guest_str_a(path, s)) return PDH_INVALID_ARGUMENT_;
    return parse_counter_path_impl<char>(s, el, sz, flags);
}

static WINAPI PDH_STATUS tt_PdhParseCounterPathW(const WCHAR *path, PDH_COUNTER_PATH_ELEMENTS_T<WCHAR> *el, DWORD *sz, DWORD flags)
{
    std::string s;
    if (!read_guest_str_w(path, s)) return PDH_INVALID_ARGUMENT_;
    return parse_counter_path_impl<WCHAR>(s, el, sz, flags);
}

static WINAPI PDH_STATUS tt_PdhLookupPerfIndexByNameA(const char *machine, const char *name, DWORD *out_idx)
{
    if (!out_idx || !tt_mem_writable(out_idx, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    bool hm = false;
    std::string m, nm;
    if (!read_opt_guest_str_a(machine, hm, m) || !read_guest_str_a(name, nm) || nm.empty())
        return PDH_INVALID_ARGUMENT_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    for (const auto &e : kPerfIndexTable) {
        if (!strcasecmp(e.name, nm.c_str())) {
            *out_idx = e.index;
            return PDH_CSTATUS_VALID_DATA_;
        }
    }
    return PDH_STRING_NOT_FOUND_;
}

static WINAPI PDH_STATUS tt_PdhLookupPerfIndexByNameW(const WCHAR *machine, const WCHAR *name, DWORD *out_idx)
{
    if (!out_idx || !tt_mem_writable(out_idx, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    bool hm = false;
    std::string m, nm;
    if (!read_opt_guest_str_w(machine, hm, m) || !read_guest_str_w(name, nm) || nm.empty())
        return PDH_INVALID_ARGUMENT_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    for (const auto &e : kPerfIndexTable) {
        if (!strcasecmp(e.name, nm.c_str())) {
            *out_idx = e.index;
            return PDH_CSTATUS_VALID_DATA_;
        }
    }
    return PDH_STRING_NOT_FOUND_;
}

static WINAPI PDH_STATUS tt_PdhLookupPerfNameByIndexA(const char *machine, DWORD idx, char *buf, DWORD *pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    bool hm = false;
    std::string m;
    if (!read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    for (const auto &e : kPerfIndexTable) {
        if (e.index == idx) return copy_string_out_a(e.name, buf, pcch);
    }
    return PDH_INVALID_ARGUMENT_;
}

static WINAPI PDH_STATUS tt_PdhLookupPerfNameByIndexW(const WCHAR *machine, DWORD idx, WCHAR *buf, DWORD *pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    bool hm = false;
    std::string m;
    if (!read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    for (const auto &e : kPerfIndexTable) {
        if (e.index == idx) return copy_string_out_w(e.name, buf, pcch);
    }
    return PDH_INVALID_ARGUMENT_;
}

static WINAPI PDH_STATUS tt_PdhEnumObjectsA(const char *src, const char *machine, char *list, DWORD *pcch, DWORD detail, BOOL refresh)
{
    (void)detail; (void)refresh;
    bool hs = false, hm = false;
    std::string s, m;
    if (!read_opt_guest_str_a(src, hs, s) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    if (hs && s.empty()) return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) { tt_set_last_error(3); return (PDH_STATUS)0xC0000BCAu; }
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    std::vector<std::string> objs;
    for (const auto &o : kObjects) objs.emplace_back(o.name);
    return copy_multistr_out_a(objs, list, pcch);
}

static WINAPI PDH_STATUS tt_PdhEnumObjectsW(const WCHAR *src, const WCHAR *machine, WCHAR *list, DWORD *pcch, DWORD detail, BOOL refresh)
{
    (void)detail; (void)refresh;
    bool hs = false, hm = false;
    std::string s, m;
    if (!read_opt_guest_str_w(src, hs, s) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    if (hs && s.empty()) return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) { tt_set_last_error(3); return (PDH_STATUS)0xC0000BCAu; }
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    tt_rpc_server_start();
    std::vector<std::string> objs;
    for (const auto &o : kObjects) objs.emplace_back(o.name);
    return copy_multistr_out_w(objs, list, pcch);
}

static WINAPI PDH_STATUS tt_PdhEnumObjectItemsA(const char *src, const char *machine, const char *obj_name,
                                                char *ctr_list, DWORD *ctr_len, char *inst_list, DWORD *inst_len,
                                                DWORD detail, DWORD flags)
{
    (void)detail;
    bool hs = false, hm = false;
    std::string s, m, on;
    if (!read_opt_guest_str_a(src, hs, s) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) { tt_set_last_error(3); return (PDH_STATUS)0xC0000BCAu; }
    if (flags != 0 || (ctr_list && !ctr_len) || (inst_list && !inst_len)) return PDH_INVALID_ARGUMENT_;
    if (!read_guest_str_a(obj_name, on) || on.empty()) return PDH_INVALID_ARGUMENT_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    const object_desc *obj = find_object(on);
    if (!obj) return PDH_CSTATUS_NO_OBJECT_;

    std::vector<std::string> ctrs;
    for (size_t i = 0; i < obj->num_counters; i++) ctrs.emplace_back(obj->counters[i].name);
    std::vector<std::string> insts = obj->has_instances ? enumerate_instances_for_object(obj->name) : std::vector<std::string>{};

    bool more = false;
    if (ctr_len) {
        if (!tt_mem_writable(ctr_len, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
        PDH_STATUS r = copy_multistr_out_a(ctrs, ctr_list, ctr_len);
        if (r == PDH_MORE_DATA_) more = true;
        else if (r != PDH_CSTATUS_VALID_DATA_) return r;
    }
    if (inst_len) {
        if (!tt_mem_writable(inst_len, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
        if (!obj->has_instances) {
            *inst_len = 0;
        } else {
            PDH_STATUS r = copy_multistr_out_a(insts, inst_list, inst_len);
            if (r == PDH_MORE_DATA_) more = true;
            else if (r != PDH_CSTATUS_VALID_DATA_) return r;
        }
    }
    return more ? PDH_MORE_DATA_ : PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhEnumObjectItemsW(const WCHAR *src, const WCHAR *machine, const WCHAR *obj_name,
                                                WCHAR *ctr_list, DWORD *ctr_len, WCHAR *inst_list, DWORD *inst_len,
                                                DWORD detail, DWORD flags)
{
    (void)detail;
    bool hs = false, hm = false;
    std::string s, m, on;
    if (!read_opt_guest_str_w(src, hs, s) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) { tt_set_last_error(3); return (PDH_STATUS)0xC0000BCAu; }
    if (flags != 0 || (ctr_list && !ctr_len) || (inst_list && !inst_len)) return PDH_INVALID_ARGUMENT_;
    if (!read_guest_str_w(obj_name, on) || on.empty()) return PDH_INVALID_ARGUMENT_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    const object_desc *obj = find_object(on);
    if (!obj) return PDH_CSTATUS_NO_OBJECT_;

    std::vector<std::string> ctrs;
    for (size_t i = 0; i < obj->num_counters; i++) ctrs.emplace_back(obj->counters[i].name);
    std::vector<std::string> insts = obj->has_instances ? enumerate_instances_for_object(obj->name) : std::vector<std::string>{};

    bool more = false;
    if (ctr_len) {
        if (!tt_mem_writable(ctr_len, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
        PDH_STATUS r = copy_multistr_out_w(ctrs, ctr_list, ctr_len);
        if (r == PDH_MORE_DATA_) more = true;
        else if (r != PDH_CSTATUS_VALID_DATA_) return r;
    }
    if (inst_len) {
        if (!tt_mem_writable(inst_len, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
        if (!obj->has_instances) {
            *inst_len = 0;
        } else {
            PDH_STATUS r = copy_multistr_out_w(insts, inst_list, inst_len);
            if (r == PDH_MORE_DATA_) more = true;
            else if (r != PDH_CSTATUS_VALID_DATA_) return r;
        }
    }
    return more ? PDH_MORE_DATA_ : PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS expand_wildcard_paths(const std::string &wild_path, DWORD flags, std::vector<std::string> &out)
{
    parsed_path pp;
    if (!parse_counter_path_syntax(wild_path, pp)) return PDH_CSTATUS_BAD_COUNTERNAME_;
    if (!is_local_machine(pp.machine)) return PDH_CSTATUS_NO_MACHINE_;

    bool matched_obj = false;
    for (const auto &o : kObjects) {
        if (!wild_match_ci(pp.object.c_str(), o.name)) continue;
        matched_obj = true;

        std::vector<std::string> insts;
        if (o.has_instances && pp.has_instance) {
            if (flags & PDH_NOEXPANDINSTANCES_) {
                insts.push_back(pp.instance);
            } else {
                auto all_insts = enumerate_instances_for_object(o.name);
                for (const auto &inm : all_insts)
                    if (wild_match_ci(pp.instance.c_str(), inm.c_str())) insts.push_back(inm);
            }
        } else if (!o.has_instances && !pp.has_instance) {
            insts.push_back("");
        } else {
            continue;
        }

        std::vector<std::string> ctrs;
        if (flags & PDH_NOEXPANDCOUNTERS_) {
            ctrs.push_back(pp.counter);
        } else {
            for (size_t i = 0; i < o.num_counters; i++)
                if (wild_match_ci(pp.counter.c_str(), o.counters[i].name))
                    ctrs.emplace_back(o.counters[i].name);
        }

        for (const auto &inm : insts) {
            for (const auto &cnm : ctrs) {
                out.push_back(build_counter_path_str(pp.machine, o.name, pp.parent, inm, pp.instance_index, cnm));
            }
        }
    }
    if (!matched_obj) return PDH_CSTATUS_NO_OBJECT_;
    if (out.empty()) return PDH_CSTATUS_NO_COUNTER_;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhExpandWildCardPathA(const char *src, const char *wild, char *out_list, DWORD *pcch, DWORD flags)
{
    bool hs = false;
    std::string s, w;
    if (!read_opt_guest_str_a(src, hs, s) || !read_guest_str_a(wild, w) || !pcch) return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) { tt_set_last_error(3); return (PDH_STATUS)0xC0000BCAu; }
    if (w.empty()) return PDH_INVALID_ARGUMENT_;
    std::vector<std::string> expanded;
    PDH_STATUS st = expand_wildcard_paths(w, flags, expanded);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    return copy_multistr_out_a(expanded, out_list, pcch);
}

static WINAPI PDH_STATUS tt_PdhExpandWildCardPathW(const WCHAR *src, const WCHAR *wild, WCHAR *out_list, DWORD *pcch, DWORD flags)
{
    bool hs = false;
    std::string s, w;
    if (!read_opt_guest_str_w(src, hs, s) || !read_guest_str_w(wild, w) || !pcch) return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) { tt_set_last_error(3); return (PDH_STATUS)0xC0000BCAu; }
    if (w.empty()) return PDH_INVALID_ARGUMENT_;
    std::vector<std::string> expanded;
    PDH_STATUS st = expand_wildcard_paths(w, flags, expanded);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    return copy_multistr_out_w(expanded, out_list, pcch);
}

static WINAPI PDH_STATUS tt_PdhExpandCounterPathA(const char *wild, char *out_list, DWORD *pcch)
{
    std::string w;
    if (!read_guest_str_a(wild, w) || !pcch || w.empty()) return PDH_INVALID_ARGUMENT_;
    if (w[0] != '\\') return (PDH_STATUS)0xC0000BC4u /* PDH_INVALID_PATH */;
    return tt_PdhExpandWildCardPathA(nullptr, wild, out_list, pcch, 0);
}

static WINAPI PDH_STATUS tt_PdhExpandCounterPathW(const WCHAR *wild, WCHAR *out_list, DWORD *pcch)
{
    std::string w;
    if (!read_guest_str_w(wild, w) || !pcch || w.empty()) return PDH_INVALID_ARGUMENT_;
    if (w[0] != '\\') return (PDH_STATUS)0xC0000BC4u /* PDH_INVALID_PATH */;
    return tt_PdhExpandWildCardPathW(nullptr, wild, out_list, pcch, 0);
}

static WINAPI PDH_STATUS tt_PdhCollectQueryData(void *hq)
{
    uint64_t qid = 0;
    std::vector<collect_job> jobs;
    {
        tt::SysvScopedLock l(pdh_lock);
        query *q = as_query_locked(hq);
        if (!q) return PDH_INVALID_HANDLE_;
        qid = q->id;
        PDH_STATUS st = snapshot_query_locked(q, jobs);
        if (st != PDH_CSTATUS_VALID_DATA_) return st;
    }
    tt_rpc_server_start();
    std::vector<collect_result> results;
    PDH_STATUS st = run_collect_jobs(jobs, results, nullptr);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    {
        tt::SysvScopedLock l(pdh_lock);
        query *q = as_query_locked(hq);
        if (!q || q->id != qid) return PDH_INVALID_HANDLE_;
        commit_collect_locked(q, results);
    }
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhCollectQueryDataWithTime(void *hq, LONGLONG *pllTimeStamp)
{
    if (!pllTimeStamp || !tt_mem_writable(pllTimeStamp, sizeof(LONGLONG))) return PDH_INVALID_ARGUMENT_;
    uint64_t qid = 0;
    std::vector<collect_job> jobs;
    PDH_STATUS snap_st = PDH_CSTATUS_VALID_DATA_;
    {
        tt::SysvScopedLock l(pdh_lock);
        query *q = as_query_locked(hq);
        if (!q) return PDH_INVALID_HANDLE_;
        qid = q->id;
        snap_st = snapshot_query_locked(q, jobs);
    }
    if (snap_st == PDH_NO_DATA_) {
        LONGLONG now = now_filetime_100ns();
        if (!tt_probe_poke_copy(pllTimeStamp, &now, sizeof now)) return PDH_INVALID_ARGUMENT_;
        return PDH_NO_DATA_;
    }
    if (snap_st != PDH_CSTATUS_VALID_DATA_) return snap_st;
    LONGLONG ts = 0;
    std::vector<collect_result> results;
    PDH_STATUS st = run_collect_jobs(jobs, results, &ts);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    {
        tt::SysvScopedLock l(pdh_lock);
        query *q = as_query_locked(hq);
        if (!q || q->id != qid) return PDH_INVALID_HANDLE_;
        commit_collect_locked(q, results);
    }
    if (!tt_probe_poke_copy(pllTimeStamp, &ts, sizeof ts)) return PDH_INVALID_ARGUMENT_;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhCollectQueryDataEx(void *hq, DWORD interval_sec, HANDLE hNewDataEvent)
{
    tt_object *ev_obj = nullptr;
    if (hNewDataEvent) {
        DWORD acc = 0;
        ev_obj = tt_handle_get_ms(hNewDataEvent, TT_OBJ_EVENT, &acc);
        if (!ev_obj) return PDH_INVALID_HANDLE_;
        if (acc && !(acc & 0x2u /* EVENT_MODIFY_STATE */)) {
            tt_object_release(ev_obj);
            return PDH_ACCESS_DENIED_;
        }
    }

    uint64_t qid = 0;
    std::vector<collect_job> jobs;
    PDH_STATUS snap_st = PDH_CSTATUS_VALID_DATA_;
    {
        tt::SysvScopedLock l(pdh_lock);
        query *q = as_query_locked(hq);
        if (!q) {
            snap_st = PDH_INVALID_HANDLE_;
        } else {
            qid = q->id;
            snap_st = snapshot_query_locked(q, jobs);
        }
    }
    if (snap_st != PDH_CSTATUS_VALID_DATA_) {
        if (ev_obj) tt_object_release(ev_obj);
        return snap_st;
    }

    std::vector<collect_result> results;
    PDH_STATUS st = run_collect_jobs(jobs, results, nullptr);
    if (st != PDH_CSTATUS_VALID_DATA_) {
        if (ev_obj) tt_object_release(ev_obj);
        return st;
    }

    tt_object *old_ev = nullptr;
    tt_object *imm_ev = nullptr;
    {
        tt::SysvScopedLock l(pdh_lock);
        query *q = as_query_locked(hq);
        if (!q || q->id != qid) {
            old_ev = ev_obj;
            st = PDH_INVALID_HANDLE_;
        } else {
            commit_collect_locked(q, results);
            if (interval_sec > 0 && !q->has_bg) {
                q->stop_bg = false;
                pthread_attr_t attr;
                pthread_attr_init(&attr);
                pthread_attr_setstacksize(&attr, 128 << 10);
                int rc = pthread_create(&q->bg_thread, &attr, bg_collect_thread_fn, q);
                pthread_attr_destroy(&attr);
                if (rc == 0) {
                    q->has_bg = true;
                } else {
                    old_ev = ev_obj;
                    st = (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
                }
            }
            if (st == PDH_CSTATUS_VALID_DATA_) {
                old_ev = q->bg_event_obj;
                q->bg_event_obj = ev_obj;
                if (ev_obj) {
                    __atomic_add_fetch(&ev_obj->refs, 1, __ATOMIC_RELAXED);
                    imm_ev = ev_obj;
                }
                q->bg_interval_sec = interval_sec;
                q->bg_gen++;
                if (q->has_bg) pthread_cond_signal(&q->bg_cond);
            }
        }
    }
    if (old_ev) tt_object_release(old_ev);
    if (imm_ev) {
        tt_event_set(imm_ev);
        tt_object_release(imm_ev);
    }
    return st;
}

static WINAPI PDH_STATUS tt_PdhGetFormattedCounterValue(void *hc, DWORD fmt, DWORD *type, PDH_FMT_COUNTERVALUE_ *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return PDH_INVALID_ARGUMENT_;
    v->CStatus = 0xFFFFFFFFu;   /* Win11: a rejected call leaves CStatus -1 */
    if (!valid_fmt_type(fmt)) return PDH_INVALID_ARGUMENT_;
    if (type && !tt_mem_writable(type, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    const counter_desc *desc = nullptr;
    LONG scale_factor = 0;
    bool has_inst = false;
    int samples = 0;
    PDH_RAW_COUNTER_ cur = {}, prev = {};
    {
        tt::SysvScopedLock l(pdh_lock);
        counter *c = as_counter_locked(hc);
        if (!c) return PDH_INVALID_HANDLE_;
        desc = c->desc;
        scale_factor = c->scale_factor;
        if (!c->instances.empty()) {
            has_inst = true;
            samples = c->instances[0].samples;
            cur = c->instances[0].cur;
            prev = c->instances[0].prev;
        }
    }
    if (type) *type = desc->perf_type;
    if (!has_inst) {
        v->CStatus = 0xC0000BFAu;
        v->largeValue = 0;
        return PDH_INVALID_DATA_;
    }
    if (!samples) {
        if (desc->needs_two_samples) {
            v->CStatus = 0xC0000BFAu;   /* Win11 26100 before the first PdhCollectQueryData on rate counters */
            v->largeValue = 0;
            return PDH_INVALID_DATA_;
        }
        store_fmt_value(fmt, 0.0, v);
        return PDH_CSTATUS_VALID_DATA_;
    }
    const PDH_RAW_COUNTER_ *r2 = (samples >= 2) ? &prev : nullptr;
    return compute_formatted_from_raw(desc, scale_factor, fmt, &cur, r2, v);
}

static WINAPI PDH_STATUS tt_PdhGetRawCounterValue(void *hc, DWORD *type, PDH_RAW_COUNTER_ *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return PDH_INVALID_ARGUMENT_;
    if (type && !tt_mem_writable(type, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    DWORD perf_type = 0;
    bool has_inst = false;
    PDH_RAW_COUNTER_ cur = {};
    {
        tt::SysvScopedLock l(pdh_lock);
        counter *c = as_counter_locked(hc);
        if (!c) return PDH_INVALID_HANDLE_;
        perf_type = c->desc->perf_type;
        if (!c->instances.empty()) {
            has_inst = true;
            cur = c->instances[0].cur;
        }
    }
    if (type) *type = perf_type;
    if (!has_inst) {
        memset(v, 0, sizeof(*v));
        v->CStatus = (DWORD)PDH_CSTATUS_INVALID_DATA_;
        return PDH_INVALID_DATA_;
    }
    *v = cur;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhCalculateCounterFromRawValue(void *hc, DWORD fmt, PDH_RAW_COUNTER_ *raw1,
                                                           PDH_RAW_COUNTER_ *raw2, PDH_FMT_COUNTERVALUE_ *fmtv)
{
    if (!raw1 || !fmtv || !valid_fmt_type(fmt) || !tt_mem_readable(raw1, sizeof(*raw1)) || !tt_mem_writable(fmtv, sizeof(*fmtv)))
        return PDH_INVALID_ARGUMENT_;
    if (raw2 && !tt_mem_readable(raw2, sizeof(*raw2))) return PDH_INVALID_ARGUMENT_;
    const counter_desc *desc = nullptr;
    LONG scale_factor = 0;
    {
        tt::SysvScopedLock l(pdh_lock);
        counter *c = as_counter_locked(hc);
        if (!c) return PDH_INVALID_HANDLE_;
        desc = c->desc;
        scale_factor = c->scale_factor;
    }
    return compute_formatted_from_raw(desc, scale_factor, fmt, raw1, raw2, fmtv);
}

static WINAPI PDH_STATUS tt_PdhComputeCounterStatistics(void *hc, DWORD fmt, DWORD first_entry, DWORD num_entries,
                                                       PDH_RAW_COUNTER_ *raw_arr, PDH_STATISTICS_ *data)
{
    if (!raw_arr || !data || !num_entries || first_entry >= num_entries ||
        !valid_fmt_type(fmt) || !tt_mem_writable(data, sizeof(*data)))
        return PDH_INVALID_ARGUMENT_;
    size_t arr_bytes = 0;
    if (__builtin_mul_overflow((size_t)num_entries, sizeof(PDH_RAW_COUNTER_), &arr_bytes) ||
        !tt_mem_readable(raw_arr, arr_bytes))
        return PDH_INVALID_ARGUMENT_;

    const counter_desc *desc = nullptr;
    LONG scale_factor = 0;
    {
        tt::SysvScopedLock l(pdh_lock);
        counter *c = as_counter_locked(hc);
        if (!c) return PDH_INVALID_HANDLE_;
        desc = c->desc;
        scale_factor = c->scale_factor;
    }

    memset(data, 0, sizeof(*data));
    data->dwFormat = fmt;
    DWORD calc_fmt = (fmt & ~(PDH_FMT_LONG_ | PDH_FMT_LARGE_)) | PDH_FMT_DOUBLE_;

    double vmin = 0.0, vmax = 0.0, vsum = 0.0;
    DWORD valid_cnt = 0;
    if (desc->needs_two_samples) {
        for (DWORD i = 1; i < num_entries; i++) {
            DWORD idx_prev = (DWORD)(((uint64_t)first_entry + (uint64_t)(i - 1)) % num_entries);
            DWORD idx_cur  = (DWORD)(((uint64_t)first_entry + (uint64_t)i) % num_entries);
            PDH_FMT_COUNTERVALUE_ fv = {};
            if (compute_formatted_from_raw(desc, scale_factor, calc_fmt,
                                           &raw_arr[idx_cur], &raw_arr[idx_prev], &fv) == PDH_CSTATUS_VALID_DATA_) {
                double val = fv.doubleValue;
                if (!valid_cnt || val < vmin) vmin = val;
                if (!valid_cnt || val > vmax) vmax = val;
                vsum += val;
                valid_cnt++;
            }
        }
    } else {
        for (DWORD i = 0; i < num_entries; i++) {
            DWORD idx = (DWORD)(((uint64_t)first_entry + (uint64_t)i) % num_entries);
            PDH_FMT_COUNTERVALUE_ fv = {};
            if (compute_formatted_from_raw(desc, scale_factor, calc_fmt,
                                           &raw_arr[idx], nullptr, &fv) == PDH_CSTATUS_VALID_DATA_) {
                double val = fv.doubleValue;
                if (!valid_cnt || val < vmin) vmin = val;
                if (!valid_cnt || val > vmax) vmax = val;
                vsum += val;
                valid_cnt++;
            }
        }
    }

    data->count = valid_cnt;
    if (!valid_cnt) {
        data->min.CStatus = data->max.CStatus = data->mean.CStatus = (DWORD)PDH_CSTATUS_INVALID_DATA_;
        return PDH_CSTATUS_VALID_DATA_;
    }
    double vmean = vsum / (double)valid_cnt;
    store_fmt_value(fmt, vmin, &data->min);
    store_fmt_value(fmt, vmax, &data->max);
    store_fmt_value(fmt, vmean, &data->mean);
    return PDH_CSTATUS_VALID_DATA_;
}

template <class C>
static PDH_STATUS get_formatted_array_impl(void *hc, DWORD fmt, DWORD *buf_sz, DWORD *item_cnt,
                                           PDH_FMT_COUNTERVALUE_ITEM_T<C> *items)
{
    if (!hc || !buf_sz || !item_cnt || (fmt & ~0x0003FF00u) ||
        !tt_mem_writable(buf_sz, sizeof(DWORD)) || !tt_mem_writable(item_cnt, sizeof(DWORD)))
        return PDH_INVALID_ARGUMENT_;
    std::vector<inst_sample> insts;
    const counter_desc *desc = nullptr;
    LONG scale_factor = 0;
    {
        tt::SysvScopedLock l(pdh_lock);
        counter *c = as_counter_locked(hc);
        if (!c) return PDH_INVALID_HANDLE_;
        if (!valid_fmt_type(fmt)) return PDH_INVALID_ARGUMENT_;
        insts = c->instances;
        desc = c->desc;
        scale_factor = c->scale_factor;
    }
    if (insts.empty()) {
        *buf_sz = 0;
        *item_cnt = 0;
        return PDH_NO_DATA_;
    }

    constexpr bool wide = (sizeof(C) == sizeof(WCHAR));
    size_t count = insts.size();
    size_t array_bytes = 0;
    if (__builtin_mul_overflow(count, sizeof(PDH_FMT_COUNTERVALUE_ITEM_T<C>), &array_bytes))
        return PDH_INVALID_ARGUMENT_;
    size_t need = array_bytes;
    for (const auto &is : insts) {
        size_t slen = (encoded_len_chars(is.name, wide) + 1) * sizeof(C);
        if (__builtin_add_overflow(need, slen, &need)) return PDH_INVALID_ARGUMENT_;
    }
    if (need > UINT32_MAX) return PDH_INVALID_ARGUMENT_;

    DWORD cap = *buf_sz;
    *item_cnt = (DWORD)count;
    if (!items || cap < (DWORD)need) {
        *buf_sz = (DWORD)need;
        return PDH_MORE_DATA_;
    }
    if (!tt_mem_writable(items, need)) return PDH_INVALID_ARGUMENT_;

    uint8_t *str_dst = (uint8_t *)items + array_bytes;
    bool any_valid = false;
    for (size_t i = 0; i < count; i++) {
        const inst_sample &is = insts[i];
        items[i].szName = (C *)str_dst;
        if constexpr (sizeof(C) == 1) {
            const std::string a = to_acp(is.name);
            memcpy(str_dst, a.c_str(), a.size() + 1);
            str_dst += a.size() + 1;
        } else {
            std::basic_string<WCHAR> w = to_u16(is.name);
            if (!w.empty()) memcpy(str_dst, w.data(), w.size() * sizeof(WCHAR));
            ((WCHAR *)str_dst)[w.size()] = 0;
            str_dst += (w.size() + 1) * sizeof(WCHAR);
        }
        const PDH_RAW_COUNTER_ *r2 = (is.samples >= 2) ? &is.prev : nullptr;
        if (compute_formatted_from_raw(desc, scale_factor, fmt, &is.cur, r2, &items[i].FmtValue) == PDH_CSTATUS_VALID_DATA_) {
            any_valid = true;
        }
    }
    *buf_sz = (DWORD)need;
    return any_valid ? PDH_CSTATUS_VALID_DATA_ : PDH_INVALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhGetFormattedCounterArrayA(void *hc, DWORD fmt, DWORD *sz, DWORD *cnt, PDH_FMT_COUNTERVALUE_ITEM_T<char> *items)
{ return get_formatted_array_impl<char>(hc, fmt, sz, cnt, items); }

static WINAPI PDH_STATUS tt_PdhGetFormattedCounterArrayW(void *hc, DWORD fmt, DWORD *sz, DWORD *cnt, PDH_FMT_COUNTERVALUE_ITEM_T<WCHAR> *items)
{ return get_formatted_array_impl<WCHAR>(hc, fmt, sz, cnt, items); }

template <class C>
static PDH_STATUS get_raw_array_impl(void *hc, DWORD *buf_sz, DWORD *item_cnt, PDH_RAW_COUNTER_ITEM_T<C> *items)
{
    if (!buf_sz || !item_cnt || !tt_mem_writable(buf_sz, sizeof(DWORD)) || !tt_mem_writable(item_cnt, sizeof(DWORD)))
        return PDH_INVALID_ARGUMENT_;
    std::vector<inst_sample> insts;
    {
        tt::SysvScopedLock l(pdh_lock);
        counter *c = as_counter_locked(hc);
        if (!c) return PDH_INVALID_HANDLE_;
        insts = c->instances;
    }
    if (insts.empty()) {
        *buf_sz = 0;
        *item_cnt = 0;
        return PDH_NO_DATA_;
    }

    constexpr bool wide = (sizeof(C) == sizeof(WCHAR));
    size_t count = insts.size();
    size_t array_bytes = 0;
    if (__builtin_mul_overflow(count, sizeof(PDH_RAW_COUNTER_ITEM_T<C>), &array_bytes))
        return PDH_INVALID_ARGUMENT_;
    size_t need = array_bytes;
    for (const auto &is : insts) {
        size_t slen = (encoded_len_chars(is.name, wide) + 1) * sizeof(C);
        if (__builtin_add_overflow(need, slen, &need)) return PDH_INVALID_ARGUMENT_;
    }
    if (need > UINT32_MAX) return PDH_INVALID_ARGUMENT_;

    DWORD cap = *buf_sz;
    *item_cnt = (DWORD)count;
    if (!items || cap < (DWORD)need) {
        *buf_sz = (DWORD)need;
        return PDH_MORE_DATA_;
    }
    if (!tt_mem_writable(items, need)) return PDH_INVALID_ARGUMENT_;

    uint8_t *str_dst = (uint8_t *)items + array_bytes;
    for (size_t i = 0; i < count; i++) {
        const inst_sample &is = insts[i];
        items[i].szName = (C *)str_dst;
        if constexpr (sizeof(C) == 1) {
            const std::string a = to_acp(is.name);
            memcpy(str_dst, a.c_str(), a.size() + 1);
            str_dst += a.size() + 1;
        } else {
            std::basic_string<WCHAR> w = to_u16(is.name);
            if (!w.empty()) memcpy(str_dst, w.data(), w.size() * sizeof(WCHAR));
            ((WCHAR *)str_dst)[w.size()] = 0;
            str_dst += (w.size() + 1) * sizeof(WCHAR);
        }
        items[i].RawValue = is.cur;
    }
    *buf_sz = (DWORD)need;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhGetRawCounterArrayA(void *hc, DWORD *sz, DWORD *cnt, PDH_RAW_COUNTER_ITEM_T<char> *items)
{ return get_raw_array_impl<char>(hc, sz, cnt, items); }

static WINAPI PDH_STATUS tt_PdhGetRawCounterArrayW(void *hc, DWORD *sz, DWORD *cnt, PDH_RAW_COUNTER_ITEM_T<WCHAR> *items)
{ return get_raw_array_impl<WCHAR>(hc, sz, cnt, items); }

template <class C>
static PDH_STATUS get_counter_info_impl(void *hc, BOOLEAN explain, DWORD *buf_sz, PDH_COUNTER_INFO_T<C> *buf)
{
    if (!hc || !buf_sz || !tt_mem_writable(buf_sz, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    std::string explain_str, full_path;
    parsed_path path;
    DWORD perf_type = 0, cstatus = 0;
    LONG scale_factor = 0;
    DWORD_PTR user_data = 0, q_user_data = 0;
    {
        tt::SysvScopedLock l(pdh_lock);
        counter *c = as_counter_locked(hc);
        if (!c) return PDH_INVALID_HANDLE_;
        explain_str = (explain && c->desc->explain) ? c->desc->explain : "";
        full_path = c->full_path;
        path = c->path;
        perf_type = c->desc->perf_type;
        cstatus = (!c->instances.empty() && c->instances[0].samples > 0) ? c->instances[0].cur.CStatus : PDH_CSTATUS_VALID_DATA_;
        scale_factor = c->scale_factor;
        user_data = c->user_data;
        q_user_data = c->q ? c->q->user_data : 0;
    }

    constexpr bool wide = (sizeof(C) == sizeof(WCHAR));
    auto str_bytes = [&](const std::string &s, bool inc) -> size_t {
        if (!inc) return 0;
        return (encoded_len_chars(s, wide) + 1) * sizeof(C);
    };

    size_t need = sizeof(PDH_COUNTER_INFO_T<C>);
    need += str_bytes(full_path, true);
    need += str_bytes(path.machine, !path.machine.empty());
    need += str_bytes(path.object, true);
    need += str_bytes(path.instance, path.has_instance);
    need += str_bytes(path.parent, !path.parent.empty());
    need += str_bytes(path.counter, true);
    need += str_bytes(explain_str, explain != 0);
    if (need > UINT32_MAX) return PDH_INVALID_ARGUMENT_;

    DWORD cap = *buf_sz;
    if (!buf || cap < sizeof(PDH_COUNTER_INFO_T<C>) || (explain && cap < (DWORD)need)) {
        *buf_sz = (DWORD)need;
        return PDH_MORE_DATA_;
    }
    bool with_strings = (cap >= (DWORD)need);
    size_t write_sz = with_strings ? need : sizeof(PDH_COUNTER_INFO_T<C>);
    if (!tt_mem_writable(buf, write_sz)) return PDH_INVALID_ARGUMENT_;

    memset(buf, 0, sizeof(*buf));
    buf->dwLength = (DWORD)write_sz;
    buf->dwType = perf_type;
    buf->CVersion = PDH_CVERSION_WIN50_;
    buf->CStatus = cstatus;
    buf->lScale = scale_factor;
    buf->lDefaultScale = 0;
    buf->dwUserData = user_data;
    buf->dwQueryUserData = q_user_data;
    buf->CounterPath.dwInstanceIndex = path.instance_index;

    if (with_strings) {
        uint8_t *dst = (uint8_t *)(buf + 1);
        auto emit = [&](const std::string &s, bool inc) -> C * {
            if (!inc) return nullptr;
            C *ret = (C *)dst;
            if constexpr (sizeof(C) == 1) {
                const std::string a = to_acp(s);
                memcpy(dst, a.c_str(), a.size() + 1);
                dst += a.size() + 1;
            } else {
                std::basic_string<WCHAR> w = to_u16(s);
                if (!w.empty()) memcpy(dst, w.data(), w.size() * sizeof(WCHAR));
                ((WCHAR *)dst)[w.size()] = 0;
                dst += (w.size() + 1) * sizeof(WCHAR);
            }
            return ret;
        };

        buf->szFullPath                   = emit(full_path, true);
        buf->CounterPath.szMachineName    = emit(path.machine, !path.machine.empty());
        buf->CounterPath.szObjectName     = emit(path.object, true);
        buf->CounterPath.szInstanceName   = emit(path.instance, path.has_instance);
        buf->CounterPath.szParentInstance = emit(path.parent, !path.parent.empty());
        buf->CounterPath.szCounterName    = emit(path.counter, true);
        buf->szExplainText                = emit(explain_str, explain != 0);
    }
    *buf_sz = (DWORD)write_sz;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhGetCounterInfoA(void *hc, BOOLEAN explain, DWORD *sz, PDH_COUNTER_INFO_T<char> *buf)
{ return get_counter_info_impl<char>(hc, explain, sz, buf); }

static WINAPI PDH_STATUS tt_PdhGetCounterInfoW(void *hc, BOOLEAN explain, DWORD *sz, PDH_COUNTER_INFO_T<WCHAR> *buf)
{ return get_counter_info_impl<WCHAR>(hc, explain, sz, buf); }

static WINAPI PDH_STATUS tt_PdhGetCounterTimeBase(void *hc, LONGLONG *pTimeBase)
{
    if (!pTimeBase || !tt_mem_writable(pTimeBase, sizeof(LONGLONG))) return PDH_INVALID_ARGUMENT_;
    {
        tt::SysvScopedLock l(pdh_lock);
        if (!as_counter_locked(hc)) return PDH_INVALID_HANDLE_;
    }
    *pTimeBase = 10000000LL; /* 100ns ticks per second */
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhSetCounterScaleFactor(void *hc, LONG lFactor)
{
    tt::SysvScopedLock l(pdh_lock);
    counter *c = as_counter_locked(hc);
    if (!c) return PDH_INVALID_HANDLE_;
    if (lFactor < PDH_MIN_SCALE_ || lFactor > PDH_MAX_SCALE_) return PDH_INVALID_ARGUMENT_;
    c->scale_factor = lFactor;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhGetDefaultPerfObjectA(const char *src, const char *machine, char *buf, DWORD *pcch)
{
    bool hs = false, hm = false;
    std::string s, m;
    if (!read_opt_guest_str_a(src, hs, s) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) return PDH_INVALID_DATASOURCE_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    return copy_string_out_a("Processor", buf, pcch);
}

static WINAPI PDH_STATUS tt_PdhGetDefaultPerfObjectW(const WCHAR *src, const WCHAR *machine, WCHAR *buf, DWORD *pcch)
{
    bool hs = false, hm = false;
    std::string s, m;
    if (!read_opt_guest_str_w(src, hs, s) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) return PDH_INVALID_DATASOURCE_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    return copy_string_out_w("Processor", buf, pcch);
}

static WINAPI PDH_STATUS tt_PdhGetDefaultPerfCounterA(const char *src, const char *machine, const char *obj_name, char *buf, DWORD *pcch)
{
    bool hs = false, hm = false;
    std::string s, m, on;
    if (!read_opt_guest_str_a(src, hs, s) || !read_opt_guest_str_a(machine, hm, m) ||
        !read_guest_str_a(obj_name, on) || on.empty())
        return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) return PDH_INVALID_DATASOURCE_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    const object_desc *obj = find_object(on);
    if (!obj) return PDH_CSTATUS_NO_OBJECT_;
    return copy_string_out_a(obj->default_counter, buf, pcch);
}

static WINAPI PDH_STATUS tt_PdhGetDefaultPerfCounterW(const WCHAR *src, const WCHAR *machine, const WCHAR *obj_name, WCHAR *buf, DWORD *pcch)
{
    bool hs = false, hm = false;
    std::string s, m, on;
    if (!read_opt_guest_str_w(src, hs, s) || !read_opt_guest_str_w(machine, hm, m) ||
        !read_guest_str_w(obj_name, on) || on.empty())
        return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) return PDH_INVALID_DATASOURCE_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    const object_desc *obj = find_object(on);
    if (!obj) return PDH_CSTATUS_NO_OBJECT_;
    return copy_string_out_w(obj->default_counter, buf, pcch);
}

static PDH_STATUS detect_log_file_type(const std::string &path, DWORD *out_type)
{
    if (!out_type || !tt_mem_writable(out_type, sizeof(DWORD)) || path.empty()) return PDH_INVALID_ARGUMENT_;
    size_t dot = path.rfind('.');
    if (dot != std::string::npos) {
        const char *ext = path.c_str() + dot;
        if (!strcasecmp(ext, ".csv")) { *out_type = PDH_LOG_TYPE_CSV_; return PDH_CSTATUS_VALID_DATA_; }
        if (!strcasecmp(ext, ".tsv")) { *out_type = PDH_LOG_TYPE_TSV_; return PDH_CSTATUS_VALID_DATA_; }
        if (!strcasecmp(ext, ".blg")) { *out_type = PDH_LOG_TYPE_BINARY_; return PDH_CSTATUS_VALID_DATA_; }
        if (!strcasecmp(ext, ".etl")) { *out_type = PDH_LOG_TYPE_TRACE_GENERIC_; return PDH_CSTATUS_VALID_DATA_; }
        if (!strcasecmp(ext, ".log")) { *out_type = PDH_LOG_TYPE_PERFMON_; return PDH_CSTATUS_VALID_DATA_; }
    }
    *out_type = PDH_LOG_TYPE_UNDEFINED_;
    return PDH_UNKNOWN_LOG_FORMAT_;
}

static WINAPI PDH_STATUS tt_PdhGetLogFileTypeA(const char *path, DWORD *out_type)
{
    std::string s;
    if (!read_guest_str_a(path, s)) return PDH_INVALID_ARGUMENT_;
    return detect_log_file_type(s, out_type);
}

static WINAPI PDH_STATUS tt_PdhGetLogFileTypeW(const WCHAR *path, DWORD *out_type)
{
    std::string s;
    if (!read_guest_str_w(path, s)) return PDH_INVALID_ARGUMENT_;
    return detect_log_file_type(s, out_type);
}

static WINAPI PDH_STATUS tt_PdhRemoveCounter(void *hc)
{
    tt::SysvScopedLock l(pdh_lock);
    counter *c = as_counter_locked(hc);
    if (!c) return PDH_INVALID_HANDLE_;
    live_counters.erase(c);
    auto &v = c->q->counters;
    for (size_t i = 0; i < v.size(); i++) {
        if (v[i] == c) { v.erase(v.begin() + (long)i); break; }
    }
    tt::kill_magic(c->magic);
    delete c;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhCloseQuery(void *hq)
{
    query *q = nullptr;
    bool join_it = false;
    pthread_t th = 0;
    {
        tt::SysvScopedLock l(pdh_lock);
        q = as_query_locked(hq);
        if (!q) return PDH_INVALID_HANDLE_;
        live_queries.erase(q);
        for (counter *c : q->counters) live_counters.erase(c);
        if (q->has_bg) {
            q->stop_bg = true;
            q->has_bg = false;
            th = q->bg_thread;
            join_it = true;
            pthread_cond_signal(&q->bg_cond);
        }
    }
    if (join_it) pthread_join(th, nullptr);
    if (q->bg_event_obj) {
        tt_object_release(q->bg_event_obj);
        q->bg_event_obj = nullptr;
    }
    for (counter *c : q->counters) {
        tt::kill_magic(c->magic);
        delete c;
    }
    pthread_cond_destroy(&q->bg_cond);
    tt::kill_magic(q->magic);
    delete q;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhVbAddCounter(void *q, const char *path, void **out)
{
    return tt_PdhAddCounterA(q, path, 0, out);
}

static WINAPI double tt_PdhVbGetDoubleCounterValue(void *hc, PDH_STATUS *counter_status)
{
    if (counter_status && !tt_mem_writable(counter_status, sizeof(PDH_STATUS)))
        return 0.0;
    PDH_FMT_COUNTERVALUE_ val = {};
    PDH_STATUS st = tt_PdhGetFormattedCounterValue(hc, PDH_FMT_DOUBLE_, nullptr, &val);
    if (counter_status) *counter_status = st;
    return (st == PDH_CSTATUS_VALID_DATA_) ? val.doubleValue : 0.0;
}

/* ---- Additional PDH v2 / Log / Browse / Translate / VB / PLA APIs ---- */

constexpr PDH_STATUS PDH_DIALOG_CANCELLED_            = (PDH_STATUS)0x800007D9;
constexpr PDH_STATUS PDH_NOT_IMPLEMENTED_             = (PDH_STATUS)0xC0000BD3;
constexpr PDH_STATUS PDH_PLA_COLLECTION_ALREADY_RUNNING_ = (PDH_STATUS)0xC0000BE9;
constexpr PDH_STATUS PDH_PLA_COLLECTION_NOT_FOUND_    = (PDH_STATUS)0xC0000BEB;
constexpr PDH_STATUS PDH_PLA_ERROR_NOSTART_           = (PDH_STATUS)0xC0000BED;
constexpr PDH_STATUS PDH_PLA_ERROR_ALREADY_EXISTS_    = (PDH_STATUS)0xC0000BEE;
constexpr PDH_STATUS PDH_PLA_VALIDATION_ERROR_        = (PDH_STATUS)0xC0000BF2;
constexpr PDH_STATUS PDH_PLA_ERROR_NAME_TOO_LONG_     = (PDH_STATUS)0xC0000BF4;

struct PdhLogObj {
    std::string filename;
    std::string unix_path;
    DWORD log_type = PDH_LOG_TYPE_CSV_;
    DWORD access_flags = 0;
    int run_id = 0;
    LONGLONG file_size = 0;
    BYTE guid[16] = {};
    int fd = -1;
    void *h_query = nullptr;
    bool header_written = false;
    pthread_mutex_t write_mu = PTHREAD_MUTEX_INITIALIZER;
    ~PdhLogObj() { if (fd >= 0) close(fd); pthread_mutex_destroy(&write_mu); }
};

static constexpr DWORD PDH_LOG_READ_ACCESS_   = 0x00010000u;
static constexpr DWORD PDH_LOG_WRITE_ACCESS_  = 0x00020000u;
static constexpr DWORD PDH_LOG_UPDATE_ACCESS_ = 0x00040000u;
static constexpr DWORD PDH_LOG_CREATE_NEW_    = 0x00000001u;
static constexpr DWORD PDH_LOG_CREATE_ALWAYS_ = 0x00000002u;
static constexpr DWORD PDH_LOG_OPEN_ALWAYS_   = 0x00000003u;
static constexpr DWORD PDH_LOG_OPEN_EXISTING_ = 0x00000004u;

struct alignas(8) PDH_TIME_INFO_ {
    LONGLONG StartTime;
    LONGLONG EndTime;
    DWORD SampleCount;
    DWORD _pad;
};
static_assert(sizeof(PDH_TIME_INFO_) == 24, "PDH_TIME_INFO");

template <class C> struct PDH_RELOG_INFO_T {
    union {
        C *strLog;
        void *hLog;
    };
    DWORD dwFileFormat;
    DWORD dwFlags;
    DWORD dwMaxSize;
    DWORD dwDefaultLogType;
    PDH_TIME_INFO_ TimeInfo;
    C *strCaption;
    DWORD dwStatus;
    DWORD dwReserved;
    void *hQuery;
};
static_assert(offsetof(PDH_RELOG_INFO_T<WCHAR>, TimeInfo) == 24, "PDH_RELOG_INFO_W TimeInfo offset");
static_assert(sizeof(PDH_RELOG_INFO_T<WCHAR>) == (sizeof(void *) == 8 ? 72 : 64), "PDH_RELOG_INFO_W ABI size");

static size_t pdh_format_ts_buf(LONGLONG ft100, char buf[48])
{
    int64_t sec = tt_ft100_to_unix_sec(ft100);
    unsigned ms = (unsigned)((ft100 >= 0 ? (uint64_t)ft100 : 0ull) / 10000ull % 1000ull);
    struct tm tm = {};
    time_t t = (time_t)sec;
    gmtime_r(&t, &tm);
    int n = snprintf(buf, 48, "%02d/%02d/%04d %02d:%02d:%02d.%03u",
                     tm.tm_mon + 1, tm.tm_mday, tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec, ms);
    return (n > 0) ? ((size_t)n < 48u ? (size_t)n : 47u) : 0u;
}

static bool pdh_write_text_row(int fd, char delim, const std::vector<std::string> &fields, LONGLONG &file_size)
{
    size_t need = 2u; /* "\r\n" */
    for (size_t i = 0; i < fields.size(); i++) {
        size_t fextra = (i ? 3u : 2u); /* optional delim + 2 quotes */
        if (!tt::checked_add(need, fextra, &need) || !tt::checked_add(need, fields[i].size(), &need))
            return false;
        for (char ch : fields[i]) {
            if (ch == '"' && !tt::checked_add(need, (size_t)1u, &need)) return false;
        }
    }
    std::string line;
    if (!tt::try_str_reserve(line, need)) return false;
    for (size_t i = 0; i < fields.size(); i++) {
        if (i) line.push_back(delim);
        line.push_back('"');
        for (char ch : fields[i]) {
            if (ch == '"') line.push_back('"');
            line.push_back(ch);
        }
        line.push_back('"');
    }
    line.append("\r\n", 2u);
    if (!tt_write_all_fd(fd, line.data(), line.size())) return false;
    file_size += (LONGLONG)line.size();
    return true;
}

static bool pdh_write_blg_row(int fd, bool is_hdr, const std::vector<std::string> &fields, LONGLONG &file_size)
{
    std::vector<uint8_t> rec;
    uint32_t magic = is_hdr ? 0x31474C42u : 0x32474C42u; /* "BLG1" hdr / "BLG2" row */
    uint32_t n = (uint32_t)fields.size();
    if (!tt::try_vec_grow(rec, 8u)) return false;
    rec.resize(8u);
    memcpy(rec.data(), &magic, 4);
    memcpy(rec.data() + 4, &n, 4);
    for (const auto &f : fields) {
        uint32_t flen = (uint32_t)f.size();
        size_t pos = rec.size(), need = 0;
        if (!tt::checked_add(pos, (size_t)4, &need) || !tt::checked_add(need, f.size(), &need) ||
            !tt::try_vec_grow(rec, need)) return false;
        rec.resize(need);
        memcpy(rec.data() + pos, &flen, 4);
        if (flen) memcpy(rec.data() + pos + 4, f.data(), flen);
    }
    if (!tt_write_all_fd(fd, rec.data(), rec.size())) return false;
    file_size += (LONGLONG)rec.size();
    return true;
}

static void pdh_parse_delim_line(const std::string &line, char delim, std::vector<std::string> &out)
{
    out.clear();
    size_t i = 0, n = line.size();
    while (n > 0 && (line[n - 1] == '\r' || line[n - 1] == '\n')) n--;
    if (n == 0) return;
    while (i <= n) {
        std::string f;
        if (i < n && line[i] == '"') {
            i++;
            while (i < n) {
                if (line[i] == '"') {
                    if (i + 1 < n && line[i + 1] == '"') { f.push_back('"'); i += 2; }
                    else { i++; break; }
                } else {
                    f.push_back(line[i++]);
                }
            }
            while (i < n && line[i] != delim) i++;
        } else {
            size_t start = i;
            while (i < n && line[i] != delim) i++;
            f.assign(line.data() + start, i - start);
        }
        out.push_back(std::move(f));
        if (i >= n) break;
        i++; /* skip delim */
    }
}

std::unordered_map<void *, std::shared_ptr<PdhLogObj>> pdh_logs;

static PDH_STATUS pdh_open_log_common(std::string fn, DWORD access_flags, DWORD *log_type,
                                      void *hq, void **ph_log)
{
    DWORD req_type = 0;
    if (!tt_peek_copy(&req_type, log_type, sizeof(req_type))) return PDH_INVALID_ARGUMENT_;
    if (hq) {
        tt::SysvScopedLock l(pdh_lock);
        if (!as_query_locked(hq)) return PDH_INVALID_HANDLE_;
    }
    auto *lo = new (std::nothrow) PdhLogObj();
    if (!lo) return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
    lo->filename = std::move(fn);
    lo->access_flags = access_flags;
    lo->log_type = (req_type == PDH_LOG_TYPE_UNDEFINED_) ? PDH_LOG_TYPE_CSV_ : req_type;
    lo->h_query = hq;

    char *upath = tt_win_to_unix(lo->filename.c_str());
    if (upath) {
        lo->unix_path = upath;
        free(upath);
        bool want_write = (access_flags & (PDH_LOG_WRITE_ACCESS_ | PDH_LOG_UPDATE_ACCESS_)) != 0;
        bool want_read  = (access_flags & PDH_LOG_READ_ACCESS_) != 0;
        DWORD disp = access_flags & 0x0000000Fu;
        if (want_write) {
            int ofl = O_RDWR | O_CLOEXEC;
            if (disp == PDH_LOG_CREATE_NEW_) ofl |= O_CREAT | O_EXCL;
            else if (disp == PDH_LOG_CREATE_ALWAYS_) ofl |= O_CREAT | O_TRUNC;
            else if (disp == PDH_LOG_OPEN_ALWAYS_ || disp == 0) ofl |= O_CREAT;
            int fd;
            do { fd = open(lo->unix_path.c_str(), ofl, 0666); } while (fd < 0 && errno == EINTR);
            if (fd >= 0) {
                struct stat st{};
                if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
                    lo->file_size = (LONGLONG)st.st_size;
                    if (st.st_size > 0) {
                        lo->header_written = true;
                        lseek(fd, 0, SEEK_END);
                    }
                }
                lo->fd = fd;
            }
        } else if (want_read) {
            struct stat st{};
            int fd = tt_open_regular_ro(lo->unix_path.c_str(), &st);
            if (fd < 0) {
                delete lo;
                return PDH_FILE_NOT_FOUND_;
            }
            if (st.st_size <= 0) {
                close(fd);
                delete lo;
                return (PDH_STATUS)0xC0000BCBu /* PDH_LOG_FILE_OPEN_ERROR */;
            }
            lo->fd = fd;
            lo->file_size = (LONGLONG)st.st_size;
            if (req_type == PDH_LOG_TYPE_UNDEFINED_ && st.st_size >= 4) {
                uint8_t hdr4[4] = {};
                if (tt_pread_all(fd, hdr4, 4, 0) && memcmp(hdr4, "BLG1", 4) == 0)
                    lo->log_type = PDH_LOG_TYPE_BINARY_;
                else {
                    char head[512] = {};
                    size_t hn = (size_t)std::min<int64_t>(st.st_size, sizeof(head) - 1);
                    if (hn && tt_pread_all(fd, head, hn, 0) && memchr(head, '\t', hn))
                        lo->log_type = PDH_LOG_TYPE_TSV_;
                }
            }
            if (lo->log_type == PDH_LOG_TYPE_CSV_ || lo->log_type == PDH_LOG_TYPE_TSV_) {
                char head[512] = {};
                size_t hn = (size_t)std::min<int64_t>(st.st_size, sizeof(head));
                if (hn < 9 || !tt_pread_all(fd, head, hn, 0) ||
                    (memcmp(head, "\"(PDH-CSV", 9) != 0 && memcmp(head, "\"(PDH-TSV", 9) != 0)) {
                    delete lo;
                    return (PDH_STATUS)0xC0000BCBu /* PDH_LOG_FILE_OPEN_ERROR */;
                }
                bool has_nl = memchr(head, '\n', hn) != nullptr;
                uint64_t scan_off = hn;
                char chunk[4096];
                while (!has_nl && scan_off < (uint64_t)st.st_size) {
                    ssize_t r = tt_pread_some(fd, chunk, sizeof(chunk), scan_off);
                    if (r <= 0) break;
                    if (memchr(chunk, '\n', (size_t)r)) { has_nl = true; break; }
                    scan_off += (uint64_t)r;
                }
                if (!has_nl) {
                    delete lo;
                    return PDH_NO_DATA_;
                }
            }
        }
    }
    if (!tt::try_alloc_probe(64u)) {
        delete lo;
        return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
    }
    std::shared_ptr<PdhLogObj> sp(lo);
    DWORD out_type = lo->log_type;
    void *out_h = lo;
    bool inserted = false;
    {
        tt::SysvScopedLock l(pdh_lock);
        if (tt::try_hash_insert_probe(pdh_logs)) {
            pdh_logs[lo] = sp;
            inserted = true;
        }
    }
    if (!inserted) return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
    if (!tt_poke_copy(log_type, &out_type, sizeof(out_type)) ||
        !tt_poke_copy(ph_log, &out_h, sizeof(out_h))) {
        tt_poke_copy(log_type, &req_type, sizeof(req_type));
        std::shared_ptr<PdhLogObj> drop;
        {
            tt::SysvScopedLock l(pdh_lock);
            auto it = pdh_logs.find(out_h);
            if (it != pdh_logs.end() && it->second.get() == sp.get()) {
                drop = std::move(it->second);
                pdh_logs.erase(it);
            }
        }
        return PDH_INVALID_ARGUMENT_;
    }
    return PDH_CSTATUS_VALID_DATA_;
}

static PdhLogObj *as_log_locked(void *h)
{
    auto it = pdh_logs.find(h);
    return (it != pdh_logs.end()) ? it->second.get() : nullptr;
}

static std::shared_ptr<PdhLogObj> as_log_sp_locked(void *h)
{
    auto it = pdh_logs.find(h);
    return (it != pdh_logs.end()) ? it->second : nullptr;
}

static bool valid_realtime_ds(void *hDataSource)
{
    return hDataSource == nullptr || hDataSource == (void *)(intptr_t)-1;
}

static WINAPI PDH_STATUS tt_PdhAdd009CounterA(void *q, const char *path, DWORD_PTR user, void **out)
{
    return tt_PdhAddEnglishCounterA(q, path, user, out);
}

static WINAPI PDH_STATUS tt_PdhAdd009CounterW(void *q, const WCHAR *path, DWORD_PTR user, void **out)
{
    return tt_PdhAddEnglishCounterW(q, path, user, out);
}

static WINAPI PDH_STATUS tt_PdhOpenQueryH(void *hDataSource, DWORD_PTR user, void **out)
{
    if (!valid_realtime_ds(hDataSource)) {
        tt::SysvScopedLock l(pdh_lock);
        if (!as_log_locked(hDataSource)) return PDH_INVALID_HANDLE_;
    }
    return tt_PdhOpenQueryW(nullptr, user, out);
}

static WINAPI BOOL tt_PdhIsRealTimeQuery(void *hq)
{
    tt::SysvScopedLock l(pdh_lock);
    return as_query_locked(hq) != nullptr ? TRUE : FALSE;
}

static WINAPI PDH_STATUS tt_PdhEnumMachinesA(const char *src, char *list, DWORD *pcch)
{
    bool hs = false;
    std::string s;
    if (!read_opt_guest_str_a(src, hs, s)) return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) return PDH_INVALID_DATASOURCE_;
    std::string host = tt_fp::computer_name();
    if (host.empty()) host = "DESKTOP-PC";
    std::vector<std::string> machines;
    machines.push_back(std::string("\\\\") + host);
    return copy_multistr_out_a(machines, list, pcch);
}

static WINAPI PDH_STATUS tt_PdhEnumMachinesW(const WCHAR *src, WCHAR *list, DWORD *pcch)
{
    bool hs = false;
    std::string s;
    if (!read_opt_guest_str_w(src, hs, s)) return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) return PDH_INVALID_DATASOURCE_;
    std::string host = tt_fp::computer_name();
    if (host.empty()) host = "DESKTOP-PC";
    std::vector<std::string> machines;
    machines.push_back(std::string("\\\\") + host);
    return copy_multistr_out_w(machines, list, pcch);
}

static WINAPI PDH_STATUS tt_PdhEnumMachinesHA(void *hDataSource, char *list, DWORD *pcch)
{
    if (!valid_realtime_ds(hDataSource)) return PDH_INVALID_HANDLE_;
    return tt_PdhEnumMachinesA(nullptr, list, pcch);
}

static WINAPI PDH_STATUS tt_PdhEnumMachinesHW(void *hDataSource, WCHAR *list, DWORD *pcch)
{
    if (!valid_realtime_ds(hDataSource)) return PDH_INVALID_HANDLE_;
    return tt_PdhEnumMachinesW(nullptr, list, pcch);
}

static WINAPI PDH_STATUS tt_PdhEnumObjectsHA(void *hDataSource, const char *machine, char *list, DWORD *pcch, DWORD detail, BOOL refresh)
{
    if (!valid_realtime_ds(hDataSource)) return PDH_INVALID_HANDLE_;
    return tt_PdhEnumObjectsA(nullptr, machine, list, pcch, detail, refresh);
}

static WINAPI PDH_STATUS tt_PdhEnumObjectsHW(void *hDataSource, const WCHAR *machine, WCHAR *list, DWORD *pcch, DWORD detail, BOOL refresh)
{
    if (!valid_realtime_ds(hDataSource)) return PDH_INVALID_HANDLE_;
    return tt_PdhEnumObjectsW(nullptr, machine, list, pcch, detail, refresh);
}

static WINAPI PDH_STATUS tt_PdhEnumObjectItemsHA(void *hDataSource, const char *machine, const char *obj_name,
                                                 char *clist, DWORD *cch_c, char *ilist, DWORD *cch_i,
                                                 DWORD detail, DWORD flags)
{
    if (!valid_realtime_ds(hDataSource)) return PDH_INVALID_HANDLE_;
    return tt_PdhEnumObjectItemsA(nullptr, machine, obj_name, clist, cch_c, ilist, cch_i, detail, flags);
}

static WINAPI PDH_STATUS tt_PdhEnumObjectItemsHW(void *hDataSource, const WCHAR *machine, const WCHAR *obj_name,
                                                 WCHAR *clist, DWORD *cch_c, WCHAR *ilist, DWORD *cch_i,
                                                 DWORD detail, DWORD flags)
{
    if (!valid_realtime_ds(hDataSource)) return PDH_INVALID_HANDLE_;
    return tt_PdhEnumObjectItemsW(nullptr, machine, obj_name, clist, cch_c, ilist, cch_i, detail, flags);
}

static WINAPI PDH_STATUS tt_PdhExpandWildCardPathHA(void *hDataSource, const char *wild, char *out_list, DWORD *pcch, DWORD flags)
{
    if (!valid_realtime_ds(hDataSource)) return PDH_INVALID_HANDLE_;
    return tt_PdhExpandWildCardPathA(nullptr, wild, out_list, pcch, flags);
}

static WINAPI PDH_STATUS tt_PdhExpandWildCardPathHW(void *hDataSource, const WCHAR *wild, WCHAR *out_list, DWORD *pcch, DWORD flags)
{
    if (!valid_realtime_ds(hDataSource)) return PDH_INVALID_HANDLE_;
    return tt_PdhExpandWildCardPathW(nullptr, wild, out_list, pcch, flags);
}

static WINAPI PDH_STATUS tt_PdhGetDefaultPerfObjectHA(void *hDataSource, const char *machine, char *buf, DWORD *pcch)
{
    if (!valid_realtime_ds(hDataSource)) return PDH_INVALID_HANDLE_;
    return tt_PdhGetDefaultPerfObjectA(nullptr, machine, buf, pcch);
}

static WINAPI PDH_STATUS tt_PdhGetDefaultPerfObjectHW(void *hDataSource, const WCHAR *machine, WCHAR *buf, DWORD *pcch)
{
    if (!valid_realtime_ds(hDataSource)) return PDH_INVALID_HANDLE_;
    return tt_PdhGetDefaultPerfObjectW(nullptr, machine, buf, pcch);
}

static WINAPI PDH_STATUS tt_PdhGetDefaultPerfCounterHA(void *hDataSource, const char *machine, const char *obj_name, char *buf, DWORD *pcch)
{
    if (!valid_realtime_ds(hDataSource)) return PDH_INVALID_HANDLE_;
    return tt_PdhGetDefaultPerfCounterA(nullptr, machine, obj_name, buf, pcch);
}

static WINAPI PDH_STATUS tt_PdhGetDefaultPerfCounterHW(void *hDataSource, const WCHAR *machine, const WCHAR *obj_name, WCHAR *buf, DWORD *pcch)
{
    if (!valid_realtime_ds(hDataSource)) return PDH_INVALID_HANDLE_;
    return tt_PdhGetDefaultPerfCounterW(nullptr, machine, obj_name, buf, pcch);
}

static WINAPI PDH_STATUS tt_PdhFormatFromRawValue(DWORD counter_type, DWORD fmt, LONGLONG *time_base,
                                                  PDH_RAW_COUNTER_ *raw1, PDH_RAW_COUNTER_ *raw2,
                                                  PDH_FMT_COUNTERVALUE_ *out)
{
    if (!raw1 || !out || !tt_mem_readable(raw1, sizeof(*raw1)) || !tt_mem_writable(out, sizeof(*out)))
        return PDH_INVALID_ARGUMENT_;
    if (raw2 && !tt_mem_readable(raw2, sizeof(*raw2))) return PDH_INVALID_ARGUMENT_;
    if (time_base && !tt_mem_readable(time_base, sizeof(*time_base))) return PDH_INVALID_ARGUMENT_;

    double v = 0.0;
    if (counter_type == PERF_COUNTER_RAWCOUNT_ || counter_type == PERF_COUNTER_LARGE_RAWCOUNT_) {
        v = (double)raw1->FirstValue;
    } else if (raw2) {
        /* Cast to double BEFORE subtracting to avoid signed LONGLONG overflow UB (M6) */
        double dn = (double)raw1->FirstValue - (double)raw2->FirstValue;
        double dd = (double)raw1->SecondValue - (double)raw2->SecondValue;
        if (counter_type == PERF_100NSEC_TIMER_INV_) {
            v = (dd > 0.0) ? (1.0 - dn / dd) * 100.0 : 0.0;
            if (v < 0.0) v = 0.0;
            if (!(fmt & PDH_FMT_NOCAP100_) && v > 100.0) v = 100.0;
        } else if (counter_type == PERF_100NSEC_TIMER_) {
            v = (dd > 0.0) ? (dn / dd) * 100.0 : 0.0;
            if (v < 0.0) v = 0.0;
            if (!(fmt & PDH_FMT_NOCAP100_) && v > 100.0) v = 100.0;
        } else {
            double tb = (time_base && *time_base > 0) ? (double)*time_base : 10000000.0;
            v = (dd > 0.0) ? (dn * tb / dd) : dn;
        }
    } else {
        v = (double)raw1->FirstValue;
    }
    if (fmt & PDH_FMT_1000_) v *= 1000.0;
    if (!isfinite(v)) v = 0.0;

    PDH_FMT_COUNTERVALUE_ res = {};
    res.CStatus = PDH_CSTATUS_VALID_DATA_;
    if (fmt & PDH_FMT_DOUBLE_) {
        res.doubleValue = v;
    } else if (fmt & PDH_FMT_LARGE_) {
        constexpr double kMaxI64 = 9223372036854774784.0; /* largest double <= INT64_MAX */
        constexpr double kMinI64 = -9223372036854775808.0;
        if (v >= kMaxI64) res.largeValue = INT64_MAX;
        else if (v <= kMinI64) res.largeValue = INT64_MIN;
        else res.largeValue = (LONGLONG)llround(v);
    } else {
        if (v >= (double)INT32_MAX) res.longValue = INT32_MAX;
        else if (v <= (double)INT32_MIN) res.longValue = INT32_MIN;
        else res.longValue = (LONG)llround(v);
    }
    *out = res;
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS parse_instance_core(const std::string &src, std::string &inst, std::string &parent, DWORD &idx)
{
    inst.clear();
    parent.clear();
    idx = 0;
    size_t slash = src.find('/');
    std::string tail = src;
    if (slash != std::string::npos) {
        parent = src.substr(0, slash);
        tail = src.substr(slash + 1);
    }
    size_t hash = tail.rfind('#');
    if (hash != std::string::npos) {
        inst = tail.substr(0, hash);
        std::string idx_s = tail.substr(hash + 1);
        if (!idx_s.empty()) idx = (DWORD)strtoul(idx_s.c_str(), nullptr, 10);
    } else {
        inst = tail;
    }
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhParseInstanceNameA(const char *src, char *inst, DWORD *cch_inst,
                                                  char *parent, DWORD *cch_parent, DWORD *lp_idx)
{
    bool hs = false;
    std::string s;
    if (!src || !read_opt_guest_str_a(src, hs, s) || !cch_inst || !tt_mem_writable(cch_inst, sizeof(DWORD)))
        return PDH_INVALID_ARGUMENT_;
    if (cch_parent && !tt_mem_writable(cch_parent, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    if (lp_idx && !tt_mem_writable(lp_idx, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;

    std::string is, ps;
    DWORD idx = 0;
    parse_instance_core(s, is, ps, idx);
    if (lp_idx) *lp_idx = idx;

    PDH_STATUS st1 = copy_string_out_a(is, inst, cch_inst);
    PDH_STATUS st2 = PDH_CSTATUS_VALID_DATA_;
    if (cch_parent) st2 = copy_string_out_a(ps, parent, cch_parent);
    if (st1 != PDH_CSTATUS_VALID_DATA_) return st1;
    return st2;
}

static WINAPI PDH_STATUS tt_PdhParseInstanceNameW(const WCHAR *src, WCHAR *inst, DWORD *cch_inst,
                                                  WCHAR *parent, DWORD *cch_parent, DWORD *lp_idx)
{
    bool hs = false;
    std::string s;
    if (!src || !read_opt_guest_str_w(src, hs, s) || !cch_inst || !tt_mem_writable(cch_inst, sizeof(DWORD)))
        return PDH_INVALID_ARGUMENT_;
    if (cch_parent && !tt_mem_writable(cch_parent, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    if (lp_idx && !tt_mem_writable(lp_idx, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;

    std::string is, ps;
    DWORD idx = 0;
    parse_instance_core(s, is, ps, idx);
    if (lp_idx) *lp_idx = idx;

    PDH_STATUS st1 = copy_string_out_w(is, inst, cch_inst);
    PDH_STATUS st2 = PDH_CSTATUS_VALID_DATA_;
    if (cch_parent) st2 = copy_string_out_w(ps, parent, cch_parent);
    if (st1 != PDH_CSTATUS_VALID_DATA_) return st1;
    return st2;
}

static WINAPI PDH_STATUS tt_PdhTranslate009CounterA(const char *src, char *dst, DWORD *pcch)
{
    bool hs = false;
    std::string s;
    if (!src || !read_opt_guest_str_a(src, hs, s) || !pcch || !tt_mem_writable(pcch, sizeof(DWORD)))
        return PDH_INVALID_ARGUMENT_;
    return copy_string_out_a(s, dst, pcch);
}

static WINAPI PDH_STATUS tt_PdhTranslate009CounterW(const WCHAR *src, WCHAR *dst, DWORD *pcch)
{
    bool hs = false;
    std::string s;
    if (!src || !read_opt_guest_str_w(src, hs, s) || !pcch || !tt_mem_writable(pcch, sizeof(DWORD)))
        return PDH_INVALID_ARGUMENT_;
    return copy_string_out_w(s, dst, pcch);
}

static WINAPI PDH_STATUS tt_PdhTranslateLocaleCounterA(const char *src, char *dst, DWORD *pcch)
{
    return tt_PdhTranslate009CounterA(src, dst, pcch);
}

static WINAPI PDH_STATUS tt_PdhTranslateLocaleCounterW(const WCHAR *src, WCHAR *dst, DWORD *pcch)
{
    return tt_PdhTranslate009CounterW(src, dst, pcch);
}

/* ---- Log APIs ---- */

static WINAPI PDH_STATUS tt_PdhOpenLogA(const char *filename, DWORD access_flags, DWORD *log_type,
                                        void *hq, DWORD max_size, const char *caption, void **ph_log)
{
    (void)max_size;
    bool hf = false, hc = false;
    std::string fn, cap;
    if (!filename || !read_opt_guest_str_a(filename, hf, fn) || fn.empty() ||
        !read_opt_guest_str_a(caption, hc, cap) ||
        !log_type || !tt_mem_writable(log_type, sizeof(DWORD)) ||
        !ph_log || !tt_mem_writable(ph_log, sizeof(void *)))
        return PDH_INVALID_ARGUMENT_;
    return pdh_open_log_common(std::move(fn), access_flags, log_type, hq, ph_log);
}

static WINAPI PDH_STATUS tt_PdhOpenLogW(const WCHAR *filename, DWORD access_flags, DWORD *log_type,
                                        void *hq, DWORD max_size, const WCHAR *caption, void **ph_log)
{
    (void)max_size;
    bool hf = false, hc = false;
    std::string fn, cap;
    if (!filename || !read_opt_guest_str_w(filename, hf, fn) || fn.empty() ||
        !read_opt_guest_str_w(caption, hc, cap) ||
        !log_type || !tt_mem_writable(log_type, sizeof(DWORD)) ||
        !ph_log || !tt_mem_writable(ph_log, sizeof(void *)))
        return PDH_INVALID_ARGUMENT_;
    return pdh_open_log_common(std::move(fn), access_flags, log_type, hq, ph_log);
}

static WINAPI PDH_STATUS tt_PdhCloseLog(void *h_log, DWORD flags)
{
    (void)flags;
    std::shared_ptr<PdhLogObj> lo;
    {
        tt::SysvScopedLock l(pdh_lock);
        lo = as_log_sp_locked(h_log);
        if (!lo) return PDH_INVALID_HANDLE_;
        pdh_logs.erase(h_log);
    }
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhUpdateLogA(void *h_log, const char *user_str)
{
    bool hu = false;
    std::string s;
    if (!read_opt_guest_str_a(user_str, hu, s)) return PDH_INVALID_ARGUMENT_;
    tt::SysvScopedLock l(pdh_lock);
    PdhLogObj *lo = as_log_locked(h_log);
    if (!lo) return PDH_INVALID_HANDLE_;
    lo->file_size += 64;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhUpdateLogW(void *h_log, const WCHAR *user_str)
{
    bool hu = false;
    std::string s;
    if (!read_opt_guest_str_w(user_str, hu, s)) return PDH_INVALID_ARGUMENT_;
    tt::SysvScopedLock l(pdh_lock);
    PdhLogObj *lo = as_log_locked(h_log);
    if (!lo) return PDH_INVALID_HANDLE_;
    lo->file_size += 64;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhUpdateLogFileCatalog(void *h_log)
{
    tt::SysvScopedLock l(pdh_lock);
    return as_log_locked(h_log) ? PDH_CSTATUS_VALID_DATA_ : PDH_INVALID_HANDLE_;
}

static WINAPI PDH_STATUS tt_PdhGetLogFileSize(void *h_log, LONGLONG *ll_size)
{
    if (!ll_size || !tt_mem_writable(ll_size, sizeof(LONGLONG))) return PDH_INVALID_ARGUMENT_;
    LONGLONG sz = 0;
    {
        tt::SysvScopedLock l(pdh_lock);
        PdhLogObj *lo = as_log_locked(h_log);
        if (!lo) return PDH_INVALID_HANDLE_;
        sz = lo->file_size;
    }
    *ll_size = sz;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhGetLogSetGUID(void *h_log, void *p_guid, int *p_run_id)
{
    if ((p_guid && !tt_mem_writable(p_guid, 16)) ||
        (p_run_id && !tt_mem_writable(p_run_id, sizeof(int)))) return PDH_INVALID_ARGUMENT_;
    BYTE guid[16];
    int run_id = 0;
    {
        tt::SysvScopedLock l(pdh_lock);
        PdhLogObj *lo = as_log_locked(h_log);
        if (!lo) return PDH_INVALID_HANDLE_;
        memcpy(guid, lo->guid, 16);
        run_id = lo->run_id;
    }
    if (p_guid) memcpy(p_guid, guid, 16);
    if (p_run_id) *p_run_id = run_id;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhSetLogSetRunID(void *h_log, int run_id)
{
    tt::SysvScopedLock l(pdh_lock);
    PdhLogObj *lo = as_log_locked(h_log);
    if (!lo) return PDH_INVALID_HANDLE_;
    lo->run_id = run_id;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhReadRawLogRecord(void *h_log, PDH_FILETIME_ ft_record, void *buf, DWORD *p_len)
{
    (void)ft_record;
    if (!p_len || !tt_mem_writable(p_len, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    if (buf && *p_len && !tt_mem_writable(buf, *p_len)) return PDH_INVALID_ARGUMENT_;
    {
        tt::SysvScopedLock l(pdh_lock);
        if (!as_log_locked(h_log)) return PDH_INVALID_HANDLE_;
    }
    *p_len = 0;
    return PDH_NO_DATA_;
}

static WINAPI PDH_STATUS tt_PdhListLogFileHeaderA(const char *filename, char *buf, DWORD *pcch)
{
    bool hf = false;
    std::string fn;
    if (!filename || !read_opt_guest_str_a(filename, hf, fn) || fn.empty() ||
        !pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    if (buf && *pcch && !tt_mem_writable(buf, *pcch)) return PDH_INVALID_ARGUMENT_;
    return PDH_FILE_NOT_FOUND_;
}

static WINAPI PDH_STATUS tt_PdhListLogFileHeaderW(const WCHAR *filename, WCHAR *buf, DWORD *pcch)
{
    bool hf = false;
    std::string fn;
    if (!filename || !read_opt_guest_str_w(filename, hf, fn) || fn.empty() ||
        !pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    if (buf && *pcch) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)*pcch, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
            return PDH_INVALID_ARGUMENT_;
    }
    return PDH_FILE_NOT_FOUND_;
}

static WINAPI PDH_STATUS tt_PdhGetDataSourceTimeRangeH(void *h_ds, DWORD *num_entries, void *info, DWORD *buf_size)
{
    if (!num_entries || !tt_mem_writable(num_entries, sizeof(DWORD)) ||
        !buf_size || !tt_mem_writable(buf_size, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    if (!valid_realtime_ds(h_ds)) {
        tt::SysvScopedLock l(pdh_lock);
        if (!as_log_locked(h_ds)) return PDH_INVALID_HANDLE_;
    }
    constexpr DWORD TIME_INFO_SZ = 24; /* PDH_TIME_INFO: 3 * LONGLONG */
    if (!info || *buf_size < TIME_INFO_SZ) {
        *num_entries = 1;
        *buf_size = TIME_INFO_SZ;
        return PDH_MORE_DATA_;
    }
    if (!tt_mem_writable(info, TIME_INFO_SZ)) return PDH_INVALID_ARGUMENT_;
    memset(info, 0, TIME_INFO_SZ);
    *num_entries = 1;
    *buf_size = TIME_INFO_SZ;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhGetDataSourceTimeRangeA(const char *src, DWORD *num_entries, void *info, DWORD *buf_size)
{
    bool hs = false;
    std::string s;
    if (!read_opt_guest_str_a(src, hs, s)) return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) return PDH_FILE_NOT_FOUND_;
    return tt_PdhGetDataSourceTimeRangeH(nullptr, num_entries, info, buf_size);
}

static WINAPI PDH_STATUS tt_PdhGetDataSourceTimeRangeW(const WCHAR *src, DWORD *num_entries, void *info, DWORD *buf_size)
{
    bool hs = false;
    std::string s;
    if (!read_opt_guest_str_w(src, hs, s)) return PDH_INVALID_ARGUMENT_;
    if (hs && !s.empty()) return PDH_FILE_NOT_FOUND_;
    return tt_PdhGetDataSourceTimeRangeH(nullptr, num_entries, info, buf_size);
}

static WINAPI PDH_STATUS tt_PdhSetQueryTimeRange(void *hq, void *info)
{
    if (!info || !tt_mem_readable(info, 24)) return PDH_INVALID_ARGUMENT_;
    tt::SysvScopedLock l(pdh_lock);
    return as_query_locked(hq) ? PDH_CSTATUS_VALID_DATA_ : PDH_INVALID_HANDLE_;
}

static WINAPI PDH_STATUS tt_PdhEnumLogSetNamesA(const char *src, char *list, DWORD *pcch)
{
    bool hs = false;
    std::string s;
    if (!src || !read_opt_guest_str_a(src, hs, s) || !pcch || !tt_mem_writable(pcch, sizeof(DWORD)))
        return PDH_INVALID_ARGUMENT_;
    std::vector<std::string> empty;
    return copy_multistr_out_a(empty, list, pcch);
}

static WINAPI PDH_STATUS tt_PdhEnumLogSetNamesW(const WCHAR *src, WCHAR *list, DWORD *pcch)
{
    bool hs = false;
    std::string s;
    if (!src || !read_opt_guest_str_w(src, hs, s) || !pcch || !tt_mem_writable(pcch, sizeof(DWORD)))
        return PDH_INVALID_ARGUMENT_;
    std::vector<std::string> empty;
    return copy_multistr_out_w(empty, list, pcch);
}

static WINAPI PDH_STATUS tt_PdhCreateSQLTablesA(const char *src)
{
    bool hs = false; std::string s;
    if (!src || !read_opt_guest_str_a(src, hs, s) || s.empty()) return PDH_INVALID_ARGUMENT_;
    return PDH_NOT_IMPLEMENTED_;
}

static WINAPI PDH_STATUS tt_PdhCreateSQLTablesW(const WCHAR *src)
{
    bool hs = false; std::string s;
    if (!src || !read_opt_guest_str_w(src, hs, s) || s.empty()) return PDH_INVALID_ARGUMENT_;
    return PDH_NOT_IMPLEMENTED_;
}

static WINAPI PDH_STATUS tt_PdhVerifySQLDBA(const char *src)
{
    bool hs = false; std::string s;
    if (!src || !read_opt_guest_str_a(src, hs, s) || s.empty()) return PDH_INVALID_ARGUMENT_;
    return PDH_INVALID_DATASOURCE_;
}

static WINAPI PDH_STATUS tt_PdhVerifySQLDBW(const WCHAR *src)
{
    bool hs = false; std::string s;
    if (!src || !read_opt_guest_str_w(src, hs, s) || s.empty()) return PDH_INVALID_ARGUMENT_;
    return PDH_INVALID_DATASOURCE_;
}

template <class C>
static PDH_STATUS pdh_relog_impl(void *h_log, PDH_RELOG_INFO_T<C> *param)
{
    if (!param || !tt_mem_readable(param, sizeof(*param)) || !tt_mem_writable(param, sizeof(*param)))
        return PDH_INVALID_ARGUMENT_;
    if (!h_log) return PDH_INVALID_HANDLE_;
    PDH_RELOG_INFO_T<C> ri{};
    memcpy(&ri, param, sizeof(ri));
    if (!ri.hQuery) return PDH_INVALID_HANDLE_;
    std::string out_name;
    bool has_out = false;
    if constexpr (std::is_same_v<C, char>) {
        if (!ri.strLog || !read_opt_guest_str_a(ri.strLog, has_out, out_name) || out_name.empty())
            return PDH_INVALID_ARGUMENT_;
    } else {
        if (!ri.strLog || !read_opt_guest_str_w(ri.strLog, has_out, out_name) || out_name.empty())
            return PDH_INVALID_ARGUMENT_;
    }

    int in_fd = -1;
    DWORD in_type = PDH_LOG_TYPE_CSV_;
    std::string in_upath;
    {
        tt::SysvScopedLock l(pdh_lock);
        PdhLogObj *src = as_log_locked(h_log);
        if (!src || !as_query_locked(ri.hQuery)) return PDH_INVALID_HANDLE_;
        in_type = src->log_type;
        in_upath = src->unix_path;
        if (src->fd >= 0) in_fd = fcntl(src->fd, F_DUPFD_CLOEXEC, 0);
    }
    if (in_fd < 0 && !in_upath.empty())
        in_fd = tt_open_regular_ro(in_upath.c_str(), nullptr);
    if (in_fd < 0) return PDH_FILE_NOT_FOUND_;
    struct FdClose { int fd; ~FdClose() { if (fd >= 0) close(fd); } } in_guard{ in_fd };

    DWORD out_type = ri.dwFileFormat ? ri.dwFileFormat : (ri.dwDefaultLogType ? ri.dwDefaultLogType : PDH_LOG_TYPE_CSV_);
    DWORD out_flags = ri.dwFlags ? ri.dwFlags : (PDH_LOG_WRITE_ACCESS_ | PDH_LOG_CREATE_ALWAYS_);
    out_flags |= PDH_LOG_WRITE_ACCESS_;
    void *out_h = nullptr;
    PDH_STATUS st = pdh_open_log_common(out_name, out_flags, &out_type, ri.hQuery, &out_h);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;

    int out_fd = -1;
    {
        tt::SysvScopedLock l(pdh_lock);
        PdhLogObj *dst = as_log_locked(out_h);
        if (dst && dst->fd >= 0) out_fd = fcntl(dst->fd, F_DUPFD_CLOEXEC, 0);
    }
    if (out_fd < 0) {
        tt_PdhCloseLog(out_h, 0);
        return PDH_ACCESS_DENIED_;
    }
    FdClose out_guard{ out_fd };

    LONGLONG written = 0;
    DWORD samples = 0;
    auto emit_row = [&](bool is_hdr, const std::vector<std::string> &fields) -> bool {
        if (out_type == PDH_LOG_TYPE_BINARY_)
            return pdh_write_blg_row(out_fd, is_hdr, fields, written);
        char delim = (out_type == PDH_LOG_TYPE_TSV_) ? '\t' : ',';
        return pdh_write_text_row(out_fd, delim, fields, written);
    };

    uint64_t off = 0;
    uint8_t magic[4] = {};
    bool is_blg = (in_type == PDH_LOG_TYPE_BINARY_) && tt_pread_all(in_fd, magic, 4, 0) && memcmp(magic, "BLG1", 4) == 0;
    if (is_blg) {
        for (;;) {
            uint8_t rh[8] = {};
            ssize_t r = tt_pread_some(in_fd, rh, 8, off);
            if (r == 0) break;
            if (r < 8) { st = PDH_INVALID_DATA_; break; }
            off += 8;
            uint32_t tag = 0, nf = 0;
            memcpy(&tag, rh, 4);
            memcpy(&nf, rh + 4, 4);
            if (tag != 0x31474C42u && tag != 0x32474C42u) { st = PDH_INVALID_DATA_; break; }
            std::vector<std::string> fields;
            if (!tt::try_vec_grow(fields, nf)) { st = (PDH_STATUS)0xC0000BBB; break; }
            bool ok = true;
            for (uint32_t i = 0; i < nf; i++) {
                uint32_t flen = 0;
                if (!tt_pread_all(in_fd, &flen, 4, off)) { ok = false; break; }
                off += 4;
                std::string f;
                if (!tt::try_str_reset_resize(f, flen)) { ok = false; break; }
                if (flen && !tt_pread_all(in_fd, f.data(), flen, off)) { ok = false; break; }
                off += flen;
                fields.push_back(std::move(f));
            }
            if (!ok) { st = PDH_INVALID_DATA_; break; }
            bool is_hdr = (tag == 0x31474C42u);
            if (!emit_row(is_hdr, fields)) { st = PDH_INVALID_DATA_; break; }
            if (!is_hdr) samples++;
        }
    } else {
        char in_delim = (in_type == PDH_LOG_TYPE_TSV_) ? '\t' : ',';
        char buf[1024];
        std::string cur;
        bool first_line = true;
        auto flush_line = [&]() -> bool {
            if (cur.empty()) return true;
            std::vector<std::string> fields;
            pdh_parse_delim_line(cur, in_delim, fields);
            cur.clear();
            if (fields.empty()) return true;
            if (first_line) {
                first_line = false;
                return emit_row(true, fields);
            }
            if (!emit_row(false, fields)) return false;
            samples++;
            return true;
        };
        for (;;) {
            ssize_t r = tt_pread_some(in_fd, buf, sizeof(buf), off);
            if (r < 0) { st = PDH_INVALID_DATA_; break; }
            if (r == 0) {
                if (!flush_line()) st = PDH_INVALID_DATA_;
                break;
            }
            off += (uint64_t)r;
            size_t seg = 0;
            for (size_t i = 0; i < (size_t)r; i++) {
                if (buf[i] == '\n') {
                    size_t add = i - seg;
                    if (add) {
                        if (!tt::try_str_reserve(cur, cur.size() + add)) { st = (PDH_STATUS)0xC0000BBB; break; }
                        cur.append(buf + seg, add);
                    }
                    if (!flush_line()) { st = PDH_INVALID_DATA_; break; }
                    seg = i + 1;
                }
            }
            if (st != PDH_CSTATUS_VALID_DATA_) break;
            if (seg < (size_t)r) {
                size_t add = (size_t)r - seg;
                if (!tt::try_str_reserve(cur, cur.size() + add)) { st = (PDH_STATUS)0xC0000BBB; break; }
                cur.append(buf + seg, add);
            }
        }
    }

    if (st != PDH_CSTATUS_VALID_DATA_) {
        tt_PdhCloseLog(out_h, 0);
        return st;
    }
    {
        tt::SysvScopedLock l(pdh_lock);
        PdhLogObj *dst = as_log_locked(out_h);
        if (dst) {
            dst->file_size = written;
            dst->header_written = true;
        }
    }
    ri.hLog = out_h;
    ri.TimeInfo.SampleCount = samples;
    ri.dwStatus = 0;
    memcpy(param, &ri, sizeof(ri));
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhRelogA(void *h_log, void *param)
{
    return pdh_relog_impl<char>(h_log, static_cast<PDH_RELOG_INFO_T<char> *>(param));
}

static WINAPI PDH_STATUS tt_PdhRelogW(void *h_log, void *param)
{
    return pdh_relog_impl<WCHAR>(h_log, static_cast<PDH_RELOG_INFO_T<WCHAR> *>(param));
}

static WINAPI PDH_STATUS tt_PdhAddRelogCounter(void *h_query, const WCHAR *path, DWORD_PTR user,
                                               void *counter_info, DWORD flags, void *reserved, void **out)
{
    (void)counter_info; (void)flags; (void)reserved;
    return tt_PdhAddCounterW(h_query, path, user, out);
}

static WINAPI PDH_STATUS tt_PdhGetExplainText(void *hc, WCHAR *buf, DWORD *pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    std::string explain;
    {
        tt::SysvScopedLock l(pdh_lock);
        counter *c = as_counter_locked(hc);
        if (!c) return PDH_INVALID_HANDLE_;
        explain = (c->desc && c->desc->explain && c->desc->explain[0]) ? c->desc->explain : "Performance counter";
    }
    return copy_string_out_w(explain.c_str(), buf, pcch);
}

static WINAPI void tt_PdhResetRelogCounterValues(void *h_query)
{
    if (!h_query) return;
    tt::SysvScopedLock l(pdh_lock);
    query *q = as_query_locked(h_query);
    if (!q) return;
    for (counter *c : q->counters) {
        if (!c) continue;
        for (auto &inst : c->instances) {
            inst.prev = {};
            inst.cur = {};
            inst.samples = 0;
        }
    }
}

static WINAPI PDH_STATUS tt_PdhSetCounterValue(void *hc, const void *raw_val, DWORD flags)
{
    (void)flags;
    if (!hc) return PDH_INVALID_HANDLE_;
    {
        tt::SysvScopedLock l(pdh_lock);
        if (!as_counter_locked(hc)) return PDH_INVALID_HANDLE_;
    }
    if (!raw_val || !tt_mem_readable(raw_val, sizeof(PDH_RAW_COUNTER_))) return PDH_INVALID_ARGUMENT_;
    PDH_RAW_COUNTER_ rv{};
    memcpy(&rv, raw_val, sizeof(rv));
    tt::SysvScopedLock l(pdh_lock);
    counter *c = as_counter_locked(hc);
    if (!c) return PDH_INVALID_HANDLE_;
    if (c->instances.empty()) {
        inst_sample is{};
        if (!c->path.instance.empty()) {
            if (!tt::try_str_reserve(is.name, c->path.instance.size()))
                return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
            is.name = c->path.instance;
        }
        if (!tt::try_vec_grow(c->instances, c->instances.size() + 1))
            return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
        c->instances.push_back(std::move(is));
    }
    inst_sample &inst = c->instances[0];
    inst.prev = inst.cur;
    inst.cur = rv;
    if (inst.samples < 2) inst.samples++;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhWriteRelogSample(void *h_log, void *h_query, LONGLONG *timestamp)
{
    if (!h_log || !h_query) return PDH_INVALID_HANDLE_;
    LONGLONG ts = 0;
    if (timestamp) {
        if (!tt_peek_copy(&ts, timestamp, sizeof(ts))) return PDH_INVALID_ARGUMENT_;
    } else {
        ts = (LONGLONG)tt_now_ft100();
    }

    std::shared_ptr<PdhLogObj> lo;
    DWORD log_type = PDH_LOG_TYPE_CSV_;
    std::vector<std::string> hdr_fields;
    std::vector<std::string> row_fields;
    if (!tt::try_vec_grow(hdr_fields, 1u) || !tt::try_vec_grow(row_fields, 1u))
        return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
    std::string first_hdr;
    static constexpr const char kHdr0[] = "(PDH-CSV 4.0) (UTC)(0)";
    if (!tt::try_str_reserve(first_hdr, sizeof(kHdr0) - 1u))
        return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
    first_hdr.assign(kHdr0, sizeof(kHdr0) - 1u);
    char ts_buf[48];
    size_t ts_len = pdh_format_ts_buf(ts, ts_buf);
    std::string ts_str;
    if (ts_len) {
        if (!tt::try_str_reserve(ts_str, ts_len))
            return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
        ts_str.assign(ts_buf, ts_len);
    }
    hdr_fields.push_back(std::move(first_hdr));
    row_fields.push_back(std::move(ts_str));
    {
        tt::SysvScopedLock l(pdh_lock);
        lo = as_log_sp_locked(h_log);
        query *q = as_query_locked(h_query);
        if (!lo || !q) return PDH_INVALID_HANDLE_;
        log_type = lo->log_type;
        size_t need = 0;
        if (!tt::checked_add(hdr_fields.size(), q->counters.size(), &need) ||
            !tt::try_vec_grow(hdr_fields, need) || !tt::try_vec_grow(row_fields, need))
            return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
        for (counter *c : q->counters) {
            if (!c) continue;
            std::string path_s;
            if (!c->full_path.empty()) {
                if (!tt::try_str_reserve(path_s, c->full_path.size()))
                    return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
                path_s.assign(c->full_path);
            }
            char nbuf[64];
            const char *val_p = " ";
            size_t val_n = 1;
            if (!c->instances.empty() && c->instances[0].samples > 0) {
                PDH_FMT_COUNTERVALUE_ fv{};
                const PDH_RAW_COUNTER_ *r2 = c->instances[0].samples >= 2 ? &c->instances[0].prev : nullptr;
                int nw = 0;
                if (compute_formatted_from_raw(c->desc, c->scale_factor, PDH_FMT_DOUBLE_, &c->instances[0].cur, r2, &fv) == PDH_CSTATUS_VALID_DATA_) {
                    nw = snprintf(nbuf, sizeof(nbuf), "%.17g", fv.doubleValue);
                } else {
                    nw = snprintf(nbuf, sizeof(nbuf), "%lld", (long long)c->instances[0].cur.FirstValue);
                }
                if (nw > 0) {
                    val_p = nbuf;
                    val_n = (size_t)nw < sizeof(nbuf) ? (size_t)nw : (sizeof(nbuf) - 1u);
                }
            }
            std::string val_s;
            if (!tt::try_str_reserve(val_s, val_n))
                return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
            val_s.assign(val_p, val_n);
            hdr_fields.push_back(std::move(path_s));
            row_fields.push_back(std::move(val_s));
        }
    }
    tt::SysvScopedLock wl(lo->write_mu);
    if (lo->fd >= 0) {
        bool need_hdr = !lo->header_written;
        LONGLONG added = 0;
        bool ok = true;
        if (log_type == PDH_LOG_TYPE_BINARY_) {
            if (need_hdr) ok = pdh_write_blg_row(lo->fd, true, hdr_fields, added);
            if (ok) ok = pdh_write_blg_row(lo->fd, false, row_fields, added);
        } else {
            char delim = (log_type == PDH_LOG_TYPE_TSV_) ? '\t' : ',';
            if (need_hdr) ok = pdh_write_text_row(lo->fd, delim, hdr_fields, added);
            if (ok) ok = pdh_write_text_row(lo->fd, delim, row_fields, added);
        }
        if (!ok) return PDH_INVALID_DATA_;
        lo->header_written = true;
        tt::SysvScopedLock l(pdh_lock);
        lo->file_size += added;
    } else {
        lo->header_written = true;
        tt::SysvScopedLock l(pdh_lock);
        lo->file_size += 64;
    }
    return PDH_CSTATUS_VALID_DATA_;
}

/* ---- UI / Browse Dialogs ---- */

static WINAPI PDH_STATUS tt_PdhBrowseCountersA(void *cfg)
{
    if (!cfg || !tt_mem_readable(cfg, sizeof(DWORD) * 4)) return PDH_INVALID_ARGUMENT_;
    return PDH_DIALOG_CANCELLED_;
}
static WINAPI PDH_STATUS tt_PdhBrowseCountersW(void *cfg)  { tt_rpc_server_start(); return tt_PdhBrowseCountersA(cfg); }
static WINAPI PDH_STATUS tt_PdhBrowseCountersHA(void *cfg) { return tt_PdhBrowseCountersA(cfg); }
static WINAPI PDH_STATUS tt_PdhBrowseCountersHW(void *cfg) { return tt_PdhBrowseCountersA(cfg); }

static WINAPI PDH_STATUS tt_PdhSelectDataSourceA(HWND hwnd, DWORD flags, char *buf, DWORD *pcch)
{
    (void)hwnd; (void)flags;
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    if (buf && *pcch && !tt_mem_writable(buf, *pcch)) return PDH_INVALID_ARGUMENT_;
    return PDH_DIALOG_CANCELLED_;
}

static WINAPI PDH_STATUS tt_PdhSelectDataSourceW(HWND hwnd, DWORD flags, WCHAR *buf, DWORD *pcch)
{
    (void)hwnd; (void)flags;
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    if (buf && *pcch) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)*pcch, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
            return PDH_INVALID_ARGUMENT_;
    }
    return PDH_DIALOG_CANCELLED_;
}

/* ---- VB helpers ---- */

static WINAPI BOOL tt_PdhVbIsGoodStatus(PDH_STATUS st)
{
    return (st == 0 || ((DWORD)st & 0xC0000000u) == 0) ? TRUE : FALSE;
}

static WINAPI PDH_STATUS tt_PdhVbOpenQuery(void **ph_query)
{
    return tt_PdhOpenQueryW(nullptr, 0, ph_query);
}

static WINAPI PDH_STATUS tt_PdhVbOpenLog(const char *fn, DWORD access, DWORD *log_type, void *hq,
                                         DWORD max_size, const char *cap, void **ph_log)
{
    return tt_PdhOpenLogA(fn, access, log_type, hq, max_size, cap, ph_log);
}

static WINAPI PDH_STATUS tt_PdhVbUpdateLog(void *h_log, const char *user_str)
{
    return tt_PdhUpdateLogA(h_log, user_str);
}

static WINAPI PDH_STATUS tt_PdhVbGetLogFileSize(void *h_log, LONGLONG *ll_size)
{
    return tt_PdhGetLogFileSize(h_log, ll_size);
}

static std::vector<std::string> g_vb_counter_paths;

static WINAPI DWORD tt_PdhVbCreateCounterPathList(DWORD detail, DWORD flags)
{
    (void)flags;
    tt_rpc_server_start();   /* sweep229 rpc2.*: this, PdhBrowseCountersW, PdhEnumObjectsW and collecting a counter; not PdhOpenQueryW */
    static const char *const kDefaultPaths[] = {
        "\\Processor(_Total)\\% Processor Time",
        "\\Processor(_Total)\\% Idle Time",
        "\\Memory\\Available Bytes",
        "\\Memory\\Committed Bytes",
        "\\System\\Processes",
        "\\System\\Threads",
        "\\System\\System Up Time",
        "\\Process(_Total)\\Working Set",
    };
    std::vector<std::string> list;
    size_t limit = (detail > 0 && detail < 200u) ? 4u : (sizeof(kDefaultPaths) / sizeof(kDefaultPaths[0]));
    list.reserve(limit);
    for (size_t i = 0; i < limit; i++) list.emplace_back(kDefaultPaths[i]);
    tt::SysvScopedLock l(pdh_lock);
    g_vb_counter_paths = std::move(list);
    return (DWORD)g_vb_counter_paths.size();
}

static bool vb_elem_buf_valid(char *dst, DWORD buf_len)
{
    /* Win11 PdhVbGetCounterPathElements requires all 5 output buffers pre-filled to buf_len non-NUL chars (VB Space$(n)). */
    if (!dst || !buf_len || !tt_mem_writable(dst, buf_len)) return false;
    return memchr(dst, '\0', buf_len) == nullptr;
}

static PDH_STATUS copy_vb_elem(const std::string &text, char *dst, DWORD buf_len)
{
    const std::string src = to_acp(text);
    if (src.size() >= (size_t)buf_len) return PDH_MORE_DATA_;
    if (!src.empty()) memcpy(dst, src.data(), src.size());
    dst[src.size()] = '\0';
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhVbGetCounterPathElements(const char *path, char *machine, char *obj,
                                                         char *inst, char *parent, char *counter, DWORD buf_len)
{
    if (!vb_elem_buf_valid(machine, buf_len) ||
        !vb_elem_buf_valid(obj, buf_len) ||
        !vb_elem_buf_valid(inst, buf_len) ||
        !vb_elem_buf_valid(parent, buf_len) ||
        !vb_elem_buf_valid(counter, buf_len))
        return PDH_INVALID_ARGUMENT_;
    std::string s;
    if (!path || !read_guest_str_a(path, s) || s.empty()) return PDH_INVALID_ARGUMENT_;
    parsed_path pp;
    if (!parse_counter_path_syntax(s, pp)) return PDH_INVALID_PATH_;
    PDH_STATUS st;
    if ((st = copy_vb_elem(pp.machine, machine, buf_len)) != PDH_CSTATUS_VALID_DATA_ ||
        (st = copy_vb_elem(pp.object, obj, buf_len)) != PDH_CSTATUS_VALID_DATA_ ||
        (st = copy_vb_elem(pp.instance, inst, buf_len)) != PDH_CSTATUS_VALID_DATA_ ||
        (st = copy_vb_elem(pp.parent, parent, buf_len)) != PDH_CSTATUS_VALID_DATA_ ||
        (st = copy_vb_elem(pp.counter, counter, buf_len)) != PDH_CSTATUS_VALID_DATA_)
        return st;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI DWORD tt_PdhVbGetCounterPathFromList(DWORD idx, char *buf, DWORD buf_len)
{
    if (!buf || !buf_len || !tt_mem_writable(buf, buf_len)) return 0;
    buf[0] = '\0';
    std::string path;
    {
        tt::SysvScopedLock l(pdh_lock);
        /* Windows VB counter path list is 1-based (1..count) */
        if (idx == 0 || idx > g_vb_counter_paths.size()) return 0;
        path = g_vb_counter_paths[(size_t)(idx - 1)];
    }
    size_t cp = path.size() < (size_t)(buf_len - 1) ? path.size() : (size_t)(buf_len - 1);
    if (cp) memcpy(buf, path.data(), cp);
    buf[cp] = '\0';
    return (DWORD)cp;
}

static WINAPI PDH_STATUS tt_PdhVbGetOneCounterPath(char *buf, DWORD buf_len, DWORD detail, DWORD flags)
{
    (void)detail; (void)flags;
    if (buf && buf_len && !tt_mem_writable(buf, buf_len)) return PDH_INVALID_ARGUMENT_;
    return PDH_DIALOG_CANCELLED_;
}

/* ---- Log Service & PLA (Performance Logs and Alerts) APIs ---- */

struct PDH_PLA_TIME_INFO_ {
    WORD wType;
    WORD wDataType;
    DWORD dwValue;
    uint64_t llDateTime;
};
static_assert(sizeof(PDH_PLA_TIME_INFO_) == 16, "PDH_PLA_TIME_INFO");

struct PlaCollection {
    std::string name;
    DWORD mask = 0;
    DWORD type = 0;
    DWORD format = 0;
    DWORD mode = 0;
    bool running = false;
    std::string log_filename;
    std::string run_as_user;
    std::vector<std::pair<DWORD, std::string>> items;
    DWORD sched_action = 0;
    PDH_PLA_TIME_INFO_ schedule = {};
    std::vector<uint8_t> info_blob;
};

static std::unordered_map<std::string, PlaCollection> g_pla_collections;

static std::string pla_key(const std::string &s)
{
    std::string k = s;
    for (char &c : k) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    return k;
}

static PDH_STATUS pla_validate_name_and_machine(const std::string &name, const std::string &machine)
{
    if (name.empty()) return PDH_INVALID_ARGUMENT_;
    if (name.size() > 255) return PDH_PLA_ERROR_NAME_TOO_LONG_;
    if (!is_local_machine(machine)) return PDH_CSTATUS_NO_MACHINE_;
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_create_impl(const std::string &name, const std::string &machine, const void *info)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    DWORD hdr[4] = {};
    bool has_info = false;
    if (info) {
        if (!tt_mem_readable(info, sizeof(hdr))) return PDH_INVALID_ARGUMENT_;
        memcpy(hdr, info, sizeof(hdr));
        has_info = true;
    }
    std::string key = pla_key(name);
    PlaCollection col;
    if (!tt::try_str_reserve(col.name, name.size()) ||
        !tt::try_str_reserve(col.log_filename, name.size() + 16) ||
        !tt::try_vec_grow(col.info_blob, sizeof(hdr)))
        return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
    col.name = name;
    col.log_filename = "C:\\PerfLogs\\";
    col.log_filename += name;
    col.log_filename += ".blg";
    if (has_info) {
        col.mask = hdr[0];
        col.type = hdr[1];
        col.format = hdr[2];
        col.mode = hdr[3];
        col.info_blob.assign((const uint8_t *)hdr, (const uint8_t *)hdr + sizeof(hdr));
    } else {
        col.info_blob.resize(sizeof(hdr), 0);
    }
    tt::SysvScopedLock l(pdh_lock);
    if (g_pla_collections.count(key)) return PDH_PLA_ERROR_ALREADY_EXISTS_;
    if (!tt::try_hash_insert_probe(g_pla_collections))
        return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
    g_pla_collections.emplace(std::move(key), std::move(col));
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_delete_impl(const std::string &name, const std::string &machine)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    tt::SysvScopedLock l(pdh_lock);
    auto it = g_pla_collections.find(pla_key(name));
    if (it == g_pla_collections.end()) return PDH_PLA_COLLECTION_NOT_FOUND_;
    if (it->second.running) return PDH_PLA_COLLECTION_ALREADY_RUNNING_;
    g_pla_collections.erase(it);
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_add_item_impl(const std::string &name, const std::string &machine, DWORD type, const std::string &item)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    if (item.empty()) return PDH_INVALID_ARGUMENT_;
    std::string item_copy;
    if (!tt::try_str_reserve(item_copy, item.size()))
        return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
    item_copy = item;
    std::string key = pla_key(name);
    tt::SysvScopedLock l(pdh_lock);
    auto it = g_pla_collections.find(key);
    if (it == g_pla_collections.end()) return PDH_PLA_COLLECTION_NOT_FOUND_;
    if (!tt::try_vec_grow(it->second.items, it->second.items.size() + 1))
        return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
    it->second.items.emplace_back(type, std::move(item_copy));
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_remove_all_impl(const std::string &name, const std::string &machine)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    tt::SysvScopedLock l(pdh_lock);
    auto it = g_pla_collections.find(pla_key(name));
    if (it == g_pla_collections.end()) return PDH_PLA_COLLECTION_NOT_FOUND_;
    it->second.items.clear();
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_get_info_impl(const std::string &name, const std::string &machine, DWORD *sz, void *info)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    if (!sz || !tt_mem_writable(sz, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    std::vector<uint8_t> blob;
    {
        tt::SysvScopedLock l(pdh_lock);
        auto it = g_pla_collections.find(pla_key(name));
        if (it == g_pla_collections.end()) return PDH_PLA_COLLECTION_NOT_FOUND_;
        DWORD hdr[4] = { it->second.mask, it->second.type, it->second.format, it->second.running ? 1u : it->second.mode };
        blob.assign((const uint8_t *)hdr, (const uint8_t *)hdr + sizeof(hdr));
    }
    DWORD need = (DWORD)blob.size();
    if (!info || *sz < need) {
        *sz = need;
        return PDH_MORE_DATA_;
    }
    if (!tt_mem_writable(info, need)) return PDH_INVALID_ARGUMENT_;
    memcpy(info, blob.data(), need);
    *sz = need;
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_set_info_impl(const std::string &name, const std::string &machine, const void *info)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    if (!info || !tt_mem_readable(info, sizeof(DWORD) * 4)) return PDH_INVALID_ARGUMENT_;
    DWORD hdr[4] = {};
    memcpy(hdr, info, sizeof(hdr));
    tt::SysvScopedLock l(pdh_lock);
    auto it = g_pla_collections.find(pla_key(name));
    if (it == g_pla_collections.end()) return PDH_PLA_COLLECTION_NOT_FOUND_;
    it->second.mask = hdr[0];
    it->second.type = hdr[1];
    it->second.format = hdr[2];
    it->second.mode = hdr[3];
    it->second.info_blob.assign((const uint8_t *)hdr, (const uint8_t *)hdr + sizeof(hdr));
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_get_log_filename_impl(const std::string &name, const std::string &machine,
                                            const void *info, DWORD flags, std::string &out)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    if (info && !tt_mem_readable(info, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    {
        tt::SysvScopedLock l(pdh_lock);
        auto it = g_pla_collections.find(pla_key(name));
        if (it == g_pla_collections.end()) return PDH_PLA_COLLECTION_NOT_FOUND_;
        out = it->second.log_filename;
    }
    if (flags & 1u) out += ".000001";
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_schedule_impl(const std::string &name, const std::string &machine, DWORD action, const void *tinfo)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    PDH_PLA_TIME_INFO_ ti = {};
    if (tinfo) {
        if (!tt_mem_readable(tinfo, sizeof(ti))) return PDH_INVALID_ARGUMENT_;
        memcpy(&ti, tinfo, sizeof(ti));
    }
    tt::SysvScopedLock l(pdh_lock);
    auto it = g_pla_collections.find(pla_key(name));
    if (it == g_pla_collections.end()) return PDH_PLA_COLLECTION_NOT_FOUND_;
    it->second.sched_action = action;
    it->second.schedule = ti;
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_get_schedule_impl(const std::string &name, const std::string &machine, DWORD *action, void *tinfo)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    if (!action && !tinfo) return PDH_INVALID_ARGUMENT_;
    if (action && !tt_mem_writable(action, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    if (tinfo && !tt_mem_writable(tinfo, sizeof(PDH_PLA_TIME_INFO_))) return PDH_INVALID_ARGUMENT_;
    DWORD act = 0;
    PDH_PLA_TIME_INFO_ ti = {};
    {
        tt::SysvScopedLock l(pdh_lock);
        auto it = g_pla_collections.find(pla_key(name));
        if (it == g_pla_collections.end()) return PDH_PLA_COLLECTION_NOT_FOUND_;
        act = it->second.sched_action;
        ti = it->second.schedule;
    }
    if (action) *action = act;
    if (tinfo) memcpy(tinfo, &ti, sizeof(ti));
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_set_item_list_impl(const std::string &name, const std::string &machine, const void *list, bool wide)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    if (!list || !tt_mem_readable(list, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    DWORD cnt = 0;
    memcpy(&cnt, list, sizeof(DWORD));
    /* Accept either a count-prefixed array of string pointers or an empty list (cnt == 0) */
    std::vector<std::pair<DWORD, std::string>> new_items;
    if (cnt > 0) {
        size_t ptrs_bytes = 0;
        const uint8_t *base = (const uint8_t *)list + sizeof(void *);
        if (!__builtin_mul_overflow((size_t)cnt, sizeof(void *), &ptrs_bytes) &&
            tt_mem_readable(base, ptrs_bytes)) {
            for (DWORD i = 0; i < cnt; i++) {
                const void *p = nullptr;
                memcpy(&p, base + (size_t)i * sizeof(void *), sizeof(void *));
                if (!p) continue;
                std::string s;
                bool ok = wide ? read_guest_str_w((const WCHAR *)p, s) : read_guest_str_a((const char *)p, s);
                if (ok && !s.empty()) new_items.emplace_back(0u, std::move(s));
            }
        }
    }
    tt::SysvScopedLock l(pdh_lock);
    auto it = g_pla_collections.find(pla_key(name));
    if (it == g_pla_collections.end()) return PDH_PLA_COLLECTION_NOT_FOUND_;
    it->second.items = std::move(new_items);
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_set_runas_impl(const std::string &name, const std::string &machine, const std::string &user)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    tt::SysvScopedLock l(pdh_lock);
    auto it = g_pla_collections.find(pla_key(name));
    if (it == g_pla_collections.end()) return PDH_PLA_COLLECTION_NOT_FOUND_;
    it->second.run_as_user = user;
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_start_impl(const std::string &name, const std::string &machine)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    tt::SysvScopedLock l(pdh_lock);
    auto it = g_pla_collections.find(pla_key(name));
    if (it == g_pla_collections.end()) return PDH_PLA_COLLECTION_NOT_FOUND_;
    if (it->second.running) return PDH_PLA_COLLECTION_ALREADY_RUNNING_;
    it->second.running = true;
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_stop_impl(const std::string &name, const std::string &machine)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    tt::SysvScopedLock l(pdh_lock);
    auto it = g_pla_collections.find(pla_key(name));
    if (it == g_pla_collections.end()) return PDH_PLA_COLLECTION_NOT_FOUND_;
    it->second.running = false;
    return PDH_CSTATUS_VALID_DATA_;
}

static PDH_STATUS pla_validate_info_impl(const std::string &name, const std::string &machine, const void *info)
{
    PDH_STATUS st = pla_validate_name_and_machine(name, machine);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    if (!info || !tt_mem_readable(info, sizeof(DWORD) * 2)) return PDH_INVALID_ARGUMENT_;
    DWORD hdr[2] = {};
    memcpy(hdr, info, sizeof(hdr));
    if (hdr[1] > 4u) return PDH_PLA_VALIDATION_ERROR_;
    return PDH_CSTATUS_VALID_DATA_;
}

static WINAPI PDH_STATUS tt_PdhLogServiceCommandA(const char *machine, const char *query, DWORD cmd, DWORD *status)
{
    (void)machine; (void)query; (void)cmd;
    if (status && tt_mem_writable(status, sizeof(DWORD))) *status = 0;
    return PDH_NOT_IMPLEMENTED_;
}
static WINAPI PDH_STATUS tt_PdhLogServiceCommandW(const WCHAR *machine, const WCHAR *query, DWORD cmd, DWORD *status)
{
    (void)machine; (void)query; (void)cmd;
    if (status && tt_mem_writable(status, sizeof(DWORD))) *status = 0;
    return PDH_NOT_IMPLEMENTED_;
}
static WINAPI PDH_STATUS tt_PdhLogServiceControlA(const char *machine, const char *query, DWORD ctrl, void *info, DWORD *status)
{
    (void)machine; (void)query; (void)ctrl; (void)info;
    if (status && tt_mem_writable(status, sizeof(DWORD))) *status = 0;
    return PDH_NOT_IMPLEMENTED_;
}
static WINAPI PDH_STATUS tt_PdhLogServiceControlW(const WCHAR *machine, const WCHAR *query, DWORD ctrl, void *info, DWORD *status)
{
    (void)machine; (void)query; (void)ctrl; (void)info;
    if (status && tt_mem_writable(status, sizeof(DWORD))) *status = 0;
    return PDH_NOT_IMPLEMENTED_;
}

static WINAPI PDH_STATUS tt_PdhPlaCreateA(const char *name, const char *machine, void *info)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_create_impl(n, m, info);
}
static WINAPI PDH_STATUS tt_PdhPlaCreateW(const WCHAR *name, const WCHAR *machine, void *info)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_create_impl(n, m, info);
}
static WINAPI PDH_STATUS tt_PdhPlaDeleteA(const char *name, const char *machine)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_delete_impl(n, m);
}
static WINAPI PDH_STATUS tt_PdhPlaDeleteW(const WCHAR *name, const WCHAR *machine)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_delete_impl(n, m);
}
static WINAPI PDH_STATUS tt_PdhPlaAddItemA(const char *name, const char *machine, DWORD type, void *item)
{
    bool hm = false; std::string n, m, it;
    if (!name || !item || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m) ||
        !read_guest_str_a((const char *)item, it)) return PDH_INVALID_ARGUMENT_;
    return pla_add_item_impl(n, m, type, it);
}
static WINAPI PDH_STATUS tt_PdhPlaAddItemW(const WCHAR *name, const WCHAR *machine, DWORD type, void *item)
{
    bool hm = false; std::string n, m, it;
    if (!name || !item || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m) ||
        !read_guest_str_w((const WCHAR *)item, it)) return PDH_INVALID_ARGUMENT_;
    return pla_add_item_impl(n, m, type, it);
}
static WINAPI PDH_STATUS tt_PdhPlaRemoveAllItemsA(const char *name, const char *machine)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_remove_all_impl(n, m);
}
static WINAPI PDH_STATUS tt_PdhPlaRemoveAllItemsW(const WCHAR *name, const WCHAR *machine)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_remove_all_impl(n, m);
}
static WINAPI PDH_STATUS tt_PdhPlaEnumCollectionsA(const char *machine, DWORD *pcch, char *buf)
{
    bool hm = false; std::string m;
    if (!read_opt_guest_str_a(machine, hm, m) || !pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    std::vector<std::string> names;
    {
        tt::SysvScopedLock l(pdh_lock);
        if (!tt::try_vec_grow(names, g_pla_collections.size()))
            return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
        for (const auto &kv : g_pla_collections) {
            std::string copy;
            if (!tt::try_str_reserve(copy, kv.second.name.size()))
                return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
            copy = kv.second.name;
            names.push_back(std::move(copy));
        }
    }
    std::sort(names.begin(), names.end());
    return copy_multistr_out_a(names, buf, pcch);
}
static WINAPI PDH_STATUS tt_PdhPlaEnumCollectionsW(const WCHAR *machine, DWORD *pcch, WCHAR *buf)
{
    bool hm = false; std::string m;
    if (!read_opt_guest_str_w(machine, hm, m) || !pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    std::vector<std::string> names;
    {
        tt::SysvScopedLock l(pdh_lock);
        if (!tt::try_vec_grow(names, g_pla_collections.size()))
            return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
        for (const auto &kv : g_pla_collections) {
            std::string copy;
            if (!tt::try_str_reserve(copy, kv.second.name.size()))
                return (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */;
            copy = kv.second.name;
            names.push_back(std::move(copy));
        }
    }
    std::sort(names.begin(), names.end());
    return copy_multistr_out_w(names, buf, pcch);
}
static WINAPI PDH_STATUS tt_PdhPlaGetInfoA(const char *name, const char *machine, DWORD *sz, void *info)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_get_info_impl(n, m, sz, info);
}
static WINAPI PDH_STATUS tt_PdhPlaGetInfoW(const WCHAR *name, const WCHAR *machine, DWORD *sz, void *info)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_get_info_impl(n, m, sz, info);
}
static WINAPI PDH_STATUS tt_PdhPlaSetInfoA(const char *name, const char *machine, void *info)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_set_info_impl(n, m, info);
}
static WINAPI PDH_STATUS tt_PdhPlaSetInfoW(const WCHAR *name, const WCHAR *machine, void *info)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_set_info_impl(n, m, info);
}
static WINAPI PDH_STATUS tt_PdhPlaGetLogFileNameA(const char *name, const char *machine, void *info, DWORD flags, DWORD *pcch, char *buf)
{
    bool hm = false; std::string n, m, fname;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    PDH_STATUS st = pla_get_log_filename_impl(n, m, info, flags, fname);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    return copy_string_out_a(fname, buf, pcch);
}
static WINAPI PDH_STATUS tt_PdhPlaGetLogFileNameW(const WCHAR *name, const WCHAR *machine, void *info, DWORD flags, DWORD *pcch, WCHAR *buf)
{
    bool hm = false; std::string n, m, fname;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    PDH_STATUS st = pla_get_log_filename_impl(n, m, info, flags, fname);
    if (st != PDH_CSTATUS_VALID_DATA_) return st;
    return copy_string_out_w(fname, buf, pcch);
}
static WINAPI PDH_STATUS tt_PdhPlaGetScheduleA(const char *name, const char *machine, DWORD *action, void *tinfo)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_get_schedule_impl(n, m, action, tinfo);
}
static WINAPI PDH_STATUS tt_PdhPlaGetScheduleW(const WCHAR *name, const WCHAR *machine, DWORD *action, void *tinfo)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_get_schedule_impl(n, m, action, tinfo);
}
static WINAPI PDH_STATUS tt_PdhPlaScheduleA(const char *name, const char *machine, DWORD action, void *tinfo)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_schedule_impl(n, m, action, tinfo);
}
static WINAPI PDH_STATUS tt_PdhPlaScheduleW(const WCHAR *name, const WCHAR *machine, DWORD action, void *tinfo)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_schedule_impl(n, m, action, tinfo);
}
static WINAPI PDH_STATUS tt_PdhPlaSetItemListA(const char *name, const char *machine, void *list)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_set_item_list_impl(n, m, list, false);
}
static WINAPI PDH_STATUS tt_PdhPlaSetItemListW(const WCHAR *name, const WCHAR *machine, void *list)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_set_item_list_impl(n, m, list, true);
}
static WINAPI PDH_STATUS tt_PdhPlaSetRunAsA(const char *name, const char *machine, const char *user, const char *pwd)
{
    bool hm = false, hu = false, hp = false; std::string n, m, u, p;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m) ||
        !read_opt_guest_str_a(user, hu, u) || !read_opt_guest_str_a(pwd, hp, p)) return PDH_INVALID_ARGUMENT_;
    return pla_set_runas_impl(n, m, u);
}
static WINAPI PDH_STATUS tt_PdhPlaSetRunAsW(const WCHAR *name, const WCHAR *machine, const WCHAR *user, const WCHAR *pwd)
{
    bool hm = false, hu = false, hp = false; std::string n, m, u, p;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m) ||
        !read_opt_guest_str_w(user, hu, u) || !read_opt_guest_str_w(pwd, hp, p)) return PDH_INVALID_ARGUMENT_;
    return pla_set_runas_impl(n, m, u);
}
static WINAPI PDH_STATUS tt_PdhPlaStartA(const char *name, const char *machine)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_start_impl(n, m);
}
static WINAPI PDH_STATUS tt_PdhPlaStartW(const WCHAR *name, const WCHAR *machine)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_start_impl(n, m);
}
static WINAPI PDH_STATUS tt_PdhPlaStopA(const char *name, const char *machine)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_stop_impl(n, m);
}
static WINAPI PDH_STATUS tt_PdhPlaStopW(const WCHAR *name, const WCHAR *machine)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_stop_impl(n, m);
}
static WINAPI PDH_STATUS tt_PdhPlaValidateInfoA(const char *name, const char *machine, void *info)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_a(name, n) || !read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_validate_info_impl(n, m, info);
}
static WINAPI PDH_STATUS tt_PdhPlaValidateInfoW(const WCHAR *name, const WCHAR *machine, void *info)
{
    bool hm = false; std::string n, m;
    if (!name || !read_guest_str_w(name, n) || !read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    return pla_validate_info_impl(n, m, info);
}

static WINAPI BOOL tt_PdhiPla2003SP1Installed(const WCHAR *machine)
{
    bool hm = false; std::string m;
    if (!read_opt_guest_str_w(machine, hm, m)) return FALSE;
    return is_local_machine(m) ? TRUE : FALSE;
}
static WINAPI PDH_STATUS tt_PdhiPlaFormatBlanksA(const char *machine, char *buf)
{
    bool hm = false; std::string m;
    if (!read_opt_guest_str_a(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    if (!buf) return PDH_INVALID_ARGUMENT_;
    std::string snap;
    bool oom = false;
    if (!tt_peek_guest_astr(buf, snap, false, &oom))
        return oom ? (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */ : PDH_INVALID_ARGUMENT_;
    size_t len = snap.size();
    if (!tt_mem_writable(buf, len + 1)) return PDH_INVALID_ARGUMENT_;
    size_t s = 0;
    while (s < len && (snap[s] == ' ' || snap[s] == '\t')) s++;
    size_t e = len;
    while (e > s && (snap[e - 1] == ' ' || snap[e - 1] == '\t')) e--;
    size_t n = e - s;
    if (s > 0 && n > 0) memmove(&snap[0], snap.data() + s, n);
    snap.resize(n);
    if (!tt_poke_copy(buf, snap.c_str(), n + 1)) return PDH_INVALID_ARGUMENT_;
    return PDH_CSTATUS_VALID_DATA_;
}
static WINAPI PDH_STATUS tt_PdhiPlaFormatBlanksW(const WCHAR *machine, WCHAR *buf)
{
    bool hm = false; std::string m;
    if (!read_opt_guest_str_w(machine, hm, m)) return PDH_INVALID_ARGUMENT_;
    if (!buf) return PDH_INVALID_ARGUMENT_;
    std::u16string snap;
    bool oom = false;
    if (!tt_peek_guest_wstr(buf, snap, false, &oom))
        return oom ? (PDH_STATUS)0xC0000BBB /* PDH_MEMORY_ALLOCATION_FAILURE */ : PDH_INVALID_ARGUMENT_;
    size_t len = snap.size();
    size_t wbytes = 0;
    if (!tt::checked_mul(len + 1, sizeof(WCHAR), &wbytes) || !tt_mem_writable(buf, wbytes)) return PDH_INVALID_ARGUMENT_;
    size_t s = 0;
    while (s < len && (snap[s] == u' ' || snap[s] == u'\t')) s++;
    size_t e = len;
    while (e > s && (snap[e - 1] == u' ' || snap[e - 1] == u'\t')) e--;
    size_t n = e - s;
    if (s > 0 && n > 0) memmove(&snap[0], snap.data() + s, n * sizeof(WCHAR));
    snap.resize(n);
    if (!tt_poke_copy(buf, snap.c_str(), (n + 1) * sizeof(WCHAR))) return PDH_INVALID_ARGUMENT_;
    return PDH_CSTATUS_VALID_DATA_;
}
static WINAPI PDH_STATUS tt_PdhiPlaGetVersion(const WCHAR *machine, DWORD *ver)
{
    bool hm = false; std::string m;
    if (!read_opt_guest_str_w(machine, hm, m) || !ver || !tt_mem_writable(ver, sizeof(DWORD))) return PDH_INVALID_ARGUMENT_;
    if (!is_local_machine(m)) return PDH_CSTATUS_NO_MACHINE_;
    *ver = PDH_VERSION_;
    return PDH_CSTATUS_VALID_DATA_;
}
static WINAPI PDH_STATUS tt_PdhiPlaRunAs(const WCHAR *name, const WCHAR *machine, const WCHAR *user, const WCHAR *pwd)
{
    return tt_PdhPlaSetRunAsW(name, machine, user, pwd);
}
static WINAPI PDH_STATUS tt_PdhiPlaSetRunAs(const WCHAR *name, const WCHAR *machine, const WCHAR *user, const WCHAR *pwd)
{
    return tt_PdhPlaSetRunAsW(name, machine, user, pwd);
}
static WINAPI DWORD tt_PlaTimeInfoToMilliSeconds(const void *tinfo)
{
    if (!tinfo || !tt_mem_readable(tinfo, sizeof(PDH_PLA_TIME_INFO_))) return 0;
    PDH_PLA_TIME_INFO_ ti = {};
    memcpy(&ti, tinfo, sizeof(ti));
    /* PLA_TT_DTYPE_UNITS (2): dwValue in seconds/minutes/hours/days by wType (1=sec,2=min,3=hr,4=day) */
    uint64_t mult = 1000ull;
    if (ti.wType == 2) mult = 60000ull;
    else if (ti.wType == 3) mult = 3600000ull;
    else if (ti.wType == 4) mult = 86400000ull;
    uint64_t ms = (uint64_t)ti.dwValue * mult;
    return ms > 0xFFFFFFFFull ? 0xFFFFFFFFu : (DWORD)ms;
}

/* The value `name` of a performance key; texts in ASCII (registry.cpp widens them). *type is REG_BINARY or REG_MULTI_SZ. */
std::vector<BYTE> tt_perf_key_value(const char16_t *name, DWORD *type)
{
    bool counter = perf_value_is(name, "counter"), help = !counter && perf_value_is(name, "help");
    *type = counter || help ? 7 /* REG_MULTI_SZ */ : 3 /* REG_BINARY */;
    if (!counter && !help) return perf_block(name);
    std::string t = perf_texts(help);
    return std::vector<BYTE>(t.begin(), t.end());
}
TT_EXPORTS("pdh", pdh,
    { "PdhOpenQuery", (void *)tt_PdhOpenQueryW },
    TT_X(PdhOpenQueryW), TT_X(PdhOpenQueryA), TT_X(PdhOpenQueryH),
    TT_X(PdhGetDllVersion),
    TT_X(PdhBindInputDataSourceA), TT_X(PdhBindInputDataSourceW),
    TT_X(PdhConnectMachineA), TT_X(PdhConnectMachineW),
    TT_X(PdhSetDefaultRealTimeDataSource),
    TT_X(PdhAddCounterW), TT_X(PdhAddCounterA),
    TT_X(PdhAddEnglishCounterW), TT_X(PdhAddEnglishCounterA),
    TT_X(PdhAdd009CounterA), TT_X(PdhAdd009CounterW),
    TT_X(PdhMakeCounterPathA), TT_X(PdhMakeCounterPathW),
    TT_X(PdhParseCounterPathA), TT_X(PdhParseCounterPathW),
    TT_X(PdhParseInstanceNameA), TT_X(PdhParseInstanceNameW),
    TT_X(PdhValidatePathW), TT_X(PdhValidatePathA),
    TT_X(PdhValidatePathExA), TT_X(PdhValidatePathExW),
    TT_X(PdhTranslate009CounterA), TT_X(PdhTranslate009CounterW),
    TT_X(PdhTranslateLocaleCounterA), TT_X(PdhTranslateLocaleCounterW),
    TT_X(PdhLookupPerfIndexByNameA), TT_X(PdhLookupPerfIndexByNameW),
    TT_X(PdhLookupPerfNameByIndexA), TT_X(PdhLookupPerfNameByIndexW),
    TT_X(PdhEnumMachinesA), TT_X(PdhEnumMachinesW),
    TT_X(PdhEnumMachinesHA), TT_X(PdhEnumMachinesHW),
    TT_X(PdhEnumObjectsA), TT_X(PdhEnumObjectsW),
    TT_X(PdhEnumObjectsHA), TT_X(PdhEnumObjectsHW),
    TT_X(PdhEnumObjectItemsA), TT_X(PdhEnumObjectItemsW),
    TT_X(PdhEnumObjectItemsHA), TT_X(PdhEnumObjectItemsHW),
    TT_X(PdhExpandWildCardPathA), TT_X(PdhExpandWildCardPathW),
    TT_X(PdhExpandWildCardPathHA), TT_X(PdhExpandWildCardPathHW),
    TT_X(PdhExpandCounterPathA), TT_X(PdhExpandCounterPathW),
    TT_X(PdhCollectQueryData), TT_X(PdhCollectQueryDataEx), TT_X(PdhCollectQueryDataWithTime),
    TT_X(PdhGetFormattedCounterValue), TT_X(PdhGetRawCounterValue),
    TT_X(PdhCalculateCounterFromRawValue), TT_X(PdhFormatFromRawValue), TT_X(PdhComputeCounterStatistics),
    TT_X(PdhGetFormattedCounterArrayA), TT_X(PdhGetFormattedCounterArrayW),
    TT_X(PdhGetRawCounterArrayA), TT_X(PdhGetRawCounterArrayW),
    TT_X(PdhGetCounterInfoA), TT_X(PdhGetCounterInfoW),
    TT_X(PdhGetCounterTimeBase), TT_X(PdhSetCounterScaleFactor),
    TT_X(PdhGetDefaultPerfObjectA), TT_X(PdhGetDefaultPerfObjectW),
    TT_X(PdhGetDefaultPerfObjectHA), TT_X(PdhGetDefaultPerfObjectHW),
    TT_X(PdhGetDefaultPerfCounterA), TT_X(PdhGetDefaultPerfCounterW),
    TT_X(PdhGetDefaultPerfCounterHA), TT_X(PdhGetDefaultPerfCounterHW),
    TT_X(PdhGetLogFileTypeA), TT_X(PdhGetLogFileTypeW),
    TT_X(PdhOpenLogA), TT_X(PdhOpenLogW), TT_X(PdhCloseLog),
    TT_X(PdhUpdateLogA), TT_X(PdhUpdateLogW), TT_X(PdhUpdateLogFileCatalog),
    TT_X(PdhGetLogFileSize), TT_X(PdhGetLogSetGUID), TT_X(PdhSetLogSetRunID),
    TT_X(PdhReadRawLogRecord), TT_X(PdhListLogFileHeaderA), TT_X(PdhListLogFileHeaderW),
    TT_X(PdhGetDataSourceTimeRangeA), TT_X(PdhGetDataSourceTimeRangeW), TT_X(PdhGetDataSourceTimeRangeH),
    TT_X(PdhSetQueryTimeRange), TT_X(PdhIsRealTimeQuery),
    TT_X(PdhEnumLogSetNamesA), TT_X(PdhEnumLogSetNamesW),
    TT_X(PdhCreateSQLTablesA), TT_X(PdhCreateSQLTablesW),
    TT_X(PdhVerifySQLDBA), TT_X(PdhVerifySQLDBW),
    TT_X(PdhRelogA), TT_X(PdhRelogW),
    TT_X(PdhAddRelogCounter), TT_X(PdhGetExplainText), TT_X(PdhResetRelogCounterValues),
    TT_X(PdhSetCounterValue), TT_X(PdhWriteRelogSample),
    TT_X(PdhBrowseCountersA), TT_X(PdhBrowseCountersW),
    TT_X(PdhBrowseCountersHA), TT_X(PdhBrowseCountersHW),
    TT_X(PdhSelectDataSourceA), TT_X(PdhSelectDataSourceW),
    TT_X(PdhLogServiceCommandA), TT_X(PdhLogServiceCommandW),
    TT_X(PdhLogServiceControlA), TT_X(PdhLogServiceControlW),
    TT_X(PdhPlaAddItemA), TT_X(PdhPlaAddItemW),
    TT_X(PdhPlaCreateA), TT_X(PdhPlaCreateW),
    TT_X(PdhPlaDeleteA), TT_X(PdhPlaDeleteW),
    TT_X(PdhPlaEnumCollectionsA), TT_X(PdhPlaEnumCollectionsW),
    TT_X(PdhPlaGetInfoA), TT_X(PdhPlaGetInfoW),
    TT_X(PdhPlaGetLogFileNameA), TT_X(PdhPlaGetLogFileNameW),
    TT_X(PdhPlaGetScheduleA), TT_X(PdhPlaGetScheduleW),
    TT_X(PdhPlaRemoveAllItemsA), TT_X(PdhPlaRemoveAllItemsW),
    TT_X(PdhPlaScheduleA), TT_X(PdhPlaScheduleW),
    TT_X(PdhPlaSetInfoA), TT_X(PdhPlaSetInfoW),
    TT_X(PdhPlaSetItemListA), TT_X(PdhPlaSetItemListW),
    TT_X(PdhPlaSetRunAsA), TT_X(PdhPlaSetRunAsW),
    TT_X(PdhPlaStartA), TT_X(PdhPlaStartW),
    TT_X(PdhPlaStopA), TT_X(PdhPlaStopW),
    TT_X(PdhPlaValidateInfoA), TT_X(PdhPlaValidateInfoW),
    TT_X(PdhiPla2003SP1Installed),
    TT_X(PdhiPlaFormatBlanksA), TT_X(PdhiPlaFormatBlanksW),
    TT_X(PdhiPlaGetVersion), TT_X(PdhiPlaRunAs), TT_X(PdhiPlaSetRunAs),
    TT_X(PlaTimeInfoToMilliSeconds),
    TT_X(PdhVbAddCounter), TT_X(PdhVbGetDoubleCounterValue),
    TT_X(PdhVbCreateCounterPathList), TT_X(PdhVbGetCounterPathElements),
    TT_X(PdhVbGetCounterPathFromList), TT_X(PdhVbGetLogFileSize),
    TT_X(PdhVbGetOneCounterPath), TT_X(PdhVbIsGoodStatus),
    TT_X(PdhVbOpenLog), TT_X(PdhVbOpenQuery), TT_X(PdhVbUpdateLog),
    TT_X(PdhRemoveCounter), TT_X(PdhCloseQuery))
