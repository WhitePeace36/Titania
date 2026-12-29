/*
 * wevtapi.dll: Windows Event Log (Crimson / Vista+) API implementation.
 *
 * Implements sessions, channel enumeration and registry-backed channel configuration
 * (HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels), channel and .evtx
 * log inspection/clearing/export, queries, subscriptions, bookmarks, render contexts,
 * EVT_VARIANT/XML rendering, publisher enumeration/metadata, and message formatting.
 */
#include "titania.h"
#include "util/crc32.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/file_stamp.h"
#include "util/filetime.h"
#include "util/flock_ns.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/reg_list.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "com.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <new>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <memory>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifndef ERROR_FILE_NOT_FOUND
#define ERROR_FILE_NOT_FOUND 2
#endif
#ifndef ERROR_PATH_NOT_FOUND
#define ERROR_PATH_NOT_FOUND 3
#endif
#ifndef ERROR_ACCESS_DENIED
#define ERROR_ACCESS_DENIED 5
#endif
#ifndef ERROR_INVALID_HANDLE
#define ERROR_INVALID_HANDLE 6
#endif
#ifndef ERROR_INVALID_DATA
#define ERROR_INVALID_DATA 13
#endif
#ifndef ERROR_OUTOFMEMORY
#define ERROR_OUTOFMEMORY 14
#endif
#ifndef ERROR_NOT_SUPPORTED
#define ERROR_NOT_SUPPORTED 50
#endif
#ifndef ERROR_FILE_EXISTS
#define ERROR_FILE_EXISTS 80
#endif
#ifndef ERROR_INVALID_PARAMETER
#define ERROR_INVALID_PARAMETER 87
#endif
#ifndef ERROR_INSUFFICIENT_BUFFER
#define ERROR_INSUFFICIENT_BUFFER 122
#endif
#ifndef ERROR_ALREADY_EXISTS
#define ERROR_ALREADY_EXISTS 183
#endif
#ifndef ERROR_NO_MORE_ITEMS
#define ERROR_NO_MORE_ITEMS 259
#endif
#ifndef ERROR_NOACCESS
#define ERROR_NOACCESS 998
#endif
#ifndef ERROR_CANCELLED
#define ERROR_CANCELLED 1223
#endif
#ifndef RPC_S_SERVER_UNAVAILABLE
#define RPC_S_SERVER_UNAVAILABLE 1722
#endif

namespace {

enum : DWORD {
    ERROR_EVT_INVALID_CHANNEL_PATH_ = 15000,
    ERROR_EVT_INVALID_QUERY_ = 15001,
    ERROR_EVT_PUBLISHER_METADATA_NOT_FOUND_ = 15002,
    ERROR_EVT_INVALID_PUBLISHER_NAME_ = 15004,
    ERROR_EVT_INVALID_EVENT_DATA_ = 15005,
    ERROR_EVT_CHANNEL_NOT_FOUND_ = 15007,
    ERROR_EVT_MALFORMED_XML_TEXT_ = 15008,
    ERROR_EVT_CONFIGURATION_ERROR_ = 15010,
    ERROR_EVT_QUERY_RESULT_INVALID_POSITION_ = 15012,
    ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_ = 15023,
    ERROR_EVT_INVALID_PUBLISHER_PROPERTY_VALUE_ = 15024,
    ERROR_EVT_MESSAGE_NOT_FOUND_ = 15027,
    ERROR_EVT_MESSAGE_ID_NOT_FOUND_ = 15028,
};

/* ------------------------------------------------------------------ Windows winevt.h ABI */

enum : DWORD {
    EVT_LOGIN_RPC = 1,
};

enum : DWORD {
    EVT_VAR_TYPE_NULL = 0,
    EVT_VAR_TYPE_STRING = 1,
    EVT_VAR_TYPE_ANSI_STRING = 2,
    EVT_VAR_TYPE_SBYTE = 3,
    EVT_VAR_TYPE_BYTE = 4,
    EVT_VAR_TYPE_INT16 = 5,
    EVT_VAR_TYPE_UINT16 = 6,
    EVT_VAR_TYPE_INT32 = 7,
    EVT_VAR_TYPE_UINT32 = 8,
    EVT_VAR_TYPE_INT64 = 9,
    EVT_VAR_TYPE_UINT64 = 10,
    EVT_VAR_TYPE_SINGLE = 11,
    EVT_VAR_TYPE_DOUBLE = 12,
    EVT_VAR_TYPE_BOOLEAN = 13,
    EVT_VAR_TYPE_BINARY = 14,
    EVT_VAR_TYPE_GUID = 15,
    EVT_VAR_TYPE_SIZET = 16,
    EVT_VAR_TYPE_FILETIME = 17,
    EVT_VAR_TYPE_SYSTIME = 18,
    EVT_VAR_TYPE_SID = 19,
    EVT_VAR_TYPE_HEXINT32 = 20,
    EVT_VAR_TYPE_HEXINT64 = 21,
    EVT_VAR_TYPE_EVT_HANDLE = 32,
    EVT_VAR_TYPE_EVT_XML = 35,
    EVT_VAR_TYPE_MASK = 0x7fu,
    EVT_VAR_TYPE_ARRAY = 128u,
};

enum : DWORD {
    EVT_CH_CFG_ENABLED = 0,
    EVT_CH_CFG_ISOLATION = 1,
    EVT_CH_CFG_TYPE = 2,
    EVT_CH_CFG_OWNING_PUBLISHER = 3,
    EVT_CH_CFG_CLASSIC_EVENTLOG = 4,
    EVT_CH_CFG_ACCESS = 5,
    EVT_CH_LOG_RETENTION = 6,
    EVT_CH_LOG_AUTOBACKUP = 7,
    EVT_CH_LOG_MAXSIZE = 8,
    EVT_CH_LOG_FILEPATH = 9,
    EVT_CH_PUB_LEVEL = 10,
    EVT_CH_PUB_KEYWORDS = 11,
    EVT_CH_PUB_CONTROL_GUID = 12,
    EVT_CH_PUB_BUFFER_SIZE = 13,
    EVT_CH_PUB_MIN_BUFFERS = 14,
    EVT_CH_PUB_MAX_BUFFERS = 15,
    EVT_CH_PUB_LATENCY = 16,
    EVT_CH_PUB_CLOCK_TYPE = 17,
    EVT_CH_PUB_SID_TYPE = 18,
    EVT_CH_PUBLISHER_LIST = 19,
    EVT_CH_PUB_FILE_MAX = 20,
    EVT_CH_CFG_END = 21,
};

enum : DWORD {
    EVT_LOG_CREATION_TIME = 0,
    EVT_LOG_LAST_ACCESS_TIME = 1,
    EVT_LOG_LAST_WRITE_TIME = 2,
    EVT_LOG_FILE_SIZE = 3,
    EVT_LOG_ATTRIBUTES = 4,
    EVT_LOG_NUMBER_OF_RECORDS = 5,
    EVT_LOG_OLDEST_RECORD_NUMBER = 6,
    EVT_LOG_FULL = 7,
    EVT_LOG_PROP_END = 8,
};

enum : DWORD {
    EVT_QUERY_NAMES = 0,
    EVT_QUERY_STATUSES = 1,
    EVT_QUERY_PROP_END = 2,
};

enum : DWORD {
    EVT_EVENT_QUERY_IDS = 0,
    EVT_EVENT_PATH = 1,
    EVT_EVENT_PROP_END = 2,
};

enum : DWORD {
    EVT_RENDER_CTX_VALUES = 0,
    EVT_RENDER_CTX_SYSTEM = 1,
    EVT_RENDER_CTX_USER = 2,
};

enum : DWORD {
    EVT_RENDER_EVENT_VALUES = 0,
    EVT_RENDER_EVENT_XML = 1,
    EVT_RENDER_BOOKMARK = 2,
};

enum : DWORD {
    EVT_OPEN_CHANNEL_PATH = 0x1,
    EVT_OPEN_FILE_PATH = 0x2,
};

enum : DWORD {
    EVT_EXPORT_CHANNEL_PATH = 0x1,
    EVT_EXPORT_FILE_PATH = 0x2,
    EVT_EXPORT_TOLERATE_ERRORS = 0x1000,
};

enum : DWORD {
    EVT_QUERY_CHANNEL_PATH = 0x1,
    EVT_QUERY_FILE_PATH = 0x2,
    EVT_QUERY_FORWARD = 0x100,
    EVT_QUERY_REVERSE = 0x200,
    EVT_QUERY_TOLERATE_ERRORS = 0x1000,
};

enum : DWORD {
    EVT_SUB_TO_FUTURE = 1,
    EVT_SUB_OLDEST = 2,
    EVT_SUB_AFTER_BOOKMARK = 3,
    EVT_SUB_ORIGIN_MASK = 0x3,
    EVT_SUB_TOLERATE_ERRORS = 0x1000,
    EVT_SUB_STRICT = 0x10000,
};

enum : DWORD {
    EVT_SEEK_FIRST = 1,
    EVT_SEEK_LAST = 2,
    EVT_SEEK_CURRENT = 3,
    EVT_SEEK_BOOKMARK = 4,
    EVT_SEEK_ORIGIN_MASK = 7,
    EVT_SEEK_STRICT = 0x10000,
};

enum : DWORD {
    EVT_PUB_META_GUID = 0,
    EVT_PUB_META_RESOURCE_FILE = 1,
    EVT_PUB_META_PARAM_FILE = 2,
    EVT_PUB_META_MESSAGE_FILE = 3,
    EVT_PUB_META_HELP_LINK = 4,
    EVT_PUB_META_PUBLISHER_MSG_ID = 5,
    EVT_PUB_META_CHANNEL_REFS = 6,
    EVT_PUB_META_LEVELS = 12,
    EVT_PUB_META_TASKS = 16,
    EVT_PUB_META_OPCODES = 21,
    EVT_PUB_META_KEYWORDS = 25,
    EVT_PUB_META_END = 29,
};

enum : DWORD {
    EVT_FMT_MSG_EVENT = 1,
    EVT_FMT_MSG_LEVEL = 2,
    EVT_FMT_MSG_TASK = 3,
    EVT_FMT_MSG_OPCODE = 4,
    EVT_FMT_MSG_KEYWORD = 5,
    EVT_FMT_MSG_CHANNEL = 6,
    EVT_FMT_MSG_PROVIDER = 7,
    EVT_FMT_MSG_ID = 8,
    EVT_FMT_MSG_XML = 9,
};

enum : DWORD {
    EVT_SYS_PROVIDER_NAME = 0,
    EVT_SYS_PROVIDER_GUID = 1,
    EVT_SYS_EVENT_ID = 2,
    EVT_SYS_QUALIFIERS = 3,
    EVT_SYS_LEVEL = 4,
    EVT_SYS_TASK = 5,
    EVT_SYS_OPCODE = 6,
    EVT_SYS_KEYWORDS = 7,
    EVT_SYS_TIME_CREATED = 8,
    EVT_SYS_EVENT_RECORD_ID = 9,
    EVT_SYS_ACTIVITY_ID = 10,
    EVT_SYS_RELATED_ACTIVITY_ID = 11,
    EVT_SYS_PROCESS_ID = 12,
    EVT_SYS_THREAD_ID = 13,
    EVT_SYS_CHANNEL = 14,
    EVT_SYS_COMPUTER = 15,
    EVT_SYS_USER_ID = 16,
    EVT_SYS_VERSION = 17,
    EVT_SYS_END = 18,
};

struct evt_variant {
    union {
        BOOL BooleanVal;
        int8_t SByteVal;
        int16_t Int16Val;
        int32_t Int32Val;
        alignas(8) int64_t Int64Val;
        uint8_t ByteVal;
        uint16_t UInt16Val;
        uint32_t UInt32Val;
        alignas(8) uint64_t UInt64Val;
        float SingleVal;
        alignas(8) double DoubleVal;
        alignas(8) uint64_t FileTimeVal;
        void *SysTimeVal;
        GUID *GuidVal;
        const WCHAR *StringVal;
        const char *AnsiStringVal;
        BYTE *BinaryVal;
        void *SidVal;
        size_t SizeTVal;
        HANDLE EvtHandleVal;
        BOOL *BooleanArr;
        int8_t *SByteArr;
        int16_t *Int16Arr;
        int32_t *Int32Arr;
        int64_t *Int64Arr;
        uint8_t *ByteArr;
        uint16_t *UInt16Arr;
        uint32_t *UInt32Arr;
        uint64_t *UInt64Arr;
        float *SingleArr;
        double *DoubleArr;
        uint64_t *FileTimeArr;
        void *SysTimeArr;
        GUID *GuidArr;
        WCHAR **StringArr;
        char **AnsiStringArr;
        void **SidArr;
        size_t *SizeTArr;
        const WCHAR *XmlVal;
        const WCHAR **XmlValArr;
    };
    DWORD Count;
    DWORD Type;
};
static_assert(sizeof(evt_variant) == 16 && alignof(evt_variant) == 8 &&
              offsetof(evt_variant, Count) == 8 && offsetof(evt_variant, Type) == 12,
              "EVT_VARIANT ABI mismatch");

struct evt_rpc_login {
    WCHAR *Server;
    WCHAR *User;
    WCHAR *Domain;
    WCHAR *Password;
    DWORD Flags;
};
static_assert(sizeof(evt_rpc_login) == (TT_64 ? 40 : 20) &&
              offsetof(evt_rpc_login, Flags) == (TT_64 ? 32 : 16),
              "EVT_RPC_LOGIN ABI mismatch");

typedef DWORD (WINAPI *evt_subscribe_cb_t)(DWORD action, void *user_context, HANDLE event);

/* ------------------------------------------------------------------ Helpers */

template <class F>
F lookup_api(const char *dll, const char *name)
{
    return (F)tt_builtin_lookup(dll, name);
}

std::u16string to_lower_u16(const std::u16string &s)
{
    std::u16string out;
    if (!tt::try_str_reserve(out, s.size())) return out;
    out = s;
    for (char16_t &c : out) {
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    }
    return out;
}

bool eq_ci(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
        if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}

bool read_guest_wstr(const WCHAR *p, size_t /*max_chars*/, std::u16string &out, DWORD *err)
{
    out.clear();
    if (!p) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    bool oom = false;
    if (!tt_peek_guest_wstr(p, out, false, &oom)) {
        if (err) *err = oom ? ERROR_OUTOFMEMORY : ERROR_NOACCESS;
        return false;
    }
    return true;
}

bool write_guest_wstr_chars(const std::u16string &src, DWORD buf_chars, WCHAR *buf, DWORD *used, DWORD *err)
{
    if (!used) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (!tt_mem_writable(used, sizeof(DWORD))) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    if (buf_chars > 0 && !buf) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (src.size() >= (size_t)UINT32_MAX) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    DWORD needed = (DWORD)(src.size() + 1);
    *used = needed;
    if (buf_chars < needed) {
        if (err) *err = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    if ((size_t)needed > SIZE_MAX / sizeof(WCHAR)) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    size_t byte_len = (size_t)needed * sizeof(WCHAR);
    if (!tt_mem_writable(buf, byte_len)) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    if (!src.empty()) memcpy(buf, src.data(), src.size() * sizeof(WCHAR));
    WCHAR nul = 0;
    memcpy(buf + src.size(), &nul, sizeof(WCHAR));
    return true;
}

bool write_guest_wstr_bytes(const std::u16string &src, DWORD buf_bytes, void *buf, DWORD *used, DWORD *prop_count, DWORD prop_val, DWORD *err)
{
    if (!used || (prop_count == nullptr)) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (!tt_mem_writable(used, sizeof(DWORD)) || !tt_mem_writable(prop_count, sizeof(DWORD))) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    if (buf_bytes > 0 && !buf) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (src.size() >= (size_t)(UINT32_MAX / sizeof(WCHAR) - 1)) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    DWORD needed = (DWORD)((src.size() + 1) * sizeof(WCHAR));
    *used = needed;
    if (buf_bytes < needed) {
        *prop_count = 0;
        if (err) *err = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    if (!tt_mem_writable(buf, needed)) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    uint8_t *dst = (uint8_t *)buf;
    if (!src.empty()) memcpy(dst, src.data(), src.size() * sizeof(WCHAR));
    WCHAR nul = 0;
    memcpy(dst + src.size() * sizeof(WCHAR), &nul, sizeof(WCHAR));
    *prop_count = prop_val;
    return true;
}

bool write_variant_scalar(const evt_variant &v, DWORD buf_bytes, evt_variant *buf, DWORD *used, DWORD *err)
{
    if (!used) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (!tt_mem_writable(used, sizeof(DWORD))) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    if (buf_bytes > 0 && !buf) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    constexpr DWORD needed = (DWORD)sizeof(evt_variant);
    *used = needed;
    if (buf_bytes < needed) {
        if (err) *err = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    if (!tt_mem_writable(buf, needed)) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    memcpy(buf, &v, needed);
    return true;
}

bool write_variant_string(const std::u16string &s, bool is_null, DWORD buf_bytes, evt_variant *buf, DWORD *used, DWORD *err)
{
    if (is_null) {
        evt_variant v = {};
        v.Type = EVT_VAR_TYPE_NULL;
        return write_variant_scalar(v, buf_bytes, buf, used, err);
    }
    if (!used) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (!tt_mem_writable(used, sizeof(DWORD))) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    if (buf_bytes > 0 && !buf) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (s.size() >= (size_t)((UINT32_MAX - sizeof(evt_variant)) / sizeof(WCHAR) - 1)) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    DWORD str_bytes = (DWORD)((s.size() + 1) * sizeof(WCHAR));
    DWORD needed = (DWORD)sizeof(evt_variant) + str_bytes;
    *used = needed;
    if (buf_bytes < needed) {
        if (err) *err = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    if (!tt_mem_writable(buf, needed)) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    uint8_t *base = (uint8_t *)buf;
    WCHAR *str_dst = (WCHAR *)(base + sizeof(evt_variant));
    if (!s.empty()) memcpy(str_dst, s.data(), s.size() * sizeof(WCHAR));
    WCHAR nul = 0;
    memcpy(str_dst + s.size(), &nul, sizeof(WCHAR));
    evt_variant v = {};
    v.StringVal = str_dst;
    v.Type = EVT_VAR_TYPE_STRING;
    memcpy(buf, &v, sizeof(evt_variant));
    return true;
}

bool write_variant_guid(const GUID &g, bool is_null, DWORD buf_bytes, evt_variant *buf, DWORD *used, DWORD *err)
{
    if (is_null) {
        evt_variant v = {};
        v.Type = EVT_VAR_TYPE_NULL;
        return write_variant_scalar(v, buf_bytes, buf, used, err);
    }
    if (!used) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (!tt_mem_writable(used, sizeof(DWORD))) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    if (buf_bytes > 0 && !buf) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    constexpr DWORD needed = (DWORD)(sizeof(evt_variant) + sizeof(GUID));
    *used = needed;
    if (buf_bytes < needed) {
        if (err) *err = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    if (!tt_mem_writable(buf, needed)) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    GUID *g_dst = (GUID *)((uint8_t *)buf + sizeof(evt_variant));
    memcpy(g_dst, &g, sizeof(GUID));
    evt_variant v = {};
    v.GuidVal = g_dst;
    v.Count = 0;
    v.Type = EVT_VAR_TYPE_GUID;
    memcpy(buf, &v, sizeof(evt_variant));
    return true;
}

bool write_variant_string_array(const std::vector<std::u16string> &items, DWORD buf_bytes, evt_variant *buf, DWORD *used, DWORD *err)
{
    if (!used) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (!tt_mem_writable(used, sizeof(DWORD))) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    if (buf_bytes > 0 && !buf) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    size_t total = sizeof(evt_variant);
    if (!items.empty()) {
        if (items.size() > ((size_t)UINT32_MAX - total) / sizeof(WCHAR *)) {
            if (err) *err = ERROR_INVALID_PARAMETER;
            return false;
        }
        total += items.size() * sizeof(WCHAR *);
        for (const auto &s : items) {
            size_t avail = ((size_t)UINT32_MAX - total) / sizeof(WCHAR);
            if (avail == 0 || s.size() >= avail) {
                if (err) *err = ERROR_INVALID_PARAMETER;
                return false;
            }
            total += (s.size() + 1) * sizeof(WCHAR);
        }
    }
    DWORD needed = (DWORD)total;
    *used = needed;
    if (buf_bytes < needed) {
        if (err) *err = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    if (!tt_mem_writable(buf, needed)) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    evt_variant v = {};
    v.Count = (DWORD)items.size();
    v.Type = EVT_VAR_TYPE_STRING | EVT_VAR_TYPE_ARRAY;
    if (!items.empty()) {
        uint8_t *base = (uint8_t *)buf;
        WCHAR **ptrs = (WCHAR **)(base + sizeof(evt_variant));
        uint8_t *cur = base + sizeof(evt_variant) + items.size() * sizeof(WCHAR *);
        for (size_t i = 0; i < items.size(); i++) {
            WCHAR *dst = (WCHAR *)cur;
            ptrs[i] = dst;
            if (!items[i].empty()) memcpy(dst, items[i].data(), items[i].size() * sizeof(WCHAR));
            WCHAR nul = 0;
            memcpy(dst + items[i].size(), &nul, sizeof(WCHAR));
            cur += (items[i].size() + 1) * sizeof(WCHAR);
        }
        v.StringArr = ptrs;
    }
    memcpy(buf, &v, sizeof(evt_variant));
    return true;
}

bool write_variant_u32_array(const std::vector<uint32_t> &items, DWORD buf_bytes, evt_variant *buf, DWORD *used, DWORD *err)
{
    if (!used) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (!tt_mem_writable(used, sizeof(DWORD))) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    if (buf_bytes > 0 && !buf) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    size_t total = sizeof(evt_variant);
    if (!items.empty()) {
        if (items.size() > (SIZE_MAX - total) / sizeof(uint32_t)) {
            if (err) *err = ERROR_INVALID_PARAMETER;
            return false;
        }
        total += items.size() * sizeof(uint32_t);
    }
    if (total > UINT32_MAX) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    DWORD needed = (DWORD)total;
    *used = needed;
    if (buf_bytes < needed) {
        if (err) *err = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    if (!tt_mem_writable(buf, needed)) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    evt_variant v = {};
    v.Count = (DWORD)items.size();
    v.Type = EVT_VAR_TYPE_UINT32 | EVT_VAR_TYPE_ARRAY;
    if (!items.empty()) {
        uint32_t *dst = (uint32_t *)((uint8_t *)buf + sizeof(evt_variant));
        memcpy(dst, items.data(), items.size() * sizeof(uint32_t));
        v.UInt32Arr = dst;
    }
    memcpy(buf, &v, sizeof(evt_variant));
    return true;
}

std::string u16_to_utf8(const std::u16string &s)
{
    if (s.empty()) return {};
    int need = tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), nullptr, 0);
    if (need <= 0) return {};
    std::string out((size_t)need, '\0');
    tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), out.data(), need);
    return out;
}

uint64_t timespec_to_ft(const struct timespec &ts)
{
    if (ts.tv_sec < 0) return 0;
    return tt_file_stamp_ft100(ts);
}

bool is_local_server(const std::u16string &srv)
{
    if (srv.empty()) return true;
    size_t pos = 0;
    while (pos < srv.size() && srv[pos] == u'\\') pos++;
    std::u16string s = srv.substr(pos);
    if (s.empty() || s == u"." || eq_ci(s, u"localhost") || s == u"127.0.0.1") return true;
    typedef BOOL (WINAPI *gcn_t)(WCHAR *, DWORD *);
    auto gcn = lookup_api<gcn_t>("kernel32", "GetComputerNameW");
    if (!gcn) return false;
    WCHAR me[128] = {};
    DWORD n = 128;
    if (!gcn(me, &n)) return false;
    return eq_ci(s, std::u16string((const char16_t *)me, n));
}

bool is_valid_channel_path(const std::u16string &path)
{
    if (path.empty() || path.size() > 255) return false;
    if (path.front() == u'/' || path.back() == u'/' ||
        path.front() == u' ' || path.back() == u' ' ||
        path.front() == u'\t' || path.back() == u'\t') return false;
    size_t seg_start = 0;
    for (size_t i = 0; i <= path.size(); i++) {
        if (i == path.size() || path[i] == u'/') {
            size_t seg_len = i - seg_start;
            if (seg_len == 0) return false;
            if (seg_len == 1 && path[seg_start] == u'.') return false;
            if (seg_len == 2 && path[seg_start] == u'.' && path[seg_start + 1] == u'.') return false;
            seg_start = i + 1;
            continue;
        }
        char16_t c = path[i];
        if (c < 0x20u) return false;
        if (c == u'\\' || c == u'*' || c == u'?' || c == u'<' || c == u'>' ||
            c == u'|' || c == u'"' || c == u':') return false;
    }
    return true;
}

bool xml_escaped_len_u16(const std::u16string &s, size_t *out)
{
    size_t n = 0;
    for (char16_t c : s) {
        if ((c < 0x20u && c != 0x09u && c != 0x0Au && c != 0x0Du) || c == 0xFFFEu || c == 0xFFFFu)
            continue;
        size_t add = 1;
        switch (c) {
        case u'&': add = 5; break;
        case u'<': case u'>': add = 4; break;
        case u'\'': case u'"': add = 6; break;
        default: break;
        }
        if (!tt::checked_add(n, add, &n)) return false;
    }
    *out = n;
    return true;
}

void append_xml_escaped_u16(std::u16string &out, const std::u16string &s)
{
    for (char16_t c : s) {
        if ((c < 0x20u && c != 0x09u && c != 0x0Au && c != 0x0Du) || c == 0xFFFEu || c == 0xFFFFu)
            continue;
        switch (c) {
        case u'&': out += u"&amp;"; break;
        case u'<': out += u"&lt;"; break;
        case u'>': out += u"&gt;"; break;
        case u'\'': out += u"&apos;"; break;
        case u'"': out += u"&quot;"; break;
        default: out.push_back(c); break;
        }
    }
}

std::u16string xml_escape_u16(const std::u16string &s)
{
    std::u16string out;
    size_t need = 0;
    if (!xml_escaped_len_u16(s, &need) || !tt::try_str_reserve(out, need)) return out;
    append_xml_escaped_u16(out, s);
    return out;
}

std::u16string ascii_to_u16(const char *s)
{
    std::u16string out;
    if (!s) return out;
    for (const char *p = s; *p; p++) out.push_back((char16_t)(unsigned char)*p);
    return out;
}

std::u16string trim_u16(const std::u16string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == u' ' || s[a] == u'\t' || s[a] == u'\r' || s[a] == u'\n')) a++;
    while (b > a && (s[b - 1] == u' ' || s[b - 1] == u'\t' || s[b - 1] == u'\r' || s[b - 1] == u'\n')) b--;
    return s.substr(a, b - a);
}

bool validate_xml_query(const std::u16string &q)
{
    std::u16string t = trim_u16(q);
    if (t.empty()) return false;
    if (t.find(u"<QueryList") != 0) return false;
    if (t.find(u"</QueryList>") == std::u16string::npos) return false;
    return true;
}

/* an XPath event query outside a QueryList: [/[/]] then "*" or a name (Event, System, ...), predicates with balanced
 * brackets, parentheses and quotes; anything else is ERROR_EVT_INVALID_QUERY (Windows 26100: S138-RP-06, S139-RP-15:
 * non-NULL empty/whitespace query fails with ERROR_EVT_INVALID_QUERY 15001; NULL or "*" matches all events). */
bool xpath_query_ok(const std::u16string &t)
{
    if (t.empty()) return false;
    size_t i = 0;
    while (i < t.size() && i < 2 && t[i] == u'/') i++;
    auto alpha = [](char16_t c) { return (c >= u'a' && c <= u'z') || (c >= u'A' && c <= u'Z') || c == u'_'; };
    if (i >= t.size() || !(t[i] == u'*' || alpha(t[i]))) return false;
    int depth = 0;
    char16_t quote = 0;
    for (; i < t.size(); i++) {
        char16_t c = t[i];
        if (quote) { if (c == quote) quote = 0; continue; }
        if (c == u'\'' || c == u'"') quote = c;
        else if (c == u'[' || c == u'(') depth++;
        else if ((c == u']' || c == u')') && --depth < 0) return false;
    }
    return !quote && !depth;
}

static bool extract_tag_attr(const std::u16string &tag, const char16_t *name, std::u16string &out)
{
    size_t nlen = 0;
    while (name[nlen]) nlen++;
    size_t i = 0;
    while (i < tag.size() && tag[i] != u' ' && tag[i] != u'\t' && tag[i] != u'\r' && tag[i] != u'\n') i++;
    while (i < tag.size()) {
        while (i < tag.size() && (tag[i] == u' ' || tag[i] == u'\t' || tag[i] == u'\r' || tag[i] == u'\n')) i++;
        if (i >= tag.size() || tag[i] == u'/' || tag[i] == u'>') break;
        size_t ks = i;
        while (i < tag.size() && tag[i] != u'=' && tag[i] != u' ' && tag[i] != u'\t' && tag[i] != u'>' && tag[i] != u'/') i++;
        size_t ke = i;
        while (i < tag.size() && (tag[i] == u' ' || tag[i] == u'\t')) i++;
        if (i >= tag.size() || tag[i] != u'=') return false;
        i++;
        while (i < tag.size() && (tag[i] == u' ' || tag[i] == u'\t')) i++;
        if (i >= tag.size() || (tag[i] != u'\'' && tag[i] != u'"')) return false;
        char16_t q = tag[i++];
        size_t vs = i;
        while (i < tag.size() && tag[i] != q) i++;
        if (i >= tag.size()) return false;
        size_t ve = i++;
        if (ke - ks == nlen && eq_ci(tag.substr(ks, ke - ks), name)) {
            out = tag.substr(vs, ve - vs);
            return true;
        }
    }
    return false;
}

bool canonicalize_bookmark_xml(const std::u16string &xml, std::u16string &out)
{
    std::u16string t = trim_u16(xml);
    if (t.size() < 14 || t.compare(0, 13, u"<BookmarkList") != 0) return false;
    char16_t after_root = t[13];
    if (after_root != u'>' && after_root != u'/' && after_root != u' ' &&
        after_root != u'\t' && after_root != u'\r' && after_root != u'\n') return false;
    size_t open_end = std::u16string::npos;
    char16_t q = 0;
    for (size_t i = 13; i < t.size(); i++) {
        if (q) { if (t[i] == q) q = 0; continue; }
        if (t[i] == u'\'' || t[i] == u'"') q = t[i];
        else if (t[i] == u'>') { open_end = i; break; }
    }
    if (open_end == std::u16string::npos) return false;
    if (open_end > 13 && t[open_end - 1] == u'/') {
        if (open_end + 1 != t.size()) return false;
        out = u"<BookmarkList>\r\n</BookmarkList>";
        return true;
    }
    static const char16_t kCloseRoot[] = u"</BookmarkList>";
    constexpr size_t kCloseRootLen = 15;
    if (t.size() < open_end + 1 + kCloseRootLen ||
        t.compare(t.size() - kCloseRootLen, kCloseRootLen, kCloseRoot) != 0) return false;
    std::u16string inner = t.substr(open_end + 1, t.size() - (open_end + 1) - kCloseRootLen);
    std::u16string body;
    size_t pos = 0;
    while (pos < inner.size()) {
        while (pos < inner.size() && (inner[pos] == u' ' || inner[pos] == u'\t' || inner[pos] == u'\r' || inner[pos] == u'\n')) pos++;
        if (pos >= inner.size()) break;
        if (inner.compare(pos, 9, u"<Bookmark") != 0) return false;
        if (pos + 9 >= inner.size()) return false;
        char16_t ac = inner[pos + 9];
        if (ac != u' ' && ac != u'\t' && ac != u'\r' && ac != u'\n' && ac != u'/' && ac != u'>') return false;
        size_t end = std::u16string::npos;
        q = 0;
        for (size_t i = pos + 9; i < inner.size(); i++) {
            if (q) { if (inner[i] == q) q = 0; continue; }
            if (inner[i] == u'\'' || inner[i] == u'"') q = inner[i];
            else if (inner[i] == u'>') { end = i; break; }
        }
        if (end == std::u16string::npos) return false;
        bool self_close = (inner[end - 1] == u'/');
        std::u16string tag = inner.substr(pos, end - pos + 1);
        pos = end + 1;
        if (!self_close) {
            while (pos < inner.size() && (inner[pos] == u' ' || inner[pos] == u'\t' || inner[pos] == u'\r' || inner[pos] == u'\n')) pos++;
            if (inner.compare(pos, 11, u"</Bookmark>") != 0) return false;
            pos += 11;
        }
        std::u16string ch, rec, cur;
        if (!extract_tag_attr(tag, u"Channel", ch) || !extract_tag_attr(tag, u"RecordId", rec) || rec.empty())
            return false;
        for (char16_t d : rec) { if (d < u'0' || d > u'9') return false; }
        bool is_cur = extract_tag_attr(tag, u"IsCurrent", cur) && eq_ci(cur, u"true");
        body += u"  <Bookmark Channel='" + ch + u"' RecordId='" + rec + u"'";
        if (is_cur) body += u" IsCurrent='true'";
        body += u"/>\r\n";
    }
    out = u"<BookmarkList>\r\n" + body + u"</BookmarkList>";
    return true;
}

/* ------------------------------------------------------------------ Per-thread extended status */

pthread_mutex_t g_status_lock = PTHREAD_MUTEX_INITIALIZER;
struct ext_status_slot {
    pid_t tid;
    std::u16string msg;
};
std::vector<ext_status_slot> *g_ext_status = nullptr;

pid_t cur_tid() { return (pid_t)syscall(SYS_gettid); }

void set_extended_status(const std::u16string &msg)
{
    pid_t tid = cur_tid();
    pthread_mutex_lock(&g_status_lock);
    if (!g_ext_status) {
        g_ext_status = new (std::nothrow) std::vector<ext_status_slot>();
        if (!g_ext_status) { pthread_mutex_unlock(&g_status_lock); return; }
    }
    for (auto &s : *g_ext_status) {
        if (s.tid == tid) {
            if (tt::try_str_reserve(s.msg, msg.size())) s.msg = msg;
            pthread_mutex_unlock(&g_status_lock);
            return;
        }
    }
    std::u16string copy;
    if (tt::try_str_reserve(copy, msg.size()) &&
        tt::try_vec_grow(*g_ext_status, g_ext_status->size() + 1u)) {
        copy = msg;
        g_ext_status->push_back({ tid, std::move(copy) });
    }
    pthread_mutex_unlock(&g_status_lock);
}

std::u16string get_extended_status()
{
    pid_t tid = cur_tid();
    std::u16string out;
    pthread_mutex_lock(&g_status_lock);
    if (g_ext_status) {
        for (const auto &s : *g_ext_status) {
            if (s.tid == tid) {
                out = s.msg;
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_status_lock);
    return out;
}

/* ------------------------------------------------------------------ Registry helpers */

typedef LONG (WINAPI *RegOpenKeyExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *RegCreateKeyExW_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *RegQueryValueExW_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, void *, DWORD *);
typedef LONG (WINAPI *RegSetValueExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, const void *, DWORD);
typedef LONG (WINAPI *RegDeleteValueW_t)(HANDLE, const WCHAR *);
typedef LONG (WINAPI *RegCloseKey_t)(HANDLE);

HANDLE reg_hklm() { return (HANDLE)(intptr_t)(int32_t)0x80000002; }
constexpr DWORD REG_KEY_READ_ = 0x20019;
constexpr DWORD REG_KEY_WRITE_ = 0x20006;
constexpr DWORD REG_SZ_ = 1;
constexpr DWORD REG_EXPAND_SZ_ = 2;
constexpr DWORD REG_DWORD_ = 4;
constexpr DWORD REG_QWORD_ = 11;

const char16_t *const WINEVT_CHANNELS_KEY = u"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels";
const char16_t *const WINEVT_PUBLISHERS_KEY = u"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers";
const char16_t *const CLASSIC_EVENTLOG_KEY = u"SYSTEM\\CurrentControlSet\\Services\\EventLog";

bool reg_read_str(HANDLE k, const char16_t *val_name, std::u16string &out)
{
    auto qv = lookup_api<RegQueryValueExW_t>("advapi32", "RegQueryValueExW");
    if (!qv) return false;
    DWORD type = 0, bytes = 0;
    if (qv(k, (const WCHAR *)val_name, nullptr, &type, nullptr, &bytes) != 0) return false;
    if (type != REG_SZ_ && type != REG_EXPAND_SZ_) return false;
    if (bytes == 0) {
        out.clear();
        return true;
    }
    if (bytes > UINT32_MAX - 4u) return false;
    size_t wlen = (size_t)(bytes / sizeof(WCHAR)) + 2u;
    std::vector<WCHAR> buf;
    if (!tt::try_vec_grow(buf, wlen)) return false;
    buf.assign(wlen, 0);
    DWORD rd = (DWORD)(buf.size() * sizeof(WCHAR));
    if (qv(k, (const WCHAR *)val_name, nullptr, &type, buf.data(), &rd) != 0) return false;
    size_t n = rd / sizeof(WCHAR);
    while (n > 0 && buf[n - 1] == 0) n--;
    if (!tt::try_str_reserve(out, n)) return false;
    out.assign((const char16_t *)buf.data(), n);
    return true;
}

bool reg_read_u32(HANDLE k, const char16_t *val_name, uint32_t &out)
{
    auto qv = lookup_api<RegQueryValueExW_t>("advapi32", "RegQueryValueExW");
    if (!qv) return false;
    DWORD type = 0, val = 0, sz = sizeof(val);
    if (qv(k, (const WCHAR *)val_name, nullptr, &type, &val, &sz) != 0) return false;
    if (type != REG_DWORD_ || sz != sizeof(val)) return false;
    out = val;
    return true;
}

bool reg_read_u64(HANDLE k, const char16_t *val_name, uint64_t &out)
{
    auto qv = lookup_api<RegQueryValueExW_t>("advapi32", "RegQueryValueExW");
    if (!qv) return false;
    DWORD type = 0, sz = sizeof(uint64_t);
    uint64_t val = 0;
    LONG r = qv(k, (const WCHAR *)val_name, nullptr, &type, &val, &sz);
    if (r != 0) return false;
    if (type == REG_QWORD_ && sz == sizeof(uint64_t)) {
        out = val;
        return true;
    }
    if (type == REG_DWORD_ && sz == sizeof(uint32_t)) {
        uint32_t v32 = 0;
        memcpy(&v32, &val, sizeof(v32));
        out = v32;
        return true;
    }
    return false;
}

LONG reg_write_str(HANDLE k, const char16_t *val_name, const std::u16string &s, DWORD reg_type = REG_SZ_)
{
    auto sv = lookup_api<RegSetValueExW_t>("advapi32", "RegSetValueExW");
    if (!sv) return (LONG)ERROR_EVT_CONFIGURATION_ERROR_;
    std::vector<WCHAR> buf(s.size() + 1, 0);
    if (!s.empty()) memcpy(buf.data(), s.data(), s.size() * sizeof(WCHAR));
    return sv(k, (const WCHAR *)val_name, 0, reg_type, buf.data(), (DWORD)(buf.size() * sizeof(WCHAR)));
}

LONG reg_write_u32(HANDLE k, const char16_t *val_name, uint32_t v)
{
    auto sv = lookup_api<RegSetValueExW_t>("advapi32", "RegSetValueExW");
    if (!sv) return (LONG)ERROR_EVT_CONFIGURATION_ERROR_;
    return sv(k, (const WCHAR *)val_name, 0, REG_DWORD_, &v, sizeof(v));
}

LONG reg_write_u64(HANDLE k, const char16_t *val_name, uint64_t v)
{
    auto sv = lookup_api<RegSetValueExW_t>("advapi32", "RegSetValueExW");
    if (!sv) return (LONG)ERROR_EVT_CONFIGURATION_ERROR_;
    return sv(k, (const WCHAR *)val_name, 0, REG_QWORD_, &v, sizeof(v));
}

void reg_delete_val(HANDLE k, const char16_t *val_name)
{
    auto dv = lookup_api<RegDeleteValueW_t>("advapi32", "RegDeleteValueW");
    if (dv) dv(k, (const WCHAR *)val_name);
}

std::u16string guid_to_u16(const GUID &g)
{
    return tt_guid_format_w(g, false, true);
}

bool parse_guid_u16(const std::u16string &s, GUID &out)
{
    return tt_guid_parse_w(s.data(), s.size(), &out, TT_GUID_BRACES_OPT);
}

/* ------------------------------------------------------------------ Built-in channels & config */

struct BuiltinChannelSpec {
    const char16_t *name;
    uint32_t isolation;
    uint32_t type;
    bool classic;
    uint64_t max_size;
    const char16_t *log_path;
    const char16_t *sddl;
};

static const BuiltinChannelSpec kBuiltinChannels[] = {
    {
        u"Application", 0 /* Application */, 0 /* Admin */, true, 20u * 1024u * 1024u,
        u"%SystemRoot%\\System32\\Winevt\\Logs\\Application.evtx",
        u"O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x7;;;SO)(A;;0x3;;;IU)(A;;0x3;;;SU)(A;;0x3;;;S-1-5-3)(A;;0x3;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)"
    },
    {
        u"Security", 2 /* Custom */, 0 /* Admin */, true, 20u * 1024u * 1024u,
        u"%SystemRoot%\\System32\\Winevt\\Logs\\Security.evtx",
        u"O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)"
    },
    {
        u"System", 1 /* System */, 0 /* Admin */, true, 20u * 1024u * 1024u,
        u"%SystemRoot%\\System32\\Winevt\\Logs\\System.evtx",
        u"O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x5;;;SO)(A;;0x1;;;IU)(A;;0x1;;;SU)(A;;0x1;;;S-1-5-3)(A;;0x1;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)"
    },
    {
        u"Setup", 1 /* System */, 1 /* Operational */, false, 1052672u,
        u"%SystemRoot%\\System32\\Winevt\\Logs\\Setup.evtx",
        u"O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x5;;;SO)(A;;0x1;;;IU)(A;;0x1;;;SU)(A;;0x1;;;S-1-5-3)(A;;0x1;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)"
    },
};

struct ChannelConfigData {
    std::u16string name;
    bool enabled = true;
    uint32_t isolation = 0;
    uint32_t type = 0;
    bool has_owning_publisher = false;
    std::u16string owning_publisher;
    bool classic_eventlog = false;
    std::u16string access;
    bool retention = false;
    bool auto_backup = false;
    uint64_t max_size = 1052672u;
    std::u16string log_file_path;
    bool has_level = false;
    uint32_t level = 0;
    bool has_keywords = false;
    uint64_t keywords = 0;
    bool has_control_guid = false;
    GUID control_guid = {};
    bool has_buffer_size = false;
    uint32_t buffer_size = 0;
    bool has_min_buffers = false;
    uint32_t min_buffers = 0;
    bool has_max_buffers = false;
    uint32_t max_buffers = 0;
    bool has_latency = false;
    uint32_t latency = 0;
    uint32_t clock_type = 0;
    uint32_t sid_type = 0;
    uint32_t file_max = 0;
    std::vector<std::u16string> publisher_list;
};

void enum_registry_subkeys(const char16_t *key_path, std::vector<std::u16string> &out)
{
    tt_reg_system reg_sys_;
    auto open = lookup_api<RegOpenKeyExW_t>("advapi32", "RegOpenKeyExW");
    auto close = lookup_api<RegCloseKey_t>("advapi32", "RegCloseKey");
    if (!open || !close) return;
    HANDLE k = nullptr;
    if (open(reg_hklm(), (const WCHAR *)key_path, 0, REG_KEY_READ_, &k) != 0) return;
    std::vector<std::u16string> names;
    if (tt_reg_list_keys(k, names) == 0) {
        for (auto &s : names) {
            if (!tt::try_vec_grow(out, out.size() + 1u)) break;
            out.push_back(std::move(s));
        }
    }
    close(k);
}

std::vector<std::u16string> enumerate_all_channels()
{
    std::vector<std::u16string> result;
    std::unordered_set<std::u16string> seen;
    auto add_unique = [&](const std::u16string &ch) {
        if (!is_valid_channel_path(ch)) return;
        std::u16string lo = to_lower_u16(ch);
        if (lo.empty() && !ch.empty()) return;
        if (!seen.insert(std::move(lo)).second) return;
        if (tt::try_vec_grow(result, result.size() + 1u)) result.push_back(ch);
    };
    for (const auto &b : kBuiltinChannels) add_unique(b.name);
    std::vector<std::u16string> reg_ch;
    enum_registry_subkeys(WINEVT_CHANNELS_KEY, reg_ch);
    for (const auto &c : reg_ch) add_unique(c);
    std::vector<std::u16string> classic_ch;
    enum_registry_subkeys(CLASSIC_EVENTLOG_KEY, classic_ch);
    for (const auto &c : classic_ch) add_unique(c);
    return result;
}

bool find_channel_canonical(const std::u16string &path, std::u16string &canonical)
{
    for (const auto &b : kBuiltinChannels) {
        if (eq_ci(path, b.name)) {
            canonical = b.name;
            return true;
        }
    }
    tt_reg_system reg_sys_;
    auto open = lookup_api<RegOpenKeyExW_t>("advapi32", "RegOpenKeyExW");
    auto close = lookup_api<RegCloseKey_t>("advapi32", "RegCloseKey");
    if (open && close) {
        std::u16string sub = std::u16string(WINEVT_CHANNELS_KEY) + u"\\" + path;
        HANDLE k = nullptr;
        if (open(reg_hklm(), (const WCHAR *)sub.c_str(), 0, REG_KEY_READ_, &k) == 0) {
            close(k);
            canonical = path;
            return true;
        }
        std::u16string csub = std::u16string(CLASSIC_EVENTLOG_KEY) + u"\\" + path;
        if (open(reg_hklm(), (const WCHAR *)csub.c_str(), 0, REG_KEY_READ_, &k) == 0) {
            close(k);
            canonical = path;
            return true;
        }
    }
    return false;
}

std::u16string default_log_file_path(const std::u16string &ch)
{
    std::u16string sanitized;
    sanitized.reserve(ch.size());
    for (char16_t c : ch) {
        if (c == u'/') sanitized += u"%4";
        else sanitized.push_back(c);
    }
    return u"%SystemRoot%\\System32\\Winevt\\Logs\\" + sanitized + u".evtx";
}

void load_channel_config(const std::u16string &canonical, ChannelConfigData &cfg)
{
    cfg = ChannelConfigData{};
    cfg.name = canonical;
    cfg.log_file_path = default_log_file_path(canonical);
    cfg.access = u"O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x5;;;SO)(A;;0x1;;;IU)(A;;0x1;;;SU)(A;;0x1;;;S-1-5-3)(A;;0x1;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)";
    for (const auto &b : kBuiltinChannels) {
        if (eq_ci(canonical, b.name)) {
            cfg.isolation = b.isolation;
            cfg.type = b.type;
            cfg.classic_eventlog = b.classic;
            cfg.max_size = b.max_size;
            cfg.log_file_path = b.log_path;
            cfg.access = b.sddl;
            break;
        }
    }

    tt_reg_system reg_sys_;
    auto open = lookup_api<RegOpenKeyExW_t>("advapi32", "RegOpenKeyExW");
    auto close = lookup_api<RegCloseKey_t>("advapi32", "RegCloseKey");
    if (!open || !close) return;

    std::u16string sub = std::u16string(WINEVT_CHANNELS_KEY) + u"\\" + canonical;
    HANDLE k = nullptr;
    if (open(reg_hklm(), (const WCHAR *)sub.c_str(), 0, REG_KEY_READ_, &k) != 0) return;

    uint32_t u32 = 0;
    uint64_t u64 = 0;
    std::u16string s;
    if (reg_read_u32(k, u"Enabled", u32)) cfg.enabled = (u32 != 0);
    if (reg_read_u32(k, u"Isolation", u32) && u32 <= 2) cfg.isolation = u32;
    if (reg_read_u32(k, u"Type", u32) && u32 <= 3) cfg.type = u32;
    if (reg_read_str(k, u"OwningPublisher", s) && !s.empty()) {
        cfg.has_owning_publisher = true;
        cfg.owning_publisher = s;
    }
    if (reg_read_u32(k, u"ClassicEventlog", u32)) cfg.classic_eventlog = (u32 != 0);
    if (reg_read_str(k, u"ChannelAccess", s) && !s.empty()) cfg.access = s;
    if (reg_read_u32(k, u"Retention", u32)) cfg.retention = (u32 != 0);
    if (reg_read_u32(k, u"AutoBackup", u32)) cfg.auto_backup = (u32 != 0);
    if (reg_read_u64(k, u"MaxSize", u64) && u64 > 0) cfg.max_size = u64;
    if (reg_read_str(k, u"LogFilePath", s) && !s.empty()) cfg.log_file_path = s;
    else if (reg_read_str(k, u"File", s) && !s.empty()) cfg.log_file_path = s;
    if (reg_read_u32(k, u"Level", u32)) { cfg.has_level = true; cfg.level = u32; }
    if (reg_read_u64(k, u"Keywords", u64)) { cfg.has_keywords = true; cfg.keywords = u64; }
    if (reg_read_str(k, u"ControlGuid", s) && parse_guid_u16(s, cfg.control_guid)) cfg.has_control_guid = true;
    if (reg_read_u32(k, u"BufferSize", u32)) { cfg.has_buffer_size = true; cfg.buffer_size = u32; }
    if (reg_read_u32(k, u"MinBuffers", u32)) { cfg.has_min_buffers = true; cfg.min_buffers = u32; }
    if (reg_read_u32(k, u"MaxBuffers", u32)) { cfg.has_max_buffers = true; cfg.max_buffers = u32; }
    if (reg_read_u32(k, u"Latency", u32)) { cfg.has_latency = true; cfg.latency = u32; }
    if (reg_read_u32(k, u"ClockType", u32) && u32 <= 1) cfg.clock_type = u32;
    if (reg_read_u32(k, u"SidType", u32) && u32 <= 1) cfg.sid_type = u32;
    if (reg_read_u32(k, u"FileMax", u32)) cfg.file_max = u32;

    close(k);
}

LONG save_channel_config(const ChannelConfigData &cfg)
{
    /* No tt_reg_system: caller-initiated HKLM writes must respect Windows registry ACLs. */
    auto create = lookup_api<RegCreateKeyExW_t>("advapi32", "RegCreateKeyExW");
    auto close = lookup_api<RegCloseKey_t>("advapi32", "RegCloseKey");
    if (!create || !close) return (LONG)ERROR_EVT_CONFIGURATION_ERROR_;

    std::u16string sub = std::u16string(WINEVT_CHANNELS_KEY) + u"\\" + cfg.name;
    HANDLE k = nullptr;
    LONG rc = create(reg_hklm(), (const WCHAR *)sub.c_str(), 0, nullptr, 0, REG_KEY_WRITE_, nullptr, &k, nullptr);
    if (rc != ERROR_SUCCESS) return rc;

    LONG first_err = ERROR_SUCCESS;
    auto chk = [&](LONG r) { if (first_err == ERROR_SUCCESS && r != ERROR_SUCCESS) first_err = r; };
    chk(reg_write_u32(k, u"Enabled", cfg.enabled ? 1u : 0u));
    chk(reg_write_u32(k, u"Isolation", cfg.isolation));
    chk(reg_write_u32(k, u"Type", cfg.type));
    if (cfg.has_owning_publisher) chk(reg_write_str(k, u"OwningPublisher", cfg.owning_publisher));
    else reg_delete_val(k, u"OwningPublisher");
    chk(reg_write_u32(k, u"ClassicEventlog", cfg.classic_eventlog ? 1u : 0u));
    chk(reg_write_str(k, u"ChannelAccess", cfg.access));
    chk(reg_write_u32(k, u"Retention", cfg.retention ? 1u : 0u));
    chk(reg_write_u32(k, u"AutoBackup", cfg.auto_backup ? 1u : 0u));
    chk(reg_write_u64(k, u"MaxSize", cfg.max_size));
    chk(reg_write_str(k, u"LogFilePath", cfg.log_file_path, REG_EXPAND_SZ_));
    if (cfg.has_level) chk(reg_write_u32(k, u"Level", cfg.level));
    else reg_delete_val(k, u"Level");
    if (cfg.has_keywords) chk(reg_write_u64(k, u"Keywords", cfg.keywords));
    else reg_delete_val(k, u"Keywords");
    if (cfg.has_control_guid) chk(reg_write_str(k, u"ControlGuid", guid_to_u16(cfg.control_guid)));
    else reg_delete_val(k, u"ControlGuid");
    if (cfg.has_buffer_size) chk(reg_write_u32(k, u"BufferSize", cfg.buffer_size));
    else reg_delete_val(k, u"BufferSize");
    if (cfg.has_min_buffers) chk(reg_write_u32(k, u"MinBuffers", cfg.min_buffers));
    else reg_delete_val(k, u"MinBuffers");
    if (cfg.has_max_buffers) chk(reg_write_u32(k, u"MaxBuffers", cfg.max_buffers));
    else reg_delete_val(k, u"MaxBuffers");
    if (cfg.has_latency) chk(reg_write_u32(k, u"Latency", cfg.latency));
    else reg_delete_val(k, u"Latency");
    chk(reg_write_u32(k, u"ClockType", cfg.clock_type));
    chk(reg_write_u32(k, u"SidType", cfg.sid_type));
    chk(reg_write_u32(k, u"FileMax", cfg.file_max));

    close(k);
    return first_err;
}

/* ------------------------------------------------------------------ Built-in publishers */

struct PublisherInfo {
    std::u16string name;
    GUID guid;
    std::u16string resource_file;
    std::u16string message_file;
    std::u16string param_file;
    std::u16string help_link;
};

static const struct {
    const char16_t *name;
    GUID guid;
} kBuiltinPublishers[] = {
    { u"Microsoft-Windows-Eventlog", { 0xfc65ddd8, 0xd6ef, 0x4962, { 0x83, 0xd5, 0x6e, 0x5c, 0xee, 0x9c, 0xe1, 0x45 } } },
    { u"Service Control Manager", { 0x555908d1, 0xa6d7, 0x4695, { 0x8e, 0x1e, 0x26, 0x93, 0x1d, 0x20, 0x12, 0xf4 } } },
    { u"EventLog", { 0x670c5103, 0x4e46, 0x4b18, { 0x9c, 0x3b, 0x42, 0x91, 0x0d, 0x4c, 0x1a, 0x11 } } },
};

std::vector<std::u16string> enumerate_all_publishers()
{
    std::vector<std::u16string> out;
    std::unordered_set<std::u16string> seen;
    auto add_unique = [&](const std::u16string &p) {
        if (p.empty()) return;
        std::u16string lo = to_lower_u16(p);
        if (lo.empty()) return;
        if (!seen.insert(std::move(lo)).second) return;
        if (tt::try_vec_grow(out, out.size() + 1u)) out.push_back(p);
    };
    for (const auto &b : kBuiltinPublishers) add_unique(b.name);

    std::vector<std::u16string> keys;
    enum_registry_subkeys(WINEVT_PUBLISHERS_KEY, keys);
    tt_reg_system reg_sys_;
    auto open = lookup_api<RegOpenKeyExW_t>("advapi32", "RegOpenKeyExW");
    auto close = lookup_api<RegCloseKey_t>("advapi32", "RegCloseKey");
    if (open && close) {
        for (const auto &kname : keys) {
            std::u16string sub = std::u16string(WINEVT_PUBLISHERS_KEY) + u"\\" + kname;
            HANDLE k = nullptr;
            if (open(reg_hklm(), (const WCHAR *)sub.c_str(), 0, REG_KEY_READ_, &k) == 0) {
                std::u16string def_val;
                if (reg_read_str(k, nullptr, def_val) && !def_val.empty()) add_unique(def_val);
                else add_unique(kname);
                close(k);
            }
        }
    }
    return out;
}

bool lookup_publisher(const std::u16string &id, PublisherInfo &info)
{
    for (const auto &b : kBuiltinPublishers) {
        if (eq_ci(id, b.name)) {
            info = PublisherInfo{};
            info.name = b.name;
            info.guid = b.guid;
            info.resource_file = u"%SystemRoot%\\System32\\wevtsvc.dll";
            info.message_file = u"%SystemRoot%\\System32\\wevtsvc.dll";
            return true;
        }
    }
    std::vector<std::u16string> keys;
    enum_registry_subkeys(WINEVT_PUBLISHERS_KEY, keys);
    tt_reg_system reg_sys_;
    auto open = lookup_api<RegOpenKeyExW_t>("advapi32", "RegOpenKeyExW");
    auto close = lookup_api<RegCloseKey_t>("advapi32", "RegCloseKey");
    if (!open || !close) return false;
    for (const auto &kname : keys) {
        std::u16string sub = std::u16string(WINEVT_PUBLISHERS_KEY) + u"\\" + kname;
        HANDLE k = nullptr;
        if (open(reg_hklm(), (const WCHAR *)sub.c_str(), 0, REG_KEY_READ_, &k) != 0) continue;
        std::u16string def_val;
        reg_read_str(k, nullptr, def_val);
        bool match = eq_ci(id, kname) || (!def_val.empty() && eq_ci(id, def_val));
        if (match) {
            info = PublisherInfo{};
            info.name = !def_val.empty() ? def_val : kname;
            parse_guid_u16(kname, info.guid);
            reg_read_str(k, u"ResourceFileName", info.resource_file);
            reg_read_str(k, u"MessageFileName", info.message_file);
            reg_read_str(k, u"ParameterFileName", info.param_file);
            reg_read_str(k, u"HelpLink", info.help_link);
            close(k);
            return true;
        }
        close(k);
    }
    return false;
}

/* ------------------------------------------------------------------ EVTX file helpers */

void build_empty_evtx_header(uint8_t out[4096])
{
    memset(out, 0, 4096);
    static const char magic[8] = { 'E', 'l', 'f', 'F', 'i', 'l', 'e', '\0' };
    memcpy(out + 0, magic, 8);
    uint64_t next_rec = 1;
    uint32_t hdr_size = 128;
    uint16_t minor_ver = 1, major_ver = 3, block_size = 4096, num_chunks = 0;
    memcpy(out + 24, &next_rec, 8);
    memcpy(out + 32, &hdr_size, 4);
    memcpy(out + 36, &minor_ver, 2);
    memcpy(out + 38, &major_ver, 2);
    memcpy(out + 40, &block_size, 2);
    memcpy(out + 42, &num_chunks, 2);
    uint32_t crc = tt_crc32(out, 120);
    memcpy(out + 124, &crc, 4);
}

bool pread_all(int fd, void *buf, size_t n, off_t off)
{
    return off >= 0 && tt_pread_all(fd, buf, n, (uint64_t)off);
}

bool pwrite_all(int fd, const void *buf, size_t n, off_t off)
{
    return off >= 0 && tt_pwrite_all(fd, buf, n, (uint64_t)off);
}

std::string classic_evt_path(const std::u16string &canonical)
{
    std::string u8 = u16_to_utf8(canonical);
    std::string fname;
    for (char c : u8) fname += (c == '/' || c == '\\' || c == '.') ? '_' : c;
    return std::string(tt_prefix) + "/eventlog/" + fname + ".evt";
}

int open_eintr(const char *path, int flags, mode_t mode = 0)
{
    int fd;
    do { fd = ::open(path, flags | O_CLOEXEC, mode); } while (fd < 0 && errno == EINTR);
    return fd;
}

void sync_parent_dir(const char *path)
{
    const char *sl = strrchr(path, '/');
    std::string dir = !sl ? "." : (sl == path ? "/" : std::string(path, (size_t)(sl - path)));
    int dfd = open_eintr(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)tt_fd_sync(dfd, false);
        ::close(dfd);
    }
}

DWORD write_empty_evtx_file(const std::u16string &win_path)
{
    std::string u8 = u16_to_utf8(win_path);
    if (u8.empty()) return ERROR_INVALID_PARAMETER;
    char *up = tt_win_to_unix(u8.c_str());
    if (!up) return ERROR_PATH_NOT_FOUND;
    struct stat existing = {};
    if (::lstat(up, &existing) == 0) {
        free(up);
        return ERROR_FILE_EXISTS;
    }
    if (errno != ENOENT) {
        int e = errno;
        free(up);
        if (e == ENOTDIR) return ERROR_PATH_NOT_FOUND;
        return ERROR_ACCESS_DENIED;
    }
    std::unique_ptr<uint8_t[]> hdr(new (std::nothrow) uint8_t[4096]);
    if (!hdr) {
        free(up);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    static uint64_t evtx_tmp_seq = 0;
    const char *sl = strrchr(up, '/');
    size_t dir_len = sl ? (size_t)(sl - up + 1) : 0;
    size_t base_len = strlen(up + dir_len);
    std::string tmp;
    int fd = -1;
    int open_err = EEXIST;
    for (int tries = 0; tries < 16; tries++) {
        char sfx[48];
        snprintf(sfx, sizeof sfx, ".evtx-tmp.%d.%llu", (int)getpid(),
                 (unsigned long long)__atomic_add_fetch(&evtx_tmp_seq, 1, __ATOMIC_RELAXED));
        if (base_len <= 200) tmp = std::string(up) + sfx;
        else tmp = std::string(up, dir_len) + sfx;
        fd = open_eintr(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) break;
        open_err = errno;
        if (open_err != EEXIST) break;
    }
    if (fd < 0) {
        free(up);
        if (open_err == ENOENT || open_err == ENOTDIR) return ERROR_PATH_NOT_FOUND;
        return ERROR_ACCESS_DENIED;
    }
    build_empty_evtx_header(hdr.get());
    bool ok = pwrite_all(fd, hdr.get(), 4096, 0) && tt_fd_sync(fd, false) == 0;
    if (::close(fd) != 0) ok = false;
    int place_err = 0;
    if (ok) {
        if (::renameat2(AT_FDCWD, tmp.c_str(), AT_FDCWD, up, RENAME_NOREPLACE) != 0) {
            place_err = errno;
            if (place_err == EINVAL || place_err == ENOSYS || place_err == EOPNOTSUPP) {
                place_err = 0;
                if (::link(tmp.c_str(), up) == 0) {
                    ::unlink(tmp.c_str());
                } else if (errno != EPERM && errno != ENOSYS && errno != EOPNOTSUPP) {
                    place_err = errno;
                } else if (::rename(tmp.c_str(), up) != 0) {
                    place_err = errno;
                }
            }
            if (place_err) ok = false;
        }
    }
    if (!ok) {
        ::unlink(tmp.c_str());
        free(up);
        if (place_err == EEXIST) return ERROR_FILE_EXISTS;
        if (place_err == ENOENT || place_err == ENOTDIR) return ERROR_PATH_NOT_FOUND;
        return ERROR_ACCESS_DENIED;
    }
    sync_parent_dir(up);
    free(up);
    return ERROR_SUCCESS;
}

struct LogInfoData {
    uint64_t creation_time = 0;
    uint64_t last_access_time = 0;
    uint64_t last_write_time = 0;
    uint64_t file_size = 69632;
    uint32_t attributes = 0x20 /* FILE_ATTRIBUTE_ARCHIVE */;
    uint64_t num_records = 0;
    uint64_t oldest_record = 0;
    bool is_full = false;
};

DWORD inspect_evtx_file(const std::u16string &win_path, LogInfoData &info)
{
    std::string u8 = u16_to_utf8(win_path);
    if (u8.empty()) return ERROR_INVALID_PARAMETER;
    char *up = tt_win_to_unix(u8.c_str());
    if (!up) return ERROR_PATH_NOT_FOUND;
    tt::ScopedFlockFd lk(open_eintr(up, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    int open_err = errno;
    free(up);
    if (lk.fd() < 0) {
        if (open_err == ENOENT) return ERROR_FILE_NOT_FOUND;
        if (open_err == ENOTDIR) return ERROR_PATH_NOT_FOUND;
        return ERROR_ACCESS_DENIED;
    }
    (void)lk.lock(LOCK_SH);
    struct stat st = {};
    if (fstat(lk.fd(), &st) != 0 || !S_ISREG(st.st_mode))
        return ERROR_ACCESS_DENIED;
    if (st.st_size < 4096)
        return ERROR_EVT_INVALID_EVENT_DATA_;
    uint8_t hdr[128] = {};
    bool ok = pread_all(lk.fd(), hdr, sizeof(hdr), 0);
    lk.close();
    if (!ok || memcmp(hdr, "ElfFile\0", 8) != 0)
        return ERROR_EVT_INVALID_EVENT_DATA_;

    uint64_t next_rec = 1;
    uint32_t hdr_size = 0;
    uint16_t block_size = 0, num_chunks = 0;
    uint32_t flags = 0, stored_crc = 0;
    memcpy(&next_rec, hdr + 24, 8);
    memcpy(&hdr_size, hdr + 32, 4);
    memcpy(&block_size, hdr + 40, 2);
    memcpy(&num_chunks, hdr + 42, 2);
    memcpy(&flags, hdr + 120, 4);
    memcpy(&stored_crc, hdr + 124, 4);

    if (hdr_size < 128 || hdr_size > 4096 || block_size < 4096 ||
        (uint64_t)st.st_size < (uint64_t)block_size ||
        tt_crc32(hdr, 120) != stored_crc) {
        return ERROR_EVT_INVALID_EVENT_DATA_;
    }

    info = LogInfoData{};
    info.creation_time = timespec_to_ft(st.st_ctim);
    info.last_access_time = timespec_to_ft(st.st_atim);
    info.last_write_time = timespec_to_ft(st.st_mtim);
    info.file_size = (uint64_t)st.st_size;
    info.attributes = 0x20;
    info.num_records = (num_chunks > 0 && next_rec > 1) ? (next_rec - 1) : 0;
    info.oldest_record = info.num_records ? 1 : 0;
    info.is_full = (flags & 2u) != 0;
    return ERROR_SUCCESS;
}

void inspect_channel_log(const std::u16string &canonical, LogInfoData &info)
{
    uint64_t now = tt_kuser_system_time();
    info = LogInfoData{};
    info.creation_time = now;
    info.last_access_time = now;
    info.last_write_time = now;
    info.file_size = 69632;
    info.attributes = 0x20;
    info.num_records = 0;
    info.oldest_record = 0;
    info.is_full = false;

    /* If classic eventlog.cpp has a backing .evt file for this channel, reflect its live metadata. */
    std::string path = classic_evt_path(canonical);
    for (int tries = 0; tries < 8; tries++) {
        tt::ScopedFlockFd lk(open_eintr(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        if (lk.fd() < 0) return;
        if (lk.lock(LOCK_SH) != 0) return;
        struct stat st = {}, ps = {};
        if (fstat(lk.fd(), &st) != 0 || !S_ISREG(st.st_mode)) return;
        if (lstat(path.c_str(), &ps) != 0 || st.st_ino != ps.st_ino || st.st_dev != ps.st_dev) continue;
        uint32_t hdr[12] = {};
        bool ok = st.st_size >= 88 && pread_all(lk.fd(), hdr, sizeof(hdr), 0);
        lk.close();
        if (ok && hdr[0] == 48 && hdr[1] == 0x654c664cu /* LfLe */ && hdr[11] == 48) {
            info.creation_time = timespec_to_ft(st.st_ctim);
            info.last_access_time = timespec_to_ft(st.st_atim);
            info.last_write_time = timespec_to_ft(st.st_mtim);
            info.file_size = (uint64_t)st.st_size;
            uint32_t cur_rec = hdr[6], old_rec = hdr[7];
            if (cur_rec >= old_rec && old_rec >= 1) {
                info.num_records = (uint64_t)(cur_rec - old_rec);
                info.oldest_record = info.num_records ? (uint64_t)old_rec : 0;
            }
        }
        return;
    }
}

DWORD clear_classic_evt_log(const std::u16string &canonical)
{
    std::string path = classic_evt_path(canonical);
    for (int tries = 0; tries < 8; tries++) {
        tt::ScopedFlockFd lk(open_eintr(path.c_str(), O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        if (lk.fd() < 0) {
            if (errno == ENOENT) return ERROR_SUCCESS;
            return ERROR_ACCESS_DENIED;
        }
        if (lk.lock(LOCK_EX) != 0) return ERROR_ACCESS_DENIED;
        struct stat st = {}, ps = {};
        if (fstat(lk.fd(), &st) != 0 || !S_ISREG(st.st_mode)) return ERROR_ACCESS_DENIED;
        if (lstat(path.c_str(), &ps) != 0 || st.st_ino != ps.st_ino || st.st_dev != ps.st_dev) continue;
        uint32_t hdr[12] = {};
        if (st.st_size >= 88 && pread_all(lk.fd(), hdr, sizeof(hdr), 0) &&
            hdr[0] == 48 && hdr[1] == 0x654c664cu && hdr[11] == 48) {
            uint32_t cur_rec = hdr[6] >= 1 ? hdr[6] : 1u;
            hdr[4] = 48; /* StartOffset */
            hdr[5] = 48; /* EndOffset */
            hdr[6] = cur_rec;
            hdr[7] = cur_rec; /* OldestRecordNumber */
            uint32_t eof[10] = { 40, 0x11111111u, 0x22222222u, 0x33333333u, 0x44444444u,
                                 48, 48, cur_rec, cur_rec, 40 };
            bool ok = pwrite_all(lk.fd(), hdr, sizeof(hdr), 0) &&
                      pwrite_all(lk.fd(), eof, sizeof(eof), 48);
            if (ok) {
                int tr;
                do { tr = ftruncate(lk.fd(), 88); } while (tr < 0 && errno == EINTR);
                ok = (tr == 0) && tt_fd_sync(lk.fd(), false) == 0;
            }
            return ok ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
        }
        return ERROR_SUCCESS;
    }
    return ERROR_ACCESS_DENIED;
}

/* ------------------------------------------------------------------ Handle table & objects */

enum class EvtKind {
    Session,
    ChannelEnum,
    ChannelConfig,
    Log,
    Query,
    Subscription,
    RenderContext,
    Bookmark,
    PublisherEnum,
    PublisherMetadata,
    EventMetadataEnum,
    EventMetadata,
    ObjectArray,
    Event,
};

struct EvtEventData {
    std::u16string provider_name;
    GUID provider_guid = {};
    bool has_provider_guid = false;
    uint16_t event_id = 0;
    uint16_t qualifiers = 0;
    uint8_t level = 4;
    uint16_t task = 0;
    uint8_t opcode = 0;
    uint64_t keywords = 0;
    uint64_t time_created = 0;
    uint64_t record_id = 0;
    uint32_t process_id = 0;
    uint32_t thread_id = 0;
    std::u16string channel;
    std::u16string computer;
    uint8_t version = 0;
    std::vector<std::pair<std::u16string, std::u16string>> event_data;
    std::u16string xml;
};

std::u16string format_filetime_iso8601(uint64_t ft)
{
    uint64_t unix_sec = 0;
    uint32_t sub_100ns = 0;
    if (ft >= TT_FT_EPOCH_100NS) {
        uint64_t rem = ft - TT_FT_EPOCH_100NS;
        unix_sec = rem / TT_FT_TICKS_PER_SEC;
        sub_100ns = (uint32_t)(rem % TT_FT_TICKS_PER_SEC);
    }
    int64_t days = (int64_t)(unix_sec / 86400ULL);
    uint32_t sod = (uint32_t)(unix_sec % 86400ULL);
    int64_t y = 1970; int m = 1, d = 1;
    tt_civil_from_days(days, &y, &m, &d);
    char buf[64];
    snprintf(buf, sizeof buf, "%04lld-%02d-%02dT%02u:%02u:%02u.%07uZ",
             (long long)y, m, d,
             (unsigned)(sod / 3600u), (unsigned)((sod % 3600u) / 60u), (unsigned)(sod % 60u),
             (unsigned)sub_100ns);
    return ascii_to_u16(buf);
}

bool build_event_xml(const EvtEventData &ev, std::u16string &xml)
{
    xml.clear();
    char b_eid[96], b_mid[160], b_exec[128];
    int n_eid = ev.qualifiers
        ? snprintf(b_eid, sizeof b_eid, "<EventID Qualifiers='%u'>%u</EventID>", (unsigned)ev.qualifiers, (unsigned)ev.event_id)
        : snprintf(b_eid, sizeof b_eid, "<EventID>%u</EventID>", (unsigned)ev.event_id);
    int n_mid = snprintf(b_mid, sizeof b_mid, "<Version>%u</Version><Level>%u</Level><Task>%u</Task><Opcode>%u</Opcode>"
                                              "<Keywords>0x%llx</Keywords>",
                         (unsigned)ev.version, (unsigned)ev.level, (unsigned)ev.task, (unsigned)ev.opcode,
                         (unsigned long long)ev.keywords);
    std::u16string ts = format_filetime_iso8601(ev.time_created);
    int n_exec = snprintf(b_exec, sizeof b_exec, "<EventRecordID>%llu</EventRecordID>"
                                                 "<Execution ProcessID='%u' ThreadID='%u'/>",
                          (unsigned long long)ev.record_id,
                          (unsigned)ev.process_id, (unsigned)ev.thread_id);
    if (n_eid < 0 || n_mid < 0 || n_exec < 0) return false;
    size_t l_prov = 0, l_chan = 0, l_comp = 0;
    if (!xml_escaped_len_u16(ev.provider_name, &l_prov) ||
        !xml_escaped_len_u16(ev.channel, &l_chan) ||
        !xml_escaped_len_u16(ev.computer, &l_comp))
        return false;

    static constexpr char16_t kHead[] = u"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='";
    static constexpr char16_t kProvEnd[] = u"'/>";
    static constexpr char16_t kTimeBeg[] = u"<TimeCreated SystemTime='";
    static constexpr char16_t kTimeEnd[] = u"'/>";
    static constexpr char16_t kChanBeg[] = u"<Channel>";
    static constexpr char16_t kChanEnd[] = u"</Channel><Computer>";
    static constexpr char16_t kEndSys[] = u"</Computer></System>";
    static constexpr char16_t kEmptyData[] = u"<EventData/></Event>";
    static constexpr char16_t kDataOpen[] = u"<EventData>";
    static constexpr char16_t kDataClose[] = u"</EventData></Event>";

    size_t ed_len = ev.event_data.empty() ? (sizeof(kEmptyData) / 2 - 1) : ((sizeof(kDataOpen) / 2 - 1) + (sizeof(kDataClose) / 2 - 1));
    for (const auto &kv : ev.event_data) {
        size_t ln = 0, lv = 0;
        if (!xml_escaped_len_u16(kv.first, &ln) || !xml_escaped_len_u16(kv.second, &lv)) return false;
        size_t item = kv.first.empty() ? 13u /* <Data></Data> */ : 21u /* <Data Name=''></Data> */;
        if (!tt::checked_add(ed_len, item, &ed_len) ||
            !tt::checked_add(ed_len, ln, &ed_len) ||
            !tt::checked_add(ed_len, lv, &ed_len))
            return false;
    }

    size_t total = (sizeof(kHead) / 2 - 1) + (sizeof(kProvEnd) / 2 - 1) +
                   (sizeof(kTimeBeg) / 2 - 1) + (sizeof(kTimeEnd) / 2 - 1) +
                   (sizeof(kChanBeg) / 2 - 1) + (sizeof(kChanEnd) / 2 - 1) +
                   (sizeof(kEndSys) / 2 - 1) + (size_t)n_eid + (size_t)n_mid + ts.size() + (size_t)n_exec;
    if (!tt::checked_add(total, ed_len, &total) ||
        !tt::checked_add(total, l_prov, &total) ||
        !tt::checked_add(total, l_chan, &total) ||
        !tt::checked_add(total, l_comp, &total) ||
        !tt::try_str_reserve(xml, total))
        return false;

    auto append_ascii = [&](const char *s, size_t n) {
        for (size_t i = 0; i < n; i++) xml.push_back((char16_t)(unsigned char)s[i]);
    };
    xml += kHead;
    append_xml_escaped_u16(xml, ev.provider_name);
    xml += kProvEnd;
    append_ascii(b_eid, (size_t)n_eid);
    append_ascii(b_mid, (size_t)n_mid);
    xml += kTimeBeg;
    xml += ts;
    xml += kTimeEnd;
    append_ascii(b_exec, (size_t)n_exec);
    xml += kChanBeg;
    append_xml_escaped_u16(xml, ev.channel);
    xml += kChanEnd;
    append_xml_escaped_u16(xml, ev.computer);
    xml += kEndSys;
    if (ev.event_data.empty()) {
        xml += kEmptyData;
    } else {
        xml += kDataOpen;
        for (const auto &kv : ev.event_data) {
            if (kv.first.empty()) {
                xml += u"<Data>";
            } else {
                xml += u"<Data Name='";
                append_xml_escaped_u16(xml, kv.first);
                xml += u"'>";
            }
            append_xml_escaped_u16(xml, kv.second);
            xml += u"</Data>";
        }
        xml += kDataClose;
    }
    return true;
}

/* ------------------------------------------------------------------ XML parsing & XPath predicate evaluator */

bool parse_u64_u16(const std::u16string &s, uint64_t *out)
{
    std::u16string t = trim_u16(s);
    if (t.empty()) return false;
    int base = 10;
    size_t i = 0;
    if (t.size() > 2 && t[0] == u'0' && (t[1] == u'x' || t[1] == u'X')) { base = 16; i = 2; }
    if (i >= t.size()) return false;
    uint64_t v = 0;
    for (; i < t.size(); i++) {
        char16_t c = t[i];
        uint64_t d = 0;
        if (c >= u'0' && c <= u'9') d = (uint64_t)(c - u'0');
        else if (base == 16 && c >= u'a' && c <= u'f') d = (uint64_t)(c - u'a' + 10);
        else if (base == 16 && c >= u'A' && c <= u'F') d = (uint64_t)(c - u'A' + 10);
        else return false;
        if (v > (UINT64_MAX - d) / (uint64_t)base) return false;
        v = v * (uint64_t)base + d;
    }
    *out = v;
    return true;
}

bool parse_iso8601_ft(const std::u16string &s, uint64_t *out)
{
    std::u16string t = trim_u16(s);
    if (t.size() < 19) return false;
    auto rd = [&](size_t pos, size_t len, int *dst) -> bool {
        if (pos + len > t.size()) return false;
        int v = 0;
        for (size_t k = 0; k < len; k++) {
            char16_t c = t[pos + k];
            if (c < u'0' || c > u'9') return false;
            v = v * 10 + (int)(c - u'0');
        }
        *dst = v;
        return true;
    };
    int Y = 0, M = 0, D = 0, h = 0, m = 0, sec = 0;
    if (!rd(0, 4, &Y) || t[4] != u'-' || !rd(5, 2, &M) || t[7] != u'-' || !rd(8, 2, &D) ||
        (t[10] != u'T' && t[10] != u't' && t[10] != u' ') ||
        !rd(11, 2, &h) || t[13] != u':' || !rd(14, 2, &m) || t[16] != u':' || !rd(17, 2, &sec))
        return false;
    if (M < 1 || M > 12 || D < 1 || D > 31 || h > 23 || m > 59 || sec > 59) return false;
    uint32_t frac = 0;
    size_t pos = 19;
    if (pos < t.size() && t[pos] == u'.') {
        pos++;
        uint32_t scale = 1000000u;
        while (pos < t.size() && t[pos] >= u'0' && t[pos] <= u'9') {
            if (scale) { frac += (uint32_t)(t[pos] - u'0') * scale; scale /= 10u; }
            pos++;
        }
    }
    int64_t days = tt_days_from_civil(Y, (unsigned)M, (unsigned)D);
    int64_t unix_sec = days * 86400LL + (int64_t)h * 3600LL + (int64_t)m * 60LL + (int64_t)sec;
    if (unix_sec < -TT_FT_EPOCH_SEC || unix_sec > TT_FT_MAX_UNIX_SEC) return false;
    uint64_t base = tt_unix_sec_to_ft100(unix_sec);
    if (base > UINT64_MAX - frac) return false;
    *out = base + frac;
    return true;
}

std::u16string xml_unescape_u16(const std::u16string &s)
{
    if (s.find(u'&') == std::u16string::npos) return s;
    std::u16string out;
    if (!tt::try_str_reserve(out, s.size())) return s;
    for (size_t i = 0; i < s.size();) {
        if (s[i] == u'&') {
            size_t semi = s.find(u';', i + 1);
            if (semi != std::u16string::npos && semi - i <= 12) {
                std::u16string ent = s.substr(i + 1, semi - i - 1);
                if (ent == u"lt") { out.push_back(u'<'); i = semi + 1; continue; }
                if (ent == u"gt") { out.push_back(u'>'); i = semi + 1; continue; }
                if (ent == u"amp") { out.push_back(u'&'); i = semi + 1; continue; }
                if (ent == u"apos") { out.push_back(u'\''); i = semi + 1; continue; }
                if (ent == u"quot") { out.push_back(u'"'); i = semi + 1; continue; }
                if (ent.size() >= 2 && ent[0] == u'#') {
                    bool hex = (ent[1] == u'x' || ent[1] == u'X');
                    size_t k = hex ? 2 : 1;
                    uint32_t cp = 0;
                    bool ok = (k < ent.size());
                    for (; k < ent.size() && ok; k++) {
                        char16_t c = ent[k];
                        uint32_t d = 0;
                        if (c >= u'0' && c <= u'9') d = (uint32_t)(c - u'0');
                        else if (hex && c >= u'a' && c <= u'f') d = (uint32_t)(c - u'a' + 10);
                        else if (hex && c >= u'A' && c <= u'F') d = (uint32_t)(c - u'A' + 10);
                        else { ok = false; break; }
                        cp = cp * (hex ? 16u : 10u) + d;
                        if (cp > 0x10FFFFu) { ok = false; break; }
                    }
                    if (ok && cp > 0) {
                        if (cp <= 0xFFFFu) out.push_back((char16_t)cp);
                        else {
                            cp -= 0x10000u;
                            out.push_back((char16_t)(0xD800u | (cp >> 10)));
                            out.push_back((char16_t)(0xDC00u | (cp & 0x3FFu)));
                        }
                        i = semi + 1;
                        continue;
                    }
                }
            }
        }
        out.push_back(s[i++]);
    }
    return out;
}

bool parse_event_xml_record(const std::u16string &xml, EvtEventData &ev)
{
    ev = EvtEventData{};
    ev.xml = xml;
    size_t pos = 0;
    auto next_tag = [&](std::u16string &tag, std::u16string &name, bool &closing, bool &self_close, size_t &after) -> bool {
        size_t lt = xml.find(u'<', pos);
        if (lt == std::u16string::npos) return false;
        size_t gt = lt + 1;
        char16_t q = 0;
        while (gt < xml.size()) {
            if (q) { if (xml[gt] == q) q = 0; }
            else if (xml[gt] == u'\'' || xml[gt] == u'"') q = xml[gt];
            else if (xml[gt] == u'>') break;
            gt++;
        }
        if (gt >= xml.size()) return false;
        tag = xml.substr(lt + 1, gt - lt - 1);
        after = gt + 1;
        pos = after;
        closing = !tag.empty() && tag[0] == u'/';
        self_close = !closing && !tag.empty() && tag.back() == u'/';
        size_t ns = closing ? 1 : 0, ne = ns;
        while (ne < tag.size() && tag[ne] != u' ' && tag[ne] != u'\t' && tag[ne] != u'\r' && tag[ne] != u'\n' && tag[ne] != u'/') ne++;
        name = tag.substr(ns, ne - ns);
        return true;
    };
    auto read_text_until = [&](const std::u16string &end_tag) -> std::u16string {
        size_t p = pos;
        std::u16string close_pat = u"</" + end_tag + u">";
        size_t cpos = xml.find(close_pat, p);
        if (cpos == std::u16string::npos) return {};
        std::u16string txt = xml_unescape_u16(xml.substr(p, cpos - p));
        pos = cpos + close_pat.size();
        return txt;
    };
    bool saw_event = false;
    std::u16string tag, name;
    bool closing = false, self_close = false;
    size_t after = 0;
    while (next_tag(tag, name, closing, self_close, after)) {
        if (closing) continue;
        if (eq_ci(name, u"Event")) { saw_event = true; continue; }
        if (eq_ci(name, u"Provider")) {
            std::u16string v;
            if (extract_tag_attr(tag, u"Name", v)) ev.provider_name = xml_unescape_u16(v);
            continue;
        }
        if (eq_ci(name, u"TimeCreated")) {
            std::u16string v;
            uint64_t ft = 0;
            if (extract_tag_attr(tag, u"SystemTime", v) && parse_iso8601_ft(xml_unescape_u16(v), &ft)) ev.time_created = ft;
            continue;
        }
        if (eq_ci(name, u"Execution")) {
            std::u16string v;
            uint64_t n = 0;
            if (extract_tag_attr(tag, u"ProcessID", v) && parse_u64_u16(v, &n)) ev.process_id = (uint32_t)n;
            if (extract_tag_attr(tag, u"ThreadID", v) && parse_u64_u16(v, &n)) ev.thread_id = (uint32_t)n;
            continue;
        }
        if (self_close) continue;
        if (eq_ci(name, u"EventID")) {
            std::u16string qv; uint64_t n = 0;
            if (extract_tag_attr(tag, u"Qualifiers", qv) && parse_u64_u16(qv, &n)) ev.qualifiers = (uint16_t)n;
            if (parse_u64_u16(read_text_until(name), &n)) ev.event_id = (uint16_t)n;
        } else if (eq_ci(name, u"Version")) {
            uint64_t n = 0; if (parse_u64_u16(read_text_until(name), &n)) ev.version = (uint8_t)n;
        } else if (eq_ci(name, u"Level")) {
            uint64_t n = 0; if (parse_u64_u16(read_text_until(name), &n)) ev.level = (uint8_t)n;
        } else if (eq_ci(name, u"Task")) {
            uint64_t n = 0; if (parse_u64_u16(read_text_until(name), &n)) ev.task = (uint16_t)n;
        } else if (eq_ci(name, u"Opcode")) {
            uint64_t n = 0; if (parse_u64_u16(read_text_until(name), &n)) ev.opcode = (uint8_t)n;
        } else if (eq_ci(name, u"Keywords")) {
            uint64_t n = 0; if (parse_u64_u16(read_text_until(name), &n)) ev.keywords = n;
        } else if (eq_ci(name, u"EventRecordID")) {
            uint64_t n = 0; if (parse_u64_u16(read_text_until(name), &n)) ev.record_id = n;
        } else if (eq_ci(name, u"Channel")) {
            ev.channel = read_text_until(name);
        } else if (eq_ci(name, u"Computer")) {
            ev.computer = read_text_until(name);
        } else if (eq_ci(name, u"Data")) {
            std::u16string dname;
            if (extract_tag_attr(tag, u"Name", dname)) dname = xml_unescape_u16(dname);
            std::u16string dval = read_text_until(name);
            if (tt::try_vec_grow(ev.event_data, ev.event_data.size() + 1u))
                ev.event_data.emplace_back(std::move(dname), std::move(dval));
        }
    }
    if (!ev.time_created) ev.time_created = tt_kuser_system_time();
    return saw_event;
}

struct XPathVal {
    bool ok = false;
    bool is_num = false;
    uint64_t num = 0;
    std::vector<std::u16string> strs;
    bool is_time = false;
};

struct XPathEval {
    const std::u16string &src;
    const EvtEventData &ev;
    size_t pos = 0;
    bool err = false;

    void skip_ws()
    {
        while (pos < src.size() && (src[pos] == u' ' || src[pos] == u'\t' || src[pos] == u'\r' || src[pos] == u'\n')) pos++;
    }
    bool peek_kw(const char16_t *kw)
    {
        skip_ws();
        size_t klen = 0; while (kw[klen]) klen++;
        if (pos + klen > src.size()) return false;
        for (size_t i = 0; i < klen; i++) {
            char16_t a = src[pos + i], b = kw[i];
            if (a >= u'A' && a <= u'Z') a = (char16_t)(a - u'A' + u'a');
            if (b >= u'A' && b <= u'Z') b = (char16_t)(b - u'A' + u'a');
            if (a != b) return false;
        }
        if (pos + klen < src.size()) {
            char16_t nx = src[pos + klen];
            if ((nx >= u'a' && nx <= u'z') || (nx >= u'A' && nx <= u'Z') || (nx >= u'0' && nx <= u'9') || nx == u'_')
                return false;
        }
        return true;
    }
    bool take_kw(const char16_t *kw)
    {
        if (!peek_kw(kw)) return false;
        size_t klen = 0; while (kw[klen]) klen++;
        pos += klen;
        return true;
    }
    bool take_ch(char16_t c)
    {
        skip_ws();
        if (pos < src.size() && src[pos] == c) { pos++; return true; }
        return false;
    }
    std::u16string read_ident()
    {
        skip_ws();
        size_t s = pos;
        while (pos < src.size()) {
            char16_t c = src[pos];
            if ((c >= u'a' && c <= u'z') || (c >= u'A' && c <= u'Z') ||
                (c >= u'0' && c <= u'9') || c == u'_' || c == u'-' || c == u':') pos++;
            else break;
        }
        return src.substr(s, pos - s);
    }
    bool read_string(std::u16string &out)
    {
        skip_ws();
        if (pos >= src.size() || (src[pos] != u'\'' && src[pos] != u'"')) return false;
        char16_t q = src[pos++];
        size_t s = pos;
        while (pos < src.size() && src[pos] != q) pos++;
        if (pos >= src.size()) { err = true; return false; }
        out = src.substr(s, pos - s);
        pos++;
        return true;
    }
    bool read_number(uint64_t *out)
    {
        skip_ws();
        size_t s = pos;
        if (pos + 2 <= src.size() && src[pos] == u'0' && (src[pos + 1] == u'x' || src[pos + 1] == u'X')) {
            pos += 2;
            while (pos < src.size() && ((src[pos] >= u'0' && src[pos] <= u'9') ||
                   (src[pos] >= u'a' && src[pos] <= u'f') || (src[pos] >= u'A' && src[pos] <= u'F'))) pos++;
        } else {
            while (pos < src.size() && src[pos] >= u'0' && src[pos] <= u'9') pos++;
        }
        if (pos == s) return false;
        return parse_u64_u16(src.substr(s, pos - s), out);
    }

    static bool cmp_u64(uint64_t a, uint64_t b, int op)
    {
        switch (op) {
        case 0: return a == b;
        case 1: return a != b;
        case 2: return a < b;
        case 3: return a <= b;
        case 4: return a > b;
        case 5: return a >= b;
        default: return false;
        }
    }
    static bool cmp_str(const std::u16string &a, const std::u16string &b, int op)
    {
        int c = 0;
        size_t n = a.size() < b.size() ? a.size() : b.size();
        for (size_t i = 0; i < n; i++) {
            char16_t ca = a[i], cb = b[i];
            if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca - u'A' + u'a');
            if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb - u'A' + u'a');
            if (ca != cb) { c = ca < cb ? -1 : 1; break; }
        }
        if (!c && a.size() != b.size()) c = a.size() < b.size() ? -1 : 1;
        switch (op) {
        case 0: return c == 0;
        case 1: return c != 0;
        case 2: return c < 0;
        case 3: return c <= 0;
        case 4: return c > 0;
        case 5: return c >= 0;
        default: return false;
        }
    }

    XPathVal resolve_field(const std::u16string &ctx, const std::u16string &path, const std::u16string &data_name, bool has_data_name)
    {
        XPathVal v;
        std::u16string full = path;
        if (!ctx.empty() && !path.empty() && path[0] != u'/') {
            if (!eq_ci(path, u"System") && !eq_ci(path, u"EventData") &&
                path.find(u"System/") != 0 && path.find(u"EventData/") != 0 &&
                path.find(u"Event/") != 0) {
                full = ctx + u"/" + path;
            }
        }
        size_t sl_off = full.find_first_not_of(u'/');
        if (sl_off == std::u16string::npos) full.clear();
        else if (sl_off) full.erase(0, sl_off);
        if (full.size() >= 6 && eq_ci(full.substr(0, 6), u"Event/")) full.erase(0, 6);
        if (full.size() >= 2 && full[0] == u'*' && full[1] == u'/') full.erase(0, 2);

        auto num_val = [&](uint64_t n) { v.ok = true; v.is_num = true; v.num = n; return v; };
        auto str_val = [&](const std::u16string &s) { v.ok = true; v.strs.push_back(s); return v; };

        if (eq_ci(full, u"System/EventID") || eq_ci(full, u"EventID")) return num_val(ev.event_id);
        if (eq_ci(full, u"System/EventID/@Qualifiers") || eq_ci(full, u"EventID/@Qualifiers")) return num_val(ev.qualifiers);
        if (eq_ci(full, u"System/Level") || eq_ci(full, u"Level")) return num_val(ev.level);
        if (eq_ci(full, u"System/Task") || eq_ci(full, u"Task")) return num_val(ev.task);
        if (eq_ci(full, u"System/Opcode") || eq_ci(full, u"Opcode")) return num_val(ev.opcode);
        if (eq_ci(full, u"System/Version") || eq_ci(full, u"Version")) return num_val(ev.version);
        if (eq_ci(full, u"System/Keywords") || eq_ci(full, u"Keywords")) return num_val(ev.keywords);
        if (eq_ci(full, u"System/EventRecordID") || eq_ci(full, u"EventRecordID")) return num_val(ev.record_id);
        if (eq_ci(full, u"System/Execution/@ProcessID") || eq_ci(full, u"Execution/@ProcessID") || eq_ci(full, u"System/Execution/@ProcessId"))
            return num_val(ev.process_id);
        if (eq_ci(full, u"System/Execution/@ThreadID") || eq_ci(full, u"Execution/@ThreadID") || eq_ci(full, u"System/Execution/@ThreadId"))
            return num_val(ev.thread_id);
        if (eq_ci(full, u"System/Provider/@Name") || eq_ci(full, u"Provider/@Name")) return str_val(ev.provider_name);
        if (eq_ci(full, u"System/Provider/@Guid") || eq_ci(full, u"Provider/@Guid")) {
            char gbuf[40];
            tt_guid_format_a(ev.provider_guid, gbuf, sizeof gbuf, true, false);
            return str_val(ascii_to_u16(gbuf));
        }
        if (eq_ci(full, u"System/Channel") || eq_ci(full, u"Channel")) return str_val(ev.channel);
        if (eq_ci(full, u"System/Computer") || eq_ci(full, u"Computer")) return str_val(ev.computer);
        if (eq_ci(full, u"System/TimeCreated/@SystemTime") || eq_ci(full, u"TimeCreated/@SystemTime")) {
            v.ok = true;
            v.is_time = true;
            v.num = ev.time_created;
            v.strs.push_back(format_filetime_iso8601(ev.time_created));
            return v;
        }
        if (eq_ci(full, u"EventData/Data") || eq_ci(full, u"Data")) {
            v.ok = true;
            for (const auto &kv : ev.event_data) {
                if (!has_data_name || eq_ci(kv.first, data_name)) v.strs.push_back(kv.second);
            }
            return v;
        }
        return v;
    }

    int take_cmp_op()
    {
        skip_ws();
        if (pos + 1 < src.size()) {
            if (src[pos] == u'!' && src[pos + 1] == u'=') { pos += 2; return 1; }
            if (src[pos] == u'<' && src[pos + 1] == u'=') { pos += 2; return 3; }
            if (src[pos] == u'>' && src[pos + 1] == u'=') { pos += 2; return 5; }
        }
        if (pos < src.size()) {
            if (src[pos] == u'=') { pos++; return 0; }
            if (src[pos] == u'<') { pos++; return 2; }
            if (src[pos] == u'>') { pos++; return 4; }
        }
        return -1;
    }

    bool eval_val(const std::u16string &ctx, XPathVal &out)
    {
        if (tt_stack_ends(16384)) { err = true; return false; }
        skip_ws();
        std::u16string s;
        if (read_string(s)) { out.ok = true; out.strs.push_back(s); return true; }
        uint64_t num = 0;
        if (read_number(&num)) { out.ok = true; out.is_num = true; out.num = num; return true; }
        if (peek_kw(u"band")) {
            take_kw(u"band");
            if (!take_ch(u'(')) { err = true; return false; }
            XPathVal a, b;
            if (!eval_val(ctx, a) || !take_ch(u',') || !eval_val(ctx, b) || !take_ch(u')')) { err = true; return false; }
            out.ok = true; out.is_num = true;
            out.num = (a.is_num && b.is_num) ? (a.num & b.num) : 0;
            return true;
        }
        if (peek_kw(u"timediff")) {
            take_kw(u"timediff");
            if (!take_ch(u'(')) { err = true; return false; }
            XPathVal a;
            if (!eval_val(ctx, a) || !take_ch(u')')) { err = true; return false; }
            uint64_t now = tt_kuser_system_time();
            uint64_t diff_ms = (a.is_time && now >= a.num) ? ((now - a.num) / 10000ULL) : 0ULL;
            out.ok = true; out.is_num = true; out.num = diff_ms;
            return true;
        }
        /* Path expression */
        std::u16string path;
        std::u16string dname;
        bool has_dname = false;
        while (pos < src.size()) {
            skip_ws();
            if (pos < src.size() && src[pos] == u'@') {
                if (!path.empty() && path.back() != u'/') path.push_back(u'/');
                path.push_back(u'@');
                pos++;
                path += read_ident();
            } else {
                std::u16string id = read_ident();
                if (id.empty()) break;
                if (!path.empty() && path.back() != u'/') path.push_back(u'/');
                path += id;
            }
            /* Handle Data[@Name='foo'] selector inline on a value path */
            skip_ws();
            if (pos < src.size() && src[pos] == u'[' && (eq_ci(path, u"Data") || eq_ci(path, u"EventData/Data"))) {
                size_t saved = pos;
                pos++;
                skip_ws();
                if (pos < src.size() && src[pos] == u'@') {
                    pos++;
                    std::u16string an = read_ident();
                    if (eq_ci(an, u"Name") && take_ch(u'=')) {
                        std::u16string av;
                        if (read_string(av) && take_ch(u']')) {
                            dname = av; has_dname = true;
                        } else pos = saved;
                    } else pos = saved;
                } else pos = saved;
            }
            skip_ws();
            if (pos < src.size() && src[pos] == u'/') { pos++; continue; }
            break;
        }
        if (path.empty()) return false;
        out = resolve_field(ctx, path, dname, has_dname);
        return true;
    }

    bool compare_vals(const XPathVal &lhs, const XPathVal &rhs, int op)
    {
        if (!lhs.ok || !rhs.ok) return false;
        if (lhs.is_time || rhs.is_time) {
            uint64_t a = lhs.is_time ? lhs.num : 0;
            uint64_t b = rhs.is_time ? rhs.num : 0;
            if (!lhs.is_time && !lhs.strs.empty() && !parse_iso8601_ft(lhs.strs[0], &a)) return false;
            if (!rhs.is_time && !rhs.strs.empty() && !parse_iso8601_ft(rhs.strs[0], &b)) return false;
            return cmp_u64(a, b, op);
        }
        if (lhs.is_num && rhs.is_num) return cmp_u64(lhs.num, rhs.num, op);
        if (lhs.is_num && !rhs.strs.empty()) {
            uint64_t b = 0;
            if (parse_u64_u16(rhs.strs[0], &b)) return cmp_u64(lhs.num, b, op);
        }
        if (rhs.is_num && !lhs.strs.empty()) {
            uint64_t a = 0;
            if (parse_u64_u16(lhs.strs[0], &a)) return cmp_u64(a, rhs.num, op);
        }
        /* XPath existential comparison across string node-sets */
        for (const auto &a : lhs.strs) {
            for (const auto &b : rhs.strs) {
                if (cmp_str(a, b, op)) return true;
            }
        }
        return false;
    }

    bool eval_or(const std::u16string &ctx)
    {
        if (tt_stack_ends(16384)) { err = true; return false; }
        bool v = eval_and(ctx);
        while (!err && take_kw(u"or")) {
            bool r = eval_and(ctx);
            v = v || r;
        }
        return v;
    }

    bool eval_and(const std::u16string &ctx)
    {
        if (tt_stack_ends(16384)) { err = true; return false; }
        bool v = eval_not(ctx);
        while (!err && take_kw(u"and")) {
            bool r = eval_not(ctx);
            v = v && r;
        }
        return v;
    }

    bool eval_not(const std::u16string &ctx)
    {
        if (tt_stack_ends(16384)) { err = true; return false; }
        if (take_kw(u"not")) {
            if (!take_ch(u'(')) { err = true; return false; }
            bool v = eval_or(ctx);
            if (!take_ch(u')')) { err = true; return false; }
            return !v;
        }
        return eval_primary(ctx);
    }

    bool eval_primary(const std::u16string &ctx)
    {
        if (tt_stack_ends(16384)) { err = true; return false; }
        skip_ws();
        if (take_ch(u'(')) {
            bool v = eval_or(ctx);
            if (!take_ch(u')')) { err = true; return false; }
            return v;
        }
        /* Look ahead for sub-context predicate: Element[inner_expr] (except Data[@Name='...']=...) */
        size_t saved = pos;
        std::u16string sub_el = read_ident();
        skip_ws();
        if (!sub_el.empty() && pos < src.size() && src[pos] == u'[' && !eq_ci(sub_el, u"Data")) {
            std::u16string next_ctx = ctx.empty() ? sub_el : (ctx + u"/" + sub_el);
            bool ok = true;
            while (pos < src.size() && src[pos] == u'[') {
                pos++;
                bool sub_ok = eval_or(next_ctx);
                if (!take_ch(u']')) { err = true; return false; }
                ok = ok && sub_ok;
                skip_ws();
            }
            return ok;
        }
        pos = saved;

        XPathVal lhs;
        if (!eval_val(ctx, lhs)) { err = true; return false; }
        int op = take_cmp_op();
        if (op < 0) {
            if (!lhs.ok) return false;
            if (lhs.is_num) return lhs.num != 0;
            return !lhs.strs.empty() && !lhs.strs[0].empty();
        }
        XPathVal rhs;
        if (!eval_val(ctx, rhs)) { err = true; return false; }
        return compare_vals(lhs, rhs, op);
    }

    bool eval_top()
    {
        skip_ws();
        while (pos < src.size() && src[pos] == u'/') pos++;
        std::u16string root_ctx;
        if (pos < src.size() && src[pos] == u'*') {
            pos++;
        } else {
            std::u16string id = read_ident();
            if (!eq_ci(id, u"Event")) root_ctx = id;
        }
        bool ok = true;
        for (;;) {
            skip_ws();
            if (pos < src.size() && src[pos] == u'/') {
                pos++;
                std::u16string seg = read_ident();
                if (!seg.empty()) root_ctx = root_ctx.empty() ? seg : (root_ctx + u"/" + seg);
                continue;
            }
            if (pos < src.size() && src[pos] == u'[') {
                pos++;
                bool p_ok = eval_or(root_ctx);
                if (!take_ch(u']')) { err = true; return false; }
                ok = ok && p_ok;
                continue;
            }
            break;
        }
        return !err && ok;
    }
};

bool xpath_matches_event(const std::u16string &query, const EvtEventData &ev)
{
    std::u16string qt = trim_u16(query);
    if (qt.empty() || qt == u"*") return true;
    if (qt.front() == u'<') {
        /* Structured <QueryList>: match any <Select> unless matched by a <Suppress> */
        bool any_select = false, matched = false;
        size_t pos = 0;
        while ((pos = qt.find(u"<Select", pos)) != std::u16string::npos) {
            size_t gt = qt.find(u'>', pos);
            size_t end = (gt != std::u16string::npos) ? qt.find(u"</Select>", gt + 1) : std::u16string::npos;
            if (end == std::u16string::npos) break;
            any_select = true;
            std::u16string expr = trim_u16(xml_unescape_u16(qt.substr(gt + 1, end - gt - 1)));
            if (expr.empty() || expr == u"*") { matched = true; }
            else { XPathEval evl{ expr, ev }; if (evl.eval_top()) matched = true; }
            pos = end + 9;
        }
        if (any_select && !matched) return false;
        pos = 0;
        while ((pos = qt.find(u"<Suppress", pos)) != std::u16string::npos) {
            size_t gt = qt.find(u'>', pos);
            size_t end = (gt != std::u16string::npos) ? qt.find(u"</Suppress>", gt + 1) : std::u16string::npos;
            if (end == std::u16string::npos) break;
            std::u16string expr = trim_u16(xml_unescape_u16(qt.substr(gt + 1, end - gt - 1)));
            XPathEval evl{ expr, ev };
            if (!expr.empty() && evl.eval_top()) return false;
            pos = end + 11;
        }
        return true;
    }
    XPathEval evl{ qt, ev };
    return evl.eval_top();
}

/* Local EVTX XML record persistence (appended after the 4096-byte ElfFile header) */
constexpr uint32_t LOCAL_EVTX_REC_MAGIC = 0x584C4554u; /* "TELX" */

void load_local_evtx_records(const std::u16string &win_path, bool reverse, std::vector<EvtEventData> &out)
{
    std::string u8 = u16_to_utf8(win_path);
    if (u8.empty()) return;
    char *up = tt_win_to_unix(u8.c_str());
    if (!up) return;
    tt::ScopedFlockFd lk(open_eintr(up, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    free(up);
    if (lk.fd() < 0) return;
    (void)lk.lock(LOCK_SH);
    struct stat st = {};
    if (fstat(lk.fd(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 4096) return;
    off_t off = 4096;
    uint64_t seq = 1;
    std::vector<char16_t> buf;
    while (off + 8 <= st.st_size) {
        uint32_t hdr[2] = {};
        if (!pread_all(lk.fd(), hdr, sizeof hdr, off) || hdr[0] != LOCAL_EVTX_REC_MAGIC) break;
        uint32_t nchars = hdr[1];
        size_t nbytes = 0;
        if (!nchars || !tt::checked_mul((size_t)nchars, sizeof(char16_t), &nbytes) ||
            (uint64_t)off + 8ULL + (uint64_t)nbytes > (uint64_t)st.st_size)
            break;
        if (!tt::try_vec_grow(buf, nchars)) break;
        buf.resize(nchars);
        if (!pread_all(lk.fd(), buf.data(), nbytes, off + 8)) break;
        std::u16string xml(buf.data(), nchars);
        EvtEventData ev;
        if (parse_event_xml_record(xml, ev)) {
            if (!ev.record_id) ev.record_id = seq;
            if (tt::try_vec_grow(out, out.size() + 1u)) out.push_back(std::move(ev));
        }
        seq++;
        off += (off_t)(8 + nbytes);
    }
    lk.close();
    if (reverse && out.size() > 1) {
        for (size_t i = 0, j = out.size() - 1; i < j; i++, j--) std::swap(out[i], out[j]);
    }
}

/* Compact MS-EVEN6 Binary XML encoder for EvtIntCreateBinXMLFromCustomXML */
bool encode_custom_xml_to_binxml(const std::u16string &xml, std::vector<uint8_t> &out)
{
    std::u16string t = trim_u16(xml);
    if (t.size() < 3 || t.front() != u'<' || t.back() != u'>') return false;
    out.clear();
    auto push_b = [&](uint8_t b) -> bool {
        if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
        out.push_back(b);
        return true;
    };
    auto push_u16 = [&](uint16_t v) -> bool {
        return push_b((uint8_t)(v & 0xFFu)) && push_b((uint8_t)(v >> 8));
    };
    auto push_u32 = [&](uint32_t v) -> bool {
        return push_u16((uint16_t)(v & 0xFFFFu)) && push_u16((uint16_t)(v >> 16));
    };
    auto push_name = [&](const std::u16string &nm) -> bool {
        if (nm.empty() || nm.size() > 0xFFFFu) return false;
        uint16_t hash = 0;
        for (char16_t c : nm) hash = (uint16_t)(hash * 65599u + (uint16_t)c);
        if (!push_u32(0) || !push_u16(hash) || !push_u16((uint16_t)nm.size())) return false;
        for (char16_t c : nm) if (!push_u16((uint16_t)c)) return false;
        return push_u16(0);
    };
    auto push_wstr_val = [&](const std::u16string &val) -> bool {
        if (val.size() > 0xFFFFu) return false;
        if (!push_b(0x05) || !push_b(0x01) || !push_u16((uint16_t)val.size())) return false;
        for (char16_t c : val) if (!push_u16((uint16_t)c)) return false;
        return true;
    };

    /* BinXML FragmentHeader: Token=0x0F, Major=1, Minor=1, Flags=0 */
    if (!push_b(0x0F) || !push_b(0x01) || !push_b(0x01) || !push_b(0x00)) return false;

    size_t pos = 0;
    std::vector<std::u16string> open_tags;
    auto is_ws = [](char16_t c) { return c == u' ' || c == u'\t' || c == u'\r' || c == u'\n'; };
    while (pos < t.size()) {
        if (t[pos] == u'<') {
            if (pos + 1 < t.size() && (t[pos + 1] == u'?' || t[pos + 1] == u'!')) {
                size_t gt = t.find(u'>', pos + 2);
                if (gt == std::u16string::npos) return false;
                pos = gt + 1;
                continue;
            }
            if (pos + 1 < t.size() && t[pos + 1] == u'/') {
                size_t gt = t.find(u'>', pos + 2);
                if (gt == std::u16string::npos || open_tags.empty()) return false;
                std::u16string cname = trim_u16(t.substr(pos + 2, gt - (pos + 2)));
                if (cname != open_tags.back()) return false;
                open_tags.pop_back();
                if (!push_b(0x04 /* EndElementToken */)) return false;
                pos = gt + 1;
                continue;
            }
            size_t gt = pos + 1;
            char16_t q = 0;
            while (gt < t.size()) {
                if (q) { if (t[gt] == q) q = 0; }
                else if (t[gt] == u'\'' || t[gt] == u'"') q = t[gt];
                else if (t[gt] == u'>') break;
                gt++;
            }
            if (gt >= t.size() || q) return false;
            std::u16string inner = t.substr(pos + 1, gt - pos - 1);
            bool self_close = !inner.empty() && inner.back() == u'/';
            if (self_close) inner.pop_back();
            size_t ne = 0;
            while (ne < inner.size() && !is_ws(inner[ne])) ne++;
            if (ne == 0) return false;
            std::u16string el_name = inner.substr(0, ne);
            /* Parse attributes */
            std::vector<std::pair<std::u16string, std::u16string>> attrs;
            size_t ai = ne;
            while (ai < inner.size()) {
                while (ai < inner.size() && is_ws(inner[ai])) ai++;
                if (ai >= inner.size()) break;
                size_t ks = ai;
                while (ai < inner.size() && inner[ai] != u'=' && !is_ws(inner[ai])) ai++;
                std::u16string aname = inner.substr(ks, ai - ks);
                if (aname.empty()) return false;
                while (ai < inner.size() && is_ws(inner[ai])) ai++;
                if (ai >= inner.size() || inner[ai] != u'=') return false;
                ai++;
                while (ai < inner.size() && is_ws(inner[ai])) ai++;
                if (ai >= inner.size() || (inner[ai] != u'\'' && inner[ai] != u'"')) return false;
                char16_t aq = inner[ai++];
                size_t vs = ai;
                while (ai < inner.size() && inner[ai] != aq) ai++;
                if (ai >= inner.size()) return false;
                if (!tt::try_vec_grow(attrs, attrs.size() + 1u)) return false;
                attrs.emplace_back(std::move(aname), xml_unescape_u16(inner.substr(vs, ai - vs)));
                ai++;
            }
            bool has_attrs = !attrs.empty();
            if (!push_b(has_attrs ? 0x41u : 0x01u) || !push_u16(0xFFFFu /* DependencyID */) ||
                !push_u32(0 /* DataSize placeholder */) || !push_name(el_name))
                return false;
            if (has_attrs) {
                size_t alist_sz_pos = out.size();
                if (!push_u32(0)) return false;
                size_t alist_start = out.size();
                for (size_t k = 0; k < attrs.size(); k++) {
                    bool more = (k + 1 < attrs.size());
                    if (!push_b(more ? 0x46u : 0x06u) || !push_name(attrs[k].first) || !push_wstr_val(attrs[k].second))
                        return false;
                }
                uint32_t alist_bytes = (uint32_t)(out.size() - alist_start);
                memcpy(out.data() + alist_sz_pos, &alist_bytes, 4);
            }
            if (self_close) {
                if (!push_b(0x03 /* CloseEmptyElementToken */)) return false;
            } else {
                if (!push_b(0x02 /* CloseStartElementToken */)) return false;
                if (!tt::try_vec_grow(open_tags, open_tags.size() + 1u)) return false;
                open_tags.push_back(std::move(el_name));
            }
            pos = gt + 1;
        } else {
            size_t lt = t.find(u'<', pos);
            if (lt == std::u16string::npos) return false;
            std::u16string txt = t.substr(pos, lt - pos);
            if (!txt.empty() && !push_wstr_val(txt)) return false;
            pos = lt;
        }
    }
    if (!open_tags.empty()) return false;
    return push_b(0x00 /* EOF */);
}

void load_classic_evt_records(const std::u16string &canonical, bool reverse, std::vector<EvtEventData> &out)
{
    std::string path = classic_evt_path(canonical);
    tt::ScopedFlockFd lk;
    struct stat st = {};
    for (int tries = 0; tries < 8; tries++) {
        lk.reset(open_eintr(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        if (lk.fd() < 0) return;
        if (lk.lock(LOCK_SH) != 0) return;
        struct stat ps = {};
        if (fstat(lk.fd(), &st) != 0 || !S_ISREG(st.st_mode)) return;
        if (lstat(path.c_str(), &ps) != 0 || st.st_ino != ps.st_ino || st.st_dev != ps.st_dev) {
            lk.close();
            continue;
        }
        break;
    }
    int fd = lk.fd();
    if (fd < 0) return;
    if (st.st_size < 88) return;
    uint32_t hdr[12] = {};
    if (!pread_all(fd, hdr, sizeof(hdr), 0) ||
        hdr[0] != 48 || hdr[1] != 0x654c664cu || hdr[11] != 48 ||
        hdr[4] < 48 || hdr[4] > hdr[5] || (uint64_t)hdr[5] > (uint64_t)st.st_size) return;
    uint32_t off = hdr[4], end = hdr[5];
    std::vector<uint8_t> rec_buf;
    while (end - off >= 56) {
        uint32_t rec_hdr[14] = {};
        if (!pread_all(fd, rec_hdr, sizeof(rec_hdr), (off_t)off)) break;
        uint32_t len = rec_hdr[0];
        if (len < 60 || (len & 3u) != 0 || len > end - off || rec_hdr[1] != 0x654c664cu) break;
        if (len > rec_buf.capacity()) {
            std::vector<uint8_t>().swap(rec_buf);
            if (!tt::try_alloc_probe(len)) break;
        }
        rec_buf.resize(len);
        if (!pread_all(fd, rec_buf.data(), len, (off_t)off)) break;
        uint32_t tail_len = 0;
        memcpy(&tail_len, rec_buf.data() + len - 4, 4);
        if (tail_len != len) break;

        EvtEventData ev;
        ev.record_id = rec_hdr[2];
        ev.time_created = tt_unix_sec_to_ft100(rec_hdr[3]);
        uint32_t raw_id = rec_hdr[5];
        ev.event_id = (uint16_t)(raw_id & 0xFFFFu);
        ev.qualifiers = (uint16_t)((raw_id >> 16) & 0xFFFFu);
        uint16_t ev_type = 0, ev_cat = 0;
        memcpy(&ev_type, rec_buf.data() + 24, 2);
        memcpy(&ev_cat, rec_buf.data() + 28, 2);
        ev.task = ev_cat;
        switch (ev_type) {
        case 1: ev.level = 2; break; /* EVENTLOG_ERROR_TYPE */
        case 2: ev.level = 3; break; /* EVENTLOG_WARNING_TYPE */
        default: ev.level = 4; break; /* Information / Audit */
        }
        ev.channel = canonical;

        /* Extract NUL-terminated UTF-16 SourceName and ComputerName starting at offset 56 */
        size_t pos = 56, limit = len - 4;
        auto read_u16z = [&](std::u16string &dst) -> bool {
            size_t start = pos, chars = 0;
            while (pos + 2 <= limit) {
                uint16_t ch = 0;
                memcpy(&ch, rec_buf.data() + pos, 2);
                pos += 2;
                if (ch == 0) break;
                chars++;
            }
            if (!tt::try_str_reset_resize(dst, chars)) return false;
            if (chars) memcpy(dst.data(), rec_buf.data() + start, chars * sizeof(char16_t));
            return true;
        };
        if (!read_u16z(ev.provider_name) || !read_u16z(ev.computer)) break;
        /* Extract classic EventLog insertion strings (NumStrings at +26, StringOffset at +36) into EventData */
        uint16_t num_strings = 0;
        uint32_t str_off = 0;
        memcpy(&num_strings, rec_buf.data() + 26, 2);
        memcpy(&str_off, rec_buf.data() + 36, 4);
        if (num_strings > 0 && str_off >= 56 && str_off < limit) {
            size_t sp = str_off;
            for (uint16_t si = 0; si < num_strings && sp + 2 <= limit; si++) {
                size_t ss = sp, sc = 0;
                while (sp + 2 <= limit) {
                    uint16_t ch = 0;
                    memcpy(&ch, rec_buf.data() + sp, 2);
                    sp += 2;
                    if (ch == 0) break;
                    sc++;
                }
                std::u16string sv;
                if (!tt::try_str_reset_resize(sv, sc)) break;
                if (sc) memcpy(sv.data(), rec_buf.data() + ss, sc * sizeof(char16_t));
                if (!tt::try_vec_grow(ev.event_data, ev.event_data.size() + 1u)) break;
                ev.event_data.emplace_back(std::u16string(), std::move(sv));
            }
        }
        if (!build_event_xml(ev, ev.xml)) break;
        if (!tt::try_vec_grow(out, out.size() + 1u))
            break;
        out.push_back(std::move(ev));
        off += len;
    }
    lk.close();
    if (reverse && out.size() > 1) {
        for (size_t i = 0, j = out.size() - 1; i < j; i++, j--) std::swap(out[i], out[j]);
    }
}

struct EvtObj {
    EvtKind kind;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    bool cancelled = false;

    /* ChannelEnum / PublisherEnum */
    std::vector<std::u16string> items;
    size_t cursor = 0;

    /* ChannelConfig */
    ChannelConfigData ch_cfg;

    /* Log */
    std::u16string log_path;
    bool log_is_file = false;
    LogInfoData log_info;

    /* Query / Subscription */
    std::vector<std::u16string> query_names;
    std::vector<uint32_t> query_statuses;
    std::vector<EvtEventData> events;
    size_t event_pos = 0;
    HANDLE signal_event = nullptr;
    void *cb_context = nullptr;
    evt_subscribe_cb_t callback = nullptr;
    DWORD flags = 0;

    /* RenderContext */
    DWORD rc_flags = 0;
    std::vector<std::u16string> rc_paths;

    /* Bookmark */
    std::u16string bookmark_xml = u"<BookmarkList>\r\n</BookmarkList>";

    /* PublisherMetadata */
    PublisherInfo pub_info;
    DWORD locale = 0;

    /* Event */
    EvtEventData ev_data;

    /* ObjectArray stored properties: key = ((uint64_t)array_index << 32) | prop_id */
    std::unordered_map<uint64_t, evt_variant> obj_array_props;
    std::unordered_map<uint64_t, std::u16string> obj_array_strs;

    explicit EvtObj(EvtKind k) : kind(k) {}
    ~EvtObj() { pthread_mutex_destroy(&lock); }
};

pthread_mutex_t g_evt_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uint32_t, std::shared_ptr<EvtObj>> *g_handles = nullptr;
uint32_t g_next_id = 0x45560001u;

bool decode_handle(HANDLE h, uint32_t &id)
{
    uintptr_t v = (uintptr_t)h;
    if (!v || v > UINT32_MAX) return false;
    id = (uint32_t)v;
    return true;
}

std::shared_ptr<EvtObj> make_evt_obj(EvtKind k)
{
    return tt::try_make_shared<EvtObj>(k);
}

HANDLE alloc_handle(std::shared_ptr<EvtObj> obj)
{
    if (!obj) return nullptr;
    pthread_mutex_lock(&g_evt_lock);
    if (!g_handles) {
        g_handles = new (std::nothrow) std::unordered_map<uint32_t, std::shared_ptr<EvtObj>>();
        if (!g_handles) { pthread_mutex_unlock(&g_evt_lock); return nullptr; }
    }
    uint32_t id = g_next_id;
    for (uint32_t tries = 0; tries < 0xFFFFu; tries++) {
        if (!id) id = 1;
        if (g_handles->find(id) == g_handles->end()) {
            g_handles->emplace(id, std::move(obj));
            g_next_id = id + 1;
            if (!g_next_id) g_next_id = 1;
            pthread_mutex_unlock(&g_evt_lock);
            return (HANDLE)(uintptr_t)id;
        }
        id++;
    }
    pthread_mutex_unlock(&g_evt_lock);
    return nullptr;
}

std::shared_ptr<EvtObj> get_handle(HANDLE h)
{
    uint32_t id = 0;
    if (!decode_handle(h, id)) return {};
    pthread_mutex_lock(&g_evt_lock);
    std::shared_ptr<EvtObj> out;
    if (g_handles) {
        auto it = g_handles->find(id);
        if (it != g_handles->end()) out = it->second;
    }
    pthread_mutex_unlock(&g_evt_lock);
    return out;
}

bool close_handle(HANDLE h)
{
    uint32_t id = 0;
    if (!decode_handle(h, id)) return false;
    std::shared_ptr<EvtObj> dropped;
    pthread_mutex_lock(&g_evt_lock);
    if (g_handles) {
        auto it = g_handles->find(id);
        if (it != g_handles->end()) {
            dropped = std::move(it->second);
            g_handles->erase(it);
        }
    }
    pthread_mutex_unlock(&g_evt_lock);
    if (!dropped) return false;
    pthread_mutex_lock(&dropped->lock);
    dropped->cancelled = true;
    pthread_mutex_unlock(&dropped->lock);
    return true;
}

bool validate_session(HANDLE session)
{
    if (!session) return true;
    auto obj = get_handle(session);
    return obj && obj->kind == EvtKind::Session;
}

/* Render EvtEventData as an EVT_VARIANT array for EvtRenderEventValues */
bool render_event_values(const EvtObj &rc, const EvtEventData &ev, DWORD buf_bytes, void *buf, DWORD *used, DWORD *prop_count, DWORD *err)
{
    if (!used || !prop_count) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (!tt_mem_writable(used, sizeof(DWORD)) || !tt_mem_writable(prop_count, sizeof(DWORD))) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    if (buf_bytes > 0 && !buf) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }

    struct PendingVal {
        evt_variant v = {};
        std::u16string str;
        bool has_str = false;
        GUID guid = {};
        bool has_guid = false;
    };

    std::vector<PendingVal> vals;
    if (rc.rc_flags == EVT_RENDER_CTX_SYSTEM) {
        vals.resize(EVT_SYS_END);
        vals[EVT_SYS_PROVIDER_NAME].v.Type = EVT_VAR_TYPE_STRING;
        vals[EVT_SYS_PROVIDER_NAME].str = ev.provider_name;
        vals[EVT_SYS_PROVIDER_NAME].has_str = true;
        if (ev.has_provider_guid) {
            vals[EVT_SYS_PROVIDER_GUID].v.Type = EVT_VAR_TYPE_GUID;
            vals[EVT_SYS_PROVIDER_GUID].guid = ev.provider_guid;
            vals[EVT_SYS_PROVIDER_GUID].has_guid = true;
        }
        vals[EVT_SYS_EVENT_ID].v.Type = EVT_VAR_TYPE_UINT16;
        vals[EVT_SYS_EVENT_ID].v.UInt16Val = ev.event_id;
        vals[EVT_SYS_QUALIFIERS].v.Type = EVT_VAR_TYPE_UINT16;
        vals[EVT_SYS_QUALIFIERS].v.UInt16Val = ev.qualifiers;
        vals[EVT_SYS_LEVEL].v.Type = EVT_VAR_TYPE_BYTE;
        vals[EVT_SYS_LEVEL].v.ByteVal = ev.level;
        vals[EVT_SYS_TASK].v.Type = EVT_VAR_TYPE_UINT16;
        vals[EVT_SYS_TASK].v.UInt16Val = ev.task;
        vals[EVT_SYS_OPCODE].v.Type = EVT_VAR_TYPE_BYTE;
        vals[EVT_SYS_OPCODE].v.ByteVal = ev.opcode;
        vals[EVT_SYS_KEYWORDS].v.Type = EVT_VAR_TYPE_HEXINT64;
        vals[EVT_SYS_KEYWORDS].v.UInt64Val = ev.keywords;
        vals[EVT_SYS_TIME_CREATED].v.Type = EVT_VAR_TYPE_FILETIME;
        vals[EVT_SYS_TIME_CREATED].v.FileTimeVal = ev.time_created;
        vals[EVT_SYS_EVENT_RECORD_ID].v.Type = EVT_VAR_TYPE_UINT64;
        vals[EVT_SYS_EVENT_RECORD_ID].v.UInt64Val = ev.record_id;
        vals[EVT_SYS_PROCESS_ID].v.Type = EVT_VAR_TYPE_UINT32;
        vals[EVT_SYS_PROCESS_ID].v.UInt32Val = ev.process_id;
        vals[EVT_SYS_THREAD_ID].v.Type = EVT_VAR_TYPE_UINT32;
        vals[EVT_SYS_THREAD_ID].v.UInt32Val = ev.thread_id;
        vals[EVT_SYS_CHANNEL].v.Type = EVT_VAR_TYPE_STRING;
        vals[EVT_SYS_CHANNEL].str = ev.channel;
        vals[EVT_SYS_CHANNEL].has_str = true;
        vals[EVT_SYS_COMPUTER].v.Type = EVT_VAR_TYPE_STRING;
        vals[EVT_SYS_COMPUTER].str = ev.computer;
        vals[EVT_SYS_COMPUTER].has_str = true;
        vals[EVT_SYS_VERSION].v.Type = EVT_VAR_TYPE_BYTE;
        vals[EVT_SYS_VERSION].v.ByteVal = ev.version;
    } else if (rc.rc_flags == EVT_RENDER_CTX_VALUES) {
        vals.resize(rc.rc_paths.size());
        for (size_t i = 0; i < rc.rc_paths.size(); i++) {
            std::u16string lp = to_lower_u16(trim_u16(rc.rc_paths[i]));
            size_t lead = 0;
            while (lead < lp.size() && lp[lead] == u'/') lead++;
            if (lead > 0) lp = lp.substr(lead);
            if (lp == u"event/system/provider/@name") {
                vals[i].v.Type = EVT_VAR_TYPE_STRING;
                vals[i].str = ev.provider_name;
                vals[i].has_str = true;
            } else if (lp == u"event/system/provider/@guid") {
                if (ev.has_provider_guid) {
                    vals[i].v.Type = EVT_VAR_TYPE_GUID;
                    vals[i].guid = ev.provider_guid;
                    vals[i].has_guid = true;
                }
            } else if (lp == u"event/system/eventid") {
                vals[i].v.Type = EVT_VAR_TYPE_UINT16;
                vals[i].v.UInt16Val = ev.event_id;
            } else if (lp == u"event/system/eventid/@qualifiers") {
                vals[i].v.Type = EVT_VAR_TYPE_UINT16;
                vals[i].v.UInt16Val = ev.qualifiers;
            } else if (lp == u"event/system/version") {
                vals[i].v.Type = EVT_VAR_TYPE_BYTE;
                vals[i].v.ByteVal = ev.version;
            } else if (lp == u"event/system/level") {
                vals[i].v.Type = EVT_VAR_TYPE_BYTE;
                vals[i].v.ByteVal = ev.level;
            } else if (lp == u"event/system/task") {
                vals[i].v.Type = EVT_VAR_TYPE_UINT16;
                vals[i].v.UInt16Val = ev.task;
            } else if (lp == u"event/system/opcode") {
                vals[i].v.Type = EVT_VAR_TYPE_BYTE;
                vals[i].v.ByteVal = ev.opcode;
            } else if (lp == u"event/system/keywords") {
                vals[i].v.Type = EVT_VAR_TYPE_HEXINT64;
                vals[i].v.UInt64Val = ev.keywords;
            } else if (lp == u"event/system/timecreated/@systemtime") {
                vals[i].v.Type = EVT_VAR_TYPE_FILETIME;
                vals[i].v.FileTimeVal = ev.time_created;
            } else if (lp == u"event/system/eventrecordid") {
                vals[i].v.Type = EVT_VAR_TYPE_UINT64;
                vals[i].v.UInt64Val = ev.record_id;
            } else if (lp == u"event/system/execution/@processid") {
                vals[i].v.Type = EVT_VAR_TYPE_UINT32;
                vals[i].v.UInt32Val = ev.process_id;
            } else if (lp == u"event/system/execution/@threadid") {
                vals[i].v.Type = EVT_VAR_TYPE_UINT32;
                vals[i].v.UInt32Val = ev.thread_id;
            } else if (lp == u"event/system/channel") {
                vals[i].v.Type = EVT_VAR_TYPE_STRING;
                vals[i].str = ev.channel;
                vals[i].has_str = true;
            } else if (lp == u"event/system/computer") {
                vals[i].v.Type = EVT_VAR_TYPE_STRING;
                vals[i].str = ev.computer;
                vals[i].has_str = true;
            }
        }
    }

    if (vals.size() > (size_t)UINT32_MAX / sizeof(evt_variant)) {
        if (err) *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    size_t total = vals.size() * sizeof(evt_variant);
    for (const auto &p : vals) {
        if (p.has_guid) {
            if (total > (size_t)UINT32_MAX - 7u) {
                if (err) *err = ERROR_INVALID_PARAMETER;
                return false;
            }
            total = (total + 7u) & ~size_t(7u);
            if (sizeof(GUID) > (size_t)UINT32_MAX - total) {
                if (err) *err = ERROR_INVALID_PARAMETER;
                return false;
            }
            total += sizeof(GUID);
        } else if (p.has_str) {
            if (total > (size_t)UINT32_MAX - 7u) {
                if (err) *err = ERROR_INVALID_PARAMETER;
                return false;
            }
            total = (total + 7u) & ~size_t(7u);
            size_t avail = ((size_t)UINT32_MAX - total) / sizeof(WCHAR);
            if (avail == 0 || p.str.size() >= avail) {
                if (err) *err = ERROR_INVALID_PARAMETER;
                return false;
            }
            total += (p.str.size() + 1) * sizeof(WCHAR);
        }
    }
    DWORD needed = (DWORD)total;
    *used = needed;
    *prop_count = (DWORD)vals.size();
    if (buf_bytes < needed) {
        if (err) *err = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    if (needed > 0 && !tt_mem_writable(buf, needed)) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    if (needed > 0) {
        uint8_t *base = (uint8_t *)buf;
        memset(base, 0, needed);
        size_t off = vals.size() * sizeof(evt_variant);
        for (size_t i = 0; i < vals.size(); i++) {
            evt_variant v = vals[i].v;
            if (vals[i].has_guid) {
                off = (off + 7u) & ~size_t(7u);
                GUID *dst = (GUID *)(base + off);
                memcpy(dst, &vals[i].guid, sizeof(GUID));
                v.GuidVal = dst;
                off += sizeof(GUID);
            } else if (vals[i].has_str) {
                off = (off + 7u) & ~size_t(7u);
                WCHAR *dst = (WCHAR *)(base + off);
                if (!vals[i].str.empty()) memcpy(dst, vals[i].str.data(), vals[i].str.size() * sizeof(WCHAR));
                WCHAR nul = 0;
                memcpy(dst + vals[i].str.size(), &nul, sizeof(WCHAR));
                v.StringVal = dst;
                off += (vals[i].str.size() + 1) * sizeof(WCHAR);
            }
            memcpy(base + i * sizeof(evt_variant), &v, sizeof(evt_variant));
        }
    }
    return true;
}

} /* anonymous namespace */

/* ------------------------------------------------------------------ Exported wevtapi.dll APIs */

static WINAPI HANDLE tt_EvtOpenSession(DWORD login_class, void *login, DWORD timeout, DWORD flags)
{
    (void)timeout;
    if (login_class != EVT_LOGIN_RPC || flags != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (login) {
        if (!tt_mem_readable(login, sizeof(evt_rpc_login))) {
            tt_set_last_error(ERROR_NOACCESS);
            return nullptr;
        }
        evt_rpc_login l = {};
        memcpy(&l, login, sizeof(l));
        if (l.Flags > 3) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        DWORD err = 0;
        std::u16string tmp;
        if (l.Server) {
            if (!read_guest_wstr(l.Server, 1024, tmp, &err)) {
                tt_set_last_error(err);
                return nullptr;
            }
            if (!is_local_server(tmp)) {
                tt_set_last_error(RPC_S_SERVER_UNAVAILABLE);
                return nullptr;
            }
        }
        if (l.User && !read_guest_wstr(l.User, 1024, tmp, &err)) { tt_set_last_error(err); return nullptr; }
        if (l.Domain && !read_guest_wstr(l.Domain, 1024, tmp, &err)) { tt_set_last_error(err); return nullptr; }
        if (l.Password && !read_guest_wstr(l.Password, 1024, tmp, &err)) { tt_set_last_error(err); return nullptr; }
    }
    HANDLE h = alloc_handle(make_evt_obj(EvtKind::Session));
    if (!h) tt_set_last_error(ERROR_OUTOFMEMORY);
    return h;
}

static WINAPI BOOL tt_EvtClose(HANDLE object)
{
    if (!close_handle(object)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt_set_last_error(ERROR_SUCCESS);   /* Windows 26100 clears it (oracle p13.scm.evt.close) */
    return TRUE;
}

static WINAPI BOOL tt_EvtCancel(HANDLE object)
{
    auto obj = get_handle(object);
    if (!obj) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&obj->lock);
    obj->cancelled = true;
    pthread_mutex_unlock(&obj->lock);
    return TRUE;
}

static WINAPI HANDLE tt_EvtOpenChannelEnum(HANDLE session, DWORD flags)
{
    if (flags != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!validate_session(session)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    auto obj = make_evt_obj(EvtKind::ChannelEnum);
    if (!obj) { tt_set_last_error(ERROR_OUTOFMEMORY); return nullptr; }
    obj->items = enumerate_all_channels();
    HANDLE h = alloc_handle(std::move(obj));
    if (!h) tt_set_last_error(ERROR_OUTOFMEMORY);
    else tt_set_last_error(ERROR_SUCCESS);
    return h;
}

static BOOL evt_next_enum_item(EvtObj *obj, DWORD buf_size, WCHAR *buf, DWORD *buf_used)
{
    std::u16string cur;
    size_t idx = 0;
    bool claimed = false;
    pthread_mutex_lock(&obj->lock);
    if (obj->cancelled) {
        pthread_mutex_unlock(&obj->lock);
        *buf_used = 0;
        tt_set_last_error(ERROR_CANCELLED);
        return FALSE;
    }
    if (obj->cursor >= obj->items.size()) {
        pthread_mutex_unlock(&obj->lock);
        *buf_used = 0;
        tt_set_last_error(ERROR_NO_MORE_ITEMS);
        return FALSE;
    }
    idx = obj->cursor;
    cur = obj->items[idx];
    if (cur.size() < (size_t)UINT32_MAX && buf_size >= (DWORD)(cur.size() + 1)) {
        obj->cursor = idx + 1;
        claimed = true;
    }
    pthread_mutex_unlock(&obj->lock);

    DWORD err = 0;
    if (!write_guest_wstr_chars(cur, buf_size, buf, buf_used, &err)) {
        if (claimed) {
            pthread_mutex_lock(&obj->lock);
            if (obj->cursor == idx + 1) obj->cursor = idx;
            pthread_mutex_unlock(&obj->lock);
        }
        tt_set_last_error(err);
        return FALSE;
    }
    tt_set_last_error(ERROR_SUCCESS);   /* Windows 26100 clears it (oracle p13.scm.evt.next) */
    return TRUE;
}

static WINAPI BOOL tt_EvtNextChannelPath(HANDLE channel_enum, DWORD buf_size, WCHAR *buf, DWORD *buf_used)
{
    if (!buf_used || (buf_size > 0 && !buf)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto obj = get_handle(channel_enum);
    if (!obj || obj->kind != EvtKind::ChannelEnum) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!tt_mem_writable(buf_used, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return evt_next_enum_item(obj.get(), buf_size, buf, buf_used);
}

static WINAPI HANDLE tt_EvtOpenChannelConfig(HANDLE session, const WCHAR *channel_path, DWORD flags)
{
    if (flags != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!validate_session(session)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    std::u16string path;
    DWORD err = 0;
    if (!read_guest_wstr(channel_path, 512, path, &err)) {
        tt_set_last_error(err);
        return nullptr;
    }
    if (!is_valid_channel_path(path)) {
        tt_set_last_error(ERROR_EVT_INVALID_CHANNEL_PATH_);
        return nullptr;
    }
    std::u16string canonical;
    if (!find_channel_canonical(path, canonical)) {
        tt_set_last_error(ERROR_EVT_CHANNEL_NOT_FOUND_);
        return nullptr;
    }
    auto obj = make_evt_obj(EvtKind::ChannelConfig);
    if (!obj) { tt_set_last_error(ERROR_OUTOFMEMORY); return nullptr; }
    load_channel_config(canonical, obj->ch_cfg);
    HANDLE h = alloc_handle(std::move(obj));
    tt_set_last_error(h ? ERROR_SUCCESS : ERROR_OUTOFMEMORY);
    return h;
}

static WINAPI BOOL tt_EvtGetChannelConfigProperty(HANDLE channel_cfg, DWORD prop_id, DWORD flags,
                                                   DWORD buf_size, evt_variant *buf, DWORD *buf_used)
{
    if (flags != 0 || prop_id >= EVT_CH_CFG_END || !buf_used || (buf_size > 0 && !buf)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(buf_used, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    auto obj = get_handle(channel_cfg);
    if (!obj || obj->kind != EvtKind::ChannelConfig) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&obj->lock);
    ChannelConfigData cfg = obj->ch_cfg;
    pthread_mutex_unlock(&obj->lock);

    DWORD err = 0;
    bool ok = false;
    evt_variant v = {};
    switch (prop_id) {
    case EVT_CH_CFG_ENABLED:
        v.BooleanVal = cfg.enabled ? TRUE : FALSE;
        v.Type = EVT_VAR_TYPE_BOOLEAN;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_CFG_ISOLATION:
        v.UInt32Val = cfg.isolation;
        v.Type = EVT_VAR_TYPE_UINT32;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_CFG_TYPE:
        v.UInt32Val = cfg.type;
        v.Type = EVT_VAR_TYPE_UINT32;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_CFG_OWNING_PUBLISHER:
        ok = write_variant_string(cfg.owning_publisher, !cfg.has_owning_publisher, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_CFG_CLASSIC_EVENTLOG:
        v.BooleanVal = cfg.classic_eventlog ? TRUE : FALSE;
        v.Type = EVT_VAR_TYPE_BOOLEAN;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_CFG_ACCESS:
        ok = write_variant_string(cfg.access, cfg.access.empty(), buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_LOG_RETENTION:
        v.BooleanVal = cfg.retention ? TRUE : FALSE;
        v.Type = EVT_VAR_TYPE_BOOLEAN;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_LOG_AUTOBACKUP:
        v.BooleanVal = cfg.auto_backup ? TRUE : FALSE;
        v.Type = EVT_VAR_TYPE_BOOLEAN;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_LOG_MAXSIZE:
        v.UInt64Val = cfg.max_size;
        v.Type = EVT_VAR_TYPE_UINT64;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_LOG_FILEPATH:
        ok = write_variant_string(cfg.log_file_path, cfg.log_file_path.empty(), buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_PUB_LEVEL:
        if (cfg.has_level) { v.UInt32Val = cfg.level; v.Type = EVT_VAR_TYPE_UINT32; }
        else v.Type = EVT_VAR_TYPE_NULL;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_PUB_KEYWORDS:
        if (cfg.has_keywords) { v.UInt64Val = cfg.keywords; v.Type = EVT_VAR_TYPE_UINT64; }
        else v.Type = EVT_VAR_TYPE_NULL;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_PUB_CONTROL_GUID:
        ok = write_variant_guid(cfg.control_guid, !cfg.has_control_guid, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_PUB_BUFFER_SIZE:
        if (cfg.has_buffer_size) { v.UInt32Val = cfg.buffer_size; v.Type = EVT_VAR_TYPE_UINT32; }
        else v.Type = EVT_VAR_TYPE_NULL;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_PUB_MIN_BUFFERS:
        if (cfg.has_min_buffers) { v.UInt32Val = cfg.min_buffers; v.Type = EVT_VAR_TYPE_UINT32; }
        else v.Type = EVT_VAR_TYPE_NULL;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_PUB_MAX_BUFFERS:
        if (cfg.has_max_buffers) { v.UInt32Val = cfg.max_buffers; v.Type = EVT_VAR_TYPE_UINT32; }
        else v.Type = EVT_VAR_TYPE_NULL;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_PUB_LATENCY:
        if (cfg.has_latency) { v.UInt32Val = cfg.latency; v.Type = EVT_VAR_TYPE_UINT32; }
        else v.Type = EVT_VAR_TYPE_NULL;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_PUB_CLOCK_TYPE:
        v.UInt32Val = cfg.clock_type;
        v.Type = EVT_VAR_TYPE_UINT32;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_PUB_SID_TYPE:
        v.UInt32Val = cfg.sid_type;
        v.Type = EVT_VAR_TYPE_UINT32;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_PUBLISHER_LIST:
        ok = write_variant_string_array(cfg.publisher_list, buf_size, buf, buf_used, &err);
        break;
    case EVT_CH_PUB_FILE_MAX:
        v.UInt32Val = cfg.file_max;
        v.Type = EVT_VAR_TYPE_UINT32;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    default:
        err = ERROR_INVALID_PARAMETER;
        break;
    }
    tt_set_last_error(ok ? ERROR_SUCCESS : err);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_EvtSetChannelConfigProperty(HANDLE channel_cfg, DWORD prop_id, DWORD flags, evt_variant *prop_val)
{
    if (flags != 0 || prop_id >= EVT_CH_CFG_END || !prop_val) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_readable(prop_val, sizeof(evt_variant))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    auto obj = get_handle(channel_cfg);
    if (!obj || obj->kind != EvtKind::ChannelConfig) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    evt_variant v = {};
    memcpy(&v, prop_val, sizeof(v));
    DWORD err = 0;
    std::u16string str_val;
    GUID guid_val = {};

    /* Pre-read any pointed guest payload outside obj->lock. */
    if (v.Type == EVT_VAR_TYPE_STRING && v.StringVal) {
        if (!read_guest_wstr(v.StringVal, 4096, str_val, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
    } else if (v.Type == EVT_VAR_TYPE_GUID && v.GuidVal) {
        if (!tt_mem_readable(v.GuidVal, sizeof(GUID))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        memcpy(&guid_val, v.GuidVal, sizeof(GUID));
    }

    pthread_mutex_lock(&obj->lock);
    bool ok = true;
    switch (prop_id) {
    case EVT_CH_CFG_ENABLED:
        if (v.Type != EVT_VAR_TYPE_BOOLEAN) { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        else obj->ch_cfg.enabled = (v.BooleanVal != 0);
        break;
    case EVT_CH_CFG_ACCESS:
        if (v.Type == EVT_VAR_TYPE_NULL) obj->ch_cfg.access.clear();
        else if (v.Type == EVT_VAR_TYPE_STRING && v.StringVal) obj->ch_cfg.access = str_val;
        else { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        break;
    case EVT_CH_LOG_RETENTION:
        if (v.Type != EVT_VAR_TYPE_BOOLEAN) { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        else obj->ch_cfg.retention = (v.BooleanVal != 0);
        break;
    case EVT_CH_LOG_AUTOBACKUP:
        if (v.Type != EVT_VAR_TYPE_BOOLEAN) { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        else obj->ch_cfg.auto_backup = (v.BooleanVal != 0);
        break;
    case EVT_CH_LOG_MAXSIZE:
        if (v.Type != EVT_VAR_TYPE_UINT64 || v.UInt64Val < 65536u) { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        else obj->ch_cfg.max_size = v.UInt64Val;
        break;
    case EVT_CH_LOG_FILEPATH:
        if (v.Type != EVT_VAR_TYPE_STRING || !v.StringVal || str_val.empty()) { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        else obj->ch_cfg.log_file_path = str_val;
        break;
    case EVT_CH_PUB_LEVEL:
        if (v.Type == EVT_VAR_TYPE_NULL) { obj->ch_cfg.has_level = false; obj->ch_cfg.level = 0; }
        else if (v.Type == EVT_VAR_TYPE_UINT32) { obj->ch_cfg.has_level = true; obj->ch_cfg.level = v.UInt32Val; }
        else { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        break;
    case EVT_CH_PUB_KEYWORDS:
        if (v.Type == EVT_VAR_TYPE_NULL) { obj->ch_cfg.has_keywords = false; obj->ch_cfg.keywords = 0; }
        else if (v.Type == EVT_VAR_TYPE_UINT64) { obj->ch_cfg.has_keywords = true; obj->ch_cfg.keywords = v.UInt64Val; }
        else { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        break;
    case EVT_CH_PUB_CONTROL_GUID:
        if (v.Type == EVT_VAR_TYPE_NULL) { obj->ch_cfg.has_control_guid = false; obj->ch_cfg.control_guid = {}; }
        else if (v.Type == EVT_VAR_TYPE_GUID && v.GuidVal) { obj->ch_cfg.has_control_guid = true; obj->ch_cfg.control_guid = guid_val; }
        else { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        break;
    case EVT_CH_PUB_BUFFER_SIZE:
        if (v.Type == EVT_VAR_TYPE_NULL) { obj->ch_cfg.has_buffer_size = false; obj->ch_cfg.buffer_size = 0; }
        else if (v.Type == EVT_VAR_TYPE_UINT32) { obj->ch_cfg.has_buffer_size = true; obj->ch_cfg.buffer_size = v.UInt32Val; }
        else { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        break;
    case EVT_CH_PUB_MIN_BUFFERS:
        if (v.Type == EVT_VAR_TYPE_NULL) { obj->ch_cfg.has_min_buffers = false; obj->ch_cfg.min_buffers = 0; }
        else if (v.Type == EVT_VAR_TYPE_UINT32) { obj->ch_cfg.has_min_buffers = true; obj->ch_cfg.min_buffers = v.UInt32Val; }
        else { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        break;
    case EVT_CH_PUB_MAX_BUFFERS:
        if (v.Type == EVT_VAR_TYPE_NULL) { obj->ch_cfg.has_max_buffers = false; obj->ch_cfg.max_buffers = 0; }
        else if (v.Type == EVT_VAR_TYPE_UINT32) { obj->ch_cfg.has_max_buffers = true; obj->ch_cfg.max_buffers = v.UInt32Val; }
        else { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        break;
    case EVT_CH_PUB_LATENCY:
        if (v.Type == EVT_VAR_TYPE_NULL) { obj->ch_cfg.has_latency = false; obj->ch_cfg.latency = 0; }
        else if (v.Type == EVT_VAR_TYPE_UINT32) { obj->ch_cfg.has_latency = true; obj->ch_cfg.latency = v.UInt32Val; }
        else { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        break;
    case EVT_CH_PUB_CLOCK_TYPE:
        if (v.Type != EVT_VAR_TYPE_UINT32 || v.UInt32Val > 1) { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        else obj->ch_cfg.clock_type = v.UInt32Val;
        break;
    case EVT_CH_PUB_SID_TYPE:
        if (v.Type != EVT_VAR_TYPE_UINT32 || v.UInt32Val > 1) { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        else obj->ch_cfg.sid_type = v.UInt32Val;
        break;
    case EVT_CH_PUB_FILE_MAX:
        if (v.Type != EVT_VAR_TYPE_UINT32) { ok = false; err = ERROR_EVT_INVALID_CHANNEL_PROPERTY_VALUE_; }
        else obj->ch_cfg.file_max = v.UInt32Val;
        break;
    case EVT_CH_CFG_ISOLATION:
    case EVT_CH_CFG_TYPE:
    case EVT_CH_CFG_OWNING_PUBLISHER:
    case EVT_CH_CFG_CLASSIC_EVENTLOG:
    case EVT_CH_PUBLISHER_LIST:
        ok = false;
        err = ERROR_ACCESS_DENIED;
        break;
    default:
        ok = false;
        err = ERROR_INVALID_PARAMETER;
        break;
    }
    pthread_mutex_unlock(&obj->lock);
    if (!ok) tt_set_last_error(err);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_EvtSaveChannelConfig(HANDLE channel_cfg, DWORD flags)
{
    if (flags != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto obj = get_handle(channel_cfg);
    if (!obj || obj->kind != EvtKind::ChannelConfig) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&obj->lock);
    ChannelConfigData snap = obj->ch_cfg;
    pthread_mutex_unlock(&obj->lock);

    LONG rc = save_channel_config(snap);
    if (rc != ERROR_SUCCESS) {
        tt_set_last_error((DWORD)rc);
        return FALSE;
    }
    return TRUE;
}

static WINAPI HANDLE tt_EvtOpenLog(HANDLE session, const WCHAR *path, DWORD flags)
{
    if (flags != EVT_OPEN_CHANNEL_PATH && flags != EVT_OPEN_FILE_PATH) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!validate_session(session)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    std::u16string p;
    DWORD err = 0;
    if (!read_guest_wstr(path, 32768, p, &err)) {
        tt_set_last_error(err);
        return nullptr;
    }
    if (p.empty()) {
        tt_set_last_error(flags == EVT_OPEN_CHANNEL_PATH ? (DWORD)ERROR_EVT_INVALID_CHANNEL_PATH_ : (DWORD)ERROR_INVALID_PARAMETER);
        return nullptr;
    }

    auto obj = make_evt_obj(EvtKind::Log);
    if (!obj) { tt_set_last_error(ERROR_OUTOFMEMORY); return nullptr; }
    if (flags == EVT_OPEN_CHANNEL_PATH) {
        if (!is_valid_channel_path(p)) {
            tt_set_last_error(ERROR_EVT_INVALID_CHANNEL_PATH_);
            return nullptr;
        }
        std::u16string canonical;
        if (!find_channel_canonical(p, canonical)) {
            tt_set_last_error(ERROR_EVT_CHANNEL_NOT_FOUND_);
            return nullptr;
        }
        obj->log_path = canonical;
        obj->log_is_file = false;
        inspect_channel_log(canonical, obj->log_info);
    } else {
        DWORD fe = inspect_evtx_file(p, obj->log_info);
        if (fe != ERROR_SUCCESS) {
            tt_set_last_error(fe);
            return nullptr;
        }
        obj->log_path = p;
        obj->log_is_file = true;
    }
    HANDLE h = alloc_handle(std::move(obj));
    if (!h) tt_set_last_error(ERROR_OUTOFMEMORY);
    return h;
}

static WINAPI BOOL tt_EvtGetLogInfo(HANDLE log, DWORD prop_id, DWORD buf_size, evt_variant *buf, DWORD *buf_used)
{
    if (prop_id >= EVT_LOG_PROP_END || !buf_used || (buf_size > 0 && !buf)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(buf_used, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    auto obj = get_handle(log);
    if (!obj || obj->kind != EvtKind::Log) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    pthread_mutex_lock(&obj->lock);
    std::u16string lp = obj->log_path;
    bool is_file = obj->log_is_file;
    LogInfoData info = obj->log_info;
    pthread_mutex_unlock(&obj->lock);

    /* Refresh live metadata from backing file if available */
    if (is_file) {
        LogInfoData fresh;
        if (inspect_evtx_file(lp, fresh) == ERROR_SUCCESS) info = fresh;
    } else {
        inspect_channel_log(lp, info);
    }

    evt_variant v = {};
    switch (prop_id) {
    case EVT_LOG_CREATION_TIME:
        v.FileTimeVal = info.creation_time;
        v.Type = EVT_VAR_TYPE_FILETIME;
        break;
    case EVT_LOG_LAST_ACCESS_TIME:
        v.FileTimeVal = info.last_access_time;
        v.Type = EVT_VAR_TYPE_FILETIME;
        break;
    case EVT_LOG_LAST_WRITE_TIME:
        v.FileTimeVal = info.last_write_time;
        v.Type = EVT_VAR_TYPE_FILETIME;
        break;
    case EVT_LOG_FILE_SIZE:
        v.UInt64Val = info.file_size;
        v.Type = EVT_VAR_TYPE_UINT64;
        break;
    case EVT_LOG_ATTRIBUTES:
        v.UInt32Val = info.attributes;
        v.Type = EVT_VAR_TYPE_UINT32;
        break;
    case EVT_LOG_NUMBER_OF_RECORDS:
        v.UInt64Val = info.num_records;
        v.Type = EVT_VAR_TYPE_UINT64;
        break;
    case EVT_LOG_OLDEST_RECORD_NUMBER:
        v.UInt64Val = info.oldest_record;
        v.Type = EVT_VAR_TYPE_UINT64;
        break;
    case EVT_LOG_FULL:
        v.BooleanVal = info.is_full ? TRUE : FALSE;
        v.Type = EVT_VAR_TYPE_BOOLEAN;
        break;
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD err = 0;
    if (!write_variant_scalar(v, buf_size, buf, buf_used, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_EvtClearLog(HANDLE session, const WCHAR *channel_path, const WCHAR *target_file, DWORD flags)
{
    if (!validate_session(session)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (flags != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string path;
    DWORD err = 0;
    if (!read_guest_wstr(channel_path, 512, path, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (!is_valid_channel_path(path)) {
        tt_set_last_error(ERROR_EVT_INVALID_CHANNEL_PATH_);
        return FALSE;
    }
    std::u16string canonical;
    if (!find_channel_canonical(path, canonical)) {
        tt_set_last_error(ERROR_EVT_CHANNEL_NOT_FOUND_);
        return FALSE;
    }
    if (target_file) {
        std::u16string target;
        if (!read_guest_wstr(target_file, 32768, target, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
        if (target.empty()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        DWORD we = write_empty_evtx_file(target);
        if (we != ERROR_SUCCESS) {
            tt_set_last_error(we);
            return FALSE;
        }
    }
    DWORD ce = clear_classic_evt_log(canonical);
    if (ce != ERROR_SUCCESS) {
        tt_set_last_error(ce);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_EvtExportLog(HANDLE session, const WCHAR *path, const WCHAR *query, const WCHAR *target_file, DWORD flags)
{
    DWORD src_kind = flags & (EVT_EXPORT_CHANNEL_PATH | EVT_EXPORT_FILE_PATH);
    if ((flags & ~(EVT_EXPORT_CHANNEL_PATH | EVT_EXPORT_FILE_PATH | EVT_EXPORT_TOLERATE_ERRORS)) != 0 ||
        src_kind == (EVT_EXPORT_CHANNEL_PATH | EVT_EXPORT_FILE_PATH)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (path && src_kind == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!validate_session(session)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    DWORD err = 0;
    std::u16string target;
    if (!read_guest_wstr(target_file, 32768, target, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (target.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::u16string q_str;
    if (query) {
        if (!read_guest_wstr(query, 65536, q_str, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
        std::u16string qt = trim_u16(q_str);
        if (!qt.empty() && qt.front() == u'<' && !validate_xml_query(qt)) {
            set_extended_status(u"Malformed structured XML query");
            tt_set_last_error(ERROR_EVT_MALFORMED_XML_TEXT_);
            return FALSE;
        }
        if ((qt.empty() || qt.front() != u'<') && !xpath_query_ok(qt)) {
            tt_set_last_error(ERROR_EVT_INVALID_QUERY_);
            return FALSE;
        }
    }

    if (path) {
        std::u16string p;
        if (!read_guest_wstr(path, 32768, p, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
        if (src_kind == EVT_EXPORT_CHANNEL_PATH) {
            if (!is_valid_channel_path(p)) {
                tt_set_last_error(ERROR_EVT_INVALID_CHANNEL_PATH_);
                return FALSE;
            }
            std::u16string canonical;
            if (!find_channel_canonical(p, canonical)) {
                tt_set_last_error(ERROR_EVT_CHANNEL_NOT_FOUND_);
                return FALSE;
            }
        } else {
            LogInfoData tmp;
            DWORD fe = inspect_evtx_file(p, tmp);
            if (fe != ERROR_SUCCESS) {
                tt_set_last_error(fe);
                return FALSE;
            }
        }
    } else {
        if (!validate_xml_query(q_str)) {
            tt_set_last_error(src_kind == EVT_EXPORT_CHANNEL_PATH ? (DWORD)ERROR_EVT_INVALID_CHANNEL_PATH_ : (DWORD)ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }

    DWORD we = write_empty_evtx_file(target);
    if (we != ERROR_SUCCESS) {
        tt_set_last_error(we);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_EvtArchiveExportedLog(HANDLE session, const WCHAR *log_file_path, DWORD locale, DWORD flags)
{
    (void)locale;
    if (!validate_session(session)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (flags != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string p;
    DWORD err = 0;
    if (!read_guest_wstr(log_file_path, 32768, p, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    LogInfoData tmp;
    DWORD fe = inspect_evtx_file(p, tmp);
    if (fe != ERROR_SUCCESS) {
        tt_set_last_error(fe);
        return FALSE;
    }
    return TRUE;
}

static WINAPI HANDLE tt_EvtQuery(HANDLE session, const WCHAR *path, const WCHAR *query, DWORD flags)
{
    constexpr DWORD kValidFlags = EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FILE_PATH |
                                  EVT_QUERY_FORWARD | EVT_QUERY_REVERSE | EVT_QUERY_TOLERATE_ERRORS;
    DWORD src_kind = flags & (EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FILE_PATH);
    DWORD dir_kind = flags & (EVT_QUERY_FORWARD | EVT_QUERY_REVERSE);
    if ((flags & ~kValidFlags) != 0 ||
        src_kind == (EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FILE_PATH) ||
        dir_kind == (EVT_QUERY_FORWARD | EVT_QUERY_REVERSE)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (path && src_kind == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!validate_session(session)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }

    DWORD err = 0;
    std::u16string q_str, qt;
    if (query) {
        if (!read_guest_wstr(query, 65536, q_str, &err)) {
            tt_set_last_error(err);
            return nullptr;
        }
        qt = trim_u16(q_str);
        if (qt.empty()) {
            tt_set_last_error(ERROR_EVT_INVALID_QUERY_);
            return nullptr;
        }
    }
    std::u16string file_p;
    if (path && src_kind == EVT_QUERY_FILE_PATH) {
        if (!read_guest_wstr(path, 32768, file_p, &err)) {
            tt_set_last_error(err);
            return nullptr;
        }
        LogInfoData tmp;
        DWORD fe = inspect_evtx_file(file_p, tmp);
        if (fe != ERROR_SUCCESS) {
            tt_set_last_error(fe == ERROR_EVT_INVALID_EVENT_DATA_ ? 1287u /* ERROR_UNIDENTIFIED_ERROR */ : fe);
            return nullptr;
        }
    }
    if (query) {
        if (qt.front() == u'<' && !validate_xml_query(qt)) {
            set_extended_status(u"Malformed structured XML query");
            tt_set_last_error(ERROR_EVT_MALFORMED_XML_TEXT_);
            return nullptr;
        }
        if (qt.front() != u'<' && !xpath_query_ok(qt)) {
            tt_set_last_error(ERROR_EVT_INVALID_QUERY_);
            return nullptr;
        }
    }

    auto obj = make_evt_obj(EvtKind::Query);
    if (!obj) { tt_set_last_error(ERROR_OUTOFMEMORY); return nullptr; }
    obj->flags = flags;
    if (path) {
        if (src_kind == EVT_QUERY_CHANNEL_PATH) {
            std::u16string p;
            if (!read_guest_wstr(path, 32768, p, &err)) {
                tt_set_last_error(err);
                return nullptr;
            }
            if (!is_valid_channel_path(p)) {
                tt_set_last_error(ERROR_EVT_INVALID_CHANNEL_PATH_);
                return nullptr;
            }
            std::u16string canonical;
            if (!find_channel_canonical(p, canonical)) {
                tt_set_last_error(ERROR_EVT_CHANNEL_NOT_FOUND_);
                return nullptr;
            }
            obj->query_names.push_back(canonical);
            obj->query_statuses.push_back(ERROR_SUCCESS);
            std::vector<EvtEventData> all_ev;
            load_classic_evt_records(canonical, (flags & EVT_QUERY_REVERSE) != 0, all_ev);
            for (auto &ev : all_ev) {
                if (q_str.empty() || xpath_matches_event(q_str, ev)) {
                    if (!tt::try_vec_grow(obj->events, obj->events.size() + 1u)) break;
                    obj->events.push_back(std::move(ev));
                }
            }
        } else {
            obj->query_names.push_back(file_p);
            obj->query_statuses.push_back(ERROR_SUCCESS);
            std::vector<EvtEventData> file_ev;
            load_local_evtx_records(file_p, (flags & EVT_QUERY_REVERSE) != 0, file_ev);
            for (auto &ev : file_ev) {
                if (q_str.empty() || xpath_matches_event(q_str, ev)) {
                    if (!tt::try_vec_grow(obj->events, obj->events.size() + 1u)) break;
                    obj->events.push_back(std::move(ev));
                }
            }
        }
    } else {
        if (!validate_xml_query(q_str)) {   /* no path and no QueryList: a channel query names no channel */
            tt_set_last_error(src_kind == EVT_QUERY_CHANNEL_PATH ? (DWORD)ERROR_EVT_INVALID_CHANNEL_PATH_ : (DWORD)ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        obj->query_names.push_back(u"Application");
        obj->query_statuses.push_back(ERROR_SUCCESS);
        std::vector<EvtEventData> all_ev;
        load_classic_evt_records(u"Application", (flags & EVT_QUERY_REVERSE) != 0, all_ev);
        for (auto &ev : all_ev) {
            if (xpath_matches_event(q_str, ev)) {
                if (!tt::try_vec_grow(obj->events, obj->events.size() + 1u)) break;
                obj->events.push_back(std::move(ev));
            }
        }
    }

    HANDLE h = alloc_handle(std::move(obj));
    if (!h) tt_set_last_error(ERROR_OUTOFMEMORY);
    else tt_set_last_error(ERROR_SUCCESS);
    return h;
}

static WINAPI BOOL tt_EvtNext(HANDLE result_set, DWORD event_array_size, HANDLE *event_array,
                              DWORD timeout, DWORD flags, DWORD *returned)
{
    (void)timeout;
    if (!returned) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto obj = get_handle(result_set);
    if (!obj || (obj->kind != EvtKind::Query && obj->kind != EvtKind::Subscription)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!tt_mem_writable(returned, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    *returned = 0;
    if (flags != 0 || event_array_size == 0 || !event_array) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((size_t)event_array_size > SIZE_MAX / sizeof(HANDLE)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(event_array, (size_t)event_array_size * sizeof(HANDLE))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    std::vector<EvtEventData> batch;
    size_t start_pos = 0;
    pthread_mutex_lock(&obj->lock);
    if (obj->cancelled) {
        pthread_mutex_unlock(&obj->lock);
        tt_set_last_error(ERROR_CANCELLED);
        return FALSE;
    }
    start_pos = obj->event_pos;
    while (batch.size() < event_array_size && obj->event_pos < obj->events.size()) {
        batch.push_back(obj->events[obj->event_pos++]);
    }
    pthread_mutex_unlock(&obj->lock);

    if (batch.empty()) {
        tt_set_last_error(ERROR_NO_MORE_ITEMS);
        return FALSE;
    }

    std::vector<HANDLE> out_handles;
    out_handles.reserve(batch.size());
    for (auto &ev : batch) {
        auto eo = make_evt_obj(EvtKind::Event);
        HANDLE eh = nullptr;
        if (eo) {
            eo->ev_data = std::move(ev);
            eh = alloc_handle(std::move(eo));
        }
        if (!eh) {
            for (HANDLE ch : out_handles) close_handle(ch);
            pthread_mutex_lock(&obj->lock);
            if (obj->event_pos == start_pos + batch.size()) obj->event_pos = start_pos;
            pthread_mutex_unlock(&obj->lock);
            tt_set_last_error(ERROR_OUTOFMEMORY);
            return FALSE;
        }
        out_handles.push_back(eh);
    }
    memcpy(event_array, out_handles.data(), out_handles.size() * sizeof(HANDLE));
    *returned = (DWORD)out_handles.size();
    return TRUE;
}

static bool parse_bookmark_attr(const std::u16string &xml, const char16_t *attr, std::u16string &out)
{
    std::u16string lx = to_lower_u16(xml);
    std::u16string key = to_lower_u16(attr) + u"=";
    size_t pos = lx.find(key);
    if (pos == std::u16string::npos) return false;
    pos += key.size();
    if (pos >= xml.size()) return false;
    char16_t q = xml[pos];
    if (q != u'\'' && q != u'"') return false;
    size_t end = xml.find(q, pos + 1);
    if (end == std::u16string::npos) return false;
    out = xml.substr(pos + 1, end - (pos + 1));
    return true;
}

static WINAPI BOOL tt_EvtSeek(HANDLE result_set, int64_t position, HANDLE bookmark, DWORD timeout, DWORD flags)
{
    (void)timeout;
    DWORD origin = flags & EVT_SEEK_ORIGIN_MASK;
    if ((flags & ~(EVT_SEEK_ORIGIN_MASK | EVT_SEEK_STRICT)) != 0 ||
        origin < EVT_SEEK_FIRST || origin > EVT_SEEK_BOOKMARK) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string bm_xml;
    if (origin == EVT_SEEK_BOOKMARK) {
        auto bm = get_handle(bookmark);
        if (!bm || bm->kind != EvtKind::Bookmark) {
            tt_set_last_error(bookmark ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        pthread_mutex_lock(&bm->lock);
        bm_xml = bm->bookmark_xml;
        pthread_mutex_unlock(&bm->lock);
    } else if (bookmark != nullptr) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto obj = get_handle(result_set);
    if (!obj || obj->kind != EvtKind::Query) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&obj->lock);
    if (obj->events.empty()) {
        pthread_mutex_unlock(&obj->lock);
        tt_set_last_error(ERROR_NO_MORE_ITEMS);
        return FALSE;
    }
    uint64_t sz = (uint64_t)obj->events.size();
    uint64_t base = 0;
    if (origin == EVT_SEEK_FIRST) {
        base = 0;
    } else if (origin == EVT_SEEK_LAST) {
        base = sz - 1;
    } else if (origin == EVT_SEEK_CURRENT) {
        base = (uint64_t)obj->event_pos;
    } else {
        /* EVT_SEEK_BOOKMARK: locate bookmarked RecordId (and Channel if present) */
        std::u16string rec_s, ch_s;
        bool has_rec = parse_bookmark_attr(bm_xml, u"RecordId", rec_s);
        bool has_ch = parse_bookmark_attr(bm_xml, u"Channel", ch_s);
        if (has_rec && !rec_s.empty()) {
            uint64_t bm_rec_id = 0;
            bool ok_num = true;
            for (char16_t c : rec_s) {
                if (c < u'0' || c > u'9') { ok_num = false; break; }
                uint64_t d = (uint64_t)(c - u'0');
                if (bm_rec_id > (UINT64_MAX - d) / 10u) { ok_num = false; break; }
                bm_rec_id = bm_rec_id * 10u + d;
            }
            bool found = false;
            if (ok_num) {
                for (size_t i = 0; i < obj->events.size(); i++) {
                    if (obj->events[i].record_id == bm_rec_id &&
                        (!has_ch || ch_s.empty() || eq_ci(obj->events[i].channel, ch_s))) {
                        base = (uint64_t)i;
                        found = true;
                        break;
                    }
                }
            }
            if (!found) {
                if (flags & EVT_SEEK_STRICT) {
                    pthread_mutex_unlock(&obj->lock);
                    tt_set_last_error(ERROR_EVT_QUERY_RESULT_INVALID_POSITION_);
                    return FALSE;
                }
                base = sz;
                if (ok_num) {
                    for (size_t i = 0; i < obj->events.size(); i++) {
                        if (obj->events[i].record_id > bm_rec_id) { base = (uint64_t)i; break; }
                    }
                }
            }
        } else if (flags & EVT_SEEK_STRICT) {
            pthread_mutex_unlock(&obj->lock);
            tt_set_last_error(ERROR_EVT_QUERY_RESULT_INVALID_POSITION_);
            return FALSE;
        } else {
            base = 0;
        }
    }

    /* Overflow-safe computation of (base + position) against [0, sz - 1] */
    bool out_of_range = false;
    size_t target = 0;
    if (position < 0) {
        uint64_t abs_neg = (uint64_t)(-(position + 1)) + 1u;
        if (abs_neg > base) {
            out_of_range = true;
            target = 0;
        } else {
            target = (size_t)(base - abs_neg);
        }
    } else {
        uint64_t pos_u = (uint64_t)position;
        if (base >= sz || pos_u >= sz - base) {
            out_of_range = true;
            target = (size_t)sz;
        } else {
            target = (size_t)(base + pos_u);
        }
    }
    if (out_of_range && (flags & EVT_SEEK_STRICT)) {
        pthread_mutex_unlock(&obj->lock);
        tt_set_last_error(ERROR_EVT_QUERY_RESULT_INVALID_POSITION_);
        return FALSE;
    }
    obj->event_pos = target;
    pthread_mutex_unlock(&obj->lock);
    return TRUE;
}

static WINAPI BOOL tt_EvtGetQueryInfo(HANDLE query_or_sub, DWORD prop_id, DWORD buf_size, evt_variant *buf, DWORD *buf_used)
{
    if (prop_id >= EVT_QUERY_PROP_END || !buf_used || (buf_size > 0 && !buf)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(buf_used, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    auto obj = get_handle(query_or_sub);
    if (!obj || (obj->kind != EvtKind::Query && obj->kind != EvtKind::Subscription)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&obj->lock);
    std::vector<std::u16string> names = obj->query_names;
    std::vector<uint32_t> statuses = obj->query_statuses;
    pthread_mutex_unlock(&obj->lock);

    DWORD err = 0;
    bool ok = false;
    if (prop_id == EVT_QUERY_NAMES)
        ok = write_variant_string_array(names, buf_size, buf, buf_used, &err);
    else
        ok = write_variant_u32_array(statuses, buf_size, buf, buf_used, &err);
    if (!ok) tt_set_last_error(err);
    return ok ? TRUE : FALSE;
}

static WINAPI HANDLE tt_EvtCreateRenderContext(DWORD value_paths_count, const WCHAR **value_paths, DWORD flags)
{
    if (flags > EVT_RENDER_CTX_USER) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::vector<std::u16string> paths;
    if (flags == EVT_RENDER_CTX_VALUES) {
        size_t ptr_bytes = 0, vec_bytes = 0;
        if (value_paths_count == 0 || !value_paths ||
            !tt::checked_mul((size_t)value_paths_count, sizeof(const WCHAR *), &ptr_bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        if (!tt_mem_readable(value_paths, ptr_bytes)) {
            tt_set_last_error(ERROR_NOACCESS);
            return nullptr;
        }
        if (!tt::checked_mul((size_t)value_paths_count, sizeof(std::u16string), &vec_bytes) ||
            !tt::try_alloc_probe(vec_bytes)) {
            tt_set_last_error(ERROR_OUTOFMEMORY);
            return nullptr;
        }
        paths.reserve(value_paths_count);
        for (DWORD i = 0; i < value_paths_count; i++) {
            const WCHAR *vp = nullptr;
            if (!tt_peek_copy(&vp, value_paths + i, sizeof(vp))) {
                tt_set_last_error(ERROR_NOACCESS);
                return nullptr;
            }
            std::u16string s;
            DWORD err = 0;
            if (!read_guest_wstr(vp, SIZE_MAX, s, &err)) {
                tt_set_last_error(err);
                return nullptr;
            }
            if (s.empty()) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return nullptr;
            }
            paths.push_back(std::move(s));
        }
    } else {
        if (value_paths_count != 0 || value_paths != nullptr) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
    }

    auto obj = make_evt_obj(EvtKind::RenderContext);
    if (!obj) { tt_set_last_error(ERROR_OUTOFMEMORY); return nullptr; }
    obj->rc_flags = flags;
    obj->rc_paths = std::move(paths);
    HANDLE h = alloc_handle(std::move(obj));
    tt_set_last_error(h ? ERROR_SUCCESS : ERROR_OUTOFMEMORY);   /* success clears it (p13.scm.evt.ctx_system) */
    return h;
}

static WINAPI HANDLE tt_EvtCreateBookmark(const WCHAR *bookmark_xml)
{
    auto obj = make_evt_obj(EvtKind::Bookmark);
    if (!obj) { tt_set_last_error(ERROR_OUTOFMEMORY); return nullptr; }
    if (bookmark_xml) {
        std::u16string xml;
        DWORD err = 0;
        if (!read_guest_wstr(bookmark_xml, 65536, xml, &err)) {
            tt_set_last_error(err);
            return nullptr;
        }
        std::u16string canonical;
        if (!canonicalize_bookmark_xml(xml, canonical)) {
            set_extended_status(u"Malformed bookmark XML");
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        obj->bookmark_xml = std::move(canonical);
    } else {
        obj->bookmark_xml = u"<BookmarkList>\r\n</BookmarkList>";
    }
    HANDLE h = alloc_handle(std::move(obj));
    if (!h) tt_set_last_error(ERROR_OUTOFMEMORY);
    else tt_set_last_error(ERROR_SUCCESS);
    return h;
}

static WINAPI BOOL tt_EvtUpdateBookmark(HANDLE bookmark, HANDLE event)
{
    auto bm = get_handle(bookmark);
    if (!bm || bm->kind != EvtKind::Bookmark) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    auto ev = get_handle(event);
    if (!ev || ev->kind != EvtKind::Event) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&ev->lock);
    std::u16string ch = ev->ev_data.channel;
    uint64_t rec_id = ev->ev_data.record_id;
    pthread_mutex_unlock(&ev->lock);

    char num[32];
    snprintf(num, sizeof num, "%llu", (unsigned long long)rec_id);
    std::u16string rec_u16;
    for (const char *p = num; *p; p++) rec_u16.push_back((char16_t)(unsigned char)*p);

    std::u16string xml = u"<BookmarkList>\r\n  <Bookmark Channel='" + xml_escape_u16(ch) + u"' RecordId='" + rec_u16 + u"' IsCurrent='true'/>\r\n</BookmarkList>";
    pthread_mutex_lock(&bm->lock);
    bm->bookmark_xml = std::move(xml);
    pthread_mutex_unlock(&bm->lock);
    return TRUE;
}

static WINAPI BOOL tt_EvtRender(HANDLE context, HANDLE fragment, DWORD flags,
                                DWORD buf_size, void *buf, DWORD *buf_used, DWORD *prop_count)
{
    if (!buf_used || !prop_count || (buf_size > 0 && !buf)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags != EVT_RENDER_BOOKMARK && flags != EVT_RENDER_EVENT_XML && flags != EVT_RENDER_EVENT_VALUES) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(buf_used, sizeof(DWORD)) || !tt_mem_writable(prop_count, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    DWORD err = 0;
    if (flags == EVT_RENDER_BOOKMARK) {
        if (context != nullptr) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        auto bm = get_handle(fragment);
        if (!bm || bm->kind != EvtKind::Bookmark) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        pthread_mutex_lock(&bm->lock);
        std::u16string xml = bm->bookmark_xml;
        pthread_mutex_unlock(&bm->lock);
        if (!write_guest_wstr_bytes(xml, buf_size, buf, buf_used, prop_count, 0, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
        return TRUE;
    }

    if (flags == EVT_RENDER_EVENT_XML) {
        if (context != nullptr) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        auto ev = get_handle(fragment);
        if (!ev || ev->kind != EvtKind::Event) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        pthread_mutex_lock(&ev->lock);
        std::u16string xml = ev->ev_data.xml;
        pthread_mutex_unlock(&ev->lock);
        if (!write_guest_wstr_bytes(xml, buf_size, buf, buf_used, prop_count, 0, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
        return TRUE;
    }

    auto rc = get_handle(context);
    if (!rc || rc->kind != EvtKind::RenderContext) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    auto ev = get_handle(fragment);
    if (!ev || ev->kind != EvtKind::Event) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&ev->lock);
    EvtEventData ev_snap = ev->ev_data;
    pthread_mutex_unlock(&ev->lock);
    if (!render_event_values(*rc, ev_snap, buf_size, buf, buf_used, prop_count, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

static WINAPI HANDLE tt_EvtSubscribe(HANDLE session, HANDLE signal_event, const WCHAR *channel_path,
                                     const WCHAR *query, HANDLE bookmark, void *context,
                                     evt_subscribe_cb_t callback, DWORD flags)
{
    DWORD how = flags & EVT_SUB_ORIGIN_MASK;
    constexpr DWORD kValidFlags = EVT_SUB_ORIGIN_MASK | EVT_SUB_TOLERATE_ERRORS | EVT_SUB_STRICT;
    if (!how || (flags & ~kValidFlags) != 0 || (!signal_event == !callback)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!validate_session(session)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if (how == EVT_SUB_AFTER_BOOKMARK) {
        if (!bookmark) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        auto bm = get_handle(bookmark);
        if (!bm || bm->kind != EvtKind::Bookmark) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
    } else if (bookmark != nullptr) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }

    DWORD err = 0;
    std::u16string q_str;
    if (query) {
        if (!read_guest_wstr(query, 65536, q_str, &err)) {
            tt_set_last_error(err);
            return nullptr;
        }
        std::u16string qt = trim_u16(q_str);
        if (!qt.empty() && qt.front() == u'<' && !validate_xml_query(qt)) {
            set_extended_status(u"Malformed structured XML query");
            tt_set_last_error(ERROR_EVT_MALFORMED_XML_TEXT_);
            return nullptr;
        }
        if ((qt.empty() || qt.front() != u'<') && !xpath_query_ok(qt)) {
            tt_set_last_error(ERROR_EVT_INVALID_QUERY_);
            return nullptr;
        }
    }

    std::u16string canonical;
    if (channel_path) {
        std::u16string p;
        if (!read_guest_wstr(channel_path, 512, p, &err)) {
            tt_set_last_error(err);
            return nullptr;
        }
        if (!is_valid_channel_path(p)) {
            tt_set_last_error(ERROR_EVT_INVALID_CHANNEL_PATH_);
            return nullptr;
        }
        if (!find_channel_canonical(p, canonical)) {
            tt_set_last_error(ERROR_EVT_CHANNEL_NOT_FOUND_);
            return nullptr;
        }
    } else {
        if (!validate_xml_query(q_str)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        canonical = u"Application";
    }

    auto obj = make_evt_obj(EvtKind::Subscription);
    if (!obj) { tt_set_last_error(ERROR_OUTOFMEMORY); return nullptr; }
    obj->query_names.push_back(canonical);
    obj->query_statuses.push_back(ERROR_SUCCESS);
    obj->signal_event = signal_event;
    obj->cb_context = context;
    obj->callback = callback;
    obj->flags = flags;
    if (how == 2u /* EvtSubscribeStartAtOldestRecord */) {
        std::vector<EvtEventData> all_ev;
        load_classic_evt_records(canonical, false, all_ev);
        for (auto &ev : all_ev) {
            if (q_str.empty() || xpath_matches_event(q_str, ev)) {
                if (!tt::try_vec_grow(obj->events, obj->events.size() + 1u)) break;
                obj->events.push_back(std::move(ev));
            }
        }
    }
    bool have_events = !obj->events.empty();
    HANDLE h = alloc_handle(std::move(obj));
    if (!h) { tt_set_last_error(ERROR_OUTOFMEMORY); return nullptr; }
    if (have_events && signal_event) {
        auto pSetEvent = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "SetEvent");
        if (pSetEvent) pSetEvent(signal_event);
    }
    tt_set_last_error(ERROR_SUCCESS);
    return h;
}

static WINAPI DWORD tt_EvtGetExtendedStatus(DWORD buf_size, WCHAR *buf, DWORD *buf_used)
{
    std::u16string msg = get_extended_status();
    DWORD err = 0;
    if (!write_guest_wstr_chars(msg, buf_size, buf, buf_used, &err)) {
        tt_set_last_error(err);
        return err;
    }
    return ERROR_SUCCESS;
}

static WINAPI HANDLE tt_EvtOpenPublisherEnum(HANDLE session, DWORD flags)
{
    if (!validate_session(session)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if (flags != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    auto obj = make_evt_obj(EvtKind::PublisherEnum);
    if (!obj) { tt_set_last_error(ERROR_OUTOFMEMORY); return nullptr; }
    obj->items = enumerate_all_publishers();
    HANDLE h = alloc_handle(std::move(obj));
    tt_set_last_error(h ? ERROR_SUCCESS : ERROR_OUTOFMEMORY);
    return h;
}

static WINAPI BOOL tt_EvtNextPublisherId(HANDLE pub_enum, DWORD buf_size, WCHAR *buf, DWORD *buf_used)
{
    if (!buf_used) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(buf_used, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (buf_size > 0 && !buf) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto obj = get_handle(pub_enum);
    if (!obj || obj->kind != EvtKind::PublisherEnum) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return evt_next_enum_item(obj.get(), buf_size, buf, buf_used);
}

static WINAPI HANDLE tt_EvtOpenPublisherMetadata(HANDLE session, const WCHAR *publisher_id,
                                                 const WCHAR *log_file_path, DWORD locale, DWORD flags)
{
    if (!validate_session(session)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if (flags != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::u16string pid;
    DWORD err = 0;
    if (!read_guest_wstr(publisher_id, 512, pid, &err)) {
        tt_set_last_error(err);
        return nullptr;
    }
    if (log_file_path) {
        std::u16string lp;
        if (!read_guest_wstr(log_file_path, 32768, lp, &err)) {
            tt_set_last_error(err);
            return nullptr;
        }
    }
    PublisherInfo info;
    if (!pid.empty() && !lookup_publisher(pid, info)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    auto obj = make_evt_obj(EvtKind::PublisherMetadata);
    if (!obj) { tt_set_last_error(ERROR_OUTOFMEMORY); return nullptr; }
    obj->pub_info = std::move(info);
    obj->locale = locale;
    HANDLE h = alloc_handle(std::move(obj));
    tt_set_last_error(h ? ERROR_SUCCESS : ERROR_OUTOFMEMORY);
    return h;
}

static WINAPI BOOL tt_EvtGetPublisherMetadataProperty(HANDLE pub_meta, DWORD prop_id, DWORD flags,
                                                      DWORD buf_size, evt_variant *buf, DWORD *buf_used)
{
    if (flags != 0 || prop_id >= EVT_PUB_META_END || !buf_used || (buf_size > 0 && !buf)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(buf_used, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    auto obj = get_handle(pub_meta);
    if (!obj || obj->kind != EvtKind::PublisherMetadata) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&obj->lock);
    PublisherInfo info = obj->pub_info;
    pthread_mutex_unlock(&obj->lock);

    DWORD err = 0;
    bool ok = false;
    evt_variant v = {};
    switch (prop_id) {
    case EVT_PUB_META_GUID:
        ok = write_variant_guid(info.guid, false, buf_size, buf, buf_used, &err);
        break;
    case EVT_PUB_META_RESOURCE_FILE:
        ok = write_variant_string(info.resource_file, info.resource_file.empty(), buf_size, buf, buf_used, &err);
        break;
    case EVT_PUB_META_PARAM_FILE:
        ok = write_variant_string(info.param_file, info.param_file.empty(), buf_size, buf, buf_used, &err);
        break;
    case EVT_PUB_META_MESSAGE_FILE:
        ok = write_variant_string(info.message_file, info.message_file.empty(), buf_size, buf, buf_used, &err);
        break;
    case EVT_PUB_META_HELP_LINK:
        ok = write_variant_string(info.help_link, info.help_link.empty(), buf_size, buf, buf_used, &err);
        break;
    case EVT_PUB_META_PUBLISHER_MSG_ID:
        v.UInt32Val = 0xFFFFFFFFu;
        v.Type = EVT_VAR_TYPE_UINT32;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        break;
    case EVT_PUB_META_CHANNEL_REFS:
    case EVT_PUB_META_LEVELS:
    case EVT_PUB_META_TASKS:
    case EVT_PUB_META_OPCODES:
    case EVT_PUB_META_KEYWORDS: {
        if (buf_size < sizeof(evt_variant)) {
            *buf_used = (DWORD)sizeof(evt_variant);
            err = ERROR_INSUFFICIENT_BUFFER;
            ok = false;
            break;
        }
        HANDLE ah = alloc_handle(make_evt_obj(EvtKind::ObjectArray));
        if (!ah) {
            err = ERROR_OUTOFMEMORY;
            ok = false;
            break;
        }
        v.EvtHandleVal = ah;
        v.Type = EVT_VAR_TYPE_EVT_HANDLE;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
        if (!ok) close_handle(ah);
        break;
    }
    default:
        err = ERROR_INVALID_PARAMETER;
        ok = false;
        break;
    }
    if (!ok) tt_set_last_error(err);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_EvtGetObjectArraySize(HANDLE object_array, DWORD *size_out)
{
    if (!size_out) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(size_out, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    auto obj = get_handle(object_array);
    if (!obj || obj->kind != EvtKind::ObjectArray) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&obj->lock);
    DWORD sz = (DWORD)obj->items.size();
    pthread_mutex_unlock(&obj->lock);
    *size_out = sz;
    return TRUE;
}

static WINAPI BOOL tt_EvtGetObjectArrayProperty(HANDLE object_array, DWORD prop_id, DWORD array_index,
                                                DWORD flags, DWORD buf_size, evt_variant *buf, DWORD *buf_used)
{
    (void)prop_id;
    if (flags != 0 || !buf_used || (buf_size > 0 && !buf)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(buf_used, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    auto obj = get_handle(object_array);
    if (!obj || obj->kind != EvtKind::ObjectArray) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&obj->lock);
    size_t n = obj->items.size();
    uint64_t k = ((uint64_t)array_index << 32) | prop_id;
    bool has_prop = false;
    bool has_str = false;
    evt_variant stored{};
    std::u16string stored_str;
    if (array_index < n) {
        auto sit = obj->obj_array_strs.find(k);
        if (sit != obj->obj_array_strs.end()) {
            stored_str = sit->second;
            has_str = true;
        } else {
            auto pit = obj->obj_array_props.find(k);
            if (pit != obj->obj_array_props.end()) {
                stored = pit->second;
                has_prop = true;
            }
        }
    }
    pthread_mutex_unlock(&obj->lock);
    if (array_index >= n) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD err = 0;
    bool ok = false;
    if (has_str) {
        ok = write_variant_string(stored_str, false, buf_size, buf, buf_used, &err);
    } else if (has_prop) {
        ok = write_variant_scalar(stored, buf_size, buf, buf_used, &err);
    } else {
        evt_variant v = {};
        v.Type = EVT_VAR_TYPE_NULL;
        ok = write_variant_scalar(v, buf_size, buf, buf_used, &err);
    }
    if (!ok) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_EvtGetEventInfo(HANDLE event, DWORD prop_id, DWORD buf_size, evt_variant *buf, DWORD *buf_used)
{
    if (prop_id >= EVT_EVENT_PROP_END || !buf_used || (buf_size > 0 && !buf)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(buf_used, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    auto ev = get_handle(event);
    if (!ev || ev->kind != EvtKind::Event) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&ev->lock);
    std::u16string ch = ev->ev_data.channel;
    pthread_mutex_unlock(&ev->lock);

    DWORD err = 0;
    bool ok = false;
    if (prop_id == EVT_EVENT_PATH) {
        ok = write_variant_string(ch, ch.empty(), buf_size, buf, buf_used, &err);
    } else {
        std::vector<uint32_t> ids = { 0 };
        ok = write_variant_u32_array(ids, buf_size, buf, buf_used, &err);
    }
    if (!ok) tt_set_last_error(err);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_EvtFormatMessage(HANDLE pub_meta, HANDLE event, DWORD msg_id, DWORD value_count,
                                       evt_variant *values, DWORD flags, DWORD buf_size, WCHAR *buf, DWORD *buf_used)
{
    (void)msg_id;
    if (!buf_used || (buf_size > 0 && !buf) || flags < EVT_FMT_MSG_EVENT || flags > EVT_FMT_MSG_XML) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(buf_used, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (value_count > 0) {
        if (!values || (size_t)value_count > SIZE_MAX / sizeof(evt_variant)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_mem_readable(values, (size_t)value_count * sizeof(evt_variant))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (pub_meta) {
        auto pm = get_handle(pub_meta);
        if (!pm || pm->kind != EvtKind::PublisherMetadata) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
    }
    if (flags == EVT_FMT_MSG_ID) {
        if (!pub_meta) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *buf_used = 0;
        tt_set_last_error(ERROR_EVT_MESSAGE_ID_NOT_FOUND_);
        return FALSE;
    }
    auto ev = get_handle(event);
    if (!ev || ev->kind != EvtKind::Event) {
        tt_set_last_error(event ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    pthread_mutex_lock(&ev->lock);
    EvtEventData snap = ev->ev_data;
    pthread_mutex_unlock(&ev->lock);

    std::u16string text;
    switch (flags) {
    case EVT_FMT_MSG_CHANNEL: text = snap.channel; break;
    case EVT_FMT_MSG_PROVIDER: text = snap.provider_name; break;
    case EVT_FMT_MSG_XML: text = snap.xml; break;
    case EVT_FMT_MSG_LEVEL:
        switch (snap.level) {
        case 1: text = u"Critical"; break;
        case 2: text = u"Error"; break;
        case 3: text = u"Warning"; break;
        case 4: text = u"Information"; break;
        case 5: text = u"Verbose"; break;
        default: text = u"LogAlways"; break;
        }
        break;
    default:
        *buf_used = 0;
        tt_set_last_error(ERROR_EVT_MESSAGE_NOT_FOUND_);
        return FALSE;
    }
    DWORD err = 0;
    if (!write_guest_wstr_chars(text, buf_size, buf, buf_used, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

static WINAPI HANDLE tt_EvtOpenEventMetadataEnum(HANDLE pub_meta, DWORD flags)
{
    if (flags != 0 || !pub_meta) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    auto pm = get_handle(pub_meta);
    if (!pm || pm->kind != EvtKind::PublisherMetadata) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    HANDLE h = alloc_handle(make_evt_obj(EvtKind::EventMetadataEnum));
    if (!h) tt_set_last_error(ERROR_OUTOFMEMORY);
    return h;
}

static WINAPI HANDLE tt_EvtNextEventMetadata(HANDLE enum_handle, DWORD flags)
{
    if (flags != 0 || !enum_handle) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    auto obj = get_handle(enum_handle);
    if (!obj || obj->kind != EvtKind::EventMetadataEnum) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    tt_set_last_error(ERROR_NO_MORE_ITEMS);
    return nullptr;
}

static WINAPI BOOL tt_EvtGetEventMetadataProperty(HANDLE event_meta, DWORD prop_id, DWORD flags,
                                                  DWORD buf_size, evt_variant *buf, DWORD *buf_used)
{
    (void)prop_id;
    if (flags != 0 || !buf_used || (buf_size > 0 && !buf)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(buf_used, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    auto obj = get_handle(event_meta);
    if (!obj || obj->kind != EvtKind::EventMetadata) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    *buf_used = 0;
    tt_set_last_error(1168u /* ERROR_NOT_FOUND */);
    return FALSE;
}

static WINAPI BOOL tt_EvtSetObjectArrayProperty(HANDLE object_array, DWORD prop_id, DWORD array_index,
                                                DWORD flags, evt_variant *prop_val)
{
    if (flags != 0 || !prop_val) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_readable(prop_val, sizeof(evt_variant))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    evt_variant v{};
    memcpy(&v, prop_val, sizeof(v));
    bool is_str = (v.Type == EVT_VAR_TYPE_STRING);
    std::u16string s;
    if (is_str && v.StringVal) {
        DWORD err = 0;
        if (!read_guest_wstr(v.StringVal, 4096, s, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
    }
    auto obj = get_handle(object_array);
    if (!obj || obj->kind != EvtKind::ObjectArray) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&obj->lock);
    size_t n = obj->items.size();
    if (array_index < n) {
        uint64_t k = ((uint64_t)array_index << 32) | prop_id;
        if (is_str) {
            obj->obj_array_props.erase(k);
            obj->obj_array_strs[k] = std::move(s);
        } else {
            obj->obj_array_strs.erase(k);
            obj->obj_array_props[k] = v;
        }
    }
    pthread_mutex_unlock(&obj->lock);
    if (array_index >= n) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_EvtIntAssertConfig(HANDLE session, const WCHAR *manifest_path, DWORD flags)
{
    (void)flags;
    if (session) {
        auto s = get_handle(session);
        if (!s || s->kind != EvtKind::Session) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    if (!manifest_path) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string path;
    DWORD err = 0;
    if (!read_guest_wstr(manifest_path, 32768, path, &err)) { tt_set_last_error(err); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_EvtIntRetractConfig(HANDLE session, const WCHAR *manifest_path, DWORD flags)
{
    return tt_EvtIntAssertConfig(session, manifest_path, flags);
}

/* Win11 26100 ABI: @32 (8 args), returns Win32 DWORD error code without modifying GLE */
static WINAPI DWORD tt_EvtIntCreateBinXMLFromCustomXML(
    const WCHAR *xml, const void *a2, DWORD a3, void *a4,
    DWORD buf_size, BYTE *buf, DWORD *buf_used, DWORD *err_info)
{
    (void)a2; (void)a3; (void)a4;
    if (!xml || !buf_used || (buf_size > 0 && !buf)) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(buf_used, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (err_info && !tt_mem_writable(err_info, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    std::u16string s;
    DWORD err = 0;
    if (!read_guest_wstr(xml, 65536, s, &err)) return err ? err : ERROR_INVALID_PARAMETER;
    std::vector<uint8_t> bin;
    if (!encode_custom_xml_to_binxml(s, bin)) {
        *buf_used = 0;
        if (err_info) *err_info = 0;
        return ERROR_EVT_MALFORMED_XML_TEXT_;
    }
    DWORD need = (DWORD)bin.size();
    *buf_used = need;
    if (err_info) *err_info = 0;
    if (buf_size < need) return ERROR_INSUFFICIENT_BUFFER;
    if (need > 0 && !tt_mem_writable(buf, need)) return ERROR_NOACCESS;
    if (need > 0) memcpy(buf, bin.data(), need);
    return ERROR_SUCCESS;
}

static WINAPI HANDLE tt_EvtIntCreateLocalLogfile(const WCHAR *path, DWORD flags)
{
    (void)flags;
    if (!path) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::u16string p;
    DWORD err = 0;
    if (!read_guest_wstr(path, 32768, p, &err)) { tt_set_last_error(err); return nullptr; }
    if (p.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    DWORD we = write_empty_evtx_file(p);
    if (we != ERROR_SUCCESS) { tt_set_last_error(we); return nullptr; }
    auto obj = make_evt_obj(EvtKind::Log);
    if (!obj) { tt_set_last_error(ERROR_OUTOFMEMORY); return nullptr; }
    obj->log_path = p;
    obj->log_is_file = true;
    (void)inspect_evtx_file(p, obj->log_info);
    HANDLE h = alloc_handle(std::move(obj));
    if (!h) { tt_set_last_error(ERROR_OUTOFMEMORY); return nullptr; }
    tt_set_last_error(ERROR_SUCCESS);
    return h;
}

static WINAPI BOOL tt_EvtIntGetClassicLogDisplayName(HANDLE session, const WCHAR *log_name, DWORD locale, DWORD flags,
                                                     DWORD buf_size, WCHAR *buf, DWORD *buf_used)
{
    (void)locale; (void)flags;
    if (!log_name || !buf_used || (buf_size > 0 && !buf)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(buf_used, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (session) {
        auto s = get_handle(session);
        if (!s || s->kind != EvtKind::Session) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    std::u16string name;
    DWORD err = 0;
    if (!read_guest_wstr(log_name, 512, name, &err)) { tt_set_last_error(err); return FALSE; }
    if (!write_guest_wstr_chars(name, buf_size, buf, buf_used, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_EvtIntRenderResourceEventTemplate(void)
{
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI DWORD tt_EvtIntReportEventAndSourceAsync(HANDLE session, const WCHAR *provider_name, DWORD event_id,
                                                       DWORD flags, DWORD category, DWORD type, void *user_sid,
                                                       WORD num_strings, DWORD data_size, const WCHAR **strings,
                                                       void *raw_data)
{
    (void)event_id; (void)flags; (void)category; (void)type; (void)user_sid; (void)num_strings; (void)data_size; (void)strings; (void)raw_data;
    if (session) {
        auto s = get_handle(session);
        if (!s || s->kind != EvtKind::Session) return ERROR_INVALID_HANDLE;
    }
    if (!provider_name) return ERROR_INVALID_PARAMETER;
    std::u16string prov;
    DWORD err = 0;
    if (!read_guest_wstr(provider_name, 512, prov, &err)) return err;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_EvtIntReportAuthzEventAndSourceAsync(HANDLE session, const WCHAR *provider_name, DWORD event_id,
                                                            DWORD flags, DWORD category, DWORD type, void *user_sid,
                                                            WORD num_strings, DWORD data_size, const WCHAR **strings,
                                                            void *raw_data)
{
    return tt_EvtIntReportEventAndSourceAsync(session, provider_name, event_id, flags, category, type, user_sid,
                                              num_strings, data_size, strings, raw_data);
}

static WINAPI DWORD tt_EvtIntSysprepCleanup(void)
{
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_EvtIntWriteXmlEventToLocalLogfile(HANDLE logfile, const WCHAR *xml, DWORD flags)
{
    (void)flags;
    if (!xml) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string s;
    DWORD err = 0;
    if (!read_guest_wstr(xml, 65536, s, &err)) { tt_set_last_error(err); return FALSE; }
    auto obj = get_handle(logfile);
    if (!obj || obj->kind != EvtKind::Log) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    EvtEventData ev;
    if (!parse_event_xml_record(s, ev)) {
        tt_set_last_error(ERROR_EVT_MALFORMED_XML_TEXT_);
        return FALSE;
    }
    DWORD io_err = ERROR_SUCCESS;
    std::u16string log_path;
    bool log_is_file = false;
    {
        tt::ScopedLock lk(obj->lock);
        log_is_file = obj->log_is_file;
        log_path = obj->log_path;
    }
    if (!log_is_file || log_path.empty()) {
        io_err = ERROR_INVALID_HANDLE;
    } else {
        std::string u8 = u16_to_utf8(log_path);
        char *up = u8.empty() ? nullptr : tt_win_to_unix(u8.c_str());
        if (!up) {
            io_err = ERROR_PATH_NOT_FOUND;
        } else {
            int fd = open_eintr(up, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            int open_errno = errno;
            free(up);
            if (fd < 0) {
                io_err = (open_errno == ENOENT) ? ERROR_FILE_NOT_FOUND :
                         (open_errno == EACCES || open_errno == EPERM) ? ERROR_ACCESS_DENIED : 29u /* ERROR_WRITE_FAULT */;
            } else if (tt_flock_lock_ns(fd, LOCK_EX) != 0) {
                ::close(fd);
                io_err = 29u /* ERROR_WRITE_FAULT */;
            } else {
                struct stat st = {};
                uint8_t hdr[128] = {};
                if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 4096 ||
                    !pread_all(fd, hdr, sizeof hdr, 0) || memcmp(hdr, "ElfFile\0", 8) != 0) {
                    io_err = ERROR_EVT_INVALID_EVENT_DATA_;
                } else {
                    uint32_t rec_hdr[2] = { LOCAL_EVTX_REC_MAGIC, (uint32_t)s.size() };
                    off_t pos = st.st_size;
                    size_t nbytes = s.size() * sizeof(char16_t);
                    if (!pwrite_all(fd, rec_hdr, sizeof rec_hdr, pos) ||
                        (nbytes && !pwrite_all(fd, s.data(), nbytes, pos + 8))) {
                        int tr;
                        do { tr = ::ftruncate(fd, pos); } while (tr < 0 && errno == EINTR);
                        io_err = 29u /* ERROR_WRITE_FAULT */;
                    } else {
                        uint8_t new_hdr[128];
                        memcpy(new_hdr, hdr, sizeof hdr);
                        uint64_t next_rec = 1;
                        uint16_t num_chunks = 0;
                        memcpy(&next_rec, new_hdr + 24, 8);
                        memcpy(&num_chunks, new_hdr + 42, 2);
                        next_rec++;
                        if (num_chunks == 0) num_chunks = 1;
                        memcpy(new_hdr + 24, &next_rec, 8);
                        memcpy(new_hdr + 42, &num_chunks, 2);
                        uint32_t crc = tt_crc32(new_hdr, 120);
                        memcpy(new_hdr + 124, &crc, 4);
                        if (!pwrite_all(fd, new_hdr, sizeof new_hdr, 0) || tt_fd_sync(fd, false) != 0) {
                            (void)pwrite_all(fd, hdr, sizeof hdr, 0);
                            int tr;
                            do { tr = ::ftruncate(fd, pos); } while (tr < 0 && errno == EINTR);
                            (void)tt_fd_sync(fd, false);
                            io_err = 29u /* ERROR_WRITE_FAULT */;
                        }
                    }
                }
                if (tt_flock_close_ns(fd) != 0 && io_err == ERROR_SUCCESS)
                    io_err = 29u /* ERROR_WRITE_FAULT */;
            }
        }
    }
    if (io_err != ERROR_SUCCESS) {
        tt_set_last_error(io_err);
        return FALSE;
    }
    tt_set_last_error(ERROR_SUCCESS);
    return TRUE;
}

TT_EXPORTS("wevtapi", wevtapi,
    TT_X(EvtArchiveExportedLog),
    TT_X(EvtCancel),
    TT_X(EvtClearLog),
    TT_X(EvtClose),
    TT_X(EvtCreateBookmark),
    TT_X(EvtCreateRenderContext),
    TT_X(EvtExportLog),
    TT_X(EvtFormatMessage),
    TT_X(EvtGetChannelConfigProperty),
    TT_X(EvtGetEventInfo),
    TT_X(EvtGetEventMetadataProperty),
    TT_X(EvtGetExtendedStatus),
    TT_X(EvtGetLogInfo),
    TT_X(EvtGetObjectArrayProperty),
    TT_X(EvtGetObjectArraySize),
    TT_X(EvtGetPublisherMetadataProperty),
    TT_X(EvtGetQueryInfo),
    TT_X(EvtIntAssertConfig),
    TT_X(EvtIntCreateBinXMLFromCustomXML),
    TT_X(EvtIntCreateLocalLogfile),
    TT_X(EvtIntGetClassicLogDisplayName),
    TT_X(EvtIntRenderResourceEventTemplate),
    TT_X(EvtIntReportAuthzEventAndSourceAsync),
    TT_X(EvtIntReportEventAndSourceAsync),
    TT_X(EvtIntRetractConfig),
    TT_X(EvtIntSysprepCleanup),
    TT_X(EvtIntWriteXmlEventToLocalLogfile),
    TT_X(EvtNext),
    TT_X(EvtNextChannelPath),
    TT_X(EvtNextEventMetadata),
    TT_X(EvtNextPublisherId),
    TT_X(EvtOpenChannelConfig),
    TT_X(EvtOpenChannelEnum),
    TT_X(EvtOpenEventMetadataEnum),
    TT_X(EvtOpenLog),
    TT_X(EvtOpenPublisherEnum),
    TT_X(EvtOpenPublisherMetadata),
    TT_X(EvtOpenSession),
    TT_X(EvtQuery),
    TT_X(EvtRender),
    TT_X(EvtSaveChannelConfig),
    TT_X(EvtSeek),
    TT_X(EvtSetChannelConfigProperty),
    TT_X(EvtSetObjectArrayProperty),
    TT_X(EvtSubscribe),
    TT_X(EvtUpdateBookmark))
