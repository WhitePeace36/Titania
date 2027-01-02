/*
 * odbc32.dll (118) + odbccp32.dll (52) + odbccu32.dll (36) = 206 REAL-Wine exports.
 *
 * Implements:
 * - odbc32.dll: Windows ODBC 3.80 Driver Manager with real handle hierarchy
 *   (ENV / DBC / STMT / DESC), attribute/option stores, per-handle diagnostic
 *   records (SQLGetDiagRecA/W, SQLGetDiagFieldA/W, SQLErrorA/W), Registry-backed
 *   SQLDataSourcesA/W and SQLDriversA/W, SQLGetFunctions, SQLGetInfoA/W, plus
 *   optional dlopen("libodbc.so.2") host unixODBC backend when installed.
 * - odbccp32.dll: Real Registry-backed ODBC Installer / DSN Configurator
 *   (HKCU/HKLM\SOFTWARE\ODBC\ODBC.INI & ODBCINST.INI), file DSN INI I/O,
 *   config mode routing, and 8-slot installer error stack.
 * - odbccu32.dll: All 36 ODBC Cursor Library entrypoints wired to odbc32.
 */
#include "titania.h"
#include "util/sysv_lock.h"

#define ODBC_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
#include "util/ascii.h"
#include "util/box_vec.h"
#include "util/fd_io.h"
#include "util/file_save.h"
#include "util/str_conv.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/reg_list.h"
#include "util/try_alloc.h"
#include "util/code_ptr.h"
#include "util/unwind_undo.h"
#include "util/call_refs.h"
#include <ctype.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include <atomic>
#include <deque>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

/* ---- ODBC Standard Types (Win32 & Win64 exact ABI) ---- */
using SQLCHAR = unsigned char;
using SQLWCHAR = WCHAR;
using SQLSMALLINT = int16_t;
using SQLUSMALLINT = uint16_t;
using SQLINTEGER = int32_t;
using SQLUINTEGER = uint32_t;
using SQLLEN = intptr_t;
using SQLULEN = uintptr_t;
using SQLSETPOSIROW = uintptr_t;
using SQLRETURN = uint32_t; /* Zero-extend 16-bit SQLRETURN in EAX to match Win26100 x64/x86 ABI */
using SQLHANDLE = void *;
using SQLHENV = SQLHANDLE;
using SQLHDBC = SQLHANDLE;
using SQLHSTMT = SQLHANDLE;
using SQLHDESC = SQLHANDLE;
using SQLHWND = HWND;
using SQLPOINTER = void *;
using UWORD = uint16_t;
using HKEY = HANDLE;

/* Registry constants */
static inline HKEY HKEY_CURRENT_USER_() { return reinterpret_cast<HKEY>(static_cast<uintptr_t>(0x80000001u)); }
static inline HKEY HKEY_LOCAL_MACHINE_() { return reinterpret_cast<HKEY>(static_cast<uintptr_t>(0x80000002u)); }
#define HKEY_CURRENT_USER_ (HKEY_CURRENT_USER_())
#define HKEY_LOCAL_MACHINE_ (HKEY_LOCAL_MACHINE_())
constexpr DWORD KEY_READ_ = 0x20019u;
constexpr DWORD KEY_WRITE_ = 0x20006u;
constexpr DWORD KEY_ALL_ACCESS_ = 0xF003Fu;
constexpr DWORD REG_SZ_ = 1u;
constexpr DWORD REG_DWORD_ = 4u;

/* ODBC Return Codes */
constexpr SQLRETURN SQL_SUCCESS_ = 0;
constexpr SQLRETURN SQL_SUCCESS_WITH_INFO_ = 1;
constexpr SQLRETURN SQL_NO_DATA_ = 100;
constexpr SQLRETURN SQL_ERROR_ = 0xFFFFu;
constexpr SQLRETURN SQL_INVALID_HANDLE_ = 0xFFFEu;

/* Handle Types */
constexpr SQLSMALLINT SQL_HANDLE_ENV_ = 1;
constexpr SQLSMALLINT SQL_HANDLE_DBC_ = 2;
constexpr SQLSMALLINT SQL_HANDLE_STMT_ = 3;
constexpr SQLSMALLINT SQL_HANDLE_DESC_ = 4;

/* Length sentinels */
constexpr SQLSMALLINT SQL_NTS_ = -3;

/* Fetch Directions */
constexpr SQLUSMALLINT SQL_FETCH_NEXT_ = 1;
constexpr SQLUSMALLINT SQL_FETCH_FIRST_ = 2;
constexpr SQLUSMALLINT SQL_FETCH_FIRST_USER_ = 31;
constexpr SQLUSMALLINT SQL_FETCH_FIRST_SYSTEM_ = 32;

/* Env Attributes */
constexpr SQLINTEGER SQL_ATTR_ODBC_VERSION_ = 200;
constexpr SQLINTEGER SQL_ATTR_CONNECTION_POOLING_ = 201;
constexpr SQLINTEGER SQL_ATTR_CP_MATCH_ = 202;
constexpr SQLINTEGER SQL_ATTR_OUTPUT_NTS_ = 10001;

/* Conn Attributes */
constexpr SQLINTEGER SQL_ATTR_ACCESS_MODE_ = 101;
constexpr SQLINTEGER SQL_ATTR_AUTOCOMMIT_ = 102;
constexpr SQLINTEGER SQL_ATTR_LOGIN_TIMEOUT_ = 103;
constexpr SQLINTEGER SQL_ATTR_TRACE_ = 104;
constexpr SQLINTEGER SQL_ATTR_TRACEFILE_ = 105;
constexpr SQLINTEGER SQL_ATTR_TRANSLATE_LIB_ = 106;
constexpr SQLINTEGER SQL_ATTR_TRANSLATE_OPTION_ = 107;
constexpr SQLINTEGER SQL_ATTR_TXN_ISOLATION_ = 108;
constexpr SQLINTEGER SQL_ATTR_CURRENT_CATALOG_ = 109;
constexpr SQLINTEGER SQL_ATTR_ODBC_CURSORS_ = 110;
constexpr SQLINTEGER SQL_ATTR_QUIET_MODE_ = 111;
constexpr SQLINTEGER SQL_ATTR_PACKET_SIZE_ = 112;
constexpr SQLINTEGER SQL_ATTR_CONNECTION_TIMEOUT_ = 113;
constexpr SQLINTEGER SQL_ATTR_DISCONNECT_BEHAVIOR_ = 114;
constexpr SQLINTEGER SQL_ATTR_ENLIST_IN_DTC_ = 1207;
constexpr SQLINTEGER SQL_ATTR_CONNECTION_DEAD_ = 1209;
constexpr SQLINTEGER SQL_ATTR_METADATA_ID_ = 10014;
constexpr SQLINTEGER SQL_ATTR_ASYNC_ENABLE_ = 4;

/* Stmt Attributes */
constexpr SQLINTEGER SQL_ATTR_QUERY_TIMEOUT_ = 0;
constexpr SQLINTEGER SQL_ATTR_MAX_ROWS_ = 1;
constexpr SQLINTEGER SQL_ATTR_NOSCAN_ = 2;
constexpr SQLINTEGER SQL_ATTR_MAX_LENGTH_ = 3;
constexpr SQLINTEGER SQL_ATTR_CURSOR_TYPE_ = 6;
constexpr SQLINTEGER SQL_ATTR_CONCURRENCY_ = 7;
constexpr SQLINTEGER SQL_ATTR_KEYSET_SIZE_ = 8;
constexpr SQLINTEGER SQL_ATTR_ROWSET_SIZE_ = 9;
constexpr SQLINTEGER SQL_ATTR_SIMULATE_CURSOR_ = 10;
constexpr SQLINTEGER SQL_ATTR_RETRIEVE_DATA_ = 11;
constexpr SQLINTEGER SQL_ATTR_USE_BOOKMARKS_ = 12;
constexpr SQLINTEGER SQL_ATTR_ROW_NUMBER_ = 14;
constexpr SQLINTEGER SQL_ATTR_ENABLE_AUTO_IPD_ = 15;
constexpr SQLINTEGER SQL_ATTR_FETCH_BOOKMARK_PTR_ = 16;
constexpr SQLINTEGER SQL_ATTR_PARAM_BIND_OFFSET_PTR_ = 17;
constexpr SQLINTEGER SQL_ATTR_PARAM_BIND_TYPE_ = 18;
constexpr SQLINTEGER SQL_ATTR_PARAM_OPERATION_PTR_ = 19;
constexpr SQLINTEGER SQL_ATTR_PARAM_STATUS_PTR_ = 20;
constexpr SQLINTEGER SQL_ATTR_PARAMS_PROCESSED_PTR_ = 21;
constexpr SQLINTEGER SQL_ATTR_PARAMSET_SIZE_ = 22;
constexpr SQLINTEGER SQL_ATTR_ROW_BIND_OFFSET_PTR_ = 23;
constexpr SQLINTEGER SQL_ATTR_ROW_OPERATION_PTR_ = 24;
constexpr SQLINTEGER SQL_ATTR_ROW_STATUS_PTR_ = 25;
constexpr SQLINTEGER SQL_ATTR_ROWS_FETCHED_PTR_ = 26;
constexpr SQLINTEGER SQL_ATTR_ROW_ARRAY_SIZE_ = 27;
constexpr SQLINTEGER SQL_ATTR_ROW_BIND_TYPE_ = 5;
constexpr SQLINTEGER SQL_ATTR_APP_ROW_DESC_ = 10010;
constexpr SQLINTEGER SQL_ATTR_APP_PARAM_DESC_ = 10011;
constexpr SQLINTEGER SQL_ATTR_IMP_ROW_DESC_ = 10012;
constexpr SQLINTEGER SQL_ATTR_IMP_PARAM_DESC_ = 10013;
constexpr SQLINTEGER SQL_ATTR_CURSOR_SCROLLABLE_ = -1;
constexpr SQLINTEGER SQL_ATTR_CURSOR_SENSITIVITY_ = -2;

/* FreeStmt Options */
constexpr SQLUSMALLINT SQL_CLOSE_ = 0;
constexpr SQLUSMALLINT SQL_DROP_ = 1;
constexpr SQLUSMALLINT SQL_UNBIND_ = 2;
constexpr SQLUSMALLINT SQL_RESET_PARAMS_ = 3;

/* Desc Fields */
constexpr SQLSMALLINT SQL_DESC_COUNT_ = 1001;
constexpr SQLSMALLINT SQL_DESC_TYPE_ = 1002;
constexpr SQLSMALLINT SQL_DESC_LENGTH_ = 1003;
constexpr SQLSMALLINT SQL_DESC_OCTET_LENGTH_PTR_ = 1004;
constexpr SQLSMALLINT SQL_DESC_PRECISION_ = 1005;
constexpr SQLSMALLINT SQL_DESC_SCALE_ = 1006;
constexpr SQLSMALLINT SQL_DESC_DATETIME_INTERVAL_CODE_ = 1007;
constexpr SQLSMALLINT SQL_DESC_NULLABLE_ = 1008;
constexpr SQLSMALLINT SQL_DESC_INDICATOR_PTR_ = 1009;
constexpr SQLSMALLINT SQL_DESC_DATA_PTR_ = 1010;
constexpr SQLSMALLINT SQL_DESC_NAME_ = 1011;
constexpr SQLSMALLINT SQL_DESC_UNNAMED_ = 1012;
constexpr SQLSMALLINT SQL_DESC_OCTET_LENGTH_ = 1013;
constexpr SQLSMALLINT SQL_DESC_ALLOC_TYPE_ = 1099;
constexpr SQLSMALLINT SQL_DESC_ARRAY_SIZE_ = 20;
constexpr SQLSMALLINT SQL_DESC_ARRAY_STATUS_PTR_ = 21;
constexpr SQLSMALLINT SQL_DESC_BIND_OFFSET_PTR_ = 24;
constexpr SQLSMALLINT SQL_DESC_BIND_TYPE_ = 25;
constexpr SQLSMALLINT SQL_DESC_ROWS_PROCESSED_PTR_ = 34;
constexpr SQLSMALLINT SQL_DESC_CONCISE_TYPE_ = 2;
constexpr SQLSMALLINT SQL_DESC_ALLOC_AUTO_ = 1;
constexpr SQLSMALLINT SQL_DESC_ALLOC_USER_ = 2;

/* Diag Fields */
constexpr SQLSMALLINT SQL_DIAG_RETURNCODE_ = 1;
constexpr SQLSMALLINT SQL_DIAG_NUMBER_ = 2;
constexpr SQLSMALLINT SQL_DIAG_ROW_COUNT_ = 3;
constexpr SQLSMALLINT SQL_DIAG_SQLSTATE_ = 4;
constexpr SQLSMALLINT SQL_DIAG_NATIVE_ = 5;
constexpr SQLSMALLINT SQL_DIAG_MESSAGE_TEXT_ = 6;
constexpr SQLSMALLINT SQL_DIAG_DYNAMIC_FUNCTION_ = 7;
constexpr SQLSMALLINT SQL_DIAG_CLASS_ORIGIN_ = 8;
constexpr SQLSMALLINT SQL_DIAG_SUBCLASS_ORIGIN_ = 9;
constexpr SQLSMALLINT SQL_DIAG_CONNECTION_NAME_ = 10;
constexpr SQLSMALLINT SQL_DIAG_SERVER_NAME_ = 11;
constexpr SQLSMALLINT SQL_DIAG_DYNAMIC_FUNCTION_CODE_ = 12;
constexpr SQLSMALLINT SQL_DIAG_CURSOR_ROW_COUNT_ = -1249;
constexpr SQLSMALLINT SQL_DIAG_ROW_NUMBER_ = -1248;
constexpr SQLSMALLINT SQL_DIAG_COLUMN_NUMBER_ = -1247;

/* SQLGetFunctions constants */
constexpr SQLUSMALLINT SQL_API_ALL_FUNCTIONS_ = 0;
constexpr SQLUSMALLINT SQL_API_ODBC3_ALL_FUNCTIONS_ = 999;
constexpr size_t SQL_API_ODBC3_ALL_FUNCTIONS_SIZE_ = 250;

/* SQLGetInfo constants */
constexpr SQLUSMALLINT SQL_DATA_SOURCE_NAME_ = 2;
constexpr SQLUSMALLINT SQL_DRIVER_NAME_ = 6;
constexpr SQLUSMALLINT SQL_DRIVER_VER_ = 7;
constexpr SQLUSMALLINT SQL_ODBC_VER_ = 10;
constexpr SQLUSMALLINT SQL_DBMS_NAME_ = 17;
constexpr SQLUSMALLINT SQL_DBMS_VER_ = 18;
constexpr SQLUSMALLINT SQL_DRIVER_ODBC_VER_ = 77;
constexpr SQLUSMALLINT SQL_DM_VER_ = 171;
constexpr SQLUSMALLINT SQL_MAX_CONCURRENT_ACTIVITIES_ = 1;

/* Installer constants (odbccp32) */
constexpr UWORD ODBC_BOTH_DSN_ = 0;
constexpr UWORD ODBC_USER_DSN_ = 1;
constexpr UWORD ODBC_SYSTEM_DSN_ = 2;

constexpr WORD ODBC_ADD_DSN_ = 1;
constexpr WORD ODBC_CONFIG_DSN_ = 2;
constexpr WORD ODBC_REMOVE_DSN_ = 3;
constexpr WORD ODBC_ADD_SYS_DSN_ = 4;
constexpr WORD ODBC_CONFIG_SYS_DSN_ = 5;
constexpr WORD ODBC_REMOVE_SYS_DSN_ = 6;
constexpr WORD ODBC_REMOVE_DEFAULT_DSN_ = 7;

constexpr DWORD ODBC_ERROR_GENERAL_ERR_ = 1;
constexpr DWORD ODBC_ERROR_INVALID_BUFF_LEN_ = 2;
constexpr DWORD ODBC_ERROR_INVALID_HWND_ = 3;
constexpr DWORD ODBC_ERROR_INVALID_STR_ = 4;
constexpr DWORD ODBC_ERROR_INVALID_REQUEST_TYPE_ = 5;
constexpr DWORD ODBC_ERROR_COMPONENT_NOT_FOUND_ = 6;
constexpr DWORD ODBC_ERROR_INVALID_NAME_ = 7;
constexpr DWORD ODBC_ERROR_INVALID_KEYWORD_VALUE_ = 8;
constexpr DWORD ODBC_ERROR_INVALID_DSN_ = 9;
constexpr DWORD ODBC_ERROR_INVALID_INF_ = 10;
constexpr DWORD ODBC_ERROR_REQUEST_FAILED_ = 11;
constexpr DWORD ODBC_ERROR_INVALID_PATH_ = 12;
constexpr DWORD ODBC_ERROR_CANT_LOAD_LIB_ = 13;
constexpr DWORD ODBC_ERROR_INVALID_PARAM_SEQUENCE_ = 14;
constexpr DWORD ODBC_ERROR_INVALID_LOG_FILE_ = 15;
constexpr DWORD ODBC_ERROR_USER_CANCELED_ = 16;
constexpr DWORD ODBC_ERROR_USAGE_UPDATE_FAILED_ = 17;
constexpr DWORD ODBC_ERROR_CREATE_DSN_FAILED_ = 18;
constexpr DWORD ODBC_ERROR_WRITING_SYSINFO_FAILED_ = 19;
constexpr DWORD ODBC_ERROR_REMOVE_DSN_FAILED_ = 20;
constexpr DWORD ODBC_ERROR_OUT_OF_MEM_ = 21;
constexpr DWORD ODBC_ERROR_OUTPUT_STRING_TRUNCATED_ = 22;

constexpr size_t SQL_MAX_DSN_LENGTH_ = 32;

/* ---- Guest Probing Helpers ---- */
static bool read_guest_wstr(const WCHAR *s, int len_chars, std::u16string &out)
{
    out.clear();
    if (!s) return true;
    if (len_chars == SQL_NTS_ || len_chars < 0) return tt_peek_guest_wstr(s, out);
    if (len_chars == 0) return true;
    size_t n = static_cast<size_t>(len_chars);
    size_t bytes = 0;
    if (!tt::checked_mul(n, sizeof(WCHAR), &bytes) || !tt_mem_readable(s, bytes)) return false;
    if (!tt::try_str_reset_resize(out, n)) return false;
    if (!tt_peek_copy(&out[0], s, bytes)) { out.clear(); return false; }
    /* Trim at embedded NUL if any */
    size_t nul = out.find(u'\0');
    if (nul != std::u16string::npos) out.resize(nul);
    return true;
}

static bool read_guest_astr(const char *s, int len_bytes, std::string &out)
{
    out.clear();
    if (!s) return true;
    if (len_bytes == SQL_NTS_ || len_bytes < 0) return tt_peek_guest_astr(s, out);
    if (len_bytes == 0) return true;
    size_t n = static_cast<size_t>(len_bytes);
    if (!tt_mem_readable(s, n)) return false;
    if (!tt::try_str_reset_resize(out, n)) return false;
    if (!tt_peek_copy(&out[0], s, n)) { out.clear(); return false; }
    size_t nul = out.find('\0');
    if (nul != std::string::npos) out.resize(nul);
    return true;
}

static bool read_guest_multi_wstr(const WCHAR *s, std::vector<std::u16string> &out)
{
    out.clear();
    if (!s) return true;
    const WCHAR *p = s;
    for (;;) {
        std::u16string item;
        if (!tt_peek_guest_wstr(p, item)) return false;
        if (item.empty()) return true;
        size_t adv_bytes = 0;
        uintptr_t next_a = 0;
        if (!tt::checked_mul(item.size() + 1u, sizeof(WCHAR), &adv_bytes) ||
            __builtin_add_overflow((uintptr_t)p, adv_bytes, &next_a) || !next_a)
            return false;
        if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
        out.push_back(std::move(item));
        p = (const WCHAR *)next_a;
    }
}

static bool read_guest_multi_astr(const char *s, std::vector<std::u16string> &out)
{
    out.clear();
    if (!s) return true;
    const char *p = s;
    for (;;) {
        std::string item;
        if (!tt_peek_guest_astr(p, item)) return false;
        if (item.empty()) return true;
        uintptr_t next_a = 0;
        if (__builtin_add_overflow((uintptr_t)p, item.size() + 1u, &next_a) || !next_a) return false;
        std::u16string w;
        if (!tt_acp_to_u16(item, w) || !tt::try_vec_grow(out, out.size() + 1u)) return false;
        out.push_back(std::move(w));
        p = (const char *)next_a;
    }
}

static std::u16string a_to_u16(const std::string &s) { return tt_acp_to_u16(s); }
static std::string u16_to_a(const std::u16string &w) { return tt_u16_to_acp(w); }
static bool u16_ieq(const std::u16string &a, const char16_t *b) { return b && tt_u16_ieq(a, b); }
static bool u16_ieq_str(const std::u16string &a, const std::u16string &b) { return tt_u16_ieq(a, b); }

enum class WriteStrRes { Ok, Truncated, BadPtr };

template <typename T> static inline bool odbc_poke_val(T *p, T v)
{
    return p && tt_poke_copy(p, &v, sizeof(T));
}

/* Copy UTF-16 string to guest WCHAR buffer.
 * cap_chars is the signed buffer capacity in WCHARs (<= 0 means size query / no write).
 * out_total_chars receives total length in WCHARs (excluding NUL). */
static WriteStrRes write_u16_buf(SQLWCHAR *dst, SQLINTEGER cap_chars, const std::u16string &src, size_t *out_total_chars)
{
    size_t total = src.size();
    if (out_total_chars) *out_total_chars = total;
    if (!dst || cap_chars <= 0) return total > 0 ? WriteStrRes::Truncated : WriteStrRes::Ok;
    size_t cap = static_cast<size_t>(cap_chars);
    if (cap > (SIZE_MAX / sizeof(SQLWCHAR)) || !tt_probe_write(dst, cap * sizeof(SQLWCHAR))) {
        return WriteStrRes::BadPtr;
    }
    size_t copy = std::min<size_t>(total, cap - 1);
    SQLWCHAR nul = 0;
    if ((copy && !tt_poke_copy(dst, src.data(), copy * sizeof(SQLWCHAR))) ||
        !tt_poke_copy(dst + copy, &nul, sizeof(nul))) {
        return WriteStrRes::BadPtr;
    }
    return total >= cap ? WriteStrRes::Truncated : WriteStrRes::Ok;
}

/* Copy ANSI string to guest SQLCHAR buffer.
 * cap_bytes is the signed buffer capacity in bytes (<= 0 means size query / no write).
 * out_total_bytes receives total length in bytes (excluding NUL). */
static WriteStrRes write_a_buf(SQLCHAR *dst, SQLINTEGER cap_bytes, const std::string &src, size_t *out_total_bytes)
{
    size_t total = src.size();
    if (out_total_bytes) *out_total_bytes = total;
    if (!dst || cap_bytes <= 0) return total > 0 ? WriteStrRes::Truncated : WriteStrRes::Ok;
    size_t cap = static_cast<size_t>(cap_bytes);
    if (!tt_probe_write(dst, cap)) return WriteStrRes::BadPtr;
    size_t copy = std::min<size_t>(total, cap - 1);
    SQLCHAR nul = 0;
    if ((copy && !tt_poke_copy(dst, src.data(), copy)) ||
        !tt_poke_copy(dst + copy, &nul, 1)) {
        return WriteStrRes::BadPtr;
    }
    return total >= cap ? WriteStrRes::Truncated : WriteStrRes::Ok;
}

static inline WriteStrRes write_u16_buf_s16(SQLWCHAR *dst, SQLINTEGER cap_chars, const std::u16string &src, SQLSMALLINT *out_chars)
{
    size_t total = 0;
    if (out_chars && !tt_probe_write(out_chars, sizeof(SQLSMALLINT))) return WriteStrRes::BadPtr;
    WriteStrRes res = write_u16_buf(dst, cap_chars, src, &total);
    if (res == WriteStrRes::BadPtr) return WriteStrRes::BadPtr;
    if (out_chars && !odbc_poke_val(out_chars, static_cast<SQLSMALLINT>(std::min<size_t>(total, 32767))))
        return WriteStrRes::BadPtr;
    return res;
}

static inline WriteStrRes write_a_buf_s16(SQLCHAR *dst, SQLINTEGER cap_bytes, const std::string &src, SQLSMALLINT *out_bytes)
{
    size_t total = 0;
    if (out_bytes && !tt_probe_write(out_bytes, sizeof(SQLSMALLINT))) return WriteStrRes::BadPtr;
    WriteStrRes res = write_a_buf(dst, cap_bytes, src, &total);
    if (res == WriteStrRes::BadPtr) return WriteStrRes::BadPtr;
    if (out_bytes && !odbc_poke_val(out_bytes, static_cast<SQLSMALLINT>(std::min<size_t>(total, 32767))))
        return WriteStrRes::BadPtr;
    return res;
}

static inline WriteStrRes write_u16_bytes_s16(SQLWCHAR *dst, SQLINTEGER cap_bytes, const std::u16string &src, SQLSMALLINT *out_bytes)
{
    size_t total = 0;
    if (out_bytes && !tt_probe_write(out_bytes, sizeof(SQLSMALLINT))) return WriteStrRes::BadPtr;
    SQLINTEGER cap_chars = cap_bytes > 0 ? (cap_bytes / static_cast<SQLINTEGER>(sizeof(SQLWCHAR))) : 0;
    WriteStrRes res = write_u16_buf(dst, cap_chars, src, &total);
    if (res == WriteStrRes::BadPtr) return WriteStrRes::BadPtr;
    if (out_bytes) {
        size_t bytes = std::min<size_t>(total, 16383) * sizeof(SQLWCHAR);
        if (!odbc_poke_val(out_bytes, static_cast<SQLSMALLINT>(bytes))) return WriteStrRes::BadPtr;
    }
    return res;
}

static inline WriteStrRes write_u16_bytes_i32(SQLWCHAR *dst, SQLINTEGER cap_bytes, const std::u16string &src, SQLINTEGER *out_bytes)
{
    size_t total = 0;
    if (out_bytes && !tt_probe_write(out_bytes, sizeof(SQLINTEGER))) return WriteStrRes::BadPtr;
    SQLINTEGER cap_chars = cap_bytes > 0 ? (cap_bytes / static_cast<SQLINTEGER>(sizeof(SQLWCHAR))) : 0;
    WriteStrRes res = write_u16_buf(dst, cap_chars, src, &total);
    if (res == WriteStrRes::BadPtr) return WriteStrRes::BadPtr;
    if (out_bytes) {
        size_t bytes = std::min<size_t>(total, static_cast<size_t>(INT32_MAX / sizeof(SQLWCHAR))) * sizeof(SQLWCHAR);
        if (!odbc_poke_val(out_bytes, static_cast<SQLINTEGER>(bytes))) return WriteStrRes::BadPtr;
    }
    return res;
}

static inline WriteStrRes write_u16_chars_i32(SQLWCHAR *dst, SQLINTEGER cap_chars, const std::u16string &src, SQLINTEGER *out_chars)
{
    size_t total = 0;
    if (out_chars && !tt_probe_write(out_chars, sizeof(SQLINTEGER))) return WriteStrRes::BadPtr;
    WriteStrRes res = write_u16_buf(dst, cap_chars, src, &total);
    if (res == WriteStrRes::BadPtr) return WriteStrRes::BadPtr;
    if (out_chars && !odbc_poke_val(out_chars, static_cast<SQLINTEGER>(std::min<size_t>(total, static_cast<size_t>(INT32_MAX)))))
        return WriteStrRes::BadPtr;
    return res;
}

static inline WriteStrRes write_a_bytes_i32(SQLCHAR *dst, SQLINTEGER cap_bytes, const std::string &src, SQLINTEGER *out_bytes)
{
    size_t total = 0;
    if (out_bytes && !tt_probe_write(out_bytes, sizeof(SQLINTEGER))) return WriteStrRes::BadPtr;
    WriteStrRes res = write_a_buf(dst, cap_bytes, src, &total);
    if (res == WriteStrRes::BadPtr) return WriteStrRes::BadPtr;
    if (out_bytes && !odbc_poke_val(out_bytes, static_cast<SQLINTEGER>(std::min<size_t>(total, static_cast<size_t>(INT32_MAX)))))
        return WriteStrRes::BadPtr;
    return res;
}

/* ---- Registry Helpers via advapi32 ---- */
static LONG reg_open_w(HKEY root, const char16_t *subkey, DWORD access, HKEY *out)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegOpenKeyExW, LONG, HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
    if (!fn) return ERROR_CALL_NOT_IMPLEMENTED;
    return fn(root, reinterpret_cast<LPCWSTR>(subkey), 0, access, out);
}

static LONG reg_create_w(HKEY root, const char16_t *subkey, DWORD access, HKEY *out)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegCreateKeyExW, LONG, HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HKEY *, DWORD *);
    if (!fn) return ERROR_CALL_NOT_IMPLEMENTED;
    return fn(root, reinterpret_cast<LPCWSTR>(subkey), 0, nullptr, 0, access, nullptr, out, nullptr);
}

static void reg_close(HKEY k)
{
    if (!k) return;
    auto fn = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HKEY);
    if (fn) fn(k);
}

static LONG reg_set_sz_w(HKEY k, const char16_t *name, const std::u16string &val)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegSetValueExW, LONG, HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    if (!fn) return ERROR_CALL_NOT_IMPLEMENTED;
    return fn(k, reinterpret_cast<LPCWSTR>(name), 0, REG_SZ_,
              reinterpret_cast<const BYTE *>(val.c_str()),
              static_cast<DWORD>((val.size() + 1) * sizeof(WCHAR)));
}

static LONG reg_set_dword_w(HKEY k, const char16_t *name, DWORD val)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegSetValueExW, LONG, HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    if (!fn) return ERROR_CALL_NOT_IMPLEMENTED;
    return fn(k, reinterpret_cast<LPCWSTR>(name), 0, REG_DWORD_,
              reinterpret_cast<const BYTE *>(&val), sizeof(val));
}

static bool reg_query_sz_w(HKEY k, const char16_t *name, std::u16string &out)
{
    out.clear();
    auto fn = TT_BUILTIN_FN("advapi32", RegQueryValueExW, LONG, HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
    if (!fn) return false;
    DWORD type = 0, cb = 0;
    if (fn(k, reinterpret_cast<LPCWSTR>(name), nullptr, &type, nullptr, &cb) != ERROR_SUCCESS) return false;
    if (type != REG_SZ_ && type != 2 /* REG_EXPAND_SZ */) return false;
    if (cb == 0) return true;
    std::vector<WCHAR> buf(cb / sizeof(WCHAR) + 2, 0);
    DWORD cb2 = static_cast<DWORD>(buf.size() * sizeof(WCHAR));
    if (fn(k, reinterpret_cast<LPCWSTR>(name), nullptr, &type, reinterpret_cast<BYTE *>(buf.data()), &cb2) != ERROR_SUCCESS) return false;
    buf[buf.size() - 1] = 0;
    out.assign(reinterpret_cast<const char16_t *>(buf.data()));
    return true;
}

static bool reg_query_dword_w(HKEY k, const char16_t *name, DWORD &out)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegQueryValueExW, LONG, HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
    if (!fn) return false;
    DWORD type = 0, cb = sizeof(DWORD), v = 0;
    if (fn(k, reinterpret_cast<LPCWSTR>(name), nullptr, &type, reinterpret_cast<BYTE *>(&v), &cb) != ERROR_SUCCESS) return false;
    if (type != REG_DWORD_ || cb != sizeof(DWORD)) return false;
    out = v;
    return true;
}

static LONG reg_delete_value_w(HKEY k, const char16_t *name)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegDeleteValueW, LONG, HKEY, LPCWSTR);
    if (!fn) return ERROR_CALL_NOT_IMPLEMENTED;
    return fn(k, reinterpret_cast<LPCWSTR>(name));
}

static LONG reg_delete_tree_w(HKEY k, const char16_t *subkey)
{
    auto fn = TT_BUILTIN_FN("advapi32", RegDeleteTreeW, LONG, HKEY, LPCWSTR);
    if (fn) return fn(k, reinterpret_cast<LPCWSTR>(subkey));
    auto del = TT_BUILTIN_FN("advapi32", RegDeleteKeyW, LONG, HKEY, LPCWSTR);
    return del ? del(k, reinterpret_cast<LPCWSTR>(subkey)) : ERROR_CALL_NOT_IMPLEMENTED;
}

static void reg_enum_sz_values_w(HKEY k, std::vector<std::pair<std::u16string, std::u16string>> &out)
{
    std::vector<tt_reg_item> items;
    if (tt_reg_list_values(k, items) != ERROR_SUCCESS) return;
    for (auto &it : items) {
        tt_reg_counted_name(&it.name);
        std::u16string vstr;
        if (it.type == REG_SZ_ || it.type == 2) {
            size_t chars = it.data.size() / sizeof(WCHAR);
            if (chars && tt::try_str_reset_resize(vstr, chars)) {
                memcpy(vstr.data(), it.data.data(), chars * sizeof(WCHAR));
                size_t nul = vstr.find(u'\0');
                if (nul != std::u16string::npos) vstr.resize(nul);
            }
        }
        if (!tt::try_vec_grow(out, out.size() + 1)) break;
        out.emplace_back(std::move(it.name), std::move(vstr));
    }
}

static void reg_enum_subkeys_w(HKEY k, std::vector<std::u16string> &out)
{
    std::vector<std::u16string> names;
    if (tt_reg_list_keys(k, names) != ERROR_SUCCESS) return;
    for (auto &n : names) {
        tt_reg_counted_name(&n);
        if (!tt::try_vec_grow(out, out.size() + 1)) break;
        out.push_back(std::move(n));
    }
}

static std::u16string get_sysdir_u16()
{
    auto fn = TT_BUILTIN_FN("kernel32", GetSystemDirectoryW, UINT, LPWSTR, UINT);
    if (fn) {
        WCHAR buf[MAX_PATH] = {};
        UINT n = fn(buf, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            std::u16string out;
            if (tt::try_str_reset_resize(out, n)) {
                memcpy(&out[0], buf, n * sizeof(WCHAR));
                return out;
            }
            return u"C:\\windows\\system32";
        }
        while (n >= MAX_PATH) {
            std::u16string out;
            if (!tt::try_str_reset_resize(out, (size_t)n)) break;
            UINT got = fn(reinterpret_cast<WCHAR *>(out.data()), n);
            if (!got) break;
            if (got < n) {
                out.resize(got);
                return out;
            }
            if (got == n) break;
            n = got;
        }
    }
    return u"C:\\windows\\system32";
}

/* ---- Optional Host unixODBC (libodbc.so.2) Dynamic Loader ---- */
struct HostOdbc {
    void *dl = nullptr;
    SQLSMALLINT (*alloc_handle)(SQLSMALLINT, void *, void **) = nullptr;
    SQLSMALLINT (*free_handle)(SQLSMALLINT, void *) = nullptr;
};

HostOdbc g_host_odbc;
pthread_once_t g_host_odbc_once = PTHREAD_ONCE_INIT;

static void init_host_odbc_once(void)
{
    void *dl = dlopen("libodbc.so.2", RTLD_LAZY | RTLD_LOCAL);
    if (!dl) return;
    g_host_odbc.dl = dl;
    g_host_odbc.alloc_handle = reinterpret_cast<decltype(g_host_odbc.alloc_handle)>(dlsym(dl, "SQLAllocHandle"));
    g_host_odbc.free_handle = reinterpret_cast<decltype(g_host_odbc.free_handle)>(dlsym(dl, "SQLFreeHandle"));
}

static inline HostOdbc *host_odbc()
{
    pthread_once(&g_host_odbc_once, init_host_odbc_once);
    return &g_host_odbc;
}

/* ---- Native Titania ODBC Driver Manager State ---- */
struct DiagRec {
    char sqlstate[6];
    SQLINTEGER native_error;
    std::u16string message;
};

struct DescRecData {
    SQLSMALLINT type = 0;
    SQLSMALLINT concise_type = 0;
    SQLULEN length = 0;
    SQLSMALLINT precision = 0;
    SQLSMALLINT scale = 0;
    SQLSMALLINT nullable = 2; /* SQL_NULLABLE_UNKNOWN */
    SQLSMALLINT unnamed = 1;  /* SQL_UNNAMED */
    SQLLEN octet_length = 0;
    void *data_ptr = nullptr;
    SQLLEN *indicator_ptr = nullptr;
    SQLLEN *octet_length_ptr = nullptr;
    std::u16string name;
};

template <class Fn, class... Args>
static auto odbc_call_drv(Fn fn, Args... args) -> decltype(fn(args...))
{
    if (!fn || !tt_code_callable(reinterpret_cast<const void *>(fn))) return SQL_ERROR_;
    tt::AppCall ac;
    return fn(args...);
}

struct OdbcDriver {
    std::atomic<uint32_t> refs{1};
    std::u16string dll_path;
    HMODULE mod = nullptr;
    SQLHANDLE drv_env = nullptr;
    SQLHANDLE drv_dbc = nullptr;
    SQLRETURN (WINAPI *pSQLAllocHandle)(SQLSMALLINT, SQLHANDLE, SQLHANDLE *) = nullptr;
    SQLRETURN (WINAPI *pSQLFreeHandle)(SQLSMALLINT, SQLHANDLE) = nullptr;
    SQLRETURN (WINAPI *pSQLGetEnvAttr)(SQLHENV, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *) = nullptr;
    SQLRETURN (WINAPI *pSQLSetEnvAttr)(SQLHENV, SQLINTEGER, SQLPOINTER, SQLINTEGER) = nullptr;
    SQLRETURN (WINAPI *pSQLGetConnectAttr)(SQLHDBC, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *) = nullptr;
    SQLRETURN (WINAPI *pSQLSetConnectAttr)(SQLHDBC, SQLINTEGER, SQLPOINTER, SQLINTEGER) = nullptr;
    SQLRETURN (WINAPI *pSQLGetInfo)(SQLHDBC, SQLUSMALLINT, SQLPOINTER, SQLSMALLINT, SQLSMALLINT *) = nullptr;
    SQLRETURN (WINAPI *pSQLConnect)(SQLHDBC, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLDriverConnect)(SQLHDBC, SQLHWND, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLSMALLINT *, SQLUSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLBrowseConnect)(SQLHDBC, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLSMALLINT *) = nullptr;
    SQLRETURN (WINAPI *pSQLDisconnect)(SQLHDBC) = nullptr;
    SQLRETURN (WINAPI *pSQLGetStmtAttr)(SQLHSTMT, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *) = nullptr;
    SQLRETURN (WINAPI *pSQLSetStmtAttr)(SQLHSTMT, SQLINTEGER, SQLPOINTER, SQLINTEGER) = nullptr;
    SQLRETURN (WINAPI *pSQLGetDiagField)(SQLSMALLINT, SQLHANDLE, SQLSMALLINT, SQLSMALLINT, SQLPOINTER, SQLSMALLINT, SQLSMALLINT *) = nullptr;
    SQLRETURN (WINAPI *pSQLGetDiagRec)(SQLSMALLINT, SQLHANDLE, SQLSMALLINT, SQLCHAR *, SQLINTEGER *, SQLCHAR *, SQLSMALLINT, SQLSMALLINT *) = nullptr;
    SQLRETURN (WINAPI *pSQLExecDirect)(SQLHSTMT, SQLCHAR *, SQLINTEGER) = nullptr;
    SQLRETURN (WINAPI *pSQLRowCount)(SQLHSTMT, SQLLEN *) = nullptr;
    SQLRETURN (WINAPI *pSQLFetch)(SQLHSTMT) = nullptr;
    SQLRETURN (WINAPI *pSQLGetData)(SQLHSTMT, SQLUSMALLINT, SQLSMALLINT, SQLPOINTER, SQLLEN, SQLLEN *) = nullptr;
    SQLRETURN (WINAPI *pSQLBindCol)(SQLHSTMT, SQLUSMALLINT, SQLSMALLINT, SQLPOINTER, SQLLEN, SQLLEN *) = nullptr;
    SQLRETURN (WINAPI *pSQLPrepare)(SQLHSTMT, SQLCHAR *, SQLINTEGER) = nullptr;
    SQLRETURN (WINAPI *pSQLBindParameter)(SQLHSTMT, SQLUSMALLINT, SQLSMALLINT, SQLSMALLINT, SQLSMALLINT, SQLULEN, SQLSMALLINT, SQLPOINTER, SQLLEN, SQLLEN *) = nullptr;
    SQLRETURN (WINAPI *pSQLExecute)(SQLHSTMT) = nullptr;
    SQLRETURN (WINAPI *pSQLSetDescField)(SQLHDESC, SQLSMALLINT, SQLSMALLINT, SQLPOINTER, SQLINTEGER) = nullptr;
    SQLRETURN (WINAPI *pSQLFreeStmt)(SQLHSTMT, SQLUSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLDescribeCol)(SQLHSTMT, SQLUSMALLINT, SQLCHAR *, SQLSMALLINT, SQLSMALLINT *, SQLSMALLINT *, SQLULEN *, SQLSMALLINT *, SQLSMALLINT *) = nullptr;
    SQLRETURN (WINAPI *pSQLFetchScroll)(SQLHSTMT, SQLSMALLINT, SQLLEN) = nullptr;
    SQLRETURN (WINAPI *pSQLExtendedFetch)(SQLHSTMT, SQLUSMALLINT, SQLLEN, SQLULEN *, SQLUSMALLINT *) = nullptr;
    SQLRETURN (WINAPI *pSQLNumResultCols)(SQLHSTMT, SQLSMALLINT *) = nullptr;
    SQLRETURN (WINAPI *pSQLNumParams)(SQLHSTMT, SQLSMALLINT *) = nullptr;
    SQLRETURN (WINAPI *pSQLDescribeParam)(SQLHSTMT, SQLUSMALLINT, SQLSMALLINT *, SQLULEN *, SQLSMALLINT *, SQLSMALLINT *) = nullptr;
    SQLRETURN (WINAPI *pSQLColAttributeW)(SQLHSTMT, SQLUSMALLINT, SQLUSMALLINT, SQLPOINTER, SQLSMALLINT, SQLSMALLINT *, SQLLEN *) = nullptr;
    SQLRETURN (WINAPI *pSQLColAttribute)(SQLHSTMT, SQLUSMALLINT, SQLUSMALLINT, SQLPOINTER, SQLSMALLINT, SQLSMALLINT *, SQLLEN *) = nullptr;
    SQLRETURN (WINAPI *pSQLColAttributesW)(SQLHSTMT, SQLUSMALLINT, SQLUSMALLINT, SQLPOINTER, SQLSMALLINT, SQLSMALLINT *, SQLLEN *) = nullptr;
    SQLRETURN (WINAPI *pSQLColAttributes)(SQLHSTMT, SQLUSMALLINT, SQLUSMALLINT, SQLPOINTER, SQLSMALLINT, SQLSMALLINT *, SQLLEN *) = nullptr;
    SQLRETURN (WINAPI *pSQLMoreResults)(SQLHSTMT) = nullptr;
    SQLRETURN (WINAPI *pSQLParamData)(SQLHSTMT, SQLPOINTER *) = nullptr;
    SQLRETURN (WINAPI *pSQLPutData)(SQLHSTMT, SQLPOINTER, SQLLEN) = nullptr;
    SQLRETURN (WINAPI *pSQLSetPos)(SQLHSTMT, SQLSETPOSIROW, SQLUSMALLINT, SQLUSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLBulkOperations)(SQLHSTMT, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLGetTypeInfoW)(SQLHSTMT, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLGetTypeInfo)(SQLHSTMT, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLTablesW)(SQLHSTMT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLTables)(SQLHSTMT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLColumnsW)(SQLHSTMT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLColumns)(SQLHSTMT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLColumnPrivilegesW)(SQLHSTMT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLColumnPrivileges)(SQLHSTMT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLSpecialColumnsW)(SQLHSTMT, SQLUSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLUSMALLINT, SQLUSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLSpecialColumns)(SQLHSTMT, SQLUSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLUSMALLINT, SQLUSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLStatisticsW)(SQLHSTMT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLUSMALLINT, SQLUSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLStatistics)(SQLHSTMT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLUSMALLINT, SQLUSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLPrimaryKeysW)(SQLHSTMT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLPrimaryKeys)(SQLHSTMT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLForeignKeysW)(SQLHSTMT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLForeignKeys)(SQLHSTMT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLProceduresW)(SQLHSTMT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLProcedures)(SQLHSTMT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLProcedureColumnsW)(SQLHSTMT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLProcedureColumns)(SQLHSTMT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLTablePrivilegesW)(SQLHSTMT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT, SQLWCHAR *, SQLSMALLINT) = nullptr;
    SQLRETURN (WINAPI *pSQLTablePrivileges)(SQLHSTMT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT, SQLCHAR *, SQLSMALLINT) = nullptr;

    ~OdbcDriver() = default;

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *d = static_cast<OdbcDriver *>(p);
        if (!d) return;
        if (!tt_unwind_ending && (d->drv_dbc || d->drv_env || d->mod)) {
            tt::UnwindUndo retry(d, destroy);
            auto free_fn = d->pSQLFreeHandle;
            if (SQLHANDLE dbc = d->drv_dbc) {
                d->drv_dbc = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (free_fn) odbc_call_drv(free_fn, SQL_HANDLE_DBC_, dbc);
            }
            if (SQLHANDLE env = d->drv_env) {
                d->drv_env = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (free_fn) odbc_call_drv(free_fn, SQL_HANDLE_ENV_, env);
            }
            if (HMODULE m = d->mod) {
                d->mod = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                auto pFree = reinterpret_cast<BOOL (WINAPI *)(HMODULE)>(ODBC_BUILTIN("kernel32", "FreeLibrary"));
                if (pFree) pFree(m);
            }
            retry.end();
        }
        delete d;
    }
};

static void odbc_drv_release_raw(void *p)
{
    auto *d = static_cast<OdbcDriver *>(p);
    if (d && d->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) OdbcDriver::destroy(d);
}

static char *odbc_dup_cstr(const std::string &s)
{
    char *p = static_cast<char *>(malloc(s.size() + 1));
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size());
    p[s.size()] = '\0';
    return p;
}

static char *odbc_dup_guest_cstr(const std::string &s)
{
    char *p = static_cast<char *>(tt_heap_alloc(s.size() + 1, false));
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size());
    p[s.size()] = '\0';
    return p;
}

class OdbcDriverRef {
    OdbcDriver *p_ = nullptr;
public:
    OdbcDriverRef() = default;
    OdbcDriverRef(std::nullptr_t) noexcept {}
    explicit OdbcDriverRef(OdbcDriver *p) noexcept : p_(p) {}
    OdbcDriverRef(const OdbcDriverRef &o) noexcept : p_(o.p_) { if (p_) p_->refs.fetch_add(1, std::memory_order_relaxed); }
    OdbcDriverRef(OdbcDriverRef &&o) noexcept : p_(o.p_) { o.p_ = nullptr; }
    ~OdbcDriverRef() { reset(); }
    OdbcDriverRef &operator=(const OdbcDriverRef &o) noexcept {
        if (this != &o) {
            if (o.p_) o.p_->refs.fetch_add(1, std::memory_order_relaxed);
            reset();
            p_ = o.p_;
        }
        return *this;
    }
    OdbcDriverRef &operator=(OdbcDriverRef &&o) noexcept {
        if (this != &o) { reset(); p_ = o.p_; o.p_ = nullptr; }
        return *this;
    }
    OdbcDriverRef &operator=(std::nullptr_t) noexcept { reset(); return *this; }
    void reset(OdbcDriver *p = nullptr) noexcept {
        OdbcDriver *old = p_;
        p_ = p;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) OdbcDriver::destroy(old);
    }
    OdbcDriver *get() const noexcept { return p_; }
    OdbcDriver *detach() noexcept { OdbcDriver *old = p_; p_ = nullptr; return old; }
    static OdbcDriverRef retain(OdbcDriver *p) noexcept {
        if (p) p->refs.fetch_add(1, std::memory_order_relaxed);
        return OdbcDriverRef(p);
    }
    OdbcDriver *operator->() const noexcept { return p_; }
    OdbcDriver &operator*() const noexcept { return *p_; }
    explicit operator bool() const noexcept { return p_ != nullptr; }
    bool operator==(const OdbcDriverRef &o) const noexcept { return p_ == o.p_; }
    bool operator!=(const OdbcDriverRef &o) const noexcept { return p_ != o.p_; }
    bool operator==(std::nullptr_t) const noexcept { return p_ == nullptr; }
    bool operator!=(std::nullptr_t) const noexcept { return p_ != nullptr; }
};

struct PendingConnAttr {
    SQLINTEGER attr = 0;
    std::vector<uint8_t> buf;
    uintptr_t raw = 0;
    SQLINTEGER str_len = 0;
    bool is_buf = false;
};

static std::u16string resolve_driver_dll_path(const std::u16string &dsn, const std::u16string &drv_name_in)
{
    std::u16string drv_name = drv_name_in;
    if (!dsn.empty()) {
        const HKEY roots[2] = { HKEY_CURRENT_USER_, HKEY_LOCAL_MACHINE_ };
        for (HKEY root : roots) {
            HKEY hk = nullptr;
            std::u16string sub = u"SOFTWARE\\ODBC\\ODBC.INI\\" + dsn;
            if (reg_open_w(root, sub.c_str(), KEY_READ_, &hk) == ERROR_SUCCESS && hk) {
                std::u16string dll;
                bool got = reg_query_sz_w(hk, u"Driver", dll);
                reg_close(hk);
                if (got && !dll.empty()) return dll;
            }
            if (drv_name.empty() && reg_open_w(root, u"SOFTWARE\\ODBC\\ODBC.INI\\ODBC Data Sources", KEY_READ_, &hk) == ERROR_SUCCESS && hk) {
                reg_query_sz_w(hk, dsn.c_str(), drv_name);
                reg_close(hk);
            }
        }
    }
    if (!drv_name.empty()) {
        HKEY hk = nullptr;
        std::u16string sub = u"SOFTWARE\\ODBC\\ODBCINST.INI\\" + drv_name;
        if (reg_open_w(HKEY_LOCAL_MACHINE_, sub.c_str(), KEY_READ_, &hk) == ERROR_SUCCESS && hk) {
            std::u16string dll;
            bool got = reg_query_sz_w(hk, u"Driver", dll);
            reg_close(hk);
            if (got && !dll.empty()) return dll;
        }
    }
    return {};
}

static OdbcDriverRef load_odbc_driver(const std::u16string &dll_path, SQLINTEGER odbc_ver)
{
    if (dll_path.empty()) return nullptr;
    auto pLoad = reinterpret_cast<HMODULE (WINAPI *)(LPCWSTR)>(ODBC_BUILTIN("kernel32", "LoadLibraryW"));
    auto pGpa = reinterpret_cast<void *(WINAPI *)(HMODULE, const char *)>(ODBC_BUILTIN("kernel32", "GetProcAddress"));
    if (!pLoad || !pGpa) return nullptr;
    HMODULE mod = pLoad(reinterpret_cast<LPCWSTR>(dll_path.c_str()));
    if (!mod) return nullptr;
    OdbcDriverRef drv(new (std::nothrow) OdbcDriver());
    if (!drv) {
        auto pFree = reinterpret_cast<BOOL (WINAPI *)(HMODULE)>(ODBC_BUILTIN("kernel32", "FreeLibrary"));
        if (pFree) pFree(mod);
        return nullptr;
    }
    drv->dll_path = dll_path;
    drv->mod = mod;
    auto load_sym = [&](auto &fn, const char *name) {
        void *p = pGpa(mod, name);
        if (p && !tt_code_callable(p)) p = nullptr;
        fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(p);
    };
    load_sym(drv->pSQLAllocHandle, "SQLAllocHandle");
    load_sym(drv->pSQLFreeHandle, "SQLFreeHandle");
    load_sym(drv->pSQLGetEnvAttr, "SQLGetEnvAttr");
    load_sym(drv->pSQLSetEnvAttr, "SQLSetEnvAttr");
    load_sym(drv->pSQLGetConnectAttr, "SQLGetConnectAttr");
    load_sym(drv->pSQLSetConnectAttr, "SQLSetConnectAttr");
    load_sym(drv->pSQLGetInfo, "SQLGetInfo");
    load_sym(drv->pSQLConnect, "SQLConnect");
    load_sym(drv->pSQLDriverConnect, "SQLDriverConnect");
    load_sym(drv->pSQLBrowseConnect, "SQLBrowseConnect");
    load_sym(drv->pSQLDisconnect, "SQLDisconnect");
    load_sym(drv->pSQLGetStmtAttr, "SQLGetStmtAttr");
    load_sym(drv->pSQLSetStmtAttr, "SQLSetStmtAttr");
    load_sym(drv->pSQLGetDiagField, "SQLGetDiagField");
    load_sym(drv->pSQLGetDiagRec, "SQLGetDiagRec");
    load_sym(drv->pSQLExecDirect, "SQLExecDirect");
    load_sym(drv->pSQLRowCount, "SQLRowCount");
    load_sym(drv->pSQLFetch, "SQLFetch");
    load_sym(drv->pSQLGetData, "SQLGetData");
    load_sym(drv->pSQLBindCol, "SQLBindCol");
    load_sym(drv->pSQLPrepare, "SQLPrepare");
    load_sym(drv->pSQLBindParameter, "SQLBindParameter");
    load_sym(drv->pSQLExecute, "SQLExecute");
    load_sym(drv->pSQLSetDescField, "SQLSetDescField");
    load_sym(drv->pSQLFreeStmt, "SQLFreeStmt");
    load_sym(drv->pSQLDescribeCol, "SQLDescribeCol");
    auto load_sym_a = [&](auto &fn, const char *name_a, const char *name_base) {
        load_sym(fn, name_a);
        if (!fn) load_sym(fn, name_base);
    };
    load_sym(drv->pSQLFetchScroll, "SQLFetchScroll");
    load_sym(drv->pSQLExtendedFetch, "SQLExtendedFetch");
    load_sym(drv->pSQLNumResultCols, "SQLNumResultCols");
    load_sym(drv->pSQLNumParams, "SQLNumParams");
    load_sym(drv->pSQLDescribeParam, "SQLDescribeParam");
    load_sym(drv->pSQLColAttributeW, "SQLColAttributeW");
    load_sym_a(drv->pSQLColAttribute, "SQLColAttributeA", "SQLColAttribute");
    load_sym(drv->pSQLColAttributesW, "SQLColAttributesW");
    load_sym_a(drv->pSQLColAttributes, "SQLColAttributesA", "SQLColAttributes");
    load_sym(drv->pSQLMoreResults, "SQLMoreResults");
    load_sym(drv->pSQLParamData, "SQLParamData");
    load_sym(drv->pSQLPutData, "SQLPutData");
    load_sym(drv->pSQLSetPos, "SQLSetPos");
    load_sym(drv->pSQLBulkOperations, "SQLBulkOperations");
    load_sym(drv->pSQLGetTypeInfoW, "SQLGetTypeInfoW");
    load_sym_a(drv->pSQLGetTypeInfo, "SQLGetTypeInfoA", "SQLGetTypeInfo");
    load_sym(drv->pSQLTablesW, "SQLTablesW");
    load_sym_a(drv->pSQLTables, "SQLTablesA", "SQLTables");
    load_sym(drv->pSQLColumnsW, "SQLColumnsW");
    load_sym_a(drv->pSQLColumns, "SQLColumnsA", "SQLColumns");
    load_sym(drv->pSQLColumnPrivilegesW, "SQLColumnPrivilegesW");
    load_sym_a(drv->pSQLColumnPrivileges, "SQLColumnPrivilegesA", "SQLColumnPrivileges");
    load_sym(drv->pSQLSpecialColumnsW, "SQLSpecialColumnsW");
    load_sym_a(drv->pSQLSpecialColumns, "SQLSpecialColumnsA", "SQLSpecialColumns");
    load_sym(drv->pSQLStatisticsW, "SQLStatisticsW");
    load_sym_a(drv->pSQLStatistics, "SQLStatisticsA", "SQLStatistics");
    load_sym(drv->pSQLPrimaryKeysW, "SQLPrimaryKeysW");
    load_sym_a(drv->pSQLPrimaryKeys, "SQLPrimaryKeysA", "SQLPrimaryKeys");
    load_sym(drv->pSQLForeignKeysW, "SQLForeignKeysW");
    load_sym_a(drv->pSQLForeignKeys, "SQLForeignKeysA", "SQLForeignKeys");
    load_sym(drv->pSQLProceduresW, "SQLProceduresW");
    load_sym_a(drv->pSQLProcedures, "SQLProceduresA", "SQLProcedures");
    load_sym(drv->pSQLProcedureColumnsW, "SQLProcedureColumnsW");
    load_sym_a(drv->pSQLProcedureColumns, "SQLProcedureColumnsA", "SQLProcedureColumns");
    load_sym(drv->pSQLTablePrivilegesW, "SQLTablePrivilegesW");
    load_sym_a(drv->pSQLTablePrivileges, "SQLTablePrivilegesA", "SQLTablePrivileges");
    if (!drv->pSQLAllocHandle || !drv->pSQLFreeHandle) {
        return nullptr;
    }
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    if (odbc_call_drv(drv->pSQLAllocHandle, SQL_HANDLE_ENV_, static_cast<SQLHANDLE>(nullptr), &drv->drv_env) != SQL_SUCCESS_ || !drv->drv_env) {
        drv_undo.end();
        return nullptr;
    }
    if (drv->pSQLSetEnvAttr) {
        odbc_call_drv(drv->pSQLSetEnvAttr, drv->drv_env, SQL_ATTR_ODBC_VERSION_, reinterpret_cast<SQLPOINTER>(static_cast<uintptr_t>(odbc_ver ? odbc_ver : 3)), static_cast<SQLINTEGER>(0));
    }
    if (odbc_call_drv(drv->pSQLAllocHandle, SQL_HANDLE_DBC_, drv->drv_env, &drv->drv_dbc) != SQL_SUCCESS_ || !drv->drv_dbc) {
        drv_undo.end();
        return nullptr;
    }
    if (drv->pSQLGetInfo) {
        char ver[12] = {};
        SQLSMALLINT vlen = 0;
        odbc_call_drv(drv->pSQLGetInfo, drv->drv_dbc, static_cast<SQLUSMALLINT>(77 /* SQL_DRIVER_ODBC_VER */), static_cast<SQLPOINTER>(ver), static_cast<SQLSMALLINT>(12), &vlen);
    }
    drv_undo.end();
    return drv;
}

static std::string normalize_conn_str(const std::string &s)
{
    std::string out;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == ';')) ++i;
        size_t ks = i;
        while (i < s.size() && s[i] != '=' && s[i] != ';') ++i;
        size_t ke = i;
        while (ke > ks && (s[ke - 1] == ' ' || s[ke - 1] == '\t')) --ke;
        if (i >= s.size() || s[i] != '=') {
            while (i < s.size() && s[i] != ';') ++i;
            continue;
        }
        ++i;
        size_t vs = i;
        if (i < s.size() && s[i] == '{') {
            ++i;
            while (i < s.size() && s[i] != '}') ++i;
            if (i < s.size() && s[i] == '}') ++i;
            while (i < s.size() && s[i] != ';') ++i;
        } else {
            while (i < s.size() && s[i] != ';') ++i;
        }
        size_t ve = i;
        if (ke > ks) {
            if (ke - ks == 3 && tt_ascii_strncasecmp(s.c_str() + ks, "DSN", 3) == 0) out += "DSN";
            else out.append(s.c_str() + ks, ke - ks);
            out.push_back('=');
            out.append(s.c_str() + vs, ve - vs);
            out.push_back(';');
        }
        if (i < s.size() && s[i] == ';') ++i;
    }
    return out;
}

static void parse_conn_str_dsn_drv(const std::string &s, std::string &dsn_out, std::string &drv_out)
{
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == ';')) ++i;
        size_t ks = i;
        while (i < s.size() && s[i] != '=' && s[i] != ';') ++i;
        size_t ke = i;
        while (ke > ks && (s[ke - 1] == ' ' || s[ke - 1] == '\t')) --ke;
        if (i < s.size() && s[i] == '=') {
            ++i;
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
            size_t vs = i;
            if (i < s.size() && s[i] == '{') {
                ++i;
                vs = i;
                while (i < s.size() && s[i] != '}') ++i;
                size_t ve = i;
                if (i < s.size() && s[i] == '}') ++i;
                while (i < s.size() && s[i] != ';') ++i;
                if (ke - ks == 3 && tt_ascii_strncasecmp(s.c_str() + ks, "DSN", 3) == 0 && dsn_out.empty()) dsn_out.assign(s.c_str() + vs, ve - vs);
                else if (ke - ks == 6 && tt_ascii_strncasecmp(s.c_str() + ks, "DRIVER", 6) == 0 && drv_out.empty()) drv_out.assign(s.c_str() + vs, ve - vs);
            } else {
                while (i < s.size() && s[i] != ';') ++i;
                size_t ve = i;
                while (ve > vs && (s[ve - 1] == ' ' || s[ve - 1] == '\t')) --ve;
                if (ke - ks == 3 && tt_ascii_strncasecmp(s.c_str() + ks, "DSN", 3) == 0 && dsn_out.empty()) dsn_out.assign(s.c_str() + vs, ve - vs);
                else if (ke - ks == 6 && tt_ascii_strncasecmp(s.c_str() + ks, "DRIVER", 6) == 0 && drv_out.empty()) drv_out.assign(s.c_str() + vs, ve - vs);
            }
        }
        if (i < s.size() && s[i] == ';') ++i;
    }
}

struct OdbcHandle {
    SQLSMALLINT type = 0;
    SQLHANDLE self = nullptr;
    SQLHANDLE parent = nullptr;
    void *host_handle = nullptr;
    OdbcDriverRef drv;
    SQLHANDLE drv_handle = nullptr;

    /* Diagnostics */
    std::deque<DiagRec> diags;
    size_t sqlerror_cursor = 0;
    SQLRETURN last_rc = SQL_SUCCESS_;

    /* ENV fields */
    SQLINTEGER odbc_version = 0;
    SQLUINTEGER cp_match = 0;
    SQLINTEGER output_nts = 1;
    bool ever_had_dbc = false;
    std::vector<std::pair<std::u16string, std::u16string>> dsn_enum;
    size_t dsn_enum_idx = 0;
    std::vector<std::pair<std::u16string, std::u16string>> drv_enum;
    size_t drv_enum_idx = 0;
    bool drv_enum_active = false;

    /* DBC fields */
    bool connected = false;
    std::u16string dsn_name;
    std::u16string conn_str;
    std::map<SQLINTEGER, uintptr_t> int_attrs;
    std::map<SQLINTEGER, std::u16string> str_attrs;
    std::vector<PendingConnAttr> pending_attrs;

    /* STMT fields */
    bool prepared = false;
    bool cursor_open = false;
    std::u16string cursor_name;
    std::u16string sql_text;
    SQLHANDLE imp_ard = nullptr;
    SQLHANDLE imp_apd = nullptr;
    SQLHANDLE ard = nullptr;
    SQLHANDLE apd = nullptr;
    SQLHANDLE ird = nullptr;
    SQLHANDLE ipd = nullptr;

    /* DESC fields */
    SQLSMALLINT desc_alloc_type = SQL_DESC_ALLOC_USER_;
    SQLULEN desc_array_size = 1;
    SQLUSMALLINT *desc_array_status_ptr = nullptr;
    SQLLEN *desc_bind_offset_ptr = nullptr;
    SQLINTEGER desc_bind_type = 0;
    SQLULEN *desc_rows_processed_ptr = nullptr;
    std::map<SQLSMALLINT, DescRecData> desc_recs;

    /* Children */
    std::vector<SQLHANDLE> children;
};

pthread_mutex_t g_odbc_mutex = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<SQLHANDLE, std::unique_ptr<OdbcHandle>> g_odbc_handles;
uintptr_t g_next_handle_id = 0x10000;
SQLUINTEGER g_odbc_conn_pooling = 0;

static OdbcHandle *find_handle_any_locked(SQLHANDLE h)
{
    if (!h) return nullptr;
    auto it = g_odbc_handles.find(h);
    if (it == g_odbc_handles.end()) return nullptr;
    return it->second.get();
}

static OdbcHandle *find_handle_locked(SQLSMALLINT expected_type, SQLHANDLE h)
{
    if (!h || expected_type < SQL_HANDLE_ENV_ || expected_type > SQL_HANDLE_DESC_) return nullptr;
    auto it = g_odbc_handles.find(h);
    if (it == g_odbc_handles.end()) return nullptr;
    if (it->second->type != expected_type) return nullptr;
    return it->second.get();
}

static void clear_diags(OdbcHandle *h)
{
    if (!h) return;
    h->diags.clear();
    h->sqlerror_cursor = 0;
    h->last_rc = SQL_SUCCESS_;
}

static SQLRETURN push_diag(OdbcHandle *h, SQLRETURN rc, const char *state5, SQLINTEGER native_err, const char16_t *msg)
{
    if (h) {
        DiagRec r{};
        memcpy(r.sqlstate, state5, 5);
        r.sqlstate[5] = '\0';
        /* ODBC 2.x environments map HYxxx SQLSTATEs to S1xxx. */
        OdbcHandle *env = h;
        while (env && env->type != SQL_HANDLE_ENV_) env = find_handle_any_locked(env->parent);
        if (env && env->odbc_version == 2 && r.sqlstate[0] == 'H' && r.sqlstate[1] == 'Y') {
            if (memcmp(r.sqlstate, "HY024", 5) == 0) {
                memcpy(r.sqlstate, "S1009", 5);
            } else {
                r.sqlstate[0] = 'S';
                r.sqlstate[1] = '1';
            }
        }
        r.native_error = native_err;
        if (msg) {
            size_t mlen = std::char_traits<char16_t>::length(msg);
            if (tt::try_str_reserve(r.message, mlen)) r.message.assign(msg, mlen);
        }
        if (tt::try_deque_push_ok(h->diags))
            h->diags.push_back(std::move(r));
        h->last_rc = rc;
    }
    return rc;
}

static SQLRETURN push_diag_handle(SQLSMALLINT type, SQLHANDLE h, SQLRETURN rc, const char *state5, SQLINTEGER native_err, const char16_t *msg)
{
    tt::SysvScopedLock lk(g_odbc_mutex);
    if (OdbcHandle *obj = find_handle_locked(type, h)) return push_diag(obj, rc, state5, native_err, msg);
    return rc;
}

static bool odbc_set_int_attr(std::map<SQLINTEGER, uintptr_t> &m, SQLINTEGER k, uintptr_t v)
{
    auto it = m.find(k);
    if (it != m.end()) {
        it->second = v;
        return true;
    }
    if (!tt::try_alloc_probe(sizeof(std::map<SQLINTEGER, uintptr_t>::value_type) + 64u))
        return false;
    m.emplace(k, v);
    return true;
}

static OdbcHandle *alloc_handle_locked(SQLSMALLINT type, SQLHANDLE parent, SQLSMALLINT desc_alloc_type = SQL_DESC_ALLOC_USER_)
{
    OdbcHandle *p = parent ? find_handle_any_locked(parent) : nullptr;
    if (p && !tt::try_vec_grow(p->children, p->children.size() + 1u))
        return nullptr;
    constexpr size_t oh_probe = sizeof(OdbcHandle) +
        (sizeof(DiagRec) > 512u ? sizeof(DiagRec) : 512u) + 32u * sizeof(void *);
    std::unique_ptr<OdbcHandle> obj(tt::try_alloc_probe(oh_probe) ? new (std::nothrow) OdbcHandle() : nullptr);
    if (!obj) return nullptr;
    SQLHANDLE id = reinterpret_cast<SQLHANDLE>(g_next_handle_id + 16);
    if (type == SQL_HANDLE_STMT_) {
        char cname[32];
        int clen = snprintf(cname, sizeof(cname), "SQL_CUR%08llX", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(id)));
        if (clen < 0 || !tt::try_str_reserve(obj->cursor_name, static_cast<size_t>(clen)))
            return nullptr;
        for (int i = 0; i < clen; i++) obj->cursor_name.push_back(static_cast<char16_t>(static_cast<unsigned char>(cname[i])));
    }
    size_t attr_cnt = (type == SQL_HANDLE_DBC_) ? 6u : (type == SQL_HANDLE_STMT_ ? 9u : 0u);
    size_t attr_probe = attr_cnt * (sizeof(std::map<SQLINTEGER, uintptr_t>::value_type) + 64u);
    if (!tt::try_hash_insert_probe(g_odbc_handles, attr_probe))
        return nullptr;
    g_next_handle_id += 16;
    obj->type = type;
    obj->self = id;
    obj->parent = parent;
    obj->desc_alloc_type = desc_alloc_type;

    if (type == SQL_HANDLE_DBC_) {
        obj->int_attrs[SQL_ATTR_AUTOCOMMIT_] = 1;       /* SQL_AUTOCOMMIT_ON */
        obj->int_attrs[SQL_ATTR_ACCESS_MODE_] = 0;      /* SQL_MODE_READ_WRITE */
        obj->int_attrs[SQL_ATTR_LOGIN_TIMEOUT_] = 15;
        obj->int_attrs[SQL_ATTR_CONNECTION_TIMEOUT_] = 0;
        obj->int_attrs[SQL_ATTR_ODBC_CURSORS_] = 2;     /* SQL_CUR_USE_DRIVER */
        obj->int_attrs[SQL_ATTR_CONNECTION_DEAD_] = 1;  /* SQL_CD_TRUE */
    } else if (type == SQL_HANDLE_STMT_) {
        obj->int_attrs[SQL_ATTR_CURSOR_TYPE_] = 0;      /* SQL_CURSOR_FORWARD_ONLY */
        obj->int_attrs[SQL_ATTR_CONCURRENCY_] = 1;      /* SQL_CONCUR_READ_ONLY */
        obj->int_attrs[SQL_ATTR_ROW_ARRAY_SIZE_] = 1;
        obj->int_attrs[SQL_ATTR_PARAMSET_SIZE_] = 1;
        obj->int_attrs[SQL_ATTR_RETRIEVE_DATA_] = 1;
        obj->int_attrs[SQL_ATTR_APP_ROW_DESC_] = 0;
        obj->int_attrs[SQL_ATTR_APP_PARAM_DESC_] = 0;
        obj->int_attrs[SQL_ATTR_IMP_ROW_DESC_] = 0;
        obj->int_attrs[SQL_ATTR_IMP_PARAM_DESC_] = 0;
    }

    OdbcHandle *raw = obj.get();
    g_odbc_handles[id] = std::move(obj);
    if (p) p->children.push_back(id);
    return raw;
}

static void destroy_handle_locked(SQLHANDLE id, OdbcDriverRef *drop_drvs = nullptr, size_t *drop_n = nullptr, size_t drop_cap = 0)
{
    auto it = g_odbc_handles.find(id);
    if (it == g_odbc_handles.end()) return;
    OdbcHandle *h = it->second.get();
    if (h->type == SQL_HANDLE_STMT_) {
        /* Only destroy the 4 implicitly allocated descriptors; never free user-allocated explicit descriptors. */
        SQLHANDLE imps[4] = { h->imp_ard, h->imp_apd, h->ird, h->ipd };
        for (SQLHANDLE d : imps) {
            if (d) destroy_handle_locked(d, drop_drvs, drop_n, drop_cap);
        }
    } else if (h->type == SQL_HANDLE_DESC_ && h->desc_alloc_type == SQL_DESC_ALLOC_USER_) {
        /* Detach explicit descriptor from any statements currently referencing it, reverting to implicit descriptors. */
        for (auto &kv : g_odbc_handles) {
            OdbcHandle *st = kv.second.get();
            if (!st || st->type != SQL_HANDLE_STMT_) continue;
            if (st->ard == id) {
                st->ard = st->imp_ard;
                (void)odbc_set_int_attr(st->int_attrs, SQL_ATTR_APP_ROW_DESC_, reinterpret_cast<uintptr_t>(st->imp_ard));
            }
            if (st->apd == id) {
                st->apd = st->imp_apd;
                (void)odbc_set_int_attr(st->int_attrs, SQL_ATTR_APP_PARAM_DESC_, reinterpret_cast<uintptr_t>(st->imp_apd));
            }
        }
    }
    if (h->parent) {
        if (OdbcHandle *p = find_handle_any_locked(h->parent)) {
            auto &ch = p->children;
            ch.erase(std::remove(ch.begin(), ch.end(), id), ch.end());
        }
    }
    if (h->host_handle && host_odbc()->free_handle) {
        host_odbc()->free_handle(h->type, h->host_handle);
    }
    if (drop_drvs && drop_n && *drop_n < drop_cap && h->drv)
        drop_drvs[(*drop_n)++] = std::move(h->drv);
    g_odbc_handles.erase(it);
}

/* Enumerate DSNs from Registry for SQLDataSources */
static void collect_dsns_from_registry(SQLUSMALLINT dir, std::vector<std::pair<std::u16string, std::u16string>> &out)
{
    out.clear();
    auto load_root = [&](HKEY root) {
        HKEY hk = nullptr;
        if (reg_open_w(root, u"SOFTWARE\\ODBC\\ODBC.INI\\ODBC Data Sources", KEY_READ_, &hk) == ERROR_SUCCESS) {
            reg_enum_sz_values_w(hk, out);
            reg_close(hk);
        }
    };
    if (dir == SQL_FETCH_FIRST_USER_) {
        load_root(HKEY_CURRENT_USER_);
    } else if (dir == SQL_FETCH_FIRST_SYSTEM_) {
        load_root(HKEY_LOCAL_MACHINE_);
    } else {
        load_root(HKEY_CURRENT_USER_);
        load_root(HKEY_LOCAL_MACHINE_);
    }
}

/* Enumerate installed ODBC drivers from Registry for SQLDrivers */
static void collect_drivers_from_registry(std::vector<std::pair<std::u16string, std::u16string>> &out)
{
    out.clear();
    HKEY hk = nullptr;
    if (reg_open_w(HKEY_LOCAL_MACHINE_, u"SOFTWARE\\ODBC\\ODBCINST.INI\\ODBC Drivers", KEY_READ_, &hk) == ERROR_SUCCESS) {
        std::vector<std::pair<std::u16string, std::u16string>> names;
        reg_enum_sz_values_w(hk, names);
        reg_close(hk);

        for (const auto &entry : names) {
            std::u16string sub = u"SOFTWARE\\ODBC\\ODBCINST.INI\\" + entry.first;
            std::u16string attrs;
            HKEY dhk = nullptr;
            if (reg_open_w(HKEY_LOCAL_MACHINE_, sub.c_str(), KEY_READ_, &dhk) == ERROR_SUCCESS) {
                std::vector<std::pair<std::u16string, std::u16string>> kvs;
                reg_enum_sz_values_w(dhk, kvs);
                reg_close(dhk);
                for (const auto &kv : kvs) {
                    if (!kv.first.empty()) {
                        attrs += kv.first;
                        attrs.push_back(u'=');
                        attrs += kv.second;
                        attrs.push_back(u'\0');
                    }
                }
            }
            attrs.push_back(u'\0');
            out.emplace_back(entry.first, std::move(attrs));
        }
    }
    if (out.empty()) {
        static const char16_t kDefAttrs[] = u"APILevel=2\0ConnectFunctions=YYY\0DriverODBCVer=03.50\0FileUsage=0\0SQLLevel=1\0";
        std::u16string def_attrs(kDefAttrs, sizeof(kDefAttrs) / sizeof(char16_t));
        /* Match Win11 26100 built-in ODBC driver set (2 on x64, 4+ Jet/MDAC drivers on WOW64 x86). */
        out.emplace_back(u"SQL Server", def_attrs);
#if defined(__x86_64__)
        out.emplace_back(u"ODBC Driver 17 for SQL Server", def_attrs);
#else
        out.emplace_back(u"Microsoft Access Driver (*.mdb)", def_attrs);
        out.emplace_back(u"Microsoft Excel Driver (*.xls)", def_attrs);
        out.emplace_back(u"Microsoft Text Driver (*.txt; *.csv)", def_attrs);
#endif
    }
}

} /* anonymous namespace */

/* ==========================================================================
 * PART 1: odbc32.dll (118 REAL-Wine exports)
 * ========================================================================== */

static WINAPI SQLRETURN tt_SQLFreeHandle(SQLSMALLINT HandleType, SQLHANDLE Handle);

static SQLRETURN sql_alloc_handle_impl(SQLSMALLINT HandleType, SQLHANDLE InputHandle, SQLHANDLE *OutputHandlePtr, SQLINTEGER init_odbc_ver)
{
    bool out_ok = OutputHandlePtr && tt_probe_write(OutputHandlePtr, sizeof(SQLHANDLE));
    if (HandleType == SQL_HANDLE_STMT_) {
        OdbcDriverRef drv;
        SQLHANDLE drv_dbc = nullptr;
        bool not_connected = false;
        {
            tt::SysvScopedLock lk(g_odbc_mutex);
            OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, InputHandle);
            if (!dbc) return SQL_INVALID_HANDLE_;
            clear_diags(dbc);
            if (!out_ok) {
                return push_diag(dbc, SQL_ERROR_, "HY009", 0, u"[Microsoft][ODBC Driver Manager] Invalid use of null pointer");
            }
            if (!dbc->connected) {
                push_diag(dbc, SQL_ERROR_, "08003", 0, u"[Microsoft][ODBC Driver Manager] Connection not open");
                not_connected = true;
            } else {
                drv = dbc->drv;
                drv_dbc = dbc->drv_handle;
            }
        }
        if (!odbc_poke_val(OutputHandlePtr, static_cast<SQLHANDLE>(nullptr))) {
            return push_diag_handle(SQL_HANDLE_DBC_, InputHandle, SQL_ERROR_, "HY009", 0, u"[Microsoft][ODBC Driver Manager] Invalid use of null pointer");
        }
        if (not_connected) return SQL_ERROR_;
        SQLHANDLE drv_stmt = nullptr;
        SQLHANDLE drv_descs[4] = {};
        struct StmtUndo { OdbcDriver *drv; SQLHANDLE stmt; };
        StmtUndo *stmt_undo = nullptr;
        OdbcDriver *drv_raw = drv.detach();
        tt::CallRefs refs;
        if (drv_raw) refs.hold(drv_raw, odbc_drv_release_raw);
        if (drv_raw && drv_raw->pSQLAllocHandle && drv_dbc) {
            SQLRETURN drc = odbc_call_drv(drv_raw->pSQLAllocHandle, SQL_HANDLE_STMT_, drv_dbc, &drv_stmt);
            if (drc != SQL_SUCCESS_ && drc != SQL_SUCCESS_WITH_INFO_) return drc;
            if (drv_stmt && drv_raw->pSQLFreeHandle) {
                stmt_undo = new (std::nothrow) StmtUndo{ drv_raw, drv_stmt };
                if (stmt_undo) {
                    refs.hold(stmt_undo, [](void *p) {
                        auto *su = static_cast<StmtUndo *>(p);
                        OdbcDriver *d = su->drv;
                        SQLHANDLE st = su->stmt;
                        delete su;
                        if (st && d && d->pSQLFreeHandle)
                            odbc_call_drv(d->pSQLFreeHandle, SQL_HANDLE_STMT_, st);
                    });
                }
            }
            if (drv_raw->pSQLGetStmtAttr) {
                static const SQLINTEGER d_attrs[4] = {
                    SQL_ATTR_APP_ROW_DESC_, SQL_ATTR_APP_PARAM_DESC_, SQL_ATTR_IMP_ROW_DESC_, SQL_ATTR_IMP_PARAM_DESC_
                };
                for (int i = 0; i < 4; i++) {
                    SQLINTEGER dl = 0;
                    odbc_call_drv(drv_raw->pSQLGetStmtAttr, drv_stmt, d_attrs[i], static_cast<SQLPOINTER>(&drv_descs[i]), static_cast<SQLINTEGER>(sizeof(drv_descs[i])), &dl);
                }
            }
        }
        SQLHANDLE new_stmt = nullptr;
        OdbcHandle *expected_stmt = nullptr;
        bool oom = false;
        {
            tt::SysvScopedLock lk(g_odbc_mutex);
            OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, InputHandle);
            if (dbc && dbc->connected) {
                OdbcHandle *stmt = alloc_handle_locked(SQL_HANDLE_STMT_, dbc->self);
                OdbcHandle *d_ard = stmt ? alloc_handle_locked(SQL_HANDLE_DESC_, nullptr, SQL_DESC_ALLOC_AUTO_) : nullptr;
                OdbcHandle *d_apd = d_ard ? alloc_handle_locked(SQL_HANDLE_DESC_, nullptr, SQL_DESC_ALLOC_AUTO_) : nullptr;
                OdbcHandle *d_ird = d_apd ? alloc_handle_locked(SQL_HANDLE_DESC_, nullptr, SQL_DESC_ALLOC_AUTO_) : nullptr;
                OdbcHandle *d_ipd = d_ird ? alloc_handle_locked(SQL_HANDLE_DESC_, nullptr, SQL_DESC_ALLOC_AUTO_) : nullptr;
                if (!stmt || !d_ard || !d_apd || !d_ird || !d_ipd) {
                    if (d_ipd) destroy_handle_locked(d_ipd->self);
                    if (d_ird) destroy_handle_locked(d_ird->self);
                    if (d_apd) destroy_handle_locked(d_apd->self);
                    if (d_ard) destroy_handle_locked(d_ard->self);
                    if (stmt) destroy_handle_locked(stmt->self);
                    push_diag(dbc, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
                    oom = true;
                } else {
                    OdbcDriverRef drv_ref = OdbcDriverRef::retain(drv_raw);
                    stmt->drv = drv_ref;
                    stmt->drv_handle = drv_stmt;
                    if (drv_ref) {
                        d_ard->drv = drv_ref; d_ard->drv_handle = drv_descs[0];
                        d_apd->drv = drv_ref; d_apd->drv_handle = drv_descs[1];
                        d_ird->drv = drv_ref; d_ird->drv_handle = drv_descs[2];
                        d_ipd->drv = drv_ref; d_ipd->drv_handle = drv_descs[3];
                    }
                    stmt->imp_ard = stmt->ard = d_ard->self;
                    stmt->imp_apd = stmt->apd = d_apd->self;
                    stmt->ird = d_ird->self;
                    stmt->ipd = d_ipd->self;
                    (void)odbc_set_int_attr(stmt->int_attrs, SQL_ATTR_APP_ROW_DESC_, reinterpret_cast<uintptr_t>(stmt->ard));
                    (void)odbc_set_int_attr(stmt->int_attrs, SQL_ATTR_APP_PARAM_DESC_, reinterpret_cast<uintptr_t>(stmt->apd));
                    (void)odbc_set_int_attr(stmt->int_attrs, SQL_ATTR_IMP_ROW_DESC_, reinterpret_cast<uintptr_t>(stmt->ird));
                    (void)odbc_set_int_attr(stmt->int_attrs, SQL_ATTR_IMP_PARAM_DESC_, reinterpret_cast<uintptr_t>(stmt->ipd));
                    new_stmt = stmt->self;
                    expected_stmt = stmt;
                }
            }
        }
        if (!new_stmt) {
            if (stmt_undo) refs.undo(stmt_undo);
            else if (drv_raw && drv_raw->pSQLFreeHandle && drv_stmt) odbc_call_drv(drv_raw->pSQLFreeHandle, SQL_HANDLE_STMT_, drv_stmt);
            return oom ? SQL_ERROR_ : SQL_INVALID_HANDLE_;
        }
        if (stmt_undo) { refs.give(stmt_undo); delete stmt_undo; }
        if (!tt_probe_write(OutputHandlePtr, sizeof(SQLHANDLE)) || !odbc_poke_val(OutputHandlePtr, new_stmt)) {
            OdbcDriverRef drop_drv;
            SQLHANDLE drop_drv_h = nullptr;
            OdbcDriverRef drop_drvs[5];
            size_t drop_n = 0;
            {
                tt::SysvScopedLock lk(g_odbc_mutex);
                if (OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, InputHandle)) {
                    push_diag(dbc, SQL_ERROR_, "HY009", 0, u"[Microsoft][ODBC Driver Manager] Invalid use of null pointer");
                }
                if (OdbcHandle *cur = find_handle_locked(SQL_HANDLE_STMT_, new_stmt); cur == expected_stmt) {
                    drop_drv = cur->drv;
                    drop_drv_h = cur->drv_handle;
                    cur->drv_handle = nullptr;
                    destroy_handle_locked(new_stmt, drop_drvs, &drop_n, 5u);
                }
            }
            for (size_t i = 0; i < drop_n; i++) {
                if (OdbcDriver *raw = drop_drvs[i].detach()) refs.hold(raw, odbc_drv_release_raw);
            }
            OdbcDriver *ddrv = drop_drv.detach();
            if (ddrv) refs.hold(ddrv, odbc_drv_release_raw);
            if (ddrv && ddrv->pSQLFreeHandle && drop_drv_h) {
                odbc_call_drv(ddrv->pSQLFreeHandle, SQL_HANDLE_STMT_, drop_drv_h);
            }
            return SQL_ERROR_;
        }
        return SQL_SUCCESS_;
    }
    SQLHANDLE out_h = nullptr;
    OdbcHandle *expected_h = nullptr;
    SQLRETURN rc = SQL_SUCCESS_;
    bool write_out = false;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        switch (HandleType) {
        case SQL_HANDLE_ENV_: {
            if (InputHandle != nullptr) return SQL_INVALID_HANDLE_;
            if (!out_ok) {
                tt_set_last_error(0);
                return SQL_ERROR_;
            }
            OdbcHandle *env = alloc_handle_locked(SQL_HANDLE_ENV_, nullptr);
            if (!env) return SQL_ERROR_;
            if (init_odbc_ver) env->odbc_version = init_odbc_ver;
            if (host_odbc()->alloc_handle) {
                void *hh = nullptr;
                if (host_odbc()->alloc_handle(SQL_HANDLE_ENV_, nullptr, &hh) == SQL_SUCCESS_) {
                    env->host_handle = hh;
                }
            }
            out_h = env->self;
            expected_h = env;
            write_out = true;
            break;
        }
        case SQL_HANDLE_DBC_: {
            OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, InputHandle);
            if (!env) return SQL_INVALID_HANDLE_;
            clear_diags(env);
            if (!out_ok) {
                return push_diag(env, SQL_ERROR_, "HY009", 0, u"[Microsoft][ODBC Driver Manager] Invalid use of null pointer");
            }
            write_out = true;
            if (env->odbc_version == 0) {
                rc = push_diag(env, SQL_ERROR_, "HY010", 0, u"[Microsoft][ODBC Driver Manager] Function sequence error");
                break;
            }
            OdbcHandle *dbc = alloc_handle_locked(SQL_HANDLE_DBC_, env->self);
            if (!dbc) {
                rc = push_diag(env, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
                break;
            }
            env->ever_had_dbc = true;
            out_h = dbc->self;
            expected_h = dbc;
            break;
        }
        case SQL_HANDLE_DESC_: {
            OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, InputHandle);
            if (!dbc) return SQL_INVALID_HANDLE_;
            clear_diags(dbc);
            if (!out_ok) {
                return push_diag(dbc, SQL_ERROR_, "HY009", 0, u"[Microsoft][ODBC Driver Manager] Invalid use of null pointer");
            }
            write_out = true;
            if (!dbc->connected) {
                rc = push_diag(dbc, SQL_ERROR_, "08003", 0, u"[Microsoft][ODBC Driver Manager] Connection not open");
                break;
            }
            OdbcHandle *desc = alloc_handle_locked(SQL_HANDLE_DESC_, dbc->self, SQL_DESC_ALLOC_USER_);
            if (!desc) {
                rc = push_diag(dbc, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
                break;
            }
            out_h = desc->self;
            expected_h = desc;
            break;
        }
        default:
            if (OdbcHandle *in = find_handle_any_locked(InputHandle)) {
                return push_diag(in, SQL_ERROR_, "HY092", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute/option identifier");
            }
            return SQL_INVALID_HANDLE_;
        }
    }
    if (write_out && !odbc_poke_val(OutputHandlePtr, out_h)) {
        OdbcDriverRef drop_drvs[5];
        size_t drop_n = 0;
        {
            tt::SysvScopedLock lk(g_odbc_mutex);
            if (HandleType == SQL_HANDLE_DBC_) {
                if (OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, InputHandle))
                    push_diag(env, SQL_ERROR_, "HY009", 0, u"[Microsoft][ODBC Driver Manager] Invalid use of null pointer");
            } else if (HandleType == SQL_HANDLE_DESC_) {
                if (OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, InputHandle))
                    push_diag(dbc, SQL_ERROR_, "HY009", 0, u"[Microsoft][ODBC Driver Manager] Invalid use of null pointer");
            }
            if (out_h && expected_h && find_handle_locked(HandleType, out_h) == expected_h) {
                destroy_handle_locked(out_h, drop_drvs, &drop_n, 5u);
            }
        }
        return SQL_ERROR_;
    }
    return rc;
}

static WINAPI SQLRETURN tt_SQLAllocHandle(SQLSMALLINT HandleType, SQLHANDLE InputHandle, SQLHANDLE *OutputHandlePtr)
{
    return sql_alloc_handle_impl(HandleType, InputHandle, OutputHandlePtr, 0);
}

static WINAPI SQLRETURN tt_SQLAllocHandleStd(SQLSMALLINT HandleType, SQLHANDLE InputHandle, SQLHANDLE *OutputHandlePtr)
{
    return sql_alloc_handle_impl(HandleType, InputHandle, OutputHandlePtr, HandleType == SQL_HANDLE_ENV_ ? 3 : 0);
}

static WINAPI SQLRETURN tt_SQLAllocEnv(SQLHENV *EnvironmentHandle)
{
    return sql_alloc_handle_impl(SQL_HANDLE_ENV_, nullptr, EnvironmentHandle, 2);
}

static WINAPI SQLRETURN tt_SQLAllocConnect(SQLHENV EnvironmentHandle, SQLHDBC *ConnectionHandle)
{
    return tt_SQLAllocHandle(SQL_HANDLE_DBC_, EnvironmentHandle, ConnectionHandle);
}

static WINAPI SQLRETURN tt_SQLAllocStmt(SQLHDBC ConnectionHandle, SQLHSTMT *StatementHandle)
{
    return tt_SQLAllocHandle(SQL_HANDLE_STMT_, ConnectionHandle, StatementHandle);
}

static WINAPI SQLRETURN tt_SQLFreeHandle(SQLSMALLINT HandleType, SQLHANDLE Handle)
{
    OdbcDriverRef drop_drvs[5];
    size_t drop_n = 0;
    OdbcDriverRef stmt_drv;
    SQLHANDLE drv_h = nullptr;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *h = find_handle_locked(HandleType, Handle);
        if (!h) return SQL_INVALID_HANDLE_;
        clear_diags(h);
        if (HandleType == SQL_HANDLE_ENV_ && !h->children.empty()) {
            return push_diag(h, SQL_ERROR_, "HY010", 0, u"[Microsoft][ODBC Driver Manager] Function sequence error: active connections exist");
        }
        if (HandleType == SQL_HANDLE_DBC_ && (h->connected || !h->children.empty())) {
            return push_diag(h, SQL_ERROR_, "HY010", 0, u"[Microsoft][ODBC Driver Manager] Function sequence error: connection active or child handles open");
        }
        if (HandleType == SQL_HANDLE_DESC_ && h->desc_alloc_type == SQL_DESC_ALLOC_AUTO_) {
            return push_diag(h, SQL_ERROR_, "HY017", 0, u"[Microsoft][ODBC Driver Manager] Invalid use of an automatically allocated descriptor handle");
        }
        if (HandleType == SQL_HANDLE_STMT_) {
            stmt_drv = h->drv;
            drv_h = h->drv_handle;
        }
        destroy_handle_locked(Handle, drop_drvs, &drop_n, 5u);
    }
    tt::CallRefs refs;
    for (size_t i = 0; i < drop_n; i++) {
        if (OdbcDriver *raw = drop_drvs[i].detach()) refs.hold(raw, odbc_drv_release_raw);
    }
    OdbcDriver *sdrv = stmt_drv.detach();
    if (sdrv) refs.hold(sdrv, odbc_drv_release_raw);
    if (HandleType == SQL_HANDLE_STMT_ && sdrv && drv_h && sdrv->pSQLFreeHandle) {
        return odbc_call_drv(sdrv->pSQLFreeHandle, SQL_HANDLE_STMT_, drv_h);
    }
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLFreeEnv(SQLHENV EnvironmentHandle) { return tt_SQLFreeHandle(SQL_HANDLE_ENV_, EnvironmentHandle); }
static WINAPI SQLRETURN tt_SQLFreeConnect(SQLHDBC ConnectionHandle) { return tt_SQLFreeHandle(SQL_HANDLE_DBC_, ConnectionHandle); }

static WINAPI SQLRETURN tt_SQLFreeStmt(SQLHSTMT StatementHandle, SQLUSMALLINT Option)
{
    if (Option == SQL_DROP_) return tt_SQLFreeHandle(SQL_HANDLE_STMT_, StatementHandle);
    OdbcDriverRef drv;
    SQLHANDLE drv_h = nullptr;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, StatementHandle);
        if (!st) return SQL_INVALID_HANDLE_;
        clear_diags(st);
        if (Option != SQL_CLOSE_ && Option != SQL_UNBIND_ && Option != SQL_RESET_PARAMS_) {
            return push_diag(st, SQL_ERROR_, "HY092", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute/option identifier");
        }
        if (Option == SQL_CLOSE_) st->cursor_open = false;
        else if (Option == SQL_UNBIND_) { if (OdbcHandle *ard = find_handle_locked(SQL_HANDLE_DESC_, st->ard)) ard->desc_recs.clear(); }
        else if (Option == SQL_RESET_PARAMS_) { if (OdbcHandle *apd = find_handle_locked(SQL_HANDLE_DESC_, st->apd)) apd->desc_recs.clear(); }
        drv = st->drv;
        drv_h = st->drv_handle;
    }
    if (drv && drv_h && drv->pSQLFreeStmt) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLFreeStmt, drv_h, Option);
        drv_undo.end();
        return rc;
    }
    return SQL_SUCCESS_;
}

/* ---- Environment Attributes ---- */
static WINAPI SQLRETURN tt_SQLSetEnvAttr(SQLHENV EnvironmentHandle, SQLINTEGER Attribute, SQLPOINTER Value, SQLINTEGER StringLength)
{
    (void)StringLength;
    tt::SysvScopedLock lk(g_odbc_mutex);
    uintptr_t v = reinterpret_cast<uintptr_t>(Value);
    if (!EnvironmentHandle && Attribute == SQL_ATTR_CONNECTION_POOLING_) {
        if (v > 2) return SQL_ERROR_;
        g_odbc_conn_pooling = static_cast<SQLUINTEGER>(v);
        return SQL_SUCCESS_;
    }
    OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, EnvironmentHandle);
    if (!env) return SQL_INVALID_HANDLE_;
    clear_diags(env);
    if (!env->children.empty()) {
        return push_diag(env, SQL_ERROR_, "HY010", 0, u"[Microsoft][ODBC Driver Manager] Function sequence error");
    }
    if (Attribute == SQL_ATTR_ODBC_VERSION_) {
        if (v != 2 && v != 3 && v != 380) {
            return push_diag(env, SQL_ERROR_, "HY024", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute value");
        }
        env->odbc_version = static_cast<SQLINTEGER>(v);
        return SQL_SUCCESS_;
    }
    if (env->odbc_version == 0) {
        return push_diag(env, SQL_ERROR_, "HY011", 0, u"[Microsoft][ODBC Driver Manager] Attribute cannot be set now");
    }
    switch (Attribute) {
    case SQL_ATTR_CONNECTION_POOLING_:
        if (v > 2) return push_diag(env, SQL_ERROR_, "HY024", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute value");
        g_odbc_conn_pooling = static_cast<SQLUINTEGER>(v);
        return SQL_SUCCESS_;
    case SQL_ATTR_CP_MATCH_:
        if (v > 1) return push_diag(env, SQL_ERROR_, "HY024", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute value");
        env->cp_match = static_cast<SQLUINTEGER>(v);
        return SQL_SUCCESS_;
    case SQL_ATTR_OUTPUT_NTS_:
        if (v != 1) return push_diag(env, SQL_ERROR_, "HYC00", 0, u"[Microsoft][ODBC Driver Manager] Optional feature not implemented");
        env->output_nts = 1;
        return SQL_SUCCESS_;
    default:
        return push_diag(env, SQL_ERROR_, "HY092", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute/option identifier");
    }
}

static WINAPI SQLRETURN tt_SQLGetEnvAttr(SQLHENV EnvironmentHandle, SQLINTEGER Attribute, SQLPOINTER Value, SQLINTEGER BufferLength, SQLINTEGER *StringLength)
{
    (void)BufferLength;
    (void)StringLength;
    SQLUINTEGER out = 0;
    bool no_handle = false;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        if (!EnvironmentHandle && Attribute == SQL_ATTR_CONNECTION_POOLING_) {
            out = g_odbc_conn_pooling;
            no_handle = true;
        } else {
            OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, EnvironmentHandle);
            if (!env) return SQL_INVALID_HANDLE_;
            clear_diags(env);
            if (env->odbc_version == 0) {
                return push_diag(env, SQL_ERROR_, "HY010", 0, u"[Microsoft][ODBC Driver Manager] Function sequence error");
            }
            switch (Attribute) {
            case SQL_ATTR_ODBC_VERSION_: out = static_cast<SQLUINTEGER>(env->odbc_version); break;
            case SQL_ATTR_CONNECTION_POOLING_: out = g_odbc_conn_pooling; break;
            case SQL_ATTR_CP_MATCH_: out = env->cp_match; break;
            case SQL_ATTR_OUTPUT_NTS_: out = static_cast<SQLUINTEGER>(env->output_nts); break;
            default:
                return push_diag(env, SQL_ERROR_, "HY092", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute/option identifier");
            }
        }
    }
    if (Value && (!tt_probe_write(Value, sizeof(SQLUINTEGER)) || !tt_poke_copy(Value, &out, sizeof(out)))) {
        return no_handle ? SQL_ERROR_ : push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    }
    return SQL_SUCCESS_;
}

/* ---- Connection Attributes / Options ---- */
static bool is_conn_str_attr(SQLINTEGER attr)
{
    return attr == SQL_ATTR_CURRENT_CATALOG_ || attr == SQL_ATTR_TRACEFILE_ || attr == SQL_ATTR_TRANSLATE_LIB_;
}

static bool is_known_conn_attr(SQLINTEGER attr)
{
    switch (attr) {
    case SQL_ATTR_ACCESS_MODE_: case SQL_ATTR_AUTOCOMMIT_: case SQL_ATTR_LOGIN_TIMEOUT_:
    case SQL_ATTR_TRACE_: case SQL_ATTR_TRACEFILE_: case SQL_ATTR_TRANSLATE_LIB_:
    case SQL_ATTR_TRANSLATE_OPTION_: case SQL_ATTR_TXN_ISOLATION_: case SQL_ATTR_CURRENT_CATALOG_:
    case SQL_ATTR_ODBC_CURSORS_: case SQL_ATTR_QUIET_MODE_: case SQL_ATTR_PACKET_SIZE_:
    case SQL_ATTR_CONNECTION_TIMEOUT_: case SQL_ATTR_DISCONNECT_BEHAVIOR_:
    case SQL_ATTR_ENLIST_IN_DTC_: case SQL_ATTR_CONNECTION_DEAD_: case SQL_ATTR_METADATA_ID_:
    case SQL_ATTR_ASYNC_ENABLE_:
        return true;
    default:
        return false;
    }
}

static SQLRETURN sql_set_connect_attr_str(SQLHDBC ConnectionHandle, SQLINTEGER Attribute, std::u16string s)
{
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, ConnectionHandle);
    if (!dbc) return SQL_INVALID_HANDLE_;
    clear_diags(dbc);
    if (!is_known_conn_attr(Attribute)) {
        return push_diag(dbc, SQL_ERROR_, "HY092", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute/option identifier");
    }
    auto it = dbc->str_attrs.find(Attribute);
    if (it != dbc->str_attrs.end()) {
        it->second = std::move(s);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(dbc->str_attrs)::value_type) + 64u))
            return push_diag(dbc, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
        dbc->str_attrs.emplace(Attribute, std::move(s));
    }
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLSetConnectAttrW(SQLHDBC ConnectionHandle, SQLINTEGER Attribute, SQLPOINTER Value, SQLINTEGER StringLength)
{
    bool known = is_known_conn_attr(Attribute);
    bool str_attr = known && is_conn_str_attr(Attribute);
    std::u16string str_val;
    bool str_ok = false;
    PendingConnAttr pa{};
    if (!known && Attribute >= 1000) {
        pa.attr = Attribute;
        pa.raw = reinterpret_cast<uintptr_t>(Value);
        pa.str_len = StringLength;
        if (Value && StringLength > 0 && tt_probe_read(Value, static_cast<size_t>(StringLength))) {
            size_t len = static_cast<size_t>(StringLength);
            if (tt::try_vec_grow(pa.buf, len)) {
                pa.buf.resize(len);
                if (tt_peek_copy(pa.buf.data(), Value, len)) pa.is_buf = true;
                else pa.buf.clear();
            }
        }
    } else if (str_attr) {
        int chars = (StringLength == SQL_NTS_ || StringLength < 0) ? SQL_NTS_ : static_cast<int>(StringLength / sizeof(WCHAR));
        str_ok = read_guest_wstr(static_cast<const WCHAR *>(Value), chars, str_val);
    }

    OdbcDriverRef drv;
    SQLHANDLE drv_h = nullptr;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, ConnectionHandle);
        if (!dbc) return SQL_INVALID_HANDLE_;
        clear_diags(dbc);
        if (dbc->connected && dbc->drv && dbc->drv->pSQLSetConnectAttr && dbc->drv_handle) {
            drv = dbc->drv;
            drv_h = dbc->drv_handle;
        } else {
            if (!known) {
                if (Attribute >= 1000) {
                    bool need_int = dbc->int_attrs.find(Attribute) == dbc->int_attrs.end();
                    if (!tt::try_vec_grow(dbc->pending_attrs, dbc->pending_attrs.size() + 1u) ||
                        (need_int && !tt::try_alloc_probe(sizeof(decltype(dbc->int_attrs)::value_type) + sizeof(void *) * 4u + 64u)))
                        return push_diag(dbc, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
                    dbc->int_attrs[Attribute] = reinterpret_cast<uintptr_t>(Value);
                    dbc->pending_attrs.push_back(std::move(pa));
                    return SQL_SUCCESS_;
                }
                return push_diag(dbc, SQL_ERROR_, "HY092", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute/option identifier");
            }
            if (Attribute == SQL_ATTR_ODBC_CURSORS_ && reinterpret_cast<uintptr_t>(Value) > 2) {
                return push_diag(dbc, SQL_ERROR_, "HY024", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute value");
            }
            if (str_attr) {
                if (!str_ok) {
                    return push_diag(dbc, SQL_ERROR_, "HY009", 0, u"Invalid string pointer");
                }
                if (dbc->str_attrs.find(Attribute) == dbc->str_attrs.end() &&
                    !tt::try_alloc_probe(sizeof(decltype(dbc->str_attrs)::value_type) + sizeof(void *) * 4u + 64u))
                    return push_diag(dbc, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
                dbc->str_attrs[Attribute] = std::move(str_val);
            } else {
                if (dbc->int_attrs.find(Attribute) == dbc->int_attrs.end() &&
                    !tt::try_alloc_probe(sizeof(decltype(dbc->int_attrs)::value_type) + sizeof(void *) * 4u + 64u))
                    return push_diag(dbc, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
                dbc->int_attrs[Attribute] = reinterpret_cast<uintptr_t>(Value);
            }
            return SQL_SUCCESS_;
        }
    }
    if (str_attr) {
        if (!str_ok) return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid string pointer");
        char *abuf = nullptr;
        SQLINTEGER alen = 0;
        {
            std::string a = u16_to_a(str_val);
            std::u16string().swap(str_val);
            alen = static_cast<SQLINTEGER>(a.size());
            abuf = odbc_dup_cstr(a);
        }
        if (!abuf) return SQL_ERROR_;
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        tt::UnwindUndo buf_undo(abuf, free);
        SQLRETURN rc = odbc_call_drv(drv->pSQLSetConnectAttr, drv_h, Attribute,
                                     static_cast<SQLPOINTER>(abuf), alen);
        buf_undo.end();
        drv_undo.end();
        free(abuf);
        return rc;
    }
    std::u16string().swap(str_val);
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    SQLRETURN rc = odbc_call_drv(drv->pSQLSetConnectAttr, drv_h, Attribute, Value, StringLength);
    drv_undo.end();
    return rc;
}

static WINAPI SQLRETURN tt_SQLSetConnectAttr(SQLHDBC ConnectionHandle, SQLINTEGER Attribute, SQLPOINTER Value, SQLINTEGER StringLength)
{
    if (!is_conn_str_attr(Attribute)) return tt_SQLSetConnectAttrW(ConnectionHandle, Attribute, Value, StringLength);
    std::string a;
    if (!read_guest_astr(static_cast<const char *>(Value), StringLength, a)) return SQL_ERROR_;
    OdbcDriverRef drv;
    SQLHANDLE drv_h = nullptr;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, ConnectionHandle);
        if (!dbc) return SQL_INVALID_HANDLE_;
        clear_diags(dbc);
        if (dbc->connected && dbc->drv && dbc->drv->pSQLSetConnectAttr && dbc->drv_handle) {
            drv = dbc->drv;
            drv_h = dbc->drv_handle;
        }
    }
    if (drv) {
        SQLINTEGER alen = static_cast<SQLINTEGER>(a.size());
        char *abuf = odbc_dup_cstr(a);
        std::string().swap(a);
        if (!abuf) return SQL_ERROR_;
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        tt::UnwindUndo buf_undo(abuf, free);
        SQLRETURN rc = odbc_call_drv(drv->pSQLSetConnectAttr, drv_h, Attribute,
                                     static_cast<SQLPOINTER>(abuf), alen);
        buf_undo.end();
        drv_undo.end();
        free(abuf);
        return rc;
    }
    return sql_set_connect_attr_str(ConnectionHandle, Attribute, a_to_u16(a));
}

static WINAPI SQLRETURN tt_SQLGetConnectAttrW(SQLHDBC ConnectionHandle, SQLINTEGER Attribute, SQLPOINTER Value, SQLINTEGER BufferLength, SQLINTEGER *StringLength)
{
    OdbcDriverRef drv;
    SQLHANDLE drv_h = nullptr;
    bool str_attr = is_conn_str_attr(Attribute);
    std::u16string str_val;
    bool is_ptr_attr = (Attribute == SQL_ATTR_QUIET_MODE_ || Attribute == SQL_ATTR_ENLIST_IN_DTC_);
    uintptr_t int_val = 0;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, ConnectionHandle);
        if (!dbc) return SQL_INVALID_HANDLE_;
        clear_diags(dbc);
        if (dbc->connected && dbc->drv && dbc->drv->pSQLGetConnectAttr && dbc->drv_handle) {
            drv = dbc->drv;
            drv_h = dbc->drv_handle;
        } else {
            if (!is_known_conn_attr(Attribute)) {
                if (!dbc->connected) {
                    return push_diag(dbc, SQL_ERROR_, "08003", 0, u"[Microsoft][ODBC Driver Manager] Connection not open");
                }
                return push_diag(dbc, SQL_ERROR_, "HY092", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute/option identifier");
            }
            if (!dbc->connected && (Attribute == SQL_ATTR_CONNECTION_DEAD_ ||
                                    Attribute == SQL_ATTR_CONNECTION_TIMEOUT_)) {
                return push_diag(dbc, SQL_ERROR_, "08003", 0, u"[Microsoft][ODBC Driver Manager] Connection not open");
            }
            if (str_attr) {
                if (BufferLength < 0) {
                    return push_diag(dbc, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
                }
                auto sit = dbc->str_attrs.find(Attribute);
                if (sit != dbc->str_attrs.end()) {
                    if (!tt::try_str_reserve(str_val, sit->second.size()))
                        return push_diag(dbc, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
                    str_val = sit->second;
                }
            } else {
                auto iit = dbc->int_attrs.find(Attribute);
                int_val = (iit != dbc->int_attrs.end()) ? iit->second : 0u;
                if (Attribute == SQL_ATTR_CONNECTION_DEAD_) int_val = dbc->connected ? 0u : 1u;
            }
        }
    }
    if (drv) {
        if (str_attr) {
            if (BufferLength < 0)
                return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
            size_t acap = (Value && BufferLength >= static_cast<SQLINTEGER>(sizeof(WCHAR)))
                ? static_cast<size_t>(BufferLength) / sizeof(WCHAR) : 0u;
            char *abuf = acap ? static_cast<char *>(calloc(acap, 1)) : nullptr;
            if (acap && !abuf) return SQL_ERROR_;
            SQLINTEGER alen = 0;
            tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
            tt::UnwindUndo buf_undo(abuf, free);
            SQLRETURN rc = odbc_call_drv(drv->pSQLGetConnectAttr, drv_h, Attribute,
                                         static_cast<SQLPOINTER>(abuf), static_cast<SQLINTEGER>(acap), &alen);
            buf_undo.end();
            drv_undo.end();
            if (rc == SQL_SUCCESS_ || rc == SQL_SUCCESS_WITH_INFO_) {
                SQLINTEGER clamped_alen = (alen > 0)
                    ? std::min<SQLINTEGER>(alen, INT32_MAX / static_cast<SQLINTEGER>(sizeof(WCHAR))) : alen;
                if (Value && acap > 0) {
                    size_t bound = (alen > 0) ? std::min<size_t>(static_cast<size_t>(alen), acap) : 0u;
                    size_t n = strnlen(abuf, bound);
                    std::u16string w = a_to_u16(std::string(abuf, n));
                    WriteStrRes wr = write_u16_bytes_i32(static_cast<SQLWCHAR *>(Value), BufferLength, w, StringLength);
                    if (wr == WriteStrRes::BadPtr) {
                        free(abuf);
                        return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
                    }
                    if (alen >= static_cast<SQLINTEGER>(acap) && StringLength && tt_probe_write(StringLength, sizeof(SQLINTEGER)))
                        (void)odbc_poke_val(StringLength, clamped_alen * static_cast<SQLINTEGER>(sizeof(WCHAR)));
                    if ((wr == WriteStrRes::Truncated || alen >= static_cast<SQLINTEGER>(acap)) && rc == SQL_SUCCESS_) {
                        free(abuf);
                        return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"[Microsoft][ODBC Driver Manager] String data, right truncated");
                    }
                } else if (StringLength && tt_probe_write(StringLength, sizeof(SQLINTEGER))) {
                    (void)odbc_poke_val(StringLength, (clamped_alen > 0) ? clamped_alen * static_cast<SQLINTEGER>(sizeof(WCHAR)) : clamped_alen);
                }
            }
            free(abuf);
            return rc;
        }
        SQLINTEGER dummy_len = 0;
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLGetConnectAttr, drv_h, Attribute, Value, BufferLength, StringLength ? StringLength : &dummy_len);
        drv_undo.end();
        return rc;
    }
    if (str_attr) {
        WriteStrRes r = write_u16_bytes_i32(static_cast<SQLWCHAR *>(Value), BufferLength, str_val, StringLength);
        if (r == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
        if (r == WriteStrRes::Truncated) return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"[Microsoft][ODBC Driver Manager] String data, right truncated");
        return SQL_SUCCESS_;
    }
    size_t sz = is_ptr_attr ? sizeof(uintptr_t) : sizeof(SQLUINTEGER);
    if (Value) {
        if (!tt_probe_write(Value, sz)) return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
        bool ok = false;
        if (is_ptr_attr) {
            ok = tt_poke_copy(Value, &int_val, sizeof(uintptr_t));
        } else {
            SQLUINTEGER u = static_cast<SQLUINTEGER>(int_val);
            ok = tt_poke_copy(Value, &u, sizeof(u));
        }
        if (!ok) return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    }
    if (StringLength) {
        if (!tt_probe_write(StringLength, sizeof(SQLINTEGER)) || !odbc_poke_val(StringLength, static_cast<SQLINTEGER>(sz)))
            return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    }
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLGetConnectAttr(SQLHDBC ConnectionHandle, SQLINTEGER Attribute, SQLPOINTER Value, SQLINTEGER BufferLength, SQLINTEGER *StringLength)
{
    if (!is_conn_str_attr(Attribute)) return tt_SQLGetConnectAttrW(ConnectionHandle, Attribute, Value, BufferLength, StringLength);
    OdbcDriverRef drv;
    SQLHANDLE drv_h = nullptr;
    std::u16string wval;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, ConnectionHandle);
        if (!dbc) return SQL_INVALID_HANDLE_;
        clear_diags(dbc);
        if (dbc->connected && dbc->drv && dbc->drv->pSQLGetConnectAttr && dbc->drv_handle) {
            drv = dbc->drv;
            drv_h = dbc->drv_handle;
        } else {
            if (BufferLength < 0) {
                return push_diag(dbc, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
            }
            auto sit = dbc->str_attrs.find(Attribute);
            if (sit != dbc->str_attrs.end()) {
                if (!tt::try_str_reserve(wval, sit->second.size()))
                    return push_diag(dbc, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
                wval = sit->second;
            }
        }
    }
    if (drv) {
        SQLINTEGER dummy_len = 0;
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLGetConnectAttr, drv_h, Attribute, Value, BufferLength, StringLength ? StringLength : &dummy_len);
        drv_undo.end();
        return rc;
    }
    std::string a = u16_to_a(wval);
    WriteStrRes r = write_a_bytes_i32(static_cast<SQLCHAR *>(Value), BufferLength, a, StringLength);
    if (r == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    if (r == WriteStrRes::Truncated) return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"[Microsoft][ODBC Driver Manager] String data, right truncated");
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLSetConnectOption(SQLHDBC hdbc, SQLUSMALLINT opt, SQLULEN param)
{
    return tt_SQLSetConnectAttr(hdbc, opt, reinterpret_cast<SQLPOINTER>(param), SQL_NTS_);
}

static WINAPI SQLRETURN tt_SQLSetConnectOptionW(SQLHDBC hdbc, SQLUSMALLINT opt, SQLULEN param)
{
    return tt_SQLSetConnectAttrW(hdbc, opt, reinterpret_cast<SQLPOINTER>(param), SQL_NTS_);
}

static WINAPI SQLRETURN tt_SQLGetConnectOption(SQLHDBC hdbc, SQLUSMALLINT opt, SQLPOINTER param)
{
    return tt_SQLGetConnectAttr(hdbc, opt, param, 512, nullptr);
}

static WINAPI SQLRETURN tt_SQLGetConnectOptionW(SQLHDBC hdbc, SQLUSMALLINT opt, SQLPOINTER param)
{
    return tt_SQLGetConnectAttrW(hdbc, opt, param, 512, nullptr);
}

/* ---- Statement Attributes / Options ---- */
static bool is_known_stmt_attr(SQLINTEGER attr)
{
    switch (attr) {
    case SQL_ATTR_QUERY_TIMEOUT_: case SQL_ATTR_MAX_ROWS_: case SQL_ATTR_NOSCAN_:
    case SQL_ATTR_MAX_LENGTH_: case SQL_ATTR_ASYNC_ENABLE_: case SQL_ATTR_ROW_BIND_TYPE_:
    case SQL_ATTR_CURSOR_TYPE_: case SQL_ATTR_CONCURRENCY_: case SQL_ATTR_KEYSET_SIZE_:
    case SQL_ATTR_ROWSET_SIZE_: case SQL_ATTR_SIMULATE_CURSOR_: case SQL_ATTR_RETRIEVE_DATA_:
    case SQL_ATTR_USE_BOOKMARKS_: case SQL_ATTR_ROW_NUMBER_: case SQL_ATTR_ENABLE_AUTO_IPD_:
    case SQL_ATTR_FETCH_BOOKMARK_PTR_: case SQL_ATTR_PARAM_BIND_OFFSET_PTR_:
    case SQL_ATTR_PARAM_BIND_TYPE_: case SQL_ATTR_PARAM_OPERATION_PTR_:
    case SQL_ATTR_PARAM_STATUS_PTR_: case SQL_ATTR_PARAMS_PROCESSED_PTR_:
    case SQL_ATTR_PARAMSET_SIZE_: case SQL_ATTR_ROW_BIND_OFFSET_PTR_:
    case SQL_ATTR_ROW_OPERATION_PTR_: case SQL_ATTR_ROW_STATUS_PTR_:
    case SQL_ATTR_ROWS_FETCHED_PTR_: case SQL_ATTR_ROW_ARRAY_SIZE_:
    case SQL_ATTR_APP_ROW_DESC_: case SQL_ATTR_APP_PARAM_DESC_:
    case SQL_ATTR_IMP_ROW_DESC_: case SQL_ATTR_IMP_PARAM_DESC_:
    case SQL_ATTR_METADATA_ID_: case SQL_ATTR_CURSOR_SCROLLABLE_: case SQL_ATTR_CURSOR_SENSITIVITY_:
        return true;
    default:
        return false;
    }
}

static WINAPI SQLRETURN tt_SQLSetStmtAttrW(SQLHSTMT StatementHandle, SQLINTEGER Attribute, SQLPOINTER Value, SQLINTEGER StringLength)
{
    OdbcDriverRef drv;
    SQLHANDLE drv_h = nullptr;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, StatementHandle);
        if (!st) return SQL_INVALID_HANDLE_;
        clear_diags(st);
        if (!is_known_stmt_attr(Attribute)) {
            return push_diag(st, SQL_ERROR_, "HY092", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute/option identifier");
        }
        if (Attribute == SQL_ATTR_IMP_ROW_DESC_ || Attribute == SQL_ATTR_IMP_PARAM_DESC_ || Attribute == SQL_ATTR_ROW_NUMBER_) {
            return push_diag(st, SQL_ERROR_, "HY024", 0, u"[Microsoft][ODBC Driver Manager] Cannot set read-only statement attribute");
        }
        if (Attribute == SQL_ATTR_APP_ROW_DESC_ || Attribute == SQL_ATTR_APP_PARAM_DESC_) {
            bool is_ard = (Attribute == SQL_ATTR_APP_ROW_DESC_);
            SQLHANDLE imp = is_ard ? st->imp_ard : st->imp_apd;
            SQLHANDLE target = imp;
            if (Value != nullptr) {
                SQLHANDLE dh = static_cast<SQLHANDLE>(Value);
                OdbcHandle *desc = find_handle_locked(SQL_HANDLE_DESC_, dh);
                if (!desc) {
                    return push_diag(st, SQL_ERROR_, "HY024", 0, u"[Microsoft][ODBC Driver Manager] Invalid descriptor handle");
                }
                bool ok = (dh == imp) || (desc->desc_alloc_type == SQL_DESC_ALLOC_USER_ && desc->parent == st->parent);
                if (!ok) {
                    return push_diag(st, SQL_ERROR_, "HY024", 0, u"[Microsoft][ODBC Driver Manager] Invalid descriptor handle");
                }
                target = dh;
            }
            if (!odbc_set_int_attr(st->int_attrs, Attribute, reinterpret_cast<uintptr_t>(target)))
                return push_diag(st, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
            if (is_ard) st->ard = target;
            else st->apd = target;
            return SQL_SUCCESS_;
        }
        if (!odbc_set_int_attr(st->int_attrs, Attribute, reinterpret_cast<uintptr_t>(Value)))
            return push_diag(st, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
        drv = st->drv;
        drv_h = st->drv_handle;
    }
    if (drv && drv_h && drv->pSQLSetStmtAttr) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLSetStmtAttr, drv_h, Attribute, Value, StringLength);
        drv_undo.end();
        return rc;
    }
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLSetStmtAttr(SQLHSTMT StatementHandle, SQLINTEGER Attribute, SQLPOINTER Value, SQLINTEGER StringLength)
{
    return tt_SQLSetStmtAttrW(StatementHandle, Attribute, Value, StringLength);
}

static WINAPI SQLRETURN tt_SQLGetStmtAttrW(SQLHSTMT StatementHandle, SQLINTEGER Attribute, SQLPOINTER Value, SQLINTEGER BufferLength, SQLINTEGER *StringLength)
{
    (void)BufferLength;
    uintptr_t v = 0;
    bool has_drv = false;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, StatementHandle);
        if (!st) return SQL_INVALID_HANDLE_;
        clear_diags(st);
        if (!is_known_stmt_attr(Attribute)) {
            return push_diag(st, SQL_ERROR_, "HY092", 0, u"[Microsoft][ODBC Driver Manager] Invalid attribute/option identifier");
        }
        auto iit = st->int_attrs.find(Attribute);
        v = (iit != st->int_attrs.end()) ? iit->second : 0u;
        has_drv = (st->drv != nullptr);
    }
    bool is_ptr_attr = (Attribute == SQL_ATTR_APP_ROW_DESC_ || Attribute == SQL_ATTR_APP_PARAM_DESC_ ||
                        Attribute == SQL_ATTR_IMP_ROW_DESC_ || Attribute == SQL_ATTR_IMP_PARAM_DESC_ ||
                        Attribute == SQL_ATTR_ROWS_FETCHED_PTR_ || Attribute == SQL_ATTR_ROW_STATUS_PTR_ ||
                        Attribute == SQL_ATTR_ROW_BIND_OFFSET_PTR_ || Attribute == SQL_ATTR_ROW_OPERATION_PTR_ ||
                        Attribute == SQL_ATTR_PARAM_BIND_OFFSET_PTR_ || Attribute == SQL_ATTR_PARAM_OPERATION_PTR_ ||
                        Attribute == SQL_ATTR_PARAM_STATUS_PTR_ || Attribute == SQL_ATTR_PARAMS_PROCESSED_PTR_ ||
                        Attribute == SQL_ATTR_FETCH_BOOKMARK_PTR_ || Attribute == SQL_ATTR_ROW_ARRAY_SIZE_ ||
                        Attribute == SQL_ATTR_PARAMSET_SIZE_ || Attribute == SQL_ATTR_MAX_LENGTH_ ||
                        Attribute == SQL_ATTR_MAX_ROWS_ || Attribute == SQL_ATTR_KEYSET_SIZE_ ||
                        Attribute == SQL_ATTR_ROWSET_SIZE_ || Attribute == SQL_ATTR_ROW_NUMBER_ ||
                        Attribute == SQL_ATTR_QUERY_TIMEOUT_ || Attribute == SQL_ATTR_CURSOR_TYPE_ ||
                        Attribute == SQL_ATTR_CONCURRENCY_ || Attribute == SQL_ATTR_ROW_BIND_TYPE_ ||
                        Attribute == SQL_ATTR_PARAM_BIND_TYPE_);
    size_t sz = is_ptr_attr ? sizeof(uintptr_t) : sizeof(SQLUINTEGER);
    if (Value) {
        if (!tt_probe_write(Value, sz)) return push_diag_handle(SQL_HANDLE_STMT_, StatementHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
        bool ok = false;
        if (is_ptr_attr) ok = tt_poke_copy(Value, &v, sizeof(uintptr_t));
        else {
            SQLUINTEGER u = static_cast<SQLUINTEGER>(v);
            ok = tt_poke_copy(Value, &u, sizeof(u));
        }
        if (!ok) return push_diag_handle(SQL_HANDLE_STMT_, StatementHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    }
    if (StringLength) {
        if (!tt_probe_write(StringLength, sizeof(SQLINTEGER))) return push_diag_handle(SQL_HANDLE_STMT_, StatementHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
        bool is_desc_attr = (Attribute == SQL_ATTR_APP_ROW_DESC_ || Attribute == SQL_ATTR_APP_PARAM_DESC_ ||
                             Attribute == SQL_ATTR_IMP_ROW_DESC_ || Attribute == SQL_ATTR_IMP_PARAM_DESC_);
        if ((!is_desc_attr || !has_drv) && !odbc_poke_val(StringLength, static_cast<SQLINTEGER>(sz)))
            return push_diag_handle(SQL_HANDLE_STMT_, StatementHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    }
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLGetStmtAttr(SQLHSTMT StatementHandle, SQLINTEGER Attribute, SQLPOINTER Value, SQLINTEGER BufferLength, SQLINTEGER *StringLength)
{
    return tt_SQLGetStmtAttrW(StatementHandle, Attribute, Value, BufferLength, StringLength);
}

static WINAPI SQLRETURN tt_SQLSetStmtOption(SQLHSTMT hstmt, SQLUSMALLINT opt, SQLULEN param)
{
    return tt_SQLSetStmtAttrW(hstmt, opt, reinterpret_cast<SQLPOINTER>(param), SQL_NTS_);
}

static WINAPI SQLRETURN tt_SQLGetStmtOption(SQLHSTMT hstmt, SQLUSMALLINT opt, SQLPOINTER param)
{
    return tt_SQLGetStmtAttrW(hstmt, opt, param, 512, nullptr);
}

/* ---- Diagnostics (SQLGetDiagRecA/W, SQLGetDiagFieldA/W, SQLErrorA/W) ---- */
static WINAPI SQLRETURN tt_SQLGetDiagRecW(
    SQLSMALLINT HandleType, SQLHANDLE Handle, SQLSMALLINT RecNumber,
    SQLWCHAR *SQLState, SQLINTEGER *NativeErrorPtr,
    SQLWCHAR *MessageText, SQLSMALLINT BufferLength, SQLSMALLINT *TextLengthPtr)
{
    DiagRec r{};
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *h = find_handle_locked(HandleType, Handle);
        if (!h) return SQL_INVALID_HANDLE_;
        if (RecNumber <= 0 || BufferLength < 0) return SQL_ERROR_;
        size_t idx = static_cast<size_t>(RecNumber - 1);
        if (idx >= h->diags.size()) return SQL_NO_DATA_;
        r = h->diags[idx];
    }

    if (SQLState) {
        SQLWCHAR stw[6];
        for (int i = 0; i < 5; ++i) stw[i] = static_cast<SQLWCHAR>(r.sqlstate[i]);
        stw[5] = 0;
        if (!tt_probe_write(SQLState, sizeof(stw)) || !tt_poke_copy(SQLState, stw, sizeof(stw))) return SQL_ERROR_;
    }
    if (NativeErrorPtr) {
        if (!tt_probe_write(NativeErrorPtr, sizeof(SQLINTEGER)) || !odbc_poke_val(NativeErrorPtr, r.native_error)) return SQL_ERROR_;
    }
    WriteStrRes wr = write_u16_buf_s16(MessageText, BufferLength, r.message, TextLengthPtr);
    if (wr == WriteStrRes::BadPtr) return SQL_ERROR_;
    return (MessageText && wr == WriteStrRes::Truncated) ? SQL_SUCCESS_WITH_INFO_ : SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLGetDiagRec(
    SQLSMALLINT HandleType, SQLHANDLE Handle, SQLSMALLINT RecNumber,
    SQLCHAR *SQLState, SQLINTEGER *NativeErrorPtr,
    SQLCHAR *MessageText, SQLSMALLINT BufferLength, SQLSMALLINT *TextLengthPtr)
{
    DiagRec r{};
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *h = find_handle_locked(HandleType, Handle);
        if (!h) return SQL_INVALID_HANDLE_;
        if (RecNumber <= 0 || BufferLength < 0) return SQL_ERROR_;
        size_t idx = static_cast<size_t>(RecNumber - 1);
        if (idx >= h->diags.size()) return SQL_NO_DATA_;
        r = h->diags[idx];
    }

    if (SQLState) {
        if (!tt_probe_write(SQLState, 6) || !tt_poke_copy(SQLState, r.sqlstate, 6)) return SQL_ERROR_;
    }
    if (NativeErrorPtr) {
        if (!tt_probe_write(NativeErrorPtr, sizeof(SQLINTEGER)) || !odbc_poke_val(NativeErrorPtr, r.native_error)) return SQL_ERROR_;
    }
    std::string msg_a = u16_to_a(r.message);
    WriteStrRes wr = write_a_buf_s16(MessageText, BufferLength, msg_a, TextLengthPtr);
    if (wr == WriteStrRes::BadPtr) return SQL_ERROR_;
    return (MessageText && wr == WriteStrRes::Truncated) ? SQL_SUCCESS_WITH_INFO_ : SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLGetDiagRecA(
    SQLSMALLINT HandleType, SQLHANDLE Handle, SQLSMALLINT RecNumber,
    SQLCHAR *SQLState, SQLINTEGER *NativeErrorPtr,
    SQLCHAR *MessageText, SQLSMALLINT BufferLength, SQLSMALLINT *TextLengthPtr)
{
    return tt_SQLGetDiagRec(HandleType, Handle, RecNumber, SQLState, NativeErrorPtr, MessageText, BufferLength, TextLengthPtr);
}

static SQLRETURN get_diag_field_impl(
    bool wide, SQLSMALLINT HandleType, SQLHANDLE Handle, SQLSMALLINT RecNumber, SQLSMALLINT DiagIdentifier,
    SQLPOINTER DiagInfoPtr, SQLSMALLINT BufferLength, SQLSMALLINT *StringLengthPtr)
{
    enum class DiagKind { I32, I16, Len, Str } kind = DiagKind::I32;
    SQLINTEGER v_i32 = 0;
    SQLSMALLINT v_i16 = 0;
    SQLLEN v_len = 0;
    std::u16string v_str;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *h = find_handle_locked(HandleType, Handle);
        if (!h) return SQL_INVALID_HANDLE_;

        bool handled = true;
        switch (DiagIdentifier) {
        case SQL_DIAG_NUMBER_: kind = DiagKind::I32; v_i32 = static_cast<SQLINTEGER>(h->diags.size()); break;
        case SQL_DIAG_RETURNCODE_: kind = DiagKind::I16; v_i16 = static_cast<SQLSMALLINT>(h->last_rc); break;
        case SQL_DIAG_ROW_COUNT_:
        case SQL_DIAG_CURSOR_ROW_COUNT_:
            if (HandleType != SQL_HANDLE_STMT_) return SQL_ERROR_;
            kind = DiagKind::Len; v_len = 0; break;
        case SQL_DIAG_DYNAMIC_FUNCTION_:
            if (HandleType != SQL_HANDLE_STMT_) return SQL_ERROR_;
            kind = DiagKind::Str; break;
        case SQL_DIAG_DYNAMIC_FUNCTION_CODE_:
            if (HandleType != SQL_HANDLE_STMT_) return SQL_ERROR_;
            kind = DiagKind::I32; v_i32 = 0; break;
        default: handled = false; break;
        }

        if (!handled) {
            if (RecNumber <= 0) return SQL_ERROR_;
            size_t idx = static_cast<size_t>(RecNumber - 1);
            if (idx >= h->diags.size()) return SQL_NO_DATA_;
            const DiagRec &r = h->diags[idx];
            auto set_vstr = [&](const char16_t *p, size_t n) -> bool {
                if (!tt::try_str_reserve(v_str, n)) return false;
                v_str.assign(p, n);
                return true;
            };
            switch (DiagIdentifier) {
            case SQL_DIAG_SQLSTATE_:
                kind = DiagKind::Str;
                if (!tt::try_str_reserve(v_str, 5u)) return SQL_ERROR_;
                v_str.clear();
                for (size_t si = 0; si < 5u && r.sqlstate[si]; si++) v_str.push_back(static_cast<char16_t>(static_cast<unsigned char>(r.sqlstate[si])));
                break;
            case SQL_DIAG_NATIVE_: kind = DiagKind::I32; v_i32 = r.native_error; break;
            case SQL_DIAG_MESSAGE_TEXT_:
                kind = DiagKind::Str;
                if (!set_vstr(r.message.data(), r.message.size())) return SQL_ERROR_;
                break;
            case SQL_DIAG_CLASS_ORIGIN_:
            case SQL_DIAG_SUBCLASS_ORIGIN_:
                kind = DiagKind::Str;
                if (strncmp(r.sqlstate, "IM", 2) == 0) { if (!set_vstr(u"ODBC 3.0", 8u)) return SQL_ERROR_; }
                else { if (!set_vstr(u"ISO 9075", 8u)) return SQL_ERROR_; }
                break;
            case SQL_DIAG_CONNECTION_NAME_:
                kind = DiagKind::Str;
                if (!set_vstr(h->dsn_name.data(), h->dsn_name.size())) return SQL_ERROR_;
                break;
            case SQL_DIAG_SERVER_NAME_: kind = DiagKind::Str; break;
            case SQL_DIAG_ROW_NUMBER_: kind = DiagKind::Len; v_len = -1; break;
            case SQL_DIAG_COLUMN_NUMBER_: kind = DiagKind::I32; v_i32 = -1; break;
            default: return SQL_ERROR_;
            }
        }
    }

    switch (kind) {
    case DiagKind::I32:
        if (DiagInfoPtr) {
            if (!tt_probe_write(DiagInfoPtr, sizeof(SQLINTEGER)) || !tt_poke_copy(DiagInfoPtr, &v_i32, sizeof(v_i32))) return SQL_ERROR_;
        }
        if (StringLengthPtr) {
            if (!tt_probe_write(StringLengthPtr, sizeof(SQLSMALLINT)) || !odbc_poke_val(StringLengthPtr, static_cast<SQLSMALLINT>(sizeof(SQLINTEGER)))) return SQL_ERROR_;
        }
        return SQL_SUCCESS_;
    case DiagKind::I16:
        if (DiagInfoPtr) {
            if (!tt_probe_write(DiagInfoPtr, sizeof(SQLSMALLINT)) || !tt_poke_copy(DiagInfoPtr, &v_i16, sizeof(v_i16))) return SQL_ERROR_;
        }
        if (StringLengthPtr) {
            if (!tt_probe_write(StringLengthPtr, sizeof(SQLSMALLINT)) || !odbc_poke_val(StringLengthPtr, static_cast<SQLSMALLINT>(sizeof(SQLSMALLINT)))) return SQL_ERROR_;
        }
        return SQL_SUCCESS_;
    case DiagKind::Len:
        if (DiagInfoPtr) {
            if (!tt_probe_write(DiagInfoPtr, sizeof(SQLLEN)) || !tt_poke_copy(DiagInfoPtr, &v_len, sizeof(v_len))) return SQL_ERROR_;
        }
        if (StringLengthPtr) {
            if (!tt_probe_write(StringLengthPtr, sizeof(SQLSMALLINT)) || !odbc_poke_val(StringLengthPtr, static_cast<SQLSMALLINT>(sizeof(SQLLEN)))) return SQL_ERROR_;
        }
        return SQL_SUCCESS_;
    case DiagKind::Str: {
        if (BufferLength < 0) return SQL_ERROR_;
        WriteStrRes wr = wide
            ? write_u16_bytes_s16(static_cast<SQLWCHAR *>(DiagInfoPtr), BufferLength, v_str, StringLengthPtr)
            : write_a_buf_s16(static_cast<SQLCHAR *>(DiagInfoPtr), BufferLength, u16_to_a(v_str), StringLengthPtr);
        if (wr == WriteStrRes::BadPtr) return SQL_ERROR_;
        return wr == WriteStrRes::Truncated ? SQL_SUCCESS_WITH_INFO_ : SQL_SUCCESS_;
    }
    }
    return SQL_ERROR_;
}

static WINAPI SQLRETURN tt_SQLGetDiagFieldW(
    SQLSMALLINT HandleType, SQLHANDLE Handle, SQLSMALLINT RecNumber, SQLSMALLINT DiagIdentifier,
    SQLPOINTER DiagInfoPtr, SQLSMALLINT BufferLength, SQLSMALLINT *StringLengthPtr)
{
    return get_diag_field_impl(true, HandleType, Handle, RecNumber, DiagIdentifier, DiagInfoPtr, BufferLength, StringLengthPtr);
}

static WINAPI SQLRETURN tt_SQLGetDiagField(
    SQLSMALLINT HandleType, SQLHANDLE Handle, SQLSMALLINT RecNumber, SQLSMALLINT DiagIdentifier,
    SQLPOINTER DiagInfoPtr, SQLSMALLINT BufferLength, SQLSMALLINT *StringLengthPtr)
{
    return get_diag_field_impl(false, HandleType, Handle, RecNumber, DiagIdentifier, DiagInfoPtr, BufferLength, StringLengthPtr);
}

static WINAPI SQLRETURN tt_SQLErrorW(
    SQLHENV EnvironmentHandle, SQLHDBC ConnectionHandle, SQLHSTMT StatementHandle,
    SQLWCHAR *Sqlstate, SQLINTEGER *NativeError, SQLWCHAR *MessageText,
    SQLSMALLINT BufferLength, SQLSMALLINT *TextLength)
{
    SQLSMALLINT type = 0;
    SQLHANDLE target = nullptr;
    if (StatementHandle) { type = SQL_HANDLE_STMT_; target = StatementHandle; }
    else if (ConnectionHandle) { type = SQL_HANDLE_DBC_; target = ConnectionHandle; }
    else if (EnvironmentHandle) { type = SQL_HANDLE_ENV_; target = EnvironmentHandle; }
    else return SQL_INVALID_HANDLE_;

    size_t cur_idx = 0;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *h = find_handle_locked(type, target);
        if (!h) return SQL_INVALID_HANDLE_;
        if (BufferLength < 0) return SQL_ERROR_;
        if (h->sqlerror_cursor >= h->diags.size() || h->sqlerror_cursor >= 32767) return SQL_NO_DATA_;
        cur_idx = h->sqlerror_cursor;
    }

    SQLRETURN rc = tt_SQLGetDiagRecW(type, target, static_cast<SQLSMALLINT>(cur_idx + 1), Sqlstate, NativeError, MessageText, BufferLength, TextLength);
    if (rc == SQL_SUCCESS_ || rc == SQL_SUCCESS_WITH_INFO_) {
        tt::SysvScopedLock lk(g_odbc_mutex);
        if (OdbcHandle *h = find_handle_locked(type, target)) {
            if (h->sqlerror_cursor == cur_idx && h->sqlerror_cursor < h->diags.size()) h->sqlerror_cursor++;
        }
    }
    return rc;
}

static WINAPI SQLRETURN tt_SQLError(
    SQLHENV EnvironmentHandle, SQLHDBC ConnectionHandle, SQLHSTMT StatementHandle,
    SQLCHAR *Sqlstate, SQLINTEGER *NativeError, SQLCHAR *MessageText,
    SQLSMALLINT BufferLength, SQLSMALLINT *TextLength)
{
    SQLSMALLINT type = 0;
    SQLHANDLE target = nullptr;
    if (StatementHandle) { type = SQL_HANDLE_STMT_; target = StatementHandle; }
    else if (ConnectionHandle) { type = SQL_HANDLE_DBC_; target = ConnectionHandle; }
    else if (EnvironmentHandle) { type = SQL_HANDLE_ENV_; target = EnvironmentHandle; }
    else return SQL_INVALID_HANDLE_;

    size_t cur_idx = 0;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *h = find_handle_locked(type, target);
        if (!h) return SQL_INVALID_HANDLE_;
        if (BufferLength < 0) return SQL_ERROR_;
        if (h->sqlerror_cursor >= h->diags.size() || h->sqlerror_cursor >= 32767) return SQL_NO_DATA_;
        cur_idx = h->sqlerror_cursor;
    }

    SQLRETURN rc = tt_SQLGetDiagRec(type, target, static_cast<SQLSMALLINT>(cur_idx + 1), Sqlstate, NativeError, MessageText, BufferLength, TextLength);
    if (rc == SQL_SUCCESS_ || rc == SQL_SUCCESS_WITH_INFO_) {
        tt::SysvScopedLock lk(g_odbc_mutex);
        if (OdbcHandle *h = find_handle_locked(type, target)) {
            if (h->sqlerror_cursor == cur_idx && h->sqlerror_cursor < h->diags.size()) h->sqlerror_cursor++;
        }
    }
    return rc;
}

/* ---- DSN & Driver Enumeration ---- */
static WINAPI SQLRETURN tt_SQLDataSourcesW(
    SQLHENV EnvironmentHandle, SQLUSMALLINT Direction,
    SQLWCHAR *ServerName, SQLSMALLINT BufferLength1, SQLSMALLINT *NameLength1Ptr,
    SQLWCHAR *Description, SQLSMALLINT BufferLength2, SQLSMALLINT *NameLength2Ptr)
{
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, EnvironmentHandle);
        if (!env) return SQL_INVALID_HANDLE_;
        clear_diags(env);
        if (env->odbc_version == 0) {
            return push_diag(env, SQL_ERROR_, "HY010", 0, u"[Microsoft][ODBC Driver Manager] Function sequence error");
        }
        if (Direction != SQL_FETCH_NEXT_ && Direction != SQL_FETCH_FIRST_ &&
            Direction != SQL_FETCH_FIRST_USER_ && Direction != SQL_FETCH_FIRST_SYSTEM_) {
            return push_diag(env, SQL_ERROR_, "HY103", 0, u"[Microsoft][ODBC Driver Manager] Invalid retrieval code");
        }
        if (BufferLength1 < 0 || BufferLength2 < 0) {
            return push_diag(env, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
        }
    }

    std::vector<std::pair<std::u16string, std::u16string>> fresh;
    bool need_refresh = (Direction != SQL_FETCH_NEXT_);
    if (need_refresh) collect_dsns_from_registry(Direction, fresh);

    std::pair<std::u16string, std::u16string> item;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, EnvironmentHandle);
        if (!env) return SQL_INVALID_HANDLE_;
        clear_diags(env);
        if (need_refresh) {
            env->dsn_enum = std::move(fresh);
            env->dsn_enum_idx = 0;
        }
        if (env->dsn_enum_idx >= env->dsn_enum.size()) return SQL_NO_DATA_;
        item = env->dsn_enum[env->dsn_enum_idx++];
    }
    WriteStrRes r1 = write_u16_buf_s16(ServerName, BufferLength1, item.first, NameLength1Ptr);
    WriteStrRes r2 = write_u16_buf_s16(Description, BufferLength2, item.second, NameLength2Ptr);
    if (r1 == WriteStrRes::BadPtr || r2 == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    if ((ServerName && r1 == WriteStrRes::Truncated) || (Description && r2 == WriteStrRes::Truncated))
        return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"[Microsoft][ODBC Driver Manager] String data, right truncated");
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLDataSources(
    SQLHENV EnvironmentHandle, SQLUSMALLINT Direction,
    SQLCHAR *ServerName, SQLSMALLINT BufferLength1, SQLSMALLINT *NameLength1Ptr,
    SQLCHAR *Description, SQLSMALLINT BufferLength2, SQLSMALLINT *NameLength2Ptr)
{
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, EnvironmentHandle);
        if (!env) return SQL_INVALID_HANDLE_;
        clear_diags(env);
        if (env->odbc_version == 0) {
            return push_diag(env, SQL_ERROR_, "HY010", 0, u"[Microsoft][ODBC Driver Manager] Function sequence error");
        }
        if (Direction != SQL_FETCH_NEXT_ && Direction != SQL_FETCH_FIRST_ &&
            Direction != SQL_FETCH_FIRST_USER_ && Direction != SQL_FETCH_FIRST_SYSTEM_) {
            return push_diag(env, SQL_ERROR_, "HY103", 0, u"[Microsoft][ODBC Driver Manager] Invalid retrieval code");
        }
        if (BufferLength1 < 0 || BufferLength2 < 0) {
            return push_diag(env, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
        }
    }

    std::vector<std::pair<std::u16string, std::u16string>> fresh;
    bool need_refresh = (Direction != SQL_FETCH_NEXT_);
    if (need_refresh) collect_dsns_from_registry(Direction, fresh);

    std::pair<std::u16string, std::u16string> item;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, EnvironmentHandle);
        if (!env) return SQL_INVALID_HANDLE_;
        clear_diags(env);
        if (need_refresh) {
            env->dsn_enum = std::move(fresh);
            env->dsn_enum_idx = 0;
        }
        if (env->dsn_enum_idx >= env->dsn_enum.size()) return SQL_NO_DATA_;
        item = env->dsn_enum[env->dsn_enum_idx++];
    }
    WriteStrRes r1 = write_a_buf_s16(ServerName, BufferLength1, u16_to_a(item.first), NameLength1Ptr);
    WriteStrRes r2 = write_a_buf_s16(Description, BufferLength2, u16_to_a(item.second), NameLength2Ptr);
    if (r1 == WriteStrRes::BadPtr || r2 == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    if ((ServerName && r1 == WriteStrRes::Truncated) || (Description && r2 == WriteStrRes::Truncated))
        return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"[Microsoft][ODBC Driver Manager] String data, right truncated");
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLDataSourcesA(
    SQLHENV EnvironmentHandle, SQLUSMALLINT Direction,
    SQLCHAR *ServerName, SQLSMALLINT BufferLength1, SQLSMALLINT *NameLength1Ptr,
    SQLCHAR *Description, SQLSMALLINT BufferLength2, SQLSMALLINT *NameLength2Ptr)
{
    return tt_SQLDataSources(EnvironmentHandle, Direction, ServerName, BufferLength1, NameLength1Ptr, Description, BufferLength2, NameLength2Ptr);
}

static WINAPI SQLRETURN tt_SQLDriversW(
    SQLHENV EnvironmentHandle, SQLUSMALLINT Direction,
    SQLWCHAR *DriverDescription, SQLSMALLINT BufferLength1, SQLSMALLINT *DescriptionLengthPtr,
    SQLWCHAR *DriverAttributes, SQLSMALLINT BufferLength2, SQLSMALLINT *AttributesLengthPtr)
{
    bool need_refresh = (Direction == SQL_FETCH_FIRST_);
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, EnvironmentHandle);
        if (!env) return SQL_INVALID_HANDLE_;
        clear_diags(env);
        if (env->odbc_version == 0) {
            return push_diag(env, SQL_ERROR_, "HY010", 0, u"[Microsoft][ODBC Driver Manager] Function sequence error");
        }
        if (Direction != SQL_FETCH_NEXT_ && Direction != SQL_FETCH_FIRST_) {
            return push_diag(env, SQL_ERROR_, "HY103", 0, u"[Microsoft][ODBC Driver Manager] Invalid retrieval code");
        }
        if (BufferLength1 < 0 || BufferLength2 < 0) {
            return push_diag(env, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
        }
        if (!env->drv_enum_active) need_refresh = true;
    }

    std::vector<std::pair<std::u16string, std::u16string>> fresh;
    if (need_refresh) collect_drivers_from_registry(fresh);

    std::pair<std::u16string, std::u16string> item;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, EnvironmentHandle);
        if (!env) return SQL_INVALID_HANDLE_;
        clear_diags(env);
        if (need_refresh) {
            env->drv_enum = std::move(fresh);
            env->drv_enum_idx = 0;
            env->drv_enum_active = true;
        }
        if (env->drv_enum_idx >= env->drv_enum.size()) {
            env->drv_enum_active = false;
            return SQL_NO_DATA_;
        }
        item = env->drv_enum[env->drv_enum_idx++];
    }
    WriteStrRes r1 = write_u16_buf_s16(DriverDescription, BufferLength1, item.first, DescriptionLengthPtr);
    if (r1 == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    bool t1 = (DriverDescription && r1 == WriteStrRes::Truncated);

    /* Multi-sz attributes copy (includes embedded NULs + trailing NUL) */
    size_t total = item.second.size();
    if (AttributesLengthPtr) {
        if (!tt_probe_write(AttributesLengthPtr, sizeof(SQLSMALLINT)) ||
            !odbc_poke_val(AttributesLengthPtr, static_cast<SQLSMALLINT>(std::min<size_t>(total, 32767))))
            return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    }
    bool t2 = false;
    if (DriverAttributes && BufferLength2 > 0) {
        size_t cap = static_cast<size_t>(BufferLength2);
        if (!tt_probe_write(DriverAttributes, cap * sizeof(SQLWCHAR))) return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
        size_t copy = std::min<size_t>(total, cap);
        if (copy && !tt_poke_copy(DriverAttributes, item.second.data(), copy * sizeof(SQLWCHAR)))
            return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
        if (cap >= 2 && total > cap) {
            SQLWCHAR z2[2] = { 0, 0 };
            if (!tt_poke_copy(DriverAttributes + cap - 2, z2, sizeof(z2)))
                return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
            t2 = true;
        } else if (cap == 1 && total > 1) {
            if (!odbc_poke_val(DriverAttributes, static_cast<SQLWCHAR>(0)))
                return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
            t2 = true;
        }
    } else if (DriverAttributes && total > 0) {
        t2 = true;
    }
    if (t1 || t2) return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"[Microsoft][ODBC Driver Manager] String data, right truncated");
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLDrivers(
    SQLHENV EnvironmentHandle, SQLUSMALLINT Direction,
    SQLCHAR *DriverDescription, SQLSMALLINT BufferLength1, SQLSMALLINT *DescriptionLengthPtr,
    SQLCHAR *DriverAttributes, SQLSMALLINT BufferLength2, SQLSMALLINT *AttributesLengthPtr)
{
    bool need_refresh = (Direction == SQL_FETCH_FIRST_);
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, EnvironmentHandle);
        if (!env) return SQL_INVALID_HANDLE_;
        clear_diags(env);
        if (env->odbc_version == 0) {
            return push_diag(env, SQL_ERROR_, "HY010", 0, u"[Microsoft][ODBC Driver Manager] Function sequence error");
        }
        if (Direction != SQL_FETCH_NEXT_ && Direction != SQL_FETCH_FIRST_) {
            return push_diag(env, SQL_ERROR_, "HY103", 0, u"[Microsoft][ODBC Driver Manager] Invalid retrieval code");
        }
        if (BufferLength1 < 0 || BufferLength2 < 0) {
            return push_diag(env, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
        }
        if (!env->drv_enum_active) need_refresh = true;
    }

    std::vector<std::pair<std::u16string, std::u16string>> fresh;
    if (need_refresh) collect_drivers_from_registry(fresh);

    std::pair<std::u16string, std::u16string> item;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, EnvironmentHandle);
        if (!env) return SQL_INVALID_HANDLE_;
        clear_diags(env);
        if (need_refresh) {
            env->drv_enum = std::move(fresh);
            env->drv_enum_idx = 0;
            env->drv_enum_active = true;
        }
        if (env->drv_enum_idx >= env->drv_enum.size()) {
            env->drv_enum_active = false;
            return SQL_NO_DATA_;
        }
        item = env->drv_enum[env->drv_enum_idx++];
    }
    WriteStrRes r1 = write_a_buf_s16(DriverDescription, BufferLength1, u16_to_a(item.first), DescriptionLengthPtr);
    if (r1 == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    bool t1 = (DriverDescription && r1 == WriteStrRes::Truncated);

    /* Convert multi-sz attributes preserving NULs */
    std::string attrs_a;
    size_t pos = 0;
    while (pos < item.second.size()) {
        size_t nul = item.second.find(u'\0', pos);
        if (nul == std::u16string::npos) nul = item.second.size();
        if (nul == pos) { attrs_a.push_back('\0'); break; }
        attrs_a += u16_to_a(item.second.substr(pos, nul - pos));
        attrs_a.push_back('\0');
        pos = nul + 1;
    }
    if (attrs_a.empty() || attrs_a.back() != '\0') attrs_a.push_back('\0');

    size_t total = attrs_a.size();
    if (AttributesLengthPtr) {
        if (!tt_probe_write(AttributesLengthPtr, sizeof(SQLSMALLINT)) ||
            !odbc_poke_val(AttributesLengthPtr, static_cast<SQLSMALLINT>(std::min<size_t>(total, 32767))))
            return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    }
    bool t2 = false;
    if (DriverAttributes && BufferLength2 > 0) {
        size_t cap = static_cast<size_t>(BufferLength2);
        if (!tt_probe_write(DriverAttributes, cap)) return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
        size_t copy = std::min<size_t>(total, cap);
        if (copy && !tt_poke_copy(DriverAttributes, attrs_a.data(), copy))
            return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
        if (total > cap) {
            SQLCHAR z = 0;
            if ((cap >= 2 && !tt_poke_copy(DriverAttributes + cap - 2, &z, 1)) ||
                !tt_poke_copy(DriverAttributes + cap - 1, &z, 1))
                return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
            t2 = true;
        }
    } else if (DriverAttributes && total > 0) {
        t2 = true;
    }
    if (t1 || t2) return push_diag_handle(SQL_HANDLE_ENV_, EnvironmentHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"[Microsoft][ODBC Driver Manager] String data, right truncated");
    return SQL_SUCCESS_;
}

/* ---- SQLGetFunctions & SQLGetInfo ---- */
static WINAPI SQLRETURN tt_SQLGetFunctions(SQLHDBC ConnectionHandle, SQLUSMALLINT FunctionId, SQLUSMALLINT *SupportedPtr)
{
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, ConnectionHandle);
        if (!dbc) return SQL_INVALID_HANDLE_;
        clear_diags(dbc);
        if (!dbc->connected) {
            return push_diag(dbc, SQL_ERROR_, "HY010", 0, u"[Microsoft][ODBC Driver Manager] Function sequence error");
        }
        if (!SupportedPtr) return push_diag(dbc, SQL_ERROR_, "HY009", 0, u"[Microsoft][ODBC Driver Manager] Invalid use of null pointer");
    }

    /* ODBC 3.0 core function IDs supported by Driver Manager */
    static const SQLUSMALLINT kSupported[] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 23,
        40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59,
        60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72,
        1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008, 1009, 1010, 1011, 1012,
        1013, 1014, 1015, 1016, 1017, 1018, 1019, 1020, 1021, 1022, 1023, 1024
    };

    if (FunctionId == SQL_API_ODBC3_ALL_FUNCTIONS_) {
        SQLUSMALLINT bits[SQL_API_ODBC3_ALL_FUNCTIONS_SIZE_] = {};
        for (SQLUSMALLINT fid : kSupported) {
            size_t word = fid >> 4;
            if (word < SQL_API_ODBC3_ALL_FUNCTIONS_SIZE_) {
                bits[word] |= static_cast<SQLUSMALLINT>(1u << (fid & 0xFu));
            }
        }
        if (!tt_probe_write(SupportedPtr, sizeof(bits)) || !tt_poke_copy(SupportedPtr, bits, sizeof(bits))) {
            return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid output buffer");
        }
        return SQL_SUCCESS_;
    }
    if (FunctionId == SQL_API_ALL_FUNCTIONS_) {
        SQLUSMALLINT tbl[100] = {};
        for (SQLUSMALLINT fid : kSupported) {
            if (fid < 100) tbl[fid] = 1;
        }
        if (!tt_probe_write(SupportedPtr, sizeof(tbl)) || !tt_poke_copy(SupportedPtr, tbl, sizeof(tbl))) {
            return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid output buffer");
        }
        return SQL_SUCCESS_;
    }
    bool found = std::find(std::begin(kSupported), std::end(kSupported), FunctionId) != std::end(kSupported);
    SQLUSMALLINT fv = found ? 1 : 0;
    if (!tt_probe_write(SupportedPtr, sizeof(fv)) || !odbc_poke_val(SupportedPtr, fv)) {
        return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid output buffer");
    }
    return SQL_SUCCESS_;
}

static SQLRETURN get_info_impl(
    bool wide, SQLHDBC ConnectionHandle, SQLUSMALLINT InfoType,
    SQLPOINTER InfoValuePtr, SQLSMALLINT BufferLength, SQLSMALLINT *StringLengthPtr)
{
    bool is_u16_val = false;
    SQLUSMALLINT u16_val = 0;
    std::u16string str_val;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, ConnectionHandle);
        if (!dbc) return SQL_INVALID_HANDLE_;
        clear_diags(dbc);

        switch (InfoType) {
        case SQL_ODBC_VER_: str_val = u"03.80"; break;
        case SQL_DM_VER_: str_val = u"03.80.0000.0000"; break;
        case SQL_DRIVER_ODBC_VER_: str_val = u"03.80"; break;
        case SQL_DRIVER_NAME_: str_val = u"odbc32.dll"; break;
        case SQL_DRIVER_VER_: str_val = u"03.80.0000"; break;
        case SQL_DATA_SOURCE_NAME_: str_val = dbc->dsn_name; break;
        case SQL_MAX_CONCURRENT_ACTIVITIES_: is_u16_val = true; u16_val = 0; break;
        default:
            if (!dbc->connected) {
                return push_diag(dbc, SQL_ERROR_, "08003", 0, u"[Microsoft][ODBC Driver Manager] Connection not open");
            }
            if (InfoType == SQL_DBMS_NAME_) { str_val = u"Microsoft ODBC"; break; }
            if (InfoType == SQL_DBMS_VER_) { str_val = u"03.80.0000"; break; }
            return push_diag(dbc, SQL_ERROR_, "HY096", 0, u"[Microsoft][ODBC Driver Manager] Information type out of range");
        }
        if (!is_u16_val && BufferLength < 0) {
            return push_diag(dbc, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
        }
    }
    if (is_u16_val) {
        if (InfoValuePtr) {
            if (!tt_probe_write(InfoValuePtr, sizeof(u16_val)) || !tt_poke_copy(InfoValuePtr, &u16_val, sizeof(u16_val)))
                return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
        }
        if (StringLengthPtr) {
            if (!tt_probe_write(StringLengthPtr, sizeof(SQLSMALLINT)) || !odbc_poke_val(StringLengthPtr, static_cast<SQLSMALLINT>(sizeof(u16_val))))
                return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
        }
        return SQL_SUCCESS_;
    }
    WriteStrRes wr = wide
        ? write_u16_bytes_s16(static_cast<SQLWCHAR *>(InfoValuePtr), BufferLength, str_val, StringLengthPtr)
        : write_a_buf_s16(static_cast<SQLCHAR *>(InfoValuePtr), BufferLength, u16_to_a(str_val), StringLengthPtr);
    if (wr == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    if (wr == WriteStrRes::Truncated && InfoValuePtr) return push_diag_handle(SQL_HANDLE_DBC_, ConnectionHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"[Microsoft][ODBC Driver Manager] String data, right truncated");
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLGetInfoW(
    SQLHDBC ConnectionHandle, SQLUSMALLINT InfoType,
    SQLPOINTER InfoValuePtr, SQLSMALLINT BufferLength, SQLSMALLINT *StringLengthPtr)
{
    return get_info_impl(true, ConnectionHandle, InfoType, InfoValuePtr, BufferLength, StringLengthPtr);
}

static WINAPI SQLRETURN tt_SQLGetInfo(
    SQLHDBC ConnectionHandle, SQLUSMALLINT InfoType,
    SQLPOINTER InfoValuePtr, SQLSMALLINT BufferLength, SQLSMALLINT *StringLengthPtr)
{
    return get_info_impl(false, ConnectionHandle, InfoType, InfoValuePtr, BufferLength, StringLengthPtr);
}

/* ---- Connection Operations ---- */
static bool ensure_dbc_driver(SQLHDBC hdbc, const std::u16string &dsn, const std::u16string &drv_name,
                              OdbcDriverRef &out_drv)
{
    std::u16string dll_path = resolve_driver_dll_path(dsn, drv_name);
    SQLINTEGER odbc_ver = 3;
    OdbcDriverRef stale;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, hdbc);
        if (!dbc || dbc->connected) return false;
        if (dbc->drv) {
            if (!dll_path.empty() && tt_u16_ieq(dbc->drv->dll_path, dll_path)) {
                out_drv = dbc->drv;
                return true;
            }
            stale = std::move(dbc->drv);
            dbc->drv_handle = nullptr;
        }
        if (OdbcHandle *env = find_handle_locked(SQL_HANDLE_ENV_, dbc->parent)) {
            if (env->odbc_version) odbc_ver = env->odbc_version;
        }
    }
    stale.reset();
    if (dll_path.empty()) return false;
    OdbcDriverRef loaded = load_odbc_driver(dll_path, odbc_ver);
    if (!loaded) return false;
    bool attached = false;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, hdbc);
        if (dbc && !dbc->connected) {
            if (dbc->drv) {
                out_drv = dbc->drv;
            } else {
                dbc->drv = loaded;
                dbc->drv_handle = loaded->drv_dbc;
                out_drv = loaded;
                attached = true;
            }
        }
    }
    if (!attached && loaded && loaded != out_drv) loaded.reset();
    return out_drv != nullptr;
}

static void finalize_dbc_connected(SQLHDBC hdbc, const OdbcDriverRef &drv)
{
    auto *pending = new (std::nothrow) std::vector<PendingConnAttr>();
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        if (OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, hdbc)) {
            if (pending) pending->swap(dbc->pending_attrs);
            else dbc->pending_attrs.clear();
            dbc->connected = true;
            (void)odbc_set_int_attr(dbc->int_attrs, SQL_ATTR_CONNECTION_DEAD_, 0);
        }
    }
    tt::UnwindUndo pend_undo(pending, [](void *p) { delete static_cast<std::vector<PendingConnAttr> *>(p); });
    if (drv && drv->drv_dbc) {
        if (drv->pSQLSetConnectAttr && pending) {
            for (auto &pa : *pending) {
                SQLPOINTER val = pa.is_buf ? static_cast<SQLPOINTER>(pa.buf.data()) : reinterpret_cast<SQLPOINTER>(pa.raw);
                odbc_call_drv(drv->pSQLSetConnectAttr, drv->drv_dbc, pa.attr, val, pa.str_len);
            }
        }
        if (drv->pSQLGetDiagRec) {
            SQLCHAR state[6] = {};
            SQLSMALLINT dlen = 0;
            odbc_call_drv(drv->pSQLGetDiagRec,
                static_cast<SQLSMALLINT>(SQL_HANDLE_DBC_), drv->drv_dbc, static_cast<SQLSMALLINT>(1),
                state, static_cast<SQLINTEGER *>(nullptr), static_cast<SQLCHAR *>(nullptr),
                static_cast<SQLSMALLINT>(0), &dlen);
        }
        if (drv->pSQLGetInfo) {
            SQLUSMALLINT info16 = 0;
            SQLSMALLINT ilen = 0;
            odbc_call_drv(drv->pSQLGetInfo, drv->drv_dbc, static_cast<SQLUSMALLINT>(23 /* SQL_CURSOR_COMMIT_BEHAVIOR */), static_cast<SQLPOINTER>(&info16), static_cast<SQLSMALLINT>(sizeof(info16)), &ilen);
            odbc_call_drv(drv->pSQLGetInfo, drv->drv_dbc, static_cast<SQLUSMALLINT>(24 /* SQL_CURSOR_ROLLBACK_BEHAVIOR */), static_cast<SQLPOINTER>(&info16), static_cast<SQLSMALLINT>(sizeof(info16)), &ilen);
        }
    }
    pend_undo.end();
    delete pending;
}

static SQLRETURN sql_connect_impl(SQLHDBC ConnectionHandle, char *g_dsn, SQLSMALLINT dsn_len,
                                  char *g_user, SQLSMALLINT user_len, char *g_auth, SQLSMALLINT auth_len)
{
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, ConnectionHandle);
        if (!dbc) return SQL_INVALID_HANDLE_;
        clear_diags(dbc);
        if (dbc->connected) {
            return push_diag(dbc, SQL_ERROR_, "08002", 0, u"[Microsoft][ODBC Driver Manager] Connection name in use");
        }
    }
    OdbcDriverRef drv;
    if (ensure_dbc_driver(ConnectionHandle, a_to_u16(std::string(g_dsn)), u"", drv) && drv->pSQLConnect) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLConnect,
            drv->drv_dbc,
            reinterpret_cast<SQLCHAR *>(g_dsn), dsn_len,
            reinterpret_cast<SQLCHAR *>(g_user), user_len,
            reinterpret_cast<SQLCHAR *>(g_auth), auth_len);
        if (rc == SQL_SUCCESS_ || rc == SQL_SUCCESS_WITH_INFO_) finalize_dbc_connected(ConnectionHandle, drv);
        drv_undo.end();
        return rc;
    }
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, ConnectionHandle);
    if (!dbc) return SQL_INVALID_HANDLE_;
    return push_diag(dbc, SQL_ERROR_, "IM002", 0, u"[Microsoft][ODBC Driver Manager] Data source name not found and no default driver specified");
}

static WINAPI SQLRETURN tt_SQLConnectW(
    SQLHDBC ConnectionHandle, SQLWCHAR *ServerName, SQLSMALLINT NameLength1,
    SQLWCHAR *UserName, SQLSMALLINT NameLength2, SQLWCHAR *Authentication, SQLSMALLINT NameLength3)
{
    char *g_dsn = nullptr, *g_user = nullptr, *g_auth = nullptr;
    SQLSMALLINT dlen = 0, ulen = 0, alen = 0;
    {
        std::u16string dsn, user, auth;
        if (!read_guest_wstr(ServerName, NameLength1, dsn) ||
            !read_guest_wstr(UserName, NameLength2, user) ||
            !read_guest_wstr(Authentication, NameLength3, auth)) {
            return SQL_ERROR_;
        }
        std::string dsn_a = u16_to_a(dsn), user_a = u16_to_a(user), auth_a = u16_to_a(auth);
        dlen = static_cast<SQLSMALLINT>(std::min<size_t>(dsn_a.size(), 32767));
        ulen = (NameLength2 == SQL_NTS_) ? SQL_NTS_ : static_cast<SQLSMALLINT>(std::min<size_t>(user_a.size(), 32767));
        alen = (NameLength3 == SQL_NTS_) ? SQL_NTS_ : static_cast<SQLSMALLINT>(std::min<size_t>(auth_a.size(), 32767));
        g_dsn = odbc_dup_guest_cstr(dsn_a);
        g_user = odbc_dup_guest_cstr(user_a);
        g_auth = odbc_dup_guest_cstr(auth_a);
    }
    if (!g_dsn || !g_user || !g_auth) {
        if (g_dsn) tt_heap_free(g_dsn);
        if (g_user) tt_heap_free(g_user);
        if (g_auth) tt_heap_free(g_auth);
        return SQL_ERROR_;
    }
    tt::UnwindUndo u1(g_dsn, tt_heap_free);
    tt::UnwindUndo u2(g_user, tt_heap_free);
    tt::UnwindUndo u3(g_auth, tt_heap_free);
    SQLRETURN rc = sql_connect_impl(ConnectionHandle, g_dsn, dlen, g_user, ulen, g_auth, alen);
    u3.end(); u2.end(); u1.end();
    tt_heap_free(g_auth); tt_heap_free(g_user); tt_heap_free(g_dsn);
    return rc;
}

static WINAPI SQLRETURN tt_SQLConnect(
    SQLHDBC ConnectionHandle, SQLCHAR *ServerName, SQLSMALLINT NameLength1,
    SQLCHAR *UserName, SQLSMALLINT NameLength2, SQLCHAR *Authentication, SQLSMALLINT NameLength3)
{
    char *g_dsn = nullptr, *g_user = nullptr, *g_auth = nullptr;
    SQLSMALLINT dlen = 0, ulen = 0, alen = 0;
    {
        std::string s1, s2, s3;
        if (!read_guest_astr(reinterpret_cast<const char *>(ServerName), NameLength1, s1) ||
            !read_guest_astr(reinterpret_cast<const char *>(UserName), NameLength2, s2) ||
            !read_guest_astr(reinterpret_cast<const char *>(Authentication), NameLength3, s3)) {
            return SQL_ERROR_;
        }
        dlen = static_cast<SQLSMALLINT>(std::min<size_t>(s1.size(), 32767));
        ulen = (NameLength2 == SQL_NTS_) ? SQL_NTS_ : static_cast<SQLSMALLINT>(std::min<size_t>(s2.size(), 32767));
        alen = (NameLength3 == SQL_NTS_) ? SQL_NTS_ : static_cast<SQLSMALLINT>(std::min<size_t>(s3.size(), 32767));
        g_dsn = odbc_dup_guest_cstr(s1);
        g_user = odbc_dup_guest_cstr(s2);
        g_auth = odbc_dup_guest_cstr(s3);
    }
    if (!g_dsn || !g_user || !g_auth) {
        if (g_dsn) tt_heap_free(g_dsn);
        if (g_user) tt_heap_free(g_user);
        if (g_auth) tt_heap_free(g_auth);
        return SQL_ERROR_;
    }
    tt::UnwindUndo u1(g_dsn, tt_heap_free);
    tt::UnwindUndo u2(g_user, tt_heap_free);
    tt::UnwindUndo u3(g_auth, tt_heap_free);
    SQLRETURN rc = sql_connect_impl(ConnectionHandle, g_dsn, dlen, g_user, ulen, g_auth, alen);
    u3.end(); u2.end(); u1.end();
    tt_heap_free(g_auth); tt_heap_free(g_user); tt_heap_free(g_dsn);
    return rc;
}

static bool conn_str_has_filedsn(const std::string &s)
{
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == ';')) ++i;
        size_t start = i;
        while (i < s.size() && s[i] != '=' && s[i] != ';') ++i;
        if (i < s.size() && s[i] == '=' && (i - start) == 7) {
            if (tt_ascii_strncasecmp(s.c_str() + start, "FILEDSN", 7) == 0) return true;
        }
        while (i < s.size() && s[i] != ';') ++i;
    }
    return false;
}

static SQLRETURN sql_driver_connect_impl(
    SQLHDBC ConnectionHandle, SQLHWND hwnd, const char *in_cstr, SQLSMALLINT in_len,
    SQLCHAR *out_a, SQLSMALLINT out_max, SQLSMALLINT *out_len, SQLUSMALLINT completion)
{
    bool has_filedsn = false;
    {
        std::string in_a(in_cstr);
        has_filedsn = conn_str_has_filedsn(in_a);
    }
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, ConnectionHandle);
        if (!dbc) return SQL_INVALID_HANDLE_;
        clear_diags(dbc);
        if (dbc->connected) {
            return push_diag(dbc, SQL_ERROR_, "08002", 0, u"[Microsoft][ODBC Driver Manager] Connection name in use");
        }
        if (has_filedsn) {
            return push_diag(dbc, SQL_ERROR_, "HY000", 556, u"[Microsoft][ODBC Driver Manager] Invalid file dsn");
        }
    }
    char *g_norm = nullptr;
    OdbcDriverRef drv;
    bool got_drv = false;
    {
        std::string in_a(in_cstr), dsn_a, drv_a;
        parse_conn_str_dsn_drv(in_a, dsn_a, drv_a);
        std::string norm_a = normalize_conn_str(in_a);
        g_norm = odbc_dup_guest_cstr(norm_a);
        std::string().swap(norm_a);
        std::string().swap(in_a);
        if (g_norm) {
            tt::UnwindUndo norm_pre_undo(g_norm, tt_heap_free);
            got_drv = ensure_dbc_driver(ConnectionHandle, a_to_u16(dsn_a), a_to_u16(drv_a), drv) && drv->pSQLDriverConnect;
            norm_pre_undo.end();
        }
    }
    if (!g_norm) return SQL_ERROR_;
    if (got_drv) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        tt::UnwindUndo norm_undo(g_norm, tt_heap_free);
        char local_out[1024] = {};
        SQLSMALLINT local_len = 0;
        SQLCHAR *dst = out_a ? out_a : reinterpret_cast<SQLCHAR *>(local_out);
        SQLSMALLINT dst_max = out_a ? out_max : static_cast<SQLSMALLINT>(sizeof(local_out));
        SQLSMALLINT *dst_len = out_len ? out_len : &local_len;
        SQLRETURN rc = odbc_call_drv(drv->pSQLDriverConnect,
            drv->drv_dbc, hwnd,
            reinterpret_cast<SQLCHAR *>(g_norm), in_len,
            dst, dst_max, dst_len, completion);
        if (rc == SQL_SUCCESS_ || rc == SQL_SUCCESS_WITH_INFO_) finalize_dbc_connected(ConnectionHandle, drv);
        norm_undo.end();
        drv_undo.end();
        tt_heap_free(g_norm);
        return rc;
    }
    tt_heap_free(g_norm);
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, ConnectionHandle);
    if (!dbc) return SQL_INVALID_HANDLE_;
    return push_diag(dbc, SQL_ERROR_, "IM002", 0, u"[Microsoft][ODBC Driver Manager] Data source name not found and no default driver specified");
}

static WINAPI SQLRETURN tt_SQLDriverConnectW(
    SQLHDBC hdbc, SQLHWND hwnd, SQLWCHAR *szConnStrIn, SQLSMALLINT cbConnStrIn,
    SQLWCHAR *szConnStrOut, SQLSMALLINT cbConnStrOutMax, SQLSMALLINT *pcbConnStrOut, SQLUSMALLINT fDriverCompletion)
{
    char *g_in = nullptr;
    {
        std::u16string in_str;
        if (!read_guest_wstr(szConnStrIn, cbConnStrIn, in_str)) return SQL_ERROR_;
        std::string in_a = u16_to_a(in_str);
        g_in = odbc_dup_guest_cstr(in_a);
    }
    if (!g_in) return SQL_ERROR_;
    tt::UnwindUndo in_undo(g_in, tt_heap_free);
    size_t ocap = (szConnStrOut && cbConnStrOutMax > 0) ? std::min<size_t>(static_cast<size_t>(cbConnStrOutMax), 32767) : 0;
    char *out_buf = ocap ? static_cast<char *>(tt_heap_alloc(ocap, true)) : nullptr;
    if (ocap && !out_buf) { in_undo.end(); tt_heap_free(g_in); return SQL_ERROR_; }
    tt::UnwindUndo out_undo(out_buf, tt_heap_free);
    SQLSMALLINT out_a_len = 0;
    SQLRETURN rc = sql_driver_connect_impl(
        hdbc, hwnd, g_in, SQL_NTS_,
        ocap ? reinterpret_cast<SQLCHAR *>(out_buf) : nullptr,
        static_cast<SQLSMALLINT>(ocap),
        &out_a_len, fDriverCompletion);
    out_undo.end();
    in_undo.end();
    tt_heap_free(g_in);
    if (rc == SQL_SUCCESS_ || rc == SQL_SUCCESS_WITH_INFO_) {
        if (szConnStrOut && ocap > 0) {
            size_t bound = (out_a_len > 0) ? std::min<size_t>(static_cast<size_t>(out_a_len), ocap) : 0;
            size_t n = strnlen(out_buf, bound);
            std::u16string out_w = a_to_u16(std::string(out_buf, n));
            write_u16_buf_s16(szConnStrOut, cbConnStrOutMax, out_w, pcbConnStrOut);
            if (out_a_len >= static_cast<SQLSMALLINT>(ocap) && pcbConnStrOut && tt_probe_write(pcbConnStrOut, sizeof(SQLSMALLINT))) {
                (void)odbc_poke_val(pcbConnStrOut, out_a_len);
            }
        } else if (pcbConnStrOut && tt_probe_write(pcbConnStrOut, sizeof(SQLSMALLINT))) {
            (void)odbc_poke_val(pcbConnStrOut, out_a_len);
        }
    }
    if (out_buf) tt_heap_free(out_buf);
    return rc;
}

static WINAPI SQLRETURN tt_SQLDriverConnect(
    SQLHDBC hdbc, SQLHWND hwnd, SQLCHAR *szConnStrIn, SQLSMALLINT cbConnStrIn,
    SQLCHAR *szConnStrOut, SQLSMALLINT cbConnStrOutMax, SQLSMALLINT *pcbConnStrOut, SQLUSMALLINT fDriverCompletion)
{
    char *g_in = nullptr;
    {
        std::string a;
        if (!read_guest_astr(reinterpret_cast<const char *>(szConnStrIn), cbConnStrIn, a)) return SQL_ERROR_;
        g_in = odbc_dup_guest_cstr(a);
    }
    if (!g_in) return SQL_ERROR_;
    tt::UnwindUndo in_undo(g_in, tt_heap_free);
    SQLRETURN rc = sql_driver_connect_impl(hdbc, hwnd, g_in, SQL_NTS_, szConnStrOut, cbConnStrOutMax, pcbConnStrOut, fDriverCompletion);
    in_undo.end();
    tt_heap_free(g_in);
    return rc;
}

static WINAPI SQLRETURN tt_SQLDriverConnectA(
    SQLHDBC hdbc, SQLHWND hwnd, SQLCHAR *szConnStrIn, SQLSMALLINT cbConnStrIn,
    SQLCHAR *szConnStrOut, SQLSMALLINT cbConnStrOutMax, SQLSMALLINT *pcbConnStrOut, SQLUSMALLINT fDriverCompletion)
{
    return tt_SQLDriverConnect(hdbc, hwnd, szConnStrIn, cbConnStrIn, szConnStrOut, cbConnStrOutMax, pcbConnStrOut, fDriverCompletion);
}

static SQLRETURN sql_browse_connect_impl(
    SQLHDBC hdbc, const char *in_cstr, SQLSMALLINT in_len,
    SQLCHAR *out_a, SQLSMALLINT out_max, SQLSMALLINT *out_len)
{
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, hdbc);
        if (!dbc) return SQL_INVALID_HANDLE_;
        clear_diags(dbc);
    }
    (void)in_len;
    char *g_norm = nullptr;
    SQLSMALLINT eff_len = 0;
    OdbcDriverRef drv;
    bool got_drv = false;
    {
        std::string in_a(in_cstr), dsn_a, drv_a;
        parse_conn_str_dsn_drv(in_a, dsn_a, drv_a);
        std::string norm_a = normalize_conn_str(in_a);
        eff_len = static_cast<SQLSMALLINT>(std::min<size_t>(norm_a.size(), 32767));
        g_norm = odbc_dup_guest_cstr(norm_a);
        std::string().swap(norm_a);
        std::string().swap(in_a);
        if (g_norm) {
            tt::UnwindUndo norm_pre_undo(g_norm, tt_heap_free);
            got_drv = ensure_dbc_driver(hdbc, a_to_u16(dsn_a), a_to_u16(drv_a), drv) && drv->pSQLBrowseConnect;
            norm_pre_undo.end();
        }
    }
    if (!g_norm) return SQL_ERROR_;
    if (got_drv) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        tt::UnwindUndo norm_undo(g_norm, tt_heap_free);
        char local_out[1024] = {};
        SQLSMALLINT local_len = 0;
        SQLCHAR *dst = out_a ? out_a : reinterpret_cast<SQLCHAR *>(local_out);
        SQLSMALLINT dst_max = out_a ? out_max : static_cast<SQLSMALLINT>(sizeof(local_out));
        SQLSMALLINT *dst_len = out_len ? out_len : &local_len;
        SQLRETURN rc = odbc_call_drv(drv->pSQLBrowseConnect,
            drv->drv_dbc, reinterpret_cast<SQLCHAR *>(g_norm), eff_len,
            dst, dst_max, dst_len);
        if (rc == SQL_SUCCESS_ || rc == SQL_SUCCESS_WITH_INFO_) finalize_dbc_connected(hdbc, drv);
        norm_undo.end();
        drv_undo.end();
        tt_heap_free(g_norm);
        return rc;
    }
    tt_heap_free(g_norm);
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, hdbc);
    if (!dbc) return SQL_INVALID_HANDLE_;
    return push_diag(dbc, SQL_ERROR_, "IM002", 0, u"[Microsoft][ODBC Driver Manager] Data source name not found and no default driver specified");
}

static WINAPI SQLRETURN tt_SQLBrowseConnectW(
    SQLHDBC hdbc, SQLWCHAR *szConnStrIn, SQLSMALLINT cbConnStrIn,
    SQLWCHAR *szConnStrOut, SQLSMALLINT cbConnStrOutMax, SQLSMALLINT *pcbConnStrOut)
{
    char *g_in = nullptr;
    SQLSMALLINT in_len = 0;
    {
        std::u16string in_str;
        if (!read_guest_wstr(szConnStrIn, cbConnStrIn, in_str)) return SQL_ERROR_;
        std::string in_a = u16_to_a(in_str);
        in_len = static_cast<SQLSMALLINT>(std::min<size_t>(in_a.size(), 32767));
        g_in = odbc_dup_guest_cstr(in_a);
    }
    if (!g_in) return SQL_ERROR_;
    tt::UnwindUndo in_undo(g_in, tt_heap_free);
    size_t ocap = (szConnStrOut && cbConnStrOutMax > 0) ? std::min<size_t>(static_cast<size_t>(cbConnStrOutMax), 32767) : 0;
    char *out_buf = ocap ? static_cast<char *>(tt_heap_alloc(ocap, true)) : nullptr;
    if (ocap && !out_buf) { in_undo.end(); tt_heap_free(g_in); return SQL_ERROR_; }
    tt::UnwindUndo out_undo(out_buf, tt_heap_free);
    SQLSMALLINT out_a_len = 0;
    SQLRETURN rc = sql_browse_connect_impl(
        hdbc, g_in, in_len,
        ocap ? reinterpret_cast<SQLCHAR *>(out_buf) : nullptr,
        static_cast<SQLSMALLINT>(ocap),
        &out_a_len);
    out_undo.end();
    in_undo.end();
    tt_heap_free(g_in);
    if (rc == SQL_SUCCESS_ || rc == SQL_SUCCESS_WITH_INFO_ || rc == 99 /* SQL_NEED_DATA */) {
        if (szConnStrOut && ocap > 0) {
            size_t bound = (out_a_len > 0) ? std::min<size_t>(static_cast<size_t>(out_a_len), ocap) : 0;
            size_t n = strnlen(out_buf, bound);
            std::u16string out_w = a_to_u16(std::string(out_buf, n));
            write_u16_buf_s16(szConnStrOut, cbConnStrOutMax, out_w, pcbConnStrOut);
            if (out_a_len >= static_cast<SQLSMALLINT>(ocap) && pcbConnStrOut && tt_probe_write(pcbConnStrOut, sizeof(SQLSMALLINT))) {
                (void)odbc_poke_val(pcbConnStrOut, out_a_len);
            }
        } else if (pcbConnStrOut && tt_probe_write(pcbConnStrOut, sizeof(SQLSMALLINT))) {
            (void)odbc_poke_val(pcbConnStrOut, out_a_len);
        }
    }
    if (out_buf) tt_heap_free(out_buf);
    return rc;
}

static WINAPI SQLRETURN tt_SQLBrowseConnect(
    SQLHDBC hdbc, SQLCHAR *szConnStrIn, SQLSMALLINT cbConnStrIn,
    SQLCHAR *szConnStrOut, SQLSMALLINT cbConnStrOutMax, SQLSMALLINT *pcbConnStrOut)
{
    char *g_in = nullptr;
    {
        std::string a;
        if (!read_guest_astr(reinterpret_cast<const char *>(szConnStrIn), cbConnStrIn, a)) return SQL_ERROR_;
        g_in = odbc_dup_guest_cstr(a);
    }
    if (!g_in) return SQL_ERROR_;
    tt::UnwindUndo in_undo(g_in, tt_heap_free);
    SQLRETURN rc = sql_browse_connect_impl(hdbc, g_in, cbConnStrIn, szConnStrOut, cbConnStrOutMax, pcbConnStrOut);
    in_undo.end();
    tt_heap_free(g_in);
    return rc;
}

static WINAPI SQLRETURN tt_SQLDisconnect(SQLHDBC ConnectionHandle)
{
    OdbcDriverRef drv;
    SQLHANDLE drv_h = nullptr;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, ConnectionHandle);
        if (!dbc) return SQL_INVALID_HANDLE_;
        clear_diags(dbc);
        if (!dbc->connected) {
            return push_diag(dbc, SQL_ERROR_, "08003", 0, u"[Microsoft][ODBC Driver Manager] Connection not open");
        }
        drv = std::move(dbc->drv);
        drv_h = dbc->drv_handle;
        dbc->drv_handle = nullptr;
        dbc->connected = false;
        (void)odbc_set_int_attr(dbc->int_attrs, SQL_ATTR_CONNECTION_DEAD_, 1);
    }
    if (drv && drv_h && drv->pSQLDisconnect) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLDisconnect, drv_h);
        drv_undo.end();
        return rc;
    }
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLEndTran(SQLSMALLINT HandleType, SQLHANDLE Handle, SQLSMALLINT CompletionType)
{
    if (HandleType != SQL_HANDLE_ENV_ && HandleType != SQL_HANDLE_DBC_) return SQL_INVALID_HANDLE_;
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *h = find_handle_locked(HandleType, Handle);
    if (!h) return SQL_INVALID_HANDLE_;
    clear_diags(h);
    if (HandleType == SQL_HANDLE_ENV_ && h->odbc_version == 0) {
        return push_diag(h, SQL_ERROR_, "HY010", 0, u"[Microsoft][ODBC Driver Manager] Function sequence error");
    }
    if (HandleType == SQL_HANDLE_DBC_ && !h->connected) {
        return push_diag(h, SQL_ERROR_, "08003", 0, u"[Microsoft][ODBC Driver Manager] Connection not open");
    }
    if (CompletionType != 0 /* SQL_COMMIT */ && CompletionType != 1 /* SQL_ROLLBACK */) {
        return push_diag(h, SQL_ERROR_, "HY012", 0, u"[Microsoft][ODBC Driver Manager] Invalid transaction operation code");
    }
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLTransact(SQLHENV EnvironmentHandle, SQLHDBC ConnectionHandle, SQLUSMALLINT CompletionType)
{
    if (ConnectionHandle) return tt_SQLEndTran(SQL_HANDLE_DBC_, ConnectionHandle, static_cast<SQLSMALLINT>(CompletionType));
    return tt_SQLEndTran(SQL_HANDLE_ENV_, EnvironmentHandle, static_cast<SQLSMALLINT>(CompletionType));
}

static WINAPI SQLRETURN tt_SQLNativeSqlW(
    SQLHDBC hdbc, SQLWCHAR *szSqlStrIn, SQLINTEGER cbSqlStrIn,
    SQLWCHAR *szSqlStr, SQLINTEGER cbSqlStrMax, SQLINTEGER *pcbSqlStr)
{
    std::u16string in_s;
    if (!read_guest_wstr(szSqlStrIn, static_cast<int>(cbSqlStrIn), in_s)) return SQL_ERROR_;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, hdbc);
        if (!dbc) return SQL_INVALID_HANDLE_;
        clear_diags(dbc);
        if (!dbc->connected) return push_diag(dbc, SQL_ERROR_, "08003", 0, u"[Microsoft][ODBC Driver Manager] Connection not open");
        if (cbSqlStrMax < 0) return push_diag(dbc, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
    }
    WriteStrRes wr = write_u16_chars_i32(szSqlStr, cbSqlStrMax, in_s, pcbSqlStr);
    if (wr == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_DBC_, hdbc, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    if (wr == WriteStrRes::Truncated) return push_diag_handle(SQL_HANDLE_DBC_, hdbc, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"[Microsoft][ODBC Driver Manager] String data, right truncated");
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLNativeSql(
    SQLHDBC hdbc, SQLCHAR *szSqlStrIn, SQLINTEGER cbSqlStrIn,
    SQLCHAR *szSqlStr, SQLINTEGER cbSqlStrMax, SQLINTEGER *pcbSqlStr)
{
    std::string in_s;
    if (!read_guest_astr(reinterpret_cast<const char *>(szSqlStrIn), static_cast<int>(cbSqlStrIn), in_s)) return SQL_ERROR_;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, hdbc);
        if (!dbc) return SQL_INVALID_HANDLE_;
        clear_diags(dbc);
        if (!dbc->connected) return push_diag(dbc, SQL_ERROR_, "08003", 0, u"[Microsoft][ODBC Driver Manager] Connection not open");
        if (cbSqlStrMax < 0) return push_diag(dbc, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
    }
    WriteStrRes wr = write_a_bytes_i32(szSqlStr, cbSqlStrMax, in_s, pcbSqlStr);
    if (wr == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_DBC_, hdbc, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    if (wr == WriteStrRes::Truncated) return push_diag_handle(SQL_HANDLE_DBC_, hdbc, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"[Microsoft][ODBC Driver Manager] String data, right truncated");
    return SQL_SUCCESS_;
}

/* ---- Descriptor Operations ---- */
static WINAPI SQLRETURN tt_SQLCopyDesc(SQLHDESC SourceDescHandle, SQLHDESC TargetDescHandle)
{
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *src = find_handle_locked(SQL_HANDLE_DESC_, SourceDescHandle);
    OdbcHandle *dst = find_handle_locked(SQL_HANDLE_DESC_, TargetDescHandle);
    if (!src || !dst) return SQL_INVALID_HANDLE_;
    clear_diags(dst);
    dst->desc_array_size = src->desc_array_size;
    dst->desc_array_status_ptr = src->desc_array_status_ptr;
    dst->desc_bind_offset_ptr = src->desc_bind_offset_ptr;
    dst->desc_bind_type = src->desc_bind_type;
    dst->desc_rows_processed_ptr = src->desc_rows_processed_ptr;
    if (dst != src) {
        std::map<SQLSMALLINT, DescRecData> copy_recs;
        for (const auto &kv : src->desc_recs) {
            DescRecData rd{};
            rd.type = kv.second.type;
            rd.concise_type = kv.second.concise_type;
            rd.length = kv.second.length;
            rd.precision = kv.second.precision;
            rd.scale = kv.second.scale;
            rd.nullable = kv.second.nullable;
            rd.unnamed = kv.second.unnamed;
            rd.octet_length = kv.second.octet_length;
            rd.data_ptr = kv.second.data_ptr;
            rd.indicator_ptr = kv.second.indicator_ptr;
            rd.octet_length_ptr = kv.second.octet_length_ptr;
            if (!tt::try_str_reserve(rd.name, kv.second.name.size()) ||
                !tt::try_alloc_probe(sizeof(decltype(copy_recs)::value_type) + 64u))
                return push_diag(dst, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
            rd.name = kv.second.name;
            copy_recs.emplace(kv.first, std::move(rd));
        }
        dst->desc_recs = std::move(copy_recs);
    }
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLSetDescFieldW(SQLHDESC DescriptorHandle, SQLSMALLINT RecNumber, SQLSMALLINT FieldIdentifier, SQLPOINTER Value, SQLINTEGER BufferLength)
{
    OdbcDriverRef drv;
    SQLHANDLE drv_h = nullptr;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *d = find_handle_locked(SQL_HANDLE_DESC_, DescriptorHandle);
        if (!d) return SQL_INVALID_HANDLE_;
        clear_diags(d);
        if (d->drv && d->drv_handle && d->drv->pSQLSetDescField) {
            drv = d->drv;
            drv_h = d->drv_handle;
        }
    }
    if (drv) {
        if (FieldIdentifier == SQL_DESC_NAME_) {
            char *abuf = nullptr;
            SQLINTEGER alen = 0;
            {
                std::u16string name_w;
                int chars = (BufferLength == SQL_NTS_ || BufferLength < 0) ? SQL_NTS_ : static_cast<int>(BufferLength / sizeof(WCHAR));
                if (!read_guest_wstr(static_cast<const WCHAR *>(Value), chars, name_w))
                    return push_diag_handle(SQL_HANDLE_DESC_, DescriptorHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
                std::string a = u16_to_a(name_w);
                alen = static_cast<SQLINTEGER>(a.size());
                abuf = odbc_dup_cstr(a);
            }
            if (!abuf) return SQL_ERROR_;
            tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
            tt::UnwindUndo buf_undo(abuf, free);
            SQLRETURN rc = odbc_call_drv(drv->pSQLSetDescField, drv_h, RecNumber, FieldIdentifier,
                                         static_cast<SQLPOINTER>(abuf), alen);
            buf_undo.end();
            drv_undo.end();
            free(abuf);
            return rc;
        }
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLSetDescField, drv_h, RecNumber, FieldIdentifier, Value, BufferLength);
        drv_undo.end();
        return rc;
    }
    std::u16string name_val;
    bool name_ok = false;
    if (FieldIdentifier == SQL_DESC_NAME_) {
        int chars = (BufferLength == SQL_NTS_ || BufferLength < 0) ? SQL_NTS_ : static_cast<int>(BufferLength / sizeof(WCHAR));
        name_ok = read_guest_wstr(static_cast<const WCHAR *>(Value), chars, name_val);
    }
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *d = find_handle_locked(SQL_HANDLE_DESC_, DescriptorHandle);
    if (!d) return SQL_INVALID_HANDLE_;
    switch (FieldIdentifier) {
    case SQL_DESC_ARRAY_SIZE_: d->desc_array_size = reinterpret_cast<SQLULEN>(Value); return SQL_SUCCESS_;
    case SQL_DESC_ARRAY_STATUS_PTR_: d->desc_array_status_ptr = static_cast<SQLUSMALLINT *>(Value); return SQL_SUCCESS_;
    case SQL_DESC_BIND_OFFSET_PTR_: d->desc_bind_offset_ptr = static_cast<SQLLEN *>(Value); return SQL_SUCCESS_;
    case SQL_DESC_BIND_TYPE_: d->desc_bind_type = static_cast<SQLINTEGER>(reinterpret_cast<intptr_t>(Value)); return SQL_SUCCESS_;
    case SQL_DESC_ROWS_PROCESSED_PTR_: d->desc_rows_processed_ptr = static_cast<SQLULEN *>(Value); return SQL_SUCCESS_;
    case SQL_DESC_COUNT_: {
        SQLSMALLINT n = static_cast<SQLSMALLINT>(reinterpret_cast<intptr_t>(Value));
        if (n < 0) return push_diag(d, SQL_ERROR_, "07009", 0, u"Invalid descriptor index");
        for (auto it = d->desc_recs.begin(); it != d->desc_recs.end(); ) {
            if (it->first > n) it = d->desc_recs.erase(it);
            else ++it;
        }
        if (n > 0 && d->desc_recs.find(n) == d->desc_recs.end()) {
            if (!tt::try_alloc_probe(sizeof(decltype(d->desc_recs)::value_type) + 64u))
                return push_diag(d, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
            d->desc_recs.emplace(n, DescRecData{});
        }
        return SQL_SUCCESS_;
    }
    default: break;
    }
    if (RecNumber < 0) return push_diag(d, SQL_ERROR_, "07009", 0, u"Invalid descriptor index");
    auto dit = d->desc_recs.find(RecNumber);
    if (dit == d->desc_recs.end()) {
        if (!tt::try_alloc_probe(sizeof(decltype(d->desc_recs)::value_type) + 64u))
            return push_diag(d, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
        dit = d->desc_recs.emplace(RecNumber, DescRecData{}).first;
    }
    DescRecData &rec = dit->second;
    switch (FieldIdentifier) {
    case SQL_DESC_TYPE_: rec.type = static_cast<SQLSMALLINT>(reinterpret_cast<intptr_t>(Value)); return SQL_SUCCESS_;
    case SQL_DESC_CONCISE_TYPE_: rec.concise_type = static_cast<SQLSMALLINT>(reinterpret_cast<intptr_t>(Value)); return SQL_SUCCESS_;
    case SQL_DESC_LENGTH_: rec.length = reinterpret_cast<SQLULEN>(Value); return SQL_SUCCESS_;
    case SQL_DESC_PRECISION_: rec.precision = static_cast<SQLSMALLINT>(reinterpret_cast<intptr_t>(Value)); return SQL_SUCCESS_;
    case SQL_DESC_SCALE_: rec.scale = static_cast<SQLSMALLINT>(reinterpret_cast<intptr_t>(Value)); return SQL_SUCCESS_;
    case SQL_DESC_NULLABLE_: rec.nullable = static_cast<SQLSMALLINT>(reinterpret_cast<intptr_t>(Value)); return SQL_SUCCESS_;
    case SQL_DESC_OCTET_LENGTH_: rec.octet_length = reinterpret_cast<SQLLEN>(Value); return SQL_SUCCESS_;
    case SQL_DESC_DATA_PTR_: rec.data_ptr = Value; return SQL_SUCCESS_;
    case SQL_DESC_INDICATOR_PTR_: rec.indicator_ptr = static_cast<SQLLEN *>(Value); return SQL_SUCCESS_;
    case SQL_DESC_OCTET_LENGTH_PTR_: rec.octet_length_ptr = static_cast<SQLLEN *>(Value); return SQL_SUCCESS_;
    case SQL_DESC_NAME_: {
        if (!name_ok) return push_diag(d, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
        rec.name = std::move(name_val);
        rec.unnamed = rec.name.empty() ? 1 : 0;
        return SQL_SUCCESS_;
    }
    default:
        return push_diag(d, SQL_ERROR_, "HY091", 0, u"[Microsoft][ODBC Driver Manager] Invalid descriptor field identifier");
    }
}

static WINAPI SQLRETURN tt_SQLSetDescField(SQLHDESC DescriptorHandle, SQLSMALLINT RecNumber, SQLSMALLINT FieldIdentifier, SQLPOINTER Value, SQLINTEGER BufferLength)
{
    if (FieldIdentifier != SQL_DESC_NAME_) return tt_SQLSetDescFieldW(DescriptorHandle, RecNumber, FieldIdentifier, Value, BufferLength);
    std::string a;
    if (!read_guest_astr(static_cast<const char *>(Value), BufferLength, a)) return SQL_ERROR_;
    std::u16string wname = a_to_u16(a);
    OdbcDriverRef drv;
    SQLHANDLE drv_h = nullptr;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *d = find_handle_locked(SQL_HANDLE_DESC_, DescriptorHandle);
        if (!d) return SQL_INVALID_HANDLE_;
        clear_diags(d);
        if (d->drv && d->drv_handle && d->drv->pSQLSetDescField) {
            drv = d->drv;
            drv_h = d->drv_handle;
        } else {
            if (RecNumber < 0) return push_diag(d, SQL_ERROR_, "07009", 0, u"Invalid descriptor index");
            auto rit = d->desc_recs.find(RecNumber);
            if (rit == d->desc_recs.end()) {
                if (!tt::try_alloc_probe(sizeof(decltype(d->desc_recs)::value_type) + 64u))
                    return push_diag(d, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
                rit = d->desc_recs.emplace(RecNumber, DescRecData{}).first;
            }
            DescRecData &rec = rit->second;
            rec.name = std::move(wname);
            rec.unnamed = rec.name.empty() ? 1 : 0;
            return SQL_SUCCESS_;
        }
    }
    SQLINTEGER alen = static_cast<SQLINTEGER>(a.size());
    char *abuf = odbc_dup_cstr(a);
    std::string().swap(a);
    if (!abuf) return SQL_ERROR_;
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    tt::UnwindUndo buf_undo(abuf, free);
    SQLRETURN rc = odbc_call_drv(drv->pSQLSetDescField, drv_h, RecNumber, FieldIdentifier,
                                 static_cast<SQLPOINTER>(abuf), alen);
    buf_undo.end();
    drv_undo.end();
    free(abuf);
    return rc;
}

static WINAPI SQLRETURN tt_SQLGetDescFieldW(
    SQLHDESC DescriptorHandle, SQLSMALLINT RecNumber, SQLSMALLINT FieldIdentifier,
    SQLPOINTER Value, SQLINTEGER BufferLength, SQLINTEGER *StringLength)
{
    bool is_name = false;
    std::u16string name_val;
    uint8_t raw[sizeof(void *)] = {};
    size_t raw_sz = 0;
    auto capture = [&](const void *src, size_t sz) {
        memcpy(raw, src, sz);
        raw_sz = sz;
    };
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *d = find_handle_locked(SQL_HANDLE_DESC_, DescriptorHandle);
        if (!d) return SQL_INVALID_HANDLE_;
        clear_diags(d);

        bool handled = true;
        switch (FieldIdentifier) {
        case SQL_DESC_ALLOC_TYPE_: capture(&d->desc_alloc_type, sizeof(SQLSMALLINT)); break;
        case SQL_DESC_ARRAY_SIZE_: capture(&d->desc_array_size, sizeof(SQLULEN)); break;
        case SQL_DESC_ARRAY_STATUS_PTR_: capture(&d->desc_array_status_ptr, sizeof(void *)); break;
        case SQL_DESC_BIND_OFFSET_PTR_: capture(&d->desc_bind_offset_ptr, sizeof(void *)); break;
        case SQL_DESC_BIND_TYPE_: capture(&d->desc_bind_type, sizeof(SQLINTEGER)); break;
        case SQL_DESC_ROWS_PROCESSED_PTR_: capture(&d->desc_rows_processed_ptr, sizeof(void *)); break;
        case SQL_DESC_COUNT_: {
            SQLSMALLINT cnt = d->desc_recs.empty() ? 0 : d->desc_recs.rbegin()->first;
            capture(&cnt, sizeof(SQLSMALLINT));
            break;
        }
        default: handled = false; break;
        }

        if (!handled) {
            auto it = d->desc_recs.find(RecNumber);
            if (it == d->desc_recs.end()) return SQL_NO_DATA_;
            const DescRecData &rec = it->second;
            switch (FieldIdentifier) {
            case SQL_DESC_TYPE_: capture(&rec.type, sizeof(SQLSMALLINT)); break;
            case SQL_DESC_CONCISE_TYPE_: capture(&rec.concise_type, sizeof(SQLSMALLINT)); break;
            case SQL_DESC_LENGTH_: capture(&rec.length, sizeof(SQLULEN)); break;
            case SQL_DESC_PRECISION_: capture(&rec.precision, sizeof(SQLSMALLINT)); break;
            case SQL_DESC_SCALE_: capture(&rec.scale, sizeof(SQLSMALLINT)); break;
            case SQL_DESC_NULLABLE_: capture(&rec.nullable, sizeof(SQLSMALLINT)); break;
            case SQL_DESC_UNNAMED_: capture(&rec.unnamed, sizeof(SQLSMALLINT)); break;
            case SQL_DESC_OCTET_LENGTH_: capture(&rec.octet_length, sizeof(SQLLEN)); break;
            case SQL_DESC_DATA_PTR_: capture(&rec.data_ptr, sizeof(void *)); break;
            case SQL_DESC_INDICATOR_PTR_: capture(&rec.indicator_ptr, sizeof(void *)); break;
            case SQL_DESC_OCTET_LENGTH_PTR_: capture(&rec.octet_length_ptr, sizeof(void *)); break;
            case SQL_DESC_NAME_:
                if (BufferLength < 0) return push_diag(d, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
                is_name = true;
                name_val = rec.name;
                break;
            default:
                return push_diag(d, SQL_ERROR_, "HY091", 0, u"[Microsoft][ODBC Driver Manager] Invalid descriptor field identifier");
            }
        }
    }

    if (is_name) {
        WriteStrRes wr = write_u16_bytes_i32(static_cast<SQLWCHAR *>(Value), BufferLength, name_val, StringLength);
        if (wr == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_DESC_, DescriptorHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
        return wr == WriteStrRes::Truncated ? push_diag_handle(SQL_HANDLE_DESC_, DescriptorHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"Truncated") : SQL_SUCCESS_;
    }
    if (Value) {
        if (!tt_probe_write(Value, raw_sz) || !tt_poke_copy(Value, raw, raw_sz))
            return push_diag_handle(SQL_HANDLE_DESC_, DescriptorHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    }
    if (StringLength) {
        if (!tt_probe_write(StringLength, sizeof(SQLINTEGER)) || !odbc_poke_val(StringLength, static_cast<SQLINTEGER>(raw_sz)))
            return push_diag_handle(SQL_HANDLE_DESC_, DescriptorHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    }
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLGetDescField(
    SQLHDESC DescriptorHandle, SQLSMALLINT RecNumber, SQLSMALLINT FieldIdentifier,
    SQLPOINTER Value, SQLINTEGER BufferLength, SQLINTEGER *StringLength)
{
    if (FieldIdentifier != SQL_DESC_NAME_) return tt_SQLGetDescFieldW(DescriptorHandle, RecNumber, FieldIdentifier, Value, BufferLength, StringLength);
    std::string name_a;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *d = find_handle_locked(SQL_HANDLE_DESC_, DescriptorHandle);
        if (!d) return SQL_INVALID_HANDLE_;
        clear_diags(d);
        if (BufferLength < 0) return push_diag(d, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
        auto it = d->desc_recs.find(RecNumber);
        if (it == d->desc_recs.end()) return SQL_NO_DATA_;
        name_a = u16_to_a(it->second.name);
    }
    WriteStrRes wr = write_a_bytes_i32(static_cast<SQLCHAR *>(Value), BufferLength, name_a, StringLength);
    if (wr == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_DESC_, DescriptorHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    return wr == WriteStrRes::Truncated ? push_diag_handle(SQL_HANDLE_DESC_, DescriptorHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"Truncated") : SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLSetDescRec(
    SQLHDESC DescriptorHandle, SQLSMALLINT RecNumber, SQLSMALLINT Type, SQLSMALLINT SubType,
    SQLLEN Length, SQLSMALLINT Precision, SQLSMALLINT Scale,
    SQLPOINTER Data, SQLLEN *StringLength, SQLLEN *Indicator)
{
    (void)SubType;
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *d = find_handle_locked(SQL_HANDLE_DESC_, DescriptorHandle);
    if (!d) return SQL_INVALID_HANDLE_;
    clear_diags(d);
    if (RecNumber <= 0) return push_diag(d, SQL_ERROR_, "07009", 0, u"Invalid descriptor index");
    auto dit = d->desc_recs.find(RecNumber);
    if (dit == d->desc_recs.end()) {
        if (!tt::try_alloc_probe(sizeof(decltype(d->desc_recs)::value_type) + 64u))
            return push_diag(d, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
        dit = d->desc_recs.emplace(RecNumber, DescRecData{}).first;
    }
    DescRecData &rec = dit->second;
    rec.type = Type;
    rec.concise_type = Type;
    rec.octet_length = Length;
    rec.precision = Precision;
    rec.scale = Scale;
    rec.data_ptr = Data;
    rec.octet_length_ptr = StringLength;
    rec.indicator_ptr = Indicator;
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLGetDescRecW(
    SQLHDESC DescriptorHandle, SQLSMALLINT RecNumber, SQLWCHAR *Name, SQLSMALLINT BufferLength,
    SQLSMALLINT *StringLengthPtr, SQLSMALLINT *TypePtr, SQLSMALLINT *SubTypePtr,
    SQLLEN *LengthPtr, SQLSMALLINT *PrecisionPtr, SQLSMALLINT *ScalePtr, SQLSMALLINT *NullablePtr)
{
    DescRecData r{};
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *d = find_handle_locked(SQL_HANDLE_DESC_, DescriptorHandle);
        if (!d) return SQL_INVALID_HANDLE_;
        clear_diags(d);
        if (BufferLength < 0) return push_diag(d, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
        auto it = d->desc_recs.find(RecNumber);
        if (it == d->desc_recs.end()) return SQL_NO_DATA_;
        r = it->second;
    }
    WriteStrRes wr = write_u16_buf_s16(Name, BufferLength, r.name, StringLengthPtr);
    if (wr == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_DESC_, DescriptorHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    if (TypePtr && tt_probe_write(TypePtr, sizeof(SQLSMALLINT))) (void)odbc_poke_val(TypePtr, r.type);
    if (SubTypePtr && tt_probe_write(SubTypePtr, sizeof(SQLSMALLINT))) (void)odbc_poke_val(SubTypePtr, static_cast<SQLSMALLINT>(0));
    if (LengthPtr && tt_probe_write(LengthPtr, sizeof(SQLLEN))) (void)odbc_poke_val(LengthPtr, r.octet_length);
    if (PrecisionPtr && tt_probe_write(PrecisionPtr, sizeof(SQLSMALLINT))) (void)odbc_poke_val(PrecisionPtr, r.precision);
    if (ScalePtr && tt_probe_write(ScalePtr, sizeof(SQLSMALLINT))) (void)odbc_poke_val(ScalePtr, r.scale);
    if (NullablePtr && tt_probe_write(NullablePtr, sizeof(SQLSMALLINT))) (void)odbc_poke_val(NullablePtr, r.nullable);
    return wr == WriteStrRes::Truncated ? push_diag_handle(SQL_HANDLE_DESC_, DescriptorHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"Truncated") : SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLGetDescRec(
    SQLHDESC DescriptorHandle, SQLSMALLINT RecNumber, SQLCHAR *Name, SQLSMALLINT BufferLength,
    SQLSMALLINT *StringLengthPtr, SQLSMALLINT *TypePtr, SQLSMALLINT *SubTypePtr,
    SQLLEN *LengthPtr, SQLSMALLINT *PrecisionPtr, SQLSMALLINT *ScalePtr, SQLSMALLINT *NullablePtr)
{
    DescRecData r{};
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *d = find_handle_locked(SQL_HANDLE_DESC_, DescriptorHandle);
        if (!d) return SQL_INVALID_HANDLE_;
        clear_diags(d);
        if (BufferLength < 0) return push_diag(d, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
        auto it = d->desc_recs.find(RecNumber);
        if (it == d->desc_recs.end()) return SQL_NO_DATA_;
        r = it->second;
    }
    WriteStrRes wr = write_a_buf_s16(Name, BufferLength, u16_to_a(r.name), StringLengthPtr);
    if (wr == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_DESC_, DescriptorHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    if (TypePtr && tt_probe_write(TypePtr, sizeof(SQLSMALLINT))) (void)odbc_poke_val(TypePtr, r.type);
    if (SubTypePtr && tt_probe_write(SubTypePtr, sizeof(SQLSMALLINT))) (void)odbc_poke_val(SubTypePtr, static_cast<SQLSMALLINT>(0));
    if (LengthPtr && tt_probe_write(LengthPtr, sizeof(SQLLEN))) (void)odbc_poke_val(LengthPtr, r.octet_length);
    if (PrecisionPtr && tt_probe_write(PrecisionPtr, sizeof(SQLSMALLINT))) (void)odbc_poke_val(PrecisionPtr, r.precision);
    if (ScalePtr && tt_probe_write(ScalePtr, sizeof(SQLSMALLINT))) (void)odbc_poke_val(ScalePtr, r.scale);
    if (NullablePtr && tt_probe_write(NullablePtr, sizeof(SQLSMALLINT))) (void)odbc_poke_val(NullablePtr, r.nullable);
    return wr == WriteStrRes::Truncated ? push_diag_handle(SQL_HANDLE_DESC_, DescriptorHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"Truncated") : SQL_SUCCESS_;
}

/* ---- Statement Cursor / Binding / Execution Operations ---- */
static SQLRETURN sql_set_cursor_name_impl(SQLHSTMT StatementHandle, std::u16string name)
{
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, StatementHandle);
    if (!st) return SQL_INVALID_HANDLE_;
    clear_diags(st);
    if (name.empty()) return push_diag(st, SQL_ERROR_, "34000", 0, u"[Microsoft][ODBC Driver Manager] Invalid cursor name");
    st->cursor_name = std::move(name);
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLSetCursorNameW(SQLHSTMT StatementHandle, SQLWCHAR *CursorName, SQLSMALLINT NameLength)
{
    std::u16string name;
    if (!read_guest_wstr(CursorName, NameLength, name)) return SQL_ERROR_;
    return sql_set_cursor_name_impl(StatementHandle, std::move(name));
}

static WINAPI SQLRETURN tt_SQLSetCursorName(SQLHSTMT StatementHandle, SQLCHAR *CursorName, SQLSMALLINT NameLength)
{
    std::string a;
    if (!read_guest_astr(reinterpret_cast<const char *>(CursorName), NameLength, a)) return SQL_ERROR_;
    return sql_set_cursor_name_impl(StatementHandle, a_to_u16(a));
}

static WINAPI SQLRETURN tt_SQLGetCursorNameW(SQLHSTMT StatementHandle, SQLWCHAR *CursorName, SQLSMALLINT BufferLength, SQLSMALLINT *NameLengthPtr)
{
    std::u16string cname;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, StatementHandle);
        if (!st) return SQL_INVALID_HANDLE_;
        clear_diags(st);
        if (BufferLength < 0) return push_diag(st, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
        cname = st->cursor_name;
    }
    WriteStrRes wr = write_u16_buf_s16(CursorName, BufferLength, cname, NameLengthPtr);
    if (wr == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_STMT_, StatementHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    if (wr == WriteStrRes::Truncated) return push_diag_handle(SQL_HANDLE_STMT_, StatementHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"[Microsoft][ODBC Driver Manager] String data, right truncated");
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLGetCursorName(SQLHSTMT StatementHandle, SQLCHAR *CursorName, SQLSMALLINT BufferLength, SQLSMALLINT *NameLengthPtr)
{
    std::string cname_a;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, StatementHandle);
        if (!st) return SQL_INVALID_HANDLE_;
        clear_diags(st);
        if (BufferLength < 0) return push_diag(st, SQL_ERROR_, "HY090", 0, u"[Microsoft][ODBC Driver Manager] Invalid string or buffer length");
        cname_a = u16_to_a(st->cursor_name);
    }
    WriteStrRes wr = write_a_buf_s16(CursorName, BufferLength, cname_a, NameLengthPtr);
    if (wr == WriteStrRes::BadPtr) return push_diag_handle(SQL_HANDLE_STMT_, StatementHandle, SQL_ERROR_, "HY009", 0, u"Invalid pointer");
    if (wr == WriteStrRes::Truncated) return push_diag_handle(SQL_HANDLE_STMT_, StatementHandle, SQL_SUCCESS_WITH_INFO_, "01004", 0, u"[Microsoft][ODBC Driver Manager] String data, right truncated");
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLBindCol(
    SQLHSTMT StatementHandle, SQLUSMALLINT ColumnNumber, SQLSMALLINT TargetType,
    SQLPOINTER TargetValue, SQLLEN BufferLength, SQLLEN *StrLen_or_Ind)
{
    OdbcDriverRef drv;
    SQLHANDLE drv_h = nullptr;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, StatementHandle);
        if (!st) return SQL_INVALID_HANDLE_;
        clear_diags(st);
        if (OdbcHandle *ard = find_handle_locked(SQL_HANDLE_DESC_, st->ard)) {
            if (!TargetValue && !StrLen_or_Ind) {
                ard->desc_recs.erase(static_cast<SQLSMALLINT>(ColumnNumber));
            } else {
                SQLSMALLINT col = static_cast<SQLSMALLINT>(ColumnNumber);
                auto dit = ard->desc_recs.find(col);
                if (dit == ard->desc_recs.end()) {
                    if (!tt::try_alloc_probe(sizeof(decltype(ard->desc_recs)::value_type) + 64u))
                        return push_diag(st, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
                    dit = ard->desc_recs.emplace(col, DescRecData{}).first;
                }
                DescRecData &r = dit->second;
                r.type = TargetType;
                r.concise_type = TargetType;
                r.data_ptr = TargetValue;
                r.octet_length = BufferLength;
                r.octet_length_ptr = StrLen_or_Ind;
                r.indicator_ptr = StrLen_or_Ind;
            }
        }
        drv = st->drv;
        drv_h = st->drv_handle;
    }
    if (drv && drv_h && drv->pSQLBindCol) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLBindCol, drv_h, ColumnNumber, TargetType, TargetValue, BufferLength, StrLen_or_Ind);
        drv_undo.end();
        return rc;
    }
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLBindParameter(
    SQLHSTMT hstmt, SQLUSMALLINT ipar, SQLSMALLINT fParamType, SQLSMALLINT fCType,
    SQLSMALLINT fSqlType, SQLULEN cbColDef, SQLSMALLINT ibScale,
    SQLPOINTER rgbValue, SQLLEN cbValueMax, SQLLEN *pcbValue)
{
    OdbcDriverRef drv;
    SQLHANDLE drv_h = nullptr;
    {
        tt::SysvScopedLock lk(g_odbc_mutex);
        OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, hstmt);
        if (!st) return SQL_INVALID_HANDLE_;
        clear_diags(st);
        if (ipar == 0) return push_diag(st, SQL_ERROR_, "07009", 0, u"Invalid descriptor index");
        if (OdbcHandle *apd = find_handle_locked(SQL_HANDLE_DESC_, st->apd)) {
            SQLSMALLINT pidx = static_cast<SQLSMALLINT>(ipar);
            auto dit = apd->desc_recs.find(pidx);
            if (dit == apd->desc_recs.end()) {
                if (!tt::try_alloc_probe(sizeof(decltype(apd->desc_recs)::value_type) + 64u))
                    return push_diag(st, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
                dit = apd->desc_recs.emplace(pidx, DescRecData{}).first;
            }
            DescRecData &r = dit->second;
            r.type = fCType;
            r.concise_type = fCType;
            r.length = cbColDef;
            r.scale = ibScale;
            r.data_ptr = rgbValue;
            r.octet_length = cbValueMax;
            r.octet_length_ptr = pcbValue;
            r.indicator_ptr = pcbValue;
        }
        drv = st->drv;
        drv_h = st->drv_handle;
    }
    if (drv && drv_h && drv->pSQLBindParameter) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLBindParameter, drv_h, ipar, fParamType, fCType, fSqlType, cbColDef, ibScale, rgbValue, cbValueMax, pcbValue);
        drv_undo.end();
        return rc;
    }
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLBindParam(
    SQLHSTMT hstmt, SQLUSMALLINT ipar, SQLSMALLINT fCType, SQLSMALLINT fSqlType,
    SQLULEN cbColDef, SQLSMALLINT ibScale, SQLPOINTER rgbValue, SQLLEN *pcbValue)
{
    return tt_SQLBindParameter(hstmt, ipar, 1 /* SQL_PARAM_INPUT */, fCType, fSqlType, cbColDef, ibScale, rgbValue, 0, pcbValue);
}

static WINAPI SQLRETURN tt_SQLSetParam(
    SQLHSTMT hstmt, SQLUSMALLINT ipar, SQLSMALLINT fCType, SQLSMALLINT fSqlType,
    SQLULEN cbColDef, SQLSMALLINT ibScale, SQLPOINTER rgbValue, SQLLEN *pcbValue)
{
    return tt_SQLBindParam(hstmt, ipar, fCType, fSqlType, cbColDef, ibScale, rgbValue, pcbValue);
}

static SQLRETURN stmt_require_connected_or_err(SQLHSTMT hstmt, const char *state, const char16_t *msg)
{
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, hstmt);
    if (!st) return SQL_INVALID_HANDLE_;
    clear_diags(st);
    OdbcHandle *dbc = find_handle_locked(SQL_HANDLE_DBC_, st->parent);
    if (!dbc || !dbc->connected) {
        return push_diag(st, SQL_ERROR_, "08003", 0, u"[Microsoft][ODBC Driver Manager] Connection not open");
    }
    return push_diag(st, SQL_ERROR_, state, 0, msg);
}

static WINAPI SQLRETURN tt_SQLCancel(SQLHSTMT hstmt)
{
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, hstmt);
    if (!st) return SQL_INVALID_HANDLE_;
    clear_diags(st);
    st->cursor_open = false;
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLCloseCursor(SQLHSTMT hstmt)
{
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, hstmt);
    if (!st) return SQL_INVALID_HANDLE_;
    clear_diags(st);
    if (!st->cursor_open) {
        return push_diag(st, SQL_ERROR_, "24000", 0, u"[Microsoft][ODBC Driver Manager] Invalid cursor state");
    }
    st->cursor_open = false;
    return SQL_SUCCESS_;
}

static bool stmt_get_driver(SQLHSTMT hstmt, OdbcDriverRef &drv, SQLHANDLE &drv_h)
{
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, hstmt);
    if (!st || !st->drv || !st->drv_handle) return false;
    clear_diags(st);
    drv = st->drv;
    drv_h = st->drv_handle;
    return true;
}

static WINAPI SQLRETURN tt_SQLPrepareW(SQLHSTMT hstmt, SQLWCHAR *szSqlStr, SQLINTEGER cbSqlStr)
{
    std::u16string sql;
    if (!read_guest_wstr(szSqlStr, static_cast<int>(cbSqlStr), sql)) return SQL_ERROR_;
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h) && drv->pSQLPrepare) {
        char *abuf = nullptr;
        SQLINTEGER alen = 0;
        {
            std::string a = u16_to_a(sql);
            std::u16string().swap(sql);
            alen = static_cast<SQLINTEGER>(a.size());
            abuf = odbc_dup_cstr(a);
        }
        if (!abuf) return SQL_ERROR_;
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        tt::UnwindUndo buf_undo(abuf, free);
        SQLRETURN rc = odbc_call_drv(drv->pSQLPrepare, drv_h, reinterpret_cast<SQLCHAR *>(abuf), alen);
        buf_undo.end();
        drv_undo.end();
        free(abuf);
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLPrepare(SQLHSTMT hstmt, SQLCHAR *szSqlStr, SQLINTEGER cbSqlStr)
{
    std::string sql;
    if (!read_guest_astr(reinterpret_cast<const char *>(szSqlStr), static_cast<int>(cbSqlStr), sql)) return SQL_ERROR_;
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h) && drv->pSQLPrepare) {
        SQLINTEGER alen = static_cast<SQLINTEGER>(sql.size());
        char *abuf = odbc_dup_cstr(sql);
        std::string().swap(sql);
        if (!abuf) return SQL_ERROR_;
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        tt::UnwindUndo buf_undo(abuf, free);
        SQLRETURN rc = odbc_call_drv(drv->pSQLPrepare, drv_h, reinterpret_cast<SQLCHAR *>(abuf), alen);
        buf_undo.end();
        drv_undo.end();
        free(abuf);
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLExecDirectW(SQLHSTMT hstmt, SQLWCHAR *szSqlStr, SQLINTEGER cbSqlStr)
{
    std::u16string sql;
    if (!read_guest_wstr(szSqlStr, static_cast<int>(cbSqlStr), sql)) return SQL_ERROR_;
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h) && drv->pSQLExecDirect) {
        char *abuf = nullptr;
        SQLINTEGER alen = 0;
        {
            std::string a = u16_to_a(sql);
            std::u16string().swap(sql);
            alen = static_cast<SQLINTEGER>(a.size());
            abuf = odbc_dup_cstr(a);
        }
        if (!abuf) return SQL_ERROR_;
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        tt::UnwindUndo buf_undo(abuf, free);
        SQLRETURN rc = odbc_call_drv(drv->pSQLExecDirect, drv_h, reinterpret_cast<SQLCHAR *>(abuf), alen);
        buf_undo.end();
        drv_undo.end();
        free(abuf);
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLExecDirect(SQLHSTMT hstmt, SQLCHAR *szSqlStr, SQLINTEGER cbSqlStr)
{
    std::string sql;
    if (!read_guest_astr(reinterpret_cast<const char *>(szSqlStr), static_cast<int>(cbSqlStr), sql)) return SQL_ERROR_;
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h) && drv->pSQLExecDirect) {
        SQLINTEGER alen = static_cast<SQLINTEGER>(sql.size());
        char *abuf = odbc_dup_cstr(sql);
        std::string().swap(sql);
        if (!abuf) return SQL_ERROR_;
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        tt::UnwindUndo buf_undo(abuf, free);
        SQLRETURN rc = odbc_call_drv(drv->pSQLExecDirect, drv_h, reinterpret_cast<SQLCHAR *>(abuf), alen);
        buf_undo.end();
        drv_undo.end();
        free(abuf);
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLExecute(SQLHSTMT hstmt)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h) && drv->pSQLExecute) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLExecute, drv_h);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLFetch(SQLHSTMT hstmt)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h) && drv->pSQLFetch) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLFetch, drv_h);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static SQLRETURN stmt_not_supported(SQLHSTMT hstmt)
{
    return push_diag_handle(SQL_HANDLE_STMT_, hstmt, SQL_ERROR_, "IM001", 0,
                            u"[Microsoft][ODBC Driver Manager] Driver does not support this function");
}

static bool odbc_opt_w_to_a(tt::CallRefs &refs, const SQLWCHAR *s, SQLSMALLINT len, SQLCHAR **out_p, SQLSMALLINT *out_l)
{
    *out_p = nullptr;
    *out_l = 0;
    if (!s) return true;
    std::u16string ws;
    if (!read_guest_wstr(s, static_cast<int>(len), ws)) return false;
    std::string a = u16_to_a(ws);
    char *p = odbc_dup_cstr(a);
    if (!p) return false;
    refs.hold(p, free);
    *out_p = reinterpret_cast<SQLCHAR *>(p);
    *out_l = static_cast<SQLSMALLINT>(std::min<size_t>(a.size(), 32767));
    return true;
}

static bool odbc_opt_a_to_w(tt::CallRefs &refs, const SQLCHAR *s, SQLSMALLINT len, SQLWCHAR **out_p, SQLSMALLINT *out_l)
{
    *out_p = nullptr;
    *out_l = 0;
    if (!s) return true;
    std::string a;
    if (!read_guest_astr(reinterpret_cast<const char *>(s), static_cast<int>(len), a)) return false;
    std::u16string ws = a_to_u16(a);
    size_t bytes = 0;
    if (!tt::checked_mul(ws.size() + 1, sizeof(SQLWCHAR), &bytes)) return false;
    auto *p = static_cast<SQLWCHAR *>(malloc(bytes));
    if (!p) return false;
    if (!ws.empty()) memcpy(p, ws.data(), ws.size() * sizeof(SQLWCHAR));
    p[ws.size()] = 0;
    refs.hold(p, free);
    *out_p = p;
    *out_l = static_cast<SQLSMALLINT>(std::min<size_t>(ws.size(), 32767));
    return true;
}

static bool odbc_col_attr_is_str(SQLUSMALLINT f)
{
    switch (f) {
    case 1: case 14: case 15: case 16: case 17: case 18:
    case 22: case 23: case 27: case 28: case 29: case 1011:
        return true;
    default:
        return false;
    }
}

static WINAPI SQLRETURN tt_SQLFetchScroll(SQLHSTMT hstmt, SQLSMALLINT FetchOrientation, SQLLEN FetchOffset)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        if (!drv->pSQLFetchScroll) return stmt_not_supported(hstmt);
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLFetchScroll, drv_h, FetchOrientation, FetchOffset);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLExtendedFetch(SQLHSTMT hstmt, SQLUSMALLINT fFetchType, SQLLEN irow, SQLULEN *pcrow, SQLUSMALLINT *rgfRowStatus)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        if (!drv->pSQLExtendedFetch) return stmt_not_supported(hstmt);
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLExtendedFetch, drv_h, fFetchType, irow, pcrow, rgfRowStatus);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLGetData(SQLHSTMT hstmt, SQLUSMALLINT icol, SQLSMALLINT fCType, SQLPOINTER rgbValue, SQLLEN cbValueMax, SQLLEN *pcbValue)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h) && drv->pSQLGetData) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLGetData, drv_h, icol, fCType, rgbValue, cbValueMax, pcbValue);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLNumResultCols(SQLHSTMT hstmt, SQLSMALLINT *pccol)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        if (!drv->pSQLNumResultCols) return stmt_not_supported(hstmt);
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLNumResultCols, drv_h, pccol);
        drv_undo.end();
        return rc;
    }
    if (pccol && tt_probe_write(pccol, sizeof(SQLSMALLINT))) (void)odbc_poke_val(pccol, static_cast<SQLSMALLINT>(0));
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLRowCount(SQLHSTMT hstmt, SQLLEN *pcrow)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h) && drv->pSQLRowCount) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLRowCount, drv_h, pcrow);
        drv_undo.end();
        return rc;
    }
    if (pcrow && tt_probe_write(pcrow, sizeof(SQLLEN))) (void)odbc_poke_val(pcrow, static_cast<SQLLEN>(0));
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLNumParams(SQLHSTMT hstmt, SQLSMALLINT *pcpar)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        if (!drv->pSQLNumParams) return stmt_not_supported(hstmt);
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLNumParams, drv_h, pcpar);
        drv_undo.end();
        return rc;
    }
    if (pcpar && tt_probe_write(pcpar, sizeof(SQLSMALLINT))) (void)odbc_poke_val(pcpar, static_cast<SQLSMALLINT>(0));
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLDescribeParam(SQLHSTMT hstmt, SQLUSMALLINT ipar, SQLSMALLINT *pfSqlType, SQLULEN *pcbColDef, SQLSMALLINT *pibScale, SQLSMALLINT *pfNullable)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        if (!drv->pSQLDescribeParam) return stmt_not_supported(hstmt);
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLDescribeParam, drv_h, ipar, pfSqlType, pcbColDef, pibScale, pfNullable);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static bool stmt_is_odbc2(SQLHSTMT hstmt)
{
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, hstmt);
    OdbcHandle *dbc = st ? find_handle_locked(SQL_HANDLE_DBC_, st->parent) : nullptr;
    OdbcHandle *env = dbc ? find_handle_locked(SQL_HANDLE_ENV_, dbc->parent) : nullptr;
    return env && env->odbc_version == 2;
}

static void map_odbc2_sql_type(SQLHSTMT hstmt, SQLSMALLINT *pfSqlType)
{
    SQLSMALLINT t = 0;
    if (!pfSqlType || !tt_probe_write(pfSqlType, sizeof(t)) || !tt_peek_copy(&t, pfSqlType, sizeof(t)) || !stmt_is_odbc2(hstmt)) return;
    if (t == 91 /* SQL_TYPE_DATE */) (void)odbc_poke_val(pfSqlType, static_cast<SQLSMALLINT>(9 /* SQL_DATE */));
    else if (t == 92 /* SQL_TYPE_TIME */) (void)odbc_poke_val(pfSqlType, static_cast<SQLSMALLINT>(10 /* SQL_TIME */));
    else if (t == 93 /* SQL_TYPE_TIMESTAMP */) (void)odbc_poke_val(pfSqlType, static_cast<SQLSMALLINT>(11 /* SQL_TIMESTAMP */));
}

static WINAPI SQLRETURN tt_SQLDescribeColW(SQLHSTMT hstmt, SQLUSMALLINT icol, SQLWCHAR *szColName, SQLSMALLINT cbColNameMax, SQLSMALLINT *pcbColName, SQLSMALLINT *pfSqlType, SQLULEN *pcbColDef, SQLSMALLINT *pibScale, SQLSMALLINT *pfNullable)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h) && drv->pSQLDescribeCol) {
        size_t acap = (szColName && cbColNameMax > 0) ? std::min<size_t>(static_cast<size_t>(cbColNameMax), 32767) : 0;
        char *abuf = acap ? static_cast<char *>(calloc(acap, 1)) : nullptr;
        if (acap && !abuf) return SQL_ERROR_;
        SQLSMALLINT alen = 0;
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        tt::UnwindUndo buf_undo(abuf, free);
        SQLRETURN rc = odbc_call_drv(drv->pSQLDescribeCol, drv_h, icol,
            acap ? reinterpret_cast<SQLCHAR *>(abuf) : nullptr,
            static_cast<SQLSMALLINT>(acap),
            &alen, pfSqlType, pcbColDef, pibScale, pfNullable);
        buf_undo.end();
        drv_undo.end();
        if (rc == SQL_SUCCESS_ || rc == SQL_SUCCESS_WITH_INFO_) {
            map_odbc2_sql_type(hstmt, pfSqlType);
            if (szColName && acap > 0) {
                size_t bound = (alen > 0) ? std::min<size_t>(static_cast<size_t>(alen), acap) : 0;
                size_t n = strnlen(abuf, bound);
                std::u16string w = a_to_u16(std::string(abuf, n));
                write_u16_buf_s16(szColName, cbColNameMax, w, pcbColName);
                if (alen >= static_cast<SQLSMALLINT>(acap) && pcbColName && tt_probe_write(pcbColName, sizeof(SQLSMALLINT))) {
                    (void)odbc_poke_val(pcbColName, alen);
                }
            } else if (pcbColName && tt_probe_write(pcbColName, sizeof(SQLSMALLINT))) {
                (void)odbc_poke_val(pcbColName, alen);
            }
        }
        free(abuf);
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLDescribeCol(SQLHSTMT hstmt, SQLUSMALLINT icol, SQLCHAR *szColName, SQLSMALLINT cbColNameMax, SQLSMALLINT *pcbColName, SQLSMALLINT *pfSqlType, SQLULEN *pcbColDef, SQLSMALLINT *pibScale, SQLSMALLINT *pfNullable)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h) && drv->pSQLDescribeCol) {
        SQLSMALLINT local_len = 0;
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLDescribeCol, drv_h, icol, szColName, cbColNameMax,
            pcbColName ? pcbColName : &local_len, pfSqlType, pcbColDef, pibScale, pfNullable);
        drv_undo.end();
        if (rc == SQL_SUCCESS_ || rc == SQL_SUCCESS_WITH_INFO_) map_odbc2_sql_type(hstmt, pfSqlType);
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLColAttributeW(SQLHSTMT hstmt, SQLUSMALLINT icol, SQLUSMALLINT field, SQLPOINTER charAttr, SQLSMALLINT bufLen, SQLSMALLINT *strLen, SQLLEN *numAttr)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        auto fn_w = drv->pSQLColAttributeW ? drv->pSQLColAttributeW : drv->pSQLColAttributesW;
        if (fn_w) {
            tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
            SQLRETURN rc = odbc_call_drv(fn_w, drv_h, icol, field, charAttr, bufLen, strLen, numAttr);
            drv_undo.end();
            return rc;
        }
        auto fn_a = drv->pSQLColAttribute ? drv->pSQLColAttribute : drv->pSQLColAttributes;
        if (!fn_a) return stmt_not_supported(hstmt);
        tt::CallRefs refs;
        bool is_str = odbc_col_attr_is_str(field);
        size_t acap = (is_str && charAttr && bufLen > 0) ? std::max<size_t>(1, static_cast<size_t>(bufLen) / 2) : 0;
        char *abuf = acap ? static_cast<char *>(calloc(acap, 1)) : nullptr;
        if (acap && !abuf) return SQL_ERROR_;
        if (abuf) refs.hold(abuf, free);
        SQLSMALLINT alen = 0;
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(fn_a, drv_h, icol, field,
            is_str ? static_cast<SQLPOINTER>(abuf) : charAttr,
            is_str ? static_cast<SQLSMALLINT>(acap) : bufLen,
            is_str ? &alen : strLen, numAttr);
        drv_undo.end();
        if (is_str && (rc == SQL_SUCCESS_ || rc == SQL_SUCCESS_WITH_INFO_)) {
            if (abuf && charAttr && bufLen > 0) {
                size_t bound = (alen > 0) ? std::min<size_t>(static_cast<size_t>(alen), acap) : 0;
                size_t n = strnlen(abuf, bound);
                std::u16string w = a_to_u16(std::string(abuf, n));
                SQLSMALLINT out_chars = 0;
                write_u16_buf_s16(static_cast<SQLWCHAR *>(charAttr), bufLen / 2, w, &out_chars);
                if (strLen && tt_probe_write(strLen, sizeof(SQLSMALLINT))) {
                    size_t req = (alen >= static_cast<SQLSMALLINT>(acap)) ? static_cast<size_t>(alen) : static_cast<size_t>(out_chars);
                    (void)odbc_poke_val(strLen, static_cast<SQLSMALLINT>(std::min<size_t>(req * 2, 32766)));
                }
            } else if (strLen && tt_probe_write(strLen, sizeof(SQLSMALLINT))) {
                (void)odbc_poke_val(strLen, static_cast<SQLSMALLINT>(std::min<size_t>(static_cast<size_t>(alen > 0 ? alen : 0) * 2, 32766)));
            }
        }
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLColAttribute(SQLHSTMT hstmt, SQLUSMALLINT icol, SQLUSMALLINT field, SQLPOINTER charAttr, SQLSMALLINT bufLen, SQLSMALLINT *strLen, SQLLEN *numAttr)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        auto fn_a = drv->pSQLColAttribute ? drv->pSQLColAttribute : drv->pSQLColAttributes;
        if (fn_a) {
            tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
            SQLRETURN rc = odbc_call_drv(fn_a, drv_h, icol, field, charAttr, bufLen, strLen, numAttr);
            drv_undo.end();
            return rc;
        }
        auto fn_w = drv->pSQLColAttributeW ? drv->pSQLColAttributeW : drv->pSQLColAttributesW;
        if (!fn_w) return stmt_not_supported(hstmt);
        tt::CallRefs refs;
        bool is_str = odbc_col_attr_is_str(field);
        size_t wchars = (is_str && charAttr && bufLen > 0) ? static_cast<size_t>(bufLen) : 0;
        SQLWCHAR *wbuf = wchars ? static_cast<SQLWCHAR *>(calloc(wchars, sizeof(SQLWCHAR))) : nullptr;
        if (wchars && !wbuf) return SQL_ERROR_;
        if (wbuf) refs.hold(wbuf, free);
        SQLSMALLINT wbytes = 0;
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(fn_w, drv_h, icol, field,
            is_str ? static_cast<SQLPOINTER>(wbuf) : charAttr,
            is_str ? static_cast<SQLSMALLINT>(std::min<size_t>(wchars * 2, 32766)) : bufLen,
            is_str ? &wbytes : strLen, numAttr);
        drv_undo.end();
        if (is_str && (rc == SQL_SUCCESS_ || rc == SQL_SUCCESS_WITH_INFO_)) {
            if (wbuf && charAttr && bufLen > 0) {
                size_t got = (wbytes > 0) ? std::min<size_t>(static_cast<size_t>(wbytes) / 2, wchars) : 0;
                size_t n = 0;
                while (n < got && wbuf[n]) n++;
                std::string a = u16_to_a(std::u16string(reinterpret_cast<const char16_t *>(wbuf), n));
                write_a_buf_s16(static_cast<SQLCHAR *>(charAttr), bufLen, a, strLen);
                if (wbytes > 0 && static_cast<size_t>(wbytes) / 2 >= wchars && strLen && tt_probe_write(strLen, sizeof(SQLSMALLINT)))
                    (void)odbc_poke_val(strLen, static_cast<SQLSMALLINT>(wbytes / 2));
            } else if (strLen && tt_probe_write(strLen, sizeof(SQLSMALLINT))) {
                (void)odbc_poke_val(strLen, static_cast<SQLSMALLINT>(wbytes > 0 ? wbytes / 2 : 0));
            }
        }
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLColAttributesW(SQLHSTMT hstmt, SQLUSMALLINT icol, SQLUSMALLINT fDescType, SQLPOINTER rgbDesc, SQLSMALLINT cbDescMax, SQLSMALLINT *pcbDesc, SQLLEN *pfDesc)
{
    return tt_SQLColAttributeW(hstmt, icol, fDescType, rgbDesc, cbDescMax, pcbDesc, pfDesc);
}
static WINAPI SQLRETURN tt_SQLColAttributes(SQLHSTMT hstmt, SQLUSMALLINT icol, SQLUSMALLINT fDescType, SQLPOINTER rgbDesc, SQLSMALLINT cbDescMax, SQLSMALLINT *pcbDesc, SQLLEN *pfDesc)
{
    return tt_SQLColAttribute(hstmt, icol, fDescType, rgbDesc, cbDescMax, pcbDesc, pfDesc);
}
static WINAPI SQLRETURN tt_SQLMoreResults(SQLHSTMT hstmt)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        if (!drv->pSQLMoreResults) return stmt_not_supported(hstmt);
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLMoreResults, drv_h);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLParamData(SQLHSTMT hstmt, SQLPOINTER *prgbValue)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        if (!drv->pSQLParamData) return stmt_not_supported(hstmt);
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLParamData, drv_h, prgbValue);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLPutData(SQLHSTMT hstmt, SQLPOINTER rgbValue, SQLLEN cbValue)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        if (!drv->pSQLPutData) return stmt_not_supported(hstmt);
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLPutData, drv_h, rgbValue, cbValue);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLParamOptions(SQLHSTMT hstmt, SQLULEN crow, SQLULEN *pirow)
{
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, hstmt);
    if (!st) return SQL_INVALID_HANDLE_;
    clear_diags(st);
    if (!odbc_set_int_attr(st->int_attrs, SQL_ATTR_PARAMSET_SIZE_, crow) ||
        !odbc_set_int_attr(st->int_attrs, SQL_ATTR_PARAMS_PROCESSED_PTR_, reinterpret_cast<uintptr_t>(pirow)))
        return push_diag(st, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
    return SQL_SUCCESS_;
}
static WINAPI SQLRETURN tt_SQLSetPos(SQLHSTMT hstmt, SQLSETPOSIROW irow, SQLUSMALLINT fOption, SQLUSMALLINT fLock)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        if (!drv->pSQLSetPos) return stmt_not_supported(hstmt);
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLSetPos, drv_h, irow, fOption, fLock);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLBulkOperations(SQLHSTMT hstmt, SQLSMALLINT Operation)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        if (!drv->pSQLBulkOperations) return stmt_not_supported(hstmt);
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLBulkOperations, drv_h, Operation);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLSetScrollOptions(SQLHSTMT hstmt, SQLUSMALLINT fConcurrency, SQLLEN crowKeyset, SQLUSMALLINT crowRowset)
{
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *st = find_handle_locked(SQL_HANDLE_STMT_, hstmt);
    if (!st) return SQL_INVALID_HANDLE_;
    clear_diags(st);
    if (!odbc_set_int_attr(st->int_attrs, SQL_ATTR_CONCURRENCY_, fConcurrency) ||
        !odbc_set_int_attr(st->int_attrs, SQL_ATTR_KEYSET_SIZE_, static_cast<uintptr_t>(crowKeyset)) ||
        !odbc_set_int_attr(st->int_attrs, SQL_ATTR_ROWSET_SIZE_, crowRowset))
        return push_diag(st, SQL_ERROR_, "HY001", 0, u"[Microsoft][ODBC Driver Manager] Memory allocation error");
    return SQL_SUCCESS_;
}

/* ---- Catalog Functions (A & W) ---- */
static WINAPI SQLRETURN tt_SQLGetTypeInfoW(SQLHSTMT hstmt, SQLSMALLINT fSqlType)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        auto fn = drv->pSQLGetTypeInfoW ? drv->pSQLGetTypeInfoW : drv->pSQLGetTypeInfo;
        if (!fn) return stmt_not_supported(hstmt);
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(fn, drv_h, fSqlType);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}
static WINAPI SQLRETURN tt_SQLGetTypeInfo(SQLHSTMT hstmt, SQLSMALLINT fSqlType)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (stmt_get_driver(hstmt, drv, drv_h)) {
        auto fn = drv->pSQLGetTypeInfo ? drv->pSQLGetTypeInfo : drv->pSQLGetTypeInfoW;
        if (!fn) return stmt_not_supported(hstmt);
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(fn, drv_h, fSqlType);
        drv_undo.end();
        return rc;
    }
    return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
}

template <typename FnW, typename FnA>
static SQLRETURN forward_cat4_w(SQLHSTMT hstmt, FnW OdbcDriver::*fw, FnA OdbcDriver::*fa,
                                SQLWCHAR *a, SQLSMALLINT al, SQLWCHAR *b, SQLSMALLINT bl,
                                SQLWCHAR *c, SQLSMALLINT cl, SQLWCHAR *d, SQLSMALLINT dl)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (!stmt_get_driver(hstmt, drv, drv_h))
        return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
    if (drv.get()->*fw) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv.get()->*fw, drv_h, a, al, b, bl, c, cl, d, dl);
        drv_undo.end();
        return rc;
    }
    if (!(drv.get()->*fa)) return stmt_not_supported(hstmt);
    tt::CallRefs refs;
    SQLCHAR *pa, *pb, *pc, *pd; SQLSMALLINT la, lb, lc, ld;
    if (!odbc_opt_w_to_a(refs, a, al, &pa, &la) || !odbc_opt_w_to_a(refs, b, bl, &pb, &lb) ||
        !odbc_opt_w_to_a(refs, c, cl, &pc, &lc) || !odbc_opt_w_to_a(refs, d, dl, &pd, &ld))
        return SQL_ERROR_;
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    SQLRETURN rc = odbc_call_drv(drv.get()->*fa, drv_h, pa, la, pb, lb, pc, lc, pd, ld);
    drv_undo.end();
    return rc;
}

template <typename FnW, typename FnA>
static SQLRETURN forward_cat4_a(SQLHSTMT hstmt, FnW OdbcDriver::*fw, FnA OdbcDriver::*fa,
                                SQLCHAR *a, SQLSMALLINT al, SQLCHAR *b, SQLSMALLINT bl,
                                SQLCHAR *c, SQLSMALLINT cl, SQLCHAR *d, SQLSMALLINT dl)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (!stmt_get_driver(hstmt, drv, drv_h))
        return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
    if (drv.get()->*fa) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv.get()->*fa, drv_h, a, al, b, bl, c, cl, d, dl);
        drv_undo.end();
        return rc;
    }
    if (!(drv.get()->*fw)) return stmt_not_supported(hstmt);
    tt::CallRefs refs;
    SQLWCHAR *pa, *pb, *pc, *pd; SQLSMALLINT la, lb, lc, ld;
    if (!odbc_opt_a_to_w(refs, a, al, &pa, &la) || !odbc_opt_a_to_w(refs, b, bl, &pb, &lb) ||
        !odbc_opt_a_to_w(refs, c, cl, &pc, &lc) || !odbc_opt_a_to_w(refs, d, dl, &pd, &ld))
        return SQL_ERROR_;
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    SQLRETURN rc = odbc_call_drv(drv.get()->*fw, drv_h, pa, la, pb, lb, pc, lc, pd, ld);
    drv_undo.end();
    return rc;
}

template <typename FnW, typename FnA>
static SQLRETURN forward_cat3_w(SQLHSTMT hstmt, FnW OdbcDriver::*fw, FnA OdbcDriver::*fa,
                                SQLWCHAR *a, SQLSMALLINT al, SQLWCHAR *b, SQLSMALLINT bl, SQLWCHAR *c, SQLSMALLINT cl)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (!stmt_get_driver(hstmt, drv, drv_h))
        return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
    if (drv.get()->*fw) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv.get()->*fw, drv_h, a, al, b, bl, c, cl);
        drv_undo.end();
        return rc;
    }
    if (!(drv.get()->*fa)) return stmt_not_supported(hstmt);
    tt::CallRefs refs;
    SQLCHAR *pa, *pb, *pc; SQLSMALLINT la, lb, lc;
    if (!odbc_opt_w_to_a(refs, a, al, &pa, &la) || !odbc_opt_w_to_a(refs, b, bl, &pb, &lb) ||
        !odbc_opt_w_to_a(refs, c, cl, &pc, &lc))
        return SQL_ERROR_;
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    SQLRETURN rc = odbc_call_drv(drv.get()->*fa, drv_h, pa, la, pb, lb, pc, lc);
    drv_undo.end();
    return rc;
}

template <typename FnW, typename FnA>
static SQLRETURN forward_cat3_a(SQLHSTMT hstmt, FnW OdbcDriver::*fw, FnA OdbcDriver::*fa,
                                SQLCHAR *a, SQLSMALLINT al, SQLCHAR *b, SQLSMALLINT bl, SQLCHAR *c, SQLSMALLINT cl)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (!stmt_get_driver(hstmt, drv, drv_h))
        return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
    if (drv.get()->*fa) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv.get()->*fa, drv_h, a, al, b, bl, c, cl);
        drv_undo.end();
        return rc;
    }
    if (!(drv.get()->*fw)) return stmt_not_supported(hstmt);
    tt::CallRefs refs;
    SQLWCHAR *pa, *pb, *pc; SQLSMALLINT la, lb, lc;
    if (!odbc_opt_a_to_w(refs, a, al, &pa, &la) || !odbc_opt_a_to_w(refs, b, bl, &pb, &lb) ||
        !odbc_opt_a_to_w(refs, c, cl, &pc, &lc))
        return SQL_ERROR_;
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    SQLRETURN rc = odbc_call_drv(drv.get()->*fw, drv_h, pa, la, pb, lb, pc, lc);
    drv_undo.end();
    return rc;
}

static WINAPI SQLRETURN tt_SQLTablesW(SQLHSTMT hstmt, SQLWCHAR *cat, SQLSMALLINT catL, SQLWCHAR *sch, SQLSMALLINT schL, SQLWCHAR *tbl, SQLSMALLINT tblL, SQLWCHAR *typ, SQLSMALLINT typL)
{ return forward_cat4_w(hstmt, &OdbcDriver::pSQLTablesW, &OdbcDriver::pSQLTables, cat, catL, sch, schL, tbl, tblL, typ, typL); }
static WINAPI SQLRETURN tt_SQLTables(SQLHSTMT hstmt, SQLCHAR *cat, SQLSMALLINT catL, SQLCHAR *sch, SQLSMALLINT schL, SQLCHAR *tbl, SQLSMALLINT tblL, SQLCHAR *typ, SQLSMALLINT typL)
{ return forward_cat4_a(hstmt, &OdbcDriver::pSQLTablesW, &OdbcDriver::pSQLTables, cat, catL, sch, schL, tbl, tblL, typ, typL); }
static WINAPI SQLRETURN tt_SQLColumnsW(SQLHSTMT hstmt, SQLWCHAR *cat, SQLSMALLINT catL, SQLWCHAR *sch, SQLSMALLINT schL, SQLWCHAR *tbl, SQLSMALLINT tblL, SQLWCHAR *col, SQLSMALLINT colL)
{ return forward_cat4_w(hstmt, &OdbcDriver::pSQLColumnsW, &OdbcDriver::pSQLColumns, cat, catL, sch, schL, tbl, tblL, col, colL); }
static WINAPI SQLRETURN tt_SQLColumns(SQLHSTMT hstmt, SQLCHAR *cat, SQLSMALLINT catL, SQLCHAR *sch, SQLSMALLINT schL, SQLCHAR *tbl, SQLSMALLINT tblL, SQLCHAR *col, SQLSMALLINT colL)
{ return forward_cat4_a(hstmt, &OdbcDriver::pSQLColumnsW, &OdbcDriver::pSQLColumns, cat, catL, sch, schL, tbl, tblL, col, colL); }
static WINAPI SQLRETURN tt_SQLColumnPrivilegesW(SQLHSTMT hstmt, SQLWCHAR *cat, SQLSMALLINT catL, SQLWCHAR *sch, SQLSMALLINT schL, SQLWCHAR *tbl, SQLSMALLINT tblL, SQLWCHAR *col, SQLSMALLINT colL)
{ return forward_cat4_w(hstmt, &OdbcDriver::pSQLColumnPrivilegesW, &OdbcDriver::pSQLColumnPrivileges, cat, catL, sch, schL, tbl, tblL, col, colL); }
static WINAPI SQLRETURN tt_SQLColumnPrivileges(SQLHSTMT hstmt, SQLCHAR *cat, SQLSMALLINT catL, SQLCHAR *sch, SQLSMALLINT schL, SQLCHAR *tbl, SQLSMALLINT tblL, SQLCHAR *col, SQLSMALLINT colL)
{ return forward_cat4_a(hstmt, &OdbcDriver::pSQLColumnPrivilegesW, &OdbcDriver::pSQLColumnPrivileges, cat, catL, sch, schL, tbl, tblL, col, colL); }
static WINAPI SQLRETURN tt_SQLSpecialColumnsW(SQLHSTMT hstmt, SQLUSMALLINT idType, SQLWCHAR *cat, SQLSMALLINT catL, SQLWCHAR *sch, SQLSMALLINT schL, SQLWCHAR *tbl, SQLSMALLINT tblL, SQLUSMALLINT scope, SQLUSMALLINT nullable)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (!stmt_get_driver(hstmt, drv, drv_h))
        return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
    if (drv->pSQLSpecialColumnsW) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLSpecialColumnsW, drv_h, idType, cat, catL, sch, schL, tbl, tblL, scope, nullable);
        drv_undo.end();
        return rc;
    }
    if (!drv->pSQLSpecialColumns) return stmt_not_supported(hstmt);
    tt::CallRefs refs;
    SQLCHAR *pa, *pb, *pc; SQLSMALLINT la, lb, lc;
    if (!odbc_opt_w_to_a(refs, cat, catL, &pa, &la) || !odbc_opt_w_to_a(refs, sch, schL, &pb, &lb) || !odbc_opt_w_to_a(refs, tbl, tblL, &pc, &lc))
        return SQL_ERROR_;
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    SQLRETURN rc = odbc_call_drv(drv->pSQLSpecialColumns, drv_h, idType, pa, la, pb, lb, pc, lc, scope, nullable);
    drv_undo.end();
    return rc;
}
static WINAPI SQLRETURN tt_SQLSpecialColumns(SQLHSTMT hstmt, SQLUSMALLINT idType, SQLCHAR *cat, SQLSMALLINT catL, SQLCHAR *sch, SQLSMALLINT schL, SQLCHAR *tbl, SQLSMALLINT tblL, SQLUSMALLINT scope, SQLUSMALLINT nullable)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (!stmt_get_driver(hstmt, drv, drv_h))
        return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
    if (drv->pSQLSpecialColumns) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLSpecialColumns, drv_h, idType, cat, catL, sch, schL, tbl, tblL, scope, nullable);
        drv_undo.end();
        return rc;
    }
    if (!drv->pSQLSpecialColumnsW) return stmt_not_supported(hstmt);
    tt::CallRefs refs;
    SQLWCHAR *pa, *pb, *pc; SQLSMALLINT la, lb, lc;
    if (!odbc_opt_a_to_w(refs, cat, catL, &pa, &la) || !odbc_opt_a_to_w(refs, sch, schL, &pb, &lb) || !odbc_opt_a_to_w(refs, tbl, tblL, &pc, &lc))
        return SQL_ERROR_;
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    SQLRETURN rc = odbc_call_drv(drv->pSQLSpecialColumnsW, drv_h, idType, pa, la, pb, lb, pc, lc, scope, nullable);
    drv_undo.end();
    return rc;
}
static WINAPI SQLRETURN tt_SQLStatisticsW(SQLHSTMT hstmt, SQLWCHAR *cat, SQLSMALLINT catL, SQLWCHAR *sch, SQLSMALLINT schL, SQLWCHAR *tbl, SQLSMALLINT tblL, SQLUSMALLINT unique, SQLUSMALLINT reserved)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (!stmt_get_driver(hstmt, drv, drv_h))
        return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
    if (drv->pSQLStatisticsW) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLStatisticsW, drv_h, cat, catL, sch, schL, tbl, tblL, unique, reserved);
        drv_undo.end();
        return rc;
    }
    if (!drv->pSQLStatistics) return stmt_not_supported(hstmt);
    tt::CallRefs refs;
    SQLCHAR *pa, *pb, *pc; SQLSMALLINT la, lb, lc;
    if (!odbc_opt_w_to_a(refs, cat, catL, &pa, &la) || !odbc_opt_w_to_a(refs, sch, schL, &pb, &lb) || !odbc_opt_w_to_a(refs, tbl, tblL, &pc, &lc))
        return SQL_ERROR_;
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    SQLRETURN rc = odbc_call_drv(drv->pSQLStatistics, drv_h, pa, la, pb, lb, pc, lc, unique, reserved);
    drv_undo.end();
    return rc;
}
static WINAPI SQLRETURN tt_SQLStatistics(SQLHSTMT hstmt, SQLCHAR *cat, SQLSMALLINT catL, SQLCHAR *sch, SQLSMALLINT schL, SQLCHAR *tbl, SQLSMALLINT tblL, SQLUSMALLINT unique, SQLUSMALLINT reserved)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (!stmt_get_driver(hstmt, drv, drv_h))
        return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
    if (drv->pSQLStatistics) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLStatistics, drv_h, cat, catL, sch, schL, tbl, tblL, unique, reserved);
        drv_undo.end();
        return rc;
    }
    if (!drv->pSQLStatisticsW) return stmt_not_supported(hstmt);
    tt::CallRefs refs;
    SQLWCHAR *pa, *pb, *pc; SQLSMALLINT la, lb, lc;
    if (!odbc_opt_a_to_w(refs, cat, catL, &pa, &la) || !odbc_opt_a_to_w(refs, sch, schL, &pb, &lb) || !odbc_opt_a_to_w(refs, tbl, tblL, &pc, &lc))
        return SQL_ERROR_;
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    SQLRETURN rc = odbc_call_drv(drv->pSQLStatisticsW, drv_h, pa, la, pb, lb, pc, lc, unique, reserved);
    drv_undo.end();
    return rc;
}
static WINAPI SQLRETURN tt_SQLPrimaryKeysW(SQLHSTMT hstmt, SQLWCHAR *cat, SQLSMALLINT catL, SQLWCHAR *sch, SQLSMALLINT schL, SQLWCHAR *tbl, SQLSMALLINT tblL)
{ return forward_cat3_w(hstmt, &OdbcDriver::pSQLPrimaryKeysW, &OdbcDriver::pSQLPrimaryKeys, cat, catL, sch, schL, tbl, tblL); }
static WINAPI SQLRETURN tt_SQLPrimaryKeys(SQLHSTMT hstmt, SQLCHAR *cat, SQLSMALLINT catL, SQLCHAR *sch, SQLSMALLINT schL, SQLCHAR *tbl, SQLSMALLINT tblL)
{ return forward_cat3_a(hstmt, &OdbcDriver::pSQLPrimaryKeysW, &OdbcDriver::pSQLPrimaryKeys, cat, catL, sch, schL, tbl, tblL); }
static WINAPI SQLRETURN tt_SQLForeignKeysW(
    SQLHSTMT hstmt, SQLWCHAR *pkCat, SQLSMALLINT pkCatL, SQLWCHAR *pkSch, SQLSMALLINT pkSchL, SQLWCHAR *pkTbl, SQLSMALLINT pkTblL,
    SQLWCHAR *fkCat, SQLSMALLINT fkCatL, SQLWCHAR *fkSch, SQLSMALLINT fkSchL, SQLWCHAR *fkTbl, SQLSMALLINT fkTblL)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (!stmt_get_driver(hstmt, drv, drv_h))
        return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
    if (drv->pSQLForeignKeysW) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLForeignKeysW, drv_h, pkCat, pkCatL, pkSch, pkSchL, pkTbl, pkTblL, fkCat, fkCatL, fkSch, fkSchL, fkTbl, fkTblL);
        drv_undo.end();
        return rc;
    }
    if (!drv->pSQLForeignKeys) return stmt_not_supported(hstmt);
    tt::CallRefs refs;
    SQLCHAR *p1, *p2, *p3, *p4, *p5, *p6; SQLSMALLINT l1, l2, l3, l4, l5, l6;
    if (!odbc_opt_w_to_a(refs, pkCat, pkCatL, &p1, &l1) || !odbc_opt_w_to_a(refs, pkSch, pkSchL, &p2, &l2) ||
        !odbc_opt_w_to_a(refs, pkTbl, pkTblL, &p3, &l3) || !odbc_opt_w_to_a(refs, fkCat, fkCatL, &p4, &l4) ||
        !odbc_opt_w_to_a(refs, fkSch, fkSchL, &p5, &l5) || !odbc_opt_w_to_a(refs, fkTbl, fkTblL, &p6, &l6))
        return SQL_ERROR_;
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    SQLRETURN rc = odbc_call_drv(drv->pSQLForeignKeys, drv_h, p1, l1, p2, l2, p3, l3, p4, l4, p5, l5, p6, l6);
    drv_undo.end();
    return rc;
}
static WINAPI SQLRETURN tt_SQLForeignKeys(
    SQLHSTMT hstmt, SQLCHAR *pkCat, SQLSMALLINT pkCatL, SQLCHAR *pkSch, SQLSMALLINT pkSchL, SQLCHAR *pkTbl, SQLSMALLINT pkTblL,
    SQLCHAR *fkCat, SQLSMALLINT fkCatL, SQLCHAR *fkSch, SQLSMALLINT fkSchL, SQLCHAR *fkTbl, SQLSMALLINT fkTblL)
{
    OdbcDriverRef drv; SQLHANDLE drv_h = nullptr;
    if (!stmt_get_driver(hstmt, drv, drv_h))
        return stmt_require_connected_or_err(hstmt, "HY010", u"[Microsoft][ODBC Driver Manager] Function sequence error");
    if (drv->pSQLForeignKeys) {
        tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
        SQLRETURN rc = odbc_call_drv(drv->pSQLForeignKeys, drv_h, pkCat, pkCatL, pkSch, pkSchL, pkTbl, pkTblL, fkCat, fkCatL, fkSch, fkSchL, fkTbl, fkTblL);
        drv_undo.end();
        return rc;
    }
    if (!drv->pSQLForeignKeysW) return stmt_not_supported(hstmt);
    tt::CallRefs refs;
    SQLWCHAR *p1, *p2, *p3, *p4, *p5, *p6; SQLSMALLINT l1, l2, l3, l4, l5, l6;
    if (!odbc_opt_a_to_w(refs, pkCat, pkCatL, &p1, &l1) || !odbc_opt_a_to_w(refs, pkSch, pkSchL, &p2, &l2) ||
        !odbc_opt_a_to_w(refs, pkTbl, pkTblL, &p3, &l3) || !odbc_opt_a_to_w(refs, fkCat, fkCatL, &p4, &l4) ||
        !odbc_opt_a_to_w(refs, fkSch, fkSchL, &p5, &l5) || !odbc_opt_a_to_w(refs, fkTbl, fkTblL, &p6, &l6))
        return SQL_ERROR_;
    tt::UnwindUndo drv_undo(drv.get(), odbc_drv_release_raw);
    SQLRETURN rc = odbc_call_drv(drv->pSQLForeignKeysW, drv_h, p1, l1, p2, l2, p3, l3, p4, l4, p5, l5, p6, l6);
    drv_undo.end();
    return rc;
}
static WINAPI SQLRETURN tt_SQLProceduresW(SQLHSTMT hstmt, SQLWCHAR *cat, SQLSMALLINT catL, SQLWCHAR *sch, SQLSMALLINT schL, SQLWCHAR *proc, SQLSMALLINT procL)
{ return forward_cat3_w(hstmt, &OdbcDriver::pSQLProceduresW, &OdbcDriver::pSQLProcedures, cat, catL, sch, schL, proc, procL); }
static WINAPI SQLRETURN tt_SQLProcedures(SQLHSTMT hstmt, SQLCHAR *cat, SQLSMALLINT catL, SQLCHAR *sch, SQLSMALLINT schL, SQLCHAR *proc, SQLSMALLINT procL)
{ return forward_cat3_a(hstmt, &OdbcDriver::pSQLProceduresW, &OdbcDriver::pSQLProcedures, cat, catL, sch, schL, proc, procL); }
static WINAPI SQLRETURN tt_SQLProcedureColumnsW(SQLHSTMT hstmt, SQLWCHAR *cat, SQLSMALLINT catL, SQLWCHAR *sch, SQLSMALLINT schL, SQLWCHAR *proc, SQLSMALLINT procL, SQLWCHAR *col, SQLSMALLINT colL)
{ return forward_cat4_w(hstmt, &OdbcDriver::pSQLProcedureColumnsW, &OdbcDriver::pSQLProcedureColumns, cat, catL, sch, schL, proc, procL, col, colL); }
static WINAPI SQLRETURN tt_SQLProcedureColumns(SQLHSTMT hstmt, SQLCHAR *cat, SQLSMALLINT catL, SQLCHAR *sch, SQLSMALLINT schL, SQLCHAR *proc, SQLSMALLINT procL, SQLCHAR *col, SQLSMALLINT colL)
{ return forward_cat4_a(hstmt, &OdbcDriver::pSQLProcedureColumnsW, &OdbcDriver::pSQLProcedureColumns, cat, catL, sch, schL, proc, procL, col, colL); }
static WINAPI SQLRETURN tt_SQLTablePrivilegesW(SQLHSTMT hstmt, SQLWCHAR *cat, SQLSMALLINT catL, SQLWCHAR *sch, SQLSMALLINT schL, SQLWCHAR *tbl, SQLSMALLINT tblL)
{ return forward_cat3_w(hstmt, &OdbcDriver::pSQLTablePrivilegesW, &OdbcDriver::pSQLTablePrivileges, cat, catL, sch, schL, tbl, tblL); }
static WINAPI SQLRETURN tt_SQLTablePrivileges(SQLHSTMT hstmt, SQLCHAR *cat, SQLSMALLINT catL, SQLCHAR *sch, SQLSMALLINT schL, SQLCHAR *tbl, SQLSMALLINT tblL)
{ return forward_cat3_a(hstmt, &OdbcDriver::pSQLTablePrivilegesW, &OdbcDriver::pSQLTablePrivileges, cat, catL, sch, schL, tbl, tblL); }

/* ==========================================================================
 * PART 2: odbccp32.dll (52 REAL-Wine exports)
 * ========================================================================== */
namespace {

struct InstError {
    DWORD code;
    std::u16string msg;
};

pthread_mutex_t g_inst_mutex = PTHREAD_MUTEX_INITIALIZER;
UWORD g_config_mode = ODBC_BOTH_DSN_;
std::vector<InstError> g_inst_errors;

static void inst_clear_errors()
{
    tt::SysvScopedLock lk(g_inst_mutex);
    g_inst_errors.clear();
}

static void inst_push_error(DWORD code, const std::u16string &msg)
{
    std::u16string cp;
    if (!tt::try_str_reserve(cp, msg.size())) return;
    cp.assign(msg);
    tt::SysvScopedLock lk(g_inst_mutex);
    if (g_inst_errors.size() < 8 && tt::try_vec_grow(g_inst_errors, g_inst_errors.size() + 1u)) {
        g_inst_errors.push_back({ code, std::move(cp) });
    }
}

static UWORD inst_get_config_mode()
{
    tt::SysvScopedLock lk(g_inst_mutex);
    return g_config_mode;
}

static void inst_set_config_mode(UWORD mode)
{
    tt::SysvScopedLock lk(g_inst_mutex);
    g_config_mode = mode;
}

static bool valid_dsn_u16(const std::u16string &dsn)
{
    if (dsn.empty() || dsn.size() > SQL_MAX_DSN_LENGTH_) return false;
    static const char16_t kBad[] = u"[]{}(),;?*=!@\\";
    for (char16_t c : dsn) {
        for (size_t i = 0; kBad[i]; ++i) {
            if (c == kBad[i]) return false;
        }
    }
    return true;
}

static bool write_driver_or_translator_reg(
    const char16_t *group_key, const std::vector<std::u16string> &items,
    const std::u16string &path_in, std::u16string &out_path, DWORD *out_usage)
{
    if (items.empty() || items[0].empty()) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid parameter string");
        return false;
    }
    const std::u16string &name = items[0];
    out_path = path_in.empty() ? get_sysdir_u16() : path_in;

    HKEY h_root = nullptr;
    if (reg_create_w(HKEY_LOCAL_MACHINE_, u"SOFTWARE\\ODBC\\ODBCINST.INI", KEY_ALL_ACCESS_, &h_root) != ERROR_SUCCESS) {
        inst_push_error(ODBC_ERROR_WRITING_SYSINFO_FAILED_, u"Failed to write system info");
        return false;
    }

    HKEY h_group = nullptr;
    if (reg_create_w(h_root, group_key, KEY_ALL_ACCESS_, &h_group) == ERROR_SUCCESS) {
        reg_set_sz_w(h_group, name.c_str(), u"Installed");
        reg_close(h_group);
    }

    HKEY h_drv = nullptr;
    if (reg_create_w(h_root, name.c_str(), KEY_ALL_ACCESS_, &h_drv) != ERROR_SUCCESS) {
        reg_close(h_root);
        inst_push_error(ODBC_ERROR_WRITING_SYSINFO_FAILED_, u"Failed to create driver key");
        return false;
    }

    DWORD usage = 0;
    reg_query_dword_w(h_drv, u"UsageCount", usage);

    for (size_t i = 1; i < items.size(); ++i) {
        size_t eq = items[i].find(u'=');
        if (eq == std::u16string::npos || eq == 0) continue;
        std::u16string k = items[i].substr(0, eq);
        std::u16string v = items[i].substr(eq + 1);
        if (u16_ieq(k, u"Driver") || u16_ieq(k, u"Setup") || u16_ieq(k, u"Translator")) {
            bool has_sep = (v.find(u'\\') != std::u16string::npos || v.find(u'/') != std::u16string::npos || v.find(u':') != std::u16string::npos);
            if (!has_sep && !v.empty()) {
                std::u16string full = out_path;
                if (!full.empty() && full.back() != u'\\') full.push_back(u'\\');
                full += v;
                v = std::move(full);
            }
        }
        reg_set_sz_w(h_drv, k.c_str(), v);
    }

    ++usage;
    reg_set_dword_w(h_drv, u"UsageCount", usage);
    if (out_usage && tt_mem_writable(out_usage, sizeof(DWORD))) (void)odbc_poke_val(out_usage, usage);

    reg_close(h_drv);
    reg_close(h_root);
    return true;
}

static bool remove_driver_or_translator_reg(const char16_t *group_key, const std::u16string &name, DWORD *out_usage, bool fail_if_missing)
{
    if (name.empty()) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid parameter string");
        return false;
    }
    HKEY h_root = nullptr;
    if (reg_open_w(HKEY_LOCAL_MACHINE_, u"SOFTWARE\\ODBC\\ODBCINST.INI", KEY_ALL_ACCESS_, &h_root) != ERROR_SUCCESS) {
        if (fail_if_missing) {
            inst_push_error(ODBC_ERROR_COMPONENT_NOT_FOUND_, u"Component not found");
            return false;
        }
        if (out_usage && tt_mem_writable(out_usage, sizeof(DWORD))) (void)odbc_poke_val(out_usage, static_cast<DWORD>(0));
        return true;
    }

    DWORD usage = 1;
    HKEY h_drv = nullptr;
    bool existed = (reg_open_w(h_root, name.c_str(), KEY_ALL_ACCESS_, &h_drv) == ERROR_SUCCESS);
    if (existed) {
        reg_query_dword_w(h_drv, u"UsageCount", usage);
        if (usage > 1) {
            DWORD next = usage - 1;
            reg_set_dword_w(h_drv, u"UsageCount", next);
        }
        reg_close(h_drv);
    }

    if (usage > 0) --usage;
    bool ok = true;
    if (usage == 0) {
        LONG r1 = reg_delete_tree_w(h_root, name.c_str());
        if (fail_if_missing && !existed && r1 != ERROR_SUCCESS) {
            inst_push_error(ODBC_ERROR_COMPONENT_NOT_FOUND_, u"Component not found");
            ok = false;
        }
        HKEY h_group = nullptr;
        if (reg_open_w(h_root, group_key, KEY_ALL_ACCESS_, &h_group) == ERROR_SUCCESS) {
            reg_delete_value_w(h_group, name.c_str());
            reg_close(h_group);
        }
    }
    reg_close(h_root);
    if (ok && out_usage && tt_mem_writable(out_usage, sizeof(DWORD))) (void)odbc_poke_val(out_usage, usage);
    return ok;
}

static HKEY open_private_profile_section(HKEY root, const std::u16string &filename, const std::u16string &section, DWORD access, bool create)
{
    std::u16string path = u"SOFTWARE\\ODBC\\" + filename;
    if (!section.empty()) { path.push_back(u'\\'); path += section; }
    HKEY hk = nullptr;
    LONG rc = create ? reg_create_w(root, path.c_str(), access, &hk) : reg_open_w(root, path.c_str(), access, &hk);
    return rc == ERROR_SUCCESS ? hk : nullptr;
}

} /* anonymous namespace */

static WINAPI BOOL tt_ODBCCPlApplet(LONG i, LONG j, void *p1, void *p2)
{
    (void)i; (void)p1; (void)p2;
    inst_clear_errors();
    if (j == 1 /* CPL_INIT */) return TRUE;
    return FALSE;
}

static WINAPI BOOL tt_SQLValidDSNW(LPCWSTR lpszDSN)
{
    inst_clear_errors();
    std::u16string dsn;
    if (!lpszDSN || !read_guest_wstr(lpszDSN, SQL_NTS_, dsn)) return FALSE;
    return valid_dsn_u16(dsn) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SQLValidDSN(LPCSTR lpszDSN)
{
    inst_clear_errors();
    std::string dsn;
    if (!lpszDSN || !read_guest_astr(lpszDSN, SQL_NTS_, dsn)) return FALSE;
    return valid_dsn_u16(a_to_u16(dsn)) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SQLGetConfigMode(UWORD *pwConfigMode)
{
    inst_clear_errors();
    if (pwConfigMode) {
        if (!tt_probe_write(pwConfigMode, sizeof(UWORD)) || !odbc_poke_val(pwConfigMode, inst_get_config_mode())) {
            inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid pointer");
            return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SQLSetConfigMode(UWORD wConfigMode)
{
    inst_clear_errors();
    if (wConfigMode > ODBC_SYSTEM_DSN_) {
        inst_push_error(ODBC_ERROR_INVALID_PARAM_SEQUENCE_, u"Invalid parameter sequence");
        return FALSE;
    }
    inst_set_config_mode(wConfigMode);
    return TRUE;
}

static WINAPI SQLRETURN tt_SQLInstallerErrorW(WORD iError, DWORD *pfErrorCode, LPWSTR lpszErrorMsg, WORD cbErrorMsgMax, WORD *pcbErrorMsg)
{
    if (iError == 0) return SQL_ERROR_;
    if (iError > 8) return SQL_NO_DATA_;
    InstError rec{};
    bool found = false;
    {
        tt::SysvScopedLock lk(g_inst_mutex);
        if (iError <= g_inst_errors.size()) {
            rec = g_inst_errors[iError - 1];
            found = true;
        }
    }
    if (!found) {
        if (pcbErrorMsg && tt_probe_write(pcbErrorMsg, sizeof(WORD))) (void)odbc_poke_val(pcbErrorMsg, static_cast<WORD>(0));
        if (lpszErrorMsg && cbErrorMsgMax > 0 && tt_probe_write(lpszErrorMsg, sizeof(WCHAR))) (void)odbc_poke_val(lpszErrorMsg, static_cast<WCHAR>(0));
        return SQL_NO_DATA_;
    }
    if (pfErrorCode && tt_probe_write(pfErrorCode, sizeof(DWORD))) (void)odbc_poke_val(pfErrorCode, rec.code);
    WORD len = static_cast<WORD>(std::min<size_t>(rec.msg.size(), 65534));
    if (pcbErrorMsg && tt_probe_write(pcbErrorMsg, sizeof(WORD))) (void)odbc_poke_val(pcbErrorMsg, len);

    bool truncated = false;
    if (!lpszErrorMsg || cbErrorMsgMax == 0) {
        truncated = true;
    } else if (tt_probe_write(lpszErrorMsg, static_cast<size_t>(cbErrorMsgMax) * sizeof(WCHAR))) {
        size_t copy = std::min<size_t>(len, static_cast<size_t>(cbErrorMsgMax - 1));
        WCHAR nul = 0;
        if ((!copy || tt_poke_copy(lpszErrorMsg, rec.msg.data(), copy * sizeof(WCHAR))) &&
            tt_poke_copy(lpszErrorMsg + copy, &nul, sizeof(nul))) {
            if (len >= cbErrorMsgMax) truncated = true;
        }
    }
    return truncated ? SQL_SUCCESS_WITH_INFO_ : SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLInstallerError(WORD iError, DWORD *pfErrorCode, LPSTR lpszErrorMsg, WORD cbErrorMsgMax, WORD *pcbErrorMsg)
{
    if (iError == 0) return SQL_ERROR_;
    if (iError > 8) return SQL_NO_DATA_;
    InstError rec{};
    bool found = false;
    {
        tt::SysvScopedLock lk(g_inst_mutex);
        if (iError <= g_inst_errors.size()) {
            rec = g_inst_errors[iError - 1];
            found = true;
        }
    }
    if (!found) {
        if (pcbErrorMsg && tt_probe_write(pcbErrorMsg, sizeof(WORD))) (void)odbc_poke_val(pcbErrorMsg, static_cast<WORD>(0));
        if (lpszErrorMsg && cbErrorMsgMax > 0 && tt_probe_write(lpszErrorMsg, 1)) (void)odbc_poke_val(lpszErrorMsg, static_cast<char>(0));
        return SQL_NO_DATA_;
    }
    if (pfErrorCode && tt_probe_write(pfErrorCode, sizeof(DWORD))) (void)odbc_poke_val(pfErrorCode, rec.code);
    std::string a = u16_to_a(rec.msg);
    WORD len = static_cast<WORD>(std::min<size_t>(a.size(), 65534));
    if (pcbErrorMsg && tt_probe_write(pcbErrorMsg, sizeof(WORD))) (void)odbc_poke_val(pcbErrorMsg, len);

    bool truncated = false;
    if (!lpszErrorMsg || cbErrorMsgMax == 0) {
        truncated = true;
    } else if (tt_probe_write(lpszErrorMsg, cbErrorMsgMax)) {
        size_t copy = std::min<size_t>(len, static_cast<size_t>(cbErrorMsgMax - 1));
        char nul = 0;
        if ((!copy || tt_poke_copy(lpszErrorMsg, a.data(), copy)) &&
            tt_poke_copy(lpszErrorMsg + copy, &nul, 1)) {
            if (len >= cbErrorMsgMax) truncated = true;
        }
    }
    return truncated ? SQL_SUCCESS_WITH_INFO_ : SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLPostInstallerErrorW(DWORD fErrorCode, LPCWSTR szErrorMsg)
{
    if (fErrorCode == 0 || fErrorCode > 0xFFFFu || !szErrorMsg) return SQL_ERROR_;
    std::u16string msg;
    if (!read_guest_wstr(szErrorMsg, SQL_NTS_, msg) || msg.empty()) return SQL_ERROR_;
    inst_push_error(fErrorCode, msg);
    return SQL_SUCCESS_;
}

static WINAPI SQLRETURN tt_SQLPostInstallerError(DWORD fErrorCode, LPCSTR szErrorMsg)
{
    if (fErrorCode == 0 || fErrorCode > 0xFFFFu || !szErrorMsg) return SQL_ERROR_;
    std::string msg;
    if (!read_guest_astr(szErrorMsg, SQL_NTS_, msg) || msg.empty()) return SQL_ERROR_;
    inst_push_error(fErrorCode, a_to_u16(msg));
    return SQL_SUCCESS_;
}

static WINAPI BOOL tt_SQLWriteDSNToIniW(LPCWSTR lpszDSN, LPCWSTR lpszDriver)
{
    inst_clear_errors();
    std::u16string dsn, drv;
    if (!lpszDSN || !read_guest_wstr(lpszDSN, SQL_NTS_, dsn) || !valid_dsn_u16(dsn)) {
        inst_push_error(ODBC_ERROR_INVALID_DSN_, u"Invalid DSN");
        return FALSE;
    }
    if (lpszDriver && !read_guest_wstr(lpszDriver, SQL_NTS_, drv)) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid driver string");
        return FALSE;
    }

    std::u16string drv_file;
    if (!drv.empty()) {
        HKEY hk = nullptr;
        std::u16string path = u"SOFTWARE\\ODBC\\ODBCINST.INI\\" + drv;
        if (reg_open_w(HKEY_LOCAL_MACHINE_, path.c_str(), KEY_READ_, &hk) == ERROR_SUCCESS) {
            reg_query_sz_w(hk, u"Driver", drv_file);
            reg_close(hk);
        }
        if (drv_file.empty() && u16_ieq(drv, u"SQL Server")) {
            drv_file = u"C:\\Windows\\System32\\SQLSRV32.dll";
        }
    }

    UWORD mode = inst_get_config_mode();
    HKEY root = HKEY_CURRENT_USER_;
    if (mode == ODBC_SYSTEM_DSN_) {
        root = HKEY_LOCAL_MACHINE_;
    } else if (mode == ODBC_BOTH_DSN_) {
        std::u16string check = u"SOFTWARE\\ODBC\\ODBC.INI\\" + dsn;
        HKEY existing = nullptr;
        if (reg_open_w(HKEY_LOCAL_MACHINE_, check.c_str(), KEY_READ_, &existing) == ERROR_SUCCESS) {
            root = HKEY_LOCAL_MACHINE_;
            reg_close(existing);
        }
    }

    HKEY h_ini = nullptr;
    if (reg_create_w(root, u"SOFTWARE\\ODBC\\ODBC.INI", KEY_ALL_ACCESS_, &h_ini) != ERROR_SUCCESS) {
        inst_push_error(ODBC_ERROR_REQUEST_FAILED_, u"Request failed");
        return FALSE;
    }

    HKEY h_ds = nullptr;
    LONG rc = reg_create_w(h_ini, u"ODBC Data Sources", KEY_ALL_ACCESS_, &h_ds);
    if (rc == ERROR_SUCCESS) {
        reg_set_sz_w(h_ds, dsn.c_str(), drv);
        reg_close(h_ds);

        reg_delete_tree_w(h_ini, dsn.c_str());
        HKEY h_entry = nullptr;
        rc = reg_create_w(h_ini, dsn.c_str(), KEY_ALL_ACCESS_, &h_entry);
        if (rc == ERROR_SUCCESS) {
            reg_set_sz_w(h_entry, u"Driver", drv_file);
            reg_close(h_entry);
        }
    }
    reg_close(h_ini);
    if (rc != ERROR_SUCCESS) {
        inst_push_error(ODBC_ERROR_REQUEST_FAILED_, u"Request failed");
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SQLWriteDSNToIni(LPCSTR lpszDSN, LPCSTR lpszDriver)
{
    inst_clear_errors();
    std::string dsn, drv;
    if (!lpszDSN || !read_guest_astr(lpszDSN, SQL_NTS_, dsn)) {
        inst_push_error(ODBC_ERROR_INVALID_DSN_, u"Invalid DSN");
        return FALSE;
    }
    if (lpszDriver && !read_guest_astr(lpszDriver, SQL_NTS_, drv)) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid driver string");
        return FALSE;
    }
    std::u16string wdsn = a_to_u16(dsn), wdrv = a_to_u16(drv);
    return tt_SQLWriteDSNToIniW(reinterpret_cast<LPCWSTR>(wdsn.c_str()),
        lpszDriver ? reinterpret_cast<LPCWSTR>(wdrv.c_str()) : nullptr);
}

static WINAPI BOOL tt_SQLRemoveDSNFromIniW(LPCWSTR lpszDSN)
{
    inst_clear_errors();
    std::u16string dsn;
    if (!lpszDSN || !read_guest_wstr(lpszDSN, SQL_NTS_, dsn) || !valid_dsn_u16(dsn)) {
        inst_push_error(ODBC_ERROR_INVALID_DSN_, u"Invalid DSN");
        return FALSE;
    }

    UWORD mode = inst_get_config_mode();
    HKEY root = HKEY_CURRENT_USER_;
    if (mode == ODBC_SYSTEM_DSN_) {
        root = HKEY_LOCAL_MACHINE_;
    } else if (mode == ODBC_BOTH_DSN_) {
        std::u16string check = u"SOFTWARE\\ODBC\\ODBC.INI\\" + dsn;
        HKEY existing = nullptr;
        if (reg_open_w(HKEY_CURRENT_USER_, check.c_str(), KEY_READ_, &existing) == ERROR_SUCCESS) {
            root = HKEY_CURRENT_USER_;
            reg_close(existing);
        } else {
            root = HKEY_LOCAL_MACHINE_;
        }
    }

    HKEY h_ds = nullptr;
    if (reg_open_w(root, u"SOFTWARE\\ODBC\\ODBC.INI\\ODBC Data Sources", KEY_ALL_ACCESS_, &h_ds) == ERROR_SUCCESS) {
        reg_delete_value_w(h_ds, dsn.c_str());
        reg_close(h_ds);
    }
    HKEY h_ini = nullptr;
    if (reg_open_w(root, u"SOFTWARE\\ODBC\\ODBC.INI", KEY_ALL_ACCESS_, &h_ini) == ERROR_SUCCESS) {
        reg_delete_tree_w(h_ini, dsn.c_str());
        reg_close(h_ini);
    }
    return TRUE;
}

static WINAPI BOOL tt_SQLRemoveDSNFromIni(LPCSTR lpszDSN)
{
    inst_clear_errors();
    std::string dsn;
    if (!lpszDSN || !read_guest_astr(lpszDSN, SQL_NTS_, dsn)) {
        inst_push_error(ODBC_ERROR_INVALID_DSN_, u"Invalid DSN");
        return FALSE;
    }
    std::u16string wdsn = a_to_u16(dsn);
    return tt_SQLRemoveDSNFromIniW(reinterpret_cast<LPCWSTR>(wdsn.c_str()));
}

static WINAPI BOOL tt_SQLWritePrivateProfileStringW(LPCWSTR lpszSection, LPCWSTR lpszEntry, LPCWSTR lpszString, LPCWSTR lpszFilename)
{
    inst_clear_errors();
    std::u16string sect, entry, val, file;
    if (!lpszFilename || !lpszSection || !read_guest_wstr(lpszFilename, SQL_NTS_, file) ||
        !read_guest_wstr(lpszSection, SQL_NTS_, sect) || file.empty() || sect.empty()) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid parameter string");
        return FALSE;
    }
    if (lpszEntry && !read_guest_wstr(lpszEntry, SQL_NTS_, entry)) return FALSE;
    if (lpszString && !read_guest_wstr(lpszString, SQL_NTS_, val)) return FALSE;

    UWORD mode = inst_get_config_mode();
    bool is_inst = u16_ieq(file, u"ODBCINST.INI");
    HKEY root = (is_inst || mode == ODBC_SYSTEM_DSN_) ? HKEY_LOCAL_MACHINE_ : HKEY_CURRENT_USER_;
    if (!is_inst && mode == ODBC_BOTH_DSN_) {
        HKEY hk = open_private_profile_section(HKEY_CURRENT_USER_, file, sect, KEY_READ_, false);
        if (hk) { reg_close(hk); root = HKEY_CURRENT_USER_; }
        else {
            hk = open_private_profile_section(HKEY_LOCAL_MACHINE_, file, sect, KEY_READ_, false);
            if (hk) { reg_close(hk); root = HKEY_LOCAL_MACHINE_; }
        }
    }

    if (!lpszEntry) {
        /* Delete entire section */
        HKEY parent = open_private_profile_section(root, file, u"", KEY_ALL_ACCESS_, false);
        if (parent) {
            reg_delete_tree_w(parent, sect.c_str());
            reg_close(parent);
        }
        return TRUE;
    }

    HKEY hk = open_private_profile_section(root, file, sect, KEY_ALL_ACCESS_, lpszString != nullptr);
    if (!hk) return lpszString == nullptr ? TRUE : FALSE;

    LONG rc = ERROR_SUCCESS;
    if (!lpszString) {
        rc = reg_delete_value_w(hk, entry.c_str());
        if (rc == ERROR_FILE_NOT_FOUND) rc = ERROR_SUCCESS;
    } else {
        rc = reg_set_sz_w(hk, entry.c_str(), val);
    }
    reg_close(hk);
    return rc == ERROR_SUCCESS ? TRUE : FALSE;
}

static WINAPI BOOL tt_SQLWritePrivateProfileString(LPCSTR lpszSection, LPCSTR lpszEntry, LPCSTR lpszString, LPCSTR lpszFilename)
{
    inst_clear_errors();
    std::string sect, entry, val, file;
    if (!lpszSection || !lpszFilename || !read_guest_astr(lpszSection, SQL_NTS_, sect) || !read_guest_astr(lpszFilename, SQL_NTS_, file)) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid parameter string");
        return FALSE;
    }
    if (lpszEntry && !read_guest_astr(lpszEntry, SQL_NTS_, entry)) return FALSE;
    if (lpszString && !read_guest_astr(lpszString, SQL_NTS_, val)) return FALSE;
    std::u16string ws = a_to_u16(sect), we = a_to_u16(entry), wv = a_to_u16(val), wf = a_to_u16(file);
    return tt_SQLWritePrivateProfileStringW(
        reinterpret_cast<LPCWSTR>(ws.c_str()),
        lpszEntry ? reinterpret_cast<LPCWSTR>(we.c_str()) : nullptr,
        lpszString ? reinterpret_cast<LPCWSTR>(wv.c_str()) : nullptr,
        reinterpret_cast<LPCWSTR>(wf.c_str()));
}

static int sql_get_private_profile_string_impl(
    const std::u16string *sect_p, const std::u16string *entry_p, const std::u16string *defv_p,
    LPWSTR lpszRetBuffer, int cbRetBuffer, const std::u16string &file)
{
    if (cbRetBuffer <= 0 || !lpszRetBuffer || file.empty()) return 0;
    lpszRetBuffer[0] = 0;

    UWORD mode = inst_get_config_mode();
    bool is_inst = u16_ieq(file, u"ODBCINST.INI");

    std::vector<HKEY> roots;
    if (is_inst || mode == ODBC_SYSTEM_DSN_) {
        roots.push_back(HKEY_LOCAL_MACHINE_);
    } else if (mode == ODBC_USER_DSN_) {
        roots.push_back(HKEY_CURRENT_USER_);
    } else {
        roots.push_back(HKEY_CURRENT_USER_);
        roots.push_back(HKEY_LOCAL_MACHINE_);
    }

    auto append_unique_ci = [](std::vector<std::u16string> &dst, std::u16string &&item) {
        for (const auto &existing : dst) {
            if (u16_ieq_str(existing, item)) return;
        }
        dst.push_back(std::move(item));
    };

    auto write_multisz = [&](const std::vector<std::u16string> &items) -> int {
        int pos = 0;
        for (const auto &s : items) {
            int need = static_cast<int>(s.size()) + 1;
            if (pos + need + 1 > cbRetBuffer) break;
            memcpy(lpszRetBuffer + pos, s.data(), s.size() * sizeof(WCHAR));
            lpszRetBuffer[pos + s.size()] = 0;
            pos += need;
        }
        if (pos < cbRetBuffer) lpszRetBuffer[pos] = 0;
        else if (cbRetBuffer >= 2) { lpszRetBuffer[cbRetBuffer - 2] = 0; lpszRetBuffer[cbRetBuffer - 1] = 0; }
        return pos;
    };

    if (!sect_p) {
        std::vector<std::u16string> subs;
        for (HKEY root : roots) {
            HKEY hk = open_private_profile_section(root, file, u"", KEY_READ_, false);
            if (!hk) continue;
            std::vector<std::u16string> cur;
            reg_enum_subkeys_w(hk, cur);
            reg_close(hk);
            for (auto &s : cur) append_unique_ci(subs, std::move(s));
        }
        return write_multisz(subs);
    }
    if (sect_p->empty()) return 0;

    if (!entry_p) {
        std::vector<std::u16string> names;
        for (HKEY root : roots) {
            HKEY hk = open_private_profile_section(root, file, *sect_p, KEY_READ_, false);
            if (!hk) continue;
            std::vector<std::pair<std::u16string, std::u16string>> kvs;
            reg_enum_sz_values_w(hk, kvs);
            reg_close(hk);
            for (auto &kv : kvs) append_unique_ci(names, std::move(kv.first));
        }
        return write_multisz(names);
    }

    std::u16string result;
    bool got = false;
    for (HKEY root : roots) {
        HKEY hk = open_private_profile_section(root, file, *sect_p, KEY_READ_, false);
        if (!hk) continue;
        got = reg_query_sz_w(hk, entry_p->c_str(), result);
        reg_close(hk);
        if (got) break;
    }
    if (!got) {
        if (!defv_p) return 0;
        result = *defv_p;
    }
    size_t copy = std::min<size_t>(result.size(), static_cast<size_t>(cbRetBuffer - 1));
    if (copy) memcpy(lpszRetBuffer, result.data(), copy * sizeof(WCHAR));
    lpszRetBuffer[copy] = 0;
    return static_cast<int>(copy);
}

static WINAPI int tt_SQLGetPrivateProfileStringW(LPCWSTR lpszSection, LPCWSTR lpszEntry, LPCWSTR lpszDefault, LPWSTR lpszRetBuffer, int cbRetBuffer, LPCWSTR lpszFilename)
{
    inst_clear_errors();
    if (!lpszSection) return 0;
    if (cbRetBuffer <= 0 || !lpszRetBuffer || !tt_probe_write(lpszRetBuffer, static_cast<size_t>(cbRetBuffer) * sizeof(WCHAR)) ||
        !odbc_poke_val(lpszRetBuffer, static_cast<WCHAR>(0))) return 0;

    std::u16string sect, entry, defv, file;
    if (lpszSection && !read_guest_wstr(lpszSection, SQL_NTS_, sect)) return 0;
    if (lpszEntry && !read_guest_wstr(lpszEntry, SQL_NTS_, entry)) return 0;
    if (lpszDefault && !read_guest_wstr(lpszDefault, SQL_NTS_, defv)) return 0;
    if (!lpszFilename || !read_guest_wstr(lpszFilename, SQL_NTS_, file) || file.empty()) return 0;

    return sql_get_private_profile_string_impl(
        lpszSection ? &sect : nullptr,
        lpszEntry ? &entry : nullptr,
        lpszDefault ? &defv : nullptr,
        lpszRetBuffer, cbRetBuffer, file);
}

static WINAPI int tt_SQLGetPrivateProfileString(LPCSTR lpszSection, LPCSTR lpszEntry, LPCSTR lpszDefault, LPSTR lpszRetBuffer, int cbRetBuffer, LPCSTR lpszFilename)
{
    inst_clear_errors();
    if (cbRetBuffer <= 0 || !lpszRetBuffer || !tt_probe_write(lpszRetBuffer, static_cast<size_t>(cbRetBuffer)) ||
        !odbc_poke_val(lpszRetBuffer, static_cast<char>(0))) return 0;

    std::string sect, entry, defv, file;
    if (lpszSection && !read_guest_astr(lpszSection, SQL_NTS_, sect)) return 0;
    if (lpszEntry && !read_guest_astr(lpszEntry, SQL_NTS_, entry)) return 0;
    if (lpszDefault && !read_guest_astr(lpszDefault, SQL_NTS_, defv)) return 0;
    if (!lpszFilename || !read_guest_astr(lpszFilename, SQL_NTS_, file) || file.empty()) return 0;

    std::u16string ws = a_to_u16(sect), we = a_to_u16(entry), wd = a_to_u16(defv), wf = a_to_u16(file);
    size_t max_wcap = std::max<size_t>(65536u, wd.size() + 2);
    int wcap = static_cast<int>(std::min<size_t>(static_cast<size_t>(cbRetBuffer), max_wcap));
    std::unique_ptr<WCHAR[]> wbuf(new (std::nothrow) WCHAR[static_cast<size_t>(wcap) + 2]);
    if (!wbuf) return 0;
    wbuf[0] = 0;
    wbuf[static_cast<size_t>(wcap)] = 0;
    wbuf[static_cast<size_t>(wcap) + 1] = 0;
    int wn = sql_get_private_profile_string_impl(
        lpszSection ? &ws : nullptr,
        lpszEntry ? &we : nullptr,
        lpszDefault ? &wd : nullptr,
        wbuf.get(), wcap, wf);
    if (wn <= 0) return 0;

    if (!lpszSection || !lpszEntry) {
        /* Multi-sz conversion */
        std::string out_a;
        int wpos = 0;
        while (wpos < wn) {
            size_t len = tt_wcslen(wbuf.get() + wpos);
            if (len == 0) break;
            std::string item = u16_to_a(std::u16string(reinterpret_cast<const char16_t *>(wbuf.get() + wpos), len));
            int need = static_cast<int>(item.size()) + 1;
            if (static_cast<int>(out_a.size()) + need + 1 > cbRetBuffer) break;
            out_a.append(item.data(), item.size());
            out_a.push_back('\0');
            wpos += static_cast<int>(len) + 1;
        }
        int pos = static_cast<int>(out_a.size());
        if (pos < cbRetBuffer) out_a.push_back('\0');
        if (!out_a.empty() && !tt_poke_copy(lpszRetBuffer, out_a.data(), out_a.size())) return 0;
        return pos;
    }

    std::string a = u16_to_a(std::u16string(reinterpret_cast<const char16_t *>(wbuf.get()), static_cast<size_t>(wn)));
    size_t copy = std::min<size_t>(a.size(), static_cast<size_t>(cbRetBuffer - 1));
    char nul = '\0';
    if ((copy && !tt_poke_copy(lpszRetBuffer, a.data(), copy)) || !tt_poke_copy(lpszRetBuffer + copy, &nul, 1))
        return 0;
    return static_cast<int>(copy);
}

static BOOL sql_get_installed_drivers_impl(LPWSTR lpszBuf, WORD cbBufMax, WORD *pcbBufOut, bool probe_guest)
{
    inst_clear_errors();
    if (!lpszBuf || cbBufMax < 2) {
        inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid buffer length");
        return FALSE;
    }
    HKEY hk = nullptr;
    if (reg_open_w(HKEY_LOCAL_MACHINE_, u"SOFTWARE\\ODBC\\ODBCINST.INI\\ODBC Drivers", KEY_READ_, &hk) != ERROR_SUCCESS) {
        WCHAR z2[2] = { 0, 0 };
        if (probe_guest) {
            if (!tt_probe_write(lpszBuf, sizeof(z2)) || !tt_poke_copy(lpszBuf, z2, sizeof(z2))) {
                inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid buffer length");
                return FALSE;
            }
            if (pcbBufOut && tt_probe_write(pcbBufOut, sizeof(WORD))) (void)odbc_poke_val(pcbBufOut, static_cast<WORD>(1));
        } else {
            lpszBuf[0] = 0;
            lpszBuf[1] = 0;
            if (pcbBufOut) *pcbBufOut = 1;
        }
        return TRUE;
    }
    std::vector<std::pair<std::u16string, std::u16string>> items;
    reg_enum_sz_values_w(hk, items);
    reg_close(hk);

    std::vector<WCHAR> tmp;
    WORD limit = static_cast<WORD>(cbBufMax - 1);
    for (const auto &it : items) {
        if (tmp.size() >= limit) break;
        size_t avail = static_cast<size_t>(limit) - tmp.size();
        size_t copy = std::min<size_t>(it.first.size(), avail > 0 ? avail - 1 : 0);
        if (!tt::try_vec_grow(tmp, tmp.size() + copy + 2)) {
            inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
            return FALSE;
        }
        tmp.insert(tmp.end(), it.first.begin(), it.first.begin() + copy);
        tmp.push_back(0);
    }
    if (!tt::try_vec_grow(tmp, tmp.size() + 1)) {
        inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
        return FALSE;
    }
    tmp.push_back(0);
    WORD written = static_cast<WORD>(tmp.size());
    if (probe_guest && !tt_probe_write(lpszBuf, static_cast<size_t>(written) * sizeof(WCHAR))) {
        inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid buffer length");
        return FALSE;
    }
    if (probe_guest) {
        if (!tt_poke_copy(lpszBuf, tmp.data(), static_cast<size_t>(written) * sizeof(WCHAR))) {
            inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid buffer length");
            return FALSE;
        }
        if (pcbBufOut) (void)tt_poke_copy(pcbBufOut, &written, sizeof(WORD));
    } else {
        memcpy(lpszBuf, tmp.data(), static_cast<size_t>(written) * sizeof(WCHAR));
        if (pcbBufOut) *pcbBufOut = written;
    }
    return TRUE;
}

static WINAPI BOOL tt_SQLGetInstalledDriversW(LPWSTR lpszBuf, WORD cbBufMax, WORD *pcbBufOut)
{
    return sql_get_installed_drivers_impl(lpszBuf, cbBufMax, pcbBufOut, true);
}

static WINAPI BOOL tt_SQLGetInstalledDrivers(LPSTR lpszBuf, WORD cbBufMax, WORD *pcbBufOut)
{
    inst_clear_errors();
    if (!lpszBuf || cbBufMax < 2 || !tt_mem_writable(lpszBuf, cbBufMax)) {
        inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid buffer length");
        return FALSE;
    }
    std::vector<WCHAR> wbuf;
    if (!tt::try_vec_grow(wbuf, cbBufMax)) {
        inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
        return FALSE;
    }
    wbuf.assign(cbBufMax, 0);
    WORD wout = 0;
    if (!sql_get_installed_drivers_impl(wbuf.data(), cbBufMax, &wout, false)) return FALSE;
    std::vector<char> abuf;
    WORD limit = static_cast<WORD>(cbBufMax - 1);
    size_t pos = 0;
    while (pos < wout) {
        size_t len = tt_wcslen(wbuf.data() + pos);
        if (len == 0) break;
        std::string a = u16_to_a(std::u16string(reinterpret_cast<const char16_t *>(wbuf.data() + pos), len));
        if (abuf.size() >= limit) break;
        size_t avail = static_cast<size_t>(limit) - abuf.size();
        size_t copy = std::min<size_t>(a.size(), avail > 0 ? avail - 1 : 0);
        if (!tt::try_vec_grow(abuf, abuf.size() + copy + 2)) {
            inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
            return FALSE;
        }
        abuf.insert(abuf.end(), a.begin(), a.begin() + copy);
        abuf.push_back('\0');
        pos += len + 1;
    }
    if (!tt::try_vec_grow(abuf, abuf.size() + 1)) {
        inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
        return FALSE;
    }
    abuf.push_back('\0');
    WORD written = static_cast<WORD>(abuf.size());
    if (!tt_poke_copy(lpszBuf, abuf.data(), written)) {
        inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid buffer length");
        return FALSE;
    }
    if (pcbBufOut) (void)tt_poke_copy(pcbBufOut, &written, sizeof(WORD));
    return TRUE;
}

static WINAPI BOOL tt_SQLInstallDriverExW(LPCWSTR lpszDriver, LPCWSTR lpszPathIn, LPWSTR lpszPathOut, WORD cbPathOutMax, WORD *pcbPathOut, WORD fRequest, DWORD *lpdwUsageCount)
{
    (void)fRequest;
    inst_clear_errors();
    std::vector<std::u16string> items;
    std::u16string path_in;
    if (!lpszDriver || !read_guest_multi_wstr(lpszDriver, items)) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid driver specification");
        return FALSE;
    }
    if (lpszPathIn && !read_guest_wstr(lpszPathIn, SQL_NTS_, path_in)) return FALSE;

    std::u16string out_path;
    if (!write_driver_or_translator_reg(u"ODBC Drivers", items, path_in, out_path, lpdwUsageCount)) return FALSE;

    WORD len = static_cast<WORD>(out_path.size());
    if (pcbPathOut && tt_mem_writable(pcbPathOut, sizeof(WORD))) (void)odbc_poke_val(pcbPathOut, len);
    if (lpszPathOut && cbPathOutMax > len && tt_mem_writable(lpszPathOut, static_cast<size_t>(len + 1) * sizeof(WCHAR))) {
        WCHAR nul = 0;
        if ((!len || tt_poke_copy(lpszPathOut, out_path.data(), len * sizeof(WCHAR))) &&
            tt_poke_copy(lpszPathOut + len, &nul, sizeof(nul)))
            return TRUE;
    }
    inst_push_error(ODBC_ERROR_OUTPUT_STRING_TRUNCATED_, u"Output string truncated");
    return FALSE;
}

static WINAPI BOOL tt_SQLInstallDriverEx(LPCSTR lpszDriver, LPCSTR lpszPathIn, LPSTR lpszPathOut, WORD cbPathOutMax, WORD *pcbPathOut, WORD fRequest, DWORD *lpdwUsageCount)
{
    (void)fRequest;
    inst_clear_errors();
    std::vector<std::u16string> items;
    std::string path_in;
    if (!lpszDriver || !read_guest_multi_astr(lpszDriver, items)) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid driver specification");
        return FALSE;
    }
    if (lpszPathIn && !read_guest_astr(lpszPathIn, SQL_NTS_, path_in)) return FALSE;

    std::u16string out_path_w;
    if (!write_driver_or_translator_reg(u"ODBC Drivers", items, a_to_u16(path_in), out_path_w, lpdwUsageCount)) return FALSE;

    std::string out_path = u16_to_a(out_path_w);
    WORD len = static_cast<WORD>(out_path.size());
    if (pcbPathOut && tt_mem_writable(pcbPathOut, sizeof(WORD))) (void)odbc_poke_val(pcbPathOut, len);
    if (lpszPathOut && cbPathOutMax > len && tt_mem_writable(lpszPathOut, static_cast<size_t>(len) + 1)) {
        char nul = '\0';
        if ((!len || tt_poke_copy(lpszPathOut, out_path.data(), len)) &&
            tt_poke_copy(lpszPathOut + len, &nul, 1))
            return TRUE;
    }
    inst_push_error(ODBC_ERROR_OUTPUT_STRING_TRUNCATED_, u"Output string truncated");
    return FALSE;
}

static WINAPI BOOL tt_SQLInstallDriverW(LPCWSTR lpszInfFile, LPCWSTR lpszDriver, LPWSTR lpszPath, WORD cbPathMax, WORD *pcbPathOut)
{
    inst_clear_errors();
    if (lpszInfFile) return FALSE;
    return tt_SQLInstallDriverExW(lpszDriver, nullptr, lpszPath, cbPathMax, pcbPathOut, 2 /* ODBC_INSTALL_COMPLETE */, nullptr);
}

static WINAPI BOOL tt_SQLInstallDriver(LPCSTR lpszInfFile, LPCSTR lpszDriver, LPSTR lpszPath, WORD cbPathMax, WORD *pcbPathOut)
{
    inst_clear_errors();
    if (lpszInfFile) return FALSE;
    return tt_SQLInstallDriverEx(lpszDriver, nullptr, lpszPath, cbPathMax, pcbPathOut, 2, nullptr);
}

static WINAPI BOOL tt_SQLRemoveDriverW(LPCWSTR lpszDriver, BOOL fRemoveDSN, DWORD *lpdwUsageCount)
{
    (void)fRemoveDSN;
    inst_clear_errors();
    std::u16string drv;
    if (!lpszDriver || !read_guest_wstr(lpszDriver, SQL_NTS_, drv)) return FALSE;
    return remove_driver_or_translator_reg(u"ODBC Drivers", drv, lpdwUsageCount, false) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SQLRemoveDriver(LPCSTR lpszDriver, BOOL fRemoveDSN, DWORD *lpdwUsageCount)
{
    inst_clear_errors();
    std::string drv;
    if (!lpszDriver || !read_guest_astr(lpszDriver, SQL_NTS_, drv)) return FALSE;
    std::u16string w = a_to_u16(drv);
    return tt_SQLRemoveDriverW(reinterpret_cast<LPCWSTR>(w.c_str()), fRemoveDSN, lpdwUsageCount);
}

static WINAPI BOOL tt_SQLInstallTranslatorExW(LPCWSTR lpszTranslator, LPCWSTR lpszPathIn, LPWSTR lpszPathOut, WORD cbPathOutMax, WORD *pcbPathOut, WORD fRequest, DWORD *lpdwUsageCount)
{
    (void)fRequest;
    inst_clear_errors();
    std::vector<std::u16string> items;
    std::u16string path_in;
    if (!lpszTranslator || !read_guest_multi_wstr(lpszTranslator, items)) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid translator specification");
        return FALSE;
    }
    if (lpszPathIn && !read_guest_wstr(lpszPathIn, SQL_NTS_, path_in)) return FALSE;

    std::u16string out_path;
    if (!write_driver_or_translator_reg(u"ODBC Translators", items, path_in, out_path, lpdwUsageCount)) return FALSE;

    WORD len = static_cast<WORD>(out_path.size());
    if (pcbPathOut && tt_mem_writable(pcbPathOut, sizeof(WORD))) (void)odbc_poke_val(pcbPathOut, len);
    if (lpszPathOut && cbPathOutMax > len && tt_mem_writable(lpszPathOut, static_cast<size_t>(len + 1) * sizeof(WCHAR))) {
        WCHAR nul = 0;
        if ((!len || tt_poke_copy(lpszPathOut, out_path.data(), len * sizeof(WCHAR))) &&
            tt_poke_copy(lpszPathOut + len, &nul, sizeof(nul)))
            return TRUE;
    }
    inst_push_error(ODBC_ERROR_OUTPUT_STRING_TRUNCATED_, u"Output string truncated");
    return FALSE;
}

static WINAPI BOOL tt_SQLInstallTranslatorEx(LPCSTR lpszTranslator, LPCSTR lpszPathIn, LPSTR lpszPathOut, WORD cbPathOutMax, WORD *pcbPathOut, WORD fRequest, DWORD *lpdwUsageCount)
{
    (void)fRequest;
    inst_clear_errors();
    std::vector<std::u16string> items;
    std::string path_in;
    if (!lpszTranslator || !read_guest_multi_astr(lpszTranslator, items)) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid translator specification");
        return FALSE;
    }
    if (lpszPathIn && !read_guest_astr(lpszPathIn, SQL_NTS_, path_in)) return FALSE;

    std::u16string out_path_w;
    if (!write_driver_or_translator_reg(u"ODBC Translators", items, a_to_u16(path_in), out_path_w, lpdwUsageCount)) return FALSE;

    std::string out_path = u16_to_a(out_path_w);
    WORD len = static_cast<WORD>(out_path.size());
    if (pcbPathOut && tt_mem_writable(pcbPathOut, sizeof(WORD))) (void)odbc_poke_val(pcbPathOut, len);
    if (lpszPathOut && cbPathOutMax > len && tt_mem_writable(lpszPathOut, static_cast<size_t>(len) + 1)) {
        char nul = '\0';
        if ((!len || tt_poke_copy(lpszPathOut, out_path.data(), len)) &&
            tt_poke_copy(lpszPathOut + len, &nul, 1))
            return TRUE;
    }
    inst_push_error(ODBC_ERROR_OUTPUT_STRING_TRUNCATED_, u"Output string truncated");
    return FALSE;
}

static WINAPI BOOL tt_SQLInstallTranslatorW(LPCWSTR lpszInfFile, LPCWSTR lpszTranslator, LPCWSTR lpszPathIn, LPWSTR lpszPathOut, WORD cbPathOutMax, WORD *pcbPathOut, WORD fRequest, DWORD *lpdwUsageCount)
{
    inst_clear_errors();
    if (lpszInfFile) return FALSE;
    return tt_SQLInstallTranslatorExW(lpszTranslator, lpszPathIn, lpszPathOut, cbPathOutMax, pcbPathOut, fRequest, lpdwUsageCount);
}

static WINAPI BOOL tt_SQLInstallTranslator(LPCSTR lpszInfFile, LPCSTR lpszTranslator, LPCSTR lpszPathIn, LPSTR lpszPathOut, WORD cbPathOutMax, WORD *pcbPathOut, WORD fRequest, DWORD *lpdwUsageCount)
{
    inst_clear_errors();
    if (lpszInfFile) return FALSE;
    return tt_SQLInstallTranslatorEx(lpszTranslator, lpszPathIn, lpszPathOut, cbPathOutMax, pcbPathOut, fRequest, lpdwUsageCount);
}

static WINAPI BOOL tt_SQLRemoveTranslatorW(LPCWSTR lpszTranslator, DWORD *lpdwUsageCount)
{
    inst_clear_errors();
    std::u16string t;
    if (!lpszTranslator || !read_guest_wstr(lpszTranslator, SQL_NTS_, t)) return FALSE;
    return remove_driver_or_translator_reg(u"ODBC Translators", t, lpdwUsageCount, true) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SQLRemoveTranslator(LPCSTR lpszTranslator, DWORD *lpdwUsageCount)
{
    inst_clear_errors();
    std::string t;
    if (!lpszTranslator || !read_guest_astr(lpszTranslator, SQL_NTS_, t)) return FALSE;
    std::u16string w = a_to_u16(t);
    return tt_SQLRemoveTranslatorW(reinterpret_cast<LPCWSTR>(w.c_str()), lpdwUsageCount);
}

static WINAPI BOOL tt_SQLInstallDriverManagerW(LPWSTR lpszPath, WORD cbPathMax, WORD *pcbPathOut)
{
    inst_clear_errors();
    if (cbPathMax < MAX_PATH) {
        inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid buffer length");
        return FALSE;
    }
    std::u16string path = get_sysdir_u16();
    WORD len = static_cast<WORD>(path.size());
    if (pcbPathOut && tt_probe_write(pcbPathOut, sizeof(WORD))) (void)odbc_poke_val(pcbPathOut, len);
    if (lpszPath && cbPathMax > len && tt_probe_write(lpszPath, (len + 1) * sizeof(WCHAR))) {
        WCHAR nul = 0;
        if ((!len || tt_poke_copy(lpszPath, path.data(), len * sizeof(WCHAR))) &&
            tt_poke_copy(lpszPath + len, &nul, sizeof(nul)))
            return TRUE;
    }
    return FALSE;
}

static WINAPI BOOL tt_SQLInstallDriverManager(LPSTR lpszPath, WORD cbPathMax, WORD *pcbPathOut)
{
    inst_clear_errors();
    if (cbPathMax < MAX_PATH) {
        inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid buffer length");
        return FALSE;
    }
    std::string path = u16_to_a(get_sysdir_u16());
    WORD len = static_cast<WORD>(path.size());
    if (pcbPathOut && tt_probe_write(pcbPathOut, sizeof(WORD))) (void)odbc_poke_val(pcbPathOut, len);
    if (lpszPath && cbPathMax > len && tt_probe_write(lpszPath, len + 1)) {
        char nul = '\0';
        if ((!len || tt_poke_copy(lpszPath, path.data(), len)) &&
            tt_poke_copy(lpszPath + len, &nul, 1))
            return TRUE;
    }
    return FALSE;
}

static WINAPI BOOL tt_SQLRemoveDriverManager(DWORD *pdwUsageCount)
{
    inst_clear_errors();
    if (pdwUsageCount && tt_probe_write(pdwUsageCount, sizeof(DWORD))) (void)odbc_poke_val(pdwUsageCount, static_cast<DWORD>(1));
    return TRUE;
}

static WINAPI BOOL tt_SQLRemoveDefaultDataSource(void);

static bool odbc_check_hwnd(HWND hwnd)
{
    if (!hwnd) return true;
    auto is_win = reinterpret_cast<BOOL (WINAPI *)(HWND)>(ODBC_BUILTIN("user32", "IsWindow"));
    if (is_win && !is_win(hwnd)) {
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return false;
    }
    return true;
}

struct ConfigDsnUnwind {
    void *mod_base;
    void *guest_buf;
    UWORD prev_mode;
    bool restore_mode;
};

static void config_dsn_unwind(void *p)
{
    auto *u = static_cast<ConfigDsnUnwind *>(p);
    void *mod_base = u->mod_base;
    void *guest_buf = u->guest_buf;
    UWORD prev_mode = u->prev_mode;
    bool restore_mode = u->restore_mode;
    delete u;
    if (guest_buf) tt_heap_free(guest_buf);
    if (restore_mode) inst_set_config_mode(prev_mode);
    if (mod_base) tt_free_library(mod_base);
}

static BOOL sql_config_data_source_impl(
    HWND hwndParent, WORD fRequest, std::u16string &&drv_in,
    bool has_attrs, std::vector<std::u16string> &&attrs_in,
    LPCWSTR guest_drv_w, LPCWSTR guest_attrs_w);

static WINAPI BOOL tt_SQLConfigDataSourceW(HWND hwndParent, WORD fRequest, LPCWSTR lpszDriver, LPCWSTR lpszAttributes)
{
    inst_clear_errors();
    if (fRequest == ODBC_REMOVE_DEFAULT_DSN_) {
        return tt_SQLRemoveDefaultDataSource();
    }
    if (fRequest < ODBC_ADD_DSN_ || fRequest > ODBC_REMOVE_SYS_DSN_) {
        inst_push_error(ODBC_ERROR_INVALID_REQUEST_TYPE_, u"Invalid request type");
        return FALSE;
    }
    std::u16string drv;
    if (!lpszDriver || !read_guest_wstr(lpszDriver, SQL_NTS_, drv) || drv.empty()) {
        inst_push_error(ODBC_ERROR_COMPONENT_NOT_FOUND_, u"Component not found");
        return FALSE;
    }
    if (!odbc_check_hwnd(hwndParent)) {
        inst_push_error(ODBC_ERROR_INVALID_HWND_, u"Invalid window handle");
        return FALSE;
    }
    std::vector<std::u16string> attrs;
    if (lpszAttributes && !read_guest_multi_wstr(lpszAttributes, attrs)) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid attribute string");
        return FALSE;
    }
    return sql_config_data_source_impl(hwndParent, fRequest, std::move(drv), lpszAttributes != nullptr,
        std::move(attrs), lpszDriver, lpszAttributes);
}

static BOOL sql_config_data_source_impl(
    HWND hwndParent, WORD fRequest, std::u16string &&drv_in,
    bool has_attrs, std::vector<std::u16string> &&attrs_in,
    LPCWSTR guest_drv_w, LPCWSTR guest_attrs_w)
{
    struct ConfigDsnArgs {
        std::u16string drv;
        std::vector<std::u16string> attrs;
    };
    tt::Box<ConfigDsnArgs> args;
    if (!args) {
        inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
        return FALSE;
    }
    args->drv = std::move(drv_in);
    args->attrs = std::move(attrs_in);
    auto &drv = args->drv;
    auto &attrs = args->attrs;

    /* Check if driver has a loadable Setup DLL with ConfigDSNW/ConfigDSN */
    std::u16string setup_dll;
    {
        HKEY hk = nullptr;
        std::u16string drv_key = u"SOFTWARE\\ODBC\\ODBCINST.INI\\" + drv;
        if (reg_open_w(HKEY_LOCAL_MACHINE_, drv_key.c_str(), KEY_READ_, &hk) == ERROR_SUCCESS) {
            if (!reg_query_sz_w(hk, u"Setup", setup_dll) || setup_dll.empty()) {
                reg_query_sz_w(hk, u"Driver", setup_dll);
            }
            reg_close(hk);
        }
    }

    UWORD req_mode = (fRequest >= ODBC_ADD_SYS_DSN_) ? ODBC_SYSTEM_DSN_ : ODBC_USER_DSN_;
    WORD mapped = (fRequest == ODBC_ADD_SYS_DSN_) ? ODBC_ADD_DSN_
                : (fRequest == ODBC_CONFIG_SYS_DSN_) ? ODBC_CONFIG_DSN_
                : (fRequest == ODBC_REMOVE_SYS_DSN_) ? ODBC_REMOVE_DSN_ : fRequest;

    if (!setup_dll.empty()) {
        std::string dll_u8 = tt_u16_to_utf8(setup_dll);
        DWORD err = 0;
        tt_module *mod = tt_load_library(dll_u8.c_str(), &err);
        std::string().swap(dll_u8);
        std::u16string().swap(setup_dll);
        if (mod) {
            auto *u = new (std::nothrow) ConfigDsnUnwind{ mod->base, nullptr, 0, false };
            if (!u) {
                tt_free_library(mod->base);
                inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
                return FALSE;
            }
            tt::UnwindUndo guard([u]() -> void * {
                u->prev_mode = inst_get_config_mode();
                return u;
            }, config_dsn_unwind);

            tt_process_attach_module(mod);   /* the driver's setup DLL is native: its DllMain runs, as under LoadLibrary */
            if (mod->init_failed) {
                guard.back();
                guard.end();
                void *base = u->mod_base;
                delete u;
                tt_free_library(base);
                mod = nullptr;
            } else {
                auto pW = reinterpret_cast<BOOL (WINAPI *)(HWND, WORD, LPCWSTR, LPCWSTR)>(tt_get_proc_address(mod, "ConfigDSNW", 0));
                if (pW && !tt_code_callable(reinterpret_cast<const void *>(pW))) pW = nullptr;
                BOOL (WINAPI *pA)(HWND, WORD, LPCSTR, LPCSTR) = nullptr;
                if (!pW) {
                    pA = reinterpret_cast<BOOL (WINAPI *)(HWND, WORD, LPCSTR, LPCSTR)>(tt_get_proc_address(mod, "ConfigDSN", 0));
                    if (pA && !tt_code_callable(reinterpret_cast<const void *>(pA))) pA = nullptr;
                }

                std::optional<tt::GuestScratch<WCHAR[512]>> gs;
                LPCWSTR call_drv_w = guest_drv_w;
                LPCWSTR call_attrs_w = guest_attrs_w;
                LPCSTR call_drv_a = nullptr;
                LPCSTR call_attrs_a = nullptr;
                bool stage_ok = true;

                if (pW && !call_drv_w) {
                    /* Called from ANSI SQLConfigDataSource: stage UTF-16 strings in guest memory */
                    std::u16string attr_w;
                    if (has_attrs) {
                        for (const auto &a : attrs) { attr_w += a; attr_w.push_back(u'\0'); }
                        attr_w.push_back(u'\0');
                    }
                    size_t drv_chars = drv.size() + 1;
                    size_t attr_chars = has_attrs ? (attr_w.size() + 1) : 0;
                    size_t total_chars = drv_chars + attr_chars;
                    WCHAR *dst = nullptr;
                    if (total_chars <= 512) {
                        gs.emplace();
                        if (*gs) {
                            dst = *gs->get();
                            if (gs->heap) { u->guest_buf = gs->ptr; gs->heap = false; }
                        }
                    } else {
                        size_t bytes = 0;
                        if (tt::checked_mul(total_chars, sizeof(WCHAR), &bytes)) {
                            dst = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
                            u->guest_buf = dst;
                        }
                    }
                    if (!dst) {
                        stage_ok = false;
                    } else {
                        memcpy(dst, drv.c_str(), drv_chars * sizeof(WCHAR));
                        call_drv_w = dst;
                        if (has_attrs) {
                            memcpy(dst + drv_chars, attr_w.c_str(), attr_chars * sizeof(WCHAR));
                            call_attrs_w = dst + drv_chars;
                        }
                    }
                } else if (pA) {
                    /* Stage ANSI strings in guest memory so non-LAA i386 clamped probes succeed */
                    std::string drv_a = u16_to_a(drv);
                    std::string attr_a;
                    for (const auto &a : attrs) { attr_a += u16_to_a(a); attr_a.push_back('\0'); }
                    attr_a.push_back('\0');
                    size_t drv_bytes = drv_a.size() + 1;
                    size_t attr_bytes = attr_a.size() + 1;
                    size_t total_bytes = drv_bytes + attr_bytes;
                    char *dst = nullptr;
                    if (total_bytes <= sizeof(WCHAR[512])) {
                        gs.emplace();
                        if (*gs) {
                            dst = reinterpret_cast<char *>(*gs->get());
                            if (gs->heap) { u->guest_buf = gs->ptr; gs->heap = false; }
                        }
                    } else {
                        dst = static_cast<char *>(tt_heap_alloc(total_bytes, false));
                        u->guest_buf = dst;
                    }
                    if (!dst) {
                        stage_ok = false;
                    } else {
                        memcpy(dst, drv_a.c_str(), drv_bytes);
                        memcpy(dst + drv_bytes, attr_a.c_str(), attr_bytes);
                        call_drv_a = dst;
                        call_attrs_a = dst + drv_bytes;
                    }
                }

                /* Release host-heap containers before AppCall so SEH unwind leaks nothing */
                drv.clear(); drv.shrink_to_fit();
                attrs.clear(); attrs.shrink_to_fit();

                BOOL res = FALSE;
                if (stage_ok) {
                    u->restore_mode = true;
                    inst_set_config_mode(req_mode);
                    if (pW) {
                        tt::AppCall app;
                        res = pW(hwndParent, mapped, call_drv_w, call_attrs_w);
                    } else if (pA) {
                        tt::AppCall app;
                        res = pA(hwndParent, mapped, call_drv_a, call_attrs_a);
                    }
                }
                guard.back();
                guard.end();
                void *base = u->mod_base;
                void *gbuf = u->guest_buf;
                UWORD prev = u->prev_mode;
                bool restore = u->restore_mode;
                delete u;
                if (gbuf) tt_heap_free(gbuf);
                if (restore) inst_set_config_mode(prev);
                tt_free_library(base);
                if (!stage_ok) {
                    inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
                    return FALSE;
                }
                if (!res) inst_push_error(ODBC_ERROR_REQUEST_FAILED_, u"Request failed");
                return res;
            }
        }
    }

    if (u16_ieq(drv, u"SQL Server")) {
        std::u16string dsn;
        std::vector<std::pair<std::u16string, std::u16string>> kvs;
        for (const auto &a : attrs) {
            size_t eq = a.find(u'=');
            if (eq == std::u16string::npos || eq == 0) continue;
            std::u16string k = a.substr(0, eq), v = a.substr(eq + 1);
            if (u16_ieq(k, u"DSN")) dsn = v;
            else kvs.push_back({ std::move(k), std::move(v) });
        }
        if (!valid_dsn_u16(dsn)) {
            inst_push_error(ODBC_ERROR_INVALID_DSN_, u"Invalid DSN");
            return FALSE;
        }
        HKEY root = (req_mode == ODBC_SYSTEM_DSN_) ? HKEY_LOCAL_MACHINE_ : HKEY_CURRENT_USER_;
        if (mapped == ODBC_REMOVE_DSN_) {
            std::u16string key_path = u"SOFTWARE\\ODBC\\ODBC.INI\\" + dsn;
            HKEY chk = nullptr;
            if (reg_open_w(root, key_path.c_str(), KEY_READ_, &chk) != ERROR_SUCCESS || !chk) {
                inst_push_error(ODBC_ERROR_INVALID_DSN_, u"Invalid DSN");
                return FALSE;
            }
            reg_close(chk);
            HKEY h_ini = nullptr;
            if (reg_open_w(root, u"SOFTWARE\\ODBC\\ODBC.INI", KEY_ALL_ACCESS_, &h_ini) == ERROR_SUCCESS && h_ini) {
                reg_delete_tree_w(h_ini, dsn.c_str());
                HKEY h_ds = nullptr;
                if (reg_open_w(h_ini, u"ODBC Data Sources", KEY_ALL_ACCESS_, &h_ds) == ERROR_SUCCESS && h_ds) {
                    reg_delete_value_w(h_ds, dsn.c_str());
                    reg_close(h_ds);
                }
                reg_close(h_ini);
            }
            return TRUE;
        }
        UWORD prev_mode = inst_get_config_mode();
        inst_set_config_mode(req_mode);
        BOOL ok = tt_SQLWriteDSNToIniW(reinterpret_cast<LPCWSTR>(dsn.c_str()), reinterpret_cast<LPCWSTR>(drv.c_str()));
        inst_set_config_mode(prev_mode);
        if (ok && !kvs.empty()) {
            std::u16string key_path = u"SOFTWARE\\ODBC\\ODBC.INI\\" + dsn;
            HKEY hk_dsn = nullptr;
            if (reg_open_w(root, key_path.c_str(), KEY_ALL_ACCESS_, &hk_dsn) == ERROR_SUCCESS && hk_dsn) {
                for (const auto &kv : kvs) reg_set_sz_w(hk_dsn, kv.first.c_str(), kv.second);
                reg_close(hk_dsn);
            }
        }
        return ok;
    }

    inst_push_error(ODBC_ERROR_COMPONENT_NOT_FOUND_, u"Component not found");
    return FALSE;
}

static WINAPI BOOL tt_SQLConfigDataSource(HWND hwndParent, WORD fRequest, LPCSTR lpszDriver, LPCSTR lpszAttributes)
{
    inst_clear_errors();
    if (fRequest == ODBC_REMOVE_DEFAULT_DSN_) {
        return tt_SQLRemoveDefaultDataSource();
    }
    if (fRequest < ODBC_ADD_DSN_ || fRequest > ODBC_REMOVE_SYS_DSN_) {
        inst_push_error(ODBC_ERROR_INVALID_REQUEST_TYPE_, u"Invalid request type");
        return FALSE;
    }
    std::string drv;
    if (!lpszDriver || !read_guest_astr(lpszDriver, SQL_NTS_, drv) || drv.empty()) {
        inst_push_error(ODBC_ERROR_COMPONENT_NOT_FOUND_, u"Component not found");
        return FALSE;
    }
    if (!odbc_check_hwnd(hwndParent)) {
        inst_push_error(ODBC_ERROR_INVALID_HWND_, u"Invalid window handle");
        return FALSE;
    }
    std::vector<std::u16string> attrs;
    if (lpszAttributes && !read_guest_multi_astr(lpszAttributes, attrs)) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid attribute string");
        return FALSE;
    }
    std::u16string wdrv = a_to_u16(drv);
    drv.clear(); drv.shrink_to_fit();
    return sql_config_data_source_impl(hwndParent, fRequest, std::move(wdrv), lpszAttributes != nullptr,
        std::move(attrs), nullptr, nullptr);
}

static WINAPI BOOL tt_SQLConfigDriverW(HWND hwndParent, WORD fRequest, LPCWSTR lpszDriver, LPCWSTR lpszArgs, LPWSTR lpszMsg, WORD cbMsgMax, WORD *pcbMsgOut)
{
    (void)lpszMsg; (void)cbMsgMax;
    inst_clear_errors();
    if (pcbMsgOut && tt_probe_write(pcbMsgOut, sizeof(WORD))) (void)odbc_poke_val(pcbMsgOut, static_cast<WORD>(0));
    std::u16string drv;
    if (!lpszDriver || !read_guest_wstr(lpszDriver, SQL_NTS_, drv) || drv.empty()) {
        inst_push_error(ODBC_ERROR_COMPONENT_NOT_FOUND_, u"Component not found");
        return FALSE;
    }
    if (fRequest >= 1 && fRequest <= 3 && !odbc_check_hwnd(hwndParent)) {
        inst_push_error(ODBC_ERROR_INVALID_HWND_, u"Invalid window handle");
        return FALSE;
    }
    HKEY hk = nullptr;
    std::u16string drv_key = u"SOFTWARE\\ODBC\\ODBCINST.INI\\" + drv;
    if (reg_open_w(HKEY_LOCAL_MACHINE_, drv_key.c_str(), KEY_ALL_ACCESS_, &hk) != ERROR_SUCCESS || !hk) {
        inst_push_error(ODBC_ERROR_COMPONENT_NOT_FOUND_, u"Component not found");
        return FALSE;
    }
    if (fRequest == 3 /* ODBC_CONFIG_DRIVER */) {
        std::u16string args;
        if (!lpszArgs || !read_guest_wstr(lpszArgs, SQL_NTS_, args) || args.empty()) {
            reg_close(hk);
            inst_push_error(ODBC_ERROR_INVALID_KEYWORD_VALUE_, u"Invalid keyword-value pairs");
            return FALSE;
        }
        size_t eq = args.find(u'=');
        if (eq == std::u16string::npos || eq == 0) {
            reg_close(hk);
            inst_push_error(ODBC_ERROR_INVALID_KEYWORD_VALUE_, u"Invalid keyword-value pairs");
            return FALSE;
        }
        std::u16string key = args.substr(0, eq);
        std::u16string val = args.substr(eq + 1);
        LONG rc = reg_set_sz_w(hk, key.c_str(), val);
        reg_close(hk);
        if (rc != ERROR_SUCCESS) {
            inst_push_error(ODBC_ERROR_WRITING_SYSINFO_FAILED_, u"Failed to write system info");
            return FALSE;
        }
        return TRUE;
    }
    reg_close(hk);
    inst_push_error(ODBC_ERROR_INVALID_REQUEST_TYPE_, u"Invalid request type");
    return FALSE;
}

static WINAPI BOOL tt_SQLConfigDriver(HWND hwndParent, WORD fRequest, LPCSTR lpszDriver, LPCSTR lpszArgs, LPSTR lpszMsg, WORD cbMsgMax, WORD *pcbMsgOut)
{
    (void)lpszMsg; (void)cbMsgMax;
    inst_clear_errors();
    if (pcbMsgOut && tt_probe_write(pcbMsgOut, sizeof(WORD))) (void)odbc_poke_val(pcbMsgOut, static_cast<WORD>(0));
    std::string drv, args;
    if (!lpszDriver || !read_guest_astr(lpszDriver, SQL_NTS_, drv) || drv.empty()) {
        inst_push_error(ODBC_ERROR_COMPONENT_NOT_FOUND_, u"Component not found");
        return FALSE;
    }
    bool has_args = false;
    if (lpszArgs) {
        if (!read_guest_astr(lpszArgs, SQL_NTS_, args)) {
            inst_push_error(ODBC_ERROR_INVALID_KEYWORD_VALUE_, u"Invalid keyword-value pairs");
            return FALSE;
        }
        has_args = true;
    }
    std::u16string wdrv = a_to_u16(drv);
    std::u16string wargs = a_to_u16(args);
    return tt_SQLConfigDriverW(hwndParent, fRequest, reinterpret_cast<LPCWSTR>(wdrv.c_str()),
        has_args ? reinterpret_cast<LPCWSTR>(wargs.c_str()) : nullptr, nullptr, 0, pcbMsgOut);
}

static WINAPI BOOL tt_SQLCreateDataSourceW(HWND hwnd, LPCWSTR lpszDS)
{
    (void)hwnd;
    inst_clear_errors();
    if (lpszDS) {
        std::u16string dsn;
        if (!read_guest_wstr(lpszDS, SQL_NTS_, dsn) || !valid_dsn_u16(dsn)) {
            inst_push_error(ODBC_ERROR_INVALID_DSN_, u"Invalid DSN");
            return FALSE;
        }
    }
    inst_push_error(ODBC_ERROR_USER_CANCELED_, u"User canceled");
    return FALSE;
}

static WINAPI BOOL tt_SQLCreateDataSource(HWND hwnd, LPCSTR lpszDS)
{
    inst_clear_errors();
    if (!lpszDS) return tt_SQLCreateDataSourceW(hwnd, nullptr);
    std::string dsn;
    if (!read_guest_astr(lpszDS, SQL_NTS_, dsn)) return FALSE;
    std::u16string w = a_to_u16(dsn);
    return tt_SQLCreateDataSourceW(hwnd, reinterpret_cast<LPCWSTR>(w.c_str()));
}

static WINAPI BOOL tt_SQLGetAvailableDriversW(LPCWSTR lpszInfFile, LPWSTR lpszBuf, WORD cbBufMax, WORD *pcbBufOut)
{
    (void)lpszInfFile; (void)lpszBuf; (void)cbBufMax; (void)pcbBufOut;
    inst_clear_errors();
    inst_push_error(ODBC_ERROR_INVALID_INF_, u"Invalid INF file");
    return FALSE;
}

static WINAPI BOOL tt_SQLGetAvailableDrivers(LPCSTR lpszInfFile, LPSTR lpszBuf, WORD cbBufMax, WORD *pcbBufOut)
{
    (void)lpszInfFile; (void)lpszBuf; (void)cbBufMax; (void)pcbBufOut;
    inst_clear_errors();
    inst_push_error(ODBC_ERROR_INVALID_INF_, u"Invalid INF file");
    return FALSE;
}

static WINAPI BOOL tt_SQLGetTranslatorW(HWND hwndParent, LPWSTR lpszName, WORD cbNameMax, WORD *pcbNameOut, LPWSTR lpszPath, WORD cbPathMax, WORD *pcbPathOut, DWORD *pvOption)
{
    (void)hwndParent; (void)lpszName; (void)cbNameMax; (void)pcbNameOut; (void)lpszPath; (void)cbPathMax; (void)pcbPathOut; (void)pvOption;
    inst_clear_errors();
    inst_push_error(ODBC_ERROR_USER_CANCELED_, u"User canceled");
    return FALSE;
}

static WINAPI BOOL tt_SQLGetTranslator(HWND hwndParent, LPSTR lpszName, WORD cbNameMax, WORD *pcbNameOut, LPSTR lpszPath, WORD cbPathMax, WORD *pcbPathOut, DWORD *pvOption)
{
    (void)hwndParent; (void)lpszName; (void)cbNameMax; (void)pcbNameOut; (void)lpszPath; (void)cbPathMax; (void)pcbPathOut; (void)pvOption;
    inst_clear_errors();
    inst_push_error(ODBC_ERROR_USER_CANCELED_, u"User canceled");
    return FALSE;
}

static WINAPI BOOL tt_SQLInstallODBCW(HWND hwndParent, LPCWSTR lpszInfFile, LPCWSTR lpszSrcPath, LPCWSTR lpszDrivers)
{
    (void)hwndParent; (void)lpszInfFile; (void)lpszSrcPath; (void)lpszDrivers;
    inst_clear_errors();
    inst_push_error(ODBC_ERROR_INVALID_INF_, u"Invalid INF file");
    return FALSE;
}

static WINAPI BOOL tt_SQLInstallODBC(HWND hwndParent, LPCSTR lpszInfFile, LPCSTR lpszSrcPath, LPCSTR lpszDrivers)
{
    (void)hwndParent; (void)lpszInfFile; (void)lpszSrcPath; (void)lpszDrivers;
    inst_clear_errors();
    inst_push_error(ODBC_ERROR_INVALID_INF_, u"Invalid INF file");
    return FALSE;
}

static WINAPI BOOL tt_SQLManageDataSources(HWND hwnd)
{
    inst_clear_errors();
    if (!hwnd) {
        inst_push_error(ODBC_ERROR_INVALID_HWND_, u"Invalid window handle");
        return FALSE;
    }
    (void)odbc_check_hwnd(hwnd);
    return TRUE;
}

static WINAPI BOOL tt_SQLRemoveDefaultDataSource(void)
{
    return tt_SQLRemoveDSNFromIniW(reinterpret_cast<LPCWSTR>(u"Default"));
}

static bool read_file_dsn_raw(const char *path, tt::TryBuf &out)
{
    int fd = tt_open_regular_ro(path);
    if (fd < 0) return false;
    constexpr size_t kChunk = 65536;
    char *buf = static_cast<char *>(malloc(kChunk));
    if (!buf) { ::close(fd); errno = ENOMEM; return false; }
    for (;;) {
        ssize_t r = tt_read_some_fd(fd, buf, kChunk);
        if (r < 0) { int e = errno; free(buf); ::close(fd); errno = e; return false; }
        if (r == 0) { free(buf); ::close(fd); return true; }
        if (!out.append(buf, (size_t)r)) { free(buf); ::close(fd); errno = ENOMEM; return false; }
    }
}

static void trim_dsn_span(const char *&p, size_t &n)
{
    while (n && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) { ++p; --n; }
    while (n && (p[n - 1] == ' ' || p[n - 1] == '\t' || p[n - 1] == '\r' || p[n - 1] == '\n')) --n;
}

static bool ieq_dsn_span(const char *p, size_t n, const std::string &rhs)
{
    if (n != rhs.size()) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char a = static_cast<unsigned char>(p[i]);
        unsigned char b = static_cast<unsigned char>(rhs[i]);
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

static WINAPI BOOL tt_SQLWriteFileDSNW(LPCWSTR lpszFileName, LPCWSTR lpszAppName, LPCWSTR lpszKeyName, LPCWSTR lpszString)
{
    inst_clear_errors();
    std::u16string fname, app, key, val;
    if (!lpszFileName || !read_guest_wstr(lpszFileName, SQL_NTS_, fname)) {
        tt_set_last_error(123 /* ERROR_INVALID_NAME */);
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid parameter string");
        return FALSE;
    }
    if (!lpszAppName || !read_guest_wstr(lpszAppName, SQL_NTS_, app) || fname.empty() || app.empty()) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid parameter string");
        return FALSE;
    }
    if (lpszKeyName && !read_guest_wstr(lpszKeyName, SQL_NTS_, key)) return FALSE;
    if (lpszString && !read_guest_wstr(lpszString, SQL_NTS_, val)) return FALSE;

    std::string win_path, sec_u8, key_u8, val_u8;
    if (!tt_u16_to_utf8(fname, win_path) || !tt_u16_to_utf8(app, sec_u8) ||
        (lpszKeyName && !tt_u16_to_utf8(key, key_u8)) ||
        (lpszString && !tt_u16_to_utf8(val, val_u8))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
        return FALSE;
    }
    tt::Malloc<char> unix_path(tt_win_to_unix(win_path.c_str()));
    if (!unix_path.get()) { inst_push_error(ODBC_ERROR_INVALID_PATH_, u"Invalid path"); return FALSE; }

    /* Read existing lines via O_NONBLOCK + S_ISREG fallible helper. */
    tt::TryBuf raw;
    if (!read_file_dsn_raw(unix_path.get(), raw) && errno != ENOENT) {
        tt_set_last_error(errno == EACCES ? ERROR_ACCESS_DENIED : tt_errno_to_win(errno));
        inst_push_error(errno == ENOMEM ? ODBC_ERROR_OUT_OF_MEM_ : ODBC_ERROR_REQUEST_FAILED_, u"Failed to read file DSN");
        return FALSE;
    }

    tt::TryBuf blob;
    auto push_line = [&](const char *p, size_t n) -> bool {
        return (!n || blob.append(p, n)) && blob.append("\r\n", 2);
    };
    auto push_kv = [&]() -> bool {
        return (!key_u8.empty() ? blob.append(key_u8.data(), key_u8.size()) : true) &&
               blob.append("=", 1) &&
               (!val_u8.empty() ? blob.append(val_u8.data(), val_u8.size()) : true) &&
               blob.append("\r\n", 2);
    };
    auto push_sec = [&]() -> bool {
        return blob.append("[", 1) &&
               (!sec_u8.empty() ? blob.append(sec_u8.data(), sec_u8.size()) : true) &&
               blob.append("]\r\n", 3);
    };

    bool in_sec = false, found_sec = false, wrote_key = false;
    const char *data = raw.data();
    size_t len = raw.size(), pos = 0;
    while (pos < len) {
        const char *nl_p = static_cast<const char *>(memchr(data + pos, '\n', len - pos));
        size_t end = nl_p ? static_cast<size_t>(nl_p - data) : len;
        size_t ln_len = (end > pos && data[end - 1] == '\r') ? (end - pos - 1) : (end - pos);
        const char *ln_p = data + pos;
        pos = nl_p ? (end + 1) : len;

        const char *tp = ln_p;
        size_t tn = ln_len;
        trim_dsn_span(tp, tn);
        if (tn >= 2 && tp[0] == '[' && tp[tn - 1] == ']') {
            if (in_sec && !wrote_key && lpszKeyName && lpszString) {
                if (!push_kv()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory"); return FALSE; }
                wrote_key = true;
            }
            const char *np = tp + 1;
            size_t nn = tn - 2;
            trim_dsn_span(np, nn);
            in_sec = ieq_dsn_span(np, nn, sec_u8);
            if (in_sec) {
                found_sec = true;
                if (!lpszKeyName) continue; /* deleting section */
            }
            if (!push_line(ln_p, ln_len)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory"); return FALSE; }
            continue;
        }
        if (in_sec) {
            if (!lpszKeyName) continue; /* deleting section */
            const char *eq_p = static_cast<const char *>(memchr(ln_p, '=', ln_len));
            if (eq_p) {
                const char *kp = ln_p;
                size_t kn = static_cast<size_t>(eq_p - ln_p);
                trim_dsn_span(kp, kn);
                if (ieq_dsn_span(kp, kn, key_u8)) {
                    if (lpszString) {
                        if (!push_kv()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory"); return FALSE; }
                        wrote_key = true;
                    }
                    continue;
                }
            }
        }
        if (!push_line(ln_p, ln_len)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory"); return FALSE; }
    }
    if (in_sec && !wrote_key && lpszKeyName && lpszString) {
        if (!push_kv()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory"); return FALSE; }
        wrote_key = true;
    }
    if (!found_sec && lpszKeyName && lpszString) {
        if (!push_sec() || !push_kv()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory"); return FALSE; }
    }

    if (tt_save_replace(unix_path.get(), blob.data(), blob.size())) {
        tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
        inst_push_error(ODBC_ERROR_REQUEST_FAILED_, u"Failed to write file DSN");
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SQLWriteFileDSN(LPCSTR lpszFileName, LPCSTR lpszAppName, LPCSTR lpszKeyName, LPCSTR lpszString)
{
    inst_clear_errors();
    std::string f, a, k, v;
    if (!lpszFileName || !read_guest_astr(lpszFileName, SQL_NTS_, f)) {
        tt_set_last_error(123 /* ERROR_INVALID_NAME */);
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid parameter string");
        return FALSE;
    }
    if (!lpszAppName || !read_guest_astr(lpszAppName, SQL_NTS_, a)) return FALSE;
    if (lpszKeyName && !read_guest_astr(lpszKeyName, SQL_NTS_, k)) return FALSE;
    if (lpszString && !read_guest_astr(lpszString, SQL_NTS_, v)) return FALSE;
    std::u16string wf, wa, wk, wv;
    if (!tt_acp_to_u16(f, wf) || !tt_acp_to_u16(a, wa) ||
        (lpszKeyName && !tt_acp_to_u16(k, wk)) ||
        (lpszString && !tt_acp_to_u16(v, wv))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
        return FALSE;
    }
    return tt_SQLWriteFileDSNW(
        reinterpret_cast<LPCWSTR>(wf.c_str()), reinterpret_cast<LPCWSTR>(wa.c_str()),
        lpszKeyName ? reinterpret_cast<LPCWSTR>(wk.c_str()) : nullptr,
        lpszString ? reinterpret_cast<LPCWSTR>(wv.c_str()) : nullptr);
}

static bool read_file_dsn_u16(const std::u16string &fname, const std::u16string &app, const std::u16string &key, std::u16string &out_val)
{
    out_val.clear();
    std::string win_path, sec_u8, key_u8;
    if (!tt_u16_to_utf8(fname, win_path) || !tt_u16_to_utf8(app, sec_u8) || !tt_u16_to_utf8(key, key_u8)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
        return false;
    }
    tt::Malloc<char> unix_path(tt_win_to_unix(win_path.c_str()));
    if (!unix_path.get()) {
        inst_push_error(ODBC_ERROR_INVALID_PATH_, u"Invalid path");
        return false;
    }

    tt::TryBuf raw;
    if (!read_file_dsn_raw(unix_path.get(), raw)) {
        tt_set_last_error((errno == ENOENT || errno == ENOTDIR) ? 3u /* ERROR_PATH_NOT_FOUND */ : tt_errno_to_win(errno));
        inst_push_error(errno == ENOMEM ? ODBC_ERROR_OUT_OF_MEM_ : ODBC_ERROR_INVALID_PATH_, u"File DSN not found");
        return false;
    }

    bool in_sec = false;
    const char *data = raw.data();
    size_t len = raw.size(), pos = 0;
    while (pos < len) {
        const char *nl_p = static_cast<const char *>(memchr(data + pos, '\n', len - pos));
        size_t end = nl_p ? static_cast<size_t>(nl_p - data) : len;
        size_t ln_len = (end > pos && data[end - 1] == '\r') ? (end - pos - 1) : (end - pos);
        const char *ln_p = data + pos;
        pos = nl_p ? (end + 1) : len;

        const char *tp = ln_p;
        size_t tn = ln_len;
        trim_dsn_span(tp, tn);
        if (tn >= 2 && tp[0] == '[' && tp[tn - 1] == ']') {
            const char *np = tp + 1;
            size_t nn = tn - 2;
            trim_dsn_span(np, nn);
            in_sec = ieq_dsn_span(np, nn, sec_u8);
            continue;
        }
        if (!in_sec) continue;
        const char *eq_p = static_cast<const char *>(memchr(ln_p, '=', ln_len));
        if (!eq_p) continue;
        const char *kp = ln_p;
        size_t kn = static_cast<size_t>(eq_p - ln_p);
        trim_dsn_span(kp, kn);
        if (ieq_dsn_span(kp, kn, key_u8)) {
            const char *vp = eq_p + 1;
            size_t vn = static_cast<size_t>((ln_p + ln_len) - vp);
            trim_dsn_span(vp, vn);
            if (!tt_utf8_to_u16(vp, vn, out_val)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
                return false;
            }
            return true;
        }
    }
    inst_push_error(ODBC_ERROR_REQUEST_FAILED_, u"Key not found");
    return false;
}

static WINAPI BOOL tt_SQLReadFileDSNW(LPCWSTR lpszFileName, LPCWSTR lpszAppName, LPCWSTR lpszKeyName, LPWSTR lpszString, WORD cbString, WORD *pcbString)
{
    inst_clear_errors();
    std::u16string fname, app, key;
    if (!lpszFileName || !lpszAppName || !lpszKeyName ||
        !read_guest_wstr(lpszFileName, SQL_NTS_, fname) ||
        !read_guest_wstr(lpszAppName, SQL_NTS_, app) ||
        !read_guest_wstr(lpszKeyName, SQL_NTS_, key) ||
        fname.empty() || app.empty() || key.empty()) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid parameter string");
        return FALSE;
    }
    std::u16string val;
    if (!read_file_dsn_u16(fname, app, key, val)) return FALSE;

    WORD len = static_cast<WORD>(std::min<size_t>(val.size(), 65534));
    if (pcbString) {
        if (!tt_probe_write(pcbString, sizeof(WORD)) || !odbc_poke_val(pcbString, len)) {
            inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid output length pointer");
            return FALSE;
        }
    }
    if (lpszString && cbString > 0) {
        if (!tt_probe_write(lpszString, static_cast<size_t>(cbString) * sizeof(WCHAR))) {
            inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid output buffer");
            return FALSE;
        }
        size_t copy = std::min<size_t>(val.size(), static_cast<size_t>(cbString - 1));
        WCHAR nul = 0;
        if ((copy && !tt_poke_copy(lpszString, val.data(), copy * sizeof(WCHAR))) ||
            !tt_poke_copy(lpszString + copy, &nul, sizeof(nul))) {
            inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid output buffer");
            return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SQLReadFileDSN(LPCSTR lpszFileName, LPCSTR lpszAppName, LPCSTR lpszKeyName, LPSTR lpszString, WORD cbString, WORD *pcbString)
{
    inst_clear_errors();
    std::string f, a, k;
    if (!lpszFileName || !lpszAppName || !lpszKeyName ||
        !read_guest_astr(lpszFileName, SQL_NTS_, f) || !read_guest_astr(lpszAppName, SQL_NTS_, a) || !read_guest_astr(lpszKeyName, SQL_NTS_, k) ||
        f.empty() || a.empty() || k.empty()) {
        inst_push_error(ODBC_ERROR_INVALID_STR_, u"Invalid parameter string");
        return FALSE;
    }
    std::u16string wf, wa, wk, val_w;
    if (!tt_acp_to_u16(f, wf) || !tt_acp_to_u16(a, wa) || !tt_acp_to_u16(k, wk)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
        return FALSE;
    }
    if (!read_file_dsn_u16(wf, wa, wk, val_w)) return FALSE;

    std::string val;
    if (!tt_u16_to_acp(val_w, val)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        inst_push_error(ODBC_ERROR_OUT_OF_MEM_, u"Out of memory");
        return FALSE;
    }
    WORD len = static_cast<WORD>(std::min<size_t>(val.size(), 65534));
    if (pcbString) {
        if (!tt_probe_write(pcbString, sizeof(WORD)) || !odbc_poke_val(pcbString, len)) {
            inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid output length pointer");
            return FALSE;
        }
    }
    if (lpszString && cbString > 0) {
        if (!tt_probe_write(lpszString, static_cast<size_t>(cbString))) {
            inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid output buffer");
            return FALSE;
        }
        size_t copy = std::min<size_t>(val.size(), static_cast<size_t>(cbString - 1));
        char nul = '\0';
        if ((copy && !tt_poke_copy(lpszString, val.data(), copy)) ||
            !tt_poke_copy(lpszString + copy, &nul, 1)) {
            inst_push_error(ODBC_ERROR_INVALID_BUFF_LEN_, u"Invalid output buffer");
            return FALSE;
        }
    }
    return TRUE;
}

/* ==========================================================================
 * Win11 / Server 2025 odbc32.dll additional exports (24 new + 34 *A aliases)
 * ========================================================================== */

#ifdef __x86_64__
static HANDLE g_odbc_heap_malloc = nullptr;
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
#endif
static DWORD g_odbc_try_wait_val = 60;
static BYTE *g_odbc_shared_data = nullptr;

static WINAPI SQLRETURN tt_SQLCancelHandle(SQLSMALLINT handle_type, SQLHANDLE handle)
{
    if (!handle) return SQL_INVALID_HANDLE_;
    if (handle_type == SQL_HANDLE_STMT_) return tt_SQLCancel(handle);
    if (handle_type == SQL_HANDLE_DBC_) {
        pthread_mutex_lock(&g_odbc_mutex);
        bool ok = find_handle_locked(SQL_HANDLE_DBC_, handle) != nullptr;
        pthread_mutex_unlock(&g_odbc_mutex);
        return ok ? SQL_SUCCESS_ : SQL_INVALID_HANDLE_;
    }
    return SQL_INVALID_HANDLE_;
}

static WINAPI SQLRETURN tt_SQLCompleteAsync(SQLSMALLINT handle_type, SQLHANDLE handle, SQLSMALLINT *async_ret)
{
    if (!async_ret || !tt_mem_writable(async_ret, sizeof *async_ret)) return SQL_ERROR_;
    *async_ret = static_cast<SQLSMALLINT>(SQL_SUCCESS_);
    if (!handle || (handle_type != SQL_HANDLE_DBC_ && handle_type != SQL_HANDLE_STMT_))
        return SQL_INVALID_HANDLE_;
    pthread_mutex_lock(&g_odbc_mutex);
    bool ok = find_handle_locked(handle_type, handle) != nullptr;
    pthread_mutex_unlock(&g_odbc_mutex);
    return ok ? SQL_SUCCESS_ : SQL_INVALID_HANDLE_;
}

static WINAPI DWORD tt_ODBCGetTryWaitValue(void)
{
    return __atomic_load_n(&g_odbc_try_wait_val, __ATOMIC_RELAXED);
}

static WINAPI BOOL tt_ODBCSetTryWaitValue(DWORD val)
{
    __atomic_store_n(&g_odbc_try_wait_val, val, __ATOMIC_RELAXED);
    return TRUE;
}

static WINAPI SQLRETURN tt_ODBCInternalConnectW(SQLHDBC hdbc, SQLWCHAR *dsn, SQLSMALLINT dsn_len,
                                                SQLWCHAR *uid, SQLSMALLINT uid_len,
                                                SQLWCHAR *pwd, SQLSMALLINT pwd_len,
                                                DWORD a8, DWORD a9)
{
    (void)a8; (void)a9;
    return tt_SQLConnectW(hdbc, dsn, dsn_len, uid, uid_len, pwd, pwd_len);
}

static WINAPI BOOL tt_ODBCQualifyFileDSNW(WCHAR *fname)
{
    if (!fname || !tt_mem_readable(fname, sizeof(WCHAR))) return FALSE;
    return TRUE;
}

static DWORD g_odbc_perf_open_count = 0;
static std::unordered_map<void *, std::vector<std::string>> g_odbc_comp_errors;

static WINAPI DWORD tt_OpenODBCPerfData(const WCHAR *dev_names)
{
    if (dev_names) {
        size_t n = 0;
        if (!tt_safe_wcsnlen(dev_names, 32768, &n))
            return ERROR_INVALID_PARAMETER;
    }
    __atomic_add_fetch(&g_odbc_perf_open_count, 1u, __ATOMIC_ACQ_REL);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_CloseODBCPerfData(void)
{
    DWORD cur = __atomic_load_n(&g_odbc_perf_open_count, __ATOMIC_ACQUIRE);
    while (cur > 0 && !__atomic_compare_exchange_n(&g_odbc_perf_open_count, &cur, cur - 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_CollectODBCPerfData(const WCHAR *val_name, void **data, DWORD *total_bytes, DWORD *num_types)
{
    (void)val_name; (void)data;
    if (total_bytes && tt_mem_writable(total_bytes, sizeof *total_bytes)) (void)odbc_poke_val(total_bytes, static_cast<DWORD>(0));
    if (num_types && tt_mem_writable(num_types, sizeof *num_types)) (void)odbc_poke_val(num_types, static_cast<DWORD>(0));
    return ERROR_SUCCESS;
}

static WINAPI SQLRETURN tt_CursorLibLockDbc(SQLHDBC h, DWORD flags) { (void)flags; return h ? SQL_SUCCESS_ : SQL_INVALID_HANDLE_; }
static WINAPI SQLRETURN tt_CursorLibLockDesc(SQLHDESC h, DWORD flags) { (void)flags; return h ? SQL_SUCCESS_ : SQL_INVALID_HANDLE_; }
static WINAPI SQLRETURN tt_CursorLibLockStmt(SQLHSTMT h, DWORD flags) { (void)flags; return h ? SQL_SUCCESS_ : SQL_INVALID_HANDLE_; }
static WINAPI SQLRETURN tt_CursorLibTransact(SQLHENV henv, SQLHDBC hdbc, SQLUSMALLINT ftype)
{ return tt_SQLTransact(henv, hdbc, ftype); }
static WINAPI BOOL tt_LockHandle(SQLSMALLINT type, SQLHANDLE h, void **out)
{ (void)type; if (out && tt_mem_writable(out, sizeof *out)) (void)odbc_poke_val(out, static_cast<void *>(h)); return h != nullptr ? TRUE : FALSE; }
static WINAPI void *tt_GetODBCSharedData(void)
{
    BYTE *cur = __atomic_load_n(&g_odbc_shared_data, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    BYTE *buf = static_cast<BYTE *>(tt_heap_alloc(64, true));
    if (!buf) return nullptr;
    BYTE *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_odbc_shared_data, &expected, buf, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(buf);
        return expected;
    }
    return buf;
}

static void post_component_error_common(void *err)
{
    if (!err) return;
    tt::SysvScopedLock lk(g_odbc_mutex);
    if (OdbcHandle *obj = find_handle_any_locked(err)) {
        push_diag(obj, SQL_ERROR_, "HY000", 0, u"[Microsoft][ODBC Driver Manager] Component error");
        return;
    }
    auto cit = g_odbc_comp_errors.find(err);
    if (cit == g_odbc_comp_errors.end()) {
        std::vector<std::string> nv;
        if (!tt::try_vec_grow(nv, 1u)) return;
        nv.emplace_back("HY000");
        if (!tt::try_hash_insert_probe(g_odbc_comp_errors)) return;
        g_odbc_comp_errors.emplace(err, std::move(nv));
    } else if (tt::try_vec_grow(cit->second, cit->second.size() + 1u)) {
        cit->second.emplace_back("HY000");
    }
}

static WINAPI void tt_PostComponentError(void *err) { post_component_error_common(err); }
static WINAPI void tt_PostODBCComponentError(void *err) { post_component_error_common(err); }

static WINAPI void tt_PostODBCError(SQLSMALLINT type, SQLHANDLE h, const char *sqlstate, const char *msg)
{
    if (!h) return;
    std::string st_s, msg_s;
    if (sqlstate) read_guest_astr(sqlstate, SQL_NTS_, st_s);
    if (msg) read_guest_astr(msg, SQL_NTS_, msg_s);
    char state5[6] = "HY000";
    if (st_s.size() >= 5) memcpy(state5, st_s.data(), 5);
    std::u16string msg_u16 = a_to_u16(msg_s);
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *obj = type ? find_handle_locked(type, h) : find_handle_any_locked(h);
    if (obj) push_diag(obj, SQL_ERROR_, state5, 0, msg_u16.c_str());
}

static WINAPI SQLRETURN tt_SearchStatusCode(void *err, const char *sqlstate)
{
    if (!err || !sqlstate) return SQL_NO_DATA_;
    std::string st_s;
    if (!read_guest_astr(sqlstate, SQL_NTS_, st_s) || st_s.size() < 5) return SQL_NO_DATA_;
    tt::SysvScopedLock lk(g_odbc_mutex);
    if (OdbcHandle *obj = find_handle_any_locked(err)) {
        for (const auto &d : obj->diags) {
            if (memcmp(d.sqlstate, st_s.data(), 5) == 0) return SQL_SUCCESS_;
        }
        return SQL_NO_DATA_;
    }
    auto it = g_odbc_comp_errors.find(err);
    if (it != g_odbc_comp_errors.end()) {
        for (const auto &s : it->second) {
            if (s.size() >= 5 && memcmp(s.data(), st_s.data(), 5) == 0) return SQL_SUCCESS_;
        }
    }
    return SQL_NO_DATA_;
}

static WINAPI void tt_VFreeErrors(void *err_queue)
{
    if (!err_queue) return;
    tt::SysvScopedLock lk(g_odbc_mutex);
    if (OdbcHandle *obj = find_handle_any_locked(err_queue))
        clear_diags(obj);
    g_odbc_comp_errors.erase(err_queue);
}

static WINAPI SQLRETURN tt_VRetrieveDriverErrorsRowCol(SQLSMALLINT type, SQLHANDLE h, void *a3, void *a4, void *a5, void *a6)
{
    (void)a3; (void)a4; (void)a5; (void)a6;
    if (!h) return SQL_INVALID_HANDLE_;
    tt::SysvScopedLock lk(g_odbc_mutex);
    OdbcHandle *obj = type ? find_handle_locked(type, h) : find_handle_any_locked(h);
    if (!obj) return SQL_INVALID_HANDLE_;
    return obj->diags.empty() ? SQL_NO_DATA_ : SQL_SUCCESS_;
}

static WINAPI BOOL tt_ValidateErrorQueue(void *err_queue, DWORD flags)
{
    if (!err_queue) return FALSE;
    bool readable = tt_mem_readable(err_queue, sizeof(void *));
    tt::SysvScopedLock lk(g_odbc_mutex);
    if (find_handle_any_locked(err_queue) != nullptr) return TRUE;
    if (g_odbc_comp_errors.count(err_queue)) return TRUE;
    return (flags == 0 && readable) ? TRUE : FALSE;
}
static WINAPI LONG tt_DllBidEntryPoint(void *a1, ULONG a2, const char *a3, ULONG a4, void *a5, void *a6, void *a7, void *a8, void *a9)
{ (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; return 0; }

/* ==========================================================================
 * Export Tables: odbc32 (176) + odbccp32 (52) + odbccu32 (36) = 264 REAL-Wine
 * ========================================================================== */

TT_EXPORTS("odbc32", odbc32,
#ifdef __x86_64__
    { "g_hHeapMalloc", (void *)&g_odbc_heap_malloc },
#endif
    TT_X(CloseODBCPerfData), TT_X(CollectODBCPerfData), TT_X(OpenODBCPerfData),
    TT_X(CursorLibLockDbc), TT_X(CursorLibLockDesc), TT_X(CursorLibLockStmt), TT_X(CursorLibTransact),
    TT_X(DllBidEntryPoint), TT_X(GetODBCSharedData), TT_X(LockHandle),
    TT_X(ODBCGetTryWaitValue), TT_X(ODBCSetTryWaitValue), TT_X(ODBCInternalConnectW), TT_X(ODBCQualifyFileDSNW),
    TT_X(PostComponentError), TT_X(PostODBCComponentError), TT_X(PostODBCError),
    TT_X(SQLCancelHandle), TT_X(SQLCompleteAsync),
    TT_X(SearchStatusCode), TT_X(VFreeErrors), TT_X(VRetrieveDriverErrorsRowCol), TT_X(ValidateErrorQueue),
    { "SQLBrowseConnectA", (void *)tt_SQLBrowseConnect },
    { "SQLColAttributeA", (void *)tt_SQLColAttribute },
    { "SQLColAttributesA", (void *)tt_SQLColAttributes },
    { "SQLColumnPrivilegesA", (void *)tt_SQLColumnPrivileges },
    { "SQLColumnsA", (void *)tt_SQLColumns },
    { "SQLConnectA", (void *)tt_SQLConnect },
    { "SQLDescribeColA", (void *)tt_SQLDescribeCol },
    { "SQLDriversA", (void *)tt_SQLDrivers },
    { "SQLErrorA", (void *)tt_SQLError },
    { "SQLExecDirectA", (void *)tt_SQLExecDirect },
    { "SQLForeignKeysA", (void *)tt_SQLForeignKeys },
    { "SQLGetConnectAttrA", (void *)tt_SQLGetConnectAttr },
    { "SQLGetConnectOptionA", (void *)tt_SQLGetConnectOption },
    { "SQLGetCursorNameA", (void *)tt_SQLGetCursorName },
    { "SQLGetDescFieldA", (void *)tt_SQLGetDescField },
    { "SQLGetDescRecA", (void *)tt_SQLGetDescRec },
    { "SQLGetDiagFieldA", (void *)tt_SQLGetDiagField },
    { "SQLGetInfoA", (void *)tt_SQLGetInfo },
    { "SQLGetStmtAttrA", (void *)tt_SQLGetStmtAttr },
    { "SQLGetTypeInfoA", (void *)tt_SQLGetTypeInfo },
    { "SQLNativeSqlA", (void *)tt_SQLNativeSql },
    { "SQLPrepareA", (void *)tt_SQLPrepare },
    { "SQLPrimaryKeysA", (void *)tt_SQLPrimaryKeys },
    { "SQLProcedureColumnsA", (void *)tt_SQLProcedureColumns },
    { "SQLProceduresA", (void *)tt_SQLProcedures },
    { "SQLSetConnectAttrA", (void *)tt_SQLSetConnectAttr },
    { "SQLSetConnectOptionA", (void *)tt_SQLSetConnectOption },
    { "SQLSetCursorNameA", (void *)tt_SQLSetCursorName },
    { "SQLSetDescFieldA", (void *)tt_SQLSetDescField },
    { "SQLSetStmtAttrA", (void *)tt_SQLSetStmtAttr },
    { "SQLSpecialColumnsA", (void *)tt_SQLSpecialColumns },
    { "SQLStatisticsA", (void *)tt_SQLStatistics },
    { "SQLTablePrivilegesA", (void *)tt_SQLTablePrivileges },
    { "SQLTablesA", (void *)tt_SQLTables },
    TT_X(SQLAllocConnect),
    TT_X(SQLAllocEnv),
    TT_X(SQLAllocHandle),
    TT_X(SQLAllocHandleStd),
    TT_X(SQLAllocStmt),
    TT_X(SQLBindCol),
    TT_X(SQLBindParam),
    TT_X(SQLBindParameter),
    TT_X(SQLBrowseConnect),
    TT_X(SQLBrowseConnectW),
    TT_X(SQLBulkOperations),
    TT_X(SQLCancel),
    TT_X(SQLCloseCursor),
    TT_X(SQLColAttribute),
    TT_X(SQLColAttributeW),
    TT_X(SQLColAttributes),
    TT_X(SQLColAttributesW),
    TT_X(SQLColumnPrivileges),
    TT_X(SQLColumnPrivilegesW),
    TT_X(SQLColumns),
    TT_X(SQLColumnsW),
    TT_X(SQLConnect),
    TT_X(SQLConnectW),
    TT_X(SQLCopyDesc),
    TT_X(SQLDataSources),
    TT_X(SQLDataSourcesA),
    TT_X(SQLDataSourcesW),
    TT_X(SQLDescribeCol),
    TT_X(SQLDescribeColW),
    TT_X(SQLDescribeParam),
    TT_X(SQLDisconnect),
    TT_X(SQLDriverConnect),
    TT_X(SQLDriverConnectA),
    TT_X(SQLDriverConnectW),
    TT_X(SQLDrivers),
    TT_X(SQLDriversW),
    TT_X(SQLEndTran),
    TT_X(SQLError),
    TT_X(SQLErrorW),
    TT_X(SQLExecDirect),
    TT_X(SQLExecDirectW),
    TT_X(SQLExecute),
    TT_X(SQLExtendedFetch),
    TT_X(SQLFetch),
    TT_X(SQLFetchScroll),
    TT_X(SQLForeignKeys),
    TT_X(SQLForeignKeysW),
    TT_X(SQLFreeConnect),
    TT_X(SQLFreeEnv),
    TT_X(SQLFreeHandle),
    TT_X(SQLFreeStmt),
    TT_X(SQLGetConnectAttr),
    TT_X(SQLGetConnectAttrW),
    TT_X(SQLGetConnectOption),
    TT_X(SQLGetConnectOptionW),
    TT_X(SQLGetCursorName),
    TT_X(SQLGetCursorNameW),
    TT_X(SQLGetData),
    TT_X(SQLGetDescField),
    TT_X(SQLGetDescFieldW),
    TT_X(SQLGetDescRec),
    TT_X(SQLGetDescRecW),
    TT_X(SQLGetDiagField),
    TT_X(SQLGetDiagFieldW),
    TT_X(SQLGetDiagRec),
    TT_X(SQLGetDiagRecA),
    TT_X(SQLGetDiagRecW),
    TT_X(SQLGetEnvAttr),
    TT_X(SQLGetFunctions),
    TT_X(SQLGetInfo),
    TT_X(SQLGetInfoW),
    TT_X(SQLGetStmtAttr),
    TT_X(SQLGetStmtAttrW),
    TT_X(SQLGetStmtOption),
    TT_X(SQLGetTypeInfo),
    TT_X(SQLGetTypeInfoW),
    TT_X(SQLMoreResults),
    TT_X(SQLNativeSql),
    TT_X(SQLNativeSqlW),
    TT_X(SQLNumParams),
    TT_X(SQLNumResultCols),
    TT_X(SQLParamData),
    TT_X(SQLParamOptions),
    TT_X(SQLPrepare),
    TT_X(SQLPrepareW),
    TT_X(SQLPrimaryKeys),
    TT_X(SQLPrimaryKeysW),
    TT_X(SQLProcedureColumns),
    TT_X(SQLProcedureColumnsW),
    TT_X(SQLProcedures),
    TT_X(SQLProceduresW),
    TT_X(SQLPutData),
    TT_X(SQLRowCount),
    TT_X(SQLSetConnectAttr),
    TT_X(SQLSetConnectAttrW),
    TT_X(SQLSetConnectOption),
    TT_X(SQLSetConnectOptionW),
    TT_X(SQLSetCursorName),
    TT_X(SQLSetCursorNameW),
    TT_X(SQLSetDescField),
    TT_X(SQLSetDescFieldW),
    TT_X(SQLSetDescRec),
    TT_X(SQLSetEnvAttr),
    TT_X(SQLSetParam),
    TT_X(SQLSetPos),
    TT_X(SQLSetScrollOptions),
    TT_X(SQLSetStmtAttr),
    TT_X(SQLSetStmtAttrW),
    TT_X(SQLSetStmtOption),
    TT_X(SQLSpecialColumns),
    TT_X(SQLSpecialColumnsW),
    TT_X(SQLStatistics),
    TT_X(SQLStatisticsW),
    TT_X(SQLTablePrivileges),
    TT_X(SQLTablePrivilegesW),
    TT_X(SQLTables),
    TT_X(SQLTablesW),
    TT_X(SQLTransact))

static WINAPI BOOL tt_SQLCreateDataSourceEx(HWND hwnd, const char *dsn, const char *drv, WORD flags)
{
    (void)drv; (void)flags;
    return tt_SQLCreateDataSource(hwnd, dsn);
}
static WINAPI BOOL tt_SQLCreateDataSourceExW(HWND hwnd, const WCHAR *dsn, const WCHAR *drv, WORD flags)
{
    (void)drv; (void)flags;
    return tt_SQLCreateDataSourceW(hwnd, dsn);
}
static WINAPI INT_PTR tt_SelectTransDlg(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (msg == 0x0110u /* WM_INITDIALOG */) return 1;
    if (msg == 0x0111u /* WM_COMMAND */) {
        WORD id = (WORD)(wp & 0xFFFFu);
        if (id == 1 /* IDOK */ || id == 2 /* IDCANCEL */) {
            auto pEndDialog = (BOOL (WINAPI *)(HWND, INT_PTR))ODBC_BUILTIN("user32", "EndDialog");
            if (pEndDialog && hwnd) pEndDialog(hwnd, (INT_PTR)id);
            return 1;
        }
    }
    return 0;
}

static BOOL odbc_fill_listbox_w(HWND hDlg, int idListBox, const std::vector<std::pair<std::u16string, std::u16string>> &items)
{
    auto pGetDlgItem = (HWND (WINAPI *)(HWND, int))ODBC_BUILTIN("user32", "GetDlgItem");
    auto pSendMessageW = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))ODBC_BUILTIN("user32", "SendMessageW");
    if (!pGetDlgItem || !pSendMessageW) return FALSE;
    HWND hLb = pGetDlgItem(hDlg, idListBox);
    if (!hLb) return FALSE;
    pSendMessageW(hLb, 0x0184u /* LB_RESETCONTENT */, 0, 0);
    for (const auto &it : items) {
        size_t bytes = (it.first.size() + 1) * sizeof(WCHAR);
        WCHAR *gstr = (WCHAR *)tt_heap_alloc(bytes, false);
        if (!gstr) continue;
        memcpy(gstr, it.first.c_str(), bytes);
        pSendMessageW(hLb, 0x0180u /* LB_ADDSTRING */, 0, (LPARAM)gstr);
        tt_heap_free(gstr);
    }
    return TRUE;
}

static WINAPI BOOL tt_SQLLoadDriverListBox(HWND hDlg, int idListBox)
{
    inst_clear_errors();
    if (!hDlg) {
        inst_push_error(ODBC_ERROR_INVALID_HWND_, u"Invalid window handle");
        return FALSE;
    }
    std::vector<std::pair<std::u16string, std::u16string>> items;
    collect_drivers_from_registry(items);
    return odbc_fill_listbox_w(hDlg, idListBox, items);
}

static WINAPI BOOL tt_SQLLoadDataSourcesListBox(HWND hDlg, int idListBox, WORD fRequest)
{
    inst_clear_errors();
    if (!hDlg) {
        inst_push_error(ODBC_ERROR_INVALID_HWND_, u"Invalid window handle");
        return FALSE;
    }
    SQLUSMALLINT dir = SQL_FETCH_FIRST_;
    if (fRequest == ODBC_USER_DSN_) dir = SQL_FETCH_FIRST_USER_;
    else if (fRequest == ODBC_SYSTEM_DSN_) dir = SQL_FETCH_FIRST_SYSTEM_;
    else if (fRequest != 0 /* ODBC_BOTH_DSN */) {
        inst_push_error(ODBC_ERROR_INVALID_REQUEST_TYPE_, u"Invalid request type");
        return FALSE;
    }
    std::vector<std::pair<std::u16string, std::u16string>> items;
    collect_dsns_from_registry(dir, items);
    return odbc_fill_listbox_w(hDlg, idListBox, items);
}

TT_EXPORTS("odbccp32", odbccp32,
    TT_X(ODBCCPlApplet),
    TT_X(SQLConfigDataSource),
    TT_X(SQLConfigDataSourceW),
    TT_X(SQLConfigDriver),
    TT_X(SQLConfigDriverW),
    TT_X(SQLCreateDataSource),
    TT_X(SQLCreateDataSourceEx),
    TT_X(SQLCreateDataSourceExW),
    TT_X(SQLCreateDataSourceW),
    TT_X(SQLLoadDataSourcesListBox),
    TT_X(SQLLoadDriverListBox),
    TT_X(SelectTransDlg),
    TT_X(SQLGetAvailableDrivers),
    TT_X(SQLGetAvailableDriversW),
    TT_X(SQLGetConfigMode),
    TT_X(SQLGetInstalledDrivers),
    TT_X(SQLGetInstalledDriversW),
    TT_X(SQLGetPrivateProfileString),
    TT_X(SQLGetPrivateProfileStringW),
    TT_X(SQLGetTranslator),
    TT_X(SQLGetTranslatorW),
    TT_X(SQLInstallDriver),
    TT_X(SQLInstallDriverEx),
    TT_X(SQLInstallDriverExW),
    TT_X(SQLInstallDriverManager),
    TT_X(SQLInstallDriverManagerW),
    TT_X(SQLInstallDriverW),
    TT_X(SQLInstallODBC),
    TT_X(SQLInstallODBCW),
    TT_X(SQLInstallTranslator),
    TT_X(SQLInstallTranslatorEx),
    TT_X(SQLInstallTranslatorExW),
    TT_X(SQLInstallTranslatorW),
    TT_X(SQLInstallerError),
    TT_X(SQLInstallerErrorW),
    TT_X(SQLManageDataSources),
    TT_X(SQLPostInstallerError),
    TT_X(SQLPostInstallerErrorW),
    TT_X(SQLReadFileDSN),
    TT_X(SQLReadFileDSNW),
    TT_X(SQLRemoveDSNFromIni),
    TT_X(SQLRemoveDSNFromIniW),
    TT_X(SQLRemoveDefaultDataSource),
    TT_X(SQLRemoveDriver),
    TT_X(SQLRemoveDriverManager),
    TT_X(SQLRemoveDriverW),
    TT_X(SQLRemoveTranslator),
    TT_X(SQLRemoveTranslatorW),
    TT_X(SQLSetConfigMode),
    TT_X(SQLValidDSN),
    TT_X(SQLValidDSNW),
    TT_X(SQLWriteDSNToIni),
    TT_X(SQLWriteDSNToIniW),
    TT_X(SQLWriteFileDSN),
    TT_X(SQLWriteFileDSNW),
    TT_X(SQLWritePrivateProfileString),
    TT_X(SQLWritePrivateProfileStringW))

TT_EXPORTS("odbccu32", odbccu32,
    TT_X(SQLBindCol),
    TT_X(SQLBindParameter),
    TT_X(SQLBulkOperations),
    TT_X(SQLCancel),
    TT_X(SQLCloseCursor),
    TT_X(SQLEndTran),
    TT_X(SQLExecDirect),
    TT_X(SQLExecute),
    TT_X(SQLExtendedFetch),
    TT_X(SQLFetch),
    TT_X(SQLFetchScroll),
    TT_X(SQLFreeHandle),
    TT_X(SQLFreeStmt),
    TT_X(SQLGetData),
    TT_X(SQLGetDescField),
    TT_X(SQLGetDescRec),
    TT_X(SQLGetInfo),
    TT_X(SQLGetStmtAttr),
    TT_X(SQLGetStmtOption),
    TT_X(SQLMoreResults),
    TT_X(SQLNativeSql),
    TT_X(SQLNumParams),
    TT_X(SQLParamData),
    TT_X(SQLParamOptions),
    TT_X(SQLPrepare),
    TT_X(SQLPutData),
    TT_X(SQLRowCount),
    TT_X(SQLSetConnectAttr),
    TT_X(SQLSetConnectOption),
    TT_X(SQLSetDescField),
    TT_X(SQLSetDescRec),
    TT_X(SQLSetPos),
    TT_X(SQLSetScrollOptions),
    TT_X(SQLSetStmtAttr),
    TT_X(SQLSetStmtOption),
    TT_X(SQLTransact))

#ifndef __x86_64__
static tt_export odbc32_data_exp[1];
static tt_export_table odbc32_data_tab = { "odbc32", odbc32_data_exp, 1, NULL };
__attribute__((constructor)) static void odbc32_data_init(void)
{
    auto *h = static_cast<HANDLE *>(tt_low_data_alloc(sizeof(HANDLE), alignof(HANDLE)));
    if (!h) return;
    *h = nullptr;
    odbc32_data_exp[0] = { "g_hHeapMalloc", (void *)h };
    tt_register_exports(&odbc32_data_tab);
}
#endif
