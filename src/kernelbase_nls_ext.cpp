/*
 * Topic 549: kernelbase.dll Wave KB-4 — 56 NLS, Locale, MUI, TimeZone, String,
 * Console & Shlwapi exports (plan-kernel-waves.md KB-4).
 *
 * All 56 exports are registered under TT_EXPORTS("kernelbase", ...):
 *   - 18 shared with kernel32.dll (absent from src/kernelbase_only.inc, so the
 *     loader's base forwarder exposes them automatically on BOTH kernelbase.dll
 *     and kernel32.dll).
 *   - 38 kernelbase-only (listed in src/kernelbase_only.inc, so they never leak
 *     into kernel32.dll).
 *
 * Groups:
 *   1. Documented NLS / MUI / TZ / String (7)
 *   2. Console Aliases & Event (5, all shared kernel32)
 *   3. 8-Bit / Unicode Routine Getters (4)
 *   4. TimeZone Internals (4)
 *   5. Globalization User Settings Registry Key (3)
 *   6. CodePage & MBCS Helpers (4)
 *   7. Locale, Calendar & User Override Internals (15)
 *   8. NLS Policy / ETW / Cache / Dispatch Internals (9)
 *   9. Resource / Indirect String / MUI Cache Internals (5)
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "util/ascii.h"
#include "util/guest_probe.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_scratch.h"
#include "util/handle_rights.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <new>
#include "codepage.h"
#include "nls.h"
#include "timezones.h"

#include <algorithm>
#include <atomic>
#include <deque>
#include <limits.h>
#include <map>
#include <set>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <time.h>
#include <unordered_map>
#include <utility>
#include <vector>

extern void tt_tz_invalidate_cache(void);
extern void tt_geo_each_name(DWORD cls, bool (*fn)(const char *name, void *ctx), void *ctx);
extern void tt_set_tz_override(const void *tzi_in);
extern void tt_con_snapshot_alias_exes(std::vector<std::u16string> &out);
extern bool tt_con_snapshot_aliases(const std::u16string &exe_lower,
                                    std::vector<std::pair<std::u16string, std::u16string>> &out);
extern BOOL tt_file_read_obj(tt_object *raw, DWORD ha, void *buf, DWORD n, DWORD *nread, void *ov);
extern BOOL tt_file_write_obj(tt_object *raw, DWORD ha, const void *buf, DWORD n, DWORD *written, void *ov);
extern BOOL tt_file_flush_obj(tt_object *raw, DWORD acc);
extern BOOL tt_ov_wait_file_obj(void *ovp, DWORD *n);

bool tt_get_dtz_override(void *dtzi_out);
void tt_set_dtz_override(const void *dtzi);
void tt_clear_dtz_override(void);

namespace {

typedef LONG HRESULT;
typedef HANDLE HKEY;

#ifndef S_OK
#define S_OK ((HRESULT)0)
#endif
#ifndef E_INVALIDARG
#define E_INVALIDARG ((HRESULT)0x80070057)
#endif
#ifndef E_OUTOFMEMORY
#define E_OUTOFMEMORY ((HRESULT)0x8007000E)
#endif
#ifndef E_ACCESSDENIED
#define E_ACCESSDENIED ((HRESULT)0x80070005)
#endif
#ifndef E_FAIL
#define E_FAIL ((HRESULT)0x80004005)
#endif

constexpr DWORD ERROR_INVALID_FLAGS_KB4          = 1004;
constexpr DWORD ERROR_RESOURCE_NAME_NOT_FOUND_KB4 = 1814;
constexpr DWORD ERROR_NOT_FOUND_KB4              = 1168;
constexpr DWORD ERROR_OUTOFMEMORY_KB4            = 14;

constexpr NTSTATUS ST_SUCCESS_KB4          = 0;
constexpr NTSTATUS ST_ACCESS_VIOLATION_KB4 = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE_KB4   = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAM_KB4    = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY_KB4        = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_NOT_FOUND_KB4        = (NTSTATUS)0xC0000225;

constexpr HRESULT hr_from_win32_kb4(DWORD err)
{
    return err == 0 ? S_OK : (HRESULT)((err & 0xFFFFu) | 0x80070000u);
}

/* Exact Win32 ABI structures */
struct SYSTEMTIME_KB4 {
    WORD wYear;
    WORD wMonth;
    WORD wDayOfWeek;
    WORD wDay;
    WORD wHour;
    WORD wMinute;
    WORD wSecond;
    WORD wMilliseconds;
};
static_assert(sizeof(SYSTEMTIME_KB4) == 16, "SYSTEMTIME ABI size");

struct TIME_ZONE_INFORMATION_KB4 {
    LONG Bias;
    WCHAR StandardName[32];
    SYSTEMTIME_KB4 StandardDate;
    LONG StandardBias;
    WCHAR DaylightName[32];
    SYSTEMTIME_KB4 DaylightDate;
    LONG DaylightBias;
};
static_assert(sizeof(TIME_ZONE_INFORMATION_KB4) == 172, "TIME_ZONE_INFORMATION ABI size");

struct DYNAMIC_TIME_ZONE_INFORMATION_KB4 {
    TIME_ZONE_INFORMATION_KB4 tz;
    WCHAR TimeZoneKeyName[128];
    BYTE DynamicDaylightTimeDisabled;
};
static_assert(sizeof(DYNAMIC_TIME_ZONE_INFORMATION_KB4) == 432, "DYNAMIC_TIME_ZONE_INFORMATION ABI size");

struct EVENT_DATA_DESCRIPTOR_KB4 {
    ULONGLONG Ptr;
    ULONG Size;
    union {
        ULONG Reserved;
        struct {
            BYTE Type;
            BYTE Reserved1;
            USHORT Reserved2;
        };
    };
};
static_assert(sizeof(EVENT_DATA_DESCRIPTOR_KB4) == 16, "EVENT_DATA_DESCRIPTOR ABI size");

/* ============================================================================
 * Core RAII, Probing & Guest-Heap Scratch Utilities
 * ============================================================================ */

using SaveLastError = tt::KeepLastError;
using GuestScratch = tt::GuestScratchBuf;

template <class Fn>
static Fn builtin_fn(void **slot, const char *dll, const char *name)
{
    return (Fn)tt_cached_builtin(slot, dll, name);
}

static bool probe_copy_wstr(const WCHAR *p, std::u16string &out, size_t max_chars, DWORD *err = nullptr)
{
    return tt_probe_copy_wstr_err(p, out, max_chars < SIZE_MAX ? max_chars + 1 : SIZE_MAX, err);
}

static bool probe_copy_wstr_n(const WCHAR *p, int cch, std::u16string &out, size_t max_chars, DWORD *err = nullptr)
{
    out.clear();
    if (!p || cch < -1) { if (err) *err = ERROR_INVALID_PARAMETER; return false; }
    if (cch < 0) return probe_copy_wstr(p, out, max_chars, err);
    if ((size_t)cch > max_chars) { if (err) *err = ERROR_INVALID_PARAMETER; return false; }
    if (cch == 0) return true;
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>((size_t)cch, sizeof(WCHAR), &bytes) || !tt_probe_read(p, bytes)) {
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    if (!tt_probe_try_resize_str(out, (size_t)cch)) {
        if (err) *err = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    if (!tt_peek_copy(&out[0], p, bytes)) {
        out.clear();
        if (err) *err = ERROR_NOACCESS;
        return false;
    }
    return true;
}

static bool probe_copy_astr(const char *p, std::string &out, size_t max_chars, DWORD *err = nullptr)
{
    return tt_probe_copy_astr_err(p, out, max_chars < SIZE_MAX ? max_chars + 1 : SIZE_MAX, err);
}

static std::u16string to_lower_ascii(const std::u16string &s) { return tt_u16_ascii_lower(s); }

static WCHAR fold_wchar_upper(WCHAR c)
{
    return tt_upcase16(c);
}

/* Guest-heap-safe registry helpers (NEVER pass host stack pointers to Reg* APIs). */
static const HKEY HKCU_KB4 = (HKEY)(ULONG_PTR)0x80000001u;
static const HKEY HKLM_KB4 = (HKEY)(ULONG_PTR)0x80000002u;
constexpr DWORD KEY_READ_KB4      = 0x20019u;
constexpr DWORD KEY_WRITE_KB4     = 0x20006u;
constexpr DWORD RRF_RT_REG_SZ_KB4 = 0x00000002u;
constexpr DWORD RRF_RT_REG_DW_KB4 = 0x00000010u;

static bool reg_read_sz_guest(HKEY root, const char16_t *subkey, const char16_t *value, std::u16string &out)
{
    SaveLastError save_le;
    out.clear();
    static void *s_get;
    typedef LONG (WINAPI *RegGetValueW_t)(HKEY, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    auto pGet = builtin_fn<RegGetValueW_t>(&s_get, "advapi32", "RegGetValueW");
    if (!pGet || !subkey || !value) return false;

    size_t sub_len = 0; while (subkey[sub_len]) sub_len++;
    size_t val_len = 0; while (value[val_len]) val_len++;
    size_t sub_off = 0;
    size_t val_off = ((sub_len + 1) * sizeof(WCHAR) + 7) & ~(size_t)7;
    size_t cb_off  = (val_off + (val_len + 1) * sizeof(WCHAR) + 7) & ~(size_t)7;
    size_t buf_off = cb_off + 8;
    size_t out_bytes = 2048;

    for (;;) {
        size_t total = 0;
        if (!tt::checked_add<size_t>(buf_off, out_bytes, &total)) return false;
        GuestScratch sc(total);
        if (!sc) return false;
        WCHAR *g_sub = (WCHAR *)(sc.ptr + sub_off);
        WCHAR *g_val = (WCHAR *)(sc.ptr + val_off);
        DWORD *g_cb  = (DWORD *)(sc.ptr + cb_off);
        WCHAR *g_buf = (WCHAR *)(sc.ptr + buf_off);
        memcpy(g_sub, subkey, (sub_len + 1) * sizeof(WCHAR));
        memcpy(g_val, value, (val_len + 1) * sizeof(WCHAR));
        *g_cb = (DWORD)(out_bytes > 0xFFFFFFFFu ? 0xFFFFFFFFu : out_bytes);

        LONG r = pGet(root, g_sub, g_val, RRF_RT_REG_SZ_KB4, nullptr, g_buf, g_cb);
        if (r == 234 /* ERROR_MORE_DATA */ && *g_cb > out_bytes) {
            out_bytes = *g_cb;
            continue;
        }
        if (r != ERROR_SUCCESS) return false;
        size_t got_bytes = (*g_cb < out_bytes) ? (size_t)*g_cb : out_bytes;
        size_t chars = got_bytes / sizeof(WCHAR);
        while (chars > 0 && g_buf[chars - 1] == 0) chars--;
        if (!tt_probe_try_resize_str(out, chars)) return false;
        if (chars) memcpy(&out[0], g_buf, chars * sizeof(WCHAR));
        return true;
    }
}

static bool reg_read_dword_guest(HKEY root, const char16_t *subkey, const char16_t *value, DWORD *out)
{
    SaveLastError save_le;
    static void *s_get;
    typedef LONG (WINAPI *RegGetValueW_t)(HKEY, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    auto pGet = builtin_fn<RegGetValueW_t>(&s_get, "advapi32", "RegGetValueW");
    if (!pGet || !subkey || !value || !out) return false;

    size_t sub_len = 0; while (subkey[sub_len]) sub_len++;
    size_t val_len = 0; while (value[val_len]) val_len++;
    size_t sub_off = 0;
    size_t val_off = ((sub_len + 1) * sizeof(WCHAR) + 7) & ~(size_t)7;
    size_t cb_off  = (val_off + (val_len + 1) * sizeof(WCHAR) + 7) & ~(size_t)7;
    size_t dw_off  = cb_off + 8;
    size_t total   = dw_off + 8;

    GuestScratch sc(total);
    if (!sc) return false;
    WCHAR *g_sub = (WCHAR *)(sc.ptr + sub_off);
    WCHAR *g_val = (WCHAR *)(sc.ptr + val_off);
    DWORD *g_cb  = (DWORD *)(sc.ptr + cb_off);
    DWORD *g_dw  = (DWORD *)(sc.ptr + dw_off);
    memcpy(g_sub, subkey, (sub_len + 1) * sizeof(WCHAR));
    memcpy(g_val, value, (val_len + 1) * sizeof(WCHAR));
    *g_cb = sizeof(DWORD);

    LONG r = pGet(root, g_sub, g_val, RRF_RT_REG_DW_KB4, nullptr, g_dw, g_cb);
    if (r != ERROR_SUCCESS) return false;
    *out = *g_dw;
    return true;
}

/* ============================================================================
 * Shared State: Dynamic TZ, NLS Cache Generation, Console Event, MUI Cache
 * ============================================================================ */

static pthread_mutex_t g_dtz_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_dtz_has_override = false;
static DYNAMIC_TIME_ZONE_INFORMATION_KB4 g_dtz_override{};
static std::atomic<bool> g_tz_redirection_enabled{false};
static std::atomic<ULONG> g_tz_cache_gen{1};
static std::atomic<ULONG> g_nls_cache_update_count{1};
static std::atomic<bool> g_last_console_event_active{false};

/* Bounded guest-heap cached internal nodes (NEVER expose raw host heap pointers!) */
constexpr DWORD CP_HASH_MAGIC_KB4  = 0x4350484Eu; /* 'CPHN' */
constexpr DWORD LOC_HASH_MAGIC_KB4 = 0x4C4F434Eu; /* 'LOCN' */
constexpr DWORD CAL_NODE_MAGIC_KB4 = 0x43414C4Eu; /* 'CALN' */

struct CP_HASH_NODE_KB4 {
    DWORD Magic;
    UINT CodePage;
    DWORD MaxCharSize;
    WORD DefaultChar;
    WORD UnicodeDefaultChar;
};

struct LOC_HASH_NODE_KB4 {
    DWORD Magic;
    DWORD Lcid;
    WCHAR Name[86];
};

struct CAL_NODE_KB4 {
    DWORD Magic;
    DWORD CalId;
    DWORD Lcid;
};

static pthread_mutex_t g_nodes_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<UINT, CP_HASH_NODE_KB4 *> g_cp_nodes;
static std::unordered_map<std::u16string, LOC_HASH_NODE_KB4 *> g_loc_nodes;
static std::unordered_map<uint64_t, CAL_NODE_KB4 *> g_cal_nodes;
static std::unordered_map<std::u16string, WCHAR *> g_cal_strings;

static bool is_supported_cp(UINT cp)
{
    if (cp == 65001 || cp == 65000 || cp == 1200 || cp == 1201) return true;
    return tt_cp_find(cp) != nullptr;
}

static WCHAR *intern_guest_wstr(const std::u16string &s)
{
    {
        tt::ScopedLock lk(g_nodes_lock);
        auto it = g_cal_strings.find(s);
        if (it != g_cal_strings.end()) return it->second;
    }
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    WCHAR *g = (WCHAR *)tt_heap_alloc(bytes, true);
    if (!g) return nullptr;
    if (!s.empty()) memcpy(g, s.c_str(), s.size() * sizeof(WCHAR));
    g[s.size()] = 0;
    WCHAR *res = nullptr;
    {
        tt::ScopedLock lk(g_nodes_lock);
        auto it = g_cal_strings.find(s);
        if (it != g_cal_strings.end()) res = it->second;
        else if (tt::try_hash_insert_probe(g_cal_strings, (s.size() + 1u) * sizeof(char16_t))) {
            g_cal_strings.emplace(s, g); res = g; g = nullptr;
        }
    }
    if (g) tt_heap_free(g);
    return res;
}

static const tt_nls_locale *locale_from_hash_node(void *node, bool *valid_out = nullptr)
{
    if (valid_out) *valid_out = true;
    if (!node) return tt_nls_user();
    /* Allow direct LCID integer if caller passed a small value <= 0xFFFFF */
    uintptr_t raw = (uintptr_t)node;
    if (raw <= 0xFFFFFu) {
        const tt_nls_locale *l = tt_nls_from_lcid((DWORD)raw);
        if (!l && valid_out) *valid_out = false;
        return l;
    }
    LOC_HASH_NODE_KB4 snap{};
    NTSTATUS st = 0;
    if (!tt_probe_read_val((const LOC_HASH_NODE_KB4 *)node, &snap, &st) || snap.Magic != LOC_HASH_MAGIC_KB4) {
        if (valid_out) *valid_out = false;
        return nullptr;
    }
    snap.Name[85] = 0;
    const tt_nls_locale *l = tt_nls_from_name(snap.Name);
    if (!l && snap.Lcid) l = tt_nls_from_lcid(snap.Lcid);
    if (!l && valid_out) *valid_out = false;
    return l;
}

/* Unbounded MUI string cache + opaque handles */
constexpr uint32_t MUI_CACHE_BASE_KB4 = 0x01C40000u;

static pthread_mutex_t g_mui_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_mui_handle_count = 0u;
static std::unordered_map<std::u16string, std::u16string> g_mui_cache_map;

static bool is_valid_mui_cache_handle(HANDLE h)
{
    uintptr_t raw = (uintptr_t)h;
    if (raw < MUI_CACHE_BASE_KB4 || raw > 0x7FFFFFFCu || (raw & 3u) != 0u) return false;
    uint32_t idx = ((uint32_t)raw - MUI_CACHE_BASE_KB4) >> 2;
    tt::ScopedLock lk(g_mui_cache_lock);
    return idx < g_mui_handle_count;
}

static void clear_mui_string_cache()
{
    tt::ScopedLock lk(g_mui_cache_lock);
    g_mui_cache_map.clear();
}

/* ============================================================================
 * Resource String Loader Core (shared by LoadStringBaseExW, LoadStringByReference,
 * SHLoadIndirectStringInternal, GetStringTableEntry)
 * ============================================================================ */

static const WCHAR *find_string_resource_in_module(HMODULE hMod, UINT uID, WORD wLangId, int *len_out)
{
    if (len_out) *len_out = 0;
    /* Win32 RT_STRING IDs are 16-bit (0..0xFFFF); higher values would make (uID>>4)+1 >= 0x10000 (non-IS_INTRESOURCE). */
    if (uID > 0xFFFFu) return nullptr;

    static void *s_find_ex, *s_find, *s_load, *s_lock, *s_size;
    typedef HANDLE (WINAPI *FindResourceExW_t)(HMODULE, const WCHAR *, const WCHAR *, WORD);
    typedef HANDLE (WINAPI *FindResourceW_t)(HMODULE, const WCHAR *, const WCHAR *);
    typedef HANDLE (WINAPI *LoadResource_t)(HMODULE, HANDLE);
    typedef void *(WINAPI *LockResource_t)(HANDLE);
    typedef DWORD (WINAPI *SizeofResource_t)(HMODULE, HANDLE);

    auto pFindEx = builtin_fn<FindResourceExW_t>(&s_find_ex, "kernel32", "FindResourceExW");
    auto pFind   = builtin_fn<FindResourceW_t>(&s_find, "kernel32", "FindResourceW");
    auto pLoad   = builtin_fn<LoadResource_t>(&s_load, "kernel32", "LoadResource");
    auto pLock   = builtin_fn<LockResource_t>(&s_lock, "kernel32", "LockResource");
    auto pSize   = builtin_fn<SizeofResource_t>(&s_size, "kernel32", "SizeofResource");
    if (!pLoad || !pLock || !pSize) return nullptr;

    const WCHAR *rt_string = (const WCHAR *)(ULONG_PTR)6u; /* RT_STRING */
    const WCHAR *bundle    = (const WCHAR *)(ULONG_PTR)((uID >> 4) + 1u);

    HANDLE hRes = nullptr;
    if (wLangId != 0 && pFindEx)
        hRes = pFindEx(hMod, rt_string, bundle, wLangId);
    if (!hRes && pFindEx)
        hRes = pFindEx(hMod, rt_string, bundle, 0);
    if (!hRes && pFind)
        hRes = pFind(hMod, bundle, rt_string);
    if (!hRes) return nullptr;

    DWORD res_bytes = pSize(hMod, hRes);
    if (res_bytes < sizeof(WORD)) return nullptr;
    size_t res_words = res_bytes / sizeof(WORD);

    HANDLE hGlob = pLoad(hMod, hRes);
    if (!hGlob) return nullptr;
    const WORD *base = (const WORD *)pLock(hGlob);
    if (!base) return nullptr;

    const WORD *p   = base;
    const WORD *end = base + res_words;
    for (UINT i = 0; i < (uID & 15u); i++) {
        if (p >= end) return nullptr;
        WORD slen = 0;
        NTSTATUS st = 0;
        if (!tt_probe_read_val(p, &slen, &st)) return nullptr;
        if ((size_t)slen > (size_t)(end - (p + 1))) return nullptr;
        p += 1u + slen;
    }
    if (p >= end) return nullptr;
    WORD slen = 0;
    NTSTATUS st = 0;
    if (!tt_probe_read_val(p, &slen, &st)) return nullptr;
    if ((size_t)slen > (size_t)(end - (p + 1))) return nullptr;
    if (slen > 0 && !tt_probe_read(p + 1, (size_t)slen * sizeof(WCHAR))) return nullptr;
    if (len_out) *len_out = (int)slen;
    return (const WCHAR *)(p + 1);
}

static bool resolve_indirect_string_impl(const std::u16string &src,
                                         const std::u16string *dir_opt,
                                         WORD lang_id,
                                         std::u16string &out,
                                         DWORD *err_out)
{
    out.clear();
    if (err_out) *err_out = ERROR_SUCCESS;

    if (src.empty()) {
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (src[0] != u'@') {
        out = src;
        return true;
    }

    /* Format: @module.dll,-123[;comment] */
    std::u16string body = src.substr(1);
    size_t semi = body.find(u';');
    if (semi != std::u16string::npos) body.resize(semi);

    size_t comma = body.rfind(u',');
    if (comma == std::u16string::npos || comma == 0 || comma + 1 >= body.size()) {
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }

    std::u16string mod_path = body.substr(0, comma);
    std::u16string id_str   = body.substr(comma + 1);

    /* Strip surrounding quotes on module path if present */
    if (mod_path.size() >= 2 && mod_path.front() == u'"' && mod_path.back() == u'"')
        mod_path = mod_path.substr(1, mod_path.size() - 2);
    if (mod_path.empty()) {
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }

    /* Parse signed decimal resource ID */
    bool neg = false;
    size_t pos = 0;
    if (id_str[pos] == u'-') { neg = true; pos++; }
    else if (id_str[pos] == u'+') { pos++; }
    if (pos >= id_str.size()) {
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }
    uint64_t val = 0;
    for (; pos < id_str.size(); pos++) {
        if (id_str[pos] < u'0' || id_str[pos] > u'9') {
            if (err_out) *err_out = ERROR_INVALID_PARAMETER;
            return false;
        }
        val = val * 10u + (uint64_t)(id_str[pos] - u'0');
        if (val > 0xFFFFu) {
            if (err_out) *err_out = ERROR_INVALID_PARAMETER;
            return false;
        }
    }
    if (!neg || val == 0) {
        /* Standard Win32 indirect string IDs must be negative (-resId) and non-zero */
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }
    UINT res_id = (UINT)val;

    /* Expand environment variables if '%' appears */
    if (mod_path.find(u'%') != std::u16string::npos) {
        static void *s_exp;
        typedef DWORD (WINAPI *ExpandEnvW_t)(const WCHAR *, WCHAR *, DWORD);
        auto pExp = builtin_fn<ExpandEnvW_t>(&s_exp, "kernel32", "ExpandEnvironmentStringsW");
        if (pExp) {
            constexpr size_t kCap = 1024;
            size_t in_bytes = (mod_path.size() + 1) * sizeof(WCHAR);
            size_t out_off  = (in_bytes + 7) & ~(size_t)7;
            GuestScratch sc(out_off + kCap * sizeof(WCHAR));
            if (sc) {
                WCHAR *g_in  = (WCHAR *)sc.ptr;
                WCHAR *g_out = (WCHAR *)(sc.ptr + out_off);
                memcpy(g_in, mod_path.c_str(), in_bytes);
                DWORD r = pExp(g_in, g_out, (DWORD)kCap);
                if (r > 0 && r <= kCap) {
                    mod_path.assign(reinterpret_cast<const char16_t *>(g_out), (size_t)(r - 1));
                }
            }
        }
    }

    /* Prepend optional Directory if mod_path is relative (no drive letter or leading slash) */
    bool is_abs = (mod_path.size() >= 2 && mod_path[1] == u':') ||
                  (!mod_path.empty() && (mod_path[0] == u'\\' || mod_path[0] == u'/'));
    if (dir_opt && !dir_opt->empty() && !is_abs) {
        std::u16string joined = *dir_opt;
        if (joined.back() != u'\\' && joined.back() != u'/') joined.push_back(u'\\');
        joined += mod_path;
        mod_path = std::move(joined);
    }

    /* Load module via guest-heap scratch path */
    static void *s_loadlib, *s_freelib;
    typedef HMODULE (WINAPI *LoadLibraryExW_t)(const WCHAR *, HANDLE, DWORD);
    typedef BOOL (WINAPI *FreeLibrary_t)(HMODULE);
    auto pLoadLib = builtin_fn<LoadLibraryExW_t>(&s_loadlib, "kernel32", "LoadLibraryExW");
    auto pFreeLib = builtin_fn<FreeLibrary_t>(&s_freelib, "kernel32", "FreeLibrary");
    if (!pLoadLib || !pFreeLib) {
        if (err_out) *err_out = ERROR_FILE_NOT_FOUND;
        return false;
    }

    size_t path_bytes = (mod_path.size() + 1) * sizeof(WCHAR);
    GuestScratch sc(path_bytes);
    if (!sc) {
        if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    memcpy(sc.ptr, mod_path.c_str(), path_bytes);

    constexpr DWORD LOAD_AS_DATAFILE_OR_RES = 0x00000002u | 0x00000020u;
    HMODULE hMod = pLoadLib((const WCHAR *)sc.ptr, nullptr, LOAD_AS_DATAFILE_OR_RES);
    if (!hMod) {
        DWORD le = tt_get_last_error();
        if (err_out) *err_out = le ? le : ERROR_FILE_NOT_FOUND;
        return false;
    }

    int slen = 0;
    const WCHAR *s = find_string_resource_in_module(hMod, res_id, lang_id, &slen);
    if (!s || slen == 0) {
        pFreeLib(hMod);
        if (err_out) *err_out = ERROR_RESOURCE_NAME_NOT_FOUND_KB4;
        return false;
    }
    out.assign(reinterpret_cast<const char16_t *>(s), (size_t)slen);
    pFreeLib(hMod);
    return true;
}

/* ============================================================================
 * 1. Documented Exports (7)
 * ============================================================================ */

static void append_u64_padded(std::u16string &out, uint64_t val, int min_width)
{
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)val);
    if (n < 0) return;
    for (int i = n; i < min_width; i++) out.push_back(u'0');
    for (int i = 0; i < n; i++) out.push_back((char16_t)tmp[i]);
}

static WINAPI int tt_GetDurationFormatEx(const WCHAR *lpLocaleName, DWORD dwFlags,
                                         const SYSTEMTIME_KB4 *lpDuration, ULONGLONG ullDuration,
                                         const WCHAR *lpFormat, WCHAR *lpDurationStr, int cchDuration)
{
    constexpr DWORD LOCALE_NOUSEROVERRIDE_KB4 = 0x80000000u;
    if ((dwFlags & ~LOCALE_NOUSEROVERRIDE_KB4) || (lpFormat && dwFlags != 0)) {
        tt_set_last_error(ERROR_INVALID_FLAGS_KB4);
        return 0;
    }
    if (cchDuration < 0 || (cchDuration > 0 && !lpDurationStr)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    /* Per MSDN: if both lpDuration and ullDuration are set, lpDuration takes precedence. */

    const tt_nls_locale *loc = nullptr;
    if (!lpLocaleName) {
        loc = tt_nls_user();
    } else {
        std::u16string lname;
        DWORD perr = 0;
        if (!probe_copy_wstr(lpLocaleName, lname, 256, &perr)) {
            tt_set_last_error(perr);
            return 0;
        }
        loc = tt_nls_from_name(reinterpret_cast<const WCHAR *>(lname.c_str()));
        if (!loc) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }

    uint64_t total_100ns = ullDuration;
    if (lpDuration) {
        SYSTEMTIME_KB4 st{};
        NTSTATUS st_err = 0;
        if (!tt_probe_read_val(lpDuration, &st, &st_err)) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        uint64_t total_secs = (uint64_t)st.wDay * 86400ULL +
                              (uint64_t)st.wHour * 3600ULL +
                              (uint64_t)st.wMinute * 60ULL +
                              (uint64_t)st.wSecond;
        total_100ns = (total_secs * 1000ULL + (uint64_t)st.wMilliseconds) * 10000ULL;
    }

    std::u16string fmt;
    if (lpFormat) {
        DWORD perr = 0;
        if (!probe_copy_wstr(lpFormat, fmt, SIZE_MAX, &perr)) {
            tt_set_last_error(perr);
            return 0;
        }
    } else {
        const WCHAR *def_fmt = loc ? tt_nls_str(loc, 0x0000005Du /* LOCALE_SDURATION */) : nullptr;
        if (def_fmt && def_fmt[0]) {
            fmt.assign(reinterpret_cast<const char16_t *>(def_fmt));
        } else {
            fmt = u"hh:mm:ss";
        }
    }

    /* Pass 1: determine which unit tokens appear outside quotes */
    bool has_d = false, has_h = false, has_m = false, has_s = false;
    for (size_t i = 0; i < fmt.size(); ) {
        char16_t c = fmt[i];
        if (c == u'\'') {
            i++;
            while (i < fmt.size()) {
                if (fmt[i] == u'\'') {
                    i++;
                    if (i < fmt.size() && fmt[i] == u'\'') { i++; continue; }
                    break;
                }
                i++;
            }
            continue;
        }
        if (c == u'd') has_d = true;
        else if (c == u'h' || c == u'H') has_h = true;
        else if (c == u'm') has_m = true;
        else if (c == u's') has_s = true;
        i++;
    }

    uint64_t frac_100ns = total_100ns % 10000000ULL;
    uint64_t secs_all   = total_100ns / 10000000ULL;
    uint64_t days = 0, hours = 0, mins = 0, secs = 0;

    if (has_d) {
        days = secs_all / 86400ULL;
        secs_all %= 86400ULL;
    }
    if (has_h) {
        hours = secs_all / 3600ULL;
        secs_all %= 3600ULL;
    }
    if (has_m) {
        mins = secs_all / 60ULL;
        secs_all %= 60ULL;
    }
    if (has_s) {
        secs = secs_all;
    }

    /* Pass 2: render output string */
    std::u16string out;
    size_t init_cap = fmt.size() <= SIZE_MAX - 32u ? fmt.size() + 32u : fmt.size();
    if (!tt::try_str_reserve(out, init_cap)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    auto push_ch = [&](char16_t ch) -> bool {
        if (!tt::try_str_reserve(out, out.size() + 1u)) return false;
        out.push_back(ch);
        return true;
    };
    for (size_t i = 0; i < fmt.size(); ) {
        char16_t c = fmt[i];
        if (c == u'\'') {
            i++;
            if (i < fmt.size() && fmt[i] == u'\'') {
                if (!push_ch(u'\'')) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
                i++;
                continue;
            }
            while (i < fmt.size()) {
                if (fmt[i] == u'\'') {
                    i++;
                    if (i < fmt.size() && fmt[i] == u'\'') {
                        if (!push_ch(u'\'')) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
                        i++;
                        continue;
                    }
                    break;
                }
                if (!push_ch(fmt[i++])) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            }
            continue;
        }
        if (c == u'd' || c == u'h' || c == u'H' || c == u'm' || c == u's' || c == u'f') {
            size_t run = 1;
            while (i + run < fmt.size() && fmt[i + run] == c) run++;
            if (c == u'd') {
                size_t pad = run > 24u ? run : 24u;
                size_t need_cap = 0;
                if (__builtin_add_overflow(out.size(), pad, &need_cap) || !tt::try_str_reserve(out, need_cap)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return 0;
                }
                append_u64_padded(out, days, run > (size_t)INT_MAX ? INT_MAX : (int)run);
            } else if (c == u'h' || c == u'H') {
                int w = (run >= 2) ? (int)std::min<size_t>(run, 2) : 1;
                if (!tt::try_str_reserve(out, out.size() + 24u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
                append_u64_padded(out, hours, w);
            } else if (c == u'm') {
                int w = (run >= 2) ? (int)std::min<size_t>(run, 2) : 1;
                if (!tt::try_str_reserve(out, out.size() + 24u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
                append_u64_padded(out, mins, w);
            } else if (c == u's') {
                int w = (run >= 2) ? (int)std::min<size_t>(run, 2) : 1;
                if (!tt::try_str_reserve(out, out.size() + 24u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
                append_u64_padded(out, secs, w);
            } else if (c == u'f') {
                char fbuf[16];
                snprintf(fbuf, sizeof(fbuf), "%07llu", (unsigned long long)frac_100ns);
                size_t digits = std::min<size_t>(run, 9);
                if (!tt::try_str_reserve(out, out.size() + digits)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
                for (size_t k = 0; k < digits; k++) {
                    out.push_back(k < 7 ? (char16_t)fbuf[k] : u'0');
                }
            }
            i += run;
            continue;
        }
        if (!push_ch(c)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        i++;
    }

    if (out.size() >= (size_t)INT_MAX) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    int need = (int)out.size() + 1;
    if (cchDuration == 0) return need;
    if (cchDuration < need) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    size_t bytes = (size_t)need * sizeof(WCHAR);
    if (!tt_probe_write(lpDurationStr, bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    WCHAR nul = 0;
    if ((!out.empty() && !tt_poke_copy(lpDurationStr, out.c_str(), out.size() * sizeof(WCHAR))) ||
        !tt_poke_copy(lpDurationStr + out.size(), &nul, sizeof nul)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return need;
}

/* ISO 15924 script classifier for Unicode code points */
static const char *classify_unicode_script(uint32_t cp)
{
    /* ASCII fast path */
    if (cp < 0x80) {
        if ((cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z')) return "Latn";
        return "Zyyy";
    }
    /* Inherited combining marks & joiners */
    if ((cp >= 0x0300 && cp <= 0x036F) ||
        (cp >= 0x1AB0 && cp <= 0x1AFF) ||
        (cp >= 0x1DC0 && cp <= 0x1DFF) ||
        (cp >= 0x20D0 && cp <= 0x20FF) ||
        (cp >= 0xFE00 && cp <= 0xFE0F) ||
        (cp >= 0xFE20 && cp <= 0xFE2F) ||
        (cp == 0x200C || cp == 0x200D) ||
        (cp >= 0xE0100 && cp <= 0xE01EF))
        return "Zinh";
    /* Latin */
    if ((cp >= 0x00C0 && cp <= 0x00D6) ||
        (cp >= 0x00D8 && cp <= 0x00F6) ||
        (cp >= 0x00F8 && cp <= 0x02B8) ||
        (cp >= 0x1D00 && cp <= 0x1DBF) ||
        (cp >= 0x1E00 && cp <= 0x1EFF) ||
        (cp >= 0x2C60 && cp <= 0x2C7F) ||
        (cp >= 0xA720 && cp <= 0xA7FF) ||
        (cp >= 0xAB30 && cp <= 0xAB6F) ||
        (cp >= 0xFB00 && cp <= 0xFB06) ||
        (cp >= 0xFF21 && cp <= 0xFF3A) ||
        (cp >= 0xFF41 && cp <= 0xFF5A))
        return "Latn";
    /* Greek */
    if ((cp >= 0x0370 && cp <= 0x03FF) || (cp >= 0x1F00 && cp <= 0x1FFF)) return "Grek";
    /* Cyrillic */
    if ((cp >= 0x0400 && cp <= 0x052F) ||
        (cp >= 0x1C80 && cp <= 0x1C8F) ||
        (cp >= 0x2DE0 && cp <= 0x2DFF) ||
        (cp >= 0xA640 && cp <= 0xA69F))
        return "Cyrl";
    /* Armenian */
    if ((cp >= 0x0530 && cp <= 0x058F) || (cp >= 0xFB13 && cp <= 0xFB17)) return "Armn";
    /* Hebrew */
    if ((cp >= 0x0590 && cp <= 0x05FF) || (cp >= 0xFB1D && cp <= 0xFB4F)) return "Hebr";
    /* Arabic */
    if ((cp >= 0x0600 && cp <= 0x06FF) ||
        (cp >= 0x0750 && cp <= 0x077F) ||
        (cp >= 0x08A0 && cp <= 0x08FF) ||
        (cp >= 0xFB50 && cp <= 0xFDFF) ||
        (cp >= 0xFE70 && cp <= 0xFEFF))
        return "Arab";
    if (cp >= 0x0700 && cp <= 0x074F) return "Syrc";
    if (cp >= 0x0780 && cp <= 0x07BF) return "Thaa";
    if ((cp >= 0x0900 && cp <= 0x097F) || (cp >= 0xA8E0 && cp <= 0xA8FF)) return "Deva";
    if (cp >= 0x0980 && cp <= 0x09FF) return "Beng";
    if (cp >= 0x0A00 && cp <= 0x0A7F) return "Guru";
    if (cp >= 0x0A80 && cp <= 0x0AFF) return "Gujr";
    if (cp >= 0x0B00 && cp <= 0x0B7F) return "Orya";
    if (cp >= 0x0B80 && cp <= 0x0BFF) return "Taml";
    if (cp >= 0x0C00 && cp <= 0x0C7F) return "Telu";
    if (cp >= 0x0C80 && cp <= 0x0CFF) return "Knda";
    if (cp >= 0x0D00 && cp <= 0x0D7F) return "Mlym";
    if (cp >= 0x0D80 && cp <= 0x0DFF) return "Sinh";
    if (cp >= 0x0E00 && cp <= 0x0E7F) return "Thai";
    if (cp >= 0x0E80 && cp <= 0x0EFF) return "Laoo";
    if (cp >= 0x0F00 && cp <= 0x0FFF) return "Tibt";
    if (cp >= 0x1000 && cp <= 0x109F) return "Mymr";
    if ((cp >= 0x10A0 && cp <= 0x10FF) || (cp >= 0x1C90 && cp <= 0x1CBF) || (cp >= 0x2D00 && cp <= 0x2D2F)) return "Geor";
    if ((cp >= 0x1100 && cp <= 0x11FF) ||
        (cp >= 0x3130 && cp <= 0x318F) ||
        (cp >= 0xA960 && cp <= 0xA97F) ||
        (cp >= 0xAC00 && cp <= 0xD7FF) ||
        (cp >= 0xFFA0 && cp <= 0xFFDC))
        return "Hang";
    if (cp >= 0x1200 && cp <= 0x139F) return "Ethi";
    if (cp >= 0x13A0 && cp <= 0x13FF) return "Cher";
    if (cp >= 0x1400 && cp <= 0x167F) return "Cans";
    if (cp >= 0x1780 && cp <= 0x17FF) return "Khmr";
    if (cp >= 0x1800 && cp <= 0x18AF) return "Mong";
    if (cp >= 0x3040 && cp <= 0x309F) return "Hira";
    if ((cp >= 0x30A0 && cp <= 0x30FF) || (cp >= 0x31F0 && cp <= 0x31FF) || (cp >= 0xFF65 && cp <= 0xFF9F)) return "Kana";
    if ((cp >= 0x3100 && cp <= 0x312F) || (cp >= 0x31A0 && cp <= 0x31BF)) return "Bopo";
    if ((cp >= 0x2E80 && cp <= 0x2FDF) ||
        (cp >= 0x3400 && cp <= 0x4DBF) ||
        (cp >= 0x4E00 && cp <= 0x9FFF) ||
        (cp >= 0xF900 && cp <= 0xFAFF) ||
        (cp >= 0x20000 && cp <= 0x2FA1F))
        return "Hani";
    if (cp >= 0xA000 && cp <= 0xA4CF) return "Yiii";
    /* Private use & surrogates */
    if ((cp >= 0xD800 && cp <= 0xDFFF) || (cp >= 0xE000 && cp <= 0xF8FF) || cp >= 0xF0000) return "Zzzz";
    return "Zyyy";
}

static WINAPI int tt_GetStringScripts(DWORD dwFlags, const WCHAR *lpString, int cchString,
                                      WCHAR *lpScripts, int cchScripts)
{
    constexpr DWORD GSS_ALLOW_INHERITED_COMMON_KB4 = 0x00000001u;
    if (dwFlags & ~GSS_ALLOW_INHERITED_COMMON_KB4) {
        tt_set_last_error(ERROR_INVALID_FLAGS_KB4);
        return 0;
    }
    if (!lpString || cchString < -1 || cchScripts < 0 || (cchScripts > 0 && !lpScripts)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }

    std::u16string text;
    DWORD perr = 0;
    if (!probe_copy_wstr_n(lpString, cchString, text, 65536, &perr)) {
        tt_set_last_error(perr);
        return 0;
    }

    bool allow_common = (dwFlags & GSS_ALLOW_INHERITED_COMMON_KB4) != 0;
    std::set<std::string> scripts;
    for (size_t i = 0; i < text.size(); i++) {
        uint32_t cp = text[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < text.size() &&
            text[i + 1] >= 0xDC00 && text[i + 1] <= 0xDFFF) {
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (uint32_t)(text[i + 1] - 0xDC00u));
            i++;
        }
        const char *tag = classify_unicode_script(cp);
        if (!allow_common && (strcmp(tag, "Zyyy") == 0 || strcmp(tag, "Zinh") == 0))
            continue;
        scripts.emplace(tag);
    }

    std::u16string result;
    result.reserve(scripts.size() * 5);
    for (const auto &tag : scripts) {
        for (char c : tag) result.push_back((char16_t)c);
        result.push_back(u';');
    }

    int need = (int)result.size() + 1;
    if (cchScripts == 0) return need;
    if (cchScripts < need) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    size_t bytes = (size_t)need * sizeof(WCHAR);
    if (!tt_probe_write(lpScripts, bytes) || !tt_poke_copy(lpScripts, result.c_str(), bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return need;
}

static bool parse_script_list(const std::u16string &s, std::set<std::string> &out)
{
    out.clear();
    if (s.empty()) return true;
    /* Must be sequence of 4 ASCII letters + ';' (optional trailing NULs ignored if explicit length) */
    size_t n = s.size();
    while (n > 0 && s[n - 1] == 0) n--;
    if (n == 0) return true;
    if (n % 5 != 0) return false;
    for (size_t i = 0; i < n; i += 5) {
        std::string tok;
        tok.reserve(4);
        for (size_t k = 0; k < 4; k++) {
            char16_t c = s[i + k];
            if (!((c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z'))) return false;
            tok.push_back((char)c);
        }
        if (s[i + 4] != u';') return false;
        out.insert(std::move(tok));
    }
    return true;
}

static WINAPI BOOL tt_VerifyScripts(DWORD dwFlags, const WCHAR *lpLocaleScripts, int cchLocaleScripts,
                                    const WCHAR *lpTestScripts, int cchTestScripts)
{
    constexpr DWORD VS_ALLOW_LATIN_KB4 = 0x00000001u;
    if (dwFlags & ~VS_ALLOW_LATIN_KB4) {
        tt_set_last_error(ERROR_INVALID_FLAGS_KB4);
        return FALSE;
    }
    if (!lpLocaleScripts || !lpTestScripts || cchLocaleScripts < -1 || cchTestScripts < -1) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::u16string loc_str, test_str;
    DWORD perr = 0;
    if (!probe_copy_wstr_n(lpLocaleScripts, cchLocaleScripts, loc_str, 4096, &perr) ||
        !probe_copy_wstr_n(lpTestScripts, cchTestScripts, test_str, 4096, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }

    std::set<std::string> loc_set, test_set;
    if (!parse_script_list(loc_str, loc_set) || !parse_script_list(test_str, test_set)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    bool allow_latin = (dwFlags & VS_ALLOW_LATIN_KB4) != 0;
    for (const auto &t : test_set) {
        if (allow_latin && t == "Latn") continue;
        if (loc_set.find(t) == loc_set.end()) {
            /* Clean mismatch returns FALSE with LastError = ERROR_SUCCESS per MSDN */
            tt_set_last_error(ERROR_SUCCESS);
            return FALSE;
        }
    }
    tt_set_last_error(ERROR_SUCCESS);
    return TRUE;
}

static WINAPI BOOL tt_GetUILanguageInfo(DWORD dwFlags, const WCHAR *pwmszLanguage,
                                        WCHAR *pwszFallbackLanguages, DWORD *pcchFallbackLanguages,
                                        DWORD *pAttributes)
{
    constexpr DWORD MUI_LANG_ID_KB4        = 0x00000004u;
    constexpr DWORD MUI_LANG_NAME_KB4      = 0x00000008u;
    constexpr DWORD MUI_FULL_LANGUAGE_KB4  = 0x00000001u;
    constexpr DWORD MUI_LANG_INSTALLED_KB4 = 0x00000020u;
    constexpr DWORD MUI_LANG_LICENSED_KB4  = 0x00000040u;

    if ((dwFlags & ~(MUI_LANG_ID_KB4 | MUI_LANG_NAME_KB4)) != 0 ||
        (dwFlags & (MUI_LANG_ID_KB4 | MUI_LANG_NAME_KB4)) == (MUI_LANG_ID_KB4 | MUI_LANG_NAME_KB4)) {
        tt_set_last_error(ERROR_INVALID_FLAGS_KB4);
        return FALSE;
    }
    if (!pwmszLanguage || !pAttributes) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pAttributes, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (pcchFallbackLanguages) {
        if (!tt_probe_write(pcchFallbackLanguages, sizeof(DWORD))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (*pcchFallbackLanguages > 0 && !pwszFallbackLanguages) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    } else if (pwszFallbackLanguages) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::u16string lang;
    DWORD perr = 0;
    if (!probe_copy_wstr(pwmszLanguage, lang, 128, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (lang.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    bool by_id = (dwFlags & MUI_LANG_ID_KB4) != 0;
    const tt_nls_locale *loc = nullptr;
    if (by_id) {
        if (lang.size() > 8) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        DWORD id = 0;
        for (char16_t c : lang) {
            int d = (c >= u'0' && c <= u'9') ? (c - u'0') :
                    (c >= u'a' && c <= u'f') ? (c - u'a' + 10) :
                    (c >= u'A' && c <= u'F') ? (c - u'A' + 10) : -1;
            if (d < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            id = (id << 4) | (DWORD)d;
        }
        if (id == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        loc = tt_nls_from_lcid(id);
    } else {
        loc = tt_nls_from_name(reinterpret_cast<const WCHAR *>(lang.c_str()));
    }
    if (!loc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    DWORD attrs = MUI_LANG_INSTALLED_KB4 | MUI_LANG_LICENSED_KB4 | MUI_FULL_LANGUAGE_KB4;
    DWORD lcid = tt_nls_lcid(loc);
    const WCHAR *loc_name = tt_nls_name(loc);
    std::u16string lname = loc_name ? std::u16string(reinterpret_cast<const char16_t *>(loc_name)) : u"";
    bool is_en_us = (lcid == 0x0409u) || (to_lower_ascii(lname) == u"en-us");

    /* Build double-NUL-terminated fallback list */
    std::vector<WCHAR> fb;
    if (is_en_us) {
        fb.push_back(0);
    } else {
        const char *fb_s = by_id ? "0409" : "en-US";
        for (const char *p = fb_s; *p; p++) fb.push_back((WCHAR)*p);
        fb.push_back(0);
        fb.push_back(0);
    }

    if (pcchFallbackLanguages) {
        DWORD have = 0;
        if (!tt_peek_copy(&have, pcchFallbackLanguages, sizeof(have))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        DWORD need = (DWORD)fb.size();
        if (!pwszFallbackLanguages && have == 0) {
            if (!tt_poke_copy(pAttributes, &attrs, sizeof(attrs)) ||
                !tt_poke_copy(pcchFallbackLanguages, &need, sizeof(need))) {
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
            return TRUE;
        }
        if (have < need) {
            if (!tt_poke_copy(pAttributes, &attrs, sizeof(attrs)) ||
                !tt_poke_copy(pcchFallbackLanguages, &need, sizeof(need))) {
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if (!tt_probe_write(pwszFallbackLanguages, (size_t)need * sizeof(WCHAR)) ||
            !tt_poke_copy(pwszFallbackLanguages, fb.data(), (size_t)need * sizeof(WCHAR)) ||
            !tt_poke_copy(pAttributes, &attrs, sizeof(attrs)) ||
            !tt_poke_copy(pcchFallbackLanguages, &need, sizeof(need))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    }
    if (!tt_poke_copy(pAttributes, &attrs, sizeof(attrs))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_LoadStringByReference(DWORD Flags, const WCHAR *Language, const WCHAR *SourceString,
                                            WCHAR *Buffer, ULONG cchBuffer, const WCHAR *Directory,
                                            ULONG *pcchBufferOut)
{
    constexpr DWORD MUI_LANG_ID_KB4   = 0x00000004u;
    constexpr DWORD MUI_LANG_NAME_KB4 = 0x00000008u;
    if ((Flags & (MUI_LANG_ID_KB4 | MUI_LANG_NAME_KB4)) == (MUI_LANG_ID_KB4 | MUI_LANG_NAME_KB4)) {
        tt_set_last_error(ERROR_INVALID_FLAGS_KB4);
        return FALSE;
    }
    if (!SourceString || (!Buffer && cchBuffer > 0) || (!Buffer && !pcchBufferOut)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pcchBufferOut && !tt_probe_write(pcchBufferOut, sizeof(ULONG))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    DWORD perr = 0;
    std::u16string src, lang_str, dir_str;
    if (!probe_copy_wstr(SourceString, src, 32768, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (Language && !probe_copy_wstr(Language, lang_str, 128, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (Directory && !probe_copy_wstr(Directory, dir_str, 32768, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }

    WORD lang_id = 0;
    if (!lang_str.empty()) {
        if (Flags & MUI_LANG_ID_KB4) {
            if (lang_str.size() > 8) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            DWORD id = 0;
            for (char16_t c : lang_str) {
                int d = (c >= u'0' && c <= u'9') ? (c - u'0') :
                        (c >= u'a' && c <= u'f') ? (c - u'a' + 10) :
                        (c >= u'A' && c <= u'F') ? (c - u'A' + 10) : -1;
                if (d < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                id = (id << 4) | (DWORD)d;
            }
            if (id == 0 || id > 0xFFFFu) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            lang_id = (WORD)id;
        } else {
            const tt_nls_locale *l = tt_nls_from_name(reinterpret_cast<const WCHAR *>(lang_str.c_str()));
            if (l) lang_id = (WORD)tt_nls_lcid(l);
        }
    }

    std::u16string resolved;
    DWORD rerr = 0;
    if (!resolve_indirect_string_impl(src, Directory ? &dir_str : nullptr, lang_id, resolved, &rerr)) {
        tt_set_last_error(rerr ? rerr : ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    ULONG need = (ULONG)resolved.size() + 1u;
    if (!Buffer || cchBuffer == 0) {
        if (pcchBufferOut && !tt_poke_copy(pcchBufferOut, &need, sizeof(need))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (!Buffer && cchBuffer == 0 && pcchBufferOut) return TRUE;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (cchBuffer < need) {
        if (pcchBufferOut && !tt_poke_copy(pcchBufferOut, &need, sizeof(need))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_probe_write(Buffer, (size_t)need * sizeof(WCHAR)) ||
        !tt_poke_copy(Buffer, resolved.c_str(), (size_t)need * sizeof(WCHAR)) ||
        (pcchBufferOut && !tt_poke_copy(pcchBufferOut, &need, sizeof(need)))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static bool store_dtz_override(const DYNAMIC_TIME_ZONE_INFORMATION_KB4 *dtz, bool is_client)
{
    if (!dtz) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    DYNAMIC_TIME_ZONE_INFORMATION_KB4 snap{};
    NTSTATUS st = 0;
    if (!tt_probe_read_val(dtz, &snap, &st)) {
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    snap.tz.StandardName[31] = 0;
    snap.tz.DaylightName[31] = 0;
    snap.TimeZoneKeyName[127] = 0;
    if (!is_client) { tt_zone_set(2, &snap); return true; }
    tt_set_dtz_override(&snap);
    tt_set_tz_override(&snap.tz);
    g_tz_redirection_enabled.store(true, std::memory_order_release);
    g_tz_cache_gen.fetch_add(1, std::memory_order_acq_rel);
    tt_tz_invalidate_cache();
    return true;
}

static WINAPI BOOL tt_SetDynamicTimeZoneInformation(const DYNAMIC_TIME_ZONE_INFORMATION_KB4 *lpTimeZoneInformation)
{
    return store_dtz_override(lpTimeZoneInformation, false) ? TRUE : FALSE;
}

static WINAPI WCHAR *tt_StrChrNIW(const WCHAR *pszStart, WCHAR wMatch, UINT cchMax)
{
    SaveLastError save_le;
    if (!pszStart || cchMax == 0) return nullptr;
    WCHAR target = fold_wchar_upper(wMatch);
    for (UINT i = 0; i < cchMax; i++) {
        WCHAR ch = 0;
        NTSTATUS st = 0;
        if (!tt_probe_read_val(pszStart + i, &ch, &st)) return nullptr;
        if (ch == 0) return nullptr;
        if (fold_wchar_upper(ch) == target) return (WCHAR *)(pszStart + i);
    }
    return nullptr;
}

/* ============================================================================
 * 2. Console Aliases & Console Event (5, ALL shared with kernel32)
 * ============================================================================ */

static WINAPI DWORD tt_GetConsoleAliasExesW(WCHAR *lpExeNameBuffer, DWORD ExeNameBufferLength)
{
    if (!lpExeNameBuffer && ExeNameBufferLength > 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (ExeNameBufferLength > 0 && !tt_probe_write(lpExeNameBuffer, ExeNameBufferLength)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    std::vector<std::u16string> exes;
    tt_con_snapshot_alias_exes(exes);
    if (exes.empty()) return 0;

    size_t total_bytes = 0;
    for (const auto &e : exes) total_bytes += (e.size() + 1) * sizeof(WCHAR);
    if (total_bytes > UINT32_MAX || (size_t)ExeNameBufferLength < total_bytes) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }

    BYTE *dst = (BYTE *)lpExeNameBuffer;
    for (const auto &e : exes) {
        size_t nb = (e.size() + 1) * sizeof(WCHAR);
        memcpy(dst, e.c_str(), nb);
        dst += nb;
    }
    return (DWORD)total_bytes;
}

static WINAPI DWORD tt_GetConsoleAliasExesA(char *lpExeNameBuffer, DWORD ExeNameBufferLength)
{
    if (!lpExeNameBuffer && ExeNameBufferLength > 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (ExeNameBufferLength > 0 && !tt_probe_write(lpExeNameBuffer, ExeNameBufferLength)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    std::vector<std::u16string> exes;
    tt_con_snapshot_alias_exes(exes);
    if (exes.empty()) return 0;

    std::vector<std::string> aexes;
    size_t total_bytes = 0;
    for (const auto &e : exes) {
        std::string a;
        if (!tt_u16_to_acp(e, a)) continue;
        total_bytes += a.size() + 1;
        aexes.push_back(std::move(a));
    }
    if (total_bytes == 0) return 0;
    if (total_bytes > UINT32_MAX || (size_t)ExeNameBufferLength < total_bytes) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }

    char *dst = lpExeNameBuffer;
    for (const auto &a : aexes) {
        size_t nb = a.size() + 1;
        memcpy(dst, a.c_str(), nb);
        dst += nb;
    }
    return (DWORD)total_bytes;
}

static WINAPI DWORD tt_GetConsoleAliasesW(WCHAR *lpAliasBuffer, DWORD AliasBufferLength, const WCHAR *lpExeName)
{
    if (!lpExeName || (!lpAliasBuffer && AliasBufferLength > 0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (AliasBufferLength > 0 && !tt_probe_write(lpAliasBuffer, AliasBufferLength)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    std::u16string exe;
    DWORD perr = 0;
    if (!probe_copy_wstr(lpExeName, exe, 32768, &perr)) {
        tt_set_last_error(perr);
        return 0;
    }
    std::vector<std::pair<std::u16string, std::u16string>> items;
    if (!tt_con_snapshot_aliases(to_lower_ascii(exe), items) || items.empty()) return 0;

    size_t total_bytes = 0;
    for (const auto &kv : items)
        total_bytes += (kv.first.size() + 1 + kv.second.size() + 1) * sizeof(WCHAR);
    if (total_bytes > UINT32_MAX || (size_t)AliasBufferLength < total_bytes) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }

    WCHAR *dst = lpAliasBuffer;
    for (const auto &kv : items) {
        if (!kv.first.empty()) {
            memcpy(dst, kv.first.c_str(), kv.first.size() * sizeof(WCHAR));
            dst += kv.first.size();
        }
        *dst++ = u'=';
        if (!kv.second.empty()) {
            memcpy(dst, kv.second.c_str(), kv.second.size() * sizeof(WCHAR));
            dst += kv.second.size();
        }
        *dst++ = 0;
    }
    return (DWORD)total_bytes;
}

static WINAPI DWORD tt_GetConsoleAliasesA(char *lpAliasBuffer, DWORD AliasBufferLength, const char *lpExeName)
{
    if (!lpExeName || (!lpAliasBuffer && AliasBufferLength > 0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (AliasBufferLength > 0 && !tt_probe_write(lpAliasBuffer, AliasBufferLength)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    std::string exea;
    DWORD perr = 0;
    if (!probe_copy_astr(lpExeName, exea, 32768, &perr)) {
        tt_set_last_error(perr);
        return 0;
    }
    tt::A16 exew(exea.c_str());
    if (!exew.c_str()) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    std::u16string exe(reinterpret_cast<const char16_t *>(exew.c_str()));
    std::vector<std::pair<std::u16string, std::u16string>> items;
    if (!tt_con_snapshot_aliases(to_lower_ascii(exe), items) || items.empty()) return 0;

    std::vector<std::string> entries;
    size_t total_bytes = 0;
    for (const auto &kv : items) {
        std::string a1, a2;
        if (!tt_u16_to_acp(kv.first, a1) || !tt_u16_to_acp(kv.second, a2)) continue;
        std::string line = a1 + "=" + a2;
        total_bytes += line.size() + 1;
        entries.push_back(std::move(line));
    }
    if (total_bytes == 0) return 0;
    if (total_bytes > UINT32_MAX || (size_t)AliasBufferLength < total_bytes) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }

    char *dst = lpAliasBuffer;
    for (const auto &line : entries) {
        size_t nb = line.size() + 1;
        memcpy(dst, line.c_str(), nb);
        dst += nb;
    }
    return (DWORD)total_bytes;
}

static WINAPI void tt_SetLastConsoleEventActive(void)
{
    SaveLastError save_le;
    g_last_console_event_active.store(true, std::memory_order_release);
}

/* ============================================================================
 * 3. 8-Bit / Unicode Routine Getters (4 — ALWAYS return guest PE export addresses!)
 * ============================================================================ */

static void *resolve_ntdll_guest_proc(const char *proc_name)
{
    SaveLastError save_le;
    static void *s_gmha, *s_gpa;
    typedef HMODULE (WINAPI *GetModuleHandleA_t)(const char *);
    typedef void *(WINAPI *GetProcAddress_t)(HMODULE, const char *);
    auto pGMH = builtin_fn<GetModuleHandleA_t>(&s_gmha, "kernel32", "GetModuleHandleA");
    auto pGPA = builtin_fn<GetProcAddress_t>(&s_gpa, "kernel32", "GetProcAddress");
    if (!pGMH || !pGPA || !proc_name) return nullptr;

    static const char kNtdll[] = "ntdll.dll";
    size_t n1 = sizeof(kNtdll);
    size_t n2 = strlen(proc_name) + 1;
    GuestScratch sc(n1 + n2 + 16);
    if (!sc) return nullptr;
    char *g_dll  = (char *)sc.ptr;
    char *g_proc = (char *)(sc.ptr + n1);
    memcpy(g_dll, kNtdll, n1);
    memcpy(g_proc, proc_name, n2);

    HMODULE hNt = pGMH(g_dll);
    if (!hNt) return nullptr;
    return pGPA(hNt, g_proc);
}

static bool file_apis_are_ansi()
{
    SaveLastError save_le;
    static void *s_afa;
    typedef BOOL (WINAPI *AreFileApisANSI_t)(void);
    auto pAFA = builtin_fn<AreFileApisANSI_t>(&s_afa, "kernel32", "AreFileApisANSI");
    return pAFA ? (pAFA() != FALSE) : true;
}

static WINAPI void *tt_GetEightBitStringToUnicodeSizeRoutine(void)
{
    return resolve_ntdll_guest_proc(file_apis_are_ansi()
        ? "RtlAnsiStringToUnicodeSize" : "RtlOemStringToUnicodeSize");
}

static WINAPI void *tt_GetEightBitStringToUnicodeStringRoutine(void)
{
    return resolve_ntdll_guest_proc(file_apis_are_ansi()
        ? "RtlAnsiStringToUnicodeString" : "RtlOemStringToUnicodeString");
}

static WINAPI void *tt_GetUnicodeStringToEightBitSizeRoutine(void)
{
    return resolve_ntdll_guest_proc(file_apis_are_ansi()
        ? "RtlUnicodeStringToAnsiSize" : "RtlUnicodeStringToOemSize");
}

static WINAPI void *tt_GetUnicodeStringToEightBitStringRoutine(void)
{
    return resolve_ntdll_guest_proc(file_apis_are_ansi()
        ? "RtlUnicodeStringToAnsiString" : "RtlUnicodeStringToOemString");
}

/* ============================================================================
 * 4. TimeZone Internals (4)
 * ============================================================================ */

static WINAPI BOOL tt_IsTimeZoneRedirectionEnabled(void)
{
    SaveLastError save_le;
    return g_tz_redirection_enabled.load(std::memory_order_acquire) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SetClientTimeZoneInformation(const TIME_ZONE_INFORMATION_KB4 *ptzi)
{
    if (!ptzi) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    TIME_ZONE_INFORMATION_KB4 snap{};
    NTSTATUS st = 0;
    if (!tt_probe_read_val(ptzi, &snap, &st)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    snap.StandardName[31] = 0;
    snap.DaylightName[31] = 0;
    tt_set_tz_override(&snap);
    tt_clear_dtz_override();
    g_tz_redirection_enabled.store(true, std::memory_order_release);
    g_tz_cache_gen.fetch_add(1, std::memory_order_acq_rel);
    tt_tz_invalidate_cache();
    return TRUE;
}

static WINAPI BOOL tt_SetClientDynamicTimeZoneInformation(const DYNAMIC_TIME_ZONE_INFORMATION_KB4 *pdtzi)
{
    return store_dtz_override(pdtzi, true) ? TRUE : FALSE;
}

static WINAPI void tt_InvalidateTzSpecificCache(void)
{
    SaveLastError save_le;
    g_tz_cache_gen.fetch_add(1, std::memory_order_acq_rel);
    tt_tz_invalidate_cache();
}

/* ============================================================================
 * 5. Globalization User Settings Registry Key (3)
 * ============================================================================ */

static WINAPI NTSTATUS tt_OpenGlobalizationUserSettingsKey(DWORD flags, HANDLE token, HKEY *key_out)
{
    SaveLastError save_le;
    (void)flags;
    (void)token;
    if (!key_out) return ST_INVALID_PARAM_KB4;
    if (!tt_probe_write(key_out, sizeof(HKEY))) return ST_ACCESS_VIOLATION_KB4;

    static void *s_create, *s_open;
    typedef LONG (WINAPI *RegCreateKeyExW_t)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *);
    typedef LONG (WINAPI *RegOpenKeyExW_t)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
    auto pCreate = builtin_fn<RegCreateKeyExW_t>(&s_create, "advapi32", "RegCreateKeyExW");
    auto pOpen   = builtin_fn<RegOpenKeyExW_t>(&s_open, "advapi32", "RegOpenKeyExW");

    static const char16_t kIntlPath[] = u"Control Panel\\International";
    size_t path_bytes = sizeof(kIntlPath);
    size_t hk_off = (path_bytes + 7) & ~(size_t)7;
    GuestScratch sc(hk_off + sizeof(HKEY));
    if (!sc) return ST_NO_MEMORY_KB4;

    WCHAR *g_path = (WCHAR *)sc.ptr;
    HKEY  *g_hk   = (HKEY *)(sc.ptr + hk_off);
    memcpy(g_path, kIntlPath, path_bytes);

    LONG r = ERROR_FILE_NOT_FOUND;
    if (pCreate) {
        r = pCreate(HKCU_KB4, g_path, 0, nullptr, 0, KEY_READ_KB4 | KEY_WRITE_KB4, nullptr, g_hk, nullptr);
    }
    if (r != ERROR_SUCCESS && pOpen) {
        r = pOpen(HKCU_KB4, g_path, 0, KEY_READ_KB4, g_hk);
    }
    if (r != ERROR_SUCCESS) return ST_NOT_FOUND_KB4;
    *key_out = *g_hk;
    return ST_SUCCESS_KB4;
}

static WINAPI NTSTATUS tt_CloseGlobalizationUserSettingsKey(HKEY key)
{
    SaveLastError save_le;
    if (!key) return ST_INVALID_HANDLE_KB4;
    static void *s_close;
    typedef LONG (WINAPI *RegCloseKey_t)(HKEY);
    auto pClose = builtin_fn<RegCloseKey_t>(&s_close, "advapi32", "RegCloseKey");
    if (!pClose) return ST_INVALID_HANDLE_KB4;
    LONG r = pClose(key);
    return r == ERROR_SUCCESS ? ST_SUCCESS_KB4 : ST_INVALID_HANDLE_KB4;
}

static WINAPI BOOL tt_IsGlobalizationUserSettingsKeyRedirected(const WCHAR *key_name)
{
    SaveLastError save_le;
    if (key_name) {
        std::u16string tmp;
        if (!probe_copy_wstr(key_name, tmp, 512)) return FALSE;
    }
    return FALSE;
}

/* ============================================================================
 * 6. CodePage & MBCS Helpers (4)
 * ============================================================================ */

static WINAPI BOOL tt_GetCPFileNameFromRegistry(UINT CodePage, WCHAR *lpFileName, ULONG cchFileName)
{
    if (!lpFileName || cchFileName == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((size_t)cchFileName > SIZE_MAX / sizeof(WCHAR)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(lpFileName, (size_t)cchFileName * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    UINT cp = tt_cp_resolve(CodePage);
    char cp_num[16];
    snprintf(cp_num, sizeof(cp_num), "%u", cp);
    std::u16string val_name = tt_ascii_to_u16(cp_num);
    std::u16string fname;

    static const char16_t kCpRegPath[] = u"SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage";
    if (!reg_read_sz_guest(HKLM_KB4, kCpRegPath, val_name.c_str(), fname) || fname.empty()) {
        if (!is_supported_cp(cp)) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        char def_name[32];
        snprintf(def_name, sizeof(def_name), "c_%u.nls", cp);
        fname = tt_ascii_to_u16(def_name);
    }

    ULONG need = (ULONG)fname.size() + 1u;
    if (cchFileName < need) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_poke_copy(lpFileName, fname.c_str(), (size_t)need * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI void *tt_GetCPHashNode(UINT CodePage)
{
    UINT cp = tt_cp_resolve(CodePage);
    if (!is_supported_cp(cp)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    {
        tt::ScopedLock lk(g_nodes_lock);
        auto it = g_cp_nodes.find(cp);
        if (it != g_cp_nodes.end()) return it->second;
    }
    CP_HASH_NODE_KB4 *node = (CP_HASH_NODE_KB4 *)tt_heap_alloc(sizeof(CP_HASH_NODE_KB4), true);
    if (!node) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    const cp_table *tbl = tt_cp_find(cp);
    node->Magic = CP_HASH_MAGIC_KB4;
    node->CodePage = cp;
    node->MaxCharSize = (cp == 65001) ? 4u : (tbl ? (DWORD)tbl->maxchar : 2u);
    node->DefaultChar = tbl ? tbl->defmb : '?';
    node->UnicodeDefaultChar = tbl ? tbl->defwc : (WORD)'?';
    CP_HASH_NODE_KB4 *res = nullptr;
    {
        tt::ScopedLock lk(g_nodes_lock);
        auto it = g_cp_nodes.find(cp);
        if (it != g_cp_nodes.end()) res = it->second;
        else if (tt::try_hash_insert_probe(g_cp_nodes)) { g_cp_nodes.emplace(cp, node); res = node; node = nullptr; }
    }
    if (node) tt_heap_free(node);
    if (!res) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return res;
}

static WINAPI int tt_SpecialMBToWC(void *pHashNode, DWORD dwFlags,
                                   const char *lpMultiByteStr, int cbMultiByte,
                                   WCHAR *lpWideCharStr, int cchWideChar)
{
    if (!lpMultiByteStr || cbMultiByte == 0 || cbMultiByte < -1 ||
        cchWideChar < 0 || (cchWideChar > 0 && !lpWideCharStr)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    UINT cp = 0; /* CP_ACP */
    if (pHashNode) {
        CP_HASH_NODE_KB4 snap{};
        NTSTATUS st = 0;
        if (!tt_probe_read_val((const CP_HASH_NODE_KB4 *)pHashNode, &snap, &st) ||
            snap.Magic != CP_HASH_MAGIC_KB4) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        cp = snap.CodePage;
    }
    if (cbMultiByte > 0) {
        if (!tt_probe_read(lpMultiByteStr, (size_t)cbMultiByte)) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
    } else {
        std::string tmp;
        DWORD perr = 0;
        if (!probe_copy_astr(lpMultiByteStr, tmp, 65536, &perr)) {
            tt_set_last_error(perr);
            return 0;
        }
    }
    if (cchWideChar > 0 && !tt_probe_write(lpWideCharStr, (size_t)cchWideChar * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    static void *s_mb2wc;
    typedef int (WINAPI *MB2WC_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    auto pMB = builtin_fn<MB2WC_t>(&s_mb2wc, "kernel32", "MultiByteToWideChar");
    if (!pMB) {
        tt_set_last_error(ERROR_NOT_SUPPORTED);
        return 0;
    }
    return pMB(cp, dwFlags, lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar);
}

static WINAPI char *tt_StrChrA_MB(const char *pszStart, WORD wMatch, DWORD dwFlags)
{
    SaveLastError save_le;
    (void)dwFlags;
    if (!pszStart) return nullptr;
    const cp_table *tbl = tt_cp_find(tt_acp);
    bool dbcs = tbl && tbl->maxchar > 1;
    /* Match Windows / shlwapi_str.cpp: low byte is lead byte; if not a DBCS lead byte, mask to 0xFF (handles sign-extended chars). */
    unsigned target = (dbcs && tt_cp_lead(tbl, (BYTE)wMatch)) ? (wMatch & 0xFFFFu) : (wMatch & 0xFFu);
    if (target == 0) return nullptr;

    size_t max_bytes = UINTPTR_MAX - (uintptr_t)pszStart;
    for (size_t i = 0; ; ) {
        BYTE b0 = 0;
        NTSTATUS st = 0;
        if (!tt_probe_read_val((const BYTE *)pszStart + i, &b0, &st)) return nullptr;
        if (b0 == 0) return nullptr;
        if (dbcs && tt_cp_lead(tbl, b0)) {
            if (i == max_bytes) {
                if ((unsigned)b0 == target) return (char *)(pszStart + i);
                return nullptr;
            }
            BYTE b1 = 0;
            if (!tt_probe_read_val((const BYTE *)pszStart + i + 1, &b1, &st)) return nullptr;
            if (b1 == 0) {
                if ((unsigned)b0 == target) return (char *)(pszStart + i);
                return nullptr;
            }
            /* Little-endian WORD packing: lead in low byte, trail in high byte. */
            unsigned ch = (unsigned)b0 | ((unsigned)b1 << 8);
            if (ch == target) return (char *)(pszStart + i);
            if (max_bytes - i < 2u) return nullptr;
            i += 2;
        } else {
            if ((unsigned)b0 == target) return (char *)(pszStart + i);
            if (i == max_bytes) return nullptr;
            i += 1;
        }
    }
}

/* ============================================================================
 * 7. Locale, Calendar & User Override Internals (15)
 * ============================================================================ */

static WINAPI void *tt_GetNamedLocaleHashNode(const WCHAR *lpLocaleName, DWORD dwFlags)
{
    (void)dwFlags;
    std::u16string lname;
    const tt_nls_locale *loc = nullptr;
    if (!lpLocaleName) {
        loc = tt_nls_user();
    } else {
        DWORD perr = 0;
        if (!probe_copy_wstr(lpLocaleName, lname, 128, &perr)) {
            tt_set_last_error(perr);
            return nullptr;
        }
        loc = tt_nls_from_name(reinterpret_cast<const WCHAR *>(lname.c_str()));
    }
    if (!loc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }

    const WCHAR *canon = tt_nls_name(loc);
    std::u16string key = canon ? to_lower_ascii(std::u16string(reinterpret_cast<const char16_t *>(canon))) : u"";

    {
        tt::ScopedLock lk(g_nodes_lock);
        auto it = g_loc_nodes.find(key);
        if (it != g_loc_nodes.end()) return it->second;
    }
    LOC_HASH_NODE_KB4 *node = (LOC_HASH_NODE_KB4 *)tt_heap_alloc(sizeof(LOC_HASH_NODE_KB4), true);
    if (!node) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    node->Magic = LOC_HASH_MAGIC_KB4;
    node->Lcid  = tt_nls_lcid(loc);
    if (canon) {
        size_t len = tt_wcslen(canon);
        if (len > 85) len = 85;
        memcpy(node->Name, canon, len * sizeof(WCHAR));
        node->Name[len] = 0;
    }
    LOC_HASH_NODE_KB4 *res = nullptr;
    {
        tt::ScopedLock lk(g_nodes_lock);
        auto it = g_loc_nodes.find(key);
        if (it != g_loc_nodes.end()) res = it->second;
        else if (tt::try_hash_insert_probe(g_loc_nodes)) { g_loc_nodes.emplace(std::move(key), node); res = node; node = nullptr; }
    }
    if (node) tt_heap_free(node);
    if (!res) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return res;
}

static int query_locale_info_checked(const tt_nls_locale *loc, DWORD LCType, WCHAR *lpLCData, int cchData)
{
    if (!loc || cchData < 0 || (cchData > 0 && !lpLCData)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (cchData > 0 && !tt_probe_write(lpLCData, (size_t)cchData * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    int r = tt_nls_info(loc, LCType, lpLCData, cchData);
    if (r == 0) {
        if (tt_get_last_error() == 0) tt_set_last_error(ERROR_INVALID_FLAGS_KB4);
    }
    return r;
}

static WINAPI int tt_GetLocaleInfoHelper(void *pLocaleHashNode, DWORD LCType, WCHAR *lpLCData, int cchData)
{
    bool valid = false;
    const tt_nls_locale *loc = locale_from_hash_node(pLocaleHashNode, &valid);
    if (!valid || !loc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return query_locale_info_checked(loc, LCType, lpLCData, cchData);
}

static WINAPI int tt_InternalLcidToName(DWORD lcid, WCHAR *lpName, int cchName, DWORD dwFlags)
{
    constexpr DWORD LOCALE_ALLOW_NEUTRAL_NAMES_KB4 = 0x08000000u;
    if (dwFlags & ~LOCALE_ALLOW_NEUTRAL_NAMES_KB4) {
        tt_set_last_error(ERROR_INVALID_FLAGS_KB4);
        return 0;
    }
    if (cchName < 0 || (cchName > 0 && !lpName)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const tt_nls_locale *loc = tt_nls_from_lcid(lcid);
    if (!loc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const WCHAR *name = tt_nls_name(loc);
    size_t len = name ? tt_wcslen(name) : 0;
    int need = (int)len + 1;
    if (cchName == 0) return need;
    if (cchName < need) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    WCHAR nul = 0;
    if (!tt_probe_write(lpName, (size_t)need * sizeof(WCHAR)) ||
        (len > 0 && !tt_poke_copy(lpName, name, len * sizeof(WCHAR))) ||
        !tt_poke_copy(lpName + len, &nul, sizeof(nul))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return need;
}

static WINAPI BOOL tt_Internal_EnumSystemLocales(void *lpLocaleEnumProc, DWORD dwFlags, LPARAM lParam,
                                                 BOOL fUnicode, BOOL fEx, void *lpReserved)
{
    (void)lpReserved;
    if (!lpLocaleEnumProc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    static void *s_ex, *s_w, *s_a;
    if (fEx) {
        typedef BOOL (WINAPI *EnumEx_t)(void *, DWORD, LPARAM, void *);
        auto p = builtin_fn<EnumEx_t>(&s_ex, "kernel32", "EnumSystemLocalesEx");
        return p ? p(lpLocaleEnumProc, dwFlags, lParam, nullptr) : FALSE;
    }
    if (fUnicode) {
        typedef BOOL (WINAPI *EnumW_t)(void *, DWORD);
        auto p = builtin_fn<EnumW_t>(&s_w, "kernel32", "EnumSystemLocalesW");
        return p ? p(lpLocaleEnumProc, dwFlags) : FALSE;
    }
    typedef BOOL (WINAPI *EnumA_t)(void *, DWORD);
    auto p = builtin_fn<EnumA_t>(&s_a, "kernel32", "EnumSystemLocalesA");
    return p ? p(lpLocaleEnumProc, dwFlags) : FALSE;
}

static WINAPI void *tt_GetCalendar(void *pLocaleHashNode, DWORD CalId)
{
    bool valid = false;
    const tt_nls_locale *loc = locale_from_hash_node(pLocaleHashNode, &valid);
    if (!valid || !loc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (CalId == 0) CalId = 1u; /* CAL_GREGORIAN */
    if (CalId > 23u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    DWORD lcid = tt_nls_lcid(loc);
    uint64_t key = ((uint64_t)lcid << 32) | (uint64_t)CalId;

    {
        tt::ScopedLock lk(g_nodes_lock);
        auto it = g_cal_nodes.find(key);
        if (it != g_cal_nodes.end()) return it->second;
    }
    CAL_NODE_KB4 *node = (CAL_NODE_KB4 *)tt_heap_alloc(sizeof(CAL_NODE_KB4), true);
    if (!node) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    node->Magic = CAL_NODE_MAGIC_KB4;
    node->CalId = CalId;
    node->Lcid  = lcid;
    CAL_NODE_KB4 *res = nullptr;
    {
        tt::ScopedLock lk(g_nodes_lock);
        auto it = g_cal_nodes.find(key);
        if (it != g_cal_nodes.end()) res = it->second;
        else if (tt::try_hash_insert_probe(g_cal_nodes)) {
            g_cal_nodes.emplace(key, node); res = node; node = nullptr;
        }
    }
    if (node) tt_heap_free(node);
    if (!res) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return res;
}

static WINAPI const WCHAR *tt_GetPtrCalData(void *pLocaleHashNode, DWORD CalId, DWORD CalDataOffset, DWORD dwFlags)
{
    (void)dwFlags;
    bool valid = false;
    const tt_nls_locale *loc = locale_from_hash_node(pLocaleHashNode, &valid);
    if (!valid || !loc || CalId == 0 || CalId > 23u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::u16string val;
    switch (CalDataOffset) {
    case 0: /* calendar name */
        val = (CalId == 3u) ? u"Japanese Calendar" : u"Gregorian Calendar";
        break;
    case 1: /* era string */
        val = (CalId == 3u) ? u"Reiwa" : u"A.D.";
        break;
    case 2: /* short date */
        if (const WCHAR *s = tt_nls_str(loc, 0x1Fu)) val.assign(reinterpret_cast<const char16_t *>(s));
        else val = u"M/d/yyyy";
        break;
    case 3: /* long date */
        if (const WCHAR *s = tt_nls_str(loc, 0x20u)) val.assign(reinterpret_cast<const char16_t *>(s));
        else val = u"dddd, MMMM d, yyyy";
        break;
    default:
        val = u"A.D.";
        break;
    }
    WCHAR *g = intern_guest_wstr(val);
    if (!g) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return g;
}

static WINAPI const WCHAR *tt_GetPtrCalDataArray(void *pLocaleHashNode, DWORD CalId,
                                                 DWORD CalDataOffset)
{
    const DWORD Index = 0;
    bool valid = false;
    const tt_nls_locale *loc = locale_from_hash_node(pLocaleHashNode, &valid);
    if (!valid || !loc || CalId == 0 || CalId > 23u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    const WCHAR *src = nullptr;
    std::u16string val;
    if (CalDataOffset == 0 && Index < 7u) {
        src = tt_nls_day(loc, (int)Index, false);
    } else if (CalDataOffset == 1 && Index < 7u) {
        src = tt_nls_day(loc, (int)Index, true);
    } else if (CalDataOffset == 2 && Index < 12u) {
        src = tt_nls_month(loc, (int)Index, false);
    } else if (CalDataOffset == 3 && Index < 12u) {
        src = tt_nls_month(loc, (int)Index, true);
    } else if (CalDataOffset == 4 && Index == 0u) {
        val = (CalId == 3u) ? u"Reiwa" : u"A.D.";
    } else {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (src) val.assign(reinterpret_cast<const char16_t *>(src));
    if (val.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    WCHAR *g = intern_guest_wstr(val);
    if (!g) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return g;
}

static WINAPI BOOL tt_GetEraNameCountedString(DWORD CalId, DWORD EraIndex, WCHAR *lpEraName, DWORD cchEraName)
{
    if (!lpEraName || cchEraName == 0 || CalId == 0 || CalId > 23u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((size_t)cchEraName > SIZE_MAX / sizeof(WCHAR)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(lpEraName, (size_t)cchEraName * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    const char16_t *era = nullptr;
    if (CalId == 1u || CalId == 2u) { /* Gregorian / Gregorian US */
        if (EraIndex == 0 || EraIndex == 1) era = u"A.D.";
    } else if (CalId == 3u) { /* Japanese */
        switch (EraIndex) {
        case 1: era = u"Meiji"; break;
        case 2: era = u"Taisho"; break;
        case 3: era = u"Showa"; break;
        case 4: era = u"Heisei"; break;
        case 0:
        case 5: era = u"Reiwa"; break;
        default: break;
        }
    } else if (EraIndex <= 1) {
        era = u"A.D.";
    }

    if (!era) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t len = 0;
    while (era[len]) len++;
    if (cchEraName < (DWORD)(len + 1)) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_poke_copy(lpEraName, era, (len + 1) * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static const char16_t *intl_reg_value_for_lctype(DWORD lctype)
{
    switch (lctype & 0xFFFFu) {
    case 0x000Cu: return u"sList";
    case 0x000Du: return u"iMeasure";
    case 0x000Eu: return u"sDecimal";
    case 0x000Fu: return u"sThousand";
    case 0x0010u: return u"sGrouping";
    case 0x0011u: return u"iDigits";
    case 0x0012u: return u"iLZero";
    case 0x0014u: return u"sCurrency";
    case 0x0016u: return u"sMonDecimalSep";
    case 0x0017u: return u"sMonThousandSep";
    case 0x001Fu: return u"sShortDate";
    case 0x0020u: return u"sLongDate";
    case 0x0028u: return u"s1159";
    case 0x0029u: return u"s2359";
    case 0x0050u: return u"sPositiveSign";
    case 0x0051u: return u"sNegativeSign";
    case 0x1003u: return u"sTimeFormat";
    case 0x100Cu: return u"iFirstDayOfWeek";
    case 0x100Du: return u"iFirstWeekOfYear";
    default: return nullptr;
    }
}

static WINAPI BOOL tt_GetUserOverrideString(void *pLocaleHashNode, DWORD LCType, WCHAR *lpData,
                                            int cchData, DWORD dwFlags, void *pReserved)
{
    (void)dwFlags;
    (void)pReserved;
    bool valid = false;
    const tt_nls_locale *loc = locale_from_hash_node(pLocaleHashNode, &valid);
    if (!valid || !loc || cchData < 0 || (cchData > 0 && !lpData)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cchData > 0 && !tt_probe_write(lpData, (size_t)cchData * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    const char16_t *val_name = intl_reg_value_for_lctype(LCType);
    if (!val_name) {
        tt_set_last_error(ERROR_NOT_FOUND_KB4);
        return FALSE;
    }
    static const char16_t kIntlPath[] = u"Control Panel\\International";
    std::u16string val;
    if (!reg_read_sz_guest(HKCU_KB4, kIntlPath, val_name, val)) {
        tt_set_last_error(ERROR_NOT_FOUND_KB4);
        return FALSE;
    }
    int need = (int)val.size() + 1;
    if (cchData == 0 || cchData < need) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_poke_copy(lpData, val.c_str(), (size_t)need * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetUserOverrideWord(void *pLocaleHashNode, DWORD LCType, WORD *pwOut, DWORD dwFlags)
{
    (void)dwFlags;
    bool valid = false;
    const tt_nls_locale *loc = locale_from_hash_node(pLocaleHashNode, &valid);
    if (!valid || !loc || !pwOut) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pwOut, sizeof(WORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    const char16_t *val_name = intl_reg_value_for_lctype(LCType);
    if (!val_name) {
        tt_set_last_error(ERROR_NOT_FOUND_KB4);
        return FALSE;
    }
    static const char16_t kIntlPath[] = u"Control Panel\\International";
    std::u16string val;
    if (!reg_read_sz_guest(HKCU_KB4, kIntlPath, val_name, val) || val.empty()) {
        tt_set_last_error(ERROR_NOT_FOUND_KB4);
        return FALSE;
    }
    unsigned long n = 0;
    for (char16_t c : val) {
        if (c < u'0' || c > u'9') {
            tt_set_last_error(ERROR_INVALID_DATA);
            return FALSE;
        }
        n = n * 10u + (unsigned long)(c - u'0');
        if (n > 0xFFFFu) {
            tt_set_last_error(ERROR_INVALID_DATA);
            return FALSE;
        }
    }
    *pwOut = (WORD)n;
    return TRUE;
}

static WINAPI int tt_GetUserInfo(void *pLocaleHashNode, DWORD LCType, WCHAR *lpData,
                                 int cchData, BOOL fCheckOverride)
{
    bool valid = false;
    const tt_nls_locale *loc = locale_from_hash_node(pLocaleHashNode, &valid);
    if (!valid || !loc || cchData < 0 || (cchData > 0 && !lpData)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (cchData > 0 && !tt_probe_write(lpData, (size_t)cchData * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    if (fCheckOverride) {
        const char16_t *val_name = intl_reg_value_for_lctype(LCType);
        if (val_name) {
            static const char16_t kIntlPath[] = u"Control Panel\\International";
            std::u16string val;
            if (reg_read_sz_guest(HKCU_KB4, kIntlPath, val_name, val)) {
                if (LCType & 0x20000000u /* LOCALE_RETURN_NUMBER */) {
                    if (!val.empty()) {
                        uint64_t num = 0;
                        bool ok_num = true;
                        for (char16_t c : val) {
                            if (c < u'0' || c > u'9') { ok_num = false; break; }
                            num = num * 10u + (uint64_t)(c - u'0');
                            if (num > 0xFFFFFFFFULL) { ok_num = false; break; }
                        }
                        if (ok_num) {
                            if (cchData == 0) return 2;
                            if (cchData < 2) {
                                tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
                                return 0;
                            }
                            DWORD dw = (DWORD)num;
                            if (!tt_poke_copy(lpData, &dw, sizeof(DWORD))) {
                                tt_set_last_error(ERROR_NOACCESS);
                                return 0;
                            }
                            return 2;
                        }
                    }
                } else {
                    int need = (int)val.size() + 1;
                    if (cchData == 0) return need;
                    if (cchData < need) {
                        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
                        return 0;
                    }
                    if (!tt_poke_copy(lpData, val.c_str(), (size_t)need * sizeof(WCHAR))) {
                        tt_set_last_error(ERROR_NOACCESS);
                        return 0;
                    }
                    return need;
                }
            }
        }
    }
    return query_locale_info_checked(loc, LCType, lpData, cchData);
}

static WINAPI WORD tt_GetUserInfoWord(void *pLocaleHashNode, DWORD LCType, DWORD dwFlags)
{
    SaveLastError save_le;
    (void)dwFlags;
    bool valid = false;
    const tt_nls_locale *loc = locale_from_hash_node(pLocaleHashNode, &valid);
    if (!valid || !loc) return 0;
    DWORD num = 0;
    if (tt_nls_info(loc, (LCType & 0xFFFFu) | 0x20000000u /* LOCALE_RETURN_NUMBER */, (WCHAR *)&num, 2) > 0) {
        return (WORD)num;
    }
    return 0;
}

static WINAPI const WCHAR *tt_GetFallbackDisplayName(const void *pLocaleOrName)
{
    const tt_nls_locale *loc = nullptr;
    if (!pLocaleOrName) {
        loc = tt_nls_user();
    } else {
        bool valid = false;
        loc = locale_from_hash_node(const_cast<void *>(pLocaleOrName), &valid);
        if (!valid || !loc) {
            std::u16string lname;
            DWORD perr = 0;
            if (!probe_copy_wstr(reinterpret_cast<const WCHAR *>(pLocaleOrName), lname, 128, &perr)) {
                tt_set_last_error(perr);
                return nullptr;
            }
            loc = tt_nls_from_name(reinterpret_cast<const WCHAR *>(lname.c_str()));
        }
    }
    if (!loc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }

    WCHAR tmp[256]{};
    int r = tt_nls_info(loc, 0x00000002u /* LOCALE_SLOCALIZEDDISPLAYNAME */, tmp, 256);
    if (r <= 0) r = tt_nls_info(loc, 0x00000072u /* LOCALE_SENGLISHDISPLAYNAME */, tmp, 256);
    if (r <= 0) {
        const WCHAR *nm = tt_nls_name(loc);
        if (!nm || !nm[0]) nm = (const WCHAR *)u"Invariant Language (Invariant Country)";
        size_t len = tt_wcslen(nm);
        if (len >= 256) len = 255;
        memcpy(tmp, nm, len * sizeof(WCHAR));
        tmp[len] = 0;
        r = (int)len + 1;
    }
    std::u16string val(reinterpret_cast<const char16_t *>(tmp), (r > 0) ? (size_t)(r - 1) : 0);
    WCHAR *g = intern_guest_wstr(val);
    if (!g) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return g;
}

static WINAPI int tt_GetStringTableEntry(UINT uID, WCHAR *lpBuffer, int cchBuffer, DWORD dwFlags)
{
    (void)dwFlags;
    if (!lpBuffer || cchBuffer < 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    static void *s_gmhw;
    typedef HMODULE (WINAPI *GetModuleHandleW_t)(const WCHAR *);
    auto pGMH = builtin_fn<GetModuleHandleW_t>(&s_gmhw, "kernel32", "GetModuleHandleW");
    HMODULE hMod = pGMH ? pGMH(nullptr) : nullptr;
    int slen = 0;
    const WCHAR *s = find_string_resource_in_module(hMod, uID, 0, &slen);
    if (cchBuffer == 0) {
        if (!tt_probe_write(lpBuffer, sizeof(void *)) || !tt_poke_copy(lpBuffer, &s, sizeof(s))) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        return s ? slen : 0;
    }
    if (!tt_probe_write(lpBuffer, (size_t)cchBuffer * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    WCHAR nul = 0;
    if (!s || slen == 0) {
        if (!tt_poke_copy(lpBuffer, &nul, sizeof(nul))) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        tt_set_last_error(ERROR_RESOURCE_NAME_NOT_FOUND_KB4);
        return 0;
    }
    int copy_n = std::min(slen, cchBuffer - 1);
    if ((copy_n > 0 && !tt_poke_copy(lpBuffer, s, (size_t)copy_n * sizeof(WCHAR))) ||
        !tt_poke_copy(lpBuffer + copy_n, &nul, sizeof(nul))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return copy_n;
}

static WINAPI BOOL tt_NlsGetACPFromLocale(DWORD lcid, UINT *pAcpOut)
{
    if (!pAcpOut) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pAcpOut, sizeof(UINT))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    const tt_nls_locale *loc = tt_nls_from_lcid(lcid);
    if (!loc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD acp = 0;
    if (tt_nls_info(loc, 0x00001004u /* LOCALE_IDEFAULTANSICODEPAGE */ | 0x20000000u, (WCHAR *)&acp, 2) > 0 && acp != 0) {
        *pAcpOut = (UINT)acp;
        return TRUE;
    }
    *pAcpOut = (UINT)tt_acp;
    return TRUE;
}

/* ============================================================================
 * 8. NLS Policy / ETW / Cache / Dispatch Internals (9)
 * ============================================================================ */

static WINAPI BOOL tt_NlsCheckPolicy(const WCHAR *lpPolicyName, ULONG dwFlags)
{
    (void)dwFlags;
    if (!lpPolicyName) return FALSE;
    std::u16string pname;
    DWORD perr = 0;
    if (!probe_copy_wstr(lpPolicyName, pname, 256, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (pname.empty()) return FALSE;
    static const char16_t kPolPath[] = u"Software\\Policies\\Microsoft\\Control Panel\\International";
    DWORD val = 0;
    if (reg_read_dword_guest(HKLM_KB4, kPolPath, pname.c_str(), &val) ||
        reg_read_dword_guest(HKCU_KB4, kPolPath, pname.c_str(), &val)) {
        return val != 0 ? TRUE : FALSE;
    }
    return FALSE;
}

static WINAPI BOOL tt_NlsDispatchAnsiEnumProc(DWORD lcid, void *lpEnumProc, DWORD dwFlags,
                                              const WCHAR *lpString1, const WCHAR *lpString2,
                                              DWORD dwValue1, DWORD dwValue2, LPARAM lParam,
                                              DWORD dwCallbackType)
{
    (void)lcid;
    (void)dwFlags;
    if (!lpEnumProc || !tt_code_callable(lpEnumProc) || !lpString1) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Put ANSI strings in guest-heap scratch before invoking guest callback; drop host strings before AppCall */
    GuestScratch sc;
    char *g1 = nullptr, *g2 = nullptr;
    {
        std::u16string s1, s2;
        DWORD perr = 0;
        if (!probe_copy_wstr(lpString1, s1, SIZE_MAX, &perr)) {
            tt_set_last_error(perr);
            return FALSE;
        }
        if (lpString2 && !probe_copy_wstr(lpString2, s2, SIZE_MAX, &perr)) {
            tt_set_last_error(perr);
            return FALSE;
        }
        std::string a1, a2;
        if (!tt_u16_to_acp(s1, a1)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (lpString2 && !tt_u16_to_acp(s2, a2)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        size_t n1 = a1.size() + 1;
        size_t n2 = lpString2 ? (a2.size() + 1) : 1;
        size_t total = 0;
        if (__builtin_add_overflow(n1, n2, &total) || __builtin_add_overflow(total, (size_t)8, &total)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!sc.alloc(total)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g1 = (char *)sc.ptr;
        g2 = (char *)(sc.ptr + n1);
        memcpy(g1, a1.c_str(), n1);
        if (lpString2) memcpy(g2, a2.c_str(), n2);
        else g2[0] = 0;
    }

    switch (dwCallbackType) {
    case 0: /* BOOL (WINAPI *)(LPSTR) */
        { tt::AppCall app; return ((BOOL (WINAPI *)(char *))lpEnumProc)(g1); }
    case 1: /* BOOL (WINAPI *)(LPSTR, DWORD) */
        { tt::AppCall app; return ((BOOL (WINAPI *)(char *, DWORD))lpEnumProc)(g1, dwValue1); }
    case 2: /* BOOL (WINAPI *)(LPSTR, LPARAM) */
        { tt::AppCall app; return ((BOOL (WINAPI *)(char *, LPARAM))lpEnumProc)(g1, lParam); }
    case 3: /* BOOL (WINAPI *)(DWORD, LPSTR, LPSTR, DWORD, LONG_PTR) */
        { tt::AppCall app; return ((BOOL (WINAPI *)(DWORD, char *, char *, DWORD, LONG_PTR))lpEnumProc)(dwValue1, g1, g2, dwValue2, (LONG_PTR)lParam); }
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
}

static WINAPI void tt_NlsEventDataDescCreate(EVENT_DATA_DESCRIPTOR_KB4 *desc, const void *ptr,
                                             ULONG size, UCHAR type)
{
    SaveLastError save_le;
    if (!desc) return;
    if (!tt_probe_write(desc, sizeof(*desc))) return;
    desc->Ptr       = (ULONGLONG)(uintptr_t)ptr;
    desc->Size      = size;
    desc->Reserved  = 0;
    desc->Type      = type;
}

static WINAPI ULONG tt_NlsGetCacheUpdateCount(void)
{
    SaveLastError save_le;
    return g_nls_cache_update_count.load(std::memory_order_acquire);
}

static WINAPI BOOL tt_NlsIsUserDefaultLocale(void *pLocaleHashNode)
{
    SaveLastError save_le;
    if (!pLocaleHashNode) return TRUE;
    bool valid = false;
    const tt_nls_locale *loc = locale_from_hash_node(pLocaleHashNode, &valid);
    if (!valid || !loc) return FALSE;
    return loc == tt_nls_user() ? TRUE : FALSE;
}

static WINAPI DWORD tt_NlsUpdateLocale(DWORD lcid, DWORD dwFlags)
{
    SaveLastError save_le;
    (void)dwFlags;
    if (lcid != 0 && !tt_nls_from_lcid(lcid)) return ERROR_INVALID_PARAMETER;
    g_nls_cache_update_count.fetch_add(1, std::memory_order_acq_rel);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_NlsUpdateSystemLocale(DWORD lcid, DWORD dwFlags)
{
    SaveLastError save_le;
    (void)dwFlags;
    if (lcid != 0 && !tt_nls_from_lcid(lcid)) return ERROR_INVALID_PARAMETER;
    g_nls_cache_update_count.fetch_add(1, std::memory_order_acq_rel);
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_NlsWriteEtwEvent(ULONGLONG EventId, const void *EventDescriptor,
                                        ULONG UserDataCount, const void *UserData)
{
    SaveLastError save_le;
    (void)EventId;
    if (EventDescriptor && !tt_probe_read(EventDescriptor, 16)) return ERROR_NOACCESS;
    if (UserDataCount > 128u) return ERROR_INVALID_PARAMETER;
    if (UserDataCount > 0) {
        if (!UserData) return ERROR_INVALID_PARAMETER;
        if (!tt_probe_read(UserData, (size_t)UserDataCount * sizeof(EVENT_DATA_DESCRIPTOR_KB4)))
            return ERROR_NOACCESS;
    }
    return ERROR_SUCCESS;
}

static WINAPI void tt_NotifyRedirectedStringChange(DWORD dwFlags)
{
    SaveLastError save_le;
    (void)dwFlags;
    g_nls_cache_update_count.fetch_add(1, std::memory_order_acq_rel);
    clear_mui_string_cache();
}

/* ============================================================================
 * 9. Resource / Indirect String / MUI Cache Internals (5)
 * ============================================================================ */

static WINAPI int tt_LoadStringBaseExW(HMODULE hModule, UINT uID, WCHAR *lpBuffer,
                                       int cchBufferMax, WORD wLanguageId)
{
    if (!lpBuffer || cchBufferMax < 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    int slen = 0;
    const WCHAR *s = find_string_resource_in_module(hModule, uID, wLanguageId, &slen);
    if (cchBufferMax == 0) {
        if (!tt_probe_write(lpBuffer, sizeof(void *)) || !tt_poke_copy(lpBuffer, &s, sizeof(s))) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        if (!s || slen == 0) {
            tt_set_last_error(ERROR_RESOURCE_NAME_NOT_FOUND_KB4);
            return 0;
        }
        return slen;
    }
    if (!tt_probe_write(lpBuffer, (size_t)cchBufferMax * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    WCHAR nul = 0;
    if (!s || slen == 0) {
        if (!tt_poke_copy(lpBuffer, &nul, sizeof(nul))) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        tt_set_last_error(ERROR_RESOURCE_NAME_NOT_FOUND_KB4);
        return 0;
    }
    int copy_n = std::min(slen, cchBufferMax - 1);
    if ((copy_n > 0 && !tt_poke_copy(lpBuffer, s, (size_t)copy_n * sizeof(WCHAR))) ||
        !tt_poke_copy(lpBuffer + copy_n, &nul, sizeof(nul))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return copy_n;
}

static WINAPI HRESULT tt_SHLoadIndirectStringInternal(const WCHAR *pszSource, WCHAR *pszOutBuf,
                                                      UINT cchOutBuf, void **ppvReserved)
{
    SaveLastError save_le;
    if (!pszSource || !pszOutBuf || cchOutBuf == 0) return E_INVALIDARG;
    if ((size_t)cchOutBuf > SIZE_MAX / sizeof(WCHAR)) return E_INVALIDARG;
    if (!tt_probe_write(pszOutBuf, (size_t)cchOutBuf * sizeof(WCHAR))) return hr_from_win32_kb4(ERROR_NOACCESS);
    if (ppvReserved) {
        if (!tt_probe_write(ppvReserved, sizeof(void *)) || !tt_poke(ppvReserved, (void *)nullptr))
            return hr_from_win32_kb4(ERROR_NOACCESS);
    }

    DWORD perr = 0;
    std::u16string src;
    if (!probe_copy_wstr(pszSource, src, 32768, &perr)) return hr_from_win32_kb4(perr);

    std::u16string resolved;
    DWORD rerr = 0;
    WCHAR nul = 0;
    if (!resolve_indirect_string_impl(src, nullptr, 0, resolved, &rerr)) {
        if (!tt_poke_copy(pszOutBuf, &nul, sizeof(nul))) return hr_from_win32_kb4(ERROR_NOACCESS);
        return hr_from_win32_kb4(rerr ? rerr : ERROR_FILE_NOT_FOUND);
    }
    if (resolved.size() + 1 > (size_t)cchOutBuf) {
        /* Copy truncated output + NUL and return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
        size_t copy_n = (size_t)cchOutBuf - 1;
        if ((copy_n > 0 && !tt_poke_copy(pszOutBuf, resolved.c_str(), copy_n * sizeof(WCHAR))) ||
            !tt_poke_copy(pszOutBuf + copy_n, &nul, sizeof(nul)))
            return hr_from_win32_kb4(ERROR_NOACCESS);
        return hr_from_win32_kb4(ERROR_INSUFFICIENT_BUFFER);
    }
    if (!tt_poke_copy(pszOutBuf, resolved.c_str(), (resolved.size() + 1) * sizeof(WCHAR)))
        return hr_from_win32_kb4(ERROR_NOACCESS);
    return S_OK;
}

static WINAPI HANDLE tt__OpenMuiStringCache(DWORD dwFlags, void *pArg2, void *pArg3,
                                            void *pArg4, void *pArg5, void *pArg6)
{
    (void)dwFlags; (void)pArg2; (void)pArg3; (void)pArg4; (void)pArg5; (void)pArg6;
    tt::ScopedLock lk(g_mui_cache_lock);
    constexpr uint32_t max_idx = (0x7FFFFFFCu - MUI_CACHE_BASE_KB4) >> 2;
    if (g_mui_handle_count >= max_idx) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    uint32_t idx = g_mui_handle_count++;
    return (HANDLE)(uintptr_t)(MUI_CACHE_BASE_KB4 + (idx << 2));
}

static WINAPI BOOL tt__AddMUIStringToCache(HANDLE hCache, const WCHAR *pszKey,
                                           const WCHAR *pszValue, DWORD dwFlags)
{
    (void)dwFlags;
    if (!is_valid_mui_cache_handle(hCache)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!pszKey || !pszValue) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD perr = 0;
    std::u16string key, val;
    if (!probe_copy_wstr(pszKey, key, SIZE_MAX, &perr) ||
        !probe_copy_wstr(pszValue, val, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (key.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string klow = to_lower_ascii(key);
    tt::ScopedLock lk(g_mui_cache_lock);
    auto it = g_mui_cache_map.find(klow);
    if (it != g_mui_cache_map.end()) {
        it->second = std::move(val);
    } else {
        if (!tt::try_hash_insert_probe(g_mui_cache_map)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_mui_cache_map.emplace(std::move(klow), std::move(val));
    }
    return TRUE;
}

static WINAPI BOOL tt__GetMUIStringFromCache(HANDLE hCache, const WCHAR *pszKey,
                                             WCHAR *pszOut, DWORD *pcchOut,
                                             DWORD dwFlags, void *pReserved)
{
    (void)dwFlags; (void)pReserved;
    if (!is_valid_mui_cache_handle(hCache)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!pszKey || !pcchOut) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD have = 0;
    if (!tt_probe_write(pcchOut, sizeof(DWORD)) || !tt_peek_copy(&have, pcchOut, sizeof(have))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!pszOut && have > 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD perr = 0;
    std::u16string key;
    if (!probe_copy_wstr(pszKey, key, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (key.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::u16string lkey = to_lower_ascii(key);
    std::u16string val;
    {
        tt::ScopedLock lk(g_mui_cache_lock);
        auto it = g_mui_cache_map.find(lkey);
        if (it == g_mui_cache_map.end()) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        if (!tt::try_str_reserve(val, it->second.size())) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        val = it->second;
    }

    DWORD need = (DWORD)val.size() + 1u;
    if (!pszOut || have < need) {
        if (!tt_poke_copy(pcchOut, &need, sizeof(need))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_probe_write(pszOut, (size_t)need * sizeof(WCHAR)) ||
        !tt_poke_copy(pszOut, val.c_str(), (size_t)need * sizeof(WCHAR)) ||
        !tt_poke_copy(pcchOut, &need, sizeof(need))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

} // namespace

/* ============================================================================
 * Cross-TU Dynamic TZ Hooks (consumed by src/kernel32.cpp & kernelbase_p3_ext.cpp)
 * ============================================================================ */

bool tt_get_dtz_override(void *dtzi_out)
{
    DYNAMIC_TIME_ZONE_INFORMATION_KB4 copy{};
    {
        tt::ScopedLock lk(g_dtz_lock);
        if (!g_dtz_has_override) return false;
        copy = g_dtz_override;
    }
    if (dtzi_out && !tt_poke_copy(dtzi_out, &copy, sizeof(copy))) return false;
    return true;
}

void tt_set_dtz_override(const void *dtzi)
{
    if (!dtzi) return;
    DYNAMIC_TIME_ZONE_INFORMATION_KB4 copy{};
    memcpy(&copy, dtzi, sizeof copy);
    tt::ScopedLock lk(g_dtz_lock);
    g_dtz_override = copy;
    g_dtz_has_override = true;
}

void tt_clear_dtz_override(void)
{
    tt::ScopedLock lk(g_dtz_lock);
    g_dtz_has_override = false;
    memset(&g_dtz_override, 0, sizeof(g_dtz_override));
}

/* ============================================================================
 * Export Registration (56 exact KB-4 exports: 21 shared k32 + 35 kb-only)
 * ============================================================================ */

TT_EXPORTS("kernelbase", kernelbase_nls_ext,
    /* Documented (7) */
    TT_X(GetDurationFormatEx),
    TT_X(GetStringScripts),
    TT_X(GetUILanguageInfo),
    TT_X(LoadStringByReference),
    TT_X(SetDynamicTimeZoneInformation),
    TT_X(StrChrNIW),
    TT_X(VerifyScripts),
    /* Console Aliases & Event (5, all shared k32) */
    TT_X(GetConsoleAliasExesA),
    TT_X(GetConsoleAliasExesW),
    TT_X(GetConsoleAliasesA),
    TT_X(GetConsoleAliasesW),
    TT_X(SetLastConsoleEventActive),
    /* 8-Bit / Unicode Routine Getters (4) */
    TT_X(GetEightBitStringToUnicodeSizeRoutine),
    TT_X(GetEightBitStringToUnicodeStringRoutine),
    TT_X(GetUnicodeStringToEightBitSizeRoutine),
    TT_X(GetUnicodeStringToEightBitStringRoutine),
    /* TimeZone Internals (4) */
    TT_X(InvalidateTzSpecificCache),
    TT_X(IsTimeZoneRedirectionEnabled),
    TT_X(SetClientDynamicTimeZoneInformation),
    TT_X(SetClientTimeZoneInformation),
    /* Globalization User Settings Key (3) */
    TT_X(CloseGlobalizationUserSettingsKey),
    TT_X(IsGlobalizationUserSettingsKeyRedirected),
    TT_X(OpenGlobalizationUserSettingsKey),
    /* CodePage & MBCS Helpers (4) */
    TT_X(GetCPFileNameFromRegistry),
    TT_X(GetCPHashNode),
    TT_X(SpecialMBToWC),
    TT_X(StrChrA_MB),
    /* Locale, Calendar & User Override Internals (15) */
    TT_X(GetCalendar),
    TT_X(GetEraNameCountedString),
    TT_X(GetFallbackDisplayName),
    TT_X(GetLocaleInfoHelper),
    TT_X(GetNamedLocaleHashNode),
    TT_X(GetPtrCalData),
    TT_X(GetPtrCalDataArray),
    TT_X(GetStringTableEntry),
    TT_X(GetUserInfo),
    TT_X(GetUserInfoWord),
    TT_X(GetUserOverrideString),
    TT_X(GetUserOverrideWord),
    TT_X(InternalLcidToName),
    TT_X(Internal_EnumSystemLocales),
    TT_X(NlsGetACPFromLocale),
    /* NLS Policy / ETW / Cache / Dispatch Internals (9) */
    TT_X(NlsCheckPolicy),
    TT_X(NlsDispatchAnsiEnumProc),
    TT_X(NlsEventDataDescCreate),
    TT_X(NlsGetCacheUpdateCount),
    TT_X(NlsIsUserDefaultLocale),
    TT_X(NlsUpdateLocale),
    TT_X(NlsUpdateSystemLocale),
    TT_X(NlsWriteEtwEvent),
    TT_X(NotifyRedirectedStringChange),
    /* Resource / Indirect String / MUI Cache Internals (5) */
    TT_X(LoadStringBaseExW),
    TT_X(SHLoadIndirectStringInternal),
    TT_X(_AddMUIStringToCache),
    TT_X(_GetMUIStringFromCache),
    TT_X(_OpenMuiStringCache))

/* ==========================================================================
 * Wave 705: Windows Server 2025 (10.0.26100) additions (67):
 *   Part A — 44 Shared (kernelbase + kernel32 via loader base forwarder):
 *     - IoRing engine (15)
 *     - File2 / File3 / ShortNames / GetFileInformationByName (9)
 *     - Console / TlsGetValue2 / Geo / LocalFileTime<->LocalSystemTime (6)
 *     - NUMA / CPU Set Masks / XState / CET (8)
 *     - WER Register/Unregister AdditionalProcess/AppLocalDump/ExcludedMemory (6)
 *   Part B — 23 kernelbase-only:
 *     - NLS / Time / AuxCounter / LeapSecond (7)
 *     - Console / Comm / DiskSpaceWCOS (5)
 *     - *FromAppW File APIs (11)
 * ========================================================================== */
namespace {

using HRESULT_W705 = LONG;
static constexpr DWORD ERR_GEN_FAILURE_W705 = 31u;

static bool kb_read_wstr_w705(const WCHAR *s, std::u16string &out, size_t max_cch = 32768)
{
    return tt_read_guest_wstr(s, out, max_cch);
}

/* ---- 1. Real in-process Windows IoRing engine (15 shared APIs) ---- */
struct IORING_CREATE_FLAGS_W { DWORD Required; DWORD Advisory; };
struct IORING_INFO_W { DWORD IoRingVersion; IORING_CREATE_FLAGS_W Flags; UINT32 SubmissionQueueSize; UINT32 CompletionQueueSize; };
struct IORING_CQE_W { UINT_PTR UserData; HRESULT_W705 ResultCode; ULONG_PTR Information; };
struct IORING_HANDLE_REF_W { DWORD Kind; union { HANDLE Handle; UINT32 Index; } Handle; };
struct IORING_BUFFER_REF_W { DWORD Kind; union { void *Address; struct { UINT32 Index; UINT32 Offset; } IndexAndOffset; } Buffer; };
struct IORING_BUFFER_INFO_W { void *Address; UINT32 Length; };

struct IoRingSqe {
    enum Op : int { OP_READ = 1, OP_REG_FILES = 2, OP_REG_BUFS = 3, OP_CANCEL = 4, OP_WRITE = 5, OP_FLUSH = 6, OP_READ_SCATTER = 7, OP_WRITE_GATHER = 8 };
    Op op;
    UINT_PTR user_data;
    IORING_HANDLE_REF_W file_ref;
    IORING_BUFFER_REF_W buf_ref;
    UINT32 nbytes;
    UINT64 offset;
    DWORD flags;
    std::vector<HANDLE> reg_files;
    std::vector<IORING_BUFFER_INFO_W> reg_bufs;
    std::vector<uint64_t> segs;
};

struct IoRingFile {
    tt_object *obj = nullptr;   /* handle-pinned via tt_object_handle_pin() so CloseHandle won't tear down pipes/files */
    DWORD access = 0;
    IoRingFile() = default;
    IoRingFile(tt_object *o, DWORD a) : obj(o), access(a) {}
    ~IoRingFile() { if (obj) tt_object_handle_unpin(obj); }
    IoRingFile(IoRingFile &&o) noexcept : obj(o.obj), access(o.access) { o.obj = nullptr; o.access = 0; }
    IoRingFile &operator=(IoRingFile &&o) noexcept {
        if (this != &o) {
            if (obj) tt_object_handle_unpin(obj);
            obj = o.obj; access = o.access;
            o.obj = nullptr; o.access = 0;
        }
        return *this;
    }
    IoRingFile(const IoRingFile &) = delete;
    IoRingFile &operator=(const IoRingFile &) = delete;
    explicit operator bool() const { return obj != nullptr; }
};

struct IoRingObj {
    std::atomic<uint32_t> refs{ 1 };
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    DWORD version = 300;
    IORING_CREATE_FLAGS_W flags{};
    UINT32 sq_cap = 64;
    UINT32 cq_cap = 128;
    tt::Ref comp_event;
    std::vector<IoRingFile> reg_files;
    std::vector<IORING_BUFFER_INFO_W> reg_bufs;
    std::deque<IoRingSqe> sq;
    std::deque<IORING_CQE_W> cq;
    size_t cq_reserved = 0;
    void add_ref() { refs.fetch_add(1, std::memory_order_relaxed); }
    void release() { if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete this; }
    ~IoRingObj() { pthread_mutex_destroy(&mu); }
};

class IoRingRef {
    IoRingObj *p_ = nullptr;
public:
    IoRingRef() = default;
    explicit IoRingRef(IoRingObj *p) : p_(p) {}
    IoRingRef(const IoRingRef &o) : p_(o.p_) { if (p_) p_->add_ref(); }
    IoRingRef(IoRingRef &&o) noexcept : p_(o.p_) { o.p_ = nullptr; }
    IoRingRef &operator=(const IoRingRef &o) { if (this != &o) { if (o.p_) o.p_->add_ref(); if (p_) p_->release(); p_ = o.p_; } return *this; }
    IoRingRef &operator=(IoRingRef &&o) noexcept { if (this != &o) { if (p_) p_->release(); p_ = o.p_; o.p_ = nullptr; } return *this; }
    ~IoRingRef() { if (p_) p_->release(); }
    IoRingObj *get() const { return p_; }
    IoRingObj *operator->() const { return p_; }
    explicit operator bool() const { return p_ != nullptr; }
};

static pthread_mutex_t g_ioring_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uintptr_t, IoRingRef> g_ioring_map;
static uintptr_t g_ioring_next_id = 0x1002u; /* monotonic opaque IDs with bit 1 set */

static IoRingRef ioring_get(HANDLE h)
{
    if (!h) return {};
    pthread_mutex_lock(&g_ioring_lock);
    auto it = g_ioring_map.find((uintptr_t)h);
    IoRingRef o = (it != g_ioring_map.end()) ? it->second : IoRingRef{};
    pthread_mutex_unlock(&g_ioring_lock);
    return o;
}

static bool ioring_resolve_reg_file(const IoRingObj *o, const IORING_HANDLE_REF_W &ref, IoRingFile &out)
{
    if (ref.Kind == 1 /* IORING_REF_REGISTERED */ && ref.Handle.Index < o->reg_files.size()) {
        const auto &rf = o->reg_files[ref.Handle.Index];
        if (rf.obj && tt_object_handle_pin(rf.obj)) {
            out = IoRingFile(rf.obj, rf.access);
            return true;
        }
    }
    return false;
}

static void *ioring_resolve_buf(const IoRingObj *o, const IORING_BUFFER_REF_W &ref, UINT32 need)
{
    if (ref.Kind == 0 /* IORING_REF_RAW */) return ref.Buffer.Address;
    if (ref.Kind == 1 /* IORING_REF_REGISTERED */ && ref.Buffer.IndexAndOffset.Index < o->reg_bufs.size()) {
        const auto &b = o->reg_bufs[ref.Buffer.IndexAndOffset.Index];
        UINT32 off = ref.Buffer.IndexAndOffset.Offset;
        if (b.Address && off <= b.Length && need <= b.Length - off)
            return (uint8_t *)b.Address + off;
    }
    return nullptr;
}

static WINAPI BOOL tt_IsIoRingOpSupported(HANDLE h, int op)
{
    if (!ioring_get(h)) return FALSE;
    return (op >= 0 && op <= 8) ? TRUE : FALSE;
}

static WINAPI HRESULT_W705 tt_CreateIoRing(DWORD version, IORING_CREATE_FLAGS_W flags, UINT32 sqSize, UINT32 cqSize, HANDLE *out)
{
    if (!out || !tt_mem_writable(out, sizeof(HANDLE))) return (HRESULT_W705)0x80070057;
    HANDLE zero = nullptr;
    if (!tt_poke_copy(out, &zero, sizeof zero)) return (HRESULT_W705)0x80004003; /* E_POINTER */
    if (flags.Required != 0) return (HRESULT_W705)0x80460001; /* IORING_E_REQUIRED_FLAG_NOT_SUPPORTED */
    if (version != 1 && version != 2 && version != 3 && version != 4 && version != 300 && version != 400)
        return (HRESULT_W705)0x80460003; /* IORING_E_VERSION_NOT_SUPPORTED */
    constexpr size_t ior_probe = sizeof(IoRingObj) +
        (sizeof(IoRingSqe) > 512u ? sizeof(IoRingSqe) : 512u) +
        (sizeof(IORING_CQE_W) > 512u ? sizeof(IORING_CQE_W) : 512u) + 2u * 32u * sizeof(void *);
    IoRingObj *raw = tt::try_alloc_probe(ior_probe) ? new (std::nothrow) IoRingObj() : nullptr;
    if (!raw) return (HRESULT_W705)0x8007000E; /* E_OUTOFMEMORY */
    IoRingRef o(raw);
    o->version = version;
    o->flags = flags;
    o->sq_cap = sqSize ? std::min<UINT32>(sqSize, 65536u) : 64u;
    o->cq_cap = cqSize ? std::min<UINT32>(cqSize, 65536u) : std::max<UINT32>(o->sq_cap * 2u, 128u);
    pthread_mutex_lock(&g_ioring_lock);
    if (!tt::try_hash_insert_probe(g_ioring_map)) {
        pthread_mutex_unlock(&g_ioring_lock);
        return (HRESULT_W705)0x8007000E; /* E_OUTOFMEMORY */
    }
    uintptr_t id = (g_ioring_next_id += 4u) | 2u;
    g_ioring_map[id] = o;
    pthread_mutex_unlock(&g_ioring_lock);
    HANDLE h = (HANDLE)id;
    if (!tt_poke_copy(out, &h, sizeof h)) {
        IoRingRef drop;
        pthread_mutex_lock(&g_ioring_lock);
        auto it = g_ioring_map.find(id);
        if (it != g_ioring_map.end() && it->second.get() == raw) {
            drop = std::move(it->second);
            g_ioring_map.erase(it);
        }
        pthread_mutex_unlock(&g_ioring_lock);
        return (HRESULT_W705)0x80004003; /* E_POINTER */
    }
    return 0;
}

static WINAPI HRESULT_W705 tt_CloseIoRing(HANDLE h)
{
    if (!h) return (HRESULT_W705)0x80070057;
    IoRingRef o;
    pthread_mutex_lock(&g_ioring_lock);
    auto it = g_ioring_map.find((uintptr_t)h);
    if (it != g_ioring_map.end()) { o = std::move(it->second); g_ioring_map.erase(it); }
    pthread_mutex_unlock(&g_ioring_lock);
    if (!o) return (HRESULT_W705)0x80070006; /* E_HANDLE */
    return 0;
}

static WINAPI HRESULT_W705 tt_GetIoRingInfo(HANDLE h, IORING_INFO_W *info)
{
    if (!info || !tt_mem_writable(info, sizeof(*info))) return (HRESULT_W705)0x80070057;
    auto o = ioring_get(h);
    if (!o) return (HRESULT_W705)0x80070006;
    IORING_INFO_W snap{};
    pthread_mutex_lock(&o->mu);
    snap.IoRingVersion = o->version;
    snap.Flags = o->flags;
    snap.SubmissionQueueSize = o->sq_cap;
    snap.CompletionQueueSize = o->cq_cap;
    pthread_mutex_unlock(&o->mu);
    return tt_poke_copy(info, &snap, sizeof snap) ? 0 : (HRESULT_W705)0x80070057;
}

static WINAPI HRESULT_W705 tt_SetIoRingCompletionEvent(HANDLE h, HANDLE hEvent)
{
    auto o = ioring_get(h);
    if (!o) return (HRESULT_W705)0x80070006;
    tt::Ref ev_ref;
    if (hEvent) {
        DWORD ev_acc = 0;
        ev_ref = tt_ref_rights(hEvent, TT_OBJ_EVENT, &ev_acc);
        if (!ev_ref) return (HRESULT_W705)0x80070006; /* E_HANDLE */
        if (ev_acc && !(ev_acc & 0x0002u /* EVENT_MODIFY_STATE */))
            return (HRESULT_W705)0x80070005; /* E_ACCESSDENIED */
    }
    tt::Ref old_ev;
    pthread_mutex_lock(&o->mu);
    old_ev = std::move(o->comp_event);
    o->comp_event = std::move(ev_ref);
    pthread_mutex_unlock(&o->mu);
    return 0;
}

static HRESULT_W705 ioring_push_sqe(HANDLE h, IoRingSqe &&sqe)
{
    auto o = ioring_get(h);
    if (!o) return (HRESULT_W705)0x80070006;
    pthread_mutex_lock(&o->mu);
    if (o->sq.size() >= o->sq_cap) {
        pthread_mutex_unlock(&o->mu);
        return (HRESULT_W705)0x80460002; /* IORING_E_SUBMISSION_QUEUE_FULL */
    }
    if (!tt::try_deque_push_ok(o->sq)) {
        pthread_mutex_unlock(&o->mu);
        return (HRESULT_W705)0x8007000E; /* E_OUTOFMEMORY */
    }
    o->sq.push_back(std::move(sqe));
    pthread_mutex_unlock(&o->mu);
    return 0;
}

static WINAPI HRESULT_W705 tt_BuildIoRingReadFile(HANDLE h, IORING_HANDLE_REF_W fileRef, IORING_BUFFER_REF_W dataRef,
                                                  UINT32 nbytes, UINT64 offset, UINT_PTR userData, DWORD sqeFlags)
{
    IoRingSqe s{};
    s.op = IoRingSqe::OP_READ; s.user_data = userData; s.file_ref = fileRef; s.buf_ref = dataRef;
    s.nbytes = nbytes; s.offset = offset; s.flags = sqeFlags;
    return ioring_push_sqe(h, std::move(s));
}

static WINAPI HRESULT_W705 tt_BuildIoRingWriteFile(HANDLE h, IORING_HANDLE_REF_W fileRef, IORING_BUFFER_REF_W dataRef,
                                                   UINT32 nbytes, UINT64 offset, DWORD writeFlags, UINT_PTR userData, DWORD sqeFlags)
{
    (void)writeFlags;
    IoRingSqe s{};
    s.op = IoRingSqe::OP_WRITE; s.user_data = userData; s.file_ref = fileRef; s.buf_ref = dataRef;
    s.nbytes = nbytes; s.offset = offset; s.flags = sqeFlags;
    return ioring_push_sqe(h, std::move(s));
}

static WINAPI HRESULT_W705 tt_BuildIoRingFlushFile(HANDLE h, IORING_HANDLE_REF_W fileRef, DWORD flushMode, UINT_PTR userData, DWORD sqeFlags)
{
    (void)flushMode;
    IoRingSqe s{};
    s.op = IoRingSqe::OP_FLUSH; s.user_data = userData; s.file_ref = fileRef; s.flags = sqeFlags;
    return ioring_push_sqe(h, std::move(s));
}

static WINAPI HRESULT_W705 tt_BuildIoRingCancelRequest(HANDLE h, IORING_HANDLE_REF_W fileRef, UINT_PTR opToCancel, UINT_PTR userData)
{
    IoRingSqe s{};
    s.op = IoRingSqe::OP_CANCEL; s.user_data = userData; s.file_ref = fileRef; s.offset = (UINT64)opToCancel;
    return ioring_push_sqe(h, std::move(s));
}

template <typename T>
static HRESULT_W705 ioring_copy_guest_array(const T *src, UINT32 count, std::vector<T> &dst)
{
    if (!count) return 0;
    size_t bytes = 0;
    if (!src || !tt::checked_mul<size_t>(count, sizeof(T), &bytes) || !tt_mem_readable(src, bytes))
        return (HRESULT_W705)0x80070057; /* E_INVALIDARG */
    if (count > dst.max_size() || !tt::try_alloc_probe(bytes))
        return (HRESULT_W705)0x8007000E; /* E_OUTOFMEMORY */
    dst.resize(count);
    if (!tt_peek_copy(dst.data(), src, bytes)) {
        dst.clear();
        return (HRESULT_W705)0x80070057; /* E_INVALIDARG */
    }
    return 0;
}

static WINAPI HRESULT_W705 tt_BuildIoRingRegisterFileHandles(HANDLE h, UINT32 count, const HANDLE *handles, UINT_PTR userData)
{
    IoRingSqe s{};
    s.op = IoRingSqe::OP_REG_FILES; s.user_data = userData;
    if (HRESULT_W705 hr = ioring_copy_guest_array(handles, count, s.reg_files)) return hr;
    return ioring_push_sqe(h, std::move(s));
}

static WINAPI HRESULT_W705 tt_BuildIoRingRegisterBuffers(HANDLE h, UINT32 count, const IORING_BUFFER_INFO_W *bufs, UINT_PTR userData)
{
    IoRingSqe s{};
    s.op = IoRingSqe::OP_REG_BUFS; s.user_data = userData;
    if (HRESULT_W705 hr = ioring_copy_guest_array(bufs, count, s.reg_bufs)) return hr;
    return ioring_push_sqe(h, std::move(s));
}

static WINAPI HRESULT_W705 tt_BuildIoRingReadFileScatter(HANDLE h, IORING_HANDLE_REF_W fileRef, UINT32 segCount,
                                                         const uint64_t *segs, UINT32 nbytes, UINT64 offset,
                                                         UINT_PTR userData, DWORD sqeFlags)
{
    IoRingSqe s{};
    s.op = IoRingSqe::OP_READ_SCATTER; s.user_data = userData; s.file_ref = fileRef;
    s.nbytes = nbytes; s.offset = offset; s.flags = sqeFlags;
    if (HRESULT_W705 hr = ioring_copy_guest_array(segs, segCount, s.segs)) return hr;
    return ioring_push_sqe(h, std::move(s));
}

static WINAPI HRESULT_W705 tt_BuildIoRingWriteFileGather(HANDLE h, IORING_HANDLE_REF_W fileRef, UINT32 segCount,
                                                         const uint64_t *segs, UINT32 nbytes, UINT64 offset,
                                                         DWORD writeFlags, UINT_PTR userData, DWORD sqeFlags)
{
    (void)writeFlags;
    IoRingSqe s{};
    s.op = IoRingSqe::OP_WRITE_GATHER; s.user_data = userData; s.file_ref = fileRef;
    s.nbytes = nbytes; s.offset = offset; s.flags = sqeFlags;
    if (HRESULT_W705 hr = ioring_copy_guest_array(segs, segCount, s.segs)) return hr;
    return ioring_push_sqe(h, std::move(s));
}

static WINAPI HRESULT_W705 tt_SubmitIoRing(HANDLE h, UINT32 waitOps, UINT32 msTimeout, UINT32 *submitted)
{
    (void)waitOps; (void)msTimeout;
    if (submitted) {
        UINT32 zero = 0;
        if (!tt_mem_writable(submitted, sizeof(UINT32)) || !tt_poke_copy(submitted, &zero, sizeof zero))
            return (HRESULT_W705)0x80070057;
    }
    auto o = ioring_get(h);
    if (!o) return (HRESULT_W705)0x80070006;

    std::deque<IoRingSqe> batch;
    tt::Ref ev;
    size_t reserved = 0;
    pthread_mutex_lock(&o->mu);
    if (!o->sq.empty()) {
        size_t used = o->cq.size() + o->cq_reserved;
        size_t room = used < o->cq_cap ? (o->cq_cap - used) : 0;
        if (room == 0) {
            pthread_mutex_unlock(&o->mu);
            return (HRESULT_W705)0x80460002; /* IORING_E_SUBMISSION_QUEUE_FULL */
        }
        size_t take = std::min<size_t>(o->sq.size(), room);
        if (take == o->sq.size()) {
            batch.swap(o->sq);
        } else {
            if (!tt::try_deque_push_n_ok(batch, take)) {
                pthread_mutex_unlock(&o->mu);
                return (HRESULT_W705)0x8007000E; /* E_OUTOFMEMORY */
            }
            for (size_t i = 0; i < take; i++) {
                batch.push_back(std::move(o->sq.front()));
                o->sq.pop_front();
            }
        }
        o->cq_reserved += take;
        reserved = take;
    }
    if (o->comp_event) {
        tt_object *raw = o->comp_event.get();
        __atomic_add_fetch(&raw->refs, 1, __ATOMIC_RELAXED);
        ev = tt::Ref(raw);
    }
    pthread_mutex_unlock(&o->mu);

    static void *rf_s_, *wf_s_, *ff_s_, *gor_s_;
    auto pRF = (BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *))tt_cached_builtin(&rf_s_, "kernel32", "ReadFile");
    auto pWF = (BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *))tt_cached_builtin(&wf_s_, "kernel32", "WriteFile");
    auto pFF = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&ff_s_, "kernel32", "FlushFileBuffers");
    auto pGOR = (BOOL (WINAPI *)(HANDLE, void *, DWORD *, BOOL))tt_cached_builtin(&gor_s_, "kernel32", "GetOverlappedResult");

    UINT32 count = 0;
    std::vector<IORING_CQE_W> done;
    done.reserve(batch.size());

    for (auto &s : batch) {
        count++;
        IORING_CQE_W cqe{ s.user_data, 0, 0 };
        if (s.op == IoRingSqe::OP_REG_FILES) {
            std::vector<IoRingFile> resolved;
            resolved.reserve(s.reg_files.size());
            bool bad_handle = false;
            for (HANDLE fh : s.reg_files) {
                if (!fh || fh == INVALID_HANDLE_VALUE) {
                    resolved.push_back({});
                    continue;
                }
                DWORD facc = 0;
                tt::Ref fobj = tt_ref_rights(fh, TT_OBJ_FILE, &facc);
                if (!fobj || !tt_object_handle_pin(fobj.get())) { bad_handle = true; break; }
                resolved.emplace_back(fobj.get(), facc);
            }
            if (bad_handle) {
                cqe.ResultCode = (HRESULT_W705)0x80070006; /* E_HANDLE */
            } else {
                std::vector<IoRingFile> old_files;
                pthread_mutex_lock(&o->mu);
                old_files = std::move(o->reg_files);
                o->reg_files = std::move(resolved);
                pthread_mutex_unlock(&o->mu);
            }
        } else if (s.op == IoRingSqe::OP_REG_BUFS) {
            pthread_mutex_lock(&o->mu);
            o->reg_bufs = std::move(s.reg_bufs);
            pthread_mutex_unlock(&o->mu);
        } else if (s.op == IoRingSqe::OP_CANCEL) {
            cqe.ResultCode = (HRESULT_W705)0x80070490; /* ERROR_NOT_FOUND */
        } else if (s.op == IoRingSqe::OP_FLUSH) {
            HANDLE fh = (s.file_ref.Kind == 0) ? s.file_ref.Handle.Handle : nullptr;
            IoRingFile fpin;
            if (s.file_ref.Kind == 1) {
                pthread_mutex_lock(&o->mu);
                ioring_resolve_reg_file(o.get(), s.file_ref, fpin);
                pthread_mutex_unlock(&o->mu);
            }
            BOOL ok = fpin ? tt_file_flush_obj(fpin.obj, fpin.access) : (fh && pFF && pFF(fh));
            if (!ok) {
                DWORD e = tt_get_last_error();
                cqe.ResultCode = (HRESULT_W705)(0x80070000u | (e ? e : ERROR_INVALID_HANDLE));
            }
        } else if (s.op == IoRingSqe::OP_READ || s.op == IoRingSqe::OP_WRITE) {
            HANDLE fh = (s.file_ref.Kind == 0) ? s.file_ref.Handle.Handle : nullptr;
            IoRingFile fpin;
            pthread_mutex_lock(&o->mu);
            if (s.file_ref.Kind == 1) ioring_resolve_reg_file(o.get(), s.file_ref, fpin);
            void *buf = ioring_resolve_buf(o.get(), s.buf_ref, s.nbytes);
            pthread_mutex_unlock(&o->mu);
            if ((!fh && !fpin) || (!buf && s.nbytes)) {
                cqe.ResultCode = (HRESULT_W705)0x80070057;
            } else {
                struct { ULONG_PTR Internal; ULONG_PTR InternalHigh; DWORD Off; DWORD OffHigh; HANDLE hEv; } ov{};
                ov.Off = (DWORD)(s.offset & 0xFFFFFFFFu);
                ov.OffHigh = (DWORD)(s.offset >> 32);
                ov.hEv = (HANDLE)(uintptr_t)1;   /* suppress IOCP packets carrying stack &ov */
                DWORD xfer = 0;
                BOOL ok = fpin
                    ? ((s.op == IoRingSqe::OP_READ) ? tt_file_read_obj(fpin.obj, fpin.access, buf, s.nbytes, &xfer, &ov)
                                                    : tt_file_write_obj(fpin.obj, fpin.access, buf, s.nbytes, &xfer, &ov))
                    : ((s.op == IoRingSqe::OP_READ) ? (pRF && pRF(fh, buf, s.nbytes, &xfer, &ov))
                                                    : (pWF && pWF(fh, buf, s.nbytes, &xfer, &ov)));
                if (!ok && tt_get_last_error() == 997 /* ERROR_IO_PENDING */)
                    ok = fpin ? tt_ov_wait_file_obj(&ov, &xfer) : (pGOR && pGOR(fh, &ov, &xfer, TRUE));
                if (ok) {
                    cqe.Information = xfer;
                } else {
                    DWORD e = tt_get_last_error();
                    cqe.ResultCode = (HRESULT_W705)(0x80070000u | (e ? e : ERR_GEN_FAILURE_W705));
                }
            }
        } else {
            /* OP_READ_SCATTER / OP_WRITE_GATHER: page-sized segments */
            HANDLE fh = (s.file_ref.Kind == 0) ? s.file_ref.Handle.Handle : nullptr;
            IoRingFile fpin;
            if (s.file_ref.Kind == 1) {
                pthread_mutex_lock(&o->mu);
                ioring_resolve_reg_file(o.get(), s.file_ref, fpin);
                pthread_mutex_unlock(&o->mu);
            }
            if (!fh && !fpin) {
                cqe.ResultCode = (HRESULT_W705)0x80070006;
            } else {
                UINT64 cur_off = s.offset;
                UINT32 rem = s.nbytes;
                ULONG_PTR total = 0;
                for (size_t i = 0; i < s.segs.size() && rem > 0; ++i) {
                    void *segp = (void *)(uintptr_t)s.segs[i];
                    UINT32 chunk = std::min<UINT32>(rem, 4096u);
                    if (!segp) { cqe.ResultCode = (HRESULT_W705)0x80070057; break; }
                    struct { ULONG_PTR Internal; ULONG_PTR InternalHigh; DWORD Off; DWORD OffHigh; HANDLE hEv; } ov{};
                    ov.Off = (DWORD)(cur_off & 0xFFFFFFFFu);
                    ov.OffHigh = (DWORD)(cur_off >> 32);
                    ov.hEv = (HANDLE)(uintptr_t)1;   /* suppress IOCP packets carrying stack &ov */
                    DWORD xfer = 0;
                    BOOL ok = fpin
                        ? ((s.op == IoRingSqe::OP_READ_SCATTER) ? tt_file_read_obj(fpin.obj, fpin.access, segp, chunk, &xfer, &ov)
                                                                : tt_file_write_obj(fpin.obj, fpin.access, segp, chunk, &xfer, &ov))
                        : ((s.op == IoRingSqe::OP_READ_SCATTER) ? (pRF && pRF(fh, segp, chunk, &xfer, &ov))
                                                                : (pWF && pWF(fh, segp, chunk, &xfer, &ov)));
                    if (!ok && tt_get_last_error() == 997 /* ERROR_IO_PENDING */)
                        ok = fpin ? tt_ov_wait_file_obj(&ov, &xfer) : (pGOR && pGOR(fh, &ov, &xfer, TRUE));
                    if (!ok) {
                        DWORD e = tt_get_last_error();
                        cqe.ResultCode = (HRESULT_W705)(0x80070000u | (e ? e : ERR_GEN_FAILURE_W705));
                        break;
                    }
                    total += xfer; cur_off += xfer; rem -= std::min(rem, (UINT32)xfer);
                    if (xfer < chunk) break;
                }
                cqe.Information = total;
            }
        }
        done.push_back(cqe);
    }

    bool cq_oom = false;
    bool cq_pushed = false;
    pthread_mutex_lock(&o->mu);
    if (o->cq_reserved >= reserved) o->cq_reserved -= reserved;
    else o->cq_reserved = 0;
    size_t cq_space = o->cq.size() < o->cq_cap ? (o->cq_cap - o->cq.size()) : 0;
    size_t cq_take = done.size() < cq_space ? done.size() : cq_space;
    if (cq_take) {
        if (tt::try_deque_push_n_ok(o->cq, cq_take)) {
            for (size_t i = 0; i < cq_take; i++) o->cq.push_back(done[i]);
            cq_pushed = true;
        } else {
            for (size_t i = 0; i < cq_take; i++) {
                if (!tt::try_deque_push_ok(o->cq)) { cq_oom = true; break; }
                o->cq.push_back(done[i]);
                cq_pushed = true;
            }
        }
    }
    pthread_mutex_unlock(&o->mu);
    if (cq_pushed && ev) tt_event_set(ev.get());
    if (submitted && !tt_poke_copy(submitted, &count, sizeof count)) return (HRESULT_W705)0x80070057;
    return cq_oom ? (HRESULT_W705)0x8007000E : 0;
}

static WINAPI HRESULT_W705 tt_PopIoRingCompletion(HANDLE h, IORING_CQE_W *cqe)
{
    if (!cqe || !tt_mem_writable(cqe, sizeof(*cqe))) return (HRESULT_W705)0x80070057;
    auto o = ioring_get(h);
    if (!o) return (HRESULT_W705)0x80070006;
    IORING_CQE_W snap{};
    pthread_mutex_lock(&o->mu);
    if (o->cq.empty()) {
        pthread_mutex_unlock(&o->mu);
        return 1; /* S_FALSE: no completion ready */
    }
    snap = o->cq.front();
    o->cq.pop_front();
    pthread_mutex_unlock(&o->mu);
    return tt_poke_copy(cqe, &snap, sizeof snap) ? 0 : (HRESULT_W705)0x80070057;
}

/* ---- 2. File2 / File3 / ShortNames / GetFileInformationByName (9 shared APIs) ---- */
static WINAPI BOOL tt_AreShortNamesEnabled(HANDLE hFile, BOOL *enabled)
{
    if (!enabled || !tt_mem_writable(enabled, sizeof(BOOL))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!hFile || hFile == (HANDLE)(uintptr_t)-1) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    *enabled = FALSE;
    return TRUE;
}

struct KB_OA_W705 {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
};
struct KB_IOSB_W705 {
    union { LONG Status; void *Pointer; };
    ULONG_PTR Information;
};
struct KB_SA_W705 {
    DWORD nLength;
    void *lpSecurityDescriptor;
    BOOL bInheritHandle;
};

static DWORD kb_ntstatus_to_win32(LONG st)
{
    static void *s_fn;
    auto fn = (ULONG (WINAPI *)(LONG))tt_cached_builtin(&s_fn, "ntdll", "RtlNtStatusToDosError");
    return fn ? (DWORD)fn(st) : ERROR_ACCESS_DENIED;
}

static bool kb_copy_astr_to_guest_wstr(const char *path, WCHAR **out_buf)
{
    *out_buf = nullptr;
    if (!path) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; }
    std::string a;
    DWORD err = 0;
    if (!tt_probe_copy_astr_err(path, a, 32767u /* Win11 UNICODE_STRING path limit */, &err)) {
        tt_set_last_error(err ? err : ERROR_INVALID_PARAMETER);
        return false;
    }
    std::u16string w = tt_acp_to_u16(a);
    size_t chars = 0, bytes = 0;
    if (!tt::checked_add(w.size(), (size_t)1, &chars) || !tt::checked_mul(chars, sizeof(WCHAR), &bytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    WCHAR *buf = (WCHAR *)tt_heap_alloc(bytes, false);
    if (!buf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    if (!w.empty()) memcpy(buf, w.data(), w.size() * sizeof(WCHAR));
    buf[w.size()] = 0;
    *out_buf = buf;
    return true;
}

static HANDLE kb_create_directory2_w(const WCHAR *path, DWORD desiredAccess, DWORD shareMode, DWORD dirFlags, void *sa)
{
    /* Win11 26100 CreateDirectory2 DIRECTORY_FLAGS: 0 = NONE, 0x2 = DISALLOW_PATH_REDIRECTS (0x1 fails ERROR_INVALID_PARAMETER) */
    if (dirFlags & ~2u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return (HANDLE)(uintptr_t)-1;
    }
    if (!path) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return (HANDLE)(uintptr_t)-1;
    }
    KB_SA_W705 sa_copy{};
    bool has_sa = false;
    if (sa) {
        if (!tt_peek_copy(&sa_copy, sa, sizeof(sa_copy)) || sa_copy.nLength < sizeof(sa_copy)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return (HANDLE)(uintptr_t)-1;
        }
        has_sa = true;
    }
    static void *s_dos2nt, *s_free_us, *s_create;
    auto pDos2Nt = (LONG (WINAPI *)(const WCHAR *, UNICODE_STRING *, WCHAR **, void *))
        tt_cached_builtin(&s_dos2nt, "ntdll", "RtlDosPathNameToNtPathName_U_WithStatus");
    auto pFreeUs = (void (WINAPI *)(UNICODE_STRING *))tt_cached_builtin(&s_free_us, "ntdll", "RtlFreeUnicodeString");
    auto pCreate = (LONG (WINAPI *)(HANDLE *, DWORD, KB_OA_W705 *, KB_IOSB_W705 *, void *, ULONG, ULONG, ULONG, ULONG, void *, ULONG))
        tt_cached_builtin(&s_create, "ntdll", "NtCreateFile");
    if (!pDos2Nt || !pFreeUs || !pCreate) {
        tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
        return (HANDLE)(uintptr_t)-1;
    }
    struct cd2_sc_t {
        UNICODE_STRING nt_path;
        KB_OA_W705 oa;
        KB_IOSB_W705 iosb;
        HANDLE h;
    };
    tt::GuestScratch<cd2_sc_t> sc;
    if (!sc.ptr) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (HANDLE)(uintptr_t)-1; }
    LONG st = pDos2Nt(path, &sc->nt_path, nullptr, nullptr);
    if (st < 0) {
        tt_set_last_error(kb_ntstatus_to_win32(st));
        return (HANDLE)(uintptr_t)-1;
    }
    sc->oa.Length = sizeof(KB_OA_W705);
    sc->oa.RootDirectory = nullptr;
    sc->oa.ObjectName = &sc->nt_path;
    sc->oa.Attributes = 0x40u /* OBJ_CASE_INSENSITIVE */ |
                        ((has_sa && sa_copy.bInheritHandle) ? 0x2u /* OBJ_INHERIT */ : 0u) |
                        ((dirFlags & 2u) ? 0x1000u /* OBJ_DONT_REPARSE */ : 0u);
    sc->oa.SecurityDescriptor = has_sa ? sa_copy.lpSecurityDescriptor : nullptr;
    sc->oa.SecurityQualityOfService = nullptr;
    sc->h = nullptr;
    DWORD eff_access = desiredAccess | 0x00100000u /* SYNCHRONIZE */;
    st = pCreate(&sc->h, eff_access, &sc->oa, &sc->iosb, nullptr,
                 0x10u /* FILE_ATTRIBUTE_DIRECTORY */, shareMode, 2u /* FILE_CREATE */,
                 0x00000021u /* FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT */, nullptr, 0);
    pFreeUs(&sc->nt_path);
    if (st < 0) {
        tt_set_last_error(kb_ntstatus_to_win32(st));
        return (HANDLE)(uintptr_t)-1;
    }
    return sc->h;
}

static BOOL kb_delete_no_redirect_w(const WCHAR *path, bool is_dir)
{
    if (!path) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return FALSE;
    }
    static void *s_dos2nt, *s_free_us, *s_open, *s_setinfo, *s_close;
    auto pDos2Nt = (LONG (WINAPI *)(const WCHAR *, UNICODE_STRING *, WCHAR **, void *))
        tt_cached_builtin(&s_dos2nt, "ntdll", "RtlDosPathNameToNtPathName_U_WithStatus");
    auto pFreeUs = (void (WINAPI *)(UNICODE_STRING *))tt_cached_builtin(&s_free_us, "ntdll", "RtlFreeUnicodeString");
    auto pOpen = (LONG (WINAPI *)(HANDLE *, DWORD, KB_OA_W705 *, KB_IOSB_W705 *, ULONG, ULONG))
        tt_cached_builtin(&s_open, "ntdll", "NtOpenFile");
    auto pSetInfo = (LONG (WINAPI *)(HANDLE, KB_IOSB_W705 *, void *, ULONG, ULONG))
        tt_cached_builtin(&s_setinfo, "ntdll", "NtSetInformationFile");
    auto pClose = (LONG (WINAPI *)(HANDLE))tt_cached_builtin(&s_close, "ntdll", "NtClose");
    if (!pDos2Nt || !pFreeUs || !pOpen || !pSetInfo || !pClose) {
        tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
        return FALSE;
    }
    struct del2_sc_t {
        UNICODE_STRING nt_path;
        KB_OA_W705 oa;
        KB_IOSB_W705 iosb;
        HANDLE h;
        BYTE disp;
    };
    tt::GuestScratch<del2_sc_t> sc;
    if (!sc.ptr) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    LONG st = pDos2Nt(path, &sc->nt_path, nullptr, nullptr);
    if (st < 0) {
        tt_set_last_error(kb_ntstatus_to_win32(st));
        return FALSE;
    }
    sc->oa.Length = sizeof(KB_OA_W705);
    sc->oa.RootDirectory = nullptr;
    sc->oa.ObjectName = &sc->nt_path;
    sc->oa.Attributes = 0x1040u /* OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE */;
    sc->oa.SecurityDescriptor = nullptr;
    sc->oa.SecurityQualityOfService = nullptr;
    sc->h = nullptr;
    ULONG opts = (is_dir ? 0x00000001u /* FILE_DIRECTORY_FILE */ : 0x00000040u /* FILE_NON_DIRECTORY_FILE */) |
                 0x00200000u /* FILE_OPEN_REPARSE_POINT */ |
                 0x00000020u /* FILE_SYNCHRONOUS_IO_NONALERT */;
    st = pOpen(&sc->h, 0x00110000u /* DELETE | SYNCHRONIZE */, &sc->oa, &sc->iosb, 7u /* SHARE_R|W|D */, opts);
    pFreeUs(&sc->nt_path);
    if (st < 0) {
        tt_set_last_error(kb_ntstatus_to_win32(st));
        return FALSE;
    }
    sc->disp = 1;
    st = pSetInfo(sc->h, &sc->iosb, &sc->disp, 1, 13u /* FileDispositionInformation */);
    pClose(sc->h);
    if (st < 0) {
        tt_set_last_error(kb_ntstatus_to_win32(st));
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI HANDLE tt_CreateDirectory2A(const char *path, DWORD desiredAccess, DWORD shareMode, DWORD dirFlags, void *sa)
{
    if (dirFlags & ~2u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (HANDLE)(uintptr_t)-1; }
    WCHAR *w = nullptr;
    if (!kb_copy_astr_to_guest_wstr(path, &w)) return (HANDLE)(uintptr_t)-1;
    HANDLE h = kb_create_directory2_w(w, desiredAccess, shareMode, dirFlags, sa);
    DWORD saved = tt_get_last_error();
    tt_heap_free(w);
    tt_set_last_error(saved);
    return h;
}

static WINAPI HANDLE tt_CreateDirectory2W(const WCHAR *path, DWORD desiredAccess, DWORD shareMode, DWORD dirFlags, void *sa)
{
    return kb_create_directory2_w(path, desiredAccess, shareMode, dirFlags, sa);
}

static WINAPI HANDLE tt_CreateFile3(const WCHAR *name, DWORD access, DWORD share, DWORD disp, void *extParams)
{
    static void *s_;
    auto fn = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, DWORD, void *))tt_cached_builtin(&s_, "kernel32", "CreateFile2");
    if (fn) return fn(name, access, share, disp, extParams);
    tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
    return (HANDLE)(uintptr_t)-1;
}

static WINAPI BOOL tt_DeleteFile2W(const WCHAR *path, DWORD flags)
{
    /* Win11 26100 DeleteFile2W (S137-RP-02): FILE_FLAG_DISALLOW_PATH_REDIRECTS (0x00010000) -> OBJ_DONT_REPARSE
     * + LastError=0 on success; other flags delegate to DeleteFileW (accepts 0x1, returns ERROR_ACCESS_DENIED on RO+0x2) */
    if (flags & 0x00010000u) return kb_delete_no_redirect_w(path, false);
    static void *s_; auto fn = (BOOL (WINAPI *)(const WCHAR *))tt_cached_builtin(&s_, "kernel32", "DeleteFileW");
    return fn ? fn(path) : FALSE;
}

static WINAPI BOOL tt_DeleteFile2A(const char *path, DWORD flags)
{
    if (!(flags & 0x00010000u)) {
        static void *s_; auto fn = (BOOL (WINAPI *)(const char *))tt_cached_builtin(&s_, "kernel32", "DeleteFileA");
        return fn ? fn(path) : FALSE;
    }
    WCHAR *w = nullptr;
    if (!kb_copy_astr_to_guest_wstr(path, &w)) return FALSE;
    BOOL ok = kb_delete_no_redirect_w(w, false);
    DWORD saved = tt_get_last_error();
    tt_heap_free(w);
    tt_set_last_error(saved);
    return ok;
}

static WINAPI BOOL tt_RemoveDirectory2W(const WCHAR *path, DWORD flags)
{
    /* Win11 26100 DIRECTORY_FLAGS (S137-RP-02): 1 = DIRECTORY_FLAGS_DISALLOW_PATH_REDIRECTS */
    if (flags & 1u) return kb_delete_no_redirect_w(path, true);
    static void *s_; auto fn = (BOOL (WINAPI *)(const WCHAR *))tt_cached_builtin(&s_, "kernel32", "RemoveDirectoryW");
    return fn ? fn(path) : FALSE;
}

static WINAPI BOOL tt_RemoveDirectory2A(const char *path, DWORD flags)
{
    if (!(flags & 1u)) {
        static void *s_; auto fn = (BOOL (WINAPI *)(const char *))tt_cached_builtin(&s_, "kernel32", "RemoveDirectoryA");
        return fn ? fn(path) : FALSE;
    }
    WCHAR *w = nullptr;
    if (!kb_copy_astr_to_guest_wstr(path, &w)) return FALSE;
    BOOL ok = kb_delete_no_redirect_w(w, true);
    DWORD saved = tt_get_last_error();
    tt_heap_free(w);
    tt_set_last_error(saved);
    return ok;
}

struct FILE_STAT_INFO_W705 {
    int64_t FileId;
    int64_t CreationTime;
    int64_t LastAccessTime;
    int64_t LastWriteTime;
    int64_t ChangeTime;
    int64_t AllocationSize;
    int64_t EndOfFile;
    DWORD FileAttributes;
    DWORD ReparseTag;
    DWORD NumberOfLinks;
    DWORD EffectiveAccess;
};
static_assert(sizeof(FILE_STAT_INFO_W705) == 72, "FILE_STAT_INFORMATION size");

struct FILE_STAT_LX_INFO_W705 {
    FILE_STAT_INFO_W705 Base;
    DWORD LxFlags;
    DWORD LxUid;
    DWORD LxGid;
    DWORD LxMode;
    DWORD LxDeviceIdMajor;
    DWORD LxDeviceIdMinor;
};
static_assert(sizeof(FILE_STAT_LX_INFO_W705) == 96, "FILE_STAT_LX_INFORMATION size");

struct FILE_STAT_BASIC_INFO_W705 {
    int64_t FileId;
    int64_t CreationTime;
    int64_t LastAccessTime;
    int64_t LastWriteTime;
    int64_t ChangeTime;
    int64_t AllocationSize;
    int64_t EndOfFile;
    DWORD FileAttributes;
    DWORD ReparseTag;
    DWORD NumberOfLinks;
    DWORD DeviceType;
    DWORD DeviceCharacteristics;
    DWORD Reserved;
    int64_t VolumeSerialNumber;
    BYTE FileId128[16];
};
static_assert(sizeof(FILE_STAT_BASIC_INFO_W705) == 104, "FILE_STAT_BASIC_INFORMATION size");

static WINAPI BOOL tt_GetFileInformationByName(const WCHAR *fileName, int infoClass, void *buf, DWORD bufSize)
{
    std::u16string p;
    if (!kb_read_wstr_w705(fileName, p) || p.empty() || !buf || !bufSize || !tt_mem_writable(buf, bufSize)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD need = 0;
    switch (infoClass) {
    case 0: need = sizeof(FILE_STAT_INFO_W705); break;       /* FileStatByNameInfo */
    case 1: need = sizeof(FILE_STAT_LX_INFO_W705); break;    /* FileStatLxByNameInfo */
    case 2: need = sizeof(DWORD); break;                     /* FileCaseSensitiveByNameInfo */
    case 3: need = sizeof(FILE_STAT_BASIC_INFO_W705); break; /* FileStatBasicByNameInfo */
    default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (bufSize < need) {
        tt_set_last_error(ERROR_BAD_LENGTH);
        return FALSE;
    }
    static void *cf_s_, *gfi_s_, *gfbh_s_, *ch_s_;
    auto pCF = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))tt_cached_builtin(&cf_s_, "kernel32", "CreateFileW");
    auto pGFI = (BOOL (WINAPI *)(HANDLE, int, void *, DWORD))tt_cached_builtin(&gfi_s_, "kernel32", "GetFileInformationByHandleEx");
    auto pGFBH = (BOOL (WINAPI *)(HANDLE, void *))tt_cached_builtin(&gfbh_s_, "kernel32", "GetFileInformationByHandle");
    auto pCH = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&ch_s_, "kernel32", "CloseHandle");
    if (!pCF || !pGFI || !pCH) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    HANDLE h = pCF(fileName, 0x80 /* FILE_READ_ATTRIBUTES */, 7 /* R|W|D */, nullptr, 3 /* OPEN_EXISTING */,
                   0x02200000 /* FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT */, nullptr);
    if (h == (HANDLE)(uintptr_t)-1) return FALSE;

    if (infoClass == 2) {
        pCH(h);
        DWORD flags = 0;
        if (!tt_poke_copy(buf, &flags, sizeof flags)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    }
    struct { int64_t ct, at, wt, ch; DWORD attr; DWORD pad; } basic{};
    struct { int64_t alloc, eof; DWORD links; BYTE del, dir, pad[2]; } stdi{};
    struct { DWORD attr, tag; } attr_tag{};
    struct BY_H_FILE_INFO_W705 {
        DWORD attr;
        DWORD ct_lo, ct_hi, at_lo, at_hi, wt_lo, wt_hi;
        DWORD vol, szh, szl, links, idh, idl;
    };
    static_assert(sizeof(BY_H_FILE_INFO_W705) == 52, "BY_HANDLE_FILE_INFORMATION size");
    BY_H_FILE_INFO_W705 byh{};
    BOOL ok1 = pGFI(h, 0 /* FileBasicInfo */, &basic, sizeof basic);
    BOOL ok2 = pGFI(h, 1 /* FileStandardInfo */, &stdi, sizeof stdi);
    DWORD err = (!ok1 || !ok2) ? tt_get_last_error() : 0;
    DWORD reparse_tag = 0;
    if (ok1 && ok2 && (basic.attr & 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */) &&
        pGFI(h, 9 /* FileAttributeTagInfo */, &attr_tag, sizeof attr_tag)) {
        reparse_tag = attr_tag.tag;
    }
    if (ok1 && ok2 && pGFBH) pGFBH(h, &byh);
    pCH(h);
    if (!ok1 || !ok2) { tt_set_last_error(err ? err : ERROR_INVALID_FUNCTION); return FALSE; }

    FILE_STAT_INFO_W705 st{};
    st.FileId = ((int64_t)byh.idh << 32) | (int64_t)byh.idl;
    st.CreationTime = basic.ct;
    st.LastAccessTime = basic.at;
    st.LastWriteTime = basic.wt;
    st.ChangeTime = basic.ch;
    st.AllocationSize = stdi.alloc;
    st.EndOfFile = stdi.eof;
    st.FileAttributes = basic.attr;
    st.ReparseTag = reparse_tag;
    st.NumberOfLinks = stdi.links ? stdi.links : 1;
    st.EffectiveAccess = 0x001F01FFu;
    bool poked = false;
    if (infoClass == 0) {
        poked = tt_poke_copy(buf, &st, sizeof st);
    } else if (infoClass == 1) {
        FILE_STAT_LX_INFO_W705 lx{};
        lx.Base = st;
        poked = tt_poke_copy(buf, &lx, sizeof lx);
    } else {
        FILE_STAT_BASIC_INFO_W705 sb{};
        sb.FileId = st.FileId;
        sb.CreationTime = st.CreationTime;
        sb.LastAccessTime = st.LastAccessTime;
        sb.LastWriteTime = st.LastWriteTime;
        sb.ChangeTime = st.ChangeTime;
        sb.AllocationSize = st.AllocationSize;
        sb.EndOfFile = st.EndOfFile;
        sb.FileAttributes = st.FileAttributes;
        sb.ReparseTag = st.ReparseTag;
        sb.NumberOfLinks = st.NumberOfLinks;
        sb.DeviceType = 7; /* FILE_DEVICE_DISK */
        sb.VolumeSerialNumber = (int64_t)byh.vol;
        memcpy(sb.FileId128, &sb.FileId, sizeof(sb.FileId));
        poked = tt_poke_copy(buf, &sb, sizeof sb);
    }
    if (!poked) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

/* ---- 3. Console / TlsGetValue2 / Geo / LocalFileTime<->LocalSystemTime (6 shared APIs) ---- */
static WINAPI HRESULT_W705 tt_AllocConsoleWithOptions(const void *opts, DWORD *result)
{
    if (result && !tt_mem_writable(result, sizeof(DWORD))) return (HRESULT_W705)0x80070057;
    if (result) *result = 0;
    if (opts && !tt_mem_readable(opts, sizeof(DWORD))) return (HRESULT_W705)0x80070057;
    static void *s_; auto fn = (BOOL (WINAPI *)(void))tt_cached_builtin(&s_, "kernel32", "AllocConsole");
    if (!fn) return (HRESULT_W705)0x80004001;
    if (fn()) { if (result) *result = 1; return 0; }
    DWORD e = tt_get_last_error();
    if (e == ERROR_ACCESS_DENIED) { if (result) *result = 2; return 0; } /* already attached */
    return (HRESULT_W705)(0x80070000u | (e ? e : ERR_GEN_FAILURE_W705));
}

static WINAPI HRESULT_W705 tt_ReleasePseudoConsole(HANDLE hPC)
{
    if (!hPC) return (HRESULT_W705)0x80070057;
    static void *s_; auto fn = (void (WINAPI *)(HANDLE))tt_cached_builtin(&s_, "kernel32", "ClosePseudoConsole");
    if (fn) fn(hPC);
    return 0;
}

static WINAPI void *tt_TlsGetValue2(DWORD dwTlsIndex)
{
    DWORD saved = tt_get_last_error();
    static void *s_; auto fn = (void *(WINAPI *)(DWORD))tt_cached_builtin(&s_, "kernel32", "TlsGetValue");
    void *v = fn ? fn(dwTlsIndex) : nullptr;
    tt_set_last_error(saved);
    return v;
}

static WINAPI BOOL tt_EnumSystemGeoNames(DWORD geoClass, BOOL (WINAPI *cb)(WCHAR *, LPARAM), LPARAM data)
{
    if (!cb || !tt_code_callable((const void *)cb)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (geoClass != 16 /* GEOCLASS_NATION */ && geoClass != 14 /* GEOCLASS_REGION */ && geoClass != 0 /* GEOCLASS_ALL */) {
        tt_set_last_error(ERROR_INVALID_FLAGS);
        return FALSE;
    }
    struct GeoBuf { WCHAR w[4]; };
    ::tt::GuestScratch<GeoBuf> wbuf;
    if (!wbuf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ::tt::UnwindUndo w_undo(wbuf.heap ? (void *)wbuf.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    struct Ctx { GeoBuf *wbuf; BOOL (WINAPI *cb)(WCHAR *, LPARAM); LPARAM data; } ctx = { wbuf.get(), cb, data };
    tt_geo_each_name(geoClass, [](const char *g, void *p) -> bool {
        auto *c = static_cast<Ctx *>(p);
        size_t k = 0;
        for (; g[k] && k < 3; k++) c->wbuf->w[k] = (WCHAR)(unsigned char)g[k];
        c->wbuf->w[k] = 0;
        BOOL cont = FALSE;
        { ::tt::AppCall app; cont = c->cb(c->wbuf->w, c->data); }
        return cont != FALSE;
    }, &ctx);
    return TRUE;
}

static WINAPI BOOL tt_LocalFileTimeToLocalSystemTime(const void *tzInfo, const void *lft, void *lst)
{
    (void)tzInfo;
    static void *s_;
    auto fn = (BOOL (WINAPI *)(const void *, void *))tt_cached_builtin(&s_, "kernel32", "FileTimeToSystemTime");
    return fn ? fn(lft, lst) : FALSE;
}

static WINAPI BOOL tt_LocalSystemTimeToLocalFileTime(const void *tzInfo, const void *lst, void *lft)
{
    (void)tzInfo;
    static void *s_;
    auto fn = (BOOL (WINAPI *)(const void *, void *))tt_cached_builtin(&s_, "kernel32", "SystemTimeToFileTime");
    return fn ? fn(lst, lft) : FALSE;
}

/* ---- 4. NUMA / CPU Set Masks / XState / CET (8 shared APIs) ---- */
static WINAPI BOOL tt_EnableProcessOptionalXStateFeatures(DWORD64 features)
{
    (void)features;
    return TRUE;
}

static WINAPI DWORD64 tt_GetThreadEnabledXStateFeatures(void)
{
    static void *s_; auto fn = (DWORD64 (WINAPI *)(void))tt_cached_builtin(&s_, "kernel32", "GetEnabledXStateFeatures");
    return fn ? fn() : 0x3ull; /* x87 + SSE */
}

static WINAPI BOOL tt_IsUserCetAvailableInEnvironment(DWORD env)
{
    (void)env;
    return FALSE;
}

static WINAPI BOOL tt_GetNumaNodeProcessorMask2(USHORT node, void *masks, USHORT maskCount, USHORT *required)
{
    if (!required || !tt_mem_writable(required, sizeof(USHORT))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *required = 1;
    if (maskCount < 1 || !masks) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    static void *s_;
    auto fn = (BOOL (WINAPI *)(USHORT, void *))tt_cached_builtin(&s_, "kernel32", "GetNumaNodeProcessorMaskEx");
    return fn ? fn(node, masks) : FALSE;
}

struct GROUP_AFFINITY_W705 { ULONG_PTR Mask; WORD Group; WORD Reserved[3]; };

static WINAPI BOOL tt_GetProcessDefaultCpuSetMasks(HANDLE hProc, GROUP_AFFINITY_W705 *masks, USHORT count, USHORT *req)
{
    if (!req || !tt_mem_writable(req, sizeof(USHORT))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    static void *s_;
    auto fn = (BOOL (WINAPI *)(HANDLE, ULONG *, ULONG, ULONG *))tt_cached_builtin(&s_, "kernel32", "GetProcessDefaultCpuSets");
    ULONG ids[64] = {}, n = 0;
    if (fn && !fn(hProc, ids, 64, &n) && tt_get_last_error() != ERROR_INSUFFICIENT_BUFFER) return FALSE;
    if (n == 0) { *req = 0; return TRUE; }
    *req = 1;
    if (count < 1 || !masks) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(masks, sizeof(GROUP_AFFINITY_W705))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    GROUP_AFFINITY_W705 ga{};
    for (ULONG i = 0; i < n && i < 64; ++i) {
        ULONG bit = (ids[i] >= 0x100u) ? (ids[i] - 0x100u) : ids[i];
        if (bit < sizeof(ULONG_PTR) * 8) ga.Mask |= ((ULONG_PTR)1u << bit);
    }
    *masks = ga;
    return TRUE;
}

static WINAPI BOOL tt_SetProcessDefaultCpuSetMasks(HANDLE hProc, const GROUP_AFFINITY_W705 *masks, USHORT count)
{
    if (count && (!masks || !tt_mem_readable(masks, (size_t)count * sizeof(GROUP_AFFINITY_W705)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<ULONG> ids;
    for (USHORT i = 0; i < count; ++i) {
        ULONG_PTR m = masks[i].Mask;
        for (ULONG b = 0; b < sizeof(ULONG_PTR) * 8; ++b)
            if (m & ((ULONG_PTR)1u << b)) ids.push_back(0x100u + b);
    }
    static void *s_;
    auto fn = (BOOL (WINAPI *)(HANDLE, const ULONG *, ULONG))tt_cached_builtin(&s_, "kernel32", "SetProcessDefaultCpuSets");
    return fn ? fn(hProc, ids.empty() ? nullptr : ids.data(), (ULONG)ids.size()) : TRUE;
}

static WINAPI BOOL tt_GetThreadSelectedCpuSetMasks(HANDLE hThread, GROUP_AFFINITY_W705 *masks, USHORT count, USHORT *req)
{
    if (!req || !tt_mem_writable(req, sizeof(USHORT))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    static void *s_;
    auto fn = (BOOL (WINAPI *)(HANDLE, ULONG *, ULONG, ULONG *))tt_cached_builtin(&s_, "kernel32", "GetThreadSelectedCpuSets");
    ULONG ids[64] = {}, n = 0;
    if (fn && !fn(hThread, ids, 64, &n) && tt_get_last_error() != ERROR_INSUFFICIENT_BUFFER) return FALSE;
    if (n == 0) { *req = 0; return TRUE; }
    *req = 1;
    if (count < 1 || !masks) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(masks, sizeof(GROUP_AFFINITY_W705))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    GROUP_AFFINITY_W705 ga{};
    for (ULONG i = 0; i < n && i < 64; ++i) {
        ULONG bit = (ids[i] >= 0x100u) ? (ids[i] - 0x100u) : ids[i];
        if (bit < sizeof(ULONG_PTR) * 8) ga.Mask |= ((ULONG_PTR)1u << bit);
    }
    *masks = ga;
    return TRUE;
}

static WINAPI BOOL tt_SetThreadSelectedCpuSetMasks(HANDLE hThread, const GROUP_AFFINITY_W705 *masks, USHORT count)
{
    if (count && (!masks || !tt_mem_readable(masks, (size_t)count * sizeof(GROUP_AFFINITY_W705)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<ULONG> ids;
    for (USHORT i = 0; i < count; ++i) {
        ULONG_PTR m = masks[i].Mask;
        for (ULONG b = 0; b < sizeof(ULONG_PTR) * 8; ++b)
            if (m & ((ULONG_PTR)1u << b)) ids.push_back(0x100u + b);
    }
    static void *s_;
    auto fn = (BOOL (WINAPI *)(HANDLE, const ULONG *, ULONG))tt_cached_builtin(&s_, "kernel32", "SetThreadSelectedCpuSets");
    return fn ? fn(hThread, ids.empty() ? nullptr : ids.data(), (ULONG)ids.size()) : TRUE;
}

/* ---- 5. WER AdditionalProcess / AppLocalDump / ExcludedMemoryBlock (6 shared APIs) ---- */
static pthread_mutex_t g_wer_extra_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::pair<DWORD, DWORD>> g_wer_procs;
static std::vector<std::pair<uintptr_t, DWORD>> g_wer_excl;
static std::u16string g_wer_local_dump;

static WINAPI HRESULT_W705 tt_WerRegisterAdditionalProcess(DWORD pid, DWORD captureTid)
{
    if (!pid) return (HRESULT_W705)0x80070057;
    pthread_mutex_lock(&g_wer_extra_lock);
    bool found = false;
    for (auto &p : g_wer_procs) { if (p.first == pid) { p.second = captureTid; found = true; break; } }
    if (!found) {
        if (!tt::try_vec_grow(g_wer_procs, g_wer_procs.size() + 1)) {
            pthread_mutex_unlock(&g_wer_extra_lock);
            return (HRESULT_W705)0x8007000Eu;
        }
        g_wer_procs.push_back({ pid, captureTid });
    }
    pthread_mutex_unlock(&g_wer_extra_lock);
    return 0;
}

static WINAPI HRESULT_W705 tt_WerUnregisterAdditionalProcess(DWORD pid)
{
    if (!pid) return (HRESULT_W705)0x80070057;
    pthread_mutex_lock(&g_wer_extra_lock);
    bool found = false;
    for (auto it = g_wer_procs.begin(); it != g_wer_procs.end(); ++it) {
        if (it->first == pid) { g_wer_procs.erase(it); found = true; break; }
    }
    pthread_mutex_unlock(&g_wer_extra_lock);
    return found ? 0 : (HRESULT_W705)0x80070490; /* ERROR_NOT_FOUND */
}

static WINAPI HRESULT_W705 tt_WerRegisterAppLocalDump(const WCHAR *localPath)
{
    std::u16string s;
    if (!kb_read_wstr_w705(localPath, s, 32768) || s.empty()) return (HRESULT_W705)0x80070057;
    pthread_mutex_lock(&g_wer_extra_lock);
    g_wer_local_dump = std::move(s);
    pthread_mutex_unlock(&g_wer_extra_lock);
    return 0;
}

static WINAPI HRESULT_W705 tt_WerUnregisterAppLocalDump(void)
{
    pthread_mutex_lock(&g_wer_extra_lock);
    g_wer_local_dump.clear();
    pthread_mutex_unlock(&g_wer_extra_lock);
    return 0;
}

static WINAPI HRESULT_W705 tt_WerRegisterExcludedMemoryBlock(const void *addr, DWORD size)
{
    if (!addr || !size) return (HRESULT_W705)0x80070057;
    pthread_mutex_lock(&g_wer_extra_lock);
    if (!tt::try_vec_grow(g_wer_excl, g_wer_excl.size() + 1)) {
        pthread_mutex_unlock(&g_wer_extra_lock);
        return (HRESULT_W705)0x8007000Eu;
    }
    g_wer_excl.push_back({ (uintptr_t)addr, size });
    pthread_mutex_unlock(&g_wer_extra_lock);
    return 0;
}

static WINAPI HRESULT_W705 tt_WerUnregisterExcludedMemoryBlock(const void *addr)
{
    if (!addr) return (HRESULT_W705)0x80070057;
    pthread_mutex_lock(&g_wer_extra_lock);
    bool found = false;
    for (auto it = g_wer_excl.begin(); it != g_wer_excl.end(); ++it) {
        if (it->first == (uintptr_t)addr) { g_wer_excl.erase(it); found = true; break; }
    }
    pthread_mutex_unlock(&g_wer_extra_lock);
    return found ? 0 : (HRESULT_W705)0x80070490;
}

/* ---- 6. KB-only NLS / Time / Console / Comm / DiskSpaceWCOS (12 APIs) ---- */
/* SetThreadPreferredUILanguages2 / RestoreThreadPreferredUILanguages: kernel32_ext.cpp (the thread language state) */

static WINAPI LONG tt_QueryGlobalizationUserSettingsStatus(DWORD flags, DWORD *status)
{
    (void)flags;
    if (!status || !tt_mem_writable(status, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    *status = 0;
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_GetSystemLeapSecondInformation(BOOL *enabled, DWORD *flags)
{
    if (!enabled || !tt_mem_writable(enabled, sizeof(BOOL)) || !flags || !tt_mem_writable(flags, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *enabled = FALSE;
    *flags = 0;
    return TRUE;
}

static WINAPI BOOL tt_GetSystemTimeAdjustmentPrecise(DWORD64 *adj, DWORD64 *inc, BOOL *disabled)
{
    if (!adj || !tt_mem_writable(adj, sizeof(DWORD64)) ||
        !inc || !tt_mem_writable(inc, sizeof(DWORD64)) ||
        !disabled || !tt_mem_writable(disabled, sizeof(BOOL))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD a32 = 156250, i32 = 156250;
    BOOL dis = TRUE;
    static void *s_;
    auto fn = (BOOL (WINAPI *)(DWORD *, DWORD *, BOOL *))tt_cached_builtin(&s_, "kernel32", "GetSystemTimeAdjustment");
    if (fn) fn(&a32, &i32, &dis);
    *adj = (DWORD64)a32;
    *inc = (DWORD64)i32;
    *disabled = dis;
    return TRUE;
}

static WINAPI BOOL tt_SetSystemTimeAdjustmentPrecise(DWORD64 adj, BOOL disable)
{
    static void *s_;
    auto fn = (BOOL (WINAPI *)(DWORD, BOOL))tt_cached_builtin(&s_, "kernel32", "SetSystemTimeAdjustment");
    return fn ? fn((DWORD)adj, disable) : TRUE;
}

static WINAPI HRESULT_W705 tt_QueryAuxiliaryCounterFrequency(ULONG64 *freq)
{
    if (!freq || !tt_mem_writable(freq, sizeof(ULONG64))) return (HRESULT_W705)0x80070057;
    *freq = 0;
    return (HRESULT_W705)0x80004001; /* E_NOTIMPL: no hardware auxiliary counter */
}

static WINAPI HANDLE tt_BaseGetConsoleReference(void)
{
    static void *s_; auto fn = (HANDLE (WINAPI *)(DWORD))tt_cached_builtin(&s_, "kernel32", "GetStdHandle");
    return fn ? fn((DWORD)-11 /* STD_OUTPUT_HANDLE */) : nullptr;
}

static WINAPI HRESULT_W705 tt_CreatePseudoConsoleAsUser(HANDLE hToken, DWORD sizePacked, HANDLE hInput, HANDLE hOutput,
                                                        DWORD flags, HANDLE *phPC)
{
    (void)hToken;
    static void *s_;
    auto fn = (HRESULT_W705 (WINAPI *)(DWORD, HANDLE, HANDLE, DWORD, HANDLE *))
        tt_cached_builtin(&s_, "kernel32", "CreatePseudoConsole");
    if (fn) return fn(sizePacked, hInput, hOutput, flags, phPC);
    if (phPC && tt_mem_writable(phPC, sizeof(HANDLE))) *phPC = nullptr;
    return (HRESULT_W705)0x80004001;
}

static WINAPI ULONG tt_GetCommPorts(ULONG *portNumbers, ULONG portNumbersCount, ULONG *portNumbersFound)
{
    if (!portNumbersFound || !tt_mem_writable(portNumbersFound, sizeof(ULONG))) return ERROR_INVALID_PARAMETER;
    size_t bytes = 0;
    if (portNumbersCount && (!portNumbers || !tt::checked_mul((size_t)portNumbersCount, sizeof(ULONG), &bytes) || !tt_mem_writable(portNumbers, bytes)))
        return ERROR_INVALID_PARAMETER;
    *portNumbersFound = 0;
    return ERROR_SUCCESS;
}

static WINAPI HANDLE tt_OpenCommPort(ULONG uPortNumber, DWORD dwDesiredAccess, DWORD dwFlagsAndAttributes)
{
    if (uPortNumber == 0 || uPortNumber > 256) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return (HANDLE)(uintptr_t)-1;
    }
    WCHAR name[32] = { '\\','\\','.','\\','C','O','M',0 };
    char num[16];
    int n = snprintf(num, sizeof(num), "%u", (unsigned)uPortNumber);
    for (int i = 0; i < n && 7 + i < 31; ++i) name[7 + i] = (WCHAR)num[i];
    name[7 + n] = 0;
    static void *s_;
    auto cf = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))tt_cached_builtin(&s_, "kernel32", "CreateFileW");
    if (!cf) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return (HANDLE)(uintptr_t)-1; }
    return cf(name, dwDesiredAccess, 0, nullptr, 3 /* OPEN_EXISTING */, dwFlagsAndAttributes, nullptr);
}

static WINAPI BOOL tt_GetDiskSpaceInformationWCOS(const WCHAR *rootPath, void *diskSpaceInfo,
                                                  void *reserved1, void *reserved2)
{
    (void)reserved1; (void)reserved2;
    static void *s_;
    auto fn = (BOOL (WINAPI *)(const WCHAR *, void *))tt_cached_builtin(&s_, "kernel32", "GetDiskSpaceInformationW");
    return fn ? fn(rootPath, diskSpaceInfo) : FALSE;
}

/* ---- 7. *FromAppW File APIs (11 KB-only APIs) ---- */
static WINAPI BOOL tt_CopyFileFromAppW(const WCHAR *src, const WCHAR *dst, BOOL failIfExists)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(const WCHAR *, const WCHAR *, BOOL))tt_cached_builtin(&s_, "kernel32", "CopyFileW");
    return fn ? fn(src, dst, failIfExists) : FALSE;
}
static WINAPI BOOL tt_CreateDirectoryFromAppW(const WCHAR *path, void *sa)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(const WCHAR *, void *))tt_cached_builtin(&s_, "kernel32", "CreateDirectoryW");
    return fn ? fn(path, sa) : FALSE;
}
static WINAPI HANDLE tt_CreateFile2FromAppW(const WCHAR *name, DWORD access, DWORD share, DWORD disp, void *extParams)
{
    static void *s_; auto fn = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, DWORD, void *))tt_cached_builtin(&s_, "kernel32", "CreateFile2");
    return fn ? fn(name, access, share, disp, extParams) : (HANDLE)(uintptr_t)-1;
}
static WINAPI HANDLE tt_CreateFileFromAppW(const WCHAR *name, DWORD access, DWORD share, void *sa, DWORD disp, DWORD flags, HANDLE tmpl)
{
    static void *s_; auto fn = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))
        tt_cached_builtin(&s_, "kernel32", "CreateFileW");
    return fn ? fn(name, access, share, sa, disp, flags, tmpl) : (HANDLE)(uintptr_t)-1;
}
static WINAPI BOOL tt_DeleteFileFromAppW(const WCHAR *name)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(const WCHAR *))tt_cached_builtin(&s_, "kernel32", "DeleteFileW");
    return fn ? fn(name) : FALSE;
}
static WINAPI HANDLE tt_FindFirstFileExFromAppW(const WCHAR *name, int infoLevel, void *findData, int searchOp, void *filter, DWORD flags)
{
    static void *s_; auto fn = (HANDLE (WINAPI *)(const WCHAR *, int, void *, int, void *, DWORD))
        tt_cached_builtin(&s_, "kernel32", "FindFirstFileExW");
    return fn ? fn(name, infoLevel, findData, searchOp, filter, flags) : (HANDLE)(uintptr_t)-1;
}
static WINAPI BOOL tt_GetFileAttributesExFromAppW(const WCHAR *name, int infoLevel, void *info)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(const WCHAR *, int, void *))tt_cached_builtin(&s_, "kernel32", "GetFileAttributesExW");
    return fn ? fn(name, infoLevel, info) : FALSE;
}
static WINAPI BOOL tt_MoveFileFromAppW(const WCHAR *src, const WCHAR *dst)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(const WCHAR *, const WCHAR *))tt_cached_builtin(&s_, "kernel32", "MoveFileW");
    return fn ? fn(src, dst) : FALSE;
}
static WINAPI BOOL tt_RemoveDirectoryFromAppW(const WCHAR *path)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(const WCHAR *))tt_cached_builtin(&s_, "kernel32", "RemoveDirectoryW");
    return fn ? fn(path) : FALSE;
}
static WINAPI BOOL tt_ReplaceFileFromAppW(const WCHAR *replaced, const WCHAR *replacement, const WCHAR *backup, DWORD flags, void *ex, void *res)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, void *, void *))
        tt_cached_builtin(&s_, "kernel32", "ReplaceFileW");
    return fn ? fn(replaced, replacement, backup, flags, ex, res) : FALSE;
}
static WINAPI BOOL tt_SetFileAttributesFromAppW(const WCHAR *name, DWORD attr)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(const WCHAR *, DWORD))tt_cached_builtin(&s_, "kernel32", "SetFileAttributesW");
    return fn ? fn(name, attr) : FALSE;
}

} // namespace

TT_EXPORTS("kernelbase", kernelbase_win26100_shared_and_file,
    /* 44 Shared (kernelbase + kernel32) */
    TT_X(AllocConsoleWithOptions),
    TT_X(AreShortNamesEnabled),
    TT_X(BuildIoRingCancelRequest),
    TT_X(BuildIoRingFlushFile),
    TT_X(BuildIoRingReadFile),
    TT_X(BuildIoRingReadFileScatter),
    TT_X(BuildIoRingRegisterBuffers),
    TT_X(BuildIoRingRegisterFileHandles),
    TT_X(BuildIoRingWriteFile),
    TT_X(BuildIoRingWriteFileGather),
    TT_X(CloseIoRing),
    TT_X(CreateDirectory2A),
    TT_X(CreateDirectory2W),
    TT_X(CreateFile3),
    TT_X(CreateIoRing),
    TT_X(DeleteFile2A),
    TT_X(DeleteFile2W),
    TT_X(EnableProcessOptionalXStateFeatures),
    TT_X(EnumSystemGeoNames),
    TT_X(GetFileInformationByName),
    TT_X(GetIoRingInfo),
    TT_X(GetNumaNodeProcessorMask2),
    TT_X(GetProcessDefaultCpuSetMasks),
    TT_X(GetThreadEnabledXStateFeatures),
    TT_X(GetThreadSelectedCpuSetMasks),
    TT_X(IsIoRingOpSupported),
    TT_X(IsUserCetAvailableInEnvironment),
    TT_X(LocalFileTimeToLocalSystemTime),
    TT_X(LocalSystemTimeToLocalFileTime),
    TT_X(PopIoRingCompletion),
    TT_X(ReleasePseudoConsole),
    TT_X(RemoveDirectory2A),
    TT_X(RemoveDirectory2W),
    TT_X(SetIoRingCompletionEvent),
    TT_X(SetProcessDefaultCpuSetMasks),
    TT_X(SetThreadSelectedCpuSetMasks),
    TT_X(SubmitIoRing),
    TT_X(TlsGetValue2),
    TT_X(WerRegisterAdditionalProcess),
    TT_X(WerRegisterAppLocalDump),
    TT_X(WerRegisterExcludedMemoryBlock),
    TT_X(WerUnregisterAdditionalProcess),
    TT_X(WerUnregisterAppLocalDump),
    TT_X(WerUnregisterExcludedMemoryBlock),
    /* 23 kernelbase-only */
    TT_X(BaseGetConsoleReference),
    TT_X(CopyFileFromAppW),
    TT_X(CreateDirectoryFromAppW),
    TT_X(CreateFile2FromAppW),
    TT_X(CreateFileFromAppW),
    TT_X(CreatePseudoConsoleAsUser),
    TT_X(DeleteFileFromAppW),
    TT_X(FindFirstFileExFromAppW),
    TT_X(GetCommPorts),
    TT_X(GetDiskSpaceInformationWCOS),
    TT_X(GetFileAttributesExFromAppW),
    TT_X(GetSystemLeapSecondInformation),
    TT_X(GetSystemTimeAdjustmentPrecise),
    TT_X(MoveFileFromAppW),
    TT_X(OpenCommPort),
    TT_X(QueryAuxiliaryCounterFrequency),
    TT_X(QueryGlobalizationUserSettingsStatus),
    TT_X(RemoveDirectoryFromAppW),
    TT_X(ReplaceFileFromAppW),
    TT_X(SetFileAttributesFromAppW),
    TT_X(SetSystemTimeAdjustmentPrecise)
)
