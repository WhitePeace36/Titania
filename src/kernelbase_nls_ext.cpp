/*
 * Topic 549: kernelbase.dll Wave KB-4 — 56 NLS, Locale, MUI, TimeZone, String,
 * Console & Shlwapi exports (plan-kernel-waves.md KB-4).
 *
 * All 56 exports are registered under TT_EXPORTS("kernelbase", ...):
 *   - 21 shared with kernel32.dll (absent from src/kernelbase_only.inc, so the
 *     loader's base forwarder exposes them automatically on BOTH kernelbase.dll
 *     and kernel32.dll).
 *   - 35 kernelbase-only (listed in src/kernelbase_only.inc, so they never leak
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
extern void tt_set_tz_override(const void *tzi_in);
extern void tt_con_snapshot_alias_exes(std::vector<std::u16string> &out);
extern bool tt_con_snapshot_aliases(const std::u16string &exe_lower,
                                    std::vector<std::pair<std::u16string, std::u16string>> &out);

bool tt_get_dtz_override(void *dtzi_out);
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

struct SaveLastError {
    DWORD saved;
    SaveLastError() : saved(tt_get_last_error()) {}
    ~SaveLastError() { tt_set_last_error(saved); }
    SaveLastError(const SaveLastError &) = delete;
    SaveLastError &operator=(const SaveLastError &) = delete;
};

struct GuestScratch {
    BYTE *ptr;
    size_t cap;
    explicit GuestScratch(size_t n) : ptr((BYTE *)tt_heap_alloc(n, true)), cap(ptr ? n : 0) {}
    ~GuestScratch() { if (ptr) tt_heap_free(ptr); }
    GuestScratch(const GuestScratch &) = delete;
    GuestScratch &operator=(const GuestScratch &) = delete;
    explicit operator bool() const { return ptr != nullptr; }
};

template <class Fn>
static Fn builtin_fn(void **slot, const char *dll, const char *name)
{
    return (Fn)tt_cached_builtin(slot, dll, name);
}

static bool probe_read(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_read_range(p, n, &st);
}

static bool probe_write(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_write_range(p, n, &st);
}

static bool probe_copy_wstr(const WCHAR *p, std::u16string &out, size_t max_chars, DWORD *err = nullptr)
{
    out.clear();
    if (!p) { if (err) *err = ERROR_INVALID_PARAMETER; return false; }
    for (size_t i = 0; i <= max_chars; i++) {
        WCHAR ch = 0;
        NTSTATUS st = 0;
        if (!tt_probe_read_val(p + i, &ch, &st)) {
            if (err) *err = ERROR_NOACCESS;
            return false;
        }
        if (ch == 0) return true;
        if (i == max_chars) {
            if (err) *err = ERROR_INVALID_PARAMETER;
            return false;
        }
        out.push_back((char16_t)ch);
    }
    if (err) *err = ERROR_INVALID_PARAMETER;
    return false;
}

static bool probe_copy_wstr_n(const WCHAR *p, int cch, std::u16string &out, size_t max_chars, DWORD *err = nullptr)
{
    out.clear();
    if (!p || cch < -1) { if (err) *err = ERROR_INVALID_PARAMETER; return false; }
    if (cch < 0) return probe_copy_wstr(p, out, max_chars, err);
    if ((size_t)cch > max_chars) { if (err) *err = ERROR_INVALID_PARAMETER; return false; }
    if (cch == 0) return true;
    size_t bytes = (size_t)cch * sizeof(WCHAR);
    if (!probe_read(p, bytes)) { if (err) *err = ERROR_NOACCESS; return false; }
    out.resize((size_t)cch);
    memcpy(&out[0], p, bytes);
    return true;
}

static bool probe_copy_astr(const char *p, std::string &out, size_t max_chars, DWORD *err = nullptr)
{
    out.clear();
    if (!p) { if (err) *err = ERROR_INVALID_PARAMETER; return false; }
    for (size_t i = 0; i <= max_chars; i++) {
        char ch = 0;
        NTSTATUS st = 0;
        if (!tt_probe_read_val(p + i, &ch, &st)) {
            if (err) *err = ERROR_NOACCESS;
            return false;
        }
        if (ch == 0) return true;
        if (i == max_chars) {
            if (err) *err = ERROR_INVALID_PARAMETER;
            return false;
        }
        out.push_back(ch);
    }
    if (err) *err = ERROR_INVALID_PARAMETER;
    return false;
}

static std::u16string to_lower_ascii(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) {
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    }
    return r;
}

static std::u16string ascii_to_u16(const char *s)
{
    std::u16string r;
    if (!s) return r;
    while (*s) r.push_back((char16_t)(unsigned char)*s++);
    return r;
}

static bool u16_to_acp(const std::u16string &w, std::string &out)
{
    out.clear();
    if (w.empty()) return true;
    int need = tt_utf16_to_acp(reinterpret_cast<const WCHAR *>(w.c_str()), -1, nullptr, 0);
    if (need <= 0) return false;
    out.resize((size_t)need);
    int r = tt_utf16_to_acp(reinterpret_cast<const WCHAR *>(w.c_str()), -1, &out[0], need);
    if (r <= 0) { out.clear(); return false; }
    if (!out.empty() && out.back() == '\0') out.pop_back();
    return true;
}

static WCHAR fold_wchar_upper(WCHAR c)
{
    if (c < 0x80) return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 32) : c;
    WCHAR out = c;
    if (tt_nls_case(nullptr, true, &c, 1, &out, 1) > 0) return out;
    return c;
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
    constexpr size_t kMaxOutChars = 1024;
    size_t sub_off = 0;
    size_t val_off = ((sub_len + 1) * sizeof(WCHAR) + 7) & ~(size_t)7;
    size_t cb_off  = (val_off + (val_len + 1) * sizeof(WCHAR) + 7) & ~(size_t)7;
    size_t buf_off = cb_off + 8;
    size_t total   = buf_off + kMaxOutChars * sizeof(WCHAR);

    GuestScratch sc(total);
    if (!sc) return false;
    WCHAR *g_sub = (WCHAR *)(sc.ptr + sub_off);
    WCHAR *g_val = (WCHAR *)(sc.ptr + val_off);
    DWORD *g_cb  = (DWORD *)(sc.ptr + cb_off);
    WCHAR *g_buf = (WCHAR *)(sc.ptr + buf_off);
    memcpy(g_sub, subkey, (sub_len + 1) * sizeof(WCHAR));
    memcpy(g_val, value, (val_len + 1) * sizeof(WCHAR));
    *g_cb = (DWORD)(kMaxOutChars * sizeof(WCHAR));

    LONG r = pGet(root, g_sub, g_val, RRF_RT_REG_SZ_KB4, nullptr, g_buf, g_cb);
    if (r != ERROR_SUCCESS) return false;
    size_t chars = *g_cb / sizeof(WCHAR);
    while (chars > 0 && g_buf[chars - 1] == 0) chars--;
    out.assign(reinterpret_cast<const char16_t *>(g_buf), chars);
    return true;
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
constexpr size_t MAX_CP_NODES  = 256;
constexpr size_t MAX_LOC_NODES = 512;
constexpr size_t MAX_CAL_NODES = 128;
constexpr size_t MAX_CAL_STRS  = 256;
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
    tt::ScopedLock lk(g_nodes_lock);
    auto it = g_cal_strings.find(s);
    if (it != g_cal_strings.end()) return it->second;
    if (g_cal_strings.size() >= MAX_CAL_STRS) return nullptr;
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    WCHAR *g = (WCHAR *)tt_heap_alloc(bytes, true);
    if (!g) return nullptr;
    if (!s.empty()) memcpy(g, s.c_str(), s.size() * sizeof(WCHAR));
    g[s.size()] = 0;
    g_cal_strings.emplace(s, g);
    return g;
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

/* Bounded MUI string cache + opaque generation-tagged handles */
constexpr uint32_t MUI_CACHE_TAG_KB4 = 0x00C40000u;
constexpr size_t MAX_MUI_CACHE_HANDLES = 64;
constexpr size_t MAX_MUI_CACHE_ENTRIES = 512;
constexpr size_t MAX_MUI_STR_CHARS     = 2048;

struct MuiCacheHandleSlot {
    bool active = false;
    uint8_t gen = 0;
    HANDLE handle = nullptr;
};

static pthread_mutex_t g_mui_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static MuiCacheHandleSlot g_mui_handle_slots[MAX_MUI_CACHE_HANDLES];
static std::unordered_map<std::u16string, std::u16string> g_mui_cache_map;
static std::deque<std::u16string> g_mui_cache_order;

static bool is_valid_mui_cache_handle(HANDLE h)
{
    uintptr_t raw = (uintptr_t)h;
    if (!raw || raw > 0x7FFFFFFFu) return false;
    uint32_t v = (uint32_t)raw;
    if ((v & 0x00FF0003u) != MUI_CACHE_TAG_KB4) return false;
    size_t idx = (v >> 2) & 0x3FFFu;
    if (idx >= MAX_MUI_CACHE_HANDLES) return false;
    tt::ScopedLock lk(g_mui_cache_lock);
    return g_mui_handle_slots[idx].active && g_mui_handle_slots[idx].handle == h;
}

static void clear_mui_string_cache()
{
    tt::ScopedLock lk(g_mui_cache_lock);
    g_mui_cache_map.clear();
    g_mui_cache_order.clear();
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
    if (slen > 0 && !probe_read(p + 1, (size_t)slen * sizeof(WCHAR))) return nullptr;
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
        if (!probe_copy_wstr(lpFormat, fmt, 2048, &perr)) {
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
    out.reserve(fmt.size() + 32);
    for (size_t i = 0; i < fmt.size(); ) {
        char16_t c = fmt[i];
        if (c == u'\'') {
            i++;
            if (i < fmt.size() && fmt[i] == u'\'') {
                out.push_back(u'\'');
                i++;
                continue;
            }
            while (i < fmt.size()) {
                if (fmt[i] == u'\'') {
                    i++;
                    if (i < fmt.size() && fmt[i] == u'\'') {
                        out.push_back(u'\'');
                        i++;
                        continue;
                    }
                    break;
                }
                out.push_back(fmt[i++]);
            }
            continue;
        }
        if (c == u'd' || c == u'h' || c == u'H' || c == u'm' || c == u's' || c == u'f') {
            size_t run = 1;
            while (i + run < fmt.size() && fmt[i + run] == c) run++;
            if (c == u'd') {
                append_u64_padded(out, days, (int)run);
            } else if (c == u'h' || c == u'H') {
                int w = (run >= 2) ? (int)std::min<size_t>(run, 2) : 1;
                append_u64_padded(out, hours, w);
            } else if (c == u'm') {
                int w = (run >= 2) ? (int)std::min<size_t>(run, 2) : 1;
                append_u64_padded(out, mins, w);
            } else if (c == u's') {
                int w = (run >= 2) ? (int)std::min<size_t>(run, 2) : 1;
                append_u64_padded(out, secs, w);
            } else if (c == u'f') {
                char fbuf[16];
                snprintf(fbuf, sizeof(fbuf), "%07llu", (unsigned long long)frac_100ns);
                size_t digits = std::min<size_t>(run, 9);
                for (size_t k = 0; k < digits; k++) {
                    out.push_back(k < 7 ? (char16_t)fbuf[k] : u'0');
                }
            }
            i += run;
            continue;
        }
        out.push_back(c);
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
    if (!probe_write(lpDurationStr, bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    if (!out.empty()) memcpy(lpDurationStr, out.c_str(), out.size() * sizeof(WCHAR));
    lpDurationStr[out.size()] = 0;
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
    if (!probe_write(lpScripts, bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    if (!result.empty()) memcpy(lpScripts, result.c_str(), result.size() * sizeof(WCHAR));
    lpScripts[result.size()] = 0;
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
    if (!probe_write(pAttributes, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (pcchFallbackLanguages) {
        if (!probe_write(pcchFallbackLanguages, sizeof(DWORD))) {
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
        DWORD have = *pcchFallbackLanguages;
        DWORD need = (DWORD)fb.size();
        if (!pwszFallbackLanguages && have == 0) {
            *pAttributes = attrs;
            *pcchFallbackLanguages = need;
            return TRUE;
        }
        if (have < need) {
            *pAttributes = attrs;
            *pcchFallbackLanguages = need;
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if (!probe_write(pwszFallbackLanguages, (size_t)need * sizeof(WCHAR))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        memcpy(pwszFallbackLanguages, fb.data(), (size_t)need * sizeof(WCHAR));
        *pAttributes = attrs;
        *pcchFallbackLanguages = need;
        return TRUE;
    }
    *pAttributes = attrs;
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
    if (pcchBufferOut && !probe_write(pcchBufferOut, sizeof(ULONG))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    DWORD perr = 0;
    std::u16string src, lang_str, dir_str;
    if (!probe_copy_wstr(SourceString, src, 4096, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (Language && !probe_copy_wstr(Language, lang_str, 128, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (Directory && !probe_copy_wstr(Directory, dir_str, 4096, &perr)) {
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
        if (pcchBufferOut) *pcchBufferOut = need;
        if (!Buffer && cchBuffer == 0 && pcchBufferOut) return TRUE;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (cchBuffer < need) {
        if (pcchBufferOut) *pcchBufferOut = need;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!probe_write(Buffer, (size_t)need * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!resolved.empty()) memcpy(Buffer, resolved.c_str(), resolved.size() * sizeof(WCHAR));
    Buffer[resolved.size()] = 0;
    if (pcchBufferOut) *pcchBufferOut = need;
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
    {
        tt::ScopedLock lk(g_dtz_lock);
        g_dtz_override = snap;
        g_dtz_has_override = true;
    }
    tt_set_tz_override(&snap.tz);
    if (is_client) g_tz_redirection_enabled.store(true, std::memory_order_release);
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
    if (ExeNameBufferLength > 0 && !probe_write(lpExeNameBuffer, ExeNameBufferLength)) {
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
    if (ExeNameBufferLength > 0 && !probe_write(lpExeNameBuffer, ExeNameBufferLength)) {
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
        if (!u16_to_acp(e, a)) continue;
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
    if (AliasBufferLength > 0 && !probe_write(lpAliasBuffer, AliasBufferLength)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    std::u16string exe;
    DWORD perr = 0;
    if (!probe_copy_wstr(lpExeName, exe, 4096, &perr)) {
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
    if (AliasBufferLength > 0 && !probe_write(lpAliasBuffer, AliasBufferLength)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    std::string exea;
    DWORD perr = 0;
    if (!probe_copy_astr(lpExeName, exea, 4096, &perr)) {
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
        if (!u16_to_acp(kv.first, a1) || !u16_to_acp(kv.second, a2)) continue;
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
    if (!probe_write(key_out, sizeof(HKEY))) return ST_ACCESS_VIOLATION_KB4;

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
    if (!probe_write(lpFileName, (size_t)cchFileName * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    UINT cp = tt_cp_resolve(CodePage);
    char cp_num[16];
    snprintf(cp_num, sizeof(cp_num), "%u", cp);
    std::u16string val_name = ascii_to_u16(cp_num);
    std::u16string fname;

    static const char16_t kCpRegPath[] = u"SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage";
    if (!reg_read_sz_guest(HKLM_KB4, kCpRegPath, val_name.c_str(), fname) || fname.empty()) {
        if (!is_supported_cp(cp)) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        char def_name[32];
        snprintf(def_name, sizeof(def_name), "c_%u.nls", cp);
        fname = ascii_to_u16(def_name);
    }

    ULONG need = (ULONG)fname.size() + 1u;
    if (cchFileName < need) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    memcpy(lpFileName, fname.c_str(), (size_t)need * sizeof(WCHAR));
    return TRUE;
}

static WINAPI void *tt_GetCPHashNode(UINT CodePage)
{
    UINT cp = tt_cp_resolve(CodePage);
    if (!is_supported_cp(cp)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    tt::ScopedLock lk(g_nodes_lock);
    auto it = g_cp_nodes.find(cp);
    if (it != g_cp_nodes.end()) return it->second;
    if (g_cp_nodes.size() >= MAX_CP_NODES) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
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
    g_cp_nodes.emplace(cp, node);
    return node;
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
        if (!probe_read(lpMultiByteStr, (size_t)cbMultiByte)) {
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
    if (cchWideChar > 0 && !probe_write(lpWideCharStr, (size_t)cchWideChar * sizeof(WCHAR))) {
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

static WINAPI char *tt_StrChrA_MB(const char *pszStart, WORD wMatch)
{
    SaveLastError save_le;
    if (!pszStart) return nullptr;
    const cp_table *tbl = tt_cp_find(tt_acp);
    bool dbcs = tbl && tbl->maxchar > 1;
    /* Match Windows / shlwapi_str.cpp: low byte is lead byte; if not a DBCS lead byte, mask to 0xFF (handles sign-extended chars). */
    unsigned target = (dbcs && tt_cp_lead(tbl, (BYTE)wMatch)) ? (wMatch & 0xFFFFu) : (wMatch & 0xFFu);
    if (target == 0) return nullptr;

    for (size_t i = 0; i < 0x1000000u; ) {
        BYTE b0 = 0;
        NTSTATUS st = 0;
        if (!tt_probe_read_val((const BYTE *)pszStart + i, &b0, &st)) return nullptr;
        if (b0 == 0) return nullptr;
        if (dbcs && tt_cp_lead(tbl, b0)) {
            BYTE b1 = 0;
            if (!tt_probe_read_val((const BYTE *)pszStart + i + 1, &b1, &st)) return nullptr;
            if (b1 == 0) {
                if ((unsigned)b0 == target) return (char *)(pszStart + i);
                return nullptr;
            }
            /* Little-endian WORD packing: lead in low byte, trail in high byte. */
            unsigned ch = (unsigned)b0 | ((unsigned)b1 << 8);
            if (ch == target) return (char *)(pszStart + i);
            i += 2;
        } else {
            if ((unsigned)b0 == target) return (char *)(pszStart + i);
            i += 1;
        }
    }
    return nullptr;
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

    tt::ScopedLock lk(g_nodes_lock);
    auto it = g_loc_nodes.find(key);
    if (it != g_loc_nodes.end()) return it->second;
    if (g_loc_nodes.size() >= MAX_LOC_NODES) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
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
    g_loc_nodes.emplace(std::move(key), node);
    return node;
}

static int query_locale_info_checked(const tt_nls_locale *loc, DWORD LCType, WCHAR *lpLCData, int cchData)
{
    if (!loc || cchData < 0 || (cchData > 0 && !lpLCData)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (cchData > 0 && !probe_write(lpLCData, (size_t)cchData * sizeof(WCHAR))) {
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
    if (!probe_write(lpName, (size_t)need * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    if (len > 0) memcpy(lpName, name, len * sizeof(WCHAR));
    lpName[len] = 0;
    return need;
}

static WINAPI BOOL tt_Internal_EnumSystemLocales(void *lpLocaleEnumProc, DWORD dwFlags, LPARAM lParam,
                                                 BOOL fUnicode, BOOL fEx)
{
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

    tt::ScopedLock lk(g_nodes_lock);
    auto it = g_cal_nodes.find(key);
    if (it != g_cal_nodes.end()) return it->second;
    if (g_cal_nodes.size() >= MAX_CAL_NODES) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    CAL_NODE_KB4 *node = (CAL_NODE_KB4 *)tt_heap_alloc(sizeof(CAL_NODE_KB4), true);
    if (!node) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    node->Magic = CAL_NODE_MAGIC_KB4;
    node->CalId = CalId;
    node->Lcid  = lcid;
    g_cal_nodes.emplace(key, node);
    return node;
}

static WINAPI const WCHAR *tt_GetPtrCalData(void *pLocaleHashNode, DWORD CalId, DWORD CalDataOffset)
{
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
                                                 DWORD CalDataOffset, DWORD Index)
{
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
    if (!probe_write(lpEraName, (size_t)cchEraName * sizeof(WCHAR))) {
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
    memcpy(lpEraName, era, (len + 1) * sizeof(WCHAR));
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

static WINAPI BOOL tt_GetUserOverrideString(void *pLocaleHashNode, DWORD LCType, WCHAR *lpData, int cchData)
{
    bool valid = false;
    const tt_nls_locale *loc = locale_from_hash_node(pLocaleHashNode, &valid);
    if (!valid || !loc || cchData < 0 || (cchData > 0 && !lpData)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cchData > 0 && !probe_write(lpData, (size_t)cchData * sizeof(WCHAR))) {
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
    memcpy(lpData, val.c_str(), (size_t)need * sizeof(WCHAR));
    return TRUE;
}

static WINAPI BOOL tt_GetUserOverrideWord(void *pLocaleHashNode, DWORD LCType, WORD *pwOut)
{
    bool valid = false;
    const tt_nls_locale *loc = locale_from_hash_node(pLocaleHashNode, &valid);
    if (!valid || !loc || !pwOut) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!probe_write(pwOut, sizeof(WORD))) {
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
    if (cchData > 0 && !probe_write(lpData, (size_t)cchData * sizeof(WCHAR))) {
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
                            memcpy(lpData, &dw, sizeof(DWORD));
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
                    memcpy(lpData, val.c_str(), (size_t)need * sizeof(WCHAR));
                    return need;
                }
            }
        }
    }
    return query_locale_info_checked(loc, LCType, lpData, cchData);
}

static WINAPI WORD tt_GetUserInfoWord(void *pLocaleHashNode, DWORD LCType)
{
    SaveLastError save_le;
    bool valid = false;
    const tt_nls_locale *loc = locale_from_hash_node(pLocaleHashNode, &valid);
    if (!valid || !loc) return 0;
    DWORD num = 0;
    if (tt_nls_info(loc, (LCType & 0xFFFFu) | 0x20000000u /* LOCALE_RETURN_NUMBER */, (WCHAR *)&num, 2) > 0) {
        return (WORD)num;
    }
    return 0;
}

static WINAPI int tt_GetFallbackDisplayName(const WCHAR *lpLocaleName, WCHAR *lpDisplayName,
                                            int cchDisplayName, DWORD dwFlags)
{
    (void)dwFlags;
    if (cchDisplayName < 0 || (cchDisplayName > 0 && !lpDisplayName)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (cchDisplayName > 0 && !probe_write(lpDisplayName, (size_t)cchDisplayName * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }

    const tt_nls_locale *loc = nullptr;
    if (!lpLocaleName) {
        loc = tt_nls_user();
    } else {
        std::u16string lname;
        DWORD perr = 0;
        if (!probe_copy_wstr(lpLocaleName, lname, 128, &perr)) {
            tt_set_last_error(perr);
            return 0;
        }
        loc = tt_nls_from_name(reinterpret_cast<const WCHAR *>(lname.c_str()));
    }
    if (!loc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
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
    if (cchDisplayName == 0) return r;
    if (cchDisplayName < r) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    memcpy(lpDisplayName, tmp, (size_t)r * sizeof(WCHAR));
    return r;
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
        if (!probe_write(lpBuffer, sizeof(void *))) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        *(const WCHAR **)lpBuffer = s;
        return s ? slen : 0;
    }
    if (!probe_write(lpBuffer, (size_t)cchBuffer * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    if (!s || slen == 0) {
        lpBuffer[0] = 0;
        tt_set_last_error(ERROR_RESOURCE_NAME_NOT_FOUND_KB4);
        return 0;
    }
    int copy_n = std::min(slen, cchBuffer - 1);
    if (copy_n > 0) memcpy(lpBuffer, s, (size_t)copy_n * sizeof(WCHAR));
    lpBuffer[copy_n] = 0;
    return copy_n;
}

static WINAPI BOOL tt_NlsGetACPFromLocale(DWORD lcid, UINT *pAcpOut, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pAcpOut) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!probe_write(pAcpOut, sizeof(UINT))) {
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
    if (!lpEnumProc || !lpString1) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string s1, s2;
    DWORD perr = 0;
    if (!probe_copy_wstr(lpString1, s1, 1024, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (lpString2 && !probe_copy_wstr(lpString2, s2, 1024, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    std::string a1, a2;
    if (!u16_to_acp(s1, a1)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (lpString2 && !u16_to_acp(s2, a2)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }

    /* Put ANSI strings in guest-heap scratch before invoking guest callback */
    size_t n1 = a1.size() + 1;
    size_t n2 = lpString2 ? (a2.size() + 1) : 1;
    GuestScratch sc(n1 + n2 + 8);
    if (!sc) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    char *g1 = (char *)sc.ptr;
    char *g2 = (char *)(sc.ptr + n1);
    memcpy(g1, a1.c_str(), n1);
    if (lpString2) memcpy(g2, a2.c_str(), n2);
    else g2[0] = 0;

    switch (dwCallbackType) {
    case 0: /* BOOL (WINAPI *)(LPSTR) */
        return ((BOOL (WINAPI *)(char *))lpEnumProc)(g1);
    case 1: /* BOOL (WINAPI *)(LPSTR, DWORD) */
        return ((BOOL (WINAPI *)(char *, DWORD))lpEnumProc)(g1, dwValue1);
    case 2: /* BOOL (WINAPI *)(LPSTR, LPARAM) */
        return ((BOOL (WINAPI *)(char *, LPARAM))lpEnumProc)(g1, lParam);
    case 3: /* BOOL (WINAPI *)(DWORD, LPSTR, LPSTR, DWORD, LONG_PTR) */
        return ((BOOL (WINAPI *)(DWORD, char *, char *, DWORD, LONG_PTR))lpEnumProc)(dwValue1, g1, g2, dwValue2, (LONG_PTR)lParam);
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
    if (!probe_write(desc, sizeof(*desc))) return;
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
    if (EventDescriptor && !probe_read(EventDescriptor, 16)) return ERROR_NOACCESS;
    if (UserDataCount > 128u) return ERROR_INVALID_PARAMETER;
    if (UserDataCount > 0) {
        if (!UserData) return ERROR_INVALID_PARAMETER;
        if (!probe_read(UserData, (size_t)UserDataCount * sizeof(EVENT_DATA_DESCRIPTOR_KB4)))
            return ERROR_NOACCESS;
    }
    return ERROR_SUCCESS;
}

static WINAPI void tt_NotifyRedirectedStringChange(void)
{
    SaveLastError save_le;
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
        if (!probe_write(lpBuffer, sizeof(void *))) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        *(const WCHAR **)lpBuffer = s;
        if (!s || slen == 0) {
            tt_set_last_error(ERROR_RESOURCE_NAME_NOT_FOUND_KB4);
            return 0;
        }
        return slen;
    }
    if (!probe_write(lpBuffer, (size_t)cchBufferMax * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    if (!s || slen == 0) {
        lpBuffer[0] = 0;
        tt_set_last_error(ERROR_RESOURCE_NAME_NOT_FOUND_KB4);
        return 0;
    }
    int copy_n = std::min(slen, cchBufferMax - 1);
    if (copy_n > 0) memcpy(lpBuffer, s, (size_t)copy_n * sizeof(WCHAR));
    lpBuffer[copy_n] = 0;
    return copy_n;
}

static WINAPI HRESULT tt_SHLoadIndirectStringInternal(const WCHAR *pszSource, WCHAR *pszOutBuf,
                                                      UINT cchOutBuf, void **ppvReserved,
                                                      DWORD dwFlags, const WCHAR *pszDirectory)
{
    SaveLastError save_le;
    (void)dwFlags;
    if (!pszSource || !pszOutBuf || cchOutBuf == 0) return E_INVALIDARG;
    if ((size_t)cchOutBuf > SIZE_MAX / sizeof(WCHAR)) return E_INVALIDARG;
    if (!probe_write(pszOutBuf, (size_t)cchOutBuf * sizeof(WCHAR))) return hr_from_win32_kb4(ERROR_NOACCESS);
    if (ppvReserved) {
        if (!probe_write(ppvReserved, sizeof(void *))) return hr_from_win32_kb4(ERROR_NOACCESS);
        *ppvReserved = nullptr;
    }

    DWORD perr = 0;
    std::u16string src, dir;
    if (!probe_copy_wstr(pszSource, src, 4096, &perr)) return hr_from_win32_kb4(perr);
    if (pszDirectory && !probe_copy_wstr(pszDirectory, dir, 4096, &perr)) return hr_from_win32_kb4(perr);

    std::u16string resolved;
    DWORD rerr = 0;
    if (!resolve_indirect_string_impl(src, pszDirectory ? &dir : nullptr, 0, resolved, &rerr)) {
        pszOutBuf[0] = 0;
        return hr_from_win32_kb4(rerr ? rerr : ERROR_FILE_NOT_FOUND);
    }
    if (resolved.size() + 1 > (size_t)cchOutBuf) {
        /* Copy truncated output + NUL and return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
        size_t copy_n = (size_t)cchOutBuf - 1;
        if (copy_n > 0) memcpy(pszOutBuf, resolved.c_str(), copy_n * sizeof(WCHAR));
        pszOutBuf[copy_n] = 0;
        return hr_from_win32_kb4(ERROR_INSUFFICIENT_BUFFER);
    }
    if (!resolved.empty()) memcpy(pszOutBuf, resolved.c_str(), resolved.size() * sizeof(WCHAR));
    pszOutBuf[resolved.size()] = 0;
    return S_OK;
}

static WINAPI HANDLE tt__OpenMuiStringCache(DWORD dwFlags)
{
    (void)dwFlags;
    tt::ScopedLock lk(g_mui_cache_lock);
    /* Return an existing active handle if present, or allocate a generation-tagged handle */
    for (size_t i = 0; i < MAX_MUI_CACHE_HANDLES; i++) {
        if (!g_mui_handle_slots[i].active) {
            uint8_t gen = (uint8_t)((g_mui_handle_slots[i].gen + 1u) & 0x7Fu);
            if (!gen) gen = 1;
            HANDLE h = (HANDLE)(uintptr_t)(MUI_CACHE_TAG_KB4 | ((uint32_t)gen << 24) | ((uint32_t)i << 2));
            g_mui_handle_slots[i].active = true;
            g_mui_handle_slots[i].gen    = gen;
            g_mui_handle_slots[i].handle = h;
            return h;
        }
    }
    /* Reuse slot 0 handle cleanly if caller opens repeatedly without close */
    return g_mui_handle_slots[0].handle;
}

static WINAPI BOOL tt__AddMUIStringToCache(HANDLE hCache, const WCHAR *pszKey, const WCHAR *pszValue)
{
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
    if (!probe_copy_wstr(pszKey, key, MAX_MUI_STR_CHARS, &perr) ||
        !probe_copy_wstr(pszValue, val, MAX_MUI_STR_CHARS, &perr)) {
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
        return TRUE;
    }
    while (g_mui_cache_map.size() >= MAX_MUI_CACHE_ENTRIES && !g_mui_cache_order.empty()) {
        g_mui_cache_map.erase(g_mui_cache_order.front());
        g_mui_cache_order.pop_front();
    }
    g_mui_cache_order.push_back(klow);
    g_mui_cache_map.emplace(std::move(klow), std::move(val));
    return TRUE;
}

static WINAPI BOOL tt__GetMUIStringFromCache(HANDLE hCache, const WCHAR *pszKey,
                                             WCHAR *pszOut, DWORD *pcchOut)
{
    if (!is_valid_mui_cache_handle(hCache)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!pszKey || !pcchOut) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!probe_write(pcchOut, sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    DWORD have = *pcchOut;
    if (!pszOut && have > 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD perr = 0;
    std::u16string key;
    if (!probe_copy_wstr(pszKey, key, MAX_MUI_STR_CHARS, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (key.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::u16string val;
    {
        tt::ScopedLock lk(g_mui_cache_lock);
        auto it = g_mui_cache_map.find(to_lower_ascii(key));
        if (it == g_mui_cache_map.end()) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        val = it->second;
    }

    DWORD need = (DWORD)val.size() + 1u;
    if (!pszOut || have < need) {
        *pcchOut = need;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!probe_write(pszOut, (size_t)need * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!val.empty()) memcpy(pszOut, val.c_str(), val.size() * sizeof(WCHAR));
    pszOut[val.size()] = 0;
    *pcchOut = need;
    return TRUE;
}

} // namespace

/* ============================================================================
 * Cross-TU Dynamic TZ Hooks (consumed by src/kernel32.cpp & kernelbase_p3_ext.cpp)
 * ============================================================================ */

bool tt_get_dtz_override(void *dtzi_out)
{
    tt::ScopedLock lk(g_dtz_lock);
    if (!g_dtz_has_override) return false;
    if (dtzi_out) memcpy(dtzi_out, &g_dtz_override, sizeof(g_dtz_override));
    return true;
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
