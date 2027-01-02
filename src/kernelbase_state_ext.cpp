/*
 * Topic 548: kernelbase.dll Wave KB-3 — 95 kernelbase-only exports
 * (plan-kernel-waves.md KB-3).
 *
 * Groups:
 *   1. State Repository & Roaming (52)
 *   2. Bem — Brokered Extension Manager (5)
 *   3. Stm — Chunked Stream Buffer (8)
 *   4. Quirks — AppCompat Feature Flags (8)
 *   5. Group Policy Internal (22)
 *
 * All 95 symbols are registered under TT_EXPORTS("kernelbase", ...); kernel32.dll has the
 * 4 of them that are not listed in src/kernelbase_only.inc, as on Windows.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/keep_last_error.h"
#include "fingerprint.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/sd_probe.h"
#include "util/sid.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"

#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <deque>
#include <errno.h>
#include <limits.h>
#include <memory>
#include <new>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <string.h>
#include <string>
#include <time.h>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

extern bool tt_heap_free_checked(void *p);

namespace {

typedef LONG HRESULT;

struct FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};

struct GUID {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};

static_assert(sizeof(FILETIME) == 8, "FILETIME ABI size");
static_assert(sizeof(GUID) == 16, "GUID ABI size");

/* Win32 error codes not guaranteed in titania.h */
constexpr DWORD ERR_FILE_NOT_FOUND_KB3      = 2;
constexpr DWORD ERR_INVALID_HANDLE_KB3      = 6;
constexpr DWORD ERR_OUTOFMEMORY_KB3         = 14;
constexpr DWORD ERR_NOT_READY_KB3           = 21;
constexpr DWORD ERR_INVALID_PARAMETER_KB3   = 87;
constexpr DWORD ERR_INSUFFICIENT_BUFFER_KB3 = 122;
constexpr DWORD ERR_ALREADY_EXISTS_KB3      = 183;
constexpr DWORD ERR_NOT_OWNER_KB3           = 288;
constexpr DWORD ERR_NOACCESS_KB3            = 998;
constexpr DWORD ERR_NOT_FOUND_KB3           = 1168;
constexpr DWORD ERR_INVALID_SID_KB3         = 1337;
constexpr DWORD ERR_TIMEOUT_KB3             = 1460;
constexpr DWORD ERR_APPMODEL_NO_PACKAGE_KB3 = 15700;

/* HRESULTs */
constexpr HRESULT HR_OK_KB3         = 0;
constexpr HRESULT HR_E_POINTER_KB3  = (HRESULT)0x80004003;
constexpr HRESULT HR_E_FAIL_KB3     = (HRESULT)0x80004005;
constexpr HRESULT HR_E_OUTOFMEM_KB3 = (HRESULT)0x8007000E;
constexpr HRESULT HR_E_INVALID_KB3  = (HRESULT)0x80070057;

/* NTSTATUS codes for Stm* */
constexpr NTSTATUS ST_OK_KB3               = 0;
constexpr NTSTATUS ST_ACCESS_VIOLATION_KB3 = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_PARAM_KB3    = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL_KB3 = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_INSUFFICIENT_RES_KB3 = (NTSTATUS)0xC000009A;
constexpr NTSTATUS ST_BUFFER_OVERFLOW_KB3  = (NTSTATUS)0x80000005;

using SaveLastError = tt::KeepLastError;

template <typename T>
static inline bool write_guest(T *dst, const T &val)
{
    return tt_poke_copy(dst, &val, sizeof(T));
}

static std::u16string fold_ascii_lower(const std::u16string &s)
{
    std::u16string out;
    out.reserve(s.size());
    for (char16_t c : s) {
        if (c >= u'A' && c <= u'Z') out.push_back((char16_t)(c + 32));
        else out.push_back(c);
    }
    return out;
}

static bool write_wstr_buf(const std::u16string &src, WCHAR *buf, UINT32 *cch_inout, DWORD *err_out)
{
    if (!cch_inout) {
        if (err_out) *err_out = ERR_INVALID_PARAMETER_KB3;
        return false;
    }
    UINT32 cap = 0;
    if (!tt_probe_read_val(cch_inout, &cap) || !tt_probe_write(cch_inout, sizeof(UINT32))) {
        if (err_out) *err_out = ERR_NOACCESS_KB3;
        return false;
    }
    if (!buf && cap > 0) {
        if (err_out) *err_out = ERR_INVALID_PARAMETER_KB3;
        return false;
    }
    if (src.size() >= (size_t)UINT32_MAX) {
        if (err_out) *err_out = ERR_INVALID_PARAMETER_KB3;
        return false;
    }
    UINT32 need = (UINT32)(src.size() + 1);
    if (!buf || cap < need) {
        write_guest(cch_inout, need);
        if (err_out) *err_out = ERR_INSUFFICIENT_BUFFER_KB3;
        return false;
    }
    size_t bytes = (size_t)need * sizeof(WCHAR);
    if (!tt_probe_write(buf, bytes)) {
        if (err_out) *err_out = ERR_NOACCESS_KB3;
        return false;
    }
    WCHAR nul = 0;
    if ((!src.empty() && !tt_poke_copy(buf, src.data(), src.size() * sizeof(WCHAR))) ||
        !tt_poke_copy((uint8_t *)buf + src.size() * sizeof(WCHAR), &nul, sizeof(WCHAR)) ||
        !write_guest(cch_inout, need)) {
        if (err_out) *err_out = ERR_NOACCESS_KB3;
        return false;
    }
    return true;
}

static bool precheck_wstr_buf(WCHAR *buf, UINT32 *cch_inout, DWORD *err_out)
{
    if (!cch_inout) {
        if (err_out) *err_out = ERR_INVALID_PARAMETER_KB3;
        return false;
    }
    UINT32 cap = 0;
    if (!tt_probe_read_val(cch_inout, &cap) || !tt_probe_write(cch_inout, sizeof(UINT32))) {
        if (err_out) *err_out = ERR_NOACCESS_KB3;
        return false;
    }
    if (!buf && cap > 0) {
        if (err_out) *err_out = ERR_INVALID_PARAMETER_KB3;
        return false;
    }
    if (buf && cap > 0) {
        if (cap > (UINT32)(SIZE_MAX / sizeof(WCHAR))) {
            if (err_out) *err_out = ERR_INVALID_PARAMETER_KB3;
            return false;
        }
        if (!tt_probe_write(buf, sizeof(WCHAR))) {
            if (err_out) *err_out = ERR_NOACCESS_KB3;
            return false;
        }
    }
    return true;
}

/* =========================================================================
 * Opaque Generation-Tagged Handle Codec (ZERO raw host heap pointers!)
 * Layout: [31:24] tag (0xA1..0xC1) | [23:20] gen (1..15) | [19:0] slot (0..1M-1)
 * ========================================================================= */
constexpr uint8_t TAG_STATE_KB3      = 0xA1;
constexpr uint8_t TAG_CONTAINER_KB3  = 0xA2;
constexpr uint8_t TAG_ATOM_KB3       = 0xA3;
constexpr uint8_t TAG_LOCK_KB3       = 0xA4;
constexpr uint8_t TAG_NOTIFY_KB3     = 0xA5;
constexpr uint8_t TAG_SUB_KB3        = 0xA6;
constexpr uint8_t TAG_BEM_REF_KB3    = 0xB1;
constexpr uint8_t TAG_BEM_CTR_KB3    = 0xB2;
constexpr uint8_t TAG_GP_CRITSEC_KB3 = 0xC1;
constexpr uint32_t KB3_SLOT_MASK     = 0xFFFFFu;

static inline HANDLE encode_handle(uint8_t tag, uint16_t gen, uint32_t slot)
{
    uint32_t raw = ((uint32_t)tag << 24) | (((uint32_t)gen & 0xFu) << 20) | (slot & KB3_SLOT_MASK);
    return (HANDLE)(uintptr_t)raw;
}

static inline bool decode_handle(HANDLE h, uint8_t expected_tag, uint16_t &gen_out, uint32_t &slot_out)
{
    uintptr_t v = (uintptr_t)h;
    if (v == 0) return false;
#if UINTPTR_MAX > 0xFFFFFFFFu
    if ((v >> 32) != 0) return false;
#endif
    uint32_t raw = (uint32_t)v;
    if ((uint8_t)(raw >> 24) != expected_tag) return false;
    uint16_t gen = (uint16_t)((raw >> 20) & 0xFu);
    if (gen == 0) return false;
    gen_out = gen;
    slot_out = raw & KB3_SLOT_MASK;
    return true;
}

static inline uint16_t next_gen(uint16_t g)
{
    uint16_t ng = (uint16_t)(g + 1u);
    if (ng > 0xFu || ng == 0) ng = 1;
    return ng;
}

/* =========================================================================
 * GROUP 1: State Repository & Roaming (52 exports)
 * ========================================================================= */

/* Win11 ApplicationDataContainer specification limits */
constexpr uint32_t MAX_CONTAINER_DEPTH    = 32;
constexpr size_t MAX_NAME_CHARS_KB3       = 255;

/* Flat-buffer enumeration item layout (all Name pointers reside inside caller's buf) */
struct STATE_ENUM_ITEM_KB3 {
    DWORD  ItemType;   /* 1 = Value, 2 = Subcontainer */
    DWORD  ValueType;
    UINT32 DataSize;
    WCHAR *Name;
};

struct StateValue {
    std::u16string orig_name;
    DWORD type = 0;
    std::shared_ptr<tt::TryBuf> data;
    uint64_t mod_time = 0;
};

struct StateAtomData {
    std::u16string orig_name;
    std::unordered_map<std::u16string, StateValue> values;
};

struct StateContainerNode {
    std::u16string orig_name;
    uint32_t depth = 0;
    std::unordered_map<std::u16string, StateValue> values;
    std::unordered_map<std::u16string, std::shared_ptr<StateContainerNode>> children;
    std::unordered_map<std::u16string, StateAtomData> atoms;
};

struct StateLockRecord {
    uint64_t owner_serial = 0;
    pid_t owner_tid = 0;
    uint32_t recursion = 0;
};

struct StateRepo {
    std::u16string repo_key;
    std::u16string user_sid;
    std::u16string pkg_family;
    std::u16string root_folder_override;
    UINT32 version = 0;
    uint64_t roaming_last_observed = 0;
    size_t total_containers = 0;
    std::unordered_map<DWORD, std::shared_ptr<StateContainerNode>> roots;
    std::unordered_map<std::u16string, bool> registered_locks;
    std::unordered_map<std::u16string, StateLockRecord> active_locks;
    std::unordered_map<std::u16string, uint64_t> notifications;
};

struct StateHandleSlot {
    bool active = false;
    uint16_t gen = 0;
    std::shared_ptr<StateRepo> repo;
};

struct ContainerHandleSlot {
    bool active = false;
    uint16_t gen = 0;
    std::shared_ptr<StateRepo> repo;
    DWORD location = 1;
    std::shared_ptr<StateContainerNode> node;
    bool created_new = false;
};

struct AtomHandleSlot {
    bool active = false;
    uint16_t gen = 0;
    std::shared_ptr<StateRepo> repo;
    std::shared_ptr<StateContainerNode> parent;
    std::u16string name;
    std::unordered_map<std::u16string, StateValue> staged;
};

struct LockHandleSlot {
    bool active = false;
    uint16_t gen = 0;
    std::shared_ptr<StateRepo> repo;
    std::u16string name_key;
    uint32_t handle_holds = 0;
    uint64_t hold_owner = 0;
};

struct NotifyHandleSlot {
    bool active = false;
    uint16_t gen = 0;
    std::shared_ptr<StateRepo> repo;
    std::u16string name_key;
};

typedef void (WINAPI *STATE_CHANGE_CALLBACK_KB3)(void *context);

struct SubHandleSlot {
    bool active = false;
    uint16_t gen = 0;
    std::shared_ptr<StateRepo> repo;
    std::u16string name_key;
    STATE_CHANGE_CALLBACK_KB3 callback = nullptr;
    void *context = nullptr;
};

static pthread_mutex_t g_state_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_state_lock_cv;
static pthread_once_t g_state_lock_cv_once = PTHREAD_ONCE_INIT;
static void init_state_lock_cv(void)
{
    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(&g_state_lock_cv, &attr);
    pthread_condattr_destroy(&attr);
}
static inline pthread_cond_t *state_lock_cv(void)
{
    pthread_once(&g_state_lock_cv_once, init_state_lock_cv);
    return &g_state_lock_cv;
}
static std::unordered_map<std::u16string, std::shared_ptr<StateRepo>> g_state_repos;

static std::vector<StateHandleSlot>     g_state_handles;
static std::vector<uint32_t>            g_state_free;
static std::vector<ContainerHandleSlot> g_ctr_handles;
static std::vector<uint32_t>            g_ctr_free;
static std::vector<AtomHandleSlot>      g_atom_handles;
static std::vector<uint32_t>            g_atom_free;
static std::vector<LockHandleSlot>      g_lock_handles;
static std::vector<uint32_t>            g_lock_free;
static std::vector<NotifyHandleSlot>    g_notify_handles;
static std::vector<uint32_t>            g_notify_free;
static std::vector<SubHandleSlot>       g_sub_handles;
static std::vector<uint32_t>            g_sub_free;

static std::u16string get_default_packages_base()
{
    char *la = tt_env_get("LOCALAPPDATA");
    std::string base;
    if (la && la[0]) {
        base = la;
        free(la);
    } else {
        if (la) free(la);
        char *up = tt_env_get("USERPROFILE");
        if (up && up[0]) {
            base = std::string(up) + "\\AppData\\Local";
            free(up);
        } else {
            if (up) free(up);
            base = "C:\\Users\\user\\AppData\\Local";
        }
    }
    while (base.size() > 3 && (base.back() == '\\' || base.back() == '/')) base.pop_back();
    base += "\\Packages";
    return tt_utf8_to_u16(base);
}

static std::u16string get_system_packages_base()
{
    char *pd = tt_env_get("ProgramData");
    std::string base;
    if (pd && pd[0]) {
        base = pd;
        free(pd);
    } else {
        if (pd) free(pd);
        base = "C:\\ProgramData";
    }
    while (base.size() > 3 && (base.back() == '\\' || base.back() == '/')) base.pop_back();
    base += "\\Microsoft\\Windows\\AppRepository\\Packages";
    return tt_utf8_to_u16(base);
}

static std::shared_ptr<StateRepo> get_or_create_repo_locked(const std::u16string &user_sid,
                                                            const std::u16string &pkg_family)
{
    std::u16string key = fold_ascii_lower(user_sid) + u"|" + fold_ascii_lower(pkg_family);
    auto it = g_state_repos.find(key);
    if (it != g_state_repos.end()) return it->second;

    auto repo = tt::try_make_shared<StateRepo>();
    if (!repo) return nullptr;
    repo->repo_key = key;
    repo->user_sid = user_sid;
    repo->pkg_family = pkg_family;
    g_state_repos.emplace(key, repo);
    return repo;
}

template <typename SlotT>
static bool alloc_slot_locked(std::vector<SlotT> &vec, std::vector<uint32_t> &free_slots, uint32_t &slot_out, uint16_t &gen_out)
{
    if (!free_slots.empty()) {
        uint32_t i = free_slots.back();
        free_slots.pop_back();
        vec[i].gen = next_gen(vec[i].gen);
        vec[i].active = true;
        slot_out = i;
        gen_out = vec[i].gen;
        return true;
    }
    if (vec.size() > KB3_SLOT_MASK) return false;
    if (!tt::try_vec_grow(vec, vec.size() + 1)) return false;
    SlotT s{};
    s.active = true;
    s.gen = 1;
    slot_out = (uint32_t)vec.size();
    gen_out = s.gen;
    vec.push_back(std::move(s));
    return true;
}

template <typename SlotT>
static void free_slot_locked(std::vector<SlotT> &vec, std::vector<uint32_t> &free_slots, SlotT *slot)
{
    slot->active = false;
    if (tt::try_vec_grow(free_slots, free_slots.size() + 1))
        free_slots.push_back((uint32_t)(slot - vec.data()));
}

template <typename SlotT>
static SlotT *lookup_slot_locked(std::vector<SlotT> &vec, HANDLE h, uint8_t tag)
{
    uint16_t gen = 0;
    uint32_t slot = 0;
    if (!decode_handle(h, tag, gen, slot)) return nullptr;
    if (slot >= vec.size()) return nullptr;
    SlotT &s = vec[slot];
    if (!s.active || s.gen != gen) return nullptr;
    return &s;
}

static HANDLE open_state_impl(const std::u16string &user_sid, const std::u16string &pkg_family)
{
    tt::SysvScopedLock lk(g_state_mu);
    auto repo = get_or_create_repo_locked(user_sid, pkg_family);
    if (!repo) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    uint32_t slot = 0;
    uint16_t gen = 0;
    if (!alloc_slot_locked(g_state_handles, g_state_free, slot, gen)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    g_state_handles[slot].repo = std::move(repo);
    return encode_handle(TAG_STATE_KB3, gen, slot);
}

static std::shared_ptr<StateContainerNode> get_root_container_locked(StateRepo &repo, DWORD location, bool create, bool *created_new)
{
    if (location == 0) location = 1;
    auto it = repo.roots.find(location);
    if (it != repo.roots.end()) {
        if (created_new) *created_new = false;
        return it->second;
    }
    if (!create) return nullptr;
    auto node = tt::try_make_shared<StateContainerNode>();
    if (!node) return nullptr;
    node->orig_name = u"";
    node->depth = 0;
    repo.roots.emplace(location, node);
    repo.total_containers++;
    if (created_new) *created_new = true;
    return node;
}

static bool split_container_path(const std::u16string &path, std::vector<std::u16string> &segs)
{
    segs.clear();
    size_t i = 0, n = path.size();
    while (i < n) {
        while (i < n && (path[i] == u'\\' || path[i] == u'/')) i++;
        if (i >= n) break;
        size_t start = i;
        while (i < n && path[i] != u'\\' && path[i] != u'/') i++;
        std::u16string seg = path.substr(start, i - start);
        if (seg.empty() || seg.size() > MAX_NAME_CHARS_KB3 || seg == u"." || seg == u"..")
            return false;
        segs.push_back(std::move(seg));
        if (segs.size() > MAX_CONTAINER_DEPTH) return false;
    }
    return true;
}

static size_t count_subtree_nodes(const std::shared_ptr<StateContainerNode> &n)
{
    if (!n) return 0;
    size_t cnt = 1;
    for (const auto &kv : n->children) cnt += count_subtree_nodes(kv.second);
    return cnt;
}

static void override_mod_times_rec(const std::shared_ptr<StateContainerNode> &node,
                                   uint64_t start_ft, uint64_t end_ft, uint64_t override_ft)
{
    if (!node) return;
    for (auto &kv : node->values) {
        if (kv.second.mod_time >= start_ft && kv.second.mod_time <= end_ft)
            kv.second.mod_time = override_ft;
    }
    for (auto &akv : node->atoms) {
        for (auto &vkv : akv.second.values) {
            if (vkv.second.mod_time >= start_ft && vkv.second.mod_time <= end_ft)
                vkv.second.mod_time = override_ft;
        }
    }
    for (auto &ckv : node->children)
        override_mod_times_rec(ckv.second, start_ft, end_ft, override_ft);
}

static bool pack_enum_items(const std::vector<std::tuple<DWORD, DWORD, UINT32, std::u16string>> &items,
                            void *buf, UINT32 *buf_size, DWORD *err_out)
{
    if (!buf_size) {
        if (err_out) *err_out = ERR_INVALID_PARAMETER_KB3;
        return false;
    }
    UINT32 cap = 0;
    if (!tt_probe_read_val(buf_size, &cap) || !tt_probe_write(buf_size, sizeof(UINT32))) {
        if (err_out) *err_out = ERR_NOACCESS_KB3;
        return false;
    }
    if (!buf && cap > 0) {
        if (err_out) *err_out = ERR_INVALID_PARAMETER_KB3;
        return false;
    }
    if (buf && cap > 0 && !tt_probe_write(buf, 1)) {
        if (err_out) *err_out = ERR_NOACCESS_KB3;
        return false;
    }
    if (items.empty()) {
        UINT32 zero = 0;
        write_guest(buf_size, zero);
        return true;
    }
    size_t array_bytes = items.size() * sizeof(STATE_ENUM_ITEM_KB3);
    size_t str_bytes = 0;
    for (const auto &it : items) {
        str_bytes += (std::get<3>(it).size() + 1) * sizeof(WCHAR);
    }
    size_t total = array_bytes + str_bytes;
    if (total > (size_t)UINT32_MAX) {
        if (err_out) *err_out = ERR_OUTOFMEMORY_KB3;
        return false;
    }
    UINT32 total32 = (UINT32)total;
    if (!buf || cap < total32) {
        write_guest(buf_size, total32);
        if (err_out) *err_out = ERR_INSUFFICIENT_BUFFER_KB3;
        return false;
    }
    if (!tt_probe_write(buf, total)) {
        if (err_out) *err_out = ERR_NOACCESS_KB3;
        return false;
    }
    uint8_t *base = (uint8_t *)buf;
    size_t str_off = array_bytes;
    for (size_t i = 0; i < items.size(); i++) {
        const auto &name = std::get<3>(items[i]);
        uint8_t *dst_name_bytes = base + str_off;
        WCHAR nul = 0;
        if ((!name.empty() && !tt_poke_copy(dst_name_bytes, name.data(), name.size() * sizeof(WCHAR))) ||
            !tt_poke_copy(dst_name_bytes + name.size() * sizeof(WCHAR), &nul, sizeof(WCHAR))) {
            if (err_out) *err_out = ERR_NOACCESS_KB3;
            return false;
        }
        STATE_ENUM_ITEM_KB3 item = {};
        item.ItemType  = std::get<0>(items[i]);
        item.ValueType = std::get<1>(items[i]);
        item.DataSize  = std::get<2>(items[i]);
        item.Name      = (WCHAR *)dst_name_bytes;
        if (!tt_poke_copy(base + i * sizeof(STATE_ENUM_ITEM_KB3), &item, sizeof(item))) {
            if (err_out) *err_out = ERR_NOACCESS_KB3;
            return false;
        }
        str_off += (name.size() + 1) * sizeof(WCHAR);
    }
    if (!write_guest(buf_size, total32)) {
        if (err_out) *err_out = ERR_NOACCESS_KB3;
        return false;
    }
    return true;
}

/* --- 1A. State Open / Close / Reset / Version / Folders / Roaming (17) --- */

static std::u16string default_user_sid_u16()
{
    return tt_ascii_to_u16(tt_fp::user_sid_string());
}

static WINAPI HANDLE tt_OpenState(void)
{
    /* Unpackaged Win32 processes have no current package identity (Win11 26100). */
    tt_set_last_error(ERR_APPMODEL_NO_PACKAGE_KB3);
    return nullptr;
}

static WINAPI HANDLE tt_OpenStateExplicit(HANDLE user_token, const WCHAR *pkg_family_name)
{
    (void)user_token;
    std::u16string pfn;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(pkg_family_name, pfn, MAX_NAME_CHARS_KB3 + 1, &err) || pfn.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    return open_state_impl(default_user_sid_u16(), pfn);
}

static WINAPI HANDLE tt_OpenStateExplicitForUserSid(void *user_sid, const WCHAR *pkg_family_name)
{
    std::u16string sid_str = default_user_sid_u16();
    DWORD err = 0;
    if (user_sid) {
        if (!tt_sid_probe_to_u16(user_sid, sid_str, &err)) {
            tt_set_last_error(err);
            return nullptr;
        }
    }
    std::u16string pfn;
    if (!tt_probe_copy_wstr_err(pkg_family_name, pfn, MAX_NAME_CHARS_KB3 + 1, &err) || pfn.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    return open_state_impl(sid_str, pfn);
}

static WINAPI HANDLE tt_OpenStateExplicitForUserSidString(const WCHAR *user_sid_str, const WCHAR *pkg_family_name)
{
    std::u16string sid_str = default_user_sid_u16();
    DWORD err = 0;
    if (user_sid_str) {
        if (!tt_probe_copy_wstr_err(user_sid_str, sid_str, MAX_NAME_CHARS_KB3 + 1, &err) || sid_str.empty()) {
            tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
            return nullptr;
        }
    }
    std::u16string pfn;
    if (!tt_probe_copy_wstr_err(pkg_family_name, pfn, MAX_NAME_CHARS_KB3 + 1, &err) || pfn.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    return open_state_impl(sid_str, pfn);
}

static WINAPI BOOL tt_CloseState(HANDLE state)
{
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!slot) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    free_slot_locked(g_state_handles, g_state_free, slot);
    slot->repo.reset();
    return TRUE;
}

static WINAPI BOOL tt_ResetState(HANDLE state)
{
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!slot || !slot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    slot->repo->roots.clear();
    slot->repo->total_containers = 0;
    slot->repo->version = 0;
    slot->repo->roaming_last_observed = 0;
    return TRUE;
}

static WINAPI BOOL tt_GetStateVersion(HANDLE state, UINT32 *version, void *reserved)
{
    (void)reserved;
    if (!version) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (!tt_probe_write(version, sizeof(UINT32))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!slot || !slot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    UINT32 ver = slot->repo->version;
    lk.unlock();
    write_guest(version, ver);
    return TRUE;
}

static WINAPI BOOL tt_SetStateVersion(HANDLE state, UINT32 version)
{
    tt::ScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!slot || !slot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    slot->repo->version = version;
    return TRUE;
}

static std::u16string compute_repo_root_locked(const StateRepo &repo)
{
    if (!repo.root_folder_override.empty()) return repo.root_folder_override;
    return get_default_packages_base() + u"\\" + repo.pkg_family;
}

static WINAPI BOOL tt_GetStateFolder(HANDLE state, DWORD folder_type, WCHAR *buf, UINT32 *cch)
{
    DWORD err = 0;
    if (!precheck_wstr_buf(buf, cch, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (folder_type > 16) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    std::u16string root;
    {
        tt::SysvScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
        if (!slot || !slot->repo) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        root = compute_repo_root_locked(*slot->repo);
    }
    const char16_t *sub = u"\\LocalState";
    switch (folder_type) {
    case 0:
    case 1: sub = u"\\LocalState"; break;
    case 2: sub = u"\\RoamingState"; break;
    case 3: sub = u"\\TempState"; break;
    case 4: sub = u"\\LocalCache"; break;
    case 5: sub = u"\\Settings"; break;
    case 6: sub = u"\\AC"; break;
    default: sub = u"\\LocalState"; break;
    }
    std::u16string full = root + sub;
    if (!write_wstr_buf(full, buf, cch, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetStateRootFolder(HANDLE state, WCHAR *buf, UINT32 *cch)
{
    DWORD err = 0;
    if (!precheck_wstr_buf(buf, cch, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    std::u16string root;
    {
        tt::SysvScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
        if (!slot || !slot->repo) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        root = compute_repo_root_locked(*slot->repo);
    }
    if (!write_wstr_buf(root, buf, cch, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetStateRootFolderBase(HANDLE state, WCHAR *buf, UINT32 *cch)
{
    DWORD err = 0;
    if (!precheck_wstr_buf(buf, cch, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (state) {
        tt::SysvScopedLock lk(g_state_mu);
        if (!lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3)) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
    }
    std::u16string base = get_default_packages_base();
    if (!write_wstr_buf(base, buf, cch, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetStateSettingsFolder(HANDLE state, WCHAR *buf, UINT32 *cch)
{
    DWORD err = 0;
    if (!precheck_wstr_buf(buf, cch, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    std::u16string path;
    {
        tt::SysvScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
        if (!slot || !slot->repo) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        path = compute_repo_root_locked(*slot->repo) + u"\\Settings";
    }
    if (!write_wstr_buf(path, buf, cch, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetSystemStateRootFolder(HANDLE state, WCHAR *buf, UINT32 *cch)
{
    DWORD err = 0;
    if (!precheck_wstr_buf(buf, cch, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    std::u16string pkg;
    if (state) {
        tt::SysvScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
        if (!slot || !slot->repo) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        pkg = slot->repo->pkg_family;
    }
    std::u16string path = get_system_packages_base();
    if (!pkg.empty()) path += u"\\" + pkg;
    if (!write_wstr_buf(path, buf, cch, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SaveStateRootFolderPath(HANDLE state, const WCHAR *path)
{
    std::u16string p;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(path, p, SIZE_MAX, &err) || p.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    while (p.size() > 3 && (p.back() == u'\\' || p.back() == u'/')) p.pop_back();
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!slot || !slot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    slot->repo->root_folder_override = std::move(p);
    return TRUE;
}

static WINAPI BOOL tt_GetRoamingLastObservedChangeTime(HANDLE state, FILETIME *change_time)
{
    if (!change_time) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (!tt_probe_write(change_time, sizeof(FILETIME))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!slot || !slot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    uint64_t t = slot->repo->roaming_last_observed;
    lk.unlock();
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(t & 0xFFFFFFFFu);
    ft.dwHighDateTime = (DWORD)(t >> 32);
    if (!tt_poke_copy(change_time, &ft, sizeof(ft))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetRoamingLastObservedChangeTime(HANDLE state, const FILETIME *change_time)
{
    if (!change_time) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    FILETIME ft = {};
    if (!tt_probe_read_val(change_time, &ft)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!slot || !slot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    slot->repo->roaming_last_observed = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    return TRUE;
}

static WINAPI BOOL tt_OverrideRoamingDataModificationTimesInRange(HANDLE state,
                                                                  const FILETIME *start_time,
                                                                  const FILETIME *end_time,
                                                                  const FILETIME *override_time)
{
    if (!start_time || !end_time || !override_time) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    FILETIME sft = {}, eft = {}, oft = {};
    if (!tt_probe_read_val(start_time, &sft) || !tt_probe_read_val(end_time, &eft) || !tt_probe_read_val(override_time, &oft)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    uint64_t s = ((uint64_t)sft.dwHighDateTime << 32) | sft.dwLowDateTime;
    uint64_t e = ((uint64_t)eft.dwHighDateTime << 32) | eft.dwLowDateTime;
    uint64_t o = ((uint64_t)oft.dwHighDateTime << 32) | oft.dwLowDateTime;
    if (s > e) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!slot || !slot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    auto rit = slot->repo->roots.find(2 /* Roaming */);
    if (rit != slot->repo->roots.end()) {
        override_mod_times_rec(rit->second, s, e, o);
    }
    return TRUE;
}

/* --- 1B. State Container Operations (12) --- */

static HANDLE open_or_create_subpath_locked(std::shared_ptr<StateRepo> repo,
                                            DWORD location,
                                            std::shared_ptr<StateContainerNode> base,
                                            const std::vector<std::u16string> &segs,
                                            DWORD disposition,
                                            bool root_created_new,
                                            DWORD *err_out)
{
    /* disposition: 0/1 = OPEN_ALWAYS/CREATE_ALWAYS, 2 = OPEN_EXISTING, 3 = CREATE_NEW */
    if (disposition > 3) {
        *err_out = ERR_INVALID_PARAMETER_KB3;
        return nullptr;
    }
    auto cur = base;
    bool created_final = root_created_new;
    for (size_t i = 0; i < segs.size(); i++) {
        bool is_last = (i + 1 == segs.size());
        std::u16string key = fold_ascii_lower(segs[i]);
        auto cit = cur->children.find(key);
        if (cit != cur->children.end()) {
            if (is_last && disposition == 3) {
                *err_out = ERR_ALREADY_EXISTS_KB3;
                return nullptr;
            }
            cur = cit->second;
            created_final = false;
        } else {
            if (disposition == 2) {
                *err_out = ERR_FILE_NOT_FOUND_KB3;
                return nullptr;
            }
            if (cur->depth >= MAX_CONTAINER_DEPTH) {
                *err_out = ERR_INVALID_PARAMETER_KB3;
                return nullptr;
            }
            auto child = tt::try_make_shared<StateContainerNode>();
            if (!child) {
                *err_out = ERR_OUTOFMEMORY_KB3;
                return nullptr;
            }
            child->orig_name = segs[i];
            child->depth = cur->depth + 1;
            cur->children.emplace(key, child);
            repo->total_containers++;
            cur = child;
            created_final = true;
        }
    }
    if (segs.empty() && disposition == 3 && !root_created_new) {
        *err_out = ERR_ALREADY_EXISTS_KB3;
        return nullptr;
    }
    uint32_t hslot = 0;
    uint16_t hgen = 0;
    if (!alloc_slot_locked(g_ctr_handles, g_ctr_free, hslot, hgen)) {
        *err_out = ERR_OUTOFMEMORY_KB3;
        return nullptr;
    }
    g_ctr_handles[hslot].repo = repo;
    g_ctr_handles[hslot].location = location ? location : 1;
    g_ctr_handles[hslot].node = cur;
    g_ctr_handles[hslot].created_new = created_final;
    return encode_handle(TAG_CONTAINER_KB3, hgen, hslot);
}

static WINAPI HANDLE tt_CreateStateContainer(HANDLE state, DWORD location, const WCHAR *name, DWORD disposition)
{
    if (location > 16 || disposition > 3) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    std::vector<std::u16string> segs;
    if (name) {
        std::u16string s;
        DWORD err = 0;
        if (!tt_probe_copy_wstr_err(name, s, SIZE_MAX, &err)) {
            tt_set_last_error(err);
            return nullptr;
        }
        if (!s.empty() && !split_container_path(s, segs)) {
            tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
            return nullptr;
        }
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return nullptr;
    }
    bool allow_create_root = (disposition != 2);
    bool root_new = false;
    auto root = get_root_container_locked(*sslot->repo, location, allow_create_root, &root_new);
    if (!root) {
        tt_set_last_error(disposition == 2 ? ERR_FILE_NOT_FOUND_KB3 : ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    DWORD err = 0;
    HANDLE h = open_or_create_subpath_locked(sslot->repo, location, root, segs, disposition, root_new, &err);
    if (!h) tt_set_last_error(err);
    return h;
}

static WINAPI HANDLE tt_CreateStateSubcontainer(HANDLE parent_container, const WCHAR *name, DWORD disposition)
{
    if (disposition > 3) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    std::u16string s;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, s, SIZE_MAX, &err) || s.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    std::vector<std::u16string> segs;
    if (!split_container_path(s, segs) || segs.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *pslot = lookup_slot_locked(g_ctr_handles, parent_container, TAG_CONTAINER_KB3);
    if (!pslot || !pslot->repo || !pslot->node) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return nullptr;
    }
    auto repo = pslot->repo;
    auto node = pslot->node;
    DWORD loc = pslot->location;
    HANDLE h = open_or_create_subpath_locked(std::move(repo), loc, std::move(node), segs, disposition, false, &err);
    if (!h) tt_set_last_error(err);
    return h;
}

static WINAPI BOOL tt_CloseStateContainer(HANDLE container)
{
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!slot) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    free_slot_locked(g_ctr_handles, g_ctr_free, slot);
    slot->repo.reset();
    slot->node.reset();
    return TRUE;
}

static WINAPI BOOL tt_DeleteStateContainer(HANDLE state_or_ctr, const WCHAR *name)
{
    std::vector<std::u16string> segs;
    if (name) {
        std::u16string s;
        DWORD err = 0;
        if (!tt_probe_copy_wstr_err(name, s, SIZE_MAX, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
        if (!s.empty() && !split_container_path(s, segs)) {
            tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
            return FALSE;
        }
    }
    tt::SysvScopedLock lk(g_state_mu);
    std::shared_ptr<StateRepo> repo;
    std::shared_ptr<StateContainerNode> cur;
    if (auto *cslot = lookup_slot_locked(g_ctr_handles, state_or_ctr, TAG_CONTAINER_KB3)) {
        if (!cslot->repo || !cslot->node) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        repo = cslot->repo;
        cur = cslot->node;
        if (segs.empty()) {
            tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
            return FALSE;
        }
    } else if (auto *sslot = lookup_slot_locked(g_state_handles, state_or_ctr, TAG_STATE_KB3)) {
        if (!sslot->repo) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        repo = sslot->repo;
        auto rit = repo->roots.find(1u);
        if (rit == repo->roots.end()) {
            tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
            return FALSE;
        }
        if (segs.empty()) {
            size_t removed = count_subtree_nodes(rit->second);
            repo->roots.erase(rit);
            if (repo->total_containers >= removed) repo->total_containers -= removed;
            else repo->total_containers = 0;
            return TRUE;
        }
        cur = rit->second;
    } else {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    for (size_t i = 0; i + 1 < segs.size(); i++) {
        auto it = cur->children.find(fold_ascii_lower(segs[i]));
        if (it == cur->children.end()) {
            tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
            return FALSE;
        }
        cur = it->second;
    }
    auto target = cur->children.find(fold_ascii_lower(segs.back()));
    if (target == cur->children.end()) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
        return FALSE;
    }
    size_t removed = count_subtree_nodes(target->second);
    cur->children.erase(target);
    if (repo->total_containers >= removed) repo->total_containers -= removed;
    else repo->total_containers = 0;
    return TRUE;
}

static WINAPI HANDLE tt_DuplicateStateContainerHandle(HANDLE container)
{
    tt::SysvScopedLock lk(g_state_mu);
    auto *src = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!src || !src->repo || !src->node) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return nullptr;
    }
    auto repo = src->repo;
    auto node = src->node;
    DWORD loc = src->location;
    bool cnew = src->created_new;
    uint32_t hslot = 0;
    uint16_t hgen = 0;
    if (!alloc_slot_locked(g_ctr_handles, g_ctr_free, hslot, hgen)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    g_ctr_handles[hslot].repo = std::move(repo);
    g_ctr_handles[hslot].location = loc;
    g_ctr_handles[hslot].node = std::move(node);
    g_ctr_handles[hslot].created_new = cnew;
    return encode_handle(TAG_CONTAINER_KB3, hgen, hslot);
}

static WINAPI BOOL tt_GetStateContainerDepth(HANDLE container, UINT32 *depth)
{
    if (!depth) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (!tt_probe_write(depth, sizeof(UINT32))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!slot || !slot->node) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    UINT32 d = slot->node->depth;
    lk.unlock();
    write_guest(depth, d);
    return TRUE;
}

static WINAPI BOOL tt_QueryStateContainerCreatedNew(HANDLE container, BOOL *created_new)
{
    if (!created_new) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (!tt_probe_write(created_new, sizeof(BOOL))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!slot) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    BOOL cn = slot->created_new ? TRUE : FALSE;
    lk.unlock();
    write_guest(created_new, cn);
    return TRUE;
}

static WINAPI BOOL tt_WriteStateContainerValue(HANDLE container, const WCHAR *name,
                                               DWORD value_type, const void *data, UINT32 data_size,
                                               DWORD flags)
{
    (void)flags;
    std::u16string vname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, vname, MAX_NAME_CHARS_KB3 + 1, &err) || vname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (data_size > 0 && !data) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    std::shared_ptr<tt::TryBuf> bytes;
    if (data_size > 0) {
        if (!tt_probe_read(data, data_size)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
        bytes = tt::try_make_shared<tt::TryBuf>();
        if (!bytes || !bytes->append(data, data_size)) {
            tt_set_last_error(ERR_OUTOFMEMORY_KB3);
            return FALSE;
        }
    }
    std::u16string key = fold_ascii_lower(vname);
    if (key.empty() && !vname.empty()) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!slot || !slot->node) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    StateValue sv;
    sv.orig_name = std::move(vname);
    sv.type = value_type;
    sv.data = std::move(bytes);
    sv.mod_time = tt_kuser_system_time();
    auto vit = slot->node->values.find(key);
    if (vit != slot->node->values.end()) {
        vit->second = std::move(sv);
    } else {
        if (!tt::try_hash_insert_probe(slot->node->values)) {
            tt_set_last_error(ERR_OUTOFMEMORY_KB3);
            return FALSE;
        }
        slot->node->values.emplace(std::move(key), std::move(sv));
    }
    return TRUE;
}

static WINAPI BOOL tt_ReadStateContainerValue(HANDLE container, const WCHAR *name,
                                              DWORD *value_type, void *data, UINT32 *data_size)
{
    if (!data_size) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    UINT32 cap = 0;
    if (!tt_probe_read_val(data_size, &cap) || !tt_probe_write(data_size, sizeof(UINT32))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    if (value_type && !tt_probe_write(value_type, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    if (!data && cap > 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (data && cap > 0 && !tt_probe_write(data, 1)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    std::u16string vname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, vname, MAX_NAME_CHARS_KB3 + 1, &err) || vname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    DWORD vtype = 0;
    std::shared_ptr<tt::TryBuf> bytes;
    {
        tt::SysvScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
        if (!slot || !slot->node) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        auto it = slot->node->values.find(fold_ascii_lower(vname));
        if (it == slot->node->values.end()) {
            tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
            return FALSE;
        }
        vtype = it->second.type;
        bytes = it->second.data;
    }
    if (value_type && !write_guest(value_type, vtype)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    UINT32 need = bytes ? (UINT32)bytes->size() : 0u;
    if (!data || cap < need) {
        if (!write_guest(data_size, need)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_KB3);
        return FALSE;
    }
    if (need > 0) {
        if (!tt_probe_write(data, need) || !tt_poke_copy(data, bytes->data(), need)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
    }
    if (!write_guest(data_size, need)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_DeleteStateContainerValue(HANDLE container, const WCHAR *name)
{
    std::u16string vname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, vname, MAX_NAME_CHARS_KB3 + 1, &err) || vname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!slot || !slot->node) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    auto it = slot->node->values.find(fold_ascii_lower(vname));
    if (it == slot->node->values.end()) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
        return FALSE;
    }
    slot->node->values.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_QueryStateContainerItemInfo(HANDLE container, const WCHAR *name,
                                                   DWORD *item_type)
{
    if (item_type && !tt_probe_write(item_type, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    std::u16string iname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, iname, MAX_NAME_CHARS_KB3 + 1, &err) || iname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!slot || !slot->node) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    std::u16string key = fold_ascii_lower(iname);
    auto vit = slot->node->values.find(key);
    if (vit != slot->node->values.end()) {
        DWORD it1 = 1;
        lk.unlock();
        if (item_type) write_guest(item_type, it1);
        return TRUE;
    }
    auto cit = slot->node->children.find(key);
    if (cit != slot->node->children.end()) {
        DWORD it2 = 2;
        lk.unlock();
        if (item_type) write_guest(item_type, it2);
        return TRUE;
    }
    tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
    return FALSE;
}

static WINAPI BOOL tt_EnumerateStateContainerItems(HANDLE container, DWORD item_filter,
                                                    void *buf, UINT32 *buf_size)
{
    if (!buf_size) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    UINT32 cap = 0;
    if (!tt_probe_read_val(buf_size, &cap) || !tt_probe_write(buf_size, sizeof(UINT32))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    if (!buf && cap > 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (buf && cap > 0 && !tt_probe_write(buf, 1)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    DWORD filt = item_filter ? item_filter : 3u;
    std::vector<std::tuple<DWORD, DWORD, UINT32, std::u16string>> items;
    {
        tt::SysvScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
        if (!slot || !slot->node) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        size_t total_items = 0;
        if (filt & 1u) total_items += slot->node->values.size();
        if (filt & 2u) {
            if (__builtin_add_overflow(total_items, slot->node->children.size(), &total_items)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
        }
        if (total_items && !tt::try_vec_grow(items, total_items)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (filt & 1u) {
            for (const auto &kv : slot->node->values) {
                std::u16string nm;
                if (!tt::try_str_reserve(nm, kv.second.orig_name.size())) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                nm = kv.second.orig_name;
                items.emplace_back(1u, kv.second.type, kv.second.data ? (UINT32)kv.second.data->size() : 0u, std::move(nm));
            }
        }
        if (filt & 2u) {
            for (const auto &kv : slot->node->children) {
                std::u16string nm;
                if (!tt::try_str_reserve(nm, kv.second->orig_name.size())) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                nm = kv.second->orig_name;
                items.emplace_back(2u, 0u, 0u, std::move(nm));
            }
        }
    }
    DWORD err = 0;
    if (!pack_enum_items(items, buf, buf_size, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

/* --- 1C. State Atom Operations (9) --- */

static WINAPI HANDLE tt_CreateStateAtom(HANDLE container, const WCHAR *name)
{
    std::u16string aname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, aname, MAX_NAME_CHARS_KB3 + 1, &err) || aname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *cslot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!cslot || !cslot->repo || !cslot->node) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return nullptr;
    }
    auto repo = cslot->repo;
    auto parent = cslot->node;
    uint32_t slot = 0;
    uint16_t gen = 0;
    if (!alloc_slot_locked(g_atom_handles, g_atom_free, slot, gen)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    g_atom_handles[slot].repo = std::move(repo);
    g_atom_handles[slot].parent = std::move(parent);
    g_atom_handles[slot].name = std::move(aname);
    g_atom_handles[slot].staged.clear();
    return encode_handle(TAG_ATOM_KB3, gen, slot);
}

static WINAPI HANDLE tt_OpenStateAtom(HANDLE container, const WCHAR *name)
{
    std::u16string aname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, aname, MAX_NAME_CHARS_KB3 + 1, &err) || aname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *cslot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!cslot || !cslot->repo || !cslot->node) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return nullptr;
    }
    auto ait = cslot->node->atoms.find(fold_ascii_lower(aname));
    if (ait == cslot->node->atoms.end()) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
        return nullptr;
    }
    auto repo = cslot->repo;
    auto parent = cslot->node;
    auto orig_name = ait->second.orig_name;
    auto vals = ait->second.values;
    uint32_t slot = 0;
    uint16_t gen = 0;
    if (!alloc_slot_locked(g_atom_handles, g_atom_free, slot, gen)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    g_atom_handles[slot].repo = std::move(repo);
    g_atom_handles[slot].parent = std::move(parent);
    g_atom_handles[slot].name = std::move(orig_name);
    g_atom_handles[slot].staged = std::move(vals);
    return encode_handle(TAG_ATOM_KB3, gen, slot);
}

static WINAPI BOOL tt_CloseStateAtom(HANDLE atom)
{
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_atom_handles, atom, TAG_ATOM_KB3);
    if (!slot) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    free_slot_locked(g_atom_handles, g_atom_free, slot);
    slot->repo.reset();
    slot->parent.reset();
    slot->staged.clear();
    slot->name.clear();
    return TRUE;
}

static WINAPI BOOL tt_CommitStateAtom(HANDLE atom, DWORD flags, void *reserved)
{
    (void)flags; (void)reserved;
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_atom_handles, atom, TAG_ATOM_KB3);
    if (!slot || !slot->parent) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    std::u16string key;
    if (!tt::try_str_reserve(key, slot->name.size())) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return FALSE;
    }
    for (char16_t c : slot->name) key.push_back((c >= 'A' && c <= 'Z') ? (char16_t)(c + 32) : c);
    StateAtomData data;
    if (!tt::try_str_reserve(data.orig_name, slot->name.size())) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return FALSE;
    }
    data.orig_name = slot->name;
    for (const auto &kv : slot->staged) {
        std::u16string kcopy, ocopy;
        if (!tt::try_str_reserve(kcopy, kv.first.size()) ||
            !tt::try_str_reserve(ocopy, kv.second.orig_name.size())) {
            tt_set_last_error(ERR_OUTOFMEMORY_KB3);
            return FALSE;
        }
        kcopy = kv.first;
        ocopy = kv.second.orig_name;
        StateValue sv;
        sv.orig_name = std::move(ocopy);
        sv.type = kv.second.type;
        sv.data = kv.second.data;
        sv.mod_time = kv.second.mod_time;
        if (!tt::try_hash_insert_probe(data.values)) {
            tt_set_last_error(ERR_OUTOFMEMORY_KB3);
            return FALSE;
        }
        data.values.emplace(std::move(kcopy), std::move(sv));
    }
    auto ait = slot->parent->atoms.find(key);
    if (ait != slot->parent->atoms.end()) {
        ait->second = std::move(data);
    } else {
        if (!tt::try_hash_insert_probe(slot->parent->atoms)) {
            tt_set_last_error(ERR_OUTOFMEMORY_KB3);
            return FALSE;
        }
        slot->parent->atoms.emplace(std::move(key), std::move(data));
    }
    return TRUE;
}

static WINAPI BOOL tt_WriteStateAtomValue(HANDLE atom, const WCHAR *name,
                                          DWORD value_type, const void *data, UINT32 data_size)
{
    std::u16string vname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, vname, MAX_NAME_CHARS_KB3 + 1, &err) || vname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (data_size > 0 && !data) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    std::shared_ptr<tt::TryBuf> bytes;
    if (data_size > 0) {
        if (!tt_probe_read(data, data_size)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
        bytes = tt::try_make_shared<tt::TryBuf>();
        if (!bytes || !bytes->append(data, data_size)) {
            tt_set_last_error(ERR_OUTOFMEMORY_KB3);
            return FALSE;
        }
    }
    std::u16string key = fold_ascii_lower(vname);
    if (key.empty() && !vname.empty()) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_atom_handles, atom, TAG_ATOM_KB3);
    if (!slot) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    StateValue sv;
    sv.orig_name = std::move(vname);
    sv.type = value_type;
    sv.data = std::move(bytes);
    sv.mod_time = tt_kuser_system_time();
    auto sit = slot->staged.find(key);
    if (sit != slot->staged.end()) {
        sit->second = std::move(sv);
    } else {
        if (!tt::try_hash_insert_probe(slot->staged)) {
            tt_set_last_error(ERR_OUTOFMEMORY_KB3);
            return FALSE;
        }
        slot->staged.emplace(std::move(key), std::move(sv));
    }
    return TRUE;
}

static WINAPI BOOL tt_ReadStateAtomValue(HANDLE atom, const WCHAR *name,
                                         DWORD *value_type, void *data, UINT32 *data_size)
{
    if (!data_size) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    UINT32 cap = 0;
    if (!tt_probe_read_val(data_size, &cap) || !tt_probe_write(data_size, sizeof(UINT32))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    if (value_type && !tt_probe_write(value_type, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    if (!data && cap > 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (data && cap > 0 && !tt_probe_write(data, 1)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    std::u16string vname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, vname, MAX_NAME_CHARS_KB3 + 1, &err) || vname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    DWORD vtype = 0;
    std::shared_ptr<tt::TryBuf> bytes;
    {
        tt::SysvScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_atom_handles, atom, TAG_ATOM_KB3);
        if (!slot) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        auto it = slot->staged.find(fold_ascii_lower(vname));
        if (it == slot->staged.end()) {
            tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
            return FALSE;
        }
        vtype = it->second.type;
        bytes = it->second.data;
    }
    if (value_type && !write_guest(value_type, vtype)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    UINT32 need = bytes ? (UINT32)bytes->size() : 0u;
    if (!data || cap < need) {
        if (!write_guest(data_size, need)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_KB3);
        return FALSE;
    }
    if (need > 0) {
        if (!tt_probe_write(data, need) || !tt_poke_copy(data, bytes->data(), need)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
    }
    if (!write_guest(data_size, need)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_DeleteStateAtomValue(HANDLE atom, const WCHAR *name)
{
    std::u16string vname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, vname, MAX_NAME_CHARS_KB3 + 1, &err) || vname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_atom_handles, atom, TAG_ATOM_KB3);
    if (!slot) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    auto it = slot->staged.find(fold_ascii_lower(vname));
    if (it == slot->staged.end()) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
        return FALSE;
    }
    slot->staged.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_QueryStateAtomValueInfo(HANDLE atom, const WCHAR *name,
                                              DWORD *value_type)
{
    if (value_type && !tt_probe_write(value_type, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    std::u16string vname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, vname, MAX_NAME_CHARS_KB3 + 1, &err) || vname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_atom_handles, atom, TAG_ATOM_KB3);
    if (!slot) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    auto it = slot->staged.find(fold_ascii_lower(vname));
    if (it == slot->staged.end()) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
        return FALSE;
    }
    DWORD vt = it->second.type;
    lk.unlock();
    if (value_type) write_guest(value_type, vt);
    return TRUE;
}

static WINAPI BOOL tt_EnumerateStateAtomValues(HANDLE atom, void *buf, UINT32 *buf_size)
{
    if (!buf_size) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    UINT32 cap = 0;
    if (!tt_probe_read_val(buf_size, &cap) || !tt_probe_write(buf_size, sizeof(UINT32))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    if (!buf && cap > 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (buf && cap > 0 && !tt_probe_write(buf, 1)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    std::vector<std::tuple<DWORD, DWORD, UINT32, std::u16string>> items;
    {
        tt::SysvScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_atom_handles, atom, TAG_ATOM_KB3);
        if (!slot) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        if (!tt::try_vec_grow(items, slot->staged.size())) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        for (const auto &kv : slot->staged) {
            std::u16string orig;
            if (!tt::try_str_reserve(orig, kv.second.orig_name.size())) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            orig = kv.second.orig_name;
            items.emplace_back(1u, kv.second.type, kv.second.data ? (UINT32)kv.second.data->size() : 0u, std::move(orig));
        }
    }
    DWORD err = 0;
    if (!pack_enum_items(items, buf, buf_size, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

/* --- 1D. State Lock Operations (6) --- */

static WINAPI BOOL tt_RegisterStateLock(HANDLE state)
{
    tt::SysvScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    std::u16string empty_key;
    auto lit = sslot->repo->registered_locks.find(empty_key);
    if (lit != sslot->repo->registered_locks.end()) {
        lit->second = true;
    } else {
        if (!tt::try_hash_insert_probe(sslot->repo->registered_locks)) {
            tt_set_last_error(ERR_OUTOFMEMORY_KB3);
            return FALSE;
        }
        sslot->repo->registered_locks.emplace(std::move(empty_key), true);
    }
    return TRUE;
}

static WINAPI BOOL tt_UnregisterStateLock(HANDLE state, const WCHAR *name)
{
    std::u16string lname;
    if (name) {
        DWORD err = 0;
        if (!tt_probe_copy_wstr_err(name, lname, MAX_NAME_CHARS_KB3 + 1, &err)) {
            tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
            return FALSE;
        }
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    auto it = sslot->repo->registered_locks.find(fold_ascii_lower(lname));
    if (it == sslot->repo->registered_locks.end())
        it = sslot->repo->registered_locks.find(std::u16string());
    if (it == sslot->repo->registered_locks.end()) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
        return FALSE;
    }
    sslot->repo->registered_locks.erase(it);
    return TRUE;
}

static WINAPI HANDLE tt_CreateStateLock(HANDLE state)
{
    tt::SysvScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return nullptr;
    }
    uint32_t slot = 0;
    uint16_t gen = 0;
    if (!alloc_slot_locked(g_lock_handles, g_lock_free, slot, gen)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    g_lock_handles[slot].repo = sslot->repo;
    g_lock_handles[slot].name_key.clear();
    g_lock_handles[slot].handle_holds = 0;
    g_lock_handles[slot].hold_owner = 0;
    return encode_handle(TAG_LOCK_KB3, gen, slot);
}

struct StateLockWaitCtx {
    std::shared_ptr<StateRepo> repo;
    std::u16string key;
    StateLockWaitCtx *next_retired = nullptr;
};
static StateLockWaitCtx *g_retired_state_lock_waits = nullptr;
static void state_lock_wait_retire(void *p)
{
    auto *ctx = (StateLockWaitCtx *)p;
    if (!ctx) return;
    StateLockWaitCtx *head = __atomic_load_n(&g_retired_state_lock_waits, __ATOMIC_RELAXED);
    do { ctx->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_state_lock_waits, &head, ctx, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void state_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_state_lock_waits, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<StateLockWaitCtx *>(p);
        if (!rem) return;
        StateLockWaitCtx *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        StateLockWaitCtx *h = __atomic_load_n(&g_retired_state_lock_waits, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_retired_state_lock_waits, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    StateLockWaitCtx *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_state_lock_waits, (StateLockWaitCtx *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        StateLockWaitCtx *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}

static WINAPI BOOL tt_AcquireStateLock(HANDLE lock, DWORD timeout_ms, DWORD flags)
{
    (void)flags;
    state_drain_retired();
    uint64_t me = tt_issuer();
    if (me == 0) me = 1;
    pid_t my_tid = tt_thread_has_teb() ? tt_current()->tid : (pid_t)syscall(SYS_gettid);
    tt::UnwindUndo wait_undo(nullptr, state_lock_wait_retire, /*at_end=*/true);
    StateLockWaitCtx *wait_ctx = nullptr;
    {
        tt::SysvScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_lock_handles, lock, TAG_LOCK_KB3);
        if (!slot || !slot->repo) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        auto can_acquire = [&](const std::shared_ptr<StateRepo> &r, const std::u16string &k) -> bool {
            auto *cur = lookup_slot_locked(g_lock_handles, lock, TAG_LOCK_KB3);
            if (!cur) return true; /* handle closed concurrently */
            auto it = r->active_locks.find(k);
            if (it == r->active_locks.end() || it->second.recursion == 0 || it->second.owner_serial == me)
                return true;
            if (it->second.owner_tid > 0 && tt_thread_tid_stopped(it->second.owner_tid, false)) {
                r->active_locks.erase(it);
                return true;
            }
            return false;
        };
        if (!can_acquire(slot->repo, slot->name_key)) {
            if (timeout_ms == 0) {
                tt_set_last_error(ERR_TIMEOUT_KB3);
                return FALSE;
            }
            wait_ctx = new (std::nothrow) StateLockWaitCtx{ slot->repo, slot->name_key, nullptr };
            if (!wait_ctx) {
                tt_set_last_error(ERR_OUTOFMEMORY_KB3);
                return FALSE;
            }
            wait_undo.held(wait_ctx);
            bool timed_out = false;
            if (timeout_ms == 0xFFFFFFFFu) {
                while (!can_acquire(wait_ctx->repo, wait_ctx->key)) {
                    if (tt_process_only_exiter()) { timed_out = true; break; }
                    tt_cond_wait_look(state_lock_cv(), &g_state_mu);
                }
            } else {
                struct timespec ts;
                clock_gettime(CLOCK_MONOTONIC, &ts);
                int64_t deadline_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec + (int64_t)timeout_ms * 1000000LL;
                while (!can_acquire(wait_ctx->repo, wait_ctx->key)) {
                    if (tt_process_only_exiter()) { timed_out = true; break; }
                    if (!tt_cond_wait_look(state_lock_cv(), &g_state_mu, deadline_ns)) {
                        if (!can_acquire(wait_ctx->repo, wait_ctx->key)) timed_out = true;
                        break;
                    }
                }
            }
            if (timed_out) {
                wait_undo.end();
                lk.unlock();
                delete wait_ctx;
                tt_set_last_error(ERR_TIMEOUT_KB3);
                return FALSE;
            }
        }
        slot = lookup_slot_locked(g_lock_handles, lock, TAG_LOCK_KB3);
        if (!slot || !slot->repo) {
            wait_undo.end();
            lk.unlock();
            delete wait_ctx;
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        auto ait = slot->repo->active_locks.find(slot->name_key);
        if (ait == slot->repo->active_locks.end()) {
            std::u16string kcopy;
            if (!tt::try_str_reserve(kcopy, slot->name_key.size()) ||
                !tt::try_hash_insert_probe(slot->repo->active_locks)) {
                wait_undo.end();
                lk.unlock();
                delete wait_ctx;
                tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */);
                return FALSE;
            }
            kcopy = slot->name_key;
            ait = slot->repo->active_locks.emplace(std::move(kcopy), StateLockRecord{}).first;
        }
        auto &rec = ait->second;
        rec.owner_serial = me;
        rec.owner_tid = my_tid;
        rec.recursion++;
        if (slot->hold_owner != me) slot->handle_holds = 0;
        slot->handle_holds++;
        slot->hold_owner = me;
        wait_undo.end();
    }
    delete wait_ctx;
    return TRUE;
}

static WINAPI BOOL tt_ReleaseStateLock(HANDLE lock)
{
    state_drain_retired();
    uint64_t me = tt_issuer();
    if (me == 0) me = 1;
    bool notify = false;
    {
        tt::SysvScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_lock_handles, lock, TAG_LOCK_KB3);
        if (!slot || !slot->repo) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        auto it = slot->repo->active_locks.find(slot->name_key);
        if (slot->handle_holds == 0 || it == slot->repo->active_locks.end() ||
            it->second.recursion == 0 || it->second.owner_serial != me) {
            tt_set_last_error(ERR_NOT_OWNER_KB3);
            return FALSE;
        }
        it->second.recursion--;
        slot->handle_holds--;
        if (it->second.recursion == 0) {
            it->second.owner_serial = 0;
            slot->repo->active_locks.erase(it);
            notify = true;
        }
    }
    if (notify) pthread_cond_broadcast(state_lock_cv());
    return TRUE;
}

static WINAPI BOOL tt_CloseStateLock(HANDLE lock)
{
    state_drain_retired();
    {
        tt::SysvScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_lock_handles, lock, TAG_LOCK_KB3);
        if (!slot) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        if (slot->repo && slot->handle_holds > 0) {
            auto it = slot->repo->active_locks.find(slot->name_key);
            if (it != slot->repo->active_locks.end() && it->second.owner_serial == slot->hold_owner) {
                if (it->second.recursion <= slot->handle_holds) {
                    slot->repo->active_locks.erase(it);
                } else {
                    it->second.recursion -= slot->handle_holds;
                }
            }
        }
        free_slot_locked(g_lock_handles, g_lock_free, slot);
        slot->repo.reset();
        slot->name_key.clear();
        slot->handle_holds = 0;
        slot->hold_owner = 0;
    }
    /* Always notify waiters so any thread blocked in AcquireStateLock on this closed handle wakes immediately */
    pthread_cond_broadcast(state_lock_cv());
    return TRUE;
}

/* --- 1E. State Change Notification Operations (8) --- */

static WINAPI BOOL tt_RegisterStateChangeNotification(HANDLE state, const WCHAR *name)
{
    std::u16string nname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, nname, MAX_NAME_CHARS_KB3 + 1, &err) || nname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    std::u16string key = fold_ascii_lower(nname);
    tt::SysvScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    if (sslot->repo->notifications.find(key) == sslot->repo->notifications.end()) {
        if (!tt::try_hash_insert_probe(sslot->repo->notifications, (key.size() + 1u) * sizeof(char16_t))) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        sslot->repo->notifications.emplace(std::move(key), 0ULL);
    }
    return TRUE;
}

static WINAPI BOOL tt_UnregisterStateChangeNotification(HANDLE state)
{
    tt::SysvScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    if (sslot->repo->notifications.empty()) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
        return FALSE;
    }
    sslot->repo->notifications.clear();
    return TRUE;
}

static WINAPI BOOL tt_CheckIfStateChangeNotificationExists(HANDLE state, BOOL *exists)
{
    if (!exists) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (!tt_probe_write(exists, sizeof(BOOL))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    BOOL ex = !sslot->repo->notifications.empty() ? TRUE : FALSE;
    lk.unlock();
    write_guest(exists, ex);
    return TRUE;
}

static WINAPI HANDLE tt_CreateStateChangeNotification(HANDLE state)
{
    tt::SysvScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return nullptr;
    }
    if (g_notify_free.empty() &&
        (g_notify_handles.size() > KB3_SLOT_MASK || !tt::try_vec_grow(g_notify_handles, g_notify_handles.size() + 1))) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    const bool need_insert = sslot->repo->notifications.find(std::u16string()) == sslot->repo->notifications.end();
    if (need_insert && !tt::try_hash_insert_probe(sslot->repo->notifications)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    uint32_t slot = 0;
    uint16_t gen = 0;
    if (!alloc_slot_locked(g_notify_handles, g_notify_free, slot, gen)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    if (need_insert) sslot->repo->notifications.emplace(std::u16string(), 0ULL);
    g_notify_handles[slot].repo = sslot->repo;
    g_notify_handles[slot].name_key.clear();
    return encode_handle(TAG_NOTIFY_KB3, gen, slot);
}

static WINAPI BOOL tt_CloseStateChangeNotification(HANDLE notify)
{
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_notify_handles, notify, TAG_NOTIFY_KB3);
    if (!slot) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    free_slot_locked(g_notify_handles, g_notify_free, slot);
    slot->repo.reset();
    slot->name_key.clear();
    return TRUE;
}

static WINAPI HANDLE tt_SubscribeStateChangeNotification(HANDLE notify, void *callback,
                                                         void *context)
{
    if (!callback) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    if (!tt_probe_read(callback, 1)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return nullptr;
    }
    tt::SysvScopedLock lk(g_state_mu);
    auto *nslot = lookup_slot_locked(g_notify_handles, notify, TAG_NOTIFY_KB3);
    if (!nslot || !nslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return nullptr;
    }
    auto repo = nslot->repo;
    auto nkey = nslot->name_key;
    uint32_t slot = 0;
    uint16_t gen = 0;
    if (!alloc_slot_locked(g_sub_handles, g_sub_free, slot, gen)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    g_sub_handles[slot].repo = std::move(repo);
    g_sub_handles[slot].name_key = std::move(nkey);
    g_sub_handles[slot].callback = (STATE_CHANGE_CALLBACK_KB3)callback;
    g_sub_handles[slot].context = context;
    return encode_handle(TAG_SUB_KB3, gen, slot);
}

static WINAPI BOOL tt_UnsubscribeStateChangeNotification(HANDLE subscription)
{
    tt::SysvScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_sub_handles, subscription, TAG_SUB_KB3);
    if (!slot) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    free_slot_locked(g_sub_handles, g_sub_free, slot);
    slot->repo.reset();
    slot->name_key.clear();
    slot->callback = nullptr;
    slot->context = nullptr;
    return TRUE;
}

using StateCbSnap = std::vector<std::pair<STATE_CHANGE_CALLBACK_KB3, void *>>;
static void undo_state_cb_snap(void *p) { delete static_cast<StateCbSnap *>(p); }

static WINAPI BOOL tt_PublishStateChangeNotification(HANDLE notify)
{
    std::unique_ptr<StateCbSnap> callbacks(new (std::nothrow) StateCbSnap());
    if (!callbacks) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    {
        tt::SysvScopedLock lk(g_state_mu);
        auto *nslot = lookup_slot_locked(g_notify_handles, notify, TAG_NOTIFY_KB3);
        if (!nslot || !nslot->repo) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        size_t total = 0;
        for (const auto &sub : g_sub_handles) {
            if (sub.active && sub.repo == nslot->repo && sub.name_key == nslot->name_key && sub.callback)
                total++;
        }
        if (total > 0) {
            if (!tt::try_vec_grow(*callbacks, total)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            for (const auto &sub : g_sub_handles) {
                if (sub.active && sub.repo == nslot->repo && sub.name_key == nslot->name_key && sub.callback) {
                    callbacks->emplace_back(sub.callback, sub.context);
                }
            }
        }
        auto nit = nslot->repo->notifications.find(nslot->name_key);
        if (nit != nslot->repo->notifications.end()) nit->second++;
    }
    /* Invoke guest callbacks outside the mutex with UnwindUndo to prevent SEH unwind leaks */
    if (!callbacks->empty()) {
        tt::UnwindUndo undo(callbacks.get(), undo_state_cb_snap);
        for (const auto &cb : *callbacks) {
            if (!tt_code_callable((const void *)cb.first)) continue;
            tt::AppCall app;
            cb.first(cb.second);
        }
    }
    return TRUE;
}

/* =========================================================================
 * GROUP 2: Bem — Brokered Extension Manager (5 exports, bemapiset.h ABI)
 * ========================================================================= */

typedef void (WINAPI *BEM_FREE_CB_KB3)(void *interface_instance);

struct BemRefTarget {
    GUID iid = {};
    void *iface = nullptr;
    BEM_FREE_CB_KB3 free_cb = nullptr;
    uint32_t refs = 1;
};

struct BemRefSlot {
    bool active = false;
    uint16_t gen = 0;
    std::shared_ptr<BemRefTarget> target;
};

struct BemContractSlot {
    bool active = false;
    uint16_t gen = 0;
    std::u16string dll_path;
    GUID extension_id = {};
    const void *contract_desc = nullptr;
    void *host_contract = nullptr;
};

static pthread_mutex_t g_bem_mu = PTHREAD_MUTEX_INITIALIZER;
static std::vector<BemRefSlot>      g_bem_refs;
static std::vector<uint32_t>        g_bem_refs_free;
static std::vector<BemContractSlot> g_bem_contracts;
static std::vector<uint32_t>        g_bem_contracts_free;

static WINAPI HRESULT tt_BemCreateReference(const GUID *iid, void *interface_instance,
                                            BEM_FREE_CB_KB3 free_callback, void **reference)
{
    SaveLastError save_le;
    if (!reference) return HR_E_POINTER_KB3;
    if (!tt_probe_write(reference, sizeof(void *))) return HR_E_POINTER_KB3;
    void *zero = nullptr;
    if (!tt_poke_copy(reference, &zero, sizeof(zero))) return HR_E_POINTER_KB3;
    if (!iid || !interface_instance) return HR_E_INVALID_KB3;
    GUID gid = {};
    if (!tt_probe_read_val(iid, &gid)) return HR_E_POINTER_KB3;
    if (free_callback && !tt_code_callable((const void *)free_callback)) return HR_E_POINTER_KB3;

    auto target = tt::try_make_shared<BemRefTarget>();
    if (!target) return HR_E_OUTOFMEM_KB3;
    target->iid = gid;
    target->iface = interface_instance;
    target->free_cb = free_callback;
    target->refs = 1;

    tt::SysvScopedLock lk(g_bem_mu);
    uint32_t slot = 0;
    uint16_t gen = 0;
    if (!alloc_slot_locked(g_bem_refs, g_bem_refs_free, slot, gen)) return HR_E_OUTOFMEM_KB3;
    g_bem_refs[slot].target = std::move(target);
    void *h = (void *)encode_handle(TAG_BEM_REF_KB3, gen, slot);
    lk.unlock();
    if (!tt_poke_copy(reference, &h, sizeof(h))) {
        tt::SysvScopedLock rlk(g_bem_mu);
        if (auto *rs = lookup_slot_locked(g_bem_refs, (HANDLE)h, TAG_BEM_REF_KB3)) {
            rs->target.reset();
            free_slot_locked(g_bem_refs, g_bem_refs_free, rs);
        }
        return HR_E_POINTER_KB3;
    }
    return HR_OK_KB3;
}

static WINAPI void tt_BemFreeReference(void *reference);

static WINAPI HRESULT tt_BemCopyReference(void *reference, void **copied_reference)
{
    SaveLastError save_le;
    if (!copied_reference) return HR_E_POINTER_KB3;
    if (!tt_probe_write(copied_reference, sizeof(void *))) return HR_E_POINTER_KB3;
    void *zero = nullptr;
    if (!tt_poke_copy(copied_reference, &zero, sizeof(zero))) return HR_E_POINTER_KB3;
    if (!reference) return HR_E_INVALID_KB3;

    tt::SysvScopedLock lk(g_bem_mu);
    auto *src = lookup_slot_locked(g_bem_refs, (HANDLE)reference, TAG_BEM_REF_KB3);
    if (!src || !src->target) return HR_E_INVALID_KB3;
    auto target = src->target;
    uint32_t slot = 0;
    uint16_t gen = 0;
    if (!alloc_slot_locked(g_bem_refs, g_bem_refs_free, slot, gen)) return HR_E_OUTOFMEM_KB3;
    target->refs++;
    g_bem_refs[slot].target = std::move(target);
    void *h = (void *)encode_handle(TAG_BEM_REF_KB3, gen, slot);
    lk.unlock();
    if (!tt_poke_copy(copied_reference, &h, sizeof(h))) {
        tt_BemFreeReference(h);
        return HR_E_POINTER_KB3;
    }
    return HR_OK_KB3;
}

static WINAPI void tt_BemFreeReference(void *reference)
{
    SaveLastError save_le;
    if (!reference) return;
    BEM_FREE_CB_KB3 cb = nullptr;
    void *iface = nullptr;
    {
        tt::SysvScopedLock lk(g_bem_mu);
        auto *slot = lookup_slot_locked(g_bem_refs, (HANDLE)reference, TAG_BEM_REF_KB3);
        if (!slot) return;
        auto target = std::move(slot->target);
        free_slot_locked(g_bem_refs, g_bem_refs_free, slot);
        if (target && target->refs > 0) {
            target->refs--;
            if (target->refs == 0 && target->free_cb) {
                cb = target->free_cb;
                iface = target->iface;
            }
        }
    }
    if (cb && tt_code_callable((const void *)cb)) { tt::AppCall app; cb(iface); }
}

static WINAPI HRESULT tt_BemCreateContractFrom(const WCHAR *dll_path, const GUID *extension_id,
                                               const void *contract_desc, void *host_contract,
                                               void **contract)
{
    SaveLastError save_le;
    if (!contract) return HR_E_POINTER_KB3;
    if (!tt_probe_write(contract, sizeof(void *))) return HR_E_POINTER_KB3;
    void *zero = nullptr;
    if (!tt_poke_copy(contract, &zero, sizeof(zero))) return HR_E_POINTER_KB3;
    if (!dll_path || !extension_id || !contract_desc) return HR_E_INVALID_KB3;

    std::u16string path;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(dll_path, path, SIZE_MAX, &err))
        return err == ERR_NOACCESS_KB3 ? HR_E_POINTER_KB3 : HR_E_INVALID_KB3;
    if (path.empty()) return HR_E_INVALID_KB3;
    GUID eid = {};
    if (!tt_probe_read_val(extension_id, &eid)) return HR_E_POINTER_KB3;
    if (!tt_probe_read(contract_desc, sizeof(DWORD))) return HR_E_POINTER_KB3;

    tt::SysvScopedLock lk(g_bem_mu);
    uint32_t slot = 0;
    uint16_t gen = 0;
    if (!alloc_slot_locked(g_bem_contracts, g_bem_contracts_free, slot, gen)) return HR_E_OUTOFMEM_KB3;
    g_bem_contracts[slot].dll_path = std::move(path);
    g_bem_contracts[slot].extension_id = eid;
    g_bem_contracts[slot].contract_desc = contract_desc;
    g_bem_contracts[slot].host_contract = host_contract;
    void *h = (void *)encode_handle(TAG_BEM_CTR_KB3, gen, slot);
    lk.unlock();
    if (!tt_poke_copy(contract, &h, sizeof(h))) {
        tt::SysvScopedLock rlk(g_bem_mu);
        if (auto *rs = lookup_slot_locked(g_bem_contracts, (HANDLE)h, TAG_BEM_CTR_KB3)) {
            free_slot_locked(g_bem_contracts, g_bem_contracts_free, rs);
            rs->dll_path.clear();
            rs->contract_desc = nullptr;
            rs->host_contract = nullptr;
        }
        return HR_E_POINTER_KB3;
    }
    return HR_OK_KB3;
}

static WINAPI void tt_BemFreeContract(void *contract)
{
    SaveLastError save_le;
    if (!contract) return;
    tt::SysvScopedLock lk(g_bem_mu);
    auto *slot = lookup_slot_locked(g_bem_contracts, (HANDLE)contract, TAG_BEM_CTR_KB3);
    if (!slot) return;
    free_slot_locked(g_bem_contracts, g_bem_contracts_free, slot);
    slot->dll_path.clear();
    slot->contract_desc = nullptr;
    slot->host_contract = nullptr;
}

/* =========================================================================
 * GROUP 3: Stm — Chunked Stream Buffer (8 exports, 100% guest-heap backed!)
 * ========================================================================= */

constexpr ULONG STM_MAGIC_KB3         = 0x53544D31u; /* 'STM1' */
constexpr ULONG STM_FLAG_EXT_FLAT_KB3 = 0x00000001u;
constexpr ULONG STM_DEF_CHUNK_KB3     = 4096u;

struct STM_CHUNK_KB3 {
    STM_CHUNK_KB3 *Next;      /* guest heap pointer (tt_heap_alloc) */
    ULONG          Capacity;
    ULONG          Used;
    ULONG          Reserved;  /* keeps payload 8-byte aligned on both i386 & x64 */
};

struct STM_STREAM_KB3 {
    ULONG          Magic;
    ULONG          TotalSize;
    ULONG          ChunkSize;
    ULONG          MaxSize;
    STM_CHUNK_KB3 *Head;       /* guest heap pointer */
    STM_CHUNK_KB3 *Tail;       /* guest heap pointer */
    void          *FlatBuffer; /* caller-owned or guest heap pointer */
    ULONG          FlatSize;
    ULONG          Flags;
};

static inline uint8_t *stm_chunk_data(STM_CHUNK_KB3 *c)
{
    return (uint8_t *)(c + 1);
}

static bool stm_copy_guest_to_guest(uint8_t *dst, const void *src, ULONG n)
{
    if (!n) return true;
    if (!src || !dst) return false;
    if (!tt_probe_read(src, n) || !tt_probe_write(dst, n)) return false;
    uint8_t bounce[4096];
    uintptr_t da = (uintptr_t)dst, sa = (uintptr_t)src;
    if (da > sa && da - sa < (uintptr_t)n) {
        ULONG rem = n;
        while (rem > 0) {
            ULONG step = std::min<ULONG>(rem, (ULONG)sizeof(bounce));
            rem -= step;
            if (!tt_peek_copy(bounce, (const uint8_t *)src + rem, step)) return false;
            if (!tt_poke_copy(dst + rem, bounce, step)) return false;
        }
        return true;
    }
    ULONG off = 0;
    while (off < n) {
        ULONG step = std::min<ULONG>(n - off, (ULONG)sizeof(bounce));
        if (!tt_peek_copy(bounce, (const uint8_t *)src + off, step)) return false;
        if (!tt_poke_copy(dst + off, bounce, step)) return false;
        off += step;
    }
    return true;
}

static bool stm_validate(STM_STREAM_KB3 *s, STM_STREAM_KB3 *snap, NTSTATUS *st_out)
{
    if (!s) {
        *st_out = ST_INVALID_PARAM_KB3;
        return false;
    }
    if (!tt_probe_write(s, sizeof(*s)) || !tt_peek_copy(snap, s, sizeof(*snap))) {
        *st_out = ST_ACCESS_VIOLATION_KB3;
        return false;
    }
    if (snap->Magic != STM_MAGIC_KB3 || (snap->Head == nullptr) != (snap->Tail == nullptr)) {
        *st_out = ST_INVALID_PARAM_KB3;
        return false;
    }
    return true;
}

static STM_CHUNK_KB3 *stm_alloc_chunk(ULONG payload_cap)
{
    size_t alloc_sz = 0;
    if (!tt::checked_add(sizeof(STM_CHUNK_KB3), (size_t)payload_cap, &alloc_sz)) return nullptr;
    STM_CHUNK_KB3 *c = (STM_CHUNK_KB3 *)tt_heap_alloc(alloc_sz, true);
    if (!c) return nullptr;
    c->Next = nullptr;
    c->Capacity = payload_cap;
    c->Used = 0;
    c->Reserved = 0;
    return c;
}

static void stm_free_chunks(STM_CHUNK_KB3 *head)
{
    std::unordered_set<const void *> seen;
    STM_CHUNK_KB3 *cur = head;
    while (cur) {
        if (seen.count(cur)) break;
        if (!tt::try_hash_insert_probe(seen)) break;
        seen.insert(cur);
        STM_CHUNK_KB3 hdr = {};
        if (!tt_probe_read(cur, sizeof(hdr)) || !tt_peek_copy(&hdr, cur, sizeof(hdr))) break;
        STM_CHUNK_KB3 *next = hdr.Next;
        tt_heap_free_checked(cur);
        cur = next;
    }
}

static bool stm_copy_out(const STM_STREAM_KB3 &snap, uint8_t *dst, ULONG dst_cap, NTSTATUS *st_out = nullptr)
{
    if (st_out) *st_out = ST_ACCESS_VIOLATION_KB3;
    const ULONG total = snap.TotalSize;
    if (total > dst_cap) return false;
    ULONG copied = 0;
    if (snap.FlatBuffer && snap.FlatSize > 0) {
        ULONG n = std::min(total, snap.FlatSize);
        if (n > 0) {
            if (!stm_copy_guest_to_guest(dst, snap.FlatBuffer, n)) return false;
            copied += n;
        }
    }
    std::unordered_set<const void *> seen;
    STM_CHUNK_KB3 *cur = snap.Head;
    while (cur && copied < total) {
        if (seen.count(cur)) return false;
        if (!tt::try_hash_insert_probe(seen)) {
            if (st_out) *st_out = ST_INSUFFICIENT_RES_KB3;
            return false;
        }
        seen.insert(cur);
        STM_CHUNK_KB3 hdr = {};
        if (!tt_probe_read(cur, sizeof(hdr)) || !tt_peek_copy(&hdr, cur, sizeof(hdr))) return false;
        if (hdr.Used > hdr.Capacity) return false;
        ULONG take = std::min(hdr.Used, total - copied);
        if (take > 0) {
            const uint8_t *src = stm_chunk_data(cur);
            if (!stm_copy_guest_to_guest(dst + copied, src, take)) return false;
            copied += take;
        }
        cur = hdr.Next;
    }
    return copied == total;
}

static void *stm_reserve_impl(STM_STREAM_KB3 *s, STM_STREAM_KB3 &snap, ULONG size, ULONG alignment, NTSTATUS *st_out)
{
    *st_out = ST_OK_KB3;
    ULONG align = 1u;
    if (alignment > 1u) {
        if ((alignment & (alignment - 1u)) != 0 || alignment > 64u) {
            *st_out = ST_INVALID_PARAM_KB3;
            return nullptr;
        }
        align = alignment;
    }
    const ULONG max_sz = snap.MaxSize ? snap.MaxSize : UINT32_MAX;
    const uint64_t pad = (align - (snap.TotalSize % align)) % align;
    const uint64_t pad_plus_size = pad + (uint64_t)size;
    const uint64_t need_total = (uint64_t)snap.TotalSize + pad_plus_size;
    if (pad_plus_size > UINT32_MAX || need_total > (uint64_t)max_sz) {
        *st_out = ST_BUFFER_OVERFLOW_KB3;
        return nullptr;
    }

    /* Fast path: fits directly inside FlatBuffer when no chunks have been spilled yet */
    if (!snap.Head && snap.FlatBuffer && need_total <= (uint64_t)snap.FlatSize) {
        uintptr_t base_addr = (uintptr_t)snap.FlatBuffer;
        size_t total_off = (size_t)snap.TotalSize;
        size_t pad_sz = (size_t)pad;
        size_t size_sz = (size_t)size;
        size_t end_off = 0;
        if (!tt::checked_add(total_off, pad_sz, &end_off) ||
            !tt::checked_add(end_off, size_sz, &end_off) ||
            base_addr > UINTPTR_MAX - end_off) {
            *st_out = ST_ACCESS_VIOLATION_KB3;
            return nullptr;
        }
        uint8_t *base = (uint8_t *)base_addr;
        if (pad_sz > 0) {
            if (!tt_probe_write(base + total_off, pad_sz) || !tt_poke_zero(base + total_off, pad_sz)) {
                *st_out = ST_ACCESS_VIOLATION_KB3;
                return nullptr;
            }
        }
        void *ret = base + total_off + pad_sz;
        if (size_sz > 0 && !tt_probe_write(ret, size_sz)) {
            *st_out = ST_ACCESS_VIOLATION_KB3;
            return nullptr;
        }
        snap.TotalSize = (ULONG)need_total;
        if (!tt_poke_copy(s, &snap, sizeof(snap))) {
            *st_out = ST_ACCESS_VIOLATION_KB3;
            return nullptr;
        }
        return ret;
    }

    /* If we have partial data in FlatBuffer and need to spill into chunks, migrate FlatBuffer prefix
     * into a chunk so chunk-stream accounting stays exact (TotalSize == sum(chunk.Used)). */
    void *old_flat_to_free = nullptr;
    STM_CHUNK_KB3 *migrated_first = nullptr;
    if (!snap.Head && snap.FlatBuffer && snap.TotalSize > 0) {
        const ULONG prefix_sz = snap.TotalSize;
        ULONG cap = std::max(snap.ChunkSize ? snap.ChunkSize : STM_DEF_CHUNK_KB3, prefix_sz);
        STM_CHUNK_KB3 *first = stm_alloc_chunk(cap);
        if (!first) {
            *st_out = ST_INSUFFICIENT_RES_KB3;
            return nullptr;
        }
        if (!tt_probe_read(snap.FlatBuffer, prefix_sz) || !tt_peek_copy(stm_chunk_data(first), snap.FlatBuffer, prefix_sz)) {
            tt_heap_free(first);
            *st_out = ST_ACCESS_VIOLATION_KB3;
            return nullptr;
        }
        first->Used = prefix_sz;
        if (!(snap.Flags & STM_FLAG_EXT_FLAT_KB3)) old_flat_to_free = snap.FlatBuffer;
        migrated_first = first;
        snap.Head = snap.Tail = first;
        snap.FlatBuffer = nullptr;
        snap.FlatSize = 0;
        snap.Flags &= ~STM_FLAG_EXT_FLAT_KB3;
    } else if (!snap.Head && snap.FlatBuffer && snap.TotalSize == 0) {
        if (!(snap.Flags & STM_FLAG_EXT_FLAT_KB3)) old_flat_to_free = snap.FlatBuffer;
        snap.FlatBuffer = nullptr;
        snap.FlatSize = 0;
        snap.Flags &= ~STM_FLAG_EXT_FLAT_KB3;
    }

    /* Check if tail chunk has room for pad + size */
    if (snap.Tail) {
        STM_CHUNK_KB3 hdr = {};
        if (!tt_probe_write(snap.Tail, sizeof(hdr)) || !tt_peek_copy(&hdr, snap.Tail, sizeof(hdr))) {
            if (migrated_first) tt_heap_free(migrated_first);
            *st_out = ST_ACCESS_VIOLATION_KB3;
            return nullptr;
        }
        if (hdr.Used > hdr.Capacity) {
            if (migrated_first) tt_heap_free(migrated_first);
            *st_out = ST_INVALID_PARAM_KB3;
            return nullptr;
        }
        uint64_t rem = (uint64_t)(hdr.Capacity - hdr.Used);
        if (pad_plus_size <= rem) {
            uintptr_t data_base = (uintptr_t)stm_chunk_data(snap.Tail);
            size_t used_off = (size_t)hdr.Used;
            size_t pad_sz = (size_t)pad;
            size_t req_sz = (size_t)pad_plus_size;
            size_t end_off = 0;
            if (!tt::checked_add(used_off, req_sz, &end_off) || data_base > UINTPTR_MAX - end_off) {
                if (migrated_first) tt_heap_free(migrated_first);
                *st_out = ST_ACCESS_VIOLATION_KB3;
                return nullptr;
            }
            uint8_t *dst = (uint8_t *)(data_base + used_off);
            if (req_sz > 0 && !tt_probe_write(dst, req_sz)) {
                if (migrated_first) tt_heap_free(migrated_first);
                *st_out = ST_ACCESS_VIOLATION_KB3;
                return nullptr;
            }
            if (pad_sz > 0 && !tt_poke_zero(dst, pad_sz)) {
                if (migrated_first) tt_heap_free(migrated_first);
                *st_out = ST_ACCESS_VIOLATION_KB3;
                return nullptr;
            }
            ULONG new_used = (ULONG)(hdr.Used + pad_plus_size);
            if (!tt_poke(&snap.Tail->Used, new_used)) {
                if (migrated_first) tt_heap_free(migrated_first);
                *st_out = ST_ACCESS_VIOLATION_KB3;
                return nullptr;
            }
            snap.TotalSize = (ULONG)need_total;
            if (!tt_poke_copy(s, &snap, sizeof(snap))) {
                (void)tt_poke(&snap.Tail->Used, hdr.Used);
                if (migrated_first) tt_heap_free(migrated_first);
                *st_out = ST_ACCESS_VIOLATION_KB3;
                return nullptr;
            }
            if (old_flat_to_free) tt_heap_free_checked(old_flat_to_free);
            return dst + pad_sz;
        }
    }

    /* Allocate new chunk big enough for pad + size */
    ULONG def_chunk = snap.ChunkSize ? snap.ChunkSize : STM_DEF_CHUNK_KB3;
    ULONG need_chunk = (ULONG)pad_plus_size;
    ULONG cap = std::max(def_chunk, need_chunk);
    STM_CHUNK_KB3 *nc = stm_alloc_chunk(cap);
    if (!nc) {
        if (migrated_first) tt_heap_free(migrated_first);
        *st_out = ST_INSUFFICIENT_RES_KB3;
        return nullptr;
    }
    void *ret = stm_chunk_data(nc) + (size_t)pad;
    nc->Used = need_chunk;
    STM_CHUNK_KB3 *prev_tail = nullptr;
    if (!snap.Head || !snap.Tail) {
        snap.Head = snap.Tail = nc;
    } else {
        prev_tail = snap.Tail;
        if (!tt_probe_write(prev_tail, sizeof(STM_CHUNK_KB3)) || !tt_poke(&prev_tail->Next, nc)) {
            tt_heap_free(nc);
            if (migrated_first) tt_heap_free(migrated_first);
            *st_out = ST_ACCESS_VIOLATION_KB3;
            return nullptr;
        }
        snap.Tail = nc;
    }
    snap.TotalSize = (ULONG)need_total;
    if (!tt_poke_copy(s, &snap, sizeof(snap))) {
        if (prev_tail) (void)tt_poke(&prev_tail->Next, (STM_CHUNK_KB3 *)nullptr);
        tt_heap_free(nc);
        if (migrated_first) tt_heap_free(migrated_first);
        *st_out = ST_ACCESS_VIOLATION_KB3;
        return nullptr;
    }
    if (old_flat_to_free) tt_heap_free_checked(old_flat_to_free);
    return ret;
}

static WINAPI NTSTATUS tt_StmInitialize(STM_STREAM_KB3 *stream, void *flat_buf,
                                        ULONG flat_size, ULONG chunk_size, ULONG max_size)
{
    SaveLastError save_le;
    if (!stream) return ST_INVALID_PARAM_KB3;
    if (!tt_probe_write(stream, sizeof(*stream))) return ST_ACCESS_VIOLATION_KB3;
    if (flat_buf && flat_size > 0 && !tt_probe_write(flat_buf, flat_size)) return ST_ACCESS_VIOLATION_KB3;
    if (!flat_buf && flat_size > 0) return ST_INVALID_PARAM_KB3;

    ULONG cs = chunk_size ? chunk_size : STM_DEF_CHUNK_KB3;
    ULONG ms = max_size;
    STM_STREAM_KB3 init = {};
    init.Magic      = STM_MAGIC_KB3;
    init.TotalSize  = 0;
    init.ChunkSize  = cs;
    init.MaxSize    = ms;
    init.Head       = nullptr;
    init.Tail       = nullptr;
    init.FlatBuffer = (flat_buf && flat_size > 0) ? flat_buf : nullptr;
    init.FlatSize   = (flat_buf && flat_size > 0) ? flat_size : 0;
    init.Flags      = (flat_buf && flat_size > 0) ? STM_FLAG_EXT_FLAT_KB3 : 0;
    if (!tt_poke_copy(stream, &init, sizeof(init))) return ST_ACCESS_VIOLATION_KB3;
    return ST_OK_KB3;
}

static WINAPI void tt_StmDeinitialize(STM_STREAM_KB3 *stream)
{
    SaveLastError save_le;
    NTSTATUS st = 0;
    STM_STREAM_KB3 snap = {};
    if (!stm_validate(stream, &snap, &st)) return;
    stm_free_chunks(snap.Head);
    if (snap.FlatBuffer && !(snap.Flags & STM_FLAG_EXT_FLAT_KB3)) {
        tt_heap_free_checked(snap.FlatBuffer);
    }
    (void)tt_poke_zero(stream, sizeof(*stream));
}

static WINAPI void *tt_StmAllocateFlat(STM_STREAM_KB3 *stream, ULONG size)
{
    NTSTATUS st = 0;
    STM_STREAM_KB3 snap = {};
    if (!stm_validate(stream, &snap, &st)) {
        tt_set_last_error(st == ST_ACCESS_VIOLATION_KB3 ? ERR_NOACCESS_KB3 : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    if (snap.MaxSize && size > snap.MaxSize) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    if (snap.TotalSize > 0 && size < snap.TotalSize) {
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_KB3);
        return nullptr;
    }
    size_t alloc_sz = size ? (size_t)size : 1u;
    void *flat = tt_heap_alloc(alloc_sz, true);
    if (!flat) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    if (snap.TotalSize > 0) {
        NTSTATUS copy_st = ST_ACCESS_VIOLATION_KB3;
        if (!stm_copy_out(snap, (uint8_t *)flat, size, &copy_st)) {
            tt_heap_free(flat);
            tt_set_last_error(copy_st == ST_INSUFFICIENT_RES_KB3 ? ERR_OUTOFMEMORY_KB3 : ERR_NOACCESS_KB3);
            return nullptr;
        }
    }
    STM_CHUNK_KB3 *old_head = snap.Head;
    void *old_flat = (snap.FlatBuffer && !(snap.Flags & STM_FLAG_EXT_FLAT_KB3)) ? snap.FlatBuffer : nullptr;
    snap.Head = snap.Tail = nullptr;
    snap.FlatBuffer = flat;
    snap.FlatSize = size;
    snap.Flags &= ~STM_FLAG_EXT_FLAT_KB3;
    if (!tt_poke_copy(stream, &snap, sizeof(snap))) {
        tt_heap_free(flat);
        tt_set_last_error(ERR_NOACCESS_KB3);
        return nullptr;
    }
    stm_free_chunks(old_head);
    if (old_flat) tt_heap_free_checked(old_flat);
    return flat;
}

static WINAPI void *tt_StmReserve(STM_STREAM_KB3 *stream, ULONG size, ULONG alignment)
{
    NTSTATUS st = 0;
    STM_STREAM_KB3 snap = {};
    if (!stm_validate(stream, &snap, &st)) {
        tt_set_last_error(st == ST_ACCESS_VIOLATION_KB3 ? ERR_NOACCESS_KB3 : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    void *p = stm_reserve_impl(stream, snap, size, alignment, &st);
    if (!p) {
        DWORD err = ERR_OUTOFMEMORY_KB3;
        if (st == ST_INVALID_PARAM_KB3) err = ERR_INVALID_PARAMETER_KB3;
        else if (st == ST_ACCESS_VIOLATION_KB3) err = ERR_NOACCESS_KB3;
        else if (st == ST_BUFFER_OVERFLOW_KB3) err = ERR_INSUFFICIENT_BUFFER_KB3;
        tt_set_last_error(err);
    }
    return p;
}

static WINAPI NTSTATUS tt_StmWrite(STM_STREAM_KB3 *stream, const void *data, ULONG size)
{
    SaveLastError save_le;
    NTSTATUS st = 0;
    STM_STREAM_KB3 snap = {};
    if (!stm_validate(stream, &snap, &st)) return st;
    if (size == 0) return ST_OK_KB3;
    if (!data) return ST_INVALID_PARAM_KB3;
    if (!tt_probe_read(data, size)) return ST_ACCESS_VIOLATION_KB3;
    void *dst = stm_reserve_impl(stream, snap, size, 1u, &st);
    if (!dst) return st;
    if (!stm_copy_guest_to_guest((uint8_t *)dst, data, size)) return ST_ACCESS_VIOLATION_KB3;
    return ST_OK_KB3;
}

static WINAPI NTSTATUS tt_StmCoalesceChunks(STM_STREAM_KB3 *stream, void *dest_buf, ULONG dest_size)
{
    SaveLastError save_le;
    NTSTATUS st = 0;
    STM_STREAM_KB3 snap = {};
    if (!stm_validate(stream, &snap, &st)) return st;

    if (dest_buf) {
        if (dest_size < snap.TotalSize) return ST_BUFFER_TOO_SMALL_KB3;
        if (snap.TotalSize > 0) {
            NTSTATUS copy_st = ST_ACCESS_VIOLATION_KB3;
            if (!stm_copy_out(snap, (uint8_t *)dest_buf, dest_size, &copy_st)) return copy_st;
        }
        return ST_OK_KB3;
    }

    /* Internal coalesce into a single guest-heap FlatBuffer */
    if (!snap.Head) return ST_OK_KB3;
    if (snap.MaxSize && snap.TotalSize > snap.MaxSize) return ST_BUFFER_OVERFLOW_KB3;
    size_t alloc_sz = snap.TotalSize ? (size_t)snap.TotalSize : 1u;
    void *flat = tt_heap_alloc(alloc_sz, true);
    if (!flat) return ST_INSUFFICIENT_RES_KB3;
    if (snap.TotalSize > 0) {
        NTSTATUS copy_st = ST_ACCESS_VIOLATION_KB3;
        if (!stm_copy_out(snap, (uint8_t *)flat, snap.TotalSize, &copy_st)) {
            tt_heap_free(flat);
            return copy_st;
        }
    }
    STM_CHUNK_KB3 *old_head = snap.Head;
    void *old_flat = (snap.FlatBuffer && !(snap.Flags & STM_FLAG_EXT_FLAT_KB3)) ? snap.FlatBuffer : nullptr;
    snap.Head = snap.Tail = nullptr;
    snap.FlatBuffer = flat;
    snap.FlatSize = snap.TotalSize;
    snap.Flags &= ~STM_FLAG_EXT_FLAT_KB3;
    if (!tt_poke_copy(stream, &snap, sizeof(snap))) {
        tt_heap_free(flat);
        return ST_ACCESS_VIOLATION_KB3;
    }
    stm_free_chunks(old_head);
    if (old_flat) tt_heap_free_checked(old_flat);
    return ST_OK_KB3;
}

static WINAPI NTSTATUS tt_StmReduceSize(STM_STREAM_KB3 *stream, ULONG new_size)
{
    SaveLastError save_le;
    NTSTATUS st = 0;
    STM_STREAM_KB3 snap = {};
    if (!stm_validate(stream, &snap, &st)) return st;
    if (new_size > snap.TotalSize) return ST_INVALID_PARAM_KB3;
    if (new_size == snap.TotalSize) return ST_OK_KB3;

    if (!snap.Head) {
        snap.TotalSize = new_size;
        return tt_poke_copy(stream, &snap, sizeof(snap)) ? ST_OK_KB3 : ST_ACCESS_VIOLATION_KB3;
    }

    ULONG keep = new_size;
    STM_CHUNK_KB3 *cur = snap.Head;
    STM_CHUNK_KB3 *new_tail = nullptr;
    STM_CHUNK_KB3 *to_free = nullptr;
    STM_CHUNK_KB3 *trimmed_chunk = nullptr;
    STM_CHUNK_KB3 trimmed_orig = {};
    std::unordered_set<const void *> seen;
    while (cur) {
        if (seen.count(cur)) return ST_INVALID_PARAM_KB3;
        if (!tt::try_hash_insert_probe(seen)) return ST_INSUFFICIENT_RES_KB3;
        seen.insert(cur);
        STM_CHUNK_KB3 hdr = {};
        if (!tt_probe_read(cur, sizeof(hdr)) || !tt_peek_copy(&hdr, cur, sizeof(hdr))) return ST_ACCESS_VIOLATION_KB3;
        if (keep == 0) {
            to_free = cur;
            break;
        }
        if (hdr.Used >= keep) {
            if (!tt_probe_write(cur, sizeof(STM_CHUNK_KB3))) return ST_ACCESS_VIOLATION_KB3;
            trimmed_chunk = cur;
            trimmed_orig = hdr;
            if (!tt_poke(&cur->Used, keep) || !tt_poke(&cur->Next, (STM_CHUNK_KB3 *)nullptr)) {
                (void)tt_poke(&cur->Used, hdr.Used);
                (void)tt_poke(&cur->Next, hdr.Next);
                return ST_ACCESS_VIOLATION_KB3;
            }
            to_free = hdr.Next;
            new_tail = cur;
            keep = 0;
            break;
        }
        keep -= hdr.Used;
        new_tail = cur;
        cur = hdr.Next;
    }
    if (!new_tail) {
        snap.Head = snap.Tail = nullptr;
    } else {
        snap.Tail = new_tail;
    }
    snap.TotalSize = new_size;
    if (!tt_poke_copy(stream, &snap, sizeof(snap))) {
        if (trimmed_chunk) {
            (void)tt_poke(&trimmed_chunk->Used, trimmed_orig.Used);
            (void)tt_poke(&trimmed_chunk->Next, trimmed_orig.Next);
        }
        return ST_ACCESS_VIOLATION_KB3;
    }
    stm_free_chunks(to_free);
    return ST_OK_KB3;
}

static WINAPI NTSTATUS tt_StmAlignSize(STM_STREAM_KB3 *stream)
{
    SaveLastError save_le;
    NTSTATUS st = 0;
    STM_STREAM_KB3 snap = {};
    if (!stm_validate(stream, &snap, &st)) return st;
    ULONG rem = snap.TotalSize & 7u;
    if (rem == 0) return ST_OK_KB3;
    ULONG pad = 8u - rem;
    void *p = stm_reserve_impl(stream, snap, pad, 1u, &st);
    if (!p) return st;
    if (!tt_poke_zero(p, pad)) return ST_ACCESS_VIOLATION_KB3;
    return ST_OK_KB3;
}

/* =========================================================================
 * GROUP 4: Quirks — AppCompat Feature Flags (8 exports)
 * ========================================================================= */

static WINAPI LONG tt_QuirkGetData(ULONG quirk_id, void *out_data)
{
    SaveLastError save_le;
    (void)quirk_id;
    if (!out_data) return (LONG)ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_write_val((DWORD *)out_data, (DWORD)0))
        return (LONG)ERR_NOACCESS_KB3;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_QuirkGetData2(const void *quirk_desc, void *out_data)
{
    SaveLastError save_le;
    if (!quirk_desc || !out_data) return (LONG)ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_read(quirk_desc, sizeof(DWORD))) return (LONG)ERR_NOACCESS_KB3;
    if (!tt_probe_write_val((DWORD *)out_data, (DWORD)0))
        return (LONG)ERR_NOACCESS_KB3;
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_QuirkIsEnabled2(ULONG_PTR quirk_id, const void *context, BOOL *enabled_out)
{
    (void)quirk_id;
    if (context && !tt_probe_read(context, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    if (enabled_out) {
        if (!tt_probe_write_val(enabled_out, (BOOL)FALSE)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
    }
    return FALSE;
}

static WINAPI LONG tt_QuirkIsEnabledForProcess(HANDLE process, ULONG_PTR quirk_id, BOOL *enabled)
{
    SaveLastError save_le;
    (void)quirk_id;
    if (!enabled) return (LONG)ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_write(enabled, sizeof(BOOL))) return (LONG)ERR_NOACCESS_KB3;
    if (process && process != (HANDLE)(intptr_t)-1) {
        tt_object *o = tt_handle_get(process, TT_OBJ_PROCESS);
        if (!o) return (LONG)ERR_INVALID_HANDLE_KB3;
        tt_object_release(o);
    }
    if (!tt_probe_write_val(enabled, (BOOL)FALSE)) return (LONG)ERR_NOACCESS_KB3;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_QuirkIsEnabledForPackage(const WCHAR *pkg_full_name, ULONG_PTR quirk_id,
                                               ULONG flags, BOOL *enabled)
{
    SaveLastError save_le;
    (void)quirk_id; (void)flags;
    if (!enabled) return (LONG)ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_write(enabled, sizeof(BOOL))) return (LONG)ERR_NOACCESS_KB3;
    std::u16string pfn;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(pkg_full_name, pfn, SIZE_MAX, &err) || pfn.empty())
        return (LONG)(err ? err : ERR_INVALID_PARAMETER_KB3);
    BOOL no = FALSE;
    if (!tt_poke_copy(enabled, &no, sizeof(no))) return (LONG)ERR_NOACCESS_KB3;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_QuirkIsEnabledForPackage2(HANDLE user_token, const WCHAR *pkg_full_name,
                                                const WCHAR *app_name, ULONG_PTR quirk_id,
                                                ULONG flags, BOOL *enabled)
{
    SaveLastError save_le;
    (void)user_token; (void)quirk_id; (void)flags;
    if (!enabled) return (LONG)ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_write(enabled, sizeof(BOOL))) return (LONG)ERR_NOACCESS_KB3;
    std::u16string pfn;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(pkg_full_name, pfn, SIZE_MAX, &err) || pfn.empty())
        return (LONG)(err ? err : ERR_INVALID_PARAMETER_KB3);
    if (app_name) {
        std::u16string an;
        if (!tt_probe_copy_wstr_err(app_name, an, SIZE_MAX, &err)) return (LONG)err;
    }
    BOOL no = FALSE;
    if (!tt_poke_copy(enabled, &no, sizeof(no))) return (LONG)ERR_NOACCESS_KB3;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_QuirkIsEnabledForPackage3(HANDLE user_token, const WCHAR *pkg_full_name,
                                                ULONG_PTR quirk_id, ULONG flags, BOOL *enabled)
{
    SaveLastError save_le;
    (void)user_token; (void)quirk_id; (void)flags;
    if (!enabled) return (LONG)ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_write(enabled, sizeof(BOOL))) return (LONG)ERR_NOACCESS_KB3;
    std::u16string pfn;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(pkg_full_name, pfn, SIZE_MAX, &err) || pfn.empty())
        return (LONG)(err ? err : ERR_INVALID_PARAMETER_KB3);
    BOOL no = FALSE;
    if (!tt_poke_copy(enabled, &no, sizeof(no))) return (LONG)ERR_NOACCESS_KB3;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_QuirkIsEnabledForPackage4(HANDLE user_token, const WCHAR *pkg_full_name,
                                                const void *quirk_info, ULONG flags, BOOL *enabled)
{
    SaveLastError save_le;
    (void)user_token; (void)flags;
    if (!enabled) return (LONG)ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_write(enabled, sizeof(BOOL))) return (LONG)ERR_NOACCESS_KB3;
    std::u16string pfn;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(pkg_full_name, pfn, SIZE_MAX, &err) || pfn.empty())
        return (LONG)(err ? err : ERR_INVALID_PARAMETER_KB3);
    if (quirk_info && !tt_probe_read(quirk_info, sizeof(DWORD)))
        return (LONG)ERR_NOACCESS_KB3;
    BOOL no = FALSE;
    if (!tt_poke_copy(enabled, &no, sizeof(no))) return (LONG)ERR_NOACCESS_KB3;
    return ERROR_SUCCESS;
}

/* =========================================================================
 * GROUP 5: Group Policy Internal (22 exports, userenv.h / gpapi ABI)
 * ========================================================================= */

struct GROUP_POLICY_OBJECTA_KB3 {
    DWORD  dwOptions;
    DWORD  dwVersion;
    char  *lpDSPath;
    char  *lpFileSysPath;
    char  *lpDisplayName;
    char   szGPOName[50];
    DWORD  GPOLink;
    intptr_t lParam;
    GROUP_POLICY_OBJECTA_KB3 *pNext;
    GROUP_POLICY_OBJECTA_KB3 *pPrev;
    char  *lpExtensions;
    intptr_t lParam2;
    char  *lpLink;
};

struct GROUP_POLICY_OBJECTW_KB3 {
    DWORD  dwOptions;
    DWORD  dwVersion;
    WCHAR *lpDSPath;
    WCHAR *lpFileSysPath;
    WCHAR *lpDisplayName;
    WCHAR  szGPOName[50];
    DWORD  GPOLink;
    intptr_t lParam;
    GROUP_POLICY_OBJECTW_KB3 *pNext;
    GROUP_POLICY_OBJECTW_KB3 *pPrev;
    WCHAR *lpExtensions;
    intptr_t lParam2;
    WCHAR *lpLink;
};

struct POLICY_REFRESH_INFO_KB3 {
    DWORD Reason;
    DWORD Mode;
};

struct GpCritSecSlot {
    bool active = false;
    uint16_t gen = 0;
    bool machine = false;
    uint64_t owner_serial = 0;
};

struct GpNotifyEntry {
    HANDLE ev = nullptr;
    tt_object *obj = nullptr; /* retained refcount prevents tt_object address recycling / ABA */
    bool machine = false;
};

static pthread_mutex_t g_gp_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_gp_cs_cv = PTHREAD_COND_INITIALIZER;
static uint64_t g_gp_owner[2] = { 0, 0 }; /* [0] = user, [1] = machine */
static pid_t g_gp_owner_tid[2] = { 0, 0 };
static uint32_t g_gp_depth[2] = { 0, 0 };
static std::vector<GpCritSecSlot> g_gp_critsecs;
static std::vector<uint32_t> g_gp_critsecs_free;
static std::vector<GpNotifyEntry> g_gp_notifies;
static std::unordered_map<std::u16string, bool> g_gp_force_sync;

static void signal_gp_events(bool machine)
{
    std::vector<tt_object *> to_signal;
    std::vector<tt_object *> to_release;
    {
        tt::SysvScopedLock lk(g_gp_mu);
        for (auto it = g_gp_notifies.begin(); it != g_gp_notifies.end(); ) {
            if (!tt::try_vec_grow(to_signal, to_signal.size() + 1u) ||
                !tt::try_vec_grow(to_release, to_release.size() + 2u))
                break;
            tt_object *live = tt_handle_get(it->ev, TT_OBJ_EVENT);
            if (live != it->obj) {
                if (live) to_release.push_back(live);
                if (it->obj) to_release.push_back(it->obj);
                it = g_gp_notifies.erase(it);
                continue;
            }
            if (it->machine == machine) {
                to_signal.push_back(live);
            } else {
                to_release.push_back(live);
            }
            ++it;
        }
    }
    for (tt_object *o : to_signal) {
        tt_event_set(o);
        tt_object_release(o);
    }
    for (tt_object *o : to_release) {
        tt_object_release(o);
    }
}

static WINAPI DWORD tt_AreThereVisibleLogoffScriptsInternal(BOOL *visible)
{
    SaveLastError save_le;
    if (!visible) return ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_write_val(visible, (BOOL)FALSE))
        return ERR_NOACCESS_KB3;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_AreThereVisibleShutdownScriptsInternal(BOOL *visible)
{
    SaveLastError save_le;
    if (!visible) return ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_write_val(visible, (BOOL)FALSE))
        return ERR_NOACCESS_KB3;
    return ERROR_SUCCESS;
}

static WINAPI HANDLE tt_EnterCriticalPolicySectionInternal(BOOL machine)
{
    uint64_t me = tt_issuer();
    if (me == 0) me = 1;
    pid_t my_tid = tt_thread_has_teb() ? tt_current()->tid : (pid_t)syscall(SYS_gettid);
    int idx = machine ? 1 : 0;
    tt::SysvScopedLock lk(g_gp_mu);
    while (!(g_gp_depth[idx] == 0 || g_gp_owner[idx] == me)) {
        if (g_gp_owner_tid[idx] > 0 && tt_thread_tid_stopped(g_gp_owner_tid[idx], false)) {
            g_gp_depth[idx] = 0;
            g_gp_owner[idx] = 0;
            g_gp_owner_tid[idx] = 0;
            break;
        }
        if (tt_process_only_exiter()) {
            tt_set_last_error(ERR_TIMEOUT_KB3);
            return nullptr;
        }
        tt_cond_wait_look(&g_gp_cs_cv, &g_gp_mu);
    }
    uint32_t slot = 0;
    uint16_t gen = 0;
    if (!alloc_slot_locked(g_gp_critsecs, g_gp_critsecs_free, slot, gen)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    g_gp_owner[idx] = me;
    g_gp_owner_tid[idx] = my_tid;
    g_gp_depth[idx]++;
    g_gp_critsecs[slot].machine = (machine != FALSE);
    g_gp_critsecs[slot].owner_serial = me;
    return encode_handle(TAG_GP_CRITSEC_KB3, gen, slot);
}

static WINAPI BOOL tt_LeaveCriticalPolicySectionInternal(HANDLE section)
{
    uint64_t me = tt_issuer();
    if (me == 0) me = 1;
    bool notify = false;
    {
        tt::SysvScopedLock lk(g_gp_mu);
        auto *slot = lookup_slot_locked(g_gp_critsecs, section, TAG_GP_CRITSEC_KB3);
        if (!slot) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        int idx = slot->machine ? 1 : 0;
        if (slot->owner_serial != me || g_gp_depth[idx] == 0 || g_gp_owner[idx] != me) {
            tt_set_last_error(ERR_NOT_OWNER_KB3);
            return FALSE;
        }
        g_gp_depth[idx]--;
        if (g_gp_depth[idx] == 0) {
            g_gp_owner[idx] = 0;
            g_gp_owner_tid[idx] = 0;
            notify = true;
        }
        free_slot_locked(g_gp_critsecs, g_gp_critsecs_free, slot);
        slot->owner_serial = 0;
    }
    if (notify) pthread_cond_broadcast(&g_gp_cs_cv);
    return TRUE;
}

static WINAPI DWORD tt_ForceSyncFgPolicyInternal(const WCHAR *user_sid)
{
    SaveLastError save_le;
    std::u16string key = u"MACHINE";
    if (user_sid) {
        DWORD err = 0;
        if (!tt_probe_copy_wstr_err(user_sid, key, SIZE_MAX, &err)) return err;
        if (key.empty()) key = u"MACHINE";
        else for (char16_t &c : key) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    }
    tt::SysvScopedLock lk(g_gp_mu);
    auto it = g_gp_force_sync.find(key);
    if (it != g_gp_force_sync.end()) {
        it->second = true;
    } else {
        if (!tt::try_hash_insert_probe(g_gp_force_sync))
            return ERROR_NOT_ENOUGH_MEMORY;
        g_gp_force_sync.emplace(std::move(key), true);
    }
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_FreeGPOListInternalA(void *gpo_list)
{
    if (!gpo_list) return TRUE;
    std::unordered_set<const void *> seen;
    GROUP_POLICY_OBJECTA_KB3 *cur = (GROUP_POLICY_OBJECTA_KB3 *)gpo_list;
    while (cur && seen.insert(cur).second) {
        GROUP_POLICY_OBJECTA_KB3 node = {};
        if (!tt_probe_read_val(cur, &node)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
        if (node.lpDSPath)      tt_heap_free_checked(node.lpDSPath);
        if (node.lpFileSysPath) tt_heap_free_checked(node.lpFileSysPath);
        if (node.lpDisplayName) tt_heap_free_checked(node.lpDisplayName);
        if (node.lpExtensions)  tt_heap_free_checked(node.lpExtensions);
        if (node.lpLink)        tt_heap_free_checked(node.lpLink);
        tt_heap_free_checked(cur);
        cur = node.pNext;
    }
    return TRUE;
}

static WINAPI BOOL tt_FreeGPOListInternalW(void *gpo_list)
{
    if (!gpo_list) return TRUE;
    std::unordered_set<const void *> seen;
    GROUP_POLICY_OBJECTW_KB3 *cur = (GROUP_POLICY_OBJECTW_KB3 *)gpo_list;
    while (cur && seen.insert(cur).second) {
        GROUP_POLICY_OBJECTW_KB3 node = {};
        if (!tt_probe_read_val(cur, &node)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
        if (node.lpDSPath)      tt_heap_free_checked(node.lpDSPath);
        if (node.lpFileSysPath) tt_heap_free_checked(node.lpFileSysPath);
        if (node.lpDisplayName) tt_heap_free_checked(node.lpDisplayName);
        if (node.lpExtensions)  tt_heap_free_checked(node.lpExtensions);
        if (node.lpLink)        tt_heap_free_checked(node.lpLink);
        tt_heap_free_checked(cur);
        cur = node.pNext;
    }
    return TRUE;
}

static WINAPI DWORD tt_GenerateGPNotificationInternal(BOOL machine, const WCHAR *mgmt_product,
                                                      DWORD mgmt_options)
{
    SaveLastError save_le;
    (void)mgmt_options;
    if (mgmt_product) {
        std::u16string mp;
        DWORD err = 0;
        if (!tt_probe_copy_wstr_err(mgmt_product, mp, SIZE_MAX, &err)) return err;
    }
    signal_gp_events(machine != FALSE);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetAppliedGPOListInternalA(DWORD flags, const char *machine_name,
                                                  void *sid_user, const GUID *guid_ext,
                                                  void **gpo_list)
{
    SaveLastError save_le;
    (void)flags;
    if (!guid_ext || !gpo_list) return ERR_INVALID_PARAMETER_KB3;
    GUID gid = {};
    if (!tt_probe_read_val(guid_ext, &gid)) return ERR_NOACCESS_KB3;
    if (!tt_probe_write(gpo_list, sizeof(void *))) return ERR_NOACCESS_KB3;
    if (machine_name) {
        std::string mn;
        DWORD err = 0;
        if (!tt_probe_copy_astr_err(machine_name, mn, SIZE_MAX, &err)) return err;
    }
    if (sid_user) {
        std::u16string sid_str;
        DWORD err = 0;
        if (!tt_sid_probe_to_u16(sid_user, sid_str, &err)) return err;
    }
    void *zero = nullptr;
    memcpy(gpo_list, &zero, sizeof(zero));
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetAppliedGPOListInternalW(DWORD flags, const WCHAR *machine_name,
                                                  void *sid_user, const GUID *guid_ext,
                                                  void **gpo_list)
{
    SaveLastError save_le;
    (void)flags;
    if (!guid_ext || !gpo_list) return ERR_INVALID_PARAMETER_KB3;
    GUID gid = {};
    if (!tt_probe_read_val(guid_ext, &gid)) return ERR_NOACCESS_KB3;
    if (!tt_probe_write(gpo_list, sizeof(void *))) return ERR_NOACCESS_KB3;
    if (machine_name) {
        std::u16string mn;
        DWORD err = 0;
        if (!tt_probe_copy_wstr_err(machine_name, mn, SIZE_MAX, &err)) return err;
    }
    if (sid_user) {
        std::u16string sid_str;
        DWORD err = 0;
        if (!tt_sid_probe_to_u16(sid_user, sid_str, &err)) return err;
    }
    void *zero = nullptr;
    memcpy(gpo_list, &zero, sizeof(zero));
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_GetGPOListInternalA(HANDLE token, const char *name, const char *host_name,
                                          const char *computer_name, DWORD flags, void **gpo_list)
{
    (void)token; (void)flags;
    if (!gpo_list) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    NTSTATUS gpst = 0;
    if (!tt_probe_write_range(gpo_list, sizeof(void *), &gpst)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    memset(gpo_list, 0, sizeof(void *));
    DWORD err = 0;
    std::string tmp;
    if (name && !tt_probe_copy_astr_err(name, tmp, SIZE_MAX, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (host_name && !tt_probe_copy_astr_err(host_name, tmp, SIZE_MAX, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (computer_name && !tt_probe_copy_astr_err(computer_name, tmp, SIZE_MAX, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    void *zero = nullptr;
    memcpy(gpo_list, &zero, sizeof(zero));
    return TRUE;
}

static WINAPI BOOL tt_GetGPOListInternalW(HANDLE token, const WCHAR *name, const WCHAR *host_name,
                                          const WCHAR *computer_name, DWORD flags, void **gpo_list)
{
    (void)token; (void)flags;
    if (!gpo_list) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    NTSTATUS gpst = 0;
    if (!tt_probe_write_range(gpo_list, sizeof(void *), &gpst)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    memset(gpo_list, 0, sizeof(void *));
    DWORD err = 0;
    std::u16string tmp;
    if (name && !tt_probe_copy_wstr_err(name, tmp, SIZE_MAX, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (host_name && !tt_probe_copy_wstr_err(host_name, tmp, SIZE_MAX, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (computer_name && !tt_probe_copy_wstr_err(computer_name, tmp, SIZE_MAX, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    void *zero = nullptr;
    memcpy(gpo_list, &zero, sizeof(zero));
    return TRUE;
}

static WINAPI DWORD tt_GetNextFgPolicyRefreshInfoInternal(const WCHAR *user_sid, void *info)
{
    SaveLastError save_le;
    if (!info) return ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_write(info, sizeof(POLICY_REFRESH_INFO_KB3))) return ERR_NOACCESS_KB3;
    std::u16string key = u"MACHINE";
    if (user_sid) {
        DWORD err = 0;
        if (!tt_probe_copy_wstr_err(user_sid, key, SIZE_MAX, &err)) return err;
        if (key.empty()) key = u"MACHINE";
        else for (char16_t &c : key) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    }
    bool forced = false;
    {
        tt::SysvScopedLock lk(g_gp_mu);
        auto it = g_gp_force_sync.find(key);
        if (it != g_gp_force_sync.end()) forced = it->second;
    }
    POLICY_REFRESH_INFO_KB3 out = {};
    out.Reason = forced ? 4u /* GPReasonSyncForced */ : 0u;
    out.Mode   = forced ? 1u /* GPModeSyncForeground */ : 0u;
    memcpy(info, &out, sizeof(out));
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetPreviousFgPolicyRefreshInfoInternal(const WCHAR *user_sid, void *info)
{
    SaveLastError save_le;
    if (!info) return ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_write(info, sizeof(POLICY_REFRESH_INFO_KB3))) return ERR_NOACCESS_KB3;
    if (user_sid) {
        std::u16string tmp;
        DWORD err = 0;
        if (!tt_probe_copy_wstr_err(user_sid, tmp, SIZE_MAX, &err)) return err;
    }
    POLICY_REFRESH_INFO_KB3 out = { 0u, 0u };
    memcpy(info, &out, sizeof(out));
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_HasPolicyForegroundProcessingCompletedInternal(BOOL machine, HANDLE user_token,
                                                                       const WCHAR *user_sid,
                                                                       BOOL *completed, DWORD *status)
{
    SaveLastError save_le;
    (void)machine; (void)user_token;
    if (!completed) return ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_write(completed, sizeof(BOOL))) return ERR_NOACCESS_KB3;
    if (status && !tt_probe_write(status, sizeof(DWORD))) return ERR_NOACCESS_KB3;
    if (user_sid) {
        std::u16string tmp;
        DWORD err = 0;
        if (!tt_probe_copy_wstr_err(user_sid, tmp, SIZE_MAX, &err)) return err;
    }
    BOOL yes = TRUE;
    memcpy(completed, &yes, sizeof(yes));
    if (status) {
        DWORD ok = ERROR_SUCCESS;
        memcpy(status, &ok, sizeof(ok));
    }
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_IsSyncForegroundPolicyRefresh(HANDLE user_token, BOOL machine, DWORD flags)
{
    (void)user_token; (void)flags;
    tt::SysvScopedLock lk(g_gp_mu);
    if (machine) {
        auto it = g_gp_force_sync.find(u"MACHINE");
        return (it != g_gp_force_sync.end() && it->second) ? TRUE : FALSE;
    }
    return FALSE;
}

static WINAPI BOOL tt_RefreshPolicyInternal(BOOL machine)
{
    signal_gp_events(machine != FALSE);
    return TRUE;
}

static WINAPI BOOL tt_RefreshPolicyExInternal(BOOL machine, DWORD options)
{
    (void)options;
    signal_gp_events(machine != FALSE);
    return TRUE;
}

static WINAPI BOOL tt_RegisterGPNotificationInternal(HANDLE event_handle, BOOL machine)
{
    tt_object *o = tt_handle_get(event_handle, TT_OBJ_EVENT);
    if (!o) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }

    std::vector<tt_object *> to_release;
    {
        tt::SysvScopedLock lk(g_gp_mu);
        if (!tt::try_vec_grow(to_release, g_gp_notifies.size() + 1u) ||
            !tt::try_vec_grow(g_gp_notifies, g_gp_notifies.size() + 1u)) {
            lk.unlock();
            tt_object_release(o);
            tt_set_last_error(ERR_OUTOFMEMORY_KB3);
            return FALSE;
        }
        bool updated = false;
        for (auto it = g_gp_notifies.begin(); it != g_gp_notifies.end(); ) {
            if (it->ev == event_handle) {
                if (it->obj == o) {
                    it->machine = (machine != FALSE);
                    to_release.push_back(o);
                    updated = true;
                    break;
                }
                /* Handle index was closed and recycled for a new event: prune stale entry */
                if (it->obj) to_release.push_back(it->obj);
                it = g_gp_notifies.erase(it);
                continue;
            }
            ++it;
        }
        if (!updated) {
            g_gp_notifies.push_back({ event_handle, o, machine != FALSE });
        }
    }
    for (tt_object *r : to_release) tt_object_release(r);
    return TRUE;
}

static WINAPI BOOL tt_UnregisterGPNotificationInternal(HANDLE event_handle)
{
    tt_object *cur = tt_handle_get(event_handle, TT_OBJ_EVENT);
    std::vector<tt_object *> to_release;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_gp_mu);
        if (!tt::try_vec_grow(to_release, g_gp_notifies.size())) {
            lk.unlock();
            if (cur) tt_object_release(cur);
            tt_set_last_error(ERR_OUTOFMEMORY_KB3);
            return FALSE;
        }
        for (auto it = g_gp_notifies.begin(); it != g_gp_notifies.end(); ) {
            if (it->ev == event_handle) {
                if (cur != nullptr && it->obj == cur) {
                    if (it->obj) to_release.push_back(it->obj);
                    g_gp_notifies.erase(it);
                    found = true;
                    break;
                }
                /* Stale or ABA-recycled entry at this handle index: prune without matching */
                if (it->obj) to_release.push_back(it->obj);
                it = g_gp_notifies.erase(it);
                continue;
            }
            ++it;
        }
    }
    if (cur) tt_object_release(cur);
    for (tt_object *r : to_release) tt_object_release(r);
    if (!found) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_WaitForMachinePolicyForegroundProcessingInternal(void)
{
    SaveLastError save_le;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_WaitForUserPolicyForegroundProcessingInternal(void)
{
    SaveLastError save_le;
    return ERROR_SUCCESS;
}

} // namespace

TT_EXPORTS("kernelbase", kernelbase_state_ext,
    /* 1. State Repository & Roaming (52) */
    TT_X(AcquireStateLock),
    TT_X(CheckIfStateChangeNotificationExists),
    TT_X(CloseState),
    TT_X(CloseStateAtom),
    TT_X(CloseStateChangeNotification),
    TT_X(CloseStateContainer),
    TT_X(CloseStateLock),
    TT_X(CommitStateAtom),
    TT_X(CreateStateAtom),
    TT_X(CreateStateChangeNotification),
    TT_X(CreateStateContainer),
    TT_X(CreateStateLock),
    TT_X(CreateStateSubcontainer),
    TT_X(DeleteStateAtomValue),
    TT_X(DeleteStateContainer),
    TT_X(DeleteStateContainerValue),
    TT_X(DuplicateStateContainerHandle),
    TT_X(EnumerateStateAtomValues),
    TT_X(EnumerateStateContainerItems),
    TT_X(GetRoamingLastObservedChangeTime),
    TT_X(GetStateContainerDepth),
    TT_X(GetStateFolder),
    TT_X(GetStateRootFolder),
    TT_X(GetStateRootFolderBase),
    TT_X(GetStateSettingsFolder),
    TT_X(GetStateVersion),
    TT_X(GetSystemStateRootFolder),
    TT_X(OpenState),
    TT_X(OpenStateAtom),
    TT_X(OpenStateExplicit),
    TT_X(OpenStateExplicitForUserSid),
    TT_X(OpenStateExplicitForUserSidString),
    TT_X(OverrideRoamingDataModificationTimesInRange),
    TT_X(PublishStateChangeNotification),
    TT_X(QueryStateAtomValueInfo),
    TT_X(QueryStateContainerCreatedNew),
    TT_X(QueryStateContainerItemInfo),
    TT_X(ReadStateAtomValue),
    TT_X(ReadStateContainerValue),
    TT_X(RegisterStateChangeNotification),
    TT_X(RegisterStateLock),
    TT_X(ReleaseStateLock),
    TT_X(ResetState),
    TT_X(SaveStateRootFolderPath),
    TT_X(SetRoamingLastObservedChangeTime),
    TT_X(SetStateVersion),
    TT_X(SubscribeStateChangeNotification),
    TT_X(UnregisterStateChangeNotification),
    TT_X(UnregisterStateLock),
    TT_X(UnsubscribeStateChangeNotification),
    TT_X(WriteStateAtomValue),
    TT_X(WriteStateContainerValue),
    /* 2. Bem (5) */
    TT_X(BemCopyReference),
    TT_X(BemCreateContractFrom),
    TT_X(BemCreateReference),
    TT_X(BemFreeContract),
    TT_X(BemFreeReference),
    /* 3. Stm (8) */
    TT_X(StmAlignSize),
    TT_X(StmAllocateFlat),
    TT_X(StmCoalesceChunks),
    TT_X(StmDeinitialize),
    TT_X(StmInitialize),
    TT_X(StmReduceSize),
    TT_X(StmReserve),
    TT_X(StmWrite),
    /* 4. Quirks (8) */
    TT_X(QuirkGetData),
    TT_X(QuirkGetData2),
    TT_X(QuirkIsEnabled2),
    TT_X(QuirkIsEnabledForPackage),
    TT_X(QuirkIsEnabledForPackage2),
    TT_X(QuirkIsEnabledForPackage3),
    TT_X(QuirkIsEnabledForPackage4),
    TT_X(QuirkIsEnabledForProcess),
    /* 5. Group Policy Internal (22) */
    TT_X(AreThereVisibleLogoffScriptsInternal),
    TT_X(AreThereVisibleShutdownScriptsInternal),
    TT_X(EnterCriticalPolicySectionInternal),
    TT_X(ForceSyncFgPolicyInternal),
    TT_X(FreeGPOListInternalA),
    TT_X(FreeGPOListInternalW),
    TT_X(GenerateGPNotificationInternal),
    TT_X(GetAppliedGPOListInternalA),
    TT_X(GetAppliedGPOListInternalW),
    TT_X(GetGPOListInternalA),
    TT_X(GetGPOListInternalW),
    TT_X(GetNextFgPolicyRefreshInfoInternal),
    TT_X(GetPreviousFgPolicyRefreshInfoInternal),
    TT_X(HasPolicyForegroundProcessingCompletedInternal),
    TT_X(IsSyncForegroundPolicyRefresh),
    TT_X(LeaveCriticalPolicySectionInternal),
    TT_X(RefreshPolicyExInternal),
    TT_X(RefreshPolicyInternal),
    TT_X(RegisterGPNotificationInternal),
    TT_X(UnregisterGPNotificationInternal),
    TT_X(WaitForMachinePolicyForegroundProcessingInternal),
    TT_X(WaitForUserPolicyForegroundProcessingInternal)
)

/* ==========================================================================
 * Wave 705: Windows Server 2025 (10.0.26100) kernelbase-only additions (47):
 *   - Persisted Registry / File Location & Fallback (9)
 *   - Test* Win10/11 Test Tracking APIs (8)
 *   - WIL Failure Watcher (5)
 *   - __FC_* Feature Configuration (5)
 *   - Feature Toggle / Usage / WDAG / DevDrive / Gaming / Init / WER / Data (20)
 * ========================================================================== */
namespace {

using HRESULT_W705 = LONG;

static bool st_read_wstr_w705(const WCHAR *s, std::u16string &out)
{
    return tt_peek_guest_wstr(s, out);
}

static bool st_copy_wstr_out(const std::u16string &src, WCHAR *buf, DWORD cchBuf, DWORD *pNeedBytes, bool bytes_mode)
{
    size_t need_cch_sz = src.size() + 1u;
    size_t need_bytes_sz = 0;
    if (need_cch_sz > UINT32_MAX || !tt::checked_mul(need_cch_sz, sizeof(WCHAR), &need_bytes_sz) || need_bytes_sz > UINT32_MAX)
        return false;
    DWORD need_cch = (DWORD)need_cch_sz;
    DWORD need_bytes = (DWORD)need_bytes_sz;
    if (pNeedBytes) {
        DWORD need_out = bytes_mode ? need_bytes : need_cch;
        (void)tt_poke(pNeedBytes, need_out);
    }
    DWORD cap_cch = bytes_mode ? (cchBuf / (DWORD)sizeof(WCHAR)) : cchBuf;
    if (!buf || cap_cch < need_cch) return false;
    return tt_poke_copy(buf, src.c_str(), need_bytes);
}

/* ---- 1. Persisted Registry / File Location (9) ---- */
static bool persisted_reg_path(const std::u16string &id, const std::u16string &defPath, std::u16string &out)
{
    out.clear();
    if (!defPath.empty()) {
        if (!tt::try_str_reserve(out, defPath.size())) return false;
        out.assign(defPath);
        return true;
    }
    static constexpr char16_t kPfx[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\State\\";
    constexpr size_t kPfxLen = (sizeof(kPfx) / sizeof(kPfx[0])) - 1;
    size_t need = 0;
    if (!tt::checked_add(kPfxLen, id.size(), &need) || !tt::try_str_reserve(out, need)) return false;
    out.assign(kPfx, kPfxLen);
    out.append(id);
    return true;
}

static bool persisted_reg_subpath(const std::u16string &id, const std::u16string &sub, std::u16string &out)
{
    if (!persisted_reg_path(id, u"", out)) return false;
    if (!sub.empty()) {
        size_t need = 0;
        if (!tt::checked_add(out.size(), (size_t)1u, &need) ||
            !tt::checked_add(need, sub.size(), &need) ||
            !tt::try_str_reserve(out, need)) {
            out.clear();
            return false;
        }
        out.push_back(u'\\');
        out.append(sub);
    }
    return true;
}

static WINAPI DWORD tt_GetPersistedRegistryLocationW(const WCHAR *stateId, const WCHAR *defaultRegPath,
                                                     WCHAR *outBuf, DWORD outBufBytes, DWORD *pBytesNeeded)
{
    std::u16string id, defp, res;
    if (!st_read_wstr_w705(stateId, id) || id.empty()) return ERROR_INVALID_PARAMETER;
    if (defaultRegPath && !st_read_wstr_w705(defaultRegPath, defp)) return ERROR_INVALID_PARAMETER;
    if (!persisted_reg_path(id, defp, res)) return ERROR_NOT_ENOUGH_MEMORY;
    if (!st_copy_wstr_out(res, outBuf, outBufBytes, pBytesNeeded, true)) return ERROR_MORE_DATA;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetPersistedFileLocationW(const WCHAR *stateId, const WCHAR *defaultPath,
                                                 WCHAR *outBuf, DWORD outBufCch, DWORD *pCchNeeded)
{
    std::u16string id, defp, res;
    if (!st_read_wstr_w705(stateId, id) || id.empty()) return ERROR_INVALID_PARAMETER;
    if (defaultPath && !st_read_wstr_w705(defaultPath, defp)) return ERROR_INVALID_PARAMETER;
    if (!defp.empty()) {
        res = std::move(defp);
    } else {
        static constexpr char16_t kPfx[] = u"C:\\ProgramData\\";
        constexpr size_t kPfxLen = (sizeof(kPfx) / sizeof(kPfx[0])) - 1;
        size_t need = 0;
        if (!tt::checked_add(kPfxLen, id.size(), &need) || !tt::try_str_reserve(res, need))
            return ERROR_NOT_ENOUGH_MEMORY;
        res.assign(kPfx, kPfxLen);
        res.append(id);
    }
    if (!st_copy_wstr_out(res, outBuf, outBufCch, pCchNeeded, false)) return ERROR_INSUFFICIENT_BUFFER;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetPersistedRegistryValueW(const WCHAR *stateId,
                                                  const WCHAR *subKey, const WCHAR *value, DWORD flags,
                                                  DWORD *pType, void *pvData, DWORD cbData, DWORD *pcbData)
{
    std::u16string id, sub, val, full;
    if (!st_read_wstr_w705(stateId, id) || id.empty()) return ERROR_INVALID_PARAMETER;
    if (subKey && !st_read_wstr_w705(subKey, sub)) return ERROR_INVALID_PARAMETER;
    if (value && !st_read_wstr_w705(value, val)) return ERROR_INVALID_PARAMETER;
    if (!persisted_reg_subpath(id, sub, full)) return ERROR_NOT_ENOUGH_MEMORY;
    static void *s_;
    auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *))
        tt_cached_builtin(&s_, "advapi32", "RegGetValueW");
    if (!fn) return ERROR_FILE_NOT_FOUND;
    DWORD sz = cbData;
    LONG r = fn((HANDLE)(uintptr_t)0x80000002u /* HKEY_LOCAL_MACHINE */, (const WCHAR *)full.c_str(),
                value, flags ? flags : 0xFFFFu /* RRF_RT_ANY */, pType, pvData, &sz);
    if (pcbData) (void)tt_poke(pcbData, sz);
    return (DWORD)r;
}

static DWORD set_persisted_reg_value_impl(const WCHAR *stateId, const WCHAR *subKey, const WCHAR *value,
                                          DWORD type, const void *data, DWORD cbData, bool data_is_guest)
{
    std::u16string id, sub, val, full;
    if (!st_read_wstr_w705(stateId, id) || id.empty()) return ERROR_INVALID_PARAMETER;
    if (subKey && !st_read_wstr_w705(subKey, sub)) return ERROR_INVALID_PARAMETER;
    if (value && !st_read_wstr_w705(value, val)) return ERROR_INVALID_PARAMETER;
    if (data_is_guest && cbData > 0 && (!data || !tt_probe_read(data, cbData))) return ERROR_NOACCESS;
    if (!persisted_reg_subpath(id, sub, full)) return ERROR_NOT_ENOUGH_MEMORY;
    static void *ck_s_, *sv_s_, *cl_s_;
    auto pCK = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *))
        tt_cached_builtin(&ck_s_, "advapi32", "RegCreateKeyExW");
    auto pSV = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD))
        tt_cached_builtin(&sv_s_, "advapi32", "RegSetValueExW");
    auto pCL = (LONG (WINAPI *)(HANDLE))tt_cached_builtin(&cl_s_, "advapi32", "RegCloseKey");
    if (!pCK || !pSV || !pCL) return ERROR_CALL_NOT_IMPLEMENTED;
    HANDLE hk = nullptr;
    LONG r = pCK((HANDLE)(uintptr_t)0x80000002u, (const WCHAR *)full.c_str(), 0, nullptr, 0, 0x20006u, nullptr, &hk, nullptr);
    if (r != 0) return (DWORD)r;
    r = pSV(hk, value, 0, type, (const BYTE *)data, cbData);
    pCL(hk);
    return (DWORD)r;
}

static WINAPI DWORD tt_SetPersistedRegistryValue(const WCHAR *stateId,
                                                 const WCHAR *subKey, const WCHAR *value, DWORD type,
                                                 const void *data, DWORD cbData)
{
    return set_persisted_reg_value_impl(stateId, subKey, value, type, data, cbData, true);
}

static WINAPI DWORD tt_SetPersistedRegistryDWORD(const WCHAR *stateId,
                                                 const WCHAR *subKey, const WCHAR *value, DWORD dw)
{
    return set_persisted_reg_value_impl(stateId, subKey, value, 4 /* REG_DWORD */, &dw, sizeof(dw), false);
}

static WINAPI DWORD tt_SetPersistedRegistryBOOL(const WCHAR *stateId,
                                                const WCHAR *subKey, const WCHAR *value, BOOL b)
{
    DWORD dw = b ? 1u : 0u;
    return set_persisted_reg_value_impl(stateId, subKey, value, 4 /* REG_DWORD */, &dw, sizeof(dw), false);
}

static WINAPI DWORD tt_SetPersistedRegistryString(const WCHAR *stateId,
                                                  const WCHAR *subKey, const WCHAR *value, const WCHAR *str)
{
    std::u16string s;
    if (!st_read_wstr_w705(str, s)) return ERROR_INVALID_PARAMETER;
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &bytes) || bytes > UINT32_MAX)
        return ERROR_INVALID_PARAMETER;
    return set_persisted_reg_value_impl(stateId, subKey, value, 1 /* REG_SZ */,
                                        s.c_str(), (DWORD)bytes, false);
}

static WINAPI DWORD tt_DeletePersistedRegistryValue(const WCHAR *stateId,
                                                    const WCHAR *subKey, const WCHAR *value)
{
    std::u16string id, sub, val, full;
    if (!st_read_wstr_w705(stateId, id) || id.empty()) return ERROR_INVALID_PARAMETER;
    if (subKey && !st_read_wstr_w705(subKey, sub)) return ERROR_INVALID_PARAMETER;
    if (value && !st_read_wstr_w705(value, val)) return ERROR_INVALID_PARAMETER;
    if (!persisted_reg_subpath(id, sub, full)) return ERROR_NOT_ENOUGH_MEMORY;
    static void *ok_s_, *dv_s_, *cl_s_;
    auto pOK = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *))tt_cached_builtin(&ok_s_, "advapi32", "RegOpenKeyExW");
    auto pDV = (LONG (WINAPI *)(HANDLE, const WCHAR *))tt_cached_builtin(&dv_s_, "advapi32", "RegDeleteValueW");
    auto pCL = (LONG (WINAPI *)(HANDLE))tt_cached_builtin(&cl_s_, "advapi32", "RegCloseKey");
    if (!pOK || !pDV || !pCL) return ERROR_FILE_NOT_FOUND;
    HANDLE hk = nullptr;
    LONG r = pOK((HANDLE)(uintptr_t)0x80000002u, (const WCHAR *)full.c_str(), 0, 0x20006u, &hk);
    if (r != 0) return (DWORD)r;
    r = pDV(hk, value);
    pCL(hk);
    return (DWORD)r;
}

static WINAPI DWORD tt_GetRegistryValueWithFallbackW(HANDLE hPrimary, const WCHAR *primarySub,
                                                     HANDLE hFallback, const WCHAR *fallbackSub,
                                                     const WCHAR *valName, DWORD flags, DWORD *pType,
                                                     void *pvData, DWORD cbData, DWORD *pcbData)
{
    static void *s_;
    auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *))
        tt_cached_builtin(&s_, "advapi32", "RegGetValueW");
    if (!fn) return ERROR_FILE_NOT_FOUND;
    DWORD sz = cbData;
    LONG r = hPrimary ? fn(hPrimary, primarySub, valName, flags ? flags : 0xFFFFu, pType, pvData, &sz) : ERROR_FILE_NOT_FOUND;
    if (r == ERROR_FILE_NOT_FOUND && hFallback) {
        sz = cbData;
        r = fn(hFallback, fallbackSub, valName, flags ? flags : 0xFFFFu, pType, pvData, &sz);
    }
    if (pcbData && tt_mem_writable(pcbData, sizeof(DWORD))) *pcbData = sz;
    return (DWORD)r;
}

/* ---- 2. Test* Win10/11 Test Tracking APIs (8) ---- */
struct TestObj {
    DWORD test_id;
    DWORD options;
    DWORD result;
    uint8_t guid[16];
};
static pthread_mutex_t g_test_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uintptr_t, TestObj> g_test_map;
static uintptr_t g_test_next = 0x54530001u;

static WINAPI HANDLE tt_TestCreate(DWORD testId, DWORD options, DWORD flags, DWORD mode, const void *cfg, void *guidOut)
{
    (void)flags; (void)mode; (void)cfg;
    TestObj o{};
    o.test_id = testId; o.options = options;
    pthread_mutex_lock(&g_test_lock);
    if (!tt::try_hash_insert_probe(g_test_map)) {
        pthread_mutex_unlock(&g_test_lock);
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    uintptr_t k = 0;
    do {
        k = g_test_next; g_test_next += 4;
        if (!g_test_next) g_test_next = 0x54530001u;
    } while (g_test_map.find(k) != g_test_map.end());
    memcpy(o.guid, &k, sizeof(k));
    g_test_map.emplace(k, o);
    pthread_mutex_unlock(&g_test_lock);
    if (guidOut && tt_mem_writable(guidOut, 16)) (void)tt_poke_copy(guidOut, o.guid, 16);
    return (HANDLE)k;
}

static WINAPI HANDLE tt_TestOpen(DWORD testId, DWORD options, DWORD flags, DWORD *versionOut, void *guidOut)
{
    (void)options; (void)flags; (void)versionOut;
    HANDLE h = nullptr;
    uint8_t guid[16] = {};
    {
        tt::SysvScopedLock lk(g_test_lock);
        for (const auto &kv : g_test_map) {
            if (kv.second.test_id == testId) {
                memcpy(guid, kv.second.guid, 16);
                h = (HANDLE)kv.first;
                break;
            }
        }
    }
    if (h && guidOut && tt_mem_writable(guidOut, 16)) (void)tt_poke_copy(guidOut, guid, 16);
    return h;
}

static WINAPI void tt_TestClose(HANDLE hTest)
{
    if (!hTest) return;
    pthread_mutex_lock(&g_test_lock);
    g_test_map.erase((uintptr_t)hTest);
    pthread_mutex_unlock(&g_test_lock);
}

static WINAPI BOOL tt_TestQueryData(HANDLE hTest, DWORD options, DWORD idx, void *dataOut)
{
    (void)options; (void)idx;
    if (!hTest || !dataOut || !tt_mem_writable(dataOut, 16)) return FALSE;
    pthread_mutex_lock(&g_test_lock);
    bool ok = g_test_map.find((uintptr_t)hTest) != g_test_map.end();
    pthread_mutex_unlock(&g_test_lock);
    if (ok && !tt_poke_zero(dataOut, 16)) return FALSE;
    return ok ? TRUE : FALSE;
}

static WINAPI void tt_TestReport(const void *info) { (void)info; }
static WINAPI void tt_TestUnlockData(HANDLE hTest, DWORD options, const char *ctx, void *data)
{
    (void)hTest; (void)options; (void)ctx; (void)data;
}
static WINAPI void tt_TestControlReporting(DWORD flags) { (void)flags; }
static WINAPI void tt_TestRecoverResults(DWORD flags) { (void)flags; }

/* ---- 3. WIL Failure Watcher (5) ---- */
struct WilWatcher {
    void (WINAPI *cb)(void *, const void *);
    void *ctx;
    bool suspended;
    uint64_t gen;
};
static pthread_mutex_t g_wil_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uintptr_t, WilWatcher> g_wil_map;
static uintptr_t g_wil_next = 0x57490001u;
static uint64_t g_wil_gen = 0;

static WINAPI HRESULT_W705 tt_WilFailureWatcherSubscribe(void (WINAPI *cb)(void *, const void *), void *ctx, DWORD flags, void **subOut)
{
    (void)flags;
    if (!cb || !tt_code_callable((const void *)cb) || !subOut || !tt_mem_writable(subOut, sizeof(void *)))
        return (HRESULT_W705)0x80070057;
    pthread_mutex_lock(&g_wil_lock);
    if (!tt::try_hash_insert_probe(g_wil_map)) {
        pthread_mutex_unlock(&g_wil_lock);
        return (HRESULT_W705)0x8007000E;
    }
    uintptr_t k = 0;
    do {
        k = g_wil_next; g_wil_next += 4;
        if (!g_wil_next) g_wil_next = 0x57490001u;
    } while (g_wil_map.find(k) != g_wil_map.end());
    uint64_t gen = ++g_wil_gen;
    g_wil_map.emplace(k, WilWatcher{ cb, ctx, false, gen });
    pthread_mutex_unlock(&g_wil_lock);
    void *out_k = (void *)k;
    if (!tt_poke_copy(subOut, &out_k, sizeof(void *))) {
        pthread_mutex_lock(&g_wil_lock);
        auto it = g_wil_map.find(k);
        if (it != g_wil_map.end() && it->second.gen == gen) g_wil_map.erase(it);
        pthread_mutex_unlock(&g_wil_lock);
        return (HRESULT_W705)0x80070057;
    }
    return 0;
}

static WINAPI void tt_WilFailureWatcherUnsubscribe(void *sub)
{
    if (!sub) return;
    pthread_mutex_lock(&g_wil_lock);
    g_wil_map.erase((uintptr_t)sub);
    pthread_mutex_unlock(&g_wil_lock);
}

static WINAPI void tt_WilFailureWatcherSuspend(void *sub)
{
    if (!sub) return;
    pthread_mutex_lock(&g_wil_lock);
    auto it = g_wil_map.find((uintptr_t)sub);
    if (it != g_wil_map.end()) it->second.suspended = true;
    pthread_mutex_unlock(&g_wil_lock);
}

static WINAPI void tt_WilFailureWatcherResume(void *sub)
{
    if (!sub) return;
    pthread_mutex_lock(&g_wil_lock);
    auto it = g_wil_map.find((uintptr_t)sub);
    if (it != g_wil_map.end()) it->second.suspended = false;
    pthread_mutex_unlock(&g_wil_lock);
}

using WilSnap = std::vector<std::pair<void (WINAPI *)(void *, const void *), void *>>;
static void undo_wil_snap(void *p) { delete static_cast<WilSnap *>(p); }

static WINAPI void tt_WilFailureNotifyWatchers(UINT32 failureType, const void *failureReport, void *failureInfo)
{
    (void)failureType;
    const void *info = failureReport ? failureReport : failureInfo;
    if (!info) return;
    std::unique_ptr<WilSnap> snap(new (std::nothrow) WilSnap());
    if (!snap) return;
    pthread_mutex_lock(&g_wil_lock);
    for (const auto &kv : g_wil_map)
        if (!kv.second.suspended && kv.second.cb) snap->push_back({ kv.second.cb, kv.second.ctx });
    pthread_mutex_unlock(&g_wil_lock);
    if (snap->empty()) return;
    tt::UnwindUndo undo(snap.get(), undo_wil_snap);
    for (const auto &w : *snap) {
        if (!tt_code_callable((const void *)w.first)) continue;
        tt::AppCall app;
        w.first(w.second, info);
    }
}

/* ---- 4. __FC_* Feature Configuration (5) ---- */
static WINAPI DWORD tt___FC_Query_Config(DWORD featureId, DWORD type, void *outCfg)
{
    (void)featureId; (void)type; (void)outCfg;
    return 1168u; /* ERROR_NOT_FOUND */
}
static WINAPI DWORD tt___FC_Query_System(ULONG64 *stamp, void *outSys)
{
    if (stamp && tt_mem_writable(stamp, sizeof(ULONG64))) *stamp = 1;
    if (outSys && tt_mem_writable(outSys, 8)) memset(outSys, 0, 8);
    return ERROR_SUCCESS;
}
static WINAPI void tt___FC_Report(DWORD featureId, DWORD kind, DWORD variant, const void *ctx,
                                  DWORD flags, const void *reserved)
{
    (void)featureId; (void)kind; (void)variant; (void)ctx; (void)flags; (void)reserved;
}
static WINAPI DWORD tt___FC_Subscribe(void **subOut, void (WINAPI *cb)(void *), void *ctx, DWORD flags)
{
    (void)cb; (void)ctx; (void)flags;
    if (!subOut || !tt_mem_writable(subOut, sizeof(void *))) return ERROR_INVALID_PARAMETER;
    *subOut = (void *)(uintptr_t)0x46430001u;
    return ERROR_SUCCESS;
}
static WINAPI void tt___FC_Unsubscribe(void *sub) { (void)sub; }

/* ---- 5. Feature Toggle / Usage / WDAG / DevDrive / Gaming / Init / WER / Data (20) ---- */
static WINAPI BOOL tt_AreExternalFeatureDependenciesEnabled(DWORD featureId)
{
    (void)featureId;
    return FALSE;
}
static WINAPI void tt_ArmFeatureUsageSubscriberFlushNotification(void) {}
static WINAPI NTSTATUS tt_GetFeatureToggleConfiguration(DWORD id, ULONG64 *stamp, void *cfg, DWORD reserved)
{
    (void)id; (void)cfg; (void)reserved;
    if (stamp && tt_mem_writable(stamp, sizeof(ULONG64))) *stamp = 1;
    return (NTSTATUS)0xC0000225; /* STATUS_NOT_FOUND */
}
static WINAPI NTSTATUS tt_GetFeatureTogglesChangeToken(ULONG64 *token)
{
    if (!token || !tt_mem_writable(token, sizeof(ULONG64))) return (NTSTATUS)0xC000000D;
    *token = 1;
    return 0;
}
static WINAPI void tt_NotifyFeatureToggleUsage(DWORD id, DWORD kind, DWORD flags, const void *reserved)
{
    (void)id; (void)kind; (void)flags; (void)reserved;
}
static WINAPI void tt_LogStagedFeatureUsage(DWORD id, DWORD kind, DWORD flags) { (void)id; (void)kind; (void)flags; }
static WINAPI void tt_RecordFeatureUsage2(DWORD id, DWORD kind, DWORD flags)
{
    (void)id; (void)kind; (void)flags;
}
static WINAPI HRESULT_W705 tt_SubscribeFeatureUsageFlush(void **sub, void (WINAPI *cb)(void *))
{
    (void)cb;
    if (!sub || !tt_mem_writable(sub, sizeof(void *))) return (HRESULT_W705)0x80070057;
    *sub = (void *)(uintptr_t)0x46550001u;
    return 0;
}
static WINAPI void tt_UnsubscribeFeatureUsageFlush(void *sub) { (void)sub; }

static WINAPI HRESULT_W705 tt_GetIsWdagEnabled(BOOL *enabled)
{
    if (!enabled || !tt_mem_writable(enabled, sizeof(BOOL))) return (HRESULT_W705)0x80070057;
    *enabled = FALSE;
    return 0;
}
static WINAPI HRESULT_W705 tt_SubscribeWdagEnabledStateChange(void (WINAPI *cb)(void *), void *ctx, void **sub)
{
    (void)cb; (void)ctx;
    if (!sub || !tt_mem_writable(sub, sizeof(void *))) return (HRESULT_W705)0x80070057;
    *sub = (void *)(uintptr_t)0x57440001u;
    return 0;
}
static WINAPI void tt_UnsubscribeWdagEnabledStateChange(void *sub) { (void)sub; }

static WINAPI DWORD tt_GetDeveloperDriveEnablementState(void) { return 0; /* DeveloperDriveDisabled */ }

static WINAPI HRESULT_W705 tt_GetGamingDeviceModelInformation(void *info)
{
    if (!info || !tt_mem_writable(info, 8)) return (HRESULT_W705)0x80070057;
    DWORD out[2] = { 0 /* GAMING_DEVICE_VENDOR_ID_NONE */, 0 /* GAMING_DEVICE_DEVICE_ID_NONE */ };
    memcpy(info, out, sizeof(out));
    return 0;
}

static WINAPI HRESULT_W705 tt_GetApiSetModuleBaseName(const char *apiSetName, WCHAR *outBuf, DWORD cchBuf, DWORD *pNeed)
{
    if (pNeed && tt_mem_writable(pNeed, sizeof(DWORD))) *pNeed = 0;
    if (!apiSetName || !tt_mem_readable(apiSetName, 1)) return (HRESULT_W705)0x80070057;
    std::u16string host = u"kernelbase.dll";
    if (!st_copy_wstr_out(host, outBuf, cchBuf, pNeed, false)) return (HRESULT_W705)0x8007007A; /* ERROR_INSUFFICIENT_BUFFER */
    return 0;
}

static WINAPI DWORD tt_RaiseCustomSystemEventTrigger(const void *triggerConfig)
{
    if (!triggerConfig || !tt_mem_readable(triggerConfig, 8)) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}

static WINAPI HRESULT_W705 tt_WerSetMaxProcessHoldMilliseconds(DWORD ms)
{
    (void)ms;
    return 0;
}

#ifdef __x86_64__
static int g_kb_argc = 0;
static WCHAR **g_kb_wargv = nullptr;
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
struct KbArgvLowData {
    int argc;
    WCHAR **wargv;
};
static KbArgvLowData *g_kb_argv_low = nullptr;
static KbArgvLowData *kb_argv_low(void)
{
    KbArgvLowData *cur = __atomic_load_n(&g_kb_argv_low, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    auto *p = static_cast<KbArgvLowData *>(tt_low_data_alloc(sizeof(KbArgvLowData), alignof(KbArgvLowData)));
    if (!p) return nullptr;
    p->argc = 0;
    p->wargv = nullptr;
    KbArgvLowData *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_kb_argv_low, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return p;
}
#endif

static WINAPI BOOL tt_KernelbasePostInit(void)
{
    static void *s_a, *s_w;
    auto pa = (int *(CDECL *)(void))tt_cached_builtin(&s_a, "msvcrt", "__p___argc");
    if (!pa) pa = (int *(CDECL *)(void))tt_cached_builtin(&s_a, "ucrtbase", "__p___argc");
    auto pw = (WCHAR ***(CDECL *)(void))tt_cached_builtin(&s_w, "msvcrt", "__p___wargv");
    if (!pw) pw = (WCHAR ***(CDECL *)(void))tt_cached_builtin(&s_w, "ucrtbase", "__p___wargv");
#ifdef __x86_64__
    if (pa) { int *p = pa(); if (p) g_kb_argc = *p; }
    if (pw) { WCHAR ***p = pw(); if (p) g_kb_wargv = *p; }
#else
    if (KbArgvLowData *d = kb_argv_low()) {
        if (pa) { int *p = pa(); if (p) d->argc = *p; }
        if (pw) { WCHAR ***p = pw(); if (p) d->wargv = *p; }
    }
#endif
    return TRUE;
}

} // namespace

TT_EXPORTS("kernelbase", kernelbase_win26100_state_wil_fc,
    TT_X(AreExternalFeatureDependenciesEnabled),
    TT_X(ArmFeatureUsageSubscriberFlushNotification),
    TT_X(DeletePersistedRegistryValue),
    TT_X(GetApiSetModuleBaseName),
    TT_X(GetDeveloperDriveEnablementState),
    TT_X(GetFeatureToggleConfiguration),
    TT_X(GetFeatureTogglesChangeToken),
    TT_X(GetGamingDeviceModelInformation),
    TT_X(GetIsWdagEnabled),
    TT_X(GetPersistedFileLocationW),
    TT_X(GetPersistedRegistryLocationW),
    TT_X(GetPersistedRegistryValueW),
    TT_X(GetRegistryValueWithFallbackW),
    TT_X(KernelbasePostInit),
    TT_X(LogStagedFeatureUsage),
    TT_X(NotifyFeatureToggleUsage),
    TT_X(RaiseCustomSystemEventTrigger),
    TT_X(RecordFeatureUsage2),
    TT_X(SetPersistedRegistryBOOL),
    TT_X(SetPersistedRegistryDWORD),
    TT_X(SetPersistedRegistryString),
    TT_X(SetPersistedRegistryValue),
    TT_X(SubscribeFeatureUsageFlush),
    TT_X(SubscribeWdagEnabledStateChange),
    TT_X(TestClose),
    TT_X(TestControlReporting),
    TT_X(TestCreate),
    TT_X(TestOpen),
    TT_X(TestQueryData),
    TT_X(TestRecoverResults),
    TT_X(TestReport),
    TT_X(TestUnlockData),
    TT_X(UnsubscribeFeatureUsageFlush),
    TT_X(UnsubscribeWdagEnabledStateChange),
    TT_X(WerSetMaxProcessHoldMilliseconds),
    TT_X(WilFailureNotifyWatchers),
    TT_X(WilFailureWatcherResume),
    TT_X(WilFailureWatcherSubscribe),
    TT_X(WilFailureWatcherSuspend),
    TT_X(WilFailureWatcherUnsubscribe),
    TT_X(__FC_Query_Config),
    TT_X(__FC_Query_System),
    TT_X(__FC_Report),
    TT_X(__FC_Subscribe),
    TT_X(__FC_Unsubscribe)
#ifdef __x86_64__
    , { "__argc", (void *)&g_kb_argc },
    { "__wargv", (void *)&g_kb_wargv }
#endif
)

#ifndef __x86_64__
static tt_export kb_argv_data_exp[2];
static tt_export_table kb_argv_data_tab = { "kernelbase", kb_argv_data_exp, 2, NULL };
__attribute__((constructor)) static void kb_argv_data_init(void)
{
    KbArgvLowData *d = kb_argv_low();
    if (!d) return;
    kb_argv_data_exp[0] = { "__argc",  (void *)&d->argc };
    kb_argv_data_exp[1] = { "__wargv", (void *)&d->wargv };
    tt_register_exports(&kb_argv_data_tab);
}
#endif

void tt_state_drain_retired(void)
{
    state_drain_retired();
}
