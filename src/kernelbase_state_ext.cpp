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
#include "fingerprint.h"
#include "util/code_ptr.h"
#include "util/guest_probe.h"
#include "util/sd_probe.h"
#include "util/sid.h"
#include "util/str_conv.h"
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
#include <string.h>
#include <string>
#include <time.h>
#include <unordered_map>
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

struct SaveLastError {
    DWORD saved;
    SaveLastError() : saved(tt_get_last_error()) {}
    ~SaveLastError() { tt_set_last_error(saved); }
    SaveLastError(const SaveLastError &) = delete;
    SaveLastError &operator=(const SaveLastError &) = delete;
};

template <typename T>
static inline void write_guest(T *dst, const T &val)
{
    memcpy(dst, &val, sizeof(T));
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
    if (!src.empty()) memcpy(buf, src.data(), src.size() * sizeof(WCHAR));
    WCHAR nul = 0;
    memcpy((uint8_t *)buf + src.size() * sizeof(WCHAR), &nul, sizeof(WCHAR));
    write_guest(cch_inout, need);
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
 * Layout: [31:24] tag (0xA1..0xC1) | [23:12] gen (1..4095) | [11:0] slot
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

static inline HANDLE encode_handle(uint8_t tag, uint16_t gen, uint16_t slot)
{
    uint32_t raw = ((uint32_t)tag << 24) | (((uint32_t)gen & 0xFFFu) << 12) | ((uint32_t)slot & 0xFFFu);
    return (HANDLE)(uintptr_t)raw;
}

static inline bool decode_handle(HANDLE h, uint8_t expected_tag, uint16_t &gen_out, uint16_t &slot_out)
{
    uintptr_t v = (uintptr_t)h;
    if (v == 0) return false;
#if UINTPTR_MAX > 0xFFFFFFFFu
    if ((v >> 32) != 0) return false;
#endif
    uint32_t raw = (uint32_t)v;
    if ((uint8_t)(raw >> 24) != expected_tag) return false;
    uint16_t gen = (uint16_t)((raw >> 12) & 0xFFFu);
    if (gen == 0) return false;
    gen_out = gen;
    slot_out = (uint16_t)(raw & 0xFFFu);
    return true;
}

static inline uint16_t next_gen(uint16_t g)
{
    uint16_t ng = (uint16_t)(g + 1u);
    if (ng > 0xFFFu || ng == 0) ng = 1;
    return ng;
}

/* =========================================================================
 * GROUP 1: State Repository & Roaming (52 exports)
 * ========================================================================= */

constexpr size_t MAX_STATE_REPOS_KB3      = 256;
constexpr size_t MAX_STATE_HANDLES_KB3    = 1024;
constexpr size_t MAX_CTR_HANDLES_KB3      = 2048;
constexpr size_t MAX_ATOM_HANDLES_KB3     = 1024;
constexpr size_t MAX_LOCK_HANDLES_KB3     = 512;
constexpr size_t MAX_NOTIFY_HANDLES_KB3   = 512;
constexpr size_t MAX_SUB_HANDLES_KB3      = 512;
constexpr size_t MAX_CONTAINERS_PER_REPO  = 1024;
constexpr size_t MAX_VALUES_PER_NODE      = 512;
constexpr size_t MAX_CHILDREN_PER_NODE    = 128;
constexpr size_t MAX_ATOMS_PER_NODE       = 256;
constexpr size_t MAX_LOCKS_PER_REPO       = 256;
constexpr size_t MAX_NOTIFIES_PER_REPO    = 256;
constexpr uint32_t MAX_CONTAINER_DEPTH    = 32;
constexpr size_t MAX_VALUE_BYTES_KB3      = 65536;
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
    std::vector<uint8_t> data;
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
static std::deque<std::u16string> g_state_repo_order;

static std::vector<StateHandleSlot>     g_state_handles;
static std::vector<uint16_t>            g_state_free;
static std::vector<ContainerHandleSlot> g_ctr_handles;
static std::vector<uint16_t>            g_ctr_free;
static std::vector<AtomHandleSlot>      g_atom_handles;
static std::vector<uint16_t>            g_atom_free;
static std::vector<LockHandleSlot>      g_lock_handles;
static std::vector<uint16_t>            g_lock_free;
static std::vector<NotifyHandleSlot>    g_notify_handles;
static std::vector<uint16_t>            g_notify_free;
static std::vector<SubHandleSlot>       g_sub_handles;
static std::vector<uint16_t>            g_sub_free;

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

template <class U>
struct PreallocCbAlloc {
    using value_type = U;
    void *cb = nullptr;
    explicit PreallocCbAlloc(void *p) noexcept : cb(p) {}
    template <class V> PreallocCbAlloc(const PreallocCbAlloc<V> &o) noexcept : cb(o.cb) {}
    U *allocate(size_t n) noexcept
    {
        static_assert(sizeof(U) <= 64, "shared_ptr control block exceeds 64B");
        static_assert(alignof(U) <= alignof(std::max_align_t), "shared_ptr control block exceeds max_align_t");
        if (n != 1) return nullptr;
        return static_cast<U *>(cb);
    }
    void deallocate(U *p, size_t) noexcept { std::free(p); }
    template <class V> bool operator==(const PreallocCbAlloc<V> &o) const noexcept { return cb == o.cb; }
    template <class V> bool operator!=(const PreallocCbAlloc<V> &o) const noexcept { return cb != o.cb; }
};
template <class T, class... Args>
static std::shared_ptr<T> try_shared(Args &&...args)
{
    void *cb = std::malloc(64);
    if (!cb) return {};
    T *raw = new (std::nothrow) T(std::forward<Args>(args)...);
    if (!raw) { std::free(cb); return {}; }
    return std::shared_ptr<T>(raw, std::default_delete<T>{}, PreallocCbAlloc<char>(cb));
}

static std::shared_ptr<StateRepo> get_or_create_repo_locked(const std::u16string &user_sid,
                                                            const std::u16string &pkg_family)
{
    std::u16string key = fold_ascii_lower(user_sid) + u"|" + fold_ascii_lower(pkg_family);
    auto it = g_state_repos.find(key);
    if (it != g_state_repos.end()) {
        auto o = std::find(g_state_repo_order.begin(), g_state_repo_order.end(), key);   /* LRU: most recent last */
        if (o != g_state_repo_order.end()) std::rotate(o, o + 1, g_state_repo_order.end());
        return it->second;
    }

    if (g_state_repos.size() >= MAX_STATE_REPOS_KB3) {
        /* Evict oldest idle repo (no live handle referencing it) */
        for (auto oit = g_state_repo_order.begin(); oit != g_state_repo_order.end(); ) {
            auto rit = g_state_repos.find(*oit);
            if (rit == g_state_repos.end()) {
                oit = g_state_repo_order.erase(oit);
                continue;
            }
            if (rit->second.use_count() == 1) {
                g_state_repos.erase(rit);
                oit = g_state_repo_order.erase(oit);
                break;
            }
            ++oit;
        }
        if (g_state_repos.size() >= MAX_STATE_REPOS_KB3) return nullptr;
    }

    auto repo = try_shared<StateRepo>();
    if (!repo) return nullptr;
    repo->repo_key = key;
    repo->user_sid = user_sid;
    repo->pkg_family = pkg_family;
    g_state_repos.emplace(key, repo);
    g_state_repo_order.push_back(key);
    return repo;
}

template <typename SlotT>
static bool alloc_slot_locked(std::vector<SlotT> &vec, std::vector<uint16_t> &free_slots, size_t max_cap, uint16_t &slot_out, uint16_t &gen_out)
{
    if (!free_slots.empty()) {
        uint16_t i = free_slots.back();
        free_slots.pop_back();
        vec[i].gen = next_gen(vec[i].gen);
        vec[i].active = true;
        slot_out = i;
        gen_out = vec[i].gen;
        return true;
    }
    if (vec.size() >= max_cap) return false;
    SlotT s{};
    s.active = true;
    s.gen = 1;
    slot_out = (uint16_t)vec.size();
    gen_out = s.gen;
    vec.push_back(std::move(s));
    return true;
}

template <typename SlotT>
static void free_slot_locked(std::vector<SlotT> &vec, std::vector<uint16_t> &free_slots, SlotT *slot)
{
    slot->active = false;
    free_slots.push_back((uint16_t)(slot - vec.data()));
}

template <typename SlotT>
static SlotT *lookup_slot_locked(std::vector<SlotT> &vec, HANDLE h, uint8_t tag)
{
    uint16_t gen = 0, slot = 0;
    if (!decode_handle(h, tag, gen, slot)) return nullptr;
    if (slot >= vec.size()) return nullptr;
    SlotT &s = vec[slot];
    if (!s.active || s.gen != gen) return nullptr;
    return &s;
}

static HANDLE open_state_impl(const std::u16string &user_sid, const std::u16string &pkg_family)
{
    tt::ScopedLock lk(g_state_mu);
    auto repo = get_or_create_repo_locked(user_sid, pkg_family);
    if (!repo) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    uint16_t slot = 0, gen = 0;
    if (!alloc_slot_locked(g_state_handles, g_state_free, MAX_STATE_HANDLES_KB3, slot, gen)) {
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
    if (repo.total_containers >= MAX_CONTAINERS_PER_REPO) return nullptr;
    auto node = try_shared<StateContainerNode>();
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
        if (!name.empty()) memcpy(dst_name_bytes, name.data(), name.size() * sizeof(WCHAR));
        WCHAR nul = 0;
        memcpy(dst_name_bytes + name.size() * sizeof(WCHAR), &nul, sizeof(WCHAR));
        STATE_ENUM_ITEM_KB3 item = {};
        item.ItemType  = std::get<0>(items[i]);
        item.ValueType = std::get<1>(items[i]);
        item.DataSize  = std::get<2>(items[i]);
        item.Name      = (WCHAR *)dst_name_bytes;
        memcpy(base + i * sizeof(STATE_ENUM_ITEM_KB3), &item, sizeof(item));
        str_off += (name.size() + 1) * sizeof(WCHAR);
    }
    write_guest(buf_size, total32);
    return true;
}

/* --- 1A. State Open / Close / Reset / Version / Folders / Roaming (17) --- */

static std::u16string default_user_sid_u16()
{
    return tt_ascii_to_u16(tt_fp::user_sid_string());
}

static WINAPI HANDLE tt_OpenState(void)
{
    return open_state_impl(default_user_sid_u16(), u"DefaultPackage_0000000000000");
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
    tt::ScopedLock lk(g_state_mu);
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
    tt::ScopedLock lk(g_state_mu);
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

static WINAPI BOOL tt_GetStateVersion(HANDLE state, UINT32 *version)
{
    if (!version) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (!tt_probe_write(version, sizeof(UINT32))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    tt::ScopedLock lk(g_state_mu);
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
        tt::ScopedLock lk(g_state_mu);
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
        tt::ScopedLock lk(g_state_mu);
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
        tt::ScopedLock lk(g_state_mu);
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
        tt::ScopedLock lk(g_state_mu);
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
        tt::ScopedLock lk(g_state_mu);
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
    if (!tt_probe_copy_wstr_err(path, p, 32767, &err) || p.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    while (p.size() > 3 && (p.back() == u'\\' || p.back() == u'/')) p.pop_back();
    tt::ScopedLock lk(g_state_mu);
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
    tt::ScopedLock lk(g_state_mu);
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
    memcpy(change_time, &ft, sizeof(ft));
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
    tt::ScopedLock lk(g_state_mu);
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
    tt::ScopedLock lk(g_state_mu);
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
            if (cur->children.size() >= MAX_CHILDREN_PER_NODE || repo->total_containers >= MAX_CONTAINERS_PER_REPO) {
                *err_out = ERR_OUTOFMEMORY_KB3;
                return nullptr;
            }
            auto child = try_shared<StateContainerNode>();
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
    uint16_t hslot = 0, hgen = 0;
    if (!alloc_slot_locked(g_ctr_handles, g_ctr_free, MAX_CTR_HANDLES_KB3, hslot, hgen)) {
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
        if (!tt_probe_copy_wstr_err(name, s, 4096, &err)) {
            tt_set_last_error(err);
            return nullptr;
        }
        if (!s.empty() && !split_container_path(s, segs)) {
            tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
            return nullptr;
        }
    }
    tt::ScopedLock lk(g_state_mu);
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
    if (!tt_probe_copy_wstr_err(name, s, 4096, &err) || s.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    std::vector<std::u16string> segs;
    if (!split_container_path(s, segs) || segs.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    tt::ScopedLock lk(g_state_mu);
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
    tt::ScopedLock lk(g_state_mu);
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

static WINAPI BOOL tt_DeleteStateContainer(HANDLE state, DWORD location, const WCHAR *name)
{
    if (location > 16) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    std::vector<std::u16string> segs;
    if (name) {
        std::u16string s;
        DWORD err = 0;
        if (!tt_probe_copy_wstr_err(name, s, 4096, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
        if (!s.empty() && !split_container_path(s, segs)) {
            tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
            return FALSE;
        }
    }
    tt::ScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    DWORD loc = location ? location : 1;
    auto rit = sslot->repo->roots.find(loc);
    if (rit == sslot->repo->roots.end()) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
        return FALSE;
    }
    if (segs.empty()) {
        size_t removed = count_subtree_nodes(rit->second);
        sslot->repo->roots.erase(rit);
        if (sslot->repo->total_containers >= removed) sslot->repo->total_containers -= removed;
        else sslot->repo->total_containers = 0;
        return TRUE;
    }
    auto cur = rit->second;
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
    if (sslot->repo->total_containers >= removed) sslot->repo->total_containers -= removed;
    else sslot->repo->total_containers = 0;
    return TRUE;
}

static WINAPI HANDLE tt_DuplicateStateContainerHandle(HANDLE container)
{
    tt::ScopedLock lk(g_state_mu);
    auto *src = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!src || !src->repo || !src->node) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return nullptr;
    }
    auto repo = src->repo;
    auto node = src->node;
    DWORD loc = src->location;
    bool cnew = src->created_new;
    uint16_t hslot = 0, hgen = 0;
    if (!alloc_slot_locked(g_ctr_handles, g_ctr_free, MAX_CTR_HANDLES_KB3, hslot, hgen)) {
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
    tt::ScopedLock lk(g_state_mu);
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
    tt::ScopedLock lk(g_state_mu);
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
                                               DWORD value_type, const void *data, UINT32 data_size)
{
    std::u16string vname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, vname, MAX_NAME_CHARS_KB3 + 1, &err) || vname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (data_size > MAX_VALUE_BYTES_KB3) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (data_size > 0 && !data) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    std::vector<uint8_t> bytes;
    if (data_size > 0) {
        if (!tt_probe_read(data, data_size)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
        bytes.resize(data_size);
        memcpy(bytes.data(), data, data_size);
    }
    tt::ScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!slot || !slot->node) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    std::u16string key = fold_ascii_lower(vname);
    auto it = slot->node->values.find(key);
    if (it == slot->node->values.end() && slot->node->values.size() >= MAX_VALUES_PER_NODE) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return FALSE;
    }
    StateValue sv;
    sv.orig_name = std::move(vname);
    sv.type = value_type;
    sv.data = std::move(bytes);
    sv.mod_time = tt_kuser_system_time();
    slot->node->values[key] = std::move(sv);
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
    std::vector<uint8_t> bytes;
    {
        tt::ScopedLock lk(g_state_mu);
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
    if (value_type) write_guest(value_type, vtype);
    UINT32 need = (UINT32)bytes.size();
    if (!data || cap < need) {
        write_guest(data_size, need);
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_KB3);
        return FALSE;
    }
    if (need > 0) {
        if (!tt_probe_write(data, need)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
        memcpy(data, bytes.data(), need);
    }
    write_guest(data_size, need);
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
    tt::ScopedLock lk(g_state_mu);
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
                                                   DWORD *item_type, DWORD *value_type, UINT32 *data_size)
{
    if (item_type && !tt_probe_write(item_type, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    if (value_type && !tt_probe_write(value_type, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    if (data_size && !tt_probe_write(data_size, sizeof(UINT32))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    std::u16string iname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, iname, MAX_NAME_CHARS_KB3 + 1, &err) || iname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    tt::ScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!slot || !slot->node) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    std::u16string key = fold_ascii_lower(iname);
    auto vit = slot->node->values.find(key);
    if (vit != slot->node->values.end()) {
        DWORD it1 = 1;
        DWORD vt = vit->second.type;
        UINT32 ds = (UINT32)vit->second.data.size();
        lk.unlock();
        if (item_type) write_guest(item_type, it1);
        if (value_type) write_guest(value_type, vt);
        if (data_size) write_guest(data_size, ds);
        return TRUE;
    }
    auto cit = slot->node->children.find(key);
    if (cit != slot->node->children.end()) {
        DWORD it2 = 2, vt0 = 0;
        UINT32 ds0 = 0;
        lk.unlock();
        if (item_type) write_guest(item_type, it2);
        if (value_type) write_guest(value_type, vt0);
        if (data_size) write_guest(data_size, ds0);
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
        tt::ScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
        if (!slot || !slot->node) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        if (filt & 1u) {
            for (const auto &kv : slot->node->values) {
                items.emplace_back(1u, kv.second.type, (UINT32)kv.second.data.size(), kv.second.orig_name);
            }
        }
        if (filt & 2u) {
            for (const auto &kv : slot->node->children) {
                items.emplace_back(2u, 0u, 0u, kv.second->orig_name);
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
    tt::ScopedLock lk(g_state_mu);
    auto *cslot = lookup_slot_locked(g_ctr_handles, container, TAG_CONTAINER_KB3);
    if (!cslot || !cslot->repo || !cslot->node) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return nullptr;
    }
    auto repo = cslot->repo;
    auto parent = cslot->node;
    uint16_t slot = 0, gen = 0;
    if (!alloc_slot_locked(g_atom_handles, g_atom_free, MAX_ATOM_HANDLES_KB3, slot, gen)) {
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
    tt::ScopedLock lk(g_state_mu);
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
    uint16_t slot = 0, gen = 0;
    if (!alloc_slot_locked(g_atom_handles, g_atom_free, MAX_ATOM_HANDLES_KB3, slot, gen)) {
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
    tt::ScopedLock lk(g_state_mu);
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

static WINAPI BOOL tt_CommitStateAtom(HANDLE atom)
{
    tt::ScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_atom_handles, atom, TAG_ATOM_KB3);
    if (!slot || !slot->parent) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    std::u16string key = fold_ascii_lower(slot->name);
    auto it = slot->parent->atoms.find(key);
    if (it == slot->parent->atoms.end() && slot->parent->atoms.size() >= MAX_ATOMS_PER_NODE) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return FALSE;
    }
    StateAtomData data;
    data.orig_name = slot->name;
    data.values = slot->staged;
    slot->parent->atoms[key] = std::move(data);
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
    if (data_size > MAX_VALUE_BYTES_KB3 || (data_size > 0 && !data)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    std::vector<uint8_t> bytes;
    if (data_size > 0) {
        if (!tt_probe_read(data, data_size)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
        bytes.resize(data_size);
        memcpy(bytes.data(), data, data_size);
    }
    tt::ScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_atom_handles, atom, TAG_ATOM_KB3);
    if (!slot) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    std::u16string key = fold_ascii_lower(vname);
    if (slot->staged.find(key) == slot->staged.end() && slot->staged.size() >= MAX_VALUES_PER_NODE) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return FALSE;
    }
    StateValue sv;
    sv.orig_name = std::move(vname);
    sv.type = value_type;
    sv.data = std::move(bytes);
    sv.mod_time = tt_kuser_system_time();
    slot->staged[key] = std::move(sv);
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
    std::vector<uint8_t> bytes;
    {
        tt::ScopedLock lk(g_state_mu);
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
    if (value_type) write_guest(value_type, vtype);
    UINT32 need = (UINT32)bytes.size();
    if (!data || cap < need) {
        write_guest(data_size, need);
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_KB3);
        return FALSE;
    }
    if (need > 0) {
        if (!tt_probe_write(data, need)) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
        memcpy(data, bytes.data(), need);
    }
    write_guest(data_size, need);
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
    tt::ScopedLock lk(g_state_mu);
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
                                              DWORD *value_type, UINT32 *data_size)
{
    if (value_type && !tt_probe_write(value_type, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    if (data_size && !tt_probe_write(data_size, sizeof(UINT32))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    std::u16string vname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, vname, MAX_NAME_CHARS_KB3 + 1, &err) || vname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    tt::ScopedLock lk(g_state_mu);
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
    UINT32 ds = (UINT32)it->second.data.size();
    lk.unlock();
    if (value_type) write_guest(value_type, vt);
    if (data_size) write_guest(data_size, ds);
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
        tt::ScopedLock lk(g_state_mu);
        auto *slot = lookup_slot_locked(g_atom_handles, atom, TAG_ATOM_KB3);
        if (!slot) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        for (const auto &kv : slot->staged) {
            items.emplace_back(1u, kv.second.type, (UINT32)kv.second.data.size(), kv.second.orig_name);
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

static WINAPI BOOL tt_RegisterStateLock(HANDLE state, const WCHAR *name)
{
    std::u16string lname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, lname, MAX_NAME_CHARS_KB3 + 1, &err) || lname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    tt::ScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    std::u16string key = fold_ascii_lower(lname);
    if (sslot->repo->registered_locks.find(key) == sslot->repo->registered_locks.end() &&
        sslot->repo->registered_locks.size() >= MAX_LOCKS_PER_REPO) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return FALSE;
    }
    sslot->repo->registered_locks[key] = true;
    return TRUE;
}

static WINAPI BOOL tt_UnregisterStateLock(HANDLE state, const WCHAR *name)
{
    std::u16string lname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, lname, MAX_NAME_CHARS_KB3 + 1, &err) || lname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    tt::ScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    auto it = sslot->repo->registered_locks.find(fold_ascii_lower(lname));
    if (it == sslot->repo->registered_locks.end()) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
        return FALSE;
    }
    sslot->repo->registered_locks.erase(it);
    return TRUE;
}

static WINAPI HANDLE tt_CreateStateLock(HANDLE state, const WCHAR *name)
{
    std::u16string lname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, lname, MAX_NAME_CHARS_KB3 + 1, &err) || lname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    tt::ScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return nullptr;
    }
    std::u16string key = fold_ascii_lower(lname);
    if (sslot->repo->active_locks.find(key) == sslot->repo->active_locks.end() &&
        sslot->repo->active_locks.size() >= MAX_LOCKS_PER_REPO) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    uint16_t slot = 0, gen = 0;
    if (!alloc_slot_locked(g_lock_handles, g_lock_free, MAX_LOCK_HANDLES_KB3, slot, gen)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    g_lock_handles[slot].repo = sslot->repo;
    g_lock_handles[slot].name_key = std::move(key);
    g_lock_handles[slot].handle_holds = 0;
    g_lock_handles[slot].hold_owner = 0;
    return encode_handle(TAG_LOCK_KB3, gen, slot);
}

static WINAPI BOOL tt_AcquireStateLock(HANDLE lock, DWORD timeout_ms)
{
    uint64_t me = tt_issuer();
    if (me == 0) me = 1;
    tt::ScopedLock lk(g_state_mu);
    auto *slot = lookup_slot_locked(g_lock_handles, lock, TAG_LOCK_KB3);
    if (!slot || !slot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    auto repo = slot->repo;
    std::u16string key = slot->name_key;
    auto can_acquire = [&]() -> bool {
        auto *cur = lookup_slot_locked(g_lock_handles, lock, TAG_LOCK_KB3);
        if (!cur) return true; /* handle closed concurrently */
        auto it = repo->active_locks.find(key);
        return it == repo->active_locks.end() || it->second.recursion == 0 || it->second.owner_serial == me;
    };
    if (!can_acquire()) {
        if (timeout_ms == 0) {
            tt_set_last_error(ERR_TIMEOUT_KB3);
            return FALSE;
        } else if (timeout_ms == 0xFFFFFFFFu) {
            while (!can_acquire()) pthread_cond_wait(state_lock_cv(), &g_state_mu);
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            ts.tv_sec += (time_t)(timeout_ms / 1000u);
            ts.tv_nsec += (long)((timeout_ms % 1000u) * 1000000u);
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            while (!can_acquire()) {
                int rc = pthread_cond_clockwait(state_lock_cv(), &g_state_mu, CLOCK_MONOTONIC, &ts);
                if (rc == ETIMEDOUT) {
                    if (!can_acquire()) {
                        tt_set_last_error(ERR_TIMEOUT_KB3);
                        return FALSE;
                    }
                    break;
                }
            }
        }
    }
    slot = lookup_slot_locked(g_lock_handles, lock, TAG_LOCK_KB3);
    if (!slot || !slot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    auto &rec = repo->active_locks[key];
    rec.owner_serial = me;
    rec.recursion++;
    slot->handle_holds++;
    slot->hold_owner = me;
    return TRUE;
}

static WINAPI BOOL tt_ReleaseStateLock(HANDLE lock)
{
    uint64_t me = tt_issuer();
    if (me == 0) me = 1;
    bool notify = false;
    {
        tt::ScopedLock lk(g_state_mu);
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
    {
        tt::ScopedLock lk(g_state_mu);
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
    tt::ScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    std::u16string key = fold_ascii_lower(nname);
    if (sslot->repo->notifications.find(key) == sslot->repo->notifications.end() &&
        sslot->repo->notifications.size() >= MAX_NOTIFIES_PER_REPO) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return FALSE;
    }
    sslot->repo->notifications.emplace(key, 0ULL);
    return TRUE;
}

static WINAPI BOOL tt_UnregisterStateChangeNotification(HANDLE state, const WCHAR *name)
{
    std::u16string nname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, nname, MAX_NAME_CHARS_KB3 + 1, &err) || nname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    tt::ScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    auto it = sslot->repo->notifications.find(fold_ascii_lower(nname));
    if (it == sslot->repo->notifications.end()) {
        tt_set_last_error(ERR_FILE_NOT_FOUND_KB3);
        return FALSE;
    }
    sslot->repo->notifications.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_CheckIfStateChangeNotificationExists(HANDLE state, const WCHAR *name, BOOL *exists)
{
    if (!exists) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (!tt_probe_write(exists, sizeof(BOOL))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    std::u16string nname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, nname, MAX_NAME_CHARS_KB3 + 1, &err) || nname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    tt::ScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    BOOL ex = (sslot->repo->notifications.find(fold_ascii_lower(nname)) != sslot->repo->notifications.end())
              ? TRUE : FALSE;
    lk.unlock();
    write_guest(exists, ex);
    return TRUE;
}

static WINAPI HANDLE tt_CreateStateChangeNotification(HANDLE state, const WCHAR *name)
{
    std::u16string nname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, nname, MAX_NAME_CHARS_KB3 + 1, &err) || nname.empty()) {
        tt_set_last_error(err ? err : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    tt::ScopedLock lk(g_state_mu);
    auto *sslot = lookup_slot_locked(g_state_handles, state, TAG_STATE_KB3);
    if (!sslot || !sslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return nullptr;
    }
    std::u16string key = fold_ascii_lower(nname);
    if (sslot->repo->notifications.find(key) == sslot->repo->notifications.end()) {
        if (sslot->repo->notifications.size() >= MAX_NOTIFIES_PER_REPO) {
            tt_set_last_error(ERR_OUTOFMEMORY_KB3);
            return nullptr;
        }
        sslot->repo->notifications.emplace(key, 0ULL);
    }
    uint16_t slot = 0, gen = 0;
    if (!alloc_slot_locked(g_notify_handles, g_notify_free, MAX_NOTIFY_HANDLES_KB3, slot, gen)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    g_notify_handles[slot].repo = sslot->repo;
    g_notify_handles[slot].name_key = std::move(key);
    return encode_handle(TAG_NOTIFY_KB3, gen, slot);
}

static WINAPI BOOL tt_CloseStateChangeNotification(HANDLE notify)
{
    tt::ScopedLock lk(g_state_mu);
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

static WINAPI BOOL tt_SubscribeStateChangeNotification(HANDLE notify, void *callback,
                                                       void *context, HANDLE *subscription)
{
    if (!subscription || !callback) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return FALSE;
    }
    if (!tt_probe_write(subscription, sizeof(HANDLE))) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    if (!tt_probe_read(callback, 1)) {
        tt_set_last_error(ERR_NOACCESS_KB3);
        return FALSE;
    }
    tt::ScopedLock lk(g_state_mu);
    auto *nslot = lookup_slot_locked(g_notify_handles, notify, TAG_NOTIFY_KB3);
    if (!nslot || !nslot->repo) {
        tt_set_last_error(ERR_INVALID_HANDLE_KB3);
        return FALSE;
    }
    auto repo = nslot->repo;
    auto nkey = nslot->name_key;
    uint16_t slot = 0, gen = 0;
    if (!alloc_slot_locked(g_sub_handles, g_sub_free, MAX_SUB_HANDLES_KB3, slot, gen)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return FALSE;
    }
    g_sub_handles[slot].repo = std::move(repo);
    g_sub_handles[slot].name_key = std::move(nkey);
    g_sub_handles[slot].callback = (STATE_CHANGE_CALLBACK_KB3)callback;
    g_sub_handles[slot].context = context;
    HANDLE sh = encode_handle(TAG_SUB_KB3, gen, slot);
    lk.unlock();
    memcpy(subscription, &sh, sizeof(sh));
    return TRUE;
}

static WINAPI BOOL tt_UnsubscribeStateChangeNotification(HANDLE subscription)
{
    tt::ScopedLock lk(g_state_mu);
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
        tt::ScopedLock lk(g_state_mu);
        auto *nslot = lookup_slot_locked(g_notify_handles, notify, TAG_NOTIFY_KB3);
        if (!nslot || !nslot->repo) {
            tt_set_last_error(ERR_INVALID_HANDLE_KB3);
            return FALSE;
        }
        auto nit = nslot->repo->notifications.find(nslot->name_key);
        if (nit != nslot->repo->notifications.end()) nit->second++;
        for (const auto &sub : g_sub_handles) {
            if (sub.active && sub.repo == nslot->repo && sub.name_key == nslot->name_key && sub.callback) {
                callbacks->emplace_back(sub.callback, sub.context);
            }
        }
    }
    /* Invoke guest callbacks outside the mutex with UnwindUndo to prevent SEH unwind leaks */
    if (!callbacks->empty()) {
        tt::UnwindUndo undo(callbacks.get(), undo_state_cb_snap, true);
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

constexpr size_t MAX_BEM_REFS_KB3      = 1024;
constexpr size_t MAX_BEM_CONTRACTS_KB3 = 512;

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
static std::vector<uint16_t>        g_bem_refs_free;
static std::vector<BemContractSlot> g_bem_contracts;
static std::vector<uint16_t>        g_bem_contracts_free;

static WINAPI HRESULT tt_BemCreateReference(const GUID *iid, void *interface_instance,
                                            BEM_FREE_CB_KB3 free_callback, void **reference)
{
    SaveLastError save_le;
    if (!reference) return HR_E_POINTER_KB3;
    if (!tt_probe_write(reference, sizeof(void *))) return HR_E_POINTER_KB3;
    void *zero = nullptr;
    memcpy(reference, &zero, sizeof(zero));
    if (!iid || !interface_instance) return HR_E_INVALID_KB3;
    GUID gid = {};
    if (!tt_probe_read_val(iid, &gid)) return HR_E_POINTER_KB3;
    if (free_callback && !tt_code_callable((const void *)free_callback)) return HR_E_POINTER_KB3;

    auto target = try_shared<BemRefTarget>();
    if (!target) return HR_E_OUTOFMEM_KB3;
    target->iid = gid;
    target->iface = interface_instance;
    target->free_cb = free_callback;
    target->refs = 1;

    tt::ScopedLock lk(g_bem_mu);
    uint16_t slot = 0, gen = 0;
    if (!alloc_slot_locked(g_bem_refs, g_bem_refs_free, MAX_BEM_REFS_KB3, slot, gen)) return HR_E_OUTOFMEM_KB3;
    g_bem_refs[slot].target = std::move(target);
    void *h = (void *)encode_handle(TAG_BEM_REF_KB3, gen, slot);
    lk.unlock();
    memcpy(reference, &h, sizeof(h));
    return HR_OK_KB3;
}

static WINAPI HRESULT tt_BemCopyReference(void *reference, void **copied_reference)
{
    SaveLastError save_le;
    if (!copied_reference) return HR_E_POINTER_KB3;
    if (!tt_probe_write(copied_reference, sizeof(void *))) return HR_E_POINTER_KB3;
    void *zero = nullptr;
    memcpy(copied_reference, &zero, sizeof(zero));
    if (!reference) return HR_E_INVALID_KB3;

    tt::ScopedLock lk(g_bem_mu);
    auto *src = lookup_slot_locked(g_bem_refs, (HANDLE)reference, TAG_BEM_REF_KB3);
    if (!src || !src->target) return HR_E_INVALID_KB3;
    auto target = src->target;
    uint16_t slot = 0, gen = 0;
    if (!alloc_slot_locked(g_bem_refs, g_bem_refs_free, MAX_BEM_REFS_KB3, slot, gen)) return HR_E_OUTOFMEM_KB3;
    target->refs++;
    g_bem_refs[slot].target = std::move(target);
    void *h = (void *)encode_handle(TAG_BEM_REF_KB3, gen, slot);
    lk.unlock();
    memcpy(copied_reference, &h, sizeof(h));
    return HR_OK_KB3;
}

static WINAPI void tt_BemFreeReference(void *reference)
{
    SaveLastError save_le;
    if (!reference) return;
    BEM_FREE_CB_KB3 cb = nullptr;
    void *iface = nullptr;
    {
        tt::ScopedLock lk(g_bem_mu);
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
    memcpy(contract, &zero, sizeof(zero));
    if (!dll_path || !extension_id || !contract_desc) return HR_E_INVALID_KB3;

    std::u16string path;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(dll_path, path, 4096, &err))
        return err == ERR_NOACCESS_KB3 ? HR_E_POINTER_KB3 : HR_E_INVALID_KB3;
    if (path.empty()) return HR_E_INVALID_KB3;
    GUID eid = {};
    if (!tt_probe_read_val(extension_id, &eid)) return HR_E_POINTER_KB3;
    if (!tt_probe_read(contract_desc, sizeof(DWORD))) return HR_E_POINTER_KB3;

    tt::ScopedLock lk(g_bem_mu);
    uint16_t slot = 0, gen = 0;
    if (!alloc_slot_locked(g_bem_contracts, g_bem_contracts_free, MAX_BEM_CONTRACTS_KB3, slot, gen)) return HR_E_OUTOFMEM_KB3;
    g_bem_contracts[slot].dll_path = std::move(path);
    g_bem_contracts[slot].extension_id = eid;
    g_bem_contracts[slot].contract_desc = contract_desc;
    g_bem_contracts[slot].host_contract = host_contract;
    void *h = (void *)encode_handle(TAG_BEM_CTR_KB3, gen, slot);
    lk.unlock();
    memcpy(contract, &h, sizeof(h));
    return HR_OK_KB3;
}

static WINAPI void tt_BemFreeContract(void *contract)
{
    SaveLastError save_le;
    if (!contract) return;
    tt::ScopedLock lk(g_bem_mu);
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
constexpr ULONG STM_MAX_CHUNK_KB3     = 16u * 1024u * 1024u;
constexpr ULONG STM_MAX_STREAM_KB3    = 64u * 1024u * 1024u;
constexpr ULONG STM_MAX_WALK_KB3      = 4096u;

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

static bool stm_validate(STM_STREAM_KB3 *s, NTSTATUS *st_out)
{
    if (!s) {
        *st_out = ST_INVALID_PARAM_KB3;
        return false;
    }
    if (!tt_probe_write(s, sizeof(*s))) {
        *st_out = ST_ACCESS_VIOLATION_KB3;
        return false;
    }
    if (s->Magic != STM_MAGIC_KB3 || (s->Head == nullptr) != (s->Tail == nullptr)) {
        *st_out = ST_INVALID_PARAM_KB3;
        return false;
    }
    return true;
}

static STM_CHUNK_KB3 *stm_alloc_chunk(ULONG payload_cap)
{
    if (payload_cap > STM_MAX_STREAM_KB3) return nullptr;
    size_t alloc_sz = sizeof(STM_CHUNK_KB3) + (size_t)payload_cap;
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
    STM_CHUNK_KB3 *cur = head;
    for (ULONG i = 0; cur && i < STM_MAX_WALK_KB3; i++) {
        STM_CHUNK_KB3 hdr = {};
        if (!tt_probe_read_val(cur, &hdr)) break;
        STM_CHUNK_KB3 *next = hdr.Next;
        tt_heap_free_checked(cur);
        if (next == cur) break;
        cur = next;
    }
}

static bool stm_copy_out(const STM_STREAM_KB3 *s, uint8_t *dst, ULONG dst_cap)
{
    if (s->TotalSize > dst_cap) return false;
    ULONG copied = 0;
    if (s->FlatBuffer && s->FlatSize > 0 && !s->Head) {
        ULONG n = std::min(s->TotalSize, s->FlatSize);
        if (n > 0) {
            if (!tt_probe_read(s->FlatBuffer, n)) return false;
            memcpy(dst, s->FlatBuffer, n);
            copied += n;
        }
    } else if (s->FlatBuffer && s->FlatSize > 0 && s->Head) {
        /* Prefix data in FlatBuffer (filled up to FlatSize before spilling to chunks) */
        ULONG n = std::min(s->TotalSize, s->FlatSize);
        if (n > 0) {
            if (!tt_probe_read(s->FlatBuffer, n)) return false;
            memcpy(dst, s->FlatBuffer, n);
            copied += n;
        }
    }
    STM_CHUNK_KB3 *cur = s->Head;
    for (ULONG i = 0; cur && copied < s->TotalSize && i < STM_MAX_WALK_KB3; i++) {
        STM_CHUNK_KB3 hdr = {};
        if (!tt_probe_read_val(cur, &hdr)) return false;
        ULONG take = std::min(hdr.Used, s->TotalSize - copied);
        if (take > 0) {
            const uint8_t *src = stm_chunk_data(cur);
            if (!tt_probe_read(src, take)) return false;
            memcpy(dst + copied, src, take);
            copied += take;
        }
        cur = hdr.Next;
    }
    return copied == s->TotalSize;
}

static void *stm_reserve_impl(STM_STREAM_KB3 *s, ULONG size, ULONG alignment, NTSTATUS *st_out)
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
    ULONG max_sz = (s->MaxSize && s->MaxSize <= STM_MAX_STREAM_KB3) ? s->MaxSize : STM_MAX_STREAM_KB3;
    uint64_t pad = (align - (s->TotalSize % align)) % align;
    uint64_t need_total = (uint64_t)s->TotalSize + pad + (uint64_t)size;
    if (need_total > (uint64_t)max_sz) {
        *st_out = ST_BUFFER_OVERFLOW_KB3;
        return nullptr;
    }

    /* Fast path: fits directly inside FlatBuffer when no chunks have been spilled yet */
    if (!s->Head && s->FlatBuffer && need_total <= (uint64_t)s->FlatSize) {
        uint8_t *base = (uint8_t *)s->FlatBuffer;
        if (pad > 0) {
            if (!tt_probe_write(base + s->TotalSize, (size_t)pad)) {
                *st_out = ST_ACCESS_VIOLATION_KB3;
                return nullptr;
            }
            memset(base + s->TotalSize, 0, (size_t)pad);
        }
        void *ret = base + s->TotalSize + pad;
        if (size > 0 && !tt_probe_write(ret, size)) {
            *st_out = ST_ACCESS_VIOLATION_KB3;
            return nullptr;
        }
        s->TotalSize = (ULONG)need_total;
        return ret;
    }

    /* If we have partial data in FlatBuffer and need to spill into chunks, migrate FlatBuffer prefix
     * into a chunk so chunk-stream accounting stays exact (TotalSize == sum(chunk.Used)). */
    if (!s->Head && s->FlatBuffer && s->TotalSize > 0) {
        ULONG cap = std::max(s->ChunkSize ? s->ChunkSize : STM_DEF_CHUNK_KB3, s->TotalSize);
        STM_CHUNK_KB3 *first = stm_alloc_chunk(cap);
        if (!first) {
            *st_out = ST_INSUFFICIENT_RES_KB3;
            return nullptr;
        }
        if (!tt_probe_read(s->FlatBuffer, s->TotalSize)) {
            tt_heap_free(first);
            *st_out = ST_ACCESS_VIOLATION_KB3;
            return nullptr;
        }
        memcpy(stm_chunk_data(first), s->FlatBuffer, s->TotalSize);
        first->Used = s->TotalSize;
        s->Head = s->Tail = first;
        if (!(s->Flags & STM_FLAG_EXT_FLAT_KB3)) tt_heap_free_checked(s->FlatBuffer);
        s->FlatBuffer = nullptr;
        s->FlatSize = 0;
        s->Flags &= ~STM_FLAG_EXT_FLAT_KB3;
    } else if (!s->Head && s->FlatBuffer && s->TotalSize == 0) {
        if (!(s->Flags & STM_FLAG_EXT_FLAT_KB3)) tt_heap_free_checked(s->FlatBuffer);
        s->FlatBuffer = nullptr;
        s->FlatSize = 0;
        s->Flags &= ~STM_FLAG_EXT_FLAT_KB3;
    }

    /* Check if tail chunk has room for pad + size */
    if (s->Tail) {
        STM_CHUNK_KB3 hdr = {};
        if (!tt_probe_write(s->Tail, sizeof(STM_CHUNK_KB3)) || !tt_probe_read_val(s->Tail, &hdr)) {
            *st_out = ST_ACCESS_VIOLATION_KB3;
            return nullptr;
        }
        if (hdr.Capacity > STM_MAX_STREAM_KB3 || hdr.Used > hdr.Capacity) {
            *st_out = ST_INVALID_PARAM_KB3;
            return nullptr;
        }
        uint64_t rem = (uint64_t)(hdr.Capacity - hdr.Used);
        if (pad + (uint64_t)size <= rem) {
            uint8_t *dst = stm_chunk_data(s->Tail) + hdr.Used;
            if (pad + (uint64_t)size > 0 && !tt_probe_write(dst, (size_t)(pad + size))) {
                *st_out = ST_ACCESS_VIOLATION_KB3;
                return nullptr;
            }
            if (pad > 0) memset(dst, 0, (size_t)pad);
            void *ret = dst + pad;
            s->Tail->Used = (ULONG)(hdr.Used + pad + size);
            s->TotalSize = (ULONG)need_total;
            return ret;
        }
    }

    /* Allocate new chunk big enough for pad + size */
    ULONG def_chunk = s->ChunkSize ? s->ChunkSize : STM_DEF_CHUNK_KB3;
    ULONG need_chunk = (ULONG)(pad + size);
    ULONG cap = std::max(def_chunk, need_chunk);
    if (cap > STM_MAX_STREAM_KB3) cap = need_chunk;
    STM_CHUNK_KB3 *nc = stm_alloc_chunk(cap);
    if (!nc) {
        *st_out = ST_INSUFFICIENT_RES_KB3;
        return nullptr;
    }
    if (pad > 0) memset(stm_chunk_data(nc), 0, (size_t)pad);
    void *ret = stm_chunk_data(nc) + pad;
    nc->Used = (ULONG)(pad + size);
    if (!s->Head || !s->Tail) {
        s->Head = s->Tail = nc;
    } else {
        s->Tail->Next = nc;
        s->Tail = nc;
    }
    s->TotalSize = (ULONG)need_total;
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

    ULONG cs = chunk_size ? std::min(chunk_size, STM_MAX_CHUNK_KB3) : STM_DEF_CHUNK_KB3;
    ULONG ms = max_size ? std::min(max_size, STM_MAX_STREAM_KB3) : STM_MAX_STREAM_KB3;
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
    memcpy(stream, &init, sizeof(init));
    return ST_OK_KB3;
}

static WINAPI void tt_StmDeinitialize(STM_STREAM_KB3 *stream)
{
    SaveLastError save_le;
    NTSTATUS st = 0;
    if (!stm_validate(stream, &st)) return;
    stm_free_chunks(stream->Head);
    if (stream->FlatBuffer && !(stream->Flags & STM_FLAG_EXT_FLAT_KB3)) {
        tt_heap_free_checked(stream->FlatBuffer);
    }
    memset(stream, 0, sizeof(*stream));
}

static WINAPI void *tt_StmAllocateFlat(STM_STREAM_KB3 *stream, ULONG size)
{
    NTSTATUS st = 0;
    if (!stm_validate(stream, &st)) {
        tt_set_last_error(st == ST_ACCESS_VIOLATION_KB3 ? ERR_NOACCESS_KB3 : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    ULONG max_sz = (stream->MaxSize && stream->MaxSize <= STM_MAX_STREAM_KB3) ? stream->MaxSize : STM_MAX_STREAM_KB3;
    if (size > max_sz) {
        tt_set_last_error(ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    if (stream->TotalSize > 0 && size < stream->TotalSize) {
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_KB3);
        return nullptr;
    }
    size_t alloc_sz = size ? (size_t)size : 1u;
    void *flat = tt_heap_alloc(alloc_sz, true);
    if (!flat) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    if (stream->TotalSize > 0) {
        if (!stm_copy_out(stream, (uint8_t *)flat, size)) {
            tt_heap_free(flat);
            tt_set_last_error(ERR_NOACCESS_KB3);
            return nullptr;
        }
    }
    stm_free_chunks(stream->Head);
    stream->Head = stream->Tail = nullptr;
    if (stream->FlatBuffer && !(stream->Flags & STM_FLAG_EXT_FLAT_KB3)) {
        tt_heap_free_checked(stream->FlatBuffer);
    }
    stream->FlatBuffer = flat;
    stream->FlatSize = size;
    stream->Flags &= ~STM_FLAG_EXT_FLAT_KB3;
    return flat;
}

static WINAPI void *tt_StmReserve(STM_STREAM_KB3 *stream, ULONG size, ULONG alignment)
{
    NTSTATUS st = 0;
    if (!stm_validate(stream, &st)) {
        tt_set_last_error(st == ST_ACCESS_VIOLATION_KB3 ? ERR_NOACCESS_KB3 : ERR_INVALID_PARAMETER_KB3);
        return nullptr;
    }
    void *p = stm_reserve_impl(stream, size, alignment, &st);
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
    if (!stm_validate(stream, &st)) return st;
    if (size == 0) return ST_OK_KB3;
    if (!data) return ST_INVALID_PARAM_KB3;
    if (!tt_probe_read(data, size)) return ST_ACCESS_VIOLATION_KB3;
    void *dst = stm_reserve_impl(stream, size, 1u, &st);
    if (!dst) return st;
    memcpy(dst, data, size);
    return ST_OK_KB3;
}

static WINAPI NTSTATUS tt_StmCoalesceChunks(STM_STREAM_KB3 *stream, void *dest_buf, ULONG dest_size)
{
    SaveLastError save_le;
    NTSTATUS st = 0;
    if (!stm_validate(stream, &st)) return st;

    if (dest_buf) {
        if (dest_size < stream->TotalSize) return ST_BUFFER_TOO_SMALL_KB3;
        if (stream->TotalSize > 0) {
            if (!tt_probe_write(dest_buf, stream->TotalSize)) return ST_ACCESS_VIOLATION_KB3;
            if (!stm_copy_out(stream, (uint8_t *)dest_buf, dest_size)) return ST_ACCESS_VIOLATION_KB3;
        }
        return ST_OK_KB3;
    }

    /* Internal coalesce into a single guest-heap FlatBuffer */
    if (!stream->Head) return ST_OK_KB3;
    if (stream->TotalSize > STM_MAX_STREAM_KB3) return ST_BUFFER_OVERFLOW_KB3;
    size_t alloc_sz = stream->TotalSize ? (size_t)stream->TotalSize : 1u;
    void *flat = tt_heap_alloc(alloc_sz, true);
    if (!flat) return ST_INSUFFICIENT_RES_KB3;
    if (stream->TotalSize > 0 && !stm_copy_out(stream, (uint8_t *)flat, stream->TotalSize)) {
        tt_heap_free(flat);
        return ST_ACCESS_VIOLATION_KB3;
    }
    stm_free_chunks(stream->Head);
    stream->Head = stream->Tail = nullptr;
    if (stream->FlatBuffer && !(stream->Flags & STM_FLAG_EXT_FLAT_KB3)) {
        tt_heap_free_checked(stream->FlatBuffer);
    }
    stream->FlatBuffer = flat;
    stream->FlatSize = stream->TotalSize;
    stream->Flags &= ~STM_FLAG_EXT_FLAT_KB3;
    return ST_OK_KB3;
}

static WINAPI NTSTATUS tt_StmReduceSize(STM_STREAM_KB3 *stream, ULONG new_size)
{
    SaveLastError save_le;
    NTSTATUS st = 0;
    if (!stm_validate(stream, &st)) return st;
    if (new_size > stream->TotalSize) return ST_INVALID_PARAM_KB3;
    if (new_size == stream->TotalSize) return ST_OK_KB3;

    if (!stream->Head) {
        stream->TotalSize = new_size;
        return ST_OK_KB3;
    }

    ULONG keep = new_size;
    STM_CHUNK_KB3 *cur = stream->Head;
    STM_CHUNK_KB3 *new_tail = nullptr;
    STM_CHUNK_KB3 *to_free = nullptr;
    for (ULONG i = 0; cur && i < STM_MAX_WALK_KB3; i++) {
        STM_CHUNK_KB3 hdr = {};
        if (!tt_probe_read_val(cur, &hdr)) return ST_ACCESS_VIOLATION_KB3;
        if (keep == 0) {
            to_free = cur;
            break;
        }
        if (hdr.Used >= keep) {
            if (!tt_probe_write(cur, sizeof(STM_CHUNK_KB3))) return ST_ACCESS_VIOLATION_KB3;
            cur->Used = keep;
            to_free = hdr.Next;
            cur->Next = nullptr;
            new_tail = cur;
            keep = 0;
            break;
        }
        keep -= hdr.Used;
        new_tail = cur;
        cur = hdr.Next;
    }
    if (!new_tail) {
        stream->Head = stream->Tail = nullptr;
    } else {
        stream->Tail = new_tail;
    }
    stm_free_chunks(to_free);
    stream->TotalSize = new_size;
    return ST_OK_KB3;
}

static WINAPI NTSTATUS tt_StmAlignSize(STM_STREAM_KB3 *stream)
{
    SaveLastError save_le;
    NTSTATUS st = 0;
    if (!stm_validate(stream, &st)) return st;
    ULONG rem = stream->TotalSize & 7u;
    if (rem == 0) return ST_OK_KB3;
    ULONG pad = 8u - rem;
    void *p = stm_reserve_impl(stream, pad, 1u, &st);
    if (!p) return st;
    memset(p, 0, pad);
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
    if (!tt_probe_write(out_data, sizeof(DWORD))) return (LONG)ERR_NOACCESS_KB3;
    DWORD zero = 0;
    memcpy(out_data, &zero, sizeof(zero));
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_QuirkGetData2(const void *quirk_desc, void *out_data)
{
    SaveLastError save_le;
    if (!quirk_desc || !out_data) return (LONG)ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_read(quirk_desc, sizeof(DWORD))) return (LONG)ERR_NOACCESS_KB3;
    if (!tt_probe_write(out_data, sizeof(DWORD))) return (LONG)ERR_NOACCESS_KB3;
    DWORD zero = 0;
    memcpy(out_data, &zero, sizeof(zero));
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
        if (!tt_probe_write(enabled_out, sizeof(BOOL))) {
            tt_set_last_error(ERR_NOACCESS_KB3);
            return FALSE;
        }
        BOOL no = FALSE;
        memcpy(enabled_out, &no, sizeof(no));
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
    BOOL no = FALSE;
    memcpy(enabled, &no, sizeof(no));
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
    if (!tt_probe_copy_wstr_err(pkg_full_name, pfn, 256, &err) || pfn.empty())
        return (LONG)(err ? err : ERR_INVALID_PARAMETER_KB3);
    BOOL no = FALSE;
    memcpy(enabled, &no, sizeof(no));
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
    if (!tt_probe_copy_wstr_err(pkg_full_name, pfn, 256, &err) || pfn.empty())
        return (LONG)(err ? err : ERR_INVALID_PARAMETER_KB3);
    if (app_name) {
        std::u16string an;
        if (!tt_probe_copy_wstr_err(app_name, an, 256, &err)) return (LONG)err;
    }
    BOOL no = FALSE;
    memcpy(enabled, &no, sizeof(no));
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
    if (!tt_probe_copy_wstr_err(pkg_full_name, pfn, 256, &err) || pfn.empty())
        return (LONG)(err ? err : ERR_INVALID_PARAMETER_KB3);
    BOOL no = FALSE;
    memcpy(enabled, &no, sizeof(no));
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
    if (!tt_probe_copy_wstr_err(pkg_full_name, pfn, 256, &err) || pfn.empty())
        return (LONG)(err ? err : ERR_INVALID_PARAMETER_KB3);
    if (quirk_info && !tt_probe_read(quirk_info, sizeof(DWORD)))
        return (LONG)ERR_NOACCESS_KB3;
    BOOL no = FALSE;
    memcpy(enabled, &no, sizeof(no));
    return ERROR_SUCCESS;
}

/* =========================================================================
 * GROUP 5: Group Policy Internal (22 exports, userenv.h / gpapi ABI)
 * ========================================================================= */

constexpr size_t MAX_GP_CRITSECS_KB3  = 256;
constexpr size_t MAX_GP_NOTIFIES_KB3  = 256;
constexpr size_t MAX_GP_SYNCSIDS_KB3  = 128;
constexpr size_t MAX_GPO_FREE_WALK    = 256;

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
static uint32_t g_gp_depth[2] = { 0, 0 };
static std::vector<GpCritSecSlot> g_gp_critsecs;
static std::vector<uint16_t> g_gp_critsecs_free;
static std::vector<GpNotifyEntry> g_gp_notifies;
static std::unordered_map<std::u16string, bool> g_gp_force_sync;
static std::deque<std::u16string> g_gp_force_sync_order;

static void signal_gp_events(bool machine)
{
    std::vector<tt_object *> to_signal;
    std::vector<tt_object *> to_release;
    {
        tt::ScopedLock lk(g_gp_mu);
        for (auto it = g_gp_notifies.begin(); it != g_gp_notifies.end(); ) {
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
    if (!tt_probe_write(visible, sizeof(BOOL))) return ERR_NOACCESS_KB3;
    BOOL no = FALSE;
    memcpy(visible, &no, sizeof(no));
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_AreThereVisibleShutdownScriptsInternal(BOOL *visible)
{
    SaveLastError save_le;
    if (!visible) return ERR_INVALID_PARAMETER_KB3;
    if (!tt_probe_write(visible, sizeof(BOOL))) return ERR_NOACCESS_KB3;
    BOOL no = FALSE;
    memcpy(visible, &no, sizeof(no));
    return ERROR_SUCCESS;
}

static WINAPI HANDLE tt_EnterCriticalPolicySectionInternal(BOOL machine)
{
    uint64_t me = tt_issuer();
    if (me == 0) me = 1;
    int idx = machine ? 1 : 0;
    tt::ScopedLock lk(g_gp_mu);
    while (!(g_gp_depth[idx] == 0 || g_gp_owner[idx] == me))
        pthread_cond_wait(&g_gp_cs_cv, &g_gp_mu);
    uint16_t slot = 0, gen = 0;
    if (!alloc_slot_locked(g_gp_critsecs, g_gp_critsecs_free, MAX_GP_CRITSECS_KB3, slot, gen)) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return nullptr;
    }
    g_gp_owner[idx] = me;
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
        tt::ScopedLock lk(g_gp_mu);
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
        if (!tt_probe_copy_wstr_err(user_sid, key, 256, &err)) return err;
        if (key.empty()) key = u"MACHINE";
        else key = fold_ascii_lower(key);
    }
    tt::ScopedLock lk(g_gp_mu);
    if (g_gp_force_sync.find(key) == g_gp_force_sync.end()) {
        if (g_gp_force_sync.size() >= MAX_GP_SYNCSIDS_KB3 && !g_gp_force_sync_order.empty()) {
            g_gp_force_sync.erase(g_gp_force_sync_order.front());
            g_gp_force_sync_order.pop_front();
        }
        g_gp_force_sync_order.push_back(key);
    }
    g_gp_force_sync[key] = true;
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_FreeGPOListInternalA(void *gpo_list)
{
    if (!gpo_list) return TRUE;
    GROUP_POLICY_OBJECTA_KB3 *cur = (GROUP_POLICY_OBJECTA_KB3 *)gpo_list;
    for (size_t i = 0; cur && i < MAX_GPO_FREE_WALK; i++) {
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
        if (node.pNext == cur) break;
        cur = node.pNext;
    }
    return TRUE;
}

static WINAPI BOOL tt_FreeGPOListInternalW(void *gpo_list)
{
    if (!gpo_list) return TRUE;
    GROUP_POLICY_OBJECTW_KB3 *cur = (GROUP_POLICY_OBJECTW_KB3 *)gpo_list;
    for (size_t i = 0; cur && i < MAX_GPO_FREE_WALK; i++) {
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
        if (node.pNext == cur) break;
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
        if (!tt_probe_copy_wstr_err(mgmt_product, mp, 256, &err)) return err;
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
        if (!tt_probe_copy_astr_err(machine_name, mn, 260, &err)) return err;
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
        if (!tt_probe_copy_wstr_err(machine_name, mn, 260, &err)) return err;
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
    if (name && !tt_probe_copy_astr_err(name, tmp, 260, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (host_name && !tt_probe_copy_astr_err(host_name, tmp, 260, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (computer_name && !tt_probe_copy_astr_err(computer_name, tmp, 260, &err)) {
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
    if (name && !tt_probe_copy_wstr_err(name, tmp, 260, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (host_name && !tt_probe_copy_wstr_err(host_name, tmp, 260, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (computer_name && !tt_probe_copy_wstr_err(computer_name, tmp, 260, &err)) {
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
        if (!tt_probe_copy_wstr_err(user_sid, key, 256, &err)) return err;
        if (key.empty()) key = u"MACHINE";
        else key = fold_ascii_lower(key);
    }
    bool forced = false;
    {
        tt::ScopedLock lk(g_gp_mu);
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
        if (!tt_probe_copy_wstr_err(user_sid, tmp, 256, &err)) return err;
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
        if (!tt_probe_copy_wstr_err(user_sid, tmp, 256, &err)) return err;
    }
    BOOL yes = TRUE;
    memcpy(completed, &yes, sizeof(yes));
    if (status) {
        DWORD ok = ERROR_SUCCESS;
        memcpy(status, &ok, sizeof(ok));
    }
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_IsSyncForegroundPolicyRefresh(HANDLE user_token, BOOL machine)
{
    (void)user_token;
    tt::ScopedLock lk(g_gp_mu);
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
    bool ok = true;
    {
        tt::ScopedLock lk(g_gp_mu);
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
            if (g_gp_notifies.size() >= MAX_GP_NOTIFIES_KB3) {
                /* Prune closed or recycled event handles */
                for (auto it = g_gp_notifies.begin(); it != g_gp_notifies.end(); ) {
                    tt_object *live = tt_handle_get(it->ev, TT_OBJ_EVENT);
                    if (live != it->obj) {
                        if (live) to_release.push_back(live);
                        if (it->obj) to_release.push_back(it->obj);
                        it = g_gp_notifies.erase(it);
                    } else {
                        if (live) to_release.push_back(live);
                        ++it;
                    }
                }
            }
            if (g_gp_notifies.size() >= MAX_GP_NOTIFIES_KB3) {
                to_release.push_back(o);
                ok = false;
            } else {
                g_gp_notifies.push_back({ event_handle, o, machine != FALSE });
            }
        }
    }
    for (tt_object *r : to_release) tt_object_release(r);
    if (!ok) {
        tt_set_last_error(ERR_OUTOFMEMORY_KB3);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_UnregisterGPNotificationInternal(HANDLE event_handle)
{
    tt_object *cur = tt_handle_get(event_handle, TT_OBJ_EVENT);
    std::vector<tt_object *> to_release;
    bool found = false;
    {
        tt::ScopedLock lk(g_gp_mu);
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

static bool st_read_wstr_w705(const WCHAR *s, std::u16string &out, size_t max_cch = 2048)
{
    return tt_read_guest_wstr(s, out, max_cch);
}

static bool st_copy_wstr_out(const std::u16string &src, WCHAR *buf, DWORD cchBuf, DWORD *pNeedBytes, bool bytes_mode)
{
    DWORD need_cch = (DWORD)(src.size() + 1);
    DWORD need_bytes = need_cch * (DWORD)sizeof(WCHAR);
    if (pNeedBytes && tt_mem_writable(pNeedBytes, sizeof(DWORD)))
        *pNeedBytes = bytes_mode ? need_bytes : need_cch;
    DWORD cap_cch = bytes_mode ? (cchBuf / (DWORD)sizeof(WCHAR)) : cchBuf;
    if (!buf || cap_cch < need_cch) return false;
    if (!tt_mem_writable(buf, need_bytes)) return false;
    memcpy(buf, src.data(), src.size() * sizeof(WCHAR));
    buf[src.size()] = 0;
    return true;
}

/* ---- 1. Persisted Registry / File Location (9) ---- */
static std::u16string persisted_reg_path(const std::u16string &id, const std::u16string &defPath)
{
    if (!defPath.empty()) return defPath;
    std::u16string r = u"Software\\Microsoft\\Windows\\CurrentVersion\\State\\";
    r += id;
    return r;
}

static WINAPI DWORD tt_GetPersistedRegistryLocationW(const WCHAR *stateId, const WCHAR *defaultRegPath,
                                                     WCHAR *outBuf, DWORD outBufBytes, DWORD *pBytesNeeded)
{
    std::u16string id, defp;
    if (!st_read_wstr_w705(stateId, id, 512) || id.empty()) return ERROR_INVALID_PARAMETER;
    if (defaultRegPath && !st_read_wstr_w705(defaultRegPath, defp, 1024)) return ERROR_INVALID_PARAMETER;
    std::u16string res = persisted_reg_path(id, defp);
    if (!st_copy_wstr_out(res, outBuf, outBufBytes, pBytesNeeded, true)) return ERROR_MORE_DATA;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetPersistedFileLocationW(const WCHAR *stateId, const WCHAR *defaultPath,
                                                 const WCHAR *fileExt, WCHAR *outBuf, DWORD outBufCch, DWORD *pCchNeeded)
{
    std::u16string id, defp, ext;
    if (!st_read_wstr_w705(stateId, id, 512) || id.empty()) return ERROR_INVALID_PARAMETER;
    if (defaultPath && !st_read_wstr_w705(defaultPath, defp, 1024)) return ERROR_INVALID_PARAMETER;
    if (fileExt && !st_read_wstr_w705(fileExt, ext, 128)) return ERROR_INVALID_PARAMETER;
    std::u16string res = !defp.empty() ? defp : (u"C:\\ProgramData\\" + id);
    if (!ext.empty()) res += ext;
    if (!st_copy_wstr_out(res, outBuf, outBufCch, pCchNeeded, false)) return ERROR_INSUFFICIENT_BUFFER;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetPersistedRegistryValueW(const WCHAR *stateId, const WCHAR *defaultRegPath,
                                                  const WCHAR *subKey, const WCHAR *value, DWORD flags,
                                                  DWORD *pType, void *pvData, DWORD cbData, DWORD *pcbData)
{
    std::u16string id, defp, sub, val;
    if (!st_read_wstr_w705(stateId, id, 512) || id.empty()) return ERROR_INVALID_PARAMETER;
    if (defaultRegPath && !st_read_wstr_w705(defaultRegPath, defp, 1024)) return ERROR_INVALID_PARAMETER;
    if (subKey && !st_read_wstr_w705(subKey, sub, 1024)) return ERROR_INVALID_PARAMETER;
    if (value && !st_read_wstr_w705(value, val, 512)) return ERROR_INVALID_PARAMETER;
    std::u16string full = persisted_reg_path(id, defp);
    if (!sub.empty()) { full.push_back(u'\\'); full += sub; }
    static void *s_;
    auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *))
        tt_cached_builtin(&s_, "advapi32", "RegGetValueW");
    if (!fn) return ERROR_FILE_NOT_FOUND;
    DWORD sz = cbData;
    LONG r = fn((HANDLE)(uintptr_t)0x80000002u /* HKEY_LOCAL_MACHINE */, (const WCHAR *)full.c_str(),
                value, flags ? flags : 0xFFFFu /* RRF_RT_ANY */, pType, pvData, &sz);
    if (pcbData && tt_mem_writable(pcbData, sizeof(DWORD))) *pcbData = sz;
    return (DWORD)r;
}

static WINAPI DWORD tt_SetPersistedRegistryValue(const WCHAR *stateId, const WCHAR *defaultRegPath,
                                                 const WCHAR *subKey, const WCHAR *value, DWORD type,
                                                 const void *data, DWORD cbData)
{
    std::u16string id, defp, sub, val;
    if (!st_read_wstr_w705(stateId, id, 512) || id.empty()) return ERROR_INVALID_PARAMETER;
    if (defaultRegPath && !st_read_wstr_w705(defaultRegPath, defp, 1024)) return ERROR_INVALID_PARAMETER;
    if (subKey && !st_read_wstr_w705(subKey, sub, 1024)) return ERROR_INVALID_PARAMETER;
    if (value && !st_read_wstr_w705(value, val, 512)) return ERROR_INVALID_PARAMETER;
    std::u16string full = persisted_reg_path(id, defp);
    if (!sub.empty()) { full.push_back(u'\\'); full += sub; }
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

static WINAPI DWORD tt_SetPersistedRegistryDWORD(const WCHAR *stateId, const WCHAR *defaultRegPath,
                                                 const WCHAR *subKey, const WCHAR *value, DWORD dw)
{
    return tt_SetPersistedRegistryValue(stateId, defaultRegPath, subKey, value, 4 /* REG_DWORD */, &dw, sizeof(dw));
}

static WINAPI DWORD tt_SetPersistedRegistryBOOL(const WCHAR *stateId, const WCHAR *defaultRegPath,
                                                const WCHAR *subKey, const WCHAR *value, BOOL b)
{
    DWORD dw = b ? 1u : 0u;
    return tt_SetPersistedRegistryValue(stateId, defaultRegPath, subKey, value, 4 /* REG_DWORD */, &dw, sizeof(dw));
}

static WINAPI DWORD tt_SetPersistedRegistryString(const WCHAR *stateId, const WCHAR *defaultRegPath,
                                                  const WCHAR *subKey, const WCHAR *value, const WCHAR *str)
{
    std::u16string s;
    if (!st_read_wstr_w705(str, s, 4096)) return ERROR_INVALID_PARAMETER;
    return tt_SetPersistedRegistryValue(stateId, defaultRegPath, subKey, value, 1 /* REG_SZ */,
                                        str, (DWORD)((s.size() + 1) * sizeof(WCHAR)));
}

static WINAPI DWORD tt_DeletePersistedRegistryValue(const WCHAR *stateId, const WCHAR *defaultRegPath,
                                                    const WCHAR *subKey, const WCHAR *value)
{
    std::u16string id, defp, sub, val;
    if (!st_read_wstr_w705(stateId, id, 512) || id.empty()) return ERROR_INVALID_PARAMETER;
    if (defaultRegPath && !st_read_wstr_w705(defaultRegPath, defp, 1024)) return ERROR_INVALID_PARAMETER;
    if (subKey && !st_read_wstr_w705(subKey, sub, 1024)) return ERROR_INVALID_PARAMETER;
    if (value && !st_read_wstr_w705(value, val, 512)) return ERROR_INVALID_PARAMETER;
    std::u16string full = persisted_reg_path(id, defp);
    if (!sub.empty()) { full.push_back(u'\\'); full += sub; }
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
    uintptr_t k = g_test_next; g_test_next += 4;
    if (!g_test_next) g_test_next = 0x54530001u;
    memcpy(o.guid, &k, sizeof(k));
    g_test_map[k] = o;
    pthread_mutex_unlock(&g_test_lock);
    if (guidOut && tt_mem_writable(guidOut, 16)) memcpy(guidOut, o.guid, 16);
    return (HANDLE)k;
}

static WINAPI HANDLE tt_TestOpen(DWORD testId, DWORD options, DWORD flags, void *guidOut)
{
    (void)options; (void)flags;
    HANDLE h = nullptr;
    uint8_t guid[16] = {};
    {
        tt::ScopedLock lk(g_test_lock);
        for (const auto &kv : g_test_map) {
            if (kv.second.test_id == testId) {
                memcpy(guid, kv.second.guid, 16);
                h = (HANDLE)kv.first;
                break;
            }
        }
    }
    if (h && guidOut && tt_mem_writable(guidOut, 16)) memcpy(guidOut, guid, 16);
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
    if (ok) memset(dataOut, 0, 16);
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
};
static pthread_mutex_t g_wil_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uintptr_t, WilWatcher> g_wil_map;
static uintptr_t g_wil_next = 0x57490001u;

static WINAPI HRESULT_W705 tt_WilFailureWatcherSubscribe(void (WINAPI *cb)(void *, const void *), void *ctx, DWORD flags, void **subOut)
{
    (void)flags;
    if (!cb || !tt_code_callable((const void *)cb) || !subOut || !tt_mem_writable(subOut, sizeof(void *)))
        return (HRESULT_W705)0x80070057;
    pthread_mutex_lock(&g_wil_lock);
    uintptr_t k = g_wil_next; g_wil_next += 4;
    if (!g_wil_next) g_wil_next = 0x57490001u;
    g_wil_map[k] = { cb, ctx, false };
    pthread_mutex_unlock(&g_wil_lock);
    *subOut = (void *)k;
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
    tt::UnwindUndo undo(snap.get(), undo_wil_snap, true);
    for (const auto &w : *snap) {
        if (!tt_code_callable((const void *)w.first)) continue;
        tt::AppCall app;
        w.first(w.second, info);
    }
}

/* ---- 4. __FC_* Feature Configuration (5) ---- */
static WINAPI DWORD tt___FC_Query_Config(DWORD featureId, DWORD type, ULONG64 *stamp, void *outCfg)
{
    (void)featureId; (void)type;
    if (stamp && tt_mem_writable(stamp, sizeof(ULONG64))) *stamp = 1;
    if (outCfg && tt_mem_writable(outCfg, 12)) memset(outCfg, 0, 12);
    return 1168u; /* ERROR_NOT_FOUND */
}
static WINAPI DWORD tt___FC_Query_System(ULONG64 *stamp, void *outSys)
{
    if (stamp && tt_mem_writable(stamp, sizeof(ULONG64))) *stamp = 1;
    if (outSys && tt_mem_writable(outSys, 8)) memset(outSys, 0, 8);
    return ERROR_SUCCESS;
}
static WINAPI void tt___FC_Report(DWORD featureId, DWORD kind, DWORD variant, const void *ctx)
{
    (void)featureId; (void)kind; (void)variant; (void)ctx;
}
static WINAPI DWORD tt___FC_Subscribe(void **subOut, void (WINAPI *cb)(void *), void *ctx)
{
    (void)cb; (void)ctx;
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
static WINAPI NTSTATUS tt_GetFeatureToggleConfiguration(DWORD id, ULONG64 *stamp, void *cfg)
{
    (void)id;
    if (stamp && tt_mem_writable(stamp, sizeof(ULONG64))) *stamp = 1;
    if (cfg && tt_mem_writable(cfg, 8)) memset(cfg, 0, 8);
    return (NTSTATUS)0xC0000225; /* STATUS_NOT_FOUND */
}
static WINAPI NTSTATUS tt_GetFeatureTogglesChangeToken(ULONG64 *token)
{
    if (!token || !tt_mem_writable(token, sizeof(ULONG64))) return (NTSTATUS)0xC000000D;
    *token = 1;
    return 0;
}
static WINAPI void tt_NotifyFeatureToggleUsage(DWORD id, DWORD kind) { (void)id; (void)kind; }
static WINAPI void tt_LogStagedFeatureUsage(DWORD id, DWORD kind, DWORD flags) { (void)id; (void)kind; (void)flags; }
static WINAPI void tt_RecordFeatureUsage2(DWORD id, DWORD kind, DWORD flags, const char *origin)
{
    (void)id; (void)kind; (void)flags; (void)origin;
}
static WINAPI HRESULT_W705 tt_SubscribeFeatureUsageFlush(void **sub, void (WINAPI *cb)(void *), void *ctx)
{
    (void)cb; (void)ctx;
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

static int g_kb_argc = 0;
static WCHAR **g_kb_wargv = nullptr;

static WINAPI BOOL tt_KernelbasePostInit(void)
{
    static void *s_a, *s_w;
    auto pa = (int *(CDECL *)(void))tt_cached_builtin(&s_a, "msvcrt", "__p___argc");
    auto pw = (WCHAR ***(CDECL *)(void))tt_cached_builtin(&s_w, "msvcrt", "__p___wargv");
    if (pa) { int *p = pa(); if (p) g_kb_argc = *p; }
    if (pw) { WCHAR ***p = pw(); if (p) g_kb_wargv = *p; }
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
    TT_X(__FC_Unsubscribe),
    { "__argc", (void *)&g_kb_argc },
    { "__wargv", (void *)&g_kb_wargv }
)
