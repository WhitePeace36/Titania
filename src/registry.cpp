/*
 * Registry (advapi32 Reg* / kernelbase).
 *
 * - One in-memory tree per hive, case-insensitive names that keep their original case.
 * - HKLM is stored in $PREFIX/system.reg and HKCU in $PREFIX/user.reg (snapshots, a line-based text
 *   format) plus a change log next to each (<hive>.log). All processes of a prefix share them like
 *   Windows' one registry: every change is appended to the log at once under flock("<hive>.lock"),
 *   and other processes apply the log's new records on their next registry call (a counter in the
 *   mmapped registry.gen tells them; nothing to check costs no system call). Large logs are folded
 *   into a new snapshot (tmp + rename). See "the change log" below.
 * - Volatile keys (REG_OPTION_VOLATILE, HKLM\HARDWARE) are shared but never written to a snapshot;
 *   the log they are in belongs to one boot.
 * - HKCR is Windows' merged view of HKCU\Software\Classes over HKLM\Software\Classes (see "HKEY_CLASSES_ROOT"),
 *   and HKCU maps to HKEY_USERS\<UserSID> (with .DEFAULT, S-1-5-18 -> .DEFAULT, S-1-5-19, S-1-5-20, <UserSID>_Classes).
 * - WOW64 views: 32-bit processes see HKLM\Software through Software\Wow6432Node (shared keys
 *   apart), as on Windows 7+; see "WOW64 registry views".
 * - Open keys are real kernel-object handles (TT_OBJ_KEY), so CloseHandle works too.
 * - A versions convert REG_SZ/REG_EXPAND_SZ/REG_MULTI_SZ data between UTF-16 and the ANSI
 *   code page (UTF-8), as Windows does.
 * - System keys games query (Windows version, CPU, DirectX) are seeded and refreshed from the
 *   host at startup.
 * - RegNotifyChangeKeyValue watches keys (and subtrees) for name, value and security changes made
 *   by any process of the prefix; notifications are one-shot, as on Windows.
 */
#include "titania.h"
#include "util/nested_suspend.h"
#define REG_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include <new>
#include "util/handle_rights.h"
#include "util/named_object.h"
#include "util/retire_drain.h"
#include "util/nosuspend.h"
#include "util/sysv_lock.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "nt_io.h"
#include "util/reg_name.h"
#include "util/reg_internal.h"
#include "util/ascii.h"
#include "util/code_ptr.h"
#include "util/crc32.h"
#include "util/drive_links.h"
#include "util/guest_copy.h"
#include "util/mb_tail.h"
#include "util/try_alloc.h"
#include "util/readlink_str.h"
#include "util/display_guid.h"
#include "util/gpu_name.h"
#if defined(__x86_64__)
extern "C" WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall6_ms(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
#endif
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/keep_errno.h"
#include "util/filetime.h"
#include "util/flock_ns.h"
#include "util/fnv1a.h"
#include "util/guid.h"
#include "util/host_move.h"
#include "util/regf.h"
#include "util/run_dir.h"
#include "util/sa_copy.h"
#include "util/sd_tail.h"
#include "util/secureboot.h"
#include "stack_room.h"
#include "fingerprint.h"
#include "iphlpapi_shared.h"
#include "display.h"
#include "skeleton.h"
extern const char tt_amd_driver_version[];     /* src/amd_gpu.cpp */
extern const char tt_amd_software_version[];   /* src/amd_gpu.cpp */
#include "nls.h"
#include "timezones.h"
#include <algorithm>
#include <functional>
#include <initializer_list>
#include <set>
#include <unordered_set>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <vector>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <pwd.h>
#include <strings.h>
#include <errno.h>
#include <time.h>
#include <cpuid.h>
#include <sys/syscall.h>
extern bool tt_anticheat_eos_game(void);
extern bool tt_eac_enabled(void);
#include <linux/futex.h>

using u16 = std::u16string;

#define REG_NONE 0
#define REG_SZ 1
#define REG_EXPAND_SZ 2
#define REG_BINARY 3
#define REG_DWORD 4
#define REG_DWORD_BIG_ENDIAN 5
#define REG_LINK 6
#define REG_MULTI_SZ 7
#define REG_QWORD 11
#define ERROR_UNSUPPORTED_TYPE 1630
#define ERROR_KEY_DELETED 1018
#define ERROR_CHILD_MUST_BE_VOLATILE 1021
#define ERROR_FILENAME_EXCED_RANGE 206   /* STATUS_NAME_TOO_LONG: a key past the depth limit */
#define REG_MAX_DEPTH 512                /* Windows' "Registry Element Size Limits": a tree is at most 512 levels deep */
#define ERROR_BAD_PATHNAME 161
#define ERROR_BAD_NETPATH 53
#define REG_OPTION_VOLATILE 1
#define REG_OPTION_CREATE_LINK 2
#define REG_OPTION_BACKUP_RESTORE 4
#define REG_OPTION_OPEN_LINK 8
#define OPT_NO_PARENTS 0x10000   /* NtCreateKey: the key's parent has to be there */
#define OPT_NO_NEW 0x20000       /* the creator's descriptor is refused: only a key that exists is opened */

#define HKEY_CLASSES_ROOT ((HANDLE)(ULONG_PTR)0x80000000)
#define HKEY_CURRENT_USER ((HANDLE)(ULONG_PTR)0x80000001)
#define HKEY_LOCAL_MACHINE ((HANDLE)(ULONG_PTR)0x80000002)
#define HKEY_USERS ((HANDLE)(ULONG_PTR)0x80000003)
#define HKEY_PERFORMANCE_DATA ((HANDLE)(ULONG_PTR)0x80000004)
#define HKEY_CURRENT_CONFIG ((HANDLE)(ULONG_PTR)0x80000005)

extern WINAPI tt_object *tt_handle_get_ms(HANDLE h, int type, DWORD *access_out);
extern WINAPI void tt_object_destroy_ms(tt_object *o);
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static inline __attribute__((always_inline)) void reg_oref_drop(tt_object *o)
{
    if (o && __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0) tt_object_destroy_ms(o);
}
static WINAPI __attribute__((noinline, cold)) void reg_nosuspend_leave_slow_ms() { tt_nosuspend_leave_slow(); }
static inline __attribute__((always_inline)) void reg_nosuspend_leave_ms()
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 1)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) reg_nosuspend_leave_slow_ms();
    }
}
int tt_thread_impersonation_level(void); /* security.cpp */
__thread int tt_reg_depth;
__thread int tt_reg_sys;
__thread bool tt_reg_app;
static __thread uint8_t tt_reg_stripe;
bool tt_reg_checks;
/* security_objects.cpp: a key's access check from its descriptor chain (tt_key_sd_chain) */
DWORD tt_key_access(const std::vector<std::vector<BYTE>> &chain, const std::vector<char> &dyn, int kind, DWORD desired, DWORD *granted);
bool tt_key_creation_sd(const void *sa, std::vector<BYTE> *sd, bool *dyn);
DWORD tt_ads_resolve_unix(const char *wpath, char **out_unix, char **out_base_unix, bool *is_ads);   /* file_path.cpp */
std::vector<BYTE> tt_perf_key_value(const char16_t *name, DWORD *type);   /* pdh.cpp */
bool tt_audio_ensure_mmdevices_registry();   /* audio.cpp: the audio endpoint store, once per process */
bool tt_devenum_ensure_pnp_registry();       /* devenum.cpp: on-demand PnP Enum\* seeding, once per process */

static void start_watcher();
static bool on_thread_stack(tt_thread *t, const void *p, size_t n);
namespace {
#define PRIVATE_KEY u"SECURITY\\Runtime"   /* Titania's own per-prefix data (seed_defaults, tt_reg_private_*) */
/* system.reg keeps HKEY_USERS (all but the user's own hive) below this key, three levels deep: an older Titania takes it for private
 * data and leaves it alone (bug: .DEFAULT, the service accounts and hives loaded there existed in one process only) */
#define USERS_KEY PRIVATE_KEY u"\\Users"
const uint16_t USERS_DEPTH = 3;

/* Nt*Key names are counted and may hold NULs (copy protections hide keys behind them), while everything here walks
 * NUL-terminated paths: on its way in a NUL is NAME_NUL (no character); the names in the tree hold the real one */
const char16_t NAME_NUL = 0xFFFF;
u16 path_of(u16 s) { std::replace(s.begin(), s.end(), u'\0', NAME_NUL); return s; }
u16 name_of(u16 s) { std::replace(s.begin(), s.end(), NAME_NUL, u'\0'); return s; }
/* a key's or value's name as the trees sort and find it (in memory only): without case, as RtlUpcaseUnicodeChar sees it
 * (bug: towlower, in the C locale ASCII's alone) */
u16 lower(std::u16string_view s)
{
    u16 r(s);
    for (auto &c : r) c = c < 0x80 ? (char16_t)((unsigned)(c - u'A') < 26u ? c + 32 : c) : c == NAME_NUL ? u'\0' : (char16_t)tt_upcase16((WCHAR)c);
    return r;
}
/* Stack-buffered case-folded lookup key (0 heap allocs for names <= 128 UTF-16 chars under reg.lock). */
struct LowerBuf {
    char16_t buf[128];
    u16 heap;
    std::u16string_view sv;
    explicit LowerBuf(std::u16string_view s)
    {
        char16_t *dst;
        if (s.size() <= 128) {
            dst = buf;
        } else {
            heap.resize(s.size());
            dst = heap.data();
        }
        for (size_t i = 0; i < s.size(); i++) {
            char16_t c = s[i];
            dst[i] = c < 0x80 ? (char16_t)((unsigned)(c - u'A') < 26u ? c + 32 : c)
                              : c == NAME_NUL ? u'\0' : (char16_t)tt_upcase16((WCHAR)c);
        }
        sv = std::u16string_view(dst, s.size());
    }
};

struct Value {
    u16 name;
    DWORD type = REG_NONE;
    std::vector<uint8_t> data;
    uint64_t seq = 0;                    /* its place among the key's values: the order they were made in (RegEnumValue) */
};

uint64_t next_tracked_map_id()
{
    static uint64_t seq;
    return __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED);
}

/* Transparent inline UTF-16 comparator (avoids SysV memcmp calls on ms_abi read hot paths) */
struct U16Less {
    using is_transparent = void;
    __attribute__((always_inline)) bool operator()(std::u16string_view a, std::u16string_view b) const noexcept
    {
        const char16_t *pa = a.data(), *pb = b.data();
        size_t n = a.size() < b.size() ? a.size() : b.size();
        for (size_t i = 0; i < n; i++)
            if (pa[i] != pb[i]) return pa[i] < pb[i];
        return a.size() < b.size();
    }
};

/* std::map wrapper whose mutation counter advances on every change (for O(1) enumeration caches) */
template <class T>
struct TrackedMap {
    using Map = std::map<u16, T, U16Less>;
    Map m;
    const uint64_t id = next_tracked_map_id();
    uint64_t gen = 0;
    const T *gone_item = nullptr;        /* the entry whose erase made gen gone_gen (EnumCache) */
    uint64_t gone_gen = 0;
    const T *added_item = nullptr;       /* the entry whose insert made gen added_gen (EnumCache) */
    uint64_t added_gen = 0;
    uint64_t append_base_gen = 0;        /* monotonic-append floor: no delete/reorder since this gen */
    uint64_t seq = 0;                    /* the newest Value's */

    bool empty() const { return m.empty(); }
    size_t size() const { return m.size(); }
    size_t count(std::u16string_view k) const { return m.find(k) != m.end() ? 1 : 0; }
    auto begin() const { return m.cbegin(); }
    auto end() const { return m.cend(); }
    auto find(std::u16string_view k) const { return m.find(k); }

    /* RegQueryInfoKey's longest name / data (value) or class (subkey) are high-water marks: an entry that goes, or
     * a value overwritten with less data, leaves its lengths behind until the last entry goes (Windows' key node) */
    uint32_t hw_name = 0, hw_more = 0;
    void keep(const T &x)
    {
        if constexpr (std::is_same_v<T, Value>) { hw_name = std::max(hw_name, (uint32_t)x.name.size()); hw_more = std::max(hw_more, (uint32_t)x.data.size()); }
        else { hw_name = std::max(hw_name, (uint32_t)x->name.size()); hw_more = std::max(hw_more, (uint32_t)x->cls.size()); }
    }
    void gone() { if (m.empty()) hw_name = hw_more = 0; }
    void reset_tracking() { append_base_gen = ++gen; gone_item = nullptr; added_item = nullptr; gone_gen = added_gen = 0; }

    std::optional<T> set(const u16 &k, T v)   /* what it replaced (put_back) */
    {
        auto [it, made] = m.try_emplace(k);
        std::optional<T> old;
        if constexpr (std::is_same_v<T, Value>) {   /* a value keeps its place and the name it was made with */
            v.seq = made ? ++seq : it->second.seq;
            if (!made) { v.name = it->second.name; keep(it->second); }
        }
        if (!made) old = std::move(it->second);
        it->second = std::move(v);
        if (made) {
            gen++;                       /* (else the same entry at the same place) */
            if constexpr (std::is_same_v<T, Value>) { added_gen = gen; added_item = &it->second; }
        }
        return old;
    }
    std::optional<T> take(const u16 &k)
    {
        auto it = m.find(k);
        if (it == m.end()) return {};
        gone_gen = ++gen; gone_item = &it->second; append_base_gen = gen; keep(it->second);
        std::optional<T> old = std::move(it->second);
        m.erase(it); gone();
        return old;
    }
    /* a change that could not be saved, undone: the entry is what set() or take() returned (none: there was none) */
    void put_back(const u16 &k, std::optional<T> old)
    {
        if (old) m[k] = std::move(*old);
        else m.erase(k);
        append_base_gen = ++gen; gone();
    }
    size_t erase(const u16 &k)
    {
        auto it = m.find(k);
        if (it == m.end()) return 0;
        erase(it);
        return 1;
    }
    auto erase(typename Map::const_iterator it) { gone_gen = ++gen; gone_item = &it->second; append_base_gen = gen; keep(it->second); auto r = m.erase(it); gone(); return r; }
    void clear() { if (!m.empty()) { m.clear(); append_base_gen = ++gen; } gone(); }
    void assign(const TrackedMap &o) { m = o.m; seq = o.seq; hw_name = o.hw_name; hw_more = o.hw_more; append_base_gen = ++gen; }
};
/* a key's values as RegEnumValue lists them */
std::vector<const Value *> in_order(const TrackedMap<Value> &m)
{
    std::vector<const Value *> r;
    if (!tt::try_vec_grow(r, m.size())) return r;
    for (auto &v : m) r.push_back(&v.second);
    std::sort(r.begin(), r.end(), [](const Value *a, const Value *b) { return a->seq < b->seq; });
    return r;
}

struct RawText {
    uint32_t refs = 1;
    bool wine = false;
    bool ours = false;
    size_t len = 0;
    char data[1];
};
RawText *raw_text_alloc(size_t n)
{
    RawText *r = (RawText *)malloc(offsetof(RawText, data) + n + 1);
    if (!r) return nullptr;
    r->refs = 1; r->wine = false; r->ours = false; r->len = n; r->data[n] = 0;
    return r;
}
inline void raw_text_ref(RawText *r) { if (r) __atomic_add_fetch(&r->refs, 1, __ATOMIC_RELAXED); }
inline void raw_text_unref(RawText *r) { if (r && __atomic_sub_fetch(&r->refs, 1, __ATOMIC_ACQ_REL) == 0) free(r); }

struct Key {
    u16 name;
    Key *parent = nullptr;
    TrackedMap<Key *> children;          /* by lowercase name */
    mutable TrackedMap<Value> values;    /* by lowercase name ("" = default value) */
    mutable RawText *raw_buf = nullptr;  /* ST2-1/STF-6: unparsed value lines in the hive text buffer */
    mutable uint32_t raw_off = 0, raw_len = 0;
    uint32_t refs = 1;                   /* LEAK-6: +1 owning tree ref, plus handles, watches, mounts, overrides, and live children */
    uint64_t write_time = 0;
    uint32_t user_flags = 0;
    bool deleted = false;
    bool builtin = false;                /* synthesized in-memory COM class/ProgID layer (LOGIC-4): not logged, not in snapshot */
    bool vol = false;                    /* REG_OPTION_VOLATILE: never written to the hive file */
    bool mounted = false;                /* loaded via RegLoadKey: volatile in system.reg, persists in its own hive file */
    bool link = false;                   /* REG_OPTION_CREATE_LINK: opens go on at its SymbolicLinkValue (locate) */
    u16 cls;                             /* the class name it was created with, in the hive */
    std::vector<uint8_t> sd;             /* the security descriptor set on it (security_objects.cpp), in the hive; empty: the defaults */
    bool sd_dyn = false;                 /* its DACL's inherited part follows the parent (TT_SD_DYNAMIC) */
    int hive = 0;                        /* the stored hive it is in: 1 = HKCU, 0 = HKLM and the rest of HKU */
    uint16_t depth = 0;                  /* levels below its tree's root (REG_MAX_DEPTH) */
    Key *next_deferred = nullptr;        /* intrusive deferred_free list (watches_lock) */
    ~Key() { raw_text_unref(raw_buf); }
};
void materialize_values(const Key *k);
inline void ensure_values(const Key *k) { if (__builtin_expect(k && k->raw_len != 0, 0)) materialize_values(k); }
inline void drop_raw_values(const Key *k)
{
    if (!k->raw_buf) return;
    raw_text_unref(k->raw_buf);
    k->raw_buf = nullptr; k->raw_off = 0; k->raw_len = 0;
}

/* 32-stripe cache-line-aligned writer-preferring suspend-safe rwlock:
 * - Readers acquire only their thread's stripe (zero cross-core cache-line bouncing on 8+ cores).
 * - Writers serialize on wr_mu and acquire all stripes in strict ascending order 0..31.
 * - Writer preference: WRITER_BIT blocks new readers immediately before draining active readers
 *   via futex wait with nested tt_nosuspend_enter() + tt_ns_blocked++. */
static uint32_t reg_stripe_seq = 0;
static inline uint32_t reg_stripe_idx()
{
    uint8_t s = tt_reg_stripe;
    if (__builtin_expect(s == 0, 0)) {
        s = (uint8_t)((__atomic_fetch_add(&reg_stripe_seq, 1, __ATOMIC_RELAXED) & 31u) + 1u);
        tt_reg_stripe = s;
    }
    return (uint32_t)(s - 1u);
}
struct RegRwLock {
    static constexpr uint32_t N_STRIPES = 32;
    static constexpr uint32_t READER_MASK = 0x3FFFFFFFu;
    static constexpr uint32_t WAITER_BIT  = 0x40000000u;
    static constexpr uint32_t WRITER_BIT  = 0x80000000u;
    struct alignas(64) Stripe {
        uint32_t state = 0;
    };
    pthread_mutex_t wr_mu = PTHREAD_MUTEX_INITIALIZER;
    uint32_t late_readers = 0, late_from = 0, late_end = 0, late_len = 0;
    Stripe stripes[N_STRIPES];

    static constexpr uint32_t LATE_US = 100, OPEN_FACTOR = 8;
    static uint32_t rw_us()
    {
        struct timespec t;
        clock_gettime(CLOCK_MONOTONIC, &t);
        return (uint32_t)t.tv_sec * 1000000u + (uint32_t)t.tv_nsec / 1000u;
    }
    bool is_late_reader(uint32_t since) const
    {
        uint32_t end = __atomic_load_n(&late_end, __ATOMIC_ACQUIRE), now = rw_us();
        return now - since >= LATE_US && (__atomic_load_n(&late_readers, __ATOMIC_RELAXED) != 0u ||
               now - end >= OPEN_FACTOR * __atomic_load_n(&late_len, __ATOMIC_RELAXED));
    }
    void late_reader_enter()
    {
        /* depth >= 2 inside rdlock()'s no-suspend region so Suspend/TerminateThread never strands late_readers */
        tt_nosuspend_enter();
        tt_ns_blocked++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_promote_nested_suspend();
        if (__atomic_fetch_add(&late_readers, 1u, __ATOMIC_SEQ_CST) == 0u)
            __atomic_store_n(&late_from, rw_us(), __ATOMIC_RELAXED);
    }
    void late_reader_leave()
    {
        if (__atomic_fetch_sub(&late_readers, 1u, __ATOMIC_SEQ_CST) == 1u) {
            uint32_t now = rw_us();
            __atomic_store_n(&late_len, (uint32_t)std::clamp((int32_t)(now - __atomic_load_n(&late_from, __ATOMIC_RELAXED)), 0, 10000), __ATOMIC_RELAXED);
            __atomic_store_n(&late_end, now, __ATOMIC_RELEASE);
            futex_wake_all(&late_readers);
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked--;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_nosuspend_leave();
    }
    [[gnu::noinline]] void let_late_readers()
    {
        for (int i = 0; i < 200; i++) {
            if (__atomic_load_n(&late_readers, __ATOMIC_ACQUIRE) == 0u) return;
            __builtin_ia32_pause();
        }
        uint32_t v;
        while ((v = __atomic_load_n(&late_readers, __ATOMIC_ACQUIRE)) != 0u) {
            tt_nosuspend_enter();
            tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
                tt_ns_blocked--;
                tt_nosuspend_leave();
                continue;
            }
            tt_promote_nested_suspend();
            long r = syscall(SYS_futex, &late_readers, FUTEX_WAIT_PRIVATE, v, nullptr, nullptr, 0);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
            tt_nosuspend_leave();
            if (r == 0) break;   /* one wake-up lets this writer proceed (matching gdi_let_late_first) */
        }
    }
    [[gnu::noinline]] static void futex_wait_ns(uint32_t *st, uint32_t expected)
    {
        tt_nosuspend_enter();
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
            tt_ns_blocked--;
            tt_nosuspend_leave();
            return;
        }
        tt_promote_nested_suspend();
        syscall(SYS_futex, st, FUTEX_WAIT_PRIVATE, expected, nullptr, nullptr, 0);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
        tt_nosuspend_leave();
    }
    static WINAPI TT_NOSP __attribute__((noinline, cold)) void futex_wake_all(uint32_t *st)
    {
#if defined(__x86_64__)
        tt_host_syscall6_ms(SYS_futex, (long)(uintptr_t)st, FUTEX_WAKE_PRIVATE, 0x7fffffff, 0, 0, 0);
#else
        syscall(SYS_futex, st, FUTEX_WAKE_PRIVATE, 0x7fffffff, nullptr, nullptr, 0);
#endif
    }
    static WINAPI __attribute__((noinline, cold)) void rdlock_slow_ms(RegRwLock *self, uint32_t *st)
    {
        self->rdlock_slow(st);
    }
    [[gnu::noinline]] void rdlock_slow(uint32_t *st)
    {
        uint32_t since = 0;
        bool late = false;
        for (;;) {
            uint32_t v = __atomic_load_n(st, __ATOMIC_RELAXED);
            if ((v & WRITER_BIT) == 0) {
                if (__atomic_compare_exchange_n(st, &v, v + 1, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    if (late) late_reader_leave();
                    return;
                }
                continue;
            }
            if (!since) since = (rw_us() - 1u) | 1u;
            else if (!late && is_late_reader(since)) { late_reader_enter(); late = true; }
            if (!(v & WAITER_BIT)) {
                if (!__atomic_compare_exchange_n(st, &v, v | WAITER_BIT, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                    continue;
                v |= WAITER_BIT;
            }
            /* rdlock() already entered tt_nosuspend (depth 1 when !late, depth 2 when late); drain pending stop before wait */
            tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
                tt_ns_blocked--;
                tt_nosuspend_leave(); tt_nosuspend_enter();
                continue;
            }
            tt_promote_nested_suspend();
            syscall(SYS_futex, st, FUTEX_WAIT_PRIVATE, v, nullptr, nullptr, 0);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
        }
    }
    inline __attribute__((always_inline)) uint32_t rdlock()
    {
        uint32_t s = reg_stripe_idx();
        uint32_t *st = &stripes[s].state;
        tt_nosuspend_enter();
        uint32_t v = __atomic_load_n(st, __ATOMIC_RELAXED);
        if (__builtin_expect((v & WRITER_BIT) == 0 &&
            __atomic_compare_exchange_n(st, &v, v + 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1))
            return s;
        rdlock_slow_ms(this, st);
        return s;
    }
    inline __attribute__((always_inline)) void rdunlock(uint32_t s)
    {
        uint32_t *st = &stripes[s].state;
        uint32_t prev = __atomic_fetch_sub(st, 1, __ATOMIC_RELEASE);
        if (__builtin_expect((prev & WAITER_BIT) != 0 && (prev & READER_MASK) == 1, 0))
            futex_wake_all(st);
        reg_nosuspend_leave_ms();
    }
    [[gnu::noinline]] void wrlock()
    {
        if (__builtin_expect(__atomic_load_n(&late_readers, __ATOMIC_ACQUIRE) != 0u, 0))
            let_late_readers();
        pthread_mutex_lock(&wr_mu);
        for (uint32_t i = 0; i < N_STRIPES; i++) {
            uint32_t *st = &stripes[i].state;
            uint32_t old = __atomic_fetch_or(st, WRITER_BIT, __ATOMIC_ACQUIRE);
            if (__builtin_expect((old & READER_MASK) == 0, 1)) continue;
            for (;;) {
                uint32_t v = __atomic_load_n(st, __ATOMIC_ACQUIRE);
                if ((v & READER_MASK) == 0) break;
                if (!(v & WAITER_BIT)) {
                    if (!__atomic_compare_exchange_n(st, &v, v | WAITER_BIT, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                        continue;
                    v |= WAITER_BIT;
                }
                futex_wait_ns(st, v);
            }
        }
    }
    [[gnu::noinline]] bool trywrlock()
    {
        if (__builtin_expect(__atomic_load_n(&late_readers, __ATOMIC_ACQUIRE) != 0u, 0))
            return false;
        if (pthread_mutex_trylock(&wr_mu) != 0) return false;
        for (uint32_t i = 0; i < N_STRIPES; i++) {
            uint32_t *st = &stripes[i].state;
            uint32_t expect = 0;
            if (!__atomic_compare_exchange_n(st, &expect, WRITER_BIT, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                for (uint32_t j = i; j-- > 0;) {
                    uint32_t *sj = &stripes[j].state;
                    uint32_t prev = __atomic_exchange_n(sj, 0, __ATOMIC_RELEASE);
                    if (prev & WAITER_BIT) futex_wake_all(sj);
                }
                pthread_mutex_unlock(&wr_mu);
                return false;
            }
        }
        return true;
    }
    [[gnu::noinline]] void wrunlock()
    {
        for (uint32_t i = N_STRIPES; i-- > 0;) {
            uint32_t *st = &stripes[i].state;
            uint32_t prev = __atomic_exchange_n(st, 0, __ATOMIC_RELEASE);
            if (__builtin_expect((prev & WAITER_BIT) != 0, 0))
                futex_wake_all(st);
        }
        pthread_mutex_unlock(&wr_mu);
    }
    [[gnu::noinline, gnu::cold]] WINAPI void wrlock_ms() { wrlock(); }
    [[gnu::noinline, gnu::cold]] WINAPI void wrunlock_ms() { wrunlock(); }
};

const off_t COMPACT_AT = 1 << 20;   /* a log this large, and as large as the snapshot, is folded into it */
/* which file a path named when it was last read or written (every save makes a new one) */
struct FileId {
    dev_t dev = 0; ino_t ino = 0; off_t size = 0; int64_t mtime = 0;
    bool operator==(const FileId &) const = default;
};
FileId file_id(const std::string &path, int *err = nullptr)
{
    struct stat st;
    if (stat(path.c_str(), &st)) { if (err) *err = errno; return {}; }
    return { st.st_dev, st.st_ino, st.st_size, st.st_mtim.tv_sec * INT64_C(1000000000) + st.st_mtim.tv_nsec };
}

struct Registry {
    RegRwLock lock;
    Key machine, users;
    Key *current_user = nullptr;
    Key *default_user = nullptr;
    Key *s18_link = nullptr;
    Key *local_service = nullptr;
    Key *network_service = nullptr;
    Key *user_classes_link = nullptr;
    bool loaded = false;
    bool init_busy = false;
    pthread_t init_owner = {};
    pthread_mutex_t init_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t init_cv = PTHREAD_COND_INITIALIZER;
    bool no_seed = false;                /* titania --check-prefix: the registry as it is, no defaults written */
    bool loading = false;                /* building a tree from files, applying other processes' changes, seeding volatile keys: nothing logged */
    bool classes_builtin_loaded = false; /* LOGIC-4: lazy in-memory built-in COM classes/ProgIDs synthesized below Software\Classes */
    /* "<prefix>/registry.gen", shared by the prefix's processes: a change counter per hive that
     * every write bumps (checking for other processes' changes costs no system call), and at [2]
     * a futex word bumped with them (RegNotifyChangeKeyValue across processes); [3 + hive]: a compaction is replacing the
     * hive's files (settle); [7 + hive]: whose turn it is to get the hive's lock (flock_until);
     * [5 + hive]: odd while a process compacts the hive, another number each time (read_beside); [9 + hive]: the snapshot the
     * last compaction wrote (stamp) */
    uint64_t *gen = nullptr;
    int gen_fd = -1;                     /* REGSP-1: open LOCK_SH while this user process lives */
    bool gen_shut = false;               /* registry.gen could not be opened for now (map_gen): other processes may have it */
    bool zone_gen_tried = false;         /* tt_reg_zone_page already attempted lazy map_gen */
    struct Hive {
        uint64_t seen_gen = 0;           /* gen[] when this process last caught up */
        int lock_fd = -1, ex_depth = 0, sh_depth = 0;
        int log_fd = -1;                 /* the change log this process follows */
        dev_t log_dev = 0; ino_t log_ino = 0;
        off_t log_off = 0;               /* how much of it is in the live tree */
        int log_ro = 0;                  /* errno: why it could be opened for reading only */
        ino_t checked_ino = 0;           /* the log ensure_log found fit for appending */
        ino_t named_ino = 0;             /* the log whose name RegFlushKey has made durable, */
        uint64_t named_epoch = 0;        /* and its epoch: a file system uses the numbers of deleted files again */
        FileId snap;                     /* the snapshot the live tree was built from (settle) */
        uint64_t epoch = 0;              /* its epoch */
        int load_err = 0;                /* errno: the files could not be read, so nothing may be written over them (read_failed) */
        int lock_err = 0;                /* errno: hive_lock went on without the lock, so nothing may be written */
        uint64_t stuck_gen = 0;          /* gen[] when the wait that timed out began */
        uint64_t stuck_at = 0;           /* when the last wait of lock_limit() timed out */
        bool flock_works = false;        /* the file system has flock: it has been taken, or found held */
        bool log_new = false;            /* the log followed is still named "<log>.new" (finish_compaction) */
        off_t compact_at = COMPACT_AT;   /* the log size of the next compaction (later after one that failed) */
        off_t big = 0;                   /* the largest record since then whose value was not deleted: eight more fit (full) */
        off_t base = 0;                  /* the end of the log's head (volatile keys): records follow */
        bool logged = false;             /* this process appended to the log since the last compaction */
        bool wrote = false;              /* ... something for the snapshot (folds_in) since then */
        dev_t wrote_dev = 0; ino_t wrote_ino = 0;   /* the log it last appended to (a compaction makes a new file) */
        bool compacting = false;         /* true while compact() drops reg.lock for blocking fsync */
        bool flock_busy = false;         /* true while hive_lock/hive_unlock drops reg.lock for blocking flock */
        bool ex_owner_valid = false;
        pthread_t ex_owner = {};
        pthread_mutex_t compact_mu = PTHREAD_MUTEX_INITIALIZER;
        pthread_cond_t compact_cv = PTHREAD_COND_INITIALIZER;
        std::string pending;             /* records of the current write, appended when it ends */
        struct PendingSet { uint64_t time; u16 path; const Value *val; };
        std::vector<PendingSet> pending_sets;   /* large OP_SET values streamed in 64 KiB chunks by flush_pending */
        bool pending_folds = false;      /* one of them is for the snapshot (folds_in) */
    } hv[2];
    std::string boot_id;
} reg;
uint64_t reg_local_gen = 1;   /* atomic: bumped on every local write/notify so caches invalidate immediately */
bool have_links;   /* some key is a link: lookups have to watch for them */
/* Suspend-safe striped rwlock guards for reg.lock: readers take only their thread's stripe
 * when hive gen[] is current and upgrade to wrlock only on writes or cross-process log catch-up. */
static inline void reg_wrlock() { reg.lock.wrlock(); }
static inline void reg_unlock() { reg.lock.wrunlock(); }
WINAPI __attribute__((noinline, cold)) void drain_app_unloads(bool try_only);
WINAPI void drain_deferred_free();
uint32_t pending_app_n = 0;
uint32_t reg_lock_drops = 0;             /* LEAK-6: threads currently holding a transient Key* across a reg.lock drop */
uint32_t deferred_free_n = 0;
Key *deferred_free = nullptr;            /* intrusive list protected by watches_lock; freed under RegLock when reg_lock_drops == 0 */
__thread tt::UnwindUndo *reg_drop_undo = nullptr;
__thread uint32_t reg_drop_depth = 0;
static void reg_drop_undo_fn(void *p)
{
    if (uintptr_t n = (uintptr_t)p) __atomic_sub_fetch(&reg_lock_drops, (uint32_t)n, __ATOMIC_ACQ_REL);
}
/* H80-DLK-02: never construct tt::UnwindUndo while holding reg.lock; RegLock/RegRdLock arm the
 * at_end=true entry before acquiring reg.lock (when tt_nosuspend == 0) and RegDropGuard updates it. */
struct RegDropGuard {
    __attribute__((always_inline)) RegDropGuard()
    {
        tt_nosuspend_enter();
        uint32_t d = ++reg_drop_depth;
        __atomic_add_fetch(&reg_lock_drops, 1, __ATOMIC_ACQ_REL);
        if (reg_drop_undo) reg_drop_undo->held((void *)(uintptr_t)d);
        tt_nosuspend_leave();
    }
    __attribute__((always_inline)) ~RegDropGuard()
    {
        tt_nosuspend_enter();
        uint32_t d = --reg_drop_depth;
        if (reg_drop_undo) reg_drop_undo->held((void *)(uintptr_t)d);
        __atomic_sub_fetch(&reg_lock_drops, 1, __ATOMIC_ACQ_REL);
        tt_nosuspend_leave();
    }
    RegDropGuard(const RegDropGuard &) = delete;
    RegDropGuard &operator=(const RegDropGuard &) = delete;
};
struct RegLock {
    alignas(tt::UnwindUndo) unsigned char undo_buf_[sizeof(tt::UnwindUndo)];
    bool has_undo_ = false;
    bool locked = true;
    [[gnu::always_inline]] RegLock()
    {
        if (tt_nosuspend == 0 && tt_thread_has_teb() && !reg_drop_undo) {
            new (undo_buf_) tt::UnwindUndo(nullptr, reg_drop_undo_fn, /*at_end=*/true, /*record=*/false);
            reg_drop_undo = reinterpret_cast<tt::UnwindUndo *>(undo_buf_);
            has_undo_ = true;
        }
        reg.lock.wrlock();
    }
    [[gnu::always_inline]] void unlock()
    {
        if (locked) {
            if (__builtin_expect(__atomic_load_n(&deferred_free_n, __ATOMIC_ACQUIRE), 0)) drain_deferred_free();
            locked = false;
            reg.lock.wrunlock();
            if (has_undo_) {
                has_undo_ = false;
                reg_drop_undo = nullptr;
                reinterpret_cast<tt::UnwindUndo *>(undo_buf_)->end();
                reinterpret_cast<tt::UnwindUndo *>(undo_buf_)->~UnwindUndo();
            }
        }
    }
    [[gnu::always_inline]] ~RegLock() { unlock(); if (__builtin_expect(__atomic_load_n(&pending_app_n, __ATOMIC_ACQUIRE), 0)) drain_app_unloads(true); }
    RegLock(const RegLock &) = delete;
    RegLock &operator=(const RegLock &) = delete;
};
struct RegRdLock {
    alignas(tt::UnwindUndo) unsigned char undo_buf_[sizeof(tt::UnwindUndo)];
    bool has_undo_ = false;
    uint32_t stripe;
    bool wr = false;
    bool locked = true;
    [[gnu::always_inline]] RegRdLock()
    {
        if (tt_nosuspend == 0 && tt_thread_has_teb() && !reg_drop_undo) {
            new (undo_buf_) tt::UnwindUndo(nullptr, reg_drop_undo_fn, /*at_end=*/true, /*record=*/false);
            reg_drop_undo = reinterpret_cast<tt::UnwindUndo *>(undo_buf_);
            has_undo_ = true;
        }
        stripe = reg.lock.rdlock();
    }
    [[gnu::always_inline]] void unlock()
    {
        if (!locked) return;
        if (wr && __builtin_expect(__atomic_load_n(&deferred_free_n, __ATOMIC_ACQUIRE), 0)) drain_deferred_free();
        locked = false;
        if (wr) reg.lock.wrunlock_ms();
        else reg.lock.rdunlock(stripe);
        if (has_undo_) {
            has_undo_ = false;
            reg_drop_undo = nullptr;
            reinterpret_cast<tt::UnwindUndo *>(undo_buf_)->end();
            reinterpret_cast<tt::UnwindUndo *>(undo_buf_)->~UnwindUndo();
        }
    }
    [[gnu::always_inline]] ~RegRdLock()
    {
        unlock();
        if (__builtin_expect(__atomic_load_n(&pending_app_n, __ATOMIC_ACQUIRE), 0)) drain_app_unloads(true);
    }
    void upgrade()
    {
        if (wr) return;
        RegDropGuard dg;
        reg.lock.rdunlock(stripe);
        reg.lock.wrlock_ms();
        wr = true;
    }
    RegRdLock(const RegRdLock &) = delete;
    RegRdLock &operator=(const RegRdLock &) = delete;
};

uint64_t now_ft() { return tt_now_ft100(); }

void touch(Key *k) { k->write_time = now_ft(); }

/* ---- the change log --------------------------------------------------------------------------
 * A hive is its file ("<prefix>/system.reg", "user.reg": a snapshot) plus a change log
 * ("<hive>.log") that every process appends each change to at once, under an exclusive
 * flock("<hive>.lock"). Other processes see a change on their next registry call: a counter in
 * registry.gen tells them the log grew, and they apply its new records to their tree. A writer
 * first applies what the others appended, so all processes end up with the log's order (no lost
 * updates; the last writer wins). When the log has grown (and at exit) a process compacts it: a new
 * snapshot (tmp + rename) and a new, empty log, both carrying the next epoch, so a log that a crash
 * left behind next to a newer snapshot is ignored. The new log says which log it follows and how long that was (Before), so a
 * process that has the old one only reads what it had not seen of it, not the whole hive (follow). Volatile keys live only in the log, which records
 * the boot it belongs to: after a reboot they are gone. ---- */
enum OpKind { OP_CREATE, OP_SET, OP_DELVAL, OP_DELKEY, OP_CLEAR, OP_RENAME, OP_SD, OP_CLASS, OP_LINK, OP_FLAGS };
const char op_letters[] = "CSVDXRAKLF";   /* a record's first character; a version that does not know one skips the record */
/* OP_RENAME: val.name is the new name; OP_CLASS: the class; OP_LINK: Key::link is set; OP_SD: val.data the key's security descriptor (empty: none), val.type its sd_dyn */
struct Op { OpKind kind; bool vol = false; bool mounted = false; u16 path; Value val; uint64_t time = 0; };

bool is_builtin_user_hive(const Key *k)
{
    return k && (k == reg.current_user || k == reg.default_user || k == reg.s18_link
              || k == reg.local_service || k == reg.network_service || k == reg.user_classes_link);
}

/* the path of k below its hive's root (HKLM, or HKCU = HKU\<UserSID>; the rest of HKU: USERS_KEY); false: not in a stored hive */
bool key_path(Key *k, int *hive, u16 *path)
{
    std::vector<const u16 *> parts;
    for (Key *a = k; a; a = a->parent) {
        if (a == reg.s18_link || a == reg.user_classes_link) return false;   /* made by every process */
        if (a == &reg.machine || a == reg.current_user || a == &reg.users) {
            *hive = a == reg.current_user ? 1 : 0;
            path->clear();
            if (a == &reg.users) *path = USERS_KEY;
            for (size_t i = parts.size(); i-- > 0; ) { if (!path->empty()) *path += u'\\'; *path += *parts[i]; }
            return true;
        }
        parts.push_back(&a->name);
    }
    return false;
}
std::string op_text(const Op &op);
void append_now(int hive, const std::string &rec, bool folds);
/* the snapshot changes with this record by more than a key's time (volatile keys and those of loaded hives are not in it): else the
 * process's end leaves it to the log (REGSP-1: a program that sets what is there already wrote and synced the whole hive) */
bool folds_in(OpKind kind, const Key *k, const Value *v)
{
    if (k->vol) return false;
    if (kind != OP_SET) return true;
    ensure_values(k);
    LowerBuf l(v->name);
    auto it = k->values.find(l.sv);
    return it == k->values.end() || it->second.type != v->type || it->second.data != v->data;
}
/* err (errno): a private hive (RegLoadAppKey's) whose file could not be read again: not written over it */
struct Mount {
    Key *root; std::string file; bool dirty = false; bool app = false; FileId id = {}; int err = 0;
    bool mine = false; /* RegLoadKey of this process */
    int file_lock_fd = -1; bool exclusive = false; bool replaced = false;
};
std::vector<Mount> mounts;
Mount *mount_of(Key *k);
void mark_dirty(Key *k);
int save_mounts(bool *saved);
void refresh_private_hives(int hive);
void record(OpKind kind, Key *k, const Value *v = nullptr)
{
    mark_dirty(k);   /* a loaded hive's file is written back */
    __atomic_add_fetch(&reg_local_gen, 1, __ATOMIC_RELEASE);
    if (reg.loading) return;
    Op op; op.kind = kind; op.time = now_ft(); op.vol = k->vol; op.mounted = k->mounted;
    /* the time another process's replay of this op gives the key (apply): a sync must not move it (bug: seeded values
     * kept the key's creation time here, a reload in a process that seeded them changed it) */
    if (kind == OP_SET || kind == OP_DELVAL || kind == OP_CLEAR || kind == OP_RENAME) k->write_time = op.time;
    else if (kind == OP_DELKEY && k->parent) k->parent->write_time = op.time;
    int hive;
    if (!key_path(k, &hive, &op.path)) return;
    if (kind == OP_DELKEY || kind == OP_CLEAR) reg.hv[hive].big = 0;
    if (v) op.val = *v;
    const bool folds = reg.hv[hive].pending_folds || folds_in(kind, k, v);
    if (reg.hv[hive].ex_depth) { reg.hv[hive].pending += op_text(op); reg.hv[hive].pending_folds = folds; }
    else append_now(hive, op_text(op), folds);   /* a write outside a Txn: locks and appends by itself */
}

/* ---- change notifications (RegNotifyChangeKeyValue); reg.lock held ---- */
enum : DWORD { NOTIFY_NAME = 1, NOTIFY_ATTRIBUTES = 2, NOTIFY_LAST_SET = 4, NOTIFY_SECURITY = 8 };
/* key2: an HKCR key's other half (cr); one created after the call is looked for again when keys were made (key_births) */
const NTSTATUS NOTIFY_CLEANUP = 0x10B, NOTIFY_ENUM_DIR = 0x10C;
/* Refcounted heap state for synchronous RegNotifyChangeKeyValue/NtNotifyChangeKey waits so
 * terminating or unwinding the waiting thread can never cause a stack UAF when fire_watch fires. */
struct SyncWatchState {
    uint32_t refs = 1;   /* 1 for tt_reg_notify caller; add_watch adds 1 when Watch is registered */
    NTSTATUS st = NOTIFY_ENUM_DIR;
    HANDLE own = nullptr;
    tt_object *own_obj = nullptr;
    tt_object *sync_ev = nullptr;
    SyncWatchState *next_retire = nullptr;
};
static SyncWatchState *retired_sync_watches = nullptr;
static void drain_retired_sync_watches();
TT_RETIRE_DRAIN_HOOK(g_reg_sync_watch_drain_hook, drain_retired_sync_watches)
static inline void sync_watch_release(SyncWatchState *s)
{
    if (s && __atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL) == 0) delete s;
}
/* Runs under at_end=true (tt_nosuspend >= 1 / tt_unwind_ending): ONLY lock-free atomic push. */
static void sync_notify_undo(void *p)
{
    auto *s = (SyncWatchState *)p;
    if (!s) return;
    SyncWatchState *head = __atomic_load_n(&retired_sync_watches, __ATOMIC_RELAXED);
    do {
        s->next_retire = head;
    } while (!__atomic_compare_exchange_n(&retired_sync_watches, &head, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_reg_sync_watch_drain_hook);
}
static void sync_watch_finish(SyncWatchState *s)
{
    if (!s) return;
    if (s->own) { tt_handle_close_if(s->own, s->own_obj); s->own = nullptr; }
    if (s->own_obj) { tt_object_release(s->own_obj); s->own_obj = nullptr; }
    if (s->sync_ev) { tt_object_release(s->sync_ev); s->sync_ev = nullptr; }
    sync_watch_release(s);
}
static void sync_notify_push_list(SyncWatchState *list)
{
    if (!list) return;
    SyncWatchState *tail = list;
    while (tail->next_retire) tail = tail->next_retire;
    SyncWatchState *head = __atomic_load_n(&retired_sync_watches, __ATOMIC_RELAXED);
    do {
        tail->next_retire = head;
    } while (!__atomic_compare_exchange_n(&retired_sync_watches, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_reg_sync_watch_drain_hook);
}
static void drain_retired_sync_watches()
{
    if (!__atomic_load_n(&retired_sync_watches, __ATOMIC_ACQUIRE)) return;
    if (tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb()) {
        tt_retire_drain_mark(&g_reg_sync_watch_drain_hook);
        return;
    }
    tt::UnwindUndo repush((void *)nullptr, [](void *p) {
        if (p) sync_notify_push_list(static_cast<SyncWatchState *>(p));
    }, /*at_end=*/true);
    SyncWatchState *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_sync_watches, nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        SyncWatchState *nxt = list->next_retire;
        {
            tt::NoStop ns;
            repush.held(nxt);
            list->next_retire = nullptr;
        }
        sync_watch_finish(list);
        list = nxt;
    }
    repush.end();
}
/* what a call waits for besides its event (NtNotifyChangeKey): its IO_STATUS_BLOCK, its APC */
struct NotifyDone { void *apc = nullptr, *ctx = nullptr, *io = nullptr; SyncWatchState *sync_st = nullptr; };
struct Watch {
    Key *key, *key2; bool subtree; DWORD filter; tt_object *event; bool cr; uint32_t gen;
    const tt_object *handle;             /* the key's handle object: its last close ends the watch (tt_reg_key_closed) */
    tt_thread *thread;                   /* the caller: its end ends the watch (unless agnostic), the APC goes to it */
    NotifyDone done;
};
/* Leaf lock for watches (order: reg.lock -> watches_lock) so tt_reg_key_closed from ~tt::Ref()
 * never needs reg.lock whether invoked under rdlock, wrlock, or unlocked. */
pthread_mutex_t watches_lock = PTHREAD_MUTEX_INITIALIZER;
uint32_t watches_n = 0;
std::vector<Watch> watches;
struct AppRef { Key *root; uint32_t refs; };
struct MountHandleRef { Key *root; uint32_t refs; int lock_fd; };
uint32_t app_refs_n = 0;
std::vector<AppRef> app_refs;
std::vector<MountHandleRef> mount_hrefs;
std::vector<Key *> pending_app_unloads;
inline void key_ref(Key *k) { if (k) __atomic_add_fetch(&k->refs, 1, __ATOMIC_RELAXED); }
inline void deferred_free_push_wl_held(Key *k)
{
    k->next_deferred = deferred_free;
    deferred_free = k;
    __atomic_store_n(&deferred_free_n, 1u, __ATOMIC_RELEASE);
}
inline void key_unref_wl_held(Key *k)
{
    if (!k) return;
    if (__atomic_sub_fetch(&k->refs, 1, __ATOMIC_ACQ_REL) == 0)
        deferred_free_push_wl_held(k);
}
inline void key_unref_deferred(Key *k)
{
    if (!k) return;
    if (__atomic_sub_fetch(&k->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        tt::SysvScopedLock wl(watches_lock);
        deferred_free_push_wl_held(k);
    }
}
WINAPI void drain_deferred_free()
{
    if (!__atomic_load_n(&deferred_free_n, __ATOMIC_ACQUIRE) || __atomic_load_n(&reg_lock_drops, __ATOMIC_ACQUIRE)) return;
    Key *todo = nullptr;
    {
        tt::SysvScopedLock wl(watches_lock);
        todo = deferred_free;
        deferred_free = nullptr;
        __atomic_store_n(&deferred_free_n, 0, __ATOMIC_RELEASE);
    }
    while (todo) {
        Key *k = todo;
        todo = k->next_deferred;
        k->next_deferred = nullptr;
        Key *p = k->parent;
        delete k;
        if (p && __atomic_sub_fetch(&p->refs, 1, __ATOMIC_ACQ_REL) == 0) {
            p->next_deferred = todo;
            todo = p;
        }
    }
}
inline void set_parent(Key *c, Key *p)
{
    Key *old = c->parent;
    if (old == p) return;
    if (p) key_ref(p);
    c->parent = p;
    if (old) key_unref_deferred(old);
}
extern Key *classes_cache[2];
/* bumped by every change of a key's subkeys: an HKCR handle with a missing half looks for it again then */
uint32_t key_births;
Key *counterpart(Key *k, int hive);
bool copy_user(void *dst, const void *src, size_t n);
struct KeyApc { void (WINAPI *fn)(void *, void *, ULONG); void *ctx, *io; tt_object *event; NTSTATUS st; bool io_on_stack; };
void complete_watch(void *io, tt_object *event, NTSTATUS st)
{
    if (io && tt_mem_writable(io, 2 * sizeof(ULONG_PTR))) {
        tt_ov_store(io, (DWORD)st, 0);
        tt_ov_wake_if_needed(io);
    }
    if (event) { tt_event_set(event); tt_object_release(event); }
}
/* the block and the event of a call with an APC stay untouched until the APC is delivered (Win11 26100, q1440.notify.*.plain.APC.*) */
WINAPI void key_apc(ULONG_PTR p)
{
    KeyApc a = *(KeyApc *)p;
    free((void *)p);
    complete_watch(a.io, a.event, a.st);
    if (a.fn && tt_code_callable((const void *)a.fn)) a.fn(a.ctx, a.io, 0);
}
/* the thread ended with the APC still queued: who waits for the event goes on. Its stack may be gone */
void key_apc_drop(ULONG_PTR p) { KeyApc *a = (KeyApc *)p; complete_watch(a->io_on_stack ? nullptr : a->io, a->event, a->st); free(a); }
void fire_watch(const Watch &w, NTSTATUS st = NOTIFY_ENUM_DIR)
{
    if (w.done.sync_st) {
        __atomic_store_n(&w.done.sync_st->st, st, __ATOMIC_RELEASE);
        sync_watch_release(w.done.sync_st);
    }
    if (w.done.apc && w.thread && !__atomic_load_n(&w.thread->finished, __ATOMIC_ACQUIRE))
        if (KeyApc *a = (KeyApc *)malloc(sizeof *a)) {
            *a = { (void (WINAPI *)(void *, void *, ULONG))w.done.apc, w.done.ctx, w.done.io, w.event, st, on_thread_stack(w.thread, w.done.io, 2 * sizeof(ULONG_PTR)) };
            tt_queue_apc(w.thread, key_apc, (ULONG_PTR)a, key_apc_drop);
            return;
        }
    complete_watch(w.done.io, w.event, st);
}
/* same: a value was set to what it is: nobody who watches the key itself with an event is told (Win11 26100, q1440.notify.*.same_data).
 * Not recorded, told as before: a watch of a tree above it, one without an event, a call that waits */
void notify(Key *k, DWORD what, bool same = false)
{
    __atomic_add_fetch(&reg_local_gen, 1, __ATOMIC_RELEASE);
    if (what & NOTIFY_NAME) key_births++;
    if (!__atomic_load_n(&watches_n, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock wl(watches_lock);
    size_t out = 0;
    for (size_t i = 0; i < watches.size(); i++) {
        Watch &w = watches[i];
        if (w.cr && (!w.key2 || w.key2->deleted) && w.gen != key_births && !w.key->deleted) {
            w.gen = key_births;
            Key *old2 = w.key2;
            w.key2 = counterpart(w.key, w.key->hive ? 0 : 1);
            key_ref(w.key2);
            key_unref_wl_held(old2);
        }
        bool hit = false;
        if (w.filter & what) {
            if (w.key == k || w.key2 == k) hit = !same || w.subtree || !w.event || w.done.sync_st;
            else if (w.subtree) for (Key *a = k->parent; a && !hit; a = a->parent) hit = a == w.key || (w.key2 && a == w.key2);
        }
        if (hit) {
            Watch fired = w;
            key_unref_wl_held(fired.key); key_unref_wl_held(fired.key2);
            fire_watch(fired);
        } else {
            if (out != i) watches[out] = w;
            out++;
        }
    }
    watches.erase(watches.begin() + (long)out, watches.end());
    __atomic_store_n(&watches_n, (uint32_t)watches.size(), __ATOMIC_RELEASE);
}
/* a deleted key completes every notification pending on it */
void notify_deleted(Key *k)
{
    if (!__atomic_load_n(&watches_n, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock wl(watches_lock);
    size_t out = 0;
    for (size_t i = 0; i < watches.size(); i++) {
        if (watches[i].key == k || watches[i].key2 == k) {
            Watch fired = watches[i];
            key_unref_wl_held(fired.key); key_unref_wl_held(fired.key2);
            fire_watch(fired);
        } else {
            if (out != i) watches[out] = watches[i];
            out++;
        }
    }
    watches.erase(watches.begin() + (long)out, watches.end());
    __atomic_store_n(&watches_n, (uint32_t)watches.size(), __ATOMIC_RELEASE);
}

Key *child(Key *k, std::u16string_view sub, bool create, bool *created = nullptr, bool vol = false, bool live = true, bool mounted = false)
{
    LowerBuf l(sub);
    auto it = k->children.find(l.sv);
    if (it != k->children.end()) return it->second;
    /* the cap keeps every recursive tree walker (compaction's write_key, free_tree, clone, ...) off a stack overflow,
     * also for an over-deep chain in an older log being replayed */
    if (!create || k->depth >= REG_MAX_DEPTH) return nullptr;
    Key *c = new (std::nothrow) Key;
    if (!c) return nullptr;
    c->name = name_of(u16(sub)); set_parent(c, k); c->hive = k->hive; c->depth = k->depth + 1; c->write_time = now_ft();
    c->mounted = mounted || (k->mounted && !vol);
    c->vol = vol || k->vol || c->mounted;
    k->children.set(u16(l.sv), c);
    if (live) {
        record(OP_CREATE, c);
        notify(k, NOTIFY_NAME);
    }
    if (created) *created = true;
    return c;
}

/* walk "a\b\c" below k; keys it creates are volatile if vol is set (or their parent is) */
Key *walk(Key *k, const char16_t *path, bool create, bool *created = nullptr, bool vol = false, bool live = true, bool mounted = false)
{
    if (created) *created = false;
    if (!path) return k;
    const char16_t *p = path;
    while (*p && k) {
        while (*p == u'\\') p++;
        if (!*p) break;
        const char16_t *e = p;
        while (*e && *e != u'\\') e++;
        bool c = false;
        k = child(k, { p, (size_t)(e - p) }, create, &c, vol, live, mounted);
        if (created && c) *created = true;
        p = e;
    }
    return k;
}

void free_tree(Key *k)
{
    if (classes_cache[0] == k) classes_cache[0] = nullptr;
    if (classes_cache[1] == k) classes_cache[1] = nullptr;
    notify_deleted(k);
    for (auto &c : k->children) free_tree(c.second);
    k->children.clear();
    drop_raw_values(k);
    k->values.clear();
    k->name.clear(); k->name.shrink_to_fit();
    k->cls.clear(); k->cls.shrink_to_fit();
    k->sd.clear(); k->sd.shrink_to_fit();
    __atomic_store_n(&k->deleted, true, __ATOMIC_RELEASE);
    if (__atomic_sub_fetch(&k->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        if (__atomic_load_n(&reg_lock_drops, __ATOMIC_ACQUIRE) == 0) {
            Key *p = k->parent;
            delete k;
            if (p && __atomic_sub_fetch(&p->refs, 1, __ATOMIC_ACQ_REL) == 0) {
                tt::SysvScopedLock wl(watches_lock);
                deferred_free_push_wl_held(p);
            }
        } else {
            tt::SysvScopedLock wl(watches_lock);
            deferred_free_push_wl_held(k);
        }
    }
}
/* a private tree (a hive file being compacted): nothing refers to it, so its nodes are freed */
void destroy_children(Key *k)
{
    for (auto &c : k->children) {
        destroy_children(c.second);
        delete c.second;
        __atomic_sub_fetch(&k->refs, 1, __ATOMIC_RELAXED);
    }
    k->children.clear();
}

/* ------------------------------------------------------------------ text format */

/* conversions keep embedded NULs (REG_SZ data may hold them) */
std::string utf8(const u16 &s)
{
    std::string r;
    if (s.empty()) return r;
    int n = tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), nullptr, 0);
    r.resize(n > 0 ? n : 0);
    if (n > 0) tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), &r[0], n);
    return r;
}
u16 utf16(const std::string &s)
{
    u16 r;
    if (s.empty()) return r;
    int n = tt_utf8_to_utf16(s.data(), (int)s.size(), nullptr, 0);
    r.resize(n > 0 ? n : 0);
    if (n > 0) tt_utf8_to_utf16(s.data(), (int)s.size(), (WCHAR *)&r[0], n);
    return r;
}

std::string escape(const u16 &s)
{
    std::string in = utf8(s), out;
    for (unsigned char c : in) {
        if (c == '\\' || c == '"') { out += '\\'; out += (char)c; }
        else if (c == '\n') out += "\\n";
        else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\x%02x", c); out += b; }
        else out += (char)c;
    }
    return out;
}

/* an escaped string of ASCII with no escapes but \\\\ and \\", as nearly all in a hive file are: its characters, *p at its end; false: it is
 * another one, or a long one (unescape, wine_unescape read it) */
struct Plain { char16_t b[256]; size_t n; };
bool plain_text(const char **p, char delim, Plain &t)
{
    t.n = 0;
    for (const char *s = *p;; s++) {
        char c = *s;
        if (!c || c == delim) { *p = s; t.b[t.n] = 0; return true; }
        if (c == '\\') { c = *++s; if (c != '\\' && c != '"') return false; }
        if ((signed char)c < 0 || t.n == 255) return false;
        t.b[t.n++] = (char16_t)c;
    }
}

/* parse an escaped string starting after the opening quote (or up to NUL when delim == 0);
 * advances *p past the closing delimiter when present */
u16 unescape(const char **p, char delim = '"', bool *closed = nullptr)
{
    std::string out;
    const char *s = *p;
    Plain t;
    const bool plain = plain_text(&s, delim, t);
    auto is_hex = [](char c) { return (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'f'); };
    while (!plain && *s && (!delim || *s != delim)) {
        if (*s == '\\' && s[1]) {
            s++;
            if (*s == 'n') out += '\n';
            else if (*s == 'x' && is_hex(s[1]) && is_hex(s[2])) { char h[3] = { s[1], s[2], 0 }; out += (char)strtol(h, nullptr, 16); s += 2; }
            else out += *s;
            s++;
        } else out += *s++;
    }
    if (closed) *closed = delim && *s == delim;
    if (delim && *s == delim) s++;
    *p = s;
    return plain ? u16(t.b, t.n) : utf16(out);
}

/* a string in Wine's .reg syntax (without the quotes): \\, \", \n, \r, \t, every other code unit below 0x20 or above
 * 0x7e as \xhhhh (always four digits: Wine reads up to four, Lutris' decode_unicode takes them; a literal non-ASCII
 * character would be misread by Lutris) */
std::string wine_escape(const u16 &str)
{
    std::string out;
    char b[8];
    for (char16_t c : str) {
        if (c == '\\' || c == '"') { out += '\\'; out += (char)c; }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20 || c > 0x7e) { snprintf(b, sizeof b, "\\x%04x", (unsigned)c); out += b; }
        else out += (char)c;
    }
    return out;
}
void add_hex(std::string &s, const std::vector<uint8_t> &d)
{
    static const char hx[] = "0123456789abcdef";
    size_t at = s.size();
    s.resize(at + 2 * d.size());
    for (uint8_t b : d) { s[at++] = hx[b >> 4]; s[at++] = hx[b & 15]; }
}
/* Stream value_text() in 64 KiB heap chunks so large values never amplify RAM in logs or snapshots. */
template <class Emit>
bool write_value_text_chunked(const Value &val, bool wine, Emit &&emit)
{
    constexpr size_t CHUNK = 64u << 10;
    std::unique_ptr<char[]> buf(new (std::nothrow) char[CHUNK]);
    if (!buf) return false;
    size_t pos = 0;
    auto flush = [&]() -> bool {
        if (!pos) return true;
        bool ok = emit(buf.get(), pos);
        pos = 0;
        return ok;
    };
    auto put = [&](const char *s, size_t n) -> bool {
        while (n) {
            size_t avail = CHUNK - pos;
            if (!avail) { if (!flush()) return false; avail = CHUNK; }
            size_t take = n < avail ? n : avail;
            memcpy(buf.get() + pos, s, take);
            pos += take;
            s += take;
            n -= take;
        }
        return true;
    };
    auto putc_ch = [&](char c) -> bool {
        if (pos == CHUNK && !flush()) return false;
        buf[pos++] = c;
        return true;
    };
    char b[32];
    bool str_type = val.type == REG_SZ || val.type == REG_EXPAND_SZ || (wine && val.type == REG_MULTI_SZ);
    if (str_type && val.data.size() % 2 == 0 && !val.data.empty() && val.data[val.data.size() - 1] == 0 && val.data[val.data.size() - 2] == 0) {
        const char *pre = wine ? (val.type == REG_SZ ? "\"" : val.type == REG_EXPAND_SZ ? "str(2):\"" : "str(7):\"")
                               : (val.type == REG_SZ ? "sz:\"" : "expand:\"");
        if (!put(pre, strlen(pre))) return false;
        size_t nu16 = val.data.size() / 2 - 1;
        if (wine) {
            for (size_t i = 0; i < nu16; i++) {
                char16_t c;
                memcpy(&c, val.data.data() + i * 2, 2);
                if (c == '\\' || c == '"') { if (!putc_ch('\\') || !putc_ch((char)c)) return false; }
                else if (c == '\n') { if (!put("\\n", 2)) return false; }
                else if (c == '\r') { if (!put("\\r", 2)) return false; }
                else if (c == '\t') { if (!put("\\t", 2)) return false; }
                else if (c < 0x20 || c > 0x7e) { int n = snprintf(b, sizeof b, "\\x%04x", (unsigned)c); if (!put(b, (size_t)n)) return false; }
                else { if (!putc_ch((char)c)) return false; }
            }
        } else {
            constexpr size_t U16_STEP = 16u << 10;
            std::unique_ptr<WCHAR[]> wtmp(new (std::nothrow) WCHAR[U16_STEP]);
            std::unique_ptr<char[]> u8tmp(new (std::nothrow) char[U16_STEP * 4]);
            if (!wtmp || !u8tmp) return false;
            for (size_t off = 0; off < nu16; ) {
                size_t take = (nu16 - off) < U16_STEP ? (nu16 - off) : U16_STEP;
                memcpy(wtmp.get(), val.data.data() + off * 2, take * 2);
                if (off + take < nu16 && take > 1 && wtmp[take - 1] >= 0xD800u && wtmp[take - 1] <= 0xDBFFu) take--;
                int u8n = tt_utf16_to_utf8(wtmp.get(), (int)take, u8tmp.get(), (int)(U16_STEP * 4));
                for (int i = 0; i < u8n; i++) {
                    unsigned char c = (unsigned char)u8tmp[i];
                    if (c == '\\' || c == '"') { if (!putc_ch('\\') || !putc_ch((char)c)) return false; }
                    else if (c == '\n') { if (!put("\\n", 2)) return false; }
                    else if (c < 0x20) { int n = snprintf(b, sizeof b, "\\x%02x", c); if (!put(b, (size_t)n)) return false; }
                    else { if (!putc_ch((char)c)) return false; }
                }
                off += take;
            }
        }
        return putc_ch('"') && flush();
    }
    if (val.type == REG_DWORD && val.data.size() == 4) {
        uint32_t d;
        memcpy(&d, val.data.data(), 4);
        int n = snprintf(b, sizeof b, "dword:%08x", d);
        return put(b, (size_t)n) && flush();
    }
    int n = snprintf(b, sizeof b, "hex(%x):", val.type);
    if (!put(b, (size_t)n)) return false;
    static const char hx[] = "0123456789abcdef";
    for (uint8_t v : val.data) {
        if (pos + 2 > CHUNK && !flush()) return false;
        buf[pos++] = hx[v >> 4];
        buf[pos++] = hx[v & 15];
    }
    return flush();
}
/* a value's data as in the hive file. wine (snapshots): Wine's syntax for strings, which Lutris' parser reads
 * (lutris/util/wine/registry.py get_subkey: "..." and dword: only; it rewrites user.reg before every launch):
 * "..." REG_SZ, str(2):"..." REG_EXPAND_SZ, str(7):"..." REG_MULTI_SZ. Else (log records) Titania's sz:"...",
 * expand:"...". Then dword:xxxxxxxx or hex(type):... Both are read (parse_value). */
std::string value_text(const Value &val, bool wine = false)
{
    char b[16];
    bool str_type = val.type == REG_SZ || val.type == REG_EXPAND_SZ || (wine && val.type == REG_MULTI_SZ);
    if (str_type && val.data.size() % 2 == 0 && !val.data.empty() && val.data[val.data.size() - 1] == 0 && val.data[val.data.size() - 2] == 0) {
        u16 str(val.data.size() / 2 - 1, u'\0');
        memcpy(&str[0], val.data.data(), str.size() * 2);
        if (wine) return std::string(val.type == REG_SZ ? "\"" : val.type == REG_EXPAND_SZ ? "str(2):\"" : "str(7):\"") + wine_escape(str) + "\"";
        return std::string(val.type == REG_SZ ? "sz:\"" : "expand:\"") + escape(str) + "\"";
    }
    if (val.type == REG_DWORD && val.data.size() == 4) { snprintf(b, sizeof b, "dword:%08x", *(const uint32_t *)val.data.data()); return b; }
    snprintf(b, sizeof b, "hex(%x):", val.type);
    std::string s = b;
    add_hex(s, val.data);
    return s;
}
/* a string in Wine's .reg syntax after its opening quote (\\, \", \n & co., \ooo octal, \xhhhh a UTF-16 unit) */
u16 wine_unescape(const char **p, char delim = '"')
{
    if (Plain t; plain_text(p, delim, t)) { if (**p) ++*p; return u16(t.b, t.n); }
    u16 out;
    std::string run;   /* UTF-8 bytes up to the next escape */
    const char *s = *p;
    auto hexv = [](char c) { return c >= '0' && c <= '9' ? c - '0' : (c | 32) >= 'a' && (c | 32) <= 'f' ? (c | 32) - 'a' + 10 : -1; };
    while (*s && *s != delim) {
        if (*s != '\\' || !s[1]) { run += *s++; continue; }
        s++;
        char16_t c;
        if (*s == 'x' && hexv(s[1]) >= 0) {
            c = 0; s++;
            for (int i = 0; i < 4 && hexv(*s) >= 0; i++) c = (char16_t)(c * 16 + hexv(*s++));
        } else if (*s >= '0' && *s <= '7') {
            c = 0;
            for (int i = 0; i < 3 && *s >= '0' && *s <= '7'; i++) c = (char16_t)(c * 8 + (*s++ - '0'));
        } else {
            switch (*s) {
            case 'n': c = '\n'; break; case 'r': c = '\r'; break; case 't': c = '\t'; break; case 'a': c = '\a'; break;
            case 'b': c = '\b'; break; case 'e': c = 0x1B; break; case 'f': c = '\f'; break; case 'v': c = '\v'; break;
            default: run += *s++; continue;   /* \\, \" */
            }
            s++;
        }
        out += utf16(run); run.clear();
        out += c;
    }
    out += utf16(run);
    if (*s && *s == delim) s++;
    *p = s;
    return out;
}
/* a value's string after its opening quote */
bool parse_string(const char *p, Value &v, bool wine)
{
    Plain t;
    if (plain_text(&p, '"', t)) { v.data.assign((const uint8_t *)t.b, (const uint8_t *)(t.b + t.n + 1)); return true; }
    if (wine) {
        u16 str = wine_unescape(&p);
        size_t bytes = 0;
        if (!tt::checked_mul<size_t>(str.size() + 1, 2u, &bytes)) return false;
        v.data.assign((const uint8_t *)str.c_str(), (const uint8_t *)(str.c_str() + str.size() + 1));
        return true;
    }
    /* Stream-decode log strings directly into v.data (1x RAM instead of 4x unescape+utf16+assign copies). */
    auto hex_nib = [](char c) -> int { return c >= '0' && c <= '9' ? c - '0' : ((c | 32) >= 'a' && (c | 32) <= 'f') ? (c | 32) - 'a' + 10 : -1; };
    auto next_byte = [&](const char *&s, unsigned char &out_b) -> bool {
        if (!*s || *s == '"') return false;
        if (*s == '\\' && s[1]) {
            s++;
            if (*s == 'n') { out_b = '\n'; s++; return true; }
            int h1, h2;
            if (*s == 'x' && (h1 = hex_nib(s[1])) >= 0 && (h2 = hex_nib(s[2])) >= 0) {
                out_b = (unsigned char)((h1 << 4) | h2);
                s += 3;
                return true;
            }
            out_b = (unsigned char)*s++;
            return true;
        }
        out_b = (unsigned char)*s++;
        return true;
    };
    const char *s = p;
    size_t nbytes = 0;
    bool non_ascii = false;
    unsigned char b = 0;
    while (next_byte(s, b)) {
        if (b >= 0x80u) non_ascii = true;
        nbytes++;
    }
    if (!non_ascii) {
        size_t bytes = 0;
        if (!tt::checked_add<size_t>(nbytes, 1u, &bytes) || !tt::checked_mul<size_t>(bytes, 2u, &bytes)) return false;
        if (bytes >= (1u << 20)) {
            void *volatile probe = malloc(bytes);
            if (!probe) return false;
            free(probe);
        }
        v.data.resize(bytes);
        uint8_t *dst = v.data.data();
        s = p;
        size_t i = 0;
        while (next_byte(s, b)) { dst[i++] = b; dst[i++] = 0; }
        dst[i++] = 0; dst[i++] = 0;
        return true;
    }
    /* Non-ASCII UTF-8: stream in 64 KiB heap chunks so large strings never multiply RAM. */
    constexpr size_t CHUNK = 64u << 10;
    std::unique_ptr<char[]> cbuf(new (std::nothrow) char[CHUNK + 8]);
    if (!cbuf) return false;
    auto run_chunks = [&](auto &&fn) -> bool {
        const char *q = p;
        size_t clen = 0;
        unsigned char ch = 0;
        while (next_byte(q, ch)) {
            if (clen >= CHUNK && (ch & 0xC0u) != 0x80u) {
                if (!fn(cbuf.get(), clen)) return false;
                clen = 0;
            }
            cbuf[clen++] = (char)ch;
            if (clen >= CHUNK + 4) {
                if (!fn(cbuf.get(), clen)) return false;
                clen = 0;
            }
        }
        return !clen || fn(cbuf.get(), clen);
    };
    size_t total_u16 = 0;
    if (!run_chunks([&](const char *data, size_t n) -> bool {
        int u = tt_utf8_to_utf16(data, (int)n, nullptr, 0);
        return u >= 0 && tt::checked_add<size_t>(total_u16, (size_t)u, &total_u16);
    })) return false;
    size_t bytes = 0;
    if (!tt::checked_add<size_t>(total_u16, 1u, &bytes) || !tt::checked_mul<size_t>(bytes, 2u, &bytes)) return false;
    if (bytes >= (1u << 20)) {
        void *volatile probe = malloc(bytes);
        if (!probe) return false;
        free(probe);
    }
    v.data.resize(bytes);
    size_t wpos = 0;
    if (!run_chunks([&](const char *data, size_t n) -> bool {
        size_t rem = total_u16 - wpos;
        int u = tt_utf8_to_utf16(data, (int)n, (WCHAR *)(v.data.data() + wpos * 2),
                                 (int)(rem < (size_t)INT_MAX ? rem : (size_t)INT_MAX));
        if (u < 0) return false;
        wpos += (size_t)u;
        return true;
    })) { v.data.clear(); return false; }
    v.data[wpos * 2] = 0;
    v.data[wpos * 2 + 1] = 0;
    return true;
}
/* Titania's value syntax, and Wine's that tools editing the file write (Lutris: "...", dword:; Wine: str:, str(2):,
 * str(7):, hex:, hex(N): with commas) */
bool parse_value(const char *p, Value &v)
{
    if (p[0] == '"' || !strncmp(p, "str:\"", 5) || !strncmp(p, "str(2):\"", 8) || !strncmp(p, "str(7):\"", 8)) {
        v.type = p[0] == '"' || p[3] == ':' ? REG_SZ : p[4] == '2' ? REG_EXPAND_SZ : REG_MULTI_SZ;
        return parse_string(strchr(p, '"') + 1, v, true);
    }
    if (!strncmp(p, "sz:\"", 4) || !strncmp(p, "expand:\"", 8)) {
        v.type = p[0] == 's' ? REG_SZ : REG_EXPAND_SZ;
        return parse_string(strchr(p, '"') + 1, v, false);
    }
    if (!strncmp(p, "dword:", 6)) {
        v.type = REG_DWORD;
        uint32_t d = (uint32_t)strtoul(p + 6, nullptr, 16);
        v.data.assign((uint8_t *)&d, (uint8_t *)&d + 4);
        return true;
    }
    if (!strncmp(p, "hex(", 4) || !strncmp(p, "hex:", 4)) {
        v.type = p[3] == ':' ? REG_BINARY : (DWORD)strtoul(p + 4, nullptr, 16);
        const char *h = strchr(p, ':');
        if (!h) return false;
        v.data.resize(strlen(++h) / 2);   /* (at most) */
        size_t n = 0;
        while (h[0]) {
            if (int a = tt_hex_val((uint8_t)h[0]), b = tt_hex_val((uint8_t)h[1]); a >= 0 && b >= 0) { v.data[n++] = (uint8_t)(a << 4 | b); h += 2; continue; }
            if (*h == ',' || *h == ' ') { h++; continue; }   /* Wine's "01,02" */
            if (!h[1]) break;
            char b[3] = { h[0], h[1], 0 }; v.data[n++] = (uint8_t)strtoul(b, nullptr, 16); h += 2;
        }
        v.data.resize(n);
        return true;
    }
    return false;
}

/* a key's descriptor in a hive file or log: "<dyn> <hex>" ("0 -": none) */
std::string sd_text(const std::vector<uint8_t> &sd, bool dyn)
{
    std::string r = dyn ? "1 " : "0 ";
    if (sd.empty()) return r + "-";
    add_hex(r, sd);
    return r;
}
bool parse_sd(const char *p, std::vector<uint8_t> &sd, bool *dyn)
{
    if ((p[0] != '0' && p[0] != '1') || p[1] != ' ') return false;
    *dyn = p[0] == '1';
    p += 2;
    sd.clear();
    if (*p == '-') return true;
    auto nib = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
    for (; p[0] && p[1]; p += 2) {
        int a = nib(p[0]), b = nib(p[1]);
        if (a < 0 || b < 0) return false;
        sd.push_back((uint8_t)(a << 4 | b));
    }
    return !*p && sd.size() >= 20 && sd[0] == 1;
}

/* A key's lines. Descriptors and the snapshot's epoch are Wine-style meta lines ("#name=value" after the key line):
 * Lutris rewrites user.reg in Wine's format before each launch (lutris/util/wine/registry.py) and keeps those
 * verbatim, but drops the file header and fails on any other line starting with '@'. epoch (the root key of a
 * hive snapshot): "#titania-epoch=N", so the log still matches the snapshot after such a rewrite. */
bool write_key(FILE *f, Key *k, const u16 &path, bool keep_vol = false, uint64_t epoch = 0)
{
    if (k->builtin || (k->vol && !(keep_vol && k->mounted))) return true;   /* builtin / volatile keys (and their subkeys) */
    ensure_values(k);
    if (epoch || !k->values.empty() || k->children.empty() || !k->sd.empty() || !k->cls.empty() || k->link || k->user_flags) {
        fprintf(f, "\n[%s] %llu\n", escape(path).c_str(), (unsigned long long)k->write_time);
        if (epoch) fprintf(f, "#titania-epoch=%llu\n", (unsigned long long)epoch);
        if (!k->cls.empty()) fprintf(f, "#class=\"%s\"\n", wine_escape(k->cls).c_str());   /* as in Wine's files */
        if (k->link) fprintf(f, "#link\n");   /* as in Wine's files */
        if (k->user_flags) fprintf(f, "#flags=%x\n", k->user_flags);
        if (!k->sd.empty()) fprintf(f, "#sd=%s\n", sd_text(k->sd, k->sd_dyn).c_str());
        for (const Value *v : in_order(k->values)) {
            fprintf(f, "\"%s\"=", escape(v->name).c_str());
            if (!write_value_text_chunked(*v, true, [&](const char *p, size_t n) { return fwrite(p, 1, n, f) == n; }))
                return false;
            if (fputc('\n', f) == EOF) return false;
        }
        if (ferror(f)) return false;
    }
    for (auto &c : k->children)
        if (!write_key(f, c.second, path.empty() ? c.second->name : path + u"\\" + c.second->name, keep_vol))
            return false;
    return true;
}

/* one log record per line: C vol time "path" | S time "path" "name"=value | V time "path" "name" |
 * D time "path" | X time "path" | R time "path" "new name" | A time "path" <dyn> <descriptor hex> | K time "path" "class" | L time "path" */
std::string op_text(const Op &op)
{
    char head[48];
    if (op.kind == OP_CREATE) snprintf(head, sizeof head, "C %d %llu \"", op.mounted ? 2 : op.vol ? 1 : 0, (unsigned long long)op.time);
    else snprintf(head, sizeof head, "%c %llu \"", op_letters[op.kind], (unsigned long long)op.time);
    std::string s = head + escape(op.path) + "\"";
    if (op.kind == OP_SET || op.kind == OP_DELVAL || op.kind == OP_RENAME || op.kind == OP_CLASS) s += " \"" + escape(op.val.name) + "\"";
    if (op.kind == OP_SET) s += "=" + value_text(op.val);
    if (op.kind == OP_SD) s += " " + sd_text(op.val.data, op.val.type != 0);
    if (op.kind == OP_FLAGS) { char fb[16]; snprintf(fb, sizeof fb, " %x", op.val.type); s += fb; }
    return s + "\n";
}
bool parse_op(const char *p, Op &op)
{
    const char *k = strchr(op_letters, p[0]);
    if (!p[0] || !k || p[1] != ' ') return false;
    op.kind = (OpKind)(k - op_letters);
    char *e;
    p += 2;
    if (op.kind == OP_CREATE) {   /* "C <0|1|2> ": a record cut short after the kind must not read past its end */
        if ((p[0] != '0' && p[0] != '1' && p[0] != '2') || p[1] != ' ') return false;
        op.vol = (*p == '1' || *p == '2'); op.mounted = (*p == '2'); p += 2;
    }
    op.time = strtoull(p, &e, 10);
    p = e;
    if (strncmp(p, " \"", 2)) return false;
    p += 2;
    /* a record cut short (a full disk, a killed writer) names another key or value: D "Software for D "Software\\Game" */
    bool closed;
    op.path = unescape(&p, '"', &closed);
    if (!closed) return false;
    if (op.kind == OP_SET || op.kind == OP_DELVAL || op.kind == OP_RENAME || op.kind == OP_CLASS) {
        if (strncmp(p, " \"", 2)) return false;
        p += 2;
        op.val.name = unescape(&p, '"', &closed);
        if (!closed) return false;
    }
    if (op.kind == OP_SET) return *p == '=' && parse_value(p + 1, op.val);
    if (op.kind == OP_SD) { bool dyn; if (*p != ' ' || !parse_sd(p + 1, op.val.data, &dyn)) return false; op.val.type = dyn; }
    if (op.kind == OP_FLAGS) { if (*p != ' ') return false; char *fe = nullptr; op.val.type = (DWORD)strtoul(p + 1, &fe, 16); if (fe == p + 1) return false; }
    return true;
}

void strip_builtin_for_apply(Key *hit);
/* replay one record onto a tree: the live one (handles keep their nodes, watchers are told) or a
 * private one (a snapshot being built); reg.loading is set */
void apply(Key *root, Op &op, bool live)
{
    u16 path = path_of(op.path);
    const char16_t *p = path.c_str();
    const size_t users = std::char_traits<char16_t>::length(USERS_KEY);
    if (live && root == &reg.machine && path.starts_with(USERS_KEY) && (!p[users] || p[users] == u'\\')) { root = &reg.users; p += users; }
    if (live && root == &reg.machine && reg.classes_builtin_loaded && op.kind != OP_DELKEY) {
        /* If another process wrote a real hive key over a synthesized builtin entry (e.g. via
         * tt_reg_system without materializing siblings), strip the builtin overlay on that entry
         * before replaying so stale synthesized values/subkeys cannot survive alongside real data. */
        Key *hit = root;
        for (const char16_t *s = p; *s;) {
            while (*s == u'\\') s++;
            if (!*s) break;
            const char16_t *e = s;
            while (*e && *e != u'\\') e++;
            Key *c = child(hit, std::u16string_view(s, (size_t)(e - s)), false);
            if (!c) break;
            hit = c;
            s = e;
        }
        if (hit && hit->builtin) strip_builtin_for_apply(hit);
    }
    Key *k = walk(root, p, op.kind == OP_CREATE || op.kind == OP_SET, nullptr, op.vol, live, op.mounted);
    if (!k) return;
    if (op.kind != OP_DELKEY) {
        for (Key *a = k; a && a->builtin; a = a->parent) a->builtin = false;
    }
    switch (op.kind) {
    case OP_CREATE: break;
    case OP_CLASS: k->cls = op.val.name; break;
    case OP_LINK:
        ensure_values(k);
        k->link = true;
        if (live) __atomic_store_n(&have_links, true, __ATOMIC_RELEASE);
        break;
    case OP_FLAGS:
        k->user_flags = op.val.type;
        break;
    case OP_SD:
        k->sd = op.val.data; k->sd_dyn = op.val.type != 0;
        if (live && !k->sd.empty()) __atomic_store_n(&tt_reg_checks, true, __ATOMIC_RELEASE);
        if (live) notify(k, NOTIFY_SECURITY);
        break;
    case OP_SET: {
        ensure_values(k);
        u16 l = lower(op.val.name);
        auto it = k->values.find(l);
        const bool same = it != k->values.end() && it->second.type == op.val.type && it->second.data == op.val.data, as_it_is = same && it->second.name == op.val.name;
        k->values.set(l, std::move(op.val)); k->write_time = op.time;
        if (live && !as_it_is) notify(k, NOTIFY_LAST_SET, same);
        break;
    }
    case OP_DELVAL:
        ensure_values(k);
        if (k->values.erase(lower(op.val.name)) && live) notify(k, NOTIFY_LAST_SET);
        k->write_time = op.time;
        break;
    case OP_CLEAR:
        if (live) for (auto &c : k->children) free_tree(c.second);
        else destroy_children(k);
        drop_raw_values(k);
        k->children.clear(); k->values.clear(); k->write_time = op.time;
        if (live) notify(k, NOTIFY_NAME | NOTIFY_LAST_SET);
        break;
    case OP_DELKEY: {
        if (k == root || !k->parent) break;
        Key *p = k->parent;
        p->children.erase(lower(k->name));
        p->write_time = op.time;
        if (live) { free_tree(k); notify(p, NOTIFY_NAME); }
        else { destroy_children(k); __atomic_sub_fetch(&p->refs, 1, __ATOMIC_RELAXED); delete k; }
        break;
    }
    case OP_RENAME: {
        if (k == root || !k->parent || op.val.name.empty()) break;
        Key *p = k->parent;
        u16 to = lower(op.val.name);
        auto ex = p->children.find(to);
        if (ex != p->children.end() && ex->second != k) break;
        p->children.erase(lower(k->name));
        k->name = op.val.name;
        p->children.set(to, k);
        k->write_time = op.time;
        if (live) notify(p, NOTIFY_NAME);
        break;
    }
    }
}

/* ------------------------------------------------------------------ hive files */

std::string hive_path(int hive) { return std::string(tt_prefix) + (hive == 0 ? "/system.reg" : "/user.reg"); }
std::string log_path(int hive) { return hive_path(hive) + ".log"; }

/* What a failed file operation means here: only ENOENT is "there is none". Any other errno (EACCES, EMFILE, ENFILE, EIO,
 * ENOMEM) says nothing about the content, so it is never taken for an empty, old or missing hive: a read keeps what is in
 * memory and is tried again with the next call, a change fails and leaves the files alone. EINTR: opens, reads and locks
 * are repeated. */
FILE *open_read(const std::string &path)
{
    int fd = tt_open_regular_ro(path.c_str());
    if (fd < 0) return nullptr;
    FILE *f = fdopen(fd, "r");
    if (!f) { close(fd); errno = ENOMEM; }
    return f;
}
/* Parse a deferred key's value lines from its shared RawText slice (ST2-1/STF-6).
 * Called under RegLock (or on an offline tree). */
void materialize_values(const Key *k)
{
    if (!k || !k->raw_len || !k->raw_buf) return;
    RawText *rt = k->raw_buf;
    const char *p = rt->data + k->raw_off;
    const char *end = p + k->raw_len;
    const bool wine = rt->wine;
    k->raw_buf = nullptr;
    k->raw_off = 0;
    k->raw_len = 0;
    std::string whole;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        const char *le = nl ? nl : end;
        const char *trim = le;
        while (trim > p && (trim[-1] == '\r' || trim[-1] == '\n')) trim--;
        size_t llen = (size_t)(trim - p);
        const char *next_p = nl ? nl + 1 : end;
        if (llen >= 2 && (p[0] == '"' || (p[0] == '@' && p[1] == '='))) {
            const char *line = p;
            if (p[llen - 1] == '\\') {
                whole.clear();
                whole.append(p, llen - 1);
                p = next_p;
                while (p < end) {
                    const char *nl2 = (const char *)memchr(p, '\n', (size_t)(end - p));
                    const char *le2 = nl2 ? nl2 : end;
                    const char *t2 = le2;
                    while (t2 > p && (t2[-1] == '\r' || t2[-1] == '\n')) t2--;
                    size_t l2 = (size_t)(t2 - p);
                    bool more = l2 && p[l2 - 1] == '\\';
                    whole.append(p, l2 - more);
                    p = nl2 ? nl2 + 1 : end;
                    if (!more) break;
                }
                line = whole.c_str();
            } else {
                whole.assign(p, llen);
                line = whole.c_str();
                p = next_p;
            }
            const char *q = line + 1;
            Value v;
            if (line[0] == '"') v.name = wine ? wine_unescape(&q) : unescape(&q);
            if (*q == '=' && parse_value(q + 1, v)) {
                u16 l = lower(v.name);
                k->values.set(l, std::move(v));
            }
            continue;
        }
        p = next_p;
    }
    raw_text_unref(rt);
}

static RawText *read_file_raw(FILE *f, int *err)
{
    int fd = fileno(f);
    struct stat st;
    if (fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size >= 0 && (uint64_t)st.st_size <= SIZE_MAX - 1) {
        size_t sz = (size_t)st.st_size;
        RawText *rt = raw_text_alloc(sz);
        if (!rt) { if (err) *err = ENOMEM; return nullptr; }
        size_t off = 0;
        if (!tt_read_all_fd(fd, rt->data, sz, &off)) {
            if (err) *err = errno;
            raw_text_unref(rt);
            return nullptr;
        }
        rt->len = off;
        rt->data[off] = 0;
        return rt;
    }
    std::string tmp;
    char buf[1024];
    size_t r;
    while ((r = fread(buf, 1, sizeof buf, f)) > 0) tmp.append(buf, r);
    if (ferror(f)) { if (err) *err = EIO; return nullptr; }
    RawText *rt = raw_text_alloc(tmp.size());
    if (!rt) { if (err) *err = ENOMEM; return nullptr; }
    if (!tmp.empty()) memcpy(rt->data, tmp.data(), tmp.size());
    return rt;
}

/* read a hive file into root (offline when live == false: touches no globals or watches) and close it; its epoch. *err: the
 * errno of a file that could not be read to its end. lazy: defer parsing value lines until a key's values are accessed. */
uint64_t load_text(Key *root, FILE *f, bool live = false, bool *saw_sd = nullptr, bool *saw_link = nullptr, int *err = nullptr, bool lazy = false)
{
    uint64_t epoch = 0;
    RawText *rt = read_file_raw(f, err);
    fclose(f);
    if (!rt) return 0;

    Key *cur = nullptr, *prev_raw_key = nullptr;
    /* a key's path mostly begins as the one before it: its walk goes on at the last key both have */
    char16_t last_buf[256];
    size_t last_len = 0;
    u16 last_heap;
    const char16_t *last_ptr = last_buf;
    std::vector<std::pair<size_t, Key *>> on_path;
    auto key_at_sv = [&](std::u16string_view path) {
        size_t min_len = std::min(last_len, path.size()), same = 0;
        while (same < min_len && last_ptr[same] == path[same]) same++;
        while (!on_path.empty() && (on_path.back().first > same || (on_path.back().first < path.size() && path[on_path.back().first] != u'\\'))) on_path.pop_back();
        Key *k = on_path.empty() ? root : on_path.back().second;
        for (size_t at = on_path.empty() ? 0 : on_path.back().first; k;) {
            while (at < path.size() && path[at] == u'\\') at++;
            if (at == path.size()) break;
            size_t e = at;
            while (e < path.size() && path[e] != u'\\') e++;
            if ((k = child(k, { path.data() + at, e - at }, true, nullptr, false, live))) on_path.push_back({ e, k });
            at = e;
        }
        if (path.size() <= 256) {
            if (!path.empty()) memcpy(last_buf, path.data(), path.size() * sizeof(char16_t));
            last_ptr = last_buf;
            last_len = path.size();
        } else {
            last_heap.assign(path.data(), path.size());
            last_ptr = last_heap.data();
            last_len = last_heap.size();
        }
        return k;
    };

    bool wine = false, ours = false;
    std::string whole, tmp;
    const char *p = rt->data, *end = rt->data + rt->len;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        const char *le = nl ? nl : end;
        const char *trim = le;
        while (trim > p && (trim[-1] == '\r' || trim[-1] == '\n')) trim--;
        size_t llen = (size_t)(trim - p);
        const char *next_p = nl ? nl + 1 : end;
        if (!llen) { p = next_p; continue; }

        char c0 = p[0];
        if (c0 == '"' || (c0 == '@' && llen >= 2 && p[1] == '=')) {
            const char *val_start = p;
            bool cont = p[llen - 1] == '\\';
            if (lazy && cur && !cur->link) {
                if (cur->raw_buf && prev_raw_key != cur) materialize_values(cur);
                if (cur->values.empty() && (!cur->raw_buf || prev_raw_key == cur)) {
                    if (cont) {
                        p = next_p;
                        while (p < end) {
                            const char *nl2 = (const char *)memchr(p, '\n', (size_t)(end - p));
                            const char *le2 = nl2 ? nl2 : end;
                            const char *t2 = le2;
                            while (t2 > p && (t2[-1] == '\r' || t2[-1] == '\n')) t2--;
                            bool more = t2 > p && t2[-1] == '\\';
                            p = nl2 ? nl2 + 1 : end;
                            if (!more) break;
                        }
                    } else {
                        p = next_p;
                    }
                    if (!cur->raw_buf) {
                        raw_text_ref(rt);
                        cur->raw_buf = rt;
                        cur->raw_off = (uint32_t)(val_start - rt->data);
                    }
                    cur->raw_len = (uint32_t)(p - (rt->data + cur->raw_off));
                    prev_raw_key = cur;
                    continue;
                }
            }
            const char *line;
            if (cont) {
                whole.clear();
                whole.append(p, llen - 1);
                p = next_p;
                while (p < end) {
                    const char *nl2 = (const char *)memchr(p, '\n', (size_t)(end - p));
                    const char *le2 = nl2 ? nl2 : end;
                    const char *t2 = le2;
                    while (t2 > p && (t2[-1] == '\r' || t2[-1] == '\n')) t2--;
                    size_t l2 = (size_t)(t2 - p);
                    bool more = l2 && p[l2 - 1] == '\\';
                    whole.append(p, l2 - more);
                    p = nl2 ? nl2 + 1 : end;
                    if (!more) break;
                }
                line = whole.c_str();
            } else {
                whole.assign(p, llen);
                line = whole.c_str();
                p = next_p;
            }
            if (cur) {
                const char *q = line + 1;
                Value v; if (line[0] == '"') v.name = wine ? wine_unescape(&q) : unescape(&q);
                if (*q == '=' && parse_value(q + 1, v)) {
                    u16 l = lower(v.name);
                    cur->values.set(l, std::move(v));
                }
            }
            continue;
        }
        p = next_p;
        if (c0 == '[') {
            prev_raw_key = nullptr;
            const char *rb = trim;
            while (rb > (trim - llen) && rb[-1] != ']') rb--;
            if (rb == trim - llen) continue;
            rb--;
            const char *kp = (trim - llen) + 1;
            /* Fast ASCII path unescape directly onto stack (no std::string/u16 alloc for ~99.9% of keys) */
            char16_t pbuf[256];
            size_t pn = 0;
            bool fast = true;
            for (const char *s = kp; s < rb; s++) {
                char ch = *s;
                if (ch == '\\') {
                    if (s + 1 >= rb) { fast = false; break; }
                    ch = *++s;
                    if (ch != '\\' && ch != '"') { fast = false; break; }
                }
                if ((signed char)ch <= 0 || pn == 256) { fast = false; break; }
                pbuf[pn++] = (char16_t)ch;
            }
            if (fast) {
                cur = key_at_sv({ pbuf, pn });
            } else {
                tmp.assign(kp, (size_t)(rb - kp));
                const char *q = tmp.c_str();
                u16 kpath = path_of(wine ? wine_unescape(&q, '\0') : unescape(&q, '\0'));
                cur = key_at_sv(kpath);
            }
            if (cur) {
                uint64_t wt = 0;
                const char *ts = rb + 1;
                while (ts < trim && (*ts == ' ' || *ts == '\t')) ts++;
                while (ts < trim && *ts >= '0' && *ts <= '9') { wt = wt * 10 + (uint64_t)(*ts - '0'); ts++; }
                cur->write_time = wt;
            }
        } else if ((llen >= 4 && (!memcmp(trim - llen, "#sd=", 4) || !memcmp(trim - llen, "@sd ", 4))) && cur) {
            tmp.assign((trim - llen) + 4, llen - 4);
            bool dyn;
            if (parse_sd(tmp.c_str(), cur->sd, &dyn)) {
                cur->sd_dyn = dyn;
                if (!cur->sd.empty()) {
                    if (live) __atomic_store_n(&tt_reg_checks, true, __ATOMIC_RELEASE);
                    if (saw_sd) *saw_sd = true;
                }
            } else cur->sd.clear();
        } else if (llen >= 8 && !memcmp(trim - llen, "#class=\"", 8) && cur) {
            tmp.assign((trim - llen) + 8, llen - 8);
            const char *q = tmp.c_str();
            cur->cls = wine_unescape(&q);
        } else if (llen == 5 && !memcmp(trim - llen, "#link", 5) && cur && ours) {
            cur->link = true;
            if (cur->raw_len) materialize_values(cur);
            if (live) __atomic_store_n(&have_links, true, __ATOMIC_RELEASE);
            if (saw_link) *saw_link = true;
        } else if (llen >= 7 && !memcmp(trim - llen, "#flags=", 7) && cur && ours) {
            tmp.assign((trim - llen) + 7, llen - 7);
            cur->user_flags = (uint32_t)strtoul(tmp.c_str(), nullptr, 16);
        } else if (llen >= 18 && !memcmp(trim - llen, "TITANIA REGISTRY 1", 18)) {
            rt->ours = ours = true;
            if (llen > 19 && (trim - llen)[18] == ' ') {
                tmp.assign((trim - llen) + 19, llen - 19);
                epoch = strtoull(tmp.c_str(), nullptr, 10);
            }
        } else if (llen >= 15 && !memcmp(trim - llen, "#titania-epoch=", 15)) {
            rt->ours = ours = true;
            rt->wine = wine = false;
            if (!epoch) {
                tmp.assign((trim - llen) + 15, llen - 15);
                epoch = strtoull(tmp.c_str(), nullptr, 10);
            }
        } else if (llen >= 13 && !memcmp(trim - llen, "WINE REGISTRY", 13)) {
            rt->wine = wine = true;
        } else if (wine && llen >= 6 && !memcmp(trim - llen, "#time=", 6) && cur) {
            tmp.assign((trim - llen) + 6, llen - 6);
            cur->write_time = strtoull(tmp.c_str(), nullptr, 16);
        }
    }
    raw_text_unref(rt);
    return epoch;
}
/* the snapshot's epoch (0: no snapshot): its header, or (a file Lutris rewrote without it) the meta line under its first key.
 * Returns 0 or errno (bug: a snapshot that could not be opened had epoch 0, so the log looked old and was replaced by an
 * empty one: every change since the last compaction was gone) */
int file_epoch(int hive, uint64_t *epoch)
{
    *epoch = 0;
    FILE *f = open_read(hive_path(hive));
    if (!f) return errno == ENOENT ? 0 : errno;
    std::string line;
    for (int keys = 0; tt_getline_str(f, line);) {
        if (!line.compare(0, 19, "TITANIA REGISTRY 1 ")) { *epoch = strtoull(line.c_str() + 19, nullptr, 10); break; }
        if (!line.compare(0, 15, "#titania-epoch=")) { *epoch = strtoull(line.c_str() + 15, nullptr, 10); break; }
        if (!line.empty() && line[0] == '[' && ++keys > 1) break;   /* written right after the first key line */
    }
    int err = ferror(f) ? EIO : 0;
    fclose(f);
    return err;
}

/* the same without opening it while it is the file that was read (this process may have no descriptor left) */
int snapshot_epoch(int hive, uint64_t *epoch)
{
    int err = 0;
    FileId id = file_id(hive_path(hive), &err);
    if ((err && err != ENOENT) || !(id == reg.hv[hive].snap)) return file_epoch(hive, epoch);
    *epoch = reg.hv[hive].epoch;
    return 0;
}

/* a log header: "TITANIA REGLOG 1 <epoch> <boot id>" */
bool parse_log_header(const char *s, uint64_t *epoch, bool *this_boot)
{
    if (strncmp(s, "TITANIA REGLOG 1 ", 17)) return false;
    char *e;
    *epoch = strtoull(s + 17, &e, 10);
    while (*e == ' ') e++;
    size_t n = reg.boot_id.size();
    *this_boot = n && !strncmp(e, reg.boot_id.c_str(), n) && (e[n] == '\n' || !e[n]);
    return true;
}
/* the complete lines in buf[0, len) as records (header lines skipped); the bytes consumed */
size_t apply_records(Key *root, char *buf, size_t len, bool live)
{
    size_t done = 0;
    while (done < len) {
        char *nl = (char *)memchr(buf + done, '\n', len - done);
        if (!nl) break;   /* a record still being written: next time */
        *nl = '\0';
        Op op;
        if (parse_op(buf + done, op)) apply(root, op, live);
        *nl = '\n';
        done = (size_t)(nl - buf) + 1;
    }
    return done;
}
std::string read_from(int fd, off_t off, int *err = nullptr)
{
    std::string s;
    struct stat st{};
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > off && (uint64_t)(st.st_size - off) <= SIZE_MAX)
        s.reserve((size_t)(st.st_size - off));
    std::vector<char> b(65536);
    ssize_t n;
    while ((n = pread(fd, b.data(), b.size(), off)) > 0 || (n < 0 && errno == EINTR)) if (n > 0) { s.append(b.data(), (size_t)n); off += n; }
    if (n < 0 && err) *err = errno;
    return s;
}
/* delete the volatile keys of a tree built from a log of an earlier boot */
void prune_volatile(Key *k)
{
    for (auto it = k->children.begin(); it != k->children.end();) {
        if (it->second->vol) { Key *c = it->second; it = k->children.erase(it); destroy_children(c); __atomic_sub_fetch(&k->refs, 1, __ATOMIC_RELAXED); delete c; }
        else { prune_volatile(it->second); ++it; }
    }
}

/* a log file as load_hive reads it: the descriptor and what its header says */
struct LogFile {
    int fd = -1;
    dev_t dev = 0; ino_t ino = 0;
    off_t off = 0;           /* how much of it the tree holds */
    int ro = 0;              /* errno: why it is open for reading only */
    uint64_t epoch = 0;      /* (load_hive: the snapshot's) */
    bool pending = false;    /* it is "<log>.new" */
    bool boot = false;       /* it is of this boot */
    off_t base = 0;          /* where its changes start, after the volatile keys a compaction put there */
};
/* where a log's changes start: after the "#" line */
off_t log_base(const std::string &s) { size_t p = s.find("\n#\n"); return p == s.npos ? 0 : (off_t)p + 3; }
/* the files a compaction made the new ones from: the second line of the new log (an older version skips it as an unknown record) */
struct Before { uint64_t epoch = 0; ino_t log = 0; off_t end = 0; FileId snap; };
/* tells a snapshot that a compaction wrote from one that somebody else put or changed there since */
static_assert(sizeof(FileId) == 32);   /* (no padding, and the same in 32-bit processes) */
uint64_t stamp(const FileId &f) { return tt_fnv1a_64(&f, sizeof f); }
std::string before_text(const Before &b)
{
    char s[256];
    snprintf(s, sizeof s, "#after %llu %llu %lld %llu %llu %lld %lld\n", (unsigned long long)b.epoch, (unsigned long long)b.log, (long long)b.end,
             (unsigned long long)b.snap.dev, (unsigned long long)b.snap.ino, (long long)b.snap.size, (long long)b.snap.mtime);
    return s;
}
bool parse_before(const std::string &log, Before *b)
{
    unsigned long long e, l, d, i; long long n, s, m;
    size_t nl = log.find('\n');
    if (nl == log.npos || sscanf(log.c_str() + nl, "\n#after %llu %llu %lld %llu %llu %lld %lld\n", &e, &l, &n, &d, &i, &s, &m) != 7) return false;
    *b = { e, (ino_t)l, (off_t)n, { (dev_t)d, (ino_t)i, (off_t)s, (int64_t)m } };
    return true;
}
int read_log(const std::string &path, LogFile &l, std::string &s, bool *header, bool *boot)
{
    *header = *boot = false;
    /* titania --check-prefix: read only (a read-only or another user's prefix still has its log applied) */
    l.fd = (int)TEMP_FAILURE_RETRY(open(path.c_str(), (reg.no_seed ? O_RDONLY : O_RDWR | O_APPEND) | O_NONBLOCK | O_CLOEXEC));
    l.ro = l.fd < 0 && (errno == EACCES || errno == EROFS) ? errno : 0;
    if (l.ro) l.fd = (int)TEMP_FAILURE_RETRY(open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    if (l.fd < 0) return errno == ENOENT ? 0 : errno;
    struct stat st;
    int err = fstat(l.fd, &st) ? errno : (!S_ISREG(st.st_mode) ? (S_ISDIR(st.st_mode) ? EISDIR : EINVAL) : 0);
    if (!err) { l.dev = st.st_dev; l.ino = st.st_ino; s = read_from(l.fd, 0, &err); }
    if (err) { close(l.fd); l.fd = -1; return err; }
    *header = s.find('\n') != s.npos && parse_log_header(s.c_str(), &l.epoch, boot);
    l.off = (off_t)s.size();
    return 0;
}
/* 0, or why load_hive would fail, without its work: a hive that could not be read is tried again with every call (bug: each
 * time the whole snapshot was parsed before the log failed, 9 ms) */
int readable(int hive)
{
    uint64_t epoch;
    int err = file_epoch(hive, &epoch);
    for (const char *ext : { "", ".new" }) {
        if (err) break;
        LogFile l;
        std::string s;
        bool header, boot;
        err = read_log(log_path(hive) + ext, l, s, &header, &boot);
        if (l.fd >= 0) close(l.fd);
        if (header && l.epoch == epoch) break;
    }
    return err;
}
/* a hive as the files describe it: the snapshot, then the log's records if the log belongs to it; one that does not was left
 * behind by a compaction that died between its two renames: its records are in the snapshot, and the log that belongs to
 * it is still named "<log>.new" (bug: ignored, and with it the volatile keys and the hives loaded below HKLM). Shared or
 * exclusive hive lock held. Returns 0, or the errno of a file that could not be read: root is not the hive then, and l has
 * no descriptor. */
int load_hive(Key *root, int hive, LogFile &l, bool lazy = false)
{
    l = LogFile();
    int err = 0;
    uint64_t epoch = 0;
    if (FILE *f = open_read(hive_path(hive))) epoch = load_text(root, f, false, nullptr, nullptr, &err, lazy);
    else if (errno != ENOENT) err = errno;
    if (err) return err;
    std::string s;
    bool header, boot;
    if ((err = read_log(log_path(hive), l, s, &header, &boot))) return err;
    if (!header || l.epoch != epoch) {
        LogFile n;
        std::string ns;
        bool nboot;
        if ((err = read_log(log_path(hive) + ".new", n, ns, &header, &nboot))) { if (l.fd >= 0) close(l.fd); l.fd = -1; return err; }
        header = header && n.epoch == epoch;
        if (header) { std::swap(l, n); s.swap(ns); boot = nboot; l.pending = true; }
        if (n.fd >= 0) close(n.fd);
    }
    l.epoch = epoch;
    if (!header) return 0;
    l.boot = boot; l.base = log_base(s);
    size_t head = s.find('\n') + 1;
    l.off = (off_t)(head + apply_records(root, s.data() + head, s.size() - head, false));
    if (!boot && !reg.boot_id.empty()) prune_volatile(root);   /* (an unknown boot id is no other boot) */
    return 0;
}
/* the epoch of a log file, UINT64_MAX: none, or no log; 0 or errno */
int log_epoch(const std::string &path, uint64_t *epoch)
{
    *epoch = UINT64_MAX;
    int fd = tt_open_regular_ro(path.c_str());
    if (fd < 0) return errno == ENOENT ? 0 : errno;
    char head[96] = ""; bool boot;
    ssize_t n = TEMP_FAILURE_RETRY(pread(fd, head, sizeof head - 1, 0));
    int err = n < 0 ? errno : 0;
    close(fd);
    if (n > 0 && !parse_log_header(head, epoch, &boot)) *epoch = UINT64_MAX;
    return err;
}
/* the second rename of a compaction that died before it (exclusive lock held); 0 or errno */
int finish_compaction(int hive)
{
    uint64_t snap, log, next;
    std::string path = log_path(hive);
    if (int e = file_epoch(hive, &snap)) return e;
    if (int e = log_epoch(path, &log)) return e;
    if (log == snap) return 0;
    if (int e = log_epoch(path + ".new", &next)) return e;
    if (next != snap) return 0;
    if (rename((path + ".new").c_str(), path.c_str())) return errno;
    return tt_sync_parent_dir(path.c_str());
}

/* the lock file's descriptor, or -1 with errno: why it could not be opened or made. *none: there is no lock file, and this
 * process cannot make one */
int lock_fd(int hive, bool *none)
{
    Registry::Hive &h = reg.hv[hive];
    /* titania --check-prefix creates nothing: flock works on a read-only descriptor */
    std::string path = hive_path(hive) + ".lock";
    if (h.lock_fd < 0 && !reg.no_seed) {
        int fd = (int)TEMP_FAILURE_RETRY(open(path.c_str(), O_RDWR | O_CREAT | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0644));
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) != 0) { int e = errno; close(fd); errno = e; }
            else if (!S_ISREG(st.st_mode)) { close(fd); errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL; }
            else h.lock_fd = fd;
        }
    }
    if (h.lock_fd < 0 && (reg.no_seed || errno == EACCES || errno == EROFS)) {
        int err = reg.no_seed ? ENOENT : errno;
        h.lock_fd = tt_open_regular_ro(path.c_str());
        *none = h.lock_fd < 0 && errno == ENOENT;
        if (*none) errno = err;   /* (bug: the first one was lost, and with it the reason a change fails) */
    }
    return h.lock_fd;
}
/* How long a call waits for another process's lock. A holder lets go within milliseconds (a compaction: one fsync); one that
 * takes this long is stopped (SIGSTOP, a debugger, a frozen cgroup) and may never go on. Then a read answers with what is in
 * memory and a change fails, never without the lock: it could be lost, or cut the holder's. */
static uint64_t lock_limit()
{
    static const uint64_t ms = [] { const char *h = getenv("TITANIA_TEST_HOOKS"), *w = getenv("TITANIA_TEST_REG_WAIT"); return h && h[0] == '1' && w ? strtoull(w, nullptr, 10) : 30000; }();
    return ms * 10000;
}
/* flock that does not wait; 0 or errno. A file system without flock (some network and FUSE ones): nobody can hold a lock there,
 * so there is none to wait for or to respect, and the hive is saved without it */
static int try_flock(Registry::Hive &h, int fd, int op)
{
    int r;
    do r = flock(fd, op | LOCK_NB); while (r < 0 && errno == EINTR);
    if (!r) { h.flock_works = true; return 0; }
    if (errno == EWOULDBLOCK) h.flock_works = true;
    if (h.flock_works) return errno;   /* (bug: ENOLCK while waiting for a held lock was "no flock here") */
    return errno == ENOLCK || errno == EOPNOTSUPP || errno == ENOSYS || errno == EINVAL ? 0 : errno;
}
/* Who waits for a hive's lock takes the turn: until this time (CLOCK_MONOTONIC, 100 ns; the value also tells whose it is) the
 * others do not try to get the lock, or a program that writes one value after the other had it again before a poll came by (bug:
 * a wait of seconds). It is renewed by polling, so one that is killed holds nobody up */
static const uint64_t TURN = 50000 /* 5 ms */;
static bool others_turn(uint64_t t, uint64_t mine, uint64_t now) { return t != mine && t > now && t - now <= TURN; }
/* flock with a time limit (100 ns), which the call itself has not: polled. 0 or errno */
static int flock_until(int hive, int fd, int op, uint64_t limit)
{
    Registry::Hive &h = reg.hv[hive];
    uint64_t *turn = reg.gen ? &reg.gen[7 + hive] : nullptr, mine = 0;
    /* Called with reg.lock dropped; keep nested nosuspend_enter around tt_ns_blocked++ so any
     * outer lock held by a caller still defers stop in suspend_handler instead of freezing under it. */
    tt_nosuspend_enter();
    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    int err;
    const uint64_t start = tt_monotonic_100ns();
    for (unsigned us = 20;; us = std::min(us * 2, mine ? 100u : 1000u)) {
        uint64_t now = tt_monotonic_100ns(), t = turn ? __atomic_load_n(turn, __ATOMIC_ACQUIRE) : 0;
        /* (after 100 ms the holder is stuck: nobody waits for a turn then) */
        const bool early = limit && now - start < 1000000, wait = early && others_turn(t, mine, now);
        err = wait ? EWOULDBLOCK : try_flock(h, fd, op);
        if (err == EINTR) continue;
        if (err != EWOULDBLOCK) break;
        if (now - start >= limit) { err = ETIMEDOUT; break; }
        if (!early) mine = 0;
        else if (turn && !wait && __atomic_compare_exchange_n(turn, &t, now + TURN, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) mine = now + TURN;
        usleep(us);
    }
    if (mine) __atomic_compare_exchange_n(turn, &mine, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    tt_nosuspend_leave();
    return err;
}
/* lock_err: the lock could not be had. The caller goes on, but writes nothing (flush_pending, save_mounts, compact) and takes
 * nothing over (refresh) */
void hive_lock(int hive, bool exclusive)
{
    Registry::Hive &h = reg.hv[hive];
    const pthread_t self = pthread_self();
    for (;;) {
        bool foreign_ex = h.ex_owner_valid && !pthread_equal(h.ex_owner, self);
        if ((exclusive && h.compacting) || h.flock_busy || foreign_ex) {
            RegDropGuard dg;
            tt_nosuspend_enter();
            pthread_mutex_lock(&h.compact_mu);
            reg_unlock();
            tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            while ((exclusive && h.compacting) || h.flock_busy ||
                   (h.ex_owner_valid && !pthread_equal(h.ex_owner, self))) {
                if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_nosuspend == 2) {
                    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
                    pthread_mutex_unlock(&h.compact_mu);
                    bool drained = tt_stop_due();
                    if (drained) { tt_nosuspend_leave(); tt_nosuspend_enter(); }
                    pthread_mutex_lock(&h.compact_mu);
                    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    if (drained) continue;
                }
                tt_promote_nested_suspend();
                pthread_cond_wait(&h.compact_cv, &h.compact_mu);
            }
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
            pthread_mutex_unlock(&h.compact_mu);
            tt_nosuspend_leave();
            reg_wrlock();
            continue;
        }
        if (h.ex_depth) { if (exclusive) h.ex_depth++; else h.sh_depth++; tt_nosuspend_enter(); return; }
        if (!exclusive && h.sh_depth) { h.sh_depth++; tt_nosuspend_enter(); return; }
        bool none = false;
        int fd = lock_fd(hive, &none), err = fd < 0 ? errno : 0;
        /* no lock file: nobody is writing. A change fails with the reason there can be none: the files could be writable nevertheless */
        if (none && !exclusive) err = 0;
        if (fd >= 0) {
            int op = exclusive ? LOCK_EX : LOCK_SH;
            const uint64_t t = reg.gen ? __atomic_load_n(&reg.gen[7 + hive], __ATOMIC_ACQUIRE) : 0;
            err = t && others_turn(t, 0, tt_monotonic_100ns()) ? EWOULDBLOCK : try_flock(h, fd, op);
            if (err == EBADF) {   /* NFS: no exclusive lock through a read-only descriptor; the file may be writable by now */
                close(fd); h.lock_fd = -1;
                fd = lock_fd(hive, &none);
                err = fd < 0 ? errno : try_flock(h, fd, op);
            }
            if (err == EWOULDBLOCK || err == EINTR) {
                /* Drop reg.lock across blocking cross-process flock so readers and the other hive never stall.
                 * Hold an extra tt_nosuspend_enter() across the whole flock_busy span so tt_nosuspend >= 2
                 * inside flock_until() (deferred stop rather than freezing while holding flock_busy/hv[0]). */
                RegDropGuard dg;
                tt_nosuspend_enter();
                pthread_mutex_lock(&h.compact_mu);
                h.flock_busy = true;
                pthread_mutex_unlock(&h.compact_mu);
                reg_unlock();
                /* once timed out, the next calls do not wait as long again, until somebody has written: then the lock is not stuck any
                 * more (bug: a read at the moment of another program's write missed the newest changes). Nor for ever: the holder may
                 * be gone without a write, and who has the lock now is healthy (a read waits 100 ms then, not to stand still again
                 * and again for one that is still stuck) */
                const uint64_t g = reg.gen ? __atomic_load_n(&reg.gen[hive], __ATOMIC_ACQUIRE) : 0, limit = lock_limit();
                const bool stuck = h.lock_err == ETIMEDOUT && g == h.stuck_gen, old = stuck && tt_monotonic_100ns() - h.stuck_at >= limit;
                h.stuck_gen = g;
                err = flock_until(hive, fd, op, !stuck || (old && exclusive) ? limit : old || exclusive ? 1000000 /* 100 ms */ : 0);
                if (err == ETIMEDOUT && (!stuck || old)) h.stuck_at = tt_monotonic_100ns();
                reg_wrlock();
                pthread_mutex_lock(&h.compact_mu);
                h.flock_busy = false;
                pthread_cond_broadcast(&h.compact_cv);
                pthread_mutex_unlock(&h.compact_mu);
                tt_nosuspend_leave();
            }
        }
        if (err && err != h.lock_err && !none) tt_log("registry: cannot lock %s: %s\n", hive_path(hive).c_str(), strerror(err));
        h.lock_err = err;
        if (exclusive) {
            pthread_mutex_lock(&h.compact_mu);
            h.ex_owner = self;
            h.ex_owner_valid = true;
            pthread_mutex_unlock(&h.compact_mu);
            h.ex_depth++;
        } else {
            h.sh_depth++;
        }
        tt_nosuspend_enter();
        return;
    }
}
void hive_unlock(int hive, bool exclusive)
{
    Registry::Hive &h = reg.hv[hive];
    if (exclusive) h.ex_depth--;
    else h.sh_depth--;
    if (h.ex_depth || h.sh_depth) {
        if (!h.ex_depth && exclusive) {
            pthread_mutex_lock(&h.compact_mu);
            h.ex_owner_valid = false;
            pthread_cond_broadcast(&h.compact_cv);
            pthread_mutex_unlock(&h.compact_mu);
            if (h.lock_fd >= 0 && !h.lock_err) {
                int fd = h.lock_fd, err = 0;
                if (try_flock(h, fd, LOCK_SH)) {
                    RegDropGuard dg;
                    tt_nosuspend_enter();
                    pthread_mutex_lock(&h.compact_mu);
                    h.flock_busy = true;
                    pthread_mutex_unlock(&h.compact_mu);
                    reg_unlock();
                    err = flock_until(hive, fd, LOCK_SH, lock_limit());
                    reg_wrlock();
                    pthread_mutex_lock(&h.compact_mu);
                    h.flock_busy = false;
                    pthread_cond_broadcast(&h.compact_cv);
                    pthread_mutex_unlock(&h.compact_mu);
                    tt_nosuspend_leave();
                }
                h.lock_err = err;
            }
        }
        tt_nosuspend_leave();
        return;
    }
    int fd = h.lock_fd;
    if (fd >= 0) {
        /* Drop reg.lock across flock(LOCK_UN) so concurrent readers never stall on NFS/FUSE;
         * h.flock_busy serializes in-process hive_lock callers until LOCK_UN completes. */
        RegDropGuard dg;
        tt_nosuspend_enter();
        pthread_mutex_lock(&h.compact_mu);
        h.flock_busy = true;
        pthread_mutex_unlock(&h.compact_mu);
        reg_unlock();
        while (flock(fd, LOCK_UN) < 0 && errno == EINTR) {}
        reg_wrlock();
        pthread_mutex_lock(&h.compact_mu);
        h.flock_busy = false;
        if (exclusive) h.ex_owner_valid = false;
        pthread_cond_broadcast(&h.compact_cv);
        pthread_mutex_unlock(&h.compact_mu);
        tt_nosuspend_leave();
    } else if (exclusive) {
        pthread_mutex_lock(&h.compact_mu);
        h.ex_owner_valid = false;
        pthread_cond_broadcast(&h.compact_cv);
        pthread_mutex_unlock(&h.compact_mu);
    }
    tt_nosuspend_leave();
}
/* [0] the futex word bumped with every change, [1] how many watcher threads wait on it */
uint32_t *change_word() { return reg.gen ? (uint32_t *)&reg.gen[2] : nullptr; }
void bump(int hive)
{
    if (!reg.gen) return;
    reg.hv[hive].seen_gen = __atomic_add_fetch(&reg.gen[hive], 1, __ATOMIC_ACQ_REL);
    __atomic_add_fetch(change_word(), 1, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(change_word() + 1, __ATOMIC_ACQUIRE)) syscall(SYS_futex, change_word(), FUTEX_WAKE, INT32_MAX, NULL, NULL, 0);
}

/* make the live tree look like `fresh`, keeping the nodes open handles point at; watchers see the
 * changes. Keys the live tree lacks are taken out of fresh, not copied */
bool same_values(const Key *a, const Key *b)
{
    if (a->raw_len && b->raw_len) {
        if (a->raw_len == b->raw_len && a->raw_buf->wine == b->raw_buf->wine &&
            !memcmp(a->raw_buf->data + a->raw_off, b->raw_buf->data + b->raw_off, a->raw_len))
            return true;
    }
    ensure_values(a);
    ensure_values(b);
    if (a->values.size() != b->values.size()) return false;
    if (a->values.size() <= 1) {
        if (a->values.empty()) return true;
        auto ia = a->values.begin(), ib = b->values.begin();
        return ia->first == ib->first && ia->second.name == ib->second.name && ia->second.type == ib->second.type && ia->second.data == ib->second.data;
    }
    auto oa = in_order(a->values), ob = in_order(b->values);
    for (size_t i = 0; i < oa.size(); i++)
        if (oa[i]->name != ob[i]->name || oa[i]->type != ob[i]->type || oa[i]->data != ob[i]->data) return false;
    return true;
}
/* a new key of fresh as it is, with all below it; every key is told, as a watch may sit on another one with its other half here (HKCR) */
void adopt(Key *k, int hive, uint16_t depth)
{
    k->hive = hive; k->depth = depth;
    k->children.hw_name = k->children.hw_more = 0;
    if (k->link) __atomic_store_n(&have_links, true, __ATOMIC_RELEASE);
    if (!k->sd.empty()) __atomic_store_n(&tt_reg_checks, true, __ATOMIC_RELEASE);
    if (__atomic_load_n(&watches_n, __ATOMIC_ACQUIRE)) {
        DWORD what = 0;
        if (k->raw_len || !k->values.empty()) what |= NOTIFY_LAST_SET;
        if (!k->sd.empty()) what |= NOTIFY_SECURITY;
        if (!k->children.empty()) what |= NOTIFY_NAME;
        if (what) notify(k, what);
    }
    for (auto &c : k->children) adopt(c.second, hive, (uint16_t)(depth + 1));
}
void sync(Key *live, Key *fresh, bool keep_vol = false)   /* keep_vol: live's volatile keys, which fresh cannot know, stay */
{
    if (!same_values(live, fresh)) { drop_raw_values(live); ensure_values(fresh); live->values.assign(fresh->values); notify(live, NOTIFY_LAST_SET); }
    if (fresh->write_time) live->write_time = fresh->write_time;
    live->vol = fresh->vol;
    live->builtin = fresh->builtin;
    live->mounted = fresh->mounted;
    live->cls = fresh->cls;
    live->link = fresh->link;
    live->user_flags = fresh->user_flags;
    if (live->link) __atomic_store_n(&have_links, true, __ATOMIC_RELEASE);
    if (live->sd != fresh->sd || live->sd_dyn != fresh->sd_dyn) { live->sd = fresh->sd; live->sd_dyn = fresh->sd_dyn; notify(live, NOTIFY_SECURITY); }
    if (!live->sd.empty()) __atomic_store_n(&tt_reg_checks, true, __ATOMIC_RELEASE);
    std::vector<u16> gone;
    for (auto &c : live->children) if (!fresh->children.count(c.first) && !(keep_vol && c.second->vol && !c.second->mounted) && !is_builtin_user_hive(c.second)) gone.push_back(c.first);
    for (auto &g : gone) {
        auto it = live->children.find(g);
        if (it == live->children.end()) continue;
        Key *c = it->second; live->children.erase(it); free_tree(c); notify(live, NOTIFY_NAME);
    }
    for (auto c = fresh->children.m.begin(); c != fresh->children.m.end();) {
        auto it = live->children.find(c->first);
        if (it == live->children.end()) {
            Key *k = c->second;
            set_parent(k, live);
            live->children.m.insert(fresh->children.m.extract(c++)); live->children.reset_tracking();
            notify(live, NOTIFY_NAME);
            adopt(k, live->hive, (uint16_t)(live->depth + 1));
            continue;
        }
        it->second->name = c->second->name;
        sync(it->second, c->second, keep_vol);
        ++c;
    }
}
Key *hive_root(int hive) { return hive == 0 ? &reg.machine : reg.current_user; }
/* system.reg's tree as HKLM and HKEY_USERS */
void sync_machine(Key *fresh)
{
    Key none, *priv = walk(fresh, PRIVATE_KEY, false), *users = priv ? child(priv, u"Users", false) : nullptr;
    if (users) { priv->children.erase(u"users"); __atomic_sub_fetch(&priv->refs, 1, __ATOMIC_RELAXED); }
    else users = &none;
    for (Key *own : { reg.current_user, reg.s18_link, reg.user_classes_link })   /* not kept there, whatever a file says */
        if (auto c = users->children.take(lower(own->name))) { destroy_children(*c); __atomic_sub_fetch(&users->refs, 1, __ATOMIC_RELAXED); delete *c; }
    sync(&reg.machine, fresh);
    sync(&reg.users, users);
    destroy_children(users);
    if (users != &none) delete users;
}
void seed_volatile(Key *m);
void seed_volatile_user(Key *u);
void synthesize_classes_builtin(Key *machine_root);
void ensure_classes_builtin_locked();
bool in_machine_classes(const Key *k);
bool path_reaches_machine_classes(Key *p, const char16_t *sub, int view);
void materialize_builtin(Key *k);
void mark_deleted_builtin(Key *k);
void strip_builtin_for_apply(Key *hit);
void undo_from_files(Key *k);

/* follow the log this process has just written (exclusive lock held); 0 or errno */
int open_log(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    if (h.log_fd >= 0) close(h.log_fd);
    h.log_fd = (int)TEMP_FAILURE_RETRY(open(log_path(hive).c_str(), O_RDWR | O_APPEND | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
    struct stat st;
    if (h.log_fd < 0) return errno;
    if (fstat(h.log_fd, &st)) { int e = errno; close(h.log_fd); h.log_fd = -1; return e; }
    if (!S_ISREG(st.st_mode)) { close(h.log_fd); h.log_fd = -1; return S_ISDIR(st.st_mode) ? EISDIR : EINVAL; }
    h.log_dev = st.st_dev; h.log_ino = st.st_ino; h.log_off = st.st_size; h.checked_ino = st.st_ino; h.log_ro = 0;
    return 0;
}
/* the files could not be read: the live tree stays as it is, nothing is written over them, and the next call tries again */
void read_failed(int hive, int err)
{
    Registry::Hive &h = reg.hv[hive];
    if (h.load_err != err) tt_log("registry: cannot read %s: %s\n", hive_path(hive).c_str(), strerror(err));
    h.load_err = err;
    h.seen_gen = ~UINT64_C(0);   /* (no other counter value: every call sees a change to take over) */
}
/* the log size of the next compaction: the snapshot's own size at least, or a large hive is written again and again */
void set_limit(Registry::Hive &h, off_t base) { h.base = base; h.compact_at = base + std::max(COMPACT_AT, h.snap.size); h.big = 0; }
/* one record can be larger than the limit: eight as large as that one have room (up to 32 MB, or 2x a single
 * huge record so writing one large value does not immediately reload & rewrite the whole hive) */
bool full(const Registry::Hive &h)
{
    off_t cap = std::max(32 * COMPACT_AT, h.big <= (std::numeric_limits<off_t>::max() / 2) ? 2 * h.big : h.big);
    off_t want = h.big <= (std::numeric_limits<off_t>::max() / 8) ? 8 * h.big : cap;
    return h.log_off >= std::max(h.compact_at, std::min(want, cap));
}
/* take the files' state as the live tree (another process compacted, or first load) */
void reload(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    Key fresh; fresh.name = hive_root(hive)->name; fresh.hive = hive;
    if (h.log_fd >= 0) close(h.log_fd);
    h.log_fd = -1;
    h.checked_ino = 0;
    int err = 0;
    h.snap = file_id(hive_path(hive), &err);
    LogFile l;
    if (err == ENOENT) err = 0;
    if (!err && h.load_err) err = readable(hive);
    if (!err) err = load_hive(&fresh, hive, l, true);
    if (err) { read_failed(hive, err); destroy_children(&fresh); return; }
    h.load_err = 0;
    h.log_fd = l.fd; h.log_dev = l.dev; h.log_ino = l.ino; h.log_off = l.off; h.log_ro = l.ro; h.log_new = l.pending; h.epoch = l.epoch;
    set_limit(h, l.base);
    bool was = reg.loading;
    reg.loading = true;
    if (hive == 0) {
        seed_volatile(&fresh);
        if (reg.classes_builtin_loaded) synthesize_classes_builtin(&fresh);
    } else seed_volatile_user(&fresh);
    if (hive == 0) sync_machine(&fresh);
    else sync(reg.current_user, &fresh);
    reg.loading = was;
    destroy_children(&fresh);
    if (h.lock_err) read_failed(hive, h.lock_err);   /* read in the middle of a change, maybe: once more with the lock */
}
static bool is_service_host();
/* registry.gen, when it can be opened (tried again with each call until then: the prefix may become writable).
 * take_session_lock: true from registry load/catch_up (REGSP-1 LOCK_SH), false from tt_reg_zone_page() so
 * processes that never load the registry (and service hosts before service_marker) never hold LOCK_SH. */
void map_gen(bool take_session_lock = true)
{
    std::unique_ptr<char[]> path(new (std::nothrow) char[PATH_MAX]);
    if (!path) return;
    if ((size_t)snprintf(path.get(), PATH_MAX, "%s/registry.gen", tt_prefix) >= (size_t)PATH_MAX) {
        if (!reg.gen) reg.gen_shut = true;
        return;
    }
    const bool already = reg.gen != nullptr;
    if (already && (!take_session_lock || reg.gen_fd >= 0 || is_service_host())) return;
    int fd = (int)TEMP_FAILURE_RETRY(open(path.get(), O_RDWR | O_CREAT | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0644));
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) != 0) { int e = errno; close(fd); fd = -1; errno = e; }
        else if (!S_ISREG(st.st_mode)) { close(fd); fd = -1; errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL; }
    }
    /* (a user who may never open it compacts: a log of an earlier boot needs that. Shortcut: killed between the renames he leaves
     * no mark, and what processes with registry.gen write until one without, or a new one, finishes it is lost) */
    if (!already) reg.gen_shut = fd < 0 && errno != EACCES && errno != EPERM;
    if (fd < 0) return;
    auto gen_mmap = [](void *a, size_t n, int p, int f, int mfd, off_t o) -> void * {
#ifdef __x86_64__
        if (::tt_anticheat_eos_game() || (::tt_eac_enabled() && getenv("EAC_LAUNCHERDIR") != nullptr))
            return (void *)syscall(SYS_mmap, a, n, p, f, mfd, o);
#endif
        return mmap(a, n, p, f, mfd, o);
    };
    void *m = (void *)reg.gen;
    if (!already) {
        if (!tt_fd_fill(fd, 4096)) {
            m = MAP_FAILED;
        } else {
            /* H82-DLK-06 #6: map via a separate un-flocked OFD so vma->vm_file never pins
             * reg.gen_fd's flock(LOCK_SH) past exit_files() (mmput_async_fn / delayed_fput). */
            char pbuf[40];
            snprintf(pbuf, sizeof pbuf, "/proc/self/fd/%d", fd);
            int mfd = (int)TEMP_FAILURE_RETRY(open(pbuf, O_RDWR | O_CLOEXEC));
            m = gen_mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd >= 0 ? mfd : fd, 0);
            int map_err = m == MAP_FAILED ? errno : 0;
            if (mfd >= 0) close(mfd);
            if (m == MAP_FAILED) errno = map_err;
        }
    }
    if (m == MAP_FAILED) { close(fd); return; }
    /* REGSP-1: user-session processes hold LOCK_SH on registry.gen once the registry is loaded so exiting
     * processes know whether another registry-using user process is still alive in the prefix (service hosts
     * do not hold it so shell tests and Lutris see compacted hives as soon as the last user process exits). */
    bool locked_sh = false;
    if (take_session_lock && reg.gen_fd < 0 && !is_service_host()) {
        /* Try non-blocking LOCK_SH first; drop reg.lock only if another process holds LOCK_EX (SIB-PH1-LCK-06). */
        if (TEMP_FAILURE_RETRY(flock(fd, LOCK_SH | LOCK_NB)) == 0) {
            locked_sh = true;
        } else if (errno == EWOULDBLOCK) {
            tt_nosuspend_enter();
            RegDropGuard dg;
            reg_unlock();
            locked_sh = (tt_flock_eintr_blocked(fd, LOCK_SH) == 0);
            reg_wrlock();
            tt_nosuspend_leave();
        }
    }
    if (locked_sh && reg.gen_fd < 0) {
        reg.gen_fd = fd;
        fd = -1;
    }
    if (fd >= 0) close(fd);
    if (!already) {
        if (reg.gen) {
            munmap(m, 4096);
        } else {
            __atomic_store_n(&reg.gen, (uint64_t *)m, __ATOMIC_RELEASE);
            if (reg.loaded) { bump(0); bump(1); }   /* this process's changes until now */
            for (auto &h : reg.hv) {
                h.seen_gen = ~UINT64_C(0);   /* what the counters stand for has not been looked at yet */
                h.log_new = true;            /* nor whether a compaction died that left no mark (settle) */
            }
            if (__atomic_load_n(&watches_n, __ATOMIC_ACQUIRE)) start_watcher();
        }
    }
}
/* another process compacted what this one follows (hive lock held): the log it had until then is read to its end through the
 * descriptor that is still open (nobody writes to it any more), then the changes in the new one (bug: the whole hive was parsed
 * again, 4 to 20 ms with every registry call of this process waiting). false: they are not the next files after this process's,
 * or somebody else (Lutris) wrote one of the snapshots: reload */
bool follow(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    if (h.log_fd < 0 || !reg.gen) return false;
    LogFile l;
    std::string s;
    Before b;
    bool header, boot, done = false;
    int err = read_log(log_path(hive), l, s, &header, &boot);
    off_t base = log_base(s);
    FileId snap = file_id(hive_path(hive));
    if (!err && header && boot && base && parse_before(s, &b) && b.epoch == h.epoch && l.epoch == h.epoch + 1 && b.log == h.log_ino && b.snap == h.snap &&
        b.end >= h.log_off && __atomic_load_n(&reg.gen[9 + hive], __ATOMIC_ACQUIRE) == stamp(snap)) {
        std::string rest = read_from(h.log_fd, h.log_off, &err);
        if (!err && h.log_off + (off_t)rest.size() == b.end) {
            bool was = reg.loading;
            reg.loading = true;
            done = apply_records(hive_root(hive), rest.data(), rest.size(), true) == rest.size();
            if (done) l.off = base + (off_t)apply_records(hive_root(hive), s.data() + base, s.size() - (size_t)base, true);
            reg.loading = was;
        }
    }
    if (!done) { if (l.fd >= 0) close(l.fd); return false; }
    close(h.log_fd);
    h.log_fd = l.fd; h.log_dev = l.dev; h.log_ino = l.ino; h.log_off = l.off; h.log_ro = l.ro; h.log_new = false; h.checked_ino = 0;
    h.snap = snap; h.epoch = l.epoch;
    set_limit(h, base);
    return true;
}
/* apply what other processes logged since we last looked (hive lock held) */
void catch_up(int hive, bool force = false)
{
    Registry::Hive &h = reg.hv[hive];
    if (!reg.gen && !reg.no_seed) map_gen(true);
    if (h.load_err) { reload(hive); return; }
    /* nobody logged anything since we last caught up (every append and compaction bumps the counter) */
    if (!force && reg.gen && h.log_fd >= 0 && __atomic_load_n(&reg.gen[hive], __ATOMIC_ACQUIRE) == h.seen_gen) return;
    struct stat st;
    if (stat(log_path(hive).c_str(), &st)) {
        if (errno != ENOENT) read_failed(hive, errno);
        else if (h.log_fd >= 0) reload(hive);
        return;
    }
    if (h.log_fd < 0 || st.st_ino != h.log_ino || st.st_dev != h.log_dev || st.st_size < h.log_off) { if (!follow(hive)) reload(hive); return; }
    if (st.st_size == h.log_off) return;
    int err = 0;
    std::string s = read_from(h.log_fd, h.log_off, &err);
    if (err) { read_failed(hive, err); return; }   /* (bug: taken for a record cut short, which settle cuts off) */
    bool was = reg.loading;
    reg.loading = true;
    h.log_off += (off_t)apply_records(hive_root(hive), s.data(), s.size(), true);
    reg.loading = was;
}
/* another process compacts, with the hive's lock (it reads all, writes and syncs: 10 to 500 ms). The log has every change until
 * then and nobody writes to it meanwhile: a read takes the changes from there and does not wait */
bool read_beside(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    if (!reg.gen || h.load_err || h.log_fd < 0) return false;
    const uint64_t c = __atomic_load_n(&reg.gen[5 + hive], __ATOMIC_ACQUIRE), g = __atomic_load_n(&reg.gen[hive], __ATOMIC_ACQUIRE);
    struct stat st;
    if (!(c & 1) || stat(log_path(hive).c_str(), &st) || st.st_ino != h.log_ino || st.st_dev != h.log_dev) return false;
    int err = 0;
    std::string s = read_from(h.log_fd, h.log_off, &err);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (err || h.log_off + (off_t)s.size() != st.st_size || __atomic_load_n(&reg.gen[5 + hive], __ATOMIC_ACQUIRE) != c) return false;
    bool was = reg.loading;
    reg.loading = true;
    h.log_off += (off_t)apply_records(hive_root(hive), s.data(), s.size(), true);
    reg.loading = was;
    h.seen_gen = g;
    refresh_private_hives(hive);
    return true;
}
/* another process changed a hive: apply its changes. One atomic load when nothing changed. */
void refresh(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    if (reg.gen && __atomic_load_n(&reg.gen[hive], __ATOMIC_ACQUIRE) == h.seen_gen) return;
    if (h.ex_depth || h.compacting) return;   /* a write/compaction caught up when it started, and nobody else writes now */
    if (read_beside(hive)) return;
    hive_lock(hive, false);
    if (!h.lock_err) {
        uint64_t g = reg.gen ? __atomic_load_n(&reg.gen[hive], __ATOMIC_ACQUIRE) : 0;
        catch_up(hive);
        if (reg.gen && !h.load_err) h.seen_gen = g;
        refresh_private_hives(hive);
    }
    hive_unlock(hive, false);
}
void refresh_all();
int ensure_log(int hive);

/* the start of a write (exclusive lock held): the live tree becomes what the files hold, also when a process was killed before
 * it could tell the others (bump): between appending its records and the counter, in the middle of a record, or in a compaction
 * between the new snapshot and its log (bug: the others went on appending to the old log, which no new process reads) */
void settle(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    catch_up(hive);
    /* (left by a compaction that was killed: read_beside must not take this write for one) */
    if (reg.gen && (__atomic_load_n(&reg.gen[5 + hive], __ATOMIC_RELAXED) & 1)) __atomic_add_fetch(&reg.gen[5 + hive], 1, __ATOMIC_SEQ_CST);
    /* (the mark spares every write a stat of the snapshot; it goes when the log is one that new processes read) */
    if ((!reg.gen || h.log_new || __atomic_load_n(&reg.gen[3 + hive], __ATOMIC_ACQUIRE)) && !h.load_err && !reg.no_seed) {
        int err = finish_compaction(hive);
        if (err) { read_failed(hive, err); return; }
        FileId snap = file_id(hive_path(hive), &err);
        if ((err && err != ENOENT) || !(snap == h.snap)) reload(hive);
        h.checked_ino = 0;
        if (!h.load_err && !ensure_log(hive)) {
            h.log_new = false;
            if (reg.gen) __atomic_store_n(&reg.gen[3 + hive], 0, __ATOMIC_RELEASE);
        }
    }
    struct stat st;
    if (h.log_ro && !h.load_err) {   /* the log was read-only when it was opened: is it still? (bug: the answer of then was kept) */
        int fd = (int)TEMP_FAILURE_RETRY(open(log_path(hive).c_str(), O_RDWR | O_APPEND | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
        if (fd < 0) h.log_ro = errno;
        else if (!fstat(fd, &st) && st.st_ino == h.log_ino && st.st_dev == h.log_dev) { close(h.log_fd); h.log_fd = fd; h.log_ro = 0; }
        else close(fd);
    }
    for (bool again = false;; again = true) {
        if (h.load_err || h.log_fd < 0) return;
        if (fstat(h.log_fd, &st)) { read_failed(hive, errno); return; }
        if (st.st_nlink && st.st_size == h.log_off) return;
        if (again) break;
        catch_up(hive, true);
    }
    /* a record cut short goes: ended by the next writer it would be one with a shorter name or value (bug) */
    if (st.st_size > h.log_off && !h.log_ro && TEMP_FAILURE_RETRY(ftruncate(h.log_fd, h.log_off))) read_failed(hive, errno);
}
/* the log file for writing (exclusive lock held, settled): a new one when there is none or the one there
 * belongs to an older snapshot; one of an earlier boot is compacted first (its volatile keys go). 0 or errno */
bool compact(int hive);
int ensure_log(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    uint64_t epoch;
    if (h.log_fd >= 0) {
        char head[96] = ""; uint64_t le = 0; bool boot = false;
        ssize_t n = TEMP_FAILURE_RETRY(pread(h.log_fd, head, sizeof head - 1, 0));
        if (n < 0) return errno;
        head[n] = 0;
        bool ok = n > 0 && parse_log_header(head, &le, &boot), boot_ok = boot || reg.boot_id.empty();
        if (h.log_ino == h.checked_ino && ok && boot_ok) return 0;
        if (int e = snapshot_epoch(hive, &epoch)) return e;
        if (ok && le == epoch) {
            if (boot_ok || compact(hive)) h.checked_ino = h.log_ino;   /* not compacted: tried again */
            return h.log_fd >= 0 ? 0 : EIO;
        }
    } else if (int e = snapshot_epoch(hive, &epoch)) return e;
    std::string body = std::string("TITANIA REGLOG 1 ") + std::to_string(epoch) + " " + reg.boot_id + "\n#\n";
    if (!tt_write_file_atomic(log_path(hive).c_str(), body.data(), body.size(), 0644, true)) return errno;
    if (int e = open_log(hive)) return e;
    bump(hive);
    return 0;
}
/* what a registry call returns when its change could not be saved: 112 is recorded (Windows 11 26100, RegSetValueEx and
 * RegSaveKeyEx on a full volume), the others are inferred */
LONG save_error(int e)
{
    switch (e) {
    case ENOSPC: case EDQUOT: case EFBIG: return 112 /* ERROR_DISK_FULL */;
    case ENOMEM: return ERROR_NOT_ENOUGH_MEMORY;
    case EROFS: return 19 /* ERROR_WRITE_PROTECT */;
    case EACCES: case EPERM: case EBADF /* a lock file this user may only read (NFS) */: return ERROR_ACCESS_DENIED;
    default: return 1016 /* ERROR_REGISTRY_IO_FAILED */;
    }
}
static bool schedule_compact(int hive);
/* write the records of a change to the log and the hives it changed to their files (exclusive lock held, settled): all of
 * it or, with the error, nothing. The records of a failed change are dropped, never kept for a later try: by then they
 * could undo what another process wrote. */
LONG flush_pending(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    std::string recs; recs.swap(h.pending);
    std::vector<Registry::Hive::PendingSet> sets; sets.swap(h.pending_sets);
    const bool folds = std::exchange(h.pending_folds, false);
    off_t at = -1;
    off_t total_written = 0;
    int err = 0;
    if (!recs.empty() || !sets.empty()) {
        err = h.lock_err ? h.lock_err : h.load_err ? h.load_err : ensure_log(hive);
        if (!err) err = h.log_ro;
        if (!err) {
            at = h.log_off;
            const int fd = h.log_fd;
            /* Drop reg.lock across blocking disk writes so concurrent readers never stall;
             * h.ex_owner + flock(LOCK_EX) serialize writers and protect h.log_fd and pending_sets. */
            tt_nosuspend_enter();
            RegDropGuard dg;
            reg_unlock();
            if (!recs.empty()) {
                if (!tt_write_all_fd(fd, recs.data(), recs.size())) err = errno;
                else total_written += (off_t)recs.size();
            }
            for (const auto &ps : sets) {
                if (err) break;
                char head[48];
                snprintf(head, sizeof head, "S %llu \"", (unsigned long long)ps.time);
                std::string pre = head + escape(ps.path) + "\" \"" + escape(ps.val->name) + "\"=";
                if (!tt_write_all_fd(fd, pre.data(), pre.size())) { err = errno; break; }
                total_written += (off_t)pre.size();
                int werr = 0;
                bool wok = write_value_text_chunked(*ps.val, false, [&](const char *p, size_t n) {
                    if (!tt_write_all_fd(fd, p, n)) { werr = errno ? errno : EIO; return false; }
                    total_written += (off_t)n;
                    return true;
                });
                if (!wok) { err = werr ? werr : ENOMEM; break; }
                if (!tt_write_all_fd(fd, "\n", 1)) { err = errno; break; }
                total_written += 1;
            }
            if (err && at >= 0) {
                if (TEMP_FAILURE_RETRY(ftruncate(fd, at)))
                    tt_log("registry: cannot cut %s: %s\n", log_path(hive).c_str(), strerror(errno));
                at = -1;
            }
            reg_wrlock();
            tt_nosuspend_leave();
        }
    }
    bool saved = false;
    if (!err) err = save_mounts(&saved);
    if (err) {
        /* no other process has seen the records: they wait for the lock */
        if (at >= 0 && TEMP_FAILURE_RETRY(ftruncate(h.log_fd, at))) tt_log("registry: cannot cut %s: %s\n", log_path(hive).c_str(), strerror(errno));
        for (auto &m : mounts) m.dirty = false;
        tt_log("registry: a change was not saved (%s): %s\n", log_path(hive).c_str(), strerror(err));
        return save_error(err);
    }
    if (at < 0) { if (saved) bump(hive); return ERROR_SUCCESS; }
    h.log_off = at + total_written;
    h.logged = true; h.wrote |= folds; h.wrote_dev = h.log_dev; h.wrote_ino = h.log_ino;
    bump(hive);
    h.big = std::max(h.big, total_written);
    /* Offload compaction to background thread so callers never hitch on reload + 3x fsync;
     * a compaction that fails loses nothing, tried again when the log has grown as much again. */
    if (full(h) && !schedule_compact(hive) && !compact(hive)) h.compact_at = h.log_off + COMPACT_AT;
    return ERROR_SUCCESS;
}

/* a registry write: exclusive hive lock, other processes' changes applied first; the change's log
 * records are appended by commit(). When that fails the program's call fails, and the caller takes the change back in
 * memory; Titania's own writes (defaults) leave it to the destructor and stay in memory for this process. */
struct Txn {
    int hive;
    bool done = false;
    explicit Txn(int h) : hive(h)
    {
        hive_lock(h, true);
        if (reg.hv[h].ex_depth != 1 || reg.hv[h].lock_err) return;
        settle(h);
        refresh_private_hives(h);
    }
    LONG commit() { done = true; return reg.hv[hive].ex_depth == 1 ? flush_pending(hive) : ERROR_SUCCESS; }
    ~Txn()
    {
        if (!done) commit();
        hive_unlock(hive, true);
    }
    Txn(const Txn &) = delete;
    Txn &operator=(const Txn &) = delete;
};
void append_now(int hive, const std::string &rec, bool folds) { Txn t(hive); reg.hv[hive].pending += rec; reg.hv[hive].pending_folds |= folds; }

/* the records that recreate a tree's volatile keys (a new log after compaction) */
void volatile_records(Key *k, const u16 &path, std::string &out)
{
    for (auto &c : k->children) {
        u16 p = path.empty() ? c.second->name : path + u"\\" + c.second->name;
        if (c.second->vol) {
            Op op; op.kind = OP_CREATE; op.vol = true; op.mounted = c.second->mounted; op.path = p; op.time = c.second->write_time;
            out += op_text(op);
            if (!c.second->cls.empty()) { Op a; a.kind = OP_CLASS; a.path = p; a.time = op.time; a.val.name = c.second->cls; out += op_text(a); }
            if (c.second->link) { Op a; a.kind = OP_LINK; a.path = p; a.time = op.time; out += op_text(a); }
            if (!c.second->sd.empty()) { Op a; a.kind = OP_SD; a.path = p; a.time = op.time; a.val.data = c.second->sd; a.val.type = c.second->sd_dyn; out += op_text(a); }
            if (c.second->user_flags) { Op a; a.kind = OP_FLAGS; a.path = p; a.time = op.time; a.val.type = c.second->user_flags; out += op_text(a); }
            for (const Value *v : in_order(c.second->values)) { Op s; s.kind = OP_SET; s.path = p; s.val = *v; s.time = c.second->write_time; out += op_text(s); }
        }
        volatile_records(c.second, p, out);
    }
}
/* rewrite the snapshot with everything in it and start a new log (exclusive lock held); false: the files are as before */
bool compact(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    if (h.lock_err || h.load_err) return false;
    if (!reg.gen && reg.gen_shut) return false;   /* dying between the renames it could leave no mark for those that have registry.gen */
    if (h.log_ro && access(tt_prefix, W_OK)) return false;   /* (each refused change would try) */
    u16 root_name = hive_root(hive)->name;
    std::string path = hive_path(hive);
    std::string lpath = log_path(hive);
    std::string boot_id = reg.boot_id;
    /* Drop reg.lock across load_hive + serialization + blocking write+fsync+rename so concurrent readers
     * (and writers to the other hive) never stall; h.compacting + h.ex_owner serialize in-process writers
     * while flock(LOCK_EX) holds cross-process exclusion. Extra tt_nosuspend_enter prevents SuspendThread
     * from parking while h.compacting is true. */
    tt_nosuspend_enter();
    RegDropGuard dg;
    pthread_mutex_lock(&h.compact_mu);
    h.compacting = true;
    pthread_mutex_unlock(&h.compact_mu);
    reg_unlock();
    const uint64_t number = reg.gen ? (__atomic_load_n(&reg.gen[5 + hive], __ATOMIC_RELAXED) | 1) + 2 : 0;
    if (number) __atomic_store_n(&reg.gen[5 + hive], number, __ATOMIC_SEQ_CST);

    Key fresh; fresh.name = root_name; fresh.hive = hive;
    LogFile l;
    const FileId snap = file_id(path);
    int err = load_hive(&fresh, hive, l);
    if (l.fd >= 0) close(l.fd);
    uint64_t epoch = l.epoch + 1;
    char *sbuf = nullptr;
    size_t slen = 0;
    FILE *f = err ? nullptr : open_memstream(&sbuf, &slen);
    bool ok = f != nullptr;
    if (f) {
        /* "#arch=": Wine's line, which Lutris reads (cabinstall: where a cab's DLLs go) and keeps when it rewrites
         * user.reg; a Titania prefix is always Wine's win64 layout (system32 64-bit, SysWOW64 32-bit) */
        fprintf(f, "TITANIA REGISTRY 1 %llu\n\n#arch=win64\n", (unsigned long long)epoch);
        ok = write_key(f, &fresh, u16(), false, epoch) && !ferror(f) && !fflush(f);
        ok = !fclose(f) && ok;
    }
    /* the new log: this epoch, and the volatile keys */
    std::string body;
    if (ok) {
        body = std::string("TITANIA REGLOG 1 ") + std::to_string(epoch) + " " + boot_id + "\n";
        if (l.boot && file_id(path) == snap) body += before_text({ l.epoch, l.ino, l.off, snap });
        volatile_records(&fresh, u16(), body);
        body += "#\n";   /* changes start after this line */
    }
    destroy_children(&fresh);
    /* the new log is written before the snapshot is replaced, so that only renames are left then: they need no space */
    std::string next = lpath + ".new";
    FileId new_snap;
    if (ok) {
        if (reg.gen) __atomic_store_n(&reg.gen[3 + hive], 1, __ATOMIC_RELEASE);
        ok = tt_write_file_atomic(next.c_str(), body.data(), body.size(), 0644, true) && tt_write_file_atomic(path.c_str(), sbuf, slen, 0644, true);
        /* Capture the snapshot's FileId right after its rename, before log rename / reg_wrlock, so an
         * external rewrite (e.g. Lutris) in between is never stamped as our own compaction (REGSP-7). */
        if (ok) new_snap = file_id(path);
        else { err = errno; unlink(next.c_str()); }
    }
    int log_err = ok && rename(next.c_str(), lpath.c_str()) ? errno : 0;
    if (ok && !log_err) log_err = tt_sync_parent_dir(lpath.c_str());
    free(sbuf);
    if (number) __atomic_store_n(&reg.gen[5 + hive], number + 1, __ATOMIC_SEQ_CST);

    reg_wrlock();
    pthread_mutex_lock(&h.compact_mu);
    h.compacting = false;
    pthread_cond_broadcast(&h.compact_cv);
    pthread_mutex_unlock(&h.compact_mu);
    tt_nosuspend_leave();

    if (!ok) { tt_log("registry: cannot write %s: %s\n", path.c_str(), strerror(err ? err : ENOMEM)); return false; }
    if (!log_err && reg.gen) __atomic_store_n(&reg.gen[3 + hive], 0, __ATOMIC_RELEASE);
    h.snap = new_snap; h.epoch = epoch;
    if (reg.gen) __atomic_store_n(&reg.gen[9 + hive], stamp(h.snap), __ATOMIC_RELEASE);
    if (!log_err) log_err = open_log(hive);
    set_limit(h, (off_t)body.size());   /* (a loaded hive's keys may fill more than COMPACT_AT) */
    h.wrote = h.logged = false;
    bump(hive);
    if (log_err) read_failed(hive, log_err);   /* the next write finishes it (settle) */
    return true;
}

/* Dedicated background compactor thread (PH1-ION-01): runs compact(hive) off game/caller threads. */
extern "C" volatile int tt_process_exiting;
struct RegBgCompact {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    pthread_cond_t done_cv = PTHREAD_COND_INITIALIZER;
    bool started = false;
    bool stop = false;
    uint32_t busy_mask = 0;    /* bit h set while bg_compact_main is compacting hive h */
    bool want[2] = {};
    uint32_t queued[2] = {};   /* atomic fast-path gate mirroring want[h] */
} reg_bg;

static void bg_compact_atfork_child()
{
    reg_bg.mu = PTHREAD_MUTEX_INITIALIZER;
    reg_bg.cv = PTHREAD_COND_INITIALIZER;
    reg_bg.done_cv = PTHREAD_COND_INITIALIZER;
    reg_bg.started = false;
    reg_bg.stop = false;
    reg_bg.busy_mask = 0;
    reg_bg.want[0] = reg_bg.want[1] = false;
    __atomic_store_n(&reg_bg.queued[0], 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&reg_bg.queued[1], 0u, __ATOMIC_RELEASE);
}

static void *bg_compact_main(void *)
{
    pthread_mutex_lock(&reg_bg.mu);
    for (;;) {
        if (reg_bg.stop || __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) break;
        int h = reg_bg.want[0] ? 0 : reg_bg.want[1] ? 1 : -1;
        if (h < 0) {
            pthread_cond_wait(&reg_bg.cv, &reg_bg.mu);
            continue;
        }
        reg_bg.want[h] = false;
        __atomic_store_n(&reg_bg.queued[h], 0u, __ATOMIC_RELEASE);
        reg_bg.busy_mask |= (1u << h);
        pthread_mutex_unlock(&reg_bg.mu);
        {
            RegLock l;
            Txn t(h);
            if (!__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) && full(reg.hv[h]) && !compact(h))
                reg.hv[h].compact_at = reg.hv[h].log_off + COMPACT_AT;
        }
        pthread_mutex_lock(&reg_bg.mu);
        reg_bg.busy_mask &= ~(1u << h);
        if (!reg_bg.busy_mask) pthread_cond_broadcast(&reg_bg.done_cv);
    }
    reg_bg.started = false;
    pthread_cond_broadcast(&reg_bg.done_cv);
    pthread_mutex_unlock(&reg_bg.mu);
    return nullptr;
}

static bool schedule_compact(int hive)
{
    if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) return false;
    if (__atomic_load_n(&reg_bg.queued[hive], __ATOMIC_ACQUIRE)) return true;
    static pthread_once_t bg_fork_once = PTHREAD_ONCE_INIT;
    pthread_once(&bg_fork_once, [] { pthread_atfork(nullptr, nullptr, bg_compact_atfork_child); });
    pthread_mutex_lock(&reg_bg.mu);
    if (reg_bg.stop || __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) {
        pthread_mutex_unlock(&reg_bg.mu);
        return false;
    }
    if (!reg_bg.started) {
        pthread_attr_t a; pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&a, 512 << 10);
        sigset_t all, prev;
        sigfillset(&all);
        sigdelset(&all, SIGSEGV);
        sigdelset(&all, SIGBUS);
        sigdelset(&all, SIGFPE);
        sigdelset(&all, SIGILL);
        sigdelset(&all, SIGABRT);
        pthread_sigmask(SIG_SETMASK, &all, &prev);
        pthread_t thr;
        bool ok = pthread_create(&thr, &a, bg_compact_main, nullptr) == 0;
        pthread_sigmask(SIG_SETMASK, &prev, nullptr);
        pthread_attr_destroy(&a);
        if (!ok) { pthread_mutex_unlock(&reg_bg.mu); return false; }
        reg_bg.started = true;
    }
    reg_bg.want[hive] = true;
    __atomic_store_n(&reg_bg.queued[hive], 1u, __ATOMIC_RELEASE);
    pthread_cond_signal(&reg_bg.cv);
    pthread_mutex_unlock(&reg_bg.mu);
    return true;
}

static uint32_t stop_bg_compact()
{
    struct timespec dl = {};
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_sec += 1;
    pthread_mutex_lock(&reg_bg.mu);
    reg_bg.stop = true;
    reg_bg.want[0] = reg_bg.want[1] = false;
    __atomic_store_n(&reg_bg.queued[0], 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&reg_bg.queued[1], 0u, __ATOMIC_RELEASE);
    pthread_cond_broadcast(&reg_bg.cv);
    while (reg_bg.busy_mask != 0) {
        if (pthread_cond_clockwait(&reg_bg.done_cv, &reg_bg.mu, CLOCK_MONOTONIC, &dl) == ETIMEDOUT)
            break;
    }
    uint32_t still_busy = reg_bg.busy_mask;
    pthread_mutex_unlock(&reg_bg.mu);
    return still_busy;
}

/* ------------------------------------------------------------------ defaults */

void set_sz(Key *k, const char16_t *name, const std::string &val, DWORD type = REG_SZ)
{
    ensure_values(k);
    u16 s = utf16(val);
    Value v; v.name = name; v.type = type;
    v.data.assign((const uint8_t *)s.c_str(), (const uint8_t *)(s.c_str() + s.size() + 1));
    record(OP_SET, k, &v);
    k->values.set(lower(name), std::move(v));
}
void set_dword(Key *k, const char16_t *name, uint32_t d)
{
    ensure_values(k);
    Value v; v.name = name; v.type = REG_DWORD; v.data.assign((uint8_t *)&d, (uint8_t *)&d + 4);
    record(OP_SET, k, &v);
    k->values.set(lower(name), std::move(v));
}
void set_qword(Key *k, const char16_t *name, uint64_t q)
{
    ensure_values(k);
    Value v; v.name = name; v.type = 11 /* REG_QWORD */; v.data.assign((uint8_t *)&q, (uint8_t *)&q + 8);
    record(OP_SET, k, &v);
    k->values.set(lower(name), std::move(v));
}
void set_binary(Key *k, const char16_t *name, const void *data, size_t n)
{
    ensure_values(k);
    Value v; v.name = name; v.type = 3 /* REG_BINARY */; v.data.assign((const uint8_t *)data, (const uint8_t *)data + n);
    record(OP_SET, k, &v);
    k->values.set(lower(name), std::move(v));
}
bool has(Key *k, const char16_t *name) { ensure_values(k); LowerBuf l(name); return k->values.count(l.sv) != 0; }
bool get_dword(Key *k, const char16_t *name, uint32_t *out)
{
    ensure_values(k);
    LowerBuf l(name);
    auto it = k->values.find(l.sv);
    if (it == k->values.end() || it->second.type != REG_DWORD || it->second.data.size() != 4) return false;
    memcpy(out, it->second.data.data(), 4);
    return true;
}
/* a string value as UTF-8; false when missing or not REG_SZ/REG_EXPAND_SZ */
bool get_sz(Key *k, const char16_t *name, std::string *out, DWORD *type = nullptr)
{
    ensure_values(k);
    LowerBuf l(name);
    auto it = k->values.find(l.sv);
    if (it == k->values.end() || (it->second.type != REG_SZ && it->second.type != REG_EXPAND_SZ)) return false;
    const std::vector<uint8_t> &d = it->second.data;
    size_t n = d.size() / 2;
    const char16_t *s = (const char16_t *)d.data();
    while (n && !s[n - 1]) n--;
    char *u = tt_w2u((const WCHAR *)s, (int)n);
    *out = u ? u : "";
    free(u);
    if (type) *type = it->second.type;
    return true;
}

/* ...\Explorer\User Shell Folders (REG_EXPAND_SZ, what the shell resolves; a user may redirect a
 * folder there) and ...\Explorer\Shell Folders (REG_SZ, the resolved paths: a cache the shell keeps
 * up to date for old programs and installers that read it directly), as a fresh Windows 10 profile
 * has them. shell32's SHGetFolderPath/SHGetKnownFolderPath resolve through User Shell Folders
 * (misc.cpp), so the two always agree. */
const char *const user_shell_folders[][2] = {
    { "AppData", "%USERPROFILE%\\AppData\\Roaming" },
    { "Cache", "%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows\\INetCache" },
    { "Cookies", "%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows\\INetCookies" },
    { "Desktop", "%USERPROFILE%\\Desktop" },
    { "Favorites", "%USERPROFILE%\\Favorites" },
    { "History", "%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows\\History" },
    { "Local AppData", "%USERPROFILE%\\AppData\\Local" },
    { "My Music", "%USERPROFILE%\\Music" },
    { "My Pictures", "%USERPROFILE%\\Pictures" },
    { "My Video", "%USERPROFILE%\\Videos" },
    { "NetHood", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Network Shortcuts" },
    { "Personal", "%USERPROFILE%\\Documents" },
    { "PrintHood", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Printer Shortcuts" },
    { "Programs", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs" },
    { "Recent", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Recent" },
    { "SendTo", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\SendTo" },
    { "Start Menu", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu" },
    { "Startup", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" },
    { "Templates", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Templates" },
    { "Administrative Tools", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools" },
    { "CD Burning", "%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows\\Burn\\Burn" },
    { "{374DE290-123F-4565-9164-39C4925E467B}", "%USERPROFILE%\\Downloads" },
    { "{4C5C32FF-BB9D-43b0-B5B4-2D72E54EAAA4}", "%USERPROFILE%\\Saved Games" },
    { "{56784854-C6CB-462B-8169-88E350ACB882}", "%USERPROFILE%\\Contacts" },
    { "{BFB9D5E0-C6A9-404C-B2B2-AE6DB6AF4968}", "%USERPROFILE%\\Links" },
    { "{7D1D3A04-DEBB-4115-95CF-2F29DA2920DA}", "%USERPROFILE%\\Searches" },
};
const char *const common_shell_folders[][2] = {
    { "Common AppData", "%ProgramData%" },
    { "Common Desktop", "%PUBLIC%\\Desktop" },
    { "Common Documents", "%PUBLIC%\\Documents" },
    { "Common Programs", "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs" },
    { "Common Start Menu", "%ProgramData%\\Microsoft\\Windows\\Start Menu" },
    { "Common Startup", "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" },
    { "Common Templates", "%ProgramData%\\Microsoft\\Windows\\Templates" },
    { "Common Administrative Tools", "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools" },
    { "CommonMusic", "%PUBLIC%\\Music" },
    { "CommonPictures", "%PUBLIC%\\Pictures" },
    { "CommonVideo", "%PUBLIC%\\Videos" },
    { "OEM Links", "%ProgramData%\\OEM Links" },
};
/* %VAR% in a folder path: the profile variables from the user name (the registry may load before the
 * environment is set up; process.cpp sets the same values), the rest from the environment */
std::string expand_folder(const std::string &s, const std::string &profile)
{
    std::string r;
    for (size_t i = 0; i < s.size();) {
        size_t e = s[i] == '%' ? s.find('%', i + 1) : std::string::npos;
        if (e == std::string::npos) { r += s[i++]; continue; }
        std::string var = s.substr(i + 1, e - i - 1), val;
        auto is = [&](const char *n) { return !strcasecmp(var.c_str(), n); };
        if (is("USERPROFILE")) val = profile;
        else if (is("APPDATA")) val = profile + "\\AppData\\Roaming";
        else if (is("LOCALAPPDATA")) val = profile + "\\AppData\\Local";
        else if (is("PUBLIC")) val = "C:\\users\\Public";
        else if (is("ProgramData") || is("ALLUSERSPROFILE")) val = "C:\\ProgramData";
        else if (is("SystemRoot") || is("windir")) val = "C:\\windows";
        else if (is("SystemDrive")) val = "C:";
        else if (char *v = tt_env_get(var.c_str())) { val = v; free(v); }
        else { r += s.substr(i, e - i + 1); i = e + 1; continue; }   /* unknown: kept, as ExpandEnvironmentStrings does */
        r += val;
        i = e + 1;
    }
    return r;
}
/* below root's "<software>\Microsoft\Windows\CurrentVersion\Explorer" (software "": root is Software\Wow6432Node) */
void seed_shell_folders(Key *root, const char *const (*defs)[2], size_t n, bool user_folders, const std::string &profile, const char16_t *software = u"Software\\")
{
    Key *usf = walk(root, (u16(software) + u"Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders").c_str(), true);
    Key *sf = walk(root, (u16(software) + u"Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders").c_str(), true);
    for (size_t i = 0; i < n; i++) {
        u16 name = utf16(defs[i][0]);
        std::string unexpanded;
        if (!get_sz(usf, name.c_str(), &unexpanded)) { unexpanded = defs[i][1]; set_sz(usf, name.c_str(), unexpanded, REG_EXPAND_SZ); }
        /* the cache follows User Shell Folders (a redirected folder, a renamed user), written only when it changed */
        std::string want = expand_folder(unexpanded, profile), have;
        if (!get_sz(sf, name.c_str(), &have) || have != want) set_sz(sf, name.c_str(), want);
    }
    if (user_folders && !has(sf, u"!Do not use this registry key"))
        set_sz(sf, u"!Do not use this registry key", "Use the SHGetFolderPath or SHGetKnownFolderPath function instead");
}

bool value_is(const Key *k, const u16 &lname, DWORD type, const void *data, size_t n)
{
    ensure_values(k);
    auto it = k->values.find(lname);
    return it != k->values.end() && it->second.type == type && it->second.data.size() == n && !memcmp(it->second.data.data(), data, n);
}
/* a value set only when its type or data differ (a start that changes nothing writes nothing) */
void put_value(Key *k, const char16_t *name, DWORD type, const void *data, size_t n)
{
    ensure_values(k);
    if (value_is(k, lower(name), type, data, n)) return;
    Value v; v.name = name; v.type = type; v.data.assign((const uint8_t *)data, (const uint8_t *)data + n);
    record(OP_SET, k, &v);
    k->values.set(lower(name), std::move(v));
}
void put_sz(Key *k, const char16_t *name, const std::u16string &s) { put_value(k, name, REG_SZ, s.c_str(), (s.size() + 1) * 2); }
void put_sz(Key *k, const char16_t *name, const std::string &s) { put_sz(k, name, utf16(s)); }
std::u16string w16(const WCHAR *w) { return std::u16string((const char16_t *)w, tt_wcslen(w)); }
/* the Macintosh code page Windows pairs with an ANSI code page (Nls\CodePage MACCP) */
unsigned mac_cp(unsigned acp)
{
    switch (acp) {
    case 874: return 10021; case 932: return 10001; case 936: return 10008; case 949: return 10003; case 950: return 10002;
    case 1250: case 1257: return 10029; case 1251: return 10007; case 1253: return 10006; case 1254: return 10081;
    case 1255: return 10005; case 1256: return 10004; case 65001: return 65001;
    }
    return 10000;
}
} // namespace
bool tt_tz_host_registry(uint8_t tzi[44], uint8_t years[][44], WCHAR key[128], WCHAR std_name[32], WCHAR dlt_name[32]);   /* kernel32.cpp */
namespace {
/* What Titania's locale, code page and zone functions report, mirrored where Windows keeps it. These follow the host, so
 * each of three parts is rewritten only when its own host sources differ from the last seeding (SECURITY\Runtime
 * LocaleSource<part>) or the value that marks the part is gone; otherwise nothing is computed (no ICU, no zone scan).
 * Separate parts because Windows resets Control Panel\International only when the user picks another format locale: a
 * new TZ or UI language (Steam vs a terminal start) must not undo a program's or the user's sShortDate. */
std::string env_source(std::initializer_list<const char *> vars)
{
    std::string s = "1";   /* bump when the part's seeded set changes */
    for (const char *v : vars) { const char *e = getenv(v); s += '|'; s += e ? e : ""; }
    return s;
}
bool source_current(Key *tk, const char16_t *name, const std::string &src)
{
    std::string have;
    return get_sz(tk, name, &have) && have == src;
}
static bool is_service_host()
{
    return getenv("TITANIA_SERVICE_LOCKFD") || tt_service_name || tt_session0;
}
/* Nls\CodePage, Language, Locale: the system's code pages and languages (no user edits to keep) */
void seed_nls(Key *m, Key *tk)
{
    Key *cp = walk(m, u"System\\ControlSet001\\Control\\Nls\\CodePage", true);
    if (is_service_host() && has(cp, u"ACP")) return;
    unsigned acp, oem;
    tt_system_code_pages(&acp, &oem);
    std::string src = env_source({ "TITANIA_LOCALE", "LC_ALL", "LC_TIME", "LANG", "TITANIA_UI_LANGUAGE", "LC_MESSAGES" });
    src += '|' + std::to_string(acp) + '|' + std::to_string(oem);
    if (source_current(tk, u"LocaleSourceNls", src) && has(cp, u"ACP")) return;
    char b[16];
    put_sz(cp, u"ACP", std::to_string(acp)); put_sz(cp, u"OEMCP", std::to_string(oem)); put_sz(cp, u"MACCP", std::to_string(mac_cp(acp)));
    DWORD lcid = tt_nls_lcid(tt_nls_user()), ui_lcid = tt_nls_lcid(tt_nls_ui());
    Key *lang = walk(m, u"System\\ControlSet001\\Control\\Nls\\Language", true);
    snprintf(b, sizeof b, "%04X", (unsigned)(lcid & 0xFFFF)); put_sz(lang, u"Default", std::string(b));
    snprintf(b, sizeof b, "%04X", (unsigned)(ui_lcid & 0xFFFF)); put_sz(lang, u"InstallLanguage", std::string(b));
    snprintf(b, sizeof b, "%08X", (unsigned)lcid);
    put_sz(walk(m, u"System\\ControlSet001\\Control\\Nls\\Locale", true), u"", std::string(b));
    set_sz(tk, u"LocaleSourceNls", src);
}
/* HKCU\Control Panel\International: the user (format) locale's formats under the names Windows keeps them (GetLocaleInfo
 * types); only the format locale's sources count */
void seed_international(Key *tk)
{
    Key *intl = walk(reg.current_user, u"Control Panel\\International", true);
    if (is_service_host() && has(intl, u"Locale")) return;
    std::string src = env_source({ "TITANIA_LOCALE", "LC_ALL", "LC_TIME", "LANG" });
    if (source_current(tk, u"LocaleSourceIntl", src) && has(intl, u"Locale")) return;
    const tt_nls_locale *user = tt_nls_user();
    char b[16];
    snprintf(b, sizeof b, "%08X", (unsigned)tt_nls_lcid(user));
    put_sz(intl, u"Locale", std::string(b));
    put_sz(intl, u"LocaleName", w16(tt_nls_name(user)));
    static const struct { const char16_t *name; DWORD type; } fmt[] = {
        { u"s1159", 0x28 }, { u"s2359", 0x29 }, { u"sCountry", 0x06 }, { u"sCurrency", 0x14 }, { u"sDate", 0x1D },
        { u"sDecimal", 0x0E }, { u"sGrouping", 0x10 }, { u"sLanguage", 0x03 }, { u"sList", 0x0C }, { u"sLongDate", 0x20 },
        { u"sMonDecimalSep", 0x16 }, { u"sMonGrouping", 0x18 }, { u"sMonThousandSep", 0x17 }, { u"sNativeDigits", 0x13 },
        { u"sNegativeSign", 0x51 }, { u"sPositiveSign", 0x50 }, { u"sShortDate", 0x1F }, { u"sThousand", 0x0F },
        { u"sTime", 0x1E }, { u"sTimeFormat", 0x1003 }, { u"sShortTime", 0x79 }, { u"sYearMonth", 0x1006 },
        { u"iCalendarType", 0x1009 }, { u"iCountry", 0x05 }, { u"iCurrDigits", 0x19 }, { u"iCurrency", 0x1B },
        { u"iDate", 0x21 }, { u"iDigits", 0x11 }, { u"NumShape", 0x1014 }, { u"iFirstDayOfWeek", 0x100C },
        { u"iFirstWeekOfYear", 0x100D }, { u"iLZero", 0x12 }, { u"iMeasure", 0x0D }, { u"iNegCurr", 0x1C },
        { u"iNegNumber", 0x1010 }, { u"iPaperSize", 0x100A }, { u"iTime", 0x23 }, { u"iTimePrefix", 0x1005 }, { u"iTLZero", 0x25 },
    };
    for (auto &f : fmt) put_sz(intl, f.name, w16(tt_nls_str(user, f.type)));
    Key *geo = walk(intl, u"Geo", true);
    put_sz(geo, u"Nation", w16(tt_nls_str(user, 0x5B)));   /* LOCALE_IGEOID */
    put_sz(geo, u"Name", w16(tt_nls_str(user, 0x5A)));     /* LOCALE_SISO3166CTRYNAME */
    set_sz(tk, u"LocaleSourceIntl", src);
}
/* d already holds exactly these rows: seed_zone runs at every TZ change, an unchanged key must not grow the log (review 278 L6) */
static bool dynamic_dst_same(const Key *d, const uint8_t (*rows)[44], int first, int last)
{
    ensure_values(d);
    uint32_t f = first, l = last;
    if (first >= last || d->values.size() != (size_t)(last - first + 3) || !d->children.empty()) return false;
    if (!value_is(d, u"firstentry", REG_DWORD, &f, 4) || !value_is(d, u"lastentry", REG_DWORD, &l, 4)) return false;
    for (int y = first; y <= last; y++)
        if (!value_is(d, utf16(std::to_string(y)), REG_BINARY, rows[y - first], 44)) return false;
    return true;
}
/* a zone key's Dynamic DST: rows of years first..last, replaced as a whole (no stale years); none when first >= last */
static void put_dynamic_dst(Key *k, const uint8_t (*rows)[44], int first, int last)
{
    if (Key *old = walk(k, u"Dynamic DST", false)) {
        if (dynamic_dst_same(old, rows, first, last)) return;
        record(OP_DELKEY, old);
        k->children.erase(lower(old->name));
        free_tree(old);
    }
    if (first >= last) return;
    Key *d = walk(k, u"Dynamic DST", true);
    for (int y = first; y <= last; y++) put_value(d, utf16(std::to_string(y)).c_str(), REG_BINARY, rows[y - first], 44);
    uint32_t f = first, l = last;
    put_value(d, u"FirstEntry", REG_DWORD, &f, 4); put_value(d, u"LastEntry", REG_DWORD, &l, 4);
}
/* TimeZoneInformation (GetDynamicTimeZoneInformation's zone) and its Time Zones key's rules (TZI, Dynamic DST) from the
 * tzdata of now, as kernel32 sees it: a tzdata update after the build must not split the two (.NET's TimeZoneInfo.Local
 * reads the key). The source has /etc/localtime's link target and its inode and mtime (a copied file, a tzdata update),
 * the year, the offset now (so ActiveTimeBias stays truthful across transitions), and the table hash. */
void seed_zone(Key *m, Key *tk)
{
    Key *tzk = walk(m, u"System\\ControlSet001\\Control\\TimeZoneInformation", true);
    if (is_service_host() && has(tzk, u"TimeZoneKeyName") && has(tzk, u"ActiveTimeBias")) return;
    std::string src = env_source({ "TZ" });
    std::string zone;
    tt_readlink_str("/etc/localtime", zone);
    struct stat st = {};
    if (stat("/etc/localtime", &st)) st = {};
    time_t now = time(nullptr); struct tm tm; localtime_r(&now, &tm);
    size_t nz; uint64_t hash; tt_tz_zones(&nz, &hash);
    src += '|'; src += zone;
    src += '|' + std::to_string((unsigned long long)st.st_ino) + '|' + std::to_string((long long)st.st_mtime) + '|' + std::to_string(tm.tm_year + 1900)
         + '|' + std::to_string(tm.tm_gmtoff) + '|' + std::to_string((unsigned long long)hash);
    if (source_current(tk, u"LocaleSourceZone", src) && has(tzk, u"TimeZoneKeyName") && has(tzk, u"ActiveTimeBias")) return;
    uint8_t tzi[44], years[TT_TZ_LAST - TT_TZ_FIRST + 1][44]; WCHAR key[128] = {}, sn[32] = {}, dn[32] = {};
    bool windows_id = tt_tz_host_registry(tzi, years, key, sn, dn);
    put_sz(tzk, u"TimeZoneKeyName", w16(key));
    put_sz(tzk, u"StandardName", w16(sn)); put_sz(tzk, u"DaylightName", w16(dn));
    put_value(tzk, u"Bias", REG_DWORD, tzi, 4); put_value(tzk, u"StandardBias", REG_DWORD, tzi + 4, 4);
    put_value(tzk, u"DaylightBias", REG_DWORD, tzi + 8, 4);
    uint32_t active_bias = (uint32_t)(-tm.tm_gmtoff / 60);   /* (bug: by tm_isdst, which is set in winter in Ireland) */
    put_value(tzk, u"ActiveTimeBias", REG_DWORD, &active_bias, 4);
    put_value(tzk, u"StandardStart", REG_BINARY, tzi + 12, 16); put_value(tzk, u"DaylightStart", REG_BINARY, tzi + 28, 16);
    uint32_t zero = 0; put_value(tzk, u"DynamicDaylightTimeDisabled", REG_DWORD, &zero, 4);
    /* a zone ICU has no Windows ID for ("+03", "CET" from tzname) gets no Time Zones key: Windows has none by that name */
    if (windows_id && key[0] && w16(key).find(u'\\') == std::u16string::npos) {
        Key *z = walk(m, (u16(u"Software\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\") + w16(key)).c_str(), true);
        const int n = TT_TZ_LAST - TT_TZ_FIRST;
        int first = 0, last = n;                     /* the span as gen/gen_timezones.py cuts it */
        while (last > 0 && !memcmp(years[last], years[last - 1], 44)) last--;
        while (first < last && !memcmp(years[first], years[first + 1], 44)) first++;
        if (!has(z, u"Display")) {                   /* a zone the list lacks */
            int32_t bias; memcpy(&bias, years[n], 4);
            int off = -bias;
            char b[32];
            snprintf(b, sizeof b, "(UTC%c%02d:%02d) ", off < 0 ? '-' : '+', abs(off) / 60, abs(off) % 60);
            put_sz(z, u"Display", utf16(b) + w16(key));
            put_sz(z, u"Std", w16(sn)); put_sz(z, u"Dlt", w16(dn));
        }
        put_value(z, u"TZI", REG_BINARY, years[n], 44);
        put_dynamic_dst(z, years + first, TT_TZ_FIRST + first, TT_TZ_FIRST + last);
    }
    set_sz(tk, u"LocaleSourceZone", src);
}
/* Windows' Time Zones keys (src/timezones.cpp: every Windows zone, rules from the build host's tzdata), written once per
 * version of the table as Windows Update does: a newer tzdata replaces TZI, names and Dynamic DST of every listed zone
 * (Dynamic DST as a whole: no stale years); other keys stay. Before seed_zone, which then rewrites the host zone's key
 * from the tzdata of now. */
void seed_time_zones(Key *m, Key *tk)
{
    size_t n; uint64_t hash;
    const tt_tz_zone *z = tt_tz_zones(&n, &hash);
    char src[48]; snprintf(src, sizeof src, "%016llx %s mui", (unsigned long long)hash, tt_tz_tzdata);
    if (source_current(tk, u"TimeZonesTable", src)) return;
    Key *root = walk(m, u"Software\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones", true);
    for (size_t i = 0; i < n; i++) {
        Key *k = walk(root, z[i].key, true);
        put_sz(k, u"Display", std::u16string(z[i].display));
        put_sz(k, u"Std", std::u16string(z[i].std)); put_sz(k, u"Dlt", std::u16string(z[i].dlt));
        auto mui = [&](const char16_t *name, int which) { put_sz(k, name, utf16("@tzres.dll,-" + std::to_string(tt_tzres_id(i, which)))); };
        mui(u"MUI_Display", TT_TZRES_DISPLAY); mui(u"MUI_Dlt", TT_TZRES_DLT); mui(u"MUI_Std", TT_TZRES_STD);
        put_value(k, u"TZI", REG_BINARY, z[i].tzi, 44);
        put_dynamic_dst(k, z[i].dyn, z[i].first, z[i].last);
    }
    set_sz(tk, u"TimeZonesTable", src);
}
void seed_locale(Key *m, Key *tk)
{
    seed_nls(m, tk);
    seed_international(tk);
    seed_zone(m, tk);
}

/* volatile hardware information (HKLM\HARDWARE): built from the host by every process, never stored */
void seed_volatile(Key *m)
{
    bool was = reg.loading;
    reg.loading = true;
    walk(m, u"HARDWARE", true, nullptr, true, false)->vol = true;
    /* the processor (review 136 R3): CPUID's family, model and stepping (was "Intel64 Family 6 Model 0 Stepping 0" on
     * every CPU) and the nominal clock (was /proc/cpuinfo's current one, a new value every start), as WMI says */
    struct cpu_vals { std::string model, vendor, ident; uint32_t mhz, feature_set; uint8_t update_rev[8]; };
    static const cpu_vals cv = [] {
        cpu_vals r{ "Unknown CPU", "GenuineIntel", tt_fp::cpu_identifier(), tt_fp::cpu_mhz_host(), 0, {} };
        unsigned a = 0, b = 0, c = 0, d = 0;
        if (__get_cpuid(1, &a, &b, &c, &d)) {
            /* Windows KPRCB FeatureBits lower 32 bits derived from CPUID leaf 1 */
            uint32_t f = 0x00000001u /* KF_V86_VIS */ | 0x00000002u /* KF_RDTSC */ | 0x00000004u /* KF_CR4 */;
            if (d & (1u << 8))  f |= 0x00000008u; /* KF_CMPXCHG8B */
            if (d & (1u << 11)) f |= 0x00000020u; /* KF_FAST_SYSCALL */
            if (d & (1u << 12)) f |= 0x00000040u; /* KF_MTRR */
            if (d & (1u << 13)) f |= 0x00000080u; /* KF_GLOBAL_PAGE */
            if (d & (1u << 15)) f |= 0x00000100u; /* KF_CMOV */
            if (d & (1u << 16)) f |= 0x00000200u; /* KF_PAT */
            if (d & (1u << 17)) f |= 0x00000400u; /* KF_PSE36 */
            if (d & (1u << 23)) f |= 0x00001000u; /* KF_MMX */
            if (d & (1u << 24)) f |= 0x00002000u; /* KF_FXSR */
            if (d & (1u << 25)) f |= 0x00004000u; /* KF_XMMI (SSE) */
            if (d & (1u << 26)) f |= 0x00008000u; /* KF_XMMI64 (SSE2) */
            if (c & (1u << 0))  f |= 0x00010000u; /* KF_SSE3 */
            if (c & (1u << 13)) f |= 0x00020000u; /* KF_CMPXCHG16B */
            if (c & (1u << 9))  f |= 0x00040000u; /* KF_SSSE3 */
            if (c & (1u << 19)) f |= 0x00080000u; /* KF_SSE4_1 */
            if (c & (1u << 20)) f |= 0x00100000u; /* KF_SSE4_2 */
            if (c & (1u << 23)) f |= 0x00200000u; /* KF_POPCNT */
            if (c & (1u << 26)) f |= 0x00800000u; /* KF_XSTATE */
            if (c & (1u << 28)) f |= 0x01000000u; /* KF_AVX */
            r.feature_set = f;
        }
        if (!r.feature_set) r.feature_set = 0x2000BFFF;
        uint32_t ucode = 1;
        if (FILE *f = fopen("/proc/cpuinfo", "re")) {
            std::string l;
            while (tt_getline_str(f, l)) {
                if ((l.empty() || l[0] == '\n') && r.model != "Unknown CPU") break;   /* the next processors say the same, the kernel asks each one */
                size_t col = l.find(':');
                if (col == std::string::npos) continue;
                size_t vs = col + 1;
                if (vs < l.size() && l[vs] == ' ') vs++;
                std::string v = l.substr(vs);
                while (!v.empty() && (v.back() == '\n' || v.back() == ' ')) v.pop_back();
                if (!l.compare(0, 10, "model name") && r.model == "Unknown CPU") r.model = v;
                else if (!l.compare(0, 9, "vendor_id")) r.vendor = v;
                else if (!l.compare(0, 9, "microcode") && ucode == 1) {
                    unsigned long u = strtoul(v.c_str(), nullptr, 0);
                    if (u) ucode = (uint32_t)u;
                }
            }
            fclose(f);
        }
        memcpy(r.update_rev + 4, &ucode, 4);   /* IA32_BIOS_SIGN_ID MSR: 32-bit rev in high dword */
        return r;
    }();
    /* ~MHz: the clock persisted for this CPU (seed_identity, tt_fp::cpu_mhz), the host's own before the first seeding */
    uint32_t mhz = cv.mhz;
    if (Key *ck = walk(m, PRIVATE_KEY u"\\Cpu", false)) {
        std::string brand; uint32_t v = 0;
        if (get_sz(ck, u"Brand", &brand) && brand == tt_fp::cpu_brand() && get_dword(ck, u"MHz", &v) && v) mhz = v;
    }
    static const long ncpu = [] { long v = sysconf(_SC_NPROCESSORS_ONLN); return v > 0 ? v : 1L; }();
    for (long i = 0; i < ncpu && i < 256; i++) {
        char p[96]; snprintf(p, sizeof p, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\%ld", i);
        Key *c = walk(m, utf16(p).c_str(), true, nullptr, true, false);
        set_sz(c, u"ProcessorNameString", cv.model);
        set_sz(c, u"VendorIdentifier", cv.vendor);
        set_sz(c, u"Identifier", cv.ident);
        set_dword(c, u"~MHz", mhz);
        if (!has(c, u"FeatureSet")) set_dword(c, u"FeatureSet", cv.feature_set);
        if (!has(c, u"Update Revision")) set_binary(c, u"Update Revision", cv.update_rev, sizeof cv.update_rev);
        /* each processor's floating-point unit, as Windows lists it next to the processor */
        snprintf(p, sizeof p, "HARDWARE\\DESCRIPTION\\System\\FloatingPointProcessor\\%ld", i);
        set_sz(walk(m, utf16(p).c_str(), true, nullptr, true, false), u"Identifier", cv.ident);
    }
    /* device names (filled by drivers on Windows): Scsi disk 0 (from /sys/block, no reg.lock reentrancy) and VIDEO */
    struct video_entry {
        std::string guid, desc, chip, bios, svc, matching_id;
        tt_display_driver drv;
        uint64_t vram;
        uint16_t ven;
    };
    struct devmap_vals {
        std::string scsi_drv, scsi_id, scsi_serial, video0;
        std::vector<video_entry> videos;
    };
    static const devmap_vals dv = [] {
        devmap_vals r{ "stornvme", "NVMe SSD 1TB", tt_fp::hex(tt_fp::machine_hash("scsi-disk-0"), 16), "", {} };
        std::vector<std::string> names;
        if (DIR *d = opendir(tt_fp::host_path("/sys/block").c_str())) {
            while (dirent *e = readdir(d)) names.push_back(e->d_name);
            closedir(d);
        }
        std::string sys = tt_fp::system_disk();
        struct dk { int rank; std::string serial, name; };
        std::vector<dk> keyed;
        for (auto &n : names) {
            if (n[0] == '.' || !n.compare(0, 4, "loop") || !n.compare(0, 3, "ram") || !n.compare(0, 4, "zram") || !n.compare(0, 2, "dm") ||
                !n.compare(0, 2, "sr") || !n.compare(0, 2, "md") || !n.compare(0, 3, "nbd")) continue;
            keyed.push_back({ n == sys ? 0 : tt_fp::disk_removable(n) ? 2 : 1, tt_fp::disk_serial(n), n });
        }
        std::sort(keyed.begin(), keyed.end(), [](const dk &a, const dk &b) {
            return a.rank != b.rank ? a.rank < b.rank : a.serial != b.serial ? a.serial < b.serial : a.name < b.name;
        });
        for (auto &k : keyed) {
            std::string model = tt_fp::read_line("/sys/block/" + k.name + "/device/model");
            if (model.empty()) continue;
            r.scsi_drv = !k.name.compare(0, 4, "nvme") ? "stornvme" : "storahci";
            r.scsi_id = model;
            r.scsi_serial = k.serial;
            break;
        }
        /* Unprivileged sysfs PCI display probe matching display.cpp's reachability/realpath/FNV GUID
         * (no DRM ioctls, no Wayland init, no reg.lock reentrancy). */
        const char *dr = getenv("TITANIA_DRM_ROOT");
        std::string droot = (dr && *dr) ? dr : tt_fp::host_path("/sys/class/drm");
        std::vector<std::string> cards;
        if (DIR *d = opendir(droot.c_str())) {
            while (dirent *e = readdir(d)) {
                if (!strncmp(e->d_name, "card", 4) && e->d_name[4]) {
                    bool digits = true;
                    for (const char *p = e->d_name + 4; *p; p++)
                        if (!isdigit((unsigned char)*p)) { digits = false; break; }
                    if (digits) cards.push_back(e->d_name);
                }
            }
            closedir(d);
        }
        std::sort(cards.begin(), cards.end(), [](const std::string &a, const std::string &b) {
            return atoi(a.c_str() + 4) < atoi(b.c_str() + 4);
        });
        auto read_sys = [](const std::string &p) -> std::string {
            FILE *f = fopen(p.c_str(), "re");
            if (!f) return "";
            std::string s;
            if (!tt_getline_str(f, s)) s.clear();
            fclose(f);
            while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
            return s;
        };
        std::vector<std::string> seen_real;
        for (const auto &c : cards) {
            std::string dev = droot + "/" + c + "/device";
            std::string cls_s = read_sys(dev + "/class"), ven_s = read_sys(dev + "/vendor"), dev_s = read_sys(dev + "/device");
            if (ven_s.empty() || dev_s.empty()) continue;
            unsigned long cls = cls_s.empty() ? 0x030000UL : strtoul(cls_s.c_str(), nullptr, 16);
            if ((cls >> 16) != 0x03) continue;
            uint16_t ven = (uint16_t)strtoul(ven_s.c_str(), nullptr, 16);
            if (!tt_drm_card_reachable(c, dev, ven)) continue;
            std::unique_ptr<char, decltype(&free)> rp_own(realpath(dev.c_str(), nullptr), free);
            const char *rp = rp_own.get();
            std::string key = rp ? rp : dev;
            if (std::find(seen_real.begin(), seen_real.end(), key) != seen_real.end()) continue;
            seen_real.push_back(key);
            uint16_t did = (uint16_t)strtoul(dev_s.c_str(), nullptr, 16);
            std::string sven_s = read_sys(dev + "/subsystem_vendor"), sdev_s = read_sys(dev + "/subsystem_device");
            std::string rev_s = read_sys(dev + "/revision");
            uint16_t sven = sven_s.empty() ? 0 : (uint16_t)strtoul(sven_s.c_str(), nullptr, 16);
            uint16_t sdev = sdev_s.empty() ? 0 : (uint16_t)strtoul(sdev_s.c_str(), nullptr, 16);
            uint8_t rev = rev_s.empty() ? 0 : (uint8_t)strtoul(rev_s.c_str(), nullptr, 16);
            tt_display_adapter da = {};
            da.pci = true; da.ven = ven; da.dev = did; da.sven = sven; da.sdev = sdev; da.rev = rev;
            std::string match_id = tt_ascii_lower_str(tt_display_adapter_hwid(da));
            video_entry ve{
                tt_display_video_guid_str(tt_display_sysfs_hash(key.c_str()), ven, did, sven, sdev, rev),
                "Microsoft Basic Display Adapter", "Microsoft Basic Display Adapter",
                "Hardware Version 0.0", "BasicDisplay", std::move(match_id),
                tt_display_driver_of(da), 2ULL << 30, ven
            };
            char vn[128] = {}, dn[128] = {};
            if (reg.no_seed || is_service_host()) {
                tt_pci_ids_names(ven, did, vn, sizeof vn, dn, sizeof dn);
            } else {
                uint32_t bdom = 0, bbus = 0, bslot = 0, bfunc = 0;
                bool have_bdf = tt_parse_pci_bdf(dev, rp, bdom, bbus, bslot, bfunc);
                tt_display_gpu_name(true, have_bdf, bdom, bbus, bslot, bfunc, ven, did, vn, sizeof vn, dn, sizeof dn);
            }
            if (dn[0]) { ve.desc = dn; ve.chip = dn; }
            if (ven == 0x1002) ve.svc = "amdkmdag";
            else if (ven == 0x10DE) ve.svc = "nvlddmkm";
            else if (ven == 0x8086) ve.svc = "igdkmd64";
            std::string vram_s = read_sys(dev + "/mem_info_vram_total");
            if (!vram_s.empty() && vram_s[0] != '-') {
                errno = 0; char *end = nullptr;
                unsigned long long vram = strtoull(vram_s.c_str(), &end, 0);
                if (!errno && end != vram_s.c_str() && vram > 0) ve.vram = (uint64_t)vram;
            }
            r.videos.push_back(std::move(ve));
        }
        if (r.videos.empty()) {
            tt_display_adapter da = {};
            da.pci = false; da.ven = TT_DISPLAY_FALLBACK_VEN; da.dev = TT_DISPLAY_FALLBACK_DEV;
            std::string match_id = tt_ascii_lower_str(tt_display_adapter_hwid(da));
            char vn[128] = {}, dn[128] = {};
            if (!reg.no_seed && !is_service_host())
                tt_display_gpu_name(false, false, 0, 0, 0, 0, 0, 0, vn, sizeof vn, dn, sizeof dn);
            std::string desc = dn[0] ? dn : "Microsoft Basic Display Adapter";
            r.videos.push_back({
                tt_display_video_guid_str(TT_DISPLAY_FALLBACK_HASH, TT_DISPLAY_FALLBACK_VEN, TT_DISPLAY_FALLBACK_DEV, 0, 0, 0),
                desc, desc,
                "Hardware Version 0.0", "BasicDisplay", std::move(match_id),
                tt_display_driver_of(da), 2ULL << 30, da.ven
            });
        }
        r.video0 = std::string("\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\") + r.videos[0].guid + "\\0000";
        return r;
    }();
    Key *scsi0 = walk(m, u"HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0", true, nullptr, true, false);
    if (!has(scsi0, u"Driver")) set_sz(scsi0, u"Driver", dv.scsi_drv);
    if (!has(scsi0, u"DMAEnabled")) set_dword(scsi0, u"DMAEnabled", 1);
    Key *lun0 = walk(m, u"HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0", true, nullptr, true, false);
    if (!has(lun0, u"Identifier")) set_sz(lun0, u"Identifier", dv.scsi_id);
    if (!has(lun0, u"Type")) set_sz(lun0, u"Type", "DiskPeripheral");
    if (!has(lun0, u"SerialNumber")) set_sz(lun0, u"SerialNumber", dv.scsi_serial);
    Key *vid = walk(m, u"HARDWARE\\DEVICEMAP\\VIDEO", true, nullptr, true, false);
    if (!has(vid, u"\\Device\\Video0")) set_sz(vid, u"\\Device\\Video0", dv.video0);
    if (!has(vid, u"MaxObjectNumber")) set_dword(vid, u"MaxObjectNumber", 0);
    Key *kbd = walk(m, u"HARDWARE\\DEVICEMAP\\KeyboardClass", true, nullptr, true, false);
    if (!has(kbd, u"\\Device\\KeyboardClass0")) set_sz(kbd, u"\\Device\\KeyboardClass0", "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\kbdclass");
    Key *ptr = walk(m, u"HARDWARE\\DEVICEMAP\\PointerClass", true, nullptr, true, false);
    if (!has(ptr, u"\\Device\\PointerClass0")) set_sz(ptr, u"\\Device\\PointerClass0", "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\mouclass");
    walk(m, u"HARDWARE\\RESOURCEMAP\\Hardware Abstraction Layer", true, nullptr, true, false);
    walk(m, u"HARDWARE\\RESOURCEMAP\\PnP Manager", true, nullptr, true, false);
    walk(m, u"HARDWARE\\RESOURCEMAP\\System Resources\\Physical Memory", true, nullptr, true, false);
    walk(m, u"HARDWARE\\ACPI\\DSDT", true, nullptr, true, false);
    walk(m, u"HARDWARE\\ACPI\\FADT", true, nullptr, true, false);
    walk(m, u"HARDWARE\\ACPI\\RSDT", true, nullptr, true, false);
    /* the firmware (review 136 R3): from the DMI fields WMI and the SMBIOS table use (src/wmi.cpp) */
    struct bios_vals { std::string ver, date; std::vector<std::pair<const char16_t *, std::string>> sz; uint32_t major, minor; };
    static const bios_vals bv = [] {
        bios_vals r;
        auto dmi = [](const char *f) { return tt_fp::dmi(f); };
        r.sz = { { u"BaseBoardManufacturer", dmi("board_vendor") }, { u"BaseBoardProduct", dmi("board_name") }, { u"BaseBoardVersion", dmi("board_version") },
                 { u"BIOSReleaseDate", dmi("bios_date") }, { u"BIOSVendor", dmi("bios_vendor") }, { u"BIOSVersion", dmi("bios_version") },
                 { u"SystemFamily", dmi("product_family") }, { u"SystemManufacturer", dmi("sys_vendor") }, { u"SystemProductName", dmi("product_name") },
                 { u"SystemSKU", dmi("product_sku") }, { u"SystemVersion", dmi("product_version") } };
        r.major = r.minor = 0xFF;
        if (sscanf(dmi("bios_release").c_str(), "%u.%u", &r.major, &r.minor) != 2) r.major = r.minor = 0xFF;
        /* SystemBiosVersion: Win32_BIOS's Version, then the BIOS version (REG_MULTI_SZ); SystemBiosDate MM/DD/YY */
        std::string wver = dmi("bios_vendor").substr(0, 8) + " - " + dmi("bios_release");
        r.ver = wver + std::string(1, '\0') + dmi("bios_version") + std::string(1, '\0');
        std::string d = dmi("bios_date");
        r.date = d.size() == 10 && d[2] == '/' && d[5] == '/' ? d.substr(0, 6) + d.substr(8) : d;
        return r;
    }();
    Key *sys = walk(m, u"HARDWARE\\DESCRIPTION\\System", true, nullptr, true, false);
    set_sz(sys, u"SystemBiosVersion", bv.ver, REG_MULTI_SZ);
    set_sz(sys, u"SystemBiosDate", bv.date);
    set_sz(sys, u"VideoBiosVersion", std::string("Hardware Version 0.0\0", 21), REG_MULTI_SZ);
    set_sz(sys, u"Identifier", "AT/AT COMPATIBLE");
    Key *bios = walk(m, u"HARDWARE\\DESCRIPTION\\System\\BIOS", true, nullptr, true, false);
    for (auto &v : bv.sz) set_sz(bios, v.first, v.second);
    set_dword(bios, u"BiosMajorRelease", bv.major); set_dword(bios, u"BiosMinorRelease", bv.minor);
    set_dword(bios, u"ECFirmwareMajorRelease", 0xFF); set_dword(bios, u"ECFirmwareMinorRelease", 0xFF);   /* none (SMBIOS type 0) */
    /* SecureBoot\State: volatile key under ControlSet001\Control on UEFI hosts only, matching NtQuerySystemInformation(cls=145) */
    if (tt_efi_is_uefi()) {
        Key *sb_parent = walk(m, u"System\\ControlSet001\\Control\\SecureBoot", true, nullptr, false, false);
        Key *sb_state = child(sb_parent, u"State", true, nullptr, true, false);
        if (!has(sb_state, u"UEFISecureBootEnabled"))
            set_dword(sb_state, u"UEFISecureBootEnabled", tt_efi_secureboot_enabled());
    }
    /* Control\Video\{<guid>}\0000 & ...\Video: target of HARDWARE\DEVICEMAP\VIDEO\Device\Video0
     * and EnumDisplayDevicesW DeviceKey (keep parents persistent; seed and refresh every reachable adapter).
     * Also seed Control\Class\{4d36e968-...}\NNNN with full tt_display_driver_of metadata before SetupAPI runs (ENG-2). */
    Key *vid_parent = walk(m, u"System\\ControlSet001\\Control\\Video", true, nullptr, false, false);
    Key *disp_cls = walk(m, u"System\\ControlSet001\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}", true, nullptr, false, false);
    auto seed_disp_vals = [](Key *k, const video_entry &ve, bool dev_desc) {
        if (dev_desc) set_sz(k, u"Device Description", ve.desc);
        set_sz(k, u"DriverDesc", ve.desc);
        set_sz(k, u"ProviderName", ve.drv.provider);
        set_sz(k, u"DriverVersion", ve.drv.version);
        set_sz(k, u"DriverDate", ve.drv.date);
        set_binary(k, u"DriverDateData", &ve.drv.date_ft, 8);
        set_sz(k, u"InfPath", ve.drv.inf);
        set_sz(k, u"MatchingDeviceId", ve.matching_id);
        set_sz(k, u"HardwareInformation.AdapterString", ve.desc);
        set_sz(k, u"HardwareInformation.ChipType", ve.chip);
        set_sz(k, u"HardwareInformation.BiosString", ve.bios);
        set_qword(k, u"HardwareInformation.qwMemorySize", ve.vram);
        if (ve.ven == 0x1002) {
            set_sz(k, u"RadeonSoftwareEdition", "Adrenalin");
            set_sz(k, u"RadeonSoftwareVersion", tt_amd_software_version);
            set_sz(k, u"ReleaseVersion", tt_amd_driver_version);
        }
    };
    for (size_t i = 0; i < dv.videos.size(); i++) {
        const auto &ve = dv.videos[i];
        Key *vid_guid = child(vid_parent, utf16(ve.guid), true, nullptr, false, false);
        Key *vid_0000 = child(vid_guid, u"0000", true, nullptr, false, false);
        seed_disp_vals(vid_0000, ve, true);
        Key *vid_sub = child(vid_guid, u"Video", true, nullptr, false, false);
        set_sz(vid_sub, u"Service", ve.svc);
        char ord[16];
        snprintf(ord, sizeof ord, "%04u", (unsigned)i);
        Key *disp_n = child(disp_cls, utf16(ord), true, nullptr, false, false);
        seed_disp_vals(disp_n, ve, false);
    }
    /* Volatile Win11 UEFI Boot Configuration Data (HKLM\BCD00000000) */
    Key *bcd = walk(m, u"BCD00000000", true, nullptr, true, false);
    bcd->vol = true;
    Key *bcd_desc = walk(bcd, u"Description", true, nullptr, true, false);
    if (!has(bcd_desc, u"KeyName")) set_sz(bcd_desc, u"KeyName", "BCD00000000");
    if (!has(bcd_desc, u"System")) set_dword(bcd_desc, u"System", 1);
    if (!has(bcd_desc, u"TreatAsSystem")) set_dword(bcd_desc, u"TreatAsSystem", 1);
    Key *bootmgr = walk(bcd, u"Objects\\{9dea862c-5cdd-4e70-acc1-f32b344d4795}", true, nullptr, true, false);
    Key *bm_desc = walk(bootmgr, u"Description", true, nullptr, true, false);
    if (!has(bm_desc, u"Type")) set_dword(bm_desc, u"Type", 0x10100002u);
    Key *bm_name = walk(bootmgr, u"Elements\\12000004", true, nullptr, true, false);
    if (!has(bm_name, u"Element")) set_sz(bm_name, u"Element", "Windows Boot Manager");
    Key *bm_def = walk(bootmgr, u"Elements\\23000003", true, nullptr, true, false);
    if (!has(bm_def, u"Element")) set_sz(bm_def, u"Element", "{fa926493-6f1c-4193-a414-58f0b2456d1e}");
    Key *bm_ord = walk(bootmgr, u"Elements\\24000001", true, nullptr, true, false);
    if (!has(bm_ord, u"Element")) set_sz(bm_ord, u"Element", std::string("{fa926493-6f1c-4193-a414-58f0b2456d1e}\0", 39), REG_MULTI_SZ);
    Key *bm_to = walk(bootmgr, u"Elements\\25000004", true, nullptr, true, false);
    if (!has(bm_to, u"Element")) { uint64_t t = 30; set_binary(bm_to, u"Element", &t, 8); }
    Key *osldr = walk(bcd, u"Objects\\{fa926493-6f1c-4193-a414-58f0b2456d1e}", true, nullptr, true, false);
    Key *os_desc = walk(osldr, u"Description", true, nullptr, true, false);
    if (!has(os_desc, u"Type")) set_dword(os_desc, u"Type", 0x10200003u);
    Key *os_app = walk(osldr, u"Elements\\12000002", true, nullptr, true, false);
    if (!has(os_app, u"Element")) set_sz(os_app, u"Element", tt_efi_is_uefi() ? "\\Windows\\system32\\winload.efi" : "\\Windows\\system32\\winload.exe");
    Key *os_name = walk(osldr, u"Elements\\12000004", true, nullptr, true, false);
    if (!has(os_name, u"Element")) set_sz(os_name, u"Element", "Windows 11");
    Key *os_root = walk(osldr, u"Elements\\22000002", true, nullptr, true, false);
    if (!has(os_root, u"Element")) set_sz(os_root, u"Element", "\\Windows");
    const uint8_t bcd_false = 0;
    const uint64_t bcd_nx_alwayson = 3;   /* AlwaysOn: matches KUSER_SHARED_DATA+0x2D5, GetSystemDEPPolicy, WMI */
    for (const char16_t *el : { u"Elements\\26000049", u"Elements\\26000048", u"Elements\\260000a0" }) {
        Key *ek = walk(osldr, el, true, nullptr, true, false);
        if (!has(ek, u"Element")) set_binary(ek, u"Element", &bcd_false, 1);
    }
    Key *os_nx = walk(osldr, u"Elements\\25000020", true, nullptr, true, false);
    if (!has(os_nx, u"Element")) set_binary(os_nx, u"Element", &bcd_nx_alwayson, 8);
    /* NetworkCards (HKLM\Software\Microsoft\Windows NT\CurrentVersion\NetworkCards): populated from live interfaces.
     * Walk parent keys as non-volatile so Software\...\CurrentVersion never gets marked volatile (STATUS_CHILD_MUST_BE_VOLATILE). */
    Key *nt_cv = walk(m, u"Software\\Microsoft\\Windows NT\\CurrentVersion", true, nullptr, false, false);
    Key *nc = nt_cv ? walk(nt_cv, u"NetworkCards", true, nullptr, true, false) : nullptr;
    if (nc) {
        auto ifcs = tt_net::interfaces();
        bool has_non_lo = false;
        for (const auto &ifc : ifcs) if (ifc.iftype != 24) { has_non_lo = true; break; }
        int idx = 1;
        for (const auto &ifc : ifcs) {
            if (has_non_lo && ifc.iftype == 24) continue;
            char sub[16]; snprintf(sub, sizeof sub, "%d", idx++);
            Key *ck = walk(nc, utf16(sub).c_str(), true, nullptr, true, false);
            set_sz(ck, u"ServiceName", tt_net::guid_str(tt_net::guid_of(ifc.name)));
            set_sz(ck, u"Description", ifc.desc.empty() ? "Ethernet Adapter" : ifc.desc);
        }
    }
    reg.loading = was;
}
/* volatile user environment (HKCU\Volatile Environment): built per session from user/prefix, never stored */
void seed_volatile_user(Key *u)
{
    bool was = reg.loading;
    reg.loading = true;
    const char *user = tt_user_name();
    std::string homepath = std::string("\\users\\") + user;
    std::string profile = "C:" + homepath;
    std::string cn;
    if (Key *ak = walk(&reg.machine, u"System\\ControlSet001\\Control\\ComputerName\\ActiveComputerName", false))
        get_sz(ak, u"ComputerName", &cn);
    if (cn.empty())
        if (Key *ck = walk(&reg.machine, u"System\\ControlSet001\\Control\\ComputerName\\ComputerName", false))
            get_sz(ck, u"ComputerName", &cn);
    if (cn.empty()) cn = tt_fp::host_computer_name();
    Key *ve = walk(u, u"Volatile Environment", true, nullptr, true, false);
    ve->vol = true;
    if (!has(ve, u"APPDATA")) set_sz(ve, u"APPDATA", profile + "\\AppData\\Roaming");
    if (!has(ve, u"HOMEDRIVE")) set_sz(ve, u"HOMEDRIVE", "C:");
    if (!has(ve, u"HOMEPATH")) set_sz(ve, u"HOMEPATH", homepath);
    if (!has(ve, u"LOCALAPPDATA")) set_sz(ve, u"LOCALAPPDATA", profile + "\\AppData\\Local");
    if (!has(ve, u"LOGONSERVER")) set_sz(ve, u"LOGONSERVER", "\\\\" + cn);
    if (!has(ve, u"USERDOMAIN")) set_sz(ve, u"USERDOMAIN", cn);
    if (!has(ve, u"USERNAME")) set_sz(ve, u"USERNAME", user);
    if (!has(ve, u"USERPROFILE")) set_sz(ve, u"USERPROFILE", profile);
    if (!has(ve, u"SESSIONNAME")) set_sz(ve, u"SESSIONNAME", "Console");
    reg.loading = was;
}
void migrate_wow64();
void seed_shared_parents(Key *wow);
/* The prefix's install identity (docs/arch/identity.md): once, then never changed by Titania, so anti-tamper
 * sees one machine across Titania versions. ProductId as WMI's SerialNumber, the install time (the first
 * start with this code; was missing, WMI said 2020-01-01), the computer name from the host name (was
 * "TITANIA" in GetComputerName and the live host name elsewhere). The reported build follows TT_WIN_BUILD /
 * TT_WIN_UBR and the strings next to them: a deliberate bump there updates prefixes that still have the previous
 * values (SECURITY\Runtime\ReportedVersion remembers what was seeded); a value the user changed stays. */
/* DigitalProductId (Windows' DIGITALPID, 0xA4 bytes) and DigitalProductId4 (DIGITALPID4, 0x4F8 bytes) of the prefix's
 * ProductId: the ProductId at 8 (ASCII) / the extended PID at 8 (UTF-16), and the encoded product key at 0x34 / 0x328,
 * where key readers look. The key is Windows 10 Pro's generic install key (VK7JG-NPHTM-C97JM-9MPGT-3V66T), the
 * one a Pro install without its own key has; the rest of the fields stay zero. Seeded once with ProductId
 * (review 136 R4: absent before). */
static const uint8_t generic_pro_key[15] = { 0xEC, 0x0C, 0x00, 0x00, 0x00, 0x00, 0xA8, 0xD2, 0x7B, 0x6E, 0x89, 0x81, 0x4F, 0x6D, 0x09 };
std::vector<uint8_t> digital_product_id(const std::string &pid)
{
    std::vector<uint8_t> b(0xA4, 0);
    uint32_t size = 0xA4; memcpy(&b[0], &size, 4);
    b[4] = 3;                                                            /* version 3.0 */
    memcpy(&b[8], pid.data(), pid.size() < 23 ? pid.size() : 23);
    memcpy(&b[0x34], generic_pro_key, 15);
    uint32_t crc = tt_crc32(b.data(), 0xA0); memcpy(&b[0xA0], &crc, 4);
    return b;
}
std::vector<uint8_t> digital_product_id4(const std::string &pid, uint32_t install_date)
{
    std::vector<uint8_t> b(0x4F8, 0);
    uint32_t size = 0x4F8; memcpy(&b[0], &size, 4);
    b[4] = 4;                                                            /* version 4.0 */
    auto put = [&](size_t off, size_t max_chars, const std::string &v) { for (size_t i = 0; i < v.size() && i + 1 < max_chars; i++) b[off + 2 * i] = (uint8_t)v[i]; };
    /* the extended PID: group-serial-...-language-base build.0000-day of year and year of the install */
    time_t t = (time_t)install_date; struct tm tm; gmtime_r(&t, &tm);
    char day[16]; snprintf(day, sizeof day, "%03d%04d", tm.tm_yday + 1, tm.tm_year + 1900);
    std::string serial = pid.size() >= 17 ? pid.substr(12, 5) : "00000";
    std::string base = TT_WIN_BUILDLAB; base = base.substr(0, base.find('.'));
    put(0x008, 64, "03612-" + serial + "-000-000000-00-1033-" + base + ".0000-" + day);
    put(0x118, 260, "Professional");                                     /* edition type */
    memcpy(&b[0x328], generic_pro_key, 15);
    put(0x378, 64, "Professional");                                      /* edition id */
    put(0x3F8, 64, "Retail");                                            /* key type */
    put(0x478, 64, "Retail");                                            /* EULA */
    return b;
}
/* The volume GUIDs (src/fingerprint.cpp volume_guid): one for each drive the prefix has, random, once */
static void seed_mounted_devices(Key *m)
{
    Key *md = walk(m, u"SYSTEM\\MountedDevices", true);
    const uint32_t links = tt_drive_links();
    for (char l = 'a'; l <= 'z'; l++) {
        if (l != 'c' && l != 'z') {
            if (!(links >> (l - 'a') & 1)) continue;
            char p[16]; snprintf(p, sizeof p, "/dosdevices/%c:", l);
            struct stat st;
            if (stat((std::string(tt_prefix) + p).c_str(), &st) || !S_ISDIR(st.st_mode)) continue;
        }
        u16 dos = u"\\DosDevices\\"; dos += (char16_t)(l - 32); dos += u':';
        if (has(md, dos.c_str())) continue;
        std::string data = tt_fp::new_mounted_device();
        uint8_t g[16]; memcpy(g, data.data() + 8, 16);
        std::string gs = tt_fp::guid_string(g); for (auto &c : gs) c = (char)tolower((unsigned char)c);
        set_binary(md, (u"\\??\\Volume" + utf16(gs)).c_str(), data.data(), data.size());
        set_binary(md, dos.c_str(), data.data(), data.size());
    }
}
/* SYSTEM\HardwareConfig: the hardware profile of the SMBIOS UUID (LastConfig) with the firmware's strings, as Windows
 * records each machine it has run on; a new UUID (the prefix moved) adds its own (review 136 R3) */
static void seed_hardware_config(Key *m)
{
    std::string u = tt_fp::system_uuid(); for (auto &c : u) c = (char)tolower((unsigned char)c);
    std::string g = "{" + u + "}";
    Key *hc = walk(m, u"SYSTEM\\HardwareConfig", true);
    std::string last;
    if (get_sz(hc, u"LastConfig", &last) && last == g) return;
    Key *cfg = walk(m, (u"SYSTEM\\HardwareConfig\\" + utf16(g)).c_str(), true);
    static const struct { const char16_t *name; const char *field; } f[] = {
        { u"BaseBoardManufacturer", "board_vendor" }, { u"BaseBoardProduct", "board_name" }, { u"BaseBoardVersion", "board_version" },
        { u"BIOSReleaseDate", "bios_date" }, { u"BIOSVendor", "bios_vendor" }, { u"BIOSVersion", "bios_version" },
        { u"SystemFamily", "product_family" }, { u"SystemManufacturer", "sys_vendor" }, { u"SystemProductName", "product_name" },
        { u"SystemSKU", "product_sku" }, { u"SystemVersion", "product_version" },
    };
    for (auto &v : f) set_sz(cfg, v.name, tt_fp::dmi(v.field));
    uint32_t id = 0; get_dword(hc, u"LastId", &id);
    if (!last.empty()) id++;
    set_dword(cfg, u"Id", id);
    set_sz(hc, u"LastConfig", g);
    set_dword(hc, u"LastId", id);
}
void seed_identity(Key *m, Key *tk)
{
    uint32_t now = (uint32_t)time(nullptr);
    for (const char16_t *path : { u"Software\\Microsoft\\Windows NT\\CurrentVersion", u"Software\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion" }) {
        Key *nt = walk(m, path, true);
        if (!has(nt, u"ProductId")) set_sz(nt, u"ProductId", tt_fp::product_id());
        if (!has(nt, u"InstallDate")) set_dword(nt, u"InstallDate", now);
        uint32_t date = now; get_dword(nt, u"InstallDate", &date);
        if (!has(nt, u"InstallTime")) set_qword(nt, u"InstallTime", tt_unix_sec_to_ft100(date));
        std::string pid; get_sz(nt, u"ProductId", &pid);
        if (!has(nt, u"DigitalProductId")) { auto b = digital_product_id(pid); set_binary(nt, u"DigitalProductId", b.data(), b.size()); }
        if (!has(nt, u"DigitalProductId4")) { auto b = digital_product_id4(pid, date); set_binary(nt, u"DigitalProductId4", b.data(), b.size()); }
        now = date;   /* the 32-bit view gets the same time */
    }
    for (const char16_t *path : { u"System\\ControlSet001\\Control\\ComputerName\\ComputerName",
                                  u"System\\ControlSet001\\Control\\ComputerName\\ActiveComputerName" }) {
        Key *cn = walk(m, path, true);
        if (!has(cn, u"ComputerName")) set_sz(cn, u"ComputerName", tt_fp::host_computer_name());
    }
    /* the DNS host name (GetComputerNameEx DNS forms, gethostname, GetNetworkParams; was the live host name) */
    Key *tcp = walk(m, u"System\\ControlSet001\\Services\\Tcpip\\Parameters", true);
    if (!has(tcp, u"Hostname")) set_sz(tcp, u"Hostname", tt_fp::host_dns_name());
    if (!has(tcp, u"NV Hostname")) { std::string h; get_sz(tcp, u"Hostname", &h); set_sz(tcp, u"NV Hostname", h); }
    if (!has(tcp, u"Domain")) set_sz(tcp, u"Domain", "");
    seed_mounted_devices(m);
    seed_hardware_config(m);
    /* the nominal clock, once per CPU (review 136 X5): later starts report it even when the host's source moves */
    {
        Key *ck = walk(tk, u"Cpu", true);
        std::string brand; uint32_t v = 0;
        if (!get_sz(ck, u"Brand", &brand) || brand != tt_fp::cpu_brand() || !get_dword(ck, u"MHz", &v) || !v) {
            set_sz(ck, u"Brand", tt_fp::cpu_brand());
            set_dword(ck, u"MHz", tt_fp::cpu_mhz_host());
        }
    }
    /* the reported version: what was seeded is remembered in SECURITY\Runtime\ReportedVersion */
    static const struct { const char16_t *name; const char *now; const char *legacy; } vers[] = {
        { u"CurrentBuild", TT_WIN_BUILD_STR, nullptr }, { u"CurrentBuildNumber", TT_WIN_BUILD_STR, nullptr },
        { u"DisplayVersion", TT_WIN_DISPLAY_VERSION, nullptr }, { u"ReleaseId", TT_WIN_RELEASE_ID, nullptr },
        { u"BuildLab", TT_WIN_BUILDLAB, nullptr }, { u"BuildLabEx", TT_WIN_BUILDLABEX, nullptr },
        { u"BuildBranch", TT_WIN_BUILD_BRANCH, "vb_release" },
    };
    static const char16_t *const views[] = { u"Software\\Microsoft\\Windows NT\\CurrentVersion", u"Software\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion" };
    Key *rv = walk(tk, u"ReportedVersion", true);
    for (auto &v : vers) {
        std::string old, cur;
        bool known = get_sz(rv, v.name, &old);
        for (const char16_t *path : views) {
            Key *nt = walk(m, path, true);
            if (!has(nt, v.name)) set_sz(nt, v.name, v.now);   /* BuildLab(Ex): seeded since this change */
            else if (get_sz(nt, v.name, &cur) && ((known && old != v.now && cur == old) || (!known && v.legacy && cur == v.legacy)))
                set_sz(nt, v.name, v.now);
        }
        if (!known || old != v.now) set_sz(rv, v.name, v.now);
    }
    uint32_t ubr = 0;
    bool known = get_dword(rv, u"UBR", &ubr);
    for (const char16_t *path : views) {
        Key *nt = walk(m, path, true);
        uint32_t u;
        if (known && ubr != TT_WIN_UBR && get_dword(nt, u"UBR", &u) && u == ubr) set_dword(nt, u"UBR", TT_WIN_UBR);
    }
    if (!known || ubr != TT_WIN_UBR) set_dword(rv, u"UBR", TT_WIN_UBR);
}
void merge_missing(Key *dst, const Key *src);
/* an entry's key below its hive (HKLM\... or HKCU\...); create: made when missing */
Key *skeleton_key(const tt_skel_entry &e, bool create)
{
    std::string p = tt_skeleton_expand(e.path);
    Key *root = !strncmp(p.c_str(), "HKCU\\", 5) ? reg.current_user : &reg.machine;
    std::string sub = p.substr(5);
    if (root == &reg.machine && !strncasecmp(sub.c_str(), "System\\CurrentControlSet", 24) &&
        (sub.size() == 24 || sub[24] == '\\'))
        sub.replace(0, 24, "System\\ControlSet001");
    return walk(root, utf16(sub.c_str()).c_str(), create);
}
/* a REG_BINARY entry's bytes: the list's, or the user's binary SID for "{SIDBIN}" */
std::string skeleton_binary(const tt_skel_entry &e)
{
    if (e.len == 8 && !memcmp(e.data, "{SIDBIN}", 8)) return tt_skeleton_sid_binary();
    return std::string(e.data, e.len);
}
/* The keys and values of the Windows skeleton (gen/skeleton.txt, src/skeleton.cpp) the registry lacks, once per version of
 * the list (HKLM\SECURITY\Runtime "Skeleton"): new and existing prefixes; a key or value that exists stays as it is. */
void seed_skeleton(Key *tk)
{
    std::string stamp = tt_skeleton_stamp(), have;
    if (get_sz(tk, u"Skeleton", &have) && have == stamp) return;
    size_t n;
    const tt_skel_entry *t = tt_skeleton_entries(&n);
    for (size_t i = 0; i < n; i++) {
        const tt_skel_entry &e = t[i];
        if (*e.owner || (e.kind != TT_SKEL_KEY && e.kind != TT_SKEL_VALUE)) continue;
        Key *k = skeleton_key(e, true);
        if (!k || e.kind == TT_SKEL_KEY) continue;
        u16 name = utf16(e.name);
        if (has(k, name.c_str())) continue;
        if (e.type == REG_DWORD) { uint32_t d; memcpy(&d, e.data, 4); set_dword(k, name.c_str(), d); }
        else if (e.type == REG_BINARY) { std::string b = skeleton_binary(e); set_binary(k, name.c_str(), b.data(), b.size()); }
        else if (e.type == REG_MULTI_SZ) set_sz(k, name.c_str(), std::string(e.data, e.len), REG_MULTI_SZ);   /* (its NULs; set_sz ends the list) */
        else set_sz(k, name.c_str(), tt_skeleton_expand(e.data), e.type);
    }
    set_sz(tk, u"Skeleton", stamp);
}
void set_link(Key *k);
/* persistent defaults: only written when missing so users/games can change them */
void seed_defaults()
{
    for (Key *uk : { reg.default_user, reg.local_service, reg.network_service }) {
        walk(uk, u"Control Panel\\Desktop", true);
        walk(uk, u"Control Panel\\International", true);
        walk(uk, u"Environment", true);
        walk(uk, u"Software\\Classes", true);
        walk(uk, u"Software\\Microsoft\\Windows\\CurrentVersion", true);
    }
    Key *m = &reg.machine;
    /* CurrentControlSet is a REG_LINK symlink to ControlSet001 (Windows); migrate any pre-existing children */
    Key *cs001 = walk(m, u"System\\ControlSet001", true);
    Key *ccs = walk(m, u"System\\CurrentControlSet", true);
    if (!ccs->children.empty()) {
        if (ccs->link) {
            for (auto &c : ccs->children)
                if (!c.second->vol) merge_missing(child(cs001, c.second->name, true), c.second);
        } else {
            merge_missing(cs001, ccs);
        }
        for (auto &c : ccs->children) { record(OP_DELKEY, c.second); free_tree(c.second); }
        ccs->children.clear();
    }
    if (!ccs->link) set_link(ccs);
    if (!has(ccs, u"SymbolicLinkValue")) {
        static const char16_t ccs_target[] = u"\\REGISTRY\\Machine\\System\\ControlSet001";
        put_value(ccs, u"SymbolicLinkValue", REG_LINK, ccs_target, sizeof(ccs_target) - sizeof(char16_t));
    }
    /* an existing prefix (seeded before) that has no 32-bit registry view yet: see migrate_wow64 */
    /* Titania's own data: HKLM\SECURITY\Runtime, which programs cannot open (find_key). A prefix from before kept it in
     * HKLM\Software\Titania, where any program could read it: moved (bug: a program saw a "Titania" key) */
    Key *tk = walk(m, PRIVATE_KEY, true);
    walk(m, u"SAM\\SAM", true);   /* both listed as on Windows, SAM\SAM closed like SECURITY (sam_root) */
    if (Key *old = walk(m, u"Software\\Titania", false)) {
        Key *sw = old->parent;
        merge_missing(tk, old);   /* values already moved win (an older Titania may have made the old key again) */
        record(OP_DELKEY, old);
        sw->children.erase(lower(old->name));
        free_tree(old);
        touch(sw);
    }
    bool migrate = !has(tk, u"Wow64Views") && has(walk(m, u"Software\\Microsoft\\Windows NT\\CurrentVersion", true), u"ProductName");
    /* the 32-bit view's root (WOW64 registry views) and its Classes keys, as on Windows */
    seed_shared_parents(walk(m, u"Software\\Wow6432Node", true));
    for (const char16_t *k : { u"Software\\Classes\\Wow6432Node\\CLSID", u"Software\\Classes\\Wow6432Node\\Interface",
                              u"Software\\Classes\\Wow6432Node\\DirectShow", u"Software\\Classes\\Wow6432Node\\Media Type",
                              u"Software\\Classes\\Wow6432Node\\MediaFoundation" })
        walk(m, k, true);
    /* Windows NT\CurrentVersion: the same in both views */
    for (const char16_t *path : { u"Software\\Microsoft\\Windows NT\\CurrentVersion", u"Software\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion" }) {
        Key *nt = walk(m, path, true);
        /* the owner Windows setup names: the user (bug: "Titania", also in prefixes seeded before) */
        std::string owner;
        if (!has(nt, u"RegisteredOwner") || (get_sz(nt, u"RegisteredOwner", &owner) && owner == "Titania")) set_sz(nt, u"RegisteredOwner", tt_user_name());
        if (has(nt, u"ProductName")) continue;
        set_sz(nt, u"ProductName", "Windows 10 Pro");
        set_sz(nt, u"EditionID", "Professional");
        set_sz(nt, u"InstallationType", "Client");
        set_sz(nt, u"CurrentVersion", "6.3");
        set_sz(nt, u"CurrentBuild", TT_WIN_BUILD_STR);
        set_sz(nt, u"CurrentBuildNumber", TT_WIN_BUILD_STR);
        set_sz(nt, u"DisplayVersion", TT_WIN_DISPLAY_VERSION);
        set_sz(nt, u"ReleaseId", TT_WIN_RELEASE_ID);
        set_dword(nt, u"CurrentMajorVersionNumber", 10);
        set_dword(nt, u"CurrentMinorVersionNumber", 0);
        set_dword(nt, u"UBR", TT_WIN_UBR);
        set_sz(nt, u"SystemRoot", "C:\\windows");
        set_sz(nt, u"RegisteredOrganization", "");
    }
    seed_identity(m, tk);
    /* the CLR shim's own value (an OS one on Windows, not written by the .NET Framework installer): where the
     * framework directories are (mscoreei.dll looks for the runtime there): Framework64 in the 64-bit view,
     * Framework in the 32-bit one */
    for (bool v32 : { false, true }) {
        Key *nf = walk(m, v32 ? u"Software\\Wow6432Node\\Microsoft\\.NETFramework" : u"Software\\Microsoft\\.NETFramework", true);
        if (!has(nf, u"InstallRoot")) set_sz(nf, u"InstallRoot", v32 ? "C:\\windows\\Microsoft.NET\\Framework\\" : "C:\\windows\\Microsoft.NET\\Framework64\\");
    }
    /* Windows 10's font substitutes: GDI applies them before matching (gdi_text.cpp) */
    Key *fs = walk(m, u"Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes", true);
    if (!has(fs, u"MS Shell Dlg")) {
        static const char16_t *const subst[][2] = {
            { u"Arial Baltic,186", u"Arial,186" }, { u"Arial CE,238", u"Arial,238" }, { u"Arial CYR,204", u"Arial,204" },
            { u"Arial Greek,161", u"Arial,161" }, { u"Arial TUR,162", u"Arial,162" },
            { u"Courier New Baltic,186", u"Courier New,186" }, { u"Courier New CE,238", u"Courier New,238" },
            { u"Courier New CYR,204", u"Courier New,204" }, { u"Courier New Greek,161", u"Courier New,161" },
            { u"Courier New TUR,162", u"Courier New,162" },
            { u"Helv", u"MS Sans Serif" }, { u"Helvetica", u"Arial" }, { u"MS Shell Dlg", u"Microsoft Sans Serif" },
            { u"MS Shell Dlg 2", u"Tahoma" }, { u"Times", u"Times New Roman" }, { u"Tms Rmn", u"MS Serif" },
            { u"Times New Roman Baltic,186", u"Times New Roman,186" }, { u"Times New Roman CE,238", u"Times New Roman,238" },
            { u"Times New Roman CYR,204", u"Times New Roman,204" }, { u"Times New Roman Greek,161", u"Times New Roman,161" },
            { u"Times New Roman TUR,162", u"Times New Roman,162" },
        };
        for (auto &e : subst) {
            std::string v;
            for (const char16_t *c = e[1]; *c; c++) v += (char)*c;
            if (!has(fs, e[0])) set_sz(fs, e[0], v);   /* never overwrite a value the user changed */
        }
    }
    /* the program folders as each view reports them: a 32-bit program's ProgramFilesDir is Program Files (x86) */
    for (int v32 = 0; v32 < 2; v32++) {
        Key *win = walk(m, v32 ? u"Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion" : u"Software\\Microsoft\\Windows\\CurrentVersion", true);
        const char *const dirs[][2] = {
            { "ProgramFilesDir", v32 ? "C:\\Program Files (x86)" : "C:\\Program Files" },
            { "ProgramFilesDir (x86)", "C:\\Program Files (x86)" },
            { "ProgramW6432Dir", "C:\\Program Files" },
            { "CommonFilesDir", v32 ? "C:\\Program Files (x86)\\Common Files" : "C:\\Program Files\\Common Files" },
            { "CommonFilesDir (x86)", "C:\\Program Files (x86)\\Common Files" },
            { "CommonW6432Dir", "C:\\Program Files\\Common Files" },
        };
        for (auto &d : dirs) { u16 n = utf16(d[0]); if (!has(win, n.c_str())) set_sz(win, n.c_str(), d[1]); }
    }
    /* where NVIDIA's NGX (DLSS) finds the driver's nvngx.dll: system32, where proton.cpp links the driver's
     * files (Proton's wine.inf has the same value; written for every GPU, as there) */
    {
        Key *ngx = walk(m, u"Software\\NVIDIA Corporation\\Global\\NGXCore", true);
        if (!has(ngx, u"FullPath")) set_sz(ngx, u"FullPath", "C:\\Windows\\System32");
    }
    for (const char16_t *path : { u"Software\\Microsoft\\DirectX", u"Software\\Wow6432Node\\Microsoft\\DirectX" }) {
        Key *dx = walk(m, path, true);
        if (!has(dx, u"Version")) set_sz(dx, u"Version", "4.09.00.0904");
    }
    Key *crypt = walk(m, u"Software\\Microsoft\\Cryptography", true);
    if (!has(crypt, u"MachineGuid")) {
        uint8_t g[16]; if (getentropy(g, 16)) memset(g, 0x42, 16);
        char s[40]; snprintf(s, sizeof s, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                             g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
        set_sz(crypt, u"MachineGuid", s);
    }
    /* Standard Windows CryptoAPI CSPs & Provider Types (matches crypto.cpp CryptEnumProviders/ProviderTypes/GetDefaultProvider). */
    for (const char16_t *cpath : { u"Software\\Microsoft\\Cryptography", u"Software\\Wow6432Node\\Microsoft\\Cryptography" }) {
        Key *ck = walk(m, cpath, true);
        Key *provs = walk(ck, u"Defaults\\Provider", true);
        if (provs->children.empty()) {
            static const struct { const char16_t *name; uint32_t type; const char *dll; } csps[] = {
                { u"Microsoft Base Cryptographic Provider v1.0", 1, "rsaenh.dll" },
                { u"Microsoft Enhanced Cryptographic Provider v1.0", 1, "rsaenh.dll" },
                { u"Microsoft Strong Cryptographic Provider", 1, "rsaenh.dll" },
                { u"Microsoft RSA Signature Cryptographic Provider", 2, "rsaenh.dll" },
                { u"Microsoft Base DSS Cryptographic Provider", 3, "dssenh.dll" },
                { u"Microsoft RSA SChannel Cryptographic Provider", 12, "rsaenh.dll" },
                { u"Microsoft Base DSS and Diffie-Hellman Cryptographic Provider", 13, "dssenh.dll" },
                { u"Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider", 13, "dssenh.dll" },
                { u"Microsoft DH SChannel Cryptographic Provider", 18, "dssenh.dll" },
                { u"Microsoft Enhanced RSA and AES Cryptographic Provider", 24, "rsaenh.dll" },
                { u"Microsoft Enhanced RSA and AES Cryptographic Provider (Prototype)", 24, "rsaenh.dll" },
            };
            for (const auto &p : csps) {
                Key *pk = child(provs, p.name, true);
                set_sz(pk, u"Image Path", p.dll);
                set_dword(pk, u"Type", p.type);
            }
        }
        Key *ptypes = walk(ck, u"Defaults\\Provider Types", true);
        Key *t001 = child(ptypes, u"Type 001", false);
        if (!t001 || !has(t001, u"TypeName")) {
            static const struct { const char16_t *key; const char *tname; const char *dprov; } pts[] = {
                { u"Type 001", "RSA Full (Signature and Key Exchange)", "Microsoft Strong Cryptographic Provider" },
                { u"Type 002", "RSA Signature", "Microsoft RSA Signature Cryptographic Provider" },
                { u"Type 003", "DSS Signature", "Microsoft Base DSS Cryptographic Provider" },
                { u"Type 012", "RSA SChannel", "Microsoft RSA SChannel Cryptographic Provider" },
                { u"Type 013", "DSS Signature with Diffie-Hellman Key Exchange", "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider" },
                { u"Type 018", "Diffie-Hellman SChannel", "Microsoft DH SChannel Cryptographic Provider" },
                { u"Type 024", "RSA Full and AES", "Microsoft Enhanced RSA and AES Cryptographic Provider" },
            };
            for (const auto &pt : pts) {
                Key *tk = child(ptypes, pt.key, true);
                if (!has(tk, u"Name")) set_sz(tk, u"Name", pt.dprov);
                if (!has(tk, u"TypeName")) set_sz(tk, u"TypeName", pt.tname);
            }
        }
    }
    /* MMCSS (avrt.cpp reads the tasks): Windows 10's defaults, once, so tasks removed later stay removed */
    for (const char16_t *path : { u"Software\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile",
                                  u"Software\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile" }) {
    Key *mm = walk(m, path, true);
    if (!has(mm, u"SystemResponsiveness")) {
        set_dword(mm, u"SystemResponsiveness", 20);
        set_dword(mm, u"NetworkThrottlingIndex", 10);
        static const struct { const char16_t *name; const char *cat, *bg, *sfio; uint32_t prio; } tasks[] = {
            { u"Audio", "Medium", "True", "Normal", 6 }, { u"Capture", "Medium", "True", "Normal", 5 },
            { u"Distribution", "Medium", "True", "Normal", 4 }, { u"Games", "Medium", "False", "Normal", 2 },
            { u"Playback", "Medium", "False", "Normal", 3 }, { u"Pro Audio", "High", "False", "Normal", 1 },
            { u"Window Manager", "Medium", "True", "Normal", 5 }, { u"DisplayPostProcessing", "High", "True", "High", 8 },
        };
        for (auto &t : tasks) {
            Key *k = walk(mm, (std::u16string(u"Tasks\\") + t.name).c_str(), true);
            set_dword(k, u"Affinity", 0);
            set_sz(k, u"Background Only", t.bg);
            set_dword(k, u"Clock Rate", 10000);
            set_dword(k, u"GPU Priority", 8);
            set_dword(k, u"Priority", t.prio);
            set_sz(k, u"Scheduling Category", t.cat);
            set_sz(k, u"SFIO Priority", t.sfio);
        }
    }
    }
    walk(m, u"Software\\Classes", true);
    /* HKCR\.ext PerceivedType as a fresh Windows has it (AssocGetPerceivedType's "softcoded" types; the
     * hard-coded ones live in shlwapi). Only the type (the default handlers follow below). Once,
     * keyed on .txt, so types the user removed stay removed. */
    Key *txt = walk(m, u"Software\\Classes\\.txt", true);
    if (!has(txt, u"PerceivedType")) {
        static const struct { const char *type; const char *exts; } perceived[] = {
            { "text", ".asm .asmx .aspx .c .cpp .css .cxx .def .diz .h .hpp .hxx .inc .ini .java .nvr .php3 .pl .plg .ps1xml .sed "
                      ".shtml .sql .text .tsv .txt .x .xml .xsl" },
            { "system", ".386 .chk .drv .local .manifest .ocx .sys .vxd" },
            { "video", ".3g2 .3gp .3gp2 .3gpp .m2t .m2ts .m2v .m4v .mod .mov .mp4 .mp4v .mts .ts .tts .vob" },
            { "audio", ".aac .adt .adts .m4a .m4b .m4p .wpl" },
            { "compressed", ".cab .gz .tar .tgz .wmz .wsz .z" },
            { "document", ".doc .docx .dot .mhtml .odt .pot .ppt .rtf .wri .xls .xlt" },
            { "image", ".wdp" },
        };
        for (auto &p : perceived)
            for (const char *e = p.exts; *e; ) {
                const char *end = strchr(e, ' ');
                if (!end) end = e + strlen(e);
                std::string sub = "Software\\Classes\\" + std::string(e, (size_t)(end - e));
                Key *k = walk(m, utf16(sub.c_str()).c_str(), true);
                if (!has(k, u"PerceivedType")) set_sz(k, u"PerceivedType", p.type);
                e = *end ? end + 1 : end;
            }
    }
    /* default handlers as a fresh Windows has them for text, web pages, Internet shortcuts, web and mail
     * URLs and common documents, with the builtin hostopen.exe (the Linux desktop's handler, xdg-open)
     * where Windows has Notepad, Edge or Photos. Once (keyed on HKLM\SECURITY\Runtime), and only where
     * nothing is registered: a program's own association stays, and handlers removed later stay removed. */
    if (!has(tk, u"DefaultHandlers")) {
        set_dword(tk, u"DefaultHandlers", 1);
        const char *open = "\"C:\\windows\\system32\\hostopen.exe\" \"%1\"";
        static const struct { const char *cls, *name; bool url; } classes[] = {
            { "txtfile", "Text Document", false }, { "htmlfile", "HTML Document", false },
            { "InternetShortcut", "Internet Shortcut", false }, { "pdffile", "PDF Document", false },
            { "pngfile", "PNG File", false }, { "jpegfile", "JPEG Image", false }, { "giffile", "GIF Image", false },
            { "Paint.Picture", "Bitmap Image", false },
            { "http", "URL:HyperText Transfer Protocol", true }, { "https", "URL:HyperText Transfer Protocol with Privacy", true },
            { "mailto", "URL:MailTo Protocol", true }, { "ftp", "URL:File Transfer Protocol", true },
        };
        for (auto &c : classes) {
            Key *k = walk(m, utf16(("Software\\Classes\\" + std::string(c.cls)).c_str()).c_str(), true);
            if (walk(k, u"shell", false)) continue;   /* a handler is registered */
            if (!has(k, u"")) set_sz(k, u"", c.name);
            if (c.url && !has(k, u"URL Protocol")) set_sz(k, u"URL Protocol", "");
            if (!strcmp(c.cls, "InternetShortcut") && !has(k, u"IsShortcut")) set_sz(k, u"IsShortcut", "");
            set_sz(walk(k, u"shell\\open\\command", true), u"", open);
        }
        static const struct { const char *ext, *cls, *type; } exts[] = {
            { ".txt", "txtfile", "text/plain" }, { ".htm", "htmlfile", "text/html" }, { ".html", "htmlfile", "text/html" },
            { ".url", "InternetShortcut", nullptr }, { ".pdf", "pdffile", "application/pdf" },
            { ".png", "pngfile", "image/png" }, { ".jpg", "jpegfile", "image/jpeg" }, { ".jpeg", "jpegfile", "image/jpeg" },
            { ".gif", "giffile", "image/gif" }, { ".bmp", "Paint.Picture", "image/bmp" },
        };
        for (auto &x : exts) {
            Key *k = walk(m, utf16(("Software\\Classes\\" + std::string(x.ext)).c_str()).c_str(), true);
            if (!has(k, u"")) set_sz(k, u"", x.cls);
            if (x.type && !has(k, u"Content Type")) set_sz(k, u"Content Type", x.type);
        }
    }
    /* programs (.exe: exefile, "Application", run as "%1" %*) and Unknown, the class Windows gives a type nothing
     * registered (OpenWith.exe: here the builtin that opens the file in the desktop's handler). Once, where missing. */
    if (!has(tk, u"ProgramHandlers")) {
        set_dword(tk, u"ProgramHandlers", 1);
        Key *x = walk(m, u"Software\\Classes\\.exe", true);
        if (!has(x, u"")) set_sz(x, u"", "exefile");
        if (!has(x, u"Content Type")) set_sz(x, u"Content Type", "application/x-msdownload");
        static const struct { const char16_t *cls; const char *name, *cmd; } h[] = {
            { u"Software\\Classes\\exefile", "Application", "\"%1\" %*" },
            { u"Software\\Classes\\Unknown", nullptr, "C:\\windows\\system32\\OpenWith.exe \"%1\"" },
        };
        for (auto &c : h) {
            Key *k = walk(m, c.cls, true);
            if (walk(k, u"shell", false)) continue;   /* a handler is registered */
            if (c.name && !has(k, u"")) set_sz(k, u"", c.name);
            for (const char16_t *v : { u"shell\\open\\command", c.name ? u"shell\\runas\\command" : u"shell\\openas\\command" })
                set_sz(walk(k, v, true), u"", c.cmd);
        }
    }
    /* the shell link class's ProgID (HKCR\lnkfile\CLSID -> CLSID_ShellLink), which CLSIDFromProgID("lnkfile") finds
     * on Windows. Once, where missing. */
    if (!has(tk, u"LinkProgId")) {
        set_dword(tk, u"LinkProgId", 1);
        Key *c = walk(m, u"Software\\Classes\\lnkfile\\CLSID", true);
        if (!has(c, u"")) set_sz(c, u"", "{00021401-0000-0000-C000-000000000046}");
    }
    /* the OLE Automation type library (stdole2.tlb, src/builtin_programs.cpp) as Windows registers it: TypeLib is shared
     * by both views (win32: SysWOW64, win64: system32); its dispinterfaces in both views' Interface keys go through
     * IDispatch (PSDispatch). Type libraries that import stdole2 find OLE_COLOR, IFontDisp, ... through it. Values
     * someone changed stay. */
    {
        Key *tl = walk(m, u"Software\\Classes\\TypeLib\\{00020430-0000-0000-C000-000000000046}\\2.0", true);
        if (!has(tl, u"")) set_sz(tl, u"", "OLE Automation");
        /* FLAGS and HELPDIR are subkeys with a default value, as RegisterTypeLib writes them (bug, review 110 R2: named values) */
        Key *fl = walk(tl, u"FLAGS", true), *hd = walk(tl, u"HELPDIR", true);
        if (!has(fl, u"")) set_sz(fl, u"", "0");
        if (!has(hd, u"")) set_sz(hd, u"", "C:\\windows\\system32");
        Key *w32 = walk(tl, u"0\\win32", true), *w64 = walk(tl, u"0\\win64", true);
        if (!has(w32, u"")) set_sz(w32, u"", "C:\\windows\\SysWOW64\\stdole2.tlb");
        if (!has(w64, u"")) set_sz(w64, u"", "C:\\windows\\system32\\stdole2.tlb");
        static const struct { const char *iid, *name; } disp[] = {
            { "{BEF6E003-A874-101A-8BBA-00AA00300CAB}", "IFontDisp" }, { "{7BF80981-BF32-101A-8BBB-00AA00300CAB}", "IPictureDisp" },
            { "{4EF6100A-AF88-11D0-9846-00C04FC29993}", "FontEvents" },
        };
        for (const char *view : { "Software\\Classes\\Interface\\", "Software\\Classes\\Wow6432Node\\Interface\\" })
            for (auto &d : disp) {
                Key *k = walk(m, utf16((std::string(view) + d.iid).c_str()).c_str(), true);
                if (!has(k, u"")) set_sz(k, u"", d.name);
                Key *ps = walk(k, u"ProxyStubClsid32", true), *lib = walk(k, u"TypeLib", true);
                if (!has(ps, u"")) set_sz(ps, u"", "{00020420-0000-0000-C000-000000000046}");
                if (!has(lib, u"")) set_sz(lib, u"", "{00020430-0000-0000-C000-000000000046}");
                if (!has(lib, u"Version")) set_sz(lib, u"Version", "2.0");
            }
    }
    /* the Task Scheduler type library: TYPELIB 1 of the taskschd.dll stub files (src/builtin_programs.cpp), registered
     * as Windows has it; src/taskschd.cpp's IDispatch loads it with LoadRegTypeLib */
    {
        Key *tl = walk(m, u"Software\\Classes\\TypeLib\\{E34CB9F1-C7F7-424C-BE29-027DCC09363A}\\1.0", true);
        if (!has(tl, u"")) set_sz(tl, u"", "TaskScheduler 1.1 Type Library");
        Key *fl = walk(tl, u"FLAGS", true), *hd = walk(tl, u"HELPDIR", true);
        if (!has(fl, u"")) set_sz(fl, u"", "0");
        if (!has(hd, u"")) set_sz(hd, u"", "C:\\windows\\system32");
        Key *w32 = walk(tl, u"0\\win32", true), *w64 = walk(tl, u"0\\win64", true);
        if (!has(w32, u"")) set_sz(w32, u"", "C:\\windows\\SysWOW64\\taskschd.dll");
        if (!has(w64, u"")) set_sz(w64, u"", "C:\\windows\\system32\\taskschd.dll");
        /* its dual interfaces in both views, as RegisterTypeLib writes them: the type library marshaler (PSOAInterface)
         * carries them across apartments (src/orpc_types.cpp, from_typelib) */
        static const struct { const char *iid, *name; } itf[] = {
            { "{2FABA4C7-4DA9-4013-9697-20CC3FD40F85}", "ITaskService" },
            { "{9C86F320-DEE3-4DD1-B972-A303F26B061E}", "IRegisteredTask" },
            { "{86627EB4-42A7-41E4-A4D9-AC33A72F2D52}", "IRegisteredTaskCollection" },
            { "{416D8B73-CB41-4EA1-805C-9BE9A5AC4A74}", "IRegistrationInfo" },
            { "{8CFAC062-A080-4C15-9A88-AA7C2AF80DFC}", "ITaskFolder" },
            { "{79184A66-8664-423F-97F1-637356A5D812}", "ITaskFolderCollection" },
            { "{F5BC8FC5-536D-4F77-B852-FBC1356FDEB6}", "ITaskDefinition" },
            { "{8FD4711D-2D02-4C8C-87E3-EFF699DE127E}", "ITaskSettings" },
            { "{84594461-0053-4342-A8FD-088FABF11F32}", "IIdleSettings" },
            { "{653758FB-7B9A-4F1E-A471-BEEB8E9B834E}", "IRunningTask" },
            { "{6A67614B-6828-4FEC-AA54-6D52E8F1F2DB}", "IRunningTaskCollection" },
            { "{39038068-2B46-4AFD-8662-7BB6F868D221}", "ITaskNamedValuePair" },
            { "{B4EF826B-63C3-46E4-A504-EF69E4F7EA4D}", "ITaskNamedValueCollection" },
            { "{09941815-EA89-4B5B-89E0-2A773801FAC3}", "ITrigger" },
            { "{D537D2B0-9FB3-4D34-9739-1FF5CE7B1EF3}", "IIdleTrigger" },
            { "{72DADE38-FAE4-4B3E-BAF4-5D009AF02B1C}", "ILogonTrigger" },
            { "{754DA71B-4385-4475-9DD9-598294FA3641}", "ISessionStateChangeTrigger" },
            { "{D45B0167-9653-4EEF-B94F-0732CA7AF251}", "IEventTrigger" },
            { "{B45747E0-EBA7-4276-9F29-85C5BB300006}", "ITimeTrigger" },
            { "{126C5CD8-B288-41D5-8DBF-E491446ADC5C}", "IDailyTrigger" },
            { "{5038FC98-82FF-436D-8728-A512A57C9DC1}", "IWeeklyTrigger" },
            { "{97C45EF1-6B02-4A1A-9C0E-1EBFBA1500AC}", "IMonthlyTrigger" },
            { "{77D025A3-90FA-43AA-B52E-CDA5499B946A}", "IMonthlyDOWTrigger" },
            { "{2A9C35DA-D357-41F4-BBC1-207AC1B1F3CB}", "IBootTrigger" },
            { "{4C8FEC3A-C218-4E0C-B23D-629024DB91A2}", "IRegistrationTrigger" },
            { "{85DF5081-1B24-4F32-878A-D9D14DF4CB77}", "ITriggerCollection" },
            { "{7FB9ACF1-26BE-400E-85B5-294B9C75DFD6}", "IRepetitionPattern" },
            { "{BAE54997-48B1-4CBE-9965-D6BE263EBEA4}", "IAction" },
            { "{02820E19-7B98-4ED2-B2E8-FDCCCEFF619B}", "IActionCollection" },
            { "{4C3D624D-FD6B-49A3-B9B7-09CB3CD3F047}", "IExecAction" },
            { "{6D2FD252-75C5-4F66-90BA-2A7D8CC3039F}", "IComHandlerAction" },
            { "{9F7DEA84-C30B-4245-80B6-00E9F646F1B4}", "INetworkSettings" },
            { "{D98D51E5-C9B4-496A-A9C1-18980261CF0F}", "IPrincipal" },
        };
        for (const char *view : { "Software\\Classes\\Interface\\", "Software\\Classes\\Wow6432Node\\Interface\\" })
            for (auto &d : itf) {
                Key *k = walk(m, utf16((std::string(view) + d.iid).c_str()).c_str(), true);
                if (!has(k, u"")) set_sz(k, u"", d.name);
                Key *ps32 = walk(k, u"ProxyStubClsid32", true), *ps = walk(k, u"ProxyStubClsid", true), *lib = walk(k, u"TypeLib", true);
                if (!has(ps32, u"")) set_sz(ps32, u"", "{00020424-0000-0000-C000-000000000046}");
                if (!has(ps, u"")) set_sz(ps, u"", "{00020424-0000-0000-C000-000000000046}");
                if (!has(lib, u"")) set_sz(lib, u"", "{E34CB9F1-C7F7-424C-BE29-027DCC09363A}");
                if (!has(lib, u"Version")) set_sz(lib, u"Version", "1.0");
            }
    }
    walk(m, u"Software\\Classes\\CLSID", true);
    for (const char16_t *sfp : { u"Software\\Classes\\CLSID\\{450D8FBA-AD25-11D0-98A8-0800361B1103}\\ShellFolder",
                                 u"Software\\Classes\\Wow6432Node\\CLSID\\{450D8FBA-AD25-11D0-98A8-0800361B1103}\\ShellFolder" }) {
        Key *mydoc = walk(m, sfp, true);
        if (!has(mydoc, u"Attributes")) set_dword(mydoc, u"Attributes", 0xf080017du);
        if (!has(mydoc, u"CallForAttributes")) set_dword(mydoc, u"CallForAttributes", 0x00000040u);
    }
    /* WIA Device Manager (CLSID_WiaDevMgr / CLSID_WiaDevMgr2) -> AppID LocalService=stisvc (Win11 26100) */
    {
        static const char kWiaAppId[] = "{A1F4E726-8CF1-11D1-BF92-0060081ED811}";
        static const struct { const char *clsid, *name; } wia_cls[] = {
            { "{A1F4E726-8CF1-11D1-BF92-0060081ED811}", "WIA Device Manager" },
            { "{B6C292BC-7C88-41EE-8B54-8EC92617E599}", "WIA Device Manager 2" },
        };
        for (const char *view : { "Software\\Classes\\CLSID\\", "Software\\Classes\\Wow6432Node\\CLSID\\" }) {
            for (const auto &c : wia_cls) {
                Key *k = walk(m, utf16((std::string(view) + c.clsid).c_str()).c_str(), true);
                if (!has(k, u"")) set_sz(k, u"", c.name);
                if (!has(k, u"AppID")) set_sz(k, u"AppID", kWiaAppId);
            }
        }
        Key *aid = walk(m, u"Software\\Classes\\AppID\\{A1F4E726-8CF1-11D1-BF92-0060081ED811}", true);
        if (!has(aid, u"")) set_sz(aid, u"", "WIA Device Manager");
        if (!has(aid, u"LocalService")) set_sz(aid, u"LocalService", "stisvc");
        Key *sti_p = walk(cs001, u"Services\\stisvc\\Parameters", true);
        if (!has(sti_p, u"ServiceDll")) set_sz(sti_p, u"ServiceDll", "%SystemRoot%\\System32\\wiaservc.dll", REG_EXPAND_SZ);
        if (!has(sti_p, u"ServiceMain")) set_sz(sti_p, u"ServiceMain", "ServiceMain");
    }
    walk(m, u"Software\\Microsoft\\Windows NT\\CurrentVersion\\Perflib\\009", true);
    walk(m, u"Software\\Microsoft\\Windows NT\\CurrentVersion\\Perflib\\CurrentLanguage", true);
    walk(m, u"Software\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug", true);
    walk(m, u"Software\\Microsoft\\CTF\\TIP", true);
    walk(m, u"Software\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Perflib\\009", true);
    walk(m, u"Software\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Perflib\\CurrentLanguage", true);
    walk(m, u"Software\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug", true);
    walk(m, u"Software\\Wow6432Node\\Microsoft\\CTF\\TIP", true);
    /* standard Win11 boot/service control values (leading space on SystemStartOptions matches ntoskrnl) */
    Key *ctrl = walk(cs001, u"Control", true);
    if (!has(ctrl, u"SystemStartOptions")) set_sz(ctrl, u"SystemStartOptions", " NOEXECUTE=OPTIN");
    {   /* NUMBER_OF_PROCESSORS + PROCESSOR_*: host CPU identity matching process_env.cpp tt_system_environment() */
        Key *env = walk(cs001, u"Control\\Session Manager\\Environment", true);
        static const long n = [] { long v = sysconf(_SC_NPROCESSORS_ONLN); return v > 0 ? v : 1L; }();
        std::string want = std::to_string(n), have;
        if (!get_sz(env, u"NUMBER_OF_PROCESSORS", &have) || have != want) set_sz(env, u"NUMBER_OF_PROCESSORS", want);
        if (!has(env, u"PROCESSOR_IDENTIFIER") || !has(env, u"PROCESSOR_LEVEL") || !has(env, u"PROCESSOR_REVISION")) {
            unsigned a = 0, b = 0, c = 0, d = 0;
            __get_cpuid(0, &a, &b, &c, &d);
            char vendor[13]; memcpy(vendor, &b, 4); memcpy(vendor + 4, &d, 4); memcpy(vendor + 8, &c, 4); vendor[12] = 0;
            __get_cpuid(1, &a, &b, &c, &d);
            unsigned family = (a >> 8) & 0xF, model = (a >> 4) & 0xF;
            if (family == 0xF) family += (a >> 20) & 0xFF;
            if (family >= 6) model |= ((a >> 16) & 0xF) << 4;
            char lvl[16], rev[16];
            snprintf(lvl, sizeof lvl, "%u", family);
            snprintf(rev, sizeof rev, "%04x", (model << 8 | (a & 0xF)) & 0xFFFF);
            if (!has(env, u"PROCESSOR_IDENTIFIER")) set_sz(env, u"PROCESSOR_IDENTIFIER", tt_fp::cpu_identifier() + ", " + vendor);
            if (!has(env, u"PROCESSOR_LEVEL")) set_sz(env, u"PROCESSOR_LEVEL", lvl);
            if (!has(env, u"PROCESSOR_REVISION")) set_sz(env, u"PROCESSOR_REVISION", rev);
        }
    }
    walk(cs001, u"Hardware Profiles\\Current\\Software", true);   /* HKEY_CURRENT_CONFIG */
    /* FIPS mode off, as BCryptGetFipsAlgorithmMode reports (Vista+ location) */
    Key *fips = walk(cs001, u"Control\\Lsa\\FipsAlgorithmPolicy", true);
    if (!has(fips, u"Enabled")) set_dword(fips, u"Enabled", 0);
    /* Standard Windows keyboard layout registry entries (used by GetKeyboardLayoutNameW callers, user32:input:795) */
    {
        Key *kls = walk(cs001, u"Control\\Keyboard Layouts", true);
        static const struct { const char16_t *klid; const char *file, *text; } layouts[] = {
            { u"00000409", "KBDUS.DLL",  "US" },
            { u"00000407", "KBDGR.DLL",  "German" },
            { u"00000807", "KBDSG.DLL",  "Swiss German" },
            { u"0000040c", "KBDFR.DLL",  "French" },
            { u"0000080c", "KBDBE.DLL",  "Belgian French" },
            { u"00000809", "KBDUK.DLL",  "United Kingdom" },
            { u"00001809", "KBDIR.DLL",  "Irish" },
            { u"00001009", "KBDCA.DLL",  "Canadian French" },
            { u"0000040a", "KBDSP.DLL",  "Spanish" },
            { u"0000080a", "KBDLA.DLL",  "Latin American" },
            { u"00000816", "KBDPO.DLL",  "Portuguese" },
            { u"00000416", "KBDBR.DLL",  "Portuguese (Brazil ABNT)" },
            { u"00000410", "KBDIT.DLL",  "Italian" },
            { u"00000413", "KBDNE.DLL",  "Dutch" },
            { u"0000041d", "KBDSW.DLL",  "Swedish" },
            { u"00000414", "KBDNO.DLL",  "Norwegian" },
            { u"00000406", "KBDDA.DLL",  "Danish" },
            { u"0000040b", "KBDFI.DLL",  "Finnish" },
            { u"0000040f", "KBDIC.DLL",  "Icelandic" },
            { u"00000415", "KBDPL1.DLL", "Polish (Programmers)" },
            { u"00000405", "KBDCZ.DLL",  "Czech" },
            { u"0000041b", "KBDSL.DLL",  "Slovak" },
            { u"0000040e", "KBDHU.DLL",  "Hungarian" },
            { u"00000424", "KBDCR.DLL",  "Slovenian" },
            { u"0000041a", "KBDCR.DLL",  "Standard" },
            { u"0000081a", "KBDYCL.DLL", "Serbian (Latin)" },
            { u"00000418", "KBDRO.DLL",  "Romanian (Legacy)" },
            { u"00000402", "KBDBGPH.DLL","Bulgarian (Typewriter)" },
            { u"00000408", "KBDHE.DLL",  "Greek" },
            { u"0000041f", "KBDTUQ.DLL", "Turkish Q" },
            { u"00000419", "KBDRU.DLL",  "Russian" },
            { u"00000422", "KBDUR.DLL",  "Ukrainian" },
            { u"00000423", "KBDBLR.DLL", "Belarusian" },
            { u"00000425", "KBDEST.DLL", "Estonian" },
            { u"00000426", "KBDLV.DLL",  "Latvian" },
            { u"00000427", "KBDLT1.DLL", "Lithuanian" },
            { u"0000040d", "KBDHEB.DLL", "Hebrew" },
            { u"00000401", "KBDA1.DLL",  "Arabic (101)" },
            { u"00000429", "KBDFA.DLL",  "Persian" },
            { u"00000411", "KBDJPN.DLL", "Japanese" },
            { u"00000412", "KBDKOR.DLL", "Korean" },
            { u"00000804", "KBDUS.DLL",  "Chinese (Simplified) - US Keyboard" },
            { u"00000404", "KBDUS.DLL",  "Chinese (Traditional) - US Keyboard" },
            { u"0000041e", "KBDTH0.DLL", "Thai Kedmanee" },
            { u"0000042a", "KBDVNTC.DLL","Vietnamese" },
            { u"00000439", "KBDINDEV.DLL","Devanagari - INSCRIPT" },
        };
        for (const auto &l : layouts) {
            Key *k = walk(kls, l.klid, true);
            if (!has(k, u"Layout File")) set_sz(k, u"Layout File", l.file);
            if (!has(k, u"Layout Text")) set_sz(k, u"Layout Text", l.text);
        }
    }
    /* present on every Windows; Chromium's DNS config watcher refuses to start without them */
    walk(cs001, u"Services\\Tcpip\\Parameters", true);
    walk(cs001, u"Services\\Tcpip6\\Parameters", true);
    walk(cs001, u"Services\\Dnscache\\Parameters", true);
    Key *desk = walk(reg.current_user, u"Control Panel\\Desktop", true);
    if (!has(desk, u"LogPixels")) set_dword(desk, u"LogPixels", 96);
    walk(reg.current_user, u"Software\\Classes", true);   /* HKCR's user half: Windows always has it */
    walk(reg.current_user, u"Software\\AppDataLow", true);   /* Low integrity processes' keys (labelled Low: key_kind) */
    /* Empty primary-monitor key so Chromium queries DirectWrite gamma/contrast while Fontconfig stays live */
    walk(reg.current_user, u"Software\\Microsoft\\Avalon.Graphics\\DISPLAY1", true);
    /* Standard Wine/Proton keys consistent with exposed wine_get_version (anti-cheat Proton allow-path) */
    walk(m, u"Software\\Wine", true);
    walk(m, u"Software\\Wow6432Node\\Wine", true);
    walk(reg.current_user, u"Software\\Wine\\DllOverrides", true);
    walk(reg.current_user, u"Software\\Wine\\Debug", true);
    Key *wine_fonts = walk(reg.current_user, u"Software\\Wine\\Fonts", true);
    if (!has(wine_fonts, u"LogPixels")) set_dword(wine_fonts, u"LogPixels", 96);
    /* the profile directory process.cpp gives USERPROFILE */
    const char *user = tt_user_name();
    std::string profile = std::string("C:\\users\\") + user;
    seed_shell_folders(reg.current_user, user_shell_folders, sizeof user_shell_folders / sizeof *user_shell_folders, true, profile);
    seed_shell_folders(m, common_shell_folders, sizeof common_shell_folders / sizeof *common_shell_folders, false, profile);
    seed_shell_folders(walk(m, u"Software\\Wow6432Node", true), common_shell_folders, sizeof common_shell_folders / sizeof *common_shell_folders, false, profile, u"");
    if (migrate) migrate_wow64();
    if (!has(tk, u"Wow64Views")) set_dword(tk, u"Wow64Views", 1);
    seed_skeleton(tk);
    /* after the list: its entries (Time Zones\UTC) fill only what is missing, so the host zone's key of the same name
     * must not be made before them (a UTC host got "(UTC+00:00) UTC" instead of Windows' names) */
    seed_time_zones(m, tk);
    seed_locale(m, tk);
}

void make_top();
void ensure_loaded()
{
    const pthread_t self = pthread_self();
    for (;;) {
        if (__atomic_load_n(&reg.loaded, __ATOMIC_ACQUIRE)) return;
        if (!reg.init_busy) {
            tt_nosuspend_enter();   /* hold across init_busy so nested hive_lock waits never park holding init_busy */
            pthread_mutex_lock(&reg.init_mu);
            reg.init_owner = self;
            reg.init_busy = true;
            pthread_mutex_unlock(&reg.init_mu);
            break;
        }
        if (pthread_equal(reg.init_owner, self)) return;
        tt_nosuspend_enter();
        RegDropGuard dg;
        pthread_mutex_lock(&reg.init_mu);
        reg_unlock();
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        while (reg.init_busy) {
            if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_nosuspend == 2) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
                pthread_mutex_unlock(&reg.init_mu);
                bool drained = tt_stop_due();
                if (drained) { tt_nosuspend_leave(); tt_nosuspend_enter(); }
                pthread_mutex_lock(&reg.init_mu);
                tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (drained) continue;
            }
            tt_promote_nested_suspend();
            pthread_cond_wait(&reg.init_cv, &reg.init_mu);
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
        pthread_mutex_unlock(&reg.init_mu);
        tt_nosuspend_leave();
        reg_wrlock();
    }
    reg.machine.name = u"MACHINE"; reg.machine.hive = 0;
    reg.users.name = u"USER"; reg.users.depth = USERS_DEPTH;
    /* static roots already start with refs = 1 */
    make_top();
    u16 user_sid_w = utf16(tt_fp::user_sid_string());
    reg.loading = true;
    reg.default_user = walk(&reg.users, u".DEFAULT", true);
    reg.s18_link = walk(&reg.users, u"S-1-5-18", true);
    reg.s18_link->hive = 1;
    reg.s18_link->link = true;
    {
        static const char16_t s18_target[] = u"\\REGISTRY\\USER\\.DEFAULT";
        put_value(reg.s18_link, u"SymbolicLinkValue", REG_LINK, s18_target, sizeof(s18_target) - sizeof(char16_t));
    }
    reg.local_service = walk(&reg.users, u"S-1-5-19", true);
    reg.network_service = walk(&reg.users, u"S-1-5-20", true);
    reg.current_user = walk(&reg.users, user_sid_w.c_str(), true);
    reg.current_user->hive = 1; reg.current_user->depth = 1;
    u16 user_cls_name = user_sid_w + u"_Classes";
    reg.user_classes_link = walk(&reg.users, user_cls_name.c_str(), true);
    reg.user_classes_link->hive = 1;
    reg.user_classes_link->link = true;
    {
        u16 cls_target = u"\\REGISTRY\\USER\\" + user_sid_w + u"\\Software\\Classes";
        put_value(reg.user_classes_link, u"SymbolicLinkValue", REG_LINK, cls_target.data(), cls_target.size() * sizeof(char16_t));
    }
    __atomic_store_n(&have_links, true, __ATOMIC_RELEASE);
    reg.loading = false;
    /* Read /proc boot_id off reg.lock (SIB-PH1-LCK-06); reg.init_busy + tt_nosuspend serialize init. */
    {
        std::string bid;
        bool has_bid = false;
        {
            RegDropGuard dg;
            reg_unlock();
            if (FILE *b = fopen("/proc/sys/kernel/random/boot_id", "re")) {
                has_bid = true;
                if (tt_getline_str(b, bid)) {
                    size_t nl = bid.find('\n');
                    if (nl != std::string::npos) bid.resize(nl);
                } else {
                    bid.clear();
                }
                fclose(b);
            }
            reg_wrlock();
        }
        if (has_bid) reg.boot_id = std::move(bid);
    }
    /* titania --check-prefix never watches nor writes: no registry.gen (it would be created or extended) */
    if (!reg.no_seed) map_gen(true);
    for (int h = 0; h < 2; h++) {
        hive_lock(h, false);
        uint64_t g = reg.gen ? __atomic_load_n(&reg.gen[h], __ATOMIC_ACQUIRE) : 0;
        reload(h);
        if (reg.hv[h].load_err) {   /* else reload has made them */
            reg.loading = true;
            if (h == 0) seed_volatile(&reg.machine); else seed_volatile_user(reg.current_user);
            reg.loading = false;
        }
        if (reg.gen && !reg.hv[h].load_err) reg.hv[h].seen_gen = g;
        hive_unlock(h, false);
    }
    /* the defaults go into the log only where they are missing */
    if (!reg.no_seed) {
        Txn t0(0), t1(1);
        seed_defaults();
    }
    __atomic_store_n(&reg.loaded, true, __ATOMIC_RELEASE);
    pthread_mutex_lock(&reg.init_mu);
    reg.init_busy = false;
    pthread_cond_broadcast(&reg.init_cv);
    pthread_mutex_unlock(&reg.init_mu);
    tt_nosuspend_leave();
}
void refresh_all() { ensure_loaded(); refresh(0); refresh(1); }

/* ------------------------------------------------------------------ handles */

/* predefined keys are 32-bit values sign-extended on Win64 (0xFFFFFFFF80000001) */
HANDLE predefined(HANDLE h)
{
    ULONG_PTR v = (ULONG_PTR)h;
    if (((uint32_t)v & 0xFFFFFF00u) == 0x80000000u) v &= 0xFFFFFFFFu;   /* the upper half is ignored (Windows) */
    return (HANDLE)v;
}

/* RegOverridePredefKey: a predefined key of this process standing for another key */
Key *overrides[6];
Key *root_key(HANDLE h)
{
    h = predefined(h);
    ULONG_PTR v = (ULONG_PTR)h;
    if (v >= 0x80000000u && v <= 0x80000005u && overrides[v - 0x80000000u]) {
        Key *o = overrides[v - 0x80000000u];
        if (!o->deleted) return o;
    }
    if (h == HKEY_LOCAL_MACHINE) return &reg.machine;
    if (h == HKEY_CURRENT_USER) return reg.current_user;
    if (h == HKEY_USERS) return &reg.users;
    if (h == HKEY_CURRENT_CONFIG) return walk(&reg.machine, u"System\\ControlSet001\\Hardware Profiles\\Current", true);
    return nullptr;
}

/* ---- WOW64 registry views ------------------------------------------------------------------
 * As on Windows 7 and later: a 32-bit process sees HKLM\Software through Software\Wow6432Node,
 * except the keys Microsoft lists as shared ("Registry Keys Affected by WOW64"); Software\Classes is
 * shared except CLSID, DirectShow, Interface, Media Type and MediaFoundation, which live in
 * Classes\Wow6432Node (HKLM and HKCU\Software\Classes). The redirection works on the key's full path,
 * like the kernel's: a relative open below a 64-bit handle is redirected too, an explicit
 * Wow6432Node in the path is the 32-bit key in every view, and in the 32-bit view it names the
 * shared key when the key is shared. A handle remembers its view: an open without KEY_WOW64_32KEY/
 * KEY_WOW64_64KEY uses its parent handle's view, else the process's (i386 runtime: 32). The 64-bit
 * view is the tree as stored, so 64-bit processes pay nothing for this. */
#define KEY_WOW64_64KEY 0x0100
#define KEY_WOW64_32KEY 0x0200
#ifdef __i386__
const int NATIVE_VIEW = 32;
#else
const int NATIVE_VIEW = 64;
#endif

/* ---- HKEY_CLASSES_ROOT -------------------------------------------------------------------
 * Windows' merged view: HKCU\Software\Classes over HKLM\Software\Classes. A key opened through HKCR
 * (or a key below one) has two halves at the same path below each Classes key, the user's and the
 * machine's, either of them missing; the 32-bit view's Wow6432Node redirection applies to each half.
 * - Reads: values and subkeys are the union, the user's half winning a name both have.
 * - Writes go to the key the handle stands for: the user's half when it exists, else the machine's
 *   (values set, deleted; security; notifications watch both halves). A half created after the open
 *   (by any process) is found on the next call, as on Windows: key_births says when to look.
 * - A new key goes to the hive where the deepest existing part of its path is, HKLM on a tie
 *   (kernelbase's best ancestor); an unelevated process is denied HKLM there, as on Windows (access checks).
 * - Delete removes the user's key or value first, then (a second delete) the machine's; RegDeleteTree both of every subkey.
 * - With HKCR overridden (RegOverridePredefKey) the override is a plain key. */
struct Cr { bool on = false; Key *user = nullptr, *mach = nullptr; };

/* HKLM\Software\Classes (made when missing, but not for counterpart), HKCU\Software\Classes (nullptr when missing) */
Key *classes_cache[2];
Key *classes_of(int hive, bool create = true)
{
    Key *&c = classes_cache[hive];
    if (c && !c->deleted) return c;
    c = walk(hive ? reg.current_user : &reg.machine, u"Software\\Classes", hive == 0 && create);
    return c;
}
/* the key at k's path below the other hive's Classes key (nullptr: none) */
Key *counterpart(Key *k, int hive)
{
    /* (bug: a key made here notifies, and notify() is what asks, with watches_lock held: the registry hung) */
    Key *from = classes_of(k->hive, false), *to = classes_of(hive, false);
    if (!from || !to) return nullptr;
    std::vector<Key *> chain;
    for (Key *a = k; a != from; a = a->parent) { if (!a) return nullptr; chain.push_back(a); }
    Key *cur = to;
    for (size_t i = chain.size(); i-- > 0 && cur; ) cur = child(cur, chain[i]->name, false);
    return cur;
}
bool hkcr_overridden() { return overrides[0] && !overrides[0]->deleted; }

/* resolve an HKEY (predefined or opened) to a node and its view; caller holds reg.lock. An HKCR key
 * resolves to the key it stands for (the user's half if there is one); cr gets both halves. */
thread_local LONG key_err;   /* why key_of found none */
LONG no_key() { return key_err; }
inline __attribute__((always_inline)) bool reg_needs_write_refresh()
{
    if (!reg.loaded || !reg.gen) return true;
    for (int i = 0; i < 2; i++) {
        if (!reg.hv[i].ex_depth && !reg.hv[i].compacting &&
            __atomic_load_n(&reg.gen[i], __ATOMIC_ACQUIRE) != reg.hv[i].seen_gen)
            return true;
    }
    return false;
}
/* "\REGISTRY" itself (NtOpenKey), above the two trees: can be listed and opened from, nothing else (top_ok: a call that does one of these) */
const DWORD KEY_TRACKED = 0x08000000, KEY_QUERY = 0x1, KEY_SET = 0x2, KEY_CREATE_SUB = 0x4, KEY_ENUM = 0x8, KEY_NOTIFY_ = 0x10, DELETE_ = 0x10000;
Key top_key;
u16 mount_name(const Key *root);
std::string hive_lock_dir()
{
    char *b = (char *)malloc(PATH_MAX);
    if (!b) return std::string();
    std::string r = tt_shared_run_dir("reg-hives", b, PATH_MAX) ? std::string(b) : std::string();
    free(b);
    return r;
}
std::string mount_hold_lock_path(const Key *root)
{
    std::string dir = hive_lock_dir();
    if (dir.empty() || !tt_prefix || !*tt_prefix) return "";
    uint64_t ph = tt_fnv1a_64(tt_prefix, strlen(tt_prefix));
    u16 mn = lower(mount_name(root));
    uint64_t mh = tt_fnv1a_64(mn.data(), mn.size() * sizeof(char16_t));
    char b[96];
    snprintf(b, sizeof b, "/mnt_%016llx_%016llx.lock", (unsigned long long)ph, (unsigned long long)mh);
    return dir + b;
}
std::string app_file_lock_path(const std::string &path)
{
    std::string dir = hive_lock_dir();
    if (dir.empty() || path.empty()) return "";
    /* Canonicalize parent directory + basename so atomic renames (new inode) keep the same lock key */
    std::string canon = path;
    size_t sl = path.rfind('/');
    if (sl != std::string::npos) {
        std::string pd = sl ? path.substr(0, sl) : "/";
        if (char *rp = realpath(pd.c_str(), nullptr)) {
            canon = std::string(rp) + path.substr(sl);
            free(rp);
        }
    }
    uint64_t h = tt_fnv1a_64(canon.data(), canon.size());
    char b[64];
    snprintf(b, sizeof b, "/app_%016llx.lock", (unsigned long long)h);
    return dir + b;
}
int open_hive_lock_fd(const std::string &lp)
{
    if (lp.empty()) return -1;
    int fd = (int)TEMP_FAILURE_RETRY(open(lp.c_str(), O_RDWR | O_CREAT | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        close(fd);
        return -1;
    }
    return fd;
}
void mount_handle_acquire(tt_object *o, Key *k)
{
    if (!k || !k->mounted) return;
    Key *top = k;
    while (top->parent && top->parent->mounted) top = top->parent;
    {
        tt::SysvScopedLock wl(watches_lock);
        for (auto &mh : mount_hrefs) {
            if (mh.root == top) {
                mh.refs++;
                o->u.key.watched = true;
                o->u.key.notify |= 0x20u;
                return;
            }
        }
    }
    int lfd = open_hive_lock_fd(mount_hold_lock_path(top));
    if (lfd >= 0 && tt_flock_eintr_blocked(lfd, LOCK_SH) != 0) { close(lfd); lfd = -1; }
    tt::SysvScopedLock wl(watches_lock);
    for (auto &mh : mount_hrefs) {
        if (mh.root == top) {
            if (lfd >= 0) close(lfd);
            mh.refs++;
            o->u.key.watched = true;
            o->u.key.notify |= 0x20u;
            return;
        }
    }
    if (!tt::try_vec_grow(mount_hrefs, mount_hrefs.size() + 1u)) {
        if (lfd >= 0) close(lfd);
        return;
    }
    key_ref(top);
    mount_hrefs.push_back({ top, 1, lfd });
    o->u.key.watched = true;
    o->u.key.notify |= 0x20u;
}

Key *key_of(HANDLE h, int *view = nullptr, Cr *cr = nullptr, bool top_ok = false, DWORD want_access = 0, DWORD *access_out = nullptr, tt::Ref *obj_out = nullptr)
{
    key_err = ERROR_INVALID_HANDLE;
    if (access_out) *access_out = 0;
    if (obj_out) *obj_out = tt::Ref();
    refresh_all();   /* other processes' changes first */
    if (predefined(h) == HKEY_CLASSES_ROOT && !hkcr_overridden()) {
        if (__builtin_expect(!reg.classes_builtin_loaded && tt_reg_depth > 0 && tt_reg_app && !reg.no_seed, 0))
            ensure_classes_builtin_locked();
        if (view) *view = NATIVE_VIEW;
        Key *u = classes_of(1), *m = classes_of(0);
        if (u) ensure_values(u);
        if (m) ensure_values(m);
        if (cr) { cr->on = true; cr->user = u; cr->mach = m; }
        return u ? u : m;
    }
    if (Key *r = root_key(h)) { if (view) *view = NATIVE_VIEW; ensure_values(r); return r; }
    DWORD a = 0;
    tt::Ref o = tt_ref_rights(h, TT_OBJ_KEY, &a);
    if (!o) return nullptr;
    if (access_out) *access_out = a;
    if (want_access) {
        /* Windows ObReferenceObjectByHandle checks granted handle access before Cm checks Key->Delete */
        if ((a & KEY_TRACKED) && (a & want_access) != want_access) { key_err = ERROR_ACCESS_DENIED; return nullptr; }
    }
    if (o->u.key.pend) {   /* a key handle from another process (tt_key_import): its key, now that the registry is here */
        const char *p = o->u.key.pend;
        u16 wpath = utf16(p + 1);
        if (p[0] == 'M' && !reg.classes_builtin_loaded && tt_reg_depth > 0 && tt_reg_app && !reg.no_seed &&
            path_reaches_machine_classes(&reg.machine, wpath.c_str(), 64))
            ensure_classes_builtin_locked();
        Key *k = walk(p[0] == 'M' ? &reg.machine : &reg.users, wpath.c_str(), false);   /* (a NUL in a name travels as NAME_NUL) */
        free(o->u.key.pend); o->u.key.pend = nullptr;
        if (k) { key_ref(k); o->u.key.watched = true; mount_handle_acquire(o.get(), k); }
        if (o->u.key.cr_user || !o->u.key.cr) o->u.key.node = k; else o->u.key.mnode = k;
        o->u.key.cr_gen = key_births - 1;   /* the other half: looked for below */
    }
    if (view) *view = o->u.key.view ? o->u.key.view : NATIVE_VIEW;
    Key *k = (Key *)o->u.key.node;
    if (o->u.key.cr) {
        if (__builtin_expect(!reg.classes_builtin_loaded && tt_reg_depth > 0 && tt_reg_app && !reg.no_seed, 0))
            ensure_classes_builtin_locked();
        /* the half the handle was opened on decides whether the key is deleted; the other half is
         * looked for again when it is missing or deleted (re-registered: deleted, then created again) */
        Key *m = (Key *)o->u.key.mnode;
        Key *prim = o->u.key.cr_user ? k : m;
        if (!prim || prim->deleted) { key_err = ERROR_KEY_DELETED; return nullptr; }
        Key *&other = o->u.key.cr_user ? m : k;
        if ((!other || other->deleted) && o->u.key.cr_gen != key_births) {
            o->u.key.cr_gen = key_births;
            Key *old_other = other;
            other = counterpart(prim, o->u.key.cr_user ? 0 : 1);
            if (other) { key_ref(other); o->u.key.watched = true; }
            if (old_other) key_unref_deferred(old_other);
            if (o->u.key.cr_user) o->u.key.mnode = m; else o->u.key.node = k;
        }
        if (k && k->deleted) k = nullptr;
        if (m && m->deleted) m = nullptr;
        if (k) ensure_values(k);
        if (m) ensure_values(m);
        if (cr) { cr->on = true; cr->user = k; cr->mach = m; }
        Key *ret = k ? k : m;
        if (ret && obj_out) *obj_out = std::move(o);
        return ret;
    }
    if (!k || k->deleted) { key_err = ERROR_KEY_DELETED; return nullptr; }
    if (k == &top_key && !top_ok) { key_err = ERROR_ACCESS_DENIED; return nullptr; }
    if (__builtin_expect(!reg.classes_builtin_loaded && tt_reg_depth > 0 && tt_reg_app && !reg.no_seed && in_machine_classes(k), 0))
        ensure_classes_builtin_locked();
    ensure_values(k);
    if (obj_out) *obj_out = std::move(o);
    return k;
}
/* Read-only key_of under RegRdLock: stays on rdlock whenever hive gen[] is current and no lazy
 * handle/cache mutation is needed; transparently upgrades to wrlock otherwise. */
Key *key_of_ro(RegRdLock &l, HANDLE h, int *view = nullptr, Cr *cr = nullptr, bool top_ok = false, DWORD want_access = 0, DWORD *access_out = nullptr)
{
    if (access_out) *access_out = 0;
    if (l.wr || reg_needs_write_refresh()) {
        l.upgrade();
        return key_of(h, view, cr, top_ok, want_access, access_out);
    }
    key_err = ERROR_INVALID_HANDLE;
    HANDLE ph = predefined(h);
    if (ph == HKEY_CLASSES_ROOT && !hkcr_overridden()) {
        if (__builtin_expect(!reg.classes_builtin_loaded && tt_reg_depth > 0 && tt_reg_app && !reg.no_seed, 0)) {
            l.upgrade();
            return key_of(h, view, cr, top_ok, want_access, access_out);
        }
        Key *m = classes_cache[0];
        if (!m || m->deleted || m->raw_len) { l.upgrade(); return key_of(h, view, cr, top_ok, want_access, access_out); }
        Key *u = (classes_cache[1] && !classes_cache[1]->deleted) ? classes_cache[1]
                                                                  : walk(reg.current_user, u"Software\\Classes", false);
        if (u && u->raw_len) { l.upgrade(); return key_of(h, view, cr, top_ok, want_access, access_out); }
        if (view) *view = NATIVE_VIEW;
        if (cr) { cr->on = true; cr->user = u; cr->mach = m; }
        return u ? u : m;
    }
    if (ph == HKEY_CURRENT_CONFIG && !(overrides[5] && !overrides[5]->deleted)) {
        Key *cc = walk(&reg.machine, u"System\\ControlSet001\\Hardware Profiles\\Current", false);
        if (!cc || cc->raw_len) { l.upgrade(); return key_of(h, view, cr, top_ok, want_access, access_out); }
        if (view) *view = NATIVE_VIEW;
        return cc;
    }
    if (Key *r = root_key(h)) {
        if (r->raw_len) { l.upgrade(); return key_of(h, view, cr, top_ok, want_access, access_out); }
        if (view) *view = NATIVE_VIEW;
        return r;
    }
    bool need_upgrade = false;
    Key *ret = nullptr;
    {
        DWORD a = 0;
        tt::Ref o = tt_ref_rights(h, TT_OBJ_KEY, &a);
        if (!o) return nullptr;
        if (access_out) *access_out = a;
        if (want_access) {
            if ((a & KEY_TRACKED) && (a & want_access) != want_access) { key_err = ERROR_ACCESS_DENIED; return nullptr; }
        }
        if (o->u.key.pend) {
            need_upgrade = true;
        } else {
            if (view) *view = o->u.key.view ? o->u.key.view : NATIVE_VIEW;
            Key *k = (Key *)o->u.key.node;
            if (o->u.key.cr) {
                if (__builtin_expect(!reg.classes_builtin_loaded && tt_reg_depth > 0 && tt_reg_app && !reg.no_seed, 0)) {
                    need_upgrade = true;
                } else {
                Key *m = (Key *)o->u.key.mnode;
                Key *prim = o->u.key.cr_user ? k : m;
                if (!prim || prim->deleted) { key_err = ERROR_KEY_DELETED; return nullptr; }
                Key *other = o->u.key.cr_user ? m : k;
                if ((!other || other->deleted) && o->u.key.cr_gen != key_births) {
                    need_upgrade = true;
                } else {
                    if (k && k->deleted) k = nullptr;
                    if (m && m->deleted) m = nullptr;
                    if ((k && k->raw_len) || (m && m->raw_len)) {
                        need_upgrade = true;
                    } else {
                        if (cr) { cr->on = true; cr->user = k; cr->mach = m; }
                        ret = k ? k : m;
                    }
                }
                }
            } else {
                if (!k || k->deleted) { key_err = ERROR_KEY_DELETED; return nullptr; }
                if (k == &top_key && !top_ok) { key_err = ERROR_ACCESS_DENIED; return nullptr; }
                if (k->raw_len || (!reg.classes_builtin_loaded && tt_reg_depth > 0 && tt_reg_app && !reg.no_seed && in_machine_classes(k)))
                    need_upgrade = true;
                else ret = k;
            }
        }
    }
    if (need_upgrade) {
        l.upgrade();
        return key_of(h, view, cr, top_ok, want_access, access_out);
    }
    return ret;
}

HANDLE new_handle(Key *k, int view = NATIVE_VIEW, DWORD access = 0, bool already_ref = false, bool inherit = false, tt::Ref *out_obj = nullptr)
{
    tt_object *o = tt_object_new(TT_OBJ_KEY);
    if (!o) { if (already_ref) key_unref_deferred(k); return nullptr; }   /* out of memory: the caller's ERROR_NO_SYSTEM_RESOURCES, as a full handle table */
    o->u.key.node = k;
    o->u.key.view = view;
    if (k) { if (!already_ref) key_ref(k); o->u.key.watched = true; }
    if (__builtin_expect(__atomic_load_n(&app_refs_n, __ATOMIC_ACQUIRE), 0) && k) {
        Key *top = k;
        while (top->parent) top = top->parent;
        tt::SysvScopedLock wl(watches_lock);
        for (auto &a : app_refs) {
            if (a.root == top) {
                a.refs++;
                o->u.key.watched = true;
                o->u.key.notify |= 0x40u;
                break;
            }
        }
    }
    if (k && k->mounted) mount_handle_acquire(o, k);
    tt::Ref pin(out_obj && tt_object_try_ref(o) ? o : nullptr);
    HANDLE h = tt_handle_alloc_counted(o, access, inherit, /*counted=*/false);
    if (!h) { tt_object_release(o); return nullptr; }   /* a full handle table: nullptr, the caller's ERROR_NO_SYSTEM_RESOURCES (Windows: STATUS_INSUFFICIENT_RESOURCES; bug: leaked, success with no handle) */
    if (out_obj) *out_obj = std::move(pin);
    return h;
}
/* a key opened through HKEY_CLASSES_ROOT: its value has bit 1 set ((h & 3) == 2, Windows; Wine's
 * test_classesroot_mask), the tag bits every handle lookup ignores */
HANDLE new_cr_handle(Key *user, Key *mach, int view, DWORD access = 0, uint32_t kb = key_births, bool already_ref = false, bool inherit = false)
{
    tt_object *o = tt_object_new(TT_OBJ_KEY);
    if (!o) { if (already_ref) { key_unref_deferred(user); key_unref_deferred(mach); } return nullptr; }   /* (as new_handle) */
    o->u.key.node = user;
    o->u.key.mnode = mach;
    o->u.key.view = view;
    o->u.key.cr = true;
    o->u.key.cr_user = user != nullptr;   /* the half it is opened on: the user's when it has one */
    o->u.key.cr_gen = kb;
    if (user || mach) { if (!already_ref) { key_ref(user); key_ref(mach); } o->u.key.watched = true; }
    HANDLE h = tt_handle_alloc_counted(o, access, inherit, /*counted=*/false);
    if (!h) tt_object_release(o);
    return h ? (HANDLE)((uintptr_t)h | 2) : h;
}

/* the view of an open: its own KEY_WOW64_* flag, else the parent's. Both flags: the one that is not
 * the process's own (as Wine) */
int open_view(DWORD sam, int parent_view)
{
    DWORD w = sam & (KEY_WOW64_32KEY | KEY_WOW64_64KEY);
    if (!w) return parent_view;
    if (w == KEY_WOW64_32KEY) return 32;
    if (w == KEY_WOW64_64KEY) return 64;
    return NATIVE_VIEW == 64 ? 32 : 64;
}

struct Comp { const char16_t *s; size_t n; };
const char16_t WOW_NODE[] = u"Wow6432Node";
/* ASCII case-insensitive comparison of a key name with a plain ASCII name of len characters */
bool comp_is(const Comp &c, const char *name, size_t len)
{
    if (c.n != len) return false;
    for (size_t i = 0; i < len; i++) {
        char16_t a = c.s[i], b = (char16_t)(unsigned char)name[i];
        if (a >= u'A' && a <= u'Z') a = (char16_t)(a + 32);
        if (b >= u'A' && b <= u'Z') b = (char16_t)(b + 32);
        if (a != b) return false;
    }
    return true;
}
bool comp_is(const Comp &c, const char *name) { return comp_is(c, name, strlen(name)); }
/* the subkeys of Software\Classes that 32-bit programs see in Classes\Wow6432Node */
bool classes_redirected(const Comp &c)
{
    return comp_is(c, "CLSID") || comp_is(c, "Interface") || comp_is(c, "DirectShow") || comp_is(c, "Media Type") || comp_is(c, "MediaFoundation");
}
/* HKLM\Software\... keys both views share (Windows 7+, "Registry Keys Affected by WOW64"), as a tree
 * below Software: a node with no children is a shared key (and everything below it) */
struct SharedNode { const char *name; size_t len; const SharedNode *kids; size_t nkids; };
#define SN(n) { n, sizeof n - 1, nullptr, 0 }
#define SNK(n, k) { n, sizeof n - 1, k, sizeof k / sizeof *k }
const SharedNode sh_calais[] = { SN("Current"), SN("Readers") };
const SharedNode sh_crypto[] = { SNK("Calais", sh_calais), SN("Services") };
const SharedNode sh_ctf[] = { SN("SystemShared"), SN("TIP") };
const SharedNode sh_notepad[] = { SN("DefaultFonts") };
const SharedNode sh_tools[] = { SN("MSInfo") };
const SharedNode sh_cursors[] = { SN("Schemes") };
const SharedNode sh_cpanel[] = { SNK("Cursors", sh_cursors) };
const SharedNode sh_explorer[] = { SN("AutoplayHandlers"), SN("DriveIcons"), SN("KindMap") };
const SharedNode sh_telephony[] = { SN("Locations") };
const SharedNode sh_win_cv[] = { SN("App Paths"), SNK("Control Panel", sh_cpanel), SNK("Explorer", sh_explorer), SN("Group Policy"), SN("MMDevices"),
                                 SN("Policies"), SN("PreviewHandlers"), SN("Setup"), SNK("Telephony", sh_telephony) };
const SharedNode sh_win[] = { SNK("CurrentVersion", sh_win_cv) };
const SharedNode sh_nt_cv[] = { SN("Console"), SN("FontDpi"), SN("FontLink"), SN("FontMapper"), SN("Fonts"), SN("FontSubstitutes"),
                                SN("Gre_Initialize"), SN("Image File Execution Options"), SN("Language Pack"), SN("NetworkCards"),
                                SN("Perflib"), SN("Ports"), SN("Print"), SN("ProfileList"), SN("Time Zones") };
const SharedNode sh_nt[] = { SNK("CurrentVersion", sh_nt_cv) };
const SharedNode sh_ms[] = { SN("COM3"), SNK("Cryptography", sh_crypto), SNK("CTF", sh_ctf), SN("DFS"), SN("Driver Signing"),
                             SN("EnterpriseCertificates"), SN("EventSystem"), SN("MSMQ"), SN("Non-Driver Signing"), SNK("Notepad", sh_notepad),
                             SN("OLE"), SN("RAS"), SN("RPC"), SNK("Shared Tools", sh_tools), SN("SystemCertificates"), SN("TermServLicensing"),
                             SN("Transaction Server"), SNK("Windows", sh_win), SNK("Windows NT", sh_nt) };
const SharedNode sh_software[] = { SN("Clients"), SNK("Microsoft", sh_ms), SN("Policies"), SN("RegisteredApplications") };
#undef SN
#undef SNK
/* ---- LOGIC-4: lazy in-memory built-in COM classes & ProgIDs below HKLM\Software\Classes ---- */
std::unordered_set<u16> builtin_classes_rels;

Key *machine_classes_ro()
{
    Key *c = classes_cache[0];
    if (c && !c->deleted) return c;
    return walk(&reg.machine, u"Software\\Classes", false);
}

bool in_machine_classes(const Key *k)
{
    Key *c = machine_classes_ro();
    if (!c || !k || k->hive != 0) return false;
    for (const Key *a = k; a; a = a->parent) if (a == c) return true;
    return false;
}

bool path_reaches_machine_classes(Key *p, const char16_t *sub, int view)
{
    (void)view;
    if (!p) return false;
    if (in_machine_classes(p)) return true;
    if (!sub || !*sub) return false;
    const bool is_soft = p->parent == &reg.machine && comp_is({ p->name.data(), p->name.size() }, "Software", 8);
    const bool is_wow = p->parent && p->parent->parent == &reg.machine &&
                        comp_is({ p->parent->name.data(), p->parent->name.size() }, "Software", 8) &&
                        comp_is({ p->name.data(), p->name.size() }, "Wow6432Node", 11);
    if (p != &reg.machine && p != &top_key && !is_soft && !is_wow) return false;
    auto next_comp = [](const char16_t *&s) -> Comp {
        while (*s == u'\\') s++;
        const char16_t *b = s;
        while (*s && *s != u'\\') s++;
        return { b, (size_t)(s - b) };
    };
    const char16_t *s = sub;
    if (p == &top_key) {
        if (!comp_is(next_comp(s), "MACHINE", 7)) return false;
        p = &reg.machine;
    }
    if (p == &reg.machine) {
        if (!comp_is(next_comp(s), "Software", 8)) return false;
    }
    Comp c = next_comp(s);
    if (comp_is(c, "Classes", 7)) return true;
    if (!is_wow && comp_is(c, "Wow6432Node", 11))
        return comp_is(next_comp(s), "Classes", 7);
    return false;
}

bool is_classes_container(const Key *k)
{
    Key *cls = machine_classes_ro();
    if (!cls || !k) return false;
    if (k == cls) return true;
    if (k->parent == cls) {
        Comp c = { k->name.data(), k->name.size() };
        return comp_is(c, "CLSID", 5) || comp_is(c, "Wow6432Node", 11);
    }
    if (k->parent && k->parent->parent == cls &&
        comp_is({ k->parent->name.data(), k->parent->name.size() }, "Wow6432Node", 11) &&
        comp_is({ k->name.data(), k->name.size() }, "CLSID", 5))
        return true;
    return false;
}

bool classes_rel_path(const Key *k, u16 *out)
{
    Key *cls = machine_classes_ro();
    if (!cls || !k || k->hive != 0) return false;
    std::vector<const u16 *> parts;
    const Key *a = k;
    for (; a && a != cls; a = a->parent) parts.push_back(&a->name);
    if (a != cls || parts.empty()) return false;
    out->clear();
    for (size_t i = parts.size(); i-- > 0;) {
        if (!out->empty()) *out += u'\\';
        *out += lower(*parts[i]);
    }
    return true;
}

void record_builtin_classes_rels(const std::vector<tt_com_builtin_reg_class> &classes,
                                 const std::vector<tt_com_builtin_reg_progid> &progids)
{
    if (!builtin_classes_rels.empty()) return;
    static const char16_t *const pfxs[2] = { u"clsid\\", u"wow6432node\\clsid\\" };
    for (const char16_t *pfx : pfxs) {
        for (const auto &c : classes) {
            u16 entry_rel = u16(pfx) + lower(utf16(c.clsid));
            builtin_classes_rels.insert(entry_rel);
            if (c.dll) builtin_classes_rels.insert(entry_rel + u"\\inprocserver32");
            if (c.local_server) builtin_classes_rels.insert(entry_rel + u"\\localserver32");
            if (c.progid) builtin_classes_rels.insert(entry_rel + u"\\progid");
            if (c.ver_indep_progid) builtin_classes_rels.insert(entry_rel + u"\\versionindependentprogid");
        }
    }
    for (const auto &p : progids) {
        u16 entry_rel = lower(utf16(p.progid));
        builtin_classes_rels.insert(entry_rel);
        builtin_classes_rels.insert(entry_rel + u"\\clsid");
        if (p.curver) builtin_classes_rels.insert(entry_rel + u"\\curver");
    }
}

void ensure_builtin_classes_rels()
{
    if (!builtin_classes_rels.empty()) return;
    std::vector<tt_com_builtin_reg_class> classes;
    std::vector<tt_com_builtin_reg_progid> progids;
    tt_com_builtin_reg_entries(classes, progids);
    record_builtin_classes_rels(classes, progids);
}

void synthesize_classes_builtin(Key *machine_root)
{
    if (!machine_root || reg.no_seed) return;
    std::vector<tt_com_builtin_reg_class> classes;
    std::vector<tt_com_builtin_reg_progid> progids;
    tt_com_builtin_reg_entries(classes, progids);
    record_builtin_classes_rels(classes, progids);

    std::unordered_set<u16> deleted;
    if (Key *dk = walk(machine_root, u"SECURITY\\Runtime\\ClassesDeleted", false)) {
        ensure_values(dk);
        for (auto &kv : dk->values) deleted.insert(kv.first);
    }
    auto is_deleted = [&](const u16 &rel) -> bool {
        if (deleted.empty()) return false;
        if (deleted.count(rel)) return true;
        for (size_t pos = rel.find(u'\\'); pos != u16::npos; pos = rel.find(u'\\', pos + 1))
            if (deleted.count(rel.substr(0, pos))) return true;
        return false;
    };

    bool was_loading = reg.loading;
    reg.loading = true;
    Key *cls_root = walk(machine_root, u"Software\\Classes", true);
    if (cls_root && machine_root == &reg.machine) classes_cache[0] = cls_root;
    if (cls_root) {
        auto mk_b = [](Key *parent, const u16 &name) -> Key * {
            Key *k = child(parent, name, true);
            if (k) k->builtin = true;
            return k;
        };
        struct ViewSpec { const char16_t *clsid_path; const char16_t *rel_pfx; const char *sys_dir; };
        static const ViewSpec views[2] = {
            { u"CLSID", u"clsid\\", "C:\\windows\\system32\\" },
            { u"Wow6432Node\\CLSID", u"wow6432node\\clsid\\", "C:\\windows\\SysWOW64\\" },
        };
        for (const auto &v : views) {
            Key *clsid_parent = walk(cls_root, v.clsid_path, false);
            if (!clsid_parent) {
                if (v.clsid_path[0] == u'W') {
                    Key *wn = child(cls_root, u"Wow6432Node", false);
                    if (!wn) wn = mk_b(cls_root, u"Wow6432Node");
                    clsid_parent = wn ? mk_b(wn, u"CLSID") : nullptr;
                } else {
                    clsid_parent = mk_b(cls_root, u"CLSID");
                }
            }
            if (!clsid_parent) continue;
            for (const auto &c : classes) {
                u16 guid_w = utf16(c.clsid);
                u16 entry_rel = u16(v.rel_pfx) + lower(guid_w);
                if (child(clsid_parent, guid_w, false) != nullptr) continue;   /* real hive key wins whole */
                if (is_deleted(entry_rel)) continue;
                Key *ck = mk_b(clsid_parent, guid_w);
                if (!ck) continue;
                const char *desc = c.progid ? c.progid : c.name;
                if (desc && *desc) set_sz(ck, u"", desc);
                if (c.dll) {
                    u16 sub_rel = entry_rel + u"\\inprocserver32";
                    if (!is_deleted(sub_rel)) {
                        if (Key *inproc = mk_b(ck, u"InprocServer32")) {
                            set_sz(inproc, u"", std::string(v.sys_dir) + c.dll);
                            if (c.threading_model) set_sz(inproc, u"ThreadingModel", c.threading_model);
                        }
                    }
                }
                if (c.local_server) {
                    u16 sub_rel = entry_rel + u"\\localserver32";
                    if (!is_deleted(sub_rel)) {
                        if (Key *loc = mk_b(ck, u"LocalServer32")) set_sz(loc, u"", c.local_server);
                    }
                }
                if (c.progid) {
                    u16 sub_rel = entry_rel + u"\\progid";
                    if (!is_deleted(sub_rel)) {
                        if (Key *pk = mk_b(ck, u"ProgID")) set_sz(pk, u"", c.progid);
                    }
                }
                if (c.ver_indep_progid) {
                    u16 sub_rel = entry_rel + u"\\versionindependentprogid";
                    if (!is_deleted(sub_rel)) {
                        if (Key *vk = mk_b(ck, u"VersionIndependentProgID")) set_sz(vk, u"", c.ver_indep_progid);
                    }
                }
            }
        }
        for (const auto &p : progids) {
            u16 pid_w = utf16(p.progid);
            u16 entry_rel = lower(pid_w);
            if (child(cls_root, pid_w, false) != nullptr) continue;   /* real hive key wins whole */
            if (is_deleted(entry_rel)) continue;
            Key *pk = mk_b(cls_root, pid_w);
            if (!pk) continue;
            set_sz(pk, u"", p.progid);
            if (!is_deleted(entry_rel + u"\\clsid")) {
                if (Key *ck = mk_b(pk, u"CLSID")) set_sz(ck, u"", p.clsid);
            }
            if (p.curver && !is_deleted(entry_rel + u"\\curver")) {
                if (Key *cv = mk_b(pk, u"CurVer")) set_sz(cv, u"", p.curver);
            }
        }
    }
    reg.loading = was_loading;
}

void ensure_classes_builtin_locked()
{
    refresh_all();
    if (reg.classes_builtin_loaded || reg.no_seed) return;
    synthesize_classes_builtin(&reg.machine);
    reg.classes_builtin_loaded = true;
    key_births++;
    __atomic_add_fetch(&reg_local_gen, 1, __ATOMIC_RELEASE);
}

void strip_builtin_for_apply(Key *hit)
{
    if (!hit || !hit->builtin) return;
    Key *top = hit;
    while (top->parent && top->parent->builtin && !is_classes_container(top->parent))
        top = top->parent;
    for (Key *a = top->parent; a && a->builtin; a = a->parent) a->builtin = false;
    top->builtin = false;
    if (is_classes_container(top)) return;
    drop_raw_values(top);
    top->values.clear();
    top->cls.clear();
    for (auto it = top->children.begin(); it != top->children.end();) {
        if (it->second->builtin) {
            Key *c = it->second;
            it = top->children.erase(it);
            free_tree(c);
        } else {
            ++it;
        }
    }
    notify(top, NOTIFY_NAME | NOTIFY_LAST_SET);
}

void materialize_builtin_tree(Key *k)
{
    if (!k || !k->builtin) return;
    k->builtin = false;
    record(OP_CREATE, k);
    if (!k->cls.empty()) { Value cv; cv.name = k->cls; record(OP_CLASS, k, &cv); }
    ensure_values(k);
    for (const Value *v : in_order(k->values)) record(OP_SET, k, v);
    for (auto &c : k->children) materialize_builtin_tree(c.second);
}

void materialize_builtin(Key *k)
{
    if (!k || !k->builtin) return;
    Key *top = k;
    while (top->parent && top->parent->builtin && !is_classes_container(top->parent))
        top = top->parent;
    std::vector<Key *> anc;
    for (Key *a = top->parent; a && a->builtin; a = a->parent) anc.push_back(a);
    for (size_t i = anc.size(); i-- > 0;) {
        anc[i]->builtin = false;
        record(OP_CREATE, anc[i]);
    }
    if (is_classes_container(top)) {
        top->builtin = false;
        record(OP_CREATE, top);
        return;
    }
    materialize_builtin_tree(top);
}

void mark_deleted_builtin(Key *k)
{
    if (!k || k->hive != 0 || reg.loading) return;
    u16 rel;
    if (!classes_rel_path(k, &rel)) return;
    if (!k->builtin) {
        ensure_builtin_classes_rels();
        if (!builtin_classes_rels.count(rel)) {
            if (!is_classes_container(k)) return;
            for (auto &c : k->children) mark_deleted_builtin(c.second);
            return;
        }
    }
    Key *dk = walk(&reg.machine, u"SECURITY\\Runtime\\ClassesDeleted", true);
    if (dk && !has(dk, rel.c_str())) set_dword(dk, rel.c_str(), 1);
}

/* the parents of shared keys exist in both views on Windows: a 32-bit program opening
 * Microsoft\Cryptography and then Calais below it must find the first one in Wow6432Node */
void seed_shared_parents_below(Key *k, const SharedNode *level, size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (level[i].kids) seed_shared_parents_below(child(k, utf16(level[i].name), true), level[i].kids, level[i].nkids);
}
void seed_shared_parents(Key *wow) { seed_shared_parents_below(wow, sh_software, sizeof sh_software / sizeof *sh_software); }
/* how the path c[0..n) below Software relates to the shared keys: 1 it is one or lies below one, 2 it
 * lies above one (a parent of a shared key), 0 neither */
int shared_rel(const Comp *c, size_t n)
{
    const SharedNode *level = sh_software;
    size_t count = sizeof sh_software / sizeof *sh_software;
    for (size_t i = 0; i < n; i++) {
        const SharedNode *hit = nullptr;
        for (size_t j = 0; j < count && !hit; j++) if (comp_is(c[i], level[j].name, level[j].len)) hit = &level[j];
        if (!hit) return 0;
        if (!hit->kids) return 1;
        level = hit->kids; count = hit->nkids;
    }
    return n ? 2 : 0;
}
bool software_shared(const Comp *c, size_t n) { return shared_rel(c, n) == 1; }
/* the 32-bit view of the top of a path below a hive root (hive 0 HKLM, 1 HKCU): replace c[0..*m)
 * by out[0..*outn); false when the path stays as it is. c has nt <= 8 entries. */
const size_t TOP = 8;
bool classes_view(const Comp *c, size_t nt, size_t b, size_t *m, Comp *out, size_t *outn)
{
    /* c[b - 1] is Classes */
    if (nt <= b) return false;
    if (comp_is(c[b], "Wow6432Node")) {
        if (nt == b + 1 || classes_redirected(c[b + 1])) return false;
        for (size_t i = 0; i < b; i++) out[i] = c[i];   /* a shared key: the explicit Wow6432Node goes */
        *m = b + 1; *outn = b;
        return true;
    }
    if (!classes_redirected(c[b])) return false;
    for (size_t i = 0; i < b; i++) out[i] = c[i];
    out[b] = { WOW_NODE, 11 };
    *m = b; *outn = b + 1;
    return true;
}
bool view32(int hive, const Comp *c, size_t nt, size_t *m, Comp *out, size_t *outn)
{
    if (nt < 1 || !comp_is(c[0], "Software")) return false;
    if (hive == 1) return nt >= 2 && comp_is(c[1], "Classes") && classes_view(c, nt, 2, m, out, outn);
    if (nt == 1) { out[0] = c[0]; out[1] = { WOW_NODE, 11 }; *m = 1; *outn = 2; return true; }
    if (comp_is(c[1], "Wow6432Node")) {
        if (nt == 2) return false;
        if (comp_is(c[2], "Classes")) {
            /* Software\Wow6432Node\Classes is Software\Classes\Wow6432Node (a link on Windows), which the
             * 32-bit view shows as the shared Classes itself, apart from the redirected subkeys */
            out[0] = c[0]; out[1] = c[2];
            *m = 3; *outn = 2;
            if (nt > 3 && classes_redirected(c[3])) { out[2] = { WOW_NODE, 11 }; *outn = 3; }
            return true;
        }
        if (!software_shared(c + 2, nt - 2)) return false;
        out[0] = c[0]; *m = 2; *outn = 1;   /* a shared key: the explicit Wow6432Node goes */
        return true;
    }
    if (comp_is(c[1], "Classes")) return classes_view(c, nt, 2, m, out, outn);
    if (software_shared(c + 1, nt - 1)) return false;
    out[0] = c[0]; out[1] = { WOW_NODE, 11 }; *m = 1; *outn = 2;
    return true;
}
/* the 64-bit view: HKLM\Software\Wow6432Node\Classes is a link to Software\Classes\Wow6432Node */
bool view64(int hive, const Comp *c, size_t nt, size_t *m, Comp *out, size_t *outn)
{
    if (hive != 0 || nt < 3 || !comp_is(c[0], "Software") || !comp_is(c[1], "Wow6432Node") || !comp_is(c[2], "Classes")) return false;
    out[0] = c[0]; out[1] = c[2]; out[2] = { WOW_NODE, 11 };
    *m = 3; *outn = 3;
    return true;
}
/* whether p (below HKLM) and sub may name HKLM\Software\Wow6432Node\Classes or a key below it: the
 * 64-bit view's only rewrite, checked without walking far */
bool maybe_wow_classes(Key *p, const char16_t *sub)
{
    if (p->hive != 0) return false;
    static const char *const want[3] = { "Software", "Wow6432Node", "Classes" };
    Key *chain[3];
    size_t d = 0;
    Key *a = p;
    for (; a && a != &reg.machine && d < 3; a = a->parent) chain[d++] = a;
    if (a != &reg.machine) return false;
    for (size_t i = 0; i < d; i++)
        if (!comp_is({ chain[d - 1 - i]->name.data(), chain[d - 1 - i]->name.size() }, want[i])) return false;
    const char16_t *s = sub;
    for (size_t i = d; i < 3; i++) {
        while (*s == u'\\') s++;
        const char16_t *e = s;
        while (*e && *e != u'\\') e++;
        if (!comp_is({ s, (size_t)(e - s) }, want[i])) return false;
        s = e;
    }
    return true;
}
/* where an open of sub below p in a view starts and the path it walks from there (buf holds a
 * rewritten path). An empty subkey (a reopen) uses p as it is; the 64-bit view rewrites only
 * Software\Wow6432Node\Classes. */
void resolve(Key *p, const char16_t *sub, int view, Key **start, const char16_t **rest, u16 &buf)
{
    *start = p; *rest = sub;
    if (!sub || !*sub) return;
    if (view != 32 && !maybe_wow_classes(p, sub)) return;
    /* HKCU 32-bit view redirects only Software\Classes\... — fast-exit ordinary HKCU opens. */
    if (view == 32 && p == reg.current_user) {
        const char16_t *s = sub;
        while (*s == u'\\') s++;
        const char16_t *e = s;
        while (*e && *e != u'\\') e++;
        if (!comp_is({ s, (size_t)(e - s) }, "Software", 8)) return;
        s = e;
        while (*s == u'\\') s++;
        e = s;
        while (*e && *e != u'\\') e++;
        if (!comp_is({ s, (size_t)(e - s) }, "Classes", 7)) return;
    }
    size_t d = 0;
    Key *a = p;
    for (; a && a != &reg.machine && a != reg.current_user; a = a->parent) d++;
    if (!a) return;   /* not below HKLM or HKCU: nothing is redirected */
    int hive = a == &reg.machine ? 0 : 1;
    Key *small[33];
    std::vector<Key *> big;
    Key **anc = small;   /* anc[i]: the key at depth i (anc[0] the hive root, anc[d] p) */
    if (d >= 33) { big.resize(d + 1); anc = big.data(); }
    { Key *b = p; for (size_t i = d + 1; i-- > 0; ) { anc[i] = b; b = b->parent; } }
    /* the top components: the ancestors' names, then the subkey's */
    Comp c[TOP];
    size_t nt = 0;
    for (; nt < d && nt < TOP; nt++) c[nt] = { anc[nt + 1]->name.data(), anc[nt + 1]->name.size() };
    const char16_t *s = sub;
    while (nt < TOP) {
        while (*s == u'\\') s++;
        if (!*s) break;
        const char16_t *e = s;
        while (*e && *e != u'\\') e++;
        c[nt++] = { s, (size_t)(e - s) };
        s = e;
    }
    Comp out[TOP + 1] = {};
    size_t m = 0, outn = 0;
    if (!(view == 32 ? view32(hive, c, nt, &m, out, &outn) : view64(hive, c, nt, &m, out, &outn))) return;
    size_t k = 0;   /* the first component that changes */
    while (k < m && k < outn && out[k].s == c[k].s && out[k].n == c[k].n) k++;
    /* the usual case, without building a path: walk the rewritten top components from the deepest key
     * both paths share; the rest is sub from component m on (or all of sub after the ancestors) */
    if (m < nt || nt < TOP) {
        size_t from = k <= d ? k : d;
        Key *cur = anc[from];
        for (size_t i = from; i < outn && cur; i++) cur = child(cur, { out[i].s, out[i].n }, false);
        for (size_t i = m; i < d && cur; i++) cur = child(cur, anc[i + 1]->name, false);
        if (cur) {
            *start = cur;
            *rest = m >= d ? (m < nt ? c[m].s : u"") : sub;
            return;
        }
    }
    /* a key on the way is missing (a create makes it): the whole rewritten path from that key */
    buf.clear();
    auto add = [&](const char16_t *str, size_t n) { if (!buf.empty()) buf += u'\\'; buf.append(str, n); };
    for (size_t i = k; i < outn; i++) add(out[i].s, out[i].n);
    for (size_t i = m; i < nt; i++) add(c[i].s, c[i].n);
    if (nt == TOP) {   /* components past the top ones: more ancestors, then the rest of sub */
        for (size_t i = TOP; i < d; i++) add(anc[i + 1]->name.data(), anc[i + 1]->name.size());
        while (*s == u'\\') s++;
        if (*s) add(s, tt_wcslen((const WCHAR *)s));
    }
    *start = anc[k <= d ? k : d];
    if (k > d) {   /* the change lies inside sub: keep the subkey components before it */
        u16 head;
        for (size_t i = d; i < k; i++) { if (!head.empty()) head += u'\\'; head.append(c[i].s, c[i].n); }
        if (!head.empty()) buf = buf.empty() ? head : head + u'\\' + buf;
    }
    *rest = buf.c_str();
}

/* Program pointers are checked before they are used (ERROR_NOACCESS, as Windows' Reg* report a fault): a fault in here
 * would be one of the runtime, with the registry lock held. No upper address limit: Titania's own callers pass theirs. */
inline bool mem_in(const void *p, size_t n)
{
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    uint8_t b;
    if (!n) return true;
    if (last < a) return false;
    for (;; a = (a | 4095u) + 1) {
        if (!tt_peek_u8((const void *)a, &b)) return false;
        if ((a | 4095u) >= last) return true;
    }
}
inline bool mem_out(void *p, size_t n)
{
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (!n) return true;
    if (last < a) return false;
    for (;; a = (a | 4095u) + 1) {
        if (!tt_touch_write_byte((void *)a)) return false;
        if ((a | 4095u) >= last) return true;
    }
}
template <class T> inline __attribute__((always_inline)) bool out_ok(T *p) { return !p || mem_out(p, sizeof(T)); }          /* an optional output */
/* Program memory touched with the registry lock held: another thread may unmap or protect it after the check, and a fault the program's
 * handler unwinds from would leave the lock (and in a write the hive's flock) held for ever. So these report it: false. */
inline bool put_u32(void *p, uint32_t v) { return !p || tt_poke((uint32_t *)p, v); }   /* p: optional */
inline bool peek_word(const void *a, size_t *out)
{
    void *v;
    if (!tt_peek_ptr(a, &v)) return false;
    *out = (size_t)v;
    return true;
}
static WINAPI TT_NOSP __attribute__((noinline)) bool reg_poke_copy_ms(void *dst, const void *src, size_t n)
{
    return tt_poke_copy(dst, src, n);
}
inline __attribute__((always_inline)) bool copy_user(void *dst, const void *src, size_t n)
{
    /* most names and values: a short rep movsb is slow */
    if (n == 4 && dst) { uint32_t dw; return tt_peek_u32(src, &dw) && put_u32(dst, dw); }
    if (size_t v; n >= sizeof v && n <= 64) {
        auto word = [&](size_t at) __attribute__((always_inline)) { return peek_word((const char *)src + at, &v) && tt_poke((size_t *)((char *)dst + at), v); };
        for (size_t at = 0; at + sizeof v <= n; at += sizeof v) if (!word(at)) return false;
        return n % sizeof v == 0 || word(n - sizeof v);
    }
    return reg_poke_copy_ms(dst, src, n);
}
inline bool str_ok(const char *s)
{
    uint8_t b = 1;
    for (; s && b; s++) if (!tt_peek_u8(s, &b)) return false;
    return true;
}
/* a W export's string, read once before the lock: the program's own could go away (or change) under it */
struct Str {
    char16_t buf[260];
    u16 big;
    const char16_t *s = nullptr;         /* nullptr: no string was given */
    bool ok = true;
    LONG err = 0;
    explicit Str(LPCWSTR p)
    {
        if (!p) return;
        uint16_t c;
        size_t i = 0;
        /* a word at a time: two or four characters in one page */
        const size_t per = sizeof(size_t) / 2, ones = ~(size_t)0 / 0xFFFF;
        for (size_t v; i + per <= sizeof buf / sizeof *buf && ((uintptr_t)(p + i) & 4095) <= 4096 - sizeof v; i += per) {
            if (!peek_word(p + i, &v)) { ok = false; err = ERROR_NOACCESS; return; }
            memcpy(buf + i, &v, sizeof v);
            if ((v - ones) & ~v & (ones << 15)) { s = buf; return; }   /* one of them is the end */
        }
        for (; i < sizeof buf / sizeof *buf; i++) {
            if (!tt_peek_u16(p + i, &c)) { ok = false; err = ERROR_NOACCESS; return; }
            if (!(buf[i] = (char16_t)c)) { s = buf; return; }
        }
        if (!tt::try_str_reserve(big, sizeof buf / sizeof *buf)) { ok = false; err = ERROR_NOT_ENOUGH_MEMORY; return; }
        big.assign(buf, sizeof buf / sizeof *buf);
        for (size_t i = big.size();; i++) {
            if (!tt_peek_u16(p + i, &c)) { ok = false; err = ERROR_NOACCESS; return; }
            if (!c) break;
            if (!tt::try_str_reserve(big, big.size() + 1u)) { ok = false; err = ERROR_NOT_ENOUGH_MEMORY; return; }
            big += (char16_t)c;
        }
        s = big.c_str();
    }
    Str(const Str &) = delete;
};

/* an export's first line: its pointers, then the call's bookkeeping */
#define TT_REG_CALL_ARGS(ok) if (!(ok)) return ERROR_NOACCESS; TT_REG_CALL

/* A-version helpers */
/* an A export's string, probed and widened once before the lock with stack SBO (zero heap alloc for <= 259 chars) */
struct StrA {
    char16_t buf[260];
    u16 big;
    const char16_t *s = nullptr;         /* nullptr: no string was given */
    bool ok = true;
    LONG err = 0;
    explicit StrA(LPCSTR p)
    {
        if (!p) return;
        char abuf[512];
        std::string abig;
        size_t len = 0;
        bool ascii = true;
        uint8_t b = 0;
        for (; len < sizeof abuf - 1; len++) {
            if (!tt_peek_u8(p + len, &b)) { ok = false; err = ERROR_NOACCESS; return; }
            abuf[len] = (char)b;
            if (!b) break;
            if (b >= 0x80) ascii = false;
        }
        const char *src = abuf;
        if (len == sizeof abuf - 1) {
            if (!tt::try_str_reserve(abig, len)) { ok = false; err = ERROR_NOT_ENOUGH_MEMORY; return; }
            abig.assign(abuf, len);
            for (;;) {
                if (!tt_peek_u8(p + len, &b)) { ok = false; err = ERROR_NOACCESS; return; }
                if (!b) break;
                if (b >= 0x80) ascii = false;
                if (!tt::try_str_reserve(abig, abig.size() + 1u)) { ok = false; err = ERROR_NOT_ENOUGH_MEMORY; return; }
                abig.push_back((char)b);
                len++;
            }
            src = abig.c_str();
        }
        if (ascii) {
            if (len < sizeof buf / sizeof *buf) {
                for (size_t i = 0; i <= len; i++) buf[i] = (char16_t)(unsigned char)src[i];
                s = buf;
                return;
            }
            if (!tt::try_str_reset_resize(big, len)) { ok = false; err = ERROR_NOT_ENOUGH_MEMORY; return; }
            for (size_t i = 0; i < len; i++) big[i] = (char16_t)(unsigned char)src[i];
            s = big.c_str();
            return;
        }
        if (len > (size_t)(INT_MAX - 1)) { ok = false; err = ERROR_NOT_ENOUGH_MEMORY; return; }
        int n = tt_acp_to_utf16(src, (int)len + 1, (WCHAR *)buf, (int)(sizeof buf / sizeof *buf));
        if (n > 0) { s = buf; return; }
        int need = tt_acp_to_utf16(src, (int)len, nullptr, 0);
        if (need > 0) {
            if (!tt::try_str_reset_resize(big, (size_t)need)) { ok = false; err = ERROR_NOT_ENOUGH_MEMORY; return; }
            tt_acp_to_utf16(src, (int)len, (WCHAR *)&big[0], need);
        }
        s = big.c_str();
    }
    StrA(const StrA &) = delete;
};
/* the A functions: names and string data in the ANSI code page */
u16 from_a(const char *s)
{
    if (!s || !*s) return u16();
    WCHAR wbuf[260];
    int n = tt_acp_to_utf16(s, -1, wbuf, (int)(sizeof wbuf / sizeof *wbuf));
    if (n > 0) return u16((const char16_t *)wbuf, (size_t)(n - 1));
    int need = tt_acp_to_utf16(s, -1, nullptr, 0);
    if (need <= 1) return u16();
    u16 r((size_t)(need - 1), u'\0');
    tt_acp_to_utf16(s, (int)strlen(s), (WCHAR *)&r[0], need - 1);
    return r;
}
std::string ansi_of(const u16 &s)
{
    std::string r;
    if (s.empty()) return r;
    int n = tt_utf16_to_acp((const WCHAR *)s.data(), (int)s.size(), nullptr, 0);
    r.resize(n > 0 ? n : 0);
    if (n > 0) tt_utf16_to_acp((const WCHAR *)s.data(), (int)s.size(), &r[0], n);
    return r;
}
bool is_string_type(DWORD t) { return t == REG_SZ || t == REG_EXPAND_SZ || t == REG_MULTI_SZ; }

/* UTF-16 string data in the ANSI code page for the A APIs, and back */
std::vector<uint8_t> to_ansi(const std::vector<uint8_t> &w)
{
    std::vector<uint8_t> out;
    size_t n = w.size() / 2;
    if (!n) return out;
    int need = tt_utf16_to_acp((const WCHAR *)w.data(), (int)n, nullptr, 0);
    out.resize(need);
    tt_utf16_to_acp((const WCHAR *)w.data(), (int)n, (char *)out.data(), need);
    return out;
}
LONG from_ansi_try(const BYTE *d, DWORD len, std::vector<uint8_t> &out)
{
    out.clear();
    if (!len) return ERROR_SUCCESS;
    const unsigned cp = tt_acp;
    const cp_table *cpt = (cp == 65001) ? nullptr : tt_cp_find(cp);
    const bool sbcs = cpt && cpt->maxchar == 1;
    /* Genuine Win32/NT DWORD DataLength bound: UTF-16 byte count must fit in UINT32_MAX.
     * Pre-check minimum possible UTF-16 output size before touching multi-GiB guest buffers. */
    uint64_t min_bytes = sbcs ? (uint64_t)len * 2u
                       : (cp == 65001) ? ((uint64_t)len / 3u) * 2u
                       : (cpt && cpt->maxchar == 2) ? (uint64_t)len : 0u;
    if (min_bytes > UINT32_MAX || min_bytes > out.max_size() || (min_bytes && !tt::can_alloc_hw((size_t)min_bytes)))
        return ERROR_NO_SYSTEM_RESOURCES;
    constexpr size_t CHUNK = 256u << 10;
    size_t buf_cap = len < CHUNK ? (size_t)len : CHUNK;
    std::unique_ptr<char[]> chunk(new (std::nothrow) char[buf_cap + 4]);
    if (!chunk) return ERROR_NO_SYSTEM_RESOURCES;
    if (sbcs) {
        size_t bytes = (size_t)len * 2u;
        if (!tt::try_alloc_probe(bytes)) return ERROR_NO_SYSTEM_RESOURCES;
        out.resize(bytes);
        size_t wpos = 0;
        for (DWORD off = 0; off < len; ) {
            DWORD take = (len - off) < CHUNK ? (len - off) : (DWORD)CHUNK;
            if (!tt_peek_copy(chunk.get(), d + off, take)) { out.clear(); return ERROR_NOACCESS; }
            int need = tt_mb_to_utf16(cp, chunk.get(), (int)take, (WCHAR *)(out.data() + wpos * 2u), (int)(len - wpos));
            if (need < 0 || (size_t)need > len - wpos) { out.clear(); return ERROR_NO_SYSTEM_RESOURCES; }
            wpos += (size_t)need;
            off += take;
        }
        out.resize(wpos * 2u);
        return ERROR_SUCCESS;
    }
    size_t carry = 0, wpos = 0;
    for (DWORD off = 0; off < len; ) {
        DWORD take = (len - off) < CHUNK ? (len - off) : (DWORD)CHUNK;
        if (!tt_peek_copy(chunk.get() + carry, d + off, take)) { out.clear(); return ERROR_NOACCESS; }
        off += take;
        size_t avail = carry + (size_t)take;
        size_t tail = (off < len) ? tt_mb_tail(cp, chunk.get(), avail) : 0;
        size_t conv = avail - tail;
        if (conv) {
            int need = tt_mb_to_utf16(cp, chunk.get(), (int)conv, nullptr, 0);
            if (need < 0) { out.clear(); return ERROR_NO_SYSTEM_RESOURCES; }
            size_t new_u16 = 0, new_bytes = 0;
            if (!tt::checked_add<size_t>(wpos, (size_t)need, &new_u16) ||
                !tt::checked_mul<size_t>(new_u16, 2u, &new_bytes) ||
                new_bytes > UINT32_MAX || new_bytes > out.max_size()) {
                out.clear();
                return ERROR_NO_SYSTEM_RESOURCES;
            }
            if (new_bytes > out.capacity()) {
                size_t cap = out.capacity() ? out.capacity() + out.capacity() / 2
                           : (size_t)(len < (1u << 20) ? (uint64_t)len * 2u : new_bytes);
                if (cap < new_bytes) cap = new_bytes;
                if (cap > UINT32_MAX) cap = UINT32_MAX;
                if (cap > out.max_size()) cap = out.max_size();
                if (!tt::try_alloc_probe(cap)) {
                    cap = new_bytes;
                    if (!tt::try_alloc_probe(cap)) { out.clear(); return ERROR_NO_SYSTEM_RESOURCES; }
                }
                out.reserve(cap);
            }
            out.resize(new_bytes);
            int wrote = tt_mb_to_utf16(cp, chunk.get(), (int)conv, (WCHAR *)(out.data() + wpos * 2u), need);
            if (wrote < 0 || (size_t)wrote > (size_t)need) { out.clear(); return ERROR_NO_SYSTEM_RESOURCES; }
            wpos += (size_t)wrote;
        }
        if (tail) memmove(chunk.get(), chunk.get() + conv, tail);
        carry = tail;
    }
    out.resize(wpos * 2u);
    return ERROR_SUCCESS;
}

/* copy value data out with Windows' size semantics; ansi: for an A function (data converted already) */
inline __attribute__((always_inline)) LONG copy_out(const std::vector<uint8_t> &data, DWORD type, DWORD *ptype, BYTE *buf, DWORD *len, bool ansi)
{
    uint32_t room = 0, need = (uint32_t)data.size();
    if (len && !tt_peek_u32(len, &room)) return ERROR_NOACCESS;   /* before the type: both may be one variable */
    if (!put_u32(ptype, type)) return ERROR_NOACCESS;
    if (!len) return buf ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;
    LONG r = buf && room < need ? ERROR_MORE_DATA : ERROR_SUCCESS;
    if (buf && !r) {
        const uint8_t *dp = data.data();
        if (!copy_user(buf, dp, need)) return ERROR_NOACCESS;
        /* string data without a terminator gets one if the buffer has room (Windows: one character of the call's kind) */
        size_t unit = ansi ? 1 : 2;
        if (is_string_type(type) && room - need >= unit && (need < unit || dp[need - 1] || dp[need - unit])) copy_user(buf + need, "\0", unit);
    }
    return put_u32(len, need) ? r : ERROR_NOACCESS;
}
/* Zero-alloc, zero-XMM pure-ASCII UTF-16 -> ANSI copy_out for REG_SZ/REG_EXPAND_SZ/REG_MULTI_SZ.
 * Streams through a 512-byte stack buffer (no artificial size cap); returns false on non-ASCII. */
inline __attribute__((always_inline)) bool copy_out_ansi_ascii(const std::vector<uint8_t> &wdata, DWORD type, DWORD *ptype, BYTE *buf, DWORD *len, LONG *out_err)
{
    size_t n = wdata.size() / 2;
    const uint16_t *wp = (const uint16_t *)wdata.data();
    uint16_t or_all = 0;
    for (size_t i = 0; i < n; i++) or_all |= wp[i];
    if (__builtin_expect(or_all >= 0x80u, 0)) return false;
    uint32_t room = 0, need = (uint32_t)n;
    if (len && !tt_peek_u32(len, &room)) { *out_err = ERROR_NOACCESS; return true; }
    if (!put_u32(ptype, type)) { *out_err = ERROR_NOACCESS; return true; }
    if (!len) { *out_err = buf ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS; return true; }
    LONG r = buf && room < need ? ERROR_MORE_DATA : ERROR_SUCCESS;
    if (buf && !r) {
        uint8_t sbuf[512];
        for (size_t off = 0; off < n; ) {
            size_t chunk = n - off;
            if (chunk > sizeof sbuf) chunk = sizeof sbuf;
            for (size_t i = 0; i < chunk; i++) sbuf[i] = (uint8_t)wp[off + i];
            if (!copy_user(buf + off, sbuf, chunk)) { *out_err = ERROR_NOACCESS; return true; }
            off += chunk;
        }
        if (room - need >= 1u && (need < 1u || wp[n - 1] != 0)) {
            uint8_t z = 0;
            copy_user(buf + need, &z, 1);
        }
    }
    *out_err = put_u32(len, need) ? r : ERROR_NOACCESS;
    return true;
}

bool is_predefined(HANDLE h) { return ((ULONG_PTR)predefined(h) & 0xFFFFFFF0u) == 0x80000000u && (ULONG_PTR)predefined(h) <= 0x80000006u; }

/* whether sub below p lies in HKLM\SECURITY or HKLM\SAM: no program opens it (ERROR_ACCESS_DENIED, as on Windows, where only
 * SYSTEM may); Titania keeps its own data there (PRIVATE_KEY). A name-based rule, kept apart from the key
 * security checks on purpose: once those are the default (topic 168), SECURITY (and SAM) get a SYSTEM-only
 * descriptor and closed() goes. Every lookup from a program goes through closed(): find_key, locked_sub,
 * copy_tree, unload_key, replace_key; whole-tree operations on the HKLM root skip the key (drop_closed,
 * clear_key). */
bool closed_name(const Comp &n) { return comp_is(n, "SECURITY") || comp_is(n, "SAM"); }
void destroy(Key *k);
bool in_security(Key *p, const char16_t *sub)
{
    if (p && p->hive != 0) return false;
    Key *top = p;
    while (top && top->parent && top->parent != &reg.machine) top = top->parent;
    if (!top) return false;
    if (top != &reg.machine) return top->parent == &reg.machine && closed_name({ top->name.data(), top->name.size() });
    while (sub && *sub == u'\\') sub++;
    if (!sub || !*sub) return false;
    const char16_t *e = sub;
    while (*e && *e != u'\\') e++;
    return closed_name({ sub, (size_t)(e - sub) });
}
/* test hook (TITANIA_TEST_HOOKS=1): tests/fingerprint.sh reads and changes the private data through the API */
bool test_hooks()
{
    static int on = -1;
    int v = __atomic_load_n(&on, __ATOMIC_RELAXED);
    if (v < 0) { const char *h = getenv("TITANIA_TEST_HOOKS"); v = h && h[0] == '1'; __atomic_store_n(&on, v, __ATOMIC_RELAXED); }
    return v;
}
bool closed(Key *p, const char16_t *sub) { return in_security(p, sub) && !test_hooks(); }
/* HKLM\SAM itself: opened and listed as on Windows, where only SAM\SAM is the system's (Win11 26100: reg query, export) */
bool sam_root(Key *p, const char16_t *sub)
{
    while (sub && *sub == u'\\') sub++;
    if (!sub || !*sub) return p && p->parent == &reg.machine && comp_is({ p->name.data(), p->name.size() }, "SAM");
    size_t n = std::char_traits<char16_t>::length(sub);
    while (sub[n - 1] == u'\\') n--;
    return p == &reg.machine && comp_is({ sub, n }, "SAM");
}
/* the HKLM root's closed subkeys (SECURITY, SAM) in a tree going into or out of HKLM as a whole: left out */
bool closed_child(const Key *root, const Key *c) { return root == &reg.machine && !test_hooks() && in_security(const_cast<Key *>(c), nullptr); }
void drop_closed(Key *tree)
{
    if (test_hooks()) return;
    for (const char *n : { "security", "sam" }) {
        auto it = tree->children.find(u16(n, n + strlen(n)));
        if (it != tree->children.end()) { Key *c = it->second; tree->children.erase(it); __atomic_sub_fetch(&tree->refs, 1, __ATOMIC_RELAXED); destroy(c); }
    }
}
/* ---- access checks ---------------------------------------------------------------------------
 * As Windows: an open (RegOpenKeyEx, RegCreateKeyEx, the calls that take a subkey) checks the caller's effective token
 * against the key's descriptor (security_objects.cpp: the stored one, else Windows' defaults: HKLM writable by
 * Administrators and SYSTEM and readable by Users, the user's hive the user's, HKCU\Software\AppDataLow labelled Low),
 * and the handle keeps what was granted; each call then needs its right on the handle (query, set, enumerate, notify,
 * delete, security). A new key needs KEY_CREATE_SUB_KEY on its parent. With the full administrator's token and no
 * descriptor stored anywhere nothing is checked (tt_access_limited, tt_reg_checks: one flag test). Every Reg* and
 * Nt*Key call is checked, Titania's wrappers' too, except Titania's own lookups inside a tt_reg_system scope (fonts,
 * COM, the SCM: the kernel and the system's services); a handle the program opened is checked whoever uses it. KEY_TRACKED marks a handle with granted rights. */
/* KEY_TRACKED..DELETE_ declared above key_of */
inline __attribute__((always_inline)) bool checks_on() { return tt_access_limited() || __atomic_load_n(&tt_reg_checks, __ATOMIC_ACQUIRE); }
/* generic rights as key rights (KEY_READ, KEY_WRITE, KEY_EXECUTE, KEY_ALL_ACCESS) */
DWORD tt_key_map(DWORD a)
{
    DWORD r = a & 0x01FFFFFF & ~0x02000000u & ~KEY_TRACKED;
    if (a & 0x80000000) r |= 0x20019;
    if (a & 0x40000000) r |= 0x20006;
    if (a & 0x20000000) r |= 0x20019;
    if (a & 0x10000000) r |= 0xF003F;
    return r & ~(DWORD)(KEY_WOW64_32KEY | KEY_WOW64_64KEY);
}
inline __attribute__((always_inline)) bool app_checks() { return tt_reg_depth > 0 && tt_reg_app && checks_on(); }
/* 0 HKLM, 1 the user's hive, 2 HKCU\Software\AppDataLow, 3 below it (security_objects.cpp's kind) */
int key_kind(Key *k)
{
    Key *top = k;
    while (top->parent) top = top->parent;
    if (top == &reg.machine) return 0;
    Key *low = reg.current_user ? walk(reg.current_user, u"Software\\AppDataLow", false) : nullptr;
    for (Key *a = k; a && low; a = a->parent) if (a == low) return a == k ? 2 : 3;
    return 1;
}
/* the access check of k: 0 with the granted rights, else the error */
DWORD key_check(Key *k, DWORD desired, DWORD *granted)
{
    std::vector<std::vector<BYTE>> chain; std::vector<char> dyn;
    for (Key *a = k; a; a = a->parent) { chain.push_back(a->sd); dyn.push_back(a->sd_dyn); }
    return tt_key_access(chain, dyn, key_kind(k), desired & ~(DWORD)(KEY_WOW64_32KEY | KEY_WOW64_64KEY), granted);
}
/* the handle h (standing for k) grants `rights`: 0, else ERROR_ACCESS_DENIED. A predefined key is checked against
 * its descriptor for the program's calls (Windows opens it with MAXIMUM_ALLOWED) */
LONG need(HANDLE h, Key *k, DWORD h_acc, DWORD rights)
{
    if (!rights) return 0;
    if (is_predefined(h)) {
        DWORD g;
        return app_checks() && key_check(k, rights, &g) ? ERROR_ACCESS_DENIED : 0;
    }
    return !(h_acc & KEY_TRACKED) || (h_acc & rights) == rights ? 0 : ERROR_ACCESS_DENIED;
}
/* an open below p by the program: the rights of a subkey reached without a handle (RegDeleteKey, RegGetValue's paths) */
LONG need_key(Key *k, DWORD rights)
{
    DWORD g;
    if (!rights || !app_checks()) return 0;
    DWORD e = key_check(k, rights, &g);
    return e ? (LONG)e : 0;
}

/* RegSaveKey (SeBackupPrivilege), RegRestoreKey/RegLoadKey/RegUnLoadKey/RegReplaceKey (SeRestorePrivilege): enabled in
 * the caller's token (Windows), whoever calls (Titania never does for itself; NtSaveKey & co. go through these);
 * ERROR_PRIVILEGE_NOT_HELD. Not for the full administrator, which holds both (Titania
 * never asked it to enable them first, Windows does) */
LONG need_privilege(DWORD luid)
{
    return tt_access_limited() && !tt_privilege_enabled(luid) ? 1314 /* ERROR_PRIVILEGE_NOT_HELD */ : 0;
}

/* Where the program's path sub below p leads in a view: through "\REGISTRY" and HKEY_USERS\<the user's SID>, the 32-bit
 * view and links (not one the path ends with, with open_link). p and sub change; bufs holds a rewritten sub.
 * ERROR_SUCCESS (whether the key is there is for the caller to find out) or why it leads nowhere. */
struct PathBufs { u16 view, link; };
static Key *const FOUND_UNSET = (Key *)(uintptr_t)1;
void make_top()
{
    top_key.name = u"REGISTRY";
    /* top_key starts with refs = 1 */
    top_key.children.set(u"machine", &reg.machine);
    top_key.children.set(u"user", &reg.users);
}
const char16_t LINK_VALUE[] = u"symboliclinkvalue";
LONG locate(Key **p, const char16_t **sub, int view, bool open_link, PathBufs &bufs, Key **found_out = nullptr)
{
    if (closed(*p, *sub) && !sam_root(*p, *sub)) return ERROR_ACCESS_DENIED;
    bool moved = false;   /* another path than the one checked above */
    for (int hops = 0;; hops++) {
        auto next = [&](const char16_t *&s) {
            while (*s == u'\\') s++;
            const char16_t *e = s;
            while (*e && *e != u'\\') e++;
            std::u16string_view c(s, (size_t)(e - s));
            s = e;
            return c;
        };
        if (*p == &top_key && *sub) {
            const char16_t *s = *sub;
            if (auto c = next(s); !c.empty()) {
                if (!(*p = child(&top_key, c, false))) return ERROR_FILE_NOT_FOUND;
                *sub = s; moved = true;
            }
        }
        if (*p == &reg.users && *sub) {
            const char16_t *s = *sub;
            auto c = next(s);
            if (!c.empty()) {
                Key *ch = child(*p, c, false);
                if (ch == reg.current_user) { *p = reg.current_user; *sub = s; }
                else if (!ch && hops > 0) return ERROR_ACCESS_DENIED;   /* Win10/11: symlink into nonexistent \REGISTRY\USER root hive */
            }
        }
        resolve(*p, *sub, hops == 0 ? view : 64, p, sub, bufs.view);
        if (moved && closed(*p, *sub) && !sam_root(*p, *sub)) return ERROR_ACCESS_DENIED;
        if (!__atomic_load_n(&have_links, __ATOMIC_ACQUIRE)) return ERROR_SUCCESS;
        Key *k = *p;
        const char16_t *s = *sub ? *sub : u"";
        if (!k->link) {
            if (!*s) { if (found_out) *found_out = k; return ERROR_SUCCESS; }
            for (;;) {
                auto c = next(s);
                if (c.empty()) { if (found_out) *found_out = k; return ERROR_SUCCESS; }
                k = child(k, c, false);
                if (!k) { if (found_out) *found_out = nullptr; return ERROR_SUCCESS; }
                if (k->link) break;
            }
        }
        const char16_t *rest = s;
        while (*rest == u'\\') rest++;
        if (open_link && !*rest) { if (found_out) *found_out = k; return ERROR_SUCCESS; }
        if (hops == 32) return ERROR_INVALID_PARAMETER;   /* they lead in a circle */
        auto v = k->values.find(LINK_VALUE);
        if (v == k->values.end() || v->second.type != 6 /* REG_LINK */ || (v->second.data.size() & 1u)) return ERROR_FILE_NOT_FOUND;
        u16 to((const char16_t *)v->second.data.data(), v->second.data.size() / 2);
        const u16 pfx = u"\\registry\\";
        if (lower(std::u16string_view(to).substr(0, pfx.size())) != pfx) return ERROR_FILE_NOT_FOUND;
        size_t pos = pfx.size();
        while (pos < to.size() && to[pos] == u'\\') pos++;
        if (pos == to.size()) return ERROR_FILE_NOT_FOUND;
        to = *rest ? (path_of(to.substr(pos)) + u'\\' + rest) : path_of(to.substr(pos));
        bufs.link.swap(to);   /* (sub may be in the old one) */
        *p = &top_key; *sub = bufs.link.c_str();
    }
}
void set_class(Key *k, const u16 &cls);
void set_link(Key *k);
/* the key sub below p in a view, created (with its parents) when missing and create is set; enforce: the program's
 * create needs KEY_CREATE_SUB_KEY on the deepest existing key (re-checked after Txn catch_up) */
LONG find_key(Key *p, const char16_t *sub, int view, bool create, DWORD opt, Key **out, bool *created, bool enforce = false, HANDLE ph = nullptr,
              const std::vector<uint8_t> *init_sd = nullptr, bool init_sd_dyn = false, const u16 *cls = nullptr, DWORD ph_acc = 0, bool *multipart = nullptr)
{
    *out = nullptr; *created = false;
    if (multipart) *multipart = false;
    Key *p0 = p;
    const bool vol = opt & REG_OPTION_VOLATILE, link = opt & REG_OPTION_CREATE_LINK;
    PathBufs bufs;
    Key *found = FOUND_UNSET;
    if (LONG e = locate(&p, &sub, view, opt & (REG_OPTION_OPEN_LINK | REG_OPTION_CREATE_LINK), bufs, &found)) return e;
    Key *existing = (found != FOUND_UNSET) ? found : walk(p, sub, false);
    if (create && link && existing) return ERROR_ALREADY_EXISTS;
    if ((*out = existing) || !create) return *out ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
    if (p == &top_key) return ERROR_ACCESS_DENIED;
    Txn t(p->hive);
    if (p->deleted) return ERROR_KEY_DELETED;
    if ((*out = walk(p, sub, false))) return link ? ERROR_ALREADY_EXISTS : ERROR_SUCCESS;
    /* the deepest key that exists: a volatile one takes only volatile subkeys */
    Key *a = p;
    const char16_t *rest = sub;
    for (const char16_t *s = sub; *s;) {
        while (*s == u'\\') s++;
        if (!*s) break;
        const char16_t *e = s;
        while (*e && *e != u'\\') e++;
        Key *c = child(a, std::u16string_view(s, (size_t)(e - s)), false);
        if (!c) break;
        a = c; s = e;
        rest = s;
    }
    if (opt & OPT_NO_PARENTS) {
        int parents = 0;
        for (const char16_t *s = rest; *s;) {
            while (*s == u'\\') s++;
            if (!*s) break;
            const char16_t *e = s;
            while (*e && *e != u'\\') e++;
            const char16_t *nx = e;
            while (*nx == u'\\') nx++;
            /* a missing Wow6432Node inserted by the 32-bit view (e.g. HKCU\Software\Classes\Wow6432Node) is not a missing parent */
            if (*nx && !(view == 32 && comp_is({ s, (size_t)(e - s) }, "Wow6432Node"))) parents++;
            s = nx;
        }
        if (parents) return ERROR_FILE_NOT_FOUND;
    }
    if (a->vol && !vol && !a->mounted) {
        /* RegCreateKeyEx goes one component at a time: a parent on the path was opened (*out says which) */
        if (a != p) *out = a;
        return ERROR_CHILD_MUST_BE_VOLATILE;
    }
    {
        size_t levels = a->depth;   /* checked before any key is made: a refused create leaves nothing behind */
        for (const char16_t *s = rest; *s;) {
            while (*s == u'\\') s++;
            if (!*s) break;
            levels++;
            const char16_t *b = s;
            while (*s && *s != u'\\') s++;
            /* a new key's name holds at most 256 characters (Win11 26100: 300 is STATUS_INVALID_PARAMETER, 256 fine) */
            if (s - b > 256) return ERROR_INVALID_PARAMETER;
        }
        if (levels > REG_MAX_DEPTH) return ERROR_FILENAME_EXCED_RANGE;
    }
    /* the descriptor of the deepest key on the way, which the kernel opens, decides; when the new key goes right below
     * the handle, the handle's right is enough too (its creator's handle may have rights its descriptor does not give) */
    if (enforce && app_checks())
        if (a != p0 || !ph || is_predefined(ph) || need(ph, a, ph_acc, KEY_CREATE_SUB))
            if (LONG e = need_key(a, KEY_CREATE_SUB)) return e;
    if (opt & OPT_NO_NEW) return 1314 /* ERROR_PRIVILEGE_NOT_HELD */;
    const bool parent_was_builtin = a->builtin;
    if (parent_was_builtin) materialize_builtin(a);
    Key *k = walk(p, sub, true, created, vol);
    if (!k) return ERROR_FILE_NOT_FOUND;
    if (*created) {
        touch(k);
        if (link) set_link(k);
        /* RegCreateKeyEx makes a missing path one key at a time with the caller's class, so the parents get it too */
        if (cls && !cls->empty())
            for (Key *q = k; q && q != a; q = q->parent) set_class(q, *cls);
        if (init_sd) {
            /* commit the creator's SD in the same Txn and lock scope as OP_CREATE (no ACL TOCTOU window); parents made on the way
             * get it too (q1440.kept.RegCreateKeyExW.with_a_new_parent.*) */
            Value v; v.type = init_sd_dyn; v.data = *init_sd;
            if (!v.data.empty()) __atomic_store_n(&tt_reg_checks, true, __ATOMIC_RELEASE);
            for (Key *q = k; q && q != a; q = q->parent) {
                q->sd = *init_sd;
                q->sd_dyn = init_sd_dyn;
                record(OP_SD, q, &v);
                notify(q, NOTIFY_SECURITY);
            }
        }
        if (LONG e = t.commit()) {   /* not saved: the new keys go again */
            Key *top = k;
            while (top->parent != a) top = top->parent;
            a->children.take(lower(top->name));
            free_tree(top);
            notify(a, NOTIFY_NAME);
            if (parent_was_builtin) undo_from_files(a);
            *created = false;
            return e;
        }
        if (multipart && !(opt & OPT_NO_PARENTS) && k->parent != a) *multipart = true;
    }
    *out = k;
    return ERROR_SUCCESS;
}
/* how deep below its Classes key the deepest existing key on the way from p to sub lies (-1: p is gone) */
int existing_depth(Key *p, const char16_t *sub, int view)
{
    if (!p) return -1;
    u16 buf;
    resolve(p, sub, view, &p, &sub, buf);
    Key *a = p;
    for (const char16_t *s = sub; s && *s;) {
        while (*s == u'\\') s++;
        if (!*s) break;
        const char16_t *e = s;
        while (*e && *e != u'\\') e++;
        Key *c = child(a, std::u16string_view(s, (size_t)(e - s)), false);
        if (!c) break;
        a = c; s = e;
    }
    int d = 0;
    for (Key *root = classes_of(a->hive); a && a != root; a = a->parent) d++;
    return d;
}

/* RegOpenKeyEx/RegCreateKeyEx. A subkey starting with a backslash is ERROR_BAD_PATHNAME (HKCR, a
 * merged view on Windows, skips it); RegOpenKeyEx of a predefined key without a subkey returns the
 * predefined key itself; a non-volatile key cannot be created below a volatile one. */
LONG open_key_impl(HANDLE parent, const char16_t *sub, bool create, HANDLE *out, DWORD *disp, DWORD opt, DWORD sam,
                   const std::vector<uint8_t> *init_sd = nullptr, bool init_sd_dyn = false, const u16 *cls = nullptr, bool inherit = false)
{
    if (!out) return ERROR_INVALID_PARAMETER;
    if ((sam & (KEY_WOW64_64KEY | KEY_WOW64_32KEY)) == (KEY_WOW64_64KEY | KEY_WOW64_32KEY)) { *out = nullptr; return ERROR_INVALID_PARAMETER; }
    RegRdLock l;
    if (create) l.upgrade();
    int pview;
    Cr cr;
    DWORD p_acc = 0;
    Key *p = create ? key_of(parent, &pview, &cr, true, 0, &p_acc) : key_of_ro(l, parent, &pview, &cr, true, 0, &p_acc);
    if (!p) { *out = nullptr; return no_key(); }
    int view = open_view(sam, pview);
    DWORD want = sam & ~(DWORD)(KEY_WOW64_32KEY | KEY_WOW64_64KEY);
    if (tt_reg_depth > 0 && tt_reg_app) {
        tt_thread *cur_t = tt_current();
        if (__builtin_expect(cur_t && __atomic_load_n(&cur_t->imp_token, __ATOMIC_ACQUIRE) != nullptr, 0)) {
            int imp = tt_thread_impersonation_level();
            if (imp >= 0 && imp < 2 /* SecurityImpersonation */) {
                *out = nullptr;
                return imp == 0 ? 1347 /* ERROR_CANT_OPEN_ANONYMOUS */ : 1346 /* ERROR_BAD_IMPERSONATION_LEVEL */;
            }
        }
        if (want & 0x0CE0FC00u) {
            *out = nullptr;
            return ERROR_ACCESS_DENIED;
        }
        if ((want & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
            *out = nullptr;
            return 1314 /* ERROR_PRIVILEGE_NOT_HELD */;
        }
    }
    /* the rights a handle to k gets: what the descriptor grants (a key just made: what was asked for, its creator's);
     * re-evaluate app_checks() here because find_key() may have just committed init_sd or caught up a cross-process SD */
    auto grant = [&](Key *k, bool made, DWORD *g) -> LONG {
        *g = 0;
        if (!made && !want && tt_reg_depth > 0 && tt_reg_app) return ERROR_ACCESS_DENIED;
        if (!app_checks()) {
            /* no key grants SYNCHRONIZE (q1440.nowait.*); a missing one is not found, a new one is made */
            if (!made && (want & 0x00100000u) && tt_reg_depth > 0 && tt_reg_app) return ERROR_ACCESS_DENIED;
            DWORD m = ((want & 0x02000000) ? 0xF003Fu : tt_key_map(want)) | (want & 0x01000000u);
            *g = m ? m : 0x00800000u;
            if (tt_reg_depth > 0 && tt_reg_app) *g |= KEY_TRACKED;
            return 0;
        }
        if (made) *g = ((want & 0x02000000) ? 0xF003Fu : tt_key_map(want)) | (want & 0x01000000u);
        else if (want) if (DWORD e = key_check(k, want, g)) return (LONG)e;
        *g |= KEY_TRACKED;
        return 0;
    };
    DWORD g;
    if (sub && *sub == u'\\') {
        if (predefined(parent) != HKEY_CLASSES_ROOT) { *out = nullptr; return ERROR_BAD_PATHNAME; }
        while (*sub == u'\\') sub++;
        if (!*sub && !create) {
            if (LONG e = grant(p, false, &g)) { *out = nullptr; return e; }
            uint32_t kb = key_births;
            if (cr.on) { key_ref(cr.user); key_ref(cr.mach); } else key_ref(p);
            if (mounts.empty() && !p->mounted) l.unlock();
            *out = cr.on ? new_cr_handle(cr.user, cr.mach, view, g, kb, true, inherit) : new_handle(p, view, g, true, inherit);
            return *out ? ERROR_SUCCESS : ERROR_NO_SYSTEM_RESOURCES;
        }
    }
    if (!create && (!sub || !*sub) && is_predefined(parent)) { *out = parent; return ERROR_SUCCESS; }
    if (__builtin_expect(!reg.classes_builtin_loaded && tt_reg_depth > 0 && tt_reg_app && !reg.no_seed &&
                         (cr.on || path_reaches_machine_classes(p, sub, view)), 0)) {
        l.upgrade();
        ensure_classes_builtin_locked();
        if (cr.on) {
            if (cr.user && cr.user->deleted) cr.user = nullptr;
            if (cr.mach && cr.mach->deleted) cr.mach = nullptr;
            p = cr.user ? cr.user : cr.mach;
            if (!p) { *out = nullptr; return ERROR_KEY_DELETED; }
        } else if (p->deleted) {
            *out = nullptr;
            return ERROR_KEY_DELETED;
        }
    }
    bool trailing_slash = false;
    if (create && sub && *sub) {
        const char16_t *e = sub;
        while (*e) e++;
        trailing_slash = e[-1] == u'\\';
    }
    Key *k = nullptr;
    bool created = false, multipart = false;
    LONG r;
    if (cr.on) {
        /* HKCR: both halves; a new key where the deepest existing part of its path is (HKLM on a tie) */
        Key *u = nullptr, *m = nullptr;
        if (cr.user) find_key(cr.user, sub, view, false, opt, &u, &created);
        if (cr.mach) find_key(cr.mach, sub, view, false, opt, &m, &created);
        if (u || m) {
            if (create && (opt & REG_OPTION_CREATE_LINK)) { *out = nullptr; return ERROR_ALREADY_EXISTS; }
            if (LONG e = grant(u ? u : m, false, &g)) { *out = nullptr; return e; }
            if (disp) *disp = 2 /* REG_OPENED_EXISTING_KEY */;
            uint32_t kb = key_births;
            key_ref(u); key_ref(m);
            if (mounts.empty() && !(u && u->mounted) && !(m && m->mounted)) l.unlock();
            *out = new_cr_handle(u, m, view, g, kb, true, inherit);
            return *out ? ERROR_SUCCESS : ERROR_NO_SYSTEM_RESOURCES;
        }
        if (!create) { *out = nullptr; return ERROR_FILE_NOT_FOUND; }
        bool user = existing_depth(cr.user, sub, view) > existing_depth(cr.mach, sub, view);
        r = find_key(user ? cr.user : cr.mach, sub, view, true, opt, &k, &created, true, parent, init_sd, init_sd_dyn, cls, p_acc, &multipart);
        if (!r) r = grant(k, created, &g);
        if (r) { *out = nullptr; return r; }
        /* Win11 BaseRegCreateMultipartKey opens "" after a trailing backslash, yielding REG_OPENED_EXISTING_KEY (2) */
        if (disp) *disp = (created && !(multipart && trailing_slash)) ? 1 /* REG_CREATED_NEW_KEY */ : 2 /* REG_OPENED_EXISTING_KEY */;
        *out = user ? new_cr_handle(k, nullptr, view, g, key_births, false, inherit) : new_cr_handle(nullptr, k, view, g, key_births, false, inherit);
        return *out ? ERROR_SUCCESS : ERROR_NO_SYSTEM_RESOURCES;
    }
    r = find_key(p, sub, view, create, opt, &k, &created, true, parent, init_sd, init_sd_dyn, cls, p_acc, &multipart);
    if (r == ERROR_CHILD_MUST_BE_VOLATILE && k && disp) *disp = 2;   /* the existing parent's (Windows) */
    if (!r) r = grant(k, created, &g);
    if (r) { *out = nullptr; return r; }
    if (disp) *disp = (created && !(multipart && trailing_slash)) ? 1 /* REG_CREATED_NEW_KEY */ : 2 /* REG_OPENED_EXISTING_KEY */;
    if (!create && !(opt & REG_OPTION_OPEN_LINK) && k->hive == 0 &&
        ((k->name.size() == 3 && comp_is({ k->name.data(), 3 }, "009", 3)) ||
         (k->name.size() == 15 && comp_is({ k->name.data(), 15 }, "currentlanguage", 15)))) {
        int hive = 0; u16 path;
        if (key_path(k, &hive, &path) && hive == 0) {
            u16 lp = lower(path);
            if (lp == u"software\\microsoft\\windows nt\\currentversion\\perflib\\009" ||
                lp == u"software\\wow6432node\\microsoft\\windows nt\\currentversion\\perflib\\009") {
                *out = (HANDLE)(LONG_PTR)(LONG)0x80000050u /* HKEY_PERFORMANCE_TEXT */;
                return ERROR_SUCCESS;
            }
            if (lp == u"software\\microsoft\\windows nt\\currentversion\\perflib\\currentlanguage" ||
                lp == u"software\\wow6432node\\microsoft\\windows nt\\currentversion\\perflib\\currentlanguage") {
                *out = (HANDLE)(LONG_PTR)(LONG)0x80000060u /* HKEY_PERFORMANCE_NLSTEXT */;
                return ERROR_SUCCESS;
            }
        }
    }
    key_ref(k);
    if (mounts.empty() && !k->mounted) l.unlock();
    *out = new_handle(k, view, g, true, inherit);
    return *out ? ERROR_SUCCESS : ERROR_NO_SYSTEM_RESOURCES;
}
bool is_performance(HANDLE h);
LONG performance_key(HANDLE h, LONG text);
/* A path through HKLM\...\CurrentVersion\MMDevices (any open of a key below it names it once): the audio endpoint store
 * is filled first, as Windows' Audio Endpoint Builder has it at boot, so a fresh prefix's Render/Capture keys are not
 * empty for a program that reads them before (or without) an IMMDeviceEnumerator. Its writes are the system's, not
 * this call's program's: a call of their own (tt_reg_depth 0). Once done: a flag check. */
static bool may_be_hklm(HANDLE parent)
{
    HANDLE p = predefined(parent);
    return p != HKEY_CURRENT_USER && p != HKEY_USERS && p != HKEY_CLASSES_ROOT;
}
static void mmdevices_open(HANDLE parent, const char16_t *sub)
{
    if (!sub || !may_be_hklm(parent)) return;
    static const char16_t k[] = u"mmdevices";
    for (const char16_t *s = sub; *s; s++) {
        size_t i = 0;
        while (k[i] && (s[i] | 0x20) == k[i]) i++;   /* (ASCII letters: a terminator never matches) */
        if (k[i]) continue;
        int depth = tt_reg_depth; bool app = tt_reg_app;
        tt_reg_depth = 0;
        tt_audio_ensure_mmdevices_registry();
        tt_reg_depth = depth; tt_reg_app = app;
        return;
    }
}
static bool path_has_comp(const char16_t *sub, const char16_t *comp)
{
    for (const char16_t *s = sub; *s; ) {
        while (*s == u'\\') s++;
        if (!*s) break;
        const char16_t *e = s;
        while (*e && *e != u'\\') e++;
        size_t i = 0;
        while (comp[i] && s + i < e && (s[i] | 0x20) == comp[i]) i++;
        if (!comp[i] && s + i == e) return true;
        s = e;
    }
    return false;
}
/* On-demand PnP HKLM\SYSTEM\CurrentControlSet\Enum\* seeding (same outside-reg.lock pattern as mmdevices_open) */
static void pnp_enum_open(HANDLE parent, const char16_t *sub)
{
    static bool done;
    if (__atomic_load_n(&done, __ATOMIC_ACQUIRE) || !sub || reg.no_seed || !may_be_hklm(parent)) return;
    if (!path_has_comp(sub, u"enum")) return;
    int depth = tt_reg_depth; bool app = tt_reg_app;
    tt_reg_depth = 0;
    bool ok = tt_devenum_ensure_pnp_registry();
    tt_reg_depth = depth; tt_reg_app = app;
    if (ok) __atomic_store_n(&done, true, __ATOMIC_RELEASE);
}
/* On-demand HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts seeding from C:\Windows\Fonts (non-destructive) */
static void fonts_open(HANDLE parent, const char16_t *sub)
{
    static bool done;
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    if (__atomic_load_n(&done, __ATOMIC_ACQUIRE) || !sub || reg.no_seed || !may_be_hklm(parent)) return;
    if (!path_has_comp(sub, u"fonts")) return;
    std::unique_ptr<char[]> dir(new (std::nothrow) char[4096]);
    std::vector<std::string> files;
    if (dir) {
        dir[0] = 0;
        tt_prefix_path(dir.get(), 4096, nullptr, "drive_c/windows/Fonts");
        if (dir[0]) {
            if (DIR *d = opendir(dir.get())) {
                while (dirent *e = readdir(d)) {
                    const char *ext = strrchr(e->d_name, '.');
                    if (!ext || (strcasecmp(ext, ".ttf") && strcasecmp(ext, ".otf") && strcasecmp(ext, ".ttc"))) continue;
                    files.emplace_back(e->d_name);
                }
                closedir(d);
            }
        }
    }
    std::sort(files.begin(), files.end());
    std::vector<std::pair<u16, std::string>> entries;
    if (!files.empty() && tt::try_vec_grow(entries, files.size())) {
        for (auto &fn : files) {
            size_t dot = fn.rfind('.');
            std::string disp = fn.substr(0, dot);
            for (char &ch : disp) if (ch == '_' || ch == '-') ch = ' ';
            while (!disp.empty() && disp.front() == ' ') disp.erase(disp.begin());
            while (!disp.empty() && disp.back() == ' ') disp.pop_back();
            if (disp.empty()) disp = fn.substr(0, dot);
            size_t need = 0;
            if (__builtin_add_overflow(disp.size(), (size_t)11u, &need) || !tt::try_str_reserve(disp, need)) break;
            disp += " (TrueType)";
            entries.emplace_back(utf16(disp), std::move(fn));
        }
    }
    tt::SysvScopedLock fl(mu);
    if (__atomic_load_n(&done, __ATOMIC_RELAXED)) return;
    if (!entries.empty()) {
        RegLock l;
        refresh_all();
        if (!reg.no_seed) {
            Txn t0(0);
            Key *fk = walk(&reg.machine, u"Software\\Microsoft\\Windows NT\\CurrentVersion\\Fonts", true);
            for (const auto &e : entries) {
                if (!has(fk, e.first.c_str())) set_sz(fk, e.first.c_str(), e.second);
            }
        }
    }
    __atomic_store_n(&done, true, __ATOMIC_RELEASE);
}
/* ... and a key a program looks for a Microsoft runtime with (src/redist.cpp: WebView2Loader's EdgeUpdate key)
 * that is not there may start that runtime's install; outside the registry lock */
WINAPI __attribute__((noinline)) LONG open_key(HANDLE parent, const char16_t *sub, bool create, HANDLE *out, DWORD *disp, DWORD opt = 0, DWORD sam = 0,
              const std::vector<uint8_t> *init_sd = nullptr, bool init_sd_dyn = false, const u16 *cls = nullptr, bool inherit = false)
{
    if (!out) return ERROR_INVALID_PARAMETER;
    if (is_performance(parent) && (create || sub)) return performance_key(parent, ERROR_INVALID_HANDLE);
    mmdevices_open(parent, sub);
    pnp_enum_open(parent, sub);
    fonts_open(parent, sub);
    HANDLE h = nullptr;   /* the program's variables are written without the lock */
    DWORD d = 0;
    LONG r = open_key_impl(parent, sub, create, &h, &d, opt, sam, init_sd, init_sd_dyn, cls, inherit);
    *out = h;
    if (disp && (!r || d)) *disp = d;   /* d of a failed create: see find_key's CHILD_MUST_BE_VOLATILE */
    if (r == ERROR_FILE_NOT_FOUND && !create && sub && *sub) {
        size_t n = 0;
        while (sub[n]) n++;
        if (sub[n - 1] == u'}') tt_redist_key_missing(tt::U8((const WCHAR *)sub).c_str());   /* the triggers end in a {GUID} */
    }
    return r;
}

/* ---- the migration of an existing prefix to two views ----
 * A prefix from before the WOW64 views had one view: 32-bit programs wrote their keys into the 64-bit
 * one and read everything there. Once (HKLM\SECURITY\Runtime Wow64Views marks it done), the keys
 * of HKLM\Software are copied into the 32-bit view where it lacks them (values it has are kept), so
 * 32-bit programs keep finding what they wrote; nothing is deleted, so 64-bit programs do too. Not
 * copied: what the views share anyway (Classes apart from its redirected keys, the shared keys),
 * Windows Installer's own data (msi uses the 64-bit view from both architectures) and Titania's
 * key. A write (Txn held). */
void merge_missing(Key *dst, const Key *src)
{
    ensure_values(src);
    ensure_values(dst);
    for (const Value *v : in_order(src->values)) {
        u16 l = lower(v->name);
        if (!dst->values.count(l)) { record(OP_SET, dst, v); dst->values.set(l, *v); }
    }
    for (auto &c : src->children)
        if (!c.second->vol) if (Key *d = child(dst, c.second->name, true)) merge_missing(d, c.second);
}
void migrate_below(Key *src, Key *dst, std::vector<Comp> &path)
{
    for (auto &c : src->children) {
        Key *k = c.second;
        if (k->vol) continue;
        path.push_back({ k->name.data(), k->name.size() });
        int rel = shared_rel(path.data(), path.size());
        /* Microsoft\Windows\CurrentVersion\Installer: 1 it or below, 2 one of its parents */
        static const char *const inst_path[] = { "Microsoft", "Windows", "CurrentVersion", "Installer" };
        int inst = 2;
        for (size_t i = 0; i < path.size() && inst; i++) if (i >= 4 || !comp_is(path[i], inst_path[i])) inst = i >= 4 ? 1 : 0;
        if (inst == 2 && path.size() >= 4) inst = 1;
        bool installer = inst == 1;
        bool skip = rel == 1 || installer ||
                    (path.size() == 1 && (comp_is(path[0], "Wow6432Node") || comp_is(path[0], "Classes") || comp_is(path[0], "Titania")));   /* (moved to PRIVATE_KEY since) */
        if (!skip) {
            Key *d = child(dst, k->name, true);
            if (!d) { path.pop_back(); continue; }   /* past the depth limit */
            if (rel == 2 || inst == 2) {
                /* a parent of a shared key or of Installer: its values, then its children one by one */
                ensure_values(k);
                ensure_values(d);
                for (const Value *v : in_order(k->values)) {
                    u16 l = lower(v->name);
                    if (!d->values.count(l)) { record(OP_SET, d, v); d->values.set(l, *v); }
                }
                migrate_below(k, d, path);
            } else merge_missing(d, k);
        }
        path.pop_back();
    }
}
void migrate_wow64()
{
    Key *sw = walk(&reg.machine, u"Software", true);
    std::vector<Comp> path;
    migrate_below(sw, walk(sw, u"Wow6432Node", true), path);
    /* keys a 64-bit program stored under Wow6432Node\Classes before it became the link to Classes\Wow6432Node */
    if (Key *wc = walk(sw, u"Wow6432Node\\Classes", false)) merge_missing(walk(sw, u"Classes\\Wow6432Node", true), wc);
    for (const char16_t *name : { u"CLSID", u"Interface", u"DirectShow", u"Media Type", u"MediaFoundation" }) {
        Key *src = walk(sw, (u16(u"Classes\\") + name).c_str(), false);
        if (src) merge_missing(walk(sw, (u16(u"Classes\\Wow6432Node\\") + name).c_str(), true), src);
    }
}

/* an existing key below p in a view (nullptr: none) */
Key *sub_key(Key *p, int view, const char16_t *sub)
{
    PathBufs bufs;
    Key *found = FOUND_UNSET;
    if (locate(&p, &sub, view, false, bufs, &found)) return nullptr;
    Key *k = (found != FOUND_UNSET) ? found : walk(p, sub, false);
    return k == &top_key ? nullptr : k;
}
/* ... below an opened key, through HKCR's halves (the user's first) */
Key *sub_key(Key *p, const Cr &cr, int view, const char16_t *sub)
{
    if (!cr.on) return sub_key(p, view, sub);
    Key *k = cr.user ? sub_key(cr.user, view, sub) : nullptr;
    return k ? k : cr.mach ? sub_key(cr.mach, view, sub) : nullptr;
}
/* HKCR: a half again once its hive is caught up (another process may have made or deleted it) */
void cr_recheck(Cr &cr, int hive)
{
    Key *&h = hive ? cr.user : cr.mach;
    Key *o = hive ? cr.mach : cr.user;
    if (h && h->deleted) h = nullptr;
    if (!h && o && !o->deleted) h = counterpart(o, hive);
}
/* the key sub names below p (p itself when empty), with the lock of the hive it lives in taken (t) so
 * the lookup sees other processes' changes. A link or an HKCR key may lead into the other hive, so look
 * it up first, lock its hive, look it up again, and retry when it moved (avoids HKCU->HKLM flock inversion). */
LONG locked_sub(Key *p, Cr &cr, int view, const char16_t *sub, std::optional<Txn> &t, Key **out)
{
    if (closed(p, sub)) return ERROR_ACCESS_DENIED;
    auto look = [&] {
        if (sub && *sub) return sub_key(p, cr, view, sub);
        return cr.on ? (cr.user ? cr.user : cr.mach) : p;
    };
    for (int i = 0; i < 3; i++) {
        Key *k = look();
        if (!k) return ERROR_FILE_NOT_FOUND;
        int hive = k->hive;
        t.emplace(hive);   /* (gives back the one before first) */
        if (cr.on) {
            cr_recheck(cr, hive);
            if (!cr.user && !cr.mach) return ERROR_KEY_DELETED;
        } else if (p->deleted) {
            return ERROR_KEY_DELETED;
        }
        Key *again = look();
        if (!again) return ERROR_FILE_NOT_FOUND;
        if (again->hive == hive) { *out = again; return ERROR_SUCCESS; }
    }
    return ERROR_FILE_NOT_FOUND;
}
/* a value of k, or of the HKLM half of an HKCR key (the user's half wins) */
const Value *find_value(Key *k, const Cr &cr, const char16_t *name)
{
    LowerBuf l(name ? std::u16string_view(name) : std::u16string_view{});
    auto it = k->values.find(l.sv);
    if (it != k->values.end()) return &it->second;
    if (cr.on && cr.mach && cr.mach != k) {
        it = cr.mach->values.find(l.sv);
        if (it != cr.mach->values.end()) return &it->second;
    }
    return nullptr;
}
/* O(1) cached enumeration of a TrackedMap (or the HKCR union of two TrackedMaps), invalidated
 * automatically whenever either map's mutation generation changes; accessed only under reg.lock. */
template <class T>
struct EnumCache {
    struct Slot {
        uint64_t ida = 0, idb = 0, ga = 0, gb = 0;
        std::vector<const T *> items;
        uint64_t stamp = 0;
    };
    struct alignas(64) Shard {
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        Slot ways[8];
        uint64_t clock = 0;
    };
    Shard shards[16];

    const T *at(const TrackedMap<T> &a, const TrackedMap<T> *b, size_t idx, size_t *count = nullptr)
    {
        if (b == &a) b = nullptr;
        /* fast path: probing index 0 without count (e.g. checking if a key is empty) avoids locking or building a vector */
        if (!count && idx == 0 && (!std::is_same_v<T, Value> || a.size() + (b ? b->size() : 0) <= 1)) {
            if (!b) return a.empty() ? nullptr : &a.begin()->second;
            if (a.empty()) return b->empty() ? nullptr : &b->begin()->second;
            if (b->empty()) return &a.begin()->second;
            return a.begin()->first <= b->begin()->first ? &a.begin()->second : &b->begin()->second;
        }
        uint64_t ida = a.id, idb = b ? b->id : 0, ga = a.gen, gb = b ? b->gen : 0;
        uint64_t h = ida ^ (idb * 0x9E3779B97F4A7C15ULL);
        Shard &sh = shards[(h ^ (h >> 4)) & 15u];
        tt::SysvScopedLock ecl(sh.mu);
        Slot *hit = nullptr, *victim = &sh.ways[0], *same = nullptr;
        for (auto &s : sh.ways) {
            if (s.ida == ida && s.idb == idb) {
                if (s.ga == ga && s.gb == gb) { hit = &s; break; }
                same = &s;
            }
            if (s.stamp < victim->stamp) victim = &s;
        }
        /* incremental updates for single-map mutations: avoids O(V log V) re-sort on interleaved writes/deletes */
        if (!hit && !b && same) {
            if (same->ga + 1 == ga && a.gone_gen == ga) {
                auto it = std::find(same->items.begin(), same->items.end(), a.gone_item);
                if (it != same->items.end()) { same->items.erase(it); same->ga = ga; hit = same; }
            } else if constexpr (std::is_same_v<T, Value>) {
                if (same->ga + 1 == ga && a.added_gen == ga && a.added_item &&
                    same->items.size() + 1 == a.size() &&
                    (same->items.empty() || a.added_item->seq > same->items.back()->seq)) {
                    if (!tt::try_vec_grow(same->items, same->items.size() + 1u)) {
                        if (count) *count = 0;
                        return nullptr;
                    }
                    same->items.push_back(a.added_item);
                    same->ga = ga;
                    hit = same;
                } else if (same->ga < ga && a.append_base_gen <= same->ga && a.size() >= same->items.size()) {
                    const uint64_t last_seq = same->items.empty() ? 0 : same->items.back()->seq;
                    const size_t old_n = same->items.size();
                    if (!tt::try_vec_grow(same->items, a.size())) {
                        if (count) *count = 0;
                        return nullptr;
                    }
                    for (auto &kv : a) {
                        if (kv.second.seq > last_seq) same->items.push_back(&kv.second);
                    }
                    if (same->items.size() == a.size()) {
                        std::sort(same->items.begin() + (ptrdiff_t)old_n, same->items.end(),
                                  [](const Value *x, const Value *y) { return x->seq < y->seq; });
                        same->ga = ga;
                        hit = same;
                    } else {
                        same->items.resize(old_n);
                    }
                }
            }
        }
        if (!hit) {
            hit = same ? same : victim;
            hit->ida = ida; hit->idb = idb; hit->ga = ga; hit->gb = gb;
            hit->items.clear();
            size_t need = 0;
            if (!tt::checked_add(a.size(), b ? b->size() : (size_t)0, &need) || !tt::try_vec_grow(hit->items, need)) {
                hit->ida = 0;
                if (count) *count = 0;
                return nullptr;
            }
            if constexpr (std::is_same_v<T, Value>) {
                for (auto &v : a) hit->items.push_back(&v.second);
                std::sort(hit->items.begin(), hit->items.end(), [](const Value *x, const Value *y) { return x->seq < y->seq; });
                if (b) {
                    const size_t base = hit->items.size();
                    for (auto &v : *b) if (!a.count(v.first)) hit->items.push_back(&v.second);
                    std::sort(hit->items.begin() + (ptrdiff_t)base, hit->items.end(), [](const Value *x, const Value *y) { return x->seq < y->seq; });
                }
            } else if (!b) {
                for (auto &kv : a) hit->items.push_back(&kv.second);
            } else {
                auto ia = a.begin(), ib = b->begin();
                while (ia != a.end() || ib != b->end()) {
                    if (ib == b->end() || (ia != a.end() && ia->first < ib->first)) { hit->items.push_back(&ia->second); ++ia; }
                    else if (ia == a.end() || ib->first < ia->first) { hit->items.push_back(&ib->second); ++ib; }
                    else { hit->items.push_back(&ia->second); ++ia; ++ib; }
                }
            }
        }
        hit->stamp = ++sh.clock;
        if (count) *count = hit->items.size();
        return idx < hit->items.size() ? hit->items[idx] : nullptr;
    }
};
EnumCache<Key *> key_enum_cache;
EnumCache<Value> val_enum_cache;

Key *const *merged_at(const TrackedMap<Key *> &a, const TrackedMap<Key *> *b, size_t idx, size_t *count = nullptr)
{ return key_enum_cache.at(a, b, idx, count); }
const Value *merged_at(const TrackedMap<Value> &a, const TrackedMap<Value> *b, size_t idx, size_t *count = nullptr)
{ return val_enum_cache.at(a, b, idx, count); }

bool is_performance(HANDLE h) { ULONG_PTR v = (ULONG_PTR)predefined(h); return v == 0x80000004u || v == 0x80000050u || v == 0x80000060u; }
/* what HKEY_PERFORMANCE_DATA (no key otherwise) and the two text keys (`text`) answer a call (Windows) */
LONG performance_key(HANDLE h, LONG text) { return (ULONG_PTR)predefined(h) == 0x80000004u ? ERROR_INVALID_HANDLE : text; }
/* a value of a performance key (pdh.cpp): too small a buffer for the binary data leaves the size alone (Windows) */
LONG query_performance(const char16_t *name, DWORD *type, BYTE *data, DWORD *len, bool ansi)
{
    DWORD t;
    std::vector<BYTE> v = tt_perf_key_value(name, &t);
    if (data && !len) return ERROR_INVALID_PARAMETER;
    uint32_t room;
    if (t == REG_BINARY && len && tt_peek_u32(len, &room) && (!data || room < v.size())) return ERROR_MORE_DATA;
    if (t == REG_MULTI_SZ && !ansi) {
        u16 w(v.begin(), v.end());
        v.assign((const uint8_t *)w.data(), (const uint8_t *)(w.data() + w.size()));
    }
    return copy_out(v, t, type, data, len, ansi);
}
LONG query_value(HANDLE h, const char16_t *name, DWORD *type, BYTE *data, DWORD *len, bool ansi)
{
    if (is_performance(h)) {
        ULONG_PTR ph = (ULONG_PTR)predefined(h);
        if (ph == 0x80000050u || ph == 0x80000060u) {
            RegRdLock l;
            if (reg_needs_write_refresh()) { l.upgrade(); refresh_all(); }
            Key *k = nullptr; bool cr_unused = false;
            if (find_key(&reg.machine, u"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Perflib\\009", 0, false, 0, &k, &cr_unused, false) == ERROR_SUCCESS && k) {
                if (__builtin_expect(k->raw_len != 0, 0)) { l.upgrade(); if (!k->deleted) ensure_values(k); }
                if (!k->deleted) if (const Value *found = find_value(k, Cr{}, name)) {
                    const Value &v = *found;
                    if (ansi && is_string_type(v.type)) {
                        LONG ar = 0;
                        if (copy_out_ansi_ascii(v.data, v.type, type, data, len, &ar)) return ar;
                        return copy_out(to_ansi(v.data), v.type, type, data, len, true);
                    }
                    return copy_out(v.data, v.type, type, data, len, ansi);
                }
            }
        }
        return query_performance(name, type, data, len, ansi);
    }
    RegRdLock l;
    Cr cr;
    /* a failed query of a non-NULL handle: REG_NONE (W) and, without a buffer, size 0 (Win11 26100) */
    auto none = [&](LONG e) { if (!ansi) put_u32(type, 0); if (!data) put_u32(len, 0); return e; };
    Key *k = key_of_ro(l, h, nullptr, &cr, false, KEY_QUERY);
    if (!k) return h ? none(no_key()) : no_key();
    if (is_predefined(h)) if (LONG e = need(h, k, 0, KEY_QUERY)) return e;
    const Value *found = find_value(k, cr, name);
    if (!found) return none(ERROR_FILE_NOT_FOUND);
    const Value &v = *found;
    if (ansi && is_string_type(v.type)) {
        LONG ar = 0;
        if (copy_out_ansi_ascii(v.data, v.type, type, data, len, &ar)) return ar;
        return copy_out(to_ansi(v.data), v.type, type, data, len, true);
    }
    return copy_out(v.data, v.type, type, data, len, ansi);
}

LONG set_value(HANDLE h, const char16_t *name, DWORD type, const BYTE *data, DWORD len, bool ansi)
{
    if (is_performance(h)) return performance_key(h, 1010 /* ERROR_BADKEY */);
    if (!mem_in(data, len)) return ERROR_NOACCESS;
    /* the program's data is read before the lock is taken (copy_user says why) */
    Value v; v.name = name ? name_of(name) : u16(); v.type = type;
    if (v.name.size() > 16383) return ERROR_INVALID_PARAMETER;
    if (ansi && is_string_type(type)) {
        if (LONG err = from_ansi_try(data, len, v.data)) return err;
    } else if (len) {
        if (len > v.data.max_size() || !tt::try_alloc_probe(len)) return ERROR_NO_SYSTEM_RESOURCES;
        v.data.resize(len);
        if (!tt_peek_copy(v.data.data(), data, len)) return ERROR_NOACCESS;
    }
    u16 ln = lower(v.name);
    RegLock l;
    DWORD h_acc = 0;
    Key *k = key_of(h, nullptr, nullptr, false, KEY_SET, &h_acc);
    if (!k) return no_key();
    if (LONG e = need(h, k, h_acc, KEY_SET)) return e;
    Txn t(k->hive);
    if (k->deleted) return ERROR_KEY_DELETED;
    if (k->link && (type != REG_LINK || ln != LINK_VALUE)) return ERROR_ACCESS_DENIED;   /* a link holds where it leads, nothing else */
    const bool was_builtin = k->builtin;
    if (was_builtin) materialize_builtin(k);
    /* stored as given, also without a terminator (Windows); readers that need one (RegGetValue) add it */
    uint64_t was = k->write_time;
    const bool same = value_is(k, ln, type, v.data.data(), v.data.size());
    std::optional<Value> old;
    if (v.data.size() >= (64u << 10) && reg.hv[k->hive].ex_depth == 1 && !reg.loading) {
        /* Stream large OP_SET directly from stored Value in flush_pending (zero Op copy, 64 KiB log RAM). */
        mark_dirty(k);
        __atomic_add_fetch(&reg_local_gen, 1, __ATOMIC_RELEASE);
        uint64_t ts = now_ft();
        k->write_time = ts;
        int hive = k->hive;
        u16 path;
        bool has_path = key_path(k, &hive, &path);
        bool folds = has_path && (reg.hv[hive].pending_folds || folds_in(OP_SET, k, &v));
        old = k->values.set(ln, std::move(v));
        if (has_path) {
            auto it = k->values.find(ln);
            if (it != k->values.end()) {
                reg.hv[hive].pending_sets.push_back({ ts, std::move(path), &it->second });
                reg.hv[hive].pending_folds = folds;
            }
        }
    } else {
        record(OP_SET, k, &v);   /* also when it is the same: memory can be older than the files (another tool wrote them, they cannot be read) */
        old = k->values.set(ln, std::move(v));
    }
    touch(k);
    if (LONG e = t.commit()) {
        k->values.put_back(ln, std::move(old)); k->write_time = was;
        if (was_builtin) undo_from_files(k);
        return e;
    }
    notify(k, NOTIFY_LAST_SET, same);
    return ERROR_SUCCESS;
}

/* RegSetValueEx, RegSetKeyValue: a string passed without its terminator is stored with it when it follows the data
 * (Windows; NtSetValueKey stores what it gets) */
LONG set_value_sz(HANDLE h, const char16_t *name, DWORD type, const BYTE *data, DWORD len, bool ansi)
{
    if (!mem_in(data, len)) return ERROR_NOACCESS;
    size_t unit = ansi ? 1 : 2;
    if (is_string_type(type) && len >= unit && len <= UINT32_MAX - (DWORD)unit && len % unit == 0) {
        uint16_t last = 0, next = 1;
        if (!tt_peek_copy(&last, data + len - unit, unit)) return ERROR_NOACCESS;
        if (last && mem_in(data + len, unit) && tt_peek_copy(&next, data + len, unit) && !next) len += (DWORD)unit;
    }
    return set_value(h, name, type, data, len, ansi);
}

/* RegGetValue type filter (RRF_RT_*) */
bool type_allowed(DWORD flags, DWORD type)
{
    DWORD rt = flags & 0xFFFF;
    if (!rt || rt == 0xFFFF) return true;
    switch (type) {
    case REG_NONE: return rt & 0x1;
    case REG_SZ: return rt & 0x2;
    /* expanded it counts as REG_SZ, and RRF_RT_REG_EXPAND_SZ needs RRF_NOEXPAND (Windows 8 and later) */
    case REG_EXPAND_SZ: return rt & (flags & 0x10000000 /* RRF_NOEXPAND */ ? 0x4 : 0x2);
    case REG_BINARY: return rt & 0x8;
    case REG_DWORD: return rt & 0x10;
    case REG_MULTI_SZ: return rt & 0x20;
    case REG_QWORD: return rt & 0x40;
    default: return false;
    }
}

Key *internal_root_key_ro(RegRdLock &l, HANDLE h, int *view, Cr *cr)
{
    if (l.wr || reg_needs_write_refresh()) {
        l.upgrade();
        refresh_all();
    }
    HANDLE ph = predefined(h);
    if (ph == HKEY_CLASSES_ROOT) {
        auto resolve_cr = [&]() -> std::pair<Key *, Key *> {
            Key *m = (classes_cache[0] && !classes_cache[0]->deleted) ? classes_cache[0]
                                                                      : walk(&reg.machine, u"Software\\Classes", false);
            Key *u = (classes_cache[1] && !classes_cache[1]->deleted) ? classes_cache[1]
                                                                      : (reg.current_user ? walk(reg.current_user, u"Software\\Classes", false) : nullptr);
            if (m && m->builtin) m = nullptr;
            if (u && u->builtin) u = nullptr;
            return { u, m };
        };
        auto [u, m] = resolve_cr();
        if ((m && m->raw_len) || (u && u->raw_len)) {
            l.upgrade();
            refresh_all();
            std::tie(u, m) = resolve_cr();
            if (m) ensure_values(m);
            if (u) ensure_values(u);
        }
        if (view) *view = NATIVE_VIEW;
        if (cr) { cr->on = true; cr->user = u; cr->mach = m; }
        return u ? u : m;
    }
    auto resolve_predef = [&]() -> Key * {
        if (ph == HKEY_LOCAL_MACHINE) return &reg.machine;
        if (ph == HKEY_CURRENT_USER) return reg.current_user;
        if (ph == HKEY_USERS) return &reg.users;
        if (ph == HKEY_CURRENT_CONFIG) return walk(&reg.machine, u"System\\ControlSet001\\Hardware Profiles\\Current", false);
        return nullptr;
    };
    if (ph == HKEY_LOCAL_MACHINE || ph == HKEY_CURRENT_USER || ph == HKEY_USERS || ph == HKEY_CURRENT_CONFIG) {
        Key *r = resolve_predef();
        if (r && r->raw_len) {
            l.upgrade();
            refresh_all();
            r = resolve_predef();
            if (r && !r->deleted) ensure_values(r);
        }
        if (!r || r->deleted) return nullptr;
        if (view) *view = NATIVE_VIEW;
        return r;
    }
    key_err = ERROR_INVALID_HANDLE;
    Key *k = key_of_ro(l, h, view, cr, true, 0u);
    if (!k) return nullptr;
    if (cr && cr->on) {
        if (cr->user && cr->user->builtin) cr->user = nullptr;
        if (cr->mach && cr->mach->builtin) cr->mach = nullptr;
        return cr->user ? cr->user : cr->mach;
    }
    return k->builtin ? nullptr : k;
}

Key *internal_find_ro(RegRdLock &l, HANDLE root, const char16_t *sub, DWORD sam, Cr *cr_out)
{
    int pview = NATIVE_VIEW;
    Cr cr;
    Key *p = internal_root_key_ro(l, root, &pview, &cr);
    if (!p) return nullptr;
    if (!sub || !*sub) {
        if (cr_out) *cr_out = cr;
        return p;
    }
    const char16_t *s = sub;
    if (*s == u'\\') {
        if (predefined(root) != HKEY_CLASSES_ROOT) return nullptr;
        while (*s == u'\\') s++;
        if (!*s) { if (cr_out) *cr_out = cr; return p; }
    }
    int view = open_view(sam, pview);
    if (cr.on) {
        Key *u = nullptr, *m = nullptr; bool cr_unused = false;
        if (cr.user) find_key(cr.user, s, view, false, 0, &u, &cr_unused);
        if (cr.mach) find_key(cr.mach, s, view, false, 0, &m, &cr_unused);
        if (u && u->builtin) u = nullptr;
        if (m && m->builtin) m = nullptr;
        if (!u && !m) return nullptr;
        if ((u && u->raw_len) || (m && m->raw_len)) {
            l.upgrade();
            if (u && u->deleted) u = nullptr;
            if (m && m->deleted) m = nullptr;
            if (u) ensure_values(u);
            if (m) ensure_values(m);
            if (!u && !m) return nullptr;
        }
        if (cr_out) *cr_out = { true, u, m };
        return u ? u : m;
    }
    Key *target = nullptr; bool cr_unused = false;
    if (find_key(p, s, view, false, 0, &target, &cr_unused, false) != ERROR_SUCCESS || !target || target->builtin)
        return nullptr;
    if (target->raw_len) {
        l.upgrade();
        if (target->deleted) return nullptr;
        ensure_values(target);
    }
    if (cr_out) *cr_out = Cr{};
    return target;
}

LONG get_value(HANDLE h, const char16_t *sub, const char16_t *name, DWORD flags, DWORD *type, void *data, DWORD *len, bool ansi, bool pad_small = true, bool internal = false)
{
    /* RRF_SUBKEY_WOW6464KEY / RRF_SUBKEY_WOW6432KEY: the view of sub; both at once is invalid (Windows 10) */
    if (!(flags & 0xFFFFu)) return ERROR_INVALID_PARAMETER;
    DWORD wow = flags & 0x30000;
    if (wow == 0x30000) return ERROR_INVALID_PARAMETER;
    DWORD sam = wow == 0x10000 ? KEY_WOW64_64KEY : wow == 0x20000 ? KEY_WOW64_32KEY : 0;
    if (data && !len) return ERROR_INVALID_PARAMETER;
    /* RRF_ZEROONFAILURE clears the buffer also when sub is missing (Windows) */
    auto zero_fail = [&, room = len ? *len : 0](LONG e) -> LONG {
        if (e && data && (flags & 0x20000000)) {
            if (!internal && !mem_out(data, room)) return ERROR_NOACCESS;
            memset(data, 0, room);
        }
        return e;
    };
    DWORD t = 0;
    uint8_t sbuf[516];
    std::vector<uint8_t> hbuf;
    uint8_t *vptr = sbuf;
    size_t vlen = 0;
    bool using_heap = false;
    LONG r = ERROR_SUCCESS;
    bool sub_failed = false;
    bool perf_fallback = false;
    if (!internal && is_performance(h)) {
        if (sub && *sub) return zero_fail(performance_key(h, ERROR_INVALID_HANDLE));
        DWORD n = 0;
        r = query_value(h, name, &t, nullptr, &n, ansi);
        while (r == ERROR_SUCCESS || r == ERROR_MORE_DATA) {
            if (r == ERROR_MORE_DATA && n + 2 <= hbuf.size()) n = (DWORD)hbuf.size() * 2;
            hbuf.resize(n + 2);
            if ((r = query_value(h, name, &t, hbuf.data(), &n, ansi)) == ERROR_SUCCESS) break;
        }
        if (r == ERROR_SUCCESS) { hbuf.resize(n); vptr = hbuf.data(); vlen = n; using_heap = true; }
    } else {
        bool has_sub = sub && *sub;
        if (!internal && has_sub) {
            mmdevices_open(h, sub);
            pnp_enum_open(h, sub);
            fonts_open(h, sub);
        }
        bool sub_not_found = false;
        {
            RegRdLock l;
            int pview = NATIVE_VIEW;
            Cr cr;
            DWORD h_acc = 0;
            Key *p = internal ? internal_root_key_ro(l, h, &pview, &cr)
                              : key_of_ro(l, h, &pview, &cr, has_sub, has_sub ? 0u : KEY_QUERY, &h_acc);
            if (!p) {
                r = internal ? ERROR_FILE_NOT_FOUND : no_key();
                sub_failed = has_sub;
            } else {
                Key *target = p;
                Cr target_cr = cr;
                if (has_sub) {
                    if (!internal && tt_reg_depth > 0 && tt_reg_app) {
                        tt_thread *cur_t = tt_current();
                        if (__builtin_expect(cur_t && __atomic_load_n(&cur_t->imp_token, __ATOMIC_ACQUIRE) != nullptr, 0)) {
                            int imp = tt_thread_impersonation_level();
                            if (imp >= 0 && imp < 2 /* SecurityImpersonation */) {
                                r = imp == 0 ? 1347 /* ERROR_CANT_OPEN_ANONYMOUS */ : 1346 /* ERROR_BAD_IMPERSONATION_LEVEL */;
                                sub_failed = true;
                            }
                        }
                    }
                    const char16_t *s = sub;
                    if (!r && *s == u'\\') {
                        if (predefined(h) != HKEY_CLASSES_ROOT) { r = ERROR_BAD_PATHNAME; sub_failed = true; }
                        else while (*s == u'\\') s++;
                    }
                    if (!r && *s) {
                        int view = open_view(sam, pview);
                        if (!internal && __builtin_expect(!reg.classes_builtin_loaded && tt_reg_depth > 0 && tt_reg_app && !reg.no_seed &&
                                                          (cr.on || path_reaches_machine_classes(p, s, view)), 0)) {
                            l.upgrade();
                            ensure_classes_builtin_locked();
                            if (cr.on) {
                                if (cr.user && cr.user->deleted) cr.user = nullptr;
                                if (cr.mach && cr.mach->deleted) cr.mach = nullptr;
                                p = cr.user ? cr.user : cr.mach;
                                if (!p) { r = ERROR_KEY_DELETED; sub_failed = true; }
                            } else if (p->deleted) {
                                r = ERROR_KEY_DELETED;
                                sub_failed = true;
                            }
                        }
                        if (!r && cr.on) {
                            Key *u = nullptr, *m = nullptr; bool cr_unused = false;
                            if (cr.user) find_key(cr.user, s, view, false, 0, &u, &cr_unused);
                            if (cr.mach) find_key(cr.mach, s, view, false, 0, &m, &cr_unused);
                            if (internal) {
                                if (u && u->builtin) u = nullptr;
                                if (m && m->builtin) m = nullptr;
                            }
                            if (!u && !m) { r = ERROR_FILE_NOT_FOUND; sub_failed = true; sub_not_found = !internal; }
                            else { target = u ? u : m; target_cr = { true, u, m }; }
                        } else if (!r) {
                            bool cr_unused = false;
                            r = find_key(p, s, view, false, 0, &target, &cr_unused, false);
                            if (!r && internal && target && target->builtin) {
                                r = ERROR_FILE_NOT_FOUND;
                                target = nullptr;
                            }
                            if (r) {
                                sub_failed = true;
                                sub_not_found = !internal && (r == ERROR_FILE_NOT_FOUND);
                            } else if (!internal && target->hive == 0 &&
                                ((target->name.size() == 3 && comp_is({ target->name.data(), 3 }, "009", 3)) ||
                                 (target->name.size() == 15 && comp_is({ target->name.data(), 15 }, "currentlanguage", 15)))) {
                                int hv = 0; u16 kp;
                                if (key_path(target, &hv, &kp) && hv == 0) {
                                    u16 lp = lower(kp);
                                    if (lp == u"software\\microsoft\\windows nt\\currentversion\\perflib\\009" ||
                                        lp == u"software\\wow6432node\\microsoft\\windows nt\\currentversion\\perflib\\009" ||
                                        lp == u"software\\microsoft\\windows nt\\currentversion\\perflib\\currentlanguage" ||
                                        lp == u"software\\wow6432node\\microsoft\\windows nt\\currentversion\\perflib\\currentlanguage")
                                        perf_fallback = true;
                                }
                            }
                        }
                    }
                    if (!r && !internal) {
                        if (LONG e = need_key(target, KEY_QUERY)) { r = e; sub_failed = true; }
                    }
                } else if (!internal) {
                    if (LONG e = need(h, p, h_acc, KEY_QUERY)) r = e;
                }
                if (!r) {
                    if (__builtin_expect(target->raw_len || (target_cr.on && target_cr.mach && target_cr.mach->raw_len), 0)) {
                        l.upgrade();
                        if (target->deleted) { r = ERROR_KEY_DELETED; }
                        else {
                            ensure_values(target);
                            if (target_cr.on && target_cr.mach && !target_cr.mach->deleted) ensure_values(target_cr.mach);
                        }
                    }
                }
                if (!r) {
                    const Value *found = find_value(target, target_cr, name);
                    if (!found) {
                        if (!perf_fallback) r = ERROR_FILE_NOT_FOUND;
                    } else {
                        perf_fallback = false;
                        t = found->type;
                        vlen = found->data.size();
                        if (vlen <= 512) {
                            if (vlen) memcpy(sbuf, found->data.data(), vlen);
                            vptr = sbuf; using_heap = false;
                        } else {
                            hbuf.assign(found->data.begin(), found->data.end());
                            vptr = hbuf.data(); using_heap = true;
                        }
                    }
                }
            }
        }
        if (sub_not_found) {
            size_t sn = 0;
            while (sub[sn]) sn++;
            if (sn && sub[sn - 1] == u'}') tt_redist_key_missing(tt::U8((const WCHAR *)sub).c_str());
        }
        if (sub_failed) return zero_fail(r);
        if (perf_fallback) {
            DWORD n = 0;
            HANDLE ph = (HANDLE)(LONG_PTR)(LONG)0x80000050u;
            r = query_value(ph, name, &t, nullptr, &n, ansi);
            while (r == ERROR_SUCCESS || r == ERROR_MORE_DATA) {
                if (r == ERROR_MORE_DATA && n + 2 <= hbuf.size()) n = (DWORD)hbuf.size() * 2;
                hbuf.resize(n + 2);
                if ((r = query_value(ph, name, &t, hbuf.data(), &n, ansi)) == ERROR_SUCCESS) break;
            }
            if (r == ERROR_SUCCESS) { hbuf.resize(n); vptr = hbuf.data(); vlen = n; using_heap = true; }
        } else if (r == ERROR_SUCCESS && ansi && is_string_type(t)) {
            size_t wc = vlen / 2;
            if (!wc) {
                vlen = 0;
            } else {
                int need_a = tt_utf16_to_acp((const WCHAR *)vptr, (int)wc, nullptr, 0);
                if (need_a <= 512) {
                    uint8_t tmp_a[516];
                    if (need_a > 0) tt_utf16_to_acp((const WCHAR *)vptr, (int)wc, (char *)tmp_a, need_a);
                    if (need_a > 0) memcpy(sbuf, tmp_a, (size_t)need_a);
                    vptr = sbuf; vlen = (size_t)(need_a > 0 ? need_a : 0); using_heap = false;
                } else {
                    std::vector<uint8_t> tmp_a((size_t)need_a);
                    tt_utf16_to_acp((const WCHAR *)vptr, (int)wc, (char *)tmp_a.data(), need_a);
                    hbuf.swap(tmp_a);
                    vptr = hbuf.data(); vlen = hbuf.size(); using_heap = true;
                }
            }
        }
    }
    /* the value is handed out even when its type is not the one asked for; RRF_ZEROONFAILURE clears the buffer (Windows) */
    auto done = zero_fail;
    /* a missing value reports size 0 when no buffer was given; with one the size stays (Windows) */
    if (r != ERROR_SUCCESS) { if (type) *type = 0; if (len && !data) *len = 0; return done(r); }
    LONG bad = !type_allowed(flags, t) ? ERROR_UNSUPPORTED_TYPE : 0;
    DWORD rt = flags & 0xFFFF;
    if (t == REG_BINARY && ((rt == 0x18 && vlen > 4) || (rt == 0x48 && vlen > 8))) bad = 1629 /* ERROR_DATATYPE_MISMATCH */;
    DWORD raw_stored = (DWORD)vlen;
    auto push_zeroes = [&](size_t cnt) {
        if (!using_heap && vlen + cnt <= sizeof sbuf) {
            memset(sbuf + vlen, 0, cnt);
            vlen += cnt;
        } else {
            if (!using_heap) { hbuf.assign(sbuf, sbuf + vlen); using_heap = true; }
            hbuf.insert(hbuf.end(), cnt, 0);
            vptr = hbuf.data(); vlen = hbuf.size();
        }
    };
    if (is_string_type(t)) {
        size_t unit = ansi ? 1 : 2;
        if (unit == 2 && (vlen & 1)) {
            vlen &= ~(size_t)1;
            if (using_heap) hbuf.resize(vlen);
        }
        if (vlen < unit || vptr[vlen - 1] || (unit == 2 && vptr[vlen - 2])) push_zeroes(unit);
        /* a REG_MULTI_SZ ends in two terminators: empty and single-NUL values get a second terminator (Win11 26100) */
        if (t == REG_MULTI_SZ && (vlen < 2 * unit || vptr[vlen - unit - 1] || (unit == 2 && vptr[vlen - unit - 2]))) push_zeroes(unit);
    }
    bool was_expand = t == REG_EXPAND_SZ;
    DWORD raw_need = (DWORD)vlen;
    if (t == REG_EXPAND_SZ && !(flags & 0x10000000)) {
        /* expand %VAR% (RRF_NOEXPAND not set); RegGetValueA too (bug: it returned the raw string) */
        if (!ansi) {
            auto exp = TT_BUILTIN_FN("kernel32", ExpandEnvironmentStringsW, DWORD, LPCWSTR, LPWSTR, DWORD);
            if (exp) {
                WCHAR sexp[258];
                DWORD cap = (DWORD)(sizeof sexp / sizeof *sexp);
                DWORD need = exp((LPCWSTR)vptr, sexp, cap);
                if (need > 0 && need <= cap) {
                    size_t bytes = (size_t)need * sizeof(WCHAR);
                    memcpy(sbuf, sexp, bytes);
                    vptr = sbuf; vlen = bytes; using_heap = false; t = REG_SZ;
                } else if (need > cap) {
                    for (;;) {
                        if (need > SIZE_MAX / sizeof(WCHAR)) break;
                        size_t bytes = (size_t)need * sizeof(WCHAR);
                        std::vector<uint8_t> tmp;
                        if (!tt::try_vec_grow(tmp, bytes)) break;
                        tmp.resize(bytes);
                        DWORD got = exp((LPCWSTR)vptr, (LPWSTR)tmp.data(), need);
                        if (!got) break;
                        if (got <= need) {
                            tmp.resize((size_t)got * sizeof(WCHAR));
                            hbuf.swap(tmp);
                            vptr = hbuf.data(); vlen = hbuf.size(); using_heap = true; t = REG_SZ;
                            break;
                        }
                        need = got;
                    }
                }
            }
        } else {
            auto exp = TT_BUILTIN_FN("kernel32", ExpandEnvironmentStringsA, DWORD, LPCSTR, LPSTR, DWORD);
            if (exp) {
                char sexp[516];
                DWORD cap = (DWORD)sizeof sexp;
                DWORD need = exp((LPCSTR)vptr, sexp, cap);
                if (need > 0 && need <= cap) {
                    memcpy(sbuf, sexp, need);
                    vptr = sbuf; vlen = need; using_heap = false; t = REG_SZ;
                } else if (need > cap) {
                    for (;;) {
                        std::vector<uint8_t> tmp;
                        if (!tt::try_vec_grow(tmp, need)) break;
                        tmp.resize(need);
                        DWORD got = exp((LPCSTR)vptr, (LPSTR)tmp.data(), need);
                        if (!got) break;
                        if (got <= need) {
                            tmp.resize(got);
                            hbuf.swap(tmp);
                            vptr = hbuf.data(); vlen = hbuf.size(); using_heap = true; t = REG_SZ;
                            break;
                        }
                        need = got;
                    }
                }
            }
        }
    }
    if (type) *type = t;
    if (!len) return bad;
    DWORD need = (DWORD)vlen;
    DWORD ret_need = need;
    bool expanded = was_expand && !(flags & 0x10000000);
    if (ansi && was_expand && !data) ret_need = need + 1;   /* RegGetValueA asks for one byte more than it writes (Windows) */
    else if (data && expanded && raw_need > ret_need) ret_need = raw_need;
    /* a refused type reports the stored size, not the expanded one (Win11 26100) */
    if (!ansi && bad && expanded) ret_need = raw_need;
    /* When data is NULL (wide only — RegGetValueA returns strlen+1) or smaller than raw stored string,
     * Windows RegGetValue cannot inspect NUL termination and adds +unit (+2*unit for REG_MULTI_SZ)
     * unless REG_EXPAND_SZ was already expanded. */
    if (pad_small && !expanded && is_string_type(t) && ((!ansi && !data) || (data && *len < raw_stored))) {
        DWORD unit = ansi ? 1u : 2u;
        DWORD aligned_stored = unit == 2u ? (raw_stored & ~1u) : raw_stored;
        DWORD pad_need = aligned_stored + (t == REG_MULTI_SZ ? 2u * unit : unit);
        if (ret_need < pad_need) ret_need = pad_need;
    }
    /* need (what is copied) can exceed ret_need when a refused type reports the raw size */
    if (data && *len < std::max(ret_need, need)) { *len = ret_need; return done(bad ? bad : ERROR_MORE_DATA); }
    if (data && !internal && !mem_out(data, need)) return ERROR_NOACCESS;
    if (data && need) memcpy(data, vptr, need);
    *len = ret_need;
    return bad ? done(bad) : ERROR_SUCCESS;
}

WINAPI __attribute__((noinline)) LONG enum_key(HANDLE h, DWORD idx, char16_t *name, DWORD *nlen, uint64_t *ft, bool ansi, char *aname, void *cls_buf = nullptr, DWORD *cls_len = nullptr)
{
    if (!nlen) return ERROR_INVALID_PARAMETER;
    if (is_performance(h)) return performance_key(h, ERROR_NO_MORE_ITEMS);
    RegRdLock l;
    Cr cr;
    Key *k = key_of_ro(l, h, nullptr, &cr, true, KEY_ENUM);
    if (!k) return no_key();
    if (is_predefined(h)) if (LONG e = need(h, k, 0, KEY_ENUM)) return e;
    const Key *const *c = merged_at(k->children, cr.on && cr.mach ? &cr.mach->children : nullptr, idx);
    if (!c) return ERROR_NO_MORE_ITEMS;
    const u16 &n = (*c)->name, &cls = (*c)->cls;
    uint32_t room, croom = 0;
    if (!tt_peek_u32(nlen, &room) || (cls_len && !tt_peek_u32(cls_len, &croom))) return ERROR_NOACCESS;
    /* too small a buffer, for the name or the class: nothing is written and the lengths stay as passed (Windows);
     * the write time is reported */
    if (ft && !copy_user(ft, &(*c)->write_time, sizeof *ft)) return ERROR_NOACCESS;
    std::string s = ansi ? ansi_of(n) : std::string(), cs = ansi ? ansi_of(cls) : std::string();
    size_t size = ansi ? s.size() : n.size(), csize = ansi ? cs.size() : cls.size(), unit = ansi ? 1 : 2;
    if (room <= size || (cls_buf && cls_len && croom <= csize)) {
        if (ansi && aname && room > 0 && room == size) {
            std::string trunc(s.data(), room - 1);
            if (!copy_user(aname, trunc.c_str(), room)) return ERROR_NOACCESS;
        }
        return ERROR_MORE_DATA;
    }
    if (!copy_user(ansi ? (void *)aname : name, ansi ? (const void *)s.c_str() : n.c_str(), (size + 1) * unit) || !put_u32(nlen, (uint32_t)size)) return ERROR_NOACCESS;
    if (cls_len && ((cls_buf && !copy_user(cls_buf, ansi ? (const void *)cs.c_str() : cls.c_str(), (csize + 1) * unit)) || !put_u32(cls_len, (uint32_t)csize))) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

WINAPI __attribute__((noinline)) LONG enum_value(HANDLE h, DWORD idx, char16_t *name, char *aname, DWORD *nlen, DWORD *type, BYTE *data, DWORD *dlen, bool ansi)
{
    if (!nlen || (ansi ? !aname : !name)) return ERROR_INVALID_PARAMETER;
    if (is_performance(h)) {
        /* every performance key has NT perflib's two values, each the data block; without room for that block (no buffer
         * at all, too small a one) MORE_DATA and the name untouched (Win11 26100). Always MORE_DATA spun programs that grow
         * the buffer until it fits (CPython's winreg.EnumValue: MemoryError, an endless loop once the DWORD size wrapped) */
        static const char16_t *const pn[] = { u"Global", u"Costly" };
        static const char *const pa[] = { "Global", "Costly" };
        if (idx >= 2) return ERROR_NO_MORE_ITEMS;
        uint32_t nroom;
        if (!tt_peek_u32(nlen, &nroom)) return ERROR_NOACCESS;
        if (nroom <= 6 || !data) return ERROR_MORE_DATA;
        if (LONG r = query_performance(pn[idx], type, data, dlen, ansi)) return r;
        bool ok = ansi ? copy_user(aname, pa[idx], 7) : copy_user(name, pn[idx], 14);
        return ok && put_u32(nlen, 6) ? ERROR_SUCCESS : ERROR_NOACCESS;
    }
    RegRdLock l;
    Cr cr;
    Key *k = key_of_ro(l, h, nullptr, &cr, false, KEY_QUERY);
    if (!k) return no_key();
    if (is_predefined(h)) if (LONG e = need(h, k, 0, KEY_QUERY)) return e;
    const Value *found = merged_at(k->values, cr.on && cr.mach ? &cr.mach->values : nullptr, idx);
    if (!found) {
        if (!ansi) put_u32(type, 0);
        return ERROR_NO_MORE_ITEMS;
    }
    const Value &v = *found;
    if (data && !dlen) return ERROR_INVALID_PARAMETER;
    std::string s = ansi ? ansi_of(v.name) : std::string();
    size_t nsz = ansi ? s.size() : v.name.size();
    std::vector<uint8_t> conv;
    if (ansi && is_string_type(v.type)) conv = to_ansi(v.data);
    const std::vector<uint8_t> &d = ansi && is_string_type(v.type) ? conv : v.data;
    /* too small a buffer: the type and the data size are reported; the A function still copies data that fits next to
     * a name that does not, the W function a name that fits next to data that does not (Windows) */
    uint32_t nroom, droom = 0;
    if (!tt_peek_u32(nlen, &nroom) || (dlen && !tt_peek_u32(dlen, &droom))) return ERROR_NOACCESS;
    bool name_fits = nroom > nsz, data_fits = !data || droom >= d.size();
    if (!name_fits || !data_fits) {
        if (ansi && !name_fits && aname && nroom > 0 && nroom == nsz) {
            std::string trunc(s.data(), nroom - 1);
            if (!copy_user(aname, trunc.c_str(), nroom)) return ERROR_NOACCESS;
        }
        if (ansi && data && data_fits) return copy_out(d, v.type, type, data, dlen, ansi) ?: ERROR_MORE_DATA;
        if (!put_u32(type, v.type) || !put_u32(dlen, (uint32_t)d.size())) return ERROR_NOACCESS;
        if (ansi || !name_fits) return ERROR_MORE_DATA;
        return copy_user(name, v.name.c_str(), (nsz + 1) * 2) && put_u32(nlen, (uint32_t)nsz) ? ERROR_MORE_DATA : ERROR_NOACCESS;
    }
    if (!copy_user(ansi ? (void *)aname : name, ansi ? (const void *)s.c_str() : v.name.c_str(), (nsz + 1) * (ansi ? 1 : 2)) || !put_u32(nlen, (uint32_t)nsz)) return ERROR_NOACCESS;
    if (!data && !dlen) return put_u32(type, v.type) ? ERROR_SUCCESS : ERROR_NOACCESS;
    return copy_out(d, v.type, type, data, dlen, ansi);
}

LONG refused(Key *k);
void undo_from_files(Key *k);
LONG clear_key(Key *k, Txn &t, const std::function<bool()> &refill = nullptr);
/* the walk of RegDeleteTree, reg delete and SHDeleteKey opens each key below for this. A link is not entered, on purpose: Windows
 * goes through it and destroys what it leads to, also outside the tree (and with a loop never ends: Win11 26100,
 * q1440.regdel.*.link_*); here the link goes and its target stays, as no program can depend on the loss. Only a
 * named key that is a link is followed, as there */
const DWORD WALK_ = DELETE_ | KEY_ENUM | KEY_QUERY;
/* the root key of a loaded hive goes only with RegUnLoadKey (Win11 26100, q1440.root.*) */
bool hive_root(Key *k)
{
    if (k->parent && k->parent != &reg.machine && k->parent != &reg.users) return false;
    const Mount *m = mount_of(k);
    return m && m->root == k;
}
/* TDR-7: built-in machine hive roots directly below HKLM (and HKLM\SOFTWARE\WOW6432Node, which 32-bit
 * processes reach via HKLM\SOFTWARE); Windows keeps the root and leaves SOFTWARE/SYSTEM/SAM/SECURITY intact. */
bool builtin_machine_hive(const Key *k, bool *empty_on_reg_del = nullptr)
{
    if (!k || !k->parent) return false;
    LowerBuf l(k->name);
    if (k->parent == &reg.machine) {
        if (l.sv == u"hardware") { if (empty_on_reg_del) *empty_on_reg_del = true; return true; }
        if (l.sv == u"software" || l.sv == u"system" || l.sv == u"sam" || l.sv == u"security") {
            if (empty_on_reg_del) *empty_on_reg_del = false;
            return true;
        }
        return false;
    }
    if (k->parent->parent == &reg.machine && l.sv == u"wow6432node") {
        LowerBuf pl(k->parent->name);
        if (pl.sv == u"software") {
            if (empty_on_reg_del) *empty_on_reg_del = false;
            return true;
        }
    }
    return false;
}
bool guarded(Key *k) { return closed_child(k->parent, k) || is_builtin_user_hive(k) || hive_root(k); }
bool stays(Key *k) { return guarded(k) || need_key(k, k->link ? DELETE_ : WALK_); }
/* nothing below k (neither HKLM nor HKEY_USERS) refuses */
bool free_below(Key *k)
{
    if (k->link || !app_checks()) return true;
    bool plain = false;   /* subkeys without a descriptor of their own all have the same rights (but AppDataLow): checked once */
    for (auto &c : k->children) {
        const bool own = !c.second->sd.empty() || c.second->link || c.first == u"appdatalow";
        if ((own || !plain) && stays(c.second)) return false;
        plain |= !own;
        if (!c.second->children.empty() && !free_below(c.second)) return false;
    }
    return true;
}
/* deletes the subkeys of k and, for a key of HKEY_CLASSES_ROOT in both parts (k is the user's), of mach, in the order of the
 * merged view. A key that refuses stays, with the keys above it and their values. again (RegDeleteTree): lists anew after every
 * delete, so a subkey in both parts goes in both, and ends at the first that refuses (which loses its own subkeys when only its
 * delete is refused: import.RegDeleteTreeW.child_denies_DELETE); else every name is deleted once: the
 * user's key, and the machine's under it is only emptied. some: a key was deleted (Win11 26100, q1440.hkcr.*, *.refused_subkey).
 * round: the named key was a link to this one. Where the walk comes to a link that leads here again, Windows goes round until its
 * stack or memory ends: what comes after it stays (*_of_the_link.link_to_the_parent, .link_to_the_tree_itself) */
LONG delete_below(Key *k, Key *mach, bool again, bool *some, Key *round = nullptr)
{
    std::set<u16> names;
    for (Key *p : { k, mach }) if (p) for (auto &c : p->children) names.insert(c.first);
    auto get = [](Key *p, const u16 &n) -> Key * { if (!p) return nullptr; auto it = p->children.find(n); return it == p->children.end() ? nullptr : it->second; };
    LONG err = 0;
    bool gone[2] = {};
    for (const u16 &n : names) {
        for (;;) {
            Key *u = get(k, n), *m = get(mach, n), *c = u ? u : m;
            LONG e = 0;
            if (stays(c)) {
                if (again && !guarded(c) && !c->link && !need_key(c, KEY_ENUM | KEY_QUERY)) e = delete_below(c, u && m && !m->link ? m : nullptr, again, some, round);
                err = e ? e : ERROR_ACCESS_DENIED;
            }
            else if (round && c->link && sub_key(c, 64, u"") == round) err = ERROR_NOT_ENOUGH_MEMORY;
            else if (!c->link && ((u && m) || round || !free_below(c)) && (e = delete_below(c, u && m && !m->link ? m : nullptr, again, some, round))) err = e;
            else {
                Key *from = u ? k : mach;
                mark_deleted_builtin(c);
                record(OP_DELKEY, c); from->children.erase(n); free_tree(c);
                gone[!u] = *some = true;
                if (again && u && m) continue;
            }
            break;
        }
        if (err && (again || err == ERROR_NOT_ENOUGH_MEMORY)) break;
    }
    for (int i = 0; i < 2; i++) if (gone[i]) { touch(i ? mach : k); notify(i ? mach : k, NOTIFY_NAME); }
    return err;
}
Key *named_link(Key *p, const Cr &cr, int view, const char16_t *sub)   /* the link that sub names (nullptr: another key) */
{
    if (!sub || !*sub || !__atomic_load_n(&have_links, __ATOMIC_ACQUIRE)) return nullptr;
    for (Key *from : { cr.on ? cr.user : p, cr.on ? cr.mach : nullptr }) {
        Key *k = nullptr; bool made;
        if (from && !find_key(from, sub, view, false, REG_OPTION_OPEN_LINK, &k, &made) && k->link) return k;
    }
    return nullptr;
}
/* sub == nullptr without tree (NtDeleteKey): the key of the handle itself, whose rights decide; some and keep:
 * tt_reg_delete_listable; one, below_hive: tt_reg_delete_tree */
LONG delete_key(HANDLE h, const char16_t *sub, bool tree, DWORD sam = 0, bool *some = nullptr, bool one = false, bool keep = false, bool below_hive = false)
{
    if ((sam & (KEY_WOW64_64KEY | KEY_WOW64_32KEY)) == (KEY_WOW64_64KEY | KEY_WOW64_32KEY)) return ERROR_INVALID_PARAMETER;
    RegLock l;
    int view;
    Cr cr;
    DWORD del_want = (sub && (!tree || *sub)) ? 0u : (tree ? (KEY_ENUM | KEY_SET) : DELETE_);
    DWORD h_acc = 0;
    Key *p = key_of(h, &view, &cr, false, del_want, &h_acc);
    if (!p) return no_key();
    if (sub && *sub == u'\\' && predefined(h) != HKEY_CLASSES_ROOT) return ERROR_BAD_PATHNAME;
    /* HKEY_CLASSES_ROOT itself (Win11 26100, q1440.names.*.empty, .--; NULL as "", which the other root keys do not tell apart) */
    if (cr.on && is_predefined(h) && !(sub && tt_reg_names_a_key(sub))) return tree ? ERROR_NOT_ENOUGH_MEMORY : ERROR_ACCESS_DENIED;
    /* HKCR: the user's key if there is one, else the machine's */
    if (__builtin_expect(!reg.classes_builtin_loaded && tt_reg_depth > 0 && tt_reg_app && !reg.no_seed &&
                         (cr.on || path_reaches_machine_classes(p, sub, open_view(sam, view))), 0))
        ensure_classes_builtin_locked();
    std::optional<Txn> tm, t;
    if (tree && cr.on) { tm.emplace(0); cr_recheck(cr, 0); }   /* both parts change */
    Key *k;
    if (LONG r = locked_sub(p, cr, open_view(sam, view), sub, t, &k)) return r;
    /* the key deleted needs DELETE (RegDeleteTree: and enumerating it); RegDeleteTree(h, NULL) empties h */
    DWORD right = tree ? (sub && *sub ? DELETE_ | KEY_ENUM | KEY_QUERY : KEY_ENUM | KEY_SET) : DELETE_;
    const bool named = sub && *sub && !keep;
    /* HKEY_USERS\<SID>_Classes is a hive on Windows, here a link: who names it does not mean HKCU\Software\Classes */
    const bool root = hive_root(k) || (k == classes_of(1) && named_link(p, cr, open_view(sam, view), sub) == reg.user_classes_link);
    bool own = tree && named && root;   /* the named key refuses to go: its subkeys go, it stays with its values */
    /* RegDeleteKey opens the key for DELETE, so its descriptor decides */
    if (LONG e = sub && (!tree || *sub) ? need_key(k, right) : need(h, k, h_acc, right)) {
        if (!tree || !named || some || need_key(k, KEY_ENUM | KEY_QUERY)) return e;
        own = true;   /* (import.RegDeleteTreeW.key_denies_DELETE; reg.exe deletes nothing then) */
    }
    /* nothing of it: the installer's rollback has not kept a hive. below_hive: one loaded from a file and named itself, not the user's
     * under its other names (bug: HKEY_USERS\<SID>_Classes emptied HKCU\Software\Classes) */
    Key *nl = named_link(p, cr, open_view(sam, view), sub);
    if (one && root && !(below_hive && hive_root(k) && !nl)) return ERROR_ACCESS_DENIED;
    /* TDR-7: [-HKLM\SOFTWARE], \SYSTEM, \SAM, \SECURITY refuse and stay intact; [-HKLM\HARDWARE] and [-HKCU\Software\Classes]
     * keep the hive root and empty subkeys and values (Win11 26100, RUN29 KK). */
    bool empty_hive_root = false;
    if (one && named) {
        bool empty_all = false;
        if (builtin_machine_hive(k, &empty_all)) {
            if (!empty_all || !below_hive || nl) return ERROR_ACCESS_DENIED;
            empty_hive_root = true;
        } else if (k == classes_of(1, false) && !nl) {
            empty_hive_root = true;
        }
    }
    if (!tree && (root || !k->children.empty())) return sub ? ERROR_ACCESS_DENIED : 145 /* ERROR_DIR_NOT_EMPTY */;   /* RegDeleteKey requires no subkeys */
    if (named && (!k->parent || is_builtin_user_hive(k))) return ERROR_ACCESS_DENIED;
    if (tm && t->hive == 0) t.reset();   /* the class is only the machine's: tm saves it (a nested Txn saves nothing) */
    Txn &w = t ? *t : *tm;
    if (empty_hive_root) return clear_key(k, w);
    if (tree && (k->parent || some)) {
        Key *m = !one && cr.on && k->hive == 1 && k != classes_of(1) ? counterpart(k, 0) : nullptr;
        /* the machine's part is what the name asked for (or the handle) leads to there: with a link in either part that is another
         * key than the one at k's place, and neither is touched */
        if (m && (m->link || m != (!cr.mach || !sub || !*sub ? cr.mach : sub_key(cr.mach, open_view(sam, view), sub)))) m = nullptr;
        bool any = false;
        Key *round = named_link(p, cr, open_view(sam, view), sub) ? k : nullptr;
        if (m || round || own || (some && !named) || !free_below(k)) {
            /* the walk is saved before anything else changes: what is undone after it knows only its own keys */
            if (LONG e = refused(k)) return e;
            if (m) if (LONG e = refused(m)) return e;
            LONG r = delete_below(k, m, !some, some ? some : &any, round), e = w.commit();
            if (e) undo_from_files(k);
            if (m) if (LONG f = tm->commit()) { undo_from_files(m); if (!e) e = f; }
            if (e) { if (some) *some = false; return e; }   /* (k and m may be other keys now) */
            if (r) return r;
            if (own) { if (some) *some = false; return ERROR_ACCESS_DENIED; }   /* (reg.exe says "Access is denied.", not "partially completed") */
        }
        if (some && !named) return ERROR_SUCCESS;
        if (m && !named) { ensure_values(m); if (!m->values.empty()) { if (LONG r = need_key(m, KEY_SET)) return r; if (LONG r = clear_key(m, *tm)) return r; } }
    }
    if (tree && !named) return clear_key(k, w);   /* RegDeleteTree(h, NULL): delete contents, keep key */
    if (!k->parent || is_builtin_user_hive(k)) return ERROR_ACCESS_DENIED;
    Key *parent = k->parent;
    uint64_t was = parent->write_time;
    const bool track_del = k->hive == 0 && (k->builtin || in_machine_classes(k));
    if (track_del) mark_deleted_builtin(k);
    record(OP_DELKEY, k);
    u16 name = lower(k->name);
    auto node = parent->children.take(name);
    if (LONG e = w.commit()) {
        parent->children.put_back(name, node); parent->write_time = was;
        if (track_del) undo_from_files(k);
        return e;
    }
    free_tree(k);
    touch(parent);
    notify(parent, NOTIFY_NAME);
    return ERROR_SUCCESS;
}

} // namespace
LONG tt_reg_delete_handle(HANDLE h) { TT_REG_CALL; return delete_key(h, nullptr, false); }   /* NtDeleteKey */
LONG tt_reg_delete_tree(HANDLE h, std::u16string_view sub, DWORD sam, bool below_hive)
{
    if (!tt_reg_names_a_key(sub)) return ERROR_INVALID_PARAMETER;   /* RegDeleteTree would empty the key of h, which may be a root */
    TT_REG_CALL;
    return delete_key(h, u16(sub).c_str(), true, sam, nullptr, true, false, below_hive);
}
LONG tt_reg_delete_listable(HANDLE h, const char16_t *sub, DWORD sam, bool *some, bool keep) { *some = false; TT_REG_CALL; return delete_key(h, sub, true, sam, some, false, keep); }
namespace {

/* ------------------------------------------------------------------ whole trees */

/* a private copy of a subtree. stop (RegCopyTree): it ends at the first link or subkey that refuses, and that is the answer of
 * the call, with what came before it copied (Win11 26100, q1440.regdel.RegCopyTreeW.*) */
Key *clone(const Key *src, LONG *stop = nullptr)
{
    ensure_values(src);
    Key *k = new (std::nothrow) Key;
    if (!k) return nullptr;
    k->name = src->name; k->cls = src->cls; k->link = src->link; k->values.assign(src->values); k->write_time = src->write_time; k->vol = src->vol;
    for (auto &c : src->children) {
        if (stop && !*stop) *stop = c.second->link ? ERROR_INVALID_PARAMETER : need_key(c.second, KEY_QUERY | KEY_ENUM);
        if (stop && *stop) break;
        Key *d = clone(c.second, stop);
        if (!d) { destroy(k); return nullptr; }
        set_parent(d, k); k->children.set(c.first, d);
    }
    return k;
}
void destroy(Key *k) { destroy_children(k); delete k; }
/* give dst src's values and subkeys (a write: Txn held); new keys are volatile if vol is set */
void set_class(Key *k, const u16 &cls)
{
    k->cls = cls;
    Value v; v.name = cls;
    record(OP_CLASS, k, &v);
}
void set_link(Key *k) { k->link = true; __atomic_store_n(&have_links, true, __ATOMIC_RELEASE); record(OP_LINK, k); }
/* levels of subkeys below k (a loaded tree is bounded by REG_MAX_DEPTH, so is the recursion) */
static size_t tree_depth(const Key *k)
{
    size_t d = 0;
    for (auto &c : k->children) d = std::max(d, 1 + tree_depth(c.second));
    return d;
}
/* false: a subkey would pass the depth limit (left out) */
bool copy_into(Key *dst, const Key *src, bool vol, bool copy_sd = false)
{
    if (dst->builtin) materialize_builtin(dst);
    if (!src->cls.empty() && dst->cls != src->cls) set_class(dst, src->cls);
    if (src->link && !dst->link) set_link(dst);
    if (copy_sd && !src->sd.empty()) {
        dst->sd = src->sd;
        dst->sd_dyn = src->sd_dyn;
        __atomic_store_n(&tt_reg_checks, true, __ATOMIC_RELEASE);
        Value sv; sv.type = src->sd_dyn; sv.data = src->sd;
        record(OP_SD, dst, &sv);
        notify(dst, NOTIFY_SECURITY);
    }
    ensure_values(src);
    ensure_values(dst);
    for (const Value *v : in_order(src->values)) {
        record(OP_SET, dst, v);
        dst->values.set(lower(v->name), *v);
    }
    if (!src->values.empty()) { touch(dst); notify(dst, NOTIFY_LAST_SET); }
    bool ok = true;
    for (auto &c : src->children) {
        Key *d = child(dst, c.second->name, true, nullptr, vol);
        ok = d && copy_into(d, c.second, vol, copy_sd) && ok;
    }
    return ok;
}
/* why no change below k can be saved, known before it is made: undo_from_files would have to read the files without the lock,
 * or could not read them (bug: such a state, or the change itself, was the answer of the next calls) */
LONG refused(Key *k)
{
    const Registry::Hive &h = reg.hv[k->hive];
    const Mount *m = mount_of(k);
    int e = h.lock_err ? h.lock_err : m && !m->root->parent ? m->err : h.load_err;
    return e ? save_error(e) : ERROR_SUCCESS;
}
/* a tree change with many parts could not be saved: k's tree as the files have it (open handles keep their keys) */
void undo_from_files(Key *k)
{
    for (Key *a = k; a; a = a->parent)
        for (auto &m : mounts) if (m.root == a && !a->parent) { m.id = {}; refresh_private_hives(k->hive); return; }
    reload(k->hive);
}
/* delete a key's values and subkeys (a write: Txn held) and save that; the HKLM root keeps its closed subkeys. refill: fills
 * the emptied key in the same transaction (false: not all of it fitted, ERROR_FILENAME_EXCED_RANGE) */
LONG clear_key(Key *k, Txn &t, const std::function<bool()> &refill)
{
    if (LONG e = refused(k)) return e;
    ensure_values(k);
    if (k == &reg.users || (k == &reg.machine && !test_hooks())) {
        for (auto it = k->children.begin(); it != k->children.end();)
            if (guarded(it->second)) ++it;
            else { mark_deleted_builtin(it->second); record(OP_DELKEY, it->second); free_tree(it->second); it = k->children.erase(it); }
        for (auto &v : k->values) record(OP_DELVAL, k, &v.second);
        k->values.clear(); touch(k);
        bool ok = !refill || refill();
        LONG e = t.commit();
        if (e) undo_from_files(k);
        notify(k, NOTIFY_NAME | NOTIFY_LAST_SET);
        return e ? e : ok ? ERROR_SUCCESS : ERROR_FILENAME_EXCED_RANGE;
    }
    const bool had_builtin = k->builtin || (k->hive == 0 && in_machine_classes(k));
    if (had_builtin) {
        for (auto &c : k->children) mark_deleted_builtin(c.second);
        if (k->builtin) materialize_builtin(k);
    }
    Key old;   /* what k held, set aside until the change is saved */
    auto swap = [&] {
        std::swap(k->children.m, old.children.m); std::swap(k->values.m, old.values.m);
        std::swap(k->values.seq, old.values.seq);
        std::swap(k->write_time, old.write_time); std::swap(k->cls, old.cls); std::swap(k->link, old.link);
        std::swap(k->sd, old.sd); std::swap(k->sd_dyn, old.sd_dyn);
        k->children.reset_tracking(); k->values.reset_tracking();
    };
    old.cls = k->cls; old.link = k->link; old.sd = k->sd; old.sd_dyn = k->sd_dyn;
    swap();
    record(OP_CLEAR, k);
    k->children.gone(); k->values.gone();
    bool ok = !refill || refill();
    LONG e = t.commit();
    if (e) { swap(); if (had_builtin) undo_from_files(k); }
    for (auto &c : old.children) free_tree(c.second);
    notify(k, NOTIFY_NAME | NOTIFY_LAST_SET);
    return e ? e : ok ? ERROR_SUCCESS : ERROR_FILENAME_EXCED_RANGE;
}

/* a name no Windows file can have ("n<.txt", "f.txt:"): a file made with it could be neither opened nor deleted (bug) */
bool bad_name(const char16_t *file) { return tt_ads_resolve_unix(tt::U8((const WCHAR *)file).c_str(), nullptr, nullptr, nullptr) == 123 /* ERROR_INVALID_NAME */; }
/* a Windows file name with its folder (relative names against the current directory) */
u16 full_path(const char16_t *win)
{
    if (!win || !*win) return u16();
    auto full = TT_BUILTIN_FN("kernel32", GetFullPathNameW, DWORD, LPCWSTR, DWORD, LPWSTR, LPWSTR *);
    if (!full) return u16();
    WCHAR buf[1024];
    DWORD n = full((LPCWSTR)win, 1024, buf, nullptr);
    if (!n) return u16();
    if (n < 1024) return u16((const char16_t *)buf, n);
    std::vector<WCHAR> dyn;
    for (;;) {
        if (!tt::try_vec_grow(dyn, n)) return u16();
        dyn.resize(n);
        DWORD r = full((LPCWSTR)win, n, dyn.data(), nullptr);
        if (!r) return u16();
        if (r < n) return u16((const char16_t *)dyn.data(), r);
        n = r;
    }
}
/* ... as a host path */
std::string host_path(const char16_t *win)
{
    const u16 full = full_path(win);
    if (full.empty()) return std::string();
    char *u = tt_w2u((const WCHAR *)full.c_str(), -1), *x = tt_win_to_unix(u);
    std::string r = x ? x : "";
    free(u); free(x);
    return r;
}
struct RegfAdapter {
    using Key = ::std::remove_pointer_t<decltype(reg.current_user)>;
    std::u16string_view name(const Key *x) const { return x->name; }
    std::u16string_view cls(const Key *x) const { return x->cls; }
    uint64_t write_time(const Key *x) const { return x->write_time; }
    bool is_link(const Key *x) const { return x->link; }
    bool skip(const Key *x, bool kv) const { return x->vol && !(kv && x->mounted); }
    std::pair<const uint8_t *, size_t> sd(const Key *x) const { return { x->sd.data(), x->sd.size() }; }
    template <typename Fn> void for_each_child(const Key *x, Fn &&fn) const {
        for (const auto &c : x->children) fn(c.second);
    }
    template <typename Fn> void for_each_value(const Key *x, Fn &&fn) const {
        ensure_values(x);
        for (const Value *v : in_order(x->values)) fn(v->name, v->type, v->data.data(), v->data.size());
    }
};
/* a subtree as a Windows binary regf hive file (RegSaveKey[Ex], loaded hives): serialized under reg.lock,
 * written whole off-lock via tt_write_file_atomic */
bool serialize_tree(Key *k, bool keep_vol, DWORD format, std::vector<uint8_t> &buf)
{
    if (!tt_regf_write(k, RegfAdapter{}, format, keep_vol, buf)) { errno = EINVAL; return false; }
    return true;
}
bool save_tree(Key *k, const std::string &path, bool keep_vol, DWORD format = TT_REGF_FMT_LATEST)
{
    std::vector<uint8_t> buf;
    if (!serialize_tree(k, keep_vol, format, buf)) return false;
    return tt_write_file_atomic(path.c_str(), buf.data(), buf.size(), 0644, true);
}
/* a hive file (Windows binary regf or legacy TITANIA REGISTRY 1 text) into a private tree (safe outside reg.lock) */
LONG load_tree(const std::string &path, Key *root, bool *saw_sd = nullptr, bool *saw_link = nullptr, LONG no_hive = 1009 /* ERROR_BADDB: a file of another kind */)
{
    int fd = (int)TEMP_FAILURE_RETRY(open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    if (fd < 0) return errno == ENOENT || errno == ENOTDIR ? ERROR_FILE_NOT_FOUND : (LONG)tt_errno_to_win(errno);
    struct stat st;
    if (fstat(fd, &st)) { int e = errno; close(fd); return (LONG)tt_errno_to_win(e); }
    if (!S_ISREG(st.st_mode) || st.st_size < 4) {
        close(fd);
        return 1009 /* ERROR_BADDB */;
    }
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    FILE *f = fdopen(fd, "rb");
    if (!f) { close(fd); return ERROR_NOT_ENOUGH_MEMORY; }
    uint8_t head[18] = {};
    size_t got = fread(head, 1, sizeof head, f);
    if (got >= 4 && tt_regf_is_regf(head, got)) {
        if (st.st_size < (off_t)(TT_REGF_HDR_SIZE + 0x1000u) || (uint64_t)st.st_size > SIZE_MAX) {
            fclose(f);
            return 1009 /* ERROR_BADDB */;
        }
        const size_t hive_sz = (size_t)st.st_size;
        tt::Malloc<uint8_t> buf((uint8_t *)malloc(hive_sz));
        if (!buf) {
            fclose(f);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        memcpy(buf.get(), head, got);
        size_t rem = hive_sz - got;
        bool ok = rem == 0 || fread(buf.get() + got, 1, rem, f) == rem, bad = ferror(f);
        fclose(f);
        if (!ok) return bad ? 1016 /* ERROR_REGISTRY_IO_FAILED */ : 1009 /* ERROR_BADDB */;
        using RegKey = Key;
        struct Builder {
            using Key = RegKey;
            bool *saw_sd;
            bool *saw_link;
            Key *add_child(Key *parent, const std::u16string &name) {
                if (parent->depth >= REG_MAX_DEPTH) return nullptr;
                u16 l = lower(name);
                auto it = parent->children.find(l);
                if (it != parent->children.end()) return it->second;
                Key *c = new (std::nothrow) Key;
                if (!c) return nullptr;
                c->name = name;
                set_parent(c, parent);
                c->hive = parent->hive;
                c->depth = parent->depth + 1;
                parent->children.set(l, c);
                return c;
            }
            void set_key_meta(Key *k, const std::u16string &cls, uint64_t wt, bool vol, bool link, const uint8_t *sd, uint32_t sd_len) {
                k->cls = cls;
                k->write_time = wt;
                if (vol) k->vol = true;
                if (link) { k->link = true; if (saw_link) *saw_link = true; }
                if (sd && sd_len) {
                    k->sd.assign(sd, sd + sd_len);
                    k->sd_dyn = (tt_rd16_le(sd + 2) & 0x1000u) == 0;
                    if (saw_sd) *saw_sd = true;
                }
            }
            void add_value(Key *k, const std::u16string &name, uint32_t type, const uint8_t *data, size_t len) {
                Value v;
                v.name = name;
                v.type = type;
                if (data && len) v.data.assign(data, data + len);
                k->values.set(lower(name), std::move(v));
            }
        } builder{ saw_sd, saw_link };
        if (!tt_regf_read(buf.get(), hive_sz, root, builder)) {
            destroy_children(root);
            root->values.clear();
            root->cls.clear();
            root->sd.clear();
            root->link = false;
            return 1009 /* ERROR_BADDB */;
        }
        return ERROR_SUCCESS;
    }
    if (got < 18 || memcmp(head, "TITANIA REGISTRY 1", 18) != 0) { bool bad = ferror(f); fclose(f); return bad ? 1016 /* ERROR_REGISTRY_IO_FAILED */ : no_hive; }
    int err = 0;
    rewind(f);
    load_text(root, f, false, saw_sd, saw_link, &err);
    if (err) destroy_children(root);
    return err ? 1016 /* ERROR_REGISTRY_IO_FAILED */ : ERROR_SUCCESS;
}

/* ---- loaded hives (RegLoadKey, RegLoadAppKey): a subtree backed by its own file, written whole with every change, by the
 * process that makes it and before its call returns (save_mounts, in flush_pending). RegLoadKey's keys are part of
 * the registry for every process (volatile there: the file, not the prefix's hive, keeps them), and any of them may change or
 * unload them: which file they belong to is in the private volatile key PRIVATE_KEY\\Mounts (bug: only the loading process
 * knew; after it ended, others' changes were reported as saved and reached no file). RegLoadAppKey's are private to the
 * processes that load the same file (refresh_private_hives). ---- */
u16 mount_name(const Key *root) { return root->parent == &reg.users ? u"USER\\" + root->name : root->name; }
Key *mount_files(bool create)
{
    Key *rt = walk(&reg.machine, PRIVATE_KEY, create);
    return rt ? child(rt, u"Mounts", create, nullptr, true) : nullptr;
}
Mount *mount_of(Key *k)
{
    for (Key *a = k; a; a = a->parent) for (auto &m : mounts) if (m.root == a) return &m;
    if (!k->mounted) return nullptr;
    Key *r = k;   /* loaded by another process */
    while (r->parent && r->parent->mounted) r = r->parent;
    std::string file;
    Key *files = r->parent ? mount_files(false) : nullptr;
    if (!files || !get_sz(files, mount_name(r).c_str(), &file)) return nullptr;
    for (auto it = mounts.begin(); it != mounts.end();) {
        if (it->root->deleted) {
            if (it->file_lock_fd >= 0) close(it->file_lock_fd);
            key_unref_deferred(it->root);
            it = mounts.erase(it);
        } else ++it;
    }
    if (!tt::try_vec_grow(mounts, mounts.size() + 1u)) return nullptr;
    key_ref(r);
    mounts.push_back({ r, std::move(file) });
    return &mounts.back();
}
void mark_dirty(Key *k) { if (k->mounted || !mounts.empty()) if (Mount *m = mount_of(k)) m->dirty = true; }
/* write the loaded hives this transaction changed to their files; 0 or errno. reg.lock is dropped for the disk writes, the
 * hive's exclusive lock keeps other writers out. */
int save_mounts(bool *saved)
{
    for (;;) {
        auto it = std::find_if(mounts.begin(), mounts.end(), [](const Mount &m) { return m.dirty && !m.root->deleted; });
        if (it == mounts.end()) return 0;
        it->dirty = false;
        const Registry::Hive &h = reg.hv[it->root->hive];
        if (int e = h.lock_err ? h.lock_err : it->root->parent ? h.load_err : it->err) return e;   /* the tree may lack others' changes */
        std::vector<uint8_t> buf;
        if (!serialize_tree(it->root, true, TT_REGF_FMT_LATEST, buf)) return errno;
        Key *root = it->root;
        if (root->parent)   /* another process may have called RegReplaceKey */
            if (Key *files = mount_files(false)) get_sz(files, mount_name(root).c_str(), &it->file);
        std::string path = it->file;
        /* Keep tt_nosuspend >= 1 while dropping reg.lock so SuspendThread never parks a thread
         * holding h.ex_owner + flock(LOCK_EX). */
        tt_nosuspend_enter();
        RegDropGuard dg;
        reg_unlock();
        int err = tt_write_file_atomic(path.c_str(), buf.data(), buf.size(), 0644, true) ? 0 : errno;
        FileId id = file_id(path);
        reg_wrlock();
        tt_nosuspend_leave();
        if (err) return err;
        for (auto &m : mounts) if (m.root == root) m.id = id;
        *saved = true;
    }
}
/* the file of a loaded hive that is private to the processes which loaded it (RegLoadAppKey) is
 * not as this process read or wrote it: another one saved a change, and Windows' processes share one hive (bug: each kept the
 * tree it had loaded, and its next change, or its last handle's close, wrote that over the other's), or a change of this one
 * is taken back (undo_from_files). hive's lock held. */
void set_mounted(Key *k) { k->vol = k->mounted = true; for (auto &c : k->children) set_mounted(c.second); }
void refresh_private_hives(int hive)
{
    for (auto &m : mounts) {
        if (m.root->hive != hive || m.root->parent || m.root->deleted) continue;
        int err = 0;
        FileId id = file_id(m.file, &err);
        m.err = err == ENOENT ? 0 : err;   /* (a deleted file is written again) */
        if (err || id == m.id) continue;
        Key fresh;
        if (load_tree(m.file, &fresh)) m.err = EIO;
        else {
            if (m.root->mounted) set_mounted(&fresh);
            sync(m.root, &fresh, true);
            m.id = id;
        }
        destroy_children(&fresh);
    }
}
void drain_app_unloads_locked()
{
    if (!__atomic_load_n(&pending_app_n, __ATOMIC_ACQUIRE)) return;
    std::vector<Key *> todo;
    {
        tt::SysvScopedLock wl(watches_lock);
        if (!tt::try_vec_grow(todo, pending_app_unloads.size())) return;
        for (Key *r : pending_app_unloads) {
            auto it = std::find_if(app_refs.begin(), app_refs.end(), [&](const AppRef &a) { return a.root == r && a.refs == 0; });
            if (it != app_refs.end()) {
                app_refs.erase(it);
                key_unref_wl_held(r);
                todo.push_back(r);
            } else {
                key_unref_wl_held(r);
            }
        }
        pending_app_unloads.clear();
        __atomic_store_n(&app_refs_n, (uint32_t)app_refs.size(), __ATOMIC_RELEASE);
        __atomic_store_n(&pending_app_n, 0, __ATOMIC_RELEASE);
    }
    for (Key *r : todo) {
        size_t i = 0;
        while (i < mounts.size() && mounts[i].root != r) i++;
        if (i < mounts.size()) {
            if (mounts[i].file_lock_fd >= 0) close(mounts[i].file_lock_fd);
            Key *mr = mounts[i].root;
            mounts[i] = std::move(mounts.back());
            mounts.pop_back();
            key_unref_deferred(mr);
            free_tree(r);
        }
        key_unref_deferred(r);
    }
}
WINAPI __attribute__((noinline, cold)) void drain_app_unloads(bool try_only)
{
    if (!__atomic_load_n(&pending_app_n, __ATOMIC_ACQUIRE)) return;
    if (!try_only) reg.lock.wrlock();
    else if (!reg.lock.trywrlock()) return;
    drain_app_unloads_locked();
    reg.lock.wrunlock();
}

LONG copy_tree(HANDLE hsrc, const char16_t *sub, HANDLE hdst)
{
    RegLock l;
    int view;
    Cr cr;
    DWORD s_acc = 0;
    Key *s = key_of(hsrc, &view, &cr, false, 0, &s_acc);
    if (!s) return ERROR_INVALID_HANDLE;
    if (sub && *sub == u'\\' && predefined(hsrc) != HKEY_CLASSES_ROOT) return ERROR_BAD_PATHNAME;
    if (closed(s, sub)) return ERROR_ACCESS_DENIED;
    if (__builtin_expect(!reg.classes_builtin_loaded && tt_reg_depth > 0 && tt_reg_app && !reg.no_seed &&
                         (cr.on || path_reaches_machine_classes(s, sub, view)), 0))
        ensure_classes_builtin_locked();
    if (LONG e = need(hsrc, s, s_acc, sub && *sub ? 0 : KEY_QUERY | KEY_ENUM)) return e;
    if (sub && *sub && !(s = sub_key(s, cr, view, sub))) return ERROR_FILE_NOT_FOUND;
    if (sub && *sub) if (LONG e = need_key(s, KEY_QUERY | KEY_ENUM)) return e;
    DWORD d_acc = 0;
    Key *d = key_of(hdst, nullptr, nullptr, false, 0, &d_acc);
    if (!d) return ERROR_INVALID_HANDLE;
    if (LONG e = need(hdst, d, d_acc, KEY_SET | KEY_CREATE_SUB)) return e;
    for (Key *a = d->parent; a; a = a->parent)
        if (a == s) return ERROR_INVALID_PARAMETER;   /* strict descendant cycle (Win26100: self returns ERROR_SUCCESS) */
    if (!s->cls.empty()) return ERROR_INVALID_PARAMETER;   /* Win11 26100 refuses a source key with a class, copying nothing */
    LONG stop = 0;
    Key *copy = clone(s, s == &reg.machine ? nullptr : &stop);   /* (HKLM: without its closed subkeys) */
    if (!copy) return ERROR_NOT_ENOUGH_MEMORY;
    if (s == &reg.machine || d == &reg.machine) drop_closed(copy);
    bool ok = true;
    LONG e = ERROR_SUCCESS;
    {
        Txn t(d->hive);
        if (!d->deleted && !(e = refused(d))) {
            ok = copy_into(d, copy, false);
            if ((e = t.commit())) undo_from_files(d);
        }
    }
    destroy(copy);
    if (e) return e;
    return d->deleted ? ERROR_KEY_DELETED : !ok ? ERROR_FILENAME_EXCED_RANGE : stop;
}

LONG rename_key(HANDLE h, const char16_t *sub, const char16_t *to)
{
    if (!h && !sub && !to) return ERROR_INVALID_PARAMETER;
    RegLock l;
    int view;
    Cr cr;
    DWORD h_acc = 0;
    Key *p = key_of(h, &view, &cr, false, (sub && *sub) ? 0u : 0x20006u, &h_acc);
    if (!p) return no_key();
    if (sub && *sub == u'\\' && predefined(h) != HKEY_CLASSES_ROOT) return ERROR_BAD_PATHNAME;
    if (__builtin_expect(!reg.classes_builtin_loaded && tt_reg_depth > 0 && tt_reg_app && !reg.no_seed &&
                         (cr.on || path_reaches_machine_classes(p, sub, view)), 0))
        ensure_classes_builtin_locked();
    std::optional<Txn> t;
    Key *k;
    if (LONG r = locked_sub(p, cr, view, sub, t, &k)) return r;
    if (LONG e = sub && *sub ? need_key(k, 0x20006 /* KEY_WRITE */) : need(h, k, h_acc, 0x20006)) return e;
    if (!to || !*to) return ERROR_INVALID_PARAMETER;
    if (!(sub && *sub) && !is_predefined(h) && h_acc && (h_acc & 0x20006) != 0x20006) return ERROR_ACCESS_DENIED;
    u16 name = name_of(to);
    if (name.size() > 256) return ERROR_INVALID_PARAMETER;   /* the longest key name (find_key) */
    for (const char16_t *c = to; *c; c++) if (*c == u'\\') return ERROR_INVALID_PARAMETER;
    if (!k->parent || k == &reg.machine || is_builtin_user_hive(k) || hive_root(k)) return ERROR_ACCESS_DENIED;   /* (a hive another process loaded too) */
    Key *parent = k->parent;
    u16 from = lower(k->name), nl = lower(name);
    if (parent->children.count(nl)) return ERROR_ALREADY_EXISTS;   /* its own name too */
    const bool track_b = k->hive == 0 && (k->builtin || in_machine_classes(k));
    if (track_b) { mark_deleted_builtin(k); materialize_builtin(k); }
    Value v; v.name = name;
    uint64_t was = k->write_time;
    record(OP_RENAME, k, &v);
    parent->children.erase(from);
    std::swap(k->name, name);
    parent->children.set(nl, k);
    touch(k);
    if (LONG e = t->commit()) {
        parent->children.erase(nl);
        std::swap(k->name, name);
        parent->children.set(from, k);
        k->write_time = was;
        if (track_b) undo_from_files(k);
        return e;
    }
    notify(parent, NOTIFY_NAME);
    return ERROR_SUCCESS;
}

/* RegSaveKey(Ex) could not write its file. On a full volume Windows leaves an empty one (recorded, 26100). */
LONG save_file_error(const std::string &path, int e)
{
    if (e == ENOENT || e == ENOTDIR) return ERROR_PATH_NOT_FOUND;
    LONG r = save_error(e);
    if (r == 112) if (int fd = (int)TEMP_FAILURE_RETRY(open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644)); fd >= 0) close(fd);
    return r == 1016 ? tt_errno_to_win(e) : r;
}
/* the key as a hive file's bytes; path: the file they are for, which must not be there */
LONG key_bytes(HANDLE h, DWORD format, std::vector<uint8_t> &buf, const char *path = nullptr)
{
    bool ser_ok = false;
    {
        RegLock l;
        Key *k = key_of(h);
        if (!k) return ERROR_INVALID_HANDLE;
        if (LONG e = need_privilege(17 /* SeBackupPrivilege */)) return e;
        struct stat st;
        if (path && !stat(path, &st)) return ERROR_ALREADY_EXISTS;   /* (any other error: the write below meets it too) */
        /* HKLM as a whole: without its closed subkeys (set aside for serialization under reg.lock) */
        std::vector<std::pair<u16, Key *>> aside;
        for (auto it = k->children.begin(); it != k->children.end();)
            if (closed_child(k, it->second)) { aside.push_back(*it); it = k->children.erase(it); } else ++it;
        ser_ok = serialize_tree(k, false, format, buf);
        for (auto &c : aside) k->children.set(c.first, c.second);
    }
    return ser_ok ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
}
LONG save_key(HANDLE h, const char16_t *file, const void *sa, DWORD format = TT_REGF_FMT_LATEST)
{
    if (!file || !*file) return ERROR_INVALID_PARAMETER;
    tt_sa_copy own;   /* (read twice, what no longer passed became a DACL that allows nobody) */
    if (DWORD e = own.check(sa)) return (LONG)e;
    const bool nul = lower(full_path(file)) == u"\\\\.\\nul";
    std::string path = host_path(file);
    if (path.empty() && !nul) return ERROR_PATH_NOT_FOUND;
    if (!nul) {
        /* Win11 26100 (S131-WO-39): target path parent is checked before format flags. */
        size_t slash = path.rfind('/');
        if (slash != std::string::npos) {
            struct stat pst;
            std::string dir = slash ? path.substr(0, slash) : std::string("/");
            if (stat(dir.c_str(), &pst) != 0) return save_file_error(path, errno);
            if (!S_ISDIR(pst.st_mode)) return ERROR_PATH_NOT_FOUND;
        }
    }
    if (format != 1 && format != 2 && format != 4) return ERROR_INVALID_PARAMETER;
    std::vector<uint8_t> buf;
    if (LONG e = key_bytes(h, format, buf, nul ? nullptr : path.c_str())) return e;
    if (nul) return ERROR_INVALID_FUNCTION;   /* q1440.nul.RegSaveKeyW.NUL */
    if (bad_name(file)) return 123 /* ERROR_INVALID_NAME */;
    if (!tt_write_file_atomic(path.c_str(), buf.data(), buf.size(), 0644, true)) return save_file_error(path, errno);
    DWORD e = tt_sd_path_created(-1, path.c_str(), false, sa);   /* the saved keys are as protected as the caller says */
    if (e) unlink(path.c_str());
    return (LONG)e;
}

LONG restore_from(HANDLE h, const std::string &path, DWORD flags, tt::Ref *pinned = nullptr);
/* fd: the file itself (NtRestoreKey), else its name */
LONG restore_key(HANDLE h, const char16_t *file, DWORD flags, int fd = -1)
{
    if ((fd < 0 && (!file || !*file)) || (flags & ~0xFu /* REG_WHOLE_HIVE_VOLATILE|REFRESH_HIVE|NO_LAZY_FLUSH|FORCE_RESTORE */)) return ERROR_INVALID_PARAMETER;
    /* SeRestorePrivilege, then a handle that may write (one opened KEY_READ restores nothing), before the file is read */
    if (LONG e = need_privilege(18 /* SeRestorePrivilege */)) return e;
    tt::Ref pinned;
    {
        RegLock l;
        DWORD h_acc = 0;
        Key *k = key_of(h, nullptr, nullptr, false, 0, &h_acc, &pinned);
        if (!k) return ERROR_INVALID_HANDLE;
        if (LONG e = need(h, k, h_acc, KEY_SET)) return e;
    }
    return restore_from(h, fd < 0 ? host_path(file) : "/proc/self/fd/" + std::to_string(fd), flags, &pinned);
}
LONG restore_from(HANDLE h, const std::string &path, DWORD flags, tt::Ref *pinned)
{
    Key tree;
    bool saw_sd = false, saw_link = false;
    LONG r = load_tree(path, &tree, &saw_sd, &saw_link);
    if (r) return r;
    RegLock l;
    Key *k = nullptr;
    if (pinned && *pinned) {
        refresh_all();
        tt_object *o = pinned->get();
        if (o->u.key.cr) {
            Key *uk = (Key *)o->u.key.node, *mk = (Key *)o->u.key.mnode;
            Key *prim = o->u.key.cr_user ? uk : mk;
            if (!prim || prim->deleted) { destroy_children(&tree); return ERROR_KEY_DELETED; }
            if (uk && uk->deleted) uk = nullptr;
            if (mk && mk->deleted) mk = nullptr;
            k = uk ? uk : mk;
        } else {
            k = (Key *)o->u.key.node;
            if (!k || k->deleted) { destroy_children(&tree); return ERROR_KEY_DELETED; }
        }
        if (k) ensure_values(k);
    } else {
        DWORD h_acc = 0;
        k = key_of(h, nullptr, nullptr, false, 0, &h_acc);
        if (!k) { destroy_children(&tree); return ERROR_INVALID_HANDLE; }
        if (LONG e = need(h, k, h_acc, KEY_SET)) { destroy_children(&tree); return e; }
    }
    if (!k) { destroy_children(&tree); return ERROR_INVALID_HANDLE; }
    {
        Txn t(k->hive);
        if (k == &reg.machine) drop_closed(&tree);
        if (k->deleted) r = ERROR_KEY_DELETED;
        else if (k->depth + tree_depth(&tree) > REG_MAX_DEPTH) r = ERROR_FILENAME_EXCED_RANGE;   /* before clear_key: the key keeps its data */
        else r = clear_key(k, t, [&] { return copy_into(k, &tree, (flags & 1 /* REG_WHOLE_HIVE_VOLATILE */) != 0, true); });
    }
    bool ok = !r;
    if (ok && saw_sd) __atomic_store_n(&tt_reg_checks, true, __ATOMIC_RELEASE);
    if (ok && saw_link) __atomic_store_n(&have_links, true, __ATOMIC_RELEASE);
    destroy_children(&tree);
    return r;
}

/* the file of a loaded hive, or for RegLoadKey of an application hive, is in use (Win11 26100, q1440.hives.*, q1440.hive.*; bug: one loaded
 * below HKLM was not: two trees, and each change wrote the whole file without the other's). shortcut: RegLoadAppKey of one that another
 * process loaded below HKLM is not recorded and works as before; `mine` goes when it is */
bool in_use(const std::string &path, bool app)
{
    const FileId f = file_id(path);
    auto same = [&](const std::string &p) { const FileId o = file_id(p); return f.ino && o.ino == f.ino && o.dev == f.dev; };
    for (auto &m : mounts) if ((app ? m.mine : !m.root->parent) && !m.root->deleted && same(m.file)) return true;
    std::string p;
    if (Key *files = mount_files(false)) {
        ensure_values(files);
        for (auto &v : files->values) {
            if (v.first.starts_with(u"r\\")) continue;   /* RegReplaceKey marker */
            if ((!app || v.first.starts_with(u"user\\")) && get_sz(files, v.second.name.c_str(), &p) && same(p)) return true;
        }
    }
    return false;
}
void forget_mount(Key *root)
{
    for (auto it = mounts.begin(); it != mounts.end();) {
        if (it->root == root) {
            if (it->file_lock_fd >= 0) close(it->file_lock_fd);
            key_unref_deferred(it->root);
            it = mounts.erase(it);
        } else ++it;
    }
}
/* nt: NtLoadKey, whose answer for a hive that is there already below HKLM is not recorded */
LONG load_key(HANDLE h, const char16_t *sub, const char16_t *file, bool nt = false)
{
    HANDLE p = predefined(h);
    if (!file || !*file || !sub || !*sub) return ERROR_INVALID_PARAMETER;
    const std::u16string_view name = sub;
    if (const size_t b = name.rfind(u'\\'); b != name.npos || (p != HKEY_LOCAL_MACHINE && p != HKEY_USERS)) {   /* a direct subkey of these two */
        RegLock l;
        Key *k = key_of(h);
        if (!k) return ERROR_INVALID_PARAMETER;
        if (p != HKEY_LOCAL_MACHINE && p != HKEY_USERS) return is_predefined(h) ? ERROR_INVALID_PARAMETER : ERROR_ACCESS_DENIED;   /* q1440.hives.load.root_is_a_subkey */
        return walk(k, u16(name.substr(0, b)).c_str(), false) ? ERROR_INVALID_PARAMETER : ERROR_FILE_NOT_FOUND;   /* ... bad_name.backslash */
    }
    if (LONG e = need_privilege(18 /* SeRestorePrivilege */)) return e;
    std::string path = host_path(file);
    std::string lock_path = app_file_lock_path(path);   /* realpath off RegLock (SIB-PH1-LCK-06) */
    RegLock l;
    Key *parent = key_of(h);
    if (!parent) return no_key();
    Txn t(parent->hive);
    drain_app_unloads_locked();
    Key *there = walk(parent, sub, false);
    if (there && hive_root(there)) {
        std::string f;
        Key *mf_ro = mount_files(false);
        const FileId a = file_id(path), b = mf_ro && get_sz(mf_ro, mount_name(there).c_str(), &f) ? file_id(f) : FileId{};
        return a.ino && a.ino == b.ino && a.dev == b.dev && !(nt && parent != &reg.users) ? ERROR_SUCCESS : parent == &reg.users ? ERROR_ACCESS_DENIED : ERROR_ALREADY_EXISTS;
    }
    if (in_use(path, false)) return 32 /* ERROR_SHARING_VIOLATION */;
    /* RG-4: check if another process holds this file open as an application hive (RegLoadAppKey) */
    if (int lfd = open_hive_lock_fd(lock_path); lfd >= 0) {
        int busy = tt_flock_eintr_blocked(lfd, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK;
        close(lfd);
        if (busy) return 32 /* ERROR_SHARING_VIOLATION */;
    }
    /* read under the hive lock (bug: before it; a change another process saved to the file meanwhile was written over later);
     * drop reg.lock across load_tree/save_tree disk I/O so readers stay unblocked (SIB-PH1-LCK-06). */
    const bool allow_create = (parent == &reg.users && !there && !path.empty() && !bad_name(file));
    FileId id;
    Key tree;
    bool saw_sd = false, saw_link = false;
    LONG r;
    int save_err = 0;
    {
        tt_nosuspend_enter();
        RegDropGuard dg;
        reg_unlock();
        id = file_id(path);
        r = load_tree(path, &tree, &saw_sd, &saw_link, 1016 /* ERROR_REGISTRY_IO_FAILED: q1440.hives.load.text_file */);
        if (allow_create && (r == ERROR_FILE_NOT_FOUND || (r == 1009 /* ERROR_BADDB */ && id.ino && !id.size))) {
            if (!save_tree(&tree, path, true)) save_err = errno ? errno : EIO;
            else { id = file_id(path); r = ERROR_SUCCESS; }
        }
        reg_wrlock();
        tt_nosuspend_leave();
    }
    if (save_err) return save_file_error(path, save_err);
    if (r) return r;
    if (there) { destroy_children(&tree); return ERROR_ALREADY_EXISTS; }
    if (in_use(path, false)) { destroy_children(&tree); return 32 /* ERROR_SHARING_VIOLATION */; }
    if (parent->depth + 1 + tree_depth(&tree) > REG_MAX_DEPTH) { destroy_children(&tree); return ERROR_FILENAME_EXCED_RANGE; }
    Key *mf = mount_files(true);
    if (!mf) { destroy_children(&tree); return ERROR_NOT_ENOUGH_MEMORY; }
    std::string mpath;
    if (!tt::try_str_reserve(mpath, path.size()) || !tt::try_vec_grow(mounts, mounts.size() + 1u)) { destroy_children(&tree); return ERROR_NOT_ENOUGH_MEMORY; }
    mpath.assign(path.data(), path.size());
    Key *root = walk(parent, sub, true, nullptr, true, true, true);
    if (!root) { destroy_children(&tree); return ERROR_NOT_ENOUGH_MEMORY; }
    key_ref(root);
    mounts.push_back({ root, std::move(mpath), false, false, id, 0, true });
    copy_into(root, &tree, false, true);
    if (saw_sd) __atomic_store_n(&tt_reg_checks, true, __ATOMIC_RELEASE);
    if (saw_link) __atomic_store_n(&have_links, true, __ATOMIC_RELEASE);
    destroy_children(&tree);
    set_sz(mf, mount_name(root).c_str(), path);
    mounts.back().dirty = false;   /* what was read from the file */
    if ((r = t.commit())) {
        u16 name = lower(root->name);
        if (Key *mf2 = mount_files(false)) mf2->values.take(lower(mount_name(root)));
        parent->children.take(name);
        free_tree(root);
        notify(parent, NOTIFY_NAME);
        forget_mount(root);
    }
    return r;
}

static LONG unload_key_impl(HANDLE h, const char16_t *sub, bool *live_handle)
{
    if (live_handle) *live_handle = false;
    std::u16string sub_copy;
    if (sub) {
        size_t slen = 0;
        if (!tt_safe_cwcsnlen((const WCHAR *)sub, 32768, &slen)) return ERROR_NOACCESS;
        sub_copy.assign(sub, slen);
        sub = sub_copy.c_str();
    }
    if (LONG e = need_privilege(18 /* SeRestorePrivilege */)) return e;
    {
        RegLock l;
        Key *p = key_of(h);
        if (!p) return ERROR_INVALID_HANDLE;
        Txn t(p->hive);
        if (closed(p, sub)) return ERROR_ACCESS_DENIED;
        Key *k = sub && *sub ? walk(p, sub, false) : p;
        if (!k) return p == &reg.users ? ERROR_INVALID_PARAMETER : ERROR_FILE_NOT_FOUND;   /* (recorded there: q1440.hives.unload.missing) */
        Mount *m = mount_of(k);
        if (!m || m->root != k) return is_builtin_user_hive(k) || k == &reg.machine || k == &reg.users ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER;
        /* refuse to unload while any live handle references k or its subtree */
        int cap = std::max(64, tt_handle_enum(nullptr, 0, false) + 64);
        std::vector<HANDLE> open_hs((size_t)cap);
        int nh;
        while ((nh = tt_handle_enum(open_hs.data(), cap, false)) >= cap && cap <= INT_MAX / 2) {
            cap *= 2;
            open_hs.resize((size_t)cap);
        }
        for (int hi = 0; hi < nh; hi++) {
            tt::Ref o = tt::handle(open_hs[hi], TT_OBJ_KEY);
            if (!o) continue;
            auto in_sub = [&](Key *x) { for (; x; x = x->parent) if (x == k) return true; return false; };
            if (in_sub((Key *)o->u.key.node) || (o->u.key.cr && in_sub((Key *)o->u.key.mnode))) {
                if (live_handle) *live_handle = true;
                return ERROR_ACCESS_DENIED;
            }
        }
        /* RG-4: refuse to unload while another process holds an open handle into this mounted hive */
        if (int lfd = open_hive_lock_fd(mount_hold_lock_path(k)); lfd >= 0) {
            bool held = tt_flock_eintr_blocked(lfd, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK;
            close(lfd);
            if (held) {
                if (live_handle) *live_handle = true;
                return ERROR_ACCESS_DENIED;
            }
        }
        /* its file has every change already (save_mounts) */
        if (Key *parent = k->parent) {
            u16 name = lower(k->name);
            Key *files = mount_files(false);
            std::optional<Value> file, rep;
            Value gone; gone.name = mount_name(k);
            Value rgone; rgone.name = u"R\\" + gone.name;
            if (files) ensure_values(files);
            if (files && (file = files->values.take(lower(gone.name)))) record(OP_DELVAL, files, &gone);
            if (files && (rep = files->values.take(lower(rgone.name)))) record(OP_DELVAL, files, &rgone);
            uint64_t was = parent->write_time;
            record(OP_DELKEY, k);
            if ((m = mount_of(k))) m->dirty = false;
            parent->children.take(name);
            if (LONG e = t.commit()) {
                parent->children.put_back(name, k);
                parent->write_time = was;
                if (files) {
                    files->values.put_back(lower(gone.name), std::move(file));
                    files->values.put_back(lower(rgone.name), std::move(rep));
                }
                return e;
            }
            notify(parent, NOTIFY_NAME);
        }
        forget_mount(k);
        free_tree(k);
    }
    return ERROR_SUCCESS;
}
LONG unload_key(HANDLE h, const char16_t *sub) { return unload_key_impl(h, sub, nullptr); }
extern "C" LONG tt_reg_unload_key_ex(HANDLE h, const WCHAR *sub, bool *live_handle)
{
    return unload_key_impl(h, (const char16_t *)sub, live_handle);
}

LONG load_app_key(const char16_t *file, HANDLE *out, DWORD sam, DWORD options, DWORD reserved, tt::Ref *out_obj = nullptr)
{
    if (!file || !*file || reserved || (options & ~1u /* REG_PROCESS_APPKEY */)) return ERROR_INVALID_PARAMETER;
    if ((sam & (KEY_WOW64_64KEY | KEY_WOW64_32KEY)) == (KEY_WOW64_64KEY | KEY_WOW64_32KEY)) return ERROR_INVALID_PARAMETER;
    DWORD want = sam & ~(DWORD)(KEY_WOW64_32KEY | KEY_WOW64_64KEY);
    if (tt_reg_depth > 0 && tt_reg_app) {
        tt_thread *cur_t = tt_current();
        if (__builtin_expect(cur_t && __atomic_load_n(&cur_t->imp_token, __ATOMIC_ACQUIRE) != nullptr, 0)) {
            int imp = tt_thread_impersonation_level();
            if (imp >= 0 && imp < 2 /* SecurityImpersonation */)
                return imp == 0 ? 1347 /* ERROR_CANT_OPEN_ANONYMOUS */ : 1346 /* ERROR_BAD_IMPERSONATION_LEVEL */;
        }
        if (!want || (want & 0x0CE0FC00u)) return ERROR_ACCESS_DENIED;
        if ((want & 0x01000000u) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) return 1314 /* ERROR_PRIVILEGE_NOT_HELD */;
    }
    std::string path = host_path(file);
    if (path.empty()) return ERROR_PATH_NOT_FOUND;
    std::string lock_path = app_file_lock_path(path);   /* realpath off RegLock (SIB-PH1-LCK-06) */
    RegLock l;
    ensure_loaded();
    Txn t(0);   /* other processes' saves of the file wait: two that make a new one would overwrite each other's */
    drain_app_unloads_locked();
    int view = open_view(sam, NATIVE_VIEW);
    auto compute_grant = [&](Key *k, DWORD *g) -> LONG {
        if (!app_checks()) {
            DWORD m = ((want & 0x02000000u) ? 0xF003Fu : tt_key_map(want)) | (want & 0x01000000u);
            *g = (m ? m : 0x00800000u) | KEY_TRACKED;
            return 0;
        }
        if (DWORD e = key_check(k, want, g)) return (LONG)e;
        *g |= KEY_TRACKED;
        return 0;
    };
    const bool want_excl = (options & 1u /* REG_PROCESS_APPKEY */) != 0;
    for (auto &m : mounts) {
        if (m.app && !m.root->parent && m.file == path && !m.root->deleted) {
            /* RG-4: REG_PROCESS_APPKEY refuses a second load (exclusive vs shared or exclusive vs exclusive) */
            if (m.exclusive || want_excl) return 32 /* ERROR_SHARING_VIOLATION */;
            DWORD g = 0;
            if (LONG e = compute_grant(m.root, &g)) return e;
            HANDLE h = new_handle(m.root, view, g, false, false, out_obj);
            if (!h) return ERROR_NO_SYSTEM_RESOURCES;
            *out = h;
            return ERROR_SUCCESS;
        }
    }
    if (in_use(path, true)) return 32 /* ERROR_SHARING_VIOLATION */;
    /* RG-4: cross-process exclusive/shared app hive flock (LOCK_EX for REG_PROCESS_APPKEY, LOCK_SH otherwise) */
    int file_lfd = open_hive_lock_fd(lock_path);
    if (file_lfd >= 0 && tt_flock_eintr_blocked(file_lfd, (want_excl ? LOCK_EX : LOCK_SH) | LOCK_NB) != 0) {
        int e = errno;
        close(file_lfd);
        file_lfd = -1;
        if (e == EWOULDBLOCK) return 32 /* ERROR_SHARING_VIOLATION */;
    }
    Key *root = new (std::nothrow) Key;
    if (!root) { if (file_lfd >= 0) close(file_lfd); return ERROR_NOT_ENOUGH_MEMORY; }
    root->name = u"AppKey";
    const int hv0_lock_err = reg.hv[0].lock_err;
    FileId id;
    bool saw_sd = false, saw_link = false;
    LONG r;
    int save_err = 0;
    bool tried_save = false;
    {
        /* Drop reg.lock across load_tree/save_tree disk I/O (SIB-PH1-LCK-06); Txn(0) + file_lfd
         * serialize concurrent loaders while keeping registry readers unblocked. */
        tt_nosuspend_enter();
        RegDropGuard dg;
        reg_unlock();
        id = file_id(path);
        r = load_tree(path, root, &saw_sd, &saw_link);
        struct stat empty_st;
        if (r == ERROR_FILE_NOT_FOUND ||
            (r == 1009 /* ERROR_BADDB */ && stat(path.c_str(), &empty_st) == 0 && S_ISREG(empty_st.st_mode) && empty_st.st_size == 0)) {   /* new or pre-created 0-byte hive file (Win11 26100 S132-WO-84) */
            tried_save = true;
            if (hv0_lock_err) save_err = hv0_lock_err;   /* (without the lock it could be another process's new file by now) */
            else if (!save_tree(root, path, true)) save_err = errno ? errno : EIO;
            else { id = file_id(path); r = ERROR_SUCCESS; }
        }
        reg_wrlock();
        tt_nosuspend_leave();
    }
    if (tried_save && save_err) { if (file_lfd >= 0) close(file_lfd); delete root; return save_err == ENOENT || save_err == ENOTDIR ? ERROR_PATH_NOT_FOUND : save_error(save_err); }
    if (r) { if (file_lfd >= 0) close(file_lfd); destroy(root); return r; }
    if (saw_sd) __atomic_store_n(&tt_reg_checks, true, __ATOMIC_RELEASE);
    if (saw_link) __atomic_store_n(&have_links, true, __ATOMIC_RELEASE);
    DWORD g = 0;
    if (LONG e = compute_grant(root, &g)) { if (file_lfd >= 0) close(file_lfd); destroy(root); return e; }
    if (!tt::try_vec_grow(mounts, mounts.size() + 1u)) { if (file_lfd >= 0) close(file_lfd); destroy(root); return ERROR_NO_SYSTEM_RESOURCES; }
    bool app_ok = false;
    {
        tt::SysvScopedLock wl(watches_lock);
        if (tt::try_vec_grow(app_refs, app_refs.size() + 1u) &&
            tt::try_vec_grow(pending_app_unloads, app_refs.size() + 1u)) {
            key_ref(root);
            app_refs.push_back({ root, 0 });
            __atomic_store_n(&app_refs_n, (uint32_t)app_refs.size(), __ATOMIC_RELEASE);
            app_ok = true;
        }
    }
    if (!app_ok) { if (file_lfd >= 0) close(file_lfd); destroy(root); return ERROR_NO_SYSTEM_RESOURCES; }
    key_ref(root);
    mounts.push_back({ root, std::move(path), false, true, id, 0, false, file_lfd, want_excl, false });
    HANDLE h = new_handle(root, view, g, false, false, out_obj);
    if (!h) {
        {
            tt::SysvScopedLock wl(watches_lock);
            for (auto it = app_refs.begin(); it != app_refs.end();) {
                if (it->root == root) { key_unref_wl_held(it->root); it = app_refs.erase(it); } else ++it;
            }
            for (auto it = pending_app_unloads.begin(); it != pending_app_unloads.end();) {
                if (*it == root) { key_unref_wl_held(*it); it = pending_app_unloads.erase(it); } else ++it;
            }
            __atomic_store_n(&app_refs_n, (uint32_t)app_refs.size(), __ATOMIC_RELEASE);
            __atomic_store_n(&pending_app_n, (uint32_t)pending_app_unloads.size(), __ATOMIC_RELEASE);
        }
        if (mounts.back().file_lock_fd >= 0) close(mounts.back().file_lock_fd);
        mounts.pop_back();
        key_unref_deferred(root);
        destroy(root);
        return ERROR_NO_SYSTEM_RESOURCES;
    }
    *out = h;
    return ERROR_SUCCESS;
}

LONG replace_key(HANDLE h, const char16_t *sub, const char16_t *newfile, const char16_t *oldfile)
{
    if (!newfile || !*newfile || !oldfile || !*oldfile) return ERROR_INVALID_PARAMETER;
    if (LONG e = need_privilege(18 /* SeRestorePrivilege */)) return e;
    tt::U8 old_u8((const WCHAR *)oldfile);
    if (!old_u8.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    if (DWORD e = tt_new_name_resolve_unix(old_u8.c_str(), nullptr)) return (LONG)e;   /* (bug: the hive became a stream) */
    std::string np = host_path(newfile), op = host_path(oldfile);
    Key tree;
    LONG r = load_tree(np, &tree);
    destroy_children(&tree);
    if (r) return r;
    RegLock l;
    Key *p = key_of(h);
    if (!p) return ERROR_INVALID_HANDLE;
    if (closed(p, sub)) return ERROR_ACCESS_DENIED;
    Key *k = sub && *sub ? walk(p, sub, false) : p;
    if (!k) return ERROR_FILE_NOT_FOUND;
    Txn t(k->hive);
    if (k->deleted) return ERROR_KEY_DELETED;
    Mount *m = mount_of(k);
    if (!m || m->root != k) return ERROR_INVALID_PARAMETER;   /* only loaded hives are backed by a file of their own */
    /* RG-4: a second RegReplaceKey on the same loaded hive returns ERROR_ACCESS_DENIED (Win11 26100, RUN9 Q88) */
    Key *files_ro = k->parent ? mount_files(false) : nullptr;
    if (m->replaced || (files_ro && has(files_ro, (u"R\\" + mount_name(k)).c_str()))) return ERROR_ACCESS_DENIED;
    /* the current file (every change is in it) becomes oldfile, and the loaded hive goes on in it; newfile is what the key
     * holds when it is loaded next (bug: a later change, or the unload, wrote the old hive over the new file) */
    std::string mfile = m->file;
    if (int e = reg.hv[k->hive].lock_err ? reg.hv[k->hive].lock_err : reg.hv[k->hive].load_err) return save_error(e);
    struct stat st;
    if (!lstat(op.c_str(), &st)) return ERROR_ALREADY_EXISTS;
    if (tt_move_noreplace(AT_FDCWD, mfile.c_str(), AT_FDCWD, op.c_str())) return errno == EEXIST ? ERROR_ALREADY_EXISTS : tt_errno_to_win(errno);
    auto back = [&] { if (rename(op.c_str(), mfile.c_str())) tt_log("registry: %s is now %s: %s\n", mfile.c_str(), op.c_str(), strerror(errno)); };
    if (rename(np.c_str(), mfile.c_str())) { r = tt_errno_to_win(errno); back(); return r; }
    Key *files = k->parent ? mount_files(true) : nullptr;
    std::optional<Value> was;
    if (files) {
        ensure_values(files);
        was = files->values.take(lower(mount_name(k)));
        set_sz(files, mount_name(k).c_str(), op);
        set_dword(files, (u"R\\" + mount_name(k)).c_str(), 1);
    }
    if ((r = t.commit())) {
        if (files) {
            files->values.put_back(lower(mount_name(k)), std::move(was));
            files->values.erase(lower(u"R\\" + mount_name(k)));
        }
        if (rename(mfile.c_str(), np.c_str())) tt_log("registry: %s is now %s: %s\n", np.c_str(), mfile.c_str(), strerror(errno));
        back();
        return r;
    }
    if ((m = mount_of(k))) { m->file = op; m->replaced = true; }
    return ERROR_SUCCESS;
}

/* RegLoadMUIString: "@file,-id" (environment variables expanded) loads string id from file
 * (relative to dir when given) */
LONG load_mui_string(HANDLE h, const char16_t *value, WCHAR *buf, DWORD bytes, DWORD *needed, DWORD flags, const char16_t *dir)
{
    if (!h || (!buf && bytes) || (bytes % 2) || ((flags & 1 /* REG_MUI_STRING_TRUNCATE */) && needed) || (flags & ~1u)) return ERROR_INVALID_PARAMETER;
    std::vector<uint8_t> raw;
    {
        RegLock l;
        Cr cr;
        DWORD h_acc = 0;
        Key *k = key_of(h, nullptr, &cr, false, 0, &h_acc);
        if (k) if (LONG e = need(h, k, h_acc, KEY_QUERY)) return e;
        if (!k) return ERROR_INVALID_HANDLE;
        const Value *v = find_value(k, cr, value);
        if (!v) return ERROR_FILE_NOT_FOUND;
        if ((v->type != REG_SZ && v->type != REG_EXPAND_SZ) || v->data.empty()) return ERROR_INVALID_DATA;
        raw = v->data;
    }
    if (raw.size() & 1) raw.push_back(0);
    raw.push_back(0); raw.push_back(0);
    const WCHAR *s = (const WCHAR *)raw.data();
    if (*s != '@') return ERROR_INVALID_DATA;
    typedef DWORD (WINAPI *exp_t)(LPCWSTR, LPWSTR, DWORD);
    exp_t exp = REG_API("kernel32", "ExpandEnvironmentStringsW", exp_t);
    DWORD n = exp(s, nullptr, 0);
    std::vector<WCHAR> e(n + 1);
    exp(s, e.data(), n + 1);
    u16 x((const char16_t *)e.data());
    size_t comma = x.rfind(u',');
    if (comma == u16::npos || comma + 1 >= x.size() || x[comma + 1] != u'-') return ERROR_INVALID_DATA;
    UINT id = 0;
    for (size_t i = comma + 2; i < x.size() && x[i] >= u'0' && x[i] <= u'9'; i++) id = id * 10 + (x[i] - u'0');
    u16 file = x.substr(1, comma - 1);
    if (dir && *dir) { u16 d(dir); if (d.back() != u'\\') d += u'\\'; file = d + file; }
    typedef DWORD (WINAPI *attr_t)(LPCWSTR);
    if (REG_API("kernel32", "GetFileAttributesW", attr_t)((LPCWSTR)file.c_str()) == 0xFFFFFFFF) return ERROR_FILE_NOT_FOUND;
    typedef HMODULE (WINAPI *lle_t)(LPCWSTR, HANDLE, DWORD);
    typedef BOOL (WINAPI *fl_t)(HMODULE);
    typedef int (WINAPI *ls_t)(HMODULE, UINT, LPWSTR, int);
    typedef DWORD (WINAPI *gle_t)(void);
    HMODULE m = REG_API("kernel32", "LoadLibraryExW", lle_t)((LPCWSTR)file.c_str(), nullptr, 0x2 | 0x20 /* AS_DATAFILE | AS_IMAGE_RESOURCE */);
    if (!m) { DWORD e2 = REG_API("kernel32", "GetLastError", gle_t)(); return e2 ? (LONG)e2 : ERROR_FILE_NOT_FOUND; }
    const WCHAR *str = nullptr;
    int len = REG_API("user32", "LoadStringW", ls_t)(m, id, (LPWSTR)&str, 0);
    LONG r;
    if (len <= 0) r = str ? 1168 /* ERROR_NOT_FOUND: an empty string */ : 1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */;
    else {
        int max = (int)(bytes / 2);
        DWORD need_bytes = (DWORD)(len + 1) * 2;
        if (needed && !tt_poke_copy(needed, &need_bytes, sizeof need_bytes)) r = ERROR_NOACCESS;
        else if (!buf || max == 0) r = ERROR_MORE_DATA;
        else if (!mem_out(buf, std::min<size_t>((size_t)len + 1, (size_t)max) * 2)) r = ERROR_NOACCESS;
        else {
            int copy = len;
            r = ERROR_SUCCESS;
            if (len >= max) { if (flags & 1) copy = max - 1; else r = ERROR_MORE_DATA; }
            if (!r) {
                WCHAR nul = 0;
                if ((copy && !tt_poke_copy(buf, str, (size_t)copy * 2)) || !tt_poke_copy(buf + copy, &nul, sizeof nul))
                    r = ERROR_NOACCESS;
            }
        }
    }
    REG_API("kernel32", "FreeLibrary", fl_t)(m);
    return r;
}

} /* namespace */

/* Monotonic registry write generation (local + cross-process hives) for cache invalidation (msi_product.cpp). */
uint64_t tt_reg_generation(void)
{
    uint64_t g = __atomic_load_n(&reg_local_gen, __ATOMIC_ACQUIRE);
    uint64_t *p = __atomic_load_n(&reg.gen, __ATOMIC_ACQUIRE);
    if (p) g += __atomic_load_n(&p[0], __ATOMIC_ACQUIRE) + __atomic_load_n(&p[1], __ATOMIC_ACQUIRE);
    return g;
}

static uint64_t *reg_gen_page(void)
{
    uint64_t *p = __atomic_load_n(&reg.gen, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!p, 0) && tt_prefix && *tt_prefix &&
        !__atomic_load_n(&reg.zone_gen_tried, __ATOMIC_ACQUIRE)) {
        RegLock l;
        if (!reg.gen && !reg.no_seed) map_gen(false);
        __atomic_store_n(&reg.zone_gen_tried, true, __ATOMIC_RELEASE);
        p = __atomic_load_n(&reg.gen, __ATOMIC_ACQUIRE);
    }
    return p;
}

/* timezones.h: the counters are in the first half of the page */
tt_zone_page *tt_reg_zone_page(void)
{
    uint64_t *p = reg_gen_page();
    return p ? (tt_zone_page *)((uint8_t *)p + TT_ZONE_PAGE_AT) : nullptr;
}

/* Slot 12 (offset 96) of registry.gen: cross-process DefineDosDevice generation counter. */
extern "C" uint64_t *tt_reg_dosdev_gen(void)
{
    uint64_t *p = reg_gen_page();
    return p ? &p[12] : nullptr;
}

/* Titania's own per-prefix values below HKLM\SECURITY\Runtime (src/fingerprint.cpp: the reported clock, volume serials),
 * which the registry API does not open for programs */
bool tt_reg_private_get(const char16_t *sub, const char16_t *name, uint32_t *dword, std::string *sz)
{
    RegLock l;
    refresh_all();
    Key *k = walk(&reg.machine, (u16(PRIVATE_KEY u"\\") + sub).c_str(), false);
    return k && (dword ? get_dword(k, name, dword) : get_sz(k, name, sz));
}
/* titania --check-prefix (src/skeleton.cpp): the registry as the prefix has it, loaded without the defaults (nothing is
 * written); true when its skeleton stamp is current */
bool tt_reg_skeleton_check(void (*report)(const tt_skel_entry &e, int state, const std::string &have))
{
    RegLock l;
    reg.no_seed = true;
    ensure_loaded();
    size_t n;
    const tt_skel_entry *t = tt_skeleton_entries(&n);
    for (size_t i = 0; i < n; i++) {
        const tt_skel_entry &e = t[i];
        if (e.kind != TT_SKEL_KEY && e.kind != TT_SKEL_VALUE) continue;
        Key *k = skeleton_key(e, false);
        if (!k) { report(e, TT_SKEL_MISSING, ""); continue; }
        if (e.kind == TT_SKEL_KEY) { report(e, TT_SKEL_OK, ""); continue; }
        ensure_values(k);
        auto it = k->values.find(lower(utf16(e.name)));
        if (it == k->values.end()) { report(e, TT_SKEL_MISSING, ""); continue; }
        const Value &v = it->second;
        if (e.len == 1 && e.data[0] == '*') { report(e, TT_SKEL_OK, ""); continue; }   /* any (a dword 42 is 2A 00 00 00, len 4) */
        std::string have;
        bool same;
        if (e.type == REG_MULTI_SZ) {
            u16 want = utf16(std::string(e.data, e.len));
            want += u'\0';
            same = v.type == REG_MULTI_SZ && v.data.size() == want.size() * 2 && !memcmp(v.data.data(), want.data(), v.data.size());
            have = "multi" + std::string(v.type != REG_MULTI_SZ ? " (type " + std::to_string(v.type) + ")" : "");
        } else if (e.type == REG_BINARY) {
            std::string want = skeleton_binary(e);
            same = v.type == REG_BINARY && v.data.size() == want.size() && !memcmp(v.data.data(), want.data(), want.size());
            char hx[4];
            for (size_t j = 0; j < v.data.size() && j < 32; j++) { snprintf(hx, sizeof hx, "%02x", (unsigned char)v.data[j]); have += hx; }
            have = "binary " + have + (v.type != REG_BINARY ? " (type " + std::to_string(v.type) + ")" : "");
        } else if (e.type == REG_DWORD) {
            uint32_t d = 0, want;
            memcpy(&want, e.data, 4);
            same = get_dword(k, utf16(e.name).c_str(), &d) && d == want;
            have = v.type == REG_DWORD && v.data.size() == 4 ? "dword " + std::to_string(d) : "type " + std::to_string(v.type);
        } else {
            DWORD type = 0;
            bool sz = get_sz(k, utf16(e.name).c_str(), &have, &type);
            same = sz && type == e.type && have == tt_skeleton_expand(e.data);
            if (!sz) have = "type " + std::to_string(v.type);
            else have = "\"" + have + "\"" + (type != e.type ? " (type " + std::to_string(type) + ")" : "");
        }
        report(e, same ? TT_SKEL_OK : TT_SKEL_DIFFERS, have);
    }
    Key *tk = walk(&reg.machine, PRIVATE_KEY, false);
    std::string stamp;
    return tk && get_sz(tk, u"Skeleton", &stamp) && stamp == tt_skeleton_stamp();
}
/* Titania's own binary values below HKLM\SECURITY\Runtime\<sub>, out of programs' reach as Windows' LSA secrets are
 * (src/rasapi32_pbk.cpp: DPAPI-protected RAS credentials); set with data NULL deletes the value; false: not stored */
bool tt_reg_private_blob_get(const char16_t *sub, const char16_t *name, std::string *out)
{
    RegLock l;
    refresh_all();
    Key *k = walk(&reg.machine, (u16(PRIVATE_KEY u"\\") + sub).c_str(), false);
    if (!k) return false;
    ensure_values(k);
    auto it = k->values.find(lower(name));
    if (it == k->values.end() || it->second.type != 3 /* REG_BINARY */) return false;
    out->assign((const char *)it->second.data.data(), it->second.data.size());
    return true;
}
bool tt_reg_private_blob_set(const char16_t *sub, const char16_t *name, const void *data, size_t n)
{
    RegLock l;
    refresh_all();
    Txn t(0);
    Key *k = walk(&reg.machine, (u16(PRIVATE_KEY u"\\") + sub).c_str(), data != nullptr);
    if (!k) return !data;   /* nothing to delete */
    ensure_values(k);
    u16 ln = lower(name);
    std::optional<Value> old = k->values.take(ln);
    Value gone; gone.name = name;
    if (data) set_binary(k, name, data, n);
    else if (old) record(OP_DELVAL, k, &gone);
    if (!t.commit()) return true;
    k->values.put_back(ln, std::move(old));
    return false;
}
/* deletes every value of the private key <sub> whose name ends with suffix (case-insensitive) */
void tt_reg_private_blob_drop_suffix(const char16_t *sub, const char16_t *suffix)
{
    RegLock l;
    refresh_all();
    Txn t(0);
    Key *k = walk(&reg.machine, (u16(PRIVATE_KEY u"\\") + sub).c_str(), false);
    if (!k) return;
    ensure_values(k);
    u16 end = lower(suffix);
    std::vector<u16> names;
    for (auto &v : k->values)
        if (v.first.size() >= end.size() && !v.first.compare(v.first.size() - end.size(), end.size(), end)) names.push_back(v.first);
    for (const u16 &n : names) {
        Value gone; gone.name = k->values.find(n)->second.name;
        k->values.erase(n);
        record(OP_DELVAL, k, &gone);
    }
}
/* stores v unless the value exists (another process stored it first); returns what is stored */
uint32_t tt_reg_private_dword_once(const char16_t *sub, const char16_t *name, uint32_t v)
{
    RegLock l;
    refresh_all();
    Txn t(0);
    Key *k = walk(&reg.machine, (u16(PRIVATE_KEY u"\\") + sub).c_str(), true);
    uint32_t have;
    if (!k) return v;
    if (get_dword(k, name, &have)) return have;
    set_dword(k, name, v);
    return v;
}

/* security_objects.cpp: the stored descriptors of a key and its ancestors (the key's first, up to its hive's root),
 * whether each inherits live, and the key's kind (key_kind); false: not an open key */
bool tt_key_sd_chain(HANDLE k, std::vector<std::vector<BYTE>> *sds, std::vector<char> *dyn, int *kind)
{
    RegLock l;
    Key *key = key_of(k);
    if (!key) return false;
    for (Key *a = key; a; a = a->parent) { sds->push_back(a->sd); dyn->push_back(a->sd_dyn); }
    *kind = key_kind(key);
    return true;
}
/* stored with the key in its hive (shared by the prefix's processes, as Windows keeps it in the hive) */
LONG tt_key_sd_put(HANDLE k, const std::vector<BYTE> &sd, bool dyn)
{
    RegLock l;
    Key *key = key_of(k);
    if (!key) return no_key();
    Txn t(key->hive);
    if (key->deleted) return ERROR_KEY_DELETED;
    const bool was_builtin = key->builtin;
    if (was_builtin) materialize_builtin(key);
    std::vector<BYTE> old = std::exchange(key->sd, sd);
    bool old_dyn = std::exchange(key->sd_dyn, dyn);
    if (!sd.empty()) __atomic_store_n(&tt_reg_checks, true, __ATOMIC_RELEASE);
    Value v; v.type = dyn; v.data.assign(sd.begin(), sd.end());
    record(OP_SD, key, &v);
    if (LONG e = t.commit()) { key->sd = old; key->sd_dyn = old_dyn; if (was_builtin) undo_from_files(key); return e; }
    notify(key, NOTIFY_SECURITY);
    return ERROR_SUCCESS;
}
/* the handle k grants `rights` (RegGetKeySecurity, RegSetKeySecurity, Get/SetSecurityInfo) */
DWORD tt_key_need(HANDLE k, DWORD rights)
{
    RegLock l;
    DWORD h_acc = 0;
    Key *key = key_of(k, nullptr, nullptr, false, rights, &h_acc);
    if (!key) return (DWORD)no_key();
    return (DWORD)need(k, key, h_acc, rights);
}
/* NtQueryKey (ntdll.cpp): the key's name, its class, its time and its path below hive 0 HKLM, 1 the user's hive, 2 HKEY_USERS, 3 an application hive, 4 \REGISTRY */
LONG tt_reg_key_names(HANDLE h, u16 *name, u16 *cls, u16 *path, int *hive, uint64_t *time)
{
    RegRdLock l;
    DWORD h_acc = 0;
    Key *k = key_of_ro(l, h, nullptr, nullptr, true, time ? KEY_QUERY : 0u, &h_acc);
    if (!k) return no_key();
    if (time) { if (LONG e = need(h, k, h_acc, KEY_QUERY)) return e; *time = k->write_time; }
    *name = k->name; *cls = k->cls;
    std::vector<const u16 *> parts;
    size_t total = 0;
    Key *a = k;
    for (; a->parent && a != reg.current_user; a = a->parent) {
        size_t add = 0;
        if (!tt::try_vec_grow(parts, parts.size() + 1u) ||
            !tt::checked_add<size_t>(a->name.size(), 1u, &add) ||
            !tt::checked_add<size_t>(total, add, &total))
            return ERROR_NOT_ENOUGH_MEMORY;
        parts.push_back(&a->name);
    }
    path->clear();
    if (!tt::try_str_reserve(*path, total)) return ERROR_NOT_ENOUGH_MEMORY;
    for (size_t i = parts.size(); i-- > 0;) {
        *path += u'\\';
        *path += *parts[i];
    }
    *hive = a == &reg.machine ? 0 : a == reg.current_user ? 1 : a == &reg.users ? 2 : a == &top_key ? 4 : 3;
    return ERROR_SUCCESS;
}
/* NtQueryKey KeyFlagsInformation (ntdll.cpp): Wow64Flags/UserFlags in *user_flags, KeyFlags returned (REG_FLAG_VOLATILE 1, REG_FLAG_LINK 2) */
uint32_t tt_reg_key_flags(HANDLE h, uint32_t *user_flags)
{
    RegRdLock l;
    Key *k = key_of_ro(l, h, nullptr, nullptr, true, 0u);
    if (user_flags) *user_flags = k ? k->user_flags : 0u;
    return k ? (k->vol && !k->mounted ? 1u : 0u) | (k->link ? 2u : 0u) : 0u;   /* (a loaded hive is vol only for system.reg) */
}
/* NtEnumerateKey: a handle of Titania's own to the index-th subkey */
LONG tt_reg_enum_open(HANDLE h, DWORD index, HANDLE *out)
{
    TT_REG_CALL;
    RegRdLock l;
    int view;
    Cr cr;
    DWORD h_acc = 0;
    Key *k = key_of_ro(l, h, &view, &cr, true, KEY_ENUM, &h_acc);
    if (!k) return no_key();
    if (LONG e = need(h, k, h_acc, KEY_ENUM)) return e;
    Key *const *c = merged_at(k->children, cr.on && cr.mach ? &cr.mach->children : nullptr, index);
    if (!c) return ERROR_NO_MORE_ITEMS;
    return (*out = new_handle(*c, view)) ? ERROR_SUCCESS : ERROR_NO_SYSTEM_RESOURCES;
}
#include "util/reg_list.h"
/* (what is allocated under the lock is a copy of what the key holds in memory anyway) */
/* errno: the lock could not be had to take over what others changed. lock_err alone may be left from a change that failed: with nothing
 * to take over nobody tries the lock again (bug: every list of HKLM was an error from then on) */
static int behind(int hive)
{
    const Registry::Hive &h = reg.hv[hive];
    return !reg.gen || __atomic_load_n(&reg.gen[hive], __ATOMIC_ACQUIRE) != h.seen_gen ? __atomic_load_n(&h.lock_err, __ATOMIC_RELAXED) : 0;
}
/* a list of a hive (or a loaded one) whose files could not be read is an error: the tree in memory is empty or has the defaults only.
 * (refused() is for writers: it may change `mounts`, and here is only the read lock) */
static LONG unread(Key *k)
{
    int e = reg.hv[k->hive].load_err;
    for (Key *a = k; a; a = a->parent) for (const Mount &m : mounts) if (m.root == a && !a->parent) e = m.err;
    if (int l = behind(k->hive)) e = l;
    return e ? save_error(e) : ERROR_SUCCESS;
}
static LONG unread(Key *k, const Cr &cr)
{
    if (LONG e = unread(k)) return e;
    return cr.on && cr.mach && cr.mach != k ? unread(cr.mach) : ERROR_SUCCESS;
}
bool tt_reg_unread(void)
{
    for (int i = 0; i < 2; i++) if (behind(i) || __atomic_load_n(&reg.hv[i].load_err, __ATOMIC_RELAXED)) return true;
    return false;
}
LONG tt_reg_load_error(HANDLE h)
{
    TT_REG_CALL;
    RegRdLock l;
    Key *k = key_of_ro(l, h);
    return k ? unread(k) : ERROR_SUCCESS;
}

LONG tt_reg_internal_get_value(HANDLE root, const char16_t *sub, const char16_t *name,
                               DWORD flags, DWORD *type, void *data, DWORD *len)
{
    return get_value(root, sub, name, flags, type, data, len, false, true, true);
}

bool tt_reg_internal_key_exists(HANDLE root, const char16_t *sub, DWORD sam)
{
    RegRdLock l;
    return internal_find_ro(l, root, sub, sam, nullptr) != nullptr;
}

LONG tt_reg_internal_list_keys(HANDLE root, const char16_t *sub, DWORD sam, std::vector<u16> &names)
{
    names.clear();
    RegRdLock l;
    Cr cr;
    Key *k = internal_find_ro(l, root, sub, sam, &cr);
    if (!k) return ERROR_FILE_NOT_FOUND;
    const TrackedMap<Key *> *mach = cr.on && cr.mach ? &cr.mach->children : nullptr;
    for (size_t i = 0; Key *const *c = merged_at(k->children, mach, i); i++)
        if (!(*c)->builtin) names.push_back((*c)->name);
    return ERROR_SUCCESS;
}

LONG tt_reg_internal_list_values(HANDLE root, const char16_t *sub, DWORD sam, std::vector<tt_reg_item> &items)
{
    items.clear();
    RegRdLock l;
    Cr cr;
    Key *k = internal_find_ro(l, root, sub, sam, &cr);
    if (!k) return ERROR_FILE_NOT_FOUND;
    const TrackedMap<Value> *mach = cr.on && cr.mach ? &cr.mach->values : nullptr;
    for (size_t i = 0; const Value *v = merged_at(k->values, mach, i); i++)
        items.push_back({ v->name, v->type, v->data });
    return ERROR_SUCCESS;
}
LONG tt_reg_list_keys(HANDLE h, std::vector<u16> &names)
{
    names.clear();
    TT_REG_CALL;
    if (is_performance(h)) return performance_key(h, ERROR_SUCCESS);
    RegRdLock l;
    Cr cr;
    Key *k = key_of_ro(l, h, nullptr, &cr, true, KEY_ENUM);
    if (!k) return no_key();
    if (is_predefined(h)) if (LONG e = need(h, k, 0, KEY_ENUM)) return e;
    if (LONG e = unread(k, cr)) return e;
    const TrackedMap<Key *> *mach = cr.on && cr.mach ? &cr.mach->children : nullptr;
    for (size_t i = 0; Key *const *c = merged_at(k->children, mach, i); i++) names.push_back((*c)->name);
    return ERROR_SUCCESS;
}
LONG tt_reg_list_values(HANDLE h, std::vector<tt_reg_item> &items)
{
    items.clear();
    TT_REG_CALL;
    if (is_performance(h)) {   /* NT perflib's two values (enum_value) */
        for (const char16_t *n : { u"Global", u"Costly" }) {
            DWORD t = 0;
            std::vector<BYTE> d = tt_perf_key_value(n, &t);
            items.push_back({ n, t, std::move(d) });
        }
        return ERROR_SUCCESS;
    }
    RegRdLock l;
    Cr cr;
    Key *k = key_of_ro(l, h, nullptr, &cr, false, KEY_QUERY);
    if (!k) return no_key();
    if (is_predefined(h)) if (LONG e = need(h, k, 0, KEY_QUERY)) return e;
    if (LONG e = unread(k, cr)) return e;
    const TrackedMap<Value> *mach = cr.on && cr.mach ? &cr.mach->values : nullptr;
    for (size_t i = 0; const Value *v = merged_at(k->values, mach, i); i++) items.push_back({ v->name, v->type, v->data });
    return ERROR_SUCCESS;
}
/* a counted name as the calls here take it (NAME_NUL) */
void tt_reg_counted_name(u16 *n) { *n = path_of(*n); }
/* NtQueryValueKey: one-lock lookup preserving the value's stored name case */
LONG tt_reg_nt_query_value(HANDLE h, const u16 &name, DWORD *type, std::vector<uint8_t> *data, u16 *stored_name)
{
    TT_REG_CALL;
    RegRdLock l;
    Cr cr;
    Key *k = key_of_ro(l, h, nullptr, &cr, false, KEY_QUERY);
    if (!k) return no_key();
    if (is_predefined(h)) if (LONG e = need(h, k, 0, KEY_QUERY)) return e;
    u16 path = path_of(name);
    const Value *v = find_value(k, cr, path.c_str());
    if (!v) return ERROR_FILE_NOT_FOUND;
    if (type) *type = v->type;
    if (data) *data = v->data;
    if (stored_name) *stored_name = v->name;
    return ERROR_SUCCESS;
}
/* NtSaveKey(Ex) (src/ntdll.cpp) */
LONG tt_reg_key_bytes(HANDLE h, DWORD format, std::vector<uint8_t> *out)
{
    TT_REG_CALL;
    return key_bytes(h, format, *out);
}
LONG tt_reg_nt_load(HANDLE root, const char16_t *sub, const char16_t *file) { TT_REG_CALL; return load_key(root, sub, file, true); }
LONG tt_reg_restore_fd(HANDLE h, int fd, DWORD flags) { TT_REG_CALL; return restore_key(h, nullptr, flags, fd); }
/* NtQueryMultipleValueKey: several values at once, none changing in between */
LONG tt_reg_query_values(HANDLE h, const std::vector<u16> &names, std::vector<DWORD> *types, std::vector<std::vector<uint8_t>> *data)
{
    TT_REG_CALL;
    RegRdLock l;
    Cr cr;
    Key *k = key_of_ro(l, h, nullptr, &cr, false, KEY_QUERY);
    if (!k) return no_key();
    if (is_predefined(h)) if (LONG e = need(h, k, 0, KEY_QUERY)) return e;
    for (auto &n : names) {
        const Value *v = find_value(k, cr, n.c_str());
        if (!v) return ERROR_FILE_NOT_FOUND;
        types->push_back(v->type); data->push_back(v->data);
    }
    return ERROR_SUCCESS;
}
/* NtRenameKey; ERROR_ALREADY_EXISTS: a key of that name is there */
LONG tt_reg_rename(HANDLE h, const char16_t *to) { TT_REG_CALL; return rename_key(h, nullptr, to); }
/* NtSetInformationKey (ntdll.cpp): KeyWriteTimeInformation (0), KeyWow64FlagsInformation (1), KeySetHandleTagsInformation (5) */
LONG tt_reg_set_info(HANDLE h, int cls, const void *info, ULONG len)
{
    TT_REG_CALL;
    RegLock l;
    DWORD h_acc = 0;
    Key *k = key_of(h, nullptr, nullptr, false, (cls == 0 || cls == 1) ? KEY_SET : 0u, &h_acc);
    if (!k) return no_key();
    if (cls == 0 || cls == 1) {
        if (LONG e = need(h, k, h_acc, KEY_SET)) return e;
        if (!is_predefined(h) && h_acc && (h_acc & KEY_SET) != KEY_SET) return ERROR_ACCESS_DENIED;
    }
    if (cls == 0) {
        if (len != 8) return ERROR_INVALID_PARAMETER;
        uint64_t wt = 0;
        memcpy(&wt, info, 8);
        k->write_time = wt;
        return ERROR_SUCCESS;
    }
    if (cls == 1) {
        if (len != 4) return ERROR_INVALID_PARAMETER;
        uint32_t uf = 0;
        memcpy(&uf, info, 4);
        Txn t(k->hive);
        if (k->deleted) return ERROR_KEY_DELETED;
        const bool was_builtin = k->builtin;
        if (was_builtin) materialize_builtin(k);
        uint32_t old_uf = std::exchange(k->user_flags, uf);
        Value fv;
        fv.type = uf;
        record(OP_FLAGS, k, &fv);
        if (LONG e = t.commit()) { k->user_flags = old_uf; if (was_builtin) undo_from_files(k); return e; }
        return ERROR_SUCCESS;
    }
    if (cls == 5) {
        if (len != 4) return ERROR_INVALID_PARAMETER;
        return ERROR_SUCCESS;
    }
    return ERROR_INVALID_PARAMETER;
}
/* a key handle crossing to another process (spawn.cpp: inheritance, DuplicateHandle through the broker) travels as
 * its path from HKLM ("M...") or HKEY_USERS ("U..."), the half an HKCR handle stands for, its view and flags (1 HKCR,
 * 2 opened on the user's half); the other process finds the key on the handle's first use. false: a key that has no
 * such path (RegLoadAppKey's) or is deleted */
bool tt_key_export(tt_object *o, std::string *path, uint32_t *flags, int *view)
{
    RegLock l;
    *flags = (o->u.key.cr ? 1 : 0) | (o->u.key.cr_user ? 2 : 0);
    *view = o->u.key.view;
    if (o->u.key.pend) { *path = o->u.key.pend; return true; }
    Key *k = (Key *)(o->u.key.cr && !o->u.key.cr_user ? o->u.key.mnode : o->u.key.node);
    if (!k || k->deleted) return false;
    std::vector<const u16 *> parts;
    size_t total = 0;
    Key *a = k;
    for (; a->parent; a = a->parent) {
        size_t add = 0;
        if (!tt::try_vec_grow(parts, parts.size() + 1u) ||
            !tt::checked_add<size_t>(a->name.size(), parts.empty() ? 0u : 1u, &add) ||
            !tt::checked_add<size_t>(total, add, &total))
            return false;
        parts.push_back(&a->name);
    }
    if (a != &reg.machine && a != &reg.users) return false;
    u16 p;
    if (!tt::try_str_reserve(p, total)) return false;
    for (size_t i = parts.size(); i-- > 0;) {
        if (i + 1u < parts.size()) p += u'\\';
        p += *parts[i];
    }
    *path = (a == &reg.machine ? "M" : "U") + utf8(path_of(p));
    return true;
}
/* NtSaveMergedKeys (ntdll_sysadmin_syscalls.cpp): low's persistent subtree with high's persistent values and subkeys
 * laid over it, written as one hive file (as RegSaveKey: a new file, without volatile keys or HKLM's closed subkeys).
 * The caller checked SeBackupPrivilege; both handles need KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS and must be different keys */
static Key *clone_persistent(const Key *src)
{
    ensure_values(src);
    Key *k = new (std::nothrow) Key;
    if (!k) return nullptr;
    k->name = src->name;
    k->cls = src->cls; k->link = src->link;
    if (!src->vol) {
        k->values.assign(src->values);
        k->write_time = src->write_time;
        for (auto &c : src->children) {
            if (c.second->vol) continue;
            Key *d = clone_persistent(c.second);
            if (!d) { destroy(k); return nullptr; }
            set_parent(d, k);
            k->children.set(c.first, d);
        }
    }
    return k;
}
static void overlay_persistent(Key *dst, const Key *src)
{
    if (src->vol) return;
    ensure_values(src);
    ensure_values(dst);
    for (const Value *v : in_order(src->values)) dst->values.set(lower(v->name), *v);
    if (src->write_time > dst->write_time) dst->write_time = src->write_time;
    for (auto &c : src->children) {
        if (c.second->vol) continue;
        if (Key *d = child(dst, c.second->name, true, nullptr, false, false)) overlay_persistent(d, c.second);
    }
}
LONG tt_reg_save_merged(HANDLE high, HANDLE low, const char16_t *file)
{
    if (!file || !*file) return ERROR_INVALID_PARAMETER;
    std::string path = host_path(file);
    if (path.empty()) return ERROR_PATH_NOT_FOUND;
    RegLock l;
    DWORD ha = 0, la = 0;
    Key *hk = key_of(high, nullptr, nullptr, false, KEY_QUERY | KEY_ENUM, &ha);
    if (!hk) return no_key();
    Key *lk = key_of(low, nullptr, nullptr, false, KEY_QUERY | KEY_ENUM, &la);
    if (!lk) return no_key();
    constexpr DWORD req = KEY_QUERY | KEY_ENUM;
    if (!is_predefined(high) && ha && (ha & req) != req) return ERROR_ACCESS_DENIED;
    if (!is_predefined(low) && la && (la & req) != req) return ERROR_ACCESS_DENIED;
    if (LONG e = need(high, hk, ha, req)) return e;
    if (LONG e = need(low, lk, la, req)) return e;
    if (hk == lk) return ERROR_INVALID_PARAMETER;
    struct stat st;
    if (!stat(path.c_str(), &st)) return ERROR_ALREADY_EXISTS;
    Key *merged = clone_persistent(lk);
    if (!merged) return ERROR_NOT_ENOUGH_MEMORY;
    if (hk->vol && lk->vol) merged->vol = true;
    overlay_persistent(merged, hk);
    if (lk == &reg.machine || hk == &reg.machine) drop_closed(merged);
    l.unlock();
    bool ok = save_tree(merged, path, false);
    int e = errno;
    destroy(merged);
    return ok ? ERROR_SUCCESS : save_file_error(path, e);
}
tt_object *tt_key_import(const char *path, uint32_t flags, int view)
{
    if (!path || (path[0] != 'M' && path[0] != 'U')) return nullptr;
    tt_object *o = tt_object_new(TT_OBJ_KEY);
    if (!o) return nullptr;
    o->u.key.pend = strdup(path);
    if (!o->u.key.pend) { tt_object_release(o); return nullptr; }
    o->u.key.view = view;
    o->u.key.cr = flags & 1;
    o->u.key.cr_user = (flags & 2) != 0;
    return o;
}
/* DuplicateHandle of a key (sync.cpp): the rights of the new handle. DUPLICATE_SAME_ACCESS or a subset of what the
 * source has: those; more: an access check against the key's descriptor (Windows). false: denied */
bool tt_key_dup_access(HANDLE src, DWORD granted, DWORD access, DWORD opts, DWORD *want)
{
    *want = granted;
    if (opts & 2 /* DUPLICATE_SAME_ACCESS */) return true;
    /* Reject invalid specific bits (0x0000FFC0) and reserved bits (0x0CE00000) */
    if (access & 0x0CE0FFC0u) return false;
    DWORD req = tt_key_map(access);
    bool max_allow = (access & 0x02000000u) != 0;
    if (!max_allow) {
        if ((granted & KEY_TRACKED) && !(req & ~granted)) {
            *want = req | KEY_TRACKED;
            return true;
        }
        if (!(granted & KEY_TRACKED) && !checks_on()) {
            if ((req & 0x01000000u) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) return false;
            *want = req | KEY_TRACKED;
            return true;
        }
    } else if (!checks_on()) {
        if ((req & 0x01000000u) && !((granted & KEY_TRACKED) && (granted & 0x01000000u)) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
            return false;
        *want = (0xF003Fu | req) | KEY_TRACKED;
        return true;
    }
    if (!src) {
        if (max_allow && (granted & KEY_TRACKED) && !(req & ~granted)) {
            *want = (granted & ~KEY_TRACKED) | KEY_TRACKED;
            return true;
        }
        return false;   /* another process's handle: what it has */
    }
    RegLock l;
    Key *k = key_of(src);
    if (!k) return false;
    if (!max_allow && !req) { *want = KEY_TRACKED; return true; }
    DWORD g = 0;
    if (key_check(k, access, &g)) return false;
    *want = g | KEY_TRACKED;
    return true;
}

/* whether a log holds changes the snapshot lacks (more than its header, the volatile keys carried
 * over and the "#" line after them): only that head is read, the file size says the rest */
static bool log_has_changes(int hive)
{
    struct stat st;
    int fd = tt_open_regular_ro(log_path(hive).c_str(), &st);
    if (fd < 0) return false;
    std::string s;
    std::vector<char> b(65536);
    ssize_t n;
    size_t base = std::string::npos;
    while (base == std::string::npos && ((n = pread(fd, b.data(), b.size(), (off_t)s.size())) > 0 || (n < 0 && errno == EINTR)))
        if (n > 0) { s.append(b.data(), (size_t)n); base = s.find("\n#\n", s.size() > (size_t)n + 2 ? s.size() - (size_t)n - 2 : 0); }
    close(fd);
    if (base != std::string::npos) return st.st_size >= 0 && (uint64_t)st.st_size > (uint64_t)base + 3;
    size_t nl = s.find('\n');
    return nl != std::string::npos && s.size() > nl + 1;
}

/* The PHYSICALDRIVE numbers, one table for the session (src/fingerprint.cpp physical_disks): the volatile key
 * HKLM\SYSTEM\CurrentControlSet\Services\disk\Enum in Windows' layout only ("0".."Count-1" the disks' device
 * instance paths, Count, NextInstance), gone at reboot as Windows renumbers per boot; the numbers themselves in the
 * volatile private key PRIVATE_KEY\Disks (programs do not see it): per number "Disk.<n>" = the disk's token,
 * "Arrival.<n>" = its arrival (a disk handle names it), "Arrivals" the boot's arrival counter.
 * `keys` are the present disks in first-call order; a disk keeps its entry while present, a removed one's goes, a new
 * one takes the lowest free number. The key is only read while the present set matches it (no flock unless another
 * process wrote); a change is made under the HKLM write lock, other processes' changes applied first. Bug: numbered
 * per process, so a launcher and its game disagreed after a hotplug. false: no registry (the caller numbers by list). */
bool tt_fp::sync_disk_table(const std::vector<std::string> &keys, const std::vector<std::string> &inst, std::vector<int> &num,
                            std::vector<unsigned> &arr)
{
    struct ent { int n; std::string key; uint32_t arrival; };
    auto read = [](Key *k, std::vector<ent> &es) {
        ensure_values(k);
        es.clear();
        static const u16 pre = u"disk.";
        for (auto &v : k->values) {
            if (v.first.compare(0, pre.size(), pre) || v.first.size() == pre.size() || v.first.size() > pre.size() + 4) continue;
            int n = 0; bool ok = true;
            for (size_t i = pre.size(); i < v.first.size(); i++) {
                if (v.first[i] < u'0' || v.first[i] > u'9') ok = false;
                n = n * 10 + (v.first[i] - u'0');
            }
            ent e; e.n = n;
            if (!ok || !get_sz(k, v.second.name.c_str(), &e.key) || !get_dword(k, (u"Arrival." + utf16(std::to_string(n))).c_str(), &e.arrival)) continue;
            es.push_back(e);
        }
    };
    auto match = [&](const std::vector<ent> &es) {   /* the table names exactly the present disks: their numbers */
        if (es.size() != keys.size()) return false;
        num.assign(keys.size(), -1); arr.assign(keys.size(), 0);
        for (auto &e : es) {
            size_t i = 0;
            while (i < keys.size() && keys[i] != e.key) i++;
            if (i == keys.size() || num[i] >= 0) return false;
            num[i] = e.n; arr[i] = e.arrival;
        }
        return true;
    };
    RegLock l;
    ensure_loaded();
    refresh(0);
    std::vector<ent> es;
    if (Key *k = walk(&reg.machine, PRIVATE_KEY u"\\Disks", false); k && !k->deleted) { read(k, es); if (match(es)) return true; }
    Txn t(0);   /* SECURITY and SYSTEM: both in HKLM's hive, one update */
    Key *rt = walk(&reg.machine, PRIVATE_KEY, true);
    Key *k = rt ? child(rt, u"Disks", true, nullptr, true) : nullptr;
    Key *svc = walk(&reg.machine, u"SYSTEM\\ControlSet001\\Services\\disk", true);
    Key *vis = svc ? child(svc, u"Enum", true, nullptr, true) : nullptr;
    if (!k || k->deleted || !vis || vis->deleted) return false;
    read(k, es);
    if (match(es)) return true;
    uint32_t arrivals = 0; get_dword(k, u"Arrivals", &arrivals);
    auto del_in = [&](Key *in, const u16 &name) { Value g; g.name = name; if (in->values.erase(lower(name))) record(OP_DELVAL, in, &g); };
    auto del = [&](const u16 &name) { del_in(k, name); };
    std::vector<ent> kept;
    for (auto &e : es) {   /* removed disks free their numbers */
        bool here = false;
        for (auto &x : keys) here = here || x == e.key;
        if (here) { kept.push_back(e); continue; }
        u16 n = utf16(std::to_string(e.n));
        del(u"Disk." + n); del(u"Arrival." + n);
    }
    for (auto &x : keys) {   /* arrived: the lowest free number */
        bool known = false;
        for (auto &e : kept) known = known || e.key == x;
        if (known) continue;
        int n = 0;
        for (bool used = true; used; n += used) { used = false; for (auto &e : kept) used = used || e.n == n; }
        kept.push_back({ n, x, arrivals++ });
        u16 ns = utf16(std::to_string(n));
        set_sz(k, (u"Disk." + ns).c_str(), x);
        set_dword(k, (u"Arrival." + ns).c_str(), kept.back().arrival);
    }
    set_dword(k, u"Arrivals", arrivals);
    touch(k);
    std::sort(kept.begin(), kept.end(), [](const ent &a, const ent &b) { return a.n < b.n; });
    std::vector<u16> stale;   /* the visible key: "0".."Count-1", Count, NextInstance only (also an older build's values) */
    ensure_values(vis);
    for (auto &v : vis->values) {
        const u16 &n = v.first;
        bool idx = !n.empty() && n.size() <= 3 && (n == u"0" || n[0] != u'0');
        for (char16_t c : n) idx = idx && c >= u'0' && c <= u'9';
        if (idx ? std::stoul(utf8(n)) >= kept.size() : n != u"count" && n != u"nextinstance") stale.push_back(v.second.name);
    }
    for (auto &n : stale) del_in(vis, n);
    for (size_t i = 0; i < kept.size(); i++) {
        size_t j = 0;
        while (j < keys.size() && keys[j] != kept[i].key) j++;
        set_sz(vis, utf16(std::to_string(i)).c_str(), j < inst.size() ? inst[j] : std::string());
    }
    set_dword(vis, u"Count", (uint32_t)kept.size()); set_dword(vis, u"NextInstance", (uint32_t)kept.size());
    touch(vis);
    notify(vis, NOTIFY_LAST_SET);
    return match(kept);
}

/* before CreateProcess: changes are already in the WAL for the child; only compact if a WAL has reached its limit (no
 * unconditional fsync + prefix-wide reload storm) */
void tt_registry_flush(void)
{
    if (!__atomic_load_n(&reg.loaded, __ATOMIC_ACQUIRE)) return;
    RegLock l;
    for (int h = 0; h < 2; h++) {
        if (!full(reg.hv[h])) continue;
        if (!schedule_compact(h)) {
            Txn t(h);
            if (full(reg.hv[h]) && log_has_changes(h) && !compact(h)) reg.hv[h].compact_at = reg.hv[h].log_off + COMPACT_AT;
        }
    }
}

/* the snapshot is as Titania writes it, not as another tool rewrote it (Lutris: Wine's format); a process that wrote brings it back */
static bool own_format(int hive)
{
    bool ok = false;
    if (FILE *f = open_read(hive_path(hive))) {
        std::string head;
        ok = tt_getline_str(f, head) && !head.compare(0, 18, "TITANIA REGISTRY 1");
        fclose(f);
    }
    return ok;
}
/* at exit: fold this process's WAL changes (or an oversized WAL) into the snapshot when this is the
 * last user process in the prefix (or the log is full/foreign), avoiding a full hive rewrite+fsync
 * on every intermediate child process exit (REGSP-1) while keeping system.reg/user.reg complete once
 * the prefix goes idle for external tools (Lutris, shell tests). */
void tt_registry_save(void)
{
    if (!__atomic_load_n(&reg.loaded, __ATOMIC_ACQUIRE)) return;
    const uint32_t bg_busy = stop_bg_compact();
    RegLock l;
    bool need_compact[2] = {}, urgent[2] = {};
    for (int h = 0; h < 2; h++) {
        /* what is not for the snapshot stays in the log, but every start replays it: not more than 64 KB */
        const bool foreign = reg.hv[h].logged && !own_format(h);
        const bool big_log = reg.hv[h].log_off >= COMPACT_AT || (reg.hv[h].logged && reg.hv[h].log_off - reg.hv[h].base >= 65536);
        const bool wrote = reg.hv[h].wrote || foreign || big_log;
        if (!wrote) continue;
        /* epoch skip: another process compacted after this one's last append (a new log, not yet large), so this
         * process's changes are in that snapshot already: no rewrite, no reload in the other processes */
        struct stat st;
        if (!big_log && !foreign && !stat(log_path(h).c_str(), &st) && st.st_size < COMPACT_AT &&
            (st.st_ino != reg.hv[h].wrote_ino || st.st_dev != reg.hv[h].wrote_dev)) continue;
        need_compact[h] = true;
        /* Defer non-urgent full hive rewrite+fsync for HKLM (system.reg, ~300 KB) until the last user
         * process exits; HKCU (user.reg, ~8 KB) still compacts on exit so live external tools (Lutris)
         * and tests observing user.reg between child runs see updates immediately. */
        bool ext_mod = false;
        if (h == 0 && reg.gen) {
            uint64_t expected = __atomic_load_n(&reg.gen[9 + h], __ATOMIC_ACQUIRE);
            if (expected && stamp(file_id(hive_path(h))) != expected) ext_mod = true;
        }
        urgent[h] = (h == 1) || foreign || big_log || ext_mod;
        if (h == 0 && reg.gen) __atomic_store_n(&reg.gen[11], 1, __ATOMIC_SEQ_CST);
    }
    bool last_proc = true;
    if (reg.gen && reg.gen_fd >= 0) {
        /* Dekker order: store deferred flag above, release LOCK_SH, then load deferred flag & try LOCK_EX|LOCK_NB. */
        while (flock(reg.gen_fd, LOCK_UN) < 0 && errno == EINTR) {}
        bool any_deferred = need_compact[0] || __atomic_load_n(&reg.gen[11], __ATOMIC_SEQ_CST) != 0;
        if (any_deferred) {
            int err = tt_flock_eintr_blocked(reg.gen_fd, LOCK_EX | LOCK_NB) != 0 ? errno : 0;
            if (err == EWOULDBLOCK) {
                last_proc = false;
            } else {
                if (__atomic_exchange_n(&reg.gen[11], 0, __ATOMIC_SEQ_CST)) need_compact[0] = true;
                if (!err) while (flock(reg.gen_fd, LOCK_UN) < 0 && errno == EINTR) {}
            }
        }
        close(reg.gen_fd);
        reg.gen_fd = -1;
    }
    for (int h = 0; h < 2; h++) {
        if ((bg_busy & (1u << h)) || !need_compact[h] || (!last_proc && !urgent[h])) continue;
        const bool foreign = reg.hv[h].logged && !own_format(h);
        Txn t(h);
        if (log_has_changes(h) || (foreign && !own_format(h))) {
            if (!compact(h) && h == 0 && reg.gen) __atomic_store_n(&reg.gen[11], 1, __ATOMIC_RELEASE);
        }
    }
}

/* REGSP-1: HKLM query view for redist.cpp (live registry when prefix == tt_prefix, else system.reg + active log) */
struct tt_reg_hklm_snap {
    bool live = false;
    Key root;
};
static Key *hklm_snap_walk(tt_reg_hklm_snap *s, const std::string &key)
{
    if (!s) return nullptr;
    u16 w = utf16(key);
    if (!s->live) return walk(&s->root, w.c_str(), false);
    return walk(&reg.machine, w.c_str(), false);
}
tt_reg_hklm_snap *tt_reg_hklm_open(const std::string &prefix)
{
    auto *s = new (std::nothrow) tt_reg_hklm_snap;
    if (!s) return nullptr;
    if (tt_prefix && *tt_prefix && prefix == tt_prefix && __atomic_load_n(&reg.loaded, __ATOMIC_ACQUIRE)) {
        s->live = true;
        return s;
    }
    /* Offline prefix (or before ensure_loaded): take LOCK_SH on system.reg.lock across snapshot + log read */
    int err = 0;
    uint64_t epoch = 0;
    std::string sp = prefix + "/system.reg";
    std::string lockp = sp + ".lock";
    int lfd = (int)TEMP_FAILURE_RETRY(open(lockp.c_str(), O_RDWR | O_CREAT | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0644));
    if (lfd >= 0) {
        struct stat st;
        if (fstat(lfd, &st) != 0 || !S_ISREG(st.st_mode)) { close(lfd); lfd = -1; }
    } else if (errno == EACCES || errno == EROFS) {
        lfd = tt_open_regular_ro(lockp.c_str());
    }
    tt::ScopedFlockFd lk(lfd);
    if (lfd >= 0) lk.lock_for(LOCK_SH, 5000);
    if (FILE *f = open_read(sp)) epoch = load_text(&s->root, f, false, nullptr, nullptr, &err, true);
    else if (errno != ENOENT) err = errno;
    if (!err) {
        std::string lp = sp + ".log", body;
        LogFile lf;
        bool header = false, boot = false;
        int lerr = read_log(lp, lf, body, &header, &boot);
        if (!lerr && (!header || lf.epoch != epoch)) {
            LogFile nf; std::string nbody; bool nboot = false;
            if (!read_log(lp + ".new", nf, nbody, &header, &nboot) && header && nf.epoch == epoch) {
                std::swap(lf, nf); body.swap(nbody); boot = nboot;
            }
            if (nf.fd >= 0) close(nf.fd);
        }
        if (lf.fd >= 0) close(lf.fd);
        if (!lerr && header && lf.epoch == epoch) {
            size_t head = body.find('\n');
            if (head != std::string::npos) apply_records(&s->root, body.data() + head + 1, body.size() - (head + 1), false);
            if (!boot && !reg.boot_id.empty()) prune_volatile(&s->root);
        }
    }
    return s;
}
void tt_reg_hklm_close(tt_reg_hklm_snap *s)
{
    if (!s) return;
    if (!s->live) destroy_children(&s->root);
    delete s;
}
bool tt_reg_hklm_has_key(tt_reg_hklm_snap *s, const std::string &key)
{
    if (!s) return false;
    if (s->live) {
        RegLock l;
        refresh(0);
        return hklm_snap_walk(s, key) != nullptr;
    }
    return hklm_snap_walk(s, key) != nullptr;
}
std::string tt_reg_hklm_installed(tt_reg_hklm_snap *s, const std::string &key, const char *flag)
{
    if (!s || !flag) return "";
    auto query = [&]() -> std::string {
        Key *k = hklm_snap_walk(s, key);
        if (!k) return "";
        uint32_t v = 0;
        if (!get_dword(k, utf16(flag).c_str(), &v) || v != 1) return "";
        std::string ver;
        return get_sz(k, u"Version", &ver) && !ver.empty() ? ver : "0";
    };
    if (s->live) { RegLock l; refresh(0); return query(); }
    return query();
}
std::string tt_reg_hklm_string(tt_reg_hklm_snap *s, const std::string &key, const char *name)
{
    if (!s || !name) return "";
    auto query = [&]() -> std::string {
        Key *k = hklm_snap_walk(s, key);
        std::string out;
        return k && get_sz(k, utf16(name).c_str(), &out) ? out : "";
    };
    if (s->live) { RegLock l; refresh(0); return query(); }
    return query();
}

/* A drive's MountedDevices entry, created at most once across processes (src/fingerprint.cpp volume_guid): under the
 * HKLM write lock, other processes' changes applied first, \DosDevices\X: and \??\Volume{G} are set from `data` only
 * when \DosDevices\X: is missing. Returns the drive's data as it now is ("" if it cannot be stored). Bug: check, then
 * two separate writes, so two processes that met a new drive at once kept different GUIDs for the session and left
 * an orphan \??\Volume value. */
std::string tt_fp::claim_mounted_device(char letter, const std::string &data)
{
    if (data.size() != 24) return "";   /* new_mounted_device()'s "DMIO:ID:" + GUID */
    RegLock l;
    ensure_loaded();
    Txn t(0);
    Key *md = walk(&reg.machine, u"SYSTEM\\MountedDevices", true);
    if (!md || md->deleted) return "";
    ensure_values(md);
    u16 dos = u"\\DosDevices\\"; dos += (char16_t)letter; dos += u':';
    auto have = md->values.find(lower(dos));
    if (have == md->values.end()) {
        uint8_t g[16]; memcpy(g, data.data() + 8, 16);
        std::string gs = tt_fp::guid_string(g); for (auto &c : gs) c = (char)tolower((unsigned char)c);
        set_binary(md, (u"\\??\\Volume" + utf16(gs)).c_str(), data.data(), data.size());
        set_binary(md, dos.c_str(), data.data(), data.size());
        touch(md);
        notify(md, NOTIFY_LAST_SET);
        have = md->values.find(lower(dos));
    }
    return std::string(have->second.data.begin(), have->second.data.end());
}

/* ------------------------------------------------------------------ exports */

static WINAPI __attribute__((noinline, cold)) void diag_reg_fail_w(const char *kind, const char16_t *s, LONG err, const void *ra)
{
    const void *caller = tt_sud_unwrap_caller(ra);
    if (tt_code_is_titania(caller)) return;
    char buf[96];
    size_t p = 0;
    if (s) {
        for (; s[p] && p + 1 < sizeof buf; p++) {
            char16_t ch = s[p];
            buf[p] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
        }
    }
    buf[p] = '\0';
    tt_diag_note_fail_slow(kind, p ? buf : "(default)", (uint32_t)err, caller);
}
static LONG reflection_key(HANDLE k);
static WINAPI __attribute__((noinline)) LONG reg_open_key_ex_w_ms(HANDLE k, LPCWSTR sub, DWORD opt, DWORD sam, HANDLE *out, const void *ra)
{
    Str ssub(sub); if (ssub.err) return ssub.err; TT_REG_CALL_ARGS(out_ok(out));
    if (opt & ~0x1Fu) {
        if (LONG e = reflection_key(k)) return e;
        *out = nullptr;
        return ERROR_INVALID_PARAMETER;
    }
    LONG r = open_key(k, ssub.s, false, out, nullptr, opt & REG_OPTION_OPEN_LINK, sam);
    LONG res = r == 1314 && (sam & 0x01000000u) ? ERROR_ACCESS_DENIED : r;
    if (__builtin_expect(tt_debug && res != ERROR_SUCCESS, 0)) diag_reg_fail_w("reg-open", ssub.s, res, ra);
    return res;
}
static WINAPI TT_NOSP __attribute__((noipa)) LONG tt_RegOpenKeyExW(HANDLE k, LPCWSTR sub, DWORD opt, DWORD sam, HANDLE *out)
{
    if (!out) return ERROR_INVALID_PARAMETER;
    return reg_open_key_ex_w_ms(k, sub, opt, sam, out, __builtin_return_address(0));
}
static WINAPI __attribute__((noinline)) LONG reg_open_key_ex_a_ms(HANDLE k, LPCSTR sub, DWORD opt, DWORD sam, HANDLE *out, const void *ra)
{
    StrA ssub(sub); if (ssub.err) return ssub.err; TT_REG_CALL_ARGS(out_ok(out));
    if (opt & ~0x1Fu) {
        if (LONG e = reflection_key(k)) return e;
        *out = nullptr;
        return ERROR_INVALID_PARAMETER;
    }
    LONG r = open_key(k, ssub.s, false, out, nullptr, opt & REG_OPTION_OPEN_LINK, sam);
    LONG res = r == 1314 && (sam & 0x01000000u) ? ERROR_ACCESS_DENIED : r;
    if (__builtin_expect(tt_debug && res != ERROR_SUCCESS, 0)) diag_reg_fail_w("reg-open", ssub.s, res, ra);
    return res;
}
static WINAPI TT_NOSP __attribute__((noipa)) LONG tt_RegOpenKeyExA(HANDLE k, LPCSTR sub, DWORD opt, DWORD sam, HANDLE *out)
{
    if (!out) return ERROR_INVALID_PARAMETER;
    if (!k) return ERROR_INVALID_HANDLE;
    return reg_open_key_ex_a_ms(k, sub, opt, sam, out, __builtin_return_address(0));
}
/* RegOpenKey without a subkey gives back the key it was passed (Windows) */
static WINAPI TT_NOSP LONG tt_RegOpenKeyW(HANDLE k, LPCWSTR sub, HANDLE *out)
{
    TT_REG_CALL_ARGS((!sub || mem_in(sub, sizeof *sub)) && out_ok(out));
    if (!out) return ERROR_INVALID_PARAMETER;
    if (is_performance(k)) return ERROR_INVALID_HANDLE;
    if (!sub || !*sub) { *out = k; return ERROR_SUCCESS; }
    return tt_RegOpenKeyExW(k, sub, 0, 0x02000000 /* MAXIMUM_ALLOWED */, out);
}
static WINAPI TT_NOSP LONG tt_RegOpenKeyA(HANDLE k, LPCSTR sub, HANDLE *out)
{
    TT_REG_CALL_ARGS((!sub || mem_in(sub, sizeof *sub)) && out_ok(out));
    if (!out) return ERROR_INVALID_PARAMETER;
    if (is_performance(k)) return ERROR_INVALID_HANDLE;
    if (!sub || !*sub) { *out = k; return ERROR_SUCCESS; }
    return tt_RegOpenKeyExA(k, sub, 0, 0x02000000, out);
}
static bool sa_ok(const void *sa) { return !sa || mem_in(sa, TT_64 ? 24 : 12); }   /* (its descriptor: tt_sa_check) */
static LONG create_key_sa(HANDLE k, const char16_t *sub, const u16 &cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp, bool win32 = false);
/* NtCreateKey, NtOpenKeyEx (ntdll.cpp): RegCreateKeyEx / RegOpenKeyEx; parent_there: a key is not made with its parents; cls == nullptr: open only */
LONG tt_reg_nt_key(HANDLE root, const char16_t *sub, const u16 *cls, DWORD opt, DWORD sam, bool open_link, bool parent_there, void *sa, HANDLE *out, DWORD *disp)
{
    TT_REG_CALL;
    if (opt & ~0x1Fu) return ERROR_INVALID_PARAMETER;
    opt = (opt & ~(DWORD)REG_OPTION_OPEN_LINK) | (open_link ? REG_OPTION_OPEN_LINK : 0);
    if (cls) return create_key_sa(root, sub, *cls, opt | (parent_there ? OPT_NO_PARENTS : 0), sam, sa, out, disp);
    if (opt & REG_OPTION_BACKUP_RESTORE) sam = (sam & (KEY_WOW64_32KEY | KEY_WOW64_64KEY)) | 0x02000000 /* MAXIMUM_ALLOWED */;
    return open_key(root, sub, !*sub /* a handle of its own, also for a root key */, out, nullptr, opt & REG_OPTION_OPEN_LINK, sam);
}
/* ... "\REGISTRY" itself */
LONG tt_reg_open_top(DWORD sam, HANDLE *out)
{
    TT_REG_CALL;
    if ((sam & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return 1314 /* ERROR_PRIVILEGE_NOT_HELD */;
    DWORD mapped = tt_key_map(sam);
    if ((!mapped && !(sam & 0x02000000u /* MAXIMUM_ALLOWED */)) || (mapped & ~0x02020019u /* MAXIMUM_ALLOWED, KEY_READ */) ||
        (sam & 0x0C800000u))
        return ERROR_ACCESS_DENIED;
    RegRdLock l;
    if (reg_needs_write_refresh()) { l.upgrade(); refresh_all(); }
    return (*out = new_handle(&top_key, NATIVE_VIEW, 0x20019 /* KEY_READ */)) ? ERROR_SUCCESS : ERROR_NO_SYSTEM_RESOURCES;
}
static WINAPI TT_NOSP LONG tt_RegCloseKey(HANDLE k);
/* RegCreateKeyEx's SECURITY_ATTRIBUTES: the inherit flag, and a new key keeps the descriptor. win32: RegCreateKeyEx
 * itself, which has answers of its own for a descriptor it refuses (sweep165, q1440.regcreate.*) */
static LONG create_key_sa(HANDLE k, const char16_t *sub, const u16 &cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp, bool win32)
{
    tt_sa_copy own;
    const void *sa_p = sa;
    const DWORD e = own.check(sa_p);
    const bool denied = e == 1314 /* ERROR_PRIVILEGE_NOT_HELD */ && !tt_sa_refuses_new(e, sa_p);   /* also a key that exists (sweep190, q1440.exists.*) */
    /* refused for a NULL SACL alone: one new key is made nevertheless, with the rest of the descriptor (q1440.kept.RegCreateKeyExW.*.SACL_NULL) */
    tt_sa_copy rest;
    const void *without = sa_p;
    const bool made = denied && win32 && !(opt & REG_OPTION_VOLATILE) /* not recorded */ && !rest.check(without, false, true);
    if (made) { sa_p = without; opt |= OPT_NO_PARENTS; }
    else if (e == 1314) { sa_p = &own.own; opt |= OPT_NO_NEW; }
    else if (e) {
        if (!win32) return (LONG)e;
        if (e != 1307 /* ERROR_INVALID_OWNER */) return ERROR_INVALID_PARAMETER;
        *out = NULL;
        if (disp) *disp = 2 /* REG_OPENED_EXISTING_KEY */;
        return (LONG)e;
    }
    if (opt & REG_OPTION_BACKUP_RESTORE) sam = (sam & (KEY_WOW64_32KEY | KEY_WOW64_64KEY)) | 0x02000000 /* MAXIMUM_ALLOWED */;
    if (!out) return ERROR_INVALID_PARAMETER;
    std::vector<uint8_t> init_sd;
    bool init_sd_dyn = false;
    bool has_sd = sa_p && tt_key_creation_sd(sa_p, &init_sd, &init_sd_dyn);
    const bool inherit = !denied && sa_p && tt_sa_inherit(sa_p);
    HANDLE h = NULL;
    LONG r = open_key(k, sub, true, &h, denied ? NULL : disp, opt, sam, has_sd ? &init_sd : nullptr, init_sd_dyn, &cls, inherit);
    if (denied && !r) { tt_RegCloseKey(h); *out = NULL; return ERROR_ACCESS_DENIED; }
    *out = h;
    if (made && r == ERROR_FILE_NOT_FOUND) return ERROR_ACCESS_DENIED;
    if (win32 && r == 1314 && e) {
        if (denied) return ERROR_ACCESS_DENIED;
        if (disp) *disp = 2;
    }
    return r;
}
static WINAPI __attribute__((noinline)) LONG reg_create_key_ex_w_ms(HANDLE k, LPCWSTR sub, LPWSTR cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp)
{ Str ssub(sub), c(cls); if (ssub.err) return ssub.err; if (c.err) return c.err; TT_REG_CALL_ARGS(sa_ok(sa) && out_ok(out) && out_ok(disp)); u16 cu; if (c.s && c.s != c.big.c_str()) { size_t n = tt_wcslen((LPCWSTR)c.s); if (!tt::try_str_reserve(cu, n)) return ERROR_NOT_ENOUGH_MEMORY; cu.assign(c.s, n); } return create_key_sa(k, ssub.s, c.s == c.big.c_str() ? c.big : cu, opt, sam, sa, out, disp, true); }
static WINAPI TT_NOSP LONG tt_RegCreateKeyExW(HANDLE k, LPCWSTR sub, DWORD r, LPWSTR cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp)
{ if (r) return ERROR_INVALID_PARAMETER; if (!out || !sub) return 1010 /* ERROR_BADKEY */; if (opt & ~0x1Fu) return ERROR_INVALID_PARAMETER; return reg_create_key_ex_w_ms(k, sub, cls, opt, sam, sa, out, disp); }
static WINAPI __attribute__((noinline)) LONG reg_create_key_ex_a_ms(HANDLE k, LPCSTR sub, LPSTR cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp)
{ StrA ssub(sub), c(cls); if (ssub.err) return ssub.err; if (c.err) return c.err; TT_REG_CALL_ARGS(sa_ok(sa) && out_ok(out) && out_ok(disp)); u16 cu; if (c.s && c.s != c.big.c_str()) { size_t n = tt_wcslen((LPCWSTR)c.s); if (!tt::try_str_reserve(cu, n)) return ERROR_NOT_ENOUGH_MEMORY; cu.assign(c.s, n); } return create_key_sa(k, ssub.s, c.s == c.big.c_str() ? c.big : cu, opt, sam, sa, out, disp, true); }
static WINAPI TT_NOSP LONG tt_RegCreateKeyExA(HANDLE k, LPCSTR sub, DWORD r, LPSTR cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp)
{ if (r) return ERROR_INVALID_PARAMETER; if (!out || !sub) return 1010; if (opt & ~0x1Fu) return ERROR_INVALID_PARAMETER; return reg_create_key_ex_a_ms(k, sub, cls, opt, sam, sa, out, disp); }
static WINAPI __attribute__((noinline)) LONG reg_create_key_w_ms(HANDLE k, LPCWSTR sub, HANDLE *out) { Str ssub(sub); if (ssub.err) return ssub.err; TT_REG_CALL_ARGS(out_ok(out)); return open_key(k, ssub.s, true, out, nullptr, false, 0x02000000 /* MAXIMUM_ALLOWED */); }
static WINAPI TT_NOSP LONG tt_RegCreateKeyW(HANDLE k, LPCWSTR sub, HANDLE *out) { return reg_create_key_w_ms(k, sub, out); }
static WINAPI __attribute__((noinline)) LONG reg_create_key_a_ms(HANDLE k, LPCSTR sub, HANDLE *out) { StrA ssub(sub); if (ssub.err) return ssub.err; TT_REG_CALL_ARGS(out_ok(out)); return open_key(k, ssub.s, true, out, nullptr, false, 0x02000000); }
static WINAPI TT_NOSP LONG tt_RegCreateKeyA(HANDLE k, LPCSTR sub, HANDLE *out) { return reg_create_key_a_ms(k, sub, out); }
static WINAPI __attribute__((noinline)) LONG close_key_ms(HANDLE k)
{
    TT_REG_CALL;
    bool ok = false;
    {
        tt::Ref o = tt::handle(k, TT_OBJ_KEY);
        if (!o) return ERROR_INVALID_HANDLE;
        ok = tt_handle_close_if(k, o.get());
    }
    if (__builtin_expect(__atomic_load_n(&pending_app_n, __ATOMIC_ACQUIRE), 0)) drain_app_unloads(false);
    return ok ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI TT_NOSP LONG tt_RegCloseKey(HANDLE k)
{
    if ((((ULONG_PTR)predefined(k)) & 0xFFFFFF00u) == 0x80000000u) return ERROR_SUCCESS;   /* predefined keys */
    if (!k) return ERROR_INVALID_HANDLE;
    return close_key_ms(k);
}
/* the changes are in the log (a loaded hive's in its file) already: make them durable. Nothing is left to write, so a full
 * disk is no failure (recorded: 0 on Windows 11 26100). A compaction put new files in the place of the old ones, and the change
 * may be in them: their names too (bug: after a power failure the old files could be back, without it). Every change of a loaded
 * hive puts a new file there */
static WINAPI __attribute__((noinline)) LONG reg_flush_key_ms(HANDLE k)
{
    TT_REG_CALL;
    int fd = -1, err = 0;
    Registry::Hive *h;
    ino_t ino;
    uint64_t epoch;
    bool named;        /* the log's name is known to be on the disk */
    std::string dir;   /* a loaded hive's */
    {
        RegLock l;
        Key *key = key_of(k);
        if (!key) return no_key();
        h = &reg.hv[key->hive]; ino = h->log_ino; epoch = h->epoch;
        named = ino == h->named_ino && epoch == h->named_epoch;
        if (const Mount *m = mount_of(key)) dir = m->file.substr(0, m->file.rfind('/') + 1);
        if (h->log_fd >= 0 && (fd = fcntl(h->log_fd, F_DUPFD_CLOEXEC, 0)) < 0) err = tt_fd_sync(h->log_fd, true);   /* no free descriptor */
    }
    /* the sync without the registry lock (it can take 10-500 ms): other threads' registry calls go on. A dup, so a
     * compaction meanwhile closing the log cannot make it sync another file */
    if (fd >= 0) { err = tt_fd_sync(fd, true); close(fd); }
    auto sync_dir = [](const char *d) {
        int f = (int)TEMP_FAILURE_RETRY(open(d, O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (f < 0) return errno;
        int e = tt_fd_sync(f, false);
        close(f);
        return e;
    };
    if (!err && !named && !(err = sync_dir(tt_prefix))) { RegLock l; h->named_ino = ino; h->named_epoch = epoch; }
    if (!err && !dir.empty()) err = sync_dir(dir.c_str());
    return err ? save_error(err) : ERROR_SUCCESS;
}
static WINAPI TT_NOSP LONG tt_RegFlushKey(HANDLE k)
{
    if (!k) return ERROR_INVALID_HANDLE;
    return reg_flush_key_ms(k);
}
static WINAPI TT_NOSP LONG tt_RegOpenCurrentUser(DWORD sam, HANDLE *out) { TT_REG_CALL_ARGS(out_ok(out)); return open_key(HKEY_CURRENT_USER, u"", true, out, nullptr, false, sam); }   /* a handle of its own */
/* map a predefined key (HKCR, HKCU, HKLM, HKU, HKCC) to another open key for this process; NULL
 * restores it. Installers use it to capture what a DLL's self-registration writes. */
static WINAPI __attribute__((noinline)) LONG reg_override_predef_key_ms(HANDLE k, HANDLE n)
{
    TT_REG_CALL;
    ULONG_PTR v = (ULONG_PTR)predefined(k);
    RegLock l;
    ensure_loaded();
    Key *to = nullptr;
    if (n) {
        Key *saved = overrides[v - 0x80000000u];
        overrides[v - 0x80000000u] = nullptr;   /* the new key may be given relative to the overridden one */
        to = key_of(n);
        overrides[v - 0x80000000u] = saved;
        if (!to) return ERROR_INVALID_HANDLE;
    }
    Key *old = overrides[v - 0x80000000u];
    key_ref(to);
    overrides[v - 0x80000000u] = to;
    key_unref_deferred(old);
    __atomic_add_fetch(&reg_local_gen, 1, __ATOMIC_RELEASE);   /* other keys behind the same names */
    return ERROR_SUCCESS;
}
static WINAPI TT_NOSP LONG tt_RegOverridePredefKey(HANDLE k, HANDLE n)
{
    ULONG_PTR v = (ULONG_PTR)predefined(k);
    if (v < 0x80000000u || v > 0x80000005u || v == 0x80000004u /* HKEY_PERFORMANCE_DATA */) return ERROR_INVALID_HANDLE;
    return reg_override_predef_key_ms(k, n);
}
static WINAPI TT_NOSP LONG tt_RegDisablePredefinedCache(void) { TT_REG_CALL; return ERROR_SUCCESS; }

/* Flattened ms_abi RB-tree lookup: inlines _M_find_tr + U16Less with 0 SysV calls / 0 XMM6-15 spills */
static WINAPI TT_NOSP __attribute__((noinline, flatten)) const Value *find_value_ms(const TrackedMap<Value> &m, std::u16string_view sv)
{
    auto it = m.find(sv);
    return it == m.end() ? nullptr : &it->second;
}
/* Zero-XMM end-to-end read fast path for RegQueryValueExW / RegQueryValueExA (ASCII value name <= 128 chars,
 * non-performance key, current hive gen, non-CR/non-raw_len key, non-string for A). Returns true when handled. */
static WINAPI TT_NOSP __attribute__((noinline)) bool reg_query_value_fast(bool ansi, HANDLE k, const char16_t *lbuf, size_t len, DWORD *t, BYTE *d, DWORD *l, LONG *out_r)
{
    int prev_depth = tt_reg_depth++;
    if (prev_depth == 0) tt_reg_app = !tt_reg_sys;
    uint32_t stripe = reg.lock.rdlock();
    auto unlock_and_pop = [&]() __attribute__((always_inline)) {
        reg.lock.rdunlock(stripe);
        if (__builtin_expect(__atomic_load_n(&pending_app_n, __ATOMIC_ACQUIRE), 0))
            drain_app_unloads(true);
        tt_reg_depth = prev_depth;
    };
    if (__builtin_expect(reg_needs_write_refresh(), 0)) { unlock_and_pop(); return false; }
    auto none = [&](LONG e) __attribute__((always_inline)) {
        if (!ansi) put_u32(t, 0);
        if (!d) put_u32(l, 0);
        return e;
    };
    Key *key = nullptr;
    LONG err = 0;
    if (is_predefined(k)) {
        HANDLE ph = predefined(k);
        if (app_checks() || ph == HKEY_CLASSES_ROOT || ph == HKEY_CURRENT_CONFIG) { unlock_and_pop(); return false; }
        ULONG_PTR v = (ULONG_PTR)ph;
        if (v >= 0x80000000u && v <= 0x80000005u && overrides[v - 0x80000000u] && !overrides[v - 0x80000000u]->deleted)
            key = overrides[v - 0x80000000u];
        else if (ph == HKEY_LOCAL_MACHINE) key = &reg.machine;
        else if (ph == HKEY_CURRENT_USER) key = reg.current_user;
        else if (ph == HKEY_USERS) key = &reg.users;
        if (!key || key->raw_len || (key->parent && !reg.classes_builtin_loaded && tt_reg_app && !reg.no_seed && key->hive == 0)) {
            unlock_and_pop();
            return false;
        }
    } else {
        DWORD a = 0;
        tt_object *o = tt_handle_get_ms(k, TT_OBJ_KEY, &a);
        if (!o) {
            err = k ? none(ERROR_INVALID_HANDLE) : ERROR_INVALID_HANDLE;
        } else if ((a & KEY_TRACKED) && (a & KEY_QUERY) != KEY_QUERY) {
            reg_oref_drop(o);
            err = none(ERROR_ACCESS_DENIED);
        } else if (o->u.key.pend || o->u.key.cr) {
            reg_oref_drop(o);
            unlock_and_pop();
            return false;
        } else {
            key = (Key *)o->u.key.node;
            reg_oref_drop(o);
            if (!key || key->deleted) {
                key = nullptr;
                err = none(ERROR_KEY_DELETED);
            } else if (key == &top_key) {
                key = nullptr;
                err = none(ERROR_ACCESS_DENIED);
            } else if (key->raw_len || (!reg.classes_builtin_loaded && tt_reg_app && !reg.no_seed && key->hive == 0)) {
                unlock_and_pop();
                return false;
            }
        }
    }
    if (key) {
        const Value *found = find_value_ms(key->values, std::u16string_view(lbuf, len));
        if (!found) {
            err = none(ERROR_FILE_NOT_FOUND);
        } else {
            const Value &v = *found;
            if (ansi && is_string_type(v.type)) {
                if (!copy_out_ansi_ascii(v.data, v.type, t, d, l, &err)) { unlock_and_pop(); return false; }
            } else {
                err = copy_out(v.data, v.type, t, d, l, ansi);
            }
        }
    }
    unlock_and_pop();
    *out_r = err;
    return true;
}
static WINAPI __attribute__((noinline)) LONG reg_query_value_ex_w_ms(HANDLE k, LPCWSTR n, DWORD *t, BYTE *d, DWORD *l, const void *ra)
{
    Str sn(n); if (sn.err) return sn.err; TT_REG_CALL;
    LONG r = query_value(k, sn.s, t, d, l, false);
    if (__builtin_expect(tt_debug && r != ERROR_SUCCESS && r != ERROR_MORE_DATA, 0))
        diag_reg_fail_w("reg-val", sn.s, r, ra);
    return r;
}
/* noipa on what asks for its caller behind an early return: a split function is told an address of Titania (audit_guardrails.py, check 47) */
static WINAPI TT_NOSP __attribute__((noipa)) LONG tt_RegQueryValueExW(HANDLE k, LPCWSTR n, DWORD *res, DWORD *t, BYTE *d, DWORD *l)
{
    if (res) return ERROR_INVALID_PARAMETER;
    if (__builtin_expect(!is_performance(k), 1)) {
        char16_t lbuf[129];
        size_t len = 0;
        bool fast = true;
        if (n) {
            for (;; len++) {
                if (len == 128) { fast = false; break; }
                uint16_t c = 0;
                if (!tt_peek_u16(n + len, &c)) return ERROR_NOACCESS;
                if (!c) break;
                if (c >= 0x80u) { fast = false; break; }
                lbuf[len] = (char16_t)((unsigned)(c - u'A') < 26u ? c + 32 : c);
            }
        }
        lbuf[len] = 0;
        LONG r = 0;
        if (__builtin_expect(fast && reg_query_value_fast(false, k, lbuf, len, t, d, l, &r), 1)) {
            if (__builtin_expect(tt_debug && r != ERROR_SUCCESS && r != ERROR_MORE_DATA, 0))
                diag_reg_fail_w("reg-val", n ? lbuf : nullptr, r, __builtin_return_address(0));
            return r;
        }
    }
    return reg_query_value_ex_w_ms(k, n, t, d, l, __builtin_return_address(0));
}
static WINAPI __attribute__((noinline)) LONG reg_query_value_ex_a_ms(HANDLE k, LPCSTR n, DWORD *t, BYTE *d, DWORD *l, const void *ra)
{
    StrA sn(n); if (sn.err) return sn.err; TT_REG_CALL;
    LONG r = query_value(k, sn.s, t, d, l, true);
    if (__builtin_expect(tt_debug && r != ERROR_SUCCESS && r != ERROR_MORE_DATA, 0))
        diag_reg_fail_w("reg-val", sn.s, r, ra);
    return r;
}
static WINAPI TT_NOSP __attribute__((noipa)) LONG tt_RegQueryValueExA(HANDLE k, LPCSTR n, DWORD *res, DWORD *t, BYTE *d, DWORD *l)
{
    if (res) return ERROR_INVALID_PARAMETER;
    if (__builtin_expect(!is_performance(k), 1)) {
        char16_t lbuf[129];
        size_t len = 0;
        bool fast = true;
        if (n) {
            for (;; len++) {
                if (len == 128) { fast = false; break; }
                uint8_t c = 0;
                if (!tt_peek_u8(n + len, &c)) return ERROR_NOACCESS;
                if (!c) break;
                if (c >= 0x80u) { fast = false; break; }
                lbuf[len] = (char16_t)((unsigned)(c - 'A') < 26u ? c + 32 : c);
            }
        }
        lbuf[len] = 0;
        LONG r = 0;
        if (fast && reg_query_value_fast(true, k, lbuf, len, t, d, l, &r)) {
            if (__builtin_expect(tt_debug && r != ERROR_SUCCESS && r != ERROR_MORE_DATA, 0))
                diag_reg_fail_w("reg-val", n ? lbuf : nullptr, r, __builtin_return_address(0));
            return r;
        }
    }
    return reg_query_value_ex_a_ms(k, n, t, d, l, __builtin_return_address(0));
}
static LONG query_default_value(HANDLE k, const char16_t *sub, void *d, LONG *l, bool ansi)
{
    DWORD n = l ? (DWORD)*l : 0;
    LONG r = get_value(k, sub, nullptr, 0x2, nullptr, d, l ? &n : nullptr, ansi, false);
    if (r == ERROR_FILE_NOT_FOUND) {
        /* RegQueryValue returns empty string "" when the key exists but has no default value (Windows) */
        HANDLE opened = nullptr;
        LONG check = (sub && *sub) ? open_key(k, sub, false, &opened, nullptr, false, KEY_QUERY) : ERROR_SUCCESS;
        if (opened) {
            if (tt::Ref ko = tt::handle(opened, TT_OBJ_KEY)) tt_handle_close_if(opened, ko.get());
        }
        if (!check && (!sub || !*sub)) {
            RegLock lk;
            if (!key_of(k)) check = no_key();
        }
        if (!check) {
            DWORD unit = ansi ? 1 : 2;
            if (d && (!l || n >= unit)) {
                if (!mem_out(d, unit)) return ERROR_NOACCESS;
                memset(d, 0, unit);
            }
            if (l) *l = (LONG)unit;
            return ERROR_SUCCESS;
        }
    }
    if (l) *l = (LONG)n;
    return r;
}
static WINAPI __attribute__((noinline)) LONG reg_query_value_w_ms(HANDLE k, LPCWSTR sub, LPWSTR d, LONG *l)
{ Str ssub(sub); if (ssub.err) return ssub.err; TT_REG_CALL_ARGS(out_ok(l)); return query_default_value(k, ssub.s, d, l, false); }
static WINAPI TT_NOSP LONG tt_RegQueryValueW(HANDLE k, LPCWSTR sub, LPWSTR d, LONG *l)
{ return reg_query_value_w_ms(k, sub, d, l); }
static WINAPI __attribute__((noinline)) LONG reg_query_value_a_ms(HANDLE k, LPCSTR sub, LPSTR d, LONG *l)
{ StrA ssub(sub); if (ssub.err) return ssub.err; TT_REG_CALL_ARGS(out_ok(l)); return query_default_value(k, ssub.s, d, l, true); }
static WINAPI TT_NOSP LONG tt_RegQueryValueA(HANDLE k, LPCSTR sub, LPSTR d, LONG *l)
{ return reg_query_value_a_ms(k, sub, d, l); }
static WINAPI __attribute__((noinline)) LONG reg_get_value_w_ms(HANDLE k, LPCWSTR sub, LPCWSTR v, DWORD f, DWORD *t, void *d, DWORD *l)
{ Str ssub(sub); Str sv(v); if (ssub.err) return ssub.err; if (sv.err) return sv.err; TT_REG_CALL_ARGS(out_ok(t) && out_ok(l)); return get_value(k, ssub.s, sv.s, f, t, d, l, false); }
static WINAPI TT_NOSP LONG tt_RegGetValueW(HANDLE k, LPCWSTR sub, LPCWSTR v, DWORD f, DWORD *t, void *d, DWORD *l)
{ return reg_get_value_w_ms(k, sub, v, f, t, d, l); }
static WINAPI __attribute__((noinline)) LONG reg_get_value_a_ms(HANDLE k, LPCSTR sub, LPCSTR v, DWORD f, DWORD *t, void *d, DWORD *l)
{ StrA ssub(sub), sv(v); if (ssub.err) return ssub.err; if (sv.err) return sv.err; TT_REG_CALL_ARGS(out_ok(t) && out_ok(l)); return get_value(k, ssub.s, sv.s, f, t, d, l, true); }
static WINAPI TT_NOSP LONG tt_RegGetValueA(HANDLE k, LPCSTR sub, LPCSTR v, DWORD f, DWORD *t, void *d, DWORD *l)
{ return reg_get_value_a_ms(k, sub, v, f, t, d, l); }
LONG tt_reg_set_value_raw(HANDLE k, const WCHAR *name, DWORD type, const void *data, DWORD len)   /* NtSetValueKey */
{
    TT_REG_CALL;
    return set_value(k, (const char16_t *)name, type, (const BYTE *)data, len, false);
}
static WINAPI __attribute__((noinline)) LONG reg_set_value_ex_w_ms(HANDLE k, LPCWSTR n, DWORD t, const BYTE *d, DWORD l)
{ Str sn(n); if (sn.err) return sn.err; TT_REG_CALL; return set_value_sz(k, sn.s, t, d, l, false); }
static WINAPI TT_NOSP __attribute__((noipa)) LONG tt_RegSetValueExW(HANDLE k, LPCWSTR n, DWORD r, DWORD t, const BYTE *d, DWORD l)
{ if (r) return ERROR_INVALID_PARAMETER; return reg_set_value_ex_w_ms(k, n, t, d, l); }
static WINAPI __attribute__((noinline)) LONG reg_set_value_ex_a_ms(HANDLE k, LPCSTR n, DWORD t, const BYTE *d, DWORD l)
{ StrA sn(n); if (sn.err) return sn.err; TT_REG_CALL; return set_value_sz(k, sn.s, t, d, l, true); }
static WINAPI TT_NOSP __attribute__((noipa)) LONG tt_RegSetValueExA(HANDLE k, LPCSTR n, DWORD r, DWORD t, const BYTE *d, DWORD l)
{ if (r) return ERROR_INVALID_PARAMETER; return reg_set_value_ex_a_ms(k, n, t, d, l); }
/* RegSetValue: the default value of a subkey (created if needed), REG_SZ only; the length is the string's */
static WINAPI __attribute__((noinline)) LONG reg_set_value_w_ms(HANDLE k, LPCWSTR sub, DWORD t, LPCWSTR d)
{
    Str ssub(sub), sd(d); if (ssub.err) return ssub.err; if (sd.err) return sd.err; TT_REG_CALL;
    if (t != REG_SZ || !d) return ERROR_INVALID_PARAMETER;
    HANDLE h; LONG r = open_key(k, ssub.s, true, &h, nullptr, false, KEY_SET); if (r) return r;
    tt::Ref ko = tt::handle(h, TT_OBJ_KEY);
    r = set_value(h, nullptr, t, (const BYTE *)sd.s, (DWORD)(tt_wcslen((LPCWSTR)sd.s) + 1) * 2, false);
    if (ko) tt_handle_close_if(h, ko.get());
    return r;
}
static WINAPI TT_NOSP LONG tt_RegSetValueW(HANDLE k, LPCWSTR sub, DWORD t, LPCWSTR d, DWORD l)
{ (void)l; return reg_set_value_w_ms(k, sub, t, d); }
static WINAPI __attribute__((noinline)) LONG reg_set_value_a_ms(HANDLE k, LPCSTR sub, DWORD t, LPCSTR d)
{
    TT_REG_CALL_ARGS(str_ok(sub) && str_ok(d));
    if (t != REG_SZ || !d) return ERROR_INVALID_PARAMETER;
    size_t dl = 0;
    if (!tt_safe_cstrnlen(d, 0x1000000, &dl)) return ERROR_NOACCESS;
    u16 s = from_a(sub);
    HANDLE h; LONG r = open_key(k, sub ? s.c_str() : nullptr, true, &h, nullptr, false, KEY_SET); if (r) return r;
    tt::Ref ko = tt::handle(h, TT_OBJ_KEY);
    r = set_value(h, nullptr, t, (const BYTE *)d, (DWORD)dl + 1, true);
    if (ko) tt_handle_close_if(h, ko.get());
    return r;
}
static WINAPI TT_NOSP LONG tt_RegSetValueA(HANDLE k, LPCSTR sub, DWORD t, LPCSTR d, DWORD l)
{ (void)l; return reg_set_value_a_ms(k, sub, t, d); }
static WINAPI __attribute__((noinline)) LONG reg_set_key_value_w_ms(HANDLE k, LPCWSTR sub, LPCWSTR n, DWORD t, const void *d, DWORD l)
{
    Str ssub(sub); Str sn(n); if (ssub.err) return ssub.err; if (sn.err) return sn.err; TT_REG_CALL;
    HANDLE h = k; tt::Ref ko;
    if (sub && *sub) { LONG r = open_key(k, ssub.s, true, &h, nullptr, false, KEY_SET); if (r) return r; ko = tt::handle(h, TT_OBJ_KEY); }
    LONG r = set_value_sz(h, sn.s, t, (const BYTE *)d, l, false);
    if (ko) tt_handle_close_if(h, ko.get());
    return r;
}
static WINAPI TT_NOSP LONG tt_RegSetKeyValueW(HANDLE k, LPCWSTR sub, LPCWSTR n, DWORD t, const void *d, DWORD l)
{ return reg_set_key_value_w_ms(k, sub, n, t, d, l); }
static WINAPI __attribute__((noinline)) LONG reg_delete_value_w_ms(HANDLE k, LPCWSTR n)
{
    Str sn(n); if (sn.err) return sn.err; TT_REG_CALL;
    RegLock l;
    Cr cr;
    DWORD h_acc = 0;
    Key *key = key_of(k, nullptr, &cr, false, KEY_SET, &h_acc); if (!key) return no_key();
    if (LONG e = need(k, key, h_acc, KEY_SET)) return e;
    std::optional<Txn> tm;
    if (cr.on && key->hive == 1) { tm.emplace(0); cr_recheck(cr, 0); }
    Txn t(key->hive);
    if (key->deleted) return ERROR_KEY_DELETED;
    ensure_values(key);
    if (tm && cr.mach) ensure_values(cr.mach);
    Value gone; gone.name = sn.s ? name_of(sn.s) : u16();
    const u16 ln = lower(gone.name);
    /* HKEY_CLASSES_ROOT: the machine's value when the user has none of that name (Win11 26100, q1440.hkcr.*_m0.both) */
    if (tm && cr.mach && !key->values.count(ln) && cr.mach->values.count(ln)) { key = cr.mach; if (LONG e = need_key(key, KEY_SET)) return e; }
    if (!key->values.count(ln)) return ERROR_FILE_NOT_FOUND;
    const bool was_builtin = key->builtin;
    if (was_builtin) materialize_builtin(key);
    std::optional<Value> old = key->values.take(ln);
    if (!old) return ERROR_FILE_NOT_FOUND;
    uint64_t was = key->write_time;
    record(OP_DELVAL, key, &gone);
    if (off_t &big = reg.hv[key->hive].big; 3 * (off_t)old->data.size() >= big / 2) big = 0;   /* the log holds nothing large any more */
    touch(key);
    if (LONG e = (key->hive == 0 && tm ? *tm : t).commit()) {
        key->values.put_back(ln, std::move(old)); key->write_time = was;
        if (was_builtin) undo_from_files(key);
        return e;
    }
    notify(key, NOTIFY_LAST_SET); return ERROR_SUCCESS;
}
static WINAPI TT_NOSP LONG tt_RegDeleteValueW(HANDLE k, LPCWSTR n) { return reg_delete_value_w_ms(k, n); }
static WINAPI __attribute__((noinline)) LONG reg_delete_value_a_ms(HANDLE k, LPCSTR n) { StrA sn(n); if (sn.err) return sn.err; TT_REG_CALL; return reg_delete_value_w_ms(k, (LPCWSTR)sn.s); }
static WINAPI TT_NOSP LONG tt_RegDeleteValueA(HANDLE k, LPCSTR n) { return reg_delete_value_a_ms(k, n); }
static WINAPI __attribute__((noinline)) LONG reg_set_key_value_a_ms(HANDLE k, LPCSTR sub, LPCSTR n, DWORD t, const void *d, DWORD l)
{
    StrA ssub(sub), sn(n); if (ssub.err) return ssub.err; if (sn.err) return sn.err; TT_REG_CALL;
    HANDLE h = k; tt::Ref ko;
    if (ssub.s && *ssub.s) { LONG r = open_key(k, ssub.s, true, &h, nullptr, false, KEY_SET); if (r) return r; ko = tt::handle(h, TT_OBJ_KEY); }
    LONG r = set_value_sz(h, sn.s, t, (const BYTE *)d, l, true);
    if (ko) tt_handle_close_if(h, ko.get());
    return r;
}
static WINAPI TT_NOSP LONG tt_RegSetKeyValueA(HANDLE k, LPCSTR sub, LPCSTR n, DWORD t, const void *d, DWORD l)
{ return reg_set_key_value_a_ms(k, sub, n, t, d, l); }
static WINAPI __attribute__((noinline)) LONG reg_delete_key_value_w_ms(HANDLE k, LPCWSTR sub, LPCWSTR n)
{ Str ssub(sub), sn(n); if (ssub.err) return ssub.err; if (sn.err) return sn.err; TT_REG_CALL; HANDLE h; LONG r = open_key(k, ssub.s, false, &h, nullptr, false, KEY_SET); if (r) return r; tt::Ref ko = tt::handle(h, TT_OBJ_KEY); r = reg_delete_value_w_ms(h, n); if (ko) tt_handle_close_if(h, ko.get()); return r; }
static WINAPI TT_NOSP LONG tt_RegDeleteKeyValueW(HANDLE k, LPCWSTR sub, LPCWSTR n) { return reg_delete_key_value_w_ms(k, sub, n); }
static WINAPI __attribute__((noinline)) LONG reg_delete_key_value_a_ms(HANDLE k, LPCSTR sub, LPCSTR n) { StrA ssub(sub), sn(n); if (ssub.err) return ssub.err; if (sn.err) return sn.err; TT_REG_CALL; return reg_delete_key_value_w_ms(k, (LPCWSTR)ssub.s, (LPCWSTR)sn.s); }
static WINAPI TT_NOSP LONG tt_RegDeleteKeyValueA(HANDLE k, LPCSTR sub, LPCSTR n) { return reg_delete_key_value_a_ms(k, sub, n); }
static WINAPI __attribute__((noinline)) LONG reg_delete_key_w_ms(HANDLE k, LPCWSTR sub, bool tree, DWORD sam) { Str ssub(sub); if (ssub.err) return ssub.err; TT_REG_CALL; return delete_key(k, ssub.s, tree, sam); }
static WINAPI __attribute__((noinline)) LONG reg_delete_key_a_ms(HANDLE k, LPCSTR sub, bool tree, DWORD sam) { StrA ssub(sub); if (ssub.err) return ssub.err; TT_REG_CALL; return delete_key(k, ssub.s, tree, sam); }
static WINAPI TT_NOSP LONG tt_RegDeleteKeyW(HANDLE k, LPCWSTR sub) { if (!sub) return ERROR_INVALID_PARAMETER; return reg_delete_key_w_ms(k, sub, false, 0); }
static WINAPI TT_NOSP LONG tt_RegDeleteKeyA(HANDLE k, LPCSTR sub) { if (!sub) return ERROR_INVALID_PARAMETER; return reg_delete_key_a_ms(k, sub, false, 0); }
static WINAPI TT_NOSP __attribute__((noipa)) LONG tt_RegDeleteKeyExW(HANDLE k, LPCWSTR sub, DWORD sam, DWORD r) { if (r || !sub) return ERROR_INVALID_PARAMETER; return reg_delete_key_w_ms(k, sub, false, sam); }
static WINAPI TT_NOSP __attribute__((noipa)) LONG tt_RegDeleteKeyExA(HANDLE k, LPCSTR sub, DWORD sam, DWORD r) { if (r || !sub) return ERROR_INVALID_PARAMETER; return reg_delete_key_a_ms(k, sub, false, sam); }
static WINAPI TT_NOSP LONG tt_RegDeleteTreeW(HANDLE k, LPCWSTR sub) { return reg_delete_key_w_ms(k, sub, true, 0); }
static WINAPI TT_NOSP LONG tt_RegDeleteTreeA(HANDLE k, LPCSTR sub) { return reg_delete_key_a_ms(k, sub, true, 0); }

static WINAPI TT_NOSP LONG tt_RegEnumKeyExW(HANDLE k, DWORD i, LPWSTR n, DWORD *nl, DWORD *r, LPWSTR c, DWORD *cl, void *ft)
{ if (r) return ERROR_INVALID_PARAMETER; TT_REG_CALL_ARGS(out_ok(nl) && out_ok(cl) && out_ok((uint64_t *)ft)); return enum_key(k, i, (char16_t *)n, nl, (uint64_t *)ft, false, nullptr, c, cl); }
static WINAPI TT_NOSP LONG tt_RegEnumKeyExA(HANDLE k, DWORD i, LPSTR n, DWORD *nl, DWORD *r, LPSTR c, DWORD *cl, void *ft)
{ if (r) return ERROR_INVALID_PARAMETER; TT_REG_CALL_ARGS(out_ok(nl) && out_ok(cl) && out_ok((uint64_t *)ft)); return enum_key(k, i, nullptr, nl, (uint64_t *)ft, true, n, c, cl); }
static WINAPI TT_NOSP LONG tt_RegEnumKeyW(HANDLE k, DWORD i, LPWSTR n, DWORD l) { TT_REG_CALL; DWORD nl = l; return enum_key(k, i, (char16_t *)n, &nl, nullptr, false, nullptr); }
static WINAPI TT_NOSP LONG tt_RegEnumKeyA(HANDLE k, DWORD i, LPSTR n, DWORD l) { TT_REG_CALL; DWORD nl = l; return enum_key(k, i, nullptr, &nl, nullptr, true, n); }
static WINAPI TT_NOSP LONG tt_RegEnumValueW(HANDLE k, DWORD i, LPWSTR n, DWORD *nl, DWORD *r, DWORD *t, BYTE *d, DWORD *dl)
{ if (r) return ERROR_INVALID_PARAMETER; TT_REG_CALL_ARGS(out_ok(nl) && out_ok(t) && out_ok(dl)); return enum_value(k, i, (char16_t *)n, nullptr, nl, t, d, dl, false); }
static WINAPI TT_NOSP LONG tt_RegEnumValueA(HANDLE k, DWORD i, LPSTR n, DWORD *nl, DWORD *r, DWORD *t, BYTE *d, DWORD *dl)
{ if (r) return ERROR_INVALID_PARAMETER; TT_REG_CALL_ARGS(out_ok(nl) && out_ok(t) && out_ok(dl)); return enum_value(k, i, nullptr, n, nl, t, d, dl, true); }

/* RegQueryInfoKey: gathered with the lock held, handed out without it */
static WINAPI __attribute__((noinline)) LONG query_info_key(HANDLE k, void *cls, DWORD *cl, DWORD *nsub, DWORD *maxsub, DWORD *maxcls, DWORD *nval, DWORD *maxvn, DWORD *maxvd, DWORD *sd, void *ft, bool ansi)
{
    DWORD *const outs[] = { cl, nsub, maxsub, maxcls, nval, maxvn, maxvd, sd };
    for (DWORD *p : outs) if (!out_ok(p)) return ERROR_NOACCESS;
    if (!out_ok((uint64_t *)ft)) return ERROR_NOACCESS;
    if (cls && !cl) return ERROR_INVALID_PARAMETER;
    put_u32(sd, 0);   /* 0 also when the call fails (Win11: a handle without KEY_QUERY_VALUE) */
    u16 name;
    DWORD ms = 0, mc = 0, mvn = 0, mvd = 0, sd_len = 0, sd_err = 0;
    size_t nk = 0, nv = 0;
    uint64_t time = 0;
    if (is_performance(k)) { nv = 2; mvn = 6; }   /* Global, Costly (enum_value); programs size the name buffer by it */
    else {
        extern std::vector<BYTE> tt_key_sd(HANDLE k, DWORD what, DWORD *err);   /* security_objects.cpp */
        if (sd) sd_len = (DWORD)tt_key_sd(k, 7, &sd_err).size();
        RegRdLock l;
        Cr cr;
        DWORD h_acc = 0;
        Key *key = key_of_ro(l, k, nullptr, &cr, true, KEY_QUERY, &h_acc); if (!key) return no_key();
        if (LONG e = need(k, key, h_acc, KEY_QUERY)) return e;
        name = key->cls;
        time = key->write_time;
        Key *other = cr.on && cr.mach && cr.mach != key ? cr.mach : nullptr;   /* HKCR: the union of both halves */
        for (Key *h : { key, other }) {
            if (!h) continue;
            ms = std::max(ms, (DWORD)h->children.hw_name); mc = std::max(mc, (DWORD)h->children.hw_more);
            mvn = std::max(mvn, (DWORD)h->values.hw_name); mvd = std::max(mvd, (DWORD)h->values.hw_more);
            for (auto &c : h->children) { ms = std::max(ms, (DWORD)c.second->name.size()); mc = std::max(mc, (DWORD)c.second->cls.size()); }
            for (auto &v : h->values) { mvn = std::max(mvn, (DWORD)v.second.name.size()); mvd = std::max(mvd, (DWORD)v.second.data.size()); }
        }
        nk = key->children.size(); nv = key->values.size();
        if (other) { merged_at(key->children, &other->children, SIZE_MAX, &nk); merged_at(key->values, &other->values, SIZE_MAX, &nv); }
    }
    std::string a = ansi ? ansi_of(name) : std::string();
    size_t n = ansi ? a.size() : name.size(), unit = ansi ? 1 : 2, room = cls ? *cl : 0;
    /* a class that does not fit: W fails without touching the buffer, A cuts it off; a buffer of size 0 is no buffer (Windows) */
    /* W: a class that fits but for its NUL is ERROR_INSUFFICIENT_BUFFER, a longer one ERROR_MORE_DATA (Win11 26100) */
    LONG r = !room || n < room ? ERROR_SUCCESS : !ansi && n == room ? ERROR_INSUFFICIENT_BUFFER : ERROR_MORE_DATA;
    if (cls && !room) n = 0;
    else if (cls && (!r || ansi)) {
        if (r) n = room - 1;
        if (!mem_out(cls, (n + 1) * unit)) return ERROR_NOACCESS;
        memcpy(cls, ansi ? (const void *)a.c_str() : name.c_str(), n * unit);
        memset((char *)cls + n * unit, 0, unit);
    } else if (cls && r == ERROR_INSUFFICIENT_BUFFER) {
        n = room - 1;
    }
    const DWORD vals[] = { (DWORD)n, (DWORD)nk, ms, mc, (DWORD)nv, mvn, mvd, sd_len };
    for (size_t i = 0; i < sizeof vals / sizeof *vals; i++) if (outs[i] && (!r || !i)) *outs[i] = vals[i];
    if (ft && !r) memcpy(ft, &time, sizeof time);
    return r;
}
static WINAPI TT_NOSP LONG tt_RegQueryInfoKeyW(HANDLE k, LPWSTR cls, DWORD *cl, DWORD *res, DWORD *nsub, DWORD *maxsub, DWORD *maxcls,
                                       DWORD *nval, DWORD *maxvn, DWORD *maxvd, DWORD *sd, void *ft)
{ TT_REG_CALL; if (res) return ERROR_INVALID_PARAMETER; return query_info_key(k, cls, cl, nsub, maxsub, maxcls, nval, maxvn, maxvd, sd, ft, false); }
static WINAPI TT_NOSP LONG tt_RegQueryInfoKeyA(HANDLE k, LPSTR cls, DWORD *cl, DWORD *res, DWORD *nsub, DWORD *maxsub, DWORD *maxcls,
                                       DWORD *nval, DWORD *maxvn, DWORD *maxvd, DWORD *sd, void *ft)
{ TT_REG_CALL; if (res) return ERROR_INVALID_PARAMETER; return query_info_key(k, cls, cl, nsub, maxsub, maxcls, nval, maxvn, maxvd, sd, ft, true); }

/* transacted registry calls (Vista+): KTM transactions are not atomic here (see ktm.cpp), so these
 * operate directly on the keys */
static WINAPI LONG tt_RegCreateKeyTransactedW(HANDLE k, LPCWSTR sub, DWORD r, LPWSTR cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp, HANDLE tx, void *ext)
{ TT_REG_CALL; (void)tx; (void)ext; return tt_RegCreateKeyExW(k, sub, r, cls, opt, sam, sa, out, disp); }
static WINAPI LONG tt_RegCreateKeyTransactedA(HANDLE k, LPCSTR sub, DWORD r, LPSTR cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp, HANDLE tx, void *ext)
{ TT_REG_CALL; (void)tx; (void)ext; return tt_RegCreateKeyExA(k, sub, r, cls, opt, sam, sa, out, disp); }
static WINAPI LONG tt_RegOpenKeyTransactedW(HANDLE k, LPCWSTR sub, DWORD opt, DWORD sam, HANDLE *out, HANDLE tx, void *ext)
{ TT_REG_CALL; (void)tx; (void)ext; return tt_RegOpenKeyExW(k, sub, opt, sam, out); }
static WINAPI LONG tt_RegOpenKeyTransactedA(HANDLE k, LPCSTR sub, DWORD opt, DWORD sam, HANDLE *out, HANDLE tx, void *ext)
{ TT_REG_CALL; (void)tx; (void)ext; return tt_RegOpenKeyExA(k, sub, opt, sam, out); }
static WINAPI LONG tt_RegDeleteKeyTransactedW(HANDLE k, LPCWSTR sub, DWORD sam, DWORD r, HANDLE tx, void *ext)
{ TT_REG_CALL; (void)tx; (void)ext; return tt_RegDeleteKeyExW(k, sub, sam, r); }
/* Changes other processes make reach this process's watchers through a native thread that sleeps on
 * the futex word in registry.gen and applies them as soon as one is logged. */
static int watcher_started;
static void *registry_watcher(void *)
{
    uint32_t *w = change_word();
    for (;;) {
        uint32_t v = __atomic_load_n(w, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&watches_n, __ATOMIC_ACQUIRE)) {
            RegLock l;
            if (__atomic_load_n(&watches_n, __ATOMIC_RELAXED)) { refresh(0); refresh(1); }
        }
        __atomic_add_fetch(w + 1, 1, __ATOMIC_ACQ_REL);   /* writers wake only when someone waits */
        syscall(SYS_futex, w, FUTEX_WAIT, v, NULL, NULL, 0);
        __atomic_sub_fetch(w + 1, 1, __ATOMIC_ACQ_REL);
    }
    return nullptr;
}
static void start_watcher()
{
    if (!reg.gen || __atomic_exchange_n(&watcher_started, 1, __ATOMIC_ACQ_REL)) return;
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);
    if (pthread_create(&t, &a, registry_watcher, nullptr)) __atomic_store_n(&watcher_started, 0, __ATOMIC_RELEASE);
    pthread_attr_destroy(&a);
}

/* the watch of a RegNotifyChangeKeyValue or NtNotifyChangeKey on k (of the calling thread; `sub`: NtNotifyChangeMultipleKeys'
 * second key). The first watch of a handle fixes what it and the later ones report; the event is reset. */
static LONG add_watch(HANDLE k, HANDLE sub, BOOL subtree, DWORD filter, tt::Ref &ev, const NotifyDone &done)
{
    tt_thread *thread = filter & 0x10000000u /* REG_NOTIFY_THREAD_AGNOSTIC */ ? nullptr : tt_current();
    tt::Ref o;   /* released after RegLock unlocks to avoid lock recursion in tt_reg_key_closed */
    RegLock l;
    Cr cr, cr2;
    Key *second = sub ? key_of(sub, nullptr, &cr2) : nullptr;
    if (sub && !second) return no_key();
    DWORD h_acc = 0;
    Key *key = key_of(k, nullptr, &cr, false, KEY_NOTIFY_, &h_acc, &o);
    if (!key) return no_key();
    if (LONG e = need(k, key, h_acc, KEY_NOTIFY_)) return e;
    {
        tt::SysvScopedLock wl(watches_lock);
        if (!tt::try_vec_grow(watches, watches.size() + 1u)) return ERROR_NO_SYSTEM_RESOURCES;
    }
    if (o) {
        if (!(o->u.key.notify & 0x80u)) {
            o->u.key.watched = true;
            o->u.key.notify = (uint8_t)((o->u.key.notify & 0x60u) | 0x80u | (filter & 0xFu) | (subtree ? 0x10u : 0u));
        }
        filter = o->u.key.notify & 0xF; subtree = o->u.key.notify & 0x10;
    }
    tt_object *watch_ev = ev ? ev.get() : (done.sync_st ? done.sync_st->own_obj : nullptr);
    if (watch_ev) tt_event_reset(watch_ev);
    if (done.io) { const ULONG_PTR pending[2] = { 0x103 /* STATUS_PENDING */, 0 }; copy_user(done.io, pending, sizeof pending); }
    if (thread) thread->reg_watches = 1;
    bool watch_oom = false;
    {
        Key *wkey2 = second ? second : cr.on && cr.mach != key ? cr.mach : nullptr;
        tt::SysvScopedLock wl(watches_lock);
        size_t next_sz = 0;
        if (!tt::checked_add(watches.size(), (size_t)1u, &next_sz) || !tt::try_vec_grow(watches, next_sz)) {
            watch_oom = true;
        } else {
            key_ref(key); key_ref(wkey2);
            tt_object *wev = ev ? ev.release() : nullptr;
            if (!wev && done.sync_st) {
                wev = done.sync_st->own_obj;
                if (wev) __atomic_add_fetch(&wev->refs, 1, __ATOMIC_ACQ_REL);
                __atomic_add_fetch(&done.sync_st->refs, 1, __ATOMIC_ACQ_REL);
            }
            watches.push_back({ key, wkey2, subtree != FALSE, filter & 0xF, wev,
                                cr.on && !second, key_births, o.get(), thread, done });
            __atomic_store_n(&watches_n, (uint32_t)watches.size(), __ATOMIC_RELEASE);
        }
    }
    if (watch_oom) {
        if (done.io) { const ULONG_PTR st[2] = { (ULONG_PTR)0xC000009Au /* STATUS_INSUFFICIENT_RESOURCES */, 0 }; copy_user(done.io, st, sizeof st); }
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    start_watcher();
    return ERROR_SUCCESS;
}
/* object_destroy (sync.cpp): a watched, mounted, app-hive, or refcounted key's last handle closed */
void tt_reg_key_closed(tt_object *o)
{
    bool need_drain = false;
    if (__atomic_load_n(&watches_n, __ATOMIC_ACQUIRE) || (o->u.key.notify & 0x60u)) {
        tt::SysvScopedLock wl(watches_lock);
        size_t out = 0;
        for (size_t i = 0; i < watches.size(); i++) {
            if (watches[i].handle == o) {
                Watch fired = watches[i];
                key_unref_wl_held(fired.key); key_unref_wl_held(fired.key2);
                fire_watch(fired, NOTIFY_CLEANUP);
            } else {
                if (out != i) watches[out] = watches[i];
                out++;
            }
        }
        watches.erase(watches.begin() + (long)out, watches.end());
        __atomic_store_n(&watches_n, (uint32_t)watches.size(), __ATOMIC_RELEASE);
        if ((o->u.key.notify & 0x40u) && o->u.key.node) {
            Key *top = (Key *)o->u.key.node;
            while (top->parent) top = top->parent;
            for (auto &a : app_refs) {
                if (a.root == top) {
                    if (a.refs > 0 && --a.refs == 0) {
                        if (tt::try_vec_grow(pending_app_unloads, pending_app_unloads.size() + 1u)) {
                            key_ref(top);
                            pending_app_unloads.push_back(top);
                            __atomic_store_n(&pending_app_n, (uint32_t)pending_app_unloads.size(), __ATOMIC_RELEASE);
                            need_drain = true;
                        }
                    }
                    break;
                }
            }
        }
        if ((o->u.key.notify & 0x20u) && o->u.key.node) {
            Key *top = (Key *)o->u.key.node;
            while (top->parent && top->parent->mounted) top = top->parent;
            for (size_t i = 0; i < mount_hrefs.size(); i++) {
                if (mount_hrefs[i].root == top) {
                    if (mount_hrefs[i].refs > 0 && --mount_hrefs[i].refs == 0) {
                        if (mount_hrefs[i].lock_fd >= 0) { while (flock(mount_hrefs[i].lock_fd, LOCK_UN) < 0 && errno == EINTR) {} close(mount_hrefs[i].lock_fd); }
                        Key *mr = mount_hrefs[i].root;
                        mount_hrefs[i] = std::move(mount_hrefs.back());
                        mount_hrefs.pop_back();
                        key_unref_wl_held(mr);
                    }
                    break;
                }
            }
        }
    }
    key_unref_deferred((Key *)o->u.key.node);
    if (o->u.key.cr) key_unref_deferred((Key *)o->u.key.mnode);
    if (need_drain) drain_app_unloads(true);
}
static bool on_thread_stack(tt_thread *t, const void *p, size_t n)   /* (before its stack is freed: thread_let_go) */
{
    if (!p || !t) return false;
    uintptr_t a = (uintptr_t)p, b = a + n;
    if (b < a) return false;
    auto in = [&](uintptr_t lo, uintptr_t hi) { return lo && hi > lo && b > lo && a < hi; };
    uintptr_t lo = 0, hi = 0;
    uint8_t *teb = __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE);
    if (teb) {
        void *v = nullptr;
        if (tt_peek_ptr(teb + TEB_DeallocationStack, &v) && v) lo = (uintptr_t)v;
        if (!lo && tt_peek_ptr(teb + TEB_StackLimit, &v)) lo = (uintptr_t)v;
        if (tt_peek_ptr(teb + TEB_StackBase, &v)) hi = (uintptr_t)v;
    }
    if (!lo) lo = (uintptr_t)__atomic_load_n(&t->stack_limit, __ATOMIC_ACQUIRE);
    if (!hi) hi = (uintptr_t)__atomic_load_n(&t->stack_base, __ATOMIC_ACQUIRE);
    if (in(lo, hi)) return true;
    if (t->owned_stack && in((uintptr_t)t->owned_stack, (uintptr_t)t->owned_stack + t->owned_stack_size)) return true;
    const tt_win_stack *ws = tt_win_stack_of(t);   /* (it may end on a fiber's) */
    return in((uintptr_t)ws->base, (uintptr_t)ws->base + ws->size);
}
/* a thread with watches of its own ends (thread_let_go): they complete with 10Bh and the event, without an APC
 * (recorded: q1440.notify.event, .apc; bug: the IO_STATUS_BLOCK stayed at 103h). An IO_STATUS_BLOCK on its stack is not written any more */
void tt_reg_thread_exit(tt_thread *t)
{
    if (__atomic_load_n(&watches_n, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock wl(watches_lock);
        size_t out = 0;
        for (size_t i = 0; i < watches.size(); i++) {
            if (watches[i].thread == t) {
                watches[i].thread = nullptr;
                watches[i].done.apc = nullptr;
                if (on_thread_stack(t, watches[i].done.io, 2 * sizeof(ULONG_PTR))) watches[i].done.io = nullptr;
                Watch fired = watches[i];
                key_unref_wl_held(fired.key); key_unref_wl_held(fired.key2);
                fire_watch(fired, NOTIFY_CLEANUP);
            } else {
                if (out != i) watches[out] = watches[i];
                out++;
            }
        }
        watches.erase(watches.begin() + (long)out, watches.end());
        __atomic_store_n(&watches_n, (uint32_t)watches.size(), __ATOMIC_RELEASE);
    }
    drain_retired_sync_watches();
}
/* RegNotifyChangeKeyValue: asynchronous calls signal the event once; synchronous ones block until a
 * change, made by this process or another one */
static WINAPI __attribute__((noinline)) LONG reg_notify_change_key_value_ms(HANDLE k, BOOL subtree, DWORD filter, HANDLE event, BOOL async)
{
    TT_REG_CALL;
    if (LONG e = reflection_key(k)) return e;
    /* filter 0 is accepted and never fires (Windows 11) */
    if (filter & ~(0xFu | 0x10000000u /* REG_NOTIFY_THREAD_AGNOSTIC */)) return ERROR_INVALID_PARAMETER;
    if (async && !event) return ERROR_INVALID_PARAMETER;
    if (!async && (filter & 0x10000000u /* REG_NOTIFY_THREAD_AGNOSTIC */)) return ERROR_INVALID_PARAMETER;
    extern NTSTATUS tt_reg_notify(HANDLE k, HANDLE sub, BOOL subtree, DWORD filter, HANDLE event, bool async, void *apc, void *ctx, void *io);
    NTSTATUS st = tt_reg_notify(k, nullptr, subtree, filter, event, async, nullptr, nullptr, nullptr);
    return (st & 0x80000000) ? (LONG)(st & 0xFFFF) : ERROR_SUCCESS;
}
static WINAPI TT_NOSP LONG tt_RegNotifyChangeKeyValue(HANDLE k, BOOL subtree, DWORD filter, HANDLE event, BOOL async)
{
    return reg_notify_change_key_value_ms(k, subtree, filter, event, async);
}
/* NtNotifyChangeKey and the above. Failures: 0xC007xxxx, a Win32 error (ntdll.cpp maps it) */
NTSTATUS tt_reg_notify(HANDLE k, HANDLE sub, BOOL subtree, DWORD filter, HANDLE event, bool async, void *apc, void *ctx, void *io)
{
    const NTSTATUS win32 = (NTSTATUS)0xC0070000;
    if (!async && (filter & 0x10000000u /* REG_NOTIFY_THREAD_AGNOSTIC */)) return win32 | ERROR_INVALID_PARAMETER;
    if (async) {
        tt::Ref ev = event ? tt::handle(event, TT_OBJ_EVENT) : tt::Ref();
        if (event && !ev) return win32 | ERROR_INVALID_HANDLE;
        /* thread agnostic (with an event only: ntdll.cpp): Windows never touches the IO_STATUS_BLOCK (q1440.notify.agnostic.event*; bug: a
         * later change was written to the stack of a thread that had ended) */
        if (filter & 0x10000000u) io = nullptr;
        NotifyDone done{ apc, ctx, io, nullptr };
        LONG e = add_watch(k, sub, subtree, filter, ev, done);
        if (e) return win32 | (NTSTATUS)e;
        return 0x103 /* STATUS_PENDING */;
    }
    /* Synchronous notify: wait on an internal event and signal the caller's event behind it.
     * Keep NoStop strictly scoped to atomic pointer transfer + wait_undo arm/disarm, with handle
     * creation/close, tt_object_release, add_watch/start_watcher, and allocation outside NoStop. */
    tt::UnwindUndo wait_undo(nullptr, sync_notify_undo, /*at_end=*/true);
    SyncWatchState *sst = nullptr;
    {
        tt::Ref sync_ev = event ? tt::handle(event, TT_OBJ_EVENT) : tt::Ref();
        if (event && !sync_ev) return win32 | ERROR_INVALID_HANDLE;
        if (sync_ev) tt_event_reset(sync_ev.get());
        typedef HANDLE (WINAPI *ce_t)(void *, BOOL, BOOL, LPCWSTR);
        HANDLE own = REG_API("kernel32", "CreateEventW", ce_t)(nullptr, TRUE, FALSE, nullptr);
        if (!own) return win32 | ERROR_NOT_ENOUGH_MEMORY;
        tt::Ref ev = tt::handle(own, TT_OBJ_EVENT);
        if (!ev) return win32 | ERROR_NOT_ENOUGH_MEMORY;
        sst = new (std::nothrow) SyncWatchState();
        if (!sst) {
            tt_handle_close_if(own, ev.get());
            return win32 | ERROR_NOT_ENOUGH_MEMORY;
        }
        {
            tt::NoSuspend ns;
            sst->own = own;
            sst->own_obj = ev.release();
            sst->sync_ev = sync_ev.release();
            wait_undo.held(sst);
        }
    }
    tt::Ref no_ev;
    NotifyDone done{ nullptr, nullptr, nullptr, sst };
    LONG add_err = add_watch(k, sub, subtree, filter, no_ev, done);
    if (add_err) {
        {
            tt::NoSuspend ns;
            wait_undo.end();
            sync_notify_undo(sst);
        }
        drain_retired_sync_watches();
        return win32 | (NTSTATUS)add_err;
    }
    NTSTATUS sync_res = NOTIFY_ENUM_DIR;
    typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
    REG_API("kernel32", "WaitForSingleObject", wfso_t)(sst->own, 0xFFFFFFFF);
    sync_res = __atomic_load_n(&sst->st, __ATOMIC_ACQUIRE);
    if (sst->sync_ev) tt_event_set(sst->sync_ev);
    {
        tt::NoSuspend ns;
        wait_undo.end();
        sync_notify_undo(sst);
    }
    drain_retired_sync_watches();
    return sync_res;
}

/* key security (security_objects.cpp tt_key_sd/tt_key_store): a key reports what was set on it, what it
 * inherits from an ancestor that has a descriptor set, and otherwise Windows' defaults (see "access checks"); the
 * descriptor is stored in the hive. RegSetKeySecurity stores it as given (no inheritance processing, as
 * NtSetSecurityObject); both need the handle's READ_CONTROL / WRITE_DAC / WRITE_OWNER. */
static WINAPI __attribute__((noinline)) LONG reg_get_key_security_ms(HANDLE k, DWORD what, void *sd, DWORD *len)
{
    TT_REG_CALL_ARGS(out_ok(len));
    if (!len) return ERROR_INVALID_PARAMETER;   /* NOACCESS on Windows (the pointer is probed) */
    extern std::vector<BYTE> tt_key_sd(HANDLE k, DWORD what, DWORD *err);   /* security.cpp */
    if ((what & 8) && !tt_privilege_enabled(8)) return 1314 /* ERROR_PRIVILEGE_NOT_HELD */;
    DWORD err = 0;
    std::vector<BYTE> d = tt_key_sd(k, what & 0x1F, &err);
    if (err) return (LONG)err;
    DWORD need = (DWORD)d.size();
    if (!sd || *len < need) { *len = need; return ERROR_INSUFFICIENT_BUFFER; }
    if (!mem_out(sd, need)) return ERROR_NOACCESS;
    memcpy(sd, d.data(), need);
    *len = need;
    return ERROR_SUCCESS;
}
static WINAPI TT_NOSP LONG tt_RegGetKeySecurity(HANDLE k, DWORD what, void *sd, DWORD *len)
{ return reg_get_key_security_ms(k, what, sd, len); }
static WINAPI __attribute__((noinline)) LONG reg_set_key_security_ms(HANDLE k, DWORD what, void *sd)
{
    TT_REG_CALL;
    extern DWORD tt_key_store(HANDLE k, DWORD what, const void *sd, bool autoinh);   /* security.cpp */
    const DWORD e = tt_key_store(k, what, sd, false);
    /* unreadable, or a bad revision, ACL or SID: all the same here (sweep165, q1440.regset.*) */
    return e == 998 || e == 1305 || e == 1336 || e == 1337 ? ERROR_INVALID_PARAMETER : (LONG)e;
}
static WINAPI TT_NOSP LONG tt_RegSetKeySecurity(HANDLE k, DWORD what, void *sd)
{
    if (!(what & 0xF)) return ERROR_INVALID_PARAMETER;
    if (!sd) return 1338 /* ERROR_INVALID_SECURITY_DESCR */;
    return reg_set_key_security_ms(k, what, sd);
}

/* whole trees and hive files */
static WINAPI __attribute__((noinline)) LONG reg_copy_tree_w_ms(HANDLE s, LPCWSTR sub, HANDLE d) { Str ssub(sub); if (ssub.err) return ssub.err; TT_REG_CALL; return copy_tree(s, ssub.s, d); }
static WINAPI TT_NOSP LONG tt_RegCopyTreeW(HANDLE s, LPCWSTR sub, HANDLE d) { return reg_copy_tree_w_ms(s, sub, d); }
static WINAPI __attribute__((noinline)) LONG reg_copy_tree_a_ms(HANDLE s, LPCSTR sub, HANDLE d) { StrA ssub(sub); if (ssub.err) return ssub.err; TT_REG_CALL; return copy_tree(s, ssub.s, d); }
static WINAPI TT_NOSP LONG tt_RegCopyTreeA(HANDLE s, LPCSTR sub, HANDLE d) { return reg_copy_tree_a_ms(s, sub, d); }
static WINAPI __attribute__((noinline)) LONG reg_rename_key_ms(HANDLE k, LPCWSTR sub, LPCWSTR to) { Str ssub(sub), sto(to); if (ssub.err) return ssub.err; if (sto.err) return sto.err; TT_REG_CALL; LONG e = rename_key(k, ssub.s, sto.s); return e == ERROR_ALREADY_EXISTS ? ERROR_ACCESS_DENIED : e; }
static WINAPI TT_NOSP LONG tt_RegRenameKey(HANDLE k, LPCWSTR sub, LPCWSTR to) { return reg_rename_key_ms(k, sub, to); }
static WINAPI __attribute__((noinline)) LONG reg_save_key_ex_w_ms(HANDLE k, LPCWSTR file, void *sa, DWORD flags) { Str sfile(file); if (sfile.err) return sfile.err; TT_REG_CALL; return save_key(k, sfile.s, sa, flags); }
static WINAPI __attribute__((noinline)) LONG reg_save_key_ex_a_ms(HANDLE k, LPCSTR file, void *sa, DWORD flags) { StrA sfile(file); if (sfile.err) return sfile.err; TT_REG_CALL; return save_key(k, sfile.s, sa, flags); }
static WINAPI TT_NOSP LONG tt_RegSaveKeyW(HANDLE k, LPCWSTR file, void *sa) { return reg_save_key_ex_w_ms(k, file, sa, 1); }
static WINAPI TT_NOSP LONG tt_RegSaveKeyA(HANDLE k, LPCSTR file, void *sa) { return reg_save_key_ex_a_ms(k, file, sa, 1); }
/* REG_STANDARD_FORMAT 1, REG_LATEST_FORMAT 2, REG_NO_COMPRESSION 4: one format here */
static WINAPI TT_NOSP LONG tt_RegSaveKeyExW(HANDLE k, LPCWSTR file, void *sa, DWORD flags) { return reg_save_key_ex_w_ms(k, file, sa, flags); }
static WINAPI TT_NOSP LONG tt_RegSaveKeyExA(HANDLE k, LPCSTR file, void *sa, DWORD flags) { return reg_save_key_ex_a_ms(k, file, sa, flags); }
static WINAPI __attribute__((noinline)) LONG reg_restore_key_w_ms(HANDLE k, LPCWSTR file, DWORD flags) { Str sfile(file); if (sfile.err) return sfile.err; TT_REG_CALL; return restore_key(k, sfile.s, flags); }
static WINAPI TT_NOSP LONG tt_RegRestoreKeyW(HANDLE k, LPCWSTR file, DWORD flags) { return reg_restore_key_w_ms(k, file, flags); }
static WINAPI __attribute__((noinline)) LONG reg_restore_key_a_ms(HANDLE k, LPCSTR file, DWORD flags) { StrA sfile(file); if (sfile.err) return sfile.err; TT_REG_CALL; return restore_key(k, sfile.s, flags); }
static WINAPI TT_NOSP LONG tt_RegRestoreKeyA(HANDLE k, LPCSTR file, DWORD flags) { return reg_restore_key_a_ms(k, file, flags); }
static WINAPI __attribute__((noinline)) LONG reg_load_key_w_ms(HANDLE k, LPCWSTR sub, LPCWSTR file) { Str ssub(sub); Str sfile(file); if (ssub.err) return ssub.err; if (sfile.err) return sfile.err; TT_REG_CALL; return load_key(k, ssub.s, sfile.s); }
static WINAPI TT_NOSP LONG tt_RegLoadKeyW(HANDLE k, LPCWSTR sub, LPCWSTR file) { return reg_load_key_w_ms(k, sub, file); }
static WINAPI __attribute__((noinline)) LONG reg_load_key_a_ms(HANDLE k, LPCSTR sub, LPCSTR file) { StrA ssub(sub), sfile(file); if (ssub.err) return ssub.err; if (sfile.err) return sfile.err; TT_REG_CALL; return load_key(k, ssub.s, sfile.s); }
static WINAPI TT_NOSP LONG tt_RegLoadKeyA(HANDLE k, LPCSTR sub, LPCSTR file) { return reg_load_key_a_ms(k, sub, file); }
static WINAPI __attribute__((noinline)) LONG reg_unload_key_w_ms(HANDLE k, LPCWSTR sub) { Str ssub(sub); if (ssub.err) return ssub.err; TT_REG_CALL; return unload_key(k, ssub.s); }
static WINAPI TT_NOSP LONG tt_RegUnLoadKeyW(HANDLE k, LPCWSTR sub) { return reg_unload_key_w_ms(k, sub); }
static WINAPI __attribute__((noinline)) LONG reg_unload_key_a_ms(HANDLE k, LPCSTR sub) { StrA ssub(sub); if (ssub.err) return ssub.err; TT_REG_CALL; return unload_key(k, ssub.s); }
static WINAPI TT_NOSP LONG tt_RegUnLoadKeyA(HANDLE k, LPCSTR sub) { return reg_unload_key_a_ms(k, sub); }
static WINAPI __attribute__((noinline)) LONG reg_load_app_key_w_ms(LPCWSTR file, HANDLE *out, DWORD sam, DWORD opt, DWORD res) { Str sfile(file); if (sfile.err) return sfile.err; TT_REG_CALL_ARGS(out_ok(out)); HANDLE h = nullptr; tt::Ref ho; LONG r = load_app_key(sfile.s, &h, sam, opt, res, &ho); if (!tt_poke_copy(out, &h, sizeof h)) { if (!r && ho) tt_handle_close_if(h, ho.get()); return ERROR_NOACCESS; } return r; }
static WINAPI TT_NOSP LONG tt_RegLoadAppKeyW(LPCWSTR file, HANDLE *out, DWORD sam, DWORD opt, DWORD res) { if (!out) return ERROR_INVALID_PARAMETER; return reg_load_app_key_w_ms(file, out, sam, opt, res); }
static WINAPI __attribute__((noinline)) LONG reg_load_app_key_a_ms(LPCSTR file, HANDLE *out, DWORD sam, DWORD opt, DWORD res) { StrA sfile(file); if (sfile.err) return sfile.err; TT_REG_CALL_ARGS(out_ok(out)); HANDLE h = nullptr; tt::Ref ho; LONG r = load_app_key(sfile.s, &h, sam, opt, res, &ho); if (!tt_poke_copy(out, &h, sizeof h)) { if (!r && ho) tt_handle_close_if(h, ho.get()); return ERROR_NOACCESS; } return r; }
static WINAPI TT_NOSP LONG tt_RegLoadAppKeyA(LPCSTR file, HANDLE *out, DWORD sam, DWORD opt, DWORD res) { if (!out) return ERROR_INVALID_PARAMETER; return reg_load_app_key_a_ms(file, out, sam, opt, res); }
static WINAPI __attribute__((noinline)) LONG reg_replace_key_w_ms(HANDLE k, LPCWSTR sub, LPCWSTR nf, LPCWSTR of) { Str ssub(sub); Str snf(nf); Str sof(of); if (ssub.err) return ssub.err; if (snf.err) return snf.err; if (sof.err) return sof.err; TT_REG_CALL; return replace_key(k, ssub.s, snf.s, sof.s); }
static WINAPI TT_NOSP LONG tt_RegReplaceKeyW(HANDLE k, LPCWSTR sub, LPCWSTR nf, LPCWSTR of) { return reg_replace_key_w_ms(k, sub, nf, of); }
static WINAPI __attribute__((noinline)) LONG reg_replace_key_a_ms(HANDLE k, LPCSTR sub, LPCSTR nf, LPCSTR of) { StrA ssub(sub), snf(nf), sof(of); if (ssub.err) return ssub.err; if (snf.err) return snf.err; if (sof.err) return sof.err; TT_REG_CALL; return replace_key(k, ssub.s, snf.s, sof.s); }
static WINAPI TT_NOSP LONG tt_RegReplaceKeyA(HANDLE k, LPCSTR sub, LPCSTR nf, LPCSTR of) { return reg_replace_key_a_ms(k, sub, nf, of); }

/* RegQueryMultipleValues: the values one after the other in the buffer; ERROR_MORE_DATA and the
 * total size when it is too small */
struct VALENTW_ { WCHAR *name; DWORD len; ULONG_PTR ptr; DWORD type; };
struct VALENTA_ { char *name; DWORD len; ULONG_PTR ptr; DWORD type; };
template <class V>
static WINAPI __attribute__((noinline)) LONG query_multiple(HANDLE h, V *list, DWORD n, BYTE *buf, DWORD *total, bool ansi)
{
    RegLock l;
    Cr cr;
    DWORD h_acc = 0;
    Key *k = key_of(h, nullptr, &cr, false, KEY_QUERY, &h_acc);
    if (!k) return no_key();
    if ((!list && n) || !total) return ERROR_INVALID_PARAMETER;
    if (LONG e = need(h, k, h_acc, KEY_QUERY)) return e;
    uint32_t max;
    if (!tt_peek_u32(total, &max) || !put_u32(total, 0)) return ERROR_NOACCESS;
    struct Item { const Value *val; std::vector<uint8_t> conv; bool converted; };
    std::vector<Item> items;
    if (n && !tt::try_vec_grow(items, n < 64 ? n : 64)) return ERROR_NOT_ENOUGH_MEMORY;
    uint64_t sum = 0;
    for (DWORD i = 0; i < n; i++) {
        V ent;
        if (!out_ok(&list[i]) || !copy_user(&ent, &list[i], sizeof ent)) return ERROR_NOACCESS;
        u16 wname;
        if (ent.name) {
            if constexpr (std::is_same_v<V, VALENTW_>) {
                Str s(ent.name);
                if (s.err) return s.err;
                size_t wl = tt_wcslen((LPCWSTR)s.s);
                if (!tt::try_str_reserve(wname, wl)) return ERROR_NOT_ENOUGH_MEMORY;
                wname.assign(s.s, wl);
            } else {
                StrA s(ent.name);
                if (s.err) return s.err;
                size_t wl = tt_wcslen((LPCWSTR)s.s);
                if (!tt::try_str_reserve(wname, wl)) return ERROR_NOT_ENOUGH_MEMORY;
                wname.assign(s.s, wl);
            }
        }
        const char16_t *name = wname.c_str();
        const Value *found = find_value(k, cr, name);
        if (!found) return ERROR_FILE_NOT_FOUND;
        Item it = { found, {}, false };
        if (ansi && is_string_type(found->type)) {
            it.conv = to_ansi(found->data);
            it.converted = true;
        }
        size_t sz = it.converted ? it.conv.size() : found->data.size();
        if (i) sum = (sum + 3u) & ~(uint64_t)3u;
        if (sum > UINT32_MAX || sz > UINT32_MAX - sum) return 534 /* ERROR_ARITHMETIC_OVERFLOW */;
        sum += sz;
        if (!put_u32(&list[i].type, found->type) || !put_u32(&list[i].len, (uint32_t)sz)) return ERROR_NOACCESS;
        if (!tt::try_vec_grow(items, items.size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
        items.push_back(std::move(it));
    }
    if (!put_u32(total, (uint32_t)sum)) return ERROR_NOACCESS;
    if (n && (!buf || sum > max)) return ERROR_MORE_DATA;
    size_t off = 0;
    for (DWORD i = 0; i < n; i++) {
        if (i) {
            size_t aligned = (off + 3u) & ~(size_t)3u;
            if (aligned > off) {
                static const uint8_t z[3] = {};
                if (!copy_user(buf + off, z, aligned - off)) return ERROR_NOACCESS;
                off = aligned;
            }
        }
        const std::vector<uint8_t> &data = items[i].converted ? items[i].conv : items[i].val->data;
        size_t sz = data.size();
        ULONG_PTR at = (ULONG_PTR)(buf + off);
        if ((sz && !copy_user(buf + off, data.data(), sz)) || !copy_user(&list[i].ptr, &at, sizeof at)) return ERROR_NOACCESS;
        off += sz;
    }
    return ERROR_SUCCESS;
}
static WINAPI TT_NOSP LONG tt_RegQueryMultipleValuesW(HANDLE k, VALENTW_ *list, DWORD n, LPWSTR buf, DWORD *total)
{ TT_REG_CALL_ARGS(out_ok(total)); return query_multiple(k, list, n, (BYTE *)buf, total, false); }
static WINAPI TT_NOSP LONG tt_RegQueryMultipleValuesA(HANDLE k, VALENTA_ *list, DWORD n, LPSTR buf, DWORD *total)
{ TT_REG_CALL_ARGS(out_ok(total)); return query_multiple(k, list, n, (BYTE *)buf, total, true); }

static WINAPI __attribute__((noinline)) LONG reg_load_mui_string_w_ms(HANDLE k, LPCWSTR value, LPWSTR buf, DWORD bytes, DWORD *needed, DWORD flags, LPCWSTR dir)
{ Str svalue(value); Str sdir(dir); if (svalue.err) return svalue.err; if (sdir.err) return sdir.err; TT_REG_CALL_ARGS(out_ok(needed)); return load_mui_string(k, svalue.s, buf, bytes, needed, flags, sdir.s); }
static WINAPI TT_NOSP LONG tt_RegLoadMUIStringW(HANDLE k, LPCWSTR value, LPWSTR buf, DWORD bytes, DWORD *needed, DWORD flags, LPCWSTR dir)
{ return reg_load_mui_string_w_ms(k, value, buf, bytes, needed, flags, dir); }
/* not supported on Windows either */
static WINAPI TT_NOSP LONG tt_RegLoadMUIStringA(HANDLE k, LPCSTR v, LPSTR b, DWORD n, DWORD *need, DWORD f, LPCSTR d)
{ TT_REG_CALL_ARGS(str_ok(v) && out_ok(need) && str_ok(d)); (void)k; (void)v; (void)b; (void)n; (void)need; (void)f; (void)d; return ERROR_CALL_NOT_IMPLEMENTED; }

static LONG reflection_key(HANDLE k);
/* the local machine only: no name, or this computer's name (with or without "\\") */
static WINAPI __attribute__((noinline)) LONG reg_connect_registry_w_ms(LPCWSTR machine, HANDLE k, HANDLE *out)
{
    Str m16(machine); if (m16.err) return m16.err; TT_REG_CALL_ARGS(out_ok(out));
    HANDLE p = predefined(k);
    if (p != HKEY_LOCAL_MACHINE && p != HKEY_USERS && p != HKEY_PERFORMANCE_DATA) return ERROR_INVALID_HANDLE;
    if (!out) return ERROR_INVALID_PARAMETER;
    if (m16.s && *m16.s) {
        const WCHAR *m = (const WCHAR *)m16.s;
        if (m[0] == '\\' && m[1] == '\\') m += 2;
        typedef BOOL (WINAPI *gcn_t)(LPWSTR, DWORD *);
        WCHAR me[64]; DWORD n = 64;
        if (!REG_API("kernel32", "GetComputerNameW", gcn_t)(me, &n)) return ERROR_BAD_NETPATH;
        size_t i = 0;
        for (; m[i] && me[i] && tt_upcase16(m[i]) == tt_upcase16(me[i]); i++) {}
        if (m[i] || me[i]) return ERROR_BAD_NETPATH;
    }
    *out = k;
    return ERROR_SUCCESS;
}
static WINAPI TT_NOSP LONG tt_RegConnectRegistryW(LPCWSTR machine, HANDLE k, HANDLE *out)
{ return reg_connect_registry_w_ms(machine, k, out); }
static WINAPI __attribute__((noinline)) LONG reg_connect_registry_a_ms(LPCSTR machine, HANDLE k, HANDLE *out) { StrA m(machine); if (m.err) return m.err; TT_REG_CALL_ARGS(out_ok(out)); return reg_connect_registry_w_ms((LPCWSTR)m.s, k, out); }
static WINAPI TT_NOSP LONG tt_RegConnectRegistryA(LPCSTR machine, HANDLE k, HANDLE *out) { return reg_connect_registry_a_ms(machine, k, out); }
/* HKCU\Software\Classes: the user's part of HKCR */
static WINAPI __attribute__((noinline)) LONG reg_open_user_classes_root_ms(HANDLE token, DWORD sam, HANDLE *out)
{
    TT_REG_CALL_ARGS(out_ok(out));
    if (token != (HANDLE)(LONG_PTR)-4 && token != (HANDLE)(LONG_PTR)-5 && token != (HANDLE)(LONG_PTR)-6) {
        tt::Ref tk = tt::handle(token, TT_OBJ_CUSTOM);
        if (!tk || tk->u.custom.kind != 'K') return ERROR_INVALID_HANDLE;
    }
    return open_key(HKEY_CURRENT_USER, u"Software\\Classes", true, out, nullptr, false, sam);
}
static WINAPI TT_NOSP LONG tt_RegOpenUserClassesRoot(HANDLE token, DWORD opt, DWORD sam, HANDLE *out)
{
    if (!token || opt) return ERROR_INVALID_PARAMETER;
    return reg_open_user_classes_root_ms(token, sam, out);
}
/* registry reflection between the 32- and 64-bit views ended with Windows 7: the views are kept apart (see
 * "WOW64 registry views"), nothing is reflected */
static LONG reflection_key(HANDLE k) { RegLock l; return key_of(k) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE; }
static WINAPI LONG tt_RegDisableReflectionKey(HANDLE k) { TT_REG_CALL; (void)k; return ERROR_SUCCESS; }
static WINAPI LONG tt_RegEnableReflectionKey(HANDLE k) { TT_REG_CALL; (void)k; return ERROR_SUCCESS; }
static WINAPI LONG tt_RegQueryReflectionKey(HANDLE k, BOOL *disabled)
{
    TT_REG_CALL_ARGS(out_ok(disabled));
    (void)k;
    if (!disabled) return ERROR_INVALID_PARAMETER;
    *disabled = TRUE;
    return ERROR_SUCCESS;
}

TT_EXPORTS("advapi32", registry_more,
    TT_X(RegCopyTreeW), TT_X(RegCopyTreeA), TT_X(RegRenameKey), TT_X(RegSaveKeyW), TT_X(RegSaveKeyA), TT_X(RegSaveKeyExW),
    TT_X(RegSaveKeyExA), TT_X(RegRestoreKeyW), TT_X(RegRestoreKeyA), TT_X(RegLoadKeyW), TT_X(RegLoadKeyA), TT_X(RegUnLoadKeyW),
    TT_X(RegUnLoadKeyA), TT_X(RegLoadAppKeyW), TT_X(RegLoadAppKeyA), TT_X(RegReplaceKeyW), TT_X(RegReplaceKeyA),
    TT_X(RegQueryMultipleValuesW), TT_X(RegQueryMultipleValuesA), TT_X(RegLoadMUIStringW), TT_X(RegLoadMUIStringA),
    TT_X(RegConnectRegistryW), TT_X(RegConnectRegistryA), TT_X(RegOpenUserClassesRoot), TT_X(RegDisableReflectionKey),
    TT_X(RegEnableReflectionKey), TT_X(RegQueryReflectionKey))

TT_EXPORTS("advapi32", registry_tx,
    TT_X(RegCreateKeyTransactedW), TT_X(RegCreateKeyTransactedA), TT_X(RegOpenKeyTransactedW), TT_X(RegOpenKeyTransactedA),
    TT_X(RegDeleteKeyTransactedW), TT_X(RegGetKeySecurity), TT_X(RegSetKeySecurity))
TT_EXPORTS("advapi32", registry, TT_X(RegNotifyChangeKeyValue),
    TT_X(RegOpenKeyExW), TT_X(RegOpenKeyExA), TT_X(RegOpenKeyW), TT_X(RegOpenKeyA), TT_X(RegCreateKeyExW), TT_X(RegCreateKeyExA),
    TT_X(RegCreateKeyW), TT_X(RegCreateKeyA), TT_X(RegCloseKey), TT_X(RegFlushKey), TT_X(RegOpenCurrentUser), TT_X(RegOverridePredefKey),
    TT_X(RegDisablePredefinedCache), TT_X(RegQueryValueExW), TT_X(RegQueryValueExA), TT_X(RegQueryValueW), TT_X(RegQueryValueA),
    TT_X(RegGetValueW), TT_X(RegGetValueA), TT_X(RegSetValueExW), TT_X(RegSetValueExA), TT_X(RegSetValueW), TT_X(RegSetValueA), TT_X(RegSetKeyValueW), TT_X(RegSetKeyValueA),
    TT_X(RegDeleteValueW), TT_X(RegDeleteValueA), TT_X(RegDeleteKeyValueW), TT_X(RegDeleteKeyValueA), TT_X(RegDeleteKeyW), TT_X(RegDeleteKeyA),
    TT_X(RegDeleteKeyExW), TT_X(RegDeleteKeyExA), TT_X(RegDeleteTreeW), TT_X(RegDeleteTreeA), TT_X(RegEnumKeyExW), TT_X(RegEnumKeyExA),
    TT_X(RegEnumKeyW), TT_X(RegEnumKeyA), TT_X(RegEnumValueW), TT_X(RegEnumValueA), TT_X(RegQueryInfoKeyW), TT_X(RegQueryInfoKeyA))
