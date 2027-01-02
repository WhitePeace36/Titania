/*
 * Atom tables: kernel32 AddAtom/FindAtom/DeleteAtom/GetAtomName and the Global* variants, ntdll's
 * Rtl*AtomTable and Nt*Atom calls, and the session tables user32 registers window messages and
 * clipboard formats in.
 *
 * Integer atoms (MAKEINTATOM(n) or the string "#n") below 0xC000 are their own value; string
 * atoms are 0xC000 and up, matched case-insensitively (Unicode uppercase), at most 255 characters,
 * reference counted (DeleteAtom returns 0 once released, the atom itself when it fails).
 *
 * Local tables (AddAtom, RtlCreateAtomTable) belong to the process. The global atom table
 * (GlobalAddAtom, NtAddAtom) and the user atom table (RegisterWindowMessage, RegisterClipboardFormat,
 * GetClipboardFormatName) belong to the session on Windows: every process gets the same value for a
 * name, and DDE passes atoms between processes. They live in shared memory here
 * (/dev/shm/titania-<uid>-atoms, like the HWND table in xwindow.cpp) so all Titania processes of
 * the user, 32- and 64-bit, see one table:
 *   - one lock word for both tables, holding the owner's pid: a process that dies while holding it
 *     (killed, crashed) does not block the others, the next one takes the lock over;
 *   - an entry is filled while its reference count is 0 and published by setting it, so a process
 *     dying in the middle of an update leaves no half-written atom;
 *   - references are counted per table, not per process, as on Windows: an atom a crashed process
 *     added stays until someone deletes it (a DDE receiver may own a reference its sender created).
 *     User-table atoms are pinned (never deleted), as on Windows.
 */
#include "titania.h"
#include "util/nested_suspend.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/unwind_undo.h"
#include "util/unflocked_mmap.h"
#include "nls.h"
bool tt_pid_alive(pid_t pid);   /* hbroker.cpp */
#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <unistd.h>
#include <new>
#include <wctype.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

typedef WORD ATOM_;
typedef LONG NTST;
#define ST_SUCCESS               ((NTST)0)
#define ST_WAS_LOCKED            ((NTST)0x40000019)
#define ST_INVALID_HANDLE        ((NTST)0xC0000008)
#define ST_INVALID_PARAMETER     ((NTST)0xC000000D)
#define ST_NO_MEMORY             ((NTST)0xC0000017)
#define ST_BUFFER_TOO_SMALL      ((NTST)0xC0000023)
#define ST_OBJECT_NAME_INVALID   ((NTST)0xC0000033)
#define ST_OBJECT_NAME_NOT_FOUND ((NTST)0xC0000034)
#define ST_INVALID_INFO_CLASS    ((NTST)0xC0000003)
#define ST_MORE_ENTRIES          ((NTST)0x00000105)   /* internal: a string atom */

#define MAXINTATOM_ 0xC000
#define GLOBAL_ATOM_FIRST 1u    /* 0xC000 is invalid; 0xC001..0xC017 are Win11's pinned global atoms */
#define USER_ATOM_FIRST 0x28u   /* the user table starts at 0xC028: 0xC001..0xC027 are the formats and classes user32 registers at boot */
#define MAX_ATOM_LEN 255
#define MAX_ATOMS 0x4000

#define TT_NOSP __attribute__((no_stack_protector))

static inline __attribute__((always_inline)) DWORD win32_error(NTST s)
{
    switch (s) {
    case ST_INVALID_HANDLE: return 6;           /* ERROR_INVALID_HANDLE */
    case ST_INVALID_PARAMETER: return 87;       /* ERROR_INVALID_PARAMETER */
    case ST_NO_MEMORY: return 8;                /* ERROR_NOT_ENOUGH_MEMORY */
    case ST_BUFFER_TOO_SMALL: return 122;       /* ERROR_INSUFFICIENT_BUFFER */
    case ST_OBJECT_NAME_INVALID: return 123;    /* ERROR_INVALID_NAME */
    case ST_OBJECT_NAME_NOT_FOUND: return 2;    /* ERROR_FILE_NOT_FOUND */
    case ST_WAS_LOCKED: return 0x2B6;           /* ERROR_WAS_LOCKED */
    case (NTST)STATUS_ACCESS_VIOLATION: return ERROR_NOACCESS;
    default: return 317;                        /* ERROR_MR_MID_NOT_FOUND */
    }
}
/* set_ntstatus: the last error from a failed status, true on success */
static inline __attribute__((always_inline)) bool ok_or_error(NTST s) { if (s) tt_set_last_error(win32_error(s)); return !s; }

/* Windows' case-insensitive atom match: the Unicode uppercase mapping (RtlUpcaseUnicodeChar),
 * independent of the process locale */
static inline __attribute__((always_inline)) WCHAR upcase(WCHAR c) { return tt_upcase16_hot(c); }
static inline bool same_name(const char16_t *a, const char16_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) if (a[i] != b[i] && upcase(a[i]) != upcase(b[i])) return false;
    return true;
}
static uint32_t name_hash(const char16_t *s, size_t n)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= upcase(s[i]); h *= 16777619u; }
    return h | 1;   /* never 0: 0 marks an unused hash slot */
}

/* ntdll's is_integral_atom: MAKEINTATOM(n) or "#digits" is an integer atom (1..0xBFFF;
 * values >= 0xC000 are rejected without 16-bit wraparound on Win11 26100), anything else up to 255 characters a string atom */
static inline NTST classify(const WCHAR *name, size_t len, ATOM_ *atom)
{
    ATOM_ a;
    if ((uintptr_t)name < 0x10000) {
        if ((a = (ATOM_)(uintptr_t)name) >= MAXINTATOM_) return ST_INVALID_PARAMETER;
    } else {
        if (!len) return ST_OBJECT_NAME_INVALID;
        if (len > MAX_ATOM_LEN) return ST_INVALID_PARAMETER;
        const WCHAR *p = name;
        if (*p++ == '#') {
            uint32_t v = 0;
            while (p < name + len && *p >= '0' && *p <= '9') {
                v = v * 10u + (uint32_t)(*p++ - '0');
                if (v >= MAXINTATOM_) v = MAXINTATOM_;
            }
            if (p > name + 1 && p == name + len) {
                if (v == 0 || v >= MAXINTATOM_) { *atom = 0; return ST_INVALID_PARAMETER; }
                *atom = (ATOM_)v;
                return ST_SUCCESS;
            }
        }
        return ST_MORE_ENTRIES;
    }
    if (!(*atom = a)) return ST_INVALID_PARAMETER;
    return ST_SUCCESS;
}

/* "#n" for an integer atom into buf (cap characters, NUL included); the length without the NUL */
static inline size_t int_name(ATOM_ a, char16_t *buf, size_t cap)
{
    char16_t tmp[8];
    size_t d = 0;
    unsigned v = a;
    do { tmp[d++] = (char16_t)('0' + (v % 10u)); v /= 10u; } while (v);
    size_t n = d + 1;
    if (cap) {
        size_t pos = 0;
        if (pos + 1 < cap) buf[pos++] = '#';
        for (size_t i = d; i-- > 0 && pos + 1 < cap; ) buf[pos++] = tmp[i];
        buf[pos] = 0;
    }
    return n;
}

/* ------------------------------------------------------------------ process-local tables (Rtl) */

namespace {
#define TABLE_SIGNATURE 0x6d6f7441u   /* 'Atom' */
struct local_entry { std::u16string name; std::u16string key; uint32_t refs; bool pinned; };
struct local_table {
    uint32_t signature = TABLE_SIGNATURE;
    uint32_t refs = 1;
    uint64_t gen = 0;
    tt::FastRwLock lock;
    std::unordered_map<std::u16string, ATOM_> by_name;   /* uppercase name -> atom */
    std::vector<local_entry> slots;                      /* atom - 0xC000; refs 0 = free */
    std::vector<uint16_t> free_slots;                    /* O(1) free-slot stack; capacity >= slots.size() */
};
struct table_ref {
    local_table *t = nullptr;
    table_ref() = default;
    explicit table_ref(local_table *p) : t(p) {}
    ~table_ref() {
        if (t && __atomic_sub_fetch(&t->refs, 1, __ATOMIC_ACQ_REL) == 0) {
            tt::kill_magic(t->signature);
            delete t;
        }
    }
    table_ref(const table_ref &) = delete;
    table_ref &operator=(const table_ref &) = delete;
    table_ref(table_ref &&o) noexcept : t(o.t) { o.t = nullptr; }
    explicit operator bool() const { return t != nullptr; }
    local_table *operator->() const { return t; }
    local_table *get() const { return t; }
};
tt::FastRwLock g_atom_tables_lock;
std::unordered_set<local_table *> g_atom_tables;
uint64_t g_atom_tables_gen = 0;
bool try_u16_copy(std::u16string &dst, const char16_t *s, size_t n) noexcept
{
    if (!tt::try_str_reserve(dst, n)) return false;
    dst.assign(s, n);
    return true;
}
bool try_upper_u16(std::u16string &dst, const char16_t *s, size_t n) noexcept
{
    if (!tt::try_str_reserve(dst, n)) return false;
    dst.assign(s, n);
    for (auto &c : dst) c = upcase(c);
    return true;
}
table_ref acquire_table(local_table *t)
{
    if (!t) return {};
    tt::ScopedFastRdLock l(g_atom_tables_lock);
    if (!g_atom_tables.count(t) || t->signature != TABLE_SIGNATURE) return {};
    __atomic_add_fetch(&t->refs, 1, __ATOMIC_RELAXED);
    return table_ref(t);
}
local_entry *local_slot(local_table *t, ATOM_ a)
{
    size_t i = (size_t)a - MAXINTATOM_;
    return a >= MAXINTATOM_ && i < t->slots.size() && t->slots[i].refs ? &t->slots[i] : nullptr;
}
}

static NTST local_add_ref(local_table *t, const WCHAR *name, size_t len, ATOM_ *atom)
{
    NTST s = classify(name, len, atom);
    if (s != ST_MORE_ENTRIES) return s;
    std::u16string orig, k, k_slot;
    if (!try_u16_copy(orig, (const char16_t *)name, len) ||
        !try_upper_u16(k, orig.data(), orig.size()) ||
        !try_u16_copy(k_slot, k.data(), k.size()))
        return ST_NO_MEMORY;
    ATOM_ out = 0;
    {
        tt::ScopedFastWrLock l(t->lock);
        auto it = t->by_name.find(k);
        if (it != t->by_name.end()) {
            local_entry &e = t->slots[it->second - MAXINTATOM_];
            if (e.refs < 0xFFFF) e.refs++; else e.pinned = true;
            out = it->second;
        } else {
            size_t i = t->slots.size();
            if (!t->free_slots.empty()) {
                if (!tt::try_hash_insert_probe(t->by_name)) return ST_NO_MEMORY;
                i = t->free_slots.back();
                t->free_slots.pop_back();
            } else {
                if (i >= MAX_ATOMS) return ST_NO_MEMORY;
                if (!tt::try_vec_grow(t->slots, i + 1) ||
                    !tt::try_vec_grow(t->free_slots, i + 1) ||
                    !tt::try_hash_insert_probe(t->by_name))
                    return ST_NO_MEMORY;
                t->slots.emplace_back();
            }
            t->slots[i] = { std::move(orig), std::move(k_slot), 1, false };
            out = (ATOM_)(MAXINTATOM_ + i);
            t->by_name.emplace(std::move(k), out);
        }
    }
    *atom = out;
    return ST_SUCCESS;
}
static WINAPI NTST local_add(local_table *t, const WCHAR *name, ATOM_ *atom)
{
    table_ref ref = acquire_table(t);
    if (!ref) return ST_INVALID_PARAMETER;
    size_t len = 0;
    if ((uintptr_t)name >= 0x10000 && !tt_safe_wcsnlen(name, MAX_ATOM_LEN + 1, &len))
        return (NTST)STATUS_ACCESS_VIOLATION;
    return local_add_ref(ref.get(), name, len, atom);
}
static NTST local_find_ref(local_table *t, const WCHAR *name, size_t len, ATOM_ *atom)
{
    NTST s = classify(name, len, atom);
    /* a name too long to add is just not there (Win11 26100: FindAtomW, 256 characters: ERROR_FILE_NOT_FOUND) */
    if (s == ST_INVALID_PARAMETER && (uintptr_t)name >= 0x10000 && len > MAX_ATOM_LEN) return ST_OBJECT_NAME_NOT_FOUND;
    if (s != ST_MORE_ENTRIES) return s;
    std::u16string k;
    if (!try_upper_u16(k, (const char16_t *)name, len)) return ST_NO_MEMORY;
    ATOM_ out = 0;
    {
        tt::ScopedFastRdLock l(t->lock);
        auto it = t->by_name.find(k);
        if (it == t->by_name.end()) return ST_OBJECT_NAME_NOT_FOUND;
        out = it->second;
    }
    *atom = out;
    return ST_SUCCESS;
}
static WINAPI NTST local_find(local_table *t, const WCHAR *name, ATOM_ *atom)
{
    table_ref ref = acquire_table(t);
    if (!ref) return ST_INVALID_PARAMETER;
    size_t len = 0;
    if ((uintptr_t)name >= 0x10000 && !tt_safe_wcsnlen(name, MAX_ATOM_LEN + 1, &len))
        return (NTST)STATUS_ACCESS_VIOLATION;
    return local_find_ref(ref.get(), name, len, atom);
}
static NTST local_delete(local_table *t, ATOM_ a)
{
    table_ref ref = acquire_table(t);
    if (!ref) return ST_INVALID_PARAMETER;
    if (!a) return ST_INVALID_HANDLE;
    if (a < MAXINTATOM_) return ST_SUCCESS;
    tt::ScopedFastWrLock l(ref->lock);
    local_entry *e = local_slot(ref.get(), a);
    if (!e) return ST_INVALID_HANDLE;
    if (e->pinned) return ST_WAS_LOCKED;
    if (!--e->refs) {
        ref->by_name.erase(e->key);
        e->name.clear();
        e->key.clear();
        ref->free_slots.push_back((uint16_t)(a - MAXINTATOM_));
    }
    return ST_SUCCESS;
}
static WINAPI __attribute__((noinline)) NTST local_delete_ms(local_table *t, ATOM_ a) { return local_delete(t, a); }
/* RtlQueryAtomInAtomTable: *len is the buffer size in bytes on input, the name's on output */
static WINAPI NTST local_query(local_table *t, ATOM_ a, ULONG *ref, ULONG *pin, WCHAR *name, ULONG *len, bool probe_guest = false)
{
    /* 26100 reads *NameLength first for every atom, also 0 and integer atoms; ref and pin stay untouched
     * (Wine's ntdll atom.c 369-392 expect XP's success here) */
    if (probe_guest && !len) return (NTST)STATUS_ACCESS_VIOLATION;
    if (!a) return ST_INVALID_PARAMETER;
    table_ref tref = acquire_table(t);
    if (!tref) return ST_INVALID_PARAMETER;
    char16_t snap_name[MAX_ATOM_LEN + 1];
    size_t name_chars = 0;
    ULONG out_ref = 1, out_pin = 1;
    if (a < MAXINTATOM_) {
        name_chars = int_name(a, snap_name, 16);
    } else {
        tt::ScopedFastRdLock l(tref->lock);
        local_entry *e = local_slot(tref.get(), a);
        if (!e) return ST_INVALID_HANDLE;
        out_ref = e->refs;
        out_pin = e->pinned;
        name_chars = e->name.size() < MAX_ATOM_LEN ? e->name.size() : MAX_ATOM_LEN;
        if (name_chars) memcpy(snap_name, e->name.data(), name_chars * sizeof(WCHAR));
        snap_name[name_chars] = 0;
    }
    NTSTATUS pst = 0;
    if (probe_guest) {
        if (!tt_probe_write_range(len, sizeof *len, &pst)) return (NTST)pst;
        if (ref && !tt_probe_write_range(ref, sizeof *ref, &pst)) return (NTST)pst;
        if (pin && !tt_probe_write_range(pin, sizeof *pin, &pst)) return (NTST)pst;
    }
    ULONG in_len = len ? *len : 0;
    ULONG wlen = (ULONG)(name_chars * sizeof(WCHAR));
    ULONG copy_wlen = wlen;
    if (name && len && in_len >= sizeof(WCHAR)) {
        ULONG max_bytes = (in_len / sizeof(WCHAR) - 1) * sizeof(WCHAR);
        if (copy_wlen > max_bytes) copy_wlen = max_bytes;
        if (probe_guest && !tt_probe_write_range(name, (size_t)copy_wlen + sizeof(WCHAR), &pst))
            return (NTST)pst;
    }
    if (ref) *ref = out_ref;
    if (pin) *pin = out_pin;
    if (name && len) {
        if (in_len >= sizeof(WCHAR)) {
            wlen = copy_wlen;
            if (wlen) memcpy(name, snap_name, wlen);
            name[wlen / 2] = 0;
            *len = wlen;
            return ST_SUCCESS;
        }
        *len = wlen;
        return ST_BUFFER_TOO_SMALL;
    }
    return ST_SUCCESS;
}

static local_table *local_atoms;   /* kernel32's AddAtom table, made on first use */
static WINAPI __attribute__((noinline, cold)) local_table *get_local_table_slow()
{
    local_table *n = new (std::nothrow) local_table;
    if (!n) return nullptr;
    tt::ScopedFastWrLock l(g_atom_tables_lock);
    local_table *t = __atomic_load_n(&local_atoms, __ATOMIC_RELAXED);
    if (t) { delete n; return t; }
    if (!tt::try_hash_insert_probe(g_atom_tables)) { delete n; return nullptr; }
    g_atom_tables.insert(n);
    __atomic_store_n(&local_atoms, n, __ATOMIC_RELEASE);
    return n;
}
static inline __attribute__((always_inline)) local_table *get_local_table()
{
    local_table *t = __atomic_load_n(&local_atoms, __ATOMIC_ACQUIRE);
    return __builtin_expect(t != nullptr, 1) ? t : get_local_table_slow();
}

/* ------------------------------------------------------------------ session tables (shared memory) */

namespace {
/* one layout for 32- and 64-bit processes */
static constexpr uint32_t SHARED_VERSION = 3u;
static constexpr uint32_t SHARED_HASH_BUCKETS = 32768u;   /* power of 2, 2x MAX_ATOMS */
static constexpr uint16_t SHARED_NONE = 0xFFFFu;
struct shared_entry { uint32_t refs; uint16_t len; uint16_t pinned; char16_t name[256]; };
struct shared_table { uint32_t used, pad; uint32_t hash[MAX_ATOMS]; shared_entry e[MAX_ATOMS]; };
struct shared_index {
    uint32_t free_top, built;
    uint16_t free_stack[MAX_ATOMS];
    uint16_t bucket_head[SHARED_HASH_BUCKETS];
    uint16_t slot_next[MAX_ATOMS];
    uint16_t slot_prev[MAX_ATOMS];
};
struct shared_file { uint32_t magic, version, lock, pad; shared_table t[2]; shared_index idx[2]; };
static_assert(sizeof(shared_entry) == 520 && offsetof(shared_file, t) == 16, "fixed layout");
static_assert(offsetof(shared_table, e) == 8 + 4 * MAX_ATOMS && sizeof(shared_table) == 8 + 524 * MAX_ATOMS, "fixed layout");
static_assert(sizeof(shared_index) == 8 + 2 * (SHARED_HASH_BUCKETS + 3 * MAX_ATOMS), "fixed layout");
#define SHARED_MAGIC 0x6d6f7454u   /* 'Ttom' */
shared_file *shared;
int shared_state;   /* 0 not tried, 1 mapped */
/* The lock word holds its owner's pid; the file is one per PID namespace (tt_session_shm_name), and pad its
 * instance (tt_ns_cookie, folded): namespace inodes are reused, and a table inherited from a dead namespace
 * is reset (bug: a lock word left by a killed owner hung every atom call of the next namespace with that
 * inode, also when its pid was ours). Whether the owner lives is a byte lock (F_OFD_SETLK) each process holds
 * on the file at TOKEN_BASE + pid for its lifetime: the kernel drops it with the process, so neither a reused
 * pid nor a kernel thread with that pid ("pid 3") counts (bug: kill() said alive, EPERM included); a process of an
 * older build holds no byte and counts by its pid (tt_pid_alive: signalable, no kernel thread). */
int shared_fd = -1;
const off_t TOKEN_BASE = (off_t)1 << 30;
bool byte_lock_fd(int fd, uint32_t pid, int cmd)
{
    struct flock fl = {};
    fl.l_type = F_WRLCK; fl.l_whence = SEEK_SET; fl.l_start = TOKEN_BASE + (off_t)pid; fl.l_len = 1;
    int r;
    do r = fcntl(fd, cmd, &fl); while (r < 0 && errno == EINTR);
    if (cmd == F_OFD_GETLK) return r == 0 && fl.l_type != F_UNLCK;   /* someone holds it */
    return r == 0;
}
bool byte_lock(uint32_t pid, int cmd) { return byte_lock_fd(shared_fd, pid, cmd); }
pthread_mutex_t shared_init_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t shared_init_cv = PTHREAD_COND_INITIALIZER;
bool shared_init_busy = false;
int shared_init_fd = -1;
void *shared_init_map = MAP_FAILED;
void shared_init_unwind(void *p)
{
    if (!p) return;
    int fd = -1;
    void *mp = MAP_FAILED;
    {
        tt::PlainLock l(shared_init_lock);
        fd = shared_init_fd;
        shared_init_fd = -1;
        mp = shared_init_map;
        shared_init_map = MAP_FAILED;
    }
    if (mp != MAP_FAILED) munmap(mp, sizeof(shared_file));
    if (fd >= 0) close(fd);
    tt::PlainLock l(shared_init_lock);
    shared_init_busy = false;
    pthread_cond_broadcast(&shared_init_cv);
}
const uint32_t TABLE_INIT = 0xFFFFFFFFu;
uint32_t fold_cookie(uint64_t c) { uint32_t v = (uint32_t)(c ^ (c >> 32)); return v == 0 || v == TABLE_INIT ? 2 : v; }
/* the table belongs to this namespace instance; one inherited from a dead namespace with the same inode has its
 * lock word cleared (one process does it, the others wait). The atoms stay: they
 * have no owners, and processes of older builds (which do not know the instance) may use them. */
void claim_shared(shared_file *f, uint32_t cookie)
{
    for (int waited = 0;;) {
        uint32_t c = __atomic_load_n(&f->pad, __ATOMIC_ACQUIRE);
        if (c == cookie) return;
        if (c == TABLE_INIT && waited < 1000) { usleep(1000); waited++; continue; }   /* (a second at most) */
        if (c != TABLE_INIT && !__atomic_compare_exchange_n(&f->pad, &c, TABLE_INIT, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) continue;
        __atomic_store_n(&f->idx[0].built, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&f->idx[1].built, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&f->lock, 0, __ATOMIC_RELEASE);   /* a dead namespace's: nobody of this one holds it yet */
        __atomic_store_n(&f->pad, cookie, __ATOMIC_RELEASE);
        return;
    }
}

static WINAPI __attribute__((noinline, cold)) shared_file *shared_map_slow()
{
    tt::UnwindUndo undo(nullptr, shared_init_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(shared_init_lock);
        while (shared_init_busy && !__atomic_load_n(&shared_state, __ATOMIC_ACQUIRE)) {
            if (tt_process_only_exiter()) return nullptr;
            tt_cond_wait_look(&shared_init_cv, &shared_init_lock);
        }
        if (__atomic_load_n(&shared_state, __ATOMIC_ACQUIRE)) return shared;
        shared_init_busy = true;
        undo.held((void *)1);
        tt_nosuspend_enter();
    }
    /* Run /dev/shm sweep (tt_session_shm_open), mmap, and up to 1 s claim_shared usleep off shared_init_lock. */
    char name[96]; uint64_t cookie = 0;
    size_t size = sizeof(shared_file);
    void *p = MAP_FAILED;
    int e = 0;
    int fd = tt_session_shm_name(name, sizeof name, "atoms", &cookie) ? tt_session_shm_open(name) : -1;   /* (flocked: xwindow.cpp) */
    if (fd < 0) {
        e = errno;
    } else {
        {
            tt::SysvScopedLock l(shared_init_lock);
            shared_init_fd = fd;
        }
        struct stat st;
        if (!fstat(fd, &st) && st.st_uid == getuid() && !(st.st_mode & 077) && tt_fd_fill(fd, size)) {
            p = tt::mmap_unflocked(fd, size, PROT_READ | PROT_WRITE);
            if (p != MAP_FAILED) {
                tt::SysvScopedLock l(shared_init_lock);
                shared_init_map = p;
            }
        }
        if (p == MAP_FAILED || !byte_lock_fd(fd, tt_self_pid(), F_OFD_SETLK)) {   /* (no lock: nobody could tell we live) */
            e = p != MAP_FAILED ? ENOLCK : errno;
            {
                tt::SysvScopedLock l(shared_init_lock);
                shared_init_fd = -1;
                shared_init_map = MAP_FAILED;
            }
            if (p != MAP_FAILED) { munmap(p, size); p = MAP_FAILED; }
            close(fd); fd = -1;
        }
    }
    if (p == MAP_FAILED) {
        tt_log("atoms: no shared atom table (%s); global atoms are per process\n", strerror(e));
        p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            tt::SysvScopedLock l(shared_init_lock);
            shared_init_busy = false;
            undo.end();
            pthread_cond_broadcast(&shared_init_cv);
            tt_nosuspend_leave();
            return nullptr;
        }
        {
            tt::SysvScopedLock l(shared_init_lock);
            shared_init_map = p;
        }
    }
    shared_file *sf = (shared_file *)p;
    if (fd >= 0) claim_shared(sf, fold_cookie(cookie));
    uint32_t zero = 0;
    __atomic_compare_exchange_n(&sf->magic, &zero, SHARED_MAGIC, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    {
        tt::SysvScopedLock l(shared_init_lock);
        shared_fd = fd;
        shared = sf;
        shared_init_fd = -1;
        shared_init_map = MAP_FAILED;
        __atomic_store_n(&shared_state, 1, __ATOMIC_RELEASE);
        shared_init_busy = false;
        undo.end();
        pthread_cond_broadcast(&shared_init_cv);
        tt_nosuspend_leave();
    }
    return sf;
}
static inline __attribute__((always_inline)) shared_file *shared_map()
{
    if (__builtin_expect(__atomic_load_n(&shared_state, __ATOMIC_ACQUIRE) != 0, 1)) return shared;
    return shared_map_slow();
}
/* Lock words of this build are pid | WORD_NEW, and for them the byte lock is the only truth. A word without it
 * is an older build's (or our test's): its pid counts if it is a process of ours that is no kernel thread, and
 * then only for 2 s of the same word (table operations take microseconds: a word held that long is a dead
 * namesake's, R2: a killed holder's word hung every atom call while any process had its pid). */
const uint32_t WORD_WAITERS = 1u << 31, WORD_NEW = 1u << 30, WORD_PID = (1u << 22) - 1;   /* (pid_max is at most 2^22) */
bool owner_alive(uint32_t word)
{
    if (shared_fd < 0) return true;   /* a private table: this process's alone (the local mutex serializes) */
    if (word & WORD_NEW) return byte_lock(word & WORD_PID, F_OFD_GETLK);
    return tt_pid_alive((pid_t)word);
}
/* the threads of this process take the shared word one at a time: under this mutex a word naming our pid is
 * never one of ours, so it is a dead namesake's (R2: two counters raced and admitted two holders) */
pthread_mutex_t local_lock = PTHREAD_MUTEX_INITIALIZER;

/* 3-state cross-process futex lock: 0=free, pid|WORD_NEW=uncontended, pid|WORD_NEW|WORD_WAITERS=contended.
 * Uncontended ops issue zero SYS_futex syscalls; dead owners are recovered via OFD byte lock. */
struct shared_lock {
    shared_file *f;
    [[gnu::noinline, gnu::cold]] void lock_slow(uint32_t me)
    {
        uint32_t seen = 0; uint64_t since = 0;
        uint32_t want = me;
        for (int spin = 0;; spin++) {
            uint32_t cur = 0;
            if (__atomic_compare_exchange_n(&f->lock, &cur, want, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
            uint32_t owner = cur & ~WORD_WAITERS;
            bool stale = (owner & WORD_PID) == (me & WORD_PID) || !owner_alive(owner);
            if (!stale && !(owner & WORD_NEW)) {   /* an older build's word: no longer than 2 s */
                struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
                uint64_t now = (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
                if (owner != seen) { seen = owner; since = now; }
                else stale = now - since > 2000;
            }
            if (stale) {
                if (__atomic_compare_exchange_n(&f->lock, &cur, me | (cur & WORD_WAITERS), false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    __atomic_store_n(&f->idx[0].built, 0u, __ATOMIC_RELEASE);
                    __atomic_store_n(&f->idx[1].built, 0u, __ATOMIC_RELEASE);   /* dead owner may have crashed mid-index update */
                    return;
                }
                continue;
            }
            if (spin < 64) { __builtin_ia32_pause(); continue; }
            if (!(cur & WORD_WAITERS)) {
                uint32_t waited = cur | WORD_WAITERS;
                if (!__atomic_compare_exchange_n(&f->lock, &cur, waited, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                    continue;
                cur = waited;
            }
            want = me | WORD_WAITERS;
            struct timespec ts = { 0, 20000000 };   /* recheck the owner now and then */
            tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend();
            syscall(SYS_futex, &f->lock, FUTEX_WAIT, cur, &ts, NULL, 0);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
        }
    }
    [[gnu::noinline, gnu::cold]] void wake_slow()
    {
        syscall(SYS_futex, &f->lock, FUTEX_WAKE, 1, NULL, NULL, 0);
    }
    [[gnu::always_inline]] explicit shared_lock(shared_file *file) : f(file)
    {
        uint32_t me = tt_self_pid() | WORD_NEW;
        pthread_mutex_lock(&local_lock);
        uint32_t cur = 0;
        if (__builtin_expect(!__atomic_compare_exchange_n(&f->lock, &cur, me, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
            lock_slow(me);
    }
    [[gnu::always_inline]] ~shared_lock()
    {
        uint32_t old = __atomic_exchange_n(&f->lock, 0, __ATOMIC_RELEASE);
        if (__builtin_expect((old & WORD_WAITERS) != 0, 0))
            wake_slow();
        pthread_mutex_unlock(&local_lock);
    }
};
static inline uint32_t shared_bucket(uint32_t h) { return (h >> 1) & (SHARED_HASH_BUCKETS - 1u); }   /* bit 0 is always 1 */
void shared_idx_link(shared_index *idx, uint32_t h, uint16_t slot)
{
    uint32_t b = shared_bucket(h);
    uint16_t head = idx->bucket_head[b];
    idx->slot_prev[slot] = SHARED_NONE;
    idx->slot_next[slot] = head;
    if (head != SHARED_NONE && head < MAX_ATOMS) idx->slot_prev[head] = slot;
    idx->bucket_head[b] = slot;
}
void shared_idx_unlink(shared_index *idx, uint32_t h, uint16_t slot)
{
    uint32_t b = shared_bucket(h);
    uint16_t prev = idx->slot_prev[slot], next = idx->slot_next[slot];
    if (prev != SHARED_NONE && prev < MAX_ATOMS) idx->slot_next[prev] = next;
    else if (idx->bucket_head[b] == slot) idx->bucket_head[b] = next;
    if (next != SHARED_NONE && next < MAX_ATOMS) idx->slot_prev[next] = prev;
    idx->slot_prev[slot] = SHARED_NONE;
    idx->slot_next[slot] = SHARED_NONE;
}
/* Cross-process seqlock using shared_table::pad (odd while mutating under shared_lock, even when quiescent). */
struct shared_seq_guard {
    uint32_t *seq;
    uint32_t cur;
    explicit shared_seq_guard(shared_table *t) : seq(&t->pad) {
        cur = __atomic_load_n(seq, __ATOMIC_RELAXED) | 1u;
        __atomic_store_n(seq, cur, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
    }
    ~shared_seq_guard() { __atomic_store_n(seq, cur + 1u, __ATOMIC_RELEASE); }
};
void shared_seed_global(shared_file *f)
{
    shared_table *t = &f->t[0];
    if (__builtin_expect(__atomic_load_n(&t->e[1].pinned, __ATOMIC_ACQUIRE) != 0, 1)) return;
    shared_seq_guard sg(t);
    static const char16_t *const pinned[] = {
        u"StdExit", u"StdNewDocument", u"StdOpenDocument", u"StdEditDocument",
        u"StdNewfromTemplate", u"StdCloseDocument", u"StdShowItem", u"StdDoVerbItem",
        u"System", u"OLEsystem", u"StdDocumentName", u"Protocols", u"Topics",
        u"Formats", u"Status", u"EditEnvItems", u"True", u"False", u"Change",
        u"Save", u"Close", u"MSDraw", u"CC32SubclassInfo",
    };
    static_assert(sizeof(pinned) / sizeof(*pinned) == 0x17u, "0xC001..0xC017");
    for (uint32_t i = 0; i < 0x17u; i++) {
        uint32_t slot = i + 1u;
        const char16_t *s = pinned[i];
        size_t len = 0;
        while (s[len]) len++;
        shared_entry &e = t->e[slot];
        memcpy(e.name, s, (len + 1) * 2);
        e.len = (uint16_t)len;
        e.pinned = 1;
        t->hash[slot] = name_hash(s, len);
        __atomic_store_n(&e.refs, 1, __ATOMIC_RELEASE);
    }
    if (__atomic_load_n(&t->used, __ATOMIC_ACQUIRE) < 0x18u)
        __atomic_store_n(&t->used, 0x18u, __ATOMIC_RELEASE);
    __atomic_store_n(&f->idx[0].built, 0u, __ATOMIC_RELEASE);
}
void shared_idx_ensure(shared_file *f, int which)
{
    if (__atomic_load_n(&f->version, __ATOMIC_ACQUIRE) != SHARED_VERSION) {
        __atomic_store_n(&f->idx[0].built, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&f->idx[1].built, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&f->version, SHARED_VERSION, __ATOMIC_RELEASE);
    }
    if (which == 0) shared_seed_global(f);
    shared_index *idx = &f->idx[which];
    shared_table *t = &f->t[which];
    if (__atomic_load_n(&idx->built, __ATOMIC_ACQUIRE) && !(__atomic_load_n(&t->pad, __ATOMIC_RELAXED) & 1u)) return;
    shared_seq_guard sg(t);
    uint32_t first = which == 1 ? USER_ATOM_FIRST : GLOBAL_ATOM_FIRST;
    uint32_t limit = which == 1 ? 0x2000u : (uint32_t)MAX_ATOMS;
    uint32_t used = __atomic_load_n(&t->used, __ATOMIC_ACQUIRE);
    if (used > limit) used = limit;
    memset(idx->bucket_head, 0xFF, sizeof idx->bucket_head);
    memset(idx->slot_next, 0xFF, sizeof idx->slot_next);
    memset(idx->slot_prev, 0xFF, sizeof idx->slot_prev);
    idx->free_top = 0;
    for (uint32_t k = used; k > first; ) {
        --k;
        if (t->e[k].refs) {
            uint32_t h = t->hash[k];
            if (!h) {
                size_t elen = t->e[k].len < 256 ? t->e[k].len : 255;
                h = name_hash(t->e[k].name, elen);
                t->hash[k] = h;
            }
            shared_idx_link(idx, h, (uint16_t)k);
        } else if (idx->free_top < MAX_ATOMS) {
            idx->free_stack[idx->free_top++] = (uint16_t)k;
        }
    }
    __atomic_store_n(&idx->built, 1u, __ATOMIC_RELEASE);
}
int shared_lookup(shared_file *f, int which, uint32_t first, const char16_t *name, size_t len, uint32_t h)
{
    shared_idx_ensure(f, which);
    shared_table *t = &f->t[which];
    shared_index *idx = &f->idx[which];
    uint32_t used = __atomic_load_n(&t->used, __ATOMIC_ACQUIRE);
    if (used > MAX_ATOMS) used = MAX_ATOMS;
    uint32_t b = shared_bucket(h);
    uint16_t i = idx->bucket_head[b];
    for (uint32_t steps = 0; i != SHARED_NONE && i < MAX_ATOMS && steps < MAX_ATOMS; steps++, i = idx->slot_next[i]) {
        if (i >= first && i < used && t->hash[i] == h && t->e[i].refs && t->e[i].len == len && same_name(t->e[i].name, name, len))
            return (int)i;
    }
    return -1;
}
shared_entry *shared_slot(shared_table *t, uint32_t first, ATOM_ a)
{
    size_t i = (size_t)a - MAXINTATOM_;
    return a >= MAXINTATOM_ && i >= first && i < MAX_ATOMS && i < t->used && t->e[i].refs ? &t->e[i] : nullptr;
}
}

/* test hook: the lock word (and with set, it becomes *set); 1: our pid holds the byte lock that says we live */
bool tt_atom_test_lock(uint32_t *word, const uint32_t *set, uint32_t *cookie_out)
{
    shared_file *f = shared_map();
    if (!f) return false;
    if (set) __atomic_store_n(&f->lock, *set, __ATOMIC_RELEASE);
    *word = __atomic_load_n(&f->lock, __ATOMIC_ACQUIRE);
    if (cookie_out) *cookie_out = f->pad;
    return shared_fd >= 0;
}
void tt_atom_test_claim(uint32_t fake_cookie)
{
    shared_file *f = shared_map();
    if (!f || shared_fd < 0) return;
    if (fake_cookie) { __atomic_store_n(&f->pad, fake_cookie, __ATOMIC_RELEASE); return; }
    uint64_t c = tt_ns_cookie();
    claim_shared(f, fold_cookie(c));
}


struct SharedAtomKey { char16_t name[MAX_ATOM_LEN]; uint16_t len; uint32_t hash; };
static NTST shared_add(int which, const WCHAR *name, size_t len, ATOM_ *atom, SharedAtomKey *key_out = nullptr)
{
    char16_t snap[MAX_ATOM_LEN + 1];
    const WCHAR *use = name;
    if ((uintptr_t)name >= 0x10000) {
        if (!len) return ST_OBJECT_NAME_INVALID;
        if (len > MAX_ATOM_LEN) return ST_INVALID_PARAMETER;
        if (!tt_peek_copy(snap, name, len * sizeof(char16_t))) return (NTST)STATUS_ACCESS_VIOLATION;
        snap[len] = 0;
        use = (const WCHAR *)snap;
    }
    NTST s = classify(use, len, atom);
    if (s != ST_MORE_ENTRIES) return s;
    shared_file *f = shared_map();
    if (!f) return ST_NO_MEMORY;
    shared_table *t = &f->t[which];
    const char16_t *n = snap;
    uint32_t h = name_hash(n, len);
    if (key_out) {
        memcpy(key_out->name, n, len * sizeof(char16_t));
        key_out->len = (uint16_t)len;
        key_out->hash = h;
    }
    shared_lock l(f);
    uint32_t first = which == 1 ? USER_ATOM_FIRST : GLOBAL_ATOM_FIRST;
    int i = shared_lookup(f, which, first, n, len, h);
    if (i >= 0) {
        shared_seq_guard sg(t);
        shared_entry &e = t->e[i];
        if (e.refs < 0xFFFF) e.refs++; else e.pinned = 1;
        *atom = (ATOM_)(MAXINTATOM_ + i);
        return ST_SUCCESS;
    }
    shared_index *idx = &f->idx[which];
    uint32_t limit = which == 1 ? 0x2000u : (uint32_t)MAX_ATOMS;
    uint32_t used = t->used < limit ? t->used : limit;
    uint32_t k = limit;
    while (idx->free_top > 0) {
        uint16_t cand = idx->free_stack[--idx->free_top];
        if (cand >= first && cand < limit && !t->e[cand].refs) { k = cand; break; }
    }
    if (k >= limit) {
        k = used < first ? first : used;
        if (k >= limit) return ST_NO_MEMORY;
    }
    {
        shared_seq_guard sg(t);
        shared_entry &e = t->e[k];
        /* fill the entry while it is unused, then publish it with its first reference */
        memcpy(e.name, n, len * 2); e.name[len] = 0;
        e.len = (uint16_t)len;
        e.pinned = which == 1;   /* user atoms (messages, clipboard formats) are never deleted */
        t->hash[k] = h;
        __atomic_store_n(&e.refs, 1, __ATOMIC_RELEASE);
        if (k >= used) __atomic_store_n(&t->used, k + 1, __ATOMIC_RELEASE);
        shared_idx_link(idx, h, (uint16_t)k);
    }
    *atom = (ATOM_)(MAXINTATOM_ + k);
    return ST_SUCCESS;
}
static WINAPI __attribute__((noinline, cold)) NTST shared_find_slow(shared_file *f, int which, uint32_t first, const char16_t *n, size_t len, uint32_t h, ATOM_ *atom)
{
    shared_lock l(f);
    int i = shared_lookup(f, which, first, n, len, h);
    if (i < 0) return ST_OBJECT_NAME_NOT_FOUND;
    *atom = (ATOM_)(MAXINTATOM_ + i);
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTST shared_find(int which, const WCHAR *name, size_t len, ATOM_ *atom)
{
    char16_t snap[MAX_ATOM_LEN + 1];
    const WCHAR *use = name;
    if ((uintptr_t)name >= 0x10000) {
        if (!len) return ST_OBJECT_NAME_INVALID;
        if (len > MAX_ATOM_LEN) return ST_INVALID_PARAMETER;
        if (!tt_peek_copy(snap, name, len * sizeof(char16_t))) return (NTST)STATUS_ACCESS_VIOLATION;
        snap[len] = 0;
        use = (const WCHAR *)snap;
    }
    NTST s = classify(use, len, atom);
    if (s != ST_MORE_ENTRIES) return s;
    shared_file *f = shared_map();
    if (!f) return ST_OBJECT_NAME_NOT_FOUND;
    const char16_t *n = snap;
    uint32_t h = name_hash(n, len);
    uint32_t first = which == 1 ? USER_ATOM_FIRST : GLOBAL_ATOM_FIRST;
    shared_table *t = &f->t[which];
    shared_index *idx = &f->idx[which];
    if (__builtin_expect(__atomic_load_n(&f->version, __ATOMIC_ACQUIRE) == SHARED_VERSION &&
        (which != 0 || __atomic_load_n(&t->e[1].pinned, __ATOMIC_ACQUIRE) != 0) &&
        __atomic_load_n(&idx->built, __ATOMIC_ACQUIRE) != 0u, 1)) {
        for (int tries = 0; tries < 4; tries++) {
            uint32_t s1 = __atomic_load_n(&t->pad, __ATOMIC_ACQUIRE);
            if ((s1 & 1u) || __atomic_load_n(&f->lock, __ATOMIC_ACQUIRE) != 0u) break;
            uint32_t used = __atomic_load_n(&t->used, __ATOMIC_ACQUIRE);
            if (used > MAX_ATOMS) used = MAX_ATOMS;
            uint32_t b = shared_bucket(h);
            uint16_t cur = __atomic_load_n(&idx->bucket_head[b], __ATOMIC_RELAXED);
            int found = -1;
            bool aborted = false;
            for (uint32_t steps = 0; cur != SHARED_NONE && cur < MAX_ATOMS; steps++) {
                if (steps >= 64u && (steps >= MAX_ATOMS || __atomic_load_n(&t->pad, __ATOMIC_ACQUIRE) != s1)) {
                    aborted = true;
                    break;
                }
                uint16_t next = __atomic_load_n(&idx->slot_next[cur], __ATOMIC_RELAXED);
                if (cur >= first && cur < used &&
                    __atomic_load_n(&t->hash[cur], __ATOMIC_RELAXED) == h &&
                    __atomic_load_n(&t->e[cur].refs, __ATOMIC_RELAXED) != 0u &&
                    __atomic_load_n(&t->e[cur].len, __ATOMIC_RELAXED) == len) {
                    char16_t buf[MAX_ATOM_LEN];
                    for (size_t j = 0; j < len; j++)
                        buf[j] = __atomic_load_n(&t->e[cur].name[j], __ATOMIC_RELAXED);
                    if (same_name(buf, n, len)) { found = (int)cur; break; }
                }
                cur = next;
            }
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            __asm__ __volatile__("" ::: "memory");
            if (!aborted &&
                __atomic_load_n(&t->pad, __ATOMIC_ACQUIRE) == s1 &&
                __atomic_load_n(&idx->built, __ATOMIC_ACQUIRE) != 0u &&
                __atomic_load_n(&f->version, __ATOMIC_ACQUIRE) == SHARED_VERSION &&
                __atomic_load_n(&f->lock, __ATOMIC_ACQUIRE) == 0u) {
                if (found < 0) return ST_OBJECT_NAME_NOT_FOUND;
                *atom = (ATOM_)(MAXINTATOM_ + found);
                return ST_SUCCESS;
            }
        }
    }
    return shared_find_slow(f, which, first, n, len, h, atom);
}
static WINAPI NTST shared_delete(int which, ATOM_ a)
{
    if (!a) return ST_INVALID_HANDLE;
    if (a < MAXINTATOM_) return ST_SUCCESS;
    shared_file *f = shared_map();
    if (!f) return ST_INVALID_HANDLE;
    shared_lock l(f);
    shared_idx_ensure(f, which);
    shared_entry *e = shared_slot(&f->t[which], which == 1 ? USER_ATOM_FIRST : GLOBAL_ATOM_FIRST, a);
    if (!e) return ST_INVALID_HANDLE;
    if (e->pinned) return ST_WAS_LOCKED;
    shared_seq_guard sg(&f->t[which]);
    uint32_t next_refs = e->refs - 1;
    __atomic_store_n(&e->refs, next_refs, __ATOMIC_RELEASE);
    if (!next_refs) {
        uint16_t slot = (uint16_t)(a - MAXINTATOM_);
        shared_index *idx = &f->idx[which];
        shared_idx_unlink(idx, f->t[which].hash[slot], slot);
        f->t[which].hash[slot] = 0;
        if (idx->free_top < MAX_ATOMS) idx->free_stack[idx->free_top++] = slot;
    }
    return ST_SUCCESS;
}
static void shared_delete_if(int which, ATOM_ a, const SharedAtomKey &key)
{
    if (a < MAXINTATOM_) return;
    shared_file *f = shared_map();
    if (!f) return;
    shared_lock l(f);
    shared_idx_ensure(f, which);
    shared_table *t = &f->t[which];
    shared_entry *e = shared_slot(t, which == 1 ? USER_ATOM_FIRST : GLOBAL_ATOM_FIRST, a);
    uint16_t slot = (uint16_t)(a - MAXINTATOM_);
    if (!e || e->pinned || t->hash[slot] != key.hash || e->len != key.len ||
        !same_name(e->name, key.name, key.len))
        return;
    shared_seq_guard sg(t);
    uint32_t next_refs = e->refs - 1;
    __atomic_store_n(&e->refs, next_refs, __ATOMIC_RELEASE);
    if (!next_refs) {
        shared_index *idx = &f->idx[which];
        shared_idx_unlink(idx, t->hash[slot], slot);
        t->hash[slot] = 0;
        if (idx->free_top < MAX_ATOMS) idx->free_stack[idx->free_top++] = slot;
    }
}
static WINAPI __attribute__((noinline, cold)) bool shared_info_slow(shared_file *f, int which, uint32_t first, ATOM_ a, char16_t *name, size_t *len, ULONG *refs, ULONG *pinned)
{
    shared_table *t = &f->t[which];
    shared_lock l(f);
    if (__atomic_load_n(&t->pad, __ATOMIC_RELAXED) & 1u) shared_idx_ensure(f, which);
    else if (which == 0) shared_seed_global(f);
    shared_entry *e = shared_slot(t, first, a);
    if (!e) return false;
    *len = e->len < 256 ? e->len : 255;
    memcpy(name, e->name, *len * 2);
    if (refs) *refs = e->refs;
    if (pinned) *pinned = e->pinned;
    return true;
}
/* name (up to 255 characters), reference count and pin of a string atom; false: no such atom */
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
bool shared_info(int which, ATOM_ a, char16_t *name, size_t *len, ULONG *refs, ULONG *pinned)
{
    shared_file *f = shared_map();
    if (!f) return false;
    uint32_t first = which == 1 ? USER_ATOM_FIRST : GLOBAL_ATOM_FIRST;
    size_t i = (size_t)a - MAXINTATOM_;
    if (a < MAXINTATOM_ || i < first || i >= MAX_ATOMS) return false;
    shared_table *t = &f->t[which];
    if (__builtin_expect(__atomic_load_n(&f->version, __ATOMIC_ACQUIRE) == SHARED_VERSION &&
        (which != 0 || __atomic_load_n(&t->e[1].pinned, __ATOMIC_ACQUIRE) != 0), 1)) {
        for (int tries = 0; tries < 4; tries++) {
            uint32_t s1 = __atomic_load_n(&t->pad, __ATOMIC_ACQUIRE);
            if ((s1 & 1u) || __atomic_load_n(&f->lock, __ATOMIC_ACQUIRE) != 0u) break;
            uint32_t used = __atomic_load_n(&t->used, __ATOMIC_ACQUIRE);
            bool present = false;
            size_t elen = 0;
            ULONG erefs = 0, epin = 0;
            char16_t snap[256];
            if (i < used) {
                erefs = __atomic_load_n(&t->e[i].refs, __ATOMIC_RELAXED);
                if (erefs != 0u) {
                    present = true;
                    uint16_t rlen = __atomic_load_n(&t->e[i].len, __ATOMIC_RELAXED);
                    elen = rlen < 256 ? rlen : 255;
                    for (size_t j = 0; j < elen; j++)
                        snap[j] = __atomic_load_n(&t->e[i].name[j], __ATOMIC_RELAXED);
                    epin = __atomic_load_n(&t->e[i].pinned, __ATOMIC_RELAXED);
                }
            }
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            __asm__ __volatile__("" ::: "memory");
            if (__atomic_load_n(&t->pad, __ATOMIC_ACQUIRE) == s1 &&
                __atomic_load_n(&f->version, __ATOMIC_ACQUIRE) == SHARED_VERSION &&
                __atomic_load_n(&f->lock, __ATOMIC_ACQUIRE) == 0u) {
                if (!present) return false;
                *len = elen;
                for (size_t j = 0; j < elen; j++) name[j] = snap[j];
                if (refs) *refs = erefs;
                if (pinned) *pinned = epin;
                return true;
            }
        }
    }
    return shared_info_slow(f, which, first, a, name, len, refs, pinned);
}

/* user32 (RegisterWindowMessage, RegisterClipboardFormat, GetClipboardFormatName): the session's
 * user atom table. 0 and the last error on failure. */
UINT tt_user_atom_add(const WCHAR *name)
{
    size_t len = 0;
    if ((uintptr_t)name >= 0x10000 && !tt_safe_wcsnlen(name, MAX_ATOM_LEN + 1, &len)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    ATOM_ a = 0;
    if (!ok_or_error(shared_add(1, name, len, &a))) return 0;
    return a;
}
/* the name of a registered format/message, NUL-terminated in buf (n characters); its length or 0 */
int tt_user_atom_name(UINT atom, WCHAR *buf, int n)
{
    int k = tt_user_atom_lookup(atom, buf, n);
    if (k < 0) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return 0; }
    return k;
}
/* the same without touching the TEB (native threads): -1 for an unknown atom */
int tt_user_atom_lookup(UINT atom, WCHAR *buf, int n)
{
    char16_t tmp[256]; size_t len;
    if (atom < MAXINTATOM_ || atom > 0xFFFF || !shared_info(1, (ATOM_)atom, tmp, &len, nullptr, nullptr)) return -1;
    if (!buf || n <= 0) return 0;
    size_t k = len < (size_t)n - 1 ? len : (size_t)n - 1;
    memcpy(buf, tmp, k * 2); buf[k] = 0;
    return (int)k;
}

/* ------------------------------------------------------------------ ntdll */

struct RTL_ATOM_BASIC { USHORT ReferenceCount, Pinned, NameLength; WCHAR Name[1]; };

static WINAPI NTST tt_RtlCreateAtomTable(ULONG size, local_table **ret)
{
    if (!ret) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    local_table *existing = nullptr;
    if (!tt_probe_read_val(ret, &existing, &pst)) return pst;
    if (existing) return size ? ST_INVALID_PARAMETER : ST_SUCCESS;
    if (!tt_probe_write_range(ret, sizeof(*ret), &pst)) return pst;
    local_table *t = new (std::nothrow) local_table;
    if (!t) return ST_NO_MEMORY;
    uint64_t my_gen = 0;
    {
        tt::ScopedFastWrLock l(g_atom_tables_lock);
        if (!tt::try_hash_insert_probe(g_atom_tables)) { delete t; return ST_NO_MEMORY; }
        my_gen = ++g_atom_tables_gen;
        t->gen = my_gen;
        g_atom_tables.insert(t);
    }
    if (!tt_poke(ret, t)) {
        bool owned = false;
        {
            tt::ScopedFastWrLock l(g_atom_tables_lock);
            auto it = g_atom_tables.find(t);
            if (it != g_atom_tables.end() && (*it)->gen == my_gen) {
                g_atom_tables.erase(it);
                owned = true;
            }
        }
        if (owned && __atomic_sub_fetch(&t->refs, 1, __ATOMIC_ACQ_REL) == 0) {
            tt::kill_magic(t->signature);
            delete t;
        }
        return (NTST)0xC0000005u /* STATUS_ACCESS_VIOLATION */;
    }
    return ST_SUCCESS;
}
static WINAPI NTST tt_RtlEmptyAtomTable(local_table *t, BOOLEAN pinned_too)
{
    table_ref ref = acquire_table(t);
    if (!ref) return ST_INVALID_PARAMETER;
    tt::ScopedFastWrLock l(ref->lock);
    if (pinned_too) {
        ref->by_name.clear();
        ref->slots.clear();
        ref->free_slots.clear();
        return ST_SUCCESS;
    }
    for (size_t i = 0; i < ref->slots.size(); i++) {
        local_entry &e = ref->slots[i];
        if (e.refs && !e.pinned) {
            ref->by_name.erase(e.key);
            e = local_entry{};
            ref->free_slots.push_back((uint16_t)i);
        }
    }
    return ST_SUCCESS;
}
static WINAPI NTST tt_RtlDestroyAtomTable(local_table *t)
{
    if (!t || t == __atomic_load_n(&local_atoms, __ATOMIC_ACQUIRE)) return ST_INVALID_PARAMETER;   /* kernel32's own table stays */
    {
        tt::ScopedFastWrLock l(g_atom_tables_lock);
        if (!g_atom_tables.erase(t)) return ST_INVALID_PARAMETER;
    }
    if (__atomic_sub_fetch(&t->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        tt::kill_magic(t->signature);
        delete t;
    }
    return ST_SUCCESS;
}
static WINAPI NTST tt_RtlAddAtomToAtomTable(local_table *t, const WCHAR *name, ATOM_ *atom)
{
    table_ref ref = acquire_table(t);
    if (!ref || !atom) return ST_INVALID_PARAMETER;
    if (!tt_mem_writable(atom, sizeof *atom)) return (NTST)STATUS_ACCESS_VIOLATION;
    size_t len = 0;
    if ((uintptr_t)name >= MAXINTATOM_ && (uintptr_t)name < 0x10000) {
        if (!tt_mem_readable(name, sizeof(WCHAR))) return (NTST)STATUS_ACCESS_VIOLATION;
    } else if ((uintptr_t)name >= 0x10000 && !tt_safe_wcsnlen(name, MAX_ATOM_LEN + 1, &len)) {
        return (NTST)STATUS_ACCESS_VIOLATION;
    }
    ATOM_ out = 0;
    NTST st = local_add_ref(ref.get(), name, len, &out);
    if (st != ST_SUCCESS) return st;
    if (!tt_poke_copy(atom, &out, sizeof out)) {
        if (out >= MAXINTATOM_) (void)local_delete(ref.get(), out);
        return (NTST)STATUS_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI NTST tt_RtlLookupAtomInAtomTable(local_table *t, const WCHAR *name, ATOM_ *atom)
{
    table_ref ref = acquire_table(t);
    if (!ref || !atom) return ST_INVALID_PARAMETER;
    if (!tt_mem_writable(atom, sizeof *atom)) return (NTST)STATUS_ACCESS_VIOLATION;
    size_t len = 0;
    if ((uintptr_t)name >= MAXINTATOM_ && (uintptr_t)name < 0x10000) {
        if (!tt_mem_readable(name, sizeof(WCHAR))) return (NTST)STATUS_ACCESS_VIOLATION;
    } else if ((uintptr_t)name >= 0x10000 && !tt_safe_wcsnlen(name, MAX_ATOM_LEN + 1, &len)) {
        return (NTST)STATUS_ACCESS_VIOLATION;
    }
    ATOM_ out = 0;
    NTST st = local_find_ref(ref.get(), name, len, &out);
    if (st != ST_SUCCESS) return st;
    if (!tt_poke_copy(atom, &out, sizeof out)) return (NTST)STATUS_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTST tt_RtlDeleteAtomFromAtomTable(local_table *t, ATOM_ a) { return local_delete(t, a); }
static WINAPI NTST tt_RtlQueryAtomInAtomTable(local_table *t, ATOM_ a, ULONG *ref, ULONG *pin, WCHAR *name, ULONG *len) { return local_query(t, a, ref, pin, name, len, true); }
static WINAPI NTST tt_RtlPinAtomInAtomTable(local_table *t, ATOM_ a)
{
    table_ref ref = acquire_table(t);
    if (!ref) return ST_INVALID_PARAMETER;
    /* like delete (Win11 26100): atom 0 and unknown string atoms are invalid handles, integer atoms succeed */
    if (!a) return ST_INVALID_HANDLE;
    if (a < MAXINTATOM_) return ST_SUCCESS;
    tt::ScopedFastWrLock l(ref->lock);
    local_entry *e = local_slot(ref.get(), a);
    if (!e) return ST_INVALID_HANDLE;
    e->pinned = true;
    return ST_SUCCESS;
}

static WINAPI NTST tt_NtAddAtom(const WCHAR *name, ULONG bytes, ATOM_ *atom)
{
    NTSTATUS pst = 0;
    if (atom && !tt_probe_write_range(atom, sizeof *atom, &pst)) return (NTST)pst;
    if ((uintptr_t)name >= 0x10000 && bytes && !tt_probe_read_range(name, bytes, &pst)) return (NTST)pst;
    ATOM_ out = 0;
    SharedAtomKey key = {};
    NTST st = shared_add(0, name, (uintptr_t)name < 0x10000 ? 0 : bytes / 2, &out, &key);
    if (st == ST_SUCCESS && atom && !tt_poke_copy(atom, &out, sizeof out)) {
        shared_delete_if(0, out, key);
        return (NTST)0xC0000005u;
    }
    return st;
}
static WINAPI NTST tt_NtAddAtomEx(const WCHAR *name, ULONG bytes, ATOM_ *atom, ULONG flags) { (void)flags; return tt_NtAddAtom(name, bytes, atom); }
static WINAPI TT_NOSP NTST tt_NtFindAtom(const WCHAR *name, ULONG bytes, ATOM_ *atom)
{
    NTSTATUS pst = 0;
    if (atom && !tt_probe_write_range(atom, sizeof *atom, &pst)) return (NTST)pst;
    if ((uintptr_t)name >= 0x10000 && bytes && !tt_probe_read_range(name, bytes, &pst)) return (NTST)pst;
    ATOM_ out = 0;
    NTST st = shared_find(0, name, (uintptr_t)name < 0x10000 ? 0 : bytes / 2, &out);
    if (st == ST_SUCCESS && atom && !tt_poke_copy(atom, &out, sizeof out)) return (NTST)0xC0000005u;
    return st;
}
static WINAPI TT_NOSP NTST tt_NtDeleteAtom(ATOM_ a) { return a < MAXINTATOM_ ? (a ? ST_SUCCESS : ST_INVALID_HANDLE) : shared_delete(0, a); }
/* AtomBasicInformation (0): reference count, pin, name; AtomTableInformation (1): the table's atoms */
static WINAPI NTST tt_NtQueryInformationAtom(ATOM_ a, int cls, void *buf, ULONG size, ULONG *ret)
{
    NTSTATUS pst = 0;
    if (ret && !tt_probe_write_range(ret, sizeof *ret, &pst)) return (NTST)pst;
    if (size && !tt_probe_write_range(buf, size, &pst)) return (NTST)pst;
    if (cls == 0) {
        const ULONG fixed = offsetof(RTL_ATOM_BASIC, Name);
        if (size < fixed + 2 || !buf) return ST_INVALID_PARAMETER;   /* sizeof(ATOM_BASIC_INFORMATION) */
        ULONG cap = (size - fixed) / 2;   /* characters, NUL included */
        char16_t name[256]; size_t len; ULONG refs = 1, pinned = 1;
        if (a < MAXINTATOM_) {
            if (!a) return ST_INVALID_PARAMETER;
            len = int_name(a, name, 256);
        } else if (!shared_info(0, a, name, &len, &refs, &pinned)) return ST_INVALID_HANDLE;
        if (cap <= 1) {
            RTL_ATOM_BASIC hdr = { (USHORT)refs, (USHORT)pinned, (USHORT)(len * 2), { 0 } };
            WCHAR nul = 0;
            ULONG r = fixed + (ULONG)(len + 1) * 2;
            if (!tt_poke_copy(buf, &hdr, fixed) ||
                (cap && !tt_poke_copy((char *)buf + fixed, &nul, 2)) ||
                (ret && !tt_poke_copy(ret, &r, sizeof r)))
                return (NTST)0xC0000005u;
            return ST_BUFFER_TOO_SMALL;
        }
        size_t k = len < cap ? len : cap - 1;
        RTL_ATOM_BASIC hdr = { (USHORT)refs, (USHORT)pinned, (USHORT)(k * 2), { 0 } };
        WCHAR nul = 0;
        ULONG r = fixed + (ULONG)(k + 1) * 2;
        if (!tt_poke_copy(buf, &hdr, fixed) ||
            (k && !tt_poke_copy((char *)buf + fixed, name, k * 2)) ||
            !tt_poke_copy((char *)buf + fixed + k * 2, &nul, 2) ||
            (ret && !tt_poke_copy(ret, &r, sizeof r)))
            return (NTST)0xC0000005u;
        return ST_SUCCESS;
    }
    if (cls == 1) {
        if (size < 4 || !buf) return ST_INVALID_PARAMETER;
        shared_file *f = shared_map();
        ULONG n = 0, room = (size - 4) / 2;
        ULONG cap = room < MAX_ATOMS ? room : MAX_ATOMS;
        ATOM_ *snap = cap ? (ATOM_ *)malloc((size_t)cap * sizeof(ATOM_)) : nullptr;
        if (cap && !snap) return ST_NO_MEMORY;
        if (f) {
            shared_lock l(f);
            shared_seed_global(f);
            shared_table *t = &f->t[0];
            for (uint32_t i = GLOBAL_ATOM_FIRST; i < t->used && i < MAX_ATOMS; i++)
                if (t->e[i].refs) {
                    if (n < cap) snap[n] = (ATOM_)(MAXINTATOM_ + i);
                    n++;
                }
        }
        ULONG copy_n = n < cap ? n : cap;
        bool ok = tt_poke_copy(buf, &n, sizeof n) &&
                  (!copy_n || tt_poke_copy((char *)buf + 4, snap, (size_t)copy_n * sizeof(ATOM_)));
        free(snap);
        if (!ok) return (NTST)STATUS_ACCESS_VIOLATION;
        if (ret) {
            ULONG r = 4 + n * 2;
            if (!tt_poke_copy(ret, &r, sizeof r)) return (NTST)STATUS_ACCESS_VIOLATION;
        }
        return n > room ? ST_BUFFER_TOO_SMALL : ST_SUCCESS;
    }
    return ST_INVALID_INFO_CLASS;
}

TT_EXPORTS("ntdll", atom_nt,
    TT_X(RtlCreateAtomTable), TT_X(RtlDestroyAtomTable), TT_X(RtlEmptyAtomTable), TT_X(RtlAddAtomToAtomTable),
    TT_X(RtlLookupAtomInAtomTable), TT_X(RtlDeleteAtomFromAtomTable), TT_X(RtlQueryAtomInAtomTable), TT_X(RtlPinAtomInAtomTable),
    TT_X(NtAddAtom), TT_X(NtAddAtomEx), TT_X(NtFindAtom), TT_X(NtDeleteAtom), TT_X(NtQueryInformationAtom),
    { "ZwAddAtom", (void *)tt_NtAddAtom }, { "ZwAddAtomEx", (void *)tt_NtAddAtomEx }, { "ZwFindAtom", (void *)tt_NtFindAtom },
    { "ZwDeleteAtom", (void *)tt_NtDeleteAtom }, { "ZwQueryInformationAtom", (void *)tt_NtQueryInformationAtom })

/* ------------------------------------------------------------------ kernel32 */

/* MAKEINTATOM: true and the atom (0 with ERROR_INVALID_PARAMETER for 0xC000 and up) */
static inline __attribute__((always_inline)) bool integral(const void *p, ATOM_ *atom)
{
    if ((uintptr_t)p >= 0x10000) return false;
    if ((*atom = (ATOM_)(uintptr_t)p) >= MAXINTATOM_) { tt_set_last_error(87); *atom = 0; }
    return true;
}
/* an ANSI name (the ANSI code page) as UTF-16 (at most 255 characters); 0 characters: not convertible
 * (bug: it was read as UTF-8, a 1252 or Shift-JIS name became another atom than its W form) */
static WINAPI __attribute__((noinline, cold)) size_t from_ansi_acp(const char *s, WCHAR *buf)
{
    constexpr size_t MAX_ANSI = MAX_ATOM_LEN * 4 + 1;
    size_t n = 0;
    if (!tt_safe_cstrnlen(s, MAX_ANSI, &n) || !n) return 0;
    char snap[MAX_ANSI];
    if (!tt_peek_copy(snap, s, n)) return 0;
    n = strnlen(snap, n);
    if (!n) return 0;
    int w = tt_acp_to_utf16(snap, (int)n, nullptr, 0);
    if (w <= 0 || w > MAX_ATOM_LEN) return 0;
    int got = tt_acp_to_utf16(snap, (int)n, buf, w);
    if (got <= 0 || got > w) return 0;
    buf[got] = 0;
    return (size_t)got;
}
static inline size_t from_ansi(const char *s, WCHAR *buf)
{
    for (size_t i = 0; i <= MAX_ATOM_LEN; i++) {
        uint8_t b = 0;
        if (!tt_peek_u8(s + i, &b)) return 0;
        if (!b) { buf[i] = 0; return i; }
        if (__builtin_expect(b >= 0x80u, 0)) return from_ansi_acp(s, buf);
        if (i == MAX_ATOM_LEN) return 0;
        buf[i] = b;
    }
    return 0;
}

static inline bool peek_watom_len(const WCHAR *s, size_t *out_len)
{
    for (size_t i = 0; i <= MAX_ATOM_LEN; i++) {
        uint16_t ch = 0;
        if (!tt_peek_u16(s + i, &ch)) return false;
        if (!ch) { *out_len = i; return true; }
    }
    *out_len = MAX_ATOM_LEN + 1;
    return true;
}
static WINAPI __attribute__((noinline)) NTST shared_add_ms(int which, const WCHAR *name, size_t len, ATOM_ *atom)
{
    return shared_add(which, name, len, atom);
}
static WINAPI TT_NOSP ATOM_ tt_GlobalAddAtomW(const WCHAR *s)
{
    ATOM_ a = 0;
    if (integral(s, &a)) return a;
    size_t len = 0;
    if (!peek_watom_len(s, &len)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (!ok_or_error(shared_add_ms(0, s, len, &a))) return 0;
    return a;
}
static WINAPI TT_NOSP ATOM_ tt_GlobalAddAtomA(const char *s)
{
    ATOM_ a = 0;
    if (integral(s, &a)) return a;
    WCHAR w[MAX_ATOM_LEN + 1]; size_t n = from_ansi(s, w);
    if (!n) { tt_set_last_error(87); return 0; }
    if (!ok_or_error(shared_add_ms(0, w, n, &a))) return 0;
    return a;
}
static WINAPI TT_NOSP ATOM_ tt_GlobalAddAtomExW(const WCHAR *s, DWORD f)
{
    if (f & ~2u /* ATOM_FLAG_GLOBAL */) { tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return 0; }
    return tt_GlobalAddAtomW(s);
}
static WINAPI TT_NOSP ATOM_ tt_GlobalAddAtomExA(const char *s, DWORD f)
{
    if (f & ~2u /* ATOM_FLAG_GLOBAL */) { tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return 0; }
    return tt_GlobalAddAtomA(s);
}
static WINAPI TT_NOSP ATOM_ tt_GlobalFindAtomW(const WCHAR *s)
{
    ATOM_ a = 0;
    if (integral(s, &a)) return a;
    size_t len = 0;
    if (!peek_watom_len(s, &len)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (!ok_or_error(shared_find(0, s, len, &a))) return 0;
    return a;
}
static WINAPI TT_NOSP ATOM_ tt_GlobalFindAtomA(const char *s)
{
    ATOM_ a = 0;
    if (integral(s, &a)) return a;
    WCHAR w[MAX_ATOM_LEN + 1]; size_t n = from_ansi(s, w);
    if (!n) { tt_set_last_error(87); return 0; }
    if (!ok_or_error(shared_find(0, w, n, &a))) return 0;
    return a;
}
/* Windows 10.0.26100 returns 0 for an atom that is already gone too, with ERROR_INVALID_HANDLE set */
static WINAPI TT_NOSP ATOM_ tt_GlobalDeleteAtom(ATOM_ a)
{
    if (a >= MAXINTATOM_) ok_or_error(shared_delete(0, a));
    return 0;
}
/* a longer name fills the buffer without a terminator and returns count, setting no error (Windows) */
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
UINT tt_GlobalGetAtomNameW(ATOM_ a, WCHAR *buf, int count)
{
    if (count <= 0) { tt_set_last_error(234 /* ERROR_MORE_DATA */); return 0; }
    if (!buf) { tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return 0; }
    if (!tt_mem_writable(buf, sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    char16_t name[256]; size_t len;
    if (!a) { tt_set_last_error(87); return 0; }
    if (a < MAXINTATOM_) len = int_name(a, name, 256);
    else if (!shared_info(0, a, name, &len, nullptr, nullptr)) { tt_set_last_error(6); return 0; }
    size_t k = len < (size_t)count ? len : (size_t)count;
    if (!tt_mem_writable(buf, (k < (size_t)count ? k + 1 : k) * 2)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    for (size_t j = 0; j < k; j++) buf[j] = (WCHAR)name[j];
    if (k < len) return (UINT)count;
    if (k < (size_t)count) buf[k] = 0;
    return (UINT)k;
}
static WINAPI UINT tt_GlobalGetAtomNameA(ATOM_ a, char *buf, int count)
{
    if (count <= 0) { tt_set_last_error(234); return 0; }
    if (!buf) { tt_set_last_error(87); return 0; }
    if (!tt_mem_writable(buf, 1)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    WCHAR w[MAX_ATOM_LEN + 1];
    UINT wl = tt_GlobalGetAtomNameW(a, w, MAX_ATOM_LEN + 1);
    if (!wl) return 0;
    char t[MAX_ATOM_LEN * 3 + 2];
    int len = tt_utf16_to_acp(w, (int)wl, t, (int)(sizeof t - 1));
    if (len < 0) len = 0;
    int c = len < count - 1 ? len : count - 1;
    t[c] = 0;
    if (!tt_poke_copy(buf, t, (size_t)c + 1)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (len >= count) { tt_set_last_error(234); return 0; }
    return (UINT)len;
}

static DWORD g_local_atom_buckets = 37;
static WINAPI TT_NOSP BOOL tt_InitAtomTable(DWORD n)
{
    DWORD buckets = (n >= 4 && n <= 511) ? n : 37;
    __atomic_store_n(&g_local_atom_buckets, buckets, __ATOMIC_RELEASE);
    return get_local_table() != nullptr ? TRUE : FALSE;
}
static WINAPI TT_NOSP ATOM_ tt_AddAtomW(const WCHAR *s)
{
    ATOM_ a = 0;
    if (integral(s, &a)) return a;
    if (!ok_or_error(local_add(get_local_table(), s, &a))) return 0;
    return a;
}
/* Stack-SBO ANSI -> UTF-16 for AddAtomA/FindAtomA with unbounded heap fallback for >MAX_ATOM_LEN*4 byte inputs. */
static WINAPI __attribute__((noinline, cold)) ATOM_ local_ansi_slow(const char *s, bool add)
{
    size_t slen = 0;
    if (!tt_safe_cstrnlen(s, MAX_ATOM_LEN * 4 + 1, &slen)) { tt_set_last_error(87); return 0; }
    ATOM_ a = 0;
    if (slen <= MAX_ATOM_LEN * 4) {
        char snap[MAX_ATOM_LEN * 4 + 1];
        if (!tt_peek_copy(snap, s, slen)) { tt_set_last_error(87); return 0; }
        slen = strnlen(snap, slen);
        int wlen = slen ? tt_acp_to_utf16(snap, (int)slen, nullptr, 0) : 0;
        if (wlen < 0) { tt_set_last_error(87); return 0; }
        if (wlen > MAX_ATOM_LEN) { tt_set_last_error(add ? 87 : 2); return 0; }
        WCHAR w[MAX_ATOM_LEN + 1];
        if (wlen > 0) {
            int got = tt_acp_to_utf16(snap, (int)slen, w, wlen);
            if (got <= 0 || got > wlen) { tt_set_last_error(87); return 0; }
            w[got] = 0;
            wlen = got;
        } else {
            w[0] = 0;
        }
        bool ok = ok_or_error(add ? local_add(get_local_table(), w, &a) : local_find(get_local_table(), w, &a));
        return ok ? a : 0;
    }
    WCHAR *w = tt_acp2w(s, (int)slen);
    if (!w) { tt_set_last_error(87); return 0; }
    bool ok = ok_or_error(add ? local_add(get_local_table(), w, &a) : local_find(get_local_table(), w, &a));
    free(w);
    return ok ? a : 0;
}
static WINAPI TT_NOSP ATOM_ tt_AddAtomA(const char *s)
{
    ATOM_ a = 0;
    if (integral(s, &a)) return a;
    WCHAR w[MAX_ATOM_LEN + 1];
    for (size_t i = 0; i <= MAX_ATOM_LEN; i++) {
        uint8_t b = 0;
        if (!tt_peek_u8(s + i, &b)) { tt_set_last_error(87); return 0; }
        if (!b) {
            w[i] = 0;
            return ok_or_error(local_add(get_local_table(), w, &a)) ? a : 0;
        }
        if (__builtin_expect(b >= 0x80u, 0)) return local_ansi_slow(s, true);
        if (i == MAX_ATOM_LEN) { tt_set_last_error(87); return 0; }
        w[i] = b;
    }
    return 0;
}
static WINAPI TT_NOSP ATOM_ tt_FindAtomW(const WCHAR *s)
{
    if ((uintptr_t)s > 0 && (uintptr_t)s < MAXINTATOM_) return (ATOM_)(uintptr_t)s;
    ATOM_ a = 0;
    if (!ok_or_error(local_find(get_local_table(), s, &a))) return 0;
    return a;
}
static WINAPI TT_NOSP ATOM_ tt_FindAtomA(const char *s)
{
    ATOM_ a = 0;
    if (integral(s, &a)) return a;
    WCHAR w[MAX_ATOM_LEN + 1];
    for (size_t i = 0; i <= MAX_ATOM_LEN; i++) {
        uint8_t b = 0;
        if (!tt_peek_u8(s + i, &b)) { tt_set_last_error(87); return 0; }
        if (!b) {
            w[i] = 0;
            return ok_or_error(local_find(get_local_table(), w, &a)) ? a : 0;
        }
        if (__builtin_expect(b >= 0x80u, 0)) return local_ansi_slow(s, false);
        if (i == MAX_ATOM_LEN) { tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */); return 0; }
        w[i] = b;
    }
    return 0;
}
static WINAPI TT_NOSP ATOM_ tt_DeleteAtom(ATOM_ a)   /* 0 for a gone atom too (ERROR_INVALID_HANDLE), as GlobalDeleteAtom */
{
    if (a >= MAXINTATOM_) ok_or_error(local_delete_ms(get_local_table(), a));
    return 0;
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
UINT tt_GetAtomNameW(ATOM_ a, WCHAR *buf, int count)
{
    uint32_t ucount = (uint32_t)count;
    if (ucount == 0) { tt_set_last_error(234); return 0; }
    if (!buf) { tt_set_last_error(87); return 0; }
    if (!tt_mem_writable(buf, sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    WCHAR tmp[MAX_ATOM_LEN + 1]; ULONG len = sizeof tmp;
    if (!ok_or_error(local_query(get_local_table(), a, nullptr, nullptr, tmp, &len))) return 0;
    if (ucount == 1) { tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return 0; }
    size_t max_chars = (size_t)ucount - 1;
    if ((size_t)(len / 2) > max_chars) len = (ULONG)(max_chars * 2);
    if (!tt_mem_writable(buf, (size_t)len + sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    size_t nchars = (size_t)(len / 2);
    for (size_t i = 0; i < nchars; i++) buf[i] = tmp[i];
    buf[nchars] = 0;
    return (UINT)nchars;
}
static WINAPI __attribute__((noinline, cold))
UINT get_atom_name_a_slow(const WCHAR *w, UINT wl, char *buf, uint32_t ucount)
{
    char t[MAX_ATOM_LEN * 3 + 2];
    int len = tt_utf16_to_acp(w, (int)wl, t, (int)(sizeof t - 1));
    if (len < 0) len = 0;
    size_t max_chars = (size_t)ucount - 1;
    size_t c = (size_t)len < max_chars ? (size_t)len : max_chars;
    t[c] = 0;
    if (!tt_poke_copy(buf, t, c + 1)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return (UINT)c;
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
UINT tt_GetAtomNameA(ATOM_ a, char *buf, int count)
{
    uint32_t ucount = (uint32_t)count;
    if (ucount == 0) { tt_set_last_error(234); return 0; }
    if (!buf) { tt_set_last_error(87); return 0; }
    WCHAR w[MAX_ATOM_LEN + 1];
    UINT wl = tt_GetAtomNameW(a, w, MAX_ATOM_LEN + 1);
    if (!wl) return 0;
    if (ucount == 1) { tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return 0; }
    for (UINT i = 0; i < wl; i++)
        if (__builtin_expect(w[i] >= 0x80u, 0))
            return get_atom_name_a_slow(w, wl, buf, ucount);
    size_t max_chars = (size_t)ucount - 1;
    size_t c = (size_t)wl < max_chars ? (size_t)wl : max_chars;
    if (!tt_mem_writable(buf, c + 1)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    for (size_t i = 0; i < c; i++) buf[i] = (char)(uint8_t)w[i];
    buf[c] = 0;
    return (UINT)c;
}

/* shlwapi's wrappers (#489, #132, #133) */
static WINAPI TT_NOSP ATOM_ tt_GlobalAddAtomWrapW(const WCHAR *s) { return tt_GlobalAddAtomW(s); }
static WINAPI UINT tt_RegisterClipboardFormatWrapW(const WCHAR *s)
{
    if (!s) { tt_set_last_error(87); return 0; }
    if ((uintptr_t)s >= 0x10000) {
        WCHAR c = 0;
        if (!tt_peek_u16(s, &c)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        if (!c) { tt_set_last_error(87); return 0; }
    }
    return tt_user_atom_add(s);
}
static WINAPI UINT tt_RegisterWindowMessageWrapW(const WCHAR *s) { return tt_RegisterClipboardFormatWrapW(s); }
TT_EXPORTS("shlwapi", atom_shlwapi, TT_X(GlobalAddAtomWrapW), TT_X(RegisterClipboardFormatWrapW), TT_X(RegisterWindowMessageWrapW))

TT_EXPORTS("kernel32", atom,
    TT_X(AddAtomW), TT_X(AddAtomA), TT_X(FindAtomW), TT_X(FindAtomA), TT_X(DeleteAtom), TT_X(GetAtomNameW), TT_X(GetAtomNameA),
    TT_X(GlobalAddAtomW), TT_X(GlobalAddAtomA), TT_X(GlobalAddAtomExW), TT_X(GlobalAddAtomExA), TT_X(GlobalFindAtomW),
    TT_X(GlobalFindAtomA), TT_X(GlobalDeleteAtom), TT_X(GlobalGetAtomNameW), TT_X(GlobalGetAtomNameA), TT_X(InitAtomTable))
