/*
 * Icons and cursors (user32): real objects with pixels, masks and hotspots.
 *
 *  - created from resources (RT_GROUP_ICON/RT_GROUP_CURSOR -> RT_ICON/RT_CURSOR, RT_ANICURSOR),
 *    .ico/.cur/.ani files, CreateIconFromResource(Ex) data (DIB or PNG images), CreateIconIndirect,
 *    CreateIcon and CreateCursor; LookupIconIdFromDirectory(Ex) picks the best directory entry;
 *  - GetIconInfo(Ex) hands out fresh mask/colour bitmaps, CopyIcon/CopyImage duplicate and scale;
 *  - DrawIconEx alpha-blends 32-bit images and uses AND/XOR masks otherwise (so inverting cursors
 *    invert on screen, as on Windows);
 *  - SetCursor shows custom cursors through a Wayland cursor surface (premultiplied ARGB); system
 *    cursors (IDC_*) stay cursor-shape-v1 shapes.
 *
 * LoadIcon/LoadCursor and LR_SHARED images are shared: one object per module and name, never
 * destroyed by DestroyIcon. Animated cursors (.ani, RT_ANICURSOR) keep every frame with the
 * sequence and rates of the file: SetCursor plays them on a timer thread, DrawIconEx draws the step
 * it is asked for.
 */
#include "titania.h"
#include "util/byte_lock.h"
#include "util/rwlock.h"
#include "util/dib.h"
#include "util/fd_io.h"
#include "util/endian.h"
#include "util/acp_cut.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/unflocked_mmap.h"
#include "util/sysv_lock.h"
#include <png.h>
#include <algorithm>
#include <atomic>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <memory>
#include <time.h>
#include <pthread.h>
#include <string>
#include <type_traits>
#include <vector>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <new>

typedef HANDLE HBITMAP;
typedef HANDLE HBRUSH;
typedef HANDLE HGDIOBJ;
struct RECT { LONG left, top, right, bottom; };
typedef std::basic_string<WCHAR> wstring16;

bool tt_wl_available(void);             /* wayland.cpp */
void tt_wl_set_cursor_shape(int idc);   /* wayland_input.cpp */
void tt_wl_set_cursor_image(const uint32_t *premul, int w, int h, int hx, int hy);   /* wayland_input.cpp */
bool tt_wl_try_set_cached_cursor(uintptr_t handle, uint64_t gen, int w, int h, int hx, int hy);   /* wayland_input.cpp */
void tt_wl_set_cursor_image_keyed(uintptr_t handle, uint64_t gen, const uint32_t *premul, int w, int h, int hx, int hy);   /* wayland_input.cpp */
#ifdef FUZZ_NO_EXPORTS
void tt_wl_invalidate_cursor_cache(uintptr_t handle, uint64_t gen);
static inline void tt_wl_invalidate_cursor_cache(uintptr_t handle, uint64_t gen, uint64_t) { tt_wl_invalidate_cursor_cache(handle, gen); }
#else
void tt_wl_invalidate_cursor_cache(uintptr_t handle, uint64_t gen, uint64_t gen_count = 1);   /* wayland_input.cpp */
#endif
extern "C" { void tt_win32u_icon_destroyed(HICON h); }   /* win32u_ext.cpp */
extern uint64_t tt_proc_start(pid_t pid);
extern bool tt_proc_alive(pid_t pid, uint64_t start);
extern bool tt_pid_alive(pid_t pid);
extern const char *tt_rt_dir(void);
extern uint64_t tt_pidns_id(void);
std::atomic<uint64_t> tt_cursoricon_epoch_val{ 1 };

namespace {
constexpr DWORD ERROR_INVALID_CURSOR_HANDLE_ = 1402, ERROR_INVALID_ICON_HANDLE_ = 1414, ERROR_RESOURCE_NAME_NOT_FOUND_ = 1814,
    ERROR_RESOURCE_TYPE_NOT_FOUND_ = 1813, ERROR_INVALID_PARAMETER_ = 87, ERROR_FILE_NOT_FOUND_ = 2, ERROR_INVALID_DATA_ = 13;
enum : UINT { LR_DEFAULTCOLOR = 0, LR_MONOCHROME = 1, LR_LOADFROMFILE = 0x10, LR_DEFAULTSIZE = 0x40, LR_SHARED = 0x8000, LR_COPYDELETEORG = 8, LR_COPYRETURNORG = 4 };
enum : UINT { DI_MASK = 1, DI_IMAGE = 2, DI_NORMAL = 3, DI_COMPAT = 4, DI_DEFAULTSIZE = 8 };

template <typename T>
struct px_buf {
    std::unique_ptr<T[]> ptr;
    size_t n = 0;
    px_buf() = default;
    px_buf(px_buf &&) noexcept = default;
    px_buf &operator=(px_buf &&) noexcept = default;
    px_buf(const px_buf &) = delete;
    px_buf &operator=(const px_buf &) = delete;
    T *data() { return ptr.get(); }
    const T *data() const { return ptr.get(); }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
    T *begin() { return ptr.get(); }
    T *end() { return ptr.get() + n; }
    const T *begin() const { return ptr.get(); }
    const T *end() const { return ptr.get() + n; }
    T &operator[](size_t i) { return ptr[i]; }
    const T &operator[](size_t i) const { return ptr[i]; }
    void swap(px_buf &o) noexcept { ptr.swap(o.ptr); std::swap(n, o.n); }
    bool assign_zero(size_t cnt) {
        if (!cnt) { ptr.reset(); n = 0; return true; }
        size_t bytes = 0;
        if (!tt::checked_mul(cnt, sizeof(T), &bytes) || !tt::can_alloc_hw(bytes)) return false;
        std::unique_ptr<T[]> p(new (std::nothrow) T[cnt]());
        if (!p) return false;
        ptr = std::move(p);
        n = cnt;
        return true;
    }
    bool copy_from(const px_buf &o) {
        if (!o.n) { ptr.reset(); n = 0; return true; }
        size_t bytes = 0;
        if (!tt::checked_mul(o.n, sizeof(T), &bytes)) return false;
        std::unique_ptr<T[]> p(new (std::nothrow) T[o.n]);
        if (!p) return false;
        memcpy(p.get(), o.ptr.get(), bytes);
        ptr = std::move(p);
        n = o.n;
        return true;
    }
    bool operator==(const px_buf &o) const {
        return n == o.n && (!n || memcmp(ptr.get(), o.ptr.get(), n * sizeof(T)) == 0);
    }
    bool operator!=(const px_buf &o) const { return !(*this == o); }
};

struct icon_obj {
    uint32_t refs = 1;                        /* under icons_lock (table slot holds 1) */
    int w = 0, h = 0, hx = 0, hy = 0, mask_h = 0;
    int shm_slot = -1;
    uint64_t gen = 0;
    int8_t blank_state = -1;                  /* cached once under icons_lock (-1 unknown, 0 visible, 1 blank) */
    uint8_t destroyed = 0;                    /* atomic: set on table removal so animate() stops caching */
    bool is_icon = true;
    px_buf<uint32_t> argb;                    /* 0xAARRGGBB, straight alpha, top-down */
    px_buf<uint8_t> and_mask;                 /* 1 = transparent; w x h, one byte per pixel */
    px_buf<uint8_t> xor_mono;                 /* monochrome images: the XOR plane (1 = white), else empty */
    px_buf<uint8_t> extra_mask;               /* odd-height mono mask trailing row, if any */
    bool alpha = false;                       /* argb carries real alpha */
    bool shared = false;
    HMODULE module = nullptr;
    bool orphan = false;                      /* module was unloaded: its address says nothing any more */
    wstring16 res_name; WORD res_id = 0;
    std::vector<icon_obj> frames;             /* animated cursors: the frames, */
    std::vector<int> seq, rate_ms, rate_jiffies;   /* and per step the frame and its time (ms, 1/60 s) */
    std::vector<HICON> frame_handles;         /* lazily materialized per-frame HCURSORs for GetCursorFrameInfo */
};
bool clone_icon_obj(const icon_obj &src, icon_obj *dst, bool with_frames = true)
{
    dst->refs = 1;
    dst->w = src.w; dst->h = src.h; dst->hx = src.hx; dst->hy = src.hy; dst->mask_h = src.mask_h;
    dst->shm_slot = -1; dst->gen = 0; dst->blank_state = src.blank_state; dst->destroyed = 0;
    dst->is_icon = src.is_icon; dst->alpha = src.alpha; dst->shared = false;
    dst->module = src.module; dst->orphan = src.orphan;
    dst->res_name = src.res_name; dst->res_id = src.res_id;
    if (!dst->argb.copy_from(src.argb) || !dst->and_mask.copy_from(src.and_mask) ||
        !dst->xor_mono.copy_from(src.xor_mono) || !dst->extra_mask.copy_from(src.extra_mask))
        return false;
    if (with_frames) {
        dst->seq = src.seq; dst->rate_ms = src.rate_ms; dst->rate_jiffies = src.rate_jiffies;
        dst->frames.clear();
        for (const icon_obj &f : src.frames) {
            icon_obj cf;
            if (!clone_icon_obj(f, &cf, false)) return false;
            dst->frames.push_back(std::move(cf));
        }
    }
    return true;
}
pthread_rwlock_t icons_lock = PTHREAD_RWLOCK_INITIALIZER;
std::vector<icon_obj *> icons;                /* handle = my_icon_base + 4 * index */
std::vector<uint32_t> icon_free_slots;        /* O(1) free-list under icons_lock */
uint64_t icon_next_gen = 0;                   /* under icons_lock: monotonic generation across slot reuse */
auto &icon_epoch = tt_cursoricon_epoch_val;   /* bumped on add/destroy so SetCursor skips locking when unchanged */
constexpr uintptr_t ICON_BASE = 0x00E00000;
constexpr uintptr_t ICON_STRIDE = 0x8000;     /* 8192 concurrent icons/cursors per process */
constexpr uintptr_t ICON_MAX_END = 0x40000000u; /* >32k simultaneous live processes in 32-bit handle space */

/* Session-shared cursor snapshot table for cross-process GetIconInfo / DestroyCursor (ERROR_DESTROY_OBJECT_OF_OTHER_THREAD).
 * Inline slots handle <=64x64 fast path; larger HiDPI icons and >64 concurrent icons spill to per-handle blobs in tt_rt_dir(). */
constexpr uint32_t SHM_CUR_MAGIC = 0x54544332u;      /* "TTC2" */
constexpr uint32_t SHM_CUR_BLOB_MAGIC = 0x54544342u; /* "TTCB" */
constexpr size_t SHM_CUR_SLOTS = 64;
constexpr int SHM_CUR_MAX_DIM = 64;
constexpr size_t SHM_PROC_INIT = 256;
constexpr int SHM_SLOT_BLOB = -2;
struct shm_proc_slot {
    uint32_t pid;
    uint32_t pad;
    uint64_t start_time;
};
static_assert(sizeof(shm_proc_slot) == 16 && offsetof(shm_proc_slot, start_time) == 8, "fixed 32/64-bit shm_proc_slot layout");
struct shm_cursor_slot {
    uint32_t seq;
    uint32_t owner_pid;
    uint64_t owner_start;
    uint32_t handle;
    int32_t w, h, hx, hy, mask_h;
    uint8_t is_icon, has_color, alpha, pad;
    uint32_t pad2;
    uint32_t argb[SHM_CUR_MAX_DIM * SHM_CUR_MAX_DIM];
    uint8_t and_mask[SHM_CUR_MAX_DIM * SHM_CUR_MAX_DIM];
    uint8_t xor_mono[SHM_CUR_MAX_DIM * SHM_CUR_MAX_DIM];
};
static_assert(sizeof(shm_cursor_slot) == 24624 && offsetof(shm_cursor_slot, owner_start) == 8 && offsetof(shm_cursor_slot, argb) == 48,
              "fixed 32/64-bit shm_cursor_slot layout");
struct shm_cursor_table {
    uint32_t magic;
    uint32_t proc_cap;
    shm_cursor_slot slots[SHM_CUR_SLOTS];
};
static_assert(sizeof(shm_cursor_table) == 8 + SHM_CUR_SLOTS * sizeof(shm_cursor_slot) && offsetof(shm_cursor_table, slots) == 8,
              "fixed 32/64-bit shm_cursor_table layout");
struct shm_cursor_blob_hdr {
    uint32_t magic;
    uint32_t owner_pid;
    uint64_t owner_start;
    uint32_t handle;
    int32_t w, h, hx, hy, mask_h;
    uint8_t is_icon, has_color, alpha, pad;
    uint32_t argb_bytes;
    uint32_t and_bytes;
    uint32_t xor_bytes;
};
static_assert(sizeof(shm_cursor_blob_hdr) == 56 && offsetof(shm_cursor_blob_hdr, owner_start) == 8 && offsetof(shm_cursor_blob_hdr, xor_bytes) == 52,
              "fixed 32/64-bit shm_cursor_blob_hdr layout");
struct shm_foreign_icon {
    int32_t w = 0, h = 0, hx = 0, hy = 0, mask_h = 0;
    bool is_icon = false, has_color = false, alpha = false;
    px_buf<uint32_t> argb;
    px_buf<uint8_t> and_mask;
    px_buf<uint8_t> xor_mono;
};
static pthread_once_t shm_cur_once = PTHREAD_ONCE_INIT;
static shm_cursor_table *shm_cur = nullptr;
static size_t shm_cur_map_sz = 0;
static int shm_cur_fd = -1;
static uint32_t my_proc_slot = 0;
static uint32_t my_cur_pid = 0;
static uint64_t my_cur_start = 0;
static uintptr_t my_icon_base = ICON_BASE;

static inline bool cur_owner_dead(uint32_t pid, uint64_t start)
{
    if (!pid) return true;
    if (start) return !tt_proc_alive((pid_t)pid, start);
    return !tt_pid_alive((pid_t)pid);
}
static int cur_open_blob_dir(bool create)
{
    const char *rt = tt_rt_dir();
    if (!rt || !*rt) return -1;
    char dir[192];
    int n = snprintf(dir, sizeof dir, "%s/cur-%016llx-%llx", rt,
                     (unsigned long long)tt_prefix_hash(), (unsigned long long)tt_pidns_id());
    if (n <= 0 || (size_t)n >= sizeof dir) return -1;
    if (create && mkdir(dir, 0700) != 0 && errno != EEXIST) return -1;
    int fd;
    do { fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); }
    while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 077) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}
static void cur_sweep_stale_blobs_locked(void)
{
    int dfd = cur_open_blob_dir(false);
    if (dfd < 0) return;
    DIR *d = fdopendir(dfd);
    if (!d) { close(dfd); return; }
    int dir_fd = dirfd(d);
    while (struct dirent *e = readdir(d)) {
        const char *nm = e->d_name;
        if (nm[0] == '.' && (nm[1] == '\0' || (nm[1] == '.' && nm[2] == '\0'))) continue;
        if (const char *dot = strstr(nm, ".t")) {
            char *end = nullptr;
            unsigned long tpid = strtoul(dot + 2, &end, 10);
            if (tpid > 0 && end && (*end == '.' || *end == '\0') && !tt_pid_alive((pid_t)tpid))
                unlinkat(dir_fd, nm, 0);
            continue;
        }
        if (strlen(nm) == 8 && strspn(nm, "0123456789abcdef") == 8) {
            int bfd;
            do { bfd = openat(dir_fd, nm, O_RDONLY | O_NOFOLLOW | O_CLOEXEC); }
            while (bfd < 0 && errno == EINTR);
            if (bfd >= 0) {
                shm_cursor_blob_hdr hdr = {};
                bool dead = !tt_read_all_fd(bfd, &hdr, sizeof hdr) ||
                            hdr.magic != SHM_CUR_BLOB_MAGIC ||
                            cur_owner_dead(hdr.owner_pid, hdr.owner_start);
                close(bfd);
                if (dead) unlinkat(dir_fd, nm, 0);
            }
        }
    }
    closedir(d);
}
static void shm_cur_atexit(void)
{
    shm_cursor_table *t = shm_cur;
    uint32_t me = my_cur_pid;
    uint64_t my_start = my_cur_start;
    uintptr_t base = __atomic_load_n(&my_icon_base, __ATOMIC_ACQUIRE);
    uint32_t ps = my_proc_slot;
    if (!t || !me || !ps) return;
    /* Unlink this process's remaining spill blobs & temps before releasing our proc slot so nobody can reuse base. */
    int dfd = cur_open_blob_dir(false);
    if (dfd >= 0) {
        DIR *d = fdopendir(dfd);
        if (!d) {
            close(dfd);
        } else {
            int dir_fd = dirfd(d);
            char tmp_tag[24];
            snprintf(tmp_tag, sizeof tmp_tag, ".t%u.", (unsigned)me);
            while (struct dirent *e = readdir(d)) {
                const char *nm = e->d_name;
                if (strstr(nm, tmp_tag)) {
                    unlinkat(dir_fd, nm, 0);
                    continue;
                }
                if (strlen(nm) == 8 && strspn(nm, "0123456789abcdef") == 8) {
                    uintptr_t hv = (uintptr_t)strtoul(nm, nullptr, 16);
                    if (hv >= base && hv < base + ICON_STRIDE) unlinkat(dir_fd, nm, 0);
                }
            }
            closedir(d);
        }
    }
    for (size_t i = 0; i < SHM_CUR_SLOTS; i++) {
        shm_cursor_slot &s = t->slots[i];
        if (__atomic_load_n(&s.owner_pid, __ATOMIC_ACQUIRE) == me &&
            __atomic_load_n(&s.owner_start, __ATOMIC_RELAXED) == my_start) {
            uint32_t seq = __atomic_load_n(&s.seq, __ATOMIC_RELAXED);
            __atomic_store_n(&s.seq, (seq & ~1u) + 1u, __ATOMIC_RELEASE);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            __atomic_store_n(&s.handle, 0u, __ATOMIC_RELAXED);
            __atomic_store_n(&s.owner_start, 0ull, __ATOMIC_RELAXED);
            __atomic_store_n(&s.owner_pid, 0u, __ATOMIC_RELAXED);
            __atomic_store_n(&s.seq, (seq & ~1u) + 2u, __ATOMIC_RELEASE);
        }
    }
    size_t idx = (size_t)(ps - 1u);
    if (shm_cur_map_sz >= sizeof(shm_cursor_table) + (idx + 1u) * sizeof(shm_proc_slot)) {
        auto *procs = (shm_proc_slot *)((char *)t + sizeof(shm_cursor_table));
        if (__atomic_load_n(&procs[idx].pid, __ATOMIC_ACQUIRE) == me &&
            __atomic_load_n(&procs[idx].start_time, __ATOMIC_RELAXED) == my_start) {
            __atomic_store_n(&procs[idx].start_time, 0ull, __ATOMIC_RELEASE);
            __atomic_store_n(&procs[idx].pid, 0u, __ATOMIC_RELEASE);
        }
    }
}
static void shm_cur_init_once(void)
{
    char name[96];
    uint64_t cookie = 0;
    int fd = tt_session_shm_name(name, sizeof name, "cursors2", &cookie) ? tt_session_shm_open(name) : -1;
    if (fd < 0) return;
    bool ok_init = false;
    {
        tt_nosuspend_enter();
        if (!tt_byte_lock_wait(fd, 0, F_WRLCK)) {
            tt_nosuspend_leave();
            close(fd);
            return;
        }
        struct WrGuard {
            int fd;
            bool keep = false;
            ~WrGuard() {
                tt_byte_lock(fd, 0, F_UNLCK);
                tt_nosuspend_leave();
                if (!keep) close(fd);
            }
        } wr_guard{ fd };
        struct stat st = {};
        if (fstat(fd, &st) != 0 || st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)SIZE_MAX) return;
        constexpr size_t base_sz = sizeof(shm_cursor_table) + SHM_PROC_INIT * sizeof(shm_proc_slot);
        size_t map_sz = (uint64_t)st.st_size > (uint64_t)base_sz ? (size_t)st.st_size : base_sz;
        if ((uint64_t)st.st_size < (uint64_t)map_sz && !tt_fd_fill(fd, map_sz)) return;
        void *p = tt::mmap_unflocked(fd, map_sz, PROT_READ | PROT_WRITE);
        if (p == MAP_FAILED) return;
        shm_cursor_table *t = (shm_cursor_table *)p;
        uint32_t expected = 0;
        bool ok = __atomic_compare_exchange_n(&t->magic, &expected, SHM_CUR_MAGIC, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ||
                  expected == SHM_CUR_MAGIC;
        if (!ok) {
            munmap(p, map_sz);
            return;
        }
        /* Sweep dead-owner spill blobs & stale .t* temps under F_WRLCK before any dead proc slot can be reused. */
        cur_sweep_stale_blobs_locked();
        size_t cap = (map_sz - sizeof(shm_cursor_table)) / sizeof(shm_proc_slot);
        auto *procs = (shm_proc_slot *)((char *)p + sizeof(shm_cursor_table));
        uint32_t me = tt_self_pid();
        uint64_t my_start = tt_proc_start((pid_t)me);
        uint32_t ps = 0;
        for (size_t i = 0; i < cap; i++) {
            uint32_t op = __atomic_load_n(&procs[i].pid, __ATOMIC_ACQUIRE);
            uint64_t os = __atomic_load_n(&procs[i].start_time, __ATOMIC_ACQUIRE);
            if (op == 0 || cur_owner_dead(op, os)) {
                __atomic_store_n(&procs[i].start_time, my_start, __ATOMIC_RELEASE);
                __atomic_store_n(&procs[i].pid, me, __ATOMIC_RELEASE);
                ps = (uint32_t)(i + 1u);
                break;
            }
        }
        if (!ps) {
            constexpr size_t max_ps = (ICON_MAX_END - ICON_BASE) / ICON_STRIDE - 1u;
            size_t new_cap = cap < max_ps / 2u ? cap * 2u : max_ps;
            if (new_cap > cap) {
                size_t new_sz = sizeof(shm_cursor_table) + new_cap * sizeof(shm_proc_slot);
                munmap(p, map_sz);
                if (tt_fd_fill(fd, new_sz)) {
                    p = tt::mmap_unflocked(fd, new_sz, PROT_READ | PROT_WRITE);
                    if (p != MAP_FAILED) {
                        map_sz = new_sz;
                        t = (shm_cursor_table *)p;
                        procs = (shm_proc_slot *)((char *)p + sizeof(shm_cursor_table));
                        __atomic_store_n(&procs[cap].start_time, my_start, __ATOMIC_RELEASE);
                        __atomic_store_n(&procs[cap].pid, me, __ATOMIC_RELEASE);
                        ps = (uint32_t)(cap + 1u);
                        cap = new_cap;
                    } else {
                        p = nullptr;
                    }
                } else {
                    p = nullptr;
                }
            }
        }
        if (p) __atomic_store_n(&t->proc_cap, (uint32_t)cap, __ATOMIC_RELEASE);
        if (!p || !ps) {
            if (p) munmap(p, map_sz);
            return;
        }
        shm_cur = t;
        shm_cur_map_sz = map_sz;
        shm_cur_fd = fd; /* pin fd open for process lifetime so LOCK_SH protects the table from sweep_stale_tables */
        my_proc_slot = ps;
        my_cur_pid = me;
        my_cur_start = my_start;
        __atomic_store_n(&my_icon_base, ICON_BASE + (uintptr_t)ps * ICON_STRIDE, __ATOMIC_RELEASE);
        wr_guard.keep = true;
        ok_init = true;
    }
    if (ok_init) atexit(shm_cur_atexit);
}
static shm_cursor_table *shm_cur_get(void)
{
    pthread_once(&shm_cur_once, shm_cur_init_once);
    return shm_cur;
}
static inline bool icon_index(HICON h, size_t *idx)
{
    uintptr_t base = __atomic_load_n(&my_icon_base, __ATOMIC_ACQUIRE);
    uintptr_t v = (uintptr_t)h;
    if (v < base || v >= base + ICON_STRIDE || ((v - base) & 3u)) return false;
    *idx = (size_t)((v - base) / 4u);
    return true;
}
static inline HICON icon_handle(size_t idx)
{
    return (HICON)(__atomic_load_n(&my_icon_base, __ATOMIC_ACQUIRE) + 4u * idx);
}
static inline bool shm_valid_handle(HICON h)
{
    uintptr_t v = (uintptr_t)h;
    return v >= ICON_BASE && v < ICON_MAX_END && (v & 3u) == 0;
}

static int shm_publish_blob(HICON h, const icon_obj *o, uint32_t pid, uint64_t start)
{
    size_t px = 0, argb_sz = 0;
    if (!tt::checked_mul((size_t)o->w, (size_t)o->h, &px) || !tt::checked_mul(px, 4u, &argb_sz)) return -1;
    bool has_color = o->xor_mono.empty();
    size_t argb_bytes = (has_color && o->argb.size() >= px) ? argb_sz : 0;
    size_t and_bytes = o->and_mask.size() >= px ? px : 0;
    size_t xor_bytes = (!has_color && o->xor_mono.size() >= px) ? px : 0;
    if (argb_bytes > UINT32_MAX || and_bytes > UINT32_MAX || xor_bytes > UINT32_MAX) return -1;
    int dfd = cur_open_blob_dir(true);
    if (dfd < 0) return -1;
    uint32_t hv = (uint32_t)(uintptr_t)h;
    char dst[16], tmp[48];
    snprintf(dst, sizeof dst, "%08x", hv);
    snprintf(tmp, sizeof tmp, "%08x.t%u.%llu", hv, (unsigned)pid, (unsigned long long)o->gen);
    int fd;
    do { fd = openat(dfd, tmp, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600); }
    while (fd < 0 && errno == EINTR);
    if (fd < 0) { close(dfd); return -1; }
    shm_cursor_blob_hdr hdr = {};
    hdr.magic = SHM_CUR_BLOB_MAGIC;
    hdr.owner_pid = pid;
    hdr.owner_start = start;
    hdr.handle = hv;
    hdr.w = o->w; hdr.h = o->h; hdr.hx = o->hx; hdr.hy = o->hy; hdr.mask_h = o->mask_h;
    hdr.is_icon = o->is_icon ? 1 : 0;
    hdr.has_color = has_color ? 1 : 0;
    hdr.alpha = o->alpha ? 1 : 0;
    hdr.argb_bytes = (uint32_t)argb_bytes;
    hdr.and_bytes = (uint32_t)and_bytes;
    hdr.xor_bytes = (uint32_t)xor_bytes;
    bool ok = tt_write_all_fd(fd, &hdr, sizeof hdr) &&
              (!argb_bytes || tt_write_all_fd(fd, o->argb.data(), argb_bytes)) &&
              (!and_bytes || tt_write_all_fd(fd, o->and_mask.data(), and_bytes)) &&
              (!xor_bytes || tt_write_all_fd(fd, o->xor_mono.data(), xor_bytes));
    close(fd);
    if (!ok || renameat(dfd, tmp, dfd, dst) != 0) {
        unlinkat(dfd, tmp, 0);
        close(dfd);
        return -1;
    }
    close(dfd);
    return SHM_SLOT_BLOB;
}
static int shm_publish(HICON h, const icon_obj *o)
{
    shm_cursor_table *t = shm_cur_get();
    if (!t || !o || o->shared || o->w <= 0 || o->h <= 0) return -1;
    uint32_t pid = tt_self_pid();
    uint64_t start = tt_proc_start((pid_t)pid);
    uint32_t hv = (uint32_t)(uintptr_t)h;
    if (o->w <= SHM_CUR_MAX_DIM && o->h <= SHM_CUR_MAX_DIM) {
        for (size_t i = 0; i < SHM_CUR_SLOTS; i++) {
            shm_cursor_slot &s = t->slots[i];
            uint32_t s1 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
            if (s1 & 1u) continue;
            uint32_t cur = __atomic_load_n(&s.owner_pid, __ATOMIC_RELAXED);
            uint64_t cur_start = __atomic_load_n(&s.owner_start, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&s.seq, __ATOMIC_ACQUIRE) != s1) continue;
            if (cur != 0 && (cur == pid || !cur_owner_dead(cur, cur_start))) continue;
            if (!__atomic_compare_exchange_n(&s.seq, &s1, s1 + 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) continue;
            __atomic_store_n(&s.owner_pid, pid, __ATOMIC_RELAXED);
            __atomic_store_n(&s.owner_start, start, __ATOMIC_RELAXED);
            __atomic_store_n(&s.handle, hv, __ATOMIC_RELAXED);
            s.w = o->w; s.h = o->h; s.hx = o->hx; s.hy = o->hy; s.mask_h = o->mask_h;
            s.is_icon = o->is_icon ? 1 : 0;
            s.has_color = o->xor_mono.empty() ? 1 : 0;
            s.alpha = o->alpha ? 1 : 0;
            size_t px = (size_t)o->w * (size_t)o->h;
            if (o->argb.size() >= px) memcpy(s.argb, o->argb.data(), px * 4);
            if (o->and_mask.size() >= px) memcpy(s.and_mask, o->and_mask.data(), px);
            if (!o->xor_mono.empty() && o->xor_mono.size() >= px) memcpy(s.xor_mono, o->xor_mono.data(), px);
            __atomic_store_n(&s.seq, s1 + 2u, __ATOMIC_RELEASE);
            return (int)i;
        }
    }
    return shm_publish_blob(h, o, pid, start);
}
static void shm_unpublish(int slot, HICON h)
{
    if (slot == SHM_SLOT_BLOB) {
        int dfd = cur_open_blob_dir(false);
        if (dfd >= 0) {
            char dst[16];
            snprintf(dst, sizeof dst, "%08x", (uint32_t)(uintptr_t)h);
            unlinkat(dfd, dst, 0);
            close(dfd);
        }
        return;
    }
    if (slot < 0 || (size_t)slot >= SHM_CUR_SLOTS || !shm_cur) return;
    shm_cursor_slot &s = shm_cur->slots[slot];
    uint32_t pid = tt_self_pid();
    if (__atomic_load_n(&s.owner_pid, __ATOMIC_ACQUIRE) == pid) {
        uint32_t seq = __atomic_load_n(&s.seq, __ATOMIC_RELAXED);
        __atomic_store_n(&s.seq, (seq & ~1u) + 1u, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&s.handle, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&s.owner_start, 0ull, __ATOMIC_RELAXED);
        __atomic_store_n(&s.owner_pid, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&s.seq, (seq & ~1u) + 2u, __ATOMIC_RELEASE);
    }
}
static bool shm_read_blob(HICON h, shm_foreign_icon *out)
{
    int dfd = cur_open_blob_dir(false);
    if (dfd < 0) return false;
    uint32_t hv = (uint32_t)(uintptr_t)h;
    char dst[16];
    snprintf(dst, sizeof dst, "%08x", hv);
    int fd;
    do { fd = openat(dfd, dst, O_RDONLY | O_NOFOLLOW | O_CLOEXEC); }
    while (fd < 0 && errno == EINTR);
    if (fd < 0) { close(dfd); return false; }
    struct stat st = {};
    shm_cursor_blob_hdr hdr = {};
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == getuid() && (st.st_mode & 077) == 0 &&
              tt_read_all_fd(fd, &hdr, sizeof hdr) &&
              hdr.magic == SHM_CUR_BLOB_MAGIC && hdr.handle == hv && hdr.owner_pid != 0;
    if (!ok) { close(fd); close(dfd); return false; }
    uint32_t me = tt_self_pid();
    if (hdr.owner_pid == me) { close(fd); close(dfd); return false; }
    if (cur_owner_dead(hdr.owner_pid, hdr.owner_start)) {
        close(fd);
        close(dfd);
        return false;
    }
    if (!out) { close(fd); close(dfd); return true; }
    size_t px = 0, argb_need = 0;
    uint64_t expected_sz = (uint64_t)sizeof hdr + hdr.argb_bytes + hdr.and_bytes + hdr.xor_bytes;
    if (hdr.w <= 0 || hdr.h <= 0 ||
        !tt::checked_mul((size_t)hdr.w, (size_t)hdr.h, &px) ||
        !tt::checked_mul(px, 4u, &argb_need) ||
        (hdr.argb_bytes != 0 && hdr.argb_bytes != argb_need) ||
        (hdr.and_bytes != 0 && hdr.and_bytes != px) ||
        (hdr.xor_bytes != 0 && hdr.xor_bytes != px) ||
        (uint64_t)st.st_size != expected_sz) {
        close(fd); close(dfd); return false;
    }
    out->w = hdr.w; out->h = hdr.h; out->hx = hdr.hx; out->hy = hdr.hy; out->mask_h = hdr.mask_h;
    out->is_icon = hdr.is_icon != 0;
    out->has_color = hdr.has_color != 0;
    out->alpha = hdr.alpha != 0;
    bool read_ok = true;
    if (out->has_color) {
        read_ok = out->argb.assign_zero(px) && (!hdr.argb_bytes || tt_read_all_fd(fd, out->argb.data(), hdr.argb_bytes));
    } else if (hdr.argb_bytes) {
        read_ok = lseek(fd, (off_t)hdr.argb_bytes, SEEK_CUR) >= 0;
    }
    if (read_ok) read_ok = out->and_mask.assign_zero(px) && (!hdr.and_bytes || tt_read_all_fd(fd, out->and_mask.data(), hdr.and_bytes));
    if (read_ok && !out->has_color) read_ok = out->xor_mono.assign_zero(px) && (!hdr.xor_bytes || tt_read_all_fd(fd, out->xor_mono.data(), hdr.xor_bytes));
    close(fd);
    close(dfd);
    return read_ok;
}
static bool shm_has_foreign(HICON h)
{
    if (!shm_valid_handle(h)) return false;
    shm_cursor_table *t = shm_cur_get();
    if (!t) return false;
    uint32_t pid = tt_self_pid();
    uint32_t hv = (uint32_t)(uintptr_t)h;
    for (size_t i = 0; i < SHM_CUR_SLOTS; i++) {
        shm_cursor_slot &s = t->slots[i];
        uint32_t s1 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
        if (s1 & 1u) continue;
        uint32_t op = __atomic_load_n(&s.owner_pid, __ATOMIC_RELAXED);
        uint64_t os = __atomic_load_n(&s.owner_start, __ATOMIC_RELAXED);
        uint32_t sh = __atomic_load_n(&s.handle, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t s2 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
        if (s1 == s2 && op != 0 && op != pid && sh == hv && !cur_owner_dead(op, os))
            return true;
    }
    return shm_read_blob(h, nullptr);
}
static bool shm_read_foreign(HICON h, shm_foreign_icon *out)
{
    if (!shm_valid_handle(h) || !out) return false;
    shm_cursor_table *t = shm_cur_get();
    if (!t) return false;
    uint32_t pid = tt_self_pid();
    uint32_t hv = (uint32_t)(uintptr_t)h;
    for (size_t i = 0; i < SHM_CUR_SLOTS; i++) {
        shm_cursor_slot &s = t->slots[i];
        uint32_t op = __atomic_load_n(&s.owner_pid, __ATOMIC_ACQUIRE);
        if (op == 0 || op == pid) continue;
        for (int tries = 0; tries < 4; tries++) {
            uint32_t s1 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
            if (s1 & 1u) continue;
            if (__atomic_load_n(&s.handle, __ATOMIC_RELAXED) != hv ||
                __atomic_load_n(&s.owner_pid, __ATOMIC_RELAXED) != op) break;
            uint64_t os = __atomic_load_n(&s.owner_start, __ATOMIC_RELAXED);
            int32_t w = s.w, hh = s.h, hx = s.hx, hy = s.hy, mask_h = s.mask_h;
            uint8_t is_icon = s.is_icon, has_color = s.has_color, alpha = s.alpha;
            if (w <= 0 || w > SHM_CUR_MAX_DIM || hh <= 0 || hh > SHM_CUR_MAX_DIM) break;
            size_t px = (size_t)w * (size_t)hh;
            if (!out->and_mask.assign_zero(px)) return false;
            if (has_color ? !out->argb.assign_zero(px) : !out->xor_mono.assign_zero(px)) return false;
            if (has_color) memcpy(out->argb.data(), s.argb, px * 4);
            else memcpy(out->xor_mono.data(), s.xor_mono, px);
            memcpy(out->and_mask.data(), s.and_mask, px);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            uint32_t s2 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
            if (s1 == s2 && __atomic_load_n(&s.owner_pid, __ATOMIC_RELAXED) == op &&
                __atomic_load_n(&s.handle, __ATOMIC_RELAXED) == hv && !cur_owner_dead(op, os)) {
                out->w = w; out->h = hh; out->hx = hx; out->hy = hy; out->mask_h = mask_h;
                out->is_icon = is_icon != 0;
                out->has_color = has_color != 0;
                out->alpha = alpha != 0;
                return true;
            }
        }
    }
    return shm_read_blob(h, out);
}

static bool icon_alloc_slot_locked(icon_obj *o, size_t *out_idx)
{
    size_t i;
    if (!icon_free_slots.empty()) {
        i = icon_free_slots.back();
        icon_free_slots.pop_back();
    } else {
        i = icons.size();
        if (i >= ICON_STRIDE / 4u || !tt::try_vec_grow(icons, i + 1)) return false;
        icons.push_back(nullptr);
    }
    o->gen = ++icon_next_gen;
    for (icon_obj &f : o->frames) f.gen = ++icon_next_gen;
    icons[i] = o;
    *out_idx = i;
    return true;
}
static inline void icon_clear_slot_locked(size_t i)
{
    tt_win32u_icon_destroyed(icon_handle(i));
    icons[i] = nullptr;
    if (tt::try_vec_grow(icon_free_slots, icon_free_slots.size() + 1))
        icon_free_slots.push_back((uint32_t)i);
}
static void detach_frames_locked(icon_obj *o, std::vector<icon_obj *> &del_frames,
                                 std::vector<std::pair<uintptr_t, uint64_t>> &inval)
{
    if (o->frame_handles.empty()) return;
    bool cleared = false;
    for (HICON fh : o->frame_handles) {
        size_t fi = 0;
        if (icon_index(fh, &fi)) {
            if (fi < icons.size() && icons[fi]) {
                icon_obj *fo = icons[fi];
                __atomic_store_n(&fo->destroyed, 1, __ATOMIC_RELEASE);
                if (tt::try_vec_grow(inval, inval.size() + 1)) inval.push_back({ (uintptr_t)fh, fo->gen });
                icon_clear_slot_locked(fi);
                cleared = true;
                if (__atomic_sub_fetch(&fo->refs, 1, __ATOMIC_ACQ_REL) == 0) {
                    if (tt::try_vec_grow(del_frames, del_frames.size() + 1)) del_frames.push_back(fo);
                    else delete fo;
                }
            }
        }
    }
    o->frame_handles.clear();
    if (cleared) icon_epoch.fetch_add(1, std::memory_order_release);
}
static void invalidate_cursor_cache_sync(const std::vector<std::pair<uintptr_t, uint64_t>> &inval,
                                         uintptr_t h, uint64_t gone_gen, size_t gone_frames);
void icon_unref(icon_obj *o)
{
    if (!o) return;
    if (__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) != 0) return;
    std::vector<icon_obj *> del_frames;
    std::vector<std::pair<uintptr_t, uint64_t>> inval;
    if (!o->frame_handles.empty()) {
        tt::SysvScopedWrLock lk(icons_lock);
        detach_frames_locked(o, del_frames, inval);
    }
    for (icon_obj *fo : del_frames) delete fo;
    delete o;
    invalidate_cursor_cache_sync(inval, 0, 0, 0);
}
struct icon_ref {
    icon_obj *o = nullptr;
    icon_ref() = default;
    explicit icon_ref(icon_obj *p) : o(p) {}
    icon_ref(const icon_ref &) = delete;
    icon_ref &operator=(const icon_ref &) = delete;
    icon_ref(icon_ref &&r) noexcept : o(r.o) { r.o = nullptr; }
    icon_ref &operator=(icon_ref &&r) noexcept { if (this != &r) { icon_unref(o); o = r.o; r.o = nullptr; } return *this; }
    ~icon_ref() { icon_unref(o); }
    explicit operator bool() const { return o != nullptr; }
    icon_obj *operator->() const { return o; }
    icon_obj *get() const { return o; }
};
/* the object behind a handle, refcounted so a concurrent DestroyIcon cannot free it mid-use */
icon_ref get_icon(HICON h)
{
    size_t i = 0;
    if (!icon_index(h, &i)) return {};
    tt::SysvScopedRdLock lk(icons_lock);
    icon_obj *o = i < icons.size() ? icons[i] : nullptr;
    if (o) __atomic_add_fetch(&o->refs, 1, __ATOMIC_RELAXED);
    return icon_ref(o);
}
/* takes an image out of the table: the caller drops its last reference after the lock */
icon_ref icon_take_locked(size_t i)
{
    icon_obj *o = icons[i];
    __atomic_store_n(&o->destroyed, 1, __ATOMIC_RELEASE);
    shm_unpublish(o->shm_slot, icon_handle(i));
    o->shm_slot = -1;
    icon_clear_slot_locked(i);
    return icon_ref(o);
}
/* Shared images whose module is gone keep their handles, a window may still use them; they go when the table is full
 * (a shared icon is valid as long as its module is loaded, DestroyIcon's documentation). The table's references move to gone. */
bool free_orphans_locked(std::vector<icon_ref> &gone)
{
    for (size_t i = 0; i < icons.size(); i++)
        if (icons[i] && icons[i]->orphan && icons[i]->shared) {
            if (!tt::try_vec_grow(gone, gone.size() + 1)) break;
            gone.push_back(icon_take_locked(i));   /* (a private image or copy is the program's) */
        }
    return !gone.empty();
}
HICON add_icon(icon_obj *o)
{
    shm_cur_get();
    tt::SysvScopedWrLock lk(icons_lock);
    size_t i = 0;
    std::vector<icon_ref> gone;   /* freed after the lock */
    if (!icon_alloc_slot_locked(o, &i) && (!free_orphans_locked(gone) || !icon_alloc_slot_locked(o, &i))) {
        lk.unlock();
        delete o;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    HICON h = icon_handle(i);
    o->shm_slot = shm_publish(h, o);
    icon_epoch.fetch_add(1, std::memory_order_release);
    lk.unlock();
    return h;
}
bool is_stock(HICON h) { uintptr_t v = (uintptr_t)h; return v >= 32512 && v < 32700; }

#define CI_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
int metric(int i) { return CI_API("user32", "GetSystemMetrics", int (WINAPI *)(int))(i); }

/* ---- decoding ---- */
#pragma pack(push, 1)
struct icondir { WORD reserved, type, count; };
struct icondirentry { BYTE w, h, colors, reserved; WORD planes, bpp; DWORD bytes, offset; };   /* .ico/.cur files */
struct grpiconentry { BYTE w, h, colors, reserved; WORD planes, bpp; DWORD bytes; WORD id; };  /* RT_GROUP_ICON */
struct grpcursorentry { WORD w, h, planes, bpp; DWORD bytes; WORD id; };                       /* RT_GROUP_CURSOR (h doubled) */
#pragma pack(pop)

bool decode_png(const BYTE *data, size_t size, icon_obj *o)
{
    png_image img = {};
    img.version = PNG_IMAGE_VERSION;
    if (!png_image_begin_read_from_memory(&img, data, size)) return false;
    img.format = PNG_FORMAT_BGRA;                            /* little-endian 0xAARRGGBB */
    size_t px = 0, bytes = 0;
    if (!img.width || !img.height || img.width > (png_uint_32)(INT32_MAX / 4) || img.height > (png_uint_32)INT_MAX ||
        !tt::checked_mul((size_t)img.width, (size_t)img.height, &px) || !tt::checked_mul(px, sizeof(uint32_t), &bytes)) {
        png_image_free(&img); return false;
    }
    o->w = (int)img.width; o->h = (int)img.height;
    if (!o->argb.assign_zero(px)) { png_image_free(&img); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    if (!png_image_finish_read(&img, nullptr, o->argb.data(), 0, nullptr)) { png_image_free(&img); return false; }
    o->alpha = true;
    if (!o->and_mask.assign_zero(px)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    for (size_t i = 0; i < o->argb.size(); i++) o->and_mask[i] = (o->argb[i] >> 24) == 0;
    return true;
}
/* ICO/CUR/ANI resources and files pack headers, palettes, pixels, and chunks at 2-byte alignment */
inline WORD rd16(const void *p) { return tt_rd16_le(p); }
inline DWORD rd32(const void *p) { return tt_rd32_le(p); }
inline LONG rd32s(const void *p) { LONG v; memcpy(&v, p, sizeof v); return v; }
inline uint32_t mask_extract8(uint32_t px, uint32_t m)
{
    if (!m) return 0;
    int sh = __builtin_ctz(m);
    uint32_t v = (px & m) >> sh, maxv = m >> sh;
    return maxv == 255 ? v : maxv ? (uint32_t)(((uint64_t)v * 255 + maxv / 2) / maxv) : 0;
}
static __attribute__((noinline, cold)) void log_cursor_create(const char *fn, HICON h, bool is_icon, int w, int hh, int hx, int hy, const char *detail)
{
    static unsigned n;
    if (__atomic_load_n(&n, __ATOMIC_RELAXED) >= 64) return;
    unsigned k = __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED);
    if (k > 64) return;
    tt_log("cursoricon: %s(%s) -> %p %dx%d hot=%d,%d%s%s%s\n", fn, is_icon ? "icon" : "cursor", h, w, hh, hx, hy,
           detail && *detail ? " " : "", detail ? detail : "", k == 64 ? " (no more logged)" : "");
}
/* an icon image: BITMAPCOREHEADER (12) or BITMAPINFOHEADER (>=40) with height doubled (XOR then AND;
 * negative height = top-down), BI_RGB/BI_BITFIELDS/BI_ALPHABITFIELDS, 1/4/8/16/24/32 bpp */
bool decode_dib(const BYTE *data, size_t size, icon_obj *o)
{
    if (size < 12) return false;
    DWORD hsz = rd32(data);
    LONG w = 0, h2 = 0;
    WORD bpp = 0;
    DWORD comp = 0, used = 0;
    bool core = false;
    if (hsz == 12) {
        core = true;
        w = (LONG)rd16(data + 4);
        h2 = (LONG)rd16(data + 6);
        bpp = rd16(data + 10);
    } else if (hsz >= 40 && hsz <= size) {
        w = rd32s(data + 4);
        h2 = rd32s(data + 8);
        bpp = rd16(data + 14);
        comp = rd32(data + 16);
        used = rd32(data + 32);
    } else {
        return false;
    }
    bool top_down = h2 < 0;
    int64_t ah2 = top_down ? -(int64_t)h2 : (int64_t)h2;
    if (w <= 0 || ah2 <= 0 || ah2 / 2 > INT_MAX) return false;
    if (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32) return false;
    if (comp != 0 && !((comp == 3 || comp == 6) && (bpp == 16 || bpp == 32))) return false;
    int h = (int)(ah2 / 2);
    if (!h) return false;
    size_t px_cnt = 0, px_bytes = 0;
    if (!tt::checked_mul((size_t)w, (size_t)h, &px_cnt) || !tt::checked_mul(px_cnt, sizeof(uint32_t), &px_bytes))
        return false;
    /* biClrUsed beyond 256 is 256, as GDI's DIB size (bug: ncol * 4 wrapped in 32 bits for 0x40000001 colours, the
     * pixel bits were taken from inside the palette and the indices read the palette past the end of the data) */
    size_t pal_entry = core ? 3u : 4u;
    DWORD ncol = bpp <= 8 ? (used ? (used > 256 ? 256 : used) : 1u << bpp) : 0;
    size_t mask_end = core ? 12 : (comp == 6 ? 56 : comp == 3 ? 52 : 40);
    size_t pal_off = std::max<size_t>(hsz, mask_end);
    if (pal_off > size || (size_t)ncol * pal_entry > size - pal_off) return false;
    uint32_t rm = 0x00FF0000u, gm = 0x0000FF00u, bm = 0x000000FFu, am = 0xFF000000u;
    bool custom32 = false, custom16 = false, r565 = false;
    if (comp == 3 || comp == 6) {
        rm = rd32(data + 40); gm = rd32(data + 44); bm = rd32(data + 48);
        am = (comp == 6 || hsz >= 56) ? rd32(data + 52) : 0;
        if (bpp == 32) custom32 = !(rm == 0x00FF0000u && gm == 0x0000FF00u && bm == 0x000000FFu && (!am || am == 0xFF000000u));
        else if (!am && rm == 0xF800u && gm == 0x07E0u && bm == 0x001Fu) r565 = true;
        else if (!am && rm == 0x7C00u && gm == 0x03E0u && bm == 0x001Fu) r565 = false;
        else custom16 = true;
    }
    const BYTE *pal = data + pal_off;
    const BYTE *xorb = pal + (size_t)ncol * pal_entry;
    size_t xoff = (size_t)(xorb - data);
    if (xoff > size) return false;
    uint64_t xstride64 = 0, xbytes64 = 0, astride64 = 0, abytes64 = 0;
    if (!tt_dib_size((uint64_t)w, (uint64_t)h, (uint32_t)bpp, &xstride64, &xbytes64, size - xoff)) return false;
    size_t xstride = (size_t)xstride64;
    const BYTE *andb = xorb + (size_t)xbytes64;
    size_t aoff = xoff + (size_t)xbytes64;
    bool have_and = tt_dib_size((uint64_t)w, (uint64_t)h, 1u, &astride64, &abytes64, size - aoff);
    size_t astride = (size_t)astride64;
    /* 1 bpp with a black and a white colour is a monochrome icon, one bitmap of XOR and AND: it needs both (Windows);
     * other colours make a colour icon */
    auto colour = [&](unsigned i) { return core ? (uint32_t)pal[3 * i] | (uint32_t)pal[3 * i + 1] << 8 | (uint32_t)pal[3 * i + 2] << 16 : rd32(pal + 4 * i) & 0xFFFFFF; };
    bool mono = bpp == 1 && ncol >= 2 && colour(0) == 0 && colour(1) == 0xFFFFFF;
    if (mono && !have_and) return false;
    o->w = w; o->h = h;
    if (!o->argb.assign_zero(px_cnt) || !o->and_mask.assign_zero(px_cnt)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    bool any_alpha = false;
    for (int y = 0; y < h; y++) {
        size_t sy = top_down ? (size_t)y : (size_t)(h - 1 - y);
        const BYTE *row = xorb + xstride * sy, *arow = andb + astride * sy;
        for (int x = 0; x < w; x++) {
            size_t sx = (size_t)x;
            uint32_t px = 0;
            if (bpp == 32) {
                px = rd32(row + 4 * sx);
                if (custom32) px = (mask_extract8(px, am) << 24) | (mask_extract8(px, rm) << 16) | (mask_extract8(px, gm) << 8) | mask_extract8(px, bm);
                any_alpha |= (px >> 24) != 0;
            }
            else if (bpp == 24) px = (uint32_t)row[3 * sx] | ((uint32_t)row[3 * sx + 1] << 8) | ((uint32_t)row[3 * sx + 2] << 16);
            else if (bpp == 16) {
                WORD v = rd16(row + 2 * sx);
                if (custom16) {
                    px = (mask_extract8(v, am) << 24) | (mask_extract8(v, rm) << 16) | (mask_extract8(v, gm) << 8) | mask_extract8(v, bm);
                    if (am) any_alpha |= (px >> 24) != 0;
                } else if (r565) px = ((uint32_t)((v >> 11) & 31) * 255 / 31) << 16 | ((uint32_t)((v >> 5) & 63) * 255 / 63) << 8 | (uint32_t)(v & 31) * 255 / 31;
                else px = ((uint32_t)((v >> 10) & 31) * 255 / 31) << 16 | ((uint32_t)((v >> 5) & 31) * 255 / 31) << 8 | (uint32_t)(v & 31) * 255 / 31;
            }
            else {
                unsigned idx = bpp == 8 ? row[sx] : bpp == 4 ? (row[sx / 2] >> (sx % 2 ? 0 : 4)) & 15 : (row[sx / 8] >> (7 - sx % 8)) & 1;
                if (idx < ncol) {
                    if (core) px = (uint32_t)pal[3 * idx] | ((uint32_t)pal[3 * idx + 1] << 8) | ((uint32_t)pal[3 * idx + 2] << 16);
                    else px = rd32(pal + 4 * idx) & 0xFFFFFF;
                }
            }
            size_t di = (size_t)y * (size_t)w + sx;
            o->argb[di] = px;
            o->and_mask[di] = have_and ? (arow[sx / 8] >> (7 - sx % 8)) & 1 : 0;
        }
    }
    if ((bpp == 32 || (bpp == 16 && custom16 && am)) && any_alpha) o->alpha = true;
    else {
        for (size_t i = 0; i < o->argb.size(); i++) o->argb[i] = (o->argb[i] & 0xFFFFFF) | (o->and_mask[i] ? 0u : 0xFF000000u);
        if (mono) {                                           /* monochrome: keep the XOR plane for inverting pixels */
            if (!o->xor_mono.assign_zero(o->argb.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
            for (size_t i = 0; i < o->argb.size(); i++) o->xor_mono[i] = (o->argb[i] & 0xFFFFFF) != 0;
        }
    }
    return true;
}
bool decode_image(const BYTE *data, size_t size, icon_obj *o)
{
    if (size >= 8 && !memcmp(data, "\x89PNG\r\n\x1a\n", 8)) return decode_png(data, size, o);
    return decode_dib(data, size, o);
}
/* Win11 CopyImage / CreateIconFromResourceEx scaling: each target pixel averages its source area (a box filter,
 * truncated; nearest when enlarging); a 1bpp mask pixel stays set only when all its area is set (STRETCH_ANDSCANS,
 * Win11 26100 u32_cur_ico.005).
 * DrawIconEx keeps nearest (no oracle evidence on its stretching). */
bool scale_icon(icon_obj *o, int w, int h, bool nearest = false)
{
    size_t px = 0, bytes = 0;
    if (w <= 0 || h <= 0 || (w == o->w && h == o->h) || !o->w || !o->h) return true;
    if (!tt::checked_mul((size_t)w, (size_t)h, &px) || !tt::checked_mul(px, sizeof(uint32_t), &bytes)) return false;
    px_buf<uint32_t> a; px_buf<uint8_t> m, x;
    if (!a.assign_zero(px) || !m.assign_zero(px) || (!o->xor_mono.empty() && !x.assign_zero(px))) return false;
    for (int y = 0; y < h; y++) {
        int y0 = (int)((int64_t)y * o->h / h), y1 = nearest ? y0 + 1 : std::max(y0 + 1, (int)((int64_t)(y + 1) * o->h / h));
        for (int xx = 0; xx < w; xx++) {
            int x0 = (int)((int64_t)xx * o->w / w), x1 = nearest ? x0 + 1 : std::max(x0 + 1, (int)((int64_t)(xx + 1) * o->w / w));
            uint64_t ch[4] = {}; uint32_t mk = 0, xr = 0, n = (uint32_t)((y1 - y0) * (x1 - x0));
            for (int sy = y0; sy < y1; sy++)
                for (int sx = x0; sx < x1; sx++) {
                    size_t s = (size_t)sy * (size_t)o->w + (size_t)sx;
                    for (int c = 0; c < 4; c++) ch[c] += (o->argb[s] >> (8 * c)) & 0xFF;
                    mk += o->and_mask[s];
                    if (!x.empty()) xr += o->xor_mono[s];
                }
            size_t d = (size_t)y * (size_t)w + (size_t)xx;
            a[d] = (uint32_t)(ch[0] / n) | (uint32_t)(ch[1] / n) << 8 | (uint32_t)(ch[2] / n) << 16 | (uint32_t)(ch[3] / n) << 24;
            m[d] = mk == n;
            if (!x.empty()) x[d] = xr == n;
        }
    }
    if (!o->alpha && !nearest)   /* the alpha (and a monochrome image's colour) mirror the scaled planes, as decoded */
        for (size_t i = 0; i < a.size(); i++) a[i] = (x.empty() ? a[i] & 0xFFFFFFu : x[i] ? 0xFFFFFFu : 0u) | (m[i] ? 0u : 0xFF000000u);
    /* the hotspot scales to the nearest pixel (Win11: 29 of 32 is 15 of 16) */
    o->hx = (int)std::clamp<int64_t>(((int64_t)o->hx * w + o->w / 2) / o->w, INT_MIN, INT_MAX);
    o->hy = (int)std::clamp<int64_t>(((int64_t)o->hy * h + o->h / 2) / o->h, INT_MIN, INT_MAX);
    o->w = w; o->h = h;
    o->argb.swap(a); o->and_mask.swap(m); o->xor_mono.swap(x);
    return true;
}

/* the best entry: closest size (larger wins ties), then the deepest colour up to 32 bpp */
template <class E> int pick_entry(const E *e, int n, int cx, int cy, bool cursor, bool mono)
{
    int best = -1; int64_t best_score = 0;
    for (int i = 0; i < n; i++) {
        int w, h, bpp;
        if constexpr (std::is_same_v<E, grpcursorentry>) { w = e[i].w; h = e[i].h / 2; bpp = e[i].bpp; }
        else { w = e[i].w ? e[i].w : 256; h = e[i].h ? e[i].h : 256; bpp = e[i].bpp ? e[i].bpp : (e[i].colors == 2 ? 1 : e[i].colors == 16 ? 4 : 8); }
        (void)cursor;
        int64_t dw = (int64_t)w - (int64_t)cx, dh = (int64_t)h - (int64_t)cy;
        int64_t dist = (dw < 0 ? -dw : dw) + (dh < 0 ? -dh : dh);
        int64_t score = dist * 1000 + (w < cx ? 500 : 0) + (mono ? (bpp == 1 ? 0 : 100) : (32 - (bpp > 32 ? 32 : bpp)));
        if (best < 0 || score < best_score) { best = i; best_score = score; }
    }
    return best;
}
} // namespace

static __attribute__((noinline)) int lookup_icon_id_from_dir_ex_slow(const BYTE *dir, BOOL icon, int cx, int cy, UINT flags)
{
    icondir hdr;
    if (!tt_peek_copy(&hdr, dir, sizeof(hdr))) return 0;
    /* Windows 26100 ignores hdr.type (p13.res.icon.lookup_bad_type: 5; p8r5 mut_ico_dir: type=1 with fIcon=FALSE);
     * only hdr.reserved != 0 or hdr.count == 0 is refused. */
    if (hdr.reserved || !hdr.count) return 0;
    if (!cx) cx = metric(icon ? 11 /* SM_CXICON */ : 13 /* SM_CXCURSOR */);   /* 0: the system metric */
    if (!cy) cy = metric(icon ? 12 : 14);
    bool mono = flags & LR_MONOCHROME;
    if (hdr.type != 2) {
        std::vector<grpiconentry> entries;
        if (!tt::try_vec_grow(entries, hdr.count)) return 0;
        entries.resize(hdr.count);
        if (!tt_peek_copy(entries.data(), dir + sizeof(icondir), entries.size() * sizeof(grpiconentry))) return 0;
        int i = pick_entry(entries.data(), hdr.count, cx, cy, false, mono);
        return i >= 0 ? entries[i].id : 0;
    }
    std::vector<grpcursorentry> entries;
    if (!tt::try_vec_grow(entries, hdr.count)) return 0;
    entries.resize(hdr.count);
    if (!tt_peek_copy(entries.data(), dir + sizeof(icondir), entries.size() * sizeof(grpcursorentry))) return 0;
    int i = pick_entry(entries.data(), hdr.count, cx, cy, true, mono);
    return i >= 0 ? entries[i].id : 0;
}
static WINAPI int tt_LookupIconIdFromDirectoryEx(const BYTE *dir, BOOL icon, int cx, int cy, UINT flags)
{
    if (!dir) return 0;
    return lookup_icon_id_from_dir_ex_slow(dir, icon, cx, cy, flags);
}
static WINAPI int tt_LookupIconIdFromDirectory(const BYTE *dir, BOOL icon) { return tt_LookupIconIdFromDirectoryEx(dir, icon, 0, 0, 0); }

namespace { HICON from_ani_data(const BYTE *d, size_t n, bool icon, int cx, int cy, UINT flags); }

static HICON from_resource_bits(const BYTE *bits, DWORD size, BOOL icon, int cx, int cy, UINT flags)
{
    if (!bits || size < 12u) return nullptr;   /* NULL or truncated: NULL, LastError untouched (Win11 26100 p8r5 icon_from_res_null & p13.res.icon.truncated) */
    if (!tt_mem_readable(bits, size)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return nullptr; }
    /* RIFF ACON (.ani) resources start directly with "RIFF....ACON" with no leading 4-byte cursor hotspot (Wine cursoricon.c). */
    if (!memcmp(bits, "RIFF", 4) && !memcmp(bits + 8, "ACON", 4)) return from_ani_data(bits, size, icon != 0, cx, cy, flags);
    if (size < (icon ? 12u : 16u)) return nullptr;
    icon_obj *o = new (std::nothrow) icon_obj();
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    o->is_icon = icon;
    const BYTE *img = bits; size_t isz = size;
    if (!icon) { o->hx = rd16(bits); o->hy = rd16(bits + 2); img += 4; isz -= 4; }
    if (!decode_image(img, isz, o)) {   /* bad data leaves LastError (Windows 26100: p13.res.icon.bad_header, sweep86 truncated) */
        delete o;
        return nullptr;
    }
    if (icon) { o->hx = o->w / 2; o->hy = o->h / 2; }
    if (flags & LR_DEFAULTSIZE) { if (!cx) cx = metric(icon ? 11 : 13); if (!cy) cy = metric(icon ? 12 : 14); }
    if (!scale_icon(o, cx ? cx : o->w, cy ? cy : o->h)) { delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return add_icon(o);
}
static WINAPI HICON tt_CreateIconFromResourceEx(const BYTE *bits, DWORD size, BOOL icon, DWORD ver, int cx, int cy, UINT flags)
{
    if (ver != 0x30000 && ver != 0x20000) {   /* bad version: NULL, LastError untouched (Win11 26100 u32_cur_ico.148) */
        if (__builtin_expect(tt_debug, 0)) log_cursor_create("CreateIconFromResourceEx", nullptr, icon != 0, cx, cy, 0, 0, "bad-ver");
        return nullptr;
    }
    HICON h = from_resource_bits(bits, size, icon, cx, cy, flags);
    /* LR_SHARED: DestroyIcon leaves it (TRUE), with no module or name nothing finds it again (Windows; bug: dropped) */
    if (flags & LR_SHARED) if (icon_ref o = get_icon(h)) { tt::SysvScopedWrLock lk(icons_lock); o->shared = true; }
    if (__builtin_expect(tt_debug, 0)) {
        icon_ref made = get_icon(h);
        if (h) {
            log_cursor_create("CreateIconFromResourceEx", h, icon != 0, made ? made->w : cx, made ? made->h : cy, made ? made->hx : 0, made ? made->hy : 0, "");
        } else {
            char detail[128];
            int pos = snprintf(detail, sizeof detail, "failed size=%u flags=%#x hdr=", (unsigned)size, (unsigned)flags);
            DWORD n = bits ? (size < 16 ? size : 16) : 0;
            for (DWORD i = 0; i < n && pos + 3 < (int)sizeof detail; i++) {
                uint8_t b = 0;
                if (!tt_peek_u8(bits + i, &b)) break;
                pos += snprintf(detail + pos, sizeof detail - (size_t)pos, "%02x", b);
            }
            log_cursor_create("CreateIconFromResourceEx", nullptr, icon != 0, cx, cy, 0, 0, detail);
        }
    }
    return h;
}
/* CreateIconFromResourceEx with LR_DEFAULTSIZE | LR_SHARED (documented; Wine cursoricon.c tests: DestroyIcon keeps it) */
static WINAPI HICON tt_CreateIconFromResource(const BYTE *bits, DWORD size, BOOL icon, DWORD ver)
{ return tt_CreateIconFromResourceEx(bits, size, icon, ver, 0, 0, LR_DEFAULTSIZE | LR_SHARED); }

/* ---- resources and files ---- */
namespace {
bool same_name(const icon_obj *o, HMODULE m, LPCWSTR name)
{
    if (o->module != m || o->orphan) return false;
    if ((uintptr_t)name < 0x10000) return o->res_name.empty() && o->res_id == (WORD)(uintptr_t)name;
    if (o->res_name.empty()) return false;
    const WCHAR *a = o->res_name.c_str(), *b = name;
    auto up = [](WCHAR c) { return c >= 'a' && c <= 'z' ? (WCHAR)(c - 32) : c; };
    while (*a && up(*a) == up(*b)) { a++; b++; }
    return !*a && !*b;
}
/* (Two threads that load one image for the first time together each get a handle of their own, on Windows 26100 too:
 * q1440.shared_images.two_threads, 200 of 200 rounds. No second look when the name is attached.) */
bool same_image(const icon_obj &a, const icon_obj &b)
{
    if (a.is_icon != b.is_icon || a.w != b.w || a.h != b.h || a.hx != b.hx || a.hy != b.hy || a.mask_h != b.mask_h || a.alpha != b.alpha ||
        a.argb != b.argb || a.and_mask != b.and_mask || a.xor_mono != b.xor_mono || a.extra_mask != b.extra_mask ||
        a.seq != b.seq || a.rate_ms != b.rate_ms || a.rate_jiffies != b.rate_jiffies || a.frames.size() != b.frames.size()) return false;
    for (size_t i = 0; i < a.frames.size(); i++) if (!same_image(a.frames[i], b.frames[i])) return false;
    return true;
}
HICON find_shared(HMODULE m, LPCWSTR name, bool icon, int cx, int cy)
{
    tt::SysvScopedRdLock lk(icons_lock);
    for (size_t i = 0; i < icons.size(); i++) {
        icon_obj *o = icons[i];
        if (o && o->shared && o->is_icon == icon && same_name(o, m, name) && (!cx || o->w == cx) && (!cy || o->h == cy)) {
            return icon_handle(i);
        }
    }
    return nullptr;
}
const BYTE *resource(HMODULE m, LPCWSTR name, LPCWSTR type, DWORD *size)
{
    typedef HANDLE (WINAPI *find_t)(HMODULE, LPCWSTR, LPCWSTR);
    HANDLE r = CI_API("kernel32", "FindResourceW", find_t)(m, name, type);
    if (!r) return nullptr;
    *size = CI_API("kernel32", "SizeofResource", DWORD (WINAPI *)(HMODULE, HANDLE))(m, r);
    return (const BYTE *)CI_API("kernel32", "LoadResource", void *(WINAPI *)(HMODULE, HANDLE))(m, r);
}
/* a whole RIFF ACON: the frames (embedded .ico/.cur), the step sequence and the step times
 * (jiffies of 1/60 s: the "rate" chunk, else the header's display rate) */
struct ani_info { std::vector<std::pair<const BYTE *, size_t>> frames; std::vector<int> seq, rate; int steps = 0, disp = 10; DWORD flags = 1; };
/* Offsets in 64 bits and lengths checked against what is left: a corrupt chunk length near 4 GiB wrapped the
 * 32-bit offsets on i386 (bug: LoadCursorFromFile looped forever or read past the file), and an anih chunk cut by
 * the end of the file was read past it on every architecture. Windows fails to load such cursors. */
bool ani_parse(const BYTE *d, size_t n, ani_info *a)
{
    if (n < 12 || memcmp(d, "RIFF", 4) || memcmp(d + 8, "ACON", 4)) return false;
    for (uint64_t p = 12; p + 8 <= n;) {
        DWORD len = rd32(d + p + 4);
        uint64_t body = p + 8, end = body + len < n ? body + len : n;
        if (!memcmp(d + p, "anih", 4) && len >= 36) {
            if (end - body < 36) return false;   /* cut short */
            a->steps = (int)rd32(d + body + 8); a->disp = (int)rd32(d + body + 28);
            a->flags = rd32(d + body + 32);
        }
        else if (!memcmp(d + p, "rate", 4)) for (uint64_t q = body; q + 4 <= end; q += 4) a->rate.push_back((int)rd32(d + q));
        else if (!memcmp(d + p, "seq ", 4)) for (uint64_t q = body; q + 4 <= end; q += 4) a->seq.push_back((int)rd32(d + q));
        else if (!memcmp(d + p, "LIST", 4) && len >= 4 && end - body >= 4 && !memcmp(d + body, "fram", 4)) {
            for (uint64_t q = body + 4; q + 8 <= end;) {
                DWORD l2 = rd32(d + q + 4);
                if (!memcmp(d + q, "icon", 4) && q + 8 + (uint64_t)l2 <= end) {
                    a->frames.push_back({ d + q + 8, (size_t)l2 });
                }
                q += 8 + (uint64_t)l2 + (l2 & 1);
            }
        }
        p += 8 + (uint64_t)len + (len & 1);
    }
    return !a->frames.empty();
}
HICON from_ico_data(const BYTE *d, size_t n, bool icon, int cx, int cy, UINT flags);
/* a frame's temporary handle: the object goes, its copy stays in the animation */
void drop_temp(HICON h)
{
    size_t i = 0;
    if (!icon_index(h, &i)) return;
    icon_obj *del = nullptr;
    {
        tt::SysvScopedWrLock lk(icons_lock);
        icon_obj *o = i < icons.size() ? icons[i] : nullptr;
        if (o) {
            shm_unpublish(o->shm_slot, h);
            o->shm_slot = -1;
            icon_clear_slot_locked(i);
            if (__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0) del = o;
        }
    }
    delete del;
}
/* an animated cursor: every frame decoded; the object itself shows the first step */
HICON from_ani(const ani_info &a, bool icon, int cx, int cy, UINT flags)
{
    icon_obj *o = new (std::nothrow) icon_obj();
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    for (auto &f : a.frames) {
        if (a.flags & 1 /* AF_ICON */) {
            /* AF_ICON frames are embedded .ico/.cur images only (never recursive RIFF ACON animations). */
            HICON h = from_ico_data(f.first, f.second, icon, cx, cy, flags);
            {
                icon_ref fo = get_icon(h);
                if (!fo) { delete o; return nullptr; }
                icon_obj cf;
                if (!clone_icon_obj(*fo.get(), &cf, false)) { drop_temp(h); delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
                o->frames.push_back(std::move(cf));
            }
            drop_temp(h);
        } else {
            /* AF_ICON clear: frames are raw DIB/PNG images without an icondir wrapper */
            icon_obj fr;
            fr.is_icon = icon;
            if (!decode_image(f.first, f.second, &fr)) { delete o; tt_set_last_error(ERROR_INVALID_DATA_); return nullptr; }
            if (icon) { fr.hx = fr.w / 2; fr.hy = fr.h / 2; }
            int tx = cx, ty = cy;
            if (flags & LR_DEFAULTSIZE) { if (!tx) tx = metric(icon ? 11 : 13); if (!ty) ty = metric(icon ? 12 : 14); }
            if (!scale_icon(&fr, tx ? tx : fr.w, ty ? ty : fr.h)) { delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
            o->frames.push_back(std::move(fr));
        }
    }
    int steps = a.steps > 0 ? a.steps : (int)(a.seq.empty() ? a.frames.size() : a.seq.size());
    /* a step count from the header beyond the sequence and the frames shows frame 0 at the header's rate: at most as
     * many steps as there is data for (bug: anih's 0x7FFFFFFF steps allocated 2^31 entries) */
    size_t most = a.seq.size() > a.frames.size() ? a.seq.size() : a.frames.size();
    if (a.rate.size() > most) most = a.rate.size();
    if (most > (size_t)INT_MAX) most = (size_t)INT_MAX;
    if (steps > (int)most) steps = (int)most;
    if (steps > 0 && (!tt::try_vec_grow(o->seq, (size_t)steps) ||
                      !tt::try_vec_grow(o->rate_ms, (size_t)steps) ||
                      !tt::try_vec_grow(o->rate_jiffies, (size_t)steps))) {
        delete o;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    for (int i = 0; i < steps; i++) {
        int f = i < (int)a.seq.size() ? a.seq[(size_t)i] : i;
        if (f < 0 || f >= (int)o->frames.size()) f = 0;
        int j = i < (int)a.rate.size() ? a.rate[(size_t)i] : a.disp;
        int jiffies = j > 0 ? j : 1;
        int64_t ms = (int64_t)jiffies * 1000 / 60;
        if (ms > 60000) ms = 60000;
        o->seq.push_back(f);
        o->rate_ms.push_back((int)ms);
        o->rate_jiffies.push_back(jiffies);
    }
    icon_obj &first = o->frames[(size_t)o->seq[0]];
    o->w = first.w; o->h = first.h; o->hx = first.hx; o->hy = first.hy; o->is_icon = first.is_icon;
    o->alpha = first.alpha;
    if (!o->argb.copy_from(first.argb) || !o->and_mask.copy_from(first.and_mask) || !o->xor_mono.copy_from(first.xor_mono)) {
        delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
    }
    return add_icon(o);
}
HICON from_ani_data(const BYTE *d, size_t n, bool icon, int cx, int cy, UINT flags)
{
    ani_info ani;
    if (!ani_parse(d, n, &ani)) { tt_set_last_error(ERROR_INVALID_DATA_); return nullptr; }
    return from_ani(ani, icon, cx, cy, flags);
}
/* an .ico/.cur file image (non-animated): pick an entry, decode it */
HICON from_ico_data(const BYTE *d, size_t n, bool icon, int cx, int cy, UINT flags)
{
    if (n < sizeof(icondir)) { tt_set_last_error(ERROR_INVALID_DATA_); return nullptr; }
    const icondir *dir = (const icondir *)d;
    if (dir->reserved || (dir->type != 1 && dir->type != 2) || !dir->count || sizeof(icondir) + dir->count * sizeof(icondirentry) > n) {
        tt_set_last_error(ERROR_INVALID_DATA_); return nullptr;
    }
    const icondirentry *e = (const icondirentry *)(dir + 1);
    int wcx = cx ? cx : metric(icon ? 11 : 13), wcy = cy ? cy : metric(icon ? 12 : 14);
    int best = pick_entry(e, dir->count, wcx, wcy, !icon, flags & LR_MONOCHROME);
    if (best < 0 || e[best].offset > n || e[best].bytes > n - e[best].offset)   /* no 32-bit wrap (i386) */ { tt_set_last_error(ERROR_INVALID_DATA_); return nullptr; }
    /* a BITMAPCOREHEADER image in an .ico/.cur file does not load (Windows 10+, Wine cursoricon.c tests) */
    if (e[best].bytes >= 4 && rd32(d + e[best].offset) == 12) { tt_set_last_error(ERROR_INVALID_DATA_); return nullptr; }
    icon_obj *o = new (std::nothrow) icon_obj();
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    o->is_icon = icon;
    if (!decode_image(d + e[best].offset, e[best].bytes, o)) { delete o; tt_set_last_error(ERROR_INVALID_DATA_); return nullptr; }
    /* a cursor takes its hotspot from the entry (planes/bpp hold it in .cur files), also from an .ico; an icon is centred */
    if (!icon) { o->hx = e[best].planes; o->hy = e[best].bpp; }
    else { o->hx = o->w / 2; o->hy = o->h / 2; }
    if ((cx || cy || (flags & LR_DEFAULTSIZE)) && !scale_icon(o, cx ? cx : wcx, cy ? cy : wcy)) {
        delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
    }
    return add_icon(o);
}
/* an .ico/.cur/.ani file image: try RIFF ACON once, else decode .ico/.cur */
HICON from_file_data(const BYTE *d, size_t n, bool icon, int cx, int cy, UINT flags)
{
    ani_info ani;
    if (ani_parse(d, n, &ani)) return from_ani(ani, icon, cx, cy, flags);
    return from_ico_data(d, n, icon, cx, cy, flags);
}
} // namespace
/* a module or data file is about to be unmapped: the next one may get its address (bug: LoadIcon then gave the old one's image) */
void tt_cursoricon_module_gone(HMODULE m)
{
    auto base = [](HMODULE h) { return (uintptr_t)h & ~(uintptr_t)3; };   /* (the low bits mark a data file) */
    tt::SysvScopedWrLock lk(icons_lock);
    for (icon_obj *o : icons) if (o && o->module && base(o->module) == base(m)) o->orphan = true;
}

/* LoadImage for IMAGE_ICON (1) and IMAGE_CURSOR (2); user32.cpp's LoadImageW calls this */
std::vector<BYTE> tt_stock_icon(unsigned id, int w, int h);   /* stock_icon.cpp */
/* a system icon (IDI_*) */
static HICON stock_icon(WORD id, int cx, int cy, UINT flags)
{
    cx = std::max(cx ? cx : metric(11), 1); cy = std::max(cy ? cy : metric(12), 1);
    if (flags & LR_SHARED) if (HICON h = find_shared(nullptr, (LPCWSTR)(uintptr_t)id, true, cx, cy)) return h;
    std::vector<BYTE> img = tt_stock_icon(id, cx, cy);
    HICON h = from_resource_bits(img.data(), (DWORD)img.size(), TRUE, cx, cy, flags);
    if (icon_ref o = get_icon(h)) {
        tt::SysvScopedWrLock lk(icons_lock);
        o->res_id = id;
        o->shared = flags & LR_SHARED;
    }
    return h;
}
/* LR_LOADFROMFILE's file: where SearchPath finds the name (the program's directory, the current one, the system ones,
 * PATH: Windows, Wine user32 cursoricon.c tests; bug: the current directory only), else the name as it is. The Unix
 * path (malloc) or NULL; the last error stays */
char *tt_image_file_path(LPCWSTR name)
{
    static void *slot;
    auto sp = (DWORD (WINAPI *)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPWSTR, LPWSTR *))tt_cached_builtin(&slot, "kernel32", "SearchPathW");
    WCHAR found[512];
    DWORD saved = tt_get_last_error();
    DWORD n = sp ? sp(nullptr, name, nullptr, 512, found, nullptr) : 0;
    if (n >= 512) {
        size_t bytes = 0;
        WCHAR *dyn = tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) ? (WCHAR *)malloc(bytes) : nullptr;
        if (dyn) {
            DWORD n2 = sp(nullptr, name, nullptr, n, dyn, nullptr);
            tt_set_last_error(saved);
            tt::U8 u(n2 && n2 < n ? dyn : name);
            free(dyn);
            if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
            return tt_win_to_unix(u.c_str());
        }
        n = 0;
    }
    tt_set_last_error(saved);
    tt::U8 u(n && n < 512 ? found : name);
    if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return tt_win_to_unix(u.c_str());
}
static bool read_icon_file(const char *path, tt::TryBuf &out)
{
    struct stat st{};
    int fd = tt_open_regular_ro(path, &st);
    if (fd < 0) return false;
    std::unique_ptr<uint8_t[]> chunk(new (std::nothrow) uint8_t[65536]);
    if (!chunk) { close(fd); return false; }
    bool ok = true;
    for (;;) {
        ssize_t r = tt_read_some_fd(fd, chunk.get(), 65536);
        if (r < 0) { ok = false; break; }
        if (r == 0) break;
        if (!out.append(chunk.get(), (size_t)r)) { ok = false; break; }
    }
    close(fd);
    return ok;
}
HANDLE tt_cursoricon_load(HINSTANCE inst, LPCWSTR name, UINT type, int cx, int cy, UINT flags)
{
    bool icon = type == 1;
    if (flags & LR_DEFAULTSIZE) { if (!cx) cx = metric(icon ? 11 : 13); if (!cy) cy = metric(icon ? 12 : 14); }
    if (flags & LR_LOADFROMFILE) {
        if (!name) {
            if (__builtin_expect(tt_debug, 0)) log_cursor_create("LoadFromFile", nullptr, icon, cx, cy, 0, 0, "null-name");
            tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr;
        }
        std::u16string path_snap;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, path_snap, false, &oom)) {
            tt_set_last_error(oom ? 8u /* ERROR_NOT_ENOUGH_MEMORY */ : 998u /* ERROR_NOACCESS */);
            return nullptr;
        }
        LPCWSTR safe_path = (LPCWSTR)path_snap.c_str();
        tt::U8 u(safe_path);
        const char *u_dbg = u.c_str() ? u.c_str() : "";
        char *p = tt_image_file_path(safe_path);
        tt::TryBuf buf;
        if (!p || !read_icon_file(p, buf)) {
            if (__builtin_expect(tt_debug, 0)) log_cursor_create("LoadFromFile", nullptr, icon, cx, cy, 0, 0, p ? p : u_dbg);
            free(p);
            tt_set_last_error(ERROR_FILE_NOT_FOUND_); return nullptr;
        }
        if (buf.size() == 0) {
            if (__builtin_expect(tt_debug, 0)) log_cursor_create("LoadFromFile", nullptr, icon, cx, cy, 0, 0, p ? p : u_dbg);
            free(p);
            tt_set_last_error(1006 /* ERROR_FILE_INVALID */);
            return nullptr;
        }
        tt_set_last_error(0);
        HICON h = from_file_data((const BYTE *)buf.data(), buf.size(), icon, cx, cy, flags);
        if (!h) tt_set_last_error(0);
        if (__builtin_expect(tt_debug, 0)) {
            icon_ref o = get_icon(h);
            log_cursor_create("LoadFromFile", h, icon, o ? o->w : cx, o ? o->h : cy, o ? o->hx : 0, o ? o->hy : 0, p ? p : u_dbg);
        }
        free(p);
        return h;
    }
    HMODULE m = (HMODULE)inst;
    if (!m) {                                                  /* system icons and cursors: IDI_*, IDC_*, OIC_*, OCR_* */
        uintptr_t id = (uintptr_t)name;
        if (icon && id >= 32512 && id <= 32518) return stock_icon((WORD)id, cx, cy, flags);
        if (id >= 32512 && id < 32700) return (HANDLE)id;
        tt_set_last_error(icon ? 1813u /* ERROR_RESOURCE_TYPE_NOT_FOUND */ : ERROR_RESOURCE_NAME_NOT_FOUND_);
        return nullptr;
    }
    wstring16 name_snap;
    LPCWSTR safe_name = name;
    if ((uintptr_t)name >= 0x10000) {
        std::u16string u16_snap;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, u16_snap, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
            return nullptr;
        }
        if (!tt::try_str_reserve(name_snap, u16_snap.size())) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        name_snap.assign(reinterpret_cast<const WCHAR *>(u16_snap.data()), u16_snap.size());
        safe_name = name_snap.c_str();
    }
    if (flags & LR_SHARED) if (HICON h = find_shared(m, safe_name, icon, cx, cy)) return h;
    DWORD gsize = 0;
    const BYTE *grp = resource(m, safe_name, (LPCWSTR)(uintptr_t)(icon ? 14 : 12), &gsize);
    HICON h = nullptr;
    if (grp) {
        int id = tt_LookupIconIdFromDirectoryEx(grp, icon, cx, cy, flags);
        DWORD isz = 0;
        const BYTE *img = id ? resource(m, (LPCWSTR)(uintptr_t)id, (LPCWSTR)(uintptr_t)(icon ? 3 : 1), &isz) : nullptr;
        if (!img) return nullptr;
        h = from_resource_bits(img, isz, icon, cx, cy, flags);
    } else if (!icon) {                                       /* animated cursors */
        DWORD asz = 0;
        const BYTE *ani = resource(m, safe_name, (LPCWSTR)(uintptr_t)21 /* RT_ANICURSOR */, &asz);
        if (!ani) return nullptr;
        h = from_file_data(ani, asz, false, cx, cy, flags);
    } else { return nullptr; }
    if (icon_ref o = get_icon(h)) {
        icon_ref drop;   /* freed after the lock */
        tt::SysvScopedWrLock lk(icons_lock);
        if ((uintptr_t)name < 0x10000) o->res_id = (WORD)(uintptr_t)name; else o->res_name = std::move(name_snap);
        /* the module was loaded before: its image from then takes the name again (bug: one more image with every load of a DLL) */
        size_t mine = 0;
        if ((flags & LR_SHARED) && icon_index(h, &mine)) for (size_t i = 0; i < icons.size(); i++) {
            icon_obj *x = icons[i];
            if (!x || !x->orphan || !x->shared || x->res_id != o->res_id || x->res_name != o->res_name || !same_image(*x, *o.get())) continue;
            x->module = m;
            x->orphan = false;
            drop = icon_take_locked(mine);
            return icon_handle(i);
        }
        o->module = m;
        o->shared = flags & LR_SHARED;
    }
    return h;
}
static WINAPI HICON tt_LoadIconW(HINSTANCE i, LPCWSTR n) { return (HICON)tt_cursoricon_load(i, n, 1, 0, 0, LR_SHARED | LR_DEFAULTSIZE); }
static WINAPI HCURSOR tt_LoadCursorW(HINSTANCE i, LPCWSTR n) { return (HCURSOR)tt_cursoricon_load(i, n, 2, 0, 0, LR_SHARED | LR_DEFAULTSIZE); }
static WINAPI HICON tt_LoadIconA(HINSTANCE i, LPCSTR n)
{
    if ((uintptr_t)n < 0x10000) return tt_LoadIconW(i, (LPCWSTR)n);
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr(n, s, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */); return nullptr; }
    if (s.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::A16 w(s.data(), (int)s.size());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return tt_LoadIconW(i, w.c_str());
}
static WINAPI HCURSOR tt_LoadCursorA(HINSTANCE i, LPCSTR n)
{
    if ((uintptr_t)n < 0x10000) return tt_LoadCursorW(i, (LPCWSTR)n);
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr(n, s, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */); return nullptr; }
    if (s.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::A16 w(s.data(), (int)s.size());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return tt_LoadCursorW(i, w.c_str());
}
static WINAPI HCURSOR tt_LoadCursorFromFileW(LPCWSTR f) { return (HCURSOR)tt_cursoricon_load(nullptr, f, 2, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE); }
static WINAPI HCURSOR tt_LoadCursorFromFileA(LPCSTR f)
{
    if (!f) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr; }
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr(f, s, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */); return nullptr; }
    if (s.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::A16 w(s.data(), (int)s.size());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return tt_LoadCursorFromFileW(w.c_str());
}

/* ---- from bitmaps ---- */
namespace {
struct ICONINFO_ { BOOL fIcon; DWORD xHotspot, yHotspot; HBITMAP hbmMask, hbmColor; };
struct BITMAP_ { LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits; };
struct BMI_ { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG xp, yp; DWORD clrUsed, clrImp; DWORD colors[2]; };
bool bitmap_pixels(HBITMAP b, int w, int h, px_buf<uint32_t> &out)
{
    typedef int (WINAPI *gdib_t)(HDC, HBITMAP, UINT, UINT, void *, void *, UINT);
    size_t px = 0;
    if (w <= 0 || h <= 0 || !tt::checked_mul((size_t)w, (size_t)h, &px) || !out.assign_zero(px)) return false;
    BMI_ bi = {}; bi.biSize = 40; bi.biWidth = w; bi.biHeight = -h; bi.biPlanes = 1; bi.biBitCount = 32;
    HDC dc = CI_API("gdi32", "CreateCompatibleDC", HDC (WINAPI *)(HDC))(nullptr);
    int r = CI_API("gdi32", "GetDIBits", gdib_t)(dc, b, 0, (UINT)h, out.data(), &bi, 0);
    CI_API("gdi32", "DeleteDC", BOOL (WINAPI *)(HDC))(dc);
    return r == h;
}
bool bitmap_size(HBITMAP b, int *w, int *h, int *bpp)
{
    BITMAP_ bm = {};
    if (!CI_API("gdi32", "GetObjectW", int (WINAPI *)(HANDLE, int, void *))(b, sizeof bm, &bm)) return false;
    *w = bm.bmWidth; *h = bm.bmHeight; *bpp = bm.bmBitsPixel;
    return true;
}
} // namespace
static WINAPI HICON tt_CreateIconIndirect(ICONINFO_ *ii)
{
    int mw, mh, mbpp, cw = 0, ch = 0, cbpp = 0;
    if (!ii) {
        if (__builtin_expect(tt_debug, 0)) log_cursor_create("CreateIconIndirect", nullptr, false, 0, 0, 0, 0, "null");
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    ICONINFO_ info;
    if (!tt_peek_copy(&info, ii, sizeof info)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return nullptr; }
    if (!info.hbmMask || !bitmap_size(info.hbmMask, &mw, &mh, &mbpp)) {
        if (__builtin_expect(tt_debug, 0)) log_cursor_create("CreateIconIndirect", nullptr, info.fIcon != 0, 0, 0, 0, 0, "bad-mask");
        if (info.hbmMask) tt_set_last_error(ERROR_INVALID_PARAMETER_);   /* no mask: NULL, LastError untouched (Windows) */
        return nullptr;
    }
    /* Win11: a colour bitmap needs a mask of its own height (a double-height AND/XOR mask with one fails, sweep86) */
    if (info.hbmColor && (!bitmap_size(info.hbmColor, &cw, &ch, &cbpp) || ch != mh)) {
        if (__builtin_expect(tt_debug, 0)) log_cursor_create("CreateIconIndirect", nullptr, info.fIcon != 0, mw, mh, (int)info.xHotspot, (int)info.yHotspot, "bad-color");
        tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr;
    }
    icon_obj *o = new (std::nothrow) icon_obj();
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    o->is_icon = info.fIcon;
    int w = mw, h = info.hbmColor ? mh : mh / 2;
    if (info.hbmColor) { w = cw; h = ch; }
    size_t px = 0, bytes = 0;
    if (mw <= 0 || mh <= 0 || w <= 0 || h < 0 || (info.hbmColor && h <= 0) ||
        (h > 0 && (!tt::checked_mul((size_t)w, (size_t)h, &px) || !tt::checked_mul(px, sizeof(uint32_t), &bytes)))) {
        delete o;
        if (__builtin_expect(tt_debug, 0)) log_cursor_create("CreateIconIndirect", nullptr, info.fIcon != 0, w, h, (int)info.xHotspot, (int)info.yHotspot, "bad-dim");
        tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr;
    }
    px_buf<uint32_t> mask, color;
    if (!bitmap_pixels(info.hbmMask, mw, mh, mask) && mask.empty()) {
        delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
    }
    o->w = w; o->h = h;
    if (h > 0) {
        if (!o->argb.assign_zero(px) || !o->and_mask.assign_zero(px)) {
            delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
        }
        for (int y = 0; y < h && y < mh; y++) for (int x = 0; x < w && x < mw; x++) o->and_mask[(size_t)y * w + x] = (mask[(size_t)y * mw + x] & 0xFFFFFF) != 0;
    }
    if (info.hbmColor) {
        if (!bitmap_pixels(info.hbmColor, cw, ch, color) && color.empty()) {
            delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
        }
        bool any_alpha = false;
        if (cbpp == 32) for (uint32_t p : color) any_alpha |= (p >> 24) != 0;
        o->alpha = any_alpha;
        for (size_t i = 0; i < o->argb.size(); i++)
            o->argb[i] = any_alpha ? color[i] : ((color[i] & 0xFFFFFF) | (o->and_mask[i] ? 0u : 0xFF000000u));
    } else {                                                   /* monochrome: AND over XOR */
        o->mask_h = mh;
        if (h > 0 && !o->xor_mono.assign_zero(px)) {
            delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
        }
        for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) {
            size_t i = (size_t)y * w + x;
            bool xr = (mask[(size_t)(y + h) * mw + x] & 0xFFFFFF) != 0;
            o->xor_mono[i] = xr;
            o->argb[i] = (xr ? 0xFFFFFFu : 0u) | (o->and_mask[i] ? 0u : 0xFF000000u);
        }
        if (mh > 2 * h) {
            if (!o->extra_mask.assign_zero((size_t)w)) {
                delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
            }
            for (int x = 0; x < w && x < mw; x++)
                o->extra_mask[x] = (mask[(size_t)(mh - 1) * mw + x] & 0xFFFFFF) != 0;
        }
    }
    if (info.fIcon) { o->hx = w / 2; o->hy = h / 2; } else { o->hx = (int)info.xHotspot; o->hy = (int)info.yHotspot; }
    int hx = o->hx, hy = o->hy;
    bool has_alpha = o->alpha;
    HICON out = add_icon(o);
    if (__builtin_expect(tt_debug, 0)) log_cursor_create("CreateIconIndirect", out, info.fIcon != 0, w, h, hx, hy, info.hbmColor ? (has_alpha ? "color+alpha" : "color") : "mono");
    return out;
}
/* monochrome cursor/icon from AND and XOR planes (rows padded to 16 bits, as Windows expects) */
static HICON mono_icon(bool is_icon, int hx, int hy, int w, int h, const BYTE *and_bits, const BYTE *xor_bits, int xor_bpp)
{
    size_t px = 0, pbytes = 0, xbits = 0, xbits15 = 0, abytes = 0, xbytes = 0;
    if (w <= 0 || h <= 0 || xor_bpp <= 0 || !and_bits || !xor_bits ||
        !tt::checked_mul((size_t)w, (size_t)h, &px) || !tt::checked_mul(px, sizeof(uint32_t), &pbytes) ||
        !tt::checked_mul((size_t)w, (size_t)xor_bpp, &xbits) || !tt::checked_add(xbits, (size_t)15, &xbits15)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr;
    }
    size_t astride = (((size_t)w + 15) / 16) * 2, xstride = (xbits15 / 16) * 2;
    if (!tt::checked_mul(astride, (size_t)h, &abytes) || !tt::checked_mul(xstride, (size_t)h, &xbytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr;
    }
    if (!tt_mem_readable(and_bits, abytes) || !tt_mem_readable(xor_bits, xbytes)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return nullptr;
    }
    icon_obj *o = new (std::nothrow) icon_obj();
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    o->is_icon = is_icon; o->w = w; o->h = h; o->hx = hx; o->hy = hy;
    if (!o->argb.assign_zero(px) || !o->and_mask.assign_zero(px) || (xor_bpp == 1 && !o->xor_mono.assign_zero(px))) {
        delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
    }
    bool any_alpha = false;
    for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) {
        size_t sy = (size_t)y, sx = (size_t)x;
        size_t i = sy * (size_t)w + sx;
        o->and_mask[i] = (and_bits[astride * sy + sx / 8] >> (7 - sx % 8)) & 1;
        uint32_t px;
        if (xor_bpp == 1) { bool xr = (xor_bits[xstride * sy + sx / 8] >> (7 - sx % 8)) & 1; o->xor_mono[i] = xr; px = xr ? 0xFFFFFF : 0; }
        else if (xor_bpp == 32) { px = rd32(xor_bits + xstride * sy + 4 * sx); any_alpha |= (px >> 24) != 0; }
        else { const BYTE *p = xor_bits + xstride * sy + 3 * sx; px = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16); }
        o->argb[i] = px;
    }
    o->alpha = any_alpha;
    if (!any_alpha) for (size_t i = 0; i < o->argb.size(); i++) o->argb[i] = (o->argb[i] & 0xFFFFFF) | (o->and_mask[i] ? 0u : 0xFF000000u);
    return add_icon(o);
}
static WINAPI HCURSOR tt_CreateCursor(HINSTANCE inst, int hx, int hy, int w, int h, const BYTE *and_bits, const BYTE *xor_bits)
{
    (void)inst;
    HCURSOR c = (HCURSOR)mono_icon(false, hx, hy, w, h, and_bits, xor_bits, 1);
    if (__builtin_expect(tt_debug, 0)) log_cursor_create("CreateCursor", (HICON)c, false, w, h, hx, hy, c ? "" : "failed");
    return c;
}
static WINAPI HICON tt_CreateIcon(HINSTANCE inst, int w, int h, BYTE planes, BYTE bpp, const BYTE *and_bits, const BYTE *xor_bits)
{
    (void)inst;
    int depth = planes * bpp;
    if (depth != 1 && depth != 24 && depth != 32) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr; }
    return mono_icon(true, w / 2, h / 2, w, h, and_bits, xor_bits, depth);
}

/* ---- copies, info, destruction ---- */
static HICON copy_icon(HICON h, int cx, int cy, UINT flags)
{
    icon_ref src = get_icon(h);
    if (!src) {
        if (is_stock(h)) return h;
        tt_set_last_error(ERROR_INVALID_CURSOR_HANDLE_); return nullptr;
    }
    icon_obj *o = new (std::nothrow) icon_obj();
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    bool cloned = false;
    {
        tt::SysvScopedRdLock lk(icons_lock);
        cloned = clone_icon_obj(*src.get(), o, true);
    }
    if (!cloned) { delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    o->refs = 1;
    o->shared = false;
    if (flags & LR_DEFAULTSIZE) { if (!cx) cx = metric(o->is_icon ? 11 : 13); if (!cy) cy = metric(o->is_icon ? 12 : 14); }
    if (!scale_icon(o, cx ? cx : o->w, cy ? cy : o->h)) { delete o; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return add_icon(o);
}
HANDLE tt_cursoricon_copy(HANDLE h, UINT type, int cx, int cy, UINT flags)
{
    (void)type;
    /* LR_COPYRETURNORG: the original when it already has the size asked for; LR_COPYDELETEORG is ignored then (Win11) */
    if ((flags & LR_COPYRETURNORG) && !(flags & LR_MONOCHROME)) {
        if (icon_ref src = get_icon((HICON)h)) {
            bool icon = src->is_icon;
            if (flags & LR_DEFAULTSIZE) { if (!cx) cx = metric(icon ? 11 : 13); if (!cy) cy = metric(icon ? 12 : 14); }
            if ((!cx || cx == src->w) && (!cy || cy == src->h)) return h;
        }
    }
    HICON r = copy_icon((HICON)h, cx, cy, flags);
    if (r && (flags & LR_COPYDELETEORG) && r != h) {
        size_t idx = 0;
        if (icon_index((HICON)h, &idx)) {
            icon_obj *del = nullptr;
            std::vector<icon_obj *> del_frames;
            std::vector<std::pair<uintptr_t, uint64_t>> inval;
            uint64_t gone_gen = 0;
            size_t gone_frames = 0;
            {
                tt::SysvScopedWrLock lk(icons_lock);
                if (idx < icons.size() && icons[idx] && !icons[idx]->shared) {
                    icon_obj *o = icons[idx];
                    gone_gen = o->gen;
                    gone_frames = o->frames.size();
                    __atomic_store_n(&o->destroyed, 1, __ATOMIC_RELEASE);
                    shm_unpublish(o->shm_slot, (HICON)h);
                    o->shm_slot = -1;
                    icon_clear_slot_locked(idx);
                    detach_frames_locked(o, del_frames, inval);
                    icon_epoch.fetch_add(1, std::memory_order_release);
                    if (__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0) del = o;
                }
            }
            for (icon_obj *fo : del_frames) delete fo;
            delete del;
            invalidate_cursor_cache_sync(inval, (uintptr_t)h, gone_gen, gone_frames);
        }
    }
    return r;
}
static WINAPI HICON tt_CopyIcon(HICON h) { return copy_icon(h, 0, 0, 0); }

HCURSOR tt_current_cursor(uint64_t *gen);   /* user32_input.cpp */
static WINAPI BOOL destroy(HICON h)
{
    size_t idx = 0;
    if (!icon_index(h, &idx)) {
        if (is_stock(h)) return TRUE;
        tt_set_last_error(shm_has_foreign(h) ? 1435 /* ERROR_DESTROY_OBJECT_OF_OTHER_THREAD */ : ERROR_INVALID_CURSOR_HANDLE_);
        return FALSE;
    }
    /* the active cursor goes too, yet the call says FALSE without an error (Windows, Wine cursoricon.c tests; bug: kept).
     * Active: the very object SetCursor took, not a later one in its reused slot. */
    uint64_t cur_gen = 0;
    bool active = tt_current_cursor(&cur_gen) == (HCURSOR)h;
    icon_obj *del = nullptr;
    std::vector<icon_obj *> del_frames;
    std::vector<std::pair<uintptr_t, uint64_t>> inval;
    uint64_t gone_gen = 0;
    size_t gone_frames = 0;
    {
        tt::SysvScopedWrLock lk(icons_lock);
        if (idx >= icons.size() || !icons[idx]) {
            lk.unlock();
            tt_set_last_error(ERROR_INVALID_CURSOR_HANDLE_);
            return FALSE;
        }
        active = active && icons[idx]->gen == cur_gen;
        bool shared = icons[idx]->shared;   /* LR_SHARED: never destroyed, so TRUE even when active */
        if (!shared) {
            icon_obj *o = icons[idx];
            gone_gen = o->gen;
            gone_frames = o->frames.size();
            __atomic_store_n(&o->destroyed, 1, __ATOMIC_RELEASE);
            shm_unpublish(o->shm_slot, h);
            o->shm_slot = -1;
            icon_clear_slot_locked(idx);
            detach_frames_locked(o, del_frames, inval);
            icon_epoch.fetch_add(1, std::memory_order_release);
            if (__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0) del = o;
        }
        lk.unlock();
        for (icon_obj *fo : del_frames) delete fo;
        delete del;
        invalidate_cursor_cache_sync(inval, (uintptr_t)h, gone_gen, gone_frames);
        return shared || !active;
    }
}
static WINAPI BOOL tt_DestroyIcon(HICON h) { return destroy(h); }
static WINAPI BOOL tt_DestroyCursor(HCURSOR h) { return destroy((HICON)h); }

namespace {
/* a 32-bit DIB section with the given pixels (top-down) */
HBITMAP make_dib(int w, int h, const uint32_t *px, void **bits_out)
{
    size_t npix = 0, bytes = 0;
    if (w <= 0 || h <= 0 || !tt::checked_mul((size_t)w, (size_t)h, &npix) || !tt::checked_mul(npix, 4u, &bytes)) {
        if (bits_out) *bits_out = nullptr; return nullptr;
    }
    typedef HBITMAP (WINAPI *cds_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    BMI_ bi = {}; bi.biSize = 40; bi.biWidth = w; bi.biHeight = -h; bi.biPlanes = 1; bi.biBitCount = 32;
    void *bits = nullptr;
    HBITMAP b = CI_API("gdi32", "CreateDIBSection", cds_t)(nullptr, &bi, 0, &bits, nullptr, 0);
    if (b && bits && px) memcpy(bits, px, (size_t)w * (size_t)h * 4);
    if (bits_out) *bits_out = bits;
    return b;
}
/* a monochrome bitmap from 0/1 rows (1 = white) */
HBITMAP make_mono(int w, int h, const uint8_t *a, const uint8_t *b /* second half or null */, const uint8_t *extra = nullptr)
{
    if (w <= 0 || h <= 0) return nullptr;
    if (b && h > INT_MAX / 2) return nullptr;
    int rows = b ? 2 * h : h;
    if (extra) {
        if (rows > INT_MAX - 1) return nullptr;
        rows += 1;
    }
    size_t stride = (((size_t)w + 15) / 16) * 2, nbytes = 0;
    if (!tt::checked_mul(stride, (size_t)rows, &nbytes)) return nullptr;
    px_buf<BYTE> bits;
    if (!bits.assign_zero(nbytes)) return nullptr;
    for (int y = 0; y < rows; y++) {
        const uint8_t *src = y < h ? a + (size_t)y * (size_t)w : (b && y < 2 * h) ? b + (size_t)(y - h) * (size_t)w : extra;
        for (int x = 0; x < w; x++) if (src[x]) bits[stride * (size_t)y + (size_t)x / 8] |= (BYTE)(0x80 >> (x % 8));
    }
    return CI_API("gdi32", "CreateBitmap", HBITMAP (WINAPI *)(int, int, UINT, UINT, const void *))(w, rows, 1, 1, bits.data());
}
}
static WINAPI BOOL tt_GetIconInfo(HICON h, ICONINFO_ *ii)
{
    if (!ii) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (!tt_mem_writable(ii, sizeof *ii)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    ICONINFO_ out = {};
    icon_ref o = get_icon(h);
    if (!o) {
        if (!is_stock(h)) {
            shm_foreign_icon snap;
            if (!shm_read_foreign(h, &snap)) {
                tt_set_last_error(ERROR_INVALID_CURSOR_HANDLE_);
                return FALSE;
            }
            out.fIcon = snap.is_icon ? TRUE : FALSE;
            out.xHotspot = (DWORD)snap.hx;
            out.yHotspot = (DWORD)snap.hy;
            if (!snap.has_color) {
                out.hbmMask = make_mono(snap.w, snap.h, snap.and_mask.data(), snap.xor_mono.data());
                if (!out.hbmMask) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            } else {
                if (!snap.alpha) for (uint32_t &p : snap.argb) p &= 0xFFFFFF;
                out.hbmMask = make_mono(snap.w, snap.h, snap.and_mask.data(), nullptr);
                if (!out.hbmMask) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                out.hbmColor = CI_API("gdi32", "CreateBitmap", HBITMAP (WINAPI *)(int, int, UINT, UINT, const void *))(snap.w, snap.h, 1, 32, snap.argb.data());
                if (!out.hbmColor) {
                    CI_API("gdi32", "DeleteObject", BOOL (WINAPI *)(HGDIOBJ))(out.hbmMask);
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
            }
        } else {
            /* system cursors and icons are drawn by the compositor/theme: an empty 32x32 image. IDI_APPLICATION
             * and IDC_ARROW share their value, so a system handle reports a cursor. */
            static const uint8_t stock_zero[32 * 32] = {};
            static const auto stock_ones = [] {
                struct { uint8_t d[32 * 32]; } a{};
                for (uint8_t &v : a.d) v = 1;
                return a;
            }();
            uintptr_t id = (uintptr_t)h;
            out.fIcon = FALSE;
            out.xHotspot = out.yHotspot = (id == 32513 /* IBEAM */ || id == 32515 /* CROSS */ || (id >= 32640 && id <= 32646) /* sizes */) ? 16 : 0;
            out.hbmMask = make_mono(32, 32, stock_ones.d, stock_zero);
            if (!out.hbmMask) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
    } else {
        out.fIcon = o->is_icon; out.xHotspot = (DWORD)o->hx; out.yHotspot = (DWORD)o->hy;
        if (o->h == 0) {
            int mw = o->w > 0 ? o->w : 1;
            px_buf<uint8_t> z;
            if (!z.assign_zero((size_t)mw)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            out.hbmMask = make_mono(mw, 1, z.data(), nullptr);
            if (!out.hbmMask) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        } else if (!o->xor_mono.empty()) {
            const uint8_t *extra = (o->mask_h > 2 * o->h && (int)o->extra_mask.size() == o->w) ? o->extra_mask.data() : nullptr;
            out.hbmMask = make_mono(o->w, o->h, o->and_mask.data(), o->xor_mono.data(), extra);
            if (!out.hbmMask) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        } else {
            px_buf<uint32_t> c;
            if (!c.copy_from(o->argb)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            out.hbmMask = make_mono(o->w, o->h, o->and_mask.data(), nullptr);
            if (!out.hbmMask) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            if (!o->alpha) for (uint32_t &p : c) p &= 0xFFFFFF;
            /* Windows GetIconInfo always returns a 32-bpp DDB for hbmColor, never a DIB section. */
            out.hbmColor = CI_API("gdi32", "CreateBitmap", HBITMAP (WINAPI *)(int, int, UINT, UINT, const void *))(o->w, o->h, 1, 32, c.data());
            if (!out.hbmColor) {
                CI_API("gdi32", "DeleteObject", BOOL (WINAPI *)(HGDIOBJ))(out.hbmMask);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
        }
    }
    if (!tt_poke_copy(ii, &out, sizeof out)) {
        auto pDo = CI_API("gdi32", "DeleteObject", BOOL (WINAPI *)(HGDIOBJ));
        if (out.hbmMask) pDo(out.hbmMask);
        if (out.hbmColor) pDo(out.hbmColor);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
template <class C> struct ICONINFOEX_ { DWORD cbSize; BOOL fIcon; DWORD xHotspot, yHotspot; HBITMAP hbmMask, hbmColor; WORD wResID; C szModName[260]; C szResName[260]; };
template <class C> static BOOL icon_info_ex(HICON h, ICONINFOEX_<C> *ii)
{
    if (!ii) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, &ii->cbSize, sizeof cb)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (cb != sizeof *ii) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (!tt_mem_writable(ii, sizeof *ii)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    ICONINFO_ base;
    if (!tt_GetIconInfo(h, &base)) return FALSE;
    ICONINFOEX_<C> out = {};
    out.cbSize = cb;
    out.fIcon = base.fIcon; out.xHotspot = base.xHotspot; out.yHotspot = base.yHotspot; out.hbmMask = base.hbmMask; out.hbmColor = base.hbmColor;
    icon_ref o = get_icon(h);
    HMODULE mod = nullptr;
    bool orphan = o && o->orphan;
    if (o) {
        out.wResID = o->res_id;
        mod = o->module;
        if constexpr (std::is_same_v<C, char>) {
            tt_utf16_to_acp_cut(o->res_name.c_str(), o->res_name.size(), out.szResName, 260);
        } else {
            for (size_t i = 0; i < o->res_name.size() && i < 259; i++) { out.szResName[i] = (C)o->res_name[i]; out.szResName[i + 1] = 0; }
        }
    } else if (is_stock(h)) out.wResID = (WORD)(uintptr_t)h;
    /* a system icon or cursor (no module, an IDI_ / IDC_ id) is user32's, as on Windows (bug: no module name) */
    bool sys = !mod && out.wResID;
    if (sys) mod = CI_API("kernel32", "GetModuleHandleW", HMODULE (WINAPI *)(LPCWSTR))((LPCWSTR)u"user32.dll");
    if (mod && !orphan) {
        WCHAR m[260] = {};
        CI_API("kernel32", "GetModuleFileNameW", DWORD (WINAPI *)(HMODULE, WCHAR *, DWORD))(mod, m, 260);
        if (sys) {   /* Win11 names user32 without its extension for the system icons and cursors */
            WCHAR *dot = nullptr;
            for (WCHAR *q = m; *q; q++) if (*q == '.') dot = q; else if (*q == '\\') dot = nullptr;
            if (dot) *dot = 0;
        }
        if constexpr (std::is_same_v<C, char>) {
            size_t mlen = 0;
            while (mlen < 260 && m[mlen]) mlen++;
            tt_utf16_to_acp_cut(m, mlen, out.szModName, 260);
        } else {
            for (int i = 0; i < 260; i++) { out.szModName[i] = (C)m[i]; if (!m[i]) break; }
        }
    }
    if (!tt_poke_copy(ii, &out, sizeof out)) {
        auto pDo = CI_API("gdi32", "DeleteObject", BOOL (WINAPI *)(HGDIOBJ));
        if (out.hbmMask) pDo(out.hbmMask);
        if (out.hbmColor) pDo(out.hbmColor);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_GetIconInfoExW(HICON h, ICONINFOEX_<WCHAR> *ii) { return icon_info_ex(h, ii); }
static WINAPI BOOL tt_GetIconInfoExA(HICON h, ICONINFOEX_<char> *ii) { return icon_info_ex(h, ii); }

/* ---- drawing ---- */
static WINAPI BOOL tt_DrawIconEx(HDC dc, int x, int y, HICON h, int cx, int cy, UINT step, HBRUSH brush, UINT flags)
{
    icon_ref ref = get_icon(h);
    icon_obj *o = ref.get();
    if (o && !o->frames.empty()) {   /* an animated cursor: the step's frame; past the last step fails */
        if (step >= o->seq.size()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        o = &o->frames[(size_t)o->seq[step]];
    }
    if (!o) {
        if (is_stock(h)) return TRUE;                          /* themed system images: nothing to draw here */
        tt_set_last_error(ERROR_INVALID_CURSOR_HANDLE_);
        return FALSE;
    }
    if (!dc) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return FALSE; }
    if (cx < 0 || cy < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (!cx) cx = (flags & DI_DEFAULTSIZE) ? metric(o->is_icon ? 11 : 13) : o->w;
    if (!cy) cy = (flags & DI_DEFAULTSIZE) ? metric(o->is_icon ? 12 : 14) : o->h;
    if (cx <= 0 || cy <= 0 || cx > 0x7FFFFFF || cy > 0x7FFFFFF) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    size_t npix = 0, dib_bytes = 0;
    if (!tt::checked_mul((size_t)cx, (size_t)cy, &npix) || !tt::checked_mul(npix, sizeof(uint32_t), &dib_bytes) ||
        dib_bytes > (size_t)INT_MAX) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!(flags & DI_NORMAL)) return TRUE;   /* Win11: neither image nor mask asked for: nothing drawn, TRUE */
    icon_obj s;
    if (!clone_icon_obj(*o, &s, false) || !scale_icon(&s, cx, cy, true)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    cx = s.w; cy = s.h;
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HGDIOBJ (WINAPI *sel_t)(HDC, HGDIOBJ);
    typedef BOOL (WINAPI *blt_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    typedef BOOL (WINAPI *del_t)(HGDIOBJ);
    typedef BOOL (WINAPI *ddc_t)(HDC);
    HDC target = dc; int tx = x, ty = y;
    HDC off = nullptr; HBITMAP offbm = nullptr; HGDIOBJ offold = nullptr;
    if (brush) {                                               /* flicker-free: compose on the brush first */
        off = CI_API("gdi32", "CreateCompatibleDC", ccdc_t)(dc);
        offbm = off ? make_dib(cx, cy, nullptr, nullptr) : nullptr;
        if (!off || !offbm) {
            if (offbm) CI_API("gdi32", "DeleteObject", del_t)(offbm);
            if (off) CI_API("gdi32", "DeleteDC", ddc_t)(off);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
        offold = CI_API("gdi32", "SelectObject", sel_t)(off, offbm);
        RECT r = { 0, 0, cx, cy };
        CI_API("user32", "FillRect", int (WINAPI *)(HDC, const RECT *, HBRUSH))(off, &r, brush);
        target = off; tx = ty = 0;
    }
    HDC mem = CI_API("gdi32", "CreateCompatibleDC", ccdc_t)(dc);
    if (!mem) {
        if (off) { CI_API("gdi32", "SelectObject", sel_t)(off, offold); CI_API("gdi32", "DeleteObject", del_t)(offbm); CI_API("gdi32", "DeleteDC", ddc_t)(off); }
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    bool ok = true;
    if ((flags & DI_NORMAL) == DI_NORMAL && s.alpha) {
        px_buf<uint32_t> pm;
        if (!pm.assign_zero(s.argb.size())) {
            ok = false;
        } else {
            for (size_t i = 0; i < pm.size(); i++) {               /* AlphaBlend wants premultiplied pixels */
                uint32_t p = s.argb[i], a = p >> 24;
                pm[i] = (a << 24) | (((p >> 16 & 255) * a / 255) << 16) | (((p >> 8 & 255) * a / 255) << 8) | ((p & 255) * a / 255);
            }
            HBITMAP b = make_dib(cx, cy, pm.data(), nullptr);
            if (!b) {
                ok = false;
            } else {
                HGDIOBJ old = CI_API("gdi32", "SelectObject", sel_t)(mem, b);
                typedef BOOL (WINAPI *ab_t)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD);
                CI_API("gdi32", "GdiAlphaBlend", ab_t)(target, tx, ty, cx, cy, mem, 0, 0, cx, cy, 0x01FF0000 /* AC_SRC_OVER, 255, AC_SRC_ALPHA */);
                CI_API("gdi32", "SelectObject", sel_t)(mem, old);
                CI_API("gdi32", "DeleteObject", del_t)(b);
            }
        }
    } else {
        /* masks: white = keep (AND), image XORed on top, also where the mask keeps the background (a coloured pixel
         * there inverts it: Windows, Wine cursoricon.c tests; bug: zeroed) */
        px_buf<uint32_t> mask, img;
        if (!mask.assign_zero(s.argb.size()) || !img.assign_zero(s.argb.size())) {
            ok = false;
        } else {
            for (size_t i = 0; i < mask.size(); i++) {
                mask[i] = s.and_mask[i] ? 0xFFFFFF : 0;
                img[i] = !s.xor_mono.empty() ? (s.xor_mono[i] ? 0xFFFFFF : 0) : (s.argb[i] & 0xFFFFFF);
            }
            HBITMAP mb = make_dib(cx, cy, mask.data(), nullptr), ib = mb ? make_dib(cx, cy, img.data(), nullptr) : nullptr;
            if (!mb || !ib) {
                if (mb) CI_API("gdi32", "DeleteObject", del_t)(mb);
                if (ib) CI_API("gdi32", "DeleteObject", del_t)(ib);
                ok = false;
            } else {
                HGDIOBJ old = CI_API("gdi32", "SelectObject", sel_t)(mem, mb);
                if (flags & DI_MASK) CI_API("gdi32", "BitBlt", blt_t)(target, tx, ty, cx, cy, mem, 0, 0, (flags & DI_IMAGE) ? 0x008800C6 /* SRCAND */ : 0x00CC0020 /* SRCCOPY */);
                CI_API("gdi32", "SelectObject", sel_t)(mem, ib);
                if (flags & DI_IMAGE) CI_API("gdi32", "BitBlt", blt_t)(target, tx, ty, cx, cy, mem, 0, 0, (flags & DI_MASK) ? 0x00660046 /* SRCINVERT */ : 0x00CC0020);
                CI_API("gdi32", "SelectObject", sel_t)(mem, old);
                CI_API("gdi32", "DeleteObject", del_t)(mb);
                CI_API("gdi32", "DeleteObject", del_t)(ib);
            }
        }
    }
    CI_API("gdi32", "DeleteDC", ddc_t)(mem);
    if (off) {
        if (ok) CI_API("gdi32", "BitBlt", blt_t)(dc, x, y, cx, cy, off, 0, 0, 0x00CC0020);
        CI_API("gdi32", "SelectObject", sel_t)(off, offold);
        CI_API("gdi32", "DeleteObject", del_t)(offbm);
        CI_API("gdi32", "DeleteDC", ddc_t)(off);
    }
    if (!ok) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return TRUE;
}

namespace {
bool premultiplied_into(const icon_obj *o, px_buf<uint32_t> *out)
{
    if (!out->assign_zero(o->argb.size())) return false;
    for (size_t i = 0; i < o->argb.size(); i++) {
        uint32_t p = o->argb[i], a = p >> 24;
        if (!o->xor_mono.empty() && o->and_mask[i] && o->xor_mono[i]) { (*out)[i] = 0xFF000000; continue; }   /* inverting: black */
        (*out)[i] = (a << 24) | (((p >> 16 & 255) * a / 255) << 16) | (((p >> 8 & 255) * a / 255) << 8) | ((p & 255) * a / 255);
    }
    return true;
}
std::vector<uint32_t> premultiplied(const icon_obj *o)
{
    std::vector<uint32_t> pm(o->argb.size());
    for (size_t i = 0; i < pm.size(); i++) {
        uint32_t p = o->argb[i], a = p >> 24;
        if (!o->xor_mono.empty() && o->and_mask[i] && o->xor_mono[i]) { pm[i] = 0xFF000000; continue; }   /* inverting: black */
        pm[i] = (a << 24) | (((p >> 16 & 255) * a / 255) << 16) | (((p >> 8 & 255) * a / 255) << 8) | ((p & 255) * a / 255);
    }
    return pm;
}
void show_cursor_frame(uintptr_t handle, uint64_t obj_gen, const icon_obj *src, bool cacheable)
{
    if (!src || src->w <= 0 || src->h <= 0 || src->argb.size() != (size_t)src->w * (size_t)src->h ||
        src->and_mask.size() < src->argb.size() ||
        (!src->xor_mono.empty() && src->xor_mono.size() < src->argb.size()))
        return;
    if (cacheable && tt_wl_try_set_cached_cursor(handle, obj_gen, src->w, src->h, src->hx, src->hy))
        return;
    if (!tt_wl_available()) return;
    px_buf<uint32_t> pm;
    if (!premultiplied_into(src, &pm)) return;
    if (cacheable)
        tt_wl_set_cursor_image_keyed(handle, obj_gen, pm.data(), src->w, src->h, src->hx, src->hy);
    else
        tt_wl_set_cursor_image(pm.data(), src->w, src->h, src->hx, src->hy);
}
/* the animation: a native thread steps through frames via icon_ref until another cursor is set;
 * anim_lock serializes anim_gen changes with Wayland cursor updates (nests outside tt_wl_lock,
 * never held together with icons_lock) so a waking frame never clobbers a newly set cursor */
pthread_mutex_t anim_lock = PTHREAD_MUTEX_INITIALIZER;
static void invalidate_cursor_cache_sync(const std::vector<std::pair<uintptr_t, uint64_t>> &inval,
                                         uintptr_t h, uint64_t gone_gen, size_t gone_frames)
{
    if (!tt_wl_available()) return;
    if (inval.empty() && !gone_gen) return;
    /* Serialize with anim_lock (strictly outside icons_lock and tt_wl_lock) so an in-flight
     * animate()/tt_cursoricon_show() either finishes before invalidation or observes o->destroyed. */
    pthread_mutex_lock(&anim_lock);
    for (const auto &p : inval) tt_wl_invalidate_cursor_cache(p.first, p.second);
    if (gone_gen) tt_wl_invalidate_cursor_cache(h, gone_gen, (uint64_t)gone_frames + 1u);
    pthread_mutex_unlock(&anim_lock);
}
std::atomic<unsigned> anim_gen{ 0 };
std::atomic<int> anim_steps{ 0 };   /* frames shown by the running animation (tests read it via GetCursorFrameInfo) */
struct anim_job { icon_ref ref; uintptr_t handle; unsigned gen; };
void *animate(void *p)
{
    anim_job *j = (anim_job *)p;
    const icon_obj *o = j->ref.get();
    const size_t nsteps = o->seq.size();
    for (size_t i = 1; anim_gen.load(std::memory_order_acquire) == j->gen; i = (i + 1) % nsteps) {
        int ms = o->rate_ms[(i + nsteps - 1) % nsteps];
        if (ms > 0) {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            int64_t ns = (int64_t)ts.tv_nsec + (int64_t)ms * 1000000LL;
            ts.tv_sec += (time_t)(ns / 1000000000LL);
            ts.tv_nsec = (long)(ns % 1000000000LL);
            while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, nullptr) == EINTR) {}
        }
        pthread_mutex_lock(&anim_lock);
        bool alive = anim_gen.load(std::memory_order_acquire) == j->gen;
        if (alive) {
            int fi = o->seq[i];
            if (fi >= 0 && (size_t)fi < o->frames.size()) {
                const icon_obj &f = o->frames[(size_t)fi];
                bool cacheable = !__atomic_load_n(&o->destroyed, __ATOMIC_ACQUIRE);
                show_cursor_frame(j->handle, f.gen, &f, cacheable);
            }
            anim_steps.fetch_add(1, std::memory_order_relaxed);
        }
        pthread_mutex_unlock(&anim_lock);
        if (!alive) break;
    }
    delete j;
    return nullptr;
}
}
/* an icon's pixels (the window icon, wlhints.cpp): premultiplied ARGB, top-down; copied under the
 * table lock, so a DestroyIcon meanwhile cannot free them under us */
bool tt_cursoricon_pixels(HICON h, std::vector<uint32_t> &premul, int *w, int *hh)
{
    size_t i = 0;
    if (!icon_index(h, &i)) return false;
    bool ok = false;
    {
        tt::SysvScopedRdLock lk(icons_lock);
        icon_obj *o = i < icons.size() ? icons[i] : nullptr;
        if (o && o->w > 0 && o->h > 0 && o->argb.size() == (size_t)o->w * o->h && o->and_mask.size() >= o->argb.size()) {
            premul = premultiplied(o); *w = o->w; *hh = o->h; ok = true;
        }
    }
    return ok;
}
/* IDI_APPLICATION (the system's "some application" icon, or a CopyImage/LoadImage copy of it):
 * wlhints.cpp leaves the desktop entry's icon instead of sending this stock picture (rev-590 M3) */
bool tt_cursoricon_is_application(HICON h)
{
    if ((uintptr_t)h == 32512) return true;
    size_t i = 0;
    if (!icon_index(h, &i)) return false;
    tt::SysvScopedRdLock lk(icons_lock);
    icon_obj *o = i < icons.size() ? icons[i] : nullptr;
    return o && o->is_icon && !o->module && o->res_id == 32512;
}
namespace {
struct exe_grp_ctx { bool found; WORD id; wstring16 name; };
}
static WINAPI BOOL exe_grp_enum_cb(HMODULE, LPCWSTR, LPCWSTR name, LONG_PTR lp)
{
    auto *c = (exe_grp_ctx *)lp;
    c->found = true;
    if ((uintptr_t)name < 0x10000) c->id = (WORD)(uintptr_t)name;
    else c->name = name;
    return FALSE;
}
/* Decode all distinct native sizes from the main .exe's first RT_GROUP_ICON resource (premultiplied
 * ARGB, highest bpp per size) without allocating HICON handles or clobbering LastError. */
void tt_cursoricon_exe_icons(void (*cb)(int w, int h, const uint32_t *px, void *ctx), void *ctx)
{
    if (!cb) return;
    DWORD saved_err = tt_get_last_error();
    HMODULE mod = CI_API("kernel32", "GetModuleHandleW", HMODULE (WINAPI *)(LPCWSTR))(nullptr);
    if (!mod) { tt_set_last_error(saved_err); return; }
    exe_grp_ctx gc = { false, 0, {} };
    typedef BOOL (WINAPI *enum_fn_t)(HMODULE, LPCWSTR, BOOL (WINAPI *)(HMODULE, LPCWSTR, LPCWSTR, LONG_PTR), LONG_PTR);
    CI_API("kernel32", "EnumResourceNamesW", enum_fn_t)(mod, (LPCWSTR)(uintptr_t)14 /* RT_GROUP_ICON */, exe_grp_enum_cb, (LONG_PTR)&gc);
    if (gc.found) {
        LPCWSTR gname = gc.name.empty() ? (LPCWSTR)(uintptr_t)gc.id : gc.name.c_str();
        DWORD gsize = 0;
        const BYTE *grp = resource(mod, gname, (LPCWSTR)(uintptr_t)14, &gsize);
        icondir hdr;
        if (grp && gsize >= sizeof(icondir) && tt_peek_copy(&hdr, grp, sizeof hdr)) {
            if (!hdr.reserved && hdr.type == 1 && hdr.count > 0) {
                size_t max_entries = (gsize - sizeof(icondir)) / sizeof(grpiconentry);
                size_t cnt = std::min<size_t>(hdr.count, max_entries);
                struct cand { grpiconentry e; int bpp; };
                std::vector<cand> cands;
                if (tt::try_vec_grow(cands, cnt)) {
                    for (size_t i = 0; i < cnt; i++) {
                        grpiconentry e;
                        if (!tt_peek_copy(&e, grp + sizeof(icondir) + i * sizeof(grpiconentry), sizeof e)) break;
                        int bpp = e.bpp ? e.bpp : (e.colors == 2 ? 1 : e.colors == 16 ? 4 : 8);
                        cands.push_back({ e, bpp });
                    }
                }
                std::stable_sort(cands.begin(), cands.end(), [](const cand &a, const cand &b) {
                    if (a.bpp != b.bpp) return a.bpp > b.bpp;
                    return a.e.bytes > b.e.bytes;
                });
                std::vector<int> seen_sizes;
                for (const cand &c : cands) {
                    DWORD isz = 0;
                    const BYTE *img = resource(mod, (LPCWSTR)(uintptr_t)c.e.id, (LPCWSTR)(uintptr_t)3 /* RT_ICON */, &isz);
                    if (!img || isz < 12u || !tt_mem_readable(img, isz)) continue;
                    icon_obj o;
                    o.is_icon = true;
                    if (!decode_image(img, isz, &o) || o.w <= 0 || o.h <= 0) continue;
                    if (o.argb.size() != (size_t)o.w * (size_t)o.h || o.and_mask.size() < o.argb.size()) continue;
                    int sq = std::max(o.w, o.h);
                    if (std::find(seen_sizes.begin(), seen_sizes.end(), sq) != seen_sizes.end()) continue;
                    seen_sizes.push_back(sq);
                    std::vector<uint32_t> pm = premultiplied(&o);
                    cb(o.w, o.h, pm.data(), ctx);
                }
            }
        }
    }
    tt_set_last_error(saved_err);
}
uint64_t tt_cursoricon_epoch(void) { return icon_epoch.load(std::memory_order_acquire); }
uint64_t tt_cursoricon_gen(HCURSOR c)
{
    size_t i = 0;
    if (!icon_index((HICON)c, &i)) return 0;
    tt::SysvScopedRdLock lk(icons_lock);
    return (i < icons.size() && icons[i]) ? icons[i]->gen : 0;
}
void tt_cursoricon_set_shape(int idc)
{
    pthread_mutex_lock(&anim_lock);
    anim_gen.fetch_add(1, std::memory_order_release);
    tt_wl_set_cursor_shape(idc);
    pthread_mutex_unlock(&anim_lock);
}

/* SetCursor with a custom cursor: hand its image to the compositor (animated ones step on a timer
 * thread); false for system cursors */
/* blank: the cursor has no visible pixel (a game hiding it with a blank cursor, as Wine's cursor_buffer_is_transparent sees it) */
bool tt_cursoricon_show(HCURSOR c, bool *blank, uint64_t *out_gen, int *out_w, int *out_h, int *out_hx, int *out_hy)
{
    uintptr_t v = (uintptr_t)c;
    size_t idx = 0;
    if (!icon_index((HICON)c, &idx)) return false;
    int w = 0, h = 0, hx = 0, hy = 0;
    uint64_t obj_gen = 0;
    bool is_blank = false;
    bool animated = false;
    icon_ref ref;   /* declared outside anim_lock so ~icon_ref() never nests icons_lock inside anim_lock */
    {
        tt::SysvScopedRdLock lk(icons_lock);
        icon_obj *o = idx < icons.size() ? icons[idx] : nullptr;
        if (o && o->w > 0 && o->h > 0 && o->argb.size() == (size_t)o->w * o->h && o->and_mask.size() >= o->argb.size()) {
            w = o->w; h = o->h; hx = o->hx; hy = o->hy;
            obj_gen = o->gen;
            int8_t bs = __atomic_load_n(&o->blank_state, __ATOMIC_RELAXED);
            if (bs < 0) {
                bool b = o->seq.size() <= 1;
                if (b) {
                    for (size_t i = 0; i < o->argb.size(); i++) {
                        if ((o->argb[i] >> 24) || (!o->xor_mono.empty() && o->and_mask[i] && o->xor_mono[i])) { b = false; break; }
                    }
                }
                bs = b ? 1 : 0;
                __atomic_store_n(&o->blank_state, bs, __ATOMIC_RELAXED);
            }
            is_blank = bs != 0;
            animated = o->seq.size() > 1 && o->rate_ms.size() == o->seq.size() && !o->frames.empty();
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_RELAXED);
            ref = icon_ref(o);
        }
    }
    if (!ref) return false;
    if (blank) *blank = is_blank;
    if (out_gen) *out_gen = obj_gen;
    if (out_w) *out_w = w;
    if (out_h) *out_h = h;
    if (out_hx) *out_hx = hx;
    if (out_hy) *out_hy = hy;
    anim_job *j = animated ? new (std::nothrow) anim_job{ {}, v, 0 } : nullptr;
    const icon_obj *step0 = ref.get();
    uint64_t step0_gen = obj_gen;
    if (animated) {
        int fi = ref->seq[0];
        if (fi >= 0 && (size_t)fi < ref->frames.size()) {
            const icon_obj &f0 = ref->frames[(size_t)fi];
            if (f0.w == w && f0.h == h && f0.hx == hx && f0.hy == hy) {
                step0 = &f0;
                step0_gen = f0.gen;
            }
        }
    }
    pthread_mutex_lock(&anim_lock);
    unsigned gen = anim_gen.fetch_add(1, std::memory_order_release) + 1;   /* any running animation stops */
    bool cacheable = !__atomic_load_n(&ref->destroyed, __ATOMIC_ACQUIRE);
    show_cursor_frame(v, step0_gen, step0, cacheable);
    if (j) j->gen = gen;
    pthread_mutex_unlock(&anim_lock);
    if (j) {
        j->ref = std::move(ref);
        anim_steps.store(0, std::memory_order_relaxed);
        pthread_t t; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&t, &a, animate, j)) delete j;
        pthread_attr_destroy(&a);
    }
    return true;
}
/* GetCursorFrameInfo (undocumented): the step's display rate (jiffies) and the step count */
static WINAPI HCURSOR tt_GetCursorFrameInfo(HCURSOR c, DWORD reserved, DWORD step, DWORD *rate, DWORD *steps)
{
    (void)reserved;
    icon_ref o = get_icon((HICON)c);
    if (!o || !rate || !steps) return nullptr;
    if (!tt_mem_writable(rate, sizeof *rate) || !tt_mem_writable(steps, sizeof *steps)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return nullptr;
    }
    if (o->seq.empty()) { *rate = 0; *steps = 1; return c; }
    if (step >= o->seq.size()) return nullptr;
    /* a one-frame animation is the cursor itself, at rate 0 (Windows, Wine cursoricon.c tests; bug: a frame copy) */
    if (o->frames.size() == 1) { *rate = 0; *steps = (DWORD)o->seq.size(); return c; }
    int fi = o->seq[step];
    HICON fh = nullptr;
    if (fi >= 0 && (size_t)fi < o->frames.size()) {
        {
            tt::SysvScopedRdLock lk(icons_lock);
            if ((size_t)fi < o->frame_handles.size())
                fh = o->frame_handles[fi];
        }
        if (!fh) {
            icon_obj *fo = new (std::nothrow) icon_obj();
            if (fo) {
                const icon_obj &src = o->frames[fi];
                fo->is_icon = src.is_icon;
                fo->w = src.w; fo->h = src.h; fo->hx = src.hx; fo->hy = src.hy;
                fo->alpha = src.alpha;
                fo->shared = true;
                if (!fo->argb.copy_from(src.argb) || !fo->and_mask.copy_from(src.and_mask) ||
                    !fo->xor_mono.copy_from(src.xor_mono)) {
                    delete fo;
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return nullptr;
                }
                tt::SysvScopedWrLock lk(icons_lock);
                if (o->frame_handles.size() < o->frames.size()) {
                    if (!tt::try_vec_grow(o->frame_handles, o->frames.size())) {
                        lk.unlock();
                        delete fo;
                        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                        return nullptr;
                    }
                    o->frame_handles.resize(o->frames.size(), nullptr);
                }
                fh = o->frame_handles[fi];
                if (!fh) {
                    size_t slot = 0;
                    if (!icon_alloc_slot_locked(fo, &slot)) {
                        lk.unlock();
                        delete fo;
                        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                        return nullptr;
                    }
                    icon_epoch.fetch_add(1, std::memory_order_release);
                    fh = icon_handle(slot);
                    o->frame_handles[fi] = fh;
                    fo = nullptr;
                }
                lk.unlock();
                delete fo;
            }
        }
    }
    *rate = (DWORD)o->rate_jiffies[step]; *steps = (DWORD)o->seq.size();
    return (HCURSOR)(fh ? fh : (HICON)c);
}
int tt_cursor_anim_steps(void) { return anim_steps.load(); }

TT_EXPORTS("user32", cursoricon,
    TT_X(LookupIconIdFromDirectoryEx), TT_X(LookupIconIdFromDirectory), TT_X(CreateIconFromResourceEx), TT_X(CreateIconFromResource),
    TT_X(LoadIconW), TT_X(LoadIconA), TT_X(LoadCursorW), TT_X(LoadCursorA), TT_X(LoadCursorFromFileW), TT_X(LoadCursorFromFileA),
    TT_X(CreateIconIndirect), TT_X(CreateCursor), TT_X(CreateIcon), TT_X(CopyIcon), TT_X(DestroyIcon), TT_X(DestroyCursor),
    TT_X(GetIconInfo), TT_X(GetIconInfoExW), TT_X(GetIconInfoExA), TT_X(DrawIconEx), TT_X(GetCursorFrameInfo))
