/*
 * P3-1 Core Kernel closure (Part 2B): kernel32 companion APIs + remaining 2 sechost exports.
 *
 * Covers:
 *   - Volumes, DOS devices, mount points, file helpers (DefineDosDeviceA/W, SetVolumeMountPointA/W,
 *     DeleteVolumeMountPointA/W, SetVolumeLabelA/W, FindFirstVolumeMountPointA/W, FindVolumeMountPointClose,
 *     MoveFileWithProgressA/W, ReplaceFile, CheckNameLegalDOS8Dot3A/W)
 *   - Transacted file APIs (CreateDirectory/CreateFile/CreateHardLink/DeleteFile/FindFirstFile/
 *     GetFileAttributes/MoveFile/RemoveDirectory Transacted A/W)
 *   - Backup streams (BackupRead, BackupSeek, BackupWrite)
 *   - Mailslots (CreateMailslotA/W, GetMailslotInfo, SetMailslotInfo)
 *   - Console aliases, command history, input exe name, pseudo-consoles, console handles/fonts/modes
 *   - User-Mode Scheduling (UMS) APIs
 *   - Tape APIs (CreateTapePartition, EraseTape, Get/SetTapeParameters, Get/SetTapePosition,
 *     GetTapeStatus, PrepareTape, WriteTapemark)
 *   - AppRecovery, CommConfigDialog, Power, Selector, Profile, HandleContext, CriticalSection,
 *     TLS internal, LoadModule, FatalExit, WinMM time* forwarders, Win9x/i386 thunk exports
 *   - sechost device notification registration (I_ScRegisterDeviceNotification, I_ScUnregisterDeviceNotification)
 */
#include "titania.h"
#include "prefix_tools.h"
#include "console_session.h"
#include "file_internal.h"
#include "nt_io.h"
#include "nt_due.h"
#include "iocp_post.h"
#include "util/plain_lock.h"
extern void tt_ov_wake_if_needed(void *ovp);
extern void tt_complete_io_apc(tt_thread *th, void (WINAPI *apc)(DWORD, DWORD, void *), void *ov, DWORD nt_status, DWORD bytes);
extern bool tt_console_get_win_dims(HANDLE h, int *win_w, int *win_h, int *max_w, int *max_h);
extern void tt_pipe_shared(tt_object *o);
extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
extern ssize_t tt_pipe_raw_read(int fd, void *buf, size_t n, bool *rest);
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;
#include "nls.h"
#include "util/stdcall_takes.h"
#include "util/ascii.h"
#include "util/byte_lock.h"
#include "util/unflocked_mmap.h"
#include "util/code_ptr.h"
#include "util/handle_rights.h"
#include "util/unwind_lock.h"
#include "util/io_threads.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/exit_code.h"
#include "util/completing.h"
#include "util/apc_hold.h"
#include "util/dos_attrib.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/flock_ns.h"
#include "util/rwlock.h"
#include "util/fnv1a.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/host_move.h"
#include "util/keep_errno.h"
#include "util/known_wait.h"
#include "util/open_eintr.h"
#include "util/poll_eintr.h"
#include "util/run_dir.h"
#include "util/sd_tail.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/win_path.h"
#include "util/sysv_lock.h"
#include "codepage.h"
#include "fingerprint.h"
#include "ktm_internal.h"
#include "nt_internal.h"

#include <algorithm>
#include <atomic>
#include <ctype.h>
#include <deque>
#include <memory>
#include <errno.h>
#include <fcntl.h>
#include <limits>
#include <limits.h>
#include <map>
#include <new>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <strings.h>
#include "util/random.h"
#include "util/win_id.h"
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
DWORD tt_file_get_attrs_w(const WCHAR *p);   /* file_path.cpp */
ULONG tt_link_mark_get(const char *path, const struct stat *ls, bool *dir);   /* file_path.cpp */
bool tt_fd_path(int fd, std::string *out);                     /* share.cpp */
bool tt_share_path_delete_pending(dev_t dev, ino_t ino, const char *path);
bool tt_any_name_held(void), tt_name_held(const std::string &key);   /* share.cpp */

extern int tt_console_kind_ref(HANDLE h, tt_object **out_obj);

namespace {

typedef LONG HRESULT;

#ifndef ERROR_BUFFER_OVERFLOW
#define ERROR_BUFFER_OVERFLOW 111
#endif
#ifndef ERROR_INVALID_NAME
#define ERROR_INVALID_NAME 123
#endif
#ifndef ERROR_LABEL_TOO_LONG
#define ERROR_LABEL_TOO_LONG 154
#endif
#ifndef ERROR_BUSY
#define ERROR_BUSY 170
#endif
#ifndef ERROR_SEEK
#define ERROR_SEEK 25
#endif
#ifndef ERROR_WRITE_FAULT
#define ERROR_WRITE_FAULT 29
#endif
#ifndef ERROR_READ_FAULT
#define ERROR_READ_FAULT 30
#endif
#ifndef ERROR_NOACCESS
#define ERROR_NOACCESS 998
#endif
#ifndef ERROR_CANCELLED
#define ERROR_CANCELLED 1223
#endif
#ifndef ERROR_TIMEOUT
#define ERROR_TIMEOUT 1460
#endif
#ifndef S_OK
#define S_OK ((HRESULT)0)
#endif

#define K32P3_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

template <class Fn>
static Fn k32_fn(void **slot, const char *name)
{
    return (Fn)tt_cached_builtin(slot, "kernel32", name);
}

static std::string to_lower_ascii(const std::string &s) { return tt_ascii_lower_str(s); }
static std::u16string to_lower_u16(const std::u16string &s) { return tt_u16_ascii_lower(s); }

static std::u16string wptr_to_u16(const WCHAR *w)
{
    return w ? std::u16string((const char16_t *)w) : std::u16string();
}

static bool check_ktm_tx(HANDLE h)
{
    int st = tt_ktm_tx_state(h);
    if (st == 0) return true;
    if (st == 1 || st == 2) { tt_set_last_error(6701 /* ERROR_TRANSACTION_NOT_ACTIVE */); return false; }
    tt_set_last_error(6700 /* ERROR_INVALID_TRANSACTION */);
    return false;
}

static bool tx_ref_active(HANDLE h, tt_ktm::KtmRef<tt_ktm::tx_state> &out)
{
    tt::Ref r = tt::handle(h, TT_OBJ_CUSTOM);
    if (!r || r->u.custom.kind != tt_ktm::KIND_TX || r->u.custom.destroy != tt_ktm::tx_destroy || !r->u.custom.data) {
        tt_set_last_error(6700 /* ERROR_INVALID_TRANSACTION */);
        return false;
    }
    auto *t = (tt_ktm::tx_state *)r->u.custom.data;
    {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (t->state != 0) {
            tt_set_last_error(6701 /* ERROR_TRANSACTION_NOT_ACTIVE */);
            return false;
        }
    }
    out.obj = std::move(r);
    out.ptr = t;
    return true;
}

static std::string tx_normalize_abs_unix(const std::string &raw)
{
    std::vector<std::string> parts;
    size_t i = 0, n = raw.size();
    while (i < n) {
        while (i < n && raw[i] == '/') i++;
        if (i >= n) break;
        size_t j = i;
        while (j < n && raw[j] != '/') j++;
        std::string comp = raw.substr(i, j - i);
        if (comp == ".") {
            /* skip */
        } else if (comp == "..") {
            if (!parts.empty()) parts.pop_back();
        } else {
            parts.push_back(std::move(comp));
        }
        i = j;
    }
    if (parts.empty()) return "/";
    std::string out;
    for (const auto &c : parts) {
        out.push_back('/');
        out += c;
    }
    return out;
}

/* the absolute host path and the key of a transaction's names (TxStagedFile, tt_name_hold) of a host path */
static bool tx_name_key(const char *unix_path, std::string &unix_out, std::string &key_out)
{
    std::string p(unix_path);
    if (p[0] != '/') {
        char *cwd = getcwd(nullptr, 0);
        if (!cwd) return false;
        p = std::string(cwd) + "/" + p;
        free(cwd);
    }
    unix_out = tx_normalize_abs_unix(p);
    key_out = tt_name_fold(unix_out.data(), unix_out.size());   /* (bug, DATA LOSS where the host ignores case: ASCII only, the commit deleted what it had placed) */
    return true;
}

static bool tx_is_device_or_pipe_path(const std::string &u8)
{
    std::string norm;
    norm.reserve(u8.size());
    for (char c : u8) {
        char lc = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
        norm.push_back(lc == '/' ? '\\' : lc);
    }
    if (norm.rfind("\\\\.\\", 0) == 0) return true;
    if (norm.rfind("\\\\?\\pipe\\", 0) == 0) return true;
    if (norm.rfind("\\\\?\\mailslot\\", 0) == 0) return true;
    return false;
}

static bool tx_resolve_unix_path(const std::u16string &wpath, std::string &unix_out, std::string &key_out, std::string *new_name = nullptr)   /* new_name: it is a file's new name */
{
    if (wpath.empty()) return false;
    std::string u8 = tt_u16_to_utf8(wpath);
    if (u8.empty() || tx_is_device_or_pipe_path(u8)) return false;
    char *u = nullptr;
    if (!new_name) u = tt_win_to_unix(u8.c_str());
    else tt_new_name_resolve_unix(u8.c_str(), &u, new_name);
    if (!u || !u[0]) { free(u); return false; }
    const bool ok = tx_name_key(u, unix_out, key_out);
    free(u);
    if (!ok) return false;
    if (new_name) *new_name = unix_out.substr(0, unix_out.rfind('/') + 1) + new_name->substr(new_name->rfind('/') + 1);
    return true;
}

static uint64_t tx_stage_nonce()
{
    static std::atomic<uint64_t> nonce{0};
    uint64_t v = nonce.load(std::memory_order_acquire);
    if (v) return v;
    uint64_t r = 0;
    if (!tt_getrandom_full(&r, sizeof(r), 0) || r == 0) {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        r = ((uint64_t)ts.tv_nsec << 24) ^ (uint64_t)ts.tv_sec ^ ((uint64_t)getpid() * 0x9e3779b97f4a7c15ULL);
        if (!r) r = 1;
    }
    uint64_t zero = 0;
    if (nonce.compare_exchange_strong(zero, r, std::memory_order_acq_rel, std::memory_order_acquire))
        return r;
    return zero;
}

static std::atomic<uint64_t> s_tx_stage_seq{1};
static uint64_t tx_next_stage_seq() { return s_tx_stage_seq.fetch_add(1, std::memory_order_relaxed); }

/* data false: an empty file with the descriptor and attributes only */
static bool tx_copy_file_unix(const char *src, const char *dst, int *err_out = nullptr, bool data = true)
{
    if (err_out) *err_out = 0;
    int in_fd = tt_open_regular_ro(src);
    if (in_fd < 0) { if (err_out) *err_out = errno; return false; }
    struct stat st{};
    tt_btime birth{};
    if (tt_stat_birth(in_fd, "", AT_EMPTY_PATH, &st, &birth)) { if (err_out) *err_out = errno; close(in_fd); return false; }
    const mode_t mode = st.st_mode & 0777u ? st.st_mode & 0777u : 0600u;
    /* writable until the end: a read-only file takes no attribute (bug: a transaction with one failed with ERROR_ACCESS_DENIED) */
    int out_fd;
    do { out_fd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode | 0200u); } while (out_fd < 0 && errno == EINTR);
    if (out_fd < 0) {
        int e = errno;
        close(in_fd);
        if (err_out) *err_out = e;
        return false;
    }
    char buf[2048];
    /* what the commit puts in the file's place is protected as it was (bug: it had lost its descriptor, attributes and times) */
    int copy_err = tt_sd_file_copy(in_fd, out_fd);
    bool ok = !copy_err;
    tt_dos_attrib d{ 0x20 /* FILE_ATTRIBUTE_ARCHIVE */ };
    const char *leaf = strrchr(src, '/');
    if (ok && (tt_dos_attrib_get(in_fd, &d) || (leaf && leaf[1] != '.') /* hidden by its name */)) {
        if (!d.created) d.created = (uint64_t)tt_unix_ft64(&birth);
        tt_dos_attrib_set(out_fd, d);
    }
    if (ok && tt_has_streams(src)) tt_mark_streams(dst);   /* they stay under the name: DeleteFile looks for them */
    while (ok && data) {
        ssize_t nr;
        do { nr = read(in_fd, buf, sizeof(buf)); } while (nr < 0 && errno == EINTR);
        if (nr == 0) break;
        if (nr < 0) { copy_err = errno; ok = false; break; }
        ssize_t off = 0;
        while (off < nr) {
            ssize_t nw;
            do { nw = write(out_fd, buf + off, (size_t)(nr - off)); } while (nw < 0 && errno == EINTR);
            if (nw <= 0) { copy_err = nw < 0 ? errno : EIO; ok = false; break; }
            off += nw;
        }
        if (!ok) break;
    }
    close(in_fd);
    const tt_ftime times[2] = { tt_atime(st, birth), tt_mtime(st, birth) };
    if (ok && data) tt_set_ftimes(out_fd, nullptr, times);
    if (ok && !(mode & 0200u)) {   /* a FAT or NTFS drive whose files are root's refuses it, and the copy goes on */
        (void)!fchmod(out_fd, mode);
        tt_readonly_attr(out_fd, true);
    }
    if (close(out_fd) != 0) { if (!copy_err) copy_err = errno; ok = false; }
    if (!ok) {
        (void)unlink(dst);
        if (err_out) *err_out = copy_err;
    }
    return ok;
}

static bool tx_make_stage_path(const std::string &target_unix, uint64_t tx_seq, uint64_t stage_seq,
                               std::string &stage_unix_out, std::u16string &stage_win_out)
{
    size_t slash = target_unix.rfind('/');
    if (slash == std::string::npos) return false;
    std::string dir = target_unix.substr(0, slash + 1);
    struct stat dst{};
    if (stat(dir.c_str(), &dst) != 0 || !S_ISDIR(dst.st_mode)) return false;
    char tmp[160];
    snprintf(tmp, sizeof(tmp), ".tt_ktm_%lu_%016llx_%llu_%llu.tmp",
             (unsigned long)getpid(), (unsigned long long)tx_stage_nonce(),
             (unsigned long long)tx_seq, (unsigned long long)stage_seq);
    stage_unix_out = dir + tmp;
    char *win_u8 = tt_unix_to_win(stage_unix_out.c_str());
    if (!win_u8) return false;
    tt::U16 w(win_u8);
    free(win_u8);
    stage_win_out = wptr_to_u16(w.c_str());
    return !stage_win_out.empty();
}

/* ============================================================================
 * 1. Volumes, DOS Devices, Mount Points, Labels, MoveFileWithProgress, 8.3 Names
 * ============================================================================ */

struct DosDevEntry {
    std::string orig_name;
    std::vector<std::string> targets;
};

struct VolMountEntry {
    std::string orig_mp;
    std::string vol_name;
};
alignas(64) static pthread_rwlock_t g_dosdev_lock = PTHREAD_RWLOCK_INITIALIZER;
alignas(64) static pthread_mutex_t g_dosdev_write_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_dosdev_write_cv = PTHREAD_COND_INITIALIZER;
static bool g_dosdev_write_busy = false;
alignas(64) static uint32_t g_dosdev_drive_mask = 0;   /* atomic bit (drive - 'a') set iff "X:" is in g_dosdev_map */
static uint32_t g_dosdev_disk_present = 0;             /* atomic: 1 iff <tt_prefix>/.tt_dosdevices was present at last sync */
static uint32_t g_dosdev_write_gen = 0;                /* atomic: odd while off-lock save is in flight, even when idle */
static void dosdev_write_gate_unwind(void *p)
{
    if (!p) return;
    tt::PlainLock l(g_dosdev_write_lock);
    if (__atomic_load_n(&g_dosdev_write_gen, __ATOMIC_ACQUIRE) & 1u)
        __atomic_add_fetch(&g_dosdev_write_gen, 1u, __ATOMIC_RELEASE);
    g_dosdev_write_busy = false;
    pthread_cond_broadcast(&g_dosdev_write_cv);
}
struct DosDevWriteGate {
    tt::UnwindUndo undo_;
    bool held_ = false;
    [[gnu::noinline]] void acquire()
    {
        tt::SysvScopedLock l(g_dosdev_write_lock);
        while (g_dosdev_write_busy) {
            if (tt_process_only_exiter()) return;
            tt_cond_wait_look(&g_dosdev_write_cv, &g_dosdev_write_lock);
        }
        g_dosdev_write_busy = true;
        held_ = true;
        undo_.held((void *)1);
        tt_nosuspend_enter();
    }
    [[gnu::noinline]] void release()
    {
        if (!held_) return;
        tt::SysvScopedLock l(g_dosdev_write_lock);
        if (__atomic_load_n(&g_dosdev_write_gen, __ATOMIC_ACQUIRE) & 1u)
            __atomic_add_fetch(&g_dosdev_write_gen, 1u, __ATOMIC_RELEASE);
        held_ = false;
        g_dosdev_write_busy = false;
        undo_.end();
        pthread_cond_broadcast(&g_dosdev_write_cv);
        tt_nosuspend_leave();
    }
    __attribute__((always_inline)) DosDevWriteGate()
        : undo_(nullptr, dosdev_write_gate_unwind, /*at_end=*/true) { acquire(); }
    bool locked() const { return held_; }
    __attribute__((always_inline)) ~DosDevWriteGate() { release(); }
    DosDevWriteGate(const DosDevWriteGate &) = delete;
    DosDevWriteGate &operator=(const DosDevWriteGate &) = delete;
};
static uint32_t g_dosdev_reload_gen = 0;               /* atomic: bumped on each reload commit under g_dosdev_lock */
static uint64_t g_dosdev_miss_ns = 0;                  /* atomic: CLOCK_MONOTONIC_COARSE ns of last negative lstat when unmapped */
static uint64_t g_dosdev_miss_phash = 0;               /* atomic: prefix hash for g_dosdev_miss_ns */
extern "C" uint64_t *tt_reg_dosdev_gen(void);          /* registry.cpp: slot 12 in mmapped registry.gen */
struct alignas(64) DosDevStatSnap {
    uint32_t seq = 0;                                  /* seqlock: odd while updating, even when consistent */
    uint8_t valid = 0;
    uint8_t exists = 0;
    uint8_t settled = 0;
    uint8_t has_gen = 0;
    uint64_t seen_gen = 0;
    uint64_t pfx_hash = 0;
    uint64_t pfx_len = 0;
    uint64_t dev = 0;
    uint64_t ino = 0;
    int64_t size = 0;
    int64_t mtim_sec = 0;
    int64_t mtim_nsec = 0;
    int64_t ctim_sec = 0;
    int64_t ctim_nsec = 0;
};
static DosDevStatSnap g_dosdev_snap;
static struct {
    bool valid = false;
    bool exists = false;
    bool settled = false;
    bool has_gen = false;
    uint64_t seen_gen = 0;
    dev_t dev = 0;
    ino_t ino = 0;
    off_t size = 0;
    struct timespec mtim = {};
    struct timespec ctim = {};
    std::string prefix;
} g_dosdev_stat;
static std::unordered_map<std::string, DosDevEntry> g_dosdev_map;
static std::unordered_map<std::string, VolMountEntry> g_vol_mounts;
static std::unordered_map<std::string, std::u16string> g_vol_labels;

static void dosdev_recompute_mask_locked()
{
    uint32_t mask = 0;
    for (const auto &[k, entry] : g_dosdev_map) {
        if (!entry.targets.empty() && k.size() == 2 && k[0] >= 'a' && k[0] <= 'z' && k[1] == ':')
            mask |= 1u << (k[0] - 'a');
    }
    __atomic_store_n(&g_dosdev_drive_mask, mask, __ATOMIC_RELEASE);
}

static const char *dosdev_strip_prefix(const char *s)
{
    if (!s) return "";
    if ((s[0] == '\\' || s[0] == '/') && (s[1] == '\\' || s[1] == '/') &&
        (s[2] == '?' || s[2] == '.') && (s[3] == '\\' || s[3] == '/'))
        s += 4;
    else if ((s[0] == '\\' || s[0] == '/') && s[1] == '?' && s[2] == '?' && (s[3] == '\\' || s[3] == '/'))
        s += 4;
    else if ((s[0] == '\\' || s[0] == '/') && !strncasecmp(s + 1, "GLOBAL??", 8) && (s[9] == '\\' || s[9] == '/'))
        s += 10;
    else if ((s[0] == '\\' || s[0] == '/') && !strncasecmp(s + 1, "DosDevices", 10) && (s[11] == '\\' || s[11] == '/'))
        s += 12;
    for (int d = 0; d < 32 && !strncasecmp(s, "GLOBALROOT", 10) && (s[10] == '\\' || s[10] == '/'); d++) {
        s += 11;
        if (s[0] == '?' && s[1] == '?' && (s[2] == '\\' || s[2] == '/')) s += 3;
        else if (!strncasecmp(s, "GLOBAL??", 8) && (s[8] == '\\' || s[8] == '/')) s += 9;
        else if (!strncasecmp(s, "DosDevices", 10) && (s[10] == '\\' || s[10] == '/')) s += 11;
        else break;
    }
    return s;
}

static bool dosdev_has_dot_segment(const std::string &p)
{
    const char *s = dosdev_strip_prefix(p.c_str());
    if (isalpha((unsigned char)s[0]) && s[1] == ':') s += 2;
    while (*s) {
        while (*s == '\\' || *s == '/') s++;
        const char *e = s;
        while (*e && *e != '\\' && *e != '/') e++;
        size_t n = (size_t)(e - s);
        if ((n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.')) return true;
        s = e;
    }
    return false;
}

static bool dosdev_targets_z_or_unix(const std::string &p)
{
    if (!p.empty() && p[0] == '/') return true;
    const char *s = dosdev_strip_prefix(p.c_str());
    if ((s[0] == 'z' || s[0] == 'Z') && s[1] == ':') return true;
    if (!strncasecmp(s, "unix", 4) && (s[4] == '\0' || s[4] == '\\' || s[4] == '/')) return true;
    return false;
}

static std::string dosdev_canon_existing(const char *unix_abs)
{
    if (!unix_abs || unix_abs[0] != '/') return "";
    char *rp = realpath(unix_abs, nullptr);
    if (rp) {
        std::string r(rp);
        free(rp);
        while (r.size() > 1 && r.back() == '/') r.pop_back();
        return r == "/" ? std::string() : r;
    }
    std::string cur(unix_abs);
    while (cur.size() > 1 && cur.back() == '/') cur.pop_back();
    std::string tail;
    for (;;) {
        size_t sl = cur.rfind('/');
        if (sl == std::string::npos) return "";
        size_t clen = cur.size() - sl - 1;
        if ((clen == 1 && cur[sl + 1] == '.') || (clen == 2 && cur[sl + 1] == '.' && cur[sl + 2] == '.')) return "";
        tail.insert(0, cur, sl, std::string::npos);
        cur.resize(sl ? sl : 1);
        rp = realpath(cur.c_str(), nullptr);
        if (rp) {
            std::string r(rp);
            free(rp);
            while (r.size() > 1 && r.back() == '/') r.pop_back();
            std::string full = (r == "/" ? std::string() : r) + tail;
            return full == "/" ? std::string() : full;
        }
        if (cur == "/") return "";
    }
}

static bool dosdev_path_within(const std::string &p, const std::string &root)
{
    return !root.empty() && root != "/" && p.size() >= root.size() &&
           !memcmp(p.data(), root.data(), root.size()) &&
           (p.size() == root.size() || p[root.size()] == '/');
}

static bool dosdev_unix_within_no_z_roots(const char *unix_abs)
{
    std::string canon = dosdev_canon_existing(unix_abs);
    if (canon.empty()) return false;
    if (tt_prefix && *tt_prefix) {
        std::string dc = dosdev_canon_existing((std::string(tt_prefix) + "/drive_c").c_str());
        if (dosdev_path_within(canon, dc)) return true;
        for (char d = 'a'; d <= 'y'; d++) {
            char link[PATH_MAX];
            if ((size_t)snprintf(link, sizeof link, "%s/dosdevices/%c:", tt_prefix, d) >= sizeof link) continue;
            struct stat lst{};
            if (lstat(link, &lst) != 0) continue;
            std::string r = dosdev_canon_existing(link);
            if (dosdev_path_within(canon, r)) return true;
        }
    }
    for (char d = 'd'; d <= 'y'; d++) {
        if (const char *er = tt_no_z_exe_drive_root(d)) {
            std::string r = dosdev_canon_existing(er);
            if (dosdev_path_within(canon, r)) return true;
        }
    }
    return false;
}

static bool dosdev_parse_blob(const uint8_t *data, size_t len, std::unordered_map<std::string, DosDevEntry> &out)
{
    if (len < 12 || memcmp(data, "TTDD\x01\0\0\0", 8) != 0) return false;
    size_t off = 8;
    auto rd32 = [&](uint32_t &v) -> bool {
        if (len - off < 4) return false;
        memcpy(&v, data + off, 4);
        off += 4;
        return true;
    };
    auto rd_str = [&](std::string &s) -> bool {
        uint32_t slen = 0;
        if (!rd32(slen) || slen > len - off) return false;
        if (slen && memchr(data + off, 0, slen)) return false;
        if (!tt::try_str_reserve(s, slen)) return false;
        s.assign((const char *)(data + off), slen);
        off += slen;
        return true;
    };
    uint32_t count = 0;
    if (!rd32(count) || count > (len - off) / 12) return false;
    out.clear();
    if (count) {
        size_t buckets_probe = 0;
        if (__builtin_mul_overflow((size_t)count + 8u, 3u * sizeof(void *), &buckets_probe) ||
            !tt::try_alloc_probe(buckets_probe))
            return false;
        out.reserve(count);
    }
    for (uint32_t i = 0; i < count; i++) {
        std::string key;
        DosDevEntry e;
        uint32_t tcnt = 0;
        if (!rd_str(key) || !rd_str(e.orig_name)) return false;
        if (!rd32(tcnt) || tcnt > (len - off) / 4) return false;
        if (!tt::try_vec_grow(e.targets, tcnt)) return false;
        for (uint32_t j = 0; j < tcnt; j++) {
            std::string t;
            if (!rd_str(t)) return false;
            if (dosdev_has_dot_segment(t) || (tt_no_z_drive() && dosdev_targets_z_or_unix(t))) continue;
            e.targets.push_back(std::move(t));
        }
        if (!key.empty() && !e.targets.empty()) {
            auto it = out.find(key);
            if (it != out.end()) {
                it->second = std::move(e);
            } else {
                if (!tt::try_hash_insert_probe(out)) return false;
                out.emplace(std::move(key), std::move(e));
            }
        }
    }
    return off == len;
}

static bool dosdev_serialize_locked(std::vector<uint8_t> &out)
{
    out.clear();
    size_t total = 12;
    uint32_t count = 0;
    for (const auto &[k, entry] : g_dosdev_map) {
        if (entry.targets.empty()) continue;
        if (count == UINT32_MAX || k.size() > UINT32_MAX || entry.orig_name.size() > UINT32_MAX ||
            entry.targets.size() > UINT32_MAX)
            return false;
        count++;
        if (__builtin_add_overflow(total, (size_t)12, &total) ||
            __builtin_add_overflow(total, k.size(), &total) ||
            __builtin_add_overflow(total, entry.orig_name.size(), &total))
            return false;
        for (const auto &t : entry.targets) {
            if (t.size() > UINT32_MAX ||
                __builtin_add_overflow(total, (size_t)4, &total) ||
                __builtin_add_overflow(total, t.size(), &total))
                return false;
        }
    }
    if (!tt::try_vec_grow(out, total)) return false;
    auto put32 = [&](uint32_t v) {
        uint8_t b[4];
        memcpy(b, &v, 4);
        out.insert(out.end(), b, b + 4);
    };
    auto put_str = [&](const std::string &s) {
        put32((uint32_t)s.size());
        out.insert(out.end(), s.begin(), s.end());
    };
    static const uint8_t hdr[8] = { 'T', 'T', 'D', 'D', 1, 0, 0, 0 };
    out.insert(out.end(), hdr, hdr + 8);
    put32(count);
    for (const auto &[k, entry] : g_dosdev_map) {
        if (entry.targets.empty()) continue;
        put_str(k);
        put_str(entry.orig_name);
        put32((uint32_t)entry.targets.size());
        for (const auto &t : entry.targets) put_str(t);
    }
    return true;
}

static void dosdev_publish_snap_locked(uint64_t pfx_hash, size_t pfx_len)
{
    uint32_t s = __atomic_load_n(&g_dosdev_snap.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.seq, s + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&g_dosdev_snap.valid, (uint8_t)(g_dosdev_stat.valid ? 1u : 0u), __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.exists, (uint8_t)(g_dosdev_stat.exists ? 1u : 0u), __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.settled, (uint8_t)(g_dosdev_stat.settled ? 1u : 0u), __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.has_gen, (uint8_t)(g_dosdev_stat.has_gen ? 1u : 0u), __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.seen_gen, g_dosdev_stat.seen_gen, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.pfx_hash, pfx_hash, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.pfx_len, (uint64_t)pfx_len, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.dev, (uint64_t)g_dosdev_stat.dev, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.ino, (uint64_t)g_dosdev_stat.ino, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.size, (int64_t)g_dosdev_stat.size, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.mtim_sec, (int64_t)g_dosdev_stat.mtim.tv_sec, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.mtim_nsec, (int64_t)g_dosdev_stat.mtim.tv_nsec, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.ctim_sec, (int64_t)g_dosdev_stat.ctim.tv_sec, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.ctim_nsec, (int64_t)g_dosdev_stat.ctim.tv_nsec, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dosdev_snap.seq, s + 2u, __ATOMIC_RELEASE);
}

static bool dosdev_gen_matches(uint64_t pfx_hash, size_t pfx_len, uint64_t cur_gen)
{
    uint32_t s1 = __atomic_load_n(&g_dosdev_snap.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect((s1 & 1u) != 0, 0)) return false;
    uint8_t valid = __atomic_load_n(&g_dosdev_snap.valid, __ATOMIC_RELAXED);
    uint8_t has_gen = __atomic_load_n(&g_dosdev_snap.has_gen, __ATOMIC_RELAXED);
    uint64_t sg = __atomic_load_n(&g_dosdev_snap.seen_gen, __ATOMIC_RELAXED);
    uint64_t ph = __atomic_load_n(&g_dosdev_snap.pfx_hash, __ATOMIC_RELAXED);
    uint64_t pl = __atomic_load_n(&g_dosdev_snap.pfx_len, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return valid && has_gen && sg == cur_gen && ph == pfx_hash && pl == (uint64_t)pfx_len &&
           __atomic_load_n(&g_dosdev_snap.seq, __ATOMIC_RELAXED) == s1;
}

static inline uint64_t dosdev_mono_coarse_ns()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static bool dosdev_snap_matches(uint64_t pfx_hash, size_t pfx_len, bool exists, const struct stat &st)
{
    uint32_t s1 = __atomic_load_n(&g_dosdev_snap.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect((s1 & 1u) != 0, 0)) return false;
    uint8_t valid = __atomic_load_n(&g_dosdev_snap.valid, __ATOMIC_RELAXED);
    uint8_t snap_exists = __atomic_load_n(&g_dosdev_snap.exists, __ATOMIC_RELAXED);
    uint8_t settled = __atomic_load_n(&g_dosdev_snap.settled, __ATOMIC_RELAXED);
    uint64_t ph = __atomic_load_n(&g_dosdev_snap.pfx_hash, __ATOMIC_RELAXED);
    uint64_t pl = __atomic_load_n(&g_dosdev_snap.pfx_len, __ATOMIC_RELAXED);
    bool match = false;
    if (valid && ph == pfx_hash && pl == (uint64_t)pfx_len && (snap_exists != 0) == exists) {
        if (!exists) {
            match = true;
        } else if (settled) {
            match = (__atomic_load_n(&g_dosdev_snap.dev, __ATOMIC_RELAXED) == (uint64_t)st.st_dev &&
                     __atomic_load_n(&g_dosdev_snap.ino, __ATOMIC_RELAXED) == (uint64_t)st.st_ino &&
                     __atomic_load_n(&g_dosdev_snap.size, __ATOMIC_RELAXED) == (int64_t)st.st_size &&
                     __atomic_load_n(&g_dosdev_snap.mtim_sec, __ATOMIC_RELAXED) == (int64_t)st.st_mtim.tv_sec &&
                     __atomic_load_n(&g_dosdev_snap.mtim_nsec, __ATOMIC_RELAXED) == (int64_t)st.st_mtim.tv_nsec &&
                     __atomic_load_n(&g_dosdev_snap.ctim_sec, __ATOMIC_RELAXED) == (int64_t)st.st_ctim.tv_sec &&
                     __atomic_load_n(&g_dosdev_snap.ctim_nsec, __ATOMIC_RELAXED) == (int64_t)st.st_ctim.tv_nsec);
        }
    }
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return match && __atomic_load_n(&g_dosdev_snap.seq, __ATOMIC_RELAXED) == s1;
}

static void dosdev_record_stat_locked(const char *pfx, bool exists, const struct stat &st, bool has_gen = false, uint64_t seen_gen = 0)
{
    size_t plen = strlen(pfx);
    uint64_t phash = tt_fnv1a_64(pfx, plen);
    if (g_dosdev_stat.prefix != pfx) {
        if (!tt::try_str_reserve(g_dosdev_stat.prefix, plen)) {
            g_dosdev_stat.valid = false;
            g_dosdev_stat.has_gen = false;
            dosdev_publish_snap_locked(0, 0);
            __atomic_store_n(&g_dosdev_disk_present, exists ? 1u : 0u, __ATOMIC_RELEASE);
            return;
        }
        g_dosdev_stat.prefix.assign(pfx, plen);
    }
    g_dosdev_stat.valid = true;
    g_dosdev_stat.exists = exists;
    g_dosdev_stat.has_gen = has_gen;
    g_dosdev_stat.seen_gen = seen_gen;
    if (exists) {
        struct timespec now{};
        /* racy-clean check against filesystem wall-clock st_ctim (not a timeout) */
        bool have_now = (clock_gettime(CLOCK_REALTIME, &now) == 0);
        g_dosdev_stat.settled = have_now && (now.tv_sec > st.st_ctim.tv_sec + 1);
        g_dosdev_stat.dev = st.st_dev;
        g_dosdev_stat.ino = st.st_ino;
        g_dosdev_stat.size = st.st_size;
        g_dosdev_stat.mtim = st.st_mtim;
        g_dosdev_stat.ctim = st.st_ctim;
    } else {
        g_dosdev_stat.settled = true;
        g_dosdev_stat.dev = 0;
        g_dosdev_stat.ino = 0;
        g_dosdev_stat.size = 0;
        g_dosdev_stat.mtim = {};
        g_dosdev_stat.ctim = {};
    }
    dosdev_publish_snap_locked(phash, plen);
    __atomic_store_n(&g_dosdev_disk_present, exists ? 1u : 0u, __ATOMIC_RELEASE);
}

enum class DosDevReadRes { Loaded, Missing, Error };

/* Open, verify regular file without blocking on FIFOs/symlinks, read, and parse off-lock. */
static DosDevReadRes dosdev_read_offlock(const char *path, std::unordered_map<std::string, DosDevEntry> &fresh, struct stat &fst)
{
    fst = {};
    int fd = tt_open_regular_ro(path, &fst, /*nofollow=*/true);
    if (fd < 0) return errno == ENOENT ? DosDevReadRes::Missing : DosDevReadRes::Error;
    bool ok = true;
    std::vector<uint8_t> buf;
    if (fst.st_size > 0) {
        if ((uint64_t)fst.st_size > (uint64_t)SIZE_MAX || !tt::try_vec_grow(buf, (size_t)fst.st_size)) ok = false;
    }
    uint8_t chunk[4096];
    while (ok) {
        ssize_t nr;
        do { nr = read(fd, chunk, sizeof chunk); } while (nr < 0 && errno == EINTR);
        if (nr == 0) break;
        if (nr < 0) { ok = false; break; }
        size_t need = 0;
        if (__builtin_add_overflow(buf.size(), (size_t)nr, &need) || !tt::try_vec_grow(buf, need)) { ok = false; break; }
        buf.insert(buf.end(), chunk, chunk + nr);
    }
    close(fd);
    if (!ok) return DosDevReadRes::Error;
    return dosdev_parse_blob(buf.data(), buf.size(), fresh) ? DosDevReadRes::Loaded : DosDevReadRes::Error;
}

static bool dosdev_stat_eq(const struct stat &a, const struct stat &b)
{
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size &&
           a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
           a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}

static void dosdev_sync_if_needed()
{
    tt::KeepErrno keep_errno;   /* path resolution / Win32 calls must never clobber CRT errno */
    const char *pfx = tt_prefix;
    if (!pfx || !*pfx) return;
    /* If an in-process DefineDosDevice already updated RAM and is persisting off-lock, skip stale disk reload. */
    uint32_t wg0 = __atomic_load_n(&g_dosdev_write_gen, __ATOMIC_ACQUIRE);
    if (__builtin_expect((wg0 & 1u) != 0, 0)) return;

    size_t plen = strlen(pfx);
    uint64_t phash = tt_fnv1a_64(pfx, plen);
    uint64_t *genp = tt_reg_dosdev_gen();
    uint64_t cur_gen = 0;
    bool have_gen = (genp != nullptr);
    if (__builtin_expect(have_gen, 1)) {
        cur_gen = __atomic_load_n(genp, __ATOMIC_ACQUIRE);
        if (__builtin_expect(dosdev_gen_matches(phash, plen, cur_gen), 1)) return;
    } else if (__atomic_load_n(&g_dosdev_disk_present, __ATOMIC_ACQUIRE) == 0) {
        /* RO / unmapped registry.gen fallback: throttle negative lstat to 100 ms. */
        uint64_t now_ns = dosdev_mono_coarse_ns();
        uint64_t prev_ns = __atomic_load_n(&g_dosdev_miss_ns, __ATOMIC_ACQUIRE);
        if (prev_ns && now_ns >= prev_ns && (now_ns - prev_ns) < 100000000ULL &&
            __atomic_load_n(&g_dosdev_miss_phash, __ATOMIC_RELAXED) == phash)
            return;
    }

    static const char k_suf[] = "/.tt_dosdevices";
    char sbuf[512];
    std::string heap_path;
    const char *path = sbuf;
    if (plen + sizeof(k_suf) <= sizeof(sbuf)) {
        memcpy(sbuf, pfx, plen);
        memcpy(sbuf + plen, k_suf, sizeof(k_suf));
    } else {
        size_t need = 0;
        if (__builtin_add_overflow(plen, sizeof(k_suf) - 1, &need) || !tt::try_str_reserve(heap_path, need)) return;
        heap_path.assign(pfx, plen);
        heap_path.append(k_suf, sizeof(k_suf) - 1);
        path = heap_path.c_str();
    }
    uint32_t rg0 = __atomic_load_n(&g_dosdev_reload_gen, __ATOMIC_ACQUIRE);
    struct stat st{};
    bool exists = (lstat(path, &st) == 0 && S_ISREG(st.st_mode));
    if (!exists && !have_gen && __atomic_load_n(&g_dosdev_disk_present, __ATOMIC_ACQUIRE) == 0) {
        uint64_t now_ns = dosdev_mono_coarse_ns();
        __atomic_store_n(&g_dosdev_miss_phash, phash, __ATOMIC_RELAXED);
        __atomic_store_n(&g_dosdev_miss_ns, now_ns ? now_ns : 1ULL, __ATOMIC_RELEASE);
        return;
    }
    if (!have_gen && __builtin_expect(dosdev_snap_matches(phash, plen, exists, st), 1)) return;

    if (!exists) {
        tt::SysvScopedWrLock lk(g_dosdev_lock);
        if (__atomic_load_n(&g_dosdev_write_gen, __ATOMIC_ACQUIRE) != wg0) return;
        if (__atomic_load_n(&g_dosdev_reload_gen, __ATOMIC_ACQUIRE) != rg0) {
            struct stat cur{};
            if (lstat(path, &cur) == 0 && S_ISREG(cur.st_mode)) return;
        }
        if (g_dosdev_stat.exists) {
            g_dosdev_map.clear();
            dosdev_recompute_mask_locked();
        }
        dosdev_record_stat_locked(pfx, false, st, have_gen, cur_gen);
        __atomic_add_fetch(&g_dosdev_reload_gen, 1u, __ATOMIC_RELEASE);
        return;
    }

    std::unordered_map<std::string, DosDevEntry> fresh;
    struct stat fst{};
    DosDevReadRes rr = dosdev_read_offlock(path, fresh, fst);
    if (rr == DosDevReadRes::Error) return;

    tt::SysvScopedWrLock lk(g_dosdev_lock);
    if (__atomic_load_n(&g_dosdev_write_gen, __ATOMIC_ACQUIRE) != wg0) return;
    if (__atomic_load_n(&g_dosdev_reload_gen, __ATOMIC_ACQUIRE) != rg0) {
        struct stat cur{};
        bool cur_exists = (lstat(path, &cur) == 0 && S_ISREG(cur.st_mode));
        if (rr == DosDevReadRes::Missing ? cur_exists : (!cur_exists || !dosdev_stat_eq(cur, fst)))
            return;
    }
    if (rr == DosDevReadRes::Missing) {
        if (g_dosdev_stat.exists) {
            g_dosdev_map.clear();
            dosdev_recompute_mask_locked();
        }
        struct stat empty_st{};
        dosdev_record_stat_locked(pfx, false, empty_st, have_gen, cur_gen);
    } else {
        g_dosdev_map.swap(fresh);
        dosdev_recompute_mask_locked();
        dosdev_record_stat_locked(pfx, true, fst, have_gen, cur_gen);
    }
    __atomic_add_fetch(&g_dosdev_reload_gen, 1u, __ATOMIC_RELEASE);
}

static void dosdev_sync_dir_offlock(const char *dir)
{
    int dfd = tt_open_eintr(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)tt_fd_sync(dfd, false);
        close(dfd);
    }
}

static BOOL define_dos_device_impl(DWORD flags, const std::u16string &dev_w, const std::u16string *tgt_w)
{
    tt::KeepErrno keep_errno;   /* prefix lock/reload/save must not clobber CRT errno */
    if (dev_w.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags & ~0x1Fu /* DDD_RAW_TARGET_PATH | REMOVE_DEFINITION | EXACT_MATCH_ON_REMOVE | NO_BROADCAST_SYSTEM | LUID_BROADCAST_DRIVE */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::string dev_u8 = tt_u16_to_utf8(dev_w);
    if (dev_u8.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string key = to_lower_ascii(dev_u8);

    std::string target;
    bool has_target = (tgt_w != nullptr);
    if (has_target) {
        target = tt_u16_to_utf8(*tgt_w);
        if (!(flags & 0x1u /* DDD_RAW_TARGET_PATH */)) {
            for (char &ch : target) if (ch == '/') ch = '\\';
        }
    }

    std::string stored;
    if (!(flags & 0x2u /* DDD_REMOVE_DEFINITION */)) {
        if (!has_target) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        stored = (flags & 0x1u /* DDD_RAW_TARGET_PATH */) ? target : ("\\??\\" + target);
        if (dosdev_has_dot_segment(stored)) {
            tt_set_last_error(tt_no_z_drive() ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (tt_no_z_drive()) {
            if (dosdev_targets_z_or_unix(stored)) {
                tt_set_last_error(ERROR_ACCESS_DENIED);
                return FALSE;
            }
            bool is_drive_key = (key.size() == 2 && key[0] >= 'a' && key[0] <= 'z' && key[1] == ':');
            tt::Malloc<char> u(tt_win_to_unix(stored.c_str()));
            if (u) {
                if (!dosdev_unix_within_no_z_roots(u.get())) {
                    tt_set_last_error(ERROR_ACCESS_DENIED);
                    return FALSE;
                }
            } else if (is_drive_key) {
                tt_set_last_error(ERROR_ACCESS_DENIED);
                return FALSE;
            }
        }
    }

    DosDevWriteGate wlk;
    if (!wlk.locked()) { tt_set_last_error(ERROR_BUSY); return FALSE; }
    tt::ScopedFlockFd flk;
    const char *pfx = tt_prefix;
    std::string spath;
    if (pfx && *pfx) {
        size_t plen = strlen(pfx);
        static const char k_lsuf[] = "/.tt_dosdevices.lock";
        static const char k_ssuf[] = "/.tt_dosdevices";
        std::string lpath;
        size_t lneed = 0, sneed = 0;
        if (!__builtin_add_overflow(plen, sizeof(k_lsuf) - 1, &lneed) && tt::try_str_reserve(lpath, lneed)) {
            lpath.assign(pfx, plen);
            lpath.append(k_lsuf, sizeof(k_lsuf) - 1);
            int lfd = tt_open_eintr(lpath.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
            if (lfd >= 0) {
                struct stat lst{};
                if (fstat(lfd, &lst) == 0 && S_ISREG(lst.st_mode)) {
                    flk.reset(lfd);
                    (void)flk.lock(LOCK_EX);
                } else {
                    close(lfd);
                }
            }
        }
        if (!__builtin_add_overflow(plen, sizeof(k_ssuf) - 1, &sneed) && tt::try_str_reserve(spath, sneed)) {
            spath.assign(pfx, plen);
            spath.append(k_ssuf, sizeof(k_ssuf) - 1);
        }
    }

    /* Reload latest cross-process state off g_dosdev_lock so readers never stall on disk I/O. */
    uint64_t *genp = tt_reg_dosdev_gen();
    uint64_t pre_gen = genp ? __atomic_load_n(genp, __ATOMIC_ACQUIRE) : 0;
    std::unordered_map<std::string, DosDevEntry> disk_map;
    struct stat disk_st{};
    DosDevReadRes disk_rr = spath.empty() ? DosDevReadRes::Error : dosdev_read_offlock(spath.c_str(), disk_map, disk_st);

    std::string match_target;
    if ((flags & 0x2u /* DDD_REMOVE_DEFINITION */) &&
        (flags & 0x4u /* DDD_EXACT_MATCH_ON_REMOVE */) && has_target && !target.empty()) {
        if (flags & 0x1u /* DDD_RAW_TARGET_PATH */) {
            if (!tt::try_str_reserve(match_target, target.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            match_target = target;
        } else {
            size_t need = 0;
            if (!tt::checked_add(target.size(), (size_t)4, &need) || !tt::try_str_reserve(match_target, need)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            match_target.assign("\\??\\", 4);
            match_target.append(target);
        }
    }

    bool any = false;
    bool need_persist = false;
    std::vector<uint8_t> blob;
    {
        tt::SysvScopedWrLock lk(g_dosdev_lock);
        if (disk_rr == DosDevReadRes::Loaded) {
            g_dosdev_map.swap(disk_map);
            dosdev_recompute_mask_locked();
            dosdev_record_stat_locked(pfx, true, disk_st, genp != nullptr, pre_gen);
            __atomic_add_fetch(&g_dosdev_reload_gen, 1u, __ATOMIC_RELEASE);
        } else if (disk_rr == DosDevReadRes::Missing) {
            if (g_dosdev_stat.exists) {
                g_dosdev_map.clear();
                dosdev_recompute_mask_locked();
            }
            struct stat empty_st{};
            dosdev_record_stat_locked(pfx, false, empty_st, genp != nullptr, pre_gen);
            __atomic_add_fetch(&g_dosdev_reload_gen, 1u, __ATOMIC_RELEASE);
        }

        if (flags & 0x2u /* DDD_REMOVE_DEFINITION */) {
            auto it = g_dosdev_map.find(key);
            if (it == g_dosdev_map.end() || it->second.targets.empty()) {
                tt_set_last_error(ERROR_FILE_NOT_FOUND);
                return FALSE;
            }
            if ((flags & 0x4u /* DDD_EXACT_MATCH_ON_REMOVE */) && has_target && !target.empty()) {
                auto &v = it->second.targets;
                auto fit = std::find_if(v.begin(), v.end(), [&](const std::string &s) {
                    return !strcasecmp(s.c_str(), match_target.c_str());
                });
                if (fit == v.end()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
                v.erase(fit);
            } else {
                it->second.targets.pop_back();
            }
            if (it->second.targets.empty()) {
                g_dosdev_map.erase(it);
                if (key.size() == 2 && key[0] >= 'a' && key[0] <= 'z' && key[1] == ':')
                    __atomic_fetch_and(&g_dosdev_drive_mask, ~(1u << (key[0] - 'a')), __ATOMIC_RELEASE);
            }
        } else {
            auto it = g_dosdev_map.find(key);
            if (it == g_dosdev_map.end()) {
                DosDevEntry ne;
                std::string kcopy;
                if (!tt::try_str_reserve(ne.orig_name, dev_u8.size()) ||
                    !tt::try_str_reserve(kcopy, key.size()) ||
                    !tt::try_vec_grow(ne.targets, 1)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                ne.orig_name.assign(dev_u8.data(), dev_u8.size());
                kcopy.assign(key.data(), key.size());
                ne.targets.push_back(std::move(stored));
                if (!tt::try_hash_insert_probe(g_dosdev_map)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                g_dosdev_map.emplace(std::move(kcopy), std::move(ne));
            } else {
                auto &entry = it->second;
                if (!tt::try_vec_grow(entry.targets, entry.targets.size() + 1)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                if (entry.orig_name.empty()) {
                    if (!tt::try_str_reserve(entry.orig_name, dev_u8.size())) {
                        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                        return FALSE;
                    }
                    entry.orig_name = dev_u8;
                }
                entry.targets.push_back(std::move(stored));
            }
            if (key.size() == 2 && key[0] >= 'a' && key[0] <= 'z' && key[1] == ':')
                __atomic_fetch_or(&g_dosdev_drive_mask, 1u << (key[0] - 'a'), __ATOMIC_RELEASE);
        }

        if (!spath.empty()) {
            for (const auto &[k, entry] : g_dosdev_map) {
                if (!entry.targets.empty()) { any = true; break; }
            }
            if (!any || dosdev_serialize_locked(blob)) {
                need_persist = true;
                __atomic_add_fetch(&g_dosdev_write_gen, 1u, __ATOMIC_RELEASE);   /* odd: persist in flight */
            } else {
                __atomic_add_fetch(&g_dosdev_write_gen, 2u, __ATOMIC_RELEASE);   /* even: invalidate stale readers */
            }
        } else {
            __atomic_add_fetch(&g_dosdev_write_gen, 2u, __ATOMIC_RELEASE);
        }
    }

    if (need_persist) {
        struct stat post_st{};
        bool post_exists = false;
        bool stat_valid = false;
        bool need_dir_sync = false;
        if (!any) {
            struct stat ust{};
            if (lstat(spath.c_str(), &ust) == 0 && S_ISREG(ust.st_mode)) {
                if (unlink(spath.c_str()) == 0) need_dir_sync = true;
            }
            post_exists = false;
            stat_valid = true;
        } else if (tt_write_file_atomic(spath.c_str(), blob.data(), blob.size(), 0644, true)) {
            post_exists = (lstat(spath.c_str(), &post_st) == 0 && S_ISREG(post_st.st_mode));
            stat_valid = true;
        }
        uint64_t new_gen = 0;
        bool have_new_gen = false;
        if (stat_valid) {
            if (!genp) genp = tt_reg_dosdev_gen();
            if (genp) {
                new_gen = __atomic_add_fetch(genp, 1u, __ATOMIC_ACQ_REL);
                have_new_gen = true;
            }
        }
        {
            tt::SysvScopedWrLock lk(g_dosdev_lock);
            if (stat_valid) dosdev_record_stat_locked(pfx, post_exists, post_st, have_new_gen, new_gen);
            __atomic_add_fetch(&g_dosdev_write_gen, 1u, __ATOMIC_RELEASE);   /* even: persist complete */
        }
        flk.unlock();
        if (need_dir_sync) dosdev_sync_dir_offlock(pfx);
    }
    return TRUE;
}

static WINAPI BOOL tt_DefineDosDeviceW(DWORD flags, const WCHAR *dev_name, const WCHAR *target_path)
{
    if (!dev_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string dev_w, tgt_w;
    if (!tt_probe_copy_wstr(dev_name, dev_w)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (target_path && !tt_probe_copy_wstr(target_path, tgt_w)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return define_dos_device_impl(flags, dev_w, target_path ? &tgt_w : nullptr);
}

static WINAPI BOOL tt_DefineDosDeviceA(DWORD flags, const char *dev_name, const char *target_path)
{
    if (!dev_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ds;
    if (!tt_probe_copy_astr(dev_name, ds)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt::A16 wd(ds.c_str());
    if (!wd.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::u16string dev_w = wptr_to_u16(wd.c_str());
    if (target_path) {
        std::string ts;
        if (!tt_probe_copy_astr(target_path, ts)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt::A16 wt(ts.c_str());
        if (!wt.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        std::u16string tgt_w = wptr_to_u16(wt.c_str());
        return define_dos_device_impl(flags, dev_w, &tgt_w);
    }
    return define_dos_device_impl(flags, dev_w, nullptr);
}

extern "C" uint32_t tt_dos_device_drive_mask(void)
{
    dosdev_sync_if_needed();
    return __atomic_load_n(&g_dosdev_drive_mask, __ATOMIC_ACQUIRE);
}

extern "C" bool tt_dos_device_lookup_drive(char drive_lower, char *out, size_t cap)
{
    if (drive_lower < 'a' || drive_lower > 'z' || !out || !cap) return false;
    dosdev_sync_if_needed();
    if (__builtin_expect(!(__atomic_load_n(&g_dosdev_drive_mask, __ATOMIC_ACQUIRE) & (1u << (drive_lower - 'a'))), 1))
        return false;
    char key[3] = { drive_lower, ':', 0 };
    tt::SysvScopedRdLock lk(g_dosdev_lock);
    auto it = g_dosdev_map.find(key);
    if (it == g_dosdev_map.end() || it->second.targets.empty()) return false;
    const std::string &tgt = it->second.targets.back();
    if (tgt.empty() || tgt.size() + 1 > cap) return false;
    if (dosdev_has_dot_segment(tgt) || (tt_no_z_drive() && dosdev_targets_z_or_unix(tgt))) return false;
    memcpy(out, tgt.c_str(), tgt.size() + 1);
    return true;
}

static BOOL set_volume_mount_point_impl(const std::u16string &mp_w, const std::u16string &vn_w)
{
    std::string ms = tt_u16_to_utf8(mp_w), vs = tt_u16_to_utf8(vn_w);
    if (ms.empty() || vs.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ms.back() != '\\' || vs.back() != '\\') { tt_set_last_error(ERROR_INVALID_NAME); return FALSE; }
    if (!tt_win_path_is_prefixed_volume(vn_w.c_str(), vn_w.size()) || vn_w.size() != 49u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    char *upath = tt_win_to_unix(ms.c_str());
    struct stat st{};
    bool is_dir = upath && stat(upath, &st) == 0 && S_ISDIR(st.st_mode);
    free(upath);
    if (!is_dir) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return FALSE;
    }
    if (char *vol = tt_win_to_unix(vs.c_str())) free(vol);
    else { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* no such volume (sweep130 mount.*) */
    /* Create a real IO_REPARSE_TAG_MOUNT_POINT reparse point on the directory (Win11 parity). */
    typedef HANDLE (WINAPI *cfw_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *dioc_t)(HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *pCFW_s, *pDIOC_s, *pCH_s;
    cfw_t pCFW = (cfw_t)tt_cached_builtin(&pCFW_s, "kernel32", "CreateFileW");
    dioc_t pDIOC = (dioc_t)tt_cached_builtin(&pDIOC_s, "kernel32", "DeviceIoControl");
    ch_t pCH = (ch_t)tt_cached_builtin(&pCH_s, "kernel32", "CloseHandle");
    if (pCFW && pDIOC && pCH) {
        std::u16string dir_w = mp_w;
        if (dir_w.size() > 3 && dir_w.back() == u'\\') dir_w.pop_back();
        HANDLE h = pCFW((const WCHAR *)dir_w.c_str(), 0x40000000u /* GENERIC_WRITE */, 7, nullptr,
                        3 /* OPEN_EXISTING */, 0x02200000u /* BACKUP_SEMANTICS | OPEN_REPARSE_POINT */, nullptr);
        if (h == INVALID_HANDLE_VALUE) return FALSE;
        std::u16string nt_vol = vn_w;
        if (nt_vol.size() >= 2 && nt_vol[0] == u'\\' && nt_vol[1] == u'\\') nt_vol[1] = u'?';
        uint16_t sl = (uint16_t)(nt_vol.size() * 2);
        uint16_t pl = sl;
        uint16_t dlen = (uint16_t)(8 + sl + 2 + pl + 2);
        std::vector<uint8_t> rbuf(8 + dlen, 0);
        uint32_t tag = 0xA0000003u; /* IO_REPARSE_TAG_MOUNT_POINT */
        uint16_t poff = (uint16_t)(sl + 2);
        memcpy(&rbuf[0], &tag, 4);
        memcpy(&rbuf[4], &dlen, 2);
        memcpy(&rbuf[10], &sl, 2);
        memcpy(&rbuf[12], &poff, 2);
        memcpy(&rbuf[14], &pl, 2);
        memcpy(&rbuf[16], nt_vol.data(), sl);
        memcpy(&rbuf[16 + poff], nt_vol.data(), pl);
        DWORD br = 0;
        BOOL ok = pDIOC(h, 0x900A4u /* FSCTL_SET_REPARSE_POINT */, rbuf.data(), (DWORD)rbuf.size(), nullptr, 0, &br, nullptr);
        DWORD err = ok ? 0 : tt_get_last_error();
        pCH(h);
        if (!ok) { tt_set_last_error(err); return FALSE; }
    }
    std::string key = to_lower_ascii(ms);
    VolMountEntry val{ ms, vs };
    tt::SysvScopedWrLock lk(g_dosdev_lock);
    auto it = g_vol_mounts.find(key);
    if (it != g_vol_mounts.end()) {
        it->second = std::move(val);
    } else {
        if (!tt::try_hash_insert_probe(g_vol_mounts)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_vol_mounts.emplace(std::move(key), std::move(val));
    }
    return TRUE;
}

static WINAPI BOOL tt_SetVolumeMountPointW(const WCHAR *mount_point, const WCHAR *volume_name)
{
    if (!mount_point || !volume_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string mp_w, vn_w;
    if (!tt_probe_copy_wstr(mount_point, mp_w) || !tt_probe_copy_wstr(volume_name, vn_w)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return set_volume_mount_point_impl(mp_w, vn_w);
}

static WINAPI BOOL tt_SetVolumeMountPointA(const char *mount_point, const char *volume_name)
{
    if (!mount_point || !volume_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ms, vs;
    if (!tt_probe_copy_astr(mount_point, ms) || !tt_probe_copy_astr(volume_name, vs)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt::A16 wm(ms.c_str()), wv(vs.c_str());
    if (!wm.c_str() || !wv.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return set_volume_mount_point_impl(wptr_to_u16(wm.c_str()), wptr_to_u16(wv.c_str()));
}

static BOOL delete_volume_mount_point_impl(const std::u16string &mp_w)
{
    std::string ms = tt_u16_to_utf8(mp_w);
    if (ms.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ms.back() != '\\') { tt_set_last_error(ERROR_INVALID_NAME); return FALSE; }
    typedef HANDLE (WINAPI *cfw_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *dioc_t)(HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *pCFW_s, *pDIOC_s, *pCH_s;
    cfw_t pCFW = (cfw_t)tt_cached_builtin(&pCFW_s, "kernel32", "CreateFileW");
    dioc_t pDIOC = (dioc_t)tt_cached_builtin(&pDIOC_s, "kernel32", "DeviceIoControl");
    ch_t pCH = (ch_t)tt_cached_builtin(&pCH_s, "kernel32", "CloseHandle");
    {
        tt::SysvScopedWrLock lk(g_dosdev_lock);
        auto it = g_vol_mounts.find(to_lower_ascii(ms));
        if (it == g_vol_mounts.end()) {
            lk.unlock();
            /* sweep157 links.*: what is there says why it is no mounted volume; a directory link fails without an error */
            std::u16string at = mp_w;
            if (at.size() > 3) at.pop_back();
            DWORD a = tt_file_get_attrs_w((const WCHAR *)at.c_str());   /* a link's own */
            tt::Malloc<char> u(a != 0xFFFFFFFF && (a & 0x410) == 0x410 ? tt_win_to_unix(tt_u16_to_utf8(at).c_str()) : nullptr);
            tt_set_last_error(a == 0xFFFFFFFF ? ERROR_FILE_NOT_FOUND : !(a & 0x10) ? 267 /* ERROR_DIRECTORY */ : !(a & 0x400) ? 4390 /* ERROR_NOT_A_REPARSE_POINT */ :
                              u && tt_link_mark_get(u.get(), nullptr, nullptr) == 0xA0000003u /* a junction */ ? ERROR_INVALID_PARAMETER : 0);
            return FALSE;
        }
        g_vol_mounts.erase(it);
    }
    if (pCFW && pDIOC && pCH) {
        std::u16string dir_w = mp_w;
        if (dir_w.size() > 3 && dir_w.back() == u'\\') dir_w.pop_back();
        HANDLE h = pCFW((const WCHAR *)dir_w.c_str(), 0x40000000u /* GENERIC_WRITE */, 7, nullptr,
                        3 /* OPEN_EXISTING */, 0x02200000u /* BACKUP_SEMANTICS | OPEN_REPARSE_POINT */, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            uint8_t hdr[8] = { 0x03, 0x00, 0x00, 0xA0, 0, 0, 0, 0 }; /* IO_REPARSE_TAG_MOUNT_POINT */
            DWORD br = 0;
            pDIOC(h, 0x900ACu /* FSCTL_DELETE_REPARSE_POINT */, hdr, sizeof(hdr), nullptr, 0, &br, nullptr);
            pCH(h);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_DeleteVolumeMountPointW(const WCHAR *mount_point)
{
    if (!mount_point) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string mp_w;
    if (!tt_probe_copy_wstr(mount_point, mp_w)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return delete_volume_mount_point_impl(mp_w);
}

static WINAPI BOOL tt_DeleteVolumeMountPointA(const char *mount_point)
{
    if (!mount_point) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ms;
    if (!tt_probe_copy_astr(mount_point, ms)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt::A16 wm(ms.c_str());
    if (!wm.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return delete_volume_mount_point_impl(wptr_to_u16(wm.c_str()));
}

static constexpr int KIND_VOL_MOUNT_FIND = 0x564D5046; /* 'VMPF' — unique, never collides with SCM 'M' */

struct VolMountFindCtx {
    std::vector<std::string> items;
    size_t idx = 0;
};

static void vol_mount_find_destroy(void *p) { delete (VolMountFindCtx *)p; }

static HANDLE find_first_volume_mount_point_impl(const std::u16string &rp_w, void *out_name, DWORD out_len, bool wide)
{
    std::string rs = to_lower_ascii(tt_u16_to_utf8(rp_w));
    if (rs.empty() || rs.back() != '\\') { tt_set_last_error(ERROR_INVALID_NAME); return INVALID_HANDLE_VALUE; }
    /* a volume's root only, not a folder in it (sweep130 mount.*) */
    if (!(rs.size() == 3 && rs[1] == ':') && !(tt_win_path_is_prefixed_volume(rp_w.c_str(), rp_w.size()) && rp_w.size() == 49)) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }

    std::vector<std::string> found;
    bool oom = false;
    {
        tt::SysvScopedRdLock lk(g_dosdev_lock);
        for (const auto &[mp, entry] : g_vol_mounts) {
            if (mp.size() > rs.size() && mp.compare(0, rs.size(), rs) == 0) {
                std::string sub;
                if (!tt::try_str_reserve(sub, entry.orig_mp.size() - rs.size()) ||
                    !tt::try_vec_grow(found, found.size() + 1)) {
                    oom = true;
                    break;
                }
                sub.assign(entry.orig_mp, rs.size(), std::string::npos);
                found.push_back(std::move(sub));
            }
        }
    }
    if (oom) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    if (found.empty()) {
        tt_set_last_error(ERROR_NO_MORE_FILES);
        return INVALID_HANDLE_VALUE;
    }
    WCHAR *wf = tt_u2w(found[0].c_str(), -1);
    if (!wf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    if (wide) {
        size_t wlen = tt_wcslen(wf);
        if (out_len < wlen + 1) {
            free(wf);
            tt_set_last_error(ERROR_MORE_DATA);
            return INVALID_HANDLE_VALUE;
        }
        memcpy(out_name, wf, (wlen + 1) * sizeof(WCHAR));
        free(wf);
    } else {
        char *a = tt_w2acp(wf, -1);
        free(wf);
        if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
        size_t need = strlen(a) + 1;
        if (need > out_len) {
            free(a);
            tt_set_last_error(ERROR_MORE_DATA);
            return INVALID_HANDLE_VALUE;
        }
        memcpy(out_name, a, need);
        free(a);
    }

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    o->u.custom.kind = KIND_VOL_MOUNT_FIND;
    auto *ctx = new (std::nothrow) VolMountFindCtx{ std::move(found), 1 };
    if (!ctx) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    o->u.custom.data = ctx;
    o->u.custom.destroy = vol_mount_find_destroy;
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static WINAPI HANDLE tt_FindFirstVolumeMountPointW(const WCHAR *root_path, WCHAR *out_name, DWORD out_len)
{
    if (!root_path) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    std::u16string rp_w;
    if (!tt_probe_copy_wstr(root_path, rp_w)) {
        tt_set_last_error(ERROR_NOACCESS);
        return INVALID_HANDLE_VALUE;
    }
    if (rp_w.empty() || rp_w.back() != u'\\') { tt_set_last_error(ERROR_INVALID_NAME); return INVALID_HANDLE_VALUE; }
    if (!out_name || !out_len || out_len > SIZE_MAX / sizeof(WCHAR)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    if (!tt_probe_write(out_name, (size_t)out_len * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return INVALID_HANDLE_VALUE;
    }
    return find_first_volume_mount_point_impl(rp_w, out_name, out_len, true);
}

static WINAPI HANDLE tt_FindFirstVolumeMountPointA(const char *root_path, char *out_name, DWORD out_len)
{
    if (!root_path) { tt_set_last_error(ERROR_INVALID_NAME); return INVALID_HANDLE_VALUE; }
    std::string rs;
    if (!tt_probe_copy_astr(root_path, rs)) {
        tt_set_last_error(ERROR_NOACCESS);
        return INVALID_HANDLE_VALUE;
    }
    if (rs.empty() || rs.back() != '\\') { tt_set_last_error(ERROR_INVALID_NAME); return INVALID_HANDLE_VALUE; }
    if (!out_name || !out_len) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    if (!tt_probe_write(out_name, out_len)) {
        tt_set_last_error(ERROR_NOACCESS);
        return INVALID_HANDLE_VALUE;
    }
    tt::A16 wr(rs.c_str());
    if (!wr.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    return find_first_volume_mount_point_impl(wptr_to_u16(wr.c_str()), out_name, out_len, false);
}

static WINAPI BOOL tt_FindVolumeMountPointClose(HANDLE h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != KIND_VOL_MOUNT_FIND || !tt_handle_close_if(h, o.get())) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return TRUE;
}

} // namespace

/* The new name that MoveFileTransacted or CREATE_NEW gives a file, and the old one of a moved file, are the transaction's until it
 * has ended: nobody outside of it, in any process, makes, writes, moves or deletes a file there (sweep193 q1440.ktm.*) */
[[gnu::noinline, gnu::cold]] static bool tx_name_taken(const char *unix_path)
{
    std::string p, key;
    return tx_name_key(unix_path, p, key) && tt_name_held(key);
}
bool tt_tx_name_taken(const char *unix_path) { return __builtin_expect(tt_any_name_held(), 0) && tx_name_taken(unix_path); }
static bool stage_leaf(const char *p) { const char *s = p ? strrchr(p, '/') : nullptr; return s && !strncmp(s, "/.tt_ktm_", 9); }
/* the file of a handle that was opened as a staged one has its place: the transaction has ended, and with it the handle's
 * DELETE_ON_CLOSE (sweep309 q1440.stage.*.closed_after_the_commit: the file stays) */
bool tt_tx_stage_placed(int fd, const char *opened)
{
    std::string now;
    return stage_leaf(opened) && tt_fd_path(fd, &now) && !stage_leaf(now.c_str());
}
/* The program deletes a file through its handle or gives it another name (path; NULL: the handle's): is that a staged file? It
 * may be gone at the commit (bug: ERROR_FILE_NOT_FOUND and none of the other files). how: TxStagedFile::own_delete; gone false:
 * the file stays after all.
 * shortcut: only in this process; where a child deletes the file through an inherited handle the commit fails */
bool tt_tx_stage_gone(tt_object *o, const char *path, uint8_t how, bool gone)
{
    if (s_tx_stage_seq.load(std::memory_order_relaxed) == 1) return false;   /* no staged files here */
    std::string now;   /* its name now: MoveFileTransacted gives it another one */
    tt::Malloc<char> own(path || tt_fd_path(o->u.file.fd, &now) ? nullptr : tt_file_path_dup(o));
    const char *p = path ? path : own ? own.get() : now.c_str();
    if (!stage_leaf(p)) return false;
    const char *name = strrchr(p, '/');
    bool found = false;
    auto &reg = tt_ktm::ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    for (auto &kv : reg.txs)
        for (auto &f : ((tt_ktm::tx_state *)kv.second->u.custom.data)->staged_files) {
            const std::string &stage = f.second.stage_unix;
            size_t at = stage.rfind('/');   /* the names are unique, the folder may be reached another way */
            if (at != std::string::npos && !stage.compare(at, std::string::npos, name)) {
                f.second.own_delete = (uint8_t)(gone ? f.second.own_delete | how : f.second.own_delete & ~how);
                found = true;
            }
        }
    return found;
}

DWORD tt_vol_mount_find_take(HANDLE h, DWORD (*accept)(const std::string &item, void *ctx), void *ctx)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != KIND_VOL_MOUNT_FIND ||
        o->u.custom.destroy != vol_mount_find_destroy || !o->u.custom.data)
        return ERROR_INVALID_HANDLE;
    auto *st = (VolMountFindCtx *)o->u.custom.data;
    std::string item;
    size_t idx = 0;
    {
        tt::SysvScopedRdLock lk(g_dosdev_lock);
        if (st->idx >= st->items.size()) return ERROR_NO_MORE_FILES;
        idx = st->idx;
        item = st->items[idx];
    }
    DWORD err = accept(item, ctx);
    if (err == 0) {
        tt::SysvScopedWrLock lk(g_dosdev_lock);
        if (st->idx == idx && idx < st->items.size()) st->idx++;
    }
    return err;
}

bool tt_volume_root(LPCWSTR r, int *drive);   /* file_path.cpp */
namespace {

static BOOL set_volume_label_impl(const std::u16string *rp_w, const std::u16string *lbl_w)
{
    std::u16string root = rp_w ? *rp_w : u"C:\\";
    if (root.size() == 2 && root[1] == u':') root += u'\\';
    std::u16string lbl = lbl_w ? *lbl_w : std::u16string();
    if (lbl.size() > 32) {
        tt_set_last_error(ERROR_LABEL_TOO_LONG);
        return FALSE;
    }
    /* as GetVolumeInformation (bug: TRUE for any text, which was then kept for ever) */
    int drive;
    if (!tt_volume_root((const WCHAR *)root.c_str(), &drive)) return FALSE;
    const std::string key = { (char)('a' + drive), ':', '\\' };
    tt::SysvScopedWrLock lk(g_dosdev_lock);
    auto it = g_vol_labels.find(key);
    if (it != g_vol_labels.end()) {
        it->second = std::move(lbl);
    } else {
        if (!tt::try_hash_insert_probe(g_vol_labels)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_vol_labels.emplace(key, std::move(lbl));
    }
    return TRUE;
}

static WINAPI BOOL tt_SetVolumeLabelW(const WCHAR *root_path, const WCHAR *volume_name)
{
    std::u16string rp_w, lbl;
    DWORD err = ERROR_NOACCESS;
    if (root_path && !tt_probe_copy_wstr_err(root_path, rp_w, SIZE_MAX, &err, ERROR_PATH_NOT_FOUND)) { tt_set_last_error(err); return FALSE; }
    if (volume_name && !tt_probe_copy_wstr(volume_name, lbl)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return set_volume_label_impl(root_path ? &rp_w : nullptr, volume_name ? &lbl : nullptr);
}

static WINAPI BOOL tt_SetVolumeLabelA(const char *root_path, const char *volume_name)
{
    std::u16string rp_w, lbl;
    if (root_path) {
        std::string rs;
        DWORD err = ERROR_NOACCESS;
        if (!tt_probe_copy_astr_err(root_path, rs, SIZE_MAX, &err)) { tt_set_last_error(err); return FALSE; }
        tt::A16 wr(rs.c_str());
        if (!wr.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        rp_w = wptr_to_u16(wr.c_str());
    }
    if (volume_name) {
        std::string vs;
        if (!tt_probe_copy_astr(volume_name, vs)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt::A16 wv(vs.c_str());
        if (!wv.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        lbl = wptr_to_u16(wv.c_str());
    }
    return set_volume_label_impl(root_path ? &rp_w : nullptr, volume_name ? &lbl : nullptr);
}

/* MoveFileWithProgressW/A + ReplaceFile */
typedef DWORD (WINAPI *LPPROGRESS_ROUTINE_)(int64_t total_sz, int64_t total_xfer, int64_t stream_sz,
                                            int64_t stream_xfer, DWORD stream_num, DWORD reason,
                                            HANDLE src_file, HANDLE dst_file, void *data);

struct MovePaths_ { std::u16string src, dst; bool has_dst = false; };
static void undo_move_paths(void *p) { delete static_cast<MovePaths_ *>(p); }

static BOOL move_file_with_progress_owned(std::unique_ptr<MovePaths_> paths,
                                          LPPROGRESS_ROUTINE_ prog, void *data, DWORD flags)
{
    if (prog && !tt_code_callable((const void *)prog)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    int64_t fsz = 0;
    bool src_exists = false;
    bool quiet = false;
    if (prog) {
        {
            std::string su = tt_u16_to_utf8(paths->src);
            char *up = !su.empty() ? tt_win_to_unix(su.c_str()) : nullptr;
            struct stat st{};
            if (up && stat(up, &st) == 0) {
                src_exists = true;
                fsz = (int64_t)st.st_size;
            }
            free(up);
        }
        if (src_exists) {
            tt::UnwindUndo undo(paths.get(), undo_move_paths);
            DWORD act;
            {
                tt::AppCall app;
                act = prog(fsz, 0, fsz, 0, 1, 1 /* CALLBACK_STREAM_SWITCH */, INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE, data);
            }
            undo.end();
            if (act == 1 /* PROGRESS_CANCEL */ || act == 2 /* PROGRESS_STOP */) {
                tt_set_last_error(1235 /* ERROR_REQUEST_ABORTED */);
                return FALSE;
            }
            if (act == 3 /* PROGRESS_QUIET */) quiet = true;
        }
    }
    static void *s_mfe;
    auto pMFE = k32_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>(&s_mfe, "MoveFileExW");
    BOOL ok = pMFE ? pMFE((const WCHAR *)paths->src.c_str(), paths->has_dst ? (const WCHAR *)paths->dst.c_str() : nullptr, flags) : FALSE;
    paths.reset();
    if (ok && prog && src_exists && !quiet) {
        tt::AppCall app;
        prog(fsz, fsz, fsz, fsz, 1, 0 /* CALLBACK_CHUNK_FINISHED */, INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE, data);
    }
    return ok;
}

static WINAPI BOOL tt_MoveFileWithProgressW(const WCHAR *src, const WCHAR *dst, LPPROGRESS_ROUTINE_ prog,
                                            void *data, DWORD flags)
{
    if (!src) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::unique_ptr<MovePaths_> p(new (std::nothrow) MovePaths_{});
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_probe_copy_wstr(src, p->src)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (dst) {
        if (!tt_probe_copy_wstr(dst, p->dst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        p->has_dst = true;
    }
    return move_file_with_progress_owned(std::move(p), prog, data, flags);
}

static WINAPI BOOL tt_MoveFileWithProgressA(const char *src, const char *dst, LPPROGRESS_ROUTINE_ prog,
                                            void *data, DWORD flags)
{
    if (!src) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::unique_ptr<MovePaths_> p(new (std::nothrow) MovePaths_{});
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    {
        std::string ss;
        if (!tt_probe_copy_astr(src, ss)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt::A16 ws(ss.c_str());
        if (!ws.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        p->src = wptr_to_u16(ws.c_str());
        if (dst) {
            std::string ds;
            if (!tt_probe_copy_astr(dst, ds)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            tt::A16 wd(ds.c_str());
            if (!wd.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            p->dst = wptr_to_u16(wd.c_str());
            p->has_dst = true;
        }
    }
    return move_file_with_progress_owned(std::move(p), prog, data, flags);
}

static WINAPI BOOL tt_ReplaceFile(const WCHAR *replaced, const WCHAR *replacement, const WCHAR *backup,
                                  DWORD flags, void *exclude, void *reserved)
{
    static void *s_rfw;
    auto pRFW = k32_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, void *, void *)>(&s_rfw, "ReplaceFileW");
    return pRFW ? pRFW(replaced, replacement, backup, flags, exclude, reserved) : FALSE;
}

/* CheckNameLegalDOS8Dot3W/A */
static bool is_dos83_illegal(WCHAR c)
{
    if (c < 0x20 || c > 0x7F) return true;
    static const char bad[] = "\"*+,/:;<=>?[\\]|";
    return strchr(bad, (char)c) != nullptr;
}

static BOOL check_name_legal_dos83_impl(const std::u16string &s, char *oem_name, DWORD oem_size,
                                        BOOL *name_contains_spaces, BOOL *is_legal)
{
    if (!is_legal) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(is_legal, sizeof(*is_legal))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (name_contains_spaces && !tt_probe_write(name_contains_spaces, sizeof(*name_contains_spaces))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if ((!oem_name && oem_size) || oem_size > 0x7FFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (oem_name && oem_size == 0) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    bool has_space = false;
    bool legal = true;
    size_t dot = std::u16string::npos;
    for (size_t i = 0; i < s.size(); i++) {
        WCHAR c = s[i];
        if (c == ' ') has_space = true;
        else if (c == '.') {
            if (dot != std::u16string::npos) { legal = false; break; }
            dot = i;
        } else if (is_dos83_illegal(c)) {
            legal = false;
            break;
        }
    }
    if (legal && !s.empty()) {
        size_t base_len = (dot == std::u16string::npos) ? s.size() : dot;
        size_t ext_len = (dot == std::u16string::npos) ? 0 : (s.size() - dot - 1);
        if (base_len == 0 || base_len > 8 || ext_len > 3 || (dot != std::u16string::npos && ext_len == 0))
            legal = false;
    }
    if (oem_name && legal) {
        if (oem_size < s.size() + 1) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_probe_write(oem_name, s.size() + 1)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    if (!tt_probe_write(is_legal, sizeof(*is_legal)) ||
        (name_contains_spaces && !tt_probe_write(name_contains_spaces, sizeof(*name_contains_spaces)))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (oem_name && legal) {
        std::string oem_buf;
        if (!tt::try_str_reset_resize(oem_buf, s.size() + 1)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (size_t i = 0; i < s.size(); i++) oem_buf[i] = (s[i] < 128) ? (char)s[i] : '_';
        oem_buf[s.size()] = 0;
        if (!tt_poke_copy(oem_name, oem_buf.data(), s.size() + 1)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    if (name_contains_spaces && !tt_poke(name_contains_spaces, (BOOL)(has_space ? TRUE : FALSE))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!tt_poke(is_legal, (BOOL)(legal ? TRUE : FALSE))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CheckNameLegalDOS8Dot3W(const WCHAR *name, char *oem_name, DWORD oem_size,
                                              BOOL *name_contains_spaces, BOOL *is_legal)
{
    if (!name || !is_legal) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string s;
    if (!tt_probe_copy_wstr(name, s)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return check_name_legal_dos83_impl(s, oem_name, oem_size, name_contains_spaces, is_legal);
}

static WINAPI BOOL tt_CheckNameLegalDOS8Dot3A(const char *name, char *oem_name, DWORD oem_size,
                                              BOOL *name_contains_spaces, BOOL *is_legal)
{
    if (!name || !is_legal) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ns;
    if (!tt_probe_copy_astr(name, ns)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt::A16 w(ns.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return check_name_legal_dos83_impl(wptr_to_u16(w.c_str()), oem_name, oem_size, name_contains_spaces, is_legal);
}

/* ============================================================================
 * 2. Transacted File APIs (validated against real active KTM transactions)
 * ============================================================================ */

static WINAPI BOOL tt_CreateDirectoryTransactedW(const WCHAR *templ, const WCHAR *dir, void *sa, HANDLE tx)
{
    if (!check_ktm_tx(tx)) return FALSE;
    if (templ) {
        static void *s_cde;
        auto pCDE = k32_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, void *)>(&s_cde, "CreateDirectoryExW");
        if (pCDE) return pCDE(templ, dir, sa);
    }
    static void *s_cd;
    auto pCD = k32_fn<BOOL (WINAPI *)(const WCHAR *, void *)>(&s_cd, "CreateDirectoryW");
    return pCD ? pCD(dir, sa) : FALSE;
}

static WINAPI BOOL tt_CreateDirectoryTransactedA(const char *templ, const char *dir, void *sa, HANDLE tx)
{
    if (!check_ktm_tx(tx)) return FALSE;
    if (templ) {
        static void *s_cde;
        auto pCDE = k32_fn<BOOL (WINAPI *)(const char *, const char *, void *)>(&s_cde, "CreateDirectoryExA");
        if (pCDE) return pCDE(templ, dir, sa);
    }
    static void *s_cd;
    auto pCD = k32_fn<BOOL (WINAPI *)(const char *, void *)>(&s_cd, "CreateDirectoryA");
    return pCD ? pCD(dir, sa) : FALSE;
}

/* the handle's name is looked up while it is the staged one: tt_tx_stage_placed */
static HANDLE stage_opened(HANDLE h)
{
    if (tt::Ref o = tt::handle(h, TT_OBJ_FILE)) tt::Malloc<char> name(tt_file_path_dup(o.get()));
    return h;
}
static HANDLE tx_create_file_w(const WCHAR *name, DWORD access, DWORD share, void *sa,
                               DWORD disp, DWORD flags, HANDLE templ, HANDLE tx, bool from_guest = true)
{
    tt_ktm::KtmRef<tt_ktm::tx_state> t;
    if (!tx_ref_active(tx, t)) return INVALID_HANDLE_VALUE;
    static void *s_cf;
    auto pCF = k32_fn<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(&s_cf, "CreateFileW");
    if (!pCF) return INVALID_HANDLE_VALUE;
    if (!name) return pCF(name, access, share, sa, disp, flags, templ);
    std::u16string wname;
    if (from_guest) {
        if (!tt_probe_copy_wstr(name, wname)) { tt_set_last_error(ERROR_NOACCESS); return INVALID_HANDLE_VALUE; }
    } else {
        wname = wptr_to_u16(name);
    }
    std::string target_unix, key;
    if (!tx_resolve_unix_path(wname, target_unix, key))
        return pCF((const WCHAR *)wname.c_str(), access, share, sa, disp, flags, templ);

    constexpr DWORD DISP_CREATE_NEW        = 1u;
    constexpr DWORD DISP_CREATE_ALWAYS     = 2u;
    constexpr DWORD DISP_OPEN_EXISTING     = 3u;
    constexpr DWORD DISP_OPEN_ALWAYS       = 4u;
    constexpr DWORD DISP_TRUNCATE_EXISTING = 5u;
    if (disp < DISP_CREATE_NEW || disp > DISP_TRUNCATE_EXISTING ||
        (disp == DISP_TRUNCATE_EXISTING && !(access & 0x40000000u /* GENERIC_WRITE */))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    constexpr DWORD WRITE_MASK = 0x40000000u /* GENERIC_WRITE */ | 0x10000000u /* GENERIC_ALL */ |
                                 0x00000002u /* FILE_WRITE_DATA */ | 0x00000004u /* FILE_APPEND_DATA */ |
                                 0x00040000u /* WRITE_DAC */ | 0x00080000u /* WRITE_OWNER */ |
                                 0x00010000u /* DELETE */ | 0x02000000u /* MAXIMUM_ALLOWED */;
    bool is_creating_disp = (disp == DISP_CREATE_NEW || disp == DISP_CREATE_ALWAYS || disp == DISP_OPEN_ALWAYS);
    for (int attempt = 0; attempt < 8; attempt++) {
        bool was_deleted = false;
        uint64_t tx_seq = 0;
        std::string existing_stage_unix;
        std::u16string existing_stage_win;
        bool ro_pass = false;
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            if (t->state != 0) { tt_set_last_error(6701); return INVALID_HANDLE_VALUE; }
            auto it = t->staged_files.find(key);
            if (it != t->staged_files.end()) {
                if (!it->second.deleted) {
                    existing_stage_unix = it->second.stage_unix;
                    existing_stage_win = it->second.stage_win;
                } else {
                    if (disp == DISP_OPEN_EXISTING || disp == DISP_TRUNCATE_EXISTING) {
                        tt_set_last_error(ERROR_FILE_NOT_FOUND);
                        return INVALID_HANDLE_VALUE;
                    }
                    was_deleted = true;
                    tx_seq = t->create_seq;
                }
            } else {
                bool ro_open = (disp == DISP_OPEN_EXISTING) && !(access & WRITE_MASK) &&
                               !(flags & 0x04000000u /* FILE_FLAG_DELETE_ON_CLOSE */);
                if (ro_open) {
                    ro_pass = true;
                } else {
                    tx_seq = t->create_seq;
                }
            }
        }
        if (ro_pass)
            return pCF((const WCHAR *)wname.c_str(), access, share, sa, disp, flags, templ);
        if (!existing_stage_win.empty()) {
            HANDLE hf = pCF((const WCHAR *)existing_stage_win.c_str(), access, share, sa, disp, flags, templ);
            if (hf == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
            tt::Ref hf_obj = tt::handle(hf, 0);
            bool doc = flags & 0x04000000u /* FILE_FLAG_DELETE_ON_CLOSE */, made = disp == DISP_CREATE_NEW || (is_creating_disp && !tt_get_last_error());
            if (doc || made) {
                tt::SysvScopedLock lk(tt_ktm::ktm_reg().mu);
                auto it = t->staged_files.find(key);
                if (it != t->staged_files.end() && it->second.stage_unix == existing_stage_unix)
                    it->second.own_delete = (uint8_t)((made ? 0 : it->second.own_delete) | doc);   /* made anew: an older delete is over */
            }
            if (is_creating_disp) {
                bool tx_inactive = false, stale = false;
                {
                    auto &reg = tt_ktm::ktm_reg();
                    tt::SysvScopedLock lk(reg.mu);
                    if (t->state != 0) {
                        tx_inactive = true;
                    } else {
                        auto it = t->staged_files.find(key);
                        if (it == t->staged_files.end() || it->second.deleted ||
                            it->second.stage_unix != existing_stage_unix)
                            stale = true;
                    }
                }
                if (tx_inactive) {
                    if (hf_obj) tt_handle_close_if(hf, hf_obj.get());
                    (void)unlink(existing_stage_unix.c_str());
                    tt_set_last_error(6701);
                    return INVALID_HANDLE_VALUE;
                }
                if (stale) {
                    if (hf_obj) tt_handle_close_if(hf, hf_obj.get());
                    continue;
                }
            }
            return stage_opened(hf);
        }

        bool exists = false;
        if (!was_deleted) {
            struct stat st{};
            if (lstat(target_unix.c_str(), &st) == 0) {
                exists = true;
                if (S_ISDIR(st.st_mode))
                    return pCF((const WCHAR *)wname.c_str(), access, share, sa, disp, flags, templ);
            }
            if (disp == DISP_CREATE_NEW && exists) { tt_set_last_error(ERROR_FILE_EXISTS); return INVALID_HANDLE_VALUE; }
            if ((disp == DISP_OPEN_EXISTING || disp == DISP_TRUNCATE_EXISTING) && !exists) {
                tt_set_last_error(ERROR_FILE_NOT_FOUND);
                return INVALID_HANDLE_VALUE;
            }
        }

        bool need_copy = !was_deleted && exists, truncates = disp == DISP_CREATE_ALWAYS || disp == DISP_TRUNCATE_EXISTING;
        std::string stage_unix;
        std::u16string stage_win;
        HANDLE hf = INVALID_HANDLE_VALUE;
        for (int tries = 0; tries < 8; tries++) {
            if (!tx_make_stage_path(target_unix, tx_seq, tx_next_stage_seq(), stage_unix, stage_win))
                return pCF((const WCHAR *)wname.c_str(), access, share, sa, disp, flags, templ);
            if (need_copy) {
                int cerr = 0;
                if (!tx_copy_file_unix(target_unix.c_str(), stage_unix.c_str(), &cerr, !truncates)) {
                    if (cerr == EEXIST) continue;
                    tt_set_last_error(ERROR_ACCESS_DENIED);
                    return INVALID_HANDLE_VALUE;
                }
                hf = pCF((const WCHAR *)stage_win.c_str(), access, share, sa, truncates ? disp : DISP_OPEN_EXISTING, flags, templ);
                if (hf == INVALID_HANDLE_VALUE) {
                    DWORD err = tt_get_last_error();
                    (void)unlink(stage_unix.c_str());
                    tt_set_last_error(err);
                    return INVALID_HANDLE_VALUE;
                }
                break;
            } else {
                hf = pCF((const WCHAR *)stage_win.c_str(), access, share, sa, DISP_CREATE_NEW, flags, templ);
                if (hf != INVALID_HANDLE_VALUE) break;
                DWORD err = tt_get_last_error();
                if (err == ERROR_FILE_EXISTS) continue;
                tt_set_last_error(err);
                return INVALID_HANDLE_VALUE;
            }
        }
        if (hf == INVALID_HANDLE_VALUE) {
            tt_set_last_error(ERROR_FILE_EXISTS);
            return INVALID_HANDLE_VALUE;
        }
        tt::Ref hf_obj = tt::handle(hf, 0);

        bool retry = false, tx_inactive = false;
        std::string old_stage;
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            if (t->state != 0) {
                tx_inactive = true;
            } else {
                auto it = t->staged_files.find(key);
                if (it != t->staged_files.end() && !it->second.deleted) {
                    retry = true;
                } else {
                    if (it != t->staged_files.end())
                        old_stage = std::move(it->second.stage_unix);
                    bool noreplace = (!was_deleted && disp == DISP_CREATE_NEW);
                    auto &ent = t->staged_files[key];
                    ent = { target_unix, stage_unix, stage_win, false, noreplace, (uint8_t)((flags & 0x04000000u /* FILE_FLAG_DELETE_ON_CLOSE */) != 0), {}, need_copy, !was_deleted && !exists, ent.held };
                    if (noreplace) tt_ktm::tx_hold_name(key, ent);
                }
            }
        }
        if (tx_inactive) {
            if (hf_obj) tt_handle_close_if(hf, hf_obj.get());
            (void)unlink(stage_unix.c_str());
            tt_set_last_error(6701);
            return INVALID_HANDLE_VALUE;
        }
        if (retry) {
            if (hf_obj) tt_handle_close_if(hf, hf_obj.get());
            (void)unlink(stage_unix.c_str());
            continue;
        }
        if (!old_stage.empty()) (void)unlink(old_stage.c_str());
        if (!was_deleted && exists && (disp == DISP_CREATE_ALWAYS || disp == DISP_OPEN_ALWAYS))
            tt_set_last_error(ERROR_ALREADY_EXISTS);
        return stage_opened(hf);
    }
    tt_set_last_error(32 /* ERROR_SHARING_VIOLATION */);
    return INVALID_HANDLE_VALUE;
}

static WINAPI HANDLE tt_CreateFileTransactedW(const WCHAR *name, DWORD access, DWORD share, void *sa,
                                              DWORD disp, DWORD flags, HANDLE templ, HANDLE tx,
                                              USHORT *mini_ver, void *ext)
{
    (void)mini_ver;
    if (ext) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    return tx_create_file_w(name, access, share, sa, disp, flags, templ, tx);
}

static WINAPI HANDLE tt_CreateFileTransactedA(const char *name, DWORD access, DWORD share, void *sa,
                                              DWORD disp, DWORD flags, HANDLE templ, HANDLE tx,
                                              USHORT *mini_ver, void *ext)
{
    (void)mini_ver;
    if (ext) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (!name) return tx_create_file_w(nullptr, access, share, sa, disp, flags, templ, tx);
    std::string aname;
    if (!tt_probe_copy_astr(name, aname)) { tt_set_last_error(ERROR_NOACCESS); return INVALID_HANDLE_VALUE; }
    tt::A16 w(aname.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    return tx_create_file_w(w.c_str(), access, share, sa, disp, flags, templ, tx, false);
}

static WINAPI BOOL tt_CreateHardLinkTransactedW(const WCHAR *fname, const WCHAR *existing, void *sa, HANDLE tx)
{
    if (!check_ktm_tx(tx)) return FALSE;
    static void *s_hl;
    auto pHL = k32_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, void *)>(&s_hl, "CreateHardLinkW");
    return pHL ? pHL(fname, existing, sa) : FALSE;
}

static WINAPI BOOL tt_CreateHardLinkTransactedA(const char *fname, const char *existing, void *sa, HANDLE tx)
{
    if (!check_ktm_tx(tx)) return FALSE;
    static void *s_hl;
    auto pHL = k32_fn<BOOL (WINAPI *)(const char *, const char *, void *)>(&s_hl, "CreateHardLinkA");
    return pHL ? pHL(fname, existing, sa) : FALSE;
}

static BOOL tx_delete_file_w(const WCHAR *name, HANDLE tx, bool from_guest = true)
{
    tt_ktm::KtmRef<tt_ktm::tx_state> t;
    if (!tx_ref_active(tx, t)) return FALSE;
    static void *s_df;
    auto pDF = k32_fn<BOOL (WINAPI *)(const WCHAR *)>(&s_df, "DeleteFileW");
    if (!name) return pDF ? pDF(name) : FALSE;
    std::u16string wname;
    if (from_guest) {
        if (!tt_probe_copy_wstr(name, wname)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    } else {
        wname = wptr_to_u16(name);
    }
    std::string target_unix, key;
    if (!tx_resolve_unix_path(wname, target_unix, key))
        return pDF ? pDF((const WCHAR *)wname.c_str()) : FALSE;

    {
        std::string old_stage;
        bool handled = false;
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            if (t->state != 0) { tt_set_last_error(6701); return FALSE; }
            auto it = t->staged_files.find(key);
            if (it != t->staged_files.end()) {
                if (it->second.deleted) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
                old_stage = std::move(it->second.stage_unix);
                tt_ktm::tx_file_gone(t.ptr, it);
                handled = true;
            }
        }
        if (handled) {
            if (!old_stage.empty()) (void)unlink(old_stage.c_str());
            return TRUE;
        }
    }
    struct stat st{};
    if (lstat(target_unix.c_str(), &st) != 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (S_ISDIR(st.st_mode)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    std::string old_stage;
    {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (t->state != 0) { tt_set_last_error(6701); return FALSE; }
        auto &ent = t->staged_files[key];
        old_stage = std::move(ent.stage_unix);
        ent.target_unix = target_unix;
        ent.stage_win.clear();
        ent.deleted = true;
    }
    if (!old_stage.empty()) (void)unlink(old_stage.c_str());
    return TRUE;
}

static WINAPI BOOL tt_DeleteFileTransactedW(const WCHAR *name, HANDLE tx)
{
    return tx_delete_file_w(name, tx);
}

static WINAPI BOOL tt_DeleteFileTransactedA(const char *name, HANDLE tx)
{
    if (!name) return tx_delete_file_w(nullptr, tx);
    std::string aname;
    if (!tt_probe_copy_astr(name, aname)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt::A16 w(aname.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tx_delete_file_w(w.c_str(), tx, false);
}

static WINAPI HANDLE tt_FindFirstFileTransactedW(const WCHAR *name, DWORD info_lvl, void *data, DWORD search_op,
                                                 void *filter, DWORD flags, HANDLE tx)
{
    if (info_lvl > 1u || search_op > 2u || (flags & ~7u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (!check_ktm_tx(tx)) return INVALID_HANDLE_VALUE;
    static void *s_ff;
    auto pFF = k32_fn<HANDLE (WINAPI *)(const WCHAR *, DWORD, void *, DWORD, void *, DWORD)>(&s_ff, "FindFirstFileExW");
    return pFF ? pFF(name, info_lvl, data, search_op, filter, flags) : INVALID_HANDLE_VALUE;
}

static WINAPI HANDLE tt_FindFirstFileTransactedA(const char *name, DWORD info_lvl, void *data, DWORD search_op,
                                                 void *filter, DWORD flags, HANDLE tx)
{
    if (info_lvl > 1u || search_op > 2u || (flags & ~7u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (!check_ktm_tx(tx)) return INVALID_HANDLE_VALUE;
    static void *s_ff;
    auto pFF = k32_fn<HANDLE (WINAPI *)(const char *, DWORD, void *, DWORD, void *, DWORD)>(&s_ff, "FindFirstFileExA");
    return pFF ? pFF(name, info_lvl, data, search_op, filter, flags) : INVALID_HANDLE_VALUE;
}

static BOOL tx_get_file_attrs_w(const WCHAR *name, DWORD info_lvl, void *info, HANDLE tx, bool from_guest = true)
{
    if (info_lvl != 0u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_ktm::KtmRef<tt_ktm::tx_state> t;
    if (!tx_ref_active(tx, t)) return FALSE;
    static void *s_ga;
    auto pGA = k32_fn<BOOL (WINAPI *)(const WCHAR *, DWORD, void *)>(&s_ga, "GetFileAttributesExW");
    if (!pGA) return FALSE;
    if (!name) return pGA(name, info_lvl, info);
    std::u16string wname;
    if (from_guest) {
        if (!tt_probe_copy_wstr(name, wname)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    } else {
        wname = wptr_to_u16(name);
    }
    std::string target_unix, key;
    if (tx_resolve_unix_path(wname, target_unix, key)) {
        std::u16string stage_win;
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            if (t->state != 0) { tt_set_last_error(6701); return FALSE; }
            auto it = t->staged_files.find(key);
            if (it != t->staged_files.end()) {
                if (it->second.deleted) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
                stage_win = it->second.stage_win;
            }
        }
        if (!stage_win.empty())
            return pGA((const WCHAR *)stage_win.c_str(), info_lvl, info);
    }
    return pGA((const WCHAR *)wname.c_str(), info_lvl, info);
}

static WINAPI BOOL tt_GetFileAttributesTransactedW(const WCHAR *name, DWORD info_lvl, void *info, HANDLE tx)
{
    return tx_get_file_attrs_w(name, info_lvl, info, tx);
}

static WINAPI BOOL tt_GetFileAttributesTransactedA(const char *name, DWORD info_lvl, void *info, HANDLE tx)
{
    if (!name) return tx_get_file_attrs_w(nullptr, info_lvl, info, tx);
    std::string aname;
    if (!tt_probe_copy_astr(name, aname)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt::A16 w(aname.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tx_get_file_attrs_w(w.c_str(), info_lvl, info, tx, false);
}

static BOOL tx_move_file_owned(std::unique_ptr<MovePaths_> paths, LPPROGRESS_ROUTINE_ prog,
                               void *data, DWORD flags, HANDLE tx)
{
    {
        tt_ktm::KtmRef<tt_ktm::tx_state> t;
        if (!tx_ref_active(tx, t)) return FALSE;
        bool fallback = false;
        std::string src_unix, src_key, dst_unix, dst_key, dst_name;
        if (tx_resolve_unix_path(paths->src, src_unix, src_key) && !tt_is_stream(src_unix.c_str()) &&
            tx_resolve_unix_path(paths->dst, dst_unix, dst_key, &dst_name)) {   /* streams: refused below, by MoveFile */
            const bool same = src_key == dst_key;   /* another case of the name */
            for (int attempt = 0; attempt < 4; attempt++) {
                bool src_is_staged = false;
                std::string src_stage, src_name = src_unix;
                uint64_t tx_seq = 0;
                bool src_noreplace = false;
                bool dst_staged = false, dst_deleted = false;
                {
                    auto &reg = tt_ktm::ktm_reg();
                    tt::SysvScopedLock lk(reg.mu);
                    if (t->state != 0) { tt_set_last_error(6701); return FALSE; }
                    tx_seq = t->create_seq;
                    auto sit = t->staged_files.find(src_key);
                    if (sit != t->staged_files.end()) {
                        if (sit->second.deleted) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
                        src_is_staged = true;
                        src_stage = sit->second.stage_unix;
                        if (!sit->second.name_unix.empty()) src_name = sit->second.name_unix;
                        if (same) src_noreplace = sit->second.noreplace;
                    }
                    auto dit = t->staged_files.find(dst_key);
                    if (dit != t->staged_files.end()) {
                        dst_staged = !dit->second.deleted;
                        dst_deleted = dit->second.deleted;
                    }
                }

                if (!src_is_staged) {
                    struct stat src_st{};
                    if (lstat(src_unix.c_str(), &src_st) != 0) {
                        tt_set_last_error(ERROR_FILE_NOT_FOUND);
                        return FALSE;
                    }
                    if (S_ISDIR(src_st.st_mode)) {
                        fallback = true;
                        break;
                    }
                }
                if (same && src_name == dst_name) return TRUE;

                struct stat stage_st{};
                if (src_is_staged && !lstat(src_stage.c_str(), &stage_st) && tt_share_path_delete_pending(stage_st.st_dev, stage_st.st_ino, src_stage.c_str())) {
                    tt_set_last_error(ERROR_ACCESS_DENIED);
                    return FALSE;
                }
                struct stat dst_st{};
                bool dst_exists = dst_staged || (!dst_deleted && lstat(dst_unix.c_str(), &dst_st) == 0);
                if (dst_exists && !same && !(flags & 0x1u /* MOVEFILE_REPLACE_EXISTING */)) {
                    tt_set_last_error(ERROR_ALREADY_EXISTS);
                    return FALSE;
                }

                std::string new_stage_unix;
                std::u16string new_stage_win;
                bool placed = false, linked = false;
                for (int tries = 0; tries < 8; tries++) {
                    if (!tx_make_stage_path(dst_unix, tx_seq, tx_next_stage_seq(), new_stage_unix, new_stage_win)) {
                        tt_set_last_error(ERROR_PATH_NOT_FOUND);
                        return FALSE;
                    }
                    if (src_is_staged) {
                        if (link(src_stage.c_str(), new_stage_unix.c_str()) == 0) {
                            placed = linked = true;
                            break;
                        }
                        int le = errno;
                        if (le == EEXIST) continue;
                        if (le == ENOENT) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
                        int cerr = 0;
                        if (tx_copy_file_unix(src_stage.c_str(), new_stage_unix.c_str(), &cerr)) {
                            placed = true;
                            break;
                        }
                        if (cerr == EEXIST) continue;
                        tt_set_last_error(cerr == ENOENT ? ERROR_FILE_NOT_FOUND : ERROR_ACCESS_DENIED);
                        return FALSE;
                    } else {
                        int cerr = 0;
                        if (tx_copy_file_unix(src_unix.c_str(), new_stage_unix.c_str(), &cerr)) {
                            placed = true;
                            break;
                        }
                        if (cerr == EEXIST) continue;
                        tt_set_last_error(cerr == ENOENT ? ERROR_FILE_NOT_FOUND : ERROR_ACCESS_DENIED);
                        return FALSE;
                    }
                }
                if (!placed) {
                    tt_set_last_error(ERROR_ALREADY_EXISTS);
                    return FALSE;
                }

                std::string old_dst_stage;
                bool tx_inactive = false, stale = false;
                uint8_t own_delete = 0;
                bool oom = false;
                {
                    auto &reg = tt_ktm::ktm_reg();
                    tt::SysvScopedLock lk(reg.mu);
                    if (t->state != 0) {
                        tx_inactive = true;
                    } else {
                        auto sit = t->staged_files.find(src_key);
                        if (src_is_staged) {
                            if (sit == t->staged_files.end() || sit->second.deleted || sit->second.stage_unix != src_stage)
                                stale = true;
                        } else if (sit != t->staged_files.end()) {
                            stale = true;
                        }
                        if (!stale) {
                            auto dit = t->staged_files.find(dst_key);
                            const bool need_src_ins = !same && (sit == t->staged_files.end());
                            const bool need_dst_ins = (dit == t->staged_files.end());
                            std::string src_key_c, src_unix_c, dst_key_c, dst_unix_c, stage_unix_c, dst_name_c;
                            std::u16string stage_win_c;
                            if ((need_src_ins && !tt::try_str_reserve(src_key_c, src_key.size())) ||
                                (!same && !tt::try_str_reserve(src_unix_c, src_unix.size())) ||
                                (need_dst_ins && !tt::try_str_reserve(dst_key_c, dst_key.size())) ||
                                !tt::try_str_reserve(dst_unix_c, dst_unix.size()) ||
                                !tt::try_str_reserve(stage_unix_c, new_stage_unix.size()) ||
                                !tt::try_str_reserve(stage_win_c, new_stage_win.size()) ||
                                !tt::try_str_reserve(dst_name_c, dst_name.size())) {
                                oom = true;
                            } else {
                                if (need_src_ins) src_key_c = src_key;
                                if (!same) src_unix_c = src_unix;
                                if (need_dst_ins) dst_key_c = dst_key;
                                dst_unix_c = dst_unix;
                                stage_unix_c = new_stage_unix;
                                stage_win_c = new_stage_win;
                                dst_name_c = dst_name;
                                size_t map_need = 0;
                                if (need_src_ins || need_dst_ins) {
                                    size_t extra = 0;
                                    if (need_src_ins && need_dst_ins) {
                                        extra = sizeof(decltype(t->staged_files)::value_type) + 64u;
                                        if (t->staged_files.size() + 2u >= t->staged_files.bucket_count()) {
                                            size_t bc = t->staged_files.bucket_count() < 16u ? 16u : t->staged_files.bucket_count();
                                            size_t rb = 0;
                                            if (!tt::checked_mul(bc, (size_t)(3u * sizeof(void *)), &rb) ||
                                                !tt::checked_add(extra, rb, &extra))
                                                oom = true;
                                        }
                                    }
                                    if (!oom && (!tt::hash_insert_probe_bytes(t->staged_files, &map_need, extra) ||
                                                 !tt::try_alloc_probe(map_need)))
                                        oom = true;
                                }
                            }
                            if (!oom && src_is_staged && linked) {   /* an open handle follows a rename, not a link: its DELETE_ON_CLOSE deletes the moved file */
                                (void)unlink(new_stage_unix.c_str());
                                if (rename(src_stage.c_str(), new_stage_unix.c_str())) stale = true;   /* gone meanwhile */
                                else own_delete = sit->second.own_delete;
                            }
                            if (!stale && !oom) {
                                const bool fresh = dit != t->staged_files.end() ? dit->second.fresh : !same && !dst_exists;
                                if (dit != t->staged_files.end() && dit->second.stage_unix != src_stage)
                                    old_dst_stage = std::move(dit->second.stage_unix);
                                if (need_src_ins) (void)t->staged_files.try_emplace(std::move(src_key_c));
                                if (need_dst_ins) (void)t->staged_files.try_emplace(std::move(dst_key_c));
                                if (!same) {
                                    sit = t->staged_files.find(src_key);
                                    sit->second.target_unix = std::move(src_unix_c);
                                    if (!sit->second.fresh) tt_ktm::tx_hold_name(src_key, sit->second);
                                    tt_ktm::tx_file_gone(t.ptr, sit);
                                }
                                bool noreplace = same ? src_noreplace : (!dst_deleted && !(flags & 0x1u /* MOVEFILE_REPLACE_EXISTING */));
                                dit = t->staged_files.find(dst_key);
                                auto &ent = dit->second;
                                ent = { std::move(dst_unix_c), std::move(stage_unix_c), std::move(stage_win_c), false, noreplace, own_delete, std::move(dst_name_c), false, fresh, ent.held };
                                if (fresh && !same) tt_ktm::tx_hold_name(dst_key, ent);
                            }
                        }
                    }
                }
                if (oom) {
                    (void)unlink(new_stage_unix.c_str());
                    tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
                    return FALSE;
                }
                if (tx_inactive) {
                    (void)unlink(new_stage_unix.c_str());
                    tt_set_last_error(6701);
                    return FALSE;
                }
                if (stale) {
                    (void)unlink(new_stage_unix.c_str());
                    continue;
                }
                if (src_is_staged && !src_stage.empty()) (void)unlink(src_stage.c_str());
                if (!old_dst_stage.empty()) (void)unlink(old_dst_stage.c_str());
                return TRUE;
            }
            if (!fallback) {
                tt_set_last_error(32 /* ERROR_SHARING_VIOLATION */);
                return FALSE;
            }
        }
    }
    return move_file_with_progress_owned(std::move(paths), prog, data, flags);
}

static WINAPI BOOL tt_MoveFileTransactedW(const WCHAR *src, const WCHAR *dst, LPPROGRESS_ROUTINE_ prog,
                                          void *data, DWORD flags, HANDLE tx)
{
    if (!src || !dst) {
        {
            tt_ktm::KtmRef<tt_ktm::tx_state> t;
            if (!tx_ref_active(tx, t)) return FALSE;
        }
        return tt_MoveFileWithProgressW(src, dst, prog, data, flags);
    }
    std::unique_ptr<MovePaths_> p(new (std::nothrow) MovePaths_{});
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_probe_copy_wstr(src, p->src) || !tt_probe_copy_wstr(dst, p->dst)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    p->has_dst = true;
    return tx_move_file_owned(std::move(p), prog, data, flags, tx);
}

static WINAPI BOOL tt_MoveFileTransactedA(const char *src, const char *dst, LPPROGRESS_ROUTINE_ prog,
                                          void *data, DWORD flags, HANDLE tx)
{
    if (!src || !dst) {
        {
            tt_ktm::KtmRef<tt_ktm::tx_state> t;
            if (!tx_ref_active(tx, t)) return FALSE;
        }
        return tt_MoveFileWithProgressA(src, dst, prog, data, flags);
    }
    std::unique_ptr<MovePaths_> p(new (std::nothrow) MovePaths_{});
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    {
        std::string asrc, adst;
        if (!tt_probe_copy_astr(src, asrc) || !tt_probe_copy_astr(dst, adst)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        tt::A16 ws(asrc.c_str()), wd(adst.c_str());
        if (!ws.c_str() || !wd.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        p->src = wptr_to_u16(ws.c_str());
        p->dst = wptr_to_u16(wd.c_str());
        p->has_dst = true;
    }
    return tx_move_file_owned(std::move(p), prog, data, flags, tx);
}

static WINAPI BOOL tt_RemoveDirectoryTransactedW(const WCHAR *name, HANDLE tx)
{
    if (!check_ktm_tx(tx)) return FALSE;
    static void *s_rd;
    auto pRD = k32_fn<BOOL (WINAPI *)(const WCHAR *)>(&s_rd, "RemoveDirectoryW");
    return pRD ? pRD(name) : FALSE;
}

static WINAPI BOOL tt_RemoveDirectoryTransactedA(const char *name, HANDLE tx)
{
    if (!check_ktm_tx(tx)) return FALSE;
    static void *s_rd;
    auto pRD = k32_fn<BOOL (WINAPI *)(const char *)>(&s_rd, "RemoveDirectoryA");
    return pRD ? pRD(name) : FALSE;
}

/* ============================================================================
 * 3. BackupRead / BackupSeek / BackupWrite (WIN32_STREAM_ID stream serialization)
 * ============================================================================ */

struct WIN32_STREAM_ID_HDR {
    DWORD dwStreamId;
    DWORD dwStreamAttributes;
    DWORD SizeLow;
    DWORD SizeHigh;
    DWORD dwStreamNameSize;
};

struct BackupStreamCtx {
    pthread_mutex_t op_lock = PTHREAD_MUTEX_INITIALIZER;
    uint32_t refs = 1;
    bool writing = false;
    uint64_t total_file_size = 0;
    uint64_t header_pos = 0;
    uint64_t data_pos = 0;
    /* Write parser state */
    uint8_t hdr_buf[20] = {};
    size_t hdr_have = 0;
    uint64_t cur_stream_id = 0;
    uint64_t cur_name_rem = 0;
    uint64_t cur_data_rem = 0;
    ~BackupStreamCtx() { pthread_mutex_destroy(&op_lock); }
};

static pthread_mutex_t g_backup_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<BackupStreamCtx *> g_backup_ctxs;

static BackupStreamCtx *backup_ctx_acquire(void *raw, bool expect_writing)
{
    auto *ctx = (BackupStreamCtx *)raw;
    tt::SysvScopedLock lk(g_backup_lock);
    auto it = std::find(g_backup_ctxs.begin(), g_backup_ctxs.end(), ctx);
    if (it == g_backup_ctxs.end() || ctx->writing != expect_writing) return nullptr;
    ctx->refs++;
    return ctx;
}

static void backup_ctx_release(BackupStreamCtx *ctx)
{
    bool destroy = false;
    {
        tt::SysvScopedLock lk(g_backup_lock);
        if (ctx->refs > 0 && --ctx->refs == 0) destroy = true;
    }
    if (destroy) delete ctx;
}

static BOOL backup_ctx_abort(void **ctx_ptr, bool expect_writing)
{
    void *raw = nullptr;
    if (!tt_peek_copy(&raw, ctx_ptr, sizeof raw)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!raw) return TRUE;
    BackupStreamCtx *ctx = nullptr;
    bool destroy = false;
    {
        tt::SysvScopedLock lk(g_backup_lock);
        auto it = std::find(g_backup_ctxs.begin(), g_backup_ctxs.end(), (BackupStreamCtx *)raw);
        if (it == g_backup_ctxs.end() || (*it)->writing != expect_writing) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        ctx = *it;
        *it = g_backup_ctxs.back();
        g_backup_ctxs.pop_back();
        if (ctx->refs > 0 && --ctx->refs == 0) destroy = true;
    }
    if (destroy) delete ctx;
    if (!tt_poke(ctx_ptr, (void *)nullptr)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_BackupRead(HANDLE hfile, BYTE *buf, DWORD to_read, DWORD *bytes_read,
                                 BOOL abort, BOOL proc_sec, void **ctx_ptr)
{
    (void)proc_sec;
    if (!ctx_ptr || !tt_probe_write(ctx_ptr, sizeof(*ctx_ptr))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (abort) return backup_ctx_abort(ctx_ptr, false);

    if (!bytes_read || !tt_probe_write(bytes_read, sizeof(*bytes_read)) || !tt_poke(bytes_read, (DWORD)0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (to_read && (!buf || !tt_probe_write(buf, to_read))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    DWORD acc = 0;
    tt::Ref fo = tt_ref_rights(hfile, TT_OBJ_FILE, &acc);
    if (!fo || fo->u.file.fd < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(acc, 0x1u /* FILE_READ_DATA */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }

    void *cur_ctx = nullptr;
    if (!tt_peek_copy(&cur_ctx, ctx_ptr, sizeof cur_ctx)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    BackupStreamCtx *ctx = nullptr;
    if (!cur_ctx) {
        struct stat st{};
        if (fstat(fo->u.file.fd, &st) != 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        ctx = new (std::nothrow) BackupStreamCtx{};
        if (!ctx) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        ctx->writing = false;
        ctx->total_file_size = (st.st_size > 0) ? (uint64_t)st.st_size : 0;
        ctx->refs = 2; /* 1 for registry, 1 for this call */
        bool reg_ok = false;
        {
            tt::SysvScopedLock lk(g_backup_lock);
            if (tt::try_vec_grow(g_backup_ctxs, g_backup_ctxs.size() + 1)) {
                g_backup_ctxs.push_back(ctx);
                reg_ok = true;
            }
        }
        if (!reg_ok) { delete ctx; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tt_poke(ctx_ptr, (void *)ctx)) {
            bool destroy = false;
            {
                tt::SysvScopedLock lk(g_backup_lock);
                bool removed = false;
                auto it = std::find(g_backup_ctxs.begin(), g_backup_ctxs.end(), ctx);
                if (it != g_backup_ctxs.end()) {
                    *it = g_backup_ctxs.back();
                    g_backup_ctxs.pop_back();
                    removed = true;
                }
                uint32_t drop = removed ? 2u : 1u;
                ctx->refs = (ctx->refs > drop) ? (ctx->refs - drop) : 0u;
                destroy = (ctx->refs == 0);
            }
            if (destroy) delete ctx;
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    } else {
        ctx = backup_ctx_acquire(cur_ctx, false);
        if (!ctx) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }

    BOOL ok = TRUE;
    DWORD done = 0;
    DWORD fail_err = 0;
    uint8_t *stage = nullptr;
    {
        tt::SysvScopedLock op_lk(ctx->op_lock);
        if (ctx->total_file_size != 0 && to_read > 0) {
            uint64_t avail_hdr = ctx->header_pos < 20u ? (20u - ctx->header_pos) : 0;
            uint64_t avail_data = ctx->data_pos < ctx->total_file_size ? (ctx->total_file_size - ctx->data_pos) : 0;
            size_t want = (size_t)std::min<uint64_t>(to_read, avail_hdr + avail_data);
            if (want) {
                stage = (uint8_t *)malloc(want);
                if (!stage) {
                    fail_err = ERROR_NOT_ENOUGH_MEMORY;
                    ok = FALSE;
                }
            }
            if (ok && stage) {
                if (ctx->header_pos < 20u && done < want) {
                    WIN32_STREAM_ID_HDR hdr{};
                    hdr.dwStreamId = 1u /* BACKUP_DATA */;
                    hdr.dwStreamAttributes = 0;
                    hdr.SizeLow = (DWORD)(ctx->total_file_size & 0xFFFFFFFFull);
                    hdr.SizeHigh = (DWORD)(ctx->total_file_size >> 32);
                    hdr.dwStreamNameSize = 0;
                    size_t avail = 20u - (size_t)ctx->header_pos;
                    size_t take = std::min<size_t>(avail, want - done);
                    memcpy(stage + done, ((const uint8_t *)&hdr) + ctx->header_pos, take);
                    ctx->header_pos += take;
                    done += (DWORD)take;
                }
                if (ctx->header_pos >= 20u && ctx->data_pos < ctx->total_file_size && done < want) {
                    uint64_t rem = ctx->total_file_size - ctx->data_pos;
                    size_t take = (size_t)std::min<uint64_t>(rem, (uint64_t)(want - done));
                    size_t got = 0;
                    while (got < take) {
                        if (ctx->data_pos > (uint64_t)INT64_MAX) {
                            fail_err = ERROR_READ_FAULT;
                            ok = FALSE;
                            break;
                        }
                        ssize_t r = pread(fo->u.file.fd, stage + done, take - got, (off_t)ctx->data_pos);
                        if (r < 0) {
                            if (errno == EINTR) continue;
                            fail_err = ERROR_READ_FAULT;
                            ok = FALSE;
                            break;
                        }
                        if (r == 0) break;
                        ctx->data_pos += (uint64_t)r;
                        done += (DWORD)r;
                        got += (size_t)r;
                    }
                }
            }
        }
    }
    backup_ctx_release(ctx);
    if (done && stage && !tt_poke_copy(buf, stage, done)) {
        free(stage);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    free(stage);
    if (!tt_poke(bytes_read, done)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!ok && fail_err) tt_set_last_error(fail_err);
    return ok;
}

static WINAPI BOOL tt_BackupSeek(HANDLE hfile, DWORD low, DWORD high, DWORD *low_seeked,
                                 DWORD *high_seeked, void **ctx_ptr)
{
    void *cur_ctx = nullptr;
    if (!low_seeked || !high_seeked || !ctx_ptr ||
        !tt_probe_write(low_seeked, sizeof(*low_seeked)) ||
        !tt_probe_write(high_seeked, sizeof(*high_seeked)) ||
        !tt_probe_read(ctx_ptr, sizeof(*ctx_ptr)) ||
        !tt_peek_copy(&cur_ctx, ctx_ptr, sizeof cur_ctx) ||
        !tt_poke(low_seeked, (DWORD)0) ||
        !tt_poke(high_seeked, (DWORD)0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!cur_ctx) return FALSE; /* Win11: unstarted context returns FALSE without changing GLE */
    tt::Ref fo = tt::handle(hfile, TT_OBJ_FILE);
    if (!fo || fo->u.file.fd < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }

    BackupStreamCtx *ctx = backup_ctx_acquire(cur_ctx, false);
    if (!ctx) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    BOOL ok = TRUE;
    uint64_t actual = 0;
    bool short_seek = false;
    {
        tt::SysvScopedLock op_lk(ctx->op_lock);
        uint64_t want = ((uint64_t)high << 32) | (uint64_t)low;
        if (want == 0) {
            ok = FALSE; /* Win11 26100 (S133-RP-01): 0-byte seek returns FALSE with LastError preserved */
        } else {
            uint64_t rem = (ctx->data_pos < ctx->total_file_size) ? (ctx->total_file_size - ctx->data_pos) : 0;
            actual = std::min(want, rem);
            ctx->data_pos += actual;
            short_seek = (actual < want);
        }
    }
    backup_ctx_release(ctx);
    if (!tt_poke(low_seeked, (DWORD)(actual & 0xFFFFFFFFull)) ||
        !tt_poke(high_seeked, (DWORD)(actual >> 32))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (short_seek) {
        tt_set_last_error(ERROR_SEEK);
        ok = FALSE;
    }
    return ok;
}

static WINAPI BOOL tt_BackupWrite(HANDLE hfile, BYTE *buf, DWORD to_write, DWORD *bytes_written,
                                  BOOL abort, BOOL proc_sec, void **ctx_ptr)
{
    (void)proc_sec;
    if (!ctx_ptr || !tt_probe_write(ctx_ptr, sizeof(*ctx_ptr))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (abort) return backup_ctx_abort(ctx_ptr, true);

    if (!bytes_written || !tt_probe_write(bytes_written, sizeof(*bytes_written)) || !tt_poke(bytes_written, (DWORD)0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (to_write && (!buf || !tt_probe_read(buf, to_write))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    DWORD acc = 0;
    tt::Ref fo = tt_ref_rights(hfile, TT_OBJ_FILE, &acc);
    if (!fo || fo->u.file.fd < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(acc, 0x2u /* FILE_WRITE_DATA */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }

    uint8_t *stage = nullptr;
    if (to_write) {
        stage = (uint8_t *)malloc(to_write);
        if (!stage) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tt_peek_copy(stage, buf, to_write)) {
            free(stage);
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }

    void *cur_ctx = nullptr;
    if (!tt_peek_copy(&cur_ctx, ctx_ptr, sizeof cur_ctx)) {
        free(stage);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    BackupStreamCtx *ctx = nullptr;
    if (!cur_ctx) {
        ctx = new (std::nothrow) BackupStreamCtx{};
        if (!ctx) { free(stage); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        ctx->writing = true;
        ctx->refs = 2; /* 1 for registry, 1 for this call */
        bool reg_ok = false;
        {
            tt::SysvScopedLock lk(g_backup_lock);
            if (tt::try_vec_grow(g_backup_ctxs, g_backup_ctxs.size() + 1)) {
                g_backup_ctxs.push_back(ctx);
                reg_ok = true;
            }
        }
        if (!reg_ok) { delete ctx; free(stage); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tt_poke(ctx_ptr, (void *)ctx)) {
            bool destroy = false;
            {
                tt::SysvScopedLock lk(g_backup_lock);
                bool removed = false;
                auto it = std::find(g_backup_ctxs.begin(), g_backup_ctxs.end(), ctx);
                if (it != g_backup_ctxs.end()) {
                    *it = g_backup_ctxs.back();
                    g_backup_ctxs.pop_back();
                    removed = true;
                }
                uint32_t drop = removed ? 2u : 1u;
                ctx->refs = (ctx->refs > drop) ? (ctx->refs - drop) : 0u;
                destroy = (ctx->refs == 0);
            }
            if (destroy) delete ctx;
            free(stage);
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    } else {
        ctx = backup_ctx_acquire(cur_ctx, true);
        if (!ctx) {
            free(stage);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }

    BOOL ok = TRUE;
    DWORD off = 0;
    {
        tt::SysvScopedLock op_lk(ctx->op_lock);
        while (off < to_write) {
            if (ctx->cur_name_rem > 0) {
                size_t skip = (size_t)std::min<uint64_t>(ctx->cur_name_rem, to_write - off);
                ctx->cur_name_rem -= skip;
                off += (DWORD)skip;
            } else if (ctx->cur_data_rem > 0) {
                size_t take = (size_t)std::min<uint64_t>(ctx->cur_data_rem, to_write - off);
                if (ctx->cur_stream_id == 1u /* BACKUP_DATA */) {
                    ssize_t w;
                    do {
                        w = write(fo->u.file.fd, stage + off, take);
                    } while (w < 0 && errno == EINTR);
                    if (w <= 0) {
                        ok = FALSE;
                        break;
                    }
                    take = (size_t)w;
                }
                ctx->cur_data_rem -= take;
                off += (DWORD)take;
            } else {
                size_t need = 20u - ctx->hdr_have;
                size_t take = std::min<size_t>(need, to_write - off);
                memcpy(ctx->hdr_buf + ctx->hdr_have, stage + off, take);
                ctx->hdr_have += take;
                off += (DWORD)take;
                if (ctx->hdr_have == 20u) {
                    WIN32_STREAM_ID_HDR hdr{};
                    memcpy(&hdr, ctx->hdr_buf, 20u);
                    ctx->cur_stream_id = hdr.dwStreamId;
                    ctx->cur_name_rem = hdr.dwStreamNameSize;
                    ctx->cur_data_rem = ((uint64_t)hdr.SizeHigh << 32) | (uint64_t)hdr.SizeLow;
                    ctx->hdr_have = 0;
                }
            }
        }
    }
    backup_ctx_release(ctx);
    free(stage);
    if (!tt_poke(bytes_written, off)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!ok) tt_set_last_error(ERROR_WRITE_FAULT);
    return ok;
}

/* ============================================================================
 * 4. Mailslots (CreateMailslotA/W, GetMailslotInfo, SetMailslotInfo)
 *    Unified implementation shared with NtCreateMailslotFile, CreateFile,
 *    ReadFile/WriteFile, NtReadFile/NtWriteFile, NtQuery/SetInformationFile.
 * ============================================================================ */

struct mailslot_iosb {
    union { NTSTATUS Status; void *Pointer; };
    ULONG_PTR Information;
};
static_assert(sizeof(mailslot_iosb) == (TT_64 ? 16 : 8), "IO_STATUS_BLOCK ABI");

using mailslot_apc_t = void (WINAPI *)(DWORD, DWORD, void *);

struct mailslot_pending {
    void *buf;
    ULONG len;
    void *iosb;
    tt_object *ev;
    tt_object *slot_obj;
    uint64_t issuer;
    bool is_win32;
    bool track_busy;
    mailslot_apc_t apc;
    tt_thread *apc_th;
    void *nt_apc;
    void *nt_apc_ctx;
};

struct mailslot_core;
struct mailslot_sync_wait {
    mailslot_core *core;
    uint64_t issuer;
    tt_object *slot_obj;
    bool cancelled;
    bool linked;
    int refs;   /* protected by core->mu */
    mailslot_sync_wait *next_retired = nullptr;
};

static constexpr uint32_t MAILSLOT_SHM_MAGIC = 0x4D534C54u; /* "MSLT" */
static constexpr off_t MAILSLOT_SD_OFF = 4096;
static constexpr off_t MAILSLOT_MSG_BASE = 0x22000; /* 4096 + TT_SD_MAX (0x20100), page-aligned */

/* Fixed-width 32<->64 cross-process shared mailslot header (page 0 of state file) */
struct alignas(8) mailslot_shm_hdr {
    uint32_t magic;
    uint32_t version;
    uint32_t seq;            /* shared futex word: bumped on write / close / cancel */
    uint32_t max_msg_size;   /* 0 = unlimited */
    uint32_t quota;
    uint32_t msg_count;
    uint32_t next_msg_size;  /* 0xFFFFFFFFu when msg_count == 0 */
    uint32_t flags;          /* bit 0: from_nt_write */
    int64_t  read_timeout;   /* NT 100ns units: -1 == MAILSLOT_WAIT_FOREVER, 0 == 0ms */
    uint64_t read_off;       /* >= MAILSLOT_MSG_BASE */
    uint64_t write_off;      /* >= MAILSLOT_MSG_BASE */
    uint32_t key_len;
    uint32_t sd_len;
    char     key_buf[512];
};
static_assert(sizeof(mailslot_shm_hdr) <= 4096, "mailslot_shm_hdr fits in 1 page");
static_assert(offsetof(mailslot_shm_hdr, read_timeout) == 32 && offsetof(mailslot_shm_hdr, write_off) == 48,
              "mailslot_shm_hdr 32<->64 layout");
static_assert(MAILSLOT_SD_OFF + (off_t)TT_SD_MAX <= MAILSLOT_MSG_BASE, "SD fits before messages");

struct mailslot_file_id {
    dev_t dev;
    ino_t ino;
    bool operator==(const mailslot_file_id &o) const { return dev == o.dev && ino == o.ino; }
};
struct mailslot_file_id_hash {
    size_t operator()(const mailslot_file_id &id) const
    {
        return (size_t)(((uint64_t)id.dev * 11400714819323198485ull) ^ (uint64_t)id.ino);
    }
};

struct mailslot_core {
    LONG refs = 1;
    mailslot_file_id id = { 0, 0 };
    std::string key;
    std::string shm_path;
    int io_fd = -1;            /* process-private OFD for byte-0 lock + pread/pwrite + mmap */
    mailslot_shm_hdr *hdr = nullptr;
    bool watcher_running = false;
    tt_completing completing;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv;
    bool cv_init = false;
    std::deque<mailslot_pending> pending_reads;
    std::vector<mailslot_sync_wait *> sync_waits;

    mailslot_core()
    {
        pthread_condattr_t attr;
        if (pthread_condattr_init(&attr) == 0) {
            pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
            cv_init = (pthread_cond_init(&cv, &attr) == 0);
            pthread_condattr_destroy(&attr);
        }
        if (!cv_init) cv_init = (pthread_cond_init(&cv, nullptr) == 0);
    }
    ~mailslot_core()
    {
        if (hdr) munmap(hdr, 4096);
        if (io_fd >= 0) close(io_fd);
        if (cv_init) pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&mu);
    }
};

struct mailslot_handle {
    mailslot_core *core;
    int srv_lock_fd = -1;      /* server OFD holding byte-1 F_RDLCK (shared across inherited server handles) */
    bool is_server;
    bool can_read = false;     /* client opened with read access (GENERIC_READ/ALL, FILE_READ_DATA, MAXIMUM_ALLOWED) */
    bool can_write = true;     /* ... with FILE_WRITE_DATA or FILE_APPEND_DATA */
    bool async_server = false;
};

static pthread_mutex_t g_mailslot_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<mailslot_file_id, mailslot_core *, mailslot_file_id_hash> g_mailslots_by_id;
static std::unordered_map<tt_object *, mailslot_handle *> g_mailslot_objs;
static uint32_t g_mailslot_count = 0;
static mailslot_sync_wait *g_mailslot_retired_sw = nullptr;

static bool mailslot_server_alive_fd(int io_fd) { return io_fd >= 0 && tt_byte_held(io_fd, 1); }

static void mailslot_file_lock(mailslot_core *c)
{
    if (c->io_fd >= 0) {
        tt_nosuspend_enter();
        tt_byte_lock_wait(c->io_fd, 0, F_WRLCK);
    }
}

static void mailslot_file_unlock(mailslot_core *c)
{
    if (c->io_fd >= 0) {
        tt_byte_lock(c->io_fd, 0, F_UNLCK);
        tt_nosuspend_leave();
    }
}

static void mailslot_wake(mailslot_core *c, bool wake_all = true)
{
    if (c->hdr) {
        __atomic_add_fetch(&c->hdr->seq, 1, __ATOMIC_RELEASE);
        syscall(SYS_futex, &c->hdr->seq, FUTEX_WAKE, wake_all ? 0x7FFFFFFF : 1, nullptr, nullptr, 0);
    }
}

static pthread_mutex_t g_mailslot_dir_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_mailslot_dir[PATH_MAX];
static uint32_t g_mailslot_dir_len = 0;

static std::string mailslot_shm_path(const std::string &key)
{
    uint32_t dlen = __atomic_load_n(&g_mailslot_dir_len, __ATOMIC_ACQUIRE);
    if (!dlen) {
        tt::SysvScopedLock lk(g_mailslot_dir_lock);
        dlen = __atomic_load_n(&g_mailslot_dir_len, __ATOMIC_RELAXED);
        if (!dlen) {
            if (!tt_shared_run_dir("titania-mailslots", g_mailslot_dir, sizeof g_mailslot_dir)) return {};
            size_t n = strlen(g_mailslot_dir);
            if (!n || n >= sizeof g_mailslot_dir) return {};
            dlen = (uint32_t)n;
            __atomic_store_n(&g_mailslot_dir_len, dlen, __ATOMIC_RELEASE);
        }
    }
    uint64_t h = tt_fnv1a_64(key.data(), key.size());
    char b[32];
    int blen = snprintf(b, sizeof b, "/%016llx", (unsigned long long)h);
    if (blen <= 0) return {};
    std::string out;
    if (!tt::try_str_reserve(out, (size_t)dlen + (size_t)blen)) return {};
    out.append(g_mailslot_dir, dlen);
    out.append(b, (size_t)blen);
    return out;
}

static NTSTATUS mailslot_errno_to_nt(int e)
{
    switch (e) {
    case ENOENT: return (NTSTATUS)0xC0000034u; /* STATUS_OBJECT_NAME_NOT_FOUND */
    case ENOTDIR: return (NTSTATUS)0xC000003Au; /* STATUS_OBJECT_PATH_NOT_FOUND */
    case EACCES: case EPERM: case EROFS: case EISDIR: case ELOOP: return (NTSTATUS)0xC0000022u; /* STATUS_ACCESS_DENIED */
    case ENOSPC: case EDQUOT: case EFBIG: return (NTSTATUS)0xC000007Fu; /* STATUS_DISK_FULL */
    case EMFILE: case ENFILE: case ENOLCK: case EAGAIN: return (NTSTATUS)0xC000009Au; /* STATUS_INSUFFICIENT_RESOURCES */
    case EIO: return (NTSTATUS)0xC0000185u; /* STATUS_IO_DEVICE_ERROR */
    case ENOMEM: case 0: return (NTSTATUS)0xC0000017u; /* STATUS_NO_MEMORY */
    default: return (NTSTATUS)0xC000009Au; /* STATUS_INSUFFICIENT_RESOURCES */
    }
}

static void mailslot_core_ref(mailslot_core *c)
{
    if (c) __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
}

static void mailslot_core_release(mailslot_core *c, bool plain = false)
{
    if (!c) return;
    LONG cur = __atomic_load_n(&c->refs, __ATOMIC_ACQUIRE);
    while (cur > 1) {
        if (__atomic_compare_exchange_n(&c->refs, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return;
    }
    bool last = false;
    if (plain) tt_mutex_lock_plain(&g_mailslot_lock);
    else pthread_mutex_lock(&g_mailslot_lock);
    if (__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        last = true;
        if (c->id.ino) {
            auto it = g_mailslots_by_id.find(c->id);
            if (it != g_mailslots_by_id.end() && it->second == c) g_mailslots_by_id.erase(it);
        }
    }
    if (plain) tt_mutex_unlock_plain(&g_mailslot_lock);
    else pthread_mutex_unlock(&g_mailslot_lock);
    if (last) delete c;
}

static void mailslot_drain_retired_sw(void);
TT_RETIRE_DRAIN_HOOK(g_mailslot_sw_drain_hook, mailslot_drain_retired_sw)

static void mailslot_repush_sw(void *p)
{
    auto *list = static_cast<mailslot_sync_wait *>(p);
    if (!list) return;
    mailslot_sync_wait *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock lk(g_mailslot_lock);
        tail->next_retired = g_mailslot_retired_sw;
        __atomic_store_n(&g_mailslot_retired_sw, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_mailslot_sw_drain_hook);
}

static void mailslot_drain_retired_sw(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_mailslot_retired_sw, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_mailslot_sw_drain_hook);
        return;
    }
    tt::UnwindUndo repush_u(nullptr, mailslot_repush_sw, /*at_end=*/true);
    mailslot_sync_wait *list = nullptr;
    {
        tt::SysvScopedLock lk(g_mailslot_lock);
        list = g_mailslot_retired_sw;
        __atomic_store_n(&g_mailslot_retired_sw, (mailslot_sync_wait *)nullptr, __ATOMIC_RELEASE);
        repush_u.held(list);
    }
    while (list) {
        mailslot_sync_wait *cur = list;
        if (mailslot_core *drop = cur->core) {
            cur->core = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            mailslot_core_release(drop);
        }
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush_u.held(list);
        }
        delete cur;
    }
    repush_u.end();
}

static int64_t ms_to_nt_timeout(DWORD ms)
{
    if (ms == 0xFFFFFFFFu /* MAILSLOT_WAIT_FOREVER */) return -1;
    if (ms == 0) return 0;
    return -(int64_t)ms * 10000LL;
}

static DWORD nt_timeout_to_ms(int64_t to)
{
    if (to == -1) return 0xFFFFFFFFu;
    if (to == 0) return 0;
    uint64_t mag = (to < 0) ? (uint64_t)(-(to + 1)) + 1ull : (uint64_t)to;
    uint64_t ms = mag / 10000ull;
    return (ms >= 0xFFFFFFFFull) ? 0xFFFFFFFEu : (DWORD)ms;
}

static bool mailslot_extract_key(const std::string &raw, bool allow_nt, std::string &out)
{
    std::string low = tt_name_fold(raw.data(), raw.size());
    for (char &c : low) if (c == '/') c = '\\';
    const char *prefixes_win[] = { "\\\\.\\mailslot\\", "\\\\?\\mailslot\\" };
    const char *prefixes_nt[] = { "\\??\\mailslot\\", "\\device\\mailslot\\", "\\dosdevices\\mailslot\\" };
    for (const char *p : prefixes_win) {
        size_t n = strlen(p);
        if (low.compare(0, n, p) == 0 && low.size() > n) { out = low.substr(n); return true; }
    }
    if (allow_nt) {
        for (const char *p : prefixes_nt) {
            size_t n = strlen(p);
            if (low.compare(0, n, p) == 0 && low.size() > n) { out = low.substr(n); return true; }
        }
    }
    return false;
}

static mailslot_handle *mailslot_lookup(tt_object *o, mailslot_core **core_out)
{
    if (!o || !__atomic_load_n(&g_mailslot_count, __ATOMIC_ACQUIRE)) return nullptr;
    tt::SysvScopedLock lk(g_mailslot_lock);
    auto it = g_mailslot_objs.find(o);
    if (it == g_mailslot_objs.end()) return nullptr;
    if (core_out) { *core_out = it->second->core; mailslot_core_ref(*core_out); }
    return it->second;
}

struct mailslot_nt_apc { void (WINAPI *fn)(void *, void *, ULONG); void *ctx, *iosb; };
static WINAPI void mailslot_nt_apc_thunk(ULONG_PTR p)
{
    mailslot_nt_apc a = *(mailslot_nt_apc *)p;
    free((void *)p);
    a.fn(a.ctx, a.iosb, 0);
}

static void mailslot_complete_pending(mailslot_pending &pr, NTSTATUS st, ULONG_PTR info)
{
    if (pr.is_win32) {
        if (pr.apc) tt_complete_io_apc(pr.apc_th, pr.apc, pr.iosb, (DWORD)st, (DWORD)info);
        else tt_overlapped_complete(pr.slot_obj, pr.iosb, (DWORD)st, (DWORD)info, false);
        if (pr.track_busy && pr.slot_obj) {
            tt_obj_lock(pr.slot_obj);
            if (__atomic_sub_fetch(&pr.slot_obj->nt_busy, 1, __ATOMIC_ACQ_REL) == 0)
                tt_obj_wake_locked(pr.slot_obj);
            tt_obj_unlock(pr.slot_obj);
        }
        if (pr.slot_obj) tt_object_release(pr.slot_obj);
        return;
    }
    /* Snapshot port & hold APC before iosb/event become visible so IOCP/APC ordering matches tt_nt_req_complete. */
    tt_object *port = nullptr;
    ULONG_PTR key = 0;
    if (pr.slot_obj && !pr.nt_apc && pr.nt_apc_ctx)
        tt_iocp_load_binding(pr.slot_obj, &port, &key);
    struct tt_apc *a = (pr.nt_apc && pr.apc_th)
        ? tt_apc_hold(pr.apc_th, mailslot_nt_apc_thunk,
                      mailslot_nt_apc{ (void (WINAPI *)(void *, void *, ULONG))pr.nt_apc, pr.nt_apc_ctx, pr.iosb })
        : nullptr;
    tt_iocp_announce(port);
    if (pr.iosb) {
        tt_ov_store(pr.iosb, (DWORD)st, info);
        tt_ov_wake_if_needed(pr.iosb);
    }
    if (pr.slot_obj && pr.track_busy) {
        tt_obj_lock(pr.slot_obj);
        if (__atomic_sub_fetch(&pr.slot_obj->nt_busy, 1, __ATOMIC_ACQ_REL) == 0)
            tt_obj_wake_locked(pr.slot_obj);
        tt_obj_unlock(pr.slot_obj);
    }
    if (pr.ev) { tt_event_set(pr.ev); tt_object_release(pr.ev); }
    if (pr.nt_apc && pr.apc_th) tt_apc_let_go(pr.apc_th, a);
    else if (port) tt_iocp_post_announced(port, key, pr.nt_apc_ctx, (DWORD)st, info);
    if (pr.slot_obj) tt_object_release(pr.slot_obj);
}

static void mailslot_ftruncate(int fd, off_t len)
{
    int r;
    do { r = ftruncate(fd, len); } while (r < 0 && errno == EINTR);
}

struct mailslot_buf {
    std::unique_ptr<BYTE[]> p;
    size_t n = 0;
    bool resize(size_t k) {
        p.reset();
        n = 0;
        if (!k) return true;
        p.reset(new (std::nothrow) BYTE[k]);
        if (!p) return false;
        n = k;
        return true;
    }
    BYTE *data() { return p.get(); }
    const BYTE *data() const { return p.get(); }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
};

/* Pop front message from shared file; caller holds c->mu AND mailslot_file_lock(c).
 * Returns false if queue is empty; true if popped (*st_out==0) or error (*st_out!=0, msg kept on BUFFER_TOO_SMALL/NO_MEMORY). */
static bool mailslot_pop_msg_locked(mailslot_core *c, ULONG max_len, mailslot_buf &out, NTSTATUS *st_out)
{
    if (!c->hdr || c->hdr->msg_count == 0) return false;
    uint32_t mlen = c->hdr->next_msg_size;
    if (mlen > max_len) { *st_out = (NTSTATUS)0xC0000023; /* STATUS_BUFFER_TOO_SMALL */ return true; }
    if (!out.resize(mlen)) { *st_out = (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */ return true; }
    if (mlen > 0 && !tt_pread_all(c->io_fd, out.data(), mlen, c->hdr->read_off + 4u)) {
        *st_out = (NTSTATUS)0xC00000E9; /* STATUS_UNEXPECTED_IO_ERROR */
        return true;
    }
    c->hdr->read_off += 4u + (uint64_t)mlen;
    c->hdr->msg_count--;
    if (c->hdr->msg_count == 0) {
        c->hdr->read_off = c->hdr->write_off = (uint64_t)MAILSLOT_MSG_BASE;
        c->hdr->next_msg_size = 0xFFFFFFFFu;
        mailslot_ftruncate(c->io_fd, MAILSLOT_MSG_BASE);
    } else {
        /* Compact steady-state queues when dead prefix >= 1 MiB and >= live tail (non-overlapping copy) */
        const uint64_t base = (uint64_t)MAILSLOT_MSG_BASE;
        const uint64_t dead = c->hdr->read_off > base ? c->hdr->read_off - base : 0;
        const uint64_t rem = c->hdr->write_off >= c->hdr->read_off ? c->hdr->write_off - c->hdr->read_off : 0;
        if (dead >= (1u << 20) && dead >= rem) {
            BYTE tmp[2048];
            uint64_t moved = 0;
            bool ok = true;
            while (moved < rem) {
                size_t chunk = (size_t)std::min<uint64_t>(rem - moved, sizeof tmp);
                if (!tt_pread_all(c->io_fd, tmp, chunk, c->hdr->read_off + moved) ||
                    !tt_pwrite_all(c->io_fd, tmp, chunk, base + moved)) { ok = false; break; }
                moved += chunk;
            }
            if (ok && rem <= (uint64_t)std::numeric_limits<off_t>::max() - base) {
                c->hdr->read_off = base;
                c->hdr->write_off = base + rem;
                mailslot_ftruncate(c->io_fd, (off_t)(base + rem));
            }
        }
        uint32_t nxt = 0;
        if (tt_pread_all(c->io_fd, &nxt, 4, c->hdr->read_off)) c->hdr->next_msg_size = nxt;
    }
    *st_out = 0;
    return true;
}

static bool mailslot_push_msg_locked(mailslot_core *c, const void *buf, uint32_t len)
{
    if (!c->hdr || c->io_fd < 0) return false;
    uint64_t off = c->hdr->write_off;
    if (!tt_pwrite_all(c->io_fd, &len, 4, off)) return false;
    if (len > 0 && !tt_pwrite_all(c->io_fd, buf, len, off + 4u)) return false;
    if (c->hdr->msg_count == 0) c->hdr->next_msg_size = len;
    c->hdr->write_off += 4u + (uint64_t)len;
    c->hdr->msg_count++;
    mailslot_wake(c, false);
    return true;
}

/* Detached watcher delivering cross-process writes to queued async pending_reads (started only when pending_reads non-empty) */
static void *mailslot_async_watcher(void *arg)
{
    tt_own_thread own;
    auto *c = (mailslot_core *)arg;
    for (;;) {
        struct done_read { mailslot_pending pr; mailslot_buf data; NTSTATUS st; };
        std::vector<done_read> batch;
        done_read one{};
        bool has_one = false;
        uint32_t seen_seq = 0;
        bool stop = false;
        pthread_mutex_lock(&c->mu);
        mailslot_file_lock(c);
        if (c->pending_reads.empty()) {
            c->watcher_running = false;
            stop = true;
            if (c->hdr && c->hdr->msg_count > 0) mailslot_wake(c, false);   /* relay single-msg wake to sync/peer readers */
        } else if (!c->hdr || !mailslot_server_alive_fd(c->io_fd)) {
            while (!c->pending_reads.empty()) {
                if (!tt::try_vec_grow(batch, batch.size() + 1)) {
                    if (batch.empty() && !has_one) {
                        one = { c->pending_reads.front(), {}, (NTSTATUS)0xC0000120 };
                        c->pending_reads.pop_front();
                        has_one = true;
                    }
                    break;
                }
                batch.push_back({ c->pending_reads.front(), {}, (NTSTATUS)0xC0000120 });
                c->pending_reads.pop_front();
            }
            if (c->pending_reads.empty()) {
                c->watcher_running = false;
                stop = true;
            }
        } else {
            while (!c->pending_reads.empty() && c->hdr->msg_count > 0) {
                bool use_one = false;
                if (!tt::try_vec_grow(batch, batch.size() + 1)) {
                    if (!batch.empty() || has_one) break;
                    use_one = true;
                }
                mailslot_pending pr = c->pending_reads.front();
                c->pending_reads.pop_front();
                mailslot_buf payload;
                NTSTATUS st = 0;
                if (mailslot_pop_msg_locked(c, pr.len, payload, &st)) {
                    if (use_one) { one = { pr, std::move(payload), st }; has_one = true; break; }
                    batch.push_back({ pr, std::move(payload), st });
                }
            }
            if (batch.empty() && !has_one) {
                if (c->pending_reads.empty()) {
                    c->watcher_running = false;
                    stop = true;
                    if (c->hdr->msg_count > 0) mailslot_wake(c, false);
                } else {
                    seen_seq = __atomic_load_n(&c->hdr->seq, __ATOMIC_ACQUIRE);
                }
            }
        }
        bool has_work = !batch.empty() || has_one;
        if (has_work) c->completing.begin();
        mailslot_file_unlock(c);
        pthread_mutex_unlock(&c->mu);

        if (has_work) {
            auto complete_one = [](done_read &dr) {
                NTSTATUS pst = dr.st;
                ULONG_PTR pinfo = (pst == 0) ? dr.data.size() : 0;
                if (pst == 0 && !dr.data.empty() && (!dr.pr.buf || !tt_poke_copy(dr.pr.buf, dr.data.data(), dr.data.size()))) {
                    pst = (NTSTATUS)0xC0000005; /* STATUS_ACCESS_VIOLATION */
                    pinfo = 0;
                }
                mailslot_complete_pending(dr.pr, pst, pinfo);
            };
            if (has_one) complete_one(one);
            for (auto &dr : batch) complete_one(dr);
            pthread_mutex_lock(&c->mu);
            c->completing.end(&c->cv);
            pthread_mutex_unlock(&c->mu);
            if (stop) break;
            continue;
        }
        if (stop) break;
        syscall(SYS_futex, &c->hdr->seq, FUTEX_WAIT_BITSET, seen_seq, nullptr, nullptr, FUTEX_BITSET_MATCH_ANY);
    }
    mailslot_core_release(c);
    return nullptr;
}

static int8_t g_mailslot_fail_watcher = -1;
static WINAPI __attribute__((noinline, cold)) int8_t mailslot_fail_watcher_init_slow()
{
    const char *h = getenv("TITANIA_TEST_HOOKS"), *f = getenv("TITANIA_TEST_MAILSLOT_WATCHER_FAIL");
    int8_t v = (h && h[0] == '1' && f && f[0] == '1') ? 1 : 0;
    __atomic_store_n(&g_mailslot_fail_watcher, v, __ATOMIC_RELAXED);
    return v;
}
static bool mailslot_ensure_watcher_locked(mailslot_core *c)
{
    if (c->watcher_running) return true;
    if (!c->hdr) return false;
    int8_t fw = __atomic_load_n(&g_mailslot_fail_watcher, __ATOMIC_RELAXED);
    if (__builtin_expect(fw < 0, 0)) fw = mailslot_fail_watcher_init_slow();
    if (__builtin_expect(fw != 0, 0)) return false;
    mailslot_core_ref(c);
    pthread_t t;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 256 << 10);
    int rc = pthread_create(&t, &a, mailslot_async_watcher, c);
    pthread_attr_destroy(&a);
    if (rc == 0) {
        c->watcher_running = true;
        return true;
    }
    mailslot_core_release(c);
    return false;
}

static mailslot_core *mailslot_attach_core(int io_fd, mailslot_shm_hdr *hdr, const mailslot_file_id &id,
                                           const std::string &key, const std::string &shm_path)
{
    tt::SysvScopedLock lk(g_mailslot_lock);
    auto it = g_mailslots_by_id.find(id);
    if (it != g_mailslots_by_id.end()) {
        mailslot_core *existing = it->second;
        mailslot_core_ref(existing);
        munmap(hdr, 4096);
        close(io_fd);
        return existing;
    }
    constexpr size_t ms_probe = sizeof(mailslot_core) +
        (sizeof(mailslot_pending) > 512u ? sizeof(mailslot_pending) : 512u) + 32u * sizeof(void *);
    auto *c = tt::try_alloc_probe(ms_probe) ? new (std::nothrow) mailslot_core() : nullptr;
    if (!c) { munmap(hdr, 4096); close(io_fd); return nullptr; }
    if (!tt::try_str_reserve(c->key, key.size()) ||
        !tt::try_str_reserve(c->shm_path, shm_path.size())) {
        delete c;
        munmap(hdr, 4096);
        close(io_fd);
        return nullptr;
    }
    c->key.assign(key);
    c->shm_path.assign(shm_path);
    if (!tt::try_hash_insert_probe(g_mailslots_by_id)) {
        delete c;
        munmap(hdr, 4096);
        close(io_fd);
        return nullptr;
    }
    c->id = id;
    c->io_fd = io_fd;
    c->hdr = hdr;
    g_mailslots_by_id.emplace(id, c);
    return c;
}

} // namespace

bool tt_mailslot_any(void)
{
    return __atomic_load_n(&g_mailslot_count, __ATOMIC_ACQUIRE) != 0;
}

/* Ends matching pending reads in zero-alloc stack batches and returns when no read of the mailslot is being completed any more.
 * Called with c->mu held, gives it up. The own reads count before anything waits (bug: a second CancelIoEx or CloseHandle, which
 * found them gone from the list, returned before they were complete), and end before the wait, so two callers never wait for each other. */
template <class Pred>
static bool mailslot_drain_cancelled_locked(mailslot_core *c, Pred &&match, bool wake_extra)
{
    mailslot_pending batch[16];
    bool any_async = false, began = false, woke = false;
    for (;;) {
        size_t n = 0;
        for (auto it = c->pending_reads.begin(); it != c->pending_reads.end() && n < 16; ) {
            if (match(*it)) {
                batch[n++] = *it;
                it = c->pending_reads.erase(it);
            } else {
                ++it;
            }
        }
        if (!woke && (wake_extra || n > 0)) { mailslot_wake(c); woke = true; }
        if (n == 0) break;
        any_async = true;
        if (!began) { c->completing.begin(); began = true; }
        pthread_mutex_unlock(&c->mu);
        for (size_t i = 0; i < n; i++)
            mailslot_complete_pending(batch[i], (NTSTATUS)0xC0000120 /* STATUS_CANCELLED */, 0);
        pthread_mutex_lock(&c->mu);
    }
    if (began) c->completing.end(&c->cv);
    c->completing.wait(&c->cv, &c->mu);
    pthread_mutex_unlock(&c->mu);
    return any_async;
}

bool tt_mailslot_cancel(tt_object *o, void *ov, tt_thread *only)
{
    mailslot_core *c = nullptr;
    mailslot_handle *mh = mailslot_lookup(o, &c);
    if (!mh) return false;
    if (!mh->is_server) { mailslot_core_release(c); return false; }
    bool any = false;
    pthread_mutex_lock(&c->mu);
    if (!ov) {
        for (mailslot_sync_wait *sw : c->sync_waits) {
            if (!sw->cancelled && (!only || sw->issuer == only->serial)) {
                sw->cancelled = true;
                any = true;
            }
        }
    }
    bool any_async = mailslot_drain_cancelled_locked(c, [&](const mailslot_pending &pr) {
        return (!ov || pr.iosb == ov) && (!only || pr.issuer == only->serial);
    }, any);
    mailslot_core_release(c);
    return any || any_async;
}

static void mailslot_close_server_handle(tt_object *o, mailslot_handle *mh, mailslot_core *c)
{
    pthread_mutex_lock(&c->mu);
    mailslot_file_lock(c);
    if (mh->srv_lock_fd >= 0) {
        close(mh->srv_lock_fd);
        mh->srv_lock_fd = -1;
    }
    bool alive = mailslot_server_alive_fd(c->io_fd);
    if (!alive && c->io_fd >= 0 && !c->shm_path.empty()) {
        struct stat fst = {}, pst = {};
        if (fstat(c->io_fd, &fst) == 0 && stat(c->shm_path.c_str(), &pst) == 0 &&
            fst.st_dev == pst.st_dev && fst.st_ino == pst.st_ino)
            unlink(c->shm_path.c_str());
    }
    mailslot_file_unlock(c);
    for (mailslot_sync_wait *sw : c->sync_waits)
        if (!alive || sw->slot_obj == o) sw->cancelled = true;
    (void)mailslot_drain_cancelled_locked(c, [&](const mailslot_pending &pr) {
        return !alive || pr.slot_obj == o;
    }, true);
}

void tt_mailslot_last_close(tt_object *o)
{
    if (!o || !__atomic_load_n(&g_mailslot_count, __ATOMIC_ACQUIRE)) return;
    mailslot_core *c = nullptr;
    mailslot_handle *mh = nullptr;
    {
        tt::SysvScopedLock lk(g_mailslot_lock);
        auto it = g_mailslot_objs.find(o);
        if (it == g_mailslot_objs.end()) return;
        mh = it->second;
        c = mh->core;
        if (c) mailslot_core_ref(c);
    }
    if (mh->is_server && c) mailslot_close_server_handle(o, mh, c);
    mailslot_core_release(c);
}

bool tt_mailslot_cancel_sync(uint64_t serial)
{
    if (!serial || !__atomic_load_n(&g_mailslot_count, __ATOMIC_ACQUIRE)) return false;
    bool any = false;
    uintptr_t after = 0;
    for (;;) {
        uintptr_t keys[32];
        mailslot_core *batch[32];
        size_t bn = 0;
        {
            tt::SysvScopedLock lk(g_mailslot_lock);
            for (const auto &kv : g_mailslot_objs) {
                if (!kv.second || !kv.second->is_server || !kv.second->core) continue;
                uintptr_t k = (uintptr_t)kv.first;
                if (k <= after) continue;
                if (bn == 32 && k >= keys[31]) continue;
                size_t pos = bn < 32 ? bn++ : 31;
                while (pos > 0 && keys[pos - 1] > k) {
                    keys[pos] = keys[pos - 1];
                    batch[pos] = batch[pos - 1];
                    pos--;
                }
                keys[pos] = k;
                batch[pos] = kv.second->core;
            }
            for (size_t i = 0; i < bn; i++) mailslot_core_ref(batch[i]);
        }
        if (!bn) break;
        after = keys[bn - 1];
        for (size_t i = 0; i < bn; i++) {
            mailslot_core *c = batch[i];
            pthread_mutex_lock(&c->mu);
            bool hit = false;
            for (mailslot_sync_wait *sw : c->sync_waits) {
                if (sw->issuer == serial && !sw->cancelled) { sw->cancelled = true; hit = true; }
            }
            if (hit) { mailslot_wake(c); any = true; }
            pthread_mutex_unlock(&c->mu);
            mailslot_core_release(c);
        }
    }
    return any;
}

void tt_mailslot_thread_gone(tt_thread *t)
{
    if (!t || !t->serial) return;
    if (!__atomic_load_n(&g_mailslot_count, __ATOMIC_ACQUIRE)) {
        mailslot_drain_retired_sw();
        return;
    }
    uint64_t serial = t->serial;
    uintptr_t after = 0;
    for (;;) {
        uintptr_t keys[32];
        mailslot_core *batch[32];
        size_t bn = 0;
        {
            tt::SysvScopedLock lk(g_mailslot_lock);
            for (const auto &kv : g_mailslot_objs) {
                if (!kv.second || !kv.second->is_server || !kv.second->core) continue;
                uintptr_t k = (uintptr_t)kv.first;
                if (k <= after) continue;
                if (bn == 32 && k >= keys[31]) continue;
                size_t pos = bn < 32 ? bn++ : 31;
                while (pos > 0 && keys[pos - 1] > k) {
                    keys[pos] = keys[pos - 1];
                    batch[pos] = batch[pos - 1];
                    pos--;
                }
                keys[pos] = k;
                batch[pos] = kv.second->core;
            }
            for (size_t i = 0; i < bn; i++) mailslot_core_ref(batch[i]);
        }
        if (!bn) break;
        after = keys[bn - 1];
        for (size_t bi = 0; bi < bn; bi++) {
            mailslot_core *c = batch[bi];
            mailslot_sync_wait *sw_drops = nullptr;
            pthread_mutex_lock(&c->mu);
            for (size_t i = 0; i < c->sync_waits.size(); ) {
                mailslot_sync_wait *sw = c->sync_waits[i];
                if (sw->issuer == serial) {
                    sw->cancelled = true;
                    sw->linked = false;
                    c->sync_waits[i] = c->sync_waits.back();
                    c->sync_waits.pop_back();
                    if (--sw->refs == 0) {
                        sw->next_retired = sw_drops;
                        sw_drops = sw;
                    }
                } else {
                    i++;
                }
            }
            (void)mailslot_drain_cancelled_locked(c, [&](const mailslot_pending &pr) {
                return pr.issuer == serial;
            }, false);
            while (sw_drops) {
                mailslot_sync_wait *cur = sw_drops;
                sw_drops = cur->next_retired;
                mailslot_core *dc = cur->core;
                delete cur;
                if (dc) mailslot_core_release(dc);
            }
            mailslot_core_release(c);
        }
    }
    mailslot_drain_retired_sw();
}

void tt_mailslot_destroy_obj(tt_object *o)
{
    if (!o || !__atomic_load_n(&g_mailslot_count, __ATOMIC_ACQUIRE)) return;
    mailslot_handle *mh = nullptr;
    {
        tt::SysvScopedLock lk(g_mailslot_lock);
        auto it = g_mailslot_objs.find(o);
        if (it == g_mailslot_objs.end()) return;
        mh = it->second;
        g_mailslot_objs.erase(it);
        __atomic_sub_fetch(&g_mailslot_count, 1, __ATOMIC_RELEASE);
    }
    if (mh->is_server && mh->core) mailslot_close_server_handle(o, mh, mh->core);
    if (mh->srv_lock_fd >= 0) close(mh->srv_lock_fd);
    mailslot_core_release(mh->core);
    delete mh;
    mailslot_drain_retired_sw();
}

bool tt_mailslot_export(tt_object *o, int *fd_out, std::string *path_out, uint32_t *flags_out)
{
    if (!o || !fd_out || !path_out || !flags_out) return false;
    mailslot_core *c = nullptr;
    mailslot_handle *mh = mailslot_lookup(o, &c);
    if (!mh || !c) return false;
    int dup_fd = -1;
    uint32_t f = 0;
    pthread_mutex_lock(&c->mu);
    int src = mh->is_server ? mh->srv_lock_fd : c->io_fd;
    if (src >= 0 && c->hdr) {
        dup_fd = fcntl(src, F_DUPFD_CLOEXEC, 3);
        if (mh->is_server) f |= 64u;
        if (mh->can_read) f |= 128u;
        if (mh->can_write) f |= 256u;
        if (mh->async_server) f |= 512u;
    }
    pthread_mutex_unlock(&c->mu);
    if (dup_fd < 0) { mailslot_core_release(c); return false; }
    *fd_out = dup_fd;
    *path_out = c->shm_path;
    *flags_out = f;
    mailslot_core_release(c);
    return true;
}

tt_object *tt_mailslot_import(int fd, const char *path, uint32_t flags, DWORD access)
{
    if (fd < 0) return nullptr;
    struct stat fst = {};
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_size < 4096) { close(fd); return nullptr; }
    bool is_srv = (flags & 64u) != 0;
    bool can_read = (flags & 128u) != 0 && (!access || (access & 1u /* FILE_READ_DATA */) != 0);
    bool can_write = (flags & 256u) != 0 && (!access || (access & 6u /* FILE_WRITE_DATA|FILE_APPEND_DATA */) != 0);
    bool async_srv = (flags & 512u) != 0;
    std::string spath = path ? path : "";

    /* Open a process-private OFD for byte-0 mutual exclusion (inherited fd shares parent's OFD!) */
    int io_fd = -1;
    if (!spath.empty()) {
        int cand;
        do { cand = open(spath.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW); } while (cand < 0 && errno == EINTR);
        struct stat pst = {};
        if (cand >= 0 && fstat(cand, &pst) == 0 && pst.st_dev == fst.st_dev && pst.st_ino == fst.st_ino)
            io_fd = cand;
        else if (cand >= 0) close(cand);
    }
    if (io_fd < 0) {
        char pbuf[64];
        snprintf(pbuf, sizeof pbuf, "/proc/self/fd/%d", fd);
        int cand;
        do { cand = open(pbuf, O_RDWR | O_CLOEXEC); } while (cand < 0 && errno == EINTR);
        if (cand >= 0) io_fd = cand;
    }
    if (io_fd < 0) io_fd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    if (io_fd < 0) { close(fd); return nullptr; }

    void *m = tt::mmap_unflocked(io_fd, 4096, PROT_READ | PROT_WRITE);
    if (m == MAP_FAILED) { close(io_fd); close(fd); return nullptr; }
    auto *hdr = (mailslot_shm_hdr *)m;
    if (hdr->magic != MAILSLOT_SHM_MAGIC) { munmap(m, 4096); close(io_fd); close(fd); return nullptr; }
    size_t klen = hdr->key_len <= sizeof(hdr->key_buf) ? hdr->key_len : sizeof(hdr->key_buf);
    std::string key(hdr->key_buf, klen);

    mailslot_file_id id = { fst.st_dev, fst.st_ino };
    mailslot_core *c = mailslot_attach_core(io_fd, hdr, id, key, spath);
    if (!c) { close(fd); return nullptr; }

    tt_object *o = tt_object_new(TT_OBJ_FILE);
    auto *mh = new (std::nothrow) mailslot_handle{ c, is_srv ? fd : -1, is_srv, can_read, can_write, async_srv };
    if (!o || !mh) {
        delete mh;
        if (o) tt_object_release(o);
        close(fd);
        mailslot_core_release(c);
        return nullptr;
    }
    if (!is_srv) close(fd);
    o->u.file.fd = -1;
    o->u.file.overlapped = (flags & 1u) != 0;
    o->u.file.access = access;
    {
        tt::SysvScopedLock lk(g_mailslot_lock);
        if (g_mailslot_objs.find(o) == g_mailslot_objs.end() &&
            !tt::try_hash_insert_probe(g_mailslot_objs)) {
            lk.unlock();
            if (is_srv && mh->srv_lock_fd >= 0) close(mh->srv_lock_fd);
            delete mh;
            mailslot_core_release(c);
            tt_object_release(o);
            return nullptr;
        }
        g_mailslot_objs[o] = mh;
        __atomic_add_fetch(&g_mailslot_count, 1, __ATOMIC_RELEASE);
    }
    return o;
}

namespace {

static HANDLE create_mailslot_common(const std::string &key, DWORD max_msg_size, DWORD quota, int64_t read_timeout,
                                     bool async_server, bool from_nt_write, const void *sd, DWORD access, ULONG oa_attrs,
                                     NTSTATUS *nt_err, tt_object **out_obj = nullptr)
{
    std::vector<BYTE> own_sd;
    if (NTSTATUS st = tt_sd_for_new(sd, TT_OBJ_FILE, 0, &own_sd)) {
        if (nt_err) *nt_err = st;
        else tt_set_last_nt_error(st);
        return INVALID_HANDLE_VALUE;
    }
    errno = 0;
    std::string shm_path = mailslot_shm_path(key);
    if (shm_path.empty()) {
        int e = errno ? errno : EACCES;
        if (nt_err) *nt_err = mailslot_errno_to_nt(e);
        else tt_set_last_error(tt_errno_to_win(e));
        return INVALID_HANDLE_VALUE;
    }

    int io_fd = -1, srv_lock_fd = -1;
    mailslot_shm_hdr *hdr = nullptr;
    mailslot_file_id id = { 0, 0 };
    bool dup = false;
    bool ok_init = false;
    int init_errno = 0;
    for (int tries = 0; tries < 16; tries++) {
        do { io_fd = open(shm_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600); }
        while (io_fd < 0 && errno == EINTR);
        if (io_fd < 0) { init_errno = errno; break; }
        tt_nosuspend_enter();
        if (!tt_byte_lock_wait(io_fd, 0, F_WRLCK)) {
            init_errno = errno;
            tt_nosuspend_leave();
            close(io_fd); io_fd = -1;
            break;
        }
        struct stat fst = {}, pst = {};
        if (fstat(io_fd, &fst) != 0 || stat(shm_path.c_str(), &pst) != 0 ||
            fst.st_dev != pst.st_dev || fst.st_ino != pst.st_ino) {
            tt_byte_lock(io_fd, 0, F_UNLCK);
            tt_nosuspend_leave();
            close(io_fd); io_fd = -1;
            continue;
        }
        if (mailslot_server_alive_fd(io_fd)) {
            tt_byte_lock(io_fd, 0, F_UNLCK);
            tt_nosuspend_leave();
            close(io_fd); io_fd = -1;
            dup = true;
            break;
        }
        if (fst.st_size > 0) {
            /* Stale file left by a crashed server: unlink so old clients keep getting EOF on the old inode */
            unlink(shm_path.c_str());
            tt_byte_lock(io_fd, 0, F_UNLCK);
            tt_nosuspend_leave();
            close(io_fd); io_fd = -1;
            continue;
        }
        if (!tt_fd_fill(io_fd, 4096)) {
            init_errno = errno ? errno : ENOSPC;
            unlink(shm_path.c_str());
            tt_byte_lock(io_fd, 0, F_UNLCK);
            tt_nosuspend_leave();
            close(io_fd); io_fd = -1;
            break;
        }
        if (!own_sd.empty() && !tt_pwrite_all(io_fd, own_sd.data(), own_sd.size(), MAILSLOT_SD_OFF)) {
            init_errno = errno ? errno : EIO;
            unlink(shm_path.c_str());
            tt_byte_lock(io_fd, 0, F_UNLCK);
            tt_nosuspend_leave();
            close(io_fd); io_fd = -1;
            break;
        }
        void *m = tt::mmap_unflocked(io_fd, 4096, PROT_READ | PROT_WRITE);
        if (m == MAP_FAILED) {
            init_errno = errno ? errno : ENOMEM;
            unlink(shm_path.c_str());
            tt_byte_lock(io_fd, 0, F_UNLCK);
            tt_nosuspend_leave();
            close(io_fd); io_fd = -1;
            break;
        }
        hdr = (mailslot_shm_hdr *)m;
        memset(hdr, 0, sizeof(*hdr));
        hdr->magic = MAILSLOT_SHM_MAGIC;
        hdr->version = 1;
        hdr->seq = 0;
        hdr->max_msg_size = max_msg_size;
        hdr->quota = quota;
        hdr->msg_count = 0;
        hdr->next_msg_size = 0xFFFFFFFFu;
        hdr->flags = from_nt_write ? 1u : 0u;
        hdr->read_timeout = read_timeout;
        hdr->read_off = (uint64_t)MAILSLOT_MSG_BASE;
        hdr->write_off = (uint64_t)MAILSLOT_MSG_BASE;
        size_t klen = std::min(key.size(), sizeof(hdr->key_buf));
        hdr->key_len = (uint32_t)klen;
        if (klen) memcpy(hdr->key_buf, key.data(), klen);
        hdr->sd_len = (uint32_t)own_sd.size();

        errno = 0;
        do { srv_lock_fd = open(shm_path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW); }
        while (srv_lock_fd < 0 && errno == EINTR);
        struct stat sst = {};
        if (srv_lock_fd < 0 || fstat(srv_lock_fd, &sst) != 0 ||
            sst.st_dev != fst.st_dev || sst.st_ino != fst.st_ino ||
            !tt_byte_lock(srv_lock_fd, 1, F_RDLCK)) {
            init_errno = errno;
            if (srv_lock_fd >= 0) { close(srv_lock_fd); srv_lock_fd = -1; }
            munmap(hdr, 4096); hdr = nullptr;
            unlink(shm_path.c_str());
            tt_byte_lock(io_fd, 0, F_UNLCK);
            tt_nosuspend_leave();
            close(io_fd); io_fd = -1;
            break;
        }
        id = { fst.st_dev, fst.st_ino };
        tt_byte_lock(io_fd, 0, F_UNLCK);
        tt_nosuspend_leave();
        ok_init = true;
        break;
    }

    if (dup) {
        if (nt_err) *nt_err = (NTSTATUS)0xC0000035; /* STATUS_OBJECT_NAME_COLLISION */
        else tt_set_last_error(ERROR_ALREADY_EXISTS);
        return INVALID_HANDLE_VALUE;
    }
    if (!ok_init) {
        if (nt_err) *nt_err = mailslot_errno_to_nt(init_errno);
        else tt_set_last_error(init_errno ? tt_errno_to_win(init_errno) : ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }

    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) {
        close(srv_lock_fd);
        munmap(hdr, 4096);
        close(io_fd);
        unlink(shm_path.c_str());
        if (nt_err) *nt_err = (NTSTATUS)0xC0000017;
        else tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    mailslot_core *c = mailslot_attach_core(io_fd, hdr, id, key, shm_path);
    if (!c) {
        /* mailslot_attach_core already unmapped hdr and closed io_fd on failure */
        close(srv_lock_fd);
        unlink(shm_path.c_str());
        tt_object_release(o);
        if (nt_err) *nt_err = (NTSTATUS)0xC0000017;
        else tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    mailslot_handle *mh = new (std::nothrow) mailslot_handle{ c, srv_lock_fd, true, true, false, async_server };
    if (!mh) {
        close(srv_lock_fd);
        unlink(shm_path.c_str());
        mailslot_core_release(c);
        tt_object_release(o);
        if (nt_err) *nt_err = (NTSTATUS)0xC0000017;
        else tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    o->u.file.fd = -1;
    o->u.file.overlapped = async_server;
    DWORD mapped = access ? tt_file_access(access) : 0x00120089u /* FILE_GENERIC_READ */;
    o->u.file.access = mapped;
    {
        tt::SysvScopedLock lk(g_mailslot_lock);
        if (g_mailslot_objs.find(o) == g_mailslot_objs.end() &&
            !tt::try_hash_insert_probe(g_mailslot_objs)) {
            lk.unlock();
            delete mh;
            close(srv_lock_fd);
            unlink(shm_path.c_str());
            mailslot_core_release(c);
            tt_object_release(o);
            if (nt_err) *nt_err = (NTSTATUS)0xC0000017;
            else tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return INVALID_HANDLE_VALUE;
        }
        g_mailslot_objs[o] = mh;
        __atomic_add_fetch(&g_mailslot_count, 1, __ATOMIC_RELEASE);
    }
    if (out_obj) tt_object_try_ref(o);
    HANDLE h = ::tt_handle_alloc_flags_access(o, (oa_attrs & 2u /* OBJ_INHERIT */) ? 1u : 0u, mapped | 0x00800000u);
    if (!h) {
        if (out_obj) tt_object_release(o);
        tt_object_release(o);
        if (nt_err) *nt_err = (NTSTATUS)0xC0000017;
        else tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    if (out_obj) *out_obj = o;
    return h;
}

} // namespace

NTSTATUS tt_mailslot_create_nt(HANDLE *out, ULONG access, const std::u16string &name, ULONG oa_attrs, const void *sd,
                               void *iosb_ptr, ULONG options, ULONG quota, ULONG max_msg_size, int64_t timeout)
{
    std::string key;
    if (!mailslot_extract_key(tt_u16_to_utf8(name), true, key))
        return (NTSTATUS)0xC0000033; /* STATUS_OBJECT_NAME_INVALID */
    bool async_server = (options & 0x30u /* FILE_SYNCHRONOUS_IO_ALERT | NONALERT */) == 0;
    bool from_nt_write = (access & (0x40000000u /* GENERIC_WRITE */ | 0x10000000u /* GENERIC_ALL */ | 0x2u /* FILE_WRITE_DATA */)) != 0;
    NTSTATUS nterr = 0;
    tt_object *obj = nullptr;
    HANDLE h = create_mailslot_common(key, max_msg_size, quota, timeout, async_server, from_nt_write, sd,
                                      access ? access : 0x00120089u, oa_attrs, &nterr, &obj);
    if (h == INVALID_HANDLE_VALUE) return nterr ? nterr : (NTSTATUS)0xC0000017;
    mailslot_iosb io = {};
    io.Status = 0;
    io.Information = 2; /* FILE_CREATED */
    if (!tt_poke_copy(iosb_ptr, &io, sizeof io) || !tt_poke_copy(out, &h, sizeof h)) {
        tt_handle_close_if(h, obj);
        tt_object_release(obj);
        return (NTSTATUS)0xC0000005u; /* STATUS_ACCESS_VIOLATION */
    }
    tt_object_release(obj);
    return 0;
}

/* security_objects.cpp: every handle of a mailslot has the mailslot's descriptor. false: no mailslot */
bool tt_mailslot_get_sd(tt_object *o, std::vector<BYTE> *out)
{
    mailslot_core *c = nullptr;
    if (!mailslot_lookup(o, &c)) return false;
    out->clear();
    pthread_mutex_lock(&c->mu);
    mailslot_file_lock(c);
    if (c->hdr) {
        uint32_t sd_len = __atomic_load_n(&c->hdr->sd_len, __ATOMIC_ACQUIRE);
        if (sd_len > 0) {
            bool read_ok = false;
            if (sd_len >= 20u && sd_len <= TT_SD_MAX && tt::try_vec_grow(*out, sd_len)) {
                out->resize(sd_len);
                read_ok = tt_pread_all(c->io_fd, out->data(), out->size(), MAILSLOT_SD_OFF);
            }
            if (!read_ok) {
                if (tt::try_vec_grow(*out, TT_SD_NOBODY.n))
                    out->assign(TT_SD_NOBODY.sd, TT_SD_NOBODY.sd + TT_SD_NOBODY.n);
                else
                    out->clear();
            }
        }
    }
    mailslot_file_unlock(c);
    pthread_mutex_unlock(&c->mu);
    mailslot_core_release(c);
    return true;
}
void tt_mailslot_set_sd(tt_object *o, const std::vector<BYTE> &sd)
{
    mailslot_core *c = nullptr;
    if (!mailslot_lookup(o, &c)) return;
    pthread_mutex_lock(&c->mu);
    mailslot_file_lock(c);
    if (c->hdr && c->io_fd >= 0 && sd.size() <= TT_SD_MAX) {
        if (sd.empty() || tt_pwrite_all(c->io_fd, sd.data(), sd.size(), MAILSLOT_SD_OFF))
            __atomic_store_n(&c->hdr->sd_len, (uint32_t)sd.size(), __ATOMIC_RELEASE);
    }
    mailslot_file_unlock(c);
    pthread_mutex_unlock(&c->mu);
    mailslot_core_release(c);
}

bool tt_mailslot_object_name(tt_object *o, std::u16string &out)
{
    if (!o || !__atomic_load_n(&g_mailslot_count, __ATOMIC_ACQUIRE)) return false;
    std::string key;
    {
        tt::SysvScopedLock lk(g_mailslot_lock);
        auto it = g_mailslot_objs.find(o);
        if (it == g_mailslot_objs.end() || !it->second || !it->second->core) return false;
        key = it->second->core->key;
    }
    std::string full = key.empty() ? "\\Device\\Mailslot" : ("\\Device\\Mailslot\\" + key);
    WCHAR *w = tt_u2w(full.c_str(), -1);
    if (!w) return false;
    out.assign((const char16_t *)w);
    free(w);
    return true;
}

HANDLE tt_mailslot_open_client(const char *subname, DWORD acc, DWORD share, DWORD disp, DWORD flags)
{
    (void)disp;
    if (!subname) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    if (!*subname) {
        /* Opening \\.\mailslot root device (Win11 26100, ntdll:om:1982). */
        if ((acc & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
            tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
            return INVALID_HANDLE_VALUE;
        }
        tt_object *o = tt_object_new(TT_OBJ_FILE);
        constexpr size_t ms_probe = sizeof(mailslot_core) +
            (sizeof(mailslot_pending) > 512u ? sizeof(mailslot_pending) : 512u) + 32u * sizeof(void *);
        mailslot_core *c = tt::try_alloc_probe(ms_probe) ? new (std::nothrow) mailslot_core() : nullptr;
        mailslot_handle *mh = new (std::nothrow) mailslot_handle{ c, -1, false, false, false, false };
        if (!o || !c || !mh) {
            delete mh; delete c; if (o) tt_object_release(o);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return INVALID_HANDLE_VALUE;
        }
        o->u.file.fd = -1;
        o->u.file.overlapped = (flags & 0x40000000u /* FILE_FLAG_OVERLAPPED */) != 0;
        DWORD mapped = acc ? (tt_file_access(acc) | (acc & 0x01000000u)) : 0x00120116u;
        o->u.file.access = mapped;
        bool tracked = false;
        {
            tt::SysvScopedLock lk(g_mailslot_lock);
            if (tt::try_hash_insert_probe(g_mailslot_objs)) {
                g_mailslot_objs.emplace(o, mh);
                __atomic_add_fetch(&g_mailslot_count, 1, __ATOMIC_RELEASE);
                tracked = true;
            }
        }
        if (!tracked) {
            delete mh; delete c; tt_object_release(o);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return INVALID_HANDLE_VALUE;
        }
        HANDLE h = tt_handle_alloc_access(o, mapped | 0x00800000u);
        if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
        tt_set_last_error(0);
        return h;
    }
    std::string key = tt_name_fold(subname, strlen(subname));
    for (char &ch : key) if (ch == '/') ch = '\\';
    errno = 0;
    std::string shm_path = mailslot_shm_path(key);
    int fd = -1;
    if (!shm_path.empty()) {
        do { fd = open(shm_path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW); }
        while (fd < 0 && errno == EINTR);
    }
    if (fd < 0) {
        DWORD err = errno ? tt_errno_to_win(errno) : ERROR_FILE_NOT_FOUND;
        if (__builtin_expect(tt_debug >= 2, 0))
            TT_TRACE("mailslot client open '%s' miss -> err=%u\n", subname, (unsigned)err);
        tt_set_last_error(err);
        return INVALID_HANDLE_VALUE;
    }
    tt_nosuspend_enter();
    if (!tt_byte_lock_wait(fd, 0, F_WRLCK)) {
        int e = errno;
        tt_nosuspend_leave();
        close(fd);
        tt_set_last_error(tt_errno_to_win(e));
        return INVALID_HANDLE_VALUE;
    }
    struct stat fst = {};
    bool ok = (fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode) && fst.st_size >= 4096 && mailslot_server_alive_fd(fd));
    mailslot_shm_hdr *hdr = nullptr;
    std::vector<BYTE> sd;
    bool sd_oom = false;
    bool sd_corrupt = false;
    if (ok) {
        void *m = tt::mmap_unflocked(fd, 4096, PROT_READ | PROT_WRITE);
        if (m == MAP_FAILED) {
            ok = false;
        } else {
            hdr = (mailslot_shm_hdr *)m;
            size_t klen = hdr->key_len <= sizeof(hdr->key_buf) ? hdr->key_len : sizeof(hdr->key_buf);
            if (hdr->magic != MAILSLOT_SHM_MAGIC || klen != std::min(key.size(), sizeof(hdr->key_buf)) ||
                (klen && memcmp(hdr->key_buf, key.data(), klen) != 0)) {
                munmap(hdr, 4096); hdr = nullptr; ok = false;
            } else {
                uint32_t sd_len = __atomic_load_n(&hdr->sd_len, __ATOMIC_ACQUIRE);
                if (sd_len > 0) {
                    if (sd_len < 20u || sd_len > TT_SD_MAX) {
                        sd_corrupt = true;
                    } else if (!tt::try_vec_grow(sd, sd_len)) {
                        sd_oom = true;
                    } else {
                        sd.resize(sd_len);
                        if (!tt_pread_all(fd, sd.data(), sd.size(), MAILSLOT_SD_OFF)) {
                            sd.clear();
                            sd_corrupt = true;
                        }
                    }
                }
            }
        }
    }
    tt_byte_lock(fd, 0, F_UNLCK);
    tt_nosuspend_leave();
    if (!ok) {
        close(fd);
        if (__builtin_expect(tt_debug >= 2, 0))
            TT_TRACE("mailslot client open '%s' dead -> err=%u\n", subname, (unsigned)ERROR_FILE_NOT_FOUND);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    if (sd_oom) {
        munmap(hdr, 4096);
        close(fd);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    if (!(share & 1u /* FILE_SHARE_READ */)) {
        if (__builtin_expect(tt_debug >= 2, 0))
            TT_TRACE("mailslot client open '%s' share=0x%x -> err=32\n", subname, (unsigned)share);
        munmap(hdr, 4096);
        close(fd);
        tt_set_last_error(32u /* ERROR_SHARING_VIOLATION */);
        return INVALID_HANDLE_VALUE;
    }
    DWORD mapped = acc ? (tt_file_access(acc) | (acc & 0x01000000u)) : 0x00120116u;
    {
        DWORD granted = 0;
        if (sd_corrupt) {
            munmap(hdr, 4096);
            close(fd);
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return INVALID_HANDLE_VALUE;
        }
        if (DWORD e = tt_sd_buf_access_check(sd, TT_OBJ_FILE, 0, acc ? acc : mapped, &granted)) {
            munmap(hdr, 4096);
            close(fd);
            tt_set_last_error(e);
            return INVALID_HANDLE_VALUE;
        }
        if (acc & 0x02000000u /* MAXIMUM_ALLOWED */) mapped = granted & 0x011F01FFu;
    }
    mailslot_file_id id = { fst.st_dev, fst.st_ino };
    mailslot_core *c = mailslot_attach_core(fd, hdr, id, key, shm_path);
    if (!c) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }

    tt_object *o = tt_object_new(TT_OBJ_FILE);
    mailslot_handle *mh = new (std::nothrow) mailslot_handle{ c, -1, false, (mapped & 1u /* FILE_READ_DATA */) != 0, (mapped & 6u) != 0, false };
    if (!o || !mh) {
        delete mh;
        if (o) tt_object_release(o);
        mailslot_core_release(c);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    o->u.file.fd = -1;
    o->u.file.overlapped = (flags & 0x40000000u /* FILE_FLAG_OVERLAPPED */) != 0;
    o->u.file.access = mapped;
    bool tracked = false;
    {
        tt::SysvScopedLock lk(g_mailslot_lock);
        if (tt::try_hash_insert_probe(g_mailslot_objs)) {
            g_mailslot_objs.emplace(o, mh);
            __atomic_add_fetch(&g_mailslot_count, 1, __ATOMIC_RELEASE);
            tracked = true;
        }
    }
    if (!tracked) {
        delete mh;
        tt_object_release(o);
        mailslot_core_release(c);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE h = tt_handle_alloc_access(o, mapped | 0x00800000u);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    tt_set_last_error(0);
    return h;
}

namespace {

static void mailslot_nt_complete_sync(tt_object *o, void *iosb_ptr, tt_object *ev, void *nt_apc, void *nt_apc_ctx, ULONG_PTR bytes)
{
    tt_object *port = nullptr;
    ULONG_PTR key = 0;
    if (o && !nt_apc && nt_apc_ctx && !(__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 1))
        tt_iocp_load_binding(o, &port, &key);
    tt_iocp_announce(port);
    tt_ov_store(iosb_ptr, 0, bytes);
    tt_ov_wake_if_needed(iosb_ptr);
    if (ev) tt_event_set(ev);
    if (port) tt_iocp_post_announced(port, key, nt_apc_ctx, 0, bytes);
}

static void mailslot_retire_sw_undo(void *p)
{
    auto *sw = (mailslot_sync_wait *)p;
    if (!sw) return;
    tt::PlainLock lk(g_mailslot_lock);
    sw->next_retired = g_mailslot_retired_sw;
    __atomic_store_n(&g_mailslot_retired_sw, sw, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_mailslot_sw_drain_hook);
}

static void mailslot_sync_undo(void *p)
{
    auto *sw = (mailslot_sync_wait *)p;
    if (!sw) return;
    mailslot_core *c = sw->core;
    bool last = false;
    {
        tt::PlainLock l(c->mu);
        if (sw->linked) {
            for (size_t i = 0; i < c->sync_waits.size(); i++) {
                if (c->sync_waits[i] == sw) { c->sync_waits[i] = c->sync_waits.back(); c->sync_waits.pop_back(); break; }
            }
            sw->linked = false;
            sw->refs--;
        }
        last = (--sw->refs == 0);
    }
    if (last) mailslot_retire_sw_undo(sw);
}

static NTSTATUS mailslot_read_core(tt_object *o, mailslot_handle *mh, mailslot_core *c, void *buf, ULONG len,
                                   DWORD *done, bool nt, void *iosb_ptr, tt_object *ev, void *win32_ov = nullptr,
                                   mailslot_apc_t apc = nullptr, tt_thread *apc_th = nullptr,
                                   void *nt_apc = nullptr, void *nt_apc_ctx = nullptr)
{
    /* a client is never read; Windows' access check comes first: a write-only client is ACCESS_DENIED (Win11) */
    if (!mh->is_server) return (mh->can_read && (!o || (o->u.file.access & 1u))) ? (NTSTATUS)0xC000000D /* STATUS_INVALID_PARAMETER */ : (NTSTATUS)0xC0000022;
    if (!c->hdr) return (NTSTATUS)0xC000000D;
    if (nt && nt_apc && o && __atomic_load_n(&o->port, __ATOMIC_ACQUIRE)) return (NTSTATUS)0xC000000D;
    if (nt && ev) tt_event_reset(ev);

    tt::UnwindUndo sw_undo(nullptr, mailslot_sync_undo, true);
    tt::UnwindUndo retire_undo(nullptr, mailslot_retire_sw_undo, true);
    mailslot_buf msg;
    NTSTATUS pop_st = 0;
    pthread_mutex_lock(&c->mu);
    mailslot_file_lock(c);
    if (mailslot_pop_msg_locked(c, len, msg, &pop_st)) {
        mailslot_file_unlock(c);
        pthread_mutex_unlock(&c->mu);
        if (pop_st != 0) return pop_st;
        if (!msg.empty() && !tt_poke_copy(buf, msg.data(), msg.size())) return (NTSTATUS)0xC0000005;
        if (done) *done = (DWORD)msg.size();
        if (nt && iosb_ptr) mailslot_nt_complete_sync(o, iosb_ptr, ev, nt_apc, nt_apc_ctx, (ULONG_PTR)msg.size());
        return 0;
    }

    bool alive = mailslot_server_alive_fd(c->io_fd);
    bool async_pend = (nt && mh->async_server) || (!nt && win32_ov && o->u.file.overlapped);
    if (async_pend && alive) {
        if (!tt::try_deque_push_ok(c->pending_reads)) {
            mailslot_file_unlock(c);
            pthread_mutex_unlock(&c->mu);
            return (NTSTATUS)0xC000009A; /* STATUS_INSUFFICIENT_RESOURCES */
        }
        void *ov_target = nt ? iosb_ptr : win32_ov;
        bool track_busy = nt ? (ev == nullptr) : true;
        bool pin_apc = false;
        if (!nt && win32_ov) {
            ULONG_PTR *w = (ULONG_PTR *)win32_ov;
            if (!tt_poke(w + 1, (ULONG_PTR)0) || !tt_poke<true>(w, (ULONG_PTR)0x00000103u /* STATUS_PENDING */)) {
                mailslot_file_unlock(c);
                pthread_mutex_unlock(&c->mu);
                return (NTSTATUS)0xC0000005; /* STATUS_ACCESS_VIOLATION */
            }
            if (apc) {
                pin_apc = (apc_th != nullptr);
                track_busy = false;
            } else {
                void *hev = nullptr;
                tt_peek_ptr((const char *)win32_ov + (TT_64 ? 24 : 16), &hev);
                track_busy = (((uintptr_t)hev & ~(uintptr_t)1) == 0);
            }
        } else if (nt && nt_apc && apc_th) {
            pin_apc = true;
        }
        if (ev) __atomic_add_fetch(&ev->refs, 1, __ATOMIC_ACQ_REL);
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        if (track_busy) __atomic_add_fetch(&o->nt_busy, 1, __ATOMIC_RELEASE);
        c->pending_reads.push_back({ buf, len, ov_target, ev, o, tt_issuer(), !nt, track_busy, apc, apc_th, nt_apc, nt_apc_ctx });
        if (!mailslot_ensure_watcher_locked(c)) {
            c->pending_reads.pop_back();
            mailslot_file_unlock(c);
            pthread_mutex_unlock(&c->mu);
            if (!nt && win32_ov) {
                tt_poke<true>((ULONG_PTR *)win32_ov, (ULONG_PTR)0xC000009Au);
                tt_ov_wake_if_needed(win32_ov);
            }
            if (track_busy) {
                tt_obj_lock(o);
                if (__atomic_sub_fetch(&o->nt_busy, 1, __ATOMIC_ACQ_REL) == 0)
                    tt_obj_wake_locked(o);
                tt_obj_unlock(o);
            }
            if (ev) tt_object_release(ev);
            tt_object_release(o);
            return (NTSTATUS)0xC000009A; /* STATUS_INSUFFICIENT_RESOURCES */
        }
        /* Pin APC target thread only after watcher creation succeeds (tt_thread_pin is irreversible). */
        if (pin_apc) tt_thread_pin(apc_th);
        mailslot_file_unlock(c);
        pthread_mutex_unlock(&c->mu);
        return (NTSTATUS)0x00000103; /* STATUS_PENDING */
    }

    int64_t to = c->hdr->read_timeout;
    bool was_cancelled = false;
    bool have_msg = false;
    mailslot_sync_wait *retire_sw = nullptr;
    if (to != 0 && alive) {
        auto *sw = new (std::nothrow) mailslot_sync_wait{ c, tt_issuer(), o, false, true, 2 };
        if (!sw) {
            mailslot_file_unlock(c);
            pthread_mutex_unlock(&c->mu);
            return (NTSTATUS)0xC000009A; /* STATUS_INSUFFICIENT_RESOURCES */
        }
        if (!tt::try_vec_grow(c->sync_waits, c->sync_waits.size() + 1)) {
            delete sw;
            mailslot_file_unlock(c);
            pthread_mutex_unlock(&c->mu);
            return (NTSTATUS)0xC000009A; /* STATUS_INSUFFICIENT_RESOURCES */
        }
        mailslot_core_ref(c);
        c->sync_waits.push_back(sw);
        sw_undo.held(sw);
        bool inf = (to == -1 || to == INT64_MIN);
        struct timespec dl = {};
        bool has_dl = false;
        if (!inf) {
            uint64_t mag_100ns = to > 0 ? tt_kuser_until_100ns((uint64_t)to) : tt_due_100ns(to, 0ull);
            if (mag_100ns == 0) {
                /* Already expired */
                inf = false;
                has_dl = true;
                clock_gettime(CLOCK_MONOTONIC, &dl);
            } else {
                uint64_t add_sec = mag_100ns / 10000000ull;
                uint64_t add_ns = (mag_100ns % 10000000ull) * 100ull;
                clock_gettime(CLOCK_MONOTONIC, &dl);
                uint64_t total_ns = (uint64_t)dl.tv_nsec + add_ns;
                add_sec += total_ns / 1000000000ull;
                uint64_t max_sec = (uint64_t)std::numeric_limits<time_t>::max();
                if ((uint64_t)dl.tv_sec >= max_sec || add_sec >= max_sec - (uint64_t)dl.tv_sec) {
                    inf = true;
                } else {
                    dl.tv_sec = (time_t)((uint64_t)dl.tv_sec + add_sec);
                    dl.tv_nsec = (long)(total_ns % 1000000000ull);
                    has_dl = true;
                }
            }
        }
        for (;;) {
            if (mailslot_pop_msg_locked(c, len, msg, &pop_st)) { have_msg = true; break; }
            alive = mailslot_server_alive_fd(c->io_fd);
            if (!alive || sw->cancelled) break;
            if (has_dl) {
                struct timespec now = {};
                clock_gettime(CLOCK_MONOTONIC, &now);
                if (now.tv_sec > dl.tv_sec || (now.tv_sec == dl.tv_sec && now.tv_nsec >= dl.tv_nsec)) break;
            }
            uint32_t seen_seq = __atomic_load_n(&c->hdr->seq, __ATOMIC_ACQUIRE);
            uintptr_t prev_futex = tt_blocked_futex;
            tt_blocked_futex = (uintptr_t)&c->hdr->seq | 1u; /* pshared FUTEX_WAKE(1) relay on suspend/terminate */
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            mailslot_file_unlock(c);
            pthread_mutex_unlock(&c->mu);
            int frc;
            {
                tt_known_wait kw;
                frc = (int)syscall(SYS_futex, &c->hdr->seq, FUTEX_WAIT_BITSET, seen_seq,
                                   has_dl ? &dl : nullptr, nullptr, FUTEX_BITSET_MATCH_ANY);
            }
            int fe = errno;
            /* Keep tt_nosuspend >= 1 across clearing tt_blocked_futex and reacquiring c->mu so
             * SuspendThread/TerminateThread cannot steal the woken FUTEX_WAKE(1) token in between. */
            tt_nosuspend_enter();
            tt_blocked_futex = prev_futex;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            pthread_mutex_lock(&c->mu);
            tt_nosuspend_leave();
            mailslot_file_lock(c);
            if (frc < 0 && fe == ETIMEDOUT) {
                if (mailslot_pop_msg_locked(c, len, msg, &pop_st)) have_msg = true;
                break;
            }
        }
        /* Non-consuming exit (BUFFER_TOO_SMALL, cancel, timeout) with messages still queued: relay wake to next waiter */
        if (c->hdr && c->hdr->msg_count > 0 && (!have_msg || pop_st != 0))
            mailslot_wake(c, false);
        was_cancelled = sw->cancelled;
        if (sw->linked) {
            for (size_t i = 0; i < c->sync_waits.size(); i++) {
                if (c->sync_waits[i] == sw) { c->sync_waits[i] = c->sync_waits.back(); c->sync_waits.pop_back(); break; }
            }
            sw->linked = false;
            sw->refs--;
        }
        if (--sw->refs == 0) {
            mailslot_core *dc = sw->core;
            LONG cur = __atomic_load_n(&dc->refs, __ATOMIC_ACQUIRE);
            while (cur > 1 && !__atomic_compare_exchange_n(&dc->refs, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (cur > 1) {
                sw_undo.end();
                delete sw;
            } else {
                /* Last ref on dc: defer unlock+retire atomically under NoStop so g_mailslot_lock stays outside c->mu. */
                retire_sw = sw;
            }
        } else {
            sw_undo.end();
        }
    }
    auto finish_unlock = [&]() {
        if (retire_sw) {
            {
                tt::NoStop ns;
                retire_undo.held(retire_sw);
                sw_undo.end();
            }
            mailslot_file_unlock(c);
            pthread_mutex_unlock(&c->mu);
            {
                tt::SysvScopedLock lk(g_mailslot_lock);
                retire_sw->next_retired = g_mailslot_retired_sw;
                __atomic_store_n(&g_mailslot_retired_sw, retire_sw, __ATOMIC_RELEASE);
                tt_retire_drain_mark(&g_mailslot_sw_drain_hook);
                retire_undo.end();
            }
            mailslot_drain_retired_sw();
        } else {
            mailslot_file_unlock(c);
            pthread_mutex_unlock(&c->mu);
        }
    };
    if (have_msg) {
        finish_unlock();
        if (pop_st != 0) return pop_st;
        if (!msg.empty() && !tt_poke_copy(buf, msg.data(), msg.size())) return (NTSTATUS)0xC0000005;
        if (done) *done = (DWORD)msg.size();
        if (nt && iosb_ptr) mailslot_nt_complete_sync(o, iosb_ptr, ev, nt_apc, nt_apc_ctx, (ULONG_PTR)msg.size());
        return 0;
    }
    if (was_cancelled || !alive) {
        finish_unlock();
        return (NTSTATUS)0xC0000120; /* STATUS_CANCELLED */
    }
    int64_t final_to = c->hdr->read_timeout;
    finish_unlock();
    /* ReadFile without a time limit leaves STATUS_PENDING; after a limit its status stands there (sweep387 q1440.slot.timeout_0, _200;
     * shortcut: Windows says 997 and lets it run out later, we wait in the call: OVA-6) */
    if (win32_ov && !apc) {
        tt_poke<true>((ULONG_PTR *)win32_ov, (ULONG_PTR)(final_to ? 0xC00000B5u : 0x103u));
        if (final_to) tt_ov_wake_if_needed(win32_ov);
    }
    if (to > 0) tt_kuser_reach(to);
    return (NTSTATUS)0xC00000B5; /* STATUS_IO_TIMEOUT */
}

static NTSTATUS mailslot_write_core(tt_object *o, mailslot_handle *mh, mailslot_core *c, const void *buf, ULONG len,
                                    DWORD *done, bool nt, void *iosb_ptr, tt_object *ev,
                                    void *nt_apc = nullptr, void *nt_apc_ctx = nullptr)
{
    if (mh->is_server)
        return (c->hdr && (c->hdr->flags & 1u)) ? (NTSTATUS)0xC000000D /* STATUS_INVALID_PARAMETER */
                                                : (NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */;
    if (!mh->can_write || (o && !(o->u.file.access & 6u))) return (NTSTATUS)0xC0000022;   /* (bug: a handle for reading wrote too) */
    if (!c->hdr) return (NTSTATUS)0xC0000011;
    if (nt && nt_apc && o && __atomic_load_n(&o->port, __ATOMIC_ACQUIRE)) return (NTSTATUS)0xC000000D;
    pthread_mutex_lock(&c->mu);
    mailslot_file_lock(c);
    if (!mailslot_server_alive_fd(c->io_fd)) {
        mailslot_file_unlock(c);
        pthread_mutex_unlock(&c->mu);
        return (NTSTATUS)0xC0000011; /* STATUS_END_OF_FILE */
    }
    if (c->hdr->max_msg_size && len > c->hdr->max_msg_size) {
        mailslot_file_unlock(c);
        pthread_mutex_unlock(&c->mu);
        return (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */
    }
    mailslot_file_unlock(c);
    pthread_mutex_unlock(&c->mu);

    /* Stage guest payload outside locks so a bad/concurrently-unmapped buffer never faults under lock */
    mailslot_buf payload;
    if (len) {
        if (!buf || !tt_mem_readable(buf, len)) return (NTSTATUS)0xC00000E8; /* STATUS_INVALID_USER_BUFFER */
        if (!payload.resize(len)) return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
        if (!tt_peek_copy(payload.data(), buf, len)) return (NTSTATUS)0xC00000E8;
    }
    struct done_read { mailslot_pending pr; bool delivered; };
    std::vector<done_read> completed;
    bool delivered = false;
    bool push_ok = true;
    pthread_mutex_lock(&c->mu);
    mailslot_file_lock(c);
    if (!mailslot_server_alive_fd(c->io_fd)) {
        mailslot_file_unlock(c);
        pthread_mutex_unlock(&c->mu);
        return (NTSTATUS)0xC0000011; /* STATUS_END_OF_FILE */
    }
    if (c->hdr->msg_count == 0) {
        while (!c->pending_reads.empty()) {
            if (!tt::try_vec_grow(completed, completed.size() + 1)) break;
            mailslot_pending pr = c->pending_reads.front();
            c->pending_reads.pop_front();
            bool fit = len <= pr.len;
            completed.push_back({ pr, fit });
            if (fit) { delivered = true; break; }
        }
    }
    if (!delivered) push_ok = mailslot_push_msg_locked(c, payload.data(), len);
    else if (c->watcher_running && c->pending_reads.empty()) mailslot_wake(c);
    if (!completed.empty()) c->completing.begin();
    mailslot_file_unlock(c);
    pthread_mutex_unlock(&c->mu);
    for (auto &dr : completed) {
        NTSTATUS pst = dr.delivered ? 0 : (NTSTATUS)0xC0000023 /* STATUS_BUFFER_TOO_SMALL */;
        ULONG_PTR pinfo = dr.delivered ? len : 0;
        if (dr.delivered && len && (!dr.pr.buf || !tt_poke_copy(dr.pr.buf, payload.data(), len))) {
            pst = (NTSTATUS)0xC0000005; /* STATUS_ACCESS_VIOLATION */
            pinfo = 0;
        }
        mailslot_complete_pending(dr.pr, pst, pinfo);
    }
    if (!completed.empty()) {
        pthread_mutex_lock(&c->mu);
        c->completing.end(&c->cv);
        pthread_mutex_unlock(&c->mu);
    }
    if (!push_ok) return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
    if (done) *done = len;
    if (nt && iosb_ptr) mailslot_nt_complete_sync(o, iosb_ptr, ev, nt_apc, nt_apc_ctx, (ULONG_PTR)len);
    return 0;
}

static DWORD mailslot_nt_to_win32(NTSTATUS st)
{
    switch ((DWORD)st) {
    case 0xC00000B5u: return 121; /* ERROR_SEM_TIMEOUT */
    case 0xC0000023u: return 122; /* ERROR_INSUFFICIENT_BUFFER */
    case 0xC0000022u: return ERROR_ACCESS_DENIED;
    case 0xC000000Du: return ERROR_INVALID_PARAMETER;
    case 0xC0000034u: return ERROR_FILE_NOT_FOUND;
    case 0xC0000011u: return 38; /* ERROR_HANDLE_EOF */
    case 0xC0000017u: return ERROR_NOT_ENOUGH_MEMORY;
    case 0xC000009Au: return 1450; /* ERROR_NO_SYSTEM_RESOURCES */
    case 0xC00000E8u: return 1784; /* ERROR_INVALID_USER_BUFFER */
    case 0xC0000120u: return 995; /* ERROR_OPERATION_ABORTED */
    case 0xC0000005u: return 998; /* ERROR_NOACCESS */
    default: return ERROR_INVALID_FUNCTION;
    }
}

} // namespace

bool tt_mailslot_read_win32(tt_object *o, void *buf, DWORD n, DWORD *nread, void *ov, BOOL *ok_out,
                            void (WINAPI *apc)(DWORD, DWORD, void *), tt_thread *apc_th)
{
    mailslot_core *c = nullptr;
    mailslot_handle *mh = mailslot_lookup(o, &c);
    if (!mh) return false;
    if (ov && !apc) tt_overlapped_start(ov);
    DWORD got = 0;
    NTSTATUS st = mailslot_read_core(o, mh, c, buf, n, &got, false, nullptr, nullptr, ov, apc, apc_th);
    mailslot_core_release(c);
    if (st == (NTSTATUS)0x00000103) {
        if (nread) *nread = 0;
        if (apc) {
            *ok_out = TRUE;
            return true;
        }
        tt_set_last_error(997 /* ERROR_IO_PENDING */);
        *ok_out = FALSE;
        return true;
    }
    if (st == 0) {
        if (apc) tt_complete_io_apc(apc_th, apc, ov, 0, got);
        else if (ov) tt_overlapped_complete(o, ov, 0, got, true);
        if (nread) *nread = got;
        *ok_out = TRUE;
        return true;
    }
    if (nread) *nread = 0;
    tt_set_last_error(mailslot_nt_to_win32(st));
    *ok_out = FALSE;
    return true;
}

bool tt_mailslot_write_win32(tt_object *o, const void *buf, DWORD n, DWORD *written, void *ov, BOOL *ok_out,
                             void (WINAPI *apc)(DWORD, DWORD, void *), tt_thread *apc_th)
{
    mailslot_core *c = nullptr;
    mailslot_handle *mh = mailslot_lookup(o, &c);
    if (!mh) return false;
    if (ov && !apc) tt_overlapped_start(ov);
    DWORD sent = 0;
    NTSTATUS st = mailslot_write_core(o, mh, c, buf, n, &sent, false, nullptr, nullptr);
    mailslot_core_release(c);
    if (st == 0) {
        if (apc) tt_complete_io_apc(apc_th, apc, ov, 0, sent);
        else if (ov) tt_overlapped_complete(o, ov, 0, sent, true);
        if (written) *written = sent;
        *ok_out = TRUE;
        return true;
    }
    if (written) *written = 0;
    tt_set_last_error(mailslot_nt_to_win32(st));
    *ok_out = FALSE;
    return true;
}

bool tt_mailslot_read_nt(tt_object *o, tt_object *ev, void *apc, void *apc_ctx, void *iosb, void *buf, ULONG len, NTSTATUS *st_out)
{
    mailslot_core *c = nullptr;
    mailslot_handle *mh = mailslot_lookup(o, &c);
    if (!mh) return false;
    if (ev) tt_event_reset(ev);
    *st_out = mailslot_read_core(o, mh, c, buf, len, nullptr, true, iosb, ev, nullptr, nullptr,
                                 apc ? tt_current() : nullptr, apc, apc_ctx);
    mailslot_core_release(c);
    return true;
}

bool tt_mailslot_write_nt(tt_object *o, tt_object *ev, void *apc, void *apc_ctx, void *iosb, const void *buf, ULONG len, NTSTATUS *st_out)
{
    mailslot_core *c = nullptr;
    mailslot_handle *mh = mailslot_lookup(o, &c);
    if (!mh) return false;
    *st_out = mailslot_write_core(o, mh, c, buf, len, nullptr, true, iosb, ev, apc, apc_ctx);
    mailslot_core_release(c);
    return true;
}

NTSTATUS tt_mailslot_query_info(tt_object *o, void *buf, ULONG len, ULONG_PTR *info_out)
{
    mailslot_core *c = nullptr;
    mailslot_handle *mh = mailslot_lookup(o, &c);
    if (!mh) return (NTSTATUS)0xC0000003; /* STATUS_INVALID_INFO_CLASS */
    struct FILE_MAILSLOT_QUERY_INFO_ {
        ULONG MaximumMessageSize;
        ULONG MailslotQuota;
        ULONG NextMessageSize;
        ULONG MessagesAvailable;
        int64_t ReadTimeout;
    };
    static_assert(sizeof(FILE_MAILSLOT_QUERY_INFO_) == 24, "FILE_MAILSLOT_QUERY_INFORMATION");
    if (len < sizeof(FILE_MAILSLOT_QUERY_INFO_)) {
        mailslot_core_release(c);
        return (NTSTATUS)0xC0000004; /* STATUS_INFO_LENGTH_MISMATCH */
    }
    FILE_MAILSLOT_QUERY_INFO_ qi = {};
    pthread_mutex_lock(&c->mu);
    mailslot_file_lock(c);
    if (c->hdr) {
        qi.MaximumMessageSize = c->hdr->max_msg_size;
        qi.MailslotQuota = c->hdr->quota;
        qi.NextMessageSize = c->hdr->msg_count ? c->hdr->next_msg_size : 0xFFFFFFFFu;
        qi.MessagesAvailable = c->hdr->msg_count;
        qi.ReadTimeout = c->hdr->read_timeout;
    } else {
        qi.NextMessageSize = 0xFFFFFFFFu;
        qi.ReadTimeout = -1;
    }
    mailslot_file_unlock(c);
    pthread_mutex_unlock(&c->mu);
    mailslot_core_release(c);
    memcpy(buf, &qi, sizeof qi);
    if (info_out) *info_out = sizeof qi;
    return 0;
}

NTSTATUS tt_mailslot_set_info(tt_object *o, const void *buf, ULONG len)
{
    mailslot_core *c = nullptr;
    mailslot_handle *mh = mailslot_lookup(o, &c);
    if (!mh) return (NTSTATUS)0xC0000003; /* STATUS_INVALID_INFO_CLASS */
    if (!mh->is_server) { mailslot_core_release(c); return (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */ }
    if (len < 8) { mailslot_core_release(c); return (NTSTATUS)0xC0000004; /* STATUS_INFO_LENGTH_MISMATCH */ }
    int64_t to = 0;
    memcpy(&to, buf, sizeof to);
    pthread_mutex_lock(&c->mu);
    mailslot_file_lock(c);
    if (c->hdr) c->hdr->read_timeout = to;
    mailslot_file_unlock(c);
    pthread_mutex_unlock(&c->mu);
    mailslot_core_release(c);
    return 0;
}

namespace {

static HANDLE create_mailslot_impl(const std::u16string &nw, DWORD max_msg_size, DWORD read_timeout, void *sa)
{
    if (nw.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }   /* "" is no path at all */
    struct sa_t { DWORD len; void *sd; BOOL inherit; } a = {};
    if (sa && !tt_probe_read_val((const sa_t *)sa, &a)) { tt_set_last_error(ERROR_NOACCESS); return INVALID_HANDLE_VALUE; }
    std::string key;
    if (!mailslot_extract_key(tt_u16_to_utf8(nw), false, key)) {
        tt_set_last_error(ERROR_INVALID_NAME);
        return INVALID_HANDLE_VALUE;
    }
    return create_mailslot_common(key, max_msg_size, 0, ms_to_nt_timeout(read_timeout), false, false, a.sd, 0, a.inherit ? 2 : 0, nullptr);
}

static WINAPI HANDLE tt_CreateMailslotW(const WCHAR *name, DWORD max_msg_size, DWORD read_timeout, void *sa)
{
    if (!name) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    std::u16string nw;
    if (!tt_probe_copy_wstr(name, nw)) { tt_set_last_error(ERROR_NOACCESS); return INVALID_HANDLE_VALUE; }
    return create_mailslot_impl(nw, max_msg_size, read_timeout, sa);
}

static WINAPI HANDLE tt_CreateMailslotA(const char *name, DWORD max_msg_size, DWORD read_timeout, void *sa)
{
    if (!name) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    std::string ns;
    if (!tt_probe_copy_astr(name, ns)) { tt_set_last_error(ERROR_NOACCESS); return INVALID_HANDLE_VALUE; }
    tt::A16 w(ns.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    return create_mailslot_impl(wptr_to_u16(w.c_str()), max_msg_size, read_timeout, sa);
}

static WINAPI BOOL tt_GetMailslotInfo(HANDLE h, DWORD *max_msg, DWORD *next_size, DWORD *msg_count, DWORD *timeout)
{
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    mailslot_core *c = nullptr;
    mailslot_handle *mh = o ? mailslot_lookup(o.get(), &c) : nullptr;
    if (!mh) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if ((max_msg && !tt_probe_write(max_msg, sizeof(*max_msg))) ||
        (next_size && !tt_probe_write(next_size, sizeof(*next_size))) ||
        (msg_count && !tt_probe_write(msg_count, sizeof(*msg_count))) ||
        (timeout && !tt_probe_write(timeout, sizeof(*timeout)))) {
        mailslot_core_release(c);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    DWORD v_max = 0, v_next = (DWORD)-1, v_cnt = 0, v_to = 0xFFFFFFFFu;
    pthread_mutex_lock(&c->mu);
    mailslot_file_lock(c);
    if (c->hdr) {
        v_max = c->hdr->max_msg_size;
        v_next = c->hdr->msg_count ? c->hdr->next_msg_size : (DWORD)-1 /* MAILSLOT_NO_MESSAGE */;
        v_cnt = c->hdr->msg_count;
        v_to = nt_timeout_to_ms(c->hdr->read_timeout);
    }
    mailslot_file_unlock(c);
    pthread_mutex_unlock(&c->mu);
    mailslot_core_release(c);
    if ((max_msg && !tt_poke(max_msg, v_max)) ||
        (next_size && !tt_poke(next_size, v_next)) ||
        (msg_count && !tt_poke(msg_count, v_cnt)) ||
        (timeout && !tt_poke(timeout, v_to))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetMailslotInfo(HANDLE h, DWORD timeout)
{
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    mailslot_core *c = nullptr;
    mailslot_handle *mh = o ? mailslot_lookup(o.get(), &c) : nullptr;
    if (!mh) {
        tt_set_last_error(o ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!mh->is_server) {
        mailslot_core_release(c);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    pthread_mutex_lock(&c->mu);
    mailslot_file_lock(c);
    if (c->hdr) c->hdr->read_timeout = ms_to_nt_timeout(timeout);
    mailslot_file_unlock(c);
    pthread_mutex_unlock(&c->mu);
    mailslot_core_release(c);
    return TRUE;
}

/* ============================================================================
 * 5. Console Aliases, Command History, PseudoConsole, Console Handles & Fonts
 * ============================================================================ */

static pthread_mutex_t g_con_ext_lock = PTHREAD_MUTEX_INITIALIZER;
/* exe_lower -> (alias_lower -> (orig_alias, target)) */
static std::unordered_map<std::u16string, std::map<std::u16string, std::pair<std::u16string, std::u16string>>> g_con_aliases;
/* exe_lower -> list of command history lines */
static std::unordered_map<std::u16string, std::vector<std::u16string>> g_con_history;
static std::u16string g_con_input_exe;
static std::u16string get_console_input_exe_locked()
{
    if (g_con_input_exe.empty()) {
        static void *s_gmfn;
        auto pGMFN = k32_fn<DWORD (WINAPI *)(HANDLE, WCHAR *, DWORD)>(&s_gmfn, "GetModuleFileNameW");
        if (pGMFN) {
            DWORD saved_err = tt_thread_has_teb() ? tt_get_last_error() : 0;
            std::vector<WCHAR> path;
            DWORD cap = 260, n = 0;
            for (;;) {
                if (!tt::try_vec_grow(path, cap)) { n = 0; break; }
                path.resize(cap);
                n = pGMFN(nullptr, path.data(), cap);
                if (n == 0 || n < cap) break;
                if (cap > UINT32_MAX / 2u) { n = 0; break; }
                cap *= 2u;
            }
            if (tt_thread_has_teb()) tt_set_last_error(saved_err);
            if (n > 0 && n < cap) {
                const WCHAR *base = path.data();
                for (DWORD i = 0; i < n; i++) if (path[i] == '\\' || path[i] == '/') base = path.data() + i + 1;
                if (*base) g_con_input_exe = wptr_to_u16(base);
            }
        }
        if (g_con_input_exe.empty()) g_con_input_exe = u"cmd.exe";
    }
    return g_con_input_exe;
}
static DWORD g_con_display_mode = 0;

struct CONSOLE_FONT_INFOEX_K32 {
    ULONG cbSize;
    DWORD nFont;
    SHORT dwFontSizeX, dwFontSizeY;
    UINT FontFamily;
    UINT FontWeight;
    WCHAR FaceName[32];
};
static bool g_con_font_custom = false;
static CONSOLE_FONT_INFOEX_K32 g_con_font = { sizeof(CONSOLE_FONT_INFOEX_K32), 0, 8, 16, 0x36, 400,
    { 'C','o','n','s','o','l','a','s',0 } };

static BOOL add_console_alias_impl(std::u16string sorig, const std::u16string *tstr, const std::u16string &ew)
{
    std::u16string ek = to_lower_u16(ew);
    std::u16string sk = to_lower_u16(sorig);
    if (ek.empty() || sk.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }

    std::u16string tcopy;
    if (tstr) {
        if (!tt::try_str_reserve(tcopy, tstr->size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tcopy = *tstr;
    }

    tt::SysvScopedLock lk(g_con_ext_lock);
    if (!tstr) {
        auto it = g_con_aliases.find(ek);
        if (it != g_con_aliases.end()) {
            it->second.erase(sk);
            if (it->second.empty()) g_con_aliases.erase(it);
        }
        return TRUE;
    }
    auto eit = g_con_aliases.find(ek);
    if (eit == g_con_aliases.end()) {
        size_t inner_node = sizeof(std::map<std::u16string, std::pair<std::u16string, std::u16string>>::value_type) + 64u;
        if (!tt::try_hash_insert_probe(g_con_aliases, inner_node)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        eit = g_con_aliases.emplace(std::move(ek), std::map<std::u16string, std::pair<std::u16string, std::u16string>>{}).first;
        eit->second.emplace(std::move(sk), std::make_pair(std::move(sorig), std::move(tcopy)));
        return TRUE;
    }
    auto sit = eit->second.find(sk);
    if (sit != eit->second.end()) {
        sit->second = { std::move(sorig), std::move(tcopy) };
        return TRUE;
    }
    if (!tt::try_alloc_probe(sizeof(decltype(eit->second)::value_type) + 64u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    eit->second.emplace(std::move(sk), std::make_pair(std::move(sorig), std::move(tcopy)));
    return TRUE;
}

static WINAPI BOOL tt_AddConsoleAliasW(const WCHAR *source, const WCHAR *target, const WCHAR *exe_name)
{
    if (!source || !exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string sorig, ew, tstr;
    if (!tt_probe_copy_wstr(source, sorig) || !tt_probe_copy_wstr(exe_name, ew)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (target && !tt_probe_copy_wstr(target, tstr)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return add_console_alias_impl(std::move(sorig), target ? &tstr : nullptr, ew);
}

static WINAPI BOOL tt_AddConsoleAliasA(const char *source, const char *target, const char *exe_name)
{
    if (!source || !exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ss, es;
    if (!tt_probe_copy_astr(source, ss) || !tt_probe_copy_astr(exe_name, es)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt::A16 ws(ss.c_str()), we(es.c_str());
    if (!ws.c_str() || !we.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::u16string sorig = wptr_to_u16(ws.c_str());
    std::u16string ew = wptr_to_u16(we.c_str());
    if (target) {
        std::string ts;
        if (!tt_probe_copy_astr(target, ts)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt::A16 wt(ts.c_str());
        if (!wt.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        std::u16string tstr = wptr_to_u16(wt.c_str());
        return add_console_alias_impl(std::move(sorig), &tstr, ew);
    }
    return add_console_alias_impl(std::move(sorig), nullptr, ew);
}

static WINAPI DWORD tt_GetConsoleAliasW(const WCHAR *source, WCHAR *target_buf, DWORD target_bytes, const WCHAR *exe_name)
{
    if (!source || !exe_name || !target_buf || !target_bytes || target_bytes > 0x7FFFFFFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!tt_probe_write(target_buf, target_bytes)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    std::u16string sw, ew;
    if (!tt_probe_copy_wstr(source, sw) || !tt_probe_copy_wstr(exe_name, ew)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    std::u16string ek = to_lower_u16(ew);
    std::u16string sk = to_lower_u16(sw);
    std::u16string val;
    {
        tt::SysvScopedLock lk(g_con_ext_lock);
        auto eit = g_con_aliases.find(ek);
        if (eit == g_con_aliases.end()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return 0; }
        auto sit = eit->second.find(sk);
        if (sit == eit->second.end()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return 0; }
        if (!tt::try_str_reserve(val, sit->second.second.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        val = sit->second.second;
    }
    DWORD need = (DWORD)((val.size() + 1) * sizeof(WCHAR));
    if (target_bytes < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!tt_poke_copy(target_buf, val.c_str(), need)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return need;
}

static WINAPI DWORD tt_GetConsoleAliasA(const char *source, char *target_buf, DWORD target_bytes, const char *exe_name)
{
    if (!source || !exe_name || !target_buf || !target_bytes || target_bytes > 0x7FFFFFFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!tt_probe_write(target_buf, target_bytes)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    std::string ss, es;
    if (!tt_probe_copy_astr(source, ss) || !tt_probe_copy_astr(exe_name, es)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    tt::A16 ws(ss.c_str()), we(es.c_str());
    if (!ws.c_str() || !we.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::u16string ek = to_lower_u16(wptr_to_u16(we.c_str()));
    std::u16string sk = to_lower_u16(wptr_to_u16(ws.c_str()));
    std::u16string val;
    {
        tt::SysvScopedLock lk(g_con_ext_lock);
        auto eit = g_con_aliases.find(ek);
        if (eit == g_con_aliases.end()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return 0; }
        auto sit = eit->second.find(sk);
        if (sit == eit->second.end()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return 0; }
        if (!tt::try_str_reserve(val, sit->second.second.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        val = sit->second.second;
    }
    std::string a;
    if (!tt_u16_to_acp(val, a)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    DWORD need = (DWORD)(a.size() + 1);
    if (target_bytes < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!tt_poke_copy(target_buf, a.c_str(), need)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return need;
}

static bool add_console_len_bytes(size_t &total, size_t add)
{
    size_t next = 0;
    if (!tt::checked_add(total, add, &next) || next > 0x7FFFFFFFu) return false;
    total = next;
    return true;
}

static bool add_console_wchars(size_t &total, size_t wchars)
{
    size_t bytes = 0;
    if (!tt::checked_mul(wchars, sizeof(WCHAR), &bytes)) return false;
    return add_console_len_bytes(total, bytes);
}

static WINAPI DWORD tt_GetConsoleAliasExesLengthW(void)
{
    tt::ScopedLock lk(g_con_ext_lock);
    size_t bytes = 0;
    for (const auto &[exe, _] : g_con_aliases) {
        size_t n1 = 0;
        if (!tt::checked_add(exe.size(), (size_t)1u, &n1) || !add_console_wchars(bytes, n1)) {
            tt_set_last_error(ERROR_BUFFER_OVERFLOW);
            return 0;
        }
    }
    return (DWORD)bytes;
}

static WINAPI DWORD tt_GetConsoleAliasExesLengthA(void)
{
    std::vector<std::u16string> exes;
    {
        tt::SysvScopedLock lk(g_con_ext_lock);
        if (tt::try_vec_grow(exes, g_con_aliases.size())) {
            for (const auto &[exe, _] : g_con_aliases) {
                std::u16string cp;
                if (!tt::try_str_reserve(cp, exe.size())) break;
                cp = exe;
                exes.push_back(std::move(cp));
            }
        }
    }
    size_t bytes = 0;
    for (const auto &exe : exes) {
        std::string a;
        if (tt_u16_to_acp(exe, a)) {
            size_t n1 = 0;
            if (!tt::checked_add(a.size(), (size_t)1u, &n1) || !add_console_len_bytes(bytes, n1)) {
                tt_set_last_error(ERROR_BUFFER_OVERFLOW);
                return 0;
            }
        }
    }
    return (DWORD)bytes;
}

static WINAPI DWORD tt_GetConsoleAliasesLengthW(const WCHAR *exe_name)
{
    if (!exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string ew;
    if (!tt_probe_copy_wstr(exe_name, ew)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    std::u16string ek = to_lower_u16(ew);
    tt::SysvScopedLock lk(g_con_ext_lock);
    auto it = g_con_aliases.find(ek);
    if (it == g_con_aliases.end()) return 0;
    size_t bytes = 0;
    for (const auto &[_, kv] : it->second) {
        size_t c1 = 0, c2 = 0, chars = 0;
        if (!tt::checked_add(kv.first.size(), (size_t)1u, &c1) ||
            !tt::checked_add(kv.second.size(), (size_t)1u, &c2) ||
            !tt::checked_add(c1, c2, &chars) ||
            !add_console_wchars(bytes, chars)) { /* "src=tgt\0" */
            tt_set_last_error(ERROR_BUFFER_OVERFLOW);
            return 0;
        }
    }
    return (DWORD)bytes;
}

static WINAPI DWORD tt_GetConsoleAliasesLengthA(const char *exe_name)
{
    if (!exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::string es;
    if (!tt_probe_copy_astr(exe_name, es)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    tt::A16 we(es.c_str());
    if (!we.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::u16string ek = to_lower_u16(wptr_to_u16(we.c_str()));
    std::vector<std::pair<std::u16string, std::u16string>> items;
    {
        tt::SysvScopedLock lk(g_con_ext_lock);
        auto it = g_con_aliases.find(ek);
        if (it == g_con_aliases.end()) return 0;
        if (tt::try_vec_grow(items, it->second.size())) {
            for (const auto &[_, kv] : it->second) {
                std::u16string k1, k2;
                if (!tt::try_str_reserve(k1, kv.first.size()) || !tt::try_str_reserve(k2, kv.second.size())) break;
                k1 = kv.first; k2 = kv.second;
                items.emplace_back(std::move(k1), std::move(k2));
            }
        }
    }
    size_t bytes = 0;
    for (const auto &kv : items) {
        std::string a1, a2;
        if (tt_u16_to_acp(kv.first, a1) && tt_u16_to_acp(kv.second, a2)) {
            size_t c1 = 0, c2 = 0, entry = 0;
            if (!tt::checked_add(a1.size(), (size_t)1u, &c1) ||
                !tt::checked_add(a2.size(), (size_t)1u, &c2) ||
                !tt::checked_add(c1, c2, &entry) ||
                !add_console_len_bytes(bytes, entry)) {
                tt_set_last_error(ERROR_BUFFER_OVERFLOW);
                return 0;
            }
        }
    }
    return (DWORD)bytes;
}

static void expunge_console_command_history_impl(const std::u16string &ew)
{
    std::u16string ek = to_lower_u16(ew);
    tt::SysvScopedLock lk(g_con_ext_lock);
    g_con_history.erase(ek);
}

static WINAPI void tt_ExpungeConsoleCommandHistoryW(const WCHAR *exe_name)
{
    if (!exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return; }
    std::u16string ew;
    if (!tt_probe_copy_wstr(exe_name, ew) || ew.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return; }
    expunge_console_command_history_impl(ew);
}

static WINAPI void tt_ExpungeConsoleCommandHistoryA(const char *exe_name)
{
    if (!exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return; }
    std::string es;
    if (!tt_probe_copy_astr(exe_name, es) || es.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return; }
    tt::A16 we(es.c_str());
    if (!we.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return; }
    expunge_console_command_history_impl(wptr_to_u16(we.c_str()));
}

static WINAPI DWORD tt_GetConsoleCommandHistoryLengthW(const WCHAR *exe_name)
{
    if (!exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string ew;
    if (!tt_probe_copy_wstr(exe_name, ew)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    std::u16string ek = to_lower_u16(ew);
    tt::SysvScopedLock lk(g_con_ext_lock);
    auto it = g_con_history.find(ek);
    if (it == g_con_history.end()) return 0;
    size_t bytes = 0;
    for (const auto &line : it->second) {
        size_t n1 = 0;
        if (!tt::checked_add(line.size(), (size_t)1u, &n1) || !add_console_wchars(bytes, n1)) {
            tt_set_last_error(ERROR_BUFFER_OVERFLOW);
            return 0;
        }
    }
    return (DWORD)bytes;
}

static WINAPI DWORD tt_GetConsoleCommandHistoryLengthA(const char *exe_name)
{
    if (!exe_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::string es;
    if (!tt_probe_copy_astr(exe_name, es)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    tt::A16 we(es.c_str());
    if (!we.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::u16string ek = to_lower_u16(wptr_to_u16(we.c_str()));
    std::vector<std::u16string> lines;
    {
        tt::SysvScopedLock lk(g_con_ext_lock);
        auto it = g_con_history.find(ek);
        if (it == g_con_history.end()) return 0;
        lines = it->second;
    }
    size_t bytes = 0;
    for (const auto &line : lines) {
        std::string a;
        if (tt_u16_to_acp(line, a)) {
            size_t n1 = 0;
            if (!tt::checked_add(a.size(), (size_t)1u, &n1) || !add_console_len_bytes(bytes, n1)) {
                tt_set_last_error(ERROR_BUFFER_OVERFLOW);
                return 0;
            }
        }
    }
    return (DWORD)bytes;
}

static WINAPI DWORD tt_GetConsoleCommandHistoryW(WCHAR *buf, DWORD buf_bytes, const WCHAR *exe_name)
{
    if (!exe_name || (buf_bytes && !buf) || buf_bytes > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (buf_bytes && !tt_probe_write(buf, buf_bytes)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    std::u16string ew;
    if (!tt_probe_copy_wstr(exe_name, ew)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    std::u16string ek = to_lower_u16(ew);
    std::vector<std::u16string> lines;
    {
        tt::SysvScopedLock lk(g_con_ext_lock);
        auto it = g_con_history.find(ek);
        if (it == g_con_history.end()) return 0;
        if (!tt::try_vec_grow(lines, it->second.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        for (const auto &s : it->second) {
            std::u16string cp;
            if (!tt::try_str_reserve(cp, s.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            cp = s;
            lines.push_back(std::move(cp));
        }
    }
    DWORD written = 0;
    for (const auto &line : lines) {
        DWORD need = (DWORD)((line.size() + 1) * sizeof(WCHAR));
        if (need > buf_bytes - written) { tt_set_last_error(ERROR_BUFFER_OVERFLOW); return 0; }
        if (!tt_poke_copy((uint8_t *)buf + written, line.c_str(), need)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        written += need;
    }
    return written;
}

static WINAPI DWORD tt_GetConsoleCommandHistoryA(char *buf, DWORD buf_bytes, const char *exe_name)
{
    if (!exe_name || (buf_bytes && !buf) || buf_bytes > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (buf_bytes && !tt_probe_write(buf, buf_bytes)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    std::string es;
    if (!tt_probe_copy_astr(exe_name, es)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    tt::A16 we(es.c_str());
    if (!we.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::u16string ek = to_lower_u16(wptr_to_u16(we.c_str()));
    std::vector<std::u16string> lines;
    {
        tt::SysvScopedLock lk(g_con_ext_lock);
        auto it = g_con_history.find(ek);
        if (it == g_con_history.end()) return 0;
        if (!tt::try_vec_grow(lines, it->second.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        for (const auto &s : it->second) {
            std::u16string cp;
            if (!tt::try_str_reserve(cp, s.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            cp = s;
            lines.push_back(std::move(cp));
        }
    }
    DWORD written = 0;
    for (const auto &line : lines) {
        std::string a;
        if (!tt_u16_to_acp(line, a)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        DWORD need = (DWORD)(a.size() + 1);
        if (need > buf_bytes - written) { tt_set_last_error(ERROR_BUFFER_OVERFLOW); return 0; }
        if (!tt_poke_copy(buf + written, a.c_str(), need)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        written += need;
    }
    return written;
}

static WINAPI BOOL tt_GetConsoleInputExeNameW(DWORD buf_chars, WCHAR *buf)
{
    std::u16string cur;
    {
        tt::SysvScopedLock lk(g_con_ext_lock);
        cur = get_console_input_exe_locked();
    }
    if (!buf || buf_chars <= cur.size()) {
        tt_set_last_error(ERROR_BUFFER_OVERFLOW);
        return TRUE; /* Win11: returns TRUE with ERROR_BUFFER_OVERFLOW when buffer too small */
    }
    size_t copy_bytes = (cur.size() + 1) * sizeof(WCHAR);
    if (!tt_probe_write(buf, copy_bytes) || !tt_poke_copy(buf, cur.c_str(), copy_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetConsoleInputExeNameA(DWORD buf_chars, char *buf)
{
    std::u16string cur;
    {
        tt::SysvScopedLock lk(g_con_ext_lock);
        cur = get_console_input_exe_locked();
    }
    std::string a;
    if (!tt_u16_to_acp(cur, a)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!buf || buf_chars <= a.size()) {
        tt_set_last_error(ERROR_BUFFER_OVERFLOW);
        return TRUE; /* Win11: returns TRUE with ERROR_BUFFER_OVERFLOW when buffer too small */
    }
    if (!tt_probe_write(buf, a.size() + 1) || !tt_poke_copy(buf, a.c_str(), a.size() + 1)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static BOOL set_console_input_exe_name_impl(std::u16string s)
{
    if (s.empty() || s.size() >= 256) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock lk(g_con_ext_lock);
    g_con_input_exe = std::move(s);
    return TRUE;
}

static WINAPI BOOL tt_SetConsoleInputExeNameW(const WCHAR *name)
{
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string s;
    if (!tt_probe_copy_wstr(name, s)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return set_console_input_exe_name_impl(std::move(s));
}

static WINAPI BOOL tt_SetConsoleInputExeNameA(const char *name)
{
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ns;
    if (!tt_probe_copy_astr(name, ns)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt::A16 w(ns.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return set_console_input_exe_name_impl(wptr_to_u16(w.c_str()));
}

static WINAPI BOOL tt_ReadConsoleInputExW(HANDLE h, void *buf, DWORD len, DWORD *read_out, WORD flags)
{
    if (flags & ~0x3u /* CONSOLE_READ_NOREMOVE | CONSOLE_READ_NOWAIT */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!read_out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_probe_write(read_out, sizeof(*read_out))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }

    if (flags & 0x1u /* CONSOLE_READ_NOREMOVE */) {
        static void *s_peek, *s_wait;
        auto pPeek = k32_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(&s_peek, "PeekConsoleInputW");
        if (!pPeek) return FALSE;
        for (;;) {
            if (!pPeek(h, buf, len, read_out)) return FALSE;
            DWORD rd = 0;
            if (!tt_peek_copy(&rd, read_out, sizeof rd)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            if (rd > 0 || (flags & 0x2u /* CONSOLE_READ_NOWAIT */) || len == 0) return TRUE;
            auto pWait = k32_fn<DWORD (WINAPI *)(HANDLE, DWORD)>(&s_wait, "WaitForSingleObject");
            if (!pWait || pWait(h, 0xFFFFFFFFu) != 0) return TRUE;
        }
    }
    if (flags & 0x2u /* CONSOLE_READ_NOWAIT */) {
        static void *s_num;
        auto pNum = k32_fn<BOOL (WINAPI *)(HANDLE, DWORD *)>(&s_num, "GetNumberOfConsoleInputEvents");
        DWORD avail = 0;
        if (pNum && pNum(h, &avail) && avail == 0) {
            if (!tt_poke(read_out, (DWORD)0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            return TRUE;
        }
    }
    static void *s_rci;
    auto pRCI = k32_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(&s_rci, "ReadConsoleInputW");
    return pRCI ? pRCI(h, buf, len, read_out) : FALSE;
}

static WINAPI BOOL tt_ReadConsoleInputExA(HANDLE h, void *buf, DWORD len, DWORD *read_out, WORD flags)
{
    if (flags & ~0x3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!read_out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_probe_write(read_out, sizeof(*read_out))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }

    if (flags & 0x1u) {
        static void *s_peek, *s_wait;
        auto pPeek = k32_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(&s_peek, "PeekConsoleInputA");
        if (!pPeek) return FALSE;
        for (;;) {
            if (!pPeek(h, buf, len, read_out)) return FALSE;
            DWORD rd = 0;
            if (!tt_peek_copy(&rd, read_out, sizeof rd)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            if (rd > 0 || (flags & 0x2u) || len == 0) return TRUE;
            auto pWait = k32_fn<DWORD (WINAPI *)(HANDLE, DWORD)>(&s_wait, "WaitForSingleObject");
            if (!pWait || pWait(h, 0xFFFFFFFFu) != 0) return TRUE;
        }
    }
    if (flags & 0x2u) {
        static void *s_num;
        auto pNum = k32_fn<BOOL (WINAPI *)(HANDLE, DWORD *)>(&s_num, "GetNumberOfConsoleInputEvents");
        DWORD avail = 0;
        if (pNum && pNum(h, &avail) && avail == 0) {
            if (!tt_poke(read_out, (DWORD)0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            return TRUE;
        }
    }
    static void *s_rci;
    auto pRCI = k32_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *)>(&s_rci, "ReadConsoleInputA");
    return pRCI ? pRCI(h, buf, len, read_out) : FALSE;
}

/* PseudoConsole (HPCON): real object storing duplicated input/output pipes, dimensions,
 * input pump (CTC-2: 0x03 -> CTRL_C_EVENT with ENABLE_PROCESSED_INPUT), and attached children (SCM-11) */
struct PconChild {
    pid_t pid;
    int pidfd;
};
struct PseudoConsoleObj {
    DWORD magic;
    SHORT cols, rows;
    DWORD flags;
    HANDLE input;
    HANDLE output;
    tt::Ref input_obj;
    tt::Ref output_obj;
    int in_fd = -1;
    int child_in_r = -1;
    int child_in_w = -1;
    int stop_efd = -1;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<PconChild> children;
    int con_shm_fd = -1;
    int con_shm_pidfd = -1;
    tt_console_shm *con_shm = nullptr;
    bool pump_started = false;
    pthread_t pump_tid = {};
    ~PseudoConsoleObj()
    {
        if (con_shm) munmap(con_shm, sizeof(tt_console_shm));
        if (con_shm_fd >= 0) close(con_shm_fd);
        if (con_shm_pidfd >= 0) close(con_shm_pidfd);
        for (const PconChild &ch : children) if (ch.pidfd >= 0) close(ch.pidfd);
        if (child_in_w >= 0) close(child_in_w);
        if (child_in_r >= 0) close(child_in_r);
        if (in_fd >= 0) close(in_fd);
        if (stop_efd >= 0) close(stop_efd);
        pthread_mutex_destroy(&mu);
    }
};
static constexpr DWORD HPCON_MAGIC = 0x50434F4Eu;
static pthread_mutex_t g_hpcon_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<PseudoConsoleObj *> g_hpcons;

static bool pcon_pidfd_alive(int pfd)
{
    if (pfd < 0) return false;
    struct pollfd pf = { pfd, POLLIN, 0 };
    int r;
    do { r = poll(&pf, 1, 0); } while (r < 0 && errno == EINTR);
    return r == 0;
}

static void pcon_prune_dead_locked(PseudoConsoleObj *pc)
{
    size_t dst = 0;
    for (size_t i = 0; i < pc->children.size(); i++) {
        if (pcon_pidfd_alive(pc->children[i].pidfd)) {
            pc->children[dst++] = pc->children[i];
        } else if (pc->children[i].pidfd >= 0) {
            close(pc->children[i].pidfd);
        }
    }
    pc->children.resize(dst);
}

static void pcon_fetch_shm(PseudoConsoleObj *pc)
{
    std::vector<PconChild> live;
    {
        tt::SysvScopedLock lk(pc->mu);
        if (pc->con_shm && pcon_pidfd_alive(pc->con_shm_pidfd)) return;
        pcon_prune_dead_locked(pc);
        if (tt::try_vec_grow(live, pc->children.size())) {
            for (size_t i = pc->children.size(); i--; ) {
                const PconChild &ch = pc->children[i];
                int d = fcntl(ch.pidfd, F_DUPFD_CLOEXEC, 3);
                if (d >= 0) live.push_back({ ch.pid, d });
            }
        }
    }
    int chosen_idx = -1;
    int chosen_fd = -1;
    tt_console_shm *chosen_shm = nullptr;
    for (size_t i = 0; i < live.size(); i++) {
        if (!pcon_pidfd_alive(live[i].pidfd)) continue;
        int fd = tt_hbroker_console_fd(live[i].pid, nullptr);
        if (fd < 0) continue;
        /* Re-verify pidfd is still alive after hbroker call to eliminate PID-reuse TOCTOU */
        if (!pcon_pidfd_alive(live[i].pidfd)) { close(fd); continue; }
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(tt_console_shm)) {
            close(fd);
            continue;
        }
        void *m = mmap(nullptr, sizeof(tt_console_shm), PROT_READ, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) { close(fd); continue; }
        auto *shm = (tt_console_shm *)m;
        if (shm->magic != TT_CONSOLE_SHM_MAGIC) {
            munmap(m, sizeof(tt_console_shm));
            close(fd);
            continue;
        }
        chosen_idx = (int)i;
        chosen_fd = fd;
        chosen_shm = shm;
        break;
    }
    if (chosen_shm) {
        tt_console_shm *old_shm = nullptr;
        int old_fd = -1, old_pfd = -1;
        {
            tt::SysvScopedLock lk(pc->mu);
            old_shm = pc->con_shm;
            old_fd = pc->con_shm_fd;
            old_pfd = pc->con_shm_pidfd;
            pc->con_shm = chosen_shm;
            pc->con_shm_fd = chosen_fd;
            pc->con_shm_pidfd = live[(size_t)chosen_idx].pidfd;
            live[(size_t)chosen_idx].pidfd = -1;
        }
        if (old_shm) munmap(old_shm, sizeof(tt_console_shm));
        if (old_fd >= 0) close(old_fd);
        if (old_pfd >= 0) close(old_pfd);
    }
    for (const PconChild &ch : live) if (ch.pidfd >= 0) close(ch.pidfd);
}

static bool pcon_processed_input(PseudoConsoleObj *pc)
{
    pcon_fetch_shm(pc);
    tt::SysvScopedLock lk(pc->mu);
    if (!pc->con_shm) return true;   /* default console input mode (0x1F7) has ENABLE_PROCESSED_INPUT */
    return (__atomic_load_n(&pc->con_shm->in_mode, __ATOMIC_ACQUIRE) & 1u) != 0;
}

static void pcon_signal_attached(PseudoConsoleObj *pc, int sig)
{
    pcon_fetch_shm(pc);
    std::vector<PconChild> snap;
    int shm_fd = -1;
    std::vector<uint32_t> extra_pids;
    {
        tt::SysvScopedLock lk(pc->mu);
        pcon_prune_dead_locked(pc);
        if (tt::try_vec_grow(snap, pc->children.size())) {
            for (const PconChild &ch : pc->children) {
                int d = ch.pidfd >= 0 ? fcntl(ch.pidfd, F_DUPFD_CLOEXEC, 3) : -1;
                if (d >= 0) snap.push_back({ ch.pid, d });
            }
        }
        if (pc->con_shm && pc->con_shm_fd >= 0) {
            shm_fd = fcntl(pc->con_shm_fd, F_DUPFD_CLOEXEC, 3);
            if (tt::try_vec_grow(extra_pids, TT_CONSOLE_SHM_MAXPIDS)) {
                for (size_t i = 0; i < TT_CONSOLE_SHM_MAXPIDS; i++) {
                    uint32_t p = __atomic_load_n(&pc->con_shm->pids[i], __ATOMIC_ACQUIRE);
                    if (p && p != (uint32_t)getpid()) extra_pids.push_back(p);
                }
            }
        }
    }
    siginfo_t si = {};
    si.si_signo = sig;
    si.si_code = SI_QUEUE;
    si.si_pid = getpid();
    si.si_uid = getuid();
    si.si_value.sival_int = TT_CTRL_SIGVAL;
    siginfo_t *sip = (sig == SIGINT) ? &si : nullptr;

    std::vector<pid_t> signaled;
    bool any_direct = false;
    for (const PconChild &ch : snap) {
        if (syscall(SYS_pidfd_send_signal, ch.pidfd, sig, sip, 0) == 0) {
            any_direct = true;
            signaled.push_back(ch.pid);
        }
        close(ch.pidfd);
    }
    struct stat base_st = {};
    if (shm_fd >= 0 && (sig == SIGHUP || !any_direct) && !extra_pids.empty() && fstat(shm_fd, &base_st) == 0) {
        for (uint32_t pid : extra_pids) {
            if (std::find(signaled.begin(), signaled.end(), (pid_t)pid) != signaled.end()) continue;
            /* Open pidfd BEFORE verifying console shm via hbroker so PID cannot be recycled in between */
            int opfd = (int)syscall(SYS_pidfd_open, (pid_t)pid, 0);
            if (opfd < 0) continue;
            int cfd = tt_hbroker_console_fd((pid_t)pid, nullptr);
            struct stat st2 = {};
            bool same = (cfd >= 0 && fstat(cfd, &st2) == 0 &&
                         st2.st_dev == base_st.st_dev && st2.st_ino == base_st.st_ino &&
                         pcon_pidfd_alive(opfd));
            if (cfd >= 0) close(cfd);
            if (same) {
                syscall(SYS_pidfd_send_signal, opfd, sig, sip, 0);
                signaled.push_back((pid_t)pid);
            }
            close(opfd);
        }
    }
    if (shm_fd >= 0) close(shm_fd);
}

static bool pcon_write_child_in(PseudoConsoleObj *pc, const char *data, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(pc->child_in_w, data + off, len - off);
        if (w > 0) { off += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pf[2] = { { pc->child_in_w, POLLOUT, 0 }, { pc->stop_efd, POLLIN, 0 } };
            int pr = tt_poll_eintr(pf, 2, -1);
            if (pr <= 0 || (pf[1].revents & POLLIN) || (pf[0].revents & (POLLERR | POLLHUP | POLLNVAL)))
                return false;
            continue;
        }
        return false;
    }
    return true;
}

static void *pcon_pump_main(void *arg)
{
    tt_own_thread own;
    auto *pc = (PseudoConsoleObj *)arg;
    char buf[2048];
    for (;;) {
        struct pollfd pf[2] = { { pc->in_fd, POLLIN, 0 }, { pc->stop_efd, POLLIN, 0 } };
        int pr = tt_poll_eintr(pf, 2, -1);
        if (pr <= 0 || (pf[1].revents & POLLIN)) break;
        if (pf[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            bool eof = false;
            for (;;) {
                bool rest = false;
                ssize_t n = ::tt_pipe_raw_read(pc->in_fd, buf, sizeof buf, &rest);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                if (n <= 0) { eof = true; break; }
                const char *p = buf;
                const char *end = buf + n;
                const char *hit = (const char *)memchr(p, 0x03, (size_t)(end - p));
                if (!hit) {
                    if (!pcon_write_child_in(pc, p, (size_t)(end - p))) { eof = true; break; }
                } else {
                    while (p < end) {
                        const char *c3 = (const char *)memchr(p, 0x03, (size_t)(end - p));
                        if (!c3) {
                            if (!pcon_write_child_in(pc, p, (size_t)(end - p))) { eof = true; break; }
                            break;
                        }
                        if (c3 > p && !pcon_write_child_in(pc, p, (size_t)(c3 - p))) { eof = true; break; }
                        if (pcon_processed_input(pc)) {
                            pcon_signal_attached(pc, SIGINT);
                        } else {
                            char ch = 0x03;
                            if (!pcon_write_child_in(pc, &ch, 1)) { eof = true; break; }
                        }
                        p = c3 + 1;
                    }
                    if (eof) break;
                }
                if (!rest) break;
            }
            if (eof) {
                if (pc->child_in_w >= 0) { close(pc->child_in_w); pc->child_in_w = -1; }
                break;
            }
        }
    }
    return nullptr;
}

static WINAPI HRESULT tt_CreatePseudoConsole(DWORD size_coord, HANDLE input, HANDLE output, DWORD flags, void **out_hpcon)
{
    SHORT cols = (SHORT)(size_coord & 0xFFFFu);
    SHORT rows = (SHORT)((size_coord >> 16) & 0xFFFFu);
    /* an empty size is refused, a negative one not (Windows: conpty checks for 0 here, ResizePseudoConsole for < 0) */
    if (!cols || !rows || !out_hpcon || !tt_probe_write(out_hpcon, sizeof(*out_hpcon)) ||
        !tt_poke(out_hpcon, (void *)nullptr))
        return (HRESULT)0x80070057; /* E_INVALIDARG */
    if (!input || input == INVALID_HANDLE_VALUE || !output || output == INVALID_HANDLE_VALUE)
        return (HRESULT)0x80070057; /* E_INVALIDARG */

    DWORD saved_gle = tt_get_last_error();
    HANDLE din = nullptr, dout = nullptr;
    if (!tt_duplicate_handle_internal((HANDLE)(LONG_PTR)-1, input, (HANDLE)(LONG_PTR)-1, &din, 0, FALSE, 2)) {
        DWORD err = tt_get_last_error();
        tt_set_last_error(saved_gle);
        return (HRESULT)(0x80070000u | (err & 0xFFFFu));
    }
    tt::Ref din_obj = tt::handle(din, 0);
    if (!tt_duplicate_handle_internal((HANDLE)(LONG_PTR)-1, output, (HANDLE)(LONG_PTR)-1, &dout, 0, FALSE, 2)) {
        DWORD err = tt_get_last_error();
        if (din_obj) tt_handle_close_if(din, din_obj.get());
        tt_set_last_error(saved_gle);
        return (HRESULT)(0x80070000u | (err & 0xFFFFu));
    }
    tt::Ref dout_obj = tt::handle(dout, 0);
    if (flags & ~0x1u /* PSEUDOCONSOLE_INHERIT_CURSOR */) {
        if (din_obj) tt_handle_close_if(din, din_obj.get());
        if (dout_obj) tt_handle_close_if(dout, dout_obj.get());
        return (HRESULT)0x80070057;
    }

    auto *pc = new (std::nothrow) PseudoConsoleObj();
    if (!pc) {
        if (din_obj) tt_handle_close_if(din, din_obj.get());
        if (dout_obj) tt_handle_close_if(dout, dout_obj.get());
        return (HRESULT)0x8007000E;
    }
    pc->magic = HPCON_MAGIC;
    pc->cols = cols;
    pc->rows = rows;
    pc->flags = flags;
    pc->input = din;
    pc->output = dout;
    pc->input_obj = std::move(din_obj);
    pc->output_obj = std::move(dout_obj);

    tt::Ref oin = tt::handle(din, TT_OBJ_FILE);
    tt::Ref oout = tt::handle(dout, TT_OBJ_FILE);
    if (oin && oin->u.file.pipe) ::tt_pipe_shared(oin.get());
    if (oout && oout->u.file.pipe) ::tt_pipe_shared(oout.get());
    if (oin && oin->u.file.fd >= 0) {
        int cp[2] = { -1, -1 };
        int dup_in = fcntl(oin->u.file.fd, F_DUPFD_CLOEXEC, 3);
        int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (dup_in >= 0 && efd >= 0 && pipe2(cp, O_CLOEXEC) == 0) {
            fcntl(cp[1], F_SETFL, O_NONBLOCK);
            pc->in_fd = dup_in;
            pc->stop_efd = efd;
            pc->child_in_r = cp[0];
            pc->child_in_w = cp[1];
        } else {
            if (dup_in >= 0) close(dup_in);
            if (efd >= 0) close(efd);
            if (cp[0] >= 0) close(cp[0]);
            if (cp[1] >= 0) close(cp[1]);
        }
    }
    bool hp_ok = false;
    {
        tt::SysvScopedLock lk(g_hpcon_lock);
        if (tt::try_vec_grow(g_hpcons, g_hpcons.size() + 1)) {
            g_hpcons.push_back(pc);
            hp_ok = true;
        }
    }
    if (!hp_ok) {
        if (pc->input && pc->input_obj) tt_handle_close_if(pc->input, pc->input_obj.get());
        if (pc->output && pc->output_obj) tt_handle_close_if(pc->output, pc->output_obj.get());
        delete pc;
        return (HRESULT)0x8007000Eu; /* E_OUTOFMEMORY */
    }
    if (!tt_poke(out_hpcon, (void *)pc)) {
        bool removed = false;
        {
            tt::SysvScopedLock lk(g_hpcon_lock);
            auto it = std::find(g_hpcons.begin(), g_hpcons.end(), pc);
            if (it != g_hpcons.end()) {
                *it = g_hpcons.back();
                g_hpcons.pop_back();
                pc->magic = 0;
                removed = true;
            }
        }
        if (removed) {
            if (pc->pump_started) {
                if (pc->stop_efd >= 0) {
                    uint64_t one = 1;
                    ssize_t r;
                    do { r = write(pc->stop_efd, &one, sizeof one); } while (r < 0 && errno == EINTR);
                }
                pthread_join(pc->pump_tid, nullptr);
            }
            if (pc->input && pc->input_obj) tt_handle_close_if(pc->input, pc->input_obj.get());
            if (pc->output && pc->output_obj) tt_handle_close_if(pc->output, pc->output_obj.get());
            delete pc;
        }
        return (HRESULT)0x80004003u; /* E_POINTER */
    }
    return S_OK;
}

static WINAPI HRESULT tt_ResizePseudoConsole(void *hpcon, DWORD size_coord)
{
    SHORT cols = (SHORT)(size_coord & 0xFFFFu);
    SHORT rows = (SHORT)((size_coord >> 16) & 0xFFFFu);
    if (cols < 0 || rows < 0 || !hpcon) return (HRESULT)0x80070057;   /* 0x0 is taken (Windows) */
    tt::ScopedLock lk(g_hpcon_lock);
    auto *pc = (PseudoConsoleObj *)hpcon;
    if (std::find(g_hpcons.begin(), g_hpcons.end(), pc) == g_hpcons.end() || pc->magic != HPCON_MAGIC) return (HRESULT)0x80070006; /* E_HANDLE */
    pc->cols = cols;
    pc->rows = rows;
    return S_OK;
}

static WINAPI void tt_ClosePseudoConsole(void *hpcon)
{
    PseudoConsoleObj *pc = nullptr;
    {
        tt::SysvScopedLock lk(g_hpcon_lock);
        auto it = std::find(g_hpcons.begin(), g_hpcons.end(), (PseudoConsoleObj *)hpcon);
        if (it == g_hpcons.end()) return;
        pc = *it;
        *it = g_hpcons.back();
        g_hpcons.pop_back();
        pc->magic = 0;
    }
    if (pc->pump_started) {
        if (pc->stop_efd >= 0) {
            uint64_t one = 1;
            ssize_t r;
            do { r = write(pc->stop_efd, &one, sizeof one); } while (r < 0 && errno == EINTR);
        }
        pthread_join(pc->pump_tid, nullptr);
    }
    if (pc->input && pc->input_obj) tt_handle_close_if(pc->input, pc->input_obj.get());
    if (pc->output && pc->output_obj) tt_handle_close_if(pc->output, pc->output_obj.get());
    /* SCM-11: deliver CTRL_CLOSE_EVENT (SIGHUP) to all processes attached to the closed pseudo-console */
    pcon_signal_attached(pc, SIGHUP);
    delete pc;
}

} /* namespace */
bool tt_pseudoconsole_dims(void *hpcon, SHORT *cols, SHORT *rows)
{
    if (!hpcon) return false;
    tt::SysvScopedLock lk(g_hpcon_lock);
    auto *pc = (PseudoConsoleObj *)hpcon;
    if (std::find(g_hpcons.begin(), g_hpcons.end(), pc) == g_hpcons.end() || pc->magic != HPCON_MAGIC) return false;
    if (cols) *cols = pc->cols;
    if (rows) *rows = pc->rows;
    return true;
}
bool tt_pseudoconsole_export_fds(void *hpcon, SHORT *cols, SHORT *rows, int *in_fd_out, int *out_fd_out)
{
    if (in_fd_out) *in_fd_out = -1;
    if (out_fd_out) *out_fd_out = -1;
    if (!hpcon) return false;
    tt::Ref oin, oout;
    int child_in_r = -1;
    {
        tt::SysvScopedLock lk(g_hpcon_lock);
        auto *pc = (PseudoConsoleObj *)hpcon;
        if (std::find(g_hpcons.begin(), g_hpcons.end(), pc) == g_hpcons.end() || pc->magic != HPCON_MAGIC) return false;
        if (cols) *cols = pc->cols;
        if (rows) *rows = pc->rows;
        oin = tt::handle(pc->input, TT_OBJ_FILE);
        oout = tt::handle(pc->output, TT_OBJ_FILE);
        if (pc->child_in_r >= 0) child_in_r = fcntl(pc->child_in_r, F_DUPFD_CLOEXEC, 3);
    }
    extern void tt_pipe_shared(tt_object *o);
    if (oin && oin->u.file.pipe) tt_pipe_shared(oin.get());
    if (oout && oout->u.file.pipe) tt_pipe_shared(oout.get());
    if (in_fd_out) {
        if (child_in_r >= 0) *in_fd_out = child_in_r;
        else if (oin && oin->u.file.fd >= 0) *in_fd_out = fcntl(oin->u.file.fd, F_DUPFD_CLOEXEC, 3);
    } else if (child_in_r >= 0) {
        close(child_in_r);
    }
    if (out_fd_out && oout && oout->u.file.fd >= 0)
        *out_fd_out = fcntl(oout->u.file.fd, F_DUPFD_CLOEXEC, 3);
    return true;
}
void tt_pseudoconsole_attach_child(void *hpcon, pid_t child_pid, int child_pidfd)
{
    if (!hpcon || child_pid <= 0 || child_pidfd < 0) return;
    tt::SysvScopedLock lk(g_hpcon_lock);
    auto *pc = (PseudoConsoleObj *)hpcon;
    if (std::find(g_hpcons.begin(), g_hpcons.end(), pc) == g_hpcons.end() || pc->magic != HPCON_MAGIC) return;
    int dup_pfd = fcntl(child_pidfd, F_DUPFD_CLOEXEC, 3);
    if (dup_pfd < 0) return;
    {
        tt::SysvScopedLock cl(pc->mu);
        pcon_prune_dead_locked(pc);
        if (tt::try_vec_grow(pc->children, pc->children.size() + 1)) {
            pc->children.push_back({ child_pid, dup_pfd });
            dup_pfd = -1;
        }
    }
    if (dup_pfd >= 0) close(dup_pfd);
    if (!pc->pump_started && pc->in_fd >= 0 && pc->child_in_w >= 0 && pc->stop_efd >= 0) {
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 256 << 10);
        if (pthread_create(&pc->pump_tid, &attr, pcon_pump_main, pc) == 0)
            pc->pump_started = true;
        pthread_attr_destroy(&attr);
    }
}
namespace {

static WINAPI HANDLE tt_OpenConsoleW(const WCHAR *name, DWORD access, BOOL inherit, DWORD creation)
{
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    std::u16string nw;
    if (!tt_probe_copy_wstr(name, nw)) { tt_set_last_error(ERROR_NOACCESS); return INVALID_HANDLE_VALUE; }
    if (nw.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (creation != 0 && (creation < 1 || creation > 5)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    std::u16string low = to_lower_u16(nw);
    if (low != u"conin$" && low != u"conout$") {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    if (access & ~0xF31F01FFu) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }
    static void *s_cf;
    auto pCF = k32_fn<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>(&s_cf, "CreateFileW");
    struct { DWORD len; void *sd; BOOL inh; } sa = { sizeof(sa), nullptr, inherit };
    return pCF ? pCF((const WCHAR *)nw.c_str(), access, 3 /* FILE_SHARE_READ|WRITE */, &sa, creation ? creation : 3 /* OPEN_EXISTING */, 0, nullptr) : INVALID_HANDLE_VALUE;
}

static WINAPI BOOL tt_CloseConsoleHandle(HANDLE h)
{
    if (!tt_handle_close(h)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return TRUE;
}

static WINAPI HANDLE tt_DuplicateConsoleHandle(HANDLE src, DWORD access, BOOL inherit, DWORD opts)
{
    HANDLE dst = INVALID_HANDLE_VALUE;
    if (!tt_duplicate_handle_internal((HANDLE)(LONG_PTR)-1, src, (HANDLE)(LONG_PTR)-1, &dst, access, inherit, opts))
        return INVALID_HANDLE_VALUE;
    return dst;
}

static WINAPI BOOL tt_VerifyConsoleIoHandle(HANDLE h)
{
    /* Win8/10/11 (kernel32:console:1736): ConDrv console handles are kernel file handles; returns FALSE without touching LastError */
    (void)h;
    return FALSE;
}

static WINAPI HANDLE tt_GetConsoleInputWaitHandle(void)
{
    static void *s_gsh;
    auto pGSH = k32_fn<HANDLE (WINAPI *)(DWORD)>(&s_gsh, "GetStdHandle");
    return pGSH ? pGSH((DWORD)-10 /* STD_INPUT_HANDLE */) : INVALID_HANDLE_VALUE;
}

static WINAPI BOOL tt_SetConsoleDisplayMode(HANDLE h, DWORD flags, DWORD *new_dims)
{
    if (flags != 1u /* CONSOLE_FULLSCREEN_MODE */ && flags != 2u /* CONSOLE_WINDOWED_MODE */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (new_dims && !tt_probe_write(new_dims, sizeof(*new_dims))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (tt_console_kind(h) != 'o') { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    {
        tt::ScopedLock lk(g_con_ext_lock);
        g_con_display_mode = (flags == 1u) ? 1u : 0u;
    }
    if (new_dims && !tt_poke(new_dims, (DWORD)(80u | (25u << 16)))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetCurrentConsoleFontEx(HANDLE h, BOOL max_win, CONSOLE_FONT_INFOEX_K32 *info)
{
    (void)max_win;
    CONSOLE_FONT_INFOEX_K32 snap{};
    if (!info || !tt_probe_read_val(info, &snap) || snap.cbSize != sizeof(snap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (tt_console_kind(h) != 'o') { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    snap.FaceName[31] = 0;
    tt::SysvScopedLock lk(g_con_ext_lock);
    g_con_font = snap;
    g_con_font_custom = true;
    return TRUE;
}

static WINAPI DWORD tt_GetNumberOfConsoleFonts(void) { return 1; }

struct CONSOLE_FONT_INFO_K32 { DWORD nFont; SHORT X, Y; };
static WINAPI BOOL tt_GetConsoleFontInfo(HANDLE h, BOOL max_win, DWORD num_fonts, CONSOLE_FONT_INFO_K32 *fonts)
{
    if (tt_console_kind(h) != 'o') { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!num_fonts) return FALSE;   /* Win11: returns FALSE without modifying LastError */
    if (!fonts || !tt_probe_write(fonts, sizeof(*fonts))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int ww = 80, wh = 25, mw = 80, mh = 25;
    tt_console_get_win_dims(h, &ww, &wh, &mw, &mh);
    CONSOLE_FONT_INFO_K32 fi{};
    fi.nFont = 0;
    fi.X = (SHORT)(max_win ? mw : ww);
    fi.Y = (SHORT)(max_win ? mh : wh);
    if (!tt_poke_copy(fonts, &fi, sizeof fi)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetConsoleFont(HANDLE h, DWORD index)
{
    if (tt_console_kind(h) != 'o') { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (index != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static std::atomic<HANDLE> g_con_icon{nullptr};
static WINAPI BOOL tt_SetConsoleIcon(HANDLE icon)
{
    g_con_icon.store(icon, std::memory_order_relaxed);
    return TRUE;
}

static WINAPI BOOL tt_SetConsoleKeyShortcuts(BOOL set, BYTE reserve_keys, void *app_keys, DWORD num_keys)
{
    (void)set; (void)reserve_keys;
    if (num_keys && !app_keys) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_GetConsoleKeyboardLayoutNameA(char *buf)
{
    if (!buf || !tt_probe_write(buf, 9) || !tt_poke_copy(buf, "00000409", 9)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetConsoleKeyboardLayoutNameW(WCHAR *buf)
{
    static const WCHAR kl[9] = { '0','0','0','0','0','4','0','9',0 };
    if (!buf || !tt_probe_write(buf, sizeof kl) || !tt_poke_copy(buf, kl, sizeof kl)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_CtrlRoutine(void *arg)
{
    DWORD evt = (DWORD)(uintptr_t)arg;
    static void *s_gce;
    auto pGCE = k32_fn<BOOL (WINAPI *)(DWORD, DWORD)>(&s_gce, "GenerateConsoleCtrlEvent");
    if (pGCE && evt <= 6u) pGCE(evt, 0);
    return 0;
}

/* ============================================================================
 * 6. User-Mode Scheduling (UMS) APIs (registry-tracked & refcounted)
 * ============================================================================ */

struct UmsThreadCtx;
struct UmsCompletionList {
    HANDLE event = nullptr;
    tt::Ref event_obj;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    uint32_t refs = 1;
    UmsThreadCtx *head = nullptr;
    UmsCompletionList *retired_next = nullptr;
    ~UmsCompletionList() { pthread_mutex_destroy(&lock); }
};
struct UmsThreadCtx {
    void *user_ctx = nullptr;
    uint32_t refs = 1;
    BOOLEAN suspended = FALSE;
    BOOLEAN terminated = FALSE;
    UmsThreadCtx *next = nullptr;
};

static pthread_mutex_t g_ums_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<UmsCompletionList *> g_ums_lists;
static std::vector<UmsThreadCtx *> g_ums_ctxs;
static UmsCompletionList *g_retired_ums_lists = nullptr;
static thread_local UmsThreadCtx *g_tls_ums_cur = nullptr;
static void ums_list_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_ums_list_drain_hook, ums_list_drain_retired)

static UmsCompletionList *ums_list_acquire(void *p)
{
    auto *lst = (UmsCompletionList *)p;
    tt::SysvScopedLock lk(g_ums_lock);
    if (std::find(g_ums_lists.begin(), g_ums_lists.end(), lst) == g_ums_lists.end()) return nullptr;
    lst->refs++;
    return lst;
}

static void ums_list_destroy(UmsCompletionList *lst)
{
    if (lst->event && lst->event_obj) tt_handle_close_if(lst->event, lst->event_obj.get());
    lst->~UmsCompletionList();
    tt_heap_free(lst);
}

static void ums_list_repush_unwind(void *p)
{
    auto *rem = static_cast<UmsCompletionList *>(p);
    if (!rem) return;
    UmsCompletionList *tail = rem;
    while (tail->retired_next) tail = tail->retired_next;
    {
        tt::PlainLock lk(g_ums_lock);
        tail->retired_next = g_retired_ums_lists;
        __atomic_store_n(&g_retired_ums_lists, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_ums_list_drain_hook);
}

static void ums_list_drain_retired(void)
{
    if (tt_nosuspend || tt_unwind_ending || !tt_thread_has_teb()) {
        if (__atomic_load_n(&g_retired_ums_lists, __ATOMIC_ACQUIRE) != nullptr)
            tt_retire_drain_mark(&g_ums_list_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, ums_list_repush_unwind, true);
    UmsCompletionList *list = nullptr;
    {
        tt::SysvScopedLock lk(g_ums_lock);
        list = g_retired_ums_lists;
        __atomic_store_n(&g_retired_ums_lists, (UmsCompletionList *)nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        UmsCompletionList *nxt = list->retired_next;
        {
            tt::NoStop ns;
            repush.held(nxt);
            list->retired_next = nullptr;
        }
        ums_list_destroy(list);
        list = nxt;
    }
    repush.end();
}

static void ums_list_release(UmsCompletionList *lst)
{
    bool destroy = false;
    {
        tt::SysvScopedLock lk(g_ums_lock);
        if (lst->refs > 0 && --lst->refs == 0) destroy = true;
    }
    if (destroy) ums_list_destroy(lst);
}

template <typename Lk = tt::ScopedLock>
static UmsThreadCtx *ums_ctx_acquire(void *p)
{
    auto *ctx = (UmsThreadCtx *)p;
    Lk lk(g_ums_lock);
    if (std::find(g_ums_ctxs.begin(), g_ums_ctxs.end(), ctx) == g_ums_ctxs.end()) return nullptr;
    ctx->refs++;
    return ctx;
}

static void ums_ctx_destroy(UmsThreadCtx *ctx)
{
    ctx->~UmsThreadCtx();
    tt_heap_free(ctx);
}

template <typename Lk = tt::ScopedLock>
static void ums_ctx_release(UmsThreadCtx *ctx)
{
    bool destroy = false;
    {
        Lk lk(g_ums_lock);
        if (ctx->refs > 0 && --ctx->refs == 0) destroy = true;
    }
    if (destroy) ums_ctx_destroy(ctx);
}

static WINAPI BOOL tt_CreateUmsCompletionList(void **list_out)
{
    if (!list_out || !tt_probe_write(list_out, sizeof(*list_out)) || !tt_poke(list_out, (void *)nullptr)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    static void *s_ce;
    auto pCE = k32_fn<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>(&s_ce, "CreateEventW");
    HANDLE ev = pCE ? pCE(nullptr, TRUE, FALSE, nullptr) : nullptr;
    if (!ev) return FALSE;
    tt::Ref ev_obj = tt::handle(ev, TT_OBJ_EVENT);
    void *raw = tt_heap_alloc(sizeof(UmsCompletionList), false);
    if (!raw) {
        if (ev_obj) tt_handle_close_if(ev, ev_obj.get());
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    auto *lst = new (raw) UmsCompletionList{};
    lst->event = ev;
    lst->event_obj = std::move(ev_obj);
    lst->refs = 2; /* 1 for registry, 1 for this create call */
    bool reg_ok = false;
    {
        tt::SysvScopedLock lk(g_ums_lock);
        if (tt::try_vec_grow(g_ums_lists, g_ums_lists.size() + 1)) {
            g_ums_lists.push_back(lst);
            reg_ok = true;
        }
    }
    if (!reg_ok) {
        ums_list_destroy(lst);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    void *out_p = lst;
    if (!tt_poke_copy(list_out, &out_p, sizeof out_p)) {
        bool destroy = false;
        {
            tt::SysvScopedLock lk(g_ums_lock);
            bool removed = false;
            auto it = std::find(g_ums_lists.begin(), g_ums_lists.end(), lst);
            if (it != g_ums_lists.end()) {
                *it = g_ums_lists.back();
                g_ums_lists.pop_back();
                removed = true;
            }
            uint32_t drop = removed ? 2u : 1u;
            lst->refs = (lst->refs > drop) ? (lst->refs - drop) : 0u;
            destroy = (lst->refs == 0);
        }
        if (destroy) ums_list_destroy(lst);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    ums_list_release(lst);
    return TRUE;
}

static WINAPI BOOL tt_DeleteUmsCompletionList(void *list_ptr)
{
    UmsCompletionList *lst = nullptr;
    {
        tt::SysvScopedLock lk(g_ums_lock);
        auto it = std::find(g_ums_lists.begin(), g_ums_lists.end(), (UmsCompletionList *)list_ptr);
        if (it == g_ums_lists.end()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        lst = *it;
        if (lst->refs != 1) {
            tt_set_last_error(ERROR_BUSY);
            return FALSE;
        }
        {
            tt::SysvScopedLock llk(lst->lock);
            if (lst->head) {
                tt_set_last_error(ERROR_BUSY);
                return FALSE;
            }
        }
        *it = g_ums_lists.back();
        g_ums_lists.pop_back();
    }
    if (lst->event && lst->event_obj) tt_handle_close_if(lst->event, lst->event_obj.get());
    lst->~UmsCompletionList();
    tt_heap_free(lst);
    return TRUE;
}

static WINAPI BOOL tt_GetUmsCompletionListEvent(void *list_ptr, HANDLE *ev_out)
{
    if (!ev_out || !tt_probe_write(ev_out, sizeof(*ev_out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    UmsCompletionList *lst = ums_list_acquire(list_ptr);
    if (!lst) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    HANDLE ev = lst->event;
    ums_list_release(lst);
    if (!tt_poke(ev_out, ev)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static void undo_ums_list(void *p);

static WINAPI BOOL tt_DequeueUmsCompletionListItems(void *list_ptr, DWORD timeout_ms, void **item_out)
{
    if (!item_out || !tt_probe_write(item_out, sizeof(*item_out))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::UnwindUndo undo(nullptr, undo_ums_list, /*at_end=*/true);
    UmsCompletionList *lst = nullptr;
    {
        tt::NoStop ns;
        lst = ums_list_acquire(list_ptr);
        if (lst) undo.held(lst);
    }
    if (!lst) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }

    void *res = nullptr;
    HANDLE wait_ev = nullptr;
    {
        tt::SysvScopedLock lk(lst->lock);
        if (lst->head || timeout_ms == 0) {
            res = lst->head;
            lst->head = nullptr;
        } else {
            wait_ev = lst->event;
        }
    }
    if (wait_ev) {
        static void *s_wfso;
        auto pWait = k32_fn<DWORD (WINAPI *)(HANDLE, DWORD)>(&s_wfso, "WaitForSingleObject");
        if (pWait) pWait(wait_ev, timeout_ms);
        tt::SysvScopedLock lk(lst->lock);
        res = lst->head;
        lst->head = nullptr;
    }
    if (!tt_poke_copy(item_out, &res, sizeof res)) {
        if (res) {
            UmsThreadCtx *tail = static_cast<UmsThreadCtx *>(res);
            while (tail->next) tail = tail->next;
            tt::SysvScopedLock lk(lst->lock);
            tail->next = lst->head;
            lst->head = static_cast<UmsThreadCtx *>(res);
        }
        {
            tt::NoStop ns;
            undo.end();
            ums_list_release(lst);
        }
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    {
        tt::NoStop ns;
        undo.end();
        ums_list_release(lst);
    }
    if (!res) {
        if (timeout_ms == 0) return TRUE;
        if (timeout_ms != 0xFFFFFFFFu) {
            tt_set_last_error(ERROR_TIMEOUT);
            return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_CreateUmsThreadContext(void **ctx_out)
{
    if (!ctx_out || !tt_probe_write(ctx_out, sizeof(*ctx_out)) || !tt_poke(ctx_out, (void *)nullptr)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    void *raw = tt_heap_alloc(sizeof(UmsThreadCtx), false);
    if (!raw) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    auto *ctx = new (raw) UmsThreadCtx{};
    ctx->refs = 2; /* 1 for registry, 1 for this create call */
    bool reg_ok = false;
    {
        tt::SysvScopedLock lk(g_ums_lock);
        if (tt::try_vec_grow(g_ums_ctxs, g_ums_ctxs.size() + 1)) {
            g_ums_ctxs.push_back(ctx);
            reg_ok = true;
        }
    }
    if (!reg_ok) {
        ums_ctx_destroy(ctx);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    void *out_p = ctx;
    if (!tt_poke_copy(ctx_out, &out_p, sizeof out_p)) {
        bool destroy = false;
        {
            tt::SysvScopedLock lk(g_ums_lock);
            bool removed = false;
            auto it = std::find(g_ums_ctxs.begin(), g_ums_ctxs.end(), ctx);
            if (it != g_ums_ctxs.end()) {
                *it = g_ums_ctxs.back();
                g_ums_ctxs.pop_back();
                removed = true;
            }
            uint32_t drop = removed ? 2u : 1u;
            ctx->refs = (ctx->refs > drop) ? (ctx->refs - drop) : 0u;
            destroy = (ctx->refs == 0);
        }
        if (destroy) ums_ctx_destroy(ctx);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    ums_ctx_release<tt::SysvScopedLock>(ctx);
    return TRUE;
}

static WINAPI BOOL tt_DeleteUmsThreadContext(void *ctx_ptr)
{
    UmsThreadCtx *ctx = nullptr;
    {
        tt::SysvScopedLock lk(g_ums_lock);
        auto it = std::find(g_ums_ctxs.begin(), g_ums_ctxs.end(), (UmsThreadCtx *)ctx_ptr);
        if (it == g_ums_ctxs.end()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        ctx = *it;
        if (ctx->refs != 1) {
            tt_set_last_error(ERROR_BUSY);
            return FALSE;
        }
        *it = g_ums_ctxs.back();
        g_ums_ctxs.pop_back();
    }
    ctx->~UmsThreadCtx();
    tt_heap_free(ctx);
    return TRUE;
}

static WINAPI BOOL tt_QueryUmsThreadInformation(void *ctx_ptr, DWORD info_class, void *buf, ULONG len, ULONG *ret_len)
{
    if (ret_len && !tt_probe_write(ret_len, sizeof(*ret_len))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    UmsThreadCtx *ctx = ums_ctx_acquire<tt::SysvScopedLock>(ctx_ptr);
    if (!ctx) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BOOL ok = FALSE;
    switch (info_class) {
    case 1 /* UmsThreadUserContext */:
        if (ret_len && !tt_poke(ret_len, (ULONG)sizeof(void *))) {
            tt_set_last_error(ERROR_NOACCESS);
        } else if (!buf || len < sizeof(void *) || !tt_probe_write(buf, sizeof(void *))) {
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        } else if (!tt_poke_copy(buf, &ctx->user_ctx, sizeof(void *))) {
            tt_set_last_error(ERROR_NOACCESS);
        } else {
            ok = TRUE;
        }
        break;
    case 5 /* UmsThreadIsSuspended */:
    case 6 /* UmsThreadIsTerminated */: {
        BOOLEAN bval = (info_class == 5) ? ctx->suspended : ctx->terminated;
        if (ret_len && !tt_poke(ret_len, (ULONG)sizeof(BOOLEAN))) {
            tt_set_last_error(ERROR_NOACCESS);
        } else if (!buf || len < sizeof(BOOLEAN) || !tt_probe_write(buf, sizeof(BOOLEAN))) {
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        } else if (!tt_poke_copy(buf, &bval, sizeof(BOOLEAN))) {
            tt_set_last_error(ERROR_NOACCESS);
        } else {
            ok = TRUE;
        }
        break;
    }
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        break;
    }
    ums_ctx_release<tt::SysvScopedLock>(ctx);
    return ok;
}

static WINAPI BOOL tt_SetUmsThreadInformation(void *ctx_ptr, DWORD info_class, void *buf, ULONG len)
{
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    UmsThreadCtx *ctx = ums_ctx_acquire<tt::SysvScopedLock>(ctx_ptr);
    if (!ctx) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BOOL ok = FALSE;
    if (info_class == 1 /* UmsThreadUserContext */) {
        void *uval = nullptr;
        if (len != sizeof(void *) || !tt_probe_read(buf, sizeof(void *)) || !tt_peek_copy(&uval, buf, sizeof(void *))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
        } else {
            ctx->user_ctx = uval;
            ok = TRUE;
        }
    } else {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
    }
    ums_ctx_release<tt::SysvScopedLock>(ctx);
    return ok;
}

static WINAPI void *tt_GetCurrentUmsThread(void) { return g_tls_ums_cur; }

static WINAPI void *tt_GetNextUmsListItem(void *ctx_ptr)
{
    UmsThreadCtx *ctx = ums_ctx_acquire(ctx_ptr);
    if (!ctx) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    void *nxt = ctx->next;
    ums_ctx_release(ctx);
    return nxt;
}

struct UMS_SCHEDULER_STARTUP_INFO_K32 {
    ULONG UmsVersion;
    void *CompletionList;
    void (WINAPI *SchedulerProc)(DWORD, ULONG_PTR, void *);
    void *SchedulerParam;
};

static void undo_ums_list(void *p)
{
    auto *lst = static_cast<UmsCompletionList *>(p);
    if (!lst) return;
    /* at_end=true runs under tt_nosuspend >= 1 even on SEH/TLS teardown: PlainLock + retire only. */
    bool retired = false;
    {
        tt::PlainLock lk(g_ums_lock);
        if (lst->refs > 0 && --lst->refs == 0) {
            lst->retired_next = g_retired_ums_lists;
            __atomic_store_n(&g_retired_ums_lists, lst, __ATOMIC_RELEASE);
            retired = true;
        }
    }
    if (retired) tt_retire_drain_mark(&g_ums_list_drain_hook);
}

static WINAPI BOOL tt_EnterUmsSchedulingMode(UMS_SCHEDULER_STARTUP_INFO_K32 *info)
{
    UMS_SCHEDULER_STARTUP_INFO_K32 si{};
    if (!info || !tt_probe_read_val(info, &si) || si.UmsVersion != 0x0100u ||
        !si.CompletionList || !si.SchedulerProc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_code_callable((const void *)si.SchedulerProc)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt::UnwindUndo undo(nullptr, undo_ums_list, true);
    UmsCompletionList *lst = nullptr;
    {
        tt::NoStop ns;
        lst = ums_list_acquire(si.CompletionList);
        if (lst) undo.held(lst);
    }
    if (!lst) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    {
        tt::AppCall app;
        si.SchedulerProc(0 /* UmsSchedulerStartup */, 0, si.SchedulerParam);
    }
    {
        tt::NoStop ns;
        undo.end();
        ums_list_release(lst);
    }
    return TRUE;
}

static WINAPI BOOL tt_ExecuteUmsThread(void *ctx_ptr)
{
    UmsThreadCtx *ctx = ums_ctx_acquire(ctx_ptr);
    if (!ctx) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ums_ctx_release(ctx);
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_UmsThreadYield(void *param)
{
    (void)param;
    if (!g_tls_ums_cur) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    return TRUE;
}

/* ============================================================================
 * 7. Tape APIs (return Win32 error code directly, per Windows SDK)
 * ============================================================================ */

static DWORD tape_check_handle(HANDLE h, bool set_gle = true)
{
    DWORD err = ERROR_INVALID_FUNCTION;
    if (!h || h == INVALID_HANDLE_VALUE) err = ERROR_INVALID_HANDLE;
    else {
        tt::Ref o = tt::handle(h, TT_OBJ_FILE);
        if (!o) err = ERROR_INVALID_HANDLE;
    }
    if (set_gle) tt_set_last_error(err);
    return err;
}

static WINAPI DWORD tt_CreateTapePartition(HANDLE dev, DWORD method, DWORD count, DWORD size)
{
    (void)method; (void)count; (void)size;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_EraseTape(HANDLE dev, DWORD type, BOOL immediate)
{
    (void)type; (void)immediate;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_GetTapeParameters(HANDLE dev, DWORD op, DWORD *size, void *info)
{
    if (op != 0 /* GET_TAPE_MEDIA_INFORMATION */ && op != 1 /* GET_TAPE_DRIVE_INFORMATION */) return ERROR_INVALID_FUNCTION;
    DWORD cur = 0;
    if (!size || !tt_probe_write(size, sizeof(*size)) || !tt_peek_copy(&cur, size, sizeof cur)) return ERROR_INVALID_PARAMETER;
    DWORD need = (op == 0) ? 32u : 36u;
    if (cur < need) {
        if (!tt_poke(size, need)) return ERROR_NOACCESS;
        return ERROR_MORE_DATA;
    }
    (void)info;
    return tape_check_handle(dev, false);
}

static WINAPI DWORD tt_GetTapePosition(HANDLE dev, DWORD pos_type, DWORD *part, DWORD *off_lo, DWORD *off_hi)
{
    if (!part || !off_lo || !off_hi) return ERROR_INVALID_PARAMETER;
    (void)pos_type;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_GetTapeStatus(HANDLE dev)
{
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_PrepareTape(HANDLE dev, DWORD op, BOOL immediate)
{
    (void)op; (void)immediate;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_SetTapeParameters(HANDLE dev, DWORD op, void *info)
{
    if (!info || (op != 0 && op != 1)) return ERROR_INVALID_PARAMETER;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_SetTapePosition(HANDLE dev, DWORD method, DWORD part, DWORD lo, DWORD hi, BOOL immediate)
{
    (void)method; (void)part; (void)lo; (void)hi; (void)immediate;
    return tape_check_handle(dev);
}

static WINAPI DWORD tt_WriteTapemark(HANDLE dev, DWORD type, DWORD count, BOOL immediate)
{
    (void)type; (void)count; (void)immediate;
    return tape_check_handle(dev);
}

/* ============================================================================
 * 8. Kernel32 Misc: AppRecovery, CommConfig, Power, RegistryQuota, Selectors,
 *    SearchPathMode, Profile, HandleContext, CriticalSection, TLS, LoadModule,
 *    FatalExit, WinMM forwarders, and Legacy/i386 Thunks
 * ============================================================================ */

static std::atomic<bool> g_recovery_finished{false};

static WINAPI void tt_ApplicationRecoveryFinished(BOOL success)
{
    g_recovery_finished.store(success != 0, std::memory_order_relaxed);
}

static WINAPI HRESULT tt_ApplicationRecoveryInProgress(BOOL *cancelled)
{
    if (!cancelled || !tt_probe_write(cancelled, sizeof(*cancelled)) || !tt_poke(cancelled, (BOOL)FALSE))
        return (HRESULT)0x80070057;
    return (HRESULT)0x80004005; /* E_FAIL: not currently in WER application recovery */
}

static WINAPI BOOL tt_CommConfigDialogW(const WCHAR *name, HWND hwnd, void *cc)
{
    (void)hwnd;
    if (!name || !cc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string nw;
    if (!tt_probe_copy_wstr(name, nw) || !tt_probe_read(cc, 4)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt_set_last_error(ERROR_CANCELLED);
    return FALSE;
}

static WINAPI BOOL tt_CommConfigDialogA(const char *name, HWND hwnd, void *cc)
{
    (void)hwnd;
    if (!name || !cc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ns;
    if (!tt_probe_copy_astr(name, ns) || !tt_probe_read(cc, 4)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt_set_last_error(ERROR_CANCELLED);
    return FALSE;
}

extern "C" void tt_audio_process_exit(void);
static WINAPI void tt_FatalExit(int exit_code)
{
    fprintf(stderr, "FatalExit(%d)\n", exit_code);
    tt_own_exit_claim((uint32_t)exit_code);
    tt_audio_process_exit();
    tt_console_exit();   /* the terminal's mode */
    _exit(exit_code);
}

struct LOADPARMS32_K32 {
    char *lpEnvAddress;
    char *lpCmdLine;
    WORD *lpCmdShow;
    DWORD dwReserved;
};

static WINAPI DWORD tt_LoadModule(const char *module_name, void *param_block)
{
    if (!module_name) return ERROR_FILE_NOT_FOUND;
    std::string mod;
    DWORD perr = 0;
    if (!tt_probe_copy_astr_err(module_name, mod, SIZE_MAX, &perr))
        return perr == ERROR_NOT_ENOUGH_MEMORY ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    LOADPARMS32_K32 lp{};
    if (!param_block || !tt_probe_read_val((const LOADPARMS32_K32 *)param_block, &lp)) return ERROR_INVALID_PARAMETER;
    std::string cmd;
    if (!tt::try_str_reserve(cmd, mod.size())) return ERROR_NOT_ENOUGH_MEMORY;
    cmd = mod;
    if (lp.lpCmdLine) {
        uint8_t clen = 0;
        if (tt_probe_read_val((const uint8_t *)lp.lpCmdLine, &clen) && clen) {
            char cbuf[256];
            if (tt_probe_read(lp.lpCmdLine + 1, clen) && tt_peek_copy(cbuf, lp.lpCmdLine + 1, clen)) {
                size_t want = 0;
                if (!tt::checked_add(cmd.size(), (size_t)clen + 1u, &want) || !tt::try_str_reserve(cmd, want))
                    return ERROR_NOT_ENOUGH_MEMORY;
                cmd.push_back(' ');
                cmd.append(cbuf, clen);
            }
        }
    }
    struct { DWORD cb; char *r1,*r2,*r3; DWORD x,y,xs,ys,xc,yc,fa,fl; WORD sw,cb2; BYTE *r4; HANDLE in,out,err; } si{};
    si.cb = sizeof(si);
    if (lp.lpCmdShow) {
        WORD show_pair[2] = {};
        if (tt_probe_read(lp.lpCmdShow, sizeof show_pair) && tt_peek_copy(show_pair, lp.lpCmdShow, sizeof show_pair) && show_pair[0] == 2) {
            si.fl = 1 /* STARTF_USESHOWWINDOW */;
            si.sw = show_pair[1];
        }
    }
    struct { HANDLE hp, ht; DWORD pid, tid; } pi{};
    std::vector<char> cmd_mut;
    size_t cmd_sz = 0;
    if (!tt::checked_add(cmd.size(), (size_t)1u, &cmd_sz) || !tt::try_vec_grow(cmd_mut, cmd_sz))
        return ERROR_NOT_ENOUGH_MEMORY;
    cmd_mut.assign(cmd.begin(), cmd.end());
    cmd_mut.push_back(0);
    static void *s_cpa;
    auto pCPA = k32_fn<BOOL (WINAPI *)(const char *, char *, void *, void *, BOOL, DWORD, void *, const char *, void *, void *)>(&s_cpa, "CreateProcessA");
    if (!pCPA || !pCPA(mod.c_str(), cmd_mut.data(), nullptr, nullptr, FALSE, 0, lp.lpEnvAddress, nullptr, &si, &pi)) {
        DWORD err = tt_get_last_error();
        return (err && err < 32) ? err : ERROR_FILE_NOT_FOUND;
    }
    if (pi.hp) { if (tt::Ref ho = tt::handle(pi.hp, TT_OBJ_PROCESS)) tt_handle_close_if(pi.hp, ho.get()); }
    if (pi.ht) { if (tt::Ref ho = tt::handle(pi.ht, TT_OBJ_THREAD)) tt_handle_close_if(pi.ht, ho.get()); }
    return 33; /* > 31 indicates success in Win16/Win32 LoadModule */
}

static WINAPI BOOL tt_GetDevicePowerState(HANDLE dev, BOOL *on_out)
{
    if (!dev || tt_is_pseudo_handle(dev) || !tt::handle(dev, 0)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!on_out || !tt_probe_write(on_out, sizeof(*on_out)) || !tt_poke(on_out, (BOOL)TRUE)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_RequestDeviceWakeup(HANDLE dev)
{
    if (!dev || tt_is_pseudo_handle(dev) || !tt::handle(dev, 0)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_RequestWakeupLatency(DWORD latency)
{
    if (latency > 1u /* LT_LOWEST_LATENCY */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static std::atomic<DWORD> g_last_power_state_req{0};
static WINAPI BOOL tt_SetSystemPowerState(BOOL suspend, BOOL force)
{
    /* Compatibility layer never suspends or hibernates the host machine; record request and deny with privilege error. */
    g_last_power_state_req.store((suspend ? 1u : 0u) | (force ? 2u : 0u), std::memory_order_relaxed);
    tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
    return FALSE;
}

static WINAPI BOOL tt_GetSystemRegistryQuota(DWORD *allowed, DWORD *used)
{
    if ((allowed && !tt_probe_write(allowed, sizeof(*allowed))) ||
        (used && !tt_probe_write(used, sizeof(*used))) ||
        (allowed && !tt_poke(allowed, (DWORD)(256u * 1024u * 1024u))) ||
        (used && !tt_poke(used, (DWORD)(4u * 1024u * 1024u)))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

struct LDT_ENTRY_K32 {
    WORD LimitLow;
    WORD BaseLow;
    BYTE BaseMid;
    BYTE Flags1;
    BYTE Flags2;
    BYTE BaseHi;
};

/* x86 only: a 64-bit process has no descriptor tables to ask (Windows x64: ERROR_NOT_SUPPORTED); as on Windows, the
 * thread's ThreadDescriptorTableEntry (ntdll.cpp query_thread_selector) */
static WINAPI BOOL tt_GetThreadSelectorEntry(HANDLE thread, DWORD selector, LDT_ENTRY_K32 *entry)
{
    if (TT_64) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    if (!entry || !tt_probe_write(entry, sizeof(*entry))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    struct { ULONG Selector; LDT_ENTRY_K32 Entry; } tdi = { selector, {} };
    static_assert(sizeof tdi == 12, "THREAD_DESCRIPTOR_INFORMATION");
    if (NTSTATUS st = tt_nt_query_info_thread_internal(thread, 6 /* ThreadDescriptorTableEntry */, &tdi, sizeof tdi, nullptr)) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    if (!tt_poke_copy(entry, &tdi.Entry, sizeof tdi.Entry)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

/* a WOW64 thread's descriptor, asked by a 64-bit process (ntdll's RtlWow64GetThreadSelectorEntry); a 32-bit process
 * uses GetThreadSelectorEntry (Windows: ERROR_NOT_SUPPORTED) */
static WINAPI BOOL tt_Wow64GetThreadSelectorEntry(HANDLE thread, DWORD selector, LDT_ENTRY_K32 *entry)
{
    if (!TT_64) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    if (!entry || !tt_probe_write(entry, sizeof(*entry))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    struct { ULONG Selector; LDT_ENTRY_K32 Entry; } tdi = { selector, {} };
    static_assert(sizeof tdi == 12, "THREAD_DESCRIPTOR_INFORMATION");
    typedef LONG (WINAPI *get_t)(HANDLE, void *, ULONG, ULONG *);
    LONG st = K32P3_API("ntdll", "RtlWow64GetThreadSelectorEntry", get_t)(thread, &tdi, sizeof tdi, nullptr);
    if (st) { tt_set_last_nt_error(st); return FALSE; }
    if (!tt_poke_copy(entry, &tdi.Entry, sizeof tdi.Entry)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_SetSearchPathMode(DWORD flags)
{
    typedef LONG (WINAPI *set_t)(ULONG);
    auto fn = K32P3_API("ntdll", "RtlSetSearchPathMode", set_t);
    if (!fn) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    LONG st = fn(flags);
    if (st) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}

static std::atomic<int> g_profile_mapping_refs{0};
static WINAPI BOOL tt_OpenProfileUserMapping(void) { g_profile_mapping_refs.fetch_add(1, std::memory_order_relaxed); return TRUE; }
static WINAPI BOOL tt_CloseProfileUserMapping(void)
{
    int cur = g_profile_mapping_refs.load(std::memory_order_acquire);
    while (cur > 0) {
        if (g_profile_mapping_refs.compare_exchange_weak(cur, cur - 1, std::memory_order_acq_rel, std::memory_order_acquire))
            break;
    }
    return TRUE;
}

static std::atomic<DWORD> g_cmd_bat_state{0};
static WINAPI BOOL tt_CmdBatNotification(DWORD type)
{
    if (type > 1u) return FALSE;
    g_cmd_bat_state.store(type, std::memory_order_relaxed);
    return TRUE;
}

static WINAPI HANDLE tt_ConvertToGlobalHandle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return INVALID_HANDLE_VALUE; }
    HANDLE dup = INVALID_HANDLE_VALUE;
    if (!tt_duplicate_handle_internal((HANDLE)(LONG_PTR)-1, h, (HANDLE)(LONG_PTR)-1, &dup, 0, TRUE, 2))
        return INVALID_HANDLE_VALUE;
    return dup;
}

/* Win9x leftovers: Windows 11 exports them on x86 only, where they fail like this (oracle matrix) */
#if !TT_64
static WINAPI HANDLE tt_CreateSocketHandle(void)
{
    tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

static WINAPI DWORD tt_GetHandleContext(HANDLE h)
{
    (void)h;
    tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
    return 0;
}

static WINAPI BOOL tt_SetHandleContext(HANDLE h, DWORD ctx)
{
    (void)h; (void)ctx;
    tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}
#endif

static WINAPI BOOL tt_IsBadHugeReadPtr(const void *ptr, UINT_PTR cb)
{
    if (!cb) return FALSE;
    return tt_probe_read(ptr, (size_t)cb) ? FALSE : TRUE;
}

static WINAPI BOOL tt_IsBadHugeWritePtr(void *ptr, UINT_PTR cb)
{
    if (!cb) return FALSE;
    return tt_probe_write(ptr, (size_t)cb) ? FALSE : TRUE;
}

static std::atomic<void *> g_last_global_cs{nullptr};
static WINAPI void tt_MakeCriticalSectionGlobal(void *cs)
{
    /* Win32 critical sections are already process-wide; probe pointer validity. */
    if (cs && tt_probe_read(cs, sizeof(void *)))
        g_last_global_cs.store(cs, std::memory_order_relaxed);
}

static WINAPI void tt_UninitializeCriticalSection(void *cs)
{
    static void *s_dcs;
    auto pDCS = k32_fn<void (WINAPI *)(void *)>(&s_dcs, "DeleteCriticalSection");
    if (pDCS && cs) pDCS(cs);
}

static std::atomic<DWORD> g_service_proc_type{0};
static WINAPI DWORD tt_RegisterServiceProcess(DWORD pid, DWORD type)
{
    if (pid && tt_linux_id(pid) != getpid()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    g_service_proc_type.store(type, std::memory_order_relaxed);
    return 1;
}

static std::atomic<void *> g_wait_input_idle_fn{nullptr};
static WINAPI void tt_RegisterWaitForInputIdle(void *fn)
{
    g_wait_input_idle_fn.store(fn, std::memory_order_relaxed);
}

static std::atomic<BOOL> g_termsrv_install_mode{FALSE};
static WINAPI BOOL tt_TermsrvAppInstallMode(void)
{
    return g_termsrv_install_mode.load(std::memory_order_relaxed);
}
static WINAPI BOOL tt_SetTermsrvAppInstallMode(BOOL enable)
{
    g_termsrv_install_mode.store(enable ? TRUE : FALSE, std::memory_order_relaxed);
    return TRUE;
}

static WINAPI DWORD tt_TlsAllocInternal(void)
{
    static void *s_ta;
    auto pTA = k32_fn<DWORD (WINAPI *)(void)>(&s_ta, "TlsAlloc");
    return pTA ? pTA() : (DWORD)-1;
}

static WINAPI BOOL tt_TlsFreeInternal(DWORD idx)
{
    static void *s_tf;
    auto pTF = k32_fn<BOOL (WINAPI *)(DWORD)>(&s_tf, "TlsFree");
    return pTF ? pTF(idx) : FALSE;
}

/* WinMM multimedia timer forwarders exported by kernel32 on Windows 8+ */
static WINAPI UINT tt_k32_timeBeginPeriod(UINT period)
{
    static void *s_fn;
    auto p = (UINT (WINAPI *)(UINT))tt_cached_builtin(&s_fn, "winmm", "timeBeginPeriod");
    return p ? p(period) : 97u /* TIMERR_NOCANDO */;
}

static WINAPI UINT tt_k32_timeEndPeriod(UINT period)
{
    static void *s_fn;
    auto p = (UINT (WINAPI *)(UINT))tt_cached_builtin(&s_fn, "winmm", "timeEndPeriod");
    return p ? p(period) : 97u;
}

static WINAPI UINT tt_k32_timeGetDevCaps(void *caps, UINT size)
{
    static void *s_fn;
    auto p = (UINT (WINAPI *)(void *, UINT))tt_cached_builtin(&s_fn, "winmm", "timeGetDevCaps");
    return p ? p(caps, size) : 97u;
}

static WINAPI UINT tt_k32_timeGetSystemTime(void *mmt, UINT size)
{
    static void *s_fn;
    auto p = (UINT (WINAPI *)(void *, UINT))tt_cached_builtin(&s_fn, "winmm", "timeGetSystemTime");
    return p ? p(mmt, size) : 97u;
}

/* ---- Legacy Win9x / 16-32 Thunk exports (krnl386.exe16 forwarders in Wine kernel32.spec) ---- */

struct LsEntry {
    void *ptr;
    uint32_t refs;
};
static pthread_mutex_t g_ls_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DWORD, LsEntry> g_ls_to_ptr;
static std::unordered_map<void *, DWORD> g_ptr_to_ls;
static DWORD g_next_ls_sel = 0x10070000u;

static WINAPI DWORD tt_MapLS(void *ptr)
{
    if (!ptr) return 0;
    tt::SysvScopedLock lk(g_ls_lock);
    auto it = g_ptr_to_ls.find(ptr);
    if (it != g_ptr_to_ls.end()) {
        g_ls_to_ptr[it->second].refs++;
        return it->second;
    }
    DWORD sel = 0;
    for (uint32_t tries = 0; tries < 8192u; tries++) {
        DWORD cand = g_next_ls_sel;
        g_next_ls_sel += 0x00080000u;
        if ((g_next_ls_sel & 0xFFFF0000u) == 0) g_next_ls_sel = 0x00070000u;
        if (cand != 0 && !g_ls_to_ptr.count(cand)) { sel = cand; break; }
    }
    if (!sel) return 0;
    size_t b1 = 0, b2 = 0, tot = 0;
    if (!tt::hash_insert_probe_bytes(g_ls_to_ptr, &b1) ||
        !tt::hash_insert_probe_bytes(g_ptr_to_ls, &b2) ||
        __builtin_add_overflow(b1, b2, &tot) ||
        !tt::try_alloc_probe(tot))
        return 0;
    g_ls_to_ptr.emplace(sel, LsEntry{ ptr, 1u });
    g_ptr_to_ls.emplace(ptr, sel);
    return sel;
}

static WINAPI void tt_UnMapLS(DWORD segptr)
{
    if (!segptr) return;
    tt::SysvScopedLock lk(g_ls_lock);
    auto it = g_ls_to_ptr.find(segptr);
    if (it != g_ls_to_ptr.end()) {
        if (--it->second.refs == 0) {
            g_ptr_to_ls.erase(it->second.ptr);
            g_ls_to_ptr.erase(it);
        }
    }
}

static WINAPI void *tt_MapSL(DWORD segptr)
{
    if (!segptr) return nullptr;
    tt::ScopedLock lk(g_ls_lock);
    auto it = g_ls_to_ptr.find(segptr);
    return (it != g_ls_to_ptr.end()) ? it->second.ptr : nullptr;
}

static WINAPI void *tt_MapSLFix(DWORD segptr) { return tt_MapSL(segptr); }

static WINAPI void tt_UnMapSLFixArray(DWORD count, DWORD *segptrs)
{
    if (!count || !segptrs || count > SIZE_MAX / sizeof(DWORD) || !tt_probe_read(segptrs, (size_t)count * sizeof(DWORD)))
        return;
    for (DWORD i = 0; i < count; i++) tt_UnMapLS(segptrs[i]);
}

static WINAPI DWORD tt_MapHModuleLS(HMODULE hmod) { return tt_MapLS(hmod); }
static WINAPI HMODULE tt_MapHModuleSL(DWORD hmod16) { return (HMODULE)tt_MapSL(hmod16); }

static WINAPI DWORD tt_AllocSLCallback(void *fn, void *target)
{
    if (!fn) return 0;
    (void)target;
    return tt_MapLS(fn);
}

static WINAPI void tt_FreeSLCallback(DWORD cb)
{
    tt_UnMapLS(cb);
}

static WINAPI void *tt_Get16DLLAddress(DWORD hmod16, const char *name)
{
    if (!hmod16 || !name) return nullptr;
    tt_set_last_error(ERROR_PROC_NOT_FOUND);
    return nullptr;
}

static WINAPI HMODULE tt_PrivateLoadLibrary(const char *name)
{
    static void *s_ll;
    auto pLL = k32_fn<HMODULE (WINAPI *)(const char *)>(&s_ll, "LoadLibraryA");
    return pLL ? pLL(name) : nullptr;
}

static WINAPI BOOL tt_PrivateFreeLibrary(HMODULE hmod)
{
    static void *s_fl;
    auto pFL = k32_fn<BOOL (WINAPI *)(HMODULE)>(&s_fl, "FreeLibrary");
    return pFL ? pFL(hmod) : FALSE;
}

static WINAPI DWORD tt_OpenVxDHandle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    return (DWORD)(uintptr_t)h;
}

static pthread_mutex_t g_ut_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<HMODULE> g_ut_mods;

static WINAPI BOOL tt_ThunkConnect32(void *td, const char *dll16, const char *dll32, const char *mod,
                                     HMODULE hmod, DWORD reason)
{
    if (!td || !dll16 || !dll32 || !tt_probe_read(td, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    (void)mod; (void)hmod; (void)reason;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_UTRegister(HMODULE hmod, const char *dll16, const char *init_fn, const char *proc_fn,
                                 void **cb32, void *cb16, void *buf)
{
    if (!hmod || !dll16 || !proc_fn) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    (void)init_fn; (void)cb16; (void)buf;
    if (cb32 && tt_probe_write(cb32, sizeof(*cb32))) tt_poke(cb32, (void *)nullptr);
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI void tt_UTUnRegister(HMODULE hmod)
{
    if (!hmod) return;
    tt::SysvScopedLock lk(g_ut_lock);
    g_ut_mods.erase(hmod);
}

/* 0-argument 16-bit flat-thunk / SMapLS / MapHInst helpers (exact 0-byte pop on i386) */
#define DEF_THUNK0(name) static WINAPI DWORD tt_##name(void) { return 0; }
DEF_THUNK0(FT_Prolog)
DEF_THUNK0(FT_Thunk)
DEF_THUNK0(QT_Thunk)
DEF_THUNK0(FT_Exit0)
DEF_THUNK0(FT_Exit4)
DEF_THUNK0(FT_Exit8)
DEF_THUNK0(FT_Exit12)
DEF_THUNK0(FT_Exit16)
DEF_THUNK0(FT_Exit20)
DEF_THUNK0(FT_Exit24)
DEF_THUNK0(FT_Exit28)
DEF_THUNK0(FT_Exit32)
DEF_THUNK0(FT_Exit36)
DEF_THUNK0(FT_Exit40)
DEF_THUNK0(FT_Exit44)
DEF_THUNK0(FT_Exit48)
DEF_THUNK0(FT_Exit52)
DEF_THUNK0(FT_Exit56)
DEF_THUNK0(MapHInstLS)
DEF_THUNK0(MapHInstLS_PN)
DEF_THUNK0(MapHInstSL)
DEF_THUNK0(MapHInstSL_PN)
DEF_THUNK0(SMapLS)
DEF_THUNK0(SMapLS_IP_EBP_8)
DEF_THUNK0(SMapLS_IP_EBP_12)
DEF_THUNK0(SMapLS_IP_EBP_16)
DEF_THUNK0(SMapLS_IP_EBP_20)
DEF_THUNK0(SMapLS_IP_EBP_24)
DEF_THUNK0(SMapLS_IP_EBP_28)
DEF_THUNK0(SMapLS_IP_EBP_32)
DEF_THUNK0(SMapLS_IP_EBP_36)
DEF_THUNK0(SMapLS_IP_EBP_40)
DEF_THUNK0(SUnMapLS)
DEF_THUNK0(SUnMapLS_IP_EBP_8)
DEF_THUNK0(SUnMapLS_IP_EBP_12)
DEF_THUNK0(SUnMapLS_IP_EBP_16)
DEF_THUNK0(SUnMapLS_IP_EBP_20)
DEF_THUNK0(SUnMapLS_IP_EBP_24)
DEF_THUNK0(SUnMapLS_IP_EBP_28)
DEF_THUNK0(SUnMapLS_IP_EBP_32)
DEF_THUNK0(SUnMapLS_IP_EBP_36)
DEF_THUNK0(SUnMapLS_IP_EBP_40)
#undef DEF_THUNK0

/* ============================================================================
 * 9. sechost.dll remaining 2 exports: I_ScRegisterDeviceNotification / Unregister
 * ============================================================================ */

struct DEV_BROADCAST_HDR_SC {
    DWORD dbch_size;
    DWORD dbch_devicetype;
    DWORD dbch_reserved;
};

struct ScDevNotify {
    DWORD magic;
    HANDLE recipient;
    DWORD flags;
    uint8_t *filter_bytes = nullptr;
    size_t filter_size = 0;
    ~ScDevNotify() { free(filter_bytes); }
};
static constexpr DWORD SC_DEVNOTIFY_MAGIC = 0x5343444Eu;
static pthread_mutex_t g_sc_devnotify_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<ScDevNotify *> g_sc_devnotifies;

static WINAPI void *tt_I_ScRegisterDeviceNotification(HANDLE recipient, DEV_BROADCAST_HDR_SC *filter, DWORD flags)
{
    if (!recipient || recipient == INVALID_HANDLE_VALUE || (flags & ~0x5u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    DWORD sz = 0;
    if (!filter || !tt_probe_read_val(&filter->dbch_size, &sz) || sz < sizeof(*filter) ||
        !tt_probe_read(filter, sz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    uint8_t *bytes = (uint8_t *)malloc(sz);
    if (!bytes) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    if (!tt_peek_copy(bytes, filter, sz)) {
        free(bytes);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    void *raw = tt_heap_alloc(sizeof(ScDevNotify), false);
    if (!raw) {
        free(bytes);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    auto *n = new (raw) ScDevNotify{};
    n->magic = SC_DEVNOTIFY_MAGIC;
    n->recipient = recipient;
    n->flags = flags;
    n->filter_bytes = bytes;
    n->filter_size = sz;

    bool inserted = false;
    {
        tt::SysvScopedLock lk(g_sc_devnotify_lock);
        if (tt::try_hash_insert_probe(g_sc_devnotifies)) {
            g_sc_devnotifies.insert(n);
            inserted = true;
        }
    }
    if (!inserted) {
        n->~ScDevNotify();
        tt_heap_free(n);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return n;
}

static WINAPI BOOL tt_I_ScUnregisterDeviceNotification(void *handle)
{
    if (!handle) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ScDevNotify *n = nullptr;
    {
        tt::SysvScopedLock lk(g_sc_devnotify_lock);
        auto it = g_sc_devnotifies.find((ScDevNotify *)handle);
        if (it == g_sc_devnotifies.end() || (*it)->magic != SC_DEVNOTIFY_MAGIC) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        n = *it;
        g_sc_devnotifies.erase(it);
    }
    n->magic = 0;
    n->~ScDevNotify();
    tt_heap_free(n);
    return TRUE;
}

} // namespace

uint32_t tt_dos_device_drive_mask_cpp(void) { return tt_dos_device_drive_mask(); }

/* ============================================================================
 * Internal cross-TU state accessors (for QueryDosDevice, GetVolume*, Console)
 * ============================================================================ */

bool tt_query_custom_dos_devices(const char *name, std::vector<std::string> &out)
{
    dosdev_sync_if_needed();
    std::string key = name ? to_lower_ascii(name) : std::string();
    tt::SysvScopedRdLock lk(g_dosdev_lock);
    if (name) {
        auto it = g_dosdev_map.find(key);
        if (it == g_dosdev_map.end() || it->second.targets.empty()) return false;
        size_t need = 0;
        if (!tt::checked_add(out.size(), it->second.targets.size(), &need) || !tt::try_vec_grow(out, need))
            return false;
        /* Return newest-first (Windows DefineDosDevice push/pop stack order) */
        for (auto rit = it->second.targets.rbegin(); rit != it->second.targets.rend(); ++rit) {
            std::string s;
            if (!tt::try_str_reserve(s, rit->size())) return false;
            s = *rit;
            out.push_back(std::move(s));
        }
        return true;
    }
    size_t add = 0;
    for (const auto &[k, entry] : g_dosdev_map) {
        if (!entry.targets.empty()) add++;
    }
    size_t need = 0;
    if (!tt::checked_add(out.size(), add, &need) || !tt::try_vec_grow(out, need))
        return !out.empty();
    for (const auto &[k, entry] : g_dosdev_map) {
        if (!entry.targets.empty()) {
            std::string s;
            if (!tt::try_str_reserve(s, entry.orig_name.size())) break;
            s = entry.orig_name;
            out.push_back(std::move(s));
        }
    }
    return !out.empty();
}

bool tt_lookup_custom_vol_mount(const char *mount_path, std::string &vol_out)
{
    if (!mount_path) return false;
    std::string key = to_lower_ascii(mount_path);
    tt::SysvScopedRdLock lk(g_dosdev_lock);
    auto it = g_vol_mounts.find(key);
    if (it == g_vol_mounts.end()) return false;
    if (!tt::try_str_reserve(vol_out, it->second.vol_name.size())) return false;
    vol_out = it->second.vol_name;
    return true;
}

void tt_list_custom_vol_mounts(const char *vol_name, std::vector<std::string> &out)
{
    if (!vol_name) return;
    std::string want = to_lower_ascii(vol_name);
    tt::SysvScopedRdLock lk(g_dosdev_lock);
    for (const auto &[mp, entry] : g_vol_mounts) {
        if (!strcasecmp(entry.vol_name.c_str(), want.c_str())) {
            if (!tt::try_vec_grow(out, out.size() + 1)) break;
            std::string s;
            if (!tt::try_str_reserve(s, entry.orig_mp.size())) break;
            s = entry.orig_mp;
            out.push_back(std::move(s));
        }
    }
}

bool tt_lookup_custom_vol_label(const char *root_path, std::u16string &label_out)
{
    if (!root_path) return false;
    std::string key = to_lower_ascii(root_path);
    tt::SysvScopedRdLock lk(g_dosdev_lock);
    auto it = g_vol_labels.find(key);
    if (it == g_vol_labels.end()) return false;
    if (!tt::try_str_reserve(label_out, it->second.size())) return false;
    label_out = it->second;
    return true;
}

bool tt_get_custom_console_font(void *out_info, size_t size)
{
    if (!out_info || size != sizeof(CONSOLE_FONT_INFOEX_K32)) return false;
    CONSOLE_FONT_INFOEX_K32 snap;
    {
        tt::SysvScopedLock lk(g_con_ext_lock);
        if (!g_con_font_custom) return false;
        snap = g_con_font;
    }
    memcpy(out_info, &snap, sizeof snap);
    return true;
}

DWORD tt_get_console_display_mode_state(void)
{
    tt::SysvScopedLock lk(g_con_ext_lock);
    return g_con_display_mode;
}

TT_EXPORTS("kernel32", kernel32_p3_ext,
    /* Volumes / DOS devices / Mount points / File helpers */
    TT_X(DefineDosDeviceA),
    TT_X(DefineDosDeviceW),
    TT_X(SetVolumeMountPointA),
    TT_X(SetVolumeMountPointW),
    TT_X(DeleteVolumeMountPointA),
    TT_X(DeleteVolumeMountPointW),
    TT_X(FindFirstVolumeMountPointA),
    TT_X(FindFirstVolumeMountPointW),
    TT_X(FindVolumeMountPointClose),
    TT_X(SetVolumeLabelA),
    TT_X(SetVolumeLabelW),
    TT_X(MoveFileWithProgressA),
    TT_X(MoveFileWithProgressW),
    TT_X(ReplaceFile),
    TT_X(CheckNameLegalDOS8Dot3A),
    TT_X(CheckNameLegalDOS8Dot3W),
    /* Transacted file APIs */
    TT_X(CreateDirectoryTransactedA),
    TT_X(CreateDirectoryTransactedW),
    TT_X(CreateFileTransactedA),
    TT_X(CreateFileTransactedW),
    TT_X(CreateHardLinkTransactedA),
    TT_X(CreateHardLinkTransactedW),
    TT_X(DeleteFileTransactedA),
    TT_X(DeleteFileTransactedW),
    TT_X(FindFirstFileTransactedA),
    TT_X(FindFirstFileTransactedW),
    TT_X(GetFileAttributesTransactedA),
    TT_X(GetFileAttributesTransactedW),
    TT_X(MoveFileTransactedA),
    TT_X(MoveFileTransactedW),
    TT_X(RemoveDirectoryTransactedA),
    TT_X(RemoveDirectoryTransactedW),
    /* Backup streams */
    TT_X(BackupRead),
    TT_X(BackupSeek),
    TT_X(BackupWrite),
    /* Mailslots */
    TT_X(CreateMailslotA),
    TT_X(CreateMailslotW),
    TT_X(GetMailslotInfo),
    TT_X(SetMailslotInfo),
    /* Console aliases, history, pseudoconsole, handles, fonts */
    TT_X(AddConsoleAliasA),
    TT_X(AddConsoleAliasW),
    TT_X(GetConsoleAliasA),
    TT_X(GetConsoleAliasW),
    TT_X(GetConsoleAliasExesLengthA),
    TT_X(GetConsoleAliasExesLengthW),
    TT_X(GetConsoleAliasesLengthA),
    TT_X(GetConsoleAliasesLengthW),
    TT_X(ExpungeConsoleCommandHistoryA),
    TT_X(ExpungeConsoleCommandHistoryW),
    TT_X(GetConsoleCommandHistoryA),
    TT_X(GetConsoleCommandHistoryW),
    TT_X(GetConsoleCommandHistoryLengthA),
    TT_X(GetConsoleCommandHistoryLengthW),
    TT_X(GetConsoleInputExeNameA),
    TT_X(GetConsoleInputExeNameW),
    TT_X(SetConsoleInputExeNameA),
    TT_X(SetConsoleInputExeNameW),
    TT_X(ReadConsoleInputExA),
    TT_X(ReadConsoleInputExW),
    TT_X(CreatePseudoConsole),
    TT_X(ResizePseudoConsole),
    TT_X(ClosePseudoConsole),
    TT_X(OpenConsoleW),
    TT_X(CloseConsoleHandle),
    TT_X(DuplicateConsoleHandle),
    TT_X(VerifyConsoleIoHandle),
    TT_X(GetConsoleInputWaitHandle),
    TT_X(SetConsoleDisplayMode),
    TT_X(SetCurrentConsoleFontEx),
    TT_X(GetNumberOfConsoleFonts),
    TT_X(GetConsoleFontInfo),
    TT_X(SetConsoleFont),
    TT_X(SetConsoleIcon),
    TT_X(SetConsoleKeyShortcuts),
    TT_X(GetConsoleKeyboardLayoutNameA),
    TT_X(GetConsoleKeyboardLayoutNameW),
    TT_X(CtrlRoutine),
    /* UMS */
    TT_X(CreateUmsCompletionList),
    TT_X(DeleteUmsCompletionList),
    TT_X(GetUmsCompletionListEvent),
    TT_X(DequeueUmsCompletionListItems),
    TT_X(CreateUmsThreadContext),
    TT_X(DeleteUmsThreadContext),
    TT_X(QueryUmsThreadInformation),
    TT_X(SetUmsThreadInformation),
    TT_X(GetCurrentUmsThread),
    TT_X(GetNextUmsListItem),
    TT_X(EnterUmsSchedulingMode),
    TT_X(ExecuteUmsThread),
    TT_X(UmsThreadYield),
    /* Tape */
    TT_X(CreateTapePartition),
    TT_X(EraseTape),
    TT_X(GetTapeParameters),
    TT_X(GetTapePosition),
    TT_X(GetTapeStatus),
    TT_X(PrepareTape),
    TT_X(SetTapeParameters),
    TT_X(SetTapePosition),
    TT_X(WriteTapemark),
    /* Misc */
    TT_X(ApplicationRecoveryFinished),
    TT_X(ApplicationRecoveryInProgress),
    TT_X(CommConfigDialogA),
    TT_X(CommConfigDialogW),
    TT_X(FatalExit),
    TT_X(LoadModule),
    TT_X(GetDevicePowerState),
    TT_X(RequestDeviceWakeup),
    TT_X(RequestWakeupLatency),
    TT_X(SetSystemPowerState),
    TT_X(GetSystemRegistryQuota),
    TT_X(GetThreadSelectorEntry),
    TT_X(Wow64GetThreadSelectorEntry),
    TT_X(SetSearchPathMode),
    TT_X(OpenProfileUserMapping),
    TT_X(CloseProfileUserMapping),
    TT_X(CmdBatNotification),
    TT_X(ConvertToGlobalHandle),
    TT_X(IsBadHugeReadPtr),
    TT_X(IsBadHugeWritePtr),
    TT_X(MakeCriticalSectionGlobal),
    TT_X(UninitializeCriticalSection),
    TT_X(RegisterServiceProcess),
    TT_X(RegisterWaitForInputIdle),
    TT_X(TermsrvAppInstallMode),
    TT_X(SetTermsrvAppInstallMode),
    TT_X(TlsAllocInternal),
    TT_X(TlsFreeInternal),
    /* WinMM time* forwarders */
    { "timeBeginPeriod", (void *)tt_k32_timeBeginPeriod },
    { "timeEndPeriod", (void *)tt_k32_timeEndPeriod },
    { "timeGetDevCaps", (void *)tt_k32_timeGetDevCaps },
    { "timeGetSystemTime", (void *)tt_k32_timeGetSystemTime },
    /* Legacy Win9x / 16-32 Thunks */
    TT_X(MapLS),
    TT_X(UnMapLS),
    TT_X(MapSL),
    TT_X(MapSLFix),
    TT_X(UnMapSLFixArray),
    TT_X(MapHModuleLS),
    TT_X(MapHModuleSL),
    TT_X(AllocSLCallback),
    TT_X(FreeSLCallback),
    TT_X(Get16DLLAddress),
    TT_X(PrivateLoadLibrary),
    TT_X(PrivateFreeLibrary),
    TT_X(OpenVxDHandle),
    TT_X(ThunkConnect32),
    TT_X(UTRegister),
    TT_X(UTUnRegister),
    TT_X(FT_Prolog),
    TT_X(FT_Thunk),
    TT_X(QT_Thunk),
    TT_X(FT_Exit0),
    TT_X(FT_Exit4),
    TT_X(FT_Exit8),
    TT_X(FT_Exit12),
    TT_X(FT_Exit16),
    TT_X(FT_Exit20),
    TT_X(FT_Exit24),
    TT_X(FT_Exit28),
    TT_X(FT_Exit32),
    TT_X(FT_Exit36),
    TT_X(FT_Exit40),
    TT_X(FT_Exit44),
    TT_X(FT_Exit48),
    TT_X(FT_Exit52),
    TT_X(FT_Exit56),
    TT_X(MapHInstLS),
    TT_X(MapHInstLS_PN),
    TT_X(MapHInstSL),
    TT_X(MapHInstSL_PN),
    TT_X(SMapLS),
    TT_X(SMapLS_IP_EBP_8),
    TT_X(SMapLS_IP_EBP_12),
    TT_X(SMapLS_IP_EBP_16),
    TT_X(SMapLS_IP_EBP_20),
    TT_X(SMapLS_IP_EBP_24),
    TT_X(SMapLS_IP_EBP_28),
    TT_X(SMapLS_IP_EBP_32),
    TT_X(SMapLS_IP_EBP_36),
    TT_X(SMapLS_IP_EBP_40),
    TT_X(SUnMapLS),
    TT_X(SUnMapLS_IP_EBP_8),
    TT_X(SUnMapLS_IP_EBP_12),
    TT_X(SUnMapLS_IP_EBP_16),
    TT_X(SUnMapLS_IP_EBP_20),
    TT_X(SUnMapLS_IP_EBP_24),
    TT_X(SUnMapLS_IP_EBP_28),
    TT_X(SUnMapLS_IP_EBP_32),
    TT_X(SUnMapLS_IP_EBP_36),
    TT_X(SUnMapLS_IP_EBP_40))

#if !TT_64
TT_EXPORTS("kernel32", kernel32_p3_ext_i386,
    TT_X(CreateSocketHandle),
    TT_X(GetHandleContext),
    TT_X(SetHandleContext))
#endif

TT_EXPORTS("sechost", sechost_p3_ext,
    TT_X(I_ScRegisterDeviceNotification),
    TT_X(I_ScUnregisterDeviceNotification))

static WINAPI HRESULT tt_userenv_ord_stub(void) { return (HRESULT)0x80004001u; /* E_NOTIMPL */ }
TT_EXPORTS("userenv", userenv_win26100_ord,
    { "#104", (void *)TT_TAKES(tt_userenv_ord_stub, 2) }, { "#122", (void *)TT_TAKES(tt_userenv_ord_stub, 4) }, { "#135", (void *)TT_TAKES(tt_userenv_ord_stub, 2) },
    { "#137", (void *)TT_TAKES(tt_userenv_ord_stub, 4) }, { "#139", (void *)TT_TAKES(tt_userenv_ord_stub, 12) }, { "#175", (void *)TT_TAKES(tt_userenv_ord_stub, 1) },
    { "#202", (void *)TT_TAKES(tt_userenv_ord_stub, 3) }, { "#203", (void *)TT_TAKES(tt_userenv_ord_stub, 3) }, { "#206", (void *)tt_userenv_ord_stub },
    { "#207", (void *)TT_TAKES(tt_userenv_ord_stub, 1) }, { "#208", (void *)TT_TAKES(tt_userenv_ord_stub, 3) }, { "#209", (void *)TT_TAKES(tt_userenv_ord_stub, 7) },
    { "#210", (void *)TT_TAKES(tt_userenv_ord_stub, 7) }, { "#211", (void *)TT_TAKES(tt_userenv_ord_stub, 2) }, { "#212", (void *)TT_TAKES(tt_userenv_ord_stub, 7) },
    { "#213", (void *)TT_TAKES(tt_userenv_ord_stub, 2) }, { "#214", (void *)TT_TAKES(tt_userenv_ord_stub, 3) }, { "#217", (void *)TT_TAKES(tt_userenv_ord_stub, 3) },
    { "#218", (void *)TT_TAKES(tt_userenv_ord_stub, 3) }, { "#219", (void *)TT_TAKES(tt_userenv_ord_stub, 4) })

static WINAPI HRESULT tt_profapi_ord_stub(void) { return (HRESULT)0x80004001u; /* E_NOTIMPL */ }

/* profapi #104: GetBasicProfileFolderPath(folder_id, pszSid, pszPath, cchPath) */
static WINAPI HRESULT tt_profapi_GetBasicProfileFolderPath(ULONG folder_id, const WCHAR *sid, WCHAR *path, size_t cch)
{
    if (folder_id < 1u || folder_id > 9u) return (HRESULT)0x80070032u; /* HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) */
    if (!path || !cch || cch > (SIZE_MAX / sizeof(WCHAR))) return (HRESULT)0x80070057u; /* E_INVALIDARG */
    std::u16string sid_str;
    if (sid && !tt_peek_guest_wstr(sid, sid_str)) return (HRESULT)0x80070057u;
    auto get_env_u16 = [](const WCHAR *var, std::u16string &out) -> bool {
        typedef DWORD (WINAPI *gev_t)(const WCHAR *, WCHAR *, DWORD);
        static void *gev_slot_;
        gev_t const gev = (gev_t)tt_cached_builtin(&gev_slot_, "kernel32", "GetEnvironmentVariableW");
        if (!gev) return false;
        DWORD saved = tt_get_last_error();
        WCHAR buf[MAX_PATH];
        DWORD n = gev(var, buf, MAX_PATH);
        if (!n) { tt_set_last_error(saved); return false; }
        if (n < MAX_PATH) { out.assign((const char16_t *)buf, n); tt_set_last_error(saved); return true; }
        std::vector<WCHAR> big;
        if (!tt::try_vec_grow(big, n)) { tt_set_last_error(saved); return false; }
        big.resize(n);
        DWORD n2 = gev(var, big.data(), n);
        tt_set_last_error(saved);
        if (!n2 || n2 >= n) return false;
        out.assign((const char16_t *)big.data(), n2);
        return true;
    };
    auto user_root = [&]() -> std::u16string {
        const char *svc_tail = nullptr;
        if (tt_u16_ascii_ieq(sid_str, "S-1-5-18")) svc_tail = "\\system32\\config\\systemprofile";
        else if (tt_u16_ascii_ieq(sid_str, "S-1-5-19")) svc_tail = "\\ServiceProfiles\\LocalService";
        else if (tt_u16_ascii_ieq(sid_str, "S-1-5-20")) svc_tail = "\\ServiceProfiles\\NetworkService";
        if (svc_tail) {
            typedef UINT (WINAPI *gswd_t)(WCHAR *, UINT);
            static void *gswd_slot_;
            gswd_t const gswd = (gswd_t)tt_cached_builtin(&gswd_slot_, "kernel32", "GetSystemWindowsDirectoryW");
            WCHAR wd[MAX_PATH] = {};
            DWORD saved = tt_get_last_error();
            UINT wn = gswd ? gswd(wd, MAX_PATH) : 0;
            tt_set_last_error(saved);
            std::u16string r = (wn && wn < MAX_PATH) ? std::u16string((const char16_t *)wd, wn) : std::u16string(u"C:\\windows");
            while (r.size() > 3 && (r.back() == u'\\' || r.back() == u'/')) r.pop_back();
            for (const char *p = svc_tail; *p; p++) r.push_back((char16_t)(unsigned char)*p);
            return r;
        }
        std::u16string prof;
        static const WCHAR v_up[] = { 'U','S','E','R','P','R','O','F','I','L','E',0 };
        if (get_env_u16(v_up, prof) && !prof.empty()) {
            while (prof.size() > 3 && (prof.back() == u'\\' || prof.back() == u'/')) prof.pop_back();
            return prof;
        }
        return u"C:\\users\\user";
    };
    typedef BOOL (WINAPI *udir_t)(WCHAR *, DWORD *);
    auto call_userenv_dir = [](udir_t fn, const char16_t *fallback) -> std::u16string {
        if (fn) {
            DWORD saved = tt_get_last_error();
            WCHAR buf[MAX_PATH];
            DWORD sz = MAX_PATH;
            if (fn(buf, &sz) && sz > 1) { tt_set_last_error(saved); return std::u16string((const char16_t *)buf, sz - 1); }
            if (sz > MAX_PATH) {
                std::vector<WCHAR> big;
                if (tt::try_vec_grow(big, sz)) {
                    big.resize(sz);
                    if (fn(big.data(), &sz) && sz > 1) { tt_set_last_error(saved); return std::u16string((const char16_t *)big.data(), sz - 1); }
                }
            }
            tt_set_last_error(saved);
        }
        return std::u16string(fallback);
    };
    std::u16string res;
    switch (folder_id) {
    case 1: res = call_userenv_dir(K32P3_API("userenv", "GetProfilesDirectoryW", udir_t), u"C:\\Users"); break;
    case 2: res = call_userenv_dir(K32P3_API("userenv", "GetDefaultUserProfileDirectoryW", udir_t), u"C:\\Users\\Default"); break;
    case 3: {
        static const WCHAR v_pub[] = { 'P','U','B','L','I','C',0 };
        if (!get_env_u16(v_pub, res) || res.empty()) res = u"C:\\Users\\Public";
        break;
    }
    case 4: res = call_userenv_dir(K32P3_API("userenv", "GetAllUsersProfileDirectoryW", udir_t), u"C:\\ProgramData"); break;
    case 5: res = user_root(); break;
    case 6: res = user_root() + u"\\AppData\\Roaming"; break;
    case 7: res = user_root() + u"\\AppData\\Local"; break;
    case 8: res = user_root() + u"\\AppData\\LocalLow"; break;
    case 9: res = user_root() + u"\\AppData\\Local\\Temp"; break;
    default: return (HRESULT)0x80070032u; /* HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) */
    }
    size_t need = res.size() + 1;
    if (cch < need) return (HRESULT)0x8007007Au; /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
    if (!tt_mem_writable(path, need * sizeof(WCHAR))) return (HRESULT)0x80070057u;
    WCHAR z = 0;
    if ((res.size() && !tt_poke_copy(path, res.data(), res.size() * sizeof(WCHAR))) ||
        !tt_poke_copy(path + res.size(), &z, sizeof(z)))
        return (HRESULT)0x80070057u;
    return 0;
}

TT_EXPORTS("profapi", profapi_win26100_ord,
    { "#101", (void *)tt_profapi_ord_stub }, { "#102", (void *)tt_profapi_ord_stub }, { "#103", (void *)tt_profapi_ord_stub },
    { "#104", (void *)tt_profapi_GetBasicProfileFolderPath }, { "#105", (void *)tt_profapi_ord_stub }, { "#106", (void *)tt_profapi_ord_stub },
    { "#107", (void *)tt_profapi_ord_stub }, { "#108", (void *)tt_profapi_ord_stub }, { "#109", (void *)tt_profapi_ord_stub },
    { "#110", (void *)tt_profapi_ord_stub }, { "#111", (void *)tt_profapi_ord_stub }, { "#112", (void *)tt_profapi_ord_stub },
    { "#113", (void *)tt_profapi_ord_stub }, { "#114", (void *)tt_profapi_ord_stub }, { "#115", (void *)tt_profapi_ord_stub },
    { "#116", (void *)tt_profapi_ord_stub }, { "#117", (void *)tt_profapi_ord_stub })

void tt_con_snapshot_alias_exes(std::vector<std::u16string> &out)
{
    out.clear();
    tt::SysvScopedLock lk(g_con_ext_lock);
    if (!tt::try_vec_grow(out, g_con_aliases.size())) return;
    for (const auto &kv : g_con_aliases) {
        std::u16string k;
        if (!tt::try_str_reserve(k, kv.first.size())) break;
        k = kv.first;
        out.push_back(std::move(k));
    }
}

bool tt_con_snapshot_aliases(const std::u16string &exe_lower,
                             std::vector<std::pair<std::u16string, std::u16string>> &out)
{
    out.clear();
    tt::SysvScopedLock lk(g_con_ext_lock);
    auto it = g_con_aliases.find(exe_lower);
    if (it == g_con_aliases.end()) return false;
    if (!tt::try_vec_grow(out, it->second.size())) return false;
    for (const auto &kv : it->second) {
        std::u16string a, b;
        if (!tt::try_str_reserve(a, kv.second.first.size()) ||
            !tt::try_str_reserve(b, kv.second.second.size()))
            break;
        a = kv.second.first;
        b = kv.second.second;
        out.push_back({ std::move(a), std::move(b) });
    }
    return true;
}
