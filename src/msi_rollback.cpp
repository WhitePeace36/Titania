/*
 * Windows Installer rollback: what an installation changes is journalled as it happens, and a failed or
 * cancelled installation undoes it in reverse order, as Windows' rollback script does (files written or
 * removed, folders, registry values and keys, so also component and product registrations and environment
 * strings, shortcuts, services, cached packages), then runs the rollback custom actions the script reached.
 *
 * The journal is the running action's (`journal`, thread-local, set by Package::do_action): the registry
 * helpers (msi_product.cpp) record a value's or a key tree's previous state before they change it, the file
 * operations back up a file before they replace or delete it (into C:\Config.Msi, as Windows' .rbf files)
 * and note the files and folders they create. The first record of a value or file wins: it is the state
 * before the installation. A successful InstallFinalize commits the journal (the backups go); a nested
 * installation (RemoveExistingProducts) hands its journal to the outer one, so a failed major upgrade
 * also restores the product it removed.
 */
#include "msi.h"
#include "util/close_error.h"
#include "util/fd_io.h"
#include "util/flock_ns.h"
#include "util/open_eintr.h"
#include "util/random.h"
#include "util/readdir.h"
#include "util/xattr_copy.h"
#include "util/reg_list.h"
#include "util/endian.h"
#include "util/try_alloc.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <atomic>
#include <memory>
#include <new>
#include <unordered_map>


namespace msi {

tt::FiberVal<Journal *> journal;
static __thread Package *replaying;          /* whose log an undo step's failure goes to */

void rb_log(const char *fmt, ...)
{
    if (!replaying) return;
    char b[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    replaying->log("Rollback: %s", b);
}

static std::string key_id(HKEY_ root, const ustr &key, DWORD view) { return std::to_string((uintptr_t)root) + "|" + std::to_string(view) + "|" + u8(upper(key)); }

/* ------------------------------------------------------------------ registry */

typedef LONG (WINAPI *open_t)(HKEY_, const WCHAR *, DWORD, DWORD, HKEY_ *);
typedef LONG (WINAPI *close_t)(HKEY_);
static void close_key(HKEY_ h) { api<close_t>("advapi32", "RegCloseKey")(h); }

typedef tt_reg_item RegValue;
struct RegTree {
    std::vector<RegValue> values;
    std::vector<std::pair<ustr, RegTree>> subkeys;
    bool link = false;
    bool gone = false;
    RegTree() = default;
    RegTree(RegTree &&) noexcept = default;
    RegTree &operator=(RegTree &&) noexcept = default;
    RegTree(const RegTree &) = default;
    RegTree &operator=(const RegTree &) = default;
    ~RegTree() {
        if (subkeys.empty()) return;
        std::vector<std::pair<ustr, RegTree>> work;
        work.swap(subkeys);
        while (!work.empty()) {
            auto cur = std::move(work.back());
            work.pop_back();
            for (auto &ch : cur.second.subkeys) {
                if (!tt::try_vec_grow(work, work.size() + 1)) break;
                work.push_back(std::move(ch));
            }
            cur.second.subkeys.clear();
        }
    }
};
struct SharedRegTree { std::atomic<uint32_t> refs{1}; RegTree tree; };

class SharedRegTreeRef {
    SharedRegTree *p_ = nullptr;
public:
    SharedRegTreeRef() = default;
    explicit SharedRegTreeRef(SharedRegTree *p) noexcept : p_(p) {}
    SharedRegTreeRef(const SharedRegTreeRef &o) noexcept : p_(o.p_) { if (p_) p_->refs.fetch_add(1, std::memory_order_relaxed); }
    SharedRegTreeRef(SharedRegTreeRef &&o) noexcept : p_(o.p_) { o.p_ = nullptr; }
    ~SharedRegTreeRef() { reset(); }
    SharedRegTreeRef &operator=(const SharedRegTreeRef &o) noexcept {
        if (this != &o) {
            if (o.p_) o.p_->refs.fetch_add(1, std::memory_order_relaxed);
            reset();
            p_ = o.p_;
        }
        return *this;
    }
    SharedRegTreeRef &operator=(SharedRegTreeRef &&o) noexcept {
        if (this != &o) { reset(); p_ = o.p_; o.p_ = nullptr; }
        return *this;
    }
    void reset(SharedRegTree *p = nullptr) noexcept {
        SharedRegTree *old = p_;
        p_ = p;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old;
    }
    SharedRegTree *operator->() const noexcept { return p_; }
    explicit operator bool() const noexcept { return p_ != nullptr; }
};

/* 0, or why the key or one in it cannot be read (a subkey that others delete meanwhile is no error). Two names led here again and
 * again: one that starts with a NUL (a C string for it is "", the key itself), and a link; the delete does not follow links in the
 * tree either, so the link is kept as one */
static LONG read_tree(HKEY_ root, const ustr &root_key, DWORD view, RegTree &root_tree)
{
    struct Frame { ustr name; RegTree *dst; bool is_root; bool prune; };
    std::vector<Frame> stack;
    if (!tt::try_vec_grow(stack, 1)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    stack.push_back({ root_key, &root_tree, true, false });
    LONG err = 0;
    while (!stack.empty()) {
        Frame cur = std::move(stack.back());
        stack.pop_back();
        if (cur.prune) {
            auto &sk = cur.dst->subkeys;
            size_t out = 0;
            for (size_t i = 0; i < sk.size(); i++) {
                if (!sk[i].second.gone) {
                    if (out != i) sk[out] = std::move(sk[i]);
                    out++;
                }
            }
            sk.resize(out);
            continue;
        }
        HKEY_ h = nullptr;
        LONG e = api<open_t>("advapi32", "RegOpenKeyExW")(root, wc(cur.name), cur.is_root ? 0 : 8 /* REG_OPTION_OPEN_LINK */, 0x20019 /* KEY_READ */ | view, &h);
        if (e) {
            if (cur.is_root || !tt_reg_gone(e)) { err = e; break; }
            cur.dst->gone = true;
            continue;
        }
        e = tt_reg_list_values(h, cur.dst->values);
        for (RegValue &v : cur.dst->values) tt_reg_counted_name(&v.name);
        cur.dst->link = (tt_reg_key_flags(h, nullptr) & 2) != 0;   /* (not by its value: any key may have one of that name and type) */
        std::vector<ustr> names;
        if (!e && !cur.dst->link) e = tt_reg_list_keys(h, names);
        close_key(h);
        if (e) {
            if (cur.is_root || !tt_reg_gone(e)) { err = e; break; }
            cur.dst->gone = true;
            continue;
        }
        if (names.empty()) continue;
        if (!tt::try_vec_grow(cur.dst->subkeys, names.size()) || !tt::try_vec_grow(stack, stack.size() + names.size() + 1)) {
            err = 8 /* ERROR_NOT_ENOUGH_MEMORY */;
            break;
        }
        cur.dst->subkeys.resize(names.size());
        for (size_t i = 0; i < names.size(); i++) {
            tt_reg_counted_name(&names[i]);
            cur.dst->subkeys[i].first = names[i];
        }
        stack.push_back({ ustr(), cur.dst, false, true });
        for (size_t i = names.size(); i-- > 0;) {
            ustr child_path = cur.name.empty() ? cur.dst->subkeys[i].first : (cur.name + u"\\" + cur.dst->subkeys[i].first);
            stack.push_back({ std::move(child_path), &cur.dst->subkeys[i].second, false, false });
        }
    }
    return err;
}
static void write_tree(HKEY_ root, const ustr &root_key, const RegTree &root_tree, DWORD view)
{
    struct Frame { ustr key; const RegTree *t; };
    std::vector<Frame> stack;
    if (!tt::try_vec_grow(stack, 1)) return;
    stack.push_back({ root_key, &root_tree });
    while (!stack.empty()) {
        Frame cur = std::move(stack.back());
        stack.pop_back();
        const RegTree &t = *cur.t;
        if (t.link) {
            SysWrite sys_;
            HKEY_ h = nullptr;
            LONG e = api<LONG (WINAPI *)(HKEY_, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY_ *, DWORD *)>("advapi32", "RegCreateKeyExW")(root, wc(cur.key), 0, nullptr, 2 /* REG_OPTION_CREATE_LINK */, 0xF003F | view, nullptr, &h, nullptr);
            if (!e) {
                for (auto &v : t.values) if (LONG r = api<LONG (WINAPI *)(HKEY_, const WCHAR *, DWORD, DWORD, const void *, DWORD)>("advapi32", "RegSetValueExW")(h, wc(v.name), 0, v.type, v.data.data(), (DWORD)v.data.size())) e = r;
                close_key(h);
            }
            if (e) rb_log("link %s could not be restored", u8(cur.key).c_str());
            continue;
        }
        if (!reg_set(root, cur.key, ustr(), 0, nullptr, (DWORD)-1, view)) rb_log("key %s could not be restored", u8(cur.key).c_str());
        for (auto &v : t.values)
            if (!reg_set(root, cur.key, v.name, v.type, v.data.data(), (DWORD)v.data.size(), view))
                rb_log("value %s\\%s could not be restored", u8(cur.key).c_str(), u8(v.name).c_str());
        if (!t.subkeys.empty() && tt::try_vec_grow(stack, stack.size() + t.subkeys.size())) {
            for (size_t i = t.subkeys.size(); i-- > 0;)
                stack.push_back({ cur.key + u"\\" + t.subkeys[i].first, &t.subkeys[i].second });
        }
    }
}
static void delete_key_if_empty(HKEY_ root, const ustr &key, DWORD view)
{
    if (reg_key_empty(root, key, view)) reg_delete_key(root, key, view);
}

/* Forward declarations for persistent meta-undo log (IND-1) */
static std::string backup_dir(Journal *j);
static Journal *outermost(Journal *j);
static void meta_record(Journal *j, uint8_t tag, const std::vector<uint8_t> &payload);
static void meta_close(Journal *j);

enum : uint8_t {
    MU_REG_DEL_KEY = 1,
    MU_REG_SET_VAL = 2,
    MU_REG_DEL_VAL = 3,
    MU_REG_TREE    = 4,
    MU_SVC_DEL     = 5,
    MU_SVC_CFG     = 6,
    MU_SVC_STATE   = 7,
    MU_SC_DEL      = 8,
    MU_SC_PUT      = 9,
};
static void mu_u32(std::vector<uint8_t> &b, uint32_t v)
{
    size_t p = b.size(); b.resize(p + 4); tt_wr32_le(b.data() + p, v);
}
static void mu_bytes(std::vector<uint8_t> &b, const void *d, size_t n)
{
    mu_u32(b, (uint32_t)n);
    if (n) b.insert(b.end(), (const uint8_t *)d, (const uint8_t *)d + n);
}
static void mu_ustr(std::vector<uint8_t> &b, const ustr &s) { mu_bytes(b, s.data(), s.size() * 2); }
static bool mu_tree(std::vector<uint8_t> &b, const RegTree &root)
{
    struct Frame { const ustr *name; const RegTree *t; };
    std::vector<Frame> stack;
    if (!tt::try_vec_grow(stack, 1)) return false;
    stack.push_back({ nullptr, &root });
    while (!stack.empty()) {
        Frame cur = stack.back();
        stack.pop_back();
        if (cur.name) mu_ustr(b, *cur.name);
        const RegTree &t = *cur.t;
        if (!t.subkeys.empty() && !tt::try_vec_grow(stack, stack.size() + t.subkeys.size()))
            return false;
        b.push_back(t.link ? 1 : 0);
        mu_u32(b, (uint32_t)t.values.size());
        for (const auto &v : t.values) {
            mu_ustr(b, v.name);
            mu_u32(b, v.type);
            mu_bytes(b, v.data.data(), v.data.size());
        }
        mu_u32(b, (uint32_t)t.subkeys.size());
        for (size_t i = t.subkeys.size(); i-- > 0;)
            stack.push_back({ &t.subkeys[i].first, &t.subkeys[i].second });
    }
    return true;
}

static uint32_t predef_root_code(HKEY_ root)
{
    for (uint32_t c = 0x80000000u; c <= 0x80000005u; c++)
        if (root == (HKEY_)(intptr_t)(int32_t)c) return c;
    return 0;
}

/* an undo step writes with the rights the change was made with: a nested installation's (RemoveExistingProducts
 * of a per-machine product) are replayed by the outer one, maybe per-user (review 182 F6) */
void rb_reg_key(HKEY_ root, const ustr &key, DWORD view)
{
    Journal *j = journal.get();
    if (!j || !j->seen.insert("k" + key_id(root, key, view)).second) return;
    /* the levels that do not exist yet go again, deepest first */
    std::vector<ustr> levels;
    for (size_t s = 0;; s++) {
        s = key.find(u'\\', s);
        levels.push_back(s == ustr::npos ? key : key.substr(0, s));
        if (s == ustr::npos) break;
    }
    size_t first = levels.size();
    while (first > 0 && !reg_key_exists(root, levels[first - 1], view)) first--;
    const uint32_t rcode = predef_root_code(root);
    for (size_t i = first; i < levels.size(); i++) {
        if (!j->seen.insert("k" + key_id(root, levels[i], view)).second && i + 1 < levels.size()) continue;
        ustr k = levels[i];
        int mw = machine_writes.get();
        if (rcode) {
            std::vector<uint8_t> pl;
            mu_u32(pl, rcode); mu_u32(pl, view); mu_u32(pl, (uint32_t)mw); mu_ustr(pl, k);
            meta_record(j, MU_REG_DEL_KEY, pl);
        }
        j->undo.push_back([root, k, view, mw]() { MachineWrites w(mw); delete_key_if_empty(root, k, view); });
    }
}
bool rb_reg_value(HKEY_ root, const ustr &key, const ustr &name, DWORD view)
{
    Journal *j = journal.get();
    if (!j) return true;
    rb_reg_key(root, key, view);
    std::string id = "v" + key_id(root, key, view) + "|" + u8(upper(name));
    if (j->seen.count(id)) return true;
    RegValue v{};
    v.name = name;
    HKEY_ h = nullptr;
    LONG e = api<open_t>("advapi32", "RegOpenKeyExW")(root, wc(key), 0, 0x20019 /* KEY_READ */ | view, &h);
    if (!e) { e = tt_reg_nt_query_value(h, name, &v.type, &v.data, nullptr); close_key(h); }
    if (e && !tt_reg_gone(e)) return false;
    j->seen.insert(std::move(id));
    int mw = machine_writes.get();
    const uint32_t rcode = predef_root_code(root);
    if (!e) {
        if (rcode) {
            std::vector<uint8_t> pl;
            mu_u32(pl, rcode); mu_u32(pl, view); mu_u32(pl, (uint32_t)mw);
            mu_u32(pl, v.type); mu_ustr(pl, key); mu_ustr(pl, v.name); mu_bytes(pl, v.data.data(), v.data.size());
            meta_record(j, MU_REG_SET_VAL, pl);
        }
        j->undo.push_back([root, key, view, v, mw]() {
            MachineWrites w(mw);
            if (!reg_set(root, key, v.name, v.type, v.data.data(), (DWORD)v.data.size(), view)) rb_log("value %s\\%s could not be restored", u8(key).c_str(), u8(v.name).c_str());
        });
    } else {
        if (rcode) {
            std::vector<uint8_t> pl;
            mu_u32(pl, rcode); mu_u32(pl, view); mu_u32(pl, (uint32_t)mw);
            mu_ustr(pl, key); mu_ustr(pl, name);
            meta_record(j, MU_REG_DEL_VAL, pl);
        }
        j->undo.push_back([root, key, name, view, mw]() { MachineWrites w(mw); reg_delete_value(root, key, name, view); });
    }
    return true;
}
bool rb_reg_tree(HKEY_ root, const ustr &key, DWORD view)
{
    Journal *j = journal.get();
    if (!j) return true;
    SharedRegTreeRef t(new (std::nothrow) SharedRegTree());
    if (!t) return false;
    if (LONG e = read_tree(root, key, view, t->tree)) return tt_reg_gone(e);
    int mw = machine_writes.get();
    if (uint32_t rcode = predef_root_code(root)) {
        std::vector<uint8_t> pl;
        mu_u32(pl, rcode); mu_u32(pl, view); mu_u32(pl, (uint32_t)mw); mu_ustr(pl, key);
        if (mu_tree(pl, t->tree))
            meta_record(j, MU_REG_TREE, pl);
    }
    j->undo.push_back([root, key, view, t, mw]() { MachineWrites w(mw); reg_delete_tree(root, key, view); write_tree(root, key, t->tree, view); });
    return true;
}

/* ------------------------------------------------------------------ files and folders */

/* synced: from is deleted next. False: errno, and any existing target is preserved untouched */
static bool copy_file(const std::string &from, const std::string &to, mode_t mode, bool synced = false)
{
    int in;
    do { in = open(from.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC); } while (in < 0 && errno == EINTR);
    if (in < 0) return false;
    struct stat ist;
    if (fstat(in, &ist) != 0 || !S_ISREG(ist.st_mode)) { close(in); return false; }
    { int fl = fcntl(in, F_GETFL); if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(in, F_SETFL, fl & ~O_NONBLOCK); }
    struct stat dst_st;
    if (lstat(to.c_str(), &dst_st) == 0) {
        if (!S_ISREG(dst_st.st_mode)) {
            close(in);
            errno = S_ISDIR(dst_st.st_mode) ? EISDIR : EPERM;
            return false;
        }
    } else if (errno != ENOENT) {
        int e = errno;
        close(in);
        errno = e;
        return false;
    }
    size_t sl = to.rfind('/');
    size_t dir_len = sl != std::string::npos ? sl + 1 : 0;
    size_t base_len = to.size() - dir_len;
    std::string tmp;
    int out = -1;
    for (int tries = 0; tries < 16; tries++) {
        uint64_t r = 0;
        if (!tt_getrandom_full(&r, sizeof r)) {
            struct timespec ts{};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            static std::atomic<uint32_t> seq{0};
            r = (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 32) ^ ((uint64_t)getpid() << 16) ^
                seq.fetch_add(1, std::memory_order_relaxed);
        }
        char sfx[32];
        snprintf(sfx, sizeof sfx, ".tt-tmp.%016llx", (unsigned long long)r);
        std::string cand = (base_len <= 220) ? (to + sfx) : (to.substr(0, dir_len) + sfx);
        do { out = open(cand.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode & 07777); } while (out < 0 && errno == EINTR);
        if (out >= 0) { tmp = std::move(cand); break; }
        if (errno != EEXIST) break;
    }
    int saved_err = out < 0 ? errno : 0;
    std::unique_ptr<char[]> buf(out >= 0 ? new (std::nothrow) char[65536] : nullptr);
    if (out >= 0 && !buf) saved_err = ENOMEM;
    bool ok = out >= 0 && buf != nullptr;
    while (ok) {
        ssize_t n = read(in, buf.get(), 65536);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { saved_err = errno; ok = false; break; }
        if (n == 0) break;
        for (ssize_t done = 0; ok && done < n;) {
            ssize_t w = write(out, buf.get() + done, (size_t)(n - done));
            if (w < 0 && errno == EINTR) continue;
            if (w < 0) { saved_err = errno; ok = false; }
            else if (w == 0) { saved_err = EIO; ok = false; }
            else done += w;
        }
    }
    if (ok) {
        /* the copy is the file as it was: times and the DOS attributes, security etc. (xattrs) too (bug, review 182
         * F9: a restored copy had the time of the backup and lost its attributes) */
        struct stat st;
        if (!fstat(in, &st)) { struct timespec ts[2] = { st.st_atim, st.st_mtim }; futimens(out, ts); }
        tt_copy_xattrs(in, out);
        if (synced) {
            int se = tt_fd_sync(out, true);
            if (se) { saved_err = se; ok = false; }
        }
        if (ok) {
            int ce = tt_fd_close_error(out);
            if (ce) { saved_err = ce; ok = false; }
        }
    }
    close(in);
    if (out >= 0) {
        if (close(out) != 0 && ok) { saved_err = errno; ok = false; }
    }
    if (ok && rename(tmp.c_str(), to.c_str()) != 0) {
        saved_err = errno;
        ok = false;
    }
    if (!ok) {
        if (!tmp.empty()) unlink(tmp.c_str());
        errno = saved_err;
    }
    return ok;
}
/* Windows' _MSIExecute mutex, held while a backup folder is made or the stale ones are swept */
struct ExecuteLock {
    void *h = nullptr;
    bool held = false;
    tt::UnwindUndo undo;
    [[gnu::noinline]] void acquire()
    {
        auto cm = api<void *(WINAPI *)(void *, BOOL, const WCHAR *)>("kernel32", "CreateMutexW");
        h = cm ? cm(nullptr, FALSE, (const WCHAR *)u"Global\\_MSIExecute") : nullptr;
        if (h) {
            undo.held(this);
            auto wfso = api<DWORD (WINAPI *)(void *, DWORD)>("kernel32", "WaitForSingleObject");
            DWORD wr = wfso ? wfso(h, 30000) : 0xFFFFFFFFu;
            if (wr == 0 || wr == 0x80u /* WAIT_ABANDONED */) held = true;
        }
    }
    [[gnu::noinline]] static void cleanup(void *p)
    {
        auto *self = static_cast<ExecuteLock *>(p);
        if (!self || !self->h) return;
        void *hm = self->h;
        bool was_held = self->held;
        self->h = nullptr;
        self->held = false;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (tt_unwind_ending) return;
        if (was_held) {
            if (auto rm = api<BOOL (WINAPI *)(void *)>("kernel32", "ReleaseMutex")) rm(hm);
        }
        if (auto ch = api<BOOL (WINAPI *)(void *)>("kernel32", "CloseHandle")) ch(hm);
    }
    __attribute__((always_inline)) ExecuteLock() : undo(nullptr, cleanup) { acquire(); }
    __attribute__((always_inline)) ~ExecuteLock() { undo.end(); cleanup(this); }
    ExecuteLock(const ExecuteLock &) = delete;
    ExecuteLock &operator=(const ExecuteLock &) = delete;
};
/* zero-cost test hook (TITANIA_TEST_HOOKS=1 + TITANIA_TEST_MSI_FLOCK_FAIL=1) to force backup_dir flock failure */
static inline bool msi_test_flock_fail()
{
    static const bool fail = []() __attribute__((noinline, cold)) {
        const char *h = getenv("TITANIA_TEST_HOOKS");
        const char *f = getenv("TITANIA_TEST_MSI_FLOCK_FAIL");
        return h && !strcmp(h, "1") && f && !strcmp(f, "1");
    }();
    return __builtin_expect(fail, 0);
}
/* a run's own folder (bug, review 182 F2: tt<pid>-<n> was reused after a crash, pids repeat), locked while the
 * run lives: the lock goes with a run that dies, and the next installation sweeps the folder */
static std::string backup_dir(Journal *j)   /* j: the outermost one */
{
    if (!j->dir.empty()) return j->dir;
    std::string c_root = unix_path(u"C:\\");
    if (c_root.empty()) return std::string();
    ExecuteLock x;
    int c_fd = tt_open_eintr(c_root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (c_fd < 0) return std::string();
    std::string cfg_name = "Config.Msi";
    int cfg_fd = tt_openat_eintr(c_fd, cfg_name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cfg_fd < 0 && errno == ENOENT) {
        int dup_fd = fcntl(c_fd, F_DUPFD_CLOEXEC, 0);
        if (dup_fd >= 0) {
            if (DIR *cd = fdopendir(dup_fd)) {
                while (struct dirent *e = tt_readdir(cd)) {
                    if (!strcasecmp(e->d_name, "Config.Msi")) { cfg_name = e->d_name; break; }
                }
                closedir(cd);
            } else close(dup_fd);
        }
        cfg_fd = tt_openat_eintr(c_fd, cfg_name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (cfg_fd < 0 && errno == ENOENT) {
            if (mkdirat(c_fd, cfg_name.c_str(), 0755) == 0 || errno == EEXIST)
                cfg_fd = tt_openat_eintr(c_fd, cfg_name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
    }
    close(c_fd);
    if (cfg_fd < 0) return std::string();
    std::string sub;
    int fd = -1;
    for (int attempt = 0; attempt < 32; attempt++) {
        uint8_t rnd[6];
        if (!tt_getrandom_full(rnd, sizeof rnd)) break;
        static const char kAlpha[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        char nm[10] = { 't', 't' };
        for (int i = 0; i < 6; i++) nm[2 + i] = kAlpha[rnd[i] % (sizeof(kAlpha) - 1)];
        nm[8] = '\0';
        if (mkdirat(cfg_fd, nm, 0700) == 0) {
            fd = tt_openat_eintr(cfg_fd, nm, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) { sub = nm; break; }
            unlinkat(cfg_fd, nm, AT_REMOVEDIR);
            break;
        }
        if (errno != EEXIST) break;
    }
    if (fd < 0) { close(cfg_fd); return std::string(); }
    if (msi_test_flock_fail() || tt_flock_eintr_blocked(fd, LOCK_EX | LOCK_NB) != 0) {
        int e = errno;
        close(fd);
        if (msi_test_flock_fail() || (e != EWOULDBLOCK && e != EAGAIN))
            unlinkat(cfg_fd, sub.c_str(), AT_REMOVEDIR);
        close(cfg_fd);
        return std::string();
    }
    close(cfg_fd);
    j->lock = fd;
    j->list = tt_openat_eintr(fd, "list", O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC, 0600);
    while (!c_root.empty() && c_root.back() == '/') c_root.pop_back();
    return j->dir = c_root + "/" + cfg_name + "/" + sub;
}
/* b takes the place of u, whatever is there now. The last copy goes last: a rollback that finds no room, or dies on the way, leaves it in
 * Config.Msi itself, where no installation sweeps files */
static bool beside(const std::string &b, const std::string &u) { return !b.compare(0, u.size() + 1, u + "."); }
static std::string keep_file(const std::string &b)   /* out of its folder in Config.Msi: where it is now */
{
    std::string kept = b;
    kept[b.rfind('/')] = '-';
    return rename(b.c_str(), kept.c_str()) ? b : kept;
}
static void move_back(std::string b, const std::string &u, mode_t mode)
{
    if (!rename(b.c_str(), u.c_str())) return;
    if (!beside(b, u)) b = keep_file(b);
    unlink(u.c_str());
    if (copy_file(b, u, mode, true)) unlink(b.c_str());
    else rb_log("%s could not be restored (errno %d), it is kept as %s", u.c_str(), errno, b.c_str());
}

static Journal *outermost(Journal *j) { while (j->parent) j = j->parent; return j; }
/* The list: a line for each backup, its name (its path when it is beside its file) and the file it is of */
static void note(int list, const std::string &b, const ustr &win)
{
    if (list < 0) return;
    const std::string t = b + " " + u8(win) + "\r\n";
    const off_t end = lseek(list, 0, SEEK_END);
    if (end >= 0 && !tt_write_all_fd(list, t.data(), t.size())) (void)tt_ftruncate_eintr(list, end);
}

static __thread bool refused;
bool rb_refused() { return refused; }
bool rb_file(const ustr &win, bool keep)
{
    refused = false;
    Journal *j = journal.get();
    if (!j) return false;
    std::string u = unix_path(win);
    if (u.empty() || !j->seen.insert("f" + u).second) return false;
    struct stat st;
    if (lstat(u.c_str(), &st)) {
        if (errno == ENOENT || errno == ENOTDIR) j->undo.push_back([u]() { unlink(u.c_str()); });   /* new: rollback deletes it */
        return false;
    }
    if (!S_ISREG(st.st_mode)) return false;
    auto not_saved = [&] { j->seen.erase("f" + u); refused = true; return false; };   /* (the next one that asks is refused, too) */
    Journal *o = outermost(j);
    std::string d = backup_dir(o), name = std::to_string(o->saved++) + ".rbf";
    std::string b = d + "/" + name;
    bool moved = false;
    auto save = [&] {
        note(o->list, name, win);   /* before the file goes */
        return (moved = !keep && !rename(u.c_str(), b.c_str())) || copy_file(u, b, st.st_mode);
    };
    if (d.empty() || !save()) {   /* no room there: beside the file, where a move needs none */
        b = u + ".XXXXXX.rbf";
        const int fd = mkostemps(b.data(), 4, O_CLOEXEC);
        if (fd < 0) return not_saved();
        (void)!fchmod(fd, st.st_mode & 07777);
        close(fd);
        name = b;
        if (!save()) { unlink(b.c_str()); return not_saved(); }
    }
    j->backups.push_back(b);
    mode_t mode = st.st_mode;
    j->undo.push_back([u, b, mode]() { move_back(b, u, mode); });
    return moved;
}
void rb_dir_created(const ustr &win)
{
    Journal *j = journal.get();
    if (!j) return;
    std::string u = unix_path(win);
    if (!u.empty()) j->undo.push_back([u]() { rmdir(u.c_str()); });
}
void rb_dir_removed(const ustr &win)
{
    Journal *j = journal.get();
    if (!j) return;
    std::string u = unix_path(win);
    if (!u.empty()) j->undo.push_back([u]() { mkdir(u.c_str(), 0755); });
}
void rb_dir_retry(const ustr &win, Journal::Late f)
{
    Journal *j = journal.get();
    if (!j) return;
    const std::string u = unix_path(win) + "/";
    for (auto &b : j->backups) if (!b.compare(0, u.size(), u)) { j->late.push_back(std::move(f)); return; }
}
void rb_dir_wanted(Journal *j, const ustr &win)
{
    std::string u = unix_path(win);
    while (!u.empty() && u.back() == '/') u.pop_back();
    outermost(j)->wanted.insert(std::move(u));
}
void rb_push(std::function<void()> f) { if (Journal *j = journal.get()) j->undo.push_back(std::move(f)); }

/* ------------------------------------------------------------------ persistent meta-undo (IND-1) */

static pthread_mutex_t g_meta_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<Journal *, int> g_meta_fds;

static void meta_close(Journal *j)
{
    tt::ScopedLock lk(g_meta_mu);
    auto it = g_meta_fds.find(j);
    if (it != g_meta_fds.end()) {
        if (it->second >= 0) close(it->second);
        g_meta_fds.erase(it);
    }
}

static void meta_record(Journal *j, uint8_t tag, const std::vector<uint8_t> &payload)
{
    if (!j) return;
    Journal *o = outermost(j);
    if (o->dir.empty() && backup_dir(o).empty()) return;
    if (o->lock < 0) return;
    int fd = -1;
    {
        tt::ScopedLock lk(g_meta_mu);
        auto it = g_meta_fds.find(o);
        if (it != g_meta_fds.end()) fd = it->second;
        else {
            fd = tt_openat_eintr(o->lock, "meta-undo", O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
            if (fd >= 0) {
                struct stat st;
                if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
                    (g_meta_fds.find(o) == g_meta_fds.end() && !tt::try_hash_insert_probe(g_meta_fds))) {
                    close(fd); fd = -1;
                } else g_meta_fds[o] = fd;
            }
        }
    }
    if (fd < 0 || payload.size() > UINT32_MAX) return;
    uint8_t hdr[9], trl[4];
    tt_wr32_le(hdr, 0x444E554Du /* "MUND" */);
    tt_wr32_le(hdr + 4, (uint32_t)payload.size());
    hdr[8] = tag;
    tt_wr32_le(trl, 0x52444E45u /* "ENDR" */);
    const off_t end = lseek(fd, 0, SEEK_END);
    if (end >= 0 &&
        (!tt_write_all_fd(fd, hdr, sizeof hdr) ||
         (!payload.empty() && !tt_write_all_fd(fd, payload.data(), payload.size())) ||
         !tt_write_all_fd(fd, trl, sizeof trl)))
        (void)tt_ftruncate_eintr(fd, end);
}

void rb_note_registered(Journal *j)
{
    if (!j) j = journal.get();
    if (!j || j->parent || j->lock < 0) return;
    int fd = tt_openat_eintr(j->lock, "reg", O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd >= 0) close(fd);
}

void rb_note_shortcut(const ustr &lnk)
{
    Journal *j = journal.get();
    if (!j) return;
    std::string u = unix_path(lnk);
    if (u.empty() || !j->seen.insert("sc" + u).second) return;
    struct stat st;
    if (lstat(u.c_str(), &st)) {
        if (errno == ENOENT || errno == ENOTDIR) {
            std::vector<uint8_t> pl;
            mu_ustr(pl, lnk);
            meta_record(j, MU_SC_DEL, pl);
        }
        return;
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 0) return;
    std::vector<uint8_t> data;
    if (!tt_read_regular_file(u.c_str(), data, UINT32_MAX, true)) return;
    size_t lnk_bytes = 0, pl_bytes = 0;
    if (!tt::checked_mul(lnk.size(), (size_t)2, &lnk_bytes) || lnk_bytes > UINT32_MAX ||
        !tt::checked_add((size_t)4, lnk_bytes, &pl_bytes) ||
        !tt::checked_add(pl_bytes, (size_t)4, &pl_bytes) ||
        !tt::checked_add(pl_bytes, data.size(), &pl_bytes) || pl_bytes > UINT32_MAX)
        return;
    std::vector<uint8_t> pl;
    if (!tt::try_vec_grow(pl, pl_bytes)) return;
    mu_ustr(pl, lnk);
    mu_bytes(pl, data.data(), data.size());
    meta_record(j, MU_SC_PUT, pl);
}

void rb_note_svc_new(const ustr &name)
{
    Journal *j = journal.get();
    if (!j) return;
    std::vector<uint8_t> pl;
    mu_ustr(pl, name);
    meta_record(j, MU_SVC_DEL, pl);
}

void rb_note_svc_state(const ustr &name, bool start)
{
    Journal *j = journal.get();
    if (!j) return;
    std::vector<uint8_t> pl;
    pl.push_back(start ? 1 : 0);
    mu_ustr(pl, name);
    meta_record(j, MU_SVC_STATE, pl);
}

void rb_note_svc_config(const ustr &name, DWORD type, DWORD start, DWORD errctl,
                        const ustr &cmd, const ustr &group, const ustr &deps,
                        const ustr &user, const ustr &display, const ustr &desc,
                        const DWORD dw[8], const bool have[8], DWORD reset,
                        const ustr &reboot, const ustr &command,
                        const std::vector<DWORD> &actions, const ustr &privs,
                        const std::vector<uint64_t> &sd)
{
    Journal *j = journal.get();
    if (!j) return;
    std::vector<uint8_t> pl;
    mu_ustr(pl, name);
    mu_u32(pl, type); mu_u32(pl, start); mu_u32(pl, errctl);
    mu_ustr(pl, cmd); mu_ustr(pl, group); mu_ustr(pl, deps);
    mu_ustr(pl, user); mu_ustr(pl, display); mu_ustr(pl, desc);
    uint8_t mask = 0;
    for (int i = 0; i < 8; i++) if (have[i]) mask |= (uint8_t)(1u << i);
    pl.push_back(mask);
    for (int i = 0; i < 8; i++) mu_u32(pl, dw[i]);
    mu_u32(pl, reset);
    mu_ustr(pl, reboot); mu_ustr(pl, command);
    mu_u32(pl, (uint32_t)actions.size());
    for (DWORD a : actions) mu_u32(pl, a);
    mu_ustr(pl, privs);
    mu_bytes(pl, sd.data(), sd.size() * sizeof(uint64_t));
    meta_record(j, MU_SVC_CFG, pl);
}

namespace {
struct MuReader {
    const uint8_t *p;
    size_t n, pos = 0;
    bool u8(uint8_t &v) { if (pos >= n) return false; v = p[pos++]; return true; }
    bool u32(uint32_t &v) { if (n - pos < 4) return false; v = tt_rd32_le(p + pos); pos += 4; return true; }
    bool bytes(std::vector<uint8_t> &out) {
        uint32_t sz = 0;
        if (!u32(sz) || sz > n - pos) return false;
        out.clear();
        if (!tt::try_vec_grow(out, sz)) return false;
        out.assign(p + pos, p + pos + sz);
        pos += sz;
        return true;
    }
    bool u16s(ustr &out) {
        uint32_t sz = 0;
        if (!u32(sz) || (sz & 1u) || sz > n - pos) return false;
        if (!tt::try_str_reset_resize(out, sz / 2)) return false;
        if (sz) memcpy(out.data(), p + pos, sz);
        pos += sz;
        return true;
    }
    bool tree(RegTree &root) {
        struct Frame { std::pair<ustr, RegTree> *slot; RegTree *node; };
        std::vector<Frame> stack;
        if (!tt::try_vec_grow(stack, 1)) return false;
        stack.push_back({ nullptr, &root });
        while (!stack.empty()) {
            Frame cur = stack.back();
            stack.pop_back();
            if (cur.slot && !u16s(cur.slot->first)) return false;
            RegTree &t = *cur.node;
            uint8_t lnk = 0; uint32_t nv = 0, ns = 0;
            if (!u8(lnk) || !u32(nv) || nv > (n - pos) / 12) return false;
            t.link = lnk != 0;
            t.values.clear();
            if (nv && !tt::try_vec_grow(t.values, nv)) return false;
            for (uint32_t i = 0; i < nv; i++) {
                RegValue v;
                if (!u16s(v.name) || !u32(v.type) || !bytes(v.data)) return false;
                t.values.push_back(std::move(v));
            }
            if (!u32(ns) || ns > (n - pos) / 13) return false;
            t.subkeys.clear();
            if (ns) {
                if (!tt::try_vec_grow(t.subkeys, ns) || !tt::try_vec_grow(stack, stack.size() + ns))
                    return false;
                t.subkeys.resize(ns);
                for (uint32_t i = ns; i-- > 0;)
                    stack.push_back({ &t.subkeys[i], &t.subkeys[i].second });
            }
        }
        return true;
    }
};
}  // namespace

static bool valid_predef_root(uint32_t r, HKEY_ &out)
{
    if (r < 0x80000000u || r > 0x80000005u) return false;
    out = (HKEY_)(intptr_t)(int32_t)r;
    return true;
}

static void replay_meta_undo(int dir_fd)
{
    int fd = tt_openat_eintr(dir_fd, "meta-undo", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return;
    }
    tt::TryBuf tb;
    uint8_t chunk[2048];
    for (;;) {
        ssize_t r = read(fd, chunk, sizeof chunk);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        if (!tb.append(chunk, (size_t)r)) { close(fd); return; }
    }
    close(fd);
    const uint8_t *bdata = (const uint8_t *)tb.data();
    size_t bsize = tb.size();

    struct Rec { uint8_t tag; size_t off, len; };
    std::vector<Rec> recs;
    size_t pos = 0;
    while (pos + 13 <= bsize) {
        if (tt_rd32_le(bdata + pos) != 0x444E554Du) break;
        uint32_t plen = tt_rd32_le(bdata + pos + 4);
        if ((size_t)plen > bsize - pos - 13) break;
        if (tt_rd32_le(bdata + pos + 9 + plen) != 0x52444E45u) break;
        recs.push_back({ bdata[pos + 8], pos + 9, plen });
        pos += 13 + (size_t)plen;
    }
    if (recs.empty()) return;

    Journal *prev = journal.get();
    journal.set(nullptr);
    typedef HANDLE (WINAPI *open_scm_t)(const WCHAR *, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *open_svc_t)(HANDLE, const WCHAR *, DWORD);
    typedef BOOL (WINAPI *close_svc_t)(HANDLE);
    typedef BOOL (WINAPI *del_svc_t)(HANDLE);
    typedef BOOL (WINAPI *ctrl_svc_t)(HANDLE, DWORD, void *);
    typedef BOOL (WINAPI *start_svc_t)(HANDLE, DWORD, const WCHAR **);
    typedef HANDLE (WINAPI *create_svc_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD, DWORD, const WCHAR *, const WCHAR *, DWORD *, const WCHAR *, const WCHAR *, const WCHAR *);
    typedef BOOL (WINAPI *change_svc_t)(HANDLE, DWORD, DWORD, DWORD, const WCHAR *, const WCHAR *, DWORD *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    typedef BOOL (WINAPI *change2_t)(HANDLE, DWORD, void *);
    typedef BOOL (WINAPI *setsd_t)(HANDLE, DWORD, const void *);

    for (auto it = recs.rbegin(); it != recs.rend(); ++it) {
        MuReader rd{ bdata + it->off, it->len, 0 };
        switch (it->tag) {
        case MU_REG_DEL_KEY: {
            uint32_t r = 0, view = 0, mw = 0; ustr key; HKEY_ root = nullptr;
            if (rd.u32(r) && rd.u32(view) && rd.u32(mw) && rd.u16s(key) && valid_predef_root(r, root)) {
                MachineWrites w((int)mw);
                delete_key_if_empty(root, key, view);
            }
            break;
        }
        case MU_REG_SET_VAL: {
            uint32_t r = 0, view = 0, mw = 0, ty = 0; ustr key, name; std::vector<uint8_t> data; HKEY_ root = nullptr;
            if (rd.u32(r) && rd.u32(view) && rd.u32(mw) && rd.u32(ty) && rd.u16s(key) && rd.u16s(name) && rd.bytes(data) && valid_predef_root(r, root)) {
                MachineWrites w((int)mw);
                reg_set(root, key, name, ty, data.data(), (DWORD)data.size(), view);
            }
            break;
        }
        case MU_REG_DEL_VAL: {
            uint32_t r = 0, view = 0, mw = 0; ustr key, name; HKEY_ root = nullptr;
            if (rd.u32(r) && rd.u32(view) && rd.u32(mw) && rd.u16s(key) && rd.u16s(name) && valid_predef_root(r, root)) {
                MachineWrites w((int)mw);
                reg_delete_value(root, key, name, view);
            }
            break;
        }
        case MU_REG_TREE: {
            uint32_t r = 0, view = 0, mw = 0; ustr key; RegTree t; HKEY_ root = nullptr;
            if (rd.u32(r) && rd.u32(view) && rd.u32(mw) && rd.u16s(key) && rd.tree(t) && valid_predef_root(r, root)) {
                MachineWrites w((int)mw);
                reg_delete_tree(root, key, view);
                write_tree(root, key, t, view);
            }
            break;
        }
        case MU_SVC_DEL: {
            ustr name;
            if (rd.u16s(name)) {
                HANDLE scm = api<open_scm_t>("advapi32", "OpenSCManagerW")(nullptr, nullptr, 0xF003Fu);
                HANDLE svc = scm ? api<open_svc_t>("advapi32", "OpenServiceW")(scm, wc(name), 0xF01FFu) : nullptr;
                if (svc) {
                    DWORD st_buf[7] = {};
                    api<ctrl_svc_t>("advapi32", "ControlService")(svc, 1 /* STOP */, st_buf);
                    api<del_svc_t>("advapi32", "DeleteService")(svc);
                    api<close_svc_t>("advapi32", "CloseServiceHandle")(svc);
                }
                if (scm) api<close_svc_t>("advapi32", "CloseServiceHandle")(scm);
            }
            break;
        }
        case MU_SVC_STATE: {
            uint8_t start = 0; ustr name;
            if (rd.u8(start) && rd.u16s(name)) {
                HANDLE scm = api<open_scm_t>("advapi32", "OpenSCManagerW")(nullptr, nullptr, 0xF003Fu);
                HANDLE svc = scm ? api<open_svc_t>("advapi32", "OpenServiceW")(scm, wc(name), 0xF01FFu) : nullptr;
                if (svc) {
                    DWORD st_buf[7] = {};
                    if (start) api<start_svc_t>("advapi32", "StartServiceW")(svc, 0, nullptr);
                    else api<ctrl_svc_t>("advapi32", "ControlService")(svc, 1 /* STOP */, st_buf);
                    api<close_svc_t>("advapi32", "CloseServiceHandle")(svc);
                }
                if (scm) api<close_svc_t>("advapi32", "CloseServiceHandle")(scm);
            }
            break;
        }
        case MU_SVC_CFG: {
            ustr name, cmd, group, deps, user, display, desc, reboot, command, privs;
            uint32_t type = 0, start = 0, errctl = 0, dw[8] = {}, reset = 0, nact = 0;
            uint8_t mask = 0;
            std::vector<DWORD> actions;
            std::vector<uint8_t> sd;
            bool ok = rd.u16s(name) && rd.u32(type) && rd.u32(start) && rd.u32(errctl) &&
                      rd.u16s(cmd) && rd.u16s(group) && rd.u16s(deps) && rd.u16s(user) &&
                      rd.u16s(display) && rd.u16s(desc) && rd.u8(mask);
            for (int i = 0; ok && i < 8; i++) ok = rd.u32(dw[i]);
            ok = ok && rd.u32(reset) && rd.u16s(reboot) && rd.u16s(command) && rd.u32(nact) && nact <= 1024 && nact <= (rd.n - rd.pos) / 4;
            if (ok) {
                for (uint32_t i = 0; ok && i < nact; i++) {
                    uint32_t a = 0;
                    ok = rd.u32(a);
                    if (ok) actions.push_back(a);
                }
                ok = ok && rd.u16s(privs) && rd.bytes(sd);
            }
            if (ok) {
                if (deps.empty() || deps.back() != u'\0') deps.push_back(u'\0');
                if (privs.empty() || privs.back() != u'\0') privs.push_back(u'\0');
                HANDLE scm = api<open_scm_t>("advapi32", "OpenSCManagerW")(nullptr, nullptr, 0xF003Fu);
                if (scm) {
                    const WCHAR *g = wc(group), *u = user.empty() ? nullptr : wc(user), *dn = display.empty() ? nullptr : wc(display);
                    HANDLE svc = api<open_svc_t>("advapi32", "OpenServiceW")(scm, wc(name), 0xF01FFu);
                    BOOL done = svc ? api<change_svc_t>("advapi32", "ChangeServiceConfigW")(svc, type, start, errctl, wc(cmd), g, nullptr, wc(deps), u, nullptr, dn)
                                    : (svc = api<create_svc_t>("advapi32", "CreateServiceW")(scm, wc(name), dn, 0xF01FFu, type, start, errctl, wc(cmd), g, nullptr, wc(deps), u, nullptr)) != nullptr;
                    if (done && svc) {
                        auto c2 = api<change2_t>("advapi32", "ChangeServiceConfig2W");
                        const WCHAR *dp = wc(desc); c2(svc, 1 /* DESCRIPTION */, &dp);
                        for (DWORD l : { 3u, 4u, 5u, 7u }) if (mask & (1u << l)) { DWORD v = dw[l]; c2(svc, l, &v); }
                        if (mask & (1u << 2)) {
                            static const DWORD none[2] = {};
                            struct FA { DWORD reset; const WCHAR *reboot, *command; DWORD n; const DWORD *actions; } f = {
                                reset, wc(reboot), wc(command), (DWORD)(actions.size() / 2), actions.empty() ? none : actions.data() };
                            c2(svc, 2, &f);
                        }
                        if (mask & (1u << 6)) { const WCHAR *pr = wc(privs); c2(svc, 6, &pr); }
                        if (!sd.empty()) api<setsd_t>("advapi32", "SetServiceObjectSecurity")(svc, 4, sd.data());
                    }
                    if (svc) api<close_svc_t>("advapi32", "CloseServiceHandle")(svc);
                    api<close_svc_t>("advapi32", "CloseServiceHandle")(scm);
                }
            }
            break;
        }
        case MU_SC_DEL: {
            ustr lnk;
            if (rd.u16s(lnk)) {
                std::string u = unix_path(lnk);
                if (!u.empty()) unlink(u.c_str());
            }
            break;
        }
        case MU_SC_PUT: {
            ustr lnk; std::vector<uint8_t> data;
            if (rd.u16s(lnk) && rd.bytes(data)) {
                std::string u = unix_path(lnk);
                if (!u.empty()) {
                    for (size_t sl = u.find('/', 1); sl != std::string::npos; sl = u.find('/', sl + 1)) {
                        std::string dir = u.substr(0, sl);
                        mkdir(dir.c_str(), 0755);
                    }
                    (void)tt_write_file_atomic(u.c_str(), data.empty() ? "" : (const void *)data.data(), data.size(), 0644, true);
                }
            }
            break;
        }
        default: break;
        }
    }
    journal.set(prev);
}

/* ------------------------------------------------------------------ an installation that died */

/* Its process is gone (fd, its folder, was locked by it and is ours now). If it died before committing or registering
 * its product, replay_meta_undo() undoes its registry, service, and shortcut changes; saved file backups are kept in
 * Config.Msi itself, with the list beside it. */
static void keep_backups(int fd, const std::string &dir)
{
    struct stat st;
    const bool committed = !fstatat(fd, "done", &st, AT_SYMLINK_NOFOLLOW);   /* it died while it deleted its backups */
    const bool registered = !fstatat(fd, "reg", &st, AT_SYMLINK_NOFOLLOW);
    if (!committed && !registered) replay_meta_undo(fd);
    const int dfd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    DIR *in = dfd < 0 ? nullptr : fdopendir(dfd);
    if (!in) { if (dfd >= 0) close(dfd); return; }
    bool kept = false;
    while (struct dirent *e = tt_readdir(in)) {
        const size_t n = strlen(e->d_name);
        if (e->d_type == DT_DIR) continue;
        const bool list = !strcmp(e->d_name, "list") && !fstatat(fd, "list", &st, AT_SYMLINK_NOFOLLOW) && st.st_size;   /* (empty: nothing was saved) */
        if (committed || (!list && (n < 4 || strcmp(e->d_name + n - 4, ".rbf")))) { unlinkat(fd, e->d_name, 0); continue; }
        keep_file(dir + "/" + e->d_name);
        kept = true;
    }
    closedir(in);
    if (kept) rb_log("an installation ended in the middle, the files it had replaced or removed are kept as %s-*, %s-list says where they were", dir.c_str(), dir.c_str());
}
void rb_sweep(Package *log)
{
    std::string root = unix_path(u"C:\\Config.Msi");
    if (root.empty()) return;
    ExecuteLock x;
    const int rfd = tt_open_eintr(root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    DIR *d = rfd < 0 ? nullptr : fdopendir(rfd);
    if (!d) { if (rfd >= 0) close(rfd); return; }
    Package *prev_log = replaying;
    replaying = log;
    while (struct dirent *e = tt_readdir(d)) {
        if (strncmp(e->d_name, "tt", 2)) continue;
        int fd = tt_openat_eintr(rfd, e->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        if (tt_flock_eintr_blocked(fd, LOCK_EX | LOCK_NB) == 0) {
            keep_backups(fd, root + "/" + e->d_name);
            unlinkat(rfd, e->d_name, AT_REMOVEDIR);
        }
        close(fd);
    }
    closedir(d);
    replaying = prev_log;
    rmdir(root.c_str());
}

/* ------------------------------------------------------------------ replay and commit */

/* committed: the installation stands. The list is renamed first: from here on a death leaves only things to delete */
static void clear(Journal &j, bool committed = false)
{
    meta_close(&j);
    const bool own = !j.dir.empty();
    if (own && committed) rename((j.dir + "/list").c_str(), (j.dir + "/done").c_str());
    for (auto &b : j.backups) unlink(b.c_str());   /* restored ones are gone already */
    if (own) {
        for (const char *n : { "/list", "/done", "/meta-undo", "/reg" }) unlink((j.dir + n).c_str());
        rmdir(j.dir.c_str());
        rmdir(j.dir.substr(0, j.dir.rfind('/')).c_str());
    }
    if (j.list >= 0) close(j.list);
    if (j.lock >= 0) close(j.lock);
    j.undo.clear(); j.seen.clear(); j.backups.clear(); j.dir.clear(); j.late.clear(); j.lock = j.list = -1; j.keep.clear();
}
void rb_replay(Journal &j, Package *log)
{
    Journal *prev = journal.get();
    Package *prev_log = replaying;
    journal.set(nullptr);   /* undoing records nothing */
    replaying = log;
    std::vector<std::function<void()>> u;
    u.swap(j.undo);
    for (auto it = u.rbegin(); it != u.rend(); ++it) (*it)();
    u.clear();
    j.backups.clear();   /* what is still there could not be restored */
    clear(j);
    journal.set(prev);
    replaying = prev_log;
}
void rb_commit(Journal &j, Package *owner)
{
    if (Journal *outer = j.parent) {
        j.parent = nullptr;
        /* a nested installation's changes are the outer one's to undo; its backups stay where they are until then */
        if (owner) {
            bool had_undo = !j.undo.empty();
            for (auto &f : j.undo) outer->undo.push_back(std::move(f));
            for (auto &b : j.backups) outer->backups.push_back(b);
            for (auto &f : j.late) outer->late.push_back(std::move(f));
            for (auto &k : j.keep) outer->keep.push_back(std::move(k));
            if (had_undo) outer->keep.push_back(ref<Obj>(owner));
            j.undo.clear(); j.seen.clear(); j.backups.clear(); j.late.clear(); j.keep.clear();
            return;
        }
    }
    std::vector<Journal::Late> late;
    late.swap(j.late);
    std::vector<Ptr<Obj>> keep;   /* (the packages that late belongs to) */
    keep.swap(j.keep);
    clear(j, true);
    JournalScope none(nullptr);
    for (auto &f : late) f(j.wanted);
}

void Package::destroy()
{
    auto close_h = api<BOOL (WINAPI *)(void *)>("kernel32", "CloseHandle");
    while (!async_threads.empty()) {
        void *th = async_threads.back();
        async_threads.pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (th && close_h) close_h(th);
    }
    if (ui_initialized) {
        ui_initialized = false;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        send_ui_terminate();
    }
}

Package::~Package()
{
    if (db) {
        tt::ScopedLock l(db->lock);
        if (db->pkg_props_owner == this) { db->pkg_props_owner = nullptr; db->pkg_props_cb = nullptr; }
    }
    rb.parent = nullptr;
    clear(rb, true);
}

}  // namespace msi
