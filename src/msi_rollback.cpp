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
#include "util/ctime_proof.h"
#include "util/fd_io.h"
#include "util/random.h"
#include "util/readdir.h"
#include "util/xattr_copy.h"
#include "util/reg_list.h"
#include <algorithm>
#include <set>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <unistd.h>


namespace msi {

__thread Journal *journal;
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
struct RegTree { std::vector<RegValue> values; std::vector<std::pair<ustr, RegTree>> subkeys; bool link = false; };

/* 0, or why the key or one in it cannot be read (a subkey that others delete meanwhile is no error). Two names led here again and
 * again: one that starts with a NUL (a C string for it is "", the key itself), and a link; the delete does not follow links in the
 * tree either, so the link is kept as one */
static LONG read_tree(HKEY_ root, const ustr &key, DWORD view, RegTree &t, int depth = 0)
{
    HKEY_ h = nullptr;
    std::vector<ustr> names;
    if (depth > 512) return 1003 /* ERROR_CAN_NOT_COMPLETE: deeper than a registry gets */;
    LONG e = api<open_t>("advapi32", "RegOpenKeyExW")(root, wc(key), depth ? 8 /* REG_OPTION_OPEN_LINK */ : 0, 0x20019 /* KEY_READ */ | view, &h);
    if (e) return e;
    e = tt_reg_list_values(h, t.values);
    for (RegValue &v : t.values) tt_reg_counted_name(&v.name);
    t.link = tt_reg_key_flags(h, nullptr) & 2;   /* (not by its value: any key may have one of that name and type) */
    if (!e && !t.link) e = tt_reg_list_keys(h, names);
    for (size_t i = 0; !e && i < names.size(); i++) {
        tt_reg_counted_name(&names[i]);
        t.subkeys.push_back({ names[i], RegTree() });
        e = read_tree(h, names[i], view, t.subkeys.back().second, depth + 1);
        if (tt_reg_gone(e)) { t.subkeys.pop_back(); e = 0; }
    }
    close_key(h);
    return e;
}
static void write_tree(HKEY_ root, const ustr &key, const RegTree &t, DWORD view)
{
    if (t.link) {
        SysWrite sys_;
        HKEY_ h = nullptr;
        LONG e = api<LONG (WINAPI *)(HKEY_, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY_ *, DWORD *)>("advapi32", "RegCreateKeyExW")(root, wc(key), 0, nullptr, 2 /* REG_OPTION_CREATE_LINK */, 0xF003F | view, nullptr, &h, nullptr);
        if (!e) {
            for (auto &v : t.values) if (LONG r = api<LONG (WINAPI *)(HKEY_, const WCHAR *, DWORD, DWORD, const void *, DWORD)>("advapi32", "RegSetValueExW")(h, wc(v.name), 0, v.type, v.data.data(), (DWORD)v.data.size())) e = r;
            close_key(h);
        }
        if (e) rb_log("link %s could not be restored", u8(key).c_str());
        return;
    }
    if (!reg_set(root, key, ustr(), 0, nullptr, (DWORD)-1, view)) rb_log("key %s could not be restored", u8(key).c_str());
    for (auto &v : t.values)
        if (!reg_set(root, key, v.name, v.type, v.data.data(), (DWORD)v.data.size(), view))
            rb_log("value %s\\%s could not be restored", u8(key).c_str(), u8(v.name).c_str());
    for (auto &s : t.subkeys) write_tree(root, key + u"\\" + s.first, s.second, view);
}
static void delete_key_if_empty(HKEY_ root, const ustr &key, DWORD view)
{
    if (reg_key_empty(root, key, view)) reg_delete_key(root, key, view);
}

/* an undo step writes with the rights the change was made with: a nested installation's (RemoveExistingProducts
 * of a per-machine product) are replayed by the outer one, maybe per-user (review 182 F6) */
void rb_reg_key(HKEY_ root, const ustr &key, DWORD view)
{
    Journal *j = journal;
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
    for (size_t i = first; i < levels.size(); i++) {
        if (!j->seen.insert("k" + key_id(root, levels[i], view)).second && i + 1 < levels.size()) continue;
        ustr k = levels[i];
        int mw = machine_writes;
        j->undo.push_back([root, k, view, mw]() { MachineWrites w(mw); delete_key_if_empty(root, k, view); });
    }
}
bool rb_reg_value(HKEY_ root, const ustr &key, const ustr &name, DWORD view)
{
    Journal *j = journal;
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
    int mw = machine_writes;
    if (!e) j->undo.push_back([root, key, view, v, mw]() {
        MachineWrites w(mw);
        if (!reg_set(root, key, v.name, v.type, v.data.data(), (DWORD)v.data.size(), view)) rb_log("value %s\\%s could not be restored", u8(key).c_str(), u8(v.name).c_str());
    });
    else j->undo.push_back([root, key, name, view, mw]() { MachineWrites w(mw); reg_delete_value(root, key, name, view); });
    return true;
}
bool rb_reg_tree(HKEY_ root, const ustr &key, DWORD view)
{
    Journal *j = journal;
    if (!j) return true;
    auto t = std::make_shared<RegTree>();
    if (LONG e = read_tree(root, key, view, *t)) return tt_reg_gone(e);
    int mw = machine_writes;
    j->undo.push_back([root, key, view, t, mw]() { MachineWrites w(mw); reg_delete_tree(root, key, view); write_tree(root, key, *t, view); });
    return true;
}

/* ------------------------------------------------------------------ files and folders */

/* synced: from is deleted next. False: errno, and to is gone */
static bool copy_file(const std::string &from, const std::string &to, mode_t mode, bool synced = false)
{
    int in;
    do { in = open(from.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC); } while (in < 0 && errno == EINTR);
    if (in < 0) return false;
    struct stat ist;
    if (fstat(in, &ist) != 0 || !S_ISREG(ist.st_mode)) { close(in); return false; }
    { int fl = fcntl(in, F_GETFL); if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(in, F_SETFL, fl & ~O_NONBLOCK); }
    int out;
    do { out = open(to.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, mode & 07777); } while (out < 0 && errno == EINTR);
    struct stat ost;
    if (out >= 0 && (fstat(out, &ost) != 0 || !S_ISREG(ost.st_mode))) { close(out); out = -1; }
    if (out >= 0) { int fl = fcntl(out, F_GETFL); if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(out, F_SETFL, fl & ~O_NONBLOCK); }
    bool ok = out >= 0;
    std::vector<char> buf(65536);
    while (ok) {
        ssize_t n = read(in, buf.data(), buf.size());
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { ok = n == 0; break; }
        for (ssize_t done = 0; ok && done < n;) {
            ssize_t w = write(out, buf.data() + done, (size_t)(n - done));
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) ok = false;
            else done += w;
        }
    }
    if (ok) {
        /* the copy is the file as it was: times and the DOS attributes, security etc. (xattrs) too (bug, review 182
         * F9: a restored copy had the time of the backup and lost its attributes) */
        struct stat st;
        if (!fstat(in, &st)) { struct timespec ts[2] = { st.st_atim, st.st_mtim }; futimens(out, ts); }
        tt_copy_xattrs(in, out);
        if ((synced && (errno = tt_fd_sync(out, true))) || (errno = tt_fd_close_error(out))) ok = false;
    }
    close(in);
    if (out >= 0) close(out);
    if (!ok) unlink(to.c_str());
    return ok;
}
/* Windows' _MSIExecute mutex, held while a backup folder is made or the stale ones are swept */
struct ExecuteLock {
    void *h;
    ExecuteLock() : h(api<void *(WINAPI *)(void *, BOOL, const WCHAR *)>("kernel32", "CreateMutexW")(nullptr, FALSE, (const WCHAR *)u"Global\\_MSIExecute"))
    {
        if (h) api<DWORD (WINAPI *)(void *, DWORD)>("kernel32", "WaitForSingleObject")(h, 30000);
    }
    ~ExecuteLock()
    {
        if (!h) return;
        api<BOOL (WINAPI *)(void *)>("kernel32", "ReleaseMutex")(h);
        api<BOOL (WINAPI *)(void *)>("kernel32", "CloseHandle")(h);
    }
    ExecuteLock(const ExecuteLock &) = delete;
    ExecuteLock &operator=(const ExecuteLock &) = delete;
};
/* the list's name once the product is registered: nothing in it is put back, the new files belong to what the registry says (until the
 * registry is undone as well: IND-1) */
static const char KEPT[] = "/kept-list";
/* a run's own folder (bug, review 182 F2: tt<pid>-<n> was reused after a crash, pids repeat), locked while the
 * run lives: the lock goes with a run that dies, and the next installation sweeps the folder */
static std::string backup_dir(Journal *j)   /* j: the outermost one */
{
    if (!j->dir.empty()) return j->dir;
    std::string c_root = unix_path(u"C:\\");
    if (c_root.empty()) return std::string();
    ExecuteLock x;
    int c_fd = open(c_root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (c_fd < 0) return std::string();
    std::string cfg_name = "Config.Msi";
    int cfg_fd = openat(c_fd, cfg_name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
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
        cfg_fd = openat(c_fd, cfg_name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (cfg_fd < 0 && errno == ENOENT) {
            if (mkdirat(c_fd, cfg_name.c_str(), 0755) == 0 || errno == EEXIST)
                cfg_fd = openat(c_fd, cfg_name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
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
            fd = openat(cfg_fd, nm, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) { sub = nm; break; }
            unlinkat(cfg_fd, nm, AT_REMOVEDIR);
            break;
        }
        if (errno != EEXIST) break;
    }
    close(cfg_fd);
    if (fd < 0) return std::string();
    flock(fd, LOCK_EX | LOCK_NB);
    j->lock = fd;
    j->list = openat(fd, j->registered ? KEPT + 1 : "list", O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC, 0600);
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

/* The list: what the next installation needs to put back what this one saved, should it die. Five lines for a backup: its name (its path when
 * it is beside its file), the file on the host and for Windows, its inode, its size and time; for a folder that was removed the first is empty */
enum { L_BACKUP, L_UNIX, L_WIN, L_INODE, L_STAMP, L_FIELDS };
static std::string stamp(const struct stat &st)
{
    char b[80];
    snprintf(b, sizeof b, "%lld %lld.%09ld", (long long)st.st_size, (long long)st.st_mtim.tv_sec, (long)st.st_mtim.tv_nsec);
    return b;
}
static std::string inode(const struct stat &st) { return std::to_string(st.st_dev) + ":" + std::to_string(st.st_ino); }
static Journal *outermost(Journal *j) { while (j->parent) j = j->parent; return j; }
static void note(int list, const std::string &b, const std::string &u, const ustr &win, const std::string &ino, const std::string &size)
{
    if (list < 0) return;   /* (its backup is then kept, not put back) */
    std::string w = u8(win);
    if ((b + u + w).find('\n') != std::string::npos) return;
    std::string t = b + "\n" + u + "\n" + w + "\n" + ino + "\n" + size + "\n";
    const off_t end = lseek(list, 0, SEEK_END);
    if (end >= 0 && !tt_write_all_fd(list, t.data(), t.size())) (void)!ftruncate(list, end);
}
void rb_alive()
{
    if (Journal *j = journal; j && (j = outermost(j))->list >= 0) futimens(j->list, nullptr);
}

void rb_registered()
{
    if (!journal) return;
    Journal *o = outermost(journal);
    if (o->registered) return;
    o->registered = journal;
    if (o->list >= 0) rename((o->dir + "/list").c_str(), (o->dir + KEPT).c_str());
}

static __thread bool refused;
bool rb_refused() { return refused; }
bool rb_file(const ustr &win, bool keep)
{
    refused = false;
    Journal *j = journal;
    if (!j) return false;
    rb_alive();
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
        note(o->list, name, u, win, inode(st), stamp(st));   /* before the file goes */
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
    if (!journal) return;
    std::string u = unix_path(win);
    if (!u.empty()) journal->undo.push_back([u]() { rmdir(u.c_str()); });
}
void rb_dir_removed(const ustr &win)
{
    if (!journal) return;
    std::string u = unix_path(win);
    if (u.empty()) return;
    journal->undo.push_back([u]() { mkdir(u.c_str(), 0755); });
    note(outermost(journal)->list, std::string(), u, win, std::string(), std::string());
}
void rb_dir_retry(const ustr &win, std::function<void()> f)
{
    if (!journal) return;
    const std::string u = unix_path(win) + "/";
    for (auto &b : journal->backups) if (!b.compare(0, u.size(), u)) { journal->late.push_back(std::move(f)); return; }
}
void rb_push(std::function<void()> f) { if (journal) journal->undo.push_back(std::move(f)); }

/* ------------------------------------------------------------------ an installation that died */

/* Its process is gone (fd, its folder, was locked by it and is ours now): what it saved goes back, newest first, where nothing is or what
 * is there was changed no later than its last sign of life, the list's time (rb_alive), so by it, and nothing once its product was
 * registered (rb_registered). Everything else stays: a file changed
 * since is not overwritten, and its old state, like every backup that has no entry (older versions of Titania wrote none), is kept in
 * Config.Msi itself, with the list beside it. Registry values are not in the list */
static void undo_dead(int fd, const std::string &dir)
{
    std::vector<uint8_t> d;
    struct stat done, life = {};
    const bool committed = !fstatat(fd, "done", &done, AT_SYMLINK_NOFOLLOW);   /* it died while it deleted its backups */
    const bool registered = !fstatat(fd, KEPT + 1, &done, AT_SYMLINK_NOFOLLOW);
    const std::string list = dir + (committed ? "/done" : registered ? KEPT : "/list");
    std::set<std::string> back;   /* what is back already: an older entry for the same file is the state before it */
    bool clock = false, kept = false;
    if (int l = tt_open_regular_ro(list.c_str(), &life); l >= 0) { clock = tt_ctime_proof(l, life); close(l); }
    tt_read_regular_file(list.c_str(), d, 256u << 20);
    std::vector<std::string> f;
    for (size_t i = 0, e; i < d.size() && (e = std::find(d.begin() + (ptrdiff_t)i, d.end(), '\n') - d.begin()) < d.size(); i = e + 1) f.emplace_back(d.begin() + (ptrdiff_t)i, d.begin() + (ptrdiff_t)e);
    for (size_t i = f.size() / L_FIELDS; i-- > 0;) {
        const std::string *r = &f[i * L_FIELDS], &u = r[L_UNIX];
        const std::string now = unix_path(u16(r[L_WIN].c_str()));
        if (strcasecmp(now.c_str(), u.c_str())) continue;   /* the prefix or the drive is elsewhere now */
        if (r[L_BACKUP].empty()) { if (!committed && !registered) mkdir(u.c_str(), 0755); continue; }
        const bool by = beside(r[L_BACKUP], u);
        if (!by && r[L_BACKUP].find('/') != std::string::npos) continue;
        const std::string b = by ? r[L_BACKUP] : dir + "/" + r[L_BACKUP];
        struct stat bs, us;
        /* the file itself, or a copy that was finished */
        if (lstat(b.c_str(), &bs) || !S_ISREG(bs.st_mode) || (inode(bs) != r[L_INODE] && stamp(bs) != r[L_STAMP])) continue;
        if (committed) { if (by) unlink(b.c_str()); continue; }
        bool put = false;
        const int t = open(now.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (t < 0) put = errno == ENOENT;
        else {
            put = back.count(now) || (clock && !fstat(t, &us) && S_ISREG(us.st_mode) && tt_ctime_proof(t, us) &&
                  (us.st_ctim.tv_sec < life.st_mtim.tv_sec || (us.st_ctim.tv_sec == life.st_mtim.tv_sec && us.st_ctim.tv_nsec &&
                                                               us.st_ctim.tv_nsec <= life.st_mtim.tv_nsec)));
            close(t);
        }
        if (put && !registered) {
            rb_log("%s is put back, an installation that ended in the middle had changed it", u.c_str());
            move_back(b, t < 0 ? u : now, bs.st_mode);
            back.insert(t < 0 ? u : now);
        }
        else {
            rb_log("%s stays as it is, its state before an installation that ended in the middle is %s", u.c_str(), (by ? b : keep_file(b)).c_str());
            kept = true;
        }
    }
    const int dfd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    DIR *in = dfd < 0 ? nullptr : fdopendir(dfd);
    if (!in) { if (dfd >= 0) close(dfd); return; }
    while (struct dirent *e = tt_readdir(in)) {
        const size_t n = strlen(e->d_name);
        if (e->d_type == DT_DIR || !strcmp(e->d_name, "list") || !strcmp(e->d_name, "done") || !strcmp(e->d_name, KEPT + 1)) continue;
        if (committed || n < 4 || strcmp(e->d_name + n - 4, ".rbf")) { unlinkat(fd, e->d_name, 0); continue; }
        rb_log("a file of an installation that ended in the middle is kept as %s", keep_file(dir + "/" + e->d_name).c_str());
        kept = true;
    }
    closedir(in);
    if (!kept || keep_file(list) == list) unlink(list.c_str());
}
void rb_sweep(Package *log)
{
    std::string root = unix_path(u"C:\\Config.Msi");
    if (root.empty()) return;
    ExecuteLock x;
    const int rfd = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    DIR *d = rfd < 0 ? nullptr : fdopendir(rfd);
    if (!d) { if (rfd >= 0) close(rfd); return; }
    Package *prev_log = replaying;
    replaying = log;
    while (struct dirent *e = tt_readdir(d)) {
        if (strncmp(e->d_name, "tt", 2)) continue;
        int fd = openat(rfd, e->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        if (!flock(fd, LOCK_EX | LOCK_NB)) {
            undo_dead(fd, root + "/" + e->d_name);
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
    const bool own = !j.dir.empty();
    if (own && committed) rename((j.dir + (j.registered ? KEPT : "/list")).c_str(), (j.dir + "/done").c_str());
    for (auto &b : j.backups) unlink(b.c_str());   /* restored ones are gone already */
    if (own) {
        for (const char *n : { "/list", "/done", KEPT }) unlink((j.dir + n).c_str());
        rmdir(j.dir.c_str());
        rmdir(j.dir.substr(0, j.dir.rfind('/')).c_str());
    }
    if (j.list >= 0) close(j.list);
    if (j.lock >= 0) close(j.lock);
    j.undo.clear(); j.seen.clear(); j.backups.clear(); j.dir.clear(); j.late.clear(); j.lock = j.list = -1; j.registered = nullptr; j.keep.clear();
}
void rb_replay(Journal &j, Package *log)
{
    Journal *prev = journal;
    Package *prev_log = replaying;
    journal = nullptr;   /* undoing records nothing */
    replaying = log;
    if (Journal *o = outermost(&j); o->registered == &j) {   /* the registration is undone, too */
        o->registered = nullptr;
        if (o->list >= 0) rename((o->dir + KEPT).c_str(), (o->dir + "/list").c_str());
    }
    std::vector<std::function<void()>> u;
    u.swap(j.undo);
    for (auto it = u.rbegin(); it != u.rend(); ++it) (*it)();
    u.clear();
    j.backups.clear();   /* what is still there could not be restored */
    clear(j);
    journal = prev;
    replaying = prev_log;
}
void rb_commit(Journal &j, Package *owner)
{
    if (Journal *outer = j.parent) {
        j.parent = nullptr;
        /* a nested installation's changes are the outer one's to undo; its backups stay where they are until then */
        if (owner) {
            if (Journal *o = outermost(outer); o->registered == &j) o->registered = outer;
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
    std::vector<std::function<void()>> late;
    late.swap(j.late);
    std::vector<Ptr<Obj>> keep;   /* (the packages that late belongs to) */
    keep.swap(j.keep);
    clear(j, true);
    JournalScope none(nullptr);
    for (auto &f : late) f();
}

Package::~Package()
{
    for (void *th : async_threads) api<BOOL (WINAPI *)(void *)>("kernel32", "CloseHandle")(th);
    async_threads.clear();
    if (db) {
        tt::ScopedLock l(db->lock);
        if (db->pkg_props_owner == this) { db->pkg_props_owner = nullptr; db->pkg_props_cb = nullptr; }
    }
    rb.parent = nullptr;
    clear(rb, true);
    if (ui_initialized) send_ui_terminate();
}

}  // namespace msi
