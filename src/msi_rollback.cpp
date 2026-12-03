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
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace msi {

__thread Journal *journal;

static std::string key_id(HKEY_ root, const ustr &key, DWORD view) { return std::to_string((uintptr_t)root) + "|" + std::to_string(view) + "|" + u8(upper(key)); }

/* ------------------------------------------------------------------ registry */

typedef LONG (WINAPI *open_t)(HKEY_, const WCHAR *, DWORD, DWORD, HKEY_ *);
typedef LONG (WINAPI *close_t)(HKEY_);
static HKEY_ open_key(HKEY_ root, const ustr &key, DWORD view)
{
    HKEY_ h = nullptr;
    return api<open_t>("advapi32", "RegOpenKeyExW")(root, wc(key), 0, 0x20019 /* KEY_READ */ | view, &h) ? nullptr : h;
}
static void close_key(HKEY_ h) { api<close_t>("advapi32", "RegCloseKey")(h); }

struct RegValue { ustr name; DWORD type = 0; std::vector<uint8_t> data; };
struct RegTree { std::vector<RegValue> values; std::vector<std::pair<ustr, RegTree>> subkeys; };

static bool read_value(HKEY_ h, const ustr &name, RegValue &v)
{
    typedef LONG (WINAPI *q_t)(HKEY_, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    DWORD size = 0;
    const WCHAR *n = name.empty() ? nullptr : wc(name);
    if (api<q_t>("advapi32", "RegQueryValueExW")(h, n, nullptr, &v.type, nullptr, &size)) return false;
    v.name = name;
    v.data.resize(size);
    return !api<q_t>("advapi32", "RegQueryValueExW")(h, n, nullptr, &v.type, v.data.data(), &size) && (v.data.resize(size), true);
}
static void read_tree(HKEY_ h, RegTree &t, int depth)
{
    typedef LONG (WINAPI *ev_t)(HKEY_, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *ek_t)(HKEY_, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
    for (DWORD i = 0;; i++) {
        WCHAR b[16384]; DWORD n = 16384;
        if (api<ev_t>("advapi32", "RegEnumValueW")(h, i, b, &n, nullptr, nullptr, nullptr, nullptr)) break;
        RegValue v;
        if (read_value(h, ustr((const char16_t *)b, n), v)) t.values.push_back(std::move(v));
    }
    if (depth > 64) return;
    for (DWORD i = 0;; i++) {
        WCHAR b[512]; DWORD n = 512;
        if (api<ek_t>("advapi32", "RegEnumKeyExW")(h, i, b, &n, nullptr, nullptr, nullptr, nullptr)) break;
        ustr name((const char16_t *)b, n);
        HKEY_ sub = nullptr;
        if (api<open_t>("advapi32", "RegOpenKeyExW")(h, b, 0, 0x20019, &sub)) continue;
        t.subkeys.push_back({ name, RegTree() });
        read_tree(sub, t.subkeys.back().second, depth + 1);
        close_key(sub);
    }
}
static void write_tree(HKEY_ root, const ustr &key, const RegTree &t, DWORD view)
{
    reg_set(root, key, ustr(), 0, nullptr, (DWORD)-1, view);
    for (auto &v : t.values) reg_set(root, key, v.name, v.type, v.data.data(), (DWORD)v.data.size(), view);
    for (auto &s : t.subkeys) write_tree(root, key + u"\\" + s.first, s.second, view);
}
static void delete_key_if_empty(HKEY_ root, const ustr &key, DWORD view)
{
    if (!reg_key_exists(root, key, view) || !reg_values(root, key, view).empty() || !reg_subkeys(root, key, view).empty()) return;
    reg_delete_key(root, key, view);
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
void rb_reg_value(HKEY_ root, const ustr &key, const ustr &name, DWORD view)
{
    Journal *j = journal;
    if (!j) return;
    rb_reg_key(root, key, view);
    if (!j->seen.insert("v" + key_id(root, key, view) + "|" + u8(upper(name))).second) return;
    RegValue v;
    bool had = false;
    if (HKEY_ h = open_key(root, key, view)) { had = read_value(h, name, v); close_key(h); }
    int mw = machine_writes;
    if (had) j->undo.push_back([root, key, view, v, mw]() { MachineWrites w(mw); reg_set(root, key, v.name, v.type, v.data.data(), (DWORD)v.data.size(), view); });
    else j->undo.push_back([root, key, name, view, mw]() { MachineWrites w(mw); reg_delete_value(root, key, name, view); });
}
void rb_reg_tree(HKEY_ root, const ustr &key, DWORD view)
{
    Journal *j = journal;
    if (!j) return;
    HKEY_ h = open_key(root, key, view);
    if (!h) return;
    auto t = std::make_shared<RegTree>();
    read_tree(h, *t, 0);
    close_key(h);
    int mw = machine_writes;
    j->undo.push_back([root, key, view, t, mw]() { MachineWrites w(mw); reg_delete_tree(root, key, view); write_tree(root, key, *t, view); });
}

/* ------------------------------------------------------------------ files and folders */

static bool copy_file(const std::string &from, const std::string &to, mode_t mode)
{
    int in = open(from.c_str(), O_RDONLY | O_CLOEXEC);
    if (in < 0) return false;
    int out = open(to.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode & 07777);
    bool ok = out >= 0;
    char buf[65536];
    while (ok) {
        ssize_t n = read(in, buf, sizeof buf);
        if (n <= 0) { ok = n == 0; break; }
        for (ssize_t done = 0; ok && done < n;) { ssize_t w = write(out, buf + done, (size_t)(n - done)); if (w <= 0) ok = false; else done += w; }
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
/* a run's own folder (bug, review 182 F2: tt<pid>-<n> was reused after a crash, pids repeat), locked while the
 * run lives: the lock goes with a run that dies, and the next installation sweeps the folder */
static std::string backup_dir(Journal *j)
{
    if (!j->dir.empty()) return j->dir;
    std::string root = unix_path(u"C:\\Config.Msi");
    if (root.empty()) return root;
    ExecuteLock x;
    mkdir(root.c_str(), 0755);
    std::string t = root + "/ttXXXXXX";
    if (!mkdtemp(&t[0])) return std::string();
    int fd = open(t.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd >= 0) { flock(fd, LOCK_EX | LOCK_NB); j->locks.push_back(fd); }
    return j->dir = t;
}
void rb_sweep()
{
    std::string root = unix_path(u"C:\\Config.Msi");
    if (root.empty()) return;
    ExecuteLock x;
    DIR *d = opendir(root.c_str());
    if (!d) return;
    while (struct dirent *e = readdir(d)) {
        if (strncmp(e->d_name, "tt", 2)) continue;
        std::string sub = root + "/" + e->d_name;
        int fd = open(sub.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        if (!flock(fd, LOCK_EX | LOCK_NB)) {   /* its run is gone: what it saved cannot be restored any more */
            if (DIR *in = fdopendir(dup(fd))) {
                while (struct dirent *f = readdir(in)) if (f->d_type != DT_DIR) unlinkat(fd, f->d_name, 0);
                closedir(in);
            }
            rmdir(sub.c_str());
        }
        close(fd);
    }
    closedir(d);
    rmdir(root.c_str());
}
static void move_back(const std::string &b, const std::string &u, mode_t mode)
{
    if (!rename(b.c_str(), u.c_str())) return;
    if (copy_file(b, u, mode)) unlink(b.c_str());
}

bool rb_file(const ustr &win, bool keep)
{
    Journal *j = journal;
    if (!j) return false;
    std::string u = unix_path(win);
    if (u.empty() || !j->seen.insert("f" + u).second) return false;
    struct stat st;
    if (lstat(u.c_str(), &st)) {   /* new: rollback deletes it */
        j->undo.push_back([u]() { unlink(u.c_str()); });
        return false;
    }
    if (!S_ISREG(st.st_mode)) return false;
    std::string d = backup_dir(j);
    if (d.empty()) return false;
    std::string b = d + "/" + std::to_string(j->backups.size()) + ".rbf";
    bool moved = false;
    if (!keep && !rename(u.c_str(), b.c_str())) moved = true;
    else if (!copy_file(u, b, st.st_mode)) return false;
    j->backups.push_back(b);
    mode_t mode = st.st_mode;
    j->undo.push_back([u, b, mode]() { unlink(u.c_str()); move_back(b, u, mode); });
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
    if (!u.empty()) journal->undo.push_back([u]() { mkdir(u.c_str(), 0755); });
}
void rb_push(std::function<void()> f) { if (journal) journal->undo.push_back(std::move(f)); }

/* ------------------------------------------------------------------ replay and commit */

static void clear(Journal &j)
{
    for (auto &b : j.backups) unlink(b.c_str());   /* restored ones are gone already */
    if (!j.dir.empty()) j.dirs.push_back(j.dir);
    for (auto &d : j.dirs) { rmdir(d.c_str()); rmdir(d.substr(0, d.rfind('/')).c_str()); }
    for (int fd : j.locks) close(fd);
    j.undo.clear(); j.seen.clear(); j.backups.clear(); j.dirs.clear(); j.dir.clear(); j.locks.clear();
}
void rb_replay(Journal &j)
{
    Journal *prev = journal;
    journal = nullptr;   /* undoing records nothing */
    std::vector<std::function<void()>> u;
    u.swap(j.undo);
    for (auto it = u.rbegin(); it != u.rend(); ++it) (*it)();
    u.clear();
    clear(j);
    journal = prev;
}
void rb_commit(Journal &j)
{
    if (Journal *outer = j.parent) {
        /* a nested installation's changes are the outer one's to undo; its backups stay where they are until then */
        for (auto &f : j.undo) outer->undo.push_back(std::move(f));
        for (auto &b : j.backups) outer->backups.push_back(b);
        for (auto &d : j.dirs) outer->dirs.push_back(d);
        if (!j.dir.empty()) outer->dirs.push_back(j.dir);
        for (int fd : j.locks) outer->locks.push_back(fd);
        j.undo.clear(); j.seen.clear(); j.backups.clear(); j.dirs.clear(); j.dir.clear(); j.locks.clear();
        return;
    }
    clear(j);
}

/* undo steps that hold the package keep it alive, so a package that dies has only plain ones left */
Package::~Package()
{
    if (!rb.undo.empty() || !rb.backups.empty() || !rb.dir.empty() || !rb.locks.empty()) rb_commit(rb);
}

}  // namespace msi
