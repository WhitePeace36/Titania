/*
 * Windows Installer packages: properties (Property table, system properties, the command line),
 * the condition language, formatted strings, directory resolution, feature/component states
 * (costing), and the action engine with the standard actions real packages use plus custom
 * actions (DLL from the Binary table or an installed file, EXE, set property/directory, error).
 *
 * Execution model: actions between InstallInitialize and InstallFinalize that change the system
 * add operations to the installation script, which runs at InstallFinalize (or InstallExecute),
 * in order, interleaved with deferred custom actions (CustomActionData is captured when they are
 * scheduled). A failed or cancelled sequence rolls back what ran (src/msi_rollback.cpp) and the rollback
 * custom actions the script reached.
 */
#include "msi.h"
#include "util/close_error.h"
#include "util/fd_io.h"
#include "util/file_save.h"
#include "util/pe_view.h"
#include "util/reg_list.h"
#include "util/oleaut_decl.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/code_ptr.h"
#include "util/call_refs.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/guest_probe.h"
#include "cab.h"
#include "com_server.h"
extern void tt_com_mta_retire_drop(bool drain_now);
extern void tt_com_mta_drain_retired(void);
#include "oaidl.h"
#include <algorithm>
#include <errno.h>
#include <fcntl.h>
#include <map>
#include <new>
#include <set>
#include <stdarg.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <climits>
#include "util/fnv1a.h"
#include "util/win_path.h"
#include "util/sized_read.h"
#include "util/find_end.h"
#include "util/copy_over.h"
#include "util/host_clock.h"
#include "util/random.h"
#include "util/time64.h"
#include "util/sysv_lock.h"
extern __thread bool tt_spawn_no_job;   /* spawn.cpp */

extern uint64_t tt_version_disk_fixed(LPCWSTR file);   /* version.cpp */
extern bool tt_pfr_record_rename(const char *src_nt_u8, const char *dst_nt_u8);   /* process_env.cpp */

namespace msi {

UIState ui{ 1 };   /* INSTALLUILEVEL_DEFAULT */
pthread_mutex_t ui_lock = PTHREAD_MUTEX_INITIALIZER;

/* ------------------------------------------------------------------ small helpers */

struct PkgJournalScope {
    Journal *prev;
    [[gnu::always_inline]] explicit PkgJournalScope(Journal *j) : prev(journal.get()) { journal.set(j); }
    [[gnu::always_inline]] ~PkgJournalScope() { journal.set(prev); }
    PkgJournalScope(const PkgJournalScope &) = delete;
    PkgJournalScope &operator=(const PkgJournalScope &) = delete;
};

static ustr S(const char *s) { return ustr(s, s + strlen(s)); }
static bool ends_with_bs(const ustr &s) { return !s.empty() && s.back() == u'\\'; }
static ustr with_bs(const ustr &s) { return s.empty() || ends_with_bs(s) ? s : s + u"\\"; }
static ustr long_name(const ustr &n) { size_t b = n.find(u'|'); return b == ustr::npos ? n : n.substr(b + 1); }
/* single path component from an MSI table: no separators, drive colons, NULs, "." or ".." */
static bool safe_component(const ustr &s)
{
    if (s.empty() || s == u"." || s == u"..") return false;
    for (char16_t c : s) if (c == u'\\' || c == u'/' || c == u':' || c == u'\0') return false;
    return true;
}
static std::string norm_unix(const std::string &p)
{
    if (p.empty() || p[0] != '/') return {};
    std::vector<std::string> parts;
    size_t i = 0;
    while (i < p.size()) {
        while (i < p.size() && p[i] == '/') i++;
        size_t j = i;
        while (j < p.size() && p[j] != '/') j++;
        if (j > i) {
            std::string seg = p.substr(i, j - i);
            if (seg == "..") { if (!parts.empty()) parts.pop_back(); }
            else if (seg != ".") parts.push_back(std::move(seg));
        }
        i = j;
    }
    std::string out;
    for (auto &seg : parts) { out += '/'; out += seg; }
    return out.empty() ? std::string("/") : out;
}
static bool under_drive_c(const ustr &win, bool allow_leaf_symlink = false);
template <class F> static F k32(const char *n) { return api<F>("kernel32", n); }
#define MSI_API(dll, name, ...) \
    ({ static void *tt_cb_slot_; (__VA_ARGS__)tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
#define MSI_K32(name, ...) MSI_API("kernel32", name, __VA_ARGS__)
#define MSI_ADV(name, ...) MSI_API("advapi32", name, __VA_ARGS__)

std::string unix_path(const ustr &win)
{
    char *u = tt_win_to_unix(u8(win).c_str());
    std::string r = u ? u : "";
    free(u);
    return r;
}
static bool under_drive_c(const ustr &win, bool allow_leaf_symlink)
{
    if (win.empty() || !tt_prefix || !tt_prefix[0]) return false;
    if (win.size() >= 2 && (win[0] == u'\\' || win[0] == u'/') && (win[1] == u'\\' || win[1] == u'/')) return false;
    if (allow_leaf_symlink && (win.back() == u'\\' || win.back() == u'/')) return false;
    for (size_t i = 0; i < win.size(); ) {
        while (i < win.size() && (win[i] == u'\\' || win[i] == u'/')) i++;
        size_t j = i;
        while (j < win.size() && win[j] != u'\\' && win[j] != u'/') j++;
        if (j - i == 2 && win[i] == u'.' && win[i + 1] == u'.') return false;
        i = j;
    }
    std::string u = unix_path(win);
    if (u.empty()) return false;
    std::string nu = norm_unix(u);
    std::string root = norm_unix(std::string(tt_prefix) + "/drive_c");
    if (root.empty()) return false;
    if (nu != root && !(nu.size() > root.size() && nu.compare(0, root.size(), root) == 0 && nu[root.size()] == '/'))
        return false;
    auto real_str = [](const std::string &p, std::string &out) -> bool {
        char *r = realpath(p.c_str(), nullptr);
        if (!r) return false;
        out.assign(r);
        free(r);
        return true;
    };
    std::string croot;
    if (!real_str(root, croot)) croot = root;
    auto in_croot = [&](const std::string &cr) -> bool {
        return cr == croot || (cr.size() > croot.size() && cr.compare(0, croot.size(), croot) == 0 && cr[croot.size()] == '/');
    };
    auto check_dir_ancestors = [&](std::string probe) -> bool {
        for (;;) {
            std::string cr;
            if (real_str(probe, cr)) return in_croot(cr);
            /* refuse dangling symlinks, symlink loops, or inaccessible path components */
            struct stat lst;
            if (lstat(probe.c_str(), &lst) == 0 || errno != ENOENT) return false;
            size_t sl = probe.rfind('/');
            if (sl == std::string::npos || sl == 0) return false;
            probe.resize(sl);
        }
    };
    if (allow_leaf_symlink) {
        if (nu == root) return false;
        size_t sl = nu.rfind('/');
        if (sl == std::string::npos || sl == 0) return false;
        std::string parent = nu.substr(0, sl);
        if (parent != root && !(parent.size() > root.size() && parent.compare(0, root.size(), root) == 0 && parent[root.size()] == '/'))
            return false;
        if (!check_dir_ancestors(parent)) return false;
        struct stat lst;
        if (lstat(nu.c_str(), &lst) != 0) return errno == ENOENT;
        if (S_ISLNK(lst.st_mode)) {
            struct stat tst;
            if (stat(nu.c_str(), &tst) == 0 && S_ISDIR(tst.st_mode)) return false;
            return true;
        }
        std::string cr;
        return real_str(nu, cr) && in_croot(cr);
    }
    return check_dir_ancestors(nu);
}
static bool prepare_overwrite_msi(const ustr &dst)
{
    if (!under_drive_c(dst, true)) return false;
    std::string up = unix_path(dst);
    if (up.empty()) return false;
    struct stat lst{};
    if (lstat(up.c_str(), &lst) != 0) return errno == ENOENT;
    if (S_ISLNK(lst.st_mode)) {
        struct stat tst{};
        if (stat(up.c_str(), &tst) == 0 && S_ISDIR(tst.st_mode)) return false;
        return unlink(up.c_str()) == 0 || errno == ENOENT;
    }
    if (S_ISREG(lst.st_mode)) {
        if (!(lst.st_mode & 0200)) (void)chmod(up.c_str(), (lst.st_mode & 07777) | 0200);
        auto gfa = MSI_K32("GetFileAttributesW", DWORD (WINAPI *)(const WCHAR *));
        auto sfa = MSI_K32("SetFileAttributesW", BOOL (WINAPI *)(const WCHAR *, DWORD));
        DWORD attrs = gfa(wc(dst));
        if (attrs != 0xFFFFFFFFu && (attrs & 0x1u /* FILE_ATTRIBUTE_READONLY */)) {
            DWORD next = attrs & ~0x1u;
            sfa(wc(dst), next ? next : 0x80u);
        }
    }
    return true;
}
static bool same_host_entry(const ustr &a, const ustr &b)
{
    std::string ua = unix_path(a), ub = unix_path(b);
    if (ua.empty() || ub.empty()) return false;
    struct stat sa{}, sb{};
    return lstat(ua.c_str(), &sa) == 0 && lstat(ub.c_str(), &sb) == 0 &&
           sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}
static bool file_exists(const ustr &win) { struct stat st; std::string u = unix_path(win); return !u.empty() && !stat(u.c_str(), &st) && S_ISREG(st.st_mode); }
static bool dir_exists(const ustr &win) { struct stat st; std::string u = unix_path(win); return !u.empty() && !stat(u.c_str(), &st) && S_ISDIR(st.st_mode); }
static int open_reg_ro_nb(const std::string &path, struct stat *st_out = nullptr)
{
    if (path.empty()) return -1;
    int fd;
    do { fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); errno = EINVAL; return -1; }
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    if (st_out) *st_out = st;
    return fd;
}
static int open_log_fd_safe(const std::string &path)
{
    if (path.empty() || tt_save_share_check(path.c_str())) return -1;
    int fd;
    do { fd = open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0644); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); errno = EINVAL; return -1; }
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    return fd;
}
static std::string find_ci_entry_fd(int dir_fd, const std::string &want)
{
    int dup_fd = fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) return {};
    DIR *d = fdopendir(dup_fd);
    if (!d) { close(dup_fd); return {}; }
    std::string match;
    while (dirent *e = readdir(d)) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (!strcasecmp(e->d_name, want.c_str())) {
            match = e->d_name;
            if (match == want) break;
        }
    }
    closedir(d);
    return match;
}
/* create a Windows directory and its parents iteratively without following symlinks */
static bool make_dirs(const ustr &win)
{
    ustr p = win;
    for (char16_t &ch : p) if (ch == u'/') ch = u'\\';
    while (ends_with_bs(p) && p.size() > 3) p.pop_back();
    if (p.size() < 3 || p[1] != u':' || p[2] != u'\\') return false;
    ustr root_w = p.substr(0, 3);
    std::vector<ustr> comps;
    for (size_t pos = 3; pos < p.size(); ) {
        while (pos < p.size() && p[pos] == u'\\') pos++;
        size_t end = p.find(u'\\', pos);
        if (end == ustr::npos) end = p.size();
        if (end > pos) {
            ustr seg = p.substr(pos, end - pos);
            if (!safe_component(seg)) return false;
            if (!tt::try_vec_grow(comps, comps.size() + 1)) return false;
            comps.push_back(std::move(seg));
        }
        pos = end;
    }
    std::string root_u = unix_path(root_w);
    if (root_u.empty()) return false;
    int cur;
    do { cur = open(root_u.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (cur < 0 && errno == EINTR);
    if (cur < 0) return false;
    ustr cur_w = root_w;
    for (const ustr &seg_w : comps) {
        std::string seg = u8(seg_w);
        if (seg.empty()) { close(cur); return false; }
        int nxt;
        do { nxt = openat(cur, seg.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (nxt < 0 && errno == EINTR);
        if (nxt < 0 && errno == ENOENT) {
            std::string match = find_ci_entry_fd(cur, seg);
            if (!match.empty()) {
                do { nxt = openat(cur, match.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (nxt < 0 && errno == EINTR);
            } else {
                if (mkdirat(cur, seg.c_str(), 0755) == 0) {
                    ustr next_w = cur_w.size() == 3 ? (cur_w + seg_w) : (cur_w + u"\\" + seg_w);
                    rb_dir_created(next_w);
                } else if (errno != EEXIST) {
                    close(cur);
                    return false;
                }
                do { nxt = openat(cur, seg.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (nxt < 0 && errno == EINTR);
            }
        }
        close(cur);
        if (nxt < 0) return false;
        cur = nxt;
        cur_w = cur_w.size() == 3 ? (cur_w + seg_w) : (cur_w + u"\\" + seg_w);
    }
    close(cur);
    return true;
}
static ustr full_path(const ustr &p)
{
    auto gfp = MSI_K32("GetFullPathNameW", DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **));
    DWORD need = gfp(wc(p), 0, nullptr, nullptr);
    if (!need) return p;
    auto b = tt::try_make_unique<WCHAR[]>((size_t)need + 1);
    if (!b) return p;
    DWORD n = gfp(wc(p), need + 1, b.get(), nullptr);
    return n && n <= need ? wz(b.get()) : p;
}
static ustr folder(int csidl)
{
    static const struct { int csidl; GUID id; } kmap[] = {
        { 0x1A, { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } } },
        { 0x1C, { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } } },
        { 0x23, { 0x62AB5D82, 0xFDC1, 0x4DC3, { 0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97 } } },
        { 0x05, { 0xFDD39AD0, 0x238F, 0x46AF, { 0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7 } } },
        { 0x06, { 0x1777F761, 0x68AD, 0x4D8A, { 0x87, 0xBD, 0x30, 0xB7, 0x59, 0xFA, 0x33, 0xDD } } },
        { 0x14, { 0xFD228CB7, 0xAE11, 0x4AE3, { 0x86, 0x4C, 0x16, 0xF3, 0x91, 0x0A, 0xB8, 0xFE } } },
        { 0x09, { 0x8983036C, 0x27C0, 0x404B, { 0x8F, 0x08, 0x10, 0x2D, 0x10, 0xDC, 0xFD, 0x74 } } },
        { 0x08, { 0xAE50C081, 0xEBD2, 0x438A, { 0x86, 0x55, 0x8A, 0x09, 0x2E, 0x34, 0x98, 0x7A } } },
        { 0x13, { 0xC5ABBF53, 0xE17F, 0x4121, { 0x89, 0x00, 0x86, 0x62, 0x6F, 0xC2, 0xC9, 0x73 } } },
        { 0x1B, { 0x9274BD8D, 0xCFD1, 0x41C3, { 0xB3, 0x5E, 0xB1, 0x3F, 0x55, 0xA7, 0x58, 0xF4 } } },
        { 0x27, { 0x33E28130, 0x4E1E, 0x4676, { 0x83, 0x5A, 0x98, 0x39, 0x5C, 0x3B, 0xC3, 0xBB } } },
        { 0x19, { 0xC4AA340D, 0xF20F, 0x4863, { 0xAF, 0xEF, 0xF8, 0x7E, 0xF2, 0xE6, 0xBA, 0x25 } } },
        { 0x10, { 0xB4BFCC3A, 0xDB2C, 0x424C, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } } },
        { 0x17, { 0x0139D44E, 0x6AFE, 0x49F2, { 0x86, 0x90, 0x3D, 0xAF, 0xCA, 0xE6, 0xFF, 0xB8 } } },
        { 0x02, { 0xA77F5D77, 0x2E2B, 0x44C3, { 0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51 } } },
        { 0x16, { 0xA4115719, 0xD62E, 0x491D, { 0xAA, 0x7C, 0xE7, 0x4B, 0x8B, 0xE3, 0xB0, 0x67 } } },
        { 0x0B, { 0x625B53C3, 0xAB48, 0x4EC1, { 0xBA, 0x1F, 0xA1, 0xEF, 0x41, 0x46, 0xFC, 0x19 } } },
        { 0x18, { 0x82A5EA35, 0xD9CD, 0x47C5, { 0x96, 0x29, 0xE1, 0x5D, 0x2F, 0x71, 0x4E, 0x6E } } },
        { 0x07, { 0xB97D20BB, 0xF46A, 0x4C97, { 0xBA, 0x10, 0x5E, 0x36, 0x08, 0x43, 0x08, 0x54 } } },
        { 0x2D, { 0xB94237E7, 0x57AC, 0x4347, { 0x91, 0x51, 0xB0, 0x8C, 0x6C, 0x32, 0xD1, 0xF7 } } },
        { 0x15, { 0xA63293E8, 0x664E, 0x48DB, { 0xA0, 0x79, 0xDF, 0x75, 0x9E, 0x05, 0x09, 0xF7 } } },
        { 0x2F, { 0xD0384E7D, 0xBAC3, 0x4797, { 0x8F, 0x14, 0xCB, 0xA2, 0x29, 0xB3, 0x92, 0xB5 } } },
        { 0x30, { 0x724EF170, 0xA42D, 0x4FEF, { 0x9F, 0x26, 0xB6, 0x0E, 0x84, 0x6F, 0xBA, 0x4F } } },
    };
    int base = csidl & 0xFF;
    for (const auto &k : kmap) {
        if (k.csidl != base) continue;
        WCHAR *p = nullptr;
        auto gkf = MSI_API("shell32", "SHGetKnownFolderPath", LONG (WINAPI *)(const GUID *, DWORD, HANDLE, WCHAR **));
        if (gkf && gkf(&k.id, 0xC000u /* KF_FLAG_CREATE | KF_FLAG_DONT_VERIFY */, nullptr, &p) == 0 && p) {
            ustr r = with_bs(wz(p));
            MSI_API("ole32", "CoTaskMemFree", void (WINAPI *)(void *))(p);
            return r;
        }
        break;
    }
    return ustr();
}
static ustr env(const ustr &n)
{
    auto gev = MSI_K32("GetEnvironmentVariableW", DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD));
    DWORD need = gev(wc(n), nullptr, 0);
    if (!need) return ustr();
    auto b = tt::try_make_unique<WCHAR[]>((size_t)need + 1);
    if (!b) return ustr();
    DWORD r = gev(wc(n), b.get(), need + 1);
    return r && r <= need ? wz(b.get()) : ustr();
}
/* "1.2.3.4" -> 64-bit version; false when it is not a version */
static bool parse_version(const ustr &s, uint64_t &v)
{
    v = 0;
    int part = 0; uint64_t cur = 0; bool digit = false;
    for (size_t i = 0; i <= s.size(); i++) {
        if (i < s.size() && s[i] >= u'0' && s[i] <= u'9') { cur = cur * 10 + (s[i] - u'0'); digit = true; if (cur > 65535) return false; continue; }
        if (i < s.size() && s[i] != u'.') return false;
        if (!digit || part >= 4) return false;
        v |= cur << (48 - 16 * part);
        part++; cur = 0; digit = false;
    }
    return part > 0;
}
static uint64_t file_version(const ustr &path)
{
    /* Windows Installer checks target files in its 64-bit service: always read the on-disk file,
     * never a WoW64-redirected 32-bit module loaded inside a 32-bit caller (msi:install test_wow64). */
    return ::tt_version_disk_fixed(wc(path));
}
ustr version_string(uint64_t v)
{
    char b[64];
    snprintf(b, sizeof b, "%u.%u.%u.%u", (unsigned)(v >> 48), (unsigned)(v >> 32) & 0xFFFF, (unsigned)(v >> 16) & 0xFFFF, (unsigned)v & 0xFFFF);
    return S(b);
}

/* ------------------------------------------------------------------ properties */

const ustr *Package::prop_ptr_locked(const ustr &n) const
{
    if (in_deferred) {
        auto d = deferred_props.find(n);
        return d == deferred_props.end() ? nullptr : &d->second;
    }
    auto it = props.find(n);
    return it == props.end() ? nullptr : &it->second;
}
ustr Package::prop_locked(const ustr &n) const
{
    const ustr *p = prop_ptr_locked(n);
    return p ? *p : ustr();
}
ustr Package::prop(const ustr &n)
{
    tt::SysvScopedLock l(lock);
    return prop_locked(n);
}
static bool pkg_map_set(std::map<ustr, ustr> &m, const ustr &k, const ustr &v)
{
    auto it = m.find(k);
    if (it != m.end()) {
        if (!tt::try_str_reserve(it->second, v.size())) return false;
        it->second = v;
        return true;
    }
    ustr kc, vc;
    if (!tt::try_str_reserve(kc, k.size()) || !tt::try_str_reserve(vc, v.size())) return false;
    kc = k; vc = v;
    if (!tt::try_alloc_probe(sizeof(std::map<ustr, ustr>::value_type) + 64u)) return false;
    m.emplace(std::move(kc), std::move(vc));
    return true;
}
static bool pkg_map_set_bool(std::map<ustr, bool> &m, const ustr &k, bool v)
{
    auto it = m.find(k);
    if (it != m.end()) { it->second = v; return true; }
    ustr kc;
    if (!tt::try_str_reserve(kc, k.size())) return false;
    kc = k;
    if (!tt::try_alloc_probe(sizeof(std::map<ustr, bool>::value_type) + 64u)) return false;
    m.emplace(std::move(kc), v);
    return true;
}
static bool copy_ustr_locked(ustr &dst, const ustr &src)
{
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst = src;
    return true;
}
static bool copy_opt_ustr_locked(ustr &dst, const ustr *src)
{
    if (!src || src->empty()) { dst.clear(); return true; }
    return copy_ustr_locked(dst, *src);
}
void Package::set_prop(const ustr &n, const ustr &v)
{
    const ustr k_sd(u"SourceDir"), k_sdu(u"SOURCEDIR"), k_rd(u"ROOTDRIVE");
    bool need_resolve = false;
    {
        tt::SysvScopedLock l(lock);
        if (in_deferred) return;
        bool dir_prop = dirs.count(n) != 0;
        bool affects_dirs = dir_prop || n == k_sd || n == k_sdu || n == k_rd;
        if (affects_dirs) dir_gen++;
        if (v.empty()) props.erase(n);
        else if (!pkg_map_set(props, n, v)) return;
        /* a directory property (or SourceDir/SOURCEDIR) set after costing moves the directory */
        if (dir_prop) (void)pkg_map_set_bool(dir_set, n, !v.empty());
        if (costed && (dir_prop || n == k_sd || n == k_sdu)) {
            for (auto &d : dirs) d.second.resolved = false;
            dirs_resolved = false;
            need_resolve = true;
        }
    }
    if (need_resolve) (void)resolve_dirs();
}
bool Package::per_machine()
{
    ustr a = prop(u"ALLUSERS");
    return a == u"1" || a == u"2";
}

static struct tm msi_now_local()
{
    struct tm tm{};
    tt_localtime64(tt_host_clock(CLOCK_REALTIME).sec, &tm);
    return tm;
}

/* the log MsiEnableLog/msiexec /l names: a line as is (raw) or as "MSI (s) [hh:mm:ss]: text" */
static void log_write(bool raw, const char *text)
{
    std::string path;
    {
        tt::SysvScopedLock l(ui_lock);
        path = ui.log_path;
    }
    if (path.empty()) return;
    int fd = open_log_fd_safe(path);
    if (fd < 0) return;
    FILE *f = fdopen(fd, "a");
    if (!f) { close(fd); return; }
    struct tm tm = msi_now_local();
    if (raw) fprintf(f, "%s\n", text);
    else fprintf(f, "MSI (s) [%02d:%02d:%02d]: %s\n", tm.tm_hour, tm.tm_min, tm.tm_sec, text);
    fclose(f);
}
void Package::log(const char *fmt, ...)
{
    char sb[1024];
    std::unique_ptr<char[]> hb;
    const char *msg = sb;
    va_list a, a2;
    va_start(a, fmt);
    va_copy(a2, a);
    int need = vsnprintf(sb, sizeof sb, fmt, a);
    va_end(a);
    if (need >= (int)sizeof sb) {
        hb.reset(new (std::nothrow) char[(size_t)need + 1u]);
        if (hb) {
            vsnprintf(hb.get(), (size_t)need + 1u, fmt, a2);
            msg = hb.get();
        }
    } else if (need < 0) {
        sb[0] = '\0';
    }
    va_end(a2);
    TT_TRACE("msi: %s\n", msg);
    std::string path;
    uint32_t gen;
    {
        tt::SysvScopedLock l(ui_lock);
        path = ui.log_path;
        gen = ui.log_gen;
    }
    FILE *old_fp = nullptr;
    bool need_open = false;
    {
        tt::SysvScopedLock fl(log_file.lock);
        int32_t dgen = (int32_t)(gen - log_file.gen);
        if (dgen < 0) {
            /* Stale ui.log_gen snapshot: keep newer log_file state intact */
            if (log_file.fp) {
                struct tm tm = msi_now_local();
                fprintf(log_file.fp, "MSI (s) [%02d:%02d:%02d]: %s\n", tm.tm_hour, tm.tm_min, tm.tm_sec, msg);
                fflush(log_file.fp);
            }
            return;
        }
        if (path.empty()) {
            old_fp = log_file.fp;
            log_file.fp = nullptr;
            log_file.path.clear();
            log_file.gen = gen;
        } else if (dgen > 0 || !log_file.fp || log_file.path != path) {
            need_open = true;
        }
    }
    if (old_fp) { fclose(old_fp); return; }
    if (path.empty()) return;
    /* reopen off-lock with O_NONBLOCK|O_NOFOLLOW + S_ISREG so a FIFO cannot deadlock under log_file.lock */
    FILE *new_fp = nullptr;
    if (need_open) {
        int fd = open_log_fd_safe(path);
        if (fd >= 0) {
            new_fp = fdopen(fd, "a");
            if (!new_fp) close(fd);
        }
        if (!new_fp) {
            tt::SysvScopedLock fl(log_file.lock);
            if ((int32_t)(gen - log_file.gen) >= 0) {
                old_fp = log_file.fp;
                log_file.fp = nullptr;
                log_file.path.clear();
                log_file.gen = gen;
            }
            fl.unlock();
            if (old_fp) fclose(old_fp);
            return;
        }
    }
    FILE *drop_fp = nullptr;
    {
        tt::SysvScopedLock fl(log_file.lock);
        if (new_fp) {
            int32_t dgen = (int32_t)(gen - log_file.gen);
            if (dgen > 0 || (!log_file.fp && dgen == 0)) {
                drop_fp = log_file.fp;
                log_file.fp = new_fp;
                log_file.path = path;
                log_file.gen = gen;
            } else {
                drop_fp = new_fp;
            }
        }
        if (log_file.fp) {
            struct tm tm = msi_now_local();
            fprintf(log_file.fp, "MSI (s) [%02d:%02d:%02d]: %s\n", tm.tm_hour, tm.tm_min, tm.tm_sec, msg);
            /* every line out now: the frame lines (log_write), nested runs and custom actions write the file
             * through their own streams, and programs read the log while the package is open */
            fflush(log_file.fp);
        }
    }
    if (drop_fp) fclose(drop_fp);
}

/* Windows' verbose log frames every engine run, failed ones too: "=== Verbose logging started: ... Calling
 * process: ... ===", the run, "MainEngineThread is returning N", "=== Verbose logging stopped: ... ===".
 * Nested runs (RemoveExistingProducts) write into the frame of the outer one. */
static __thread int log_depth;
static __thread bool log_handed_over;   /* the run went to the other architecture's msiexec: its frame is the log */
static void log_stamp(char *out, size_t n)
{
    struct tm tm = msi_now_local();
    snprintf(out, n, "%d/%d/%d  %02d:%02d:%02d", tm.tm_mon + 1, tm.tm_mday, tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
}
static void log_begin()
{
    if (log_depth++) return;
    auto gmf = MSI_K32("GetModuleFileNameW", DWORD (WINAPI *)(HANDLE, WCHAR *, DWORD));
    std::vector<WCHAR> me;
    ustr me_str;
    for (size_t cap = 1024; cap <= (size_t)UINT32_MAX / 2u; cap *= 2) {
        if (!tt::try_vec_grow(me, cap)) break;
        me.resize(cap);
        DWORD n = gmf(nullptr, me.data(), (DWORD)cap);
        if (!n) break;
        if (n < (DWORD)cap) { me[n] = 0; me_str = wz(me.data()); break; }
    }
    char st[64];
    log_stamp(st, sizeof st);
    std::string line = std::string("=== Verbose logging started: ") + st +
        "  Build type: SHIP UNICODE 5.00.10011.00  Calling process: " + u8(me_str) + " ===";
    log_write(true, line.c_str());
}
static void log_end(UINT r)
{
    if (--log_depth) return;
    if (log_handed_over) { log_handed_over = false; return; }
    char st[64], b[128];
    snprintf(b, sizeof b, "MainEngineThread is returning %u", r);
    log_write(false, b);
    log_stamp(st, sizeof st);
    snprintf(b, sizeof b, "=== Verbose logging stopped: %s ===", st);
    log_write(true, b);
}
/* Windows' text for the errors a run can end with before a package is open */
static const char *error_text(UINT e)
{
    switch (e) {
    case E_UNKNOWN_PRODUCT: return "This action is only valid for products that are currently installed.";
    case E_INSTALL_SOURCE_ABSENT: return "The installation source for this product is not available. Verify that the source exists and that you can access it.";
    case E_INSTALL_PACKAGE_OPEN_FAILED: return "This installation package could not be opened. Verify that the package exists and that you can access it, or contact the application vendor to verify that this is a valid Windows Installer package.";
    case E_INSTALL_PACKAGE_INVALID: return "This installation package could not be opened. Contact the application vendor to verify that this is a valid Windows Installer package.";
    default: return "";
    }
}
static void log_error(UINT e, const ustr &what)
{
    char b[1200];
    snprintf(b, sizeof b, "Product: %s -- Error %u. %s", u8(what).c_str(), e, error_text(e));
    TT_TRACE("msi: %s\n", b);
    log_write(false, b);
}
UINT log_failure(UINT e, const ustr &what)
{
    log_begin();
    log_error(e, what);
    log_end(e);
    return e;
}

static inline Ptr<Record> make_rec(int n) { return Ptr<Record>(new (std::nothrow) Record(n)); }

static int send_ui_raw(int type, Record *rec, const ustr &text = ustr())
{
    void *h, *ctx, *rh, *rctx; DWORD filter, rfilter; bool ansi;
    {
        tt::SysvScopedLock l(ui_lock);
        h = ui.handler; ctx = ui.context; filter = ui.filter; ansi = ui.handler_ansi;
        rh = ui.rec_handler; rctx = ui.rec_context; rfilter = ui.rec_filter;
    }
    unsigned idx = (unsigned)type >> 24;
    DWORD bit = idx < 32 ? (1u << idx) : 0;
    if (rh && (rfilter & bit) && tt_code_callable(rh)) {
        DWORD hr = rec ? handle_new(rec) : 0;
        tt::UnwindUndo hr_undo((void *)(uintptr_t)hr, [](void *h_id) {
            if (DWORD h_ = (DWORD)(uintptr_t)h_id) handle_close(h_);
        }); /* at_end=false: handle_close may run remote RPC; nothing waits on temp hr */
        int r;
        { tt::AppCall app; r = ((int (WINAPI *)(void *, UINT, DWORD))rh)(rctx, (UINT)type, hr); }
        hr_undo.end();
        if (hr) handle_close(hr);
        if (r) return r;
    }
    if (h && (filter & bit) && tt_code_callable(h)) {
        int r = 0;
        if (ansi) {
            char *gbuf = nullptr;
            {
                std::string a = u16_to_ansi(text);
                gbuf = static_cast<char *>(tt_heap_alloc(a.size() + 1, false));
                if (gbuf) memcpy(gbuf, a.c_str(), a.size() + 1);
            }
            if (gbuf) {
                tt::UnwindUndo gbuf_u(gbuf, [](void *p) { tt_heap_free(p); });
                { tt::AppCall app; r = ((int (WINAPI *)(void *, UINT, const char *))h)(ctx, (UINT)type, gbuf); }
                gbuf_u.end();
                tt_heap_free(gbuf);
            }
        } else {
            size_t bytes = (text.size() + 1) * sizeof(WCHAR);
            WCHAR *gbuf = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
            if (gbuf) {
                memcpy(gbuf, wc(text), bytes);
                tt::UnwindUndo gbuf_u(gbuf, [](void *p) { tt_heap_free(p); });
                { tt::AppCall app; r = ((int (WINAPI *)(void *, UINT, const WCHAR *))h)(ctx, (UINT)type, gbuf); }
                gbuf_u.end();
                tt_heap_free(gbuf);
            }
        }
        if (r) return r;
    }
    return 0;
}

void send_ui_terminate()
{
    send_ui_raw(0x0D000000 /* INSTALLMESSAGE_TERMINATE */, nullptr);
}

static void send_ui_commondata(Package *p, int f1, const ustr &f2, const ustr &f3, bool two_fields = false)
{
    Ptr<Record> r = make_rec(two_fields ? 2 : 3);
    if (!r) return;
    r->f[1] = Field::of(f1);
    if (two_fields) {
        int iv = 0;
        if (stoi_strict(f2, iv)) r->f[2] = Field::of(iv); else r->f[2] = Field::of(f2);
    } else {
        int iv2 = 0, iv3 = 0;
        if (stoi_strict(f2, iv2)) r->f[2] = Field::of(iv2); else r->f[2] = Field::of(f2);
        if (stoi_strict(f3, iv3)) r->f[3] = Field::of(iv3); else r->f[3] = Field::of(f3);
    }
    if (p) p->message(0x0B000000 /* INSTALLMESSAGE_COMMONDATA */, r.get());
    else send_ui_raw(0x0B000000, r.get());
}

static void send_ui_open_msgs(Package *p, bool extra_lang_msg, bool with_iconhand)
{
    ustr lang = p->prop(u"ProductLanguage");
    if (lang.empty()) lang = u"1033";
    int cp_i = (p->db && p->db->codepage) ? p->db->codepage : 1252;
    ustr cp = itos(cp_i);
    send_ui_commondata(p, 0, lang, cp);
    if (extra_lang_msg) send_ui_commondata(p, 0, lang, cp);
    if (with_iconhand) {
        Ptr<Record> ir = make_rec(0);
        if (ir) p->message(0x04000000 /* INSTALLMESSAGE_INFO */ | 0x10 /* MB_ICONHAND */, ir.get());
    }
    send_ui_commondata(p, 0, lang, cp);
    send_ui_commondata(p, 1, ustr(), ustr());
}

/* MsiProcessMessage / internal messages: the external UI handlers, then the internal UI */
int Package::message(int type, Record *rec)
{
    int kind = type & 0xFF000000;
    if (kind == 0x08000000 /* ACTIONSTART */ && rec) {
        ustr an = rec->str(1), at = rec->str(3);
        tt::SysvScopedLock l(lock);
        action_name = std::move(an);
        action_template = std::move(at);
    }
    Ptr<Record> cloned;
    Record *send_rec = rec;
    if (kind == 0x09000000 /* ACTIONDATA */ && rec) {
        ustr an, at;
        {
            tt::SysvScopedLock l(lock);
            an = action_name;
            at = action_template;
        }
        if (!an.empty() || !at.empty()) {
            cloned = make_rec((int)rec->count());
            if (cloned) {
                cloned->f = rec->f;
                cloned->f[0] = Field::of(u"{{" + an + u": }}" + at);
                send_rec = cloned.get();
            }
        }
    }
    if ((kind == 0x01000000 || kind == 0x02000000 || kind == 0x03000000) && rec && rec->null(0)) {
        int err = rec->integer(1);
        if (err >= 2000 && err < 3000) {
            Ptr<Record> dbg = make_rec((int)rec->count());
            if (dbg) {
                dbg->f = rec->f;
                ustr msg = (err == 2726) ? u"DEBUG: Error [1]:  Action not found: [2]" : u"DEBUG: Error [1]:  Internal error [2]";
                dbg->f[0] = Field::of(msg);
                message(0x04000000 /* INSTALLMESSAGE_INFO */, dbg.get());
            }
            Ptr<Record> er = make_rec((int)rec->count());
            if (er) {
                er->f = rec->f;
                if (db && db->has_table(u"Error")) {
                    Ptr<Record> prm = make_rec(1);
                    std::vector<Ptr<Record>> rows;
                    if (prm) {
                        prm->f[1] = Field::of(5);
                        if (!db->run(u"SELECT `Message` FROM `Error` WHERE `Error` = ?", prm.get(), &rows) && !rows.empty() && !rows[0]->null(1))
                            er->f[0] = Field::of(rows[0]->str(1));
                    }
                }
                send_ui_raw(type, er.get(), format_record(this, *er.get()));
            }
            return 0;
        }
    }
    int level;
    {
        tt::SysvScopedLock l(ui_lock);
        level = ui.level;
    }
    ustr text = send_rec ? format_record(this, *send_rec) : ustr();
    if (kind == 0x01000000 || kind == 0x02000000 || kind == 0x04000000 || kind == 0x08000000) log("%s", u8(text).c_str());
    int r = send_ui_raw(type, send_rec, text);
    if (r) return r;
    /* internal UI: silent and basic UI show no dialogs; errors go to the log and stderr */
    int base = level & 0xF;
    bool prog_only = (level & 0x40 /* INSTALLUILEVEL_PROGRESSONLY */) != 0;
    if ((kind == 0x01000000 || kind == 0x00000000) && base > 2 && !prog_only) fprintf(stderr, "msiexec: %s\n", u8(text).c_str());
    if (kind == 0x01000000 || kind == 0x00000000) return prog_only ? 0 : 1;   /* IDOK unless PROGRESSONLY */
    if (base >= 3 && (kind == 0x08000000 /* ACTIONSTART */ || kind == 0x0A000000 /* PROGRESS */ || kind == 0x0B000000 /* COMMONDATA */))
        return 1;   /* IDOK */
    return 0;
}

static int action_message(Package *p, const ustr &action)
{
    Ptr<Record> r = make_rec(3);
    if (!r) return 0;
    r->f[1] = Field::of(action);
    r->f[0] = Field::of(S("Action [Time]: [1]. [2]"));
    if (p->db && p->db->has_table(u"ActionText")) {
        Ptr<Record> prm = make_rec(1);
        if (prm) {
            prm->f[1] = Field::of(action);
            std::vector<Ptr<Record>> rows;
            if (!p->db->run(u"SELECT `Description`, `Template` FROM `ActionText` WHERE `Action` = ?", prm.get(), &rows) && !rows.empty()) {
                if (!rows[0]->null(1)) r->f[2] = Field::of(rows[0]->str(1));
                if (!rows[0]->null(2)) r->f[3] = Field::of(rows[0]->str(2));
            }
        }
    }
    p->log("Action start: %s.", u8(action).c_str());
    return p->message(0x08000000 /* INSTALLMESSAGE_ACTIONSTART */, r.get());
}
static UINT fail(Package *p, const ustr &msg)
{
    Ptr<Record> r = make_rec(1);
    if (r) {
        r->f[0] = Field::of(msg);
        p->message(0x01000000 /* INSTALLMESSAGE_ERROR */, r.get());
    }
    return E_INSTALL_FAILURE;
}

/* ------------------------------------------------------------------ formatted strings */

namespace {
struct Formatter {
    Package *p;
    const Record *rec;
    bool pkg_pass;      /* false: pass 1 (record fields [1]..); true: pass 2 (properties, escapes, files, comps) */
    bool has_pkg = false;
    int valid_keys = 0;
    int empty_keys = 0;
    int bad_keys = 0;
    int blank_keys = 0;     /* values that are empty, also inside a name, outside of dropped groups */
    bool dropped = false;   /* a {group} or {{comment}} was left out */

    static bool is_field_idx(const ustr &k, int &n)
    {
        if (k.empty()) return false;
        for (char16_t c : k) if (c < u'0' || c > u'9') return false;
        return stoi_strict(k, n) && n >= 0;
    }

    int eval_key(const ustr &k, ustr &v)
    {
        if (k.empty()) return 0;
        int n = 0;
        if (!pkg_pass) {
            if (!rec || !is_field_idx(k, n)) return 0;
            v = rec->str((UINT)n);
            return 1;
        }
        if (k[0] == u'\\') { v = k.size() > 1 ? ustr(1, k[1]) : ustr(); return 1; }
        if (k == u"~") { v = ustr(1, u'\0'); return 1; }
        if (is_field_idx(k, n)) return 0;   /* [digits] are only record fields, not properties */
        if (k[0] == u'%') { v = env(k.substr(1)); return 1; }
        if (k[0] == u'#' || k[0] == u'!') {
            auto it = p->file_index.find(k.substr(1));
            v = it != p->file_index.end() ? p->files[it->second].target : ustr();
            return 1;
        }
        if (k[0] == u'$') {
            auto it = p->comps.find(k.substr(1));
            v = it != p->comps.end()
                ? (it->second.action == IS_SOURCE ? p->source_path(it->second.dir) : p->target_path(it->second.dir))
                : ustr();
            return 1;
        }
        v = p->prop(k);
        return 1;
    }

    ustr run(const ustr &s, bool in_group = false)
    {
        if (tt_stack_ends(65536)) return s;
        ustr out;
        bool raw_braces = in_group;
        for (size_t i = 0; i < s.size(); i++) {
            char16_t c = s[i];
            if (c == u'[') {
                /* package pass escape [\x...]: emit the char after '\' and jump to first ']' */
                if (pkg_pass && i + 2 < s.size() && s[i + 1] == u'\\') {
                    size_t j = s.find(u']', i + 3);
                    if (j != ustr::npos) {
                        out += s[i + 2];
                        valid_keys++;
                        i = j;
                        continue;
                    }
                    out += s.substr(i);
                    break;
                }
                int nest = 0; size_t j = i;
                for (; j < s.size(); j++) {
                    if (s[j] == u'\\' && j + 1 < s.size() && j > i && s[j - 1] == u'[') { j++; continue; }
                    if (s[j] == u'[') nest++;
                    else if (s[j] == u']' && !--nest) break;
                }
                if (j >= s.size()) { out += s.substr(i); break; }
                /* if a '{' appears inside [...], emit up to '{' literally and resume at '{' */
                size_t brace = s.find(u'{', i + 1);
                if (brace != ustr::npos && brace < j) {
                    out += s.substr(i, brace - i);
                    i = brace - 1;
                    continue;
                }
                ustr inner = s.substr(i + 1, j - i - 1);
                if (!inner.empty() && inner.find(u'[') != ustr::npos) {
                    Formatter sub{ p, rec, pkg_pass, has_pkg };
                    inner = sub.run(inner, true);
                    blank_keys += sub.blank_keys;
                }
                ustr v;
                if (eval_key(inner, v)) {
                    valid_keys++;
                    if (v.empty()) empty_keys++, blank_keys++;
                    out += v;
                } else {
                    bad_keys++;
                    out += u"[" + inner + u"]";
                }
                i = j;
            } else if (c == u'{' && i + 1 < s.size() && s[i + 1] == u'{') {
                size_t j = s.find(u"}}", i + 2);
                if (j != ustr::npos) {
                    i = j + 1;
                    dropped = true;
                } else {
                    raw_braces = true;
                    out += u"{{";
                    i++;
                }
            } else if (!raw_braces && c == u'{') {
                if (i + 1 < s.size() && s[i + 1] == u'}') { i++; dropped = true; continue; }
                size_t j = s.find(u'}', i + 1);
                if (j == ustr::npos) { out += c; continue; }
                Formatter sub{ p, rec, pkg_pass, has_pkg };
                ustr inner = sub.run(s.substr(i + 1, j - i - 1), true);
                dropped |= sub.dropped || sub.empty_keys > 0;
                if (sub.empty_keys == 0) blank_keys += sub.blank_keys;
                if (has_pkg && sub.empty_keys > 0) {
                    /* with a package, any empty evaluated field/property inside {...} drops the group */
                } else if (sub.valid_keys == 0 || sub.bad_keys > 0) out += u"{" + inner + u"}";
                else if (sub.empty_keys == 0) out += inner;
                i = j;
            } else out += c;
        }
        return out;
    }
};
} // namespace

ustr Package::format(const ustr &s)
{
    if (s.find(u'[') == ustr::npos && s.find(u'{') == ustr::npos) return s;
    Formatter f{ this, nullptr, true, true };
    return f.run(s);
}

ustr format_record(Package *p, const Record &rec)
{
    if (rec.null(0)) {
        ustr o;
        for (UINT i = 1; i <= rec.count(); i++) o += itos(i) + u": " + (p ? p->format(rec.str(i)) : rec.str(i)) + u" ";
        return o;
    }
    Formatter f1{ nullptr, &rec, false, p != nullptr };
    ustr s = f1.run(rec.str(0));
    if (!p) return s;
    return p->format(s);
}

/* ------------------------------------------------------------------ conditions */

namespace {
enum CondOp { C_NONE, C_EQ, C_NE, C_LT, C_GT, C_LE, C_GE, C_SS, C_LHS, C_RHS };
struct CVal { enum { INT, LIT, SYM } t = LIT; int i = 0; ustr s; };
struct Cond {
    Package *p;
    const ustr &s;
    bool locked = false;
    size_t i = 0;
    bool err = false;
    /* '(' and NOT depth: msi.dll's yacc parser has a bounded stack and fails deeper conditions with MSICONDITION_ERROR;
     * a '(' costs ~550 bytes of stack here, so 150 (yacc's classic YYMAXDEPTH) stays under 100 KiB; real ones nest < 10 */
    unsigned nest = 0;
    static constexpr unsigned MAX_NEST = 150;
    void ws() { while (i < s.size() && (s[i] == u' ' || s[i] == u'\t' || s[i] == u'\r' || s[i] == u'\n')) i++; }
    bool kw(const char *k)
    {
        ws();
        size_t n = strlen(k);
        if (i + n > s.size()) return false;
        for (size_t j = 0; j < n; j++) { char16_t c = s[i + j]; if (c >= u'a' && c <= u'z') c -= 32; if (c != (char16_t)k[j]) return false; }
        if (i + n < s.size()) { char16_t c = s[i + n]; if ((c >= u'a' && c <= u'z') || (c >= u'A' && c <= u'Z') || (c >= u'0' && c <= u'9') || c == u'_' || c == u'.') return false; }
        i += n;
        return true;
    }
    static bool idch(char16_t c) { return (c >= u'a' && c <= u'z') || (c >= u'A' && c <= u'Z') || (c >= u'0' && c <= u'9') || c == u'_' || c == u'.' || c >= 0x80; }
    bool value(CVal &v)
    {
        ws();
        if (i >= s.size()) return false;
        char16_t c = s[i];
        if (c == u'"') {
            size_t e = s.find(u'"', i + 1);
            if (e == ustr::npos) return false;
            v.t = CVal::LIT; v.s = s.substr(i + 1, e - i - 1); i = e + 1;
            return true;
        }
        if ((c >= u'0' && c <= u'9') || (c == u'-' && i + 1 < s.size() && s[i + 1] >= u'0' && s[i + 1] <= u'9')) {
            size_t b = i++;
            while (i < s.size() && s[i] >= u'0' && s[i] <= u'9') i++;
            if (i < s.size() && idch(s[i])) { i = b; }   /* "1abc": an identifier */
            else { v.t = CVal::INT; if (!stoi_strict(s.substr(b, i - b), v.i)) return false; return true; }
        }
        char16_t pre = 0;
        if (c == u'%' || c == u'$' || c == u'?' || c == u'&' || c == u'!') { pre = c; i++; }
        size_t b = i;
        while (i < s.size() && idch(s[i])) i++;
        if (i == b) return false;
        ustr name = s.substr(b, i - b);
        if (!pre) { v.t = CVal::SYM; v.s = p ? (locked ? p->prop_locked(name) : p->prop(name)) : ustr(); return true; }
        if (pre == u'%') { v.t = CVal::SYM; v.s = env(name); return true; }
        if (!p) { v.t = CVal::SYM; v.s.clear(); return true; }
        if (pre == u'$' || pre == u'?') {
            auto it = p->comps.find(name);
            if (it == p->comps.end()) { v.t = CVal::SYM; v.s.clear(); return true; }
            v.t = CVal::INT; v.i = pre == u'$' ? it->second.action : it->second.installed;
        } else {
            auto it = p->features.find(name);
            if (it == p->features.end()) { v.t = CVal::SYM; v.s.clear(); return true; }
            v.t = CVal::INT; v.i = pre == u'&' ? it->second.action : it->second.installed;
        }
        return true;
    }
    bool op(CondOp &o, bool &ci)
    {
        ws();
        ci = false;
        if (i < s.size() && s[i] == u'~') { ci = true; i++; }
        auto at = [&](const char *x) { size_t n = strlen(x); if (i + n > s.size()) return false; for (size_t j = 0; j < n; j++) if (s[i + j] != (char16_t)x[j]) return false; i += n; return true; };
        if (at("<>")) o = C_NE; else if (at("><")) o = C_SS; else if (at("<<")) o = C_LHS; else if (at(">>")) o = C_RHS;
        else if (at("<=")) o = C_LE; else if (at(">=")) o = C_GE; else if (at("=")) o = C_EQ; else if (at("<")) o = C_LT; else if (at(">")) o = C_GT;
        else { if (ci) err = true; o = C_NONE; return false; }
        return true;
    }
    static bool num(const ustr &s, int &v) { return stoi_strict(s, v) && s[0] != u'+'; }
    static bool cmp_int(int a, CondOp o, int b)
    {
        switch (o) {
        case C_EQ: return a == b; case C_NE: return a != b; case C_LT: return a < b; case C_GT: return a > b;
        case C_LE: return a <= b; case C_GE: return a >= b; case C_SS: return (a & b) != 0;
        case C_LHS: return ((a >> 16) & 0xFFFF) == b; case C_RHS: return (a & 0xFFFF) == b;
        default: return false;
        }
    }
    static bool cmp_str(ustr a, CondOp o, ustr b, bool ci, bool convert)
    {
        if (o == C_SS || o == C_LHS || o == C_RHS) {
            if (a.empty()) return false;
            if (b.empty()) return true;
            int x, y;
            if (num(a, x) && num(b, y)) return cmp_int(x, o, y);
            if (ci) { a = upper(a); b = upper(b); }
            if (o == C_SS) return a.find(b) != ustr::npos;
            if (o == C_LHS) return a.compare(0, b.size(), b) == 0;
            return a.size() >= b.size() && a.compare(a.size() - b.size(), b.size(), b) == 0;
        }
        int x, y;
        if (convert && num(a, x) && num(b, y)) return cmp_int(x, o, y);
        if (ci) { a = upper(a); b = upper(b); }
        int c = a.compare(b);
        switch (o) {
        case C_EQ: return c == 0; case C_NE: return c != 0; case C_LT: return c < 0; case C_GT: return c > 0;
        case C_LE: return c <= 0; case C_GE: return c >= 0; default: return false;
        }
    }
    bool factor()
    {
        unsigned nots = 0;
        while (kw("NOT")) nots++;
        if (nots > MAX_NEST - nest) { err = true; return false; }
        nest += nots;
        bool r = operand();
        nest -= nots;
        return (nots & 1) != r;
    }
    bool operand()
    {
        ws();
        if (i < s.size() && s[i] == u'(') {
            if (++nest > MAX_NEST) { err = true; return false; }
            i++;
            bool r = expr();
            nest--;
            ws();
            if (i >= s.size() || s[i] != u')') { err = true; return false; }
            i++;
            return r;
        }
        CVal a;
        if (!value(a)) { err = true; return false; }
        size_t save = i;
        CondOp o; bool ci;
        if (!op(o, ci)) {
            i = save;
            return a.t == CVal::INT ? a.i != 0 : !a.s.empty();
        }
        CVal b;
        if (!value(b)) { err = true; return false; }
        if (a.t == CVal::INT && b.t == CVal::INT) return cmp_int(a.i, o, b.i);
        if (a.t != CVal::INT && b.t != CVal::INT) return cmp_str(a.s, o, b.s, ci, a.t == CVal::SYM || b.t == CVal::SYM);
        if (a.t == CVal::LIT || b.t == CVal::LIT) return o == C_NE;
        int n;
        if (a.t == CVal::SYM) return num(a.s, n) ? cmp_int(n, o, b.i) : o == C_NE;
        return num(b.s, n) ? cmp_int(a.i, o, n) : o == C_NE;
    }
    bool term_and() { bool r = factor(); while (!err && kw("AND")) { bool x = factor(); r = r && x; } return r; }
    bool term_or() { bool r = term_and(); while (!err && kw("OR")) { bool x = term_and(); r = r || x; } return r; }
    bool term_xor() { bool r = term_or(); while (!err && kw("XOR")) { bool x = term_or(); r = r != x; } return r; }
    bool term_eqv() { bool r = term_xor(); while (!err && kw("EQV")) { bool x = term_xor(); r = r == x; } return r; }
    bool expr() { bool r = term_eqv(); while (!err && kw("IMP")) { bool x = term_eqv(); r = !r || x; } return r; }
};
} // namespace

int Package::eval_condition_locked(const ustr &c)
{
    size_t k = 0;
    while (k < c.size() && (c[k] == u' ' || c[k] == u'\t' || c[k] == u'\r' || c[k] == u'\n')) k++;
    if (k == c.size()) return 2;   /* MSICONDITION_NONE */
    Cond e{ this, c, true };
    bool r = e.expr();
    e.ws();
    if (e.err || e.i != c.size()) return 3;
    return r ? 1 : 0;
}
int Package::eval_condition(const ustr &c)
{
    size_t k = 0;
    while (k < c.size() && (c[k] == u' ' || c[k] == u'\t' || c[k] == u'\r' || c[k] == u'\n')) k++;
    if (k == c.size()) return 2;   /* MSICONDITION_NONE */
    Cond e{ this, c, false };
    bool r = e.expr();
    e.ws();
    if (e.err || e.i != c.size()) return 3;
    return r ? 1 : 0;
}

/* ------------------------------------------------------------------ directories */

bool Package::resolve_dirs()
{
    struct DirSnap {
        ustr id, parent, target_name, source_name, prop_val, root_prop_val;
        bool explicit_set = false;
        bool resolved = false, busy = false;
        ustr target, source;
    };
    const ustr k_sd(u"SourceDir"), k_sdu(u"SOURCEDIR"), k_rd(u"ROOTDRIVE");
    for (;;) {
        uint64_t gen = 0;
        std::vector<DirSnap> snap;
        ustr snap_sd, snap_sdu, snap_rd, snap_bp;
        bool snap_compressed = false;
        {
            tt::SysvScopedLock l(lock);
            bool any_unresolved = !dirs_resolved;
            if (!any_unresolved) {
                for (const auto &kv : dirs) {
                    if (!kv.second.resolved) { any_unresolved = true; break; }
                }
            }
            if (!any_unresolved) return true;
            gen = dir_gen;
            if (!tt::try_vec_grow(snap, dirs.size())) return false;
            const ustr *bp_ptr = !package_path.empty() ? &package_path : (db ? &db->path : nullptr);
            if (!copy_opt_ustr_locked(snap_sd, prop_ptr_locked(k_sd)) ||
                !copy_opt_ustr_locked(snap_sdu, prop_ptr_locked(k_sdu)) ||
                !copy_opt_ustr_locked(snap_rd, prop_ptr_locked(k_rd)) ||
                !copy_opt_ustr_locked(snap_bp, bp_ptr))
                return false;
            snap_compressed = db && db->suminfo && (db->suminfo->integer(15, 0) & 2) && !(db->suminfo->integer(15, 0) & 4);
            for (const auto &kv : dirs) {
                snap.emplace_back();
                DirSnap &ds = snap.back();
                auto pv = props.find(kv.first);
                auto dsi = dir_set.find(kv.first);
                ds.explicit_set = (pv != props.end() && !pv->second.empty() && dsi != dir_set.end() && dsi->second);
                ds.resolved = kv.second.resolved;
                if (!copy_ustr_locked(ds.id, kv.first) ||
                    !copy_ustr_locked(ds.parent, kv.second.parent) ||
                    !copy_ustr_locked(ds.target_name, kv.second.target_name) ||
                    !copy_ustr_locked(ds.source_name, kv.second.source_name) ||
                    (ds.explicit_set && !copy_ustr_locked(ds.prop_val, pv->second)) ||
                    !copy_opt_ustr_locked(ds.root_prop_val, prop_ptr_locked(kv.first)) ||
                    (ds.resolved && (!copy_ustr_locked(ds.target, kv.second.target) ||
                                     !copy_ustr_locked(ds.source, kv.second.source))))
                    return false;
            }
        }
        /* Resolve directory paths and run under_drive_c() (realpath/lstat) completely off Package::lock. */
        ustr root_src_parent;
        bool root_src_ready = false;
        auto get_root_src = [&]() -> const ustr & {
            if (root_src_ready) return root_src_parent;
            root_src_ready = true;
            root_src_parent = with_bs(snap_sd);
            if (root_src_parent.empty()) root_src_parent = with_bs(snap_sdu);
            if (root_src_parent.empty()) {
                if (!snap_bp.empty()) {
                    ustr fp = full_path(snap_bp);
                    size_t sl = fp.find_last_of(u'\\');
                    if (sl != ustr::npos) root_src_parent = fp.substr(0, sl + 1);
                }
                if (root_src_parent.empty()) {
                    auto gcd = MSI_K32("GetCurrentDirectoryW", DWORD (WINAPI *)(DWORD, WCHAR *));
                    DWORD need = gcd(0, nullptr);
                    if (need) {
                        auto cwd = tt::try_make_unique<WCHAR[]>((size_t)need + 1);
                        DWORD n = cwd ? gcd(need + 1, cwd.get()) : 0;
                        if (n && n <= need) root_src_parent = with_bs(wz(cwd.get()));
                    }
                }
            }
            return root_src_parent;
        };
        auto find_snap = [&](const ustr &id) -> size_t {
            size_t lo = 0, hi = snap.size();
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                if (snap[mid].id < id) lo = mid + 1;
                else hi = mid;
            }
            return (lo < snap.size() && snap[lo].id == id) ? lo : snap.size();
        };
        /* resolves one row whose parent is already resolved (or busy: a cycle, or missing) */
        auto one = [&](size_t idx) {
            DirSnap &d = snap[idx];
            bool root = d.parent.empty() || d.parent == d.id;
            ustr src_parent, tgt_parent;
            if (!root) {
                size_t pidx = find_snap(d.parent);
                if (pidx < snap.size()) {
                    tgt_parent = snap[pidx].target;
                    src_parent = snap[pidx].source;
                }
            } else {
                src_parent = get_root_src();
            }
            if (d.explicit_set) d.target = with_bs(d.prop_val);
            else if (root) d.target = with_bs(d.id == u"TARGETDIR" ? (snap_rd.empty() ? ustr(u"C:\\") : snap_rd) : d.root_prop_val);
            else if (d.target_name == u"." || d.target_name.empty()) d.target = tgt_parent;
            else if (!tgt_parent.empty() && safe_component(d.target_name)) d.target = tgt_parent + d.target_name + u"\\";
            else d.target.clear();
            if (!d.target.empty() && !under_drive_c(d.target)) d.target.clear();
            if (root || snap_compressed) d.source = src_parent;
            else if (d.source_name == u"." || d.source_name.empty()) d.source = src_parent;
            else if (!src_parent.empty() && safe_component(d.source_name)) d.source = src_parent + d.source_name + u"\\";
            else d.source.clear();
            d.resolved = true;
            d.busy = false;
        };
        /* iterative: a crafted Directory table can chain thousands of rows; busy stops cycles */
        std::vector<size_t> chain;
        for (size_t top = 0; top < snap.size(); ++top) {
            for (size_t idx = top; idx < snap.size() && !snap[idx].resolved && !snap[idx].busy;) {
                if (!tt::try_vec_grow(chain, chain.size() + 1)) return false;
                snap[idx].busy = true;
                chain.push_back(idx);
                const ustr &parent = snap[idx].parent;
                if (parent.empty() || parent == snap[idx].id) break;
                idx = find_snap(parent);
            }
            for (; !chain.empty(); chain.pop_back()) one(chain.back());
        }
        {
            tt::SysvScopedLock l(lock);
            if (dir_gen != gen) continue;
            for (size_t i = 0; i < snap.size(); i++) {
                auto it = dirs.find(snap[i].id);
                if (it == dirs.end()) continue;
                bool was_resolved = it->second.resolved;
                it->second.target = std::move(snap[i].target);
                it->second.source = std::move(snap[i].source);
                it->second.resolved = true;
                it->second.busy = false;
                if (!was_resolved && costed) {
                    (void)pkg_map_set(props, it->first, it->second.target);
                    if (!it->second.target.empty()) (void)pkg_map_set_bool(dir_set, it->first, true);
                }
            }
            dirs_resolved = true;
            return true;
        }
    }
}
bool Package::refresh_file_targets(uint64_t *req_bytes_out)
{
    for (;;) {
        if (!resolve_dirs()) return false;
        uint64_t gen = 0, req = 0;
        std::vector<ustr> cands;
        {
            tt::SysvScopedLock l(lock);
            if (!dirs_resolved) continue;
            gen = dir_gen;
            if (!tt::try_vec_grow(cands, files.size())) return false;
            for (size_t i = 0; i < files.size(); i++) {
                cands.emplace_back();
                const File &f = files[i];
                auto it = comps.find(f.comp);
                if (it != comps.end() && safe_component(f.name)) {
                    auto dit = dirs.find(it->second.dir);
                    if (dit != dirs.end() && !dit->second.target.empty()) {
                        if (!tt::try_str_reserve(cands[i], dit->second.target.size() + f.name.size())) return false;
                        cands[i] = dit->second.target;
                        cands[i] += f.name;
                    }
                    if (req_bytes_out && it->second.action == IS_LOCAL && f.size > 0) req += (uint64_t)f.size;
                }
            }
        }
        for (auto &t : cands) {
            if (!t.empty() && !under_drive_c(t, true)) t.clear();
        }
        {
            tt::SysvScopedLock l(lock);
            if (dir_gen != gen) continue;
            size_t n = std::min(files.size(), cands.size());
            for (size_t i = 0; i < n; i++) files[i].target = std::move(cands[i]);
            if (req_bytes_out) *req_bytes_out = req;
            return true;
        }
    }
}
ustr Package::target_path(const ustr &dir)
{
    for (;;) {
        {
            tt::SysvScopedLock l(lock);
            auto it = dirs.find(dir);
            if (it == dirs.end()) return ustr();
            if (it->second.resolved) {
                ustr out;
                return copy_ustr_locked(out, it->second.target) ? out : ustr();
            }
        }
        if (!resolve_dirs()) return ustr();
    }
}
ustr Package::source_path(const ustr &dir)
{
    for (;;) {
        {
            tt::SysvScopedLock l(lock);
            auto it = dirs.find(dir);
            if (it == dirs.end()) return ustr();
            if (it->second.resolved) {
                ustr out;
                return copy_ustr_locked(out, it->second.source) ? out : ustr();
            }
        }
        if (!resolve_dirs()) return ustr();
    }
}

/* ------------------------------------------------------------------ loading tables */

static void query(Package *p, const char *sql, std::vector<Ptr<Record>> &out)
{
    out.clear();
    if (p->db->run(S(sql), nullptr, &out)) out.clear();
}
static bool has_table(Package *p, const char *t) { tt::SysvScopedLock l(p->db->lock); return p->db->table(S(t)) != nullptr; }

static void load_tables(Package *p)
{
    std::vector<Ptr<Record>> rows;
    p->dirs.clear(); p->features.clear(); p->feature_order.clear(); p->comps.clear(); p->files.clear(); p->file_index.clear();
    if (has_table(p, "Directory")) {
        query(p, "SELECT `Directory`, `Directory_Parent`, `DefaultDir` FROM `Directory`", rows);
        bool short_src = (p->db->suminfo ? p->db->suminfo->integer(15) : 0) & 1;
        for (auto &r : rows) {
            Dir d;
            d.parent = r->str(2);
            ustr def = r->str(3), tgt = def, src = def;
            size_t c = def.find(u':');
            if (c != ustr::npos) { tgt = def.substr(0, c); src = def.substr(c + 1); }
            d.target_name = long_name(tgt);
            size_t b = src.find(u'|');
            d.source_name = b == ustr::npos ? src : short_src ? src.substr(0, b) : src.substr(b + 1);
            p->dirs[r->str(1)] = d;
            if (p->props.count(r->str(1))) p->dir_set[r->str(1)] = true;   /* system folders, command line */
        }
    }
    if (has_table(p, "Feature")) {
        Table *ft = p->db->table(u"Feature");
        bool has_desc = ft && ft->col(u"Description") >= 0;
        query(p, has_desc ? "SELECT `Feature`, `Feature_Parent`, `Title`, `Level`, `Directory_`, `Attributes`, `Description` FROM `Feature`"
                          : "SELECT `Feature`, `Feature_Parent`, `Title`, `Level`, `Directory_`, `Attributes` FROM `Feature`", rows);
        for (auto &r : rows) {
            Feature f;
            f.parent = r->str(2); f.title = r->str(3); f.level = r->integer(4); f.directory = r->str(5); f.attrs = r->integer(6);
            if (has_desc) f.description = r->str(7);
            if (f.level == NULLINT) f.level = 0;
            if (f.attrs == NULLINT) f.attrs = 0;
            p->features[r->str(1)] = f;
            p->feature_order.push_back(r->str(1));
        }
    }
    if (has_table(p, "Component")) {
        query(p, "SELECT `Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath` FROM `Component`", rows);
        for (auto &r : rows) {
            Comp c;
            c.id = r->str(2); c.dir = r->str(3); c.attrs = r->integer(4); c.condition = r->str(5); c.keypath = r->str(6);
            if (c.attrs == NULLINT) c.attrs = 0;
            p->comps[r->str(1)] = c;
        }
        /* the components only a removed patch added go */
        for (auto &k : p->patch_gone_comps) { auto it = p->comps.find(k); if (it != p->comps.end()) it->second.request = IS_ABSENT; }
    }
    if (has_table(p, "FeatureComponents")) {
        query(p, "SELECT `Feature_`, `Component_` FROM `FeatureComponents`", rows);
        for (auto &r : rows) { auto it = p->comps.find(r->str(2)); if (it != p->comps.end()) it->second.features.push_back(r->str(1)); }
    }
    if (has_table(p, "File")) {
        query(p, "SELECT `File`, `Component_`, `FileName`, `FileSize`, `Version`, `Language`, `Attributes`, `Sequence` FROM `File`", rows);
        for (auto &r : rows) {
            File f;
            f.key = r->str(1); f.comp = r->str(2); f.name = long_name(r->str(3)); f.size = r->integer(4); f.version = r->str(5); f.lang = r->str(6);
            f.attrs = r->integer(7); f.seq = r->integer(8);
            if (f.attrs == NULLINT) f.attrs = 0;
            p->file_index[f.key] = p->files.size();
            p->files.push_back(f);
        }
    }
}

/* ------------------------------------------------------------------ costing */

static ustr product_code(Package *p) { return p->prop(u"ProductCode"); }

static void split_list(const ustr &v, std::vector<ustr> &out)
{
    out.clear();
    size_t a = 0;
    while (a <= v.size()) {
        size_t b = v.find(u',', a);
        if (b == ustr::npos) b = v.size();
        if (b > a) out.push_back(v.substr(a, b - a));
        a = b + 1;
    }
}

UINT Package::costing()
{
    /* Query Condition table before acquiring pkg->lock so lock order stays strictly db->lock -> pkg->lock. */
    std::vector<Ptr<Record>> cond_rows;
    if (has_table(this, "Condition"))
        query(this, "SELECT `Feature_`, `Level`, `Condition` FROM `Condition`", cond_rows);
    struct CompRegSnap {
        ustr key, id, dir;
        int attrs = 0;
        bool has_keypath = false, has_dir = false;
        int inst = IS_ABSENT;
        int other_clients = 0;
        bool set_dir = false;
        ustr reg_dir;
    };
    const ustr k_pc(u"ProductCode"), k_inst(u"Installed"), k_rd(u"ROOTDRIVE");
    ustr pc;
    bool installed = false;
    std::vector<std::pair<ustr, int>> feat_snaps;
    std::vector<CompRegSnap> comp_snaps;
    {
        tt::SysvScopedLock l(lock);
        cost_initialized = true;
        costed = true;
        for (auto &dk : dirs) dk.second.resolved = false;
        dirs_resolved = false;
        dir_gen++;
        if (!copy_opt_ustr_locked(pc, prop_ptr_locked(k_pc))) return 14 /* ERROR_OUTOFMEMORY */;
        const ustr *inst_p = prop_ptr_locked(k_inst);
        installed = inst_p && !inst_p->empty();
        if (installed) {
            if (!tt::try_vec_grow(feat_snaps, features.size())) return 14 /* ERROR_OUTOFMEMORY */;
            for (const auto &kv : features) {
                feat_snaps.emplace_back();
                if (!copy_ustr_locked(feat_snaps.back().first, kv.first)) return 14 /* ERROR_OUTOFMEMORY */;
                feat_snaps.back().second = IS_ABSENT;
            }
            if (!tt::try_vec_grow(comp_snaps, comps.size())) return 14 /* ERROR_OUTOFMEMORY */;
            for (const auto &kv : comps) {
                const Comp &c = kv.second;
                if (c.id.empty()) continue;
                comp_snaps.emplace_back();
                CompRegSnap &cs = comp_snaps.back();
                if (!copy_ustr_locked(cs.key, kv.first) ||
                    !copy_ustr_locked(cs.id, c.id) ||
                    !copy_ustr_locked(cs.dir, c.dir))
                    return 14 /* ERROR_OUTOFMEMORY */;
                cs.attrs = c.attrs;
                cs.has_keypath = !c.keypath.empty();
                cs.has_dir = !c.dir.empty() && dirs.count(c.dir) != 0;
            }
        }
    }
    /* Resolve dirs and query registered component/feature states, client counts, and under_drive_c() off Package::lock. */
    if (!resolve_dirs()) return 14 /* ERROR_OUTOFMEMORY */;
    if (installed) {
        for (auto &fs : feat_snaps) fs.second = feature_registered_state(pc, fs.first);
        for (auto &cs : comp_snaps) {
            ustr reg_path;
            int st = component_registered_state(cs.id, pc, &reg_path);
            cs.inst = (st == IS_LOCAL || st == IS_SOURCE) ? st : IS_ABSENT;
            cs.other_clients = component_client_count(cs.id, pc);
            if (cs.inst == IS_LOCAL && !reg_path.empty() && cs.has_dir &&
                reg_path.size() >= 3 && reg_path[1] == u':' && reg_path[2] == u'\\') {
                ustr reg_dir = reg_path;
                if (!ends_with_bs(reg_dir) && !(cs.attrs & (0x04 | 0x20)) && cs.has_keypath) {
                    size_t sl = reg_dir.find_last_of(u'\\');
                    if (sl != ustr::npos) reg_dir.resize(sl + 1);
                }
                if (under_drive_c(reg_dir)) {
                    cs.reg_dir = with_bs(reg_dir);
                    cs.set_dir = true;
                }
            }
        }
    }
    bool any_reg_dir = false;
    {
        tt::SysvScopedLock l(lock);
        for (auto &kv : features) kv.second.installed = IS_ABSENT;
        for (auto &kv : comps) kv.second.installed = kv.second.id.empty() ? IS_UNKNOWN : IS_ABSENT;
        if (installed) {
            for (const auto &fs : feat_snaps) {
                auto it = features.find(fs.first);
                if (it != features.end()) it->second.installed = fs.second;
            }
            for (const auto &cs : comp_snaps) {
                auto it = comps.find(cs.key);
                if (it == comps.end()) continue;
                it->second.installed = cs.inst;
                if (cs.set_dir && dirs.count(cs.dir)) {
                    dir_gen++;
                    if (!pkg_map_set(props, cs.dir, cs.reg_dir) ||
                        !pkg_map_set_bool(dir_set, cs.dir, true)) {
                        for (auto &dk : dirs) dk.second.resolved = false;
                        dirs_resolved = false;
                        return 14 /* ERROR_OUTOFMEMORY */;
                    }
                    any_reg_dir = true;
                }
            }
        }
        if (any_reg_dir) {
            for (auto &dk : dirs) dk.second.resolved = false;
            dirs_resolved = false;
        }
    }
    if (any_reg_dir && !resolve_dirs()) return 14 /* ERROR_OUTOFMEMORY */;
    ustr root;
    {
        tt::SysvScopedLock l(lock);
        /* feature levels from the Condition table */
        for (auto &r : cond_rows) {
            auto it = features.find(r->str(1));
            if (it != features.end() && eval_condition_locked(r->str(3)) == 1) it->second.level = r->integer(2);
        }
        std::set<ustr> comp_compressed;
        for (const auto &fl : files) {
            if ((fl.attrs & 0x4000 /* msidbFileAttributesCompressed */) && !comp_compressed.count(fl.comp)) {
                ustr cc;
                if (!tt::try_str_reserve(cc, fl.comp.size())) return 14 /* ERROR_OUTOFMEMORY */;
                cc = fl.comp;
                if (!tt::try_alloc_probe(sizeof(ustr) + 64u)) return 14 /* ERROR_OUTOFMEMORY */;
                comp_compressed.insert(std::move(cc));
            }
        }
        if (installed) {
            for (auto &kv : comps) {
                if (kv.second.installed != IS_SOURCE) continue;
                for (const auto &fn : kv.second.features) {
                    auto it = features.find(fn);
                    if (it != features.end() && it->second.installed == IS_LOCAL) it->second.installed = IS_SOURCE;
                }
            }
        }
        int install_level = 1;
        { int v; if (stoi_strict(prop_locked(u"INSTALLLEVEL"), v)) install_level = v; }
        std::vector<ustr> addlocal, remove, reinstall, addsource, adddefault;
        split_list(prop_locked(u"ADDLOCAL"), addlocal);
        split_list(prop_locked(u"REMOVE"), remove);
        split_list(prop_locked(u"REINSTALL"), reinstall);
        split_list(prop_locked(u"ADDSOURCE"), addsource);
        split_list(prop_locked(u"ADDDEFAULT"), adddefault);
        auto listed = [](const std::vector<ustr> &l, const ustr &f) { for (auto &x : l) if (x == u"ALL" || x == f) return true; return false; };
        bool explicit_sel = !addlocal.empty() || !remove.empty() || !reinstall.empty() || !addsource.empty() || !adddefault.empty();
        struct FeatCompFlags { bool has_comp = false, any_sourceable = false, any_localable = false; };
        std::unordered_map<ustr, FeatCompFlags> feat_flags;
        for (const auto &ckv : comps) {
            bool compressed = comp_compressed.count(ckv.first) != 0;
            bool sourceable = !compressed;
            bool localable = ((ckv.second.attrs & 0x03) != 1) || compressed;
            for (const auto &fn : ckv.second.features) {
                auto fit = feat_flags.find(fn);
                if (fit == feat_flags.end()) {
                    ustr fk;
                    if (!tt::try_str_reserve(fk, fn.size())) return 14 /* ERROR_OUTOFMEMORY */;
                    fk = fn;
                    if (!tt::try_hash_insert_probe(feat_flags)) return 14 /* ERROR_OUTOFMEMORY */;
                    fit = feat_flags.emplace(std::move(fk), FeatCompFlags{}).first;
                }
                FeatCompFlags &fl = fit->second;
                fl.has_comp = true;
                if (sourceable) fl.any_sourceable = true;
                if (localable) fl.any_localable = true;
            }
        }
        for (auto &n : feature_order) {
            Feature &f = features[n];
            f.action = IS_UNKNOWN;
            if (f.request != IS_UNKNOWN) { f.action = f.request; continue; }   /* MsiSetFeatureState */
            int def_act = (f.attrs & 0x01 /* FavorSource */) ? IS_SOURCE
                : (f.attrs & 0x04 /* FavorAdvertise */) ? IS_ADVERTISED : IS_LOCAL;
            bool f_inst = f.installed == IS_LOCAL || f.installed == IS_SOURCE || f.installed == IS_ADVERTISED;
            if (listed(remove, n)) f.action = f_inst ? IS_ABSENT : IS_UNKNOWN;
            else if (listed(addlocal, n)) f.action = IS_LOCAL;
            else if (listed(addsource, n)) f.action = IS_SOURCE;
            else if (listed(adddefault, n)) f.action = def_act;
            else if (listed(reinstall, n) && f_inst) f.action = f.installed;
            else if (listed(reinstall, n) && patch_added_features.count(n) && f.level > 0 && f.level <= install_level) f.action = def_act;
            else if (!installed && !explicit_sel) f.action = (f.level > 0 && f.level <= install_level) ? def_act : IS_UNKNOWN;
            else if (!installed && explicit_sel && remove.empty() && addlocal.empty() && !reinstall.empty()) f.action = IS_UNKNOWN;
            if (f.level <= 0 && (f.action == IS_LOCAL || f.action == IS_SOURCE)) f.action = IS_UNKNOWN;
            if (f.action == IS_SOURCE) {
                auto fit = feat_flags.find(n);
                if (fit != feat_flags.end() && fit->second.has_comp && !fit->second.any_sourceable) f.action = IS_LOCAL;
            } else if (f.action == IS_LOCAL) {
                auto fit = feat_flags.find(n);
                if (fit != feat_flags.end() && fit->second.has_comp && !fit->second.any_localable) f.action = IS_SOURCE;
            }
        }
        /* children follow parents that go away or are not installed */
        for (int pass = 0; pass < 8; pass++)
            for (auto &n : feature_order) {
                Feature &f = features[n];
                if (f.parent.empty() || !features.count(f.parent)) continue;
                Feature &pf = features[f.parent];
                if (pf.action == IS_ABSENT && (f.installed == IS_LOCAL || f.installed == IS_SOURCE)) f.action = IS_ABSENT;
                if (pf.action == IS_ABSENT && (f.action == IS_LOCAL || f.action == IS_SOURCE)) f.action = IS_ABSENT;
                bool parent_off = pf.action != IS_LOCAL && pf.action != IS_SOURCE && pf.installed != IS_LOCAL && pf.installed != IS_SOURCE;
                if (parent_off && (f.action == IS_LOCAL || f.action == IS_SOURCE)) f.action = IS_UNKNOWN;
            }
        auto client_count_for = [&](const ustr &ck) -> int {
            size_t lo = 0, hi = comp_snaps.size();
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                if (comp_snaps[mid].key < ck) lo = mid + 1;
                else hi = mid;
            }
            return (lo < comp_snaps.size() && comp_snaps[lo].key == ck) ? comp_snaps[lo].other_clients : 0;
        };
        /* components follow their features */
        for (auto &kv : comps) {
            Comp &c = kv.second;
            c.action = IS_UNKNOWN;
            c.unregister = false;
            if (c.request != IS_UNKNOWN) { c.action = c.request; continue; }
            bool want_local = false, want_source = false, want_adv = false, want_absent = false, keep = false, feat_reinstall = false;
            for (auto &fn : c.features) {
                auto it = features.find(fn);
                if (it == features.end()) continue;
                if (it->second.action == IS_LOCAL) want_local = true;
                else if (it->second.action == IS_SOURCE) want_source = true;
                else if (it->second.action == IS_ADVERTISED) want_adv = true;
                else if (it->second.action == IS_ABSENT) want_absent = true;
                else if (it->second.action == IS_UNKNOWN && (it->second.installed == IS_LOCAL || it->second.installed == IS_SOURCE)) keep = true;
                if (listed(reinstall, fn)) feat_reinstall = true;
            }
            bool cond_ok = c.condition.empty() || eval_condition_locked(c.condition) != 0;
            c.enabled = cond_ok;
            bool c_inst = c.installed == IS_LOCAL || c.installed == IS_SOURCE;
            if ((want_local || want_source) && cond_ok) {
                int mode = c.attrs & 0x03; /* 0=LocalOnly, 1=SourceOnly, 2=Optional */
                int target = comp_compressed.count(kv.first) ? IS_LOCAL
                    : (mode == 1) ? IS_SOURCE : (mode == 0) ? IS_LOCAL : (want_local ? IS_LOCAL : IS_SOURCE);
                if (c.installed != target || feat_reinstall || want_local || target == IS_LOCAL) c.action = target;
            } else if (want_adv && cond_ok) c.action = IS_ADVERTISED;
            else if (!want_local && !want_source && !keep && (c_inst || (want_absent && installed && !c.id.empty()))) {
                if (!c.id.empty() && client_count_for(kv.first) > 0) c.unregister = true;
                else c.action = IS_ABSENT;
            }
            else if (keep && c.installed == IS_LOCAL && cond_ok) c.action = IS_LOCAL;
            else if ((want_local || want_source) && !cond_ok && c_inst && (c.attrs & 0x40 /* transitive */)) {
                if (!c.id.empty() && client_count_for(kv.first) > 0) c.unregister = true;
                else c.action = IS_ABSENT;
            }
        }
        if (!copy_opt_ustr_locked(root, prop_ptr_locked(k_rd))) return 14 /* ERROR_OUTOFMEMORY */;
    }
    /* File target under_drive_c() checks and primary volume space query run off Package::lock. */
    uint64_t req_bytes = 0;
    if (!refresh_file_targets(&req_bytes)) return 14 /* ERROR_OUTOFMEMORY */;
    uint64_t avail = 0, total = 0, freeb = 0;
    if (root.size() < 2 || root[1] != u':') root = u"C:\\";
    bool disk_ok = MSI_K32("GetDiskFreeSpaceExW", BOOL (WINAPI *)(const WCHAR *, uint64_t *, uint64_t *, uint64_t *))(wc(root), &avail, &total, &freeb) != FALSE;
    {
        tt::SysvScopedLock l(lock);
        if (disk_ok) {
            uint64_t avail_512 = avail / 512, req_512 = (req_bytes + 511) / 512;
            uint64_t rem_512 = avail_512 > req_512 ? avail_512 - req_512 : 0;
            char nbuf[32];
            snprintf(nbuf, sizeof(nbuf), "%llu", (unsigned long long)avail_512);
            if (!pkg_map_set(props, u"PrimaryVolumeSpaceAvailable", u16(nbuf))) return 14 /* ERROR_OUTOFMEMORY */;
            snprintf(nbuf, sizeof(nbuf), "%llu", (unsigned long long)req_512);
            if (!pkg_map_set(props, u"PrimaryVolumeSpaceRequired", u16(nbuf))) return 14 /* ERROR_OUTOFMEMORY */;
            snprintf(nbuf, sizeof(nbuf), "%llu", (unsigned long long)rem_512);
            if (!pkg_map_set(props, u"PrimaryVolumeSpaceRemaining", u16(nbuf))) return 14 /* ERROR_OUTOFMEMORY */;
        }
        costed = true;
    }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ the script */

static int action_message(Package *p, const ustr &action);
/* a script step: when it runs, the action it belongs to starts (ActionStart; IDCANCEL from the UI cancels) */
static void schedule(Package *p, std::function<UINT()> op)
{
    if (!p->script_mode) { op(); return; }
    ustr a = p->current_action;
    p->script.push_back([p, a, op]() -> UINT {
        if (a != p->script_action) {
            p->script_action = a;
            if (action_message(p, a) == 2 /* IDCANCEL */) return E_INSTALL_USEREXIT;
        }
        return op();
    });
}
static UINT run_script(Package *p)
{
    std::vector<std::function<UINT()>> s;
    s.swap(p->script);
    p->script_action.clear();
    for (auto &op : s) {
        UINT r = op();
        if (r) return r;   /* the sequence rolls back */
    }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ files */

/* where the media of a sequence number is */
struct MediaRow { int disk = 0, last = 0; ustr cabinet, label, prompt; };
static std::vector<MediaRow> load_media(Package *p)
{
    std::vector<MediaRow> m;
    if (!has_table(p, "Media")) return m;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `DiskId`, `LastSequence`, `Cabinet`, `VolumeLabel`, `DiskPrompt` FROM `Media` ORDER BY `DiskId`", rows);
    for (auto &r : rows) m.push_back({ r->integer(1), r->integer(2), r->str(3), r->str(4), r->str(5) });
    return m;
}

/* should this file be (over)written? REINSTALLMODE o/e/d/a, MsiFileHash, and versioning rules */
static bool should_write(Package *p, const File &f)
{
    if (!file_exists(f.target)) return true;
    /* removing a patch: the files it changed go back to the base package's, which are older */
    if (p->revert_files.count(f.key)) return true;
    ustr mode = upper(p->prop(u"REINSTALLMODE"));
    if (mode.empty()) mode = u"OMUS";
    if (mode.find(u'A') != ustr::npos) return true;
    uint64_t nv;
    bool versioned = parse_version(f.version, nv) && !p->file_index.count(f.version);
    uint64_t ev = file_version(f.target);
    if (versioned && ev) {
        if (nv > ev) return true;
        if (nv == ev) return mode.find(u'E') != ustr::npos || mode.find(u'D') != ustr::npos ? mode.find(u'E') != ustr::npos : false;
        return false;
    }
    if (!versioned && ev) return false;      /* an unversioned file never replaces a versioned one */
    if (!versioned && !ev && has_table(p, "MsiFileHash")) {
        std::vector<Ptr<Record>> hrows;
        Ptr<Record> prm = make_rec(1);
        if (prm) {
            prm->f[1] = Field::of(f.key);
            if (!p->db->run(u"SELECT `HashPart1`, `HashPart2`, `HashPart3`, `HashPart4` FROM `MsiFileHash` WHERE `File_` = ?", prm.get(), &hrows) && !hrows.empty()) {
                DWORD disk_h[4] = {};
                if (file_md5_words(f.target, disk_h) &&
                    disk_h[0] == (DWORD)hrows[0]->integer(1) && disk_h[1] == (DWORD)hrows[0]->integer(2) &&
                    disk_h[2] == (DWORD)hrows[0]->integer(3) && disk_h[3] == (DWORD)hrows[0]->integer(4))
                    return false;
            }
        }
    }
    return true;
}

static bool target_in_use(const ustr &path)
{
    std::string up = unix_path(path);
    struct stat lst{};
    if (up.empty() || lstat(up.c_str(), &lst) != 0 || !S_ISREG(lst.st_mode)) return false;
    HANDLE h = MSI_K32("CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))(
        wc(path), 0x40000000u /* GENERIC_WRITE */ | 0x00010000u /* DELETE */, 0, nullptr, 3 /* OPEN_EXISTING */, 0x80, nullptr);
    if (h != (HANDLE)(intptr_t)-1) {
        MSI_K32("CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
        return false;
    }
    DWORD e = MSI_K32("GetLastError", DWORD (WINAPI *)(void))();
    return e == 32 /* ERROR_SHARING_VIOLATION */ || e == 33 /* ERROR_LOCK_VIOLATION */;
}

/* the next start puts src_tmp in the place of dst_target. The list is other programs' too: a rollback leaves it alone, and
 * takes src_tmp back (the caller's rb_file). False: not recorded, src_tmp is gone */
static bool schedule_pending_rename(Package *p, const ustr &src_tmp, const ustr &dst_target)
{
    if (!tt_pfr_record_rename(u8(u"\\??\\" + src_tmp).c_str(), u8(u"!\\??\\" + dst_target).c_str())) {
        unlink(unix_path(src_tmp).c_str());
        return false;
    }
    if (!p->reboot) p->reboot = 1;
    return true;
}

/* The file that waits to replace target at the next start. It goes when target is written or deleted now: it would bring a
 * removed file back, or an older one. (Its entry in the list then finds nothing.) */
static ustr staged_name(const ustr &target) { return target + u".tt-new"; }
static void drop_staged(const ustr &target)
{
    ustr t = staged_name(target);
    if (file_exists(t) && !rb_file(t)) unlink(unix_path(t).c_str());
}

static bool write_whole(const std::string &path, const uint8_t *d, size_t n)
{
    return tt_write_file_atomic(path.c_str(), d, n, 0644, true);
}

static int open_unique_msi_tmp(const std::string &dst, std::string &tmp_out)
{
    const char *p = dst.c_str();
    const char *sl = strrchr(p, '/');
    size_t dir_len = sl ? (size_t)(sl - p + 1) : 0;
    size_t base_len = dst.size() - dir_len;
    static uint64_t seq = 0;
    for (int tries = 0; tries < 16; tries++) {
        uint64_t r = 0;
        if (!tt_getrandom_full(&r, sizeof r)) r = ((uint64_t)getpid() << 32);
        r ^= __atomic_fetch_add(&seq, 1, __ATOMIC_RELAXED);
        char sfx[32];
        snprintf(sfx, sizeof sfx, ".tt-msi.%016llx", (unsigned long long)r);
        std::string cand = base_len <= 220 ? (dst + sfx) : (dst.substr(0, dir_len) + sfx);
        int fd;
        do { fd = open(cand.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644); } while (fd < 0 && errno == EINTR);
        if (fd >= 0) { tmp_out = std::move(cand); return fd; }
        if (errno != EEXIST) return -1;
    }
    errno = EEXIST;
    return -1;
}

/* Persistent meta-undo hooks for killed installations (defined in src/msi_rollback.cpp, IND-1) */
void rb_note_shortcut(const ustr &lnk);
void rb_note_svc_new(const ustr &name);
void rb_note_svc_config(const ustr &name, DWORD type, DWORD start, DWORD errctl,
                        const ustr &cmd, const ustr &group, const ustr &deps,
                        const ustr &user, const ustr &display, const ustr &desc,
                        const DWORD dw[8], const bool have[8], DWORD reset,
                        const ustr &reboot, const ustr &command,
                        const std::vector<DWORD> &actions, const ustr &privs,
                        const std::vector<uint64_t> &sd);
void rb_note_svc_state(const ustr &name, bool start);
void rb_note_registered(Journal *j);

namespace {
struct InstallJob { int media = -1; ustr cabinet, label, prompt; std::vector<size_t> files; };
}

/* a medium's external cabinet: in the source folder, else on a CD-ROM or removable drive with the medium's
 * volume label (a disk of a multi-disk set), at the source folder's path on it or at its root */
static int open_external_cab(Package *p, const ustr &srcdir, const InstallJob &job, ustr &path)
{
    path = srcdir + job.cabinet;
    std::string u = unix_path(path);
    int fd = open_reg_ro_nb(u);
    if (fd >= 0 || job.label.empty()) return fd;
    ustr rel = srcdir.size() > 3 && srcdir[1] == u':' ? srcdir.substr(3) : ustr();
    DWORD drives = MSI_K32("GetLogicalDrives", DWORD (WINAPI *)(void))();
    for (int i = 0; i < 26 && fd < 0; i++) {
        if (!(drives & (1u << i))) continue;
        ustr root = ustr(1, (char16_t)(u'A' + i)) + u":\\";
        UINT type = MSI_K32("GetDriveTypeW", UINT (WINAPI *)(const WCHAR *))(wc(root));
        if (type != 2 /* DRIVE_REMOVABLE */ && type != 5 /* DRIVE_CDROM */) continue;
        WCHAR label[64] = { 0 };
        if (!MSI_K32("GetVolumeInformationW", BOOL (WINAPI *)(const WCHAR *, WCHAR *, DWORD, DWORD *, DWORD *, DWORD *, WCHAR *, DWORD))(wc(root), label, 64, nullptr, nullptr, nullptr, nullptr, 0)) continue;
        if (upper(wz(label)) != upper(job.label)) continue;
        for (const ustr &c : { root + rel + job.cabinet, root + job.cabinet }) {
            u = unix_path(c);
            if ((fd = open_reg_ro_nb(u)) >= 0) { path = c; p->log("Cabinet %s: on disk %s", u8(job.cabinet).c_str(), u8(wz(label)).c_str()); break; }
        }
    }
    return fd;
}

/* extract/copy the files of one medium */
static UINT install_medium(Package *p, const InstallJob &job, const std::vector<MediaRow> &media)
{
    int sum_wc = p->db->suminfo ? p->db->suminfo->integer(15) : 0;
    bool compressed_pkg = (sum_wc & 2) != 0;
    bool admin_uncompressed = (sum_wc & 4) && !(sum_wc & 2);
    /* a patch's medium: its files are all in the patch's cabinet */
    bool patch_medium;
    {
        tt::SysvScopedLock l(p->db->lock);
        patch_medium = job.cabinet.size() > 1 && job.cabinet[0] == u'#' && p->db->ext_streams.count(job.cabinet.substr(1));
    }
    ustr srcdir = with_bs(p->prop(u"SourceDir"));
    std::vector<size_t> from_cab, from_tree;
    for (size_t fi : job.files) {
        const File &f = p->files[fi];
        bool comp = patch_medium || (!admin_uncompressed && ((f.attrs & 0x4000) ? true : (f.attrs & 0x2000) ? false : compressed_pkg));
        (comp && !job.cabinet.empty() ? from_cab : from_tree).push_back(fi);
    }
    for (size_t fi : from_tree) {
        const File &f = p->files[fi];
        if (!safe_component(f.name) || f.target.empty() || !under_drive_c(f.target, true))
            return fail(p, u"Invalid installation path for file " + f.key);
        auto it = p->comps.find(f.comp);
        ustr sdir = it != p->comps.end() ? p->source_path(it->second.dir) : srcdir;
        if (sdir.empty()) return fail(p, u"Invalid source path for file " + f.key);
        ustr src = sdir + f.name;
        if (!file_exists(src)) return fail(p, u"The installation source for this product is not available: " + src);
        make_dirs(f.target.substr(0, f.target.find_last_of(u'\\')));
        if (target_in_use(f.target)) {
            ustr tmp = staged_name(f.target);
            rb_file(tmp);
            if (!prepare_overwrite_msi(tmp) ||
                !tt_copy_file_over(wc(src), wc(tmp), FALSE) ||
                !schedule_pending_rename(p, tmp, f.target))
                return fail(p, u"Could not write the file " + tmp);
            p->log("File: %s in use, scheduled pending rename from %s", u8(f.target).c_str(), u8(tmp).c_str());
            continue;
        }
        drop_staged(f.target);
        rb_file(f.target);
        if (rb_refused() || !prepare_overwrite_msi(f.target) || !tt_copy_file_over(wc(src), wc(f.target), FALSE))
            return fail(p, u"Could not write the file " + f.target);
        p->log("File: %s installed from %s", u8(f.target).c_str(), u8(src).c_str());
    }
    if (from_cab.empty()) return ERROR_SUCCESS;
    tt_cab cab;
    int fd = -1;
    std::function<bool(uint64_t, void *, size_t)> rd;
    uint64_t size = 0;
    if (job.cabinet[0] == u'#') {
        bool ok = false;
        {
            tt::SysvScopedLock l(p->db->lock);
            ok = p->db->stream_reader(job.cabinet.substr(1), rd, size);
        }
        if (!ok) return fail(p, u"The cabinet " + job.cabinet.substr(1) + u" is missing from the package");
        cab.read = rd;
    } else {
        ustr path;
        for (;;) {
            if ((fd = open_external_cab(p, srcdir, job, path)) >= 0) break;
            /* the disk is not there: Windows asks for it (error 1302, retry/cancel); without an answer the
             * installation fails (1311) */
            ustr prompt = job.prompt, tmpl = p->prop(u"DiskPrompt");
            if (!tmpl.empty()) { Record t(1); t.f[0] = Field::of(tmpl); t.f[1] = Field::of(job.prompt); prompt = format_record(p, t); }
            Ptr<Record> r = make_rec(2);
            if (!r) return 14 /* ERROR_OUTOFMEMORY */;
            r->f[0] = Field::of(S("Please insert the disk: [2]"));
            r->f[1] = Field::of(1302);
            r->f[2] = Field::of(prompt);
            int answer = p->message(0x01000000 /* INSTALLMESSAGE_ERROR */ | 5 /* MB_RETRYCANCEL */ | 0x30 /* MB_ICONWARNING */, r.get());
            if (answer == 4 /* IDRETRY */) continue;
            if (answer == 2 /* IDCANCEL */) return E_INSTALL_USEREXIT;
            return fail(p, u"Error 1311. Source file not found: " + srcdir + job.cabinet + u". Verify that the file exists and that you can access it.");
        }
        tt_cab_from_fd(cab, fd);
    }
    std::vector<int> extra_fds;
    struct Closer {
        int fd; std::vector<int> &extra;
        ~Closer() { if (fd >= 0) close(fd); for (int e : extra) if (e >= 0) close(e); }
    } closer{ fd, extra_fds };
    if (!cab.open()) return fail(p, u"The cabinet " + job.cabinet + u" is corrupt: " + u16(cab.error.c_str()));
    if ((cab.flags & 2 /* cfhdrNEXT_CABINET */) && job.cabinet[0] != u'#') {
        int cur_media = job.media;
        bool chain_ok = cab.open_chain([&](const std::string &next_name, tt_cab &next_out) -> bool {
            /* Windows MSI always uses the next Media row's Cabinet name (ignoring the cab header's next_cab on mismatch) */
            InstallJob next_job = job;
            if (cur_media >= 0 && (size_t)(cur_media + 1) < media.size() && !media[(size_t)(cur_media + 1)].cabinet.empty()) {
                cur_media++;
                next_job.cabinet = media[(size_t)cur_media].cabinet;
                next_job.label = media[(size_t)cur_media].label;
                next_job.prompt = media[(size_t)cur_media].prompt;
            } else {
                next_job.cabinet = u16(next_name.c_str());
            }
            if (next_job.cabinet.empty()) return false;
            if (next_job.cabinet[0] == u'#') {
                std::function<bool(uint64_t, void *, size_t)> nrd; uint64_t nsz = 0;
                tt::SysvScopedLock l(p->db->lock);
                if (!p->db->stream_reader(next_job.cabinet.substr(1), nrd, nsz)) return false;
                next_out.read = nrd;
                return true;
            }
            ustr npath;
            int nfd = open_external_cab(p, srcdir, next_job, npath);
            if (nfd < 0) return false;
            extra_fds.push_back(nfd);
            tt_cab_from_fd(next_out, nfd);
            return true;
        });
        if (!chain_ok) return fail(p, u"The continuation cabinet for " + job.cabinet + u" failed: " + u16(cab.error.c_str()));
    }
    /* cabinet member names are File keys (normalized to uppercase for O(1) case-insensitive lookup) */
    std::unordered_map<ustr, std::vector<size_t>> by_key;
    std::unordered_map<ustr, ustr> orig_key;
    by_key.reserve(from_cab.size() * 2 + 8);
    for (size_t fi : from_cab) {
        ustr k = upper(p->files[fi].key);
        by_key[k].push_back(fi);
        orig_key.emplace(k, p->files[fi].key);
    }
    std::vector<bool> want(cab.files.size());
    std::vector<std::vector<size_t>> targets(cab.files.size());
    for (size_t i = 0; i < cab.files.size(); i++) {
        ustr n = upper(u16(cab.files[i].name.c_str()));
        auto it = by_key.find(n);
        if (it == by_key.end()) continue;
        want[i] = true;
        targets[i] = std::move(it->second);
        orig_key.erase(it->first);
        by_key.erase(it);
    }
    if (!by_key.empty()) return fail(p, u"The file " + orig_key[by_key.begin()->first] + u" is missing from cabinet " + job.cabinet);
    /* stream each member directly to a staging file instead of buffering in RAM (a crafted CAB claiming a 4 GiB
     * CFFILE.cbFile would otherwise OOM-abort on buf.reserve under -fno-exceptions, and legitimate multi-hundred-MB
     * members stay O(1) memory). Interleaved shared-offset members each keep their own open file. */
    struct ActiveOut {
        int fd = -1;
        std::string tmp, dst;
        uint64_t written = 0;
        ActiveOut() = default;
        ActiveOut(const ActiveOut &) = delete;
        ActiveOut &operator=(const ActiveOut &) = delete;
        void abort_close() { if (fd >= 0) { close(fd); fd = -1; } if (!tmp.empty()) { unlink(tmp.c_str()); tmp.clear(); } }
        ~ActiveOut() { abort_close(); }
    };
    auto copy_file_atomic = [&](const std::string &src, const std::string &dst) -> bool {
        int rfd = open_reg_ro_nb(src);
        if (rfd < 0) return false;
        std::string tmp;
        int wfd = open_unique_msi_tmp(dst, tmp);
        if (wfd < 0) { int e = errno; close(rfd); errno = e; return false; }
        auto chunk = tt::try_make_unique<uint8_t[]>(65536);
        if (!chunk) { close(wfd); close(rfd); unlink(tmp.c_str()); errno = ENOMEM; return false; }
        bool ok_cp = true;
        int err = 0;
        for (;;) {
            ssize_t r = read(rfd, chunk.get(), 65536);
            if (r == 0) break;
            if (r < 0) { if (errno == EINTR) continue; err = errno; ok_cp = false; break; }
            size_t done = 0;
            while (done < (size_t)r) {
                ssize_t w = write(wfd, chunk.get() + done, (size_t)r - done);
                if (w < 0) { if (errno == EINTR) continue; err = errno; ok_cp = false; break; }
                if (w == 0) { err = EIO; ok_cp = false; break; }
                done += (size_t)w;
            }
            if (!ok_cp) break;
        }
        close(rfd);
        if (ok_cp) {
            if (int ce = tt_fd_close_error(wfd)) { err = ce; ok_cp = false; }
        }
        close(wfd);
        if (!ok_cp || rename(tmp.c_str(), dst.c_str())) {
            int e = ok_cp ? errno : err;
            unlink(tmp.c_str());
            errno = e;
            return false;
        }
        return true;
    };
    std::map<size_t, ActiveOut> active;
    bool ok = cab.extract([&](size_t idx, const uint8_t *d, size_t n, bool last) {
        if (targets[idx].empty()) return true;
        auto it = active.find(idx);
        if (it == active.end()) {
            for (size_t fi : targets[idx]) {
                const File &f = p->files[fi];
                if (!safe_component(f.name) || f.target.empty() || !under_drive_c(f.target, true)) {
                    p->log("invalid target path for %s", u8(f.key).c_str());
                    return false;
                }
            }
            const File &f0 = p->files[targets[idx][0]];
            make_dirs(f0.target.substr(0, f0.target.find_last_of(u'\\')));
            std::string u = unix_path(f0.target);
            if (u.empty()) { p->log("cannot write %s: invalid path", u8(f0.target).c_str()); return false; }
            std::string tmp;
            int wfd = open_unique_msi_tmp(u, tmp);
            if (wfd < 0) { p->log("cannot write %s: %s", u.c_str(), strerror(errno)); return false; }
            auto ins = active.try_emplace(idx);
            ins.first->second.fd = wfd;
            ins.first->second.tmp = std::move(tmp);
            ins.first->second.dst = std::move(u);
            it = ins.first;
        }
        ActiveOut &ao = it->second;
        size_t done = 0;
        while (done < n) {
            ssize_t w = write(ao.fd, d + done, n - done);
            if (w < 0) { if (errno == EINTR) continue; p->log("cannot write %s: %s", ao.dst.c_str(), strerror(errno)); return false; }
            if (w == 0) { p->log("cannot write %s: short write", ao.dst.c_str()); return false; }
            done += (size_t)w;
        }
        ao.written += n;
        if (!last) return true;
        int cfd = ao.fd; ao.fd = -1;
        int ce = tt_fd_close_error(cfd);
        close(cfd);
        if (ce) { p->log("cannot write %s: %s", ao.dst.c_str(), strerror(ce)); return false; }
        const File &f0 = p->files[targets[idx][0]];
        std::string copy_src = ao.dst;
        if (target_in_use(f0.target)) {
            ustr tmp_w = staged_name(f0.target);
            std::string tmp_u = unix_path(tmp_w);
            rb_file(tmp_w);
            if (rb_refused() || tmp_u.empty() || rename(ao.tmp.c_str(), tmp_u.c_str())) { p->log("cannot write %s: %s", tmp_u.c_str(), strerror(errno)); return false; }
            ao.tmp.clear();
            copy_src = tmp_u;
            if (!schedule_pending_rename(p, tmp_w, f0.target)) { p->log("cannot replace %s at the next start", u8(f0.target).c_str()); return false; }
            p->log("File: %s in use, scheduled pending rename from %s", u8(f0.target).c_str(), u8(tmp_w).c_str());
        } else {
            drop_staged(f0.target);
            rb_file(f0.target);
            if (rb_refused()) { p->log("cannot save %s: %s", ao.dst.c_str(), strerror(errno)); return false; }
            if (rename(ao.tmp.c_str(), ao.dst.c_str())) { p->log("cannot write %s: %s", ao.dst.c_str(), strerror(errno)); return false; }
            ao.tmp.clear();
            p->log("File: %s installed (%llu bytes)", u8(f0.target).c_str(), (unsigned long long)ao.written);
        }
        for (size_t ti = 1; ti < targets[idx].size(); ti++) {
            const File &f = p->files[targets[idx][ti]];
            make_dirs(f.target.substr(0, f.target.find_last_of(u'\\')));
            if (target_in_use(f.target)) {
                ustr tmp_w = staged_name(f.target);
                std::string tmp_u = unix_path(tmp_w);
                rb_file(tmp_w);
                if (rb_refused() || tmp_u.empty() || !copy_file_atomic(copy_src, tmp_u) ||
                    !schedule_pending_rename(p, tmp_w, f.target)) {
                    p->log("cannot replace %s at the next start", u8(f.target).c_str());
                    return false;
                }
                p->log("File: %s in use, scheduled pending rename from %s", u8(f.target).c_str(), u8(tmp_w).c_str());
                continue;
            }
            std::string u = unix_path(f.target);
            drop_staged(f.target);
            rb_file(f.target);
            if (rb_refused() || u.empty() || !copy_file_atomic(copy_src, u)) { p->log("cannot write %s: %s", u.c_str(), strerror(errno)); return false; }
            p->log("File: %s installed (%llu bytes)", u8(f.target).c_str(), (unsigned long long)ao.written);
        }
        active.erase(it);
        return true;
    }, want);
    if (!ok) return fail(p, u"Extracting files from cabinet " + job.cabinet + u" failed: " + u16(cab.error.c_str()));
    return ERROR_SUCCESS;
}

static UINT act_install_files(Package *p)
{
    std::vector<MediaRow> media = load_media(p);
    std::map<int, InstallJob> jobs;
    for (size_t i = 0; i < p->files.size(); i++) {
        File &f = p->files[i];
        auto it = p->comps.find(f.comp);
        if (it == p->comps.end() || it->second.action != IS_LOCAL || p->patch_gone_files.count(f.key)) continue;
        /* Maintenance without explicit feature action/reinstall: skip files whose component KeyPath is intact */
        if (it->second.installed == IS_LOCAL && p->prop(u"REINSTALL").empty()) {
            bool feat_active = false;
            for (const auto &fn : it->second.features) {
                auto fit = p->features.find(fn);
                if (fit != p->features.end() && fit->second.action == IS_LOCAL) { feat_active = true; break; }
            }
            if (!feat_active && !it->second.keypath.empty()) {
                auto kfi = p->file_index.find(it->second.keypath);
                if (kfi != p->file_index.end() && !p->files[kfi->second].target.empty() && file_exists(p->files[kfi->second].target))
                    continue;
            }
        }
        if (!safe_component(f.name) || f.target.empty() || !under_drive_c(f.target, true))
            return fail(p, u"Invalid installation path for file " + f.key);
        if (!should_write(p, f)) { p->log("File: %s not overwritten (newer or same version present)", u8(f.target).c_str()); continue; }
        int m = -1;
        for (size_t k = 0; k < media.size(); k++) if (f.seq <= media[k].last) { m = (int)k; break; }
        InstallJob &j = jobs[m];
        j.media = m;
        if (m >= 0) { j.cabinet = media[m].cabinet; j.label = media[m].label; j.prompt = media[m].prompt; }
        j.files.push_back(i);
    }
    for (auto &kv : jobs) {
        InstallJob j = kv.second;
        schedule(p, [p, j, media]() { return install_medium(p, j, media); });
    }
    return ERROR_SUCCESS;
}

/* folders that must survive empty-folder cleanup */
static bool protected_dir(Package *p, const ustr &dir)
{
    ustr d = upper(with_bs(dir));
    if (d.size() <= 3) return true;
    static const char *const props[] = { "ProgramFilesFolder", "ProgramFiles64Folder", "CommonFilesFolder", "CommonFiles64Folder", "WindowsFolder",
        "SystemFolder", "System64Folder", "System16Folder", "AppDataFolder", "LocalAppDataFolder", "CommonAppDataFolder", "DesktopFolder", "ProgramMenuFolder",
        "StartMenuFolder", "StartupFolder", "PersonalFolder", "FontsFolder", "TempFolder", "WindowsVolume", "FavoritesFolder", "TemplateFolder", "SendToFolder" };
    for (const char *n : props) {
        ustr pv = p->prop(S(n));
        if (!pv.empty() && upper(with_bs(pv)) == d) return true;
    }
    return false;
}
static void remove_empty_dirs(Package *p, ustr dir, const std::set<std::string> &wanted = {})
{
    for (int i = 0; i < 16; i++) {
        while (ends_with_bs(dir)) dir.pop_back();
        if (dir.size() <= 3 || protected_dir(p, dir)) return;
        std::string u = unix_path(dir);
        if (u.empty() || wanted.count(u)) return;
        if (rmdir(u.c_str())) { rb_dir_retry(dir, [p, dir](const std::set<std::string> &w) { remove_empty_dirs(p, dir, w); }); return; }
        rb_dir_removed(dir);
        p->log("Folder: %s removed", u8(dir).c_str());
        size_t s = dir.find_last_of(u'\\');
        if (s == ustr::npos) return;
        dir = dir.substr(0, s);
    }
}

/* will this component's resources really go (no other product uses it, not permanent)? */
static bool really_remove(Package *p, const Comp &c)
{
    if (c.action != IS_ABSENT) return false;
    if (c.id.empty() || (c.installed != IS_LOCAL && c.installed != IS_SOURCE)) return false;
    if (c.attrs & 0x10 /* msidbComponentAttributesPermanent */) return false;
    if (component_client_count(c.id, product_code(p)) > 0) return false;
    return true;
}

static void delete_file(Package *p, const ustr &path)
{
    std::string u = unix_path(path);
    if (u.empty()) return;
    drop_staged(path);
    if (rb_file(path) || (!rb_refused() && !unlink(u.c_str()))) p->log("File: %s removed", u8(path).c_str());
    else if (rb_refused()) p->log("cannot save %s, it is left as it is", u8(path).c_str());
}

static UINT act_remove_files(Package *p)
{
    std::vector<ustr> gone, dirs;
    for (auto &f : p->files) {
        auto it = p->comps.find(f.comp);
        if (it == p->comps.end()) continue;
        /* a removed patch's own file in a component that stays */
        if (p->patch_gone_files.count(f.key) && it->second.action == IS_LOCAL && !f.target.empty()) { gone.push_back(f.target); continue; }
        if (it->second.installed != IS_LOCAL || !really_remove(p, it->second)) continue;
        gone.push_back(f.target);
        dirs.push_back(p->target_path(it->second.dir));
    }
    /* RemoveFile table: wildcards in a directory property, on install (1), removal (2) or both (3) */
    if (has_table(p, "RemoveFile")) {
        std::vector<Ptr<Record>> rows;
        query(p, "SELECT `Component_`, `FileName`, `DirProperty`, `InstallMode` FROM `RemoveFile`", rows);
        for (auto &r : rows) {
            auto it = p->comps.find(r->str(1));
            if (it == p->comps.end()) continue;
            int mode = r->integer(4);
            bool on = ((it->second.action == IS_LOCAL || it->second.action == IS_SOURCE) && (mode & 1)) ||
                      (really_remove(p, it->second) && (mode & 2));
            if (!on) continue;
            ustr dir = with_bs(p->prop(r->str(3)));
            if (dir.empty() || !under_drive_c(dir)) continue;
            ustr pat = long_name(r->str(2));
            if (pat.empty()) { dirs.push_back(dir); continue; }
            if (!safe_component(pat)) continue;
            /* expand wildcards: iterative two-pointer O(|P|+|S|) matcher (avoids exponential backtracking) */
            std::string ud = unix_path(dir);
            ustr upat = upper(pat);
            auto match_wild = [](const ustr &s, const ustr &q) -> bool {
                size_t si = 0, qi = 0, star = ustr::npos, msi = 0;
                while (si < s.size()) {
                    if (qi < q.size() && (q[qi] == u'?' || q[qi] == s[si])) { si++; qi++; }
                    else if (qi < q.size() && q[qi] == u'*') { star = qi++; msi = si; }
                    else if (star != ustr::npos) { qi = star + 1; si = ++msi; }
                    else return false;
                }
                while (qi < q.size() && q[qi] == u'*') qi++;
                return qi == q.size();
            };
            if (DIR *dh = ud.empty() ? nullptr : opendir(ud.c_str())) {
                while (struct dirent *e = readdir(dh)) {
                    if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2]))) continue;
                    /* files only, as Windows (audit2 6.7: directories matched too) */
                    struct stat st;
                    if (e->d_type != DT_REG && ((e->d_type != DT_UNKNOWN && e->d_type != DT_LNK) ||
                                                fstatat(dirfd(dh), e->d_name, &st, 0) != 0 || !S_ISREG(st.st_mode))) continue;
                    ustr n = u16(e->d_name);
                    /* a host name Windows cannot have is another file as a Win32 path */
                    if (n.empty() || n.back() == u'.' || n.back() == u' ' || n.find(u'\\') != ustr::npos) continue;
                    if (match_wild(upper(n), upat)) gone.push_back(dir + n);
                }
                closedir(dh);
            }
            dirs.push_back(dir);
        }
    }
    schedule(p, [p, gone, dirs]() {
        for (auto &g : gone) delete_file(p, g);
        for (auto &d : dirs) remove_empty_dirs(p, d);
        return (UINT)ERROR_SUCCESS;
    });
    return ERROR_SUCCESS;
}

static UINT act_duplicate_files(Package *p, bool remove)
{
    if (!has_table(p, "DuplicateFile")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Component_`, `File_`, `DestName`, `DestFolder` FROM `DuplicateFile`", rows);
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(1));
        auto fi = p->file_index.find(r->str(2));
        if (c == p->comps.end() || fi == p->file_index.end()) continue;
        if (remove ? !really_remove(p, c->second) : c->second.action != IS_LOCAL) continue;
        const File &f = p->files[fi->second];
        ustr dest = r->null(4) ? p->target_path(c->second.dir) : with_bs(p->prop(r->str(4)));
        ustr name = r->null(3) ? f.name : long_name(r->str(3));
        ustr src = f.target, to = dest + name;
        if (!safe_component(name) || dest.empty() || !under_drive_c(to, true)) {
            if (!remove) return fail(p, u"Invalid duplicate file path: " + name);
            continue;
        }
        if (remove) schedule(p, [p, to]() { delete_file(p, to); return (UINT)ERROR_SUCCESS; });
        else schedule(p, [p, src, to, dest]() {
            make_dirs(dest);
            rb_file(to);
            if (rb_refused()) return fail(p, u"Could not save the file " + to);
            if (!prepare_overwrite_msi(to) || !tt_copy_file_over(wc(src), wc(to), FALSE))
                return fail(p, u"Could not write the file " + to);
            return (UINT)ERROR_SUCCESS;
        });
    }
    return ERROR_SUCCESS;
}

/* MsiPublishAssemblies / MsiUnpublishAssemblies: Win32 side-by-side assemblies (MsiAssembly rows with
 * Attributes 1) that name no application are global: Windows hands them to SxS, which keeps each in
 * C:\Windows\WinSxS\<key>\ with its manifest in WinSxS\Manifests\<key>.manifest, where the loader
 * looks dependencies up (src/actctx.cpp). <key> is <arch>_<name>_<token>_<version>_<language>_<hash>,
 * lowercase; publisher policies (type win32-policy) are assemblies too, their manifest the .policy
 * file. Packages for Vista and later (the VC++ 2005/2008 runtimes' "uplevel" components) already
 * place the files in a directory with Microsoft's key name: that name is kept. Otherwise the
 * files move from the component's directory into one with a hash of our own, which nothing reads:
 * lookups match the identity. .NET assemblies (Attributes 0) go into the assembly cache (net_assembly);
 * private ones (File_Application) are left to InstallFiles. */
static ustr lower_ascii(ustr s) { for (auto &c : s) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32); return s; }
/* review 73b L3: identity values become parts of WinSxS paths that are written and, at uninstall,
 * deleted: letters, digits, '.', '_' and '-' only ('*' too for the language), and no "." or ".." */
static bool asm_value_ok(const ustr &v, bool star)
{
    if (v == u"." || v == u"..") return false;
    for (char16_t c : v)
        if (!((c >= u'a' && c <= u'z') || (c >= u'A' && c <= u'Z') || (c >= u'0' && c <= u'9') || c == u'.' || c == u'_' || c == u'-' || (star && c == u'*'))) return false;
    return true;
}
/* .NET assemblies (MsiAssembly Attributes 0, no File_Application) go into the global assembly cache, as
 * Windows Installer hands them to the CLR's assembly cache: the .NET 4 GAC
 * (C:\Windows\Microsoft.NET\assembly\GAC_<arch>\<name>\v4.0_<version>_<culture>_<token>\) for an assembly
 * built for runtime 4 (its metadata version string), the 2.0 GAC (C:\Windows\assembly\GAC_<arch>\<name>\
 * <version>_<culture>_<token>\) for older ones. <arch> is 32, 64 or MSIL from processorArchitecture, else
 * from the file's CLR header. Bug: they were left to InstallFiles, in the component's directory, where
 * nothing finds them (XNA 4.0 games bind to Microsoft.Xna.Framework in the GAC). */
struct NetAsmInfo { bool ok = false; bool v4 = false; const char *arch = "MSIL"; };
static NetAsmInfo net_asm_info(const ustr &file)
{
    NetAsmInfo r;
    std::string u = unix_path(file);
    struct stat st = {};
    int fd = open_reg_ro_nb(u, &st);
    if (fd < 0) return r;
    struct FdGuard { int fd; ~FdGuard() { close(fd); } } fg{ fd };
    if (st.st_size < 0x40) return r;
    const uint64_t fsz = (uint64_t)st.st_size;
    auto read_at = [&](uint64_t off, void *buf, size_t n) -> bool {
        if (off > fsz || (uint64_t)n > fsz - off || (uint64_t)(off_t)off != off) return false;
        return tt_pread_all(fd, buf, n, (off_t)off);
    };
    uint8_t dos[0x40];
    if (!read_at(0, dos, sizeof dos) || tt_pe_rd16(dos) != 0x5A4Du) return r;
    uint32_t e_lfanew = tt_pe_rd32(dos + 0x3Cu);
    uint8_t coff[26];
    if (!e_lfanew || !read_at(e_lfanew, coff, sizeof coff) || tt_pe_rd32(coff) != 0x00004550u) return r;
    uint16_t machine = tt_pe_rd16(coff + 4u);
    uint16_t num_sec = tt_pe_rd16(coff + 6u);
    uint16_t opt_sz  = tt_pe_rd16(coff + 20u);
    uint16_t magic   = tt_pe_rd16(coff + 24u);
    bool is_pe64 = (magic == 0x020Bu);
    if (!is_pe64 && magic != 0x010Bu) return r;
    const uint64_t min_opt = is_pe64 ? 112u : 96u;
    const uint64_t opt_off = (uint64_t)e_lfanew + 24u;
    const uint64_t sec_off = opt_off + opt_sz;
    if (opt_sz < min_opt + 15u * 8u || sec_off > fsz || (uint64_t)num_sec * 40u > fsz - sec_off) return r;
    uint8_t hdr_sz_raw[4], ndirs_raw[4], dir14_raw[8];
    if (!read_at(opt_off + 60u, hdr_sz_raw, 4) ||
        !read_at(opt_off + min_opt - 4u, ndirs_raw, 4) ||
        !read_at(opt_off + min_opt + 14u * 8u, dir14_raw, 8)) return r;
    uint32_t size_of_headers = tt_pe_rd32(hdr_sz_raw);
    uint32_t ndirs = tt_pe_rd32(ndirs_raw);
    uint32_t cor_rva = tt_pe_rd32(dir14_raw);
    if (ndirs <= 14u || !cor_rva) return r;
    auto rva_to_off = [&](uint32_t rva, uint32_t need, uint64_t *out_off) -> bool {
        if (rva < size_of_headers) {
            if (rva <= fsz && need <= fsz - rva) { *out_off = rva; return true; }
            return false;
        }
        uint8_t sec_buf[40u * 64u];
        for (uint32_t base = 0; base < (uint32_t)num_sec; base += 64u) {
            uint16_t chunk = (uint16_t)std::min<uint32_t>(64u, (uint32_t)num_sec - base);
            if (!read_at(sec_off + (uint64_t)base * 40u, sec_buf, (size_t)chunk * 40u)) return false;
            for (uint16_t i = 0; i < chunk; i++) {
                const uint8_t *sh = sec_buf + (size_t)i * 40u;
                uint32_t vsize   = tt_pe_rd32(sh + 8u);
                uint32_t va      = tt_pe_rd32(sh + 12u);
                uint32_t raw_sz  = tt_pe_rd32(sh + 16u);
                uint32_t raw_ptr = tt_pe_rd32(sh + 20u);
                uint32_t span    = vsize > raw_sz ? vsize : raw_sz;
                if (rva >= va && (rva - va) < span) {
                    uint32_t delta = rva - va;
                    if (delta >= raw_sz || need > raw_sz - delta) return false;
                    uint64_t foff = (uint64_t)raw_ptr + delta;
                    if (foff > fsz || need > fsz - foff) return false;
                    *out_off = foff;
                    return true;
                }
            }
        }
        return false;
    };
    uint64_t cor_off = 0, md_off = 0;
    uint8_t cor[24], md[16], ver[2];
    if (!rva_to_off(cor_rva, sizeof cor, &cor_off) || !read_at(cor_off, cor, sizeof cor)) return r;
    uint32_t flags = tt_pe_rd32(cor + 16u);
    if (!rva_to_off(tt_pe_rd32(cor + 8u), sizeof md, &md_off) || !read_at(md_off, md, sizeof md)) return r;
    if (tt_pe_rd32(md) != 0x424A5342u /* BSJB */) return r;
    uint32_t len = tt_pe_rd32(md + 12u);
    if (len < 2 || len > 255 || fsz - md_off < 16u + (uint64_t)len || !read_at(md_off + 16u, ver, 2)) return r;
    r.v4 = ver[0] == 'v' && ver[1] >= '4' && ver[1] <= '9';
    if (is_pe64 || machine == 0x8664) r.arch = "64";
    else if ((flags & 0x2 /* 32BITREQUIRED */) || !(flags & 0x1 /* ILONLY */)) r.arch = "32";
    r.ok = true;
    return r;
}
/* "4.0.0.00000" -> "4.0.0.0", as the assembly cache writes versions */
static ustr norm_version(const ustr &v)
{
    ustr out, part;
    auto flush = [&]() { size_t i = 0; while (i + 1 < part.size() && part[i] == u'0') i++; out += part.substr(i); part.clear(); };
    for (char16_t c : v) { if (c == u'.') { flush(); out += u'.'; } else part += c; }
    flush();
    return out;
}
static void net_assembly(Package *p, const ustr &comp, const ustr &mkey, bool remove,
                         const std::map<ustr, ustr> &id_in, const std::vector<const File *> &comp_files)
{
    auto get_id = [&](const char16_t *k) -> ustr { auto it = id_in.find(k); return it == id_in.end() ? ustr() : it->second; };
    ustr name = get_id(u"name"), ver = norm_version(get_id(u"version")), culture = get_id(u"culture"), token = lower_ascii(get_id(u"publickeytoken"));
    if (lower_ascii(culture) == u"neutral") culture.clear();
    if (name.empty() || ver.empty() || token.empty() || !asm_value_ok(name, false) || !asm_value_ok(ver, false) || !asm_value_ok(token, false) ||
        !asm_value_ok(culture, false)) {
        p->log("Assembly of component %s: no strong name that the assembly cache takes (%s): not %s", u8(comp).c_str(), u8(name).c_str(), remove ? "removed" : "installed");
        return;
    }
    std::vector<std::pair<ustr, ustr>> files;   /* installed file, its name */
    ustr manifest;
    for (const File *fp : comp_files) { files.emplace_back(fp->target, fp->name); if (fp->key == mkey) manifest = fp->target; }
    if (manifest.empty() && !files.empty()) manifest = files[0].first;
    ustr arch = lower_ascii(get_id(u"processorarchitecture"));
    ustr win = with_bs(p->prop(u"WindowsFolder"));
    if (win.empty() || !under_drive_c(win)) {
        p->log("Assembly of component %s: WindowsFolder (%s) is outside C:\\: not %s", u8(comp).c_str(), u8(win).c_str(), remove ? "removed" : "installed");
        return;
    }
    schedule(p, [p, files, manifest, arch, win, name, ver, culture, token, remove]() {
        if (!under_drive_c(win)) {
            p->log("Assembly %s: WindowsFolder (%s) is outside C:\\", u8(name).c_str(), u8(win).c_str());
            return (UINT)E_FUNCTION_FAILED;
        }
        NetAsmInfo info = (!manifest.empty() && under_drive_c(manifest)) ? net_asm_info(manifest) : NetAsmInfo{};
        /* removal: both caches may hold it (the file is gone by now); installation: the one its runtime uses */
        std::vector<ustr> dirs;
        for (int v4 = 1; v4 >= 0; v4--) {
            if (!remove && (!info.ok || info.v4 != (bool)v4)) continue;
            ustr ga = arch == u"x86" ? u"GAC_32" : arch == u"amd64" ? u"GAC_64" : arch == u"msil" ? u"GAC_MSIL" : u"GAC_" + S(info.arch);
            for (const ustr &g : remove && arch.empty() ? std::vector<ustr>{ u"GAC_32", u"GAC_64", u"GAC_MSIL" } : std::vector<ustr>{ ga })
                dirs.push_back(win + (v4 ? u"Microsoft.NET\\assembly\\" : u"assembly\\") + g + u"\\" + name + u"\\" + (v4 ? u"v4.0_" : u"") + ver + u"_" + culture + u"_" + token + u"\\");
        }
        if (!remove && dirs.empty()) {
            p->log("Assembly %s: %s is not a .NET assembly: not put into the assembly cache", u8(name).c_str(), u8(manifest).c_str());
            return (UINT)ERROR_SUCCESS;
        }
        auto move = MSI_K32("MoveFileExW", BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD));
        for (const ustr &dir : dirs) {
            if (!under_drive_c(dir)) {
                p->log("Assembly %s: target path %s is outside C:\\", u8(name).c_str(), u8(dir).c_str());
                return (UINT)E_FUNCTION_FAILED;
            }
            if (remove) {
                for (auto &f : files) if (safe_component(f.second) && under_drive_c(dir + f.second, true) && file_exists(dir + f.second)) delete_file(p, dir + f.second);
                std::string u = unix_path(dir);
                if (!u.empty() && rmdir(u.c_str()) == 0) {
                    while (!u.empty() && u.back() == '/') u.pop_back();
                    rmdir(u.substr(0, u.rfind('/')).c_str());   /* the name's directory, when it was the last version */
                }
                continue;
            }
            if (!make_dirs(dir)) {
                p->log("Assembly %s: cannot create %s", u8(name).c_str(), u8(dir).c_str());
                return (UINT)E_FUNCTION_FAILED;
            }
            for (auto &f : files) {
                if (!safe_component(f.second) || !under_drive_c(dir + f.second, true) || !under_drive_c(f.first)) {
                    p->log("Assembly %s: invalid file path", u8(name).c_str());
                    return (UINT)E_FUNCTION_FAILED;
                }
                /* review 75 F10: as the assembly cache does, a file of the same identity that is there already stays
                 * when its file version is higher (a serviced assembly against an older package) */
                if (file_exists(f.first) && file_exists(dir + f.second) && file_version(dir + f.second) > file_version(f.first)) {
                    p->log("Assembly %s: %s%s has a higher file version: kept", u8(name).c_str(), u8(dir).c_str(), u8(f.second).c_str());
                    MSI_K32("DeleteFileW", BOOL (WINAPI *)(const WCHAR *))(wc(f.first));
                    continue;
                }
                if (file_exists(f.first)) {
                    ustr dst = dir + f.second;
                    if (!same_host_entry(f.first, dst) && !prepare_overwrite_msi(dst)) {
                        p->log("Assembly %s: cannot prepare %s", u8(name).c_str(), u8(dst).c_str());
                        return (UINT)E_FUNCTION_FAILED;
                    }
                    if (!move(wc(f.first), wc(dst), 1 /* MOVEFILE_REPLACE_EXISTING */)) {
                        p->log("Assembly %s: cannot move %s into the assembly cache", u8(name).c_str(), u8(f.first).c_str());
                        return (UINT)E_FUNCTION_FAILED;
                    }
                }
            }
            p->log("Assembly %s installed into %s", u8(name).c_str(), u8(dir).c_str());
        }
        return (UINT)ERROR_SUCCESS;
    });
}

static void delete_key_if_empty(HKEY_ root, ustr key, DWORD view);

static UINT act_assemblies(Package *p, bool remove)
{
    if (!has_table(p, "MsiAssembly") || !has_table(p, "MsiAssemblyName")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Component_`, `Feature_`, `File_Manifest`, `File_Application`, `Attributes` FROM `MsiAssembly`", rows);
    if (rows.empty()) return ERROR_SUCCESS;
    /* Pre-index MsiAssemblyName (both lowercased lookup and string-pool PK order) and Package::files by Component_. */
    std::unordered_map<ustr, std::map<ustr, ustr>> asm_names;
    std::unordered_map<ustr, std::vector<std::pair<ustr, ustr>>> asm_names_ord;
    {
        std::vector<Ptr<Record>> all_names;
        if (!p->db->run(u"SELECT `Component_`, `Name`, `Value` FROM `MsiAssemblyName`", nullptr, &all_names)) {
            for (auto &n : all_names) {
                asm_names[n->str(1)][lower_ascii(n->str(2))] = n->str(3);
                asm_names_ord[n->str(1)].emplace_back(n->str(2), n->str(3));
            }
        }
        tt::SysvScopedLock dl(p->db->lock);
        for (auto &kv : asm_names_ord) {
            std::stable_sort(kv.second.begin(), kv.second.end(), [&](const auto &a, const auto &b) {
                return p->db->intern(a.first) < p->db->intern(b.first);
            });
        }
    }
    std::unordered_map<ustr, std::vector<const File *>> files_by_comp;
    files_by_comp.reserve(p->files.size() * 2 + 8);
    for (const auto &f : p->files) files_by_comp[f.comp].push_back(&f);
    static const std::map<ustr, ustr> empty_names;
    static const std::vector<const File *> empty_files;
    ustr win = p->prop(u"WindowsFolder");
    ustr sxs;
    if (!win.empty()) {
        ustr w = with_bs(win);
        if (under_drive_c(w) && under_drive_c(w + u"winsxs\\")) sxs = w + u"winsxs\\";
        else p->log("WindowsFolder (%s) is outside C:\\: skipping global assembly publication", u8(win).c_str());
    }
    ustr prod_b85 = encode_base85_guid(p->prop(u"ProductCode"));
    bool multi_feat = p->features.size() > 1;
    bool pm = p->per_machine();
    HKEY_ reg_r = pm ? reg_root(2) : reg_root(1);
    ustr reg_base = pm ? u"Software\\Classes\\Installer\\" : u"Software\\Microsoft\\Installer\\";
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(1));
        if (c == p->comps.end()) continue;
        if (remove ? !really_remove(p, c->second) : c->second.action != IS_LOCAL) continue;
        ustr feat = r->str(2), mkey = r->str(3), app_key = r->str(4);
        int attrs = r->null(5) ? 0 : r->integer(5);
        if (attrs != 0 && attrs != 1) continue;
        /* Build MSI assembly registry publication name & key */
        ustr reg_subkey;
        bool local_app = !app_key.empty();
        if (local_app) {
            auto fi = p->file_index.find(app_key);
            if (fi == p->file_index.end()) continue;   /* No registration when File_Application has no matching File */
            ustr ap = p->files[fi->second].target;
            if (ap.empty()) continue;
            for (auto &ch : ap) if (ch == u'\\') ch = u'|';
            reg_subkey = ap;
        } else {
            reg_subkey = u"Global";
        }
        auto oit = asm_names_ord.find(c->first);
        ustr val_name;
        if (oit != asm_names_ord.end() && !oit->second.empty()) {
            for (const auto &kv : oit->second)
                if (ieq(kv.first, u"Name")) { val_name = kv.second; break; }
            for (const auto &kv : oit->second) {
                if (ieq(kv.first, u"Name")) continue;
                val_name += u"," + kv.first + u"=\"" + kv.second + u"\"";
            }
        }
        ustr comp_b85 = encode_base85_guid(c->second.id);
        ustr reg_key = reg_base + (attrs == 1 ? u"Win32Assemblies\\" : u"Assemblies\\") + reg_subkey;
        if (!val_name.empty() && !prod_b85.empty() && !comp_b85.empty()) {
            ustr desc = prod_b85 + (multi_feat ? feat : ustr()) + u">" + comp_b85;
            if (remove) {
                schedule(p, [reg_r, reg_key, val_name, local_app]() {
                    reg_delete_value(reg_r, reg_key, val_name);
                    if (local_app) delete_key_if_empty(reg_r, reg_key, 0);
                    return (UINT)ERROR_SUCCESS;
                });
            } else {
                schedule(p, [reg_r, reg_key, val_name, desc]() {
                    ustr msz = desc;
                    msz.push_back(u'\0');
                    msz.push_back(u'\0');
                    reg_set(reg_r, reg_key, val_name, 7 /* REG_MULTI_SZ */, msz.data(), (DWORD)(msz.size() * 2));
                    return (UINT)ERROR_SUCCESS;
                });
            }
        }
        if (local_app || sxs.empty()) continue;
        auto nit = asm_names.find(c->first);
        const std::map<ustr, ustr> &id_map = nit == asm_names.end() ? empty_names : nit->second;
        auto fit = files_by_comp.find(c->first);
        const std::vector<const File *> &comp_files = fit == files_by_comp.end() ? empty_files : fit->second;
        if (attrs == 0) { net_assembly(p, c->first, mkey, remove, id_map, comp_files); continue; }
        auto get_id = [&](const char16_t *k) -> ustr { auto it = id_map.find(k); return it == id_map.end() ? ustr() : it->second; };
        ustr id_name = get_id(u"name"), id_ver = get_id(u"version"), id_pkt = get_id(u"publickeytoken"),
             id_arch = get_id(u"processorarchitecture"), id_lang = get_id(u"language");
        if (id_name.empty() || id_ver.empty()) { p->log("Assembly of component %s has no name or version: not published", u8(c->first).c_str()); continue; }
        if (!asm_value_ok(id_name, false) || !asm_value_ok(id_ver, false) || !asm_value_ok(id_pkt, false) ||
            !asm_value_ok(id_arch, false) || !asm_value_ok(id_lang, true)) {
            p->log("Assembly of component %s: its identity (%s) has characters a WinSxS name cannot have: not %s", u8(c->first).c_str(),
                   u8(id_name).c_str(), remove ? "unpublished" : "published");
            continue;
        }
        ustr lang = id_lang.empty() || id_lang == u"*" || lower_ascii(id_lang) == u"neutral" ? ustr(u"none") : id_lang;
        ustr stem = lower_ascii(id_arch.empty() ? ustr(u"x86") : id_arch) + u"_" + lower_ascii(id_name) + u"_" +
                    lower_ascii(id_pkt.empty() ? ustr(u"none") : id_pkt) + u"_" + id_ver + u"_" + lower_ascii(lang) + u"_";
        /* the component's own directory, when the package names it as WinSxS does */
        ustr cdir = p->target_path(c->second.dir), key;
        {
            ustr d = cdir;
            while (ends_with_bs(d)) d.pop_back();
            size_t bs = d.rfind(u'\\');
            ustr leaf = bs == ustr::npos ? d : d.substr(bs + 1);
            if (leaf.size() > stem.size() && lower_ascii(leaf.substr(0, stem.size())) == stem && lower_ascii(with_bs(d.substr(0, bs == ustr::npos ? 0 : bs))) == lower_ascii(sxs)) key = leaf;
        }
        bool in_place = !key.empty();
        if (!in_place) {
            uint64_t h = TT_FNV1A_64_LEGACY_OFFSET; /* persisted WinSxS assembly dir/manifest name; keep legacy offset */
            for (char16_t ch : stem) { h ^= ch; h *= TT_FNV1A_64_PRIME; }
            char hex[20]; snprintf(hex, sizeof hex, "%016llx", (unsigned long long)h);
            key = stem + S(hex);
        }
        ustr adir = sxs + key + u"\\", manifest = sxs + u"Manifests\\" + key + u".manifest";
        if (!under_drive_c(adir) || !under_drive_c(manifest, true)) {
            p->log("Assembly %s: WinSxS target is outside C:\\: not %s", u8(key).c_str(), remove ? "unpublished" : "published");
            continue;
        }
        std::vector<std::pair<ustr, ustr>> copies;   /* installed file -> its place in the assembly directory */
        ustr msrc;
        bool bad_copy = false;
        for (const File *fp : comp_files) {
            if (fp->key == mkey) msrc = fp->target;
            if (!in_place) {
                if (!safe_component(fp->name) || !under_drive_c(adir + fp->name, true)) { bad_copy = true; break; }
                copies.emplace_back(fp->target, adir + fp->name);
            }
        }
        if (bad_copy) { p->log("Assembly %s: file target outside C:\\", u8(key).c_str()); continue; }
        if (remove) {
            schedule(p, [p, sxs, manifest, copies, adir]() {
                if (!under_drive_c(sxs) || !under_drive_c(adir) || !under_drive_c(manifest, true)) return (UINT)E_FUNCTION_FAILED;
                delete_file(p, manifest);
                for (auto &cp : copies) if (under_drive_c(cp.second, true)) delete_file(p, cp.second);
                if (!copies.empty()) { std::string u = unix_path(adir); if (!u.empty()) rmdir(u.c_str()); }
                return (UINT)ERROR_SUCCESS;
            });
            continue;
        }
        if (msrc.empty() || !under_drive_c(msrc)) { p->log("Assembly %s: no valid manifest file (%s): not published", u8(key).c_str(), u8(mkey).c_str()); continue; }
        schedule(p, [p, sxs, adir, manifest, copies, msrc, key]() {
            if (!under_drive_c(sxs) || !under_drive_c(sxs + u"Manifests\\") || !under_drive_c(adir) || !under_drive_c(manifest, true) || !under_drive_c(msrc)) {
                p->log("Assembly %s: WinSxS target is outside C:\\", u8(key).c_str());
                return (UINT)E_FUNCTION_FAILED;
            }
            auto copy = tt_copy_file_over;
            auto move = MSI_K32("MoveFileExW", BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD));
            if (!make_dirs(sxs + u"Manifests\\")) { p->log("Assembly %s: cannot create Manifests dir", u8(key).c_str()); return (UINT)E_FUNCTION_FAILED; }
            if (!file_exists(msrc)) return (UINT)ERROR_SUCCESS;   /* InstallFiles kept what is there (same version): published before */
            if (!prepare_overwrite_msi(manifest) || !copy(wc(msrc), wc(manifest), FALSE)) { p->log("Assembly %s: cannot write its manifest %s", u8(key).c_str(), u8(manifest).c_str()); return (UINT)E_FUNCTION_FAILED; }
            /* a global assembly's files live in WinSxS only: they leave the component's directory */
            if (!copies.empty() && !make_dirs(adir)) { p->log("Assembly %s: cannot create %s", u8(key).c_str(), u8(adir).c_str()); return (UINT)E_FUNCTION_FAILED; }
            for (auto &cp : copies) {
                if (!under_drive_c(cp.first) || !under_drive_c(cp.second, true)) { p->log("Assembly %s: file path outside C:\\", u8(key).c_str()); return (UINT)E_FUNCTION_FAILED; }
                if (file_exists(cp.first)) {
                    if (!same_host_entry(cp.first, cp.second) && !prepare_overwrite_msi(cp.second)) {
                        p->log("Assembly %s: cannot prepare %s", u8(key).c_str(), u8(cp.second).c_str());
                        return (UINT)E_FUNCTION_FAILED;
                    }
                    if (!move(wc(cp.first), wc(cp.second), 1 /* MOVEFILE_REPLACE_EXISTING */)) {
                        p->log("Assembly %s: cannot move %s", u8(key).c_str(), u8(cp.first).c_str());
                        return (UINT)E_FUNCTION_FAILED;
                    }
                }
            }
            p->log("Assembly %s published", u8(key).c_str());
            return (UINT)ERROR_SUCCESS;
        });
    }
    return ERROR_SUCCESS;
}

static UINT act_create_folders(Package *p, bool remove)
{
    if (!has_table(p, "CreateFolder")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Directory_`, `Component_` FROM `CreateFolder`", rows);
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(2));
        if (c == p->comps.end()) continue;
        ustr d = p->target_path(r->str(1));
        if (d.empty() || !under_drive_c(d)) continue;
        if (!remove && c->second.action == IS_LOCAL) schedule(p, [p, d]() { make_dirs(d); rb_dir_wanted(&p->rb, d); return (UINT)ERROR_SUCCESS; });
        if (remove && really_remove(p, c->second)) schedule(p, [p, d]() { remove_empty_dirs(p, d); return (UINT)ERROR_SUCCESS; });
    }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ services
 * InstallServices: a ServiceInstall row of a component being installed creates the service (or
 * reconfigures one that exists) with the component's key file as its program; an ErrorControl with
 * msidbServiceInstallErrorControlVital (0x8000) makes a failure fail the install. StartServices,
 * StopServices and DeleteServices act on the ServiceControl rows whose Event bits name the component's
 * install (start 0x1, stop 0x2, delete 0x8) or removal (0x10, 0x20, 0x80); Wait waits for the state
 * (30 s at most, as Windows Installer). All of them go through Titania's SCM (src/services.cpp). */
namespace {
enum : DWORD { SVC_CONFIG_DESCRIPTION = 1, ERROR_SERVICE_EXISTS_ = 1073, ERROR_SERVICE_NOT_ACTIVE_ = 1062, ERROR_SERVICE_ALREADY_RUNNING_ = 1056 };
struct ServiceStatus_ { DWORD type, state, accepted, exit, svc_exit, checkpoint, wait_hint; };
HANDLE scm_open() { return MSI_ADV("OpenSCManagerW", HANDLE (WINAPI *)(const WCHAR *, const WCHAR *, DWORD))(nullptr, nullptr, 0xF003F /* SC_MANAGER_ALL_ACCESS */); }
void svc_close(HANDLE h) { if (h) MSI_ADV("CloseServiceHandle", BOOL (WINAPI *)(HANDLE))(h); }
DWORD last_error() { return MSI_API("kernel32", "GetLastError", DWORD (WINAPI *)(void))(); }
/* "[~]"-separated (or one) names -> REG_MULTI_SZ-style list */
ustr multi_sz(const ustr &v)
{
    ustr r;
    size_t i = 0;
    while (i <= v.size()) {
        size_t e = v.find(u"[~]", i);
        ustr part = v.substr(i, e == ustr::npos ? ustr::npos : e - i);
        if (!part.empty()) { r += part; r += u'\0'; }
        if (e == ustr::npos) break;
        i = e + 3;
    }
    r += u'\0';
    return r;
}
UINT control_service(Package *p, const ustr &name, int what, const ustr &args, bool wait);

/* a service's configuration, saved before the installation changes or deletes it: rollback puts it back (bug,
 * review 182 F1: only services the installation created were undone; one it stopped, deleted or reconfigured, as
 * the old product's in a failed major upgrade, stayed so) */
struct SvcConfig {
    DWORD type = 0, start = 0, errctl = 0; ustr cmd, group, deps, user, display, desc;
    /* ChangeServiceConfig2 levels 2-7 and the DACL (review 189 M1: a deleted service came back without them) */
    bool have[8] = {}; DWORD dw[8] = {};   /* 3 delayed auto-start, 4 failure-actions flag, 5 SID type, 7 preshutdown */
    DWORD reset = 0; ustr reboot, command; std::vector<DWORD> actions;   /* 2: failure actions (type, delay pairs) */
    ustr privs;                                                          /* 6: required privileges, REG_MULTI_SZ */
    std::vector<uint64_t> sd;                                            /* DACL_SECURITY_INFORMATION, self-relative */
};
static ustr wstr(const WCHAR *s) { return s ? ustr((const char16_t *)s) : ustr(); }
static bool svc_config(HANDLE svc, const ustr &name, SvcConfig &c)
{
    struct Q { DWORD type, start, errctl; WCHAR *cmd, *group; DWORD tag; WCHAR *deps, *user, *display; };
    typedef BOOL (WINAPI *q_t)(HANDLE, void *, DWORD, DWORD *);
    DWORD need = 0;
    MSI_ADV("QueryServiceConfigW", q_t)(svc, nullptr, 0, &need);
    auto err_of = [](BOOL ok) -> DWORD { return ok ? 0 : tt_get_last_error(); };   /* (ERROR_INSUFFICIENT_BUFFER: longer by now) */
    std::vector<uint64_t> b;
    if (!need || tt_sized_read(need, ERROR_INSUFFICIENT_BUFFER, [&](DWORD &n) { b.assign(n / 8 + 1, 0); return err_of(MSI_ADV("QueryServiceConfigW", q_t)(svc, b.data(), (DWORD)b.size() * 8, &n)); })) return false;
    const Q *q = (const Q *)b.data();
    c.type = q->type; c.start = q->start; c.errctl = q->errctl;
    c.cmd = wstr(q->cmd); c.group = wstr(q->group); c.user = wstr(q->user); c.display = wstr(q->display);
    /* the command line as it is stored: QueryServiceConfig gives the expanded one, and the undo would write that (SVQ-3) */
    const ustr key = u"SYSTEM\\CurrentControlSet\\Services\\" + name;
    std::vector<WCHAR> raw;
    DWORD cb = 0;
    auto stored = [&](void *to, DWORD &n) {
        tt_reg_system installer_;
        return (DWORD)MSI_API("advapi32", "RegGetValueW", LONG (WINAPI *)(HKEY_, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *))(
            reg_root(2), wc(key), wc(u"ImagePath"), 0x10000006 /* RRF_NOEXPAND, REG_SZ, REG_EXPAND_SZ */, nullptr, to, &n);
    };
    if (!stored(nullptr, cb) && !tt_sized_read(cb, ERROR_MORE_DATA, [&](DWORD &n) { raw.assign(n / 2 + 1, 0); return stored(raw.data(), n); })) c.cmd = wstr(raw.data());
    c.deps.clear();
    for (const WCHAR *d = q->deps; d && *d; d += wstr(d).size() + 1) { c.deps += wstr(d); c.deps += u'\0'; }   /* REG_MULTI_SZ */
    c.deps += u'\0';
    std::vector<uint64_t> d;
    auto q2 = [&](DWORD level) {
        typedef BOOL (WINAPI *q2_t)(HANDLE, DWORD, void *, DWORD, DWORD *);
        DWORD n = 0;
        MSI_ADV("QueryServiceConfig2W", q2_t)(svc, level, nullptr, 0, &n);
        d.assign(1, 0);
        return n && !tt_sized_read(n, ERROR_INSUFFICIENT_BUFFER, [&](DWORD &len) { d.assign(len / 8 + 1, 0); return err_of(MSI_ADV("QueryServiceConfig2W", q2_t)(svc, level, d.data(), (DWORD)d.size() * 8, &len)); });
    };
    if (q2(SVC_CONFIG_DESCRIPTION)) c.desc = wstr(*(WCHAR **)d.data());
    for (DWORD l : { 3u, 4u, 5u, 7u }) if ((c.have[l] = q2(l))) c.dw[l] = *(DWORD *)d.data();
    if ((c.have[2] = q2(2))) {
        struct FA { DWORD reset; WCHAR *reboot, *command; DWORD n; const DWORD *actions; } const *f = (const FA *)d.data();
        c.reset = f->reset; c.reboot = wstr(f->reboot); c.command = wstr(f->command);
        c.actions.assign(f->actions, f->actions ? f->actions + 2 * f->n : f->actions);
    }
    if ((c.have[6] = q2(6))) {
        c.privs.clear();
        for (const WCHAR *r = *(WCHAR **)d.data(); r && *r; r += wstr(r).size() + 1) { c.privs += wstr(r); c.privs += u'\0'; }
        c.privs += u'\0';
    }
    typedef BOOL (WINAPI *qs_t)(HANDLE, DWORD, void *, DWORD, DWORD *);
    need = 0;
    MSI_ADV("QueryServiceObjectSecurity", qs_t)(svc, 4 /* DACL_SECURITY_INFORMATION */, nullptr, 0, &need);
    c.sd.clear();
    if (need && tt_sized_read(need, ERROR_INSUFFICIENT_BUFFER, [&](DWORD &n) { c.sd.assign(n / 8 + 1, 0); return err_of(MSI_ADV("QueryServiceObjectSecurity", qs_t)(svc, 4, c.sd.data(), (DWORD)c.sd.size() * 8, &n)); })) c.sd.clear();
    return true;
}
/* the levels 2-7 and the DACL as saved (after the service is created or reconfigured) */
static void svc_set_config2(HANDLE svc, const SvcConfig &c)
{
    typedef BOOL (WINAPI *c2_t)(HANDLE, DWORD, void *);
    for (DWORD l : { 3u, 4u, 5u, 7u }) if (c.have[l]) { DWORD v = c.dw[l]; MSI_ADV("ChangeServiceConfig2W", c2_t)(svc, l, &v); }
    if (c.have[2]) {
        static const DWORD none[2] = {};
        struct FA { DWORD reset; const WCHAR *reboot, *command; DWORD n; const DWORD *actions; } f = {
            c.reset, wc(c.reboot), wc(c.command), (DWORD)(c.actions.size() / 2), c.actions.empty() ? none : c.actions.data() };   /* none: clears them */
        MSI_ADV("ChangeServiceConfig2W", c2_t)(svc, 2, &f);
    }
    if (c.have[6]) { const WCHAR *r = wc(c.privs); MSI_ADV("ChangeServiceConfig2W", c2_t)(svc, 6, &r); }
    if (!c.sd.empty()) MSI_ADV("SetServiceObjectSecurity", BOOL (WINAPI *)(HANDLE, DWORD, const void *))(svc, 4, c.sd.data());
}
static void svc_set_desc(HANDLE svc, const ustr &desc)
{
    const WCHAR *dp = wc(desc);
    MSI_ADV("ChangeServiceConfig2W", BOOL (WINAPI *)(HANDLE, DWORD, void *))(svc, SVC_CONFIG_DESCRIPTION, &dp);
}
static HANDLE svc_open(HANDLE scm, const ustr &name) { return MSI_ADV("OpenServiceW", HANDLE (WINAPI *)(HANDLE, const WCHAR *, DWORD))(scm, wc(name), 0xF01FF); }
/* undo: the service as it was configured (recreated when it is gone) */
static void rb_service_config(const ustr &name, const SvcConfig &c)
{
    rb_note_svc_config(name, c.type, c.start, c.errctl, c.cmd, c.group, c.deps, c.user, c.display, c.desc,
                       c.dw, c.have, c.reset, c.reboot, c.command, c.actions, c.privs, c.sd);
    rb_push([name, c]() {
        HANDLE scm = scm_open();
        if (!scm) return;
        const WCHAR *g = wc(c.group), *u = c.user.empty() ? nullptr : wc(c.user), *dn = c.display.empty() ? nullptr : wc(c.display);
        HANDLE svc = svc_open(scm, name);
        BOOL ok;
        if (svc) ok = MSI_ADV("ChangeServiceConfigW", BOOL (WINAPI *)(HANDLE, DWORD, DWORD, DWORD, const WCHAR *, const WCHAR *, DWORD *, const WCHAR *, const WCHAR *, const WCHAR *,
                                          const WCHAR *))(svc, c.type, c.start, c.errctl, wc(c.cmd), g, nullptr, wc(c.deps), u, nullptr, dn);
        else ok = (svc = MSI_ADV("CreateServiceW", HANDLE (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD, DWORD, const WCHAR *, const WCHAR *, DWORD *,
                                               const WCHAR *, const WCHAR *, const WCHAR *))(scm, wc(name), dn, 0xF01FF, c.type, c.start,
                                                                                                                c.errctl, wc(c.cmd), g, nullptr, wc(c.deps), u, nullptr)) != nullptr;
        if (ok) { svc_set_desc(svc, c.desc); svc_set_config2(svc, c); }
        else rb_log("service %s could not be restored (error %u)", u8(name).c_str(), (unsigned)last_error());
        svc_close(svc);
        svc_close(scm);
    });
}
/* undo: started again (it ran before the installation stopped it) or stopped (the installation started it) */
static void rb_service_state(const ustr &name, bool start)
{
    rb_note_svc_state(name, start);
    rb_push([name, start]() {
        HANDLE scm = scm_open();
        HANDLE svc = scm ? svc_open(scm, name) : nullptr;
        if (svc) {
            ServiceStatus_ st = {};
            BOOL ok = start ? MSI_ADV("StartServiceW", BOOL (WINAPI *)(HANDLE, DWORD, const WCHAR **))(svc, 0, nullptr)
                            : MSI_ADV("ControlService", BOOL (WINAPI *)(HANDLE, DWORD, ServiceStatus_ *))(svc, 1 /* SERVICE_CONTROL_STOP */, &st);
            DWORD e = ok ? 0 : last_error();
            if (start && !e) {   /* running before the next undo step (the files it needs are back already) */
                for (int i = 0; i < 100 && MSI_ADV("QueryServiceStatus", BOOL (WINAPI *)(HANDLE, ServiceStatus_ *))(svc, &st) && st.state == 2; i++)
                    MSI_API("kernel32", "Sleep", void (WINAPI *)(DWORD))(100);
            } else if (!start && !e) {
                for (int i = 0; i < 100 && MSI_ADV("QueryServiceStatus", BOOL (WINAPI *)(HANDLE, ServiceStatus_ *))(svc, &st) && st.state != 1; i++)
                    MSI_API("kernel32", "Sleep", void (WINAPI *)(DWORD))(100);
            }
            if (e && e != ERROR_SERVICE_ALREADY_RUNNING_ && e != ERROR_SERVICE_NOT_ACTIVE_)
                rb_log("service %s could not be %s (error %u)", u8(name).c_str(), start ? "started again" : "stopped", (unsigned)e);
        }
        svc_close(svc);
        svc_close(scm);
    });
}
static DWORD svc_state_of(HANDLE svc)
{
    ServiceStatus_ st = {};
    return MSI_ADV("QueryServiceStatus", BOOL (WINAPI *)(HANDLE, ServiceStatus_ *))(svc, &st) ? st.state : 0;
}

UINT install_service(Package *p, const ustr &name, const ustr &display, DWORD type, DWORD start, DWORD errctl, const ustr &group, const ustr &deps,
                     const ustr &user, const ustr &password, const ustr &cmd, const ustr &desc)
{
    bool vital = errctl & 0x8000;
    errctl &= ~0x8000u;
    HANDLE scm = scm_open();
    if (!scm) return vital ? fail(p, u"Service " + name + u" could not be installed: the service control manager is not available") : (UINT)ERROR_SUCCESS;
    typedef HANDLE (WINAPI *create_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD, DWORD, const WCHAR *, const WCHAR *, DWORD *, const WCHAR *,
                                      const WCHAR *, const WCHAR *);
    typedef BOOL (WINAPI *change_t)(HANDLE, DWORD, DWORD, DWORD, const WCHAR *, const WCHAR *, DWORD *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    const WCHAR *g = group.empty() ? nullptr : wc(group), *d = deps.empty() ? nullptr : wc(deps), *u = user.empty() ? nullptr : wc(user),
                *pw = password.empty() ? nullptr : wc(password), *dn = display.empty() ? nullptr : wc(display);
    HANDLE svc = MSI_ADV("CreateServiceW", create_t)(scm, wc(name), dn, 0xF01FF /* SERVICE_ALL_ACCESS */, type, start, errctl, wc(cmd), g, nullptr, d, u, pw);
    DWORD err = svc ? 0 : last_error();
    if (svc) {   /* a failed install deletes it again */
        rb_note_svc_new(name);
        rb_push([name]() { control_service(nullptr, name, 2, ustr(), true); control_service(nullptr, name, 8, ustr(), false); });
    }
    if (!svc && err == ERROR_SERVICE_EXISTS_) {
        svc = svc_open(scm, name);
        SvcConfig old;
        if (svc && svc_config(svc, name, old)) rb_service_config(name, old);
        if (svc && !MSI_ADV("ChangeServiceConfigW", change_t)(svc, type, start, errctl, wc(cmd), g, nullptr, d, u, pw, dn)) err = last_error();
        else err = svc ? 0 : last_error();
    }
    if (svc && !err && !desc.empty()) svc_set_desc(svc, desc);
    svc_close(svc);
    svc_close(scm);
    p->log("InstallServices: %s (%s) %s", u8(name).c_str(), u8(cmd).c_str(), err ? ("failed, error " + std::to_string(err)).c_str() : "installed");
    if (err && vital) return fail(p, u"Service " + name + u" could not be installed.");
    return ERROR_SUCCESS;
}
/* what: 1 start, 2 stop, 8 delete */
UINT control_service(Package *p, const ustr &name, int what, const ustr &args, bool wait)
{
    HANDLE scm = scm_open();
    if (!scm) return ERROR_SUCCESS;
    HANDLE svc = MSI_ADV("OpenServiceW", HANDLE (WINAPI *)(HANDLE, const WCHAR *, DWORD))(scm, wc(name), 0xF01FF);
    UINT r = ERROR_SUCCESS;
    if (!svc) {
        if (what == 1 && p) r = fail(p, u"Service " + name + u" could not be started: it is not installed.");
        svc_close(scm);
        return r;
    }
    typedef BOOL (WINAPI *query_t)(HANDLE, ServiceStatus_ *);
    auto wait_for = [&](DWORD state) {
        for (int i = 0; wait && i < 300; i++) {
            ServiceStatus_ st = {};
            if (!MSI_ADV("QueryServiceStatus", query_t)(svc, &st) || st.state == state || st.state == 1 /* stopped */) return st.state == state;
            MSI_API("kernel32", "Sleep", void (WINAPI *)(DWORD))(100);
        }
        return !wait;
    };
    if (what == 1) {
        /* Arguments: "[~]"-separated, passed to ServiceMain after the name */
        std::vector<ustr> parts;
        std::vector<const WCHAR *> argv;
        if (!args.empty()) {
            ustr m = multi_sz(args);
            for (size_t i = 0; i < m.size() && m[i]; i += parts.back().size() + 1) parts.push_back(ustr(m.c_str() + i));
            for (auto &a : parts) argv.push_back(wc(a));
        }
        ServiceStatus_ cur = {};
        MSI_ADV("QueryServiceStatus", BOOL (WINAPI *)(HANDLE, ServiceStatus_ *))(svc, &cur);
        if (cur.type && !(cur.type & 0x30)) {
            /* a kernel or file system driver: Titania's SCM runs none (StartService fails), and the package installs
             * as before these actions existed (review 133 F2: anti-cheat and device vendors' packages) */
            p->log("StartServices: %s is a driver, not started", u8(name).c_str());
            svc_close(svc);
            svc_close(scm);
            return ERROR_SUCCESS;
        }
        BOOL ok = MSI_ADV("StartServiceW", BOOL (WINAPI *)(HANDLE, DWORD, const WCHAR **))(svc, (DWORD)argv.size(), argv.empty() ? nullptr : argv.data());
        DWORD err = ok ? 0 : last_error();
        if (ok && cur.state == 1 /* stopped */) rb_service_state(name, false);
        if (err && err != ERROR_SERVICE_ALREADY_RUNNING_) r = fail(p, u"Service " + name + u" could not be started.");
        else if (!wait_for(4 /* running */)) r = fail(p, u"Service " + name + u" did not start.");
        p->log("StartServices: %s %s", u8(name).c_str(), r ? "failed" : "running");
    } else if (what == 2) {
        ServiceStatus_ st = {};
        DWORD was = svc_state_of(svc);
        if (MSI_ADV("ControlService", BOOL (WINAPI *)(HANDLE, DWORD, ServiceStatus_ *))(svc, 1 /* SERVICE_CONTROL_STOP */, &st)) {
            if (was == 4 /* running */) rb_service_state(name, true);
            wait_for(1);
        }
        if (p) p->log("StopServices: %s", u8(name).c_str());
        else rb_log("StopServices: %s", u8(name).c_str());
    } else {
        /* the service's key goes with it (Parameters, Environment...: review 189 M1); the undo of this tree runs
         * after the service's, over the key the recreated service has */
        bool saved;
        {
            tt_reg_system installer_;   /* Windows' installer runs as LocalSystem: it reads what programs may not */
            saved = rb_reg_tree(reg_root(2), u"SYSTEM\\CurrentControlSet\\Services\\" + name, 0);
        }
        if (!saved) {
            if (p) { p->log("DeleteServices: %s: its key cannot be read", u8(name).c_str()); r = fail(p, u"Service " + name + u" could not be deleted."); }
            svc_close(svc);
            svc_close(scm);
            return r;
        }
        SvcConfig old;
        if (svc_config(svc, name, old)) rb_service_config(name, old);
        MSI_ADV("DeleteService", BOOL (WINAPI *)(HANDLE))(svc);
        if (p) p->log("DeleteServices: %s", u8(name).c_str());
        else rb_log("DeleteServices: %s", u8(name).c_str());
    }
    svc_close(svc);
    svc_close(scm);
    return r;
}
}
static UINT act_install_services(Package *p)
{
    if (!has_table(p, "ServiceInstall")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Name`, `DisplayName`, `ServiceType`, `StartType`, `ErrorControl`, `LoadOrderGroup`, `Dependencies`, `StartName`, `Password`, "
             "`Arguments`, `Component_`, `Description` FROM `ServiceInstall`", rows);
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(11));
        if (c == p->comps.end() || c->second.action != IS_LOCAL) continue;
        auto fi = p->file_index.find(c->second.keypath);
        if (fi == p->file_index.end()) { p->log("InstallServices: %s: the component's key path is not a file", u8(r->str(1)).c_str()); continue; }
        ustr cmd = u"\"" + p->files[fi->second].target + u"\"";
        ustr args = p->format(r->str(10));
        if (!args.empty()) cmd += u" " + args;
        ustr name = p->format(r->str(1)), display = p->format(r->str(2)), group = p->format(r->str(6)), deps = r->null(7) ? ustr() : multi_sz(p->format(r->str(7))),
             user = p->format(r->str(8)), password = p->format(r->str(9)), desc = p->format(r->str(12));
        DWORD type = (DWORD)r->integer(3), start = (DWORD)r->integer(4), errctl = (DWORD)r->integer(5);
        schedule(p, [=]() { return install_service(p, name, display, type, start, errctl, group, deps, user, password, cmd, desc); });
    }
    return ERROR_SUCCESS;
}
/* what: 1 start, 2 stop, 8 delete (the install bit; the removal bit is what << 4) */
static UINT act_service_control(Package *p, int what)
{
    if (!has_table(p, "ServiceControl")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Name`, `Event`, `Arguments`, `Wait`, `Component_` FROM `ServiceControl`", rows);
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(5));
        if (c == p->comps.end()) continue;
        int ev = r->integer(2);
        bool installing = c->second.action == IS_LOCAL, removing = c->second.action == IS_ABSENT;
        if (!((installing && (ev & what)) || (removing && (ev & (what << 4))))) continue;
        ustr name = p->format(r->str(1)), args = r->null(3) ? ustr() : p->format(r->str(3));
        bool wait = r->null(4) || r->integer(4) == 1;
        schedule(p, [=]() { return control_service(p, name, what, args, wait); });
    }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ registry */

bool package_64bit(Package *p)
{
    ustr tmpl = p->db && p->db->suminfo ? p->db->suminfo->str(7) : ustr();
    return tmpl.compare(0, 3, u"x64") == 0 || tmpl.compare(0, 7, u"Intel64") == 0 || tmpl.compare(0, 5, u"Arm64") == 0 || tmpl.compare(0, 5, u"AMD64") == 0;
}
/* the registry view a component's keys go to: the 64-bit one for msidbComponentAttributes64bit, else
 * the 32-bit one (as Windows Installer: a 32-bit package's keys land in WOW6432Node) */
static DWORD comp_view(const Comp &c) { return c.attrs & 0x100 ? REG_VIEW64 : REG_VIEW32; }
/* Registry.Root -1: HKCU for per-user installs, HKLM for per-machine ones */
static HKEY_ registry_root(Package *p, int root)
{
    if (root == -1) return reg_root(p->per_machine() ? 2 : 1);
    return reg_root(root);
}
/* a formatted Registry.Value -> type and data */
static void registry_value(const ustr &v, DWORD &type, std::vector<uint8_t> &data)
{
    data.clear();
    auto put_sz = [&](const ustr &s) { const uint8_t *b = (const uint8_t *)s.c_str(); data.assign(b, b + (s.size() + 1) * 2); };
    if (v.size() >= 2 && v[0] == u'#' && v[1] == u'#') { type = 1; put_sz(v.substr(1)); return; }
    if (v.size() >= 2 && v[0] == u'#' && (v[1] == u'x' || v[1] == u'X')) {
        type = 3;
        ustr h = v.substr(2);
        if (h.size() % 2) h = u"0" + h;
        for (size_t i = 0; i + 1 < h.size(); i += 2) {
            auto hv = [](char16_t c) { return c >= u'0' && c <= u'9' ? c - u'0' : c >= u'a' && c <= u'f' ? c - u'a' + 10 : c >= u'A' && c <= u'F' ? c - u'A' + 10 : 0; };
            data.push_back((uint8_t)(hv(h[i]) << 4 | hv(h[i + 1])));
        }
        return;
    }
    if (v.size() >= 2 && v[0] == u'#' && v[1] == u'%') { type = 2; put_sz(v.substr(2)); return; }
    if (!v.empty() && v[0] == u'#') {
        type = 4;
        int n = 0;
        ustr num = v.substr(1);
        if (!num.empty() && num[0] == u'+') num = num.substr(1);
        stoi_strict(num, n);
        data.resize(4);
        memcpy(data.data(), &n, 4);
        return;
    }
    if (v.find(u'\0') != ustr::npos) {
        /* [~]: REG_MULTI_SZ; leading/trailing separators only mark append/prepend */
        type = 7;
        size_t off = v.find_first_not_of(u'\0');
        ustr s = (off == ustr::npos) ? ustr() : v.substr(off);
        while (!s.empty() && s.back() == u'\0') s.pop_back();
        s += u'\0'; s += u'\0';
        const uint8_t *b = (const uint8_t *)s.c_str();
        data.assign(b, b + s.size() * 2);
        return;
    }
    type = 1;
    put_sz(v);
}

/* Windows: error 1406, which ends a quiet install with 1603 (e.g. a per-user package's HKLM row, unelevated) */
static UINT registry_error(Package *p, const ustr &key, const ustr &name)
{
    p->log("Registry: writing %s\\%s failed", u8(key).c_str(), u8(name).c_str());
    return fail(p, u"Error 1406. Could not write value " + name + u" to key " + key + u". Verify that you have sufficient access to that key, or contact your support personnel.");
}
/* *err: why the value cannot be read (0 when it is not there): what is written back must hold the old entries */
static std::vector<ustr> reg_read_multi_sz(HKEY_ root, const ustr &key, const ustr &name, DWORD view, LONG *err)
{
    SysWrite sys_;
    std::vector<ustr> out;
    HKEY_ h = nullptr;
    typedef LONG (WINAPI *open_t)(HKEY_, const WCHAR *, DWORD, DWORD, HKEY_ *);
    typedef LONG (WINAPI *close_t)(HKEY_);
    LONG e = MSI_API("advapi32", "RegOpenKeyExW", open_t)(root, wc(key), 0, 0x20019 | view, &h);
    DWORD type = 0;
    std::vector<uint8_t> d;
    if (!e) { e = tt_reg_nt_query_value(h, name.c_str(), &type, &d, nullptr); MSI_API("advapi32", "RegCloseKey", close_t)(h); }
    if (err) *err = tt_reg_gone(e) ? 0 : e;
    if (e || type != 7 /* REG_MULTI_SZ */) return out;
    ustr w(d.size() / 2, 0);
    memcpy(w.data(), d.data(), w.size() * 2);
    for (size_t i = 0; i < w.size() && w[i];) {
        size_t j = std::min(w.find(u'\0', i), w.size());
        out.push_back(w.substr(i, j - i));
        i = j + 1;
    }
    return out;
}

static bool skip_row(Package *p, const char *table, const ustr &row, int root, const ustr &key, const char *why)
{
    p->log("%s row %s, root %d, key %s: skipped, %s", table, u8(row).c_str(), root, u8(key).c_str(), why);
    return true;
}
/* a NUL ([~]) ends a key's name (Win11 26100, q1440.msi.*.Software-Other-NUL-zz) */
static ustr row_key(Package *p, const ustr &raw) { ustr k = p->format(raw); return k.substr(0, k.find(u'\0')); }
/* a value's name with a NUL would be another value than the row means */
static bool cut_name(Package *p, const char *table, const ustr &row, int root, const ustr &key, const ustr &name)
{
    return name.find(u'\0') != ustr::npos && skip_row(p, table, row, root, key, "a NUL in its name");
}
/* the key of a row that deletes a tree; false: such a row deletes nothing. However it is spelled, a key that comes to nothing, to a
 * user's hive or to Software itself is refused (Win11 26100, q1440.msi.RemoveRegistry.NOPROP, .Software-NOPROP: error 1404, nothing is
 * deleted; bug: all of HKCU was). shortcut: the row is left out, the installation does not fail with 1603 as there (MK-4).
 * Not recorded: a property without a value elsewhere in it. That makes it another key, mostly one above or beside, and is refused too;
 * in a group, {\[X]}, it is meant to go */
static bool tree_key(Package *p, const char *table, const ustr &row, int root, const ustr &raw, ustr &key)
{
    auto gap = [](const ustr &s) { return s.front() == u'\\' || s.back() == u'\\' || s.find(u"\\\\") != ustr::npos; };
    Formatter f{ p, nullptr, true, true };
    key = f.run(raw.substr(0, raw.find_last_not_of(u'\\') + 1));
    key = key.substr(0, key.find(u'\0'));
    ustr below = key.substr(0, key.find_last_not_of(u'\\') + 1);
    auto down = [&](size_t from) { from = below.find_first_not_of(u'\\', from); below = from == ustr::npos ? ustr() : below.substr(from); };
    down(0);
    if (root == 3 /* HKEY_USERS */) down(below.find(u'\\'));
    if (below.empty() || (root && ieq(below, u"Software")) || f.blank_keys || (f.dropped && gap(key)))
        return !skip_row(p, table, row, root, key, "it does not name a tree that may be deleted");
    key.resize(key.find_last_not_of(u'\\') + 1);
    return true;
}

static UINT act_write_registry(Package *p)
{
    if (!has_table(p, "Registry")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Root`, `Key`, `Name`, `Value`, `Component_`, `Registry` FROM `Registry`", rows);
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(5));
        if (c == p->comps.end() || (c->second.action != IS_LOCAL && c->second.action != IS_SOURCE)) continue;
        HKEY_ root = registry_root(p, r->integer(1));
        DWORD view = comp_view(c->second);
        ustr key = row_key(p, r->str(2)), name = p->format(r->str(3));
        if (cut_name(p, "Registry", r->str(6), r->integer(1), key, name)) continue;
        bool has_value = !r->null(4);
        ustr value = p->format(r->str(4));
        if (!has_value && (name == u"+" || name == u"-" || name == u"*" || name.empty())) {
            if (name == u"-") continue;
            schedule(p, [p, root, key, view]() { return reg_set(root, key, ustr(), 0, nullptr, (DWORD)-1, view) ? (UINT)ERROR_SUCCESS : registry_error(p, key, ustr()); });
            continue;
        }
        /* REG_MULTI_SZ with [~] prepend/append/merge semantics */
        if (value.find(u'\0') != ustr::npos && (value.empty() || value[0] != u'#')) {
            bool lead = value.front() == u'\0';
            bool trail = value.back() == u'\0';
            std::vector<ustr> items;
            for (size_t i = 0; i < value.size();) {
                while (i < value.size() && value[i] == u'\0') i++;
                size_t j = i;
                while (j < value.size() && value[j] != u'\0') j++;
                if (j > i) items.push_back(value.substr(i, j - i));
                i = j;
            }
            p->log("Registry (MULTI_SZ): %s\\%s", u8(key).c_str(), u8(name).c_str());
            schedule(p, [p, root, key, name, view, lead, trail, items]() {
                std::vector<ustr> res;
                if (lead != trail) {
                    LONG unreadable;
                    std::vector<ustr> cur = reg_read_multi_sz(root, key, name, view, &unreadable);
                    if (unreadable) return registry_error(p, key, name);
                    if (lead) {
                        res = cur;
                        for (auto &it : items) {
                            bool dup = false;
                            for (auto &e : res) if (ieq(e, it)) { dup = true; break; }
                            if (!dup) res.push_back(it);
                        }
                    } else {
                        for (auto &it : items) {
                            bool dup = false;
                            for (auto &e : res) if (ieq(e, it)) { dup = true; break; }
                            if (!dup) res.push_back(it);
                        }
                        for (auto &e : cur) {
                            bool dup = false;
                            for (auto &r2 : res) if (ieq(r2, e)) { dup = true; break; }
                            if (!dup) res.push_back(e);
                        }
                    }
                } else {
                    res = items;
                }
                ustr buf;
                for (auto &it : res) { buf += it; buf.push_back(u'\0'); }
                buf.push_back(u'\0');
                return reg_set(root, key, name, 7, buf.c_str(), (DWORD)(buf.size() * 2), view)
                    ? (UINT)ERROR_SUCCESS : registry_error(p, key, name);
            });
            continue;
        }
        DWORD type; std::vector<uint8_t> data;
        registry_value(value, type, data);
        p->log("Registry: %s\\%s = %s", u8(key).c_str(), u8(name).c_str(), u8(value).c_str());
        schedule(p, [p, root, key, name, type, data, view]() { return reg_set(root, key, name, type, data.data(), (DWORD)data.size(), view) ? (UINT)ERROR_SUCCESS : registry_error(p, key, name); });
    }
    return ERROR_SUCCESS;
}

/* a key left empty goes, and so do its parents that become empty (never the first two levels,
 * such as Software\Vendor's parent) */
static void delete_key_if_empty(HKEY_ root, ustr key, DWORD view)
{
    for (int i = 0; i < 32 && std::count(key.begin(), key.end(), u'\\') >= 1; i++) {
        if (!reg_key_empty(root, key, view)) return;
        reg_delete_tree(root, key, view);
        size_t s = key.find_last_of(u'\\');
        if (s == ustr::npos) return;
        key = key.substr(0, s);
    }
}

static UINT act_remove_registry(Package *p)
{
    std::vector<Ptr<Record>> rows;
    if (has_table(p, "Registry")) {
        query(p, "SELECT `Root`, `Key`, `Name`, `Value`, `Component_`, `Registry` FROM `Registry`", rows);
        for (auto &r : rows) {
            auto c = p->comps.find(r->str(5));
            if (c == p->comps.end() || !really_remove(p, c->second)) continue;
            HKEY_ root = registry_root(p, r->integer(1));
            DWORD view = comp_view(c->second);
            ustr key = row_key(p, r->str(2)), name = p->format(r->str(3));
            if (r->null(4) && (name == u"-" || name == u"*")) { if (tree_key(p, "Registry", r->str(6), r->integer(1), r->str(2), key)) schedule(p, [root, key, view]() { reg_delete_tree(root, key, view); return (UINT)ERROR_SUCCESS; }); continue; }
            if ((r->null(4) && name == u"+") || cut_name(p, "Registry", r->str(6), r->integer(1), key, name)) continue;
            if (r->null(4) && name.empty()) { schedule(p, [root, key, view]() { delete_key_if_empty(root, key, view); return (UINT)ERROR_SUCCESS; }); continue; }
            ustr val = p->format(r->str(4));
            if (val.find(u'\0') != ustr::npos && (val.empty() || val[0] != u'#')) {
                bool lead = val.front() == u'\0', trail = val.back() == u'\0';
                if (lead != trail) {
                    std::vector<ustr> drop;
                    for (size_t i = 0; i < val.size();) {
                        while (i < val.size() && val[i] == u'\0') i++;
                        size_t j = i;
                        while (j < val.size() && val[j] != u'\0') j++;
                        if (j > i) drop.push_back(val.substr(i, j - i));
                        i = j;
                    }
                    schedule(p, [root, key, name, view, drop]() {
                        LONG unreadable;
                        std::vector<ustr> cur = reg_read_multi_sz(root, key, name, view, &unreadable), kept;
                        if (unreadable) return (UINT)ERROR_SUCCESS;
                        for (auto &e : cur) {
                            bool rem = false;
                            for (auto &d : drop) if (ieq(e, d)) { rem = true; break; }
                            if (!rem) kept.push_back(e);
                        }
                        if (kept.empty()) { reg_delete_value(root, key, name, view); delete_key_if_empty(root, key, view); }
                        else {
                            ustr buf;
                            for (auto &it : kept) { buf += it; buf.push_back(u'\0'); }
                            buf.push_back(u'\0');
                            reg_set(root, key, name, 7, buf.c_str(), (DWORD)(buf.size() * 2), view);
                        }
                        return (UINT)ERROR_SUCCESS;
                    });
                    continue;
                }
            }
            schedule(p, [root, key, name, view]() { reg_delete_value(root, key, name, view); delete_key_if_empty(root, key, view); return (UINT)ERROR_SUCCESS; });
        }
    }
    /* RemoveRegistry: deleted when the component is installed */
    if (has_table(p, "RemoveRegistry")) {
        query(p, "SELECT `Root`, `Key`, `Name`, `Component_`, `RemoveRegistry` FROM `RemoveRegistry`", rows);
        for (auto &r : rows) {
            auto c = p->comps.find(r->str(4));
            if (c == p->comps.end() || c->second.action != IS_LOCAL) continue;
            HKEY_ root = registry_root(p, r->integer(1));
            DWORD view = comp_view(c->second);
            ustr key = row_key(p, r->str(2)), name = p->format(r->str(3));
            if (name == u"-") { if (tree_key(p, "RemoveRegistry", r->str(5), r->integer(1), r->str(2), key)) schedule(p, [root, key, view]() { reg_delete_tree(root, key, view); return (UINT)ERROR_SUCCESS; }); }
            else if (!cut_name(p, "RemoveRegistry", r->str(5), r->integer(1), key, name)) schedule(p, [root, key, name, view]() { reg_delete_value(root, key, name, view); return (UINT)ERROR_SUCCESS; });
        }
    }
    return ERROR_SUCCESS;
}

/* Environment table: [=+-!*]NAME, values with [~] for append/prepend */
static bool env_has_entry(const ustr &cur, const ustr &entry)
{
    for (size_t a = 0; a <= cur.size(); ) {
        size_t b = cur.find(u';', a);
        if (b == ustr::npos) b = cur.size();
        if (b > a && ieq(cur.substr(a, b - a), entry)) return true;
        a = b + 1;
    }
    return false;
}
static ustr env_strip_entries(const ustr &cur, const ustr &entries, bool &changed)
{
    changed = false;
    std::vector<ustr> targets;
    for (size_t a = 0; a <= entries.size(); ) {
        size_t b = entries.find(u';', a);
        if (b == ustr::npos) b = entries.size();
        if (b > a) targets.push_back(entries.substr(a, b - a));
        a = b + 1;
    }
    if (targets.empty()) return cur;
    std::vector<ustr> kept;
    for (size_t a = 0; a <= cur.size(); ) {
        size_t b = cur.find(u';', a);
        if (b == ustr::npos) b = cur.size();
        ustr seg = cur.substr(a, b - a);
        bool drop = false;
        for (auto &t : targets) if (ieq(seg, t)) { drop = true; break; }
        if (drop) changed = true;
        else if (!seg.empty()) kept.push_back(seg);
        a = b + 1;
    }
    if (!changed) return cur;
    ustr out;
    for (size_t i = 0; i < kept.size(); i++) {
        if (i) out += u';';
        out += kept[i];
    }
    return out;
}
static UINT act_environment(Package *p, bool remove)
{
    if (!has_table(p, "Environment")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Name`, `Value`, `Component_` FROM `Environment`", rows);
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(3));
        if (c == p->comps.end()) continue;
        ustr name = r->str(1);
        bool sys = false, del_on_remove = false, del_on_install = false, has_set = false, create_only = false;
        size_t k = 0;
        for (; k < name.size() && (name[k] == u'=' || name[k] == u'+' || name[k] == u'-' || name[k] == u'!' || name[k] == u'*'); k++) {
            if (name[k] == u'*') sys = true;
            if (name[k] == u'-') del_on_remove = true;
            if (name[k] == u'!') del_on_install = true;
            if (name[k] == u'=') has_set = true;
            if (name[k] == u'+') { has_set = true; create_only = true; }
        }
        name = name.substr(k);
        if (name.empty()) continue;
        if (!has_set && !del_on_install && !del_on_remove) { has_set = true; del_on_remove = true; }
        HKEY_ root = reg_root(sys ? 2 : 1);
        ustr key = sys ? u"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment" : u"Environment";
        ustr value = p->format(r->str(2));
        bool has_nul = value.find(u'\0') != ustr::npos;
        bool append = value.size() >= 2 && value[0] == u'\0' && value[1] == u';';
        bool prepend = !append && value.size() >= 2 && value.back() == u'\0' && value[value.size() - 2] == u';';
        bool is_part = append || prepend;
        if (has_nul && !is_part) continue;
        ustr part;
        if (append) part = value.substr(2);
        else if (prepend) part = value.substr(0, value.size() - 2);
        if (!remove && c->second.action == IS_LOCAL) {
            if (del_on_install) {
                if (is_part && !part.empty()) {
                    schedule(p, [root, key, name, part]() {
                        ustr old;
                        if (!reg_get_str(root, key, name, old)) return (UINT)ERROR_SUCCESS;
                        bool changed = false;
                        ustr updated = env_strip_entries(old, part, changed);
                        if (!changed) return (UINT)ERROR_SUCCESS;
                        if (updated.empty()) reg_delete_value(root, key, name);
                        else reg_set(root, key, name, updated.find(u'%') != ustr::npos ? 2 : 1, updated.c_str(), (DWORD)(updated.size() + 1) * 2);
                        return (UINT)ERROR_SUCCESS;
                    });
                } else {
                    schedule(p, [root, key, name]() { reg_delete_value(root, key, name); return (UINT)ERROR_SUCCESS; });
                }
                continue;
            }
            if (!has_set && del_on_remove) continue;   /* '-' alone: delete on uninstall only */
            if (value.empty()) {
                schedule(p, [root, key, name]() { reg_delete_value(root, key, name); return (UINT)ERROR_SUCCESS; });
                continue;
            }
            schedule(p, [root, key, name, value, part, append, prepend, is_part, create_only]() {
                ustr old, v = value;
                LONG unreadable;
                bool had = reg_get_str(root, key, name, old, REG_VIEW64, &unreadable);
                if (unreadable) return (UINT)ERROR_SUCCESS;   /* (what it would be added to is not known) */
                if (create_only && had && !is_part) return (UINT)ERROR_SUCCESS;
                if (is_part) {
                    if (part.empty()) return (UINT)ERROR_SUCCESS;
                    bool any_new = false;
                    ustr filtered;
                    bool first = true;
                    for (size_t a = 0; a <= part.size(); ) {
                        size_t b = part.find(u';', a);
                        if (b == ustr::npos) b = part.size();
                        ustr seg = part.substr(a, b - a);
                        if (!seg.empty() && had && env_has_entry(old, seg)) {
                            a = b + 1;
                            continue;
                        }
                        if (!seg.empty()) any_new = true;
                        if (!first) filtered += u';';
                        filtered += seg;
                        first = false;
                        a = b + 1;
                    }
                    if (!any_new) return (UINT)ERROR_SUCCESS;
                    if (old.empty()) v = filtered;
                    else if (append) v = old + u";" + filtered;
                    else v = filtered + u";" + old;
                }
                reg_set(root, key, name, v.find(u'%') != ustr::npos ? 2 : 1, v.c_str(), (DWORD)(v.size() + 1) * 2);
                return (UINT)ERROR_SUCCESS;
            });
        } else if (remove && really_remove(p, c->second) && del_on_remove) {
            if (is_part && !part.empty()) {
                schedule(p, [root, key, name, part]() {
                    ustr old;
                    if (!reg_get_str(root, key, name, old)) return (UINT)ERROR_SUCCESS;
                    bool changed = false;
                    ustr updated = env_strip_entries(old, part, changed);
                    if (!changed) return (UINT)ERROR_SUCCESS;
                    if (updated.empty()) reg_delete_value(root, key, name);
                    else reg_set(root, key, name, updated.find(u'%') != ustr::npos ? 2 : 1, updated.c_str(), (DWORD)(updated.size() + 1) * 2);
                    return (UINT)ERROR_SUCCESS;
                });
            } else if (!is_part) {
                bool match_val = (!has_set || create_only) && !value.empty();
                schedule(p, [root, key, name, value, match_val]() {
                    if (match_val) {
                        ustr old;
                        if (!reg_get_str(root, key, name, old) || !ieq(old, value)) return (UINT)ERROR_SUCCESS;
                    }
                    reg_delete_value(root, key, name);
                    return (UINT)ERROR_SUCCESS;
                });
            }
        }
    }
    return ERROR_SUCCESS;
}

static UINT act_ini(Package *p, bool remove)
{
    auto clean_empty_ini = [](const ustr &file) {
        std::string up = unix_path(file);
        if (up.empty()) return;
        int fd;
        do { fd = open(up.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        if (fd < 0) return;
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return; }
        { int fl = fcntl(fd, F_GETFL); if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK); }
        if (st.st_size == 0) { close(fd); unlink(up.c_str()); return; }
        char buf[2048];
        bool any_nonws = false;
        for (;;) {
            ssize_t r;
            do { r = read(fd, buf, sizeof buf); } while (r < 0 && errno == EINTR);
            if (r < 0) { close(fd); return; }
            if (r == 0) break;
            for (ssize_t i = 0; i < r; i++) {
                unsigned char ch = (unsigned char)buf[i];
                if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n') { any_nonws = true; break; }
            }
            if (any_nonws) break;
        }
        close(fd);
        if (!any_nonws) unlink(up.c_str());
    };
    auto read_ini_val = [](const ustr &file, const ustr &sec, const ustr &key, ustr &out, bool &oom) -> bool {
        out.clear(); oom = false;
        auto gpps = MSI_API("kernel32", "GetPrivateProfileStringW", DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *));
        size_t cap = 4096;
        for (;;) {
            auto buf = tt::try_make_unique<WCHAR[]>(cap);
            if (!buf) { oom = true; return false; }
            DWORD n = gpps(wc(sec), wc(key), (const WCHAR *)u"", buf.get(), (DWORD)cap, wc(file));
            if (n < cap - 1 || cap > (size_t)UINT32_MAX / 2) {
                if (n) out = wz(buf.get());
                return n != 0;
            }
            cap *= 2;
        }
    };
    auto apply_ini_del = [p, clean_empty_ini, read_ini_val](const ustr &file, const ustr &sec, const ustr &key, const ustr &val, int act) {
        rb_file(file, true);
        if (rb_refused()) return p->log("cannot save %s, it is left as it is", u8(file).c_str());
        auto wpps = MSI_API("kernel32", "WritePrivateProfileStringW", BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *));
        if (act == 4 /* msidbIniFileActionRemoveTag */) {
            ustr cur; bool oom = false;
            if (read_ini_val(file, sec, key, cur, oom)) {
                ustr out;
                for (size_t a = 0; a <= cur.size(); ) {
                    size_t b = cur.find(u',', a);
                    if (b == ustr::npos) b = cur.size();
                    ustr tok = cur.substr(a, b - a);
                    if (!ieq(tok, val)) { if (!out.empty()) out += u','; out += tok; }
                    a = b + 1;
                }
                wpps(wc(sec), wc(key), out.empty() ? nullptr : wc(out), wc(file));
            }
        } else {
            wpps(wc(sec), wc(key), nullptr, wc(file));
        }
        /* if the section is now empty, remove the section header too; then remove the file if empty */
        WCHAR sbuf[256] = {};
        DWORD sn = MSI_API("kernel32", "GetPrivateProfileSectionW", DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD, const WCHAR *))(wc(sec), sbuf, 256, wc(file));
        if (sn == 0) wpps(wc(sec), nullptr, nullptr, wc(file));
        clean_empty_ini(file);
    };
    if (has_table(p, "IniFile")) {
        std::vector<Ptr<Record>> rows;
        query(p, "SELECT `FileName`, `DirProperty`, `Section`, `Key`, `Value`, `Action`, `Component_` FROM `IniFile`", rows);
        for (auto &r : rows) {
            auto c = p->comps.find(r->str(7));
            if (c == p->comps.end()) continue;
            if (remove ? !really_remove(p, c->second) : c->second.action != IS_LOCAL) continue;
            ustr dir = r->null(2) ? p->prop(u"WindowsFolder") : with_bs(p->prop(r->str(2)));
            ustr fname = long_name(r->str(1));
            ustr file = dir + fname, sec = p->format(r->str(3)), key = p->format(r->str(4)), val = p->format(r->str(5));
            int act = r->integer(6);
            if (!safe_component(fname) || dir.empty() || !under_drive_c(file)) {
                if (!remove) return fail(p, u"Invalid INI file path: " + fname);
                continue;
            }
            if (remove) {
                schedule(p, [file, sec, key, val, act, apply_ini_del]() {
                    apply_ini_del(file, sec, key, val, act == 3 ? 4 : 2);
                    return (UINT)ERROR_SUCCESS;
                });
            } else {
                schedule(p, [p, file, sec, key, val, act, read_ini_val]() {
                    rb_file(file, true);
                    if (rb_refused()) return fail(p, u"Could not save the file " + file);
                    auto wpps = MSI_API("kernel32", "WritePrivateProfileStringW", BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *));
                    if (act == 1 /* create line if not present */) {
                        WCHAR buf[4] = {};
                        if (MSI_API("kernel32", "GetPrivateProfileStringW", DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *))(wc(sec), wc(key), (const WCHAR *)u"", buf, 4, wc(file)) > 0)
                            return (UINT)ERROR_SUCCESS;
                    } else if (act == 3 /* add tag */) {
                        ustr cur; bool oom = false;
                        if (read_ini_val(file, sec, key, cur, oom)) {
                            ustr nv = cur + u"," + val;
                            wpps(wc(sec), wc(key), wc(nv), wc(file));
                            return (UINT)ERROR_SUCCESS;
                        }
                        if (oom) return (UINT)14 /* ERROR_OUTOFMEMORY */;
                    }
                    wpps(wc(sec), wc(key), wc(val), wc(file));
                    return (UINT)ERROR_SUCCESS;
                });
            }
        }
    }
    if (remove && has_table(p, "RemoveIniFile")) {
        std::vector<Ptr<Record>> rows;
        query(p, "SELECT `FileName`, `DirProperty`, `Section`, `Key`, `Value`, `Action`, `Component_` FROM `RemoveIniFile`", rows);
        for (auto &r : rows) {
            auto c = p->comps.find(r->str(7));
            if (c == p->comps.end() || c->second.action != IS_LOCAL) continue;
            ustr dir = r->null(2) ? p->prop(u"WindowsFolder") : with_bs(p->prop(r->str(2)));
            ustr fname = long_name(r->str(1));
            ustr file = dir + fname, sec = p->format(r->str(3)), key = p->format(r->str(4)), val = p->format(r->str(5));
            int act = r->integer(6);
            if (!safe_component(fname) || dir.empty() || !under_drive_c(file)) continue;
            schedule(p, [file, sec, key, val, act, apply_ini_del]() {
                apply_ini_del(file, sec, key, val, act);
                return (UINT)ERROR_SUCCESS;
            });
        }
    }
    return ERROR_SUCCESS;
}

static UINT act_fonts(Package *p, bool remove)
{
    if (!has_table(p, "Font")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `File_`, `FontTitle` FROM `Font`", rows);
    for (auto &r : rows) {
        auto fi = p->file_index.find(r->str(1));
        if (fi == p->file_index.end()) continue;
        const File &f = p->files[fi->second];
        auto c = p->comps.find(f.comp);
        if (c == p->comps.end() || (remove ? !really_remove(p, c->second) : c->second.action != IS_LOCAL)) continue;
        ustr title = r->null(2) ? f.name : r->str(2), file = f.name;
        schedule(p, [title, file, remove]() {
            ustr key = u"Software\\Microsoft\\Windows NT\\CurrentVersion\\Fonts";
            if (remove) reg_delete_value(reg_root(2), key, title);
            else reg_set_str(reg_root(2), key, title, file);
            return (UINT)ERROR_SUCCESS;
        });
    }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ shortcuts */

namespace {
struct GUID_ { DWORD a; WORD b, c; BYTE d[8]; };
const GUID_ CLSID_ShellLink_ = { 0x00021401, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
const GUID_ IID_IShellLinkW_ = { 0x000214F9, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
const GUID_ IID_IPersistFile_ = { 0x0000010B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
struct IUnknown_ { void **vt; };
template <class F> F vfn(void *obj, int i) { return (F)((IUnknown_ *)obj)->vt[i]; }
}

static bool save_shortcut(const ustr &lnk, const ustr &target, const ustr &args, const ustr &desc, const ustr &wkdir, const ustr &icon, int icon_index, int show, WORD hotkey)
{
    typedef LONG (WINAPI *cci_t)(const GUID_ *, void *, DWORD, const GUID_ *, void **);
    LONG co_hr = MSI_API("ole32", "CoInitializeEx", LONG (WINAPI *)(void *, DWORD))(nullptr, 2);
    tt::UnwindUndo co_u(co_hr >= 0 ? (void *)1 : nullptr, [](void *p) {
        if (p && !tt_unwind_ending) MSI_API("ole32", "CoUninitialize", void (WINAPI *)(void))();
    });
    void *sl = nullptr, *pf = nullptr;
    bool ok = false;
    if (!MSI_API("ole32", "CoCreateInstance", cci_t)(&CLSID_ShellLink_, nullptr, 1, &IID_IShellLinkW_, &sl) && sl) {
        /* IShellLinkW: 7 SetDescription 9 SetWorkingDirectory 11 SetArguments 13 SetHotkey 15 SetShowCmd 17 SetIconLocation 20 SetPath */
        vfn<LONG (WINAPI *)(void *, const WCHAR *)>(sl, 20)(sl, wc(target));
        if (!args.empty()) vfn<LONG (WINAPI *)(void *, const WCHAR *)>(sl, 11)(sl, wc(args));
        if (!desc.empty()) vfn<LONG (WINAPI *)(void *, const WCHAR *)>(sl, 7)(sl, wc(desc));
        if (!wkdir.empty()) vfn<LONG (WINAPI *)(void *, const WCHAR *)>(sl, 9)(sl, wc(wkdir));
        if (!icon.empty()) vfn<LONG (WINAPI *)(void *, const WCHAR *, int)>(sl, 17)(sl, wc(icon), icon_index);
        if (show) vfn<LONG (WINAPI *)(void *, int)>(sl, 15)(sl, show);
        if (hotkey) vfn<LONG (WINAPI *)(void *, WORD)>(sl, 13)(sl, hotkey);
        if (!vfn<LONG (WINAPI *)(void *, const GUID_ *, void **)>(sl, 0)(sl, &IID_IPersistFile_, &pf) && pf) {
            /* IPersistFile: 6 Save */
            ok = !vfn<LONG (WINAPI *)(void *, const WCHAR *, BOOL)>(pf, 6)(pf, wc(lnk), TRUE);
            vfn<ULONG (WINAPI *)(void *)>(pf, 2)(pf);
        }
        vfn<ULONG (WINAPI *)(void *)>(sl, 2)(sl);
    }
    co_u.end();
    if (co_hr >= 0) MSI_API("ole32", "CoUninitialize", void (WINAPI *)(void))();
    return ok;
}

/* the icon of a shortcut: Icon table streams go to %WINDIR%\Installer\{ProductCode}\ */
static ustr extract_icon(Package *p, const ustr &icon)
{
    ustr pc = product_code(p);
    if (!safe_component(icon) || !safe_component(pc)) return ustr();
    ustr dir = u"C:\\windows\\Installer\\" + pc + u"\\", path = dir + icon;
    if (!under_drive_c(path, true)) return ustr();
    std::shared_ptr<Blob> b;
    {
        tt::SysvScopedLock l(p->db->lock);
        b = p->db->stream(u"Icon." + icon);
    }
    if (!b) return ustr();
    make_dirs(dir);
    std::string u = unix_path(path);
    rb_file(path);
    if (u.empty() || !prepare_overwrite_msi(path) || !write_whole(u, b->data.data(), b->data.size())) return ustr();
    return path;
}

static UINT act_shortcuts(Package *p, bool remove)
{
    if (!has_table(p, "Shortcut")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Shortcut`, `Directory_`, `Name`, `Component_`, `Target`, `Arguments`, `Description`, `Hotkey`, `Icon_`, `IconIndex`, `ShowCmd`, `WkDir` FROM `Shortcut`", rows);
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(4));
        if (c == p->comps.end()) continue;
        ustr dir = p->target_path(r->str(2));
        if (dir.empty()) dir = with_bs(p->prop(r->str(2)));
        ustr sname = long_name(r->str(3));
        ustr lnk = dir + sname + u".lnk";
        if (!safe_component(sname) || dir.empty() || !under_drive_c(dir) || !under_drive_c(lnk, true)) {
            if (!remove && c->second.action == IS_LOCAL) return fail(p, u"Invalid shortcut path: " + sname);
            continue;
        }
        if (remove) {
            if (really_remove(p, c->second)) schedule(p, [p, lnk, dir]() {
                rb_note_shortcut(lnk);
                if (!rb_file(lnk)) MSI_K32("DeleteFileW", BOOL (WINAPI *)(const WCHAR *))(wc(lnk));
                remove_empty_dirs(p, dir);
                return (UINT)ERROR_SUCCESS;
            });
            continue;
        }
        if (c->second.action != IS_LOCAL) continue;
        ustr target = r->str(5);
        if (p->features.count(target)) {
            /* advertised: a plain link to the component's key file (Titania makes no Darwin links) */
            auto fi = p->file_index.find(c->second.keypath);
            target = fi != p->file_index.end() ? p->files[fi->second].target : p->target_path(c->second.dir);
        } else target = p->format(target);
        ustr args = p->format(r->str(6)), desc = p->format(r->str(7));
        ustr wk = r->null(12) ? ustr() : with_bs(p->prop(r->str(12)));
        while (wk.size() > 3 && ends_with_bs(wk)) wk.pop_back();
        ustr icon = r->str(9);
        int idx = r->integer(10), show = r->integer(11), hot = r->integer(8);
        Package *pp = p;
        schedule(p, [pp, lnk, dir, target, args, desc, wk, icon, idx, show, hot]() {
            make_dirs(dir);
            ustr ic = extract_icon(pp, icon);
            rb_note_shortcut(lnk);
            rb_file(lnk);
            if (!prepare_overwrite_msi(lnk) ||
                !save_shortcut(lnk, target, args, desc, wk, ic, idx == NULLINT ? 0 : idx, show == NULLINT ? 0 : show, hot == NULLINT ? 0 : (WORD)hot))
                pp->log("Shortcut: could not save %s", u8(lnk).c_str());
            else pp->log("Shortcut: %s -> %s", u8(lnk).c_str(), u8(target).c_str());
            return (UINT)ERROR_SUCCESS;
        });
    }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ searches and conditions */

static ustr reg_raw_value(HKEY_ root, const ustr &key, const ustr &name, bool &found, DWORD view)
{
    found = false;
    void *h = nullptr;
    if (MSI_API("advapi32", "RegOpenKeyExW", LONG (WINAPI *)(HKEY_, const WCHAR *, DWORD, DWORD, void **))(root, wc(key), 0, 0x20019 | view, &h)) return ustr();
    DWORD type = 0, size = 0;
    LONG e = MSI_API("advapi32", "RegQueryValueExW", LONG (WINAPI *)(void *, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *))(h, name.empty() ? nullptr : wc(name), nullptr, &type, nullptr, &size);
    std::vector<uint8_t> d;
    if (!e) e = tt_sized_read(size, ERROR_MORE_DATA, [&](DWORD &n) { d.assign((size_t)n + 4, 0); return MSI_API("advapi32", "RegQueryValueExW", LONG (WINAPI *)(void *, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *))(h, name.empty() ? nullptr : wc(name), nullptr, &type, d.data(), &n); });
    MSI_API("advapi32", "RegCloseKey", LONG (WINAPI *)(void *))(h);
    if (e) return ustr();
    found = true;
    if (type == 1) {
        ustr s((const char16_t *)d.data(), size / 2);
        while (!s.empty() && !s.back()) s.pop_back();
        return (!s.empty() && s[0] == u'#') ? u"#" + s : s;
    }
    if (type == 2) {
        ustr s((const char16_t *)d.data(), size / 2);
        while (!s.empty() && !s.back()) s.pop_back();
        auto ees = MSI_K32("ExpandEnvironmentStringsW", DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD));
        DWORD need = ees(wc(s), nullptr, 0);
        if (need) {
            if (auto exp = tt::try_make_unique<WCHAR[]>((size_t)need + 1)) {
                DWORD n = ees(wc(s), exp.get(), need + 1);
                return (n && n <= need) ? wz(exp.get()) : s;
            }
        }
        return s;
    }
    if (type == 4) { int v; memcpy(&v, d.data(), 4); return u"#" + itos(v); }
    if (type == 7) {
        ustr s((const char16_t *)d.data(), size / 2);
        while (!s.empty() && !s.back()) s.pop_back();
        if (s.empty()) return ustr();
        ustr o;
        o.push_back(u'\0');
        o += s;
        o.push_back(u'\0');
        return o;
    }
    ustr o = u"#x";
    for (DWORD i = 0; i < size; i++) { char b[3]; snprintf(b, 3, "%02X", d[i]); o += S(b); }
    return o;
}

/* a file named in the Signature table, in dir (searched depth levels down) */
static ustr find_signature_file(Package *p, const ustr &sig, const ustr &dir, int depth)
{
    std::vector<Ptr<Record>> rows;
    Ptr<Record> prm = make_rec(1);
    if (!prm) return ustr();
    prm->f[1] = Field::of(sig);
    if (p->db->run(u"SELECT `FileName`, `MinVersion`, `MaxVersion` FROM `Signature` WHERE `Signature` = ?", prm.get(), &rows) || rows.empty()) return ustr();
    ustr name = long_name(rows[0]->str(1));
    uint64_t minv = 0, maxv = 0;
    parse_version(rows[0]->str(2), minv);
    parse_version(rows[0]->str(3), maxv);
    /* (st_dev, st_ino) of the directories searched -> the most levels below them searched (review 237 L5: one reached
     * first through a deep path is searched again through a shallower one, e.g. a link, with the levels it has left) */
    std::map<std::pair<uint64_t, uint64_t>, int> visited;
    std::function<ustr(const ustr &, int)> search = [&](const ustr &d, int lvl) -> ustr {
        ustr cand = with_bs(d) + name;
        if (file_exists(cand)) {
            uint64_t v = (minv || maxv) ? file_version(cand) : 0;
            if ((!minv || v >= minv) && (!maxv || v <= maxv)) return cand;
        }
        if (lvl <= 0) return ustr();
        std::string ud = unix_path(d);
        DIR *dh = ud.empty() ? nullptr : opendir(ud.c_str());
        if (!dh) return ustr();
        /* every subdirectory: dot names are legal (".minecraft"), file systems without d_type (DT_UNKNOWN: some FUSE
         * and network mounts) and links to directories are asked with stat; a directory seen before (a link loop) is
         * not entered again (audit2 6.7: only DT_DIR entries without a leading '.' were searched) */
        struct stat ds;
        if (fstat(dirfd(dh), &ds) == 0) {
            int &seen = visited.try_emplace({ (uint64_t)ds.st_dev, (uint64_t)ds.st_ino }, -1).first->second;
            if (seen >= lvl) { closedir(dh); return ustr(); }   /* searched as deep already (two links to it) */
            seen = lvl;
        }
        std::vector<ustr> subs;
        while (struct dirent *e = readdir(dh)) {
            if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2]))) continue;
            if (e->d_type != DT_DIR && e->d_type != DT_UNKNOWN && e->d_type != DT_LNK) continue;
            struct stat st;
            if (fstatat(dirfd(dh), e->d_name, &st, 0) != 0 || !S_ISDIR(st.st_mode)) continue;
            auto v = visited.find({ (uint64_t)st.st_dev, (uint64_t)st.st_ino });
            if (v != visited.end() && v->second >= lvl - 1) continue;
            subs.push_back(u16(e->d_name));
        }
        closedir(dh);
        for (auto &s : subs) { ustr r = search(with_bs(d) + s, lvl - 1); if (!r.empty()) return r; }
        return ustr();
    };
    return search(dir, depth);
}
static bool is_file_signature(Package *p, const ustr &sig)
{
    if (!has_table(p, "Signature")) return false;
    std::vector<Ptr<Record>> rows;
    Ptr<Record> prm = make_rec(1);
    if (!prm) return false;
    prm->f[1] = Field::of(sig);
    return !p->db->run(u"SELECT `Signature` FROM `Signature` WHERE `Signature` = ?", prm.get(), &rows) && !rows.empty();
}

static bool check_signature_file(Package *p, const ustr &sig, const ustr &path)
{
    if (!file_exists(path)) return false;
    std::vector<Ptr<Record>> rows;
    Ptr<Record> prm = make_rec(1);
    if (!prm) return false;
    prm->f[1] = Field::of(sig);
    if (p->db->run(u"SELECT `FileName`, `MinVersion`, `MaxVersion` FROM `Signature` WHERE `Signature` = ?", prm.get(), &rows) || rows.empty())
        return true;
    uint64_t minv = 0, maxv = 0;
    parse_version(rows[0]->str(2), minv);
    parse_version(rows[0]->str(3), maxv);
    if (minv || maxv) {
        uint64_t v = file_version(path);
        if ((minv && v < minv) || (maxv && v > maxv)) return false;
    }
    return true;
}

static ustr app_search_one(Package *p, const ustr &sig, std::set<ustr> *vis = nullptr)
{
    std::set<ustr> local_vis;
    if (!vis) vis = &local_vis;
    if (tt_stack_ends(65536) || vis->count(sig)) return ustr();
    size_t vneed = 0;
    if (!tt::checked_mul(sig.size(), sizeof(char16_t), &vneed) ||
        !tt::checked_add(vneed, sizeof(ustr) + 64u, &vneed) ||
        !tt::try_alloc_probe(vneed))
        return ustr();
    vis->insert(sig);
    std::vector<Ptr<Record>> rows;
    Ptr<Record> prm = make_rec(1);
    if (!prm) return ustr();
    prm->f[1] = Field::of(sig);
    bool filesig = is_file_signature(p, sig);
    auto resolve_locator_path = [&](const ustr &v, int type) -> ustr {
        if (type == 0) {
            if (!dir_exists(v)) return ustr();
            return filesig ? find_signature_file(p, sig, v, 0) : with_bs(v);
        }
        /* type == 1 (msidbLocatorTypeFileName) */
        if (filesig) {
            if (check_signature_file(p, sig, v)) return v;
            size_t sp = v.find(u' ');
            if (sp != ustr::npos) {
                ustr first = v.substr(0, sp);
                if (check_signature_file(p, sig, first)) return first;
            }
            return ustr();
        }
        size_t s = v.find_last_of(u'\\');
        if (s == ustr::npos) return ustr();
        ustr d = v.substr(0, s + 1);
        return dir_exists(d) ? d : ustr();
    };
    if (has_table(p, "RegLocator") && !p->db->run(u"SELECT `Root`, `Key`, `Name`, `Type` FROM `RegLocator` WHERE `Signature_` = ?", prm.get(), &rows) && !rows.empty()) {
        Record &r = *rows[0].get();
        bool found;
        /* msidbLocatorType64bit: the 64-bit registry view, else the 32-bit one */
        ustr v = reg_raw_value(reg_root(r.integer(1)), p->format(r.str(2)), p->format(r.str(3)), found, (r.integer(4) & 0x10) ? REG_VIEW64 : REG_VIEW32);
        if (!found) return ustr();
        int type = r.integer(4) & 0xF;
        if (type == 2) return v;   /* msidbLocatorTypeRawValue */
        if (v.size() > 2 && v[0] == u'#' && v[1] == u'%') v = v.substr(2);
        if (v.size() > 1 && v[0] == u'"') { size_t e = v.find(u'"', 1); v = v.substr(1, e == ustr::npos ? ustr::npos : e - 1); }
        return resolve_locator_path(v, type);
    }
    if (has_table(p, "CompLocator") && !p->db->run(u"SELECT `ComponentId`, `Type` FROM `CompLocator` WHERE `Signature_` = ?", prm.get(), &rows) && !rows.empty()) {
        ustr kp;
        if (component_registered_state(rows[0]->str(1), ustr(), &kp) != IS_LOCAL || kp.empty()) return ustr();
        if (kp.size() > 3 && kp[2] == u':' && kp[0] >= u'0' && kp[0] <= u'9') return ustr();
        return resolve_locator_path(kp, rows[0]->integer(2));
    }
    if (has_table(p, "DrLocator") && !p->db->run(u"SELECT `Parent`, `Path`, `Depth` FROM `DrLocator` WHERE `Signature_` = ?", prm.get(), &rows) && !rows.empty()) {
        Record &r = *rows[0].get();
        ustr path = p->format(r.str(2));
        if (!r.null(1)) {
            ustr parent = app_search_one(p, r.str(1), vis);
            if (parent.empty()) return ustr();
            if (!dir_exists(parent)) {
                size_t sl = parent.find_last_of(u'\\');
                if (sl != ustr::npos) parent = parent.substr(0, sl + 1);
            }
            if (path.empty()) path = parent;
            else path = with_bs(parent) + path;
        } else if (path.empty()) {
            path = u"C:\\";
        } else if (path.size() < 2 || path[1] != u':') {
            size_t skip = path.find_first_not_of(u"\\/");
            path.erase(0, skip);
            path = u"C:\\" + path;
        }
        int depth = r.integer(3);
        if (depth == NULLINT) depth = 0;
        if (filesig) return find_signature_file(p, sig, path, depth);
        return dir_exists(path) ? with_bs(path) : ustr();
    }
    if (has_table(p, "IniLocator") && !p->db->run(u"SELECT `FileName`, `Section`, `Key`, `Field`, `Type` FROM `IniLocator` WHERE `Signature_` = ?", prm.get(), &rows) && !rows.empty()) {
        Record &r = *rows[0].get();
        auto b = tt::try_make_unique<WCHAR[]>(2048);
        if (!b) return ustr();
        MSI_API("kernel32", "GetPrivateProfileStringW", DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *))(
            wc(r.str(2)), wc(r.str(3)), (const WCHAR *)u"", b.get(), 2048, wc(long_name(r.str(1))));
        ustr v = wz(b.get());
        if (v.empty()) return ustr();
        int field = r.integer(4);
        if (field != NULLINT && field > 0) {
            int cur = 1;
            size_t pos = 0;
            while (cur < field && pos != ustr::npos) {
                pos = v.find(u',', pos);
                if (pos != ustr::npos) { pos++; cur++; }
            }
            if (pos == ustr::npos) return ustr();
            size_t end = v.find(u',', pos);
            v = (end == ustr::npos) ? v.substr(pos) : v.substr(pos, end - pos);
        }
        int type = r.integer(5);
        if (type == 2) return v;
        return resolve_locator_path(v, type);
    }
    return ustr();
}

static UINT act_ccp_search(Package *p)
{
    if (!has_table(p, "CCPSearch")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Signature_` FROM `CCPSearch`", rows);
    for (auto &r : rows) {
        if (!app_search_one(p, r->str(1)).empty()) {
            p->set_prop(u"CCP_Success", u"1");
            break;
        }
    }
    return ERROR_SUCCESS;
}

static UINT act_app_search(Package *p)
{
    if (!has_table(p, "AppSearch")) return E_FUNCTION_NOT_CALLED;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Property`, `Signature_` FROM `AppSearch`", rows);
    for (auto &r : rows) {
        ustr v = app_search_one(p, r->str(2));
        p->log("AppSearch: Property: %s, Signature: %s -> %s", u8(r->str(1)).c_str(), u8(r->str(2)).c_str(), u8(v).c_str());
        if (!v.empty()) p->set_prop(r->str(1), v);
    }
    return ERROR_SUCCESS;
}

static UINT act_launch_conditions(Package *p)
{
    if (!has_table(p, "LaunchCondition")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Condition`, `Description` FROM `LaunchCondition`", rows);
    for (auto &r : rows) {
        if (p->eval_condition(r->str(1)) == 0) {
            p->log("LaunchCondition failed: %s", u8(r->str(1)).c_str());
            return fail(p, p->format(r->str(2)));
        }
    }
    return ERROR_SUCCESS;
}

static uint32_t version_dword(const ustr &v)
{
    uint64_t x;
    if (!parse_version(v, x)) return 0;
    return (uint32_t)((x >> 48) << 24 | ((x >> 32) & 0xFF) << 16 | ((x >> 16) & 0xFFFF));
}

static UINT act_find_related(Package *p)
{
    if (!has_table(p, "Upgrade")) return ERROR_SUCCESS;
    /* only on the first installation, as on Windows (bug: removing a newer product removed the older one it had
     * failed to upgrade as well, through RemoveExistingProducts, leaving the files of their shared components) */
    if (!p->prop(u"Installed").empty()) { p->log("FindRelatedProducts: skipped in maintenance mode"); return ERROR_SUCCESS; }
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `UpgradeCode`, `VersionMin`, `VersionMax`, `Language`, `Attributes`, `ActionProperty` FROM `Upgrade`", rows);
    ustr self = product_code(p);
    for (auto &r : rows) {
        int attrs = r->integer(5);
        if (attrs == NULLINT) attrs = 0;
        bool have_min = !r->null(2), have_max = !r->null(3);
        uint32_t vmin = version_dword(r->str(2)), vmax = version_dword(r->str(3));
        for (auto &pc : related_products(r->str(1))) {
            if (pc == self) continue;
            ustr ver;
            uint32_t v = 0;
            bool mach;
            if (!product_registered(pc, &mach)) continue;
            ustr sq = squash_guid(pc);
            if (reg_get_str(reg_root(2), (mach ? ustr(u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\") : u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\" + user_sid() + u"\\Products\\") + sq + u"\\InstallProperties", u"DisplayVersion", ver)) v = version_dword(ver);
            if (have_min && (attrs & 0x100 ? v < vmin : v <= vmin)) continue;
            if (have_max && (attrs & 0x200 ? v > vmax : v >= vmax)) continue;
            ustr prop = r->str(6);
            ustr cur = p->prop(prop);
            if (cur.find(pc) != ustr::npos) continue;
            p->set_prop(prop, cur.empty() ? pc : cur + u";" + pc);
            p->log("FindRelatedProducts: found %s for %s", u8(pc).c_str(), u8(prop).c_str());
        }
    }
    return ERROR_SUCCESS;
}

static UINT act_remove_existing(Package *p)
{
    if (!has_table(p, "Upgrade")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Attributes`, `ActionProperty` FROM `Upgrade`", rows);
    std::set<ustr> done;
    for (auto &r : rows) {
        int attrs = r->integer(1);
        if (attrs != NULLINT && (attrs & 2 /* OnlyDetect */)) continue;
        ustr list = p->prop(r->str(2));
        size_t a = 0;
        while (a < list.size()) {
            size_t b = list.find(u';', a);
            if (b == ustr::npos) b = list.size();
            ustr pc = list.substr(a, b - a);
            a = b + 1;
            if (pc.empty() || done.count(pc)) continue;
            done.insert(pc);
            UINT err;
            ustr pkg = product_maintenance_package(pc, err);
            p->log("RemoveExistingProducts: removing %s (%s)", u8(pc).c_str(), u8(pkg).c_str());
            if (pkg.empty()) {
                if (err == E_UNKNOWN_PRODUCT) continue;   /* removed meanwhile */
                /* no package to remove it with: the upgrade fails unless the row ignores removal failures, as on
                 * Windows (review 122 F3: the old product stayed registered next to the new one) */
                bool ignore = attrs != NULLINT && (attrs & 4 /* msidbUpgradeAttributesIgnoreRemoveFailure */);
                p->log("RemoveExistingProducts: %s cannot be removed: error %u%s", u8(pc).c_str(), err, ignore ? " (ignored)" : "");
                if (!ignore) return err;
                continue;
            }
            UINT e = install_package(pkg, u"REMOVE=ALL UPGRADINGPRODUCTCODE=" + product_code(p));
            if (e && !(attrs != NULLINT && (attrs & 4))) return e;
        }
    }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ custom actions */

static UINT run_exe(Package *p, const ustr &cmdline, const ustr &dir, bool async, bool ignore)
{
    struct { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
    si.cb = sizeof si;
    struct { HANDLE p, t; DWORD pid, tid; } pi = {};
    std::vector<WCHAR> buf(cmdline.begin(), cmdline.end());
    buf.push_back(0);
    p->log("Custom action: running %s", u8(cmdline).c_str());
    typedef BOOL (WINAPI *cp_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
    tt_spawn_no_job = true;   /* the Windows Installer service starts it (Win11 26100, q1440.start.MSI.*) */
    const BOOL ok = MSI_K32("CreateProcessW", cp_t)(nullptr, buf.data(), nullptr, nullptr, FALSE, 0, nullptr, dir.empty() ? nullptr : wc(dir), &si, &pi);
    tt_spawn_no_job = false;
    if (!ok) {
        p->log("Custom action: cannot start %s", u8(cmdline).c_str());
        return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
    }
    MSI_K32("CloseHandle", BOOL (WINAPI *)(HANDLE))(pi.t);
    DWORD code = 0;
    if (!async) {
        MSI_K32("WaitForSingleObject", DWORD (WINAPI *)(HANDLE, DWORD))(pi.p, 0xFFFFFFFF);
        MSI_K32("GetExitCodeProcess", BOOL (WINAPI *)(HANDLE, DWORD *))(pi.p, &code);
    }
    MSI_K32("CloseHandle", BOOL (WINAPI *)(HANDLE))(pi.p);
    p->log("Custom action: exit code %u", code);
    if (code && !ignore) return E_INSTALL_FAILURE;
    return ERROR_SUCCESS;
}

/* the machine of a PE file (0 when it is not one) */
static WORD pe_machine(const ustr &path)
{
    std::string u = unix_path(path);
    int fd = open_reg_ro_nb(u);
    if (fd < 0) return 0;
    uint8_t h[0x40];
    uint32_t pe = 0;
    uint8_t sig[6];
    WORD m = 0;
    ssize_t r;
    do { r = pread(fd, h, sizeof h, 0); } while (r < 0 && errno == EINTR);
    if (r == (ssize_t)sizeof h && h[0] == 'M' && h[1] == 'Z') {
        memcpy(&pe, h + 0x3C, 4);
        do { r = pread(fd, sig, 6, pe); } while (r < 0 && errno == EINTR);
        if (r == 6 && !memcmp(sig, "PE\0\0", 4)) m = (WORD)(sig[4] | sig[5] << 8);
    }
    close(fd);
    return m;
}

static void msi_mta_defer_drop(void *p)
{
    if (p) tt_com_mta_retire_drop(false);
}
struct MsiMtaGuard {
    tt::UnwindUndo u;
    [[gnu::always_inline]] MsiMtaGuard() : u(nullptr, msi_mta_defer_drop, /*at_end=*/true)
    {
        tt::NoStop ns;
        tt_com_mta_usage(1);
        u.held((void *)1);
    }
    [[gnu::always_inline]] ~MsiMtaGuard()
    {
        {
            tt::NoStop ns;
            u.end();
            tt_com_mta_retire_drop(false);
        }
        tt_com_mta_drain_retired();
    }
    MsiMtaGuard(const MsiMtaGuard &) = delete;
    MsiMtaGuard &operator=(const MsiMtaGuard &) = delete;
};

tt::FiberVal<int> ca_depth;
bool in_custom_action() { tt_undo_left(); return ca_depth.get() > 0 || remote_client_active(); }

[[gnu::noinline]] static UINT run_dll(Package *p, const ustr &dll_path, const ustr &entry, bool ignore)
{
    tt_undo_left();
    MsiMtaGuard mta_guard;   /* (also for MsiDoAction outside an installation) */
    /* a DLL of the other architecture runs in a custom action server of its architecture */
    WORD machine = pe_machine(dll_path);
    if ((machine == 0x14C || machine == 0x8664) && machine != (TT_64 ? 0x8664 : 0x14C)) {
        UINT r = E_INSTALL_FAILURE;
        DWORD hi = handle_new(p);
        bool ran = ca_server_call(p, hi, dll_path, entry, machine, &r);
        handle_close(hi);
        if (ran) p->log("Custom action: %s!%s returned %u", u8(dll_path).c_str(), u8(entry).c_str(), r);
        if (ignore) return ERROR_SUCCESS;
        if (r == E_FUNCTION_NOT_CALLED || r == ERROR_NO_MORE_ITEMS || r == E_INSTALL_USEREXIT || r == E_INSTALL_SUSPEND || r == ERROR_SUCCESS) return r;
        return E_INSTALL_FAILURE;
    }
    typedef void *(WINAPI *ll_t)(const WCHAR *);
    void *h = MSI_K32("LoadLibraryW", ll_t)(wc(dll_path));
    if (!h) {
        p->log("Custom action: cannot load %s", u8(dll_path).c_str());
        return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
    }
    std::string e = u8(entry);
    void *fn = MSI_K32("GetProcAddress", void *(WINAPI *)(void *, const char *))(h, e.c_str());
    UINT r = E_INSTALL_FAILURE;
    if (fn && tt_code_callable(fn)) {
        DWORD hi = handle_new(p);
        struct CaCall { UINT (WINAPI *fn)(DWORD); DWORD hi; UINT r; };
        CaCall cc = { (UINT (WINAPI *)(DWORD))fn, hi, E_INSTALL_FAILURE };
        DWORD ex = 0;
        int saved_ca = 0;
        tt::UnwindUndo ca_undo(
            [&] { return (void *)(uintptr_t)(saved_ca = ca_depth.get()); },
            [](void *up) { ca_depth.set((int)(uintptr_t)up); });
        struct CaDepthGuard {
            int saved; tt::UnwindUndo &u;
            CaDepthGuard(int s, tt::UnwindUndo &uu) : saved(s), u(uu) { ca_depth.set(saved + 1); }
            ~CaDepthGuard() { u.back(); ca_depth.set(saved); }
        } ca_guard(saved_ca, ca_undo);
        if (tt_seh_guard([](void *a) { tt::AppCall app; CaCall *c = (CaCall *)a; c->r = c->fn(c->hi); }, &cc, nullptr, nullptr, &ex)) {
            r = cc.r;
            p->log("Custom action: %s!%s returned %u", u8(dll_path).c_str(), e.c_str(), r);
        } else {
            r = E_INSTALL_FAILURE;
            p->log("Custom action: %s!%s raised exception 0x%08x", u8(dll_path).c_str(), e.c_str(), (unsigned)ex);
        }
        handle_close(hi);
    } else p->log("Custom action: %s has no export %s", u8(dll_path).c_str(), e.c_str());
    MSI_K32("FreeLibrary", BOOL (WINAPI *)(void *))(h);
    if (ignore) return ERROR_SUCCESS;
    if (r == E_FUNCTION_NOT_CALLED || r == ERROR_NO_MORE_ITEMS || r == E_INSTALL_USEREXIT || r == E_INSTALL_SUSPEND || r == ERROR_SUCCESS) return r;
    return E_INSTALL_FAILURE;
}

static ustr msi_temp_dir()
{
    auto gtp = MSI_K32("GetTempPathW", DWORD (WINAPI *)(DWORD, WCHAR *));
    if (!gtp) return ustr();
    std::vector<WCHAR> tmp(1024, 0);
    DWORD n = gtp((DWORD)tmp.size(), tmp.data());
    if (n >= tmp.size()) {
        tmp.assign((size_t)n + 1, 0);
        n = gtp((DWORD)tmp.size(), tmp.data());
    }
    if (!n || n >= tmp.size()) return ustr();
    return with_bs(ustr((const char16_t *)tmp.data(), n));
}

/* the Binary table stream of key as a temporary file */
static ustr binary_to_temp(Package *p, const ustr &key, const char *ext)
{
    std::shared_ptr<Blob> b;
    {
        std::vector<Ptr<Record>> rows;
        Ptr<Record> prm = make_rec(1);
        if (!prm) return ustr();
        prm->f[1] = Field::of(key);
        if (p->db->run(u"SELECT `Data` FROM `Binary` WHERE `Name` = ?", prm.get(), &rows) || rows.empty()) return ustr();
        b = rows[0]->f[1].blob;
    }
    if (!b) return ustr();
    ustr td = msi_temp_dir();
    if (td.empty()) return ustr();
    static std::atomic<int> seq{0};
    char n[64];
    snprintf(n, sizeof n, "MSI%x%04x.%s", (unsigned)getpid(), (unsigned)seq.fetch_add(1) & 0xFFFF, ext);
    ustr path = td + S(n);
    std::string u = unix_path(path);
    if (u.empty() || !write_whole(u, b->data.data(), b->data.size())) return ustr();
    return path;
}

static UINT custom_action(Package *p, const ustr &action, bool &handled);
/* Windows Installer's own work happens in the (64-bit) service: the paths it computes (SystemFolder is
 * SysWOW64, System64Folder system32) are the real ones, also when msi.dll runs in a 32-bit process here
 * (WiX Burn installs its packages in process). So the standard actions run with WOW64 file-system
 * redirection off; custom actions, which run in msiexec processes of their package's architecture on
 * Windows, see the process's normal redirection. */
struct Wow64Redir {
    DWORD saved = 0;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit Wow64Redir(bool off)
        : undo([&] { return (void *)(uintptr_t)(saved = tt_wow64_fsredir_off); },
               [](void *up) { tt_wow64_fsredir_off = (DWORD)(uintptr_t)up; })
    { tt_wow64_fsredir_off = off; }
    __attribute__((always_inline)) ~Wow64Redir() { undo.back(); tt_wow64_fsredir_off = saved; }
};
/* the state the thread had when the outermost action started: custom actions get that one back (a
 * caller that turned redirection off before MsiInstallProduct keeps it off in its custom actions) */
static tt::FiberVal<int> action_depth;
static tt::FiberVal<bool> caller_redir_off;
struct ActionRedir {
    DWORD saved = 0;
    int saved_depth = 0;
    tt::UnwindUndo undo_redir, undo_depth;
    __attribute__((always_inline)) ActionRedir()
        : undo_redir([&] { return (void *)(uintptr_t)(saved = tt_wow64_fsredir_off); },
                     [](void *up) { tt_wow64_fsredir_off = (DWORD)(uintptr_t)up; }),
          undo_depth([&] { return (void *)(uintptr_t)(saved_depth = action_depth.get()); },
                     [](void *up) { action_depth.set((int)(uintptr_t)up); })
    { if (!saved_depth) caller_redir_off.set(saved != 0); action_depth.set(saved_depth + 1); tt_wow64_fsredir_off = true; }
    __attribute__((always_inline)) ~ActionRedir() { undo_depth.back(); undo_redir.back(); action_depth.set(saved_depth); tt_wow64_fsredir_off = saved; }
};
static bool custom_redir_off() { return action_depth.get() ? caller_redir_off.get() : tt_wow64_fsredir_off; }

/* --- ActiveScript custom action host (VBScript / JScript) --- */
struct MsiActiveScriptSite : IUnknown {
    virtual HRESULT WINAPI GetLCID(LCID *plcid) = 0;
    virtual HRESULT WINAPI GetItemInfo(const WCHAR *pstrName, DWORD dwReturnMask, IUnknown **ppiunkItem, ITypeInfo **ppti) = 0;
    virtual HRESULT WINAPI GetDocVersionString(BSTR *pbstrVersion) = 0;
    virtual HRESULT WINAPI OnScriptTerminate(const VARIANT *pvarResult, const EXCEPINFO *pexcepinfo) = 0;
    virtual HRESULT WINAPI OnStateChange(LONG ssScriptState) = 0;
    virtual HRESULT WINAPI OnScriptError(IUnknown *pscripterror) = 0;
    virtual HRESULT WINAPI OnEnterScript() = 0;
    virtual HRESULT WINAPI OnLeaveScript() = 0;
};
struct MsiActiveScript : IUnknown {
    virtual HRESULT WINAPI SetScriptSite(MsiActiveScriptSite *pass) = 0;
    virtual HRESULT WINAPI GetScriptSite(const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI SetScriptState(LONG ss) = 0;
    virtual HRESULT WINAPI GetScriptState(LONG *pssState) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI AddNamedItem(const WCHAR *pstrName, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI AddTypeLib(const GUID &rguidTypeLib, DWORD dwMajor, DWORD dwMinor, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetScriptDispatch(const WCHAR *pstrItemName, IDispatch **ppdisp) = 0;
    virtual HRESULT WINAPI GetCurrentScriptThreadID(DWORD *pstidThread) = 0;
    virtual HRESULT WINAPI GetScriptThreadID(DWORD dwWin32ThreadId, DWORD *pstidThread) = 0;
    virtual HRESULT WINAPI GetScriptThreadState(DWORD stidThread, LONG *pstsState) = 0;
    virtual HRESULT WINAPI InterruptScriptThread(DWORD stidThread, const EXCEPINFO *pexcepinfo, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI Clone(MsiActiveScript **ppscript) = 0;
};
struct MsiActiveScriptParse : IUnknown {
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI AddScriptlet(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *,
                                        const WCHAR *, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *) = 0;
    virtual HRESULT WINAPI ParseScriptText(const WCHAR *pstrCode, const WCHAR *pstrItemName, IUnknown *punkContext,
                                           const WCHAR *pstrDelimiter, DWORD_PTR dwSourceContextCookie,
                                           ULONG ulStartingLineNumber, DWORD dwFlags, VARIANT *pvarResult,
                                           EXCEPINFO *pexcepinfo) = 0;
};

static const GUID MSI_IID_IDispatch         = { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MSI_GUID_NULL             = {};
static const GUID MSI_CLSID_VBScript = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const GUID MSI_CLSID_JScript  = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const GUID MSI_IID_ActiveScript      = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID MSI_IID_ActiveScriptSite  = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#if TT_64
static const GUID MSI_IID_ActiveScriptParse = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID MSI_IID_ActiveScriptParse = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

struct MsiScriptSession : IDispatch {
    std::atomic<LONG> refs{1};
    Package *p;
    DWORD hpkg;
    MsiScriptSession(Package *pkg_, DWORD h_) : p(pkg_), hpkg(h_) {}
    virtual ~MsiScriptSession() = default;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        const GUID *iid = tt_refiid_ptr(riid);
        if (!iid || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
        if (*iid == IID_IUnknown || *iid == MSI_IID_IDispatch) { AddRef(); *ppv = static_cast<IDispatch *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)refs.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = (ULONG)refs.fetch_sub(1) - 1; if (!r) delete this; return r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *pct) override {
        if (pct) { if (!tt_mem_writable(pct, sizeof(*pct))) return E_POINTER; *pct = 0; }
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **pp) override {
        if (pp) { if (!tt_mem_writable(pp, sizeof(*pp))) return E_POINTER; *pp = nullptr; }
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT cNames, LCID, DISPID *ids) override {
        if (!names || !ids || !cNames) return E_INVALIDARG;
        size_t n_bytes = 0, id_bytes = 0;
        if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &n_bytes) || !tt_mem_readable(names, n_bytes)) return E_INVALIDARG;
        if (!tt::checked_mul((size_t)cNames, sizeof(DISPID), &id_bytes) || !tt_mem_writable(ids, id_bytes)) return E_POINTER;
        ustr n;
        if (!probe_wstr(names[0], n)) return E_INVALIDARG;
        static const struct { const char16_t *n; DISPID id; } map[] = {
            { u"Property", 1 }, { u"FeatureRequestState", 2 }, { u"FeatureCurrentState", 3 },
            { u"ComponentRequestState", 4 }, { u"ComponentCurrentState", 5 }, { u"DoAction", 6 },
            { u"EvaluateCondition", 7 }, { u"TargetPath", 8 }, { u"Language", 9 },
        };
        for (UINT i = 0; i < cNames; i++) ids[i] = -1;
        for (const auto &m : map) if (ieq(n, m.n)) { ids[0] = m.id; return S_OK; }
        return DISP_E_UNKNOWNNAME;
    }
    static bool deref_variant(const VARIANT &in, VARIANT &out) {
        out = in;
        if (out.vt != (VT_VARIANT | VT_BYREF)) return true;
        const VARIANT *fast = out.pvarVal;
        const VARIANT *slow = fast;
        bool advance_slow = false;
        for (;;) {
            if (!fast || !tt_mem_readable(fast, sizeof(VARIANT))) return false;
            out = *fast;
            if (out.vt != (VT_VARIANT | VT_BYREF)) return true;
            fast = out.pvarVal;
            if (advance_slow) {
                if (!slow || !tt_mem_readable(slow, sizeof(VARIANT)) || slow->vt != (VT_VARIANT | VT_BYREF)) return false;
                slow = slow->pvarVal;
            }
            advance_slow = !advance_slow;
            if (fast == slow) return false;
        }
    }
    static bool var_to_ustr(const VARIANT &in, ustr &out) {
        VARIANT v;
        if (!deref_variant(in, v)) return false;
        if (v.vt == VT_BSTR) {
            if (!v.bstrVal) { out.clear(); return true; }
            return probe_wstr(v.bstrVal, out);
        }
        if (v.vt == VT_EMPTY || v.vt == VT_NULL) { out.clear(); return true; }
        VARIANT tmp = {};
        auto vc = MSI_API("oleaut32", "VariantChangeType", HRESULT (WINAPI *)(VARIANT *, const VARIANT *, USHORT, VARTYPE));
        if (vc && vc(&tmp, &v, 0, VT_BSTR) >= 0) {
            out = tmp.bstrVal ? wz(tmp.bstrVal) : ustr();
            if (tmp.bstrVal) tt_SysFreeString(tmp.bstrVal);
            return true;
        }
        return false;
    }
    static bool var_to_i4(const VARIANT &in, int &out) {
        VARIANT v;
        if (!deref_variant(in, v)) return false;
        if (v.vt == VT_I4) { out = (int)v.lVal; return true; }
        if (v.vt == VT_I2) { out = (int)v.iVal; return true; }
        VARIANT tmp = {};
        auto vc = MSI_API("oleaut32", "VariantChangeType", HRESULT (WINAPI *)(VARIANT *, const VARIANT *, USHORT, VARTYPE));
        if (vc && vc(&tmp, &v, 0, VT_I4) >= 0) { out = (int)tmp.lVal; return true; }
        return false;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override {
        if (!p) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        constexpr HRESULT E_BADPARAM = (HRESULT)0x8002000Eu;
        constexpr HRESULT E_EXC = (HRESULT)0x80020009u;
        bool is_put = (flags & (4u /* DISPATCH_PROPERTYPUT */ | 8u /* DISPATCH_PROPERTYPUTREF */)) != 0;
        if (dp && !tt_mem_readable(dp, sizeof(DISPPARAMS))) return E_INVALIDARG;
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        UINT argc = dp ? dp->cArgs : 0;
        const VARIANT *args = dp ? dp->rgvarg : nullptr;
        if (argc) {
            size_t abytes = 0;
            if (!args || !tt::checked_mul((size_t)argc, sizeof(VARIANT), &abytes) || !tt_mem_readable(args, abytes))
                return E_INVALIDARG;
        }
        switch (id) {
        case 1: { /* Property(name) */
            if (is_put && argc >= 2) {
                ustr k, v;
                if (!var_to_ustr(args[1], k) || !var_to_ustr(args[0], v)) return DISP_E_TYPEMISMATCH;
                p->set_prop(k, v);
                return S_OK;
            }
            if (!is_put && argc >= 1) {
                ustr k;
                if (!var_to_ustr(args[0], k)) return DISP_E_TYPEMISMATCH;
                if (res) { res->vt = VT_BSTR; res->bstrVal = tt_SysAllocString(wc(p->prop(k))); }
                return S_OK;
            }
            return E_BADPARAM;
        }
        case 2: case 3: case 4: case 5: { /* Feature/Component Request/Current State */
            bool is_feat = (id == 2 || id == 3);
            bool is_req  = (id == 2 || id == 4);
            if (is_put && is_req && argc >= 2) {
                ustr k; int st = 0;
                if (!var_to_ustr(args[1], k) || !var_to_i4(args[0], st)) return DISP_E_TYPEMISMATCH;
                auto fn = (is_feat ? MSI_API("msi", "MsiSetFeatureStateW", UINT (WINAPI *)(DWORD, const WCHAR *, int)) : MSI_API("msi", "MsiSetComponentStateW", UINT (WINAPI *)(DWORD, const WCHAR *, int)));
                UINT r = fn ? fn(hpkg, wc(k), st) : E_FUNCTION_FAILED;
                return r == ERROR_SUCCESS ? S_OK : E_EXC;
            }
            if (!is_put && argc >= 1) {
                ustr k;
                if (!var_to_ustr(args[0], k)) return DISP_E_TYPEMISMATCH;
                int inst = IS_UNKNOWN, act = IS_UNKNOWN;
                auto fn = (is_feat ? MSI_API("msi", "MsiGetFeatureStateW", UINT (WINAPI *)(DWORD, const WCHAR *, int *, int *)) : MSI_API("msi", "MsiGetComponentStateW", UINT (WINAPI *)(DWORD, const WCHAR *, int *, int *)));
                UINT r = fn ? fn(hpkg, wc(k), &inst, &act) : E_FUNCTION_FAILED;
                if (r != ERROR_SUCCESS) return E_EXC;
                if (res) { res->vt = VT_I4; res->lVal = is_req ? act : inst; }
                return S_OK;
            }
            return E_BADPARAM;
        }
        case 6: { /* DoAction */
            if (argc < 1) return E_BADPARAM;
            ustr a;
            if (!var_to_ustr(args[0], a)) return DISP_E_TYPEMISMATCH;
            UINT r = p->do_action(a);
            int msi_rc = r == ERROR_SUCCESS ? 1 : r == E_INSTALL_USEREXIT ? 2 : r == E_INSTALL_FAILURE ? 3 : r == E_INSTALL_SUSPEND ? 4 : 0;
            if (res) { res->vt = VT_I4; res->lVal = msi_rc; }
            return S_OK;
        }
        case 7: { /* EvaluateCondition */
            if (argc < 1) return E_BADPARAM;
            ustr c;
            if (!var_to_ustr(args[0], c)) return DISP_E_TYPEMISMATCH;
            if (res) { res->vt = VT_I4; res->lVal = p->eval_condition(c); }
            return S_OK;
        }
        case 8: { /* TargetPath */
            if (is_put && argc >= 2) {
                ustr k, v;
                if (!var_to_ustr(args[1], k) || !var_to_ustr(args[0], v)) return DISP_E_TYPEMISMATCH;
                auto fn = MSI_API("msi", "MsiSetTargetPathW", UINT (WINAPI *)(DWORD, const WCHAR *, const WCHAR *));
                return (fn && fn(hpkg, wc(k), wc(v)) == ERROR_SUCCESS) ? S_OK : E_EXC;
            }
            if (!is_put && argc >= 1) {
                ustr k;
                if (!var_to_ustr(args[0], k)) return DISP_E_TYPEMISMATCH;
                if (res) { res->vt = VT_BSTR; res->bstrVal = tt_SysAllocString(wc(p->target_path(k))); }
                return S_OK;
            }
            return E_BADPARAM;
        }
        case 9: { /* Language */
            int v = 0; stoi_strict(p->prop(u"ProductLanguage"), v);
            if (res) { res->vt = VT_I4; res->lVal = v; }
            return S_OK;
        }
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
};

struct MsiScriptHostSite : MsiActiveScriptSite {
    std::atomic<LONG> refs{1};
    MsiScriptSession *sess;
    bool had_error = false;
    explicit MsiScriptHostSite(MsiScriptSession *s) : sess(s) { if (sess) sess->AddRef(); }
    virtual ~MsiScriptHostSite() { if (sess) sess->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        const GUID *iid = tt_refiid_ptr(riid);
        if (!iid || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
        if (*iid == IID_IUnknown || *iid == MSI_IID_ActiveScriptSite) { AddRef(); *ppv = static_cast<MsiActiveScriptSite *>(this); return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)refs.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = (ULONG)refs.fetch_sub(1) - 1; if (!r) delete this; return r; }
    HRESULT WINAPI GetLCID(LCID *plcid) override {
        if (plcid) { if (!tt_mem_writable(plcid, sizeof(*plcid))) return E_POINTER; *plcid = 0x0409; }
        return S_OK;
    }
    HRESULT WINAPI GetItemInfo(const WCHAR *name, DWORD mask, IUnknown **ppunk, ITypeInfo **ppti) override {
        if (ppti) { if (!tt_mem_writable(ppti, sizeof(*ppti))) return E_POINTER; *ppti = nullptr; }
        if (ppunk) { if (!tt_mem_writable(ppunk, sizeof(*ppunk))) return E_POINTER; *ppunk = nullptr; }
        ustr nm;
        if (name && !probe_wstr(name, nm)) return E_INVALIDARG;
        if (name && ieq(nm, u"Session") && (mask & 1 /* SCRIPTINFO_IUNKNOWN */) && ppunk && sess) {
            sess->AddRef();
            *ppunk = static_cast<IDispatch *>(sess);
            return S_OK;
        }
        return (HRESULT)0x8002802Bu /* TYPE_E_ELEMENTNOTFOUND */;
    }
    HRESULT WINAPI GetDocVersionString(BSTR *pbstr) override {
        if (pbstr) { if (!tt_mem_writable(pbstr, sizeof(*pbstr))) return E_POINTER; *pbstr = nullptr; }
        return E_NOTIMPL;
    }
    HRESULT WINAPI OnScriptTerminate(const VARIANT *, const EXCEPINFO *) override { return S_OK; }
    HRESULT WINAPI OnStateChange(LONG) override { return S_OK; }
    HRESULT WINAPI OnScriptError(IUnknown *) override { had_error = true; return S_OK; }
    HRESULT WINAPI OnEnterScript() override { return S_OK; }
    HRESULT WINAPI OnLeaveScript() override { return S_OK; }
};

[[gnu::noinline]] static UINT run_script_ca(Package *p, int base, const ustr &source, const ustr &target, bool resolved, bool ignore)
{
    bool is_vbs = (base % 2) == 0;
    struct ScriptSrc { ustr code, entry; };
    auto *src_raw = new (std::nothrow) ScriptSrc();
    if (!src_raw) return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
    {
        std::unique_ptr<ScriptSrc> init_src(src_raw);
        if (base == 37 || base == 38) {
            init_src->code = resolved ? target : p->format(target);
        } else if (base == 53 || base == 54) {
            init_src->code = resolved ? source : p->prop(source);
            init_src->entry = target;
        } else if (base == 5 || base == 6) {
            std::vector<Ptr<Record>> rows;
            Ptr<Record> prm = make_rec(1);
            if (prm) {
                prm->f[1] = Field::of(source);
                if (!p->db->run(u"SELECT `Data` FROM `Binary` WHERE `Name` = ?", prm.get(), &rows) && !rows.empty() && rows[0]->f[1].blob) {
                    const auto &d = rows[0]->f[1].blob->data;
                    if (d.size() >= 2 && d[0] == 0xFF && d[1] == 0xFE)
                        init_src->code.assign((const char16_t *)(d.data() + 2), (d.size() - 2) / 2);
                    else
                        init_src->code = ansi_to_u16(std::string((const char *)d.data(), d.size()).c_str());
                }
            }
            init_src->entry = target;
        } else { /* 21, 22: installed file */
            auto fi = p->file_index.find(source);
            if (fi != p->file_index.end()) {
                std::string up = unix_path(p->files[fi->second].target);
                struct stat st = {};
                int fd = open_reg_ro_nb(up, &st);
                if (fd >= 0 && st.st_size >= 0) {
                    tt::TryBuf raw;
                    std::unique_ptr<char[]> hbuf(new (std::nothrow) char[65536]);
                    char sbuf[2048];
                    char *buf = hbuf ? hbuf.get() : sbuf;
                    size_t bsz = hbuf ? 65536u : sizeof sbuf;
                    bool ok_rd = true;
                    for (;;) {
                        ssize_t n = read(fd, buf, bsz);
                        if (n > 0) {
                            if (!raw.append(buf, (size_t)n)) { ok_rd = false; break; }
                        } else if (n < 0 && errno == EINTR) continue;
                        else { if (n < 0) ok_rd = false; break; }
                    }
                    close(fd);
                    if (ok_rd && raw.size() >= 2 && (uint8_t)raw.data()[0] == 0xFF && (uint8_t)raw.data()[1] == 0xFE)
                        init_src->code.assign((const char16_t *)(raw.data() + 2), (raw.size() - 2) / 2);
                    else if (ok_rd && raw.size() && raw.append("", 1))
                        init_src->code = ansi_to_u16((const char *)raw.data());
                } else if (fd >= 0) {
                    close(fd);
                }
            }
            init_src->entry = target;
        }
        if (init_src->code.empty()) return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
        init_src.release();
    }
    tt_undo_left();
    struct SrcGuard {
        ScriptSrc *p;
        tt::UnwindUndo u;
        __attribute__((always_inline)) explicit SrcGuard(ScriptSrc *x)
            : p(x), u(x, [](void *q) { delete static_cast<ScriptSrc *>(q); }, false) {}
        __attribute__((always_inline)) ~SrcGuard() { u.end(); delete p; }
    } src(src_raw);
    MsiMtaGuard mta_guard;
    tt::CallRefs refs;
    auto cci = MSI_API("ole32", "CoCreateInstance", HRESULT (WINAPI *)(const GUID *, IUnknown *, DWORD, const GUID *, void **));
    if (!cci) return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
    MsiActiveScript *as = nullptr;
    HRESULT hr;
    GUID g_clsid = is_vbs ? MSI_CLSID_VBScript : MSI_CLSID_JScript;
    GUID g_iid_as = MSI_IID_ActiveScript;
    GUID g_iid_asp = MSI_IID_ActiveScriptParse;
    GUID g_iid_null = MSI_GUID_NULL;
    { tt::AppCall app; hr = cci(&g_clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &g_iid_as, (void **)&as); }
    if (hr < 0 || !as) return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
    refs.hold(as, [](void *x) { tt::com_release_safe(static_cast<MsiActiveScript *>(x)); });
    if (!tt_probe_com_slots(as, { 3, 5, 7, 8 })) return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
    MsiActiveScriptParse *asp = nullptr;
    { tt::AppCall app; hr = as->QueryInterface(g_iid_asp, (void **)&asp); }
    if (hr < 0 || !asp) return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
    refs.hold(asp, [](void *x) { tt::com_release_safe(static_cast<MsiActiveScriptParse *>(x)); });
    if (!tt_probe_com_slots(asp, { 3, 5 })) return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
    DWORD hi = handle_new(p);
    refs.hold((void *)(uintptr_t)hi, [](void *h_id) { handle_close((DWORD)(uintptr_t)h_id); });
    MsiScriptSession *sess = new (std::nothrow) MsiScriptSession(p, hi);
    if (sess) refs.hold(sess, [](void *x) {
        auto *s = static_cast<MsiScriptSession *>(x);
        s->p = nullptr;
        s->hpkg = 0;
        s->Release();
    });
    MsiScriptHostSite *site = sess ? new (std::nothrow) MsiScriptHostSite(sess) : nullptr;
    if (site) refs.hold(site, [](void *x) { static_cast<MsiScriptHostSite *>(x)->Release(); });
    UINT ret = E_INSTALL_FAILURE;
    if (sess && site) {
        refs.hold(as, [](void *x) {
            auto *a = static_cast<MsiActiveScript *>(x);
            if (tt_probe_com_slots(a, { 7 }, false)) { tt::AppCall app; a->Close(); }
        });
        int saved_ca_depth = 0;
        tt::UnwindUndo ca_undo(
            [&] { return (void *)(uintptr_t)(saved_ca_depth = ca_depth.get()); },
            [](void *up) { ca_depth.set((int)(uintptr_t)up); });
        struct CaDepthGuard {
            int saved; tt::UnwindUndo &u;
            CaDepthGuard(int s, tt::UnwindUndo &uu) : saved(s), u(uu) { ca_depth.set(saved + 1); }
            ~CaDepthGuard() { u.back(); ca_depth.set(saved); }
        } ca_guard(saved_ca_depth, ca_undo);
        auto stage_wstr = [](const WCHAR *s, size_t n) -> WCHAR * {
            size_t bytes = (n + 1) * sizeof(WCHAR);
            WCHAR *p = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
            if (p) memcpy(p, s, bytes);
            return p;
        };
        { tt::AppCall app; hr = as->SetScriptSite(site); }
        if (hr >= 0) { tt::AppCall app; hr = asp->InitNew(); }
        if (hr >= 0) {
            WCHAR *gsess = stage_wstr((const WCHAR *)u"Session", 7);
            if (!gsess) hr = E_OUTOFMEMORY;
            else {
                tt::UnwindUndo gsess_u(gsess, [](void *x) { tt_heap_free(x); });
                { tt::AppCall app; hr = as->AddNamedItem(gsess, 0x02 /* SCRIPTITEM_ISVISIBLE */); }
                gsess_u.end();
                tt_heap_free(gsess);
            }
        }
        auto free_excep = [](EXCEPINFO &ei) {
            if (ei.bstrSource) tt_SysFreeString(ei.bstrSource);
            if (ei.bstrDescription) tt_SysFreeString(ei.bstrDescription);
            if (ei.bstrHelpFile) tt_SysFreeString(ei.bstrHelpFile);
        };
        if (hr >= 0) {
            WCHAR *gcode = stage_wstr(wc(src.p->code), src.p->code.size());
            if (!gcode) hr = E_OUTOFMEMORY;
            else {
                tt::UnwindUndo gcode_u(gcode, [](void *x) { tt_heap_free(x); });
                EXCEPINFO ei = {};
                { tt::AppCall app; hr = asp->ParseScriptText(gcode, nullptr, nullptr, nullptr, 0, 0, 0, nullptr, &ei); }
                gcode_u.end();
                tt_heap_free(gcode);
                free_excep(ei);
            }
        }
        if (hr >= 0) { tt::AppCall app; hr = as->SetScriptState(2 /* SCRIPTSTATE_CONNECTED */); }
        if (hr >= 0 && !site->had_error) {
            ret = ERROR_SUCCESS;
            if (!src.p->entry.empty()) {
                IDispatch *disp = nullptr;
                HRESULT ghr = E_FAIL;
                if (tt_probe_com_slots(as, { 10 })) { tt::AppCall app; ghr = as->GetScriptDispatch(nullptr, &disp); }
                if (ghr >= 0 && disp) {
                    refs.hold(disp, [](void *x) { tt::com_release_safe(static_cast<IDispatch *>(x)); });
                    if (tt_probe_com_slots(disp, { 5, 6 })) {
                        WCHAR *nm = stage_wstr(wc(src.p->entry), src.p->entry.size());
                        if (!nm) ret = E_INSTALL_FAILURE;
                        else {
                            tt::UnwindUndo nm_u(nm, [](void *x) { tt_heap_free(x); });
                            WCHAR *nm_arg = nm;
                            DISPID did = -1;
                            HRESULT idhr;
                            { tt::AppCall app; idhr = disp->GetIDsOfNames(g_iid_null, &nm_arg, 1, 0x0409, &did); }
                            nm_u.end();
                            tt_heap_free(nm);
                            if (idhr >= 0) {
                                DISPPARAMS dp = {};
                                VARIANT vr = {};
                                EXCEPINFO ei = {};
                                { tt::AppCall app; hr = disp->Invoke(did, g_iid_null, 0x0409, 1 /* DISPATCH_METHOD */, &dp, &vr, &ei, nullptr); }
                                free_excep(ei);
                                if (hr < 0 || site->had_error) ret = E_INSTALL_FAILURE;
                                else {
                                    int rv = 1;
                                    if (MsiScriptSession::var_to_i4(vr, rv)) {
                                        if (rv == 0 || rv == 1) ret = ERROR_SUCCESS;
                                        else if (rv == 2) ret = E_INSTALL_USEREXIT;
                                        else if (rv == 4) ret = E_INSTALL_SUSPEND;
                                        else ret = E_INSTALL_FAILURE;
                                    }
                                    tt_VariantClear(&vr);
                                }
                            } else ret = E_INSTALL_FAILURE;
                        }
                    } else ret = E_INSTALL_FAILURE;
                    refs.undo(disp);
                } else ret = E_INSTALL_FAILURE;
            }
        }
    }
    return ignore ? ERROR_SUCCESS : ret;
}

/* resolved: Target is formatted and a property/directory Source is resolved already (deferred
 * actions get both when they are scheduled, as on Windows) */
static UINT run_custom(Package *p, const ustr &action, int type, const ustr &source, const ustr &target, bool resolved = false)
{
    Wow64Redir redir(custom_redir_off());
    int base = type & 0x3F;
    auto F = [&](const ustr &t) { return resolved ? t : p->format(t); };
    bool ignore = type & 0x40, async = type & 0x80;
    switch (base) {
    case 1: case 17: {   /* DLL: Binary table / installed file */
        ustr dll;
        bool temp = base == 1;
        if (base == 1) dll = binary_to_temp(p, source, "dll");
        else { tt::SysvScopedLock l(p->lock); auto fi = p->file_index.find(source); if (fi != p->file_index.end()) dll = p->files[fi->second].target; }
        if (dll.empty()) return ignore ? ERROR_SUCCESS : fail(p, u"Custom action " + action + u": the DLL is missing");
        if (async) {
            struct AsyncDllArg { Ptr<Package> pkg; ustr dll, target; bool ignore, temp; };
            auto *arg = new (std::nothrow) AsyncDllArg{ ref(p), dll, target, ignore, temp };
            if (!arg) {
                if (temp) MSI_K32("DeleteFileW", BOOL (WINAPI *)(const WCHAR *))(wc(dll));
                return ignore ? ERROR_SUCCESS : 14 /* ERROR_OUTOFMEMORY */;
            }
            auto entry_fn = +[](void *pv) WINAPI -> DWORD {
                std::unique_ptr<AsyncDllArg> a(static_cast<AsyncDllArg *>(pv));
                UINT r = run_dll(a->pkg.get(), a->dll, a->target, a->ignore);
                if (a->temp) k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW")(wc(a->dll));
                return r;
            };
            bool room_ok = false;
            {
                tt::SysvScopedLock l(p->lock);
                room_ok = tt::try_vec_grow(p->async_threads, p->async_threads.size() + 1u);
            }
            if (!room_ok) {
                if (temp) k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW")(wc(dll));
                delete arg;
                return ignore ? ERROR_SUCCESS : 14 /* ERROR_OUTOFMEMORY */;
            }
            DWORD tid = 0;
            void *th = k32<void *(WINAPI *)(void *, size_t, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("CreateThread")(
                nullptr, 0, entry_fn, arg, 0, &tid);
            if (!th) {
                if (temp) k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW")(wc(dll));
                delete arg;
                return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
            }
            bool tracked = false;
            {
                tt::SysvScopedLock l(p->lock);
                if (tt::try_vec_grow(p->async_threads, p->async_threads.size() + 1u)) {
                    p->async_threads.push_back(th);
                    tracked = true;
                }
            }
            if (!tracked) {
                k32<DWORD (WINAPI *)(void *, DWORD)>("WaitForSingleObject")(th, 30000);
                k32<BOOL (WINAPI *)(void *)>("CloseHandle")(th);
            }
            return ERROR_SUCCESS;
        }
        UINT r = run_dll(p, dll, target, ignore);
        if (temp) k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW")(wc(dll));
        return r;
    }
    case 2: {   /* EXE in the Binary table, Target = arguments */
        ustr exe = binary_to_temp(p, source, "exe");
        if (exe.empty()) return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
        UINT r = run_exe(p, u"\"" + exe + u"\" " + F(target), ustr(), async, ignore);
        if (!async) MSI_K32("DeleteFileW", BOOL (WINAPI *)(const WCHAR *))(wc(exe));
        return r;
    }
    case 18: {   /* EXE: installed file */
        ustr exe;
        {
            tt::SysvScopedLock l(p->lock);
            auto fi = p->file_index.find(source);
            if (fi == p->file_index.end()) return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
            exe = p->files[fi->second].target;
        }
        return run_exe(p, u"\"" + exe + u"\" " + F(target), ustr(), async, ignore);
    }
    case 34: {   /* EXE with a working directory: Target is the command line */
        ustr dir = resolved ? source : p->target_path(source);
        if (dir.empty() && !resolved) dir = p->prop(source);
        return run_exe(p, F(target), dir, async, ignore);
    }
    case 50: {   /* EXE named by a property */
        return run_exe(p, u"\"" + (resolved ? source : p->prop(source)) + u"\" " + F(target), ustr(), async, ignore);
    }
    case 19:     /* error message */
        p->log("Custom action %s: error %s", u8(action).c_str(), u8(F(target)).c_str());
        return fail(p, F(target));
    case 35: {   /* set a directory */
        ustr v = p->format(target);
        {
            tt::SysvScopedLock l(p->lock);
            p->dirs_resolved = false;
            p->dir_gen++;
            if (!p->in_deferred) {
                if (v.empty()) p->props.erase(source);
                else if (!pkg_map_set(p->props, source, v)) return 14 /* ERROR_OUTOFMEMORY */;
            }
            if (!pkg_map_set_bool(p->dir_set, source, !v.empty())) return 14 /* ERROR_OUTOFMEMORY */;
            for (auto &d : p->dirs) {
                d.second.resolved = false;
                ustr cur = d.second.parent;
                for (int hop = 0; hop < 64 && !cur.empty(); hop++) {
                    if (cur == source) {
                        if (!pkg_map_set_bool(p->dir_set, d.first, false)) return 14 /* ERROR_OUTOFMEMORY */;
                        break;
                    }
                    auto pit = p->dirs.find(cur);
                    if (pit == p->dirs.end() || pit->second.parent == cur) break;
                    cur = pit->second.parent;
                }
            }
        }
        return p->refresh_file_targets() ? ERROR_SUCCESS : 14 /* ERROR_OUTOFMEMORY */;
    }
    case 51:     /* set a property */
        p->set_prop(source, p->format(target));
        p->log("Custom action %s: %s = %s", u8(action).c_str(), u8(source).c_str(), u8(p->prop(source)).c_str());
        return ERROR_SUCCESS;
    case 5: case 6: case 21: case 22: case 37: case 38: case 53: case 54:
        return run_script_ca(p, base, source, target, resolved, ignore);
    case 7: case 23: case 39: { /* nested installation */
        ustr nested_path;
        if (base == 23) {
            ustr rel = resolved ? source : p->format(source);
            if (rel.size() >= 2 && rel[1] == u':') nested_path = rel;
            else {
                ustr sd = with_bs(p->prop(u"SourceDir"));
                if (sd.empty() && !p->package_path.empty()) {
                    ustr fp = full_path(p->package_path);
                    size_t sl = fp.find_last_of(u'\\');
                    if (sl != ustr::npos) sd = fp.substr(0, sl + 1);
                }
                nested_path = sd + rel;
            }
        } else if (base == 39) {
            UINT perr = 0;
            nested_path = product_maintenance_package(source, perr);
        }
        if (nested_path.empty()) return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
        int saved_ui = 5;
        {
            tt::SysvScopedLock l(ui_lock);
            saved_ui = ui.level;
            if ((ui.level & 0xF) > 3) ui.level = 3 /* INSTALLUILEVEL_BASIC */;
        }
        UINT r = install_package(nested_path, F(target));
        {
            tt::SysvScopedLock l(ui_lock);
            ui.level = saved_ui;
        }
        return ignore ? ERROR_SUCCESS : r;
    }
    default:
        p->log("Custom action %s: type %d is not supported", u8(action).c_str(), type);
        return ignore ? ERROR_SUCCESS : E_INSTALL_FAILURE;
    }
}

static UINT custom_action(Package *p, const ustr &action, bool &handled)
{
    handled = false;
    if (!has_table(p, "CustomAction")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    Ptr<Record> prm = make_rec(1);
    if (!prm) return 14 /* ERROR_OUTOFMEMORY */;
    prm->f[1] = Field::of(action);
    if (p->db->run(u"SELECT `Type`, `Source`, `Target` FROM `CustomAction` WHERE `Action` = ?", prm.get(), &rows) || rows.empty()) return ERROR_SUCCESS;
    handled = true;
    int type = rows[0]->integer(1);
    ustr source = rows[0]->str(2), target = rows[0]->str(3);
    if (type & 0x400) {   /* in-script: deferred, rollback (0x100) or commit (0x200) */
        if (p->in_deferred) return run_custom(p, action, type, source, target);
        std::map<ustr, ustr> dp;
        dp[u"CustomActionData"] = p->prop(action);
        int base = type & 0x3F;
        bool resolved = base != 1 && base != 17;   /* DLL entry points are not formatted */
        ustr src = source, tgt = target;
        if (resolved) {
            tgt = p->format(target);
            if (base == 50) src = p->prop(source);
            else if (base == 34) { src = p->target_path(source); if (src.empty()) src = p->prop(source); }
        }
        dp[u"ProductCode"] = p->prop(u"ProductCode");
        dp[u"UserSID"] = p->prop(u"UserSID");
        auto op = [p, action, type, src, tgt, dp, resolved]() -> UINT {
            p->deferred_props = dp;
            p->in_deferred = true;
            bool cancel = action_message(p, action) == 2 /* IDCANCEL */ && !p->rollback_mode;   /* a rollback runs to its end */
            UINT r = cancel ? E_INSTALL_USEREXIT : run_custom(p, action, type, src, tgt, resolved);
            p->in_deferred = false;
            return r == E_FUNCTION_NOT_CALLED || r == ERROR_NO_MORE_ITEMS ? (UINT)ERROR_SUCCESS : r;
        };
        if (type & 0x100) {
            /* rollback (msidbCustomActionTypeRollback): runs only when the installation is undone, and only when
             * the script got this far; its result is ignored. Capture raw Package* to avoid a self-ref cycle;
             * nested installations keep the package alive via outer->keep in rb_commit(). */
            auto rec = [p, op]() {
                p->rollback_mode = true;
                p->log("Rollback custom action: result %u", op());
                p->rollback_mode = false;
            };
            if (p->script_mode) p->script.push_back([p, rec]() { if (!p->rb_off) rb_push(rec); return (UINT)ERROR_SUCCESS; });
            else if (!p->rb_off) rb_push(rec);
            return ERROR_SUCCESS;
        }
        if (type & 0x200) p->commit_script.push_back(op);
        else if (p->script_mode) p->script.push_back(op);
        else return op();
        return ERROR_SUCCESS;
    }
    return run_custom(p, action, type, source, target);
}

/* ------------------------------------------------------------------ registration actions */

static UINT act_process_components(Package *p)
{
    for (auto &kv : p->comps) {
        const Comp c = kv.second;
        if (c.id.empty()) continue;
        if (c.action == IS_LOCAL || c.action == IS_SOURCE) {
            ustr kp;
            auto fi = p->file_index.find(c.keypath);
            if (c.action == IS_SOURCE) {
                ustr sdir = p->source_path(c.dir);
                ustr sd = with_bs(p->prop(u"SourceDir"));
                ustr rel = (!sd.empty() && sdir.size() >= sd.size() && ieq(sdir.substr(0, sd.size()), sd))
                    ? sdir.substr(sd.size()) : ustr();
                kp = u"01\\" + rel + (fi != p->file_index.end() ? p->files[fi->second].name : ustr());
            }
            else if (fi != p->file_index.end()) kp = p->files[fi->second].target;
            else if (c.attrs & 4) kp = u"02:\\" + c.keypath;   /* registry key path (simplified) */
            else kp = p->target_path(c.dir);
            schedule(p, [p, c, kp]() { register_component(p, c, kp, true); return (UINT)ERROR_SUCCESS; });
        } else if (c.action == IS_ABSENT || c.unregister) {
            schedule(p, [p, c]() { register_component(p, c, ustr(), false); return (UINT)ERROR_SUCCESS; });
        }
    }
    return ERROR_SUCCESS;
}

static bool all_features_gone(Package *p)
{
    for (auto &kv : p->features) {
        const Feature &f = kv.second;
        if (f.action == IS_LOCAL || f.action == IS_SOURCE) return false;
        if (f.action == IS_UNKNOWN && (f.installed == IS_LOCAL || f.installed == IS_SOURCE)) return false;
    }
    return true;
}

static UINT act_move_files(Package *p)
{
    if (!has_table(p, "MoveFile")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `Component_`, `SourceName`, `DestName`, `SourceFolder`, `DestFolder`, `Options` FROM `MoveFile`", rows);
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(1));
        if (c == p->comps.end() || c->second.action != IS_LOCAL) continue;
        ustr sname = long_name(r->str(2)), dname = long_name(r->str(3));
        ustr sprop = r->str(4), dprop = r->str(5);
        int opts = r->integer(6);
        ustr ddir = p->prop(dprop);
        if (ddir.empty()) ddir = p->target_path(dprop);
        ustr sdir = sprop.empty() ? ddir : p->prop(sprop);
        if (sdir.empty() && ieq(sprop, u"SourceDir")) sdir = p->source_path(u"TARGETDIR");
        if (sdir.empty() || ddir.empty()) continue;
        ddir = with_bs(ddir);
        bool do_move = (opts & 1) != 0;
        schedule(p, [p, sname, dname, sdir, ddir, do_move]() {
            auto copy = tt_copy_file_over;
            auto move = MSI_K32("MoveFileExW", BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD));
            auto transfer = [&](const ustr &from, const ustr &to) {
                if (!under_drive_c(from) || !under_drive_c(to, true) || !file_exists(from) || dir_exists(from)) return;
                make_dirs(ddir);
                if (!same_host_entry(from, to) && !prepare_overwrite_msi(to)) return;
                if (do_move) move(wc(from), wc(to), 3 /* MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED */);
                else copy(wc(from), wc(to), FALSE);
            };
            if (sname.empty()) {
                ustr from = sdir;
                while (ends_with_bs(from)) from.pop_back();
                if (dir_exists(from)) return (UINT)ERROR_SUCCESS;
                ustr fn = dname;
                if (fn.empty()) { size_t sl = from.find_last_of(u'\\'); fn = sl == ustr::npos ? from : from.substr(sl + 1); }
                if (!fn.empty() && safe_component(fn)) transfer(from, ddir + fn);
                return (UINT)ERROR_SUCCESS;
            }
            if (!safe_component(sname)) return (UINT)ERROR_SUCCESS;
            if (sname.find(u'*') != ustr::npos || sname.find(u'?') != ustr::npos) {
                ustr pat = with_bs(sdir) + sname;
                struct { DWORD attr; DWORD ct[2], at[2], wt[2], szh, szl, r0, r1; WCHAR name[260]; WCHAR alt[14]; } fd = {};
                void *hf = MSI_K32("FindFirstFileW", void *(WINAPI *)(const WCHAR *, void *))(wc(pat), &fd);
                if (hf && hf != (void *)(intptr_t)-1) {
                    std::vector<ustr> found;
                    do {
                        if (fd.attr & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */) continue;
                        ustr fn = wz(fd.name);
                        if (tt_is_safe_win_child_name(fn) && safe_component(fn)) found.push_back(fn);
                    } while (MSI_K32("FindNextFileW", BOOL (WINAPI *)(void *, void *))(hf, &fd));
                    const DWORD end = tt_get_last_error();
                    MSI_K32("FindClose", BOOL (WINAPI *)(void *))(hf);
                    if (end != ERROR_NO_MORE_FILES) return E_INSTALL_FAILURE;   /* not all of them are known: none is moved */
                    bool used_dname = false;
                    for (const ustr &fn : found) {
                        ustr out = (!dname.empty() && !used_dname) ? dname : fn;
                        if (!dname.empty()) used_dname = true;
                        if (safe_component(out)) transfer(with_bs(sdir) + fn, ddir + out);
                    }
                } else if (const DWORD e = tt_get_last_error(); tt_find_broke_off(e) && e != 5 /* ERROR_ACCESS_DENIED: as before, not recorded */) return E_INSTALL_FAILURE;   /* at the first name */
                return (UINT)ERROR_SUCCESS;
            }
            ustr from = with_bs(sdir) + sname;
            ustr out = dname.empty() ? sname : dname;
            if (safe_component(out)) transfer(from, ddir + out);
            return (UINT)ERROR_SUCCESS;
        });
    }
    return ERROR_SUCCESS;
}

static UINT act_publish_components(Package *p, bool remove)
{
    if (!has_table(p, "PublishComponent")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `ComponentId`, `Qualifier`, `Component_`, `AppData`, `Feature_` FROM `PublishComponent`", rows);
    ustr b85_prod = encode_base85_guid(product_code(p));
    bool m = p->per_machine();
    HKEY_ root = reg_root(m ? 2 : 1);
    ustr base = m ? ustr(u"Software\\Classes\\Installer\\Components\\") : ustr(u"Software\\Microsoft\\Installer\\Components\\");
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(3));
        if (c == p->comps.end()) continue;
        ustr sq = squash_guid(r->str(1));
        ustr qual = r->str(2);
        if (sq.empty() || qual.empty()) continue;
        ustr key = base + sq;
        if (remove) {
            if (!really_remove(p, c->second)) continue;
            schedule(p, [root, key, qual]() {
                reg_delete_value(root, key, qual);
                if (reg_key_empty(root, key)) reg_delete_tree(root, key);
                return (UINT)ERROR_SUCCESS;
            });
            continue;
        }
        if (c->second.action != IS_LOCAL && c->second.action != IS_SOURCE && c->second.action != IS_ADVERTISED) continue;
        ustr b85_comp = encode_base85_guid(c->second.id);
        ustr desc = b85_prod + r->str(5) + u">" + b85_comp;
        if (!r->null(4) && !r->str(4).empty()) desc += r->str(4);
        schedule(p, [root, key, qual, desc]() {
            LONG unreadable;
            std::vector<ustr> cur = reg_read_multi_sz(root, key, qual, 0, &unreadable);
            if (unreadable) return (UINT)ERROR_SUCCESS;
            if (std::none_of(cur.begin(), cur.end(), [&](const ustr &e) { return e == desc; })) cur.push_back(desc);
            ustr buf;
            for (auto &it : cur) { buf += it; buf.push_back(u'\0'); }
            buf.push_back(u'\0');
            reg_set(root, key, qual, 7, buf.c_str(), (DWORD)(buf.size() * 2));
            return (UINT)ERROR_SUCCESS;
        });
    }
    return ERROR_SUCCESS;
}

static UINT act_register_class_info(Package *p, bool remove)
{
    if (!has_table(p, "Class")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `CLSID`, `Context`, `Component_`, `ProgId_Default`, `Description`, `AppId_`, `FileTypeMask`, `DefInprocHandler`, `Argument` FROM `Class`", rows);
    HKEY_ hkcr = reg_root(0);
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(3));
        if (c == p->comps.end()) continue;
        DWORD view = comp_view(c->second);
        ustr clsid = r->str(1), ctx = r->str(2), progid = r->str(4), desc = r->str(5), appid = r->str(6), ftm = r->str(7), defh = r->str(8), arg = r->str(9);
        if (clsid.empty()) continue;
        ustr ckey = u"CLSID\\" + clsid;
        if (remove) {
            if (!really_remove(p, c->second)) continue;
            schedule(p, [hkcr, ckey, clsid, appid, ftm, view]() {
                reg_delete_tree(hkcr, ckey, view);
                if (!appid.empty()) reg_delete_tree(hkcr, u"AppID\\" + appid, view);
                if (!ftm.empty()) reg_delete_tree(hkcr, u"FileType\\" + clsid, view);
                return (UINT)ERROR_SUCCESS;
            });
            continue;
        }
        if (c->second.action != IS_LOCAL && c->second.action != IS_SOURCE && c->second.action != IS_ADVERTISED) continue;
        auto fi = p->file_index.find(c->second.keypath);
        ustr target = fi != p->file_index.end() ? p->files[fi->second].target : p->target_path(c->second.dir);
        if (!arg.empty()) target += u" " + p->format(arg);
        schedule(p, [hkcr, ckey, clsid, ctx, progid, desc, appid, ftm, defh, target, view]() {
            reg_set_str(hkcr, ckey, ustr(), desc, view);
            if (!ctx.empty()) reg_set_str(hkcr, ckey + u"\\" + ctx, ustr(), target, view);
            if (!progid.empty()) reg_set_str(hkcr, ckey + u"\\ProgID", ustr(), progid, view);
            if (!appid.empty()) {
                reg_set_str(hkcr, ckey, u"AppID", appid, view);
                reg_set(hkcr, u"AppID\\" + appid, ustr(), 0, nullptr, (DWORD)-1, view);
            }
            if (!ftm.empty()) {
                int idx = 0;
                for (size_t a = 0; a <= ftm.size();) {
                    size_t b = ftm.find(u';', a);
                    if (b == ustr::npos) b = ftm.size();
                    ustr seg = ftm.substr(a, b - a);
                    if (!seg.empty()) reg_set_str(hkcr, u"FileType\\" + clsid, itos(idx++), seg, view);
                    a = b + 1;
                }
            }
            if (!defh.empty()) {
                if (defh == u"1") {
                    reg_set_str(hkcr, ckey + u"\\InprocHandler", ustr(), u"ole.dll", view);
                } else if (defh == u"2") {
                    reg_set_str(hkcr, ckey + u"\\InprocHandler32", ustr(), u"ole32.dll", view);
                } else if (defh == u"3") {
                    reg_set_str(hkcr, ckey + u"\\InprocHandler", ustr(), u"ole.dll", view);
                    reg_set_str(hkcr, ckey + u"\\InprocHandler32", ustr(), u"ole32.dll", view);
                } else {
                    reg_set_str(hkcr, ckey + u"\\InprocHandler32", ustr(), defh, view);
                }
            }
            return (UINT)ERROR_SUCCESS;
        });
    }
    return ERROR_SUCCESS;
}

static UINT act_register_progid_info(Package *p, bool remove)
{
    if (!has_table(p, "ProgId")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> prows;
    query(p, "SELECT `ProgId`, `ProgId_Parent`, `Class_`, `Description` FROM `ProgId`", prows);
    std::set<ustr> active_classes, active_ext_progids;
    if (has_table(p, "Class")) {
        std::vector<Ptr<Record>> crows;
        query(p, "SELECT `CLSID`, `Component_`, `ProgId_Default` FROM `Class`", crows);
        for (auto &cr : crows) {
            if (cr->null(3) || cr->str(3).empty()) continue;
            auto c = p->comps.find(cr->str(2));
            if (c == p->comps.end()) continue;
            bool ok = remove ? really_remove(p, c->second)
                             : (c->second.action == IS_LOCAL || c->second.action == IS_SOURCE || c->second.action == IS_ADVERTISED);
            if (ok) active_classes.insert(upper(cr->str(1)));
        }
    }
    if (has_table(p, "Extension")) {
        std::vector<Ptr<Record>> erows;
        query(p, "SELECT `Component_`, `ProgId_` FROM `Extension`", erows);
        for (auto &er : erows) {
            auto c = p->comps.find(er->str(1));
            if (c == p->comps.end()) continue;
            bool ok = remove ? really_remove(p, c->second)
                             : (c->second.action == IS_LOCAL || c->second.action == IS_SOURCE || c->second.action == IS_ADVERTISED);
            if (ok && !er->null(2) && !er->str(2).empty()) active_ext_progids.insert(er->str(2));
        }
    }
    std::map<ustr, std::tuple<ustr, ustr, ustr>> pmap;
    for (auto &r : prows) pmap[r->str(1)] = { r->str(2), r->str(3), r->str(4) };
    auto is_active = [&](const ustr &pid) {
        std::set<ustr> vis;
        ustr cur = pid;
        while (!cur.empty() && !vis.count(cur)) {
            size_t vneed = 0;
            if (!tt::checked_mul(cur.size(), sizeof(char16_t), &vneed) ||
                !tt::checked_add(vneed, sizeof(ustr) + 64u, &vneed) ||
                !tt::try_alloc_probe(vneed))
                return false;
            vis.insert(cur);
            if (active_ext_progids.count(cur)) return true;
            auto it = pmap.find(cur);
            if (it == pmap.end()) return false;
            const ustr &cls = std::get<1>(it->second);
            if (!cls.empty() && active_classes.count(upper(cls))) return true;
            cur = std::get<0>(it->second);
        }
        return false;
    };
    HKEY_ hkcr = reg_root(0);
    for (auto &r : prows) {
        ustr pid = r->str(1), parent = r->str(2), cls = r->str(3), desc = r->str(4);
        if (pid.empty() || !is_active(pid)) continue;
        if (remove) {
            schedule(p, [hkcr, pid]() { reg_delete_tree(hkcr, pid); return (UINT)ERROR_SUCCESS; });
        } else {
            schedule(p, [hkcr, pid, parent, cls, desc]() {
                reg_set_str(hkcr, pid, ustr(), desc);
                if (!cls.empty()) reg_set_str(hkcr, pid + u"\\CLSID", ustr(), cls);
                if (!parent.empty()) reg_set_str(hkcr, pid + u"\\CurVer", ustr(), parent);
                return (UINT)ERROR_SUCCESS;
            });
        }
    }
    return ERROR_SUCCESS;
}

static UINT act_register_extension_info(Package *p, bool remove)
{
    if (!has_table(p, "Extension")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows, vrows;
    query(p, "SELECT `Extension`, `Component_`, `ProgId_`, `MIME_` FROM `Extension`", rows);
    if (has_table(p, "Verb"))
        query(p, "SELECT `Extension_`, `Verb`, `Command`, `Argument` FROM `Verb`", vrows);
    HKEY_ hkcr = reg_root(0);
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(2));
        if (c == p->comps.end()) continue;
        ustr ext = r->str(1), progid = r->str(3), mime = r->str(4);
        if (ext.empty()) continue;
        ustr ekey = u"." + ext;
        if (remove) {
            if (!really_remove(p, c->second)) continue;
            schedule(p, [hkcr, ekey, progid]() {
                reg_delete_tree(hkcr, ekey);
                if (!progid.empty()) reg_delete_tree(hkcr, progid);
                return (UINT)ERROR_SUCCESS;
            });
            continue;
        }
        if (c->second.action != IS_LOCAL && c->second.action != IS_SOURCE && c->second.action != IS_ADVERTISED) continue;
        auto fi = p->file_index.find(c->second.keypath);
        ustr target = fi != p->file_index.end() ? p->files[fi->second].target : p->target_path(c->second.dir);
        std::vector<std::tuple<ustr, ustr, ustr>> verbs;
        for (auto &vr : vrows)
            if (ieq(vr->str(1), ext)) verbs.push_back({ vr->str(2), vr->str(3), p->format(vr->str(4)) });
        schedule(p, [hkcr, ekey, progid, mime, target, verbs]() {
            if (!progid.empty()) reg_set_str(hkcr, ekey, ustr(), progid);
            else reg_set(hkcr, ekey, ustr(), 0, nullptr, (DWORD)-1);
            if (!mime.empty()) reg_set_str(hkcr, ekey, u"Content Type", mime);
            if (!progid.empty()) {
                for (const auto &v : verbs) {
                    ustr vkey = progid + u"\\shell\\" + std::get<0>(v);
                    if (!std::get<1>(v).empty()) reg_set_str(hkcr, vkey, ustr(), std::get<1>(v));
                    ustr cmd = u"\"" + target + u"\"";
                    if (!std::get<2>(v).empty()) cmd += u" " + std::get<2>(v);
                    reg_set_str(hkcr, vkey + u"\\command", ustr(), cmd);
                }
            }
            return (UINT)ERROR_SUCCESS;
        });
    }
    return ERROR_SUCCESS;
}

static UINT act_register_mime_info(Package *p, bool remove)
{
    if (!has_table(p, "MIME")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows, erows;
    query(p, "SELECT `ContentType`, `Extension_`, `CLSID` FROM `MIME`", rows);
    if (has_table(p, "Extension"))
        query(p, "SELECT `Extension`, `Component_` FROM `Extension`", erows);
    HKEY_ hkcr = reg_root(0);
    for (auto &r : rows) {
        ustr ct = r->str(1), ext = r->str(2), clsid = r->str(3);
        if (ct.empty()) continue;
        bool active = false;
        for (auto &er : erows) {
            if (!ieq(er->str(1), ext)) continue;
            auto c = p->comps.find(er->str(2));
            if (c == p->comps.end()) continue;
            if (remove ? really_remove(p, c->second)
                       : (c->second.action == IS_LOCAL || c->second.action == IS_SOURCE || c->second.action == IS_ADVERTISED))
                active = true;
        }
        if (!active) continue;
        ustr mkey = u"MIME\\Database\\Content Type\\" + ct;
        if (remove) {
            schedule(p, [hkcr, mkey]() { reg_delete_tree(hkcr, mkey); return (UINT)ERROR_SUCCESS; });
        } else {
            schedule(p, [hkcr, mkey, ext, clsid]() {
                if (!ext.empty()) reg_set_str(hkcr, mkey, u"Extension", u"." + ext);
                else reg_set(hkcr, mkey, ustr(), 0, nullptr, (DWORD)-1);
                if (!clsid.empty()) reg_set_str(hkcr, mkey, u"CLSID", clsid);
                return (UINT)ERROR_SUCCESS;
            });
        }
    }
    return ERROR_SUCCESS;
}

static UINT act_register_user(Package *p)
{
    schedule(p, [p]() { register_user(p); return (UINT)ERROR_SUCCESS; });
    return ERROR_SUCCESS;
}
static UINT act_register_product(Package *p)
{
    if (all_features_gone(p)) {
        schedule(p, [p]() { unregister_product(p); rb_note_registered(&p->rb); return (UINT)ERROR_SUCCESS; });
        return ERROR_SUCCESS;
    }
    schedule(p, [p]() { register_product(p); rb_note_registered(&p->rb); return (UINT)ERROR_SUCCESS; });
    return ERROR_SUCCESS;
}
static UINT act_publish_features(Package *p)
{
    if (!p->prop(u"REMOVE").empty() && all_features_gone(p)) return ERROR_SUCCESS;
    schedule(p, [p]() { publish_features(p); return (UINT)ERROR_SUCCESS; });
    return ERROR_SUCCESS;
}
static UINT act_publish_product(Package *p)
{
    if (!p->prop(u"REMOVE").empty() && all_features_gone(p)) return ERROR_SUCCESS;
    schedule(p, [p]() { publish_product(p); return (UINT)ERROR_SUCCESS; });
    return ERROR_SUCCESS;
}
static UINT act_typelibs(Package *p, bool unreg)
{
    if (!has_table(p, "TypeLib")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `LibID`, `Language`, `Component_`, `Version`, `Directory_` FROM `TypeLib`", rows);
    for (auto &r : rows) {
        auto c = p->comps.find(r->str(3));
        if (c == p->comps.end()) continue;
        if (unreg ? (c->second.action != IS_ABSENT)
                  : (c->second.action != IS_LOCAL && c->second.action != IS_SOURCE)) continue;
        auto fi = p->file_index.find(c->second.keypath);
        if (fi == p->file_index.end()) continue;
        ustr target = p->files[fi->second].target;
        if (target.empty()) continue;
        ustr help = r->str(5).empty() ? ustr() : p->target_path(r->str(5));
        ustr libid = r->str(1);
        int lang = r->null(2) ? 0 : r->integer(2);
        int ver = r->null(4) ? -1 : r->integer(4);
        bool per_user = !p->per_machine();
        schedule(p, [target, help, libid, lang, ver, unreg, per_user]() {
            auto load_tl = MSI_API("oleaut32", "LoadTypeLibEx", HRESULT (WINAPI *)(const WCHAR *, DWORD, ITypeLib **));
            if (!load_tl) return (UINT)ERROR_SUCCESS;
            ITypeLib *tl = nullptr;
            HRESULT hr = load_tl(wc(target), 2 /* REGKIND_NONE */, &tl);
            if (!unreg) {
                if (hr >= 0 && tl) {
                    auto reg_tl = (per_user ? MSI_API("oleaut32", "RegisterTypeLibForUser", HRESULT (WINAPI *)(ITypeLib *, const WCHAR *, const WCHAR *)) : MSI_API("oleaut32", "RegisterTypeLib", HRESULT (WINAPI *)(ITypeLib *, const WCHAR *, const WCHAR *)));
                    if (reg_tl) reg_tl(tl, wc(target), help.empty() ? nullptr : wc(help));
                    tl->Release();
                }
            } else {
                auto unreg_tl = (per_user ? MSI_API("oleaut32", "UnRegisterTypeLibForUser", HRESULT (WINAPI *)(const GUID *, WORD, WORD, LCID, int)) : MSI_API("oleaut32", "UnRegisterTypeLib", HRESULT (WINAPI *)(const GUID *, WORD, WORD, LCID, int)));
                if (unreg_tl) {
                    if (hr >= 0 && tl) {
                        TLIBATTR *attr = nullptr;
                        if (tl->GetLibAttr(&attr) >= 0 && attr) {
                            unreg_tl(&attr->guid, attr->wMajorVerNum, attr->wMinorVerNum, attr->lcid, attr->syskind);
                            tl->ReleaseTLibAttr(attr);
                        }
                        tl->Release();
                    } else if (ver >= 0) {
                        GUID g = {};
                        auto clsid = MSI_API("ole32", "CLSIDFromString", HRESULT (WINAPI *)(const WCHAR *, GUID *));
                        if (clsid && clsid(wc(libid), &g) >= 0) {
                            WORD maj = (WORD)((ver >> 8) & 0xff), min = (WORD)(ver & 0xff);
                            unreg_tl(&g, maj, min, (LCID)lang, TT_64 ? 3 /* SYS_WIN64 */ : 1 /* SYS_WIN32 */);
                        }
                    }
                } else if (tl) tl->Release();
            }
            return (UINT)ERROR_SUCCESS;
        });
    }
    return ERROR_SUCCESS;
}

static UINT act_unpublish_product(Package *p)
{
    if (all_features_gone(p)) schedule(p, [p]() { unregister_product(p); return (UINT)ERROR_SUCCESS; });
    return ERROR_SUCCESS;
}

static UINT act_selfreg(Package *p, bool unreg)
{
    if (!has_table(p, "SelfReg")) return ERROR_SUCCESS;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `File_` FROM `SelfReg`", rows);
    for (auto &r : rows) {
        auto fi = p->file_index.find(r->str(1));
        if (fi == p->file_index.end()) continue;
        const File &f = p->files[fi->second];
        auto c = p->comps.find(f.comp);
        if (c == p->comps.end() || (unreg ? !really_remove(p, c->second) : c->second.action != IS_LOCAL)) continue;
        ustr target = f.target;
        if (target.empty() || !under_drive_c(target)) continue;
        schedule(p, [target, unreg]() {
            HMODULE hm = MSI_K32("LoadLibraryW", HMODULE (WINAPI *)(const WCHAR *))(wc(target));
            if (hm) {
                auto fn = (HRESULT (WINAPI *)())MSI_K32("GetProcAddress", void *(WINAPI *)(HMODULE, const char *))(hm, unreg ? "DllUnregisterServer" : "DllRegisterServer");
                if (fn && tt_code_callable((const void *)fn)) {
                    DWORD ex = 0;
                    tt_seh_guard([](void *a) { tt::AppCall app; ((HRESULT (WINAPI *)())a)(); }, (void *)fn, nullptr, nullptr, &ex);
                }
                MSI_K32("FreeLibrary", BOOL (WINAPI *)(HMODULE))(hm);
            }
            return (UINT)ERROR_SUCCESS;
        });
    }
    return ERROR_SUCCESS;
}

static UINT act_validate_product_id(Package *p)
{
    if (!p->prop(u"ProductID").empty()) return ERROR_SUCCESS;
    ustr tmpl = p->prop(u"PIDTemplate"), key = p->prop(u"PIDKEY");
    if (!tmpl.empty() && !key.empty()) p->set_prop(u"ProductID", key);
    return ERROR_SUCCESS;
}

static UINT act_odbc(Package *p, bool remove)
{
    typedef BOOL (WINAPI *inst_drv_t)(const WCHAR *, const WCHAR *, WCHAR *, WORD, WORD *, WORD, DWORD *);
    typedef BOOL (WINAPI *rem_drv_t)(const WCHAR *, BOOL, DWORD *);
    typedef BOOL (WINAPI *inst_tr_t)(const WCHAR *, const WCHAR *, WCHAR *, WORD, WORD *, WORD, DWORD *);
    typedef BOOL (WINAPI *rem_tr_t)(const WCHAR *, DWORD *);
    if (has_table(p, "ODBCDriver")) {
        std::vector<Ptr<Record>> rows;
        query(p, "SELECT `Driver`, `Component_`, `Description`, `File_`, `File_Setup` FROM `ODBCDriver`", rows);
        for (auto &r : rows) {
            auto c = p->comps.find(r->str(2));
            if (c == p->comps.end() || (remove ? !really_remove(p, c->second) : c->second.action != IS_LOCAL)) continue;
            ustr desc = r->str(3);
            if (desc.empty()) continue;
            if (remove) {
                schedule(p, [desc]() {
                    DWORD usage = 0;
                    if (auto fn = MSI_API("odbccp32", "SQLRemoveDriverW", rem_drv_t)) fn(wc(desc), FALSE, &usage);
                    return (UINT)ERROR_SUCCESS;
                });
            } else {
                auto fi = p->file_index.find(r->str(4));
                if (fi == p->file_index.end()) continue;
                ustr drv_file = p->files[fi->second].target;
                ustr setup_file = drv_file;
                if (!r->null(5)) {
                    auto si = p->file_index.find(r->str(5));
                    if (si != p->file_index.end()) setup_file = p->files[si->second].target;
                }
                ustr dir = p->target_path(c->second.dir);
                ustr spec = desc; spec.push_back(u'\0');
                spec += u"Driver=" + drv_file; spec.push_back(u'\0');
                spec += u"Setup=" + setup_file; spec.push_back(u'\0');
                spec.push_back(u'\0');
                schedule(p, [spec, dir]() {
                    size_t cap = dir.size() + 32u;
                    if (cap < 1024u) cap = 1024u;
                    if (cap > 65535u) cap = 65535u;
                    std::vector<WCHAR> out;
                    if (!tt::try_vec_grow(out, cap)) return 14u /* ERROR_OUTOFMEMORY */;
                    out.assign(cap, 0);
                    WORD out_len = 0; DWORD usage = 0;
                    if (auto fn = MSI_API("odbccp32", "SQLInstallDriverExW", inst_drv_t))
                        fn((const WCHAR *)spec.data(), dir.empty() ? nullptr : wc(dir), out.data(), (WORD)cap, &out_len, 2, &usage);
                    return (UINT)ERROR_SUCCESS;
                });
            }
        }
    }
    if (has_table(p, "ODBCTranslator")) {
        std::vector<Ptr<Record>> rows;
        query(p, "SELECT `Translator`, `Component_`, `Description`, `File_`, `File_Setup` FROM `ODBCTranslator`", rows);
        for (auto &r : rows) {
            auto c = p->comps.find(r->str(2));
            if (c == p->comps.end() || (remove ? !really_remove(p, c->second) : c->second.action != IS_LOCAL)) continue;
            ustr desc = r->str(3);
            if (desc.empty()) continue;
            if (remove) {
                schedule(p, [desc]() {
                    DWORD usage = 0;
                    if (auto fn = MSI_API("odbccp32", "SQLRemoveTranslatorW", rem_tr_t)) fn(wc(desc), &usage);
                    return (UINT)ERROR_SUCCESS;
                });
            } else {
                auto fi = p->file_index.find(r->str(4));
                if (fi == p->file_index.end()) continue;
                ustr tr_file = p->files[fi->second].target;
                ustr setup_file = tr_file;
                if (!r->null(5)) {
                    auto si = p->file_index.find(r->str(5));
                    if (si != p->file_index.end()) setup_file = p->files[si->second].target;
                }
                ustr dir = p->target_path(c->second.dir);
                ustr spec = desc; spec.push_back(u'\0');
                spec += u"Translator=" + tr_file; spec.push_back(u'\0');
                spec += u"Setup=" + setup_file; spec.push_back(u'\0');
                spec.push_back(u'\0');
                schedule(p, [spec, dir]() {
                    size_t cap = dir.size() + 32u;
                    if (cap < 1024u) cap = 1024u;
                    if (cap > 65535u) cap = 65535u;
                    std::vector<WCHAR> out;
                    if (!tt::try_vec_grow(out, cap)) return 14u /* ERROR_OUTOFMEMORY */;
                    out.assign(cap, 0);
                    WORD out_len = 0; DWORD usage = 0;
                    if (auto fn = MSI_API("odbccp32", "SQLInstallTranslatorExW", inst_tr_t))
                        fn((const WCHAR *)spec.data(), dir.empty() ? nullptr : wc(dir), out.data(), (WORD)cap, &out_len, 2, &usage);
                    return (UINT)ERROR_SUCCESS;
                });
            }
        }
    }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ actions */

UINT Package::do_action(const ustr &a)
{
    ActionRedir redir;
    tt::UnwindUndo mw_undo(
        [] { return (void *)(uintptr_t)machine_writes.get(); },
        [](void *up) { machine_writes.set((int)(uintptr_t)up); });
    MachineWrites machine_(per_machine());
    static const char *const nothing[] = {
        "FileCost", "InstallValidate", "AllocateRegistrySpace", "ResolveSource", "IsolateComponents",
        "MigrateFeatureStates", "UnpublishFeatures", "UnpublishProduct", "CCPSearch", "RMCCPSearch",
        "InstallSFPCatalogFile", "BindImage", "PublishComponents", "UnpublishComponents", "DisableRollback",
        "InstallAdminPackage", "SetODBCFolders",
        "MsiConfigureServices", "RegisterComPlus", "UnregisterComPlus", "RegisterClassInfo", "UnregisterClassInfo", "RegisterProgIdInfo", "UnregisterProgIdInfo",
        "RegisterExtensionInfo", "UnregisterExtensionInfo", "RegisterMIMEInfo", "UnregisterMIMEInfo",
        "PatchFiles", "InstallFiles_", "CreateRegistryValues",
        "LaunchConditions_", "MsiProcessDrivers", "MsiRemoveDrivers", "ScheduleReboot_", "Rollback", "RollbackCleanup", "ForceReboot_", "SelfRegModules_",
        "RemoveDuplicateFiles_", "InstallExecuteAgain_", "SxsInstallCA", nullptr };
    ustr pc;
    tt::UnwindUndo journal_undo(
        [] { return (void *)journal.get(); },
        [](void *up) { journal.set((Journal *)up); });
    PkgJournalScope journal_(rb_off ? nullptr : &rb);
    if (a == u"Rollback") {   /* the sequence failed or was cancelled: undo what it did, newest first */
        script.clear();
        commit_script.clear();
        if (rb.undo.empty()) return ERROR_SUCCESS;
        /* its ActionStart, as Windows' (bug, review 182 F11: none was sent; WiX/Burn UIs show it) */
        Ptr<Record> r = make_rec(3);
        if (r) {
            r->f[0] = Field::of(S("Action [Time]: [1]. [2]"));
            r->f[1] = Field::of(a);
            r->f[2] = Field::of(S("Rolling back action:"));
            message(0x08000000 /* INSTALLMESSAGE_ACTIONSTART */, r.get());
        }
        log("Rollback: undoing %zu changes", rb.undo.size());
        rb_replay(rb, this);
        return ERROR_SUCCESS;
    }
    ustr prev_action = current_action;
    current_action = a;
    struct Restore { ustr &v, old; ~Restore() { v = old; } } restore_{ current_action, prev_action };
    if (action_message(this, a) == 2 /* IDCANCEL */) return E_INSTALL_USEREXIT;
    auto send_action_info = [&](const ustr &name, const ustr &rc_val, bool start) {
        Ptr<Record> ir = make_rec(2);
        if (!ir) return;
        ir->f[0] = Field::of(start ? ustr(u"Action start [Time]: [1].") : ustr(u"Action ended [Time]: [1]. Return value [2]."));
        ir->f[1] = Field::of(name);
        if (!rc_val.empty()) ir->f[2] = Field::of(rc_val);
        message(0x04000000 /* INSTALLMESSAGE_INFO */, ir.get());
    };
    auto msi_rc_str = [](UINT r) -> ustr {
        if (r == ERROR_SUCCESS || r == ERROR_NO_MORE_ITEMS) return u"1";
        if (r == E_FUNCTION_NOT_CALLED) return u"0";
        if (r == E_INSTALL_USEREXIT) return u"2";
        if (r == E_INSTALL_SUSPEND) return u"4";
        return u"3";
    };
    send_action_info(a, last_action_rc, true);
    bool skip_end_info = false;
    ustr custom_end_rc;
    auto run_exec_install = [&]() -> UINT {
        last_action_rc.clear();
        if (action_message(this, u"INSTALL") == 2) return E_INSTALL_USEREXIT;
        send_action_info(u"INSTALL", ustr(), true);
        {
            Ptr<Record> sr = make_rec(2);
            if (sr) { sr->f[2] = Field::of(prop(u"ProductCode")); message(0x11000000 /* INSTALLMESSAGE_INSTALLSTART */, sr.get()); }
        }
        UINT r = sequence(u"InstallExecuteSequence");
        ustr rc_s = msi_rc_str(r);
        last_action_rc = rc_s;
        send_action_info(u"INSTALL", rc_s, false);
        {
            Ptr<Record> er = make_rec(3);
            if (er) { er->f[2] = Field::of(prop(u"ProductCode")); er->f[3] = Field::of(rc_s); message(0x12000000 /* INSTALLMESSAGE_INSTALLEND */, er.get()); }
        }
        return r;
    };
    auto dispatch = [&]() -> UINT {
    if (a == u"INSTALL") {
        if ((ui_level & 0xF) >= 4 && db && db->has_table(u"InstallUISequence")) {
            ustr bp = !package_path.empty() ? package_path : (db ? db->path : ustr());
            if (!bp.empty()) {
                ustr fp = full_path(bp);
                size_t sl = fp.find_last_of(u'\\');
                if (sl != ustr::npos) {
                    ustr sd = fp.substr(0, sl + 1);
                    if (prop(u"SourceDir").empty()) set_prop(u"SourceDir", sd);
                    if (prop(u"SOURCEDIR").empty()) set_prop(u"SOURCEDIR", sd);
                }
            }
            return sequence(u"InstallUISequence");
        }
        send_ui_open_msgs(this, true, true);
        UINT r = run_exec_install();
        send_ui_commondata(this, 2, u"0", ustr(), true);
        send_ui_commondata(this, 2, u"1", ustr(), true);
        return r;
    }
    if (a == u"ADMIN") {
        static const char *const sys_dirs[] = { "ProgramFilesFolder", "ProgramFiles64Folder", "CommonFilesFolder", "CommonFiles64Folder",
            "WindowsFolder", "SystemFolder", "System64Folder", "System16Folder", "AppDataFolder", "LocalAppDataFolder", "CommonAppDataFolder",
            "DesktopFolder", "ProgramMenuFolder", "StartMenuFolder", "StartupFolder", "PersonalFolder", "FontsFolder", "TempFolder",
            "FavoritesFolder", "TemplateFolder", "SendToFolder", nullptr };
        std::vector<ustr> sys_dir_names;
        for (int i = 0; sys_dirs[i]; i++) sys_dir_names.push_back(S(sys_dirs[i]));
        {
            tt::SysvScopedLock l(lock);
            dirs_resolved = false;
            dir_gen++;
            for (const auto &dn : sys_dir_names) {
                if (dirs.count(dn)) (void)pkg_map_set_bool(dir_set, dn, false);
            }
            for (auto &dk : dirs) dk.second.resolved = false;
        }
        if ((ui_level & 0xF) >= 4 && db && db->has_table(u"AdminUISequence"))
            return sequence(u"AdminUISequence");
        return sequence(u"AdminExecuteSequence");
    }
    if (a == u"ExecuteAction") {
        send_ui_open_msgs(this, true, false);
        ustr act = prop(u"EXECUTEACTION");
        if (act.empty()) act = u"INSTALL";
        UINT r;
        if (act == u"INSTALL") r = run_exec_install();
        else { last_action_rc.clear(); r = do_action(act); }
        send_ui_commondata(this, 2, u"0", ustr(), true);
        send_ui_commondata(this, 2, u"1", ustr(), true);
        return r;
    }
    if (a == u"DisableRollback") {
        /* from its place in the script: what the script does before it is still undone, its rollback actions run
         * (bug, review 182 F4: rollback was off from scheduling on, so for the whole script) */
        /* the property at once, as Windows sets it when the action runs in the sequence: conditions after it see it
         * (review 189 L1) */
        set_prop(u"RollbackDisabled", u"1");
        auto off = [this]() { disable_rollback(); journal.set(nullptr); return (UINT)ERROR_SUCCESS; };
        if (script_mode) script.push_back(off); else off();
        return ERROR_SUCCESS;
    }
    if (a == u"AppSearch") return act_app_search(this);
    if (a == u"CCPSearch") return act_ccp_search(this);
    if (a == u"LaunchConditions") return act_launch_conditions(this);
    if (a == u"FindRelatedProducts") return act_find_related(this);
    if (a == u"CostInitialize") {
        { tt::SysvScopedLock l(lock); cost_initialized = true; costed = false; }
        return resolve_dirs() ? ERROR_SUCCESS : 14 /* ERROR_OUTOFMEMORY */;
    }
    if (a == u"ResolveSource") {
        const ustr k_sd(u"SourceDir"), k_sdu(u"SOURCEDIR");
        ustr raw_sd, raw_sdu, bp;
        {
            tt::SysvScopedLock l(lock);
            const ustr *bp_ptr = !package_path.empty() ? &package_path : (db ? &db->path : nullptr);
            if (!copy_opt_ustr_locked(raw_sd, prop_ptr_locked(k_sd)) ||
                !copy_opt_ustr_locked(raw_sdu, prop_ptr_locked(k_sdu)) ||
                !copy_opt_ustr_locked(bp, bp_ptr))
                return 14 /* ERROR_OUTOFMEMORY */;
        }
        ustr sd = with_bs(raw_sd);
        if (sd.empty()) sd = with_bs(raw_sdu);
        if (sd.empty()) {
            if (!bp.empty()) {
                ustr fp = full_path(bp);
                size_t sl = fp.find_last_of(u'\\');
                if (sl != ustr::npos) sd = fp.substr(0, sl + 1);
            }
            if (sd.empty()) {
                auto gcd = MSI_K32("GetCurrentDirectoryW", DWORD (WINAPI *)(DWORD, WCHAR *));
                DWORD need = gcd(0, nullptr);
                if (need) {
                    auto cwd = tt::try_make_unique<WCHAR[]>((size_t)need + 1);
                    DWORD n = cwd ? gcd(need + 1, cwd.get()) : 0;
                    if (n && n <= need) sd = with_bs(wz(cwd.get()));
                }
            }
        }
        {
            tt::SysvScopedLock l(lock);
            dirs_resolved = false;
            dir_gen++;
            if (!sd.empty()) {
                if (!pkg_map_set(props, k_sd, sd) || !pkg_map_set(props, k_sdu, sd))
                    return 14 /* ERROR_OUTOFMEMORY */;
            }
            for (auto &dk : dirs) dk.second.resolved = false;
        }
        return resolve_dirs() ? ERROR_SUCCESS : 14 /* ERROR_OUTOFMEMORY */;
    }
    if (a == u"CostFinalize") return costing();
    if (a == u"InstallValidate") {
        tt::SysvScopedLock l(lock);
        install_validated = true;
        ustr root = prop_locked(u"ROOTDRIVE");
        ustr pv = (root.size() >= 2 && root[1] == u':') ? root.substr(0, 2) : ustr(u"C:");
        if (!pkg_map_set(props, u"PrimaryVolumePath", pv)) return 14 /* ERROR_OUTOFMEMORY */;
        return ERROR_SUCCESS;
    }
    if (a == u"InstallInitialize") {
        script_mode = true;
        if (!script_depth) script_depth = seq_depth;
        /* the DISABLEROLLBACK property and the DisableRollback system policy: no rollback for the whole installation */
        if (!prop(u"DISABLEROLLBACK").empty() || installer_policy_on(u"DisableRollback")) disable_rollback();
        return ERROR_SUCCESS;
    }
    if (a == u"InstallExecute" || a == u"InstallExecuteAgain") return run_script(this);
    if (a == u"InstallFinalize") {
        /* in a nested INSTALL (an immediate action's MsiDoAction): its steps run, the outer sequence's InstallFinalize
         * commits (review 189 L3: the nested one committed the outer installation's journal mid-install) */
        if (script_depth && seq_depth != script_depth) return run_script(this);
        UINT r = run_script(this);
        script_mode = false;
        if (r) return r;
        if (!prop(u"REMOVE").empty() && all_features_gone(this)) unregister_product(this);
        rb_commit(rb, this);   /* the installation stands: commit actions run, rollback is over */
        std::vector<std::function<UINT()>> c;
        c.swap(commit_script);
        if (rb_off) c.clear();   /* as Windows: "rollback and commit custom actions do not run when rollback is disabled" */
        {
            PkgJournalScope none(nullptr);
            commit_mode = true;
            for (auto &op : c) op();
            commit_mode = false;
        }
        return ERROR_SUCCESS;
    }
    if (!costed && (a == u"InstallFiles" || a == u"RemoveFiles" || a == u"WriteRegistryValues" || a == u"ProcessComponents")) costing();
    if (a == u"ProcessComponents") {
        if (prop(u"SourceDir").empty()) do_action(u"ResolveSource");
        return act_process_components(this);
    }
    if (a == u"InstallFiles") {
        if (prop(u"SourceDir").empty()) do_action(u"ResolveSource");
        return act_install_files(this);
    }
    if (a == u"RemoveFiles") return act_remove_files(this);
    if (a == u"MoveFiles") return act_move_files(this);
    if (a == u"DuplicateFiles") return act_duplicate_files(this, false);
    if (a == u"RemoveDuplicateFiles") return act_duplicate_files(this, true);
    if (a == u"MsiPublishAssemblies") return act_assemblies(this, false);
    if (a == u"MsiUnpublishAssemblies") return act_assemblies(this, true);
    if (a == u"CreateFolders") return act_create_folders(this, false);
    if (a == u"RemoveFolders") return act_create_folders(this, true);
    if (a == u"WriteRegistryValues") return act_write_registry(this);
    if (a == u"InstallServices") return act_install_services(this);
    if (a == u"StartServices") return act_service_control(this, 1);
    if (a == u"StopServices") return act_service_control(this, 2);
    if (a == u"DeleteServices") return act_service_control(this, 8);
    if (a == u"RemoveRegistryValues") return act_remove_registry(this);
    if (a == u"WriteEnvironmentStrings") return act_environment(this, false);
    if (a == u"RemoveEnvironmentStrings") return act_environment(this, true);
    if (a == u"WriteIniValues") return act_ini(this, false);
    if (a == u"RemoveIniValues") return act_ini(this, true);
    if (a == u"RegisterFonts") return act_fonts(this, false);
    if (a == u"UnregisterFonts") return act_fonts(this, true);
    if (a == u"RegisterTypeLibraries") return act_typelibs(this, false);
    if (a == u"UnregisterTypeLibraries") return act_typelibs(this, true);
    if (a == u"SelfRegModules") return act_selfreg(this, false);
    if (a == u"SelfUnregModules") return act_selfreg(this, true);
    if (a == u"ValidateProductID") return act_validate_product_id(this);
    if (a == u"InstallODBC") return act_odbc(this, false);
    if (a == u"RemoveODBC") return act_odbc(this, true);
    if (a == u"CreateShortcuts") return act_shortcuts(this, false);
    if (a == u"RemoveShortcuts") return act_shortcuts(this, true);
    if (a == u"PublishComponents") return act_publish_components(this, false);
    if (a == u"UnpublishComponents") return act_publish_components(this, true);
    if (a == u"RegisterClassInfo") return act_register_class_info(this, false);
    if (a == u"UnregisterClassInfo") return act_register_class_info(this, true);
    if (a == u"RegisterProgIdInfo") return act_register_progid_info(this, false);
    if (a == u"UnregisterProgIdInfo") return act_register_progid_info(this, true);
    if (a == u"RegisterExtensionInfo") return act_register_extension_info(this, false);
    if (a == u"UnregisterExtensionInfo") return act_register_extension_info(this, true);
    if (a == u"RegisterMIMEInfo") return act_register_mime_info(this, false);
    if (a == u"UnregisterMIMEInfo") return act_register_mime_info(this, true);
    if (a == u"RegisterUser") return act_register_user(this);
    if (a == u"RegisterProduct") return act_register_product(this);
    if (a == u"PublishFeatures") return act_publish_features(this);
    if (a == u"PublishProduct") return act_publish_product(this);
    if (a == u"UnpublishProduct") return act_unpublish_product(this);
    if (a == u"RemoveExistingProducts") return act_remove_existing(this);
    if (a == u"ScheduleReboot") { if (!reboot) reboot = 1; return ERROR_SUCCESS; }
    if (a == u"ForceReboot") { reboot = 2; return ERROR_SUCCESS; }
    for (int i = 0; nothing[i]; i++) if (a == S(nothing[i])) return ERROR_SUCCESS;
    bool handled;
    UINT r = custom_action(this, a, handled);
    if (handled) return r;
    /* a dialog (UI sequence) or an unknown action: notify external UI SHOWDIALOG only if Dialog table exists and UI is not silent */
    bool has_dlg_tbl = has_table(this, "Dialog");
    if (has_dlg_tbl && (ui_level & 0xF) != 2) {
        Ptr<Record> dr = make_rec(0);
        if (!dr) return 14 /* ERROR_OUTOFMEMORY */;
        dr->f[0] = Field::of(a);
        int sr = message(0x0E000000 /* INSTALLMESSAGE_SHOWDIALOG */, dr.get());
        if (sr == 1) return ERROR_SUCCESS;
        if (sr == -1) { skip_end_info = true; return ERROR_SUCCESS; }
        if (sr == 2) return E_INSTALL_USEREXIT;
        if (sr == 3) return E_INSTALL_FAILURE;
        if (sr > 3) { custom_end_rc = itos(sr); return E_FUNCTION_FAILED; }
    }
    if (has_dlg_tbl) {
        std::vector<Ptr<Record>> rows;
        Ptr<Record> prm = make_rec(1);
        if (!prm) return 14 /* ERROR_OUTOFMEMORY */;
        prm->f[1] = Field::of(a);
        if (!db->run(u"SELECT `Dialog` FROM `Dialog` WHERE `Dialog` = ?", prm.get(), &rows) && !rows.empty()) {
            Ptr<Record> ar = make_rec(2);
            if (ar) {
                ar->f[0] = Field::of(S("Action [Time]: [1]. [2]"));
                ar->f[1] = Field::of(a);
                ar->f[2] = Field::of(S("Dialog created"));
                message(0x08000000 /* INSTALLMESSAGE_ACTIONSTART */, ar.get());
            }
            log("Dialog %s skipped (no internal dialogs)", u8(a).c_str());
            return ERROR_SUCCESS;
        }
        Ptr<Record> d1 = make_rec(2), d2 = make_rec(2);
        if (d1) {
            d1->f[0] = Field::of(u"DEBUG: Error [1]:  Action not found: [2]");
            d1->f[1] = Field::of(2726);
            d1->f[2] = Field::of(a);
            message(0x04000000 /* INSTALLMESSAGE_INFO */, d1.get());
        }
        if (d2) {
            d2->f[1] = Field::of(2726);
            d2->f[2] = Field::of(a);
            message(0x04000000 /* INSTALLMESSAGE_INFO */, d2.get());
        }
    }
    log("Action %s: not supported", u8(a).c_str());
    return E_FUNCTION_NOT_CALLED;
    };
    UINT res = dispatch();
    if (!skip_end_info) {
        ustr rc_s = !custom_end_rc.empty() ? custom_end_rc : msi_rc_str(res);
        last_action_rc = rc_s;
        send_action_info(a, rc_s, false);
    }
    return res;
}

UINT Package::sequence(const ustr &table)
{
    if (!db->has_table(table)) return ERROR_SUCCESS;
    if (table == u"InstallExecuteSequence") {
        const ustr k_sd(u"SourceDir");
        tt::SysvScopedLock l(lock);
        if (props.erase(k_sd)) dir_gen++;
    }
    std::vector<Ptr<Record>> rows;
    if (db->run(u"SELECT `Action`, `Condition`, `Sequence` FROM `" + table + u"` WHERE `Sequence` > 0 ORDER BY `Sequence`", nullptr, &rows)) return E_FUNCTION_FAILED;
    UINT result = ERROR_SUCCESS;
    struct Depth { int &d; Depth(int &x) : d(x) { d++; } ~Depth() { d--; } } depth_{ seq_depth };
    for (auto &r : rows) {
        ustr act = r->str(1);
        int c = eval_condition(r->str(2));
        if (c == 0 || c == 3) { log("Skipping action: %s (condition is false)", u8(act).c_str()); continue; }
        UINT e = do_action(act);
        log("Action ended: %s. Return value %u.", u8(act).c_str(), e);
        if (e == E_FUNCTION_NOT_CALLED) continue;
        if (e == ERROR_NO_MORE_ITEMS) break;   /* stop, successfully */
        if (e) { result = e; break; }
    }
    /* a sequence a custom action runs inside the installation's own (MsiSequence, MsiDoAction("INSTALL")) only
     * returns: the outer one commits or rolls back (bug, review 182 F3: it committed or undid the outer journal).
     * The sequence whose InstallInitialize began the script ends it, as Windows' execute script: an INSTALL a UI
     * sequence runs is rolled back before the UI goes on to its failure dialog (bug, review 182 F3: at the end of the
     * outermost sequence) */
    if (seq_depth > 1 && seq_depth != script_depth) return result;
    if (seq_depth == script_depth) script_depth = 0;
    /* wait for any asynchronous DLL custom actions before returning */
    std::vector<void *> ths;
    {
        tt::SysvScopedLock l(lock);
        ths.swap(async_threads);
    }
    for (void *th : ths) {
        MSI_K32("WaitForSingleObject", DWORD (WINAPI *)(void *, DWORD))(th, 30000);
        MSI_K32("CloseHandle", BOOL (WINAPI *)(void *))(th);
    }
    if (result == E_INSTALL_SUSPEND) {
        /* suspended (1604): as Windows, nothing is undone, the installation stays as far as it got (Windows keeps
         * its rollback script for a resume, Titania commits) (bug, review 182 F5: it was rolled back) */
        script.clear();
        commit_script.clear();
        rb_commit(rb, this);
    } else if (result) {
        /* failed or cancelled: what ran is undone (also after an immediate action that failed after InstallExecute).
         * The run's result is 1602 for a cancel, else 1603 (bug: an action's own error, such as 1612 from
         * RemoveExistingProducts, was the result) */
        do_action(u"Rollback");
        if (result != E_INSTALL_USEREXIT) result = E_INSTALL_FAILURE;
    } else rb_commit(rb, this);
    /* terminal actions: -1 success, -2 user exit, -3 failure, -4 suspend */
    {
        PkgJournalScope none(nullptr);
        int term = result == ERROR_SUCCESS ? -1 : result == E_INSTALL_USEREXIT ? -2 : result == E_INSTALL_SUSPEND ? -4 : -3;
        std::vector<Ptr<Record>> fin;
        Ptr<Record> prm = make_rec(1);
        if (prm) {
            prm->f[1] = Field::of(term);
            if (!db->run(u"SELECT `Action`, `Condition` FROM `" + table + u"` WHERE `Sequence` = ?", prm.get(), &fin))
                for (auto &r : fin) if (eval_condition(r->str(2)) != 0) do_action(r->str(1));
        }
    }
    script_mode = false;
    return result;
}

/* ------------------------------------------------------------------ package creation */

bool parse_properties(const ustr &cl, std::vector<std::pair<ustr, ustr>> &out)
{
    size_t i = 0;
    while (i < cl.size()) {
        while (i < cl.size() && (cl[i] == u' ' || cl[i] == u'\t')) i++;
        if (i >= cl.size()) break;
        size_t eq = cl.find(u'=', i);
        if (eq == ustr::npos) return false;
        ustr name = cl.substr(i, eq - i);
        while (!name.empty() && name.back() == u' ') name.pop_back();
        i = eq + 1;
        while (i < cl.size() && cl[i] == u' ') i++;
        ustr val;
        if (i < cl.size() && cl[i] == u'"') {
            i++;
            bool closed = false;
            while (i < cl.size()) {
                if (cl[i] == u'"') { if (i + 1 < cl.size() && cl[i + 1] == u'"') { val += u'"'; i += 2; continue; } i++; closed = true; break; }
                val += cl[i++];
            }
            if (!closed) return false;
            if (i < cl.size() && cl[i] != u' ' && cl[i] != u'\t') return false;
        } else {
            while (i < cl.size() && cl[i] != u' ' && cl[i] != u'\t') val += cl[i++];
        }
        if (name.empty()) return false;
        out.push_back({ name, val });
    }
    return true;
}

static void system_properties(Package *p)
{
    auto set = [p](const char *n, const ustr &v) { p->props[S(n)] = v; };
    ustr tmpl = p->db->suminfo ? p->db->suminfo->str(7) : ustr();
    bool pkg64 = package_64bit(p);
    DWORD ver = MSI_K32("GetVersion", DWORD (WINAPI *)(void))();
    int vnt = (int)(ver & 0xFF) * 100 + (int)((ver >> 8) & 0xFF);
    int wbuild = (int)((ver >> 16) & 0xFFFF);
    ustr vnt_s = itos(vnt);
    set("VersionNT", vnt_s); set("VersionNT64", vnt_s); set("WindowsBuild", itos(wbuild)); set("ServicePackLevel", u"0"); set("ServicePackLevelMinor", u"0");
    set("VersionMsi", u"5.00"); set("VersionDatabase", itos(p->db->suminfo ? p->db->suminfo->integer(14, 500) : 500));
    struct SysInfo_ { WORD arch, res; DWORD page; void *lo, *hi; ULONG_PTR mask; DWORD ncpu, type, gran; WORD level, rev; } si{};
    MSI_K32("GetNativeSystemInfo", void (WINAPI *)(SysInfo_ *))(&si);
    ustr cpu_lvl = itos(si.level ? si.level : 6);
    set("MsiNTProductType", u"1"); set("Msix64", cpu_lvl); set("MsiAMD64", cpu_lvl);
    if (!pkg64) set("Intel", cpu_lvl);
    set("Privileged", u"1"); set("AdminUser", u"1"); set("MsiRunningElevated", u"1");
    set("WindowsFolder", u"C:\\windows\\"); set("WindowsVolume", u"C:\\"); set("System16Folder", u"C:\\windows\\system\\");
    set("SystemFolder", u"C:\\windows\\SysWOW64\\"); set("System64Folder", u"C:\\windows\\system32\\");
    set("ProgramFilesFolder", u"C:\\Program Files (x86)\\"); set("ProgramFiles64Folder", u"C:\\Program Files\\");
    set("CommonFilesFolder", u"C:\\Program Files (x86)\\Common Files\\"); set("CommonFiles64Folder", u"C:\\Program Files\\Common Files\\");
    ustr td = msi_temp_dir();
    set("TempFolder", td.empty() ? ustr(u"\\") : td);
    set("AppDataFolder", folder(0x1A)); set("LocalAppDataFolder", folder(0x1C)); set("CommonAppDataFolder", folder(0x23));
    set("PersonalFolder", folder(0x05)); set("FavoritesFolder", folder(0x06)); set("FontsFolder", folder(0x14)); set("SendToFolder", folder(0x09));
    set("RecentFolder", folder(0x08)); set("NetHoodFolder", folder(0x13)); set("PrintHoodFolder", folder(0x1B)); set("MyPicturesFolder", folder(0x27));
    WCHAR b[256]; DWORD n = 256;
    if (MSI_API("advapi32", "GetUserNameW", BOOL (WINAPI *)(WCHAR *, DWORD *))(b, &n)) set("LogonUser", wz(b));
    n = 256;
    if (MSI_K32("GetComputerNameW", BOOL (WINAPI *)(WCHAR *, DWORD *))(b, &n)) set("ComputerName", wz(b));
    set("UserSID", user_sid());
    set("UserLanguageID", itos(MSI_K32("GetUserDefaultLangID", WORD (WINAPI *)(void))()));
    set("SystemLanguageID", itos(MSI_K32("GetSystemDefaultLangID", WORD (WINAPI *)(void))()));
    int sx = MSI_API("user32", "GetSystemMetrics", int (WINAPI *)(int))(0);
    int sy = MSI_API("user32", "GetSystemMetrics", int (WINAPI *)(int))(1);
    set("ScreenX", itos(sx > 0 ? sx : 1920)); set("ScreenY", itos(sy > 0 ? sy : 1080)); set("ColorBits", u"32");
    set("PhysicalMemory", u"16384"); set("VirtualMemory", u"16384");
    set("OLEAdvtSupport", u"1"); set("ShellAdvtSupport", u"1"); set("RedirectedDllSupport", u"2");
    struct tm tm = msi_now_local();
    char d[64];
    snprintf(d, sizeof d, "%d/%d/%d", tm.tm_mon + 1, tm.tm_mday, tm.tm_year + 1900); set("Date", S(d));
    snprintf(d, sizeof d, "%02d:%02d:%02d", tm.tm_hour, tm.tm_min, tm.tm_sec); set("Time", S(d));
    if (!p->props.count(u"ROOTDRIVE")) set("ROOTDRIVE", u"C:\\");
    if (!p->props.count(u"INSTALLLEVEL")) set("INSTALLLEVEL", u"1");
    set("PackageCode", p->db->suminfo ? p->db->suminfo->str(9) : ustr());
    ustr owner, org;
    if (!p->props.count(u"USERNAME") && reg_get_str(reg_root(2), u"Software\\Microsoft\\Windows NT\\CurrentVersion", u"RegisteredOwner", owner) && !owner.empty())
        set("USERNAME", owner);
    if (!p->props.count(u"COMPANYNAME") && reg_get_str(reg_root(2), u"Software\\Microsoft\\Windows NT\\CurrentVersion", u"RegisteredOrganization", org) && !org.empty())
        set("COMPANYNAME", org);
    (void)pkg64;
}

/* folders that depend on ALLUSERS */
static void user_folders(Package *p)
{
    bool m = p->per_machine();
    p->props[u"DesktopFolder"] = folder(m ? 0x19 : 0x10);
    p->props[u"ProgramMenuFolder"] = folder(m ? 0x17 : 0x02);
    p->props[u"StartMenuFolder"] = folder(m ? 0x16 : 0x0B);
    p->props[u"StartupFolder"] = folder(m ? 0x18 : 0x07);
    p->props[u"TemplateFolder"] = folder(m ? 0x2D : 0x15);
    p->props[u"AdminToolsFolder"] = folder(m ? 0x2F : 0x30);
}

UINT package_create(Database *db, const ustr &path, const ustr &cmdline, Ptr<Package> &out)
{
    {
        tt::SysvScopedLock l(db->lock);
        if (!db->pkg_props_cb && db->has_table(u"_Property")) return E_INSTALL_PACKAGE_INVALID;
    }
    Ptr<Package> p(new (std::nothrow) Package());
    if (!p) return 14 /* ERROR_OUTOFMEMORY */;
    p->db = ref(db);
    {
        tt::SysvScopedLock l(db->lock);
        Package *raw_pkg = p.get();
        db->pkg_attached = true;
        db->pkg_props_owner = raw_pkg;
        db->pkg_props_cb = [raw_pkg](std::vector<std::pair<ustr, ustr>> &kv) {
            tt::SysvScopedLock pl(raw_pkg->lock);
            if (!tt::try_vec_grow(kv, kv.size() + raw_pkg->props.size())) return;
            for (const auto &e : raw_pkg->props) {
                ustr k, v;
                if (!tt::try_str_reserve(k, e.first.size()) || !tt::try_str_reserve(v, e.second.size())) return;
                k = e.first; v = e.second;
                kv.push_back({ std::move(k), std::move(v) });
            }
        };
    }
    p->package_path = path.empty() ? ustr() : full_path(path);
    std::vector<std::pair<ustr, ustr>> cl;
    if (!parse_properties(cmdline, cl)) return E_INVALID_COMMAND_LINE;
    /* TRANSFORMS and patches change the database before anything is read from it */
    if (UINT r = package_apply_customizations(p.get(), cl)) return r;
    {
        std::vector<Ptr<Record>> rows;
        if (db->has_table(u"Property") && !db->run(u"SELECT `Property`, `Value` FROM `Property`", nullptr, &rows))
            for (auto &r : rows) if (!r->null(2)) p->props[r->str(1)] = r->str(2);
    }
    system_properties(p.get());
    if (!p->package_path.empty()) {
        p->props[u"OriginalDatabase"] = p->package_path; p->props[u"DATABASE"] = p->package_path;
    } else if (db && !db->path.empty()) {
        p->props[u"DATABASE"] = full_path(db->path);
    }
    /* AdminImage AdminProperties stream: UTF-16LE property assignments preserving exact case */
    if (db && db->suminfo && (db->suminfo->integer(15, 0) & 4)) {
        std::shared_ptr<Blob> ap;
        {
            tt::SysvScopedLock dl(db->lock);
            ap = db->stream(u"AdminProperties");
        }
        if (ap && ap->data.size() >= 2) {
            size_t nchars = ap->data.size() / 2;
            ustr raw((const char16_t *)ap->data.data(), nchars);
            while (!raw.empty() && raw.back() == u'\0') raw.pop_back();
            std::vector<std::pair<ustr, ustr>> aprops;
            if (parse_properties(raw, aprops)) {
                for (auto &kv : aprops) {
                    if (kv.second.empty()) p->props.erase(kv.first);
                    else p->props[kv.first] = kv.second;
                }
            }
        }
    }
    for (auto &kv : cl) { ustr k = upper(kv.first); if (kv.second.empty()) p->props.erase(k); else p->props[k] = kv.second; }
    /* ALLUSERS=2: per-machine for an administrator unless MSIINSTALLPERUSER=1 */
    if (p->props[u"ALLUSERS"] == u"2") { if (p->props[u"MSIINSTALLPERUSER"] == u"1") p->props.erase(u"ALLUSERS"); else p->props[u"ALLUSERS"] = u"1"; }
    else if (p->props[u"ALLUSERS"].empty()) p->props.erase(u"ALLUSERS");
    user_folders(p.get());
    ustr pc = p->props[u"ProductCode"];
    bool mach;
    if (!pc.empty() && product_installed(pc, &mach)) {
        ustr date;
        if (!reg_get_str(reg_root(2), (mach ? ustr(u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\") : u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\" + user_sid() + u"\\Products\\") + squash_guid(pc) + u"\\InstallProperties", u"InstallDate", date) || date.empty()) date = u"1";
        p->props[u"Installed"] = date;
        p->props[u"ProductState"] = u"5";
        p->props[u"ProductToBeRegistered"] = u"1";
        /* maintenance from the cached package: the files come from where the product was installed from */
        ustr local = product_local_package(pc), src;
        if (!local.empty() && ieq(full_path(local), p->package_path) &&
            reg_get_str(reg_root(2), (mach ? ustr(u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\") : u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\" + user_sid() + u"\\Products\\") + squash_guid(pc) + u"\\InstallProperties", u"InstallSource", src) && !src.empty()) {
            p->props[u"SourceDir"] = with_bs(src); p->props[u"SOURCEDIR"] = with_bs(src);
        }
        /* maintenance runs in the context the product is registered in, whatever the package's ALLUSERS says
         * (bug: a per-user product of an ALLUSERS=1 package was removed as per-machine; its HKCU keys and
         * component registrations stayed) */
        if (mach != p->per_machine()) { if (mach) p->props[u"ALLUSERS"] = u"1"; else p->props.erase(u"ALLUSERS"); user_folders(p.get()); }
    } else p->props[u"ProductState"] = u"-1";
    {
        tt::SysvScopedLock l(ui_lock);
        p->ui_level = ui.level;
    }
    p->props[u"UILevel"] = itos(p->ui_level & 0xF);
    p->props[u"CLIENTUILEVEL"] = u"0";
    if (!p->props.count(u"ACTION")) p->props[u"ACTION"] = u"INSTALL";
    if (!p->props.count(u"EXECUTEACTION")) p->props[u"EXECUTEACTION"] = u"INSTALL";
    load_tables(p.get());
    out = p;
    return ERROR_SUCCESS;
}

/* the machine of the Binary-table DLL custom actions InstallExecuteSequence uses: 0 when there are
 * none or they are mixed */
static WORD ca_machine(Package *p)
{
    if (!has_table(p, "CustomAction") || !has_table(p, "Binary") || !has_table(p, "InstallExecuteSequence")) return 0;
    std::vector<Ptr<Record>> rows;
    query(p, "SELECT `CustomAction`.`Type`, `CustomAction`.`Source` FROM `CustomAction`, `InstallExecuteSequence` WHERE `CustomAction`.`Action` = `InstallExecuteSequence`.`Action`", rows);
    WORD m = 0;
    for (auto &r : rows) {
        if ((r->integer(1) & 0x3F) != 1) continue;
        std::vector<Ptr<Record>> b;
        Ptr<Record> prm = make_rec(1);
        if (!prm) continue;
        prm->f[1] = Field::of(r->str(2));
        if (p->db->run(u"SELECT `Data` FROM `Binary` WHERE `Name` = ?", prm.get(), &b) || b.empty() || !b[0]->f[1].blob) continue;
        const std::vector<uint8_t> &d = b[0]->f[1].blob->data;
        if (d.size() < 0x40) continue;
        uint32_t pe = d[0x3C] | d[0x3D] << 8 | d[0x3E] << 16 | (uint32_t)d[0x3F] << 24;
        if ((size_t)pe + 6 > d.size() || memcmp(d.data() + pe, "PE\0\0", 4)) continue;
        WORD mm = (WORD)(d[pe + 4] | d[pe + 5] << 8);
        if (m && m != mm) return 0;
        m = mm;
    }
    return m;
}
/* run a program and return its exit code; extra_env ("KEY=VAL") is passed only to the child */
static UINT run_exe_code(Package *p, const ustr &cmdline, const ustr *extra_env = nullptr)
{
    struct { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
    si.cb = sizeof si;
    struct { HANDLE p, t; DWORD pid, tid; } pi = {};
    std::vector<WCHAR> buf(cmdline.begin(), cmdline.end());
    buf.push_back(0);
    std::vector<WCHAR> envblk;
    DWORD flags = 0;
    void *envp = nullptr;
    if (extra_env && !extra_env->empty()) {
        size_t eq = extra_env->find(u'=');
        ustr kpre = eq == ustr::npos ? *extra_env : extra_env->substr(0, eq + 1);
        WCHAR *cur = MSI_K32("GetEnvironmentStringsW", WCHAR *(WINAPI *)(void))();
        if (cur) {
            for (const WCHAR *s = cur; *s; ) {
                size_t len = 0;
                while (s[len]) len++;
                bool dup = len >= kpre.size() && ieq(ustr((const char16_t *)s, kpre.size()), kpre);
                if (!dup) envblk.insert(envblk.end(), s, s + len + 1);
                s += len + 1;
            }
            MSI_K32("FreeEnvironmentStringsW", BOOL (WINAPI *)(WCHAR *))(cur);
        }
        envblk.insert(envblk.end(), extra_env->begin(), extra_env->end());
        envblk.push_back(0);
        envblk.push_back(0);
        flags = 0x400 /* CREATE_UNICODE_ENVIRONMENT */;
        envp = envblk.data();
    }
    typedef BOOL (WINAPI *cp_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
    tt_spawn_no_job = true;   /* as above */
    const BOOL ok = MSI_K32("CreateProcessW", cp_t)(nullptr, buf.data(), nullptr, nullptr, TRUE, flags, envp, nullptr, &si, &pi);
    tt_spawn_no_job = false;
    if (!ok) return E_INSTALL_FAILURE;
    MSI_K32("CloseHandle", BOOL (WINAPI *)(HANDLE))(pi.t);
    DWORD code = E_INSTALL_FAILURE;
    MSI_K32("WaitForSingleObject", DWORD (WINAPI *)(HANDLE, DWORD))(pi.p, 0xFFFFFFFF);
    MSI_K32("GetExitCodeProcess", BOOL (WINAPI *)(HANDLE, DWORD *))(pi.p, &code);
    MSI_K32("CloseHandle", BOOL (WINAPI *)(HANDLE))(pi.p);
    return code;
}

/* MsiInstallProduct: open, sequence, done */
static UINT install_package_run(const ustr &path, const ustr &cmdline);
[[gnu::noinline]] UINT install_package(const ustr &path, const ustr &cmdline)
{
    /* the log header names the image of the process that installs (SysWOW64 for a 32-bit msiexec) */
    log_begin();
    tt_undo_left();
    UINT r;
    {
        MsiMtaGuard mta_guard;   /* custom actions run in a COM process on Windows: the MTA is there, their own CoInitialize is the thread's first */
        r = install_package_run(path, cmdline);
    }
    log_end(r);
    return r;
}
/* Validate SummaryInfo PID_TEMPLATE ("<platforms>;<languages>") against current OS platform & language */
static UINT validate_package_template(Database *db)
{
    if (!db || !db->suminfo) return ERROR_SUCCESS;
    ustr tmpl = db->suminfo->str(7 /* PID_TEMPLATE */);
    if (tmpl.empty()) return ERROR_SUCCESS;
    size_t semi = tmpl.find(u';');
    ustr plats = (semi == ustr::npos) ? tmpl : tmpl.substr(0, semi);
    ustr langs = (semi == ustr::npos) ? ustr() : tmpl.substr(semi + 1);
    if (!plats.empty()) {
        bool plat_ok = false, any_tok = false, is_64_tmpl = false;
        size_t i = 0;
        while (i <= plats.size()) {
            size_t c = plats.find(u',', i);
            ustr tok = (c == ustr::npos) ? plats.substr(i) : plats.substr(i, c - i);
            if (!tok.empty()) {
                any_tok = true;
                if (ieq(tok, u"Intel")) plat_ok = true;
                else if (ieq(tok, u"x64") || ieq(tok, u"AMD64")) { plat_ok = true; is_64_tmpl = true; }
            }
            if (c == ustr::npos) break;
            i = c + 1;
        }
        if (!plat_ok || !any_tok) return E_INSTALL_PLATFORM_UNSUPPORTED;
        if (is_64_tmpl && db->suminfo->integer(14 /* PID_PAGECOUNT */, 0) < 200)
            return E_INSTALL_PACKAGE_INVALID;
    }
    if (!langs.empty()) {
        typedef WORD (WINAPI *gl_t)(void);
        typedef BOOL (WINAPI *ivl_t)(DWORD, DWORD);
        WORD sys_lang = MSI_K32("GetSystemDefaultLangID", gl_t)();
        auto pIsValidLocale = MSI_K32("IsValidLocale", ivl_t);
        bool lang_ok = false;
        size_t i = 0;
        while (i <= langs.size()) {
            size_t c = langs.find(u',', i);
            ustr tok = (c == ustr::npos) ? langs.substr(i) : langs.substr(i, c - i);
            int lid = -1;
            if (!tok.empty() && stoi_strict(tok, lid) && lid >= 0 && lid <= 0xFFFF) {
                WORD langid = (WORD)lid;
                if ((langid & 0x3FFu) == 0 /* LANG_NEUTRAL */)
                    langid = (WORD)((sys_lang & 0x3FFu) | (langid & 0xFC00u));
                if ((langid >> 10) == 0 /* SUBLANG_NEUTRAL */)
                    langid = (WORD)((langid & 0x3FFu) | (sys_lang & 0xFC00u));
                if (lid == 0 || (pIsValidLocale && pIsValidLocale((DWORD)langid, 1 /* LCID_INSTALLED */))) {
                    lang_ok = true;
                    break;
                }
            }
            if (c == ustr::npos) break;
            i = c + 1;
        }
        if (!lang_ok) return E_INSTALL_LANGUAGE_UNSUPPORTED;
    }
    return ERROR_SUCCESS;
}

static UINT install_package_run_body(const ustr &path, const ustr &cmdline, bool &ui_owned, tt::UnwindUndo &ui_u)
{
    Ptr<Database> db(new (std::nothrow) Database());
    if (!db) { log_error(14 /* ERROR_OUTOFMEMORY */, path); return 14 /* ERROR_OUTOFMEMORY */; }
    /* the run's end gives the package file free, also when a custom action left a handle of the database open */
    struct FileGuard { Ptr<Database> &db; ~FileGuard() { db->close_files(); } } file_guard{ db };
    ustr full = full_path(path);
    UINT r = db->open(full, 0, ustr());
    if (r) {
        /* Bug: a package that could not be opened ended the run before anything was logged */
        r = r == E_OPEN_FAILED ? E_INSTALL_PACKAGE_OPEN_FAILED : E_INSTALL_PACKAGE_INVALID;
        log_error(r, full);
        return r;
    }
    if (UINT tr = validate_package_template(db.get())) {
        log_error(tr, full);
        return tr;
    }
    Ptr<Package> p;
    r = package_create(db.get(), full, cmdline, p);
    if (r) { log_error(r, full); return r; }
    p->ui_initialized = true;
    ui_owned = false;
    ui_u.end();
    p->rb.parent = journal.get();   /* RemoveExistingProducts: the outer installation undoes this one too */
    if (!p->rb.parent) rb_sweep(p.get());   /* backups of an installation that died (Windows: its rollback at the next start) */
    ustr pc = p->prop(u"ProductCode");
    p->log("Installing %s (%s), command line: %s", u8(full).c_str(), u8(pc).c_str(), u8(cmdline).c_str());
    /* check case-insensitive REINSTALLMODE for 'v'/'V' (REINSTALLMODE_PACKAGE) */
    bool recache_v = false;
    {
        std::vector<std::pair<ustr, ustr>> cl_props;
        if (parse_properties(cmdline, cl_props)) {
            for (const auto &kv : cl_props) {
                if (ieq(kv.first, u"REINSTALLMODE")) {
                    ustr mv = upper(kv.second);
                    if (mv.find(u'V') != ustr::npos) recache_v = true;
                }
            }
        }
        if (!recache_v && upper(p->prop(u"REINSTALLMODE")).find(u'V') != ustr::npos) recache_v = true;
    }
    /* when the product is already installed: a different PackageCode requires REINSTALLMODE=v (or REMOVE);
     * the same PackageCode without REINSTALLMODE=v runs the cached local package */
    if (!p->prop(u"Installed").empty() && p->prop(u"REMOVE").empty() && !recache_v) {
        bool mach;
        product_registered(pc, &mach);
        ustr sq;
        reg_get_str(reg_root(mach ? 2 : 1), (mach ? ustr(u"Software\\Classes\\Installer\\Products\\") : ustr(u"Software\\Microsoft\\Installer\\Products\\")) + squash_guid(pc), u"PackageCode", sq);
        ustr mine = squash_guid(p->prop(u"PackageCode"));
        if (!sq.empty() && !mine.empty() && !ieq(sq, mine)) {
            p->log("Another version of this product is already installed");
            return fail(p.get(), u"Another version of this product is already installed. Installation of this version cannot continue."), E_INSTALL_PACKAGE_VERSION;
        }
        ustr local = product_local_package(pc);
        if (!sq.empty() && !mine.empty() && ieq(sq, mine) && !local.empty() && !ieq(full_path(local), full) &&
            file_exists(local) && package_of_product(local, pc, sq, false)) {
            Ptr<Database> ldb(new (std::nothrow) Database());
            if (ldb && ldb->open(full_path(local), 0, ustr()) == ERROR_SUCCESS) {
                Ptr<Package> lp;
                if (package_create(ldb.get(), full_path(local), cmdline, lp) == ERROR_SUCCESS) {
                    p->ui_initialized = false;
                    lp->ui_initialized = true;
                    lp->rb.parent = journal.get();
                    p = lp;
                    db = ldb;
                    full = full_path(local);
                }
            }
        }
    }
    send_ui_open_msgs(p.get(), true, true);
    /* DLL custom actions run in this process: a package whose Binary-table DLLs are all of the
     * other architecture (WiX's x86 custom actions in a 64-bit msiexec) is installed by the
     * other architecture's msiexec instead */
    WORD machine = ca_machine(p.get());
    if (machine && machine != (TT_64 ? 0x8664 : 0x14C) && env(u"TITANIA_MSI_DELEGATED").empty() && !getenv("TITANIA_MSI_DELEGATED")) {
        int lvl = p->ui_level & 0xF;
        ustr exe = machine == 0x14C ? u"C:\\windows\\SysWOW64\\msiexec.exe" : u"C:\\windows\\system32\\msiexec.exe";
        ustr cl = u"\"" + exe + u"\" /i \"" + full + u"\" " + (lvl == 2 ? u"/qn" : lvl == 0 || lvl == 1 || lvl == 5 ? u"" : u"/qb");
        std::string log_path_snap;
        {
            tt::SysvScopedLock l(ui_lock);
            if (!ui.log_path.empty() && tt::try_str_reserve(log_path_snap, ui.log_path.size()))
                log_path_snap = ui.log_path;
        }
        if (!log_path_snap.empty()) {
            char *w = tt_unix_to_win(log_path_snap.c_str());
            if (w) { cl += u" /l*v \"" + u16(w) + u"\""; free(w); }
        }
        cl += u" " + cmdline;
        p->log("Custom action DLLs are %s: continuing in %s", machine == 0x14C ? "32-bit" : "64-bit", u8(exe).c_str());
        p->log_file.close();   /* flush and close before child msiexec writes to the same log file */
        /* the 64-bit msiexec from a 32-bit process: system32 must not become SysWOW64 for this spawn (the
         * Windows Installer service is 64-bit; a 32-bit caller reaches it, never the 32-bit msiexec).
         * Pass TITANIA_MSI_DELEGATED in the child environment instead of mutating process-global environ. */
        ustr deleg = u"TITANIA_MSI_DELEGATED=1";
        UINT code;
        {
            Wow64Redir redir(machine == 0x8664 ? true : tt_wow64_fsredir_off);
            code = run_exe_code(p.get(), cl, &deleg);
        }
        if (log_depth == 1) log_handed_over = true;   /* a nested run's frame is the outer one's (review 122 F5) */
        return code;
    }
    ustr act = upper(p->prop(u"ACTION"));
    if (act.empty()) act = u"INSTALL";
    if (act == u"INSTALL") {
        if ((p->ui_level & 0xF) >= 4 && p->db && p->db->has_table(u"InstallUISequence"))
            r = p->do_action(u"INSTALL");
        else
            r = p->sequence(u"InstallExecuteSequence");
    } else {
        r = p->do_action(act);
        if (r == E_FUNCTION_NOT_CALLED) r = E_INSTALL_FAILURE;
    }
    {
        Ptr<Record> ir = make_rec(0);
        if (ir) p->message(0x04000000 /* INSTALLMESSAGE_INFO */ | 0x10 /* MB_ICONHAND */, ir.get());
    }
    p->log("Installation finished: %u", r);
    if (!r && p->reboot) r = E_SUCCESS_REBOOT_REQUIRED;
    return r;
}

static void msi_ui_terminate_undo(void *p)
{
    if (p && !tt_unwind_ending) send_ui_terminate();
}

static UINT install_package_run(const ustr &path, const ustr &cmdline)
{
    send_ui_raw(0x0C000000 /* INSTALLMESSAGE_INITIALIZE */, nullptr);
    bool ui_owned = true;
    tt::UnwindUndo ui_u((void *)1, msi_ui_terminate_undo);
    UINT r = install_package_run_body(path, cmdline, ui_owned, ui_u);
    ui_u.end();
    if (ui_owned) { ui_owned = false; send_ui_terminate(); }
    return r;
}

/* ------------------------------------------------------------------ package handles */

Package *package_of(DWORD h) { return static_cast<Package *>(handle_get(h, O_PACKAGE)); }
void package_release(Package *p) { p->release(); }
Database *package_db(Package *p) { return p->db.get(); }

} // namespace msi

using namespace msi;

static Ptr<Package> pkg(DWORD h) { return Ptr<Package>(package_of(h)); }

template <typename T>
struct MsiPreallocCbAlloc {
    using value_type = T;
    void *buf;
    explicit MsiPreallocCbAlloc(void *b) noexcept : buf(b) {}
    template <typename U> MsiPreallocCbAlloc(const MsiPreallocCbAlloc<U> &o) noexcept : buf(o.buf) {}
    T *allocate(size_t n) noexcept
    {
        static_assert(sizeof(T) <= 128 && alignof(T) <= alignof(std::max_align_t), "cb slab too small");
        if (n == 1 && buf) { void *p = buf; buf = nullptr; return static_cast<T *>(p); }
        return static_cast<T *>(malloc(n * sizeof(T)));
    }
    void deallocate(T *p, size_t) noexcept { free(p); }
    template <typename U> bool operator==(const MsiPreallocCbAlloc<U> &o) const noexcept { return buf == o.buf; }
    template <typename U> bool operator!=(const MsiPreallocCbAlloc<U> &o) const noexcept { return buf != o.buf; }
};

static UINT open_package_body(const ustr &path, DWORD *ph, bool ignore_machine, bool &ui_owned, tt::UnwindUndo &ui_u)
{
    Ptr<Database> db;
    ustr full = path;
    if (!path.empty() && path[0] == u'#') {
        /* "#<handle>": a database handle */
        int h = 0;
        if (!stoi_strict(path.substr(1), h)) return ERROR_INVALID_HANDLE;
        db = Ptr<Database>(static_cast<Database *>(handle_get((DWORD)h, O_DB)));
        if (!db || (in_custom_action() && db->pkg_props_cb)) return ERROR_INVALID_HANDLE;
        /* Windows requires PID_REVNUMBER (9) and PID_PAGECOUNT (14) in Summary Information. */
        if (!db->suminfo || db->suminfo->str(9).empty() || !db->suminfo->props.count(14))
            return E_INSTALL_PACKAGE_INVALID;
        full.clear();
    } else if (path.empty()) {
        db = Ptr<Database>(new (std::nothrow) Database());
        if (!db) return 14 /* ERROR_OUTOFMEMORY */;
        db->read_only = false;
        db->memory_only = true;
        db->suminfo_unreadable = true;
        db->strings.assign(1, ustr());
        {
            auto *si = new (std::nothrow) SummaryInfo();
            void *cb = si ? malloc(128) : nullptr;
            if (!si || !cb) { delete si; free(cb); return 14 /* ERROR_OUTOFMEMORY */; }
            db->suminfo = std::shared_ptr<SummaryInfo>(si, std::default_delete<SummaryInfo>{}, MsiPreallocCbAlloc<char>{ cb });
        }
        full.clear();
    } else {
        db = Ptr<Database>(new (std::nothrow) Database());
        if (!db) return 14 /* ERROR_OUTOFMEMORY */;
        full = full_path(path);
        UINT r = db->open(full, 0, ustr());
        if (r) {
            if (r == E_OPEN_FAILED) {
                std::string up = unix_path(full);
                struct stat st;
                if (up.empty() || stat(up.c_str(), &st) != 0) return ERROR_FILE_NOT_FOUND;
                return E_INSTALL_PACKAGE_OPEN_FAILED;
            }
            return E_INSTALL_PACKAGE_INVALID;
        }
        /* Windows requires PID_REVNUMBER (9) and PID_PAGECOUNT (14) in Summary Information. */
        if (!db->suminfo || db->suminfo->str(9).empty() || !db->suminfo->props.count(14))
            return E_INSTALL_PACKAGE_INVALID;
    }
    Ptr<Package> p;
    UINT r = package_create(db.get(), full, ustr(), p);
    if (r) return r;
    p->ui_initialized = true;
    ui_owned = false;
    ui_u.end();
    send_ui_open_msgs(p.get(), false, true);
    *ph = handle_new(p.get());
    return ERROR_SUCCESS;
}

static UINT open_package(const ustr &path, DWORD *ph, bool ignore_machine)
{
    if (!ph) return ERROR_INVALID_PARAMETER;
    *ph = 0;
    send_ui_raw(0x0C000000 /* INSTALLMESSAGE_INITIALIZE */, nullptr);
    bool ui_owned = true;
    tt::UnwindUndo ui_u((void *)1, msi_ui_terminate_undo);
    UINT r = open_package_body(path, ph, ignore_machine, ui_owned, ui_u);
    ui_u.end();
    if (ui_owned) { ui_owned = false; send_ui_terminate(); }
    return r;
}
static WINAPI UINT tt_MsiOpenPackageW(const WCHAR *path, DWORD *ph) { if (!path) return ERROR_INVALID_PARAMETER; return open_package(wz(path), ph, false); }
static WINAPI UINT tt_MsiOpenPackageA(const char *path, DWORD *ph) { if (!path) return ERROR_INVALID_PARAMETER; return open_package(ansi_to_u16(path), ph, false); }
static WINAPI UINT tt_MsiOpenPackageExW(const WCHAR *path, DWORD opts, DWORD *ph) { if (!path || (opts & ~1u)) return ERROR_INVALID_PARAMETER; return open_package(wz(path), ph, opts & 1); }
static WINAPI UINT tt_MsiOpenPackageExA(const char *path, DWORD opts, DWORD *ph) { if (!path || (opts & ~1u)) return ERROR_INVALID_PARAMETER; return open_package(ansi_to_u16(path), ph, opts & 1); }
static WINAPI DWORD tt_MsiGetActiveDatabase(DWORD h)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_active_db(rh);
    Ptr<Package> p = pkg(h);
    if (!p) return 0;
    return handle_new(p->db.get());
}

static UINT get_property(DWORD h, const ustr &name, ustr &v)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_get_property(rh, name, v);
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    v = p->prop(name);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiGetPropertyW(DWORD h, const WCHAR *name, WCHAR *buf, DWORD *len)
{
    if (!name) return ERROR_INVALID_PARAMETER;
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    ustr v;
    UINT r = get_property(h, wz(name), v);
    if (r) return r;
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    return copy_out_w(v, buf, len);
}
static WINAPI UINT tt_MsiGetPropertyA(DWORD h, const char *name, char *buf, DWORD *len)
{
    if (!name) return ERROR_INVALID_PARAMETER;
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    ustr v;
    UINT r = get_property(h, ansi_to_u16(name), v);
    if (r) return r;
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    return copy_out_a_rpc(v, buf, len, in_custom_action());
}
static UINT set_property(DWORD h, const ustr &name, const ustr &v)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) {
        if (name.empty()) return v.empty() ? ERROR_SUCCESS : E_FUNCTION_FAILED;
        return r_set_property(rh, name, v);
    }
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    if (name.empty()) return v.empty() ? ERROR_SUCCESS : E_FUNCTION_FAILED;
    if (p->in_deferred) return E_FUNCTION_FAILED;
    p->set_prop(name, v);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSetPropertyW(DWORD h, const WCHAR *name, const WCHAR *v)
{
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    if (!name) return ERROR_INVALID_PARAMETER;
    return set_property(h, wz(name), wz(v));
}
static WINAPI UINT tt_MsiSetPropertyA(DWORD h, const char *name, const char *v)
{
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    if (!name) return ERROR_INVALID_PARAMETER;
    return set_property(h, ansi_to_u16(name), ansi_to_u16(v));
}

static int evaluate(DWORD h, const ustr &c)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_evaluate(rh, c);
    Ptr<Package> p = pkg(h);
    if (!p) return 3;   /* MSICONDITION_ERROR */
    return p->eval_condition(c);
}
static WINAPI int tt_MsiEvaluateConditionW(DWORD h, const WCHAR *c)
{
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return 3;
    if (!c) return 2;
    ustr cw;
    if (!tt_peek_guest_wstr(c, cw)) return 3;
    return evaluate(h, cw);
}
static WINAPI int tt_MsiEvaluateConditionA(DWORD h, const char *c)
{
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return 3;
    if (!c) return 2;
    std::string ca;
    if (!tt_peek_guest_astr(c, ca)) return 3;
    return evaluate(h, ansi_to_u16(ca.c_str()));
}

static UINT do_action(DWORD h, const ustr &a)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) {
        if (a.empty()) return ERROR_INVALID_PARAMETER;
        return r_do_action(rh, a);
    }
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    if (a.empty()) return ERROR_INVALID_PARAMETER;
    return p->do_action(a);
}
static WINAPI UINT tt_MsiDoActionW(DWORD h, const WCHAR *a)
{
    if (!a) return ERROR_INVALID_PARAMETER;
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    ustr aw;
    bool oom = false;
    if (!tt_peek_guest_wstr(a, aw, false, &oom)) return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    return do_action(h, aw);
}
static WINAPI UINT tt_MsiDoActionA(DWORD h, const char *a)
{
    if (!a) return ERROR_INVALID_PARAMETER;
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    std::string aa;
    bool oom = false;
    if (!tt_peek_guest_astr(a, aa, false, &oom)) return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    return do_action(h, ansi_to_u16(aa.c_str()));
}
static WINAPI UINT tt_MsiSequenceW(DWORD h, const WCHAR *t, int mode)
{
    if (!t || mode != 0) return ERROR_INVALID_PARAMETER;
    ustr tw;
    bool oom = false;
    if (!tt_peek_guest_wstr(t, tw, false, &oom)) return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (tw.empty()) return ERROR_INVALID_PARAMETER;
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_sequence(rh, tw, mode);
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    return p->sequence(tw);
}
static WINAPI UINT tt_MsiSequenceA(DWORD h, const char *t, int mode)
{
    if (!t || mode != 0) return ERROR_INVALID_PARAMETER;
    std::string ta;
    bool oom = false;
    if (!tt_peek_guest_astr(t, ta, false, &oom)) return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (ta.empty()) return ERROR_INVALID_PARAMETER;
    ustr w = ansi_to_u16(ta.c_str());
    return tt_MsiSequenceW(h, wc(w), mode);
}

static UINT get_target(DWORD h, const ustr &dir, ustr &v, bool source)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_get_target(rh, dir, v, source);
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    bool compressed = p->db && p->db->suminfo && (p->db->suminfo->integer(15, 0) & 2) && !(p->db->suminfo->integer(15, 0) & 4);
    const ustr k_sd(u"SourceDir"), k_sdu(u"SOURCEDIR"), k_tdir(u"TARGETDIR");
    for (;;) {
        {
            tt::SysvScopedLock l(p->lock);
            if (!p->cost_initialized) return E_DIRECTORY;
            if (source && (dir == k_sd || dir == k_sdu) && !p->dirs.count(dir)) {
                auto tit = p->dirs.find(k_tdir);
                if (tit != p->dirs.end()) {
                    if (!tit->second.resolved) { l.unlock(); if (!p->resolve_dirs()) return 14 /* ERROR_OUTOFMEMORY */; continue; }
                    if (!copy_ustr_locked(v, tit->second.source)) return 14 /* ERROR_OUTOFMEMORY */;
                } else {
                    if (!copy_opt_ustr_locked(v, p->prop_ptr_locked(k_sd))) return 14 /* ERROR_OUTOFMEMORY */;
                    if (!v.empty() && v.back() != u'\\' && v.back() != u'/') {
                        if (!tt::try_str_reserve(v, v.size() + 1u)) return 14 /* ERROR_OUTOFMEMORY */;
                        v.push_back(u'\\');
                    }
                }
                if (v.empty()) return E_DIRECTORY;
                if (dir == k_sd) {
                    auto it_sd = p->props.find(k_sd);
                    if (it_sd == p->props.end() || it_sd->second.empty()) {
                        p->dir_gen++;
                        if (!pkg_map_set(p->props, k_sd, v)) return 14 /* ERROR_OUTOFMEMORY */;
                    }
                }
                {
                    auto it_sd2 = p->props.find(k_sdu);
                    if (it_sd2 == p->props.end() || it_sd2->second.empty()) {
                        p->dir_gen++;
                        if (!pkg_map_set(p->props, k_sdu, v)) return 14 /* ERROR_OUTOFMEMORY */;
                    }
                }
                if (dir == k_sdu && !compressed) return E_DIRECTORY;
                return ERROR_SUCCESS;
            }
            auto it = p->dirs.find(dir);
            if (it == p->dirs.end()) return E_DIRECTORY;
            if (!it->second.resolved) { l.unlock(); if (!p->resolve_dirs()) return 14 /* ERROR_OUTOFMEMORY */; continue; }
            if (!copy_ustr_locked(v, source ? it->second.source : it->second.target)) return 14 /* ERROR_OUTOFMEMORY */;
            return ERROR_SUCCESS;
        }
    }
}
static WINAPI UINT tt_MsiGetTargetPathW(DWORD h, const WCHAR *d, WCHAR *buf, DWORD *len)
{
    if (!d) return ERROR_INVALID_PARAMETER;
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    ustr v; UINT r = get_target(h, wz(d), v, false);
    return r ? r : copy_out_w(v, buf, len);
}
static WINAPI UINT tt_MsiGetTargetPathA(DWORD h, const char *d, char *buf, DWORD *len)
{
    if (!d) return ERROR_INVALID_PARAMETER;
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    ustr v; UINT r = get_target(h, ansi_to_u16(d), v, false);
    if (r) return r;
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    return copy_out_a_rpc(v, buf, len, in_custom_action());
}
static WINAPI UINT tt_MsiGetSourcePathW(DWORD h, const WCHAR *d, WCHAR *buf, DWORD *len)
{
    if (!d) return ERROR_INVALID_PARAMETER;
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    ustr v; UINT r = get_target(h, wz(d), v, true);
    if (r) return r;
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    return copy_out_w(v, buf, len);
}
static WINAPI UINT tt_MsiGetSourcePathA(DWORD h, const char *d, char *buf, DWORD *len)
{
    if (!d) return ERROR_INVALID_PARAMETER;
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    ustr v; UINT r = get_target(h, ansi_to_u16(d), v, true);
    if (r) return r;
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    return copy_out_a_rpc(v, buf, len, in_custom_action());
}
static UINT set_target(DWORD h, const ustr &dir, const ustr &path)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) {
        if (dir.empty() || path.empty()) return ERROR_INVALID_PARAMETER;
        return r_set_target(rh, dir, path);
    }
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    if (dir.empty() || path.empty()) return ERROR_INVALID_PARAMETER;
    /* Trim leading/trailing spaces on each path component and collapse duplicate separators (Win11), off p->lock. */
    ustr clean;
    ustr norm = full_path(path);
    if (!tt::try_str_reserve(clean, norm.size() + 2u)) return 14 /* ERROR_OUTOFMEMORY */;
    size_t pos = 0;
    if (norm.size() >= 2 && (norm[0] == u'\\' || norm[0] == u'/') && (norm[1] == u'\\' || norm[1] == u'/')) {
        clean = u"\\";
        pos = 2;
    } else if (norm.size() >= 2 && norm[1] == u':') {
        clean.assign(norm, 0, 2);
        pos = 2;
    }
    while (pos < norm.size()) {
        while (pos < norm.size() && (norm[pos] == u'\\' || norm[pos] == u'/')) pos++;
        size_t end = pos;
        while (end < norm.size() && norm[end] != u'\\' && norm[end] != u'/') end++;
        size_t a = pos, b = end;
        while (a < b && norm[a] == u' ') a++;
        while (b > a && norm[b - 1] == u' ') b--;
        if (a < b) { clean += u'\\'; clean.append(norm, a, b - a); }
        pos = end;
    }
    ustr final_val = with_bs(clean.empty() ? norm : clean);
    {
        tt::SysvScopedLock l(p->lock);
        if (!p->dirs.count(dir)) return E_DIRECTORY;
        p->dirs_resolved = false;
        p->dir_gen++;
        if (!pkg_map_set(p->props, dir, final_val) ||
            !pkg_map_set_bool(p->dir_set, dir, true))
            return 14 /* ERROR_OUTOFMEMORY */;
        for (auto &d : p->dirs) {
            d.second.resolved = false;
            ustr cur = d.second.parent;
            for (int hop = 0; hop < 64 && !cur.empty(); hop++) {
                if (cur == dir) {
                    if (!pkg_map_set_bool(p->dir_set, d.first, false)) return 14 /* ERROR_OUTOFMEMORY */;
                    break;
                }
                auto pit = p->dirs.find(cur);
                if (pit == p->dirs.end() || pit->second.parent == cur) break;
                cur = pit->second.parent;
            }
        }
    }
    return p->refresh_file_targets() ? ERROR_SUCCESS : 14 /* ERROR_OUTOFMEMORY */;
}
static WINAPI UINT tt_MsiSetTargetPathW(DWORD h, const WCHAR *d, const WCHAR *path)
{
    if (!d || !path) return ERROR_INVALID_PARAMETER;
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    return set_target(h, wz(d), wz(path));
}
static WINAPI UINT tt_MsiSetTargetPathA(DWORD h, const char *d, const char *path)
{
    if (!d || !path) return ERROR_INVALID_PARAMETER;
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    return set_target(h, ansi_to_u16(d), ansi_to_u16(path));
}

static UINT comp_state(DWORD h, const ustr &c, int *inst, int *act, bool feature)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_comp_state(rh, c, inst, act, feature);
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    int iv = 0, av = 0;
    {
        tt::SysvScopedLock l(p->lock);
        if (!p->cost_initialized) return feature ? E_UNKNOWN_FEATURE : E_UNKNOWN_COMPONENT;
        if (feature) {
            auto it = p->features.find(c);
            if (it == p->features.end()) return E_UNKNOWN_FEATURE;
            iv = it->second.installed;
            av = it->second.action;
        } else {
            auto it = p->comps.find(c);
            if (it == p->comps.end()) return E_UNKNOWN_COMPONENT;
            iv = it->second.installed;
            av = it->second.action;
        }
    }
    if (inst) *inst = iv;
    if (act) *act = av;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiGetComponentStateW(DWORD h, const WCHAR *c, int *i, int *a)
{
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    if (!c) return in_custom_action() ? E_UNKNOWN_COMPONENT : ERROR_INVALID_PARAMETER;
    if (in_custom_action() && (!i || !a)) return 1780 /* RPC_X_NULL_REF_POINTER */;
    return comp_state(h, wz(c), i, a, false);
}
static WINAPI UINT tt_MsiGetComponentStateA(DWORD h, const char *c, int *i, int *a)
{
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    if (!c) return in_custom_action() ? E_UNKNOWN_COMPONENT : ERROR_INVALID_PARAMETER;
    if (in_custom_action() && (!i || !a)) return 1780 /* RPC_X_NULL_REF_POINTER */;
    return comp_state(h, ansi_to_u16(c), i, a, false);
}
static WINAPI UINT tt_MsiGetFeatureStateW(DWORD h, const WCHAR *c, int *i, int *a)
{
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    if (!c) return in_custom_action() ? E_UNKNOWN_FEATURE : ERROR_INVALID_PARAMETER;
    if (in_custom_action() && (!i || !a)) return 1780 /* RPC_X_NULL_REF_POINTER */;
    return comp_state(h, wz(c), i, a, true);
}
static WINAPI UINT tt_MsiGetFeatureStateA(DWORD h, const char *c, int *i, int *a)
{
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    if (!c) return in_custom_action() ? E_UNKNOWN_FEATURE : ERROR_INVALID_PARAMETER;
    if (in_custom_action() && (!i || !a)) return 1780 /* RPC_X_NULL_REF_POINTER */;
    return comp_state(h, ansi_to_u16(c), i, a, true);
}
static UINT set_state(DWORD h, const ustr &c, int state, bool feature)
{
    if (feature) {
        if (state != IS_LOCAL && state != IS_ABSENT && state != IS_SOURCE && state != IS_ADVERTISED && state != IS_UNKNOWN && state != IS_DEFAULT)
            return ERROR_INVALID_PARAMETER;
    } else {
        if (state != IS_LOCAL && state != IS_ABSENT && state != IS_SOURCE && state != IS_UNKNOWN && state != IS_DEFAULT)
            return ERROR_INVALID_PARAMETER;
    }
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_set_state(rh, c, state, feature);
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    if (state == IS_DEFAULT) state = IS_LOCAL;
    bool run_costing = false;
    {
        tt::SysvScopedLock l(p->lock);
        if (feature) {
            auto it = p->features.find(c);
            if (it == p->features.end()) return E_UNKNOWN_FEATURE;
            if (state == IS_ADVERTISED && (it->second.attrs & 0x08 /* msidbFeatureAttributesDisallowAdvertise */))
                state = IS_ABSENT;
            it->second.request = state;
            if (p->costed) {
                run_costing = true;
            } else {
                it->second.action = state;
                for (auto &ckv : p->comps) {
                    Comp &comp = ckv.second;
                    if (comp.request != IS_UNKNOWN) continue;
                    bool wl = false, ws = false, wa = false;
                    for (const auto &fn : comp.features) {
                        auto fit = p->features.find(fn);
                        if (fit == p->features.end()) continue;
                        if (fit->second.action == IS_LOCAL) wl = true;
                        else if (fit->second.action == IS_SOURCE) ws = true;
                        else if (fit->second.action == IS_ADVERTISED) wa = true;
                    }
                    comp.action = wl ? IS_LOCAL : ws ? IS_SOURCE : wa ? IS_ADVERTISED : IS_UNKNOWN;
                }
            }
        } else {
            auto it = p->comps.find(c);
            if (it == p->comps.end()) return E_UNKNOWN_COMPONENT;
            it->second.request = state;
            if (state == IS_ABSENT && (it->second.id.empty() || it->second.installed == IS_UNKNOWN || it->second.installed == IS_ABSENT))
                it->second.action = IS_UNKNOWN;
            else
                it->second.action = state;
        }
    }
    if (run_costing) p->costing();
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSetComponentStateW(DWORD h, const WCHAR *c, int s) { if (!c) return in_custom_action() ? E_UNKNOWN_COMPONENT : ERROR_INVALID_PARAMETER; return set_state(h, wz(c), s, false); }
static WINAPI UINT tt_MsiSetComponentStateA(DWORD h, const char *c, int s) { if (!c) return in_custom_action() ? E_UNKNOWN_COMPONENT : ERROR_INVALID_PARAMETER; return set_state(h, ansi_to_u16(c), s, false); }
static WINAPI UINT tt_MsiSetFeatureStateW(DWORD h, const WCHAR *c, int s) { if (!c) return in_custom_action() ? E_UNKNOWN_FEATURE : ERROR_INVALID_PARAMETER; return set_state(h, wz(c), s, true); }
static WINAPI UINT tt_MsiSetFeatureStateA(DWORD h, const char *c, int s) { if (!c) return in_custom_action() ? E_UNKNOWN_FEATURE : ERROR_INVALID_PARAMETER; return set_state(h, ansi_to_u16(c), s, true); }
static UINT set_feature_attributes_impl(DWORD h, const ustr &feat, DWORD attrs)
{
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    if (feat.empty()) return E_UNKNOWN_FEATURE;
    tt::SysvScopedLock l(p->lock);
    if (!p->cost_initialized || p->costed || p->prop_locked(u"CostingComplete") == u"1")
        return E_FUNCTION_FAILED;
    auto it = p->features.find(feat);
    if (it == p->features.end()) return E_UNKNOWN_FEATURE;
    /* Map INSTALLFEATUREATTRIBUTE_* flags to msidbFeatureAttributes* bits */
    int mapped = 0;
    if (attrs & 0x02u /* INSTALLFEATUREATTRIBUTE_FAVORSOURCE */)            mapped |= 1;
    if (attrs & 0x04u /* INSTALLFEATUREATTRIBUTE_FOLLOWPARENT */)           mapped |= 2;
    if (attrs & 0x08u /* INSTALLFEATUREATTRIBUTE_FAVORADVERTISE */)         mapped |= 4;
    if (attrs & 0x10u /* INSTALLFEATUREATTRIBUTE_DISALLOWADVERTISE */)      mapped |= 8;
    if (attrs & 0x20u /* INSTALLFEATUREATTRIBUTE_NOUNSUPPORTEDADVERTISE */) mapped |= 32;
    it->second.attrs = mapped;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSetFeatureAttributesW(DWORD h, const WCHAR *feat, DWORD attrs)
{
    if (!pkg(h)) return ERROR_INVALID_HANDLE;
    ustr fw;
    if (!feat) return E_UNKNOWN_FEATURE;
    if (!probe_wstr(feat, fw)) return ERROR_INVALID_PARAMETER;
    return set_feature_attributes_impl(h, fw, attrs);
}
static WINAPI UINT tt_MsiSetFeatureAttributesA(DWORD h, const char *feat, DWORD attrs)
{
    if (!pkg(h)) return ERROR_INVALID_HANDLE;
    std::string fa;
    if (!feat) return E_UNKNOWN_FEATURE;
    if (!probe_astr(feat, fa)) return ERROR_INVALID_PARAMETER;
    return set_feature_attributes_impl(h, ansi_to_u16(fa.c_str()), attrs);
}
static WINAPI UINT tt_MsiSetInstallLevel(DWORD h, int level)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_install_level(rh, level);
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    p->set_prop(u"INSTALLLEVEL", itos(level));
    if (p->costed) p->costing();
    return ERROR_SUCCESS;
}
static WINAPI BOOL tt_MsiGetMode(DWORD h, int mode)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_get_mode(rh, mode);
    Ptr<Package> p = pkg(h);
    if (!p) return FALSE;
    switch (mode) {
    case 2: return !p->prop(u"Installed").empty();           /* MSIRUNMODE_MAINTENANCE */
    case 4: { tt::SysvScopedLock l(ui_lock); return !ui.log_path.empty(); }   /* LOGENABLED */
    case 5: return TRUE;                                       /* OPERATIONS */
    case 6: return p->reboot == 1;                             /* REBOOTATEND */
    case 7: return p->reboot == 2;                             /* REBOOTNOW */
    case 15: return p->in_deferred;                            /* MSIRUNMODE_SCHEDULED is 16; 15 RESERVED */
    case 16: return p->in_deferred && !p->rollback_mode && !p->commit_mode;
    case 17: return p->rollback_mode;
    case 18: return p->commit_mode;
    default: return FALSE;
    }
}
static WINAPI UINT tt_MsiSetMode(DWORD h, int mode, BOOL on)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_set_mode(rh, mode, on);
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    if (mode == 6) { p->reboot = on ? std::max(p->reboot, 1) : 0; return ERROR_SUCCESS; }
    if (mode == 7) { p->reboot = on ? 2 : 0; return ERROR_SUCCESS; }
    return E_FUNCTION_FAILED;
}
static WINAPI WORD tt_MsiGetLanguage(DWORD h)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_language(rh);
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    int v = 0;
    stoi_strict(p->prop(u"ProductLanguage"), v);
    return (WORD)v;
}
static WINAPI int tt_MsiProcessMessage(DWORD h, int type, DWORD hrec)
{
    int kind = type & 0xFF000000;
    if (kind == 0x0C000000 /* INITIALIZE */ || kind == 0x0D000000 /* TERMINATE */) return -1;
    if (DWORD rh = remote_of(h, O_PACKAGE)) {
        Ptr<Record> r(static_cast<Record *>(handle_get(hrec, O_RECORD)));
        if (!r) return -1;
        return r_process_message(rh, type, r.get());
    }
    Ptr<Package> p = pkg(h);
    if (!p) return -1;
    Ptr<Record> r(static_cast<Record *>(handle_get(hrec, O_RECORD)));
    if (!r) return -1;
    if (kind == 0x0B000000 /* COMMONDATA */ && r->integer(1) == 1) return -1;
    return p->message(type, r.get());
}
static int comp_cost_sectors(const Package *p, const ustr &comp)
{
    int64_t total = 0;
    for (const auto &fl : p->files) {
        if (fl.comp != comp || fl.size <= 0) continue;
        total += (((int64_t)fl.size + 4095) / 4096) * 8;
    }
    return total > INT_MAX ? INT_MAX : (int)total;
}
static WINAPI UINT tt_MsiGetFeatureCostW(DWORD h, const WCHAR *f, int tree, int state, int *cost)
{
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    if (!cost) return in_custom_action() ? 1780 : ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(cost, sizeof(int))) return ERROR_INVALID_PARAMETER;
    ustr fw;
    if (!f) { if (in_custom_action()) *cost = 0; return ERROR_INVALID_PARAMETER; }
    if (!probe_wstr(f, fw)) return ERROR_INVALID_PARAMETER;
    if (state < IS_UNKNOWN || state > IS_DEFAULT) return ERROR_INVALID_PARAMETER;
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_feature_cost(rh, fw, tree, state, cost);
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    int out_cost = 0;
    {
        tt::SysvScopedLock l(p->lock);
        if (!p->features.count(fw)) return E_UNKNOWN_FEATURE;
        std::set<ustr> feats;
        auto try_add_feat = [&](const ustr &fn) -> int {
            if (feats.count(fn)) return 0;
            ustr fc;
            if (!tt::try_str_reserve(fc, fn.size())) return -1;
            fc = fn;
            if (!tt::try_alloc_probe(sizeof(ustr) + 64u)) return -1;
            feats.insert(std::move(fc));
            return 1;
        };
        if (try_add_feat(fw) < 0) return 14 /* ERROR_OUTOFMEMORY */;
        if (tree == 1 /* MSICOSTTREE_CHILDREN */) {
            bool added = true;
            while (added) {
                added = false;
                for (const auto &kv : p->features) {
                    if (!kv.second.parent.empty() && feats.count(kv.second.parent)) {
                        int ir = try_add_feat(kv.first);
                        if (ir < 0) return 14 /* ERROR_OUTOFMEMORY */;
                        if (ir > 0) added = true;
                    }
                }
            }
        } else if (tree == 2 /* MSICOSTTREE_PARENTS */) {
            ustr cur = fw;
            for (;;) {
                auto it = p->features.find(cur);
                if (it == p->features.end() || it->second.parent.empty()) break;
                cur = it->second.parent;
                int ir = try_add_feat(cur);
                if (ir < 0) return 14 /* ERROR_OUTOFMEMORY */;
                if (ir == 0) break;
            }
        }
        int64_t total = 0;
        for (const auto &ckv : p->comps) {
            bool in_feat = false;
            for (const auto &fn : ckv.second.features) if (feats.count(fn)) { in_feat = true; break; }
            if (!in_feat) continue;
            if (ckv.second.installed != IS_LOCAL && state != IS_LOCAL && state != IS_DEFAULT) continue;
            total += comp_cost_sectors(p.get(), ckv.first);
        }
        out_cost = total > INT_MAX ? INT_MAX : (int)total;
    }
    *cost = out_cost;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiGetFeatureCostA(DWORD h, const char *f, int tree, int state, int *cost)
{
    if (!remote_of(h, O_PACKAGE) && !pkg(h)) return ERROR_INVALID_HANDLE;
    if (!cost) return in_custom_action() ? 1780 : ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(cost, sizeof(int))) return ERROR_INVALID_PARAMETER;
    std::string fa;
    if (!f) { if (in_custom_action()) *cost = 0; return ERROR_INVALID_PARAMETER; }
    if (!probe_astr(f, fa)) return ERROR_INVALID_PARAMETER;
    ustr w = ansi_to_u16(fa.c_str());
    return tt_MsiGetFeatureCostW(h, wc(w), tree, state, cost);
}
static UINT enum_comp_costs(DWORD h, const ustr *comp, DWORD idx, int state, ustr &drive_out, int *cost, int *temp)
{
    Ptr<Package> p = pkg(h);
    if (!p && !remote_of(h, O_PACKAGE)) return ERROR_INVALID_HANDLE;
    if (state < IS_UNKNOWN || state > IS_DEFAULT) return ERROR_INVALID_PARAMETER;
    if (p && !p->cost_initialized) return E_INVALID_HANDLE_STATE;
    if (p && (!p->costed || !p->install_validated)) return E_FUNCTION_NOT_CALLED;
    if (p && comp && !comp->empty()) {
        tt::SysvScopedLock l(p->lock);
        if (!p->comps.count(*comp)) return E_UNKNOWN_COMPONENT;
    }
    if (idx) return ERROR_NO_MORE_ITEMS;
    drive_out = u"C:";
    if (p && comp && !comp->empty()) {
        int c = 0;
        {
            tt::SysvScopedLock l(p->lock);
            c = comp_cost_sectors(p.get(), *comp);
        }
        *cost = c;
        *temp = 0;
    } else {
        *cost = 0;
        *temp = 8;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumComponentCostsW(DWORD h, const WCHAR *c, DWORD idx, int state, WCHAR *drive, DWORD *len, int *cost, int *temp)
{
    if (!drive || !len || !cost || !temp) return ERROR_INVALID_PARAMETER;
    ustr cw;
    if (c && !probe_wstr(c, cw)) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(len, sizeof(DWORD)) || !tt_mem_writable(cost, sizeof(int)) || !tt_mem_writable(temp, sizeof(int)))
        return ERROR_INVALID_PARAMETER;
    ustr drv;
    UINT r = enum_comp_costs(h, c ? &cw : nullptr, idx, state, drv, cost, temp);
    if (r) return r;
    return copy_out_w(drv, drive, len);
}
static WINAPI UINT tt_MsiEnumComponentCostsA(DWORD h, const char *c, DWORD idx, int state, char *drive, DWORD *len, int *cost, int *temp)
{
    if (!drive || !len || !cost || !temp) return ERROR_INVALID_PARAMETER;
    std::string ca;
    if (c && !probe_astr(c, ca)) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(len, sizeof(DWORD)) || !tt_mem_writable(cost, sizeof(int)) || !tt_mem_writable(temp, sizeof(int)))
        return ERROR_INVALID_PARAMETER;
    ustr cw = c ? ansi_to_u16(ca.c_str()) : ustr();
    ustr drv;
    UINT r = enum_comp_costs(h, c ? &cw : nullptr, idx, state, drv, cost, temp);
    if (r) return r;
    return copy_out_a_rpc(drv, drive, len, in_custom_action());
}
/* MsiVerifyDiskSpace: the files of the components to be installed locally, per target volume, against the free space
 * there (costing must have begun: CostInitialize); 112 ERROR_DISK_FULL when a volume is short */
static UINT verify_disk_space(Package *p)
{
    std::map<ustr, uint64_t> need;   /* volume root ("C:\\") -> bytes */
    for (;;) {
        bool resolved_all = true;
        {
            tt::SysvScopedLock l(p->lock);
            if (!p->cost_initialized) return E_INVALID_HANDLE_STATE;
            if (!p->dirs_resolved) {
                resolved_all = false;
            } else {
                need.clear();
                for (const auto &ckv : p->comps) {
                    if (ckv.second.action != IS_LOCAL) continue;
                    auto dit = p->dirs.find(ckv.second.dir);
                    if (dit == p->dirs.end()) continue;
                    if (!dit->second.resolved) { resolved_all = false; break; }
                    const ustr &t = dit->second.target;
                    if (t.size() < 3 || t[1] != u':' || t[2] != u'\\') continue;   /* UNC targets: not a local volume */
                    ustr vol = upper(t.substr(0, 3));
                    auto nit = need.find(vol);
                    if (nit == need.end()) {
                        if (!tt::try_alloc_probe(sizeof(std::map<ustr, uint64_t>::value_type) + 64u)) return 14 /* ERROR_OUTOFMEMORY */;
                        nit = need.emplace(std::move(vol), 0u).first;
                    }
                    nit->second += (uint64_t)comp_cost_sectors(p, ckv.first) * 512u;
                }
            }
        }
        if (!resolved_all) { if (!p->resolve_dirs()) return 14 /* ERROR_OUTOFMEMORY */; continue; }
        break;
    }
    auto free_space = MSI_API("kernel32", "GetDiskFreeSpaceExW", BOOL (WINAPI *)(const WCHAR *, uint64_t *, uint64_t *, uint64_t *));
    for (const auto &v : need) {
        uint64_t avail = 0;
        if (v.second && free_space(wc(v.first), &avail, nullptr, nullptr) && avail < v.second) return 112 /* ERROR_DISK_FULL */;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiVerifyDiskSpace(DWORD h)
{
    if (DWORD rh = remote_of(h, O_PACKAGE)) return r_verify_disk_space(rh);
    Ptr<Package> p = pkg(h);
    return p ? verify_disk_space(p.get()) : ERROR_INVALID_HANDLE;
}
static DWORD map_feature_attrs(int raw)
{
    DWORD out = (raw & 1) ? 0x02u /* FAVORSOURCE */ : 0x01u /* FAVORLOCAL */;
    if (raw & 2)  out |= 0x04u;   /* FOLLOWPARENT */
    if (raw & 4)  out |= 0x08u;   /* FAVORADVERTISE */
    if (raw & 8)  out |= 0x10u;   /* DISALLOWADVERTISE */
    if (raw & 32) out |= 0x20u;   /* NOUNSUPPORTEDADVERTISE */
    return out;
}
static WINAPI UINT tt_MsiGetFeatureInfoW(DWORD h, const WCHAR *f, DWORD *attrs, WCHAR *title, DWORD *tlen, WCHAR *help, DWORD *hlen)
{
    ustr fw;
    if (!probe_wstr(f, fw)) return ERROR_INVALID_PARAMETER;
    if (attrs && !tt_mem_writable(attrs, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if ((title && !tlen) || (help && !hlen)) return ERROR_INVALID_PARAMETER;
    if (tlen && !tt_mem_writable(tlen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (hlen && !tt_mem_writable(hlen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    if (fw.empty()) return E_UNKNOWN_FEATURE;
    DWORD a = 0;
    ustr ttl, desc;
    {
        tt::SysvScopedLock l(p->lock);
        auto it = p->features.find(fw);
        if (it == p->features.end()) return E_UNKNOWN_FEATURE;
        a = map_feature_attrs(it->second.attrs);
        if (tlen) ttl = it->second.title;
        if (hlen) desc = it->second.description;
    }
    if (attrs) *attrs = a;
    UINT rt = tlen ? copy_out_w(ttl, title, tlen) : ERROR_SUCCESS;
    UINT rh = hlen ? copy_out_w(desc, help, hlen) : ERROR_SUCCESS;
    return rt ? rt : rh;
}
static WINAPI UINT tt_MsiGetFeatureInfoA(DWORD h, const char *f, DWORD *attrs, char *title, DWORD *tlen, char *help, DWORD *hlen)
{
    std::string fa;
    if (!probe_astr(f, fa)) return ERROR_INVALID_PARAMETER;
    if (attrs && !tt_mem_writable(attrs, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if ((title && !tlen) || (help && !hlen)) return ERROR_INVALID_PARAMETER;
    if (tlen && !tt_mem_writable(tlen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (hlen && !tt_mem_writable(hlen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    if (fa.empty()) return E_UNKNOWN_FEATURE;
    ustr fw = ansi_to_u16(fa.c_str());
    DWORD a = 0;
    ustr ttl, desc;
    {
        tt::SysvScopedLock l(p->lock);
        auto it = p->features.find(fw);
        if (it == p->features.end()) return E_UNKNOWN_FEATURE;
        a = map_feature_attrs(it->second.attrs);
        if (tlen) ttl = it->second.title;
        if (hlen) desc = it->second.description;
    }
    if (attrs) *attrs = a;
    UINT rt = tlen ? copy_out_a(ttl, title, tlen) : ERROR_SUCCESS;
    UINT rh = hlen ? copy_out_a(desc, help, hlen) : ERROR_SUCCESS;
    return rt ? rt : rh;
}
static WINAPI UINT tt_MsiGetFeatureValidStatesW(DWORD h, const WCHAR *f, DWORD *states)
{
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    ustr fw;
    if (!probe_wstr(f, fw) || !states || !tt_mem_writable(states, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    DWORD mask = 0;
    {
        tt::SysvScopedLock l(p->lock);
        auto it = p->features.find(fw);
        if (it == p->features.end()) return E_UNKNOWN_FEATURE;
        int a = it->second.attrs;
        mask = (1u << IS_LOCAL) | (1u << IS_SOURCE);
        if (!(a & 16)) mask |= (1u << IS_ABSENT);          /* msidbFeatureAttributesUIDisallowAbsent = 16 */
        if (!(a & 8))  mask |= (1u << IS_ADVERTISED);      /* msidbFeatureAttributesDisallowAdvertise = 8 */
    }
    *states = mask;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiGetFeatureValidStatesA(DWORD h, const char *f, DWORD *states)
{
    if (!pkg(h)) return ERROR_INVALID_HANDLE;
    std::string fa;
    if (!probe_astr(f, fa)) return ERROR_INVALID_PARAMETER;
    ustr w = ansi_to_u16(fa.c_str());
    return tt_MsiGetFeatureValidStatesW(h, wc(w), states);
}
static ustr read_product_property_val(Package *p, const ustr &name)
{
    ustr val;
    if (p->db) {
        tt::SysvScopedLock dl(p->db->lock);
        if (p->db->has_table(u"Property")) {
            Ptr<Record> prm = make_rec(1);
            if (prm) {
                prm->f[1] = Field::of(name);
                std::vector<Ptr<Record>> rows;
                if (!p->db->run_locked(u"SELECT `Value` FROM `Property` WHERE `Property` = ?", prm.get(), &rows) && !rows.empty())
                    val = rows[0]->str(1);
            }
        }
    }
    return val;
}
static WINAPI UINT tt_MsiGetProductPropertyW(DWORD h, const WCHAR *prop, WCHAR *buf, DWORD *len)
{
    if (!prop) return ERROR_INVALID_PARAMETER;
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    ustr name;
    if (!probe_wstr(prop, name)) return ERROR_INVALID_PARAMETER;
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    if (len && !tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (name.empty()) return copy_out_w(ustr(), buf, len);
    return copy_out_w(read_product_property_val(p.get(), name), buf, len);
}
static WINAPI UINT tt_MsiGetProductPropertyA(DWORD h, const char *prop, char *buf, DWORD *len)
{
    if (!prop) return ERROR_INVALID_PARAMETER;
    Ptr<Package> p = pkg(h);
    if (!p) return ERROR_INVALID_HANDLE;
    std::string pa;
    if (!probe_astr(prop, pa)) return ERROR_INVALID_PARAMETER;
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    if (len && !tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (pa.empty()) return copy_out_a(ustr(), buf, len);
    return copy_out_a(read_product_property_val(p.get(), ansi_to_u16(pa.c_str())), buf, len);
}

TT_EXPORTS("msi", msi_package,
    TT_X(MsiOpenPackageW), TT_X(MsiOpenPackageA), TT_X(MsiOpenPackageExW), TT_X(MsiOpenPackageExA), TT_X(MsiGetActiveDatabase),
    TT_X(MsiGetPropertyW), TT_X(MsiGetPropertyA), TT_X(MsiSetPropertyW), TT_X(MsiSetPropertyA),
    TT_X(MsiEvaluateConditionW), TT_X(MsiEvaluateConditionA), TT_X(MsiDoActionW), TT_X(MsiDoActionA), TT_X(MsiSequenceW), TT_X(MsiSequenceA),
    TT_X(MsiGetTargetPathW), TT_X(MsiGetTargetPathA), TT_X(MsiGetSourcePathW), TT_X(MsiGetSourcePathA), TT_X(MsiSetTargetPathW), TT_X(MsiSetTargetPathA),
    TT_X(MsiGetComponentStateW), TT_X(MsiGetComponentStateA), TT_X(MsiGetFeatureStateW), TT_X(MsiGetFeatureStateA),
    TT_X(MsiSetComponentStateW), TT_X(MsiSetComponentStateA), TT_X(MsiSetFeatureStateW), TT_X(MsiSetFeatureStateA),
    TT_X(MsiSetFeatureAttributesW), TT_X(MsiSetFeatureAttributesA), TT_X(MsiSetInstallLevel),
    TT_X(MsiGetMode), TT_X(MsiSetMode), TT_X(MsiGetLanguage), TT_X(MsiProcessMessage),
    TT_X(MsiGetFeatureCostW), TT_X(MsiGetFeatureCostA), TT_X(MsiEnumComponentCostsW), TT_X(MsiEnumComponentCostsA), TT_X(MsiVerifyDiskSpace),
    TT_X(MsiGetFeatureInfoW), TT_X(MsiGetFeatureInfoA), TT_X(MsiGetFeatureValidStatesW), TT_X(MsiGetFeatureValidStatesA),
    TT_X(MsiGetProductPropertyW), TT_X(MsiGetProductPropertyA))
