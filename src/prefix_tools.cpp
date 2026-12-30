/*
 * Prefix tooling & optional containment (Phase 7.4):
 *   - titania --clone-prefix SRC DST          CoW reflink clone (FICLONE) with copy_file_range / read+write fallback
 *   - titania --reset-prefix [--keep-users] [PFX]  stop prefix processes, validate PFX, reset & re-init skeleton
 *   - titania --kill-prefix [PFX]             clean SIGTERM -> bounded wait -> SIGKILL shutdown of prefix processes
 *   - --no-z-drive / TITANIA_NO_Z_DRIVE=1     hide/block Z: -> / while keeping C: and launched .exe dir accessible
 *   - --sandbox / TITANIA_LANDLOCK=1|strict   Linux Landlock filesystem containment before guest entry
 */
#include "titania.h"
#include "prefix_tools.h"
#include "util/ascii.h"
#include "util/proc_id.h"
#include "util/runtime_exe.h"
#include "util/home_dir.h"
#include "util/run_dir.h"
#include "util/fd_io.h"
#include "util/fnv1a.h"
#include "util/open_eintr.h"
#include "util/readdir.h"
#include "util/readlink_str.h"
#include "util/xattr_copy.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <linux/input.h>
#include <linux/landlock.h>
#include <linux/openat2.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <set>
#include <string>
#include <vector>

namespace tt_process { const char *prefix_path(char *buf, size_t n); }   /* src/process_env.cpp */
extern void tt_prefix_init_for(const char *canon_prefix);                 /* src/process_env.cpp */
extern bool tt_prefix_run_dir_for(const char *prefix, char *out, size_t cap, bool create); /* src/orpc.cpp */
extern const char *tt_rt_dir(void);                                       /* src/hbroker.cpp */
extern uint64_t tt_proc_start(pid_t pid);                                 /* src/hbroker.cpp */
extern bool tt_proc_alive(pid_t pid, uint64_t start);                     /* src/hbroker.cpp */
extern uint64_t tt_pidns_id(void);                                        /* src/hbroker.cpp */
extern bool tt_proc_ours(void);                                           /* src/hbroker.cpp */

#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#ifndef LANDLOCK_RESTRICT_SELF_TSYNC
#define LANDLOCK_RESTRICT_SELF_TSYNC (1U << 3)
#endif

extern bool tt_prefix_live_try(int fd), tt_prefix_live_session0(int fd);   /* process_env.cpp */
namespace {

uint64_t monotonic_ns(void)
{
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

void sleep_ms_eintr(uint64_t ms)
{
    uint64_t deadline = monotonic_ns() + ms * 1000000ull;
    for (;;) {
        uint64_t now = monotonic_ns();
        if (now >= deadline) break;
        uint64_t rem = deadline - now;
        struct timespec ts = { (time_t)(rem / 1000000000ull), (long)(rem % 1000000000ull) };
        if (nanosleep(&ts, nullptr) == 0 || errno != EINTR) break;
    }
}

bool ends_with(const char *s, const char *suf)
{
    size_t sl = strlen(s), fl = strlen(suf);
    return sl >= fl && !memcmp(s + sl - fl, suf, fl);
}

std::string canonical_or_clean(const char *p)
{
    if (!p || !*p) return "";
    char *rp = realpath(p, nullptr);
    if (rp) {
        std::string r(rp);
        free(rp);
        while (r.size() > 1 && r.back() == '/') r.pop_back();
        return r;
    }
    std::string r(p);
    while (r.size() > 1 && r.back() == '/') r.pop_back();
    return r;
}

bool path_is_within(const std::string &child, const std::string &parent)
{
    if (parent.empty() || child.size() < parent.size()) return false;
    if (parent == "/") return !child.empty() && child[0] == '/';
    return !child.compare(0, parent.size(), parent) &&
           (child.size() == parent.size() || child[parent.size()] == '/');
}

/* Safe iterative removal of directory contents (never follows symlinks, never mutates during readdir, guards bind cycles by (dev, ino)). */
bool rm_contents_at(int root_dfd, const char *keep_entry_ci)
{
    struct DirFrame {
        int dfd;
        bool own_fd;
        std::string name_in_parent;
        std::pair<dev_t, ino_t> id;
        bool has_id;
        std::vector<std::string> names;
        size_t idx = 0;
    };
    auto read_entries = [](int dfd, const char *keep_ci, std::vector<std::string> &out) -> bool {
        int dupfd = fcntl(dfd, F_DUPFD_CLOEXEC, 0);
        if (dupfd < 0) return false;
        DIR *d = fdopendir(dupfd);
        if (!d) { close(dupfd); return false; }
        rewinddir(d);
        while (struct dirent *de = tt_readdir(d)) {
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
            if (keep_ci && !strcasecmp(de->d_name, keep_ci)) continue;
            out.emplace_back(de->d_name);
        }
        closedir(d);
        return true;
    };
    std::set<std::pair<dev_t, ino_t>> active;
    std::vector<DirFrame> stack;
    struct stat root_st;
    DirFrame root_fr{ root_dfd, false, {}, { 0, 0 }, false, {}, 0 };
    if (fstat(root_dfd, &root_st) == 0) {
        root_fr.id = { root_st.st_dev, root_st.st_ino };
        root_fr.has_id = true;
        active.insert(root_fr.id);
    }
    if (!read_entries(root_dfd, keep_entry_ci, root_fr.names)) return false;
    stack.push_back(std::move(root_fr));
    bool ok = true;
    while (!stack.empty()) {
        DirFrame &fr = stack.back();
        if (fr.idx >= fr.names.size()) {
            int done_fd = fr.dfd;
            bool own = fr.own_fd;
            std::string done_name = std::move(fr.name_in_parent);
            if (fr.has_id) active.erase(fr.id);
            stack.pop_back();
            if (own) close(done_fd);
            if (!stack.empty() && !done_name.empty()) {
                if (unlinkat(stack.back().dfd, done_name.c_str(), AT_REMOVEDIR) != 0 && errno != ENOENT) ok = false;
            }
            continue;
        }
        std::string name = std::move(fr.names[fr.idx++]);
        struct stat st;
        if (fstatat(fr.dfd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno != ENOENT) ok = false;
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            std::pair<dev_t, ino_t> cid{ st.st_dev, st.st_ino };
            if (active.count(cid)) { ok = false; continue; }
            int sub = tt_openat_eintr(fr.dfd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub < 0 && errno == EACCES) {
                /* Symlink-safe chmod via O_PATH + /proc/self/fd/<fd> for owner-unreadable directories. */
                int pfd = tt_openat_eintr(fr.dfd, name.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
                if (pfd >= 0) {
                    struct stat pst;
                    if (fstat(pfd, &pst) == 0 && S_ISDIR(pst.st_mode)) {
                        char fdpath[64];
                        snprintf(fdpath, sizeof fdpath, "/proc/self/fd/%d", pfd);
                        (void)chmod(fdpath, (pst.st_mode & 07777) | 0700);
                    }
                    close(pfd);
                }
                sub = tt_openat_eintr(fr.dfd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            }
            if (sub >= 0) {
                if ((st.st_mode & 0700) != 0700) (void)fchmod(sub, (st.st_mode & 07777) | 0700);
                struct stat sub_st;
                if (fstat(sub, &sub_st) == 0) cid = { sub_st.st_dev, sub_st.st_ino };
                if (active.count(cid)) { close(sub); ok = false; continue; }
                DirFrame child{ sub, true, std::move(name), cid, true, {}, 0 };
                if (!read_entries(sub, nullptr, child.names)) {
                    close(sub);
                    ok = false;
                    if (unlinkat(fr.dfd, child.name_in_parent.c_str(), AT_REMOVEDIR) != 0 && errno != ENOENT) ok = false;
                } else {
                    active.insert(cid);
                    stack.push_back(std::move(child));
                }
            } else {
                if (errno != ENOENT) ok = false;
                if (unlinkat(fr.dfd, name.c_str(), AT_REMOVEDIR) != 0 && errno != ENOENT) ok = false;
            }
        } else {
            if (unlinkat(fr.dfd, name.c_str(), 0) != 0 && errno != ENOENT) ok = false;
        }
    }
    return ok;
}

void rm_tree_path(const std::string &path)
{
    int fd = tt_open_eintr(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        rm_contents_at(fd, nullptr);
        close(fd);
    }
    rmdir(path.c_str());
}

/* ------------------------------------------------------------------ CoW reflink clone */

[[gnu::noinline]] bool copy_fd_fallback(int sfd, int dfd, off_t size)
{
    off_t rem = size;
    bool use_cfr = (rem > 0);
    while (use_cfr && rem > 0) {
        size_t chunk = rem > (off_t)(1u << 26) ? (1u << 26) : (size_t)rem;
        ssize_t n = copy_file_range(sfd, nullptr, dfd, nullptr, chunk, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EXDEV || errno == ENOSYS || errno == EOPNOTSUPP || errno == EINVAL || errno == EPERM || errno == EACCES) {
                use_cfr = false;
                break;
            }
            return false;
        }
        if (n == 0) {   /* before the end: read() may still have the rest */
            use_cfr = false;
            break;
        }
        rem -= n;
    }
    if (use_cfr) return true;
    char buf[8192];
    for (;;) {
        ssize_t r;
        do r = read(sfd, buf, sizeof buf); while (r < 0 && errno == EINTR);
        if (r < 0) return false;
        if (r == 0) return true;
        ssize_t off = 0;
        while (off < r) {
            ssize_t w;
            do w = write(dfd, buf + off, (size_t)(r - off)); while (w < 0 && errno == EINTR);
            if (w <= 0) return false;
            off += w;
        }
    }
}

[[gnu::noinline]] bool clone_regular_file(int src_dfd, int dst_dfd, const char *name)
{
    int sfd = tt_openat_eintr(src_dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (sfd < 0) return false;
    struct stat fst;
    if (fstat(sfd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
        close(sfd);
        return false;
    }
    mode_t orig_mode = fst.st_mode & 07777;
    int dfd = tt_openat_eintr(dst_dfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, orig_mode | 0600);
    if (dfd < 0) {
        close(sfd);
        return false;
    }
    bool ok = true;
    if (fst.st_size > 0) {
        if (ioctl(dfd, FICLONE, sfd) != 0) {
            int err = errno;
            if (err == EXDEV || err == EOPNOTSUPP || err == EINVAL || err == ENOSYS ||
                err == ENOTTY || err == EBADF || err == EPERM || err == EACCES || err == ETXTBSY) {
                ok = copy_fd_fallback(sfd, dfd, fst.st_size);
            } else {
                ok = false;
            }
        }
    }
    if (ok) {
        if (!tt_copy_xattrs(sfd, dfd) && errno != ENOTSUP && errno != EOPNOTSUPP) ok = false;
        (void)fchmod(dfd, orig_mode);
        struct timespec ts[2] = { fst.st_atim, fst.st_mtim };
        (void)futimens(dfd, ts);
    }
    int cr = close(dfd);
    close(sfd);
    if (cr != 0) ok = false;
    return ok;
}

bool is_ephemeral_entry(const char *name, bool is_prefix_root, bool in_drive_c, mode_t mode)
{
    if (S_ISSOCK(mode) || S_ISFIFO(mode) || S_ISCHR(mode) || S_ISBLK(mode)) return true;
    /* Preserve guest/app *.lock files inside drive_c/; skip Titania's own runtime locks outside drive_c/. */
    if (!in_drive_c && ends_with(name, ".lock")) return true;
    if (is_prefix_root) {
        if (!strcmp(name, "run_dir") || !strcmp(name, ".run") || !strcmp(name, "procs")) return true;
    }
    return false;
}

bool clone_dir_fd(int root_src_dfd, int root_dst_dfd, bool root_is_prefix_root, bool root_in_drive_c)
{
    struct CloneFrame {
        int sdfd, ddfd;
        bool own_fds;
        bool is_prefix_root, in_drive_c;
        mode_t orig_mode;
        struct timespec ts[2];
        std::pair<dev_t, ino_t> id;
        bool has_id;
        std::vector<std::string> names;
        size_t idx = 0;
    };
    auto read_entries = [](int sdfd, std::vector<std::string> &out) -> bool {
        int dupfd = fcntl(sdfd, F_DUPFD_CLOEXEC, 0);
        if (dupfd < 0) return false;
        DIR *d = fdopendir(dupfd);
        if (!d) { close(dupfd); return false; }
        rewinddir(d);
        bool ok = true;
        for (;;) {
            errno = 0;
            struct dirent *de = tt_readdir(d);
            if (!de) { if (errno) ok = false; break; }
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
            out.emplace_back(de->d_name);
        }
        closedir(d);
        return ok;
    };
    std::set<std::pair<dev_t, ino_t>> active;
    std::vector<CloneFrame> stack;
    struct stat root_st;
    CloneFrame root_fr{ root_src_dfd, root_dst_dfd, false, root_is_prefix_root, root_in_drive_c, 0, {}, { 0, 0 }, false, {}, 0 };
    if (fstat(root_src_dfd, &root_st) == 0) {
        root_fr.id = { root_st.st_dev, root_st.st_ino };
        root_fr.has_id = true;
        active.insert(root_fr.id);
    }
    if (!read_entries(root_src_dfd, root_fr.names)) return false;
    stack.push_back(std::move(root_fr));
    bool ok = true;
    while (!stack.empty()) {
        CloneFrame &fr = stack.back();
        if (!ok || fr.idx >= fr.names.size()) {
            if (fr.own_fds) {
                if (ok) {
                    if (!tt_copy_xattrs(fr.sdfd, fr.ddfd) && errno != ENOTSUP && errno != EOPNOTSUPP) ok = false;
                    (void)fchmod(fr.ddfd, fr.orig_mode);
                    (void)futimens(fr.ddfd, fr.ts);
                }
                close(fr.ddfd);
                close(fr.sdfd);
            }
            if (fr.has_id) active.erase(fr.id);
            stack.pop_back();
            continue;
        }
        std::string name = std::move(fr.names[fr.idx++]);
        struct stat st;
        if (fstatat(fr.sdfd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) continue;
            ok = false;
            continue;
        }
        if (is_ephemeral_entry(name.c_str(), fr.is_prefix_root, fr.in_drive_c, st.st_mode)) continue;
        if (S_ISLNK(st.st_mode)) {
            std::string lbuf;
            if (!tt_readlinkat_str(fr.sdfd, name.c_str(), lbuf) ||
                symlinkat(lbuf.c_str(), fr.ddfd, name.c_str()) != 0)
                ok = false;
        } else if (S_ISDIR(st.st_mode)) {
            std::pair<dev_t, ino_t> cid{ st.st_dev, st.st_ino };
            if (active.count(cid)) {
                fprintf(stderr, "titania: --clone-prefix: directory cycle detected\n");
                ok = false;
                continue;
            }
            mode_t orig_mode = st.st_mode & 07777;
            if (mkdirat(fr.ddfd, name.c_str(), orig_mode | 0700) != 0) { ok = false; continue; }
            int ssub = tt_openat_eintr(fr.sdfd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (ssub < 0) { ok = false; continue; }
            int dsub = tt_openat_eintr(fr.ddfd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (dsub < 0) { close(ssub); ok = false; continue; }
            struct stat sub_st;
            if (fstat(ssub, &sub_st) == 0) cid = { sub_st.st_dev, sub_st.st_ino };
            if (active.count(cid)) {
                close(dsub);
                close(ssub);
                fprintf(stderr, "titania: --clone-prefix: directory cycle detected\n");
                ok = false;
                continue;
            }
            bool child_in_drive_c = fr.in_drive_c || (fr.is_prefix_root && !strcasecmp(name.c_str(), "drive_c"));
            CloneFrame child{ ssub, dsub, true, false, child_in_drive_c, orig_mode, { st.st_atim, st.st_mtim }, cid, true, {}, 0 };
            if (!read_entries(ssub, child.names)) {
                close(dsub);
                close(ssub);
                ok = false;
                continue;
            }
            active.insert(cid);
            stack.push_back(std::move(child));
        } else if (S_ISREG(st.st_mode)) {
            if (!clone_regular_file(fr.sdfd, fr.ddfd, name.c_str())) ok = false;
        }
    }
    return ok;
}

int cmd_clone_prefix(const char *src_arg, const char *dst_arg)
{
    if (!src_arg || !*src_arg || !dst_arg || !*dst_arg) {
        fprintf(stderr, "usage: titania --clone-prefix SRC DST\n");
        return 2;
    }
    struct stat src_st;
    if (stat(src_arg, &src_st) != 0 || !S_ISDIR(src_st.st_mode)) {
        fprintf(stderr, "titania: --clone-prefix: source is not a directory: %s\n", src_arg);
        return 1;
    }
    std::string canon_src = canonical_or_clean(src_arg);
    struct stat dst_st;
    if (lstat(dst_arg, &dst_st) == 0) {
        fprintf(stderr, "titania: --clone-prefix: destination already exists: %s\n", dst_arg);
        return 1;
    }
    /* Compute canonical destination path from parent directory to prevent cloning SRC into itself. */
    std::string dst_str(dst_arg);
    while (dst_str.size() > 1 && dst_str.back() == '/') dst_str.pop_back();
    size_t sl = dst_str.rfind('/');
    std::string dst_parent = (sl == std::string::npos) ? "." : (sl == 0 ? "/" : dst_str.substr(0, sl));
    std::string dst_base = (sl == std::string::npos) ? dst_str : dst_str.substr(sl + 1);
    if (dst_base.empty() || dst_base == "." || dst_base == "..") {
        fprintf(stderr, "titania: --clone-prefix: invalid destination path: %s\n", dst_arg);
        return 1;
    }
    char *rp_parent = realpath(dst_parent.c_str(), nullptr);
    if (!rp_parent) {
        fprintf(stderr, "titania: --clone-prefix: destination parent does not exist: %s\n", dst_parent.c_str());
        return 1;
    }
    std::string canon_dst = std::string(rp_parent) + (strcmp(rp_parent, "/") ? "/" : "") + dst_base;
    free(rp_parent);
    if (path_is_within(canon_dst, canon_src)) {
        fprintf(stderr, "titania: --clone-prefix: destination cannot be inside source prefix\n");
        return 1;
    }

    int src_fd = tt_open_eintr(canon_src.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (src_fd < 0) {
        fprintf(stderr, "titania: --clone-prefix: cannot open %s: %s\n", canon_src.c_str(), strerror(errno));
        return 1;
    }
    mode_t root_mode = src_st.st_mode & 07777;
    if (mkdir(canon_dst.c_str(), root_mode | 0700) != 0) {
        int err = errno;
        close(src_fd);
        fprintf(stderr, "titania: --clone-prefix: cannot create %s: %s\n", canon_dst.c_str(), strerror(err));
        return 1;
    }
    int dst_fd = tt_open_eintr(canon_dst.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dst_fd < 0) {
        int err = errno;
        close(src_fd);
        rmdir(canon_dst.c_str());
        fprintf(stderr, "titania: --clone-prefix: cannot open %s: %s\n", canon_dst.c_str(), strerror(err));
        return 1;
    }
    bool ok = clone_dir_fd(src_fd, dst_fd, true, false);
    if (ok) {
        if (!tt_copy_xattrs(src_fd, dst_fd) && errno != ENOTSUP && errno != EOPNOTSUPP) ok = false;
        (void)fchmod(dst_fd, root_mode);
        struct timespec ts[2] = { src_st.st_atim, src_st.st_mtim };
        (void)futimens(dst_fd, ts);
    }
    close(dst_fd);
    close(src_fd);
    if (!ok) {
        rm_tree_path(canon_dst);
        fprintf(stderr, "titania: --clone-prefix: failed cloning %s -> %s\n", canon_src.c_str(), canon_dst.c_str());
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ --kill-prefix */

/* The TITANIA_PREFIX of a running Titania process from /proc/<pid>/environ, as a path in that process's own mount namespace. */
std::string proc_prefix_of(pid_t pid)
{
    char ep[64];
    snprintf(ep, sizeof ep, "/proc/%d/environ", (int)pid);
    int fd = tt_open_eintr(ep, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    std::string raw;
    char buf[8192];
    for (;;) {
        ssize_t r;
        do r = read(fd, buf, sizeof buf); while (r < 0 && errno == EINTR);
        if (r <= 0) break;
        if (!tt::try_str_reserve(raw, raw.size() + (size_t)r)) break;
        raw.append(buf, (size_t)r);
    }
    close(fd);
    std::string pfx, home;
    for (size_t pos = 0; pos < raw.size(); ) {
        size_t end = raw.find('\0', pos);
        if (end == std::string::npos) end = raw.size();
        size_t len = end - pos;
        if (len > 15 && !raw.compare(pos, 15, "TITANIA_PREFIX=")) pfx = raw.substr(pos + 15, len - 15);
        else if (len > 5 && !raw.compare(pos, 5, "HOME=")) home = raw.substr(pos + 5, len - 5);
        pos = end + 1;
    }
    if (pfx.empty()) {
        if (home.empty() && (home = tt_passwd_home()).empty()) return "";
        pfx = tt_home_prefix(home);
    } else if (pfx[0] != '/') {
        char cp[64];
        std::string cwd;
        snprintf(cp, sizeof cp, "/proc/%d/cwd", (int)pid);
        if (tt_readlink_str(cp, cwd)) pfx = cwd + "/" + pfx;
    }
    return pfx;
}

/* Whether the folder the process has as its prefix is this one, by device and inode: its path can name another folder in a sandbox's
 * mount namespace. Links in it are followed below the process's own root. OTHER: another folder under our path; UNPROVEN: our path,
 * but openat2 is refused (a filter, Linux before 5.6) and the process has another mount namespace or root; UNKNOWN: neither */
enum class Prefix { SAME, OTHER, UNPROVEN, UNKNOWN };
Prefix proc_prefix(pid_t pid, const std::string &canon_pfx, const struct stat &own)
{
    const std::string pfx = proc_prefix_of(pid);
    char rp[64];
    snprintf(rp, sizeof rp, "/proc/%d/root", (int)pid);
    int root = pfx[0] != '/' ? -1 : tt_open_eintr(rp, O_PATH | O_DIRECTORY | O_CLOEXEC);
    struct open_how how = {};
    how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
    how.resolve = RESOLVE_IN_ROOT;
    int fd = -1;
    if (root >= 0) {
        do { fd = (int)syscall(SYS_openat2, root, pfx.c_str(), &how, sizeof how); } while (fd < 0 && errno == EINTR);
    }
    const bool refused = root >= 0 && fd < 0 && (errno == ENOSYS || errno == EPERM);
    struct stat st, ns, our_ns, rt, our_rt;
    bool have = fd >= 0 && !fstat(fd, &st);
    snprintf(rp, sizeof rp, "/proc/%d/ns/mnt", (int)pid);
    const bool as_we_see = refused && !stat(rp, &ns) && !stat("/proc/self/ns/mnt", &our_ns) && ns.st_ino == our_ns.st_ino &&
                           !fstat(root, &rt) && !stat("/", &our_rt) && rt.st_dev == our_rt.st_dev && rt.st_ino == our_rt.st_ino;
    if (as_we_see) have = !stat(pfx.c_str(), &st);
    if (fd >= 0) close(fd);
    if (root >= 0) close(root);
    if (refused && !as_we_see) return canonical_or_clean(pfx.c_str()) == canon_pfx ? Prefix::UNPROVEN : Prefix::UNKNOWN;
    if (!have) return Prefix::UNKNOWN;
    if (st.st_dev == own.st_dev && st.st_ino == own.st_ino) return Prefix::SAME;
    return canonical_or_clean(pfx.c_str()) == canon_pfx ? Prefix::OTHER : Prefix::UNKNOWN;
}

struct KillTarget {
    pid_t pid = 0;
    uint64_t start = 0;
    int pidfd = -1;
};

void signal_target(const KillTarget &t, int sig)
{
    if (t.pidfd >= 0) {
        (void)syscall(SYS_pidfd_send_signal, t.pidfd, sig, nullptr, 0);
        return;
    }
    if (tt_proc_start(t.pid) == t.start) (void)kill(t.pid, sig);
}

bool target_alive(const KillTarget &t)
{
    if (t.pidfd >= 0) {
        struct pollfd p = { t.pidfd, POLLIN, 0 };
        int r = poll(&p, 1, 0);
        if (r > 0 && (p.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) return false;
        return tt_proc_alive(t.pid, t.start);
    }
    return tt_proc_alive(t.pid, t.start);
}

void cleanup_stale_sockets_in(const std::string &dir, bool unlink_all_socks)
{
    int dfd = tt_open_eintr(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return;
    DIR *d = fdopendir(dfd);
    if (!d) { close(dfd); return; }
    while (struct dirent *de = tt_readdir(d)) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        struct stat st;
        if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (unlink_all_socks && S_ISSOCK(st.st_mode)) unlinkat(dfd, de->d_name, 0);
    }
    closedir(d);
}

void cleanup_dead_procs_in(const std::string &pdir, uint64_t my_ns)
{
    int dfd = tt_open_eintr(pdir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return;
    DIR *d = fdopendir(dfd);
    if (!d) { close(dfd); return; }
    while (struct dirent *de = tt_readdir(d)) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        unsigned pid = 0;
        unsigned long long ns = 0, st_t = 0;
        if (sscanf(de->d_name, "%u-%llx-%llx", &pid, &ns, &st_t) == 3 && ns == my_ns) {
            if (!tt_proc_alive((pid_t)pid, (uint64_t)st_t)) unlinkat(dfd, de->d_name, 0);
        }
    }
    closedir(d);
}

/* 0, or 1 (and says so) when programs of the prefix perhaps go on running: processes that cannot be told apart from strangers with
 * the same id (util/proc_id.h) or from programs of another prefix with the same path */
int kill_prefix_impl(const std::string &canon_pfx)
{
    pid_t self_pid = getpid();
    uid_t my_uid = getuid();
    uint64_t my_ns = tt_pidns_id();
    struct stat own = {};
    (void)stat(canon_pfx.c_str(), &own);
    bool unproven = false;
    std::vector<KillTarget> targets, unsure;   /* unsure: Prefix::UNPROVEN */
    auto add_target = [&](pid_t pid, uint64_t start) {
        if (pid <= 1 || pid == self_pid || !start) return;
        for (const auto &t : targets) if (t.pid == pid) return;
        if (!tt_proc_alive(pid, start)) return;
        if (!tt_proc_proven(start)) { unproven = true; return; }
        int pfd = (int)syscall(SYS_pidfd_open, pid, 0);
        if (pfd >= 0) {
            fcntl(pfd, F_SETFD, FD_CLOEXEC);
            if (tt_proc_start(pid) != start) { close(pfd); return; }
        } else if (tt_proc_start(pid) != start) {
            return;
        }
        targets.push_back({ pid, start, pfd });
    };

    /* 1. Enumerate registered processes in <run_dir>/procs/ for this exact prefix. */
    char rdir[400] = "";
    bool have_rdir = tt_prefix_run_dir_for(canon_pfx.c_str(), rdir, sizeof rdir, false);
    if (have_rdir) {
        std::string pdir = std::string(rdir) + "/procs";
        int dfd = tt_open_eintr(pdir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd >= 0) {
            DIR *d = fdopendir(dfd);
            if (d) {
                while (struct dirent *de = tt_readdir(d)) {
                    if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                    if (ends_with(de->d_name, ".t") || ends_with(de->d_name, ".tmp") || ends_with(de->d_name, ".ptmp")) continue;
                    unsigned pid = 0;
                    unsigned long long ns = 0, st_t = 0;
                    if (sscanf(de->d_name, "%u-%llx-%llx", &pid, &ns, &st_t) != 3 || ns != my_ns) continue;
                    const Prefix p = tt_proc_ours() ? proc_prefix((pid_t)pid, canon_pfx, own) : Prefix::UNKNOWN;
                    if (p == Prefix::UNPROVEN) unsure.push_back({ (pid_t)pid, (uint64_t)st_t, -1 });
                    else if (p != Prefix::OTHER) add_target((pid_t)pid, (uint64_t)st_t);   /* (OTHER: its runtime directory is ours, its prefix not) */
                }
                closedir(d);
            } else {
                close(dfd);
            }
        }
    }

    /* 2. Scan /proc for any live Titania runtime belonging to canon_pfx (catches early-startup or service processes). */
    tt_runtime_exe_init();
    if (DIR *pd = tt_proc_ours() ? opendir("/proc") : nullptr) {   /* (else: its numbers are another namespace's) */
        while (struct dirent *de = tt_readdir(pd)) {
            if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
            char *end = nullptr;
            unsigned long v = strtoul(de->d_name, &end, 10);
            if (!end || *end != '\0' || v <= 1 || (pid_t)v == self_pid) continue;
            pid_t pid = (pid_t)v;
            /* Capture start time BEFORE inspecting /proc/<pid> so add_target's post-pidfd_open check catches PID reuse. */
            uint64_t start = tt_proc_start(pid);
            if (!start) continue;
            char ppath[64];
            snprintf(ppath, sizeof ppath, "/proc/%d", (int)pid);
            struct stat pst;
            if (stat(ppath, &pst) != 0 || pst.st_uid != my_uid) continue;
            if (tt_pid_is_runtime_exe(pid) != 1) continue;
            const Prefix p = proc_prefix(pid, canon_pfx, own);
            if (p == Prefix::UNPROVEN) unsure.push_back({ pid, start, -1 });
            else if (p == Prefix::SAME) add_target(pid, start);
        }
        closedir(pd);
    }

    /* 3. SIGTERM -> wait up to 2000ms (CLOCK_MONOTONIC) -> escalate stragglers to SIGKILL. */
    for (const auto &t : targets) signal_target(t, SIGTERM);
    if (!targets.empty()) {
        uint64_t deadline = monotonic_ns() + 2000000000ull;
        for (;;) {
            bool any_alive = false;
            for (const auto &t : targets) if (target_alive(t)) { any_alive = true; break; }
            if (!any_alive || monotonic_ns() >= deadline) break;
            sleep_ms_eintr(20);
        }
        bool sent_kill = false;
        for (const auto &t : targets) {
            if (target_alive(t)) {
                signal_target(t, SIGKILL);
                sent_kill = true;
            }
        }
        if (sent_kill) {
            uint64_t kdeadline = monotonic_ns() + 500000000ull;
            for (;;) {
                bool any_alive = false;
                for (const auto &t : targets) if (target_alive(t)) { any_alive = true; break; }
                if (!any_alive || monotonic_ns() >= kdeadline) break;
                sleep_ms_eintr(20);
            }
        }
    }

    /* 4. Clean up stale broker sockets for the terminated targets + stale prefix runtime sockets. */
    const char *hb_dir = tt_rt_dir();
    if (hb_dir && *hb_dir) {
        for (const auto &t : targets) {
            if (!target_alive(t)) {
                char sp[PATH_MAX];
                if ((size_t)snprintf(sp, sizeof sp, "%s/hb-%llx-%x-%llx", hb_dir,
                                     (unsigned long long)my_ns, (unsigned)t.pid, (unsigned long long)t.start) < sizeof sp)
                    unlink(sp);
            }
        }
    }
    for (auto &t : targets) if (t.pidfd >= 0) { close(t.pidfd); t.pidfd = -1; }

    bool idle = true;
    if (have_rdir) {
        /* Only sweep prefix runtime sockets when no live process holds prefix-live.lock. */
        std::string lockp = std::string(rdir) + "/prefix-live.lock";
        int lfd = tt_open_eintr(lockp.c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC);
        if (lfd >= 0) {
            idle = tt_prefix_live_try(lfd);
            if (idle) tt_nosuspend_leave();
            idle = idle && !tt_prefix_live_session0(lfd);
        }
        cleanup_dead_procs_in(std::string(rdir) + "/procs", my_ns);
        if (idle) {
            cleanup_stale_sockets_in(rdir, true);
            cleanup_stale_sockets_in(std::string(rdir) + "/com", true);
        }
        if (lfd >= 0) close(lfd);
    }
    if (std::none_of(unsure.begin(), unsure.end(), target_alive) && (!unproven || idle)) return 0;
    fprintf(stderr, "titania: programs of %s are perhaps still running: they cannot be told apart from other processes here, end them where they were started\n", canon_pfx.c_str());
    return 1;
}

int cmd_kill_prefix(const char *pfx_arg)
{
    char buf[PATH_MAX];
    const char *raw = (pfx_arg && *pfx_arg) ? pfx_arg : tt_process::prefix_path(buf, sizeof buf);
    std::string canon = canonical_or_clean(raw);
    if (canon.empty()) {
        fprintf(stderr, "titania: --kill-prefix: invalid prefix path\n");
        return 2;
    }
    return kill_prefix_impl(canon);
}

/* ------------------------------------------------------------------ --reset-prefix */

bool file_starts_with(const std::string &path, const char *magic)
{
    size_t ml = strlen(magic);
    char b[64];
    if (ml > sizeof b) return false;
    int fd = tt_open_regular_ro(path.c_str(), nullptr, true);
    if (fd < 0) return false;
    bool ok = tt_read_all_fd(fd, b, ml) && !memcmp(b, magic, ml);
    close(fd);
    return ok;
}

bool is_valid_titania_prefix(const std::string &canon)
{
    if (canon.empty() || canon[0] != '/' || canon == "/") return false;
    static const char *const forbidden[] = {
        "/home", "/root", "/tmp", "/var", "/usr", "/etc", "/opt", "/boot", "/dev", "/proc", "/sys", "/run", "/bin", "/lib", "/lib64", "/sbin"
    };
    for (const char *f : forbidden) if (canon == f) return false;
    if (const char *h = getenv("HOME"); h && *h) {
        std::string ch = canonical_or_clean(h);
        if (!ch.empty() && canon == ch) return false;
    }
    /* Must contain a real drive_c directory (not a symlink). */
    struct stat st;
    if (lstat((canon + "/drive_c").c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) return false;
    /* Never touch a Wine/Proton prefix. */
    if (file_starts_with(canon + "/system.reg", "WINE REGISTRY") ||
        file_starts_with(canon + "/user.reg", "WINE REGISTRY"))
        return false;
    if (lstat((canon + "/.update-timestamp").c_str(), &st) == 0 &&
        lstat((canon + "/.titania-prefix").c_str(), &st) != 0)
        return false;
    /* Require a concrete Titania prefix marker or Windows system32 + dosdevices layout. */
    if (lstat((canon + "/.titania-prefix").c_str(), &st) == 0) return true;
    if (lstat((canon + "/.titania-skeleton").c_str(), &st) == 0) return true;
    if (file_starts_with(canon + "/system.reg", "TITANIA REGISTRY")) return true;
    if (file_starts_with(canon + "/user.reg", "TITANIA REGISTRY")) return true;
    struct stat sys32_st, dd_st;
    if (lstat((canon + "/drive_c/windows/system32").c_str(), &sys32_st) == 0 && S_ISDIR(sys32_st.st_mode) &&
        lstat((canon + "/dosdevices").c_str(), &dd_st) == 0 && S_ISDIR(dd_st.st_mode))
        return true;
    return false;
}

int cmd_reset_prefix(int argc, char **argv, int ai)
{
    bool keep_users = false;
    const char *pfx_arg = nullptr;
    for (int i = ai + 1; i < argc; i++) {
        if (!strcmp(argv[i], "--keep-users")) {
            keep_users = true;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "usage: titania --reset-prefix [--keep-users] [PFX]\n");
            return 2;
        } else if (!pfx_arg) {
            pfx_arg = argv[i];
        } else {
            fprintf(stderr, "usage: titania --reset-prefix [--keep-users] [PFX]\n");
            return 2;
        }
    }
    char buf[PATH_MAX];
    const char *raw = (pfx_arg && *pfx_arg) ? pfx_arg : tt_process::prefix_path(buf, sizeof buf);
    /* Strip trailing slashes before lstat() so "/path/symlink/" is rejected as a symlink just like "/path/symlink". */
    std::string raw_clean(raw ? raw : "");
    while (raw_clean.size() > 1 && raw_clean.back() == '/') raw_clean.pop_back();
    struct stat st;
    if (raw_clean.empty() || lstat(raw_clean.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "titania: --reset-prefix: refusing %s (not a directory)\n", raw ? raw : "");
        return 1;
    }
    std::string canon = canonical_or_clean(raw_clean.c_str());
    if (!is_valid_titania_prefix(canon)) {
        fprintf(stderr, "titania: --reset-prefix: refusing %s (does not look like a Titania prefix)\n", canon.c_str());
        return 1;
    }

    /* Stop any live processes in this prefix before resetting files. */
    if (kill_prefix_impl(canon)) return 1;

    int pfd = tt_open_eintr(canon.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (pfd < 0) {
        fprintf(stderr, "titania: --reset-prefix: cannot open %s: %s\n", canon.c_str(), strerror(errno));
        return 1;
    }
    bool ok = true;
    if (keep_users) {
        ok = rm_contents_at(pfd, "drive_c");
        int dcfd = tt_openat_eintr(pfd, "drive_c", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dcfd >= 0) {
            if (!rm_contents_at(dcfd, "users")) ok = false;
            close(dcfd);
        } else {
            ok = false;
        }
    } else {
        ok = rm_contents_at(pfd, nullptr);
    }
    close(pfd);
    if (!ok) {
        fprintf(stderr, "titania: --reset-prefix: failed to clear %s cleanly\n", canon.c_str());
        return 1;
    }

    /* Re-initialize fresh prefix skeleton cleanly. */
    tt_prefix_init_for(canon.c_str());
    static const char tag[] = "titania prefix\n";
    if (!tt_write_file_atomic((canon + "/.titania-prefix").c_str(), tag, sizeof tag - 1, 0644, true)) {
        fprintf(stderr, "titania: --reset-prefix: failed to write %s/.titania-prefix: %s\n", canon.c_str(), strerror(errno));
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ --no-z-drive state */

std::atomic<int> no_z_override{ -1 };   /* -1: check env, 0: off, 1: on */
char exe_drive_letter = 0;              /* lowercase 'd'..'y', or 0 when none */
char exe_drive_dir[PATH_MAX] = "";
size_t exe_drive_dir_len = 0;

bool dir_already_mapped(const std::string &dir)
{
    if (!tt_prefix || !*tt_prefix) return false;
    std::string dc = canonical_or_clean((std::string(tt_prefix) + "/drive_c").c_str());
    if (path_is_within(dir, dc)) return true;
    for (char d = 'a'; d <= 'y'; d++) {
        if (d == 'c') continue;
        char link[PATH_MAX];
        if ((size_t)snprintf(link, sizeof link, "%s/dosdevices/%c:", tt_prefix, d) >= sizeof link) continue;
        struct stat st;
        if (lstat(link, &st) != 0) continue;
        std::string tgt = canonical_or_clean(link);
        if (!tgt.empty() && path_is_within(dir, tgt)) return true;
    }
    return false;
}

/* ------------------------------------------------------------------ Landlock containment */

struct tt_landlock_ruleset_attr {
    uint64_t handled_access_fs;
};

void landlock_add_path(int ruleset_fd, const char *path, uint64_t handled, bool rw, bool exec)
{
    if (!path || !*path) return;
    int fd = tt_open_eintr(path, O_PATH | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return; }
    uint64_t allowed = LANDLOCK_ACCESS_FS_READ_FILE;
    if (exec) allowed |= LANDLOCK_ACCESS_FS_EXECUTE;
    if (rw) allowed |= LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
    if (S_ISDIR(st.st_mode)) {
        allowed |= LANDLOCK_ACCESS_FS_READ_DIR;
        if (rw) {
            allowed |= LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                       LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
                       LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                       LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                       LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_REFER;
        }
    }
    allowed &= handled;
    if (allowed) {
        struct landlock_path_beneath_attr pb = {};
        pb.allowed_access = allowed;
        pb.parent_fd = fd;
        (void)syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0);
    }
    close(fd);
}

void landlock_add_dir_list_only(int ruleset_fd, const char *path, uint64_t handled)
{
    if (!path || !*path) return;
    int fd = tt_open_eintr(path, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return;
    uint64_t allowed = LANDLOCK_ACCESS_FS_READ_DIR & handled;
    if (allowed) {
        struct landlock_path_beneath_attr pb = {};
        pb.allowed_access = allowed;
        pb.parent_fd = fd;
        (void)syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0);
    }
    close(fd);
}

bool evdev_is_controller(const char *path)
{
    int fd = tt_open_eintr(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t keyb[KEY_CNT / 8 + 1] = {}, absb[ABS_CNT / 8 + 1] = {};
    bool ok = ioctl(fd, EVIOCGBIT(EV_KEY, sizeof keyb), keyb) >= 0 &&
              ioctl(fd, EVIOCGBIT(EV_ABS, sizeof absb), absb) >= 0 &&
              ((keyb[BTN_SOUTH / 8] & (1u << (BTN_SOUTH % 8))) ||
               (keyb[BTN_JOYSTICK / 8] & (1u << (BTN_JOYSTICK % 8)))) &&
              (absb[ABS_X / 8] & (1u << (ABS_X % 8)));
    close(fd);
    return ok;
}

bool hidraw_is_controller(const char *dev_name)
{
    char p[PATH_MAX];
    if ((size_t)snprintf(p, sizeof p, "/sys/class/hidraw/%s/device/report_descriptor", dev_name) >= sizeof p) return false;
    int fd = tt_open_eintr(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t buf[4096];
    ssize_t n = tt_read_some_fd(fd, buf, sizeof buf);
    close(fd);
    if (n <= 0) return false;
    uint32_t page = 0;
    int depth = 0;
    for (ssize_t i = 0; i < n;) {
        uint8_t b = buf[i++];
        if (b == 0xFE) {   /* long item */
            if (i + 1 >= n) break;
            i += 2 + (ssize_t)buf[i];
            continue;
        }
        int sz = b & 3;
        if (sz == 3) sz = 4;
        if (i + sz > n) break;
        uint32_t val = 0;
        for (int k = 0; k < sz; k++) val |= (uint32_t)buf[i + k] << (k * 8);
        i += sz;
        uint8_t tag = b & 0xFC;
        if (tag == 0x04) page = val;                        /* Usage Page */
        else if (tag == 0x08 && depth == 0) {               /* top-level Usage */
            if (page == 1 && (val == 4 || val == 5 || val == 8)) return true;   /* Joystick, Gamepad, Multi-axis */
        } else if (tag == 0xA0) depth++;                    /* Collection */
        else if (tag == 0xC0 && depth > 0) depth--;         /* End Collection */
    }
    return false;
}

void landlock_add_colon_dirs(int ruleset_fd, const char *env_val, uint64_t handled, bool rw, bool exec)
{
    if (!env_val || !*env_val) return;
    const char *p = env_val;
    while (*p) {
        const char *c = strchr(p, ':');
        std::string item = c ? std::string(p, (size_t)(c - p)) : std::string(p);
        if (!item.empty()) {
            std::string canon = canonical_or_clean(item.c_str());
            if (!canon.empty() && canon != "/") landlock_add_path(ruleset_fd, canon.c_str(), handled, rw, exec);
        }
        if (!c) break;
        p = c + 1;
    }
}

std::string parent_dir_of(const std::string &path)
{
    size_t sl = path.rfind('/');
    if (sl == std::string::npos || sl == 0) return "";
    return path.substr(0, sl);
}

/* Resolve an absolute Unix path canonically even when trailing leaf components do not exist yet. */
std::string canonicalize_existing_ancestor(const char *unix_abs)
{
    if (!unix_abs || unix_abs[0] != '/') return "";
    char *rp = realpath(unix_abs, nullptr);
    if (rp) {
        std::string r(rp);
        free(rp);
        while (r.size() > 1 && r.back() == '/') r.pop_back();
        return r;
    }
    std::string cur(unix_abs);
    while (cur.size() > 1 && cur.back() == '/') cur.pop_back();
    std::string tail;
    for (;;) {
        size_t sl = cur.rfind('/');
        if (sl == std::string::npos) return "";
        std::string comp = cur.substr(sl);
        tail = comp + tail;
        cur.resize(sl ? sl : 1);
        rp = realpath(cur.c_str(), nullptr);
        if (rp) {
            std::string r(rp);
            free(rp);
            while (r.size() > 1 && r.back() == '/') r.pop_back();
            return (r == "/" ? "" : r) + tail;
        }
        if (cur == "/") return "";
    }
}

/* Resolve an absolute Unix path canonically (normalizing lexical . / .. / // and resolving existing
 * ancestors/symlinks) and reject empty paths or "/" so sandbox allowlists can never widen to host root. */
std::string canonical_nonroot(const char *p)
{
    if (!p || p[0] != '/') return "";
    std::vector<std::string> parts;
    const char *s = p;
    while (*s) {
        while (*s == '/') s++;
        const char *e = s;
        while (*e && *e != '/') e++;
        if (e == s) break;
        size_t len = (size_t)(e - s);
        if (len == 1 && s[0] == '.') {
            /* skip */
        } else if (len == 2 && s[0] == '.' && s[1] == '.') {
            if (!parts.empty()) parts.pop_back();
        } else {
            parts.emplace_back(s, len);
        }
        s = e;
    }
    if (parts.empty()) return "";
    std::string norm;
    for (const std::string &c : parts) { norm.push_back('/'); norm += c; }
    std::string canon = canonicalize_existing_ancestor(norm.c_str());
    if (canon.empty() || canon == "/") return "";
    return canon;
}

std::atomic<int> landlock_ruleset_fd{ -1 };   /* kept open (O_CLOEXEC) on non-TSYNC kernels for hbroker remote threads */
uint32_t landlock_done_futex = 0;             /* 0: pending, 1: applied or disabled */
std::atomic<bool> landlock_hbroker_done{ false };
std::atomic<bool> landlock_active{ false };

bool landlock_env_enabled(void)
{
    const char *env = getenv("TITANIA_LANDLOCK");
    return env && *env && strcmp(env, "0") != 0;
}

} // namespace

bool tt_no_z_drive(void)
{
    int ov = no_z_override.load(std::memory_order_acquire);
    if (ov >= 0) return ov != 0;
    const char *e = getenv("TITANIA_NO_Z_DRIVE");
    return e && *e && strcmp(e, "0") != 0;
}

void tt_set_no_z_drive(bool on)
{
    no_z_override.store(on ? 1 : 0, std::memory_order_release);
}

void tt_no_z_register_exe_dir(const char *exe_unix)
{
    if (!tt_no_z_drive()) return;
    /* Check inherited virtual exe-dir drive first (CreateProcess children). */
    if (const char *inh = getenv("TITANIA_NO_Z_EXE_DRIVE"); inh && isalpha((unsigned char)inh[0]) && inh[1] == '=' && inh[2] == '/') {
        char d = (char)tolower((unsigned char)inh[0]);
        if (d >= 'd' && d <= 'y') {
            std::string r = canonical_or_clean(inh + 2);
            if (!r.empty() && r != "/" && r.size() < sizeof exe_drive_dir) {
                exe_drive_letter = d;
                memcpy(exe_drive_dir, r.c_str(), r.size() + 1);
                exe_drive_dir_len = r.size();
            }
        }
    }
    if (!exe_unix || !*exe_unix) return;
    std::string canon_exe = canonical_or_clean(exe_unix);
    std::string dir = parent_dir_of(canon_exe);
    if (dir.empty() || dir == "/" || dir.size() >= sizeof exe_drive_dir) return;
    if (dir_already_mapped(dir)) return;
    if (exe_drive_letter && path_is_within(dir, std::string(exe_drive_dir, exe_drive_dir_len))) return;
    /* Pick the highest free drive letter from Y: down to D: not used in dosdevices/. */
    for (char d = 'y'; d >= 'd'; d--) {
        if (tt_prefix && *tt_prefix) {
            char link[PATH_MAX];
            if ((size_t)snprintf(link, sizeof link, "%s/dosdevices/%c:", tt_prefix, d) < sizeof link) {
                struct stat st;
                if (lstat(link, &st) == 0) continue;
            }
        }
        exe_drive_letter = d;
        memcpy(exe_drive_dir, dir.c_str(), dir.size() + 1);
        exe_drive_dir_len = dir.size();
        std::string env_v = std::string(1, (char)(d - 'a' + 'A')) + "=" + dir;
        setenv("TITANIA_NO_Z_EXE_DRIVE", env_v.c_str(), 1);
        return;
    }
}

void tt_no_z_ensure_safe_cwd(void)
{
    if (!tt_no_z_drive() || !tt_prefix || !*tt_prefix) return;
    std::string cwd;
    if (tt_getcwd_str(cwd)) {
        std::string c = canonical_or_clean(cwd.c_str());
        if (dir_already_mapped(c)) return;
        if (exe_drive_letter && path_is_within(c, std::string(exe_drive_dir, exe_drive_dir_len))) return;
    }
    std::string dc = std::string(tt_prefix) + "/drive_c";
    (void)mkdir(dc.c_str(), 0755);
    (void)chdir(dc.c_str());
}

const char *tt_no_z_exe_drive_root(char drive_lower)
{
    if (!exe_drive_letter || drive_lower != exe_drive_letter || !tt_no_z_drive()) return nullptr;
    return exe_drive_dir;
}

char *tt_no_z_exe_drive_to_win(const char *unix_abs)
{
    if (!exe_drive_letter || !unix_abs || unix_abs[0] != '/' || !tt_no_z_drive()) return nullptr;
    auto fmt = [&](const char *p, size_t pl) -> char * {
        if (pl >= exe_drive_dir_len && !memcmp(p, exe_drive_dir, exe_drive_dir_len) &&
            (pl == exe_drive_dir_len || p[exe_drive_dir_len] == '/')) {
            std::string out = std::string(1, (char)(exe_drive_letter - 'a' + 'A')) + ":" +
                              (pl > exe_drive_dir_len ? std::string(p + exe_drive_dir_len, pl - exe_drive_dir_len) : std::string("/"));
            for (char &c : out) if (c == '/') c = '\\';
            return strdup(out.c_str());
        }
        return nullptr;
    };
    if (char *r = fmt(unix_abs, strlen(unix_abs))) return r;
    std::string canon = canonicalize_existing_ancestor(unix_abs);
    if (!canon.empty()) return fmt(canon.c_str(), canon.size());
    return nullptr;
}

bool tt_no_z_is_exe_drive_root(const char *unix_path)
{
    if (!exe_drive_letter || !unix_path || unix_path[0] != '/' || !tt_no_z_drive()) return false;
    size_t l = strlen(unix_path);
    while (l > 1 && unix_path[l - 1] == '/') l--;
    if (l == exe_drive_dir_len && !memcmp(unix_path, exe_drive_dir, exe_drive_dir_len)) return true;
    std::string canon = canonical_or_clean(unix_path);
    return canon.size() == exe_drive_dir_len && !memcmp(canon.c_str(), exe_drive_dir, exe_drive_dir_len);
}

bool tt_landlock_is_active(void)
{
    return landlock_active.load(std::memory_order_acquire);
}

void tt_landlock_mark_done(void)
{
    __atomic_store_n(&landlock_done_futex, 1u, __ATOMIC_RELEASE);
    tt_futex_wake(&landlock_done_futex, INT32_MAX);
}

void tt_landlock_apply_hbroker_thread(void)
{
    if (!landlock_env_enabled()) return;
    if (landlock_hbroker_done.load(std::memory_order_acquire)) return;
    while (__atomic_load_n(&landlock_done_futex, __ATOMIC_ACQUIRE) == 0)
        tt_futex_wait(&landlock_done_futex, 0, nullptr);
    int rfd = landlock_ruleset_fd.load(std::memory_order_acquire);
    if (rfd >= 0) {
        (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        (void)syscall(SYS_landlock_restrict_self, rfd, 0);
    }
    landlock_hbroker_done.store(true, std::memory_order_release);
}

bool tt_landlock_apply(const char *exe_unix)
{
    const char *env = getenv("TITANIA_LANDLOCK");
    if (!env || !*env || !strcmp(env, "0")) {
        tt_landlock_mark_done();
        return true;
    }
    /* A CreateProcess child (authenticated by tt_spawn_info) of an already-Landlocked parent inherits the exact
     * same kernel Landlock domain across execve (on all threads including hbroker); skip redundant stacking to
     * avoid 16-layer E2BIG and preserve same-domain ptrace_may_access (/proc/<pid>/exe) for hbroker IPC. */
    if (tt_spawn_info) {
        if (const char *inh = getenv("TITANIA_LANDLOCK_INHERITED"); inh && !strcmp(inh, "1")) {
            landlock_active.store(true, std::memory_order_release);
            landlock_hbroker_done.store(true, std::memory_order_release);
            tt_landlock_mark_done();
            return true;
        }
    }
    bool strict = !strcasecmp(env, "strict");

    long abi = syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1) {
        int err = errno;
        tt_log("titania: landlock unsupported on this kernel (errno=%d: %s); %s\n",
               err, strerror(err), strict ? "aborting (TITANIA_LANDLOCK=strict)" : "continuing without sandbox");
        tt_landlock_mark_done();
        return !strict;
    }

    uint64_t handled = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                       LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
                       LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                       LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
                       LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                       LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                       LANDLOCK_ACCESS_FS_MAKE_SYM;
    if (abi >= 2) handled |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) handled |= LANDLOCK_ACCESS_FS_TRUNCATE;

    tt_landlock_ruleset_attr attr = { handled };
    int rfd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof attr, 0);
    if (rfd < 0) {
        int err = errno;
        tt_log("titania: landlock_create_ruleset failed (errno=%d: %s); %s\n",
               err, strerror(err), strict ? "aborting" : "continuing without sandbox");
        tt_landlock_mark_done();
        return !strict;
    }
    fcntl(rfd, F_SETFD, FD_CLOEXEC);

    /* RW rules: active prefix, prefix runtime dir, handle broker dir, shm, GPU/basic dev nodes, Wayland/PipeWire sockets. */
    if (tt_prefix && *tt_prefix) {
        std::string pfx = canonical_or_clean(tt_prefix);
        if (!pfx.empty() && pfx != "/") landlock_add_path(rfd, pfx.c_str(), handled, true, true);
    }
    if (const char *rdir = tt_prefix_run_dir(); rdir && *rdir)
        landlock_add_path(rfd, rdir, handled, true, false);
    if (const char *hdir = tt_rt_dir(); hdir && *hdir)
        landlock_add_path(rfd, hdir, handled, true, false);

    landlock_add_path(rfd, "/dev/shm", handled, true, false);
    landlock_add_path(rfd, "/dev/dri", handled, true, false);
    for (const char *dev : { "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty", "/dev/pts", "/dev/ptmx" })
        landlock_add_path(rfd, dev, handled, true, false);

    /* NVIDIA device nodes (/dev/nvidia*) and game-controller hidraw nodes (never keyboards/mice/security keys). */
    if (DIR *dd = opendir("/dev")) {
        while (struct dirent *de = tt_readdir(dd)) {
            if (!strncmp(de->d_name, "nvidia", 6)) {
                landlock_add_path(rfd, (std::string("/dev/") + de->d_name).c_str(), handled, true, false);
            } else if (!strncmp(de->d_name, "hidraw", 6) && hidraw_is_controller(de->d_name)) {
                landlock_add_path(rfd, (std::string("/dev/") + de->d_name).c_str(), handled, true, false);
            }
        }
        closedir(dd);
    }

    /* Controllers under /dev/input (and TITANIA_INPUT_DIR): allow directory listing for discovery/inotify,
     * plus RW only on joystick and verified gamepad event nodes (never host keyboards or mice). */
    std::string in_dir = canonical_nonroot(getenv("TITANIA_INPUT_DIR"));
    if (in_dir.empty()) in_dir = "/dev/input";
    landlock_add_dir_list_only(rfd, in_dir.c_str(), handled);
    if (DIR *id = opendir(in_dir.c_str())) {
        while (struct dirent *de = tt_readdir(id)) {
            if (!strncmp(de->d_name, "js", 2)) {
                landlock_add_path(rfd, (in_dir + "/" + de->d_name).c_str(), handled, true, false);
            } else if (!strncmp(de->d_name, "event", 5)) {
                std::string ep = in_dir + "/" + de->d_name;
                if (evdev_is_controller(ep.c_str())) landlock_add_path(rfd, ep.c_str(), handled, true, false);
            }
        }
        closedir(id);
    }

    const char *xdg_rt = getenv("XDG_RUNTIME_DIR");
    if (const char *wl = getenv("WAYLAND_DISPLAY"); wl && *wl) {
        std::string wp = wl[0] == '/' ? std::string(wl) : (xdg_rt && *xdg_rt ? std::string(xdg_rt) + "/" + wl : "");
        if (!wp.empty()) landlock_add_path(rfd, wp.c_str(), handled, true, false);
    }
    const char *shobj_pfx = tt_prefix ? tt_prefix : "";
    char shobj_name[64];
    snprintf(shobj_name, sizeof shobj_name, "titania-%08llx-%llx",
             (unsigned long long)(tt_fnv1a_64(shobj_pfx, strlen(shobj_pfx)) & 0xFFFFFFFFu),
             (unsigned long long)tt_pidns_id());
    for (const char *sdir_name : { "titania-share", "titania-pipes", "titania-jobs", (const char *)shobj_name }) {
        char sbuf[PATH_MAX];
        if (tt_shared_run_dir(sdir_name, sbuf, sizeof sbuf))
            landlock_add_path(rfd, sbuf, handled, true, false);
    }
    if (xdg_rt && *xdg_rt) {
        landlock_add_path(rfd, (std::string(xdg_rt) + "/titania-cred-" + std::to_string((unsigned)getuid())).c_str(), handled, true, false);
        landlock_add_path(rfd, (std::string(xdg_rt) + "/pipewire-0").c_str(), handled, true, false);
        if (const char *pw = getenv("PIPEWIRE_REMOTE"); pw && *pw) {
            std::string pp = pw[0] == '/' ? std::string(pw) : std::string(xdg_rt) + "/" + pw;
            landlock_add_path(rfd, pp.c_str(), handled, true, false);
        }
    } else {
        landlock_add_path(rfd, ("/tmp/titania-cred-" + std::to_string((unsigned)getuid())).c_str(), handled, true, false);
    }
    for (const char *sc_var : { "MESA_SHADER_CACHE_DIR", "__GL_SHADER_DISK_CACHE_PATH", "VKD3D_SHADER_CACHE_PATH", "DXVK_STATE_CACHE_PATH" }) {
        std::string v = canonical_nonroot(getenv(sc_var));
        if (!v.empty()) {
            (void)mkdir(v.c_str(), 0700);
            landlock_add_path(rfd, v.c_str(), handled, true, false);
        }
    }
    /* Specific GPU driver shader caches and Titania's own cache under XDG_CACHE_HOME / ~/.cache
     * (never allow ~/.cache or $HOME as a whole; pre-create driver dirs so Landlock can attach rules). */
    std::string home_canon = canonical_nonroot(getenv("HOME"));
    std::string cache_root = canonical_nonroot(getenv("XDG_CACHE_HOME"));
    if (cache_root.empty() && !home_canon.empty()) cache_root = home_canon + "/.cache";
    if (!cache_root.empty() && cache_root != "/") {
        (void)mkdir(cache_root.c_str(), 0700);
        for (const char *sub : { "mesa_shader_cache", "mesa_shader_cache_db", "radv_builtin_shaders", "titania" }) {
            std::string p = cache_root + "/" + sub;
            (void)mkdir(p.c_str(), 0700);
            landlock_add_path(rfd, p.c_str(), handled, true, false);
        }
        if (access("/dev/nvidiactl", F_OK) == 0)
            (void)mkdir((cache_root + "/nvidia").c_str(), 0700);
        for (const char *opt_sub : { "nvidia", "AMD", "intel_shader_cache", "fontconfig" })
            landlock_add_path(rfd, (cache_root + "/" + opt_sub).c_str(), handled, true, false);
    }
    if (!home_canon.empty())
        landlock_add_path(rfd, (home_canon + "/.nv").c_str(), handled, true, false);

    /* RO+EXEC rules: Titania binary dir, sibling deps/arch dirs, launched .exe dir, system libs. */
    std::string self;
    if (tt_readlink_str("/proc/self/exe", self)) {
        std::string sdir = parent_dir_of(self);
        if (!sdir.empty() && sdir != "/") {
            landlock_add_path(rfd, sdir.c_str(), handled, false, true);
            std::string up = parent_dir_of(sdir);
            if (!up.empty() && up != "/") {
                for (const char *sib : { "deps", "build32", "build", "i386", "x86_64", "lib", "dxvk", "vkd3d-proton", "vkd3d", "ffmpeg", "fonts", "lsteamclient" }) {
                    std::string cand = canonical_or_clean((up + "/" + sib).c_str());
                    if (!cand.empty() && cand != "/") landlock_add_path(rfd, cand.c_str(), handled, false, true);
                }
            }
        }
    }
    if (exe_unix && *exe_unix) {
        std::string edir = parent_dir_of(canonical_or_clean(exe_unix));
        if (!edir.empty() && edir != "/") landlock_add_path(rfd, edir.c_str(), handled, false, true);
    }
    landlock_add_colon_dirs(rfd, getenv("TITANIA_DLL_PATH"), handled, false, true);
    landlock_add_colon_dirs(rfd, getenv("TITANIA_FFMPEG_PATH"), handled, false, true);
    landlock_add_colon_dirs(rfd, getenv("TITANIA_PROTON"), handled, false, true);

    for (const char *sys_rx : { "/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin" })
        landlock_add_path(rfd, sys_rx, handled, false, true);
    for (const char *sys_ro : { "/etc", "/proc", "/sys", "/var/cache/fontconfig" })
        landlock_add_path(rfd, sys_ro, handled, false, false);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        int err = errno;
        close(rfd);
        tt_log("titania: prctl(PR_SET_NO_NEW_PRIVS) failed (errno=%d: %s); %s\n",
               err, strerror(err), strict ? "aborting" : "continuing without sandbox");
        tt_landlock_mark_done();
        return !strict;
    }
    /* Prefer atomic process-wide TSYNC (restricts hbroker and all sibling threads); fall back to calling thread + retained FD for hbroker. */
    if (syscall(SYS_landlock_restrict_self, rfd, LANDLOCK_RESTRICT_SELF_TSYNC) == 0) {
        close(rfd);
        landlock_active.store(true, std::memory_order_release);
        landlock_hbroker_done.store(true, std::memory_order_release);
        tt_landlock_mark_done();
        return true;
    }
    if (syscall(SYS_landlock_restrict_self, rfd, 0) != 0) {
        int err = errno;
        close(rfd);
        tt_log("titania: landlock_restrict_self failed (errno=%d: %s); %s\n",
               err, strerror(err), strict ? "aborting" : "continuing without sandbox");
        tt_landlock_mark_done();
        return !strict;
    }
    /* Retain immutable ruleset FD (O_CLOEXEC) so hbroker's listener thread restricts itself before spawning remote threads. */
    landlock_ruleset_fd.store(rfd, std::memory_order_release);
    landlock_active.store(true, std::memory_order_release);
    tt_landlock_mark_done();
    return true;
}

int tt_prefix_tools_main(int argc, char **argv, int ai)
{
    const char *opt = argv[ai];
    if (!strcmp(opt, "--clone-prefix")) {
        if (ai + 2 >= argc) {
            fprintf(stderr, "usage: titania --clone-prefix SRC DST\n");
            return 2;
        }
        return cmd_clone_prefix(argv[ai + 1], argv[ai + 2]);
    }
    if (!strcmp(opt, "--reset-prefix")) return cmd_reset_prefix(argc, argv, ai);
    if (!strcmp(opt, "--kill-prefix")) return cmd_kill_prefix(ai + 1 < argc ? argv[ai + 1] : nullptr);
    return -1;
}
