/*
 * The Windows skeleton: a prefix looks like a fresh Windows 10 22H2 x64 install (bugs: .NET's
 * DirectoryNotFound for C:\windows\WinSxS, programs that probe the known folders, the drivers\etc files,
 * Uninstall and the other keys installers open). The reference list is gen/skeleton.txt (names, paths
 * and values only); gen/gen_skeleton.py makes the table.
 *
 *  - tt_skeleton_prefix_init (prefix_init, every start): one small read when the prefix's stamp
 *    (.titania-skeleton: the list's hash, the user name and SID) is current; otherwise the missing
 *    directories and files are created, and the stamp is written when all of them are there (a failure is
 *    tried again at the next start). New and existing prefixes alike; nothing that exists is touched.
 *    Directories are matched without regard to case (a prefix has "windows", "users"); a missing one
 *    gets the list's case. The keys and values: src/registry.cpp (seed_skeleton).
 *  - titania --check-prefix [PREFIX]: what the prefix lacks or has differently, for maintainers and bug
 *    reports. Writes and creates nothing (the registry loads read-only, without its defaults). Exit 1 when
 *    something Titania itself provides is missing; entries other work provides (pending topics,
 *    redistributables, known gaps) and entries behind a symbolic link (never created through one) are
 *    listed apart.
 */
#include "titania.h"
#include "skeleton.h"
#include "fingerprint.h"
#include "util/fd_io.h"
#include "util/stale_temp.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "skeleton.inc"

namespace tt_process { const char *prefix_path(char *buf, size_t n); }   /* src/process_env.cpp */

const tt_skel_entry *tt_skeleton_entries(size_t *n)
{
    *n = sizeof tt_skel_table / sizeof *tt_skel_table;
    return tt_skel_table;
}

std::string tt_skeleton_expand(const char *s)
{
    std::string r;
    for (const char *p = s; *p; ) {
        if (!strncmp(p, "{USER}", 6)) { r += tt_user_name(); p += 6; }
        else if (!strncmp(p, "{SID}", 5)) { r += tt_fp::user_sid_string(); p += 5; }
        else r += *p++;
    }
    return r;
}

/* {SIDBIN}: the user's SID as a binary SID (ProfileList\<sid> "Sid") */
std::string tt_skeleton_sid_binary(void)
{
    uint8_t b[28];
    tt_fp::user_sid_bytes(b);
    return std::string((const char *)b, sizeof b);
}

std::string tt_skeleton_stamp(void)
{
    char h[24];
    snprintf(h, sizeof h, "%016llx", (unsigned long long)TT_SKELETON_HASH);
    /* test hook (TITANIA_TEST_HOOKS=1): TITANIA_TEST_SKELETON_VERSION stands for the list's hash, as an older
     * Titania's list (tests/skeleton.sh: the upgrade of an existing prefix) */
    const char *hooks = getenv("TITANIA_TEST_HOOKS"), *v = getenv("TITANIA_TEST_SKELETON_VERSION");
    if (hooks && !strcmp(hooks, "1") && v && *v && strlen(v) < 20) snprintf(h, sizeof h, "%s", v);
    return std::string(h) + ":" + tt_user_name() + ":" + tt_fp::user_sid_string();
}

namespace {

int open_eintr(const char *path, int flags, mode_t mode = 0)
{
    int fd;
    do { fd = open(path, flags | O_CLOEXEC, mode); } while (fd < 0 && errno == EINTR);
    return fd;
}
int openat_eintr(int dfd, const char *path, int flags, mode_t mode = 0)
{
    int fd;
    do { fd = openat(dfd, path, flags | O_CLOEXEC, mode); } while (fd < 0 && errno == EINTR);
    return fd;
}

/* the entry of dfd named like name (case folded; a pattern: fnmatch), as it is spelled there; "" none */
std::string find_ci(int dfd, const std::string &name, bool pattern)
{
    if (!pattern) {
        struct stat st;
        if (!fstatat(dfd, name.c_str(), &st, 0)) return name;   /* the usual case: no directory scan */
    }
    int d2 = fcntl(dfd, F_DUPFD_CLOEXEC, 0);
    if (d2 < 0) return "";
    DIR *d = fdopendir(d2);
    if (!d) { close(d2); return ""; }
    lseek(d2, 0, SEEK_SET);
    std::string r;
    while (struct dirent *e = readdir(d)) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (pattern ? !fnmatch(name.c_str(), e->d_name, FNM_CASEFOLD) : !strcasecmp(name.c_str(), e->d_name)) { r = e->d_name; break; }
    }
    closedir(d);
    return r;
}

/* the components of a C:\ path below drive_c */
std::vector<std::string> components(const std::string &win)
{
    std::vector<std::string> c;
    size_t i = 3;   /* after "C:\" */
    while (i <= win.size()) {
        size_t e = win.find('\\', i);
        if (e == std::string::npos) e = win.size();
        if (e > i) c.push_back(win.substr(i, e - i));
        i = e + 1;
    }
    return c;
}

/* a pattern component (the last one of a checked-only entry; gen/gen_skeleton.py allows no other '*', '?' or '[') */
bool is_pattern(const std::string &c) { return c.find('*') != std::string::npos; }

/* creation failures a later start cannot fix by itself (a read-only or another user's folder): not retried, so a
 * start does not repeat the walk; titania --check-prefix lists what is missing */
bool lasting_error(int e) { return e == EACCES || e == EPERM || e == EROFS; }

/* the directory of the first n components, opened (-1: missing); create: missing ones made */
int open_dir(int root, const std::vector<std::string> &c, size_t n, bool create, bool *failed)
{
    int fd = fcntl(root, F_DUPFD_CLOEXEC, 0);
    for (size_t i = 0; i < n && fd >= 0; i++) {
        bool pat = is_pattern(c[i]);
        std::string have = find_ci(fd, c[i], pat);
        if (have.empty()) {
            if (!create || pat) { close(fd); return -1; }
            if (mkdirat(fd, c[i].c_str(), 0755) && errno != EEXIST) { if (!lasting_error(errno)) *failed = true; close(fd); return -1; }
            have = c[i];
        }
        /* creating: never through a symbolic link (a folder linked out of the prefix, as Steam's or a user's own: bug,
         * Program Files (x86)\Common Files appeared in the link's target); a link or a file of that name is left alone */
        int next = openat_eintr(fd, have.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | (create ? O_NOFOLLOW : 0));
        int err = errno;
        close(fd);
        fd = next;
        if (fd < 0 && create && err != ENOTDIR && err != ELOOP && !lasting_error(err)) *failed = true;
    }
    return fd;
}

/* a file of the list, written when no entry of that name exists */
bool write_missing_at(int dfd, const std::string &name, const char *data, size_t len)
{
    if (!find_ci(dfd, name, false).empty()) return true;
    tt_stale_temps_remove(dfd, ".tt-skel-");   /* of a start that was killed here */
    static uint64_t seq;
    char tmp[64];
    snprintf(tmp, sizeof tmp, ".tt-skel-%d-%llu.tmp", (int)getpid(), (unsigned long long)__atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED));
    unlinkat(dfd, tmp, 0);   /* ours, left by a process of this pid that died */
    int fd = openat_eintr(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return lasting_error(errno);
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, (const char *)data + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;
        off += (size_t)w;
    }
    bool ok = off == len;
    if (close(fd)) ok = false;
    /* never over a file another process made meanwhile: link fails with EEXIST then */
    if (ok && linkat(dfd, tmp, dfd, name.c_str(), 0) && errno != EEXIST) {
        if (!renameat2(dfd, tmp, dfd, name.c_str(), RENAME_NOREPLACE)) return true;   /* renamed: no temporary left */
        ok = errno == EEXIST;
    }
    unlinkat(dfd, tmp, 0);
    return ok;
}

/* a dir/file entry's state in the prefix (drive_c opened as root): TT_SKEL_OK when a program finds it (links followed),
 * TT_SKEL_LINKED when it lies behind a symbolic link or is one that does not lead to it (a folder linked to $HOME by
 * Steam or Wine, a dangling link: the start leaves those alone), TT_SKEL_DIFFERS when a file stands where a directory
 * is listed or the other way round (have: what is there), else TT_SKEL_MISSING */
int present(int root, const tt_skel_entry &e, std::string *have)
{
    std::vector<std::string> c = components(tt_skeleton_expand(e.path));
    if (c.empty() || root < 0) return c.empty() ? TT_SKEL_OK : TT_SKEL_MISSING;
    bool failed = false;
    int fd = open_dir(root, c, c.size() - 1, false, &failed);
    if (fd >= 0) {
        std::string name = find_ci(fd, c.back(), is_pattern(c.back()));
        struct stat st;
        bool there = !name.empty() && !fstatat(fd, name.c_str(), &st, 0);
        close(fd);
        if (there) {
            if (S_ISDIR(st.st_mode) == (e.kind == TT_SKEL_DIR)) return TT_SKEL_OK;
            *have = S_ISDIR(st.st_mode) ? "a directory (left alone)" : "a file (left alone)";
            return TT_SKEL_DIFFERS;
        }
    }
    /* why not: the path as the start walks it, never through a link */
    fd = fcntl(root, F_DUPFD_CLOEXEC, 0);
    for (size_t i = 0; i < c.size() && fd >= 0; i++) {
        std::string name = find_ci(fd, c[i], is_pattern(c[i]));
        struct stat st;
        if (name.empty() || fstatat(fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW)) break;
        if (S_ISLNK(st.st_mode)) { close(fd); return TT_SKEL_LINKED; }
        if (i + 1 < c.size() && !S_ISDIR(st.st_mode)) { close(fd); *have = "below the file " + name + " (left alone)"; return TT_SKEL_DIFFERS; }
        int next = i + 1 < c.size() ? openat_eintr(fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
        close(fd);
        fd = next;
    }
    if (fd >= 0) close(fd);
    return TT_SKEL_MISSING;
}

std::string stamp_path(const char *prefix) { return std::string(prefix) + "/.titania-skeleton"; }

} // namespace

void tt_skeleton_prefix_init(const char *prefix)
{
    std::string stamp = tt_skeleton_stamp(), sp = stamp_path(prefix);
    std::string have(stamp.size() + 1, 0);
    int sfd = tt_open_regular_ro(sp.c_str());
    if (sfd >= 0) {
        ssize_t r;
        do { r = read(sfd, &have[0], have.size()); } while (r < 0 && errno == EINTR);
        close(sfd);
        if (r == (ssize_t)stamp.size() && !memcmp(have.data(), stamp.data(), stamp.size())) return;
    }
    /* a prefix whose stamp cannot be written (read-only, another user's): no walk at every start; the check lists what
     * it lacks */
    if (access(prefix, W_OK)) return;
    int root = open_eintr((std::string(prefix) + "/drive_c").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root < 0) return;
    bool failed = false;
    size_t n;
    const tt_skel_entry *t = tt_skeleton_entries(&n);
    for (size_t i = 0; i < n; i++) {
        const tt_skel_entry &e = t[i];
        if (*e.owner || (e.kind != TT_SKEL_DIR && e.kind != TT_SKEL_FILE)) continue;
        std::vector<std::string> c = components(tt_skeleton_expand(e.path));
        if (c.empty()) continue;
        if (e.kind == TT_SKEL_DIR) {
            int fd = open_dir(root, c, c.size(), true, &failed);
            if (fd >= 0) close(fd);
            continue;
        }
        int fd = open_dir(root, c, c.size() - 1, true, &failed);
        if (fd < 0) continue;
        if (!write_missing_at(fd, c.back(), e.data, e.len)) failed = true;
        close(fd);
    }
    close(root);
    if (failed) return;   /* tried again at the next start (not for lasting_error: those stay missing) */
    static uint64_t stamp_seq;
    std::string tmp = sp + ".tt-" + std::to_string((int)getpid()) + "-" + std::to_string(__atomic_add_fetch(&stamp_seq, 1, __ATOMIC_RELAXED));
    int fd = open_eintr(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return;
    bool ok = tt_write_all_fd(fd, stamp.data(), stamp.size());
    if (close(fd)) ok = false;
    if (!ok || rename(tmp.c_str(), sp.c_str())) unlink(tmp.c_str());
}

/* ------------------------------------------------------------------ titania --check-prefix */

namespace {

struct check_counts { int ok = 0, missing = 0, differs = 0, elsewhere = 0, linked = 0; };
check_counts counts;

const char *owner_note(const char *owner)
{
    static char b[64];
    if (!strcmp(owner, "redist")) return "installed by a redistributable when a program needs it";
    if (!strcmp(owner, "gap")) return "not provided by Titania yet";
    snprintf(b, sizeof b, "pending: topic %s", owner);
    return b;
}

const char *kind_name(int k)
{
    static const char *const n[] = { "dir", "file", "key", "value" };
    return n[k];
}

void report(const tt_skel_entry &e, int state, const std::string &have)
{
    std::string what = tt_skeleton_expand(e.path);
    if (e.kind == TT_SKEL_VALUE) what += std::string(" | ") + (*e.name ? e.name : "(default)");
    bool elsewhere = *e.owner && strcmp(e.owner, "seed");
    if (state == TT_SKEL_OK) { counts.ok++; return; }
    if (state == TT_SKEL_LINKED) {   /* never created through a link: not missing */
        counts.linked++;
        printf("linked   %-5s %s (behind a symbolic link, left alone)\n", kind_name(e.kind), what.c_str());
        return;
    }
    if (elsewhere && state == TT_SKEL_MISSING) {
        counts.elsewhere++;
        printf("absent   %-5s %s (%s)\n", kind_name(e.kind), what.c_str(), owner_note(e.owner));
    } else if (state == TT_SKEL_MISSING) {
        counts.missing++;
        printf("MISSING  %-5s %s\n", kind_name(e.kind), what.c_str());
    } else {
        counts.differs++;
        printf("differs  %-5s %s: %s\n", kind_name(e.kind), what.c_str(), have.c_str());
    }
}

} // namespace

int tt_check_prefix_main(int argc, char **argv, int ai)
{
    if (ai + 2 < argc) { fprintf(stderr, "usage: titania --check-prefix [PREFIX]\n"); return 2; }
    char buf[PATH_MAX];
    const char *p = ai + 1 < argc ? argv[ai + 1] : tt_process::prefix_path(buf, sizeof buf);
    char *rp = realpath(p, NULL);
    struct stat st;
    if (!rp || stat(rp, &st) || !S_ISDIR(st.st_mode) || stat((std::string(rp) + "/drive_c").c_str(), &st)) {
        fprintf(stderr, "titania: %s is not a prefix (no drive_c)\n", p);
        free(rp);
        return 2;
    }
    free(tt_prefix);
    tt_prefix = rp;
    std::string stamp = tt_skeleton_stamp();
    printf("prefix %s, user %s: Windows 10 22H2 x64 skeleton %.16s\n", tt_prefix, tt_user_name(), stamp.c_str());
    int root = open_eintr((std::string(tt_prefix) + "/drive_c").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    size_t n;
    const tt_skel_entry *t = tt_skeleton_entries(&n);
    for (size_t i = 0; i < n; i++)
        if (t[i].kind == TT_SKEL_DIR || t[i].kind == TT_SKEL_FILE) {
            std::string have;
            int st = present(root, t[i], &have);
            report(t[i], st, have);
        }
    if (root >= 0) close(root);
    std::string have(stamp.size() + 1, 0);
    ssize_t r = -1;
    int sfd = tt_open_regular_ro(stamp_path(tt_prefix).c_str());
    if (sfd >= 0) {
        do { r = read(sfd, &have[0], have.size()); } while (r < 0 && errno == EINTR);
        close(sfd);
    }
    bool files_current = r == (ssize_t)stamp.size() && !memcmp(have.data(), stamp.data(), stamp.size());
    bool reg_current = tt_reg_skeleton_check(report);
    printf("files: %s; registry: %s\n", files_current ? "up to date" : "not yet brought up to date (the next start does it)",
           reg_current ? "up to date" : "not yet brought up to date (the next start does it)");
    printf("%d of %zu entries there, %d missing, %d different, %d provided elsewhere, %d behind links\n", counts.ok, n, counts.missing,
           counts.differs, counts.elsewhere, counts.linked);
    return counts.missing ? 1 : 0;
}
