/* file_path.cpp: path-based APIs (delete, attributes, move, copy), directories, full paths, drives and volumes,
 * FindFirstFile, the A functions (split from file.cpp) */
#include "file_internal.h"
#include "prefix_tools.h"
#include "nls.h"
#include "util/code_ptr.h"
#include "util/ctime_proof.h"
#include "util/dir_sort.h"
#include "util/dos_attrib.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/dos_wild.h"
#include "util/drive_links.h"
#include "util/close_error.h"
#include "util/fd_sync.h"
#include "util/flock_ns.h"
#include "util/fnv1a.h"
#include "util/host_move.h"
#include "util/keep_errno.h"
#include "util/nosuspend.h"
#include "util/readlink_str.h"
#include "util/sa_copy.h"
#include "util/sd_tail.h"
#include "util/volume.h"
#include "util/win_path.h"
#include "util/xattr_copy.h"
#include <sys/ioctl.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <unordered_set>
#include <unordered_map>
#include <memory>
#include <new>
#include "util/dos_device.h"
#include "util/traced.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/retire_drain.h"
#include "util/readlink_str.h"
#include "util/readdir.h"
#include "util/unwind_undo.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"

/* ------------------------------------------------------------------ NTFS Alternate Data Streams (ADS) */

extern bool tt_drive_root_path(const char *u);
extern void tt_ci_cache_invalidate_dir(const char *unix_path);
extern NTSTATUS tt_share_rename(const char *src, tt_object *o, const char *dst, ULONG flags, std::string *name);
static bool has_streams(const char *u, bool copying);
/* fn(path, stream) for each host file "<file>:<stream>" of the file base, until it returns true. A file keeps its streams when its name gets another
 * case (bug: only those with exactly its name were found), so the case does not count, unless another file has that very name.
 * 0, or errno when the folder could not be read to its end: there may be more. */
template <class F> static int each_stream(const char *base, F fn)
{
    tt::KeepErrno ke;
    const char *sl = strrchr(base, '/'), *name = sl ? sl + 1 : base;
    const std::string dir(base, (size_t)(name - base));
    DIR *d = *name ? opendir(sl ? dir.c_str() : ".") : nullptr;
    if (!d) return *name ? errno : 0;
    const size_t n = strlen(name);
    while (struct dirent *de = tt_readdir(d)) {
        const char *c = strchr(de->d_name, ':');
        if (!c || !c[1]) continue;
        const size_t fl = (size_t)(c - de->d_name);
        if (!tt_name_eq(de->d_name, fl, name, n)) continue;
        struct stat a, b;
        if ((fl != n || memcmp(de->d_name, name, n)) && !lstat((dir + std::string(de->d_name, fl)).c_str(), &a) &&
            (lstat(base, &b) || a.st_dev != b.st_dev || a.st_ino != b.st_ino)) continue;
        if (fn(dir + de->d_name, c + 1)) { errno = 0; break; }
    }
    const int e = errno;
    closedir(d);
    return e;
}
/* Parse Windows path for invalid filename chars and NTFS ADS syntax ("file:stream" / "file:stream:$DATA" /
 * "file::$DATA"). Returns 0 on success (with *out_unix set — sbo_buf if it fits, else malloc'd — *is_ads set for
 * named streams, and optional *out_base_unix malloc'd for the main file), or ERROR_INVALID_NAME (123). */
DWORD tt_ads_resolve_unix_ex(const char *wpath, char *sbo_buf, size_t sbo_cap, char **out_unix, char **out_base_unix,
                             bool *is_ads, struct stat *out_st, int *out_state)
{
    if (out_unix) *out_unix = nullptr;
    if (out_base_unix) *out_base_unix = nullptr;
    if (is_ads) *is_ads = false;
    if (out_state) *out_state = 0;
    if (!wpath || !*wpath) return ERROR_PATH_NOT_FOUND;
    {
        bool all_space = true;
        for (const char *q = wpath; *q; q++) if (*q != ' ') { all_space = false; break; }
        if (all_space) return 123 /* ERROR_INVALID_NAME */;
    }

    const char *p = wpath;
    bool verbatim_q = (p[0] == '\\' && p[1] == '\\' && p[2] == '?' && p[3] == '\\') ||
                      (p[0] == '\\' && p[1] == '?' && p[2] == '?' && p[3] == '\\');
    bool ext = ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/') &&
                (p[2] == '?' || p[2] == '.') && (p[3] == '\\' || p[3] == '/')) ||
               ((p[0] == '\\' || p[0] == '/') && p[1] == '?' && p[2] == '?' && (p[3] == '\\' || p[3] == '/'));
    bool is_z_drive = false, is_unc = false, is_unix_ns = false, had_drive = false;
    if (ext) {
        p += 4;
        bool in_dos_ns = true;
        for (int depth = 0; depth < 32 && (!strncasecmp(p, "GLOBALROOT\\", 11) || !strncasecmp(p, "GLOBALROOT/", 11)); depth++) {
            p += 11;
            if (!strncmp(p, "?\?\\", 3) || !strncmp(p, "?\?/", 3)) p += 3;
            else if (!strncasecmp(p, "GLOBAL?\?\\", 9) || !strncasecmp(p, "GLOBAL?\?/", 9)) p += 9;
            else if (!strncasecmp(p, "DosDevices\\", 11) || !strncasecmp(p, "DosDevices/", 11)) p += 11;
            else { in_dos_ns = false; break; }
        }
        if (!strncasecmp(p, "UNC\\", 4) || (!verbatim_q && !strncasecmp(p, "UNC/", 4))) {
            is_unc = true;
            p += 4;
            for (int seg = 0; seg < 2 && *p; seg++) {
                while (*p && *p != '\\' && *p != '/') p++;
                while (*p == '\\' || *p == '/') p++;
            }
        } else if (!strncasecmp(p, "Volume{", 7)) {
            had_drive = true;
            while (*p && *p != '\\' && *p != '/') p++;
        } else if (in_dos_ns && !strncasecmp(p, "unix", 4) && (!p[4] || p[4] == '\\' || p[4] == '/')) {
            is_z_drive = true;
            is_unix_ns = true;
            p += 4;
        } else if (isalpha((unsigned char)p[0]) && p[1] == ':') {
            is_z_drive = (p[0] == 'z' || p[0] == 'Z');
            had_drive = true;
            p += 2;
        }
    } else if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/')) {
        is_unc = true;
        p += 2;
        for (int seg = 0; seg < 2 && *p; seg++) {
            while (*p && *p != '\\' && *p != '/') p++;
            while (*p == '\\' || *p == '/') p++;
        }
    } else if (isalpha((unsigned char)p[0]) && p[1] == ':') {
        is_z_drive = (p[0] == 'z' || p[0] == 'Z');
        had_drive = true;
        p += 2;
    }

    if (verbatim_q && !is_unix_ns && had_drive && p[0] == '/')
        return ERROR_FILE_NOT_FOUND;

    const char *last_sep = nullptr;
    const char *comp_start = p;
    const char *colon = nullptr;   /* the first one behind the drive: hardly a path has one, and without it nothing below looks for streams */
    size_t seg_u16 = 0;
    for (const char *q = p; *q; q++) {
        unsigned char c = (unsigned char)*q;
        if ((c | 0x20u) - 'a' < 26u || c - (unsigned)'0' < 10u) {   /* nearly all of them */
            if (++seg_u16 > 255 && ext) return 123 /* ERROR_INVALID_NAME */;
            continue;
        }
        if (c < 0x20u || c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*')
            return 123 /* ERROR_INVALID_NAME */;
        if (verbatim_q && !is_unix_ns && c == '/')
            return 123 /* ERROR_INVALID_NAME */;
        if (c == '\\' || c == '/') {
            if (verbatim_q && !is_unix_ns) {
                size_t clen = (size_t)(q - comp_start);
                if (clen == 0) {
                    /* Allow root '\' after drive/Volume and a single extra root '\\' (C:\\... per Win11), reject all other empty segments. */
                    bool root_slash = (q == p) || (had_drive && q == p + 1 && p[0] == '\\');
                    if (!root_slash) return 123 /* ERROR_INVALID_NAME */;
                } else if ((clen == 1 && comp_start[0] == '.') || (clen == 2 && comp_start[0] == '.' && comp_start[1] == '.')) {
                    return 123 /* ERROR_INVALID_NAME */;
                }
            }
            last_sep = q;
            comp_start = q + 1;
            seg_u16 = 0;
        } else if (c == ':') {
            if (!colon) colon = q;
            seg_u16 = 0;   /* NTFS ADS: filename and stream name each have a 255-WCHAR limit */
        } else if (c < 0x80u || c >= 0xC0u) {
            seg_u16 += (c >= 0xF0u) ? 2 : 1;
            /* Extended/NT paths bypass MAX_PATH and hit NTFS directly: component > 255 WCHARs -> STATUS_OBJECT_NAME_INVALID (ERROR_INVALID_NAME). */
            if (ext && seg_u16 > 255) return 123 /* ERROR_INVALID_NAME */;
        }
    }
    if (verbatim_q && !is_unix_ns) {
        size_t clen = strlen(comp_start);
        if ((clen == 1 && comp_start[0] == '.') || (clen == 2 && comp_start[0] == '.' && comp_start[1] == '.'))
            return 123 /* ERROR_INVALID_NAME */;
    }
    const char *tail = last_sep ? last_sep + 1 : p;
    for (const char *q = colon ? colon : tail; q < tail; q++) {
        if (*q == ':') {
            if (is_z_drive) {
                /* Allow existing host Linux directory components containing ':' under Z:
                 * (e.g. dosdevices/<letter>:, sysfs pci0000:00/0000:03:00.0). */
                const char *seg_end = q;
                while (seg_end < tail && *seg_end != '\\' && *seg_end != '/') seg_end++;
                std::string dir_w(wpath, (size_t)(seg_end - wpath));
                char *du = tt_win_to_unix(dir_w.c_str());
                struct stat dst;
                bool dir_ok = du && stat(du, &dst) == 0 && S_ISDIR(dst.st_mode);
                free(du);
                if (dir_ok) { q = seg_end; continue; }
            }
            return 123 /* ERROR_INVALID_NAME */;
        }
    }

    const char *c1 = colon ? strchr(tail, ':') : nullptr;
    if (!c1 || (is_z_drive && c1 == tail + 1 && isalpha((unsigned char)tail[0]) && !c1[1])) {
        if (out_unix) {
            *out_unix = tt_win_to_unix_ex(wpath, sbo_buf, sbo_cap, out_st, out_state);
            if (!*out_unix) return is_unc ? 53 /* ERROR_BAD_NETPATH */ : ERROR_PATH_NOT_FOUND;
        }
        return 0;
    }
    size_t blen = (size_t)(c1 - tail);
    if ((blen == 1 && tail[0] == '.') || (blen == 2 && tail[0] == '.' && tail[1] == '.'))
        return 123 /* ERROR_INVALID_NAME */;
    const char *c2 = strchr(c1 + 1, ':');
    if (c2 && c1 != tail && !strcasecmp(c2 + 1, "$INDEX_ALLOCATION") &&
        (c2 == c1 + 1 || (c2 - c1 == 5 && !strncasecmp(c1 + 1, "$I30", 4)))) {
        /* NTFS: "dir::$INDEX_ALLOCATION" / "dir:$I30:$INDEX_ALLOCATION" name the directory itself (CreateDirectory
         * makes "dir"); on an existing non-directory it stays an invalid name */
        char *bu = tt_win_to_unix(std::string(wpath, (size_t)(c1 - wpath)).c_str());
        if (!bu) return ERROR_PATH_NOT_FOUND;
        struct stat bst;
        if (stat(bu, &bst) == 0 && !S_ISDIR(bst.st_mode)) { free(bu); return 123 /* ERROR_INVALID_NAME */; }
        if (out_unix) *out_unix = bu; else free(bu);
        return 0;
    }
    std::string sname;
    if (!c2) {
        if (!c1[1]) return 123 /* ERROR_INVALID_NAME */;
        sname.assign(c1 + 1);
    } else {
        if (strchr(c2 + 1, ':')) return 123 /* ERROR_INVALID_NAME */;
        if (strcasecmp(c2 + 1, "$DATA") != 0) return 123 /* ERROR_INVALID_NAME */;
        sname.assign(c1 + 1, (size_t)(c2 - (c1 + 1)));
    }
    if (c1 == tail) {
        /* Directory ADS syntax (e.g. "C:\:stream"): valid syntax on NTFS, stream absent on root/dir */
        if (last_sep && !sname.empty()) {
            std::string dir_w(wpath, (size_t)(c1 - wpath));
            char *du = tt_win_to_unix(dir_w.c_str());
            struct stat dst;
            bool dir_ok = du && lstat(du, &dst) == 0 && S_ISDIR(dst.st_mode);
            free(du);
            return dir_ok ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND;
        }
        return 123 /* ERROR_INVALID_NAME */;
    }

    std::string base_w(wpath, (size_t)(c1 - wpath));
    char *bu = tt_win_to_unix(base_w.c_str());
    if (!bu) return ERROR_PATH_NOT_FOUND;
    const char *sl = strrchr(bu, '/');   /* exFAT and FAT have no streams, the unnamed one's long name neither (run24 p51_sweep375) */
    if (tt_fat_name(sl ? std::string(bu, (size_t)(sl + 1 - bu)).c_str() : ".")) { free(bu); return 123 /* ERROR_INVALID_NAME */; }
    if (sname.empty()) {
        /* Explicit default stream "file::$DATA" -> resolves to base file */
        if (out_unix) *out_unix = bu; else free(bu);
        return 0;
    }
    if (!*bu || bu[strlen(bu) - 1] == '/' || tt_drive_root_path(bu)) { free(bu); return 123 /* ERROR_INVALID_NAME */; }
    std::string resolved;
    if (has_streams(bu, false)) {
        each_stream(bu, [&](const std::string &path, const char *stream) {
            if (!tt_name_eq(stream, strlen(stream), sname.c_str(), sname.size())) return false;
            resolved = path;
            return !strncmp(path.c_str(), bu, strlen(bu));   /* the exact name of the file goes first */
        });
    }
    if (resolved.empty()) resolved = std::string(bu) + ":" + sname;
    if (out_unix) {
        *out_unix = strdup(resolved.c_str());
        if (!*out_unix) { free(bu); return ERROR_NOT_ENOUGH_MEMORY; }
    }
    if (out_base_unix) *out_base_unix = bu; else free(bu);
    if (is_ads) *is_ads = true;
    return 0;
}
DWORD tt_ads_resolve_unix(const char *wpath, char **out_unix, char **out_base_unix, bool *is_ads)
{
    return tt_ads_resolve_unix_ex(wpath, nullptr, 0, out_unix, out_base_unix, is_ads, nullptr, nullptr);
}
/* the new name as it is written in b, where ux, which it led to, is there in another case: Windows keeps the new one. The written name loses
 * trailing dots and blanks as Win32 strips them. */
static std::string as_written(const char *ux, const char *b)
{
    const char *sl = strrchr(ux, '/'), *leaf = sl ? sl + 1 : ux, *e = b + strlen(b), *c = e;   /* (a relative host path may have no directory part) */
    while (c > b && c[-1] != '\\' && c[-1] != '/' && c[-1] != ':') c--;
    while (e > c && (e[-1] == '.' || e[-1] == ' ')) e--;
    if (e == c || !tt_name_eq(c, (size_t)(e - c), leaf, strlen(leaf))) return ux;   /* same, or not a pure case change */
    return std::string(ux, (size_t)(leaf - ux)).append(c, (size_t)(e - c));
}
/* A stream, in any spelling ("there:x", "there::$DATA"; "1:x" is no drive), is no new name for a file: the call succeeded and the whole file became
 * a stream of "there" (bug, DATA LOSS). Nor does a stream take any other name (bug: "new" made a file of it). The errors: sweep215 names.*, setname.*,
 * sweep237 from.*; a missing folder comes first. */
DWORD tt_new_name_resolve_unix(const char *wpath, char **out_unix, std::string *name, const char *from)
{
    const char *c = strrchr(wpath, ':');
    const bool colon = c && !(c == wpath + 1 && isalpha((unsigned char)wpath[0])) && c[1] && !strpbrk(c, "\\/");   /* in the last part and not a drive's */
    const bool stream = from && tt_is_stream(from);
    if (colon && !strcasecmp(wpath, "::$DATA")) return ERROR_PATH_NOT_FOUND;
    char *ux = nullptr;
    DWORD e = tt_ads_resolve_unix(wpath, &ux, nullptr, nullptr);
    tt::Malloc<char> own(ux);
    if ((colon || stream) && e != ERROR_PATH_NOT_FOUND)
        e = ux && tt_path_error(ux, ENOENT) == ERROR_PATH_NOT_FOUND ? ERROR_PATH_NOT_FOUND : stream ? ERROR_INVALID_PARAMETER : e && e != ERROR_FILE_NOT_FOUND ? e : 123 /* ERROR_INVALID_NAME */;
    if (e) return e;
    if (name) *name = as_written(ux, wpath);
    if (out_unix) *out_unix = own.release();
    return 0;
}

/* a "not found" for a name no Windows file can have ("cc:\foo": a ':' or wildcard in a folder name) is
 * ERROR_INVALID_NAME, as GetFileAttributes says (bug: ninja's stat cache took "cc:\*" for a missing folder). Only on
 * the failure path: it may stat. */
static DWORD name_error(const char *wpath, DWORD err)
{
    if ((err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND && err != 206 /* ERROR_FILENAME_EXCED_RANGE */) || !wpath) return err;
    return tt_ads_resolve_unix(wpath, nullptr, nullptr, nullptr) == 123 ? 123 /* ERROR_INVALID_NAME */ : err;
}

#define LEFT_XATTR "user.titania.left"   /* the empty file of main_to_stream, until it has the file's name */
/* a "<file>:<name>" host file is one of Titania's ADS sidecars: marked when made (file.cpp, main_to_stream), or inside the prefix,
 * where nothing else makes such names (older sidecars, file systems without user xattrs). Elsewhere (Z: is the
 * host's /, a folder of the prefix can be a link to ~/Documents) an unmarked one is a host file of that name (bug: DeleteFile("notes") deleted "notes:2024"). A file that has
 * streams is none (bug, DATA LOSS: renamed by a Linux program to "Notes: x.pdf" it went with "Notes"). */
static const char *in_prefix(const char *u);
extern bool tt_really_in_prefix(const char *dir);   /* file.cpp */
bool tt_ads_sidecar_ours(const char *path)
{
    tt::KeepErrno ke;
    struct stat st;
    if (lgetxattr(path, "user.titania.ads", nullptr, 0) >= 0) return true;
    if (lgetxattr(path, LEFT_XATTR, nullptr, 0) >= 0 && !lstat(path, &st) && !st.st_size) return true;   /* (with data: a kill after the exchange, then written to) */
    return in_prefix(path) && tt_really_in_prefix(std::string(path, (size_t)(strrchr(path, '/') - path)).c_str());
}
bool tt_is_stream(const char *path)
{
    const char *sl = strrchr(path, '/'), *c = strchr(sl ? sl + 1 : path, ':');
    return c && c[1] && tt_ads_sidecar_ours(path);
}
bool tt_any_stream(const char *base, bool (*fn)(const char *path))
{
    bool r = false;
    each_stream(base, [&](const std::string &path, const char *) { return r = tt_ads_sidecar_ours(path.c_str()) && fn(path.c_str()); });
    return r;
}
/* The data of src goes to the new stream "to", and src stays as an empty file with its attributes and a new last-write time (sweep239). The empty file is
 * complete, under the name of the stream, before the two change places; it is marked first and locked until then, so that clear_stream knows what a kill
 * left. shortcut: the empty file has another file id and creation time, and another hard link of src keeps the data; NTFS keeps both and changes the file
 * for all its names (RH-34). Without RENAME_EXCHANGE src is missing between two renames (a kill there leaves the data as "to" and the empty file as
 * <src>.wine). */
static int main_to_stream(const char *src, const struct stat &st, const char *to)
{
    int in = tt_open_regular_ro(src, nullptr, /*nofollow=*/true);
    if (in < 0) return -1;
    tt::ScopedFlockFd file(tt_open_eintr(to, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    const int out = file.fd();
    int e = out < 0 ? errno : 0;
    struct stat now;
    if (!e) {
        file.lock(LOCK_EX);
        if (fstat(out, &now) || !now.st_nlink) e = EEXIST;   /* the same call in another thread was faster and took it away */
    }
    if (e) { close(in); errno = e; return -1; }
    const bool ro = !(st.st_mode & S_IWUSR);   /* no attribute can be set on a read-only file */
    if (ro) fchmod(in, st.st_mode | S_IWUSR);
    /* all of them or no rename (bug: on a full disk the file lost its security descriptor) */
    if (tt_set_mark(out, LEFT_XATTR) || !tt_copy_xattrs(in, out) || tt_set_mark(out, TT_STREAMS_XATTR) || tt_set_mark(in, "user.titania.ads")) e = errno;
    if (ro) fchmod(in, st.st_mode);
    std::string kept;
    if (e) {}
    else if (fchmod(out, (st.st_mode & 07777) | S_IWUSR) || tt_exchange(AT_FDCWD, src, AT_FDCWD, to, kept)) e = errno;
    else if (kept != src && tt_move_noreplace(AT_FDCWD, kept.c_str(), AT_FDCWD, src)) {   /* (no RENAME_EXCHANGE) */
        e = errno;
        if (tt_move_noreplace(AT_FDCWD, to, AT_FDCWD, src)) tt_log("rename: %s left as %s (%s)\n", src, to, strerror(errno));
        to = kept.c_str();
    }
    if (e) { fremovexattr(in, "user.titania.ads"); unlink(to); }
    else {
        fremovexattr(out, LEFT_XATTR);
        if (ro) fchmod(out, st.st_mode & 07777);
    }
    close(in);
    errno = e;
    return e ? -1 : 0;
}
/* The stream "to" goes, it is empty: with replace, unless somebody has it open (sweep237 colon.*; bug: never), and always when it is what a killed
 * main_to_stream left (bug: the file could not get that stream any more) */
static bool clear_stream(const char *to, bool replace)
{
    extern DWORD tt_share_check(dev_t dev, ino_t ino, DWORD access, DWORD share);   /* share.cpp */
    tt::ScopedFlockFd f(tt_open_regular_ro(to, nullptr, /*nofollow=*/true));
    struct stat a, b;
    if (f.fd() < 0 || (f.lock(LOCK_EX | LOCK_NB) && errno == EWOULDBLOCK) || fstat(f.fd(), &a) || lstat(to, &b) || a.st_dev != b.st_dev || a.st_ino != b.st_ino) return false;
    const bool left = f.locked() && fgetxattr(f.fd(), LEFT_XATTR, nullptr, 0) >= 0;
    return S_ISREG(a.st_mode) && !a.st_size && (left || replace) && tt_ads_sidecar_ours(to) && !tt_share_check(a.st_dev, a.st_ino, 0x10000 /* DELETE */, 0) && !unlink(to);
}
/* As recorded (sweep215 setname.*, stream.*; sweep237 colon.*, after.*) */
NTSTATUS tt_rename_to_stream(const char *src, tt_object *o, const char *s, ULONG flags, std::string *name)
{
    const NTSTATUS taken = (NTSTATUS)(flags & 1 ? 0xC000000D /* INVALID_PARAMETER */ : 0xC0000035 /* OBJECT_NAME_COLLISION */);
    const bool stream = tt_is_stream(src);
    const char *sl = strrchr(src, '/'), *c = stream ? strchr(sl ? sl + 1 : src, ':') : src + strlen(src);
    const std::string base(src, (size_t)(c - src)), to = base + std::string(s, 1 + strcspn(s + 1, ":"));
    struct stat st, there;
    tt::Malloc<char> w(tt_unix_to_win(base.c_str()));
    char *ux = nullptr;
    bool named = false;
    if (lstat(src, &st) || !w) return (NTSTATUS)0xC0000034 /* OBJECT_NAME_NOT_FOUND */;
    if (!S_ISREG(st.st_mode)) return (NTSTATUS)0xC000000D;   /* a folder has no main stream */
    if (strpbrk(s, "\\/") || tt_ads_resolve_unix((std::string(w) + s).c_str(), &ux, nullptr, &named)) return (NTSTATUS)0xC0000033 /* OBJECT_NAME_INVALID */;
    tt::Malloc<char> own(ux);
    *name = src;
    if (!named) return stream ? taken : 0;   /* "::$DATA" */
    if (stream && !strcmp(src, to.c_str())) return 0;
    if (!(stream && tt_name_eq(c, strlen(c), to.c_str() + base.size(), to.size() - base.size())) && !lstat(ux, &there) && !clear_stream(ux, flags & 1)) return taken;
    *name = to;   /* (also in a host folder that ignores case, where "to" is there already) */
    if (stream) return tt_share_rename(src, o, to.c_str(), 0, name);
    if (main_to_stream(src, st, to.c_str())) return errno == EEXIST ? taken : errno == ENOSPC || errno == EDQUOT ? (NTSTATUS)0xC000007F /* DISK_FULL */ : (NTSTATUS)0xC0000022 /* ACCESS_DENIED */;
    tt_ci_cache_invalidate_dir(src);
    return 0;
}
void tt_streams_move(const char *src, const char *dst, bool replace)
{
    if (!tt_has_streams(dst)) return;
    std::vector<std::pair<std::string, std::string>> all;
    each_stream(src, [&](const std::string &path, const char *s) { if (tt_ads_sidecar_ours(path.c_str())) all.emplace_back(path, std::string(dst) + ":" + s); return false; });
    for (const auto &[from, to] : all) if (tt_host_move(from.c_str(), to.c_str(), replace)) tt_log("rename: %s left (%s)\n", from.c_str(), strerror(errno));
}
void tt_streams_unlink(const char *base_unix)
{
    std::vector<std::string> victims;
    each_stream(base_unix, [&](const std::string &path, const char *) { victims.push_back(path); return false; });
    for (const auto &v : victims) {
        struct stat vst;
        if (lstat(v.c_str(), &vst) == 0 && S_ISREG(vst.st_mode) && tt_ads_sidecar_ours(v.c_str()) && !unlink(v.c_str())) {
            tt_ci_cache_invalidate_dir(v.c_str());
        }
    }
}

bool tt_mark_streams(const char *path)
{
    tt::KeepErrno ke;
    if (!setxattr(path, TT_STREAMS_XATTR, "1", 1, 0)) return true;
    struct stat st;   /* a read-only file takes no attribute: writable for this one call (bug: no mark, and DeleteFile left the stream) */
    if (errno != EACCES || stat(path, &st) || (st.st_mode & S_IWUSR) || chmod(path, (st.st_mode | S_IWUSR) & 07777)) return false;
    const bool r = !setxattr(path, TT_STREAMS_XATTR, "1", 1, 0);
    chmod(path, st.st_mode & 07777);
    return r;
}
/* May u have streams? (bug: DeleteFile read the whole folder each time.) Files that got theirs before TT_STREAMS_XATTR existed have no mark: the first
 * question of the process in a folder reads it and marks them (no mark on the folder: its watchers would be told). copying: outside of the prefix
 * the mark of the file alone counts, so that a source folder nobody can mark is not read for every file. A move asks as the delete after it does (bug,
 * DATA LOSS: that one found and deleted a stream the copy had not seen). Yes when the folder cannot be read; but not where nobody may read it: a delete finds none there either.
 * shortcut: unmarked files with streams that a Linux program puts into a folder read before (cp without -a), or a new folder with the inode number of
 * a removed one: their streams stay after a delete, as those of a file whose mark found no room on the disk. */
static bool has_streams(const char *u, bool copying)
{
    tt::KeepErrno ke;
    if (tt_has_streams(u)) return true;
    const bool no_marks = (errno == ENOTSUP || errno == EOPNOTSUPP);
    struct stat st;
    if (!lstat(u, &st) && S_ISLNK(st.st_mode)) return false;   /* symlinks carry no ADS; CreateFile resolves targets before checking */
    if (!in_prefix(u) && (copying || no_marks)) return false;   /* (there a stream has a mark of its own: tt_ads_sidecar_ours) */
    const char *sl = strrchr(u, '/'), *leaf = sl ? sl + 1 : u;
    const std::string dir = sl ? std::string(u, (size_t)(leaf - u)) : "./";
    struct DirIdHash {
        size_t operator()(const std::pair<dev_t, ino_t> &k) const noexcept {
            const uint64_t v[2] = { (uint64_t)k.first, (uint64_t)k.second };
            return (size_t)tt_fnv1a_64(v, sizeof v);
        }
    };
    struct DirCtim { int64_t sec; long nsec; };
    static pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    static std::unordered_set<std::pair<dev_t, ino_t>, DirIdHash> *read_before = nullptr;
    static std::unordered_map<std::pair<dev_t, ino_t>, DirCtim, DirIdHash> *no_xattr_clean = nullptr;
    static uint32_t read_before_count = 0;
    static uint32_t no_xattr_clean_count = 0;
    static uint64_t read_dirs_fast[256];
    struct AdsSfNode { bool active = true; };
    static pthread_mutex_t sf_lock = PTHREAD_MUTEX_INITIALIZER;
    static pthread_cond_t sf_cv = PTHREAD_COND_INITIALIZER;
    static std::unordered_map<std::pair<dev_t, ino_t>, AdsSfNode *, DirIdHash> *in_flight = nullptr;
    if (stat(dir.c_str(), &st)) return true;
    const std::pair<dev_t, ino_t> dkey{ st.st_dev, st.st_ino };
    const DirCtim cur_ctim{ (int64_t)st.st_ctim.tv_sec, st.st_ctim.tv_nsec };
    const uint64_t dk_words[2] = { (uint64_t)st.st_dev, (uint64_t)st.st_ino };
    uint64_t dk = tt_fnv1a_64(dk_words, sizeof dk_words);
    if (!dk) dk = 1;
    auto check_cached = [&](bool after_wait) -> int {
        if (!no_marks) {
            if (!after_wait && __atomic_load_n(&read_dirs_fast[dk & 255u], __ATOMIC_RELAXED) == dk) return 0;
            if (__atomic_load_n(&read_before_count, __ATOMIC_ACQUIRE) > 0) {
                tt::SysvScopedRdLock l(lock);
                if (read_before && read_before->count(dkey)) {
                    __atomic_store_n(&read_dirs_fast[dk & 255u], dk, __ATOMIC_RELAXED);
                    return after_wait ? (tt_has_streams(u) ? 1 : 0) : 0;
                }
            }
        } else if (__atomic_load_n(&no_xattr_clean_count, __ATOMIC_ACQUIRE) > 0) {
            tt::SysvScopedRdLock l(lock);
            if (no_xattr_clean) {
                auto it = no_xattr_clean->find(dkey);
                if (it != no_xattr_clean->end() && it->second.sec == cur_ctim.sec && it->second.nsec == cur_ctim.nsec)
                    return 0;
            }
        }
        return -1;
    };
    if (int hit = check_cached(false); hit >= 0) return hit != 0;
    /* Single-flight per (dev, ino) so concurrent threads in a new directory run at most one opendir/readdir scan. */
    tt::UnwindUndo sf_undo(nullptr, [](void *p) {
        auto *n = static_cast<AdsSfNode *>(p);
        if (!n) return;
        tt::PlainLock pl(sf_lock);
        n->active = false;
        pthread_cond_broadcast(&sf_cv);
    }, /*at_end=*/true);
    AdsSfNode *sf_node = nullptr;
    {
        tt::SysvScopedLock slk(sf_lock);
        bool waited = false;
        while (in_flight) {
            auto it = in_flight->find(dkey);
            if (it == in_flight->end()) break;
            if (!it->second->active) {
                AdsSfNode *dead = it->second;
                in_flight->erase(it);
                delete dead;
                break;
            }
            if (tt_process_only_exiter()) break;
            waited = true;
            tt_cond_wait_look(&sf_cv, &sf_lock);
        }
        if (waited) {
            if (int hit = check_cached(true); hit >= 0) return hit != 0;
        }
        if (!in_flight) in_flight = new (std::nothrow) std::unordered_map<std::pair<dev_t, ino_t>, AdsSfNode *, DirIdHash>();
        if (in_flight && !in_flight->count(dkey) && tt::try_hash_insert_probe(*in_flight)) {
            if (auto *n = new (std::nothrow) AdsSfNode{}) {
                in_flight->emplace(dkey, n);
                sf_node = n;
                sf_undo.held(n);
                tt_nosuspend_enter();
            }
        }
    }
    struct SfRelease {
        const std::pair<dev_t, ino_t> &k;
        AdsSfNode *node;
        tt::UnwindUndo &undo;
        ~SfRelease() {
            if (!node) return;
            {
                tt::SysvScopedLock slk(sf_lock);
                if (in_flight) {
                    auto it = in_flight->find(k);
                    if (it != in_flight->end() && it->second == node) in_flight->erase(it);
                }
                node->active = false;
                undo.end();
                pthread_cond_broadcast(&sf_cv);
            }
            tt_nosuspend_leave();
            delete node;
        }
    } sf_rel{ dkey, sf_node, sf_undo };
    DIR *d = opendir(dir.c_str());
    if (!d) return errno != EACCES;
    std::vector<std::string> with;   /* the names of files with streams, folded: a stream follows its file into another case */
    bool grow_oom = false;
    while (struct dirent *e = tt_readdir(d)) {
        const char *c = strrchr(e->d_name, ':');
        if (c && c > e->d_name && c[1] && tt_ads_sidecar_ours((dir + e->d_name).c_str())) {
            if (!tt::try_vec_grow(with, with.size() + 1u)) { grow_oom = true; continue; }
            with.push_back(tt_name_fold(e->d_name, (size_t)(c - e->d_name)));
        }
    }
    const bool read = !errno && !grow_oom;
    bool all = read;
    if (!with.empty()) {
        std::sort(with.begin(), with.end());
        if (!no_marks) {
            rewinddir(d);
            while (struct dirent *e = tt_readdir(d))
                if (std::binary_search(with.begin(), with.end(), tt_name_fold(e->d_name, strlen(e->d_name))) && !tt_mark_streams((dir + e->d_name).c_str())) all = false;
            if (errno) all = false;
        }
    }
    closedir(d);
    if (!no_marks && all) {
        __atomic_store_n(&read_dirs_fast[dk & 255u], dk, __ATOMIC_RELAXED);
        tt::SysvScopedWrLock l(lock);
        if (!read_before) read_before = new (std::nothrow) std::unordered_set<std::pair<dev_t, ino_t>, DirIdHash>();
        if (read_before && !read_before->count(dkey)) {
            if (tt::try_hash_insert_probe(*read_before) && read_before->insert(dkey).second)
                __atomic_fetch_add(&read_before_count, 1u, __ATOMIC_RELEASE);
        }
    } else if (no_marks && read && with.empty()) {
        tt::SysvScopedWrLock l(lock);
        if (!no_xattr_clean) no_xattr_clean = new (std::nothrow) std::unordered_map<std::pair<dev_t, ino_t>, DirCtim, DirIdHash>();
        if (no_xattr_clean) {
            if (no_xattr_clean->size() >= 4096u) {
                no_xattr_clean->clear();
                __atomic_store_n(&no_xattr_clean_count, 0u, __ATOMIC_RELEASE);
            }
            if (tt::try_hash_insert_probe(*no_xattr_clean)) {
                auto [it, ins] = no_xattr_clean->emplace(dkey, cur_ctim);
                if (!ins) it->second = cur_ctim;
                else __atomic_fetch_add(&no_xattr_clean_count, 1u, __ATOMIC_RELEASE);
            }
        }
    }
    return !read || std::binary_search(with.begin(), with.end(), tt_name_fold(leaf, strlen(leaf)));
}
bool tt_file_may_have_streams(const char *u) { return has_streams(u, false); }

/* ------------------------------------------------------------------ path-based APIs */

static inline const char *w2u_sbo(const WCHAR *p, char (&ubuf)[512], char **heap_out)
{
    *heap_out = nullptr;
    if (!p) return nullptr;
    int n = tt_utf16_to_utf8(p, -1, ubuf, (int)sizeof ubuf);
    if (n > 0) return ubuf;
    *heap_out = tt_w2u(p, -1);
    return *heap_out;
}
#define PATH_API_A(name, body) static BOOL u8_##name(LPCSTR p) { char *u = tt_win_to_unix(p); BOOL r = body; free(u); return r; }
#define PATH_API_W(name) static WINAPI BOOL tt_##name##W(LPCWSTR p) { char ubuf[512]; char *heap = nullptr; BOOL r = u8_##name(w2u_sbo(p, ubuf, &heap)); free(heap); return r; }

static int stat_win(const char *u, struct stat *st, DWORD *rp, tt_btime *birth = nullptr);
/* share.cpp's view of attributes and directories */
DWORD tt_file_attributes(const struct stat *st, const char *path) { return attrs_from_stat(st, path); }
bool tt_dir_is_empty(const char *path)
{
    DIR *d = opendir(path);
    if (!d) return false;
    bool empty = true;
    while (struct dirent *e = tt_readdir(d)) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) { empty = false; break; }
    if (errno) empty = false;   /* there may be more */
    closedir(d);
    return empty;
}
extern bool tt_pfr_record_rename(const char *src_nt_u8, const char *dst_nt_u8);
/* DeleteFile and RemoveDirectory (share.cpp): a read-only file or a directory cannot be deleted
 * (ERROR_ACCESS_DENIED where unlink would succeed: it only needs a writable directory), an open
 * that does not share delete blocks it (ERROR_SHARING_VIOLATION), the name goes at once */
extern DWORD tt_share_delete_path(const char *path, bool dir);
extern DWORD tt_share_delete_path_ex(const char *path, bool dir, bool no_mark_streams);
extern bool tt_drive_root_path(const char *u);
extern void tt_reparse_raw_del(dev_t dev, ino_t ino);
/* w names a drive root (u: its unix path): never deleted, as on Windows (ERROR_ACCESS_DENIED), so a drive's
 * dosdevices link stays. Through Z:\ the host path of a dosdevices link is a link like any other (not Z:\ itself). */
static bool drive_root_refused(const char *w, const char *u)
{
    if (!tt_drive_root_path(u)) return false;
    if (w && (w[0] == '\\' || w[0] == '/') && (w[1] == '\\' || w[1] == '/') && (w[2] == '?' || w[2] == '.') && (w[3] == '\\' || w[3] == '/')) w += 4;
    return strcmp(u, "/") == 0 || !w || !((w[0] == 'z' || w[0] == 'Z') && w[1] == ':');
}
extern bool tt_dev_is_no_xattr(dev_t dev);
extern void tt_dev_mark_no_xattr(dev_t dev);
/* W19-98 (RUN20 DJ): parse mandatory integrity label from user.wine.sd (default Medium 0x2000, NO_WRITE_UP = 1). */
static bool file_mic_blocks_delete(const char *upath, DWORD caller_il, bool *has_sd_out, dev_t dev)
{
    if (dev && tt_dev_is_no_xattr(dev)) {
        *has_sd_out = false;
        return 0x2000u > caller_il;   /* no stored SD: default Medium label, NO_WRITE_UP */
    }
    BYTE sbuf[1024];
    std::vector<BYTE> big;
    const BYTE *b = sbuf;
    ssize_t n = getxattr(upath, "user.wine.sd", sbuf, sizeof sbuf);
    if (n < 0 && errno == ERANGE) {
        ssize_t need = getxattr(upath, "user.wine.sd", nullptr, 0);
        if (need > 0 && (size_t)need <= TT_SD_MAX && tt::try_vec_grow(big, (size_t)need)) {
            big.resize((size_t)need);
            n = getxattr(upath, "user.wine.sd", big.data(), big.size());
            b = big.data();
        }
    }
    if (n < 0) {
        if (dev && (errno == ENOTSUP || errno == EOPNOTSUPP || errno == ENOSYS))
            tt_dev_mark_no_xattr(dev);
        *has_sd_out = false;
        return 0x2000u > caller_il;   /* no stored SD: default Medium label, NO_WRITE_UP */
    }
    *has_sd_out = true;
    /* LONG_SD ref: "TSD\x01" + 32-byte SHA-256 stored in <tt_prefix>/security/<hex> */
    if (n == 36 && b[0] == 'T' && b[1] == 'S' && b[2] == 'D' && b[3] == 1 && tt_prefix && *tt_prefix) {
        char hex[65];
        for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", b[4 + i]);
        std::string sp = std::string(tt_prefix) + "/security/" + hex;
        if (tt_read_regular_file(sp.c_str(), big, TT_SD_MAX) && !big.empty()) { b = big.data(); n = (ssize_t)big.size(); }
    }
    DWORD label = 0x2000u, policy = 1u;
    if (n >= 22 && b[0] == 1 && b[1] == 0) {
        DWORD hdr[5];
        memcpy(hdr, b + 2, sizeof hdr);
        uint64_t sacl_off = 22ull + hdr[1] + hdr[2];
        if ((hdr[0] & 0x10u /* SE_SACL_PRESENT */) && hdr[3] >= 8 && sacl_off + hdr[3] <= (uint64_t)n) {
            const BYTE *sacl = b + sacl_off;
            WORD ace_cnt = tt_rd16_le(sacl + 4);
            size_t pos = 8, end = hdr[3];
            for (WORD i = 0; i < ace_cnt && pos + 4 <= end; i++) {
                const BYTE *p = sacl + pos;
                WORD sz = tt_rd16_le(p + 2);
                if (sz < 4 || pos + sz > end) break;
                if (p[0] == 0x11 && !(p[1] & 0x08) && sz >= 16 && p[9] >= 1 && (size_t)(16 + 4 * p[9]) <= sz) {
                    policy = tt_rd32_le(p + 4);
                    label = tt_rd32_le(p + 8 + 8 + 4 * (p[9] - 1));
                    break;
                }
                pos += sz;
            }
        }
    }
    return label > caller_il && (policy & 1u /* SYSTEM_MANDATORY_LABEL_NO_WRITE_UP */);
}
/* W19-98 (RUN20 DJ): DeleteFileW requires DELETE; RemoveDirectoryW requires DELETE | SYNCHRONIZE.
 * Parent folder's FILE_DELETE_CHILD grants DELETE (not SYNCHRONIZE) when the parent's label allows the caller. */
static DWORD delete_access_check(const char *u, bool dir, dev_t del_dev)
{
    extern DWORD tt_file_xattr_access_check(const char *upath, bool is_dir, DWORD desired, DWORD *granted_out);
    extern DWORD tt_caller_il(void);
    const DWORD caller_il = tt_caller_il();
    bool has_u_sd = false;
    const bool u_mic_blocks = file_mic_blocks_delete(u, caller_il, &has_u_sd, del_dev);
    const DWORD needed = dir ? 0x00110000u /* DELETE | SYNCHRONIZE */ : 0x00010000u /* DELETE */;
    if (!u_mic_blocks && (!has_u_sd || tt_file_xattr_access_check(u, dir, needed, nullptr) == 0)) return 0;
    if (dir && has_u_sd && tt_file_xattr_access_check(u, true, 0x00100000u /* SYNCHRONIZE */, nullptr) != 0)
        return ERROR_ACCESS_DENIED;
    std::string par(u);
    while (par.size() > 1 && par.back() == '/') par.pop_back();
    size_t sl = par.rfind('/');
    if (sl == std::string::npos) par = ".";
    else par.resize(sl ? sl : 1);
    bool has_p_sd = false;
    struct stat par_st{};
    dev_t par_dev = !stat(par.c_str(), &par_st) ? par_st.st_dev : 0;
    if (file_mic_blocks_delete(par.c_str(), caller_il, &has_p_sd, par_dev)) return ERROR_ACCESS_DENIED;
    if (!has_p_sd) return 0;   /* default folder: Medium label (checked above), grants FILE_DELETE_CHILD */
    return tt_file_xattr_access_check(par.c_str(), true, 0x00000040u /* FILE_DELETE_CHILD */, nullptr);
}
static BOOL delete_path(const char *w, const char *u, bool dir, bool no_mark_streams = false)
{
    if (!u || !*u) { tt_set_last_error(name_error(w, ERROR_PATH_NOT_FOUND)); return FALSE; }
    if (drive_root_refused(w, u)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    struct stat del_st{};
    bool has_del_st = !lstat(u, &del_st);
    if (has_del_st && !S_ISLNK(del_st.st_mode) && (dir ? S_ISDIR(del_st.st_mode) : S_ISREG(del_st.st_mode))) {
        if (DWORD se = delete_access_check(u, dir, del_st.st_dev)) {
            tt_set_last_error(se);
            return FALSE;
        }
    }
    if (has_del_st && !S_ISLNK(del_st.st_mode) &&
        ((!dir && S_ISREG(del_st.st_mode)) || (dir && S_ISDIR(del_st.st_mode)))) {
        extern bool tt_file_map_has_image_section(dev_t dev, ino_t ino);
        if ((attrs_from_stat(&del_st, u) & FILE_ATTRIBUTE_READONLY) ||
            (!dir && tt_file_map_has_image_section(del_st.st_dev, del_st.st_ino))) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    DWORD e = tt_share_delete_path_ex(u, dir, no_mark_streams);
    if (e) { tt_set_last_error(name_error(w, e)); return FALSE; }
    if (has_del_st) tt_reparse_raw_del(del_st.st_dev, del_st.st_ino);
    return TRUE;
}
static bool has_trailing_sep(const char *p)
{
    size_t n = p ? strlen(p) : 0;
    return n > 0 && (p[n - 1] == '\\' || p[n - 1] == '/');
}
static bool is_pipe_root_path(const char *p)
{
    auto sep = [](char c) { return c == '\\' || c == '/'; };
    if (!p || !sep(p[0]) || !sep(p[1]) || (p[2] != '.' && p[2] != '?') || !sep(p[3])) return false;
    const char *q = p + 4;
    if (strncasecmp(q, "pipe", 4) != 0) return false;
    return !q[4] || (sep(q[4]) && !q[5]);
}
static bool is_raw_disk_device_path(const char *p)
{
    auto sep = [](char c) { return c == '\\' || c == '/'; };
    if (!p || !sep(p[0]) || !sep(p[1]) || (p[2] != '.' && p[2] != '?') || !sep(p[3])) return false;
    const char *n = p + 4;
    if (isalpha((unsigned char)n[0]) && n[1] == ':' && !n[2]) return true;
    if (!strncasecmp(n, "PhysicalDrive", 13) && isdigit((unsigned char)n[13])) return true;
    if (!strncasecmp(n, "Volume{", 7) && strlen(n) == 44 && n[43] == '}') return true;
    return false;
}
/* Trailing slash on a non-directory (regular file or non-dir/dangling symlink): fails with ERROR_DIRECTORY / ERROR_PATH_NOT_FOUND (Win11 26100). */
static DWORD check_trailing_dir(const char *p, const char *u, bool allow_dir_link)
{
    if (!has_trailing_sep(p)) return 0;
    struct stat ls;
    if (lstat(u, &ls)) return tt_path_error(u, errno);
    if (S_ISDIR(ls.st_mode)) return 0;
    if (S_ISLNK(ls.st_mode)) {
        bool dir_mark = false;
        if (allow_dir_link && tt_link_mark_get(u, &ls, &dir_mark) && dir_mark) return 0;
        struct stat ts;
        if (stat(u, &ts)) return errno == ELOOP ? 1921 /* ERROR_CANT_RESOLVE_FILENAME */ : ERROR_PATH_NOT_FOUND;
        return S_ISDIR(ts.st_mode) ? 0 : 267 /* ERROR_DIRECTORY */;
    }
    return 267 /* ERROR_DIRECTORY */;
}
static BOOL u8_DeleteFile(LPCSTR p)
{
    tt::KeepErrno ke;
    if (DWORD e = tt_device_error(p, TT_DEV_OPEN)) { tt_set_last_error(e); return FALSE; }
    if (has_trailing_sep(p)) {
        char *u = tt_win_to_unix(p);
        DWORD err = !u ? ERROR_PATH_NOT_FOUND : check_trailing_dir(p, u, true);
        if (!err) err = ERROR_ACCESS_DENIED;
        free(u);
        tt_set_last_error(name_error(p, err));
        return FALSE;
    }
    char *u = nullptr;
    bool is_ads = false;
    if (DWORD err = tt_ads_resolve_unix(p, &u, nullptr, &is_ads)) {
        tt_set_last_error(err);
        return FALSE;
    }
    /* Ensure legacy unmarked streams are marked once; remove_name unlinks them atomically under entry lock if st_nlink == 1. */
    const bool no_mark_streams = u && !is_ads && !tt_has_streams(u) && has_streams(u, false) && !tt_has_streams(u);
    extern bool tt_vdl_any(void);
    extern void tt_vdl_forget(dev_t dev, ino_t ino);
    struct stat vdl_st;
    bool check_vdl = u && __builtin_expect(tt_vdl_any(), 0) && lstat(u, &vdl_st) == 0 && S_ISREG(vdl_st.st_mode) && vdl_st.st_nlink <= 1;
    BOOL r = delete_path(p, u, false, no_mark_streams);
    if (r && check_vdl) tt_vdl_forget(vdl_st.st_dev, vdl_st.st_ino);
    free(u);
    return r;
}
PATH_API_W(DeleteFile)
static bool path_has_wildcards(const char *p)
{
    if (!p) return false;
    if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/') &&
        (p[2] == '?' || p[2] == '.') && (p[3] == '\\' || p[3] == '/'))
        p += 4;
    else if ((p[0] == '\\' || p[0] == '/') && p[1] == '?' && p[2] == '?' && (p[3] == '\\' || p[3] == '/'))
        p += 4;
    return strpbrk(p, "*?") != nullptr;
}
extern "C" void tt_dirwatch_flush_path(const char *unix_path, bool now);
void tt_dirwatch_root_removed(dev_t dev, ino_t ino);   /* dirwatch.cpp */

static BOOL u8_RemoveDirectory(LPCSTR p)
{
    tt::KeepErrno ke;
    if (!p || !*p) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    if (path_has_wildcards(p)) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return FALSE; }
    if (DWORD e = tt_device_error(p, TT_DEV_OPEN)) { tt_set_last_error(e); return FALSE; }
    char *u = nullptr;
    bool is_ads = false;
    if (DWORD err = tt_ads_resolve_unix(p, &u, nullptr, &is_ads)) { tt_set_last_error(err); return FALSE; }
    size_t plen = strlen(p);
    if (is_ads || (plen > 7 && strcasecmp(p + plen - 7, "::$DATA") == 0)) { free(u); tt_set_last_error(267 /* ERROR_DIRECTORY */); return FALSE; }
    struct stat st;
    bool dir = u && !lstat(u, &st) && S_ISDIR(st.st_mode);
    BOOL r = delete_path(p, u, true);
    if (r && dir) tt_dirwatch_root_removed(st.st_dev, st.st_ino);   /* a ReadDirectoryChangesW on it: STATUS_DELETE_PENDING */
    if (r) tt_dirwatch_flush_path(u, false);
    free(u);
    return r;
}
PATH_API_W(RemoveDirectory)
static bool sd_denies_dir_write(const void *sa)
{
    if (!sa) return false;
    const BYTE *sd = nullptr;
    memcpy(&sd, (const BYTE *)sa + sizeof(void *), sizeof(sd));
    if (!sd || sd[0] != 1) return false;
    WORD ctrl = 0;
    memcpy(&ctrl, sd + 2, sizeof(ctrl));
    if (!(ctrl & 0x0004) || (ctrl & 0x0008)) return false; /* need explicit SE_DACL_PRESENT */
    const BYTE *acl = nullptr;
    if (ctrl & 0x8000) {
        DWORD off = 0;
        memcpy(&off, sd + 16, sizeof(off));
        if (!off) return false; /* NULL DACL grants all */
        acl = sd + off;
    } else {
        memcpy(&acl, sd + 4 * sizeof(void *), sizeof(acl));
        if (!acl) return false;
    }
    WORD acl_size = 0, ace_count = 0;
    memcpy(&acl_size, acl + 2, sizeof(acl_size));
    memcpy(&ace_count, acl + 4, sizeof(ace_count));
    for (WORD i = 0, off = 8; i < ace_count && off + 8 <= acl_size; i++) {
        BYTE type = acl[off], flags = acl[off + 1];
        WORD sz = 0; DWORD mask = 0;
        memcpy(&sz, acl + off + 2, sizeof(sz));
        memcpy(&mask, acl + off + 4, sizeof(mask));
        if (sz < 8 || off + sz > acl_size) break;
        if (!(flags & 0x08) && type == 0 && (mask & 0x50000006u)) return false;
        off += sz;
    }
    return true;
}
static BOOL u8_CreateDirectory(LPCSTR p, const void *sa, struct stat *made = nullptr, std::string *out_unix = nullptr)   /* made: the new directory */
{
    tt::KeepErrno ke;
    tt_sa_copy own;   /* the check, what the directory keeps and its mode: one state of the program's descriptor */
    const DWORD refused = own.check(sa);
    if (refused && refused != 1314 && refused != 1307 /* ERROR_PRIVILEGE_NOT_HELD / ERROR_INVALID_OWNER: only for a new one (sweep190, q1440.exists.CreateDirectoryW.*) */) { tt_set_last_error(refused); return FALSE; }
    if (!p || !*p) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    if (path_has_wildcards(p)) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return FALSE; }
    if (DWORD e = tt_device_error(p, TT_DEV_MKDIR)) {
        if (e == TT_DEV_DONE) return TRUE;
        tt_set_last_error(e);
        return FALSE;
    }
    /* NTFS names: '<', '>', '|', '"', control characters or bad stream syntax ERROR_INVALID_NAME; a named stream
     * ("dir:s") is no directory, STATUS_NOT_A_DIRECTORY (bug: Linux made a host directory "invalid>" or "test:lol") */
    char *u = nullptr;
    bool is_ads = false;
    if (DWORD err = tt_ads_resolve_unix(p, &u, nullptr, &is_ads)) { tt_set_last_error(err); return FALSE; }
    size_t plen = strlen(p);
    bool explicit_default_stream = plen > 7 && strcasecmp(p + plen - 7, "::$DATA") == 0;
    if (is_ads || explicit_default_stream) { free(u); tt_set_last_error(267 /* ERROR_DIRECTORY */); return FALSE; }
    if (!u || !*u) { free(u); tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    {
        extern bool tt_share_path_delete_pending(dev_t dev, ino_t ino, const char *path);
        size_t ulen = strlen(u);
        while (ulen > 1 && u[ulen - 1] == '/') ulen--;
        std::string trimmed(u, ulen);
        size_t sl = trimmed.rfind('/');
        if (sl != std::string::npos) {
            std::string par(trimmed, 0, sl == 0 ? 1 : sl);
            struct stat pst{};
            const bool parent = !stat(par.c_str(), &pst);
            if (parent && tt_share_path_delete_pending(pst.st_dev, pst.st_ino, par.c_str())) {
                free(u);
                tt_set_last_error(ERROR_ACCESS_DENIED);
                return FALSE;
            }
            if (refused && parent && S_ISDIR(pst.st_mode) && lstat(trimmed.c_str(), &pst)) { free(u); tt_set_last_error(refused); return FALSE; }   /* it would be made */
        }
    }
    extern bool tt_tx_name_taken(const char *unix_path);   /* kernel32_p3_ext.cpp */
    if (tt_tx_name_taken(u) && access(u, F_OK)) { free(u); tt_set_last_error(6800 /* ERROR_TRANSACTIONAL_CONFLICT */); return FALSE; }
    BOOL r = mkdir(u, 0755) == 0;
    if (!r) {
        if (errno == EEXIST) {
            extern bool tt_share_path_delete_pending(dev_t dev, ino_t ino, const char *path);
            struct stat est{};
            if (!lstat(u, &est) && tt_share_path_delete_pending(est.st_dev, est.st_ino, u))
                tt_set_last_error(ERROR_ACCESS_DENIED);
            else
                tt_set_last_error(ERROR_ALREADY_EXISTS);
        } else {
            tt_set_last_error(errno == ENOENT ? ERROR_PATH_NOT_FOUND : tt_errno_to_win(errno));
        }
    }
    else {
        struct stat nst{};
        if (!lstat(u, &nst)) tt_reparse_raw_del(nst.st_dev, nst.st_ino);
        if (made) *made = nst;
        tt_ci_cache_invalidate_dir(u);
        /* the directory keeps what its descriptor says, or is not made. (refused: one that stood there a moment ago is gone) */
        if (DWORD e = refused ? refused : tt_sd_path_created(-1, u, true, sa)) {
            rmdir(u);
            tt_ci_cache_invalidate_dir(u);
            free(u);
            tt_set_last_error(e);
            return FALSE;
        }
        if (sd_denies_dir_write(sa)) chmod(u, 0555);
        tt_dirwatch_flush_path(u, false);   /* (what is made in it before its watch is found later) */
        if (out_unix) *out_unix = u;
    }
    free(u);
    return r;
}
static BOOL u8_CreateDirectoryEx(LPCSTR t, LPCSTR p, const void *sa)
{
    tt::KeepErrno ke;
    if (!t) return u8_CreateDirectory(p, sa);
    if (!*t) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    if (path_has_wildcards(t)) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return FALSE; }
    char *tu = nullptr;
    bool t_ads = false;
    if (DWORD err = tt_ads_resolve_unix(t, &tu, nullptr, &t_ads)) { tt_set_last_error(err); return FALSE; }
    size_t tlen = strlen(t);
    bool t_def_stream = tlen > 7 && strcasecmp(t + tlen - 7, "::$DATA") == 0;
    if (t_ads || t_def_stream) { free(tu); tt_set_last_error(267 /* ERROR_DIRECTORY */); return FALSE; }
    if (!tu || !*tu) { free(tu); tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    struct stat tst{};
    if (stat(tu, &tst)) {
        int e = errno;
        tt_set_last_error(tt_path_error(tu, e));
        free(tu);
        return FALSE;
    }
    if (!S_ISDIR(tst.st_mode)) {
        free(tu);
        tt_set_last_error(267 /* ERROR_DIRECTORY */);
        return FALSE;
    }
    std::string du;
    if (!u8_CreateDirectory(p, sa, nullptr, &du)) {
        free(tu);
        return FALSE;
    }
    /* Copy DOS attributes (without template creation time), FS_COMPR_FL, and custom user.titania.* xattrs */
    tt_dos_attrib td{};
    if (tt_dos_attrib_get(tu, &td)) {
        tt_dos_attrib nd{ (td.attrs & ~0x00000410u /* ~REPARSE_POINT & ~DIRECTORY */) | 0x10u, 0 };
        tt_dos_attrib_set(du.c_str(), nd);
    }
    int tfd = tt_open_eintr(tu, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (tfd >= 0) {
        int tfl = 0;
        if (!ioctl(tfd, FS_IOC_GETFLAGS, &tfl) && (tfl & FS_COMPR_FL)) {
            int dfd = tt_open_eintr(du.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dfd >= 0) {
                int dfl = 0;
                if (!ioctl(dfd, FS_IOC_GETFLAGS, &dfl)) {
                    dfl |= FS_COMPR_FL;
                    (void)ioctl(dfd, FS_IOC_SETFLAGS, &dfl);
                }
                close(dfd);
            }
        }
        std::vector<char> names;
        ssize_t nlen = tt_xattr_names(names, [&](char *l, size_t n) { return flistxattr(tfd, l, n); });
        if (nlen > 0) {
            for (ssize_t pos = 0; pos < nlen; ) {
                const char *xn = names.data() + pos;
                size_t xl = strlen(xn);
                pos += (ssize_t)xl + 1;
                if (!xl || strncmp(xn, "user.titania.", 13) != 0) continue;
                if (!strcmp(xn, "user.titania.sd") || !strcmp(xn, "user.titania.ads") ||
                    !strcmp(xn, "user.titania.left") || !strcmp(xn, "user.titania.streams") ||
                    !strcmp(xn, "user.titania.dosattrs") || !strncmp(xn, "user.titania.reparse.", 21) ||
                    !strncmp(xn, "user.titania.rtarget.", 21))
                    continue;
                ssize_t vn = fgetxattr(tfd, xn, nullptr, 0);
                if (vn < 0) continue;
                if (vn == 0) {
                    (void)setxattr(du.c_str(), xn, "", 0, 0);
                } else {
                    std::unique_ptr<char, decltype(&free)> val((char *)malloc((size_t)vn), &free);
                    if (!val) continue;
                    ssize_t vn2 = fgetxattr(tfd, xn, val.get(), (size_t)vn);
                    if (vn2 >= 0) (void)setxattr(du.c_str(), xn, val.get(), (size_t)vn2, 0);
                }
            }
        }
        close(tfd);
    }
    free(tu);
    return TRUE;
}
BOOL tt_dir_create_w(const WCHAR *p, void *sa, struct stat *made)
{
    char *a = p ? tt_w2u(p, -1) : nullptr;
    if (p && !a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL r = u8_CreateDirectory(a, sa, made);
    free(a);
    return r;
}
static WINAPI BOOL tt_CreateDirectoryW(LPCWSTR p, void *sa) { return tt_dir_create_w(p, sa, nullptr); }
static WINAPI BOOL tt_CreateDirectoryExW(LPCWSTR t, LPCWSTR p, void *sa)
{
    char *tu = t ? tt_w2u(t, -1) : nullptr;
    if (t && !tu) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    char *pu = p ? tt_w2u(p, -1) : nullptr;
    if (p && !pu) { free(tu); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL r = u8_CreateDirectoryEx(tu, pu, sa);
    free(tu);
    free(pu);
    return r;
}

/* "\\.\" / "\\?\", also written with '/' ("//./nul", "\\?\NUL") */
static inline bool local_device_prefix(const char *p)
{
    auto sep = [](char c) { return c == '\\' || c == '/'; };
    return sep(p[0]) && sep(p[1]) && (p[2] == '.' || p[2] == '?') && sep(p[3]);
}
/* a device has the attributes of an empty file (Windows: FILE_ATTRIBUTE_ARCHIVE, size 0, no times); 0: not one */
static int device_attrs(const char *wpath)
{
    char dev[8];
    int kind = tt_path_device(wpath, dev);
    if (kind == TT_PATH_DEVICE_NODIR) tt_set_last_error(ERROR_PATH_NOT_FOUND);
    return kind;
}
extern bool tt_share_path_delete_pending(dev_t dev, ino_t ino, const char *path);   /* share.cpp */
static DWORD u8_GetFileAttributes(LPCSTR p)
{
    tt::KeepErrno ke;
    if (!p || !*p) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_FILE_ATTRIBUTES; }
    if (is_pipe_root_path(p)) return FILE_ATTRIBUTE_DIRECTORY;
    if (is_raw_disk_device_path(p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_FILE_ATTRIBUTES; }
    if (int k = device_attrs(p)) return k == TT_PATH_DEVICE ? FILE_ATTRIBUTE_ARCHIVE : INVALID_FILE_ATTRIBUTES;
    if (local_device_prefix(p) && !strchr(p + 4, '\\') && !strchr(p + 4, '/')) {
        char dev[8];
        if (tt_path_device(p + 4, dev) == TT_PATH_DEVICE) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_FILE_ATTRIBUTES; }
    }
    char u_sbo[512];
    char *u = nullptr;
    struct stat st;
    int res_state = 0;
    if (DWORD err = tt_ads_resolve_unix_ex(p, u_sbo, sizeof u_sbo, &u, nullptr, nullptr, &st, &res_state)) {
        tt_set_last_error(err);
        return INVALID_FILE_ATTRIBUTES;
    }
    auto free_u = [&]() { if (u != u_sbo) free(u); };
    bool trailing = has_trailing_sep(p);
    if (res_state == -1 && !trailing) {
        free_u();
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_FILE_ATTRIBUTES;
    }
    if (trailing) {
        if (DWORD terr = check_trailing_dir(p, u, true)) { free_u(); tt_set_last_error(terr); return INVALID_FILE_ATTRIBUTES; }
    }
    DWORD rp = 0;
    if (res_state == 1 && !S_ISLNK(st.st_mode)) {
        extern bool tt_reparse_custom_get(dev_t dev, ino_t ino, ULONG *tag_out);
        if (tt_reparse_custom_get(st.st_dev, st.st_ino, nullptr)) rp = 0x400u;
    } else if (stat_win(u, &st, &rp) != 0) {
        tt_set_last_error(tt_path_error(u, errno));
        free_u();
        return INVALID_FILE_ATTRIBUTES;
    }
    if (tt_share_path_delete_pending(st.st_dev, st.st_ino, u)) { free_u(); tt_set_last_error(ERROR_ACCESS_DENIED); return INVALID_FILE_ATTRIBUTES; }   /* STATUS_DELETE_PENDING */
    DWORD a = attrs_from_stat(&st, u) | rp;
    free_u();
    return a;
}
DWORD tt_file_get_attrs_w(const WCHAR *p)
{
    if (!p || !*p) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_FILE_ATTRIBUTES; }
    char ubuf[512], *heap = nullptr;
    DWORD r = u8_GetFileAttributes(w2u_sbo(p, ubuf, &heap));
    free(heap);
    return r;
}
static WINAPI DWORD tt_GetFileAttributesW(LPCWSTR p) { return tt_file_get_attrs_w(p); }
/* Direct fd operations avoiding /proc/self/fd VFS walks; fall back only on EBADF (O_PATH fds). */
static int fd_chmod(int fd, mode_t m)
{
    if (!fchmod(fd, m)) return 0;
    if (errno != EBADF) return -1;
    char p[32];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    return chmod(p, m);
}
static bool fd_dos_get(int fd, tt_dos_attrib *d)
{
    errno = 0;
    if (tt_dos_attrib_get(fd, d)) return true;
    if (errno != EBADF) return false;
    char p[32];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    return tt_dos_attrib_get(p, d);
}
static int fd_dos_set(int fd, const tt_dos_attrib &d)
{
    if (!tt_dos_attrib_set(fd, d)) return 0;
    if (errno != EBADF) return -1;
    char p[32];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    return tt_dos_attrib_set(p, d);
}
/* READONLY of a file, after the chmod: where that does nothing and says yes (ntfs-3g without "permissions") it is kept with the other attributes */
void tt_readonly_attr(const char *u, bool ro)
{
    tt::KeepErrno ke;
    struct stat st;
    tt_dos_attrib d{ FILE_ATTRIBUTE_ARCHIVE };
    if (stat(u, &st) || !S_ISREG(st.st_mode) || (ro && !(st.st_mode & S_IWUSR))) return;
    tt_dos_attrib_get(u, &d);
    if (ro == (bool)(d.attrs & FILE_ATTRIBUTE_READONLY)) return;
    d.attrs ^= FILE_ATTRIBUTE_READONLY;
    tt_dos_attrib_set(u, d);
    extern void tt_dir_mark_dosattrib(const char *path);
    tt_dir_mark_dosattrib(u);
}
void tt_readonly_attr(int fd, bool ro)
{
    tt::KeepErrno ke;
    struct stat st;
    tt_dos_attrib d{ FILE_ATTRIBUTE_ARCHIVE };
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || (ro && !(st.st_mode & S_IWUSR))) return;
    fd_dos_get(fd, &d);
    if (ro == (bool)(d.attrs & FILE_ATTRIBUTE_READONLY)) return;
    d.attrs ^= FILE_ATTRIBUTE_READONLY;
    fd_dos_set(fd, d);
    extern void tt_dir_mark_dosattrib_fd(int fd);
    tt_dir_mark_dosattrib_fd(fd);
}
/* The creation time of a file or folder that a program sets: 0 and -1 leave it. shortcut: where nothing keeps it (no extended attributes, a link
 * itself, a full disk) it is dropped as ever and the call says yes, until that hurts */
void tt_fd_created_set(int fd, uint64_t ft)
{
    tt::KeepErrno ke;
    struct stat st;
    if (!ft || ft > INT64_MAX || fstat(fd, &st) || !(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))) return;
    tt_dos_attrib d{ S_ISDIR(st.st_mode) ? 0u : (DWORD)FILE_ATTRIBUTE_ARCHIVE };
    fd_dos_get(fd, &d);
    d.created = ft;
    const bool unlock = !(st.st_mode & S_IWUSR);   /* user.* attributes need write permission */
    if (unlock && fd_chmod(fd, (st.st_mode | S_IWUSR) & 07777)) return;
    fd_dos_set(fd, d);
    extern void tt_dir_mark_dosattrib_fd(int fd);
    tt_dir_mark_dosattrib_fd(fd);
    if (unlock) fd_chmod(fd, st.st_mode & 07777);
}
/* READONLY: the write bits of files (directories keep it as an attribute, as Windows only shows it);
 * HIDDEN, SYSTEM, ARCHIVE, ...: user.DOSATTRIB. FILE_ATTRIBUTE_NORMAL clears everything. u: the host path (st: its stat), 0 or the Win32 error */
static DWORD set_host_attrs(const char *u, const struct stat &st, DWORD a)
{
    tt::KeepErrno ke;
    if (a == 0x80) a = 0;
    bool dir = S_ISDIR(st.st_mode);
    /* the attribute first: user.* xattrs of a file need write permission, which READONLY takes away */
    mode_t m = dir ? st.st_mode : (a & FILE_ATTRIBUTE_READONLY) ? st.st_mode & ~(mode_t)(S_IWUSR | S_IWGRP | S_IWOTH) : st.st_mode | S_IWUSR;
    bool unlock = !dir && !(st.st_mode & S_IWUSR);
    if (unlock && chmod(u, (st.st_mode | S_IWUSR) & 07777)) return tt_errno_to_win(errno);
    tt_dos_attrib d;   /* SPARSE_FILE stays: only FSCTL_SET_SPARSE changes it. The creation time too */
    tt_dos_attrib_get(u, &d);
    d.attrs = (d.attrs & 0x200) | (a & (DOSATTRIB_STORED | (dir ? FILE_ATTRIBUTE_READONLY : 0)));
    int xe = tt_dos_attrib_set(u, d) ? errno : 0;
    if (!xe) {
        extern void tt_dir_mark_dosattrib(const char *path);
        tt_dir_mark_dosattrib(u);
    }
    if ((m != st.st_mode || unlock) && chmod(u, m & 07777)) return tt_errno_to_win(errno);
    if (!dir && (a & FILE_ATTRIBUTE_READONLY)) tt_readonly_attr(u, true);
    if (xe && xe != ENOTSUP && xe != EPERM) return tt_errno_to_win(xe);   /* no xattrs: mode bits only */
    return 0;
}
/* by descriptor: whatever the file is called */
DWORD tt_fd_attrs_set(int fd, DWORD a)
{
    tt::KeepErrno ke;
    struct stat st;
    if (fstat(fd, &st)) return tt_errno_to_win(errno);
    if (a == 0x80) a = 0;
    bool dir = S_ISDIR(st.st_mode);
    mode_t m = dir ? st.st_mode : (a & FILE_ATTRIBUTE_READONLY) ? st.st_mode & ~(mode_t)(S_IWUSR | S_IWGRP | S_IWOTH) : st.st_mode | S_IWUSR;
    bool unlock = !dir && !(st.st_mode & S_IWUSR);
    if (unlock && fd_chmod(fd, (st.st_mode | S_IWUSR) & 07777)) return tt_errno_to_win(errno);
    tt_dos_attrib d;
    fd_dos_get(fd, &d);
    d.attrs = (d.attrs & 0x200) | (a & (DOSATTRIB_STORED | (dir ? FILE_ATTRIBUTE_READONLY : 0)));
    int xe = fd_dos_set(fd, d) ? errno : 0;
    if (!xe) {
        extern void tt_dir_mark_dosattrib_fd(int fd);
        tt_dir_mark_dosattrib_fd(fd);
    }
    if ((m != st.st_mode || unlock) && fd_chmod(fd, m & 07777)) return tt_errno_to_win(errno);
    if (!dir && (a & FILE_ATTRIBUTE_READONLY)) tt_readonly_attr(fd, true);
    if (xe && xe != ENOTSUP && xe != EPERM) return tt_errno_to_win(xe);
    return 0;
}
static BOOL u8_SetFileAttributes(LPCSTR p, DWORD a)
{
    tt::KeepErrno ke;
    if (!p || !*p) { tt_set_last_error(p ? ERROR_PATH_NOT_FOUND : ERROR_INVALID_PARAMETER); return FALSE; }
    if (DWORD e = tt_device_error(p, TT_DEV_ATTRS)) { tt_set_last_error(e); return FALSE; }
    char *u = nullptr;
    if (DWORD err = tt_ads_resolve_unix(p, &u, nullptr, nullptr)) { tt_set_last_error(err); return FALSE; }
    if (!u) { tt_set_last_error(name_error(p, ERROR_FILE_NOT_FOUND)); return FALSE; }
    if (DWORD terr = check_trailing_dir(p, u, true)) { free(u); tt_set_last_error(name_error(p, terr)); return FALSE; }
    struct stat st;
    if (lstat(u, &st)) { tt_set_last_error(name_error(p, tt_path_error(u, errno))); free(u); return FALSE; }
    if (S_ISLNK(st.st_mode)) {
        /* Windows SetFileAttributes acts on the reparse point itself (including dangling links and dir links with trailing slash),
         * while unmarked host file symlinks (TT_LINK_FILE) stay regular files matching tt_link_reparse. */
        struct stat ts;
        int lk = tt_link_kind(u, &ts, nullptr);
        if (lk == TT_LINK_DIR || lk == TT_LINK_DANGLING || (lk != TT_LINK_PLAIN && lk != TT_LINK_NONE && tt_link_mark_get(u, &st, nullptr))) {
            bool ok = tt_link_attrs_set(u, &st, a);
            free(u);
            if (!ok) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
            return TRUE;
        }
        if (stat(u, &st)) { tt_set_last_error(name_error(p, tt_path_error(u, errno))); free(u); return FALSE; }
    }
    const DWORD e = set_host_attrs(u, st, a);
    free(u);
    if (e) tt_set_last_error(e);
    return !e;
}
BOOL tt_set_file_attrs_w(const WCHAR *p, DWORD a)
{
    if (!p || !*p) { tt_set_last_error(p ? ERROR_PATH_NOT_FOUND : ERROR_INVALID_PARAMETER); return FALSE; }
    char ubuf[512], *heap = nullptr;
    BOOL r = u8_SetFileAttributes(w2u_sbo(p, ubuf, &heap), a);
    free(heap);
    return r;
}
static WINAPI BOOL tt_SetFileAttributesW(LPCWSTR p, DWORD a) { return tt_set_file_attrs_w(p, a); }
typedef struct { DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime; DWORD nFileSizeHigh, nFileSizeLow; } WIN32_FILE_ATTRIBUTE_DATA;
static BOOL u8_GetFileAttributesEx(LPCSTR p, int lvl, WIN32_FILE_ATTRIBUTE_DATA *d)
{
    tt::KeepErrno ke;
    if (lvl != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!p || !*p) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    if (is_pipe_root_path(p)) {
        WIN32_FILE_ATTRIBUTE_DATA out{};
        out.dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
        if (!d || !tt_mem_writable(d, sizeof(*d)) || !tt_poke_copy(d, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    if (is_raw_disk_device_path(p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (DWORD e = tt_device_error(p, TT_DEV_QUERY)) { tt_set_last_error(e); return FALSE; }
    if (local_device_prefix(p) && !strchr(p + 4, '\\') && !strchr(p + 4, '/')) {
        char dev[8];
        if (tt_path_device(p + 4, dev) == TT_PATH_DEVICE) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    if (!strcmp(p, "\\\\?\\") || !strcmp(p, "\\??\\")) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return FALSE; }
    char u_sbo[512];
    char *u = nullptr;
    struct stat st;
    int res_state = 0;
    if (DWORD err = tt_ads_resolve_unix_ex(p, u_sbo, sizeof u_sbo, &u, nullptr, nullptr, &st, &res_state)) { tt_set_last_error(err); return FALSE; }
    auto free_u = [&]() { if (u != u_sbo) free(u); };
    bool trailing = has_trailing_sep(p);
    if (res_state == -1 && !trailing) { free_u(); tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (trailing) {
        if (DWORD terr = check_trailing_dir(p, u, true)) { free_u(); tt_set_last_error(terr); return FALSE; }
    }
    DWORD rp = 0;
    tt_btime birth{};
    extern bool tt_btime_cache_lookup(const struct stat *st, tt_btime *birth);
    if (res_state == 1 && !S_ISLNK(st.st_mode) && tt_btime_cache_lookup(&st, &birth)) {
        extern bool tt_reparse_custom_get(dev_t dev, ino_t ino, ULONG *tag_out);
        if (tt_reparse_custom_get(st.st_dev, st.st_ino, nullptr)) rp = 0x400u;
    } else if (stat_win(u, &st, &rp, &birth) != 0) {
        int e = errno;
        if (__builtin_expect(tt_debug, 0)) {
            extern bool tt_trace_budget(unsigned *n, const char *what);
            static unsigned gfa_fail_n[64];
            if (tt_trace_budget(&gfa_fail_n[(unsigned)e % 64u], "GetFileAttributesEx failures"))
                TT_TRACE("GetFileAttributesEx(%s -> %s) failed: %s\n", p, u, strerror(e));
        }
        tt_set_last_error(tt_path_error(u, e));
        free_u();
        return FALSE;
    }
    if (tt_share_path_delete_pending(st.st_dev, st.st_ino, u)) { free_u(); tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }   /* STATUS_DELETE_PENDING */
    if (!d || !tt_mem_writable(d, sizeof(*d))) { free_u(); tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    WIN32_FILE_ATTRIBUTE_DATA out{};
    out.dwFileAttributes = attrs_from_stat(&st, u, nullptr, &birth) | rp; free_u();
    unix_to_ft(&birth, &out.ftCreationTime); unix_to_ft(&tt_atime(st, birth), &out.ftLastAccessTime); unix_to_ft(&tt_mtime(st, birth), &out.ftLastWriteTime);
    uint64_t sz = S_ISDIR(st.st_mode) ? 0 : (uint64_t)st.st_size;
    out.nFileSizeHigh = (DWORD)(sz >> 32); out.nFileSizeLow = (DWORD)sz;
    if (!tt_poke_copy(d, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetFileAttributesExW(LPCWSTR p, int lvl, WIN32_FILE_ATTRIBUTE_DATA *d)
{
    if (lvl != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!p || !*p) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    char ubuf[512], *heap = nullptr;
    BOOL r = u8_GetFileAttributesEx(w2u_sbo(p, ubuf, &heap), lvl, d);
    free(heap);
    return r;
}

/* MoveFileEx: an open of the source for DELETE sharing everything, then FileRenameInformation
 * (share.cpp: ERROR_SHARING_VIOLATION when an open of the source does not share delete,
 * ERROR_ACCESS_DENIED when the replaced target is open); MOVEFILE_COPY_ALLOWED copies across
 * file systems. No new name: DeleteFile. */
static BOOL u8_CopyFile(LPCSTR a, LPCSTR b, BOOL fail, bool sync = false);
static std::string full_path_str(const char *in);
static std::string pfr_make_nt_path(const char *p)
{
    if (!p || !*p) return {};
    if (!strncmp(p, "\\??\\", 4)) return std::string(p);
    if (!strncmp(p, "\\\\?\\", 4)) return std::string("\\??\\") + (p + 4);
    std::string fp = full_path_str(p);
    if (fp.empty()) return {};
    return "\\??\\" + fp;
}
extern int tt_sync_folder(const char *path);   /* process_env.cpp */
static BOOL u8_MoveFileEx(LPCSTR a, LPCSTR b, DWORD flags)
{
    tt::KeepErrno ke;
    if (!a) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    DWORD onto = b ? tt_device_error(b, TT_DEV_ONTO) : 0;   /* (after the source: a missing one is the first error; with DELAY_UNTIL_REBOOT before it) */
    if (DWORD e = onto && (flags & 4) ? 0 : tt_device_error(a, TT_DEV_OPEN)) { tt_set_last_error(e); return FALSE; }
    if (flags & 4 /* MOVEFILE_DELAY_UNTIL_REBOOT */) {
        if (flags & 2 /* MOVEFILE_COPY_ALLOWED */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!*a || (b && !*b)) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
        if (onto) { tt_set_last_error(onto); return FALSE; }
        std::string nt_src = pfr_make_nt_path(a);
        if (nt_src.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
        std::string nt_dst;
        if (b) {
            nt_dst = pfr_make_nt_path(b);
            if (nt_dst.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
            if (flags & 1 /* MOVEFILE_REPLACE_EXISTING */) nt_dst.insert(0, 1, '!');
        }
        if (!tt_pfr_record_rename(nt_src.c_str(), b ? nt_dst.c_str() : nullptr)) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        tt_set_last_error(0);
        return TRUE;
    }
    char *ua = nullptr, *ub = nullptr;
    if (DWORD ea = tt_ads_resolve_unix(a, &ua, nullptr, nullptr)) { tt_set_last_error(ea); return FALSE; }
    std::string name;
    if (DWORD eb = !b ? ERROR_PATH_NOT_FOUND : onto ? onto : tt_new_name_resolve_unix(b, &ub, &name, ua)) {
        struct stat sa;
        DWORD err = lstat(ua, &sa) ? tt_path_error(ua, errno) : eb;
        free(ua);
        tt_set_last_error(err);
        return FALSE;
    }
    if (ua && has_trailing_sep(a)) {
        if (DWORD terr = check_trailing_dir(a, ua, true)) { free(ua); free(ub); tt_set_last_error(name_error(a, terr)); return FALSE; }
    }
    NTSTATUS st = tt_share_rename(ua, NULL, ub, flags & 1 /* REPLACE_EXISTING */, &name);
    /* another file system: MOVEFILE_COPY_ALLOWED copies a file, never a directory (ERROR_NOT_SAME_DEVICE, which the
     * CRT reports as EXDEV; review 221 L2: CopyFile's error for a directory) */
    struct stat sd;
    bool dir = st == (NTSTATUS)0xC00000D4 && ua && !stat(ua, &sd) && S_ISDIR(sd.st_mode);
    DWORD src_err = st && lstat(ua, &sd) ? tt_path_error(ua, errno) : 0;   /* the source opens first: else the new name failed */
    tt::Malloc<char> free_a(ua), free_b(ub);
    /* the entry p, before the call returns; what a copy wrote always is. 0 or errno */
    auto on_disk = [flags](const char *p) { return flags & 8 /* MOVEFILE_WRITE_THROUGH */ ? tt_sync_folder(p) : 0; };
    if (st == (NTSTATUS)0xC00000D4 /* NOT_SAME_DEVICE */ && (flags & 2 /* MOVEFILE_COPY_ALLOWED */) && !dir) {
        if (!u8_CopyFile(a, b, !(flags & 1), true)) return FALSE;
        if (const int late = on_disk(ub)) {   /* as a copy that failed: the source stays */
            u8_SetFileAttributes(b, FILE_ATTRIBUTE_NORMAL);   /* (a read-only copy is not deleted) */
            u8_DeleteFile(b);
            tt_set_last_error(tt_errno_to_win(late));
            return FALSE;
        }
        if (u8_DeleteFile(a)) { on_disk(ua); return TRUE; }   /* (the file is at its new name, and on the disk: no failure any more) */
        DWORD err = tt_get_last_error();
        const DWORD at = err == ERROR_ACCESS_DENIED ? u8_GetFileAttributes(a) : INVALID_FILE_ATTRIBUTES;
        if (at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_READONLY) && u8_SetFileAttributes(a, at & ~FILE_ATTRIBUTE_READONLY)) {   /* a read-only file moves too (sweep113 volume.cross) */
            if (u8_DeleteFile(a)) { on_disk(ua); return TRUE; }
            err = tt_get_last_error();
            u8_SetFileAttributes(a, at);   /* it stays, as it was */
        }
        tt_set_last_error(err);
        return FALSE;
    }
    if (st) {
        DWORD base_err = tt_set_last_nt_error(st);
        tt_set_last_error(src_err ? name_error(a, src_err) : name_error(b, base_err));
        return FALSE;
    }
    on_disk(ub);   /* (the rename is done: no failure any more) */
    const char *leaf = strrchr(ub, '/');
    const size_t folder = leaf ? (size_t)(leaf + 1 - ub) : 0;   /* (none: a name in the current folder) */
    if (strncmp(ua, ub, folder) || strchr(ua + folder, '/')) on_disk(ua);   /* another one than ub's */
    return TRUE;
}
static WINAPI BOOL tt_MoveFileExW(LPCWSTR a, LPCWSTR b, DWORD f)
{
    char *x = a ? tt_w2u(a, -1) : nullptr, *y = b ? tt_w2u(b, -1) : nullptr;
    if ((a && !x) || (b && !y)) { free(x); free(y); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL r = u8_MoveFileEx(x, y, f);
    free(x); free(y);
    return r;
}
static WINAPI BOOL tt_MoveFileW(LPCWSTR a, LPCWSTR b) { return tt_MoveFileExW(a, b, 2 /* MOVEFILE_COPY_ALLOWED: a file may go to another drive, as documented */); }
/* the creation time that the file shows, as what is kept */
static uint64_t created_of(const tt_dos_attrib &d, const tt_btime &birth) { return d.created ? d.created : (uint64_t)tt_unix_ft64(&birth); }
/* the descriptor, the attributes (with ARCHIVE: run26 p57_sweep410 q1440.over.*) and the creation time of the replaced file stay */
static bool keep_merged(HANDLE from, HANDLE to, const char *to_unix)
{
    extern std::string tt_dirwatch_quiet_attrib(const char *path);
    extern void tt_dirwatch_quiet_attrib_end(const std::string &p);
    tt::Ref f = tt::handle(from, TT_OBJ_FILE), t = tt::handle(to, TT_OBJ_FILE);
    struct stat st; tt_btime birth;
    if (!f || !t || tt_sd_file_copy(f->u.file.fd, t->u.file.fd) || tt_stat_birth(f->u.file.fd, "", AT_EMPTY_PATH, &st, &birth)) return false;
    tt_dos_attrib d, cur{ FILE_ATTRIBUTE_ARCHIVE };
    const bool stored = tt_dos_attrib_get(f->u.file.fd, &d);
    tt_dos_attrib_get(t->u.file.fd, &cur);
    d.attrs |= FILE_ATTRIBUTE_ARCHIVE;
    d.created = created_of(d, birth);
    /* Writing user.DOSATTRIB purely to keep creation time must not fire a spurious MODIFIED:a.txt before ReplaceFile renames it */
    std::string qa = (cur.attrs == d.attrs) ? tt_dirwatch_quiet_attrib(to_unix) : std::string();
    const int sr = tt_dos_attrib_set(t->u.file.fd, d);
    const int se = errno;
    tt_dirwatch_quiet_attrib_end(qa);
    if (!sr) {
        extern void tt_dir_mark_dosattrib_fd(int fd);
        tt_dir_mark_dosattrib_fd(t->u.file.fd);
        return true;
    }
    return se == ENOTSUP || !stored;   /* (a full disk: the time alone is no reason to fail) */
}
extern DWORD tt_share_check(dev_t dev, ino_t ino, DWORD access, DWORD share);   /* share.cpp */
/* an older backup that is open or read-only stays, as for a rename over it (sweep113 link.ReplaceFile.backup_open; bug: it was replaced).
 * One that is another link of the two files is open by this very call */
static bool backup_stays(const char *ub, const char *ud, const char *us)
{
    struct stat b, d, r;
    if (lstat(ub, &b) || !S_ISREG(b.st_mode) || stat(ud, &d) || stat(us, &r)) return false;
    auto same = [&](const struct stat &o) { return o.st_dev == b.st_dev && o.st_ino == b.st_ino; };
    return !same(d) && !same(r) && (!(b.st_mode & S_IWUSR) || tt_share_check(b.st_dev, b.st_ino, 0x10000 /* DELETE */, 0));
}
/* p, or a link on the way from p to its file, is the entry b */
static bool leads_to(std::string p, const char *b)
{
    std::string t;
    for (int i = 0; i < 40 /* the kernel's limit */; i++) {
        if (tt_same_entry(p.c_str(), b)) return true;
        if (!tt_readlink_str(p.c_str(), t)) return false;
        size_t sl = p.rfind('/');
        size_t pos = t[0] == '/' ? 0 : (sl == std::string::npos ? 0 : sl + 1);
        size_t need = 0;
        if (__builtin_add_overflow(pos, t.size(), &need) || !tt::try_str_reserve(p, need)) return false;
        p.replace(pos, std::string::npos, t);
    }
    return false;
}
/* ReplaceFile: the host path of the backup name, or why it can be none (run2 sweep113 link, run17 sweep215 devname, names, run18 sweep222 backup).
 * ud, us: the replaced file and the replacement; a rename onto one of them, or onto what it leads to as a link, loses its contents. */
static DWORD replace_backup(const char *backup, const char *ud, const char *us, char **ub)
{
    char dev[8];
    int kind = tt_path_device(backup, dev);
    if (kind == TT_PATH_DEVICE_NODIR || !*backup) return ERROR_PATH_NOT_FOUND;
    if (kind || tt_new_name_resolve_unix(backup, ub) || !*ub || leads_to(us, *ub)) return 1175 /* ERROR_UNABLE_TO_REMOVE_REPLACED */;
    return leads_to(ud, *ub) ? ERROR_UNABLE_TO_MOVE_REPLACEMENT : 0;
}
/* the volume of the folder that has p */
static dev_t folder_dev(const char *p)
{
    std::string d(p, strrchr(p, '/') ? (size_t)(strrchr(p, '/') - p) + 1 : 0);
    struct stat st;
    return stat(d.empty() ? "." : d.c_str(), &st) ? 0 : st.st_dev;
}
/* ReplaceFile: ud becomes ub (may be null), us becomes ud. 0, or the error, and then every file has its name back: an older backup waits under
 * another name until the second step is done (bug, DATA LOSS: that step was refused, the older backup overwritten and ud gone). */
static DWORD replace_moves(const char *ud, const char *us, const char *ub)
{
    if (!ub) return tt_host_move(us, ud, true) ? ERROR_UNABLE_TO_MOVE_REPLACEMENT : 0;
    std::string kept;
    struct stat st;
    if (!lstat(ub, &st)) {
        if (S_ISDIR(st.st_mode)) return 1175 /* ERROR_UNABLE_TO_REMOVE_REPLACED */;
        static unsigned seq;
        const char *sl = strrchr(ub, '/');
        char leaf[64];
        do {
            snprintf(leaf, sizeof leaf, "~tt-bak-%x-%x.tmp", (unsigned)getpid(), __atomic_fetch_add(&seq, 1, __ATOMIC_RELAXED));
            kept.assign(ub, sl ? (size_t)(sl - ub) + 1 : 0) += leaf;
        } while (!lstat(kept.c_str(), &st));
        /* a second link, so that the backup name is never missing; no links (exFAT): the file itself.
         * shortcut: on a full disk neither may work, then only the replaced file comes back; RENAME_EXCHANGE needs no room */
        if (link(ub, kept.c_str()) && rename(ub, kept.c_str())) kept.clear();
    }
    DWORD e = tt_host_move(ud, ub, true) ? 1175 : 0;
    if (!e && tt_host_move(us, ud, true)) e = tt_host_move(ub, ud, false) ? ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 : ERROR_UNABLE_TO_MOVE_REPLACEMENT;
    if (kept.empty()) return e;
    if (e == ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 || (e && rename(kept.c_str(), ub))) tt_log("ReplaceFile: %s left as %s\n", ub, kept.c_str());
    else unlink(kept.c_str());   /* (after the rename back too: onto a link of the same file it does nothing) */
    return e;
}
/* a stream as the replaced file (sweep215 names.*.ReplaceFileW.replaced). Windows fails halfway for "there::$DATA": 1177, and "there" is left
 * under a temporary name; here it keeps its name. */
static DWORD replaced_stream_error(LPCSTR replaced, LPCSTR replacement, DWORD e)
{
    char *d = nullptr, *s = nullptr;
    bool named = false;
    struct stat a, b;
    if (e == 123 /* ERROR_INVALID_NAME */ && !tt_ads_resolve_unix(replaced, &d, nullptr, &named))
        e = stat(d, &a) ? ERROR_FILE_NOT_FOUND : named ? ERROR_INVALID_PARAMETER
          : !tt_ads_resolve_unix(replacement, &s, nullptr, nullptr) && !stat(s, &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino ? 32 /* ERROR_SHARING_VIOLATION */
          : ERROR_UNABLE_TO_MOVE_REPLACEMENT_2;
    free(d); free(s);
    return e;
}
/* ReplaceFile: the replaced file (which must exist) optionally moves to the backup name, then
 * the replacement takes its place. Both steps are renames, so the replace itself is atomic.
 * The replaced file's descriptor stays (bug: a protected document that a program saved this way was open to everybody).
 * As Windows, both files stay open across the renames: the replaced one sharing everything, the
 * replacement exclusively, so any other open of the replacement (or the same file named twice)
 * fails with ERROR_SHARING_VIOLATION. The backup name is looked at only then. */
static BOOL u8_ReplaceFile(LPCSTR replaced, LPCSTR replacement, LPCSTR backup, DWORD flags, void *x, void *y)
{
    tt::KeepErrno ke;
    (void)x; (void)y;
    if (!replaced || !replacement || (flags & ~7u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char *ud = nullptr, *us = nullptr, *ub = nullptr;
    if (DWORD e = tt_new_name_resolve_unix(replaced, &ud)) { tt_set_last_error(replaced_stream_error(replaced, replacement, e)); return FALSE; }
    if (DWORD e = tt_ads_resolve_unix(replacement, &us, nullptr, nullptr)) { free(ud); tt_set_last_error(e); return FALSE; }
    BOOL ok = FALSE;
    DWORD e;
    HANDLE hd = INVALID_HANDLE_VALUE, hs = INVALID_HANDLE_VALUE;
    tt::Ref hd_obj, hs_obj;
    struct stat dst_st{};
    const bool had_streams = tt_has_streams(ud);
    if (lstat(ud, &dst_st) != 0) tt_set_last_error(tt_path_error(ud, errno));
    else if (access(us, F_OK) != 0) tt_set_last_error(tt_path_error(us, errno));
    else if (S_ISDIR(dst_st.st_mode) || !(dst_st.st_mode & S_IWUSR)) tt_set_last_error(ERROR_ACCESS_DENIED);
    else if ((hd = create_file(replaced, GENERIC_READ | 0x110000u /* DELETE | SYNCHRONIZE */, 7, OPEN_EXISTING, 0)) == INVALID_HANDLE_VALUE) {}
    else if ((hd_obj = tt::handle(hd, TT_OBJ_FILE)),
             (hs = create_file(replacement, GENERIC_READ | GENERIC_WRITE | 0x150000u /* DELETE | WRITE_DAC | SYNCHRONIZE */, 0, OPEN_EXISTING, 0)) == INVALID_HANDLE_VALUE) {}
    else if ((hs_obj = tt::handle(hs, TT_OBJ_FILE)), false) {}
    else if (backup && (e = replace_backup(backup, ud, us, &ub)) != 0) tt_set_last_error(e);
    else if (ub && backup_stays(ub, ud, us)) tt_set_last_error(1175 /* ERROR_UNABLE_TO_REMOVE_REPLACED */);
    /* from another volume the second step cannot succeed: before the first one takes the older backup (bug: 1177) */
    else if (ub && folder_dev(us) != folder_dev(ud)) tt_set_last_error(ERROR_UNABLE_TO_MOVE_REPLACEMENT);
    else if (tt_is_stream(us)) tt_set_last_error(ERROR_UNABLE_TO_MOVE_REPLACEMENT);   /* sweep237 from.old-s_to_there.* (bug: it became the file) */
    /* directly before the moves: a call refused above leaves the replacement's descriptor alone */
    else if (!keep_merged(hd, hs, us) && !(flags & 6 /* REPLACEFILE_IGNORE_MERGE_ERRORS | REPLACEFILE_IGNORE_ACL_ERRORS */)) tt_set_last_error(1175 /* ERROR_UNABLE_TO_REMOVE_REPLACED */);
    else {
        if ((e = replace_moves(ud, us, ub)) != 0) tt_set_last_error(e);
        else {
            if (had_streams) setxattr(ud, TT_STREAMS_XATTR, "1", 1, 0);   /* they stay under the name */
            tt_streams_move(us, ud, true);
            tt_dos_attrib d;
            if (ub && tt_dos_attrib_get(ub, &d) && !(d.attrs & FILE_ATTRIBUTE_ARCHIVE)) {
                d.attrs |= FILE_ATTRIBUTE_ARCHIVE;
                tt_dos_attrib_set(ub, d);
                extern void tt_dir_mark_dosattrib(const char *path);
                tt_dir_mark_dosattrib(ub);
            }   /* (q1440.over.*) */
            ok = TRUE;
        }
        tt_ci_cache_invalidate_dir(us); tt_ci_cache_invalidate_dir(ud); if (ub) tt_ci_cache_invalidate_dir(ub);
    }
    if (hs != INVALID_HANDLE_VALUE && hs_obj) tt_handle_close_if(hs, hs_obj.get());
    if (hd != INVALID_HANDLE_VALUE && hd_obj) tt_handle_close_if(hd, hd_obj.get());
    if (ok) tt_set_last_error(backup ? 203 /* ERROR_ENVVAR_NOT_FOUND, as recorded */ : 0);
    free(ud); free(us); free(ub);
    return ok;
}
static WINAPI BOOL tt_ReplaceFileW(LPCWSTR replaced, LPCWSTR replacement, LPCWSTR backup, DWORD flags, void *x, void *y)
{
    char *a = replaced ? tt_w2u(replaced, -1) : NULL, *b = replacement ? tt_w2u(replacement, -1) : NULL, *c = backup ? tt_w2u(backup, -1) : NULL;
    if ((replaced && !a) || (replacement && !b) || (backup && !c)) {
        free(a); free(b); free(c);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    BOOL r = u8_ReplaceFile(a, b, c, flags, x, y);
    free(a); free(b); free(c);
    return r;
}
/* CopyFile(Ex), CopyFile2: the source opened for reading sharing everything, the target for writing sharing
 * read and write (so share modes of other opens apply: ERROR_SHARING_VIOLATION), the same file
 * twice is ERROR_SHARING_VIOLATION. The copy keeps the last-write time, the attributes (a
 * read-only source makes a read-only copy) and the streams. CopyFileEx calls the progress routine per chunk:
 * PROGRESS_CANCEL deletes the target, PROGRESS_STOP keeps it, both fail with ERROR_REQUEST_ABORTED,
 * PROGRESS_QUIET stops the calls; *cancel set to TRUE cancels. */
typedef DWORD (WINAPI *copy_progress_t)(LARGE_INTEGER_ total, LARGE_INTEGER_ done, LARGE_INTEGER_ stream_size, LARGE_INTEGER_ stream_done,
                                        DWORD stream, DWORD reason, HANDLE src, HANDLE dst, void *data);
typedef int (WINAPI *copy2_progress_t)(const void *message, void *data);   /* 0 to 3 as PROGRESS_*, 4 pause */
struct copy_calls { copy_progress_t ex; copy2_progress_t two; void *data; BOOL *cancel; bool over; /* tt_copy_file_over */ bool sync; /* the source is deleted next: the copy has to be on the disk (NFS, FUSE and quotas refuse it only then) */ char *own_a; char *own_b; };
enum { C2_CHUNK_STARTED = 1, C2_CHUNK_FINISHED, C2_STREAM_STARTED, C2_STREAM_FINISHED, C2_ERROR = 6 };
/* COPYFILE2_MESSAGE: v is (chunk, its size,) stream size (, stream done), total (, total done) */
struct copy2_message { DWORD type, pad, stream, flags; HANDLE src, dst; alignas(8) uint64_t v[6]; };
struct copy2_error { DWORD type, pad, phase, stream; LONG hr; DWORD reserved; alignas(8) uint64_t v[5]; };   /* chunk, stream size, stream done, total, total done */
static_assert(offsetof(copy2_message, v) == 16 + 2 * sizeof(void *) && sizeof(copy2_message) == 64 + 2 * sizeof(void *) && offsetof(copy2_error, v) == 24);
#define COPY_KEEP 0x80000000u   /* with an error: the target stays as far as it is written */

/* the new file for a stream of a copy (path: "<file>:<stream>"), or -1: *err, or 0 where the file system has no streams, as for a copy to FAT.
 * A copy leaves out others that cannot be made too; not in a move, which deletes the source (bug, DATA LOSS).
 * shortcut: a file and its stream share the 255 bytes of one Linux name: a copy goes without a stream that has no room (bug: it failed and the target was
 * deleted), a move is refused; when that hurts, streams need a store outside of the file's name */
static int new_stream(const char *path, bool move, DWORD *err)
{
    int fd = tt_open_eintr(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644), e = errno;   /* (tt_ads_sidecar_ours changes errno: bug, DATA LOSS) */
    if (fd < 0 && e == EEXIST && tt_ads_sidecar_ours(path) && !unlink(path))   /* left by a file that is gone */
        fd = tt_open_eintr(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644), e = errno;
    if (fd < 0) { *err = (move ? e != EINVAL && e != ENOTSUP : e == ENOSPC || e == EDQUOT || e == EIO) ? tt_errno_to_win(e) : 0; return -1; }
    if (tt_set_mark(fd, "user.titania.ads")) *err = tt_errno_to_win(errno);
    if (!*err && tt_ads_sidecar_ours(path)) return fd;
    close(fd); unlink(path);
    return -1;
}
struct copy_part { std::string from, stream; uint64_t size; };
struct copy_state {
    HANDLE h1 = INVALID_HANDLE_VALUE, h2 = INVALID_HANDLE_VALUE;
    tt_object *s = nullptr, *d = nullptr;
    char *ubp = nullptr, *buf = nullptr;
    int ads_in = -1, ads_w = -1;
    bool can_delete_dst = false;
    std::vector<copy_part> parts;
    copy_state *next_retired = nullptr;
    static void cleanup(void *p) {
        auto *st = (copy_state *)p;
        if (!st) return;
        if (st->ads_w >= 0) close(st->ads_w);
        if (st->ads_in >= 0) close(st->ads_in);
        free(st->buf);
        free(st->ubp);
        if (st->d) {
            if (st->can_delete_dst) st->d->u.file.delete_on_close = true;
            if (st->h2 != INVALID_HANDLE_VALUE) tt_handle_close_if(st->h2, st->d);
            tt_object_release(st->d);
        }
        if (st->s) {
            if (st->h1 != INVALID_HANDLE_VALUE) tt_handle_close_if(st->h1, st->s);
            tt_object_release(st->s);
        }
        delete st;
    }
    static void retire_at_end(void *p);
};
static copy_state *g_retired_copies = nullptr;
static void copy_state_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_copy_state_drain_hook, copy_state_drain_retired)
void copy_state::retire_at_end(void *p)
{
    auto *st = static_cast<copy_state *>(p);
    if (!st) return;
    copy_state *head = __atomic_load_n(&g_retired_copies, __ATOMIC_RELAXED);
    do { st->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_copies, &head, st, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_copy_state_drain_hook);
}
static void copy_state_repush_list(void *p)
{
    auto *list = static_cast<copy_state *>(p);
    if (!list) return;
    copy_state *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    copy_state *head = __atomic_load_n(&g_retired_copies, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_copies, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_copy_state_drain_hook);
}
static void copy_state_drain_retired(void)
{
    if (!__atomic_load_n(&g_retired_copies, __ATOMIC_ACQUIRE)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_copy_state_drain_hook);
        return;
    }
    tt::UnwindUndo repush_u(nullptr, copy_state_repush_list, /*at_end=*/true);
    copy_state *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_copies, (copy_state *)nullptr, __ATOMIC_ACQ_REL);
        repush_u.held(list);
    }
    while (list) {
        copy_state *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush_u.held(list);
        }
        copy_state::cleanup(cur);
    }
    repush_u.end();
}
static WINAPI BOOL copy_file(const char *a, const char *b, DWORD flags, copy_calls call)
{
    tt::Malloc<char> own_a(call.own_a), own_b(call.own_b);
    if (!a || !b) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    if ((call.ex && !tt_code_callable((const void *)call.ex)) || (call.two && !tt_code_callable((const void *)call.two))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (call.cancel) {
        uint32_t cv = 0;
        if (!tt_peek_u32(call.cancel, &cv)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    HANDLE h1 = create_file(a, GENERIC_READ, 7, OPEN_EXISTING, 0);
    if (h1 == INVALID_HANDLE_VALUE) return FALSE;
    tt::Ref s = tt::handle(h1);
    struct stat ss; tt_btime sb;
    if (!s || s->type != TT_OBJ_FILE || s->u.file.fd < 0 || tt_stat_birth(s->u.file.fd, "", AT_EMPTY_PATH, &ss, &sb) || S_ISDIR(ss.st_mode)) { if (s) tt_handle_close_if(h1, s.get()); tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    char *ubp = nullptr;
    bool to_stream = false;
    if (DWORD eb = tt_ads_resolve_unix(b, &ubp, nullptr, &to_stream)) { tt_handle_close_if(h1, s.get()); tt_set_last_error(eb); return FALSE; }
    tt::Malloc<char> ub(ubp);
    struct stat ds;
    const bool there = ubp && !stat(ubp, &ds);
    if (there && ds.st_dev == ss.st_dev && ds.st_ino == ss.st_ino) { tt_handle_close_if(h1, s.get()); tt_set_last_error((flags & 1) ? 80 /* ERROR_FILE_EXISTS */ : 32 /* ERROR_SHARING_VIOLATION */); return FALSE; }
    if (call.sync && there && !S_ISREG(ds.st_mode)) { tt_handle_close_if(h1, s.get()); tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }   /* a device keeps nothing: the source would be lost */
    tt_dos_attrib from{ FILE_ATTRIBUTE_ARCHIVE }, old{ FILE_ATTRIBUTE_ARCHIVE };
    const bool stored = tt_dos_attrib_get(s->u.file.fd, &from);
    if (there) tt_dos_attrib_get(ubp, &old);
    /* the source has to have the target's HIDDEN and SYSTEM (run26 p57_sweep410 q1440.over.*; bug: hidden settings were overwritten); a move does not mind */
    if (there && S_ISREG(ds.st_mode) && !(flags & 1) && !call.over && !call.sync && (old.attrs & 6 & ~from.attrs)) { tt_handle_close_if(h1, s.get()); tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    const bool old_streams = there && !to_stream && has_streams(ubp, true);
    /* the source is a stream of the target (or nobody can say): it goes neither with the target's old streams nor with a target that failed (bug, DATA LOSS) */
    bool own = false;
    if (old_streams && each_stream(ubp, [&](const std::string &path, const char *) { struct stat st; return own = !lstat(path.c_str(), &st) && st.st_dev == ss.st_dev && st.st_ino == ss.st_ino; })) own = true;
    bool can_delete_dst = !own;
    /* copying an ADS onto its own base file must not trigger CREATE_ALWAYS's ADS purge (DATA LOSS) */
    const DWORD dst_disp = (flags & 1 /* COPY_FILE_FAIL_IF_EXISTS */) ? CREATE_NEW : (own ? OPEN_EXISTING : CREATE_ALWAYS);
    HANDLE h2 = create_file(b, GENERIC_WRITE | 0x10000u /* DELETE */, 3, dst_disp, 0);
    if (h2 == INVALID_HANDLE_VALUE && tt_get_last_error() == 32 /* ERROR_SHARING_VIOLATION */) {
        can_delete_dst = false;
        h2 = create_file(b, GENERIC_WRITE, 3, dst_disp, 0);
    }
    if (h2 == INVALID_HANDLE_VALUE) { DWORD e = tt_get_last_error(); tt_handle_close_if(h1, s.get()); tt_set_last_error(e); return FALSE; }
    tt::Ref d = tt::handle(h2);
    if (!d || d->type != TT_OBJ_FILE || d->u.file.fd < 0) {
        if (d) tt_handle_close_if(h2, d.get());
        tt_handle_close_if(h1, s.get());
        tt_set_last_error(d ? ERROR_ACCESS_DENIED : ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (own) {
        struct stat os0{};
        if (!fstat(d->u.file.fd, &os0) && S_ISREG(os0.st_mode) && os0.st_size) {
            extern bool tt_vm_file_is_mapped(dev_t dev, ino_t ino);
            extern DWORD tt_share_cut(int fd, const struct stat &st, off_t size);
            DWORD te = tt_vm_file_is_mapped(os0.st_dev, os0.st_ino) ? 1224u /* ERROR_USER_MAPPED_FILE */ : tt_share_cut(d->u.file.fd, os0, 0);
            if (te) {
                tt_handle_close_if(h2, d.get());
                tt_handle_close_if(h1, s.get());
                tt_set_last_error(te);
                return FALSE;
            }
        }
    }
    DWORD err = 0;
    /* the main stream, then the others, before a progress routine can close the handle. A stream has none of its own, nor has a device */
    free(own_a.release()); free(own_b.release());   /* paths no longer needed before any guest callback */
    const int out = d->u.file.fd;
    struct stat os;
    std::vector<copy_part> parts(1);
    uint64_t total = parts[0].size = (uint64_t)ss.st_size, done = 0;
    if (const char *us = s->u.file.path; us && !to_stream && !fstat(out, &os) && S_ISREG(os.st_mode) && has_streams(us, !call.sync)) {
        int unread = 0;
        const int e = each_stream(us, [&](const std::string &path, const char *stream) {
            struct stat st;
            if (lstat(path.c_str(), &st)) { unread = errno; return false; }
            if (!S_ISREG(st.st_mode) || !tt_ads_sidecar_ours(path.c_str())) return false;
            parts.push_back({ path, std::string(":") + stream, (uint64_t)st.st_size });
            total += (uint64_t)st.st_size;
            return false;
        });
        if (call.sync && (e || unread)) err = tt_errno_to_win(e ? e : unread);
    }
    if (old_streams && !own) tt_streams_unlink(ubp);   /* a file that is written anew loses them */
    copy_state *st = new (std::nothrow) copy_state();
    if (!st) {
        if (can_delete_dst) d->u.file.delete_on_close = true;
        tt_handle_close_if(h2, d.get());
        tt_handle_close_if(h1, s.get());
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    tt::UnwindUndo drain_u((void *)1, [](void *) { copy_state_drain_retired(); }, /*at_end=*/false);
    tt::UnwindUndo copy_undo(nullptr, copy_state::retire_at_end, /*at_end=*/true);
    const size_t room = (size_t)std::min<uint64_t>(std::max<uint64_t>(total + 1, 4096), 1 << 20);   /* (one more byte: a small file ends with its first read) */
    {
        tt::NoStop ns;
        st->h1 = h1; st->s = s.release();
        st->h2 = h2; st->d = d.release();
        st->ubp = ub.release();
        st->can_delete_dst = can_delete_dst;
        st->parts = std::move(parts);
        st->buf = (char *)malloc(room);
        copy_undo.held(st);
    }
    if (!st->buf && !err) err = ERROR_NOT_ENOUGH_MEMORY;
    size_t k = 0;
    uint64_t part_done = 0, chunk = 0;
    auto answer = [&](int r) {
        if (r == 3 /* PROGRESS_QUIET */) call.ex = nullptr, call.two = nullptr;
        else if (r == 1 /* PROGRESS_CANCEL */ || r == 2 /* PROGRESS_STOP */) err = r == 1 ? 1235 : 1235 | COPY_KEEP;
        else if (r == 4 && call.two) err = 3050 /* ERROR_REQUEST_PAUSED */ | COPY_KEEP;
        return !err;
    };
    auto report = [&](int what, uint64_t n = 0) -> bool {
        if (!call.two && (what == C2_CHUNK_STARTED || what == C2_STREAM_FINISHED)) return true;
        if (call.cancel) {
            uint32_t cv = 0;
            if (!tt_peek_u32(call.cancel, &cv)) { err = ERROR_NOACCESS; return false; }
            if (cv) { err = 1235 /* ERROR_REQUEST_ABORTED */; return false; }
        }
        const uint64_t size = st->parts[k].size;
        if (call.ex && (what == C2_STREAM_STARTED || what == C2_CHUNK_FINISHED)) {
            if (!tt_code_callable((const void *)call.ex)) { err = ERROR_INVALID_PARAMETER; return false; }
            LARGE_INTEGER_ t, dn, sz, sd;
            t.QuadPart = (LONGLONG)total; dn.QuadPart = (LONGLONG)done; sz.QuadPart = (LONGLONG)size; sd.QuadPart = (LONGLONG)part_done;
            DWORD r;
            { tt::AppCall app; r = call.ex(t, dn, sz, sd, (DWORD)k + 1, what == C2_STREAM_STARTED ? 1 /* CALLBACK_STREAM_SWITCH */ : 0 /* CALLBACK_CHUNK_FINISHED */, h1, h2, call.data); }
            return answer((int)r);
        }
        if (!call.two) return true;
        if (!tt_code_callable((const void *)call.two)) { err = ERROR_INVALID_PARAMETER; return false; }
        copy2_message m = { (DWORD)what, 0, (DWORD)k + 1, 0, h1, h2, {} };
        uint64_t *v = m.v;
        if (what == C2_CHUNK_STARTED || what == C2_CHUNK_FINISHED) { *v++ = chunk; *v++ = n; }
        *v++ = size;
        if (what == C2_CHUNK_FINISHED || what == C2_STREAM_FINISHED) *v++ = part_done;
        *v++ = total;
        if (what == C2_CHUNK_FINISHED || what == C2_STREAM_FINISHED) *v++ = done;
        int r;
        { tt::AppCall app; r = call.two(&m, call.data); }
        return answer(r);
    };
    lseek(st->s->u.file.fd, 0, SEEK_SET);
    for (; !err && k < st->parts.size(); k++) {
        int in = st->s->u.file.fd, w = out;
        if (k) {
            if (k == 1 && tt_set_mark(out, TT_STREAMS_XATTR)) { err = tt_errno_to_win(errno); break; }
            if ((in = tt_open_regular_ro(st->parts[k].from.c_str(), nullptr, /*nofollow=*/true)) < 0) { if (errno == ENOENT && !call.sync) continue; err = tt_errno_to_win(errno); break; }
            if ((w = new_stream((st->ubp + st->parts[k].stream).c_str(), call.sync, &err)) < 0) { close(in); continue; }
            st->ads_in = in; st->ads_w = w;
        }
        part_done = 0; chunk = 0;
        if (report(C2_STREAM_STARTED)) for (;;) {
            ssize_t n;
            do n = read(in, st->buf, room); while (n < 0 && errno == EINTR);
            if (n < 0) { err = tt_errno_to_win(errno); break; }
            if (!n || !report(C2_CHUNK_STARTED, (uint64_t)n)) break;
            for (ssize_t off = 0; off < n; ) {
                ssize_t o = write(w, st->buf + off, (size_t)(n - off));
                if (o < 0 && errno == EINTR) continue;
                if (o <= 0) { err = o < 0 ? tt_errno_to_win(errno) : 112 /* ERROR_DISK_FULL */; break; }
                off += o;
            }
            if (err) break;
            done += (uint64_t)n; part_done += (uint64_t)n;
            if (!report(C2_CHUNK_FINISHED, (uint64_t)n)) break;
            chunk++;
        }
        bool told = !err && !report(C2_STREAM_FINISHED);
        if (k) {
            if (int e = call.sync && !err ? tt_fd_sync(w, false) : 0) err = tt_errno_to_win(e);
            int cw = 0, cerr = 0;
            { tt::NoStop ns; st->ads_w = -1; cw = close(w); cerr = errno; }
            if (cw && !err) err = tt_errno_to_win(cerr);
            { tt::NoStop ns; st->ads_in = -1; close(in); }
        }
        /* (sweep117: a routine that cancels hears once more, but not when it was told the end of the stream) */
        if (err && !told && call.two && tt_code_callable((const void *)call.two)) {
            copy2_error m = { C2_ERROR, 0, 4 /* COPYFILE2_PHASE_WRITE_DESTINATION */, (DWORD)k + 1, (LONG)(0x80070000u | (err & 0xFFFF)), 0, { chunk, st->parts[k].size, part_done, total, done } };
            tt::AppCall app;
            call.two(&m, call.data);
        }
    }
    if (int e = err ? 0 : tt_fd_close_error(out)) err = tt_errno_to_win(e);   /* (bug, DATA LOSS: a cut copy was a success) */
    bool keep = !err || (err & COPY_KEEP);
    err &= ~COPY_KEEP;
    if (keep) {   /* the source's last-write time and attributes */
        const tt_ftime ts[2] = { tt_atime(ss, sb), tt_mtime(ss, sb) };
        tt_set_ftimes(out, nullptr, ts);
        /* A copy is a new file, one onto a file keeps that one's creation time and, if it is no move, some attributes (q1440.over.*); a moved file keeps its own time */
        const bool ro = !(ss.st_mode & S_IWUSR) || (from.attrs & FILE_ATTRIBUTE_READONLY);
        tt_dos_attrib d{ from.attrs & ~(DWORD)FILE_ATTRIBUTE_READONLY, call.sync ? created_of(from, sb) : old.created };
        /* (recorded for sources with READONLY, HIDDEN and ARCHIVE; with others the target gets the source's as they are, until Windows is asked: FAT-1) */
        if (there && !call.sync && !(from.attrs & ~0x23u)) d.attrs |= FILE_ATTRIBUTE_ARCHIVE | (old.attrs & 0x2100 /* NOT_CONTENT_INDEXED | TEMPORARY */);
        if (stored || d.created || d.attrs != FILE_ATTRIBUTE_ARCHIVE) {
            tt_dos_attrib_set(out, d);
            extern void tt_dir_mark_dosattrib_fd(int fd);
            tt_dir_mark_dosattrib_fd(out);
        }
        else if (there) fremovexattr(out, TT_DOSATTRIB);
        if (ro) { fchmod(out, ss.st_mode & 0555 & 07777); tt_readonly_attr(out, true); }
        if (int e = call.sync ? tt_fd_sync(out, false) : 0) { err = tt_errno_to_win(e); keep = false; }
    }
    if (!keep && can_delete_dst) st->d->u.file.delete_on_close = true;
    st->can_delete_dst = false;
    if (!err) tt_shortcuts_changed_unix(st->ubp);
    tt_handle_close_if(st->h2, st->d);
    tt_handle_close_if(st->h1, st->s);
    bool sync_clean = false;
    {
        tt::NoStop ns;
        st->h2 = INVALID_HANDLE_VALUE;
        st->h1 = INVALID_HANDLE_VALUE;
        copy_undo.end();
        drain_u.end();
        if (tt_nosuspend > 1 || tt_unwind_ending || !tt_thread_has_teb()) sync_clean = true;
        else copy_state::retire_at_end(st);
    }
    if (sync_clean) copy_state::cleanup(st);
    else copy_state_drain_retired();
    if (err) { tt_set_last_error(err); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
static BOOL u8_CopyFile(LPCSTR a, LPCSTR b, BOOL fail, bool sync) { return copy_file(a, b, fail ? 1 : 0, { nullptr, nullptr, nullptr, nullptr, false, sync }); }
WINAPI BOOL tt_copy_file_over(const WCHAR *a, const WCHAR *b, BOOL fail)
{
    tt::U8 x(a), y(b);
    if ((a && !x.c_str()) || (b && !y.c_str())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return copy_file(x, y, fail ? 1 : 0, { nullptr, nullptr, nullptr, nullptr, true, false });
}
static WINAPI BOOL tt_CopyFileW(LPCWSTR a, LPCWSTR b, BOOL f)
{
    tt::U8 x(a), y(b);
    if ((a && !x.c_str()) || (b && !y.c_str())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return copy_file(x, y, f ? 1 : 0, {});
}
static WINAPI BOOL tt_CopyFileExW(LPCWSTR a, LPCWSTR b, copy_progress_t p, void *d, BOOL *c, DWORD f)
{
    if (f & ~0x32C4780Fu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char *x = a ? tt_w2u(a, -1) : nullptr, *y = b ? tt_w2u(b, -1) : nullptr;
    if ((a && !x) || (b && !y)) { free(x); free(y); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return copy_file(x, y, f, { p, nullptr, d, c, false, false, x, y });
}
static WINAPI BOOL tt_CopyFileExA(LPCSTR a, LPCSTR b, copy_progress_t p, void *d, BOOL *c, DWORD f)
{
    if (f & ~0x32C4780Fu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    unsigned cp = tt_file_cp();
    char *x = nullptr, *y = nullptr;
    const char *pa = !a ? nullptr : tt_au_same(a, cp) ? a : (x = tt_a2u(a, -1, cp));
    const char *pb = !b ? nullptr : tt_au_same(b, cp) ? b : (y = tt_a2u(b, -1, cp));
    if ((a && !pa) || (b && !pb)) { free(x); free(y); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return copy_file(pa, pb, f, { p, nullptr, d, c, false, false, x, y });
}
/* CopyFile2: CopyFileEx with an HRESULT and callbacks of its own */
typedef struct { DWORD dwSize, dwCopyFlags; BOOL *pfCancel; copy2_progress_t pProgressRoutine; void *pvCallbackContext; } COPYFILE2_EXTENDED_PARAMETERS_;
static WINAPI LONG tt_CopyFile2(LPCWSTR a, LPCWSTR b, COPYFILE2_EXTENDED_PARAMETERS_ *ep)
{
    COPYFILE2_EXTENDED_PARAMETERS_ ep_s{};
    if (ep && !tt_peek_copy(&ep_s, ep, sizeof ep_s)) return (LONG)(0x80070000u | ERROR_NOACCESS);
    char *x = a ? tt_w2u(a, -1) : nullptr, *y = b ? tt_w2u(b, -1) : nullptr;
    if ((a && !x) || (b && !y)) { free(x); free(y); return (LONG)(0x80070000u | ERROR_NOT_ENOUGH_MEMORY); }
    if (copy_file(x, y, ep ? ep_s.dwCopyFlags : 0, ep ? copy_calls{ nullptr, ep_s.pProgressRoutine, ep_s.pvCallbackContext, ep_s.pfCancel, false, false, x, y } : copy_calls{ nullptr, nullptr, nullptr, nullptr, false, false, x, y })) return 0;
    return (LONG)(0x80070000u | (tt_get_last_error() & 0xFFFF));   /* HRESULT_FROM_WIN32 */
}

/* ------------------------------------------------------------------ directories */

bool tt_peb_cwd_snapshot(WCHAR *sbuf, size_t scap, WCHAR **out_buf, size_t *out_len);   /* process_env.cpp */
static bool peb_cwd_w(std::u16string &out)
{
    WCHAR sbuf[512], *b = nullptr;
    size_t len = 0;
    if (!tt_peb_cwd_snapshot(sbuf, 512, &b, &len)) return false;
    out.assign((const char16_t *)b, len);
    if (b != sbuf) free(b);
    while (!out.empty() && out.back() == 0) out.pop_back();
    if (out.empty()) return false;
    if (out.size() > 3 && out.back() == u'\\') out.pop_back();
    return true;
}

static WINAPI DWORD tt_GetCurrentDirectoryW(DWORD n, LPWSTR buf)
{
    std::u16string ws;
    if (peb_cwd_w(ws)) {
        DWORD l = (DWORD)ws.size();
        if (l >= n) return l + 1;
        if (!buf || !tt_mem_writable(buf, (size_t)(l + 1) * 2) || !tt_poke_copy(buf, ws.c_str(), (size_t)(l + 1) * 2)) {
            tt_set_last_error(buf ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
            return 0;
        }
        return l;
    }
    char *tmp = tt_cwd_get();
    if (!tmp) return 0;
    WCHAR *w = tt_u2w(tmp, -1);
    free(tmp);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    DWORD l = (DWORD)tt_wcslen(w);
    if (l >= n) { free(w); return l + 1; }
    bool ok = buf && tt_mem_writable(buf, (size_t)(l + 1) * 2) && tt_poke_copy(buf, w, (size_t)(l + 1) * 2);
    free(w);
    if (!ok) { tt_set_last_error(buf ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER); return 0; }
    return l;
}
DWORD tt_cwd_w(DWORD n, WCHAR *buf) { return tt_GetCurrentDirectoryW(n, buf); }   /* (rtl_path.cpp) */
DWORD tt_rtl_full_path(const WCHAR *name, ULONG size, WCHAR *buf, WCHAR **file_part, ULONG *type_out);   /* rtl_path.cpp */
static std::string full_path_str(const char *in);
/* the process keeps the Windows string, as given ("c:\\" stays lowercase, Win11), and a 32-bit one does not report
 * C:\windows\system32 as the SysWOW64 that redirection made of it (relative names resolve through the string with
 * the redirection state of the moment: tt_win_to_unix) */
static pthread_mutex_t set_cwd_lock = PTHREAD_MUTEX_INITIALIZER;   /* the host's directory and the string for it change together; only who changes them waits here */
static BOOL u8_SetCurrentDirectory(LPCSTR p)
{
    tt::KeepErrno ke;
    if (!p || !*p) { tt_set_last_error(p ? ERROR_INVALID_NAME : ERROR_INVALID_PARAMETER); return FALSE; }
    char root[4] = {};
    if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && p[2] == '\0') {
        int drv = (p[0] >= 'a' ? p[0] - 'a' : p[0] - 'A');
        if (!drive_present(drv)) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
        std::u16string ws;
        char cur_drv = 0;
        if (peb_cwd_w(ws)) {
            if (ws.size() >= 2 && ws[0] < 0x80 && ws[1] == u':') cur_drv = (char)ws[0];
        } else if (char *cw = tt_cwd_get()) {
            if (cw[0] && cw[1] == ':') cur_drv = cw[0];
            free(cw);
        }
        if (cur_drv && ((cur_drv >= 'a' ? cur_drv - 'a' : cur_drv - 'A') == drv))
            return TRUE;
        char ev[4] = { '=', (char)('A' + drv), ':', 0 };
        if (char *ed = tt_env_get(ev)) {
            bool bare_drive = ((ed[0] >= 'A' && ed[0] <= 'Z') || (ed[0] >= 'a' && ed[0] <= 'z')) && ed[1] == ':' && !ed[2];
            BOOL ok = (*ed && !bare_drive) ? u8_SetCurrentDirectory(ed) : FALSE;
            free(ed);
            if (ok) return TRUE;
        }
        root[0] = (char)('A' + drv); root[1] = ':'; root[2] = '\\'; root[3] = 0;
        p = root;
    }
    bool verbatim = (!strncmp(p, "\\\\?\\", 4) || !strncmp(p, "\\??\\", 4));
    std::string full = verbatim ? std::string(p) : full_path_str(p);
    char *u = nullptr;
    if (verbatim) {
        if (DWORD err = tt_ads_resolve_unix(p, &u, nullptr, nullptr)) { tt_set_last_error(err); return FALSE; }
    } else {
        u = tt_win_to_unix(full.empty() ? p : full.c_str());
    }
    const int fd = u ? tt_open_eintr(u, O_PATH | O_DIRECTORY | O_CLOEXEC) : -1;   /* a slow network folder is waited for here, without the lock */
    int err = errno;
    BOOL r = FALSE;
    if (fd >= 0 || (u && (err == EMFILE || err == ENFILE))) {
        /* Bug: two threads left GetCurrentDirectory with the folder of one and relative names with that of the other; one that was
         * suspended or ended in between did, too. Precompute cw/host off-lock, then keep NoSuspend across fchdir + tt_cwd_set + publish. */
        std::string cw = full;
        if ((!strncmp(cw.c_str(), "\\\\?\\", 4) || !strncmp(cw.c_str(), "\\\\.\\", 4)) &&
            cw.size() >= 6 && isalpha((unsigned char)cw[4]) && cw[5] == ':')
            cw.erase(0, 4);
        bool has_drive_cw = (cw.size() >= 2 && cw[1] == ':');
        if (has_drive_cw) while (cw.size() > 3 && cw.back() == '\\') cw.pop_back();
        std::string host_pre;
        bool have_host = false;
        if (fd >= 0 && has_drive_cw) {
            char fd_link[64];
            snprintf(fd_link, sizeof fd_link, "/proc/self/fd/%d", fd);
            if (tt_readlink_str(fd_link, host_pre) && !host_pre.empty() && host_pre[0] == '/' &&
                (host_pre.size() < 10 || host_pre.compare(host_pre.size() - 10, 10, " (deleted)") != 0))
                have_host = true;
        }
        tt::NoSuspend whole;
        {
            tt::SysvScopedLock l(set_cwd_lock);
            r = (fd >= 0 ? fchdir(fd) : chdir(u)) == 0;
            err = errno;
            if (r && has_drive_cw) {
                if (have_host) {
                    tt_cwd_set(cw.c_str(), host_pre.c_str());   /* also the same directory in another case (Win11 26100) */
                } else {
                    char host_sbo[4096];
                    if (getcwd(host_sbo, sizeof host_sbo))
                        tt_cwd_set(cw.c_str(), host_sbo);
                }
            }
        }
        if (r) tt_cwd_publish();
    }
    if (!r) tt_set_last_error(!u ? name_error(p, ERROR_PATH_NOT_FOUND) : err == ENOTDIR ? 267 /* ERROR_DIRECTORY */ : (err == ENOENT || err == ENAMETOOLONG) ? name_error(p, tt_path_error(u, err)) : tt_errno_to_win(err));
    if (fd >= 0) close(fd);
    free(u);
    return r;
}
static WINAPI BOOL tt_SetCurrentDirectoryW(LPCWSTR p)
{
    char *a = tt_w2u(p, -1);
    if (p && !a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL r = u8_SetCurrentDirectory(a);
    free(a);
    return r;
}

static DWORD copy_out_u8(const char *s, LPSTR buf, DWORD n) { DWORD l = (DWORD)strlen(s); if (l >= n || !buf) return l + 1;   /* no buffer: the size, whatever n says */ memcpy(buf, s, l + 1); return l; }
/* a UTF-8 path from Titania's internals in a file function's ANSI (or OEM) buffer: its length, or the
 * size needed with the NUL */
static WINAPI __attribute__((noinline)) DWORD copy_out_a(const char *s, LPSTR buf, DWORD n)
{
    tt::UA a(s, tt_file_cp());
    if (!a.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    return copy_out_u8(a, buf, n);
}
static WINAPI __attribute__((noinline)) DWORD copy_out_w(const char *s, LPWSTR buf, DWORD n)
{
    WCHAR *w = tt_u2w(s, -1);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    DWORD l = (DWORD)tt_wcslen(w); if (l >= n) { free(w); return l + 1; } memcpy(buf, w, (l + 1) * 2); free(w); return l;
}

/* GetTempPath: the first of TMP, TEMP, USERPROFILE that is set, else the Windows directory; as a full path
 * ("C:" is the current directory of C:) with one trailing backslash. A variable set to "" is taken too: the
 * result is "\\" alone (Windows 11; libuv tmpdir; bug: the next variable was used) */
static std::string u8_GetTempPath(DWORD *need_w = nullptr)
{
    char *t = nullptr;
    for (const char *v : { "TMP", "TEMP", "USERPROFILE" })
        if ((t = tt_env_get(v))) break;
    std::string p;
    if (!t || *t) p = full_path_str(t ? t : "C:\\windows");
    if (need_w) {
        /* the W size Windows asks for when the buffer is too small: the variable as written plus a backslash and the
         * terminator, even when the full path is shorter ("C:\\a\\..\\b" asks for 11, not 6) */
        WCHAR *w = t ? tt_u2w(t, -1) : nullptr;
        size_t rl = w ? tt_wcslen(w) : 0;
        *need_w = t ? (DWORD)(rl + (rl && w[rl - 1] == '\\' ? 0 : 1) + 1) : 0;
        free(w);
    }
    free(t);
    if (p.empty() || p.back() != '\\') p.push_back('\\');
    return p;
}
/* The W function clears what it does not use (Windows): all n characters when the path does not fit, else from
 * the path's end up to n, at most 32767 characters. The A function leaves the rest alone. */
static WINAPI DWORD tt_GetTempPathW(DWORD n, LPWSTR buf)
{
    DWORD need = 0; std::string p = u8_GetTempPath(&need);
    DWORD r = copy_out_w(p.c_str(), buf, n), cap = n < 32767 ? n : 32767;
    if (buf && n) {
        if (r == n + 1) {
            /* Win11: when cap == L (1 WCHAR short of trailing '\' + NUL), writes L-1 chars + NUL */
            WCHAR *w = tt_u2w(p.c_str(), -1);
            if (w) { memcpy(buf, w, (size_t)(n - 1) * sizeof(WCHAR)); buf[n - 1] = 0; free(w); }
        } else {
            DWORD from = r < n ? r : 0;
            if (from < cap) memset(buf + from, 0, (size_t)(cap - from) * 2);
        }
    }
    if (r > n && need > r) return need;
    return p == "\\" ? 2 : r;   /* a variable set to "": "\\" and 2, also when it fits (Win11) */
}
static WINAPI DWORD tt_GetTempPath2W(DWORD n, LPWSTR buf) { return tt_GetTempPathW(n, buf); }
/* GetTempFileName (B2): the name is built in a MAX_PATH buffer: a directory longer than MAX_PATH - 14
 * fails with ERROR_BUFFER_OVERFLOW (Windows; it used to overflow a stack buffer). With unique == 0 the
 * numbers are tried until CREATE_NEW makes a file (bug: one try, the number was returned even when the
 * file existed); 0 and the error on every failure. A missing directory: ERROR_DIRECTORY (Wine's path.c) */
static unsigned tmpname_counter;
static UINT u16_GetTempFileName(LPCWSTR dir, LPCWSTR pre, UINT unique, WCHAR *out, bool *created)
{
    *created = false;
    if (!dir) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    size_t dl = tt_wcslen(dir);
    bool sep = dl && dir[dl - 1] == '\\';
    if (dl > MAX_PATH - 14) { tt_set_last_error(111 /* ERROR_BUFFER_OVERFLOW */); return 0; }   /* (the name then always fits) */
    {
        char *d = tt_w2u(dir, -1);
        DWORD a = d ? u8_GetFileAttributes(d) : INVALID_FILE_ATTRIBUTES;
        free(d);
        if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) { tt_set_last_error(267 /* ERROR_DIRECTORY */); return 0; }
    }
    WCHAR name[MAX_PATH], *p = name + dl;
    memcpy(name, dir, dl * sizeof(WCHAR));
    if (!sep) *p++ = '\\';
    for (int i = 0; pre && i < 3 && pre[i]; i++) *p++ = pre[i];
    size_t end = 0;   /* the name's length after put */
    auto put = [&](unsigned u) {   /* hex without leading zeros (Win11 26100: unique 1 is "t641.tmp") */
        static const char hex[] = "0123456789ABCDEF";
        int d = u > 0xFFF ? 4 : u > 0xFF ? 3 : u > 0xF ? 2 : 1;
        for (int i = 0; i < d; i++) p[i] = hex[(u >> (4 * (d - 1 - i))) & 15];
        p[d] = '.'; p[d + 1] = 't'; p[d + 2] = 'm'; p[d + 3] = 'p'; p[d + 4] = 0;
        end = (size_t)(p - name) + d + 4;
    };
    unique &= 0xFFFF;
    if (unique) { put(unique); memcpy(out, name, (end + 1) * sizeof(WCHAR)); return unique; }
    /* 1..0xFFFF without a gap or a double: consecutive calls start at consecutive numbers (bug: "& 0xFFFF", then 0 -> 1,
     * so the call that wrapped to 0 started at the number a call before it had) */
    unsigned start = ((((unsigned)getpid() << 8) + __atomic_add_fetch(&tmpname_counter, 1, __ATOMIC_RELAXED)) % 0xFFFF) + 1;
    unsigned u = start;
    for (;;) {
        put(u);
        char *n = tt_w2u(name, -1);
        HANDLE h = n ? create_file(n, GENERIC_WRITE, 0, CREATE_NEW, 0) : INVALID_HANDLE_VALUE;
        free(n);
        if (h != INVALID_HANDLE_VALUE) { if (tt::Ref ho = tt::handle(h, TT_OBJ_FILE)) tt_handle_close_if(h, ho.get()); break; }
        DWORD e = n ? tt_get_last_error() : ERROR_NOT_ENOUGH_MEMORY;
        if (e != ERROR_FILE_EXISTS && e != ERROR_ALREADY_EXISTS && e != 32 /* ERROR_SHARING_VIOLATION */) { tt_set_last_error(e); return 0; }
        if (++u > 0xFFFF) u = 1;
        if (u == start) { tt_set_last_error(ERROR_FILE_EXISTS); return 0; }   /* all 65535 taken */
    }
    *created = true;
    memcpy(out, name, (end + 1) * sizeof(WCHAR));
    return u;
}
static WINAPI UINT tt_GetTempFileNameW(LPCWSTR dir, LPCWSTR pre, UINT unique, LPWSTR out)
{
    if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bool created;
    return u16_GetTempFileName(dir, pre, unique, out, &created);
}
static WINAPI UINT tt_GetWindowsDirectoryA(LPSTR b, UINT n) { return copy_out_a("C:\\windows", b, n); }
static WINAPI UINT tt_GetWindowsDirectoryW(LPWSTR b, UINT n) { return copy_out_w("C:\\windows", b, n); }
static WINAPI UINT tt_GetSystemDirectoryA(LPSTR b, UINT n) { return copy_out_a("C:\\windows\\system32", b, n); }
static WINAPI UINT tt_GetSystemDirectoryW(LPWSTR b, UINT n) { return copy_out_w("C:\\windows\\system32", b, n); }
static WINAPI UINT tt_GetSystemWindowsDirectoryA(LPSTR b, UINT n) { return copy_out_a("C:\\windows", b, b ? n : 0); }
static WINAPI UINT tt_GetSystemWindowsDirectoryW(LPWSTR b, UINT n) { return copy_out_w("C:\\windows", b, b ? n : 0); }
/* 64-bit Windows has a SysWOW64 directory for 32-bit system files (both kinds of process see it). */
static WINAPI UINT tt_GetSystemWow64DirectoryW(LPWSTR b, UINT n)
{
    static const char16_t dir[] = u"C:\\windows\\SysWOW64";
    UINT len = (UINT)(sizeof dir / 2 - 1);
    if (!b || n <= len) return len + 1;
    memcpy(b, dir, sizeof dir);
    return len;
}
static WINAPI UINT tt_GetSystemWow64DirectoryA(LPSTR b, UINT n)
{
    static const char dir[] = "C:\\windows\\SysWOW64";
    UINT len = (UINT)(sizeof dir - 1);
    if (!b || n <= len) return len + 1;
    memcpy(b, dir, sizeof dir);
    return len;
}
/* WOW64 file-system redirection (tt_win_to_unix): a 32-bit process sees SysWOW64 as system32 unless
 * the thread turned that off. The "old value" is the previous state (1 = redirection was off). A
 * 64-bit process is not a WOW64 process: as on Windows (ntdll's STATUS_NOT_IMPLEMENTED), the three
 * calls fail with ERROR_INVALID_FUNCTION and leave the old value alone; programs take that as "not
 * WOW64". */
extern void tt_sync_wow64_fsredir_tls64(DWORD val);
static WINAPI BOOL tt_Wow64DisableWow64FsRedirection(void **old)
{
    if (TT_64) { tt_set_last_nt_error((NTSTATUS)0xC0000002 /* STATUS_NOT_IMPLEMENTED */); return FALSE; }
    NTSTATUS st = (NTSTATUS)0xC0000005 /* STATUS_ACCESS_VIOLATION */;
    if (!old || !tt_probe_write_val(old, (void *)(uintptr_t)tt_wow64_fsredir_off, &st)) { tt_set_last_nt_error(st); return FALSE; }
    tt_wow64_fsredir_off = true;
    tt_sync_wow64_fsredir_tls64(tt_wow64_fsredir_off);
    return TRUE;
}
static WINAPI BOOL tt_Wow64RevertWow64FsRedirection(void *old)
{
    if (TT_64) { tt_set_last_nt_error((NTSTATUS)0xC0000002 /* STATUS_NOT_IMPLEMENTED */); return FALSE; }
    tt_wow64_fsredir_off = (DWORD)(uintptr_t)old;
    tt_sync_wow64_fsredir_tls64(tt_wow64_fsredir_off);
    return TRUE;
}
static WINAPI BOOLEAN tt_Wow64EnableWow64FsRedirection(BOOLEAN on)
{
    if (TT_64) { tt_set_last_nt_error((NTSTATUS)0xC0000002 /* STATUS_NOT_IMPLEMENTED */); return FALSE; }
    tt_wow64_fsredir_off = !on;
    tt_sync_wow64_fsredir_tls64(tt_wow64_fsredir_off);
    return TRUE;
}

/* RtlGetFullPathName_U (rtl_path.cpp) on UTF-8; "" when there is none or it does not fit.
 * (Bug: an own normalisation: trailing dots and spaces were kept ("foo." stayed "foo."), device names
 * ("C:\\dir\\nul", "COM1") became paths, "\\\\.\\" paths were not normalised, ".." went above a UNC share,
 * "C:foo" ignored the "=C:" variable, results were cut at 1040 bytes.) */
WCHAR *tt_rtl_full_alloc(const WCHAR *name, size_t *file_off, size_t *raw);   /* rtl_path.cpp */
static WCHAR *full_path_w(const WCHAR *in, WCHAR **file_part)
{
    size_t fo;
    WCHAR *f = tt_rtl_full_alloc(in, &fo, nullptr);
    if (file_part) *file_part = f && fo != (size_t)-1 ? f + fo : NULL;
    return f;
}
static std::string full_path_str(const char *in)
{
    WCHAR *w = tt_u2w(in, -1);
    WCHAR *f = w ? full_path_w(w, NULL) : NULL;
    char *u = f ? tt_w2u(f, -1) : NULL;
    std::string r = u ? u : "";
    free(u); free(f); free(w);
    return r;
}
/* in the file functions' code page: a backslash may be a DBCS trail byte, so the file part is found
 * by character */
static WINAPI DWORD tt_GetFullPathNameA(LPCSTR in, DWORD n, LPSTR buf, LPSTR *file)
{
    if (!in) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return 0; }
    std::string in_snap;
    bool oom = false;
    if (!tt_peek_guest_astr(in, in_snap, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return 0;
    }
    if (in_snap.empty()) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return 0; }
    tt::AU u(in_snap.c_str(), tt_file_cp());
    if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    WCHAR *fpw = NULL, *w = tt_u2w(u, -1);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    WCHAR *f = full_path_w(w, &fpw);
    free(w);
    if (!f) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return 0; }
    /* the ANSI function goes through a MAX_PATH buffer on Windows (LongPathsEnabled is 0 by default, also for a
     * longPathAware program): a longer result fails (bug: ninja's IncludesNormalize got a path, not this error) */
    if (tt_wcslen(f) >= MAX_PATH) { free(f); tt_set_last_error(206 /* ERROR_FILENAME_EXCED_RANGE */); return 0; }
    bool has_file = fpw != NULL;
    tt::Malloc<char> full(tt_w2u(f, -1));
    free(f);
    if (!full) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    tt::UA a(full, tt_file_cp());
    const char *astr = a.c_str();
    if (!astr) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    DWORD l = (DWORD)strlen(astr);
    if (l >= n || !buf) return l + 1;
    if (file && !tt_mem_writable(file, sizeof(*file))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (!tt_poke_copy(buf, astr, (size_t)l + 1u)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (file) {
        const char *s = NULL;
        for (const char *p = astr; *p; p = tt_cp_next_char(tt_file_cp(), p)) if (*p == '\\') s = p;
        LPSTR fp = (has_file && s && s[1]) ? (buf + (size_t)(s - astr) + 1u) : NULL;   /* (none for a root, a device, "\\\\server\\share") */
        if (!tt_poke_copy(file, &fp, sizeof(fp))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    }
    return l;
}
/* RtlGetFullPathName_U in characters */
static WINAPI DWORD tt_GetFullPathNameW(LPCWSTR in, DWORD n, LPWSTR buf, LPWSTR *file)
{
    if (!in) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return 0; }
    std::u16string in_snap;
    bool oom = false;
    if (!tt_peek_guest_wstr(in, in_snap, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS); return 0; }
    if (in_snap.empty()) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return 0; }
    size_t fo = (size_t)-1, raw = 0;
    WCHAR *full = tt_rtl_full_alloc((const WCHAR *)in_snap.c_str(), &fo, &raw);
    if (!full) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return 0; }
    size_t flen = tt_wcslen(full), need = raw > flen ? raw : flen;
    if (need >= UINT32_MAX || flen > UINT32_MAX) { free(full); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (need >= n || !buf) {
        free(full);
        if (file) {
            LPWSTR zero = NULL;
            if (!tt_poke_copy(file, &zero, sizeof(zero))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        }
        if (n && buf && buf != in) {
            WCHAR z = 0;
            if (!tt_poke_copy(buf, &z, sizeof(z))) { tt_set_last_error(ERROR_NOACCESS); return 0; }   /* too small: an empty string, as Windows writes the buffer */
        }
        return (DWORD)(need + 1u);
    }
    if (file && !tt_mem_writable(file, sizeof(*file))) { free(full); tt_set_last_error(ERROR_NOACCESS); return 0; }
    bool poke_ok = tt_poke_copy(buf, full, (flen + 1u) * sizeof(WCHAR));
    if (tt_debug > 1 && poke_ok) { char *a = tt_w2u((const WCHAR *)in_snap.c_str(), -1), *b = tt_w2u(full, -1); TT_TRACE("GetFullPathNameW(%s, %u) -> %s\n", a, n, b); free(a); free(b); }
    free(full);
    if (!poke_ok) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (file) {
        LPWSTR fp = (fo != (size_t)-1) ? (buf + fo) : NULL;
        if (!tt_poke_copy(file, &fp, sizeof(fp))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    }
    return (DWORD)flen;
}
extern bool tt_dos_short_approx(const char *name, char out[16]);
extern bool tt_dir_short_name(const char *dir_path, const char *name, char out[16]);
extern bool tt_resolve_comp_in_dir(const char *dir_path, const char *comp, size_t cl, char out[NAME_MAX + 1]);
static bool is_8dot3_comp(const char *s, size_t n)
{
    if (!n || n > 12 || (n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.')) return false;
    size_t dot = n;
    for (size_t i = 0; i < n; i++) {
        if (s[i] == ' ') return false;
        if (s[i] == '.') {
            if (dot != n) return false;
            dot = i;
        }
    }
    size_t base = dot;
    size_t ext = (dot < n) ? (n - dot - 1) : 0;
    return base >= 1 && base <= 8 && ext <= 3;
}
static bool long_paths_enabled(void)
{
    uint8_t v = 0;
    if (__builtin_expect(tt_thread_has_teb(), 1)) {
        void *p = nullptr;
        if (tt_peek_ptr(tt_teb() + TEB_Peb, &p) && p && tt_peek_u8((uint8_t *)p + PEB_BitField, &v))
            return (v & 0x80u) != 0;
    }
    uint8_t *peb = tt_peb;
    return peb && tt_peek_u8(peb + PEB_BitField, &v) && (v & 0x80u) != 0;
}
static bool resolve_long_or_short_u8(const char *p, size_t wlen, bool want_short, std::string *resolved, bool allow_long)
{
    tt::KeepErrno ke;
    if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    if (!*p) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; }
    if (path_has_wildcards(p)) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return false; }
    bool has_ext_pfx = (p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/') &&
                       (p[2] == '?' || p[2] == '.') && (p[3] == '\\' || p[3] == '/');
    bool is_unc = (!has_ext_pfx && (p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/')) ||
                  (has_ext_pfx && (!strncasecmp(p + 4, "UNC\\", 4) || !strncasecmp(p + 4, "UNC/", 4)));
    if (!has_ext_pfx && wlen >= MAX_PATH && (!allow_long || !long_paths_enabled())) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; }
    const char *q = has_ext_pfx ? p + 4 : p;
    if (((q[0] >= 'A' && q[0] <= 'Z') || (q[0] >= 'a' && q[0] <= 'z')) && q[1] == ':') q += 2;
    for (const unsigned char *c = (const unsigned char *)q; *c; c++) {
        if (*c < 0x20 || *c == '<' || *c == '>' || *c == '"' || *c == '|' || *c == ':') {
            tt_set_last_error(123 /* ERROR_INVALID_NAME */);
            return false;
        }
    }
    char *u = tt_win_to_unix(p);
    struct stat st;
    if (!u || lstat(u, &st)) {
        if (is_unc) tt_set_last_error(53 /* ERROR_BAD_NETPATH */);
        else tt_set_last_error(u ? tt_path_error(u, errno) : ERROR_FILE_NOT_FOUND);
        free(u);
        return false;
    }
    free(u);
    if (!resolved) return true;

    /* Walk EVERY component after the prefix so intermediate + final components expand ~N / resolve case / shorten to 8.3. */
    auto is_sep = [](char c) { return c == '\\' || c == '/'; };
    size_t plen = strlen(p);
    size_t pos = 0;
    if (has_ext_pfx) {
        pos = 4;
        if (!strncasecmp(p + pos, "Volume{", 7) && pos + 44 <= plen && p[pos + 43] == '}') pos += 44;
        else if (pos + 2 <= plen && isalpha((unsigned char)p[pos]) && p[pos + 1] == ':') pos += 2;
        else if (!strncasecmp(p + pos, "GLOBALROOT", 10) && is_sep(p[pos + 10])) {
            /* a device ("GLOBALROOT\Device\HarddiskVolume1") has no short names: the first part that leads to a folder ends it */
            for (bool found = false; !found && pos < plen; ) {
                while (pos < plen && is_sep(p[pos])) pos++;
                while (pos < plen && !is_sep(p[pos])) pos++;
                char *root = tt_win_to_unix((std::string(p, pos) + "\\").c_str());
                found = root != nullptr;
                free(root);
            }
        }
    } else if (plen >= 2 && isalpha((unsigned char)p[0]) && p[1] == ':') {
        pos = 2;
    }
    while (pos < plen && is_sep(p[pos])) pos++;
    std::string prefix(p, pos);
    char *base_u = tt_win_to_unix(prefix.empty() ? "." : prefix.c_str());
    std::string cur_unix = base_u ? base_u : ".";
    free(base_u);
    while (cur_unix.size() > 1 && cur_unix.back() == '/') cur_unix.pop_back();

    bool on_c_drive = false;
    {
        const char *dp = has_ext_pfx ? p + 4 : p;
        if (isalpha((unsigned char)dp[0]) && dp[1] == ':') on_c_drive = (dp[0] == 'c' || dp[0] == 'C');
        else if (char *cw = tt_cwd_get()) { on_c_drive = (cw[0] == 'c' || cw[0] == 'C') && cw[1] == ':'; free(cw); }
    }
    std::string out = prefix;
    while (pos < plen) {
        size_t cs = pos;
        while (pos < plen && !is_sep(p[pos])) pos++;
        size_t cl = pos - cs;
        std::string comp(p + cs, cl);
        if (comp == "." || comp == "..") {
            out += comp;
            char *nu = tt_win_to_unix(std::string(p, pos).c_str());
            if (nu) {
                cur_unix = nu;
                free(nu);
                while (cur_unix.size() > 1 && cur_unix.back() == '/') cur_unix.pop_back();
            }
        } else {
            std::string on_disk = comp;
            bool as_written = false;
            std::string cand = (cur_unix == "/" ? "/" : cur_unix + "/") + comp;
            struct stat cst;
            if (lstat(cand.c_str(), &cst) != 0) {
                char matched[NAME_MAX + 1];
                if (tt_resolve_comp_in_dir(cur_unix.c_str(), comp.c_str(), cl, matched))
                    on_disk = matched;
                else if (want_short) {   /* there without the points and blanks at its end, which Win32 ignores: Windows 11 leaves "f.txt." as written */
                    size_t tl = comp.find_last_not_of(". ") + 1;
                    as_written = tl && tl < cl && tt_resolve_comp_in_dir(cur_unix.c_str(), comp.c_str(), tl, matched);
                    if (as_written) on_disk = matched;
                }
            }
            if (want_short) {
                char sh[16];
                if (tt_dir_short_name(cur_unix.c_str(), on_disk.c_str(), sh)) out += sh;
                else out += as_written ? comp : on_disk;
            } else {
                /* Windows GetLongPathName resolves on-disk case/expansion for 8.3 components on every segment,
                 * while preserving caller case for already-long non-8.3 components (kernel32:path:829, Don't Starve). */
                out += is_8dot3_comp(comp.c_str(), cl) ? on_disk : comp;
            }
            /* On 32-bit WOW64, C:\windows\system32 keeps "system32" in the path while children live in SysWOW64. */
            if (!TT_64 && !tt_wow64_fsredir_off && on_c_drive && strcasecmp(on_disk.c_str(), "system32") == 0 &&
                cur_unix.size() >= 8 && strcasecmp(cur_unix.c_str() + cur_unix.size() - 8, "/windows") == 0) {
                char *redir = tt_win_to_unix(std::string(p, pos).c_str());
                if (redir) {
                    cur_unix = redir;
                    free(redir);
                    while (cur_unix.size() > 1 && cur_unix.back() == '/') cur_unix.pop_back();
                } else {
                    cur_unix = (cur_unix == "/" ? "/" : cur_unix + "/") + on_disk;
                }
            } else {
                cur_unix = (cur_unix == "/" ? "/" : cur_unix + "/") + on_disk;
            }
        }
        while (pos < plen && is_sep(p[pos])) out.push_back(p[pos++]);
    }
    *resolved = std::move(out);
    return true;
}
static WINAPI DWORD tt_GetLongPathNameW(LPCWSTR s, LPWSTR d, DWORD n)
{
    std::u16string snap;
    bool oom = false;
    if (!s || !tt_peek_guest_wstr(s, snap, false, &oom)) {
        tt_set_last_error(!s ? ERROR_INVALID_PARAMETER : (oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS));
        return 0;
    }
    if (snap.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    size_t l = snap.size();
    char *u8 = tt_w2u((const WCHAR *)snap.c_str(), (int)l);
    std::string res;
    bool ok = resolve_long_or_short_u8(u8, l, false, &res, true);
    free(u8);
    if (!ok) return 0;
    WCHAR *w = tt_u2w(res.c_str(), -1);
    size_t wl = w ? tt_wcslen(w) : l;
    if (wl >= UINT32_MAX) { free(w); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (wl >= n || !d) { free(w); return (DWORD)(wl + 1); }
    if (!tt_mem_writable(d, (wl + 1) * 2)) { free(w); tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (w) {
        bool copied = tt_poke_copy(d, w, (wl + 1) * 2);
        free(w);
        if (!copied) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    } else {
        if (!tt_poke_copy(d, snap.c_str(), (l + 1) * 2)) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
    }
    return (DWORD)wl;
}
static WINAPI DWORD tt_GetShortPathNameW(LPCWSTR s, LPWSTR d, DWORD n)
{
    std::u16string snap;
    bool oom = false;
    if (!s || !tt_peek_guest_wstr(s, snap, false, &oom)) {
        tt_set_last_error(!s ? ERROR_INVALID_PARAMETER : (oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS));
        return 0;
    }
    if (snap.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    size_t l = snap.size();
    char *u8 = tt_w2u((const WCHAR *)snap.c_str(), (int)l);
    std::string res;
    bool ok = resolve_long_or_short_u8(u8, l, true, &res, true);
    free(u8);
    if (!ok) return 0;
    WCHAR *w = tt_u2w(res.c_str(), -1);
    size_t wl = w ? tt_wcslen(w) : l;
    if (wl >= UINT32_MAX) { free(w); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (wl >= n || !d) { free(w); return (DWORD)(wl + 1); }
    if (!tt_mem_writable(d, (wl + 1) * 2)) { free(w); tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (w) {
        bool copied = tt_poke_copy(d, w, (wl + 1) * 2);
        free(w);
        if (!copied) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    } else {
        if (!tt_poke_copy(d, snap.c_str(), (l + 1) * 2)) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
    }
    return (DWORD)wl;
}
static WINAPI DWORD tt_GetLongPathNameA(LPCSTR s, LPSTR d, DWORD n)
{
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::string s_snap;
    bool oom = false;
    if (!tt_peek_guest_astr(s, s_snap, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return 0;
    }
    tt::AU u8(s_snap.c_str(), tt_file_cp());
    if (!u8.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::string res;
    if (!resolve_long_or_short_u8(u8, s_snap.size(), false, &res, false)) return 0;
    tt::UA a(res.c_str(), tt_file_cp());
    if (!a.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    size_t al = strlen(a);
    if (al >= n || !d) return (DWORD)(al + 1);
    if (!tt_mem_writable(d, al + 1) || !tt_poke_copy(d, a, al + 1)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return (DWORD)al;
}
/* drives: C: (drive_c), Z: (the host's /, unless TITANIA_NO_Z_DRIVE=1) and every prefix dosdevices/<letter>: link that leads to a directory */
extern "C" uint64_t tt_dosdevices_dir_gen(void);   /* process_env.cpp */
static inline uint64_t fp_mono_coarse_ns(void)
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
struct alignas(64) DrivePresentCache {
    uint32_t seq = 0;           /* seqlock: odd while updating */
    uint32_t known_mask = 0;    /* bit i set iff drive i was checked for this epoch */
    uint32_t present_mask = 0;  /* bit i set iff drive i is a valid directory */
    uint64_t pfx_hash = 0;
    uint64_t pfx_len = 0;
    uint64_t dir_gen = 0;
    uint64_t stamp_ns = 0;
};
static pthread_mutex_t g_drv_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static DrivePresentCache g_drv_cache;

static bool drive_present_impl(int i, bool refresh)
{
    if (i == 2) return true;
    if (i == 25) return !tt_no_z_drive();
    if (i < 0 || i >= 26) return false;
    if (tt_no_z_exe_drive_root((char)('a' + i))) return true;
    const char *pfx = tt_prefix;
    if (!pfx || !*pfx) return false;
    size_t plen = strlen(pfx);
    uint64_t phash = tt_fnv1a_64(pfx, plen);
    uint64_t gen = tt_dosdevices_dir_gen();
    uint64_t now_ns = fp_mono_coarse_ns();
    uint32_t bit = 1u << i;

    if (!refresh) {
        uint32_t s1 = __atomic_load_n(&g_drv_cache.seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect((s1 & 1u) == 0, 1)) {
            uint32_t known = __atomic_load_n(&g_drv_cache.known_mask, __ATOMIC_RELAXED);
            uint32_t pres = __atomic_load_n(&g_drv_cache.present_mask, __ATOMIC_RELAXED);
            uint64_t ph = __atomic_load_n(&g_drv_cache.pfx_hash, __ATOMIC_RELAXED);
            uint64_t pl = __atomic_load_n(&g_drv_cache.pfx_len, __ATOMIC_RELAXED);
            uint64_t dg = __atomic_load_n(&g_drv_cache.dir_gen, __ATOMIC_RELAXED);
            uint64_t st = __atomic_load_n(&g_drv_cache.stamp_ns, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&g_drv_cache.seq, __ATOMIC_RELAXED) == s1 &&
                (known & bit) && ph == phash && pl == (uint64_t)plen && dg == gen &&
                now_ns >= st && (now_ns - st) < 100000000ULL)
                return (pres & bit) != 0;
        }
    }

    tt::KeepErrno ke;
    char sbuf[512];
    std::string heap_link;
    const char *link = sbuf;
    if (plen + 16 <= sizeof sbuf) {
        memcpy(sbuf, pfx, plen);
        memcpy(sbuf + plen, "/dosdevices/", 12);
        sbuf[plen + 12] = (char)('a' + i);
        sbuf[plen + 13] = ':';
        sbuf[plen + 14] = '\0';
    } else {
        heap_link = std::string(pfx, plen) + "/dosdevices/" + (char)('a' + i) + ":";
        link = heap_link.c_str();
    }
    struct stat st;
    bool ok = !stat(link, &st) && S_ISDIR(st.st_mode);

    tt::SysvScopedLock lk(g_drv_cache_mu);
    uint64_t cur_ns = fp_mono_coarse_ns();
    uint32_t s = __atomic_load_n(&g_drv_cache.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_drv_cache.seq, s + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    bool same_epoch = (g_drv_cache.pfx_hash == phash && g_drv_cache.pfx_len == (uint64_t)plen &&
                       g_drv_cache.dir_gen == gen &&
                       cur_ns >= g_drv_cache.stamp_ns && (cur_ns - g_drv_cache.stamp_ns) < 100000000ULL);
    uint32_t new_known = same_epoch ? (g_drv_cache.known_mask | bit) : bit;
    uint32_t new_pres = same_epoch ? ((g_drv_cache.present_mask & ~bit) | (ok ? bit : 0u)) : (ok ? bit : 0u);
    __atomic_store_n(&g_drv_cache.known_mask, new_known, __ATOMIC_RELAXED);
    __atomic_store_n(&g_drv_cache.present_mask, new_pres, __ATOMIC_RELAXED);
    __atomic_store_n(&g_drv_cache.pfx_hash, phash, __ATOMIC_RELAXED);
    __atomic_store_n(&g_drv_cache.pfx_len, (uint64_t)plen, __ATOMIC_RELAXED);
    __atomic_store_n(&g_drv_cache.dir_gen, gen, __ATOMIC_RELAXED);
    if (!same_epoch) __atomic_store_n(&g_drv_cache.stamp_ns, cur_ns, __ATOMIC_RELAXED);
    __atomic_store_n(&g_drv_cache.seq, s + 2u, __ATOMIC_RELEASE);
    return ok;
}
bool tt_file::drive_present(int i) { return drive_present_impl(i, false); }
uint32_t tt_drive_lists;   /* atomic: how often the drives or the disks (fingerprint.cpp) were listed, for the hook below */
/* the letters with a link in dosdevices (bit 0: A), read at once and not a look at each of 24 names; all when it cannot be read */
uint32_t tt_drive_links(void)
{
    uint32_t links = 0;
    std::string dir = std::string(tt_prefix) + "/dosdevices";
    if (DIR *d = opendir(dir.c_str())) {
        while (dirent *e = tt_readdir(d)) {
            char l = e->d_name[0] | 0x20;   /* ("D:" where the host's file system ignores case) */
            if (l >= 'a' && l <= 'z' && e->d_name[1] == ':' && !e->d_name[2]) links |= 1u << (l - 'a');
        }
        if (errno) links = ~0u;
        closedir(d);
    } else if (errno != ENOENT) links = ~0u;
    return links;
}
extern "C" uint32_t tt_dos_device_drive_mask(void);
static WINAPI DWORD tt_GetLogicalDrives(void)
{
    const int saved = errno;   /* the program's: _getdrives keeps it */
    __atomic_fetch_add(&tt_drive_lists, 1, __ATOMIC_RELAXED);
    DWORD m = 0;
    const uint32_t links = tt_drive_links();
    for (int i = 0; i < 26; i++) if ((i == 2 || i == 25 || (links >> i & 1) || tt_no_z_exe_drive_root((char)('a' + i))) && drive_present_impl(i, true)) m |= 1u << i;
    m |= tt_dos_device_drive_mask();
    errno = saved;
    return m;
}
/* the test hook (TITANIA_TEST_HOOKS=1, files.exe ntpaths) */
static WINAPI DWORD tt_TitaniaTestDriveLists(void) { return __atomic_load_n(&tt_drive_lists, __ATOMIC_RELAXED); }
/* the type of the volume a host directory is on: network file systems are DRIVE_REMOTE, optical ones
 * DRIVE_CDROM, a file system on a block device the kernel marks removable (USB sticks, SD cards)
 * DRIVE_REMOVABLE, anything else DRIVE_FIXED (tmpfs too: Windows has no RAM disks by default; file systems
 * without a block device of their own, such as btrfs subvolumes, overlay or fuse, are fixed) */
static UINT unix_drive_type(const char *u)
{
    struct statfs fs; struct stat st;
    if (statfs(u, &fs) || stat(u, &st)) return 1;
    switch ((unsigned long)fs.f_type) {
    case 0x6969: case 0x517B: case 0xFF534D42: case 0xFE534D42: case 0x01021997: case 0x564C: case 0x6B414653: case 0x00C36400:
        return 4;   /* NFS, SMB, CIFS, SMB2, 9p, NCP, AFS, Ceph */
    case 0x9660: case 0x15013346:
        return 5;   /* ISO 9660, UDF */
    }
    if (!major(st.st_dev)) return 3;   /* anonymous device: no block device behind it */
    struct DriveTypeSlot { dev_t dev; uint64_t ts_ms; UINT type; };
    static pthread_mutex_t drive_type_lock = PTHREAD_MUTEX_INITIALIZER;
    static DriveTypeSlot drive_type_cache[16];
    static unsigned drive_type_next = 0;
    uint64_t now_ms = tt_monotonic_100ns() / 10000ull;
    if (!now_ms) now_ms = 1;
    {
        tt::SysvScopedLock l(drive_type_lock);
        for (const DriveTypeSlot &e : drive_type_cache) {
            if (e.ts_ms && e.dev == st.st_dev && (now_ms <= e.ts_ms || now_ms - e.ts_ms < 2000u)) return e.type;
        }
    }
    UINT type = 3;
    char sys[96], val[8] = "";
    for (int up = 0; up < 2; up++) {   /* a partition's flag is on its disk */
        snprintf(sys, sizeof sys, "/sys/dev/block/%u:%u/%sremovable", major(st.st_dev), minor(st.st_dev), up ? "../" : "");
        int fd = tt_open_eintr(sys, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n;
        do { n = read(fd, val, sizeof val - 1); } while (n < 0 && errno == EINTR);
        close(fd);
        if (n > 0 && val[0] == '1') { type = 2; break; }
        if (n > 0) break;
    }
    {
        tt::SysvScopedLock l(drive_type_lock);
        bool updated = false;
        for (DriveTypeSlot &e : drive_type_cache) {
            if (e.ts_ms && e.dev == st.st_dev) { if (now_ms > e.ts_ms) e.ts_ms = now_ms; e.type = type; updated = true; break; }
        }
        if (!updated) drive_type_cache[drive_type_next++ & 15u] = { st.st_dev, now_ms, type };
    }
    return type;
}
/* GetDriveType takes a root directory: "X:\", "X:" or "\" (the current drive), or an existing directory with a
 * trailing backslash ("C:\Windows\": its volume's type, Windows opens it). DRIVE_NO_ROOT_DIR (1) for a drive letter
 * without a drive and for anything else ("C:\Windows", files, missing directories, relative paths, "C", "") as on
 * Windows; NULL is the current directory's drive.
 * C: (the prefix, Windows' system drive) is DRIVE_FIXED throughout: no Windows has a removable or network system
 * drive, and installers refuse one (bug: a prefix on NFS or a USB stick made C: DRIVE_REMOTE/DRIVE_REMOVABLE).
 * Z:'s root (the host's /) is DRIVE_FIXED too, but a directory below it is its own volume's ("Z:\mnt\usb\":
 * DRIVE_REMOVABLE), as Windows answers per mounted volume. The other drives (dosdevices links) get their volume's type. */
static bool cur_dir_w(std::u16string &out)
{
    WCHAR stk[512];
    DWORD n = tt_GetCurrentDirectoryW(512, stk);
    if (!n) return false;
    if (n < 512) { out.assign((const char16_t *)stk, n); return true; }
    for (int tries = 0; tries < 4; tries++) {
        out.resize(n);
        DWORD n2 = tt_GetCurrentDirectoryW(n, (LPWSTR)out.data());
        if (!n2) return false;
        if (n2 < n) { out.resize(n2); return true; }
        n = n2;
    }
    return false;
}
static bool full_path_w(LPCWSTR p, std::u16string &out)
{
    WCHAR stk[512];
    DWORD n = tt_GetFullPathNameW(p, 512, stk, NULL);
    if (!n) return false;
    if (n < 512) { out.assign((const char16_t *)stk, n); return true; }
    for (int tries = 0; tries < 4; tries++) {
        out.resize(n);
        DWORD n2 = tt_GetFullPathNameW(p, n, (LPWSTR)out.data(), NULL);
        if (!n2) return false;
        if (n2 < n) { out.resize(n2); return true; }
        n = n2;
    }
    return false;
}
static WINAPI UINT tt_GetDriveTypeW(LPCWSTR r)
{
    tt::KeepErrno ke;
    std::u16string cur_s;
    if (!r) {
        if (!cur_dir_w(cur_s)) return 0;   /* DRIVE_UNKNOWN */
        if (cur_s.size() >= 3 && cur_s[0] && cur_s[1] == u':') cur_s.resize(3);
        r = (LPCWSTR)cur_s.c_str();
    }
    const WCHAR *p = r;
    if (p[0] == '\\' && p[1] == '\\' && (p[2] == '?' || p[2] == '.') && p[3] == '\\') {
        p += 4;
        if ((p[0] | 0x20) == 'p' && (p[1] | 0x20) == 'i' && (p[2] | 0x20) == 'p' && (p[3] | 0x20) == 'e' &&
            (p[4] == '\\' || p[4] == '/') && !p[5])
            return 0;   /* DRIVE_UNKNOWN: \\.\pipe\ is a valid NPFS root */
    }
    WCHAR here[4];
    if (tt_win_path_is_prefixed_volume(r) && r[48] == '\\' && !r[49]) {   /* a volume's root (FindFirstVolume): its drive's */
        extern int tt_kernel_info_caller(void);   /* security.cpp */
        if (tt_kernel_info_caller() == 2) return 1;   /* the anonymous logon may not open it (recorded, sweep182) */
        here[0] = tt_fp::volume_letter(std::string(r + 10, r + 48)); here[1] = ':'; here[2] = '\\'; here[3] = 0;
        p = here;
    }
    if ((p[0] == '\\' || p[0] == '/') && !p[1]) {   /* the current drive's root */
        if (!cur_dir_w(cur_s) || cur_s.size() < 2 || cur_s[1] != u':') return 1;
        here[0] = (WCHAR)cur_s[0]; here[1] = ':'; here[2] = '\\'; here[3] = 0;
        p = here;
    }
    bool letter = ((p[0] | 0x20) >= 'a' && (p[0] | 0x20) <= 'z') && p[1] == ':';
    if (!letter || (p[2] && p[2] != '\\' && p[2] != '/')) return 1;   /* not on a drive */
    int d = (p[0] | 0x20) - 'a';
    if (!drive_present(d) && !(tt_dos_device_drive_mask() & (1u << d))) return 1;
    if (p[2] && p[3]) {   /* a directory below the root: it must exist and end in a separator */
        size_t n = 0;
        while (p[n]) n++;
        if (p[n - 1] != '\\' && p[n - 1] != '/') return 1;
        char *a = tt_w2u(p, -1), *u = a ? tt_win_to_unix(a) : nullptr;
        struct stat st;
        UINT t = u && !stat(u, &st) && S_ISDIR(st.st_mode) ? (d == 2 ? 3 : unix_drive_type(u)) : 1;   /* C: is fixed throughout */
        free(a); free(u);
        return t;
    }
    if (d == 2 || (d == 25 && !tt_no_z_drive())) return 3;   /* C:, Z: */
    char root[] = "C:\\";
    root[0] = (char)('A' + d);
    char *u = tt_win_to_unix(root);
    UINT t = u ? unix_drive_type(u) : 1;
    free(u);
    return t;
}
/* the root in the file code page (bug: read as UTF-8, a 1252 or Shift-JIS directory was "no root dir") */
static WINAPI UINT tt_GetDriveTypeA(LPCSTR r)
{
    if (!r) return tt_GetDriveTypeW(NULL);
    WCHAR *w = tt_a2w(r, -1, tt_file_cp());
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 1 /* DRIVE_NO_ROOT_DIR */; }
    UINT t = tt_GetDriveTypeW(w);
    free(w);
    return t;
}
static WINAPI BOOL tt_GetDiskFreeSpaceExW(LPCWSTR p, ULONGLONG *avail, ULONGLONG *total, ULONGLONG *free_)
{
    tt::KeepErrno ke;
    if (p && !p[0]) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    char *a = tt_w2u(p ? p : (LPCWSTR)u"C:\\", -1);
    if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    char *u = tt_win_to_unix(a); free(a);
    if (!u) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    struct statvfs s; struct stat st; int r = tt_statvfs(u, &s);
    bool dir = !r && !stat(u, &st) && S_ISDIR(st.st_mode);
    free(u);
    if (r) { tt_set_last_error(errno == ENOENT ? ERROR_PATH_NOT_FOUND : tt_errno_to_win(errno)); return FALSE; }
    if (!dir) { tt_set_last_error(267 /* ERROR_DIRECTORY */); return FALSE; }   /* a file is no root (Win11) */
    if (avail) *avail = (ULONGLONG)s.f_bavail * s.f_frsize;
    if (total) *total = (ULONGLONG)s.f_blocks * s.f_frsize;
    if (free_) *free_ = (ULONGLONG)s.f_bfree * s.f_frsize;
    return TRUE;
}
static WINAPI BOOL tt_GetDiskFreeSpaceExA(LPCSTR p, ULONGLONG *a, ULONGLONG *t, ULONGLONG *f)
{
    if (!p) return tt_GetDiskFreeSpaceExW(NULL, a, t, f);
    WCHAR *w = tt_a2w(p, -1, tt_file_cp());
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL r = tt_GetDiskFreeSpaceExW(w, a, t, f);
    free(w);
    return r;
}
/* GetDiskSpaceInformation: the volume of any existing path, in 4 KiB allocation units (8 sectors of 512 bytes, as
 * GetDiskFreeSpace reports). Actual*: the whole volume; Caller*: what this user may use (statvfs's f_bavail: without
 * the blocks reserved for root). No pools or storage reserve. */
typedef struct {
    ULONGLONG ActualTotalAllocationUnits, ActualAvailableAllocationUnits, ActualPoolUnavailableAllocationUnits;
    ULONGLONG CallerTotalAllocationUnits, CallerAvailableAllocationUnits, CallerPoolUnavailableAllocationUnits;
    ULONGLONG UsedAllocationUnits, TotalReservedAllocationUnits, VolumeStorageReserveAllocationUnits;
    ULONGLONG AvailableCommittedAllocationUnits, PoolAvailableAllocationUnits;
    DWORD SectorsPerAllocationUnit, BytesPerSector;
} DISK_SPACE_INFORMATION_;
static WINAPI LONG tt_GetDiskSpaceInformationW(LPCWSTR p, DISK_SPACE_INFORMATION_ *info)
{
    tt::KeepErrno ke;
    if (!info) return (LONG)0xD000000Du;   /* HRESULT_FROM_NT(STATUS_INVALID_PARAMETER) */
    std::u16string p_snap;
    char *u = nullptr;
    if (!p) {
        char *cwd = tt_cwd_get();
        u = cwd ? tt_win_to_unix(cwd) : NULL;
        free(cwd);
    } else {
        bool oom = false;
        if (!tt_peek_guest_wstr(p, p_snap, false, &oom))
            return oom ? (LONG)(0x80070000u | ERROR_NOT_ENOUGH_MEMORY) : (LONG)0xD0000005u /* HRESULT_FROM_NT(STATUS_ACCESS_VIOLATION) */;
        char *a = tt_w2u((LPCWSTR)p_snap.c_str(), -1);
        if (!a) return (LONG)(0x80070000u | ERROR_NOT_ENOUGH_MEMORY);
        u = *a ? tt_win_to_unix(a) : NULL;
        free(a);
    }
    struct statvfs s;
    int r = u ? tt_statvfs(u, &s) : (errno = ENOENT, -1);
    DWORD err = r ? (u ? tt_path_error(u, errno) : ERROR_PATH_NOT_FOUND) : 0;
    free(u);
    if (err) {
        if (!p_snap.empty() && (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND))
            return (LONG)0xD000003Au;   /* HRESULT_FROM_NT(STATUS_OBJECT_PATH_NOT_FOUND) */
        return (LONG)(0x80070000u | (err & 0xFFFF));   /* HRESULT_FROM_WIN32 */
    }
    const ULONGLONG unit = 4096, fr = s.f_frsize ? s.f_frsize : s.f_bsize;
    DISK_SPACE_INFORMATION_ out{};
    out.ActualTotalAllocationUnits = out.CallerTotalAllocationUnits = (ULONGLONG)s.f_blocks * fr / unit;
    out.ActualAvailableAllocationUnits = (ULONGLONG)s.f_bfree * fr / unit;
    out.CallerAvailableAllocationUnits = (ULONGLONG)s.f_bavail * fr / unit;
    out.UsedAllocationUnits = out.ActualTotalAllocationUnits - out.ActualAvailableAllocationUnits;
    out.SectorsPerAllocationUnit = 8; out.BytesPerSector = 512;
    return tt_poke_copy(info, &out, sizeof out) ? 0 : (LONG)0xD0000005u /* HRESULT_FROM_NT(STATUS_ACCESS_VIOLATION) */;
}
static WINAPI LONG tt_GetDiskSpaceInformationA(LPCSTR p, DISK_SPACE_INFORMATION_ *info)
{
    if (!info) return (LONG)0xD000000Du;   /* HRESULT_FROM_NT(STATUS_INVALID_PARAMETER) */
    if (!p) return tt_GetDiskSpaceInformationW(NULL, info);
    std::string a_snap;
    bool oom = false;
    if (!tt_peek_guest_astr(p, a_snap, false, &oom))
        return oom ? (LONG)(0x80070000u | ERROR_NOT_ENOUGH_MEMORY) : (LONG)0xD0000005u /* HRESULT_FROM_NT(STATUS_ACCESS_VIOLATION) */;
    WCHAR *w = tt_a2w(a_snap.c_str(), -1, tt_file_cp());
    if (!w) return (LONG)(0x80070000u | ERROR_NOT_ENOUGH_MEMORY);
    LONG r = tt_GetDiskSpaceInformationW(w, info);
    free(w);
    return r;
}
/* GetVolumeInformation: a drive's root ("C:\\", "\\\\?\\C:\\", its "\\\\?\\Volume{GUID}\\" name; NULL: the current drive's).
 * The serial is the one the file APIs report for files on the volume (src/fingerprint.cpp; bug: 0x48434C4E for
 * every drive of every machine while GetFileInformationByHandle said st_dev). No trailing backslash:
 * ERROR_INVALID_NAME; a directory below the root: ERROR_DIR_NOT_ROOT; no such drive: ERROR_PATH_NOT_FOUND. */
__attribute__((noinline)) bool tt_volume_root(LPCWSTR r, int *drive)   /* false: the last error */
{
    std::u16string cur_s;
    if (!r) {
        if (!cur_dir_w(cur_s) || cur_s.size() < 3 || cur_s[1] != u':') { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; }
        cur_s.resize(3); r = (LPCWSTR)cur_s.c_str();
    }
    const WCHAR *p = r;
    if (p[0] == '\\' && p[1] == '\\' && (p[2] == '?' || p[2] == '.') && p[3] == '\\') {
        p += 4;
        static const char vol[] = "Volume{";   /* GetVolumeNameForVolumeMountPoint's names: the drive with that GUID */
        size_t i = 0; while (vol[i] && (p[i] | 0x20) == (vol[i] | 0x20)) i++;
        if (!vol[i]) {
            const WCHAR *e = p + i; while (*e && *e != '}') e++;
            if (e[0] == '}' && !e[1]) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return false; }   /* no trailing backslash */
            std::string g = "{";
            for (const WCHAR *c = p + i; c < e && g.size() < 40; c++) g += (char)(*c < 0x80 ? *c : '?');
            g += '}';
            char l = e[0] == '}' && e[1] == '\\' && !e[2] && g.size() == 38 ? tt_fp::volume_letter(g) : 0;
            if (l) { *drive = l - 'A'; if (!drive_present(*drive)) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; } return true; }
            tt_set_last_error(ERROR_PATH_NOT_FOUND); return false;
        }
    }
    const auto sep = [](WCHAR c) { return c == '\\' || c == '/'; };
    const auto letter = [](const WCHAR *s) { return (s[0] | 0x20) >= 'a' && (s[0] | 0x20) <= 'z' && s[1] == ':'; };
    if (!letter(p) && p == r && !(sep(p[0]) && sep(p[1]))) {   /* a relative name: checked as the path it stands for (recorded: run21 sweep333 q1440.p2) */
        if (!full_path_w(p, cur_s) || (letter((const WCHAR *)cur_s.c_str()) && cur_s.size() <= 3)) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; }   /* ("\\" or ".\\" for the root itself: not recorded, 3 as always) */
        p = (const WCHAR *)cur_s.c_str();
    }
    if (!letter(p)) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; }
    *drive = (p[0] | 0x20) - 'a';
    if (!drive_present(*drive)) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; }
    if (!p[2]) {
        /* Drive-relative "X:": resolve via GetFullPathNameW (per-drive current directory =X: or cwd);
         * succeeds on Windows iff the resolved directory is the volume root "X:\". */
        std::u16string full_s;
        if (full_path_w(p, full_s) && full_s.size() == 3 && ((full_s[0] | 0x20) == (p[0] | 0x20)) && full_s[1] == u':' && full_s[2] == u'\\') return true;
        tt_set_last_error(123 /* ERROR_INVALID_NAME */);
        return false;
    }
    if (p[2] != '\\' && p[2] != '/') { tt_set_last_error(144 /* ERROR_DIR_NOT_ROOT */); return false; }
    if (p[3]) {
        size_t plen = tt_wcslen(p);
        if (!sep(p[plen - 1])) {
            tt_set_last_error(plen >= MAX_PATH && p != r + 4 /* no "\\\\?\\" */ ? ERROR_PATH_NOT_FOUND : 123 /* ERROR_INVALID_NAME */);
            return false;
        }
        extern std::string tt_resolve_mount_path(const WCHAR *mount);
        extern bool tt_lookup_custom_vol_mount(const char *mount_path, std::string &vol_out);
        std::string rp = tt_resolve_mount_path(p);
        if (!rp.empty()) {
            /* Follow final symlink component(s) for GetVolumeInformation (e.g. symlink -> mount point). */
            struct DevIno {
                dev_t d; ino_t i;
                bool operator==(const DevIno &o) const { return d == o.d && i == o.i; }
            };
            struct DevInoHash {
                size_t operator()(const DevIno &k) const {
                    return std::hash<uint64_t>{}((uint64_t)k.d * 0x9E3779B97F4A7C15ull ^ (uint64_t)k.i);
                }
            };
            std::unordered_set<DevIno, DevInoHash> seen;
            for (;;) {
                std::string vol;
                if (tt_lookup_custom_vol_mount(rp.c_str(), vol)) {
                    size_t b = vol.find('{'), e = vol.find('}');
                    char l = b != std::string::npos && e != std::string::npos && e > b ? tt_fp::volume_letter(vol.substr(b, e - b + 1)) : 0;
                    if (l && drive_present(l - 'A')) { *drive = l - 'A'; return true; }
                    tt_set_last_error(ERROR_PATH_NOT_FOUND);
                    return false;
                }
                if (rp.size() == 3 && isalpha((unsigned char)rp[0]) && rp[1] == ':' && rp[2] == '\\') {
                    int nd = (rp[0] | 0x20) - 'a';
                    if (drive_present(nd)) { *drive = nd; return true; }
                    tt_set_last_error(ERROR_PATH_NOT_FOUND);
                    return false;
                }
                char *lu = tt_win_to_unix(rp.substr(0, rp.size() - 1).c_str());
                struct stat lst = {};
                std::string lt;
                if (!lu || lstat(lu, &lst) != 0 || !S_ISLNK(lst.st_mode) || !tt_readlink_str(lu, lt)) { free(lu); break; }
                DevIno key = { lst.st_dev, lst.st_ino };
                if (seen.count(key) || !tt::try_hash_insert_probe(seen)) { free(lu); break; }
                seen.insert(key);
                size_t sl = std::string(lu).rfind('/');
                std::string abs = lt[0] == '/' ? lt : std::string(lu, sl == std::string::npos ? 0 : sl + 1) + lt;
                free(lu);
                char *lw = tt_unix_to_win(abs.c_str());
                if (!lw) break;
                rp = lw; free(lw);
                if (!rp.empty() && rp.back() != '\\') rp += '\\';
            }
        }
        char *u = rp.empty() ? tt_w2u(p, -1) : strdup(rp.c_str());
        char *ux = tt_win_to_unix(u); free(u);
        for (size_t n = ux ? strlen(ux) : 0; n > 1 && ux[n - 1] == '/'; ) ux[--n] = 0;   /* (stat of "file/" fails) */
        struct stat st;
        bool exists = ux && !stat(ux, &st);
        DWORD err = !exists ? ERROR_PATH_NOT_FOUND : S_ISDIR(st.st_mode) ? 144u /* ERROR_DIR_NOT_ROOT */ : 267u /* ERROR_DIRECTORY */;
        if (!exists && ux) {
            std::string parent(ux);
            while (parent.size() > 1 && parent.back() == '/') parent.pop_back();
            size_t sl = parent.rfind('/');
            if (sl != std::string::npos) {
                parent.resize(sl ? sl : 1);
                if (!stat(parent.c_str(), &st) && S_ISDIR(st.st_mode)) err = ERROR_FILE_NOT_FOUND;
            }
        }
        free(ux);
        tt_set_last_error(err);
        return false;
    }
    return true;
}
static __attribute__((noinline)) DWORD drive_serial(int d)
{
    char root[] = "C:\\"; root[0] = (char)('A' + d);
    char *u = tt_win_to_unix(root);
    struct stat st;
    DWORD s = u && !stat(u, &st) ? tt_fp::volume_serial(st.st_dev, -1, u) : 0;
    free(u);
    return s;
}
static WINAPI BOOL tt_GetVolumeInformationW(LPCWSTR r, LPWSTR name, DWORD nl, DWORD *serial, DWORD *maxc, DWORD *flags, LPWSTR fs, DWORD fl)
{
    tt::KeepErrno ke;
    int d;
    if (!tt_volume_root(r, &d)) return FALSE;
    extern bool tt_lookup_custom_vol_label(const char *root_path, std::u16string &label_out);
    char root_key[4] = { (char)('a' + d), ':', '\\', 0 };
    std::u16string lbl;
    tt_lookup_custom_vol_label(root_key, lbl);
    char *u = tt_win_to_unix(std::string({ (char)('A' + d), ':', '\\' }).c_str());
    const char16_t *fat = u ? tt_fat_name(u) : nullptr, *kind = fat ? fat : u"NTFS";
    free(u);
    const DWORD kl = fat ? 6 : 5;
    if (fs && fl < kl) { tt_set_last_error(fl == 0 ? 234 /* ERROR_MORE_DATA */ : 24 /* ERROR_BAD_LENGTH */); return FALSE; }
    if (name && (size_t)nl < lbl.size() + 1) { tt_set_last_error(nl == 0 ? 234 /* ERROR_MORE_DATA */ : 24 /* ERROR_BAD_LENGTH */); return FALSE; }
    if (name && !tt_mem_writable(name, (lbl.size() + 1) * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (fs && !tt_mem_writable(fs, kl * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (serial && !tt_mem_writable(serial, sizeof *serial)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (maxc && !tt_mem_writable(maxc, sizeof *maxc)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (flags && !tt_mem_writable(flags, sizeof *flags)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD ser = serial ? drive_serial(d) : 0;
    DWORD flg = fat ? TT_FAT_FLAGS : TT_NTFS_FLAGS;
    if (name && !tt_poke_copy(name, lbl.c_str(), (lbl.size() + 1) * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (serial && !tt_poke(serial, ser)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    /* NTFS volume flags: CASE_SENSITIVE_SEARCH | CASE_PRESERVED_NAMES | UNICODE_ON_DISK | PERSISTENT_ACLS |
     * SUPPORTS_SPARSE_FILES | SUPPORTS_REPARSE_POINTS | SUPPORTS_OBJECT_IDS | NAMED_STREAMS | SUPPORTS_HARD_LINKS | SUPPORTS_OPEN_BY_FILE_ID */
    if (maxc && !tt_poke(maxc, (DWORD)255)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (flags && !tt_poke(flags, flg)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (fs && !tt_poke_copy(fs, kind, kl * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

/* ------------------------------------------------------------------ FindFirstFile */

typedef struct {
    DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1; char cFileName[MAX_PATH]; char cAlternateFileName[14];
} WIN32_FIND_DATAA;
typedef struct {
    DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1; WCHAR cFileName[MAX_PATH]; WCHAR cAlternateFileName[14];
} WIN32_FIND_DATAW;

/* a case alias: a symlink named as a case variant of the sibling it points to (the prefix's windows/syswow64 ->
 * SysWOW64, which winetricks looks for): Windows has one directory there, so listings leave the alias out (opening
 * a path through it still works). Only a symlink entry costs anything (readlink, and a stat of its target). */
static bool case_alias_target(const char *full, const char *name)
{
    std::string t;
    if (!tt_readlink_str(full, t)) return false;
    return !strchr(t.c_str(), '/') && tt_name_eq(t.c_str(), t.size(), name, strlen(name)) && strcmp(t.c_str(), name);
}
bool tt_dir_case_alias(const char *dir, const struct dirent *e)
{
    if (e->d_type != DT_LNK && e->d_type != DT_UNKNOWN) return false;
    char full_sbo[512];
    std::string full_heap;
    const char *full = full_sbo;
    if ((size_t)snprintf(full_sbo, sizeof full_sbo, "%s/%s", dir, e->d_name) >= sizeof full_sbo) {
        full_heap = std::string(dir) + "/" + e->d_name;
        full = full_heap.c_str();
    }
    struct stat st;
    if (e->d_type == DT_UNKNOWN && (lstat(full, &st) || !S_ISLNK(st.st_mode))) return false;   /* no d_type (some FUSE, NFS) */
    return case_alias_target(full, e->d_name) && !stat(full, &st);   /* a dangling pair (Foo -> foo, foo -> Foo) stays */
}
/* An entry that no listing shows: a case alias; a stream of a file beside it, or of one that went while the folder was read and took it along (bug:
 * a program that deletes what it lists got "old:s" after "old"; NtQueryDirectoryFile showed every stream). Not a file that a Linux program named
 * "Movie: Part 2.mkv" (bug: no listing had it when there was a "Movie"). And what is left of a deleted file that is still open: NFS and libfuse
 * rename it (".nfs" and 24, ".fuse_hidden" and 16 or more hexadecimal digits) until it is closed. */
bool tt_dir_hides(const char *dir, const struct dirent *e)
{
    tt::KeepErrno ke;
    if (e->d_name[0] == '.' && (e->d_name[1] == 'n' || e->d_name[1] == 'f')) {
        const bool nfs = !strncmp(e->d_name, ".nfs", 4);
        const char *digits = nfs ? e->d_name + 4 : !strncmp(e->d_name, ".fuse_hidden", 12) ? e->d_name + 12 : "";
        const size_t n = strspn(digits, "0123456789abcdef");
        struct statfs fs;
        if (n >= (nfs ? 24 : 16) && !digits[n] && !statfs(dir, &fs) && (uint32_t)fs.f_type == (nfs ? NFS_SUPER_MAGIC : FUSE_SUPER_MAGIC)) return true;
    }
    if (const char *c = strchr(e->d_name, ':'); c && c > e->d_name && c[1] && (e->d_type == DT_REG || e->d_type == DT_UNKNOWN)) {
        const std::string p = std::string(dir) + "/", full = p + e->d_name;
        struct stat st;
        if ((tt_ads_sidecar_ours(full.c_str()) && !lstat((p + std::string(e->d_name, (size_t)(c - e->d_name))).c_str(), &st)) || lstat(full.c_str(), &st)) return true;
    }
    return tt_dir_case_alias(dir, e);
}
/* true when names in the directory open as dfd compare exactly (byte for byte): a case-folding file system (FAT,
 * exFAT, SMB, FUSE of any kind) or a casefold (+F) ext4/f2fs directory also opens a name typed in another case,
 * so a literal-name lookup there would report the caller's casing instead of the on-disk one Windows shows */
bool tt_dir_case_exact(int dfd)
{
    tt::KeepErrno ke;
    struct statfs sf;
    if (dfd < 0 || fstatfs(dfd, &sf)) return false;
    switch ((unsigned long)sf.f_type) {
    case 0x4d44: case 0x2011BAB0: case 0xFF534D42: case 0xFE534D42: case 0x65735546:   /* MSDOS EXFAT CIFS SMB2 FUSE */
    case 0x7366746e: case 0x5346544e:   /* ntfs3 (may be mounted nocase), ntfs */
        return false;
    }
    int fl = 0;
    return ioctl(dfd, FS_IOC_GETFLAGS, &fl) || !(fl & 0x40000000);   /* FS_CASEFOLD_FL; no flags support: no casefold */
}
/* Folders that could be opened for a listing and compare names exactly, by what lstat says of them, so that a search for one full
 * name in them need not open them each time. A chmod, a new ACL and chattr +F give a folder another change time (so does each entry
 * that comes or goes: it is opened again, once). Hashes only: a full table forgets. */
static uint64_t exact_dirs[256];
static uint64_t exact_dir_key(const struct stat &st)
{
    const uint64_t k[] = { (uint64_t)st.st_dev, (uint64_t)st.st_ino, (uint64_t)st.st_ctim.tv_sec, (uint64_t)st.st_ctim.tv_nsec };
    return tt_fnv1a_64(k, sizeof k);
}
static bool exact_dir_known(uint64_t key) { return __atomic_load_n(&exact_dirs[key % 256], __ATOMIC_RELAXED) == key; }
/* before: what lstat said before the folder was opened as dfd */
static void exact_dir_keep(const struct stat &before, int dfd)
{
    struct stat st;
    const uint64_t key = exact_dir_key(before);
    if (tt_ctime_proof(dfd, before) && !fstat(dfd, &st) && exact_dir_key(st) == key) __atomic_store_n(&exact_dirs[key % 256], key, __ATOMIC_RELAXED);
}
/* the unix path inside the prefix, or NULL: "<prefix>" + rest, rest starting with '/' */
static const char *in_prefix(const char *u)
{
    size_t l = tt_prefix ? strlen(tt_prefix) : 0;
    while (l > 1 && tt_prefix[l - 1] == '/') l--;
    return l && !strncmp(u, tt_prefix, l) && u[l] == '/' ? u + l : NULL;
}
/* a drive root as tt_win_to_unix maps it: Z:\ is "/", C:\ "<prefix>/drive_c", D:\ .. Y:\ "<prefix>/dosdevices/d:".
 * Windows never reports a root as a reparse point (Wine prefixes link dosdevices/x:, Lutris may link drive_c) and
 * never deletes one (ERROR_ACCESS_DENIED): RemoveDirectory would unlink the drive's dosdevices link. */
bool tt_drive_root_path(const char *u)
{
    if (!u) return false;
    if (!strcmp(u, "/")) return !tt_no_z_drive();
    if (tt_no_z_is_exe_drive_root(u)) return true;
    const char *r = in_prefix(u);
    if (!r) return false;
    if (!strcmp(r, "/drive_c")) return true;
    return !strncmp(r, "/dosdevices/", 12) && isalpha((unsigned char)r[12]) && r[13] == ':' && !r[14];
}
/* a directory link the prefix layout owns, which Windows has as a plain folder: a drive root, and the user profile
 * links Wine-made prefixes have (users/<user>/Documents, Desktop, AppData, ... -> $HOME/..., Lutris' users/<login>
 * -> steamuser), entries directly under drive_c/users or drive_c/users/<x>. Old games compare their save folder's
 * attributes with FILE_ATTRIBUTE_DIRECTORY exactly. Trade-off: a program's own recursive delete of such a folder enters
 * it and empties the linked host folder (Titania's deletes do not: tt_host_protected). Decided by the path only, and
 * only called for links. */
bool tt_prefix_link(const char *u)
{
    if (tt_drive_root_path(u)) return true;
    const char *r = in_prefix(u);
    if (!r || strncmp(r, "/drive_c/", 9)) return false;
    r += 9;
    if (strncasecmp(r, "users/", 6)) return false;
    r += 6;
    const char *s = strchr(r, '/');
    if (!s) return *r != 0;                     /* users/<x> */
    return s > r && s[1] && !strchr(s + 1, '/');  /* users/<x>/<y> */
}
/* a symlink (lstat said so) as Windows programs see it. A link to a directory is a directory symlink: DIRECTORY |
 * REPARSE_POINT (tag IO_REPARSE_TAG_SYMLINK), which Windows' recursive walks (rd /s, Directory.Delete, robocopy /purge)
 * never enter, so they cannot reach the host data behind it (Z: is the host's /); RemoveDirectory removes the link
 * only. A link to a file is that file: Windows would report REPARSE_POINT and size 0, but on Linux file links are
 * installation artefacts (DLLs Lutris or a Wine-style prefix links in, deduplicated game files) whose programs must
 * see the real file, and deleting one only ever removes the link. A case alias (tt_dir_case_alias) is the directory
 * it names. A dangling link is a reparse point too (as a Windows symlink whose target is gone: ARCHIVE |
 * REPARSE_POINT, size 0; *st describes that). Returns TT_LINK_*; *st becomes the target's stat (a dangling link's:
 * the link's own times, a regular file of size 0). birth (optional): its creation time. */
static int link_kind(const char *path, struct stat *st, tt_btime *birth)
{
    struct stat t; tt_btime bt;
    if (tt_stat_birth(AT_FDCWD, path, 0, &t, birth ? &bt : nullptr)) {
        if (tt_stat_birth(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, &t, birth ? &bt : nullptr) || !S_ISLNK(t.st_mode)) return TT_LINK_NONE;
        t.st_mode = S_IFREG | 0644; t.st_size = 0; t.st_blocks = 0; t.st_nlink = 1;
        *st = t;
        if (birth) *birth = bt;
        return TT_LINK_DANGLING;
    }
    *st = t;
    if (birth) *birth = bt;
    if (!S_ISDIR(t.st_mode)) return TT_LINK_FILE;
    const char *b = strrchr(path, '/');
    return case_alias_target(path, b ? b + 1 : path) || tt_prefix_link(path) ? TT_LINK_PLAIN : TT_LINK_DIR;
}
#if TT_64
int tt_link_kind(const char *path, struct stat *st, struct timespec *birth) { return link_kind(path, st, birth); }
#else
int tt_link_kind(const char *path, struct stat *st, tt_btime &birth) { return link_kind(path, st, &birth); }
int tt_link_kind(const char *path, struct stat *st, struct timespec *birth)
{
    tt_btime b;
    const int k = link_kind(path, st, &b);
    if (birth) *birth = { tt_time_sat(b.tv_sec), (long)b.tv_nsec };
    return k;
}
#endif
/* Windows-made links (CreateSymbolicLink, FSCTL_SET_REPARSE_POINT, mklink /J) keep the tag and kind (file or directory)
 * Windows gives them: a file symlink is REPARSE_POINT of size 0, a junction IO_REPARSE_TAG_MOUNT_POINT, a dangling
 * directory link a directory. Linux refuses user.* xattrs on a symlink (EPERM), so the mark is on the parent directory:
 * user.titania.reparse.<link inode> = { tag, flags (1: directory), the link's mtime }. A rename keeps a link's inode and
 * mtime (tt_link_mark_copy moves the mark to another directory); a mark whose inode went to another link has another
 * mtime and is ignored. Unmarked links (host installs, dosdevices, a file system without user xattrs) stay as
 * tt_link_kind says. */
namespace {
struct link_mark { uint32_t tag, flags; int64_t mtime_ns; };
static_assert(sizeof(link_mark) == 16, "the on-disk mark is the same for i386 and x64");
struct rtarget_hdr { int64_t mtime_ns; uint32_t flags; uint16_t sub_len, print_len; };
static_assert(sizeof(rtarget_hdr) == 16, "rtarget header layout");
constexpr char MARK_PREFIX[] = "user.titania.reparse.";
constexpr char RTARGET_PREFIX[] = "user.titania.rtarget.";
constexpr ULONG TAG_MOUNT_POINT = 0xA0000003u;
/* the parent directory of path; name: the mark's xattr name for the link ls */
std::string mark_key(const char *path, const struct stat *ls, char *name, size_t n, const char *prefix = MARK_PREFIX)
{
    snprintf(name, n, "%s%llx", prefix, (unsigned long long)ls->st_ino);
    const char *sl = strrchr(path, '/');
    return sl ? std::string(path, sl == path ? 1 : (size_t)(sl - path)) : std::string(".");
}
int64_t mtime_ns(const struct stat *ls) { return (int64_t)ls->st_mtim.tv_sec * 1000000000 + ls->st_mtim.tv_nsec; }
/* a full xattr space (ENOSPC, E2BIG): drop the marks of links no longer in dir */
void mark_gc(const char *dir)
{
    std::vector<char> names;
    const ssize_t n = tt_xattr_names(names, [&](char *l, size_t s) { return listxattr(dir, l, s); });
    if (n <= 0) return;
    std::vector<ino_t> links;
    if (DIR *d = opendir(dir)) {
        while (struct dirent *e = tt_readdir(d)) if (e->d_type == DT_LNK || e->d_type == DT_UNKNOWN) links.push_back(e->d_ino);
        const bool all = !errno;
        closedir(d);
        if (!all) return;   /* (the links not seen would lose their marks) */
    } else return;
    for (const char *k = names.data(); k < names.data() + n; k += strlen(k) + 1) {
        size_t pfx = 0;
        if (!strncmp(k, MARK_PREFIX, sizeof MARK_PREFIX - 1)) pfx = sizeof MARK_PREFIX - 1;
        else if (!strncmp(k, RTARGET_PREFIX, sizeof RTARGET_PREFIX - 1)) pfx = sizeof RTARGET_PREFIX - 1;
        else continue;
        ino_t ino = (ino_t)strtoull(k + pfx, nullptr, 16);
        if (std::find(links.begin(), links.end(), ino) == links.end()) removexattr(dir, k);
    }
}
} // namespace
/* the tag of a Windows-made link (ls: its lstat, NULL to lstat path), 0 for any other; *dir (optional): its kind */
ULONG tt_link_mark_get(const char *path, const struct stat *ls, bool *dir)
{
    struct stat own;
    if (!ls) { if (lstat(path, &own)) return 0; ls = &own; }
    if (!S_ISLNK(ls->st_mode)) return 0;
    char name[64]; link_mark m;
    std::string parent = mark_key(path, ls, name, sizeof name);
    if (getxattr(parent.c_str(), name, &m, sizeof m) != (ssize_t)sizeof m || m.mtime_ns != mtime_ns(ls)) return 0;
    if (m.tag != TT_REPARSE_TAG_SYMLINK && m.tag != TAG_MOUNT_POINT) return 0;
    if (dir) *dir = m.tag == TAG_MOUNT_POINT || (m.flags & 1);
    return m.tag;
}
/* marks the link at path as Windows made it; a failure leaves it a host link (logged) */
void tt_link_mark_set(const char *path, ULONG tag, bool dir)
{
    struct stat ls;
    if (lstat(path, &ls) || !S_ISLNK(ls.st_mode)) return;
    char name[64];
    std::string parent = mark_key(path, &ls, name, sizeof name);
    link_mark m = { tag, dir ? 1u : 0u, mtime_ns(&ls) };
    int r = setxattr(parent.c_str(), name, &m, sizeof m, 0);
    if (r && (errno == ENOSPC || errno == E2BIG)) { mark_gc(parent.c_str()); r = setxattr(parent.c_str(), name, &m, sizeof m, 0); }
    if (r) TT_TRACE("reparse mark on %s: %s (stays a host link)\n", path, strerror(errno));
}
bool tt_link_attrs_get(const char *path, const struct stat *ls, DWORD *out)
{
    struct stat own;
    if (!ls) { if (lstat(path, &own)) return false; ls = &own; }
    if (!S_ISLNK(ls->st_mode)) return false;
    char name[64]; link_mark m;
    std::string parent = mark_key(path, ls, name, sizeof name);
    if (getxattr(parent.c_str(), name, &m, sizeof m) != (ssize_t)sizeof m || m.mtime_ns != mtime_ns(ls)) return false;
    if (!(m.flags & 2u)) return false;
    if (out) *out = (m.flags >> 8) & (DOSATTRIB_STORED | FILE_ATTRIBUTE_READONLY);
    return true;
}
bool tt_link_attrs_set(const char *path, const struct stat *ls, DWORD attrs)
{
    struct stat own;
    if (!ls) { if (lstat(path, &own)) return false; ls = &own; }
    if (!S_ISLNK(ls->st_mode)) return false;
    char name[64]; link_mark m{};
    std::string parent = mark_key(path, ls, name, sizeof name);
    if (getxattr(parent.c_str(), name, &m, sizeof m) != (ssize_t)sizeof m || m.mtime_ns != mtime_ns(ls) ||
        (m.tag != TT_REPARSE_TAG_SYMLINK && m.tag != TAG_MOUNT_POINT)) {
        struct stat ts;
        bool is_dir = !stat(path, &ts) && S_ISDIR(ts.st_mode);
        m = { TT_REPARSE_TAG_SYMLINK, is_dir ? 1u : 0u, mtime_ns(ls) };
    }
    if (attrs == FILE_ATTRIBUTE_NORMAL) attrs = 0;
    DWORD keep = attrs & (DOSATTRIB_STORED | FILE_ATTRIBUTE_READONLY);
    m.flags = (m.flags & 1u) | 2u | (keep << 8);
    int r = setxattr(parent.c_str(), name, &m, sizeof m, 0);
    if (r && (errno == ENOSPC || errno == E2BIG)) { mark_gc(parent.c_str()); r = setxattr(parent.c_str(), name, &m, sizeof m, 0); }
    return r == 0 || errno == ENOTSUP || errno == EPERM;
}
void tt_link_rtarget_set(const char *path, uint32_t flags, const std::string &sub, const std::string &print)
{
    struct stat ls;
    if (lstat(path, &ls) || !S_ISLNK(ls.st_mode)) return;
    if (sub.size() > 32768 || print.size() > 32768) return;
    char name[64];
    std::string parent = mark_key(path, &ls, name, sizeof name, RTARGET_PREFIX);
    uint16_t sl = (uint16_t)sub.size(), pl = (uint16_t)print.size();
    rtarget_hdr h = { mtime_ns(&ls), flags, sl, pl };
    std::string buf;
    buf.reserve(sizeof h + sl + pl);
    buf.append((const char *)&h, sizeof h);
    buf.append(sub.data(), sl);
    buf.append(print.data(), pl);
    int r = setxattr(parent.c_str(), name, buf.data(), buf.size(), 0);
    if (r && (errno == ENOSPC || errno == E2BIG)) { mark_gc(parent.c_str()); setxattr(parent.c_str(), name, buf.data(), buf.size(), 0); }
}
bool tt_link_rtarget_get(const char *path, const struct stat *ls, uint32_t *flags, std::string *sub, std::string *print)
{
    struct stat own;
    if (!ls) { if (lstat(path, &own)) return false; ls = &own; }
    if (!S_ISLNK(ls->st_mode)) return false;
    char name[64];
    std::string parent = mark_key(path, ls, name, sizeof name, RTARGET_PREFIX);
    ssize_t n = getxattr(parent.c_str(), name, nullptr, 0);
    if (n < (ssize_t)sizeof(rtarget_hdr) || n > 65536) return false;
    std::vector<uint8_t> buf((size_t)n);
    if (getxattr(parent.c_str(), name, buf.data(), buf.size()) != n) return false;
    rtarget_hdr h; memcpy(&h, buf.data(), sizeof h);
    if (h.mtime_ns != mtime_ns(ls) || sizeof h + h.sub_len + h.print_len != (size_t)n) return false;
    if (flags) *flags = h.flags;
    if (sub) sub->assign((const char *)buf.data() + sizeof h, h.sub_len);
    if (print) print->assign((const char *)buf.data() + sizeof h + h.sub_len, h.print_len);
    return true;
}
/* after utimensat(..., AT_SYMLINK_NOFOLLOW) changes a link's mtime, re-key its reparse/rtarget xattrs to the new mtime */
void tt_link_mark_refresh_mtime(const char *path, const struct stat *old_ls)
{
    if (!path || !old_ls || !S_ISLNK(old_ls->st_mode)) return;
    struct stat cur_ls;
    if (lstat(path, &cur_ls) || !S_ISLNK(cur_ls.st_mode) || cur_ls.st_ino != old_ls->st_ino) return;
    int64_t old_ns = mtime_ns(old_ls), new_ns = mtime_ns(&cur_ls);
    if (old_ns == new_ns) return;
    char name[64];
    std::string parent = mark_key(path, &cur_ls, name, sizeof name);
    link_mark m;
    if (getxattr(parent.c_str(), name, &m, sizeof m) == (ssize_t)sizeof m && m.mtime_ns == old_ns &&
        (m.tag == TT_REPARSE_TAG_SYMLINK || m.tag == TAG_MOUNT_POINT)) {
        m.mtime_ns = new_ns;
        setxattr(parent.c_str(), name, &m, sizeof m, 0);
    }
    char rname[64];
    mark_key(path, &cur_ls, rname, sizeof rname, RTARGET_PREFIX);
    ssize_t n = getxattr(parent.c_str(), rname, nullptr, 0);
    if (n >= (ssize_t)sizeof(rtarget_hdr) && n <= 65536) {
        std::vector<uint8_t> buf((size_t)n);
        if (getxattr(parent.c_str(), rname, buf.data(), buf.size()) == n) {
            rtarget_hdr h; memcpy(&h, buf.data(), sizeof h);
            if (h.mtime_ns == old_ns && sizeof h + h.sub_len + h.print_len == (size_t)n) {
                h.mtime_ns = new_ns;
                memcpy(buf.data(), &h, sizeof h);
                setxattr(parent.c_str(), rname, buf.data(), buf.size(), 0);
            }
        }
    }
}
/* the link at path (ls: its lstat, NULL to lstat path) goes: its mark too */
void tt_link_mark_drop(const char *path, const struct stat *ls)
{
    struct stat own;
    if (!ls) { if (lstat(path, &own)) return; ls = &own; }
    if (!S_ISLNK(ls->st_mode) || ls->st_nlink > 1) return;
    char name[64], rname[64];
    std::string parent = mark_key(path, ls, name, sizeof name);
    mark_key(path, ls, rname, sizeof rname, RTARGET_PREFIX);
    removexattr(parent.c_str(), name);
    removexattr(parent.c_str(), rname);
}
/* the link from (ls: its lstat before a rename) is now also (copy) or only (move: renamed) the link to: its mark follows */
void tt_link_mark_copy(const char *from, const struct stat *ls, const char *to, bool move)
{
    bool dir = false;
    ULONG tag = tt_link_mark_get(from, ls, &dir);
    uint32_t rflags = 0; std::string rsub, rprint;
    bool has_rt = tt_link_rtarget_get(from, ls, &rflags, &rsub, &rprint);
    DWORD lattrs = 0;
    bool has_la = tt_link_attrs_get(from, ls, &lattrs);
    if (!tag && !has_rt && !has_la) return;
    if (move) {
        char a[64], b[64]; struct stat pa, pb;
        std::string fp = mark_key(from, ls, a, sizeof a), tp = mark_key(to, ls, b, sizeof b);
        if (!stat(fp.c_str(), &pa) && !stat(tp.c_str(), &pb) && pa.st_dev == pb.st_dev && pa.st_ino == pb.st_ino) return;   /* one directory: the mark stays */
    }
    if (tag) tt_link_mark_set(to, tag, dir);
    if (has_la) tt_link_attrs_set(to, nullptr, lattrs);
    if (has_rt) tt_link_rtarget_set(to, rflags, rsub, rprint);
    if (move) tt_link_mark_drop(from, ls);
}
/* the reparse tag of a link Windows sees as a reparse point (a link opened as itself, a directory or dangling one) */
ULONG tt_link_tag(const char *path)
{
    ULONG t = path ? tt_link_mark_get(path, nullptr, nullptr) : 0;
    return t ? t : TT_REPARSE_TAG_SYMLINK;
}
/* a link (ls: its lstat; kind and *st from tt_link_kind) as Windows lists it: REPARSE_POINT for a directory, dangling or
 * Windows-made link, else 0 (a host file link is its file). A Windows-made link is the kind it was made as: *st a
 * directory, or a file of size 0. *tag (optional): the reparse tag, 0 for none. */
DWORD tt_link_reparse(const char *path, const struct stat *ls, int kind, struct stat *st, ULONG *tag)
{
    bool dir = false;
    ULONG t = kind == TT_LINK_NONE || kind == TT_LINK_PLAIN ? 0 : tt_link_mark_get(path, ls, &dir);   /* prefix folders stay plain */
    if (t) {
        if (ls) *st = *ls;   /* keep the link's own timestamps/inode/mode, never the target's */
        st->st_mode = (dir ? S_IFDIR : S_IFREG) | (st->st_mode & 07777);
        st->st_size = st->st_blocks = 0;
    } else if (kind == TT_LINK_DIR || kind == TT_LINK_DANGLING) {
        t = TT_REPARSE_TAG_SYMLINK;
        if (kind == TT_LINK_DIR && ls) {
            *st = *ls;
            st->st_mode = S_IFDIR | (ls->st_mode & 07777);
            st->st_size = st->st_blocks = 0;
        }
    }
    if (tag) *tag = t;
    return t ? 0x400 : 0;
}
/* stat as Windows sees the last component (GetFileAttributes, NtQueryAttributesFile): a directory, dangling or
 * Windows-made symlink keeps 0x400 in *rp. One lstat for anything but a link. */
static int stat_win(const char *u, struct stat *st, DWORD *rp, tt_btime *birth)
{
    *rp = 0;
    if (birth ? tt_stat_birth(AT_FDCWD, u, AT_SYMLINK_NOFOLLOW, st, birth) : lstat(u, st)) return -1;
    if (!S_ISLNK(st->st_mode)) {
        extern bool tt_reparse_custom_get(dev_t dev, ino_t ino, ULONG *tag_out);
        if (tt_reparse_custom_get(st->st_dev, st->st_ino, nullptr)) *rp = 0x400u;
        return 0;
    }
    struct stat ls = *st;
    tt_btime lbirth = birth ? *birth : tt_btime(st->st_ctim);
    int k = link_kind(u, st, birth);
    if (k == TT_LINK_NONE) { errno = ENOENT; return -1; }   /* removed meanwhile */
    *rp = tt_link_reparse(u, &ls, k, st, nullptr);
    if (*rp && birth) *birth = lbirth;
    return 0;
}
#if TT_64
int tt_stat_win(const char *u, struct stat *st, DWORD *rp, struct timespec *birth) { return stat_win(u, st, rp, birth); }
#else
int tt_stat_win(const char *u, struct stat *st, DWORD *rp, tt_btime &birth) { return stat_win(u, st, rp, &birth); }
int tt_stat_win(const char *u, struct stat *st, DWORD *rp, struct timespec *birth)
{
    tt_btime b;
    const int r = stat_win(u, st, rp, &b);
    if (birth) *birth = { tt_time_sat(b.tv_sec), (long)b.tv_nsec };
    return r;
}
#endif
struct find_meta {
    char full_sbuf[512];
    std::string full_heap;
    const char *full_path = nullptr;   /* points to full_sbuf, full_heap.c_str(), or nullptr */
    tt_btime birth{};
    ULONG tag = 0;
    DWORD err = 0;   /* nothing found: why, 0 at the end of the list */
    bool is_pipe = false;
    bool skip_dos = false;
    uint8_t *dos_mode_ptr = nullptr;
};
struct find_pipe_item { std::string name; uint32_t cur_inst; };
struct find_pipe_state { std::vector<find_pipe_item> items; size_t pos = 0; };
static pthread_mutex_t find_pipe_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<tt_object *, find_pipe_state> *find_pipe_map;
static uint32_t find_pipe_count = 0;
extern void tt_pipe_enum(void (*cb)(const char *name, uint32_t cur_inst, uint32_t max_inst, void *ctx), void *ctx);
/* Win32 FindFirstFile mask conversion + FsRtlIsNameInExpression DOS wildcard matcher */
static std::string win32_find_mask(const char *pat)
{
    std::string s = pat ? pat : "";
    if (!s.empty() && s.back() == ' ') {
        while (!s.empty() && (s.back() == ' ' || s.back() == '.')) s.pop_back();
    } else if (!s.empty() && s.back() == '.') {
        while (!s.empty() && (s.back() == ' ' || s.back() == '.')) s.pop_back();
        s.push_back('.');
    }
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        char c = s[i];
        char nxt = (i + 1 < s.size()) ? s[i + 1] : '\0';
        if (c == '*' && nxt == '.') out.push_back('<');
        else if (c == '?') out.push_back('>');
        else if (c == '.' && (nxt == '*' || nxt == '?' || nxt == '\0')) out.push_back('"');
        else out.push_back(c);
    }
    if (out == "<\"*") out = "*";   /* PERF: "*.*" names everything, without a look at the names */
    return out;
}
/* PERF: most names of a large folder begin or end otherwise than the mask, "*.dll", "log*", and then neither they nor their short names need the
 * matcher (3,400 instructions each). tail: what follows the last wildcard of the mask */
static bool other_name(const char *mask, const char *tail, const char *name)
{
    auto plain = [](char c) { return (signed char)c > 0 && isalnum((unsigned char)c); };
    if (plain(mask[0]) && plain(name[0]) && tolower((unsigned char)mask[0]) != tolower((unsigned char)name[0])) return true;
    const char *dot = strrchr(tail, '.'), *ext = strrchr(name, '.');
    if (!dot || !dot[1]) return false;
    if (ext && ext > name) {   /* the short name has the first three characters of the extension, others than letters and digits perhaps changed */
        size_t n = 0;
        while (n < 3 && plain(ext[1 + n])) n++;
        if ((n < 3 && ext[1 + n]) || (strlen(dot + 1) == n && !strncasecmp(dot + 1, ext + 1, n))) return false;
    }
    for (const char *t : { tail, name }) for (; *t; t++) if (*t & 0x80) return false;   /* (letters beyond ASCII are the matcher's) */
    const size_t nt = strlen(tail), nn = strlen(name);
    return nn < nt || strcasecmp(name + nn - nt, tail);
}
static bool find_match_dos(const char *dir_path, const char *mask, const char *name)
{
    if (!strcmp(name, ".") || !strcmp(name, "..")) {
        bool wild = strpbrk(mask, "*?<>\"") != nullptr;
        return wild ? (tt_dos_wild_match_u8(mask, "", true, true) || tt_dos_wild_match_u8(mask, ".", true, true))
                    : tt_dos_wild_match_u8(mask, name, true, false);
    }
    if (tt_dos_wild_match_u8(mask, name, true, true)) return true;
    char sh[16];
    if (!tt_dos_short_approx(name, sh)) return false;
    if (!dir_path || !*dir_path || !strchr(mask, '~')) return tt_dos_wild_match_u8(mask, sh, true, true);
    if (mask[0] != '*' && mask[0] != '?' && mask[0] != '<' && mask[0] != '>' &&
        toupper((unsigned char)mask[0]) != (unsigned char)sh[0])
        return false;
    return tt_dir_short_name(dir_path, name, sh) && tt_dos_wild_match_u8(mask, sh, true, true);
}
/* What FindFirstFile found, in the order of the names (bug: in the order of the host file system), which no change of the folder disturbs. The program may
 * ask for the next one from two threads (bug: they shared one readdir). u.find.dir has it; tt_find_stream_destroy frees it. */
struct find_list {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    DIR *dir = nullptr;                /* not read yet: "." and ".." come first and may be all the program wants */
    int dfd = -1;                      /* O_PATH|O_DIRECTORY fd kept across FindNextFile for dirfd-relative statx */
    std::vector<std::string> names;
    size_t pos = 0;
    DWORD err = 0;                     /* the error that broke off the reading: told behind the names (bug: told as the end) */
    uint8_t dos_mode = 0;              /* FSR-5: 0 = check (learn ENOTSUP), 1 = skip user.DOSATTRIB getxattr, 2 = must check */
    ~find_list() { if (dir) closedir(dir); if (dfd >= 0) close(dfd); }
};
static void format_short_idx(const char *b6, const char *e3, unsigned idx, char out[16])
{
    char num[16];
    int nl = snprintf(num, sizeof num, "~%u", idx);
    size_t bl = strlen(b6);
    size_t maxb = (nl > 0 && nl < 8) ? (size_t)(8 - nl) : 0;
    if (bl > maxb) bl = maxb;
    if (e3[0]) snprintf(out, 16, "%.*s%s.%s", (int)bl, b6, num, e3);
    else snprintf(out, 16, "%.*s%s", (int)bl, b6, num);
}
static void find_read(const tt_object *o, find_list &l)
{
    const char *path = o->u.find.dirpath, *mask = o->u.find.pattern, *tail = mask + strlen(mask);
    while (tail > mask && !strchr("*?<>\"", tail[-1])) tail--;
    if (strchr(mask, '~')) {
        /* Build exact per-directory 8.3 short names once from this readdir pass (O(N log N), zero per-entry CiDirCache lookups). */
        struct short_cand { std::string fold, name; char b6[7], e3[4]; bool matched, hidden; };
        std::vector<short_cand> cands;
        std::unordered_set<std::string> taken;
        auto lower_ascii = [](const char *s) {
            std::string r(s);
            for (char &c : r) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            return r;
        };
        while (struct dirent *e = tt_readdir(l.dir)) {
            const char *n = e->d_name;
            if (n[0] == '.' && (!n[1] || (n[1] == '.' && !n[2]))) continue;
            const size_t nlen = strlen(n);
            if (nlen <= 12 && strchr(n, '~')) taken.insert(lower_ascii(n));
            const bool direct = !strchr(n, '\\') && tt_dos_wild_match_u8(mask, n, true, true);
            bool hidden = false;
            bool hidden_known = false;
            if (direct) {
                hidden = tt_dir_hides(path, e);
                hidden_known = true;
                if (!hidden) l.names.push_back(n);
            }
            char approx[16];
            if (!tt_dos_short_approx(n, approx)) continue;
            short_cand c{};
            c.fold = tt_name_fold(n, nlen);
            c.name.assign(n, nlen);
            c.matched = direct;
            c.hidden = hidden_known ? hidden : (strchr(n, '\\') != nullptr || tt_dir_hides(path, e));
            const char *dot = strchr(approx, '.');
            const size_t b_end = (dot ? (size_t)(dot - approx) : strlen(approx)) - 2u;
            memcpy(c.b6, approx, b_end); c.b6[b_end] = '\0';
            if (dot) { size_t el = strlen(dot + 1); if (el > 3) el = 3; memcpy(c.e3, dot + 1, el); c.e3[el] = '\0'; }
            cands.push_back(std::move(c));
        }
        l.err = tt_errno_to_win(errno);
        closedir(l.dir);
        l.dir = nullptr;
        std::sort(cands.begin(), cands.end(), [](const short_cand &a, const short_cand &b) {
            return a.fold != b.fold ? a.fold < b.fold : a.name < b.name;
        });
        std::unordered_map<std::string, unsigned> last;
        for (const short_cand &c : cands) {
            unsigned &idx = last[std::string(c.b6) + '.' + c.e3];
            char sh[16];
            for (;;) {
                format_short_idx(c.b6, c.e3, ++idx, sh);
                if (taken.insert(lower_ascii(sh)).second) break;
            }
            if (!c.matched && !c.hidden && tt_dos_wild_match_u8(mask, sh, true, true)) l.names.push_back(c.name);
        }
        tt_dir_sort(l.names);
        return;
    }
    while (struct dirent *e = tt_readdir(l.dir)) {
        const char *n = e->d_name;
        if (n[0] == '.' && (!n[1] || (n[1] == '.' && !n[2]))) continue;
        if (other_name(mask, tail, n) || !find_match_dos(path, mask, n) || tt_dir_hides(path, e)) continue;
        if (!strchr(n, '\\')) l.names.push_back(n);   /* no Windows path names it: "..\\.." would lead a program's delete elsewhere */
    }
    l.err = tt_errno_to_win(errno);
    closedir(l.dir);
    l.dir = nullptr;
    tt_dir_sort(l.names);
}
/* an entry found: its name, stat and the find_meta details fill_find_meta reads; false: it is gone */
static bool find_entry(tt_object *o, int dfd, const std::string &d_name, char *name, size_t n, struct stat *st, find_meta &m)
{
    name[d_name.copy(name, n - 1)] = 0;
    const char *dp = o->u.find.dirpath;
    const size_t dlen = strlen(dp), nlen = d_name.size();
    const size_t need = dlen + 1u + nlen + 1u;
    if (need <= sizeof m.full_sbuf) {
        memcpy(m.full_sbuf, dp, dlen);
        m.full_sbuf[dlen] = '/';
        memcpy(m.full_sbuf + dlen + 1u, d_name.data(), nlen + 1u);
        m.full_path = m.full_sbuf;
    } else {
        m.full_heap.reserve(need - 1u);
        m.full_heap.assign(dp, dlen);
        m.full_heap.push_back('/');
        m.full_heap.append(d_name);
        m.full_path = m.full_heap.c_str();
    }
    m.tag = 0;
    m.is_pipe = false;
    if (tt_stat_birth(dfd >= 0 ? dfd : AT_FDCWD, dfd >= 0 ? d_name.c_str() : m.full_path, AT_SYMLINK_NOFOLLOW, st, &m.birth)) {
        if (errno == ENOENT) return false;
        memset(st, 0, sizeof *st); m.birth = st->st_ctim;
    } else if (S_ISLNK(st->st_mode)) {   /* a dangling one: the link */
        struct stat ls = *st;
        tt_btime lbirth = m.birth;
        if (tt_link_reparse(m.full_path, &ls, link_kind(m.full_path, st, &m.birth), st, &m.tag))
            m.birth = lbirth;
    }
    if (S_ISSOCK(st->st_mode)) m.tag = 0x80000023u /* IO_REPARSE_TAG_AF_UNIX */;
    return true;
}
static bool find_next(tt_object *o, char *name, size_t n, struct stat *st, find_meta &m)
{
    m.full_heap.clear();
    m.full_path = nullptr;
    m.birth = {};
    m.tag = 0;
    m.err = 0;
    m.is_pipe = false;
    m.skip_dos = false;
    m.dos_mode_ptr = nullptr;
    if (__atomic_load_n(&find_pipe_count, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock l(find_pipe_lock);
        if (find_pipe_map) {
            auto it = find_pipe_map->find(o);
            if (it != find_pipe_map->end()) {
                if (it->second.pos >= it->second.items.size()) return false;
                const find_pipe_item &item = it->second.items[it->second.pos++];
                snprintf(name, n, "%s", item.name.c_str());
                memset(st, 0, sizeof *st);
                st->st_size = (off_t)item.cur_inst;
                m.is_pipe = true;
                return true;
            }
        }
    }
    auto *l = (find_list *)o->u.find.dir;   /* (none: a FindFirstStreamW handle) */
    while (l) {
        std::string next;
        int dfd = -1;
        {
            tt::SysvScopedLock lk(l->lock);
            if (l->pos == l->names.size() && l->dir) { l->names.clear(); l->pos = 0; find_read(o, *l); }
            if (l->pos == l->names.size()) { m.err = l->err; return false; }
            next = std::move(l->names[l->pos++]);
            dfd = l->dfd;
        }
        if (find_entry(o, dfd, next, name, n, st, m)) {
            const uint8_t dm = __atomic_load_n(&l->dos_mode, __ATOMIC_RELAXED);
            m.skip_dos = (dm == 1);
            m.dos_mode_ptr = dm == 0 ? &l->dos_mode : nullptr;
            return true;
        }
    }
    return false;
}
static void fill_find_meta(WIN32_FIND_DATAA *fd, const char *name, const struct stat *st, find_meta &m)
{
    memset(fd, 0, sizeof *fd);
    if (m.is_pipe) {
        fd->dwFileAttributes = 0x80 /* FILE_ATTRIBUTE_NORMAL */;
        fd->nFileSizeLow = (DWORD)st->st_size;
        return;
    }
    extern DWORD tt_file_attrs_from_stat_ex(const struct stat *st, const char *name, const char *full, tt_btime *birth, bool skip_dos_xattr, int *no_xattr_out);
    int no_xattr = 0;
    fd->dwFileAttributes = tt_file_attrs_from_stat_ex(st, name, m.full_path ? m.full_path : "", &m.birth, m.skip_dos, m.dos_mode_ptr ? &no_xattr : nullptr);
    if (no_xattr && m.dos_mode_ptr) __atomic_store_n(m.dos_mode_ptr, 1, __ATOMIC_RELAXED);
    if (m.full_path && *m.full_path && m.tag) { fd->dwFileAttributes |= 0x400 /* REPARSE_POINT */; fd->dwReserved0 = m.tag; }
    unix_to_ft(&m.birth, &fd->ftCreationTime); unix_to_ft(&tt_atime(*st, m.birth), &fd->ftLastAccessTime); unix_to_ft(&tt_mtime(*st, m.birth), &fd->ftLastWriteTime);
    uint64_t sz = S_ISDIR(st->st_mode) ? 0 : (uint64_t)st->st_size;
    fd->nFileSizeHigh = (DWORD)(sz >> 32); fd->nFileSizeLow = (DWORD)sz;
}
/* the name in the file functions' code page (characters it lacks become best fit or '?', as on Windows) */
static void fill_find_a(WIN32_FIND_DATAA *fd, const char *name, const struct stat *st, find_meta &m)
{
    fill_find_meta(fd, name, st, m);
    if (tt_cp_is_utf8(tt_file_cp())) snprintf(fd->cFileName, MAX_PATH, "%s", name);
    else { tt::A16 w(name, -1, 65001); int k = w.c_str() ? tt_utf16_to_mb(tt_file_cp(), w, -1, fd->cFileName, MAX_PATH) : -1; if (k < 0) fd->cFileName[MAX_PATH - 1] = 0; }
}
static void fill_find_w(WIN32_FIND_DATAW *fd, const char *name, const struct stat *st, find_meta &m)
{
    WIN32_FIND_DATAA a; fill_find_meta(&a, name, st, m);
    memset(fd, 0, sizeof *fd);
    memcpy(fd, &a, offsetof(WIN32_FIND_DATAA, cFileName));
    extern int tt_wtf8_to_utf16(const char *s, int slen, WCHAR *out, int outlen);
    tt_wtf8_to_utf16(name, -1, fd->cFileName, MAX_PATH - 1);
}

/* FindFirstFile on a device name: no search but the special handle 1 (FindNextFile has nothing more, FindClose
 * succeeds), one entry, the name as given, the attributes of an empty file (Windows) */
#define FIND_DEVICE_HANDLE ((HANDLE)1)
static bool find_device(const char *wpat, char *name, size_t n, bool *is_dev)
{
    char dev[8];
    *is_dev = false;
    int kind = tt_path_device(wpat, dev);
    if (!kind) return false;
    *is_dev = true;
    if (kind == TT_PATH_DEVICE_NODIR) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return false; }
    const char *c = wpat;
    for (const char *q = wpat; *q; q++) if (*q == '\\' || *q == '/' || (*q == ':' && q == wpat + 1)) c = q + 1;
    size_t l = 0;
    while (c[l] && c[l] != '.' && c[l] != ':' && c[l] != ' ' && l + 1 < n) { name[l] = c[l]; l++; }
    name[l] = 0;
    return true;
}
/* (its "." and ".." are in no listing) */
static bool is_drive_root_dir(const char *dp)
{
    if (!dp || !*dp) return false;
    if (!strcmp(dp, "/")) return true;
    if (!tt_prefix || !*tt_prefix) return false;
    size_t plen = strlen(tt_prefix);
    while (plen > 1 && tt_prefix[plen - 1] == '/') plen--;
    if (strncmp(dp, tt_prefix, plen) != 0 || dp[plen] != '/') return false;
    const char *r = dp + plen;
    while (*r == '/') r++;
    if (!strcmp(r, "drive_c") || !strcmp(r, "drive_c/")) return true;
    if (!strncmp(r, "dosdevices/", 11) && r[11] && r[12] == ':' && (!r[13] || (r[13] == '/' && !r[14]))) return true;
    return false;
}
/* A literal name pat in the folder ud: probe ud + "/" + pat directly (one lstat, falling back to tt_resolve_comp_in_dir
 * on ENOENT) instead of re-running tt_win_to_unix_ex. false: links (a case alias is left out of listings), trailing
 * dot/space, or a name whose case differs beyond ASCII take the scan. found: the name on disk, empty: there is none. */
static bool find_literal(const char *ud, const std::string &pat, std::string &found)
{
    if (!ud || !*ud || pat.empty() || pat.size() > NAME_MAX) return false;
    if (pat.back() == '.' || pat.back() == ' ') return false;
    size_t dl = strlen(ud);
    while (dl > 1 && ud[dl - 1] == '/') dl--;
    auto join_lstat = [&](const char *name, size_t nl, struct stat *st) -> int {
        const size_t sep = (dl == 1 && ud[0] == '/') ? 0u : 1u;
        const size_t need = dl + sep + nl + 1;
        char sbuf[512];
        char *buf = need <= sizeof sbuf ? sbuf : (char *)malloc(need);
        if (!buf) { errno = ENOMEM; return -1; }
        memcpy(buf, ud, dl);
        if (sep) buf[dl] = '/';
        memcpy(buf + dl + sep, name, nl + 1);
        int r = lstat(buf, st);
        int e = errno;
        if (buf != sbuf) free(buf);
        errno = e;
        return r;
    };
    struct stat st;
    char matched[NAME_MAX + 1];
    const char *disk_name = nullptr;
    size_t disk_len = 0;
    if (join_lstat(pat.c_str(), pat.size(), &st) == 0) {
        disk_name = pat.c_str();
        disk_len = pat.size();
    } else if (errno == ENOTDIR) {
        return true;
    } else if (errno == ENOENT) {
        if (!tt_resolve_comp_in_dir(ud, pat.c_str(), pat.size(), matched))
            return true;   /* definitively absent */
        if (strcasecmp(matched, pat.c_str()) != 0)
            return false;  /* non-ASCII case mismatch: take the directory scan */
        disk_len = strlen(matched);
        if (join_lstat(matched, disk_len, &st) != 0)
            return errno == ENOENT || errno == ENOTDIR;
        disk_name = matched;
    } else {
        return false;
    }
    struct dirent de = {};
    de.d_type = S_ISDIR(st.st_mode) ? DT_DIR : S_ISREG(st.st_mode) ? DT_REG : S_ISLNK(st.st_mode) ? DT_LNK : DT_UNKNOWN;
    const bool hidden = disk_len < sizeof de.d_name && (memcpy(de.d_name, disk_name, disk_len + 1), tt_dir_hides(ud, &de));
    if (hidden) {
        if (S_ISLNK(st.st_mode)) return false;   /* case-alias symlink: scan so real target casing is returned */
        return true;
    }
    found.assign(disk_name, disk_len);
    return true;
}
static tt_object *find_open(const char *wpat)
{
    auto slash = [](char c) { return c == '\\' || c == '/'; };
    if (slash(wpat[0]) && slash(wpat[1]) && (wpat[2] == '.' || wpat[2] == '?') && slash(wpat[3]) &&
        !strncasecmp(wpat + 4, "pipe", 4) && slash(wpat[8])) {
        std::string mask = win32_find_mask(wpat + 9);
        find_pipe_state st;
        struct pctx { const char *mask; std::vector<find_pipe_item> *out; };
        pctx pc = { mask.c_str(), &st.items };
        tt_pipe_enum([](const char *nm, uint32_t cur, uint32_t, void *v) {
            pctx *p = (pctx *)v;
            if (find_match_dos(nullptr, p->mask, nm) && tt::try_vec_grow(*p->out, p->out->size() + 1u))
                p->out->push_back({ nm, cur });
        }, &pc);
        std::sort(st.items.begin(), st.items.end(), [](const find_pipe_item &a, const find_pipe_item &b) {
            return strcasecmp(a.name.c_str(), b.name.c_str()) < 0;
        });
        tt_object *o = tt_object_new(TT_OBJ_FIND);
        if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        bool inserted = false;
        {
            tt::SysvScopedLock l(find_pipe_lock);
            if (!find_pipe_map) find_pipe_map = new (std::nothrow) std::unordered_map<tt_object *, find_pipe_state>();
            if (find_pipe_map && tt::try_hash_insert_probe(*find_pipe_map)) {
                if (find_pipe_map->emplace(o, std::move(st)).second)
                    __atomic_add_fetch(&find_pipe_count, 1, __ATOMIC_RELEASE);
                inserted = true;
            }
        }
        if (!inserted) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        return o;
    }
    /* ".", ".." and a bare "X:" name the folder their full path leads to (Windows splits the full path: "C:" in
     * C:\Windows finds "Windows"; "." in C:\ is the root "C:\", whose empty name matches nothing: ERROR_FILE_NOT_FOUND);
     * a "\\" without a server is no name */
    const char *last = wpat;
    for (const char *q = wpat; *q; q++) if (*q == '\\' || *q == '/' || (*q == ':' && q == wpat + 1)) last = q + 1;
    std::string resolved;
    bool bare_drive = isalpha((unsigned char)wpat[0]) && wpat[1] == ':' && !wpat[2];
    if (bare_drive || !strcmp(last, ".") || !strcmp(last, "..")) {
        resolved = full_path_str(wpat);
        if (bare_drive && resolved.size() > 3 && resolved.back() == '\\') resolved.pop_back();
        if (!resolved.empty()) wpat = resolved.c_str();
    }
    if (slash(wpat[0]) && slash(wpat[1]) && (!wpat[2] || slash(wpat[2]))) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return NULL; }
    std::string tmp(wpat);
    size_t sep_pos = tmp.find_last_of("\\/");
    std::string dir, pat;
    /* "\x" is in the current drive's root, "C:x" in drive C:'s current directory (bug: the host's / and ".") */
    if (sep_pos == 0) {
        char *cw = tt_cwd_get();
        bool drv = cw && isalpha((unsigned char)cw[0]) && cw[1] == ':';
        dir = std::string(1, drv ? cw[0] : 'C') + ":\\";
        free(cw);
        pat = tmp.substr(1);
    } else if (sep_pos != std::string::npos) {
        dir = tmp.substr(0, sep_pos);
        pat = tmp.substr(sep_pos + 1);
        size_t dl = dir.size();
        bool pfx = dl >= 4 && slash(dir[0]) &&
                   ((slash(dir[1]) && (dir[2] == '?' || dir[2] == '.')) || (dir[1] == '?' && dir[2] == '?')) &&
                   slash(dir[3]);
        bool need_sep = (dl == 2 && dir[1] == ':') ||
                        (pfx && dl == 6 && isalpha((unsigned char)dir[4]) && dir[5] == ':') ||
                        (pfx && dl == 48 && !strncasecmp(dir.c_str() + 4, "Volume{", 7) && dir[47] == '}');
        if (need_sep) dir.push_back('\\');
    } else if (tmp.size() >= 2 && isalpha((unsigned char)tmp[0]) && tmp[1] == ':') {
        pat = tmp.substr(2);
        dir = tmp.substr(0, 2);
    } else {
        pat = tmp;
        dir = ".";
    }
    bool is_unc = (slash(wpat[0]) && slash(wpat[1]) && wpat[2] != '.' && wpat[2] != '?') ||
                  (slash(wpat[0]) && slash(wpat[1]) && (wpat[2] == '?' || wpat[2] == '.') && slash(wpat[3]) &&
                   (!strncasecmp(wpat + 4, "UNC\\", 4) || !strncasecmp(wpat + 4, "UNC/", 4)));
    struct stat ds;
    int dstate = 0;
    char *ud = tt_win_to_unix_ex(dir.c_str(), nullptr, 0, &ds, &dstate);
    const std::string q = win32_find_mask(pat.c_str());
    /* a name without a wildcard, forbidden Win32 name char (':', '|', <0x20), or '~' a short name could match,
     * in a folder that does not fold the case (only the listing has the on-disk casing there) */
    bool pat_ok = !pat.empty() && pat != "." && pat != "..";
    if (pat_ok)
        for (unsigned char ch : pat)
            if (ch < 0x20 || ch == '*' || ch == '?' || ch == '<' || ch == '>' || ch == '"' || ch == '~' || ch == ':' || ch == '|') { pat_ok = false; break; }
    const bool literal = q == pat && pat_ok;
    const bool plain_dir = dstate == 1 && S_ISDIR(ds.st_mode), known = literal && plain_dir && exact_dir_known(exact_dir_key(ds));
    std::string found;
    bool settled = known && find_literal(ud, pat, found);
    DIR *d = ud && !settled ? opendir(ud) : nullptr;
    if (!d && !settled) {
        DWORD err = !ud ? (is_unc ? 53 /* ERROR_BAD_NETPATH */ : ERROR_PATH_NOT_FOUND)
                        : (errno == ENOTDIR ? 267 /* ERROR_DIRECTORY */ : errno == ENOENT ? ERROR_PATH_NOT_FOUND : tt_errno_to_win(errno));
        err = name_error((dir + "\\x").c_str(), err);   /* every component of dir as a folder ("C:\a:b\*") */
        extern bool tt_reparse_bad_target_status(const char *unix_path, NTSTATUS *st_out);   /* file_reparse.cpp */
        if (NTSTATUS st; ud && tt_reparse_bad_target_status(ud, &st) && st == (NTSTATUS)0xC0000033)
            err = 123 /* ERROR_INVALID_NAME: a junction whose target is no NT path (sweep130 reparse.junction_target.*) */;
        if (__builtin_expect(tt_syscall_record, 0) && (tt_debug >= 2 || tt_trace_syscalls)) {
            static uint32_t fff_n;
            if (__atomic_fetch_add(&fff_n, 1, __ATOMIC_RELAXED) < 2000)
                tt_log("FindFirstFile(%s -> %s) opendir failed: %u\n", wpat, ud ? ud : "(null)", (unsigned)err);
        }
        tt_set_last_error(err);
        free(ud);
        return NULL;
    }
    tt_object *o = tt_object_new(TT_OBJ_FIND);
    if (!o) { if (d) closedir(d); free(ud); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    auto *l = new (std::nothrow) find_list;
    if (!l) { if (d) closedir(d); free(ud); tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    l->dir = d;
    if (d) {
        extern uint8_t tt_dir_dosattrib_mode(int dirfd);
        l->dos_mode = tt_dir_dosattrib_mode(dirfd(d));
    }
    o->u.find.dir = l; o->u.find.dirpath = ud;
    o->u.find.pattern = strdup(q.c_str());
    if (!o->u.find.pattern) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (d && literal && !known) {
        const bool exact = tt_dir_case_exact(dirfd(d));
        if (exact && plain_dir) exact_dir_keep(ds, dirfd(d));
        char is[NAME_MAX + 1];
        extern int tt_dir_spelling(const char *dir_path, int fd, const std::string &comp, char out[NAME_MAX + 1]);   /* process_env.cpp */
        /* where the file system ignores the case, the kept list knows how the name is written (bug: each search read the whole folder) */
        const int spelled = exact ? 1 : tt_dir_spelling(ud, dirfd(d), pat, is);
        settled = spelled >= 0 && find_literal(ud, pat, found);
        if (!exact && settled && found.empty() == (spelled == 1)) settled = false;   /* it came or went just now */
        else if (!exact && settled && spelled == 1) found = is;
        if (settled) { closedir(d); l->dir = nullptr; }
        else found.clear();
    }
    if (l->dir) l->dfd = openat(dirfd(l->dir), ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (!found.empty()) l->names.push_back(std::move(found));   /* none: ERROR_FILE_NOT_FOUND */
    if (l->dir && !is_drive_root_dir(ud)) for (const char *dot : { ".", ".." }) if (find_match_dos(ud, o->u.find.pattern, dot)) l->names.push_back(dot);
    return o;
}
/* nothing matched: a pattern no Windows name can match (':', '|', a control character: "cc:foo") is ERROR_INVALID_NAME */
static DWORD find_none_error(const tt_object *o)
{
    for (const char *p = o->u.find.pattern; p && *p; p++)
        if (*p == ':' || *p == '|' || (unsigned char)*p < 0x20) return 123 /* ERROR_INVALID_NAME */;
    return ERROR_FILE_NOT_FOUND;
}
/* the find handle; takes o's reference (handle table full: released, ERROR_NOT_ENOUGH_MEMORY) */
static HANDLE find_handle(tt_object *o)
{
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    return h;
}
static WINAPI HANDLE tt_FindFirstFileA(LPCSTR pat, WIN32_FIND_DATAA *fd)
{
    tt::KeepErrno ke;
    if (!pat) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    std::string pat_s;
    bool oom = false;
    if (!tt_peek_guest_astr(pat, pat_s, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return INVALID_HANDLE_VALUE;
    }
    if (pat_s.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    if (!fd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (!tt_mem_writable(fd, sizeof *fd)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    tt::AU u8pat(pat_s.c_str(), tt_file_cp());
    if (!u8pat.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    char name[NAME_MAX + 1]; struct stat st; find_meta fm;
    bool dev;
    if (find_device(u8pat, name, sizeof name, &dev)) {
        WIN32_FIND_DATAA local_fd;
        memset(&st, 0, sizeof st);
        fill_find_a(&local_fd, name, &st, fm);
        local_fd.dwFileAttributes = FILE_ATTRIBUTE_ARCHIVE;
        memset(&local_fd.ftCreationTime, 0, 3 * sizeof(FILETIME));
        if (!tt_poke_copy(fd, &local_fd, sizeof local_fd)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
        return FIND_DEVICE_HANDLE;
    }
    if (dev) return INVALID_HANDLE_VALUE;
    tt::Ref o(find_open(u8pat));
    if (!o) return INVALID_HANDLE_VALUE;
    if (!find_next(o.get(), name, sizeof name, &st, fm)) {
        if (__builtin_expect(tt_syscall_record, 0) && (tt_debug >= 2 || tt_trace_syscalls)) {
            static uint32_t fff_e;
            if (__atomic_fetch_add(&fff_e, 1, __ATOMIC_RELAXED) < 2000)
                tt_log("FindFirstFileA(%s) no match (dir=%s pat=%s)\n", (const char *)u8pat, o->u.find.dirpath ? o->u.find.dirpath : "(null)", o->u.find.pattern ? o->u.find.pattern : "(null)");
        }
        tt_set_last_error(fm.err ? fm.err : find_none_error(o.get()));
        return INVALID_HANDLE_VALUE;
    }
    WIN32_FIND_DATAA local_fd;
    fill_find_a(&local_fd, name, &st, fm);
    if (!tt_poke_copy(fd, &local_fd, sizeof local_fd)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return INVALID_HANDLE_VALUE;
    }
    return find_handle(o.release());
}
extern void tt_code_name(const void *pc, char *out, size_t n);
extern void tt_format_stack_callers(char *out, size_t cap, int max_frames);
static __attribute__((noinline, cold)) void log_fff_nomatch(const char *pat, const char *dir, const char *fpat, const void *caller)
{
    char c[96], chain[768];
    tt_code_name(caller, c, sizeof c);
    tt_format_stack_callers(chain, sizeof chain, 10);
    tt_log("FindFirstFileW(%s) no match (dir=%s pat=%s) from %s%s%s%s\n",
           pat, dir ? dir : "(null)", fpat ? fpat : "(null)", c,
           chain[0] ? " [" : "", chain, chain[0] ? "]" : "");
}
static __attribute__((noinline, cold)) void log_fff_match(const char *pat, const char *name, const void *caller)
{
    char c[96], chain[768];
    tt_code_name(caller, c, sizeof c);
    tt_format_stack_callers(chain, sizeof chain, 10);
    tt_log("FindFirstFileW(%s) -> %s from %s%s%s%s\n",
           pat, name, c, chain[0] ? " [" : "", chain, chain[0] ? "]" : "");
}
static WINAPI HANDLE find_first_file_w(LPCWSTR pat, WIN32_FIND_DATAW *fd, const void *caller)
{
    tt::KeepErrno ke;
    if (!pat) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    std::u16string pat_s;
    bool oom = false;
    if (!tt_peek_guest_wstr(pat, pat_s, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return INVALID_HANDLE_VALUE;
    }
    if (pat_s.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    if (!fd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (!tt_mem_writable(fd, sizeof *fd)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
    tt::U8 u8pat((const WCHAR *)pat_s.c_str());
    if (!u8pat.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    char name[NAME_MAX + 1]; struct stat st; find_meta fm;
    bool dev;
    if (find_device(u8pat, name, sizeof name, &dev)) {
        WIN32_FIND_DATAW local_fd;
        memset(&st, 0, sizeof st);
        fill_find_w(&local_fd, name, &st, fm);
        local_fd.dwFileAttributes = FILE_ATTRIBUTE_ARCHIVE;
        memset(&local_fd.ftCreationTime, 0, 3 * sizeof(FILETIME));
        if (!tt_poke_copy(fd, &local_fd, sizeof local_fd)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return INVALID_HANDLE_VALUE; }
        return FIND_DEVICE_HANDLE;
    }
    if (dev) return INVALID_HANDLE_VALUE;
    tt::Ref o(find_open(u8pat));
    if (!o) {
        if (__builtin_expect(tt_debug >= 1, 0)) {
            extern WINAPI void tt_diag_note_activity(const char *kind, const char *path, DWORD access, DWORD disp, uint32_t status);
            DWORD e = tt_get_last_error();
            tt_diag_note_activity("find-err", u8pat.c_str(), 0, 0, (uint32_t)e);
            tt_set_last_error(e);
        }
        return INVALID_HANDLE_VALUE;
    }
    if (!find_next(o.get(), name, sizeof name, &st, fm)) {
        DWORD err = fm.err ? fm.err : find_none_error(o.get());
        if (__builtin_expect(tt_syscall_record, 0)) {
            extern WINAPI void tt_diag_note_activity(const char *kind, const char *path, DWORD access, DWORD disp, uint32_t status);
            if (tt_debug >= 1) tt_diag_note_activity("find-err", u8pat.c_str(), 0, 0, (uint32_t)err);
            static uint32_t fff_e;
            uint32_t cap = (tt_debug >= 2 || tt_trace_syscalls) ? 2000u : 256u;
            if (__atomic_fetch_add(&fff_e, 1, __ATOMIC_RELAXED) < cap)
                log_fff_nomatch(u8pat.c_str(), o->u.find.dirpath, o->u.find.pattern, caller);
        }
        tt_set_last_error(err);
        return INVALID_HANDLE_VALUE;
    }
    if (__builtin_expect(tt_debug >= 1, 0)) {
        extern WINAPI void tt_diag_note_activity(const char *kind, const char *path, DWORD access, DWORD disp, uint32_t status);
        tt_diag_note_activity("find", u8pat.c_str(), 0, 0, 0);
        static uint32_t fff_ok;
        if (__atomic_fetch_add(&fff_ok, 1, __ATOMIC_RELAXED) < 64u)
            log_fff_match(u8pat.c_str(), name, caller);
    }
    WIN32_FIND_DATAW local_fd;
    fill_find_w(&local_fd, name, &st, fm);
    if (!tt_poke_copy(fd, &local_fd, sizeof local_fd)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return INVALID_HANDLE_VALUE;
    }
    return find_handle(o.release());
}
static WINAPI HANDLE tt_FindFirstFileW(LPCWSTR pat, WIN32_FIND_DATAW *fd)
{
    return find_first_file_w(pat, fd, __builtin_return_address(0));
}
static WINAPI HANDLE tt_FindFirstFileExW(LPCWSTR pat, int lvl, WIN32_FIND_DATAW *fd, int op, void *f, DWORD flags)
{
    (void)f;
    if (lvl < 0 || lvl > 1 || op < 0 || op > 2 || (flags & ~7u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (op == 2 /* FindExSearchLimitToDevices */) { tt_set_last_error(ERROR_NOT_SUPPORTED); return INVALID_HANDLE_VALUE; }
    return find_first_file_w(pat, fd, __builtin_return_address(0));
}
static WINAPI HANDLE tt_FindFirstFileExA(LPCSTR pat, int lvl, WIN32_FIND_DATAA *fd, int op, void *f, DWORD flags)
{
    (void)f;
    if (lvl < 0 || lvl > 1 || op < 0 || op > 2 || (flags & ~7u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (op == 2 /* FindExSearchLimitToDevices */) { tt_set_last_error(ERROR_NOT_SUPPORTED); return INVALID_HANDLE_VALUE; }
    return tt_FindFirstFileA(pat, fd);
}
static WINAPI BOOL tt_FindNextFileA(HANDLE h, WIN32_FIND_DATAA *fd)
{
    tt::KeepErrno ke;
    if (h == FIND_DEVICE_HANDLE) { tt_set_last_error(ERROR_NO_MORE_FILES); return FALSE; }
    tt::Ref o = tt::handle(h, TT_OBJ_FIND);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!fd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(fd, sizeof *fd)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    char name[NAME_MAX + 1]; struct stat st; find_meta fm;
    bool ok = find_next(o.get(), name, sizeof name, &st, fm);
    if (!ok) { tt_set_last_error(fm.err ? fm.err : ERROR_NO_MORE_FILES); return FALSE; }
    WIN32_FIND_DATAA local_fd;
    fill_find_a(&local_fd, name, &st, fm);
    if (!tt_poke_copy(fd, &local_fd, sizeof local_fd)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_FindNextFileW(HANDLE h, WIN32_FIND_DATAW *fd)
{
    tt::KeepErrno ke;
    if (h == FIND_DEVICE_HANDLE) { tt_set_last_error(ERROR_NO_MORE_FILES); return FALSE; }
    tt::Ref o = tt::handle(h, TT_OBJ_FIND);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!fd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(fd, sizeof *fd)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    char name[NAME_MAX + 1]; struct stat st; find_meta fm;
    bool ok = find_next(o.get(), name, sizeof name, &st, fm);
    if (!ok) { tt_set_last_error(fm.err ? fm.err : ERROR_NO_MORE_FILES); return FALSE; }
    WIN32_FIND_DATAW local_fd;
    fill_find_w(&local_fd, name, &st, fm);
    if (!tt_poke_copy(fd, &local_fd, sizeof local_fd)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
extern WINAPI tt_object *tt_handle_get_ms(HANDLE h, int type, DWORD *access_out);   /* sync.cpp */
extern WINAPI void tt_object_destroy_ms(tt_object *o);                              /* sync.cpp */
static WINAPI __attribute__((noinline, cold)) BOOL find_close_fail_ms(HANDLE h, bool had_obj)
{
    /* Windows FindClose checks INVALID_HANDLE_VALUE -> ERROR_INVALID_HANDLE and dereferences the find pointer under SEH -> ERROR_NOACCESS */
    bool inv = h == INVALID_HANDLE_VALUE || had_obj || (bool)tt::handle(h, 0);
    tt_set_last_error(inv ? ERROR_INVALID_HANDLE : ERROR_NOACCESS);
    return FALSE;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_FindClose(HANDLE h)
{
    if (__builtin_expect(h == FIND_DEVICE_HANDLE, 0)) return TRUE;
    tt_object *o = tt_handle_get_ms(h, TT_OBJ_FIND, nullptr);
    if (__builtin_expect(!o, 0)) return find_close_fail_ms(h, false);
    bool closed = tt_handle_close_if_ms(h, o);
    if (__builtin_expect(__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0, 0)) tt_object_destroy_ms(o);
    if (__builtin_expect(!closed, 0)) return find_close_fail_ms(h, true);
    return TRUE;
}

/* FindFirstStreamW / FindNextStreamW: enumerate the unnamed data stream "::$DATA" (regular files) plus
 * any named ADS sidecar streams ":<name>:$DATA" stored alongside the base file. */
struct WIN32_FIND_STREAM_DATA_ { LONGLONG StreamSize; WCHAR cStreamName[MAX_PATH + 36]; };
struct find_stream_state {
    std::vector<std::pair<int64_t, std::u16string>> items;
    size_t next = 0;
};
static pthread_mutex_t find_stream_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<tt_object *, find_stream_state> *find_stream_map;

void tt_find_stream_destroy(tt_object *o)
{
    if (!o) return;
    if (__atomic_load_n(&find_pipe_count, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock l(find_pipe_lock);
        if (find_pipe_map && find_pipe_map->erase(o)) __atomic_sub_fetch(&find_pipe_count, 1, __ATOMIC_RELEASE);
    }
    delete (find_list *)o->u.find.dir;
    o->u.find.dir = nullptr;
    tt::SysvScopedLock l(find_stream_lock);
    if (find_stream_map) find_stream_map->erase(o);
}

static void fill_stream_data(WIN32_FIND_STREAM_DATA_ *d, LONGLONG sz, const std::u16string &name)
{
    memset(d, 0, sizeof *d);
    d->StreamSize = sz;
    size_t n = std::min<size_t>(name.size(), (sizeof d->cStreamName / sizeof(WCHAR)) - 1);
    for (size_t i = 0; i < n; i++) d->cStreamName[i] = (WCHAR)name[i];
    d->cStreamName[n] = 0;
}

static WINAPI HANDLE tt_FindFirstStreamW(LPCWSTR path, int level, void *data, DWORD flags)
{
    tt::KeepErrno ke;
    if (level != 0 /* FindStreamInfoStandard */ || flags) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (!path) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    std::u16string snap;
    bool oom = false;
    if (!tt_peek_guest_wstr(path, snap, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    if (snap.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    if (!data) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    tt::U8 u8((const WCHAR *)snap.c_str());
    if (!u8.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    char *u = tt_win_to_unix(u8.c_str());
    struct stat st;
    int r = u ? stat(u, &st) : -1, e = errno;
    if (r) { tt_set_last_error(u ? tt_path_error(u, e) : ERROR_PATH_NOT_FOUND); free(u); return INVALID_HANDLE_VALUE; }

    std::vector<std::pair<int64_t, std::u16string>> items;
    if (!S_ISDIR(st.st_mode)) {
        if (!tt::try_vec_grow(items, 1)) { free(u); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
        items.emplace_back((LONGLONG)st.st_size, std::u16string(u"::$DATA"));
    }
    if (has_streams(u, false)) {
        bool stream_oom = false;
        each_stream(u, [&](const std::string &path, const char *stream) {
            struct stat sst;
            if (lstat(path.c_str(), &sst) == 0 && S_ISREG(sst.st_mode) && tt_ads_sidecar_ours(path.c_str())) {
                size_t sl = strlen(stream), sn = 0;
                std::string sname;
                if (!tt::checked_add(sl, (size_t)7u, &sn) || !tt::try_str_reserve(sname, sn)) { stream_oom = true; return true; }
                sname.push_back(':'); sname.append(stream, sl); sname.append(":$DATA", 6);
                tt::U16 ws(sname.c_str());
                if (!ws.c_str()) { stream_oom = true; return true; }
                size_t wlen = tt_wcslen(ws.c_str());
                std::u16string wcopy;
                if (!tt::try_str_reserve(wcopy, wlen) || !tt::try_vec_grow(items, items.size() + 1u)) { stream_oom = true; return true; }
                wcopy.assign((const char16_t *)ws.c_str(), wlen);
                items.emplace_back((LONGLONG)sst.st_size, std::move(wcopy));
            }
            return false;
        });
        if (stream_oom) { free(u); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    }
    /* in the order of the names, as NTFS keeps them (sweep237 after.old_to_-x.*) */
    std::sort(items.begin() + !S_ISDIR(st.st_mode), items.end(), [](const auto &a, const auto &b) {
        return std::lexicographical_compare(a.second.begin(), a.second.end(), b.second.begin(), b.second.end(), [](char16_t x, char16_t y) { return tt_upcase16(x) < tt_upcase16(y); });
    });
    const bool fat = tt_fat_name(u);
    free(u);

    if (fat) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    if (items.empty()) { tt_set_last_error(38 /* ERROR_HANDLE_EOF */); return INVALID_HANDLE_VALUE; }
    WIN32_FIND_STREAM_DATA_ local_data;
    fill_stream_data(&local_data, items[0].first, items[0].second);
    if (!tt_probe_poke_copy(data, &local_data, sizeof(local_data))) {
        tt_set_last_error(ERROR_NOACCESS);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *o = tt_object_new(TT_OBJ_FIND);
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    if (items.size() > 1) {
        bool inserted = false;
        {
            tt::SysvScopedLock l(find_stream_lock);
            if (!find_stream_map) find_stream_map = new (std::nothrow) std::unordered_map<tt_object *, find_stream_state>();
            if (find_stream_map && tt::try_hash_insert_probe(*find_stream_map)) {
                find_stream_state st_enum;
                st_enum.items = std::move(items);
                st_enum.next = 1;
                find_stream_map->emplace(o, std::move(st_enum));
                inserted = true;
            }
        }
        if (!inserted) {
            tt_object_release(o);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return INVALID_HANDLE_VALUE;
        }
    }
    return find_handle(o);
}
static WINAPI BOOL tt_FindNextStreamW(HANDLE h, void *data)
{
    tt::Ref o = tt::handle(h, TT_OBJ_FIND);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!data) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    WIN32_FIND_STREAM_DATA_ local_data;
    size_t idx = 0;
    bool found = false;
    {
        tt::SysvScopedLock l(find_stream_lock);
        if (find_stream_map) {
            auto it = find_stream_map->find(o.get());
            if (it != find_stream_map->end() && it->second.next < it->second.items.size()) {
                idx = it->second.next;
                const auto &e = it->second.items[idx];
                fill_stream_data(&local_data, e.first, e.second);
                found = true;
            }
        }
    }
    if (!found) { tt_set_last_error(38 /* ERROR_HANDLE_EOF */); return FALSE; }
    if (!tt_probe_poke_copy(data, &local_data, sizeof(local_data))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(find_stream_lock);
        if (find_stream_map) {
            auto it = find_stream_map->find(o.get());
            if (it != find_stream_map->end() && it->second.next == idx)
                it->second.next = idx + 1;
        }
    }
    return TRUE;
}

/* Shared ADS enumeration & FILE_STREAM_INFO(RMATION) serializer for GetFileInformationByHandleEx(7) and NtQueryInformationFile(22). */
bool tt_serialize_file_streams(const char *unix_path, const struct stat *st, void *buf, uint32_t len, uint32_t *written, bool *overflow)
{
    *written = 0;
    *overflow = false;
    struct stream_rec { int64_t size, alloc; std::u16string name; };
    std::string base_owned;
    const char *base_path = (unix_path && *unix_path) ? unix_path : nullptr;
    struct stat use_st = *st;
    if (base_path && tt_is_stream(base_path)) {
        const char *sl = strrchr(base_path, '/');
        const char *c = strchr(sl ? sl + 1 : base_path, ':');
        if (c && c > (sl ? sl + 1 : base_path)) {
            base_owned.assign(base_path, (size_t)(c - base_path));
            struct stat bst{};
            if (stat(base_owned.c_str(), &bst) == 0) {
                base_path = base_owned.c_str();
                use_st = bst;
            }
        }
    }
    auto alloc_of = [](const struct stat &s) -> int64_t {
        if (s.st_blocks > 0 || s.st_size == 0) return (int64_t)s.st_blocks * 512;
        return ((int64_t)s.st_size + 4095LL) & ~4095LL;
    };
    std::vector<stream_rec> items;
    if (!S_ISDIR(use_st.st_mode))
        items.push_back({ (int64_t)use_st.st_size, alloc_of(use_st), u"::$DATA" });
    if (base_path && has_streams(base_path, false)) {
        bool stream_oom = false;
        each_stream(base_path, [&](const std::string &spath, const char *stream) {
            struct stat sst{};
            if (lstat(spath.c_str(), &sst) == 0 && S_ISREG(sst.st_mode) && tt_ads_sidecar_ours(spath.c_str())) {
                tt::U16 ws((":" + std::string(stream) + ":$DATA").c_str());
                if (!ws.c_str()) { stream_oom = true; return true; }
                items.push_back({ (int64_t)sst.st_size, alloc_of(sst), std::u16string((const char16_t *)ws.c_str()) });
            }
            return false;
        });
        if (stream_oom) return false;
    }
    if (items.size() > (size_t)(!S_ISDIR(use_st.st_mode))) {
        std::sort(items.begin() + !S_ISDIR(use_st.st_mode), items.end(), [](const stream_rec &a, const stream_rec &b) {
            return std::lexicographical_compare(a.name.begin(), a.name.end(), b.name.begin(), b.name.end(),
                [](char16_t x, char16_t y) { return tt_upcase16(x) < tt_upcase16(y); });
        });
    }
    if (items.empty()) return true;
    uint8_t *b = (uint8_t *)buf;
    size_t off = 0, prev_off = 0, prev_end = 0;
    bool have_prev = false;
    for (size_t i = 0; i < items.size(); i++) {
        size_t name_bytes = items[i].name.size() * 2;
        if (have_prev) {
            size_t next_off = (prev_end + 7u) & ~7u;
            if (next_off + 24 > len) {
                *overflow = true;
                *written = (uint32_t)prev_end;
                return true;
            }
            if (next_off > prev_end) memset(b + prev_end, 0, next_off - prev_end);
            tt_wr32_le(b + prev_off, (uint32_t)(next_off - prev_off));
            off = next_off;
        }
        if (off + 24 > len) {
            *overflow = true;
            *written = (uint32_t)off;
            return true;
        }
        tt_wr32_le(b + off + 0, 0);
        tt_wr32_le(b + off + 4, (uint32_t)name_bytes);
        tt_wr64_le(b + off + 8, (uint64_t)items[i].size);
        tt_wr64_le(b + off + 16, (uint64_t)items[i].alloc);
        if (off + 24 + name_bytes > len) {
            size_t copy = (len - off - 24) & ~1u;
            if (copy) memcpy(b + off + 24, items[i].name.data(), copy);
            *overflow = true;
            *written = (uint32_t)(off + 24 + copy);
            return true;
        }
        if (name_bytes) memcpy(b + off + 24, items[i].name.data(), name_bytes);
        prev_off = off;
        prev_end = off + 24 + name_bytes;
        have_prev = true;
    }
    *written = (uint32_t)prev_end;
    return true;
}

/* ------------------------------------------------------------------ the A functions: the file code page (ANSI, or OEM after
 * SetFileApisToOEM) to and from the UTF-8 of the implementations above */
#define FCP tt_file_cp()
static WINAPI BOOL tt_DeleteFileA(LPCSTR p) { tt::AU u(p, FCP); if (p && !u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; } return u8_DeleteFile(u); }
static WINAPI BOOL tt_RemoveDirectoryA(LPCSTR p) { tt::AU u(p, FCP); if (p && !u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; } return u8_RemoveDirectory(u); }
static WINAPI BOOL tt_CreateDirectoryA(LPCSTR p, void *sa) { tt::AU u(p, FCP); if (p && !u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; } return u8_CreateDirectory(u, sa); }
static WINAPI BOOL tt_CreateDirectoryExA(LPCSTR t, LPCSTR p, void *sa)
{
    if (!p) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    if (!t) {
        tt::AU pu(p, FCP);
        if (!pu.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        return u8_CreateDirectory(pu, sa);
    }
    tt::AU tu(t, FCP), pu(p, FCP);
    if (!tu.c_str() || !pu.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return u8_CreateDirectoryEx(tu, pu, sa);
}
static WINAPI DWORD tt_GetFileAttributesA(LPCSTR p) { tt::AU u(p, FCP); if (p && !u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0xFFFFFFFFu; } return u8_GetFileAttributes(u); }
static WINAPI BOOL tt_SetFileAttributesA(LPCSTR p, DWORD a) { tt::AU u(p, FCP); if (p && !u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; } return u8_SetFileAttributes(u, a); }
static WINAPI BOOL tt_GetFileAttributesExA(LPCSTR p, int lvl, WIN32_FILE_ATTRIBUTE_DATA *d)
{
    if (lvl != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!p || !*p) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    tt::AU u(p, FCP);
    if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return u8_GetFileAttributesEx(u, lvl, d);
}
static WINAPI BOOL tt_MoveFileExA(LPCSTR a, LPCSTR b, DWORD flags)
{
    tt::AU x(a, FCP), y(b, FCP);
    if ((a && !x.c_str()) || (b && !y.c_str())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return u8_MoveFileEx(x, y, flags);
}
static WINAPI BOOL tt_MoveFileA(LPCSTR a, LPCSTR b) { return tt_MoveFileExA(a, b, 2 /* MOVEFILE_COPY_ALLOWED */); }
static WINAPI BOOL tt_ReplaceFileA(LPCSTR replaced, LPCSTR replacement, LPCSTR backup, DWORD flags, void *x, void *y)
{
    tt::AU a(replaced, FCP), b(replacement, FCP), c(backup, FCP);
    if ((replaced && !a.c_str()) || (replacement && !b.c_str()) || (backup && !c.c_str())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return u8_ReplaceFile(a, b, c, flags, x, y);
}
static WINAPI BOOL tt_CopyFileA(LPCSTR a, LPCSTR b, BOOL fail)
{
    tt::AU x(a, FCP), y(b, FCP);
    if ((a && !x.c_str()) || (b && !y.c_str())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return u8_CopyFile(x, y, fail);
}
static WINAPI DWORD tt_GetCurrentDirectoryA(DWORD n, LPSTR buf)
{
    std::u16string ws;
    char *tmp = peb_cwd_w(ws) ? tt_w2u((const WCHAR *)ws.c_str(), (int)ws.size()) : tt_cwd_get();
    if (!tmp) return 0;
    tt::UA a(tmp, tt_file_cp());
    if (!a.c_str()) { free(tmp); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    DWORD al = (DWORD)strlen(a);
    if (al >= n || !buf) { free(tmp); return al + 1; }
    if (!tt_mem_writable(buf, al + 1) || !tt_poke_copy(buf, a, al + 1)) { free(tmp); tt_set_last_error(ERROR_NOACCESS); return 0; }
    free(tmp);
    return al;
}
static WINAPI BOOL tt_SetCurrentDirectoryA(LPCSTR p) { tt::AU u(p, FCP); if (p && !u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; } return u8_SetCurrentDirectory(u); }
static WINAPI DWORD tt_GetTempPathA(DWORD n, LPSTR buf) { std::string p = u8_GetTempPath(); return copy_out_a(p.c_str(), buf, n); }
/* GetTempPath2: SYSTEM processes get C:\Windows\SystemTemp; a program's process never runs as SYSTEM */
static WINAPI DWORD tt_GetTempPath2A(DWORD n, LPSTR buf) { return tt_GetTempPathA(n, buf); }
static WINAPI UINT tt_GetTempFileNameA(LPCSTR dir, LPCSTR pre, UINT unique, LPSTR out)
{
    if (!dir || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt::AU d(dir, FCP), p(pre, FCP);
    if (!d.c_str() || (pre && !p.c_str())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    tt::U16 dw(d), pw(p);
    if (!dw.c_str() || (pre && !pw.c_str())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    WCHAR o[MAX_PATH];
    bool created;
    UINT r = u16_GetTempFileName(dw, pw, unique, o, &created);
    if (!r) return 0;
    char *u = tt_w2u(o, -1);
    DWORD cl = u ? copy_out_a(u, out, MAX_PATH) : 0;
    /* a multi-byte code page can make the ANSI name longer than MAX_PATH: fail, never a cut name */
    if (!cl || cl >= MAX_PATH) {
        if (created && u) u8_DeleteFile(u);
        free(u);
        /* after DeleteFile, which would overwrite it */
        tt_set_last_error(!cl ? ERROR_NOT_ENOUGH_MEMORY : 111 /* ERROR_BUFFER_OVERFLOW */);
        return 0;
    }
    free(u);
    return r;
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateFileMappingA(HANDLE file, void *sa, DWORD prot, DWORD hi, DWORD lo, LPCSTR name)
{
    tt::AU nu(name);
    if (name && !nu.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_CreateFileMapping(file, sa, prot, hi, lo, nu.c_str());
    if (__builtin_expect(tt_debug, 0)) tt_trace_objA("CreateFileMappingA", name, 0, h, true, __builtin_return_address(0));
    return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_OpenFileMappingA(DWORD access, BOOL inherit, LPCSTR name)
{
    tt::AU nu(name);
    if (name && !nu.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = u8_OpenFileMapping(access, inherit, nu.c_str());
    if (__builtin_expect(tt_debug, 0)) tt_trace_objA("OpenFileMappingA", name, access, h, false, __builtin_return_address(0));
    return h;
}
#undef FCP

TT_EXPORTS("kernel32", file_path, TT_X(DeleteFileA), TT_X(DeleteFileW), TT_X(RemoveDirectoryA), TT_X(RemoveDirectoryW), TT_X(CreateDirectoryA),
    TT_X(CreateDirectoryW), TT_X(CreateDirectoryExA), TT_X(CreateDirectoryExW), TT_X(GetFileAttributesA), TT_X(GetFileAttributesW), TT_X(SetFileAttributesA),
    TT_X(SetFileAttributesW), TT_X(GetFileAttributesExA), TT_X(GetFileAttributesExW), TT_X(MoveFileExA), TT_X(MoveFileExW), TT_X(MoveFileA),
    TT_X(MoveFileW), TT_X(ReplaceFileA), TT_X(ReplaceFileW), TT_X(CopyFileA), TT_X(CopyFileW), TT_X(CopyFileExW), TT_X(CopyFileExA), TT_X(CopyFile2),
    TT_X(GetCurrentDirectoryA), TT_X(GetCurrentDirectoryW), TT_X(SetCurrentDirectoryA), TT_X(SetCurrentDirectoryW), TT_X(GetTempPathA),
    TT_X(GetTempPathW), TT_X(GetTempPath2W), TT_X(GetDiskSpaceInformationW), TT_X(GetDiskSpaceInformationA), TT_X(GetTempPath2A), TT_X(GetTempFileNameA), TT_X(GetTempFileNameW), TT_X(GetWindowsDirectoryA), TT_X(GetWindowsDirectoryW),
    TT_X(GetSystemDirectoryA), TT_X(GetSystemDirectoryW), TT_X(GetSystemWindowsDirectoryA), TT_X(GetSystemWindowsDirectoryW), TT_X(GetSystemWow64DirectoryW),
    TT_X(GetSystemWow64DirectoryA), TT_X(Wow64DisableWow64FsRedirection), TT_X(Wow64RevertWow64FsRedirection), TT_X(Wow64EnableWow64FsRedirection),
    TT_X(GetFullPathNameA), TT_X(GetFullPathNameW), TT_X(GetLongPathNameW), TT_X(GetShortPathNameW), TT_X(GetLongPathNameA), TT_X(FindFirstStreamW),
    TT_X(FindNextStreamW), TT_X(GetDriveTypeW), TT_X(GetDriveTypeA), TT_X(GetLogicalDrives), TT_X(TitaniaTestDriveLists), TT_X(GetDiskFreeSpaceExW), TT_X(GetDiskFreeSpaceExA),
    TT_X(GetVolumeInformationW), TT_X(FindFirstFileA), TT_X(FindFirstFileW), TT_X(FindFirstFileExA), TT_X(FindFirstFileExW), TT_X(FindNextFileA),
    TT_X(FindNextFileW), TT_X(FindClose), TT_X(CreateFileMappingA), TT_X(OpenFileMappingA))
/* shell32 forwards disk free space queries to kernel32!GetDiskFreeSpaceEx on Windows */
TT_EXPORTS("shell32", shell32_diskfree,
    { "SHGetDiskFreeSpaceA", (void *)tt_GetDiskFreeSpaceExA },
    { "SHGetDiskFreeSpaceExA", (void *)tt_GetDiskFreeSpaceExA },
    { "SHGetDiskFreeSpaceExW", (void *)tt_GetDiskFreeSpaceExW })
