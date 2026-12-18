/* file_reparse.cpp: reparse points on host symlinks. FSCTL_GET_REPARSE_POINT reads a link opened as itself
 * (FILE_FLAG_OPEN_REPARSE_POINT, file.cpp open_link) as a symbolic link's REPARSE_DATA_BUFFER; FSCTL_SET_REPARSE_POINT
 * turns an empty directory or file into a link (IO_REPARSE_TAG_SYMLINK or _MOUNT_POINT, a junction); FSCTL_DELETE_
 * REPARSE_POINT turns a link back into an empty directory or file. Every change replaces a name with another; nothing
 * is ever removed behind a link (Z: is the host's /). A link reads back with the tag it was made with (a mark on its
 * directory, file_path.cpp tt_link_mark_get); a host link as IO_REPARSE_TAG_SYMLINK. Other tags (third-party data) are
 * not supported. */
#include "file_internal.h"
#include <string>

void tt_share_close(tt_object *o);                     /* share.cpp */
bool tt_dir_is_empty(const char *path);                /* file_path.cpp */
bool tt_drive_root_path(const char *u);                /* file_path.cpp */
namespace {
constexpr NTSTATUS ST_OK = 0, ST_OVERFLOW = (NTSTATUS)0x80000005, ST_TOO_SMALL = (NTSTATUS)0xC0000023,
    ST_INVALID_PARAMETER_ = (NTSTATUS)0xC000000D, ST_ACCESS_DENIED_ = (NTSTATUS)0xC0000022, ST_NOT_SUPPORTED = (NTSTATUS)0xC00000BB,
    ST_NOT_EMPTY = (NTSTATUS)0xC0000101, ST_NOT_A_DIRECTORY = (NTSTATUS)0xC0000103, ST_NAME_NOT_FOUND = (NTSTATUS)0xC0000034,
    ST_NOT_REPARSE = (NTSTATUS)0xC0000275, ST_TAG_INVALID = (NTSTATUS)0xC0000276, ST_TAG_MISMATCH = (NTSTATUS)0xC0000277,
    ST_DATA_INVALID = (NTSTATUS)0xC0000278, ST_INVALID_USER_BUFFER = (NTSTATUS)0xC00000E8,
    ST_INVALID_BUFFER_SIZE = (NTSTATUS)0xC0000206;
constexpr ULONG TAG_MOUNT_POINT = 0xA0000003u, TAG_SYMLINK = TT_REPARSE_TAG_SYMLINK;
constexpr ULONG FSCTL_SET = 0x900A4, FSCTL_GET = 0x900A8, FSCTL_DELETE = 0x900AC;

NTSTATUS errno_status(int e)
{
    switch (e) {
    case EACCES: case EPERM: case EROFS: case EBUSY: return ST_ACCESS_DENIED_;
    case ENOTEMPTY: case EEXIST: return ST_NOT_EMPTY;
    case ENOENT: return ST_NAME_NOT_FOUND;
    default: return ST_INVALID_PARAMETER_;
    }
}
uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
std::u16string u16(const char *s) { WCHAR *w = tt_u2w(s, -1); std::u16string r((const char16_t *)w); free(w); return r; }

/* the handle now names what is at path: an O_PATH link, or (open_flags) the new directory or file */
pthread_mutex_t rebind_lock = PTHREAD_MUTEX_INITIALIZER;
NTSTATUS rebind(tt_object *o, const std::string &path, int nfd, bool link, bool dir)
{
    if (nfd < 0) return errno_status(errno);
    {
        tt::ScopedLock l(rebind_lock);
        bool doc = o->u.file.delete_on_close, pd = o->u.file.posix_delete;
        o->u.file.delete_on_close = o->u.file.posix_delete = false;   /* the share state of the replaced name goes, no delete */
        tt_share_close(o);
        int r = dup3(nfd, o->u.file.fd, O_CLOEXEC);
        close(nfd);
        if (r < 0) return errno_status(errno);
        o->u.file.delete_on_close = doc; o->u.file.posix_delete = pd;
        o->u.file.link = link ? TT_FILE_LINK : 0;
        o->u.file.is_dir = dir;
        tt_file_path_set(o, strdup(path.c_str()));
        if (!link) tt_share_open(o, o->u.file.access, 7, false);   /* a new file: no other open of it */
    }
    tt_shortcuts_changed_unix(path.c_str());
    return ST_OK;
}
std::string temp_name(const std::string &path)
{
    static int seq;
    char b[64];
    snprintf(b, sizeof b, ".tt-reparse-%d-%d", (int)getpid(), __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED));
    return path + b;
}

NTSTATUS get_reparse(tt_object *o, ULONG inl, void *out, ULONG outl, ULONG *ret)
{
    if (inl) return ST_INVALID_PARAMETER_;
    if (!out || !outl) return ST_INVALID_USER_BUFFER;
    if (o->u.file.link != TT_FILE_LINK) return ST_NOT_REPARSE;
    if (outl < 24) return ST_TOO_SMALL;   /* under sizeof(REPARSE_DATA_BUFFER) (Win11: 8 bytes are too small too) */
    char t[PATH_MAX];
    ssize_t n = readlinkat(o->u.file.fd, "", t, sizeof t - 1);
    if (n <= 0) return n == 0 ? ST_NOT_REPARSE : errno_status(errno);
    t[n] = 0;
    bool junction = tt_file_link_tag(o) == TAG_MOUNT_POINT;
    std::u16string print, sub;
    ULONG flags = 0;
    std::string lpath, rsub, rprint;
    uint32_t rflags = 0;
    struct stat ls;
    if (tt_handle_name(o, &lpath) && !fstat(o->u.file.fd, &ls) && tt_link_rtarget_get(lpath.c_str(), &ls, &rflags, &rsub, &rprint)) {
        sub = u16(rsub.c_str());
        print = u16(rprint.c_str());
        flags = rflags;
    } else if (t[0] == '/') {   /* absolute: the Windows path it names ("Z:\..." outside the drives) */
        char *w = tt_unix_to_win(t);
        print = u16(w ? w : t);
        free(w);
        sub = u"\\??\\" + print;
    } else {
        junction = false;
        for (char *p = t; *p; p++) if (*p == '/') *p = '\\';
        print = sub = u16(t);
        flags = 1;   /* SYMLINK_FLAG_RELATIVE */
    }
    /* a junction as mklink /J makes it: SubstituteName then PrintName, each NUL-terminated, no Flags; a symlink as
     * CreateSymbolicLink does: PrintName then SubstituteName */
    ULONG ps = (ULONG)print.size() * 2, ss = (ULONG)sub.size() * 2;
    ULONG names = ps + ss + (junction ? 4 : 0), fixed = junction ? 8 : 12, data = fixed + names, total = 8 + data;
    if (data > 0xFFFF) return ST_DATA_INVALID;
    std::string buf(total, '\0');
    uint8_t *b = (uint8_t *)&buf[0];
    wr32(b, junction ? TAG_MOUNT_POINT : TAG_SYMLINK); wr16(b + 4, (uint16_t)data); wr16(b + 6, 0);
    if (junction) {
        wr16(b + 8, 0); wr16(b + 10, (uint16_t)ss); wr16(b + 12, (uint16_t)(ss + 2)); wr16(b + 14, (uint16_t)ps);
        memcpy(b + 16, sub.data(), ss);
        memcpy(b + 16 + ss + 2, print.data(), ps);
    } else {
        wr16(b + 8, (uint16_t)ps); wr16(b + 10, (uint16_t)ss);   /* SubstituteName after PrintName */
        wr16(b + 12, 0); wr16(b + 14, (uint16_t)ps);
        wr32(b + 16, flags);
        memcpy(b + 20, print.data(), ps);
        memcpy(b + 20 + ps, sub.data(), ss);
    }
    ULONG c = total < outl ? total : outl;
    memcpy(out, b, c);
    *ret = c;
    return c < total ? ST_OVERFLOW : ST_OK;
}

/* a REPARSE_DATA_BUFFER of a symlink or mount point: its substitute name as a host link target */
NTSTATUS parse_target(const uint8_t *in, ULONG inl, ULONG tag, const std::string &link_unix, std::string *target,
                      bool *save_rt, uint32_t *rt_flags, std::string *rt_sub, std::string *rt_print)
{
    *save_rt = false;
    ULONG data = rd16(in + 4), fixed = tag == TAG_SYMLINK ? 12 : 8;
    if (data < fixed) return ST_DATA_INVALID;
    const uint8_t *nb = in + 8 + fixed;
    ULONG room = data - fixed, so = rd16(in + 8), sl = rd16(in + 10), po = rd16(in + 12), pl = rd16(in + 14);
    if ((so | sl | po | pl) & 1 || so + sl > room || po + pl > room || !sl) return ST_DATA_INVALID;
    (void)inl;
    std::u16string s(sl / 2, u'\0');
    memcpy(&s[0], nb + so, sl);
    while (!s.empty() && !s.back()) s.pop_back();
    if (s.empty()) return ST_DATA_INVALID;
    std::u16string ps(pl / 2, u'\0');
    if (pl) { memcpy(&ps[0], nb + po, pl); while (!ps.empty() && !ps.back()) ps.pop_back(); }
    bool relative = tag == TAG_SYMLINK && (rd32(in + 16) & 1);
    char *u8 = tt_w2u((const WCHAR *)s.c_str(), -1);
    std::string orig_sub = u8 ? u8 : "";
    free(u8);
    char *p8 = ps.empty() ? nullptr : tt_w2u((const WCHAR *)ps.c_str(), -1);
    std::string orig_print = p8 ? p8 : "";
    free(p8);
    std::string w = orig_sub;
    if (relative) {
        if (w.size() > 1 && w[1] == ':') return ST_DATA_INVALID;
        if (w[0] == '\\' || w[0] == '/') {
            /* Root-relative symlink ("\foo" / "\") with SYMLINK_FLAG_RELATIVE: resolve on the link's own drive for Linux traversal,
             * and keep the exact Windows SubstituteName/PrintName/Flags in rtarget metadata. */
            if (w.size() > 1 && (w[1] == '\\' || w[1] == '/')) return ST_DATA_INVALID;
            char *lw = tt_unix_to_win(link_unix.c_str());
            char drv = (lw && isalpha((unsigned char)lw[0]) && lw[1] == ':') ? lw[0] : 'C';
            free(lw);
            std::string dw = std::string(1, drv) + ":" + w;
            char *u = tt_win_to_unix(dw.c_str());
            if (!u) return ST_DATA_INVALID;
            *target = u;
            free(u);
            *save_rt = true; *rt_flags = 1; *rt_sub = orig_sub; *rt_print = orig_print;
            return ST_OK;
        }
        for (char &ch : w) if (ch == '\\') ch = '/';
        *target = w;
        return ST_OK;
    }
    bool had_nt = !w.compare(0, 4, "\\??\\");
    bool had_win_q = tag == TAG_SYMLINK && !w.compare(0, 4, "\\\\?\\");
    if (had_nt || had_win_q) w.erase(0, 4);
    else if (tag == TAG_MOUNT_POINT) return ST_DATA_INVALID;   /* a junction names an NT path */
    if (!strncasecmp(w.c_str(), "Volume{", 7) && w.size() >= 44 && w[43] == '}' && (w.size() == 44 || w[44] == '\\' || w[44] == '/')) {
        std::string vp = "\\\\?\\" + w + (w.size() == 44 ? "\\" : "");
        char *u = tt_win_to_unix(vp.c_str());
        if (!u) return ST_DATA_INVALID;
        *target = u;
        free(u);
        *save_rt = true; *rt_flags = 0; *rt_sub = orig_sub; *rt_print = orig_print;
        return ST_OK;
    }
    if (w.size() >= 3 && w[1] == ':' && (w[2] == '\\' || w[2] == '/') && isalpha((unsigned char)w[0])) {
        char *u = tt_win_to_unix(w.c_str());
        if (!u) return ST_DATA_INVALID;
        *target = u;
        free(u);
        if (had_win_q) { *save_rt = true; *rt_flags = 0; *rt_sub = orig_sub; *rt_print = orig_print; }
        return ST_OK;
    }
    if (tag == TAG_SYMLINK && (had_nt || had_win_q) && !w.empty()) {
        /* Non-drive NT/extended target (e.g. "\??\foo" or "\\?\foo"): keep exact Windows reparse data with a dangling host link. */
        *target = ".tt-nt-target/" + w;
        *save_rt = true; *rt_flags = 0; *rt_sub = orig_sub; *rt_print = orig_print;
        return ST_OK;
    }
    return ST_NOT_SUPPORTED;
}

/* SET on a directory replaces it (rmdir + rename, a short window another name can take): other handles to it keep the
 * removed directory, where Windows keeps one object that gains the reparse attribute */
NTSTATUS set_reparse(tt_object *o, const void *in, ULONG inl)
{
    const uint8_t *b = (const uint8_t *)in;
    if (!b || inl < 8 || rd16(b + 4) + 8u != inl) return ST_DATA_INVALID;
    ULONG tag = rd32(b);
    if (tag == 0 || tag == 1) return ST_TAG_INVALID;
    if (!(tag & 0x80000000u) && inl < 24) return ST_DATA_INVALID;   /* a third-party tag has a GUID header (REPARSE_GUID_DATA_BUFFER) */
    if (tag != TAG_SYMLINK && tag != TAG_MOUNT_POINT) return ST_NOT_SUPPORTED;
    if (o->u.file.access && !(o->u.file.access & (2 /* FILE_WRITE_DATA */ | 0x100 /* FILE_WRITE_ATTRIBUTES */))) return ST_ACCESS_DENIED_;
    if (o->u.file.link == TT_FILE_VIA_LINK) return ST_ACCESS_DENIED_;   /* the target behind a link: never changed through it */
    std::string path;
    if (!tt_handle_name(o, &path)) return ST_NAME_NOT_FOUND;
    if (tt_drive_root_path(path.c_str())) return ST_ACCESS_DENIED_;   /* a drive root never becomes a reparse point (its dosdevices link stays) */
    struct stat st;
    bool link = o->u.file.link == TT_FILE_LINK;
    bool plain = o->u.file.link == TT_FILE_VIA_PLAIN;   /* a prefix folder: its prefix link is replaced, the host folder stays */
    if (fstat(o->u.file.fd, &st)) return errno_status(errno);   /* a link opened as itself: the link's own stat */
    bool dir = link ? (tt_file_link_stat(o, nullptr) & 0x10) != 0 : S_ISDIR(st.st_mode);
    if (tag == TAG_MOUNT_POINT && !dir) return ST_NOT_A_DIRECTORY;   /* before the tag check: a file symlink (Win11) */
    ULONG made = link ? tt_link_mark_get(path.c_str(), &st, nullptr) : 0;
    if (made && made != tag) return ST_TAG_MISMATCH;   /* new data for a reparse point keeps its tag */
    if (!link) {
        if (!dir && !S_ISREG(st.st_mode)) return ST_INVALID_PARAMETER_;
        if (dir && !tt_dir_is_empty(path.c_str())) return ST_NOT_EMPTY;
        if (!dir && st.st_size) return ST_NOT_SUPPORTED;   /* a host link holds no data of its own */
    }
    std::string target, rt_sub, rt_print;
    bool save_rt = false;
    uint32_t rt_flags = 0;
    if (NTSTATUS st_parse = parse_target(b, inl, tag, path, &target, &save_rt, &rt_flags, &rt_sub, &rt_print)) return st_parse;
    std::string tmp = temp_name(path);
    if (symlink(target.c_str(), tmp.c_str())) return errno_status(errno);
    bool replace_dir = dir && !link && !plain;   /* a real directory: rename cannot put a link over it */
    if (replace_dir && rmdir(path.c_str())) { int e = errno; unlink(tmp.c_str()); return errno_status(e); }
    if (rename(tmp.c_str(), path.c_str())) {   /* a file or link: replaced atomically */
        int e = errno;
        if (replace_dir) mkdir(path.c_str(), st.st_mode & 07777);
        unlink(tmp.c_str());
        return errno_status(e);
    }
    if (link) tt_link_mark_drop(path.c_str(), &st);   /* the replaced link's mark (keyed by its inode) */
    tt_link_mark_set(path.c_str(), tag, dir);
    if (save_rt) tt_link_rtarget_set(path.c_str(), rt_flags, rt_sub, rt_print);
    return rebind(o, path, open(path.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC), true, dir);
}

NTSTATUS delete_reparse(tt_object *o, const void *in, ULONG inl)
{
    const uint8_t *b = (const uint8_t *)in;
    if (!b || !inl) return ST_INVALID_BUFFER_SIZE;
    if (inl < 8) return ST_DATA_INVALID;
    ULONG tag = rd32(b);
    if (tag == 0 || tag == 1) return ST_TAG_INVALID;
    /* the bare header, of REPARSE_DATA_BUFFER (8) or REPARSE_GUID_DATA_BUFFER (24): Win11 takes either */
    if (rd16(b + 4) != 0 || (inl != 8 && inl != 24)) return ST_DATA_INVALID;
    if (o->u.file.link != TT_FILE_LINK) return ST_NOT_REPARSE;
    if (tag != TAG_SYMLINK && tag != TAG_MOUNT_POINT) return ST_TAG_MISMATCH;
    if (o->u.file.access && !(o->u.file.access & (2 | 0x100))) return ST_ACCESS_DENIED_;
    std::string path;
    if (!tt_handle_name(o, &path)) return ST_NAME_NOT_FOUND;
    struct stat ls;
    if (fstat(o->u.file.fd, &ls)) return errno_status(errno);
    ULONG made = tt_link_mark_get(path.c_str(), &ls, nullptr);
    if (made && made != tag) return ST_TAG_MISMATCH;   /* a junction is no symlink, nor the other way round */
    bool dir = (tt_file_link_stat(o, nullptr) & 0x10) != 0;
    if (dir) {   /* the link goes, an empty directory takes its name (rename cannot put a directory over a link; Linux has no
                  * inode-checked unlink, so a name swapped in after tt_handle_name's check would go: a short window) */
        char t[PATH_MAX];
        ssize_t n = readlinkat(o->u.file.fd, "", t, sizeof t - 1);
        if (n <= 0) return n == 0 ? ST_NOT_REPARSE : errno_status(errno);
        t[n] = 0;
        if (unlink(path.c_str())) return errno_status(errno);
        tt_link_mark_drop(path.c_str(), &ls);
        if (mkdir(path.c_str(), 0755)) { int e = errno; if (symlink(t, path.c_str())) {} return errno_status(e); }   /* the link back */
        return rebind(o, path, open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC), false, true);
    }
    std::string tmp = temp_name(path);
    int fd = open(tmp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0) return errno_status(errno);
    if (rename(tmp.c_str(), path.c_str())) { int e = errno; close(fd); unlink(tmp.c_str()); return errno_status(e); }
    tt_link_mark_drop(path.c_str(), &ls);
    return rebind(o, path, fd, false, false);
}
} // namespace

/* the reparse FSCTLs on a file handle (DeviceIoControl, NtFsControlFile); false: not one of them */
bool tt_reparse_fsctl(tt_object *o, ULONG code, const void *in, ULONG inl, void *out, ULONG outl, NTSTATUS *st, ULONG *ret)
{
    if (code != FSCTL_GET && code != FSCTL_SET && code != FSCTL_DELETE) return false;
    *ret = 0;
    struct stat fs;
    if (o->type == TT_OBJ_FILE && o->u.file.pipe)
        *st = ST_NOT_SUPPORTED;
    else if (o->type != TT_OBJ_FILE || o->u.file.fd < 0 || o->u.file.sock || o->u.file.hid || o->u.file.comm || o->u.file.xusb || o->u.file.disk
        || fstat(o->u.file.fd, &fs) || !(S_ISREG(fs.st_mode) || S_ISDIR(fs.st_mode) || S_ISLNK(fs.st_mode)))   /* anonymous pipes, devices */
        *st = (NTSTATUS)0xC0000010;   /* STATUS_INVALID_DEVICE_REQUEST */
    else if ((in && inl && !tt_mem_readable(in, inl)) || (out && outl && !tt_mem_writable(out, outl)))
        *st = (NTSTATUS)0xC0000005;   /* a program's bad buffer: STATUS_ACCESS_VIOLATION (ERROR_NOACCESS), never a fault here */
    else if (code == FSCTL_GET) *st = get_reparse(o, inl, out, outl, ret);
    else if (code == FSCTL_SET) *st = set_reparse(o, in, inl);
    else *st = delete_reparse(o, in, inl);
    if (*st) {
        tt::Malloc<char> fp(o->type == TT_OBJ_FILE ? tt_file_path_dup(o) : nullptr);
        TT_TRACE("reparse FSCTL %#x on %s: status %#x\n", (unsigned)code, fp ? fp.get() : "?", (unsigned)*st);
    }
    return true;
}
