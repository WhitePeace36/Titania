/* file_reparse.cpp: reparse points on host symlinks. FSCTL_GET_REPARSE_POINT reads a link opened as itself
 * (FILE_FLAG_OPEN_REPARSE_POINT, file.cpp open_link) as a symbolic link's REPARSE_DATA_BUFFER; FSCTL_SET_REPARSE_POINT
 * turns an empty directory or file into a link (IO_REPARSE_TAG_SYMLINK or _MOUNT_POINT, a junction); FSCTL_DELETE_
 * REPARSE_POINT turns a link back into an empty directory or file. Every change replaces a name with another; nothing
 * is ever removed behind a link (Z: is the host's /). A link reads back with the tag it was made with (a mark on its
 * directory, file_path.cpp tt_link_mark_get); a host link as IO_REPARSE_TAG_SYMLINK. Other tags (third-party data) are
 * not supported. */
#include "file_internal.h"
#include "util/wow64_redir.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/guest_copy.h"
#include "util/keep_errno.h"
#include "util/open_eintr.h"
#include "util/readlink_str.h"
#include "util/volume.h"
#include "util/sysv_lock.h"
#include <sys/mman.h>
#include <atomic>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

void tt_share_close(tt_object *o);                     /* share.cpp */
bool tt_dir_is_empty(const char *path);                /* file_path.cpp */
bool tt_drive_root_path(const char *u);                /* file_path.cpp */
extern void tt_ci_cache_invalidate_dir(const char *unix_path);
namespace {
constexpr NTSTATUS ST_OK = 0, ST_OVERFLOW = (NTSTATUS)0x80000005, ST_TOO_SMALL = (NTSTATUS)0xC0000023,
    ST_INVALID_PARAMETER_ = (NTSTATUS)0xC000000D, ST_ACCESS_DENIED_ = (NTSTATUS)0xC0000022, ST_NOT_SUPPORTED = (NTSTATUS)0xC00000BB,
    ST_NOT_EMPTY = (NTSTATUS)0xC0000101, ST_NOT_A_DIRECTORY = (NTSTATUS)0xC0000103, ST_NAME_NOT_FOUND = (NTSTATUS)0xC0000034,
    ST_NOT_REPARSE = (NTSTATUS)0xC0000275, ST_TAG_INVALID = (NTSTATUS)0xC0000276, ST_TAG_MISMATCH = (NTSTATUS)0xC0000277,
    ST_DATA_INVALID = (NTSTATUS)0xC0000278, ST_INVALID_USER_BUFFER = (NTSTATUS)0xC00000E8,
    ST_INVALID_BUFFER_SIZE = (NTSTATUS)0xC0000206;
constexpr ULONG TAG_MOUNT_POINT = 0xA0000003u, TAG_SYMLINK = TT_REPARSE_TAG_SYMLINK;
constexpr ULONG FSCTL_SET = 0x900A4, FSCTL_GET = 0x900A8, FSCTL_DELETE = 0x900AC;

struct InodeKey {
    dev_t dev; ino_t ino;
    bool operator<(const InodeKey &o) const { return dev < o.dev || (dev == o.dev && ino < o.ino); }
};
struct ReparseData {
    static constexpr uint64_t INLINE_MAX = 65536u;
    uint8_t *p = nullptr;
    size_t n = 0;
    int fd = -1;
    ReparseData() = default;
    ReparseData(const ReparseData &) = delete;
    ReparseData &operator=(const ReparseData &) = delete;
    ReparseData(ReparseData &&o) noexcept : p(o.p), n(o.n), fd(o.fd) { o.p = nullptr; o.n = 0; o.fd = -1; }
    ReparseData &operator=(ReparseData &&o) noexcept {
        if (this != &o) {
            free(p); if (fd >= 0) close(fd);
            p = o.p; n = o.n; fd = o.fd;
            o.p = nullptr; o.n = 0; o.fd = -1;
        }
        return *this;
    }
    ~ReparseData() { free(p); if (fd >= 0) close(fd); }
    uint64_t size() const {
        if (fd >= 0) {
            struct stat st{};
            return !fstat(fd, &st) && st.st_size > 0 ? (uint64_t)st.st_size : 0u;
        }
        return (uint64_t)n;
    }
    bool promote_to_fd() {
        if (fd >= 0) return true;
        int mfd = memfd_create("titania-reparse", MFD_CLOEXEC);
        if (mfd < 0) return false;
        if (n && !tt_pwrite_all(mfd, p, n, 0)) { close(mfd); return false; }
        free(p); p = nullptr;
        fd = mfd; n = 0;
        return true;
    }
    bool resize(uint64_t want) {
        if (want > (uint64_t)INT64_MAX) return false;
        if (want == size()) return true;
        if (fd < 0 && want > INLINE_MAX && !promote_to_fd()) return false;
        if (fd >= 0) return tt_ftruncate_eintr(fd, (off_t)want) == 0;
        if (!want) { free(p); p = nullptr; n = 0; return true; }
        uint8_t *q = (uint8_t *)realloc(p, (size_t)want);
        if (!q) return false;
        if ((size_t)want > n) memset(q + n, 0, (size_t)want - n);
        p = q; n = (size_t)want;
        return true;
    }
};
pthread_mutex_t raw_reparse_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<InodeKey, std::vector<uint8_t>> raw_reparse_map;
std::map<InodeKey, ReparseData> reparse_data_map;
std::unordered_map<tt_object *, uint64_t> reparse_pos_map;
std::atomic<uint32_t> custom_reparse_cnt{ 0 };
std::atomic<uint32_t> raw_reparse_cnt{ 0 };
std::atomic<uint32_t> reparse_data_cnt{ 0 };
std::atomic<uint32_t> reparse_pos_cnt{ 0 };

static uint64_t reparse_pos_get_locked(tt_object *o)
{
    auto it = reparse_pos_map.find(o);
    return it == reparse_pos_map.end() ? 0u : it->second;
}
static void reparse_pos_set_locked(tt_object *o, uint64_t pos)
{
    auto it = reparse_pos_map.find(o);
    if (it != reparse_pos_map.end()) {
        it->second = pos;
        return;
    }
    if (!tt::try_hash_insert_probe(reparse_pos_map)) return;
    reparse_pos_map.emplace(o, pos);
    reparse_pos_cnt.fetch_add(1, std::memory_order_release);
}
static void reparse_pos_erase_locked(tt_object *o)
{
    if (reparse_pos_map.erase(o))
        reparse_pos_cnt.fetch_sub(1, std::memory_order_release);
}

void raw_reparse_set(dev_t dev, ino_t ino, const uint8_t *buf, size_t len)
{
    uint32_t tag = 0;
    if (len >= 4) memcpy(&tag, buf, 4);
    bool is_custom = !(tag & 0x80000000u);
    std::vector<uint8_t> copy;
    if (len) {
        if (!tt::try_vec_grow(copy, len)) return;
        copy.assign(buf, buf + len);
    }
    tt::SysvScopedLock l(raw_reparse_lock);
    auto it = raw_reparse_map.find({ dev, ino });
    if (it != raw_reparse_map.end()) {
        uint32_t old_tag = 0;
        if (it->second.size() >= 4) memcpy(&old_tag, it->second.data(), 4);
        if (!(old_tag & 0x80000000u)) custom_reparse_cnt.fetch_sub(1, std::memory_order_release);
        it->second = std::move(copy);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(raw_reparse_map)::value_type) + sizeof(void *) * 4u + 64u)) return;
        raw_reparse_map.emplace(InodeKey{ dev, ino }, std::move(copy));
        raw_reparse_cnt.fetch_add(1, std::memory_order_release);
    }
    if (is_custom) custom_reparse_cnt.fetch_add(1, std::memory_order_release);
}
void raw_reparse_del(dev_t dev, ino_t ino)
{
    tt::SysvScopedLock l(raw_reparse_lock);
    auto it = raw_reparse_map.find({ dev, ino });
    if (it == raw_reparse_map.end()) return;
    uint32_t old_tag = 0;
    if (it->second.size() >= 4) memcpy(&old_tag, it->second.data(), 4);
    if (!(old_tag & 0x80000000u)) custom_reparse_cnt.fetch_sub(1, std::memory_order_release);
    raw_reparse_map.erase(it);
    raw_reparse_cnt.fetch_sub(1, std::memory_order_release);
}
bool raw_reparse_get(dev_t dev, ino_t ino, std::vector<uint8_t> &out)
{
    tt::SysvScopedLock l(raw_reparse_lock);
    auto it = raw_reparse_map.find({ dev, ino });
    if (it == raw_reparse_map.end()) return false;
    out = it->second;
    return true;
}

NTSTATUS errno_status(int e)
{
    switch (e) {
    case EACCES: case EPERM: case EROFS: case EBUSY: return ST_ACCESS_DENIED_;
    case ENOTEMPTY: case EEXIST: return ST_NOT_EMPTY;
    case ENOENT: return ST_NAME_NOT_FOUND;
    case ENOMEM: return (NTSTATUS)0xC0000017;
    default: return ST_INVALID_PARAMETER_;
    }
}
inline uint16_t rd16(const uint8_t *p) { return tt_rd16_le(p); }
inline uint32_t rd32(const uint8_t *p) { return tt_rd32_le(p); }
inline void wr16(uint8_t *p, uint16_t v) { tt_wr16_le(p, v); }
inline void wr32(uint8_t *p, uint32_t v) { tt_wr32_le(p, v); }
static bool try_u16(const char *s, std::u16string &out)
{
    out.clear();
    if (!s || !*s) return true;
    WCHAR *w = tt_u2w(s, -1);
    if (!w) return false;
    size_t n = tt_wcslen(w);
    bool ok = tt::try_str_reserve(out, n);
    if (ok) out.assign((const char16_t *)w, n);
    free(w);
    return ok;
}

/* the handle now names what is at path: an O_PATH link, or (open_flags) the new directory or file */
pthread_mutex_t rebind_lock = PTHREAD_MUTEX_INITIALIZER;
int rebind_test_mode(void)
{
    static const int mode = []() __attribute__((noinline, cold)) {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *m = getenv("TITANIA_TEST_REBIND_DUP3");
        if (!h || strcmp(h, "1") || !m) return 0;
        if (!strcmp(m, "eintr")) return 1;
        if (!strcmp(m, "ebusy")) return 2;
        return 0;
    }();
    return mode;
}
NTSTATUS rebind(tt_object *o, const std::string &path, int nfd, bool link, bool dir)
{
    if (nfd < 0) return errno_status(errno);
    char *np = strdup(path.c_str());
    if (!np) {
        if (nfd != o->u.file.fd) close(nfd);
        return (NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */;
    }
    {
        tt::SysvScopedLock l(rebind_lock);
        int r = -1, e = 0;
        const int tmode = rebind_test_mode();
        bool inject_eintr = (tmode == 1);
        do {
            if (__builtin_expect(tmode != 0, 0)) {
                if (tmode == 2) { r = -1; errno = EBUSY; break; }
                if (inject_eintr) { inject_eintr = false; r = -1; errno = EINTR; continue; }
            }
            r = dup3(nfd, o->u.file.fd, O_CLOEXEC);
        } while (r < 0 && errno == EINTR);
        if (r < 0) e = errno;
        if (nfd != o->u.file.fd) close(nfd);
        if (r < 0) { free(np); return errno_status(e); }
        bool doc = o->u.file.delete_on_close, pd = o->u.file.posix_delete;
        o->u.file.delete_on_close = o->u.file.posix_delete = false;   /* the share state of the replaced name goes, no delete */
        tt_share_close(o);
        o->u.file.delete_on_close = doc; o->u.file.posix_delete = pd;
        o->u.file.link = link ? TT_FILE_LINK : 0;
        o->u.file.is_dir = dir;
        tt_file_path_set(o, np);
        if (!link) tt_share_open(o, o->u.file.access, 7, false);   /* a new file: no other open of it */
    }
    tt_ci_cache_invalidate_dir(path.c_str());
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
    struct stat ls{};
    bool has_ls = !fstat(o->u.file.fd, &ls);
    if (has_ls && S_ISSOCK(ls.st_mode)) {
        if (outl < 8) return ST_TOO_SMALL;
        uint8_t hdr[8];
        wr32(hdr, 0x80000023u /* IO_REPARSE_TAG_AF_UNIX */);
        wr16(hdr + 4, 0);
        wr16(hdr + 6, 0);
        if (!tt_poke_copy(out, hdr, 8)) return (NTSTATUS)0xC0000005;
        *ret = 8;
        return ST_OK;
    }
    std::vector<uint8_t> raw;
    if (has_ls && raw_reparse_get(ls.st_dev, ls.st_ino, raw)) {
        if (raw.size() >= 4 && ((rd32(raw.data()) & 0x80000000u) != 0) == (o->u.file.link == TT_FILE_LINK)) {
            if (outl < 28) return ST_TOO_SMALL;
            ULONG total = (ULONG)raw.size();
            ULONG c = total < outl ? total : outl;
            if (!tt_poke_copy(out, raw.data(), c)) return (NTSTATUS)0xC0000005;
            *ret = c;
            return c < total ? ST_OVERFLOW : ST_OK;
        }
        raw_reparse_del(ls.st_dev, ls.st_ino);
    }
    if (o->u.file.link != TT_FILE_LINK) return ST_NOT_REPARSE;
    if (outl < 28) return ST_TOO_SMALL;   /* under sizeof(REPARSE_GUID_DATA_BUFFER) (Win11: < 28 bytes is too small) */
    std::string tbuf;
    if (!tt_readlinkat_str(o->u.file.fd, "", tbuf)) return errno_status(errno);
    if (tbuf.empty()) return ST_NOT_REPARSE;
    char *t = tbuf.data();
    bool junction = tt_file_link_tag(o) == TAG_MOUNT_POINT;
    std::u16string print, sub;
    ULONG flags = 0;
    std::string lpath, rsub, rprint;
    uint32_t rflags = 0;
    if (tt_handle_name(o, &lpath) && has_ls && tt_link_rtarget_get(lpath.c_str(), &ls, &rflags, &rsub, &rprint)) {
        if (!try_u16(rsub.c_str(), sub) || !try_u16(rprint.c_str(), print)) return (NTSTATUS)0xC0000017;
        flags = rflags;
    } else if (t[0] == '/') {   /* absolute: the Windows path it names ("Z:\..." outside the drives) */
        char *w = tt_unix_to_win(t);
        bool ok = try_u16(w ? w : t, print);
        free(w);
        if (!ok || !tt::try_str_reserve(sub, print.size() + 4)) return (NTSTATUS)0xC0000017;
        sub = u"\\??\\";
        sub += print;
    } else {
        junction = false;
        for (char *p = t; *p; p++) if (*p == '/') *p = '\\';
        if (!try_u16(t, print) || !tt::try_str_reserve(sub, print.size())) return (NTSTATUS)0xC0000017;
        sub = print;
        flags = 1;   /* SYMLINK_FLAG_RELATIVE */
    }
    /* a junction as mklink /J makes it: SubstituteName then PrintName, each NUL-terminated, no Flags; a symlink as
     * CreateSymbolicLink does: PrintName then SubstituteName */
    ULONG ps = (ULONG)print.size() * 2, ss = (ULONG)sub.size() * 2;
    ULONG names = ps + ss + (junction ? 4 : 0), fixed = junction ? 8 : 12, data = fixed + names, total = 8 + data;
    if (data > 0xFFFF) return ST_DATA_INVALID;
    std::string buf;
    if (!tt::try_str_reset_resize(buf, total)) return (NTSTATUS)0xC0000017;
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
    if (!tt_poke_copy(out, b, c)) return (NTSTATUS)0xC0000005;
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
    std::u16string s;
    if (!tt::try_str_reset_resize(s, sl / 2u)) return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
    memcpy(&s[0], nb + so, sl);
    while (!s.empty() && !s.back()) s.pop_back();
    if (s.empty()) return ST_DATA_INVALID;
    std::u16string ps;
    if (pl) {
        if (!tt::try_str_reset_resize(ps, pl / 2u)) return (NTSTATUS)0xC0000017;
        memcpy(&ps[0], nb + po, pl);
        while (!ps.empty() && !ps.back()) ps.pop_back();
    }
    bool relative = tag == TAG_SYMLINK && (rd32(in + 16) & 1);
    char *u8 = tt_w2u((const WCHAR *)s.c_str(), -1);
    if (!u8) return (NTSTATUS)0xC0000017;
    std::string orig_sub;
    size_t u8_len = strlen(u8);
    if (u8_len) {
        if (!tt::try_str_reset_resize(orig_sub, u8_len)) { free(u8); return (NTSTATUS)0xC0000017; }
        memcpy(&orig_sub[0], u8, u8_len);
    }
    free(u8);
    std::string orig_print;
    if (!ps.empty()) {
        char *p8 = tt_w2u((const WCHAR *)ps.c_str(), -1);
        if (!p8) return (NTSTATUS)0xC0000017;
        size_t p8_len = strlen(p8);
        if (p8_len) {
            if (!tt::try_str_reset_resize(orig_print, p8_len)) { free(p8); return (NTSTATUS)0xC0000017; }
            memcpy(&orig_print[0], p8, p8_len);
        }
        free(p8);
    }
    std::string w;
    if (!orig_sub.empty()) {
        if (!tt::try_str_reserve(w, orig_sub.size())) return (NTSTATUS)0xC0000017;
        w.assign(orig_sub);
    }
    if (relative) {
        if ((w.size() > 1 && w[1] == ':') || w.find('/') != std::string::npos ||
            w.find("\\\\") != std::string::npos || !w.compare(0, 4, "\\??\\")) {
            *target = ".tt-nt-bad/c0000033";   /* STATUS_OBJECT_NAME_INVALID */
            *save_rt = true; *rt_flags = 1; *rt_sub = std::move(orig_sub); *rt_print = std::move(orig_print);
            return ST_OK;
        }
        if (w[0] == '\\') {
            /* Root-relative symlink ("\foo" / "\") with SYMLINK_FLAG_RELATIVE: resolve on the link's own drive for Linux traversal,
             * and keep the exact Windows SubstituteName/PrintName/Flags in rtarget metadata. */
            char *lw = tt_unix_to_win(link_unix.c_str());
            char drv = (lw && isalpha((unsigned char)lw[0]) && lw[1] == ':') ? lw[0] : 'C';
            free(lw);
            std::string dw;
            size_t dw_len = 0;
            if (!tt::checked_add(w.size(), (size_t)2u, &dw_len) || !tt::try_str_reserve(dw, dw_len))
                return (NTSTATUS)0xC0000017;
            dw.push_back(drv); dw.push_back(':'); dw.append(w);
            char *u = nullptr;
            { tt::Wow64NoRedir nr; u = tt_win_to_unix(dw.c_str()); }
            if (!u) { *target = ".tt-nt-bad/c0000033"; *save_rt = true; *rt_flags = 1; *rt_sub = std::move(orig_sub); *rt_print = std::move(orig_print); return ST_OK; }
            size_t ulen = strlen(u);
            if (ulen && !tt::try_str_reserve(*target, ulen)) { free(u); return (NTSTATUS)0xC0000017; }
            target->assign(u, ulen);
            free(u);
            *save_rt = true; *rt_flags = 1; *rt_sub = std::move(orig_sub); *rt_print = std::move(orig_print);
            return ST_OK;
        }
        /* Check if relative ".." chain unwinds past the drive root (Win11: STATUS_IO_REPARSE_DATA_INVALID). */
        char *lw = tt_unix_to_win(link_unix.c_str());
        int depth = 0;
        if (lw && isalpha((unsigned char)lw[0]) && lw[1] == ':') {
            const char *p = lw + 2;
            while (*p == '\\' || *p == '/') p++;
            const char *last = strrchr(p, '\\');
            if (last) {
                for (const char *q = p; q <= last; q++) if (*q == '\\') depth++;
            }
        }
        free(lw);
        int cur_d = depth;
        bool underflow = false;
        size_t pos = 0;
        while (pos < w.size()) {
            size_t sl = w.find('\\', pos);
            size_t end = sl == std::string::npos ? w.size() : sl;
            size_t seg_len = end - pos;
            if (seg_len == 2 && w[pos] == '.' && w[pos + 1] == '.') { if (--cur_d < 0) { underflow = true; break; } }
            else if (seg_len > 0 && !(seg_len == 1 && w[pos] == '.')) cur_d++;
            if (sl == std::string::npos) break;
            pos = sl + 1;
        }
        if (underflow) {
            *target = ".tt-nt-bad/c0000278";   /* STATUS_IO_REPARSE_DATA_INVALID */
            *save_rt = true; *rt_flags = 1; *rt_sub = std::move(orig_sub); *rt_print = std::move(orig_print);
            return ST_OK;
        }
        for (char &ch : w) if (ch == '\\') ch = '/';
        while (w.size() >= 2 && w[w.size() - 2] == '/' && w.back() == '.') w.resize(w.size() - 2);
        *target = std::move(w);
        *save_rt = true; *rt_flags = 1; *rt_sub = std::move(orig_sub); *rt_print = std::move(orig_print);
        return ST_OK;
    }
    /* ("\DosDevices" is a link to "\??": sweep130 reparse.junction_target.DosDevices.*) */
    size_t nt = !w.compare(0, 4, "\\??\\") ? 4 : !strncasecmp(w.c_str(), "\\DosDevices\\", 12) ? 12 : 0;
    if (nt) {
        w.erase(0, nt);
        /* Reject raw "." or ".." components inside absolute NT reparse targets (Win11: PATH_NOT_FOUND for "\.\", NAME_INVALID for "\..\"). */
        if (w.find("\\..\\") != std::string::npos || (w.size() >= 3 && !w.compare(w.size() - 3, 3, "\\.."))) {
            *target = ".tt-nt-bad/c0000033";   /* STATUS_OBJECT_NAME_INVALID */
            *save_rt = true; *rt_flags = 0; *rt_sub = std::move(orig_sub); *rt_print = std::move(orig_print);
            return ST_OK;
        }
        if (w.find("\\.\\") != std::string::npos || (w.size() >= 2 && !w.compare(w.size() - 2, 2, "\\."))) {
            *target = ".tt-nt-bad/c000003a";   /* STATUS_OBJECT_PATH_NOT_FOUND */
            *save_rt = true; *rt_flags = 0; *rt_sub = std::move(orig_sub); *rt_print = std::move(orig_print);
            return ST_OK;
        }
        if (!strncasecmp(w.c_str(), "Volume{", 7) && w.size() >= 44 && w[43] == '}' && (w.size() == 44 || w[44] == '\\' || w[44] == '/')) {
            std::string vp;
            size_t vp_len = 0;
            if (!tt::checked_add(w.size(), (size_t)5u, &vp_len) || !tt::try_str_reserve(vp, vp_len))
                return (NTSTATUS)0xC0000017;
            vp.append("\\\\?\\"); vp.append(w);
            if (w.size() == 44) vp.push_back('\\');
            char *u = nullptr;
            { tt::Wow64NoRedir nr; u = tt_win_to_unix(vp.c_str()); }
            if (!u) return ST_DATA_INVALID;
            size_t ulen = strlen(u);
            if (ulen && !tt::try_str_reserve(*target, ulen)) { free(u); return (NTSTATUS)0xC0000017; }
            target->assign(u, ulen);
            free(u);
            *save_rt = true; *rt_flags = 0; *rt_sub = std::move(orig_sub); *rt_print = std::move(orig_print);
            return ST_OK;
        }
        if (w.size() >= 3 && w[1] == ':' && (w[2] == '\\' || w[2] == '/') && isalpha((unsigned char)w[0])) {
            char *u = nullptr;
            { tt::Wow64NoRedir nr; u = tt_win_to_unix(w.c_str()); }
            if (!u) return ST_DATA_INVALID;
            size_t ulen = strlen(u);
            if (ulen && !tt::try_str_reserve(*target, ulen)) { free(u); return (NTSTATUS)0xC0000017; }
            target->assign(u, ulen);
            free(u);
            *save_rt = true; *rt_flags = 0; *rt_sub = std::move(orig_sub); *rt_print = std::move(orig_print);
            return ST_OK;
        }
        *target = ".tt-nt-bad/c0000033";
        *save_rt = true; *rt_flags = 0; *rt_sub = std::move(orig_sub); *rt_print = std::move(orig_print);
        return ST_OK;
    }
    if (tag == TAG_SYMLINK && !strncasecmp(w.c_str(), "\\Device\\NamedPipe", 17)) {
        size_t need = 0;
        if (!tt::checked_add(w.size(), (size_t)11u, &need) || !tt::try_str_reserve(*target, need))
            return (NTSTATUS)0xC0000017;
        target->assign(".tt-nt-dev/");
        target->append(w);
        *save_rt = true; *rt_flags = 0; *rt_sub = std::move(orig_sub); *rt_print = std::move(orig_print);
        return ST_OK;
    }
    /* Arbitrary non-NT target (e.g. "foobar", "\\?\...", "C:\...", ".\..."): Win11 accepts FSCTL_SET_REPARSE_POINT
     * and fails later resolution with STATUS_OBJECT_NAME_INVALID. */
    *target = ".tt-nt-bad/c0000033";
    *save_rt = true; *rt_flags = 0; *rt_sub = std::move(orig_sub); *rt_print = std::move(orig_print);
    return ST_OK;
}

/* SET on a directory replaces it (rmdir + rename, a short window another name can take): other handles to it keep the
 * removed directory, where Windows keeps one object that gains the reparse attribute */
NTSTATUS set_reparse(tt_object *o, DWORD access, const void *in, ULONG inl)
{
    const uint8_t *b = (const uint8_t *)in;
    if (!b || inl < 8) return ST_DATA_INVALID;
    ULONG tag = rd32(b);
    if (tag == 0 || tag == 1) return ST_TAG_INVALID;
    bool is_ms = (tag & 0x80000000u) != 0;
    if (is_ms) {
        if (rd16(b + 4) + 8u != inl) return ST_DATA_INVALID;
    } else {
        if (inl < 24 || rd16(b + 4) + 24u != inl) return ST_DATA_INVALID;
    }
    if (access && !(access & (2 /* FILE_WRITE_DATA */ | 0x100 /* FILE_WRITE_ATTRIBUTES */))) return ST_ACCESS_DENIED_;
    if (o->u.file.link == TT_FILE_VIA_LINK) return ST_ACCESS_DENIED_;   /* the target behind a link: never changed through it */
    std::string path;
    if (!tt_handle_name(o, &path)) return ST_NAME_NOT_FOUND;
    if (tt_drive_root_path(path.c_str())) return ST_ACCESS_DENIED_;   /* a drive root never becomes a reparse point (its dosdevices link stays) */
    struct stat st;
    bool link = o->u.file.link == TT_FILE_LINK;
    bool plain = o->u.file.link == TT_FILE_VIA_PLAIN;   /* a prefix folder: its prefix link is replaced, the host folder stays */
    if (fstat(o->u.file.fd, &st)) return errno_status(errno);   /* a link opened as itself: the link's own stat */
    if (!is_ms) {
        /* Custom (third-party) reparse tag: attach raw REPARSE_GUID_DATA_BUFFER bytes to the inode without turning it into a symlink. */
        if (link) return ST_TAG_MISMATCH;
        bool dir = S_ISDIR(st.st_mode);
        if (dir && !(tag & 0x10000000u /* IO_REPARSE_TAG_DIRECTORY */) && !tt_dir_is_empty(path.c_str()))
            return ST_NOT_EMPTY;
        std::vector<uint8_t> existing;
        if (raw_reparse_get(st.st_dev, st.st_ino, existing) && existing.size() >= 24) {
            if (rd32(existing.data()) != tag || memcmp(existing.data() + 8, b + 8, 16) != 0)
                return ST_TAG_MISMATCH;
        }
        raw_reparse_set(st.st_dev, st.st_ino, b, inl);
        return ST_OK;
    }
    if (tag != TAG_SYMLINK && tag != TAG_MOUNT_POINT) return ST_NOT_SUPPORTED;
    bool dir = link ? (tt_file_link_stat(o, nullptr) & 0x10) != 0 : S_ISDIR(st.st_mode);
    if (tag == TAG_MOUNT_POINT && !dir) return ST_NOT_A_DIRECTORY;   /* before the tag check: a file symlink (Win11) */
    ULONG made = link ? tt_link_mark_get(path.c_str(), &st, nullptr) : 0;
    if (made && made != tag) return ST_TAG_MISMATCH;   /* new data for a reparse point keeps its tag */
    if (!link) {
        std::vector<uint8_t> existing;
        if (raw_reparse_get(st.st_dev, st.st_ino, existing)) return ST_TAG_MISMATCH;
        if (!dir && !S_ISREG(st.st_mode)) return ST_INVALID_PARAMETER_;
        if (dir && !tt_dir_is_empty(path.c_str())) return ST_NOT_EMPTY;
        if (!dir && st.st_size) return ST_DATA_INVALID;   /* Win11: non-empty file returns STATUS_IO_REPARSE_DATA_INVALID */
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
    (void)tt_sync_parent_dir(path.c_str());
    if (link) { raw_reparse_del(st.st_dev, st.st_ino); tt_link_mark_drop(path.c_str(), &st); }
    tt_link_mark_set(path.c_str(), tag, dir);
    if (save_rt) tt_link_rtarget_set(path.c_str(), rt_flags, rt_sub, rt_print);
    struct stat nst{};
    bool has_nst = !lstat(path.c_str(), &nst);
    if (has_nst) raw_reparse_set(nst.st_dev, nst.st_ino, b, inl);
    if (link && reparse_data_cnt.load(std::memory_order_acquire)) {
        tt::SysvScopedLock l(raw_reparse_lock);
        auto it = reparse_data_map.find({ st.st_dev, st.st_ino });
        if (it != reparse_data_map.end()) {
            if (has_nst && (nst.st_dev != st.st_dev || nst.st_ino != st.st_ino)) {
                auto nit = reparse_data_map.find({ nst.st_dev, nst.st_ino });
                if (nit != reparse_data_map.end()) {
                    nit->second = std::move(it->second);
                    reparse_data_map.erase(it);
                    reparse_data_cnt.fetch_sub(1, std::memory_order_release);
                } else {
                    auto nh = reparse_data_map.extract(it);
                    nh.key() = InodeKey{ nst.st_dev, nst.st_ino };
                    reparse_data_map.insert(std::move(nh));
                }
            } else if (!has_nst) {
                reparse_data_map.erase(it);
                reparse_data_cnt.fetch_sub(1, std::memory_order_release);
            }
        }
    }
    return rebind(o, path, (int)TEMP_FAILURE_RETRY(open(path.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC)), true, dir);
}

NTSTATUS delete_reparse(tt_object *o, DWORD access, const void *in, ULONG inl)
{
    const uint8_t *b = (const uint8_t *)in;
    if (!b || !inl) return ST_INVALID_BUFFER_SIZE;
    if (inl < 8) return ST_DATA_INVALID;
    ULONG tag = rd32(b);
    if (tag == 0 || tag == 1) return ST_TAG_INVALID;
    bool is_ms = (tag & 0x80000000u) != 0;
    /* Microsoft tags: REPARSE_DATA_BUFFER_HEADER_SIZE (8) or sizeof(REPARSE_DATA_BUFFER) (24);
     * Custom tags: REPARSE_GUID_DATA_BUFFER_HEADER_SIZE (24). Never sizeof(REPARSE_GUID_DATA_BUFFER) (28). */
    if (rd16(b + 4) != 0 || (is_ms ? (inl != 8 && inl != 24) : (inl != 24))) return ST_DATA_INVALID;
    struct stat ls{};
    if (fstat(o->u.file.fd, &ls)) return errno_status(errno);
    if (!is_ms) {
        std::vector<uint8_t> existing;
        if (!raw_reparse_get(ls.st_dev, ls.st_ino, existing) || existing.size() < 24) {
            return o->u.file.link == TT_FILE_LINK ? ST_TAG_MISMATCH : ST_NOT_REPARSE;
        }
        if (rd32(existing.data()) != tag || memcmp(existing.data() + 8, b + 8, 16) != 0)
            return ST_TAG_MISMATCH;
        if (access && !(access & (2 | 0x100))) return ST_ACCESS_DENIED_;
        raw_reparse_del(ls.st_dev, ls.st_ino);
        return ST_OK;
    }
    if (o->u.file.link != TT_FILE_LINK) return ST_NOT_REPARSE;
    if (tag != TAG_SYMLINK && tag != TAG_MOUNT_POINT) return ST_TAG_MISMATCH;
    if (access && !(access & (2 | 0x100))) return ST_ACCESS_DENIED_;
    std::string path;
    if (!tt_handle_name(o, &path)) return ST_NAME_NOT_FOUND;
    ULONG made = tt_link_mark_get(path.c_str(), &ls, nullptr);
    if (made && made != tag) return ST_TAG_MISMATCH;   /* a junction is no symlink, nor the other way round */
    bool dir = (tt_file_link_stat(o, nullptr) & 0x10) != 0;
    if (dir) {   /* the link goes, an empty directory takes its name (rename cannot put a directory over a link; Linux has no
                  * inode-checked unlink, so a name swapped in after tt_handle_name's check would go: a short window) */
        std::string tbuf;
        if (!tt_readlinkat_str(o->u.file.fd, "", tbuf)) return errno_status(errno);
        if (tbuf.empty()) return ST_NOT_REPARSE;
        if (unlink(path.c_str())) return errno_status(errno);
        raw_reparse_del(ls.st_dev, ls.st_ino);
        tt_link_mark_drop(path.c_str(), &ls);
        if (mkdir(path.c_str(), 0755)) { int e = errno; if (symlink(tbuf.c_str(), path.c_str())) {} return errno_status(e); }   /* the link back */
        (void)tt_sync_parent_dir(path.c_str());
        return rebind(o, path, (int)TEMP_FAILURE_RETRY(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)), false, true);
    }
    std::string tmp = temp_name(path);
    int fd = (int)TEMP_FAILURE_RETRY(open(tmp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644));
    if (fd < 0) return errno_status(errno);
    uint8_t *saved_raw = nullptr;
    int saved_fd = -1;
    uint64_t saved_len = 0;
    if (reparse_data_cnt.load(std::memory_order_acquire)) {
        tt::SysvScopedLock l(raw_reparse_lock);
        auto it = reparse_data_map.find({ ls.st_dev, ls.st_ino });
        if (it != reparse_data_map.end() && it->second.size()) {
            saved_len = it->second.size();
            if (it->second.fd >= 0) {
                saved_fd = fcntl(it->second.fd, F_DUPFD_CLOEXEC, 0);
                if (saved_fd < 0) { int e = errno; close(fd); unlink(tmp.c_str()); return errno_status(e); }
            } else {
                saved_raw = (uint8_t *)malloc(it->second.n);
                if (!saved_raw) { close(fd); unlink(tmp.c_str()); return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */ }
                memcpy(saved_raw, it->second.p, it->second.n);
            }
        }
    }
    tt::Malloc<uint8_t> saved_data(saved_raw);
    if (saved_fd >= 0) {
        size_t csz = saved_len < 65536u ? (size_t)saved_len : 65536u;
        tt::Malloc<uint8_t> cbuf((uint8_t *)malloc(csz));
        if (!cbuf.get()) { close(saved_fd); close(fd); unlink(tmp.c_str()); return (NTSTATUS)0xC0000017; }
        uint64_t off = 0;
        bool use_linear = false;
        while (off < saved_len) {
            uint64_t cur = off, end = saved_len;
            if (!use_linear) {
                off_t d = lseek(saved_fd, (off_t)off, SEEK_DATA);
                if (d < 0) {
                    if (errno == ENXIO) break;   /* trailing sparse hole */
                    if (errno == EINVAL || errno == ENOTSUP) {
                        use_linear = true;
                    } else {
                        int e = errno; close(saved_fd); close(fd); unlink(tmp.c_str()); return errno_status(e);
                    }
                } else {
                    if ((uint64_t)d >= saved_len) break;
                    off_t h = lseek(saved_fd, d, SEEK_HOLE);
                    cur = (uint64_t)d;
                    end = (h <= d || (uint64_t)h > saved_len) ? saved_len : (uint64_t)h;
                }
            }
            while (cur < end) {
                size_t step = (end - cur) < csz ? (size_t)(end - cur) : csz;
                ssize_t r = tt_pread_some(saved_fd, cbuf.get(), step, cur);
                if (r < 0) { int e = errno; close(saved_fd); close(fd); unlink(tmp.c_str()); return errno_status(e); }
                if (r == 0) { off = saved_len; break; }
                bool write_it = !use_linear;
                if (use_linear) {
                    for (ssize_t k = 0; k < r; k++) if (cbuf.get()[k]) { write_it = true; break; }
                }
                if (write_it && !tt_pwrite_all(fd, cbuf.get(), (size_t)r, cur)) {
                    int e = errno; close(saved_fd); close(fd); unlink(tmp.c_str()); return errno_status(e);
                }
                cur += (uint64_t)r;
            }
            if (off < saved_len) off = end;
        }
        close(saved_fd);
        if (tt_ftruncate_eintr(fd, (off_t)saved_len) < 0 || lseek(fd, 0, SEEK_SET) < 0) {
            int e = errno; close(fd); unlink(tmp.c_str()); return errno_status(e);
        }
    } else if (saved_len) {
        if (!tt_write_all_fd(fd, saved_data.get(), (size_t)saved_len) || lseek(fd, 0, SEEK_SET) < 0) {
            int e = errno; close(fd); unlink(tmp.c_str()); return errno_status(e);
        }
    }
    if (int se = tt_fd_sync(fd, false)) { close(fd); unlink(tmp.c_str()); return errno_status(se); }
    if (rename(tmp.c_str(), path.c_str())) { int e = errno; close(fd); unlink(tmp.c_str()); return errno_status(e); }
    (void)tt_sync_parent_dir(path.c_str());
    if (reparse_data_cnt.load(std::memory_order_acquire) || reparse_pos_cnt.load(std::memory_order_acquire)) {
        tt::SysvScopedLock l(raw_reparse_lock);
        if (reparse_data_map.erase({ ls.st_dev, ls.st_ino }))
            reparse_data_cnt.fetch_sub(1, std::memory_order_release);
        reparse_pos_erase_locked(o);
    }
    raw_reparse_del(ls.st_dev, ls.st_ino);
    tt_link_mark_drop(path.c_str(), &ls);
    return rebind(o, path, fd, false, false);
}
} // namespace

bool tt_reparse_link_read(tt_object *o, void *buf, DWORD n, int64_t off, bool has_off, DWORD *done)
{
    struct stat ls{};
    if (!o || o->u.file.fd < 0 || fstat(o->u.file.fd, &ls)) return false;
    if (n && (!buf || !tt_mem_writable(buf, n))) return false;
    uint64_t pos = 0;
    DWORD want = 0;
    int dup_fd = -1;
    uint8_t *inline_raw = nullptr;
    {
        tt::SysvScopedLock l(raw_reparse_lock);
        pos = has_off ? (uint64_t)(off < 0 ? 0 : off) : reparse_pos_get_locked(o);
        auto it = reparse_data_map.find({ ls.st_dev, ls.st_ino });
        if (it != reparse_data_map.end() && pos < it->second.size() && n) {
            uint64_t avail = it->second.size() - pos;
            want = (DWORD)(avail < n ? avail : n);
            if (it->second.fd >= 0) {
                dup_fd = fcntl(it->second.fd, F_DUPFD_CLOEXEC, 0);
                if (dup_fd < 0) return false;
            } else {
                inline_raw = (uint8_t *)malloc(want);
                if (!inline_raw) return false;
                memcpy(inline_raw, it->second.p + pos, want);
            }
        }
    }
    tt::Malloc<uint8_t> local(inline_raw);
    DWORD got = 0;
    if (dup_fd >= 0) {
        size_t csz = want < 65536u ? want : 65536u;
        tt::Malloc<uint8_t> cbuf((uint8_t *)malloc(csz));
        bool ok = cbuf.get() != nullptr;
        while (ok && got < want) {
            size_t step = want - got;
            if (step > csz) step = csz;
            ssize_t r = tt_pread_some(dup_fd, cbuf.get(), step, pos + got);
            if (r <= 0) { ok = (r == 0); break; }
            if (!tt_poke_copy((uint8_t *)buf + got, cbuf.get(), (size_t)r)) { ok = false; break; }
            got += (DWORD)r;
        }
        close(dup_fd);
        if (!ok) return false;
    } else if (want) {
        if (!tt_poke_copy(buf, local.get(), want)) return false;
        got = want;
    }
    if (!has_off && got) {
        tt::SysvScopedLock l(raw_reparse_lock);
        reparse_pos_set_locked(o, pos + got);
    }
    if (done) *done = got;
    return true;
}

bool tt_reparse_link_write(tt_object *o, const void *buf, DWORD n, int64_t off, bool has_off, DWORD *done)
{
    struct stat ls{};
    if (!o || o->u.file.fd < 0 || fstat(o->u.file.fd, &ls)) return false;
    if (n && (!buf || !tt_mem_readable(buf, n))) return false;
    /* Copy small writes before acquiring raw_reparse_lock so a fault/OOM never spuriously extends file size. */
    uint8_t *pre_raw = nullptr;
    if (n > 0 && n <= ReparseData::INLINE_MAX) {
        pre_raw = (uint8_t *)malloc(n);
        if (!pre_raw) return false;
        if (!tt_peek_copy(pre_raw, buf, n)) { free(pre_raw); return false; }
    }
    tt::Malloc<uint8_t> pre_buf(pre_raw);
    uint64_t pos = 0, end = 0;
    int dup_fd = -1;
    {
        tt::SysvScopedLock l(raw_reparse_lock);
        pos = has_off ? (uint64_t)(off < 0 ? 0 : off) : reparse_pos_get_locked(o);
        end = pos + n;
        if (end < pos || end > (uint64_t)INT64_MAX) return false;
        if (n) {
            auto it = reparse_data_map.find({ ls.st_dev, ls.st_ino });
            if (it == reparse_data_map.end()) {
                ReparseData d;
                if (!d.resize(end)) return false;
                if (!tt::try_alloc_probe(sizeof(decltype(reparse_data_map)::value_type) + sizeof(void *) * 4u + 64u)) return false;
                auto res = reparse_data_map.emplace(InodeKey{ ls.st_dev, ls.st_ino }, std::move(d));
                it = res.first;
                reparse_data_cnt.fetch_add(1, std::memory_order_release);
            } else if (it->second.size() < end) {
                if (!it->second.resize(end)) return false;
            }
            if (it->second.fd >= 0) {
                dup_fd = fcntl(it->second.fd, F_DUPFD_CLOEXEC, 0);
                if (dup_fd < 0) return false;
            } else {
                memcpy(it->second.p + pos, pre_buf.get(), n);
                if (!has_off) reparse_pos_set_locked(o, pos + n);
            }
        }
    }
    if (dup_fd >= 0) {
        bool ok = true;
        if (pre_buf.get()) {
            ok = tt_pwrite_all(dup_fd, pre_buf.get(), n, pos);
        } else {
            size_t csz = n < 65536u ? n : 65536u;
            tt::Malloc<uint8_t> cbuf((uint8_t *)malloc(csz));
            ok = cbuf.get() != nullptr;
            DWORD put = 0;
            while (ok && put < n) {
                size_t step = n - put;
                if (step > csz) step = csz;
                if (!tt_peek_copy(cbuf.get(), (const uint8_t *)buf + put, step) ||
                    !tt_pwrite_all(dup_fd, cbuf.get(), step, pos + put)) {
                    ok = false;
                    break;
                }
                put += (DWORD)step;
            }
        }
        close(dup_fd);
        if (!ok) return false;
        if (!has_off && n) {
            tt::SysvScopedLock l(raw_reparse_lock);
            reparse_pos_set_locked(o, pos + n);
        }
    }
    if (done) *done = n;
    return true;
}

LONGLONG tt_reparse_link_size(tt_object *o)
{
    if (!o || o->u.file.fd < 0 || !reparse_data_cnt.load(std::memory_order_acquire)) return 0;
    struct stat ls{};
    if (fstat(o->u.file.fd, &ls)) return 0;
    tt::SysvScopedLock l(raw_reparse_lock);
    auto it = reparse_data_map.find({ ls.st_dev, ls.st_ino });
    return it == reparse_data_map.end() ? 0 : (LONGLONG)it->second.size();
}

bool tt_reparse_link_seek(tt_object *o, LONGLONG dist, DWORD method, LONGLONG *newpos)
{
    struct stat ls{};
    if (!o || o->u.file.fd < 0 || fstat(o->u.file.fd, &ls)) return false;
    LONGLONG target = 0;
    {
        tt::SysvScopedLock l(raw_reparse_lock);
        auto it = reparse_data_map.find({ ls.st_dev, ls.st_ino });
        LONGLONG cur = (LONGLONG)reparse_pos_get_locked(o);
        LONGLONG sz = it == reparse_data_map.end() ? 0 : (LONGLONG)it->second.size();
        LONGLONG base = method == 0 ? 0 : method == 1 ? cur : sz;
        if ((dist > 0 && base > INT64_MAX - dist) || (dist < 0 && base < INT64_MIN - dist)) return false;
        target = base + dist;
        if (target < 0) return false;
        reparse_pos_set_locked(o, (uint64_t)target);
    }
    if (newpos) *newpos = target;
    return true;
}

bool tt_reparse_link_truncate(tt_object *o)
{
    struct stat ls{};
    if (!o || o->u.file.fd < 0 || fstat(o->u.file.fd, &ls)) return false;
    tt::SysvScopedLock l(raw_reparse_lock);
    uint64_t pos = reparse_pos_get_locked(o);
    if (pos > (uint64_t)INT64_MAX) return false;
    auto it = reparse_data_map.find({ ls.st_dev, ls.st_ino });
    if (it != reparse_data_map.end()) {
        if (pos == 0) {
            reparse_data_map.erase(it);
            reparse_data_cnt.fetch_sub(1, std::memory_order_release);
        } else if (!it->second.resize(pos)) {
            return false;
        }
    } else if (pos > 0) {
        ReparseData d;
        if (!d.resize(pos)) return false;
        if (!tt::try_alloc_probe(sizeof(decltype(reparse_data_map)::value_type) + sizeof(void *) * 4u + 64u)) return false;
        reparse_data_map.emplace(InodeKey{ ls.st_dev, ls.st_ino }, std::move(d));
        reparse_data_cnt.fetch_add(1, std::memory_order_release);
    }
    return true;
}

void tt_reparse_handle_close(tt_object *o)
{
    if (!o || !reparse_pos_cnt.load(std::memory_order_acquire)) return;
    tt::SysvScopedLock l(raw_reparse_lock);
    reparse_pos_erase_locked(o);
}

bool tt_reparse_custom_any(void)
{
    return custom_reparse_cnt.load(std::memory_order_acquire) != 0;
}

void tt_reparse_raw_del(dev_t dev, ino_t ino)
{
    if (raw_reparse_cnt.load(std::memory_order_acquire)) raw_reparse_del(dev, ino);
    if (reparse_data_cnt.load(std::memory_order_acquire)) {
        tt::SysvScopedLock l(raw_reparse_lock);
        if (reparse_data_map.erase({ dev, ino }))
            reparse_data_cnt.fetch_sub(1, std::memory_order_release);
    }
}

bool tt_reparse_custom_get(dev_t dev, ino_t ino, ULONG *tag_out)
{
    if (!custom_reparse_cnt.load(std::memory_order_acquire)) return false;
    tt::SysvScopedLock l(raw_reparse_lock);
    auto it = raw_reparse_map.find({ dev, ino });
    if (it == raw_reparse_map.end() || it->second.size() < 4) return false;
    uint32_t tag = 0;
    memcpy(&tag, it->second.data(), 4);
    if (tag & 0x80000000u) return false;
    if (tag_out) *tag_out = tag;
    return true;
}

bool tt_reparse_bad_target_status(const char *unix_path, NTSTATUS *st_out)
{
    if (!unix_path) return false;
    std::string t;
    if (!tt_readlink_str(unix_path, t) || t.empty()) return false;
    if (!t.compare(0, 11, ".tt-nt-bad/") && t.size() >= 19) {
        unsigned long v = strtoul(t.c_str() + 11, nullptr, 16);
        if (st_out) *st_out = (NTSTATUS)v;
        return true;
    }
    return false;
}

bool tt_reparse_dev_target(const char *unix_path, std::string &dev_out)
{
    if (!unix_path) return false;
    std::string t;
    if (!tt_readlink_str(unix_path, t) || t.size() <= 11 || t.compare(0, 11, ".tt-nt-dev/") != 0) return false;
    dev_out.assign(t.c_str() + 11);
    return true;
}

/* the reparse FSCTLs on a file handle (DeviceIoControl, NtFsControlFile); false: not one of them */
bool tt_reparse_fsctl(tt_object *o, ULONG code, const void *in, ULONG inl, void *out, ULONG outl, NTSTATUS *st, ULONG *ret, DWORD handle_access)
{
    if (code != FSCTL_GET && code != FSCTL_SET && code != FSCTL_DELETE) return false;
    *ret = 0;
    DWORD eff_acc = handle_access ? handle_access : (o->type == TT_OBJ_FILE ? o->u.file.access : 0);
    struct stat fs;
    std::vector<uint8_t> copy;   /* the lengths in it are read more than once; what is longer than any reparse data fails by its length */
    if (code != FSCTL_GET && in) copy.resize(inl < 0x10020 ? inl : 0x10020);
    if (o->type == TT_OBJ_FILE && o->u.file.pipe)
        *st = ST_NOT_SUPPORTED;
    else if (o->type != TT_OBJ_FILE || o->u.file.fd < 0 || o->u.file.sock || o->u.file.hid || o->u.file.comm || o->u.file.xusb || o->u.file.disk
        || fstat(o->u.file.fd, &fs) || !(S_ISREG(fs.st_mode) || S_ISDIR(fs.st_mode) || S_ISLNK(fs.st_mode) || (code == FSCTL_GET && S_ISSOCK(fs.st_mode)))
        || tt_fat_name(o->u.file.fd))   /* anonymous pipes, devices, exFAT and FAT32 (run24 p51_sweep375 q1440.ops.*) */
        *st = (NTSTATUS)0xC0000010;   /* STATUS_INVALID_DEVICE_REQUEST */
    else if ((in && inl && !tt_mem_readable(in, inl)) || (out && outl && !tt_mem_writable(out, outl)) ||
             (!copy.empty() && !tt_peek_copy(copy.data(), in, copy.size())))
        *st = (NTSTATUS)0xC0000005;   /* a program's bad buffer: STATUS_ACCESS_VIOLATION (ERROR_NOACCESS), never a fault here */
    else if (code == FSCTL_GET) *st = get_reparse(o, inl, out, outl, ret);
    else if (code == FSCTL_SET) *st = set_reparse(o, eff_acc, copy.data(), inl);
    else *st = delete_reparse(o, eff_acc, copy.data(), inl);
    if (__builtin_expect(tt_debug, 0) && *st) {
        tt::Malloc<char> fp(o->type == TT_OBJ_FILE ? tt_file_path_dup(o) : nullptr);
        TT_TRACE("reparse FSCTL %#x on %s: status %#x\n", (unsigned)code, fp ? fp.get() : "?", (unsigned)*st);
    }
    return true;
}
