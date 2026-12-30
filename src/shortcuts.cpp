/*
 * Desktop integration: Windows shortcuts (.lnk) -> freedesktop menu entries, and opening Windows
 * files from the Linux desktop.
 *
 *   titania --open FILE            run a .exe/.com/.bat (or a .lnk's target with its arguments and
 *                                  working directory); a .lnk to a document opens it with xdg-open.
 *                                  The prefix is the one FILE lies in (<prefix>/drive_c/...) unless
 *                                  TITANIA_PREFIX is set. The MIME handler (titania.desktop) runs this.
 *   titania --sync-shortcuts [P]   make the menu match the shortcuts of prefix P (default: the
 *                                  current prefix): Start Menu\Programs (user and all users, not
 *                                  Startup) and the Desktop folders (user and Public)
 *   titania --remove-shortcuts [P] remove the menu entries Titania made (for prefix P, or all)
 *
 * Entries are $XDG_DATA_HOME/applications/titania-<id>.desktop (id: hash of the prefix and the
 * shortcut's path in it) with X-Titania-Owned/-Prefix/-Lnk/-Runtime keys, icons
 * $XDG_DATA_HOME/icons/hicolor/<n>x<n>/apps/titania-<id>.png extracted from the program (or the
 * shortcut's icon location: PE resources or .ico). Only files with those names and the
 * X-Titania-Owned key are ever removed.
 *
 * Removal follows the shortcuts: a process that created, saved, deleted or moved a .lnk (or deleted
 * folders through SHFileOperation) syncs its prefix when it exits; a sync also drops entries whose
 * prefix or .lnk is gone. For what Titania cannot see (a prefix deleted with rm, Titania
 * uninstalled) a sync installs a per-user sweep: $XDG_DATA_HOME/titania/shortcut-sweep.sh, run at
 * login from $XDG_CONFIG_HOME/autostart; it is plain sh (works without Titania), removes entries
 * whose runtime, prefix or .lnk is gone, and removes itself when no entry is left.
 * TITANIA_SHORTCUTS=0 turns the automatic sync off.
 */
#include "lnk.h"
#include "util/dib.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/open_eintr.h"
#include "util/pe_view.h"
#include "util/runtime_exe.h"
#include "util/endian.h"
#include "util/fnv1a.h"
#include "util/home_dir.h"
#include "util/try_alloc.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <new>
#include <png.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <set>
#include <string>
#include <vector>

extern char **environ;

namespace {

/* ------------------------------------------------------------------ small helpers */

std::string u8(const tt_wstr &w) { char *s = tt_w2u(w.c_str(), (int)w.size()); std::string r = s ? s : ""; free(s); return r; }
tt_wstr w16(const std::string &s) { WCHAR *w = tt_u2w(s.c_str(), (int)s.size()); tt_wstr r = w ? w : (const WCHAR *)u""; free(w); return r; }
std::string lower(std::string s) { for (char &c : s) c = (char)tolower((unsigned char)c); return s; }
bool ends_ci(const std::string &s, const char *suf)
{
    size_t n = strlen(suf);
    return s.size() >= n && !strcasecmp(s.c_str() + s.size() - n, suf);
}
bool is_dir(const std::string &p) { struct stat st; return !stat(p.c_str(), &st) && S_ISDIR(st.st_mode); }
bool is_file(const std::string &p) { struct stat st; return !stat(p.c_str(), &st) && S_ISREG(st.st_mode); }
bool mkdirs(const std::string &p)
{
    if (p.empty()) return false;
    int dirfd = tt_open_eintr(p[0] == '/' ? "/" : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) return false;
    size_t pos = p[0] == '/' ? 1 : 0;
    while (pos < p.size()) {
        while (pos < p.size() && p[pos] == '/') pos++;
        if (pos >= p.size()) break;
        size_t slash = p.find('/', pos);
        std::string comp = (slash == std::string::npos) ? p.substr(pos) : p.substr(pos, slash - pos);
        pos = (slash == std::string::npos) ? p.size() : slash + 1;
        if (comp.empty() || comp == ".") continue;
        if (comp == "..") { close(dirfd); return false; }
        int next = tt_openat_eintr(dirfd, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            if (errno != ENOENT) { close(dirfd); return false; }
            if (mkdirat(dirfd, comp.c_str(), 0755) != 0 && errno != EEXIST) { close(dirfd); return false; }
            next = tt_openat_eintr(dirfd, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (next < 0) { close(dirfd); return false; }
        }
        close(dirfd);
        dirfd = next;
    }
    close(dirfd);
    return true;
}
bool read_file(const std::string &p, std::string &out)
{
    return tt_read_regular_file(p.c_str(), out, SIZE_MAX);
}
/* write via a unique O_EXCL|O_NOFOLLOW temporary file, fsync, rename, and parent-dir sync; unchanged content is left alone */
bool write_file(const std::string &p, const std::string &data, mode_t mode = 0644)
{
    std::string old;
    if (read_file(p, old) && old == data) return true;
    if (!tt_write_file_atomic(p.c_str(), data.data(), data.size(), static_cast<unsigned>(mode), true))
        return false;
    (void)tt_sync_parent_dir(p.c_str());
    return true;
}
uint64_t fnv1a(const std::string &s)
{
    return tt_fnv1a_64(s.data(), s.size());
}
std::string data_home() { return tt_xdg_dir("XDG_DATA_HOME", "/.local/share"); }
std::string config_home() { return tt_xdg_dir("XDG_CONFIG_HOME", "/.config"); }
std::string self_exe()
{
    tt::Malloc<char> b((char *)malloc(PATH_MAX));
    return (b && tt_exe_link_path("/proc/self/exe", b.get())) ? std::string(b.get()) : "titania";   /* (written down: the new file after an update) */
}
std::string user_name()
{
    return tt_user_name();
}
/* desktop entry string values: escapes of the spec */
std::string de_value(const std::string &s)
{
    std::string r;
    for (char c : s) {
        if (c == '\n') r += "\\n"; else if (c == '\t') r += "\\t"; else if (c == '\r') r += "\\r"; else if (c == '\\') r += "\\\\";
        else r += c;
    }
    return r;
}
/* an argument of Exec: quoted, with the reserved characters escaped (and % doubled) */
std::string exec_arg(const std::string &s)
{
    std::string q = "\"";
    for (char c : s) {
        if (c == '"' || c == '`' || c == '$' || c == '\\') q += '\\';
        if (c == '%') q += '%';
        q += c;
    }
    q += '"';
    return de_value(q);   /* the value itself is a string: backslashes are escaped once more */
}
/* "Key=value" of a [Desktop Entry] file (unescaped enough for our own values) */
std::string de_get(const std::string &text, const char *key)
{
    std::string k = std::string(key) + "=";
    size_t pos = 0;
    while (pos < text.size()) {
        size_t e = text.find('\n', pos);
        if (e == std::string::npos) e = text.size();
        if (!text.compare(pos, k.size(), k)) {
            std::string v = text.substr(pos + k.size(), e - pos - k.size()), r;
            for (size_t i = 0; i < v.size(); i++) {
                if (v[i] == '\\' && i + 1 < v.size()) {
                    char c = v[++i];
                    r += c == 'n' ? '\n' : c == 't' ? '\t' : c == 'r' ? '\r' : c == 's' ? ' ' : c;
                } else r += v[i];
            }
            return r;
        }
        pos = e + 1;
    }
    return "";
}

/* ------------------------------------------------------------------ Windows paths in a prefix */

struct Prefix {
    std::string root;   /* realpath of the prefix */
    std::string win_to_unix(const tt_wstr &w) const
    {
        /* tt_win_to_unix reads tt_prefix: point it here only outside a Windows process (the
         * command line options) or when it is this prefix anyway (at exit) */
        char *saved = tt_prefix;
        bool swap = !saved || strcmp(saved, root.c_str());
        if (swap) tt_prefix = (char *)root.c_str();
        std::string s = u8(w);
        char *u = tt_win_to_unix(s.c_str());
        if (swap) tt_prefix = saved;
        std::string r = u ? u : "";
        free(u);
        return r;
    }
    /* %VARIABLE% expansion with the values a Titania process gets (process.cpp) */
    tt_wstr expand(const tt_wstr &w) const
    {
        std::string s = u8(w), r, u = user_name();
        std::string up = "C:\\users\\" + u;
        struct { const char *n; std::string v; } vars[] = {
            /* the 64-bit values whatever the bitness of the process that syncs: Windows resolves a shortcut's
             * environment strings in the 64-bit shell (Explorer, the Start menu), so %ProgramFiles% there is
             * C:\Program Files whoever made the shortcut (32-bit installers write x86 paths expanded or as
             * %ProgramFiles(x86)%). Every Titania prefix is a 64-bit (WOW64) one. */
            { "programfiles", "C:\\Program Files" }, { "programw6432", "C:\\Program Files" },
            { "programfiles(x86)", "C:\\Program Files (x86)" }, { "commonprogramfiles", "C:\\Program Files\\Common Files" },
            { "commonprogramfiles(x86)", "C:\\Program Files (x86)\\Common Files" }, { "commonprogramw6432", "C:\\Program Files\\Common Files" },
            { "systemroot", "C:\\windows" }, { "windir", "C:\\windows" }, { "systemdrive", "C:" }, { "homedrive", "C:" },
            { "programdata", "C:\\ProgramData" }, { "allusersprofile", "C:\\ProgramData" }, { "public", "C:\\users\\Public" },
            { "userprofile", up }, { "homepath", "\\users\\" + u }, { "appdata", up + "\\AppData\\Roaming" },
            { "localappdata", up + "\\AppData\\Local" }, { "temp", up + "\\AppData\\Local\\Temp" }, { "tmp", up + "\\AppData\\Local\\Temp" },
            { "username", u },
        };
        for (size_t i = 0; i < s.size(); i++) {
            size_t e;
            if (s[i] == '%' && (e = s.find('%', i + 1)) != std::string::npos) {
                std::string n = lower(s.substr(i + 1, e - i - 1));
                bool hit = false;
                for (auto &v : vars) if (n == v.n) { r += v.v; hit = true; break; }
                if (hit) { i = e; continue; }
            }
            r += s[i];
        }
        return w16(r);
    }
};

bool find_prefix_of(const std::string &file, std::string &prefix)
{
    char *rp = realpath(file.c_str(), nullptr);
    if (!rp) return false;
    std::string p = rp;
    free(rp);
    for (size_t i = p.find("/drive_c/"); i != std::string::npos; i = p.find("/drive_c/", i + 1))
        if (is_dir(p.substr(0, i) + "/dosdevices") || is_dir(p.substr(0, i) + "/drive_c/windows")) { prefix = p.substr(0, i); return true; }
    return false;
}
std::string default_prefix()
{
    std::string d = tt_default_prefix();
    char *rp = realpath(d.c_str(), nullptr);
    if (rp) { d = rp; free(rp); }
    return d;
}

/* ------------------------------------------------------------------ icons: PE resources and .ico */

struct Blob { const uint8_t *d = nullptr; size_t n = 0; };
inline uint16_t rd16(const uint8_t *p) { return tt_rd16_le(p); }
inline uint32_t rd32(const uint8_t *p) { return tt_rd32_le(p); }

struct PE {
    int fd = -1;
    uint64_t fsize = 0;
    std::unique_ptr<uint8_t[]> sec_raw;
    uint16_t nsec = 0;
    uint32_t rsrc_rva = 0;
    bool ok = false;
    PE(int f, uint64_t size) : fd(f), fsize(size)
    {
        uint32_t pe = 0;
        uint16_t optsz = 0;
        if (!tt_pe_read_dir_at(size,
                [this](uint64_t o, void *dst, size_t n) { return tt_pread_all(fd, dst, n, o); },
                2u /* IMAGE_DIRECTORY_ENTRY_RESOURCE */, &rsrc_rva, nullptr, &pe, &nsec, &optsz) ||
            !rsrc_rva)
            return;
        uint64_t sect_off = (uint64_t)pe + 24u + (uint64_t)optsz;
        uint64_t sec_bytes = (uint64_t)nsec * 40u;
        if (!nsec || sect_off > size || sec_bytes > size - sect_off) return;
        sec_raw.reset(new (std::nothrow) uint8_t[(size_t)sec_bytes]);
        if (!sec_raw || !tt_pread_all(fd, sec_raw.get(), (size_t)sec_bytes, sect_off)) return;
        ok = true;
    }
    /* file offset of an RVA range, or UINT64_MAX */
    uint64_t off(uint32_t rva, uint32_t len) const
    {
        uint64_t o = 0;
        if (!tt_pe_rva_to_off_raw_sections(sec_raw.get(), nsec, fsize, rva, &o)) return UINT64_MAX;
        if (len > 1u) {
            uint32_t last_rva = 0;
            uint64_t o_end = 0;
            if (!tt::checked_add(rva, len - 1u, &last_rva) ||
                !tt_pe_rva_to_off_raw_sections(sec_raw.get(), nsec, fsize, last_rva, &o_end) ||
                o_end < o || o_end - o != (uint64_t)(len - 1u))
                return UINT64_MAX;
        }
        if (len > fsize - o) return UINT64_MAX;
        return o;
    }
    /* entries of a resource directory: (id or -1 for names, offset of the child within .rsrc, is_dir) */
    struct Ent { int64_t id; uint32_t child; bool dir; };
    std::vector<Ent> entries(uint32_t dir_off) const
    {
        std::vector<Ent> r;
        uint32_t hdr_rva = 0, ent_rva = 0;
        if (!tt::checked_add(rsrc_rva, dir_off, &hdr_rva)) return r;
        uint64_t o = off(hdr_rva, 16);
        uint8_t hdr[16];
        if (o == UINT64_MAX || !tt_pread_all(fd, hdr, sizeof hdr, o)) return r;
        unsigned cnt = rd16(hdr + 12) + rd16(hdr + 14);
        if (!cnt) return r;
        if (!tt::checked_add(hdr_rva, 16u, &ent_rva)) return r;
        uint64_t e = off(ent_rva, cnt * 8);
        if (e == UINT64_MAX) return r;
        size_t ebytes = (size_t)cnt * 8;
        if (!tt::try_vec_grow(r, cnt) || !tt::try_alloc_probe(ebytes)) return r;
        std::vector<uint8_t> eb(ebytes);
        if (!tt_pread_all(fd, eb.data(), eb.size(), e)) return r;
        for (unsigned i = 0; i < cnt; i++) {
            uint32_t name = rd32(eb.data() + (size_t)i * 8), data = rd32(eb.data() + (size_t)i * 8 + 4);
            r.push_back({ (name & 0x80000000u) ? -1 : (int64_t)(name & 0xFFFF), data & 0x7FFFFFFFu, (data & 0x80000000u) != 0 });
        }
        return r;
    }
    /* file range (offset, size) of a name entry's first language */
    bool leaf_range(const Ent &name, uint64_t *off_out, uint32_t *sz_out) const
    {
        uint32_t c = name.child;
        bool dir = name.dir;
        for (int depth = 0; dir && depth < 2; depth++) {
            auto l = entries(c);
            if (l.empty()) return false;
            c = l[0].child; dir = l[0].dir;
        }
        if (dir) return false;
        uint32_t leaf_rva = 0;
        if (!tt::checked_add(rsrc_rva, c, &leaf_rva)) return false;
        uint64_t de = off(leaf_rva, 16);
        uint8_t deb[16];
        if (de == UINT64_MAX || !tt_pread_all(fd, deb, sizeof deb, de)) return false;
        uint32_t rva = rd32(deb), sz = rd32(deb + 4);
        uint64_t o = off(rva, sz);
        if (o == UINT64_MAX) return false;
        *off_out = o; *sz_out = sz;
        return true;
    }
    std::vector<Ent> type(int t) const
    {
        for (auto &e : entries(0)) if (e.id == t && e.dir) return entries(e.child);
        return {};
    }
};

/* pick the best image: largest (0 = 256), then most colours */
struct IconPick { int w = -1; int bpp = 0; uint64_t off = 0; uint32_t sz = 0; bool found = false; };
void consider(IconPick &best, int w, int bpp, uint64_t off, uint32_t sz)
{
    if (!sz) return;
    if (w == 0) w = 256;
    if (w > best.w || (w == best.w && bpp > best.bpp)) { best.w = w; best.bpp = bpp; best.off = off; best.sz = sz; best.found = true; }
}

/* icon image (PNG or BITMAPINFOHEADER DIB with AND mask) -> PNG bytes; size in *px */
std::string icon_png(const Blob &img, int *px)
{
    if (img.n >= 8 && !memcmp(img.d, "\x89PNG\r\n\x1a\n", 8)) {
        if (img.n >= 24) *px = (int)((uint32_t)img.d[16] << 24 | img.d[17] << 16 | img.d[18] << 8 | img.d[19]);
        if (!tt::try_alloc_probe(img.n + 1)) return "";
        return std::string((const char *)img.d, img.n);
    }
    if (img.n < 40 || rd32(img.d) < 40) return "";
    const uint8_t *h = img.d;
    int32_t w = (int32_t)rd32(h + 4), hh = (int32_t)rd32(h + 8) / 2;
    int bpp = rd16(h + 14);
    uint32_t hsz = rd32(h), ncol = rd32(h + 32);
    if (w <= 0 || hh <= 0 || rd32(h + 16) != 0 /* BI_RGB only */) return "";
    if (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 24 && bpp != 32) return "";
    if (bpp <= 8 && !ncol) ncol = 1u << bpp;
    if (bpp > 8) ncol = 0;
    if (hsz > img.n || ncol > (img.n - hsz) / 4) return "";
    size_t pal = hsz, bits = pal + (size_t)ncol * 4;
    uint64_t xstride64 = 0, astride64 = 0, xbytes64 = 0, abytes64 = 0;
    if (!tt_dib_size((uint64_t)w, (uint64_t)hh, (uint32_t)bpp, &xstride64, &xbytes64, img.n - bits) ||
        !tt_dib_stride((uint64_t)w, 1u, &astride64)) return "";
    size_t xstride = (size_t)xstride64, astride = (size_t)astride64, xbytes = (size_t)xbytes64;
    const uint8_t *x = h + bits, *a = h + bits + xbytes;
    bool have_mask = tt_dib_bytes(astride64, (uint64_t)hh, &abytes64, img.n - bits - xbytes);
    size_t npix = 0, rgba_bytes = 0;
    if (!tt::checked_mul((size_t)w, (size_t)hh, &npix) ||
        !tt::checked_mul(npix, (size_t)4, &rgba_bytes) ||
        !tt::try_alloc_probe(rgba_bytes)) return "";
    std::unique_ptr<uint8_t[]> rgba(new (std::nothrow) uint8_t[rgba_bytes]);
    if (!rgba) return "";
    bool any_alpha = false;
    for (int y = 0; y < hh; y++) {
        const uint8_t *row = x + xstride * (size_t)(hh - 1 - y);
        for (int i = 0; i < w; i++) {
            uint8_t *o = &rgba[((size_t)y * (size_t)w + (size_t)i) * 4];
            uint8_t b = 0, g = 0, r = 0, al = 255;
            if (bpp == 32) { b = row[(size_t)i * 4]; g = row[(size_t)i * 4 + 1]; r = row[(size_t)i * 4 + 2]; al = row[(size_t)i * 4 + 3]; if (al) any_alpha = true; }
            else if (bpp == 24) { b = row[(size_t)i * 3]; g = row[(size_t)i * 3 + 1]; r = row[(size_t)i * 3 + 2]; }
            else if (bpp == 8 || bpp == 4 || bpp == 1) {
                unsigned idx = bpp == 8 ? row[i] : bpp == 4 ? (row[i / 2] >> (i & 1 ? 0 : 4)) & 15 : (row[i / 8] >> (7 - i % 8)) & 1;
                if (idx < ncol) { const uint8_t *c = h + pal + (size_t)idx * 4; b = c[0]; g = c[1]; r = c[2]; }
            } else return "";
            o[0] = r; o[1] = g; o[2] = b; o[3] = al;
        }
    }
    if (!(bpp == 32 && any_alpha) && have_mask)
        for (int y = 0; y < hh; y++) {
            const uint8_t *row = a + astride * (size_t)(hh - 1 - y);
            for (int i = 0; i < w; i++) rgba[((size_t)y * (size_t)w + (size_t)i) * 4 + 3] = (row[i / 8] >> (7 - i % 8)) & 1 ? 0 : 255;
        }
    png_image pi = {};
    pi.version = PNG_IMAGE_VERSION; pi.width = (png_uint_32)w; pi.height = (png_uint_32)hh; pi.format = PNG_FORMAT_RGBA;
    png_alloc_size_t n = 0;
    if (!png_image_write_to_memory(&pi, nullptr, &n, 0, rgba.get(), 0, nullptr)) return "";
    std::string out;
    if (!n || !tt::try_str_reset_resize(out, n)) return "";
    if (!png_image_write_to_memory(&pi, out.data(), &n, 0, rgba.get(), 0, nullptr)) return "";
    out.resize(n);
    *px = w;
    return out;
}

/* the icon of a file: an .ico, or the index-th icon group of a PE (negative: resource id -index) */
std::string extract_icon(const std::string &file, int index, int *px)
{
    struct stat st;
    int fd = tt_open_regular_ro(file.c_str(), &st);
    if (fd < 0) return "";
    if (st.st_size < 6) { close(fd); return ""; }
    uint64_t fsize = (uint64_t)st.st_size;
    uint8_t head[6];
    if (!tt_pread_all(fd, head, sizeof head, 0)) { close(fd); return ""; }
    IconPick best;
    if (rd16(head) == 0 && rd16(head + 2) == 1) {   /* .ico */
        unsigned cnt = rd16(head + 4);
        uint64_t max_cnt = (fsize - 6) / 16;
        if (cnt > max_cnt) cnt = (unsigned)max_cnt;
        if (cnt) {
            std::unique_ptr<uint8_t[]> dir(new (std::nothrow) uint8_t[(size_t)cnt * 16]);
            if (dir && tt_pread_all(fd, dir.get(), (size_t)cnt * 16, 6)) {
                for (unsigned i = 0; i < cnt; i++) {
                    const uint8_t *e = dir.get() + (size_t)i * 16;
                    uint32_t sz = rd32(e + 8), o = rd32(e + 12);
                    if (o <= fsize && sz <= fsize - o) consider(best, e[0], rd16(e + 6), o, sz);
                }
            }
        }
    } else {
        PE pe(fd, fsize);
        if (pe.ok) {
            auto groups = pe.type(14 /* RT_GROUP_ICON */);
            auto icons = pe.type(3 /* RT_ICON */);
            const PE::Ent *g = nullptr;
            if (index >= 0 && (size_t)index < groups.size()) g = &groups[(size_t)index];
            else if (index < 0) { int64_t want = -(int64_t)index; for (auto &e : groups) if (e.id == want) { g = &e; break; } }
            if (!g && !groups.empty()) g = &groups[0];
            uint64_t goff = 0; uint32_t gsz = 0;
            if (g && pe.leaf_range(*g, &goff, &gsz) && gsz >= 6) {
                std::unique_ptr<uint8_t[]> gb(new (std::nothrow) uint8_t[gsz]);
                if (gb && tt_pread_all(fd, gb.get(), gsz, goff)) {
                    unsigned cnt = rd16(gb.get() + 4);
                    for (unsigned i = 0; i < cnt && 6 + (size_t)(i + 1) * 14 <= gsz; i++) {
                        const uint8_t *e = gb.get() + 6 + (size_t)i * 14;
                        unsigned id = rd16(e + 12);
                        for (auto &ic : icons) {
                            if (ic.id == id) {
                                uint64_t ioff = 0; uint32_t isz = 0;
                                if (pe.leaf_range(ic, &ioff, &isz)) consider(best, e[0], rd16(e + 6), ioff, isz);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    std::string png;
    if (best.found) {
        std::unique_ptr<uint8_t[]> buf(new (std::nothrow) uint8_t[best.sz]);
        if (buf && tt_pread_all(fd, buf.get(), best.sz, best.off))
            png = icon_png(Blob{ buf.get(), best.sz }, px);
    }
    close(fd);
    return png;
}

/* ------------------------------------------------------------------ menu entries */

struct Entry { std::string id, name, comment, lnk, target, icon_src; int icon_index = 0; bool document = false; };

const char *const ICON_SIZES[] = { "16x16", "22x22", "24x24", "32x32", "48x48", "64x64", "96x96", "128x128", "256x256", "512x512" };
std::string icon_dir(int px)
{
    static const int sizes[] = { 16, 22, 24, 32, 48, 64, 96, 128, 256, 512 };
    int s = 16;
    for (int v : sizes) if (v <= px) s = v;
    return data_home() + "/icons/hicolor/" + std::to_string(s) + "x" + std::to_string(s) + "/apps";
}
void remove_icons(const std::string &id)
{
    for (const char *s : ICON_SIZES) unlink((data_home() + "/icons/hicolor/" + s + "/apps/titania-" + id + ".png").c_str());
}
/* entry file name "titania-<16 hex>.desktop" -> id, or "" */
std::string entry_id(const char *name)
{
    size_t l = strlen(name);
    if (l != 8 + 16 + 8 || strncmp(name, "titania-", 8) || strcmp(name + 24, ".desktop")) return "";
    for (int i = 8; i < 24; i++) if (!isxdigit((unsigned char)name[i])) return "";
    return std::string(name + 8, 16);
}
std::string apps_dir() { return data_home() + "/applications"; }

void remove_entry(const std::string &id)
{
    unlink((apps_dir() + "/titania-" + id + ".desktop").c_str());
    remove_icons(id);
}

/* the sweep for what Titania cannot see (sh, works after Titania is uninstalled) */
const char SWEEP_SH[] =
    "#!/bin/sh\n"
    "# Written by Titania (src/shortcuts.cpp): removes the menu entries Titania made for Windows\n"
    "# shortcuts once their Titania runtime, prefix or shortcut file is gone, then itself when none\n"
    "# is left. Runs at login from the autostart entry titania-shortcut-sweep.desktop.\n"
    "data=${XDG_DATA_HOME:-$HOME/.local/share}\n"
    "conf=${XDG_CONFIG_HOME:-$HOME/.config}\n"
    "left=0\n"
    "for f in \"$data\"/applications/titania-????????????????.desktop; do\n"
    "    [ -f \"$f\" ] || continue\n"
    "    grep -qx 'X-Titania-Owned=true' \"$f\" || continue\n"
    "    get() { sed -n \"s/^$1=//p\" \"$f\" | head -n 1 | sed 's/\\\\\\\\/\\\\/g'; }\n"
    "    rt=$(get X-Titania-Runtime); pfx=$(get X-Titania-Prefix); lnk=$(get X-Titania-Lnk)\n"
    "    if [ -x \"$rt\" ] && [ -d \"$pfx\" ] && [ -e \"$lnk\" ]; then left=$((left+1)); continue; fi\n"
    "    id=${f##*/titania-}; id=${id%.desktop}\n"
    "    rm -f \"$f\" \"$data\"/icons/hicolor/*/apps/titania-\"$id\".png\n"
    "done\n"
    "if [ $left -eq 0 ]; then\n"
    "    rm -f \"$conf/autostart/titania-shortcut-sweep.desktop\" \"$data/titania/shortcut-sweep.sh\"\n"
    "fi\n"
    "exit 0\n";

void sweep_install(bool any)
{
    if (data_home().empty() || config_home().empty()) return;
    std::string sh = data_home() + "/titania/shortcut-sweep.sh", as = config_home() + "/autostart/titania-shortcut-sweep.desktop";
    if (!any) { unlink(as.c_str()); unlink(sh.c_str()); return; }
    if (!mkdirs(data_home() + "/titania") || !mkdirs(config_home() + "/autostart")) return;
    write_file(sh, SWEEP_SH, 0755);
    write_file(as, "[Desktop Entry]\nType=Application\nName=Titania shortcut cleanup\n"
                   "Comment=Removes menu entries of Windows programs whose Titania prefix or runtime is gone\n"
                   "Exec=sh " + exec_arg(sh) + "\nNoDisplay=true\nTerminal=false\nX-GNOME-Autostart-enabled=true\n");
}

/* every owned entry: id -> file text */
std::vector<std::pair<std::string, std::string>> owned_entries()
{
    std::vector<std::pair<std::string, std::string>> r;
    DIR *d = opendir(apps_dir().c_str());
    if (!d) return r;
    while (struct dirent *de = readdir(d)) {
        std::string id = entry_id(de->d_name), text;
        if (id.empty() || !read_file(apps_dir() + "/" + de->d_name, text)) continue;
        if (text.find("\nX-Titania-Owned=true\n") == std::string::npos) continue;
        r.push_back({ id, text });
    }
    closedir(d);
    return r;
}

void collect(const Prefix &px, const std::string &root_dir, const std::string &root_rel, bool programs, std::vector<Entry> &out)
{
    struct Work {
        std::string dir, rel;
        bool is_root;
        bool listed = false;
        std::vector<std::string> names;
        size_t idx = 0;
    };
    std::vector<Work> stk;
    std::set<std::pair<dev_t, ino_t>> visited;
    if (!tt::try_vec_grow(stk, stk.size() + 1)) return;
    stk.push_back({ root_dir, root_rel, true });
    while (!stk.empty()) {
        Work &cur = stk.back();
        if (!cur.listed) {
            cur.listed = true;
            struct stat st;
            if (stat(cur.dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) ||
                visited.find({ st.st_dev, st.st_ino }) != visited.end() ||
                !tt::try_alloc_probe(sizeof(std::pair<dev_t, ino_t>) + 64u)) {
                stk.pop_back();
                continue;
            }
            visited.insert({ st.st_dev, st.st_ino });
            DIR *d = opendir(cur.dir.c_str());
            if (!d) { stk.pop_back(); continue; }
            while (struct dirent *de = readdir(d)) {
                if (de->d_name[0] != '.' && tt::try_vec_grow(cur.names, cur.names.size() + 1))
                    cur.names.push_back(de->d_name);
            }
            closedir(d);
            std::sort(cur.names.begin(), cur.names.end());
        }
        if (cur.idx >= cur.names.size()) {
            stk.pop_back();
            continue;
        }
        std::string n = std::move(cur.names[cur.idx++]);
        std::string p = cur.dir + "/" + n;
        if (is_dir(p)) {
            if (programs && cur.is_root && !strcasecmp(n.c_str(), "Startup")) continue;
            std::string next_rel = cur.rel + n + "/";
            if (tt::try_vec_grow(stk, stk.size() + 1))
                stk.push_back({ std::move(p), std::move(next_rel), false });
            continue;
        }
        if (!ends_ci(n, ".lnk")) continue;
        std::string img;
        tt_lnk l;
        if (!read_file(p, img) || !tt_lnk_parse((const uint8_t *)img.data(), img.size(), l)) continue;
        tt_wstr target = !l.env_target.empty() ? px.expand(l.env_target) : l.path;
        if (target.empty()) continue;   /* advertised (Windows Installer) and virtual-folder shortcuts */
        Entry e;
        e.target = px.win_to_unix(target);
        if (!is_file(e.target)) continue;
        e.lnk = p;
        e.name = n.substr(0, n.size() - 4);
        e.comment = u8(l.desc);
        e.id = [&] { char b[17]; snprintf(b, sizeof b, "%016llx", (unsigned long long)fnv1a(px.root + "\n" + lower(cur.rel + n))); return std::string(b); }();
        e.document = !(ends_ci(e.target, ".exe") || ends_ci(e.target, ".com") || ends_ci(e.target, ".bat") || ends_ci(e.target, ".cmd") || ends_ci(e.target, ".msi"));
        tt_wstr icon = !l.icon_env.empty() ? px.expand(l.icon_env) : l.icon;
        e.icon_src = icon.empty() ? e.target : px.win_to_unix(icon);
        e.icon_index = icon.empty() ? 0 : l.icon_index;
        if (tt::try_vec_grow(out, out.size() + 1)) out.push_back(std::move(e));
    }
}

std::string entry_text(const Entry &e, const std::string &prefix, const std::string &runtime, const std::string &icon)
{
    std::string t = "[Desktop Entry]\nType=Application\nName=" + de_value(e.name) + "\n";
    if (!e.comment.empty()) t += "Comment=" + de_value(e.comment) + "\n";
    t += "Exec=" + exec_arg(runtime) + " --open " + exec_arg(e.lnk) + "\n";
    t += "Icon=" + de_value(icon.empty() ? (e.document ? "text-x-generic" : "application-x-ms-dos-executable") : icon) + "\n";
    t += "Terminal=false\n";
    t += "X-Titania-Owned=true\nX-Titania-Prefix=" + de_value(prefix) + "\nX-Titania-Lnk=" + de_value(e.lnk) +
         "\nX-Titania-Runtime=" + de_value(runtime) + "\n";
    return t;
}

int sync_prefix(const std::string &prefix_in, bool verbose)
{
    if (data_home().empty()) {
        if (verbose) fprintf(stderr, "titania: no folder for menu entries: neither HOME nor XDG_DATA_HOME is set\n");
        return 1;
    }
    Prefix px;
    char *rp = realpath(prefix_in.c_str(), nullptr);
    px.root = rp ? rp : prefix_in;
    free(rp);
    std::vector<Entry> found;
    if (is_dir(px.root + "/drive_c")) {
        std::string u = user_name();
        tt::Malloc<char> b((char *)malloc(PATH_MAX));   /* each in the prefix's case (audit 11.1) */
        if (!b) return 1;
        auto at = [&](const std::string &rel) { return std::string(tt_prefix_path(b.get(), PATH_MAX, px.root.c_str(), ("drive_c/" + rel).c_str())); };
        collect(px, at("users/" + u + "/AppData/Roaming/Microsoft/Windows/Start Menu/Programs"), "u/", true, found);
        collect(px, at("ProgramData/Microsoft/Windows/Start Menu/Programs"), "c/", true, found);
        collect(px, at("users/" + u + "/Desktop"), "ud/", false, found);
        collect(px, at("users/Public/Desktop"), "cd/", false, found);
    }
    /* the same program and arguments from the menu and the desktop: one entry */
    std::set<std::string> seen_targets, ids;
    std::string runtime = self_exe();
    if (!mkdirs(apps_dir())) return 1;
    unsigned made = 0;
    for (auto &e : found) {
        std::string key = lower(e.target) + "\n" + lower(e.name);
        if (!seen_targets.insert(key).second) continue;
        ids.insert(e.id);
        int px_size = 0;
        std::string png = extract_icon(e.icon_src, e.icon_index, &px_size), icon;
        if (png.empty() && e.icon_src != e.target) png = extract_icon(e.target, 0, &px_size);
        remove_icons(e.id);
        if (!png.empty()) {
            std::string d = icon_dir(px_size);
            if (mkdirs(d)) {
                icon = d + "/titania-" + e.id + ".png";
                if (!write_file(icon, png)) icon.clear();
            }
        }
        if (write_file(apps_dir() + "/titania-" + e.id + ".desktop", entry_text(e, px.root, runtime, icon))) made++;
        if (verbose) printf("  %s -> %s\n", e.name.c_str(), e.target.c_str());
    }
    /* stale entries: this prefix's that are no longer there, any prefix's whose prefix or .lnk is gone */
    unsigned removed = 0;
    bool any = false;
    for (auto &oe : owned_entries()) {
        std::string pfx = de_get(oe.second, "X-Titania-Prefix"), lnk = de_get(oe.second, "X-Titania-Lnk");
        bool stale = (pfx == px.root && !ids.count(oe.first)) || !is_dir(pfx) || !is_file(lnk);
        if (stale) { remove_entry(oe.first); removed++; }
        else any = true;
    }
    sweep_install(any);
    if (verbose) printf("%u menu entr%s for %s, %u removed\n", made, made == 1 ? "y" : "ies", px.root.c_str(), removed);
    return 0;
}

int remove_shortcuts(const char *prefix)
{
    std::string want;
    if (prefix) { char *rp = realpath(prefix, nullptr); want = rp ? rp : prefix; free(rp); }
    unsigned n = 0;
    bool any = false;
    for (auto &oe : owned_entries()) {
        if (!want.empty() && de_get(oe.second, "X-Titania-Prefix") != want) { any = true; continue; }
        remove_entry(oe.first);
        n++;
    }
    sweep_install(any);
    printf("removed %u menu entr%s%s%s\n", n, n == 1 ? "y" : "ies", want.empty() ? "" : " of ", want.c_str());
    return 0;
}

/* exec the runtime (or xdg-open for documents) */
int open_file(const char *file)
{
    std::string f = file, prefix;
    if (!getenv("TITANIA_PREFIX") && find_prefix_of(f, prefix)) setenv("TITANIA_PREFIX", prefix.c_str(), 1);
    std::string self = self_exe();
    if (ends_ci(f, ".lnk")) {
        std::string img;
        tt_lnk l;
        if (!read_file(f, img) || !tt_lnk_parse((const uint8_t *)img.data(), img.size(), l)) {
            fprintf(stderr, "titania: %s is not a Windows shortcut\n", file);
            return 2;
        }
        Prefix px;
        px.root = default_prefix();
        tt_wstr target = !l.env_target.empty() ? px.expand(l.env_target) : l.path;
        if (target.empty()) {
            fprintf(stderr, "titania: %s: %s\n", file, !l.darwin.empty() ? "advertised Windows Installer shortcuts are not supported yet" : "the shortcut has no file system target");
            return 2;
        }
        std::string t = px.win_to_unix(target);
        if (access(t.c_str(), F_OK)) { fprintf(stderr, "titania: %s: target %s does not exist\n", file, t.c_str()); return 2; }
        if (!l.workdir.empty()) {
            std::string wd = px.win_to_unix(px.expand(l.workdir));
            if (chdir(wd.c_str())) fprintf(stderr, "titania: working directory %s: %s\n", wd.c_str(), strerror(errno));
        } else {
            std::string td = t.substr(0, t.rfind('/'));
            if (!td.empty() && chdir(td.c_str())) {}
        }
        bool program = ends_ci(t, ".exe") || ends_ci(t, ".com") || ends_ci(t, ".bat") || ends_ci(t, ".cmd") || ends_ci(t, ".msi");
        if (!program) {
            const char *argv[] = { "xdg-open", t.c_str(), nullptr };
            signal(SIGPIPE, SIG_DFL); signal(SIGXFSZ, SIG_DFL);   /* ignored in Titania; host programs expect the default */
            execvp("xdg-open", (char *const *)argv);
            fprintf(stderr, "titania: xdg-open: %s\n", strerror(errno));
            return 2;
        }
        f = t;
        if (!l.args.empty()) setenv("TITANIA_RAW_ARGS", u8(l.args).c_str(), 1);
    }
    /* .msi: main() hands it to msiexec.exe /i */
    const char *argv[] = { self.c_str(), "--", f.c_str(), nullptr };
    execv(self.c_str(), (char *const *)argv);
    fprintf(stderr, "titania: %s: %s\n", self.c_str(), strerror(errno));
    return 2;
}

volatile int shortcuts_changed;

} // namespace

/* a .lnk was written, deleted or moved (or folders deleted wholesale): sync at exit. path NULL:
 * changed in any case. Callable from any thread. */
void tt_shortcuts_changed(const WCHAR *path)
{
    if (path) {
        size_t n = tt_wcslen(path);
        if (n < 4 || path[n - 4] != '.' || (path[n - 3] | 0x20) != 'l' || (path[n - 2] | 0x20) != 'n' || (path[n - 1] | 0x20) != 'k') return;
    }
    __atomic_store_n(&shortcuts_changed, 1, __ATOMIC_RELAXED);
}
void tt_shortcuts_changed_unix(const char *path)
{
    if (path && !ends_ci(path, ".lnk")) return;
    __atomic_store_n(&shortcuts_changed, 1, __ATOMIC_RELAXED);
}
/* tt_exit_process: bring the menu up to date for this prefix */
void tt_shortcuts_exit(void)
{
    { extern void tt_uri_auto_sync_if_enabled(void); tt_uri_auto_sync_if_enabled(); }
    if (!__atomic_load_n(&shortcuts_changed, __ATOMIC_RELAXED) || !tt_prefix) return;
    const char *e = getenv("TITANIA_SHORTCUTS");
    if (e && !strcmp(e, "0")) return;
    shortcuts_changed = 0;
    sync_prefix(tt_prefix, false);
}

/* main(): the desktop integration options; -1 when argv[ai] is not one of them */
int tt_shortcuts_main(int argc, char **argv, int ai)
{
    const char *opt = argv[ai], *arg = ai + 1 < argc ? argv[ai + 1] : nullptr;
    if (!strcmp(opt, "--open")) {
        if (!arg) { fprintf(stderr, "usage: titania --open FILE\n"); return 2; }
        return open_file(arg);
    }
    if (!strcmp(opt, "--sync-shortcuts")) return sync_prefix(arg ? arg : default_prefix(), true);
    if (!strcmp(opt, "--remove-shortcuts")) return remove_shortcuts(arg);
    return -1;
}
