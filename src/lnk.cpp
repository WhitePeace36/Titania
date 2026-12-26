/*
 * .lnk files ([MS-SHLLINK]): parser and writer, see src/lnk.h.
 *
 * Reading takes the target from, in this order: the EnvironmentVariableDataBlock (paths written
 * with %ProgramFiles% etc.; the caller expands it), the LinkInfo's local base path + common path
 * suffix (Unicode fields when present), the ID list's shell items (My Computer -> drive -> file
 * entries with their long names from the 0xBEEF0004 extension). ANSI fields are read as
 * Windows-1252.
 *
 * Writing produces what Windows' own IShellLink writes for a local file: header, ID list (root
 * {20D04FE0-...} My Computer, the drive, one file entry per component with a version 9 extension
 * block), a LinkInfo with VolumeID and local base path (ANSI and Unicode), Unicode StringData,
 * an EnvironmentVariableDataBlock when the target was given with %VARIABLES%, terminal block.
 */
#include "lnk.h"
#include "util/filetime.h"
#include <unordered_map>

namespace {

const uint8_t CLSID_SHELLLINK[16] = { 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 };
const uint8_t CLSID_MYCOMPUTER[16] = { 0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D };
constexpr DWORD SIG_ENV = 0xA0000001, SIG_DARWIN = 0xA0000006, SIG_ICON_ENV = 0xA0000007;
constexpr DWORD ENV_BLOCK_SIZE = 0x314;

/* Windows-1252 0x80..0x9F */
const WCHAR CP1252_HI[32] = { 0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8D, 0x017D, 0x8F,
                              0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x9D, 0x017E, 0x0178 };
WCHAR from_1252(uint8_t c) { return c >= 0x80 && c < 0xA0 ? CP1252_HI[c - 0x80] : c; }
uint8_t to_1252(WCHAR w)
{
    if (w < 0x80 || (w >= 0xA0 && w < 0x100)) return (uint8_t)w;
    for (int i = 0; i < 32; i++) if (CP1252_HI[i] == w) return (uint8_t)(0x80 + i);
    return '?';
}

struct Reader {
    const uint8_t *d; size_t n;
    bool has(size_t off, size_t len) const { return off <= n && len <= n - off; }
    uint16_t u16(size_t o) const { return has(o, 2) ? (uint16_t)(d[o] | d[o + 1] << 8) : 0; }
    uint32_t u32(size_t o) const { return has(o, 4) ? (uint32_t)u16(o) | (uint32_t)u16(o + 2) << 16 : 0; }
    uint64_t u64(size_t o) const { return (uint64_t)u32(o) | (uint64_t)u32(o + 4) << 32; }
    /* NUL-terminated strings within [o, end) */
    tt_wstr ansi(size_t o, size_t end) const
    {
        tt_wstr r;
        if (end > n) end = n;
        for (size_t i = o; i < end && d[i]; i++) r += from_1252(d[i]);
        return r;
    }
    tt_wstr wide(size_t o, size_t end) const
    {
        tt_wstr r;
        if (end > n) end = n;
        for (size_t i = o; i + 1 < end; i += 2) { WCHAR c = u16(i); if (!c) break; r += c; }
        return r;
    }
};

struct Writer {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u16(uint16_t v) { u8(v & 0xFF); u8(v >> 8); }
    void u32(uint32_t v) { u16(v & 0xFFFF); u16(v >> 16); }
    void u64(uint64_t v) { u32((uint32_t)v); u32((uint32_t)(v >> 32)); }
    void bytes(const void *p, size_t len) { b.insert(b.end(), (const uint8_t *)p, (const uint8_t *)p + len); }
    void zeros(size_t len) { b.insert(b.end(), len, 0); }
    void ansiz(const tt_wstr &s) { for (WCHAR c : s) u8(to_1252(c)); u8(0); }
    void widez(const tt_wstr &s) { for (WCHAR c : s) u16(c); u16(0); }
    void put32(size_t at, uint32_t v) { for (int i = 0; i < 4; i++) b[at + i] = (uint8_t)(v >> (8 * i)); }
    void put16(size_t at, uint16_t v) { b[at] = (uint8_t)v; b[at + 1] = (uint8_t)(v >> 8); }
};

/* FILETIME -> DOS date/time (local = UTC here: what is stored is informational) */
void dos_time(uint64_t ft, uint16_t &date, uint16_t &time)
{
    date = 0x21; time = 0;   /* 1980-01-01 */
    if (ft < 119600064000000000ull) return;   /* before 1980 */
    int64_t secs = tt_ft100_to_unix_sec(ft);
    int64_t days = secs / 86400, rem = secs % 86400;
    int64_t y = 0;
    int mm = 0, dd = 0;
    tt_civil_from_days(days, &y, &mm, &dd);
    if (y < 1980 || y > 2107) return;
    date = (uint16_t)((y - 1980) << 9 | mm << 5 | dd);
    time = (uint16_t)((rem / 3600) << 11 | ((rem / 60) % 60) << 5 | (rem % 60) / 2);
}

bool is_83(const tt_wstr &name)
{
    size_t dot = name.find(u'.');
    if (name.empty() || name.size() > 12) return false;
    if (dot == tt_wstr::npos ? name.size() > 8 : (dot > 8 || name.size() - dot - 1 > 3 || name.find(u'.', dot + 1) != tt_wstr::npos)) return false;
    for (WCHAR c : name) if (c >= 0x80 || c == ' ' || c == '+' || c == ',' || c == ';' || c == '=' || c == '[' || c == ']') return false;
    return true;
}
/* a plausible short name (the real one depends on the directory; readers use the long name) */
tt_wstr short_name(const tt_wstr &name)
{
    if (is_83(name)) return name;
    size_t dot = name.rfind(u'.');
    tt_wstr base, ext;
    for (size_t i = 0; i < (dot == tt_wstr::npos ? name.size() : dot); i++) {
        WCHAR c = name[i];
        if (c == ' ' || c == '.' || c >= 0x80) continue;
        if (c >= 'a' && c <= 'z') c -= 32;
        if (base.size() < 6) base += c;
    }
    if (dot != tt_wstr::npos)
        for (size_t i = dot + 1; i < name.size() && ext.size() < 3; i++) {
            WCHAR c = name[i];
            if (c == ' ' || c >= 0x80) continue;
            if (c >= 'a' && c <= 'z') c -= 32;
            ext += c;
        }
    if (base.empty()) base = (const WCHAR *)u"FILE";
    base += (const WCHAR *)u"~1";
    if (!ext.empty()) { base += u'.'; base += ext; }
    return base;
}

bool file_entry(Writer &w, const tt_wstr &name, bool dir, DWORD size, uint64_t wtime)
{
    if (name.size() > 0x7FF0) return false;   /* [MS-SHLLINK] 16-bit ItemIDSize wire limit */
    size_t start = w.b.size();
    w.u16(0);                      /* size, patched */
    w.u8(dir ? 0x31 : 0x32);
    w.u8(0);
    w.u32(dir ? 0 : size);
    uint16_t dd, dt;
    dos_time(wtime, dd, dt);
    w.u16(dd); w.u16(dt);
    w.u16(dir ? 0x10 : 0x20);      /* FILE_ATTRIBUTE_DIRECTORY / ARCHIVE */
    w.ansiz(short_name(name));
    if ((w.b.size() - start) & 1) w.u8(0);
    /* extension block version 9 (0xBEEF0004, what Windows 8+ writes): long name at offset 46 */
    size_t ext = w.b.size();
    w.u16(0);                      /* size, patched */
    w.u16(9);
    w.u32(0xBEEF0004);
    w.u16(dd); w.u16(dt);          /* creation */
    w.u16(dd); w.u16(dt);          /* last access */
    w.u16(0x2E);                   /* identifier of the version 9 layout */
    w.u16(0);
    w.u64(0);                      /* NTFS file reference: none */
    w.u64(0);
    w.u16(0);                      /* no localized name */
    w.u32(0);
    w.u32(0);
    w.widez(name);
    w.u16((uint16_t)(ext - start));
    if (ext - start > 0xFFFF || w.b.size() - ext > 0xFFFF || w.b.size() - start > 0xFFFF) {
        w.b.resize(start);
        return false;
    }
    w.put16(ext, (uint16_t)(w.b.size() - ext));
    w.put16(start, (uint16_t)(w.b.size() - start));
    return true;
}

bool is_drive_path(const tt_wstr &p)
{
    return p.size() >= 3 && ((p[0] | 0x20) >= 'a' && (p[0] | 0x20) <= 'z') && p[1] == ':' && p[2] == '\\';
}

/* LinkInfo: local base path, or "" */
tt_wstr link_info_path(const Reader &r, size_t o, size_t size)
{
    if (size < 0x1C || !r.has(o, size)) return tt_wstr();
    size_t end = o + size;
    uint32_t hdr = r.u32(o + 4), flags = r.u32(o + 8);
    if (!(flags & 1)) return tt_wstr();   /* network-only targets are not resolved */
    uint32_t lbp = r.u32(o + 16), cps = r.u32(o + 24);
    uint32_t lbp_u = (hdr >= 0x24 && size >= 0x24) ? r.u32(o + 28) : 0;
    uint32_t cps_u = (hdr >= 0x24 && size >= 0x24) ? r.u32(o + 32) : 0;
    tt_wstr base, suffix;
    if (lbp_u) { if (lbp_u < size) base = r.wide(o + lbp_u, end); }
    else if (lbp && lbp < size) base = r.ansi(o + lbp, end);
    if (cps_u) { if (cps_u < size) suffix = r.wide(o + cps_u, end); }
    else if (cps && cps < size) suffix = r.ansi(o + cps, end);
    if (!suffix.empty() && !base.empty() && base.back() != '\\') base += u'\\';
    return base + suffix;
}

} // namespace

tt_wstr tt_lnk_item_name(const uint8_t *item, size_t cb)
{
    Reader r{ item, cb };
    tt_wstr name;
    if (cb < 16) return name;
    uint16_t extoff = r.u16(cb - 2);
    if (extoff >= 14 && extoff + 20u <= cb && r.u32(extoff + 4) == 0xBEEF0004) {
        uint16_t ver = r.u16(extoff + 2), esz = r.u16(extoff);
        size_t ln = ver >= 9 ? 46 : ver >= 8 ? 42 : ver >= 7 ? 38 : ver >= 3 ? 20 : 18;
        if (ln < esz && extoff + esz <= cb) name = r.wide(extoff + ln, extoff + esz);
    }
    if (name.empty()) name = (item[2] & 0x04) ? r.wide(14, cb) : r.ansi(14, cb);
    return name;
}

std::vector<uint8_t> tt_lnk_file_item(const tt_wstr &name, bool is_dir, DWORD size, uint64_t wtime)
{
    Writer w;
    if (!file_entry(w, name, is_dir, size, wtime)) return {};
    return w.b;
}

tt_wstr tt_lnk_idlist_path(const uint8_t *ids, size_t n)
{
    Reader r{ ids, n };
    tt_wstr path;
    size_t o = 0;
    bool root = false;
    while (r.has(o, 2)) {
        uint16_t cb = r.u16(o);
        if (!cb) return path;
        if (cb < 3 || !r.has(o, cb)) return tt_wstr();
        uint8_t type = ids[o + 2];
        if (type == 0x1F) {   /* root folder: only My Computer leads to file system paths */
            if (cb < 20 || memcmp(ids + o + 4, CLSID_MYCOMPUTER, 16)) return tt_wstr();
            root = true;
        } else if ((type & 0x70) == 0x20) {   /* volume: "C:\" */
            if (cb < 6) return tt_wstr();
            path = r.ansi(o + 3, o + cb);
            if (!is_drive_path(path)) return tt_wstr();
            path.resize(3);
        } else if ((type & 0x70) == 0x30 && !path.empty()) {   /* file entry */
            tt_wstr name = tt_lnk_item_name(ids + o, cb);
            if (name.empty()) return tt_wstr();
            if (path.back() != '\\') path += u'\\';
            path += name;
        } else return tt_wstr();
        o += cb;
    }
    (void)root;
    return tt_wstr();   /* no terminator */
}

std::vector<uint8_t> tt_lnk_path_idlist(const tt_wstr &path, bool is_dir, DWORD size, uint64_t wtime)
{
    Writer w;
    if (!is_drive_path(path)) return w.b;
    w.u16(0x14); w.u8(0x1F); w.u8(0x50); w.bytes(CLSID_MYCOMPUTER, 16);
    w.u16(0x19); w.u8(0x2F); w.u8((uint8_t)(path[0] & ~0x20)); w.u8(':'); w.u8('\\'); w.zeros(0x19 - 6);
    size_t s = 3;
    while (s < path.size()) {
        size_t e = path.find(u'\\', s);
        if (e == tt_wstr::npos) e = path.size();
        if (e > s) {
            bool last = e >= path.size() || path.find_first_not_of(u'\\', e) == tt_wstr::npos;
            if (!file_entry(w, path.substr(s, e - s), last ? is_dir : true, last ? size : 0, last ? wtime : 0) ||
                w.b.size() + 2 > 0xFFFF)   /* [MS-SHLLINK] 16-bit IDListSize wire limit */
                return {};
        }
        s = e + 1;
    }
    w.u16(0);
    return w.b;
}

static tt_wstr *env_field(tt_lnk &l, DWORD sig)
{
    return sig == SIG_ENV ? &l.env_target : sig == SIG_ICON_ENV ? &l.icon_env : sig == SIG_DARWIN ? &l.darwin : nullptr;
}

std::vector<uint8_t> tt_lnk_block(const tt_lnk &l, DWORD sig)
{
    if (const tt_wstr *v = env_field(const_cast<tt_lnk &>(l), sig)) {
        Writer w;
        if (v->empty()) return w.b;
        w.u32(ENV_BLOCK_SIZE); w.u32(sig);
        for (size_t i = 0; i < 260; i++) w.u8(i < v->size() && i < 259 ? to_1252((*v)[i]) : 0);
        for (size_t i = 0; i < 260; i++) w.u16(i < v->size() && i < 259 ? (*v)[i] : 0);
        return w.b;
    }
    for (const auto &b : l.blocks)
        if (Reader{ b.data(), b.size() }.u32(4) == sig) return b;
    return {};
}

bool tt_lnk_remove_block(tt_lnk &l, DWORD sig)
{
    if (tt_wstr *v = env_field(l, sig)) {
        bool had = !v->empty();
        v->clear();
        return had;
    }
    for (size_t i = 0; i < l.blocks.size(); i++)
        if (Reader{ l.blocks[i].data(), l.blocks[i].size() }.u32(4) == sig) { l.blocks.erase(l.blocks.begin() + (ptrdiff_t)i); return true; }
    return false;
}

void tt_lnk_new_target(tt_lnk &l)
{
    /* special folder, tracker, known folder, Vista ID list: they lead to the old target */
    for (DWORD sig : { 0xA0000005u, 0xA0000003u, 0xA000000Bu, 0xA000000Cu }) tt_lnk_remove_block(l, sig);
}

bool tt_lnk_set_block(tt_lnk &l, const uint8_t *block, size_t n)
{
    Reader r{ block, n };
    if (n < 8 || n > (size_t)PTRDIFF_MAX || r.u32(0) != n) return false;
    uint32_t sig = r.u32(4);
    if (tt_wstr *v = env_field(l, sig)) {
        if (n < ENV_BLOCK_SIZE) return false;
        *v = r.wide(268, n);
        if (v->empty()) *v = r.ansi(8, 268);
        return true;
    }
    tt_lnk_remove_block(l, sig);
    l.blocks.emplace_back(block, block + n);
    return true;
}

DWORD tt_lnk_flags(const tt_lnk &l)
{
    DWORD flags = (l.extra_flags & (LNK_SEPARATE_PROCESS | LNK_RUNAS | LNK_FORCE_NO_LINKINFO));
    if (is_drive_path(l.path) || !l.idlist.empty()) flags |= LNK_HAS_IDLIST;
    if (!l.desc.empty()) flags |= LNK_HAS_NAME;
    if (!l.relpath.empty()) flags |= LNK_HAS_RELPATH;
    if (!l.workdir.empty()) flags |= LNK_HAS_WORKDIR;
    if (!l.args.empty()) flags |= LNK_HAS_ARGS;
    if (!l.icon.empty()) flags |= LNK_HAS_ICON;
    if (!l.env_target.empty()) flags |= LNK_HAS_EXP_STRING;
    if (!l.icon_env.empty()) flags |= LNK_HAS_EXP_ICON;
    if (!l.darwin.empty()) flags |= LNK_HAS_DARWIN;
    return flags;
}

bool tt_lnk_parse(const uint8_t *d, size_t n, tt_lnk &l)
{
    Reader r{ d, n };
    l = tt_lnk();
    if (n < 0x4C || r.u32(0) != 0x4C || memcmp(d + 4, CLSID_SHELLLINK, 16)) return false;
    DWORD flags = r.u32(20);
    l.extra_flags = flags & (LNK_SEPARATE_PROCESS | LNK_RUNAS | LNK_FORCE_NO_LINKINFO);
    l.attrs = r.u32(24);
    l.ctime = r.u64(28); l.atime = r.u64(36); l.wtime = r.u64(44);
    l.size = r.u32(52);
    l.icon_index = (int)r.u32(56);
    l.show = (int)r.u32(60);
    if (l.show != 3 && l.show != 7) l.show = 1;   /* [MS-SHLLINK]: any other show command is SW_SHOWNORMAL */
    l.hotkey = r.u16(64);
    size_t o = 0x4C;
    tt_wstr idpath, lipath;
    if (flags & LNK_HAS_IDLIST) {
        if (!r.has(o, 2)) return false;
        uint16_t sz = r.u16(o);
        if (!r.has(o + 2, sz)) return false;
        idpath = tt_lnk_idlist_path(d + o + 2, sz);
        if (idpath.empty()) l.idlist.assign(d + o + 2, d + o + 2 + sz);
        o += 2 + sz;
    }
    if (flags & LNK_HAS_LINKINFO) {
        uint32_t sz = r.u32(o);
        if (sz < 4 || !r.has(o, sz)) return false;
        lipath = link_info_path(r, o, sz);
        o += sz;
    }
    tt_wstr *strs[] = { &l.desc, &l.relpath, &l.workdir, &l.args, &l.icon };
    const DWORD sflags[] = { LNK_HAS_NAME, LNK_HAS_RELPATH, LNK_HAS_WORKDIR, LNK_HAS_ARGS, LNK_HAS_ICON };
    bool uni = flags & LNK_UNICODE;
    for (int i = 0; i < 5; i++) {
        if (!(flags & sflags[i])) continue;
        if (!r.has(o, 2)) return false;
        uint16_t cnt = r.u16(o);
        size_t len = uni ? (size_t)cnt * 2 : cnt;
        if (!r.has(o + 2, len)) return false;
        for (size_t k = 0; k < cnt; k++) *strs[i] += uni ? r.u16(o + 2 + 2 * k) : from_1252(d[o + 2 + k]);
        o += 2 + len;
    }
    /* extra data blocks, up to the terminal block (size < 4); bounded by file size since bs >= 8 */
    std::unordered_map<uint32_t, size_t> block_pos;
    while (r.has(o, 4)) {
        uint32_t bs = r.u32(o);
        if (bs < 8 || !r.has(o, bs)) break;
        uint32_t sig = r.u32(o + 4);
        if (env_field(l, sig)) {
            tt_lnk_set_block(l, d + o, bs);
        } else {
            auto [it, ins] = block_pos.emplace(sig, l.blocks.size());
            if (ins) l.blocks.emplace_back(d + o, d + o + bs);
            else l.blocks[it->second].assign(d + o, d + o + bs);
        }
        o += bs;
    }
    if (!(flags & LNK_HAS_EXP_STRING)) l.env_target.clear();
    if (!(flags & LNK_HAS_EXP_ICON)) l.icon_env.clear();
    if (!(flags & LNK_HAS_DARWIN)) l.darwin.clear();
    l.path = !lipath.empty() ? lipath : idpath;
    return true;
}

std::vector<uint8_t> tt_lnk_build(const tt_lnk &l)
{
    Writer w;
    bool drive = is_drive_path(l.path);
    std::vector<uint8_t> ids = drive ? tt_lnk_path_idlist(l.path, l.attrs & 0x10, l.size, l.wtime) : l.idlist;
    DWORD flags = LNK_UNICODE | tt_lnk_flags(l);
    if (drive && !(flags & LNK_FORCE_NO_LINKINFO)) flags |= LNK_HAS_LINKINFO;
    if (ids.empty() || ids.size() > 0xFFFF) flags &= ~LNK_HAS_IDLIST;   /* empty or exceeds 16-bit IDListSize */
    w.u32(0x4C);
    w.bytes(CLSID_SHELLLINK, 16);
    w.u32(flags);
    w.u32(l.attrs);
    w.u64(l.ctime); w.u64(l.atime); w.u64(l.wtime);
    w.u32(l.size);
    w.u32((uint32_t)l.icon_index);
    w.u32((uint32_t)l.show);
    w.u16(l.hotkey);
    w.zeros(10);
    if (flags & LNK_HAS_IDLIST) { w.u16((uint16_t)ids.size()); w.bytes(ids.data(), ids.size()); }
    if (flags & LNK_HAS_LINKINFO) {
        /* header 0x24 (with the Unicode offsets), VolumeID, ANSI base path, ANSI suffix "",
         * Unicode base path, Unicode suffix "" */
        size_t li = w.b.size();
        w.u32(0); w.u32(0x24); w.u32(1);
        size_t offs = w.b.size();
        w.zeros(6 * 4);   /* VolumeID, LocalBasePath, CNRL (0), CommonPathSuffix, LocalBasePathUnicode, CommonPathSuffixUnicode */
        uint32_t vol = (uint32_t)(w.b.size() - li);
        w.u32(0x11); w.u32(3 /* DRIVE_FIXED */); w.u32(0); w.u32(0x10); w.u8(0);
        uint32_t lbp = (uint32_t)(w.b.size() - li);
        w.ansiz(l.path);
        uint32_t cps = (uint32_t)(w.b.size() - li);
        w.u8(0);
        if ((w.b.size() - li) & 1) w.u8(0);
        uint32_t lbpu = (uint32_t)(w.b.size() - li);
        w.widez(l.path);
        uint32_t cpsu = (uint32_t)(w.b.size() - li);
        w.u16(0);
        w.put32(offs, vol); w.put32(offs + 4, lbp); w.put32(offs + 8, 0); w.put32(offs + 12, cps);
        w.put32(offs + 16, lbpu); w.put32(offs + 20, cpsu);
        w.put32(li, (uint32_t)(w.b.size() - li));
    }
    const tt_wstr *strs[] = { &l.desc, &l.relpath, &l.workdir, &l.args, &l.icon };
    for (const tt_wstr *s : strs) {
        if (s->empty()) continue;
        size_t len = s->size() > 0xFFFF ? 0xFFFF : s->size();
        w.u16((uint16_t)len);
        for (size_t i = 0; i < len; i++) w.u16((*s)[i]);
    }
    for (DWORD sig : { SIG_ENV, SIG_DARWIN, SIG_ICON_ENV }) {
        std::vector<uint8_t> b = tt_lnk_block(l, sig);
        w.bytes(b.data(), b.size());
    }
    for (const auto &b : l.blocks) w.bytes(b.data(), b.size());
    w.u32(0);   /* terminal block */
    return w.b;
}
