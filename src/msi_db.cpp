/*
 * Windows Installer databases: OLE compound files ([MS-CFB]) read through a private mapping and
 * written whole on commit; the MSI string pool (_StringPool/_StringData), table streams (column-major,
 * 2/4-byte integers biased by 0x8000 / 0x80000000, 2- or 3-byte string ids), _Tables and _Columns;
 * the summary information property set; and the SQL subset of MsiDatabaseOpenView (SELECT with
 * joins, DISTINCT and ORDER BY; INSERT [TEMPORARY]; UPDATE; DELETE; CREATE/ALTER/DROP TABLE; the
 * virtual _Tables, _Columns and _Streams tables).
 */
#include "msi.h"
#include <algorithm>
#include <tuple>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace msi {

/* ================================================================== strings */

ustr u16(const char *s)
{
    if (!s) return ustr();
    tt::U16 w(s);
    return w.c_str() ? ustr((const char16_t *)w.c_str()) : ustr();
}
std::string u8(const ustr &s)
{
    tt::U8 a((const WCHAR *)s.c_str(), (int)s.size());
    return a.c_str() ? std::string(a.c_str()) : std::string();
}
ustr wz(const WCHAR *s) { return s ? ustr((const char16_t *)s) : ustr(); }
ustr cp_decode(const std::string &s, UINT cp)
{
    if (s.empty()) return ustr();
    bool ascii = true;
    for (unsigned char c : s) if (c >= 0x80) { ascii = false; break; }
    if (ascii) return ustr(s.begin(), s.end());
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    m2w_t m2w = api<m2w_t>("kernel32", "MultiByteToWideChar");
    if (!cp) cp = 0;   /* CP_ACP */
    int n = m2w(cp, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return ustr(s.begin(), s.end());
    ustr o((size_t)n, u'\0');
    m2w(cp, 0, s.data(), (int)s.size(), (WCHAR *)&o[0], n);
    return o;
}
std::string cp_encode(const ustr &s, UINT cp)
{
    if (s.empty()) return std::string();
    bool ascii = true;
    for (char16_t c : s) if (c >= 0x80) { ascii = false; break; }
    if (ascii) return std::string(s.begin(), s.end());
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    w2m_t w2m = api<w2m_t>("kernel32", "WideCharToMultiByte");
    int n = w2m(cp, 0, wc(s), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string o((size_t)(n > 0 ? n : 0), '\0');
    if (n > 0) w2m(cp, 0, wc(s), (int)s.size(), &o[0], n, nullptr, nullptr);
    return o;
}
ustr ansi_to_u16(const char *s) { return s ? cp_decode(s, 0) : ustr(); }
std::string u16_to_ansi(const ustr &s) { return cp_encode(s, 0); }
ustr itos(long long v) { char b[32]; snprintf(b, sizeof b, "%lld", v); return ustr(b, b + strlen(b)); }
bool stoi_strict(const ustr &s, int &v)
{
    if (s.empty()) return false;
    size_t i = 0; bool neg = false;
    if (s[0] == u'-' || s[0] == u'+') { neg = s[0] == u'-'; i = 1; }
    if (i >= s.size()) return false;
    long long r = 0;
    for (; i < s.size(); i++) {
        if (s[i] < u'0' || s[i] > u'9') return false;
        r = r * 10 + (s[i] - u'0');
        if (r > 0x7FFFFFFFll + 1) return false;
    }
    if (neg) r = -r;
    if (r > 0x7FFFFFFF || r < -0x7FFFFFFFll - 1) return false;
    v = (int)r;
    return true;
}
static char16_t up(char16_t c)
{
    if (c >= u'a' && c <= u'z') return c - 32;
    if (c < 0x80) return c;
    typedef WCHAR (WINAPI *cu_t)(WCHAR *);
    static cu_t f;
    if (!f) f = api<cu_t>("user32", "CharUpperW");
    return f ? (char16_t)(uintptr_t)f((WCHAR *)(uintptr_t)c) : c;
}
ustr upper(const ustr &s) { ustr r = s; for (auto &c : r) c = up(c); return r; }
bool ieq(const ustr &a, const ustr &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) if (up(a[i]) != up(b[i])) return false;
    return true;
}
UINT copy_out_w(const ustr &s, WCHAR *buf, DWORD *len)
{
    if (!len) { if (buf) return ERROR_INVALID_PARAMETER; return ERROR_SUCCESS; }
    DWORD n = (DWORD)s.size();
    UINT r = ERROR_SUCCESS;
    if (buf) {
        if (*len > n) { memcpy(buf, s.c_str(), (n + 1) * 2); }
        else { if (*len) { memcpy(buf, s.c_str(), (*len - 1) * 2); buf[*len - 1] = 0; } r = ERROR_MORE_DATA; }
    }
    *len = n;
    return r;
}
UINT copy_out_a(const ustr &s, char *buf, DWORD *len)
{
    std::string a = u16_to_ansi(s);
    if (!len) { if (buf) return ERROR_INVALID_PARAMETER; return ERROR_SUCCESS; }
    DWORD n = (DWORD)a.size();
    UINT r = ERROR_SUCCESS;
    if (buf) {
        if (*len > n) memcpy(buf, a.c_str(), n + 1);
        else { if (*len) { memcpy(buf, a.c_str(), *len - 1); buf[*len - 1] = 0; } r = ERROR_MORE_DATA; }
    }
    *len = n;
    return r;
}

ustr Field::str() const
{
    if (k == STR) return s;
    if (k == INT) return itos(i);
    return ustr();
}
int Field::integer() const
{
    if (k == INT) return i;
    int v;
    if (k == STR && stoi_strict(s, v)) return v;
    return NULLINT;
}

/* ================================================================== compound files */

enum : uint32_t { FREESECT = 0xFFFFFFFF, ENDOFCHAIN = 0xFFFFFFFE, FATSECT = 0xFFFFFFFD, DIFSECT = 0xFFFFFFFC, NOSTREAM = 0xFFFFFFFF };
static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

Storage::~Storage() { if (map && !borrowed) munmap((void *)map, map_size); if (fd >= 0) close(fd); }

bool Storage::open(const char *path)
{
    fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) || st.st_size < 512) return false;
    map_size = (size_t)st.st_size;
    void *m = mmap(nullptr, map_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED) { map = nullptr; return false; }
    map = (const uint8_t *)m;
    return parse();
}
bool Storage::open_mem(const uint8_t *data, size_t size)
{
    if (!data || size < 512) return false;
    map = data; map_size = size; borrowed = true;
    return parse();
}
bool Storage::parse()
{
    static const uint8_t sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    if (memcmp(map, sig, 8) || rd16(map + 0x1C) != 0xFFFE) return false;
    shift = rd16(map + 0x1E);
    if (shift != 9 && shift != 12) return false;
    mini_cutoff = rd32(map + 0x38);
    uint32_t nfat = rd32(map + 0x2C), dir_start = rd32(map + 0x30), mf_start = rd32(map + 0x3C), difat_start = rd32(map + 0x44);
    size_t ss = (size_t)1 << shift, per = ss / 4;
    /* 64-bit offsets: with a 32-bit size_t, sector 0x7FFFFE << 9 + ss wraps to 0 and passes the bound */
    auto sector = [&](uint32_t s) -> const uint8_t * { uint64_t off = ((uint64_t)s + 1) << shift; return off + ss <= map_size ? map + off : nullptr; };
    /* a FAT sector count the file cannot hold (each would be a sector of the file) would make a
     * small file ask for gigabytes of FAT */
    if (nfat > map_size >> shift) return false;
    std::vector<uint32_t> fat_secs;
    for (int i = 0; i < 109 && fat_secs.size() < nfat; i++) fat_secs.push_back(rd32(map + 0x4C + i * 4));
    std::vector<bool> difat_seen;
    for (uint32_t d = difat_start; fat_secs.size() < nfat && d < DIFSECT;) {
        const uint8_t *p = sector(d);
        if (!p) return false;
        if (difat_seen.size() <= d) difat_seen.resize((size_t)d + 1);
        if (difat_seen[d]) return false;   /* a DIFAT chain that loops */
        difat_seen[d] = true;
        for (size_t i = 0; i + 1 < per && fat_secs.size() < nfat; i++) fat_secs.push_back(rd32(p + i * 4));
        d = rd32(p + (per - 1) * 4);
    }
    fat.clear();
    for (uint32_t s : fat_secs) {
        const uint8_t *p = sector(s);
        if (!p) return false;
        for (size_t i = 0; i < per; i++) fat.push_back(rd32(p + i * 4));
    }
    auto chain = [&](uint32_t s, std::vector<uint32_t> &out) {
        out.clear();
        while (s < fat.size() && out.size() <= fat.size()) { out.push_back(s); s = fat[s]; }
        return s == ENDOFCHAIN;
    };
    std::vector<uint32_t> secs;
    if (!chain(dir_start, secs)) return false;
    for (uint32_t s : secs) {
        const uint8_t *p = sector(s);
        if (!p) return false;
        for (size_t e = 0; e < ss / 128; e++) {
            const uint8_t *d = p + e * 128;
            Entry en;
            size_t nl = rd16(d + 64);
            if (nl > 64) nl = 64;
            for (size_t i = 0; i + 1 < nl; i += 2) en.name += (char16_t)rd16(d + i);
            while (!en.name.empty() && !en.name.back()) en.name.pop_back();
            en.type = d[66];
            en.left = rd32(d + 68); en.right = rd32(d + 72); en.child = rd32(d + 76);
            memcpy(en.clsid, d + 80, 16);
            memcpy(en.meta, d + 96, 20);
            en.start = rd32(d + 116);
            en.size = rd32(d + 120) | (shift == 12 ? (uint64_t)rd32(d + 124) << 32 : 0);
            dir.push_back(en);
        }
    }
    if (dir.empty() || dir[0].type != 5) return false;
    if (chain(mf_start, secs) || mf_start == ENDOFCHAIN) {
        for (uint32_t s : secs) {
            const uint8_t *p = sector(s);
            if (!p) return false;
            for (size_t i = 0; i < per; i++) minifat.push_back(rd32(p + i * 4));
        }
    }
    if (dir[0].start < fat.size() && dir[0].size) chain(dir[0].start, ministream_secs);
    return true;
}

std::vector<uint32_t> Storage::children(uint32_t idx) const
{
    std::vector<uint32_t> out, stack;
    std::vector<bool> seen(dir.size());
    if (idx < dir.size() && dir[idx].child < dir.size()) stack.push_back(dir[idx].child);
    while (!stack.empty()) {
        uint32_t i = stack.back(); stack.pop_back();
        if (i >= dir.size() || seen[i]) continue;
        seen[i] = true;
        out.push_back(i);
        if (dir[i].left < dir.size()) stack.push_back(dir[i].left);
        if (dir[i].right < dir.size()) stack.push_back(dir[i].right);
    }
    return out;
}

bool Storage::stream_sectors(uint32_t idx, std::vector<uint32_t> &secs) const
{
    secs.clear();
    if (idx >= dir.size() || dir[idx].size < mini_cutoff) return false;
    uint32_t s = dir[idx].start;
    uint64_t need = (dir[idx].size + (1u << shift) - 1) >> shift;
    while (s < fat.size() && secs.size() < need) { secs.push_back(s); s = fat[s]; }
    return secs.size() == need;
}
bool Storage::read_at(const std::vector<uint32_t> &secs, uint64_t off, void *buf, size_t n) const
{
    uint8_t *o = (uint8_t *)buf;
    size_t ss = (size_t)1 << shift;
    while (n) {
        uint64_t si = off >> shift;
        if (si >= secs.size()) return false;
        size_t in = (size_t)(off & (ss - 1)), take = std::min(n, ss - in);
        uint64_t fo = (((uint64_t)secs[si] + 1) << shift) + in;
        if (fo > map_size || take > map_size - fo) return false;
        memcpy(o, map + fo, take);
        o += take; off += take; n -= take;
    }
    return true;
}
bool Storage::read_stream(uint32_t idx, std::vector<uint8_t> &out) const
{
    out.clear();
    if (idx >= dir.size()) return false;
    const Entry &e = dir[idx];
    /* never more than the file holds: a damaged size must not allocate gigabytes first */
    if (e.size > (1ull << 31) || e.size > map_size) return false;
    out.resize((size_t)e.size);
    if (!e.size) return true;
    if (e.size >= mini_cutoff) {
        std::vector<uint32_t> secs;
        return stream_sectors(idx, secs) && read_at(secs, 0, out.data(), out.size());
    }
    /* mini stream: 64-byte sectors inside the root entry's stream */
    uint32_t s = e.start;
    size_t done = 0;
    while (done < out.size()) {
        if (s >= minifat.size()) return false;
        size_t take = std::min<size_t>(64, out.size() - done);
        if (!read_at(ministream_secs, (uint64_t)s * 64, out.data() + done, take)) return false;
        done += take;
        s = minifat[s];
    }
    return true;
}

/* CFB directory order: shorter names first, then by upper-cased UTF-16 */
static bool cfb_less(const ustr &a, const ustr &b)
{
    if (a.size() != b.size()) return a.size() < b.size();
    for (size_t i = 0; i < a.size(); i++) {
        char16_t x = a[i] >= u'a' && a[i] <= u'z' ? a[i] - 32 : a[i], y = b[i] >= u'a' && b[i] <= u'z' ? b[i] - 32 : b[i];
        if (x != y) return x < y;
    }
    return false;
}

bool storage_write(const char *path, const std::vector<std::pair<ustr, const std::vector<uint8_t> *>> &streams_in, const uint8_t clsid[16])
{
    const size_t SS = 512, PER = 128;
    std::vector<std::pair<ustr, const std::vector<uint8_t> *>> streams = streams_in;
    std::sort(streams.begin(), streams.end(), [](const auto &a, const auto &b) { return cfb_less(a.first, b.first); });
    size_t n = streams.size();
    /* small streams go to the mini stream */
    std::vector<uint8_t> mini;
    std::vector<uint32_t> minifat;
    std::vector<uint32_t> start(n, ENDOFCHAIN);
    for (size_t i = 0; i < n; i++) {
        const auto &d = *streams[i].second;
        if (d.empty() || d.size() >= 4096) continue;
        uint32_t first = (uint32_t)(mini.size() / 64), cnt = (uint32_t)((d.size() + 63) / 64);
        start[i] = first;
        mini.insert(mini.end(), d.begin(), d.end());
        mini.resize((size_t)(first + cnt) * 64);
        for (uint32_t k = 0; k < cnt; k++) minifat.push_back(k + 1 < cnt ? first + k + 1 : ENDOFCHAIN);
    }
    auto nsec = [&](size_t bytes) { return (uint32_t)((bytes + SS - 1) / SS); };
    uint32_t ndir = nsec((n + 1) * 128), nminifat = nsec(minifat.size() * 4), nmini = nsec(mini.size());
    uint32_t data = ndir + nminifat + nmini;
    for (size_t i = 0; i < n; i++) if (streams[i].second->size() >= 4096) data += nsec(streams[i].second->size());
    /* FAT and DIFAT sectors to cover everything including themselves */
    uint32_t nfat = 0, ndifat = 0;
    for (;;) {
        uint32_t total = data + nfat + ndifat;
        uint32_t need_fat = (uint32_t)((total + PER - 1) / PER);
        uint32_t need_difat = need_fat > 109 ? (uint32_t)((need_fat - 109 + PER - 2) / (PER - 1)) : 0;
        if (need_fat == nfat && need_difat == ndifat) break;
        nfat = need_fat; ndifat = need_difat;
    }
    uint32_t total = data + nfat + ndifat;
    std::vector<uint32_t> fat((size_t)nfat * PER, FREESECT);
    uint32_t s = 0;
    for (uint32_t k = 0; k < nfat; k++) fat[s++] = FATSECT;
    uint32_t difat0 = s;
    for (uint32_t k = 0; k < ndifat; k++) fat[s++] = DIFSECT;
    auto alloc = [&](uint32_t cnt) -> uint32_t {
        if (!cnt) return ENDOFCHAIN;
        uint32_t first = s;
        for (uint32_t k = 0; k < cnt; k++, s++) fat[s] = k + 1 < cnt ? s + 1 : ENDOFCHAIN;
        return first;
    };
    uint32_t dir_start = alloc(ndir), mf_start = alloc(nminifat), mini_start = alloc(nmini);
    std::vector<uint32_t> big_start(n, ENDOFCHAIN);
    for (size_t i = 0; i < n; i++) if (streams[i].second->size() >= 4096) big_start[i] = alloc(nsec(streams[i].second->size()));
    if (s != total) return false;
    std::vector<uint8_t> img(SS + (size_t)total * SS, 0);
    uint8_t *h = img.data();
    static const uint8_t sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    memcpy(h, sig, 8);
    wr16(h + 0x18, 0x3E); wr16(h + 0x1A, 3); wr16(h + 0x1C, 0xFFFE); wr16(h + 0x1E, 9); wr16(h + 0x20, 6);
    wr32(h + 0x2C, nfat); wr32(h + 0x30, dir_start); wr32(h + 0x38, 4096);
    wr32(h + 0x3C, nminifat ? mf_start : ENDOFCHAIN); wr32(h + 0x40, nminifat);
    wr32(h + 0x44, ndifat ? difat0 : ENDOFCHAIN); wr32(h + 0x48, ndifat);
    for (int i = 0; i < 109; i++) wr32(h + 0x4C + i * 4, (uint32_t)i < nfat ? (uint32_t)i : FREESECT);
    auto sec = [&](uint32_t x) { return img.data() + SS + (size_t)x * SS; };
    for (uint32_t k = 0; k < nfat; k++) for (size_t i = 0; i < PER; i++) wr32(sec(k) + i * 4, fat[k * PER + i]);
    for (uint32_t k = 0; k < ndifat; k++) {
        uint8_t *p = sec(difat0 + k);
        for (size_t i = 0; i + 1 < PER; i++) { uint32_t fi = 109 + k * (uint32_t)(PER - 1) + (uint32_t)i; wr32(p + i * 4, fi < nfat ? fi : FREESECT); }
        wr32(p + (PER - 1) * 4, k + 1 < ndifat ? difat0 + k + 1 : ENDOFCHAIN);
    }
    auto put = [&](uint32_t first, const uint8_t *d, size_t len) {
        for (uint32_t x = first; len; x++) { size_t take = std::min(len, SS); memcpy(sec(x), d, take); d += take; len -= take; }
    };
    std::vector<uint8_t> mf(minifat.size() * 4);
    for (size_t i = 0; i < minifat.size(); i++) wr32(mf.data() + i * 4, minifat[i]);
    if (nminifat) { put(mf_start, mf.data(), mf.size()); for (size_t i = minifat.size(); i < (size_t)nminifat * PER; i++) wr32(sec(mf_start) + i * 4, FREESECT); }
    if (nmini) put(mini_start, mini.data(), mini.size());
    for (size_t i = 0; i < n; i++) if (big_start[i] != ENDOFCHAIN) put(big_start[i], streams[i].second->data(), streams[i].second->size());
    /* directory: root (0) + streams 1..n as a balanced tree under the root */
    std::vector<uint8_t> dirb((size_t)ndir * SS, 0);
    for (size_t i = n + 1; i < (size_t)ndir * 4; i++) { uint8_t *d = dirb.data() + i * 128; wr32(d + 68, NOSTREAM); wr32(d + 72, NOSTREAM); wr32(d + 76, NOSTREAM); }
    std::vector<uint32_t> left(n + 1, NOSTREAM), right(n + 1, NOSTREAM);
    std::function<uint32_t(int, int)> build = [&](int lo, int hi) -> uint32_t {
        if (lo > hi) return NOSTREAM;
        int mid = (lo + hi) / 2;
        left[mid + 1] = build(lo, mid - 1); right[mid + 1] = build(mid + 1, hi);
        return (uint32_t)mid + 1;
    };
    uint32_t top = build(0, (int)n - 1);
    auto entry = [&](size_t i, const ustr &name, int type, uint32_t l, uint32_t r, uint32_t c, uint32_t st, uint64_t size) {
        uint8_t *d = dirb.data() + i * 128;
        size_t nl = std::min<size_t>(name.size(), 31);
        for (size_t k = 0; k < nl; k++) wr16(d + k * 2, name[k]);
        wr16(d + 64, (uint16_t)((nl + 1) * 2));
        d[66] = (uint8_t)type; d[67] = 1;   /* black */
        wr32(d + 68, l); wr32(d + 72, r); wr32(d + 76, c);
        wr32(d + 116, st); wr32(d + 120, (uint32_t)size);
    };
    entry(0, u"Root Entry", 5, NOSTREAM, NOSTREAM, top, nmini ? mini_start : ENDOFCHAIN, mini.size());
    if (clsid) memcpy(dirb.data() + 80, clsid, 16);
    for (size_t i = 0; i < n; i++) {
        size_t sz = streams[i].second->size();
        entry(i + 1, streams[i].first, 2, left[i + 1], right[i + 1], NOSTREAM, sz >= 4096 ? big_start[i] : sz ? start[i] : ENDOFCHAIN, sz);
    }
    put(dir_start, dirb.data(), dirb.size());
    std::string tmp = std::string(path) + ".tt-tmp";
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    size_t done = 0;
    while (done < img.size()) { ssize_t w = write(fd, img.data() + done, img.size() - done); if (w <= 0) break; done += (size_t)w; }
    close(fd);
    if (done != img.size() || rename(tmp.c_str(), path)) { unlink(tmp.c_str()); return false; }
    return true;
}

static int utf2mime(int x)
{
    if (x >= '0' && x <= '9') return x - '0';
    if (x >= 'A' && x <= 'Z') return x - 'A' + 10;
    if (x >= 'a' && x <= 'z') return x - 'a' + 36;
    if (x == '.') return 62;
    if (x == '_') return 63;
    return -1;
}
static char16_t mime2utf(int x)
{
    if (x < 10) return (char16_t)(x + '0');
    if (x < 36) return (char16_t)(x - 10 + 'A');
    if (x < 62) return (char16_t)(x - 36 + 'a');
    return x == 62 ? u'.' : u'_';
}
ustr stream_decode(const ustr &in)
{
    ustr o;
    for (char16_t ch : in) {
        if (ch >= 0x3800 && ch < 0x4840) {
            if (ch >= 0x4800) o += mime2utf(ch - 0x4800);
            else { int v = ch - 0x3800; o += mime2utf(v & 0x3F); o += mime2utf((v >> 6) & 0x3F); }
        } else o += ch;
    }
    return o;
}
ustr stream_encode(const ustr &in, bool table)
{
    ustr o;
    if (table) o += (char16_t)0x4840;
    for (size_t i = 0; i < in.size(); i++) {
        int m = in[i] < 0x80 ? utf2mime(in[i]) : -1;
        if (m < 0) { o += in[i]; continue; }
        int m2 = i + 1 < in.size() && in[i + 1] < 0x80 ? utf2mime(in[i + 1]) : -1;
        if (m2 >= 0) { o += (char16_t)(0x3800 + m + (m2 << 6)); i++; }
        else o += (char16_t)(0x4800 + m);
    }
    return o;
}

/* ================================================================== summary information */

static const uint8_t FMTID_SummaryInformation[16] = { 0xE0, 0x85, 0x9F, 0xF2, 0xF9, 0x4F, 0x68, 0x10, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 };

bool SummaryInfo::load(const std::vector<uint8_t> &d)
{
    props.clear();
    if (d.size() < 48 || rd16(d.data()) != 0xFFFE) return false;
    uint32_t nsec = rd32(d.data() + 24);
    for (uint32_t k = 0; k < nsec; k++) {
        size_t fo = 28 + (size_t)k * 20;   /* offsets in size_t: a 32-bit sum wrapped the checks */
        if (fo + 20 > d.size()) return false;
        if (memcmp(d.data() + fo, FMTID_SummaryInformation, 16)) continue;
        uint32_t so = rd32(d.data() + fo + 16);
        if ((size_t)so + 8 > d.size()) return false;
        uint32_t count = rd32(d.data() + so + 4);
        for (uint32_t i = 0; i < count; i++) {
            size_t po = (size_t)so + 8 + (size_t)i * 8;
            if (po + 8 > d.size()) return false;
            uint32_t pid = rd32(d.data() + po), off = rd32(d.data() + po + 4);
            size_t vo = (size_t)so + off;
            if (vo + 8 > d.size()) continue;
            Prop p;
            p.type = rd32(d.data() + vo) & 0xFFFF;
            const uint8_t *v = d.data() + vo + 4;
            switch (p.type) {
            case 2: p.i = (int16_t)rd16(v); break;
            case 3: p.i = (int32_t)rd32(v); break;
            case 64: if (vo + 12 > d.size()) continue; p.ft = rd32(v) | (uint64_t)rd32(v + 4) << 32; break;   /* 8 bytes of FILETIME */
            case 30: {
                uint32_t len = rd32(v);
                if (vo + 8 + (size_t)len > d.size()) continue;
                p.s.assign((const char *)v + 4, len);
                while (!p.s.empty() && !p.s.back()) p.s.pop_back();
                break;
            }
            default: continue;
            }
            props[pid] = p;
        }
        return true;
    }
    return true;
}
std::vector<uint8_t> SummaryInfo::save() const
{
    std::vector<uint8_t> vals;
    std::vector<std::pair<uint32_t, uint32_t>> idx;
    size_t hdr = 8 + props.size() * 8;
    for (auto &kv : props) {
        idx.push_back({ kv.first, (uint32_t)(hdr + vals.size()) });
        uint8_t b[8] = {};
        wr32(b, kv.second.type);
        vals.insert(vals.end(), b, b + 4);
        switch (kv.second.type) {
        case 2: wr32(b, (uint16_t)kv.second.i); vals.insert(vals.end(), b, b + 4); break;
        case 3: wr32(b, (uint32_t)kv.second.i); vals.insert(vals.end(), b, b + 4); break;
        case 64: wr32(b, (uint32_t)kv.second.ft); wr32(b + 4, (uint32_t)(kv.second.ft >> 32)); vals.insert(vals.end(), b, b + 8); break;
        case 30: {
            uint32_t len = (uint32_t)kv.second.s.size() + 1;
            wr32(b, len); vals.insert(vals.end(), b, b + 4);
            vals.insert(vals.end(), kv.second.s.begin(), kv.second.s.end());
            vals.push_back(0);
            while (vals.size() % 4) vals.push_back(0);
            break;
        }
        }
    }
    std::vector<uint8_t> out(48 + hdr);
    wr16(out.data(), 0xFFFE); wr16(out.data() + 2, 0); wr32(out.data() + 4, 0x00020006);
    wr32(out.data() + 24, 1);
    memcpy(out.data() + 28, FMTID_SummaryInformation, 16);
    wr32(out.data() + 44, 48);
    wr32(out.data() + 48, (uint32_t)(hdr + vals.size()));
    wr32(out.data() + 52, (uint32_t)props.size());
    for (size_t i = 0; i < idx.size(); i++) { wr32(out.data() + 56 + i * 8, idx[i].first); wr32(out.data() + 60 + i * 8, idx[i].second); }
    out.insert(out.end(), vals.begin(), vals.end());
    return out;
}
ustr SummaryInfo::str(UINT pid) const
{
    auto it = props.find(pid);
    if (it == props.end()) return ustr();
    if (it->second.type == 30) {
        auto cp = props.find(1);
        return cp_decode(it->second.s, cp != props.end() ? (UINT)(uint16_t)cp->second.i : 0);
    }
    if (it->second.type == 2 || it->second.type == 3) return itos(it->second.i);
    return ustr();
}
int SummaryInfo::integer(UINT pid, int def) const
{
    auto it = props.find(pid);
    if (it == props.end() || (it->second.type != 2 && it->second.type != 3)) return def;
    return it->second.i;
}

/* ================================================================== databases */

static const ustr SUMINFO_NAME = u"\005SummaryInformation";

std::shared_ptr<Row> Table::find(const std::vector<Field> &keys) const
{
    for (auto &r : rows) {
        bool m = true;
        for (size_t c = 0, k = 0; c < cols.size() && k < keys.size(); c++) {
            if (!(cols[c].type & T_KEY)) continue;
            const Field &a = r->v[c], &b = keys[k++];
            if (a.null() != b.null() || (!a.null() && a.str() != b.str())) { m = false; break; }
        }
        if (m) return r;
    }
    return nullptr;
}

bool string_pool_decode(const std::vector<uint8_t> &pool, const std::vector<uint8_t> &data, std::vector<ustr> &strings, bool &long_refs, UINT &codepage)
{
    if (pool.size() < 4) return false;
    uint32_t cp = rd32(pool.data());
    long_refs = (cp & 0x80000000) != 0;
    codepage = cp & 0x7FFFFFFF;
    size_t count = pool.size() / 4, off = 0;
    strings.assign(1, ustr());
    for (size_t i = 1; i < count;) {
        uint32_t len = rd16(pool.data() + i * 4), refs = rd16(pool.data() + i * 4 + 2);
        if (!len && !refs) { strings.push_back(ustr()); i++; continue; }
        if (!len) {
            if (i + 1 >= count) break;
            len = rd16(pool.data() + (i + 1) * 4) | (uint32_t)rd16(pool.data() + (i + 1) * 4 + 2) << 16;
            i += 2;
        } else i++;
        /* Bug (i386): off + len wrapped for a long-string length near 4 GiB and std::string aborted */
        if (len > data.size() - off) return false;
        strings.push_back(cp_decode(std::string((const char *)data.data() + off, len), codepage));
        off += len;
    }
    return true;
}

UINT Database::open(const ustr &wpath, int m, const ustr &out)
{
    path = wpath;
    mode = m;
    char *u = tt_win_to_unix(u8(wpath).c_str());
    if (!u) return E_OPEN_FAILED;
    unix_path = u;
    free(u);
    if (!out.empty()) { char *o = tt_win_to_unix(u8(out).c_str()); if (o) { out_path = o; free(o); } }
    read_only = m == 0;
    if (m == 3 || m == 4) {   /* MSIDBOPEN_CREATE / CREATEDIRECT */
        codepage = 0;
        strings.assign(1, ustr());
        suminfo = std::make_shared<SummaryInfo>();
        /* {000C1084-0000-0000-C000-000000000046}: an installer package */
        static const uint8_t pkg[16] = { 0x84, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 };
        memcpy(clsid, pkg, 16);
        dirty = true;
        return ERROR_SUCCESS;
    }
    if (!stg.open(unix_path.c_str())) {
        struct stat st;
        return stat(unix_path.c_str(), &st) ? E_OPEN_FAILED : E_INSTALL_PACKAGE_INVALID;
    }
    memcpy(clsid, stg.root_clsid(), 16);
    std::map<ustr, uint32_t> tstreams;
    for (uint32_t i : stg.root_children()) {
        if (stg.dir[i].type != 2) continue;
        const ustr &n = stg.dir[i].name;
        if (!n.empty() && n[0] == 0x4840) tstreams[stream_decode(n.substr(1))] = i;
        else stored_streams[stream_decode(n)] = i;
    }
    auto read_tab = [&](const ustr &name, std::vector<uint8_t> &d) {
        auto it = tstreams.find(name);
        d.clear();
        return it != tstreams.end() && stg.read_stream(it->second, d);
    };
    std::vector<uint8_t> pool, data;
    if (!read_tab(u"_StringPool", pool) || !read_tab(u"_StringData", data) || !string_pool_decode(pool, data, strings, long_refs, codepage))
        return E_INSTALL_PACKAGE_INVALID;
    size_t ref = long_refs ? 3 : 2;
    auto str_at = [&](const uint8_t *p) -> ustr {
        uint32_t id = p[0] | p[1] << 8 | (ref == 3 ? p[2] << 16 : 0);
        return id < strings.size() ? strings[id] : ustr();
    };
    std::vector<uint8_t> tabs, cols;
    read_tab(u"_Tables", tabs);
    for (size_t i = 0; i + ref <= tabs.size(); i += ref) table_order.push_back(str_at(tabs.data() + i));
    read_tab(u"_Columns", cols);
    size_t rs = ref * 2 + 4, nrows = cols.size() / rs;
    for (size_t r = 0; r < nrows; r++) {
        ustr t = str_at(cols.data() + r * ref);
        int num = (int)rd16(cols.data() + nrows * ref + r * 2) - 0x8000;
        ustr name = str_at(cols.data() + nrows * (ref + 2) + r * ref);
        int type = (int)rd16(cols.data() + nrows * (2 * ref + 2) + r * 2) - 0x8000;
        auto &v = columns[t];
        if (num < 1 || num > 32) continue;
        if ((int)v.size() < num) v.resize(num);
        v[num - 1].name = name;
        v[num - 1].type = type;
    }
    /* table data is read on first use */
    tstream_index = tstreams;
    auto si = stored_streams.find(SUMINFO_NAME);
    suminfo = std::make_shared<SummaryInfo>();
    if (si != stored_streams.end()) {
        std::vector<uint8_t> d;
        if (stg.read_stream(si->second, d)) suminfo->load(d);
    }
    return ERROR_SUCCESS;
}

Table *Database::table(const ustr &name)
{
    if (name == u"_Tables" || name == u"_Columns" || name == u"_Streams") {
        /* virtual tables, rebuilt on each use */
        auto t = std::make_unique<Table>();
        t->name = name;
        t->temporary = true;
        if (name == u"_Tables") {
            t->cols = { { u"Name", T_VALID | T_STRING | T_KEY | 64 } };
            for (auto &n : table_order) { auto r = std::make_shared<Row>(); r->v = { Field::of(n) }; t->rows.push_back(r); }
        } else if (name == u"_Columns") {
            t->cols = { { u"Table", T_VALID | T_STRING | T_KEY | 64 }, { u"Number", T_VALID | T_KEY | 2 }, { u"Name", T_VALID | T_STRING | 64 }, { u"Type", T_VALID | 2 } };
            for (auto &n : table_order) {
                Table *x = table(n);
                if (!x) continue;
                for (size_t i = 0; i < x->cols.size(); i++) {
                    auto r = std::make_shared<Row>();
                    r->v = { Field::of(n), Field::of((int)i + 1), Field::of(x->cols[i].name), Field::of(x->cols[i].type) };
                    t->rows.push_back(r);
                }
            }
        } else {
            t->cols = { { u"Name", T_VALID | T_STRING | T_KEY | 62 }, { u"Data", T_VALID | T_STRING | T_NULLABLE } };
            for (auto &n : stream_names()) { auto r = std::make_shared<Row>(); r->v = { Field::of(n), Field() }; r->v[1].k = Field::STR; r->v[1].s = n; t->rows.push_back(r); }
        }
        Table *p = t.get();
        virtuals[name] = std::move(t);
        return p;
    }
    auto it = tables.find(name);
    if (it != tables.end()) return it->second.get();
    auto ci = columns.find(name);
    if (ci == columns.end()) return nullptr;
    auto t = std::make_unique<Table>();
    t->name = name;
    t->cols = ci->second;
    auto ti = tstream_index.find(name);
    std::vector<uint8_t> d;
    if (ti != tstream_index.end() && stg.read_stream(ti->second, d) && !t->cols.empty()) {
        size_t ref = long_refs ? 3 : 2, rs = 0;
        std::vector<size_t> w;
        for (auto &c : t->cols) { size_t x = is_binary(c.type) ? 2 : is_string(c.type) ? ref : (c.type & 0xFF) <= 2 ? 2 : 4; w.push_back(x); rs += x; }
        /* string ids written with the other width (transforms) */
        if (d.size() % rs && ref == 3) {
            size_t alt = 0;
            for (size_t c = 0; c < w.size(); c++) alt += is_string(t->cols[c].type) && !is_binary(t->cols[c].type) ? 2 : w[c];
            if (d.size() % alt == 0) { rs = alt; ref = 2; for (size_t c = 0; c < w.size(); c++) if (is_string(t->cols[c].type) && !is_binary(t->cols[c].type)) w[c] = 2; }
        }
        size_t nrows = rs ? d.size() / rs : 0;
        t->rows.reserve(nrows);
        for (size_t r = 0; r < nrows; r++) { auto row = std::make_shared<Row>(); row->v.resize(t->cols.size()); t->rows.push_back(row); }
        size_t base = 0;
        for (size_t c = 0; c < t->cols.size(); c++) {
            int type = t->cols[c].type;
            for (size_t r = 0; r < nrows; r++) {
                const uint8_t *p = d.data() + base * nrows + r * w[c];
                Field &f = t->rows[r]->v[c];
                if (is_binary(type)) {
                    if (rd16(p)) { f.k = Field::STREAM; }   /* resolved below, once the keys are known */
                } else if (is_string(type)) {
                    uint32_t id = p[0] | p[1] << 8 | (w[c] == 3 ? p[2] << 16 : 0);
                    if (id && id < strings.size() && !strings[id].empty()) { f.k = Field::STR; f.s = strings[id]; }
                } else if (w[c] == 2) {
                    uint32_t v = rd16(p);
                    if (v) { f.k = Field::INT; f.i = (int)v - 0x8000; }
                } else {
                    uint32_t v = rd32(p);
                    if (v) { f.k = Field::INT; f.i = (int)(v - 0x80000000u); }
                }
            }
            base += w[c];
        }
        /* a binary field holds its stream's name until it is read */
        for (size_t c = 0; c < t->cols.size(); c++) {
            if (!is_binary(t->cols[c].type)) continue;
            for (auto &row : t->rows) {
                Field &f = row->v[c];
                if (f.k != Field::STREAM) continue;
                f.k = Field::STR;
                f.s = binary_stream_name(*t, *row);
                if (!stream_exists(f.s)) { f.k = Field::NUL; f.s.clear(); }
            }
        }
    }
    Table *p = t.get();
    tables[name] = std::move(t);
    return p;
}

ustr Database::binary_stream_name(const Table &t, const Row &r) const
{
    ustr n = t.name;
    for (size_t c = 0; c < t.cols.size(); c++) if (t.cols[c].type & T_KEY) { n += u'.'; n += r.v[c].str(); }
    return n;
}

std::vector<ustr> Database::stream_names()
{
    std::vector<ustr> v;
    for (auto &kv : stored_streams) if (kv.first != SUMINFO_NAME && !std::count(deleted_streams.begin(), deleted_streams.end(), kv.first)) v.push_back(kv.first);
    for (auto &kv : new_streams) if (!stored_streams.count(kv.first) || std::count(deleted_streams.begin(), deleted_streams.end(), kv.first)) v.push_back(kv.first);
    return v;
}
bool Database::stream_exists(const ustr &name)
{
    if (new_streams.count(name) || ext_streams.count(name)) return true;
    return stored_streams.count(name) && !std::count(deleted_streams.begin(), deleted_streams.end(), name);
}
std::shared_ptr<Blob> Database::stream(const ustr &name)
{
    auto n = new_streams.find(name);
    if (n != new_streams.end()) return n->second;
    auto x = ext_streams.find(name);
    if (x != ext_streams.end()) {
        auto b = std::make_shared<Blob>();
        if (!x->second.owner->stg.read_stream(x->second.idx, b->data)) return nullptr;
        return b;
    }
    auto s = stored_streams.find(name);
    if (s == stored_streams.end() || std::count(deleted_streams.begin(), deleted_streams.end(), name)) return nullptr;
    auto b = std::make_shared<Blob>();
    if (!stg.read_stream(s->second, b->data)) return nullptr;
    return b;
}
bool Database::stream_reader(const ustr &name, std::function<bool(uint64_t, void *, size_t)> &rd, uint64_t &size)
{
    auto n = new_streams.find(name);
    std::shared_ptr<Blob> b;
    if (n == new_streams.end()) {
        auto x = ext_streams.find(name);
        auto s = stored_streams.find(name);
        if (x == ext_streams.end() && s == stored_streams.end()) return false;
        Database *owner = x != ext_streams.end() ? x->second.owner.get() : this;
        uint32_t idx = x != ext_streams.end() ? x->second.idx : s->second;
        std::vector<uint32_t> secs;
        if (owner->stg.stream_sectors(idx, secs)) {
            size = owner->stg.dir[idx].size;
            const Storage *st = &owner->stg;
            Ptr<Database> keep = ref(owner);
            rd = [st, secs, keep, size](uint64_t off, void *buf, size_t len) { return off <= size && len <= size - off && st->read_at(secs, off, buf, len); };
            return true;
        }
        b = stream(name);
    } else b = n->second;
    if (!b) return false;
    size = b->data.size();
    rd = [b](uint64_t off, void *buf, size_t len) { if (off > b->data.size() || len > b->data.size() - off) return false; memcpy(buf, b->data.data() + off, len); return true; };
    return true;
}
void Database::set_stream(const ustr &name, std::shared_ptr<Blob> b)
{
    ext_streams.erase(name);
    new_streams[name] = b;
    deleted_streams.erase(std::remove(deleted_streams.begin(), deleted_streams.end(), name), deleted_streams.end());
    dirty = true;
}
void Database::delete_stream(const ustr &name)
{
    new_streams.erase(name);
    ext_streams.erase(name);
    if (stored_streams.count(name)) deleted_streams.push_back(name);
    dirty = true;
}

UINT Database::commit()
{
    if (read_only) return ERROR_SUCCESS;
    /* load every persistent table so its strings join the new pool */
    for (auto &n : table_order) table(n);
    std::map<ustr, uint32_t> ids;
    std::vector<ustr> pool(1);
    std::vector<uint32_t> refs(1);
    auto sid = [&](const ustr &s) -> uint32_t {
        if (s.empty()) return 0;
        auto it = ids.find(s);
        if (it != ids.end()) { refs[it->second]++; return it->second; }
        uint32_t id = (uint32_t)pool.size();
        ids[s] = id; pool.push_back(s); refs.push_back(1);
        return id;
    };
    /* the persistent shape of each table */
    struct Out { ustr name; Table *t; std::vector<size_t> cols; };
    std::vector<Out> outs;
    for (auto &n : table_order) {
        Table *t = table(n);
        if (!t) continue;
        Out o{ n, t, {} };
        for (size_t c = 0; c < t->cols.size(); c++) if (!(t->cols[c].type & T_TEMPORARY)) o.cols.push_back(c);
        outs.push_back(o);
    }
    /* first pass: string ids (table names, column names, string values) */
    for (auto &o : outs) sid(o.name);
    for (auto &o : outs) for (size_t c : o.cols) { sid(o.name); sid(o.t->cols[c].name); }
    for (auto &o : outs)
        for (auto &r : o.t->rows) {
            if (r->temporary) continue;
            for (size_t c : o.cols) if (is_string(o.t->cols[c].type) && !is_binary(o.t->cols[c].type)) sid(r->v[c].str());
        }
    bool lr = pool.size() > 0xFFFF;
    size_t ref = lr ? 3 : 2;
    auto put_ref = [&](std::vector<uint8_t> &b, uint32_t id) { b.push_back((uint8_t)id); b.push_back((uint8_t)(id >> 8)); if (ref == 3) b.push_back((uint8_t)(id >> 16)); };
    auto put16 = [](std::vector<uint8_t> &b, uint32_t v) { b.push_back((uint8_t)v); b.push_back((uint8_t)(v >> 8)); };
    auto put32 = [](std::vector<uint8_t> &b, uint32_t v) { for (int i = 0; i < 4; i++) b.push_back((uint8_t)(v >> (i * 8))); };
    auto look = [&](const ustr &s) -> uint32_t { if (s.empty()) return 0; auto it = ids.find(s); return it == ids.end() ? 0 : it->second; };
    std::vector<std::pair<ustr, std::vector<uint8_t>>> out;
    /* _Tables */
    { std::vector<uint8_t> b; for (auto &o : outs) put_ref(b, look(o.name)); out.push_back({ stream_encode(u"_Tables", true), b }); }
    /* _Columns: column-major */
    {
        std::vector<uint8_t> b;
        std::vector<std::tuple<uint32_t, int, uint32_t, int>> rows;
        for (auto &o : outs) { int k = 1; for (size_t c : o.cols) rows.push_back({ look(o.name), k++, look(o.t->cols[c].name), o.t->cols[c].type }); }
        for (auto &r : rows) put_ref(b, std::get<0>(r));
        for (auto &r : rows) put16(b, (uint32_t)(std::get<1>(r) + 0x8000));
        for (auto &r : rows) put_ref(b, std::get<2>(r));
        for (auto &r : rows) put16(b, (uint32_t)(std::get<3>(r) + 0x8000));
        out.push_back({ stream_encode(u"_Columns", true), b });
    }
    for (auto &o : outs) {
        std::vector<Row *> rows;
        for (auto &r : o.t->rows) if (!r->temporary) rows.push_back(r.get());
        if (rows.empty()) continue;
        std::vector<uint8_t> b;
        for (size_t c : o.cols) {
            int type = o.t->cols[c].type;
            for (Row *r : rows) {
                const Field &f = r->v[c];
                if (is_binary(type)) put16(b, f.null() ? 0 : 0x8000 + 1);
                else if (is_string(type)) put_ref(b, look(f.str()));
                else if ((type & 0xFF) <= 2) put16(b, f.null() ? 0 : (uint32_t)(f.integer() + 0x8000) & 0xFFFF);
                else put32(b, f.null() ? 0 : (uint32_t)f.integer() + 0x80000000u);
            }
        }
        out.push_back({ stream_encode(o.name, true), b });
    }
    /* string pool and data */
    {
        std::vector<uint8_t> p, d;
        put32(p, codepage | (lr ? 0x80000000u : 0));
        for (size_t i = 1; i < pool.size(); i++) {
            std::string e = cp_encode(pool[i], codepage);
            if (e.size() > 0xFFFF) { put16(p, 0); put16(p, refs[i] & 0xFFFF); put16(p, (uint32_t)e.size() & 0xFFFF); put16(p, (uint32_t)(e.size() >> 16)); }
            else { put16(p, (uint32_t)e.size()); put16(p, refs[i] & 0xFFFF); }
            d.insert(d.end(), e.begin(), e.end());
        }
        out.push_back({ stream_encode(u"_StringPool", true), p });
        out.push_back({ stream_encode(u"_StringData", true), d });
    }
    /* user streams, summary information */
    std::vector<std::shared_ptr<Blob>> keep;
    for (auto &n : stream_names()) {
        auto b = stream(n);
        if (!b) continue;
        keep.push_back(b);
        out.push_back({ stream_encode(n, false), b->data });
    }
    if (suminfo && !suminfo->props.empty()) out.push_back({ SUMINFO_NAME, suminfo->save() });
    std::vector<std::pair<ustr, const std::vector<uint8_t> *>> list;
    for (auto &o : out) list.push_back({ o.first, &o.second });
    const std::string &dest = out_path.empty() ? unix_path : out_path;
    if (!storage_write(dest.c_str(), list, clsid)) return E_FUNCTION_FAILED;
    dirty = false;
    return ERROR_SUCCESS;
}

/* ================================================================== SQL */

namespace {
enum Tok { T_END, T_ID, T_STR, T_INT, T_SYM, T_PARAM };
struct Token { Tok t; ustr s; long long i = 0; bool quoted = false; };

bool tokenize(const ustr &q, std::vector<Token> &out)
{
    size_t i = 0;
    while (i < q.size()) {
        char16_t c = q[i];
        if (c == u' ' || c == u'\t' || c == u'\r' || c == u'\n') { i++; continue; }
        Token t;
        if (c == u'`') {
            size_t e = q.find(u'`', i + 1);
            if (e == ustr::npos) return false;
            t.t = T_ID; t.s = q.substr(i + 1, e - i - 1); t.quoted = true; i = e + 1;
        } else if (c == u'\'') {
            size_t e = q.find(u'\'', i + 1);
            if (e == ustr::npos) return false;
            t.t = T_STR; t.s = q.substr(i + 1, e - i - 1); i = e + 1;
        } else if ((c >= u'0' && c <= u'9') || (c == u'-' && i + 1 < q.size() && q[i + 1] >= u'0' && q[i + 1] <= u'9')) {
            size_t s = i++;
            while (i < q.size() && q[i] >= u'0' && q[i] <= u'9') i++;
            t.t = T_INT; t.s = q.substr(s, i - s);
            int v;
            if (!stoi_strict(t.s, v)) return false;
            t.i = v;
        } else if ((c >= u'a' && c <= u'z') || (c >= u'A' && c <= u'Z') || c == u'_' || c >= 0x80) {
            size_t s = i;
            while (i < q.size() && ((q[i] >= u'a' && q[i] <= u'z') || (q[i] >= u'A' && q[i] <= u'Z') || (q[i] >= u'0' && q[i] <= u'9') || q[i] == u'_' || q[i] >= 0x80)) i++;
            t.t = T_ID; t.s = q.substr(s, i - s);
        } else if (c == u'?') { t.t = T_PARAM; i++; }
        else if (c == u'<' && i + 1 < q.size() && (q[i + 1] == u'>' || q[i + 1] == u'=')) { t.t = T_SYM; t.s = q.substr(i, 2); i += 2; }
        else if (c == u'>' && i + 1 < q.size() && q[i + 1] == u'=') { t.t = T_SYM; t.s = u">="; i += 2; }
        else if (c == u'!' && i + 1 < q.size() && q[i + 1] == u'=') { t.t = T_SYM; t.s = u"<>"; i += 2; }
        else if (strchr("=<>(),.*", (int)c)) { t.t = T_SYM; t.s = ustr(1, c); i++; }
        else return false;
        out.push_back(t);
    }
    Token e; e.t = T_END;
    out.push_back(e);
    return true;
}

struct ColRef { ustr table, name; int ti = -1, ci = -1; };
enum Op { X_AND, X_OR, X_NOT, X_CMP, X_ISNULL, X_NOTNULL, X_COL, X_INT, X_STR, X_PARAM };
struct Expr {
    Op op;
    ustr cmp;
    ColRef col;
    int ival = 0;
    ustr sval;
    int param = 0;
    std::unique_ptr<Expr> l, r;
    int maxt = -1;      /* the last FROM table this expression refers to */
};
} // namespace

struct Query {
    enum Kind { SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER } kind = SELECT;
    bool distinct = false, star = false, temporary = false, hold = false, free_ = false;
    std::vector<ColRef> sel, order, set_cols;
    std::vector<ustr> from;
    std::unique_ptr<Expr> where;
    std::vector<ColRef> ins_cols;
    std::vector<std::unique_ptr<Expr>> values;   /* INSERT values / UPDATE values */
    std::vector<Column> create;
    std::vector<ustr> keys;
    int nparams = 0;
    bool resolved = false;
};

namespace {
struct Parser {
    std::vector<Token> t;
    size_t p = 0;
    Query *q;
    const Token &peek() { return t[p]; }
    bool kw(const char *k)
    {
        if (t[p].t != T_ID || t[p].quoted) return false;
        const ustr &s = t[p].s;
        size_t n = strlen(k);
        if (s.size() != n) return false;
        for (size_t i = 0; i < n; i++) if (up(s[i]) != (char16_t)k[i]) return false;
        p++;
        return true;
    }
    bool sym(const char *s)
    {
        if (t[p].t != T_SYM) return false;
        if (t[p].s.size() != strlen(s)) return false;
        for (size_t i = 0; s[i]; i++) if (t[p].s[i] != (char16_t)s[i]) return false;
        p++;
        return true;
    }
    bool ident(ustr &out)
    {
        if (t[p].t != T_ID) return false;
        out = t[p].s; p++;
        return true;
    }
    bool colref(ColRef &c)
    {
        ustr a;
        if (!ident(a)) return false;
        if (sym(".")) { c.table = a; return ident(c.name); }
        c.name = a;
        return true;
    }
    std::unique_ptr<Expr> value()
    {
        auto e = std::make_unique<Expr>();
        const Token &k = peek();
        if (k.t == T_INT) { e->op = X_INT; e->ival = (int)k.i; p++; }
        else if (k.t == T_STR) { e->op = X_STR; e->sval = k.s; p++; }
        else if (k.t == T_PARAM) { e->op = X_PARAM; e->param = ++q->nparams; p++; }
        else if (k.t == T_ID && !k.quoted && k.s.size() == 4 && up(k.s[0]) == u'N' && up(k.s[1]) == u'U' && up(k.s[2]) == u'L' && up(k.s[3]) == u'L') { e->op = X_STR; p++; }
        else if (k.t == T_ID) { e->op = X_COL; if (!colref(e->col)) return nullptr; }
        else return nullptr;
        return e;
    }
    std::unique_ptr<Expr> primary()
    {
        if (sym("(")) { auto e = expr(); if (!e || !sym(")")) return nullptr; return e; }
        if (kw("NOT")) {
            auto e = std::make_unique<Expr>(); e->op = X_NOT; e->l = primary();
            return e->l ? std::move(e) : nullptr;
        }
        auto l = value();
        if (!l) return nullptr;
        if (kw("IS")) {
            auto e = std::make_unique<Expr>();
            e->op = kw("NOT") ? X_NOTNULL : X_ISNULL;
            if (!kw("NULL")) return nullptr;
            e->l = std::move(l);
            return e;
        }
        static const char *const ops[] = { "<>", "<=", ">=", "=", "<", ">" };
        for (const char *o : ops)
            if (sym(o)) {
                auto e = std::make_unique<Expr>();
                e->op = X_CMP; e->cmp = ustr(o, o + strlen(o)); e->l = std::move(l); e->r = value();
                return e->r ? std::move(e) : nullptr;
            }
        return nullptr;
    }
    std::unique_ptr<Expr> conj()
    {
        auto l = primary();
        while (l && kw("AND")) {
            auto e = std::make_unique<Expr>(); e->op = X_AND; e->l = std::move(l); e->r = primary();
            if (!e->r) return nullptr;
            l = std::move(e);
        }
        return l;
    }
    std::unique_ptr<Expr> expr()
    {
        auto l = conj();
        while (l && kw("OR")) {
            auto e = std::make_unique<Expr>(); e->op = X_OR; e->l = std::move(l); e->r = conj();
            if (!e->r) return nullptr;
            l = std::move(e);
        }
        return l;
    }
    bool coltype(Column &c)
    {
        int type;
        if (kw("CHAR") || kw("CHARACTER")) {
            type = T_STRING | T_SHORT;
            if (sym("(")) { if (peek().t != T_INT || peek().i < 0 || peek().i > 255) return false; type |= (int)peek().i; p++; if (!sym(")")) return false; }
        } else if (kw("LONGCHAR")) type = T_STRING | T_SHORT;
        else if (kw("SHORT") || kw("INT") || kw("INTEGER")) type = 2 | T_SHORT;
        else if (kw("LONG")) type = 4;
        else if (kw("OBJECT")) type = T_STRING | T_VALID;
        else return false;
        if (kw("NOT")) { if (!kw("NULL")) return false; }
        else type |= T_NULLABLE;
        for (;;) {
            if (kw("TEMPORARY")) type |= T_TEMPORARY;
            else if (kw("LOCALIZABLE")) type |= T_LOCALIZABLE;
            else break;
        }
        c.type = type | T_VALID;
        return true;
    }
    bool parse()
    {
        if (kw("SELECT")) {
            q->kind = Query::SELECT;
            q->distinct = kw("DISTINCT");
            if (sym("*")) q->star = true;
            else do { ColRef c; if (!colref(c)) return false; q->sel.push_back(c); } while (sym(","));
            if (!kw("FROM")) return false;
            do { ustr n; if (!ident(n)) return false; q->from.push_back(n); } while (sym(","));
            if (kw("WHERE")) { q->where = expr(); if (!q->where) return false; }
            if (kw("ORDER")) {
                if (!kw("BY")) return false;
                do { ColRef c; if (!colref(c)) return false; q->order.push_back(c); } while (sym(","));
            }
        } else if (kw("INSERT")) {
            q->kind = Query::INSERT;
            ustr n;
            if (!kw("INTO") || !ident(n) || !sym("(")) return false;
            q->from.push_back(n);
            do { ColRef c; if (!colref(c)) return false; q->ins_cols.push_back(c); } while (sym(","));
            if (!sym(")") || !kw("VALUES") || !sym("(")) return false;
            do { auto v = value(); if (!v || v->op == X_COL) return false; q->values.push_back(std::move(v)); } while (sym(","));
            if (!sym(")")) return false;
            q->temporary = kw("TEMPORARY");
            if (q->values.size() != q->ins_cols.size()) return false;
        } else if (kw("UPDATE")) {
            q->kind = Query::UPDATE;
            ustr n;
            if (!ident(n) || !kw("SET")) return false;
            q->from.push_back(n);
            do {
                ColRef c;
                if (!colref(c) || !sym("=")) return false;
                auto v = value();
                if (!v || v->op == X_COL) return false;
                q->set_cols.push_back(c); q->values.push_back(std::move(v));
            } while (sym(","));
            if (kw("WHERE")) { q->where = expr(); if (!q->where) return false; }
        } else if (kw("DELETE")) {
            q->kind = Query::DELETE;
            ustr n;
            if (!kw("FROM") || !ident(n)) return false;
            q->from.push_back(n);
            if (kw("WHERE")) { q->where = expr(); if (!q->where) return false; }
        } else if (kw("CREATE")) {
            q->kind = Query::CREATE;
            ustr n;
            if (!kw("TABLE") || !ident(n) || !sym("(")) return false;
            q->from.push_back(n);
            for (;;) {
                Column c;
                if (!ident(c.name) || !coltype(c)) return false;
                q->create.push_back(c);
                if (kw("PRIMARY")) {
                    if (!kw("KEY")) return false;
                    do { ustr k; if (!ident(k)) return false; q->keys.push_back(k); } while (sym(","));
                    break;
                }
                if (!sym(",")) break;
            }
            if (!sym(")")) return false;
            q->hold = kw("HOLD");
            if (q->keys.empty()) return false;
        } else if (kw("DROP")) {
            q->kind = Query::DROP;
            ustr n;
            if (!kw("TABLE") || !ident(n)) return false;
            q->from.push_back(n);
        } else if (kw("ALTER")) {
            q->kind = Query::ALTER;
            ustr n;
            if (!kw("TABLE") || !ident(n)) return false;
            q->from.push_back(n);
            if (kw("HOLD")) q->hold = true;
            else if (kw("FREE")) q->free_ = true;
            else if (kw("ADD")) {
                Column c;
                if (!ident(c.name) || !coltype(c)) return false;
                q->create.push_back(c);
                q->hold = kw("HOLD");
            } else return false;
        } else return false;
        return peek().t == T_END;
    }
};

/* resolve column references against the FROM tables */
bool resolve_col(Database *db, Query &q, ColRef &c)
{
    for (size_t i = 0; i < q.from.size(); i++) {
        if (!c.table.empty() && c.table != q.from[i]) continue;
        Table *t = db->table(q.from[i]);
        if (!t) return false;
        int ci = t->col(c.name);
        if (ci >= 0) { c.ti = (int)i; c.ci = ci; return true; }
    }
    return false;
}
bool resolve_expr(Database *db, Query &q, Expr *e)
{
    if (!e) return true;
    if (e->op == X_COL) { if (!resolve_col(db, q, e->col)) return false; e->maxt = e->col.ti; return true; }
    if (!resolve_expr(db, q, e->l.get()) || !resolve_expr(db, q, e->r.get())) return false;
    e->maxt = std::max(e->l ? e->l->maxt : -1, e->r ? e->r->maxt : -1);
    return true;
}

int fcmp(const Field &a, const Field &b, bool &comparable)
{
    comparable = true;
    if (a.k == Field::INT && b.k == Field::INT) return a.i < b.i ? -1 : a.i > b.i;
    if (a.k == Field::INT || b.k == Field::INT) {
        int x = a.integer(), y = b.integer();
        if (x != NULLINT && y != NULLINT) return x < y ? -1 : x > y;
    }
    ustr x = a.str(), y = b.str();
    return x < y ? -1 : x > y;
}

struct Exec {
    Database *db;
    Query &q;
    const Record *params;
    std::vector<Table *> tabs;
    std::vector<Row *> cur;
    Field val(const Expr *e)
    {
        switch (e->op) {
        case X_COL: return cur[e->col.ti]->v[e->col.ci];
        case X_INT: return Field::of(e->ival);
        case X_STR: return Field::of(e->sval);
        case X_PARAM:
            if (params && params->in((UINT)e->param)) return params->f[e->param];
            return Field();
        default: return Field();
        }
    }
    bool eval(const Expr *e)
    {
        switch (e->op) {
        case X_AND: return eval(e->l.get()) && eval(e->r.get());
        case X_OR: return eval(e->l.get()) || eval(e->r.get());
        case X_NOT: return !eval(e->l.get());
        case X_ISNULL: return val(e->l.get()).null();
        case X_NOTNULL: return !val(e->l.get()).null();
        case X_CMP: {
            Field a = val(e->l.get()), b = val(e->r.get());
            const ustr &o = e->cmp;
            if (a.null() || b.null()) {
                if (o == u"=") return a.null() && b.null();
                if (o == u"<>") return a.null() != b.null();
                return false;
            }
            bool ok;
            int c = fcmp(a, b, ok);
            if (o == u"=") return c == 0;
            if (o == u"<>") return c != 0;
            if (o == u"<") return c < 0;
            if (o == u">") return c > 0;
            if (o == u"<=") return c <= 0;
            return c >= 0;
        }
        default: return !val(e).null();
        }
    }
};

void split_and(Expr *e, std::vector<Expr *> &out)
{
    if (!e) return;
    if (e->op == X_AND) { split_and(e->l.get(), out); split_and(e->r.get(), out); }
    else out.push_back(e);
}

std::string fkey(const Field &f) { return f.null() ? std::string("\x01") : f.k == Field::INT ? "i" + std::to_string(f.i) : "s" + u8(f.s); }

/* the matching row tuples of a SELECT/UPDATE/DELETE */
bool select_rows(Database *db, Query &q, const Record *params, std::vector<std::vector<std::shared_ptr<Row>>> &out)
{
    Exec x{ db, q, params, {}, {} };
    for (auto &n : q.from) { Table *t = db->table(n); if (!t) return false; x.tabs.push_back(t); }
    std::vector<Expr *> conj;
    split_and(q.where.get(), conj);
    size_t nt = x.tabs.size();
    /* per depth: conjuncts to check, and an equality usable as an index */
    std::vector<std::vector<Expr *>> checks(nt);
    std::vector<Expr *> idx(nt, nullptr);
    std::vector<bool> idx_left(nt);
    for (Expr *e : conj) {
        int d = std::max(0, e->maxt);
        if (e->op == X_CMP && e->cmp == u"=" && !idx[d]) {
            bool lcol = e->l->op == X_COL && e->l->col.ti == d && (e->r->maxt < d);
            bool rcol = e->r->op == X_COL && e->r->col.ti == d && (e->l->maxt < d);
            if (lcol || rcol) { idx[d] = e; idx_left[d] = lcol; continue; }
        }
        checks[d].push_back(e);
    }
    std::vector<std::unordered_map<std::string, std::vector<size_t>>> index(nt);
    for (size_t d = 0; d < nt; d++) {
        if (!idx[d]) continue;
        int ci = (idx_left[d] ? idx[d]->l : idx[d]->r)->col.ci;
        for (size_t r = 0; r < x.tabs[d]->rows.size(); r++) {
            const Field &f = x.tabs[d]->rows[r]->v[ci];
            if (!f.null()) index[d][fkey(f)].push_back(r);
        }
    }
    x.cur.assign(nt, nullptr);
    std::vector<size_t> pick(nt);
    std::function<void(size_t)> rec = [&](size_t d) {
        if (d == nt) {
            std::vector<std::shared_ptr<Row>> tuple;
            for (size_t k = 0; k < nt; k++) tuple.push_back(x.tabs[k]->rows[pick[k]]);
            out.push_back(tuple);
            return;
        }
        auto visit = [&](size_t r) {
            x.cur[d] = x.tabs[d]->rows[r].get();
            pick[d] = r;
            for (Expr *e : checks[d]) if (!x.eval(e)) return;
            rec(d + 1);
        };
        if (idx[d]) {
            Field key = x.val((idx_left[d] ? idx[d]->r : idx[d]->l).get());
            if (key.null()) return;
            /* integer columns compare numerically with string keys too */
            Field k2 = key;
            int ci = (idx_left[d] ? idx[d]->l : idx[d]->r)->col.ci;
            if (!is_string(x.tabs[d]->cols[ci].type)) { int v = key.integer(); if (v == NULLINT) return; k2 = Field::of(v); }
            else if (key.k == Field::INT) k2 = Field::of(key.str());
            auto it = index[d].find(fkey(k2));
            if (it == index[d].end()) return;
            std::vector<size_t> rows = it->second;
            for (size_t r : rows) visit(r);
        } else {
            for (size_t r = 0; r < x.tabs[d]->rows.size(); r++) visit(r);
        }
    };
    if (nt) rec(0);
    return true;
}

bool resolve(Database *db, Query &q)
{
    for (auto &n : q.from) if (!db->table(n)) return false;
    if (q.kind == Query::SELECT) {
        if (q.star) {
            q.sel.clear();
            for (size_t i = 0; i < q.from.size(); i++) {
                Table *t = db->table(q.from[i]);
                for (size_t c = 0; c < t->cols.size(); c++) { ColRef r; r.table = q.from[i]; r.name = t->cols[c].name; r.ti = (int)i; r.ci = (int)c; q.sel.push_back(r); }
            }
        } else for (auto &c : q.sel) if (!resolve_col(db, q, c)) return false;
        for (auto &c : q.order) if (!resolve_col(db, q, c)) return false;
    }
    for (auto &c : q.set_cols) if (!resolve_col(db, q, c)) return false;
    for (auto &c : q.ins_cols) if (!resolve_col(db, q, c)) return false;
    return resolve_expr(db, q, q.where.get());
}

Field param_or_const(const Expr *e, const Record *params)
{
    if (e->op == X_INT) return Field::of(e->ival);
    if (e->op == X_STR) return Field::of(e->sval);
    if (e->op == X_PARAM && params && params->in((UINT)e->param)) return params->f[e->param];
    return Field();
}

/* store f into column c of row r (types converted); binary fields become streams */
UINT store_field(Database *db, Table *t, Row &r, size_t c, const Field &f)
{
    int type = t->cols[c].type;
    if (f.null()) { r.v[c] = Field(); return ERROR_SUCCESS; }
    if (is_binary(type)) {
        if (f.k == Field::STREAM) { r.v[c].k = Field::STR; r.v[c].s = u"\x01pending"; r.v[c].blob = f.blob; return ERROR_SUCCESS; }
        return E_DATATYPE_MISMATCH;
    }
    if (is_string(type)) { if (f.k == Field::STREAM) return E_DATATYPE_MISMATCH; r.v[c] = Field::of(f.str()); return ERROR_SUCCESS; }
    int v = f.integer();
    if (v == NULLINT) return E_DATATYPE_MISMATCH;
    r.v[c] = Field::of(v);
    return ERROR_SUCCESS;
}
/* binary fields of a new/updated row: write the streams under the row's key name */
void commit_streams(Database *db, Table *t, Row &r)
{
    for (size_t c = 0; c < t->cols.size(); c++) {
        if (!is_binary(t->cols[c].type) || !r.v[c].blob) continue;
        ustr n = db->binary_stream_name(*t, r);
        db->set_stream(n, r.v[c].blob);
        r.v[c].blob.reset();
        r.v[c].k = Field::STR; r.v[c].s = n;
    }
}
} // namespace

UINT sql_prepare(Database *db, const ustr &sql, std::shared_ptr<Query> &q)
{
    q = std::make_shared<Query>();
    Parser ps;
    ps.q = q.get();
    if (!tokenize(sql, ps.t) || !ps.parse()) return E_BAD_QUERY_SYNTAX;
    if (q->kind == Query::SELECT || q->kind == Query::UPDATE || q->kind == Query::DELETE || q->kind == Query::INSERT) {
        if (!resolve(db, *q)) return E_BAD_QUERY_SYNTAX;
        q->resolved = true;
    }
    if (q->kind == Query::CREATE && db->table(q->from[0])) return E_BAD_QUERY_SYNTAX;
    if ((q->kind == Query::DROP || q->kind == Query::ALTER) && !db->table(q->from[0])) return E_BAD_QUERY_SYNTAX;
    return ERROR_SUCCESS;
}

ustr type_string(int type)
{
    char b[16];
    bool nul = type & T_NULLABLE;
    if (is_binary(type)) snprintf(b, sizeof b, "%c0", nul ? 'V' : 'v');
    else if (is_string(type)) snprintf(b, sizeof b, "%c%d", (type & T_LOCALIZABLE) ? (nul ? 'L' : 'l') : (nul ? 'S' : 's'), type & 0xFF);
    else snprintf(b, sizeof b, "%c%d", nul ? 'I' : 'i', (type & 0xFF) <= 2 ? 2 : 4);
    return ustr(b, b + strlen(b));
}

bool sql_columns(Database *db, Query &q, std::vector<ustr> &names, std::vector<ustr> &types)
{
    if (q.kind != Query::SELECT) return false;
    for (auto &c : q.sel) {
        Table *t = db->table(q.from[c.ti]);
        if (!t) return false;
        names.push_back(t->cols[c.ci].name);
        types.push_back(type_string(t->cols[c.ci].type));
    }
    return true;
}
bool sql_single_table(Query &q, Table **t, Database *db)
{
    if (q.from.size() != 1) return false;
    *t = db->table(q.from[0]);
    return *t != nullptr;
}

UINT sql_execute(Database *db, Query &q, const Record *params, std::vector<Ptr<Record>> *out)
{
    tt::ScopedLock l(db->lock);
    if (q.nparams && (!params || params->count() < (UINT)q.nparams) && q.kind != Query::SELECT) return E_BAD_QUERY_SYNTAX;
    if (q.resolved && !resolve(db, q)) return E_BAD_QUERY_SYNTAX;   /* tables of virtual views are rebuilt */
    switch (q.kind) {
    case Query::SELECT: {
        std::vector<std::vector<std::shared_ptr<Row>>> rows;
        if (!select_rows(db, q, params, rows)) return E_BAD_QUERY_SYNTAX;
        if (!q.order.empty()) {
            std::stable_sort(rows.begin(), rows.end(), [&](const auto &a, const auto &b) {
                for (auto &c : q.order) {
                    bool ok;
                    const Field &x = a[c.ti]->v[c.ci], &y = b[c.ti]->v[c.ci];
                    if (x.null() != y.null()) return x.null();
                    int r = fcmp(x, y, ok);
                    if (r) return r < 0;
                }
                return false;
            });
        }
        if (!out) return ERROR_SUCCESS;
        bool streams = q.from.size() == 1 && q.from[0] == u"_Streams";
        for (auto &tu : rows) {
            Ptr<Record> rec(new Record(q.sel.size()));
            for (size_t i = 0; i < q.sel.size(); i++) {
                const ColRef &c = q.sel[i];
                Table *t = db->table(q.from[c.ti]);
                const Field &f = tu[c.ti]->v[c.ci];
                if ((is_binary(t->cols[c.ci].type) || (streams && c.ci == 1)) && !f.null()) {
                    Field s; s.k = Field::STREAM; s.s = f.s; s.blob = db->stream(f.s);
                    rec->f[i + 1] = s;
                } else rec->f[i + 1] = f;
            }
            if (q.from.size() == 1) { rec->table = db->table(q.from[0]); rec->row_keep = tu[0]; rec->row = tu[0].get(); }
            if (q.distinct) {
                bool dup = false;
                for (auto &o : *out) {
                    bool same = true;
                    for (size_t i = 1; i < rec->f.size() && same; i++) same = o->f[i].null() == rec->f[i].null() && o->f[i].str() == rec->f[i].str();
                    if (same) { dup = true; break; }
                }
                if (dup) continue;
            }
            out->push_back(rec);
        }
        return ERROR_SUCCESS;
    }
    case Query::INSERT: {
        Table *t = db->table(q.from[0]);
        if (!t) return E_BAD_QUERY_SYNTAX;
        if (t->name == u"_Streams") {
            ustr name; std::shared_ptr<Blob> b;
            for (size_t i = 0; i < q.ins_cols.size(); i++) {
                Field f = param_or_const(q.values[i].get(), params);
                if (q.ins_cols[i].ci == 0) name = f.str();
                else if (f.k == Field::STREAM) b = f.blob;
            }
            if (name.empty() || !b) return E_FUNCTION_FAILED;
            if (db->stream_exists(name)) return E_FUNCTION_FAILED;
            db->set_stream(name, b);
            return ERROR_SUCCESS;
        }
        if (t->temporary && (t->name == u"_Tables" || t->name == u"_Columns")) return E_FUNCTION_FAILED;
        auto r = std::make_shared<Row>();
        r->v.resize(t->cols.size());
        for (size_t i = 0; i < q.ins_cols.size(); i++) {
            UINT e = store_field(db, t, *r, q.ins_cols[i].ci, param_or_const(q.values[i].get(), params));
            if (e) return E_FUNCTION_FAILED;
        }
        std::vector<Field> keys;
        for (size_t c = 0; c < t->cols.size(); c++) if (t->cols[c].type & T_KEY) keys.push_back(r->v[c]);
        if (t->find(keys)) return E_FUNCTION_FAILED;
        r->temporary = q.temporary || t->temporary;
        commit_streams(db, t, *r);
        t->rows.push_back(r);
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case Query::UPDATE: {
        /* the table after select_rows: that rebuilds a virtual table (_Tables, _Columns, _Streams) and frees the
         * one an earlier lookup returned (bug: "UPDATE ... FROM `_Tables`" used the freed table) */
        std::vector<std::vector<std::shared_ptr<Row>>> rows;
        if (!select_rows(db, q, params, rows)) return E_BAD_QUERY_SYNTAX;
        Table *t = db->table(q.from[0]);
        if (!t) return E_BAD_QUERY_SYNTAX;
        /* UPDATE parameters come first in the query, the WHERE parameters after them */
        for (auto &tu : rows) {
            for (size_t i = 0; i < q.set_cols.size(); i++)
                if (store_field(db, t, *tu[0], q.set_cols[i].ci, param_or_const(q.values[i].get(), params))) return E_FUNCTION_FAILED;
            commit_streams(db, t, *tu[0]);
        }
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case Query::DELETE: {
        /* the table after select_rows: that rebuilds a virtual table (_Tables, _Columns, _Streams) and frees the
         * one an earlier lookup returned (bug: "DELETE ... FROM `_Tables`" used the freed table) */
        std::vector<std::vector<std::shared_ptr<Row>>> rows;
        if (!select_rows(db, q, params, rows)) return E_BAD_QUERY_SYNTAX;
        Table *t = db->table(q.from[0]);
        if (!t) return E_BAD_QUERY_SYNTAX;
        if (t->name == u"_Streams") { for (auto &tu : rows) db->delete_stream(tu[0]->v[0].str()); return ERROR_SUCCESS; }
        for (auto &tu : rows) {
            for (size_t c = 0; c < t->cols.size(); c++) if (is_binary(t->cols[c].type) && !tu[0]->v[c].null()) db->delete_stream(tu[0]->v[c].s);
            t->rows.erase(std::remove(t->rows.begin(), t->rows.end(), tu[0]), t->rows.end());
        }
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case Query::CREATE: {
        const ustr &n = q.from[0];
        if (db->table(n)) return E_BAD_QUERY_SYNTAX;
        auto t = std::make_unique<Table>();
        t->name = n;
        t->cols = q.create;
        for (auto &k : q.keys) {
            int ci = t->col(k);
            if (ci < 0) return E_BAD_QUERY_SYNTAX;
            t->cols[ci].type |= T_KEY;
        }
        bool all_temp = true;
        for (auto &c : t->cols) if (!(c.type & T_TEMPORARY)) all_temp = false;
        t->temporary = all_temp;
        t->hold = q.hold ? 1 : 0;
        if (!all_temp) { db->table_order.push_back(n); db->columns[n] = t->cols; }
        db->tables[n] = std::move(t);
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case Query::DROP: {
        const ustr &n = q.from[0];
        Table *t = db->table(n);
        if (!t || t->name.empty() || n[0] == u'_') return E_BAD_QUERY_SYNTAX;
        for (auto &r : t->rows) for (size_t c = 0; c < t->cols.size(); c++) if (is_binary(t->cols[c].type) && !r->v[c].null()) db->delete_stream(r->v[c].s);
        db->tables.erase(n);
        db->columns.erase(n);
        db->table_order.erase(std::remove(db->table_order.begin(), db->table_order.end(), n), db->table_order.end());
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case Query::ALTER: {
        Table *t = db->table(q.from[0]);
        if (!t) return E_BAD_QUERY_SYNTAX;
        if (!q.create.empty()) {
            if (t->col(q.create[0].name) >= 0) return E_BAD_QUERY_SYNTAX;
            t->cols.push_back(q.create[0]);
            for (auto &r : t->rows) r->v.emplace_back();
            if (db->columns.count(t->name) && !(q.create[0].type & T_TEMPORARY)) db->columns[t->name] = t->cols;
            db->dirty = true;
        }
        if (q.hold) t->hold++;
        if (q.free_) { if (t->hold > 0) t->hold--; }
        return ERROR_SUCCESS;
    }
    }
    return E_BAD_QUERY_SYNTAX;
}

UINT Database::run(const ustr &sql, const Record *params, std::vector<Ptr<Record>> *out)
{
    std::shared_ptr<Query> q;
    UINT r = sql_prepare(this, sql, q);
    if (r) return r;
    return sql_execute(this, *q, params, out);
}

/* MsiViewModify */
UINT view_modify(View *v, int mode, Record *rec)
{
    Database *db = v->db.get();
    Table *t;
    if (!sql_single_table(*v->q, &t, db)) return E_FUNCTION_FAILED;
    tt::ScopedLock l(db->lock);
    Query &q = *v->q;
    /* the record's fields map to the selected columns */
    auto to_row = [&](Row &r) -> UINT {
        for (size_t i = 0; i < q.sel.size() && i + 1 < rec->f.size(); i++) {
            const Field &f = rec->f[i + 1];
            Field ff = f;
            if (f.k == Field::STREAM && !f.blob) {
                /* a stream field fetched from this database: its data */
                ff.blob = db->stream(f.s);
                if (!ff.blob) ff = Field();
            }
            UINT e = store_field(db, t, r, q.sel[i].ci, ff);
            if (e) return e;
        }
        return ERROR_SUCCESS;
    };
    auto keys_of = [&](Row &r) { std::vector<Field> k; for (size_t c = 0; c < t->cols.size(); c++) if (t->cols[c].type & T_KEY) k.push_back(r.v[c]); return k; };
    auto keys_selected = [&]() { for (size_t c = 0; c < t->cols.size(); c++) if (t->cols[c].type & T_KEY) { bool s = false; for (auto &x : q.sel) if (x.ci == (int)c) s = true; if (!s) return false; } return true; };
    switch (mode) {
    case 0: {   /* MSIMODIFY_REFRESH */
        if (!rec->row) return E_FUNCTION_FAILED;
        for (size_t i = 0; i < q.sel.size() && i + 1 < rec->f.size(); i++) rec->f[i + 1] = rec->row->v[q.sel[i].ci];
        return ERROR_SUCCESS;
    }
    case 1: case 7: case 3: case 4: case 5: {   /* INSERT, INSERT_TEMPORARY, ASSIGN, REPLACE, MERGE */
        if (!keys_selected()) return E_FUNCTION_FAILED;
        auto r = std::make_shared<Row>();
        r->v.resize(t->cols.size());
        if (to_row(*r)) return E_FUNCTION_FAILED;
        auto old = t->find(keys_of(*r));
        if (old) {
            if (mode == 1 || mode == 7) return E_FUNCTION_FAILED;
            if (mode == 5) {   /* MERGE: fails when non-key data differ */
                for (size_t c = 0; c < t->cols.size(); c++) if (!(t->cols[c].type & T_KEY) && old->v[c].str() != r->v[c].str() && !is_binary(t->cols[c].type)) return E_FUNCTION_FAILED;
                return ERROR_SUCCESS;
            }
            if (to_row(*old)) return E_FUNCTION_FAILED;
            commit_streams(db, t, *old);
            rec->row = old.get(); rec->row_keep = old; rec->table = t;
        } else {
            if (mode == 4) return E_FUNCTION_FAILED;   /* REPLACE needs an existing row */
            r->temporary = mode == 7 || t->temporary;
            commit_streams(db, t, *r);
            t->rows.push_back(r);
            rec->row = r.get(); rec->row_keep = r; rec->table = t;
        }
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case 2: {   /* UPDATE: a fetched record, keys unchanged */
        if (!rec->row || rec->table != t) return E_FUNCTION_FAILED;
        Row probe = *rec->row;
        if (to_row(probe)) return E_FUNCTION_FAILED;
        if (keys_of(probe).size() && t->find(keys_of(probe)).get() != rec->row) return E_FUNCTION_FAILED;
        if (to_row(*rec->row)) return E_FUNCTION_FAILED;
        commit_streams(db, t, *rec->row);
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case 6: {   /* DELETE */
        std::shared_ptr<Row> r = rec->row ? rec->row_keep : nullptr;
        if (!r) {
            Row probe; probe.v.resize(t->cols.size());
            if (!keys_selected() || to_row(probe)) return E_FUNCTION_FAILED;
            r = t->find(keys_of(probe));
        }
        if (!r) return E_FUNCTION_FAILED;
        t->rows.erase(std::remove(t->rows.begin(), t->rows.end(), r), t->rows.end());
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case -1: {  /* SEEK */
        Row probe; probe.v.resize(t->cols.size());
        if (!keys_selected() || to_row(probe)) return E_FUNCTION_FAILED;
        auto r = t->find(keys_of(probe));
        if (!r) return E_FUNCTION_FAILED;
        for (size_t i = 0; i < q.sel.size() && i + 1 < rec->f.size(); i++) rec->f[i + 1] = r->v[q.sel[i].ci];
        rec->row = r.get(); rec->row_keep = r; rec->table = t;
        return ERROR_SUCCESS;
    }
    case 8: case 9: case 10: case 11:   /* VALIDATE*: no _Validation checks */
        return ERROR_SUCCESS;
    }
    return ERROR_INVALID_PARAMETER;
}

} // namespace msi
