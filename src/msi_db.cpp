/*
 * Windows Installer databases: OLE compound files ([MS-CFB]) read through a private mapping and
 * written whole on commit; the MSI string pool (_StringPool/_StringData), table streams (column-major,
 * 2/4-byte integers biased by 0x8000 / 0x80000000, 2- or 3-byte string ids), _Tables and _Columns;
 * the summary information property set; and the SQL subset of MsiDatabaseOpenView (SELECT with
 * joins, DISTINCT and ORDER BY; INSERT [TEMPORARY]; UPDATE; DELETE; CREATE/ALTER/DROP TABLE; the
 * virtual _Tables, _Columns and _Streams tables).
 */
#include "msi.h"
#include "util/close_error.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/file_save.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/keep_errno.h"
#include "util/peek_len.h"
#include "util/random.h"
#include "util/stack_room.h"
#include "util/str_conv.h"
#include "util/save_beside.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <new>
#include <tuple>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace msi {

/* ================================================================== strings */

ustr u16(const char *s) { return tt_utf8_to_u16(s); }
std::string u8(const ustr &s) { return tt_u16_to_utf8(s); }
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
ustr ansi_to_u16(const char *s) { return tt_acp_to_u16(s); }
std::string u16_to_ansi(const ustr &s) { return tt_u16_to_acp(s); }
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
    auto fn = TT_BUILTIN_FN("user32", CharUpperW, WCHAR, WCHAR *);
    return fn ? (char16_t)(uintptr_t)fn((WCHAR *)(uintptr_t)c) : c;
}
ustr upper(const ustr &s) { ustr r = s; for (auto &c : r) c = up(c); return r; }
bool ieq(const ustr &a, const ustr &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) if (up(a[i]) != up(b[i])) return false;
    return true;
}
bool probe_wstr(const WCHAR *s, ustr &out, size_t max_chars)
{
    (void)max_chars;
    return tt_peek_guest_wstr(s, out);
}
bool probe_astr(const char *s, std::string &out, size_t max_chars)
{
    (void)max_chars;
    return tt_peek_guest_astr(s, out);
}
UINT copy_out_w(const ustr &s, WCHAR *buf, DWORD *len)
{
    if (!len) { if (buf) return ERROR_INVALID_PARAMETER; return ERROR_SUCCESS; }
    if (!tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD n = (DWORD)s.size();
    UINT r = ERROR_SUCCESS;
    if (buf) {
        DWORD cap = *len;
        if (cap > n) {
            size_t bytes = 0;
            if (__builtin_mul_overflow((size_t)n + 1, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
                return ERROR_INVALID_PARAMETER;
            memcpy(buf, s.c_str(), bytes);
        } else {
            if (cap) {
                size_t bytes = 0;
                if (__builtin_mul_overflow((size_t)cap, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
                    return ERROR_INVALID_PARAMETER;
                memcpy(buf, s.c_str(), (size_t)(cap - 1) * sizeof(WCHAR));
                buf[cap - 1] = 0;
            }
            r = ERROR_MORE_DATA;
        }
    }
    *len = n;
    return r;
}
UINT copy_out_a(const ustr &s, char *buf, DWORD *len)
{
    std::string a = u16_to_ansi(s);
    if (!len) { if (buf) return ERROR_INVALID_PARAMETER; return ERROR_SUCCESS; }
    if (!tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD n = (DWORD)a.size();
    UINT r = ERROR_SUCCESS;
    if (buf) {
        DWORD cap = *len;
        if (cap > n) {
            if (!tt_mem_writable(buf, (size_t)n + 1)) return ERROR_INVALID_PARAMETER;
            memcpy(buf, a.c_str(), (size_t)n + 1);
        } else {
            if (cap) {
                if (!tt_mem_writable(buf, (size_t)cap)) return ERROR_INVALID_PARAMETER;
                memcpy(buf, a.c_str(), (size_t)(cap - 1));
                buf[cap - 1] = 0;
            }
            r = ERROR_MORE_DATA;
        }
    }
    *len = n;
    return r;
}
UINT copy_out_a_rpc(const ustr &s, char *buf, DWORD *len, bool dbl)
{
    UINT r = copy_out_a(s, buf, len);
    if (dbl && len) {
        if ((r == ERROR_SUCCESS && !buf) || r == ERROR_MORE_DATA)
            *len = s.size() > 0x7FFFFFFFu ? 0xFFFFFFFFu : (DWORD)(s.size() * 2);
        else if (r == ERROR_SUCCESS && buf && *len > 0) {
            /* Win11 RPC ANSI conversion truncates at the first embedded NUL and zero-fills the rest */
            char *nul = (char *)memchr(buf, 0, *len);
            if (nul) {
                size_t pos = (size_t)(nul - buf);
                if (pos < *len) memset(buf + pos, 0, *len - pos + 1);
            }
        }
    }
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
    if (k != STR || s.empty()) return NULLINT;
    size_t pos = 0;
    bool neg = false;
    if (s[0] == u'-') { neg = true; pos = 1; }
    if (pos >= s.size()) return NULLINT;
    uint32_t acc = 0;
    for (; pos < s.size(); pos++) {
        if (s[pos] < u'0' || s[pos] > u'9') return NULLINT;
        acc = acc * 10u + (uint32_t)(s[pos] - u'0');
    }
    return neg ? (int)(0u - acc) : (int)acc;
}

/* ================================================================== compound files */

enum : uint32_t { FREESECT = 0xFFFFFFFF, ENDOFCHAIN = 0xFFFFFFFE, FATSECT = 0xFFFFFFFD, DIFSECT = 0xFFFFFFFC, NOSTREAM = 0xFFFFFFFF };
static inline uint16_t rd16(const uint8_t *p) { return tt_rd16_le(p); }
static inline uint32_t rd32(const uint8_t *p) { return tt_rd32_le(p); }
static inline void wr16(uint8_t *p, uint16_t v) { tt_wr16_le(p, v); }
static inline void wr32(uint8_t *p, uint32_t v) { tt_wr32_le(p, v); }

bool blob_fd_info(const Blob *b, int *fd_out, uint64_t *size_out);   /* msi_api.cpp */

struct MsiFdBacking final : cfb::Backing {
    int fd;
    uint64_t sz;
    MsiFdBacking(int f, uint64_t s) : fd(f), sz(s) {}
    HRESULT read(uint64_t off, void *buf, size_t len, size_t *got) override {
        if (off >= sz) { *got = 0; return S_OK; }
        uint64_t rem = sz - off;
        size_t want = len < rem ? len : (size_t)rem;
        ssize_t r = tt_pread_some(fd, buf, want, off);
        if (r < 0) { *got = 0; return cfb::STG_E_READFAULT; }
        *got = (size_t)r;
        return S_OK;
    }
    HRESULT write(uint64_t, const void *, size_t) override { return cfb::STG_E_ACCESSDENIED; }
    HRESULT size(uint64_t *len) override { *len = sz; return S_OK; }
    HRESULT set_size(uint64_t) override { return cfb::STG_E_ACCESSDENIED; }
};

Storage::~Storage()
{
    if (bk && bk != mem.get()) delete bk;
    bk = nullptr;
    if (map) munmap((void *)map, map_size);
    if (fd >= 0) close(fd);
}

bool Storage::open(const char *path)
{
    if (bk && bk != mem.get()) delete bk;
    bk = nullptr;
    mem.reset();
    if (map) { munmap((void *)map, map_size); map = nullptr; map_size = 0; }
    if (fd >= 0) { close(fd); fd = -1; }
    struct stat st{};
    fd = tt_open_regular_ro(path, &st);
    if (fd < 0) return false;
    if (st.st_size < 512) { close(fd); fd = -1; return false; }
    uint8_t hdr[32];
    static const uint8_t cfb_magic[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    if (!tt_pread_all(fd, hdr, sizeof hdr, 0) || memcmp(hdr, cfb_magic, sizeof cfb_magic) != 0) { close(fd); fd = -1; return false; }
    /* [MS-CFB] 2.2 specification limit: version 3 (512-byte sector) compound files are capped at 2 GiB. */
    if (rd16(hdr + 0x1A) == 3u && (uint64_t)st.st_size > (2ULL << 30)) { close(fd); fd = -1; return false; }
    /* Stream via tt_pread_some (zero SIGBUS, zero full-file RAM copy, supports multi-GiB MSIs) */
    auto *fb = new (std::nothrow) MsiFdBacking(fd, (uint64_t)st.st_size);
    if (!fb || cfb::File::open(fb, false) < 0) {
        delete fb; bk = nullptr;
        close(fd); fd = -1;
        return false;
    }
    return true;
}
bool Storage::open_mem(const uint8_t *data, size_t size)
{
    if (bk && bk != mem.get()) delete bk;
    bk = nullptr;
    mem.reset();
    if (map) { munmap((void *)map, map_size); map = nullptr; map_size = 0; }
    if (fd >= 0) { close(fd); fd = -1; }
    if (!data || size < 512) return false;
    mem.reset(new (std::nothrow) cfb::MemBacking(data, size));
    if (!mem) return false;
    return cfb::File::open(mem.get(), false) >= 0;
}

static bool storage_open_blob(Storage &s, const Blob *b)
{
    if (!b) return false;
    int bfd = -1;
    uint64_t bsz = 0;
    if (b->data.empty() && blob_fd_info(b, &bfd, &bsz)) {
        if (s.bk && s.bk != s.mem.get()) delete s.bk;
        s.bk = nullptr;
        s.mem.reset();
        if (s.map) { munmap((void *)s.map, s.map_size); s.map = nullptr; s.map_size = 0; }
        if (s.fd >= 0) { close(s.fd); s.fd = -1; }
        if (bsz < 512) return false;
        uint8_t hdr[32];
        static const uint8_t cfb_magic[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        if (!tt_pread_all(bfd, hdr, sizeof hdr, 0) || memcmp(hdr, cfb_magic, sizeof cfb_magic) != 0) return false;
        if (rd16(hdr + 0x1A) == 3u && bsz > (2ULL << 30)) return false;
        auto *fb = new (std::nothrow) MsiFdBacking(bfd, bsz);
        if (!fb || s.cfb::File::open(fb, false) < 0) { delete fb; s.bk = nullptr; return false; }
        return true;
    }
    return s.open_mem(b->data.data(), b->data.size());
}

bool Storage::detach()
{
    if (fd < 0) return true;
    if (bk && bk != mem.get()) {
        /* In-place overwrite fallback: snapshot old bytes privately so unloaded streams stay intact */
        struct stat st{};
        if (fstat(fd, &st) != 0 || st.st_size < 512 || (uint64_t)st.st_size > (uint64_t)SIZE_MAX / 2)
            return false;
        size_t sz = (size_t)st.st_size;
        void *m = mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) return false;
        if (!tt_pread_all(fd, m, sz, 0)) { munmap(m, sz); return false; }
        std::unique_ptr<cfb::MemBacking> mb(new (std::nothrow) cfb::MemBacking(m, sz));
        if (!mb) { munmap(m, sz); return false; }
        delete bk;
        mem = std::move(mb);
        bk = mem.get();
        map = (const uint8_t *)m;
        map_size = sz;
    }
    close(fd);
    fd = -1;
    return true;
}

static bool copy_cfb_children(cfb::File &dst, uint32_t dst_parent, const Storage &src, uint32_t src_parent,
                              std::unordered_set<uint32_t> &seen)
{
    if (tt_stack_ends(16384) || !seen.insert(src_parent).second) return false;
    for (uint32_t ci : src.children(src_parent)) {
        const auto &de = src.dir[ci];
        if (de.type == cfb::T_STREAM) {
            std::vector<uint8_t> data;
            if (!src.read_stream(ci, data)) return false;
            uint32_t di = 0;
            if (dst.create(dst_parent, de.name, cfb::T_STREAM, &di) < 0) return false;
            if (!data.empty() && dst.write(di, 0, data.data(), data.size()) < 0) return false;
        } else if (de.type == cfb::T_STORAGE) {
            uint32_t di = 0;
            if (dst.create(dst_parent, de.name, cfb::T_STORAGE, &di) < 0) return false;
            cfb::InfoSet is;
            is.clsid = de.clsid;
            if (dst.set_info(di, is) < 0) return false;
            if (!copy_cfb_children(dst, di, src, ci, seen)) return false;
        }
    }
    return true;
}

struct FdStreamSpec { ustr name; int fd; uint64_t size; };

static bool storage_image_ex(cfb::VecBacking &img, const std::vector<std::pair<ustr, const std::vector<uint8_t> *>> &streams,
                             const uint8_t clsid[16], const std::vector<SubStorageSpec> *substorages,
                             const std::vector<FdStreamSpec> *fd_streams)
{
    cfb::File f;
    if (f.create(&img, 3) < 0) return false;
    for (auto &s : streams) {
        uint32_t i;
        if (f.create(0, s.first, cfb::T_STREAM, &i) < 0) return false;
        if (!s.second->empty() && f.write(i, 0, s.second->data(), s.second->size()) < 0) return false;
    }
    if (fd_streams) {
        uint8_t sbuf[2048];
        uint8_t *hbuf = (uint8_t *)malloc(65536u);
        uint8_t *chunk = hbuf ? hbuf : sbuf;
        size_t csz = hbuf ? 65536u : sizeof(sbuf);
        bool ok = true;
        for (const auto &fs : *fd_streams) {
            uint32_t i;
            if (f.create(0, fs.name, cfb::T_STREAM, &i) < 0) { ok = false; break; }
            uint64_t off = 0;
            while (off < fs.size) {
                size_t want = (size_t)std::min<uint64_t>(csz, fs.size - off);
                if (!tt_pread_all(fs.fd, chunk, want, off)) { ok = false; break; }
                if (f.write(i, off, chunk, want) < 0) { ok = false; break; }
                off += want;
            }
            if (!ok) break;
        }
        free(hbuf);
        if (!ok) return false;
    }
    if (substorages) {
        for (const auto &sub : *substorages) {
            uint32_t di = 0;
            if (f.create(0, sub.name, cfb::T_STORAGE, &di) < 0) return false;
            cfb::InfoSet is;
            if (sub.root_idx < sub.src->dir.size()) is.clsid = sub.src->dir[sub.root_idx].clsid;
            if (is.clsid && f.set_info(di, is) < 0) return false;
            std::unordered_set<uint32_t> seen;
            if (!copy_cfb_children(f, di, *sub.src, sub.root_idx, seen)) return false;
        }
    }
    cfb::InfoSet is;
    is.clsid = clsid;
    if (clsid && f.set_info(0, is) < 0) return false;
    return f.flush() >= 0;
}

bool storage_image(cfb::VecBacking &img, const std::vector<std::pair<ustr, const std::vector<uint8_t> *>> &streams, const uint8_t clsid[16],
                   const std::vector<SubStorageSpec> *substorages)
{
    return storage_image_ex(img, streams, clsid, substorages, nullptr);
}
bool storage_write(const ustr &win_path, const std::vector<std::pair<ustr, const std::vector<uint8_t> *>> &streams, const uint8_t clsid[16])
{
    cfb::VecBacking img;
    return storage_image(img, streams, clsid) && !tt_save_replace(unix_path(win_path).c_str(), img.v.data(), img.v.size());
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
        size_t fk = 0, fo = 0;
        if (!tt::checked_mul((size_t)k, (size_t)20, &fk) || !tt::checked_add((size_t)28, fk, &fo) ||
            fo > d.size() || d.size() - fo < 20) return false;
        if (memcmp(d.data() + fo, FMTID_SummaryInformation, 16)) continue;
        uint32_t so = rd32(d.data() + fo + 16);
        if ((size_t)so > d.size() || d.size() - (size_t)so < 8) return false;
        uint32_t count = rd32(d.data() + so + 4);
        for (uint32_t i = 0; i < count; i++) {
            size_t ii = 0, po = 0;
            if (!tt::checked_mul((size_t)i, (size_t)8, &ii) || !tt::checked_add((size_t)so + 8, ii, &po) ||
                po > d.size() || d.size() - po < 8) return false;
            uint32_t pid = rd32(d.data() + po), off = rd32(d.data() + po + 4);
            size_t vo = 0;
            if (!tt::checked_add((size_t)so, (size_t)off, &vo) || vo > d.size() || d.size() - vo < 8) continue;
            Prop p;
            p.type = rd32(d.data() + vo) & 0xFFFF;
            const uint8_t *v = d.data() + vo + 4;
            switch (p.type) {
            case 2: p.i = (int16_t)rd16(v); break;
            case 3: case 19: p.i = (int32_t)rd32(v); break;
            case 64: if (d.size() - vo < 12) continue; p.ft = rd32(v) | (uint64_t)rd32(v + 4) << 32; break;   /* 8 bytes of FILETIME */
            case 30: {
                uint32_t len = rd32(v);
                if ((size_t)len > d.size() - vo - 8) continue;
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
        case 3: case 19: wr32(b, (uint32_t)kv.second.i); vals.insert(vals.end(), b, b + 4); break;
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
    if (it->second.type == 2 || it->second.type == 3 || it->second.type == 19) return itos(it->second.i);
    return ustr();
}
int SummaryInfo::integer(UINT pid, int def) const
{
    auto it = props.find(pid);
    if (it == props.end() || (it->second.type != 2 && it->second.type != 3 && it->second.type != 19)) return def;
    return it->second.i;
}

/* ================================================================== databases */

static const ustr SUMINFO_NAME = u"\005SummaryInformation";

static void encode_key_field(ustr &out, const Field &f)
{
    if (f.null()) { out.push_back(u'N'); return; }
    out.push_back(u'V');
    ustr s = f.str();
    uint32_t len = (uint32_t)s.size();
    out.push_back((char16_t)(len >> 16));
    out.push_back((char16_t)(len & 0xFFFF));
    out.append(s);
}
static ustr encode_row_key(const Row &r, const std::vector<size_t> &pk_cols)
{
    ustr k;
    for (size_t c : pk_cols) encode_key_field(k, r.v[c]);
    return k;
}
const std::vector<size_t> &Table::ensure_pk_cols() const
{
    if (!pk_cols_built) {
        pk_cols.clear();
        for (size_t c = 0; c < cols.size(); c++) if (cols[c].type & T_KEY) pk_cols.push_back(c);
        pk_cols_built = true;
    }
    return pk_cols;
}
void Table::ensure_index() const
{
    if (pk_built) return;
    ensure_pk_cols();
    pk_index.clear();
    if (!pk_cols.empty()) {
        pk_index.reserve(rows.size() * 2 + 8);
        for (auto &r : rows) pk_index.emplace(encode_row_key(*r, pk_cols), r);
    }
    pk_built = true;
}
namespace {
struct TableAux {
    static constexpr size_t MAX_DISPLACED = 64;
    std::unordered_map<const Row *, size_t> row_pos;
    std::vector<size_t> displaced;   /* indices in t->rows that may be out of PK order */
    bool full_dirty = false;
    bool pos_valid = false;
    size_t last_size = 0;
    const Row *last_first = nullptr;
    const Row *last_back = nullptr;
    size_t last_cols = 0;
    size_t last_pks = 0;
};
struct DbAux {
    std::unordered_map<const Table *, TableAux> tables;
};
pthread_mutex_t g_db_aux_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const Database *, std::unique_ptr<DbAux>> g_db_aux;

DbAux *db_aux_get(const Database *db, bool create)
{
    if (!db) return nullptr;
    tt::SysvScopedLock lk(g_db_aux_mu);
    auto it = g_db_aux.find(db);
    if (it != g_db_aux.end()) return it->second.get();
    if (!create) return nullptr;
    std::unique_ptr<DbAux> a(new (std::nothrow) DbAux());
    if (!a) return nullptr;
    DbAux *p = a.get();
    if (!tt::try_hash_insert_probe(g_db_aux)) return nullptr;
    g_db_aux.emplace(db, std::move(a));
    return p;
}
void db_aux_drop(const Database *db)
{
    if (!db) return;
    tt::SysvScopedLock lk(g_db_aux_mu);
    g_db_aux.erase(db);
}
void db_aux_drop_table(const Database *db, const Table *t)
{
    if (DbAux *da = db_aux_get(db, false)) da->tables.erase(t);
}
void aux_reset(TableAux &a)
{
    a.row_pos.clear();
    a.displaced.clear();
    a.full_dirty = false;
    a.pos_valid = false;
    a.last_size = 0;
    a.last_first = nullptr;
    a.last_back = nullptr;
    a.last_cols = 0;
    a.last_pks = 0;
}
void aux_stamp(const Table &t, TableAux &a)
{
    a.last_size = t.rows.size();
    a.last_first = t.rows.empty() ? nullptr : t.rows.front().get();
    a.last_back = t.rows.empty() ? nullptr : t.rows.back().get();
    a.last_cols = t.cols.size();
    a.last_pks = t.pk_cols.size();
}
bool aux_fresh(const Table &t, const TableAux &a)
{
    return a.last_size == t.rows.size() &&
           a.last_first == (t.rows.empty() ? nullptr : t.rows.front().get()) &&
           a.last_back == (t.rows.empty() ? nullptr : t.rows.back().get()) &&
           a.last_cols == t.cols.size() &&
           a.last_pks == t.pk_cols.size();
}
void aux_mark_displaced(TableAux &a, size_t idx)
{
    if (a.full_dirty) return;
    for (size_t x : a.displaced) if (x == idx) return;
    if (a.displaced.size() >= TableAux::MAX_DISPLACED || !tt::try_vec_grow(a.displaced, a.displaced.size() + 1)) {
        a.full_dirty = true;
        a.displaced.clear();
        return;
    }
    a.displaced.push_back(idx);
}
void aux_on_swap_remove(TableAux &a, size_t idx, size_t last)
{
    if (a.full_dirty) return;
    bool moved_tracked = false;
    for (size_t i = 0; i < a.displaced.size();) {
        if (a.displaced[i] == idx) {
            a.displaced[i] = a.displaced.back();
            a.displaced.pop_back();
            continue;
        }
        if (idx < last && a.displaced[i] == last) {
            a.displaced[i] = idx;
            moved_tracked = true;
        }
        i++;
    }
    if (idx < last && !moved_tracked) aux_mark_displaced(a, idx);
}
bool aux_ensure_pos(const Table &t, TableAux &a)
{
    if (a.pos_valid && aux_fresh(t, a)) return true;
    const size_t n = t.rows.size();
    size_t want = 0, buckets = 0, bkt_bytes = 0, node_bytes = 0, est = 0;
    if (!tt::checked_mul(n, (size_t)2u, &want) || !tt::checked_add(want, (size_t)8u, &want))
        return false;
    size_t base_bkt = want < 16u ? 16u : want;
    if (!tt::checked_mul(base_bkt, (size_t)3u, &buckets) ||
        !tt::checked_mul(buckets, sizeof(void *), &bkt_bytes) ||
        !tt::checked_mul(n, sizeof(decltype(a.row_pos)::value_type) + 32u, &node_bytes) ||
        !tt::checked_add(bkt_bytes, node_bytes, &est) ||
        !tt::checked_add(est, (size_t)64u, &est) ||
        !tt::try_alloc_probe(est))
        return false;
    a.row_pos.clear();
    a.row_pos.reserve(want);
    for (size_t i = 0; i < n; i++) a.row_pos[t.rows[i].get()] = i;
    a.pos_valid = true;
    aux_stamp(t, a);
    return true;
}
} /* namespace */

static bool table_pk_less(const Table &t, const std::vector<size_t> &keys, const std::shared_ptr<Row> &a, const std::shared_ptr<Row> &b, Database *db = nullptr)
{
    for (size_t c : keys) {
        const Field &x = a->v[c], &y = b->v[c];
        if (x.null() != y.null()) return x.null();
        if (x.null()) continue;
        if (!is_string(t.cols[c].type)) {
            int xi = x.integer(), yi = y.integer();
            if (xi != yi) return xi < yi;
        } else if (x.s != y.s) {
            if (db) {
                uint32_t ix = db->intern(x.s), iy = db->intern(y.s);
                if (ix != iy) return ix < iy;
            }
            return x.s < y.s;
        }
    }
    return false;
}
static void intern_row_pk_strings(Database *db, const Table &t, const std::vector<size_t> &keys, const Row &r)
{
    if (!db) return;
    for (size_t c : keys)
        if (is_string(t.cols[c].type) && !is_binary(t.cols[c].type) && !r.v[c].null())
            db->intern(r.v[c].s);
}
static void table_sort_pk(Table &t, Database *db = nullptr)
{
    t.rows_dirty = 0;
    const auto &keys = t.ensure_pk_cols();
    if (keys.empty() || t.rows.size() < 2) return;
    const size_t n = t.rows.size(), nk = keys.size();
    struct KeyCell { uint8_t is_null; int32_t iv; uint32_t sid; };
    size_t cells = 0;
    std::vector<KeyCell> kc;
    std::vector<size_t> ord;
    std::vector<std::shared_ptr<Row>> out;
    if (db && tt::checked_mul(n, nk, &cells) && tt::try_vec_grow(kc, cells) &&
        tt::try_vec_grow(ord, n) && tt::try_vec_grow(out, n)) {
        kc.resize(cells);
        ord.resize(n);
        for (size_t i = 0; i < n; i++) {
            ord[i] = i;
            const Row &r = *t.rows[i];
            for (size_t k = 0; k < nk; k++) {
                size_t c = keys[k];
                const Field &f = r.v[c];
                KeyCell &cell = kc[i * nk + k];
                if (f.null()) { cell = { 1, 0, 0 }; continue; }
                if (!is_string(t.cols[c].type)) cell = { 0, f.integer(), 0 };
                else cell = { 0, 0, db->intern(f.s) };
            }
        }
        std::stable_sort(ord.begin(), ord.end(), [&](size_t a, size_t b) {
            const KeyCell *xa = &kc[a * nk], *xb = &kc[b * nk];
            for (size_t k = 0; k < nk; k++) {
                if (xa[k].is_null != xb[k].is_null) return xa[k].is_null != 0;
                if (xa[k].is_null) continue;
                size_t c = keys[k];
                if (!is_string(t.cols[c].type)) {
                    if (xa[k].iv != xb[k].iv) return xa[k].iv < xb[k].iv;
                } else {
                    if (xa[k].sid != xb[k].sid) return xa[k].sid < xb[k].sid;
                    const ustr &sa = t.rows[a]->v[c].s, &sb = t.rows[b]->v[c].s;
                    if (sa != sb) return sa < sb;
                }
            }
            return false;
        });
        out.resize(n);
        for (size_t i = 0; i < n; i++) out[i] = std::move(t.rows[ord[i]]);
        t.rows.swap(out);
        return;
    }
    if (db) {
        for (const auto &r : t.rows) intern_row_pk_strings(db, t, keys, *r);
    }
    std::stable_sort(t.rows.begin(), t.rows.end(), [&](const auto &a, const auto &b) { return table_pk_less(t, keys, a, b, db); });
}
static size_t find_row_index(Database *db, Table &t, TableAux *aux, const std::shared_ptr<Row> &r)
{
    if (aux && aux->pos_valid && aux_fresh(t, *aux)) {
        auto it = aux->row_pos.find(r.get());
        if (it != aux->row_pos.end() && it->second < t.rows.size() && t.rows[it->second].get() == r.get())
            return it->second;
    }
    const auto &keys = t.ensure_pk_cols();
    if (!t.rows_dirty && !keys.empty()) {
        auto cmp = [&](const std::shared_ptr<Row> &a, const std::shared_ptr<Row> &b) { return table_pk_less(t, keys, a, b, db); };
        auto it = std::lower_bound(t.rows.begin(), t.rows.end(), r, cmp);
        for (; it != t.rows.end() && !cmp(r, *it); ++it)
            if (it->get() == r.get()) return (size_t)(it - t.rows.begin());
    }
    if (aux && t.rows.size() > 64 && aux_ensure_pos(t, *aux)) {
        auto it = aux->row_pos.find(r.get());
        if (it != aux->row_pos.end() && it->second < t.rows.size() && t.rows[it->second].get() == r.get())
            return it->second;
    }
    for (size_t i = 0; i < t.rows.size(); i++) if (t.rows[i].get() == r.get()) return i;
    return SIZE_MAX;
}
void Table::ensure_sorted(Database *db)
{
    if (!rows_dirty) return;
    uint8_t kind = rows_dirty;
    rows_dirty = 0;
    if (kind == 2 && db) {
        const auto &keys = ensure_pk_cols();
        DbAux *da = db_aux_get(db, false);
        TableAux *aux = nullptr;
        if (da) {
            auto it = da->tables.find(this);
            if (it != da->tables.end()) aux = &it->second;
        }
        if (!keys.empty() && rows.size() >= 2 && aux && !aux->full_dirty && aux_fresh(*this, *aux) && !aux->displaced.empty()) {
            std::sort(aux->displaced.begin(), aux->displaced.end());
            aux->displaced.erase(std::unique(aux->displaced.begin(), aux->displaced.end()), aux->displaced.end());
            while (!aux->displaced.empty() && aux->displaced.back() >= rows.size()) aux->displaced.pop_back();
            const size_t m = aux->displaced.size();
            if (m > 0) {
                for (size_t idx : aux->displaced) intern_row_pk_strings(db, *this, keys, *rows[idx]);
                auto cmp = [&](const std::shared_ptr<Row> &a, const std::shared_ptr<Row> &b) { return table_pk_less(*this, keys, a, b, db); };
                if (m == 1) {
                    size_t idx = aux->displaced[0];
                    if (idx > 0 && cmp(rows[idx], rows[idx - 1])) {
                        auto it = std::upper_bound(rows.begin(), rows.begin() + (ptrdiff_t)idx, rows[idx], cmp);
                        auto tmp = std::move(rows[idx]);
                        std::move_backward(it, rows.begin() + (ptrdiff_t)idx, rows.begin() + (ptrdiff_t)idx + 1);
                        *it = std::move(tmp);
                    } else if (idx + 1 < rows.size() && cmp(rows[idx + 1], rows[idx])) {
                        auto it = std::lower_bound(rows.begin() + (ptrdiff_t)idx + 1, rows.end(), rows[idx], cmp);
                        auto tmp = std::move(rows[idx]);
                        std::move(rows.begin() + (ptrdiff_t)idx + 1, it, rows.begin() + (ptrdiff_t)idx);
                        *(it - 1) = std::move(tmp);
                    }
                    aux_reset(*aux);
                    aux_stamp(*this, *aux);
                    return;
                }
                std::vector<std::shared_ptr<Row>> ext;
                if (tt::try_vec_grow(ext, m)) {
                    const size_t n = rows.size();
                    size_t w = 0, di = 0;
                    for (size_t i = 0; i < n; i++) {
                        if (di < m && i == aux->displaced[di]) { ext.push_back(std::move(rows[i])); di++; }
                        else { if (w != i) rows[w] = std::move(rows[i]); w++; }
                    }
                    std::stable_sort(ext.begin(), ext.end(), cmp);
                    size_t a = n - m, dst = n;
                    for (size_t b = m; b-- > 0;) {
                        auto it = std::upper_bound(rows.begin(), rows.begin() + (ptrdiff_t)a, ext[b], cmp);
                        size_t pos = (size_t)(it - rows.begin());
                        size_t tail = a - pos;
                        if (tail) std::move_backward(rows.begin() + (ptrdiff_t)pos, rows.begin() + (ptrdiff_t)a, rows.begin() + (ptrdiff_t)dst);
                        dst -= tail;
                        rows[--dst] = std::move(ext[b]);
                        a = pos;
                    }
                    aux_reset(*aux);
                    aux_stamp(*this, *aux);
                    return;
                }
            } else {
                aux_reset(*aux);
                aux_stamp(*this, *aux);
                return;
            }
        }
        table_sort_pk(*this, db);
        if (aux) { aux_reset(*aux); aux_stamp(*this, *aux); }
    } else if (kind == 2) {
        table_sort_pk(*this, nullptr);
    } else {
        finish_bulk_rows();
        if (db) db_aux_drop_table(db, this);
    }
}
static TableAux *aux_of_locked(DbAux *da, const Table *t)
{
    if (!da) return nullptr;
    auto it = da->tables.find(t);
    if (it != da->tables.end()) return &it->second;
    if (!tt::try_hash_insert_probe(da->tables)) return nullptr;
    return &da->tables.emplace(t, TableAux{}).first->second;
}
static bool table_insert_row(Database *db, Table &t, const std::shared_ptr<Row> &r)
{
    if (!tt::try_vec_grow(t.rows, t.rows.size() + 1)) return false;
    for (size_t c = 0; c < t.cols.size() && c < r->v.size(); c++)
        if (is_string(t.cols[c].type) && !is_binary(t.cols[c].type) && !r->v[c].null())
            db->intern(r->v[c].s);
    const auto &keys = t.ensure_pk_cols();
    DbAux *da = db_aux_get(db, true);
    TableAux *aux = aux_of_locked(da, &t);
    if (aux) {
        if (!t.rows_dirty) {
            if (!aux_fresh(t, *aux)) { aux_reset(*aux); aux_stamp(t, *aux); }
        } else if (!aux_fresh(t, *aux)) {
            aux_reset(*aux);
            aux->full_dirty = true;
        }
    }
    bool in_order = keys.empty() || t.rows.empty() || (!t.rows_dirty && !table_pk_less(t, keys, r, t.rows.back(), db));
    size_t idx = t.rows.size();
    t.rows.push_back(r);
    if (aux) {
        if (aux->pos_valid) {
            auto pit = aux->row_pos.find(r.get());
            if (pit != aux->row_pos.end()) pit->second = idx;
            else if (tt::try_hash_insert_probe(aux->row_pos)) aux->row_pos.emplace(r.get(), idx);
            else { aux->pos_valid = false; aux->row_pos.clear(); }
        }
        if (!in_order) aux_mark_displaced(*aux, idx);
        aux_stamp(t, *aux);
    }
    if (!in_order) t.mark_dirty(2);
    if (t.pk_built && !keys.empty()) {
        ustr rk = encode_row_key(*r, keys);
        if (t.pk_index.find(rk) == t.pk_index.end()) {
            if (tt::try_hash_insert_probe(t.pk_index)) t.pk_index.emplace(std::move(rk), r);
            else t.invalidate_index();
        }
    }
    return true;
}
static void table_remove_row(Database *db, Table &t, const std::shared_ptr<Row> &r)
{
    t.unindex_row(*r);
    const auto &keys = t.ensure_pk_cols();
    if (keys.empty()) {
        t.rows.erase(std::remove(t.rows.begin(), t.rows.end(), r), t.rows.end());
        db_aux_drop_table(db, &t);
        return;
    }
    DbAux *da = db_aux_get(db, true);
    TableAux *aux = aux_of_locked(da, &t);
    if (aux) {
        if (!t.rows_dirty) {
            if (!aux_fresh(t, *aux)) { aux_reset(*aux); aux_stamp(t, *aux); }
        } else if (!aux_fresh(t, *aux)) {
            aux_reset(*aux);
            aux->full_dirty = true;
        }
    }
    size_t idx = find_row_index(db, t, aux, r);
    if (idx == SIZE_MAX) return;
    size_t last = t.rows.size() - 1;
    if (idx < last) {
        t.rows[idx] = std::move(t.rows[last]);
        if (aux && aux->pos_valid) {
            auto pit = aux->row_pos.find(t.rows[idx].get());
            if (pit != aux->row_pos.end()) pit->second = idx;
            else if (tt::try_hash_insert_probe(aux->row_pos)) aux->row_pos.emplace(t.rows[idx].get(), idx);
            else { aux->pos_valid = false; aux->row_pos.clear(); }
        }
        if (aux) aux_on_swap_remove(*aux, idx, last);
        t.mark_dirty(2);
    } else if (aux) {
        aux_on_swap_remove(*aux, last, last);
    }
    t.rows.pop_back();
    if (aux) {
        if (aux->pos_valid) aux->row_pos.erase(r.get());
        aux_stamp(t, *aux);
    }
}
void Table::add_row(const std::shared_ptr<Row> &r)
{
    const auto &keys = ensure_pk_cols();
    if (keys.empty()) {
        rows.push_back(r);
    } else {
        /* MSI keeps integer-keyed tables ordered by biased PK (NULL first, then ascending integer);
         * string-keyed tables keep string-pool insertion order except NULL key sorts first. */
        bool int_pk = !is_string(cols[keys[0]].type);
        if (int_pk) {
            if (rows.empty() || (!rows_dirty && !table_pk_less(*this, keys, r, rows.back()))) {
                rows.push_back(r);
            } else {
                rows.push_back(r);
                mark_dirty(1);
            }
        } else if (r->v[keys[0]].null()) {
            if (rows.empty() || (!rows_dirty && rows.back()->v[keys[0]].null())) {
                rows.push_back(r);
            } else {
                rows.push_back(r);
                mark_dirty(1);
            }
        } else {
            rows.push_back(r);
        }
    }
    if (pk_built && !keys.empty()) pk_index.emplace(encode_row_key(*r, keys), r);
}
void Table::add_row_bulk(const std::shared_ptr<Row> &r)
{
    rows.push_back(r);
    const auto &keys = ensure_pk_cols();
    if (pk_built && !keys.empty()) pk_index.emplace(encode_row_key(*r, keys), r);
}
void Table::finish_bulk_rows()
{
    rows_dirty = 0;
    const auto &keys = ensure_pk_cols();
    if (keys.empty() || rows.size() < 2) return;
    if (!is_string(cols[keys[0]].type)) {
        std::stable_sort(rows.begin(), rows.end(), [&](const auto &a, const auto &b) { return table_pk_less(*this, keys, a, b); });
    } else {
        std::stable_partition(rows.begin(), rows.end(), [&](const auto &r) { return r->v[keys[0]].null(); });
    }
}
void Table::unindex_row(const Row &r)
{
    if (pk_built && !pk_cols.empty()) {
        auto it = pk_index.find(encode_row_key(r, pk_cols));
        if (it != pk_index.end() && it->second.get() == &r) pk_index.erase(it);
    }
}
void Table::remove_row(const std::shared_ptr<Row> &r)
{
    unindex_row(*r);
    const auto &keys = ensure_pk_cols();
    bool all_int_pk = !keys.empty();
    for (size_t c : keys) if (is_string(cols[c].type)) { all_int_pk = false; break; }
    if (all_int_pk) {
        size_t idx = SIZE_MAX;
        if (!rows_dirty) {
            auto cmp = [&](const std::shared_ptr<Row> &a, const std::shared_ptr<Row> &b) { return table_pk_less(*this, keys, a, b); };
            auto it = std::lower_bound(rows.begin(), rows.end(), r, cmp);
            for (; it != rows.end() && !cmp(r, *it); ++it)
                if (*it == r) { idx = (size_t)(it - rows.begin()); break; }
        }
        if (idx == SIZE_MAX) {
            for (size_t i = 0; i < rows.size(); i++) if (rows[i] == r) { idx = i; break; }
        }
        if (idx != SIZE_MAX) {
            if (idx + 1 < rows.size()) {
                rows[idx] = std::move(rows.back());
                mark_dirty(1);
            }
            rows.pop_back();
        }
        return;
    }
    rows.erase(std::remove(rows.begin(), rows.end(), r), rows.end());
}
bool Table::keys_unique() const
{
    ensure_index();
    return pk_cols.empty() || pk_index.size() == rows.size();   /* the index keeps one row per key */
}
std::shared_ptr<Row> Table::find(const std::vector<Field> &keys, const std::unordered_set<const Row *> *skip) const
{
    ensure_index();
    if (!pk_cols.empty() && keys.size() == pk_cols.size()) {
        ustr k;
        for (const Field &f : keys) encode_key_field(k, f);
        auto it = pk_index.find(k);
        return (it == pk_index.end() || (skip && skip->count(it->second.get()))) ? nullptr : it->second;
    }
    for (auto &r : rows) {
        if (skip && skip->count(r.get())) continue;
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

namespace {
pthread_mutex_t g_db_lock_mu = PTHREAD_MUTEX_INITIALIZER;
struct DbLockCounts { int readers = 0; int writers = 0; };
std::unordered_map<std::string, DbLockCounts> g_db_locks;

std::string canonical_db_key(const std::string &unix_path)
{
    std::string key;
    if (char *resolved = realpath(unix_path.c_str(), nullptr)) {
        key = resolved;
        free(resolved);
    } else {
        size_t slash = unix_path.rfind('/');
        std::string dir = (slash == std::string::npos) ? "." : (slash == 0 ? "/" : unix_path.substr(0, slash));
        std::string base = (slash == std::string::npos) ? unix_path : unix_path.substr(slash + 1);
        if (char *resolved = realpath(dir.c_str(), nullptr)) {
            key = resolved;
            free(resolved);
            if (!key.empty() && key.back() != '/') key += '/';
            key += base;
        } else {
            key = unix_path;
        }
    }
    for (char &ch : key) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
    return key;
}

bool db_lock_acquire(const std::string &key, bool write)
{
    tt::SysvScopedLock lk(g_db_lock_mu);
    auto it = g_db_locks.find(key);
    if (it == g_db_locks.end()) {
        size_t extra = 0;
        if (!tt::checked_add(key.size(), (size_t)1u, &extra) ||
            !tt::try_hash_insert_probe(g_db_locks, extra))
            return false;
        it = g_db_locks.emplace(key, DbLockCounts{}).first;
    }
    DbLockCounts &c = it->second;
    if (write) {
        if (c.readers > 0 || c.writers > 0) return false;
        c.writers++;
        return true;
    }
    if (c.writers > 0) return false;
    c.readers++;
    return true;
}

void db_lock_release(const std::string &key, bool write)
{
    tt::SysvScopedLock lk(g_db_lock_mu);
    auto it = g_db_locks.find(key);
    if (it == g_db_locks.end()) return;
    if (write) { if (it->second.writers > 0) it->second.writers--; }
    else { if (it->second.readers > 0) it->second.readers--; }
    if (it->second.readers == 0 && it->second.writers == 0) g_db_locks.erase(it);
}
void unhold_file(HANDLE &h);
/* 0 or the Win32 error; the last error stays. made: a missing file is created, and was it? */
DWORD hold_file(const ustr &win, bool write, HANDLE &h, bool *made = nullptr)
{
    static void *s_open;
    auto open = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))tt_cached_builtin(&s_open, "kernel32", "CreateFileW");
    std::unique_ptr<char, decltype(&free)> name(tt_win_to_unix(u8(win).c_str()), free);
    for (int round = 0;; round++) {
        DWORD kept = tt_get_last_error();
        HANDLE f = open(wc(win), write ? 0xC0000000u /* GENERIC_READ | GENERIC_WRITE */ : 0x80000000u, 1 /* FILE_SHARE_READ */, nullptr,
                        made ? 4 /* OPEN_ALWAYS */ : 3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        DWORD e = tt_get_last_error();
        tt_set_last_error(kept);
        if (f == INVALID_HANDLE_VALUE) return e ? e : E_OPEN_FAILED;
        if (made) *made = e != ERROR_ALREADY_EXISTS;
        h = f;
        /* another process may have put a new file there (replace_file) after the name was looked up and before the share mode
         * was set: the lock is on the old file then, and what is written to it is lost. 100: a name that never leads to its file */
        tt::Ref o = tt::handle(f, TT_OBJ_FILE);
        struct stat a, b;
        if (!o || !name || round == 100 || fstat(o->u.file.fd, &a) ||
            (!stat(name.get(), &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino)) return 0;
        unhold_file(h);
    }
}
void unhold_file(HANDLE &h)
{
    if (!h) return;
    static void *s_close;
    DWORD kept = tt_get_last_error();
    ((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_close, "kernel32", "CloseHandle"))(h);
    tt_set_last_error(kept);
    h = nullptr;
}
/* A new file with these bytes takes the name dest and is held as h, before it has the name: a program that is killed
 * leaves the whole old or the whole new one. 1; 0: not possible here, nothing happened; -1: failed, the old one is there */
int replace_file(const std::string &dest, HANDLE &h, cfb::VecBacking &img)
{
    tt::KeepErrno keep_errno;
    struct stat st;
    bool old = !lstat(dest.c_str(), &st);
    /* a link, a file with more names or of another owner stays what it is */
    if (old ? !tt_save_beside_may(st) : errno != ENOENT) return 0;
    uint64_t r;
    char name[32];
    if (!tt_getrandom_full(&r, sizeof r)) return 0;
    snprintf(name, sizeof name, ".tt-tmp.%016llx", (unsigned long long)r);
    std::string tmp = dest.substr(0, dest.rfind('/') + 1) + name;
    std::unique_ptr<char, decltype(&free)> win(tt_unix_to_win(tmp.c_str()), free);
    HANDLE n = nullptr;
    bool made = false;
    if (!win || hold_file(u16(win.get()), true, n, &made)) return 0;
    tt::Ref to = tt::handle(n, TT_OBJ_FILE), from = tt::handle(h, TT_OBJ_FILE);
    int fd = to ? to->u.file.fd : -1;
    fremovexattr(fd, "user.DOSATTRIB");   /* of a file whose name begins with a dot (CreateFileW) */
    /* the group, the attributes and the descriptor are there before the bytes. Not possible: in place */
    if (made && old && (!from || !tt_save_beside_like(fd, from->u.file.fd, st))) {
        unlink(tmp.c_str());
        unhold_file(n);
        return 0;
    }
    /* Windows MsiDatabaseCommit does not force disk-platter flushes; atomic write + close-error check + rename
     * prevents torn files on process crash and catches delayed write/quota errors without per-commit btrfs fsync stalls. */
    bool ok = made && tt_write_all_fd(fd, img.v.data(), img.v.size()) &&
              !tt_fd_close_error(fd) && !rename(tmp.c_str(), dest.c_str());
    if (!ok) {
        if (made) unlink(tmp.c_str());
        unhold_file(n);
        return -1;
    }
    unhold_file(h);
    h = n;
    return 1;
}
}   /* namespace */

UINT Database::hold(const ustr &win, bool write)
{
    unhold_file(file);
    return hold_file(win, write, file) ? E_OPEN_FAILED : ERROR_SUCCESS;
}
bool Database::save(cfb::VecBacking &img)
{
    HANDLE &h = out_path.empty() ? file : out_file;
    if (!h) return false;
    if (int r = replace_file(out_path.empty() ? unix_path : out_path, h, img)) return r > 0;
    /* in place. What is not loaded yet is read from the old bytes later */
    return (!out_path.empty() || stg.detach()) && !tt_save_handle(h, true, img.v.data(), img.v.size());
}
void Database::close_files()
{
    /* the direct modes keep changes without a commit (win26100 sweep63 fuzz.msi_db.073-075, 096). On purpose they keep all of
     * them, a database that opens: Windows loses new tables and texts then, or leaves a file nobody can open (sweep175
     * q1440.direct.DIRECT.*.MsiCloseHandle, q1440.fresh.CREATEDIRECT.*.MsiCloseHandle) */
    if (dirty && !read_only && !pkg_attached && (mode == 2 || mode == 4)) commit();
    dirty = false;
    if (created_new && !committed) {
        const std::string &dest = out_path.empty() ? unix_path : out_path;
        if (!dest.empty()) unlink(dest.c_str());
    }
    created_new = false;
    for (auto &x : ext_streams) x.second.owner->close_files();
    unhold_file(file);
    unhold_file(out_file);
    if (!lock_out_key.empty()) {
        db_lock_release(lock_out_key, true);
        lock_out_key.clear();
    }
    if (!lock_in_key.empty()) {
        db_lock_release(lock_in_key, lock_in_write);
        lock_in_key.clear();
        lock_in_write = false;
    }
}

Database::~Database() { close_files(); db_aux_drop(this); }

uint32_t Database::intern(const ustr &s)
{
    if (s.empty()) return 0;
    auto it = str_ids.find(s);
    if (it != str_ids.end()) return it->second;
    if (strings.empty()) strings.push_back(ustr());
    uint32_t id = (uint32_t)strings.size();
    strings.push_back(s);
    str_ids[s] = id;
    return id;
}

UINT Database::open(const ustr &wpath, int m, const ustr &out)
{
    close_files();
    path = wpath;
    mode = m;
    char *u = tt_win_to_unix(u8(wpath).c_str());
    if (!u) return E_OPEN_FAILED;
    unix_path = u;
    free(u);
    if (!out.empty()) {
        char *o = tt_win_to_unix(u8(out).c_str());
        if (!o) return E_OPEN_FAILED;
        out_path = o;
        free(o);
    }
    read_only = m == 0;
    /* Win11 StgOpenStorage/StgCreateDocfile sharing: READONLY (and copy-on-save source) takes
     * STGM_SHARE_DENY_WRITE; TRANSACT/DIRECT/CREATE/CREATEDIRECT (and persist output) takes
     * STGM_SHARE_EXCLUSIVE, held until the Database object (including open views) is destroyed. The table answers for
     * the databases of this process, hold_file for every other open. */
    struct LockGuard {
        Database *d;
        bool ok = false;
        ~LockGuard() { if (!ok) d->close_files(); }
    } lg{ this };
    bool in_write = (m != 0 && out_path.empty());
    std::string ik = canonical_db_key(unix_path);
    if (!db_lock_acquire(ik, in_write)) return E_OPEN_FAILED;
    lock_in_key = std::move(ik);
    lock_in_write = in_write;
    if (!out_path.empty()) {
        std::string ok = canonical_db_key(out_path);
        if (!db_lock_acquire(ok, true)) return E_OPEN_FAILED;
        lock_out_key = std::move(ok);
    }
    if (m == 3 || m == 4) {   /* MSIDBOPEN_CREATE / CREATEDIRECT */
        /* an old file stays until the commit. Without one Windows deletes it (msi:db, db.c:155); while the open can still
         * fail only a file made here is created_new */
        if (DWORD e = hold_file(wpath, true, file, &created_new))
            return e == 32 /* ERROR_SHARING_VIOLATION */ || e == ERROR_ACCESS_DENIED ? E_CREATE_FAILED : E_OPEN_FAILED;
        codepage = 0;
        strings.assign(5, ustr());   /* 0: header; 1..4: reserved bootstrap slots (Win11 _StringPool layout) */
        str_ids.clear();
        suminfo = tt::try_make_shared<SummaryInfo>();
        if (!suminfo) return 14 /* ERROR_OUTOFMEMORY */;
        /* {000C1084-0000-0000-C000-000000000046}: an installer package */
        static const uint8_t pkg[16] = { 0x84, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 };
        memcpy(clsid, pkg, 16);
        if (m == 4) {
            /* direct: an old database is gone from here on, the file is a storage without tables until the commit, but keeps
             * its size (win26100 sweep152 msi.existing_file.CREATEDIRECT.*: size_while_open) */
            cfb::VecBacking img;
            struct stat st;
            off_t keep_size = (!stat(unix_path.c_str(), &st) && S_ISREG(st.st_mode)) ? st.st_size : 0;
            if (!storage_image(img, {}, clsid)) return E_CREATE_FAILED;
            if (!save(img)) return E_CREATE_FAILED;
            if (keep_size > 0 && (uint64_t)keep_size > (uint64_t)img.v.size()) {
                tt::Ref o = tt::handle(file, TT_OBJ_FILE);
                int ffd = o ? o->u.file.fd : -1;
                if (ffd < 0) return E_CREATE_FAILED;
                int tr;
                do { tr = ftruncate(ffd, keep_size); } while (tr < 0 && errno == EINTR);
                if (tr < 0) return E_CREATE_FAILED;
            }
        }
        dirty = m == 4;   /* a database afterwards, also without tables (close_files) */
        created_new = m == 3;
        lg.ok = true;
        return ERROR_SUCCESS;
    }
    if (UINT r = hold(wpath, in_write)) return r;
    if (!stg.open(unix_path.c_str())) return E_INSTALL_PACKAGE_INVALID;
    if (!out_path.empty()) {
        struct stat in_st{}, out_st{};
        if (stg.fd >= 0 && !fstat(stg.fd, &in_st) && !stat(out_path.c_str(), &out_st) &&
            in_st.st_dev == out_st.st_dev && in_st.st_ino == out_st.st_ino)
            return E_OPEN_FAILED;
        if (hold_file(out, true, out_file, &created_new)) return E_OPEN_FAILED;
    }
    memcpy(clsid, stg.root_clsid(), 16);
    std::map<ustr, uint32_t> tstreams;
    for (uint32_t i : stg.root_children()) {
        if (stg.dir[i].type == 1) { stored_storages[stg.dir[i].name] = i; continue; }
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
    str_ids.clear();
    for (size_t i = 1; i < strings.size(); i++) if (!strings[i].empty()) str_ids.emplace(strings[i], (uint32_t)i);
    size_t ref = long_refs ? 3 : 2;
    auto str_at = [&](const uint8_t *p) -> ustr {
        uint32_t id = p[0] | p[1] << 8 | (ref == 3 ? p[2] << 16 : 0);
        return id < strings.size() ? strings[id] : ustr();
    };
    std::vector<uint8_t> tabs, cols;
    read_tab(u"_Tables", tabs);
    for (size_t i = 0; i + ref <= tabs.size(); i += ref) {
        ustr n = str_at(tabs.data() + i);
        /* a crafted _Tables naming _Columns made building _Columns recurse without end */
        if (!system_table(n)) table_order.push_back(n);
    }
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
    suminfo = tt::try_make_shared<SummaryInfo>();
    if (!suminfo) return 14 /* ERROR_OUTOFMEMORY */;
    if (si != stored_streams.end()) {
        std::vector<uint8_t> d;
        if (stg.read_stream(si->second, d)) suminfo->load(d);
    }
    if (!out_path.empty()) created_new = true;
    lg.ok = true;
    return ERROR_SUCCESS;
}

Table *Database::table(const ustr &name)
{
    if (memory_only && (name == u"_Streams" || name == u"_Storages")) return nullptr;
    if (virtual_table(name)) {
        /* virtual tables, rebuilt on each use */
        std::unique_ptr<Table> t(new (std::nothrow) Table());
        if (!t) return nullptr;
        t->name = name;
        t->temporary = true;
        if (name == u"#_FolderCache") {
            t->cols = { { u"FolderId", T_VALID | T_STRING | T_KEY | 72 }, { u"FolderPath", T_VALID | T_STRING | 0 } };
            auto r = tt::try_make_shared<Row>();
            if (!r) return nullptr;
            r->v = { Field::of(ustr(u"WindowsFolder")), Field::of(ustr(u"C:\\windows\\")) };
            t->rows.push_back(r);
        } else if (name == u"_Property") {
            t->cols = { { u"Property", T_VALID | T_STRING | T_KEY | 72 }, { u"Value", T_VALID | T_STRING | T_LOCALIZABLE | 0 } };
            std::vector<std::pair<ustr, ustr>> kv;
            pkg_props_cb(kv);
            for (auto &pr : kv) {
                auto r = tt::try_make_shared<Row>();
                if (!r) return nullptr;
                r->v = { Field::of(pr.first), Field::of(pr.second) };
                t->rows.push_back(r);
            }
        } else if (name == u"_Tables") {
            t->cols = { { u"Name", T_VALID | T_STRING | T_KEY | 64 } };
            std::vector<ustr> names = table_order;
            for (auto &kv : tables) {
                if (kv.second->temporary && kv.second->hold > 0 &&
                    std::find(names.begin(), names.end(), kv.first) == names.end())
                    names.push_back(kv.first);
            }
            std::stable_sort(names.begin(), names.end(), [&](const ustr &a, const ustr &b) {
                return intern(a) < intern(b);
            });
            for (auto &n : names) { auto r = tt::try_make_shared<Row>(); if (!r) return nullptr; r->v = { Field::of(n) }; t->rows.push_back(r); }
            if (pkg_props_cb && std::find(names.begin(), names.end(), u"_Property") == names.end()) {
                auto r = tt::try_make_shared<Row>(); if (!r) return nullptr; r->v = { Field::of(ustr(u"_Property")) }; t->rows.push_back(r);
            }
            if (memory_only && std::find(names.begin(), names.end(), u"#_FolderCache") == names.end()) {
                auto r = tt::try_make_shared<Row>(); if (!r) return nullptr; r->v = { Field::of(ustr(u"#_FolderCache")) }; t->rows.push_back(r);
            }
        } else if (name == u"_Columns") {
            t->cols = { { u"Table", T_VALID | T_STRING | T_KEY | 64 }, { u"Number", T_VALID | T_KEY | 2 }, { u"Name", T_VALID | T_STRING | 64 }, { u"Type", T_VALID | 2 } };
            std::vector<ustr> names = table_order;
            std::stable_sort(names.begin(), names.end(), [&](const ustr &a, const ustr &b) {
                return intern(a) < intern(b);
            });
            for (auto &n : names) {
                /* a virtual table here would be rebuilt, freeing one a join holds (or recurse into _Columns) */
                Table *x = virtual_table(n) ? nullptr : table(n);
                if (!x) continue;
                int colnum = 1;
                for (size_t i = 0; i < x->cols.size(); i++) {
                    if (x->cols[i].type & T_TEMPORARY) continue;
                    auto r = tt::try_make_shared<Row>();
                    if (!r) return nullptr;
                    r->v = { Field::of(n), Field::of(colnum++), Field::of(x->cols[i].name), Field::of(x->cols[i].type) };
                    t->rows.push_back(r);
                }
            }
        } else if (name == u"_Streams") {
            t->cols = { { u"Name", T_VALID | T_STRING | T_KEY | 62 }, { u"Data", T_VALID | T_STRING | T_NULLABLE } };
            auto names = stream_names();
            if ((stored_streams.count(SUMINFO_NAME) && !std::count(deleted_streams.begin(), deleted_streams.end(), SUMINFO_NAME)) ||
                (suminfo && !suminfo->props.empty())) {
                if (!std::count(names.begin(), names.end(), SUMINFO_NAME)) names.push_back(SUMINFO_NAME);
            }
            for (auto &n : names) { auto r = tt::try_make_shared<Row>(); if (!r) return nullptr; r->v = { Field::of(n), Field() }; r->v[1].k = Field::STR; r->v[1].s = n; t->rows.push_back(r); }
        } else {
            t->cols = { { u"Name", T_VALID | T_STRING | T_KEY | 62 }, { u"Data", T_VALID | T_STRING | T_NULLABLE } };
            for (auto &n : storage_names()) { auto r = tt::try_make_shared<Row>(); if (!r) return nullptr; r->v = { Field::of(n), Field() }; r->v[1].k = Field::STORAGE; r->v[1].s = n; t->rows.push_back(r); }
        }
        Table *p = t.get();
        virtuals[name] = std::move(t);
        return p;
    }
    auto it = tables.find(name);
    if (it != tables.end()) return it->second.get();
    auto ci = columns.find(name);
    if (ci == columns.end()) return nullptr;
    std::unique_ptr<Table> t(new (std::nothrow) Table());
    if (!t) return nullptr;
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
        size_t fields_bytes = 0, per_row = 0, est_total = 0;
        if (nrows > t->rows.max_size() ||
            !tt::checked_mul(t->cols.size(), sizeof(Field), &fields_bytes) ||
            !tt::checked_add(sizeof(std::shared_ptr<Row>) + sizeof(Row) + (size_t)64u, fields_bytes, &per_row) ||
            !tt::checked_mul(nrows, per_row, &est_total))
            return nullptr;
        if (est_total) {
            if (!tt::try_alloc_probe(est_total)) return nullptr;
            t->rows.reserve(nrows);
        }
        for (size_t r = 0; r < nrows; r++) {
            auto row = tt::try_make_shared<Row>();
            if (!row || (fields_bytes && !tt::try_alloc_probe(fields_bytes))) return nullptr;
            row->v.resize(t->cols.size());
            t->rows.push_back(std::move(row));
        }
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
    if (name == SUMINFO_NAME && suminfo && !suminfo->props.empty()) return true;
    return stored_streams.count(name) && !std::count(deleted_streams.begin(), deleted_streams.end(), name);
}
std::shared_ptr<Blob> Database::stream(const ustr &name)
{
    auto track = [&](std::shared_ptr<Blob> b) -> std::shared_ptr<Blob> {
        if (b) {
            auto &v = live_streams[name];
            v.erase(std::remove_if(v.begin(), v.end(), [](const std::weak_ptr<Blob> &w) { return w.expired(); }), v.end());
            bool dup = false;
            for (auto &w : v) if (auto s = w.lock(); s.get() == b.get()) { dup = true; break; }
            if (!dup) v.push_back(b);
        }
        return b;
    };
    auto n = new_streams.find(name);
    if (n != new_streams.end()) return track(n->second);
    if (name == SUMINFO_NAME && suminfo && !suminfo->props.empty()) {
        auto b = tt::try_make_shared<Blob>();
        if (!b) return nullptr;
        b->data = suminfo->save();
        return track(b);
    }
    auto x = ext_streams.find(name);
    if (x != ext_streams.end()) {
        auto b = tt::try_make_shared<Blob>();
        if (!b) return nullptr;
        if (!x->second.owner->stg.read_stream(x->second.idx, b->data)) return nullptr;
        return track(b);
    }
    auto s = stored_streams.find(name);
    if (s == stored_streams.end() || std::count(deleted_streams.begin(), deleted_streams.end(), name)) return nullptr;
    auto b = tt::try_make_shared<Blob>();
    if (!b) return nullptr;
    if (!stg.read_stream(s->second, b->data)) return nullptr;
    return track(b);
}
bool Database::stream_reader(const ustr &name, std::function<bool(uint64_t, void *, size_t)> &rd, uint64_t &size)
{
    auto n = new_streams.find(name);
    std::shared_ptr<Blob> b;
    if (n == new_streams.end()) {
        auto x = ext_streams.find(name);
        auto s = stored_streams.find(name);
        bool stored_ok = s != stored_streams.end() && !std::count(deleted_streams.begin(), deleted_streams.end(), name);
        if (x == ext_streams.end() && !stored_ok) return false;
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
    int bfd = -1;
    uint64_t bsz = 0;
    if (b->data.empty() && blob_fd_info(b.get(), &bfd, &bsz)) {
        size = bsz;
        rd = [b, bfd, bsz](uint64_t off, void *buf, size_t len) {
            if (__atomic_load_n(&b->deleted, __ATOMIC_ACQUIRE) || off > bsz || len > bsz - off) return false;
            return !len || tt_pread_all(bfd, buf, len, off);
        };
        return true;
    }
    size = b->data.size();
    rd = [b](uint64_t off, void *buf, size_t len) { if (__atomic_load_n(&b->deleted, __ATOMIC_ACQUIRE) || off > b->data.size() || len > b->data.size() - off) return false; if (len) memcpy(buf, b->data.data() + off, len); return true; };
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
    auto li = live_streams.find(name);
    if (li != live_streams.end()) {
        for (auto &w : li->second) if (auto b = w.lock()) __atomic_store_n(&b->deleted, true, __ATOMIC_RELEASE);
        live_streams.erase(li);
    }
    new_streams.erase(name);
    ext_streams.erase(name);
    if (name == SUMINFO_NAME && suminfo) {
        if (auto empty = tt::try_make_shared<SummaryInfo>()) suminfo = std::move(empty);
        else suminfo.reset();
    }
    if (stored_streams.count(name)) deleted_streams.push_back(name);
    dirty = true;
}
std::vector<ustr> Database::storage_names()
{
    std::vector<ustr> v;
    for (auto &kv : stored_storages) if (!std::count(deleted_storages.begin(), deleted_storages.end(), kv.first)) v.push_back(kv.first);
    for (auto &kv : new_storages) if (!stored_storages.count(kv.first) || std::count(deleted_storages.begin(), deleted_storages.end(), kv.first)) v.push_back(kv.first);
    return v;
}
bool Database::storage_exists(const ustr &name)
{
    for (const auto &n : storage_names()) if (ieq(n, name)) return true;
    return false;
}
void Database::set_storage(const ustr &name, std::shared_ptr<Blob> b)
{
    new_storages[name] = b;
    deleted_storages.erase(std::remove(deleted_storages.begin(), deleted_storages.end(), name), deleted_storages.end());
    dirty = true;
}
void Database::delete_storage(const ustr &name)
{
    new_storages.erase(name);
    if (stored_storages.count(name)) deleted_storages.push_back(name);
    dirty = true;
}

UINT Database::commit()
{
    if (read_only || memory_only) return ERROR_SUCCESS;
    /* load every persistent table so its strings join the live pool; a virtual table (_Property
       while a package is attached) is the package's live state, never persisted, and rebuilding
       it frees the build an earlier outs entry points at */
    for (auto &n : table_order) if (!virtual_table(n)) table(n);
    if (strings.empty()) strings.push_back(ustr());
    /* the persistent shape of each table */
    struct Out { ustr name; Table *t; std::vector<size_t> cols; };
    std::vector<Out> outs;
    for (auto &n : table_order) {
        if (virtual_table(n)) continue;
        Table *t = table(n);
        if (!t) continue;
        t->ensure_sorted(this);
        Out o{ n, t, {} };
        for (size_t c = 0; c < t->cols.size(); c++) if (!(t->cols[c].type & T_TEMPORARY)) o.cols.push_back(c);
        outs.push_back(o);
    }
    /* first pass: persistent refcounts in the live string pool (preserving allocation order & temp holes) */
    std::vector<uint32_t> refs(strings.size(), 0);
    auto sid = [&](const ustr &s) -> uint32_t {
        if (s.empty()) return 0;
        uint32_t id = intern(s);
        if (id >= refs.size()) refs.resize(id + 1, 0);
        refs[id]++;
        return id;
    };
    for (auto &o : outs) sid(o.name);
    for (auto &o : outs) for (size_t c : o.cols) { sid(o.name); sid(o.t->cols[c].name); }
    for (auto &o : outs)
        for (auto &r : o.t->rows) {
            if (r->temporary) continue;
            for (size_t c : o.cols) if (is_string(o.t->cols[c].type) && !is_binary(o.t->cols[c].type)) sid(r->v[c].str());
        }
    size_t pool_end = strings.size();
    while (pool_end > 1 && refs[pool_end - 1] == 0) pool_end--;
    bool lr = pool_end > 0x10000;
    size_t ref = lr ? 3 : 2;
    auto put_ref = [&](std::vector<uint8_t> &b, uint32_t id) { b.push_back((uint8_t)id); b.push_back((uint8_t)(id >> 8)); if (ref == 3) b.push_back((uint8_t)(id >> 16)); };
    auto put16 = [](std::vector<uint8_t> &b, uint32_t v) { b.push_back((uint8_t)v); b.push_back((uint8_t)(v >> 8)); };
    auto put32 = [](std::vector<uint8_t> &b, uint32_t v) { for (int i = 0; i < 4; i++) b.push_back((uint8_t)(v >> (i * 8))); };
    auto look = [&](const ustr &s) -> uint32_t { if (s.empty()) return 0; auto it = str_ids.find(s); return it == str_ids.end() ? 0 : it->second; };
    std::vector<std::pair<ustr, std::vector<uint8_t>>> out;
    /* _Tables */
    { std::vector<uint8_t> b; for (auto &o : outs) put_ref(b, look(o.name)); out.push_back({ stream_encode(u"_Tables", true), b }); }
    /* _Columns: column-major (omitted when the database has no persistent columns, matching Windows) */
    {
        std::vector<std::tuple<uint32_t, int, uint32_t, int>> rows;
        for (auto &o : outs) { int k = 1; for (size_t c : o.cols) rows.push_back({ look(o.name), k++, look(o.t->cols[c].name), o.t->cols[c].type }); }
        if (!rows.empty()) {
            std::vector<uint8_t> b;
            for (auto &r : rows) put_ref(b, std::get<0>(r));
            for (auto &r : rows) put16(b, (uint32_t)(std::get<1>(r) + 0x8000));
            for (auto &r : rows) put_ref(b, std::get<2>(r));
            for (auto &r : rows) put16(b, (uint32_t)(std::get<3>(r) + 0x8000));
            out.push_back({ stream_encode(u"_Columns", true), b });
        }
    }
    for (auto &o : outs) {
        std::vector<Row *> rows;
        /* Windows MSI stops writing a table's persistent rows at the first temporary row. */
        for (auto &r : o.t->rows) { if (r->temporary) break; rows.push_back(r.get()); }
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
        for (size_t i = 1; i < pool_end; i++) {
            if (refs[i] == 0) { put16(p, 0); put16(p, 0); continue; }
            std::string e = cp_encode(strings[i], codepage);
            uint32_t rc = refs[i] > 0xFFFFu ? 0xFFFFu : refs[i];
            if (e.size() > 0xFFFF) { put16(p, 0); put16(p, rc); put16(p, (uint32_t)e.size() & 0xFFFF); put16(p, (uint32_t)(e.size() >> 16)); }
            else { put16(p, (uint32_t)e.size()); put16(p, rc); }
            d.insert(d.end(), e.begin(), e.end());
        }
        out.push_back({ stream_encode(u"_StringPool", true), p });
        out.push_back({ stream_encode(u"_StringData", true), d });
    }
    /* user streams, summary information */
    std::vector<std::shared_ptr<Blob>> keep;
    std::vector<FdStreamSpec> fd_streams;
    for (auto &n : stream_names()) {
        auto b = stream(n);
        if (!b) continue;
        keep.push_back(b);
        int bfd = -1;
        uint64_t bsz = 0;
        if (b->data.empty() && blob_fd_info(b.get(), &bfd, &bsz)) {
            fd_streams.push_back({ stream_encode(n, false), bfd, bsz });
        } else {
            out.push_back({ stream_encode(n, false), b->data });
        }
    }
    if (suminfo && !suminfo->props.empty()) out.push_back({ SUMINFO_NAME, suminfo->save() });
    std::vector<std::pair<ustr, const std::vector<uint8_t> *>> list;
    for (auto &o : out) list.push_back({ o.first, &o.second });
    std::vector<std::unique_ptr<Storage>> opened_subs;
    std::vector<SubStorageSpec> subs;
    for (auto &n : storage_names()) {
        auto it = new_storages.find(n);
        if (it != new_storages.end()) {
            std::unique_ptr<Storage> s(new (std::nothrow) Storage());
            if (!s) return 14 /* ERROR_OUTOFMEMORY */;
            if (!storage_open_blob(*s, it->second.get())) return E_FUNCTION_FAILED;
            subs.push_back({ n, s.get(), 0 });
            opened_subs.push_back(std::move(s));
        } else {
            auto si = stored_storages.find(n);
            if (si != stored_storages.end()) subs.push_back({ n, &stg, si->second });
        }
    }
    cfb::VecBacking img;
    if (!storage_image_ex(img, list, clsid, subs.empty() ? nullptr : &subs, fd_streams.empty() ? nullptr : &fd_streams))
        return E_FUNCTION_FAILED;
    out.clear(); keep.clear();   /* (memory: the old file is read next) */
    if (!save(img)) return E_FUNCTION_FAILED;
    dirty = false;
    committed = true;
    return ERROR_SUCCESS;
}

/* ================================================================== SQL */

namespace {
enum Tok { T_END, T_ID, T_STR, T_INT, T_SYM, T_PARAM };
struct Token { Tok t; ustr s; long long i = 0; bool quoted = false; };

bool is_unquoted_id_char(char16_t c)
{
    if (c <= 0x20 && c != u' ' && c != u'\t' && c != u'\r' && c != u'\n') return true; /* e.g. \5 */
    if (c == u' ' || c == u'\t' || c == u'\r' || c == u'\n') return false;
    if (c < 0x80 && strchr("`'\"=<>(),.*?!/+", (int)c)) return false;
    return true;
}

bool tokenize(const ustr &q, std::vector<Token> &out)
{
    size_t i = 0;
    while (i < q.size()) {
        char16_t c = q[i];
        if (c == u' ' || c == u'\t' || c == u'\n') { i++; continue; }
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
        } else if (is_unquoted_id_char(c)) {
            size_t s = i;
            while (i < q.size() && is_unquoted_id_char(q[i])) i++;
            t.t = T_ID; t.s = q.substr(s, i - s);
            /* MSI SQL tolerates a stray trailing backtick after an unquoted identifier (e.g. `c`.b`) */
            if (i < q.size() && q[i] == u'`') i++;
        } else if (c == u'?') { t.t = T_PARAM; i++; }
        else if (c == u'<' && i + 1 < q.size() && (q[i + 1] == u'>' || q[i + 1] == u'=')) { t.t = T_SYM; t.s = q.substr(i, 2); i += 2; }
        else if (c == u'>' && i + 1 < q.size() && q[i + 1] == u'=') { t.t = T_SYM; t.s = u">="; i += 2; }
        else if (c == u'!' && i + 1 < q.size() && q[i + 1] == u'=') { t.t = T_SYM; t.s = u"<>"; i += 2; }
        else if (c < 0x80 && strchr("=<>(),.*", (int)c)) { t.t = T_SYM; t.s = ustr(1, c); i++; }
        else return false;
        out.push_back(t);
    }
    Token e; e.t = T_END;
    out.push_back(e);
    return true;
}

struct ColRef { ustr table, name; int ti = -1, ci = -1; bool literal = false, star = false; };
enum Op { X_AND, X_OR, X_NOT, X_CMP, X_ISNULL, X_NOTNULL, X_COL, X_INT, X_STR, X_PARAM };
struct Expr {
    Op op;
    ustr cmp;
    ColRef col;
    int ival = 0;
    ustr sval;
    int param = 0;
    std::unique_ptr<Expr> l, r;
    ~Expr()
    {
        if (!l && !r) return;
        std::vector<std::unique_ptr<Expr>> st;
        if (l) st.push_back(std::move(l));
        if (r) st.push_back(std::move(r));
        while (!st.empty()) {
            auto cur = std::move(st.back());
            st.pop_back();
            if (cur->l) st.push_back(std::move(cur->l));
            if (cur->r) st.push_back(std::move(cur->r));
        }
    }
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
    std::unique_ptr<Expr> make_expr()
    {
        return std::unique_ptr<Expr>(new (std::nothrow) Expr());
    }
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
    static bool is_keyword(const ustr &s)
    {
        static const char *const kws[] = {
            "SELECT", "DISTINCT", "FROM", "WHERE", "ORDER", "BY", "INSERT", "INTO", "VALUES",
            "UPDATE", "SET", "DELETE", "CREATE", "TABLE", "DROP", "ALTER", "ADD", "PRIMARY",
            "KEY", "NULL", "NOT", "AND", "OR", "IS", "HOLD", "FREE", "TEMPORARY", "LOCALIZABLE",
            "CHAR", "CHARACTER", "LONGCHAR", "SHORT", "INT", "INTEGER", "LONG", "OBJECT"
        };
        for (const char *k : kws) {
            size_t n = strlen(k);
            if (s.size() != n) continue;
            bool eq = true;
            for (size_t i = 0; i < n; i++) if (up(s[i]) != (char16_t)k[i]) { eq = false; break; }
            if (eq) return true;
        }
        return false;
    }
    bool ident(ustr &out)
    {
        if (t[p].t != T_ID) return false;
        if (!t[p].quoted && is_keyword(t[p].s)) return false;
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
        auto e = make_expr();
        if (!e) return nullptr;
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
        if (sym("(")) {
            if (tt_stack_ends(16384)) return nullptr;
            auto e = expr();
            if (!e || !sym(")")) return nullptr;
            return e;
        }
        if (kw("NOT")) {
            if (tt_stack_ends(16384)) return nullptr;
            auto sub = primary();
            if (!sub) return nullptr;
            auto e = make_expr();
            if (!e) return nullptr;
            e->op = X_NOT; e->l = std::move(sub);
            return e;
        }
        auto l = value();
        if (!l) return nullptr;
        if (kw("IS")) {
            auto e = make_expr();
            if (!e) return nullptr;
            e->op = kw("NOT") ? X_NOTNULL : X_ISNULL;
            if (!kw("NULL")) return nullptr;
            e->l = std::move(l);
            return e;
        }
        static const char *const ops[] = { "<>", "<=", ">=", "=", "<", ">" };
        for (const char *o : ops)
            if (sym(o)) {
                if (l->op == X_STR) return nullptr;
                auto e = make_expr();
                if (!e) return nullptr;
                e->op = X_CMP; e->cmp = ustr(o, o + strlen(o)); e->l = std::move(l); e->r = value();
                return e->r ? std::move(e) : nullptr;
            }
        return nullptr;
    }
    std::unique_ptr<Expr> conj()
    {
        auto l = primary();
        while (l && kw("AND")) {
            auto e = make_expr();
            if (!e) return nullptr;
            e->op = X_AND; e->l = std::move(l); e->r = primary();
            if (!e->r) return nullptr;
            l = std::move(e);
        }
        return l;
    }
    std::unique_ptr<Expr> expr()
    {
        auto l = conj();
        while (l && kw("OR")) {
            auto e = make_expr();
            if (!e) return nullptr;
            e->op = X_OR; e->l = std::move(l); e->r = conj();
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
            do {
                ColRef c;
                if (sym("*")) { c.star = true; }
                else if (peek().t == T_STR) { c.literal = true; c.name = t[p++].s; }
                else if (!colref(c)) return false;
                q->sel.push_back(c);
            } while (sym(","));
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
bool resolve_expr(Database *db, Query &q, Expr *root)
{
    if (!root) return true;
    std::vector<Expr *> st = { root };
    std::vector<Expr *> cmps;
    while (!st.empty()) {
        Expr *e = st.back();
        st.pop_back();
        if (e->op == X_COL) {
            if (!resolve_col(db, q, e->col)) return false;
        } else {
            if (e->op == X_CMP) cmps.push_back(e);
            if (e->r) st.push_back(e->r.get());
            if (e->l) st.push_back(e->l.get());
        }
    }
    for (Expr *e : cmps) {
        if (e->cmp == u"=" || e->cmp == u"<>") continue;
        auto is_str_expr = [&](const Expr *x) -> bool {
            if (!x) return false;
            if (x->op == X_STR) return true;
            if (x->op == X_COL && x->col.ti >= 0 && x->col.ci >= 0) {
                Table *t = db->table(q.from[x->col.ti]);
                if (t && is_string(t->cols[x->col.ci].type)) return true;
            }
            return false;
        };
        if (is_str_expr(e->l.get()) || is_str_expr(e->r.get())) return false;
    }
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
    bool eval_leaf(const Expr *e)
    {
        switch (e->op) {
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
    bool eval(const Expr *root)
    {
        struct Frame { const Expr *e; bool left_done; };
        std::vector<Frame> st;
        st.push_back({ root, false });
        bool res = false;
        while (!st.empty()) {
            Frame &f = st.back();
            const Expr *e = f.e;
            if (!f.left_done) {
                if (e->op == X_AND || e->op == X_OR || e->op == X_NOT) {
                    f.left_done = true;
                    st.push_back({ e->l.get(), false });
                    continue;
                }
                st.pop_back();
                res = eval_leaf(e);
            } else {
                st.pop_back();
                if (e->op == X_NOT) res = !res;
                else if (e->op == X_AND) { if (res) st.push_back({ e->r.get(), false }); }
                else /* X_OR */ { if (!res) st.push_back({ e->r.get(), false }); }
            }
        }
        return res;
    }
};

void split_and(Expr *e, std::vector<Expr *> &out)
{
    if (!e) return;
    std::vector<Expr *> st{ e };
    while (!st.empty()) {
        Expr *cur = st.back();
        st.pop_back();
        if (cur->op == X_AND) {
            if (cur->r) st.push_back(cur->r.get());
            if (cur->l) st.push_back(cur->l.get());
        } else {
            out.push_back(cur);
        }
    }
}

std::string fkey(const Field &f) { return f.null() ? std::string("\x01") : f.k == Field::INT ? "i" + std::to_string(f.i) : "s" + u8(f.s); }

/* Rightmost table in FROM is the outer loop, leftmost is the inner loop (matches Windows MSI join order). */
int max_step(const Expr *e, size_t nt)
{
    if (!e) return -1;
    int m = -1;
    std::vector<const Expr *> st{ e };
    while (!st.empty()) {
        const Expr *cur = st.back(); st.pop_back();
        if (cur->op == X_COL) {
            int s = (int)(nt - 1 - (size_t)cur->col.ti);
            if (s > m) m = s;
        }
        if (cur->l) st.push_back(cur->l.get());
        if (cur->r) st.push_back(cur->r.get());
    }
    return m;
}

/* the matching row tuples of a SELECT/UPDATE/DELETE; tabs (if given) gets the FROM tables they belong to */
bool select_rows(Database *db, Query &q, const Record *params, std::vector<std::vector<std::shared_ptr<Row>>> &out,
                 std::vector<Table *> *tabs = nullptr)
{
    Exec x{ db, q, params, {}, {} };
    for (size_t i = 0; i < q.from.size(); i++) {
        /* a virtual table named twice: a second table() call would free the first build (use after free) */
        Table *t = nullptr;
        for (size_t j = 0; j < i && !t; j++) if (q.from[j] == q.from[i]) t = x.tabs[j];
        if (!t) t = db->table(q.from[i]);
        if (!t) return false;
        x.tabs.push_back(t);
    }
    std::vector<Expr *> conj;
    split_and(q.where.get(), conj);
    size_t nt = x.tabs.size();
    /* per join step (step 0 = rightmost table nt-1, step nt-1 = leftmost table 0): conjuncts to check,
     * a persistent primary-key index lookup when all PK columns are constrained by equality, or a
     * single-column equality (linear scan at step 0, hash join at step > 0) */
    std::vector<std::vector<Expr *>> checks(nt);
    std::vector<std::vector<Expr *>> pk_rhs(nt);
    std::vector<Expr *> idx(nt, nullptr);
    std::vector<bool> idx_left(nt);
    std::vector<std::vector<Expr *>> depth_conj(nt);
    for (Expr *e : conj) depth_conj[(size_t)std::max(0, max_step(e, nt))].push_back(e);
    for (size_t step = 0; step < nt; step++) {
        size_t ti = nt - 1 - step;
        Table *t = x.tabs[ti];
        bool virtual_tab = !t->name.empty() && t->name[0] == u'_';
        if (!virtual_tab) t->ensure_index();
        std::vector<Expr *> used_pk;
        if (!virtual_tab && !t->pk_cols.empty() && t->keys_unique()) {
            std::vector<Expr *> rhs(t->pk_cols.size(), nullptr);
            std::vector<Expr *> matched(t->pk_cols.size(), nullptr);
            size_t got = 0;
            for (Expr *e : depth_conj[step]) {
                if (e->op != X_CMP || e->cmp != u"=") continue;
                bool lcol = e->l->op == X_COL && e->l->col.ti == (int)ti && (max_step(e->r.get(), nt) < (int)step);
                bool rcol = e->r->op == X_COL && e->r->col.ti == (int)ti && (max_step(e->l.get(), nt) < (int)step);
                if (!lcol && !rcol) continue;
                size_t ci = (size_t)(lcol ? e->l : e->r)->col.ci;
                for (size_t k = 0; k < t->pk_cols.size(); k++) {
                    if (t->pk_cols[k] == ci && !rhs[k]) {
                        rhs[k] = (lcol ? e->r : e->l).get();
                        matched[k] = e;
                        got++;
                        break;
                    }
                }
            }
            if (got == t->pk_cols.size()) {
                pk_rhs[step] = std::move(rhs);
                used_pk = std::move(matched);
            }
        }
        for (Expr *e : depth_conj[step]) {
            if (!used_pk.empty() && std::find(used_pk.begin(), used_pk.end(), e) != used_pk.end()) continue;
            if (pk_rhs[step].empty() && e->op == X_CMP && e->cmp == u"=" && !idx[step]) {
                bool lcol = e->l->op == X_COL && e->l->col.ti == (int)ti && (max_step(e->r.get(), nt) < (int)step);
                bool rcol = e->r->op == X_COL && e->r->col.ti == (int)ti && (max_step(e->l.get(), nt) < (int)step);
                if (lcol || rcol) { idx[step] = e; idx_left[step] = lcol; continue; }
            }
            checks[step].push_back(e);
        }
    }
    for (size_t step = 0; step < nt; step++) {
        if (pk_rhs[step].empty()) x.tabs[nt - 1 - step]->ensure_sorted(db);
    }
    std::vector<std::unordered_map<std::string, std::vector<size_t>>> index(nt);
    for (size_t step = 1; step < nt; step++) {
        if (!idx[step]) continue;
        size_t ti = nt - 1 - step;
        int ci = (idx_left[step] ? idx[step]->l : idx[step]->r)->col.ci;
        for (size_t r = 0; r < x.tabs[ti]->rows.size(); r++) {
            const Field &f = x.tabs[ti]->rows[r]->v[ci];
            index[step][fkey(f)].push_back(r);
        }
    }
    x.cur.assign(nt, nullptr);
    std::vector<std::shared_ptr<Row>> pick(nt);
    std::function<void(size_t)> rec = [&](size_t step) {
        if (step == nt) {
            out.push_back(pick);
            return;
        }
        size_t ti = nt - 1 - step;
        auto visit = [&](const std::shared_ptr<Row> &row) {
            x.cur[ti] = row.get();
            pick[ti] = row;
            for (Expr *e : checks[step]) if (!x.eval(e)) return;
            rec(step + 1);
        };
        if (!pk_rhs[step].empty()) {
            Table *t = x.tabs[ti];
            std::vector<Field> kv(pk_rhs[step].size());
            for (size_t k = 0; k < pk_rhs[step].size(); k++) {
                Field key = x.val(pk_rhs[step][k]);
                if (!key.null()) {
                    size_t ci = t->pk_cols[k];
                    if (!is_string(t->cols[ci].type)) { int v = key.integer(); if (v == NULLINT) return; key = Field::of(v); }
                    else if (key.k == Field::INT) key = Field::of(key.str());
                }
                kv[k] = std::move(key);
            }
            auto r = t->find(kv);
            if (r) visit(r);
        } else if (idx[step]) {
            Field key = x.val((idx_left[step] ? idx[step]->r : idx[step]->l).get());
            int ci = (idx_left[step] ? idx[step]->l : idx[step]->r)->col.ci;
            bool col_str = is_string(x.tabs[ti]->cols[ci].type);
            Field k2 = key;
            if (!key.null()) {
                /* integer columns compare numerically with string keys too */
                if (!col_str) { int v = key.integer(); if (v == NULLINT) return; k2 = Field::of(v); }
                else if (key.k == Field::INT) k2 = Field::of(key.str());
            }
            if (step == 0) {
                for (auto &row : x.tabs[ti]->rows) {
                    const Field &f = row->v[ci];
                    if (k2.null()) { if (!f.null()) continue; }
                    else if (f.null()) continue;
                    else if (!col_str) { if ((f.k == Field::INT ? f.i : f.integer()) != k2.i) continue; }
                    else { if (f.k == Field::STR ? f.s != k2.s : f.str() != k2.s) continue; }
                    visit(row);
                }
            } else {
                auto it = index[step].find(fkey(k2));
                if (it == index[step].end()) return;
                const std::vector<size_t> &rows = it->second;
                for (size_t r : rows) visit(x.tabs[ti]->rows[r]);
            }
        } else {
            for (auto &row : x.tabs[ti]->rows) visit(row);
        }
    };
    if (nt) rec(0);
    if (tabs) *tabs = std::move(x.tabs);
    return true;
}

bool resolve(Database *db, Query &q)
{
    for (auto &n : q.from) {
        if (!db->table(n)) return false;
        if (n == u"_Property" && q.where) return false;
    }
    if (q.kind == Query::SELECT) {
        bool has_star = q.star;
        for (auto &c : q.sel) if (c.star) { has_star = true; break; }
        if (has_star) {
            std::vector<ColRef> expanded;
            for (auto &c : q.sel) {
                if (c.star) {
                    for (size_t i = 0; i < q.from.size(); i++) {
                        Table *t = db->table(q.from[i]);
                        for (size_t ci = 0; ci < t->cols.size(); ci++) {
                            ColRef r; r.table = q.from[i]; r.name = t->cols[ci].name; r.ti = (int)i; r.ci = (int)ci;
                            expanded.push_back(r);
                        }
                    }
                } else {
                    if (!c.literal && !resolve_col(db, q, c)) return false;
                    expanded.push_back(c);
                }
            }
            if (q.star && expanded.empty()) {
                for (size_t i = 0; i < q.from.size(); i++) {
                    Table *t = db->table(q.from[i]);
                    for (size_t ci = 0; ci < t->cols.size(); ci++) {
                        ColRef r; r.table = q.from[i]; r.name = t->cols[ci].name; r.ti = (int)i; r.ci = (int)ci;
                        expanded.push_back(r);
                    }
                }
            }
            q.sel = std::move(expanded);
            q.star = false;
        } else for (auto &c : q.sel) if (!c.literal && !resolve_col(db, q, c)) return false;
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
    if (f.null()) {
        if (!(type & T_NULLABLE)) return E_DATATYPE_MISMATCH;
        r.v[c] = Field();
        return ERROR_SUCCESS;
    }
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
    q = tt::try_make_shared<Query>();
    if (!q) return 14 /* ERROR_OUTOFMEMORY */;
    Parser ps;
    ps.q = q.get();
    if (!tokenize(sql, ps.t) || !ps.parse()) return E_BAD_QUERY_SYNTAX;
    if (q->kind == Query::SELECT || q->kind == Query::UPDATE || q->kind == Query::DELETE || q->kind == Query::INSERT) {
        if (!resolve(db, *q)) return E_BAD_QUERY_SYNTAX;
        q->resolved = true;
    }
    if (q->kind == Query::CREATE) {
        if (db->table(q->from[0])) return E_BAD_QUERY_SYNTAX;
        for (size_t i = 0; i < q->create.size(); i++)
            for (size_t j = i + 1; j < q->create.size(); j++)
                if (q->create[i].name == q->create[j].name) return E_BAD_QUERY_SYNTAX;
        for (size_t i = 0; i < q->keys.size(); i++) {
            for (size_t j = i + 1; j < q->keys.size(); j++)
                if (q->keys[i] == q->keys[j]) return E_BAD_QUERY_SYNTAX;
            bool ok = false;
            for (auto &c : q->create) if (c.name == q->keys[i]) { ok = true; break; }
            if (!ok) return E_BAD_QUERY_SYNTAX;
        }
    }
    if ((q->kind == Query::DROP || q->kind == Query::ALTER) && !db->table(q->from[0])) return E_BAD_QUERY_SYNTAX;
    if (q->kind == Query::ALTER && !q->create.empty()) {
        Table *t = db->table(q->from[0]);
        if (t && t->col(q->create[0].name) >= 0) return E_BAD_QUERY_SYNTAX;
    }
    return ERROR_SUCCESS;
}

ustr type_string(int type)
{
    char b[16];
    bool nul = (type & T_NULLABLE) != 0;
    bool tmp = (type & T_TEMPORARY) != 0;
    if (is_binary(type)) snprintf(b, sizeof b, "%c0", nul ? 'V' : 'v');
    else if (is_string(type)) {
        char ch = tmp ? (nul ? 'G' : 'g') : ((type & T_LOCALIZABLE) ? (nul ? 'L' : 'l') : (nul ? 'S' : 's'));
        snprintf(b, sizeof b, "%c%d", ch, type & 0xFF);
    } else {
        char ch = tmp ? (nul ? 'J' : 'j') : (nul ? 'I' : 'i');
        snprintf(b, sizeof b, "%c%d", ch, (type & 0xFF) <= 2 ? 2 : 4);
    }
    return ustr(b, b + strlen(b));
}

bool sql_columns(Database *db, Query &q, std::vector<ustr> &names, std::vector<ustr> &types)
{
    if (q.kind == Query::CREATE) return true;
    if (q.kind != Query::SELECT) return false;
    for (auto &c : q.sel) {
        if (c.literal) { names.push_back(c.name); types.push_back(u"f0"); continue; }
        Table *t = db->table(q.from[c.ti]);
        if (!t) return false;
        names.push_back(t->cols[c.ci].name);
        types.push_back(type_string(t->cols[c.ci].type));
    }
    return true;
}
bool sql_is_select(const Query &q) { return q.kind == Query::SELECT; }
bool sql_single_table(Query &q, Table **t, Database *db)
{
    if (q.from.size() != 1) return false;
    *t = db->table(q.from[0]);
    return *t != nullptr;
}

UINT sql_execute_locked(Database *db, Query &q, const Record *params, std::vector<Ptr<Record>> *out)
{
    if (q.nparams && (!params || params->count() < (UINT)q.nparams) && q.kind != Query::SELECT) return E_BAD_QUERY_SYNTAX;
    if (q.resolved && !resolve(db, q)) return E_BAD_QUERY_SYNTAX;   /* tables of virtual views are rebuilt */
    switch (q.kind) {
    case Query::SELECT: {
        std::vector<std::vector<std::shared_ptr<Row>>> rows;
        std::vector<Table *> tabs;   /* looked up once: table() rebuilds a virtual table on every call */
        if (!select_rows(db, q, params, rows, &tabs)) return E_BAD_QUERY_SYNTAX;
        if (!q.order.empty()) {
            std::stable_sort(rows.begin(), rows.end(), [&](const auto &a, const auto &b) {
                for (auto &c : q.order) {
                    const Field &x = a[c.ti]->v[c.ci], &y = b[c.ti]->v[c.ci];
                    if (x.null() != y.null()) return x.null();
                    if (x.null()) continue;
                    Table *ot = tabs[c.ti];
                    if (is_string(ot->cols[c.ci].type) && !is_binary(ot->cols[c.ci].type)) {
                        uint32_t ix = db->intern(x.str()), iy = db->intern(y.str());
                        if (ix != iy) return ix < iy;
                    } else {
                        bool ok;
                        int r = fcmp(x, y, ok);
                        if (r) return r < 0;
                    }
                }
                return false;
            });
        }
        if (!out) return ERROR_SUCCESS;
        std::unordered_set<ustr> seen;
        for (auto &tu : rows) {
            Ptr<Record> rec(new (std::nothrow) Record(q.sel.size()));
            if (!rec) return 14 /* ERROR_OUTOFMEMORY */;
            for (size_t i = 0; i < q.sel.size(); i++) {
                const ColRef &c = q.sel[i];
                if (c.literal) { rec->f[i + 1] = Field::of(c.name); continue; }
                Table *t = tabs[c.ti];
                const Field &f = tu[c.ti]->v[c.ci];
                if (t->name == u"_Storages" && c.ci == 1) {
                    rec->f[i + 1] = f;
                } else if ((is_binary(t->cols[c.ci].type) || (t->name == u"_Streams" && c.ci == 1)) && !f.null()) {
                    Field s; s.k = Field::STREAM; s.s = f.s; s.blob = db->stream(f.s);
                    rec->f[i + 1] = s;
                } else rec->f[i + 1] = f;
            }
            if (q.from.size() == 1) { rec->table = tabs[0]; rec->row_keep = tu[0]; rec->row = tu[0].get(); }
            else {
                if (!tt::try_vec_grow(rec->join_rows, q.from.size())) return 14 /* ERROR_OUTOFMEMORY */;
                for (size_t j = 0; j < q.from.size(); j++) {
                    ustr jn;
                    if (!tt::try_str_reserve(jn, q.from[j].size())) return 14 /* ERROR_OUTOFMEMORY */;
                    jn = q.from[j];
                    rec->join_rows.push_back({ std::move(jn), tu[j] });
                }
            }
            if (q.distinct) {
                ustr dk;
                for (size_t i = 1; i < rec->f.size(); i++) encode_key_field(dk, rec->f[i]);
                if (seen.find(dk) != seen.end()) continue;
                if (!tt::try_hash_insert_probe(seen)) return 14 /* ERROR_OUTOFMEMORY */;
                seen.insert(std::move(dk));
            }
            if (!tt::try_vec_grow(*out, out->size() + 1)) return 14 /* ERROR_OUTOFMEMORY */;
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
        if (t->name == u"_Storages") {
            ustr name; std::shared_ptr<Blob> b;
            for (size_t i = 0; i < q.ins_cols.size(); i++) {
                Field f = param_or_const(q.values[i].get(), params);
                if (q.ins_cols[i].ci == 0) name = f.str();
                else if (f.k == Field::STREAM) b = f.blob;
            }
            if (name.empty() || name.size() > 31 || !b) return E_FUNCTION_FAILED;
            if (db->storage_exists(name) || ieq(name, SUMINFO_NAME)) return E_FUNCTION_FAILED;
            for (const auto &sn : db->stream_names())
                if (ieq(sn, name) || ieq(stream_encode(sn, false), name)) return E_FUNCTION_FAILED;
            for (const auto &kv : db->ext_streams)
                if (ieq(kv.first, name) || ieq(stream_encode(kv.first, false), name)) return E_FUNCTION_FAILED;
            Storage sub;
            if (!storage_open_blob(sub, b.get())) return E_FUNCTION_FAILED;
            db->set_storage(name, b);
            return ERROR_SUCCESS;
        }
        if (t->temporary && (t->name == u"_Tables" || t->name == u"_Columns")) return E_FUNCTION_FAILED;
        if (db->read_only && !q.temporary && !t->temporary) return E_FUNCTION_FAILED;   /* Win11: only TEMPORARY rows */
        auto r = tt::try_make_shared<Row>();
        if (!r || !tt::try_vec_grow(r->v, t->cols.size())) return 14 /* ERROR_OUTOFMEMORY */;
        r->v.resize(t->cols.size());
        for (size_t i = 0; i < q.ins_cols.size(); i++) {
            UINT e = store_field(db, t, *r, q.ins_cols[i].ci, param_or_const(q.values[i].get(), params));
            if (e) return E_FUNCTION_FAILED;
        }
        for (size_t c = 0; c < t->cols.size(); c++)
            if (!(t->cols[c].type & T_NULLABLE) && r->v[c].null()) return E_FUNCTION_FAILED;
        std::vector<Field> keys;
        if (!tt::try_vec_grow(keys, t->cols.size())) return 14 /* ERROR_OUTOFMEMORY */;
        for (size_t c = 0; c < t->cols.size(); c++) if (t->cols[c].type & T_KEY) {
            Field kf;
            kf.k = r->v[c].k; kf.i = r->v[c].i; kf.blob = r->v[c].blob;
            if (!tt::try_str_reserve(kf.s, r->v[c].s.size())) return 14 /* ERROR_OUTOFMEMORY */;
            kf.s = r->v[c].s;
            keys.push_back(std::move(kf));
        }
        if (t->find(keys)) return E_FUNCTION_FAILED;
        r->temporary = q.temporary || t->temporary;
        commit_streams(db, t, *r);
        if (!table_insert_row(db, *t, r)) return 14 /* ERROR_OUTOFMEMORY */;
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
        if (t->name == u"_Streams") {
            for (auto &tu : rows) {
                ustr name = tu[0]->v[0].str();
                for (size_t i = 0; i < q.set_cols.size(); i++) {
                    if (q.set_cols[i].ci == 1) {
                        Field f = param_or_const(q.values[i].get(), params);
                        if (f.k != Field::STREAM || !f.blob) return E_FUNCTION_FAILED;
                        db->set_stream(name, f.blob);
                    }
                }
            }
            return ERROR_SUCCESS;
        }
        bool touches_key = false;
        for (size_t i = 0; i < q.set_cols.size(); i++)
            if (t->cols[q.set_cols[i].ci].type & T_KEY) touches_key = true;
        /* a primary key changes: the rows as they were, for a failed UPDATE to leave the table unchanged.
         * Two rows with one key would fail like on Windows (and the index, one row per key, would hide one). */
        std::vector<std::vector<Field>> saved;
        const auto &keys = t->ensure_pk_cols();
        bool fast_pk = touches_key && !keys.empty() && !rows.empty() && t->pk_built &&
                       t->pk_index.size() == t->rows.size() && rows.size() <= t->rows.size() / 4 + 1;
        std::vector<ustr> old_pk;
        std::vector<size_t> upd_idx;
        DbAux *da = touches_key ? db_aux_get(db, true) : nullptr;
        TableAux *aux = aux_of_locked(da, t);
        std::vector<ustr> new_pk;
        if (touches_key) {
            if (aux) {
                if (!t->rows_dirty) {
                    if (!aux_fresh(*t, *aux)) { aux_reset(*aux); aux_stamp(*t, *aux); }
                } else if (!aux_fresh(*t, *aux)) {
                    aux_reset(*aux);
                    aux->full_dirty = true;
                }
            }
            if (!tt::try_vec_grow(saved, rows.size())) return 14 /* ERROR_OUTOFMEMORY */;
            for (auto &tu : rows) {
                std::vector<Field> sv;
                if (!tt::try_vec_grow(sv, tu[0]->v.size())) return 14 /* ERROR_OUTOFMEMORY */;
                for (const auto &fld : tu[0]->v) {
                    Field cf;
                    cf.k = fld.k; cf.i = fld.i; cf.blob = fld.blob;
                    if (!tt::try_str_reserve(cf.s, fld.s.size())) return 14 /* ERROR_OUTOFMEMORY */;
                    cf.s = fld.s;
                    sv.push_back(std::move(cf));
                }
                saved.push_back(std::move(sv));
            }
            if (aux && !aux->full_dirty && rows.size() <= TableAux::MAX_DISPLACED) {
                if (!tt::try_vec_grow(upd_idx, rows.size())) return 14 /* ERROR_OUTOFMEMORY */;
                for (auto &tu : rows) {
                    size_t idx = find_row_index(db, *t, aux, tu[0]);
                    if (idx == SIZE_MAX) { upd_idx.clear(); aux->full_dirty = true; aux->displaced.clear(); break; }
                    upd_idx.push_back(idx);
                }
            }
            if (fast_pk) {
                if (!tt::try_vec_grow(old_pk, rows.size()) || !tt::try_vec_grow(new_pk, rows.size()))
                    return 14 /* ERROR_OUTOFMEMORY */;
                for (auto &tu : rows) {
                    ustr k = encode_row_key(*tu[0], keys);
                    auto it = t->pk_index.find(k);
                    if (it != t->pk_index.end() && it->second.get() == tu[0].get()) t->pk_index.erase(it);
                    old_pk.push_back(std::move(k));
                }
            }
        }
        auto undo = [&] {
            if (!touches_key) return;
            for (size_t i = 0; i < rows.size(); i++) rows[i][0]->v = std::move(saved[i]);
            if (fast_pk) {
                for (const ustr &k : new_pk) t->pk_index.erase(k);
                for (size_t i = 0; i < rows.size(); i++) {
                    if (t->pk_index.find(old_pk[i]) == t->pk_index.end()) {
                        if (!tt::try_hash_insert_probe(t->pk_index)) {
                            t->invalidate_index();
                            break;
                        }
                        t->pk_index.emplace(std::move(old_pk[i]), rows[i][0]);
                    }
                }
            } else {
                t->invalidate_index();
            }
        };
        /* UPDATE parameters come first in the query, the WHERE parameters after them */
        for (auto &tu : rows)
            for (size_t i = 0; i < q.set_cols.size(); i++)
                if (store_field(db, t, *tu[0], q.set_cols[i].ci, param_or_const(q.values[i].get(), params))) {
                    undo();
                    return E_FUNCTION_FAILED;
                }
        if (touches_key) {
            if (fast_pk) {
                for (auto &tu : rows) {
                    ustr nk = encode_row_key(*tu[0], keys);
                    if (t->pk_index.find(nk) != t->pk_index.end()) { undo(); return E_FUNCTION_FAILED; }
                    ustr nk_idx;
                    if (!tt::try_str_reserve(nk_idx, nk.size())) { undo(); return 14 /* ERROR_OUTOFMEMORY */; }
                    nk_idx = nk;
                    if (!tt::try_hash_insert_probe(t->pk_index)) { undo(); return 14 /* ERROR_OUTOFMEMORY */; }
                    t->pk_index.emplace(std::move(nk_idx), tu[0]);
                    new_pk.push_back(std::move(nk));
                }
            } else {
                t->invalidate_index();
                if (!t->keys_unique()) { undo(); return E_FUNCTION_FAILED; }
            }
            if (aux) {
                if (!aux->full_dirty && !upd_idx.empty()) {
                    for (size_t idx : upd_idx) aux_mark_displaced(*aux, idx);
                } else if (!rows.empty()) {
                    aux->full_dirty = true;
                    aux->displaced.clear();
                }
                aux_stamp(*t, *aux);
            }
            if (!rows.empty()) t->mark_dirty(2);
        }
        for (auto &tu : rows) {
            for (size_t i = 0; i < q.set_cols.size(); i++) {
                size_t c = (size_t)q.set_cols[i].ci;
                if (is_string(t->cols[c].type) && !is_binary(t->cols[c].type) && !tu[0]->v[c].null())
                    db->intern(tu[0]->v[c].s);
            }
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
        if (t->name == u"_Storages") { for (auto &tu : rows) db->delete_storage(tu[0]->v[0].str()); return ERROR_SUCCESS; }
        if (rows.size() <= TableAux::MAX_DISPLACED && !t->ensure_pk_cols().empty()) {
            for (auto &tu : rows) {
                for (size_t c = 0; c < t->cols.size(); c++) if (is_binary(t->cols[c].type) && !tu[0]->v[c].null()) db->delete_stream(tu[0]->v[c].s);
                table_remove_row(db, *t, tu[0]);
            }
        } else {
            std::unordered_set<const Row *> gone;
            for (auto &tu : rows) {
                if (gone.find(tu[0].get()) == gone.end()) {
                    if (!tt::try_hash_insert_probe(gone)) return 14 /* ERROR_OUTOFMEMORY */;
                    gone.insert(tu[0].get());
                }
            }
            for (auto &tu : rows) {
                for (size_t c = 0; c < t->cols.size(); c++) if (is_binary(t->cols[c].type) && !tu[0]->v[c].null()) db->delete_stream(tu[0]->v[c].s);
                t->unindex_row(*tu[0]);
            }
            if (!gone.empty()) {
                t->rows.erase(std::remove_if(t->rows.begin(), t->rows.end(),
                                             [&](const std::shared_ptr<Row> &r) { return gone.count(r.get()) != 0; }),
                              t->rows.end());
                db_aux_drop_table(db, t);
            }
        }
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case Query::CREATE: {
        const ustr &n = q.from[0];
        if (db->table(n)) return E_BAD_QUERY_SYNTAX;
        std::unique_ptr<Table> t(new (std::nothrow) Table());
        if (!t || !tt::try_str_reserve(t->name, n.size()) || !tt::try_vec_grow(t->cols, q.create.size()))
            return 14 /* ERROR_OUTOFMEMORY */;
        t->name = n;
        for (const auto &c : q.create) {
            Column cc;
            if (!tt::try_str_reserve(cc.name, c.name.size())) return 14 /* ERROR_OUTOFMEMORY */;
            cc.name = c.name; cc.type = c.type;
            t->cols.push_back(std::move(cc));
        }
        bool all_temp = true;
        for (auto &c : t->cols) if (!(c.type & T_TEMPORARY)) all_temp = false;
        /* Mark primary keys and swap each nth PK into slot n (Windows MSI column-order rule) */
        for (size_t kidx = 0; kidx < q.keys.size(); kidx++) {
            int ci = t->col(q.keys[kidx]);
            if (ci < 0) return E_BAD_QUERY_SYNTAX;
            if (!all_temp && (t->cols[ci].type & T_TEMPORARY)) return E_FUNCTION_FAILED;
            t->cols[ci].type |= T_KEY;
            if ((size_t)ci != kidx && kidx < t->cols.size())
                std::swap(t->cols[kidx], t->cols[ci]);
        }
        t->temporary = all_temp;
        t->hold = q.hold ? 1 : 0;
        if (all_temp && !q.hold) return ERROR_SUCCESS;   /* unheld temp table is immediately freed */
        db->intern(n);
        for (auto &c : t->cols) db->intern(c.name);
        ustr n_tabs;
        if (!tt::try_str_reserve(n_tabs, n.size())) return 14 /* ERROR_OUTOFMEMORY */;
        n_tabs = n;
        if (!all_temp) {
            ustr n_order, n_cols;
            std::vector<Column> cols_copy;
            if (!tt::try_str_reserve(n_order, n.size()) ||
                !tt::try_str_reserve(n_cols, n.size()) ||
                !tt::try_vec_grow(cols_copy, t->cols.size()) ||
                !tt::try_vec_grow(db->table_order, db->table_order.size() + 1))
                return 14 /* ERROR_OUTOFMEMORY */;
            n_order = n; n_cols = n;
            for (const auto &c : t->cols) {
                Column cc;
                if (!tt::try_str_reserve(cc.name, c.name.size())) return 14 /* ERROR_OUTOFMEMORY */;
                cc.name = c.name; cc.type = c.type;
                cols_copy.push_back(std::move(cc));
            }
            size_t map_need = (db->columns.count(n) ? 0u : (sizeof(decltype(db->columns)::value_type) + 64u)) +
                              (db->tables.count(n) ? 0u : (sizeof(decltype(db->tables)::value_type) + 64u));
            if (map_need && !tt::try_alloc_probe(map_need)) return 14 /* ERROR_OUTOFMEMORY */;
            db->table_order.push_back(std::move(n_order));
            auto cit = db->columns.find(n_cols);
            if (cit != db->columns.end()) cit->second = std::move(cols_copy);
            else db->columns.emplace(std::move(n_cols), std::move(cols_copy));
        } else if (!db->tables.count(n)) {
            if (!tt::try_alloc_probe(sizeof(decltype(db->tables)::value_type) + 64u))
                return 14 /* ERROR_OUTOFMEMORY */;
        }
        auto tit = db->tables.find(n_tabs);
        if (tit != db->tables.end()) tit->second = std::move(t);
        else db->tables.emplace(std::move(n_tabs), std::move(t));
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case Query::DROP: {
        const ustr &n = q.from[0];
        Table *t = db->table(n);
        if (!t || t->name.empty() || n[0] == u'_') return E_BAD_QUERY_SYNTAX;
        for (auto &r : t->rows) for (size_t c = 0; c < t->cols.size(); c++) if (is_binary(t->cols[c].type) && !r->v[c].null()) db->delete_stream(r->v[c].s);
        db_aux_drop_table(db, t);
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
            Column new_col;
            if (!tt::try_str_reserve(new_col.name, q.create[0].name.size()) ||
                !tt::try_vec_grow(t->cols, t->cols.size() + 1))
                return 14 /* ERROR_OUTOFMEMORY */;
            new_col.name = q.create[0].name;
            new_col.type = q.create[0].type;
            for (auto &r : t->rows) {
                if (!tt::try_vec_grow(r->v, r->v.size() + 1)) return 14 /* ERROR_OUTOFMEMORY */;
            }
            bool upd_cols = !(q.create[0].type & T_TEMPORARY) && db->columns.count(t->name);
            std::vector<Column> cols_copy;
            if (upd_cols) {
                if (!tt::try_vec_grow(cols_copy, t->cols.size() + 1)) return 14 /* ERROR_OUTOFMEMORY */;
                for (const auto &c : t->cols) {
                    Column cc;
                    if (!tt::try_str_reserve(cc.name, c.name.size())) return 14 /* ERROR_OUTOFMEMORY */;
                    cc.name = c.name; cc.type = c.type;
                    cols_copy.push_back(std::move(cc));
                }
                Column cc;
                if (!tt::try_str_reserve(cc.name, new_col.name.size())) return 14 /* ERROR_OUTOFMEMORY */;
                cc.name = new_col.name; cc.type = new_col.type;
                cols_copy.push_back(std::move(cc));
            }
            t->cols.push_back(std::move(new_col));
            for (auto &r : t->rows) r->v.emplace_back();
            if (q.create[0].type & T_KEY) { t->invalidate_index(); db_aux_drop_table(db, t); }
            if (!(q.create[0].type & T_TEMPORARY)) {
                db->intern(q.create[0].name);
                if (upd_cols) db->columns.find(t->name)->second = std::move(cols_copy);
            }
            db->dirty = true;
        }
        if (q.hold) t->hold++;
        if (q.free_) {
            if (t->hold > 0) t->hold--;
            if (t->hold == 0) {
                if (t->temporary) {
                    db_aux_drop_table(db, t);
                    db->tables.erase(q.from[0]);
                } else {
                    for (size_t c = t->cols.size(); c-- > 0;) {
                        if (t->cols[c].type & T_TEMPORARY) {
                            t->cols.erase(t->cols.begin() + (ptrdiff_t)c);
                            for (auto &r : t->rows) if (c < r->v.size()) r->v.erase(r->v.begin() + (ptrdiff_t)c);
                        }
                    }
                    t->invalidate_index();
                    db_aux_drop_table(db, t);
                }
            }
        }
        return ERROR_SUCCESS;
    }
    }
    return E_BAD_QUERY_SYNTAX;
}

UINT sql_execute(Database *db, Query &q, const Record *params, std::vector<Ptr<Record>> *out)
{
    tt::SysvScopedLock l(db->lock);
    return sql_execute_locked(db, q, params, out);
}

UINT Database::run_locked(const ustr &sql, const Record *params, std::vector<Ptr<Record>> *out)
{
    std::shared_ptr<Query> q;
    UINT r = sql_prepare(this, sql, q);
    if (r) return r;
    return sql_execute_locked(this, *q, params, out);
}

UINT Database::run(const ustr &sql, const Record *params, std::vector<Ptr<Record>> *out)
{
    tt::SysvScopedLock l(lock);
    return run_locked(sql, params, out);
}

/* MsiViewModify */
UINT view_modify(View *v, int mode, Record *rec)
{
    Database *db = v->db.get();
    tt::SysvScopedLock l(db->lock);
    v->last_error = 0;
    v->last_error_col = -1;
    Table *t = nullptr;
    Query &q = *v->q;
    if (!sql_single_table(*v->q, &t, db)) {
        /* Joined views only support REFRESH and UPDATE of fetched records (non-key columns). */
        if (rec->join_rows.size() != q.from.size() || (mode != 0 && mode != 2)) return E_FUNCTION_FAILED;
        for (size_t j = 0; j < q.from.size(); j++)
            if (rec->join_rows[j].first != q.from[j] || !rec->join_rows[j].second) return E_FUNCTION_FAILED;
        if (mode == 0) {
            for (size_t i = 0; i < q.sel.size() && i + 1 < rec->f.size(); i++) {
                if (q.sel[i].literal) { rec->f[i + 1] = Field::of(q.sel[i].name); continue; }
                int ti = q.sel[i].ti, ci = q.sel[i].ci;
                if (ti < 0 || (size_t)ti >= rec->join_rows.size() || ci < 0) return E_FUNCTION_FAILED;
                const auto &jr = rec->join_rows[ti];
                if ((size_t)ci >= jr.second->v.size()) return E_FUNCTION_FAILED;
                rec->f[i + 1] = jr.second->v[ci];
            }
            return ERROR_SUCCESS;
        }
        /* mode == 2: UPDATE — look up tables fresh under db->lock, reject virtual tables and PK changes */
        std::vector<Table *> jtabs(q.from.size(), nullptr);
        for (size_t j = 0; j < q.from.size(); j++) {
            Table *jt = db->table(q.from[j]);
            if (!jt || (!jt->name.empty() && jt->name[0] == u'_') ||
                (db->read_only && !jt->temporary && !rec->join_rows[j].second->temporary))
                return E_FUNCTION_FAILED;
            jtabs[j] = jt;
        }
        for (size_t i = 0; i < q.sel.size() && i + 1 < rec->f.size(); i++) {
            if (q.sel[i].literal || q.sel[i].ci < 0) continue;
            int ti = q.sel[i].ti, ci = q.sel[i].ci;
            if (ti < 0 || (size_t)ti >= jtabs.size()) return E_FUNCTION_FAILED;
            Table *jt = jtabs[ti];
            Row *jr = rec->join_rows[ti].second.get();
            if ((size_t)ci >= jt->cols.size() || (size_t)ci >= jr->v.size()) return E_FUNCTION_FAILED;
            if (jt->cols[ci].type & T_KEY) {
                Row probe = *jr;
                if (store_field(db, jt, probe, ci, rec->f[i + 1])) return E_FUNCTION_FAILED;
                if (probe.v[ci].str() != jr->v[ci].str() ||
                    probe.v[ci].null() != jr->v[ci].null())
                    return E_FUNCTION_FAILED;
            }
        }
        for (size_t i = 0; i < q.sel.size() && i + 1 < rec->f.size(); i++) {
            if (q.sel[i].literal || q.sel[i].ci < 0) continue;
            int ti = q.sel[i].ti, ci = q.sel[i].ci;
            Table *jt = jtabs[ti];
            Row *jr = rec->join_rows[ti].second.get();
            if (store_field(db, jt, *jr, ci, rec->f[i + 1])) return E_FUNCTION_FAILED;
            if (is_string(jt->cols[ci].type) && !is_binary(jt->cols[ci].type) && !jr->v[ci].null())
                db->intern(jr->v[ci].s);
            commit_streams(db, jt, *jr);
        }
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    for (const auto &c : q.sel)
        if (!c.literal && (c.ci < 0 || (size_t)c.ci >= t->cols.size())) return E_FUNCTION_FAILED;
    bool streams = t->name == u"_Streams";
    bool storages = t->name == u"_Storages";
    auto to_rec_field = [&](int ci, const Field &f) -> Field {
        if (storages && ci == 1) return f;
        if ((is_binary(t->cols[ci].type) || (streams && ci == 1)) && !f.null()) {
            Field s; s.k = Field::STREAM; s.s = f.s; s.blob = db->stream(f.s);
            return s;
        }
        return f;
    };
    /* the record's fields map to the selected columns */
    auto to_row = [&](Row &r) -> UINT {
        for (size_t i = 0; i < q.sel.size() && i + 1 < rec->f.size(); i++) {
            if (q.sel[i].literal || q.sel[i].ci < 0) continue;
            const Field &f = rec->f[i + 1];
            Field ff = f;
            if (f.k == Field::STREAM && !f.blob) {
                /* a stream field fetched from this database: its data */
                ff.blob = db->stream(f.s);
                if (!ff.blob) ff = Field();
            }
            UINT e = store_field(db, t, r, q.sel[i].ci, ff);
            if (e) { v->last_error = 2 /* MSIDBERROR_REQUIRED */; v->last_error_col = q.sel[i].ci; return e; }
        }
        return ERROR_SUCCESS;
    };
    auto first_key_col = [&]() -> int {
        for (size_t c = 0; c < t->cols.size(); c++) if (t->cols[c].type & T_KEY) return (int)c;
        return -1;
    };
    auto keys_of = [&](Row &r, std::vector<Field> &k) -> bool {
        k.clear();
        if (!tt::try_vec_grow(k, t->cols.size())) return false;
        for (size_t c = 0; c < t->cols.size(); c++) if (t->cols[c].type & T_KEY) {
            Field kf;
            kf.k = r.v[c].k; kf.i = r.v[c].i; kf.blob = r.v[c].blob;
            if (!tt::try_str_reserve(kf.s, r.v[c].s.size())) return false;
            kf.s = r.v[c].s;
            k.push_back(std::move(kf));
        }
        return true;
    };
    /* a record this table's view fetched. rec->table may dangle (a virtual table rebuilt, a table dropped) and a new
     * table reuse its address: the row's width is checked too, so key and field indexes stay inside it */
    auto own_row = [&]() { return rec->row && rec->table == t && rec->row->v.size() == t->cols.size(); };
    auto keys_selected = [&]() { for (size_t c = 0; c < t->cols.size(); c++) if (t->cols[c].type & T_KEY) { bool s = false; for (auto &x : q.sel) if (x.ci == (int)c) s = true; if (!s) return false; } return true; };
    switch (mode) {
    case 0: {   /* MSIMODIFY_REFRESH */
        if (!rec->row) return E_FUNCTION_FAILED;
        for (size_t i = 0; i < q.sel.size() && i + 1 < rec->f.size(); i++) {
            if (q.sel[i].literal) { rec->f[i + 1] = Field::of(q.sel[i].name); continue; }
            if ((size_t)q.sel[i].ci >= rec->row->v.size()) return E_FUNCTION_FAILED;
            rec->f[i + 1] = to_rec_field(q.sel[i].ci, rec->row->v[q.sel[i].ci]);
        }
        return ERROR_SUCCESS;
    }
    case 1: case 7: case 3: case 4: case 5: {   /* INSERT, INSERT_TEMPORARY, ASSIGN, REPLACE, MERGE */
        if (streams || storages) {
            if (db->read_only) return E_FUNCTION_FAILED;
            ustr name;
            std::shared_ptr<Blob> b;
            for (size_t i = 0; i < q.sel.size() && i + 1 < rec->f.size(); i++) {
                if (q.sel[i].literal || q.sel[i].ci < 0) continue;
                const Field &f = rec->f[i + 1];
                if (q.sel[i].ci == 0) name = f.str();
                else if (q.sel[i].ci == 1) {
                    if (f.k == Field::STREAM) b = f.blob ? f.blob : db->stream(f.s);
                    else if (f.k == Field::STORAGE) {
                        if (f.blob) b = f.blob;
                        else {
                            auto it = db->new_storages.find(f.s);
                            if (it != db->new_storages.end()) b = it->second;
                        }
                    }
                }
            }
            if (name.empty() || !b) return E_FUNCTION_FAILED;
            if (streams) {
                bool exists = db->stream_exists(name);
                if (exists) {
                    if (mode == 1 || mode == 7) return E_FUNCTION_FAILED;
                    if (mode == 5) return ERROR_SUCCESS;
                } else if (mode == 4) {
                    return E_FUNCTION_FAILED;
                }
                db->set_stream(name, b);
                return ERROR_SUCCESS;
            }
            if (name.size() > 31 || ieq(name, SUMINFO_NAME)) return E_FUNCTION_FAILED;
            bool exists = db->storage_exists(name);
            if (exists) {
                if (mode == 1 || mode == 7) return E_FUNCTION_FAILED;
                if (mode == 5) return ERROR_SUCCESS;
            } else if (mode == 4) {
                return E_FUNCTION_FAILED;
            }
            for (const auto &sn : db->stream_names())
                if (ieq(sn, name) || ieq(stream_encode(sn, false), name)) return E_FUNCTION_FAILED;
            for (const auto &kv : db->ext_streams)
                if (ieq(kv.first, name) || ieq(stream_encode(kv.first, false), name)) return E_FUNCTION_FAILED;
            Storage sub;
            if (!storage_open_blob(sub, b.get())) return E_FUNCTION_FAILED;
            db->set_storage(name, b);
            return ERROR_SUCCESS;
        }
        if (db->read_only && mode != 7 && !t->temporary) return E_FUNCTION_FAILED;
        if (mode == 4 && (db->virtual_table(t->name) || !own_row())) return E_FUNCTION_FAILED;   /* REPLACE: a fetched record (Win11 26100) */
        auto r = tt::try_make_shared<Row>();
        if (!r || !tt::try_vec_grow(r->v, t->cols.size())) return 14 /* ERROR_OUTOFMEMORY */;
        r->v.resize(t->cols.size());
        if (to_row(*r)) return E_FUNCTION_FAILED;
        std::vector<Field> rkeys;
        if (!keys_of(*r, rkeys)) return 14 /* ERROR_OUTOFMEMORY */;
        auto old = t->find(rkeys);
        if (old) {
            if (mode == 1 || mode == 7) return E_FUNCTION_FAILED;   /* no MsiViewGetError report: that is the validations' (Win11 26100) */
            if (mode == 5) {   /* MERGE: fails when non-key data differ */
                for (size_t c = 0; c < t->cols.size(); c++) if (!(t->cols[c].type & T_KEY) && old->v[c].str() != r->v[c].str() && !is_binary(t->cols[c].type)) return E_FUNCTION_FAILED;
                return ERROR_SUCCESS;
            }
            if (mode == 3) {
                for (size_t c = 0; c < t->cols.size(); c++)
                    if (!(t->cols[c].type & T_NULLABLE) && r->v[c].null()) {
                        v->last_error = 2 /* MSIDBERROR_REQUIRED */; v->last_error_col = (int)c;
                        return E_FUNCTION_FAILED;
                    }
                old->v = std::move(r->v);
            } else if (to_row(*old)) return E_FUNCTION_FAILED;
            commit_streams(db, t, *old);
            rec->row = old.get(); rec->row_keep = old; rec->table = t;
        } else {
            if (mode == 4) return E_FUNCTION_FAILED;   /* REPLACE needs an existing row */
            for (size_t c = 0; c < t->cols.size(); c++)
                if (!(t->cols[c].type & T_NULLABLE) && r->v[c].null()) {
                    v->last_error = 2 /* MSIDBERROR_REQUIRED */; v->last_error_col = (int)c;
                    return E_FUNCTION_FAILED;
                }
            r->temporary = mode == 7 || t->temporary;
            commit_streams(db, t, *r);
            if (!table_insert_row(db, *t, r)) return 14 /* ERROR_OUTOFMEMORY */;
            rec->row = r.get(); rec->row_keep = r; rec->table = t;
        }
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case 2: {   /* UPDATE: a fetched record, keys unchanged */
        /* a virtual table is a throwaway build: own_row() would pass or fail by heap address reuse */
        if (db->virtual_table(t->name) || !own_row()) return E_FUNCTION_FAILED;
        if (db->read_only && !t->temporary && !rec->row->temporary) return E_FUNCTION_FAILED;
        Row probe;
        probe.temporary = rec->row->temporary;
        if (!tt::try_vec_grow(probe.v, rec->row->v.size())) return 14 /* ERROR_OUTOFMEMORY */;
        for (const auto &fld : rec->row->v) {
            Field cf;
            cf.k = fld.k; cf.i = fld.i; cf.blob = fld.blob;
            if (!tt::try_str_reserve(cf.s, fld.s.size())) return 14 /* ERROR_OUTOFMEMORY */;
            cf.s = fld.s;
            probe.v.push_back(std::move(cf));
        }
        if (to_row(probe)) return E_FUNCTION_FAILED;
        std::vector<Field> pkeys;
        if (!keys_of(probe, pkeys)) return 14 /* ERROR_OUTOFMEMORY */;
        if (!pkeys.empty() && t->find(pkeys).get() != rec->row) return E_FUNCTION_FAILED;
        if (to_row(*rec->row)) return E_FUNCTION_FAILED;
        commit_streams(db, t, *rec->row);
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case 6: {   /* DELETE */
        if (streams || storages) {   /* rebuilt on each lookup: the record's Name field says which one goes */
            if (db->read_only) return E_FUNCTION_FAILED;
            for (size_t i = 0; i < q.sel.size() && i + 1 < rec->f.size(); i++) {
                if (q.sel[i].literal || q.sel[i].ci != 0) continue;
                ustr name = rec->f[i + 1].str();
                if (name.empty() || !(streams ? db->stream_exists(name) : db->storage_exists(name))) return E_FUNCTION_FAILED;
                if (streams) db->delete_stream(name); else db->delete_storage(name);
                return ERROR_SUCCESS;
            }
            return E_FUNCTION_FAILED;
        }
        if (db->virtual_table(t->name)) return E_FUNCTION_FAILED;   /* _Tables, _Columns, _Property: see UPDATE */
        /* a record fetched from another table: its row has other key columns (read past its fields) */
        if (rec->row && !own_row()) return E_FUNCTION_FAILED;
        std::shared_ptr<Row> r = rec->row ? rec->row_keep : nullptr;
        if (!r) {
            Row probe;
            if (!tt::try_vec_grow(probe.v, t->cols.size())) return 14 /* ERROR_OUTOFMEMORY */;
            probe.v.resize(t->cols.size());
            if (!keys_selected() || to_row(probe)) return E_FUNCTION_FAILED;
            std::vector<Field> pkeys;
            if (!keys_of(probe, pkeys)) return 14 /* ERROR_OUTOFMEMORY */;
            r = t->find(pkeys);
        }
        if (!r) return E_FUNCTION_FAILED;
        if (db->read_only && !t->temporary && !r->temporary) return E_FUNCTION_FAILED;
        table_remove_row(db, *t, r);
        db->dirty = true;
        return ERROR_SUCCESS;
    }
    case -1: {  /* SEEK */
        if (rec->count() < q.sel.size()) return E_INVALID_DATA;
        Row probe;
        if (!tt::try_vec_grow(probe.v, t->cols.size())) return 14 /* ERROR_OUTOFMEMORY */;
        probe.v.resize(t->cols.size());
        if (!keys_selected() || to_row(probe)) return E_FUNCTION_FAILED;
        std::vector<Field> pkeys;
        if (!keys_of(probe, pkeys)) return 14 /* ERROR_OUTOFMEMORY */;
        auto r = t->find(pkeys);
        if (!r) return E_FUNCTION_FAILED;
        for (size_t i = 0; i < q.sel.size() && i + 1 < rec->f.size(); i++)
            rec->f[i + 1] = q.sel[i].literal ? Field::of(q.sel[i].name) : to_rec_field(q.sel[i].ci, r->v[q.sel[i].ci]);
        rec->row = r.get(); rec->row_keep = r; rec->table = t;
        return ERROR_SUCCESS;
    }
    case 8: case 9: case 10: case 11: {  /* VALIDATE, VALIDATE_NEW, VALIDATE_FIELD, VALIDATE_DELETE */
        /* Win11 26100: VALIDATE, VALIDATE_NEW and VALIDATE_DELETE without a _Validation table fail without an error
         * report; with one, a record the view did not fetch validates like a fetched one */
        if (mode != 10 && !db->table(u"_Validation")) return E_FUNCTION_FAILED;
        Row probe;
        if (!tt::try_vec_grow(probe.v, t->cols.size())) return 14 /* ERROR_OUTOFMEMORY */;
        probe.v.resize(t->cols.size());
        if (to_row(probe)) return E_INVALID_DATA;
        if (mode == 9 /* VALIDATE_NEW */) {
            std::vector<Field> pkeys;
            if (!keys_of(probe, pkeys)) return 14 /* ERROR_OUTOFMEMORY */;
            if (t->find(pkeys)) {
                v->last_error = 1 /* MSIDBERROR_DUPLICATEKEY */;
                v->last_error_col = first_key_col();
                return E_INVALID_DATA;
            }
        }
        if (mode == 8 || mode == 9) {
            for (size_t c = 0; c < t->cols.size(); c++) {
                if (!(t->cols[c].type & T_NULLABLE) && probe.v[c].null()) {
                    v->last_error = 2 /* MSIDBERROR_REQUIRED */;
                    v->last_error_col = (int)c;
                    return E_INVALID_DATA;
                }
            }
        }
        return ERROR_SUCCESS;
    }
    }
    return ERROR_INVALID_PARAMETER;
}

} // namespace msi
