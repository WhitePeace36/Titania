/*
 * INI files (kernel32): Get/WritePrivateProfileString, -Int, -Section, -SectionNames, -Struct and
 * the win.ini variants (Get/WriteProfileString, GetProfileInt), ANSI and Unicode.
 *
 * Windows semantics kept here:
 *   - a file name without a path is in the Windows directory; others are resolved like CreateFile;
 *   - sections and keys match case-insensitively; values are trimmed and lose one pair of
 *     matching surrounding quotes; the default loses trailing blanks;
 *   - NULL section / key list the section names / keys as a double-NUL-terminated list, and a
 *     too-small buffer returns size - 2 (lists) or size - 1 (values);
 *   - writing a NULL value deletes the key, a NULL key deletes the section;
 *   - the file keeps its encoding (ANSI/UTF-8, UTF-8 with BOM, UTF-16LE/BE with BOM), comments,
 *     blank lines and line ends; a changed key keeps its spelling and the blanks around '='; new
 *     lines end in CRLF, a new section follows the last line directly (no blank line), new files
 *     are ANSI (UTF-8) text;
 *   - a NULL section fails (ERROR_FILE_NOT_FOUND; all NULL is the cache flush, FALSE);
 *   - Struct values are hex bytes followed by a checksum byte (the sum of the bytes).
 *   - a write keeps the file exclusively from its read to its end (Windows locks the .ini file too), so that
 *     two processes writing different keys both keep theirs; a write that fails leaves the file as it was;
 *   - a write waits without limit while another handle has locked any part of the file (LockFile).
 * Parsed files are cached per path for reading and revalidated by size and change time. A write reads the bytes anew and
 * changes only those of its lines: what another program wrote meanwhile is never overwritten with something remembered.
 */
#include "file_internal.h"
#include "nls.h"
#include "util/reg_list.h"
#include "codepage.h"
#include "timezones.h"
#include "util/fd_io.h"
#include "util/file_save.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/rwlock.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include <limits.h>
#include <new>

namespace {
template <class U>
struct TrySharedAlloc {
    using value_type = U;
    void *buf;
    explicit TrySharedAlloc(void *b) noexcept : buf(b) {}
    template <class V> TrySharedAlloc(const TrySharedAlloc<V> &o) noexcept : buf(o.buf) {}
    U *allocate(size_t n) noexcept {
        static_assert(sizeof(U) <= 64, "shared_ptr control block exceeds 64 bytes");
        static_assert(alignof(U) <= alignof(void *), "shared_ptr control block over-aligned");
        return n == 1 ? static_cast<U *>(buf) : nullptr;
    }
    void deallocate(U *p, size_t) noexcept { free(p); }
    template <class V> bool operator==(const TrySharedAlloc<V> &o) const noexcept { return buf == o.buf; }
    template <class V> bool operator!=(const TrySharedAlloc<V> &o) const noexcept { return buf != o.buf; }
};
template <class T, class... Args>
std::shared_ptr<T> try_shared(Args &&...args) noexcept {
    void *cb = malloc(64);
    if (!cb) return nullptr;
    T *p = new (std::nothrow) T(std::forward<Args>(args)...);
    if (!p) { free(cb); return nullptr; }
    return std::shared_ptr<T>(p, std::default_delete<T>(), TrySharedAlloc<char>(cb));
}
}
#include <sys/stat.h>
#include <wctype.h>
#include <atomic>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

uint64_t tt_reg_generation(void);   /* src/registry.cpp: moves with every write to the registry */

typedef std::u16string ws;

namespace {
enum enc { ENC_ANSI, ENC_UTF8_BOM, ENC_UTF16, ENC_UTF16BE, ENC_UTF8 };   /* ENC_UTF8: no BOM, written by an earlier Titania */
/* valid UTF-8 with at least one multi-byte sequence (overlongs, surrogates and > U+10FFFF are not) */
static bool utf8_nonascii(std::string_view d)
{
    bool multi = false;
    for (size_t i = 0; i < d.size();) {
        unsigned char c = (unsigned char)d[i];
        if (c < 0x80) {
            uint64_t w;   /* eight at once: every write of a file without a BOM comes here */
            for (i++; i + 8 <= d.size() && (memcpy(&w, &d[i], 8), !(w & 0x8080808080808080ull)); i += 8) {}
            continue;
        }
        size_t n = c >= 0xC2 && c <= 0xDF ? 2 : c >= 0xE0 && c <= 0xEF ? 3 : c >= 0xF0 && c <= 0xF4 ? 4 : 0;
        if (!n || i + n > d.size()) return false;
        for (size_t k = 1; k < n; k++) if (((unsigned char)d[i + k] & 0xC0) != 0x80) return false;
        unsigned char c1 = (unsigned char)d[i + 1];
        if ((c == 0xE0 && c1 < 0xA0) || (c == 0xED && c1 >= 0xA0) || (c == 0xF0 && c1 < 0x90) || (c == 0xF4 && c1 >= 0x90)) return false;
        multi = true; i += n;
    }
    return multi;
}
/* kind: 0 other, 1 [section], 2 key=value */
struct ini_line { int kind = 0; ws name, value; bool has_eq = true; };
struct ini_sec_index {
    int begin = -1, end = -1, last_key_end = -1;
    std::unordered_map<ws, int> first_key;      /* upcase key -> first kind==2 line in [begin, end) */
    std::unordered_map<ws, int> first_eq_key;   /* upcase key -> first kind==2 && has_eq line */
};
struct ini_file {
    std::vector<ini_line> lines; enc encoding = ENC_ANSI;
    off_t size = -1; struct timespec ctime = {}; ino_t ino = 0; bool exists = false;
    bool indexed = false;
    std::unordered_map<ws, ini_sec_index> sec_map;
};
struct IniEntry {
    pthread_mutex_t io_mu = PTHREAD_MUTEX_INITIALIZER;   /* serializes per-file miss reloads & writes off ini_rwlock */
    std::shared_ptr<const ini_file> snap;                /* immutable indexed snapshot; accessed under ini_rwlock */
    uint64_t flush_gen = 0;                              /* bumped under ini_rwlock on flush/write invalidation */
    std::atomic<uint64_t> last_use{0};
    ~IniEntry() { pthread_mutex_destroy(&io_mu); }
};
}
static pthread_rwlock_t ini_rwlock = PTHREAD_RWLOCK_INITIALIZER;
static constexpr size_t INI_CACHE_MAX = 64;
static std::unordered_map<std::string, std::shared_ptr<IniEntry>> ini_cache;
static std::atomic<uint64_t> ini_tick{1};

static ws upcase_ws(const ws &s)
{
    ws r(s.size(), u'\0');
    for (size_t i = 0; i < s.size(); i++) r[i] = tt_upcase16(s[i]);
    return r;
}

template <class C> static std::basic_string_view<C> trim_view(std::basic_string_view<C> s)
{
    using U = std::make_unsigned_t<C>;
    size_t a = 0, b = s.size();
    while (a < b && (U)s[a] > 0 && (U)s[a] <= (U)' ') a++;
    while (b > a && (U)s[b - 1] > 0 && (U)s[b - 1] <= (U)' ') b--;
    return s.substr(a, b - a);
}
static ws trim(const ws &s) { return ws(trim_view(std::u16string_view(s))); }
static bool ieq(const ws &a, const ws &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) if (tt_upcase16(a[i]) != tt_upcase16(b[i])) return false;
    return true;
}
static ws from_w(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }
static bool safe_from_w(const WCHAR *s, ws &out)
{
    out.clear();
    if (!s) return true;
    size_t len = 0, bytes = 0;
    if (!tt_peek_len(s, &len) || !tt::checked_mul(len, sizeof(WCHAR), &bytes)) return false;
    if (!len) return true;
    char16_t *tmp = (char16_t *)malloc(bytes);
    if (!tmp) return false;
    if (!tt_peek_copy(tmp, s, bytes)) { free(tmp); return false; }
    out.assign(tmp, len);
    free(tmp);
    return true;
}
static bool safe_from_a(const char *s, ws &out)
{
    out.clear();
    if (!s) return true;
    size_t len = 0;
    if (!tt_peek_len(s, &len) || len == SIZE_MAX) return false;
    char *tmp = (char *)malloc(len + 1u);
    if (!tmp) return false;
    if (len && !tt_peek_copy(tmp, s, len)) { free(tmp); return false; }
    tmp[len] = '\0';
    WCHAR *w = tt_acp2w(tmp, -1);
    free(tmp);
    if (!w) return false;
    out.assign((const char16_t *)w);
    free(w);
    return true;
}
static bool safe_list_w(const WCHAR *list, tt::TryBuf &out)
{
    out = tt::TryBuf();
    if (!list) return true;
    const WCHAR *p = list;
    for (;;) {
        size_t n = 0, n1 = 0, bytes = 0;
        if (!tt_peek_len(p, &n) || !tt::checked_add(n, (size_t)1, &n1) ||
            !tt::checked_mul(n1, sizeof(WCHAR), &bytes))
            return false;
        WCHAR chunk[512];
        size_t pos = 0;
        while (pos < n) {
            size_t take = std::min<size_t>(n - pos, 512u);
            if (!tt_peek_copy(chunk, p + pos, take * sizeof(WCHAR)) || !out.append(chunk, take * sizeof(WCHAR)))
                return false;
            pos += take;
        }
        WCHAR nul = 0;
        if (!out.append(&nul, sizeof(WCHAR))) return false;
        if (n == 0) return true;
        p += n + 1;
    }
}
static bool safe_list_a(const char *list, ws &out)
{
    out.clear();
    if (!list) return true;
    const char *p = list;
    for (;;) {
        size_t n = 0;
        if (!tt_peek_len(p, &n) || n == SIZE_MAX) return false;
        if (n == 0) { out += u'\0'; return true; }
        char *seg = (char *)malloc(n + 1u);
        if (!seg) return false;
        if (!tt_peek_copy(seg, p, n)) { free(seg); return false; }
        seg[n] = '\0';
        WCHAR *w = tt_acp2w(seg, -1);
        free(seg);
        if (!w) return false;
        out.append((const char16_t *)w);
        free(w);
        out += u'\0';
        p += n + 1;
    }
}

/* The file as Windows opens it: writes with GENERIC_READ | GENERIC_WRITE sharing read and write
 * (through kernel32), reads with GENERIC_READ sharing read, write and delete; a program holding the
 * file open without sharing gets ERROR_SHARING_VIOLATION (reads then see no file). A read only checks
 * the share modes (share.cpp) instead of opening the file: no lock file, no handle, a cached parse
 * while size and change time stay. A write changes the file in place (identity, attributes, links stay). */
namespace {
typedef HANDLE (WINAPI *cf_t)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *rf_t)(HANDLE, void *, DWORD, DWORD *, void *);
typedef BOOL (WINAPI *h_t)(HANDLE);
enum { FILE_SHARE_RW_ = 3 };
template <class F> F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }
struct ini_handle {   /* a file open for writing, with its lock */
    HANDLE h = INVALID_HANDLE_VALUE;
    tt_save_lock lk;
    ~ini_handle() { lk.unlock(); if (h != INVALID_HANDLE_VALUE) k32<h_t>("CloseHandle")(h); }
};
}

/* Windows path of the file (a bare name is in the Windows directory) and the cache key (host path) */
static ws win_path(const ws &name)
{
    if (name.find_first_of(u"\\/:") == ws::npos) return u"C:\\windows\\" + name;
    return name;
}
static std::string cache_key(const ws &full)
{
    typedef DWORD (WINAPI *gfpn_t)(LPCWSTR, DWORD, LPWSTR, LPWSTR *);
    static gfpn_t gfpn = (gfpn_t)tt_builtin_lookup("kernel32", "GetFullPathNameW");
    ws abs = full;
    if (gfpn) {
        WCHAR buf[1024];
        DWORD n = gfpn((LPCWSTR)full.c_str(), 1024, buf, nullptr);
        if (n > 0 && n < 1024) {
            abs.assign((const char16_t *)buf, n);
        } else if (n >= 1024) {
            std::vector<WCHAR> big;
            for (int tries = 0; tries < 4 && n > 0; tries++) {
                size_t need = (size_t)n + 1u;
                if (need > (size_t)UINT32_MAX || !tt::try_vec_grow(big, need)) break;
                big.resize(need);
                DWORD n2 = gfpn((LPCWSTR)full.c_str(), (DWORD)big.size(), big.data(), nullptr);
                if (n2 > 0 && n2 < big.size()) { abs.assign((const char16_t *)big.data(), n2); break; }
                if (n2 < big.size()) break;
                n = n2;
            }
        }
    }
    tt::U8 u((const WCHAR *)abs.c_str());
    char *p = tt_win_to_unix(u.c_str());
    std::string r = p ? p : "";
    free(p);
    return r;
}

static ini_line make_line(const ws &raw)
{
    ini_line l;
    ws t = trim(raw);
    if (!t.empty() && t[0] == u'[') {
        size_t close = t.find(u']');
        l.kind = 1; l.name = trim(t.substr(1, close == ws::npos ? ws::npos : close - 1));
    } else if (!t.empty() && t[0] != u';') {
        size_t eq = t.find(u'=');
        l.kind = 2;
        l.name = trim(eq == ws::npos ? t : t.substr(0, eq));
        l.value = eq == ws::npos ? ws() : trim(t.substr(eq + 1));
        l.has_eq = eq != ws::npos;
    }
    return l;
}
/* f(start, end, next line) for the lines of d, which end in CR LF, LF or a lone CR; true ends the walk */
template <class C, class F> static void each_line(std::basic_string_view<C> d, F f)
{
    size_t nl = d.find(C('\n'));
    for (size_t i = 0; i < d.size();) {
        if (nl < i) nl = d.find(C('\n'), i);
        size_t e = std::min(nl, d.size()), next = std::min(e + 1, d.size()), cr = d.substr(i, e - i).find(C('\r'));
        if (cr != d.npos) { e = i + cr; next = e + 1 == nl ? nl + 1 : e + 1; }
        if (f(i, e, next)) return;
        i = next;
    }
}
/* text of the file, which is UTF-16 or bytes (utf8: UTF-8, else the ANSI code page), and back */
static ws decode(std::u16string_view s, bool) { return ws(s); }
static ws decode(std::string_view s, bool utf8) { return utf8 ? tt_utf8_to_u16(s.data(), s.size()) : tt_acp_to_u16(s.data(), s.size()); }
static void put(ws &out, const ws &s, bool) { out += s; }
static void put(std::string &out, const ws &s, bool utf8) { out += utf8 ? tt_u16_to_utf8(s) : tt_u16_to_acp(s); }
template <class C> static void parse_lines(ini_file &f, std::basic_string_view<C> d)
{
    f.lines.clear();
    f.indexed = false;
    f.sec_map.clear();
    bool utf8 = f.encoding == ENC_UTF8_BOM || f.encoding == ENC_UTF8;
    each_line(d, [&](size_t i, size_t e, size_t) { f.lines.push_back(make_line(decode(d.substr(i, e - i), utf8))); return false; });
}
static void parse(ini_file &f, const ws &text) { parse_lines(f, std::u16string_view(text)); }
/* an 8-bit file (without a BOM the ANSI code page, as on Windows, or UTF-8 with a BOM) */
static void parse_bytes(ini_file &f, const char *d, size_t n) { parse_lines(f, std::string_view(d, n)); }
/* open the file for reading and writing, created if missing, and wait until no other handle has a range of it locked, also
 * one beyond its end (win26100 sweep152 misc.WritePrivateProfileStringW.another_handle.*): the caller holds no lock of
 * Titania. A file that was locked stays locked for others until fh closes it. false with the error set */
static bool open_ini(const ws &full, ini_handle &fh)
{
    /* an empty name is the Windows directory itself: no file to open */
    if (full.size() == 11 && ieq(full, u"C:\\windows\\")) { tt_set_last_error(ERROR_ACCESS_DENIED); return false; }
    fh.h = k32<cf_t>("CreateFileW")((LPCWSTR)full.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_RW_, nullptr, OPEN_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
    if (fh.h == INVALID_HANDLE_VALUE) return false;
    OVERLAPPED all = {};
    {
        tt::Ref o = tt::handle(fh.h, TT_OBJ_FILE);
        if (!o || !io_lock_conflict(o.get(), o->u.file.fd, &all, true, ~0u, true, 0)) return true;
    }
    typedef BOOL (WINAPI *lf_t)(HANDLE, DWORD, DWORD, DWORD, DWORD, OVERLAPPED *);
    return k32<lf_t>("LockFileEx")(fh.h, 2 /* LOCKFILE_EXCLUSIVE_LOCK */, 0, ~0u, 0, &all);
}
static void ensure_index(ini_file &f);

static std::shared_ptr<const ini_file> empty_ini_snap()
{
    static const ini_file empty_val = [] {
        ini_file f;
        f.indexed = true;
        return f;
    }();
    return std::shared_ptr<const ini_file>(std::shared_ptr<const ini_file>(), &empty_val);
}
static bool ini_fresh(const ini_file &f, const struct stat &st)
{
    return f.exists && f.size == st.st_size && f.ctime.tv_sec == st.st_ctim.tv_sec &&
           f.ctime.tv_nsec == st.st_ctim.tv_nsec && f.ino == st.st_ino;
}
static std::shared_ptr<IniEntry> get_or_create_entry(const std::string &key)
{
    uint64_t now = ini_tick.fetch_add(1, std::memory_order_relaxed);
    {
        tt::ScopedRdLock rd(ini_rwlock);
        auto it = ini_cache.find(key);
        if (it != ini_cache.end()) {
            it->second->last_use.store(now, std::memory_order_relaxed);
            return it->second;
        }
    }
    tt::ScopedWrLock wr(ini_rwlock);
    auto it = ini_cache.find(key);
    if (it != ini_cache.end()) {
        it->second->last_use.store(now, std::memory_order_relaxed);
        return it->second;
    }
    auto e = try_shared<IniEntry>();
    if (!e) return nullptr;
    std::string key_copy;
    if (!tt::try_str_reserve(key_copy, key.size())) return nullptr;
    key_copy.assign(key);
    e->last_use.store(now, std::memory_order_relaxed);
    decltype(ini_cache)::node_type nh;
    while (ini_cache.size() >= INI_CACHE_MAX) {
        auto victim = ini_cache.end();
        uint64_t oldest = UINT64_MAX;
        for (auto i = ini_cache.begin(); i != ini_cache.end(); ++i) {
            if (i->second.use_count() > 1) continue;   /* keep in-use entries so concurrent callers share io_mu */
            uint64_t u = i->second->last_use.load(std::memory_order_relaxed);
            if (victim == ini_cache.end() || u < oldest) { oldest = u; victim = i; }
        }
        if (victim == ini_cache.end()) break;
        if (!nh) nh = ini_cache.extract(victim);
        else ini_cache.erase(victim);
    }
    if (nh) {
        size_t bc = ini_cache.bucket_count();
        if (ini_cache.size() + 1u >= bc) {
            size_t nb = bc > 16u ? bc : 16u;
            size_t rehash_b = 0;
            if (!tt::checked_mul(nb, 3u * sizeof(void *), &rehash_b) || !tt::try_alloc_probe(rehash_b))
                return nullptr;
        }
        nh.key() = std::move(key_copy);
        nh.mapped() = e;
        auto ins = ini_cache.insert(std::move(nh));
        if (!ins.inserted) ins.position->second = e;
        return e;
    }
    size_t bc = ini_cache.bucket_count();
    size_t next_b = (ini_cache.size() + 1u >= bc) ? (bc > 16u ? bc : 16u) : 0u;
    size_t rehash_b = 0, need = 0;
    if (!tt::checked_mul(next_b, 3u * sizeof(void *), &rehash_b) ||
        !tt::checked_add(rehash_b, sizeof(decltype(ini_cache)::value_type) + 64u, &need) ||
        !tt::try_alloc_probe(need))
        return nullptr;
    ini_cache.emplace(std::move(key_copy), e);
    return e;
}
static void flush_ini_cache(const ws *file)
{
    if (!file) {
        tt::ScopedWrLock wr(ini_rwlock);
        for (auto it = ini_cache.begin(); it != ini_cache.end(); ) {
            it->second->snap.reset();
            it->second->flush_gen++;
            it->second->last_use.store(0, std::memory_order_relaxed);
            if (it->second.use_count() == 1) it = ini_cache.erase(it);
            else ++it;
        }
        return;
    }
    ws full = win_path(*file);
    std::string ck = cache_key(full);
    if (ck.empty()) return;
    tt::ScopedWrLock wr(ini_rwlock);
    auto it = ini_cache.find(ck);
    if (it != ini_cache.end()) {
        it->second->snap.reset();
        it->second->flush_gen++;
        it->second->last_use.store(0, std::memory_order_relaxed);
        if (it->second.use_count() == 1) ini_cache.erase(it);
    }
}
/* the encoding of a file and the bytes of its text: behind the byte order mark, without pure trailing NULs (WriteFile with
 * sizeof(str)); NULs in the text are kept */
static enc text_of(std::string_view data, std::string_view *text)
{
    std::string_view d = data;
    if (d.size() >= 2 && (d.substr(0, 2) == "\xFF\xFE" || d.substr(0, 2) == "\xFE\xFF")) {
        *text = d.substr(2, (d.size() - 2) & ~(size_t)1);
        return d[0] == '\xFF' ? ENC_UTF16 : ENC_UTF16BE;
    }
    enc e = ENC_ANSI;
    if (d.substr(0, 3) == "\xEF\xBB\xBF") { e = ENC_UTF8_BOM; d.remove_prefix(3); }
    /* Migration: Titania wrote BOM-less files as UTF-8 before the ANSI code page followed the locale; a
     * file that is entirely valid UTF-8 with non-ASCII text, under a single-byte ANSI code page, is such
     * a file (genuine 1252/1251 text is practically never valid UTF-8) and stays UTF-8 when written back */
    else if (tt_acp_table && tt_acp_table->maxchar == 1 && utf8_nonascii(data)) e = ENC_UTF8;
    while (!d.empty() && !d.back()) d.remove_suffix(1);
    *text = d;
    return e;
}
static ws utf16_text(std::string_view text, bool big_endian)
{
    ws w(text.size() / 2, u'\0');
    if (!w.empty()) memcpy(&w[0], text.data(), w.size() * 2);
    if (big_endian) for (char16_t &c : w) c = __builtin_bswap16(c);
    return w;
}
static void parse_file_data(ini_file &f, std::string_view data, const struct stat &st)
{
    std::string_view text;
    f.encoding = text_of(data, &text);
    if (f.encoding == ENC_UTF16 || f.encoding == ENC_UTF16BE) parse(f, utf16_text(text, f.encoding == ENC_UTF16BE));
    else parse_bytes(f, text.data(), text.size());
    f.size = st.st_size; f.ctime = st.st_ctim; f.ino = st.st_ino;
    /* the change time (a program can set the write time back, SetFileTime) counts in clock ticks before Linux 6.13: a
     * file changed just now may change again without a new time, so it is read again next time */
    struct timespec now;
    clock_gettime(CLOCK_REALTIME_COARSE, &now);
    int64_t age_ms = ((int64_t)now.tv_sec - st.st_ctim.tv_sec) * 1000 + (now.tv_nsec - st.st_ctim.tv_nsec) / 1000000;
    f.exists = age_ms < -20 || age_ms > 20;
    ensure_index(f);
}
static void ensure_index(ini_file &f)
{
    if (f.indexed) return;
    f.sec_map.clear();
    ini_sec_index *cur = nullptr;
    for (int i = 0; i < (int)f.lines.size(); i++) {
        const ini_line &ln = f.lines[i];
        if (ln.kind == 1) {
            if (cur) cur->end = i;
            auto [it, inserted] = f.sec_map.emplace(upcase_ws(ln.name), ini_sec_index{ i + 1, (int)f.lines.size(), i + 1, {}, {} });
            cur = inserted ? &it->second : nullptr;
        } else if (ln.kind == 2 && cur) {
            ws kk = upcase_ws(ln.name);
            cur->first_key.emplace(kk, i);
            if (ln.has_eq) cur->first_eq_key.emplace(std::move(kk), i);
            cur->last_key_end = i + 1;
        }
    }
    f.indexed = true;
}
/* index range [begin, end) of a section's lines after its header; begin = -1 if missing */
static const ini_sec_index *find_section(const ini_file &f, const ws &sec)
{
    auto it = f.sec_map.find(upcase_ws(sec));
    return it != f.sec_map.end() ? &it->second : nullptr;
}
static void section_range(const ini_file &f, const ws &sec, int *begin, int *end)
{
    if (const ini_sec_index *si = find_section(f, sec)) { *begin = si->begin; *end = si->end; }
    else { *begin = *end = -1; }
}
/* where a section and a key are in the text of a file */
struct ini_spot {
    static constexpr size_t NONE = ~(size_t)0;
    size_t head = NONE, end = 0;               /* the section, from its header to the next one */
    size_t add = 0;                            /* behind its last key: a comment or blank line before the next section stays there */
    size_t key = NONE, key_end = 0, next = 0;  /* the key's line, its end and the next line */
};
/* only the headers up to the section and its own keys are looked at closely */
template <class C> static ini_spot find_spot(std::basic_string_view<C> d, bool utf8, const ws &sec, const ws *key)
{
    ini_spot s;
    s.end = d.size();
    auto is_key = [&](std::basic_string_view<C> n) {
        for (size_t i = 0; i < n.size(); i++) {   /* ASCII is the same in every encoding here */
            if ((std::make_unsigned_t<C>)n[i] >= 0x80) return ieq(decode(n, utf8), *key);
            if (i == key->size() || tt_upcase16((WCHAR)n[i]) != tt_upcase16((*key)[i])) return false;
        }
        return n.size() == key->size();
    };
    each_line(d, [&](size_t i, size_t e, size_t next) {
        auto t = trim_view(d.substr(i, e - i));
        if (t.empty()) return false;
        if (t[0] == '[') {
            if (s.head != s.NONE) { s.end = i; return true; }
            if (ieq(make_line(decode(t, utf8)).name, sec)) { s.head = i; s.add = next; }
        } else if (s.head != s.NONE && t[0] != ';') {
            s.add = next;
            if (key && s.key == s.NONE && is_key(trim_view(t.substr(0, t.find(C('=')))))) { s.key = i; s.key_end = e; s.next = next; }
        }
        return false;
    });
    return s;
}
/* whole lines at a place where one starts; a last line without a line end gets one first */
template <class C> static void insert_lines(std::basic_string<C> &d, size_t at, const ws &lines, bool utf8)
{
    std::basic_string<C> t;
    if (at && at == d.size() && d.back() != '\n' && d.back() != '\r') t.assign({ C('\r'), C('\n') });
    put(t, lines, utf8);
    d.insert(at, t);
}
static ws unquote(const ws &v)
{
    if (v.size() >= 2 && (v[0] == u'"' || v[0] == u'\'') && v.back() == v[0]) return v.substr(1, v.size() - 2);
    return v;
}

/* the file for reading: missing, not a file or not readable now (another open denies reading, delete
 * pending) is an empty snapshot. Fresh hits run under ScopedRdLock; misses serialize per file off ini_rwlock. */
static std::shared_ptr<const ini_file> load_read(const ws &file)
{
    ws full = win_path(file);
    if (full.size() == 11 && ieq(full, u"C:\\windows\\")) return empty_ini_snap();
    std::string key = cache_key(full);
    struct stat st;
    if (key.empty() || stat(key.c_str(), &st) || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > SIZE_MAX) return empty_ini_snap();
    if (tt_share_check(st.st_dev, st.st_ino, 1 /* FILE_READ_DATA */, 7 /* FILE_SHARE_READ | WRITE | DELETE */)) return empty_ini_snap();
    std::shared_ptr<IniEntry> entry;
    std::shared_ptr<const ini_file> snap;
    {
        tt::ScopedRdLock rd(ini_rwlock);
        auto it = ini_cache.find(key);
        if (it != ini_cache.end()) {
            entry = it->second;
            snap = entry->snap;
        }
    }
    if (entry) {
        entry->last_use.store(ini_tick.fetch_add(1, std::memory_order_relaxed), std::memory_order_relaxed);
        if (snap && ini_fresh(*snap, st)) return snap;
    } else {
        entry = get_or_create_entry(key);
        if (!entry) return empty_ini_snap();
    }
    tt::ScopedLock io(entry->io_mu);
    uint64_t gen0 = 0;
    {
        tt::ScopedRdLock rd(ini_rwlock);
        snap = entry->snap;
        gen0 = entry->flush_gen;
    }
    if (snap && ini_fresh(*snap, st)) return snap;
    struct stat st2;
    int fd = tt_open_regular_ro(key.c_str(), &st2);
    if (fd < 0) return empty_ini_snap();
    /* not while a writer is at it (half a file); but some other program's lock does not stop a read */
    bool locked = false;
    (void)tt_save_flock(fd, LOCK_SH, 200, &locked);
    if (fstat(fd, &st2) || !S_ISREG(st2.st_mode) || st2.st_size < 0 || (uint64_t)st2.st_size > SIZE_MAX) {
        if (locked) tt_flock_unlock_ns(fd);
        close(fd);
        return empty_ini_snap();
    }
    size_t want = (size_t)st2.st_size;
    char *raw = want ? (char *)malloc(want) : nullptr;
    if (want && !raw) {
        if (locked) tt_flock_unlock_ns(fd);
        close(fd);
        return empty_ini_snap();
    }
    size_t got = 0;
    bool read_ok = !want || tt_read_all_fd(fd, raw, want, &got);
    if (locked) tt_flock_unlock_ns(fd);
    close(fd);
    if (!read_ok) { free(raw); return empty_ini_snap(); }
    auto nf = try_shared<ini_file>();
    if (!nf) { free(raw); return empty_ini_snap(); }
    parse_file_data(*nf, std::string_view(raw ? raw : "", got), st2);
    free(raw);
    {
        tt::ScopedWrLock wr(ini_rwlock);
        if (entry->flush_gen == gen0) {
            entry->snap = nf;
            entry->last_use.store(ini_tick.fetch_add(1, std::memory_order_relaxed), std::memory_order_relaxed);
        }
    }
    return nf;
}
/* keeps the open file from other writers and reads its bytes. false (error set): not readable; it is never taken for empty then */
static bool lock_and_read(ini_handle &fh, tt::TryBuf &old)
{
    struct stat st;
    if (DWORD e = fh.lk.lock(fh.h)) { tt_set_last_error(e); return false; }
    if (fstat(fh.lk.fd(), &st)) { tt_set_last_error(tt_errno_to_win(errno)); return false; }
    if (st.st_size < 0 || (uint64_t)st.st_size > SIZE_MAX) {
        tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return false;
    }
    size_t want = (size_t)st.st_size;
    old = tt::TryBuf();
    if (!want) return true;
    size_t chunk_sz = std::min<size_t>(want, 65536u);
    char *chunk = (char *)malloc(chunk_sz);
    if (!chunk) {
        tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return false;
    }
    size_t got = 0;
    auto rf = k32<rf_t>("ReadFile");
    while (got < want) {
        DWORD take = (DWORD)std::min<size_t>(want - got, chunk_sz);
        DWORD n = 0;
        if (!rf(fh.h, chunk, take, &n, nullptr)) { free(chunk); return false; }
        if (n == 0) break;
        if (!old.append(chunk, n)) { free(chunk); tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return false; }
        got += n;
    }
    free(chunk);
    return true;
}
/* edit(text, utf8) on the text of a file that holds old, new content in out; false: nothing to write */
template <class F> static bool edit_text(std::string_view old, std::string &out, F edit)
{
    std::string_view t;
    enc e = text_of(old, &t);
    out.assign(old.data(), (size_t)(t.data() - old.data()));   /* the byte order mark */
    if (e == ENC_UTF16 || e == ENC_UTF16BE) {
        ws w = utf16_text(t, e == ENC_UTF16BE);
        if (!edit(w, false)) return false;
        if (e == ENC_UTF16BE) for (char16_t &c : w) c = __builtin_bswap16(c);
        out.append((const char *)w.data(), w.size() * 2);
        return true;
    }
    std::string b(t);
    if (!edit(b, e != ENC_ANSI)) return false;
    out += b;
    return true;
}
/* edit as in edit_text on the file, which exists from here on, as on Windows, even if nothing changes */
template <class F> static BOOL edit_ini(const ws &file, F edit)
{
    ws full = win_path(file);
    std::string ck = cache_key(full);
    const DWORD kept = tt_get_last_error();   /* a write that succeeds leaves the last error (win26100 sweep152, as above) */
    for (;;) {
        ini_handle fh;
        if (!open_ini(full, fh)) return FALSE;
        auto entry = ck.empty() ? nullptr : get_or_create_entry(ck);
        static pthread_mutex_t fallback_io_mu = PTHREAD_MUTEX_INITIALIZER;
        tt::ScopedLock io(entry ? entry->io_mu : fallback_io_mu);
        tt::TryBuf old;
        std::string out;
        bool ok = lock_and_read(fh, old);
        if (ok && edit_text(std::string_view(old.data() ? old.data() : "", old.size()), out, edit)) {
            if (DWORD e = tt_save_over(fh.h, old.data() ? old.data() : "", old.size(), out.data(), out.size())) { tt_set_last_error(e); ok = false; }
            if (entry) {
                tt::ScopedWrLock wr(ini_rwlock);
                entry->snap.reset();
                entry->flush_gen++;
            }
        }
        DWORD e = ok ? 0 : tt_get_last_error();
        fh.lk.unlock();
        if (ok) tt_set_last_error(kept);
        if (e != ERROR_LOCK_VIOLATION) return ok;   /* else a range was locked after the wait: wait for that one too */
    }
}

/* the lists (NUL-separated, double NUL at the end) with Windows' truncation: a list that does not fit,
 * the exact fit included, ends with a cut last string and two NULs and returns size - 2 */
static DWORD copy_names(const std::vector<ws> &items, ws *out, DWORD size)
{
    out->clear();
    if (!size) return 0;
    if (size == 1) { *out = ws(1, u'\0'); return 0; }
    DWORD room = size - 1;
    for (auto &s : items) {
        DWORD n = (DWORD)s.size() + 1;
        if (n >= room) {
            *out += s.substr(0, room - 1); *out += u'\0'; *out += u'\0';
            tt_set_last_error(234);   /* ERROR_MORE_DATA (Win11 26100) */
            return size - 2;
        }
        *out += s; *out += u'\0';
        room -= n;
    }
    DWORD r = (DWORD)out->size();
    *out += u'\0';
    return r;
}
static DWORD copy_keys(const std::vector<ws> &items, ws *out, DWORD size)
{
    out->clear();
    if (!size) return 0;
    if (size == 1) { *out = ws(1, u'\0'); return 0; }   /* review F10: size - 2 wrapped to 0xFFFFFFFF */
    DWORD len = size;
    for (auto &s : items) {
        if (len <= 2) break;
        ws c = s.substr(0, len - 2);
        *out += c; *out += u'\0';
        len -= (DWORD)c.size() + 1;
        if (len < 2) break;
    }
    if (len <= 1) { if (!out->empty()) out->back() = u'\0'; *out += u'\0'; out->resize(size); tt_set_last_error(234 /* ERROR_MORE_DATA */); return size - 2; }
    DWORD r = size - len;
    *out += u'\0';
    return r;
}
static DWORD copy_value(const ws &v, ws *out, DWORD size)
{
    if (!size) { out->clear(); return 0; }
    if (v.size() + 1 > size) { *out = v.substr(0, size - 1) + u'\0'; return size - 1; }
    *out = v + u'\0';
    return (DWORD)v.size();
}

/* ---- IniFileMapping (HKLM\Software\Microsoft\Windows NT\CurrentVersion\IniFileMapping) ---- */
namespace {
typedef HANDLE HKEY;
typedef LONG (WINAPI *reg_open_t)(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
typedef LONG (WINAPI *reg_create_t)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HKEY *, DWORD *);
typedef LONG (WINAPI *reg_query_t)(HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *reg_set_t)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *reg_delval_t)(HKEY, LPCWSTR);
typedef LONG (WINAPI *reg_enumval_t)(HKEY, DWORD, LPWSTR, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *reg_enumkey_t)(HKEY, DWORD, LPWSTR, DWORD *, DWORD *, LPWSTR, DWORD *, void *);
typedef LONG (WINAPI *reg_close_t)(HKEY);

const HKEY HKCU_ = (HKEY)(uintptr_t)0x80000001u, HKLM_ = (HKEY)(uintptr_t)0x80000002u;
constexpr DWORD K_READ = 0x20019u, K_WRITE = 0x20006u, K_WOW64_64 = 0x0100u, REG_SZ_ = 1;

struct RegKey {
    HKEY h = nullptr;
    ~RegKey() { if (h) { static void *slot; auto fn = (reg_close_t)tt_cached_builtin(&slot, "advapi32", "RegCloseKey"); if (fn) fn(h); } }
    explicit operator bool() const { return h != nullptr; }
};
LONG reg_open(HKEY root, const ws &sub, DWORD sam, RegKey &out)
{
    static void *slot; auto fn = (reg_open_t)tt_cached_builtin(&slot, "advapi32", "RegOpenKeyExW");
    return fn ? fn(root, (LPCWSTR)sub.c_str(), 0, sam, &out.h) : ERROR_FILE_NOT_FOUND;
}
LONG reg_create(HKEY root, const ws &sub, DWORD sam, RegKey &out)
{
    static void *slot; auto fn = (reg_create_t)tt_cached_builtin(&slot, "advapi32", "RegCreateKeyExW");
    return fn ? fn(root, (LPCWSTR)sub.c_str(), 0, nullptr, 0, sam, nullptr, &out.h, nullptr) : ERROR_ACCESS_DENIED;
}
bool reg_get_sz(HKEY k, const ws *name, ws &val)
{
    static void *slot; auto fn = (reg_query_t)tt_cached_builtin(&slot, "advapi32", "RegQueryValueExW");
    if (!fn) return false;
    DWORD type = 0, cb = 0;
    LPCWSTR wn = name ? (LPCWSTR)name->c_str() : nullptr;
    if (fn(k, wn, nullptr, &type, nullptr, &cb) != 0 || type != REG_SZ_) return false;
    size_t wcap = (size_t)cb / 2u + 2u;
    size_t wbytes = 0;
    if (!tt::checked_mul(wcap, sizeof(WCHAR), &wbytes) || wbytes > UINT32_MAX) return false;
    WCHAR *buf = (WCHAR *)calloc(1, wbytes);
    if (!buf) return false;
    DWORD cb2 = (DWORD)wbytes;
    if (fn(k, wn, nullptr, &type, (BYTE *)buf, &cb2) != 0 || type != REG_SZ_) { free(buf); return false; }
    size_t n = cb2 / 2;
    while (n > 0 && buf[n - 1] == 0) n--;
    val.assign((const char16_t *)buf, n);
    free(buf);
    return true;
}
bool reg_set_sz(HKEY k, const ws &name, const ws &val)
{
    static void *slot; auto fn = (reg_set_t)tt_cached_builtin(&slot, "advapi32", "RegSetValueExW");
    return fn && fn(k, (LPCWSTR)name.c_str(), 0, REG_SZ_, (const BYTE *)val.c_str(), (DWORD)((val.size() + 1) * 2)) == 0;
}
void reg_del_val(HKEY k, const ws &name)
{
    static void *slot; auto fn = (reg_delval_t)tt_cached_builtin(&slot, "advapi32", "RegDeleteValueW");
    if (fn) fn(k, (LPCWSTR)name.c_str());
}
void reg_enum_values(HKEY k, std::vector<std::pair<ws, ws>> &out, bool sz_only)
{
    std::vector<tt_reg_item> items;
    if (tt_reg_list_values(k, items) != 0) return;
    for (auto &it : items) {
        if (it.name.find(u'\0') != ws::npos) continue;   /* (NtSetValueKey makes them) no name for a Win32 call: up to its NUL it is another value */
        if (sz_only) {
            if (it.type != REG_SZ_) continue;
            size_t n = it.data.size() / 2u;
            ws v;
            if (n) {
                if (!tt::try_str_reset_resize(v, n)) continue;
                memcpy(&v[0], it.data.data(), n * 2u);
                while (!v.empty() && v.back() == 0) v.pop_back();
            }
            out.push_back({ std::move(it.name), std::move(v) });
        } else {
            out.push_back({ std::move(it.name), {} });
        }
    }
}
void reg_enum_subkeys(HKEY k, std::vector<ws> &out)
{
    std::vector<std::u16string> names;
    if (tt_reg_list_keys(k, names) != 0) return;
    for (auto &nm : names) {
        if (nm.find(u'\0') != ws::npos) continue;
        out.push_back(std::move(nm));
    }
}
struct IniMapTarget { HKEY root = nullptr; ws subkey; };
bool parse_map_target(const ws &spec, IniMapTarget &t)
{
    size_t i = 0;
    while (i < spec.size() && (spec[i] == u'#' || spec[i] == u'@' || spec[i] == u'!')) i++;
    if (i + 4 > spec.size()) return false;
    ws pfx = spec.substr(i, 4);
    ws rest = spec.substr(i + 4);
    while (!rest.empty() && rest[0] == u'\\') rest.erase(0, 1);
    if (ieq(pfx, u"USR:")) { t.root = HKCU_; t.subkey = rest; return !rest.empty(); }
    if (ieq(pfx, u"SYS:")) { t.root = HKLM_; t.subkey = u"Software\\" + rest; return !rest.empty(); }
    return false;
}
ws ini_basename(const ws &file)
{
    size_t p = file.find_last_of(u"\\/");
    return p == ws::npos ? file : file.substr(p + 1);
}
/* the names without a mapping while the registry was at this change (below ini_rwlock): it is not opened for every read of a file */
std::unordered_set<ws> ini_unmapped;
uint64_t ini_unmapped_gen = 0;
bool open_ini_map(const ws &file, RegKey &out)
{
    ws base = ini_basename(file);
    if (base.empty()) return false;
    const uint64_t gen = tt_reg_generation();   /* before the look */
    {
        tt::ScopedRdLock rd(ini_rwlock);
        if (ini_unmapped_gen == gen && ini_unmapped.count(base)) return false;
    }
    ws path = u"Software\\Microsoft\\Windows NT\\CurrentVersion\\IniFileMapping\\" + base;
    LONG e = reg_open(HKLM_, path, K_READ | K_WOW64_64, out);
    /* (a key has no longer name; without the shared page changes of other processes do not move gen) */
    if (e == ERROR_FILE_NOT_FOUND && base.size() <= 256 && tt_reg_zone_page()) {
        tt::ScopedWrLock wr(ini_rwlock);
        if (ini_unmapped_gen != gen || ini_unmapped.size() >= INI_CACHE_MAX) ini_unmapped.clear();
        ini_unmapped_gen = gen;
        if (!ini_unmapped.count(base)) {
            size_t bc = ini_unmapped.bucket_count();
            size_t nb = (ini_unmapped.size() + 1u >= bc) ? (bc > 16u ? bc : 16u) : 0u;
            size_t rehash_b = 0, need = 0;
            if (tt::checked_mul(nb, 3u * sizeof(void *), &rehash_b) &&
                tt::checked_add(rehash_b, sizeof(decltype(ini_unmapped)::value_type) + 64u, &need) &&
                tt::try_alloc_probe(need))
                ini_unmapped.insert(std::move(base));
        }
    }
    return e == 0;
}
/* Resolve mapping for (file, sec, key). Returns true if mapped to registry. */
bool resolve_map(HKEY mk, const ws &sec, const ws *key, IniMapTarget &out, bool *is_subkey_sec = nullptr)
{
    if (is_subkey_sec) *is_subkey_sec = false;
    RegKey sk;
    if (!sec.empty() && reg_open(mk, sec, K_READ | K_WOW64_64, sk) == 0) {
        if (is_subkey_sec) *is_subkey_sec = true;
        if (!key) return false;
        ws spec;
        if (reg_get_sz(sk.h, key, spec) && parse_map_target(spec, out)) return true;
        if (reg_get_sz(sk.h, nullptr, spec) && parse_map_target(spec, out)) return true;
        return false;
    }
    ws spec;
    if (reg_get_sz(mk, &sec, spec) && parse_map_target(spec, out)) return true;
    if (reg_get_sz(mk, nullptr, spec) && parse_map_target(spec, out)) {
        out.subkey += u"\\" + sec;
        return true;
    }
    return false;
}
void reg_clear_all_values(HKEY root, const ws &subkey)
{
    RegKey k;
    if (reg_open(root, subkey, K_READ | K_WRITE, k) != 0) return;
    std::vector<std::pair<ws, ws>> vals;
    reg_enum_values(k.h, vals, false);
    for (auto &kv : vals) reg_del_val(k.h, kv.first);
}
void collect_subkey_section(HKEY sk, const ws &sec, const ws &file, bool keys_only, std::vector<ws> &items)
{
    std::unordered_set<ws> seen;
    auto has_seen = [&](const ws &k) { return seen.count(upcase_ws(k)) != 0; };
    std::vector<std::pair<ws, ws>> mvals; reg_enum_values(sk, mvals, true);
    bool has_def = false;
    IniMapTarget def_t;
    for (auto &kv : mvals) {
        IniMapTarget t;
        if (!parse_map_target(kv.second, t)) continue;
        if (kv.first.empty()) { has_def = true; def_t = t; continue; }
        seen.insert(upcase_ws(kv.first));
        RegKey tk; ws v;
        if (reg_open(t.root, t.subkey, K_READ, tk) == 0 && reg_get_sz(tk.h, &kv.first, v))
            items.push_back(keys_only ? kv.first : (kv.first + u"=" + v));
    }
    if (has_def) {
        RegKey tk;
        if (reg_open(def_t.root, def_t.subkey, K_READ, tk) == 0) {
            std::vector<std::pair<ws, ws>> dvals; reg_enum_values(tk.h, dvals, true);
            for (auto &dv : dvals) if (!dv.first.empty() && seen.insert(upcase_ws(dv.first)).second) {
                items.push_back(keys_only ? dv.first : (dv.first + u"=" + dv.second));
            }
        }
    } else {
        auto fp = load_read(file);
        const ini_file &f = *fp;
        int b, e; section_range(f, sec, &b, &e);
        if (b >= 0) for (int i = b; i < e; i++)
            if (f.lines[i].kind == 2 && (!keys_only || f.lines[i].has_eq) && !has_seen(f.lines[i].name))
                items.push_back(keys_only ? f.lines[i].name : (f.lines[i].has_eq ? f.lines[i].name + u"=" + f.lines[i].value : f.lines[i].name));
    }
}
}

/* the core operations in UTF-16; *out receives exactly what goes into the caller's buffer */
static DWORD get_string(const ws *sec, const ws *key, const ws *def, ws *out, DWORD size, const ws &file)
{
    ws tsec, tkey;
    if (sec) { tsec = trim(*sec); sec = &tsec; }
    if (key) { tkey = trim(*key); key = &tkey; }
    RegKey mk;
    if (open_ini_map(file, mk)) {
        if (!sec) {
            std::vector<ws> names;
            std::unordered_set<ws> seen;
            auto add_uniq = [&](const ws &n) {
                if (n.empty()) return;
                if (seen.insert(upcase_ws(n)).second) names.push_back(n);
            };
            std::vector<std::pair<ws, ws>> mvals; reg_enum_values(mk.h, mvals, false);
            for (auto &kv : mvals) add_uniq(kv.first);
            std::vector<ws> msubs; reg_enum_subkeys(mk.h, msubs);
            for (auto &sn : msubs) add_uniq(sn);
            {
                auto fp = load_read(file);
                for (auto &ln : fp->lines) if (ln.kind == 1) add_uniq(ln.name);
            }
            return copy_names(names, out, size);
        }
        if (key) {
            IniMapTarget t;
            if (resolve_map(mk.h, *sec, key, t)) {
                RegKey tk;
                ws val;
                if (reg_open(t.root, t.subkey, K_READ, tk) == 0 && reg_get_sz(tk.h, key, val)) {
                    ws v = unquote(trim(val));
                    tt_set_last_error(size <= v.size() + 1 ? 234 /* ERROR_MORE_DATA */ : 0);
                    return copy_value(v, out, size);
                }
                ws d = def ? *def : ws();
                while (!d.empty() && d.back() == u' ') d.pop_back();
                tt_set_last_error(ERROR_FILE_NOT_FOUND);
                return copy_value(d, out, size);
            }
        } else {
            RegKey sk;
            if (!sec->empty() && reg_open(mk.h, *sec, K_READ | K_WOW64_64, sk) == 0) {
                std::vector<ws> keys;
                collect_subkey_section(sk.h, *sec, file, true, keys);
                if (keys.empty()) { out->assign(size >= 2 ? 2 : size, u'\0'); return 0; }
                return copy_keys(keys, out, size);
            }
            IniMapTarget t;
            if (resolve_map(mk.h, *sec, nullptr, t)) {
                std::vector<ws> keys;
                RegKey tk;
                if (reg_open(t.root, t.subkey, K_READ, tk) == 0) {
                    std::vector<std::pair<ws, ws>> vals;
                    reg_enum_values(tk.h, vals, true);
                    for (auto &kv : vals) if (!kv.first.empty()) keys.push_back(kv.first);
                }
                if (keys.empty()) { out->assign(size >= 2 ? 2 : size, u'\0'); return 0; }
                return copy_keys(keys, out, size);
            }
        }
    }
    auto fp = load_read(file);
    const ini_file &f = *fp;
    if (!sec) {
        std::vector<ws> names;
        for (auto &ln : f.lines) if (ln.kind == 1) names.push_back(ln.name);
        return copy_names(names, out, size);
    }
    const ini_sec_index *si = find_section(f, *sec);
    if (!key) {   /* the keys; a line without '=' is no key */
        std::vector<ws> keys;
        if (si) for (int i = si->begin; i < si->end; i++) if (f.lines[i].kind == 2 && f.lines[i].has_eq) keys.push_back(f.lines[i].name);
        if (si) return copy_keys(keys, out, size);
        /* no such section: the default, as for a missing key (Win11 26100) */
    }
    if (key && si) {
        auto kit = si->first_eq_key.find(upcase_ws(*key));
        if (kit != si->first_eq_key.end()) {
            ws v = unquote(f.lines[kit->second].value);
            tt_set_last_error(size <= v.size() + 1 ? 234 /* ERROR_MORE_DATA */ : 0);
            return copy_value(v, out, size);   /* a line without '=' is no key: the default (review F10) */
        }
    }
    ws d = def ? *def : ws();
    while (!d.empty() && d.back() == u' ') d.pop_back();
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return copy_value(d, out, size);
}
static BOOL write_string(const ws *sec, const ws *key, const ws *val, const ws &file, bool file_given = true)
{
    /* NULL section: all three NULL is the documented cache flush (TRUE for IniFileMapping, FALSE otherwise);
     * with a key or value it is ERROR_FILE_NOT_FOUND and the file is not created */
    if (!sec) {
        if (key || val) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        flush_ini_cache(file_given ? &file : nullptr);
        RegKey mk;
        if (open_ini_map(file, mk)) return TRUE;
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    ws tsec = trim(*sec), tkey;
    sec = &tsec;
    if (key) { tkey = trim(*key); key = &tkey; }
    RegKey mk;
    if (open_ini_map(file, mk)) {
        if (key) {
            IniMapTarget t;
            if (resolve_map(mk.h, *sec, key, t)) {
                if (!val) {
                    RegKey tk;
                    if (reg_open(t.root, t.subkey, K_WRITE, tk) == 0) reg_del_val(tk.h, *key);
                    return TRUE;
                }
                RegKey tk;
                if (reg_create(t.root, t.subkey, K_WRITE, tk) != 0) return FALSE;
                return reg_set_sz(tk.h, *key, *val) ? TRUE : FALSE;
            }
        } else {
            RegKey sk;
            if (!sec->empty() && reg_open(mk.h, *sec, K_READ | K_WOW64_64, sk) == 0) {
                std::vector<std::pair<ws, ws>> mvals;
                reg_enum_values(sk.h, mvals, true);
                bool has_def = false;
                for (auto &kv : mvals) {
                    IniMapTarget t;
                    if (!parse_map_target(kv.second, t)) continue;
                    if (kv.first.empty()) { has_def = true; reg_clear_all_values(t.root, t.subkey); }
                    else { RegKey tk; if (reg_create(t.root, t.subkey, K_WRITE, tk) == 0) reg_del_val(tk.h, kv.first); }
                }
                if (has_def) return TRUE;
                /* fall through to also delete unmapped keys in the .ini file if present */
                ws full = win_path(file); std::string ck = cache_key(full); struct stat st;
                if (ck.empty() || stat(ck.c_str(), &st)) return TRUE;
            } else {
                IniMapTarget t;
                if (resolve_map(mk.h, *sec, nullptr, t)) {
                    reg_clear_all_values(t.root, t.subkey);
                    return TRUE;
                }
            }
        }
    }
    return edit_ini(file, [&](auto &d, bool utf8) {
        using C = typename std::decay_t<decltype(d)>::value_type;
        const std::basic_string_view<C> text = d;
        const ini_spot s = find_spot(text, utf8, *sec, key);
        if (!key) {   /* delete the section */
            if (s.head == s.NONE) return false;
            d.erase(s.head, s.end - s.head);
            return true;
        }
        if (s.key != s.NONE) {
            if (!val) { d.erase(s.key, s.next - s.key); return true; }
            /* only the value changes: the key as written, the blanks around '=' and the line end stay */
            size_t eq = text.substr(0, s.key_end).find(C('='), s.key), at = eq == text.npos ? s.key_end : eq + 1;
            while (at < s.key_end && (text[at] == ' ' || text[at] == '\t')) at++;
            if (eq != text.npos && decode(text.substr(at, s.key_end - at), utf8) == *val) return true;   /* its bytes too: they may be no valid text */
            std::basic_string<C> v;
            put(v, eq == text.npos ? u"=" + *val : *val, utf8);
            d.replace(at, s.key_end - at, v);
            return true;
        }
        if (!val) return false;
        /* a new section goes at the end, directly after the last line (Windows adds no blank line) */
        const ws line = *key + u"=" + *val + u"\r\n";
        if (s.head == s.NONE) insert_lines(d, d.size(), u"[" + *sec + u"]\r\n" + line, utf8);
        else insert_lines(d, s.add, line, utf8);
        return true;
    });
}
/* the section's lines as "name=value" ("name" for a line without '='); ERROR_SUCCESS when the section
 * exists, ERROR_FILE_NOT_FOUND when not */
static DWORD get_section(const ws &sec_in, ws *out, DWORD size, const ws &file)
{
    const ws sec = trim(sec_in);
    RegKey mk;
    if (open_ini_map(file, mk)) {
        RegKey sk;
        if (!sec.empty() && reg_open(mk.h, sec, K_READ | K_WOW64_64, sk) == 0) {
            std::vector<ws> items;
            collect_subkey_section(sk.h, sec, file, false, items);
            tt_set_last_error(0);
            return copy_keys(items, out, size);
        }
        IniMapTarget t;
        if (resolve_map(mk.h, sec, nullptr, t)) {
            std::vector<ws> items;
            RegKey tk;
            if (reg_open(t.root, t.subkey, K_READ, tk) == 0) {
                std::vector<std::pair<ws, ws>> vals; reg_enum_values(tk.h, vals, true);
                for (auto &kv : vals) if (!kv.first.empty()) items.push_back(kv.first + u"=" + kv.second);
            }
            tt_set_last_error(0);
            return copy_keys(items, out, size);
        }
    }
    auto fp = load_read(file);
    const ini_file &f = *fp;
    int b, e; section_range(f, sec, &b, &e);
    if (b < 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND); out->assign(size >= 2 ? 2 : size, u'\0'); return 0; }
    std::vector<ws> items;
    for (int i = b; i < e; i++)
        if (f.lines[i].kind == 2) items.push_back(f.lines[i].has_eq ? f.lines[i].name + u"=" + f.lines[i].value : f.lines[i].name);
    tt_set_last_error(0);
    return copy_keys(items, out, size);
}
static BOOL write_section(const ws &sec_in, const WCHAR *list, const ws &file)
{
    const ws sec = trim(sec_in);
    RegKey mk;
    if (open_ini_map(file, mk)) {
        if (!list) return write_string(&sec, nullptr, nullptr, file);
        bool subsec = false;
        IniMapTarget sect;
        bool sec_mapped = resolve_map(mk.h, sec, nullptr, sect, &subsec);
        if (sec_mapped || subsec) {
            for (const WCHAR *p = list; *p; p += tt_wcslen(p) + 1) {
                ws t = trim(from_w(p));
                size_t eq = t.find(u'=');
                ws k = trim(eq == ws::npos ? t : t.substr(0, eq));
                ws v = eq == ws::npos ? ws() : trim(t.substr(eq + 1));
                IniMapTarget kt;
                if (resolve_map(mk.h, sec, &k, kt)) {
                    RegKey tk;
                    if (reg_create(kt.root, kt.subkey, K_WRITE, tk) != 0) return FALSE;
                    if (!reg_set_sz(tk.h, k, v)) return FALSE;
                }
            }
            return TRUE;
        }
    }
    return edit_ini(file, [&](auto &d, bool utf8) {
        using C = typename std::decay_t<decltype(d)>::value_type;
        const ini_spot s = find_spot(std::basic_string_view<C>(d), utf8, sec, nullptr);
        const bool there = s.head != s.NONE;
        if (there) d.erase(s.head, s.end - s.head);
        if (!list) return there;
        ws lines = u"[" + sec + u"]\r\n";
        for (const WCHAR *p = list; *p; p += tt_wcslen(p) + 1) lines += trim(from_w(p)) + u"\r\n";
        insert_lines(d, there ? s.head : d.size(), lines, utf8);   /* in place, or at the end without a blank line */
        return true;
    });
}
static UINT to_int(const ws &v, int def, bool found)
{
    if (!found) return (UINT)def;
    unsigned long long n = 0; size_t i = 0; bool neg = false;
    if (i < v.size() && (v[i] == u'-' || v[i] == u'+')) neg = v[i++] == u'-';
    if (i + 1 < v.size() && v[i] == u'0' && (v[i + 1] == u'x' || v[i + 1] == u'X')) {
        for (i += 2; i < v.size(); i++) {
            WCHAR c = tt_downcase16_hot((WCHAR)v[i]);
            if (c >= u'0' && c <= u'9') n = n * 16 + (c - u'0');
            else if (c >= u'a' && c <= u'f') n = n * 16 + (c - u'a' + 10);
            else break;
        }
    } else for (; i < v.size() && v[i] >= u'0' && v[i] <= u'9'; i++) n = n * 10 + (v[i] - u'0');
    return (UINT)(neg ? (0ull - n) : n);
}

/* ------------------------------------------------------------------ exports: Unicode */

static bool put_w(const ws &v, WCHAR *buf)
{
    if (!buf || v.empty()) return true;
    if (!tt_mem_writable(buf, v.size() * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return false; }
    memcpy(buf, v.data(), v.size() * 2);
    return true;
}
static WINAPI DWORD tt_GetPrivateProfileStringW(LPCWSTR sec, LPCWSTR key, LPCWSTR def, LPWSTR buf, DWORD size, LPCWSTR file)
{
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    ws s, k, d, f, out;
    if (!safe_from_w(sec, s) || !safe_from_w(key, k) || !safe_from_w(def, d) || !safe_from_w(file, f)) {
        tt_set_last_error(ERROR_NOACCESS); return 0;
    }
    DWORD r = get_string(sec ? &s : nullptr, key ? &k : nullptr, def ? &d : nullptr, &out, size, file ? f : ws(u"win.ini"));
    return put_w(out, buf) ? r : 0;
}
static WINAPI UINT tt_GetPrivateProfileIntW(LPCWSTR sec, LPCWSTR key, INT def, LPCWSTR file)
{
    /* GetPrivateProfileString with an empty default: nothing (a missing or empty value) is the default;
     * a NULL section or key reads the first name of the list (no number: 0) */
    ws s, k, f, empty, out;
    if (!safe_from_w(sec, s) || !safe_from_w(key, k) || !safe_from_w(file, f)) {
        tt_set_last_error(ERROR_NOACCESS); return (UINT)def;
    }
    DWORD n = get_string(sec ? &s : nullptr, key ? &k : nullptr, &empty, &out, 1024, file ? f : ws(u"win.ini"));
    if (!n) return (UINT)def;
    return to_int(out.substr(0, n), def, true);
}
static WINAPI BOOL tt_WritePrivateProfileStringW(LPCWSTR sec, LPCWSTR key, LPCWSTR val, LPCWSTR file)
{
    ws s, k, v, f;
    if (!safe_from_w(sec, s) || !safe_from_w(key, k) || !safe_from_w(val, v) || !safe_from_w(file, f)) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    return write_string(sec ? &s : nullptr, key ? &k : nullptr, val ? &v : nullptr, file ? f : ws(u"win.ini"), file != nullptr);
}
static WINAPI DWORD tt_GetPrivateProfileSectionW(LPCWSTR sec, LPWSTR buf, DWORD size, LPCWSTR file)
{
    if (!sec || !buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    ws s, f, out;
    if (!safe_from_w(sec, s) || !safe_from_w(file, f)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    DWORD r = get_section(s, &out, size, file ? f : ws(u"win.ini"));
    return put_w(out, buf) ? r : 0;
}
static WINAPI BOOL tt_WritePrivateProfileSectionW(LPCWSTR sec, LPCWSTR list, LPCWSTR file)
{
    if (!sec) {
        if (list) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        ws f;
        if (file && safe_from_w(file, f)) flush_ini_cache(&f);
        else if (!file) flush_ini_cache(nullptr);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;   /* both NULL: the cache flush, FALSE */
    }
    ws s, f;
    tt::TryBuf lcopy;
    if (!safe_from_w(sec, s) || !safe_from_w(file, f) || !safe_list_w(list, lcopy)) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    return write_section(s, list ? (const WCHAR *)lcopy.data() : nullptr, file ? f : ws(u"win.ini"));
}
static WINAPI DWORD tt_GetPrivateProfileSectionNamesW(LPWSTR buf, DWORD size, LPCWSTR file)
{
    if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }   /* Win11 26100 */
    if (!buf) return 0;
    ws f, out;
    if (!safe_from_w(file, f)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    DWORD r = get_string(nullptr, nullptr, nullptr, &out, size, file ? f : ws(u"win.ini"));
    return put_w(out, buf) ? r : 0;
}
static WINAPI BOOL tt_GetPrivateProfileStructW(LPCWSTR sec, LPCWSTR key, void *data, UINT size, LPCWSTR file)
{
    if (!sec || !key || !data) return FALSE;
    ws s, k, f, out;
    if (!safe_from_w(sec, s) || !safe_from_w(key, k) || !safe_from_w(file, f)) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    if ((uint64_t)size > (UINT32_MAX - 4ull) / 2ull) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
    uint64_t need_chars = (uint64_t)size * 2ull + 2ull;
    DWORD cap = (DWORD)(need_chars + 2ull);
    tt_set_last_error(0);
    DWORD n = get_string(&s, &k, nullptr, &out, cap, file ? f : ws(u"win.ini"));
    if (tt_get_last_error() == ERROR_FILE_NOT_FOUND || (uint64_t)n != need_chars || out.size() < need_chars) {
        tt_set_last_error(ERROR_BAD_LENGTH); return FALSE;
    }
    if (size && !tt_mem_writable(data, size)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    auto hex = [](char16_t c) -> int { return c >= u'0' && c <= u'9' ? c - u'0' : (c | 0x20) >= u'a' && (c | 0x20) <= u'f' ? (c | 0x20) - u'a' + 10 : -1; };
    BYTE sum = 0, *d = (BYTE *)data;
    BYTE *tmp = size ? (BYTE *)malloc(size) : nullptr;
    if (size && !tmp) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
    for (UINT i = 0; i <= size; i++) {
        int hi = hex(out[2 * i]), lo = hex(out[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(tmp); tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
        BYTE v = (BYTE)(hi * 16 + lo);
        if (i < size) { tmp[i] = v; sum = (BYTE)(sum + v); }
        else if (v != sum) { free(tmp); tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    }
    if (size) memcpy(d, tmp, size);
    free(tmp);
    return TRUE;
}
static WINAPI BOOL tt_WritePrivateProfileStructW(LPCWSTR sec, LPCWSTR key, const void *data, UINT size, LPCWSTR file)
{
    if (!sec || !key) return FALSE;
    ws s, k, f;
    if (!safe_from_w(sec, s) || !safe_from_w(key, k) || !safe_from_w(file, f)) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    if (!data) return write_string(&s, &k, nullptr, file ? f : ws(u"win.ini"));
    if ((uint64_t)size > (UINT32_MAX - 4ull) / 2ull) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
    if (size && !tt_mem_readable(data, size)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    static const char16_t hx[] = u"0123456789ABCDEF";
    size_t nch = (size_t)size * 2u + 2u, hbytes = 0;
    if (nch > ws().max_size() || !tt::checked_mul(nch + 1u, sizeof(char16_t), &hbytes) || !tt::try_alloc_probe(hbytes)) {
        tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return FALSE;
    }
    ws v(nch, u'\0');
    BYTE sum = 0;
    for (UINT i = 0; i < size; i++) {
        BYTE b = ((const BYTE *)data)[i];
        v[2u * i] = hx[b >> 4];
        v[2u * i + 1u] = hx[b & 15];
        sum = (BYTE)(sum + b);
    }
    v[2u * size] = hx[sum >> 4];
    v[2u * size + 1u] = hx[sum & 15];
    return write_string(&s, &k, &v, file ? f : ws(u"win.ini"));
}
static WINAPI DWORD tt_GetProfileStringW(LPCWSTR sec, LPCWSTR key, LPCWSTR def, LPWSTR buf, DWORD size) { return tt_GetPrivateProfileStringW(sec, key, def, buf, size, (LPCWSTR)u"win.ini"); }
static WINAPI UINT tt_GetProfileIntW(LPCWSTR sec, LPCWSTR key, INT def) { return tt_GetPrivateProfileIntW(sec, key, def, (LPCWSTR)u"win.ini"); }
static WINAPI BOOL tt_WriteProfileStringW(LPCWSTR sec, LPCWSTR key, LPCWSTR val) { return tt_WritePrivateProfileStringW(sec, key, val, (LPCWSTR)u"win.ini"); }
static WINAPI DWORD tt_GetProfileSectionW(LPCWSTR sec, LPWSTR buf, DWORD size) { return tt_GetPrivateProfileSectionW(sec, buf, size, (LPCWSTR)u"win.ini"); }
static WINAPI BOOL tt_WriteProfileSectionW(LPCWSTR sec, LPCWSTR list) { return tt_WritePrivateProfileSectionW(sec, list, (LPCWSTR)u"win.ini"); }

/* ------------------------------------------------------------------ exports: ANSI (the ANSI code page) */

/* convert a UTF-16 result (possibly a double-NUL list) into the caller's char buffer; same return rules */
/* the UTF-16 buffer an A call works in: up to 4 UTF-8 bytes per character, without wrapping (review F10) */
static DWORD a_size(DWORD size) { return size >= 0x3FFFFFFF ? 0xFFFFFFFF : size * 4 + 2; }
static DWORD put_a(const ws &out, DWORD wret, char *buf, DWORD size, bool list, bool update_err = false)
{
    if (!buf || !size) { if (update_err && !list) tt_set_last_error(234 /* ERROR_MORE_DATA */); return 0; }
    std::string s;
    for (size_t i = 0; i < out.size();) {   /* segment by NULs */
        size_t e = out.find(u'\0', i); if (e == ws::npos) e = out.size();
        char *u = tt_w2acp((const WCHAR *)out.data() + i, (int)(e - i));
        if (u) { s += u; free(u); }
        if (e < out.size()) s += '\0';
        i = e + 1;
    }
    (void)wret;
    size_t write_len = s.size() <= size ? s.size() : (size_t)size;
    if (write_len && !tt_mem_writable(buf, write_len)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (update_err && !list) tt_set_last_error(size <= s.size() ? 234 /* ERROR_MORE_DATA */ : 0);
    if (s.size() <= size) { if (write_len) memcpy(buf, s.data(), write_len); }
    else {
        memcpy(buf, s.data(), size); buf[size - 1] = 0; if (list && size >= 2) buf[size - 2] = 0;
        /* the bytes of a UTF-8 character that does not fit whole are FF (win26100 sweep148 q1440.acp.utf8.GetPrivateProfileStringA) */
        if (!list && tt_acp == 65001) for (DWORD i = size - 1; i && (s[i] & 0xC0) == 0x80; ) buf[--i] = '\xFF';
        return list ? (size >= 2 ? size - 2 : 0) : size - 1;
    }
    size_t n = s.size();
    while (n && s[n - 1] == 0) n--;   /* chars before the terminator(s) */
    if (list) {
        if (size < 2) return 0;
        DWORD r = (DWORD)(n ? n + 1 : 0);
        return r > size - 2 ? size - 2 : r;
    }
    return (DWORD)n;
}
static WINAPI DWORD tt_GetPrivateProfileStringA(LPCSTR sec, LPCSTR key, LPCSTR def, LPSTR buf, DWORD size, LPCSTR file)
{
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    ws s, k, d, f, out;
    if (!safe_from_a(sec, s) || !safe_from_a(key, k) || !safe_from_a(def, d) || !safe_from_a(file, f)) {
        tt_set_last_error(ERROR_NOACCESS); return 0;
    }
    DWORD r = get_string(sec ? &s : nullptr, key ? &k : nullptr, def ? &d : nullptr, &out, a_size(size), file ? f : ws(u"win.ini"));
    return put_a(out, r, buf, size, !sec || !key, sec && key && tt_get_last_error() != ERROR_FILE_NOT_FOUND);
}
static WINAPI UINT tt_GetPrivateProfileIntA(LPCSTR sec, LPCSTR key, INT def, LPCSTR file)
{
    ws s, k, f;
    if (!safe_from_a(sec, s) || !safe_from_a(key, k) || !safe_from_a(file, f)) {
        tt_set_last_error(ERROR_NOACCESS); return (UINT)def;
    }
    if (!file) f = u"win.ini";
    return tt_GetPrivateProfileIntW(sec ? (LPCWSTR)s.c_str() : nullptr, key ? (LPCWSTR)k.c_str() : nullptr, def, (LPCWSTR)f.c_str());
}
static WINAPI BOOL tt_WritePrivateProfileStringA(LPCSTR sec, LPCSTR key, LPCSTR val, LPCSTR file)
{
    ws s, k, v, f;
    if (!safe_from_a(sec, s) || !safe_from_a(key, k) || !safe_from_a(val, v) || !safe_from_a(file, f)) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    return write_string(sec ? &s : nullptr, key ? &k : nullptr, val ? &v : nullptr, file ? f : ws(u"win.ini"), file != nullptr);
}
static WINAPI DWORD tt_GetPrivateProfileSectionA(LPCSTR sec, LPSTR buf, DWORD size, LPCSTR file)
{
    if (!sec || !buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    ws s, f, out;
    if (!safe_from_a(sec, s) || !safe_from_a(file, f)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    DWORD r = get_section(s, &out, a_size(size), file ? f : ws(u"win.ini"));
    return put_a(out, r, buf, size, true);
}
static WINAPI BOOL tt_WritePrivateProfileSectionA(LPCSTR sec, LPCSTR list, LPCSTR file)
{
    if (!sec) {
        if (list) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        ws f;
        if (file && safe_from_a(file, f)) flush_ini_cache(&f);
        else if (!file) flush_ini_cache(nullptr);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    ws s, f, w;
    if (!safe_from_a(sec, s) || !safe_from_a(file, f) || !safe_list_a(list, w)) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    return write_section(s, list ? (const WCHAR *)w.c_str() : nullptr, file ? f : ws(u"win.ini"));
}
static WINAPI DWORD tt_GetPrivateProfileSectionNamesA(LPSTR buf, DWORD size, LPCSTR file)
{
    if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }   /* Win11 26100 */
    if (!buf) return 0;
    ws f, out;
    if (!safe_from_a(file, f)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    DWORD r = get_string(nullptr, nullptr, nullptr, &out, a_size(size), file ? f : ws(u"win.ini"));
    return put_a(out, r, buf, size, true);
}
static WINAPI BOOL tt_GetPrivateProfileStructA(LPCSTR sec, LPCSTR key, void *data, UINT size, LPCSTR file)
{
    ws s, k, f;
    if (!safe_from_a(sec, s) || !safe_from_a(key, k) || !safe_from_a(file, f)) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    if (!file) f = u"win.ini";
    return tt_GetPrivateProfileStructW(sec ? (LPCWSTR)s.c_str() : nullptr, key ? (LPCWSTR)k.c_str() : nullptr, data, size, (LPCWSTR)f.c_str());
}
static WINAPI BOOL tt_WritePrivateProfileStructA(LPCSTR sec, LPCSTR key, const void *data, UINT size, LPCSTR file)
{
    ws s, k, f;
    if (!safe_from_a(sec, s) || !safe_from_a(key, k) || !safe_from_a(file, f)) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    if (!file) f = u"win.ini";
    return tt_WritePrivateProfileStructW(sec ? (LPCWSTR)s.c_str() : nullptr, key ? (LPCWSTR)k.c_str() : nullptr, data, size, (LPCWSTR)f.c_str());
}
static WINAPI DWORD tt_GetProfileStringA(LPCSTR sec, LPCSTR key, LPCSTR def, LPSTR buf, DWORD size) { return tt_GetPrivateProfileStringA(sec, key, def, buf, size, "win.ini"); }
static WINAPI UINT tt_GetProfileIntA(LPCSTR sec, LPCSTR key, INT def) { return tt_GetPrivateProfileIntA(sec, key, def, "win.ini"); }
static WINAPI BOOL tt_WriteProfileStringA(LPCSTR sec, LPCSTR key, LPCSTR val) { return tt_WritePrivateProfileStringA(sec, key, val, "win.ini"); }
static WINAPI DWORD tt_GetProfileSectionA(LPCSTR sec, LPSTR buf, DWORD size) { return tt_GetPrivateProfileSectionA(sec, buf, size, "win.ini"); }
static WINAPI BOOL tt_WriteProfileSectionA(LPCSTR sec, LPCSTR list) { return tt_WritePrivateProfileSectionA(sec, list, "win.ini"); }

/* ------------------------------------------------------------------ small kernel32 additions */

static WINAPI BOOL tt_GetVolumeInformationA(LPCSTR root, LPSTR name, DWORD nl, DWORD *serial, DWORD *maxc, DWORD *flags, LPSTR fs, DWORD fl)
{
    typedef BOOL (WINAPI *gvi_t)(LPCWSTR, LPWSTR, DWORD, DWORD *, DWORD *, DWORD *, LPWSTR, DWORD);
    static gvi_t gvi = (gvi_t)tt_builtin_lookup("kernel32", "GetVolumeInformationW");
    ws r;
    if (!safe_from_a(root, r)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    WCHAR wn[MAX_PATH + 1] = {}, wf[MAX_PATH + 1] = {};
    DWORD s_tmp = 0, mc_tmp = 0, fl_tmp = 0;
    if (!gvi((LPCWSTR)(root ? r.c_str() : nullptr), wn, MAX_PATH + 1, &s_tmp, &mc_tmp, &fl_tmp, wf, MAX_PATH + 1)) return FALSE;
    tt::Malloc<char> un(name ? tt_w2acp(wn, -1) : nullptr);
    tt::Malloc<char> uf(fs ? tt_w2acp(wf, -1) : nullptr);
    if ((name && !un) || (fs && !uf)) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
    size_t un_len = un ? strlen(un) : 0;
    size_t uf_len = uf ? strlen(uf) : 0;
    if (fs && (size_t)fl < uf_len + 1) { tt_set_last_error(fl == 0 ? 234 /* ERROR_MORE_DATA */ : 24 /* ERROR_BAD_LENGTH */); return FALSE; }
    if (name && (size_t)nl < un_len + 1) { tt_set_last_error(nl == 0 ? 234 /* ERROR_MORE_DATA */ : 24 /* ERROR_BAD_LENGTH */); return FALSE; }
    if (name && !tt_mem_writable(name, un_len + 1)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (fs && !tt_mem_writable(fs, uf_len + 1)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (serial && !tt_mem_writable(serial, sizeof *serial)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (maxc && !tt_mem_writable(maxc, sizeof *maxc)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (flags && !tt_mem_writable(flags, sizeof *flags)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (name) memcpy(name, un.get(), un_len + 1);
    if (fs) memcpy(fs, uf.get(), uf_len + 1);
    if (serial) *serial = s_tmp;
    if (maxc) *maxc = mc_tmp;
    if (flags) *flags = fl_tmp;
    return TRUE;
}
static WINAPI BOOL tt_VerifyVersionInfoA(void *v, DWORD t, ULONGLONG c)
{
    if (!v) { tt_set_last_error(160 /* ERROR_BAD_ARGUMENTS */); return FALSE; }
    struct OSVERSIONINFOEXA_ { DWORD size, major, minor, build, platform; char csd[128]; WORD sp_major, sp_minor, suite; BYTE product, reserved; };
    struct OSVERSIONINFOEXW_ { DWORD size, major, minor, build, platform; WCHAR csd[128]; WORD sp_major, sp_minor, suite; BYTE product, reserved; };
    if (!tt_mem_readable(v, sizeof(OSVERSIONINFOEXA_))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    OSVERSIONINFOEXA_ a = {};
    memcpy(&a, v, sizeof a);
    OSVERSIONINFOEXW_ w = {};
    w.size = sizeof w;
    w.major = a.major;
    w.minor = a.minor;
    w.build = a.build;
    w.platform = a.platform;
    w.sp_major = a.sp_major;
    w.sp_minor = a.sp_minor;
    w.suite = a.suite;
    w.product = a.product;
    w.reserved = a.reserved;
    typedef BOOL (WINAPI *vvi_t)(void *, DWORD, ULONGLONG);
    static vvi_t f = (vvi_t)tt_builtin_lookup("kernel32", "VerifyVersionInfoW");
    return f ? f(&w, t, c) : TRUE;
}

TT_EXPORTS("kernel32", profile,
    TT_X(GetPrivateProfileStringW), TT_X(GetPrivateProfileStringA), TT_X(GetPrivateProfileIntW), TT_X(GetPrivateProfileIntA),
    TT_X(WritePrivateProfileStringW), TT_X(WritePrivateProfileStringA), TT_X(GetPrivateProfileSectionW), TT_X(GetPrivateProfileSectionA),
    TT_X(WritePrivateProfileSectionW), TT_X(WritePrivateProfileSectionA), TT_X(GetPrivateProfileSectionNamesW),
    TT_X(GetPrivateProfileSectionNamesA), TT_X(GetPrivateProfileStructW), TT_X(GetPrivateProfileStructA), TT_X(WritePrivateProfileStructW),
    TT_X(WritePrivateProfileStructA), TT_X(GetProfileStringW), TT_X(GetProfileStringA), TT_X(GetProfileIntW), TT_X(GetProfileIntA),
    TT_X(WriteProfileStringW), TT_X(WriteProfileStringA), TT_X(GetProfileSectionW), TT_X(GetProfileSectionA), TT_X(WriteProfileSectionW),
    TT_X(WriteProfileSectionA), TT_X(GetVolumeInformationA), TT_X(VerifyVersionInfoA))
