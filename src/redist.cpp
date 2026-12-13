/*
 * Redistributables: Microsoft's own runtime installers, run in Titania prefixes on demand.
 *
 * Titania never ships Microsoft's files. Where a program is better off on the real runtime (the
 * loader prefers native files for these DLLs, src/loader.cpp), Titania downloads the official
 * installer at run time, verifies it and runs it silently in the prefix, as on Windows. Everything
 * about one redistributable is a row of ENTRIES below (id, label, version, per-architecture URL and
 * SHA-256, trusted roots and signer, the DLL names that ask for it, the silent command line, what
 * must be in the prefix afterwards, whether new prefixes get it): a new redistributable is a new
 * row, the code under the table does not know any of them.
 *
 *   titania --install-vcredist [PREFIX]   the VC++ 2015-2022 runtime (entry vc2015) into PREFIX
 *                                         (default: TITANIA_PREFIX or the default prefix), in the
 *                                         foreground with progress
 *   titania --install-redist ID[,ID...]|all [PREFIX]   the same for any entries
 *   titania --list-redist [PREFIX]        the entries and their state in PREFIX
 *   automatically                         entries marked for new prefixes: once per new prefix (no
 *                                         system.reg yet), in the background: the program starts at
 *                                         once and uses the builtins until the install is done. A
 *                                         failed attempt is retried at a later start (a day later,
 *                                         at most 5 attempts)
 *   TITANIA_VCREDIST=0                    no automatic install of anything
 *
 * Download: the host's curl fetches the entry's URL (generic User-Agent, https only;
 * TITANIA_REDIST_URL_<ID>_<X64|X86> names another location, for vc2015 also
 * TITANIA_VCREDIST_URL_X64/_X86). Before anything runs, the file must have the entry's SHA-256
 * (entries whose file never changes pin it; TITANIA_REDIST_SHA256_<ID>_<ARCH> replaces the pin, "-"
 * drops it) and its Authenticode signature must check out, chain to one of the entry's roots
 * (Microsoft's code-signing roots, compiled in; tt_authenticode_check_file in src/crypt_msg.cpp) and
 * name the entry's signer. An entry whose installer comes in a NuGet package (a ZIP archive: GameInput) pins the
 * package, takes the installer out of it and checks the installer's own pin and signature. Verified installers are cached in $XDG_CACHE_HOME/titania/redist (with a
 * .meta file: sha256, version, last check) and shared by all prefixes. An unpinned entry (vc2015: a
 * link to the latest build) is re-checked against Microsoft's link after a week (the link redirects
 * to a URL naming the file's SHA-256, so a HEAD request is enough) and used as it is when offline.
 * `titania --clean-cache` removes them.
 *
 * Install: `titania <installer> <the entry's arguments>` in the prefix, x64 first; an architecture
 * whose checks already hold (at the installer's version or newer) is skipped. Success means exit
 * code 0/3010/1641/1638 and the entry's checks: registry keys with a value of 1 (the detection keys
 * installers look at), files in system32 (x64) / SysWOW64 (x86). State per entry:
 * <prefix>/<state>.state (state=pending|installed|failed, time, attempts, version, reason; vc2015
 * keeps the name vcredist.state), all installs of a prefix serialised by flock on
 * <prefix>/vcredist.lock; the log is <prefix>/<state>.log, the installers' own logs are
 * C:\windows\temp\<state>_<arch>.log. A background job is detached from the program's terminal and
 * pipes (spawn_job): everything it says goes to the log.
 */
#include "titania.h"
#include "proclist.h"
#include "ms_roots.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <zlib.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <functional>
#include <string>
#include <vector>

extern char **environ;
LONG tt_authenticode_check_file(const char *unix_path, const unsigned char *const *roots, const size_t *root_lens, int nroots,
                                char *subject, size_t subject_size, char *org, char *cn);

bool tt_registry_environment(bool path_only);   /* process.cpp: the registry environment (Path only: re-read after an install) */

bool tt_dotnet_netcore_major(const char *prefix, bool x86, long major);   /* src/redist_dotnet.cpp */
namespace {

constexpr time_t RECHECK_SECS = 7 * 86400;   /* an unpinned cached installer is compared with Microsoft's link after a week */
constexpr time_t RETRY_SECS = 86400;         /* a failed automatic install is retried a day later */
constexpr time_t STALE_PENDING_SECS = 2 * 3600;   /* "pending" without a running job: the job died */
constexpr int MAX_ATTEMPTS = 5;
constexpr int INSTALL_TIMEOUT = 20 * 60;
constexpr int FG_WAIT = 120;   /* the longest a starting program waits for a foreground install (review 73b M2) */
constexpr time_t HEADLESS_RETRY_SECS = 60;   /* a load without a window retries a failed install no sooner (review 267 M1) */
const char *const USER_AGENT = "Titania";
const char *const ARCHS[2] = { "x64", "x86" };

/* ------------------------------------------------------------------ small helpers */

bool is_file(const std::string &p) { struct stat st; return !stat(p.c_str(), &st) && S_ISREG(st.st_mode); }
bool exists(const std::string &p) { struct stat st; return !lstat(p.c_str(), &st); }
void mkdirs(const std::string &p)
{
    for (size_t i = 1; i < p.size(); i++) if (p[i] == '/') mkdir(p.substr(0, i).c_str(), 0755);
    mkdir(p.c_str(), 0755);
}
/* a directory tree Titania made inside a prefix (an unpacked installer): unlinkat without following
 * symbolic links; a file or a link in its place goes as such */
void remove_tree_at(int dfd, const char *name)
{
    int fd = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOTDIR || errno == ELOOP) unlinkat(dfd, name, 0);
        return;
    }
    if (DIR *d = fdopendir(fd)) {
        while (struct dirent *de = readdir(d)) {
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
            if (unlinkat(fd, de->d_name, 0)) remove_tree_at(fd, de->d_name);
        }
        closedir(d);
    } else close(fd);
    unlinkat(dfd, name, AT_REMOVEDIR);
}
/* drive_c/windows/temp of a prefix, opened one component at a time without following symbolic links
 * (a link planted in the prefix must not turn "inside the prefix" into a host directory) and made
 * where missing; -1 when any of them is not a plain directory */
int open_prefix_temp(const std::string &prefix)
{
    int fd = open(prefix.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (const char *c : { "drive_c", "windows", "temp" }) {
        if (fd < 0) return -1;
        std::string name = c;   /* in the case the prefix has it (Windows: Temp), never a second one beside it */
        int dfd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        if (dfd >= 0) {
            if (DIR *d = fdopendir(dfd)) {
                while (struct dirent *de = readdir(d)) if (!strcasecmp(de->d_name, c)) { name = de->d_name; if (!strcmp(de->d_name, c)) break; }
                closedir(d);
            } else close(dfd);
        }
        mkdirat(fd, name.c_str(), 0755);   /* EEXIST for whatever is there, a link too: the open decides */
        int n = openat(fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(fd);
        fd = n;
    }
    return fd;
}
bool plain_name(const char *n) { return *n && !strchr(n, '/') && strcmp(n, ".") && strcmp(n, ".."); }
/* C:\windows\temp\<name> goes, whatever it is (a tree, a file, a link: never followed) */
void remove_temp(const std::string &prefix, const char *name)
{
    if (!plain_name(name)) return;
    int t = open_prefix_temp(prefix);
    if (t < 0) return;
    remove_tree_at(t, name);
    close(t);
}
/* ... and a new private directory in its place; false when that cannot be made (something there
 * could not be removed, or C:\windows\temp itself is not a plain directory) */
bool fresh_temp(const std::string &prefix, const char *name)
{
    if (!plain_name(name)) return false;
    int t = open_prefix_temp(prefix);
    if (t < 0) return false;
    remove_tree_at(t, name);
    bool ok = !mkdirat(t, name, 0700);
    close(t);
    return ok;
}
bool write_all(int fd, const void *buf, size_t len)
{
    const char *p = (const char *)buf;
    size_t o = 0;
    while (o < len) {
        ssize_t w = write(fd, p + o, len - o);
        if (w < 0) { if (errno == EINTR) continue; return false; }
        if (w == 0) return false;
        o += (size_t)w;
    }
    return true;
}
ssize_t pread_all(int fd, void *buf, size_t len, off_t off)
{
    size_t got = 0;
    while (got < len) {
        ssize_t r = pread(fd, (char *)buf + got, len - got, off + (off_t)got);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        if (r == 0) break;
        got += (size_t)r;
    }
    return (ssize_t)got;
}
bool read_text(const std::string &path, std::string &out)
{
    out.clear();
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[65536]; ssize_t n;
    for (;;) {
        n = read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        out.append(buf, (size_t)n);
    }
    close(fd);
    return n == 0;
}
bool write_atomic(const std::string &path, const std::string &data)
{
    static uint64_t seq;
    std::string tmp = path + ".tmp-" + std::to_string(getpid()) + "-" + std::to_string(__atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED));
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    bool ok = write_all(fd, data.data(), data.size());
    ok = !close(fd) && ok;
    if (ok && !rename(tmp.c_str(), path.c_str())) return true;
    unlink(tmp.c_str());
    return false;
}
/* key=value lines */
std::string kv_get(const std::string &text, const char *key)
{
    size_t kl = strlen(key), p = 0;
    while (p < text.size()) {
        size_t e = text.find('\n', p);
        if (e == std::string::npos) e = text.size();
        if (e - p > kl && !text.compare(p, kl, key) && text[p + kl] == '=') return text.substr(p + kl + 1, e - p - kl - 1);
        p = e + 1;
    }
    return "";
}
std::string cache_dir()
{
    const char *x = getenv("XDG_CACHE_HOME"), *h = getenv("HOME");
    if (x && *x) return std::string(x) + "/titania/redist";
    if (h && *h) return std::string(h) + "/.cache/titania/redist";
    return "";
}
std::string default_prefix()
{
    const char *p = getenv("TITANIA_PREFIX");
    if (p && *p) return p;
    const char *h = getenv("HOME");
    return std::string(h ? h : "/tmp") + "/.local/share/titania/default";
}
std::string self_exe()
{
    char b[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", b, sizeof b - 1);
    if (n <= 0) return "";
    b[n] = 0;
    return b;
}

std::string sha256_hex(const std::string &data)
{
    unsigned char h[32]; unsigned hl = 0;
    EVP_Digest(data.data(), data.size(), h, &hl, EVP_sha256(), NULL);
    static const char hex[] = "0123456789abcdef";
    std::string s;
    for (unsigned i = 0; i < hl; i++) { s += hex[h[i] >> 4]; s += hex[h[i] & 15]; }
    return s;
}
bool write_file_excl(const std::string &path, const std::string &data)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0700);
    if (fd < 0) return false;
    bool ok = write_all(fd, data.data(), data.size());
    return !close(fd) && ok;
}
/* A ZIP archive's member (a NuGet package's file) into `out`: stored or deflated, CRC-checked, no larger than
 * `limit`; the archive is a verified download (its pin), the member is checked again on its own (its signature).
 * No ZIP64 (Microsoft's NuGet packages are far below 4 GiB) and no encryption. */
bool zip_extract(const std::string &zip, const char *member, const std::string &out, uint64_t limit, std::string &why)
{
    std::string z;
    if (!read_text(zip, z)) { why = "cannot read the package"; return false; }
    auto u16 = [&](size_t o) { return (uint32_t)(uint8_t)z[o] | (uint32_t)(uint8_t)z[o + 1] << 8; };
    auto u32 = [&](size_t o) { return u16(o) | u16(o + 2) << 16; };
    /* the end of central directory record: within the last 64 KiB + 22 bytes (its comment) */
    size_t eocd = std::string::npos;
    if (z.size() >= 22)
        for (size_t i = z.size() - 22;; i--) {
            if (u32(i) == 0x06054b50) { eocd = i; break; }
            if (!i || z.size() - i > 65535 + 22) break;
        }
    if (eocd == std::string::npos) { why = "the package is not a ZIP archive"; return false; }
    uint32_t count = u16(eocd + 10), cd_size = u32(eocd + 12), cd = u32(eocd + 16);
    if ((uint64_t)cd + cd_size > eocd) { why = "the package's directory is damaged"; return false; }
    size_t mlen = strlen(member);
    uint64_t o = cd;
    for (uint32_t k = 0; k < count; k++) {
        if (o + 46 > eocd || u32(o) != 0x02014b50) { why = "the package's directory is damaged"; return false; }
        uint32_t flags = u16(o + 8), method = u16(o + 10), crc = u32(o + 16), csize = u32(o + 20), usize = u32(o + 24);
        uint32_t nlen = u16(o + 28), xlen = u16(o + 30), clen = u16(o + 32), local = u32(o + 42);
        if (o + 46 + nlen > eocd) { why = "the package's directory is damaged"; return false; }
        if (nlen != mlen || memcmp(z.data() + o + 46, member, mlen)) { o += 46ull + nlen + xlen + clen; continue; }
        if (flags & 1) { why = std::string(member) + " is encrypted in the package"; return false; }
        if (csize == 0xFFFFFFFFu || usize == 0xFFFFFFFFu || local == 0xFFFFFFFFu || usize > limit) { why = std::string(member) + " is too large"; return false; }
        if ((uint64_t)local + 30 > cd || u32(local) != 0x04034b50) { why = "the package is damaged"; return false; }
        uint64_t data = (uint64_t)local + 30 + u16(local + 26) + u16(local + 28);
        if (data + csize > cd) { why = "the package is damaged"; return false; }
        std::string buf(usize, '\0');
        if (method == 0) {
            if (csize != usize) { why = "the package is damaged"; return false; }
            if (usize) memcpy(&buf[0], z.data() + data, usize);
        } else if (method == 8) {
            z_stream st = {};
            if (inflateInit2(&st, -MAX_WBITS) != Z_OK) { why = "zlib failed"; return false; }
            st.next_in = (Bytef *)z.data() + data; st.avail_in = csize;
            st.next_out = (Bytef *)buf.data(); st.avail_out = usize;
            int r = inflate(&st, Z_FINISH);
            bool ok = r == Z_STREAM_END && st.total_out == usize;
            inflateEnd(&st);
            if (!ok) { why = std::string(member) + " is damaged in the package"; return false; }
        } else { why = std::string(member) + ": unsupported compression method " + std::to_string(method); return false; }
        if ((uint32_t)crc32(0, (const Bytef *)buf.data(), (uInt)buf.size()) != crc) { why = std::string(member) + " fails its CRC check"; return false; }
        int fd = open(out.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) { why = "cannot write " + out + ": " + strerror(errno); return false; }
        bool ok = write_all(fd, buf.data(), buf.size());
        if (close(fd) || !ok) { unlink(out.c_str()); why = "cannot write " + out; return false; }
        return true;
    }
    why = std::string("the package has no ") + member;
    return false;
}
std::string sha256_file(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestInit_ex(c, EVP_sha256(), NULL);
    std::vector<unsigned char> buf(1 << 20);
    ssize_t n;
    for (;;) {
        n = read(fd, buf.data(), buf.size());
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        EVP_DigestUpdate(c, buf.data(), (size_t)n);
    }
    close(fd);
    unsigned char h[32]; unsigned hl = 0;
    EVP_DigestFinal_ex(c, h, &hl);
    EVP_MD_CTX_free(c);
    if (n < 0) return "";
    static const char hex[] = "0123456789abcdef";
    std::string s;
    for (unsigned i = 0; i < hl; i++) { s += hex[h[i] >> 4]; s += hex[h[i] & 15]; }
    return s;
}

/* a PE file's VS_VERSIONINFO block (from its VS_FIXEDFILEINFO signature back to the block's start, to its
 * end), empty when it has none */
std::vector<uint8_t> pe_version_info(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    std::vector<uint8_t> r;
    uint8_t h[4096];
    ssize_t n = pread_all(fd, h, sizeof h, 0);
    auto u16 = [&](size_t o) { return (uint32_t)(h[o] | h[o + 1] << 8); };
    auto u32 = [&](size_t o) { return u16(o) | u16(o + 2) << 16; };
    if (n >= 0x40 && h[0] == 'M' && h[1] == 'Z') {
        uint32_t pe = u32(0x3c);
        if ((uint64_t)pe + 28 <= (uint64_t)n && !memcmp(h + pe, "PE\0\0", 4)) {   /* review 73a F10: no 32-bit wrap */
            uint64_t nsec = u16(pe + 6), opt = u16(pe + 20), sec = (uint64_t)pe + 24 + opt;
            for (uint64_t i = 0; i < nsec && sec + 40 * (i + 1) <= (uint64_t)n; i++) {
                const uint8_t *s = h + sec + 40 * i;
                if (memcmp(s, ".rsrc", 6)) continue;
                uint32_t raw = (uint32_t)(s[16] | s[17] << 8 | s[18] << 16 | (uint32_t)s[19] << 24);
                uint32_t off = (uint32_t)(s[20] | s[21] << 8 | s[22] << 16 | (uint32_t)s[23] << 24);
                uint32_t va = (uint32_t)(s[12] | s[13] << 8 | s[14] << 16 | (uint32_t)s[15] << 24);
                /* the resource directory first: RT_VERSION's data, wherever it is in the section (an EdgeUpdate
                 * metainstaller keeps it behind a 280 MiB payload); else the first 16 MiB are scanned */
                std::vector<uint8_t> d;
                {
                    uint32_t dn = raw < 65536 ? raw : 65536;
                    std::vector<uint8_t> dir(dn);
                    if (dn >= 16 && pread_all(fd, dir.data(), dn, off) == (ssize_t)dn) {
                        auto d16 = [&](uint32_t o) { return (uint32_t)(dir[o] | dir[o + 1] << 8); };
                        auto d32 = [&](uint32_t o) { return d16(o) | d16(o + 2) << 16; };
                        /* the first entry of a directory matching id (or any when id is ~0), its offset word */
                        auto first = [&](uint32_t at, uint32_t id, uint32_t *to) {
                            if ((uint64_t)at + 16 > dn) return false;
                            uint32_t cnt = d16(at + 12) + d16(at + 14);
                            for (uint32_t k = 0; k < cnt && (uint64_t)at + 16 + 8 * (k + 1) <= dn; k++) {
                                uint32_t nm = d32(at + 16 + 8 * k);
                                if (id == ~0u || nm == id) { *to = d32(at + 16 + 8 * k + 4); return true; }
                            }
                            return false;
                        };
                        uint32_t t1, t2, t3;
                        if (first(0, 16, &t1) && (t1 >> 31) && first(t1 & 0x7fffffff, ~0u, &t2) && (t2 >> 31) && first(t2 & 0x7fffffff, ~0u, &t3) &&
                            !(t3 >> 31) && (uint64_t)t3 + 8 <= dn) {
                            uint32_t drva = d32(t3), dlen = d32(t3 + 4);
                            if (drva >= va && drva - va < raw && dlen >= 52 && dlen <= 65536 && (uint64_t)drva - va + dlen <= raw) {
                                d.resize(dlen);
                                if (pread_all(fd, d.data(), dlen, (off_t)off + (drva - va)) != (ssize_t)dlen) d.clear();
                            }
                        }
                    }
                }
                if (d.empty()) {
                    if (raw > (16u << 20)) raw = 16u << 20;
                    d.resize(raw);
                    if (pread_all(fd, d.data(), raw, off) != (ssize_t)raw) break;
                }
                /* VS_VERSIONINFO: wLength, wValueLength, wType, L"VS_VERSION_INFO" padded to 40 bytes, then the
                 * VS_FIXEDFILEINFO (signature 0xFEEF04BD) */
                for (size_t o = 40; o + 52 <= d.size(); o += 4) {
                    if (d[o] != 0xBD || d[o + 1] != 0x04 || d[o + 2] != 0xEF || d[o + 3] != 0xFE) continue;
                    size_t len = d[o - 40] | d[o - 39] << 8;
                    if (len < 92 || o - 40 + len > d.size()) len = d.size() - (o - 40);
                    r.assign(d.begin() + (ptrdiff_t)(o - 40), d.begin() + (ptrdiff_t)(o - 40 + len));
                    break;
                }
                break;
            }
        }
    }
    close(fd);
    return r;
}
/* the FileVersion of a PE file's VS_FIXEDFILEINFO ("14.44.35211.0"); "" when it has none */
std::string pe_version(const std::string &path)
{
    std::vector<uint8_t> d = pe_version_info(path);
    if (d.size() < 92) return "";
    auto w = [&](size_t q) { return (unsigned)(d[q] | d[q + 1] << 8); };
    return std::to_string(w(50)) + "." + std::to_string(w(48)) + "." + std::to_string(w(54)) + "." + std::to_string(w(52));
}
/* a string of a PE file's version resource ("ProductName"), from any of its string tables, as UTF-8 (ASCII
 * only; others become '?'); "" when it has none. Every length is checked against its parent block. */
std::string pe_version_string(const std::string &path, const char *key)
{
    std::vector<uint8_t> d = pe_version_info(path);
    auto w = [&](size_t q) { return (size_t)(d[q] | d[q + 1] << 8); };
    struct Node { size_t at, end, value, vlen, kids; bool text; };
    /* the block at `at` inside [at, lim): its key compared with k (ASCII, case-insensitive) */
    auto node = [&](size_t at, size_t lim, Node &n, const char *k) {
        if (at + 6 > lim) return false;
        size_t len = w(at);
        if (len < 6 || at + len > lim) return false;
        n.at = at; n.end = at + len; n.vlen = w(at + 2); n.text = w(at + 4) == 1;
        bool eq = true; size_t q = at + 6, i = 0;
        for (; q + 1 < n.end && w(q); q += 2) {
            if (!k || !k[i] || w(q) >= 0x80 || tolower((int)w(q)) != tolower((unsigned char)k[i])) eq = false;
            if (k && k[i]) i++;   /* never past k's end */
        }
        if (k && k[i]) eq = false;
        q += 2;
        n.value = at + ((q - at + 3) & ~(size_t)3);
        size_t vb = n.text ? n.vlen * 2 : n.vlen;
        n.kids = std::min(n.end, at + ((n.value + vb - at + 3) & ~(size_t)3));
        return !k || eq;
    };
    Node root, sfi, tab, str;
    if (d.size() < 92 || !node(0, d.size(), root, nullptr)) return "";
    for (size_t a = root.kids; a < root.end && node(a, root.end, sfi, nullptr); a += (w(a) + 3) & ~(size_t)3) {
        if (!node(a, root.end, sfi, "StringFileInfo")) continue;
        for (size_t b = sfi.kids; b < sfi.end && node(b, sfi.end, tab, nullptr); b += (w(b) + 3) & ~(size_t)3)
            for (size_t c = tab.kids; c < tab.end && node(c, tab.end, str, nullptr); c += (w(c) + 3) & ~(size_t)3) {
                if (!node(c, tab.end, str, key)) continue;
                std::string r;
                for (size_t q = str.value; q + 1 < str.end && w(q) && r.size() < str.vlen; q += 2) r += w(q) < 0x80 ? (char)w(q) : '?';
                return r;
            }
    }
    return "";
}
/* "14.44.35211.0" vs "v14.40.33810.00": <0, 0, >0 */
int version_cmp(const std::string &a, const std::string &b)
{
    const char *p = a.c_str(), *q = b.c_str();
    if (*p == 'v') p++;
    if (*q == 'v') q++;
    for (int i = 0; i < 4; i++) {
        unsigned long x = strtoul(p, (char **)&p, 10), y = strtoul(q, (char **)&q, 10);
        if (x != y) return x < y ? -1 : 1;
        if (*p == '.') p++;
        if (*q == '.') q++;
    }
    return 0;
}
std::string short_version(const std::string &v)   /* "v14.44.35211.00" -> "14.44.35211" */
{
    std::string s = v[0] == 'v' ? v.substr(1) : v;
    size_t d = s.rfind('.');
    if (std::count(s.begin(), s.end(), '.') == 3 && d != std::string::npos) s.resize(d);
    return s;
}

/* ------------------------------------------------------------------ output */

/* a foreground install (titania --install-redist): SIGINT/SIGTERM/SIGHUP end it together with the
 * installer or download it runs (their own process group, see run), and SIGUSR1 (the loader stopped
 * waiting for it) sends its output to the log and moves it out of the terminal's session, so that
 * it finishes in the background */
volatile pid_t fg_child_group;
volatile sig_atomic_t fg_detached;
int fg_logfd = -1;
/* review 73a F8: the private installer copy being run (install_one), removed when a signal ends the install */
char run_copy[4096], run_copy_dir[4096];
volatile sig_atomic_t run_copy_set;
void fg_stop(int sig)
{
    pid_t g = fg_child_group;
    if (g > 0) kill(-g, SIGTERM);
    if (run_copy_set) { unlink(run_copy); rmdir(run_copy_dir); }
    _exit(128 + sig);
}
void fg_detach(int)
{
    if (fg_logfd >= 0) { dup2(fg_logfd, 1); dup2(fg_logfd, 2); }
    setsid();
    fg_detached = 1;
}
/* The install window (src/redist_ui.cpp) runs `titania --install-redist` with TITANIA_REDIST_PROGRESS_FD: what the
 * install does goes there as well, one line per event, fields separated by tabs (none inside a field):
 *   item  ID LABEL ARCHS          an entry this run installs, in order; ARCHS: its installer runs ("x64,x86",
 *                                 "x86", or "x64+x86": one installer for both)
 *   step  ID ARCH KIND TEXT       KIND wait, download, cached (a verified cached installer), verify, install,
 *                                 detail (an installer's package or action, from its log), archdone (ARCH is
 *                                 installed); ARCH x64, x86 or -
 *   bytes ID ARCH DONE TOTAL BPS  a download (TOTAL 0: not known yet)
 *   done  ID VERSIONS             installed
 *   fail  ID REASON RETRY         not installed: why, and the command that retries
 * A write that fails (the window is gone) turns the events off; the install goes on. */
int progress_fd = -1;
/* A background job's events also go to <prefix>/<stem>.progress (job_progress_path): a program that needs the entry
 * while the job runs waits for the job in its window instead of starting a second install, and shows the job's
 * progress from that file (attach_wait). The job truncates it when it takes the prefix lock and removes it before it
 * lets go; plain writes of whole lines (O_APPEND): readers only skip a torn last line. The job holds a shared flock on
 * it while it lives: a file nobody holds is a killed job's (review 267 L1) and is not read. */
int job_events_fd = -1;
const char *progress_id = "-";   /* the entry being installed */
void event_write(int &fd, const std::string &l)
{
    ssize_t r;
    while ((r = write(fd, l.data(), l.size())) < 0 && errno == EINTR) {}
    if (r != (ssize_t)l.size()) { close(fd); fd = -1; }
}
void event(std::initializer_list<std::string> fields)
{
    if (progress_fd < 0 && job_events_fd < 0) return;
    std::string l;
    for (const std::string &f : fields) {
        if (!l.empty()) l += '\t';
        for (char c : f) l += c == '\t' || c == '\n' || c == '\r' ? ' ' : c;
    }
    l += '\n';
    /* one write: the window reads whole lines (a pipe write up to PIPE_BUF is atomic) */
    if (l.size() > 4000) { l.resize(3999); l += '\n'; }
    if (progress_fd >= 0) event_write(progress_fd, l);
    if (job_events_fd >= 0) event_write(job_events_fd, l);
}
struct Out {
    bool fg = false;     /* foreground: progress and results on stderr */
    FILE *log = nullptr;
    void say(const char *fmt, ...) __attribute__((format(printf, 2, 3)))
    {
        char b[2048];
        va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
        line(b);
    }
    void line(const char *b)
    {
        if (fg && !fg_detached) fprintf(stderr, "%s\n", b);
        if (log) {
            time_t t = time(nullptr); struct tm tm; localtime_r(&t, &tm);
            char ts[32]; strftime(ts, sizeof ts, "%F %T", &tm);
            fprintf(log, "%s %s\n", ts, b);
            fflush(log);
        }
    }
    /* a step of the install: said (stderr, log) and an event for the window */
    void step(const char *arch, const char *kind, const char *fmt, ...) __attribute__((format(printf, 4, 5)))
    {
        char b[2048];
        va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
        line(b);
        event({ "step", progress_id, arch ? arch : "-", kind, b });
    }
};

/* ------------------------------------------------------------------ child processes */

struct RunOpts {
    std::vector<std::string> set_env, unset_env;
    int out_fd = -1;          /* stdout and stderr of the child; -1: inherit */
    bool err_inherit = false; /* keep stderr even with out_fd (curl's progress bar) */
    std::string *capture = nullptr;   /* stdout into a string instead */
    int timeout = 0;          /* seconds; the process group is killed after that */
    bool own_group = true;    /* false: the caller's process group (the terminal's Ctrl-C reaches it), no timeout kill */
    std::string cwd;          /* absolute: the child's directory */
    int detach_after = 0;     /* seconds: stop waiting, send the child SIGUSR1 and return -2 (it goes on) */
    std::function<void()> tick;   /* called about every 200 ms while the child runs (progress) */
};
/* fork + exec, wait; the exit code, 128+signal, or -1 when it could not run */
int run(const std::vector<std::string> &argv, const RunOpts &o)
{
    std::vector<std::string> env;
    for (char **e = environ; *e; e++) {
        const char *eq = strchr(*e, '=');
        if (!eq) continue;
        std::string name(*e, (size_t)(eq - *e));
        bool drop = name == "TITANIA_SPAWN_FD" || name == "TITANIA_RAW_ARGS" || name == "TITANIA_MSI_DELEGATED";
        for (const std::string &u : o.unset_env) drop |= name == u;
        for (const std::string &s : o.set_env) drop |= !s.compare(0, name.size() + 1, name + "=");
        if (!drop) env.push_back(*e);
    }
    for (const std::string &s : o.set_env) env.push_back(s);
    std::vector<char *> av, ev;
    for (const std::string &a : argv) av.push_back((char *)a.c_str());
    av.push_back(nullptr);
    for (const std::string &e : env) ev.push_back((char *)e.c_str());
    ev.push_back(nullptr);
    int pfd[2] = { -1, -1 };
    if (o.capture && pipe2(pfd, O_CLOEXEC)) return -1;
    int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    pid_t pid = fork();
    if (pid < 0) { if (pfd[0] >= 0) { close(pfd[0]); close(pfd[1]); } close(devnull); return -1; }
    if (pid == 0) {
        if (o.own_group) setpgid(0, 0);
        if (o.cwd[0] == '/' && chdir(o.cwd.c_str())) {}
        sigset_t none; sigemptyset(&none); sigprocmask(SIG_SETMASK, &none, nullptr);
        dup2(devnull, 0);
        if (o.capture) dup2(pfd[1], 1);
        else if (o.out_fd >= 0) dup2(o.out_fd, 1);
        if (o.out_fd >= 0 && !o.err_inherit) dup2(o.out_fd, 2);
        syscall(SYS_close_range, 3u, ~0u, 0u);
        execvpe(av[0], av.data(), ev.data());
        _exit(127);
    }
    close(devnull);
    if (o.own_group) { setpgid(pid, pid); fg_child_group = pid; }   /* both sides: no window in which a stop misses it */
    if (o.capture) {
        close(pfd[1]);
        char b[4096]; ssize_t n;
        /* review 73b N1: SIGUSR1 (fg_detach) may interrupt the read; the capture goes on */
        for (;;) {
            if (o.tick) {
                struct pollfd p = { pfd[0], POLLIN, 0 };
                int r = poll(&p, 1, 200);
                o.tick();
                if (r <= 0) continue;   /* EINTR too */
            }
            n = read(pfd[0], b, sizeof b);
            if (n > 0) o.capture->append(b, (size_t)n);
            else if (!(n < 0 && errno == EINTR)) break;
        }
        close(pfd[0]);
    }
    time_t start = time(nullptr);
    int st = 0;
    bool timed = o.timeout || o.detach_after || o.tick;
    for (;;) {
        pid_t w = waitpid(pid, &st, timed ? WNOHANG : 0);
        if (w == pid) break;
        if (w < 0 && errno != EINTR) { fg_child_group = 0; return -1; }
        if (o.detach_after && time(nullptr) - start >= o.detach_after) { kill(pid, SIGUSR1); return -2; }
        if (o.timeout && o.own_group && time(nullptr) - start > o.timeout) {
            kill(-pid, SIGKILL);
            waitpid(pid, &st, 0);
            fg_child_group = 0;
            return 128 + SIGKILL;
        }
        if (timed) poll(nullptr, 0, 200);
        if (o.tick) o.tick();
    }
    fg_child_group = 0;
    if (o.timeout && o.own_group) kill(-pid, SIGKILL);   /* what the installer left running in its group */
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}
bool have_curl()
{
    const char *path = getenv("PATH");
    std::string p = path ? path : "/usr/bin:/bin";
    size_t s = 0;
    while (s <= p.size()) {
        size_t e = p.find(':', s);
        if (e == std::string::npos) e = p.size();
        std::string d = p.substr(s, e - s);
        if (!d.empty() && !access((d + "/curl").c_str(), X_OK)) return true;
        s = e + 1;
    }
    return false;
}

/* ------------------------------------------------------------------ verification */

std::vector<unsigned char> pem_to_der(const char *pem, size_t len)
{
    std::vector<unsigned char> der;
    BIO *b = BIO_new_mem_buf(pem, (int)len);
    X509 *x = PEM_read_bio_X509(b, nullptr, nullptr, nullptr);
    BIO_free(b);
    if (!x) return der;
    unsigned char *p = nullptr;
    int n = i2d_X509(x, &p);
    if (n > 0) der.assign(p, p + n);
    OPENSSL_free(p);
    X509_free(x);
    return der;
}
const char *trust_text(LONG r)
{
    switch ((DWORD)r) {
    case 0x800B0100: return "it is not signed";
    case 0x80096010: return "its signature does not match its contents (changed or damaged)";
    case 0x800B0109: return "it is not signed by Microsoft (the certificate chain does not end at Microsoft's root)";
    case 0x800B010A: return "its certificate chain is broken";
    case 0x800B0110: return "its certificate is not for code signing";
    case 0x80092003: return "it cannot be read";
    }
    return "its signature is not valid";
}

/* ------------------------------------------------------------------ the table */

enum : unsigned { ROOT_MS_2011 = 1, ROOT_MS_2001 = 2, ROOT_VERISIGN_G5 = 4, ROOT_MS_2010 = 8 };
struct Root { unsigned bit; const char *pem; size_t len; };
const Root ROOTS[] = {
    { ROOT_MS_2011, MS_ROOT_2011, sizeof MS_ROOT_2011 - 1 },
    { ROOT_MS_2001, MS_ROOT_2001, sizeof MS_ROOT_2001 - 1 },
    { ROOT_VERISIGN_G5, VERISIGN_G5_ROOT, sizeof VERISIGN_G5_ROOT - 1 },   /* NVIDIA's packages */
    { ROOT_MS_2010, MS_ROOT_2010, sizeof MS_ROOT_2010 - 1 },   /* Windows component signing (Windows Code Signing PCA 2024: GameInput) */
};

/* what an installed entry leaves in the prefix, per architecture (%ARCH% is x64 or x86):
 *   CHK_REG   a = key under HKLM, b = a DWORD value that must be 1; the key's "Version" string, when
 *             it has one, is the installed version
 *   CHK_FILE  a = a file in the architecture's system directory (system32 / SysWOW64)
 *   CHK_SXS   a = a side-by-side assembly ("microsoft.vc90.crt") of at least the entry's version in
 *             C:\windows\winsxs, with its manifest in winsxs\Manifests; b = a file it must hold
 *   CHK_FILEVER a = a file in the architecture's system directory with a FileVersion of at least b; the
 *             first such check's file version is the installed version
 *   CHK_KEY   a = a key under HKLM that must exist (a COM class's InprocServer32)
 *   CHK_PATH  a = a file below C:\ ("program files (x86)/nvidia corporation/physx/common/physxloader.dll"; any case)
 *   CHK_REGSZ a = key under HKLM (either registry view), b = a string value that must not be empty: the installed
 *             version (EdgeUpdate's Clients\{app} "pv")
 * A registry key of the x86 architecture counts in either registry view (see reg_view32). */
enum CheckKind { CHK_END = 0, CHK_REG, CHK_FILE, CHK_SXS, CHK_FILEVER, CHK_KEY, CHK_PATH, CHK_REGSZ };
struct Check { CheckKind kind; const char *a, *b; };
struct Source { const char *url, *sha256; };   /* sha256: NULL for a link whose target changes */

struct Entry {
    const char *id;          /* "vc2015": the command line, environment variable and file names */
    const char *label;       /* "Microsoft Visual C++ 2015-2022 runtime" */
    const char *name;        /* in a sentence: "the Microsoft Visual C++ runtime" */
    const char *poss;        /* "Microsoft's Visual C++ runtime" */
    const char *version;     /* of a pinned installer; NULL: the installer's own file version */
    Source src[2];           /* x64, x86; a NULL url: not for this architecture */
    unsigned roots;          /* ROOT_* the signature may chain to */
    const char *signer;      /* the signer's subject: "/O=<organization>" (and the common name the same), or
                                "/O=<organization>/CN=<common name>" */
    const char *triggers;    /* DLL names (lowercase, no extension, a trailing * matches the rest), space separated:
                                a program asking for one that is not in the prefix starts the install */
    const char *args;        /* the silent command line */
    const char *log_opt;     /* the option that takes a log file, or NULL */
    bool burn;               /* a WiX Burn bundle: its log has the whole exit code */
    bool new_prefix;         /* installed into every new prefix */
    Check checks[6];
    const char *cache_stem;  /* cache file: <stem>.<arch>.exe (.msi: a Windows Installer package, run by msiexec /i) */
    const char *state_stem;  /* <prefix>/<stem>.state, .log; C:\windows\temp\<stem>_<arch>.log */
    const char *fallback;    /* what programs do without it (the failure message) */
    const char *retry;       /* the command that retries, before the prefix */
    const char *min_version = nullptr;   /* an unpinned installer must be at least this version */
    bool all_archs = false;  /* the one installer (src[1], a 32-bit program) installs both architectures: run once, checked for x64 and x86 */
    const char *tmpdir = nullptr;   /* an archive that only unpacks: its directory under C:\windows\temp (%TMP% in args), removed before and after */
    const char *then = nullptr;     /* and the setup program in it to run next, with its arguments ("DXSETUP.exe /silent") */
    const char *classes = nullptr;   /* COM classes (lowercase "{clsid}", or a lowercase ProgID where * matches any run; space separated)
                                        that are the entry's: activation prefers its registered server over a builtin, and
                                        asking for one that is not registered starts the install, as a trigger DLL does */
    const char *needs = nullptr;  /* ids (space separated) of entries that must be installed in the prefix first */
    const char *then_verify = nullptr;   /* unpacked files (in tmpdir) whose signatures must check out like the installer's before `then` runs */
    bool then_log = false;   /* log_opt goes to `then` (a Windows Installer package), not to the archive */
    bool any_bitness = false;   /* the one 64-bit installer (src[0]) serves programs of both bitnesses (WebView2: the
                                   x64 runtime hosts 32-bit programs too); checked once, for x64 */
    const char *key_triggers = nullptr;   /* registry keys (lowercase, below HKLM/HKCU, either view; space separated)
                                             a program looks for the runtime with: opening one that is not there
                                             starts the install in the background, as a running program's
                                             LoadLibrary of a trigger DLL does */
    unsigned max_mib = 0;   /* the largest download in MiB; 0: DEFAULT_MAX_MIB (review 79 F1: WebView2's installer grows
                               with every Edge release and was at 281 MiB in 2026) */
    /* review 79 F2: what an unpinned installer ("latest" link) must be besides Microsoft-signed and at least
     * min_version, so that another Microsoft-signed program behind the link is refused */
    const char *below_version = nullptr;   /* its version is lower than this one (a major.minor bound) */
    const char *product_name = nullptr;    /* its version resource's ProductName, exactly */
    const char *original_filename = nullptr;   /* and OriginalFilename (case-insensitive) */
    /* review 79 F4: the vendor's own installer processes (lowercase image-name prefixes, space separated): a program
     * often runs its own bootstrapper (MicrosoftEdgeWebview2Setup.exe). While one runs in the prefix, the trigger
     * starts nothing and a job waits for it; the runtime there afterwards counts whatever the installer's exit code
     * (EdgeUpdate reports a concurrent install as an error) */
    const char *own_installers = nullptr;
    /* the download (src[0], pinned) is a ZIP archive, a NuGet package, and the installer is this member of it
     * (cache file: <stem>.<arch> + its extension), with this SHA-256; its signature is checked like a download's */
    const char *member = nullptr;
    const char *member_sha256 = nullptr;
};

const Entry ENTRIES[] = {
    { "vc2015", "Microsoft Visual C++ 2015-2022 runtime", "the Microsoft Visual C++ runtime", "Microsoft's Visual C++ runtime", nullptr,
      { { "https://aka.ms/vs/17/release/vc_redist.x64.exe", nullptr }, { "https://aka.ms/vs/17/release/vc_redist.x86.exe", nullptr } },
      ROOT_MS_2011, "/O=Microsoft Corporation",
      /* the DLLs of vc_redist (Titania has no builtin of them: a program asking for one waits for the install) */
      "vcruntime140 vcruntime140_1 vcruntime140_threads msvcp140 msvcp140_1 msvcp140_2 msvcp140_atomic_wait msvcp140_codecvt_ids "
      "concrt140 vcomp140 mfc140* mfcm140* vccorlib140 vcamp140",
      "/install /quiet /norestart", "/log", true, true,
      { { CHK_REG, "software\\microsoft\\visualstudio\\14.0\\vc\\runtimes\\%ARCH%", "Installed" }, { CHK_FILE, "msvcp140.dll", nullptr },
        { CHK_FILE, "vcruntime140.dll", nullptr } },
      "vc_redist", "vcredist", "Programs that need it do not start without it", "titania --install-vcredist", "14.0" },
    /* The older VC++ runtimes: installed when a program asks for one of their DLLs. Their files no longer change, so the
     * SHA-256 is pinned. 2005 and 2008 install side-by-side assemblies (winsxs), the others into the system directories. */
    { "vc2005", "Microsoft Visual C++ 2005 SP1 (MFC security update) runtime", "the Microsoft Visual C++ 2005 runtime", "Microsoft's Visual C++ 2005 runtime", "8.0.50727.6195",
      { { "https://download.microsoft.com/download/8/B/4/8B42259F-5D70-43F4-AC2E-4B208FD8D66A/vcredist_x64.EXE",
          "4487570bd86e2e1aac29db2a1d0a91eb63361fcaac570808eb327cd4e0e2240d" },
        { "https://download.microsoft.com/download/8/B/4/8B42259F-5D70-43F4-AC2E-4B208FD8D66A/vcredist_x86.EXE",
          "8648c5fc29c44b9112fe52f9a33f80e7fc42d10f3b5b42b2121542a13e44adfd" } },
      ROOT_MS_2011, "/O=Microsoft Corporation",
      "msvcr80 msvcp80 msvcm80 mfc80* mfcm80* atl80 vcomp", "/q:a /c:\"msiexec /i vcredist.msi /qn\"", nullptr, false, false,
      { { CHK_SXS, "microsoft.vc80.crt", "msvcr80.dll" }, { CHK_SXS, "microsoft.vc80.mfc", "mfc80.dll" } },
      "vc2005", "redist-vc2005", "Programs that need it do not start without it", "titania --install-redist vc2005" },
    { "vc2008", "Microsoft Visual C++ 2008 SP1 (MFC security update) runtime", "the Microsoft Visual C++ 2008 runtime", "Microsoft's Visual C++ 2008 runtime", "9.0.30729.6161",
      { { "https://download.microsoft.com/download/5/D/8/5D8C65CB-C849-4025-8E95-C3966CAFD8AE/vcredist_x64.exe",
          "c5e273a4a16ab4d5471e91c7477719a2f45ddadb76c7f98a38fa5074a6838654" },
        { "https://download.microsoft.com/download/5/D/8/5D8C65CB-C849-4025-8E95-C3966CAFD8AE/vcredist_x86.exe",
          "8742bcbf24ef328a72d2a27b693cc7071e38d3bb4b9b44dec42aa3d2c8d61d92" } },
      ROOT_MS_2011, "/O=Microsoft Corporation",
      "msvcr90 msvcp90 msvcm90 mfc90* mfcm90* atl90 vcomp90", "/q", nullptr, false, false,
      { { CHK_SXS, "microsoft.vc90.crt", "msvcr90.dll" }, { CHK_SXS, "microsoft.vc90.mfc", "mfc90.dll" } },
      "vc2008", "redist-vc2008", "Programs that need it do not start without it", "titania --install-redist vc2008" },
    { "vc2010", "Microsoft Visual C++ 2010 SP1 runtime", "the Microsoft Visual C++ 2010 runtime", "Microsoft's Visual C++ 2010 runtime", "10.0.40219.1",
      { { "https://download.microsoft.com/download/1/6/5/165255E7-1014-4D0A-B094-B6A430A6BFFC/vcredist_x64.exe",
          "f3b7a76d84d23f91957aa18456a14b4e90609e4ce8194c5653384ed38dada6f3" },
        { "https://download.microsoft.com/download/1/6/5/165255E7-1014-4D0A-B094-B6A430A6BFFC/vcredist_x86.exe",
          "99dce3c841cc6028560830f7866c9ce2928c98cf3256892ef8e6cf755147b0d8" } },
      ROOT_MS_2011, "/O=Microsoft Corporation",
      "msvcr100 msvcp100 mfc100* mfcm100* atl100 vcomp100", "/q /norestart", nullptr, false, false,
      { { CHK_REG, "software\\microsoft\\visualstudio\\10.0\\vc\\vcredist\\%ARCH%", "Installed" }, { CHK_FILE, "msvcr100.dll", nullptr },
        { CHK_FILE, "msvcp100.dll", nullptr }, { CHK_FILE, "mfc100.dll", nullptr } },
      "vc2010", "redist-vc2010", "Programs that need it do not start without it", "titania --install-redist vc2010" },
    { "vc2012", "Microsoft Visual C++ 2012 Update 4 runtime", "the Microsoft Visual C++ 2012 runtime", "Microsoft's Visual C++ 2012 runtime", "11.0.61030.0",
      { { "https://download.microsoft.com/download/1/6/B/16B06F60-3B20-4FF2-B699-5E9B7962F9AE/VSU_4/vcredist_x64.exe",
          "681be3e5ba9fd3da02c09d7e565adfa078640ed66a0d58583efad2c1e3cc4064" },
        { "https://download.microsoft.com/download/1/6/B/16B06F60-3B20-4FF2-B699-5E9B7962F9AE/VSU_4/vcredist_x86.exe",
          "b924ad8062eaf4e70437c8be50fa612162795ff0839479546ce907ffa8d6e386" } },
      ROOT_MS_2001, "/O=Microsoft Corporation",
      "msvcr110 msvcp110 mfc110* mfcm110* atl110 vcomp110 vccorlib110 vcamp110", "/install /quiet /norestart", "/log", true, false,
      { { CHK_REG, "software\\microsoft\\visualstudio\\11.0\\vc\\runtimes\\%ARCH%", "Installed" }, { CHK_FILE, "msvcr110.dll", nullptr },
        { CHK_FILE, "msvcp110.dll", nullptr }, { CHK_FILE, "mfc110.dll", nullptr } },
      "vc2012", "redist-vc2012", "Programs that need it do not start without it", "titania --install-redist vc2012" },
    { "vc2013", "Microsoft Visual C++ 2013 Update 5 (12.0.40664) runtime", "the Microsoft Visual C++ 2013 runtime", "Microsoft's Visual C++ 2013 runtime", "12.0.40664.0",
      { { "https://aka.ms/highdpimfc2013x64enu",
          "a4bba7701e355ae29c403431f871a537897c363e215cafe706615e270984f17c" },
        { "https://aka.ms/highdpimfc2013x86enu",
          "53b605d1100ab0a88b867447bbf9274b5938125024ba01f5105a9e178a3dcdbd" } },
      ROOT_MS_2001, "/O=Microsoft Corporation",
      "msvcr120 msvcp120 mfc120* mfcm120* atl120 vcomp120 vccorlib120 vcamp120", "/install /quiet /norestart", "/log", true, false,
      { { CHK_REG, "software\\microsoft\\visualstudio\\12.0\\vc\\runtimes\\%ARCH%", "Installed" }, { CHK_FILE, "msvcr120.dll", nullptr },
        { CHK_FILE, "msvcp120.dll", nullptr }, { CHK_FILE, "mfc120.dll", nullptr } },
      "vc2013", "redist-vc2013", "Programs that need it do not start without it", "titania --install-redist vc2013" },
    /* The DirectX End-User Runtime (June 2010, the last one): D3DX 9/10/11, D3DCompiler 33-43, XAudio2 2.0-2.7, XACT,
     * X3DAudio, XAPOFX, XInput 1.1-1.3. One 32-bit package (a WEXTRACT archive around DXSETUP.exe) installs the x64 and
     * the x86 DLLs. Microsoft re-signed the file in 2025 (SHA-2, Root 2011); the pin is that file. XInput is not a
     * trigger: Titania's builtin xinput serves those names (src/loader.cpp, builtin-only), see docs/arch/crt.md. */
    { "directx", "Microsoft DirectX End-User Runtime (June 2010)", "the Microsoft DirectX End-User Runtime", "Microsoft's DirectX End-User Runtime (June 2010)", "9.29.952.3111",
      { { nullptr, nullptr },
        { "https://download.microsoft.com/download/8/4/A/84A35BF1-DAFE-4AE8-82AF-AD2AE20B6B14/directx_Jun2010_redist.exe",
          "053f76dcbb28802e23341b6a787e3b0791c0fa5c8d4d011b1044172dbf89c73b" } },
      ROOT_MS_2011, "/O=Microsoft Corporation",
      "d3dx9_* d3dx10 d3dx10_* d3dx11_* d3dcsx_42 d3dcsx_43 d3dcompiler_33 d3dcompiler_34 d3dcompiler_35 d3dcompiler_36 d3dcompiler_37 "
      "d3dcompiler_38 d3dcompiler_39 d3dcompiler_40 d3dcompiler_41 d3dcompiler_42 d3dcompiler_43 xactengine2_* xactengine3_* "
      "xaudio2_0 xaudio2_1 xaudio2_2 xaudio2_3 xaudio2_4 xaudio2_5 xaudio2_6 xaudio2_7 x3daudio1_0 x3daudio1_1 x3daudio1_2 x3daudio1_3 "
      "x3daudio1_4 x3daudio1_5 x3daudio1_6 x3daudio1_7 xapofx1_0 xapofx1_1 xapofx1_2 xapofx1_3 xapofx1_4 xapofx1_5",
      "/Q /T:%TMP% /C", nullptr, false, false,
      { { CHK_FILEVER, "d3dx9_43.dll", "9.29.952.3111" }, { CHK_FILEVER, "d3dx10_43.dll", "9.29.952.3111" }, { CHK_FILEVER, "d3dx11_43.dll", "9.29.952.3111" },
        { CHK_FILEVER, "d3dcompiler_43.dll", "9.29.952.3111" }, { CHK_FILEVER, "xaudio2_7.dll", "9.29.1962.0" }, { CHK_FILEVER, "xactengine3_7.dll", "9.29.1962.0" } },
      "directx_Jun2010_redist", "redist-directx", "Programs that need it do not start without it", "titania --install-redist directx", nullptr, true,
      "redist-directx", "DXSETUP.exe /silent",
      /* XAudio2 2.4-2.7 (and 2.7's debug engine), the AudioVolumeMeter and AudioReverb of 2.0-2.7: COM classes of its
       * xaudio2_*.dll, which Titania has no builtin of */
      "{5a508685-a254-4fba-9b82-9a24b00306af} {db05ea35-0329-4d4b-a53a-6dead03d3852} "
      "{3eda9b49-2085-498b-9bb2-39a6778493de} {4c9b6dde-6809-46e6-a278-9b6a97588670} "
      "{03219e78-5bc3-44d1-b92e-f63d89cc6526} {c0c56f46-29b1-44e9-9939-a32ce86867e2} "
      "{c1e3f122-a2ea-442c-854f-20d98f8357a1} {f5ca7b34-8055-42c0-b836-216129eb7e30} "
      "{e180344b-ac83-4483-959e-18a5c56a5e19} {c7338b95-52b8-4542-aa79-42eb016c8c1c} "
      "{2139e6da-c341-4774-9ac3-b4e026347f64} {e48c5a3f-93ef-43bb-a092-2c7ceb946f27} "
      "{cac1105f-619b-4d04-831a-44e1cbf12d57} {6f6ea3a9-2cf5-41cf-91c1-2170b1540063} "
      "{f4769300-b949-4df9-b333-00d33932e9a6} {629cf0de-3ecc-41e7-9926-f7e43eebec51} "
      "{9cab402c-1d37-44b4-886d-fa4f36170a4c} {8bb7778b-645b-4475-9a73-1de3170bd3af} "
      "{d06df0d0-8518-441e-822f-5451d5c595b8} {cecec95a-d894-491a-bee3-5e106fb59f2d} "
      "{6a93130e-1d53-41d1-a9cf-e758800bb179}" },
    /* MSXML 4.0 SP3 with its last security update (MS13-002): a whole Windows Installer package of 4.30.2117.0 in
     * Microsoft's cabinet stub, which runs `msiexec /i msxml.msi /l*v %SYSTEMROOT%\msxml4-KB2758694-enu.LOG <args>`.
     * 32-bit only (there never was a 64-bit MSXML 4): msxml4.dll in SysWOW64, the Microsoft.MSXML2 assemblies in winsxs,
     * the classes in the 32-bit registry view. Titania has no builtin of it: 64-bit programs fail to create its classes, as on Windows. */
    { "msxml4", "Microsoft XML Core Services 4.0 SP3 (KB2758694)", "MSXML 4.0", "Microsoft's MSXML 4.0", "4.30.2117.0",
      { { nullptr, nullptr },
        { "https://download.microsoft.com/download/8/0/0/8004b8cb-8cd3-415f-b51b-e8ce234af835/msxml4-KB2758694-enu.exe",
          "52d80e6e7ba94437199a2e6b51f00c7f483269c02bedec2253c4602f5209b31b" } },
      ROOT_MS_2001, "/O=Microsoft Corporation",
      "msxml4 msxml4r", "/qn /norestart", nullptr, false, false,
      { { CHK_REG, "software\\microsoft\\updates\\msxml4sp3\\q2758694", "IsInstalled" }, { CHK_FILE, "msxml4.dll", nullptr },
        { CHK_FILE, "msxml4r.dll", nullptr }, { CHK_SXS, "microsoft.msxml2", "msxml4.dll" },
        { CHK_KEY, "software\\classes\\clsid\\{88d969c0-f192-11d4-a65f-0040963251e5}\\inprocserver32", nullptr } },
      "msxml4", "redist-msxml4", "Programs that need it do not find its classes", "titania --install-redist msxml4", nullptr, false, nullptr, nullptr,
      "{88d969c0-f192-11d4-a65f-0040963251e5} {88d969c1-f192-11d4-a65f-0040963251e5} {88d969c2-f192-11d4-a65f-0040963251e5} {88d969c3-f192-11d4-a65f-0040963251e5} "
      "{88d969c4-f192-11d4-a65f-0040963251e5} {88d969c5-f192-11d4-a65f-0040963251e5} {88d969c6-f192-11d4-a65f-0040963251e5} {88d969c8-f192-11d4-a65f-0040963251e5} "
      "{88d969c9-f192-11d4-a65f-0040963251e5} {88d969ca-f192-11d4-a65f-0040963251e5} {88d969d6-f192-11d4-a65f-0040963251e5} "
      "{7c6e29bc-8b8b-4c3d-859e-af6cd158be0f} {00b7e0ab-817a-44ad-a04b-d1148d524136} msxml2.*.4.0" },
    /* NVIDIA PhysX System Software: the runtime of PhysX 2.x games (PhysXLoader.dll and the engine it picks by the SDK
     * version the game asks for). 9.14.0702 is the last release that is a Windows Installer package (later ones use
     * NVIDIA's own installer with services) and has the engines 2.7.1-2.8.4; one 32-bit package with the 32- and 64-bit
     * loaders, installed into Program Files (x86)\NVIDIA Corporation\PhysX\Common, which it adds to the system PATH
     * (the loader finds the DLLs through it: src/process.cpp reads the registry environment). Signed by NVIDIA under
     * VeriSign's G5 root. */
    { "physx", "NVIDIA PhysX System Software 9.14.0702", "the NVIDIA PhysX System Software", "NVIDIA's PhysX System Software", "9.14.0702",
      { { nullptr, nullptr },
        { "https://us.download.nvidia.com/Windows/9.14.0702/PhysX-9.14.0702-SystemSoftware.msi",
          "0a022e28accf5851be9d6577487cdcd3d3a3e2a8a21a64456b72b415c217f03c" } },
      ROOT_VERISIGN_G5, "/O=NVIDIA Corporation",
      "physxloader physxloader64 physxdevice physxdevice64 physxupdateloader physxupdateloader64", "/qn /norestart", "/l*v", false, false,
      { { CHK_PATH, "program files (x86)/nvidia corporation/physx/common/physxloader.dll", nullptr },
        { CHK_PATH, "program files (x86)/nvidia corporation/physx/common/physxloader64.dll", nullptr } },
      "physx", "redist-physx", "PhysX games do not start without it", "titania --install-redist physx", nullptr, true },
    /* the AGEIA-era engines 2.3.1-2.8.0, which 9.14 no longer has (games of 2006-2008): only on request, a missing
     * PhysXLoader.dll installs the current one above */
    { "physxlegacy", "NVIDIA PhysX System Software Legacy 9.13.0604", "the NVIDIA PhysX System Software Legacy", "NVIDIA's PhysX System Software Legacy", "9.13.0604",
      { { nullptr, nullptr },
        { "https://us.download.nvidia.com/Windows/9.13.0604/PhysX-9.13.0604-SystemSoftware-Legacy.msi",
          "2b78df4a9004f5c4220d62c363709e5ac5e2e58df9f2284df0254cbfa4970d91" } },
      ROOT_VERISIGN_G5, "/O=NVIDIA Corporation", nullptr, "/qn /norestart", "/l*v", false, false,
      { { CHK_PATH, "program files (x86)/nvidia corporation/physx/common/physxloader.dll", nullptr },
        { CHK_PATH, "program files (x86)/nvidia corporation/physx/engine/v2.3.1/physxcore.dll", nullptr } },
      "physx-legacy", "redist-physxlegacy", "Games on PhysX 2.3-2.7.0 cannot use hardware-independent physics without it",
      "titania --install-redist physxlegacy", nullptr, true },
    /* Microsoft XNA Framework 4.0 (managed assemblies in the .NET 4 GAC, XnaNative.dll, and a DirectX setup run of its
     * own): 32-bit only, and its package refuses to install without the .NET Framework 4. Nothing native asks for it
     * by DLL name, so it is installed on request. */
    { "xna40", "Microsoft XNA Framework Redistributable 4.0", "the Microsoft XNA Framework 4.0", "Microsoft's XNA Framework 4.0", "4.0.20823.0",
      { { nullptr, nullptr },
        { "https://download.microsoft.com/download/A/C/2/AC2C903B-E6E8-42C2-9FD7-BEBAC362A930/xnafx40_redist.msi",
          "47260420773a20443fb1e38a89b7f39c5237a80a842de598e6c8f7f90a3bbd6d" } },
      ROOT_MS_2011, "/O=Microsoft Corporation", nullptr, "/qn /norestart", "/l*v", false, false,
      { { CHK_REG, "software\\microsoft\\xna\\framework\\v4.0", "Installed" } },
      "xna40", "redist-xna40", "XNA games cannot run without it", "titania --install-redist xna40", nullptr, false, nullptr, nullptr, nullptr, "dotnet48" },
    /* Microsoft Edge WebView2 Runtime (Evergreen): the official standalone installer, an EdgeUpdate metainstaller
     * (32-bit, Microsoft-signed) behind Microsoft's link to the current build; the link names no checksum, so the
     * cached installer is re-checked against the link's target after a week and must be EdgeUpdate 1.3.300 or newer
     * within 1.3 (the 2026 generation; 1.3.319.41 tested), ProductName "Microsoft Edge Update", OriginalFilename
     * MicrosoftEdgeUpdateSetup.exe.
     * It installs EdgeUpdate and, through it, the x64 runtime per machine (it serves 32-bit programs too), which
     * writes what WebView2Loader looks for (EdgeUpdate\Clients and ClientState\{F3017226-...} in the 32-bit view).
     * EdgeUpdate's update service and scheduled tasks do not run here: no automatic updates. A program asking
     * WebView2Loader for the runtime (the loader opens ClientState\{F3017226-...}) starts the install. */
    { "webview2", "Microsoft Edge WebView2 Runtime (Evergreen)", "the Microsoft Edge WebView2 Runtime", "Microsoft's Edge WebView2 Runtime", nullptr,
      { { "https://go.microsoft.com/fwlink/?linkid=2124701", nullptr }, { nullptr, nullptr } },
      ROOT_MS_2011, "/O=Microsoft Corporation", nullptr, "/silent /install", nullptr, false, false,
      { { CHK_REGSZ, "software\\microsoft\\edgeupdate\\clients\\{f3017226-fe2a-4295-8bdf-00c3a9a7e4c5}", "pv" },
        { CHK_KEY, "software\\microsoft\\edgeupdate\\clientstate\\{f3017226-fe2a-4295-8bdf-00c3a9a7e4c5}", nullptr } },
      "webview2-standalone", "redist-webview2", "Programs that need WebView2 report that the runtime is missing",
      "titania --install-redist webview2", "1.3.300.0", false, nullptr, nullptr, nullptr, nullptr, nullptr, false, true,
      "software\\microsoft\\edgeupdate\\clientstate\\{f3017226-fe2a-4295-8bdf-00c3a9a7e4c5}", 1024,
      "1.4", "Microsoft Edge Update", "MicrosoftEdgeUpdateSetup.exe", "microsoftedge" },
    /* The .NET Framework 4.8: wanted by every .NET Framework program (src/process.cpp, managed executables) and by programs
     * that host the CLR (mscoree.dll). Windows 10 1903 and later have it built in: the offline installer's chainer
     * (ParameterInfo.xml: TargetOS 10.0 and CurrentBuildNumber > 17763) then reports it as already installed, and the
     * Windows 8-10 packages in it are servicing-stack (.cab) packages. Titania has no servicing stack, so it installs
     * the framework from the same file's Windows Installer package, the one the chainer applies on Windows 7
     * (netfx_Full_x64.msi: the 64- and 32-bit framework, external cabinet netfx_Full.mzz): the installer only unpacks
     * (/x:<dir> /q), the unpacked package and cabinet must be signed like the installer, then the package installs.
     * The shim mscoree.dll is not in it (on Windows it is a part of the OS): Titania's builtin (src/mscoree.cpp) goes to
     * the installed mscoreei.dll, and is there only once the checks below hold. */
    { "dotnet48", "Microsoft .NET Framework 4.8", "the Microsoft .NET Framework 4.8", "Microsoft's .NET Framework 4.8", "4.8.03761",
      { { "https://download.microsoft.com/download/f/3/a/f3a6af84-da23-40a5-8d1c-49cc10c8e76f/NDP48-x86-x64-AllOS-ENU.exe",
          "0a3a390c47e639d0f7fc65b21195fee6b7f65b066f80f70c60fab191d14b7e40" },
        { nullptr, nullptr } },
      ROOT_MS_2011, "/O=Microsoft Corporation", "mscoree", "/x:%TMP% /q", "/l*v", false, false,
      { { CHK_REG, "software\\microsoft\\net framework setup\\ndp\\v4\\full", "Install" },
        { CHK_PATH, "windows/microsoft.net/framework64/v4.0.30319/mscoreei.dll", nullptr }, { CHK_PATH, "windows/microsoft.net/framework64/v4.0.30319/clr.dll", nullptr },
        { CHK_PATH, "windows/microsoft.net/framework/v4.0.30319/mscoreei.dll", nullptr }, { CHK_PATH, "windows/microsoft.net/framework/v4.0.30319/clr.dll", nullptr } },
      "ndp48", "redist-dotnet48", ".NET Framework programs cannot run without it", "titania --install-redist dotnet48", nullptr, false,
      "redist-dotnet48", "netfx_Full_x64.msi /qn /norestart", nullptr, nullptr, "netfx_Full_x64.msi netfx_Full.mzz", true },
    /* .NET 6/8/9/10 (review N3): Microsoft's runtime installers (WiX Burn bundles of Windows Installer packages: dotnet.exe,
     * hostfxr, the shared frameworks), pinned to the last patch of each major (releases.json of 2026-11-10), one entry per
     * architecture: a program gets its own architecture's runtime only (C:\Program Files\dotnet, or Program Files (x86)
     * for x86). The Windows Desktop Runtime has Microsoft.NETCore.App and Microsoft.WindowsDesktop.App, the ASP.NET Core
     * Runtime Microsoft.AspNetCore.App. Triggered by a program's runtimeconfig.json (src/redist_dotnet.cpp: the trigger
     * names dotnet-desktop:<major> and aspnetcore:<major>, which no DLL has). */
#define TT_DOTNET_ROW(ID, MAJ, VER, ARCH, U64, S64, U86, S86, PF, LABEL, FW, FILE, FILESTEM, TRIG, WHO, SIGNER, NEEDS)                          \
    { ID, "Microsoft " LABEL " " MAJ " (" ARCH ")", "the Microsoft " LABEL " " MAJ, "Microsoft's " LABEL " " MAJ, VER,                   \
      { { U64, S64 }, { U86, S86 } }, ROOT_MS_2011, SIGNER, TRIG MAJ, "/install /quiet /norestart", "/log", true, false, \
      { { CHK_PATH, PF "/dotnet/dotnet.exe", nullptr }, { CHK_PATH, PF "/dotnet/shared/" FW "/" VER "/" FILE, nullptr } },                 \
      FILESTEM "-" VER "-win", "redist-" ID, WHO " do not start without it", "titania --install-redist " ID, nullptr, false, nullptr, nullptr, \
      nullptr, NEEDS }
#define TT_DOTNET_URL(DIR, STEM, VER, A) "https://builds.dotnet.microsoft.com/dotnet/" DIR "/" VER "/" STEM "-" VER "-win-" A ".exe"
#define TT_DOTNET_PAIR(MAJ, VER, S64, S86, DIR, STEM, LABEL, FW, FILE, IDP, TRIG, SIGNER, N64, N86)                                              \
    TT_DOTNET_ROW(IDP MAJ, MAJ, VER, "x64", TT_DOTNET_URL(DIR, STEM, VER, "x64"), S64, nullptr, nullptr, "program files", LABEL, FW, FILE, \
                  STEM, TRIG, ".NET programs that need it", SIGNER, N64),                                                                       \
    TT_DOTNET_ROW(IDP MAJ "x86", MAJ, VER, "x86", nullptr, nullptr, TT_DOTNET_URL(DIR, STEM, VER, "x86"), S86, "program files (x86)",    \
                  LABEL, FW, FILE, STEM, TRIG, "32-bit .NET programs that need it", SIGNER, N86)
#define TT_DESKTOP(MAJ, VER, S64, S86) TT_DOTNET_PAIR(MAJ, VER, S64, S86, "WindowsDesktop", "windowsdesktop-runtime", ".NET Desktop Runtime", \
                                                      "microsoft.windowsdesktop.app", "presentationframework.dll", "dotnet", "dotnet-desktop:", \
                                                      "/O=Microsoft Corporation/CN=.NET", nullptr, nullptr)
/* the ASP.NET Core 8 and 9 bundles are signed by "Microsoft Corporation" itself, the others by ".NET". The ASP.NET Core
 * Runtime is Microsoft.AspNetCore.App only (one package): it needs Microsoft.NETCore.App of its major, which the Desktop
 * Runtime of that major brings (review 135 F1) */
#define TT_ASPNET(MAJ, VER, S64, S86, SIGNER) TT_DOTNET_PAIR(MAJ, VER, S64, S86, "aspnetcore/Runtime", "aspnetcore-runtime", "ASP.NET Core Runtime", \
                                                             "microsoft.aspnetcore.app", "microsoft.aspnetcore.dll", "aspnet", "aspnetcore:", SIGNER, \
                                                             "dotnet" MAJ, "dotnet" MAJ "x86")
    TT_DESKTOP("6", "6.0.36",
        "0d20debb26fc8b2bc84f25fbd9d4596a6364af8517ebf012e8b871127b798941",
        "4e77bd970df0a06528ee88d33e4a8c9fb85beedbdd7219b017083acf0c3aa39e"),
    TT_DESKTOP("8", "8.0.34",
        "37aa8a02acc1973ddd7e3de993a02007ccef26b48fa35b09d087fa8ab4602795",
        "5c3b9172c69593b28b42df5e9def6d4e1e35085f7bc9b38fb3ac085ed790bcae"),
    TT_DESKTOP("9", "9.0.23",
        "eefb60bd0f3fb33c0787074cebc0467ffba32bcb01088613121649fc3bdb4a27",
        "8ec9c835bd1da748e18e100201f5a9551521b94c0165f19546749b72cbccd487"),
    TT_DESKTOP("10", "10.0.15",
        "e61b030c1673edfa3c0844502eff83198c46af9e7df70dfc6e2efc5b11ea513a",
        "0f55fc79174ea8daa11c339fba629b286ba6cadbb920a77de366b408b15315a5"),
    TT_ASPNET("6", "6.0.36",
        "06dbd26509079497c363b28060874d75d19c3797b83020f3c53f37faa755a61d",
        "af72a5b08fb14e95c1d05d2542d3de79d50e31e06cac181b2a1df3f87bc1f515",
        "/O=Microsoft Corporation/CN=.NET"),
    TT_ASPNET("8", "8.0.34",
        "bca9f91d9acd40fe7d3f47f3371253d628fb2a9ebecfe33aac444e3225456704",
        "cfd87fff8e744ad90138136e8123748d454c819aac537c1e32f5438dd2aeafd4",
        "/O=Microsoft Corporation"),
    TT_ASPNET("9", "9.0.23",
        "e9cb80b8543f36cdfb8802fa1a4f4873dd23a55bd236ddb25c0002c3b55128ef",
        "2a88118330402bd040caacf9bf49f74762f5a23a38563ca433d73edd2f5b7900",
        "/O=Microsoft Corporation"),
    TT_ASPNET("10", "10.0.15",
        "d15a124f8a221f9da1337333b713a5bd209fc1d712864d920946401a8fda3f07",
        "c706da3297df8a3892507360207f4fd1fdfdcdfc8dd816c28eb8afcba7f43a70",
        "/O=Microsoft Corporation/CN=.NET"),
#undef TT_DESKTOP
#undef TT_ASPNET
#undef TT_DOTNET_PAIR
#undef TT_DOTNET_URL
#undef TT_DOTNET_ROW
    /* GameInput (Microsoft's game controller API): Windows has the v0 API built in (system32\GameInput.dll), newer games
     * link Microsoft's loader stub (GameInput.lib), which looks for the redistributable's GameInputRedist.dll. Microsoft
     * ships the redistributable only in its NuGet package (redist/GameInputRedist.msi, x64, which installs both
     * architectures into C:\Program Files\Microsoft GameInput and the service GameInputRedistService). It has no
     * GameInput.dll: Titania's builtin (src/gameinput.cpp) goes to the installed GameInputRedist.dll, and is there only
     * once it is installed. Missing gameinput.dll, LoadLibrary of GameInputRedist.dll or a look for its registry key
     * installs it. */
    { "gameinput", "Microsoft GameInput redistributable", "the Microsoft GameInput runtime", "Microsoft's GameInput runtime", "4.1.315",
      { { "https://api.nuget.org/v3-flatcontainer/microsoft.gameinput/4.1.315/microsoft.gameinput.4.1.315.nupkg",
          "7573fefd17c17969db561064cdfa6cdfdbc580067df91858423e70ef349e3214" },
        { nullptr, nullptr } },
      ROOT_MS_2010, "/O=Microsoft Corporation", "gameinput gameinputredist", "/qn /norestart", "/l*v", false, false,
      { { CHK_PATH, "program files/microsoft gameinput/x64/gameinputredist.dll", nullptr },
        { CHK_PATH, "program files/microsoft gameinput/x86/gameinputredist.dll", nullptr } },
      "gameinput", "redist-gameinput", "Programs that use GameInput see no game controllers through it", "titania --install-redist gameinput",
      nullptr, false, nullptr, nullptr, nullptr, nullptr, nullptr, false, true, "software\\microsoft\\gameinput", 0,
      nullptr, nullptr, nullptr, nullptr, "redist/GameInputRedist.msi", "56def8990942132e8c966d47241fd81ca5e20a7a5faec46993595f0ed85b39dd" },
};
constexpr int N_ENTRIES = (int)(sizeof ENTRIES / sizeof ENTRIES[0]);

const Entry *entry_by_id(const char *id)
{
    for (const Entry &e : ENTRIES) if (!strcasecmp(e.id, id)) return &e;
    return nullptr;
}
bool trigger_match(const char *triggers, const char *lname)
{
    for (const char *p = triggers; p && *p;) {
        const char *e = strchr(p, ' ');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        if (n && p[n - 1] == '*' ? !strncmp(lname, p, n - 1) : (strlen(lname) == n && !strncmp(lname, p, n))) return true;
        p = e ? e + 1 : nullptr;
    }
    return false;
}
/* pat[0..n) against s, case-insensitively; * matches any run of characters */
bool glob_match(const char *pat, size_t n, const char *s)
{
    const char *pend = pat + n, *star = nullptr, *back = nullptr;
    while (*s) {
        if (pat < pend && *pat == '*') {
            star = ++pat;
            back = s;
        } else if (pat < pend && tolower((unsigned char)*pat) == tolower((unsigned char)*s)) {
            pat++; s++;
        } else if (star) {
            pat = star;
            s = ++back;
        } else {
            return false;
        }
    }
    while (pat < pend && *pat == '*') pat++;
    return pat == pend;
}
std::string upper(std::string s) { for (char &c : s) c = (char)toupper((unsigned char)c); return s; }

/* ------------------------------------------------------------------ verification */

bool test_hooks() { const char *h = getenv("TITANIA_TEST_HOOKS"); return h && h[0] == '1'; }
/* the entry's SHA-256 pin, then the Authenticode signature: it chains to one of the entry's roots, the
 * signer's organization is exactly the entry's (signer "/O=<organization>") and so is its common name.
 * TITANIA_VCREDIST_TEST_ROOT (a PEM file) replaces the roots for the tests' fixtures, only together
 * with TITANIA_TEST_HOOKS=1 (review 73a F5: not a knob of release use). sum: the file's SHA-256 when
 * the caller has it already. */
bool verify(const Entry &e, const std::string &path, const std::string &pin, const std::string &sum, std::string &why)
{
    if (!pin.empty() && strcasecmp((sum.empty() ? sha256_file(path) : sum).c_str(), pin.c_str())) {
        why = "the file does not have the expected SHA-256 (" + pin + ")";
        return false;
    }
    std::vector<std::vector<unsigned char>> ders;
    const char *t = test_hooks() ? getenv("TITANIA_VCREDIST_TEST_ROOT") : nullptr;
    if (t) {
        std::string pem;
        if (read_text(t, pem)) ders.push_back(pem_to_der(pem.data(), pem.size()));
    } else
        for (const Root &r : ROOTS) if (e.roots & r.bit) ders.push_back(pem_to_der(r.pem, r.len));
    std::vector<const unsigned char *> roots; std::vector<size_t> lens;
    for (const auto &d : ders) if (!d.empty()) { roots.push_back(d.data()); lens.push_back(d.size()); }
    if (roots.empty()) { why = "the trusted root certificate could not be read"; return false; }
    char subject[512], org[256], cn[256];
    LONG r = tt_authenticode_check_file(path.c_str(), roots.data(), lens.data(), (int)roots.size(), subject, sizeof subject, org, cn);
    if (r) { why = std::string("the signature check failed: ") + trust_text(r); return false; }
    /* review 73a F7: exact names, not a substring of the one-line subject ("O=Microsoft Corporation Xyz",
     * a CN that contains "/O=Microsoft Corporation") */
    std::string want = strncmp(e.signer, "/O=", 3) ? e.signer : e.signer + 3, want_cn = want;
    if (size_t c = want.find("/CN="); c != std::string::npos) { want_cn = want.substr(c + 4); want.resize(c); }   /* .NET's: "/O=Microsoft Corporation/CN=.NET" */
    if (strcmp(org, want.c_str()) || strcmp(cn, want_cn.c_str())) {
        std::string who = want_cn == want ? want : want + " (" + want_cn + ")";
        why = std::string("the signature check failed: the signer is not ") + who + " (" + subject + ")";
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------ download and cache */

std::string env_for(const Entry &e, const char *what, int ai)
{
    std::string n = "TITANIA_REDIST_" + std::string(what) + "_" + upper(e.id) + "_" + upper(ARCHS[ai]);
    const char *v = getenv(n.c_str());
    return v ? v : "";
}
std::string url_for(const Entry &e, int ai)
{
    std::string v = env_for(e, "URL", ai);
    if (!v.empty()) return v;
    if (!strcmp(e.id, "vc2015")) {   /* the names from before the table */
        const char *o = getenv(ai == 0 ? "TITANIA_VCREDIST_URL_X64" : "TITANIA_VCREDIST_URL_X86");
        if (o && *o) return o;
    }
    return e.src[ai].url;
}
bool url_overridden(const Entry &e, int ai) { return !e.src[ai].url || url_for(e, ai) != e.src[ai].url; }
std::string pin_for(const Entry &e, int ai)
{
    std::string v = env_for(e, "SHA256", ai);
    if (v == "-" && url_overridden(e, ai)) return "";   /* review 73a F5: "-" drops the pin of an overridden URL only */
    if (v == "-") v.clear();
    if (!v.empty()) return v;
    return e.src[ai].sha256 ? e.src[ai].sha256 : "";
}
/* the installer file (a download, or the member taken out of the entry's package) is the one to run: its pin and its
 * signature */
bool verify_installer(const Entry &e, int ai, const std::string &path, const std::string &sum, std::string &why)
{
    if (!e.member) return verify(e, path, pin_for(e, ai), sum, why);
    std::string pin = e.member_sha256 ? e.member_sha256 : "";
    /* another package (an overridden URL: the tests' fixtures) has another member: TITANIA_REDIST_MEMBER_SHA256_<ID>_<ARCH>
     * names its pin (never none: "-" keeps the entry's) */
    std::string o = env_for(e, "MEMBER_SHA256", ai);
    if (!o.empty() && o != "-" && url_overridden(e, ai)) pin = o;
    if (pin.empty() || strcasecmp((sum.empty() ? sha256_file(path) : sum).c_str(), pin.c_str())) {
        why = std::string(e.member) + " does not have the expected SHA-256 (" + pin + ")";
        return false;
    }
    return verify(e, path, pin, sum, why);
}
/* the 64-hex-digit path component Microsoft's download URLs carry (the file's SHA-256), lowercase */
std::string url_sha256(const std::string &url)
{
    size_t s = 0;
    while ((s = url.find('/', s)) != std::string::npos) {
        size_t e = url.find_first_of("/?#", s + 1);
        if (e == std::string::npos) e = url.size();
        if (e - s - 1 == 64 && url.find_first_not_of("0123456789abcdefABCDEF", s + 1) >= e) {
            std::string h = url.substr(s + 1, 64);
            for (char &c : h) c = (char)tolower((unsigned char)c);
            return h;
        }
        s = e;
    }
    return "";
}
constexpr unsigned DEFAULT_MAX_MIB = 300;
/* the entry's download limit in bytes; TITANIA_REDIST_TEST_MIB (bytes per "MiB", only with TITANIA_TEST_HOOKS=1)
 * scales it down for the tests' small fixtures */
unsigned long long max_bytes(const Entry &e)
{
    unsigned long long unit = 1048576;
    if (const char *t = test_hooks() ? getenv("TITANIA_REDIST_TEST_MIB") : nullptr) if (atoll(t) > 0) unit = (unsigned long long)atoll(t);
    return (e.max_mib ? e.max_mib : DEFAULT_MAX_MIB) * unit;
}
std::string max_text(const Entry &e) { return std::to_string(e.max_mib ? e.max_mib : DEFAULT_MAX_MIB) + " MiB"; }
/* review 73a F6: -q first (no ~/.curlrc: insecure, netrc, proxies, headers), file: only for an overridden
 * URL, at most 5 redirects (https only) and the entry's size limit; the URL goes through --url (one beginning
 * with "-" is not an option) */
std::vector<std::string> curl_base(const Entry &e, bool allow_file)
{
    return { "curl", "-q", "-fL", "--proto", allow_file ? "=https,file" : "=https", "--proto-redir", "=https", "--max-redirs", "5",
             "--max-filesize", std::to_string(max_bytes(e)), "-A", USER_AGENT };
}

struct Installer { std::string path, version, sha256; bool from_cache = false; };
/* review 79 F4: the image name of a process in the prefix (not this one) that is one of e's own installers, or "" */
std::string own_installer_running(const Entry &e, const std::string &prefix)
{
    if (!e.own_installers) return "";
    char *saved = tt_prefix;   /* the prefix's process list (src/proclist.cpp) */
    bool swap = !saved || strcmp(saved, prefix.c_str());
    if (swap) tt_prefix = (char *)prefix.c_str();
    std::vector<tt_procinfo> ps = tt_proclist();
    if (swap) tt_prefix = saved;
    for (const tt_procinfo &p : ps) {
        if (p.pid == (DWORD)getpid()) continue;
        size_t b = p.image.find_last_of("\\/");
        std::string base = p.image.substr(b == std::string::npos ? 0 : b + 1), l = base;
        for (char &c : l) c = (char)tolower((unsigned char)c);
        for (const char *t = e.own_installers; *t;) {
            const char *sp = strchr(t, ' ');
            size_t n = sp ? (size_t)(sp - t) : strlen(t);
            if (n && !l.compare(0, n, t, n)) return base;
            t = sp ? sp + 1 : t + n;
        }
    }
    return "";
}
/* review 73a F7, 79 F2: an installer's identity beyond its signer: version floor (and ceiling), product name and
 * original file name from its version resource, where the entry names them. ver: its file version. */
bool identity_ok(const Entry &e, const std::string &path, const std::string &ver, std::string &why)
{
    std::string v = ver.empty() ? std::string("(none)") : ver;
    if (e.min_version && (ver.empty() || version_cmp(ver, e.min_version) < 0)) { why = "version " + v + ", older than " + e.min_version; return false; }
    if (e.below_version && (ver.empty() || version_cmp(ver, e.below_version) >= 0)) { why = "version " + v + ", not below " + e.below_version; return false; }
    if (e.product_name) {
        std::string p = pe_version_string(path, "ProductName");
        if (p != e.product_name) { why = "not " + std::string(e.product_name) + " (ProductName \"" + p + "\")"; return false; }
    }
    if (e.original_filename) {
        std::string f = pe_version_string(path, "OriginalFilename");
        if (strcasecmp(f.c_str(), e.original_filename)) { why = "not " + std::string(e.original_filename) + " (OriginalFilename \"" + f + "\")"; return false; }
    }
    return true;
}
/* the file name extension of e's installer: ".msi" when its (built-in) URL names a Windows Installer package,
 * which `titania <file>.msi ARGS` hands to msiexec /i, else ".exe" (an override URL does not change it) */
const char *inst_ext(const Entry &e, int ai)
{
    const char *u = e.member ? e.member : e.src[ai].url;
    size_t n = u ? strlen(u) : 0;
    return n > 4 && !strcasecmp(u + n - 4, ".msi") ? ".msi" : ".exe";
}

/* a download's progress: the bytes in the partial file and the total from its headers, as events (5 a second at
 * most) and, in the foreground, a line on stderr every 5 s (and at the end) */
struct Progress {
    Out &out; const char *arch; std::string file, hdr;
    struct timespec t0 = {}, last_ev = {}, last_line = {};
    unsigned long long total = 0, prev = 0; double prev_t = 0, bps = 0;
    Progress(Out &o, const char *a, const std::string &f, const std::string &h) : out(o), arch(a), file(f), hdr(h) { clock_gettime(CLOCK_MONOTONIC, &t0); last_line = t0; }
    static double secs(const struct timespec &a, const struct timespec &b) { return (double)(b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9; }
    /* Content-Length of the last response in the header dump (redirects come first) */
    unsigned long long length()
    {
        std::string h;
        if (!read_text(hdr, h)) return 0;
        size_t at = 0, resp = 0;
        while ((at = h.find("HTTP/", at)) != std::string::npos) { if (!at || h[at - 1] == '\n') resp = at; at += 5; }
        unsigned long long n = 0;
        for (size_t p = resp; p < h.size();) {
            size_t e = h.find('\n', p);
            if (e == std::string::npos) e = h.size();
            if (e - p > 15 && !strncasecmp(h.c_str() + p, "content-length:", 15)) n = strtoull(h.c_str() + p + 15, nullptr, 10);
            p = e + 1;
        }
        return n;
    }
    void tick(bool end)
    {
        struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
        if (!end && secs(last_ev, now) < 0.2) return;
        last_ev = now;
        struct stat st;
        unsigned long long done = !stat(file.c_str(), &st) ? (unsigned long long)st.st_size : prev;
        if (!total) total = length();
        double t = secs(t0, now);
        if (t - prev_t >= 0.5) {   /* the speed over the last half second or more, smoothed */
            double cur = (double)(done - std::min(done, prev)) / (t - prev_t);
            bps = bps ? bps * 0.6 + cur * 0.4 : cur;
            prev = done; prev_t = t;
        }
        event({ "bytes", progress_id, arch, std::to_string(done), std::to_string(total), std::to_string((unsigned long long)bps) });
        if (out.fg && (end || secs(last_line, now) >= 5)) {
            last_line = now;
            char tot[48] = "";
            if (total) snprintf(tot, sizeof tot, " of %.1f", total / 1048576.0);
            if (end) out.say("%s: downloaded %.1f%s MiB in %.0f s", arch, done / 1048576.0, tot, t);
            else out.say("%s: %.1f%s MiB (%.1f MiB/s)", arch, done / 1048576.0, tot, bps / 1048576.0);
        }
    }
};

/* a verified installer of e for ARCHS[ai]: the cache when it is pinned or recent (or Microsoft's link
 * still names it, or we are offline), else a fresh download */
bool obtain(const Entry &e, int ai, Out &out, Installer &inst, std::string &why)
{
    const char *arch = ARCHS[ai];
    std::string dir = cache_dir();
    if (dir.empty()) { why = "no cache directory (neither XDG_CACHE_HOME nor HOME is set)"; return false; }
    mkdirs(dir);
    std::string file = dir + "/" + e.cache_stem + "." + arch + inst_ext(e, ai), metaf = file + ".meta", url = url_for(e, ai), pin = pin_for(e, ai), meta;
    bool cached = is_file(file) && read_text(metaf, meta) && !kv_get(meta, "sha256").empty();
    /* review 73a F5: an override is said, every time */
    if (url_overridden(e, ai)) out.say("%s: the download URL is overridden by the environment: %s", arch, url.c_str());
    if (pin != (e.src[ai].sha256 ? e.src[ai].sha256 : "")) out.say("%s: the SHA-256 pin is overridden by the environment: %s", arch, pin.empty() ? "none" : pin.c_str());
    if (test_hooks() && getenv("TITANIA_VCREDIST_TEST_ROOT")) out.say("%s: test hook: signatures chain to TITANIA_VCREDIST_TEST_ROOT", arch);
    time_t now = time(nullptr), checked = cached ? (time_t)strtoll(kv_get(meta, "checked").c_str(), nullptr, 10) : 0;
    auto use_cache = [&](const char *note) {
        std::string w, sum = sha256_file(file);
        if (sum != kv_get(meta, "sha256") || !verify_installer(e, ai, file, sum, w)) {
            out.say("%s: the cached installer is damaged (%s); removing it", arch, w.empty() ? "checksum mismatch" : w.c_str());
            unlink(file.c_str()); unlink(metaf.c_str());
            return false;
        }
        /* review 73a F7: the floor holds for a cached installer too (one cached before the floor existed, or
         * whose .meta names another version than the file has): the file's own version decides */
        std::string idw;
        if ((e.min_version || e.below_version || e.product_name || e.original_filename) && !identity_ok(e, file, pe_version(file), idw)) {
            out.say("%s: the cached installer is %s; removing it", arch, idw.c_str());
            unlink(file.c_str()); unlink(metaf.c_str());
            return false;
        }
        inst.path = file; inst.version = kv_get(meta, "version"); inst.sha256 = kv_get(meta, "sha256"); inst.from_cache = true;
        out.step(arch, "cached", "%s: using the cached installer %s (version %s%s)", arch, file.c_str(), inst.version.c_str(), note);
        return true;
    };
    auto touch_meta = [&]() {
        std::string m = "sha256=" + kv_get(meta, "sha256") + "\nversion=" + kv_get(meta, "version") + "\nchecked=" + std::to_string(now) + "\nurl=" + url +
                        "\nfinal=" + kv_get(meta, "final") + "\n";
        write_atomic(metaf, m);
    };
    /* a pinned file cannot have a newer build: the cached copy is the one, whatever its age */
    if (cached && (!pin.empty() || (now - checked < RECHECK_SECS && now >= checked))) {
        if (use_cache("")) return true;
        cached = false;   /* thrown away: fetch it again */
    }
    if (!have_curl()) {
        if (cached && use_cache(", not re-checked: curl is not installed")) return true;
        why = "curl is not installed (Titania downloads Microsoft's installer with it)";
        return false;
    }
    std::string latest;
    if (cached) {   /* does Microsoft's link still point at the cached file? */
        std::vector<std::string> a = curl_base(e, url_overridden(e, ai));
        a.insert(a.end(), { "-sSI", "--max-time", "60", "-o", "/dev/null", "-w", "%{url_effective}", "--url", url });
        std::string eff;
        RunOpts o; o.capture = &eff; o.timeout = 90;
        if (out.log) o.out_fd = fileno(out.log);
        int rc = run(a, o);
        latest = rc == 0 ? url_sha256(eff) : "";
        if (rc != 0) {
            if (use_cache(", not re-checked: Microsoft's site is unreachable")) return true;
            cached = false;
        } else if ((!latest.empty() && latest == kv_get(meta, "sha256")) ||
                   /* a link whose target names no checksum (WebView2: a per-build directory): the same target */
                   (latest.empty() && !eff.empty() && eff == kv_get(meta, "final"))) {
            touch_meta();
            if (use_cache(", still the current one")) return true;
            cached = false;   /* thrown away: fetch it again */
        }
    }
    static uint64_t part_seq;
    std::string tmp = dir + "/." + e.cache_stem + "." + std::string(arch) + inst_ext(e, ai) + ".part-" + std::to_string(getpid()) + "-" + std::to_string(__atomic_add_fetch(&part_seq, 1, __ATOMIC_RELAXED));
    std::string hdr = tmp + ".headers";
    out.step(arch, "download", "%s: downloading %s", arch, url.c_str());
    std::vector<std::string> a = curl_base(e, url_overridden(e, ai));
    /* -D: the response headers as they arrive (Content-Length, the total of the progress) */
    a.insert(a.end(), { "--retry", "2", "--connect-timeout", "30", "-sS", "-D", hdr, "-o", tmp, "-w", "%{url_effective}", "--url", url });
    std::string final_url;   /* where the link led: an unpinned entry is re-checked against it */
    RunOpts o; o.timeout = 30 * 60; o.capture = &final_url;
    if (out.log) { o.out_fd = fileno(out.log); o.err_inherit = out.fg; }
    Progress pr(out, arch, tmp, hdr);
    o.tick = [&]() { pr.tick(false); };
    int rc = run(a, o);
    if (rc == 0) pr.tick(true);
    unlink(hdr.c_str());
    if (rc != 0) {
        unlink(tmp.c_str());
        if (cached && use_cache(", the download failed")) return true;
        why = rc == -1 || rc == 127 ? "curl could not be started"
            : rc == 63 ? "the download failed: the file is larger than Titania's limit for it (" + max_text(e) + ", curl exit code 63)"
            : "the download failed (offline? curl exit code " + std::to_string(rc) + ")" + (cached ? "" : " and no installer of it is cached");
        return false;
    }
    out.step(arch, "verify", "%s: checking the checksum and the signature", arch);
    std::string sum = sha256_file(tmp);
    std::string want = url_sha256(url);   /* a direct download.visualstudio.microsoft.com link names its checksum */
    if (!want.empty() && sum != want) { unlink(tmp.c_str()); why = "the downloaded file does not have the SHA-256 its URL names"; return false; }
    if (e.member) {   /* the package: its pin, then the member out of it, which is checked as the installer */
        if (!pin.empty() && strcasecmp(sum.c_str(), pin.c_str())) { unlink(tmp.c_str()); why = "the downloaded package does not have the expected SHA-256 (" + pin + ")"; return false; }
        std::string pkg = tmp + ".pkg";
        if (rename(tmp.c_str(), pkg.c_str())) { int e = errno; unlink(tmp.c_str()); why = "cannot write to the cache " + dir + ": " + strerror(e); return false; }
        bool ok = zip_extract(pkg, e.member, tmp, max_bytes(e), why);
        unlink(pkg.c_str());
        if (!ok) { unlink(tmp.c_str()); why = "the downloaded package is unusable: " + why; return false; }
        sum = sha256_file(tmp);
        out.say("%s: package OK, unpacked %s", arch, e.member);
    }
    if (!verify_installer(e, ai, tmp, sum, why)) { unlink(tmp.c_str()); return false; }
    std::string ver = e.version ? e.version : pe_version(tmp);
    /* review 73a F7: an unpinned entry ("latest" link) takes no older build than its floor: another
     * Microsoft-signed program, or an old runtime, behind the link is refused */
    std::string idw;
    if (!identity_ok(e, tmp, ver, idw)) {
        unlink(tmp.c_str());
        why = "the downloaded installer is " + idw;
        return false;
    }
    if (rename(tmp.c_str(), file.c_str())) { int e = errno; unlink(tmp.c_str()); why = "cannot write to the cache " + dir + ": " + strerror(e); return false; }
    write_atomic(metaf, "sha256=" + sum + "\nversion=" + ver + "\nchecked=" + std::to_string(now) + "\nurl=" + url + "\nfinal=" + final_url + "\n");
    inst.path = file; inst.version = ver; inst.sha256 = sum; inst.from_cache = false;
    const char *who = strstr(e.signer, "/O=") == e.signer ? e.signer + 3 : e.signer;
    out.say("%s: signature OK (%s), version %s, cached in %s", arch, who, ver.c_str(), dir.c_str());
    return true;
}

/* ------------------------------------------------------------------ the prefix */

/* HKLM\<key> in <prefix>/system.reg as stored (the 64-bit registry view): the key's Version string
 * when its DWORD value `flag` is 1 ("0" without a Version), else "" */
std::string reg_installed(const std::string &reg, const std::string &key, const char *flag)
{
    std::string want = "[";
    for (char c : key) { want += c; if (c == '\\') want += c; }
    want += "]";
    std::string fl = std::string("\"") + flag + "\"=dword:";
    size_t p = 0;
    while (p < reg.size()) {
        size_t e = reg.find('\n', p);
        if (e == std::string::npos) e = reg.size();
        if (e - p > want.size() && !strncasecmp(reg.c_str() + p, want.c_str(), want.size())) {
            bool installed = false; std::string ver;
            for (size_t q = e + 1; q < reg.size() && reg[q] != '[';) {
                size_t qe = reg.find('\n', q);
                if (qe == std::string::npos) qe = reg.size();
                std::string line = reg.substr(q, qe - q);
                if (!strncasecmp(line.c_str(), fl.c_str(), fl.size())) installed = strtoul(line.c_str() + fl.size(), nullptr, 16) == 1;
                if (!strncasecmp(line.c_str(), "\"Version\"=sz:\"", 14) && line.size() > 15) ver = line.substr(14, line.size() - 15);
                else if (!strncasecmp(line.c_str(), "\"Version\"=\"", 11) && line.size() > 12) ver = line.substr(11, line.size() - 12);   /* Wine's syntax (snapshots since 2026-12) */
                q = qe + 1;
            }
            return installed ? (ver.empty() ? "0" : ver) : "";
        }
        p = e + 1;
    }
    return "";
}
/* HKLM\<key> exists in <prefix>/system.reg */
bool reg_has_key(const std::string &reg, const std::string &key)
{
    std::string want = "[";
    for (char c : key) { want += c; if (c == '\\') want += c; }
    want += "] ";   /* a key line: [escaped\\path] filetime */
    for (size_t p = 0; p < reg.size();) {
        if (!strncasecmp(reg.c_str() + p, want.c_str(), want.size())) return true;
        size_t e = reg.find('\n', p);
        if (e == std::string::npos) break;
        p = e + 1;
    }
    return false;
}
/* the string value `name` of HKLM\<key> in <prefix>/system.reg as stored, "" when there is none (or it is empty) */
std::string reg_string(const std::string &reg, const std::string &key, const char *name)
{
    std::string want = "[";
    for (char c : key) { want += c; if (c == '\\') want += c; }
    want += "] ";
    std::string vn = std::string("\"") + name + "\"=\"", vo = std::string("\"") + name + "\"=sz:\"";   /* Wine's syntax, older snapshots' */
    for (size_t p = 0; p < reg.size();) {
        size_t e = reg.find('\n', p);
        if (e == std::string::npos) e = reg.size();
        if (!strncasecmp(reg.c_str() + p, want.c_str(), want.size())) {
            for (size_t q = e + 1; q < reg.size() && reg[q] != '[';) {
                size_t qe = reg.find('\n', q);
                if (qe == std::string::npos) qe = reg.size();
                for (const std::string *f : { &vn, &vo })
                    if (qe - q > f->size() + 1 && !strncasecmp(reg.c_str() + q, f->c_str(), f->size()) && reg[qe - 1] == '"')
                        return reg.substr(q + f->size(), qe - 1 - q - f->size());
                q = qe + 1;
            }
            return "";
        }
        p = e + 1;
    }
    return "";
}
/* where a 32-bit program's HKLM\<key> is stored in a registry with WOW64 views, as on Windows:
 * Software\Classes\X in Software\Classes\Wow6432Node\X, the rest of Software\X in Software\Wow6432Node\X */
std::string reg_view32(const std::string &key)
{
    if (!strncasecmp(key.c_str(), "software\\classes\\", 17)) return "software\\classes\\wow6432node\\" + key.substr(17);
    if (!strncasecmp(key.c_str(), "software\\", 9)) return "software\\wow6432node\\" + key.substr(9);
    return key;
}
/* name in dir, in any case: the file's real name, "" when there is none */
std::string file_ci_name(const std::string &dir, const char *name)
{
    DIR *d = opendir(dir.c_str());
    if (!d) return "";
    std::string found;
    while (struct dirent *de = readdir(d)) if (!strcasecmp(de->d_name, name)) { found = de->d_name; break; }
    closedir(d);
    return found;
}
bool file_ci(const std::string &dir, const char *name) { return !file_ci_name(dir, name).empty(); }
/* in the case the prefix has it: a Wine-made one has windows/syswow64, where winetricks and Proton put the x86 runtimes
 * (audit 6.6: a SysWOW64 beside it had the x86 runtime "missing" and installed again). sysdir, temp_dir: "" when the
 * path does not fit; callers then do nothing (review 220 L1) */
std::string sysdir(const std::string &prefix, const char *arch)
{
    char b[PATH_MAX];
    return tt_prefix_path(b, sizeof b, prefix.c_str(), !strcmp(arch, "x64") ? "drive_c/windows/system32" : "drive_c/windows/SysWOW64");
}
std::string temp_dir(const std::string &prefix)
{
    char b[PATH_MAX];
    return tt_prefix_path(b, sizeof b, prefix.c_str(), "drive_c/windows/temp");
}
/* a system file a check finds: Wine's own builtin placeholder of a runtime DLL (a Wine-made prefix's msvcp140.dll,
 * d3dx9_43.dll) does not count as the runtime (audit 6.6) */
bool native_file(const std::string &dir, const std::string &name) { return !name.empty() && !tt_wine_builtin_file((dir + "/" + name).c_str()); }
/* C:\windows\winsxs\<amd64|x86>_<name>_<token>_<version>_<lang>_<hash> with `file` in it and its
 * manifest in winsxs\Manifests: the highest version found, "" when there is none */
std::string sxs_installed(const std::string &prefix, const char *arch, const char *name, const char *file)
{
    char rb[PATH_MAX];
    std::string root = tt_prefix_path(rb, sizeof rb, prefix.c_str(), "drive_c/windows"), sxs, best;
    DIR *d = root.empty() ? NULL : opendir(root.c_str());
    if (!d) return "";
    while (struct dirent *de = readdir(d)) if (!strcasecmp(de->d_name, "winsxs")) sxs = root + "/" + de->d_name;
    closedir(d);
    if (sxs.empty() || !(d = opendir(sxs.c_str()))) return "";
    std::string pre = std::string(!strcmp(arch, "x64") ? "amd64_" : "x86_") + name + "_";
    std::string mdir;
    while (struct dirent *de = readdir(d)) if (!strcasecmp(de->d_name, "manifests")) mdir = sxs + "/" + de->d_name;
    rewinddir(d);
    while (struct dirent *de = readdir(d)) {
        if (strncasecmp(de->d_name, pre.c_str(), pre.size())) continue;
        const char *tok = de->d_name + pre.size(), *v = strchr(tok, '_');   /* <token>_<version>_... */
        if (!v) continue;
        const char *ve = strchr(++v, '_');
        std::string ver(v, ve ? (size_t)(ve - v) : strlen(v));
        if (!file_ci(sxs + "/" + de->d_name, file) || mdir.empty() || !file_ci(mdir, (std::string(de->d_name) + ".manifest").c_str())) continue;
        if (best.empty() || version_cmp(ver, best) > 0) best = ver;
    }
    closedir(d);
    return best;
}
/* rel ("windows/microsoft.net/...", '/'-separated) below dir, each component matched in any case as Windows
 * does: the host path, "" when some component is missing */
std::string path_ci(const std::string &dir, const char *rel)
{
    std::string cur = dir;
    for (const char *p = rel; *p;) {
        const char *e = strchr(p, '/');
        std::string comp(p, e ? (size_t)(e - p) : strlen(p));
        p = e ? e + 1 : p + comp.size();
        if (comp.empty()) continue;
        DIR *d = opendir(cur.c_str());
        if (!d) return "";
        std::string hit;
        while (struct dirent *de = readdir(d)) if (!strcasecmp(de->d_name, comp.c_str())) { hit = de->d_name; break; }
        closedir(d);
        if (hit.empty()) return "";
        cur += "/" + hit;
    }
    return cur;
}
/* do the entry's checks hold for this architecture; version: what is installed ("" unknown) */
bool checks_ok(const Entry &e, const std::string &prefix, int ai, std::string &version)
{
    version.clear();
    std::string reg; bool reg_read = false;
    for (const Check &c : e.checks) {
        if (c.kind == CHK_END) break;
        if (c.kind == CHK_REG) {
            if (!reg_read) { read_text(prefix + "/system.reg", reg); reg_read = true; }
            std::string key = c.a;
            size_t at = key.find("%ARCH%");
            if (at != std::string::npos) key.replace(at, 6, ARCHS[ai]);
            std::string v = reg_installed(reg, key, c.b);
            /* a 32-bit installer (Burn bundles, the x86 packages) writes Software\... to the 32-bit view,
             * WOW6432Node, as on Windows; a prefix from before the WOW64 views has it in the 64-bit one */
            if (v.empty() && !strncasecmp(key.c_str(), "software\\", 9)) v = reg_installed(reg, "software\\wow6432node\\" + key.substr(9), c.b);
            if (v.empty()) return false;
            if (v != "0") version = v;
        } else if (c.kind == CHK_FILE) {
            std::string dir = sysdir(prefix, ARCHS[ai]);   /* "": too long a path, never the host's root (review 220 L1) */
            if (dir.empty() || !native_file(dir, file_ci_name(dir, c.a))) return false;
        } else if (c.kind == CHK_FILEVER) {
            std::string dir = sysdir(prefix, ARCHS[ai]), n = file_ci_name(dir, c.a);
            std::string v = !dir.empty() && native_file(dir, n) ? pe_version(dir + "/" + n) : "";
            if (v.empty() || version_cmp(v, c.b) < 0) return false;
            if (version.empty()) version = v;
        } else if (c.kind == CHK_KEY) {
            if (!reg_read) { read_text(prefix + "/system.reg", reg); reg_read = true; }
            if (!reg_has_key(reg, c.a) && !((ai == 1 || e.any_bitness) && reg_has_key(reg, reg_view32(c.a)))) return false;
        } else if (c.kind == CHK_REGSZ) {   /* either view: Chromium's setup writes EdgeUpdate's keys to the 32-bit one */
            if (!reg_read) { read_text(prefix + "/system.reg", reg); reg_read = true; }
            std::string v = reg_string(reg, c.a, c.b);
            if (v.empty()) v = reg_string(reg, reg_view32(c.a), c.b);
            if (v.empty()) return false;
            if (version.empty()) version = v;
        } else if (c.kind == CHK_SXS) {
            std::string v = sxs_installed(prefix, ARCHS[ai], c.a, c.b);
            if (v.empty() || (e.version && version_cmp(v, e.version) < 0)) return false;
            if (version.empty()) version = v;
        } else if (c.kind == CHK_PATH) {
            if (!is_file(path_ci(prefix + "/drive_c", c.a))) return false;
        }
    }
    if (version.empty() && e.version) version = e.version;
    return true;
}

/* review 73a F8: the private copies (C:\windows\temp\titania-redist.XXXXXX\<installer>) of jobs that were
 * killed (SIGKILL, a crash, a shutdown): removed under the prefix lock, before the next install. Only
 * directories of exactly that name pattern, entered without following links, and the plain files in them. */
void sweep_copies(const std::string &prefix, Out &out)
{
    std::string tdir = temp_dir(prefix);
    if (tdir.empty()) return;
    int tfd = open(tdir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tfd < 0) return;
    int dfd = fcntl(tfd, F_DUPFD_CLOEXEC, 0);
    DIR *dp = dfd >= 0 ? fdopendir(dfd) : nullptr;
    if (!dp) { if (dfd >= 0) close(dfd); close(tfd); return; }
    std::vector<std::string> names;
    while (struct dirent *d = readdir(dp))
        if (!strncmp(d->d_name, "titania-redist.", 15) && strlen(d->d_name) == 21) names.push_back(d->d_name);
    closedir(dp);
    for (const std::string &n : names) {
        struct stat st;
        if (fstatat(tfd, n.c_str(), &st, AT_SYMLINK_NOFOLLOW) || !S_ISDIR(st.st_mode)) continue;
        int dfd = openat(tfd, n.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd < 0) continue;
        if (DIR *sd = fdopendir(dfd)) {
            std::vector<std::string> files;
            while (struct dirent *f = readdir(sd)) if (strcmp(f->d_name, ".") && strcmp(f->d_name, "..")) files.push_back(f->d_name);
            for (const std::string &f : files) {
                struct stat fs;
                if (!fstatat(dirfd(sd), f.c_str(), &fs, AT_SYMLINK_NOFOLLOW) && !S_ISDIR(fs.st_mode)) unlinkat(dirfd(sd), f.c_str(), 0);
            }
            closedir(sd);
        } else close(dfd);
        if (!unlinkat(tfd, n.c_str(), AT_REMOVEDIR)) out.say("removed the installer copy a stopped install left in %s/%s", tdir.c_str(), n.c_str());
    }
    close(tfd);
}

/* review 75 F3: every program, library, package and cabinet of an unpacked tree (by content: "MZ", a compound file,
 * "MSCF") is signed as the entry's installer is; not only the files `then` names: a package installs loose files of
 * the tree (the .NET Framework's Setup.exe and SetupResources.dll) and a setup program loads its neighbours. A link
 * in the tree is refused. Empty when all pass, else the tree-relative name and why. The files are checked by path
 * and the package opens them again by path: a writer inside the prefix during the install could still swap one
 * (as 73a's threat model accepts for the prefix's own files). */
std::string verify_tree(const Entry &e, const std::string &dir, const std::string &rel, const std::vector<std::string> &done, std::string &why, int depth = 0)
{
    int dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0 || depth > 16) { if (dfd >= 0) close(dfd); why = "not a plain directory"; return rel.empty() ? "." : rel; }
    DIR *d = fdopendir(dfd);
    if (!d) { close(dfd); why = "unreadable"; return rel.empty() ? "." : rel; }
    std::vector<std::string> names;
    while (struct dirent *f = readdir(d)) if (strcmp(f->d_name, ".") && strcmp(f->d_name, "..")) names.push_back(f->d_name);
    std::string bad;
    for (const std::string &n : names) {
        std::string path = dir + "/" + n, r = rel.empty() ? n : rel + "\\" + n;
        struct stat st;
        if (fstatat(dirfd(d), n.c_str(), &st, AT_SYMLINK_NOFOLLOW)) continue;
        if (S_ISDIR(st.st_mode)) { bad = verify_tree(e, path, r, done, why, depth + 1); if (!bad.empty()) break; continue; }
        if (std::find(done.begin(), done.end(), r) != done.end()) continue;   /* checked already */
        if (!S_ISREG(st.st_mode)) { why = "not a plain file"; bad = r; break; }
        unsigned char m[8] = {};
        int fd = openat(dirfd(d), n.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        ssize_t got = fd >= 0 ? pread_all(fd, m, sizeof m, 0) : -1;
        if (fd >= 0) close(fd);
        bool code = (got >= 2 && m[0] == 'M' && m[1] == 'Z') || (got == 8 && !memcmp(m, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8)) ||
                    (got >= 4 && !memcmp(m, "MSCF", 4));
        std::string w;
        if (code && !verify(e, path, "", "", w)) { why = w; bad = r; break; }
    }
    closedir(d);
    return bad;
}

/* the last thing an installer's log names (the end of the file only: logs grow to megabytes): Burn's "Applying execute
 * package: NAME," or a Windows Installer log's "Action start HH:MM:SS: NAME."; "" when there is none */
std::string log_activity(const std::string &path, bool burn)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    struct stat st;
    std::string t;
    if (!fstat(fd, &st) && st.st_size > 0) {
        off_t from = st.st_size > 32768 ? st.st_size - 32768 : 0;
        t.resize((size_t)(st.st_size - from));
        ssize_t n = pread(fd, &t[0], t.size(), from);
        t.resize(n > 0 ? (size_t)n : 0);
    }
    close(fd);
    t.erase(std::remove(t.begin(), t.end(), '\0'), t.end());   /* a UTF-16 log reads as its ASCII */
    const char *key = burn ? "Applying execute package: " : "Action start ";
    size_t at = t.rfind(key);
    if (at == std::string::npos) return "";
    at += strlen(key);
    if (!burn) {   /* "HH:MM:SS: " */
        size_t c = t.find(": ", at);
        if (c == std::string::npos || c - at > 12) return "";
        at = c + 2;
    }
    size_t end = t.find_first_of(burn ? ",\r\n" : ".\r\n", at);
    if (end == std::string::npos || end - at > 120) return "";
    return t.substr(at, end - at);
}

std::string log_path(const Entry &e, const std::string &prefix);

/* run the installer in the prefix; true when Windows would call it installed */
bool install_one(const Entry &e, const std::string &prefix, int ai, const Installer &inst, Out &out, bool background, std::string &why)
{
    const char *arch = ARCHS[ai];
    std::string self = self_exe();
    if (temp_dir(prefix).empty()) { why = std::string(arch) + ": the prefix's path is too long"; return false; }   /* review 220 L1 */
    std::string logname = std::string(e.state_stem) + "_" + arch + ".log";
    std::string winlog = "C:\\windows\\temp\\" + logname, unixlog = temp_dir(prefix) + "/" + logname;
    std::vector<std::string> a = { self, "--", inst.path };
    std::string wtmp = e.tmpdir ? std::string("C:\\windows\\temp\\") + e.tmpdir : "", utmp = e.tmpdir ? temp_dir(prefix) + "/" + e.tmpdir : "";
    if (e.tmpdir && !fresh_temp(prefix, e.tmpdir)) {
        why = std::string(arch) + " installer: " + wtmp + " could not be made (C:\\windows\\temp must be a plain directory)";
        return false;
    }
    for (const char *p = e.args; *p;) {
        const char *sp = strchr(p, ' ');
        size_t n = sp ? (size_t)(sp - p) : strlen(p);
        std::string arg(p, n);
        /* %TMP%: the directory made above, a Windows path (WEXTRACT's /T: and the .NET installer's /x: want a full
         * one: an empty, Unix or unexpanded path is IExpress's "Command line option syntax error" box). One with a
         * space would be quoted whole ("/T:C:\a b"), which WEXTRACT takes too. */
        for (size_t at; (at = arg.find("%TMP%")) != std::string::npos;) {
            if (!e.tmpdir) { why = std::string(arch) + " installer: its arguments name %TMP% but the entry has no directory for it"; return false; }
            arg.replace(at, 5, wtmp);
        }
        if (n) a.push_back(arg);
        p += n + (sp ? 1 : 0);
    }
    if (e.log_opt && !e.then_log) { a.push_back(e.log_opt); a.push_back(winlog); }
    RunOpts o;
    o.set_env = { "TITANIA_PREFIX=" + prefix, "TITANIA_VCREDIST=0" };
    if (strchr(e.args, '"')) {   /* quoting of its own (IExpress: /c:"command"): the command line verbatim, not rebuilt from argv */
        a.resize(3);
        o.set_env.push_back(std::string("TITANIA_RAW_ARGS=") + e.args + (e.log_opt ? std::string(" ") + e.log_opt + " " + winlog : ""));
    }
    /* quiet: no window should appear anyway. A display name with no socket, not an unset WAYLAND_DISPLAY: unset is
     * wayland-0 in XDG_RUNTIME_DIR for every Wayland client (review 246 M2: the child opened windows there) */
    if (background) { o.set_env.push_back("WAYLAND_DISPLAY=titania-none"); o.unset_env = { "WAYLAND_SOCKET" }; }
    if (out.log) {
        o.out_fd = fileno(out.log);
        o.set_env.push_back("TITANIA_REDIST_CMDLINE_LOG=1");   /* each program of the install logs its command line (process.cpp) */
    }
    o.timeout = INSTALL_TIMEOUT;
    /* review 73a F8: what runs is a private copy made from one read of the verified file, whose SHA-256
     * and signature are checked again: a cache file replaced after the check is not run */
    std::string tmpl = temp_dir(prefix) + "/titania-redist.XXXXXX", copy;
    mkdirs(temp_dir(prefix));
    std::vector<char> td(tmpl.begin(), tmpl.end()); td.push_back(0);
    if (!mkdtemp(td.data())) { why = std::string(arch) + ": cannot create a directory in " + temp_dir(prefix); return false; }
    std::string tdir = td.data();
    {
        size_t sl = inst.path.rfind('/');
        copy = tdir + "/" + (sl == std::string::npos ? inst.path : inst.path.substr(sl + 1));
        std::string data, w;
        bool ok = read_text(inst.path, data) && write_file_excl(copy, data) && sha256_hex(data) == inst.sha256 &&
                  verify_installer(e, ai, copy, inst.sha256, w);
        if (!ok) {
            unlink(copy.c_str()); rmdir(tdir.c_str());
            why = std::string(arch) + ": the installer changed after its check" + (w.empty() ? "" : " (" + w + ")");
            return false;
        }
    }
    a[2] = copy;
    out.step(arch, "install", "%s: installing (%s %s)", arch, inst.path.c_str(), e.args);
    {   /* what runs, as it is passed on (the program's own command line follows in its "started" line) */
        std::string r;
        if (strchr(e.args, '"')) r = std::string(" ") + e.args + " (verbatim)";
        else for (size_t i = 3; i < a.size(); i++) r += " " + a[i];
        out.say("%s: running %s%s", arch, copy.c_str(), r.c_str());
    }
    unlink(unixlog.c_str());
    /* what the installer is at, from its log: a Burn bundle's package, a Windows Installer package's action */
    std::string at;
    time_t last_look = 0;
    o.tick = [&]() {
        time_t now = time(nullptr);
        if (now == last_look) return;
        last_look = now;
        std::string a2 = log_activity(unixlog, e.burn);
        if (a2.empty() || a2 == at) return;
        at = a2;
        if (e.burn) out.step(arch, "detail", "%s: %s", arch, at.c_str());   /* a few packages: a line each */
        else event({ "step", progress_id, arch, "detail", at });          /* many actions: the window only */
    };
    bool sig_clean = copy.size() < sizeof run_copy && tdir.size() < sizeof run_copy_dir;
    if (sig_clean) { memcpy(run_copy, copy.c_str(), copy.size() + 1); memcpy(run_copy_dir, tdir.c_str(), tdir.size() + 1); run_copy_set = 1; }
    int rc = run(a, o);
    run_copy_set = 0;
    unlink(copy.c_str()); rmdir(tdir.c_str());
    /* a Linux exit status keeps 8 bits of the Windows exit code (1603, 3010...): Burn's log has all of it */
    std::string blog;
    if (e.burn && rc >= 0 && rc < 128 + SIGKILL && read_text(unixlog, blog)) {
        size_t at = blog.rfind("]i007: Exit code: 0x"), skip = 20;
        if (at == std::string::npos) { at = blog.rfind("]: Exit code: 0x"); skip = 16; }   /* Burn 3.7 (VC++ 2012, 2013): no message ids */
        if (at != std::string::npos) {
            unsigned long code = strtoul(blog.c_str() + at + skip, nullptr, 16);
            if ((code & 255) == (unsigned long)rc) rc = (int)code;
        }
    }
    /* an archive that unpacked: now the setup program in it, then the files go */
    if (e.then && rc == 0) {
        std::string t = e.then, exe = t.substr(0, t.find(' '));
        std::vector<std::string> b = { self, "--", utmp + "/" + exe };
        for (size_t p = t.find(' '); p != std::string::npos;) {
            size_t q = t.find(' ', p + 1);
            std::string arg = t.substr(p + 1, q == std::string::npos ? std::string::npos : q - p - 1);
            if (!arg.empty()) b.push_back(arg);
            p = q;
        }
        if (!is_file(b[2])) {
            remove_temp(prefix, e.tmpdir);
            why = std::string(arch) + " installer did not unpack " + exe + "; see " + log_path(e, prefix);   /* its command line is there */
            return false;
        }
        if (e.log_opt && e.then_log) { b.push_back(e.log_opt); b.push_back(winlog); }
        std::vector<std::string> verified;
        for (const char *p = e.then_verify ? e.then_verify : ""; *p;) {
            const char *sp = strchr(p, ' ');
            std::string f(p, sp ? (size_t)(sp - p) : strlen(p)), w;
            p += f.size() + (sp ? 1 : 0);
            if (f.empty()) continue;
            verified.push_back(f);
            if (!is_file(utmp + "/" + f) || !verify(e, utmp + "/" + f, "", "", w)) {
                remove_temp(prefix, e.tmpdir);
                why = std::string(arch) + ": the unpacked " + f + " is " + (w.empty() ? "missing" : "refused: " + w);
                return false;
            }
        }
        if (e.then_verify) {
            std::string w, bad = verify_tree(e, utmp, "", verified, w);
            if (!bad.empty()) {
                remove_temp(prefix, e.tmpdir);
                why = std::string(arch) + ": the unpacked " + bad + " is refused: " + w;
                return false;
            }
        }
        out.step(arch, "install", "%s: running %s", arch, e.then);
        RunOpts o2 = o;
        o2.tick = nullptr;   /* the archive's verbatim command line is not the setup program's */
        o2.set_env.erase(std::remove_if(o2.set_env.begin(), o2.set_env.end(), [](const std::string &v) { return !v.compare(0, 17, "TITANIA_RAW_ARGS="); }), o2.set_env.end());
        rc = run(b, o2);
    }
    if (e.tmpdir) remove_temp(prefix, e.tmpdir);
    /* without such a log the low 8 bits are all there is: 3010, 1641 and 1638 arrive as 194, 105 and 102 */
    bool ok_code = rc == 0 || rc == 3010 || rc == 1641 || rc == 1638 || (!e.burn && (rc == (3010 & 255) || rc == (1641 & 255) || rc == (1638 & 255)));
    std::string iv;
    bool there = checks_ok(e, prefix, ai, iv);
    if (there && e.all_archs) { std::string iv2; there = checks_ok(e, prefix, 1 - ai, iv2); }   /* one installer for both: both must be there */
    if (!ok_code && there && e.own_installers) {   /* review 79 F4: e.g. another install finished it meanwhile */
        out.say("%s: the installer exited with %d, but the runtime is registered in the prefix", arch, rc);
        ok_code = true;
    }
    if (!ok_code) {
        if (rc == 128 + SIGKILL) why = std::string(arch) + " installer timed out";
        else if (rc == 2) why = std::string(arch) + " installer could not start (it is a 32-bit program: is Titania's 32-bit runtime installed?)";
        else why = std::string(arch) + " installer failed with exit code " + std::to_string(rc) + (rc < 256 ? " (low 8 bits)" : "");
        /* none (or empty): it ended before it got that far (bug 269: a Burn bundle's clean room failed at its start) */
        struct stat ls;
        if (e.log_opt) why += !stat(unixlog.c_str(), &ls) && S_ISREG(ls.st_mode) && ls.st_size > 0 ? "; see " + unixlog : "; the installer wrote no log (see " + log_path(e, prefix) + ")";
        return false;
    }
    if (!there) {
        why = std::string(arch) + " installer exited with " + std::to_string(rc) + " but the runtime is not registered in the prefix";
        return false;
    }
    bool restart = rc == 3010 || rc == 1641 || (!e.burn && (rc == (3010 & 255) || rc == (1641 & 255)));
    out.step(arch, "archdone", "%s: installed %s%s", arch, short_version(iv).c_str(), restart ? " (the installer asked for a restart; not needed here)" : "");
    return true;
}

/* ------------------------------------------------------------------ state */

std::string state_path(const Entry &e, const std::string &prefix) { return prefix + "/" + e.state_stem + ".state"; }
std::string log_path(const Entry &e, const std::string &prefix) { return prefix + "/" + e.state_stem + ".log"; }
std::string lock_path(const std::string &prefix) { return prefix + "/vcredist.lock"; }   /* one for all entries: installers do not run side by side */
struct State { std::string state, reason, version; time_t time = 0; int attempts = 0; };
State load_state(const Entry &e, const std::string &prefix)
{
    State s; std::string t;
    if (!read_text(state_path(e, prefix), t)) return s;
    s.state = kv_get(t, "state"); s.reason = kv_get(t, "reason"); s.version = kv_get(t, "version");
    s.time = (time_t)strtoll(kv_get(t, "time").c_str(), nullptr, 10);
    s.attempts = atoi(kv_get(t, "attempts").c_str());
    return s;
}
void save_state(const Entry &e, const std::string &prefix, const State &s)
{
    std::string reason = s.reason;
    for (char &c : reason) if (c == '\n') c = ' ';
    write_atomic(state_path(e, prefix), "state=" + s.state + "\ntime=" + std::to_string((long long)s.time) + "\nattempts=" +
                                            std::to_string(s.attempts) + "\nversion=" + s.version + "\nreason=" + reason + "\n");
}
/* a failed install is due again a day later (five attempts at most), a "pending" one when its job died */
bool retry_due(const State &s, time_t now)
{
    return (s.state == "failed" && s.attempts < MAX_ATTEMPTS && (now - s.time >= RETRY_SECS || now < s.time)) ||
           (s.state == "pending" && (now - s.time >= STALE_PENDING_SECS || now < s.time));
}

/* the .NET (Core) runtime entries' group: "dotnet" (Desktop Runtime), "aspnet" (ASP.NET Core Runtime), else NULL */
const char *netcore_group(const Entry &e)
{
    if (!e.triggers) return nullptr;
    return !strncmp(e.triggers, "dotnet-desktop:", 15) ? "dotnet" : !strncmp(e.triggers, "aspnetcore:", 11) ? "aspnet" : nullptr;
}

/* fn(id) for each id in e.needs */
template <class F> void each_need(const Entry &e, F fn)
{
    for (const char *p = e.needs; p && *p;) {
        const char *sp = strchr(p, ' ');
        std::string id(p, sp ? (size_t)(sp - p) : strlen(p));
        p += id.size() + (sp ? 1 : 0);
        if (!id.empty()) fn(id);
    }
}

std::string job_progress_path(const Entry &e, const std::string &prefix) { return prefix + "/" + e.state_stem + ".progress"; }

/* a line of a background job's progress file (see job_events_fd) for the foreground install waiting for it: the job's
 * steps and download bytes of this entry go to the window as its own; on stderr (no window) the steps' text */
void forward_job_event(const Entry &e, const std::string &line)
{
    std::vector<std::string> f;
    for (size_t s = 0;;) {
        size_t t = line.find('\t', s);
        f.push_back(line.substr(s, t == std::string::npos ? std::string::npos : t - s));
        if (t == std::string::npos) break;
        s = t + 1;
    }
    if (f.size() < 5 || f[1] != e.id || (f[0] != "step" && f[0] != "bytes")) return;
    if (f[0] == "step" && f[3] == "wait") return;   /* the job's own wait: this one says it already */
    if (progress_fd >= 0) event_write(progress_fd, line + "\n");
    if (f[0] == "step" && f[3] != "detail" && !fg_detached) fprintf(stderr, "%s (the background install)\n", f[4].c_str());
}

/* Wait for the prefix lock another install holds. A background job just waits. A foreground install (a program waits
 * for it, in its window or on stderr) shows what the install holding the lock does when that is a background job of the
 * same entry (a new prefix's head start, a retry): the job's events from its progress file. flock has no timeout, so
 * this polls, 5 times a second; it ends when the lock is free, or with the process (Cancel, Ctrl-C: fg_stop). The
 * waiter never holds the loader lock: it is `titania --install-redist`, a process of its own. 0: locked; -1: errno. */
int wait_lock(int lk, const Entry &e, const std::string &prefix, bool fg)
{
    int lr;
    if (!fg) {
        /* review 73b N1: SIGUSR1 at the loader's limit interrupted this wait (EINTR) and the install went on without
         * the lock, beside the install that held it. Never install without it. */
        while ((lr = flock(lk, LOCK_EX)) && errno == EINTR) {}
        return lr;
    }
    std::string path = job_progress_path(e, prefix), part;
    int fd = -1;
    off_t off = 0;
    while ((lr = flock(lk, LOCK_EX | LOCK_NB))) {
        if (errno != EWOULDBLOCK && errno != EINTR) break;
        if (fd < 0 && (fd = open(path.c_str(), O_RDONLY | O_CLOEXEC)) >= 0) {
            off = 0; part.clear();
            if (!flock(fd, LOCK_EX | LOCK_NB)) { close(fd); fd = -1; }   /* no job holds it: a killed job's stale file */
        }
        struct stat st, now;
        /* removed (the job ended) or replaced by a new job's file: read the new one from its start next time */
        if (fd >= 0 && (fstat(fd, &st) || stat(path.c_str(), &now) || st.st_ino != now.st_ino || st.st_size < off)) { close(fd); fd = -1; }
        char b[4096];
        ssize_t n;
        while (fd >= 0 && (n = pread(fd, b, sizeof b, off)) > 0) {
            off += n;
            part.append(b, (size_t)n);
            for (size_t nl; (nl = part.find('\n')) != std::string::npos; part.erase(0, nl + 1)) forward_job_event(e, part.substr(0, nl));
            if (part.size() > 8192) part.clear();   /* no line is that long (event() cuts them at 4000) */
        }
        struct timespec ts = { 0, 200 * 1000 * 1000 };
        nanosleep(&ts, nullptr);
    }
    if (fd >= 0) close(fd);
    return lr;
}

/* the whole install of one entry for one prefix; 0 = installed (or already there) */
int install_entry(const Entry &e, std::string prefix, bool fg)
{
    mkdirs(prefix);
    if (char *r = realpath(prefix.c_str(), nullptr)) { prefix = r; free(r); }
    {   /* both kinds: SIGTERM (a shutdown, kill) ends the installer with the job and removes its copy */
        struct sigaction sa = {};
        sa.sa_handler = fg_stop;
        sigaction(SIGINT, &sa, nullptr); sigaction(SIGTERM, &sa, nullptr); sigaction(SIGHUP, &sa, nullptr);
    }
    if (fg) {
        if (fg_logfd >= 0) close(fg_logfd);
        fg_logfd = open(log_path(e, prefix).c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        struct sigaction sa = {};
        sa.sa_handler = fg_detach;
        sa.sa_flags = SA_RESTART;   /* review 73b N1: the detach must not end a wait (flock, read) half-way */
        sigaction(SIGUSR1, &sa, nullptr);
    }
    progress_id = e.id;
    int lk = open(lock_path(prefix).c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (lk < 0) {
        std::string why = "cannot write to the prefix " + prefix + ": " + strerror(errno);
        fprintf(stderr, "titania: %s\n", why.c_str());
        event({ "fail", e.id, why, std::string(e.retry) + " " + prefix });
        return 1;
    }
    if (flock(lk, LOCK_EX | LOCK_NB)) {
        time_t since = time(nullptr);
        if (fg) fprintf(stderr, "titania: %s waits for the runtime install that is running in %s\n", e.name, prefix.c_str());
        event({ "step", e.id, "-", "wait", "waiting for another install in this prefix" });
        if (wait_lock(lk, e, prefix, fg)) {
            fprintf(stderr, "titania: cannot lock %s: %s\n", lock_path(prefix).c_str(), strerror(errno));
            event({ "fail", e.id, "cannot lock " + lock_path(prefix), std::string(e.retry) + " " + prefix });
            close(lk);
            return 1;
        }
        /* another job of this entry may have done (or failed at) it meanwhile. A background job takes either result; a
         * foreground install (a program needs it now) takes a fresh result too: headless, N processes waiting together
         * would each rerun the same failure (review 267 R1); the window shows it with Retry */
        State s = load_state(e, prefix);
        if (!fg && (s.state == "installed" || (s.state == "failed" && s.time >= since))) { close(lk); return s.state == "installed" ? 0 : 1; }
        if (fg && s.state == "installed" && s.time >= since) {
            fprintf(stderr, "titania: %s is installed (%s, by the install that was running)\n", e.name, s.version.c_str());
            event({ "done", e.id, s.version });
            close(lk);
            return 0;
        }
        if (fg && s.state == "failed" && s.time >= since) {
            fprintf(stderr, "titania: %s was not installed (by the install that was running): %s. %s (retry: %s %s)\n", e.name, s.reason.c_str(), e.fallback, e.retry, prefix.c_str());
            event({ "fail", e.id, s.reason, std::string(e.retry) + " " + prefix });
            close(lk);
            return 1;
        }
    }
    if (!fg) {   /* this job's events for a program that waits for it (wait_lock); a new file: the old job's are stale */
        if (job_events_fd >= 0) close(job_events_fd);
        job_events_fd = open(job_progress_path(e, prefix).c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_APPEND | O_CLOEXEC, 0644);
        if (job_events_fd >= 0) while (flock(job_events_fd, LOCK_SH) && errno == EINTR) {}   /* unlocked: waiters see a stale file */
    }
    Out out; out.fg = fg;
    std::string logp = log_path(e, prefix);
    struct stat ls;
    out.log = fopen(logp.c_str(), !stat(logp.c_str(), &ls) && ls.st_size > (1 << 20) ? "we" : "ae");
    if (fg) fprintf(stderr, "titania: %s for %s\n", e.label, prefix.c_str());
    if (out.log) { out.fg = false; out.say("---- %s install into %s", fg ? "foreground" : "background", prefix.c_str()); out.fg = fg; }
    { bool f = out.fg; out.fg = false; sweep_copies(prefix, out); out.fg = f; }
    State st = load_state(e, prefix);
    if (!fg) st.attempts++;   /* review 267 L3: a program's foreground retries do not use up the background ones */
    st.state = "pending"; st.time = time(nullptr); st.reason.clear();
    save_state(e, prefix, st);

    std::string why;
    Installer inst[2];
    bool ok = true;
    /* what its installer needs in the prefix first (XNA: the .NET Framework): said, not installed from here (an
     * install of it would wait for the lock this one holds) */
    each_need(e, [&](const std::string &id) {
        if (!ok) return;
        const Entry *n = entry_by_id(id.c_str());
        if (!n) { ok = false; why = "it needs \"" + id + "\", which this Titania cannot install yet"; return; }
        std::string have;
        bool there = false;
        /* the Desktop Runtime an ASP.NET Core Runtime needs: any Microsoft.NETCore.App of its major will do (another patch,
         * the plain .NET Runtime), not only the pinned installer's (review 135 R1) */
        const char *g = netcore_group(*n);
        if (g && !strcmp(g, "dotnet")) there = tt_dotnet_netcore_major(prefix.c_str(), !n->src[0].url, strtol(n->triggers + 15, nullptr, 10));
        for (int i = 0; i < 2 && !there; i++) there = n->src[i].url && checks_ok(*n, prefix, i, have);
        if (!there) { ok = false; why = std::string("it needs ") + n->name + " first (titania --install-redist " + n->id + ")"; }
    });
    for (int i = 0; i < 2 && ok; i++) if (e.src[i].url) ok = obtain(e, i, out, inst[i], why);
    std::string versions;
    for (int i = 0; i < 2 && ok; i++) {
        if (!e.src[i].url) continue;
        /* review 79 F4: the program's own installer of it (its WebView2 bootstrapper) is running: wait for it (10 min
         * at most) instead of starting a second one beside it; then what it installed counts */
        std::string own = own_installer_running(e, prefix);
        if (!own.empty()) {
            out.say("waiting for %s, which installs it already (another program's own installer)", own.c_str());
            for (int t = 0; t < 600 && !own.empty(); t++) { sleep(1); own = own_installer_running(e, prefix); }
        }
        std::string have, have2;
        bool there = checks_ok(e, prefix, i, have) && !have.empty() && !inst[i].version.empty() && version_cmp(have, inst[i].version) >= 0;
        if (there && e.all_archs) there = checks_ok(e, prefix, 1 - i, have2) && !have2.empty() && version_cmp(have2, inst[i].version) >= 0;
        if (there) out.step(ARCHS[i], "archdone", "%s: %s is already installed", e.all_archs ? "x64 and x86" : ARCHS[i], short_version(have).c_str());
        else ok = install_one(e, prefix, i, inst[i], out, !fg, why);
        for (int a = 0; a < 2 && ok; a++) {
            if (a != i && !e.all_archs) continue;
            checks_ok(e, prefix, a, have);
            versions += std::string(versions.empty() ? "" : ", ") + ARCHS[a] + " " + short_version(have);
        }
    }
    st.time = time(nullptr);
    if (ok) {
        st.state = "installed"; st.version = versions; st.reason.clear();
        save_state(e, prefix, st);
        if (fg) fprintf(stderr, "titania: %s is installed (%s)\n", e.name, versions.c_str());
        else { out.say("installed (%s)", versions.c_str()); }
        event({ "done", e.id, versions });
    } else {
        st.state = "failed"; st.reason = why;
        save_state(e, prefix, st);
        out.say("failed: %s", why.c_str());
        /* the background job's stderr is the log, which has the line above */
        if (fg) fprintf(stderr, "titania: %s was not installed: %s. %s (retry: %s %s)\n", e.name, why.c_str(), e.fallback, e.retry, prefix.c_str());
        event({ "fail", e.id, why, std::string(e.retry) + " " + prefix });
    }
    if (out.log) fclose(out.log);
    if (job_events_fd >= 0) { unlink(job_progress_path(e, prefix).c_str()); close(job_events_fd); job_events_fd = -1; }   /* before the lock: no stale file for the next waiter */
    close(lk);
    return ok ? 0 : 1;
}

bool job_running(const std::string &prefix)
{
    int lk = open(lock_path(prefix).c_str(), O_RDWR | O_CLOEXEC);
    if (lk < 0) return false;
    bool busy = flock(lk, LOCK_EX | LOCK_NB) != 0;
    close(lk);
    return busy;
}

/* `titania --vcredist-job PREFIX [ID]`, detached from this process and from whatever it runs in: it
 * outlives the program, so it must not hold the program's terminal or pipes (bug: it inherited
 * stdout/stderr, so its output came after the shell prompt and `titania app.exe | tee log` did not
 * end before the install did). A double fork with its own session (no controlling terminal, no
 * SIGHUP or job control from the caller's shell), stdin from /dev/null, stdout and stderr appended
 * to the entry's log in the prefix, no other descriptor; the intermediate child exits at once, so
 * nothing waits for the job. */
void note(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void spawn_job(const Entry &e, const std::string &prefix, const char *notice)
{
    std::string self = self_exe();
    if (self.empty()) return;
    std::string logp = log_path(e, prefix);
    int nullfd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (nullfd < 0) return;
    int logfd = open(logp.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (logfd < 0) logfd = nullfd;   /* an unwritable prefix: the job fails there anyway */
    /* vc2015 keeps the two-argument form (tools look for "--vcredist-job PREFIX" at the end) */
    const char *argv[] = { self.c_str(), "--vcredist-job", prefix.c_str(), strcmp(e.id, "vc2015") ? e.id : nullptr, nullptr };
    note("%s", notice);
    int pfd[2];   /* the job's pid, for the trace */
    if (pipe2(pfd, O_CLOEXEC)) pfd[0] = pfd[1] = -1;
    pid_t pid = fork();
    if (pid == 0) {   /* async-signal-safe calls only: the parent has threads */
        setsid();
        pid_t job = fork();
        if (job == 0) {
            sigset_t none; sigemptyset(&none); sigprocmask(SIG_SETMASK, &none, nullptr);
            dup2(nullfd, 0);
            dup2(logfd, 1);
            dup2(logfd, 2);
            if (prefix[0] == '/' && chdir(prefix.c_str())) {}   /* not the program's directory: the installers would keep it from being removed */
            syscall(SYS_close_range, 3u, ~0u, 0u);
            execv(argv[0], (char *const *)argv);
            _exit(127);
        }
        if (pfd[1] >= 0 && write(pfd[1], &job, sizeof job) < 0) {}
        _exit(0);
    }
    if (pfd[1] >= 0) close(pfd[1]);
    if (logfd != nullfd) close(logfd);
    close(nullfd);
    pid_t job = -1;
    if (pid > 0) {
        if (pfd[0] >= 0 && read(pfd[0], &job, sizeof job) != (ssize_t)sizeof job) job = -1;
        int st;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    }
    if (pfd[0] >= 0) close(pfd[0]);
    if (job > 0) TT_TRACE("redist %s: background install started (pid %d, own session, detached), log: %s\n", e.id, (int)job, logp.c_str());
    else TT_TRACE("redist %s: the background install could not be started\n", e.id);
}

bool automatic() { const char *v = getenv("TITANIA_VCREDIST"); return !(v && !strcmp(v, "0")); }

/* Per process and entry: what was asked for already (tt_redist_start, entry_missing). ASK_BACKGROUND: a background job
 * was started (or its failure said) for a load that cannot wait (under the loader lock, a registry key): a later load
 * that can wait still gets the window (bug: BattleBit's LoadLibrary of opus.dll, which imports vcruntime140.dll, failed
 * with 126 and showed nothing). ASK_FOREGROUND: an install the program waited for, running or ended: other threads
 * that need the entry meanwhile wait for its result (fg_wait) instead of a second window; after a Cancel or failure
 * later loads fail at once, as the missing DLL does on Windows. */
enum : unsigned char { ASK_NONE, ASK_BACKGROUND, ASK_FOREGROUND };
unsigned char dll_asked[N_ENTRIES];
bool fg_busy[N_ENTRIES], fg_ok[N_ENTRIES];   /* under ask_mu */
pid_t fg_tid[N_ENTRIES];                      /* the claiming thread (under ask_mu) */
pthread_mutex_t ask_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t ask_cv = PTHREAD_COND_INITIALIZER;
/* a load that cannot wait asks for e: true the first time (start the background job, or say why not) */
bool ask_background(const Entry *e)
{
    unsigned char none = ASK_NONE;
    return __atomic_compare_exchange_n(&dll_asked[e - ENTRIES], &none, ASK_BACKGROUND, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}
/* a load that waits asks for e: true: this thread installs it (fg_end after); false: asked before (fg_result) */
bool fg_claim(const Entry *e)
{
    size_t i = (size_t)(e - ENTRIES);
    pthread_mutex_lock(&ask_mu);
    bool mine = __atomic_exchange_n(&dll_asked[i], ASK_FOREGROUND, __ATOMIC_ACQ_REL) != ASK_FOREGROUND;
    if (mine) { fg_busy[i] = true; fg_tid[i] = (pid_t)syscall(SYS_gettid); }
    pthread_mutex_unlock(&ask_mu);
    return mine;
}
/* the result of the install another thread claimed, after it ended. A thread waits here only while it has no claim of
 * its own running (fg_end first): two threads cannot wait for each other's entries. */
bool fg_result(const Entry *e)
{
    size_t i = (size_t)(e - ENTRIES);
    /* review 267 L2: bounded, the claiming thread may never get to fg_end (TerminateThread, an exception) */
    int wait = INSTALL_TIMEOUT;
    if (const char *w = test_hooks() ? getenv("TITANIA_REDIST_FG_RESULT_WAIT") : nullptr) wait = std::max(1, atoi(w));   /* tests */
    struct timespec until;
    clock_gettime(CLOCK_MONOTONIC, &until);
    until.tv_sec += wait;
    pthread_mutex_lock(&ask_mu);
    while (fg_busy[i])   /* the other thread's window or stderr install */
        if (pthread_cond_clockwait(&ask_cv, &ask_mu, CLOCK_MONOTONIC, &until) == ETIMEDOUT) {
            /* the claiming thread is gone (TerminateThread): later loads fail at once, not after another wait (review 267
             * R2). Still there: a slow install (several entries, the Retry window), later loads wait for it (review 276 M1) */
            if (syscall(SYS_tgkill, getpid(), fg_tid[i], 0) && errno == ESRCH) {
                fg_busy[i] = fg_ok[i] = false;
                pthread_cond_broadcast(&ask_cv);
            }
            pthread_mutex_unlock(&ask_mu);
            return false;
        }
    bool ok = fg_ok[i];
    pthread_mutex_unlock(&ask_mu);
    return ok;
}
void fg_end(const Entry *e, bool ok)
{
    pthread_mutex_lock(&ask_mu);
    fg_busy[e - ENTRIES] = false;
    fg_ok[e - ENTRIES] = ok;
    pthread_cond_broadcast(&ask_cv);
    pthread_mutex_unlock(&ask_mu);
}
/* the entries this thread claimed: fg_end however the install ends (review 276 M1) */
struct FgClaims {
    std::vector<const Entry *> v;
    void end(bool ok) { for (const Entry *e : v) fg_end(e, ok); v.clear(); }
    ~FgClaims() { end(false); }
};
/* what the program is told about a runtime install: on stderr and, when it goes elsewhere (Steam's console), in
 * TITANIA_LOG too (PROTON_LOG=1), so that a failed load there says why (twice when stderr is that file: harmless) */
void note(const char *fmt, ...)
{
    char b[2048];
    va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
    fprintf(stderr, "titania: %s\n", b);
    const char *l = getenv("TITANIA_LOG");
    if (l && *l) tt_log("redist: %s\n", b);
}
unsigned char path_reread[N_ENTRIES];   /* ... and the Path re-read after an install, once as well */
/* the prefix hook's background installs (a new prefix, a retry), held back until the program's imports are known
 * (tt_redist_start): an entry the program needs is installed in its install window instead; "" none */
std::string deferred[N_ENTRIES];
bool deferred_set;

} // namespace
/* a PE file's FileVersion ("" when it has none), for src/process_env.cpp */
std::string tt_pe_file_version(const std::string &path) { return pe_version(path); }

/* prefix_init (src/process.cpp): a new prefix (fresh: no registry hive and no state yet) gets the
 * entries marked for new prefixes, once; a failed attempt is retried at a later start. The install
 * waits for tt_redist_start (the program's start, when its imports are known): with the program's
 * other runtimes in its install window when it needs the entry, else in the background. Cheap
 * otherwise: one small file read per such entry. */
void tt_vcredist_prefix_hook(const char *prefix, bool fresh)
{
    if (!automatic()) return;
    std::string p = prefix;
    for (const Entry &e : ENTRIES) {
        if (!e.new_prefix) continue;
        if (fresh) {
            int fd = open(state_path(e, p).c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
            if (fd < 0) continue;   /* another process of this new prefix got there first */
            std::string s = "state=pending\ntime=" + std::to_string((long long)time(nullptr)) + "\nattempts=0\n";
            (void)write_all(fd, s.data(), s.size());
            close(fd);
            deferred[&e - ENTRIES] = std::string("installing ") + e.poss + " into this new prefix in the background (TITANIA_VCREDIST=0 turns this off)";
            deferred_set = true;
            continue;
        }
        if (!exists(state_path(e, p))) continue;   /* prefixes from before: titania --install-vcredist */
        State s = load_state(e, p);
        time_t now = time(nullptr);
        if (!retry_due(s, now) || job_running(p)) continue;
        bool first = s.state == "pending" && !s.time;   /* a new prefix's install that a Steam helper left (tt_redist_start) */
        s.time = now;   /* other processes starting now do not retry as well */
        save_state(e, p, s);
        deferred[&e - ENTRIES] = first ? std::string("installing ") + e.poss + " into this new prefix in the background (TITANIA_VCREDIST=0 turns this off)"
                                       : std::string("retrying the install of ") + e.poss + " into this prefix in the background";
        deferred_set = true;
    }
}

/* is lname (lowercase, no extension) a DLL some entry installs */
int tt_redist_is_trigger(const char *lname)
{
    for (const Entry &c : ENTRIES) if (c.triggers && trigger_match(c.triggers, lname)) return 1;
    return 0;
}

/* TITANIA_VCREDIST=0 is not set (the loader's start scan costs nothing then) */
bool tt_redist_automatic(void) { return automatic(); }

/* src/redist_ui.cpp: an entry's row before its install says anything */
bool tt_redist_describe(const char *id, std::string &label, std::string &archs, std::string &retry)
{
    const Entry *e = entry_by_id(id);
    if (!e) return false;
    label = e->label;
    archs = e->all_archs ? "x64+x86" : e->src[0].url && e->src[1].url ? "x64,x86" : e->src[0].url ? "x64" : "x86";
    retry = e->retry;
    return true;
}

/* The loader (src/loader.cpp) did not find `lname` (lowercase, no extension) as a file, or a COM class or ProgID of an
 * entry is not registered. When the prefix does not have that entry yet, the install starts, once per process and entry.
 * None of these has a builtin (msvcp140, msvcr100, d3dx9_43, the MSXML 4.0 classes...): the caller waits for the
 * install. With a compositor (TITANIA_REDIST_UI=1|0 decides otherwise) the install window shows it (src/redist_ui.cpp)
 * for as long as it takes, with Cancel, and Retry after a failure; without one (or when the window cannot be shown) the
 * progress goes to stderr, a line per step, for FG_WAIT seconds at most (then the install goes on in the background and
 * the load fails). 1 tells the caller to search again. A thread holding the loader lock never waits (review 120 H1: the
 * loader installs a load's whole import closure before it maps anything, with the lock free, tt_redist_start; what is
 * asked for under the lock, a DllMain's LoadLibrary or CoCreateInstance, installs in the background and fails, as a
 * missing DLL does on Windows); neither do registry keys that ask for an entry (tt_redist_key_missing).
 * An install that failed less than a day ago (five attempts at most) is not tried again in the background; a load that
 * can wait shows it in the window with Retry (headless: tries again now after a minute; see install_set). Ctrl-C ends the
 * foreground install with the program. */
extern bool tt_loader_lock_held(void);   /* src/loader.cpp */
extern bool tt_steam_client_file(const char *unix_path);   /* src/loader_api.cpp */
namespace {
/* does the entry install anything for this process's architecture (DirectX: one 32-bit package for both) */
bool for_this_arch(const Entry &e) { return e.all_archs ? e.src[1].url : e.any_bitness ? e.src[0].url : e.src[sizeof(void *) == 8 ? 0 : 1].url; }
/* the entry a trigger name asks for: of several (the .NET runtimes, one entry per architecture), the one for this
 * process's architecture */
const Entry *trigger_entry(const char *lname)
{
    const Entry *any = nullptr;
    for (const Entry &c : ENTRIES)
        if (c.triggers && trigger_match(c.triggers, lname)) {
            if (for_this_arch(c)) return &c;
            if (!any) any = &c;
        }
    return any;
}
/* what asked for it, as the messages name it: "msvcr100.dll", or for a trigger name no DLL has (.NET's
 * "dotnet-desktop:8", src/redist_dotnet.cpp) the runtime the program's runtimeconfig.json names */
std::string asked_what(const char *lname)
{
    return strchr(lname, ':') ? std::string("the .NET runtime the program needs") : std::string(lname) + ".dll";
}

/* the install window or the stderr lines: TITANIA_REDIST_UI=1|0, else the window when a Wayland compositor is
 * there (its socket; the program's process does not connect for this). No WAYLAND_DISPLAY: wayland-0, as every
 * Wayland client (review 120 L5). */
bool ui_wanted()
{
    const char *v = getenv("TITANIA_REDIST_UI");
    if (v && *v) return v[0] == '1';
    const char *d = getenv("WAYLAND_DISPLAY");
    if (!d || !*d) d = "wayland-0";
    std::string sock = d;
    if (d[0] != '/') {
        const char *r = getenv("XDG_RUNTIME_DIR");
        if (!r || !*r) return false;
        sock = std::string(r) + "/" + d;
    }
    struct stat st;
    return !stat(sock.c_str(), &st) && S_ISSOCK(st.st_mode);
}

std::string program_name()
{
    if (!tt_main_module) return "";
    const char *u = tt_main_module->unix_path, *b = u ? strrchr(u, '/') : nullptr;   /* the file's own spelling */
    return b ? b + 1 : u ? u : tt_main_module->name;
}

/* Install these entries now, the program waiting: the window, or `--install-redist` on stderr (FG_WAIT at most). Both
 * run as processes of their own: the caller waits for their exit, holding no lock of this process (the loader lock is
 * released by the caller, scan_install). failed: entries that failed recently (id, reason): the window shows them with
 * Retry; without a window they are installed again now when the failure is HEADLESS_RETRY_SECS old and the background
 * attempts are not used up, else only said (a launcher -> game -> crash handler chain or a restart loop would run the
 * whole failing install again in each process). at_start: the program's start (else a LoadLibrary or a COM activation), for the
 * messages. true: all installed. */
bool install_set(std::vector<const Entry *> ids, const std::vector<std::pair<const Entry *, std::string>> &failed,
                 std::vector<std::string> whats, bool at_start)
{
    std::string p = tt_prefix, self = self_exe();
    if (self.empty()) return false;
    whats.resize(ids.size());
    bool ui = ui_wanted();
    int rc, wait_s = 0;
    bool skipped = false;
    for (;;) {
        if (!ui) {
            time_t now = time(nullptr);
            for (auto &f : failed) {
                if (std::find(ids.begin(), ids.end(), f.first) != ids.end()) continue;
                State s = load_state(*f.first, p);
                if ((now >= s.time && now - s.time < HEADLESS_RETRY_SECS) || s.attempts >= MAX_ATTEMPTS) {
                    note("%s could not be installed into this prefix earlier: %s (retry: %s %s); %s", f.first->name, f.second.c_str(), f.first->retry, p.c_str(),
                         at_start ? "the program does not start" : "the DLL that needs it does not load (error 126, as a missing DLL)");
                    skipped = true;
                    continue;
                }
                note("%s could not be installed into this prefix earlier (%s): trying again now, the program needs it", f.first->name, f.second.c_str());
                ids.push_back(f.first);
                whats.push_back("");
            }
        }
        std::string list;
        for (const Entry *e : ids) list += (list.empty() ? "" : ",") + std::string(e->id);
        if (list.empty() && (!ui || failed.empty())) return false;
        std::vector<std::string> argv = { self };
        RunOpts o;
        o.cwd = p;   /* it may outlive the program: not in its directory (as spawn_job) */
        o.out_fd = 2;   /* nothing of the install goes to the program's stdout */
        o.err_inherit = true;
        o.own_group = false;   /* the terminal's Ctrl-C ends it with the program */
        if (ui) {
            std::string ulist = list;
            for (auto &f : failed) {
                ulist += (ulist.empty() ? "" : ",") + std::string(f.first->id);
                argv.insert(argv.end(), { "--failed", f.first->id, f.second });
            }
            std::string prog = program_name();
            if (!prog.empty()) argv.insert(argv.end(), { "--for", prog });
            argv.insert(argv.begin() + 1, "--redist-ui");
            argv.insert(argv.end(), { ulist, p });
            std::string names;
            for (const Entry *e : ids) names += (names.empty() ? "" : ", ") + std::string(e->poss);
            if (!names.empty()) note("installing %s into this prefix now (a window shows the progress; TITANIA_VCREDIST=0 turns this off)", names.c_str());
            else note("a runtime this program needs failed to install recently: the window offers Retry");
        } else {
            o.detach_after = FG_WAIT;
            if (const char *w = test_hooks() ? getenv("TITANIA_REDIST_FG_WAIT") : nullptr) o.detach_after = std::max(1, atoi(w));   /* tests */
            argv.insert(argv.end(), { "--install-redist", list, p });
            wait_s = o.detach_after;
            for (size_t i = 0; i < ids.size(); i++)   /* what asked for it (a DLL), as the program would name it */
                if (!whats[i].empty())
                    note("%s is not in this prefix: installing %s now, once (TITANIA_VCREDIST=0 turns this off)", whats[i].c_str(), ids[i]->poss);
        }
        TT_TRACE("redist: %s %s for %s\n", ui ? "window" : "stderr install", list.c_str(), at_start ? "the program's start" : "a load");
        rc = run(argv, o);
        /* the window could not be shown (no compositor after all, review 120 M1: exit code 3) or died: the install on
         * stderr instead (an install the window started finishes on its own, this one waits for it) */
        if (ui && (rc == 3 || (rc > 128 && rc != 128 + SIGINT && rc != 128 + SIGTERM && rc != 128 + SIGHUP))) {
            note("the install window could not be shown (%d): the install goes on here", rc);
            ui = false;
            continue;
        }
        break;
    }
    if (rc == -2)
        note("the install of %s takes longer than %d s: it goes on in the background (log: %s); start the program again when it is done",
             ids.size() == 1 ? ids[0]->name : "the runtimes", wait_s, log_path(*ids[0], p).c_str());
    if (rc == 0) { tt_registry_environment(true); }   /* a directory it added to the Path */
    else if (rc != -2)
        note("the runtimes were not installed (%s); %s", ui ? "the window was cancelled or the install failed" : "the install failed",
             at_start ? "the program does not start" : "the DLL that needs them does not load (error 126, as a missing DLL)");
    return rc == 0 && !skipped;
}

/* the entry asked for (a trigger DLL or one of its COM classes) is missing: see tt_redist_dll_missing;
 * what: "msxml4.dll", "the COM class Msxml2.XMLHTTP.4.0" */
int entry_missing(const Entry *e, const std::string &what, int at_start, bool background_only = false)
{
    if (!tt_prefix) return 0;
    /* a program of an architecture the entry has no installer for: its install would not help (32-bit-only MSXML 4) */
    if (!for_this_arch(*e)) return 0;
    std::string p = tt_prefix;
    State s = load_state(*e, p);
    if (s.state == "installed") {
        /* installed, and still not found: an install this process did not wait for (a background one, or one
         * that a sibling started while this process inherited an older environment) may have added its
         * directory to the registry's Path (PhysX). Once per process and entry: Path only, and the loader
         * searches again when it changed; else the entry does not have this DLL after all. */
        if (__atomic_exchange_n(&path_reread[e - ENTRIES], 1, __ATOMIC_ACQ_REL)) return 0;
        return tt_registry_environment(true) ? 1 : 0;
    }
    if (!automatic()) return 0;
    time_t now = time(nullptr);
    bool recent_failure = s.state == "failed" && !retry_due(s, now);
    if (background_only || tt_loader_lock_held()) {
        /* this load cannot wait (a DllMain's load under the loader lock, a registry key): a background job, and the
         * load fails as the missing DLL does on Windows; a later load that can wait gets the window */
        if (!ask_background(e)) return 0;
        if (recent_failure) {
            note("%s is part of %s, which could not be installed into this prefix: %s (retry: %s %s)", what.c_str(), e->name, s.reason.c_str(), e->retry, p.c_str());
            return 0;
        }
        if (s.state == "pending" && !retry_due(s, now)) return 0;   /* its job runs */
        s.state = "pending"; s.time = now;   /* other processes starting now do not start a job as well */
        save_state(*e, p, s);
        bool key = !what.compare(0, 17, "the registry key ");
        std::string n = std::string("installing ") + e->poss + " into this prefix in the background: " + what +
                        " is wanted and not there" + (key ? "; the program sees no runtime until the install is done" :
                                                     "; it is not available until the install is done") +
                        " (TITANIA_VCREDIST=0 turns this off)";
        spawn_job(*e, p, n.c_str());
        return 0;
    }
    if (!fg_claim(e)) return fg_result(e) ? 1 : 0;   /* asked before in this process: that install's result */
    FgClaims claim; claim.v.push_back(e);
    if (!deferred[e - ENTRIES].empty()) deferred[e - ENTRIES].clear();   /* installed here, not by a background job */
    /* a running background job (pending): the install waits for it in the window and shows its progress (wait_lock) */
    bool ok = recent_failure ? install_set({}, { { e, s.reason } }, {}, at_start) : install_set({ e }, {}, { what }, at_start);
    claim.end(ok);
    return ok ? 1 : 0;
}

/* a COM class (lowercase "{clsid}" or ProgID) some entry lists */
const Entry *class_entry(const char *lname)
{
    for (const Entry &c : ENTRIES)
        for (const char *p = c.classes; p && *p;) {
            const char *sp = strchr(p, ' ');
            size_t n = sp ? (size_t)(sp - p) : strlen(p);
            if (glob_match(p, n, lname)) return &c;
            p = sp ? sp + 1 : nullptr;
        }
    return nullptr;
}
}

/* src/redist_dotnet.cpp: the pinned version of the entry the trigger name asks for in this process's architecture, or NULL */
const char *tt_redist_trigger_version(const char *trigger)
{
    const Entry *e = trigger_entry(trigger);
    return e && for_this_arch(*e) ? e->version : nullptr;
}

int tt_redist_dll_missing(const char *lname, int at_start)
{
    const Entry *e = trigger_entry(lname);
    return e ? entry_missing(e, asked_what(lname), at_start) : 0;
}

/* Before a load maps anything (src/loader.cpp: the program's start, tt_load_exe, at_start 1; a LoadLibrary, 0): `names`
 * (lowercase, no extension) are the trigger DLLs that the files it would map need, that have no builtin and that no
 * search found, and "mscoree" for a .NET program without the framework. Their entries install now, in one window (or
 * one run on stderr), the caller waiting without the loader lock; in any prefix (one from before, without state
 * files, too). An entry whose background job runs (a new prefix's head start) is waited for in that window, which
 * shows the job's progress; one that failed recently is shown with Retry (headless: tried again, see install_set). At the start, the
 * entries the prefix hook held back install with them when they are among them, else in the background. An entry
 * another thread's window installs is waited for after this thread's own (fg_result). Held under the loader lock:
 * background installs only. 1: something was installed, the loader searches again. */
int tt_redist_start(const char *const *names, int n, int at_start)
{
    if (tt_loader_lock_held()) {
        for (int i = 0; i < n; i++) tt_redist_dll_missing(names[i], at_start);
        n = 0;
    }
    std::vector<const Entry *> want, others;
    std::vector<std::string> whats;
    std::vector<std::pair<const Entry *, std::string>> failed;
    auto listed = [&](const Entry *e) {
        return std::find(want.begin(), want.end(), e) != want.end() || std::find(others.begin(), others.end(), e) != others.end() ||
               std::find_if(failed.begin(), failed.end(), [&](const std::pair<const Entry *, std::string> &f) { return f.first == e; }) != failed.end();
    };
    FgClaims claims;
    if (tt_prefix && automatic()) {
        std::string p = tt_prefix;
        time_t now = time(nullptr);
        for (int i = 0; i < n; i++) {
            const Entry *e = trigger_entry(names[i]);
            if (!e || !for_this_arch(*e) || listed(e)) continue;
            State s = load_state(*e, p);
            if (s.state == "installed") continue;   /* its DLL elsewhere (Path): the loader's own search handles it */
            if (!fg_claim(e)) { others.push_back(e); continue; }
            claims.v.push_back(e);
            if (!deferred[e - ENTRIES].empty()) deferred[e - ENTRIES].clear();
            if (s.state == "failed" && !retry_due(s, now)) failed.push_back({ e, s.reason });
            else { want.push_back(e); whats.push_back(asked_what(names[i])); }
            TT_TRACE("redist %s: %s needs it (state \"%s\")\n", e->id, asked_what(names[i]).c_str(), s.state.c_str());
        }
    }
    if (at_start && __atomic_exchange_n(&deferred_set, false, __ATOMIC_ACQ_REL)) {   /* the main thread, before the program's */
        /* Steam's own helpers (legacycompat/iscriptevaluator.exe, the first `run` in a new prefix) end at once and run in
         * Steam's bare environment: a poor parent for a long job. The next program starts it: time 0 makes it due. */
        bool helper = tt_main_module && tt_steam_client_file(tt_main_module->unix_path);
        for (int i = 0; i < N_ENTRIES; i++) {
            if (deferred[i].empty()) continue;
            if (helper) {
                State s = load_state(ENTRIES[i], tt_prefix);
                if (s.state == "pending" || s.state == "failed") { s.time = 0; save_state(ENTRIES[i], tt_prefix, s); }   /* not one done meanwhile */
                TT_TRACE("redist %s: not started from Steam's helper %s\n", ENTRIES[i].id, tt_main_module->unix_path);
            } else spawn_job(ENTRIES[i], tt_prefix, deferred[i].c_str());
            deferred[i].clear();
        }
    }
    bool ok = false;
    if (!want.empty() || !failed.empty()) {
        ok = install_set(want, failed, whats, at_start);
    }
    claims.end(ok);   /* before waiting for others' (fg_result) */
    for (const Entry *e : others) ok |= fg_result(e);
    return ok ? 1 : 0;
}

/* COM activation (src/com_runtime.cpp, CLSIDFromProgID in src/misc.cpp); name: a lowercase "{clsid}" or a ProgID.
 *   REDIST_CLASS_QUERY    1: the class is an entry's and its installed server is the one; 0 when the entry has no
 *                         installer for this process's architecture (a 64-bit program never maps the 32-bit-only
 *                         msxml4.dll, review 76 F5): the class is not there, as on 64-bit Windows
 *   REDIST_CLASS_MISSING  not registered: the caller waits for the install (the window), as a LoadLibrary of a
 *                         trigger DLL does. 2: installed now, the registry has the class; 1: not */
int tt_redist_class(const char *lname, int op)
{
    const Entry *e = class_entry(lname);
    if (!e) return 0;
    if (op == REDIST_CLASS_QUERY) return for_this_arch(*e);
    return entry_missing(e, std::string("the COM class ") + lname, 0) ? 2 : 1;
}

/* The registry (src/registry.cpp) did not find a key a program opened: `path` is the subkey as given (UTF-8, below
 * HKLM or HKCU, either view). When an entry lists it as a key trigger (WebView2Loader looking for the WebView2
 * runtime), the install starts in the background, once per process and entry, as a running program's LoadLibrary
 * of a trigger DLL does; the open fails as on Windows. Cheap for every other key: one comparison of the last
 * component's length and a few bytes before anything else. */
void tt_redist_key_missing(const char *path)
{
    if (!path) return;
    /* Microsoft's own installers and the runtime look for these keys while they install or run it: a second install
     * beside theirs helps nobody (EdgeUpdate, MicrosoftEdgeWebview2Setup.exe, MicrosoftEdgeWebView2RuntimeInstaller*.exe,
     * MicrosoftEdge_X64_*.exe, msedgewebview2.exe) */
    if (tt_main_module && (!strncmp(tt_main_module->name, "microsoftedge", 13) || !strncmp(tt_main_module->name, "msedge", 6))) return;
    size_t n = strlen(path);
    auto own_running = [&](const Entry &c) {   /* review 79 F4: the program's own bootstrapper installs it already */
        return tt_prefix && !own_installer_running(c, tt_prefix).empty();
    };
    for (const Entry &c : ENTRIES) {
        for (const char *t = c.key_triggers; t && *t;) {
            const char *sp = strchr(t, ' ');
            size_t tn = sp ? (size_t)(sp - t) : strlen(t);
            const char *last = (const char *)memrchr(t, '\\', tn);
            size_t ln = last ? tn - (size_t)(last + 1 - t) : tn;
            /* the last component first: most keys end differently */
            if (n >= ln && !strncasecmp(path + n - ln, t + tn - ln, ln)) {
                /* the whole path without WOW6432Node and leading backslashes, then a suffix match at a component */
                std::string k;
                for (const char *p = path; *p;) {
                    while (*p == '\\') p++;
                    const char *e = strchr(p, '\\');
                    size_t cn = e ? (size_t)(e - p) : strlen(p);
                    if (cn && !(cn == 11 && !strncasecmp(p, "wow6432node", 11))) {
                        if (!k.empty()) k += '\\';
                        for (size_t i = 0; i < cn; i++) k += (char)tolower((unsigned char)p[i]);
                    }
                    p += cn;
                }
                std::string want(t, tn);
                if (k == want || (k.size() > tn && k[k.size() - tn - 1] == '\\' && !k.compare(k.size() - tn, tn, want))) {
                    if (!own_running(c)) entry_missing(&c, "the registry key " + std::string(path), 0, true);
                    return;
                }
            }
            t = sp ? sp + 1 : nullptr;
        }
    }
}

/* `titania --clean-cache`: the cached installers (before the image cache, which removes
 * $XDG_CACHE_HOME/titania when it is empty) */
void tt_vcredist_cache_clean(void)
{
    std::string d = cache_dir();
    if (d.empty()) return;
    DIR *dp = opendir(d.c_str());
    if (!dp) return;
    unsigned n = 0; uint64_t bytes = 0;
    while (struct dirent *de = readdir(dp)) {
        const char *s = de->d_name;
        bool ours = false;
        for (const Entry &e : ENTRIES) {
            size_t l = strlen(e.cache_stem);
            ours |= (!strncmp(s, e.cache_stem, l) && s[l] == '.') || (s[0] == '.' && !strncmp(s + 1, e.cache_stem, l) && s[l + 1] == '.');
        }
        if (!ours) continue;
        struct stat st;
        if (fstatat(dirfd(dp), s, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) continue;
        if (unlinkat(dirfd(dp), s, 0)) continue;
        bytes += (uint64_t)st.st_blocks * 512;
        if (strlen(s) > 4 && (!strcmp(s + strlen(s) - 4, ".exe") || !strcmp(s + strlen(s) - 4, ".msi"))) n++;
    }
    closedir(dp);
    bool gone = !rmdir(d.c_str());
    printf("removed %u cached redistributable installer%s (%.1f MiB) from %s%s\n", n, n == 1 ? "" : "s", bytes / 1048576.0, d.c_str(),
           gone ? "" : " (the directory holds other files and was kept)");
}

/* main(): --install-vcredist [PREFIX], --install-redist IDS [PREFIX], --list-redist [PREFIX] (foreground)
 * and --vcredist-job PREFIX [ID] (the background job) */
int tt_vcredist_main(int argc, char **argv, int ai)
{
    const char *arg = ai + 1 < argc ? argv[ai + 1] : nullptr, *arg2 = ai + 2 < argc ? argv[ai + 2] : nullptr;
    if (!strcmp(argv[ai], "--vcredist-job")) {
        if (!arg) return 2;
        const Entry *e = entry_by_id(arg2 ? arg2 : "vc2015");
        return e ? install_entry(*e, arg, false) : 2;
    }
    if (!strcmp(argv[ai], "--list-redist")) {
        std::string prefix = arg ? arg : default_prefix();
        for (const Entry &e : ENTRIES) {
            State s = load_state(e, prefix);
            printf("%-8s %s%s%s: %s%s%s\n", e.id, e.label, e.version ? " " : "", e.version ? e.version : "",
                   s.state.empty() ? "not installed" : s.state.c_str(), s.version.empty() ? "" : " ", s.version.c_str());
        }
        return 0;
    }
    if (!strcmp(argv[ai], "--install-redist")) {
        if (!arg) { fprintf(stderr, "usage: titania --install-redist ID[,ID...]|all|dotnet|aspnet [PREFIX] (titania --list-redist names the IDs)\n"); return 2; }
        std::vector<const Entry *> todo;
        std::string ids = arg;
        for (size_t s = 0; s <= ids.size();) {
            size_t c = ids.find(',', s);
            if (c == std::string::npos) c = ids.size();
            std::string id = ids.substr(s, c - s);
            s = c + 1;
            /* the .NET (Core) runtimes (review 135): not in "all" (a program's runtimeconfig.json installs the one it needs;
             * all of them would be about 530 MB of downloads), but as groups for a prefix prepared offline: "dotnet" (the
             * Desktop Runtimes) and "aspnet" (the ASP.NET Core Runtimes, with the Desktop Runtimes they need) */
            if (id == "dotnet" || id == "aspnet") {
                for (const Entry &e : ENTRIES) {
                    const char *g = netcore_group(e);
                    if (g && (!strcmp(g, id.c_str()) || (id == "aspnet" && !strcmp(g, "dotnet")))) todo.push_back(&e);
                }
                continue;
            }
            if (id == "all") {   /* everything this Titania can install but the .NET runtimes: an entry whose needs it does not have is left out, said once */
                for (const Entry &e : ENTRIES) {
                    if (netcore_group(e)) continue;
                    std::string miss;
                    each_need(e, [&](const std::string &n) { if (!entry_by_id(n.c_str()) && miss.empty()) miss = n; });
                    if (miss.empty()) todo.push_back(&e);
                    else fprintf(stderr, "titania: %s is left out: it needs \"%s\", which this Titania cannot install yet\n", e.label, miss.c_str());
                }
                continue;
            }
            const Entry *e = entry_by_id(id.c_str());
            if (!e) { fprintf(stderr, "titania: no redistributable is called \"%s\" (titania --list-redist names them)\n", id.c_str()); return 2; }
            todo.push_back(e);
        }
        /* duplicates once (bug: "dotnet,aspnet" or "all,vc2015" named an entry twice and the ordering below never ended,
         * review 135) */
        { std::vector<const Entry *> once; for (const Entry *e : todo) if (std::find(once.begin(), once.end(), e) == once.end()) once.push_back(e); todo.swap(once); }
        /* what an entry needs goes first, whatever the table's or the command line's order */
        std::vector<const Entry *> order;
        auto placed = [&](const Entry *x) { return std::find(order.begin(), order.end(), x) != order.end(); };
        while (order.size() < todo.size()) {
            size_t before = order.size();
            for (const Entry *e : todo) {
                if (placed(e)) continue;
                bool ready = true;
                each_need(*e, [&](const std::string &n) {
                    const Entry *d = entry_by_id(n.c_str());
                    if (d && std::find(todo.begin(), todo.end(), d) != todo.end() && !placed(d)) ready = false;
                });
                if (ready) order.push_back(e);
            }
            if (order.size() == before) { for (const Entry *e : todo) if (!placed(e)) order.push_back(e); }   /* a cycle: table order */
        }
        /* the install window's event pipe (see event()): validated, and kept from everything this runs */
        if (const char *f = getenv("TITANIA_REDIST_PROGRESS_FD")) {
            char *end; long fd = strtol(f, &end, 10);
            if (!*end && fd > 2 && fd < 1024 && fcntl((int)fd, F_GETFD) >= 0) {
                progress_fd = (int)fd;
                fcntl(progress_fd, F_SETFD, FD_CLOEXEC);
                /* the window may go away mid-install: its pipe's write fails (EPIPE: the events stop) and the install
                 * goes on, holding the prefix lock until it is done (review 120 H2: SIGPIPE killed it) */
                signal(SIGPIPE, SIG_IGN);
            }
            unsetenv("TITANIA_REDIST_PROGRESS_FD");
        }
        for (const Entry *e : order) {
            /* the installer runs: "x64,x86" (two), "x86", "x64+x86" (one installer for both) */
            std::string archs = e->all_archs ? "x64+x86" : e->src[0].url && e->src[1].url ? "x64,x86" : e->src[0].url ? "x64" : "x86";
            event({ "item", e->id, e->label, archs });
        }
        int rc = 0;
        for (const Entry *e : order) rc |= install_entry(*e, arg2 ? arg2 : default_prefix(), true);
        return rc;
    }
    return install_entry(ENTRIES[0], arg ? arg : default_prefix(), true);
}
