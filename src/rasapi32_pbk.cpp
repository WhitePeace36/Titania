/*
 * rasapi32's phonebook files and saved credentials (src/rasapi32.cpp has the API).
 *
 * A phonebook is Windows' rasphone.pbk: an INI-style text file, one "[entry name]" section per entry with its
 * "key=value" lines; blocks inside a section start at NETCOMPONENTS=, at each MEDIA= (a link: one per subentry) and,
 * in a link, at DEVICE= (the device type, then one group of keys per phone number, each starting at PhoneNumber=).
 * A section with Encoding=1 is UTF-8, any other one in the ANSI code page. The system's phonebooks are
 * %ProgramData%\Microsoft\Network\Connections\Pbk\rasphone.pbk (all users) and the same below %APPDATA% (the user's);
 * a program may name any other file.
 *
 * Reading takes no lock: every writer writes a temporary file in the same folder and renames it over the phonebook,
 * so a reader sees the old or the new file whole. Writers (also in other processes) serialise on an exclusive
 * flock of the phonebook itself and re-open it when it was replaced while they waited. A section nothing changed is
 * written back byte for byte; a changed one keeps the keys it had that rasapi32 does not know.
 * Malformed files are read as far as they parse; phonebooks are streamed dynamically in 64 KiB heap chunks.
 * Only regular files are opened (never a device, pipe or folder a program names).
 *
 * Credentials and dial parameters never go into the phonebook: they are a record per entry (its DialParamsUID),
 * protected with CryptProtectData (the prefix's DPAPI key, as credman's file store) and kept below
 * HKLM\SECURITY\Runtime\Ras, which the registry API does not open to programs (Windows keeps them as LSA secrets).
 */
#include "rasapi32_pbk.h"
#include "com.h"
#include "fingerprint.h"
#include "util/fd_sync.h"
#include "util/file_save.h"
#include "util/flock_ns.h"
#include "util/k32_alloc.h"
#include "util/try_alloc.h"
#include "util/xattr_copy.h"
#include <memory>
#include <new>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef ERROR_NOT_ENOUGH_MEMORY
#define ERROR_NOT_ENOUGH_MEMORY 8
#endif
#define ERROR_CANNOT_OPEN_PHONEBOOK 621
#define ERROR_CANNOT_LOAD_PHONEBOOK 622
#define ERROR_CANNOT_WRITE_PHONEBOOK 624

bool tt_reg_private_blob_get(const char16_t *sub, const char16_t *name, std::string *out);   /* registry.cpp */
bool tt_reg_private_blob_set(const char16_t *sub, const char16_t *name, const void *data, size_t n);
void tt_reg_private_blob_drop_suffix(const char16_t *sub, const char16_t *suffix);

namespace pbk {
namespace {
int open_eintr(const char *path, int flags, mode_t mode = 0)
{
    int fd;
    do { fd = open(path, flags | O_CLOEXEC, mode); } while (fd < 0 && errno == EINTR);
    return fd;
}

bool same_name(const char16_t *a, const WCHAR *b)
{
    typedef int (WINAPI *cso_t)(const WCHAR *, int, const WCHAR *, int, BOOL);
    static const cso_t cso = (cso_t)tt_builtin_lookup("kernel32", "CompareStringOrdinal");
    return cso((const WCHAR *)a, -1, b, -1, TRUE) == 2 /* CSTR_EQUAL */;
}
std::string trim(const char *s, size_t n)
{
    while (n && (*s == ' ' || *s == '\t')) { s++; n--; }
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r')) n--;
    return std::string(s, n);
}
std::string from_acp(const std::string &s)
{
    if (s.empty()) return s;
    char *u = tt_a2u(s.data(), (int)s.size(), tt_acp);
    std::string r = u ? u : "";
    free(u);
    return r;
}
std::u16string decode(const char *s, size_t n, bool utf8)
{
    if (!n) return {};
    WCHAR *w = utf8 ? tt_u2w(s, (int)n) : tt_a2w(s, (int)n, tt_acp);
    std::u16string r = w ? (const char16_t *)w : u"";
    free(w);
    return r;
}
std::string utf8_of(const WCHAR *w)
{
    tt::U8 u(w);
    return u.c_str() ? u.c_str() : "";
}
bool is_marker(const std::string &k) { return key_is(k, "NETCOMPONENTS") || key_is(k, "MEDIA") || key_is(k, "DEVICE"); }

/* the lines of a section's bytes (after its header line): "key=value", trimmed; blank, comment and other lines are
 * not kept (Windows does not keep them either when it rewrites an entry) */
std::vector<line> parse_lines(const std::string &bytes, const section &s, bool *cut = nullptr)
{
    std::vector<line> out;
    const char *p = bytes.data() + s.off, *end = p + s.len;
    const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
    p = nl ? nl + 1 : end;   /* the header */
    while (p < end) {
        nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        const char *le = nl ? nl : end;
        const char *eq = (const char *)memchr(p, '=', (size_t)(le - p));
        std::string first = trim(p, (size_t)((eq ? eq : le) - p));
        if (eq && !first.empty() && first[0] != ';') {
            line l{ first, trim(eq + 1, (size_t)(le - eq - 1)) };
            if (!s.utf8) { l.key = from_acp(l.key); l.value = from_acp(l.value); }
            out.push_back(std::move(l));
        }
        p = nl ? nl + 1 : end;
    }
    if (cut) *cut = false;
    return out;
}

std::string serialize(const file &f)
{
    std::string out(f.bytes, 0, f.head);
    auto newline = [&] { if (!out.empty() && out.back() != '\n') out += "\r\n"; };
    for (const section &s : f.secs) {
        if (s.gone) continue;
        newline();
        if (s.edit < 0) { out.append(f.bytes, s.off, s.len); continue; }
        const edited &e = f.edits[(size_t)s.edit];
        out += "[" + e.name + "]\r\n";
        for (const line &l : e.lines) {
            if (is_marker(l.key)) out += "\r\n";
            out += l.key + "=" + l.value + "\r\n";
        }
        out += "\r\n";
    }
    return out;
}

DWORD read_fd(int fd, file &f)
{
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) return ERROR_CANNOT_OPEN_PHONEBOOK;
    f.bytes.clear();
    if (st.st_size > 0 && (uint64_t)st.st_size <= (uint64_t)UINT32_MAX) {
        if (!tt::try_str_reserve(f.bytes, (size_t)st.st_size)) return ERROR_CANNOT_LOAD_PHONEBOOK;
    }
    constexpr size_t kChunk = 65536;
    std::unique_ptr<char[]> buf(new (std::nothrow) char[kChunk]);
    if (!buf) return ERROR_CANNOT_LOAD_PHONEBOOK;
    for (;;) {
        ssize_t n = read(fd, buf.get(), kChunk);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return ERROR_CANNOT_LOAD_PHONEBOOK;
        if (!n) break;
        size_t need = 0;
        if (!tt::checked_add(f.bytes.size(), (size_t)n, &need) || need > (size_t)UINT32_MAX)
            return ERROR_CANNOT_LOAD_PHONEBOOK;
        if (need > f.bytes.capacity()) {
            size_t cap = f.bytes.capacity();
            size_t grow = (cap <= (size_t)UINT32_MAX - cap / 2) ? (cap + cap / 2) : (size_t)UINT32_MAX;
            if (grow < need) grow = need;
            if (!tt::try_str_reserve(f.bytes, grow) && !tt::try_str_reserve(f.bytes, need))
                return ERROR_CANNOT_LOAD_PHONEBOOK;
        }
        f.bytes.append(buf.get(), (size_t)n);
    }
    f.exists = true;
    f.parse();
    return 0;
}
/* a path that exists and is not a regular file is never opened (a device open can have effects, a FIFO blocks) */
bool not_a_file(const char *path)
{
    struct stat st;
    return !stat(path, &st) && !S_ISREG(st.st_mode);
}
/* the system phonebooks' folder (Microsoft\Network\Connections\Pbk), made as Windows makes it on the first write */
void make_dirs(const file &f)
{
    typedef BOOL (WINAPI *cd_t)(const WCHAR *, void *);
    static const cd_t cd = (cd_t)tt_builtin_lookup("kernel32", "CreateDirectoryW");
    for (size_t i = 3; i < f.path.size(); i++)
        if (f.path[i] == u'\\') cd((const WCHAR *)f.path.substr(0, i).c_str(), nullptr);
}
bool folder(const GUID &rfid, std::u16string *out)
{
    typedef LONG (WINAPI *gkf_t)(const GUID *, DWORD, HANDLE, WCHAR **);
    typedef void (WINAPI *ctmf_t)(void *);
    static const gkf_t gkf = (gkf_t)tt_builtin_lookup("shell32", "SHGetKnownFolderPath");
    static const ctmf_t ctmf = (ctmf_t)tt_builtin_lookup("ole32", "CoTaskMemFree");
    WCHAR *p = nullptr;
    if (!gkf || !ctmf || gkf(&rfid, 0, nullptr, &p) != 0 || !p) return false;
    bool ok = p[0] != 0;
    if (ok) *out = (const char16_t *)p;
    ctmf(p);
    return ok;
}
bool set_unix(file &f)
{
    char *u = tt_win_to_unix(utf8_of((const WCHAR *)f.path.c_str()).c_str());
    if (!u) return false;
    f.unix_path = u;
    free(u);
    return true;
}
const char16_t pbk_sub[] = u"\\Microsoft\\Network\\Connections\\Pbk\\rasphone.pbk";
} // namespace

/* keys compare case-insensitively, except the upper-case block markers: "DEVICE=" starts a link's device block,
 * "Device=" names its device */
bool key_is(const std::string &k, const char *key)
{
    static const char *const markers[] = { "DEVICE", "MEDIA", "NETCOMPONENTS" };
    if (strcasecmp(k.c_str(), key)) return false;
    for (const char *m : markers)
        if (!strcmp(k.c_str(), m) != !strcmp(key, m)) return false;
    return true;
}

std::u16string file::name(int i) const
{
    const section &s = secs[(size_t)i];
    if (s.edit >= 0) return decode(edits[(size_t)s.edit].name.data(), edits[(size_t)s.edit].name.size(), true);
    return decode(bytes.data() + s.name_off, s.name_len, s.utf8);
}
int file::find(const WCHAR *n) const
{
    for (size_t i = 0; i < secs.size(); i++)
        if (!secs[i].gone && same_name(name((int)i).c_str(), n)) return (int)i;
    return -1;
}
std::vector<line> file::read_lines(int i, bool *cut) const
{
    const section &s = secs[(size_t)i];
    return s.edit >= 0 ? edits[(size_t)s.edit].lines : parse_lines(bytes, s, cut);
}
std::vector<line> &file::lines(int i)
{
    section &s = secs[(size_t)i];
    if (s.edit < 0) {
        std::u16string n = name(i);
        edited e{ utf8_of((const WCHAR *)n.c_str()), parse_lines(bytes, s, &too_long) };   /* cut: commit refuses */
        span b = entry_block(e.lines);
        if (!get(e.lines, b, "Encoding")) e.lines.insert(e.lines.begin(), line{ "Encoding", "1" });
        else set(e.lines, b, "Encoding", "1");   /* written in UTF-8 from now on */
        s.edit = (int32_t)edits.size();
        edits.push_back(std::move(e));
    }
    return edits[(size_t)s.edit].lines;
}
int file::add(const WCHAR *n)
{
    secs.push_back(section{ 0, 0, 0, 0, (int32_t)edits.size(), true, false });
    edits.push_back(edited{ utf8_of(n), { line{ "Encoding", "1" } } });
    return (int)secs.size() - 1;
}
void file::rename(int i, const WCHAR *n)
{
    lines(i);
    edits[(size_t)secs[(size_t)i].edit].name = utf8_of(n);
}
bool file::changed() const
{
    for (const section &s : secs)
        if (s.gone || s.edit >= 0) return true;
    return false;
}
/* the section index: headers are lines whose first non-blank character is '[' and that have a ']' */
void file::parse()
{
    secs.clear();
    edits.clear();
    too_long = false;
    head = (uint32_t)bytes.size();
    const char *base = bytes.data(), *p = base, *end = base + bytes.size();
    section *cur = nullptr;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        const char *le = nl ? nl : end, *q = p;
        while (q < le && (*q == ' ' || *q == '\t')) q++;
        const char *rb = nullptr;
        if (q < le && *q == '[')
            for (const char *r = le; r > q + 1; r--) if (r[-1] == ']') { rb = r - 1; break; }
        if (rb) {
            if (cur) cur->len = (uint32_t)(p - base) - cur->off;
            else head = (uint32_t)(p - base);
            secs.push_back(section{ (uint32_t)(p - base), 0, (uint32_t)(q + 1 - base), (uint32_t)(rb - q - 1), -1, false, false });
            cur = &secs.back();
        } else if (cur && !cur->utf8) {
            const char *eq = (const char *)memchr(q, '=', (size_t)(le - q));
            if (eq && key_is(trim(q, (size_t)(eq - q)), "Encoding") && trim(eq + 1, (size_t)(le - eq - 1)) == "1") cur->utf8 = true;
        }
        p = nl ? nl + 1 : end;
    }
    if (cur) cur->len = (uint32_t)bytes.size() - cur->off;
}

DWORD books(const WCHAR *path, std::vector<file> *out)
{
    out->clear();
    std::u16string common, user;
    static const GUID kProgramData = { 0x62AB5D82, 0xFDC1, 0x4DC3, { 0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97 } };
    static const GUID kRoamingAppData = { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } };
    bool have = folder(kProgramData, &common) && folder(kRoamingAppData, &user);
    common += pbk_sub;
    user += pbk_sub;
    size_t len = 0;
    if (path && !tt_safe_cwcsnlen(path, 32768, &len)) return ERROR_INVALID_PARAMETER;
    if (!path || !len) {
        if (!have) return ERROR_CANNOT_OPEN_PHONEBOOK;
        for (int i = 0; i < 2; i++) {
            file f;
            f.path = i ? user : common;
            f.all_users = !i;
            f.is_default = true;
            if (!set_unix(f)) return ERROR_CANNOT_OPEN_PHONEBOOK;
            out->push_back(std::move(f));
        }
        return 0;
    }
    typedef DWORD (WINAPI *gfpn_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    static const gfpn_t gfpn = (gfpn_t)tt_builtin_lookup("kernel32", "GetFullPathNameW");
    std::vector<WCHAR> full(32768);
    DWORD n = gfpn(path, (DWORD)full.size(), full.data(), nullptr);
    if (!n || n >= full.size()) return ERROR_CANNOT_OPEN_PHONEBOOK;
    file f;
    f.path.assign((const char16_t *)full.data(), n);
    f.all_users = have && same_name(common.c_str(), (const WCHAR *)f.path.c_str());
    f.is_default = f.all_users || (have && same_name(user.c_str(), (const WCHAR *)f.path.c_str()));   /* missing: empty */
    if (!set_unix(f)) return ERROR_CANNOT_OPEN_PHONEBOOK;
    out->push_back(std::move(f));
    return 0;
}

DWORD load(file &f)
{
    f.exists = false;
    f.bytes.clear();
    f.parse();
    if (not_a_file(f.unix_path.c_str())) return ERROR_CANNOT_OPEN_PHONEBOOK;
    int fd = open_eintr(f.unix_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT || errno == ENOTDIR ? 0 : ERROR_CANNOT_OPEN_PHONEBOOK;
    DWORD r = read_fd(fd, f);
    close(fd);
    return r;
}

/* create: a missing phonebook is made (empty; the system ones with their folder). Opened for writing so that
 * the file's own protection counts (its mode; READONLY in user.DOSATTRIB, where Wine and Samba keep it); a file
 * that cannot be written is locked read only */
DWORD lock_load(file &f, bool create, int *out)
{
    const char *path = f.unix_path.c_str();
    for (int tries = 0; tries < 64; tries++) {
        if (not_a_file(path)) return ERROR_CANNOT_OPEN_PHONEBOOK;
        int fd = open_eintr(path, O_RDWR | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
        f.read_only = fd < 0 && (errno == EACCES || errno == EROFS || errno == EPERM);
        if (f.read_only) fd = open_eintr(path, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
        char attr[32];
        ssize_t an = fd < 0 ? -1 : fgetxattr(fd, "user.DOSATTRIB", attr, sizeof attr - 1);
        if (an > 0) { attr[an] = 0; f.read_only |= (strtoul(attr, nullptr, 0) & 1 /* FILE_ATTRIBUTE_READONLY */) != 0; }
        if (fd < 0 && errno == ENOENT && create) {
            if (f.is_default) make_dirs(f);
            fd = open_eintr(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOCTTY | O_NONBLOCK, 0666);
            if (fd < 0 && errno == EEXIST) continue;
        }
        if (fd < 0) return ERROR_CANNOT_OPEN_PHONEBOOK;
        int r = tt_flock_lock_ns_for(fd, LOCK_EX, 1000);
        if (r) { close(fd); return ERROR_CANNOT_OPEN_PHONEBOOK; }
        struct stat a, b;
        if (fstat(fd, &a)) { tt_flock_close_ns(fd); return ERROR_CANNOT_OPEN_PHONEBOOK; }
        /* replaced (or removed) by another writer while this one waited: lock the file the path names now */
        if (stat(path, &b) || a.st_dev != b.st_dev || a.st_ino != b.st_ino) { tt_flock_close_ns(fd); continue; }
        if (DWORD e = read_fd(fd, f)) { tt_flock_close_ns(fd); return e; }
        *out = fd;
        return 0;
    }
    return ERROR_CANNOT_OPEN_PHONEBOOK;
}

DWORD commit(file &f)
{
    if (f.read_only || f.too_long) return ERROR_CANNOT_WRITE_PHONEBOOK;
    std::string data = serialize(f);
    if (data.size() > (size_t)UINT32_MAX) return ERROR_CANNOT_WRITE_PHONEBOOK;
    if (tt_save_share_check(f.unix_path.c_str())) return ERROR_CANNOT_WRITE_PHONEBOOK;   /* another program keeps it to itself */
    char *real = realpath(f.unix_path.c_str(), nullptr);   /* a link is followed: the file it names is replaced */
    std::string target = real ? real : f.unix_path;
    free(real);
    size_t slash = target.rfind('/');
    if (slash == std::string::npos) return ERROR_CANNOT_WRITE_PHONEBOOK;
    std::string tmp = target.substr(0, slash + 1) + "." + target.substr(slash + 1) + ".XXXXXX";
    struct stat st;
    mode_t mode = !stat(target.c_str(), &st) ? (st.st_mode & 07777) : 0644;
    int fd = mkostemp(&tmp[0], O_CLOEXEC);
    if (fd < 0) return ERROR_CANNOT_WRITE_PHONEBOOK;
    int from = open_eintr(target.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
    bool ok = (from < 0 ? errno == ENOENT : tt_copy_xattrs(from, fd)) && !fchmod(fd, mode);   /* DOS attributes, security descriptor */
    if (from >= 0) close(from);
    for (size_t off = 0; ok && off < data.size();) {
        size_t chunk = data.size() - off;
        if (chunk > 65536u) chunk = 65536u;
        ssize_t n = write(fd, data.data() + off, chunk);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) ok = false;
        else off += (size_t)n;
    }
    ok = ok && !tt_fd_sync(fd, false);
    ok = !close(fd) && ok;
    if (!ok || rename(tmp.c_str(), target.c_str())) {
        unlink(tmp.c_str());
        return ERROR_CANNOT_WRITE_PHONEBOOK;
    }
    f.bytes.swap(data);
    f.parse();
    return 0;
}

void unlock(int fd)
{
    if (fd >= 0) tt_flock_close_ns(fd);   /* drops the flock and leaves tt_nosuspend */
}

/* ---- blocks of an entry's lines ---- */
span entry_block(const std::vector<line> &l)
{
    size_t i = 0;
    while (i < l.size() && !key_is(l[i].key, "MEDIA") && !key_is(l[i].key, "NETCOMPONENTS")) i++;
    return { 0, i };
}
int link_count(const std::vector<line> &l)
{
    int n = 0;
    for (const line &x : l) n += key_is(x.key, "MEDIA");
    return n;
}
span link_block(const std::vector<line> &l, int want)
{
    int n = -1;
    for (size_t i = 0; i < l.size(); i++) {
        if (!key_is(l[i].key, "MEDIA") || ++n != want) continue;
        size_t e = i + 1;
        while (e < l.size() && !key_is(l[e].key, "MEDIA") && !key_is(l[e].key, "NETCOMPONENTS")) e++;
        return { i, e };
    }
    return { l.size(), l.size() };
}
span device_block(const std::vector<line> &l, span link)
{
    for (size_t i = link.b; i < link.e; i++)
        if (key_is(l[i].key, "DEVICE")) return { i, link.e };
    return { link.e, link.e };
}
std::vector<span> phone_groups(const std::vector<line> &l, span dev)
{
    static const char *const keys[] = { "AreaCode", "CountryCode", "CountryID", "UseDialingRules", "Comment", "FriendlyName" };
    std::vector<span> out;
    for (size_t i = dev.b; i < dev.e; i++) {
        if (!key_is(l[i].key, "PhoneNumber")) continue;
        size_t e = i + 1;
        for (; e < dev.e; e++) {
            bool in = false;
            for (const char *k : keys) in = in || key_is(l[e].key, k);
            if (!in) break;
        }
        out.push_back({ i, e });
        i = e - 1;
    }
    return out;
}
const std::string *get(const std::vector<line> &l, span s, const char *key)
{
    for (size_t i = s.b; i < s.e && i < l.size(); i++)
        if (key_is(l[i].key, key)) return &l[i].value;
    return nullptr;
}
void set(std::vector<line> &l, span s, const char *key, const std::string &value)
{
    for (size_t i = s.b; i < s.e && i < l.size(); i++)
        if (key_is(l[i].key, key)) { l[i].value = value; return; }
    l.insert(l.begin() + (ptrdiff_t)(s.e < l.size() ? s.e : l.size()), line{ key, value });
}

/* ---- saved credentials ---- */
namespace {
struct blob { DWORD cb; BYTE *pb; };
const char16_t *scope(bool all_users) { return all_users ? u"Ras\\AllUsers" : u"Ras\\User"; }
/* the record's value name: "<uid>" for all users, "<user SID>_<uid>" for the user's */
std::u16string record_name(bool all_users, DWORD uid)
{
    char b[16];
    snprintf(b, sizeof b, "%u", (unsigned)uid);
    std::string n = b;
    if (!all_users) {
        static const std::string sid = tt_fp::user_sid_string();
        n = sid + "_" + n;
    }
    return std::u16string(n.begin(), n.end());
}
BYTE entropy_bytes[] = "Titania RAS credentials";
constexpr DWORD PROTECT_FLAGS = 1 /* CRYPTPROTECT_UI_FORBIDDEN */, LOCAL_MACHINE = 4 /* CRYPTPROTECT_LOCAL_MACHINE */;
void put_u32(std::string &o, uint32_t v) { o.append((const char *)&v, 4); }
} // namespace

void wipe(std::string &s) { if (!s.empty()) explicit_bzero(&s[0], s.size()); }
void wipe(std::u16string &s) { if (!s.empty()) explicit_bzero(&s[0], s.size() * 2); }
secret::~secret() { wipe(user); wipe(password); wipe(domain); wipe(psk); wipe(callback); wipe(eap); }

bool secret_get(bool all_users, DWORD uid, secret *s)
{
    typedef BOOL (WINAPI *unprot_t)(blob *, WCHAR **, blob *, void *, void *, DWORD, blob *);
    static const unprot_t unprot = (unprot_t)tt_builtin_lookup("crypt32", "CryptUnprotectData");
    std::string stored;
    if (!tt_reg_private_blob_get(scope(all_users), record_name(all_users, uid).c_str(), &stored) ||
        stored.size() > UINT32_MAX)
        return false;
    blob in{ (DWORD)stored.size(), (BYTE *)stored.data() }, ent{ sizeof entropy_bytes, entropy_bytes }, out{ 0, nullptr };
    if (!unprot || !unprot(&in, nullptr, &ent, nullptr, nullptr, PROTECT_FLAGS, &out)) return false;
    /* "RAS1", have, then user, password, domain, psk, callback (UTF-16) and eap (bytes), each with a u32 length */
    const char *raw = (const char *)out.pb;
    size_t raw_len = out.cb;
    bool ok = raw && raw_len >= 8 && !memcmp(raw, "RAS1", 4);
    size_t off[6] = {}, len[6] = {}, at = 8;
    for (int i = 0; i < 6 && ok; i++) {
        uint32_t n = 0;
        if (raw_len - at < 4) { ok = false; break; }
        memcpy(&n, raw + at, 4);
        at += 4;
        if (raw_len - at < n) { ok = false; break; }
        off[i] = at;
        len[i] = n;
        at += n;
    }
    secret tmp;
    if (ok) {
        memcpy(&tmp.have, raw + 4, 4);
        std::u16string *w[5] = { &tmp.user, &tmp.password, &tmp.domain, &tmp.psk, &tmp.callback };
        for (int i = 0; i < 5 && ok; i++) {
            size_t chars = len[i] / 2;
            if (!tt::try_str_reset_resize(*w[i], chars)) { ok = false; break; }
            if (chars) memcpy(w[i]->data(), raw + off[i], chars * 2);
        }
        if (ok) {
            if (!tt::try_str_reset_resize(tmp.eap, len[5])) ok = false;
            else if (len[5]) memcpy(tmp.eap.data(), raw + off[5], len[5]);
        }
    }
    if (out.pb) {
        explicit_bzero(out.pb, out.cb);
        tt_LocalFree(out.pb);
    }
    if (ok) {
        s->have = tmp.have;
        s->user.swap(tmp.user);
        s->password.swap(tmp.password);
        s->domain.swap(tmp.domain);
        s->psk.swap(tmp.psk);
        s->callback.swap(tmp.callback);
        s->eap.swap(tmp.eap);
    }
    return ok;
}

DWORD secret_put(bool all_users, DWORD uid, const secret &s)
{
    typedef BOOL (WINAPI *prot_t)(blob *, const WCHAR *, blob *, void *, void *, DWORD, blob *);
    static const prot_t prot = (prot_t)tt_builtin_lookup("crypt32", "CryptProtectData");
    std::u16string name = record_name(all_users, uid);
    if (!s.have) return tt_reg_private_blob_set(scope(all_users), name.c_str(), nullptr, 0) ? 0 : ERROR_CANNOT_WRITE_PHONEBOOK;
    const std::u16string *w[5] = { &s.user, &s.password, &s.domain, &s.psk, &s.callback };
    size_t total = 8 + 4;
    if (s.eap.size() > UINT32_MAX || !tt::checked_add(total, s.eap.size(), &total))
        return ERROR_NOT_ENOUGH_MEMORY;
    for (const std::u16string *x : w) {
        size_t wb = 0;
        if (!tt::checked_mul(x->size(), (size_t)2, &wb) || wb > UINT32_MAX ||
            !tt::checked_add(total, (size_t)4, &total) ||
            !tt::checked_add(total, wb, &total))
            return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (total > UINT32_MAX) return ERROR_NOT_ENOUGH_MEMORY;
    std::string plain;
    if (!tt::try_str_reserve(plain, total)) return ERROR_NOT_ENOUGH_MEMORY;   /* one buffer: no copy of the secrets is freed unwiped */
    plain += "RAS1";
    put_u32(plain, s.have);
    for (const std::u16string *x : w) { put_u32(plain, (uint32_t)(x->size() * 2)); plain.append((const char *)x->data(), x->size() * 2); }
    put_u32(plain, (uint32_t)s.eap.size());
    plain += s.eap;
    blob in{ (DWORD)plain.size(), (BYTE *)plain.data() }, ent{ sizeof entropy_bytes, entropy_bytes }, out{ 0, nullptr };
    BOOL ok = prot && prot(&in, (const WCHAR *)u"RAS credentials", &ent, nullptr, nullptr,
                           PROTECT_FLAGS | (all_users ? LOCAL_MACHINE : 0), &out);
    wipe(plain);
    if (!ok) return ERROR_ACCESS_DENIED;
    bool stored = tt_reg_private_blob_set(scope(all_users), name.c_str(), out.pb, out.cb);
    tt_LocalFree(out.pb);
    return stored ? 0 : ERROR_CANNOT_WRITE_PHONEBOOK;
}

void secret_drop(DWORD uid)
{
    std::u16string any = u"_" + record_name(true, uid);   /* every user's "<SID>_<uid>" */
    tt_reg_private_blob_drop_suffix(scope(false), any.c_str());
    tt_reg_private_blob_set(scope(true), record_name(true, uid).c_str(), nullptr, 0);
}

} // namespace pbk
