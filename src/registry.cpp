/*
 * Registry (advapi32 Reg* / kernelbase).
 *
 * - One in-memory tree per hive, case-insensitive names that keep their original case.
 * - HKLM is stored in $PREFIX/system.reg and HKCU in $PREFIX/user.reg (snapshots, a line-based text
 *   format) plus a change log next to each (<hive>.log). All processes of a prefix share them like
 *   Windows' one registry: every change is appended to the log at once under flock("<hive>.lock"),
 *   and other processes apply the log's new records on their next registry call (a counter in the
 *   mmapped registry.gen tells them; nothing to check costs no system call). Large logs are folded
 *   into a new snapshot (tmp + rename). See "the change log" below.
 * - Volatile keys (REG_OPTION_VOLATILE, HKLM\HARDWARE) are shared but never written to a snapshot;
 *   the log they are in belongs to one boot.
 * - HKCR is HKLM\Software\Classes (the per-user merge is not modelled), and HKCU maps
 *   to HKEY_USERS\.Default.
 * - Open keys are real kernel-object handles (TT_OBJ_KEY), so CloseHandle works too.
 * - A versions convert REG_SZ/REG_EXPAND_SZ/REG_MULTI_SZ data between UTF-16 and the ANSI
 *   code page (UTF-8), as Windows does.
 * - System keys games query (Windows version, CPU, DirectX) are seeded and refreshed from the
 *   host at startup.
 * - RegNotifyChangeKeyValue watches keys (and subtrees) for name, value and security changes made
 *   by any process of the prefix; notifications are one-shot, as on Windows.
 */
#include "titania.h"
#include <map>
#include <string>
#include <vector>
#include <wctype.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <errno.h>
#include <time.h>
#include <sys/syscall.h>
#include <linux/futex.h>

using u16 = std::u16string;

#define REG_NONE 0
#define REG_SZ 1
#define REG_EXPAND_SZ 2
#define REG_BINARY 3
#define REG_DWORD 4
#define REG_DWORD_BIG_ENDIAN 5
#define REG_LINK 6
#define REG_MULTI_SZ 7
#define REG_QWORD 11
#define ERROR_UNSUPPORTED_TYPE 1630
#define ERROR_KEY_DELETED 1018
#define ERROR_CHILD_MUST_BE_VOLATILE 1021
#define ERROR_BAD_PATHNAME 161
#define REG_OPTION_VOLATILE 1

#define HKEY_CLASSES_ROOT ((HANDLE)(ULONG_PTR)0x80000000)
#define HKEY_CURRENT_USER ((HANDLE)(ULONG_PTR)0x80000001)
#define HKEY_LOCAL_MACHINE ((HANDLE)(ULONG_PTR)0x80000002)
#define HKEY_USERS ((HANDLE)(ULONG_PTR)0x80000003)
#define HKEY_PERFORMANCE_DATA ((HANDLE)(ULONG_PTR)0x80000004)
#define HKEY_CURRENT_CONFIG ((HANDLE)(ULONG_PTR)0x80000005)

namespace {

u16 lower(const u16 &s)
{
    u16 r(s);
    for (auto &c : r) c = (char16_t)towlower(c);
    return r;
}

struct Value {
    u16 name;
    DWORD type = REG_NONE;
    std::vector<uint8_t> data;
};

struct Key {
    u16 name;
    Key *parent = nullptr;
    std::map<u16, Key *> children;      /* by lowercase name */
    std::map<u16, Value> values;        /* by lowercase name ("" = default value) */
    uint64_t write_time = 0;
    bool deleted = false;
    bool vol = false;                    /* REG_OPTION_VOLATILE: never written to the hive file */
    int hive = 0;                        /* 0 = HKLM, 1 = HKU (contains HKCU) */
};

struct Registry {
    pthread_mutex_t lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    Key machine, users;
    Key *current_user = nullptr;
    bool loaded = false;
    bool loading = false;                /* building a tree from files, applying other processes' changes, seeding volatile keys: nothing logged */
    /* "<prefix>/registry.gen", shared by the prefix's processes: a change counter per hive that
     * every write bumps (checking for other processes' changes costs no system call), and at [2]
     * a futex word bumped with them (RegNotifyChangeKeyValue across processes) */
    uint64_t *gen = nullptr;
    struct Hive {
        uint64_t seen_gen = 0;           /* gen[] when this process last caught up */
        int lock_fd = -1, ex_depth = 0, sh_depth = 0;
        int log_fd = -1;                 /* the change log this process follows */
        dev_t log_dev = 0; ino_t log_ino = 0;
        off_t log_off = 0;               /* how much of it is in the live tree */
        ino_t checked_ino = 0;           /* the log ensure_log found fit for appending */
        std::string pending;             /* records of the current write, appended when it ends */
    } hv[2];
    char boot_id[40] = "";
} reg;

uint64_t now_ft() { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); return (uint64_t)ts.tv_sec * 10000000ull + ts.tv_nsec / 100 + 116444736000000000ull; }

void touch(Key *k) { k->write_time = now_ft(); }

/* ---- the change log --------------------------------------------------------------------------
 * A hive is its file ("<prefix>/system.reg", "user.reg": a snapshot) plus a change log
 * ("<hive>.log") that every process appends each change to at once, under an exclusive
 * flock("<hive>.lock"). Other processes see a change on their next registry call: a counter in
 * registry.gen tells them the log grew, and they apply its new records to their tree. A writer
 * first applies what the others appended, so all processes end up with the log's order (no lost
 * updates; the last writer wins). When the log has grown (and at exit) a process compacts it: a new
 * snapshot (tmp + rename) and a new, empty log, both carrying the next epoch, so a log that a crash
 * left behind next to a newer snapshot is ignored. Volatile keys live only in the log, which records
 * the boot it belongs to: after a reboot they are gone. ---- */
enum OpKind { OP_CREATE, OP_SET, OP_DELVAL, OP_DELKEY, OP_CLEAR, OP_RENAME };
struct Op { OpKind kind; bool vol = false; u16 path; Value val; uint64_t time = 0; };   /* OP_RENAME: val.name is the new name */
const off_t COMPACT_AT = 1 << 20;   /* a log this large is folded into the snapshot */

/* the path of k below its hive's root (HKLM, or HKCU = HKU\.Default); false: not in a stored hive */
bool key_path(Key *k, int *hive, u16 *path)
{
    std::vector<const u16 *> parts;
    for (Key *a = k; a; a = a->parent) {
        if (a == &reg.machine || a == reg.current_user) {
            *hive = a == &reg.machine ? 0 : 1;
            path->clear();
            for (size_t i = parts.size(); i-- > 0; ) { if (!path->empty()) *path += u'\\'; *path += *parts[i]; }
            return true;
        }
        parts.push_back(&a->name);
    }
    return false;
}
std::string op_text(const Op &op);
void append_now(int hive, const std::string &rec);
void record(OpKind kind, Key *k, const Value *v = nullptr)
{
    if (reg.loading) return;
    Op op; op.kind = kind; op.time = now_ft(); op.vol = k->vol;
    int hive;
    if (!key_path(k, &hive, &op.path)) return;
    if (v) op.val = *v;
    if (reg.hv[hive].ex_depth) reg.hv[hive].pending += op_text(op);
    else append_now(hive, op_text(op));   /* a write outside a Txn: locks and appends by itself */
}

/* ---- change notifications (RegNotifyChangeKeyValue); reg.lock held ---- */
enum : DWORD { NOTIFY_NAME = 1, NOTIFY_ATTRIBUTES = 2, NOTIFY_LAST_SET = 4, NOTIFY_SECURITY = 8 };
struct Watch { Key *key; bool subtree; DWORD filter; tt_object *event; };
std::vector<Watch> watches;
void fire(size_t i)
{
    tt_object *ev = watches[i].event;
    watches.erase(watches.begin() + (long)i);
    tt_event_set(ev);
    tt_object_release(ev);
}
void notify(Key *k, DWORD what)
{
    for (size_t i = 0; i < watches.size();) {
        const Watch &w = watches[i];
        bool hit = false;
        if (w.filter & what) {
            if (w.key == k) hit = true;
            else if (w.subtree) for (Key *a = k->parent; a && !hit; a = a->parent) hit = a == w.key;
        }
        if (hit) fire(i); else i++;
    }
}
/* a deleted key completes every notification pending on it */
void notify_deleted(Key *k) { for (size_t i = 0; i < watches.size();) if (watches[i].key == k) fire(i); else i++; }

Key *child(Key *k, const u16 &name, bool create, bool *created = nullptr, bool vol = false)
{
    u16 l = lower(name);
    auto it = k->children.find(l);
    if (it != k->children.end()) return it->second;
    if (!create) return nullptr;
    Key *c = new Key;
    c->name = name; c->parent = k; c->hive = k->hive; c->write_time = now_ft(); c->vol = vol || k->vol;
    k->children[l] = c;
    record(OP_CREATE, c);
    notify(k, NOTIFY_NAME);
    if (created) *created = true;
    return c;
}

/* walk "a\b\c" below k; keys it creates are volatile if vol is set (or their parent is) */
Key *walk(Key *k, const char16_t *path, bool create, bool *created = nullptr, bool vol = false)
{
    if (created) *created = false;
    if (!path) return k;
    const char16_t *p = path;
    while (*p && k) {
        while (*p == u'\\') p++;
        if (!*p) break;
        const char16_t *e = p;
        while (*e && *e != u'\\') e++;
        bool c = false;
        k = child(k, u16(p, e - p), create, &c, vol);
        if (created && c) *created = true;
        p = e;
    }
    return k;
}

void free_tree(Key *k)
{
    notify_deleted(k);
    for (auto &c : k->children) free_tree(c.second);
    k->children.clear();
    k->values.clear();
    k->deleted = true;
    /* the Key itself may still be referenced by open handles; it is leaked intentionally */
}
/* a private tree (a hive file being compacted): nothing refers to it, so its nodes are freed */
void destroy_children(Key *k)
{
    for (auto &c : k->children) { destroy_children(c.second); delete c.second; }
    k->children.clear();
}

/* ------------------------------------------------------------------ text format */

/* conversions keep embedded NULs (REG_SZ data may hold them) */
std::string utf8(const u16 &s)
{
    std::string r;
    if (s.empty()) return r;
    int n = tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), nullptr, 0);
    r.resize(n > 0 ? n : 0);
    if (n > 0) tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), &r[0], n);
    return r;
}
u16 utf16(const std::string &s)
{
    u16 r;
    if (s.empty()) return r;
    int n = tt_utf8_to_utf16(s.data(), (int)s.size(), nullptr, 0);
    r.resize(n > 0 ? n : 0);
    if (n > 0) tt_utf8_to_utf16(s.data(), (int)s.size(), (WCHAR *)&r[0], n);
    return r;
}

std::string escape(const u16 &s)
{
    std::string in = utf8(s), out;
    for (unsigned char c : in) {
        if (c == '\\' || c == '"') { out += '\\'; out += (char)c; }
        else if (c == '\n') out += "\\n";
        else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\x%02x", c); out += b; }
        else out += (char)c;
    }
    return out;
}

/* parse an escaped string starting after the opening quote; advances *p past the closing quote */
u16 unescape(const char **p)
{
    std::string out;
    const char *s = *p;
    while (*s && *s != '"') {
        if (*s == '\\' && s[1]) {
            s++;
            if (*s == 'n') out += '\n';
            else if (*s == 'x' && s[1] && s[2]) { char h[3] = { s[1], s[2], 0 }; out += (char)strtol(h, nullptr, 16); s += 2; }
            else out += *s;
            s++;
        } else out += *s++;
    }
    if (*s == '"') s++;
    *p = s;
    return utf16(out);
}

/* a value's data as in the hive file: sz:"...", expand:"...", dword:xxxxxxxx or hex(type):... */
std::string value_text(const Value &val)
{
    char b[16];
    if ((val.type == REG_SZ || val.type == REG_EXPAND_SZ) && val.data.size() % 2 == 0 && !val.data.empty() &&
        val.data[val.data.size() - 1] == 0 && val.data[val.data.size() - 2] == 0) {
        u16 str((const char16_t *)val.data.data(), val.data.size() / 2 - 1);
        return std::string(val.type == REG_SZ ? "sz:\"" : "expand:\"") + escape(str) + "\"";
    }
    if (val.type == REG_DWORD && val.data.size() == 4) { snprintf(b, sizeof b, "dword:%08x", *(const uint32_t *)val.data.data()); return b; }
    snprintf(b, sizeof b, "hex(%x):", val.type);
    std::string s = b;
    for (uint8_t c : val.data) { snprintf(b, sizeof b, "%02x", c); s += b; }
    return s;
}
bool parse_value(const char *p, Value &v)
{
    if (!strncmp(p, "sz:\"", 4) || !strncmp(p, "expand:\"", 8)) {
        v.type = p[0] == 's' ? REG_SZ : REG_EXPAND_SZ;
        p = strchr(p, '"') + 1;
        u16 str = unescape(&p);
        v.data.assign((const uint8_t *)str.c_str(), (const uint8_t *)(str.c_str() + str.size() + 1));
        return true;
    }
    if (!strncmp(p, "dword:", 6)) {
        v.type = REG_DWORD;
        uint32_t d = (uint32_t)strtoul(p + 6, nullptr, 16);
        v.data.assign((uint8_t *)&d, (uint8_t *)&d + 4);
        return true;
    }
    if (!strncmp(p, "hex(", 4)) {
        v.type = (DWORD)strtoul(p + 4, nullptr, 16);
        const char *h = strchr(p, ':');
        if (!h) return false;
        v.data.clear();
        for (h++; h[0] && h[1]; h += 2) { char b[3] = { h[0], h[1], 0 }; v.data.push_back((uint8_t)strtoul(b, nullptr, 16)); }
        return true;
    }
    return false;
}

void write_key(FILE *f, Key *k, const u16 &path)
{
    if (k->vol) return;   /* volatile keys (and their subkeys, which must be volatile too) */
    if (!k->values.empty() || k->children.empty()) {
        fprintf(f, "\n[%s] %llu\n", escape(path).c_str(), (unsigned long long)k->write_time);
        for (auto &v : k->values) fprintf(f, "\"%s\"=%s\n", escape(v.second.name).c_str(), value_text(v.second).c_str());
    }
    for (auto &c : k->children) write_key(f, c.second, path.empty() ? c.second->name : path + u"\\" + c.second->name);
}

/* one log record per line: C vol time "path" | S time "path" "name"=value | V time "path" "name" |
 * D time "path" | X time "path" | R time "path" "new name" */
std::string op_text(const Op &op)
{
    static const char kinds[] = "CSVDXR";
    char head[48];
    if (op.kind == OP_CREATE) snprintf(head, sizeof head, "C %d %llu \"", op.vol ? 1 : 0, (unsigned long long)op.time);
    else snprintf(head, sizeof head, "%c %llu \"", kinds[op.kind], (unsigned long long)op.time);
    std::string s = head + escape(op.path) + "\"";
    if (op.kind == OP_SET || op.kind == OP_DELVAL || op.kind == OP_RENAME) s += " \"" + escape(op.val.name) + "\"";
    if (op.kind == OP_SET) s += "=" + value_text(op.val);
    return s + "\n";
}
bool parse_op(const char *p, Op &op)
{
    const char *kinds = "CSVDXR", *k = strchr(kinds, p[0]);
    if (!p[0] || !k || p[1] != ' ') return false;
    op.kind = (OpKind)(k - kinds);
    char *e;
    p += 2;
    if (op.kind == OP_CREATE) { op.vol = *p == '1'; p += 2; }
    op.time = strtoull(p, &e, 10);
    p = e;
    if (strncmp(p, " \"", 2)) return false;
    p += 2;
    op.path = unescape(&p);
    if (op.kind == OP_SET || op.kind == OP_DELVAL || op.kind == OP_RENAME) {
        if (strncmp(p, " \"", 2)) return false;
        p += 2;
        op.val.name = unescape(&p);
    }
    if (op.kind == OP_SET) return *p == '=' && parse_value(p + 1, op.val);
    return true;
}

/* replay one record onto a tree: the live one (handles keep their nodes, watchers are told) or a
 * private one (a snapshot being built); reg.loading is set */
void apply(Key *root, const Op &op, bool live)
{
    Key *k = walk(root, op.path.c_str(), op.kind == OP_CREATE || op.kind == OP_SET, nullptr, op.vol);
    if (!k) return;
    switch (op.kind) {
    case OP_CREATE: break;
    case OP_SET: {
        u16 l = lower(op.val.name);
        auto it = k->values.find(l);
        bool same = it != k->values.end() && it->second.name == op.val.name && it->second.type == op.val.type && it->second.data == op.val.data;
        k->values[l] = op.val; k->write_time = op.time;
        if (live && !same) notify(k, NOTIFY_LAST_SET);
        break;
    }
    case OP_DELVAL:
        if (k->values.erase(lower(op.val.name)) && live) notify(k, NOTIFY_LAST_SET);
        k->write_time = op.time;
        break;
    case OP_CLEAR:
        if (live) for (auto &c : k->children) free_tree(c.second);
        else destroy_children(k);
        k->children.clear(); k->values.clear(); k->write_time = op.time;
        if (live) notify(k, NOTIFY_NAME | NOTIFY_LAST_SET);
        break;
    case OP_DELKEY: {
        if (k == root || !k->parent) break;
        Key *p = k->parent;
        p->children.erase(lower(k->name));
        p->write_time = op.time;
        if (live) { free_tree(k); notify(p, NOTIFY_NAME); }
        else { destroy_children(k); delete k; }
        break;
    }
    case OP_RENAME: {
        if (k == root || !k->parent || op.val.name.empty()) break;
        Key *p = k->parent;
        u16 to = lower(op.val.name);
        if (p->children.count(to) && p->children[to] != k) break;
        p->children.erase(lower(k->name));
        k->name = op.val.name;
        p->children[to] = k;
        k->write_time = op.time;
        if (live) notify(p, NOTIFY_NAME);
        break;
    }
    }
}

/* ------------------------------------------------------------------ hive files */

std::string hive_path(int hive) { return std::string(tt_prefix) + (hive == 0 ? "/system.reg" : "/user.reg"); }
std::string log_path(int hive) { return hive_path(hive) + ".log"; }

/* read a hive snapshot into root (reg.loading set by the caller); its epoch */
uint64_t load_file(Key *root, int hive)
{
    FILE *f = fopen(hive_path(hive).c_str(), "r");
    if (!f) return 0;
    uint64_t epoch = 0;
    Key *cur = nullptr;
    char *line = nullptr; size_t cap = 0; ssize_t n;
    while ((n = getline(&line, &cap, f)) > 0) {
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
        if (line[0] == '[') {
            const char *p = line + 1;
            /* key path is escaped but brackets are not special inside it: find "] " from the end */
            char *end = strrchr(line, ']');
            if (!end) continue;
            std::string raw(p, end - p);
            const char *q = raw.c_str();
            std::string unesc;
            while (*q) { if (*q == '\\' && q[1]) { q++; unesc += *q++; } else unesc += *q++; }
            u16 kpath = utf16(unesc);
            cur = walk(root, kpath.c_str(), true);
            cur->write_time = strtoull(end + 1, nullptr, 10);
        } else if (line[0] == '"' && cur) {
            const char *p = line + 1;
            Value v; v.name = unescape(&p);
            if (*p != '=' || !parse_value(p + 1, v)) continue;
            cur->values[lower(v.name)] = std::move(v);
        } else if (!strncmp(line, "TITANIA REGISTRY 1 ", 19)) epoch = strtoull(line + 19, nullptr, 10);
    }
    free(line);
    fclose(f);
    return epoch;
}
uint64_t file_epoch(int hive)
{
    char head[64] = "";
    FILE *f = fopen(hive_path(hive).c_str(), "r");
    if (!f) return 0;
    if (!fgets(head, sizeof head, f)) head[0] = 0;
    fclose(f);
    return !strncmp(head, "TITANIA REGISTRY 1 ", 19) ? strtoull(head + 19, nullptr, 10) : 0;
}

/* a log header: "TITANIA REGLOG 1 <epoch> <boot id>" */
bool parse_log_header(const char *s, uint64_t *epoch, bool *this_boot)
{
    if (strncmp(s, "TITANIA REGLOG 1 ", 17)) return false;
    char *e;
    *epoch = strtoull(s + 17, &e, 10);
    while (*e == ' ') e++;
    size_t n = strlen(reg.boot_id);
    *this_boot = n && !strncmp(e, reg.boot_id, n) && (e[n] == '\n' || !e[n]);
    return true;
}
/* the complete lines in buf[0, len) as records (header lines skipped); the bytes consumed */
size_t apply_records(Key *root, const char *buf, size_t len, bool live)
{
    size_t done = 0;
    std::string line;
    while (done < len) {
        const char *nl = (const char *)memchr(buf + done, '\n', len - done);
        if (!nl) break;   /* a record still being written: next time */
        line.assign(buf + done, (size_t)(nl - (buf + done)));
        done = (size_t)(nl - buf) + 1;
        Op op;
        if (parse_op(line.c_str(), op)) apply(root, op, live);
    }
    return done;
}
std::string read_from(int fd, off_t off)
{
    std::string s;
    char b[65536];
    ssize_t n;
    while ((n = pread(fd, b, sizeof b, off)) > 0 || (n < 0 && errno == EINTR)) if (n > 0) { s.append(b, (size_t)n); off += n; }
    return s;
}
/* delete the volatile keys of a tree built from a log of an earlier boot */
void prune_volatile(Key *k)
{
    for (auto it = k->children.begin(); it != k->children.end();) {
        if (it->second->vol) { destroy_children(it->second); delete it->second; it = k->children.erase(it); }
        else { prune_volatile(it->second); ++it; }
    }
}

/* a hive as the files describe it: the snapshot, then the log's records if the log belongs to it.
 * Sets fd/dev/ino/off to the log (fd -1: none). Shared or exclusive hive lock held. */
void load_hive(Key *root, int hive, int *fd, dev_t *dev, ino_t *ino, off_t *off)
{
    uint64_t epoch = load_file(root, hive);
    *fd = open(log_path(hive).c_str(), O_RDWR | O_APPEND | O_CLOEXEC);
    *dev = 0; *ino = 0; *off = 0;
    if (*fd < 0) return;
    struct stat st;
    if (!fstat(*fd, &st)) { *dev = st.st_dev; *ino = st.st_ino; }
    std::string s = read_from(*fd, 0);
    const char *nl = (const char *)memchr(s.data(), '\n', s.size());
    uint64_t le = 0; bool boot = false;
    if (!nl || !parse_log_header(s.c_str(), &le, &boot)) { *off = (off_t)s.size(); return; }
    size_t head = (size_t)(nl - s.data()) + 1;
    if (le != epoch) { *off = (off_t)s.size(); return; }   /* left behind by a compaction that crashed: in the snapshot already */
    *off = (off_t)(head + apply_records(root, s.data() + head, s.size() - head, false));
    if (!boot) prune_volatile(root);
}

int lock_fd(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    if (h.lock_fd < 0) h.lock_fd = open((hive_path(hive) + ".lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    return h.lock_fd;
}
void hive_lock(int hive, bool exclusive)
{
    Registry::Hive &h = reg.hv[hive];
    if (h.ex_depth) { if (exclusive) h.ex_depth++; else h.sh_depth++; return; }
    if (!exclusive && h.sh_depth) { h.sh_depth++; return; }
    int fd = lock_fd(hive);
    if (fd >= 0) while (flock(fd, exclusive ? LOCK_EX : LOCK_SH) && errno == EINTR) {}
    if (exclusive) h.ex_depth++; else h.sh_depth++;
}
void hive_unlock(int hive, bool exclusive)
{
    Registry::Hive &h = reg.hv[hive];
    if (exclusive) h.ex_depth--; else h.sh_depth--;
    if (h.ex_depth || h.sh_depth) {
        if (!h.ex_depth && exclusive && h.lock_fd >= 0) flock(h.lock_fd, LOCK_SH);   /* back to the shared lock held around it */
        return;
    }
    if (h.lock_fd >= 0) flock(h.lock_fd, LOCK_UN);
}
uint32_t *change_word() { return reg.gen ? (uint32_t *)&reg.gen[2] : nullptr; }
void bump(int hive)
{
    if (!reg.gen) return;
    reg.hv[hive].seen_gen = __atomic_add_fetch(&reg.gen[hive], 1, __ATOMIC_ACQ_REL);
    __atomic_add_fetch(change_word(), 1, __ATOMIC_ACQ_REL);
    syscall(SYS_futex, change_word(), FUTEX_WAKE, INT32_MAX, NULL, NULL, 0);
}

/* make the live tree look like `fresh`, keeping the nodes open handles point at; watchers see the
 * changes */
bool same_values(const Key *a, const Key *b)
{
    if (a->values.size() != b->values.size()) return false;
    for (auto ia = a->values.begin(), ib = b->values.begin(); ia != a->values.end(); ++ia, ++ib)
        if (ia->first != ib->first || ia->second.name != ib->second.name || ia->second.type != ib->second.type || ia->second.data != ib->second.data) return false;
    return true;
}
void sync(Key *live, Key *fresh)
{
    if (!same_values(live, fresh)) { live->values = fresh->values; notify(live, NOTIFY_LAST_SET); }
    if (fresh->write_time) live->write_time = fresh->write_time;
    live->vol = fresh->vol;
    std::vector<u16> gone;
    for (auto &c : live->children) if (!fresh->children.count(c.first)) gone.push_back(c.first);
    for (auto &g : gone) { Key *c = live->children[g]; live->children.erase(g); free_tree(c); notify(live, NOTIFY_NAME); }
    for (auto &c : fresh->children) {
        auto it = live->children.find(c.first);
        Key *l;
        if (it == live->children.end()) {
            l = new Key; l->name = c.second->name; l->parent = live; l->hive = live->hive;
            live->children[c.first] = l;
            notify(live, NOTIFY_NAME);
        } else l = it->second;
        if (l->name != c.second->name) l->name = c.second->name;
        sync(l, c.second);
    }
}
Key *hive_root(int hive) { return hive == 0 ? &reg.machine : reg.current_user; }
void seed_volatile(Key *m);

/* take the files' state as the live tree (another process compacted, or first load) */
void reload(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    Key fresh; fresh.name = hive_root(hive)->name; fresh.hive = hive;
    bool was = reg.loading;
    reg.loading = true;
    if (h.log_fd >= 0) close(h.log_fd);
    load_hive(&fresh, hive, &h.log_fd, &h.log_dev, &h.log_ino, &h.log_off);
    if (hive == 0) seed_volatile(&fresh);
    sync(hive_root(hive), &fresh);
    reg.loading = was;
    destroy_children(&fresh);
}
/* apply what other processes logged since we last looked (hive lock held) */
void catch_up(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    struct stat st;
    if (stat(log_path(hive).c_str(), &st)) { if (h.log_fd >= 0) reload(hive); return; }
    if (h.log_fd < 0 || st.st_ino != h.log_ino || st.st_dev != h.log_dev || st.st_size < h.log_off) { reload(hive); return; }
    if (st.st_size == h.log_off) return;
    std::string s = read_from(h.log_fd, h.log_off);
    bool was = reg.loading;
    reg.loading = true;
    h.log_off += (off_t)apply_records(hive_root(hive), s.data(), s.size(), true);
    reg.loading = was;
}
/* another process changed a hive: apply its changes. One atomic load when nothing changed. */
void refresh(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    uint64_t g = 0;
    if (reg.gen) {
        g = __atomic_load_n(&reg.gen[hive], __ATOMIC_ACQUIRE);
        if (g == h.seen_gen) return;
    }
    if (h.ex_depth) return;   /* a write caught up when it started, and nobody else writes now */
    hive_lock(hive, false);
    catch_up(hive);
    hive_unlock(hive, false);
    h.seen_gen = g;
}
void refresh_all();

/* the log file for writing (exclusive lock held): a new one when there is none or the one there
 * belongs to an older snapshot; one of an earlier boot is compacted first (its volatile keys go) */
void compact(int hive);
bool ensure_log(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    catch_up(hive);
    if (h.log_fd >= 0 && h.log_ino == h.checked_ino) return true;
    if (h.log_fd >= 0) {
        char head[96] = ""; uint64_t le = 0; bool boot = false;
        ssize_t n = pread(h.log_fd, head, sizeof head - 1, 0);
        if (n > 0) head[n] = 0;
        if (parse_log_header(head, &le, &boot) && le == file_epoch(hive)) {
            if (!boot) compact(hive);
            if (h.log_fd >= 0) h.checked_ino = h.log_ino;
            return h.log_fd >= 0;
        }
    }
    std::string body = std::string("TITANIA REGLOG 1 ") + std::to_string(file_epoch(hive)) + " " + reg.boot_id + "\n#\n";
    std::string tmp = log_path(hive) + ".tmp";
    int fd = open(tmp.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) { tt_log("registry: cannot write %s\n", tmp.c_str()); return false; }
    bool ok = write(fd, body.data(), body.size()) == (ssize_t)body.size();
    close(fd);
    if (!ok || rename(tmp.c_str(), log_path(hive).c_str())) { unlink(tmp.c_str()); return false; }
    if (h.log_fd >= 0) close(h.log_fd);
    h.log_fd = open(log_path(hive).c_str(), O_RDWR | O_APPEND | O_CLOEXEC);
    struct stat st;
    if (h.log_fd < 0 || fstat(h.log_fd, &st)) { h.log_fd = -1; return false; }
    h.log_dev = st.st_dev; h.log_ino = st.st_ino; h.log_off = st.st_size; h.checked_ino = st.st_ino;
    bump(hive);
    return true;
}
bool write_all(int fd, const std::string &s)
{
    size_t done = 0;
    while (done < s.size()) {
        ssize_t n = write(fd, s.data() + done, s.size() - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += (size_t)n;
    }
    return true;
}
void compact(int hive);
/* write the records of a change to the log (exclusive lock held, caught up) */
void flush_pending(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    if (h.pending.empty()) return;
    std::string recs; recs.swap(h.pending);
    if (!ensure_log(hive)) return;
    if (!write_all(h.log_fd, recs)) { tt_log("registry: cannot append to %s: %s\n", log_path(hive).c_str(), strerror(errno)); return; }
    h.log_off += (off_t)recs.size();
    bump(hive);
    if (h.log_off >= COMPACT_AT) compact(hive);
}

/* a registry write: exclusive hive lock, other processes' changes applied first; the change's log
 * records are appended when it ends */
struct Txn {
    int hive;
    explicit Txn(int h) : hive(h)
    {
        bool outer = !reg.hv[h].ex_depth;
        hive_lock(h, true);
        if (outer) catch_up(h);
    }
    ~Txn()
    {
        if (reg.hv[hive].ex_depth == 1) flush_pending(hive);
        hive_unlock(hive, true);
    }
};
void append_now(int hive, const std::string &rec) { Txn t(hive); reg.hv[hive].pending += rec; }

/* the records that recreate a tree's volatile keys (a new log after compaction) */
void volatile_records(Key *k, const u16 &path, std::string &out)
{
    for (auto &c : k->children) {
        u16 p = path.empty() ? c.second->name : path + u"\\" + c.second->name;
        if (c.second->vol) {
            Op op; op.kind = OP_CREATE; op.vol = true; op.path = p; op.time = c.second->write_time;
            out += op_text(op);
            for (auto &v : c.second->values) { Op s; s.kind = OP_SET; s.path = p; s.val = v.second; s.time = c.second->write_time; out += op_text(s); }
        }
        volatile_records(c.second, p, out);
    }
}
/* rewrite the snapshot with everything in it and start a new log (exclusive lock held) */
void compact(int hive)
{
    Registry::Hive &h = reg.hv[hive];
    Key fresh; fresh.name = hive_root(hive)->name; fresh.hive = hive;
    bool was = reg.loading;
    reg.loading = true;
    int fd; dev_t dev; ino_t ino; off_t off;
    load_hive(&fresh, hive, &fd, &dev, &ino, &off);
    if (fd >= 0) close(fd);
    reg.loading = was;
    uint64_t epoch = file_epoch(hive) + 1;
    std::string path = hive_path(hive), tmp = path + ".tmp";
    FILE *f = fopen(tmp.c_str(), "w");
    bool ok = f != nullptr;
    if (f) {
        fprintf(f, "TITANIA REGISTRY 1 %llu\n", (unsigned long long)epoch);
        write_key(f, &fresh, u16());
        ok = !ferror(f) && !fflush(f) && !fsync(fileno(f));
        ok = !fclose(f) && ok;
    }
    if (!ok || rename(tmp.c_str(), path.c_str())) { tt_log("registry: cannot write %s\n", tmp.c_str()); unlink(tmp.c_str()); destroy_children(&fresh); return; }
    /* the new log: this epoch, and the volatile keys */
    std::string body = std::string("TITANIA REGLOG 1 ") + std::to_string(epoch) + " " + reg.boot_id + "\n";
    volatile_records(&fresh, u16(), body);
    body += "#\n";   /* changes start after this line */
    destroy_children(&fresh);
    std::string ltmp = log_path(hive) + ".tmp";
    int lfd = open(ltmp.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (lfd >= 0 && write_all(lfd, body) && !close(lfd) && !rename(ltmp.c_str(), log_path(hive).c_str())) {
        if (h.log_fd >= 0) close(h.log_fd);
        h.log_fd = open(log_path(hive).c_str(), O_RDWR | O_APPEND | O_CLOEXEC);
        struct stat st;
        if (h.log_fd >= 0 && !fstat(h.log_fd, &st)) { h.log_dev = st.st_dev; h.log_ino = st.st_ino; h.log_off = st.st_size; h.checked_ino = st.st_ino; }
    } else {
        if (lfd >= 0) close(lfd);
        unlink(ltmp.c_str());   /* the old log (older epoch) is ignored next to the new snapshot */
        if (h.log_fd >= 0) close(h.log_fd);
        h.log_fd = -1;
    }
    bump(hive);
}

/* ------------------------------------------------------------------ defaults */

void set_sz(Key *k, const char16_t *name, const std::string &val, DWORD type = REG_SZ)
{
    u16 s = utf16(val);
    Value v; v.name = name; v.type = type;
    v.data.assign((const uint8_t *)s.c_str(), (const uint8_t *)(s.c_str() + s.size() + 1));
    record(OP_SET, k, &v);
    k->values[lower(name)] = std::move(v);
}
void set_dword(Key *k, const char16_t *name, uint32_t d)
{
    Value v; v.name = name; v.type = REG_DWORD; v.data.assign((uint8_t *)&d, (uint8_t *)&d + 4);
    record(OP_SET, k, &v);
    k->values[lower(name)] = std::move(v);
}
bool has(Key *k, const char16_t *name) { return k->values.count(lower(name)) != 0; }

/* volatile hardware information (HKLM\HARDWARE): built from the host by every process, never stored */
void seed_volatile(Key *m)
{
    bool was = reg.loading;
    reg.loading = true;
    walk(m, u"HARDWARE", true, nullptr, true)->vol = true;
    Key *cpu = walk(m, u"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", true, nullptr, true);
    std::string model = "Unknown CPU", vendor = "GenuineIntel";
    double mhz = 0;
    if (FILE *f = fopen("/proc/cpuinfo", "r")) {
        char l[512];
        while (fgets(l, sizeof l, f)) {
            char *c = strchr(l, ':');
            if (!c) continue;
            std::string v(c + 2); while (!v.empty() && (v.back() == '\n' || v.back() == ' ')) v.pop_back();
            if (!strncmp(l, "model name", 10) && model == "Unknown CPU") model = v;
            else if (!strncmp(l, "vendor_id", 9)) vendor = v;
            else if (!strncmp(l, "cpu MHz", 7) && !mhz) mhz = atof(v.c_str());
        }
        fclose(f);
    }
    set_sz(cpu, u"ProcessorNameString", model);
    set_sz(cpu, u"VendorIdentifier", vendor);
    set_sz(cpu, u"Identifier", "Intel64 Family 6 Model 0 Stepping 0");
    set_dword(cpu, u"~MHz", (uint32_t)(mhz > 0 ? mhz : 3000));
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    for (long i = 1; i < ncpu && i < 256; i++) {
        char p[96]; snprintf(p, sizeof p, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\%ld", i);
        Key *c = walk(m, utf16(p).c_str(), true, nullptr, true);
        set_sz(c, u"ProcessorNameString", model); set_dword(c, u"~MHz", (uint32_t)(mhz > 0 ? mhz : 3000));
    }
    reg.loading = was;
}
/* persistent defaults: only written when missing so users/games can change them */
void seed_defaults()
{
    Key *m = &reg.machine;
    Key *nt = walk(m, u"Software\\Microsoft\\Windows NT\\CurrentVersion", true);
    if (!has(nt, u"ProductName")) {
        set_sz(nt, u"ProductName", "Windows 10 Pro");
        set_sz(nt, u"EditionID", "Professional");
        set_sz(nt, u"InstallationType", "Client");
        set_sz(nt, u"CurrentVersion", "6.3");
        set_sz(nt, u"CurrentBuild", "19045");
        set_sz(nt, u"CurrentBuildNumber", "19045");
        set_sz(nt, u"DisplayVersion", "22H2");
        set_sz(nt, u"ReleaseId", "2009");
        set_dword(nt, u"CurrentMajorVersionNumber", 10);
        set_dword(nt, u"CurrentMinorVersionNumber", 0);
        set_dword(nt, u"UBR", 3803);
        set_sz(nt, u"SystemRoot", "C:\\windows");
        set_sz(nt, u"RegisteredOwner", "Titania");
        set_sz(nt, u"RegisteredOrganization", "");
    }
    Key *win = walk(m, u"Software\\Microsoft\\Windows\\CurrentVersion", true);
    if (!has(win, u"ProgramFilesDir")) {
        set_sz(win, u"ProgramFilesDir", "C:\\Program Files");
        set_sz(win, u"ProgramFilesDir (x86)", "C:\\Program Files (x86)");
        set_sz(win, u"CommonFilesDir", "C:\\Program Files\\Common Files");
    }
    Key *dx = walk(m, u"Software\\Microsoft\\DirectX", true);
    if (!has(dx, u"Version")) set_sz(dx, u"Version", "4.09.00.0904");
    Key *crypt = walk(m, u"Software\\Microsoft\\Cryptography", true);
    if (!has(crypt, u"MachineGuid")) {
        uint8_t g[16]; if (getentropy(g, 16)) memset(g, 0x42, 16);
        char s[40]; snprintf(s, sizeof s, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                             g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
        set_sz(crypt, u"MachineGuid", s);
    }
    walk(m, u"Software\\Classes", true);
    walk(m, u"System\\CurrentControlSet\\Control\\Session Manager\\Environment", true);
    walk(m, u"System\\CurrentControlSet\\Hardware Profiles\\Current", true);   /* HKEY_CURRENT_CONFIG */
    /* present on every Windows; Chromium's DNS config watcher refuses to start without them */
    walk(m, u"System\\CurrentControlSet\\Services\\Tcpip\\Parameters", true);
    walk(m, u"System\\CurrentControlSet\\Services\\Tcpip6\\Parameters", true);
    walk(m, u"System\\CurrentControlSet\\Services\\Dnscache\\Parameters", true);
    Key *desk = walk(reg.current_user, u"Control Panel\\Desktop", true);
    if (!has(desk, u"LogPixels")) set_dword(desk, u"LogPixels", 96);
    walk(reg.current_user, u"Software", true);
    Key *intl = walk(reg.current_user, u"Control Panel\\International", true);
    if (!has(intl, u"LocaleName")) { set_sz(intl, u"LocaleName", "en-US"); set_sz(intl, u"sDecimal", "."); }
}

void ensure_loaded()
{
    if (reg.loaded) return;
    reg.loaded = true;
    reg.machine.name = u"MACHINE"; reg.machine.hive = 0;
    reg.users.name = u"USER"; reg.users.hive = 1;
    reg.current_user = walk(&reg.users, u".Default", true);
    reg.current_user->hive = 1;
    if (FILE *b = fopen("/proc/sys/kernel/random/boot_id", "r")) {
        if (!fgets(reg.boot_id, sizeof reg.boot_id, b)) reg.boot_id[0] = 0;
        reg.boot_id[strcspn(reg.boot_id, "\n")] = 0;
        fclose(b);
    }
    int gfd = open((std::string(tt_prefix) + "/registry.gen").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (gfd >= 0) {
        struct stat st;
        if (!fstat(gfd, &st) && (st.st_size >= 4096 || !ftruncate(gfd, 4096))) {
            void *m = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, gfd, 0);
            if (m != MAP_FAILED) reg.gen = (uint64_t *)m;
        }
        close(gfd);
    }
    reg.loading = true;
    seed_volatile(&reg.machine);
    reg.loading = false;
    for (int h = 0; h < 2; h++) {
        if (reg.gen) reg.hv[h].seen_gen = __atomic_load_n(&reg.gen[h], __ATOMIC_ACQUIRE);
        hive_lock(h, false);
        reload(h);
        hive_unlock(h, false);
    }
    /* the defaults go into the log only where they are missing */
    Txn t0(0), t1(1);
    seed_defaults();
}
void refresh_all() { ensure_loaded(); refresh(0); refresh(1); }

/* ------------------------------------------------------------------ handles */

/* predefined keys are 32-bit values sign-extended on Win64 (0xFFFFFFFF80000001) */
HANDLE predefined(HANDLE h)
{
    ULONG_PTR v = (ULONG_PTR)h;
    if (((uint64_t)v >> 32) == 0xFFFFFFFFu) v &= 0xFFFFFFFFu;
    return (HANDLE)v;
}

Key *root_key(HANDLE h)
{
    h = predefined(h);
    if (h == HKEY_LOCAL_MACHINE) return &reg.machine;
    if (h == HKEY_CURRENT_USER) return reg.current_user;
    if (h == HKEY_USERS) return &reg.users;
    if (h == HKEY_CLASSES_ROOT) return walk(&reg.machine, u"Software\\Classes", true);
    if (h == HKEY_CURRENT_CONFIG) return walk(&reg.machine, u"System\\CurrentControlSet\\Hardware Profiles\\Current", true);
    return nullptr;
}

/* resolve an HKEY (predefined or opened) to a node; caller holds reg.lock */
Key *key_of(HANDLE h)
{
    refresh_all();   /* other processes' changes first */
    if (Key *r = root_key(h)) return r;
    tt::Ref o = tt::handle(h, TT_OBJ_KEY);
    if (!o) return nullptr;
    Key *k = (Key *)o->u.key.node;
    return k->deleted ? nullptr : k;
}

HANDLE new_handle(Key *k)
{
    tt_object *o = tt_object_new(TT_OBJ_KEY);
    o->u.key.node = k;
    return tt_handle_alloc(o);
}

/* A-version helpers */
u16 from_a(const char *s) { return s ? utf16(s) : u16(); }
bool is_string_type(DWORD t) { return t == REG_SZ || t == REG_EXPAND_SZ || t == REG_MULTI_SZ; }

/* convert UTF-16 string data to ANSI (UTF-8) for the A APIs */
std::vector<uint8_t> to_ansi(const std::vector<uint8_t> &w)
{
    std::vector<uint8_t> out;
    size_t n = w.size() / 2;
    if (!n) return out;
    int need = tt_utf16_to_utf8((const WCHAR *)w.data(), (int)n, nullptr, 0);
    out.resize(need);
    tt_utf16_to_utf8((const WCHAR *)w.data(), (int)n, (char *)out.data(), need);
    return out;
}
std::vector<uint8_t> from_ansi(const BYTE *d, DWORD len)
{
    std::vector<uint8_t> out;
    if (!len) return out;
    int need = tt_utf8_to_utf16((const char *)d, (int)len, nullptr, 0);
    out.resize(need * 2);
    tt_utf8_to_utf16((const char *)d, (int)len, (WCHAR *)out.data(), need);
    return out;
}

/* copy value data out with Windows' size semantics */
LONG copy_out(const std::vector<uint8_t> &data, DWORD type, DWORD *ptype, BYTE *buf, DWORD *len)
{
    if (ptype) *ptype = type;
    DWORD need = (DWORD)data.size();
    if (!len) return buf ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;
    if (!buf) { *len = need; return ERROR_SUCCESS; }
    if (*len < need) { *len = need; return ERROR_MORE_DATA; }
    if (need) memcpy(buf, data.data(), need);
    /* string data shorter than the buffer gets a terminator if there is room (Windows does) */
    if (is_string_type(type) && *len >= need + 2 && (need < 2 || data[need - 1] || data[need - 2])) { buf[need] = 0; buf[need + 1] = 0; }
    *len = need;
    return ERROR_SUCCESS;
}

bool is_predefined(HANDLE h) { return ((ULONG_PTR)predefined(h) & 0xFFFFFFF0u) == 0x80000000u && (ULONG_PTR)predefined(h) <= 0x80000006u; }

/* RegOpenKeyEx/RegCreateKeyEx. A subkey starting with a backslash is ERROR_BAD_PATHNAME (HKCR, a
 * merged view on Windows, skips it); RegOpenKeyEx of a predefined key without a subkey returns the
 * predefined key itself; a non-volatile key cannot be created below a volatile one. */
LONG open_key(HANDLE parent, const char16_t *sub, bool create, HANDLE *out, DWORD *disp, bool vol = false)
{
    if (!out) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock l(reg.lock);
    Key *p = key_of(parent);
    if (!p) { *out = nullptr; return ERROR_INVALID_HANDLE; }
    if (sub && *sub == u'\\') {
        if (predefined(parent) != HKEY_CLASSES_ROOT) { *out = nullptr; return ERROR_BAD_PATHNAME; }
        while (*sub == u'\\') sub++;
        if (!*sub && !create) { *out = new_handle(p); return ERROR_SUCCESS; }
    }
    if (!create && (!sub || !*sub) && is_predefined(parent)) { *out = parent; return ERROR_SUCCESS; }
    Key *k = walk(p, sub, false);
    if (k || !create) {
        if (!k) { *out = nullptr; return ERROR_FILE_NOT_FOUND; }
        if (disp) *disp = 2 /* REG_OPENED_EXISTING_KEY */;
        *out = new_handle(k);
        return ERROR_SUCCESS;
    }
    Txn t(p->hive);
    if (p->deleted) { *out = nullptr; return ERROR_KEY_DELETED; }
    /* the deepest key that exists: a volatile one takes only volatile subkeys */
    Key *a = p;
    for (const char16_t *s = sub; *s;) {
        while (*s == u'\\') s++;
        if (!*s) break;
        const char16_t *e = s;
        while (*e && *e != u'\\') e++;
        Key *c = child(a, u16(s, e - s), false);
        if (!c) break;
        a = c; s = e;
    }
    if (a->vol && !vol) { *out = nullptr; return ERROR_CHILD_MUST_BE_VOLATILE; }
    bool created = false;
    k = walk(p, sub, true, &created, vol);
    if (!k) { *out = nullptr; return ERROR_FILE_NOT_FOUND; }
    if (created) touch(k);
    if (disp) *disp = created ? 1 /* REG_CREATED_NEW_KEY */ : 2 /* REG_OPENED_EXISTING_KEY */;
    *out = new_handle(k);
    return ERROR_SUCCESS;
}

LONG query_value(HANDLE h, const char16_t *name, DWORD *type, BYTE *data, DWORD *len, bool ansi)
{
    tt::ScopedLock l(reg.lock);
    Key *k = key_of(h);
    if (!k) return ERROR_INVALID_HANDLE;
    auto it = k->values.find(lower(name ? u16(name) : u16()));
    if (it == k->values.end()) return ERROR_FILE_NOT_FOUND;
    const Value &v = it->second;
    if (ansi && is_string_type(v.type)) return copy_out(to_ansi(v.data), v.type, type, data, len);
    return copy_out(v.data, v.type, type, data, len);
}

LONG set_value(HANDLE h, const char16_t *name, DWORD type, const BYTE *data, DWORD len, bool ansi)
{
    tt::ScopedLock l(reg.lock);
    Key *k = key_of(h);
    if (!k) return ERROR_INVALID_HANDLE;
    Txn t(k->hive);
    if (k->deleted) return ERROR_KEY_DELETED;
    Value v; v.name = name ? u16(name) : u16(); v.type = type;
    if (ansi && is_string_type(type)) v.data = from_ansi(data, len);
    else if (len) v.data.assign(data, data + len);
    /* stored as given, also without a terminator (Windows); readers that need one (RegGetValue) add it */
    record(OP_SET, k, &v);
    k->values[lower(v.name)] = std::move(v);
    touch(k);
    notify(k, NOTIFY_LAST_SET);
    return ERROR_SUCCESS;
}

/* RegGetValue type filter (RRF_RT_*) */
bool type_allowed(DWORD flags, DWORD type)
{
    DWORD rt = flags & 0xFFFF;
    if (!rt || rt == 0xFFFF) return true;
    switch (type) {
    case REG_NONE: return rt & 0x1;
    case REG_SZ: return rt & 0x2;
    case REG_EXPAND_SZ: return (rt & 0x4) || ((flags & 0x10000000 /* NOEXPAND */) == 0 && (rt & 0x2));
    case REG_BINARY: return rt & 0x8;
    case REG_DWORD: return rt & 0x10;
    case REG_MULTI_SZ: return rt & 0x20;
    case REG_QWORD: return rt & 0x40;
    default: return false;
    }
}

LONG get_value(HANDLE h, const char16_t *sub, const char16_t *name, DWORD flags, DWORD *type, void *data, DWORD *len, bool ansi)
{
    HANDLE k = h;
    HANDLE opened = nullptr;
    if (sub && *sub) { LONG r = open_key(h, sub, false, &opened, nullptr); if (r) return r; k = opened; }
    if (data && !len) { if (opened) tt_handle_close(opened); return ERROR_INVALID_PARAMETER; }
    /* the whole value first: strings get a terminator (stored data may lack one) and expansion */
    DWORD t = 0, n = 0;
    LONG r = query_value(k, name, &t, nullptr, &n, ansi);
    std::vector<uint8_t> v(n + 2);
    if (r == ERROR_SUCCESS) r = query_value(k, name, &t, v.data(), &n, ansi);
    if (opened) tt_handle_close(opened);
    if (r != ERROR_SUCCESS) return r;
    if (!type_allowed(flags, t)) { if (len) *len = 0; return ERROR_UNSUPPORTED_TYPE; }
    v.resize(n);
    if (is_string_type(t)) {
        size_t unit = ansi ? 1 : 2;
        if (n < unit || v[n - 1] || (unit == 2 && v[n - 2])) v.insert(v.end(), unit, 0);
    }
    if (t == REG_EXPAND_SZ && !(flags & 0x10000000)) {
        /* expand %VAR% (RRF_NOEXPAND not set); RegGetValueA too (bug: it returned the raw string) */
        if (!ansi) {
            DWORD (WINAPI *exp)(LPCWSTR, LPWSTR, DWORD) = (DWORD (WINAPI *)(LPCWSTR, LPWSTR, DWORD))tt_builtin_lookup("kernel32", "ExpandEnvironmentStringsW");
            DWORD need = exp((LPCWSTR)v.data(), nullptr, 0);
            std::vector<WCHAR> tmp(need ? need : 1);
            need = exp((LPCWSTR)v.data(), tmp.data(), (DWORD)tmp.size());
            if (need <= tmp.size()) { v.assign((uint8_t *)tmp.data(), (uint8_t *)(tmp.data() + need)); t = REG_SZ; }
        } else {
            DWORD (WINAPI *exp)(LPCSTR, LPSTR, DWORD) = (DWORD (WINAPI *)(LPCSTR, LPSTR, DWORD))tt_builtin_lookup("kernel32", "ExpandEnvironmentStringsA");
            DWORD need = exp((LPCSTR)v.data(), nullptr, 0);
            std::vector<char> tmp(need ? need : 1);
            need = exp((LPCSTR)v.data(), tmp.data(), (DWORD)tmp.size());
            if (need <= tmp.size()) { v.assign((uint8_t *)tmp.data(), (uint8_t *)(tmp.data() + need)); t = REG_SZ; }
        }
    }
    if (type) *type = t;
    if (!len) return ERROR_SUCCESS;
    DWORD need = (DWORD)v.size();
    if (data && *len < need) { *len = need; return ERROR_MORE_DATA; }
    if (data && need) memcpy(data, v.data(), need);
    *len = need;
    return ERROR_SUCCESS;
}

LONG enum_key(HANDLE h, DWORD idx, char16_t *name, DWORD *nlen, uint64_t *ft, bool ansi, char *aname, void *cls_buf = nullptr, DWORD *cls_len = nullptr)
{
    if (!nlen) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock l(reg.lock);
    Key *k = key_of(h);
    if (!k) return ERROR_INVALID_HANDLE;
    if (idx >= k->children.size()) return ERROR_NO_MORE_ITEMS;
    auto it = k->children.begin();
    std::advance(it, idx);
    const u16 &n = it->second->name;
    /* too small (for the name, or a class buffer of size 0: keys have no class here): nothing is
     * written and the length stays as passed (Windows); the write time is reported */
    if (ft) *ft = it->second->write_time;
    if (ansi) {
        std::string s = utf8(n);
        if (*nlen <= s.size() || (cls_buf && cls_len && !*cls_len)) return ERROR_MORE_DATA;
        memcpy(aname, s.c_str(), s.size() + 1); *nlen = (DWORD)s.size();
    } else {
        if (*nlen <= n.size() || (cls_buf && cls_len && !*cls_len)) return ERROR_MORE_DATA;
        memcpy(name, n.c_str(), (n.size() + 1) * 2); *nlen = (DWORD)n.size();
    }
    if (cls_len) {
        *cls_len = 0;
        if (cls_buf) { if (ansi) *(char *)cls_buf = 0; else *(char16_t *)cls_buf = 0; }
    }
    return ERROR_SUCCESS;
}

LONG enum_value(HANDLE h, DWORD idx, char16_t *name, char *aname, DWORD *nlen, DWORD *type, BYTE *data, DWORD *dlen, bool ansi)
{
    tt::ScopedLock l(reg.lock);
    Key *k = key_of(h);
    if (!k) return ERROR_INVALID_HANDLE;
    if (idx >= k->values.size()) return ERROR_NO_MORE_ITEMS;
    auto it = k->values.begin();
    std::advance(it, idx);
    const Value &v = it->second;
    if (data && !dlen) return ERROR_INVALID_PARAMETER;
    std::string s = ansi ? utf8(v.name) : std::string();
    size_t nsz = ansi ? s.size() : v.name.size();
    std::vector<uint8_t> conv;
    if (ansi && is_string_type(v.type)) conv = to_ansi(v.data);
    const std::vector<uint8_t> &d = ansi && is_string_type(v.type) ? conv : v.data;
    /* too small for the name or the data: neither is written and the name length stays; the type
     * and the data size are reported (Windows) */
    if (*nlen <= nsz || (data && *dlen < d.size())) {
        if (type) *type = v.type;
        if (dlen) *dlen = (DWORD)d.size();
        return ERROR_MORE_DATA;
    }
    if (ansi) memcpy(aname, s.c_str(), nsz + 1);
    else memcpy(name, v.name.c_str(), (nsz + 1) * 2);
    *nlen = (DWORD)nsz;
    if (!data && !dlen) { if (type) *type = v.type; return ERROR_SUCCESS; }
    return copy_out(d, v.type, type, data, dlen);
}

LONG delete_key(HANDLE h, const char16_t *sub, bool tree)
{
    tt::ScopedLock l(reg.lock);
    Key *p = key_of(h);
    if (!p) return ERROR_INVALID_HANDLE;
    Txn t(p->hive);
    if (p->deleted) return ERROR_KEY_DELETED;
    Key *k = sub && *sub ? walk(p, sub, false) : p;
    if (!k) return ERROR_FILE_NOT_FOUND;
    if (!tree && !k->children.empty()) return ERROR_ACCESS_DENIED;   /* RegDeleteKey requires no subkeys */
    if (tree && k == p) {   /* RegDeleteTree(h, NULL): delete contents, keep key */
        record(OP_CLEAR, k);
        for (auto &c : k->children) free_tree(c.second);
        k->children.clear(); k->values.clear(); touch(k);
        notify(k, NOTIFY_NAME | NOTIFY_LAST_SET);
        return ERROR_SUCCESS;
    }
    if (!k->parent) return ERROR_ACCESS_DENIED;
    Key *parent = k->parent;
    record(OP_DELKEY, k);
    parent->children.erase(lower(k->name));
    free_tree(k);
    touch(parent);
    notify(parent, NOTIFY_NAME);
    return ERROR_SUCCESS;
}

} /* namespace */

/* whether a log holds changes the snapshot lacks (more than its header, the volatile keys carried
 * over and the "#" line after them) */
static bool log_has_changes(int hive)
{
    int fd = open(log_path(hive).c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    std::string s = read_from(fd, 0);
    close(fd);
    size_t base = s.find("\n#\n");
    if (base != std::string::npos) return s.size() > base + 3;
    size_t nl = s.find('\n');
    return nl != std::string::npos && s.size() > nl + 1;
}

/* at exit (and before CreateProcess): every change is in the log already; fold the changes into the
 * snapshot, so the hive files alone describe the registry when no process runs (tools outside, such
 * as the VC++ runtime check, read system.reg) */
void tt_registry_save(void)
{
    if (!reg.loaded) return;
    tt::ScopedLock l(reg.lock);
    for (int h = 0; h < 2; h++) {
        Txn t(h);
        if (log_has_changes(h)) compact(h);
    }
}

/* ------------------------------------------------------------------ exports */

static WINAPI LONG tt_RegOpenKeyExW(HANDLE k, LPCWSTR sub, DWORD opt, DWORD sam, HANDLE *out) { (void)opt; (void)sam; return open_key(k, (const char16_t *)sub, false, out, nullptr); }
static WINAPI LONG tt_RegOpenKeyExA(HANDLE k, LPCSTR sub, DWORD opt, DWORD sam, HANDLE *out) { (void)opt; (void)sam; u16 s = from_a(sub); return open_key(k, sub ? s.c_str() : nullptr, false, out, nullptr); }
/* RegOpenKey without a subkey gives back the key it was passed (Windows) */
static WINAPI LONG tt_RegOpenKeyW(HANDLE k, LPCWSTR sub, HANDLE *out)
{
    if (!out) return ERROR_INVALID_PARAMETER;
    if (!sub || !*sub) { *out = k; return ERROR_SUCCESS; }
    return tt_RegOpenKeyExW(k, sub, 0, 0, out);
}
static WINAPI LONG tt_RegOpenKeyA(HANDLE k, LPCSTR sub, HANDLE *out)
{
    if (!out) return ERROR_INVALID_PARAMETER;
    if (!sub || !*sub) { *out = k; return ERROR_SUCCESS; }
    return tt_RegOpenKeyExA(k, sub, 0, 0, out);
}
static WINAPI LONG tt_RegCreateKeyExW(HANDLE k, LPCWSTR sub, DWORD r, LPWSTR cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp)
{ (void)r; (void)cls; (void)sam; (void)sa; return open_key(k, (const char16_t *)sub, true, out, disp, opt & REG_OPTION_VOLATILE); }
static WINAPI LONG tt_RegCreateKeyExA(HANDLE k, LPCSTR sub, DWORD r, LPSTR cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp)
{ (void)r; (void)cls; (void)sam; (void)sa; u16 s = from_a(sub); return open_key(k, s.c_str(), true, out, disp, opt & REG_OPTION_VOLATILE); }
static WINAPI LONG tt_RegCreateKeyW(HANDLE k, LPCWSTR sub, HANDLE *out) { return open_key(k, (const char16_t *)sub, true, out, nullptr); }
static WINAPI LONG tt_RegCreateKeyA(HANDLE k, LPCSTR sub, HANDLE *out) { u16 s = from_a(sub); return open_key(k, s.c_str(), true, out, nullptr); }
static WINAPI LONG tt_RegCloseKey(HANDLE k)
{
    if ((((ULONG_PTR)predefined(k)) & 0xFFFFFFF0u) == 0x80000000u) return ERROR_SUCCESS;   /* predefined keys */
    return tt_handle_close(k) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
/* the changes are in the log already: make them durable */
static WINAPI LONG tt_RegFlushKey(HANDLE k)
{
    tt::ScopedLock l(reg.lock);
    Key *key = key_of(k);
    if (!key) return ERROR_INVALID_HANDLE;
    if (reg.hv[key->hive].log_fd >= 0) fdatasync(reg.hv[key->hive].log_fd);
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_RegOpenCurrentUser(DWORD sam, HANDLE *out) { (void)sam; *out = HKEY_CURRENT_USER; return ERROR_SUCCESS; }
static WINAPI LONG tt_RegOverridePredefKey(HANDLE k, HANDLE n) { (void)k; (void)n; return ERROR_SUCCESS; }
static WINAPI LONG tt_RegDisablePredefinedCache(void) { return ERROR_SUCCESS; }

static WINAPI LONG tt_RegQueryValueExW(HANDLE k, LPCWSTR n, DWORD *res, DWORD *t, BYTE *d, DWORD *l) { (void)res; return query_value(k, (const char16_t *)n, t, d, l, false); }
static WINAPI LONG tt_RegQueryValueExA(HANDLE k, LPCSTR n, DWORD *res, DWORD *t, BYTE *d, DWORD *l) { (void)res; u16 s = from_a(n); return query_value(k, n ? s.c_str() : nullptr, t, d, l, true); }
static WINAPI LONG tt_RegQueryValueW(HANDLE k, LPCWSTR sub, LPWSTR d, LONG *l)
{ DWORD n = l ? (DWORD)*l : 0; LONG r = get_value(k, (const char16_t *)sub, nullptr, 0x2, nullptr, d, l ? &n : nullptr, false); if (l) *l = (LONG)n; return r; }
static WINAPI LONG tt_RegQueryValueA(HANDLE k, LPCSTR sub, LPSTR d, LONG *l)
{ u16 s = from_a(sub); DWORD n = l ? (DWORD)*l : 0; LONG r = get_value(k, s.c_str(), nullptr, 0x2, nullptr, d, l ? &n : nullptr, true); if (l) *l = (LONG)n; return r; }
static WINAPI LONG tt_RegGetValueW(HANDLE k, LPCWSTR sub, LPCWSTR v, DWORD f, DWORD *t, void *d, DWORD *l) { return get_value(k, (const char16_t *)sub, (const char16_t *)v, f, t, d, l, false); }
static WINAPI LONG tt_RegGetValueA(HANDLE k, LPCSTR sub, LPCSTR v, DWORD f, DWORD *t, void *d, DWORD *l)
{ u16 s = from_a(sub), n = from_a(v); return get_value(k, sub ? s.c_str() : nullptr, v ? n.c_str() : nullptr, f, t, d, l, true); }
static WINAPI LONG tt_RegSetValueExW(HANDLE k, LPCWSTR n, DWORD r, DWORD t, const BYTE *d, DWORD l) { (void)r; return set_value(k, (const char16_t *)n, t, d, l, false); }
static WINAPI LONG tt_RegSetValueExA(HANDLE k, LPCSTR n, DWORD r, DWORD t, const BYTE *d, DWORD l) { (void)r; u16 s = from_a(n); return set_value(k, n ? s.c_str() : nullptr, t, d, l, true); }
static WINAPI LONG tt_RegSetValueW(HANDLE k, LPCWSTR sub, DWORD t, LPCWSTR d, DWORD l)
{
    (void)l; HANDLE h; LONG r = open_key(k, (const char16_t *)sub, true, &h, nullptr); if (r) return r;
    r = set_value(h, nullptr, t, (const BYTE *)d, (DWORD)(tt_wcslen(d) + 1) * 2, false); tt_handle_close(h); return r;
}
static WINAPI LONG tt_RegSetKeyValueW(HANDLE k, LPCWSTR sub, LPCWSTR n, DWORD t, const void *d, DWORD l)
{
    HANDLE h = k; bool opened = false;
    if (sub && *sub) { LONG r = open_key(k, (const char16_t *)sub, true, &h, nullptr); if (r) return r; opened = true; }
    LONG r = set_value(h, (const char16_t *)n, t, (const BYTE *)d, l, false);
    if (opened) tt_handle_close(h);
    return r;
}
static WINAPI LONG tt_RegDeleteValueW(HANDLE k, LPCWSTR n)
{
    tt::ScopedLock l(reg.lock);
    Key *key = key_of(k); if (!key) return ERROR_INVALID_HANDLE;
    Txn t(key->hive);
    if (key->deleted) return ERROR_KEY_DELETED;
    Value gone; gone.name = n ? u16((const char16_t *)n) : u16();
    if (!key->values.erase(lower(gone.name))) return ERROR_FILE_NOT_FOUND;
    record(OP_DELVAL, key, &gone);
    touch(key); notify(key, NOTIFY_LAST_SET); return ERROR_SUCCESS;
}
static WINAPI LONG tt_RegDeleteValueA(HANDLE k, LPCSTR n) { u16 s = from_a(n); return tt_RegDeleteValueW(k, (LPCWSTR)s.c_str()); }
static WINAPI LONG tt_RegSetKeyValueA(HANDLE k, LPCSTR sub, LPCSTR n, DWORD t, const void *d, DWORD l)
{
    HANDLE h = k; bool opened = false;
    u16 s = from_a(sub), nn = from_a(n);
    if (sub && *sub) { LONG r = open_key(k, s.c_str(), true, &h, nullptr); if (r) return r; opened = true; }
    LONG r = set_value(h, n ? nn.c_str() : nullptr, t, (const BYTE *)d, l, true);
    if (opened) tt_handle_close(h);
    return r;
}
static WINAPI LONG tt_RegDeleteKeyValueW(HANDLE k, LPCWSTR sub, LPCWSTR n)
{ HANDLE h; LONG r = open_key(k, (const char16_t *)sub, false, &h, nullptr); if (r) return r; r = tt_RegDeleteValueW(h, n); tt_handle_close(h); return r; }
static WINAPI LONG tt_RegDeleteKeyValueA(HANDLE k, LPCSTR sub, LPCSTR n) { u16 s = from_a(sub), nn = from_a(n); return tt_RegDeleteKeyValueW(k, sub ? (LPCWSTR)s.c_str() : nullptr, n ? (LPCWSTR)nn.c_str() : nullptr); }
static WINAPI LONG tt_RegDeleteKeyW(HANDLE k, LPCWSTR sub) { return delete_key(k, (const char16_t *)sub, false); }
static WINAPI LONG tt_RegDeleteKeyA(HANDLE k, LPCSTR sub) { u16 s = from_a(sub); return delete_key(k, s.c_str(), false); }
static WINAPI LONG tt_RegDeleteKeyExW(HANDLE k, LPCWSTR sub, DWORD sam, DWORD r) { (void)sam; (void)r; return delete_key(k, (const char16_t *)sub, false); }
static WINAPI LONG tt_RegDeleteKeyExA(HANDLE k, LPCSTR sub, DWORD sam, DWORD r) { (void)sam; (void)r; u16 s = from_a(sub); return delete_key(k, s.c_str(), false); }
static WINAPI LONG tt_RegDeleteTreeW(HANDLE k, LPCWSTR sub) { return delete_key(k, (const char16_t *)sub, true); }
static WINAPI LONG tt_RegDeleteTreeA(HANDLE k, LPCSTR sub) { u16 s = from_a(sub); return delete_key(k, sub ? s.c_str() : nullptr, true); }

static WINAPI LONG tt_RegEnumKeyExW(HANDLE k, DWORD i, LPWSTR n, DWORD *nl, DWORD *r, LPWSTR c, DWORD *cl, void *ft)
{ (void)r; return enum_key(k, i, (char16_t *)n, nl, (uint64_t *)ft, false, nullptr, c, cl); }
static WINAPI LONG tt_RegEnumKeyExA(HANDLE k, DWORD i, LPSTR n, DWORD *nl, DWORD *r, LPSTR c, DWORD *cl, void *ft)
{ (void)r; return enum_key(k, i, nullptr, nl, (uint64_t *)ft, true, n, c, cl); }
static WINAPI LONG tt_RegEnumKeyW(HANDLE k, DWORD i, LPWSTR n, DWORD l) { DWORD nl = l; return enum_key(k, i, (char16_t *)n, &nl, nullptr, false, nullptr); }
static WINAPI LONG tt_RegEnumKeyA(HANDLE k, DWORD i, LPSTR n, DWORD l) { DWORD nl = l; return enum_key(k, i, nullptr, &nl, nullptr, true, n); }
static WINAPI LONG tt_RegEnumValueW(HANDLE k, DWORD i, LPWSTR n, DWORD *nl, DWORD *r, DWORD *t, BYTE *d, DWORD *dl)
{ (void)r; return enum_value(k, i, (char16_t *)n, nullptr, nl, t, d, dl, false); }
static WINAPI LONG tt_RegEnumValueA(HANDLE k, DWORD i, LPSTR n, DWORD *nl, DWORD *r, DWORD *t, BYTE *d, DWORD *dl)
{ (void)r; return enum_value(k, i, nullptr, n, nl, t, d, dl, true); }

static WINAPI LONG tt_RegQueryInfoKeyW(HANDLE k, LPWSTR cls, DWORD *cl, DWORD *res, DWORD *nsub, DWORD *maxsub, DWORD *maxcls,
                                       DWORD *nval, DWORD *maxvn, DWORD *maxvd, DWORD *sd, void *ft)
{
    (void)res;
    tt::ScopedLock l(reg.lock);
    Key *key = key_of(k); if (!key) return ERROR_INVALID_HANDLE;
    if (cls && cl && *cl) cls[0] = 0;
    if (cl) *cl = 0;
    DWORD ms = 0, mvn = 0, mvd = 0;
    for (auto &c : key->children) if (c.second->name.size() > ms) ms = (DWORD)c.second->name.size();
    for (auto &v : key->values) { if (v.second.name.size() > mvn) mvn = (DWORD)v.second.name.size(); if (v.second.data.size() > mvd) mvd = (DWORD)v.second.data.size(); }
    if (nsub) *nsub = (DWORD)key->children.size();
    if (maxsub) *maxsub = ms;
    if (maxcls) *maxcls = 0;
    if (nval) *nval = (DWORD)key->values.size();
    if (maxvn) *maxvn = mvn;
    if (maxvd) *maxvd = mvd;
    if (sd) *sd = 0;
    if (ft) *(uint64_t *)ft = key->write_time;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_RegQueryInfoKeyA(HANDLE k, LPSTR cls, DWORD *cl, DWORD *res, DWORD *nsub, DWORD *maxsub, DWORD *maxcls,
                                       DWORD *nval, DWORD *maxvn, DWORD *maxvd, DWORD *sd, void *ft)
{ if (cls && cl && *cl) cls[0] = 0; return tt_RegQueryInfoKeyW(k, nullptr, cl, res, nsub, maxsub, maxcls, nval, maxvn, maxvd, sd, ft); }

/* transacted registry calls (Vista+): KTM transactions are not atomic here (see ktm.cpp), so these
 * operate directly on the keys */
static WINAPI LONG tt_RegCreateKeyTransactedW(HANDLE k, LPCWSTR sub, DWORD r, LPWSTR cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp, HANDLE tx, void *ext)
{ (void)tx; (void)ext; return tt_RegCreateKeyExW(k, sub, r, cls, opt, sam, sa, out, disp); }
static WINAPI LONG tt_RegCreateKeyTransactedA(HANDLE k, LPCSTR sub, DWORD r, LPSTR cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp, HANDLE tx, void *ext)
{ (void)tx; (void)ext; return tt_RegCreateKeyExA(k, sub, r, cls, opt, sam, sa, out, disp); }
static WINAPI LONG tt_RegOpenKeyTransactedW(HANDLE k, LPCWSTR sub, DWORD opt, DWORD sam, HANDLE *out, HANDLE tx, void *ext)
{ (void)tx; (void)ext; return tt_RegOpenKeyExW(k, sub, opt, sam, out); }
static WINAPI LONG tt_RegOpenKeyTransactedA(HANDLE k, LPCSTR sub, DWORD opt, DWORD sam, HANDLE *out, HANDLE tx, void *ext)
{ (void)tx; (void)ext; return tt_RegOpenKeyExA(k, sub, opt, sam, out); }
static WINAPI LONG tt_RegDeleteKeyTransactedW(HANDLE k, LPCWSTR sub, DWORD sam, DWORD r, HANDLE tx, void *ext)
{ (void)tx; (void)ext; return tt_RegDeleteKeyExW(k, sub, sam, r); }
/* Changes other processes make reach this process's watchers through a native thread that sleeps on
 * the futex word in registry.gen and applies them as soon as one is logged. */
static int watcher_started;
static void *registry_watcher(void *)
{
    uint32_t *w = change_word();
    for (;;) {
        uint32_t v = __atomic_load_n(w, __ATOMIC_ACQUIRE);
        {
            tt::ScopedLock l(reg.lock);
            if (!watches.empty()) { refresh(0); refresh(1); }
        }
        syscall(SYS_futex, w, FUTEX_WAIT, v, NULL, NULL, 0);
    }
    return nullptr;
}
static void start_watcher()
{
    if (!reg.gen || __atomic_exchange_n(&watcher_started, 1, __ATOMIC_ACQ_REL)) return;
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);
    if (pthread_create(&t, &a, registry_watcher, nullptr)) __atomic_store_n(&watcher_started, 0, __ATOMIC_RELEASE);
    pthread_attr_destroy(&a);
}

/* RegNotifyChangeKeyValue: asynchronous calls signal the event once; synchronous ones block until a
 * change, made by this process or another one */
static WINAPI LONG tt_RegNotifyChangeKeyValue(HANDLE k, BOOL subtree, DWORD filter, HANDLE event, BOOL async)
{
    if ((filter & ~(0xFu | 0x10000000u /* REG_NOTIFY_THREAD_AGNOSTIC */)) || !(filter & 0xF)) return ERROR_INVALID_PARAMETER;
    if (async && !event) return ERROR_INVALID_PARAMETER;
    HANDLE own = nullptr;
    if (!async) {
        typedef HANDLE (WINAPI *ce_t)(void *, BOOL, BOOL, LPCWSTR);
        own = ((ce_t)tt_builtin_lookup("kernel32", "CreateEventW"))(nullptr, TRUE, FALSE, nullptr);
        if (!own) return ERROR_NOT_ENOUGH_MEMORY;
        event = own;
    }
    tt::Ref ev = tt::handle(event, TT_OBJ_EVENT);
    if (!ev) return ERROR_INVALID_HANDLE;
    {
        tt::ScopedLock l(reg.lock);
        Key *key = key_of(k);
        if (!key || key->deleted) { if (own) tt_handle_close(own); return key ? ERROR_KEY_DELETED : ERROR_INVALID_HANDLE; }
        watches.push_back({ key, subtree != FALSE, filter & 0xF, ev.release() });
        start_watcher();
    }
    if (own) {
        typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
        ((wfso_t)tt_builtin_lookup("kernel32", "WaitForSingleObject"))(own, 0xFFFFFFFF);
        tt_handle_close(own);
    }
    return ERROR_SUCCESS;
}

/* key security: keys have no access control here (one user owns the prefix), so RegGetKeySecurity
 * reports what Windows reports for HKLM\SOFTWARE (security.cpp's tt_key_security: owner
 * Administrators, group SYSTEM, SYSTEM/Administrators full control, Users read), only the parts
 * asked for; RegSetKeySecurity checks its arguments and accepts the descriptor */
static WINAPI LONG tt_RegGetKeySecurity(HANDLE k, DWORD what, void *sd, DWORD *len)
{
    if (!len) return ERROR_INVALID_PARAMETER;   /* NOACCESS on Windows (the pointer is probed) */
    {
        tt::ScopedLock l(reg.lock);
        Key *key = key_of(k);
        if (!key) return ERROR_INVALID_HANDLE;
    }
    extern std::vector<BYTE> tt_key_security(DWORD what);   /* security.cpp */
    std::vector<BYTE> d = tt_key_security(what & 7);
    DWORD need = (DWORD)d.size();
    if (!sd || *len < need) { *len = need; return ERROR_INSUFFICIENT_BUFFER; }
    memcpy(sd, d.data(), need);
    *len = need;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_RegSetKeySecurity(HANDLE k, DWORD what, void *sd)
{
    if (!(what & 0xF)) return ERROR_INVALID_PARAMETER;
    if (!sd || ((BYTE *)sd)[0] != 1) return 1338 /* ERROR_INVALID_SECURITY_DESCR */;
    tt::ScopedLock l(reg.lock);
    return key_of(k) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}

TT_EXPORTS("advapi32", registry_tx,
    TT_X(RegCreateKeyTransactedW), TT_X(RegCreateKeyTransactedA), TT_X(RegOpenKeyTransactedW), TT_X(RegOpenKeyTransactedA),
    TT_X(RegDeleteKeyTransactedW), TT_X(RegGetKeySecurity), TT_X(RegSetKeySecurity))
TT_EXPORTS("advapi32", registry, TT_X(RegNotifyChangeKeyValue),
    TT_X(RegOpenKeyExW), TT_X(RegOpenKeyExA), TT_X(RegOpenKeyW), TT_X(RegOpenKeyA), TT_X(RegCreateKeyExW), TT_X(RegCreateKeyExA),
    TT_X(RegCreateKeyW), TT_X(RegCreateKeyA), TT_X(RegCloseKey), TT_X(RegFlushKey), TT_X(RegOpenCurrentUser), TT_X(RegOverridePredefKey),
    TT_X(RegDisablePredefinedCache), TT_X(RegQueryValueExW), TT_X(RegQueryValueExA), TT_X(RegQueryValueW), TT_X(RegQueryValueA),
    TT_X(RegGetValueW), TT_X(RegGetValueA), TT_X(RegSetValueExW), TT_X(RegSetValueExA), TT_X(RegSetValueW), TT_X(RegSetKeyValueW), TT_X(RegSetKeyValueA),
    TT_X(RegDeleteValueW), TT_X(RegDeleteValueA), TT_X(RegDeleteKeyValueW), TT_X(RegDeleteKeyValueA), TT_X(RegDeleteKeyW), TT_X(RegDeleteKeyA),
    TT_X(RegDeleteKeyExW), TT_X(RegDeleteKeyExA), TT_X(RegDeleteTreeW), TT_X(RegDeleteTreeA), TT_X(RegEnumKeyExW), TT_X(RegEnumKeyExA),
    TT_X(RegEnumKeyW), TT_X(RegEnumKeyA), TT_X(RegEnumValueW), TT_X(RegEnumValueA), TT_X(RegQueryInfoKeyW), TT_X(RegQueryInfoKeyA))
