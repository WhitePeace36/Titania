/*
 * Registry (advapi32 Reg* / kernelbase).
 *
 * - One in-memory tree per hive, case-insensitive names that keep their original case.
 * - HKLM is stored in $PREFIX/system.reg and HKCU in $PREFIX/user.reg, in a line-based text
 *   format. All processes of a prefix share them like Windows' one registry: each process keeps a
 *   journal of its own changes and saves (RegFlushKey, process exit) by replaying it onto the file's
 *   current contents under flock("<hive>.lock"), written atomically (tmp + rename); opening a key
 *   picks up a file another process wrote since (one stat per hive).
 * - HKCR is HKLM\Software\Classes (the per-user merge is not modelled), and HKCU maps
 *   to HKEY_USERS\.Default.
 * - Open keys are real kernel-object handles (TT_OBJ_KEY), so CloseHandle works too.
 * - A versions convert REG_SZ/REG_EXPAND_SZ/REG_MULTI_SZ data between UTF-16 and the ANSI
 *   code page (UTF-8), as Windows does.
 * - System keys games query (Windows version, CPU, DirectX) are seeded and refreshed from the
 *   host at startup.
 * - RegNotifyChangeKeyValue watches keys (and subtrees) for name, value and security changes made
 *   in this process; notifications are one-shot, as on Windows.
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
    int hive = 0;                        /* 0 = HKLM, 1 = HKU (contains HKCU) */
};

struct Registry {
    pthread_mutex_t lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    Key machine, users;
    Key *current_user = nullptr;
    bool loaded = false;
    bool loading = false;                /* building a tree from a file or seeding volatile keys: no journal */
    struct FileId { dev_t dev; ino_t ino; int64_t mtime_ns; off_t size; bool valid; } seen[2] = {};   /* the hive files last read */
    /* "<prefix>/registry.gen", shared by the prefix's processes: a counter per hive that every save
     * bumps, so checking for other processes' changes costs no system call */
    uint64_t *gen = nullptr;
    uint64_t seen_gen[2] = {};
} reg;

uint64_t now_ft() { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); return (uint64_t)ts.tv_sec * 10000000ull + ts.tv_nsec / 100 + 116444736000000000ull; }

void touch(Key *k) { k->write_time = now_ft(); }

/* ---- change journal: this process's changes since its last save. Saving replays them onto the
 * hive file's current contents under a lock, so processes never overwrite each other's changes
 * (every process used to rewrite the whole hive from its own snapshot at exit: keys an installer
 * wrote vanished when a child process that had started earlier exited after it). ---- */
enum OpKind { OP_CREATE, OP_SET, OP_DELVAL, OP_DELKEY, OP_CLEAR };
struct Op { OpKind kind; int hive; u16 path; Value val; uint64_t time; };
std::vector<Op> journal;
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
void record(OpKind kind, Key *k, const Value *v = nullptr)
{
    if (reg.loading) return;
    Op op; op.kind = kind; op.time = now_ft();
    if (!key_path(k, &op.hive, &op.path)) return;
    if (v) op.val = *v;
    journal.push_back(std::move(op));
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

Key *child(Key *k, const u16 &name, bool create, bool *created = nullptr)
{
    u16 l = lower(name);
    auto it = k->children.find(l);
    if (it != k->children.end()) return it->second;
    if (!create) return nullptr;
    Key *c = new Key;
    c->name = name; c->parent = k; c->hive = k->hive; c->write_time = now_ft();
    k->children[l] = c;
    record(OP_CREATE, c);
    notify(k, NOTIFY_NAME);
    if (created) *created = true;
    return c;
}

/* walk "a\b\c" below k */
Key *walk(Key *k, const char16_t *path, bool create, bool *created = nullptr)
{
    if (created) *created = false;
    if (!path) return k;
    const char16_t *p = path;
    while (*p && k) {
        while (*p == u'\\') p++;
        if (!*p) break;
        const char16_t *e = p;
        while (*e && *e != u'\\') e++;
        k = child(k, u16(p, e - p), create, created);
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
/* a private tree (a hive file being merged): nothing refers to it, so its nodes are freed */
void destroy_children(Key *k)
{
    for (auto &c : k->children) { destroy_children(c.second); delete c.second; }
    k->children.clear();
}

/* ------------------------------------------------------------------ persistence */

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

void write_key(FILE *f, Key *k, const u16 &path)
{
    if (!k->values.empty() || k->children.empty()) {
        fprintf(f, "\n[%s] %llu\n", escape(path).c_str(), (unsigned long long)k->write_time);
        for (auto &v : k->values) {
            fprintf(f, "\"%s\"=", escape(v.second.name).c_str());
            const Value &val = v.second;
            if ((val.type == REG_SZ || val.type == REG_EXPAND_SZ) && val.data.size() % 2 == 0 && !val.data.empty() &&
                val.data[val.data.size() - 1] == 0 && val.data[val.data.size() - 2] == 0) {
                u16 str((const char16_t *)val.data.data(), val.data.size() / 2 - 1);
                fprintf(f, "%s:\"%s\"\n", val.type == REG_SZ ? "sz" : "expand", escape(str).c_str());
            } else if (val.type == REG_DWORD && val.data.size() == 4) {
                fprintf(f, "dword:%08x\n", *(const uint32_t *)val.data.data());
            } else {
                fprintf(f, "hex(%x):", val.type);
                for (size_t i = 0; i < val.data.size(); i++) fprintf(f, "%02x", val.data[i]);
                fputc('\n', f);
            }
        }
    }
    for (auto &c : k->children) write_key(f, c.second, path.empty() ? c.second->name : path + u"\\" + c.second->name);
}

std::string hive_path(int hive)
{
    return std::string(tt_prefix) + (hive == 0 ? "/system.reg" : "/user.reg");
}

/* read a hive file into root (reg.loading set by the caller); id: the file that was read */
void load_file(Key *root, int hive, Registry::FileId *id)
{
    std::string path = hive_path(hive);
    if (id) id->valid = false;
    FILE *f = fopen(path.c_str(), "r");
    if (!f) return;
    struct stat st;
    if (id && !fstat(fileno(f), &st)) *id = { st.st_dev, st.st_ino, (int64_t)st.st_mtim.tv_sec * 1000000000 + st.st_mtim.tv_nsec, st.st_size, true };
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
            u16 name = unescape(&p);
            if (*p != '=') continue;
            p++;
            Value v; v.name = name;
            if (!strncmp(p, "sz:\"", 4) || !strncmp(p, "expand:\"", 8)) {
                v.type = p[0] == 's' ? REG_SZ : REG_EXPAND_SZ;
                p = strchr(p, '"') + 1;
                u16 str = unescape(&p);
                v.data.assign((const uint8_t *)str.c_str(), (const uint8_t *)(str.c_str() + str.size() + 1));
            } else if (!strncmp(p, "dword:", 6)) {
                v.type = REG_DWORD;
                uint32_t d = (uint32_t)strtoul(p + 6, nullptr, 16);
                v.data.assign((uint8_t *)&d, (uint8_t *)&d + 4);
            } else if (!strncmp(p, "hex(", 4)) {
                v.type = (DWORD)strtoul(p + 4, nullptr, 16);
                const char *h = strchr(p, ':');
                if (!h) continue;
                for (h++; h[0] && h[1]; h += 2) { char b[3] = { h[0], h[1], 0 }; v.data.push_back((uint8_t)strtoul(b, nullptr, 16)); }
            } else continue;
            cur->values[lower(name)] = std::move(v);
        }
    }
    free(line);
    fclose(f);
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
    Key *cpu = walk(m, u"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", true);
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
        Key *c = walk(m, utf16(p).c_str(), true);
        set_sz(c, u"ProcessorNameString", model); set_dword(c, u"~MHz", (uint32_t)(mhz > 0 ? mhz : 3000));
    }
    reg.loading = was;
}
/* persistent defaults: only written when missing so users/games can change them */
void seed_defaults()
{
    Key *m = &reg.machine;
    seed_volatile(m);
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
    int gfd = open((std::string(tt_prefix) + "/registry.gen").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (gfd >= 0) {
        struct stat st;
        if (!fstat(gfd, &st) && (st.st_size >= 4096 || !ftruncate(gfd, 4096))) {
            void *m = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, gfd, 0);
            if (m != MAP_FAILED) reg.gen = (uint64_t *)m;
        }
        close(gfd);
    }
    for (int h = 0; h < 2; h++) if (reg.gen) reg.seen_gen[h] = __atomic_load_n(&reg.gen[h], __ATOMIC_ACQUIRE);
    reg.loading = true;
    load_file(&reg.machine, 0, &reg.seen[0]);
    load_file(reg.current_user, 1, &reg.seen[1]);
    reg.loading = false;
    seed_defaults();
}

Key *hive_root(int hive) { return hive == 0 ? &reg.machine : reg.current_user; }

/* replay one journal entry onto a private tree */
void apply(Key *root, const Op &op)
{
    Key *k = walk(root, op.path.c_str(), op.kind == OP_CREATE || op.kind == OP_SET);
    if (!k) return;
    switch (op.kind) {
    case OP_CREATE: break;
    case OP_SET: k->values[lower(op.val.name)] = op.val; k->write_time = op.time; break;
    case OP_DELVAL: k->values.erase(lower(op.val.name)); k->write_time = op.time; break;
    case OP_CLEAR: destroy_children(k); k->values.clear(); k->write_time = op.time; break;
    case OP_DELKEY:
        if (k == root || !k->parent) break;
        k->parent->children.erase(lower(k->name));
        k->parent->write_time = op.time;
        destroy_children(k); delete k;
        break;
    }
}

/* make the live tree look like `fresh` (the hive file, with this process's changes in it), keeping
 * the nodes open handles point at; watchers see the changes */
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
        sync(l, c.second);
    }
}
void adopt(int hive, Key *fresh)
{
    reg.loading = true;
    if (hive == 0) seed_volatile(fresh);
    sync(hive_root(hive), fresh);
    reg.loading = false;
}

/* write this process's changes to a hive: under an exclusive lock on "<hive>.lock", read the file as
 * other processes left it, replay the journal onto it, write it (tmp + rename) and take the result
 * (with the other processes' changes) as the live tree */
void save_hive(int hive)
{
    bool any = false;
    for (auto &op : journal) if (op.hive == hive) { any = true; break; }
    if (!any) return;
    std::string path = hive_path(hive), tmp = path + ".tmp", lockp = path + ".lock";
    int lfd = open(lockp.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (lfd >= 0) while (flock(lfd, LOCK_EX) && errno == EINTR) {}
    Key fresh; fresh.name = hive_root(hive)->name; fresh.hive = hive;
    reg.loading = true;
    load_file(&fresh, hive, nullptr);
    for (auto &op : journal) if (op.hive == hive) apply(&fresh, op);
    reg.loading = false;
    FILE *f = fopen(tmp.c_str(), "w");
    if (!f) tt_log("registry: cannot write %s\n", tmp.c_str());
    else {
        fprintf(f, "TITANIA REGISTRY 1\n");
        write_key(f, &fresh, u16());
        fflush(f); fsync(fileno(f)); fclose(f);
        if (!rename(tmp.c_str(), path.c_str())) {
            if (reg.gen) reg.seen_gen[hive] = __atomic_add_fetch(&reg.gen[hive], 1, __ATOMIC_ACQ_REL);   /* under the lock: no other save in between */
            struct stat st;
            if (!stat(path.c_str(), &st)) reg.seen[hive] = { st.st_dev, st.st_ino, (int64_t)st.st_mtim.tv_sec * 1000000000 + st.st_mtim.tv_nsec, st.st_size, true };
            for (size_t i = 0; i < journal.size(); ) if (journal[i].hive == hive) journal.erase(journal.begin() + (long)i); else i++;
        }
    }
    if (lfd >= 0) { flock(lfd, LOCK_UN); close(lfd); }
    adopt(hive, &fresh);
    destroy_children(&fresh);
}

/* another process changed a hive file since it was read: take its contents (after writing ours, so
 * nothing is lost). One stat per check: done where keys are opened, not on every value query. */
void refresh(int hive)
{
    uint64_t g = 0;
    if (reg.gen) {
        g = __atomic_load_n(&reg.gen[hive], __ATOMIC_ACQUIRE);
        if (g == reg.seen_gen[hive]) return;
    }
    struct stat st;
    if (stat(hive_path(hive).c_str(), &st)) { reg.seen_gen[hive] = g; return; }
    const Registry::FileId &s = reg.seen[hive];
    if (s.valid && s.dev == st.st_dev && s.ino == st.st_ino && s.size == st.st_size && s.mtime_ns == (int64_t)st.st_mtim.tv_sec * 1000000000 + st.st_mtim.tv_nsec) { reg.seen_gen[hive] = g; return; }
    for (auto &op : journal) if (op.hive == hive) { save_hive(hive); return; }
    Key fresh; fresh.name = hive_root(hive)->name; fresh.hive = hive;
    reg.loading = true;
    load_file(&fresh, hive, &reg.seen[hive]);
    reg.loading = false;
    reg.seen_gen[hive] = g;
    adopt(hive, &fresh);
    destroy_children(&fresh);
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
    ensure_loaded();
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

LONG open_key(HANDLE parent, const char16_t *sub, bool create, HANDLE *out, DWORD *disp)
{
    tt::ScopedLock l(reg.lock);
    refresh_all();
    Key *p = key_of(parent);
    if (!p) return ERROR_INVALID_HANDLE;
    bool created = false;
    Key *k = walk(p, sub, create, &created);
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
    if (t == REG_EXPAND_SZ && !(flags & 0x10000000) && !ansi) {
        /* expand %VAR% (RRF_NOEXPAND not set) */
        DWORD (WINAPI *exp)(LPCWSTR, LPWSTR, DWORD) = (DWORD (WINAPI *)(LPCWSTR, LPWSTR, DWORD))tt_builtin_lookup("kernel32", "ExpandEnvironmentStringsW");
        DWORD need = exp((LPCWSTR)v.data(), nullptr, 0);
        std::vector<WCHAR> tmp(need ? need : 1);
        need = exp((LPCWSTR)v.data(), tmp.data(), (DWORD)tmp.size());
        if (need <= tmp.size()) { v.assign((uint8_t *)tmp.data(), (uint8_t *)(tmp.data() + need)); t = REG_SZ; }
    }
    if (type) *type = t;
    if (!len) return ERROR_SUCCESS;
    DWORD need = (DWORD)v.size();
    if (data && *len < need) { *len = need; return ERROR_MORE_DATA; }
    if (data && need) memcpy(data, v.data(), need);
    *len = need;
    return ERROR_SUCCESS;
}

LONG enum_key(HANDLE h, DWORD idx, char16_t *name, DWORD *nlen, uint64_t *ft, bool ansi, char *aname)
{
    tt::ScopedLock l(reg.lock);
    Key *k = key_of(h);
    if (!k) return ERROR_INVALID_HANDLE;
    if (idx >= k->children.size()) return ERROR_NO_MORE_ITEMS;
    auto it = k->children.begin();
    std::advance(it, idx);
    const u16 &n = it->second->name;
    if (ansi) {
        std::string s = utf8(n);
        if (*nlen <= s.size()) { *nlen = (DWORD)s.size() + 1; return ERROR_MORE_DATA; }
        memcpy(aname, s.c_str(), s.size() + 1); *nlen = (DWORD)s.size();
    } else {
        if (*nlen <= n.size()) { *nlen = (DWORD)n.size() + 1; return ERROR_MORE_DATA; }
        memcpy(name, n.c_str(), (n.size() + 1) * 2); *nlen = (DWORD)n.size();
    }
    if (ft) *ft = it->second->write_time;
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

void tt_registry_save(void)
{
    if (!reg.loaded) return;
    tt::ScopedLock l(reg.lock);
    for (int h = 0; h < 2; h++) save_hive(h);
}

/* ------------------------------------------------------------------ exports */

static WINAPI LONG tt_RegOpenKeyExW(HANDLE k, LPCWSTR sub, DWORD opt, DWORD sam, HANDLE *out) { (void)opt; (void)sam; return open_key(k, (const char16_t *)sub, false, out, nullptr); }
static WINAPI LONG tt_RegOpenKeyExA(HANDLE k, LPCSTR sub, DWORD opt, DWORD sam, HANDLE *out) { (void)opt; (void)sam; u16 s = from_a(sub); return open_key(k, sub ? s.c_str() : nullptr, false, out, nullptr); }
static WINAPI LONG tt_RegOpenKeyW(HANDLE k, LPCWSTR sub, HANDLE *out) { return tt_RegOpenKeyExW(k, sub, 0, 0, out); }
static WINAPI LONG tt_RegOpenKeyA(HANDLE k, LPCSTR sub, HANDLE *out) { return tt_RegOpenKeyExA(k, sub, 0, 0, out); }
static WINAPI LONG tt_RegCreateKeyExW(HANDLE k, LPCWSTR sub, DWORD r, LPWSTR cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp)
{ (void)r; (void)cls; (void)opt; (void)sam; (void)sa; return open_key(k, (const char16_t *)sub, true, out, disp); }
static WINAPI LONG tt_RegCreateKeyExA(HANDLE k, LPCSTR sub, DWORD r, LPSTR cls, DWORD opt, DWORD sam, void *sa, HANDLE *out, DWORD *disp)
{ (void)r; (void)cls; (void)opt; (void)sam; (void)sa; u16 s = from_a(sub); return open_key(k, s.c_str(), true, out, disp); }
static WINAPI LONG tt_RegCreateKeyW(HANDLE k, LPCWSTR sub, HANDLE *out) { return open_key(k, (const char16_t *)sub, true, out, nullptr); }
static WINAPI LONG tt_RegCreateKeyA(HANDLE k, LPCSTR sub, HANDLE *out) { u16 s = from_a(sub); return open_key(k, s.c_str(), true, out, nullptr); }
static WINAPI LONG tt_RegCloseKey(HANDLE k)
{
    if ((((ULONG_PTR)predefined(k)) & 0xFFFFFFF0u) == 0x80000000u) return ERROR_SUCCESS;   /* predefined keys */
    return tt_handle_close(k) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI LONG tt_RegFlushKey(HANDLE k) { (void)k; tt_registry_save(); return ERROR_SUCCESS; }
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
{ (void)r; if (c && cl && *cl) c[0] = 0; if (cl) *cl = 0; return enum_key(k, i, (char16_t *)n, nl, (uint64_t *)ft, false, nullptr); }
static WINAPI LONG tt_RegEnumKeyExA(HANDLE k, DWORD i, LPSTR n, DWORD *nl, DWORD *r, LPSTR c, DWORD *cl, void *ft)
{ (void)r; if (c && cl && *cl) c[0] = 0; if (cl) *cl = 0; return enum_key(k, i, nullptr, nl, (uint64_t *)ft, true, n); }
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
/* RegNotifyChangeKeyValue: asynchronous calls signal the event once; synchronous ones block until a change */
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
