/*
 * advapi32 Credential Manager: CredReadW/A, CredWriteW/A, CredDeleteW/A, CredEnumerateW/A,
 * CredFree, CredGetSessionTypes.
 *
 * Where credentials live:
 *   - CRED_PERSIST_LOCAL_MACHINE / ENTERPRISE: the freedesktop Secret Service (GNOME Keyring,
 *     KWallet's ksecretd, KeePassXC, ...) through libsecret, loaded with dlopen so it stays
 *     optional. One secret item per credential, in the default collection, labelled
 *     "Titania: <target>", with the attributes prefix (the prefix root), key ("<type>:<TARGET>")
 *     and target; the secret is the whole credential record (user name, comment, attributes and
 *     blob), so nothing confidential sits in the plain-text attributes.
 *     Without a Secret Service (no libsecret, no session bus, no provider) they go to
 *     $PREFIX/credentials.dat (0600), AES-256-GCM encrypted with the prefix's DPAPI key
 *     ($PREFIX/dpapi.key, crypto.cpp). That key sits next to the file, so this guards against a
 *     copied file, not against someone who can read the prefix: the same protection DPAPI blobs get.
 *   - CRED_PERSIST_SESSION: $XDG_RUNTIME_DIR/titania-credentials-<hash of the prefix>, encrypted the
 *     same way. The runtime directory goes away at logout, which is the logon-session lifetime
 *     Windows gives these credentials, and every Titania process of the user session sees them.
 *   TITANIA_CREDENTIALS=file or =secret-service forces a backend (default: Secret Service when
 *   one answers, else the file). The choice is made once per process.
 *
 * Windows semantics kept: one credential per (type, target name), target names compare
 * case-insensitively and keep the case they were written with; rewriting replaces (also across
 * Persist values); CRED_PRESERVE_CREDENTIAL_BLOB; domain passwords and certificates are never
 * returned to applications (CredentialBlobSize 0, as only LSA can read them); limits and errors
 * as Windows reports them (ERROR_NOT_FOUND, ERROR_BAD_USERNAME, ERROR_INVALID_FLAGS, ...).
 */
#include "titania.h"
#include <dlfcn.h>
#include <fcntl.h>
#include <locale.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <limits.h>
#include <time.h>
#include <unistd.h>
#include <wctype.h>
#include <openssl/evp.h>
#include <string>
#include <vector>

extern bool tt_dpapi_key(unsigned char key[32], bool reload = false);

#define ERROR_NOT_FOUND_              1168
#define ERROR_BAD_USERNAME_           2202
#define ERROR_NO_SUCH_LOGON_SESSION_  1312
#define ERROR_OUTOFMEMORY_            14

enum { CRED_TYPE_GENERIC = 1, CRED_TYPE_DOMAIN_PASSWORD, CRED_TYPE_DOMAIN_CERTIFICATE, CRED_TYPE_DOMAIN_VISIBLE_PASSWORD,
       CRED_TYPE_GENERIC_CERTIFICATE, CRED_TYPE_DOMAIN_EXTENDED, CRED_TYPE_MAXIMUM };
enum { CRED_PERSIST_NONE, CRED_PERSIST_SESSION, CRED_PERSIST_LOCAL_MACHINE, CRED_PERSIST_ENTERPRISE };
enum { CRED_FLAGS_PROMPT_NOW = 2, CRED_FLAGS_USERNAME_TARGET = 4 };
enum { CRED_MAX_STRING_LENGTH = 256, CRED_MAX_USERNAME_LENGTH = 513, CRED_MAX_GENERIC_TARGET_NAME_LENGTH = 32767,
       CRED_MAX_DOMAIN_TARGET_NAME_LENGTH = 337, CRED_MAX_CREDENTIAL_BLOB_SIZE = 5 * 512, CRED_MAX_ATTRIBUTES = 64,
       CRED_MAX_VALUE_SIZE = 256 };
#define CRED_PRESERVE_CREDENTIAL_BLOB  1
#define CRED_ENUMERATE_ALL_CREDENTIALS 1

template <class C> struct CRED_ATTRIBUTE_ { C *Keyword; DWORD Flags; DWORD ValueSize; BYTE *Value; };
template <class C> struct CREDENTIAL_ {
    DWORD Flags, Type; C *TargetName; C *Comment; struct { DWORD dwLowDateTime, dwHighDateTime; } LastWritten;
    DWORD CredentialBlobSize; BYTE *CredentialBlob; DWORD Persist, AttributeCount;
    CRED_ATTRIBUTE_<C> *Attributes; C *TargetAlias; C *UserName;
};
typedef CREDENTIAL_<WCHAR> CREDENTIALW_;
typedef CREDENTIAL_<char> CREDENTIALA_;

namespace {

/* ------------------------------------------------------------------ the record */

/* Strings are kept as UTF-16 code units (the W API's own form, so lone surrogates survive). */
typedef std::vector<WCHAR> wstr;
struct ostr { bool set = false; wstr s; };
struct cred_attr { wstr keyword; DWORD flags = 0; std::string value; };
struct cred_rec {
    DWORD flags = 0, type = 0, persist = 0;
    uint64_t written = 0;
    wstr target; ostr comment, alias, user;
    std::string blob;
    std::vector<cred_attr> attrs;
};

wstr wcopy(const WCHAR *s) { wstr r; if (s) r.assign(s, s + tt_wcslen(s)); return r; }
ostr ocopy(const WCHAR *s) { ostr o; if (s) { o.set = true; o.s = wcopy(s); } return o; }

locale_t utf8_locale()
{
    static locale_t l;
    if (!__atomic_load_n(&l, __ATOMIC_ACQUIRE)) {
        locale_t n = newlocale(LC_CTYPE_MASK, "C.UTF-8", (locale_t)0);
        if (n) { locale_t z = (locale_t)0; if (!__atomic_compare_exchange_n(&l, &z, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) freelocale(n); }
    }
    return l;
}
WCHAR upcase(WCHAR c)
{
    if (c < 0x80) return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 32) : c;
    locale_t l = utf8_locale();
    if (!l || (c >= 0xD800 && c < 0xE000)) return c;
    wint_t r = towupper_l(c, l);
    return r <= 0xFFFF ? (WCHAR)r : c;
}
/* the lookup key: type and upper-cased target name, as UTF-8 */
std::string key_of(DWORD type, const wstr &target)
{
    wstr up(target.size());
    for (size_t i = 0; i < target.size(); i++) up[i] = upcase(target[i]);
    char *u = tt_w2u(up.data(), (int)up.size());
    std::string k = std::to_string(type) + ":" + (u ? u : "");
    free(u);
    return k;
}
bool target_eq(const wstr &a, const wstr &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) if (upcase(a[i]) != upcase(b[i])) return false;
    return true;
}

/* serialisation: u32 fields, strings as u32 unit count (0xFFFFFFFF: NULL) + UTF-16LE units */
void put32(std::string &o, uint32_t v) { o.append((const char *)&v, 4); }
void put64(std::string &o, uint64_t v) { o.append((const char *)&v, 8); }
void putw(std::string &o, const wstr &s) { put32(o, (uint32_t)s.size()); o.append((const char *)s.data(), s.size() * 2); }
void puto(std::string &o, const ostr &s) { if (!s.set) put32(o, 0xFFFFFFFFu); else putw(o, s.s); }
void putb(std::string &o, const std::string &b) { put32(o, (uint32_t)b.size()); o += b; }
std::string serialize(const cred_rec &r)
{
    std::string o;
    put32(o, r.flags); put32(o, r.type); put32(o, r.persist); put64(o, r.written);
    putw(o, r.target); puto(o, r.comment); puto(o, r.alias); puto(o, r.user); putb(o, r.blob);
    put32(o, (uint32_t)r.attrs.size());
    for (const cred_attr &a : r.attrs) { putw(o, a.keyword); put32(o, a.flags); putb(o, a.value); }
    return o;
}
struct reader {
    const char *p; size_t n; bool ok = true;
    bool need(size_t k) { if (!ok || n < k) { ok = false; return false; } return true; }
    uint32_t u32() { uint32_t v = 0; if (need(4)) { memcpy(&v, p, 4); p += 4; n -= 4; } return v; }
    uint64_t u64() { uint64_t v = 0; if (need(8)) { memcpy(&v, p, 8); p += 8; n -= 8; } return v; }
    bool w(wstr *s, uint32_t len) { if (len > (1u << 20) || !need((size_t)len * 2)) return false; s->resize(len); memcpy(s->data(), p, (size_t)len * 2); p += len * 2; n -= (size_t)len * 2; return true; }
    wstr ws() { wstr s; w(&s, u32()); return s; }
    ostr os() { ostr o; uint32_t len = u32(); if (len != 0xFFFFFFFFu) { o.set = true; w(&o.s, len); } return o; }
    std::string b() { uint32_t len = u32(); std::string s; if (len <= (1u << 20) && need(len)) { s.assign(p, len); p += len; n -= len; } return s; }
};
bool deserialize(const char *p, size_t n, cred_rec *r)
{
    reader rd{p, n};
    r->flags = rd.u32(); r->type = rd.u32(); r->persist = rd.u32(); r->written = rd.u64();
    r->target = rd.ws(); r->comment = rd.os(); r->alias = rd.os(); r->user = rd.os(); r->blob = rd.b();
    uint32_t na = rd.u32();
    if (na > CRED_MAX_ATTRIBUTES) return false;
    for (uint32_t i = 0; i < na && rd.ok; i++) { cred_attr a; a.keyword = rd.ws(); a.flags = rd.u32(); a.value = rd.b(); r->attrs.push_back(a); }
    return rd.ok;
}

/* ------------------------------------------------------------------ file store */

/* S3: a store this prefix cannot read (its dpapi.key was lost or replaced, a file from another prefix, damage) is kept
 * as "<file>.bad-<YYYYmmdd-HHMMSS>" (-<n> when taken) and the store starts empty; before, the next CredWrite
 * overwrote it and every saved credential was gone. Under the file's lock (file_lock). */
void file_set_aside(const std::string &path, const char *why)
{
    char stamp[32]; time_t now = time(NULL); struct tm tm;
    strftime(stamp, sizeof stamp, "%Y%m%d-%H%M%S", localtime_r(&now, &tm));
    std::string bad = path + ".bad-" + stamp;
    bool hard_links = true;
    for (int n = 1; n < 100; n++) {
        if (hard_links) {
            if (!link(path.c_str(), bad.c_str())) { unlink(path.c_str()); break; }   /* (never over an earlier copy) */
            if (errno != EEXIST) hard_links = false;
        }
        if (!hard_links) {   /* (no hard links there) never over an earlier copy either (L6); plain rename only without RENAME_NOREPLACE */
            if (!renameat2(AT_FDCWD, path.c_str(), AT_FDCWD, bad.c_str(), RENAME_NOREPLACE)) break;
            if (errno == EINVAL && !rename(path.c_str(), bad.c_str())) break;
            if (errno != EEXIST) { bad.clear(); break; }
        }
        bad = path + ".bad-" + stamp + "-" + std::to_string(n);
    }
    if (bad.empty() || !access(path.c_str(), F_OK)) {
        /* cannot set it aside: leave it alone; writes then fail instead of destroying it. Said once per file (L8) */
        int e = errno;
        static std::vector<std::string> told;
        static pthread_mutex_t told_lock = PTHREAD_MUTEX_INITIALIZER;
        tt::ScopedLock g(told_lock);
        for (const std::string &t : told) if (t == path) return;
        told.push_back(path);
        fprintf(stderr, "titania: credentials: %s %s and cannot be moved aside (%s); it is left as it is\n", path.c_str(), why, strerror(e));
        return;
    }
    fprintf(stderr, "titania: credentials: %s %s; kept as %s, saved credentials start empty\n", path.c_str(), why, bad.c_str());
    tt_log("credentials: %s %s; kept as %s\n", path.c_str(), why, bad.c_str());
}
/* file: "TTCR" | nonce[12] | tag[16] | AES-256-GCM(u32 count, {u32 len, record}...), header authenticated.
 * false: the store cannot be used (no key, or an unreadable file that could not be set aside) */
bool file_load(const std::string &path, std::vector<cred_rec> *out)
{
    out->clear();
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT;
    std::string data; char buf[65536]; ssize_t k;
    while ((k = read(fd, buf, sizeof buf)) > 0) data.append(buf, (size_t)k);
    close(fd);
    if (data.empty()) return true;
    if (data.size() < 32 || memcmp(data.data(), "TTCR", 4)) { file_set_aside(path, "is not a credential store"); return access(path.c_str(), F_OK) != 0; }
    const unsigned char *nonce = (const unsigned char *)data.data() + 4, *tag = nonce + 12, *ct = tag + 16;
    size_t clen = data.size() - 32;
    std::string plain(clen, '\0');
    auto decrypt = [&](const unsigned char *key) {
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0, l2 = 0;
        int ok = EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) && EVP_DecryptUpdate(c, NULL, &l, (const unsigned char *)data.data(), 4) &&
                 EVP_DecryptUpdate(c, (unsigned char *)plain.data(), &l, ct, (int)clen) &&
                 EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) && EVP_DecryptFinal_ex(c, (unsigned char *)plain.data() + l, &l2);
        EVP_CIPHER_CTX_free(c);
        return ok;
    };
    unsigned char key[32], fresh[32];
    if (!tt_dpapi_key(key)) return false;
    int ok = decrypt(key);
    /* L7: our key may be stale (dpapi.key replaced while we ran, and the store rewritten with the new one): read it
     * again before calling the store unreadable, or two processes set each other's stores aside in turn */
    if (!ok && tt_dpapi_key(fresh, true) && memcmp(fresh, key, 32)) ok = decrypt(fresh);
    OPENSSL_cleanse(key, sizeof key); OPENSSL_cleanse(fresh, sizeof fresh);
    /* not ours (a file from an earlier prefix at the same place, a lost dpapi.key, or damaged): set aside, start over,
     * as an unreadable store must not make every later CredWrite fail */
    if (!ok) { file_set_aside(path, "does not decrypt with this prefix's key (dpapi.key)"); return access(path.c_str(), F_OK) != 0; }
    reader rd{plain.data(), plain.size()};
    uint32_t count = rd.u32();
    for (uint32_t i = 0; i < count && rd.ok; i++) {
        uint32_t len = rd.u32();
        if (!rd.need(len)) break;
        cred_rec r;
        if (deserialize(rd.p, len, &r)) out->push_back(r);
        rd.p += len; rd.n -= len;
    }
    OPENSSL_cleanse(plain.data(), plain.size());
    return true;
}
bool rand_bytes(void *buf, size_t len)
{
    unsigned char *p = (unsigned char *)buf;
    while (len > 0) {
        ssize_t n = getrandom(p, len, 0);
        if (n < 0) { if (errno == EINTR) continue; return false; }
        if (n == 0) return false;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return true;
}
bool file_save(const std::string &path, const std::vector<cred_rec> &recs)
{
    std::string plain;
    put32(plain, (uint32_t)recs.size());
    for (const cred_rec &r : recs) {
        std::string s = serialize(r);
        put32(plain, (uint32_t)s.size());
        plain += s;
        OPENSSL_cleanse(s.data(), s.size());
    }
    unsigned char key[32];
    if (!tt_dpapi_key(key)) { OPENSSL_cleanse(plain.data(), plain.size()); return false; }
    std::string out(32 + plain.size(), '\0');
    memcpy(out.data(), "TTCR", 4);
    unsigned char *nonce = (unsigned char *)out.data() + 4, *tag = nonce + 12, *ct = tag + 16;
    if (!rand_bytes(nonce, 12)) { OPENSSL_cleanse(key, sizeof key); OPENSSL_cleanse(plain.data(), plain.size()); return false; }
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0;
    int ok = EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) && EVP_EncryptUpdate(c, NULL, &l, (const unsigned char *)out.data(), 4) &&
             EVP_EncryptUpdate(c, ct, &l, (const unsigned char *)plain.data(), (int)plain.size()) && EVP_EncryptFinal_ex(c, ct + l, &l) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(c);
    OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(plain.data(), plain.size());
    if (!ok) return false;
    std::string tmp;
    int fd = -1;
    for (int tries = 0; tries < 16; tries++) {
        uint64_t rnd = 0;
        if (!rand_bytes(&rnd, sizeof rnd)) return false;
        char sfx[32]; snprintf(sfx, sizeof sfx, ".tmp.%016llx", (unsigned long long)rnd);
        tmp = path + sfx;
        fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) break;
        if (errno != EEXIST) return false;
    }
    if (fd < 0) return false;
    size_t done = 0;
    bool w = true;
    while (done < out.size()) {
        ssize_t r = write(fd, out.data() + done, out.size() - done);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { w = false; break; }
        done += (size_t)r;
    }
    w = w && fsync(fd) == 0;
    if (close(fd) != 0) w = false;
    if (!w || rename(tmp.c_str(), path.c_str())) { unlink(tmp.c_str()); return false; }
    return true;
}
/* whole-file read-modify-write under an flock on "<file>.lock" (other Titania processes) */
struct file_lock {
    int fd;
    int err = 0;
    bool locked = false;
    explicit file_lock(const std::string &path)
    {
        fd = open((path + ".lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd < 0) { err = errno; return; }
        int r;
        do r = flock(fd, LOCK_EX); while (r < 0 && errno == EINTR);
        if (r == 0) locked = true;
        else err = errno;
    }
    ~file_lock() { if (fd >= 0) close(fd); }
};

std::string prefix_root()
{
    char *rp = realpath(tt_prefix, NULL);
    std::string s = rp ? rp : tt_prefix;
    free(rp);
    return s;
}
std::string persistent_file() { return std::string(tt_prefix) + "/credentials.dat"; }
std::string session_file()
{
    const char *rt = getenv("XDG_RUNTIME_DIR");
    std::string dir = rt && *rt ? rt : "";
    if (dir.empty()) {
        char t[PATH_MAX];
        dir = tt_tmp_private_dir("titania", t, sizeof t) ? t : "/nonexistent/titania";
    }
    /* FNV-1a of the prefix root and its key: a prefix recreated at the same path gets a new file */
    uint64_t h = 1469598103934665603ull;
    for (unsigned char ch : prefix_root()) { h ^= ch; h *= 1099511628211ull; }
    unsigned char key[32];
    if (tt_dpapi_key(key)) for (unsigned char ch : key) { h ^= ch; h *= 1099511628211ull; }
    OPENSSL_cleanse(key, sizeof key);
    char name[64]; snprintf(name, sizeof name, "/titania-credentials-%016llx", (unsigned long long)h);
    return dir + name;
}

/* ------------------------------------------------------------------ Secret Service (libsecret) */

typedef struct { uint32_t domain; int code; char *message; } GError_;
typedef struct GList_ { void *data; GList_ *next, *prev; } GList_;
typedef struct { const char *name; int type; } SecretSchemaAttribute_;
typedef struct { const char *name; int flags; SecretSchemaAttribute_ attributes[32]; int reserved; void *reserved1[7]; } SecretSchema_;

struct secret_lib {
    void *(*hash_new)(unsigned (*)(const void *), int (*)(const void *, const void *));
    int (*hash_insert)(void *, void *, void *);
    void (*hash_unref)(void *);
    unsigned (*str_hash)(const void *);
    int (*str_equal)(const void *, const void *);
    void (*list_free_full)(GList_ *, void (*)(void *));
    void (*object_unref)(void *);
    void (*error_free)(GError_ *);
    void *(*service_get_sync)(int, void *, GError_ **);
    int (*storev_binary_sync)(const SecretSchema_ *, void *, const char *, const char *, void *, void *, GError_ **);
    void *(*value_new)(const char *, ssize_t, const char *);
    void (*value_unref)(void *);
    const char *(*value_get)(void *, size_t *);
    int (*clearv_sync)(const SecretSchema_ *, void *, void *, GError_ **);
    GList_ *(*searchv_sync)(const SecretSchema_ *, void *, int, void *, GError_ **);
    void *(*retrieve_secret_sync)(void *, void *, GError_ **);
};
secret_lib ss;
const SecretSchema_ schema = { "org.titania.Credential", 0, { { "prefix", 0 }, { "key", 0 }, { "target", 0 }, { NULL, 0 } }, 0, { 0 } };
enum backend_kind { BK_UNKNOWN, BK_FILE, BK_SECRET };
int backend = BK_UNKNOWN;
pthread_mutex_t cred_lock = PTHREAD_MUTEX_INITIALIZER;

void ss_error(const char *what, GError_ *e)
{
    tt_log("credentials: Secret Service %s failed: %s\n", what, e && e->message ? e->message : "?");
    if (e) ss.error_free(e);
}
bool ss_load()
{
    void *h = dlopen("libsecret-1.so.0", RTLD_NOW | RTLD_LOCAL);
    if (!h) return false;
#define SYM(f, n) if (!(*(void **)&ss.f = dlsym(h, n))) { TT_TRACE("credentials: libsecret lacks %s\n", n); return false; }
    SYM(hash_new, "g_hash_table_new") SYM(hash_insert, "g_hash_table_insert") SYM(hash_unref, "g_hash_table_unref")
    SYM(str_hash, "g_str_hash") SYM(str_equal, "g_str_equal") SYM(list_free_full, "g_list_free_full")
    SYM(object_unref, "g_object_unref") SYM(error_free, "g_error_free") SYM(service_get_sync, "secret_service_get_sync")
    SYM(storev_binary_sync, "secret_password_storev_binary_sync") SYM(value_new, "secret_value_new")
    SYM(value_unref, "secret_value_unref") SYM(value_get, "secret_value_get") SYM(clearv_sync, "secret_password_clearv_sync")
    SYM(searchv_sync, "secret_password_searchv_sync") SYM(retrieve_secret_sync, "secret_retrievable_retrieve_secret_sync")
#undef SYM
    return true;
}
/* decided once: TITANIA_CREDENTIALS, else whether a Secret Service answers (it may be D-Bus activated) */
int choose_backend()
{
    if (backend != BK_UNKNOWN) return backend;
    const char *env = getenv("TITANIA_CREDENTIALS");
    bool force_ss = env && !strcmp(env, "secret-service");
    if (env && !strcmp(env, "file")) return backend = BK_FILE;
    const char *bus = getenv("DBUS_SESSION_BUS_ADDRESS"), *rt = getenv("XDG_RUNTIME_DIR");
    bool have_bus = (bus && *bus) || (rt && *rt && access((std::string(rt) + "/bus").c_str(), F_OK) == 0);
    /* without a bus GLib would try X11 autolaunch (dbus-launch): never */
    if (have_bus && ss_load()) {
        GError_ *e = NULL;
        void *svc = ss.service_get_sync(2 /* SECRET_SERVICE_OPEN_SESSION */, NULL, &e);
        if (svc) { ss.object_unref(svc); TT_TRACE("credentials: Secret Service\n"); return backend = BK_SECRET; }
        TT_TRACE("credentials: no Secret Service (%s)\n", e && e->message ? e->message : "?");
        if (e) ss.error_free(e);
    }
    if (force_ss) { tt_log("credentials: TITANIA_CREDENTIALS=secret-service but no Secret Service answers\n"); return backend = BK_UNKNOWN; }
    TT_TRACE("credentials: file store %s\n", persistent_file().c_str());
    return backend = BK_FILE;
}
struct attrs_table {
    void *h; std::string prefix, key, target;
    attrs_table() : h(ss.hash_new(ss.str_hash, ss.str_equal)), prefix(prefix_root()) { ss.hash_insert(h, (void *)"prefix", (void *)prefix.c_str()); }
    ~attrs_table() { ss.hash_unref(h); }
    void set_key(const std::string &k) { key = k; ss.hash_insert(h, (void *)"key", (void *)key.c_str()); }
    void set_target(const std::string &t) { target = t; ss.hash_insert(h, (void *)"target", (void *)target.c_str()); }
};
/* false: the service failed (not: nothing found) */
bool ss_list(const std::string *key, std::vector<cred_rec> *out)
{
    attrs_table a;
    if (key) a.set_key(*key);
    GError_ *e = NULL;
    GList_ *l = ss.searchv_sync(&schema, a.h, 1 | 2 | 4 /* ALL | UNLOCK | LOAD_SECRETS */, NULL, &e);
    if (e) { ss_error("search", e); if (l) ss.list_free_full(l, ss.object_unref); return false; }
    for (GList_ *i = l; i; i = i->next) {
        GError_ *e2 = NULL;
        void *v = ss.retrieve_secret_sync(i->data, NULL, &e2);
        if (!v) { ss_error("read", e2); continue; }
        size_t n = 0; const char *p = ss.value_get(v, &n);
        cred_rec r;
        if (p && deserialize(p, n, &r)) out->push_back(r);
        ss.value_unref(v);
    }
    if (l) ss.list_free_full(l, ss.object_unref);
    return true;
}
bool ss_delete(const std::string &key)
{
    attrs_table a; a.set_key(key);
    GError_ *e = NULL;
    ss.clearv_sync(&schema, a.h, NULL, &e);
    if (e) { ss_error("delete", e); return false; }
    return true;
}
bool ss_store(const cred_rec &r)
{
    attrs_table a; a.set_key(key_of(r.type, r.target));
    char *t = tt_w2u(r.target.data(), (int)r.target.size());
    a.set_target(t ? t : ""); free(t);
    std::string data = serialize(r);
    void *v = ss.value_new(data.data(), (ssize_t)data.size(), "application/octet-stream");
    std::string label = "Titania: " + a.target;
    GError_ *e = NULL;
    int ok = ss.storev_binary_sync(&schema, a.h, NULL /* default collection */, label.c_str(), v, NULL, &e);
    ss.value_unref(v);
    OPENSSL_cleanse(data.data(), data.size());
    if (!ok) { ss_error("store", e); return false; }
    return true;
}

/* ------------------------------------------------------------------ the store, both backends */

/* Every credential visible to this prefix: session first, then the persistent store. On failure
 * sets *err (ERROR_NO_SUCH_LOGON_SESSION: the credential manager is unavailable, as on Windows). */
bool store_list(const std::string *key, std::vector<cred_rec> *out, DWORD *err)
{
    out->clear();
    int b = choose_backend();
    if (b == BK_UNKNOWN) { *err = ERROR_NO_SUCH_LOGON_SESSION_; return false; }
    std::vector<cred_rec> s;
    std::string sf = session_file();
    { file_lock fl(sf); file_load(sf, &s); }
    std::string pf = persistent_file();
    std::vector<cred_rec> p;
    { file_lock fl(pf); file_load(pf, &p); }   /* also read with the Secret Service: credentials saved before it was available */
    if (b == BK_SECRET) {
        std::vector<cred_rec> q;
        if (!ss_list(key, &q)) { *err = ERROR_NO_SUCH_LOGON_SESSION_; return false; }
        p.insert(p.begin(), q.begin(), q.end());
    }
    for (std::vector<cred_rec> *v : { &s, &p })
        for (cred_rec &r : *v) {
            if (key && key_of(r.type, r.target) != *key) continue;
            bool dup = false;
            for (const cred_rec &o : *out) if (o.type == r.type && target_eq(o.target, r.target)) { dup = true; break; }
            if (!dup) out->push_back(r);
        }
    return true;
}
bool file_remove(const std::string &path, const std::string &key, bool *found)
{
    file_lock fl(path);
    if (!fl.locked) return fl.fd < 0 && fl.err == ENOENT;
    std::vector<cred_rec> v;
    if (!file_load(path, &v)) return false;
    size_t n = v.size();
    for (size_t i = v.size(); i-- > 0;) if (key_of(v[i].type, v[i].target) == key) { OPENSSL_cleanse(v[i].blob.data(), v[i].blob.size()); v.erase(v.begin() + (long)i); }
    bool ok = true;
    if (v.size() != n) {
        *found = true;
        ok = file_save(path, v);
    }
    for (cred_rec &x : v) OPENSSL_cleanse(x.blob.data(), x.blob.size());
    return ok;
}
bool store_delete(const std::string &key, bool *found, DWORD *err)
{
    *found = false;
    int b = choose_backend();
    if (b == BK_UNKNOWN) { *err = ERROR_NO_SUCH_LOGON_SESSION_; return false; }
    if (b == BK_SECRET) {
        std::vector<cred_rec> q;
        if (!ss_list(&key, &q)) { *err = ERROR_NO_SUCH_LOGON_SESSION_; return false; }
        bool had = !q.empty();
        for (cred_rec &x : q) OPENSSL_cleanse(x.blob.data(), x.blob.size());
        if (had) { if (!ss_delete(key)) { *err = ERROR_NO_SUCH_LOGON_SESSION_; return false; } *found = true; }
    }
    if (!file_remove(session_file(), key, found) || !file_remove(persistent_file(), key, found)) { *err = ERROR_NO_SUCH_LOGON_SESSION_; return false; }
    return true;
}
bool store_put(const cred_rec &r, DWORD *err)
{
    int b = choose_backend();
    if (b == BK_UNKNOWN) { *err = ERROR_NO_SUCH_LOGON_SESSION_; return false; }
    std::string key = key_of(r.type, r.target);
    bool ok;
    if (r.persist == CRED_PERSIST_SESSION || b == BK_FILE) {
        std::string dst = r.persist == CRED_PERSIST_SESSION ? session_file() : persistent_file();
        std::string other = r.persist == CRED_PERSIST_SESSION ? persistent_file() : session_file();
        /* replace+save atomically under one lock so a crash or concurrent reader never sees the credential vanish */
        {
            file_lock fl(dst);
            std::vector<cred_rec> v;
            ok = fl.locked && file_load(dst, &v);   /* (an unreadable store that stays in place is never overwritten) */
            if (ok) {
                for (size_t i = v.size(); i-- > 0;)
                    if (key_of(v[i].type, v[i].target) == key) { OPENSSL_cleanse(v[i].blob.data(), v[i].blob.size()); v.erase(v.begin() + (long)i); }
                v.push_back(r);
                ok = file_save(dst, v);
            }
            for (cred_rec &x : v) OPENSSL_cleanse(x.blob.data(), x.blob.size());
        }
        if (ok) {
            bool found = false;
            if (!file_remove(other, key, &found)) ok = false;
            if (ok && b == BK_SECRET) {
                std::vector<cred_rec> q;
                if (!ss_list(&key, &q)) ok = false;
                else {
                    bool had = !q.empty();
                    for (cred_rec &x : q) OPENSSL_cleanse(x.blob.data(), x.blob.size());
                    if (had && !ss_delete(key)) ok = false;
                }
            }
        }
    } else {
        ok = ss_delete(key) && ss_store(r);
        if (ok) {
            bool found = false;
            if (!file_remove(session_file(), key, &found) || !file_remove(persistent_file(), key, &found)) ok = false;
        }
    }
    if (!ok) *err = ERROR_NO_SUCH_LOGON_SESSION_;
    return ok;
}

/* ------------------------------------------------------------------ API helpers */

bool valid_type(DWORD t) { return t >= CRED_TYPE_GENERIC && t < CRED_TYPE_MAXIMUM; }
bool domain_type(DWORD t) { return t == CRED_TYPE_DOMAIN_PASSWORD || t == CRED_TYPE_DOMAIN_CERTIFICATE || t == CRED_TYPE_DOMAIN_VISIBLE_PASSWORD || t == CRED_TYPE_DOMAIN_EXTENDED; }
/* LSA keeps these from applications: CredRead/CredEnumerate return no blob */
bool hidden_blob(DWORD t) { return t == CRED_TYPE_DOMAIN_PASSWORD || t == CRED_TYPE_DOMAIN_CERTIFICATE || t == CRED_TYPE_DOMAIN_EXTENDED; }
bool has_char(const wstr &s, WCHAR c) { for (WCHAR x : s) if (x == c) return true; return false; }
uint64_t now_ft() { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); return (uint64_t)ts.tv_sec * 10000000ull + (uint64_t)ts.tv_nsec / 100 + 116444736000000000ull; }

/* Windows' checks, in its order of precedence; 0 = valid */
DWORD validate(const cred_rec &r, DWORD flags)
{
    if (flags & ~CRED_PRESERVE_CREDENTIAL_BLOB) return ERROR_INVALID_FLAGS;
    if (!valid_type(r.type)) return ERROR_INVALID_PARAMETER;
    if (r.flags & ~(DWORD)(CRED_FLAGS_PROMPT_NOW | CRED_FLAGS_USERNAME_TARGET)) return ERROR_INVALID_PARAMETER;
    if (r.persist < CRED_PERSIST_SESSION || r.persist > CRED_PERSIST_ENTERPRISE) return ERROR_INVALID_PARAMETER;
    size_t maxt = domain_type(r.type) ? CRED_MAX_DOMAIN_TARGET_NAME_LENGTH : CRED_MAX_GENERIC_TARGET_NAME_LENGTH;
    if (r.target.empty() || r.target.size() > maxt) return ERROR_INVALID_PARAMETER;
    if (r.comment.set && r.comment.s.size() > CRED_MAX_STRING_LENGTH) return ERROR_INVALID_PARAMETER;
    if (r.alias.set && r.alias.s.size() > CRED_MAX_STRING_LENGTH) return ERROR_INVALID_PARAMETER;
    if (r.user.set && r.user.s.size() > CRED_MAX_USERNAME_LENGTH) return ERROR_INVALID_PARAMETER;
    if (r.blob.size() > CRED_MAX_CREDENTIAL_BLOB_SIZE) return ERROR_INVALID_PARAMETER;
    if (r.attrs.size() > CRED_MAX_ATTRIBUTES) return ERROR_INVALID_PARAMETER;
    for (const cred_attr &a : r.attrs)
        if (a.keyword.empty() || a.keyword.size() > CRED_MAX_STRING_LENGTH || a.value.size() > CRED_MAX_VALUE_SIZE) return ERROR_INVALID_PARAMETER;
    if ((r.flags & CRED_FLAGS_USERNAME_TARGET) && (!r.user.set || !target_eq(r.user.s, r.target))) return ERROR_INVALID_PARAMETER;
    if (domain_type(r.type)) {
        /* domain credentials name an account; an enterprise one must say which domain */
        if (!r.user.set || r.user.s.empty()) return ERROR_BAD_USERNAME_;
        if (r.persist == CRED_PERSIST_ENTERPRISE && r.type != CRED_TYPE_DOMAIN_CERTIFICATE && !has_char(r.user.s, '\\') && !has_char(r.user.s, '@'))
            return ERROR_BAD_USERNAME_;
    }
    return 0;
}

/* the output: one allocation (freed by CredFree) holding the structure and everything it points at */
template <class C> struct out_str {
    static size_t size(const wstr &s);
    static C *put(char *&p, const wstr &s);
};
template <> size_t out_str<WCHAR>::size(const wstr &s) { return (s.size() + 1) * 2; }
template <> WCHAR *out_str<WCHAR>::put(char *&p, const wstr &s)
{
    WCHAR *d = (WCHAR *)p; memcpy(d, s.data(), s.size() * 2); d[s.size()] = 0; p += (s.size() + 1) * 2; return d;
}
template <> size_t out_str<char>::size(const wstr &s) { int n = tt_utf16_to_acp(s.data(), (int)s.size(), NULL, 0); return (size_t)(n > 0 ? n : 0) + 1; }
template <> char *out_str<char>::put(char *&p, const wstr &s)
{
    int n = s.empty() ? 0 : tt_utf16_to_acp(s.data(), (int)s.size(), p, 1 << 30);
    if (n < 0) n = 0;
    char *d = p; d[n] = 0; p += n + 1; return d;
}
size_t align8(size_t n) { return (n + 7) & ~(size_t)7; }
template <class C> size_t align_c(size_t n) { return (n + alignof(C) - 1) & ~(alignof(C) - 1); }
template <class C> size_t out_size(const cred_rec &r)
{
    size_t n = align8(sizeof(CREDENTIAL_<C>)) + align8(r.attrs.size() * sizeof(CRED_ATTRIBUTE_<C>));
    n += out_str<C>::size(r.target);
    if (r.comment.set) n += out_str<C>::size(r.comment.s);
    if (r.alias.set) n += out_str<C>::size(r.alias.s);
    if (r.user.set) n += out_str<C>::size(r.user.s);
    if (!hidden_blob(r.type)) n += r.blob.size();
    for (const cred_attr &a : r.attrs) { n = align_c<C>(n); n += out_str<C>::size(a.keyword) + a.value.size(); }
    return align8(n);
}
template <class C> CREDENTIAL_<C> *out_fill(const cred_rec &r, char *base)
{
    CREDENTIAL_<C> *c = (CREDENTIAL_<C> *)base;
    memset(c, 0, sizeof *c);
    char *p = base + align8(sizeof *c);
    c->Flags = r.flags; c->Type = r.type; c->Persist = r.persist;
    c->LastWritten.dwLowDateTime = (DWORD)r.written; c->LastWritten.dwHighDateTime = (DWORD)(r.written >> 32);
    c->AttributeCount = (DWORD)r.attrs.size();
    if (!r.attrs.empty()) { c->Attributes = (CRED_ATTRIBUTE_<C> *)p; p += align8(r.attrs.size() * sizeof(CRED_ATTRIBUTE_<C>)); }
    c->TargetName = out_str<C>::put(p, r.target);
    if (r.comment.set) c->Comment = out_str<C>::put(p, r.comment.s);
    if (r.alias.set) c->TargetAlias = out_str<C>::put(p, r.alias.s);
    if (r.user.set) c->UserName = out_str<C>::put(p, r.user.s);
    if (!hidden_blob(r.type) && !r.blob.empty()) { c->CredentialBlob = (BYTE *)p; c->CredentialBlobSize = (DWORD)r.blob.size(); memcpy(p, r.blob.data(), r.blob.size()); p += r.blob.size(); }
    for (size_t i = 0; i < r.attrs.size(); i++) {
        /* keep WCHAR keywords 2-byte aligned after odd-sized CredentialBlob or Value payloads */
        size_t off = align_c<C>((size_t)(p - base));
        if (base + off > p) { memset(p, 0, (size_t)(base + off - p)); p = base + off; }
        CRED_ATTRIBUTE_<C> &a = c->Attributes[i];
        a.Keyword = out_str<C>::put(p, r.attrs[i].keyword); a.Flags = r.attrs[i].flags;
        a.ValueSize = (DWORD)r.attrs[i].value.size(); a.Value = a.ValueSize ? (BYTE *)p : NULL;
        memcpy(p, r.attrs[i].value.data(), a.ValueSize); p += a.ValueSize;
    }
    return c;
}

/* A input -> the record (UTF-16 strings; A strings are in the ANSI code page) */
wstr from_a(const char *s) { wstr r; if (!s) return r; int n = tt_acp_to_utf16(s, -1, NULL, 0); if (n > 0) { r.resize((size_t)n); tt_acp_to_utf16(s, -1, r.data(), n); while (!r.empty() && !r.back()) r.pop_back(); } return r; }
ostr ofrom_a(const char *s) { ostr o; if (s) { o.set = true; o.s = from_a(s); } return o; }
wstr in_str(const WCHAR *s) { return wcopy(s); }
wstr in_str(const char *s) { return from_a(s); }
ostr in_ostr(const WCHAR *s) { return ocopy(s); }
ostr in_ostr(const char *s) { return ofrom_a(s); }

template <class C> BOOL cred_write(const CREDENTIAL_<C> *in, DWORD flags)
{
    if (!in || !in->TargetName) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    cred_rec r;
    r.flags = in->Flags; r.type = in->Type; r.persist = in->Persist;
    r.target = in_str(in->TargetName); r.comment = in_ostr(in->Comment); r.alias = in_ostr(in->TargetAlias); r.user = in_ostr(in->UserName);
    if (in->CredentialBlobSize && !in->CredentialBlob) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (in->CredentialBlobSize > CRED_MAX_CREDENTIAL_BLOB_SIZE) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (in->CredentialBlobSize) r.blob.assign((const char *)in->CredentialBlob, in->CredentialBlobSize);
    if (in->AttributeCount > CRED_MAX_ATTRIBUTES || (in->AttributeCount && !in->Attributes)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    for (DWORD i = 0; i < in->AttributeCount; i++) {
        const CRED_ATTRIBUTE_<C> &a = in->Attributes[i];
        if (!a.Keyword || a.ValueSize > CRED_MAX_VALUE_SIZE || (a.ValueSize && !a.Value)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        cred_attr x; x.keyword = in_str(a.Keyword); x.flags = a.Flags;
        if (a.ValueSize) x.value.assign((const char *)a.Value, a.ValueSize);
        r.attrs.push_back(x);
    }
    if (DWORD e = validate(r, flags)) { tt_set_last_error(e); return FALSE; }
    r.written = now_ft();
    tt::ScopedLock l(cred_lock);
    DWORD err = 0;
    if (flags & CRED_PRESERVE_CREDENTIAL_BLOB) {
        std::vector<cred_rec> old;
        std::string key = key_of(r.type, r.target);
        if (!store_list(&key, &old, &err)) { tt_set_last_error(err); return FALSE; }
        r.blob = old.empty() ? std::string() : old[0].blob;
    }
    if (!store_put(r, &err)) { tt_set_last_error(err); return FALSE; }
    OPENSSL_cleanse(r.blob.data(), r.blob.size());
    tt_set_last_error(0);
    return TRUE;
}
template <class C> BOOL cred_read(const C *target, DWORD type, DWORD flags, CREDENTIAL_<C> **out)
{
    if (!target || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!valid_type(type)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    std::string key = key_of(type, in_str(target));
    tt::ScopedLock l(cred_lock);
    std::vector<cred_rec> v; DWORD err = 0;
    if (!store_list(&key, &v, &err)) { tt_set_last_error(err); return FALSE; }
    if (v.empty()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    char *b = (char *)malloc(out_size<C>(v[0]));
    if (!b) { tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
    *out = out_fill<C>(v[0], b);
    for (cred_rec &r : v) OPENSSL_cleanse(r.blob.data(), r.blob.size());
    return TRUE;
}
template <class C> BOOL cred_delete(const C *target, DWORD type, DWORD flags)
{
    if (!target) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!valid_type(type)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    tt::ScopedLock l(cred_lock);
    bool found = false; DWORD err = 0;
    if (!store_delete(key_of(type, in_str(target)), &found, &err)) { tt_set_last_error(err); return FALSE; }
    if (!found) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    return TRUE;
}
/* Filter: a target name, or a prefix followed by '*'; case-insensitive */
bool filter_match(const wstr &f, const wstr &t)
{
    if (!f.empty() && f.back() == '*') {
        size_t n = f.size() - 1;
        if (t.size() < n) return false;
        for (size_t i = 0; i < n; i++) if (upcase(f[i]) != upcase(t[i])) return false;
        return true;
    }
    return target_eq(f, t);
}
template <class C> BOOL cred_enumerate(const C *filter, DWORD flags, DWORD *count, CREDENTIAL_<C> ***out)
{
    if (flags & ~(DWORD)CRED_ENUMERATE_ALL_CREDENTIALS) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    if (!count || !out || ((flags & CRED_ENUMERATE_ALL_CREDENTIALS) && filter)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *count = 0; *out = NULL;
    wstr f; if (filter) f = in_str(filter);
    tt::ScopedLock l(cred_lock);
    std::vector<cred_rec> all, v; DWORD err = 0;
    if (!store_list(NULL, &all, &err)) { tt_set_last_error(err); return FALSE; }
    for (cred_rec &r : all) if (!filter || filter_match(f, r.target)) v.push_back(r);
    if (v.empty()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    size_t total = align8(v.size() * sizeof(void *));
    for (const cred_rec &r : v) total += out_size<C>(r);
    char *b = (char *)malloc(total);
    if (!b) { tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
    CREDENTIAL_<C> **arr = (CREDENTIAL_<C> **)b;
    char *p = b + align8(v.size() * sizeof(void *));
    for (size_t i = 0; i < v.size(); i++) { arr[i] = out_fill<C>(v[i], p); p += out_size<C>(v[i]); }
    for (cred_rec &r : all) OPENSSL_cleanse(r.blob.data(), r.blob.size());
    for (cred_rec &r : v) OPENSSL_cleanse(r.blob.data(), r.blob.size());
    *count = (DWORD)v.size(); *out = arr;
    return TRUE;
}
}

static WINAPI BOOL tt_CredWriteW(CREDENTIALW_ *c, DWORD flags) { return cred_write<WCHAR>(c, flags); }
static WINAPI BOOL tt_CredWriteA(CREDENTIALA_ *c, DWORD flags) { return cred_write<char>(c, flags); }
static WINAPI BOOL tt_CredReadW(const WCHAR *t, DWORD type, DWORD flags, CREDENTIALW_ **out) { return cred_read<WCHAR>(t, type, flags, out); }
static WINAPI BOOL tt_CredReadA(const char *t, DWORD type, DWORD flags, CREDENTIALA_ **out) { return cred_read<char>(t, type, flags, out); }
static WINAPI BOOL tt_CredDeleteW(const WCHAR *t, DWORD type, DWORD flags) { return cred_delete<WCHAR>(t, type, flags); }
static WINAPI BOOL tt_CredDeleteA(const char *t, DWORD type, DWORD flags) { return cred_delete<char>(t, type, flags); }
static WINAPI BOOL tt_CredEnumerateW(const WCHAR *f, DWORD flags, DWORD *n, CREDENTIALW_ ***out) { return cred_enumerate<WCHAR>(f, flags, n, out); }
static WINAPI BOOL tt_CredEnumerateA(const char *f, DWORD flags, DWORD *n, CREDENTIALA_ ***out) { return cred_enumerate<char>(f, flags, n, out); }
static WINAPI void tt_CredFree(void *p) { free(p); }
/* the most persistent Persist each type allows: a standalone (non-domain) Windows 10/11 machine */
static WINAPI BOOL tt_CredGetSessionTypes(DWORD n, DWORD *persist)
{
    static const DWORD max[CRED_TYPE_MAXIMUM] = { CRED_PERSIST_NONE, CRED_PERSIST_ENTERPRISE, CRED_PERSIST_ENTERPRISE, CRED_PERSIST_LOCAL_MACHINE,
                                                  CRED_PERSIST_ENTERPRISE, CRED_PERSIST_LOCAL_MACHINE, CRED_PERSIST_ENTERPRISE };
    if (n && !persist) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    for (DWORD i = 0; i < n; i++) persist[i] = i < CRED_TYPE_MAXIMUM ? max[i] : (DWORD)CRED_PERSIST_NONE;
    return TRUE;
}

TT_EXPORTS("advapi32", credman,
    TT_X(CredWriteW), TT_X(CredWriteA), TT_X(CredReadW), TT_X(CredReadA), TT_X(CredDeleteW), TT_X(CredDeleteA),
    TT_X(CredEnumerateW), TT_X(CredEnumerateA), TT_X(CredFree), TT_X(CredGetSessionTypes))
