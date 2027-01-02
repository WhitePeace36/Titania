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
 * as Windows reports them (ERROR_NOT_FOUND, ERROR_BAD_USERNAME, ERROR_INVALID_PARAMETER, ...).
 */
#include "titania.h"
#include "util/fd_io.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/unwind_undo.h"
#include "util/filetime.h"
#include "util/flock_ns.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/random.h"
#include "util/str_conv.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "nls.h"
#include <dirent.h>
#include <memory>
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
#include "util/fnv1a.h"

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

locale_t utf8_locale()
{
    static locale_t l;
    if (!__atomic_load_n(&l, __ATOMIC_ACQUIRE)) {
        locale_t n = newlocale(LC_CTYPE_MASK, "C.UTF-8", (locale_t)0);
        if (n) { locale_t z = (locale_t)0; if (!__atomic_compare_exchange_n(&l, &z, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) freelocale(n); }
    }
    return l;
}
/* Secret Service items are indexed by a key folded with glibc's table, also the ones earlier versions stored: it stays
 * the index, and what it finds is compared by key_of. */
WCHAR ss_upcase(WCHAR c)
{
    if (c < 0x80) return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 32) : c;
    locale_t l = utf8_locale();
    if (!l || (c >= 0xD800 && c < 0xE000)) return c;
    wint_t r = towupper_l(c, l);
    return r <= 0xFFFF ? (WCHAR)r : c;
}
WCHAR upcase(WCHAR c) { return tt_upcase16(c); }
bool try_str_append(std::string &s, const char *p, size_t n)
{
    size_t tot = 0;
    if (!tt::checked_add(s.size(), n, &tot) || !tt::try_str_reserve(s, tot)) return false;
    s.append(p, n);
    return true;
}
bool try_str_append(std::string &s, const char *p) { return try_str_append(s, p, strlen(p)); }
bool try_str_append(std::string &s, const std::string &o) { return try_str_append(s, o.data(), o.size()); }
bool try_str_assign(std::string &s, const char *p, size_t n)
{
    s.clear();
    return try_str_append(s, p, n);
}
bool try_str_assign(std::string &s, const char *p) { return try_str_assign(s, p, strlen(p)); }
/* the lookup key: type and upper-cased target name, as UTF-8 */
bool key_of(DWORD type, const wstr &target, std::string *out)
{
    wstr up;
    if (!tt::try_vec_grow(up, target.size())) return false;
    up.resize(target.size());
    for (size_t i = 0; i < target.size(); i++) up[i] = upcase(target[i]);
    char *u = up.empty() ? nullptr : tt_w2u(up.data(), (int)up.size());
    if (!up.empty() && !u) return false;
    char pfx[24];
    int pn = snprintf(pfx, sizeof pfx, "%u:", (unsigned)type);
    size_t ulen = u ? strlen(u) : 0;
    size_t tot = 0;
    out->clear();
    if (pn < 0 || !tt::checked_add((size_t)pn, ulen, &tot) || !tt::try_str_reserve(*out, tot)) {
        free(u);
        return false;
    }
    out->append(pfx, (size_t)pn);
    if (ulen) out->append(u, ulen);
    free(u);
    return true;
}
bool target_eq(const wstr &a, const wstr &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) if (upcase(a[i]) != upcase(b[i])) return false;
    return true;
}

bool ss_key(const std::string &key, std::string *out)
{
    out->clear();
    if (key.empty()) return true;
    WCHAR *w = tt_u2w(key.c_str(), -1);
    if (!w) return false;
    for (WCHAR *p = w; *p; p++) *p = ss_upcase(*p);
    char *u = tt_w2u(w, -1);
    free(w);
    if (!u) return false;
    bool ok = try_str_assign(*out, u);
    free(u);
    return ok;
}

/* serialisation: u32 fields, strings as u32 unit count (0xFFFFFFFF: NULL) + UTF-16LE units */
bool put32(tt::TryBuf &o, uint32_t v) { return o.append(&v, 4); }
bool put64(tt::TryBuf &o, uint64_t v) { return o.append(&v, 8); }
bool putw(tt::TryBuf &o, const wstr &s)
{
    size_t bytes = 0;
    return tt::checked_mul(s.size(), (size_t)2, &bytes) && put32(o, (uint32_t)s.size()) && o.append(s.data(), bytes);
}
bool puto(tt::TryBuf &o, const ostr &s) { return !s.set ? put32(o, 0xFFFFFFFFu) : putw(o, s.s); }
bool putb(tt::TryBuf &o, const std::string &b) { return put32(o, (uint32_t)b.size()) && o.append(b.data(), b.size()); }
bool serialize(const cred_rec &r, tt::TryBuf &o)
{
    o.clear();
    if (!put32(o, r.flags) || !put32(o, r.type) || !put32(o, r.persist) || !put64(o, r.written) ||
        !putw(o, r.target) || !puto(o, r.comment) || !puto(o, r.alias) || !puto(o, r.user) || !putb(o, r.blob) ||
        !put32(o, (uint32_t)r.attrs.size()))
        return false;
    for (const cred_attr &a : r.attrs)
        if (!putw(o, a.keyword) || !put32(o, a.flags) || !putb(o, a.value)) return false;
    return true;
}
struct reader {
    const char *p; size_t n; bool ok = true; bool oom = false;
    bool need(size_t k) { if (!ok || n < k) { ok = false; return false; } return true; }
    uint32_t u32() { uint32_t v = 0; if (need(4)) { memcpy(&v, p, 4); p += 4; n -= 4; } return v; }
    uint64_t u64() { uint64_t v = 0; if (need(8)) { memcpy(&v, p, 8); p += 8; n -= 8; } return v; }
    bool w(wstr *s, uint32_t len) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)len, sizeof(WCHAR), &bytes) || !need(bytes)) { ok = false; return false; }
        if (!tt::try_vec_grow(*s, len)) { ok = false; oom = true; return false; }
        s->resize(len);
        if (bytes) memcpy(s->data(), p, bytes);
        p += bytes; n -= bytes;
        return true;
    }
    wstr ws() { wstr s; w(&s, u32()); return s; }
    ostr os() { ostr o; uint32_t len = u32(); if (len != 0xFFFFFFFFu) { o.set = true; w(&o.s, len); } return o; }
    std::string b() {
        uint32_t len = u32(); std::string s;
        if (need(len)) {
            if (!tt::try_str_reserve(s, len)) { ok = false; oom = true; return s; }
            s.assign(p, len); p += len; n -= len;
        }
        return s;
    }
};
bool deserialize(const char *p, size_t n, cred_rec *r, bool *oom = nullptr)
{
    reader rd{p, n};
    r->flags = rd.u32(); r->type = rd.u32(); r->persist = rd.u32(); r->written = rd.u64();
    r->target = rd.ws(); r->comment = rd.os(); r->alias = rd.os(); r->user = rd.os(); r->blob = rd.b();
    uint32_t na = rd.u32();
    if (na > CRED_MAX_ATTRIBUTES) { if (oom && rd.oom) *oom = true; return false; }
    if (!tt::try_vec_grow(r->attrs, na)) { if (oom) *oom = true; return false; }
    for (uint32_t i = 0; i < na && rd.ok; i++) { cred_attr a; a.keyword = rd.ws(); a.flags = rd.u32(); a.value = rd.b(); r->attrs.push_back(std::move(a)); }
    if (oom && rd.oom) *oom = true;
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
    std::string bad;
    auto build_bad = [&](int suffix) -> bool {
        bad.clear();
        char suf[24] = {};
        if (suffix > 0) snprintf(suf, sizeof suf, "-%d", suffix);
        return try_str_append(bad, path) && try_str_append(bad, ".bad-") &&
               try_str_append(bad, stamp) && (!suffix || try_str_append(bad, suf));
    };
    if (!build_bad(0)) { bad.clear(); errno = ENOMEM; }
    bool hard_links = true;
    for (int n = 1; n < 100 && !bad.empty(); n++) {
        if (hard_links) {
            if (!link(path.c_str(), bad.c_str())) { unlink(path.c_str()); break; }   /* (never over an earlier copy) */
            if (errno != EEXIST) hard_links = false;
        }
        if (!hard_links) {   /* (no hard links there) never over an earlier copy either (L6); plain rename only without RENAME_NOREPLACE */
            if (!renameat2(AT_FDCWD, path.c_str(), AT_FDCWD, bad.c_str(), RENAME_NOREPLACE)) break;
            if (errno == EINVAL && !rename(path.c_str(), bad.c_str())) break;
            if (errno != EEXIST) { bad.clear(); break; }
        }
        if (!build_bad(n)) { bad.clear(); errno = ENOMEM; break; }
    }
    if (bad.empty() || !access(path.c_str(), F_OK)) {
        /* cannot set it aside: leave it alone; writes then fail instead of destroying it. Said once per file (L8) */
        int e = errno;
        static std::vector<std::string> told;
        static pthread_mutex_t told_lock = PTHREAD_MUTEX_INITIALIZER;
        std::string copy;
        bool have_copy = tt::try_str_reserve(copy, path.size());
        if (have_copy) copy = path;
        {
            tt::SysvScopedLock g(told_lock);
            for (const std::string &t : told) if (t == path) return;
            if (have_copy && tt::try_vec_grow(told, told.size() + 1u))
                told.push_back(std::move(copy));
        }
        fprintf(stderr, "titania: credentials: %s %s and cannot be moved aside (%s); it is left as it is\n", path.c_str(), why, strerror(e));
        return;
    }
    fprintf(stderr, "titania: credentials: %s %s; kept as %s, saved credentials start empty\n", path.c_str(), why, bad.c_str());
    tt_log("credentials: %s %s; kept as %s\n", path.c_str(), why, bad.c_str());
}
/* file: "TTCR" | nonce[12] | tag[16] | AES-256-GCM(u32 count, {u32 len, record}...), header authenticated.
 * false: the store cannot be used (no key, or an unreadable file that could not be set aside) */
bool file_load(const std::string &path, std::vector<cred_rec> *out, bool *oom = nullptr)
{
    out->clear();
    if (oom) *oom = false;
    int fd = tt_open_regular_ro(path.c_str());
    if (fd < 0) return errno == ENOENT;
    tt::TryBuf data;
    std::unique_ptr<char[]> buf(new (std::nothrow) char[65536]);
    if (!buf) { close(fd); if (oom) *oom = true; return false; }
    ssize_t k = 0;
    for (;;) {
        k = read(fd, buf.get(), 65536);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        if (!data.append(buf.get(), (size_t)k)) { close(fd); if (oom) *oom = true; return false; }
    }
    close(fd);
    if (k < 0) return false;   /* (not a damaged store to set aside) */
    if (data.empty()) return true;
    if (data.size() < 32 || memcmp(data.data(), "TTCR", 4)) { file_set_aside(path, "is not a credential store"); return access(path.c_str(), F_OK) != 0; }
    const unsigned char *nonce = (const unsigned char *)data.data() + 4, *tag = nonce + 12, *ct = tag + 16;
    size_t clen = data.size() - 32;
    tt::TryBuf plain;
    if (!plain.resize(clen)) { if (oom) *oom = true; return false; }
    auto decrypt = [&](const unsigned char *key) {
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0, l2 = 0;
        int ok = c && EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) && EVP_DecryptUpdate(c, NULL, &l, (const unsigned char *)data.data(), 4) &&
                 EVP_DecryptUpdate(c, (unsigned char *)plain.data(), &l, ct, (int)clen) &&
                 EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) && EVP_DecryptFinal_ex(c, (unsigned char *)plain.data() + l, &l2);
        EVP_CIPHER_CTX_free(c);
        return ok;
    };
    unsigned char key[32], fresh[32];
    if (!tt_dpapi_key(key)) { if (plain.size()) OPENSSL_cleanse(plain.data(), plain.size()); return false; }
    int ok = decrypt(key);
    /* L7: our key may be stale (dpapi.key replaced while we ran, and the store rewritten with the new one): read it
     * again before calling the store unreadable, or two processes set each other's stores aside in turn */
    if (!ok && tt_dpapi_key(fresh, true) && memcmp(fresh, key, 32)) ok = decrypt(fresh);
    OPENSSL_cleanse(key, sizeof key); OPENSSL_cleanse(fresh, sizeof fresh);
    /* not ours (a file from an earlier prefix at the same place, a lost dpapi.key, or damaged): set aside, start over,
     * as an unreadable store must not make every later CredWrite fail */
    if (!ok) { if (plain.size()) OPENSSL_cleanse(plain.data(), plain.size()); file_set_aside(path, "does not decrypt with this prefix's key (dpapi.key)"); return access(path.c_str(), F_OK) != 0; }
    reader rd{plain.data(), plain.size()};
    uint32_t count = rd.u32();
    bool loaded_ok = true;
    for (uint32_t i = 0; i < count && rd.ok; i++) {
        uint32_t len = rd.u32();
        if (!rd.need(len)) break;
        cred_rec r;
        bool d_oom = false;
        if (deserialize(rd.p, len, &r, &d_oom)) {
            if (!tt::try_vec_grow(*out, out->size() + 1u)) {
                OPENSSL_cleanse(r.blob.data(), r.blob.size());
                loaded_ok = false;
                if (oom) *oom = true;
                break;
            }
            out->push_back(std::move(r));
        } else if (d_oom) {
            OPENSSL_cleanse(r.blob.data(), r.blob.size());
            loaded_ok = false;
            if (oom) *oom = true;
            break;
        }
        rd.p += len; rd.n -= len;
    }
    if (plain.size()) OPENSSL_cleanse(plain.data(), plain.size());
    if (!loaded_ok) {
        for (cred_rec &x : *out) OPENSSL_cleanse(x.blob.data(), x.blob.size());
        out->clear();
    }
    return loaded_ok;
}
bool rand_bytes(void *buf, size_t len)
{
    return tt_getrandom_full(buf, len);
}
bool file_save(const std::string &path, const std::vector<cred_rec> &recs, const cred_rec *extra = nullptr)
{
    tt::TryBuf plain, s;
    auto cleanse_plain = [&]() {
        if (s.size()) OPENSSL_cleanse(s.data(), s.size());
        if (plain.size()) OPENSSL_cleanse(plain.data(), plain.size());
    };
    auto append_rec = [&](const cred_rec &r) -> bool {
        if (!serialize(r, s) || !put32(plain, (uint32_t)s.size()) || !plain.append(s.data(), s.size())) {
            if (s.size()) OPENSSL_cleanse(s.data(), s.size());
            return false;
        }
        if (s.size()) OPENSSL_cleanse(s.data(), s.size());
        return true;
    };
    if (!put32(plain, (uint32_t)(recs.size() + (extra ? 1u : 0u)))) return false;
    for (const cred_rec &r : recs) {
        if (!append_rec(r)) { cleanse_plain(); return false; }
    }
    if (extra && !append_rec(*extra)) { cleanse_plain(); return false; }
    unsigned char key[32];
    if (!tt_dpapi_key(key)) { cleanse_plain(); return false; }
    size_t out_sz = 0;
    tt::TryBuf out;
    if (!tt::checked_add((size_t)32, plain.size(), &out_sz) || !out.resize(out_sz)) {
        OPENSSL_cleanse(key, sizeof key); cleanse_plain(); return false;
    }
    memcpy(out.data(), "TTCR", 4);
    unsigned char *nonce = (unsigned char *)out.data() + 4, *tag = nonce + 12, *ct = tag + 16;
    if (!rand_bytes(nonce, 12)) { OPENSSL_cleanse(key, sizeof key); cleanse_plain(); return false; }
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0;
    int ok = c && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) && EVP_EncryptUpdate(c, NULL, &l, (const unsigned char *)out.data(), 4) &&
             EVP_EncryptUpdate(c, ct, &l, (const unsigned char *)plain.data(), (int)plain.size()) && EVP_EncryptFinal_ex(c, ct + l, &l) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(c);
    OPENSSL_cleanse(key, sizeof key);
    cleanse_plain();
    if (!ok) return false;
    return tt_write_file_atomic(path.c_str(), out.data(), out.size(), 0600, true);
}
int open_reg_rw_eintr(const char *path, mode_t mode)
{
    int fd;
    do { fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, mode); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        errno = EACCES;
        return -1;
    }
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    return fd;
}
/* whole-file read-modify-write under an flock on "<file>.lock" (other Titania processes) */
struct file_lock {
    int fd;
    int err = 0;
    bool locked = false;
    explicit file_lock(const std::string &path)
    {
        tt::TryBuf lp;
        if (!lp.append(path.data(), path.size()) || !lp.append(".lock", 6)) { fd = -1; err = ENOMEM; return; }
        fd = open_reg_rw_eintr(lp.data(), 0600);
        if (fd < 0) { err = errno; return; }
        if (tt_flock_lock_ns_for(fd, LOCK_EX, 1000) == 0) locked = true;
        else err = errno;
    }
    ~file_lock() { if (fd >= 0) { if (locked) tt_flock_close_ns(fd); else close(fd); } }
};

bool prefix_root(std::string *out)
{
    char *rp = realpath(tt_prefix, NULL);
    bool ok = try_str_assign(*out, rp ? rp : tt_prefix);
    free(rp);
    return ok;
}
bool persistent_file(std::string *out)
{
    return try_str_assign(*out, tt_prefix) && try_str_append(*out, "/credentials.dat");
}

bool session_dir(std::string *out)
{
    out->clear();
    const char *rt = getenv("XDG_RUNTIME_DIR");
    if (rt && *rt && tt_safe_parent_dir(rt)) {
        char uid_buf[32];
        snprintf(uid_buf, sizeof uid_buf, "/titania-cred-%u", (unsigned)getuid());
        std::string cand;
        if (!try_str_assign(cand, rt) || !try_str_append(cand, uid_buf)) return false;
        if (tt_private_dir(cand.c_str())) {
            *out = std::move(cand);
            return true;
        }
    }
    std::unique_ptr<char[]> t(new (std::nothrow) char[PATH_MAX]);
    const char *fb = (t && tt_tmp_private_dir("titania", t.get(), PATH_MAX)) ? t.get() : "/nonexistent/titania";
    return try_str_assign(*out, fb);
}

bool prefix_hash_hex(std::string *out)
{
    std::string root;
    if (!prefix_root(&root)) return false;
    uint64_t h = tt_fnv1a_64_seed(root.data(), root.size(), TT_FNV1A_64_LEGACY_OFFSET);
    char b[20];
    snprintf(b, sizeof b, "%016llx", (unsigned long long)h);
    return try_str_assign(*out, b);
}

bool session_file(std::string *out)
{
    std::string dir, ph;
    if (!session_dir(&dir) || !prefix_hash_hex(&ph)) return false;
    unsigned char key[32];
    uint64_t kh = TT_FNV1A_64_LEGACY_OFFSET;
    if (tt_dpapi_key(key)) kh = tt_fnv1a_64_update(kh, key, sizeof key);
    OPENSSL_cleanse(key, sizeof key);
    char name[96];
    snprintf(name, sizeof name, "/titania-credentials-%s-%016llx", ph.c_str(), (unsigned long long)kh);
    if (!try_str_append(dir, name)) return false;
    *out = std::move(dir);
    return true;
}

/* Process-lifetime shared flock on "<session_dir>/titania-cred-<prefix_hash>.alive".
 * Acquired at process startup (before tt_spawn_main_started) so short-lived parents or
 * OAuth helpers exiting while another process in the prefix is live never wipe
 * CRED_PERSIST_SESSION, while a genuine cold prefix boot wins LOCK_EX|LOCK_NB, unlinks
 * stale session credential files for this prefix, and downgrades to LOCK_SH. */
int g_session_alive_fd = -1;
std::string g_session_alive_prefix;
pthread_mutex_t cred_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t cred_cv = PTHREAD_COND_INITIALIZER;
bool session_alive_busy = false;
bool backend_busy = false;
bool cred_write_busy = false;

void session_alive_unwind(void *p)
{
    if (!p) return;
    tt::PlainLock l(cred_lock);
    session_alive_busy = false;
    pthread_cond_broadcast(&cred_cv);
}

void session_alive_init()
{
    if (!tt_prefix || !*tt_prefix || getenv("TITANIA_SERVICE_LOCKFD") || getenv("TITANIA_SERVICE")) return;
    std::string ph;
    if (!prefix_hash_hex(&ph)) return;
    tt::UnwindUndo undo(nullptr, session_alive_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(cred_lock);
        while (session_alive_busy) {
            if (tt_process_only_exiter()) return;
            tt_cond_wait_look(&cred_cv, &cred_lock);
        }
        if (g_session_alive_fd >= 0 && g_session_alive_prefix == ph) return;
        session_alive_busy = true;
        undo.held((void *)1);
        tt_nosuspend_enter();
    }
    int fd = -1;
    std::string dir, alive;
    if (session_dir(&dir) && try_str_assign(alive, dir.data(), dir.size()) &&
        try_str_append(alive, "/titania-cred-") && try_str_append(alive, ph) && try_str_append(alive, ".alive")) {
        fd = open_reg_rw_eintr(alive.c_str(), 0600);
    }
    if (fd >= 0) {
        /* A child spawned by CreateProcess (TITANIA_SPAWN_FD / tt_spawn_info) inherits an active
         * prefix session even if its parent exits immediately after CreateProcess returns; never
         * treat a CreateProcess handover as a cold prefix boot. */
        bool spawned_child = (tt_spawn_info != nullptr) || (getenv("TITANIA_SPAWN_FD") != nullptr);
        int r = -1;
        if (spawned_child) {
            if (tt_flock_lock_ns_for(fd, LOCK_SH, 1000) != 0) { close(fd); fd = -1; }
            else tt_nosuspend_leave();
        } else {
            do { r = flock(fd, LOCK_EX | LOCK_NB); } while (r < 0 && errno == EINTR);
            if (r == 0) {
                /* Cold prefix start: no other live user process holds LOCK_SH; clear stale session files. */
                std::string pfx;
                if (try_str_assign(pfx, "titania-credentials-") && try_str_append(pfx, ph) && try_str_append(pfx, "-")) {
                    if (DIR *d = opendir(dir.c_str())) {
                        tt::TryBuf ent;
                        while (dirent *de = readdir(d)) {
                            size_t nl = strlen(de->d_name);
                            if (nl > pfx.size() && strncmp(de->d_name, pfx.c_str(), pfx.size()) == 0) {
                                if (nl <= 5 || strcmp(de->d_name + nl - 5, ".lock") != 0) {
                                    ent.clear();
                                    if (ent.append(dir.data(), dir.size()) && ent.append("/", 1) && ent.append(de->d_name, nl + 1))
                                        unlink(ent.data());
                                }
                            }
                        }
                        closedir(d);
                    }
                }
                if (tt_flock_lock_ns_for(fd, LOCK_SH, 1000) != 0) { close(fd); fd = -1; }
                else tt_nosuspend_leave();
            } else if (errno == EWOULDBLOCK) {
                if (tt_flock_lock_ns_for(fd, LOCK_SH, 1000) != 0) { close(fd); fd = -1; }
                else tt_nosuspend_leave();
            } else {
                close(fd);
                fd = -1;
            }
        }
    }
    int old_fd = -1;
    {
        tt::SysvScopedLock l(cred_lock);
        if (fd >= 0) {
            old_fd = g_session_alive_fd;
            g_session_alive_fd = fd;
            g_session_alive_prefix = std::move(ph);
        }
        session_alive_busy = false;
        undo.end();
        pthread_cond_broadcast(&cred_cv);
        tt_nosuspend_leave();
    }
    if (old_fd >= 0) close(old_fd);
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

void backend_init_unwind(void *p)
{
    if (!p) return;
    tt::PlainLock l(cred_lock);
    backend_busy = false;
    pthread_cond_broadcast(&cred_cv);
}
void cred_write_gate_unwind(void *p)
{
    if (!p) return;
    tt::PlainLock l(cred_lock);
    cred_write_busy = false;
    pthread_cond_broadcast(&cred_cv);
}
struct CredWriteGate {
    tt::UnwindUndo undo_;
    bool held_ = false;
    [[gnu::noinline]] void acquire()
    {
        tt::SysvScopedLock l(cred_lock);
        while (cred_write_busy) {
            if (tt_process_only_exiter()) return;
            tt_cond_wait_look(&cred_cv, &cred_lock);
        }
        cred_write_busy = true;
        held_ = true;
        undo_.held((void *)1);
        tt_nosuspend_enter();
    }
    [[gnu::noinline]] void release()
    {
        if (!held_) return;
        tt::SysvScopedLock l(cred_lock);
        held_ = false;
        cred_write_busy = false;
        undo_.end();
        pthread_cond_broadcast(&cred_cv);
        tt_nosuspend_leave();
    }
    __attribute__((always_inline)) CredWriteGate()
        : undo_(nullptr, cred_write_gate_unwind, /*at_end=*/true) { acquire(); }
    bool locked() const { return held_; }
    __attribute__((always_inline)) ~CredWriteGate() { release(); }
    CredWriteGate(const CredWriteGate &) = delete;
    CredWriteGate &operator=(const CredWriteGate &) = delete;
};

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
    int cur = __atomic_load_n(&backend, __ATOMIC_ACQUIRE);
    if (cur != BK_UNKNOWN) return cur;
    tt::UnwindUndo undo(nullptr, backend_init_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(cred_lock);
        while (backend_busy) {
            if (tt_process_only_exiter()) return BK_UNKNOWN;
            tt_cond_wait_look(&cred_cv, &cred_lock);
        }
        cur = __atomic_load_n(&backend, __ATOMIC_ACQUIRE);
        if (cur != BK_UNKNOWN) return cur;
        backend_busy = true;
        undo.held((void *)1);
        tt_nosuspend_enter();
    }
    int chosen = BK_UNKNOWN;
    const char *env = getenv("TITANIA_CREDENTIALS");
    bool force_ss = env && !strcmp(env, "secret-service");
    if (env && !strcmp(env, "file")) {
        chosen = BK_FILE;
    } else {
        const char *bus = getenv("DBUS_SESSION_BUS_ADDRESS"), *rt = getenv("XDG_RUNTIME_DIR");
        tt::TryBuf bus_path;
        bool have_rt_bus = rt && *rt && bus_path.append(rt, strlen(rt)) && bus_path.append("/bus", 5) && access(bus_path.data(), F_OK) == 0;
        bool have_bus = (bus && *bus) || have_rt_bus;
        /* without a bus GLib would try X11 autolaunch (dbus-launch): never */
        if (have_bus && ss_load()) {
            GError_ *e = NULL;
            void *svc = ss.service_get_sync(2 /* SECRET_SERVICE_OPEN_SESSION */, NULL, &e);
            if (svc) { ss.object_unref(svc); TT_TRACE("credentials: Secret Service\n"); chosen = BK_SECRET; }
            else {
                TT_TRACE("credentials: no Secret Service (%s)\n", e && e->message ? e->message : "?");
                if (e) ss.error_free(e);
            }
        }
        if (chosen == BK_UNKNOWN) {
            if (force_ss) tt_log("credentials: TITANIA_CREDENTIALS=secret-service but no Secret Service answers\n");
            else { TT_TRACE("credentials: file store %s/credentials.dat\n", tt_prefix); chosen = BK_FILE; }
        }
    }
    {
        tt::SysvScopedLock l(cred_lock);
        __atomic_store_n(&backend, chosen, __ATOMIC_RELEASE);
        backend_busy = false;
        undo.end();
        pthread_cond_broadcast(&cred_cv);
        tt_nosuspend_leave();
    }
    return chosen;
}
struct attrs_table {
    void *h = nullptr; std::string prefix, key, target;
    bool init() {
        if (!prefix_root(&prefix)) return false;
        h = ss.hash_new(ss.str_hash, ss.str_equal);
        if (!h) return false;
        ss.hash_insert(h, (void *)"prefix", (void *)prefix.c_str());
        return true;
    }
    ~attrs_table() { if (h) ss.hash_unref(h); }
    bool set_key(const std::string &k) {
        if (!ss_key(k, &key)) return false;
        ss.hash_insert(h, (void *)"key", (void *)key.c_str());
        return true;
    }
    bool set_target(const char *t) {
        if (!try_str_assign(target, t ? t : "")) return false;
        ss.hash_insert(h, (void *)"target", (void *)target.c_str());
        return true;
    }
};
/* false: the service failed (not: nothing found) */
bool ss_list(const std::string *key, std::vector<cred_rec> *out, bool *oom = nullptr)
{
    if (oom) *oom = false;
    attrs_table a;
    if (!a.init() || (key && !a.set_key(*key))) { if (oom) *oom = true; return false; }
    GError_ *e = NULL;
    GList_ *l = ss.searchv_sync(&schema, a.h, 1 | 2 | 4 /* ALL | UNLOCK | LOAD_SECRETS */, NULL, &e);
    if (e) { ss_error("search", e); if (l) ss.list_free_full(l, ss.object_unref); return false; }
    for (GList_ *i = l; i; i = i->next) {
        GError_ *e2 = NULL;
        void *v = ss.retrieve_secret_sync(i->data, NULL, &e2);
        if (!v) { ss_error("read", e2); continue; }
        size_t n = 0; const char *p = ss.value_get(v, &n);
        cred_rec r;
        bool d_oom = false;
        if (p && deserialize(p, n, &r, &d_oom)) {
            if (!tt::try_vec_grow(*out, out->size() + 1u)) {
                OPENSSL_cleanse(r.blob.data(), r.blob.size());
                ss.value_unref(v);
                if (l) ss.list_free_full(l, ss.object_unref);
                for (cred_rec &x : *out) OPENSSL_cleanse(x.blob.data(), x.blob.size());
                out->clear();
                if (oom) *oom = true;
                return false;
            }
            out->push_back(std::move(r));
        } else if (d_oom) {
            OPENSSL_cleanse(r.blob.data(), r.blob.size());
            ss.value_unref(v);
            if (l) ss.list_free_full(l, ss.object_unref);
            for (cred_rec &x : *out) OPENSSL_cleanse(x.blob.data(), x.blob.size());
            out->clear();
            if (oom) *oom = true;
            return false;
        }
        ss.value_unref(v);
    }
    if (l) ss.list_free_full(l, ss.object_unref);
    return true;
}
bool ss_delete(const std::string &key, bool *oom = nullptr)
{
    if (oom) *oom = false;
    attrs_table a;
    if (!a.init() || !a.set_key(key)) { if (oom) *oom = true; return false; }
    GError_ *e = NULL;
    ss.clearv_sync(&schema, a.h, NULL, &e);
    if (e) { ss_error("delete", e); return false; }
    return true;
}
bool ss_store(const cred_rec &r, bool *oom = nullptr)
{
    if (oom) *oom = false;
    attrs_table a;
    std::string rk;
    if (!a.init() || !key_of(r.type, r.target, &rk) || !a.set_key(rk)) { if (oom) *oom = true; return false; }
    char *t = r.target.empty() ? nullptr : tt_w2u(r.target.data(), (int)r.target.size());
    if ((!r.target.empty() && !t) || !a.set_target(t)) { free(t); if (oom) *oom = true; return false; }
    free(t);
    std::string label;
    if (!try_str_assign(label, "Titania: ") || !try_str_append(label, a.target)) { if (oom) *oom = true; return false; }
    tt::TryBuf data;
    if (!serialize(r, data)) { if (data.size()) OPENSSL_cleanse(data.data(), data.size()); if (oom) *oom = true; return false; }
    void *v = ss.value_new(data.data(), (ssize_t)data.size(), "application/octet-stream");
    GError_ *e = NULL;
    int ok = v ? ss.storev_binary_sync(&schema, a.h, NULL /* default collection */, label.c_str(), v, NULL, &e) : 0;
    if (v) ss.value_unref(v);
    if (data.size()) OPENSSL_cleanse(data.data(), data.size());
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
    std::vector<cred_rec> s, p, q;
    auto cleanse_all = [&]() {
        for (std::vector<cred_rec> *cv : { &s, &q, &p, out })
            for (cred_rec &x : *cv) OPENSSL_cleanse(x.blob.data(), x.blob.size());
        out->clear();
    };
    session_alive_init();
    std::string sf, pf;
    if (!session_file(&sf) || !persistent_file(&pf)) { *err = ERROR_OUTOFMEMORY_; return false; }
    {
        file_lock fl(sf);
        if (!fl.locked && fl.err == ENOMEM) { *err = ERROR_OUTOFMEMORY_; return false; }
        if (!fl.locked && fl.err == EWOULDBLOCK) { *err = ERROR_NO_SUCH_LOGON_SESSION_; return false; }
        bool oom = false;
        if (fl.locked && !file_load(sf, &s, &oom) && oom) { cleanse_all(); *err = ERROR_OUTOFMEMORY_; return false; }
    }
    {
        file_lock fl(pf);
        if (!fl.locked && fl.err == ENOMEM) { cleanse_all(); *err = ERROR_OUTOFMEMORY_; return false; }
        if (!fl.locked && fl.err == EWOULDBLOCK) { cleanse_all(); *err = ERROR_NO_SUCH_LOGON_SESSION_; return false; }
        bool oom = false;
        if (fl.locked && !file_load(pf, &p, &oom) && oom) { cleanse_all(); *err = ERROR_OUTOFMEMORY_; return false; }   /* also read with the Secret Service: credentials saved before it was available */
    }
    if (b == BK_SECRET) {
        bool oom = false;
        if (!ss_list(key, &q, &oom)) { cleanse_all(); *err = oom ? ERROR_OUTOFMEMORY_ : ERROR_NO_SUCH_LOGON_SESSION_; return false; }
    }
    std::string rk;
    for (std::vector<cred_rec> *v : { &s, &q, &p })
        for (cred_rec &r : *v) {
            if (key) {
                if (!key_of(r.type, r.target, &rk)) { cleanse_all(); *err = ERROR_OUTOFMEMORY_; return false; }
                if (rk != *key) continue;
            }
            bool dup = false;
            for (const cred_rec &o : *out) if (o.type == r.type && target_eq(o.target, r.target)) { dup = true; break; }
            if (!dup) {
                if (!tt::try_vec_grow(*out, out->size() + 1u)) {
                    cleanse_all();
                    *err = ERROR_OUTOFMEMORY_;
                    return false;
                }
                out->push_back(std::move(r));
            }
        }
    for (std::vector<cred_rec> *cv : { &s, &q, &p })
        for (cred_rec &x : *cv) OPENSSL_cleanse(x.blob.data(), x.blob.size());
    return true;
}
bool file_remove(const std::string &path, const std::string &key, bool *found, bool *oom = nullptr)
{
    if (oom) *oom = false;
    file_lock fl(path);
    if (!fl.locked) {
        if (fl.err == ENOMEM) { if (oom) *oom = true; return false; }
        return fl.fd < 0 && fl.err == ENOENT;
    }
    std::vector<cred_rec> v;
    if (!file_load(path, &v, oom)) return false;
    size_t n = v.size();
    std::string vk;
    bool ok = true;
    for (size_t i = v.size(); i-- > 0;) {
        if (!key_of(v[i].type, v[i].target, &vk)) { if (oom) *oom = true; ok = false; break; }
        if (vk == key) { OPENSSL_cleanse(v[i].blob.data(), v[i].blob.size()); v.erase(v.begin() + (long)i); }
    }
    if (ok && v.size() != n) {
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
    bool oom = false;
    if (b == BK_SECRET) {
        std::vector<cred_rec> q;
        if (!ss_list(&key, &q, &oom)) { *err = oom ? ERROR_OUTOFMEMORY_ : ERROR_NO_SUCH_LOGON_SESSION_; return false; }
        bool had = !q.empty();
        for (cred_rec &x : q) OPENSSL_cleanse(x.blob.data(), x.blob.size());
        if (had) { if (!ss_delete(key, &oom)) { *err = oom ? ERROR_OUTOFMEMORY_ : ERROR_NO_SUCH_LOGON_SESSION_; return false; } *found = true; }
    }
    session_alive_init();
    std::string sf, pf;
    if (!session_file(&sf) || !persistent_file(&pf)) { *err = ERROR_OUTOFMEMORY_; return false; }
    if (!file_remove(sf, key, found, &oom) || !file_remove(pf, key, found, &oom)) { *err = oom ? ERROR_OUTOFMEMORY_ : ERROR_NO_SUCH_LOGON_SESSION_; return false; }
    return true;
}
bool store_put(const cred_rec &r, DWORD *err)
{
    int b = choose_backend();
    if (b == BK_UNKNOWN) { *err = ERROR_NO_SUCH_LOGON_SESSION_; return false; }
    std::string key;
    if (!key_of(r.type, r.target, &key)) { *err = ERROR_OUTOFMEMORY_; return false; }
    bool ok = true, oom = false;
    session_alive_init();
    std::string sf, pf;
    if (!session_file(&sf) || !persistent_file(&pf)) { *err = ERROR_OUTOFMEMORY_; return false; }
    if (r.persist == CRED_PERSIST_SESSION || b == BK_FILE) {
        const std::string &dst = r.persist == CRED_PERSIST_SESSION ? sf : pf;
        const std::string &other = r.persist == CRED_PERSIST_SESSION ? pf : sf;
        /* replace+save atomically under one lock so a crash or concurrent reader never sees the credential vanish */
        {
            file_lock fl(dst);
            if (!fl.locked && fl.err == ENOMEM) { ok = false; oom = true; }
            std::vector<cred_rec> v;
            if (ok) ok = fl.locked && file_load(dst, &v, &oom);   /* (an unreadable store that stays in place is never overwritten) */
            if (ok) {
                std::string vk;
                for (size_t i = v.size(); i-- > 0;) {
                    if (!key_of(v[i].type, v[i].target, &vk)) { ok = false; oom = true; break; }
                    if (vk == key) { OPENSSL_cleanse(v[i].blob.data(), v[i].blob.size()); v.erase(v.begin() + (long)i); }
                }
                if (ok) ok = file_save(dst, v, &r);
            }
            for (cred_rec &x : v) OPENSSL_cleanse(x.blob.data(), x.blob.size());
        }
        if (ok) {
            bool found = false;
            if (!file_remove(other, key, &found, &oom)) ok = false;
            if (ok && b == BK_SECRET) {
                std::vector<cred_rec> q;
                if (!ss_list(&key, &q, &oom)) ok = false;
                else {
                    bool had = !q.empty();
                    for (cred_rec &x : q) OPENSSL_cleanse(x.blob.data(), x.blob.size());
                    if (had && !ss_delete(key, &oom)) ok = false;
                }
            }
        }
    } else {
        ok = ss_delete(key, &oom) && ss_store(r, &oom);
        if (ok) {
            bool found = false;
            if (!file_remove(sf, key, &found, &oom) || !file_remove(pf, key, &found, &oom)) ok = false;
        }
    }
    if (!ok) *err = oom ? ERROR_OUTOFMEMORY_ : ERROR_NO_SUCH_LOGON_SESSION_;
    return ok;
}

/* ------------------------------------------------------------------ API helpers */

bool valid_type(DWORD t) { return t >= CRED_TYPE_GENERIC && t < CRED_TYPE_MAXIMUM; }
bool domain_type(DWORD t) { return t == CRED_TYPE_DOMAIN_PASSWORD || t == CRED_TYPE_DOMAIN_CERTIFICATE || t == CRED_TYPE_DOMAIN_VISIBLE_PASSWORD || t == CRED_TYPE_DOMAIN_EXTENDED; }
/* LSA keeps these from applications: CredRead/CredEnumerate return no blob */
bool hidden_blob(DWORD t) { return t == CRED_TYPE_DOMAIN_PASSWORD || t == CRED_TYPE_DOMAIN_CERTIFICATE || t == CRED_TYPE_DOMAIN_EXTENDED; }
bool has_char(const wstr &s, WCHAR c) { for (WCHAR x : s) if (x == c) return true; return false; }
uint64_t now_ft() { return tt_now_ft100(); }

/* Windows' checks, in its order of precedence; 0 = valid */
DWORD validate(const cred_rec &r, DWORD flags)
{
    if (flags & ~CRED_PRESERVE_CREDENTIAL_BLOB) return ERROR_INVALID_PARAMETER;   /* Vista and later: not ERROR_INVALID_FLAGS */
    if (!valid_type(r.type)) return ERROR_INVALID_PARAMETER;
    if (r.flags & ~(DWORD)(CRED_FLAGS_PROMPT_NOW | CRED_FLAGS_USERNAME_TARGET)) return ERROR_INVALID_PARAMETER;
    if (r.persist < CRED_PERSIST_SESSION || r.persist > CRED_PERSIST_ENTERPRISE) return ERROR_INVALID_PARAMETER;
    size_t maxt = domain_type(r.type) ? CRED_MAX_DOMAIN_TARGET_NAME_LENGTH : CRED_MAX_GENERIC_TARGET_NAME_LENGTH;
    if (r.target.empty() || r.target.size() > maxt) return ERROR_INVALID_PARAMETER;
    if (r.comment.set && r.comment.s.size() > CRED_MAX_STRING_LENGTH) return ERROR_INVALID_PARAMETER;
    if (r.alias.set && r.alias.s.size() > CRED_MAX_STRING_LENGTH) return ERROR_INVALID_PARAMETER;
    if (r.user.set && r.user.s.size() > CRED_MAX_USERNAME_LENGTH) return ERROR_INVALID_PARAMETER;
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
bool checked_align8(size_t n, size_t *out)
{
    size_t t = 0;
    if (!tt::checked_add(n, (size_t)7, &t)) return false;
    *out = t & ~(size_t)7;
    return true;
}
template <class C> size_t align_c(size_t n) { return (n + alignof(C) - 1) & ~(alignof(C) - 1); }
template <class C> bool checked_align_c(size_t n, size_t *out)
{
    size_t t = 0;
    if (!tt::checked_add(n, alignof(C) - 1, &t)) return false;
    *out = t & ~(alignof(C) - 1);
    return true;
}
template <class C> bool out_size_checked(const cred_rec &r, size_t *out)
{
    size_t attrs_raw = 0, attrs_sz = 0, n = align8(sizeof(CREDENTIAL_<C>));
    if (!tt::checked_mul(r.attrs.size(), sizeof(CRED_ATTRIBUTE_<C>), &attrs_raw) ||
        !checked_align8(attrs_raw, &attrs_sz) ||
        !tt::checked_add(n, attrs_sz, &n) ||
        !tt::checked_add(n, out_str<C>::size(r.target), &n))
        return false;
    if (r.comment.set && !tt::checked_add(n, out_str<C>::size(r.comment.s), &n)) return false;
    if (r.alias.set && !tt::checked_add(n, out_str<C>::size(r.alias.s), &n)) return false;
    if (r.user.set && !tt::checked_add(n, out_str<C>::size(r.user.s), &n)) return false;
    if (!hidden_blob(r.type) && !tt::checked_add(n, r.blob.size(), &n)) return false;
    for (const cred_attr &a : r.attrs) {
        if (!checked_align_c<C>(n, &n) ||
            !tt::checked_add(n, out_str<C>::size(a.keyword), &n) ||
            !tt::checked_add(n, a.value.size(), &n))
            return false;
    }
    return checked_align8(n, out);
}
template <class C> bool cred_pack_sizes(const std::vector<cred_rec> &v, size_t *hdr_out, size_t *total_out)
{
    if (v.size() > UINT32_MAX) return false;
    size_t ptrs = 0, hdr = 0;
    if (!tt::checked_mul(v.size(), sizeof(void *), &ptrs) || !checked_align8(ptrs, &hdr))
        return false;
    size_t total = hdr;
    for (const cred_rec &r : v) {
        size_t rsz = 0;
        if (!out_size_checked<C>(r, &rsz) || !tt::checked_add(total, rsz, &total))
            return false;
    }
    *hdr_out = hdr;
    *total_out = total;
    return true;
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
wstr in_str(const WCHAR *s) { return wcopy(s); }
wstr in_str(const char *s) { return from_a(s); }

bool cred_str_readable(const char *s) { size_t n = 0; return tt_safe_cstrnlen(s, 131072, &n); }
bool cred_str_readable(const WCHAR *s) { size_t n = 0; return tt_safe_cwcsnlen(s, 131072, &n); }

bool cred_peek_str(const WCHAR *s, wstr &out, bool *oom)
{
    out.clear();
    std::u16string tmp;
    if (!tt_peek_guest_wstr(s, tmp, false, oom)) return false;
    if (!tmp.empty()) {
        if (!tt::try_vec_grow(out, tmp.size())) { if (oom) *oom = true; return false; }
        out.assign((const WCHAR *)tmp.data(), (const WCHAR *)tmp.data() + tmp.size());
    }
    return true;
}
bool cred_peek_str(const char *s, wstr &out, bool *oom)
{
    out.clear();
    std::string a;
    if (!tt_peek_guest_astr(s, a, false, oom)) return false;
    if (!a.empty()) {
        std::u16string w;
        if (!tt_acp_to_u16(a, w)) { if (oom) *oom = true; return false; }
        if (!w.empty()) {
            if (!tt::try_vec_grow(out, w.size())) { if (oom) *oom = true; return false; }
            out.assign((const WCHAR *)w.data(), (const WCHAR *)w.data() + w.size());
        }
    }
    return true;
}
template <class C> bool cred_peek_ostr(const C *s, ostr &out, bool *oom)
{
    out.set = false;
    out.s.clear();
    if (!s) return true;
    if (!cred_peek_str(s, out.s, oom)) return false;
    out.set = true;
    return true;
}

template <class C> BOOL cred_write(const CREDENTIAL_<C> *in, DWORD flags)
{
    if (!in) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    CREDENTIAL_<C> snap = {};
    if (!tt_peek_copy(&snap, in, sizeof snap)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!snap.TargetName) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    cred_rec r;
    r.flags = snap.Flags; r.type = snap.Type; r.persist = snap.Persist;
    bool oom = false;
    if (!cred_peek_str(snap.TargetName, r.target, &oom) ||
        !cred_peek_ostr(snap.Comment, r.comment, &oom) ||
        !cred_peek_ostr(snap.TargetAlias, r.alias, &oom) ||
        !cred_peek_ostr(snap.UserName, r.user, &oom)) {
        tt_set_last_error(oom ? ERROR_OUTOFMEMORY_ : 998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (snap.CredentialBlobSize && !snap.CredentialBlob) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* the size bound is in the RPC interface to LSA: its stub rejects a bigger blob */
    if (snap.CredentialBlobSize > CRED_MAX_CREDENTIAL_BLOB_SIZE) { tt_set_last_error(1783 /* RPC_X_BAD_STUB_DATA */); return FALSE; }
    if (snap.CredentialBlobSize && !tt_mem_readable(snap.CredentialBlob, snap.CredentialBlobSize)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (snap.AttributeCount > CRED_MAX_ATTRIBUTES || (snap.AttributeCount && !snap.Attributes)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (snap.AttributeCount && !tt_mem_readable(snap.Attributes, (size_t)snap.AttributeCount * sizeof(CRED_ATTRIBUTE_<C>))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    for (DWORD i = 0; i < snap.AttributeCount; i++) {
        CRED_ATTRIBUTE_<C> a = {};
        if (!tt_peek_copy(&a, &snap.Attributes[i], sizeof a)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (!a.Keyword || a.ValueSize > CRED_MAX_VALUE_SIZE || (a.ValueSize && !a.Value)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        cred_attr x;
        x.flags = a.Flags;
        if (!cred_peek_str(a.Keyword, x.keyword, &oom)) {
            tt_set_last_error(oom ? ERROR_OUTOFMEMORY_ : 998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (a.ValueSize) {
            if (!tt::try_str_reset_resize(x.value, a.ValueSize)) {
                tt_set_last_error(ERROR_OUTOFMEMORY_);
                return FALSE;
            }
            if (!tt_peek_copy(&x.value[0], a.Value, a.ValueSize)) {
                tt_set_last_error(998 /* ERROR_NOACCESS */);
                return FALSE;
            }
        }
        if (!tt::try_vec_grow(r.attrs, r.attrs.size() + 1u)) {
            tt_set_last_error(ERROR_OUTOFMEMORY_);
            return FALSE;
        }
        r.attrs.push_back(std::move(x));
    }
    if (DWORD e = validate(r, flags)) { tt_set_last_error(e); return FALSE; }
    /* the secret only past every check: each path from here cleanses it */
    if (snap.CredentialBlobSize) {
        if (!tt::try_str_reset_resize(r.blob, snap.CredentialBlobSize)) {
            tt_set_last_error(ERROR_OUTOFMEMORY_);
            return FALSE;
        }
        if (!tt_peek_copy(&r.blob[0], snap.CredentialBlob, snap.CredentialBlobSize)) {
            OPENSSL_cleanse(r.blob.data(), r.blob.size());
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
    }
    r.written = now_ft();
    std::string key;
    if ((flags & CRED_PRESERVE_CREDENTIAL_BLOB) && !key_of(r.type, r.target, &key)) {
        OPENSSL_cleanse(r.blob.data(), r.blob.size());
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return FALSE;
    }
    CredWriteGate gate;
    if (!gate.locked()) {
        OPENSSL_cleanse(r.blob.data(), r.blob.size());
        tt_set_last_error(ERROR_NO_SUCH_LOGON_SESSION_);
        return FALSE;
    }
    DWORD err = 0;
    if (flags & CRED_PRESERVE_CREDENTIAL_BLOB) {
        std::vector<cred_rec> old;
        bool listed = store_list(&key, &old, &err);
        OPENSSL_cleanse(r.blob.data(), r.blob.size());   /* the caller's blob gives way to the stored one */
        r.blob = listed && !old.empty() ? std::move(old[0].blob) : std::string();
        for (cred_rec &x : old) OPENSSL_cleanse(x.blob.data(), x.blob.size());
        if (!listed) { tt_set_last_error(err); return FALSE; }
    }
    bool put = store_put(r, &err);
    OPENSSL_cleanse(r.blob.data(), r.blob.size());
    if (!put) { tt_set_last_error(err); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

template <class C> BOOL cred_read(const C *target, DWORD type, DWORD flags, CREDENTIAL_<C> **out)
{
    if (!target || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(out, sizeof(*out))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!cred_str_readable(target)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!target[0]) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!valid_type(type)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* CRED_CACHE_TARGET_INFORMATION (1) is accepted (no target information cache to fill), and so is 0x80 (Win11 26100:
     * a missing target is ERROR_NOT_FOUND with it, not ERROR_INVALID_PARAMETER) */
    if (flags & ~0x81u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string key;
    if (!key_of(type, in_str(target), &key)) { tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
    std::vector<cred_rec> v; DWORD err = 0;
    if (!store_list(&key, &v, &err)) { tt_set_last_error(err); return FALSE; }
    if (v.empty()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    size_t bsz = 0;
    if (!out_size_checked<C>(v[0], &bsz)) {
        for (cred_rec &r : v) OPENSSL_cleanse(r.blob.data(), r.blob.size());
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return FALSE;
    }
    char *b = (char *)tt_heap_alloc(bsz, false);
    if (!b) {
        for (cred_rec &r : v) OPENSSL_cleanse(r.blob.data(), r.blob.size());
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return FALSE;
    }
    CREDENTIAL_<C> *res = out_fill<C>(v[0], b);
    for (cred_rec &r : v) OPENSSL_cleanse(r.blob.data(), r.blob.size());
    if (!tt_poke(out, res)) {
        OPENSSL_cleanse(b, bsz);
        tt_heap_free(b);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
template <class C> BOOL cred_delete(const C *target, DWORD type, DWORD flags)
{
    if (!target) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!cred_str_readable(target)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!target[0]) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!valid_type(type)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string key;
    if (!key_of(type, in_str(target), &key)) { tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
    CredWriteGate gate;
    if (!gate.locked()) { tt_set_last_error(ERROR_NO_SUCH_LOGON_SESSION_); return FALSE; }
    bool found = false; DWORD err = 0;
    if (!store_delete(key, &found, &err)) { tt_set_last_error(err); return FALSE; }
    if (!found) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    tt_set_last_error(0);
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
    if (!count || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(out, sizeof(*out))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!tt_poke(count, (DWORD)0) || !tt_poke(out, (CREDENTIAL_<C> **)nullptr)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (flags & ~(DWORD)CRED_ENUMERATE_ALL_CREDENTIALS) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* Win11 26100: a filter with CRED_ENUMERATE_ALL_CREDENTIALS is ERROR_INVALID_FLAGS (after zeroing out params) */
    if ((flags & CRED_ENUMERATE_ALL_CREDENTIALS) && filter) { tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */); return FALSE; }
    if (filter && !cred_str_readable(filter)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    wstr f; if (filter) f = in_str(filter);
    std::vector<cred_rec> all, v; DWORD err = 0;
    if (!store_list(NULL, &all, &err)) { tt_set_last_error(err); return FALSE; }
    for (cred_rec &r : all) if (!filter || filter_match(f, r.target)) v.push_back(r);
    for (cred_rec &r : all) OPENSSL_cleanse(r.blob.data(), r.blob.size());
    if (v.empty()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    size_t hdr_sz = 0, total = 0;
    if (!cred_pack_sizes<C>(v, &hdr_sz, &total)) {
        for (cred_rec &r : v) OPENSSL_cleanse(r.blob.data(), r.blob.size());
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return FALSE;
    }
    char *b = (char *)tt_heap_alloc(total, false);
    if (!b) {
        for (cred_rec &r : v) OPENSSL_cleanse(r.blob.data(), r.blob.size());
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return FALSE;
    }
    CREDENTIAL_<C> **arr = (CREDENTIAL_<C> **)b;
    char *p = b + hdr_sz;
    for (size_t i = 0; i < v.size(); i++) {
        size_t rsz = 0;
        out_size_checked<C>(v[i], &rsz);
        arr[i] = out_fill<C>(v[i], p);
        p += rsz;
    }
    for (cred_rec &r : v) OPENSSL_cleanse(r.blob.data(), r.blob.size());
    DWORD n = (DWORD)v.size();
    if (!tt_poke(count, n) || !tt_poke(out, arr)) {
        (void)tt_poke(count, (DWORD)0);
        (void)tt_poke(out, (CREDENTIAL_<C> **)nullptr);
        OPENSSL_cleanse(b, total);
        tt_heap_free(b);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
}

void tt_cred_session_process_init(void)
{
    session_alive_init();
}

static WINAPI BOOL tt_CredWriteW(CREDENTIALW_ *c, DWORD flags) { return cred_write<WCHAR>(c, flags); }
static WINAPI BOOL tt_CredWriteA(CREDENTIALA_ *c, DWORD flags) { return cred_write<char>(c, flags); }
static WINAPI BOOL tt_CredReadW(const WCHAR *t, DWORD type, DWORD flags, CREDENTIALW_ **out) { return cred_read<WCHAR>(t, type, flags, out); }
static WINAPI BOOL tt_CredReadA(const char *t, DWORD type, DWORD flags, CREDENTIALA_ **out) { return cred_read<char>(t, type, flags, out); }
static WINAPI BOOL tt_CredDeleteW(const WCHAR *t, DWORD type, DWORD flags) { return cred_delete<WCHAR>(t, type, flags); }
static WINAPI BOOL tt_CredDeleteA(const char *t, DWORD type, DWORD flags) { return cred_delete<char>(t, type, flags); }
static WINAPI BOOL tt_CredEnumerateW(const WCHAR *f, DWORD flags, DWORD *n, CREDENTIALW_ ***out) { return cred_enumerate<WCHAR>(f, flags, n, out); }
static WINAPI BOOL tt_CredEnumerateA(const char *f, DWORD flags, DWORD *n, CREDENTIALA_ ***out) { return cred_enumerate<char>(f, flags, n, out); }
static WINAPI void tt_CredFree(void *p)
{
    if (!p) return;
    if (tt_heap_size(p) != (size_t)-1) tt_heap_free(p);
}
/* the most persistent Persist each type allows: a standalone (non-domain) Windows 10/11 machine */
static WINAPI BOOL tt_CredGetSessionTypes(DWORD n, DWORD *persist)
{
    static const DWORD max[CRED_TYPE_MAXIMUM] = { CRED_PERSIST_NONE, CRED_PERSIST_ENTERPRISE, CRED_PERSIST_ENTERPRISE, CRED_PERSIST_LOCAL_MACHINE,
                                                  CRED_PERSIST_ENTERPRISE, CRED_PERSIST_LOCAL_MACHINE, CRED_PERSIST_ENTERPRISE };
    if (n > CRED_TYPE_MAXIMUM + 1000u) { tt_set_last_error(1783u /* RPC_X_BAD_STUB_DATA */); return FALSE; }
    if (!persist) { tt_set_last_error(n ? ERROR_INVALID_PARAMETER : 1780u /* RPC_X_NULL_REF_POINTER */); return FALSE; }
    if (n && !tt_mem_writable(persist, (size_t)n * sizeof(DWORD))) { tt_set_last_error(998u /* ERROR_NOACCESS */); return FALSE; }
    DWORD chunk[64];
    for (DWORD off = 0; off < n; ) {
        DWORD cnt = n - off;
        if (cnt > 64u) cnt = 64u;
        for (DWORD i = 0; i < cnt; i++)
            chunk[i] = (off + i) < CRED_TYPE_MAXIMUM ? max[off + i] : (DWORD)CRED_PERSIST_NONE;
        if (!tt_poke_copy(persist + off, chunk, (size_t)cnt * sizeof(DWORD))) {
            tt_set_last_error(998u /* ERROR_NOACCESS */);
            return FALSE;
        }
        off += cnt;
    }
    tt_set_last_error(0);
    return TRUE;
}

/* ---- CredMarshalCredential / CredUnmarshalCredential / CredIsMarshaledCredential ---- */
namespace {
enum {
    CERT_CREDENTIAL_TYPE_ = 1,
    USERNAME_TARGET_CREDENTIAL_TYPE_ = 2,
    BINARY_BLOB_CREDENTIAL_TYPE_ = 3,
    CERT_HASH_LENGTH_ = 20
};
struct CERT_CREDENTIAL_INFO_ { DWORD cbSize; BYTE rgbHashOfCert[CERT_HASH_LENGTH_]; };
struct USERNAME_TARGET_CREDENTIAL_INFO_ { WCHAR *UserName; };
struct BINARY_BLOB_CREDENTIAL_INFO_ { DWORD cbBlob; BYTE *pbBlob; };

template <class C> struct CRED_TARGET_INFO_ {
    C *TargetName;
    C *NetbiosServerName;
    C *DnsServerName;
    C *NetbiosDomainName;
    C *DnsDomainName;
    C *DnsTreeName;
    C *PackageName;
    DWORD Flags;
    DWORD CredTypeCount;
    DWORD *CredTypes;
};

static size_t cred_b64_encode(const BYTE *bin, size_t len, WCHAR *out)
{
    static const char enc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789#-";
    size_t n = 0;
    while (len > 0) {
        out[n++] = (WCHAR)enc[bin[0] & 0x3fu];
        unsigned x = (bin[0] & 0xc0u) >> 6;
        if (len == 1) { out[n++] = (WCHAR)enc[x]; break; }
        out[n++] = (WCHAR)enc[((bin[1] & 0x0fu) << 2) | x];
        x = (bin[1] & 0xf0u) >> 4;
        if (len == 2) { out[n++] = (WCHAR)enc[x]; break; }
        out[n++] = (WCHAR)enc[((bin[2] & 0x03u) << 4) | x];
        out[n++] = (WCHAR)enc[(bin[2] & 0xfcu) >> 2];
        bin += 3;
        len -= 3;
    }
    return n;
}

static unsigned cred_b64_val(WCHAR c)
{
    if (c >= 'A' && c <= 'Z') return (unsigned)(c - 'A');
    if (c >= 'a' && c <= 'z') return (unsigned)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (unsigned)(c - '0' + 52);
    if (c == '#') return 62;
    if (c == '-') return 63;
    return 64;
}

static bool cred_b64_decode(const WCHAR *in, size_t len, BYTE *buf)
{
    size_t i = 0;
    const WCHAR *p = in;
    while (len >= 4) {
        unsigned c0 = cred_b64_val(p[0]), c1 = cred_b64_val(p[1]), c2 = cred_b64_val(p[2]), c3 = cred_b64_val(p[3]);
        if ((c0 | c1 | c2 | c3) > 63) return false;
        buf[i + 0] = (BYTE)((c1 << 6) | c0);
        buf[i + 1] = (BYTE)((c2 << 4) | (c1 >> 2));
        buf[i + 2] = (BYTE)((c3 << 2) | (c2 >> 4));
        len -= 4; i += 3; p += 4;
    }
    if (len == 3) {
        unsigned c0 = cred_b64_val(p[0]), c1 = cred_b64_val(p[1]), c2 = cred_b64_val(p[2]);
        if ((c0 | c1 | c2) > 63) return false;
        buf[i + 0] = (BYTE)((c1 << 6) | c0);
        buf[i + 1] = (BYTE)((c2 << 4) | (c1 >> 2));
    } else if (len == 2) {
        unsigned c0 = cred_b64_val(p[0]), c1 = cred_b64_val(p[1]);
        if ((c0 | c1) > 63) return false;
        buf[i + 0] = (BYTE)((c1 << 6) | c0);
    } else if (len == 1) {
        return false;
    }
    return true;
}

static bool cred_b64_valid(const WCHAR *in, size_t len)
{
    if ((len & 3u) == 1u) return false;
    for (size_t i = 0; i < len; i++) {
        if (cred_b64_val(in[i]) > 63u) return false;
    }
    return true;
}

static size_t cred_b64_len(size_t byte_len)
{
    return (byte_len / 3u) * 4u + (byte_len % 3u ? (byte_len % 3u) + 1u : 0u);
}

static bool cred_b64_len_checked(size_t byte_len, size_t *out)
{
    size_t q = byte_len / 3u, r = byte_len % 3u, n = 0;
    return tt::checked_mul(q, (size_t)4u, &n) &&
           tt::checked_add(n, r ? r + 1u : (size_t)0u, out);
}

static bool domain_target_match(const wstr &stored, const wstr &query)
{
    if (target_eq(stored, query) || filter_match(stored, query)) return true;
    /* Support leading wildcard credentials such as "*.domain.com" or "*". */
    if (!stored.empty() && stored[0] == '*') {
        if (stored.size() == 1) return true;
        if (stored[1] == '.') {
            size_t suffix_len = stored.size() - 1; /* ".domain.com" */
            if (query.size() > suffix_len) {
                size_t off = query.size() - suffix_len;
                bool ok = true;
                for (size_t i = 0; i < suffix_len; i++) {
                    if (upcase(stored[1 + i]) != upcase(query[off + i])) { ok = false; break; }
                }
                if (ok) return true;
            }
        }
    }
    return false;
}
} // namespace

static WINAPI BOOL tt_CredMarshalCredentialW(DWORD type, void *cred, WCHAR **out)
{
    if (!cred || !out || !tt_mem_writable(out, sizeof(WCHAR *))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WCHAR *p = nullptr;
    size_t out_bytes = 0;
    if (type == CERT_CREDENTIAL_TYPE_) {
        CERT_CREDENTIAL_INFO_ ci{};
        if (!tt_probe_peek_copy(&ci, cred, sizeof ci)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (ci.cbSize < sizeof(ci)) { explicit_bzero(&ci, sizeof ci); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        size_t chars = 3 + cred_b64_len(CERT_HASH_LENGTH_) + 1;
        out_bytes = chars * sizeof(WCHAR);
        p = (WCHAR *)tt_heap_alloc(out_bytes, false);
        if (!p) { explicit_bzero(&ci, sizeof ci); tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
        p[0] = '@'; p[1] = '@'; p[2] = (WCHAR)('A' + type);
        size_t n = cred_b64_encode(ci.rgbHashOfCert, CERT_HASH_LENGTH_, p + 3);
        p[3 + n] = 0;
        explicit_bzero(&ci, sizeof ci);
    } else if (type == USERNAME_TARGET_CREDENTIAL_TYPE_) {
        USERNAME_TARGET_CREDENTIAL_INFO_ ui{};
        if (!tt_probe_peek_copy(&ui, cred, sizeof ui)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        size_t wlen = 0;
        if (!ui.UserName || !tt_safe_wcsnlen(ui.UserName, CRED_MAX_USERNAME_LENGTH + 1, &wlen) || wlen == 0 || wlen > CRED_MAX_USERNAME_LENGTH) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        DWORD bytes = (DWORD)(wlen * sizeof(WCHAR));
        std::unique_ptr<BYTE[]> ubuf(new (std::nothrow) BYTE[bytes]);
        if (!ubuf) { tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
        if (!tt_probe_peek_copy(ubuf.get(), ui.UserName, bytes)) {
            explicit_bzero(ubuf.get(), bytes);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        size_t chars = 3 + cred_b64_len(sizeof(DWORD)) + cred_b64_len(bytes) + 1;
        out_bytes = chars * sizeof(WCHAR);
        p = (WCHAR *)tt_heap_alloc(out_bytes, false);
        if (!p) { explicit_bzero(ubuf.get(), bytes); tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
        p[0] = '@'; p[1] = '@'; p[2] = (WCHAR)('A' + type);
        size_t n = cred_b64_encode((const BYTE *)&bytes, sizeof(DWORD), p + 3);
        n += cred_b64_encode(ubuf.get(), bytes, p + 3 + n);
        p[3 + n] = 0;
        explicit_bzero(ubuf.get(), bytes);
    } else if (type == BINARY_BLOB_CREDENTIAL_TYPE_) {
        BINARY_BLOB_CREDENTIAL_INFO_ bi{};
        if (!tt_probe_peek_copy(&bi, cred, sizeof bi)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (bi.cbBlob == 0 || !bi.pbBlob || !tt_mem_readable(bi.pbBlob, bi.cbBlob)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        size_t b64_blob = 0, chars = 0, alloc_bytes = 0;
        if (!cred_b64_len_checked(bi.cbBlob, &b64_blob) ||
            !tt::checked_add((size_t)(3 + cred_b64_len(sizeof(DWORD)) + 1), b64_blob, &chars) ||
            !tt::checked_mul(chars, sizeof(WCHAR), &alloc_bytes)) {
            tt_set_last_error(ERROR_OUTOFMEMORY_);
            return FALSE;
        }
        if (!tt::can_alloc_hw(bi.cbBlob)) { tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
        std::unique_ptr<BYTE[]> bbuf(new (std::nothrow) BYTE[bi.cbBlob]);
        if (!bbuf) { tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
        if (!tt_probe_peek_copy(bbuf.get(), bi.pbBlob, bi.cbBlob)) {
            explicit_bzero(bbuf.get(), bi.cbBlob);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        out_bytes = alloc_bytes;
        p = (WCHAR *)tt_heap_alloc(alloc_bytes, false);
        if (!p) { explicit_bzero(bbuf.get(), bi.cbBlob); tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
        p[0] = '@'; p[1] = '@'; p[2] = (WCHAR)('A' + type);
        size_t n = cred_b64_encode((const BYTE *)&bi.cbBlob, sizeof(DWORD), p + 3);
        n += cred_b64_encode(bbuf.get(), bi.cbBlob, p + 3 + n);
        p[3 + n] = 0;
        explicit_bzero(bbuf.get(), bi.cbBlob);
    } else {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_poke_copy(out, &p, sizeof p)) {
        explicit_bzero(p, out_bytes);
        tt_heap_free(p);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CredMarshalCredentialA(DWORD type, void *cred, char **out)
{
    if (!out || !tt_mem_writable(out, sizeof(char *))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    WCHAR *w = nullptr;
    if (!tt_CredMarshalCredentialW(type, cred, &w)) return FALSE;
    size_t len = tt_wcslen(w);
    char *a = (char *)tt_heap_alloc(len + 1, false);
    if (!a) {
        explicit_bzero(w, (len + 1) * sizeof(WCHAR));
        tt_heap_free(w);
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return FALSE;
    }
    for (size_t i = 0; i <= len; i++) a[i] = (char)(w[i] & 0x7fu);
    explicit_bzero(w, (len + 1) * sizeof(WCHAR));
    tt_heap_free(w);
    if (!tt_probe_poke_copy(out, &a, sizeof a)) {
        explicit_bzero(a, len + 1);
        tt_heap_free(a);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CredUnmarshalCredentialW(const WCHAR *cred, DWORD *type_out, void **out)
{
    if (!type_out || !out || !tt_mem_writable(type_out, sizeof(DWORD)) ||
        !tt_mem_writable(out, sizeof(void *)) || !tt_poke(out, (void *)nullptr)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string wcred;
    struct ScrubU16 { std::u16string &s; ~ScrubU16() { if (!s.empty()) explicit_bzero(&s[0], s.size() * sizeof(char16_t)); } } scrub{ wcred };
    bool oom = false;
    if (!cred || !tt_peek_guest_wstr(cred, wcred, false, &oom)) {
        tt_set_last_error(oom ? ERROR_OUTOFMEMORY_ : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const WCHAR *s = reinterpret_cast<const WCHAR *>(wcred.c_str());
    size_t total_len = wcred.size();
    if (total_len < 3 || s[0] != '@' || s[1] != '@') {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    unsigned t = cred_b64_val(s[2]);
    if (t > 63 || !tt_poke(type_out, (DWORD)t)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t len = total_len - 3;
    if (t == CERT_CREDENTIAL_TYPE_) {
        BYTE hash[CERT_HASH_LENGTH_];
        if (len != 27 || !cred_b64_decode(s + 3, len, hash)) {
            explicit_bzero(hash, sizeof hash);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        auto *ci = (CERT_CREDENTIAL_INFO_ *)tt_heap_alloc(sizeof(CERT_CREDENTIAL_INFO_), false);
        if (!ci) { explicit_bzero(hash, sizeof hash); tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
        ci->cbSize = sizeof(*ci);
        memcpy(ci->rgbHashOfCert, hash, CERT_HASH_LENGTH_);
        explicit_bzero(hash, sizeof hash);
        if (!tt_poke(type_out, (DWORD)t) || !tt_poke(out, (void *)ci)) {
            explicit_bzero(ci, sizeof(*ci));
            tt_heap_free(ci);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    if (t == USERNAME_TARGET_CREDENTIAL_TYPE_) {
        DWORD sz = 0;
        if (len < 9 || !cred_b64_decode(s + 3, 6, (BYTE *)&sz) || sz == 0 || (sz & 1u) != 0 ||
            sz > CRED_MAX_USERNAME_LENGTH * sizeof(WCHAR) || len - 6 != cred_b64_len(sz)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        size_t alloc_sz = 0;
        if (!tt::checked_add(sizeof(USERNAME_TARGET_CREDENTIAL_INFO_), (size_t)sz + sizeof(WCHAR), &alloc_sz)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        auto *ui = (USERNAME_TARGET_CREDENTIAL_INFO_ *)tt_heap_alloc(alloc_sz, false);
        if (!ui) { tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
        WCHAR *buf = (WCHAR *)(ui + 1);
        if (!cred_b64_decode(s + 9, len - 6, (BYTE *)buf)) {
            explicit_bzero(ui, alloc_sz);
            tt_heap_free(ui);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        buf[sz / sizeof(WCHAR)] = 0;
        ui->UserName = buf;
        if (!tt_poke(type_out, (DWORD)t) || !tt_poke(out, (void *)ui)) {
            explicit_bzero(ui, alloc_sz);
            tt_heap_free(ui);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    if (t == BINARY_BLOB_CREDENTIAL_TYPE_) {
        DWORD sz = 0;
        size_t need_b64 = 0;
        if (len < 8 || !cred_b64_decode(s + 3, 6, (BYTE *)&sz) || sz == 0 ||
            !cred_b64_len_checked(sz, &need_b64) || len - 6 != need_b64) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        size_t alloc_sz = 0;
        if (!tt::checked_add(sizeof(BINARY_BLOB_CREDENTIAL_INFO_), (size_t)sz, &alloc_sz)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        auto *bi = (BINARY_BLOB_CREDENTIAL_INFO_ *)tt_heap_alloc(alloc_sz, false);
        if (!bi) { tt_set_last_error(ERROR_OUTOFMEMORY_); return FALSE; }
        BYTE *buf = (BYTE *)(bi + 1);
        if (!cred_b64_decode(s + 9, len - 6, buf)) {
            explicit_bzero(bi, alloc_sz);
            tt_heap_free(bi);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        bi->cbBlob = sz;
        bi->pbBlob = buf;
        if (!tt_poke(type_out, (DWORD)t) || !tt_poke(out, (void *)bi)) {
            explicit_bzero(bi, alloc_sz);
            tt_heap_free(bi);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI BOOL tt_CredUnmarshalCredentialA(const char *cred, DWORD *type_out, void **out)
{
    std::string acred;
    struct ScrubA { std::string &s; ~ScrubA() { if (!s.empty()) explicit_bzero(&s[0], s.size()); } } scrub_a{ acred };
    bool oom = false;
    if (!cred || !tt_peek_guest_astr(cred, acred, false, &oom)) {
        if (type_out) (void)tt_poke(type_out, (DWORD)0);
        if (out) (void)tt_poke(out, (void *)nullptr);
        tt_set_last_error(oom ? ERROR_OUTOFMEMORY_ : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string w;
    struct ScrubW { std::u16string &s; ~ScrubW() { if (!s.empty()) explicit_bzero(&s[0], s.size() * sizeof(char16_t)); } } scrub_w{ w };
    if (!tt::try_str_reset_resize(w, acred.size())) {
        if (type_out) (void)tt_poke(type_out, (DWORD)0);
        if (out) (void)tt_poke(out, (void *)nullptr);
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return FALSE;
    }
    for (size_t i = 0; i < acred.size(); i++) w[i] = (char16_t)(unsigned char)acred[i];
    return tt_CredUnmarshalCredentialW((const WCHAR *)w.c_str(), type_out, out);
}

static WINAPI BOOL tt_CredIsMarshaledCredentialW(const WCHAR *name)
{
    std::u16string wname;
    struct ScrubU16 { std::u16string &s; ~ScrubU16() { if (!s.empty()) explicit_bzero(&s[0], s.size() * sizeof(char16_t)); } } scrub{ wname };
    bool oom = false;
    if (name && tt_peek_guest_wstr(name, wname, false, &oom) && wname.size() >= 4 &&
        wname[0] == '@' && wname[1] == '@' && wname[2] > 'A') {
        const WCHAR *s = reinterpret_cast<const WCHAR *>(wname.c_str());
        unsigned t = (unsigned)(s[2] - 'A');
        size_t len = wname.size() - 3;
        if (t == CERT_CREDENTIAL_TYPE_) {
            BYTE hash[CERT_HASH_LENGTH_];
            if (len == 27 && cred_b64_decode(s + 3, len, hash)) {
                explicit_bzero(hash, sizeof hash);
                return TRUE;
            }
        } else if (t == USERNAME_TARGET_CREDENTIAL_TYPE_) {
            DWORD sz = 0;
            if (len >= 9 && cred_b64_decode(s + 3, 6, (BYTE *)&sz) && sz > 0 && (sz & 1u) == 0 &&
                sz <= CRED_MAX_USERNAME_LENGTH * sizeof(WCHAR) && len - 6 == cred_b64_len(sz) &&
                cred_b64_valid(s + 9, len - 6))
                return TRUE;
        } else if (t == BINARY_BLOB_CREDENTIAL_TYPE_) {
            DWORD sz = 0;
            size_t need_b64 = 0;
            if (len >= 8 && cred_b64_decode(s + 3, 6, (BYTE *)&sz) && sz > 0 &&
                cred_b64_len_checked(sz, &need_b64) && len - 6 == need_b64 &&
                cred_b64_valid(s + 9, len - 6))
                return TRUE;
        }
    }
    tt_set_last_error(oom ? ERROR_OUTOFMEMORY_ : ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI BOOL tt_CredIsMarshaledCredentialA(const char *name)
{
    std::string aname;
    struct ScrubA { std::string &s; ~ScrubA() { if (!s.empty()) explicit_bzero(&s[0], s.size()); } } scrub_a{ aname };
    bool oom = false;
    if (!name || !tt_peek_guest_astr(name, aname, false, &oom)) {
        tt_set_last_error(oom ? ERROR_OUTOFMEMORY_ : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string w;
    struct ScrubW { std::u16string &s; ~ScrubW() { if (!s.empty()) explicit_bzero(&s[0], s.size() * sizeof(char16_t)); } } scrub_w{ w };
    if (!tt::try_str_reset_resize(w, aname.size())) {
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return FALSE;
    }
    for (size_t i = 0; i < aname.size(); i++) w[i] = (char16_t)(unsigned char)aname[i];
    return tt_CredIsMarshaledCredentialW((const WCHAR *)w.c_str());
}

template <class C> static BOOL cred_read_domain(CRED_TARGET_INFO_<C> *ti, DWORD flags, DWORD *count, CREDENTIAL_<C> ***out)
{
    if (!count || !out || !tt_mem_writable(count, sizeof(DWORD)) || !tt_mem_writable(out, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_poke(count, (DWORD)0) || !tt_poke(out, (CREDENTIAL_<C> **)nullptr)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!ti || !tt_mem_readable(ti, sizeof(*ti))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    CRED_TARGET_INFO_<C> info{};
    memcpy(&info, ti, sizeof info);
    std::vector<DWORD> types;
    if (info.CredTypeCount > 0) {
        size_t tbytes = 0;
        if (!info.CredTypes || !tt::checked_mul((size_t)info.CredTypeCount, sizeof(DWORD), &tbytes) ||
            !tt_mem_readable(info.CredTypes, tbytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt::try_vec_grow(types, info.CredTypeCount)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        types.resize(info.CredTypeCount);
        if (!tt_peek_copy(types.data(), info.CredTypes, tbytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    std::vector<wstr> targets;
    auto add_target = [&](const C *s) {
        if (!s) return true;
        size_t slen = 0;
        if constexpr (sizeof(C) == 1) {
            if (!tt_safe_cstrnlen(s, CRED_MAX_GENERIC_TARGET_NAME_LENGTH + 1, &slen)) return false;
        } else {
            if (!tt_safe_cwcsnlen(s, CRED_MAX_GENERIC_TARGET_NAME_LENGTH + 1, &slen)) return false;
        }
        if (slen > 0) targets.push_back(in_str(s));
        return true;
    };
    if (!add_target(info.TargetName) || !add_target(info.DnsServerName) || !add_target(info.NetbiosServerName) ||
        !add_target(info.DnsDomainName) || !add_target(info.NetbiosDomainName) || !add_target(info.DnsTreeName)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (targets.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags & ~1u /* CRED_CACHE_TARGET_INFORMATION */) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }

    std::vector<cred_rec> all, v;
    DWORD err = 0;
    if (!store_list(NULL, &all, &err)) { tt_set_last_error(err); return FALSE; }
    for (const cred_rec &r : all) {
        bool type_ok = false;
        if (!types.empty()) {
            for (DWORD tp : types) if (tp == r.type) { type_ok = true; break; }
        } else {
            type_ok = (r.type == CRED_TYPE_DOMAIN_PASSWORD || r.type == CRED_TYPE_DOMAIN_CERTIFICATE ||
                       r.type == CRED_TYPE_DOMAIN_VISIBLE_PASSWORD || r.type == CRED_TYPE_DOMAIN_EXTENDED);
        }
        if (!type_ok) continue;
        bool name_ok = false;
        for (const wstr &t : targets) {
            if (domain_target_match(r.target, t)) { name_ok = true; break; }
        }
        if (name_ok) v.push_back(r);
    }
    for (cred_rec &r : all) OPENSSL_cleanse(r.blob.data(), r.blob.size());
    if (v.empty()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    size_t hdr_sz = 0, total = 0;
    if (!cred_pack_sizes<C>(v, &hdr_sz, &total)) {
        for (cred_rec &r : v) OPENSSL_cleanse(r.blob.data(), r.blob.size());
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return FALSE;
    }
    char *b = (char *)tt_heap_alloc(total, false);
    if (!b) {
        for (cred_rec &r : v) OPENSSL_cleanse(r.blob.data(), r.blob.size());
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return FALSE;
    }
    CREDENTIAL_<C> **arr = (CREDENTIAL_<C> **)b;
    char *p = b + hdr_sz;
    for (size_t i = 0; i < v.size(); i++) {
        size_t rsz = 0;
        out_size_checked<C>(v[i], &rsz);
        arr[i] = out_fill<C>(v[i], p);
        p += rsz;
    }
    for (cred_rec &r : v) OPENSSL_cleanse(r.blob.data(), r.blob.size());
    DWORD n = (DWORD)v.size();
    if (!tt_poke(count, n) || !tt_poke(out, arr)) {
        (void)tt_poke(count, (DWORD)0);
        (void)tt_poke(out, (CREDENTIAL_<C> **)nullptr);
        OPENSSL_cleanse(b, total);
        tt_heap_free(b);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CredReadDomainCredentialsW(CRED_TARGET_INFO_<WCHAR> *ti, DWORD flags, DWORD *n, CREDENTIALW_ ***out)
{ return cred_read_domain<WCHAR>(ti, flags, n, out); }
static WINAPI BOOL tt_CredReadDomainCredentialsA(CRED_TARGET_INFO_<char> *ti, DWORD flags, DWORD *n, CREDENTIALA_ ***out)
{ return cred_read_domain<char>(ti, flags, n, out); }

namespace tt_sec {
BOOL cred_rename_u16(const WCHAR *old_target, size_t old_len, const WCHAR *new_target, size_t new_len,
                     DWORD type, DWORD flags)
{
    if (flags != 0) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    if (!valid_type(type)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t maxt = domain_type(type) ? CRED_MAX_DOMAIN_TARGET_NAME_LENGTH : CRED_MAX_GENERIC_TARGET_NAME_LENGTH;
    if (!old_target || !new_target || old_len == 0 || new_len == 0 || old_len > maxt || new_len > maxt) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    wstr old_w(old_target, old_target + old_len);
    wstr new_w(new_target, new_target + new_len);
    std::string old_key, new_key;
    if (!key_of(type, old_w, &old_key) || !key_of(type, new_w, &new_key)) {
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return FALSE;
    }

    CredWriteGate gate;
    if (!gate.locked()) { tt_set_last_error(ERROR_NO_SUCH_LOGON_SESSION_); return FALSE; }
    std::vector<cred_rec> existing;
    DWORD err = 0;
    if (!store_list(&old_key, &existing, &err)) { tt_set_last_error(err); return FALSE; }
    if (existing.empty()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }

    cred_rec rec = std::move(existing[0]);
    for (size_t i = 1; i < existing.size(); i++) OPENSSL_cleanse(existing[i].blob.data(), existing[i].blob.size());
    if (rec.flags & CRED_FLAGS_USERNAME_TARGET) {
        OPENSSL_cleanse(rec.blob.data(), rec.blob.size());
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (old_key != new_key) {
        std::vector<cred_rec> dst;
        if (!store_list(&new_key, &dst, &err)) {
            OPENSSL_cleanse(rec.blob.data(), rec.blob.size());
            tt_set_last_error(err);
            return FALSE;
        }
        bool exists = !dst.empty();
        for (cred_rec &r : dst) OPENSSL_cleanse(r.blob.data(), r.blob.size());
        if (exists) {
            OPENSSL_cleanse(rec.blob.data(), rec.blob.size());
            tt_set_last_error(183 /* ERROR_ALREADY_EXISTS */);
            return FALSE;
        }
    }

    rec.target = std::move(new_w);
    rec.written = now_ft();
    if (!store_put(rec, &err)) {
        OPENSSL_cleanse(rec.blob.data(), rec.blob.size());
        tt_set_last_error(err);
        return FALSE;
    }
    OPENSSL_cleanse(rec.blob.data(), rec.blob.size());
    if (old_key != new_key) {
        bool found = false;
        if (!store_delete(old_key, &found, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
    }
    return TRUE;
}
} // namespace tt_sec

TT_EXPORTS("advapi32", credman,
    TT_X(CredWriteW), TT_X(CredWriteA), TT_X(CredReadW), TT_X(CredReadA), TT_X(CredDeleteW), TT_X(CredDeleteA),
    TT_X(CredEnumerateW), TT_X(CredEnumerateA), TT_X(CredFree), TT_X(CredGetSessionTypes),
    TT_X(CredMarshalCredentialW), TT_X(CredMarshalCredentialA), TT_X(CredUnmarshalCredentialW), TT_X(CredUnmarshalCredentialA),
    TT_X(CredIsMarshaledCredentialW), TT_X(CredIsMarshaledCredentialA),
    TT_X(CredReadDomainCredentialsW), TT_X(CredReadDomainCredentialsA))
