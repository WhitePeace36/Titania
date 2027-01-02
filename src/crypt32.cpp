/*
 * crypt32: certificate, CRL and CTL contexts and the stores that hold them.
 *
 * Contexts: a context's encoded bytes and decoded CERT_INFO/CRL_INFO/CTL_INFO (from crypt_asn1's
 * decoders, as Windows decodes them) are shared, immutable data; its properties live in a
 * property set that a context and its links share. Adding a context to a store copies it (new
 * properties, same data); CertAdd*LinkToStore and collection stores return links that share the
 * properties of the context they point to. A context with outside references keeps its store
 * alive; CertCloseStore(CERT_CLOSE_STORE_CHECK_FLAG) then fails with CRYPT_E_PENDING_CLOSE.
 * Enumeration follows insertion order and survives deleting the previous context.
 *
 * Stores: memory, collection (live: siblings are enumerated as they are), registry (an HKEY with
 * Certificates/CRLs/CTLs subkeys holding serialized elements, written through on every change: one
 * that cannot be saved fails and changes nothing in memory either),
 * file (serialized store, PKCS#7 or one certificate; written back with
 * CERT_FILE_STORE_COMMIT_ENABLE_FLAG or CertControlStore(COMMIT)), PKCS#7, serialized, message,
 * and the system stores: Software\Microsoft\SystemCertificates\<name> under HKCU and HKLM (and
 * the policy/enterprise locations), with the host's CA bundle as the read-only third-party root
 * store (AuthRoot) inside ROOT.
 */
#include "crypt_int.h"
#include "ms_roots.h"
#include "util/as_process.h"
#include "util/ascii.h"
#include "util/close_error.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/guest_probe.h"
#include "util/reg_list.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/x509v3.h>
#include <sched.h>
#include <openssl/pkcs7.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <algorithm>
#include <atomic>
#include <unordered_map>
#include <unordered_set>
#include <new>
#include <errno.h>
#include <dirent.h>

uint64_t tt_reg_generation(void);   /* src/registry.cpp: moves with every write to the registry */
extern DWORD tt_ads_resolve_unix(const char *wpath, char **out_unix, char **out_base_unix, bool *is_ads);
extern DWORD tt_file_xattr_access_check(const char *upath, bool is_dir, DWORD desired, DWORD *granted_out);
using namespace cr;

#define CR_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

namespace {

constexpr DWORD CTX_MAGIC = 0x58544343, STORE_MAGIC = 0x52545343, E_ACCESSDENIED_ = 0x80070005;
enum ctype { CT_CERT = 0, CT_CRL = 1, CT_CTL = 2 };
constexpr DWORD PROP_CERT = 32, PROP_CRL = 33, PROP_CTL = 34;
constexpr DWORD CLOSE_FORCE = 1, CLOSE_CHECK = 2;
constexpr DWORD OPEN_NO_CRYPT_RELEASE = 1, OPEN_DELETE = 0x10, OPEN_CREATE_NEW = 0x2000, OPEN_EXISTING = 0x4000, OPEN_READONLY = 0x8000,
                OPEN_FILE_COMMIT = 0x10000, OPEN_UPDATE_KEYID = 0x20000, OPEN_BACKUP_RESTORE = 0x800, OPEN_MAXIMUM_ALLOWED = 0x1000;

/* immutable data of a context */
struct cdata {
    LONG refs = 1;
    ctype type;
    std::vector<BYTE> der;
    void *info = nullptr;                  /* CERT_INFO / CRL_INFO / CTL_INFO (LocalAlloc) */
    X509 *x = nullptr;                     /* certificates: parsed by OpenSSL too (signatures, chains) */
    X509_CRL *crl = nullptr;
    std::vector<BYTE> ctl_content;         /* CTLs: the CertificateTrustList inside the signed message */
    void *ctl_msg = nullptr;
    BYTE sha1[20]; bool sha1_done = false;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
};
struct context;
struct prop { DWORD id; std::vector<BYTE> v; bool local = false; /* set on the context alone, not saved */ };
/* properties, shared by a context and its links */
struct cprops {
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<prop> list;
    std::atomic<bool> archived { false };  /* cached presence of CERT_ARCHIVED_PROP_ID (19) */
    std::vector<context *> idx_owners;     /* stored CT_CERT contexts indexed in their store's cert_idx */
    ULONG_PTR key_handle = 0; DWORD key_spec = 0; bool has_key_ctx = false, key_ncrypt = false, key_release = false;   /* CERT_KEY_CONTEXT */
    void sync_archived() {
        bool a = false;
        for (const auto &x : list) if (x.id == 19 /* CERT_ARCHIVED_PROP_ID */) { a = true; break; }
        archived.store(a, std::memory_order_release);
    }
};
struct Sha1Key {
    BYTE b[20];
    bool operator==(const Sha1Key &o) const { return memcmp(b, o.b, 20) == 0; }
};
struct Sha1Hash {
    size_t operator()(const Sha1Key &k) const noexcept
    {
        uint64_t h1, h2;
        uint32_t h3;
        memcpy(&h1, k.b, 8);
        memcpy(&h2, k.b + 8, 8);
        memcpy(&h3, k.b + 16, 4);
        uint64_t x = h1 ^ (h2 * 0x9e3779b97f4a7c15ull) ^ ((uint64_t)h3 * 0xbf58476d1ce4e5b9ull);
        x ^= x >> 30;
        return (size_t)x;
    }
};
struct store;
struct context {
    union { CERT_CONTEXT cert; CRL_CONTEXT crl; CTL_CONTEXT ctl; } pub;   /* first: PCCERT_CONTEXT etc. point here */
    DWORD magic = CTX_MAGIC;
    LONG ext = 1;                          /* outside references */
    cdata *d;
    cprops *p;
    store *st = nullptr;
    bool in_store = false;
    bool indexed = false;
    bool custom_hash = false;
    bool subj_indexed = false;
    Sha1Key idx_hash{};
    uint64_t subj_hash = 0;
    uint64_t seq = 0;                      /* position in its store */
    context *link = nullptr;               /* links: the context this one points to (holds a reference) */
};

enum skind { SK_MEMORY, SK_COLLECTION, SK_REG, SK_FILE };
struct sibling { struct store *s; DWORD flags, prio; };
pthread_rwlock_t store_table_lock = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_set<void *> *live_stores;
struct store {
    DWORD magic = STORE_MAGIC;
    LONG refs = 1, handles = 0;
    skind kind = SK_MEMORY;
    DWORD flags = 0;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<context *> items;
    std::unordered_map<Sha1Key, std::vector<context *>, Sha1Hash> cert_idx;
    std::unordered_map<uint64_t, std::vector<context *>> subj_idx;
    size_t custom_hash_count = 0;
    size_t cert_unindexed_count = 0;
    size_t subj_unindexed_count = 0;
    uint64_t next_seq = 1;
    std::vector<sibling> sibs;
    HANDLE hkey = nullptr;                 /* SK_REG */
    std::string cert_dir;                  /* SK_REG: CurrentUser\My's certificates are files here (unix path) */
    std::u16string win_path; HANDLE hfile = nullptr; bool commit = false; int file_fmt = 0;   /* SK_FILE: 0 serialized, 1 PKCS#7 */
    /* SK_FILE: changes made (store_changed) and saved; file_save runs one at a time under io_lock */
    uint64_t dirty_gen = 0, flushed_gen = 0;
    pthread_mutex_t io_lock = PTHREAD_MUTEX_INITIALIZER;
    /* one change at a time: saved first (SK_REG), then made in items. Taken before lock, not by loading */
    pthread_mutex_t change_lock = PTHREAD_MUTEX_INITIALIZER;
    bool readonly = false, permanent = false, tls_trust = false;
    DWORD access = 0;                      /* CERT_ACCESS_STATE_PROP_ID bits for its contexts */
    DWORD load_err = 0;                    /* why something in it could not be read (store_load_error) */
    uint64_t tried_gen = 0, tried_ms = 0;  /* the last try: the registry's generation before it, when */
    std::string sys_name; DWORD sys_loc = 0;   /* a system store: what its collection was opened as */
    std::vector<prop> props;               /* CertSetStoreProperty */
    store() = default;
};

store *store_new()
{
    store *s = new (std::nothrow) store{};
    if (!s) return nullptr;
    bool ok = false;
    {
        tt::SysvScopedWrLock l(store_table_lock);
        alignas(std::unordered_set<void *>) static unsigned char buf[sizeof(std::unordered_set<void *>)];
        if (!live_stores) live_stores = new (buf) std::unordered_set<void *>();
        if (tt::try_hash_insert_probe(*live_stores)) {
            live_stores->insert(s);
            ok = true;
        }
    }
    if (!ok) { delete s; return nullptr; }
    return s;
}

void store_addref(store *s) { __atomic_add_fetch(&s->refs, 1, __ATOMIC_ACQ_REL); }
DWORD store_free(store *s);
/* 0, or why the file store that this freed could not be saved */
DWORD store_release(store *s)
{
    if (!s || s->permanent) return 0;
    LONG r = __atomic_load_n(&s->refs, __ATOMIC_ACQUIRE);
    while (r > 1) {
        if (__atomic_compare_exchange_n(&s->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return 0;
    }
    bool drop = false;
    {
        tt::SysvScopedWrLock l(store_table_lock);
        if (__atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL) == 0) {
            if (live_stores) live_stores->erase(s);
            drop = true;
        }
    }
    return drop ? store_free(s) : 0;
}
store *store_grant_handle(store *s)
{
    if (s && !s->permanent) {
        tt::SysvScopedRdLock l(store_table_lock);
        __atomic_add_fetch(&s->handles, 1, __ATOMIC_ACQ_REL);
    }
    return s;
}
struct store_ref {
    store *p;
    explicit store_ref(store *s = nullptr) : p(s) {}
    store_ref(const store_ref &) = delete;
    store_ref &operator=(const store_ref &) = delete;
    store_ref(store_ref &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~store_ref() { store_release(p); }
    store *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
    store *get() const { return p; }
};
store_ref as_store(const void *h)
{
    if (!h) return store_ref{};
    tt::SysvScopedRdLock l(store_table_lock);
    if (!live_stores || !live_stores->count((void *)h)) return store_ref{};
    store *s = (store *)h;
    if (!s->permanent) __atomic_add_fetch(&s->refs, 1, __ATOMIC_ACQ_REL);
    return store_ref(s);
}
/* a freed context fails the check (its magic is cleared): read after the free on purpose (no_sanitize_address/thread: make asan/tsan) */
__attribute__((no_sanitize_address, no_sanitize_thread)) context *as_ctx(const void *p) { if (!p || !tt_mem_readable(p, sizeof(context))) return nullptr; context *c = (context *)p; return c->magic == CTX_MAGIC ? c : nullptr; }

void data_release(cdata *d)
{
    if (!d || __atomic_sub_fetch(&d->refs, 1, __ATOMIC_ACQ_REL)) return;
    if (d->info) tt_heap_free(d->info);
    if (d->x) X509_free(d->x);
    if (d->crl) X509_CRL_free(d->crl);
    if (d->ctl_msg) CR_API("crypt32", "CryptMsgClose", BOOL (WINAPI *)(void *))(d->ctl_msg);
    delete d;
}
void key_ctx_release(cprops *p)
{
    if (p->has_key_ctx && p->key_handle && p->key_release) {
        if (p->key_ncrypt) CR_API("ncrypt", "NCryptFreeObject", LONG (WINAPI *)(ULONG_PTR))(p->key_handle);
        else CR_API("advapi32", "CryptReleaseContext", BOOL (WINAPI *)(ULONG_PTR, DWORD))(p->key_handle, 0);
    }
    p->has_key_ctx = false; p->key_handle = 0;
}
void props_release(cprops *p)
{
    if (!p || __atomic_sub_fetch(&p->refs, 1, __ATOMIC_ACQ_REL)) return;
    key_ctx_release(p);
    delete p;
}
void ctx_free(context *c);
context *ctx_addref(context *c)
{
    if (c && __atomic_add_fetch(&c->ext, 1, __ATOMIC_ACQ_REL) == 1 && c->st) store_addref(c->st);
    return c;
}
/* a store's context: the last reference drops under the store lock, so that a concurrent delete or
 * RESYNC (which free contexts without references, under the same lock) and this release never both
 * free it (bug: the unlocked decrement let both see "no references") */
WINAPI void ctx_release(context *c)
{
    if (!c) return;
    store *s = c->st;
    if (!s) { if (!__atomic_sub_fetch(&c->ext, 1, __ATOMIC_ACQ_REL)) ctx_free(c); return; }
    bool last, mine;
    { tt::SysvScopedLock l(s->lock); last = !__atomic_sub_fetch(&c->ext, 1, __ATOMIC_ACQ_REL); mine = last && !c->in_store; }
    if (!last) return;
    if (mine) ctx_free(c);
    store_release(s);
}
void ctx_free(context *c)
{
    context *link = c->link;
    data_release(c->d); props_release(c->p);
    tt::kill_magic(c->magic);
    delete c;
    if (link) ctx_release(link);
}
void fill_pub(context *c)
{
    switch (c->d->type) {
    case CT_CERT: c->pub.cert = { 1, c->d->der.data(), (DWORD)c->d->der.size(), (CERT_INFO *)c->d->info, c->st }; break;
    case CT_CRL: c->pub.crl = { 1, c->d->der.data(), (DWORD)c->d->der.size(), (CRL_INFO *)c->d->info, c->st }; break;
    case CT_CTL: c->pub.ctl = { 0x10001, c->d->der.data(), (DWORD)c->d->der.size(), (CTL_INFO *)c->d->info, c->st, c->d->ctl_msg,
                               c->d->ctl_content.data(), (DWORD)c->d->ctl_content.size() }; break;
    }
}
/* the store of contexts created outside any store (CertCreateCertificateContext): never freed */
store *world()
{
    static store *w;
    store *s = __atomic_load_n(&w, __ATOMIC_ACQUIRE);
    if (s) return s;
    store *n = store_new();
    if (!n) return nullptr;
    n->permanent = true;
    if (__atomic_compare_exchange_n(&w, &s, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return n;
    n->permanent = false;
    store_release(n);
    return s;
}
/* a new context (one outside reference) */
context *ctx_new(cdata *d, cprops *p, store *st)
{
    store *owner = st ? st : world();
    if (!owner) return nullptr;
    context *c = new (std::nothrow) context();
    if (!c) return nullptr;
    c->d = d; c->p = p; c->st = owner;
    memset(&c->pub, 0, sizeof c->pub);
    fill_pub(c);
    store_addref(c->st);   /* for the outside reference */
    return c;
}
context *ctx_target(context *c) { while (c->link) c = c->link; return c; }

/* ---- parsing ---- */
bool ctl_parse(cdata *d, DWORD *err)
{
    typedef void *(WINAPI *open_t)(DWORD, DWORD, DWORD, ULONG_PTR, void *, void *);
    typedef BOOL (WINAPI *update_t)(void *, const BYTE *, DWORD, BOOL);
    typedef BOOL (WINAPI *param_t)(void *, DWORD, DWORD, void *, DWORD *);
    typedef BOOL (WINAPI *close_t)(void *);
    void *m = CR_API("crypt32", "CryptMsgOpenToDecode", open_t)(0x10001, 0, 0, 0, nullptr, nullptr);
    if (!m) { *err = tt_get_last_error(); return false; }
    char oid[64] = ""; DWORD ol = sizeof oid, len = 0;
    if (!CR_API("crypt32", "CryptMsgUpdate", update_t)(m, d->der.data(), (DWORD)d->der.size(), TRUE)) {
        *err = tt_get_last_error(); CR_API("crypt32", "CryptMsgClose", close_t)(m); return false;
    }
    if (!CR_API("crypt32", "CryptMsgGetParam", param_t)(m, 4 /* CMSG_INNER_CONTENT_TYPE_PARAM */, 0, oid, &ol) || strcmp(oid, "1.3.6.1.4.1.311.10.1") ||
        !CR_API("crypt32", "CryptMsgGetParam", param_t)(m, 2 /* CMSG_CONTENT_PARAM */, 0, nullptr, &len)) {
        *err = E_UNEXPECTED_ENCODING; CR_API("crypt32", "CryptMsgClose", close_t)(m); return false;
    }
    if (len && !tt::try_alloc_probe(len)) {
        *err = ERROR_NOT_ENOUGH_MEMORY; CR_API("crypt32", "CryptMsgClose", close_t)(m); return false;
    }
    d->ctl_content.resize(len);
    if (len && !CR_API("crypt32", "CryptMsgGetParam", param_t)(m, 2, 0, d->ctl_content.data(), &len)) {
        *err = tt_get_last_error(); CR_API("crypt32", "CryptMsgClose", close_t)(m); return false;
    }
    d->ctl_content.resize(len);
    d->info = decode_alloc(x509_type(37), d->ctl_content.data(), d->ctl_content.size(), err);
    if (!d->info) { CR_API("crypt32", "CryptMsgClose", close_t)(m); return false; }
    d->ctl_msg = m;
    return true;
}
cdata *data_from_der(ctype t, const BYTE *der, size_t n, DWORD *err)
{
    if (!der || !n) { *err = E_ASN1_EOD; return nullptr; }
    if (!tt_mem_readable(der, n)) { *err = 0xC0000005u; return nullptr; }
    if (der[0] != 0x30) {
        if ((der[0] & 0x1F) == 0x1F) {
            size_t i = 1;
            while (i < n && (der[i] & 0x80)) i++;
            if (i >= n) { *err = E_ASN1_EOD; return nullptr; }
        }
        *err = E_ASN1_BADTAG; return nullptr;
    }
    /* Win11 msasn1 validates the first inner tag (TBSCertificate/TBSCertList = SEQUENCE 0x30) before scanning to EOC on indefinite-length encodings. */
    if ((t == CT_CERT || t == CT_CRL) && n >= 3 && der[1] == 0x80 && der[2] != 0x30 && der[2] != 0x00) {
        *err = E_ASN1_BADTAG;
        return nullptr;
    }
    tlv w;
    if (!der_read(der, n, w, err)) return nullptr;
    cdata *d = new (std::nothrow) cdata();
    if (!d) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
    if (w.total && !tt::try_alloc_probe(w.total)) { delete d; *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
    d->type = t;
    d->der.assign(der, der + w.total);   /* trailing bytes are not part of it */
    if (t == CT_CERT || t == CT_CRL) {
        d->info = decode_alloc(x509_type(t == CT_CERT ? 2 : 3), d->der.data(), d->der.size(), err);
        if (!d->info) { delete d; return nullptr; }
        const unsigned char *p = d->der.data();
        if (t == CT_CERT) d->x = d2i_X509(NULL, &p, (long)d->der.size());
        else d->crl = d2i_X509_CRL(NULL, &p, (long)d->der.size());
    } else if (!ctl_parse(d, err)) { delete d; return nullptr; }
    return d;
}
const BYTE *data_sha1(cdata *d)
{
    tt::SysvScopedLock l(d->lock);
    if (!d->sha1_done) { unsigned n = 20; EVP_Digest(d->der.data(), d->der.size(), d->sha1, &n, EVP_sha1(), NULL); d->sha1_done = true; }
    return d->sha1;
}
DWORD prop_of_type(ctype t) { return t == CT_CERT ? PROP_CERT : t == CT_CRL ? PROP_CRL : PROP_CTL; }
bool is_hash_prop(DWORD id) { return id == 3 || id == 4 || id == 15 || id == 24 || id == 25 || id == 28 || id == 29 || id == 107; }

/* ================================================================== serialization */
struct ser_hdr { DWORD id, enc, cb; };
const BYTE file_magic[8] = { 0, 0, 0, 0, 'C', 'E', 'R', 'T' };
void ser_put(std::vector<BYTE> &o, DWORD id, const BYTE *d, size_t n)
{
    ser_hdr h = { id, 1, (DWORD)n };
    o.insert(o.end(), (const BYTE *)&h, (const BYTE *)&h + sizeof h);
    if (n) o.insert(o.end(), d, d + n);
}
std::vector<prop> props_of(cprops *p) { tt::SysvScopedLock l(p->lock); return p->list; }
void serialize_el(const cdata *d, const std::vector<prop> &list, bool omit_hashes, std::vector<BYTE> &o)
{
    /* newest property first, as Windows keeps them (Win11 26100: a SHA-256 hash fetched after the cached SHA-1
     * comes before it) */
    for (auto it = list.rbegin(); it != list.rend(); ++it)
        if (!(omit_hashes && is_hash_prop(it->id))) ser_put(o, it->id, it->v.data(), it->v.size());
    ser_put(o, prop_of_type(d->type), d->der.data(), d->der.size());
}
void serialize_ctx(const context *c, bool omit_hashes, std::vector<BYTE> &o) { serialize_el(c->d, props_of(c->p), omit_hashes, o); }
/* one serialized element -> (type, data, properties); false when malformed */
bool parse_element(const BYTE *d, size_t n, size_t *used, ctype *t, cdata **data, std::vector<prop> &props, DWORD *err, DWORD allowed_types = 0xFFFFFFFFu)
{
    size_t o = 0;
    *data = nullptr;
    while (n - o >= sizeof(ser_hdr)) {
        ser_hdr h; memcpy(&h, d + o, sizeof h);
        if (!h.id) break;   /* end of a serialized store */
        if (h.cb > n - o - sizeof h) { *err = 1100 /* ERROR_END_OF_MEDIA */; return false; }
        const BYTE *v = d + o + sizeof h;
        o += sizeof h + h.cb;
        if (h.id == PROP_CERT || h.id == PROP_CRL || h.id == PROP_CTL) {
            *t = h.id == PROP_CERT ? CT_CERT : h.id == PROP_CRL ? CT_CRL : CT_CTL;
            if (!(allowed_types & (1u << ((DWORD)*t + 1)))) { *err = E_INVALIDARG_; return false; }
            if (h.enc != 1) { *err = ERROR_FILE_NOT_FOUND; return false; }
            *data = data_from_der(*t, v, h.cb, err);
            if (used) *used = o;
            return *data != nullptr;
        }
        std::vector<BYTE> pv;
        if (h.cb) {
            if (!tt::try_vec_grow(pv, h.cb)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
            pv.assign(v, v + h.cb);
        }
        if (!tt::try_vec_grow(props, props.size() + 1u)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
        props.push_back({ h.id, std::move(pv) });
    }
    *err = ERROR_INVALID_DATA;
    return false;
}

/* ================================================================== store contents */
void set_prop_raw(cprops *p, DWORD id, const BYTE *d, size_t n);
/* the SHA-1 property; Windows caches it on stored contexts it compares (so CertSaveStore writes it),
 * without mutating a detached source context passed to CertAddCertificateContextToStore */
bool ctx_hash_20(const context *c, BYTE out[20], bool cache = true)
{
    if (c->p) {
        tt::SysvScopedLock l(c->p->lock);
        for (auto &x : c->p->list) if (x.id == 3 && x.v.size() == 20) { memcpy(out, x.v.data(), 20); return true; }
    }
    memcpy(out, data_sha1(c->d), 20);
    if (cache && c->p) set_prop_raw(c->p, 3, out, 20);
    return true;
}
bool matches_for_add(context *a, context *b)
{
    if (a->d->type != b->d->type) return false;
    if (a->d->type == CT_CERT) { BYTE ha[20], hb[20]; ctx_hash_20(a, ha, true); ctx_hash_20(b, hb, false); return !memcmp(ha, hb, 20); }
    if (a->d->type == CT_CRL) {   /* the same issuer's CRL, both base or both delta */
        const CRL_INFO *x = (CRL_INFO *)a->d->info, *y = (CRL_INFO *)b->d->info;
        if (x->Issuer.cbData != y->Issuer.cbData || memcmp(x->Issuer.pbData, y->Issuer.pbData, x->Issuer.cbData)) return false;
        auto delta = [](const CRL_INFO *i) { for (DWORD k = 0; k < i->cExtension; k++) if (!strcmp(i->rgExtension[k].pszObjId, "2.5.29.27")) return true; return false; };
        return delta(x) == delta(y);
    }
    const CTL_INFO *x = (CTL_INFO *)a->d->info, *y = (CTL_INFO *)b->d->info;   /* CTLs: same list identifier and usage */
    if (x->ListIdentifier.cbData != y->ListIdentifier.cbData || (x->ListIdentifier.cbData && memcmp(x->ListIdentifier.pbData, y->ListIdentifier.pbData, x->ListIdentifier.cbData))) return false;
    if (x->SubjectUsage.cUsageIdentifier != y->SubjectUsage.cUsageIdentifier) return false;
    for (DWORD i = 0; i < x->SubjectUsage.cUsageIdentifier; i++) if (strcmp(x->SubjectUsage.rgpszUsageIdentifier[i], y->SubjectUsage.rgpszUsageIdentifier[i])) return false;
    return true;
}
uint64_t newer_key(const context *c)
{
    switch (c->d->type) {
    case CT_CERT: return ft64(((CERT_INFO *)c->d->info)->NotBefore);
    case CT_CRL: return ft64(((CRL_INFO *)c->d->info)->ThisUpdate);
    default: return ft64(((CTL_INFO *)c->d->info)->ThisUpdate);
    }
}
/* true when to lacked one */
bool add_missing(std::vector<prop> &to, const std::vector<prop> &from)
{
    size_t n = to.size();
    for (auto &p : from) {
        bool have = false;
        for (auto &q : to) if (q.id == p.id) have = true;
        if (!have) {
            std::vector<BYTE> vcopy;
            if (!tt::try_vec_grow(vcopy, p.v.size()) ||
                !tt::try_vec_grow(to, to.size() + 1u))
                break;
            vcopy.assign(p.v.begin(), p.v.end());
            to.push_back({ p.id, std::move(vcopy) });   /* (saved with the element, whatever it was there) */
        }
    }
    return to.size() != n;
}
void copy_missing_props(cprops *to, cprops *from)
{
    if (to == from) return;
    std::vector<prop> src = props_of(from);
    tt::SysvScopedLock l(to->lock);
    add_missing(to->list, src);
    to->sync_archived();
}

bool prop_set_move(std::vector<prop> &list, DWORD id, std::vector<BYTE> &&v)
{
    for (auto &x : list) if (x.id == id) { x.v = std::move(v); return true; }
    if (!tt::try_vec_grow(list, list.size() + 1u)) return false;
    list.push_back({ id, std::move(v) });
    return true;
}
bool prop_set(std::vector<prop> &list, DWORD id, const BYTE *d, size_t n)
{
    std::vector<BYTE> v;
    if (n) {
        if (!tt::try_vec_grow(v, n)) return false;
        v.assign(d, d + n);
    }
    return prop_set_move(list, id, std::move(v));
}
/* the savers: 0 or the error, and then what was stored before is still stored */
[[nodiscard]] DWORD reg_write(store *s, cdata *d, std::vector<prop> &list);
[[nodiscard]] DWORD reg_delete(store *s, cdata *d);
[[nodiscard]] DWORD file_save(store *s, bool force, bool *wrote = nullptr);
bool file_dirty(store *s) { return __atomic_load_n(&s->dirty_gen, __ATOMIC_ACQUIRE) != __atomic_load_n(&s->flushed_gen, __ATOMIC_ACQUIRE); }
void tls_trust_changed();
/* the contents changed (and, in a registry store, are saved already) */
void store_changed(store *s)
{
    if (s->kind == SK_FILE) __atomic_add_fetch(&s->dirty_gen, 1, __ATOMIC_ACQ_REL);
    if (s->kind == SK_FILE || s->kind == SK_REG) trust_changed();
    if (s->kind == SK_REG && s->tls_trust) tls_trust_changed();
}
struct change_guard {
    store *s;
    explicit change_guard(store *st) : s(st) { if (s) pthread_mutex_lock(&s->change_lock); }
    ~change_guard() { if (s) pthread_mutex_unlock(&s->change_lock); }
    change_guard(const change_guard &) = delete;
    change_guard &operator=(const change_guard &) = delete;
};
/* saves an element that takes the place of others (a registry store; elsewhere nothing happens yet) */
[[nodiscard]] DWORD reg_replace(store *s, cdata *d, std::vector<prop> &list, const std::vector<context *> &olds)
{
    if (s->kind != SK_REG) return 0;
    DWORD err = reg_write(s, d, list);
    if (err) return err;
    for (context *x : olds)
        if (!err && memcmp(data_sha1(x->d), data_sha1(d), 20)) err = reg_delete(s, x->d);   /* (the same certificate has the same key) */
    if (!err) return 0;
    /* one stays: the others back, the new one out. As far as that can be saved: nothing more to be done if not */
    (void)!reg_delete(s, d);
    for (context *x : olds) { std::vector<prop> l = props_of(x->p); (void)!reg_write(s, x->d, l); }
    return err;
}
/* the store a collection adds to: its first sibling that allows adding (returns a referenced store) */
store *add_target(store *s)
{
    if (s->kind != SK_COLLECTION) { store_addref(s); return s; }
    std::vector<store *> cand;
    {
        tt::SysvScopedLock l(s->lock);
        size_t n = 0;
        for (auto &sb : s->sibs) if (sb.flags & 1 /* CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG */) n++;
        if (tt::try_vec_grow(cand, n)) {
            for (auto &sb : s->sibs)
                if (sb.flags & 1 /* CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG */) { store_addref(sb.s); cand.push_back(sb.s); }
        }
    }
    store *found = nullptr;
    for (store *sub : cand) {
        if (!found) found = add_target(sub);
        store_release(sub);
    }
    return found;
}
bool subject_canon_hash(const BYTE *pb, DWORD cb, uint64_t *out)
{
    if (!pb || !cb) return false;
#if LONG_MAX < UINT32_MAX
    if (cb > (DWORD)LONG_MAX) return false;
#endif
    const unsigned char *p = pb;
    X509_NAME *n = d2i_X509_NAME(nullptr, &p, (long)cb);
    if (!n) return false;
    bool ok = (size_t)(p - pb) == cb;
    int hok = 0;
    unsigned long h = ok ? X509_NAME_hash_ex(n, nullptr, nullptr, &hok) : 0;
    X509_NAME_free(n);
    if (!ok || !hok) return false;
    *out = (uint64_t)h;
    return true;
}
void cert_idx_insert_locked(store *s, context *c)
{
    if (c->d->type != CT_CERT) return;
    ctx_hash_20(c, c->idx_hash.b, false);
    c->custom_hash = memcmp(c->idx_hash.b, data_sha1(c->d), 20) != 0;
    bool sha1_ok = false;
    auto it = s->cert_idx.find(c->idx_hash);
    if (it == s->cert_idx.end()) {
        if (tt::try_hash_insert_probe(s->cert_idx))
            it = s->cert_idx.emplace(c->idx_hash, std::vector<context *>{}).first;
    }
    if (it != s->cert_idx.end() && tt::try_vec_grow(it->second, it->second.size() + 1u)) {
        bool owners_ok = true;
        if (!c->indexed && c->p) {
            tt::SysvScopedLock pl(c->p->lock);
            if (tt::try_vec_grow(c->p->idx_owners, c->p->idx_owners.size() + 1u))
                c->p->idx_owners.push_back(c);
            else
                owners_ok = false;
        }
        if (owners_ok) {
            c->indexed = true;
            if (c->custom_hash) s->custom_hash_count++;
            auto &vec = it->second;
            if (vec.empty() || vec.back()->seq < c->seq) {
                vec.push_back(c);
            } else {
                auto vit = std::lower_bound(vec.begin(), vec.end(), c->seq,
                                            [](const context *x, uint64_t v) { return x->seq < v; });
                vec.insert(vit, c);
            }
            sha1_ok = true;
        }
    }
    if (!sha1_ok) {
        if (it != s->cert_idx.end() && it->second.empty()) s->cert_idx.erase(it);
        c->custom_hash = false;
        s->cert_unindexed_count++;
    }
    const CERT_INFO *ci = (const CERT_INFO *)c->d->info;
    uint64_t sh = 0;
    if (ci && subject_canon_hash(ci->Subject.pbData, ci->Subject.cbData, &sh)) {
        auto sit = s->subj_idx.find(sh);
        if (sit == s->subj_idx.end()) {
            if (tt::try_hash_insert_probe(s->subj_idx))
                sit = s->subj_idx.emplace(sh, std::vector<context *>{}).first;
        }
        if (sit != s->subj_idx.end() && tt::try_vec_grow(sit->second, sit->second.size() + 1u)) {
            auto &svec = sit->second;
            if (svec.empty() || svec.back()->seq < c->seq) svec.push_back(c);
            else {
                auto svit = std::lower_bound(svec.begin(), svec.end(), c->seq,
                                             [](const context *x, uint64_t v) { return x->seq < v; });
                svec.insert(svit, c);
            }
            c->subj_hash = sh;
            c->subj_indexed = true;
        } else {
            if (sit != s->subj_idx.end() && sit->second.empty()) s->subj_idx.erase(sit);
            s->subj_unindexed_count++;
        }
    } else {
        s->subj_unindexed_count++;
    }
}
void cert_idx_erase_locked(store *s, context *c)
{
    if (c->d->type != CT_CERT) return;
    if (c->indexed) {
        c->indexed = false;
        if (c->custom_hash) { c->custom_hash = false; if (s->custom_hash_count) s->custom_hash_count--; }
        auto it = s->cert_idx.find(c->idx_hash);
        if (it != s->cert_idx.end()) {
            auto &vec = it->second;
            for (auto vit = vec.begin(); vit != vec.end(); ++vit) {
                if (*vit == c) { vec.erase(vit); break; }
            }
            if (vec.empty()) s->cert_idx.erase(it);
        }
        if (c->p) {
            tt::SysvScopedLock pl(c->p->lock);
            auto &v = c->p->idx_owners;
            for (auto oit = v.begin(); oit != v.end(); ++oit) {
                if (*oit == c) { v.erase(oit); break; }
            }
        }
    } else {
        c->custom_hash = false;
        if (s->cert_unindexed_count) s->cert_unindexed_count--;
    }
    if (c->subj_indexed) {
        c->subj_indexed = false;
        auto sit = s->subj_idx.find(c->subj_hash);
        if (sit != s->subj_idx.end()) {
            auto &svec = sit->second;
            for (auto vit = svec.begin(); vit != svec.end(); ++vit) {
                if (*vit == c) { svec.erase(vit); break; }
            }
            if (svec.empty()) s->subj_idx.erase(sit);
        }
    } else if (s->subj_unindexed_count) {
        s->subj_unindexed_count--;
    }
}
void cert_idx_detach_all_locked(store *s, std::vector<context *> &to_free)
{
    (void)tt::try_vec_grow(to_free, to_free.size() + s->items.size());
    for (context *c : s->items) {
        if (c->indexed) {
            c->indexed = false;
            c->custom_hash = false;
            if (c->p) {
                tt::SysvScopedLock pl(c->p->lock);
                auto &v = c->p->idx_owners;
                for (auto it = v.begin(); it != v.end(); ++it) {
                    if (*it == c) { v.erase(it); break; }
                }
            }
        }
        c->subj_indexed = false;
        c->in_store = false;
        if (!__atomic_load_n(&c->ext, __ATOMIC_ACQUIRE) &&
            (to_free.size() < to_free.capacity() || tt::try_vec_grow(to_free, to_free.size() + 1u)))
            to_free.push_back(c);
    }
    s->items.clear();
    s->cert_idx.clear();
    s->subj_idx.clear();
    s->custom_hash_count = 0;
    s->cert_unindexed_count = 0;
    s->subj_unindexed_count = 0;
}
void cert_idx_reindex_props(cprops *p)
{
    if (!p) return;
    std::vector<std::pair<store_ref, context *>> owners;
    {
        tt::SysvScopedLock pl(p->lock);
        for (context *x : p->idx_owners) {
            if (!tt::try_vec_grow(owners, owners.size() + 1u)) break;
            store_ref sr = as_store(x->st);
            if (sr) owners.emplace_back(std::move(sr), ctx_addref(x));
        }
    }
    for (auto &o : owners) {
        context *x = o.second;
        store *s = o.first.get();
        {
            tt::SysvScopedLock l(s->lock);
            if (x->in_store && x->indexed) {
                cert_idx_erase_locked(s, x);
                cert_idx_insert_locked(s, x);
            }
        }
        ctx_release(x);
    }
}
context *coll_wrap(store *coll, context *child);
/* find an existing matching context across a store or sibling(s) of a collection; when writable_only
 * is set, skip read-only stores (and read-only sub-collections) so read-only stores are never mutated */
context *find_existing_in_store(store *s, context *probe, store **owner_out, bool writable_only = false, bool *add_ok_out = nullptr)
{
    if (writable_only && s->readonly) return nullptr;
    if (s->kind != SK_COLLECTION) {
        if (probe->d->type == CT_CERT) {
            Sha1Key pk;
            ctx_hash_20(probe, pk.b, false);
            tt::SysvScopedLock l(s->lock);
            auto it = s->cert_idx.find(pk);
            if (it != s->cert_idx.end() && !it->second.empty()) {
                context *c = it->second.front();
                BYTE ha[20];
                ctx_hash_20(c, ha, true);
                if (owner_out) { store_addref(s); *owner_out = s; }
                if (add_ok_out) *add_ok_out = !s->readonly;
                return ctx_addref(c);
            }
            if (!s->cert_unindexed_count) return nullptr;
        }
        tt::SysvScopedLock l(s->lock);
        for (context *c : s->items)
            if (matches_for_add(c, probe)) {
                if (owner_out) { store_addref(s); *owner_out = s; }
                if (add_ok_out) *add_ok_out = !s->readonly;
                return ctx_addref(c);
            }
        return nullptr;
    }
    std::vector<store *> subs;
    {
        tt::SysvScopedLock l(s->lock);
        if (tt::try_vec_grow(subs, s->sibs.size()))
            for (auto &sb : s->sibs) { store_addref(sb.s); subs.push_back(sb.s); }
    }
    context *found = nullptr;
    for (store *sub : subs) {
        if (!found) {
            bool sub_ok = true;
            found = find_existing_in_store(sub, probe, owner_out, writable_only, &sub_ok);
            if (found && add_ok_out) *add_ok_out = !s->readonly && sub_ok;
        }
        store_release(sub);
    }
    return found;
}
constexpr DWORD ADD_NEW = 1, ADD_USE_EXISTING = 2, ADD_REPLACE = 3, ADD_ALWAYS = 4, ADD_REPLACE_INHERIT = 5, ADD_NEWER = 6, ADD_NEWER_INHERIT = 7;
/* add data (with these properties) to s under the disposition; *out gets the stored context (referenced).
 * -1: another thread changed the store in between, decide again */
bool copy_props_list(cprops *src, std::vector<prop> &dst)
{
    std::vector<prop> tmp;
    {
        tt::SysvScopedLock l(src->lock);
        if (!tt::try_vec_grow(tmp, src->list.size())) return false;
        for (const prop &x : src->list) {
            std::vector<BYTE> bv;
            if (!x.v.empty()) {
                if (!tt::try_vec_grow(bv, x.v.size())) return false;
                bv.assign(x.v.begin(), x.v.end());
            }
            tmp.push_back({ x.id, std::move(bv) });
        }
    }
    dst = std::move(tmp);
    return true;
}
int store_try_add(store *s0, cdata *d, cprops *src_props, context *link_to, DWORD disp, context **out, bool loading)
{
    if (out) *out = nullptr;
    if (disp < ADD_NEW || disp > ADD_NEWER_INHERIT) return fail(E_INVALIDARG_);
    /* the permanent empty store (CertCreate*Context->hCertStore) stays empty and hands back a copy */
    if (s0 == world()) {
        if (out) {
            cprops *p = new (std::nothrow) cprops();
            if (!p) return fail(ERROR_NOT_ENOUGH_MEMORY);
            if (src_props) {
                if (!copy_props_list(src_props, p->list)) { props_release(p); return fail(ERROR_NOT_ENOUGH_MEMORY); }
                p->sync_archived();
            }
            __atomic_add_fetch(&d->refs, 1, __ATOMIC_ACQ_REL);
            context *c = ctx_new(d, p, world());
            if (!c) { props_release(p); data_release(d); return fail(ERROR_NOT_ENOUGH_MEMORY); }
            *out = c;
        }
        return TRUE;
    }
    if (!loading && s0->readonly) return fail(E_ACCESSDENIED_);
    context probe; probe.d = d; probe.p = src_props; probe.magic = 0;
    context *existing = nullptr;
    store *owner = nullptr;
    bool owner_writable = false;
    bool writable_only = (disp == ADD_REPLACE || disp == ADD_REPLACE_INHERIT || disp == ADD_NEWER || disp == ADD_NEWER_INHERIT);
    if (disp != ADD_ALWAYS) {
        existing = find_existing_in_store(s0, &probe, &owner, writable_only, &owner_writable);
        if (!existing && !loading) tt_set_last_error(E_NOT_FOUND);   /* Windows leaves its search's error on success */
    }
    store *s = nullptr;
    if (existing) {
        switch (disp) {
        case ADD_NEW: ctx_release(existing); store_release(owner); return fail(E_EXISTS);
        case ADD_USE_EXISTING:
            if (src_props && owner_writable) {
                DWORD err = 0;
                bool grew = false, stale;
                {
                    change_guard g(owner);
                    stale = !existing->in_store;
                    std::vector<prop> list = props_of(existing->p);
                    if (!stale) grew = add_missing(list, props_of(src_props));   /* nothing new: nothing to save */
                    if (grew && !(err = reg_replace(owner, existing->d, list, {}))) { copy_missing_props(existing->p, src_props); store_changed(owner); }
                }
                if (stale || err) { ctx_release(existing); store_release(owner); return stale ? -1 : fail(err); }
            }
            if (out) {
                context *w = (s0->kind == SK_COLLECTION) ? coll_wrap(s0, existing) : existing;
                if (!w) { store_release(owner); return fail(ERROR_NOT_ENOUGH_MEMORY); }
                *out = w;
            } else ctx_release(existing);
            store_release(owner);
            return TRUE;
        case ADD_NEWER: case ADD_NEWER_INHERIT:
            if (newer_key(existing) >= newer_key(&probe)) { ctx_release(existing); store_release(owner); return fail(E_EXISTS); }
            break;
        default: break;
        }
        s = owner;   /* replace in the writable add-enabled sibling store that owns the existing context */
        owner = nullptr;
    } else {
        s = add_target(s0);
        if (!s) return fail(E_ACCESSDENIED_);
    }
    struct StoreRef { store *s; ~StoreRef() { store_release(s); } } sref{s};
    if (s->readonly && !loading) { if (existing) ctx_release(existing); return fail(E_ACCESSDENIED_); }
    /* a new stored context: a copy (own properties) or a link (shared properties) */
    context *c = new (std::nothrow) context();
    if (!c) { if (existing) ctx_release(existing); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    if (link_to) { c->link = ctx_addref(link_to); c->p = link_to->p; __atomic_add_fetch(&c->p->refs, 1, __ATOMIC_ACQ_REL); }
    else {
        c->p = new (std::nothrow) cprops();
        if (!c->p) { delete c; if (existing) ctx_release(existing); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        if (src_props && !copy_props_list(src_props, c->p->list)) {
            props_release(c->p); delete c; if (existing) ctx_release(existing); return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        if (existing && (disp == ADD_REPLACE_INHERIT || disp == ADD_NEWER_INHERIT)) copy_missing_props(c->p, existing->p);
        c->p->sync_archived();
    }
    __atomic_add_fetch(&d->refs, 1, __ATOMIC_ACQ_REL);
    c->d = d; c->st = s;
    memset(&c->pub, 0, sizeof c->pub);
    fill_pub(c);
    c->ext = 0;
    Sha1Key pk{};
    if (d->type == CT_CERT) {
        data_sha1(d);   /* precompute outside s->lock */
        ctx_hash_20(&probe, pk.b, false);
    }
    std::vector<context *> olds;   /* what the new one takes the place of (referenced) */
    DWORD err = 0;
    bool stale = false;
    {
        change_guard g(loading ? nullptr : s);
        if (existing) {
            bool replace_all = (disp == ADD_REPLACE || disp == ADD_REPLACE_INHERIT);
            tt::SysvScopedLock l(s->lock);
            stale = !existing->in_store;
            auto push_old = [&](context *x) -> bool {
                if (!tt::try_vec_grow(olds, olds.size() + 1u)) { err = ERROR_NOT_ENOUGH_MEMORY; return false; }
                olds.push_back(ctx_addref(x));
                return true;
            };
            if (!stale && push_old(existing)) {
                if (replace_all && d->type == CT_CERT) {
                    auto it = s->cert_idx.find(pk);
                    if (it != s->cert_idx.end()) for (context *x : it->second) if (x != existing && !push_old(x)) break;
                } else if (replace_all) {
                    for (context *x : s->items) if (x != existing && matches_for_add(x, &probe) && !push_old(x)) break;
                }
            }
        } else if (disp != ADD_ALWAYS && !loading) {   /* two threads that add the same: the second finds it now */
            store *o = nullptr;
            if (context *now = find_existing_in_store(s0, &probe, &o, writable_only)) { stale = true; ctx_release(now); store_release(o); }
        }
        if (!stale && !err && !loading) {
            std::vector<prop> list = props_of(c->p);
            err = reg_replace(s, d, list, olds);
            /* Windows caches CERT_HASH_PROP_ID on contexts persisted to a registry store */
            if (!err && s->kind == SK_REG) set_prop_raw(c->p, 3, data_sha1(d), 20);
        }
        if (!stale && !err) {
            tt::SysvScopedLock l(s->lock);
            if (olds.empty() && !tt::try_vec_grow(s->items, s->items.size() + 1u)) {
                err = ERROR_NOT_ENOUGH_MEMORY;
            } else {
                for (context *x : olds) {
                    auto it = std::lower_bound(s->items.begin(), s->items.end(), x->seq,
                                               [](const context *y, uint64_t v) { return y->seq < v; });
                    if (it != s->items.end() && *it == x) s->items.erase(it);
                    cert_idx_erase_locked(s, x);
                    x->in_store = false;
                }
                c->in_store = true; c->seq = s->next_seq++;
                s->items.push_back(c);
                cert_idx_insert_locked(s, c);
                ctx_addref(c);   /* pin before unlocking so concurrent delete/RESYNC cannot free c */
            }
        }
        if (!stale && !err && !loading) store_changed(s);
    }
    for (context *x : olds) ctx_release(x);
    if (existing) ctx_release(existing);
    if (stale || err) { ctx_free(c); return stale ? -1 : fail(err); }
    if (!loading && link_to && s->kind == SK_REG) cert_idx_reindex_props(c->p);
    if (out) *out = c; else ctx_release(c);
    return TRUE;
}
BOOL store_add(store *s, cdata *d, cprops *src_props, context *link_to, DWORD disp, context **out, bool loading = false)
{
    int r;
    while ((r = store_try_add(s, d, src_props, link_to, disp, out, loading)) < 0) {}
    return r;
}
/* remove one context from its store; the caller still holds its reference */
WINAPI BOOL store_remove(context *c)
{
    store *s = c->st;
    if (!s || s == world()) return TRUE;
    if (!c->in_store) {
        /* a collection's link: delete what it points to, unless the collection (a system store opened
         * with CERT_STORE_READONLY_FLAG) is read-only (bug: its shared writable physical store let the
         * delete through) */
        if (c->link && (s->readonly || (s->flags & OPEN_READONLY))) return fail(E_ACCESSDENIED_);
        if (c->link) return store_remove(c->link);
        return TRUE;
    }
    if (s->readonly) return fail(E_ACCESSDENIED_);
    {
        change_guard g(s);
        if (!c->in_store) return TRUE;   /* another thread was faster */
        if (s->kind == SK_REG) if (DWORD err = reg_delete(s, c->d)) return fail(err);
        tt::SysvScopedLock l(s->lock);
        auto it = std::lower_bound(s->items.begin(), s->items.end(), c->seq,
                                   [](const context *x, uint64_t v) { return x->seq < v; });
        if (it != s->items.end() && *it == c) s->items.erase(it);
        cert_idx_erase_locked(s, c);
        c->in_store = false;
        store_changed(s);
    }
    return TRUE;
}

/* ---- enumeration ---- */
/* the next context of type t after prev (a context of s, or nullptr); referenced */
context *enum_next(store *s, ctype t, context *prev, bool include_archived = false);
bool is_archived(const cprops *p)
{
    return p && p->archived.load(std::memory_order_acquire);
}
context *coll_wrap(store *coll, context *child)
{
    context *c = new (std::nothrow) context();
    if (!c) { ctx_release(child); return nullptr; }
    c->d = child->d; __atomic_add_fetch(&c->d->refs, 1, __ATOMIC_ACQ_REL);
    c->p = child->p; __atomic_add_fetch(&c->p->refs, 1, __ATOMIC_ACQ_REL);
    c->link = child;   /* takes the child's reference */
    c->st = coll;
    memset(&c->pub, 0, sizeof c->pub);
    fill_pub(c);
    store_addref(coll);
    return c;
}
context *enum_next(store *s, ctype t, context *prev, bool include_archived)
{
    bool show_archived = include_archived || (s->flags & 0x200 /* CERT_STORE_ENUM_ARCHIVED_FLAG */) != 0;
    if (s->kind != SK_COLLECTION) {
        tt::SysvScopedLock l(s->lock);
        /* Windows inserts new contexts at the head (LIFO enumeration): scan s->items from highest seq down */
        size_t pos = s->items.size();
        if (prev) {
            auto it = std::lower_bound(s->items.begin(), s->items.end(), prev->seq,
                                       [](const context *c, uint64_t v) { return c->seq < v; });
            pos = (size_t)(it - s->items.begin());
        }
        while (pos > 0) {
            context *c = s->items[--pos];
            if (c->d->type == t && (show_archived || !is_archived(c->p)))
                return ctx_addref(c);
        }
        return nullptr;
    }
    std::vector<sibling> sibs;
    { tt::SysvScopedLock l(s->lock); sibs = s->sibs; for (auto &x : sibs) store_addref(x.s); }
    size_t i = 0;
    context *child_prev = prev ? prev->link : nullptr;
    if (child_prev) {
        for (; i < sibs.size(); i++) if (sibs[i].s == child_prev->st) break;
        if (i == sibs.size()) child_prev = nullptr, i = 0;   /* its store left the collection: start over */
    }
    context *found = nullptr;
    for (; i < sibs.size() && !found; i++) {
        found = enum_next(sibs[i].s, t, child_prev, show_archived);
        child_prev = nullptr;
    }
    for (auto &x : sibs) store_release(x.s);
    return found ? coll_wrap(s, found) : nullptr;
}
std::vector<context *> all_of(store *s, ctype t)
{
    std::vector<context *> v;
    if (s->kind != SK_COLLECTION) {
        tt::SysvScopedLock l(s->lock);
        /* enumeration order (newest first, see enum_next): a saved and reloaded store comes back reversed */
        size_t n = 0;
        for (auto it = s->items.rbegin(); it != s->items.rend(); ++it) if ((*it)->d->type == t) n++;
        if (tt::try_vec_grow(v, n)) {
            for (auto it = s->items.rbegin(); it != s->items.rend(); ++it) if ((*it)->d->type == t) v.push_back(ctx_addref(*it));
        }
        return v;
    }
    std::vector<sibling> sibs;
    {
        tt::SysvScopedLock l(s->lock);
        if (tt::try_vec_grow(sibs, s->sibs.size())) {
            sibs.assign(s->sibs.begin(), s->sibs.end());
            for (auto &x : sibs) store_addref(x.s);
        }
    }
    for (auto &x : sibs) {
        for (context *c : all_of(x.s, t)) {
            if (context *w = coll_wrap(s, c)) {
                if (tt::try_vec_grow(v, v.size() + 1u)) v.push_back(w);
                else ctx_release(w);
            }
        }
        store_release(x.s);
    }
    return v;
}

DWORD store_free(store *s)
{
    DWORD err = 0;
    if (s->kind == SK_FILE && s->commit && file_dirty(s)) {
        /* the save enumerates the store: references taken and dropped there must not free it again */
        __atomic_store_n(&s->refs, 1, __ATOMIC_RELEASE);
        err = file_save(s, false);
        __atomic_store_n(&s->refs, 0, __ATOMIC_RELEASE);
    }
    std::vector<context *> to_free;
    { tt::SysvScopedLock l(s->lock); cert_idx_detach_all_locked(s, to_free); }
    for (context *c : to_free) ctx_free(c);
    for (auto &sb : s->sibs) { DWORD e = store_release(sb.s); if (!err) err = e; }
    if (s->hkey) CR_API("advapi32", "RegCloseKey", LONG (WINAPI *)(HANDLE))(s->hkey);
    if (s->hfile) CR_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(s->hfile);
    tt::kill_magic(s->magic);
    pthread_mutex_destroy(&s->lock);
    pthread_mutex_destroy(&s->io_lock);
    pthread_mutex_destroy(&s->change_lock);
    delete s;
    return err;
}

/* ================================================================== registry stores */
typedef LONG (WINAPI *reg_create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *reg_open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *reg_close_t)(HANDLE);
typedef LONG (WINAPI *reg_query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *reg_set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *reg_delete_tree_t)(HANDLE, const WCHAR *);
const char *reg_sub(ctype t) { return t == CT_CERT ? "Certificates" : t == CT_CRL ? "CRLs" : "CTLs"; }
HANDLE reg_child(HANDLE k, const char *name, bool create, DWORD *err = nullptr, DWORD *disp = nullptr)
{
    std::vector<WCHAR> w = u2w(name);
    HANDLE h = nullptr;
    LONG r = create ? CR_API("advapi32", "RegCreateKeyExW", reg_create_t)(k, w.data(), 0, nullptr, 0, 0xF003F, nullptr, &h, disp)
                    : CR_API("advapi32", "RegOpenKeyExW", reg_open_t)(k, w.data(), 0, 0xF003F, &h);
    /* a store the caller may only read (the machine's, unelevated): read it, as Windows does */
    if (r == 5 /* ERROR_ACCESS_DENIED */ && !create) r = CR_API("advapi32", "RegOpenKeyExW", reg_open_t)(k, w.data(), 0, 0x20019 /* KEY_READ */, &h);
    if (err) *err = (DWORD)r;
    return r ? nullptr : h;
}
std::string hex_upper(const BYTE *d, size_t n) { static const char hx[] = "0123456789ABCDEF"; std::string s; for (size_t i = 0; i < n; i++) { s += hx[d[i] >> 4]; s += hx[d[i] & 15]; } return s; }
void set_prop_raw(cprops *p, DWORD id, const BYTE *d, size_t n);
DWORD save_err(int e);
bool read_unix(const std::string &path, tt::TryBuf &out, bool regular_only = false);
[[nodiscard]] DWORD write_unix(const std::string &path, const std::vector<BYTE> &d);
std::string unix_of(const std::string &win);
/* CurrentUser\My keeps its certificates as files, each the serialized element the registry would hold under its
 * SHA-1 (Windows: %APPDATA%\Microsoft\SystemCertificates\My\Certificates; its CRLs and CTLs stay in the registry) */
std::string my_cert_dir(bool create)
{
    char *a = tt_env_get("APPDATA");
    std::string d = a && *a ? unix_of(a) : std::string();
    free(a);
    if (d.empty()) return d;
    for (const char *part : { "Microsoft", "SystemCertificates", "My", "Certificates" }) {
        d += '/'; d += part;
        if (create) mkdir(d.c_str(), 0755);   /* read-only opens leave the profile untouched */
    }
    return d;
}
/* a certificate file's name: its SHA-1 in hex */
bool is_sha1_name(const char *n)
{
    if (strlen(n) != 40) return false;
    for (int i = 0; i < 40; i++) if (!isxdigit((unsigned char)n[i])) return false;
    return true;
}
/* CERT_STORE_DELETE_FLAG on CurrentUser\My: its certificate files go with the registry key (links and other
 * strangers in the directory stay) */
[[nodiscard]] DWORD my_cert_files_delete()
{
    std::string d = my_cert_dir(false);
    DIR *dir = d.empty() ? nullptr : opendir(d.c_str());
    if (!dir) return d.empty() || errno == ENOENT ? 0 : save_err(errno);
    DWORD err = 0;
    while (dirent *e = readdir(dir)) {
        struct stat st;
        if (is_sha1_name(e->d_name) && !fstatat(dirfd(dir), e->d_name, &st, AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode) &&
            unlinkat(dirfd(dir), e->d_name, 0) && errno != ENOENT) err = save_err(errno);
    }
    closedir(dir);
    return err;
}
/* a key with all below it; a missing one is no error */
[[nodiscard]] DWORD reg_delete_tree(HANDLE k, const WCHAR *name)
{
    LONG r = CR_API("advapi32", "RegDeleteTreeW", reg_delete_tree_t)(k, name);
    return r == ERROR_FILE_NOT_FOUND ? 0 : (DWORD)r;
}
[[nodiscard]] DWORD reg_delete_key(store *s, cdata *d)
{
    DWORD err = 0;
    HANDLE sub = reg_child(s->hkey, reg_sub(d->type), false, &err);
    if (!sub) return err == ERROR_FILE_NOT_FOUND || err == 1018 /* ERROR_KEY_DELETED */ ? 0 : err;
    err = reg_delete_tree(sub, u2w(hex_upper(data_sha1(d), 20)).data());
    CR_API("advapi32", "RegCloseKey", reg_close_t)(sub);
    return err;
}
DWORD reg_write(store *s, cdata *d, std::vector<prop> &list)
{
    prop_set(list, 3, data_sha1(d), 20);   /* CERT_HASH_PROP_ID, as Windows */
    std::string name = hex_upper(data_sha1(d), 20);
    std::vector<BYTE> blob; serialize_el(d, list, false, blob);
    if (!s->cert_dir.empty() && d->type == CT_CERT) {
        DWORD err = write_unix(s->cert_dir + "/" + name, blob);
        if (!err) (void)!reg_delete_key(s, d);   /* moved off an older registry copy (a leftover one is not loaded) */
        return err;
    }
    DWORD err = 0, disp = 0;
    HANDLE sub = reg_child(s->hkey, reg_sub(d->type), true, &err);
    if (!sub) return err;
    HANDLE k = reg_child(sub, name.c_str(), true, &err, &disp);
    if (k) {
        err = (DWORD)CR_API("advapi32", "RegSetValueExW", reg_set_t)(k, u2w("Blob").data(), 0, 3 /* REG_BINARY */, blob.data(), (DWORD)blob.size());
        CR_API("advapi32", "RegCloseKey", reg_close_t)(k);
        if (err && disp == 1 /* REG_CREATED_NEW_KEY */) (void)!reg_delete_tree(sub, u2w(name).data());
    }
    CR_API("advapi32", "RegCloseKey", reg_close_t)(sub);
    return err;
}
DWORD reg_delete(store *s, cdata *d)
{
    DWORD err = reg_delete_key(s, d);
    if (!err && !s->cert_dir.empty() && d->type == CT_CERT && unlink((s->cert_dir + "/" + hex_upper(data_sha1(d), 20)).c_str()) && errno != ENOENT)
        err = save_err(errno);
    return err;
}
void add_loaded(store *s, cdata *d, std::vector<prop> &props)
{
    cprops *p = new (std::nothrow) cprops();
    if (!p) { data_release(d); return; }
    p->list = props;
    p->sync_archived();
    context *out = nullptr;
    store_add(s, d, p, nullptr, ADD_ALWAYS, &out, true);
    props_release(p); data_release(d);
    ctx_release(out);
}
/* one persisted element, named by its SHA-1: kept when it is of type t and its own hash property agrees */
bool load_element(store *s, ctype t, const BYTE *blob, size_t size, const std::string &key_hex)
{
    ctype et; cdata *d = nullptr; std::vector<prop> props; DWORD err;
    if (!parse_element(blob, size, nullptr, &et, &d, props, &err) || et != t) { if (d) data_release(d); return false; }
    for (auto &pr : props)
        if (pr.id == 3 && tt_ascii_strcasecmp(hex_upper(pr.v.data(), pr.v.size()).c_str(), key_hex.c_str()) != 0) { data_release(d); return false; }
    add_loaded(s, d, props);
    return true;
}
void reg_load(store *s)   /* a store that nobody else sees yet */
{
    /* only what is not there may count as missing: a distrust list that cannot be read is not an empty one, nor is one in a hive
     * whose file could not be read */
    DWORD bad = (DWORD)tt_reg_load_error(s->hkey);
    auto failed = [&](DWORD e) { if (e && e != ERROR_FILE_NOT_FOUND && e != 1018 /* ERROR_KEY_DELETED */ && !bad) bad = e; return e != 0; };
    std::unordered_set<std::string> from_files;   /* uppercase SHA-1s: a leftover registry copy of one is not loaded twice */
    if (!s->cert_dir.empty()) {
        DIR *dir = opendir(s->cert_dir.c_str());
        if (!dir && errno != ENOENT) failed(save_err(errno));
        if (dir) {
            while (dirent *e = readdir(dir)) {
                tt::TryBuf blob;
                /* regular files only: a FIFO must not hang the open, nor a link pull in a file from elsewhere */
                if (!is_sha1_name(e->d_name)) continue;
                errno = 0;
                if (!read_unix(s->cert_dir + "/" + e->d_name, blob, true)) {
                    if (errno && errno != ENOENT && errno != ELOOP && errno != ENXIO) failed(save_err(errno));
                    continue;
                }
                if (!load_element(s, CT_CERT, (const BYTE *)blob.data(), blob.size(), e->d_name)) failed(ERROR_INVALID_DATA);
                std::string u = e->d_name;
                for (char &ch : u) ch = (char)tt_ascii_toupper((unsigned char)ch);
                from_files.insert(std::move(u));
            }
            closedir(dir);
        }
    }
    for (ctype t : { CT_CERT, CT_CRL, CT_CTL }) {
        DWORD e;
        HANDLE sub = reg_child(s->hkey, reg_sub(t), false, &e);
        if (failed(e)) continue;
        std::vector<std::u16string> names;
        failed((DWORD)tt_reg_list_keys(sub, names));
        for (auto &n : names) {
            const WCHAR *name = (const WCHAR *)n.c_str();
            if (t == CT_CERT && !from_files.empty()) {
                std::string u = w2u(name);
                for (char &ch : u) ch = (char)tt_ascii_toupper((unsigned char)ch);
                if (from_files.count(u)) continue;
            }
            HANDLE k = nullptr;
            if (failed((DWORD)CR_API("advapi32", "RegOpenKeyExW", reg_open_t)(sub, name, 0, 0x20019, &k))) continue;
            std::vector<WCHAR> vn = u2w("Blob");
            DWORD type = 0, size = 0;
            std::vector<BYTE> blob;
            do {   /* again when it grew meanwhile */
                if (size > blob.capacity()) {
                    if (!tt::try_alloc_probe(size)) { e = ERROR_NOT_ENOUGH_MEMORY; break; }
                    std::vector<BYTE> tmp(size);
                    blob.swap(tmp);
                } else {
                    blob.resize(size);
                }
                e = (DWORD)CR_API("advapi32", "RegQueryValueExW", reg_query_t)(k, vn.data(), nullptr, &type, blob.empty() ? nullptr : blob.data(), &size);
            } while (e == 234 /* ERROR_MORE_DATA */ || (!e && size > blob.size()));
            if (!failed(e) && (!size || !load_element(s, t, blob.data(), size, w2u(name)))) failed(ERROR_INVALID_DATA);
            CR_API("advapi32", "RegCloseKey", reg_close_t)(k);
        }
        CR_API("advapi32", "RegCloseKey", reg_close_t)(sub);
    }
    s->load_err = bad;
}
/* the saved properties take the place of the old ones; hashes (kept as they are asked for) and what was set on the context
 * alone stay. True when something changed */
bool take_props(cprops *p, const std::vector<prop> &saved)
{
    tt::SysvScopedLock l(p->lock);
    auto in = [](const std::vector<prop> &v, DWORD id) { return std::find_if(v.begin(), v.end(), [&](const prop &x) { return x.id == id; }); };
    bool changed = std::erase_if(p->list, [&](const prop &x) { return !x.local && !is_hash_prop(x.id) && in(saved, x.id) == saved.end(); }) != 0;
    for (const prop &x : saved) {
        auto it = in(p->list, x.id);
        if (it == p->list.end()) {
            std::vector<BYTE> vcopy;
            if (!tt::try_vec_grow(vcopy, x.v.size()) ||
                !tt::try_vec_grow(p->list, p->list.size() + 1u))
                continue;
            vcopy.assign(x.v.begin(), x.v.end());
            p->list.push_back({ x.id, std::move(vcopy), x.local });
        } else if (!it->local && it->v != x.v) {
            auto &dst = p->list[(size_t)(it - p->list.begin())].v;
            if (!tt::try_vec_grow(dst, x.v.size())) continue;
            dst.assign(x.v.begin(), x.v.end());
        } else continue;
        changed = true;
    }
    if (changed) p->sync_archived();
    return changed;
}
/* reads a registry store again. A context whose element is still there stays the same object at its place: programs hold
 * it, change it and enumerate from it. After a read error none goes: it may be a distrusted certificate */
DWORD reg_refresh(store *s)
{
    store *now = store_new();
    if (!now) return ERROR_NOT_ENOUGH_MEMORY;
    now->kind = SK_REG; now->hkey = s->hkey; now->cert_dir = s->cert_dir;
    std::vector<context *> to_free, reindex;
    bool changed;
    DWORD err;
    __atomic_store_n(&s->tried_gen, tt_reg_generation(), __ATOMIC_RELAXED);
    __atomic_store_n(&s->tried_ms, tt_tick_ms(), __ATOMIC_RELAXED);
    {
        change_guard g(s);
        reg_load(now);
        err = now->load_err;
        tt::SysvScopedLock l(s->lock);
        changed = s->load_err != err;
        std::unordered_map<Sha1Key, std::vector<context *>, Sha1Hash> olds;
        auto key = [](context *c) { Sha1Key k; memcpy(k.b, data_sha1(c->d), 20); return k; };
        bool oom = false;
        for (context *c : s->items) {
            Sha1Key k = key(c);
            auto oit = olds.find(k);
            if (oit == olds.end()) {
                if (!tt::try_hash_insert_probe(olds)) { oom = true; break; }
                oit = olds.emplace(k, std::vector<context *>{}).first;
            }
            if (!tt::try_vec_grow(oit->second, oit->second.size() + 1u)) { oom = true; break; }
            oit->second.push_back(c);
        }
        size_t total_items = 0;
        if (!oom && (!tt::checked_add(s->items.size(), now->items.size(), &total_items) ||
                     !tt::try_vec_grow(s->items, total_items) ||
                     !tt::try_vec_grow(to_free, total_items) ||
                     !tt::try_vec_grow(reindex, now->items.size())))
            oom = true;
        if (oom) {
            err = ERROR_NOT_ENOUGH_MEMORY;
        } else {
            for (context *n : now->items) {
                cert_idx_erase_locked(now, n);
                auto oit = olds.find(key(n));
                if (oit != olds.end()) {
                    auto &twins = oit->second;
                    auto it = std::find_if(twins.begin(), twins.end(), [&](context *o) { return o->d->type == n->d->type && o->d->der == n->d->der; });
                    if (it != twins.end()) {
                        /* a link's properties are those of a context elsewhere: not what was saved when it was added */
                        if (!(*it)->link && take_props((*it)->p, n->p->list)) { reindex.push_back(ctx_addref(*it)); changed = true; }
                        twins.erase(it);
                        to_free.push_back(n);
                        continue;
                    }
                }
                n->st = s; n->seq = s->next_seq++;
                fill_pub(n);   /* (its hCertStore) */
                s->items.push_back(n);
                cert_idx_insert_locked(s, n);
                changed = true;
            }
            now->items.clear();
            if (!err) {
                for (auto &e : olds) for (context *c : e.second) {
                    cert_idx_erase_locked(s, c);
                    c->in_store = false;
                    if (!__atomic_load_n(&c->ext, __ATOMIC_ACQUIRE)) to_free.push_back(c);
                    changed = true;
                }
                std::erase_if(s->items, [](context *c) { return !c->in_store; });
            }
            __atomic_store_n(&s->load_err, err, __ATOMIC_RELEASE);
            if (changed) store_changed(s);
        }
    }
    now->hkey = nullptr;
    store_release(now);
    for (context *c : to_free) ctx_free(c);
    for (context *c : reindex) { cert_idx_reindex_props(c->p); ctx_release(c); }
    return err;
}
store *reg_store(HANDLE key, DWORD flags, DWORD *err, const std::string &cert_dir = std::string())
{
    store *s = store_new();
    if (!s) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
    s->kind = SK_REG; s->flags = flags; s->readonly = flags & OPEN_READONLY; s->cert_dir = cert_dir;
    /* our own handle: the caller may close theirs */
    HANDLE dup = nullptr;
    WCHAR empty = 0;
    LONG r = CR_API("advapi32", "RegOpenKeyExW", reg_open_t)(key, &empty, 0, s->readonly ? 0x20019 : 0xF003F, &dup);
    bool ro = s->readonly;
    if (r == 5 /* ERROR_ACCESS_DENIED: a store the caller may only read */ && !ro) { ro = true; r = CR_API("advapi32", "RegOpenKeyExW", reg_open_t)(key, &empty, 0, 0x20019, &dup); }
    if (r) { store_release(s); *err = (DWORD)r; return nullptr; }   /* (bug: delete left its address among the live stores) */
    s->hkey = dup;
    s->access = ro ? 0 : 1;   /* CERT_ACCESS_STATE_WRITE_PERSIST_FLAG */
    reg_load(s);
    return s;
}

/* ================================================================== loading blobs into stores */
bool load_serialized(store *s, const BYTE *d, size_t n, DWORD *err)
{
    if (n < 8 || memcmp(d, file_magic, 8)) { *err = E_FILE_ERROR; return false; }
    size_t o = 8;
    while (o + sizeof(ser_hdr) <= n) {
        ser_hdr h; memcpy(&h, d + o, sizeof h);
        if (!h.id) break;
        ctype t; cdata *cd; std::vector<prop> props; size_t used = 0;
        if (!parse_element(d + o, n - o, &used, &t, &cd, props, err)) return false;
        add_loaded(s, cd, props);
        o += used;
    }
    return true;
}
bool load_pkcs7(store *s, const BYTE *d, size_t n, DWORD *err)
{
    if (!d || !n) { *err = E_ASN1_EOD; return false; }
    void *m = msg_decode(d, n, true, err);
    if (!m && *err == E_ASN1_BADTAG) {
        /* Try bare SignedData (without outer ContentInfo wrapper), as Windows CERT_STORE_PROV_PKCS7 accepts */
        typedef void *(WINAPI *open_t)(DWORD, DWORD, DWORD, ULONG_PTR, void *, void *);
        typedef BOOL (WINAPI *upd_t)(void *, const BYTE *, DWORD, BOOL);
        auto open_fn = CR_API("crypt32", "CryptMsgOpenToDecode", open_t);
        auto upd_fn = CR_API("crypt32", "CryptMsgUpdate", upd_t);
        if (open_fn && upd_fn) {
            void *h = open_fn(0x10001, 0, 2 /* CMSG_SIGNED */, 0, nullptr, nullptr);
            if (h) {
                if (upd_fn(h, d, (DWORD)n, TRUE)) m = h;
                else { *err = tt_get_last_error(); msg_close(h); }
            }
        }
    }
    if (!m) return false;
    DWORD cnt = 0, sz = 4;
    if (msg_get_param(m, 11 /* CMSG_CERT_COUNT_PARAM */, 0, &cnt, &sz)) {
        for (DWORD i = cnt; i-- > 0;) {
            DWORD l = 0;
            if (!msg_get_param(m, 12 /* CMSG_CERT_PARAM */, i, nullptr, &l) || !l) continue;
            if (!tt::try_alloc_probe(l)) { *err = ERROR_NOT_ENOUGH_MEMORY; msg_close(m); return false; }
            std::vector<BYTE> b(l);
            if (!msg_get_param(m, 12, i, b.data(), &l)) continue;
            DWORD e; std::vector<prop> none;
            if (cdata *cd = data_from_der(CT_CERT, b.data(), l, &e)) add_loaded(s, cd, none);
        }
    }
    cnt = 0; sz = 4;
    if (msg_get_param(m, 13 /* CMSG_CRL_COUNT_PARAM */, 0, &cnt, &sz)) {
        for (DWORD i = cnt; i-- > 0;) {
            DWORD l = 0;
            if (!msg_get_param(m, 14 /* CMSG_CRL_PARAM */, i, nullptr, &l) || !l) continue;
            if (!tt::try_alloc_probe(l)) { *err = ERROR_NOT_ENOUGH_MEMORY; msg_close(m); return false; }
            std::vector<BYTE> b(l);
            if (!msg_get_param(m, 14, i, b.data(), &l)) continue;
            DWORD e; std::vector<prop> none;
            if (cdata *cd = data_from_der(CT_CRL, b.data(), l, &e)) add_loaded(s, cd, none);
        }
    }
    msg_close(m);
    return true;
}
/* Read-only 64-bit length BIO for PEM parsing: avoids BIO_new_mem_buf's signed int wrap (>2 GiB -> strlen OOB read). */
struct Mem64Bio { const BYTE *p; size_t len, pos; };
int mem64_bio_read(BIO *b, char *out, int outl)
{
    auto *m = (Mem64Bio *)BIO_get_data(b);
    if (!m || outl <= 0 || m->pos >= m->len) return 0;
    size_t rem = m->len - m->pos;
    size_t take = rem < (size_t)outl ? rem : (size_t)outl;
    memcpy(out, m->p + m->pos, take);
    m->pos += take;
    return (int)take;
}
int mem64_bio_gets(BIO *b, char *out, int size)
{
    auto *m = (Mem64Bio *)BIO_get_data(b);
    if (!m || size <= 1 || m->pos >= m->len) return 0;
    size_t rem = m->len - m->pos;
    size_t lim = rem < (size_t)(size - 1) ? rem : (size_t)(size - 1);
    const BYTE *nl = (const BYTE *)memchr(m->p + m->pos, '\n', lim);
    size_t take = nl ? (size_t)(nl - (m->p + m->pos)) + 1 : lim;
    memcpy(out, m->p + m->pos, take);
    out[take] = '\0';
    m->pos += take;
    return (int)take;
}
long mem64_bio_ctrl(BIO *b, int cmd, long, void *)
{
    auto *m = (Mem64Bio *)BIO_get_data(b);
    if (!m) return 0;
    if (cmd == BIO_CTRL_EOF) return m->pos >= m->len ? 1 : 0;
    if (cmd == BIO_CTRL_PENDING) {
        size_t rem = m->len - m->pos;
        return rem > (size_t)LONG_MAX ? LONG_MAX : (long)rem;
    }
    return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}
BIO_METHOD *mem64_bio_method()
{
    static BIO_METHOD *meth = []() {
        BIO_METHOD *bm = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "tt_mem64");
        if (bm) {
            BIO_meth_set_read(bm, mem64_bio_read);
            BIO_meth_set_gets(bm, mem64_bio_gets);
            BIO_meth_set_ctrl(bm, mem64_bio_ctrl);
        }
        return bm;
    }();
    return meth;
}
/* a file's content: serialized store, PKCS#7 (DER or base64/PEM) or certificates (DER or PEM) */
bool load_any(store *s, const BYTE *data, size_t len, int *fmt, DWORD *err)
{
    if (!len) { *fmt = 0; return true; }
    if (len >= 8 && !memcmp(data, file_magic, 8)) { *fmt = 0; return load_serialized(s, data, len, err); }
    DWORD e2;
    if (load_pkcs7(s, data, len, &e2)) { *fmt = 1; return true; }
    if (cdata *cd = data_from_der(CT_CERT, data, len, &e2)) { std::vector<prop> none; add_loaded(s, cd, none); *fmt = 0; return true; }
    /* PEM / base64 */
    Mem64Bio mctx{ data, len, 0 };
    BIO_METHOD *bm = mem64_bio_method();
    BIO *b = bm ? BIO_new(bm) : nullptr;
    if (b) { BIO_set_data(b, &mctx); BIO_set_init(b, 1); }
    X509 *x; bool any = false;
    while (b && (x = PEM_read_bio_X509(b, NULL, NULL, NULL))) {
        unsigned char *der = NULL; int l = i2d_X509(x, &der);
        if (l > 0) if (cdata *cd = data_from_der(CT_CERT, der, (size_t)l, &e2)) { std::vector<prop> none; add_loaded(s, cd, none); any = true; }
        OPENSSL_free(der); X509_free(x);
    }
    BIO_free(b);
    if (any) { *fmt = 0; return true; }
    /* Raw Base64 (ASCII or UTF-16LE, e.g. Base64-encoded SPC/PKCS#7 or DER cert) */
    auto try_b64 = [&](const std::vector<BYTE> &dec) -> bool {
        if (dec.empty()) return false;
        if (load_pkcs7(s, dec.data(), dec.size(), &e2)) { *fmt = 1; return true; }
        if (cdata *cd = data_from_der(CT_CERT, dec.data(), dec.size(), &e2)) { std::vector<prop> none; add_loaded(s, cd, none); *fmt = 0; return true; }
        return false;
    };
    typedef BOOL (WINAPI *s2ba_t)(const char *, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *s2bw_t)(const WCHAR *, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
    auto s2ba = CR_API("crypt32", "CryptStringToBinaryA", s2ba_t);
    auto s2bw = CR_API("crypt32", "CryptStringToBinaryW", s2bw_t);
    if (s2ba) {
        size_t slen = len;
        while (slen > 0 && data[slen - 1] == 0) slen--;
        bool has_nul = false;
        if (slen <= 0xFFFFFFFFu)
            for (size_t i = 0; i < slen; i++) if (data[i] == 0) { has_nul = true; break; }
        DWORD need = 0;
        if (slen && slen <= 0xFFFFFFFFu && !has_nul && s2ba((const char *)data, (DWORD)slen, 6, nullptr, &need, nullptr, nullptr) && need) {
            if (!tt::try_alloc_probe(need)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
            std::vector<BYTE> dec(need);
            if (s2ba((const char *)data, (DWORD)slen, 6, dec.data(), &need, nullptr, nullptr)) {
                dec.resize(need);
                if (try_b64(dec)) return true;
            }
        }
    }
    if (s2bw && len >= 4 && !(len & 1u)) {
        size_t wlen = len / 2;
        size_t wbytes = 0;
        if (wlen <= 0xFFFFFFFFu && tt::checked_mul(wlen, sizeof(WCHAR), &wbytes)) {
            if (!tt::try_alloc_probe(wbytes)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
            std::vector<WCHAR> wbuf(wlen);
            memcpy(wbuf.data(), data, wbytes);
            while (wlen > 0 && wbuf[wlen - 1] == 0) wlen--;
            DWORD need = 0;
            if (wlen && s2bw(wbuf.data(), (DWORD)wlen, 6, nullptr, &need, nullptr, nullptr) && need) {
                if (!tt::try_alloc_probe(need)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
                std::vector<BYTE> dec(need);
                if (s2bw(wbuf.data(), (DWORD)wlen, 6, dec.data(), &need, nullptr, nullptr)) {
                    dec.resize(need);
                    if (try_b64(dec)) return true;
                }
            }
        }
    }
    *err = E_NO_MATCH;
    return false;
}
std::vector<BYTE> store_pkcs7(store *s)
{
    /* SignedData without signers: version 1, no digest algorithms, data content, certificates, CRLs */
    std::vector<BYTE> certs, crls, sd, ci;
    for (context *c : all_of(s, CT_CERT)) { append(certs, c->d->der); ctx_release(c); }
    for (context *c : all_of(s, CT_CRL)) { append(crls, c->d->der); ctx_release(c); }
    append(sd, der_int(1));
    der_put(sd, 0x31, nullptr, 0);
    append(sd, der_wrap(0x30, der_oid("1.2.840.113549.1.7.1")));
    if (!certs.empty()) der_put(sd, 0xA0, certs);
    if (!crls.empty()) der_put(sd, 0xA1, crls);
    der_put(sd, 0x31, nullptr, 0);
    append(ci, der_oid("1.2.840.113549.1.7.2"));
    der_put(ci, 0xA0, der_wrap(0x30, sd));
    return der_wrap(0x30, ci);
}
std::vector<BYTE> store_serialized(store *s)
{
    std::vector<BYTE> o(file_magic, file_magic + 8);
    for (ctype t : { CT_CERT, CT_CRL, CT_CTL })
        for (context *c : all_of(s, t)) { serialize_ctx(c, false, o); ctx_release(c); }
    o.insert(o.end(), 12, 0);
    return o;
}

/* ================================================================== file stores */
/* regular_only: no symlink; O_NONBLOCK + S_ISREG always prevents FIFO/device hangs */
bool read_unix(const std::string &path, tt::TryBuf &out, bool regular_only)
{
    out = tt::TryBuf{};
    int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | (regular_only ? O_NOFOLLOW : 0);
    int fd;
    do { fd = open(path.c_str(), flags); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0) { int e = errno; close(fd); errno = e; return false; }
    if (!S_ISREG(st.st_mode)) { close(fd); errno = ENXIO; return false; }
    if (st.st_size < 0) { close(fd); errno = EINVAL; return false; }
    { int fl = fcntl(fd, F_GETFL); if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK); }
    BYTE buf[2048];
    for (;;) {
        ssize_t r = read(fd, buf, sizeof buf);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            out = tt::TryBuf{};
            errno = e;
            return false;   /* (not a shorter store, which a save would make true) */
        }
        if (r == 0) break;
        if (!out.append(buf, (size_t)r)) {
            close(fd);
            out = tt::TryBuf{};
            errno = ENOMEM;
            return false;
        }
    }
    close(fd);
    return true;
}
typedef BOOL (WINAPI *rw_t)(HANDLE, void *, DWORD, DWORD *, void *);
typedef DWORD (WINAPI *seek_t)(HANDLE, LONG, LONG *, DWORD);
typedef BOOL (WINAPI *handle_t)(HANDLE);
struct RwScratch { DWORD done; BYTE buf[4096]; };
/* from the file pointer to the end; 0 or the error */
[[nodiscard]] DWORD read_handle(HANDLE h, tt::TryBuf &out)
{
    out = tt::TryBuf{};
    tt::GuestScratch<RwScratch> sc;
    if (!sc) return ERROR_NOT_ENOUGH_MEMORY;
    tt::UnwindUndo sc_undo(sc.heap ? (void *)sc.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    auto rf = CR_API("kernel32", "ReadFile", rw_t);
    DWORD err = 0;
    for (;;) {
        sc->done = 0;
        if (!rf(h, sc->buf, (DWORD)sizeof(sc->buf), &sc->done, nullptr)) {
            DWORD e = tt_get_last_error();
            err = (e == 38 /* ERROR_HANDLE_EOF */ || e == 109 /* ERROR_BROKEN_PIPE */) ? 0 : e;
            break;
        }
        if (!sc->done) break;
        if (!out.append(sc->buf, sc->done)) {
            out = tt::TryBuf{};
            err = ERROR_NOT_ENOUGH_MEMORY;
            break;
        }
    }
    sc_undo.end();
    return err;
}
/* rewrite: in place of the whole old content, which is put back when the new does not fit (its room is still there) */
[[nodiscard]] DWORD write_handle(HANDLE h, const std::vector<BYTE> &d, bool rewrite)
{
    auto wf = CR_API("kernel32", "WriteFile", BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *));
    tt::GuestScratch<RwScratch> sc;
    if (!sc) return ERROR_NOT_ENOUGH_MEMORY;
    tt::UnwindUndo sc_undo(sc.heap ? (void *)sc.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    auto put = [h, wf, &sc](const void *p, size_t n) -> DWORD {
        if (!n) {
            sc->done = 0;
            return wf(h, sc->buf, 0, &sc->done, nullptr) ? 0 : tt_get_last_error();
        }
        const BYTE *src = (const BYTE *)p;
        const uintptr_t umax = tt_probe_user_max();
        const uintptr_t dp = (uintptr_t)src;
        const bool direct = (dp && dp <= umax && n - 1u <= umax - dp);
        for (size_t off = 0; off < n; ) {
            DWORD chunk;
            const void *wbuf;
            if (direct) {
                chunk = (n - off > 0x40000000u) ? 0x40000000u : (DWORD)(n - off);
                wbuf = src + off;
            } else {
                chunk = (n - off > sizeof(sc->buf)) ? (DWORD)sizeof(sc->buf) : (DWORD)(n - off);
                memcpy(sc->buf, src + off, chunk);
                wbuf = sc->buf;
            }
            sc->done = 0;
            if (!wf(h, wbuf, chunk, &sc->done, nullptr)) return tt_get_last_error();
            if (sc->done != chunk) return 112 /* ERROR_DISK_FULL */;
            off += chunk;
        }
        return 0;
    };
    DWORD err = 0;
    if (!rewrite) {
        err = put(d.data(), d.size());
        if (!err) err = tt_handle_close_error(h);
    } else {
        auto start = [h] { CR_API("kernel32", "SetFilePointer", seek_t)(h, 0, nullptr, 0); };
        auto cut = [h]() -> DWORD { return CR_API("kernel32", "SetEndOfFile", handle_t)(h) ? 0 : tt_get_last_error(); };
        tt::TryBuf old;
        start();
        err = read_handle(h, old);
        if (!err) {
            start();
            err = put(d.data(), d.size());
            if (!err) err = tt_handle_close_error(h);
            if (!err) err = cut();
            if (err) { start(); if (!put(old.data(), old.size())) (void)cut(); }
        }
    }
    sc_undo.end();
    return err;
}
/* the error of a write to the host: a quota is a full disk too (112: recorded for CERT_STORE_CTRL_COMMIT) */
DWORD save_err(int e) { return e == EDQUOT || e == EFBIG ? 112 /* ERROR_DISK_FULL */ : e == ENOENT ? ERROR_PATH_NOT_FOUND : tt_errno_to_win(e); }
/* A new file takes the place of the old one, which is whole at any time, and gets its mode. Where that would change the
 * owner or the directory is closed to us: in place, as Windows writes. */
DWORD write_unix(const std::string &path, const std::vector<BYTE> &d)
{
    struct stat st;
    bool had = !lstat(path.c_str(), &st) && S_ISREG(st.st_mode);
    if (had && access(path.c_str(), W_OK)) return save_err(errno);   /* a read-only file is not replaced */
    if (had && (st.st_uid != geteuid() || st.st_gid != getegid() || access(path.substr(0, path.rfind('/') + 1).c_str(), W_OK | X_OK))) {
        char *win = tt_unix_to_win(path.c_str());
        HANDLE h = CR_API("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))(
            u2w(win ? win : "").data(), 0xC0000000 /* GENERIC_READ | GENERIC_WRITE */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
        free(win);
        DWORD err = h == INVALID_HANDLE_VALUE ? tt_get_last_error() : write_handle(h, d, true);
        if (h != INVALID_HANDLE_VALUE) CR_API("kernel32", "CloseHandle", handle_t)(h);
        return err;
    }
    if (!tt_write_file_atomic(path.c_str(), d.data(), d.size(), had ? st.st_mode & 0777 : 0644, true)) return save_err(errno);
    if (had) (void)!chmod(path.c_str(), st.st_mode & 07777);   /* (without the umask) */
    return 0;
}
/* Write a user-supplied Windows file path through CreateFileW + write_handle so DACLs, Mandatory Integrity
 * Labels, share modes, --no-z-drive verbatim checks, symlinks, and existing user.wine.sd xattrs are preserved. */
[[nodiscard]] DWORD write_win_file(const WCHAR *win_path, const std::vector<BYTE> &d, bool readonly_too = false)
{
    if (!win_path || !*win_path) return ERROR_PATH_NOT_FOUND;
    typedef HANDLE (WINAPI *cfw_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    typedef BOOL (WINAPI *sfa_t)(const WCHAR *, DWORD);
    typedef BOOL (WINAPI *dfw_t)(const WCHAR *);
    auto cfw = CR_API("kernel32", "CreateFileW", cfw_t);
    auto closeh = CR_API("kernel32", "CloseHandle", handle_t);
    constexpr DWORD kShare = 7u; /* FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE */
    bool can_read = true;
    bool cleared_ro = false;
    DWORD orig_attrs = 0xFFFFFFFFu;
    auto open_rw = [&]() -> HANDLE {
        tt_set_last_error(0);
        HANDLE h = cfw(win_path, 0xC0000000u /* GENERIC_READ | GENERIC_WRITE */, kShare,
                       nullptr, 4u /* OPEN_ALWAYS */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        if (h == INVALID_HANDLE_VALUE && tt_get_last_error() == ERROR_ACCESS_DENIED && !readonly_too) {
            tt_set_last_error(0);
            h = cfw(win_path, 0x40000000u /* GENERIC_WRITE */, kShare,
                    nullptr, 4u /* OPEN_ALWAYS */, 0x80u, nullptr);
            if (h != INVALID_HANDLE_VALUE) can_read = false;
        }
        return h;
    };
    HANDLE h = open_rw();
    if (h == INVALID_HANDLE_VALUE && readonly_too && tt_get_last_error() == ERROR_ACCESS_DENIED) {
        /* A COMMIT_ENABLE store whose file became FILE_ATTRIBUTE_READONLY after open may still commit
         * only when Windows DACL and Mandatory Integrity Label allow write. */
        DWORD a = CR_API("kernel32", "GetFileAttributesW", gfa_t)(win_path);
        if (a != 0xFFFFFFFFu && (a & 1u /* FILE_ATTRIBUTE_READONLY */) &&
            !(a & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */)) {
            char *up = nullptr;
            std::string u8 = w2u(win_path);
            if (tt_ads_resolve_unix(u8.c_str(), &up, nullptr, nullptr) == 0 && up) {
                DWORD se = tt_file_xattr_access_check(up, false, 0xC0000000u, nullptr);
                free(up);
                if (se == 0) {
                    DWORD cleared = a & ~1u;
                    if (!cleared) cleared = 0x80u /* FILE_ATTRIBUTE_NORMAL */;
                    if (CR_API("kernel32", "SetFileAttributesW", sfa_t)(win_path, cleared)) {
                        cleared_ro = true;
                        orig_attrs = a;
                        h = open_rw();
                    }
                }
            } else {
                free(up);
            }
        }
        if (h == INVALID_HANDLE_VALUE) {
            DWORD open_err = cleared_ro ? tt_get_last_error() : ERROR_ACCESS_DENIED;
            if (cleared_ro) (void)CR_API("kernel32", "SetFileAttributesW", sfa_t)(win_path, orig_attrs);
            return open_err ? open_err : ERROR_ACCESS_DENIED;
        }
    }
    if (h == INVALID_HANDLE_VALUE) return tt_get_last_error();
    bool created = tt_get_last_error() != 183u /* ERROR_ALREADY_EXISTS */;
    DWORD err;
    if (created) {
        err = write_handle(h, d, false);
    } else if (can_read) {
        err = write_handle(h, d, true);
    } else {
        CR_API("kernel32", "SetFilePointer", seek_t)(h, 0, nullptr, 0);
        err = write_handle(h, d, false);
        if (!err && !CR_API("kernel32", "SetEndOfFile", handle_t)(h)) err = tt_get_last_error();
    }
    closeh(h);
    if (cleared_ro) (void)CR_API("kernel32", "SetFileAttributesW", sfa_t)(win_path, orig_attrs);
    if (err && created) (void)CR_API("kernel32", "DeleteFileW", dfw_t)(win_path);
    return err;
}
/* saves run one at a time (the handle's file pointer); the generation is taken before the snapshot, so a change made
 * after it keeps the store dirty */
DWORD file_save(store *s, bool force, bool *wrote)
{
    if (wrote) *wrote = false;
    tt::SysvScopedLock l(s->io_lock);
    uint64_t gen = __atomic_load_n(&s->dirty_gen, __ATOMIC_ACQUIRE);
    if (!force && gen <= s->flushed_gen) return 0;
    std::vector<BYTE> d = s->file_fmt == 1 ? store_pkcs7(s) : store_serialized(s);
    /* a file that became read-only after the open is still written (run9/sweep132 q1440.certstore.file.commit_enable.became_readonly.*) */
    DWORD err = s->hfile ? write_handle(s->hfile, d, true) : write_win_file((const WCHAR *)s->win_path.c_str(), d, true);
    if (!err) {
        if (gen > s->flushed_gen) __atomic_store_n(&s->flushed_gen, gen, __ATOMIC_RELEASE);
        if (wrote) *wrote = true;
    }
    return err;
}
std::string unix_of(const std::string &win) { char *u = tt_win_to_unix(win.c_str()); std::string s(u ? u : ""); free(u); return s; }

/* ================================================================== system stores */
pthread_mutex_t host_lock = PTHREAD_MUTEX_INITIALIZER;
store *host_roots;
/* Microsoft's roots in Windows' Root store: the one list for the Root store and TLS (review 79 F5: three copies) */
const char *const MS_WINDOWS_ROOTS[] = { MS_ROOT_2011, MS_ROOT_2010, MS_ROOT_2001, MS_ROOT_1997 };
constexpr int N_MS_WINDOWS_ROOTS = (int)(sizeof MS_WINDOWS_ROOTS / sizeof MS_WINDOWS_ROOTS[0]);
/* the host's CA bundle and Microsoft's roots, read once: the root store (read only) */
store *host_root_store()
{
    if (store *s = __atomic_load_n(&host_roots, __ATOMIC_ACQUIRE)) { store_addref(s); return s; }
    tt::SysvScopedLock l(host_lock);
    if (host_roots) { store_addref(host_roots); return host_roots; }
    store *s = store_new();
    if (!s) return nullptr;
    s->readonly = true; s->refs = 2;   /* one reference stays here */
    const char *paths[] = { getenv("SSL_CERT_FILE"), "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem", "/etc/ca-certificates/extracted/tls-ca-bundle.pem" };
    for (const char *path : paths) {
        if (!path) continue;
        tt::TryBuf f;
        if (!read_unix(path, f) || !f.size()) continue;
        int fmt; DWORD err;
        load_any(s, (const BYTE *)f.data(), f.size(), &fmt, &err);
        break;
    }
    /* Microsoft's own roots, which every Windows has there and no Linux CA bundle does: chains of
     * Microsoft-signed files end at them. Programs that verify what they install look for exactly
     * that (the VC++ 2010 setup engine walks its cabinet's chain to the root and fails on a partial
     * one; bug: without these the chain stopped at the intermediate certificate). */
    for (const char *pem : MS_WINDOWS_ROOTS) {
        int fmt; DWORD err;
        load_any(s, (const BYTE *)pem, strlen(pem), &fmt, &err);
    }
    __atomic_store_n(&host_roots, s, __ATOMIC_RELEASE);
    return s;
}
} // namespace
namespace {
/* CERT_SYSTEM_STORE_* locations (bits 16-23 of the flags) */
constexpr DWORD LOC_CU = 1, LOC_LM = 2, LOC_SERVICE = 4, LOC_SERVICES = 5, LOC_USERS = 6, LOC_CU_GP = 7, LOC_LM_GP = 8, LOC_LM_ENT = 9;
HANDLE loc_root(DWORD loc) { return (HANDLE)(ULONG_PTR)(loc == LOC_CU || loc == LOC_CU_GP ? 0x80000001 : loc == LOC_USERS ? 0x80000003 : 0x80000002); }
const char *loc_path(DWORD loc)
{
    switch (loc) {
    case LOC_CU_GP: case LOC_LM_GP: return "Software\\Policies\\Microsoft\\SystemCertificates\\";
    case LOC_LM_ENT: return "Software\\Microsoft\\EnterpriseCertificates\\";
    default: return "Software\\Microsoft\\SystemCertificates\\";
    }
}
std::string canon_name(const std::string &n)
{
    static const char *known[] = { "MY", "Root", "CA", "Trust", "TrustedPublisher", "Disallowed", "AuthRoot", "TrustedPeople", "SmartCardRoot", "AddressBook", "UserDS", "Request", "TrustedDevices", "ClientAuthIssuer" };
    for (const char *k : known) if (!tt_ascii_strcasecmp(k, n.c_str())) return k;
    return n;
}
bool is_tls_trust_name(const std::string &canon)
{
    return canon == "Root" || canon == "AuthRoot" || canon == "Disallowed";
}
/* one physical store: the registry key of a location (nullptr when it does not exist and may not be made) */
store *physical_store(DWORD loc, const std::string &name, DWORD flags, DWORD *err)
{
    std::string cn = canon_name(name);
    std::string path = system_store_key(loc, cn);
    HANDLE k = nullptr;
    std::vector<WCHAR> w = u2w(path);
    LONG r;
    /* (bug: a hive whose file could not be read has no Disallowed key, so nothing was distrusted) */
    const LONG unread = tt_reg_load_error(loc_root(loc));
    if (flags & (OPEN_READONLY | OPEN_EXISTING)) r = CR_API("advapi32", "RegOpenKeyExW", reg_open_t)(loc_root(loc), w.data(), 0, flags & OPEN_READONLY ? 0x20019 : 0xF003F, &k);
    else r = CR_API("advapi32", "RegCreateKeyExW", reg_create_t)(loc_root(loc), w.data(), 0, nullptr, 0, 0xF003F, nullptr, &k, nullptr);
    /* the machine's store, unelevated: opened for reading (Windows; adding to it then fails with ERROR_ACCESS_DENIED) */
    if (r == 5 /* ERROR_ACCESS_DENIED */ && !(flags & OPEN_READONLY)) r = CR_API("advapi32", "RegOpenKeyExW", reg_open_t)(loc_root(loc), w.data(), 0, 0x20019, &k);
    if (r) { *err = (DWORD)(unread && r == ERROR_FILE_NOT_FOUND ? unread : r); return nullptr; }
    store *s = reg_store(k, flags, err, loc == LOC_CU && cn == "MY" ? my_cert_dir(!(flags & OPEN_READONLY)) : std::string());
    CR_API("advapi32", "RegCloseKey", reg_close_t)(k);
    if (s) {
        s->access |= loc == LOC_LM ? 6 : 2;   /* CERT_ACCESS_STATE_SYSTEM_STORE_FLAG (+ LM_SYSTEM_STORE_FLAG) */
        s->tls_trust = is_tls_trust_name(cn);
    }
    return s;
}
store *collection_new() { store *s = store_new(); if (s) s->kind = SK_COLLECTION; return s; }
/* the physical stores behind system stores are shared by every open in the process, so a
 * certificate one handle adds (or deletes) is seen through all others, chain engines included;
 * read-only opens get no add-enabled sibling instead of a read-only copy */
pthread_rwlock_t phys_lock = PTHREAD_RWLOCK_INITIALIZER;
std::vector<std::pair<std::string, store *>> *phys_cache;
std::unordered_map<std::string, uint64_t> *phys_absent;
store *physical_shared(DWORD loc, const std::string &name, DWORD flags, DWORD *err)
{
    char key[16]; snprintf(key, sizeof key, "%u|", (unsigned)loc);
    std::string k = key + canon_name(name);
    for (auto &c : k) c = (char)tt_ascii_tolower((unsigned char)c);
    uint64_t reg_gen = tt_reg_generation();
    store *hit = nullptr;
    bool known_absent = false;
    {
        tt::SysvScopedRdLock l(phys_lock);
        if (phys_cache)
            for (auto &e : *phys_cache) if (e.first == k) { store_addref(e.second); hit = e.second; break; }
        if (!hit && (flags & OPEN_EXISTING) && phys_absent) {
            auto it = phys_absent->find(k);
            if (it != phys_absent->end() && it->second == reg_gen) known_absent = true;
        }
    }
    if (hit) {
        if (__atomic_load_n(&hit->load_err, __ATOMIC_ACQUIRE)) reg_refresh(hit);   /* the reason may be gone */
        return hit;
    }
    if (known_absent) {
        if (err) *err = ERROR_FILE_NOT_FOUND;
        return nullptr;
    }
    /* writable when the key can be opened so; created unless only existing ones are wanted (off-lock I/O) */
    DWORD open_err = 0;
    store *s = physical_store(loc, name, flags & ~OPEN_READONLY, &open_err);
    if (!s && open_err == 5 /* ERROR_ACCESS_DENIED */)
        return physical_store(loc, name, OPEN_READONLY | OPEN_EXISTING, err);   /* read-only access: not shared */
    if (!s) {
        if (err) *err = open_err;
        if ((flags & OPEN_EXISTING) && open_err == ERROR_FILE_NOT_FOUND) {
            tt::SysvScopedWrLock l(phys_lock);
            if (!phys_absent) phys_absent = new (std::nothrow) std::unordered_map<std::string, uint64_t>();
            if (phys_absent) {
                auto it = phys_absent->find(k);
                if (it != phys_absent->end()) it->second = reg_gen;
                else if (tt::try_hash_insert_probe(*phys_absent)) phys_absent->emplace(std::move(k), reg_gen);
            }
        }
        return nullptr;
    }
    store *winner = nullptr;
    {
        tt::SysvScopedWrLock l(phys_lock);
        if (phys_absent) phys_absent->erase(k);
        if (!phys_cache) phys_cache = new (std::nothrow) std::vector<std::pair<std::string, store *>>();
        if (!phys_cache) return s;
        for (auto &e : *phys_cache) if (e.first == k) { store_addref(e.second); winner = e.second; break; }
        if (!winner) {
            store_addref(s);   /* the cache's reference */
            phys_cache->push_back({ k, s });
            return s;
        }
    }
    store_release(s);
    return winner;
}
void physical_forget(DWORD loc, const std::string &name)
{
    char key[16]; snprintf(key, sizeof key, "%u|", (unsigned)loc);
    std::string k = key + canon_name(name);
    for (auto &c : k) c = (char)tt_ascii_tolower((unsigned char)c);
    store *drop = nullptr;
    {
        tt::SysvScopedWrLock l(phys_lock);
        if (phys_absent) phys_absent->erase(k);
        if (phys_cache) for (auto it = phys_cache->begin(); it != phys_cache->end(); ++it) if (it->first == k) { drop = it->second; phys_cache->erase(it); break; }
    }
    store_release(drop);
}
bool coll_add(store *coll, store *sib, DWORD flags, DWORD prio)
{
    tt::SysvScopedLock l(coll->lock);
    for (auto &x : coll->sibs) if (x.s == sib) return true;
    if (!tt::try_vec_grow(coll->sibs, coll->sibs.size() + 1)) return false;
    store_addref(sib);
    sibling sb = { sib, flags, prio };
    auto it = coll->sibs.begin();
    while (it != coll->sibs.end() && it->prio >= prio) ++it;   /* higher priority first, then in order of adding */
    coll->sibs.insert(it, sb);
    return true;
}
/* the certificates, CRLs and CTLs in a store's key */
[[nodiscard]] DWORD reg_delete_contents(HANDLE k)
{
    DWORD err = 0;
    for (ctype t : { CT_CERT, CT_CRL, CT_CTL }) { DWORD e = reg_delete_tree(k, u2w(reg_sub(t)).data()); if (!err) err = e; }
    return err;
}
/* CERT_STORE_DELETE_FLAG on a system store (name canonical): its key, and CurrentUser\My's certificate files.
 * contents: a registry store (SYSTEM_REGISTRY); its key stays, or is made, with whatever else is in it (Win11 26100) */
void system_store_delete(DWORD loc, const std::string &name, bool contents, DWORD *err)
{
    if ((*err = system_store_name_error(loc, name))) return;
    std::vector<WCHAR> w = u2w(system_store_key(loc, name));
    if (contents) {
        HANDLE k = nullptr;
        *err = (DWORD)CR_API("advapi32", "RegCreateKeyExW", reg_create_t)(loc_root(loc), w.data(), 0, nullptr, 0, 0xF003F, nullptr, &k, nullptr);
        if (!*err) { *err = reg_delete_contents(k); CR_API("advapi32", "RegCloseKey", reg_close_t)(k); }
    } else *err = (DWORD)CR_API("advapi32", "RegDeleteTreeW", reg_delete_tree_t)(loc_root(loc), w.data());
    if (loc == LOC_CU && name == "MY") { DWORD e = my_cert_files_delete(); if (!*err) *err = e; }
    physical_forget(loc, name);
    trust_changed();
    if (is_tls_trust_name(name)) tls_trust_changed();
}
/* a system store: the physical stores of its location as one collection */
store *system_store(DWORD loc, const std::string &name0, DWORD flags, DWORD *err)
{
    if (!loc) loc = LOC_CU;
    std::string name = canon_name(name0);
    if (flags & OPEN_DELETE) { system_store_delete(loc, name, false, err); return nullptr; }
    store *coll = collection_new();
    if (!coll) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
    coll->flags = flags;
    coll->readonly = (flags & OPEN_READONLY) != 0;
    coll->sys_name = name; coll->sys_loc = loc;
    bool any = false;
    DWORD e = 0;
    auto add = [&](DWORD l, bool primary) {
        store *p = physical_shared(l, name, primary ? flags & ~OPEN_READONLY : (flags | OPEN_EXISTING), &e);
        if (p) { coll_add(coll, p, primary && !(flags & OPEN_READONLY) ? 1 : 0, 0); store_release(p); any = true; }
        else if (e != ERROR_FILE_NOT_FOUND) coll->load_err = e;
        return p != nullptr;
    };
    bool primary_ok = add(loc, true);
    if (!primary_ok && (flags & OPEN_EXISTING) && name != "Root" && name != "AuthRoot" && name != "MY" && name != "CA" && name != "Trust" &&
        name != "Disallowed" && name != "TrustedPublisher" && name != "TrustedPeople") {
        store_release(coll); *err = ERROR_FILE_NOT_FOUND; return nullptr;
    }
    if (!primary_ok && !(flags & OPEN_READONLY)) {   /* the standard stores always exist: make the key */
        DWORD e2; store *p = physical_shared(loc, name, flags & ~OPEN_EXISTING, &e2);
        if (p) { coll_add(coll, p, 1, 0); store_release(p); any = true; }
    }
    /* current-user stores include the machine's (Windows: the .LocalMachine physical store) */
    if (loc == LOC_CU && name != "MY" && name != "Request" && name != "UserDS") add(LOC_LM, false);
    if (loc == LOC_CU || loc == LOC_LM) { add(loc == LOC_CU ? LOC_CU_GP : LOC_LM_GP, false); }
    if (loc == LOC_LM || loc == LOC_CU) if (name == "Root" || name == "CA" || name == "Trust") add(LOC_LM_ENT, false);
    if (name == "Root" || name == "AuthRoot") { if (store *h = host_root_store()) { coll_add(coll, h, 0, 0); store_release(h); any = true; } }
    /* Root's .AuthRoot physical store: the machine's AuthRoot, where automatic root update puts the
     * Microsoft Root Program roots it installs (crypt_chain.cpp) */
    if (name == "Root" && (loc == LOC_CU || loc == LOC_LM)) {
        DWORD e2; store *p = physical_shared(LOC_LM, "AuthRoot", 0, &e2);
        if (p) { coll_add(coll, p, 0, 0); store_release(p); }
        else if (e2 != ERROR_FILE_NOT_FOUND) coll->load_err = e2;
    }
    (void)any;
    coll->access = (loc == LOC_LM ? 6 : 2) | (coll->sibs.size() && (coll->sibs[0].flags & 1) ? 1 : 0);
    return coll;
}

} // namespace

/* ================================================================== CertOpenStore and friends */
static store *open_store(const char *provider, DWORD enc, ULONG_PTR prov, DWORD flags, const void *para, DWORD *err)
{
    (void)enc; (void)prov;
    uintptr_t id = (uintptr_t)provider;
    if (id >> 16) {
        static const struct { const char *n; uintptr_t id; } names[] = {
            { "Msg", 1 }, { "Memory", 2 }, { "File", 8 }, { "Reg", 4 }, { "PKCS7", 5 }, { "Serialized", 6 }, { "Collection", 11 },
            { "System", 10 }, { "SystemRegistry", 13 }, { "Physical", 14 }, { "SmartCard", 15 }, { "Ldap", 16 }, { "PKCS12", 17 } };
        std::string pstr;
        if (!tt_read_guest_astr(provider, pstr, 64)) { *err = E_INVALIDARG_; return nullptr; }
        uintptr_t m = 0;
        for (auto &n : names) if (!tt_ascii_strcasecmp(n.n, pstr.c_str())) m = n.id;
        if (!m) { *err = ERROR_FILE_NOT_FOUND; return nullptr; }
        id = m;
    }
    DWORD loc = (flags >> 16) & 0xFF;
    switch (id) {
    case 2: { if (flags & OPEN_DELETE) { *err = ERROR_CALL_NOT_IMPLEMENTED; return nullptr; } store *s = store_new(); if (!s) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; } s->flags = flags; s->readonly = false; return s; }
    case 11: { if (flags & OPEN_DELETE) { *err = ERROR_CALL_NOT_IMPLEMENTED; return nullptr; } store *s = collection_new(); if (!s) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; } s->flags = flags; return s; }
    case 4: {   /* CERT_STORE_PROV_REG: an HKEY */
        if (!para) { *err = ERROR_INVALID_HANDLE; return nullptr; }
        if (flags & OPEN_DELETE) {
            *err = reg_delete_contents((HANDLE)para);
            trust_changed();
            tls_trust_changed();
            return nullptr;
        }
        store *s = reg_store((HANDLE)para, flags, err);
        if (!s) *err = ERROR_INVALID_HANDLE;
        return s;
    }
    case 9: case 10: case 12: case 13: {   /* system stores & system registry stores by name */
        bool is_sys_reg = (id == 12 || id == 13);
        if (!para) { *err = is_sys_reg || (flags & (OPEN_DELETE | 0x80000000u)) ? E_INVALIDARG_ : (DWORD)ERROR_FILE_NOT_FOUND; return nullptr; }
        /* CERT_SYSTEM_STORE_RELOCATE_FLAG: para is CERT_SYSTEM_STORE_RELOCATE_PARA { HKEY hKeyBase; const void *pvSystemStore; } */
        if (flags & 0x80000000u) {
            if (!loc || loc > LOC_LM_ENT || loc == 3) { *err = is_sys_reg ? E_INVALIDARG_ : (DWORD)ERROR_FILE_NOT_FOUND; return nullptr; }
            struct RELOC_PARA_ { HANDLE hKeyBase; const void *pvSystemStore; };
            RELOC_PARA_ rp{};
            if (!tt_peek_copy(&rp, para, sizeof rp) || !rp.hKeyBase || !rp.pvSystemStore) { *err = E_INVALIDARG_; return nullptr; }
            /* Win11 26100: CERT_STORE_PROV_SYSTEM_* rejects predefined root HKEYs (e.g. HKEY_CURRENT_USER, sign-extended on x64) with ERROR_FILE_NOT_FOUND */
            uintptr_t hkv = (uintptr_t)rp.hKeyBase;
            uint32_t hk32 = (uint32_t)hkv;
            bool predef_hkey = hk32 >= 0x80000000u && hk32 <= 0x80000060u &&
                               (hkv == (uintptr_t)(intptr_t)(int32_t)hk32 || hkv == (uintptr_t)hk32);
            if (!is_sys_reg && predef_hkey) {
                *err = ERROR_FILE_NOT_FOUND;
                return nullptr;
            }
            std::string name;
            if (id == 9 || id == 12) {
                std::string ap;
                bool oom = false;
                if (!tt_peek_guest_astr((const char *)rp.pvSystemStore, ap, false, &oom)) { *err = oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_; return nullptr; }
                tt::AU au(ap.c_str());
                if (!au.c_str()) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
                size_t alen = strlen(au.c_str());
                if (!tt::try_str_reserve(name, alen)) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
                name.assign(au.c_str(), alen);
            } else {
                std::u16string wp;
                bool oom = false;
                if (!tt_peek_guest_wstr((const WCHAR *)rp.pvSystemStore, wp, false, &oom)) { *err = oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_; return nullptr; }
                name = w2u((const WCHAR *)wp.c_str());
            }
            if (name.empty()) { *err = E_INVALIDARG_; return nullptr; }
            std::string sub = canon_name(name);
            std::vector<WCHAR> w = u2w(sub);
            if (flags & OPEN_CREATE_NEW) {
                HANDLE k = nullptr;
                if (!CR_API("advapi32", "RegOpenKeyExW", reg_open_t)(rp.hKeyBase, w.data(), 0, 0x20019, &k)) {
                    CR_API("advapi32", "RegCloseKey", reg_close_t)(k);
                    *err = ERROR_FILE_EXISTS;
                    return nullptr;
                }
            }
            if (flags & OPEN_DELETE) {
                if (is_sys_reg) {
                    HANDLE k = nullptr;
                    *err = (DWORD)CR_API("advapi32", "RegCreateKeyExW", reg_create_t)(rp.hKeyBase, w.data(), 0, nullptr, 0, 0xF003F, nullptr, &k, nullptr);
                    if (!*err) { *err = reg_delete_contents(k); CR_API("advapi32", "RegCloseKey", reg_close_t)(k); }
                } else {
                    *err = (DWORD)CR_API("advapi32", "RegDeleteTreeW", reg_delete_tree_t)(rp.hKeyBase, w.data());
                }
                trust_changed();
                if (is_tls_trust_name(sub)) tls_trust_changed();
                return nullptr;
            }
            HANDLE k = nullptr;
            LONG r;
            DWORD sflags = flags & ~0x80FF0000u;
            if (sflags & (OPEN_READONLY | OPEN_EXISTING))
                r = CR_API("advapi32", "RegOpenKeyExW", reg_open_t)(rp.hKeyBase, w.data(), 0, (sflags & OPEN_READONLY) ? 0x20019 : 0xF003F, &k);
            else
                r = CR_API("advapi32", "RegCreateKeyExW", reg_create_t)(rp.hKeyBase, w.data(), 0, nullptr, 0, 0xF003F, nullptr, &k, nullptr);
            if (r == 5 /* ERROR_ACCESS_DENIED */ && !(sflags & OPEN_READONLY))
                r = CR_API("advapi32", "RegOpenKeyExW", reg_open_t)(rp.hKeyBase, w.data(), 0, 0x20019, &k);
            if (r) {
                if (!is_sys_reg && r == ERROR_FILE_NOT_FOUND && (sflags & OPEN_READONLY) && !(sflags & OPEN_EXISTING)) {
                    store *s = store_new();
                    if (!s) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
                    s->flags = sflags;
                    s->readonly = true;
                    s->access = (loc == LOC_LM || loc == LOC_LM_GP) ? 6 : 2;
                    s->tls_trust = is_tls_trust_name(sub);
                    tt_set_last_error(ERROR_FILE_NOT_FOUND);
                    return s;
                }
                *err = (DWORD)r;
                return nullptr;
            }
            store *s = reg_store(k, sflags, err);
            CR_API("advapi32", "RegCloseKey", reg_close_t)(k);
            if (s) {
                s->access |= (loc == LOC_LM || loc == LOC_LM_GP) ? 6 : 2;
                s->tls_trust = is_tls_trust_name(sub);
            }
            return s;
        }
        std::string name;
        if (id == 9 || id == 12) {
            std::string ap;
            bool oom = false;
            if (!tt_peek_guest_astr((const char *)para, ap, false, &oom)) { *err = oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_; return nullptr; }
            tt::AU au(ap.c_str());   /* A: the ANSI code page */
            if (!au.c_str()) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
            size_t alen = strlen(au.c_str());
            if (!tt::try_str_reserve(name, alen)) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
            name.assign(au.c_str(), alen);
        } else {
            std::u16string wp;
            bool oom = false;
            if (!tt_peek_guest_wstr((const WCHAR *)para, wp, false, &oom)) { *err = oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_; return nullptr; }
            name = w2u((const WCHAR *)wp.c_str());
        }
        if (!loc || loc > LOC_LM_ENT || loc == 3) { *err = is_sys_reg ? E_INVALIDARG_ : (DWORD)ERROR_FILE_NOT_FOUND; return nullptr; }
        if (flags & OPEN_CREATE_NEW) {
            HANDLE k = nullptr;
            std::vector<WCHAR> w = u2w(system_store_key(loc, canon_name(name)));
            if (!CR_API("advapi32", "RegOpenKeyExW", reg_open_t)(loc_root(loc), w.data(), 0, 0x20019, &k)) {
                CR_API("advapi32", "RegCloseKey", reg_close_t)(k);
                *err = ERROR_FILE_EXISTS;
                return nullptr;
            }
        }
        if (is_sys_reg) {
            if (flags & OPEN_DELETE) { system_store_delete(loc, canon_name(name), true, err); return nullptr; }
            return physical_store(loc, name, flags & ~0x00FF0000u, err);
        }
        return system_store(loc, name, flags & ~0x00FF0000u, err);
    }
    case 14: {   /* CERT_STORE_PROV_PHYSICAL_W: "Name\\Physical" */
        if (!para || (flags & 0x80000000u /* RELOCATE */)) { *err = E_INVALIDARG_; return nullptr; }
        std::u16string wp;
        bool oom = false;
        if (!tt_peek_guest_wstr((const WCHAR *)para, wp, false, &oom)) { *err = oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_; return nullptr; }
        std::string full = w2u((const WCHAR *)wp.c_str());
        if (flags & OPEN_DELETE) {   /* that one key (Win11 26100) */
            size_t at = full.rfind('\\');
            if (!loc || loc > LOC_LM_ENT || loc == 3 || at == full.npos || at + 1 == full.size()) *err = E_INVALIDARG_;
            else if (!(*err = system_store_name_error(loc, full.substr(0, at))))
                *err = (DWORD)CR_API("advapi32", "RegDeleteTreeW", reg_delete_tree_t)(loc_root(loc), u2w(system_store_key(loc, full.substr(0, at)) + "\\PhysicalStores" + full.substr(at)).data());
            return nullptr;
        }
        size_t bs = full.find('\\');
        std::string name = full.substr(0, bs), phys = bs == std::string::npos ? ".Default" : full.substr(bs + 1);
        if (!tt_ascii_strcasecmp(phys.c_str(), ".AuthRoot") || (!tt_ascii_strcasecmp(phys.c_str(), ".Default") && !tt_ascii_strcasecmp(name.c_str(), "AuthRoot"))) { store *h = host_root_store(); if (!h) *err = ERROR_NOT_ENOUGH_MEMORY; return h; }
        if (!tt_ascii_strcasecmp(phys.c_str(), ".LocalMachine")) loc = LOC_LM;
        else if (!tt_ascii_strcasecmp(phys.c_str(), ".GroupPolicy")) loc = loc == LOC_LM ? LOC_LM_GP : LOC_CU_GP;
        else if (!tt_ascii_strcasecmp(phys.c_str(), ".Enterprise")) loc = LOC_LM_ENT;
        else if (!loc) loc = LOC_CU;
        return physical_store(loc, name, flags & ~0x00FF0000u, err);
    }
    case 5: case 6: {   /* PKCS7 / Serialized blob */
        if (id == 6 && (flags & OPEN_DELETE)) { *err = ERROR_CALL_NOT_IMPLEMENTED; return nullptr; }
        BLOB b{};
        if (!para || !tt_peek_copy(&b, para, sizeof b) ||
            (b.cbData && (!b.pbData || !tt_mem_readable(b.pbData, b.cbData)))) { *err = E_INVALIDARG_; return nullptr; }
        store *s = store_new();
        if (!s) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
        s->flags = flags;
        bool ok = id == 5 ? load_pkcs7(s, b.pbData, b.cbData, err) : load_serialized(s, b.pbData, b.cbData, err);
        if (!ok) { if (id == 6) *err = ERROR_INVALID_DATA; store_release(s); return nullptr; }
        s->readonly = flags & OPEN_READONLY;
        return s;
    }
    case 1: {   /* CERT_STORE_PROV_MSG: the certificates and CRLs of a message */
        if (!para) { *err = E_INVALIDARG_; return nullptr; }
        typedef BOOL (WINAPI *param_t)(void *, DWORD, DWORD, void *, DWORD *);
        store *s = store_new();
        if (!s) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
        s->flags = flags;
        DWORD n = 0, sz = 4;
        if (!CR_API("crypt32", "CryptMsgGetParam", param_t)((void *)para, 11 /* CMSG_CERT_COUNT_PARAM */, 0, &n, &sz)) { *err = tt_get_last_error(); store_release(s); return nullptr; }
        for (DWORD i = n; i-- > 0;) {
            DWORD l = 0;
            if (!CR_API("crypt32", "CryptMsgGetParam", param_t)((void *)para, 12, i, nullptr, &l)) continue;
            std::vector<BYTE> c(l);
            if (!CR_API("crypt32", "CryptMsgGetParam", param_t)((void *)para, 12, i, c.data(), &l)) continue;   /* another thread deleted it: l is not c's size */
            DWORD e; std::vector<prop> none;
            if (cdata *cd = data_from_der(CT_CERT, c.data(), l, &e)) add_loaded(s, cd, none);
        }
        n = 0; sz = 4;
        if (CR_API("crypt32", "CryptMsgGetParam", param_t)((void *)para, 13 /* CMSG_CRL_COUNT_PARAM */, 0, &n, &sz))
            for (DWORD i = n; i-- > 0;) {
                DWORD l = 0;
                if (!CR_API("crypt32", "CryptMsgGetParam", param_t)((void *)para, 14, i, nullptr, &l)) continue;
                std::vector<BYTE> c(l);
                if (!CR_API("crypt32", "CryptMsgGetParam", param_t)((void *)para, 14, i, c.data(), &l)) continue;
                DWORD e; std::vector<prop> none;
                if (cdata *cd = data_from_der(CT_CRL, c.data(), l, &e)) add_loaded(s, cd, none);
            }
        return s;
    }
    case 3: case 7: case 8: {   /* File (HANDLE), FILENAME_A, FILENAME_W */
        if (!para) { *err = id == 3 ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER; return nullptr; }
        if (id == 3 && (flags & OPEN_DELETE)) { *err = E_INVALIDARG_; return nullptr; }
        store *s = store_new();
        if (!s) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
        s->kind = SK_FILE; s->flags = flags;
        s->readonly = (id != 3) && (flags & OPEN_READONLY); s->commit = flags & OPEN_FILE_COMMIT;
        if ((flags & OPEN_READONLY) && s->commit) { store_release(s); *err = E_INVALIDARG_; return nullptr; }
        tt::TryBuf f;
        if (id == 3) {
            HANDLE dup = nullptr, self = (HANDLE)(intptr_t)-1;
            tt_duplicate_handle_internal(self, (HANDLE)para, self, &dup, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */);
            if (!dup) { store_release(s); *err = ERROR_INVALID_HANDLE; return nullptr; }
            s->hfile = dup;
            if (DWORD e = read_handle(dup, f)) { store_release(s); *err = e; return nullptr; }   /* (bug: opened empty, a save then lost the content) */
        } else {
            std::string win;
            if (id == 7) {
                std::string ap;
                bool oom = false;
                if (!tt_peek_guest_astr((const char *)para, ap, false, &oom)) { store_release(s); *err = oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER; return nullptr; }
                tt::AU au(ap.c_str(), tt_file_cp());
                if (!au.c_str()) { store_release(s); *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
                size_t alen = strlen(au.c_str());
                if (!tt::try_str_reserve(win, alen)) { store_release(s); *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
                win.assign(au.c_str(), alen);
            } else {
                std::u16string wp;
                bool oom = false;
                if (!tt_peek_guest_wstr((const WCHAR *)para, wp, false, &oom)) { store_release(s); *err = oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER; return nullptr; }
                win = w2u((const WCHAR *)wp.c_str());
            }
            std::vector<WCHAR> wwin = u2w(win);
            if (flags & OPEN_DELETE) {
                typedef BOOL (WINAPI *dfw_t)(const WCHAR *);
                *err = CR_API("kernel32", "DeleteFileW", dfw_t)(wwin.data()) ? 0 : tt_get_last_error();
                store_release(s);
                return nullptr;
            }
            auto store_win_path = [&]() {
                bool verbatim = wwin.size() >= 5 && wwin[0] == '\\' && wwin[1] == '\\' && wwin[2] == '?' && wwin[3] == '\\';
                if (!verbatim && !win.empty()) {
                    typedef DWORD (WINAPI *gfp_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
                    auto gfp = CR_API("kernel32", "GetFullPathNameW", gfp_t);
                    DWORD need = gfp(wwin.data(), 0, nullptr, nullptr);
                    if (need > 1) {
                        std::vector<WCHAR> full(need);
                        DWORD got = gfp(wwin.data(), need, full.data(), nullptr);
                        if (got > 0 && got < need) {
                            s->win_path.assign((const char16_t *)full.data(), got);
                            return;
                        }
                    }
                }
                s->win_path.assign((const char16_t *)wwin.data(), wwin.size() > 0 ? wwin.size() - 1 : 0);
            };
            typedef HANDLE (WINAPI *cfw_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
            typedef BOOL (WINAPI *dfw_t)(const WCHAR *);
            auto cfw = CR_API("kernel32", "CreateFileW", cfw_t);
            auto closeh = CR_API("kernel32", "CloseHandle", handle_t);
            if (s->commit) {
                /* Open through CreateFileW so Windows share modes (32), DACLs (5), read-only attribute (5),
                 * CREATE_NEW (80) and OPEN_EXISTING (2/3) match Win11 26100 (run16/sweep163 q1440.rostore.*). */
                DWORD disp = (flags & OPEN_CREATE_NEW) ? 1u /* CREATE_NEW */
                           : (flags & OPEN_EXISTING)   ? 3u /* OPEN_EXISTING */
                                                       : 4u /* OPEN_ALWAYS */;
                HANDLE hf = cfw(wwin.data(), 0xC0000000u /* GENERIC_READ | GENERIC_WRITE */,
                                7u /* FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE */,
                                nullptr, disp, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
                if (hf == INVALID_HANDLE_VALUE) { *err = tt_get_last_error(); store_release(s); return nullptr; }
                bool created = (disp == 1u) || (disp == 4u && tt_get_last_error() != 183u /* ERROR_ALREADY_EXISTS */);
                DWORD re = created ? 0 : read_handle(hf, f);
                if (!re && created) {
                    std::vector<BYTE> empty = store_serialized(s);
                    re = write_handle(hf, empty, false);
                    if (re) { closeh(hf); (void)CR_API("kernel32", "DeleteFileW", dfw_t)(wwin.data()); *err = re; store_release(s); return nullptr; }
                }
                closeh(hf);
                if (re) { *err = re; store_release(s); return nullptr; }
                store_win_path();
            } else {
                typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
                if (flags & OPEN_CREATE_NEW) {
                    if (CR_API("kernel32", "GetFileAttributesW", gfa_t)(wwin.data()) != 0xFFFFFFFFu) {
                        store_release(s); *err = ERROR_FILE_EXISTS; return nullptr;
                    }
                } else {
                    HANDLE hf = cfw(wwin.data(), 0x80000000u /* GENERIC_READ */,
                                    7u /* FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE */,
                                    nullptr, 3u /* OPEN_EXISTING */, 0x80u, nullptr);
                    if (hf == INVALID_HANDLE_VALUE) {
                        DWORD e = tt_get_last_error();
                        if ((flags & OPEN_EXISTING) || (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND)) {
                            *err = e; store_release(s); return nullptr;
                        }
                    } else {
                        DWORD re = read_handle(hf, f);
                        closeh(hf);
                        if (re) { *err = re; store_release(s); return nullptr; }
                    }
                }
                store_win_path();
            }
            size_t dot = win.rfind('.');
            if (dot != std::string::npos && (!tt_ascii_strcasecmp(win.c_str() + dot, ".p7c") || !tt_ascii_strcasecmp(win.c_str() + dot, ".spc") || !tt_ascii_strcasecmp(win.c_str() + dot, ".p7b"))) s->file_fmt = 1;
        }
        int fmt = s->file_fmt;
        bool ok = load_any(s, (const BYTE *)f.data(), f.size(), &fmt, err);
        if (!ok) { store_release(s); if (*err == E_NO_MATCH) *err = E_FILE_ERROR; return nullptr; }
        if (f.size()) s->file_fmt = fmt;
        s->access = s->readonly ? 0 : 1;
        return s;
    }
    case 17: { *err = E_INVALIDARG_; return nullptr; }   /* PKCS12: PFXImportCertStore is the way */
    default: *err = ERROR_FILE_NOT_FOUND; return nullptr;
    }
}
static WINAPI [[gnu::noinline]] void *tt_CertOpenStore(const char *provider, DWORD enc, ULONG_PTR prov, DWORD flags, const void *para)
{
    DWORD err = 0;
    store *s = open_store(provider, enc, prov, flags, para, &err);
    if (!s) { tt_set_last_error(err); if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertOpenStore(%p, %#x) failed: %#x\n", provider, flags, err); }
    else if (s->kind == SK_FILE) tt_set_last_error(0);   /* Win11 26100 q1440.rostore.*.open: 0 */
    return store_grant_handle(s);
}
static WINAPI void *tt_CertOpenSystemStoreW(ULONG_PTR prov, const WCHAR *name)
{
    size_t nlen = 0;
    if (!name || !tt_peek_len(name, &nlen) || nlen == 0) return (void *)(intptr_t)fail(E_INVALIDARG_);
    for (size_t i = 0; i < nlen; i++) if (name[i] == '\\' || name[i] == '/') return (void *)(intptr_t)fail(E_INVALIDARG_);
    return tt_CertOpenStore((const char *)10, 0, prov, 0x10000 /* CERT_SYSTEM_STORE_CURRENT_USER */, name);
}
static WINAPI void *tt_CertOpenSystemStoreA(ULONG_PTR prov, const char *name)
{
    if (!name) { tt_set_last_error(0); return nullptr; }
    size_t nlen = 0;
    if (!tt_peek_len(name, &nlen) || nlen == 0) return (void *)(intptr_t)fail(E_INVALIDARG_);
    for (size_t i = 0; i < nlen; i++) if (name[i] == '\\' || name[i] == '/') return (void *)(intptr_t)fail(E_INVALIDARG_);
    return tt_CertOpenStore((const char *)9, 0, prov, 0x10000, name);
}
static WINAPI void *tt_CertDuplicateStore(void *h)
{
    if (!h) return nullptr;
    tt::ScopedRdLock l(store_table_lock);
    if (!live_stores || !live_stores->count(h)) return h;
    store *s = (store *)h;
    if (!s->permanent) {
        /* SIB-H17HR-6: never resurrect handles 0->1 on a closed store still in live_stores */
        LONG cur = __atomic_load_n(&s->handles, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&s->handles, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                __atomic_add_fetch(&s->refs, 1, __ATOMIC_ACQ_REL);
                return h;
            }
        }
    }
    return h;
}
/* FALSE with the write's error when the file store could not be saved (closed all the same, as with CRYPT_E_PENDING_CLOSE) */
static WINAPI BOOL tt_CertCloseStore(void *h, DWORD flags)
{
    if (!h) return TRUE;
    store *w = world();
    store *s = nullptr;
    bool last, gone;
    {
        tt::SysvScopedWrLock l(store_table_lock);
        if (!live_stores || !live_stores->count(h)) return fail(E_INVALIDARG_);
        s = (store *)h;
        if (s == w) return fail(0x8000FFFFu /* E_UNEXPECTED */);
        if (s->permanent) return TRUE;
        if (__atomic_load_n(&s->handles, __ATOMIC_RELAXED) <= 0) return fail(E_INVALIDARG_);
        last = __atomic_sub_fetch(&s->handles, 1, __ATOMIC_ACQ_REL) == 0;
    }
    /* contexts that are still out keep the store, not its save (CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG: that too) */
    DWORD saved_err = tt_get_last_error();
    DWORD err = last && s->kind == SK_FILE && s->commit && !(s->flags & 4) ? file_save(s, false) : 0;
    {
        tt::SysvScopedWrLock l(store_table_lock);
        gone = __atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL) == 0;
        if (gone) live_stores->erase(s);
    }
    if (gone) err = store_free(s);
    if (err) return fail(err);
    if (!gone && (flags & CLOSE_CHECK)) return fail(E_PENDING_CLOSE);
    tt_set_last_error(saved_err);   /* Win11 26100 q1440.rostore.*.add_then_close: LastError kept */
    return TRUE;
}
/* CertControlStore: RESYNC re-reads a persisted store; COMMIT writes a file store; change notification
 * events are accepted (and signalled on our own changes only) */
static WINAPI BOOL tt_CertControlStore(void *h, DWORD flags, DWORD ctrl, const void *para)
{
    if (ctrl < 1 || ctrl > 5) return fail(ERROR_CALL_NOT_IMPLEMENTED);
    store_ref s = as_store(h);
    if (!s) return fail(ERROR_INVALID_HANDLE);
    if (s->kind == SK_COLLECTION && (ctrl == 1 || ctrl == 3)) {   /* every system store is one */
        std::vector<store *> subs;
        if (ctrl == 1) cr::store_load_error(s.get());   /* what could not be opened may be there now */
        bool oom = false;
        {
            tt::SysvScopedLock l(s->lock);
            if (!tt::try_vec_grow(subs, s->sibs.size())) oom = true;
            else for (auto &sb : s->sibs) { store_addref(sb.s); subs.push_back(sb.s); }
        }
        if (oom) return fail(ERROR_NOT_ENOUGH_MEMORY);
        BOOL ok = TRUE; DWORD err = 0;
        for (store *sub : subs) {
            if (!tt_CertControlStore(sub, flags, ctrl, para)) {
                DWORD e = tt_get_last_error();
                if (e != ERROR_CALL_NOT_IMPLEMENTED && ok) { ok = FALSE; err = e; }
            }
            store_release(sub);
        }
        if (ok && ctrl == 1 && (err = __atomic_load_n(&s->load_err, __ATOMIC_ACQUIRE))) ok = FALSE;
        return ok || fail(err);
    }
    switch (ctrl) {
    case 1: /* CERT_STORE_CTRL_RESYNC */
        if (s->kind == SK_MEMORY) return fail(ERROR_CALL_NOT_IMPLEMENTED);
        if (s->kind == SK_REG) if (DWORD err = reg_refresh(s.get())) return fail(err);
        return TRUE;
    case 2: case 4: case 5: return TRUE;   /* NOTIFY_CHANGE, AUTO_RESYNC, CANCEL_NOTIFY */
    case 3: /* COMMIT */
        if (s->kind == SK_MEMORY) return fail(ERROR_CALL_NOT_IMPLEMENTED);
        if (s->kind == SK_FILE) {
            if ((s->flags & OPEN_READONLY) || !s->commit) return fail(ERROR_CALL_NOT_IMPLEMENTED);
            if (flags & 2 /* CERT_STORE_CTRL_COMMIT_CLEAR_FLAG */) {
                tt::SysvScopedLock l(s->io_lock);
                uint64_t gen = __atomic_load_n(&s->dirty_gen, __ATOMIC_ACQUIRE);
                if (gen > s->flushed_gen) __atomic_store_n(&s->flushed_gen, gen, __ATOMIC_RELEASE);
                return TRUE;
            }
            bool wrote = false;
            DWORD err = file_save(s.get(), (flags & 1 /* CERT_STORE_CTRL_COMMIT_FORCE_FLAG */) != 0, &wrote);
            if (err) return fail(err);
            if (wrote) tt_set_last_error(E_NOT_FOUND);   /* Win11 26100 q1440.rostore.*: 0x80092004 when written; kept when unchanged */
            return TRUE;
        }
        return TRUE;
    default: return fail(ERROR_CALL_NOT_IMPLEMENTED);
    }
}
static pthread_mutex_t coll_graph_lock = PTHREAD_MUTEX_INITIALIZER;
static bool coll_contains(store *root, store *target, std::vector<store *> &pinned, bool *oom = nullptr)
{
    if (oom) *oom = false;
    if (!root || !target) return false;
    if (root == target) return true;
    std::vector<store *> stack;
    std::unordered_set<store *> visited;
    if (!tt::try_vec_grow(stack, 1u) || !tt::try_hash_insert_probe(visited)) {
        if (oom) *oom = true;
        return false;
    }
    stack.push_back(root);
    visited.insert(root);
    while (!stack.empty()) {
        store *cur = stack.back();
        stack.pop_back();
        if (cur->kind != SK_COLLECTION) continue;
        std::vector<store *> children;
        bool step_oom = false;
        {
            tt::SysvScopedLock l(cur->lock);
            if (!tt::try_vec_grow(children, cur->sibs.size())) {
                step_oom = true;
            } else {
                for (const auto &sb : cur->sibs) {
                    store_addref(sb.s);
                    children.push_back(sb.s);
                }
            }
        }
        if (step_oom) { if (oom) *oom = true; return false; }
        bool found = false;
        size_t need_pin = 0;
        if (__builtin_add_overflow(pinned.size(), children.size(), &need_pin) ||
            !tt::try_vec_grow(pinned, need_pin)) {
            for (store *ch : children) store_release(ch);
            if (oom) *oom = true;
            return false;
        }
        for (store *ch : children) {
            pinned.push_back(ch);   /* keep alive across DFS; released after coll_graph_lock unlocks */
            if (ch == target) found = true;
            if (!found && !visited.count(ch)) {
                if (!tt::try_hash_insert_probe(visited) || !tt::try_vec_grow(stack, stack.size() + 1u)) {
                    step_oom = true;
                    continue;
                }
                visited.insert(ch);
                stack.push_back(ch);
            }
        }
        if (found) return true;
        if (step_oom) { if (oom) *oom = true; return false; }
    }
    return false;
}
static WINAPI BOOL tt_CertAddStoreToCollection(void *coll, void *sib, DWORD flags, DWORD prio)
{
    store_ref c = as_store(coll);
    if (!c || c->kind != SK_COLLECTION) return fail(E_INVALIDARG_);
    if (!sib) return TRUE;
    store_ref s = as_store(sib);
    if (!s) return fail(E_INVALIDARG_);
    std::vector<store *> pinned;
    bool cyclic = false, added = true, oom = false;
    {
        tt::SysvScopedLock gl(coll_graph_lock);
        cyclic = coll_contains(s.get(), c.get(), pinned, &oom);
        if (!cyclic && !oom) added = coll_add(c.get(), s.get(), flags, prio);
    }
    for (store *p : pinned) store_release(p);
    if (oom) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (cyclic) return fail(E_INVALIDARG_);
    if (!added) return fail(ERROR_NOT_ENOUGH_MEMORY);
    return TRUE;
}
static WINAPI void tt_CertRemoveStoreFromCollection(void *coll, void *sib)
{
    store_ref c = as_store(coll), s = as_store(sib);
    if (!c || !s || c->kind != SK_COLLECTION) return;
    store *drop = nullptr;
    {
        tt::SysvScopedLock l(c->lock);
        for (auto it = c->sibs.begin(); it != c->sibs.end(); ++it) if (it->s == s.get()) { drop = s.get(); c->sibs.erase(it); break; }
    }
    store_release(drop);
}
/* store properties: CERT_STORE_LOCALIZED_NAME_PROP_ID (a string) and any user id */
static WINAPI BOOL tt_CertSetStoreProperty(void *h, DWORD id, DWORD flags, const void *data)
{
    (void)flags;
    store_ref s = as_store(h);
    if (!s) return fail(E_INVALIDARG_);
    std::vector<BYTE> payload;
    if (data) {
        BLOB b{};
        if (!tt_peek_copy(&b, data, sizeof b)) return fail(E_INVALIDARG_);
        if (b.cbData && (!b.pbData || !tt_mem_readable(b.pbData, b.cbData))) return fail(E_INVALIDARG_);
        if (b.cbData) {
            if (!tt::try_vec_grow(payload, b.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            payload.resize(b.cbData);
            if (!tt_peek_copy(payload.data(), b.pbData, b.cbData)) return fail(E_INVALIDARG_);
        }
    }
    tt::SysvScopedLock l(s->lock);
    for (auto it = s->props.begin(); it != s->props.end(); ++it) {
        if (it->id == id) {
            if (data) it->v = std::move(payload);
            else s->props.erase(it);
            return TRUE;
        }
    }
    if (data) {
        if (!tt::try_vec_grow(s->props, s->props.size() + 1)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        s->props.push_back({ id, std::move(payload) });
    }
    return TRUE;
}
static WINAPI BOOL tt_CertGetStoreProperty(void *h, DWORD id, void *out, DWORD *len)
{
    store_ref s = as_store(h);
    if (!s || !len) return fail(E_INVALIDARG_);
    if (id == 14 /* CERT_ACCESS_STATE_PROP_ID */) {
        DWORD v = s->access;
        return put_bytes(&v, 4, out, len);
    }
    std::vector<BYTE> found;
    bool hit = false;
    {
        tt::SysvScopedLock l(s->lock);
        for (auto &p : s->props) if (p.id == id) { found = p.v; hit = true; break; }
    }
    if (hit) return put_bytes(found.data(), found.size(), out, len);
    return fail(E_NOT_FOUND);
}

/* ================================================================== context creation, add, enum, delete */
static WINAPI const void *create_ctx(ctype t, DWORD enc, const BYTE *der, DWORD n)
{
    if (__builtin_expect(tt_debug >= 2, 0)) TT_TRACE("CertCreateCertificateContext(type=%d enc=%#x n=%u)\n", (int)t, (unsigned)enc, (unsigned)n);
    if (n > 0 && (!der || !tt_mem_readable(der, n))) {
        return (void *)(intptr_t)fail(0xC0000005u);
    }
    if ((t != CT_CTL && (enc & 0xFFFF) != 1) || (t == CT_CTL && !(enc & 0x10001))) {
        DWORD e = (t != CT_CTL && enc != 0) ? (DWORD)ERROR_FILE_NOT_FOUND : (t == CT_CTL && enc != 0) ? (DWORD)ERROR_INVALID_DATA : (DWORD)E_INVALIDARG_;
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertCreateCertificateContext(type=%d enc=%#x n=%u) failed: err=%#x\n", (int)t, (unsigned)enc, (unsigned)n, (unsigned)e);
        return (void *)(intptr_t)fail(e);
    }
    DWORD err = 0;
    cdata *d = data_from_der(t, der, n, &err);
    if (!d) {
        DWORD e = err ? err : E_ASN1_CORRUPT;
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertCreateCertificateContext(type=%d enc=%#x n=%u) failed: err=%#x\n", (int)t, (unsigned)enc, (unsigned)n, (unsigned)e);
        return (void *)(intptr_t)fail(e);
    }
    cprops *p = new (std::nothrow) cprops();
    context *c = p ? ctx_new(d, p, nullptr) : nullptr;
    if (!c) { if (p) props_release(p); data_release(d); return (void *)(intptr_t)fail(ERROR_NOT_ENOUGH_MEMORY); }
    tt_set_last_error(0);
    return &c->pub;
}
static WINAPI const CERT_CONTEXT *tt_CertCreateCertificateContext(DWORD enc, const BYTE *der, DWORD n) { return (const CERT_CONTEXT *)create_ctx(CT_CERT, enc, der, n); }
static WINAPI const CRL_CONTEXT *tt_CertCreateCRLContext(DWORD enc, const BYTE *der, DWORD n) { return (const CRL_CONTEXT *)create_ctx(CT_CRL, enc, der, n); }
static WINAPI const CTL_CONTEXT *tt_CertCreateCTLContext(DWORD enc, const BYTE *der, DWORD n)
{
    const CTL_CONTEXT *ctx = (const CTL_CONTEXT *)create_ctx(CT_CTL, enc, der, n);
    if (!ctx && (enc & 0x10001u)) tt_set_last_error(ERROR_INVALID_DATA);
    return ctx;
}
static WINAPI const void *tt_CertCreateContext(DWORD type, DWORD enc, const BYTE *der, DWORD n, DWORD flags, void *para)
{
    (void)flags; (void)para;
    if (type < 1 || type > 3) return (void *)(intptr_t)fail(E_INVALIDARG_);
    return create_ctx((ctype)(type - 1), enc, der, n);
}
static WINAPI BOOL add_encoded(ctype t, void *h, DWORD enc, const BYTE *der, DWORD n, DWORD disp, const void **out)
{
    if (out) {
        const void *zero = nullptr;
        if (!tt_probe_poke_copy(out, &zero, sizeof zero)) return fail(E_INVALIDARG_);
    }
    if (n > 0 && (!der || !tt_mem_readable(der, n))) return fail(0xC0000005u);
    store_ref s = h ? as_store(h) : store_ref{};
    if ((t != CT_CTL && (enc & 0xFFFF) != 1) || (t == CT_CTL && !(enc & 0x10001))) {
        DWORD e = (t != CT_CTL && enc != 0) ? (DWORD)ERROR_FILE_NOT_FOUND : (t == CT_CTL && enc != 0) ? (DWORD)ERROR_INVALID_DATA : (DWORD)E_INVALIDARG_;
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertAddEncodedToStore(type=%d store=%p enc=%#x n=%u disp=%u) failed: err=%#x\n", (int)t, h, (unsigned)enc, (unsigned)n, (unsigned)disp, (unsigned)e);
        return fail(e);
    }
    DWORD err = 0;
    cdata *d = data_from_der(t, der, n, &err);
    if (!d) {
        DWORD e = (t == CT_CTL) ? (DWORD)ERROR_INVALID_DATA : (err ? err : (DWORD)E_ASN1_CORRUPT);
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertAddEncodedToStore(type=%d store=%p enc=%#x n=%u disp=%u) failed: err=%#x\n", (int)t, h, (unsigned)enc, (unsigned)n, (unsigned)disp, (unsigned)e);
        return fail(e);
    }
    if (h && !s) {
        data_release(d);
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertAddEncodedToStore(type=%d store=%p enc=%#x n=%u disp=%u) failed: err=%#x\n", (int)t, h, (unsigned)enc, (unsigned)n, (unsigned)disp, (unsigned)E_INVALIDARG_);
        return fail(E_INVALIDARG_);
    }
    if (!s) {   /* a NULL store: a detached context outside any store (Windows allows it) */
        if (disp < ADD_NEW || disp > ADD_NEWER_INHERIT) {
            data_release(d);
            if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertAddEncodedToStore(type=%d store=%p enc=%#x n=%u disp=%u) failed: err=%#x\n", (int)t, h, (unsigned)enc, (unsigned)n, (unsigned)disp, (unsigned)E_INVALIDARG_);
            return fail(E_INVALIDARG_);
        }
        if (out) {
            cprops *p = new (std::nothrow) cprops();
            context *c = p ? ctx_new(d, p, nullptr) : nullptr;
            if (!c) { if (p) props_release(p); data_release(d); return fail(ERROR_NOT_ENOUGH_MEMORY); }
            const void *pub = &c->pub;
            if (!tt_poke_copy(out, &pub, sizeof pub)) { ctx_release(c); return fail(E_INVALIDARG_); }
        } else data_release(d);
        return TRUE;
    }
    context *c = nullptr;
    BOOL r = store_add(s.get(), d, nullptr, nullptr, disp, out ? &c : nullptr);
    data_release(d);
    if (!r) {
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertAddEncodedToStore(type=%d store=%p enc=%#x n=%u disp=%u) failed: err=%#x\n", (int)t, h, (unsigned)enc, (unsigned)n, (unsigned)disp, (unsigned)tt_get_last_error());
    } else if (out) {
        const void *pub = &c->pub;
        if (!tt_poke_copy(out, &pub, sizeof pub)) { ctx_release(c); return fail(E_INVALIDARG_); }
    }
    return r;
}
static WINAPI BOOL tt_CertAddEncodedCertificateToStore(void *s, DWORD enc, const BYTE *der, DWORD n, DWORD disp, const CERT_CONTEXT **out) { return add_encoded(CT_CERT, s, enc, der, n, disp, (const void **)out); }
static WINAPI BOOL tt_CertAddEncodedCRLToStore(void *s, DWORD enc, const BYTE *der, DWORD n, DWORD disp, const CRL_CONTEXT **out) { return add_encoded(CT_CRL, s, enc, der, n, disp, (const void **)out); }
static WINAPI BOOL tt_CertAddEncodedCTLToStore(void *s, DWORD enc, const BYTE *der, DWORD n, DWORD disp, const CTL_CONTEXT **out) { return add_encoded(CT_CTL, s, enc, der, n, disp, (const void **)out); }
static WINAPI BOOL add_context(ctype t, void *h, const void *pub, DWORD disp, const void **out, bool link)
{
    if (out) {
        const void *zero = nullptr;
        if (!tt_probe_poke_copy(out, &zero, sizeof zero)) return fail(E_INVALIDARG_);
    }
    store_ref s = h ? as_store(h) : store_ref{};
    context *c = as_ctx(pub);
    if (pub && !c) {
        if (!tt_mem_readable(pub, sizeof(CERT_CONTEXT))) return fail(0xC0000005u);
        DWORD enc = 0;
        if (!tt_peek_copy(&enc, pub, sizeof(enc))) return fail(0xC0000005u);
        return fail(enc ? (DWORD)E_ASN1_EOD : 0xC0000005u);
    }
    if ((h && !s) || (!s && link) || !c || c->d->type != t) {
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertAddContextToStore(type=%d store=%p link=%d disp=%u) failed: err=%#x\n", (int)t, h, (int)link, (unsigned)disp, (unsigned)E_INVALIDARG_);
        return fail(E_INVALIDARG_);
    }
    context *tgt = ctx_target(c);
    if (link && s->kind == SK_COLLECTION && (!tgt->st || tgt->st == world() || !tgt->in_store)) {
        return fail(E_INVALIDARG_);
    }
    if (!s) {   /* a NULL store: a copy outside any store (Windows allows it) */
        if (disp < ADD_NEW || disp > ADD_NEWER_INHERIT) {
            if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertAddContextToStore(type=%d store=%p link=%d disp=%u) failed: err=%#x\n", (int)t, h, (int)link, (unsigned)disp, (unsigned)E_INVALIDARG_);
            return fail(E_INVALIDARG_);
        }
        if (out) {
            DWORD err = 0;
            cdata *d = data_from_der(t, c->d->der.data(), (DWORD)c->d->der.size(), &err);
            if (!d) return fail(err ? err : E_ASN1_CORRUPT);
            cprops *p = new (std::nothrow) cprops();
            if (!p) { data_release(d); return fail(ERROR_NOT_ENOUGH_MEMORY); }
            copy_missing_props(p, c->p);
            context *nc = ctx_new(d, p, nullptr);
            if (!nc) { props_release(p); data_release(d); return fail(ERROR_NOT_ENOUGH_MEMORY); }
            if (!tt_poke(out, (const void *)&nc->pub)) { ctx_release(nc); return fail(E_INVALIDARG_); }
        }
        return TRUE;
    }
    DWORD err = 0;
    cdata *d = link ? c->d : data_from_der(t, c->d->der.data(), (DWORD)c->d->der.size(), &err);
    if (!d) return fail(err ? err : E_ASN1_CORRUPT);
    context *res = nullptr;
    BOOL r = store_add(s.get(), d, link ? nullptr : c->p, link ? ctx_target(c) : nullptr, disp, out ? &res : nullptr);
    if (!link) data_release(d);
    if (!r) {
        if (__builtin_expect(tt_debug, 0)) TT_TRACE("CertAddContextToStore(type=%d store=%p link=%d disp=%u) failed: err=%#x\n", (int)t, h, (int)link, (unsigned)disp, (unsigned)tt_get_last_error());
    } else {
        if (out && !tt_poke(out, (const void *)&res->pub)) { ctx_release(res); return fail(E_INVALIDARG_); }
        tt_set_last_error(0);   /* Win11 26100 q1440.rostore.*.add: 0 */
    }
    return r;
}
static WINAPI BOOL tt_CertAddCertificateContextToStore(void *s, const CERT_CONTEXT *c, DWORD disp, const CERT_CONTEXT **out) { return add_context(CT_CERT, s, c, disp, (const void **)out, false); }
static WINAPI BOOL tt_CertAddCRLContextToStore(void *s, const CRL_CONTEXT *c, DWORD disp, const CRL_CONTEXT **out) { return add_context(CT_CRL, s, c, disp, (const void **)out, false); }
static WINAPI BOOL tt_CertAddCTLContextToStore(void *s, const CTL_CONTEXT *c, DWORD disp, const CTL_CONTEXT **out) { return add_context(CT_CTL, s, c, disp, (const void **)out, false); }
static WINAPI BOOL tt_CertAddCertificateLinkToStore(void *s, const CERT_CONTEXT *c, DWORD disp, const CERT_CONTEXT **out) { return add_context(CT_CERT, s, c, disp, (const void **)out, true); }
static WINAPI BOOL tt_CertAddCRLLinkToStore(void *s, const CRL_CONTEXT *c, DWORD disp, const CRL_CONTEXT **out) { return add_context(CT_CRL, s, c, disp, (const void **)out, true); }
static WINAPI BOOL tt_CertAddCTLLinkToStore(void *s, const CTL_CONTEXT *c, DWORD disp, const CTL_CONTEXT **out) { return add_context(CT_CTL, s, c, disp, (const void **)out, true); }

static WINAPI [[gnu::noinline]] const void *enum_ctx(ctype t, void *h, const void *prev_pub)
{
    context *prev = prev_pub ? as_ctx(prev_pub) : nullptr;
    if (prev_pub && (!prev || prev->d->type != t)) return (void *)(intptr_t)fail(E_INVALIDARG_);
    if (!h) {
        if (prev) ctx_release(prev);
        return (void *)(intptr_t)fail(E_NOT_FOUND);
    }
    store_ref s = as_store(h);
    if (!s) {
        if (prev) ctx_release(prev);
        return (void *)(intptr_t)fail(E_INVALIDARG_);
    }
    if (prev && prev->st != s.get()) { ctx_release(prev); return (void *)(intptr_t)fail(E_INVALIDARG_); }
    context *n = enum_next(s.get(), t, prev);
    if (prev) ctx_release(prev);
    if (!n) return (void *)(intptr_t)fail(E_NOT_FOUND);
    return &n->pub;
}
static WINAPI const CERT_CONTEXT *tt_CertEnumCertificatesInStore(void *s, const CERT_CONTEXT *prev) { return (const CERT_CONTEXT *)enum_ctx(CT_CERT, s, prev); }
static WINAPI const CRL_CONTEXT *tt_CertEnumCRLsInStore(void *s, const CRL_CONTEXT *prev) { return (const CRL_CONTEXT *)enum_ctx(CT_CRL, s, prev); }
static WINAPI const CTL_CONTEXT *tt_CertEnumCTLsInStore(void *s, const CTL_CONTEXT *prev) { return (const CTL_CONTEXT *)enum_ctx(CT_CTL, s, prev); }
static WINAPI const void *tt_CertEnumContextsInStore(DWORD type, void *s, const void *prev) { if (type < 1 || type > 3) return (void *)(intptr_t)fail(E_INVALIDARG_); return enum_ctx((ctype)(type - 1), s, prev); }

static WINAPI const CERT_CONTEXT *tt_CertDuplicateCertificateContext(const CERT_CONTEXT *c) { context *x = as_ctx(c); if (x) ctx_addref(x); return c; }
static WINAPI const CRL_CONTEXT *tt_CertDuplicateCRLContext(const CRL_CONTEXT *c) { context *x = as_ctx(c); if (x) ctx_addref(x); return c; }
static WINAPI const CTL_CONTEXT *tt_CertDuplicateCTLContext(const CTL_CONTEXT *c) { context *x = as_ctx(c); if (x) ctx_addref(x); return c; }
static WINAPI BOOL tt_CertFreeCertificateContext(const CERT_CONTEXT *c) { if (context *x = as_ctx(c)) ctx_release(x); return TRUE; }
static WINAPI BOOL tt_CertFreeCRLContext(const CRL_CONTEXT *c) { if (context *x = as_ctx(c)) ctx_release(x); return TRUE; }
static WINAPI BOOL tt_CertFreeCTLContext(const CTL_CONTEXT *c) { if (context *x = as_ctx(c)) ctx_release(x); return TRUE; }
static BOOL delete_ctx(ctype t, const void *pub)
{
    context *c = as_ctx(pub);
    if (!c || c->d->type != t) return fail(E_INVALIDARG_);
    BOOL r = store_remove(c);
    ctx_release(c);   /* Delete always frees the caller's reference */
    return r;
}
static WINAPI BOOL tt_CertDeleteCertificateFromStore(const CERT_CONTEXT *c) { return delete_ctx(CT_CERT, c); }
static WINAPI BOOL tt_CertDeleteCRLFromStore(const CRL_CONTEXT *c) { return delete_ctx(CT_CRL, c); }
static WINAPI BOOL tt_CertDeleteCTLFromStore(const CTL_CONTEXT *c) { return delete_ctx(CT_CTL, c); }

/* ================================================================== properties */
namespace cr {
/* the stored (offset) form of a CRYPT_KEY_PROV_INFO, shared with the key-identifier properties */
struct store_kpi { DWORD container, prov, type, flags, nparam, params, keyspec; };
struct store_kpp { DWORD param, data, cb, flags; };
bool kpi_flatten(const KEY_PROV_INFO *k, std::vector<BYTE> &o)
{
    KEY_PROV_INFO kv{};
    if (!k || !tt_peek_copy(&kv, k, sizeof kv)) return false;
    if (kv.cProvParam && !kv.rgProvParam) return false;
    auto wl = [](const WCHAR *w, size_t *out) -> bool {
        if (!w) { *out = 0; return true; }
        size_t n = 0;
        if (!tt_peek_len(w, &n)) return false;
        size_t bytes = 0;
        if (!tt::checked_mul(n + 1, sizeof(WCHAR), &bytes)) return false;
        *out = bytes;
        return true;
    };
    size_t cn_len = 0, pn_len = 0, pp_bytes = 0, rpp_bytes = 0, size = sizeof(store_kpi);
    if (!wl(kv.pwszContainerName, &cn_len) || !wl(kv.pwszProvName, &pn_len) ||
        !tt::checked_mul((size_t)kv.cProvParam, sizeof(store_kpp), &pp_bytes) ||
        !tt::checked_mul((size_t)kv.cProvParam, sizeof(KEY_PROV_PARAM), &rpp_bytes) ||
        !tt::checked_add(size, cn_len, &size) || !tt::checked_add(size, pn_len, &size) ||
        !tt::checked_add(size, pp_bytes, &size) || size > UINT32_MAX)
        return false;
    KEY_PROV_PARAM *params = nullptr;
    if (kv.cProvParam) {
        if (!tt::can_alloc_hw(rpp_bytes)) return false;
        params = (KEY_PROV_PARAM *)malloc(rpp_bytes);
        if (!params) return false;
        if (!tt_probe_peek_copy(params, kv.rgProvParam, rpp_bytes)) {
            free(params);
            return false;
        }
    }
    for (DWORD i = 0; i < kv.cProvParam; i++) {
        if ((params[i].cbData && (!params[i].pbData || !tt_mem_readable(params[i].pbData, params[i].cbData))) ||
            !tt::checked_add(size, (size_t)params[i].cbData, &size) || size > UINT32_MAX) {
            free(params);
            return false;
        }
    }
    if (!tt::try_vec_grow(o, size)) { free(params); return false; }
    o.assign(size, 0);
    store_kpi *h = (store_kpi *)o.data();
    store_kpp *pp = (store_kpp *)(h + 1);
    size_t at = sizeof(store_kpi) + pp_bytes;
    if (kv.pwszContainerName) {
        h->container = (DWORD)at;
        if (!tt_peek_copy(o.data() + at, kv.pwszContainerName, cn_len)) { free(params); o.clear(); return false; }
        at += cn_len;
    }
    if (kv.pwszProvName) {
        h->prov = (DWORD)at;
        if (!tt_peek_copy(o.data() + at, kv.pwszProvName, pn_len)) { free(params); o.clear(); return false; }
        at += pn_len;
    }
    h->type = kv.dwProvType; h->flags = kv.dwFlags; h->nparam = kv.cProvParam; h->params = kv.cProvParam ? (DWORD)sizeof(store_kpi) : 0; h->keyspec = kv.dwKeySpec;
    for (DWORD i = 0; i < kv.cProvParam; i++) {
        pp[i] = { params[i].dwParam, params[i].cbData ? (DWORD)at : 0, params[i].cbData, params[i].dwFlags };
        if (params[i].cbData && !tt_peek_copy(o.data() + at, params[i].pbData, params[i].cbData)) {
            free(params);
            o.clear();
            return false;
        }
        at += params[i].cbData;
    }
    free(params);
    return true;
}
/* the stored (offset) form -> a CRYPT_KEY_PROV_INFO with pointers, in the caller's buffer */
BOOL kpi_out(const std::vector<BYTE> &v, void *out, DWORD *len)
{
    if (v.size() < sizeof(store_kpi)) return fail(E_NOT_FOUND);
    const store_kpi *h = (const store_kpi *)v.data();
    /* the stored form may come from a serialized store or the registry: only the parameters it holds */
    DWORD np = h->params && h->params <= v.size() ? (DWORD)std::min<size_t>(h->nparam, (v.size() - h->params) / sizeof(store_kpp)) : 0;
    return fill_out(out, len, [&](packer &pk) {
        KEY_PROV_INFO *k = pk.alloc<KEY_PROV_INFO>();
        KEY_PROV_PARAM *pp = np ? pk.alloc<KEY_PROV_PARAM>(np) : nullptr;
        auto wstr = [&](DWORD off) -> WCHAR * {
            if (!off || off >= v.size()) return nullptr;
            size_t n = 0; const WCHAR *s = (const WCHAR *)(v.data() + off);
            while (off + (n + 1) * 2 <= v.size() && s[n]) n++;
            std::vector<WCHAR> w(s, s + n); w.push_back(0);
            return pk.wstr(w);
        };
        WCHAR *c = wstr(h->container), *p = wstr(h->prov);
        if (k) { k->pwszContainerName = c; k->pwszProvName = p; k->dwProvType = h->type; k->dwFlags = h->flags; k->cProvParam = np; k->rgProvParam = pp; k->dwKeySpec = h->keyspec; }
        const store_kpp *sp = (const store_kpp *)(v.data() + (np ? h->params : 0));
        for (DWORD i = 0; i < np; i++) {
            BYTE *d = sp[i].cb && sp[i].cb <= v.size() && sp[i].data <= v.size() - sp[i].cb ? pk.bytes(v.data() + sp[i].data, sp[i].cb) : nullptr;
            if (pp) pp[i] = { sp[i].param, d, sp[i].cb, sp[i].flags };
        }
        return pk.pos;
    });
}
} // namespace cr
namespace {
void md_of(const BYTE *d, size_t n, const EVP_MD *md, std::vector<BYTE> &out) { BYTE h[EVP_MAX_MD_SIZE]; unsigned l = 0; EVP_Digest(d, n, h, &l, md, NULL); out.assign(h, h + l); }
bool find_prop(cprops *p, DWORD id, std::vector<BYTE> &out)
{
    tt::SysvScopedLock l(p->lock);
    for (auto &x : p->list) if (x.id == id) { out = x.v; return true; }
    return false;
}
void set_prop_raw(cprops *p, DWORD id, const BYTE *d, size_t n)
{
    std::vector<BYTE> v;
    if (n) {
        if (!tt::try_vec_grow(v, n)) return;
        v.assign(d, d + n);
    }
    tt::SysvScopedLock l(p->lock);
    if (prop_set_move(p->list, id, std::move(v)) && id == 19)
        p->archived.store(true, std::memory_order_release);
}
/* computed properties, cached as stored ones the way Windows does */
const char *cng_sig_alg_of_oid(const char *oid)
{
    if (!oid) return nullptr;
    if (!strcmp(oid, "1.2.840.113549.1.1.4")) return "RSA/MD5";
    if (!strcmp(oid, "1.2.840.113549.1.1.5") || !strcmp(oid, "1.3.14.3.2.29")) return "RSA/SHA1";
    if (!strcmp(oid, "1.2.840.113549.1.1.11")) return "RSA/SHA256";
    if (!strcmp(oid, "1.2.840.113549.1.1.12")) return "RSA/SHA384";
    if (!strcmp(oid, "1.2.840.113549.1.1.13")) return "RSA/SHA512";
    if (!strcmp(oid, "1.2.840.10045.4.1")) return "ECDSA/SHA1";
    if (!strcmp(oid, "1.2.840.10045.4.3.2")) return "ECDSA/SHA256";
    if (!strcmp(oid, "1.2.840.10045.4.3.3")) return "ECDSA/SHA384";
    if (!strcmp(oid, "1.2.840.10045.4.3.4")) return "ECDSA/SHA512";
    if (!strcmp(oid, "1.2.840.10040.4.3")) return "DSA/SHA1";
    if (!strcmp(oid, "2.16.840.1.101.3.4.3.2")) return "DSA/SHA256";
    return nullptr;
}
bool computed_prop(context *c, DWORD id, std::vector<BYTE> &v, DWORD *err_out)
{
    *err_out = E_NOT_FOUND;
    cdata *d = c->d;
    switch (id) {
    case 3: v.assign(data_sha1(d), data_sha1(d) + 20); break;
    case 4: md_of(d->der.data(), d->der.size(), EVP_md5(), v); break;
    case 107: md_of(d->der.data(), d->der.size(), EVP_sha256(), v); break;
    case 15: {   /* CERT_SIGNATURE_HASH_PROP_ID: the to-be-signed part, hashed with the signature's algorithm */
        if (d->type == CT_CTL) return false;
        tlv t, tbs, alg, sig; DWORD e = 0;
        if (!der_read(d->der.data(), d->der.size(), t, &e)) { *err_out = e ? e : E_ASN1_BADTAG; return false; }
        if (t.tag != 0x30) { *err_out = E_ASN1_BADTAG; return false; }
        der_reader r(t.v, t.len);
        if (!r.next(tbs) || !r.next(alg) || alg.tag != 0x30 || !r.next(sig) || sig.tag != 0x03) {
            *err_out = E_ASN1_BADTAG;
            return false;
        }
        const ALGID &a = d->type == CT_CERT ? ((CERT_INFO *)d->info)->SignatureAlgorithm : ((CRL_INFO *)d->info)->SignatureAlgorithm;
        const EVP_MD *md = md_of_oid(a.pszObjId);
        if (!md) { *err_out = E_ASN1_BADTAG; return false; }
        md_of(tbs.start, tbs.total, md, v);
        tt_set_last_error(0);
        break;
    }
    case 20: {   /* CERT_KEY_IDENTIFIER_PROP_ID: subject key identifier, else SHA-1 of a valid public key */
        if (d->type != CT_CERT) return false;
        CERT_INFO *ci = (CERT_INFO *)d->info;
        for (DWORD i = 0; i < ci->cExtension; i++) if (!strcmp(ci->rgExtension[i].pszObjId, "2.5.29.14")) {
            DWORD e; BLOB *b = (BLOB *)decode_alloc(x509_type(25), ci->rgExtension[i].Value.pbData, ci->rgExtension[i].Value.cbData, &e);
            if (b) { v.assign(b->pbData, b->pbData + b->cbData); tt_heap_free(b); return true; }
        }
        EVP_PKEY *pk = ci->SubjectPublicKeyInfo.PublicKey.cbData ? pkey_from_spki(&ci->SubjectPublicKeyInfo) : nullptr;
        if (!pk) { *err_out = ERROR_INVALID_DATA; return false; }
        EVP_PKEY_free(pk);
        md_of(ci->SubjectPublicKeyInfo.PublicKey.pbData, ci->SubjectPublicKeyInfo.PublicKey.cbData, EVP_sha1(), v);
        break;
    }
    case 25: { if (d->type != CT_CERT) return false; CERT_INFO *ci = (CERT_INFO *)d->info; md_of(ci->SubjectPublicKeyInfo.PublicKey.pbData, ci->SubjectPublicKeyInfo.PublicKey.cbData, EVP_md5(), v); break; }
    case 29: { if (d->type != CT_CERT) return false; CERT_INFO *ci = (CERT_INFO *)d->info; md_of(ci->Subject.pbData, ci->Subject.cbData, EVP_md5(), v); break; }
    case 28: {
        if (d->type != CT_CERT) return false;
        CERT_INFO *ci = (CERT_INFO *)d->info;
        size_t n1 = ci->Issuer.cbData, n2 = ci->SerialNumber.cbData, tot = 0;
        std::vector<BYTE> b;
        if (__builtin_add_overflow(n1, n2, &tot) || !tt::try_vec_grow(b, tot)) {
            *err_out = ERROR_NOT_ENOUGH_MEMORY;
            return false;
        }
        b.resize(tot);
        if (n1) memcpy(b.data(), ci->Issuer.pbData, n1);
        if (n2) memcpy(b.data() + n1, ci->SerialNumber.pbData, n2);
        md_of(b.data(), b.size(), EVP_md5(), v);
        break;
    }
    case 89: {   /* CERT_SIGN_HASH_CNG_ALG_PROP_ID */
        if (d->type == CT_CTL) return false;
        const ALGID &a = d->type == CT_CERT ? ((CERT_INFO *)d->info)->SignatureAlgorithm : ((CRL_INFO *)d->info)->SignatureAlgorithm;
        const char *alg = cng_sig_alg_of_oid(a.pszObjId);
        if (!alg) return false;
        std::vector<WCHAR> w = u2w(alg);
        v.assign((const BYTE *)w.data(), (const BYTE *)w.data() + w.size() * sizeof(WCHAR));
        tt_set_last_error(0);
        break;
    }
    case 92: {   /* CERT_SUBJECT_PUB_KEY_BIT_LENGTH_PROP_ID */
        if (d->type != CT_CERT || !d->x) return false;
        EVP_PKEY *k = X509_get0_pubkey(d->x);
        DWORD bits = k ? (DWORD)EVP_PKEY_get_bits(k) : 0;
        v.assign((const BYTE *)&bits, (const BYTE *)&bits + 4);
        tt_set_last_error(0);
        break;
    }
    case 93: {   /* CERT_PUB_KEY_CNG_ALG_BIT_LENGTH_PROP_ID */
        if (d->type != CT_CERT || !d->x) return false;
        EVP_PKEY *k = X509_get0_pubkey(d->x);
        if (!k) return false;
        const char *alg = nullptr;
        switch (EVP_PKEY_base_id(k)) {
        case EVP_PKEY_RSA: case EVP_PKEY_RSA_PSS: alg = "RSA"; break;
        case EVP_PKEY_EC: alg = "ECDSA"; break;
        case EVP_PKEY_DSA: alg = "DSA"; break;
        case EVP_PKEY_DH: alg = "DH"; break;
        default: return false;
        }
        char buf[32];
        snprintf(buf, sizeof buf, "%s/%d", alg, EVP_PKEY_get_bits(k));
        std::vector<WCHAR> w = u2w(buf);
        v.assign((const BYTE *)w.data(), (const BYTE *)w.data() + w.size() * sizeof(WCHAR));
        tt_set_last_error(0);
        break;
    }
    case 121: {   /* CERT_OCSP_MUST_STAPLE_PROP_ID: 1 byte (1 if TLS Feature status_request=5 present, else 0) */
        if (d->type != CT_CERT) return false;
        CERT_INFO *ci = (CERT_INFO *)d->info;
        BYTE ms = 0;
        for (DWORD i = 0; i < ci->cExtension; i++) {
            if (strcmp(ci->rgExtension[i].pszObjId, "1.3.6.1.5.5.7.1.24")) continue;
            tlv seq, elem; DWORD e = 0;
            if (der_read(ci->rgExtension[i].Value.pbData, ci->rgExtension[i].Value.cbData, seq, &e) && seq.tag == 0x30) {
                der_reader r(seq.v, seq.len);
                while (r.next(elem)) if (elem.tag == 0x02 && elem.len == 1 && elem.v[0] == 5) { ms = 1; break; }
            }
        }
        v.assign(&ms, &ms + 1);
        break;
    }
    case 124: {   /* CERT_PIN_SHA256_HASH_PROP_ID: SHA-256 of DER-encoded SubjectPublicKeyInfo */
        if (d->type != CT_CERT || !d->x) return false;
        const X509_PUBKEY *pk = X509_get_X509_PUBKEY(d->x);
        int n = pk ? i2d_X509_PUBKEY(pk, nullptr) : 0;
        if (n <= 0) return false;
        std::vector<BYTE> spki((size_t)n);
        unsigned char *outp = spki.data();
        if (i2d_X509_PUBKEY(pk, &outp) != n) return false;
        md_of(spki.data(), spki.size(), EVP_sha256(), v);
        break;
    }
    case 129: {   /* shortcut: undocumented Win11 crypt32 cert prop 129 (52 bytes), upgrade when exact layout is confirmed */
        if (d->type != CT_CERT) return false;
        md_of(d->der.data(), d->der.size(), EVP_sha256(), v);
        v.insert(v.end(), data_sha1(d), data_sha1(d) + 20);
        break;
    }
    default: return false;
    }
    return true;
}
WINAPI BOOL get_prop(context *c0, DWORD id, void *out, DWORD *len)
{
    if (!len || !tt_mem_writable(len, sizeof *len)) return fail(E_INVALIDARG_);
    auto fail_prop = [&](DWORD e) { *len = 0; return fail(e); };
    context *c = c0;
    cprops *p = c->p;
    std::vector<BYTE> v;
    switch (id) {
    case 0: case PROP_CERT: case PROP_CRL: case PROP_CTL: return fail_prop(E_NOT_FOUND);
    case 1: case 78: case 79: {   /* KEY_PROV_HANDLE, NCRYPT_KEY_HANDLE, HCRYPTPROV_OR_NCRYPT_KEY_HANDLE: from the key context */
        ULONG_PTR h = 0;
        bool ok = false;
        {
            tt::SysvScopedLock l(p->lock);
            if (p->has_key_ctx && !(id == 1 && p->key_ncrypt) && !(id == 78 && !p->key_ncrypt)) {
                h = p->key_handle;
                ok = true;
            }
        }
        if (!ok) return fail_prop(E_NOT_FOUND);
        return put_bytes(&h, sizeof h, out, len);
    }
    case 5: {   /* CERT_KEY_CONTEXT */
        KEY_CONTEXT k{};
        bool ok = false;
        {
            tt::SysvScopedLock l(p->lock);
            if (p->has_key_ctx) {
                k = { sizeof(KEY_CONTEXT), p->key_handle, p->key_spec };
                ok = true;
            }
        }
        if (!ok) return fail_prop(E_NOT_FOUND);
        return put_bytes(&k, sizeof k, out, len);
    }
    case 6: {   /* KEY_SPEC: the key context's, else the key provider info's */
        DWORD spec = 0; bool have = false;
        { tt::SysvScopedLock l(p->lock); if (p->has_key_ctx) { spec = p->key_spec; have = true; } }
        if (!have && find_prop(p, 2, v) && v.size() >= sizeof(store_kpi)) { spec = ((store_kpi *)v.data())->keyspec; have = true; }
        if (!have) return fail_prop(E_NOT_FOUND);
        return put_bytes(&spec, 4, out, len);
    }
    case 2:
        if (!find_prop(p, 2, v)) return fail_prop(E_NOT_FOUND);
        return kpi_out(v, out, len);
    case 14: {   /* CERT_ACCESS_STATE_PROP_ID */
        context *t = ctx_target(c);
        DWORD a = t->st && t->in_store ? t->st->access : 0;
        if (c->st && c->st != t->st && c->st->kind == SK_COLLECTION) a = (a & 1) | (c->st->access & 6) | (t->st ? t->st->access & 6 : 0);
        return put_bytes(&a, 4, out, len);
    }
    default: break;
    }
    if (!find_prop(p, id, v)) {
        DWORD cerr = E_NOT_FOUND;
        if (!computed_prop(c, id, v, &cerr)) return fail_prop(cerr);
        set_prop_raw(p, id, v.data(), v.size());   /* cached like Windows */
    }
    return put_bytes(v.data(), v.size(), out, len);
}
/* a property change would be written through a store opened with CERT_STORE_READONLY_FLAG: a
 * registry or file store, or a system store (collection) over them. Memory stores ignore the flag. */
bool persists_read_only(context *c)
{
    for (context *x = c; x; x = x->link) {
        store *s = x->st;
        if (!s || s == world()) continue;
        if (s->kind == SK_COLLECTION && (s->readonly || (s->flags & OPEN_READONLY))) return true;
        if (!x->link && x->in_store && s->readonly && (s->kind == SK_REG || s->kind == SK_FILE)) return true;
    }
    return false;
}
WINAPI BOOL set_prop(context *c, DWORD id, DWORD flags, const void *data)
{
    cprops *p = c->p;
    switch (id) {
    case 0: case PROP_CERT: case PROP_CRL: case PROP_CTL: return fail(E_INVALIDARG_);
    case 1: case 78: case 79: case 5: {   /* the key context */
        KEY_CONTEXT kc{};
        if (id == 5 && data) {
            if (!tt_peek_copy(&kc, data, sizeof kc)) return fail(E_INVALIDARG_);
            if (kc.cbSize != sizeof(KEY_CONTEXT)) return fail(E_INVALIDARG_);
        }
        bool is_nc = (id == 78) || (id == 79 && data && ncrypt_is_key((ULONG_PTR)data));
        tt::SysvScopedLock l(p->lock);
        bool had_ctx = p->has_key_ctx;
        DWORD old_spec = p->key_spec;
        key_ctx_release(p);
        if (!data) {
            /* Setting CERT_KEY_PROV_HANDLE_PROP_ID to NULL clears only hCryptProv, keeping CERT_KEY_CONTEXT_PROP_ID */
            if (id == 1 && had_ctx) {
                p->has_key_ctx = true;
                p->key_handle = 0;
                p->key_spec = old_spec;
                p->key_ncrypt = false;
                p->key_release = false;
            }
            return TRUE;
        }
        if (id == 5) {
            p->key_handle = kc.hCryptProv; p->key_spec = kc.dwKeySpec;
            p->key_ncrypt = kc.dwKeySpec == 0xFFFFFFFF /* CERT_NCRYPT_KEY_SPEC */;
        } else {
            p->key_handle = (ULONG_PTR)data;
            p->key_ncrypt = is_nc;
            p->key_spec = p->key_ncrypt ? 0xFFFFFFFFu : (had_ctx && old_spec && old_spec != 0xFFFFFFFFu ? old_spec : 1u);
        }
        p->has_key_ctx = true;
        p->key_release = !(flags & OPEN_NO_CRYPT_RELEASE);
        return TRUE;
    }
    default: break;
    }
    /* Windows: the store's provider refuses to persist it (the context keeps its old value);
     * CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG sets it on the context alone, and with
     * CERT_SET_PROPERTY_IGNORE_PERSIST_ERROR_FLAG a refused write does not fail the call */
    bool inhibit = flags & 0x40000000;
    if (!inhibit && persists_read_only(c)) {
        if (!(flags & 0x80000000)) return fail(E_ACCESSDENIED_);
        inhibit = true;
    }
    std::vector<BYTE> v;
    DWORD spec = 0;
    if (!data) {
    } else if (id == 2) {
        if (!kpi_flatten((const KEY_PROV_INFO *)data, v)) return fail(E_INVALIDARG_);
    } else if (id == 6 || id == 27) {   /* KEY_SPEC: a DWORD; DATE_STAMP: a FILETIME */
        size_t n = id == 6 ? sizeof(DWORD) : sizeof(FT);
        if (!tt_mem_readable(data, n)) return fail(E_INVALIDARG_);
        if (!tt::try_vec_grow(v, n)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        v.resize(n);
        if (!tt_peek_copy(v.data(), data, n)) return fail(E_INVALIDARG_);
        if (id == 6) memcpy(&spec, v.data(), sizeof spec);
    } else {
        BLOB b{};
        if (!tt_peek_copy(&b, data, sizeof b)) return fail(E_INVALIDARG_);
        if (b.cbData && (!b.pbData || !tt_mem_readable(b.pbData, b.cbData))) return fail(E_INVALIDARG_);
        if (b.cbData) {
            if (!tt::try_vec_grow(v, b.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            v.resize(b.cbData);
            if (!tt_peek_copy(v.data(), b.pbData, b.cbData)) return fail(E_INVALIDARG_);
        }
    }
    auto apply_copy = [&](std::vector<prop> &list) -> bool {
        if (data) {
            std::vector<BYTE> copy;
            if (!v.empty()) {
                if (!tt::try_vec_grow(copy, v.size())) return false;
                copy.assign(v.begin(), v.end());
            }
            for (auto &x : list) if (x.id == id) { x.v = std::move(copy); return true; }
            if (!tt::try_vec_grow(list, list.size() + 1)) return false;
            list.push_back({ id, std::move(copy) });
            return true;
        }
        for (auto it = list.begin(); it != list.end(); ++it) if (it->id == id) { list.erase(it); break; }
        return true;
    };
    auto apply_move = [&](std::vector<prop> &list) -> bool {
        if (data) {
            for (auto &x : list) if (x.id == id) { x.v = std::move(v); return true; }
            if (!tt::try_vec_grow(list, list.size() + 1)) return false;
            list.push_back({ id, std::move(v) });
            return true;
        }
        for (auto it = list.begin(); it != list.end(); ++it) if (it->id == id) { list.erase(it); break; }
        return true;
    };
    context *t = ctx_target(c);
    /* bug: 0x80000000 (IGNORE_PERSIST_ERROR) was taken for INHIBIT_PERSIST (0x40000000) */
    store *s = t->st && t->in_store && !inhibit ? t->st : nullptr;
    bool rehash = id == 3;
    {
        change_guard g(s);
        bool saved = false;
        if (s && s->kind == SK_REG && t->in_store) {
            std::vector<prop> list = props_of(p);
            if (!apply_copy(list)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            DWORD err = reg_write(s, t->d, list);
            if (err && !(flags & 0x80000000)) return fail(err);
            saved = !err;
        }
        std::vector<BYTE> sha;
        if (saved) {
            if (!tt::try_vec_grow(sha, 20)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            sha.assign(data_sha1(t->d), data_sha1(t->d) + 20);
        }
        tt::SysvScopedLock l(p->lock);
        if (saved) {
            bool has3 = false;
            for (auto &x : p->list) if (x.id == 3) { has3 = true; break; }
            size_t add = (data ? 1u : 0u) + (has3 ? 0u : 1u);
            if (add && !tt::try_vec_grow(p->list, p->list.size() + add)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        if (!apply_move(p->list)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (id == 19) p->archived.store(data != nullptr, std::memory_order_release);
        for (auto &x : p->list) if (saved) x.local = false; else if (x.id == id) x.local = t->st && t->st->kind == SK_REG;
        if (saved) {
            bool has3 = false;
            for (auto &x : p->list) if (x.id == 3) { x.v = std::move(sha); has3 = true; break; }
            if (!has3) p->list.push_back({ 3, std::move(sha) });
            rehash = true;   /* as reg_write saved it */
        }
        if (id == 6 && data && p->has_key_ctx) p->key_spec = spec;
        if (s) store_changed(s);
    }
    if (rehash) cert_idx_reindex_props(p);
    return TRUE;
}
DWORD enum_props(context *c, DWORD prev)
{
    cprops *p = c->p;
    std::vector<DWORD> ids;
    bool oom = false;
    {
        tt::SysvScopedLock l(p->lock);
        size_t need = 0;
        if (__builtin_add_overflow(p->list.size(), (size_t)2u, &need) || !tt::try_vec_grow(ids, need)) {
            oom = true;
        } else {
            /* Windows keeps properties in LIFO (newest-first) order */
            for (auto it = p->list.rbegin(); it != p->list.rend(); ++it) ids.push_back(it->id);
            if (p->has_key_ctx) {
                auto add_unique = [&](DWORD id) {
                    for (DWORD x : ids) if (x == id) return;
                    ids.push_back(id);
                };
                add_unique(5);
                add_unique(p->key_ncrypt ? 78 : 1);
            }
        }
    }
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!prev) return ids.empty() ? 0 : ids[0];
    for (size_t i = 0; i + 1 < ids.size(); i++)
        if (ids[i] == prev) return ids[i + 1];
    return 0;
}
}
#define PROP_FNS(Type, T, ct) \
static WINAPI BOOL tt_CertGet##Type##ContextProperty(const T *c, DWORD id, void *out, DWORD *len) { context *x = as_ctx(c); if (!x || x->d->type != ct) return fail(E_INVALIDARG_); return get_prop(x, id, out, len); } \
static WINAPI BOOL tt_CertSet##Type##ContextProperty(const T *c, DWORD id, DWORD flags, const void *data) { context *x = as_ctx(c); if (!x || x->d->type != ct) return fail(E_INVALIDARG_); return set_prop(x, id, flags, data); } \
static WINAPI DWORD tt_CertEnum##Type##ContextProperties(const T *c, DWORD prev) { context *x = as_ctx(c); if (!x) return 0; return enum_props(x, prev); }
PROP_FNS(Certificate, CERT_CONTEXT, CT_CERT)
PROP_FNS(CRL, CRL_CONTEXT, CT_CRL)
PROP_FNS(CTL, CTL_CONTEXT, CT_CTL)

/* ================================================================== serialization APIs, CertSaveStore */
static WINAPI BOOL serialize_elem(ctype t, const void *pub, DWORD flags, BYTE *out, DWORD *len)
{
    context *c = as_ctx(pub);
    if (!c || c->d->type != t || !len) return fail(E_INVALIDARG_);
    (void)flags;
    std::vector<BYTE> o; serialize_ctx(c, false, o);
    return put_bytes(o.data(), o.size(), out, len);
}
static WINAPI BOOL tt_CertSerializeCertificateStoreElement(const CERT_CONTEXT *c, DWORD f, BYTE *o, DWORD *l) { return serialize_elem(CT_CERT, c, f, o, l); }
static WINAPI BOOL tt_CertSerializeCRLStoreElement(const CRL_CONTEXT *c, DWORD f, BYTE *o, DWORD *l) { return serialize_elem(CT_CRL, c, f, o, l); }
static WINAPI BOOL tt_CertSerializeCTLStoreElement(const CTL_CONTEXT *c, DWORD f, BYTE *o, DWORD *l) { return serialize_elem(CT_CTL, c, f, o, l); }
/* CertAddSerializedElementToStore: a store may be NULL (just parse); dwContextTypeFlags filters */
static WINAPI BOOL tt_CertAddSerializedElementToStore(void *h, const BYTE *d, DWORD n, DWORD disp, DWORD flags, DWORD types, DWORD *type_out, const void **out)
{
    (void)flags;
    if (out) {
        const void *zero = nullptr;
        if (!tt_probe_poke_copy(out, &zero, sizeof zero)) return fail(E_INVALIDARG_);
    }
    if (type_out) {
        DWORD zero = 0;
        if (!tt_probe_poke_copy(type_out, &zero, sizeof zero)) return fail(E_INVALIDARG_);
    }
    if (!d || !n) return fail(1100 /* ERROR_END_OF_MEDIA */);
    if (!tt_mem_readable(d, n)) return fail(E_ACCESS_VIOLATION);
    store_ref s = h ? as_store(h) : store_ref{};
    if (h && !s) return fail(E_INVALIDARG_);
    ctype t; cdata *cd; std::vector<prop> props; DWORD err = 0;
    if (!parse_element(d, n, nullptr, &t, &cd, props, &err, types)) return fail(err == ERROR_INVALID_DATA ? E_FILE_ERROR : err);
    cprops *p = new (std::nothrow) cprops();
    if (!p) { data_release(cd); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    p->list = props;
    p->sync_archived();
    context *res = nullptr;
    BOOL r;
    if (s) r = store_add(s.get(), cd, p, nullptr, disp, out ? &res : nullptr);
    else {
        r = TRUE;
        if (out) {
            __atomic_add_fetch(&cd->refs, 1, __ATOMIC_ACQ_REL);
            __atomic_add_fetch(&p->refs, 1, __ATOMIC_ACQ_REL);
            res = ctx_new(cd, p, nullptr);
            if (!res) { props_release(p); data_release(cd); r = fail(ERROR_NOT_ENOUGH_MEMORY); }
        }
    }
    props_release(p); data_release(cd);
    if (r) {
        if (type_out) {
            DWORD tv = (DWORD)t + 1;
            if (!tt_poke_copy(type_out, &tv, sizeof tv)) {
                if (res) ctx_release(res);
                return fail(E_INVALIDARG_);
            }
        }
        if (out && res) {
            const void *pub = &res->pub;
            if (!tt_poke_copy(out, &pub, sizeof pub)) {
                ctx_release(res);
                return fail(E_INVALIDARG_);
            }
        }
    }
    return r;
}
static WINAPI BOOL tt_CertSaveStore(void *h, DWORD enc, DWORD as, DWORD to, void *para, DWORD flags)
{
    (void)flags;
    store_ref s = as_store(h);
    if (!s || !para) return fail(E_INVALIDARG_);
    std::vector<BYTE> d;
    switch (as) {
    case 1: d = store_serialized(s.get()); break;                       /* CERT_STORE_SAVE_AS_STORE */
    case 2: if (!(enc & 0x10000)) return fail(E_INVALIDARG_); d = store_pkcs7(s.get()); break;   /* PKCS7 */
    default: return fail(E_INVALIDARG_);                          /* PKCS12: PFXExportCertStoreEx */
    }
    tt_set_last_error(E_NOT_FOUND);   /* Windows: its context enumeration's end, left on success */
    switch (to) {
    case 1: { DWORD err = write_handle((HANDLE)para, d, false); return !err || fail(err); }   /* CERT_STORE_SAVE_TO_FILE */
    case 2: {                                                                        /* MEMORY */
        if (!tt_mem_writable(para, sizeof(BLOB))) return fail(E_INVALIDARG_);
        BLOB *b = (BLOB *)para;
        BYTE *pb = __atomic_load_n(&b->pbData, __ATOMIC_RELAXED);   /* read once: another thread may change it under us */
        if (!pb) { b->cbData = (DWORD)d.size(); return TRUE; }
        if (b->cbData < d.size()) { b->cbData = (DWORD)d.size(); return fail(ERROR_MORE_DATA); }
        if (d.size() && !tt_poke_copy(pb, d.data(), d.size())) return fail(E_INVALIDARG_);
        b->cbData = (DWORD)d.size();
        return TRUE;
    }
    case 3: case 4: {                                                                /* FILENAME_A / FILENAME_W */
        std::u16string wpath;
        if (to == 3) {
            std::string ap;
            bool oom = false;
            if (!tt_peek_guest_astr((const char *)para, ap, false, &oom)) return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
            tt::AU au(ap.c_str(), tt_file_cp());
            if (!au.c_str()) return fail(ERROR_NOT_ENOUGH_MEMORY);
            tt::U16 w(au.c_str());
            if (!w.c_str()) return fail(ERROR_NOT_ENOUGH_MEMORY);
            size_t wlen = tt_wcslen(w.c_str());
            if (wlen) {
                if (!tt::try_str_reserve(wpath, wlen)) return fail(ERROR_NOT_ENOUGH_MEMORY);
                wpath.assign((const char16_t *)w.c_str(), wlen);
            }
        } else {
            bool oom = false;
            if (!tt_peek_guest_wstr((const WCHAR *)para, wpath, false, &oom)) return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
        }
        DWORD err = wpath.empty() ? ERROR_PATH_NOT_FOUND : write_win_file((const WCHAR *)wpath.c_str(), d, false);
        if (err) return fail(err);
        tt_set_last_error(E_NOT_FOUND);
        return TRUE;
    }
    default: return fail(E_INVALIDARG_);
    }
}

/* CertEnumSystemStore: the standard stores of a location and any others in its registry key */
typedef BOOL (WINAPI *enum_sys_cb)(const void *, DWORD, void *, void *, void *);
static WINAPI BOOL tt_CertEnumSystemStore(DWORD flags, void *para, void *arg, enum_sys_cb cb)
{
    (void)para;
    DWORD loc = (flags >> 16) & 0xFF;
    if (!cb) return fail(ERROR_FILE_NOT_FOUND);
    if (!tt_code_callable((const void *)cb)) return fail(ERROR_INVALID_PARAMETER);
    if (!loc || loc > LOC_LM_ENT) return fail(flags ? (DWORD)ERROR_FILE_NOT_FOUND : (DWORD)E_INVALIDARG_);
    struct CertSysStoreInfo { DWORD cbSize; const WCHAR *pwszLocalizedName; };
    struct EnumSysState {
        BYTE *gbuf = nullptr;
        std::vector<size_t> offs;
    };
    auto *st = new (std::nothrow) EnumSysState();
    if (!st) return fail(ERROR_NOT_ENOUGH_MEMORY);
    {
        std::vector<std::string> names = { "MY", "Root", "Trust", "CA", "TrustedPublisher", "Disallowed", "AuthRoot", "TrustedPeople" };
        HANDLE k = nullptr;
        std::vector<WCHAR> base = u2w(std::string(loc_path(loc)).substr(0, strlen(loc_path(loc)) - 1));
        std::vector<std::u16string> keys;
        LONG e = CR_API("advapi32", "RegOpenKeyExW", reg_open_t)(loc_root(loc), base.data(), 0, 0x20019, &k);
        if (!e) { e = tt_reg_list_keys(k, keys); CR_API("advapi32", "RegCloseKey", reg_close_t)(k); }
        if (e && !tt_reg_gone(e)) { delete st; return fail(5 /* ERROR_ACCESS_DENIED, also at identification level (Win11 26100) */); }
        for (auto &n : keys) {
            std::string s = w2u((const WCHAR *)n.c_str()), c = canon_name(s);
            if (std::find(names.begin(), names.end(), c) == names.end()) names.push_back(s);
        }
        std::vector<std::vector<WCHAR>> tmp;
        tmp.reserve(names.size());
        st->offs.reserve(names.size());
        size_t total = (sizeof(CertSysStoreInfo) + 15u) & ~(size_t)15u;
        for (auto &n : names) {
            tmp.push_back(u2w(n));
            st->offs.push_back(total);
            total += tmp.back().size() * sizeof(WCHAR);
        }
        st->gbuf = (BYTE *)tt_heap_alloc(total, true);
        if (!st->gbuf) { delete st; return fail(ERROR_NOT_ENOUGH_MEMORY); }
        for (size_t i = 0; i < tmp.size(); i++)
            memcpy(st->gbuf + st->offs[i], tmp[i].data(), tmp[i].size() * sizeof(WCHAR));
    }
    /* Keep both host state and guest heap at_end=false so thread termination never calls glibc delete or RtlFreeHeap under tt_nosuspend. */
    tt::UnwindUndo st_undo(st, [](void *p) { delete (EnumSysState *)p; }, false);
    tt::UnwindUndo gbuf_undo(st->gbuf, tt_heap_free, false);
    auto *info = (CertSysStoreInfo *)st->gbuf;
    for (size_t i = 0; i < st->offs.size(); i++) {
        info->cbSize = sizeof(*info);
        info->pwszLocalizedName = nullptr;
        const WCHAR *wname = (const WCHAR *)(st->gbuf + st->offs[i]);
        BOOL cont;
        { tt::AppCall app; cont = cb(wname, flags & 0x00FF0000, info, nullptr, arg); }
        if (!cont) {
            gbuf_undo.end();
            tt_heap_free(st->gbuf);
            st_undo.end();
            delete st;
            return FALSE;
        }
    }
    gbuf_undo.end();
    tt_heap_free(st->gbuf);
    st_undo.end();
    delete st;
    return TRUE;
}

/* ================================================================== internal interface */
namespace cr {
const CERT_CONTEXT *cert_create(const BYTE *der, size_t n) { return tt_CertCreateCertificateContext(1, der, (DWORD)n); }
X509 *cert_x509(const CERT_CONTEXT *c) { context *x = as_ctx(c); return x ? x->d->x : nullptr; }
X509_CRL *crl_x509(const CRL_CONTEXT *c) { context *x = as_ctx(c); return x ? x->d->crl : nullptr; }
void *store_new_memory() { return store_grant_handle(store_new()); }
bool store_add_der(void *s, const BYTE *der, size_t n) { return tt_CertAddEncodedCertificateToStore(s, 1, der, (DWORD)n, ADD_USE_EXISTING, nullptr); }
std::string system_store_key(DWORD loc, const std::string &name)
{
    size_t bs = name.find('\\');   /* documented: a user's or service's store is named "whose\store" */
    if (bs != name.npos && loc == LOC_USERS) return name.substr(0, bs) + "\\Software\\Microsoft\\SystemCertificates" + name.substr(bs);
    if (bs != name.npos && loc == LOC_SERVICES) return "Software\\Microsoft\\Cryptography\\Services\\" + name.substr(0, bs) + "\\SystemCertificates" + name.substr(bs);
    return loc_path(loc) + name;
}
/* '' and '\' would be all stores, a user or service without a store all of theirs */
DWORD system_store_name_error(DWORD loc, const std::string &name)
{
    size_t bs = name.find('\\');
    if (loc != LOC_SERVICES && loc != LOC_USERS) return name.empty() || bs != name.npos ? E_INVALIDARG_ : 0;
    if (!bs || bs == name.npos || name.back() == '\\' || name[bs + 1] == '\\') return E_INVALIDARG_;
    return name.find('\\', bs + 1) != name.npos ? 53u /* ERROR_BAD_NETPATH: "machine\whose\store" (Win11 26100) */ : 0;
}
void *system_store_open(const char *name) { tt::AsProcess self; DWORD e; return store_grant_handle(system_store(LOC_CU, name, OPEN_READONLY, &e)); }
void *system_store_open_loc(const char *name, bool machine) { tt::AsProcess self; DWORD e; return store_grant_handle(system_store(machine ? LOC_LM : LOC_CU, name, OPEN_READONLY, &e)); }
/* what failed is tried again: a passing error must not decide until the process ends. An error that does not decide
 * (!decides) must not make every call read the store again (milliseconds) either: only when the registry changed since,
 * and once a second (the files of CurrentUser\My) */
DWORD store_load_error(void *h, bool decides)
{
    store_ref s = as_store(h);
    if (!s) return 0;
    DWORD err = __atomic_load_n(&s->load_err, __ATOMIC_ACQUIRE);
    bool again = err && (decides || __atomic_load_n(&s->tried_gen, __ATOMIC_RELAXED) != tt_reg_generation() ||
                         tt_tick_ms() - __atomic_load_n(&s->tried_ms, __ATOMIC_RELAXED) >= 1000);
    tt::AsProcess self;
    if (s->kind != SK_COLLECTION) return again ? reg_refresh(s.get()) : err;
    if (again) {   /* a physical store could not be opened */
        DWORD e;
        __atomic_store_n(&s->tried_gen, tt_reg_generation(), __ATOMIC_RELAXED);
        __atomic_store_n(&s->tried_ms, tt_tick_ms(), __ATOMIC_RELAXED);
        if (store *now = system_store(s->sys_loc, s->sys_name, s->flags, &e)) {
            for (auto &sb : now->sibs) coll_add(s.get(), sb.s, sb.flags, sb.prio);
            err = now->load_err;
            __atomic_store_n(&s->load_err, err, __ATOMIC_RELEASE);
            store_release(now);
        }
    }
    std::vector<store *> subs;
    bool oom = false;
    {
        tt::SysvScopedLock l(s->lock);
        if (!tt::try_vec_grow(subs, s->sibs.size())) oom = true;
        else for (auto &sb : s->sibs) { store_addref(sb.s); subs.push_back(sb.s); }
    }
    if (oom) return err ? err : ERROR_NOT_ENOUGH_MEMORY;
    for (store *sub : subs) {
        DWORD e = store_load_error(sub, decides);
        if (!err) err = e;
        store_release(sub);
    }
    return err;
}
std::vector<const CERT_CONTEXT *> store_certs(void *h)
{
    std::vector<const CERT_CONTEXT *> v;
    store_ref s = as_store(h);
    if (s) for (context *c : all_of(s.get(), CT_CERT)) v.push_back(&c->pub.cert);
    return v;
}
std::vector<const CRL_CONTEXT *> store_crls(void *h)
{
    std::vector<const CRL_CONTEXT *> v;
    store_ref s = as_store(h);
    if (s) for (context *c : all_of(s.get(), CT_CRL)) v.push_back(&c->pub.crl);
    return v;
}
void cert_free(const CERT_CONTEXT *c) { tt_CertFreeCertificateContext(c); }
void crl_free(const CRL_CONTEXT *c) { tt_CertFreeCRLContext(c); }
void store_close(void *s) { tt_CertCloseStore(s, 0); }
bool cert_get_prop(const CERT_CONTEXT *c, DWORD id, std::vector<BYTE> &out)
{
    DWORD n = 0;
    if (!tt_CertGetCertificateContextProperty(c, id, nullptr, &n)) return false;
    out.resize(n);
    if (!tt_CertGetCertificateContextProperty(c, id, out.data(), &n)) return false;
    out.resize(n);
    return true;
}
bool cert_same(const CERT_CONTEXT *a, const CERT_CONTEXT *b) { return a && b && a->cbCertEncoded == b->cbCertEncoded && !memcmp(a->pbCertEncoded, b->pbCertEncoded, a->cbCertEncoded); }
context *find_cert_by_sha1_rec(store *s, const Sha1Key &sha1, context *prev, bool include_archived, bool by_data_sha1, bool need_ctx)
{
    bool show_archived = include_archived || (s->flags & 0x200 /* CERT_STORE_ENUM_ARCHIVED_FLAG */) != 0;
    if (s->kind != SK_COLLECTION) {
        tt::SysvScopedLock l(s->lock);
        if ((by_data_sha1 && s->custom_hash_count > 0) || s->cert_unindexed_count > 0) {
            size_t pos = s->items.size();
            if (prev) {
                auto it = std::lower_bound(s->items.begin(), s->items.end(), prev->seq,
                                           [](const context *c, uint64_t v) { return c->seq < v; });
                pos = (size_t)(it - s->items.begin());
            }
            while (pos > 0) {
                context *c = s->items[--pos];
                if (c->d->type != CT_CERT || (!show_archived && is_archived(c->p))) continue;
                bool match = false;
                if (by_data_sha1) {
                    match = memcmp(data_sha1(c->d), sha1.b, 20) == 0;
                } else {
                    BYTE hb[20];
                    ctx_hash_20(c, hb, false);
                    match = memcmp(hb, sha1.b, 20) == 0;
                }
                if (match) return need_ctx ? ctx_addref(c) : c;
            }
            return nullptr;
        }
        auto it = s->cert_idx.find(sha1);
        if (it == s->cert_idx.end() || it->second.empty()) return nullptr;
        const auto &vec = it->second;
        size_t pos = vec.size();
        if (prev) {
            auto vit = std::lower_bound(vec.begin(), vec.end(), prev->seq,
                                        [](const context *c, uint64_t v) { return c->seq < v; });
            pos = (size_t)(vit - vec.begin());
        }
        while (pos > 0) {
            context *c = vec[--pos];
            if (show_archived || !is_archived(c->p))
                return need_ctx ? ctx_addref(c) : c;
        }
        return nullptr;
    }
    std::vector<sibling> sibs;
    { tt::SysvScopedLock l(s->lock); sibs = s->sibs; for (auto &x : sibs) store_addref(x.s); }
    size_t i = 0;
    context *child_prev = prev ? prev->link : nullptr;
    if (child_prev) {
        for (; i < sibs.size(); i++) if (sibs[i].s == child_prev->st) break;
        if (i == sibs.size()) child_prev = nullptr, i = 0;
    }
    context *found = nullptr;
    for (; i < sibs.size() && !found; i++) {
        found = find_cert_by_sha1_rec(sibs[i].s, sha1, child_prev, show_archived, by_data_sha1, need_ctx);
        child_prev = nullptr;
    }
    for (auto &x : sibs) store_release(x.s);
    if (!found) return nullptr;
    return need_ctx ? coll_wrap(s, found) : found;
}
context *find_cert_by_subj_rec(store *s, uint64_t sh, context *prev, bool include_archived)
{
    bool show_archived = include_archived || (s->flags & 0x200 /* CERT_STORE_ENUM_ARCHIVED_FLAG */) != 0;
    if (s->kind != SK_COLLECTION) {
        tt::SysvScopedLock l(s->lock);
        if (s->subj_unindexed_count > 0) {
            size_t pos = s->items.size();
            if (prev) {
                auto it = std::lower_bound(s->items.begin(), s->items.end(), prev->seq,
                                           [](const context *c, uint64_t v) { return c->seq < v; });
                pos = (size_t)(it - s->items.begin());
            }
            while (pos > 0) {
                context *c = s->items[--pos];
                if (c->d->type == CT_CERT && (show_archived || !is_archived(c->p)) &&
                    (!c->subj_indexed || c->subj_hash == sh))
                    return ctx_addref(c);
            }
            return nullptr;
        }
        auto it = s->subj_idx.find(sh);
        if (it == s->subj_idx.end() || it->second.empty()) return nullptr;
        const auto &vec = it->second;
        size_t pos = vec.size();
        if (prev) {
            auto vit = std::lower_bound(vec.begin(), vec.end(), prev->seq,
                                        [](const context *c, uint64_t v) { return c->seq < v; });
            pos = (size_t)(vit - vec.begin());
        }
        while (pos > 0) {
            context *c = vec[--pos];
            if (show_archived || !is_archived(c->p)) return ctx_addref(c);
        }
        return nullptr;
    }
    std::vector<sibling> sibs;
    { tt::SysvScopedLock l(s->lock); sibs = s->sibs; for (auto &x : sibs) store_addref(x.s); }
    size_t i = 0;
    context *child_prev = prev ? prev->link : nullptr;
    if (child_prev) {
        for (; i < sibs.size(); i++) if (sibs[i].s == child_prev->st) break;
        if (i == sibs.size()) child_prev = nullptr, i = 0;
    }
    context *found = nullptr;
    for (; i < sibs.size() && !found; i++) {
        found = find_cert_by_subj_rec(sibs[i].s, sh, child_prev, show_archived);
        child_prev = nullptr;
    }
    for (auto &x : sibs) store_release(x.s);
    return found ? coll_wrap(s, found) : nullptr;
}
bool store_has_cert(void *h, const CERT_CONTEXT *c)
{
    store_ref s = as_store(h); context *x = as_ctx(c);
    if (!s || !x) return false;
    Sha1Key key;
    memcpy(key.b, data_sha1(x->d), 20);
    return find_cert_by_sha1_rec(s.get(), key, nullptr, false, true, false) != nullptr;
}
const CERT_CONTEXT *store_find_cert(void *h, const CERT_CONTEXT *c)
{
    store_ref s = as_store(h); context *x = as_ctx(c);
    if (!s || !x) return nullptr;
    Sha1Key key;
    memcpy(key.b, data_sha1(x->d), 20);
    context *e = find_cert_by_sha1_rec(s.get(), key, nullptr, false, true, true);
    return e ? &e->pub.cert : nullptr;
}
const CERT_CONTEXT *store_enum_by_sha1(void *h, const BYTE sha1[20], bool by_data_sha1, const CERT_CONTEXT *prev)
{
    store_ref s = as_store(h);
    context *p = as_ctx(prev);
    context *e = nullptr;
    if (s) {
        Sha1Key key;
        memcpy(key.b, sha1, 20);
        e = find_cert_by_sha1_rec(s.get(), key, p, false, by_data_sha1, true);
    }
    if (p) ctx_release(p);
    return e ? &e->pub.cert : nullptr;
}
const CERT_CONTEXT *store_enum_by_subject(void *h, const BYTE *der, DWORD cb, const CERT_CONTEXT *prev, bool *indexed)
{
    store_ref s = as_store(h);
    context *p = as_ctx(prev);
    uint64_t sh = 0;
    if (!s || !subject_canon_hash(der, cb, &sh)) {
        if (indexed) *indexed = false;
        return nullptr;
    }
    if (indexed) *indexed = true;
    context *e = find_cert_by_subj_rec(s.get(), sh, p, false);
    if (p) ctx_release(p);
    return e ? &e->pub.cert : nullptr;
}
/* the Root stores people manage (the registry's current-user, machine, group policy and enterprise Root
 * stores), unlike the host's CA bundle and AuthRoot, which stand for the roots Windows ships */
bool root_in_user_store(const CERT_CONTEXT *c)
{
    tt::AsProcess self;
    for (DWORD loc : { LOC_CU, LOC_LM, LOC_CU_GP, LOC_LM_GP, LOC_LM_ENT }) {
        DWORD e;
        store *p = physical_shared(loc, "Root", OPEN_EXISTING, &e);
        if (!p) continue;
        bool has = store_has_cert(p, c);
        store_release(p);
        if (has) return true;
    }
    return false;
}
std::atomic<unsigned> trust_gen{ 1 };
void trust_changed()
{
    /* Keep generation non-zero so 0 always represents an uninitialized cache. */
    if (trust_gen.fetch_add(1, std::memory_order_acq_rel) == ~0u)
        trust_gen.fetch_add(1, std::memory_order_acq_rel);
}
unsigned trust_generation() { return trust_gen.load(std::memory_order_acquire); }
bool store_is(void *h) { return (bool)as_store(h); }
bool cert_is(const CERT_CONTEXT *c) { context *x = as_ctx(c); return x && x->d->type == CT_CERT; }
void *store_dup(void *h) { return tt_CertDuplicateStore(h); }
void *store_collection() { return store_grant_handle(collection_new()); }
void store_coll_add(void *coll, void *s)
{
    store_ref c = as_store(coll), b = as_store(s);
    if (c && b) coll_add(c.get(), b.get(), 0, 0);
}
}

/* ================================================================== unified TLS trust store */
namespace {
std::atomic<unsigned> tls_raw_gen{ 1 };
void tls_trust_changed()
{
    /* Keep generation non-zero so 0 always represents an uninitialized cache. */
    if (tls_raw_gen.fetch_add(1, std::memory_order_acq_rel) == ~0u)
        tls_raw_gen.fetch_add(1, std::memory_order_acq_rel);
}
unsigned tls_raw_generation() { return tls_raw_gen.load(std::memory_order_acquire); }

struct tls_trust_cache {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    unsigned scan_gen = 0;        /* latest tls_raw_gen scanned */
    unsigned effective_gen = 0;   /* incremented only when root/disallowed cert sets actually change */
    std::vector<std::string> extra_root_ders;
    std::vector<std::string> disallowed_ders;
    std::unordered_set<std::string> disallowed_set;
    X509_STORE *ossl_store = nullptr;
    unsigned ossl_store_gen = 0;
};
tls_trust_cache &tls_cache()
{
    alignas(tls_trust_cache) static unsigned char buf[sizeof(tls_trust_cache)];
    static tls_trust_cache *c = new (buf) tls_trust_cache();
    return *c;
}
std::atomic<bool> tls_disallowed_nonempty{ false };
/* among the disallowed certificates: a Disallowed store could not be read, so every certificate may be in it */
const std::string TLS_DISTRUST_UNREADABLE;
std::atomic<bool> tls_unreadable{ false };   /* that, or a Root or AuthRoot store (no roots from it): read again at the next use */

const std::vector<std::string> &ms_windows_root_ders()
{
    alignas(std::vector<std::string>) static unsigned char buf[sizeof(std::vector<std::string>)];
    static const std::vector<std::string> *ders = [] {
        auto *v = new (buf) std::vector<std::string>();
        v->reserve(N_MS_WINDOWS_ROOTS);
        for (const char *pem : MS_WINDOWS_ROOTS) {
            BIO *b = BIO_new_mem_buf(pem, (int)strlen(pem));
            X509 *x = b ? PEM_read_bio_X509(b, nullptr, nullptr, nullptr) : nullptr;
            unsigned char *der = nullptr;
            int n = x ? i2d_X509(x, &der) : 0;
            if (n > 0) v->emplace_back((const char *)der, (size_t)n);
            OPENSSL_free(der);
            if (x) X509_free(x);
            if (b) BIO_free(b);
        }
        return v;
    }();
    return *ders;
}

void collect_store_cert_ders(store *s, std::vector<std::string> &out)
{
    if (!s) return;
    tt::SysvScopedLock l(s->lock);
    size_t add = 0;
    for (context *c : s->items)
        if (c && c->d && c->d->type == CT_CERT && !c->d->der.empty()) add++;
    size_t need = 0;
    if (!add || !tt::checked_add(out.size(), add, &need) || !tt::try_vec_grow(out, need)) return;
    for (context *c : s->items) {
        if (c && c->d && c->d->type == CT_CERT && !c->d->der.empty()) {
            std::string der;
            if (!tt::try_str_reserve(der, c->d->der.size())) break;
            der.assign((const char *)c->d->der.data(), c->d->der.size());
            out.push_back(std::move(der));
        }
    }
}

/* Rebuild the unified TLS trust snapshot (host CAs + MS_WINDOWS_ROOTS + HKCU/HKLM/GP/Enterprise
 * Root + LM AuthRoot minus Disallowed) whenever tls_raw_generation() advances. Must run on a
 * Windows thread because physical_shared() opens registry keys via advapi32. If the effective
 * cert sets did not change (e.g., property-only edit or no-op resync), keep ossl_store and
 * effective_gen intact to avoid unnecessary X509_STORE rebuilds or HTTP share rotations. */
void tls_trust_ensure()
{
    tls_trust_cache &tc = tls_cache();
    unsigned cur = tls_raw_generation();
    {
        tt::SysvScopedLock l(tc.lock);
        if (tc.scan_gen == cur && !tls_unreadable.load(std::memory_order_acquire)) return;
    }
    tt::AsProcess self;   /* the lists are the process's, whomever the thread impersonates */
    unsigned target = tls_raw_generation();
    std::unordered_set<std::string> dis_set;
    std::vector<std::string> dis_ders;
    bool unreadable = false;
    auto error_of = [&](store *p, DWORD e) {
        if (p) e = __atomic_load_n(&p->load_err, __ATOMIC_ACQUIRE);
        else if (e == ERROR_FILE_NOT_FOUND) e = 0;
        if (e) unreadable = true;
        return e;
    };
    for (DWORD loc : { LOC_CU, LOC_LM, LOC_CU_GP, LOC_LM_GP }) {
        DWORD e = 0;
        store *p = physical_shared(loc, "Disallowed", OPEN_EXISTING, &e);
        if (error_of(p, e) && dis_set.insert(TLS_DISTRUST_UNREADABLE).second)
            dis_ders.push_back(TLS_DISTRUST_UNREADABLE);
        if (!p) continue;
        std::vector<std::string> tmp;
        collect_store_cert_ders(p, tmp);
        store_release(p);
        for (auto &der : tmp)
            if (dis_set.insert(der).second) dis_ders.push_back(std::move(der));
    }

    std::unordered_set<std::string> seen_roots;
    std::vector<std::string> roots;
    auto add_root_der = [&](const std::string &der) {
        if (der.empty() || dis_set.count(der)) return;
        if (seen_roots.insert(der).second) roots.push_back(der);
    };
    for (const std::string &der : ms_windows_root_ders()) add_root_der(der);
    auto add_roots_of = [&](DWORD loc, const char *name) {
        DWORD e = 0;
        store *p = physical_shared(loc, name, OPEN_EXISTING, &e);
        std::vector<std::string> tmp;
        /* (what an unreadable store still holds may have been removed, or got a restriction) */
        if (!error_of(p, e) && p) collect_store_cert_ders(p, tmp);
        store_release(p);
        for (const std::string &der : tmp) add_root_der(der);
    };
    for (DWORD loc : { LOC_CU, LOC_LM, LOC_CU_GP, LOC_LM_GP, LOC_LM_ENT }) add_roots_of(loc, "Root");
    add_roots_of(LOC_LM, "AuthRoot");
    std::sort(roots.begin(), roots.end());
    std::sort(dis_ders.begin(), dis_ders.end());

    X509_STORE *old_st = nullptr;
    {
        tt::SysvScopedLock l(tc.lock);
        if (!tc.scan_gen || (int32_t)(target - tc.scan_gen) > 0 || (target == tc.scan_gen && tls_unreadable.load(std::memory_order_relaxed))) {
            bool changed = !tc.effective_gen || roots != tc.extra_root_ders || dis_ders != tc.disallowed_ders;
            tc.scan_gen = target;
            tls_unreadable.store(unreadable, std::memory_order_release);
            if (changed) {
                tc.extra_root_ders = std::move(roots);
                tc.disallowed_ders = std::move(dis_ders);
                tc.disallowed_set = std::move(dis_set);
                old_st = tc.ossl_store;
                tc.ossl_store = nullptr;
                tc.ossl_store_gen = 0;
                if (++tc.effective_gen == 0) tc.effective_gen = 1;
                tls_disallowed_nonempty.store(!tc.disallowed_set.empty(), std::memory_order_release);
            }
        }
    }
    if (old_st) X509_STORE_free(old_st);
}
} // namespace

unsigned tt_tls_trust_generation(void)
{
    if (tls_unreadable.load(std::memory_order_acquire)) tls_trust_changed();   /* nothing is kept: the next use tries to read it again */
    return tls_raw_generation();
}

bool tt_tls_has_disallowed(void) { return tls_disallowed_nonempty.load(std::memory_order_acquire); }

bool tt_tls_is_disallowed_der(const unsigned char *der, size_t len)
{
    if (!der || !len || !tls_disallowed_nonempty.load(std::memory_order_acquire)) return false;
    tls_trust_cache &tc = tls_cache();
    tt::SysvScopedLock l(tc.lock);
    return tc.disallowed_set.count(TLS_DISTRUST_UNREADABLE) || tc.disallowed_set.count(std::string((const char *)der, len));
}

unsigned tt_tls_get_trust_ders(std::vector<std::string> &roots, std::vector<std::string> &disallowed)
{
    tls_trust_ensure();
    tls_trust_cache &tc = tls_cache();
    tt::SysvScopedLock l(tc.lock);
    roots = tc.extra_root_ders;
    disallowed = tc.disallowed_ders;
    return tc.effective_gen;
}

void *tt_tls_get_x509_store(unsigned *out_gen)
{
    tls_trust_ensure();
    tls_trust_cache &tc = tls_cache();
    std::vector<std::string> roots, disallowed;
    unsigned gen = 0;
    {
        tt::SysvScopedLock l(tc.lock);
        if (tc.ossl_store && tc.ossl_store_gen == tc.effective_gen) {
            X509_STORE_up_ref(tc.ossl_store);
            if (out_gen) *out_gen = tc.effective_gen;
            return tc.ossl_store;
        }
        roots = tc.extra_root_ders;
        disallowed = tc.disallowed_ders;
        gen = tc.effective_gen;
    }
    X509_STORE *st = X509_STORE_new();
    if (!st) return nullptr;
    X509_STORE_set_default_paths(st);
    for (const std::string &der : roots) {
        const unsigned char *p = (const unsigned char *)der.data();
        X509 *x = d2i_X509(nullptr, &p, (long)der.size());
        if (!x) continue;
        X509_check_purpose(x, -1, 0);
        X509_STORE_add_cert(st, x);
        X509_free(x);
    }
    /* Add Disallowed certs as explicitly rejected anchors so chains whose server omits the root
     * CA on the wire (RFC 8446 §4.4.2) still resolve and fail with X509_V_ERR_CERT_REJECTED. */
    const ASN1_OBJECT *any_eku = OBJ_nid2obj(NID_anyExtendedKeyUsage);
    const ASN1_OBJECT *srv_eku = OBJ_nid2obj(NID_server_auth);
    for (const std::string &der : disallowed) {
        const unsigned char *p = (const unsigned char *)der.data();
        X509 *x = d2i_X509(nullptr, &p, (long)der.size());
        if (!x) continue;
        if (any_eku) X509_add1_reject_object(x, any_eku);
        if (srv_eku) X509_add1_reject_object(x, srv_eku);
        X509_check_purpose(x, -1, 0);
        X509_STORE_add_cert(st, x);
        X509_free(x);
    }
    ERR_clear_error();
    X509_STORE *old_st = nullptr;
    {
        tt::SysvScopedLock l(tc.lock);
        if (tc.effective_gen == gen && !tc.ossl_store) {
            tc.ossl_store = st;
            tc.ossl_store_gen = gen;
            X509_STORE_up_ref(st);
        } else if (tc.effective_gen == gen && tc.ossl_store) {
            old_st = st;
            st = tc.ossl_store;
            X509_STORE_up_ref(st);
        }
    }
    if (old_st) X509_STORE_free(old_st);
    if (out_gen) *out_gen = gen;
    return st;
}

TT_EXPORTS("crypt32", crypt32_stores,
    TT_X(CertOpenStore), TT_X(CertOpenSystemStoreW), TT_X(CertOpenSystemStoreA), TT_X(CertDuplicateStore), TT_X(CertCloseStore), TT_X(CertControlStore),
    TT_X(CertAddStoreToCollection), TT_X(CertRemoveStoreFromCollection), TT_X(CertSetStoreProperty), TT_X(CertGetStoreProperty),
    TT_X(CertCreateCertificateContext), TT_X(CertCreateCRLContext), TT_X(CertCreateCTLContext), TT_X(CertCreateContext),
    TT_X(CertAddEncodedCertificateToStore), TT_X(CertAddEncodedCRLToStore), TT_X(CertAddEncodedCTLToStore),
    TT_X(CertAddCertificateContextToStore), TT_X(CertAddCRLContextToStore), TT_X(CertAddCTLContextToStore),
    TT_X(CertAddCertificateLinkToStore), TT_X(CertAddCRLLinkToStore), TT_X(CertAddCTLLinkToStore),
    TT_X(CertEnumCertificatesInStore), TT_X(CertEnumCRLsInStore), TT_X(CertEnumCTLsInStore), TT_X(CertEnumContextsInStore),
    TT_X(CertDuplicateCertificateContext), TT_X(CertDuplicateCRLContext), TT_X(CertDuplicateCTLContext),
    TT_X(CertFreeCertificateContext), TT_X(CertFreeCRLContext), TT_X(CertFreeCTLContext),
    TT_X(CertDeleteCertificateFromStore), TT_X(CertDeleteCRLFromStore), TT_X(CertDeleteCTLFromStore),
    TT_X(CertGetCertificateContextProperty), TT_X(CertSetCertificateContextProperty), TT_X(CertEnumCertificateContextProperties),
    TT_X(CertGetCRLContextProperty), TT_X(CertSetCRLContextProperty), TT_X(CertEnumCRLContextProperties),
    TT_X(CertGetCTLContextProperty), TT_X(CertSetCTLContextProperty), TT_X(CertEnumCTLContextProperties),
    TT_X(CertSerializeCertificateStoreElement), TT_X(CertSerializeCRLStoreElement), TT_X(CertSerializeCTLStoreElement),
    TT_X(CertAddSerializedElementToStore), TT_X(CertSaveStore), TT_X(CertEnumSystemStore))
