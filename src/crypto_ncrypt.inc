/* ncrypt: the Microsoft Software Key Storage Provider (included by crypto.cpp).
 *
 * Every NCrypt handle is a reference-counted object registered in a handle set: a call validates the
 * handle under nc_lock (no memory behind an unknown handle is read) and holds a reference while it
 * runs, so NCryptFreeObject on another thread never frees an object under a running call. Keys hold
 * a reference on their provider (NCryptFreeObject on the provider first is fine, as on Windows), and
 * NCRYPT_PROVIDER_HANDLE_PROPERTY hands out the key's own provider handle with one more handle
 * reference, which the caller drops with NCryptFreeObject.
 *
 * A key is a bcrypt key object (cng_akey) plus the KSP's properties. Persisted keys live in
 * $PREFIX/crypto/cng/{user,machine}/<sha256(lowercase name)>.key (like Windows' per-user and machine
 * key containers; names are case-insensitive as on Windows), in the "TNK2" format: export policy, key
 * usage, legacy key spec, algorithm, name, certificate property, and the key (private keys as PKCS#8
 * sealed with the prefix's DPAPI key, public keys as SubjectPublicKeyInfo). Files of the old format
 * (<hex(name)>.key, sealed PKCS#8 behind a 32-bit header) still load and are rewritten in the new one
 * when they change. Operations run on the bcrypt implementation, with NTSTATUS mapped to the NTE_*
 * codes NCrypt returns. The Platform (TPM) provider is a lightweight Proton-matching stub (no
 * /dev/tpmrm0 backend); the smart card provider does not exist here and fails as without the device. */
#include <set>
#include <dirent.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <openssl/pkcs12.h>
#include "util/filetime.h"
#include "util/keep_errno.h"
#include "util/known_wait.h"
#include "util/peek_len.h"
#include "util/tpm.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"

namespace {
constexpr DWORD NC_PROV_MAGIC = 0x56504E43, NC_KEY_MAGIC = 0x594B4E43, NC_SECRET_MAGIC = 0x43534E43;
constexpr DWORD NCRYPT_SILENT = 0x40, NCRYPT_MACHINE_KEY = 0x20, NCRYPT_OVERWRITE = 0x80, NCRYPT_DO_NOT_FINALIZE = 0x400, NCRYPT_PERSIST_ONLY = 0x40000000,
                NCRYPT_PERSIST = 0x80000000, NCRYPT_NO_KEY_VALIDATION = 0x8, NCRYPT_WRITE_KEY_TO_LEGACY_STORE = 0x200;
constexpr DWORD NC_PAD_NONE = 1, NC_PAD_PKCS1 = 2, NC_PAD_OAEP = 4, NC_PAD_PSS = 8;
constexpr DWORD NC_SECURITY_INFO = 0x1F;   /* OWNER | GROUP | DACL | SACL | LABEL_SECURITY_INFORMATION */
constexpr DWORD NC_ALLOW_EXPORT = 1, NC_ALLOW_PLAINTEXT_EXPORT = 2;
constexpr DWORD NC_USAGE_DECRYPT = 1, NC_USAGE_SIGNING = 2, NC_USAGE_AGREEMENT = 4, NC_USAGE_ALL = 0x00FFFFFF;
constexpr LONG NTE_INVALID_HANDLE__ = (LONG)0x80090026, NTE_INVALID_PARAMETER__ = (LONG)0x80090027, NTE_BUFFER_TOO_SMALL__ = (LONG)0x80090028,
               NTE_NOT_SUPPORTED__ = (LONG)0x80090029, NTE_BAD_FLAGS__ = (LONG)0x80090009, NTE_BAD_DATA___ = (LONG)0x80090005, NTE_EXISTS___ = (LONG)0x8009000F,
               NTE_BAD_KEYSET___ = (LONG)0x80090016, NTE_NO_MORE_ITEMS__ = (LONG)0x8009002A, NTE_PERM___ = (LONG)0x80090010, NTE_FAIL__ = (LONG)0x80090020,
               NTE_BAD_SIGNATURE___ = (LONG)0x80090006, NTE_NOT_FOUND__ = (LONG)0x80090011, NTE_DEVICE_NOT_FOUND__ = (LONG)0x80090035,
               NTE_BAD_KEY_STATE___ = (LONG)0x8009000B, RPC_NULL_REF = (LONG)0x800706F4, NTE_NO_MEMORY__ = (LONG)0x8009000E,
               NTE_BAD_TYPE__ = (LONG)0x8009000A, NTE_DEVICE_NOT_READY__ = (LONG)0x80090030;
const char *const KSP = "Microsoft Software Key Storage Provider";
const char *const PCP = "Microsoft Platform Crypto Provider";

struct nc_obj {
    DWORD magic;
    std::atomic<LONG> refs { 1 };   /* the handle's + one per running call, key or secret using it */
};
struct nc_prov : nc_obj {
    LONG handles = 1;               /* handle references (NCRYPT_PROVIDER_HANDLE_PROPERTY adds one), under nc_lock */
    bool is_pcp = false;
    explicit nc_prov(bool pcp = false) : is_pcp(pcp) { magic = NC_PROV_MAGIC; }
};
struct nc_ui_policy { DWORD version, flags; const WCHAR *title, *friendly, *desc; };   /* NCRYPT_UI_POLICY */
struct nc_key : nc_obj {
    nc_prov *prov = nullptr;        /* a reference */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* properties, finalizing */
    std::string alg;                /* the algorithm the key was made with: "RSA", "ECDSA_P256", "ECDH" (generic), "DH", "DSA" ... */
    std::string name;               /* empty: ephemeral */
    bool machine = false;
    std::atomic<bool> finalized { false };
    DWORD export_policy = 0, usage = NC_USAGE_ALL, keyspec = 0;
    cng_akey *k = nullptr;          /* published bcrypt key object; unfinalized until NCryptFinalizeKey */
    bool has_hwnd = false; ULONG_PTR hwnd = 0;
    std::shared_ptr<tt::TryBuf> use_context; bool has_use_context = false;
    bool has_ui = false; DWORD ui_version = 0, ui_flags = 0; std::vector<WCHAR> ui_title, ui_friendly, ui_desc;
    std::shared_ptr<tt::TryBuf> cert; /* NCRYPT_CERTIFICATE_PROPERTY */
    nc_key() { magic = NC_KEY_MAGIC; }
    ~nc_key();
};
struct nc_secret : nc_obj {
    void *s = nullptr;              /* cng_secret handle */
    nc_secret() { magic = NC_SECRET_MAGIC; }
    ~nc_secret() { if (s) tt_BCryptDestroySecret(s); }
};
pthread_rwlock_t nc_lock = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_set<void *> *nc_handles;
WINAPI void nc_put(nc_obj *o);
nc_key::~nc_key() { akey_put(k); nc_put(prov); pthread_mutex_destroy(&lock); }
WINAPI void nc_put(nc_obj *o)
{
    if (!o || o->refs.fetch_sub(1, std::memory_order_acq_rel) != 1) return;
    DWORD m = o->magic;
    tt::kill_magic(o->magic);
    if (m == NC_PROV_MAGIC) delete (nc_prov *)o;
    else if (m == NC_KEY_MAGIC) delete (nc_key *)o;
    else if (m == NC_SECRET_MAGIC) delete (nc_secret *)o;
}
bool nc_register(nc_obj *o)
{
    tt::SysvScopedWrLock l(nc_lock);
    alignas(std::unordered_set<void *>) static unsigned char buf[sizeof(std::unordered_set<void *>)];
    if (!nc_handles) nc_handles = new (buf) std::unordered_set<void *>();
    if (!tt::try_hash_insert_probe(*nc_handles)) return false;
    nc_handles->insert(o);
    return true;
}
/* a counted reference to the live object of that type behind h */
template <class T> WINAPI T *nc_get(ULONG_PTR h, DWORD magic)
{
    tt::ScopedRdLock l(nc_lock);
    if (!h || !nc_handles || !nc_handles->count((void *)h)) return nullptr;
    T *t = (T *)h;
    if (t->magic != magic) return nullptr;
    t->refs.fetch_add(1, std::memory_order_relaxed);
    return t;
}
template <class T> T *nc_get_sysv(ULONG_PTR h, DWORD magic)
{
    tt::SysvScopedRdLock l(nc_lock);
    if (!h || !nc_handles || !nc_handles->count((void *)h)) return nullptr;
    T *t = (T *)h;
    if (t->magic != magic) return nullptr;
    t->refs.fetch_add(1, std::memory_order_relaxed);
    return t;
}
template <class T> struct nc_ref {
    T *p;
    explicit nc_ref(T *o = nullptr) : p(o) {}
    nc_ref(const nc_ref &) = delete;
    ~nc_ref() { nc_put(p); }
    T *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
    T *get() const { return p; }
};
nc_prov *as_ncprov(ULONG_PTR h) { return nc_get_sysv<nc_prov>(h, NC_PROV_MAGIC); }
nc_key *as_nckey(ULONG_PTR h) { return nc_get<nc_key>(h, NC_KEY_MAGIC); }
/* drops one handle reference; false when h is no live handle */
bool nc_close(ULONG_PTR h)
{
    nc_obj *o;
    {
        tt::SysvScopedWrLock l(nc_lock);
        if (!h || !nc_handles || !nc_handles->count((void *)h)) return false;
        o = (nc_obj *)h;
        if (o->magic == NC_PROV_MAGIC && --((nc_prov *)o)->handles > 0) { /* still handed out */ }
        else nc_handles->erase(o);
    }
    nc_put(o);
    return true;
}
nc_prov *nc_prov_new(bool pcp = false)
{
    nc_prov *p = new (std::nothrow) nc_prov(pcp);
    if (!p) return nullptr;
    if (!nc_register(p)) { nc_put(p); return nullptr; }
    return p;
}
/* registers o into nc_handles and pokes *out; pins a ref across register+poke for ABA-safe nc_close rollback */
LONG nc_publish_out(nc_obj *o, ULONG_PTR *out)
{
    o->refs.fetch_add(1, std::memory_order_relaxed);
    nc_ref<nc_obj> pin(o);
    if (!nc_register(o)) { nc_put(o); return NTE_NO_MEMORY__; }
    ULONG_PTR h = (ULONG_PTR)o;
    if (!tt_poke_copy(out, &h, sizeof h)) { nc_close(h); return NTE_INVALID_PARAMETER__; }
    return 0;
}
/* a new provider reference for a key (the caller's handle stays its own) */
nc_prov *nc_prov_ref(nc_prov *p) { p->refs.fetch_add(1, std::memory_order_relaxed); return p; }

LONG nt2nte(NTSTATUS_ st)
{
    if (((DWORD)st & 0xFFFF0000) == 0x80090000) return st;   /* bcrypt already returns some NTE_* codes (NTE_BAD_DATA) */
    switch ((DWORD)st) {
    case 0: return 0;
    case 0xC000000D: return NTE_INVALID_PARAMETER__;
    case 0xC0000023: return NTE_BUFFER_TOO_SMALL__;
    case 0xC0000008: return NTE_INVALID_HANDLE__;
    case 0xC00000BB: return NTE_NOT_SUPPORTED__;
    case 0xC000A000: return NTE_BAD_SIGNATURE___;
    case 0xC0000225: return NTE_NOT_FOUND__;
    case 0xC0000017: return NTE_NO_MEMORY__;
    case 0xC0000206: return NTE_BAD_DATA___;
    case 0xC000003E: return NTE_BAD_DATA___;
    default: return NTE_FAIL__;
    }
}
/* the algorithm table of the KSP (NCryptEnumAlgorithms, NCryptIsAlgSupported, NCryptCreatePersistedKey) */
struct nc_alg { const char *name; DWORD cls, ops; };
const nc_alg nc_algs[] = {
    { "RSA", 3 /* NCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE */, 0x4 | 0x10 /* encryption, signature */ },
    { "DH", 4 /* NCRYPT_SECRET_AGREEMENT_INTERFACE */, 0x8 },
    { "DSA", 5 /* NCRYPT_SIGNATURE_INTERFACE */, 0x10 },
    { "ECDH_P256", 4, 0x8 }, { "ECDH_P384", 4, 0x8 }, { "ECDH_P521", 4, 0x8 },
    { "ECDSA_P256", 5, 0x10 }, { "ECDSA_P384", 5, 0x10 }, { "ECDSA_P521", 5, 0x10 },
    { "ECDH", 4, 0x8 }, { "ECDSA", 5, 0x10 },
    { "ML-KEM", 8 /* NCRYPT_KEY_ENCAPSULATION_INTERFACE */, 0x80 /* NCRYPT_KEY_ENCAPSULATION_OPERATION */ },
    { "Composite-ML-KEM", 8 /* NCRYPT_KEY_ENCAPSULATION_INTERFACE */, 0x80 /* NCRYPT_KEY_ENCAPSULATION_OPERATION */ },
    { "AES", 1 /* NCRYPT_CIPHER_INTERFACE */, 0x1 /* NCRYPT_CIPHER_OPERATION */ },
    { "3DES", 1 /* NCRYPT_CIPHER_INTERFACE */, 0x1 /* NCRYPT_CIPHER_OPERATION */ },
};
const nc_alg *nc_alg_find(const WCHAR *w)
{
    for (const nc_alg &a : nc_algs) if (wieq(w, a.name)) return &a;
    return nullptr;
}
const alg_desc *nc_cng_alg(const std::string &a)
{
    if (!strcasecmp(a.c_str(), "ML-KEM")) return &mlkem_alg_desc;
    return alg_find(a);
}
int kind_of(const std::string &a)
{
    const alg_desc *d = nc_cng_alg(a);
    return d ? (int)d->asym : (int)AK_NONE;
}
/* defaults and limits (NCRYPT_LENGTHS_PROPERTY): RSA as Windows 10's KSP reports them; DH/DSA from
 * bcrypt's limits with the KSP's 1024-bit default (not verified against Windows) */
struct nc_lengths { DWORD min, max, inc, def; };
nc_lengths lengths_of(int kind, int bits)
{
    switch (kind) {
    case AK_RSA: return { 512, 16384, 8, 1024 };
    case AK_DH: return { 512, 4096, 64, 1024 };
    case AK_DSA: return { 512, 3072, 64, 1024 };
    case AK_MLKEM: return { 512, 1024, 256, 768 };
    default: if (bits) return { (DWORD)bits, (DWORD)bits, 0, (DWORD)bits }; return { 160, 521, 0, 256 };
    }
}
/* the algorithm name of a key loaded from a PKCS#8/SPKI key; empty for key types the KSP does not
 * have (bug: anything not RSA/DSA/DH became "ECDSA", so Ed25519, X448, ML-DSA, SM2 or binary-curve
 * keys imported, and an SM2 signature went out as ECDSA). EC keys must be on a prime curve of the
 * curve table (named); RSA-PSS keys (restricted to PSS) are not the KSP's RSA. */
std::string alg_for(EVP_PKEY *pk, int kind_hint, bool generic)
{
    if (!pk) return "";
    if (mlkem_ps_from_pkey(pk)) return "ML-KEM";
    if (EVP_PKEY_get_base_id(pk) == EVP_PKEY_RSA) return "RSA";
    if (EVP_PKEY_get_base_id(pk) == EVP_PKEY_DSA) return "DSA";
    if (EVP_PKEY_get_base_id(pk) == EVP_PKEY_DH || EVP_PKEY_get_base_id(pk) == EVP_PKEY_DHX) return "DH";
    bool x25519 = EVP_PKEY_get_base_id(pk) == EVP_PKEY_X25519;
    if (!x25519 && EVP_PKEY_get_base_id(pk) != EVP_PKEY_EC) return "";   /* SM2 has its own id */
    int c = curve_from_pkey(pk);
    if (c < 0) return "";
    bool ecdh = kind_hint == AK_ECDH || x25519;
    if (generic || c > 2) return ecdh ? "ECDH" : "ECDSA";
    char b[24]; snprintf(b, sizeof b, "%s_P%d", ecdh ? "ECDH" : "ECDSA", curve_bits(c));
    return b;
}
/* the published bcrypt key object for an EVP key */
cng_akey *akey_of(EVP_PKEY *pk, const std::string &alg)
{
    cng_akey *a = akey_new();
    if (!a) return nullptr;
    EVP_PKEY_up_ref(pk);
    a->pk = pk; a->finalized = true;
    a->alg = alg;
    a->kind = kind_of(alg);
    const alg_desc *ad = nc_cng_alg(alg);
    a->generic = (a->kind == AK_ECDH || a->kind == AK_ECDSA) && ad && !ad->curve;
    if (a->kind == AK_MLKEM) {
        a->mlkem_set = mlkem_ps_from_pkey(pk);
        a->bits = a->mlkem_set;
        size_t dkl = 0;
        a->priv = EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PRIV_KEY, nullptr, 0, &dkl) == 1 && dkl > 0;
    } else if (a->kind == AK_ECDH || a->kind == AK_ECDSA) {
        a->curve = curve_from_pkey(pk);
        a->bits = a->curve >= 0 ? curve_bits(a->curve) : EVP_PKEY_get_bits(pk);
    } else a->bits = (a->kind == AK_RSA) ? ((EVP_PKEY_get_bits(pk) + 7) & ~7) : EVP_PKEY_get_bits(pk);
    BIGNUM *d = nullptr;
    if (a->kind == AK_MLKEM) { /* handled above */ }
    else if (EVP_PKEY_is_a(pk, "X25519")) { unsigned char raw[32]; size_t l = 32; a->priv = EVP_PKEY_get_raw_private_key(pk, raw, &l) == 1; OPENSSL_cleanse(raw, sizeof raw); }
    else a->priv = EVP_PKEY_get_bn_param(pk, a->kind == AK_RSA ? OSSL_PKEY_PARAM_RSA_D : OSSL_PKEY_PARAM_PRIV_KEY, &d);
    BN_clear_free(d);
    ERR_clear_error();
    if (!akey_publish(a)) { obj_put(a); return nullptr; }   /* the bcrypt functions take it as a key handle */
    return a;
}
/* an unfinalized key of algorithm alg */
cng_akey *akey_unfinalized(const std::string &alg)
{
    const alg_desc *d = nc_cng_alg(alg);
    cng_akey *a = akey_new();
    if (!a) return nullptr;
    a->alg = d->name; a->kind = d->asym;
    a->generic = (a->kind == AK_ECDH || a->kind == AK_ECDSA) && !d->curve;
    a->curve = d->curve ? curve_of_bits(d->curve) : -1;
    a->bits = a->curve >= 0 ? curve_bits(a->curve) :
              (d->cls == CLS_CIPHER && d->key_min) ? (int)d->key_min : (int)lengths_of(a->kind, 0).def;
    if (a->generic || a->kind == AK_MLKEM) a->bits = 0;
    if (!akey_publish(a)) { obj_put(a); return nullptr; }
    return a;
}

/* ---- persistence */
/* a key name folded for comparing and hashing: Windows' case-insensitive match is the Unicode
 * uppercase mapping (RtlUpcaseUnicodeChar), stored with ASCII lower case so ASCII names hash as before
 * (bug: host towlower in the "C" locale folded ASCII only, so "ÄKEY" and "äkey" were two keys) */
void *nc_upcase_slot = nullptr;
std::string fold_name(const std::string &n)
{
    auto upcase = (WCHAR (WINAPI *)(WCHAR))tt_cached_builtin(&nc_upcase_slot, "ntdll", "RtlUpcaseUnicodeChar");
    std::vector<WCHAR> w = cr::u2w(n);
    for (WCHAR &c : w) {
        if (c >= 0x80 && upcase) c = upcase(c);
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
    }
    return cr::w2u(w.data());
}
std::string nc_path(const std::string &name, bool machine)
{
    std::string l = fold_name(name);
    unsigned char h[32]; unsigned hl = 32;
    EVP_Digest(l.data(), l.size(), h, &hl, EVP_sha256(), NULL);
    static const char hx[] = "0123456789abcdef";
    std::string f;
    for (int i = 0; i < 20; i++) { f += hx[h[i] >> 4]; f += hx[h[i] & 15]; }
    return cr::key_dir("cng", machine) + "/" + f + ".key";
}
std::string nc_old_path(const std::string &name, bool machine) { return cr::key_dir("cng", machine) + "/" + cr::hex_name(name) + ".key"; }
bool file_exists(const std::string &p) { tt::KeepErrno keep_errno; struct stat st; return !stat(p.c_str(), &st); }
bool nc_exists(const std::string &name, bool machine) { return file_exists(nc_path(name, machine)) || file_exists(nc_old_path(name, machine)); }
struct nc_file {
    DWORD policy = 0, usage = NC_USAGE_ALL, keyspec = 0, flags = 0;   /* flags: 1 private */
    std::string alg, name;
    std::shared_ptr<tt::TryBuf> cert;
    EVP_PKEY *pk = nullptr;
    ~nc_file() { if (pk) EVP_PKEY_free(pk); }
};
/* TNK2: "TNK2", export policy, usage, legacy key spec, flags, algorithm, name, certificate, then the
 * key (PKCS#8 for private keys, SubjectPublicKeyInfo for public ones) sealed with the prefix's DPAPI
 * key, everything before it as the seal's additional data: an edited header (export policy, name,
 * algorithm) fails to open (bug: only the private key was sealed; the policy was plain text) */
const char NC_FILE_MAGIC[4] = { 'T', 'N', 'K', '2' };
/* writes f to path atomically: a temp file of a unique name, fsync, rename (bug: a fixed "<path>.tmp"
 * opened with O_TRUNC let two writers interleave into one file, and nothing was synced) */
bool write_atomic(const std::string &path, const void *data, size_t len)
{
    tt::KeepErrno keep_errno;
    unsigned char rnd[8];
    if (!tt_getrandom_full(rnd, sizeof rnd)) return false;
    char suffix[48];
    snprintf(suffix, sizeof suffix, ".%d.%02x%02x%02x%02x%02x%02x%02x%02x.tmp", (int)getpid(), rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7]);
    std::string tmp = path + suffix;
    int fd;
    do { fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    bool ok = true;
    for (size_t o = 0; ok && o < len;) {
        ssize_t w = write(fd, (const BYTE *)data + o, len - o);
        if (w > 0) o += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else ok = false;
    }
    if (ok) {
        int sr;
        do { sr = fsync(fd); } while (sr < 0 && errno == EINTR);
        if (sr < 0) ok = false;
    }
    if (close(fd)) ok = false;
    if (!ok || rename(tmp.c_str(), path.c_str())) { unlink(tmp.c_str()); return false; }
    std::string dir = path.substr(0, path.rfind('/'));
    int dfd;
    do { dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (dfd < 0 && errno == EINTR);
    if (dfd >= 0) { while (fsync(dfd) < 0 && errno == EINTR) {} close(dfd); }   /* the rename itself */
    return true;
}
bool nc_write(const std::string &path, nc_key *k)
{
    tt::TryBuf f;
    std::vector<BYTE> plain, key;
    auto put32 = [&](DWORD v) -> bool { return f.append(&v, 4); };
    auto putb = [&](const void *d, size_t n) -> bool {
        if (n > (size_t)UINT32_MAX) return false;
        return put32((DWORD)n) && (!n || f.append(d, n));
    };
    if (!f.append(NC_FILE_MAGIC, 4)) return false;
    bool priv = k->k->priv;
    if (priv) {
        PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(k->k->pk);
        unsigned char *der = NULL; int l = p8 ? i2d_PKCS8_PRIV_KEY_INFO(p8, &der) : 0;
        PKCS8_PRIV_KEY_INFO_free(p8);
        if (l <= 0) return false;
        plain.assign(der, der + l);
        OPENSSL_cleanse(der, (size_t)l); OPENSSL_free(der);
    } else if (!cr::spki_of_pkey(k->k->pk, plain)) return false;
    if (!put32(k->export_policy) || !put32(k->usage) || !put32(k->keyspec) || !put32(priv ? 1 : 0) ||
        !putb(k->alg.data(), k->alg.size()) || !putb(k->name.data(), k->name.size()) ||
        !putb(k->cert ? k->cert->data() : nullptr, k->cert ? k->cert->size() : 0) ||
        f.size() > (size_t)INT_MAX) {
        OPENSSL_cleanse(plain.data(), plain.size());
        return false;
    }
    bool ok = cr::dpapi_seal(plain.data(), plain.size(), key, reinterpret_cast<const BYTE *>(f.data()), f.size());
    OPENSSL_cleanse(plain.data(), plain.size());
    if (!ok || !putb(key.data(), key.size())) return false;
    return write_atomic(path, f.data(), f.size());
}
bool read_file(const std::string &path, tt::TryBuf &f)
{
    tt::KeepErrno keep_errno;
    f = tt::TryBuf{};
    int fd = tt_open_regular_ro(path.c_str());
    if (fd < 0) return false;
    BYTE buf[2048]; ssize_t r = 0;
    while ((r = tt_read_some_fd(fd, buf, sizeof buf)) > 0) {
        if (!f.append(buf, (size_t)r)) { close(fd); f = tt::TryBuf{}; return false; }
    }
    close(fd);
    return r >= 0;
}
/* whether a loaded key is what the file says it is: the algorithm (kind, and the curve of a named
 * one) must fit the key material (bug: a DSA key labelled ECDSA_P256 opened and signed) */
bool alg_fits(EVP_PKEY *pk, const std::string &alg)
{
    const alg_desc *d = nc_cng_alg(alg);
    if (!d) return false;
    std::string a = alg_for(pk, d->asym, !d->curve);
    return !a.empty() && !strcasecmp(a.c_str(), d->name);
}
/* parses and authenticates a TNK2 file; with_key: also decodes the key */
bool nc_parse(const tt::TryBuf &f, nc_file *o, bool with_key)
{
    size_t p = 4;
    const BYTE *fp = (const BYTE *)f.data();
    if (f.size() < 4 || memcmp(fp, NC_FILE_MAGIC, 4)) return false;
    auto get32 = [&](DWORD *v) { if (f.size() - p < 4) return false; memcpy(v, fp + p, 4); p += 4; return true; };
    auto getb = [&](const BYTE **d, DWORD *n) { if (!get32(n) || f.size() - p < *n) return false; *d = fp + p; p += *n; return true; };
    const BYTE *a, *nm, *c, *key; DWORD al, nl, cl, kl;
    if (!get32(&o->policy) || !get32(&o->usage) || !get32(&o->keyspec) || !get32(&o->flags) || !getb(&a, &al) || !getb(&nm, &nl) ||
        !getb(&c, &cl)) return false;
    size_t hdr = p;   /* the authenticated header */
    if (!getb(&key, &kl) || p != f.size()) return false;
    o->alg.assign((const char *)a, al); o->name.assign((const char *)nm, nl);
    if (cl) {
        o->cert = tt::try_make_shared<tt::TryBuf>();
        if (!o->cert || !o->cert->append(c, cl)) return false;
    } else o->cert.reset();
    if (!nc_cng_alg(o->alg) || !kind_of(o->alg) || (o->flags & ~1u)) return false;
    std::vector<BYTE> der;
    if (!cr::dpapi_open(key, kl, der, fp, hdr)) return false;
    if (with_key) {
        const unsigned char *q = der.data();
        if (o->flags & 1) {
            PKCS8_PRIV_KEY_INFO *p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &q, (long)der.size());
            o->pk = p8 ? EVP_PKCS82PKEY(p8) : nullptr;
            PKCS8_PRIV_KEY_INFO_free(p8);
        } else o->pk = d2i_PUBKEY(NULL, &q, (long)der.size());
        if (o->pk && !alg_fits(o->pk, o->alg)) { EVP_PKEY_free(o->pk); o->pk = nullptr; }
    }
    OPENSSL_cleanse(der.data(), der.size());
    ERR_clear_error();
    return !with_key || o->pk != nullptr;
}
bool nc_persist(nc_key *k)
{
    tt::KeepErrno keep_errno;
    if (k->name.empty()) return true;
    if (!nc_write(nc_path(k->name, k->machine), k)) return false;
    unlink(nc_old_path(k->name, k->machine).c_str());   /* an old-format file of the same key */
    return true;
}
nc_key *nc_load(const std::string &name, bool machine, nc_prov *prov)
{
    nc_file f;
    tt::TryBuf raw;
    if (read_file(nc_path(name, machine), raw)) {
        /* the file of that name must hold that name (bug: a file claiming another name opened as it) */
        if (!nc_parse(raw, &f, true) || fold_name(f.name) != fold_name(name)) return nullptr;
    } else {
        DWORD hdr = 0;   /* the old format: export policy, algorithm kind and legacy key spec in the header */
        if (!(f.pk = cr::pkey_load_file(nc_old_path(name, machine), &hdr))) return nullptr;
        f.policy = hdr & 0xFFFF; f.keyspec = (hdr >> 20) & 0xF; f.name = name; f.flags = 1;
        f.alg = alg_for(f.pk, (int)((hdr >> 16) & 0xF), false);
        if (f.alg.empty()) return nullptr;
    }
    nc_key *k = new (std::nothrow) nc_key();
    if (!k) return nullptr;
    k->prov = nc_prov_ref(prov);
    k->name = f.name; k->machine = machine; k->finalized = true;
    k->export_policy = f.policy; k->usage = f.usage; k->keyspec = f.keyspec; k->cert = f.cert;
    k->alg = f.alg;
    k->k = akey_of(f.pk, k->alg);
    if (!k->k) { nc_put(k); return nullptr; }
    return k;
}
LONG put_prop(const void *v, DWORD n, BYTE *out, DWORD cb, DWORD *res)
{
    *res = n;
    if (!out) return 0;
    if (cb < n) return NTE_BUFFER_TOO_SMALL__;
    if (n && !tt_mem_writable(out, n)) return NTE_INVALID_PARAMETER__;
    if (n) memcpy(out, v, n);
    return 0;
}
LONG put_wprop(const std::string &s, BYTE *out, DWORD cb, DWORD *res) { std::vector<WCHAR> w = cr::u2w(s); return put_prop(w.data(), (DWORD)w.size() * 2, out, cb, res); }
DWORD wbytes(const std::vector<WCHAR> &w) { return (DWORD)w.size() * 2; }
} // namespace

namespace cr {
bool ncrypt_is_key(ULONG_PTR h) { nc_ref<nc_key> k(as_nckey(h)); return (bool)k; }
EVP_PKEY *ncrypt_key_pkey(ULONG_PTR h)
{
    nc_ref<nc_key> k(as_nckey(h));
    if (!k || !k->finalized || !k->k->pk) return nullptr;
    EVP_PKEY_up_ref(k->k->pk);
    return k->k->pk;
}
ULONG_PTR ncrypt_open_key(const WCHAR *provider, const WCHAR *name, DWORD keyspec, DWORD flags, DWORD *err)
{
    (void)keyspec;
    if (provider && *provider && cr::w2u(provider) != KSP) { *err = (DWORD)NTE_DEVICE_NOT_FOUND__; return 0; }
    if (!name) { *err = (DWORD)NTE_BAD_KEYSET___; return 0; }
    nc_prov *p = nc_prov_new();
    if (!p) { *err = (DWORD)NTE_NO_MEMORY__; return 0; }
    nc_key *k = nc_load(cr::w2u(name), flags & NCRYPT_MACHINE_KEY, p);
    nc_close((ULONG_PTR)p);   /* the key keeps its own reference */
    if (!k) { *err = (DWORD)NTE_BAD_KEYSET___; return 0; }
    if (!nc_register(k)) { nc_put(k); *err = (DWORD)NTE_NO_MEMORY__; return 0; }
    return (ULONG_PTR)k;
}
bool ncrypt_store_pkey(const WCHAR *provider, const WCHAR *name, EVP_PKEY *pk, bool machine, bool exportable, DWORD *err)
{
    if (provider && *provider && cr::w2u(provider) != KSP) { *err = (DWORD)NTE_DEVICE_NOT_FOUND__; return false; }
    nc_key k;
    k.name = cr::w2u(name); k.machine = machine; k.alg = alg_for(pk, AK_ECDSA, false); k.finalized = true;
    if (k.alg.empty()) { *err = (DWORD)NTE_NOT_SUPPORTED__; return false; }
    k.export_policy = exportable ? NC_ALLOW_EXPORT | NC_ALLOW_PLAINTEXT_EXPORT : 0;
    k.k = akey_of(pk, k.alg);
    if (!k.k) { *err = (DWORD)NTE_NO_MEMORY__; return false; }
    if (!nc_persist(&k)) { *err = (DWORD)NTE_PERM___; return false; }
    return true;
}
}

namespace {
struct NcNotifyReg;
static NcNotifyReg *g_nc_notify_retired = nullptr;
static WINAPI __attribute__((noinline, cold)) void nc_notify_drain_retired_slow(void);
static inline void nc_notify_drain_retired(void)
{
    if (__builtin_expect(__atomic_load_n(&g_nc_notify_retired, __ATOMIC_ACQUIRE) != nullptr, 0))
        nc_notify_drain_retired_slow();
}
}

static WINAPI LONG tt_NCryptOpenStorageProvider(ULONG_PTR *out, const WCHAR *name, DWORD flags)
{
    nc_notify_drain_retired();
    if (!out || !tt_mem_writable(out, sizeof(ULONG_PTR))) return NTE_INVALID_PARAMETER__;
    ULONG_PTR z = 0; if (!tt_poke_copy(out, &z, sizeof z)) return NTE_INVALID_PARAMETER__;
    std::string n = KSP;
    if (name) {
        std::u16string tmp;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, tmp, false, &oom)) return oom ? NTE_NO_MEMORY__ : NTE_INVALID_PARAMETER__;
        if (!tmp.empty()) n = cr::w2u((const WCHAR *)tmp.c_str());
    }
    bool is_pcp = !strcasecmp(n.c_str(), PCP);
    if (strcasecmp(n.c_str(), KSP) && !is_pcp) {
        if (tt_debug) TT_TRACE("NCryptOpenStorageProvider(%s): not found\n", n.c_str());
        if (!strcasecmp(n.c_str(), "Microsoft Smart Card Key Storage Provider"))
            return NTE_DEVICE_NOT_FOUND__;
        return (LONG)0xC0000225 /* STATUS_NOT_FOUND */;
    }
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    // shortcut: Microsoft Platform Crypto Provider is a lightweight Proton-matching stub (no /dev/tpmrm0 TPM 2.0 backend yet); replace with real /dev/tpmrm0 backend only if an app/game requires hardware TPM 2.0 attestation/quotes.
    nc_prov *np = new (std::nothrow) nc_prov(is_pcp);
    if (!np) return NTE_NO_MEMORY__;
    return nc_publish_out(np, out);
}
static WINAPI LONG tt_NCryptFreeObject(ULONG_PTR h)
{
    LONG r = nc_close(h) ? 0 : NTE_INVALID_HANDLE__;
    nc_notify_drain_retired();
    return r;
}
static WINAPI LONG tt_NCryptIsKeyHandle(ULONG_PTR h) { nc_ref<nc_key> k(as_nckey(h)); return k ? TRUE : FALSE; }
static WINAPI LONG tt_NCryptFreeBuffer(void *p) { if (p) tt_heap_free(p); return 0; }
static WINAPI LONG tt_NCryptIsAlgSupported(ULONG_PTR prov, const WCHAR *alg, DWORD flags)
{
    nc_ref<nc_prov> p(as_ncprov(prov));
    if (!p) return NTE_INVALID_HANDLE__;
    if (!alg) return RPC_NULL_REF;
    std::u16string aw;
    bool oom = false;
    if (!tt_peek_guest_wstr(alg, aw, false, &oom)) return oom ? NTE_NO_MEMORY__ : NTE_INVALID_PARAMETER__;
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    return nc_alg_find((const WCHAR *)aw.c_str()) ? 0 : NTE_NOT_SUPPORTED__;
}
static WINAPI LONG tt_NCryptCreatePersistedKey(ULONG_PTR prov, ULONG_PTR *out, const WCHAR *alg, const WCHAR *name, DWORD keyspec, DWORD flags)
{
    nc_notify_drain_retired();
    nc_ref<nc_prov> p(as_ncprov(prov));
    if (!p) return NTE_INVALID_HANDLE__;
    if (!out || !alg) return RPC_NULL_REF;
    if (!tt_mem_writable(out, sizeof(ULONG_PTR))) return NTE_INVALID_PARAMETER__;
    ULONG_PTR z = 0; if (!tt_poke_copy(out, &z, sizeof z)) return NTE_INVALID_PARAMETER__;
    if (flags & ~(NCRYPT_SILENT | NCRYPT_MACHINE_KEY | NCRYPT_OVERWRITE)) return NTE_BAD_FLAGS__;
    std::u16string aw;
    bool oom = false;
    if (!tt_peek_guest_wstr(alg, aw, false, &oom)) return oom ? NTE_NO_MEMORY__ : NTE_INVALID_PARAMETER__;
    const nc_alg *a = nc_alg_find((const WCHAR *)aw.c_str());
    if (!a) return NTE_NOT_SUPPORTED__;   /* symmetric keys (AES, 3DES) are not stored by this KSP */
    const alg_desc *cd = nc_cng_alg(a->name);
    if (!cd) return NTE_NOT_SUPPORTED__;
    if (p->is_pcp) {
        tt::KeepErrno keep_errno;
        struct stat tst{};
        if (stat("/dev/tpmrm0", &tst) == 0) return NTE_DEVICE_NOT_READY__;
        return NTE_NOT_SUPPORTED__;
    }
    std::string n;
    if (name) {
        std::u16string nw;
        bool noom = false;
        if (!tt_peek_guest_wstr(name, nw, false, &noom)) return noom ? NTE_NO_MEMORY__ : NTE_INVALID_PARAMETER__;
        if (!nw.empty()) n = cr::w2u((const WCHAR *)nw.c_str());
    }
    bool machine = flags & NCRYPT_MACHINE_KEY;
    if (!n.empty() && !(flags & NCRYPT_OVERWRITE) && nc_exists(n, machine)) return NTE_EXISTS___;
    nc_key *k = new (std::nothrow) nc_key();
    if (!k) return NTE_NO_MEMORY__;
    k->prov = nc_prov_ref(p.get());
    k->alg = cd->name; k->name = n; k->machine = machine; k->keyspec = keyspec;
    k->k = akey_unfinalized(k->alg);
    if (!k->k) { nc_put(k); return NTE_NO_MEMORY__; }
    return nc_publish_out(k, out);
}
static WINAPI LONG tt_NCryptFinalizeKey(ULONG_PTR h, DWORD flags)
{
    nc_ref<nc_key> k(as_nckey(h));
    if (!k) return NTE_INVALID_HANDLE__;
    if (flags & ~(NCRYPT_SILENT | NCRYPT_NO_KEY_VALIDATION | NCRYPT_WRITE_KEY_TO_LEGACY_STORE)) return NTE_BAD_FLAGS__;
    tt::SysvScopedLock l(k->lock);
    if (k->finalized) return NTE_INVALID_HANDLE__;   /* as Windows: a second NCryptFinalizeKey */
    cng_akey *a = k->k;
    if (!a->finalized) {
        tt::SysvScopedLock la(a->lock);
        if ((a->kind == AK_ECDH || a->kind == AK_ECDSA) && a->curve < 0) return NTE_INVALID_PARAMETER__;   /* generic ECC without ECCCurveName */
        NTSTATUS_ st = finalize_pair(a);
        if (st) return st == ST_INTERNAL_ERROR ? NTE_FAIL__ : nt2nte(st);
    }
    /* imported with NCRYPT_DO_NOT_FINALIZE: the key exists, its properties are set now */
    if (!k->name.empty() && !nc_persist(k.get())) return NTE_PERM___;
    k->finalized = true;
    tt_set_last_error(0);
    return 0;
}
static WINAPI LONG tt_NCryptOpenKey(ULONG_PTR prov, ULONG_PTR *out, const WCHAR *name, DWORD keyspec, DWORD flags)
{
    nc_notify_drain_retired();
    (void)keyspec;
    if (!prov && (!out || !name)) return NTE_INVALID_PARAMETER__;
    nc_ref<nc_prov> p(as_ncprov(prov));
    if (!p) return NTE_INVALID_HANDLE__;
    if (!out || !name) return RPC_NULL_REF;
    if (!tt_mem_writable(out, sizeof *out)) return NTE_INVALID_PARAMETER__;
    std::u16string nw;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, nw, false, &oom)) return oom ? NTE_NO_MEMORY__ : NTE_INVALID_PARAMETER__;
    ULONG_PTR z = 0; if (!tt_poke_copy(out, &z, sizeof z)) return NTE_INVALID_PARAMETER__;
    if (flags & ~(NCRYPT_SILENT | NCRYPT_MACHINE_KEY)) return NTE_BAD_FLAGS__;
    if (p->is_pcp) return NTE_BAD_KEYSET___;   /* PCP stub: no persisted hardware TPM keys */
    nc_key *k = nc_load(cr::w2u((const WCHAR *)nw.c_str()), flags & NCRYPT_MACHINE_KEY, p.get());
    if (!k) return NTE_BAD_KEYSET___;
    return nc_publish_out(k, out);
}
static WINAPI LONG tt_NCryptDeleteKey(ULONG_PTR h, DWORD flags)
{
    nc_notify_drain_retired();
    nc_ref<nc_key> k(as_nckey(h));
    if (!k) return NTE_INVALID_HANDLE__;
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    /* an unfinalized key owns no file yet: a key created with NCRYPT_OVERWRITE_KEY_FLAG over a stored
     * name leaves the stored key alone (bug: it was deleted) */
    bool stored;
    { tt::SysvScopedLock l(k->lock); stored = k->finalized; }
    if (stored && !k->name.empty()) {
        tt::KeepErrno keep_errno;
        unlink(nc_path(k->name, k->machine).c_str());
        unlink(nc_old_path(k->name, k->machine).c_str());
    }
    nc_close(h);   /* the handle goes away too (a second NCryptDeleteKey/FreeObject fails) */
    return 0;
}
/* ---- properties ---- */
namespace {
bool pn(const WCHAR *p, const char *n) { return wieq(p, n); }
/* Probe /dev/tpmrm0 for live TPM 2.0 readiness (TPM2_GetCapability TPM2_PT_FAMILY_INDICATOR) */
bool pcp_probe_tpmrm0(bool *present_out)
{
    tt::KeepErrno keep_errno;
    struct stat st{};
    bool dev_exists = (stat("/dev/tpmrm0", &st) == 0);
    if (present_out) *present_out = dev_exists;
    if (!dev_exists) return false;
    int fd = -1;
    do { fd = open("/dev/tpmrm0", O_RDWR | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    static const BYTE cmd[22] = {
        0x80, 0x01,             /* TPM_ST_NO_SESSIONS */
        0x00, 0x00, 0x00, 0x16, /* commandSize = 22 */
        0x00, 0x00, 0x01, 0x7A, /* TPM_CC_GetCapability */
        0x00, 0x00, 0x00, 0x06, /* TPM_CAP_TPM_PROPERTIES */
        0x00, 0x00, 0x01, 0x00, /* TPM_PT_FAMILY_INDICATOR */
        0x00, 0x00, 0x00, 0x01  /* propertyCount = 1 */
    };
    ssize_t w = -1;
    do { w = write(fd, cmd, sizeof cmd); } while (w < 0 && errno == EINTR);
    bool ok = false;
    if (w == (ssize_t)sizeof cmd) {
        struct timespec ts0{}, ts1{};
        clock_gettime(CLOCK_MONOTONIC, &ts0);
        int64_t deadline_ms = (int64_t)ts0.tv_sec * 1000 + ts0.tv_nsec / 1000000 + 200;
        struct pollfd pfd = { fd, POLLIN, 0 };
        int pr = 0;
        for (;;) {
            clock_gettime(CLOCK_MONOTONIC, &ts1);
            int64_t rem = deadline_ms - ((int64_t)ts1.tv_sec * 1000 + ts1.tv_nsec / 1000000);
            if (rem <= 0) { pr = 0; break; }
            pr = poll(&pfd, 1, (int)rem);
            if (pr < 0 && errno == EINTR) continue;
            break;
        }
        if (pr > 0 && (pfd.revents & POLLIN)) {
            BYTE resp[64] = {};
            ssize_t r = -1;
            do { r = read(fd, resp, sizeof resp); } while (r < 0 && errno == EINTR);
            if (r >= 10 && resp[6] == 0 && resp[7] == 0 && resp[8] == 0 && resp[9] == 0) ok = true;
        }
    }
    close(fd);
    return ok;
}

LONG provider_property(const nc_prov *p, const WCHAR *prop, BYTE *out, DWORD cb, DWORD *res)
{
    if (pn(prop, "Name")) return put_wprop(p->is_pcp ? PCP : KSP, out, cb, res);
    if (pn(prop, "Impl Type")) {
        DWORD v = p->is_pcp ? 1 /* NCRYPT_IMPL_HARDWARE_FLAG */ : 2 /* NCRYPT_IMPL_SOFTWARE_FLAG */;
        return put_prop(&v, 4, out, cb, res);
    }
    if (pn(prop, "Max Name Length")) { DWORD v = 512; return put_prop(&v, 4, out, cb, res); }   /* NCRYPT_MAX_KEY_NAME_LENGTH */
    if (pn(prop, "Version")) { DWORD v = 0x00010000; return put_prop(&v, 4, out, cb, res); }
    if (pn(prop, "Security Descr Support")) { DWORD v = 1; return put_prop(&v, 4, out, cb, res); }
    if (pn(prop, "Use Context")) return NTE_NOT_FOUND__;
    if (p->is_pcp && (pn(prop, "PCP_TPM_VERSION") || pn(prop, "PCP_PLATFORM_TYPE") || pn(prop, "PCP_PROVIDER_VERSION"))) {
        bool dev_present = false;
        bool ready = pcp_probe_tpmrm0(&dev_present);
        if (pn(prop, "PCP_TPM_VERSION")) {
            if (ready) return put_wprop("2.0", out, cb, res);
            return NTE_DEVICE_NOT_READY__;
        }
        if (ready) {
            if (pn(prop, "PCP_PLATFORM_TYPE")) return put_wprop("TPM 2.0", out, cb, res);
            if (pn(prop, "PCP_PROVIDER_VERSION")) { DWORD v = 1; return put_prop(&v, 4, out, cb, res); }
        } else if (dev_present) {
            return NTE_DEVICE_NOT_READY__;
        }
    }
    return NTE_NOT_SUPPORTED__;
}
DWORD sig_bytes(cng_akey *a)
{
    if (a->finalized) return sig_len(a);
    if (a->kind == AK_RSA) return ec_bytes(a->bits);
    if (a->kind == AK_ECDSA) return a->curve >= 0 ? 2 * ec_bytes(curve_bits(a->curve)) : 0;
    if (a->kind == AK_DSA) return a->bits <= 1024 ? 40 : 64;
    return 0;
}
LONG key_property(nc_key *k, const WCHAR *prop, BYTE *out, DWORD cb, DWORD *res)
{
    if (pn(prop, "Provider Handle")) {
        ULONG_PTR ph = (ULONG_PTR)k->prov;
        *res = sizeof ph;
        if (!out) return 0;
        if (cb < sizeof ph) return NTE_BUFFER_TOO_SMALL__;
        if (!tt_mem_writable(out, sizeof ph)) return NTE_INVALID_PARAMETER__;
        /* the key's provider, one more handle reference for the caller to free (as .NET does) */
        {
            tt::SysvScopedWrLock l(nc_lock);
            if (!nc_handles->count(k->prov)) {
                if (!tt::try_hash_insert_probe(*nc_handles)) return NTE_NO_MEMORY__;
                k->prov->handles = 0;
                nc_handles->insert(k->prov);
            }
            nc_prov_ref(k->prov);
            k->prov->handles++;
        }
        if (!tt_poke_copy(out, &ph, sizeof ph)) {
            nc_close(ph);
            return NTE_INVALID_PARAMETER__;
        }
        return 0;
    }
    if (pn(prop, "UI Policy")) {
        bool has_ui = false;
        DWORD ui_version = 0, ui_flags = 0;
        std::vector<WCHAR> ui_title, ui_friendly, ui_desc;
        {
            tt::SysvScopedLock lk(k->lock);
            has_ui = k->has_ui;
            if (has_ui) {
                ui_version = k->ui_version; ui_flags = k->ui_flags;
                ui_title = k->ui_title; ui_friendly = k->ui_friendly; ui_desc = k->ui_desc;
            }
        }
        if (!has_ui) return NTE_NOT_FOUND__;
        DWORD n = sizeof(nc_ui_policy) + wbytes(ui_title) + wbytes(ui_friendly) + wbytes(ui_desc);
        *res = n;
        if (!out) return 0;
        if (cb < n) return NTE_BUFFER_TOO_SMALL__;
        if (!tt_mem_writable(out, n)) return NTE_INVALID_PARAMETER__;
        nc_ui_policy u = { ui_version, ui_flags, nullptr, nullptr, nullptr };
        BYTE *s = out + sizeof u;
        auto str = [&](const std::vector<WCHAR> &w, const WCHAR **dst) { memcpy(s, w.data(), wbytes(w)); *dst = (const WCHAR *)s; s += wbytes(w); };
        str(ui_title, &u.title); str(ui_friendly, &u.friendly); str(ui_desc, &u.desc);
        memcpy(out, &u, sizeof u);
        return 0;
    }
    if (pn(prop, "Unique Name") || pn(prop, "Modified")) {
        std::string name;
        bool machine = false;
        {
            tt::SysvScopedLock lk(k->lock);
            name = k->name; machine = k->machine;
        }
        if (pn(prop, "Unique Name")) {
            if (name.empty()) return NTE_NOT_SUPPORTED__;
            std::string p = nc_path(name, machine);
            if (!file_exists(p) && file_exists(nc_old_path(name, machine))) p = nc_old_path(name, machine);
            return put_wprop(p.substr(p.rfind('/') + 1), out, cb, res);
        }
        struct stat st;
        {
            tt::KeepErrno keep_errno;
            if (name.empty() || (stat(nc_path(name, machine).c_str(), &st) && stat(nc_old_path(name, machine).c_str(), &st))) return NTE_NOT_FOUND__;
        }
        uint64_t ft = tt_unix_timespec_to_ft100(st.st_mtim);
        return put_prop(&ft, 8, out, cb, res);
    }
    std::vector<BYTE> staged;
    auto stage_bytes = [&](const void *v, size_t n) -> LONG {
        staged.assign((const BYTE *)v, (const BYTE *)v + n);
        return 0;
    };
    auto stage_wstr = [&](const std::string &s) -> LONG {
        std::vector<WCHAR> w = cr::u2w(s);
        return stage_bytes(w.data(), w.size() * 2);
    };
    LONG status = NTE_NOT_SUPPORTED__;
    std::shared_ptr<tt::TryBuf> staged_blob;
    {
        cng_akey *a = k->k;
        tt::SysvScopedLock lk(k->lock);    /* the properties SetProperty changes */
        tt::SysvScopedLock la(a->lock);
        int kind = a->kind;
        if (kind != AK_RSA && kind != AK_DH && kind != AK_DSA && a->curve < 0 && a->pk) a->curve = curve_from_pkey(a->pk);
        DWORD v;
        if (pn(prop, "Algorithm Name")) status = stage_wstr(k->alg);
        else if (pn(prop, "Algorithm Group"))
            status = stage_wstr(kind == AK_RSA ? "RSA" : kind == AK_ECDSA ? "ECDSA" : kind == AK_ECDH ? "ECDH" : kind == AK_DH ? "DH" : kind == AK_DSA ? "DSA" : k->alg);
        else if (pn(prop, "Length") || pn(prop, "PublicKeyLength")) {
            if (!a->bits) status = NTE_NOT_FOUND__;   /* generic ECC before its curve */
            else { v = (DWORD)a->bits; status = stage_bytes(&v, 4); }
        } else if (pn(prop, "Lengths")) {
            if (kind == AK_NONE) {
                const alg_desc *d = alg_find(k->alg);
                if (!d || d->cls != CLS_CIPHER) status = NTE_NOT_SUPPORTED__;
                else { nc_lengths l = { d->key_min, d->key_max, d->key_inc, d->key_min }; status = stage_bytes(&l, 16); }
            } else {
                nc_lengths l = lengths_of(kind, a->curve >= 0 && !a->generic ? a->bits : 0);
                status = stage_bytes(&l, 16);
            }
        } else if (pn(prop, "Block Length")) {
            if (kind == AK_NONE) {
                const alg_desc *d = alg_find(k->alg);
                if (!d || d->cls != CLS_CIPHER || !d->block) status = NTE_NOT_SUPPORTED__;
                else { v = d->block; status = stage_bytes(&v, 4); }
            } else if (kind != AK_RSA) status = NTE_NOT_SUPPORTED__;
            else { v = ec_bytes(a->bits); status = stage_bytes(&v, 4); }
        } else if (pn(prop, "SignatureLength")) {
            if (kind == AK_ECDH || kind == AK_DH || !(v = sig_bytes(a))) status = NTE_NOT_SUPPORTED__;
            else status = stage_bytes(&v, 4);
        } else if (pn(prop, "Export Policy")) status = stage_bytes(&k->export_policy, 4);
        else if (pn(prop, "Key Usage")) status = stage_bytes(&k->usage, 4);
        else if (pn(prop, "Key Type")) { v = k->machine ? 1 /* NCRYPT_MACHINE_KEY */ : 0; status = stage_bytes(&v, 4); }
        else if (pn(prop, "Name")) { if (k->name.empty()) status = NTE_NOT_SUPPORTED__; else status = stage_wstr(k->name); }
        else if (pn(prop, "Legacy KeySpec")) { v = k->keyspec; status = stage_bytes(&v, 4); }
        else if (pn(prop, "ECCCurveName")) {
            if (kind != AK_ECDH && kind != AK_ECDSA) status = NTE_NOT_SUPPORTED__;
            else if (a->curve < 0) status = NTE_NOT_FOUND__;
            else status = stage_wstr(curves[a->curve].win);
        } else if (pn(prop, "ParameterSetName")) {
            if (kind != AK_MLKEM) status = NTE_NOT_SUPPORTED__;
            else if (!a->mlkem_set) status = NTE_NOT_FOUND__;
            else status = stage_wstr(mlkem_ps_name(a->mlkem_set));
        } else if (kind == AK_MLKEM && pn(prop, "SharedSecretLength")) {
            v = 32u; status = stage_bytes(&v, 4);
        } else if (kind == AK_MLKEM && pn(prop, "CipherTextLength") && a->mlkem_set) {
            v = mlkem_ct_bytes(a->mlkem_set); status = stage_bytes(&v, 4);
        } else if (kind == AK_MLKEM && pn(prop, "EncapsulationKeyLength") && a->mlkem_set) {
            v = mlkem_ek_bytes(a->mlkem_set); status = stage_bytes(&v, 4);
        } else if (kind == AK_MLKEM && pn(prop, "DecapsulationKeyLength") && a->mlkem_set) {
            v = mlkem_dk_bytes(a->mlkem_set); status = stage_bytes(&v, 4);
        } else if ((pn(prop, "DHParameters") && kind == AK_DH) || (pn(prop, "DSAParameters") && kind == AK_DSA)) {
            if (!a->pk && !a->params) status = NTE_NOT_FOUND__;
            else {
                ULONG r = 0;
                NTSTATUS_ st = put_ffc_params(a, nullptr, 0, &r);
                if (!st) {
                    if (!tt::try_vec_grow(staged, r)) {
                        status = NTE_NO_MEMORY__;
                    } else {
                        staged.resize(r);
                        st = put_ffc_params(a, staged.data(), r, &r);
                        status = nt2nte(st);
                    }
                } else {
                    status = nt2nte(st);
                }
            }
        } else if (pn(prop, "HWND Handle")) { if (!k->has_hwnd) status = NTE_NOT_FOUND__; else status = stage_bytes(&k->hwnd, sizeof k->hwnd); }
        else if (pn(prop, "Use Context")) {
            if (!k->has_use_context || !k->use_context) status = NTE_NOT_FOUND__;
            else { staged_blob = k->use_context; status = 0; }
        }
        else if (pn(prop, "SmartCardKeyCertificate")) {
            if (!k->cert || !k->cert->size()) status = NTE_NOT_FOUND__;
            else { staged_blob = k->cert; status = 0; }
        }
    }
    if (status) return status;
    if (staged_blob) return put_prop(staged_blob->data(), (DWORD)staged_blob->size(), out, cb, res);
    return put_prop(staged.data(), (DWORD)staged.size(), out, cb, res);
}
} // namespace
static WINAPI LONG tt_NCryptGetProperty(ULONG_PTR h, const WCHAR *prop, BYTE *out, DWORD cb, DWORD *res, DWORD flags)
{
    nc_ref<nc_prov> p(as_ncprov(h));
    nc_ref<nc_key> k(p ? nullptr : as_nckey(h));
    if (!p && !k) { nc_ref<nc_secret> s(nc_get_sysv<nc_secret>(h, NC_SECRET_MAGIC)); return s ? NTE_NOT_SUPPORTED__ : NTE_INVALID_HANDLE__; }
    /* provider properties are answered in-process (NTE_INVALID_PARAMETER, *pcbResult zeroed); key ones go through RPC */
    if (p) { if (!prop || !res || !tt_mem_writable(res, sizeof *res)) return NTE_INVALID_PARAMETER__; }
    else { if (!prop || !res) return RPC_NULL_REF; if (!tt_mem_writable(res, sizeof *res)) return NTE_INVALID_PARAMETER__; }
    *res = 0;   /* a key property that fails (NTE_NOT_SUPPORTED) reports 0 bytes too (Win11 26100) */
    std::u16string pbuf;
    bool oom = false;
    if (!tt_peek_guest_wstr(prop, pbuf, false, &oom)) return oom ? NTE_NO_MEMORY__ : NTE_INVALID_PARAMETER__;
    const WCHAR *pname = (const WCHAR *)pbuf.c_str();
    if (flags & ~(NCRYPT_SILENT | NCRYPT_PERSIST_ONLY | NC_SECURITY_INFO)) return NTE_BAD_FLAGS__;
    if (pn(pname, "Security Descr")) {
        if (p) return NTE_NOT_SUPPORTED__;
        /* the security information to return is in the flags; key files are the user's (mode 0600) */
        if (!(flags & NC_SECURITY_INFO)) return NTE_BAD_FLAGS__;
        if (k->name.empty()) return NTE_NOT_SUPPORTED__;
        static const char sddl[] = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)";
        static void *s_conv;
        auto conv = (BOOL (WINAPI *)(const char *, DWORD, void **, ULONG *))tt_cached_builtin(&s_conv, "advapi32", "ConvertStringSecurityDescriptorToSecurityDescriptorA");
        void *sd = nullptr; ULONG n = 0;
        if (!conv || !conv(sddl, 1, &sd, &n) || !sd) return NTE_FAIL__;
        LONG r = put_prop(sd, n, out, cb, res);
        tt_heap_free(sd);
        return r;
    }
    if (flags & NC_SECURITY_INFO) return NTE_BAD_FLAGS__;
    LONG r = p ? provider_property(p.get(), pname, out, cb, res) : key_property(k.get(), pname, out, cb, res);
    if (tt_debug) {
        extern bool tt_trace_budget(unsigned *n, const char *what);
        static unsigned nc_getp_n[64];
        if (tt_trace_budget(&nc_getp_n[(unsigned)r % 64], "NCryptGetProperty"))
            TT_TRACE("NCryptGetProperty(%s, %s) -> %#x\n", p ? (p->is_pcp ? "pcp" : "provider") : k->alg.c_str(), wstr8(pname).c_str(), (unsigned)r);
    }
    return r;
}
static WINAPI LONG tt_NCryptSetProperty(ULONG_PTR h, const WCHAR *prop, BYTE *in, DWORD cb, DWORD flags)
{
    nc_ref<nc_prov> p(as_ncprov(h));
    nc_ref<nc_key> k(p ? nullptr : as_nckey(h));
    if (!p && !k) { nc_ref<nc_secret> s(nc_get_sysv<nc_secret>(h, NC_SECRET_MAGIC)); return s ? NTE_NOT_SUPPORTED__ : NTE_INVALID_HANDLE__; }
    if (!prop) return p ? NTE_INVALID_PARAMETER__ : RPC_NULL_REF;
    std::u16string pbuf;
    bool oom = false;
    if (!tt_peek_guest_wstr(prop, pbuf, false, &oom)) return oom ? NTE_NO_MEMORY__ : NTE_INVALID_PARAMETER__;
    const WCHAR *pname = (const WCHAR *)pbuf.c_str();
    if (flags & ~(NCRYPT_SILENT | NCRYPT_PERSIST | NCRYPT_PERSIST_ONLY | NC_SECURITY_INFO)) return NTE_BAD_FLAGS__;
    if (p) return NTE_NOT_SUPPORTED__;
    if (!in && cb) return RPC_NULL_REF;
    std::shared_ptr<tt::TryBuf> in_buf;
    const BYTE *in_ptr = nullptr;
    if (in) {
        if (cb > 0) {
            if (!tt_mem_readable(in, cb)) return NTE_INVALID_PARAMETER__;
            in_buf = tt::try_make_shared<tt::TryBuf>();
            if (!in_buf) return NTE_NO_MEMORY__;
            BYTE chunk[2048];
            for (size_t off = 0; off < cb; ) {
                size_t take = cb - off < sizeof(chunk) ? cb - off : sizeof(chunk);
                if (!tt_peek_copy(chunk, in + off, take)) return NTE_INVALID_PARAMETER__;
                if (!in_buf->append(chunk, take)) return NTE_NO_MEMORY__;
                off += take;
            }
            in_ptr = (const BYTE *)in_buf->data();
        } else {
            in_ptr = (const BYTE *)"";
        }
    }
    nc_ui_policy ui_staged = {};
    std::vector<WCHAR> ui_title, ui_friendly, ui_desc;
    if (pn(pname, "UI Policy")) {
        if (!in_ptr || cb < sizeof(nc_ui_policy)) return NTE_INVALID_PARAMETER__;
        memcpy(&ui_staged, in_ptr, sizeof ui_staged);
        if (ui_staged.flags & ~3u) return NTE_INVALID_PARAMETER__;
        auto copy_opt_wstr = [](const WCHAR *w, std::vector<WCHAR> &dst) -> bool {
            if (!w) { dst.assign(1, 0); return true; }
            size_t len = 0;
            if (!tt_peek_len(w, &len)) return false;
            size_t bytes = 0;
            if (!tt::checked_mul(len, sizeof(WCHAR), &bytes)) return false;
            dst.assign(len + 1, 0);
            if (len && !tt_peek_copy(dst.data(), w, bytes)) return false;
            return true;
        };
        if (!copy_opt_wstr(ui_staged.title, ui_title) ||
            !copy_opt_wstr(ui_staged.friendly, ui_friendly) ||
            !copy_opt_wstr(ui_staged.desc, ui_desc))
            return NTE_INVALID_PARAMETER__;
    }
    tt::SysvScopedLock l(k->lock);
    bool locked = k->finalized && !k->name.empty();   /* a stored key: its policy and usage are fixed */
    if (pn(pname, "Length")) {
        if (!in_ptr || cb != 4) return NTE_INVALID_PARAMETER__;
        DWORD v; memcpy(&v, in_ptr, 4);
        cng_akey *a = k->k;
        tt::SysvScopedLock la(a->lock);
        /* after the fact Windows changes nothing; a generated key refuses another size (Win11 26100: a finalized
         * RSA key, 1000 -> NTE_NOT_SUPPORTED, a P-256 key, 256 -> 0), an imported public key takes any */
        if (k->finalized || a->finalized) return a->priv && (int)v != a->bits ? NTE_NOT_SUPPORTED__ : 0;
        nc_lengths lim = lengths_of(a->kind, 0);
        if (a->kind == AK_RSA || a->kind == AK_DH || a->kind == AK_DSA) {
            /* checked here rather than at finalizing (bug: any value was taken, and finalizing a DH/DSA
             * key of a huge size generated parameters for minutes) */
            if (v < lim.min || v > lim.max || v % lim.inc || (a->kind == AK_DSA && v > 1024 && v != 2048 && v != 3072)) return NTE_INVALID_PARAMETER__;
            a->bits = (int)v;
        } else if ((int)v != a->bits) return NTE_NOT_SUPPORTED__;
        return 0;
    }
    if (pn(pname, "Export Policy") || pn(pname, "Key Usage")) {
        if (!in_ptr) return NTE_INVALID_PARAMETER__;
        if (cb != 4) return k->finalized ? NTE_BAD_DATA___ : NTE_INVALID_PARAMETER__;   /* Win11 26100 */
        DWORD v; memcpy(&v, in_ptr, 4);
        if (locked) return NTE_PERM___;
        if (pn(pname, "Export Policy")) {
            if (v & ~0xFu) return NTE_INVALID_PARAMETER__;
            k->export_policy = v;
        } else {
            if (v & ~NC_USAGE_ALL) return NTE_INVALID_PARAMETER__;
            k->usage = v;
        }
        return 0;
    }
    if (pn(pname, "ParameterSetName")) {
        if (k->finalized) return NTE_PERM___;
        cng_akey *a = k->k;
        tt::SysvScopedLock la(a->lock);
        if (a->finalized) return NTE_PERM___;
        if (a->kind != AK_MLKEM) return NTE_NOT_SUPPORTED__;
        if (!in_ptr || cb < 2) return NTE_INVALID_PARAMETER__;
        int ps = mlkem_parse_ps(prop_str(in_ptr, cb));
        if (!ps) return NTE_INVALID_PARAMETER__;
        a->mlkem_set = ps;
        a->bits = ps;
        return 0;
    }
    if (pn(pname, "ECCCurveName") || pn(pname, "DHParameters") || pn(pname, "DSAParameters")) {
        if (k->finalized) return NTE_PERM___;
        cng_akey *a = k->k;
        tt::SysvScopedLock la(a->lock);
        if (a->finalized) return NTE_PERM___;   /* imported */
        NTSTATUS_ st = set_akey_property(a, pname, in_ptr, cb);
        return nt2nte(st);
    }
    if (pn(pname, "HWND Handle")) {
        if (!in_ptr || cb != sizeof(ULONG_PTR)) return NTE_INVALID_PARAMETER__;
        memcpy(&k->hwnd, in_ptr, sizeof k->hwnd); k->has_hwnd = true;
        return 0;
    }
    if (pn(pname, "Use Context")) {
        if (!in_ptr || cb < 2) return NTE_INVALID_PARAMETER__;
        size_t wlen = cb / 2;
        const WCHAR *wp = reinterpret_cast<const WCHAR *>(in_ptr);
        while (wlen > 0 && wp[wlen - 1] == 0) wlen--;
        auto uc = tt::try_make_shared<tt::TryBuf>();
        WCHAR nul = 0;
        if (!uc || (wlen && !uc->append(wp, wlen * sizeof(WCHAR))) || !uc->append(&nul, sizeof(WCHAR)))
            return NTE_NO_MEMORY__;
        k->use_context = std::move(uc); k->has_use_context = true;
        return 0;
    }
    if (pn(pname, "UI Policy")) {
        /* no prompts here: a protected key works as if the user always confirmed */
        k->ui_version = ui_staged.version; k->ui_flags = ui_staged.flags;
        k->ui_title = std::move(ui_title); k->ui_friendly = std::move(ui_friendly); k->ui_desc = std::move(ui_desc); k->has_ui = true;
        return 0;
    }
    if (pn(pname, "SmartCardKeyCertificate")) {
        if (!in_ptr || !cb || !in_buf) return NTE_INVALID_PARAMETER__;
        auto old = k->cert;
        k->cert = std::move(in_buf);
        if (k->finalized && !k->name.empty() && !nc_persist(k.get())) { k->cert = std::move(old); return NTE_PERM___; }
        return 0;
    }
    if (pn(pname, "Security Descr")) {
        if (!(flags & NC_SECURITY_INFO)) return NTE_BAD_FLAGS__;
        if (!in_ptr || cb < 20) return NTE_INVALID_PARAMETER__;
        return 0;   /* key files stay the user's (mode 0600) */
    }
    return NTE_NOT_SUPPORTED__;   /* Name, Provider Handle, custom properties, PINs (no smart card) */
}
/* ---- import / export ---- */
namespace {
struct nc_buffer { DWORD cbBuffer, BufferType; void *pvBuffer; };
struct nc_buffer_desc { DWORD ulVersion, cBuffers; nc_buffer *pBuffers; };
constexpr DWORD NCB_PKCS_ALG_OID = 41, NCB_PKCS_ALG_PARAM = 42, NCB_PKCS_KEY_NAME = 45, NCB_PKCS_SECRET = 46, NCB_ECC_CURVE_NAME = 60;
bool nc_params_readable(const nc_buffer_desc *d, std::vector<nc_buffer> *snap = nullptr)
{
    if (snap) snap->clear();
    if (!d) return true;
    nc_buffer_desc hd{};
    if (!tt_peek_copy(&hd, d, sizeof(hd))) return false;
    if (!hd.cBuffers) return true;
    if (!hd.pBuffers) return false;
    size_t pbytes = 0;
    if (!tt::checked_mul((size_t)hd.cBuffers, sizeof(nc_buffer), &pbytes) ||
        !tt_mem_readable(hd.pBuffers, pbytes)) return false;
    if (snap && !tt::try_vec_grow(*snap, hd.cBuffers)) return false;
    for (DWORD i = 0; i < hd.cBuffers; i++) {
        nc_buffer b{};
        if (!tt_peek_copy(&b, hd.pBuffers + i, sizeof(b))) return false;
        if (b.cbBuffer && (!b.pvBuffer || !tt_mem_readable(b.pvBuffer, b.cbBuffer))) return false;
        if (snap) snap->push_back(b);
    }
    return true;
}
const nc_buffer *param_find(const std::vector<nc_buffer> &snap, DWORD type)
{
    for (const auto &b : snap) if (b.BufferType == type) return &b;
    return nullptr;
}
std::string param_wstr(const nc_buffer *b)
{
    if (!b || !b->pvBuffer || b->cbBuffer < 2) return "";
    size_t nw = b->cbBuffer / 2;
    std::vector<WCHAR> w;
    if (!tt::try_vec_grow(w, nw + 1)) return "";
    w.resize(nw);
    if (!tt_peek_copy(w.data(), b->pvBuffer, nw * 2)) return "";
    while (!w.empty() && !w.back()) w.pop_back();
    w.push_back(0);
    return cr::w2u(w.data());
}
/* the BCRYPT_* blob's algorithm, from its magic */
const char *blob_alg(DWORD magic, bool full)
{
    switch (magic) {
    case 0x31415352: case 0x32415352: case 0x33415352: return "RSA";
    case 0x314B4345: case 0x324B4345: return "ECDH_P256";
    case 0x334B4345: case 0x344B4345: return "ECDH_P384";
    case 0x354B4345: case 0x364B4345: return "ECDH_P521";
    case 0x31534345: case 0x32534345: return "ECDSA_P256";
    case 0x33534345: case 0x34534345: return "ECDSA_P384";
    case 0x35534345: case 0x36534345: return "ECDSA_P521";
    case 0x504B4345: case 0x564B4345: return "ECDH";     /* generic: ECCFULL blobs or a curve in the parameters */
    case 0x50444345: case 0x56444345: return "ECDSA";
    case 0x42504844: case 0x56504844: return "DH";
    case 0x42505344: case 0x56505344: case 0x32425044: case 0x32565044: return "DSA";
    }
    (void)full;
    return nullptr;
}
/* the exact size of a BCRYPT_RSAKEY_BLOB (0: not one) */
uint64_t rsa_blob_size(const BYTE *d, DWORD n)
{
    struct { ULONG magic, bits, cbexp, cbmod, cbp1, cbp2; } h;
    if (n < sizeof h) return 0;
    memcpy(&h, d, sizeof h);
    uint64_t need = sizeof h + (uint64_t)h.cbexp + h.cbmod;
    if (h.magic == 0x32415352) need += (uint64_t)h.cbp1 + h.cbp2;
    else if (h.magic == 0x33415352) need += 3 * (uint64_t)h.cbp1 + 2 * (uint64_t)h.cbp2 + h.cbmod;
    else if (h.magic != 0x31415352) return 0;
    return need;
}
/* the UTF-8 form of a UTF-16 password buffer, made without intermediate copies (bug: the UTF-16 copy
 * and the converter's buffer were freed with the password in them); the caller cleanses it.
 * Returns false on integer overflow or OOM (no artificial secret length cap). */
bool utf8_secret(const nc_buffer *b, std::string &s)
{
    s.clear();
    if (!b || !b->pvBuffer || b->cbBuffer < 2) return true;
    size_t n = b->cbBuffer / 2;
    std::vector<WCHAR> raw;
    if (!tt::try_vec_grow(raw, n)) return false;
    raw.resize(n);
    struct CleanseRaw {
        std::vector<WCHAR> &v;
        ~CleanseRaw() { if (!v.empty()) OPENSSL_cleanse(v.data(), v.size() * sizeof(WCHAR)); }
    } cleanse_raw{ raw };
    if (!tt_peek_copy(raw.data(), b->pvBuffer, n * 2)) return false;
    size_t cap = 0;
    if (!tt::checked_mul(n, (size_t)3u, &cap) || !tt::checked_add(cap, (size_t)1u, &cap) ||
        !tt::can_alloc_hw(cap) || !tt::try_str_reserve(s, cap))
        return false;   /* at most 3 bytes per UTF-16 unit: no reallocation leaves a copy behind */
    for (size_t i = 0; i < n; i++) {
        WCHAR c = raw[i];
        if (!c) break;
        uint32_t u = c;
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < n) {
            WCHAR d = raw[i + 1];
            if (d >= 0xDC00 && d < 0xE000) { u = 0x10000 + ((uint32_t)(c - 0xD800) << 10) + (d - 0xDC00); i++; }
            else u = 0xFFFD;
        } else if (c >= 0xD800 && c < 0xE000) u = 0xFFFD;   /* unpaired surrogate, as WideCharToMultiByte(CP_UTF8) */
        if (u < 0x80) s += (char)u;
        else if (u < 0x800) { s += (char)(0xC0 | u >> 6); s += (char)(0x80 | (u & 0x3F)); }
        else if (u < 0x10000) { s += (char)(0xE0 | u >> 12); s += (char)(0x80 | ((u >> 6) & 0x3F)); s += (char)(0x80 | (u & 0x3F)); }
        else { s += (char)(0xF0 | u >> 18); s += (char)(0x80 | ((u >> 12) & 0x3F)); s += (char)(0x80 | ((u >> 6) & 0x3F)); s += (char)(0x80 | (u & 0x3F)); }
    }
    if (s.size() > (size_t)INT_MAX) {
        OPENSSL_cleanse(&s[0], s.size());
        s.clear();
        return false;
    }
    return true;
}
void wipe(std::string &s) { if (!s.empty()) OPENSSL_cleanse(&s[0], s.size()); s.clear(); }
size_t asn1_len(const ASN1_STRING *a)
{
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    return ASN1_STRING_get_length(a);
#else
    return (size_t)ASN1_STRING_length(a);
#endif
}
/* a SEQUENCE parameter of an algorithm identifier, decoded as T */
template <class T> T *algor_param(const X509_ALGOR *alg, T *(*d2i)(T **, const unsigned char **, long))
{
    const ASN1_OBJECT *o; int t; const void *v;
    X509_ALGOR_get0(&o, &t, &v, alg);
    if (t != V_ASN1_SEQUENCE || !v) return nullptr;
    const unsigned char *q = ASN1_STRING_get0_data((const ASN1_STRING *)v);
    return q ? d2i(NULL, &q, (long)asn1_len((const ASN1_STRING *)v)) : nullptr;
}
int algor_nid(const X509_ALGOR *alg) { const ASN1_OBJECT *o; int t; const void *v; X509_ALGOR_get0(&o, &t, &v, alg); return OBJ_obj2nid(o); }
/* checks the key derivation of an EncryptedPrivateKeyInfo before any work is done on it */
LONG pkcs8_kdf_ok(const X509_SIG *es)
{
    const X509_ALGOR *alg = nullptr;
    X509_SIG_get0(es, &alg, nullptr);
    if (!alg) return NTE_BAD_DATA___;
    int64_t iter = -1;
    if (algor_nid(alg) == NID_pbes2) {
        PBE2PARAM *p2 = algor_param<PBE2PARAM>(alg, d2i_PBE2PARAM);
        if (!p2 || !p2->keyfunc) { PBE2PARAM_free(p2); return NTE_BAD_DATA___; }
        int kdf = algor_nid(p2->keyfunc);
        PBKDF2PARAM *kp = kdf == NID_id_pbkdf2 ? algor_param<PBKDF2PARAM>(p2->keyfunc, d2i_PBKDF2PARAM) : nullptr;
        if (kp && kp->iter && !ASN1_INTEGER_get_int64(&iter, kp->iter)) iter = -1;
        PBKDF2PARAM_free(kp); PBE2PARAM_free(p2);
        if (kdf != NID_id_pbkdf2) return NTE_NOT_SUPPORTED__;   /* scrypt: not a Windows key derivation */
    } else {
        PBEPARAM *pp = algor_param<PBEPARAM>(alg, d2i_PBEPARAM);   /* PKCS#5 v1.5 / PKCS#12 PBE */
        if (pp && pp->iter && !ASN1_INTEGER_get_int64(&iter, pp->iter)) iter = -1;
        PBEPARAM_free(pp);
    }
    ERR_clear_error();
    return iter > 0 && iter <= INT_MAX ? 0 : NTE_BAD_DATA___;
}
/* the blob types that carry no private key material; NCryptExportKey treats every other type
 * (known or not) as private and checks the export policy for it (bug: the list of private types
 * held the SDK macro names LEGACY_DSA_PRIVATE_BLOB etc. instead of "CAPIDSAPRIVATEBLOB", so a DSA
 * key left through CAPIDSAPRIVATEBLOB / V2CAPIDSAPRIVATEBLOB despite Export Policy 0) */
bool public_blob(const WCHAR *type)
{
    static const char *const pub[] = { "PUBLICBLOB", "RSAPUBLICBLOB", "ECCPUBLICBLOB", "ECCFULLPUBLICBLOB", "DHPUBLICBLOB", "DSAPUBLICBLOB",
                                       "CAPIPUBLICBLOB", "CAPIDSAPUBLICBLOB", "V2CAPIDSAPUBLICBLOB", "CAPIDHPUBLICBLOB",
                                       "MLKEMPUBLICBLOB", "MLKEMENCAPSULATIONBLOB" };
    for (const char *t : pub) if (wieq(type, t)) return true;
    return false;
}
/* the private blob types an export can produce: a key without its private half has nothing to give */
bool known_private_blob(const WCHAR *type)
{
    static const char *const priv[] = { "PRIVATEBLOB", "RSAPRIVATEBLOB", "RSAFULLPRIVATEBLOB", "ECCPRIVATEBLOB", "ECCFULLPRIVATEBLOB", "DHPRIVATEBLOB",
                                        "DSAPRIVATEBLOB", "CAPIPRIVATEBLOB", "CAPIDSAPRIVATEBLOB", "V2CAPIDSAPRIVATEBLOB", "CAPIDHPRIVATEBLOB",
                                        "PKCS8_PRIVATEKEY", "MLKEMPRIVATEBLOB", "MLKEMDECAPSULATIONBLOB", "MLKEMPRIVATESEEDBLOB" };
    for (const char *t : priv) if (wieq(type, t)) return true;
    return false;
}
/* RSA-OAEP-SHA256 + AES-256-WRAP-PAD envelope ("TNEW") or symmetric AES-WRAP-PAD for wrapped NCryptExportKey/ImportKey */
constexpr DWORD NC_WRAP_MAGIC = 0x57454E54u; /* "TNEW" */
LONG nc_wrap_with_key(ULONG_PTR wrap_h, bool wrap, const BYTE *in, size_t n, std::vector<BYTE> &out)
{
    nc_ref<nc_key> nk(as_nckey(wrap_h));
    if (nk) {
        if (!nk->finalized || !nk->k || !nk->k->pk) return NTE_BAD_KEY_STATE___;
        if (nk->k->kind != AK_RSA) return NTE_NOT_SUPPORTED__;
        if (wrap) {
            BYTE ephem[32];
            if (!tt_getrandom_full(ephem, sizeof ephem)) return NTE_FAIL__;
            std::vector<unsigned char> wrapped_body;
            NTSTATUS_ wst = aes_wrap_pad(ephem, sizeof ephem, true, in, n, wrapped_body);
            if (wst) { OPENSSL_cleanse(ephem, sizeof ephem); return nt2nte(wst); }
            oaep_info oi = { (const WCHAR *)u"SHA256", nullptr, 0 };
            ULONG enc_len = 0;
            NTSTATUS_ st = rsa_crypt(nk->k, true, ephem, sizeof ephem, &oi, nullptr, 0, &enc_len, PAD_OAEP);
            std::vector<BYTE> enc_key;
            if (!st) {
                if (!tt::try_vec_grow(enc_key, enc_len)) st = ST_NO_MEMORY;
                else {
                    enc_key.resize(enc_len);
                    st = rsa_crypt(nk->k, true, ephem, sizeof ephem, &oi, enc_key.data(), enc_len, &enc_len, PAD_OAEP);
                }
            }
            OPENSSL_cleanse(ephem, sizeof ephem);
            if (st) { OPENSSL_cleanse(wrapped_body.data(), wrapped_body.size()); return nt2nte(st); }
            enc_key.resize(enc_len);
            DWORD hdr[2] = { NC_WRAP_MAGIC, (DWORD)enc_key.size() };
            size_t total = sizeof hdr + enc_key.size() + wrapped_body.size();
            if (!tt::try_vec_grow(out, total)) { OPENSSL_cleanse(wrapped_body.data(), wrapped_body.size()); return NTE_NO_MEMORY__; }
            out.assign((const BYTE *)hdr, (const BYTE *)hdr + sizeof hdr);
            out.insert(out.end(), enc_key.begin(), enc_key.end());
            out.insert(out.end(), wrapped_body.begin(), wrapped_body.end());
            OPENSSL_cleanse(wrapped_body.data(), wrapped_body.size());
            return 0;
        } else {
            if (!nk->k->priv) return NTE_BAD_KEY_STATE___;
            if (n < 8) return NTE_BAD_DATA___;
            DWORD hdr[2];
            memcpy(hdr, in, sizeof hdr);
            if (hdr[0] != NC_WRAP_MAGIC || hdr[1] != ec_bytes(nk->k->bits) || hdr[1] > n - 8) return NTE_BAD_DATA___;
            oaep_info oi = { (const WCHAR *)u"SHA256", nullptr, 0 };
            ULONG dec_len = 0;
            BYTE ephem[32];
            NTSTATUS_ st = rsa_crypt(nk->k, false, (BYTE *)(in + 8), hdr[1], &oi, ephem, sizeof ephem, &dec_len, PAD_OAEP);
            if (st || dec_len != 32) { OPENSSL_cleanse(ephem, sizeof ephem); return NTE_BAD_DATA___; }
            std::vector<unsigned char> plain;
            NTSTATUS_ ust = aes_wrap_pad(ephem, sizeof ephem, false, in + 8 + hdr[1], n - 8 - hdr[1], plain);
            OPENSSL_cleanse(ephem, sizeof ephem);
            if (ust) return ust == ST_NO_MEMORY ? NTE_NO_MEMORY__ : NTE_BAD_DATA___;
            out = std::move(plain);
            return 0;
        }
    }
    ref<cng_key> sk(key_get((void *)wrap_h));
    if (sk) {
        std::vector<unsigned char> res;
        NTSTATUS_ st = sym_wrap_blob(sk.get(), wrap, in, n, res);
        if (st) return nt2nte(st);
        out = std::move(res);
        return 0;
    }
    return NTE_INVALID_HANDLE__;
}
bool is_nc_wrap_blob(const WCHAR *type)
{
    return wieq(type, "OPAQUETRANSPORTBLOB") || wieq(type, "PROTECTEDKEYBLOB") || wieq(type, "Rfc3565KeyWrapBlob");
}
/* detect inner key blob format unwrapped from a transport/protected/RFC3565 envelope */
const WCHAR *detect_wrapped_inner_type(const BYTE *data, DWORD n)
{
    if (!data || n < 4) return nullptr;
    DWORD magic = 0;
    memcpy(&magic, data, 4);
    switch (magic) {
    case RSA_PUB_MAGIC: case DH_PUB_MAGIC: case DSA_PUB_MAGIC: case DSA_PUB_V2:
    case 0x314B4345u: case 0x334B4345u: case 0x354B4345u:
    case 0x31534345u: case 0x33534345u: case 0x35534345u:
        return (const WCHAR *)u"PUBLICBLOB";
    case RSA_PRIV_MAGIC: case RSA_FULL_MAGIC: case DH_PRIV_MAGIC: case DSA_PRIV_MAGIC: case DSA_PRIV_V2:
    case 0x324B4345u: case 0x344B4345u: case 0x364B4345u:
    case 0x32534345u: case 0x34534345u: case 0x36534345u:
        return (const WCHAR *)u"PRIVATEBLOB";
    case ECDH_PUB_GENERIC: case ECDSA_PUB_GENERIC:
        if (n >= 32) {
            DWORD ver = 0, ct = 0;
            memcpy(&ver, data + 4, 4);
            memcpy(&ct, data + 8, 4);
            if (ver == 1 && ct == 1) return (const WCHAR *)u"ECCFULLPUBLICBLOB";
        }
        return (const WCHAR *)u"PUBLICBLOB";
    case ECDH_PRIV_GENERIC: case ECDSA_PRIV_GENERIC:
        if (n >= 32) {
            DWORD ver = 0, ct = 0;
            memcpy(&ver, data + 4, 4);
            memcpy(&ct, data + 8, 4);
            if (ver == 1 && ct == 1) return (const WCHAR *)u"ECCFULLPRIVATEBLOB";
        }
        return (const WCHAR *)u"PRIVATEBLOB";
    case MLKEM_PUB_MAGIC:  return (const WCHAR *)u"MLKEMPUBLICBLOB";
    case MLKEM_PRIV_MAGIC: return (const WCHAR *)u"MLKEMPRIVATEBLOB";
    case MLKEM_SEED_MAGIC: return (const WCHAR *)u"MLKEMPRIVATESEEDBLOB";
    default: break;
    }
    if (data[0] == 0x30) return (const WCHAR *)u"PKCS8_PRIVATEKEY";
    if (n >= 20 && (data[0] == 6 || data[0] == 7) && data[1] == 2) {
        DWORD cmagic = 0;
        memcpy(&cmagic, data + 8, 4);
        if (cmagic == 0x31415352u && data[0] == 6) return (const WCHAR *)u"CAPIPUBLICBLOB";
        if (cmagic == 0x32415352u && data[0] == 7) return (const WCHAR *)u"CAPIPRIVATEBLOB";
    }
    return nullptr;
}
/* the export policy check of NCryptExportKey for every blob type (0: allowed); encrypted: a
 * password-encrypted PKCS#8 or key-wrapped export, which NCRYPT_ALLOW_EXPORT_FLAG suffices for */
LONG export_allowed(const nc_key *k, const WCHAR *type, bool encrypted)
{
    if (public_blob(type)) return 0;
    if (!known_private_blob(type) && !(encrypted && is_nc_wrap_blob(type))) return NTE_INVALID_PARAMETER__;   /* before the policy (Win11 26100) */
    if (!k->k->priv) return NTE_BAD_KEY_STATE___;
    DWORD need = encrypted ? NC_ALLOW_EXPORT | NC_ALLOW_PLAINTEXT_EXPORT : NC_ALLOW_PLAINTEXT_EXPORT;
    return k->export_policy & need ? 0 : NTE_NOT_SUPPORTED__;
}
constexpr LONG CRYPT_E_BAD_ENCODE__ = (LONG)0x80092002, CRYPT_E_ASN1_EOD__ = (LONG)0x80093102,
               CRYPT_E_ASN1_CORRUPT__ = (LONG)0x80093103, CRYPT_E_ASN1_BADTAG__ = (LONG)0x8009310B,
               NTE_BAD_ALGID__ = (LONG)0x80090008;
LONG der_read_tlv(const BYTE *p, const BYTE *end, int want_tag, const BYTE **val, size_t *vlen, const BYTE **next)
{
    if (p >= end) return CRYPT_E_ASN1_EOD__;
    BYTE tag = *p++;
    if (want_tag >= 0 && tag != (BYTE)want_tag) return CRYPT_E_ASN1_BADTAG__;
    if (p >= end) return CRYPT_E_ASN1_EOD__;
    BYTE lb = *p++;
    size_t len = 0;
    if (lb < 0x80) len = lb;
    else {
        unsigned nl = lb & 0x7Fu;
        if (!nl || nl > 4) return CRYPT_E_ASN1_CORRUPT__;
        if ((size_t)(end - p) < nl) return CRYPT_E_ASN1_EOD__;
        for (unsigned i = 0; i < nl; ++i) len = (len << 8) | *p++;
    }
    if ((size_t)(end - p) < len) return CRYPT_E_ASN1_EOD__;
    if (want_tag == 0x02 && len == 0) return CRYPT_E_ASN1_CORRUPT__;
    *val = p; *vlen = len; *next = p + len;
    return 0;
}
bool der_oid_valid(const BYTE *p, size_t n)
{
    if (!n) return false;
    size_t i = 1;
    while (i < n) {
        uint64_t sub = 0;
        unsigned bytes = 0;
        for (;;) {
            if (i >= n || ++bytes > 5) return false;
            BYTE b = p[i++];
            sub = (sub << 7) | (b & 0x7Fu);
            if (sub > 0xFFFFFFFFull) return false;
            if (!(b & 0x80u)) break;
        }
    }
    return true;
}
/* Win11 26100 PKCS#8 DER validation: outer PrivateKeyInfo errors -> CRYPT_E_BAD_ENCODE,
 * unrecognized OID -> NTE_BAD_ALGID, inner RSAPrivateKey DER errors -> CRYPT_E_ASN1_*. */
LONG pkcs8_validate_plain_der(const BYTE *data, DWORD n, size_t *outer_len)
{
    const BYTE *end = data + n, *sv = nullptr, *sn = nullptr;
    size_t sl = 0;
    if (der_read_tlv(data, end, 0x30, &sv, &sl, &sn)) return CRYPT_E_BAD_ENCODE__;
    *outer_len = (size_t)(sn - data);
    const BYTE *p = sv, *send = sv + sl, *v = nullptr, *nx = nullptr;
    size_t vl = 0;
    if (der_read_tlv(p, send, 0x02, &v, &vl, &nx)) return CRYPT_E_BAD_ENCODE__;
    p = nx;
    const BYTE *av = nullptr, *an = nullptr; size_t al = 0;
    if (der_read_tlv(p, send, 0x30, &av, &al, &an)) return CRYPT_E_BAD_ENCODE__;
    const BYTE *oid_v = nullptr, *oid_n = nullptr; size_t oid_l = 0;
    if (der_read_tlv(av, av + al, 0x06, &oid_v, &oid_l, &oid_n) || !der_oid_valid(oid_v, oid_l))
        return CRYPT_E_BAD_ENCODE__;
    if (oid_n < av + al) {
        const BYTE *pv = nullptr, *pn = nullptr; size_t pl = 0;
        if (der_read_tlv(oid_n, av + al, -1, &pv, &pl, &pn) || pn != av + al) return CRYPT_E_BAD_ENCODE__;
    }
    p = an;
    const BYTE *kv = nullptr, *kn = nullptr; size_t kl = 0;
    if (der_read_tlv(p, send, 0x04, &kv, &kl, &kn)) return CRYPT_E_BAD_ENCODE__;
    static const BYTE rsa_oid[9] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
    if (oid_l == sizeof rsa_oid && !memcmp(oid_v, rsa_oid, sizeof rsa_oid)) {
        const BYTE *rv = nullptr, *rn = nullptr; size_t rl = 0;
        LONG r = der_read_tlv(kv, kv + kl, 0x30, &rv, &rl, &rn);
        if (r) return r;
        const BYTE *rp = rv, *rend = rv + rl;
        for (int i = 0; i < 9; ++i) {
            r = der_read_tlv(rp, rend, 0x02, &v, &vl, &nx);
            if (r) return r;
            rp = nx;
        }
        return 0;
    }
    /* Non-RSA OID: reject unrecognized OIDs with NTE_BAD_ALGID (let known unsupported OIDs reach alg_for -> NTE_NOT_SUPPORTED) */
    const unsigned char *oq = av;
    ASN1_OBJECT *obj = d2i_ASN1_OBJECT(nullptr, &oq, (long)(oid_n - av));
    int nid = obj ? OBJ_obj2nid(obj) : NID_undef;
    ASN1_OBJECT_free(obj);
    ERR_clear_error();
    if (nid == NID_undef) return NTE_BAD_ALGID__;
    return 0;
}
} // namespace
static WINAPI LONG tt_NCryptImportKey(ULONG_PTR prov, ULONG_PTR impkey, const WCHAR *type, nc_buffer_desc *params, ULONG_PTR *out, BYTE *data, DWORD n, DWORD flags)
{
    if (!prov && (!out || !type || !data)) return NTE_INVALID_PARAMETER__;
    nc_ref<nc_prov> p(as_ncprov(prov));
    if (!p) return NTE_INVALID_HANDLE__;
    if (!out || !type) return RPC_NULL_REF;
    std::u16string type_buf;
    bool oom = false;
    if (!tt_mem_writable(out, sizeof *out) || !tt_peek_guest_wstr(type, type_buf, false, &oom))
        return oom ? NTE_NO_MEMORY__ : NTE_INVALID_PARAMETER__;
    type = (const WCHAR *)type_buf.c_str();
    if (flags & ~(NCRYPT_SILENT | NCRYPT_MACHINE_KEY | NCRYPT_OVERWRITE | NCRYPT_DO_NOT_FINALIZE | NCRYPT_NO_KEY_VALIDATION | 0x1 /* legacy */)) return NTE_BAD_FLAGS__;
    if (!data || !n || !tt_mem_readable(data, n)) return NTE_INVALID_PARAMETER__;
    std::vector<nc_buffer> psnap;
    if (!nc_params_readable(params, &psnap)) return NTE_INVALID_PARAMETER__;
    if (p->is_pcp) {
        ULONG_PTR z = 0; tt_poke_copy(out, &z, sizeof z);
        tt::KeepErrno keep_errno;
        struct stat tst{};
        if (stat("/dev/tpmrm0", &tst) == 0) return NTE_DEVICE_NOT_READY__;
        return NTE_NOT_SUPPORTED__;
    }
    std::vector<BYTE> unwrapped_buf;
    struct UnwrapCleanse {
        std::vector<BYTE> &b;
        ~UnwrapCleanse() { if (!b.empty()) OPENSSL_cleanse(b.data(), b.size()); }
    } unwrap_cleanse{ unwrapped_buf };
    if (impkey) {
        nc_ref<nc_key> ik(as_nckey(impkey));
        ref<cng_key> isk(ik ? nullptr : key_get((void *)impkey));
        if (!ik && !isk) return NTE_INVALID_HANDLE__;
        if (!is_nc_wrap_blob(type)) return NTE_NOT_SUPPORTED__;
        std::vector<BYTE> in_snap;
        if (!tt::try_vec_grow(in_snap, n)) return NTE_NO_MEMORY__;
        in_snap.resize(n);
        if (!tt_peek_copy(in_snap.data(), data, n)) return NTE_INVALID_PARAMETER__;
        LONG ur = nc_wrap_with_key(impkey, false, in_snap.data(), in_snap.size(), unwrapped_buf);
        if (ur) return ur;
        if (unwrapped_buf.empty() || unwrapped_buf.size() > 0xFFFFFFFFu) return NTE_BAD_DATA___;
        data = unwrapped_buf.data();
        n = (DWORD)unwrapped_buf.size();
        type = detect_wrapped_inner_type(data, n);
        if (!type) return NTE_BAD_DATA___;
    } else if (is_nc_wrap_blob(type)) {
        return NTE_INVALID_PARAMETER__;
    }
    EVP_PKEY *pk = nullptr;
    std::string alg;
    if (wieq(type, "PKCS8_PRIVATEKEY")) {
        const unsigned char *q = data;
        const nc_buffer *sec = param_find(psnap, NCB_PKCS_SECRET);
        PKCS8_PRIV_KEY_INFO *p8 = nullptr;
        if (sec) {   /* EncryptedPrivateKeyInfo with the password in the parameters */
            X509_SIG *es = d2i_X509_SIG(NULL, &q, (long)n);
            if (!es) { ERR_clear_error(); return NTE_BAD_DATA___; }
            if (LONG r = pkcs8_kdf_ok(es)) { X509_SIG_free(es); return r; }
            std::string pw;
            if (!utf8_secret(sec, pw)) { X509_SIG_free(es); return NTE_NO_MEMORY__; }
            p8 = PKCS8_decrypt(es, pw.c_str(), (int)pw.size());
            wipe(pw);
            X509_SIG_free(es);
            if (!p8) { ERR_clear_error(); return NTE_BAD_DATA___; }
        } else {
            size_t outer_len = n;
            if (LONG dr = pkcs8_validate_plain_der(data, n, &outer_len)) return dr;
            p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &q, (long)outer_len);
        }
        pk = p8 ? EVP_PKCS82PKEY(p8) : nullptr;
        PKCS8_PRIV_KEY_INFO_free(p8);
        ERR_clear_error();
        if (!pk) return NTE_BAD_DATA___;
        alg = alg_for(pk, AK_ECDSA, false);
        /* id-X25519 (RFC 8410) is not a PKCS#8 algorithm of Windows' KSP: its curve25519 keys are ECDH keys
         * that only travel as ECC blobs (review 84 R2: it imported as a generic ECDH key, a superset) */
        if (EVP_PKEY_get_base_id(pk) == EVP_PKEY_X25519) alg.clear();
        if (alg.empty()) { EVP_PKEY_free(pk); return NTE_NOT_SUPPORTED__; }   /* a key type the KSP does not have */
    } else if (wieq(type, "CAPIPUBLICBLOB") || wieq(type, "CAPIPRIVATEBLOB")) {   /* LEGACY_RSAPUBLIC_BLOB / LEGACY_RSAPRIVATE_BLOB */
        DWORD err = 0;
        if (n < 20) return NTE_BAD_DATA___;
        pk = data[0] == 7 ? from_private_blob(data, n, &err) : data[0] == 6 ? cr::rsa_from_pubkeyblob(data, n) : nullptr;
        if (!pk) return NTE_BAD_DATA___;
        alg = "RSA";
    } else {
        /* the BCRYPT_* blobs: the algorithm from the magic */
        if (n < 8) return NTE_BAD_DATA___;
        DWORD magic; memcpy(&magic, data, 4);
        bool full = wieq(type, "ECCFULLPUBLICBLOB") || wieq(type, "ECCFULLPRIVATEBLOB");
        const char *a = (magic == MLKEM_PUB_MAGIC || magic == MLKEM_PRIV_MAGIC || magic == MLKEM_SEED_MAGIC)
            ? "ML-KEM" : blob_alg(magic, full);
        if (!a) return NTE_INVALID_PARAMETER__;
        /* an RSA blob name over an ECC blob (or the reverse) is bad data (Win11 26100) */
        bool rsa_name = wieq(type, "RSAPUBLICBLOB") || wieq(type, "RSAPRIVATEBLOB") || wieq(type, "RSAFULLPRIVATEBLOB");
        bool ecc_name = full || wieq(type, "ECCPUBLICBLOB") || wieq(type, "ECCPRIVATEBLOB");
        if ((rsa_name && strcmp(a, "RSA")) || (ecc_name && strncmp(a, "EC", 2))) return NTE_BAD_DATA___;
        if (!strcmp(a, "RSA")) {
            /* the size must match exactly (bug: trailing bytes were accepted) */
            uint64_t need = rsa_blob_size(data, n);
            if (need && need != n) return NTE_BAD_DATA___;
        }
        cng_alg ca; asym_alg_init(&ca, a);
        if (ca.d->asym == AK_ECDH || ca.d->asym == AK_ECDSA) {
            if (const nc_buffer *cn = param_find(psnap, NCB_ECC_CURVE_NAME)) {   /* generic ECC blob: the curve from the parameters */
                if (!cn->pvBuffer || ca.d->curve) return NTE_INVALID_PARAMETER__;
                int c = -1;
                if (!cn->cbBuffer) {
                    std::u16string cbuf;
                    bool coom = false;
                    if (!tt_peek_guest_wstr((const WCHAR *)cn->pvBuffer, cbuf, false, &coom))
                        return coom ? NTE_NO_MEMORY__ : NTE_INVALID_PARAMETER__;
                    if (cbuf.size() > (size_t)UINT32_MAX / sizeof(WCHAR)) return NTE_NOT_SUPPORTED__;
                    c = curve_by_win((const WCHAR *)cbuf.c_str(), (DWORD)(cbuf.size() * sizeof(WCHAR)));
                } else {
                    std::vector<WCHAR> cbuf;
                    size_t cw = (cn->cbBuffer + 1) / 2;
                    if (!tt::try_vec_grow(cbuf, cw + 1)) return NTE_NO_MEMORY__;
                    cbuf.resize(cw + 1, 0);
                    if (!tt_peek_copy(cbuf.data(), cn->pvBuffer, cn->cbBuffer)) return NTE_INVALID_PARAMETER__;
                    c = curve_by_win(cbuf.data(), cn->cbBuffer);
                }
                if (c < 0) return NTE_NOT_SUPPORTED__;
                ca.curve.store(c + 1);
            }
        }
        cng_akey *ak = nullptr;
        NTSTATUS_ st = import_pair(&ca, type, &ak, data, n, flags & NCRYPT_NO_KEY_VALIDATION);
        if (st) return (DWORD)st == 0xC000000D && magic == 0x31415352 ? NTE_BAD_DATA___ : nt2nte(st);
        if (!ak->pk) { obj_put(ak); return NTE_NOT_SUPPORTED__; }
        pk = ak->pk; EVP_PKEY_up_ref(pk);
        alg = alg_for(pk, ak->kind, ak->generic);
        obj_put(ak);   /* never published */
        if (alg.empty()) { EVP_PKEY_free(pk); return NTE_NOT_SUPPORTED__; }   /* explicit parameters of a curve outside the table */
    }
    nc_key *k = new (std::nothrow) nc_key();
    if (!k) { EVP_PKEY_free(pk); return NTE_NO_MEMORY__; }
    k->prov = nc_prov_ref(p.get());
    /* NCRYPT_DO_NOT_FINALIZE: properties (Export Policy) may follow until NCryptFinalizeKey persists it
     * (bug: the flag was ignored, so the policy could not be set and finalizing failed) */
    k->alg = alg; k->machine = flags & NCRYPT_MACHINE_KEY; k->finalized = !(flags & NCRYPT_DO_NOT_FINALIZE);
    k->k = akey_of(pk, alg);
    EVP_PKEY_free(pk);
    if (!k->k) { nc_put(k); return NTE_NO_MEMORY__; }
    k->name = param_wstr(param_find(psnap, NCB_PKCS_KEY_NAME));
    if (!k->name.empty()) {
        if (!(flags & NCRYPT_OVERWRITE) && nc_exists(k->name, k->machine)) { nc_put(k); return NTE_EXISTS___; }
        if (k->finalized && !nc_persist(k)) { nc_put(k); return NTE_PERM___; }
    }
    return nc_publish_out(k, out);
}
static WINAPI LONG tt_NCryptExportKey(ULONG_PTR h, ULONG_PTR expkey, const WCHAR *type, nc_buffer_desc *params, BYTE *out, DWORD cb, DWORD *res, DWORD flags)
{
    if (!h && (!type || !res)) return NTE_INVALID_PARAMETER__;
    nc_ref<nc_key> k(as_nckey(h));
    if (!k) return NTE_INVALID_HANDLE__;
    if (!type || !res) return RPC_NULL_REF;
    std::u16string type_buf;
    bool oom = false;
    if (!tt_peek_guest_wstr(type, type_buf, false, &oom) || !tt_mem_writable(res, sizeof *res))
        return oom ? NTE_NO_MEMORY__ : NTE_INVALID_PARAMETER__;
    type = (const WCHAR *)type_buf.c_str();
    if (out && cb && !tt_mem_writable(out, cb)) return NTE_INVALID_PARAMETER__;
    if (flags & ~(NCRYPT_SILENT | 0x800 /* NCRYPT_EXPORT_LEGACY_FLAG */)) return NTE_BAD_FLAGS__;
    if (!k->finalized) return NTE_BAD_KEY_STATE___;
    std::vector<nc_buffer> psnap;
    if (!nc_params_readable(params, &psnap)) return NTE_INVALID_PARAMETER__;
    if (expkey) {
        nc_ref<nc_key> ek(as_nckey(expkey));
        ref<cng_key> sk(ek ? nullptr : key_get((void *)expkey));
        if (!ek && !sk) return NTE_INVALID_HANDLE__;
        if (!is_nc_wrap_blob(type)) return NTE_NOT_SUPPORTED__;
    }
    cng_akey *a = k->k;
    bool pkcs8 = wieq(type, "PKCS8_PRIVATEKEY");
    const nc_buffer *sec = pkcs8 ? param_find(psnap, NCB_PKCS_SECRET) : nullptr;
    if (LONG r = export_allowed(k.get(), type, sec != nullptr || expkey != 0)) return r;
    std::vector<BYTE> b;
    if (pkcs8 && a->pk && EVP_PKEY_get_base_id(a->pk) == EVP_PKEY_X25519) return NTE_NOT_SUPPORTED__;   /* see the import: no PKCS#8 form */
    if (pkcs8) {
        PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(a->pk);
        unsigned char *der = NULL; int l = 0;
        if (sec) {
            /* EncryptedPrivateKeyInfo as .NET asks for it (CngHelpers.ExportPkcs8KeyBlob): NCRYPTBUFFER_PKCS_ALG_OID
             * a NUL-terminated ANSI OID string, NCRYPTBUFFER_PKCS_ALG_PARAM a CRYPT_PKCS12_PBE_PARAMS
             * { int iIterations; ULONG cbSalt; } followed by the salt (bug: the OID was read as UTF-16 and the
             * parameters as a DER PBEParameter, so .NET's ExportEncryptedPkcs8PrivateKey failed). The KSP
             * encrypts with the PKCS#12 3DES schemes. */
            int nid = NID_pbe_WithSHA1And3_Key_TripleDES_CBC;
            if (const nc_buffer *ob = param_find(psnap, NCB_PKCS_ALG_OID)) {
                if (!ob->pvBuffer || !ob->cbBuffer || ob->cbBuffer > 128) { PKCS8_PRIV_KEY_INFO_free(p8); return NTE_INVALID_PARAMETER__; }
                char oid_buf[129];
                if (!tt_peek_copy(oid_buf, ob->pvBuffer, ob->cbBuffer)) { PKCS8_PRIV_KEY_INFO_free(p8); return NTE_INVALID_PARAMETER__; }
                oid_buf[ob->cbBuffer] = 0;
                std::string oid(oid_buf, strnlen(oid_buf, ob->cbBuffer));
                ASN1_OBJECT *o = oid.empty() || oid.find_first_not_of("0123456789.") != std::string::npos ? nullptr : OBJ_txt2obj(oid.c_str(), 1);
                nid = o ? OBJ_obj2nid(o) : NID_undef;
                ASN1_OBJECT_free(o); ERR_clear_error();
                if (nid != NID_pbe_WithSHA1And3_Key_TripleDES_CBC && nid != NID_pbe_WithSHA1And2_Key_TripleDES_CBC) { PKCS8_PRIV_KEY_INFO_free(p8); return NTE_NOT_SUPPORTED__; }
            }
            std::vector<unsigned char> salt(8); int iter = 2048;
            if (const nc_buffer *prm = param_find(psnap, NCB_PKCS_ALG_PARAM)) {
                struct { int iIterations; ULONG cbSalt; } pp;
                if (!prm->pvBuffer || prm->cbBuffer < sizeof pp || !tt_peek_copy(&pp, prm->pvBuffer, sizeof pp)) {
                    PKCS8_PRIV_KEY_INFO_free(p8); return NTE_INVALID_PARAMETER__;
                }
                if (pp.iIterations <= 0 || !pp.cbSalt || pp.cbSalt > 64 || prm->cbBuffer - sizeof pp < pp.cbSalt) {
                    PKCS8_PRIV_KEY_INFO_free(p8); return NTE_INVALID_PARAMETER__;
                }
                salt.resize(pp.cbSalt);
                if (!tt_peek_copy(salt.data(), (const BYTE *)prm->pvBuffer + sizeof pp, pp.cbSalt)) {
                    PKCS8_PRIV_KEY_INFO_free(p8); return NTE_INVALID_PARAMETER__;
                }
                iter = pp.iIterations;
            } else RAND_bytes(salt.data(), (int)salt.size());
            std::string pw;
            if (!utf8_secret(sec, pw)) { PKCS8_PRIV_KEY_INFO_free(p8); return NTE_NO_MEMORY__; }
            X509_SIG *es = p8 ? PKCS8_encrypt(nid, NULL, pw.c_str(), (int)pw.size(), salt.data(), (int)salt.size(), iter, p8) : nullptr;
            wipe(pw);
            l = es ? i2d_X509_SIG(es, &der) : 0;
            X509_SIG_free(es);
            if (l <= 0) { PKCS8_PRIV_KEY_INFO_free(p8); ERR_clear_error(); return NTE_FAIL__; }
        } else l = p8 ? i2d_PKCS8_PRIV_KEY_INFO(p8, &der) : 0;
        PKCS8_PRIV_KEY_INFO_free(p8);
        ERR_clear_error();
        if (l <= 0) return NTE_BAD_KEY_STATE___;
        b.assign(der, der + l); OPENSSL_cleanse(der, (size_t)l); OPENSSL_free(der);
    } else if (wieq(type, "CAPIPUBLICBLOB")) {
        if (a->kind != AK_RSA) return NTE_NOT_SUPPORTED__;
        b = cr::rsa_pubkeyblob(a->pk, CALG_RSA_KEYX_);
    } else if (wieq(type, "CAPIPRIVATEBLOB")) {
        if (a->kind != AK_RSA) return NTE_NOT_SUPPORTED__;
        b = private_blob(a->pk, CALG_RSA_KEYX_);
    } else {
        const WCHAR *inner_type = type;
        if (expkey) {
            bool use_ecc_full = (a->kind == AK_ECDH || a->kind == AK_ECDSA) && a->generic && a->curve != CURVE_25519;
            inner_type = use_ecc_full ? (const WCHAR *)u"ECCFULLPRIVATEBLOB" : (const WCHAR *)u"PRIVATEBLOB";
        }
        ULONG need = 0;
        NTSTATUS_ st = tt_BCryptExportKey(a, nullptr, inner_type, nullptr, 0, &need, 0);
        if (st) return nt2nte(st);
        if (need && !tt::try_vec_grow(b, need)) return NTE_NO_MEMORY__;
        b.resize(need);
        st = tt_BCryptExportKey(a, nullptr, inner_type, b.data(), need, &need, 0);
        if (st) { OPENSSL_cleanse(b.data(), b.size()); return nt2nte(st); }
        b.resize(need);
    }
    if (expkey) {
        std::vector<BYTE> wrapped;
        LONG wr = nc_wrap_with_key(expkey, true, b.data(), b.size(), wrapped);
        OPENSSL_cleanse(b.data(), b.size());
        if (wr) return wr;
        b = std::move(wrapped);
    }
    LONG r = 0;
    if (out) {
        if (cb < b.size()) r = NTE_BUFFER_TOO_SMALL__;
        else if (!b.empty() && !tt_poke_copy(out, b.data(), b.size())) r = NTE_INVALID_PARAMETER__;
    }
    DWORD out_sz = (DWORD)b.size();
    if (r != NTE_INVALID_PARAMETER__ && !tt_poke_copy(res, &out_sz, sizeof out_sz)) r = NTE_INVALID_PARAMETER__;
    OPENSSL_cleanse(b.data(), b.size());
    return r;
}
/* ---- operations ---- */
namespace {
/* the RSA padding flags of a call: one at most; NTE_BAD_FLAGS for anything else */
bool pad_flags_ok(DWORD flags, DWORD allowed) { return !(flags & ~(allowed | NCRYPT_SILENT)); }
}
static WINAPI TT_NOSP LONG tt_NCryptSignHash(ULONG_PTR h, void *pad, BYTE *hash, DWORD cbhash, BYTE *sig, DWORD cbsig, DWORD *res, DWORD flags)
{
    nc_ref<nc_key> k(as_nckey(h));
    if (!k) return NTE_INVALID_HANDLE__;
    if (!res) return RPC_NULL_REF;
    if (!tt_mem_writable(res, sizeof *res)) return NTE_INVALID_PARAMETER__;
    if (!pad_flags_ok(flags, NC_PAD_PKCS1 | NC_PAD_PSS)) return NTE_BAD_FLAGS__;
    if (k->k->kind != AK_RSA && (flags & (NC_PAD_PKCS1 | NC_PAD_PSS))) return NTE_INVALID_PARAMETER__;   /* before the state (Win11 26100) */
    if (!k->finalized) return NTE_BAD_KEY_STATE___;
    if (k->k->kind == AK_ECDH || k->k->kind == AK_DH) return NTE_NOT_SUPPORTED__;
    if (!(k->usage & NC_USAGE_SIGNING)) return NTE_PERM___;
    if (sig && !hash) return RPC_NULL_REF;
    if (hash && cbhash && !tt_mem_readable(hash, cbhash)) return NTE_INVALID_PARAMETER__;
    if (sig && cbsig && !tt_mem_writable(sig, cbsig)) return NTE_INVALID_PARAMETER__;
    ULONG r = 0;
    LONG e = nt2nte(tt_BCryptSignHash(k->k, pad, hash, cbhash, sig, cbsig, &r, flags & ~NCRYPT_SILENT));
    *res = !e || e == NTE_BUFFER_TOO_SMALL__ ? r : 0;   /* a bad hash length reports 0 bytes (Win11 26100) */
    return e;
}
static WINAPI LONG tt_NCryptVerifySignature(ULONG_PTR h, void *pad, BYTE *hash, DWORD cbhash, BYTE *sig, DWORD cbsig, DWORD flags)
{
    nc_ref<nc_key> k(as_nckey(h));
    if (!k) return NTE_INVALID_HANDLE__;
    if (!hash || !sig) return RPC_NULL_REF;
    if ((cbhash && !tt_mem_readable(hash, cbhash)) || (cbsig && !tt_mem_readable(sig, cbsig)))
        return NTE_INVALID_PARAMETER__;
    if (!pad_flags_ok(flags, NC_PAD_PKCS1 | NC_PAD_PSS)) return NTE_BAD_FLAGS__;
    if (k->k->kind != AK_RSA && (flags & (NC_PAD_PKCS1 | NC_PAD_PSS))) return NTE_INVALID_PARAMETER__;
    if (!k->finalized) return NTE_BAD_KEY_STATE___;
    if (k->k->kind == AK_ECDH || k->k->kind == AK_DH) return NTE_NOT_SUPPORTED__;
    /* an RSA signature is exactly the modulus size, an ECDSA one r|s (bug: a short one gave NTE_BAD_SIGNATURE) */
    if (k->k->kind == AK_RSA && cbsig != ec_bytes(k->k->bits)) return NTE_INVALID_PARAMETER__;
    if (k->k->kind == AK_ECDSA && cbsig != sig_len(k->k)) return NTE_INVALID_PARAMETER__;
    return nt2nte(tt_BCryptVerifySignature(k->k, pad, hash, cbhash, sig, cbsig, flags & ~NCRYPT_SILENT));
}
static WINAPI TT_NOSP LONG tt_NCryptEncrypt(ULONG_PTR h, BYTE *in, DWORD cbin, void *pad, BYTE *out, DWORD cbout, DWORD *res, DWORD flags)
{
    nc_ref<nc_key> k(as_nckey(h));
    if (!k) return NTE_INVALID_HANDLE__;
    if (!res) return RPC_NULL_REF;
    if (!tt_mem_writable(res, sizeof *res)) return NTE_INVALID_PARAMETER__;
    if (!pad_flags_ok(flags, NC_PAD_NONE | NC_PAD_PKCS1 | NC_PAD_OAEP)) return NTE_BAD_FLAGS__;
    if (!k->finalized) return NTE_BAD_KEY_STATE___;
    if (k->k->kind != AK_RSA) return NTE_NOT_SUPPORTED__;
    if (!out) { *res = ec_bytes(k->k->bits); return 0; }   /* the size, whatever the input (Windows) */
    if (cbin && !in) return RPC_NULL_REF;
    if (cbin && !tt_mem_readable(in, cbin)) return NTE_INVALID_PARAMETER__;
    if (cbout && !tt_mem_writable(out, cbout)) return NTE_INVALID_PARAMETER__;
    ULONG r = 0;
    NTSTATUS_ st = tt_BCryptEncrypt(k->k, in, cbin, pad, nullptr, 0, out, cbout, &r, flags & ~NCRYPT_SILENT);
    *res = r;
    return nt2nte(st);
}
static WINAPI TT_NOSP LONG tt_NCryptDecrypt(ULONG_PTR h, BYTE *in, DWORD cbin, void *pad, BYTE *out, DWORD cbout, DWORD *res, DWORD flags)
{
    nc_ref<nc_key> k(as_nckey(h));
    if (!k) return NTE_INVALID_HANDLE__;
    if (!res) return RPC_NULL_REF;
    if (!tt_mem_writable(res, sizeof *res)) return NTE_INVALID_PARAMETER__;
    if (!pad_flags_ok(flags, NC_PAD_NONE | NC_PAD_PKCS1 | NC_PAD_OAEP)) return NTE_BAD_FLAGS__;
    if (!k->finalized) return NTE_BAD_KEY_STATE___;
    if (k->k->kind != AK_RSA) return NTE_NOT_SUPPORTED__;
    if (!(k->usage & NC_USAGE_DECRYPT)) return NTE_PERM___;
    if (!in) return RPC_NULL_REF;
    if (cbin && !tt_mem_readable(in, cbin)) return NTE_INVALID_PARAMETER__;
    if (out && cbout && !tt_mem_writable(out, cbout)) return NTE_INVALID_PARAMETER__;
    ULONG r = 0;
    NTSTATUS_ st = tt_BCryptDecrypt(k->k, in, cbin, pad, nullptr, 0, out, cbout, &r, flags & ~NCRYPT_SILENT);
    *res = r;
    return nt2nte(st);
}
/* ---- secret agreement ---- */
static WINAPI LONG tt_NCryptSecretAgreement(ULONG_PTR priv, ULONG_PTR pub, ULONG_PTR *out, DWORD flags)
{
    nc_ref<nc_key> a(as_nckey(priv)), b(as_nckey(pub));
    if (!a || !b) return NTE_INVALID_HANDLE__;
    if (!out) return RPC_NULL_REF;
    if (!tt_mem_writable(out, sizeof *out)) return NTE_INVALID_PARAMETER__;
    ULONG_PTR z = 0; if (!tt_poke_copy(out, &z, sizeof z)) return NTE_INVALID_PARAMETER__;
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    if (!a->finalized || !b->finalized) return NTE_BAD_KEY_STATE___;
    if (a->k->kind != AK_ECDH && a->k->kind != AK_DH) return NTE_NOT_SUPPORTED__;
    if (!(a->usage & NC_USAGE_AGREEMENT)) return NTE_PERM___;
    void *s = nullptr;
    NTSTATUS_ st = tt_BCryptSecretAgreement(a->k, b->k, &s, 0);
    if (st) return nt2nte(st);
    nc_secret *o = new (std::nothrow) nc_secret();
    if (!o) { tt_BCryptDestroySecret(s); return NTE_NO_MEMORY__; }
    o->s = s;
    return nc_publish_out(o, out);
}
static WINAPI LONG tt_NCryptDeriveKey(ULONG_PTR secret, const WCHAR *kdf, nc_buffer_desc *params, BYTE *out, DWORD cb, DWORD *res, DWORD flags)
{
    nc_ref<nc_secret> s(nc_get_sysv<nc_secret>(secret, NC_SECRET_MAGIC));
    if (!s) return NTE_INVALID_HANDLE__;
    if (!kdf || !res) return RPC_NULL_REF;
    if (!tt_peek_len(kdf, nullptr) || !tt_mem_writable(res, sizeof *res)) return NTE_INVALID_PARAMETER__;
    if (!nc_params_readable(params)) return NTE_INVALID_PARAMETER__;
    if (out && cb && !tt_mem_writable(out, cb)) return NTE_INVALID_PARAMETER__;
    ULONG r = 0;
    NTSTATUS_ st = tt_BCryptDeriveKey(s->s, kdf, params, out, cb, &r, flags & ~NCRYPT_SILENT);
    *res = r;
    return nt2nte(st);
}
static WINAPI LONG tt_NCryptKeyDerivation(ULONG_PTR h, nc_buffer_desc *params, BYTE *out, DWORD cb, DWORD *res, DWORD flags)
{
    (void)flags;
    nc_ref<nc_key> k(as_nckey(h));
    if (!k) return NTE_INVALID_HANDLE__;
    if (!res) return RPC_NULL_REF;
    if (!tt_mem_writable(res, sizeof *res)) return NTE_INVALID_PARAMETER__;
    if (!nc_params_readable(params)) return NTE_INVALID_PARAMETER__;
    if (out && cb && !tt_mem_writable(out, cb)) return NTE_INVALID_PARAMETER__;
    *res = 0;
    return NTE_NOT_SUPPORTED__;   /* KDF keys are symmetric: this KSP stores asymmetric keys only */
}
static WINAPI LONG tt_NCryptCreateClaim(ULONG_PTR subj, ULONG_PTR auth, DWORD type, void *params, BYTE *out, DWORD cb, DWORD *res, DWORD flags)
{
    (void)type; (void)params; (void)out; (void)cb; (void)flags;
    if (res) {
        if (!tt_mem_writable(res, sizeof *res)) return NTE_INVALID_PARAMETER__;
        *res = 0;
    }
    nc_ref<nc_key> s(as_nckey(subj)), a(auth ? as_nckey(auth) : nullptr);
    if (!s || (auth && !a)) return NTE_INVALID_HANDLE__;
    return NTE_NOT_SUPPORTED__;   /* claims are TPM attestations: no TPM */
}
static WINAPI LONG tt_NCryptVerifyClaim(ULONG_PTR subj, ULONG_PTR auth, DWORD type, void *params, BYTE *claim, DWORD cbclaim, void *out, DWORD flags)
{
    (void)type; (void)params; (void)claim; (void)cbclaim; (void)out; (void)flags;
    nc_ref<nc_key> s(as_nckey(subj)), a(auth ? as_nckey(auth) : nullptr);
    if (!s || (auth && !a)) return NTE_INVALID_HANDLE__;
    return NTE_NOT_SUPPORTED__;
}
namespace {
struct NcNotifyReg {
    HANDLE ev_handle = nullptr;
    tt::Ref ev_obj;
    int ifd = -1;
    int stop_efd = -1;
    pthread_t thr{};
    bool started = false;
    bool in_map = false;
    LONG refs = 1;
    NcNotifyReg *next_retired = nullptr;
};
pthread_mutex_t nc_notify_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HANDLE, NcNotifyReg *> *nc_notify_map;

static void nc_notify_destroy(NcNotifyReg *reg)
{
    if (!reg) return;
    tt::KeepErrno keep_errno;
    if (reg->stop_efd >= 0) {
        uint64_t one = 1;
        while (write(reg->stop_efd, &one, sizeof one) < 0 && errno == EINTR) {}
    }
    if (reg->started) pthread_join(reg->thr, nullptr);
    if (reg->ifd >= 0) close(reg->ifd);
    if (reg->stop_efd >= 0) close(reg->stop_efd);
    if (reg->ev_handle && reg->ev_obj) tt_handle_close_if(reg->ev_handle, reg->ev_obj.get());
    delete reg;
}
static void nc_notify_retire_at_end(void *arg)
{
    auto *reg = static_cast<NcNotifyReg *>(arg);
    if (!reg) return;
    NcNotifyReg *head = __atomic_load_n(&g_nc_notify_retired, __ATOMIC_RELAXED);
    do { reg->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_nc_notify_retired, &head, reg, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void nc_notify_repush_list(void *arg)
{
    auto *list = static_cast<NcNotifyReg *>(arg);
    if (!list) return;
    NcNotifyReg *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    NcNotifyReg *head = __atomic_load_n(&g_nc_notify_retired, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_nc_notify_retired, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static WINAPI __attribute__((noinline, cold)) void nc_notify_drain_retired_slow(void)
{
    if (!__atomic_load_n(&g_nc_notify_retired, __ATOMIC_ACQUIRE)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush_u(nullptr, nc_notify_repush_list, /*at_end=*/true);
    NcNotifyReg *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_nc_notify_retired, (NcNotifyReg *)nullptr, __ATOMIC_ACQ_REL);
        repush_u.held(list);
    }
    while (list) {
        NcNotifyReg *reg = list;
        {
            tt::NoStop ns;
            list = reg->next_retired;
            reg->next_retired = nullptr;
            repush_u.held(list);
        }
        bool erased_map = false;
        if (__atomic_load_n(&reg->in_map, __ATOMIC_ACQUIRE)) {
            tt::SysvScopedLock lk(nc_notify_lock);
            if (nc_notify_map) {
                auto it = nc_notify_map->find(reg->ev_handle);
                if (it != nc_notify_map->end() && it->second == reg) {
                    nc_notify_map->erase(it);
                    __atomic_store_n(&reg->in_map, false, __ATOMIC_RELEASE);
                    erased_map = true;
                }
            }
        }
        if (erased_map) __atomic_sub_fetch(&reg->refs, 1, __ATOMIC_ACQ_REL);
        if (__atomic_sub_fetch(&reg->refs, 1, __ATOMIC_ACQ_REL) == 0)
            nc_notify_destroy(reg);
    }
    repush_u.end();
}

void *nc_notify_thread(void *arg)
{
    NcNotifyReg *r = (NcNotifyReg *)arg;
    tt_own_thread own;
    struct pollfd pfds[2] = {
        { r->ifd, POLLIN, 0 },
        { r->stop_efd, POLLIN, 0 }
    };
    char buf[1024];
    for (;;) {
        int pr = poll(pfds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) break;
        if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) break;
        if (pfds[0].revents & POLLIN) {
            bool any = false;
            for (;;) {
                ssize_t n = read(r->ifd, buf, sizeof buf);
                if (n > 0) { any = true; continue; }
                if (n < 0 && errno == EINTR) continue;
                break;
            }
            if (any && r->ev_obj) tt_event_set(r->ev_obj.get());
        }
    }
    return nullptr;
}
} // namespace

static WINAPI LONG tt_NCryptNotifyChangeKey(ULONG_PTR prov, HANDLE *event, DWORD flags)
{
    nc_notify_drain_retired();
    nc_ref<nc_prov> p(as_ncprov(prov));
    if (!p) return NTE_INVALID_HANDLE__;
    if (flags & ~(1u | 2u | NCRYPT_MACHINE_KEY | NCRYPT_SILENT) || !(flags & 3u)) return NTE_INVALID_PARAMETER__;
    if ((flags & 3u) == 3u) return NTE_NOT_FOUND__;
    if (!event) return (flags & 1u) ? NTE_NOT_FOUND__ : NTE_INVALID_PARAMETER__;
    if (!tt_mem_writable(event, sizeof(*event))) return NTE_INVALID_PARAMETER__;

    if (flags & 2u /* NCRYPT_UNREGISTER_NOTIFY_FLAG */) {
        HANDLE h = nullptr;
        memcpy(&h, event, sizeof h);
        if (!h) return NTE_INVALID_PARAMETER__;
        NcNotifyReg *reg = nullptr;
        {
            tt::SysvScopedLock lk(nc_notify_lock);
            if (nc_notify_map) {
                auto it = nc_notify_map->find(h);
                if (it != nc_notify_map->end()) {
                    reg = it->second;
                    __atomic_store_n(&reg->in_map, false, __ATOMIC_RELEASE);
                    nc_notify_map->erase(it);
                }
            }
        }
        if (!reg) return NTE_INVALID_HANDLE__;
        if (__atomic_sub_fetch(&reg->refs, 1, __ATOMIC_ACQ_REL) == 0)
            nc_notify_destroy(reg);
        HANDLE z = nullptr;
        (void)tt_poke_copy(event, &z, sizeof z);
        return 0;
    }

    /* NCRYPT_REGISTER_NOTIFY_FLAG (1): re-arm existing registration without leaking */
    {
        HANDLE existing = nullptr;
        memcpy(&existing, event, sizeof existing);
        if (existing) {
            tt::SysvScopedLock lk(nc_notify_lock);
            if (nc_notify_map && nc_notify_map->find(existing) != nc_notify_map->end())
                return 0;
        }
    }
    {
        tt::SysvScopedLock lk(nc_notify_lock);
        if (!nc_notify_map) nc_notify_map = new (std::nothrow) std::unordered_map<HANDLE, NcNotifyReg *>();
        if (!nc_notify_map) return NTE_NO_MEMORY__;
    }
    tt::KeepErrno keep_errno;
    std::string dir = cr::key_dir("cng", (flags & NCRYPT_MACHINE_KEY) != 0);
    tt::UnwindUndo reg_u(nullptr, nc_notify_retire_at_end, /*at_end=*/true);
    NcNotifyReg *reg = nullptr;
    {
        tt::NoStop ns;
        reg = new (std::nothrow) NcNotifyReg();
        if (!reg) return NTE_NO_MEMORY__;
        reg_u.held(reg);
        int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (ifd < 0) { reg_u.end(); delete reg; return NTE_FAIL__; }
        reg->ifd = ifd;
        int wd = inotify_add_watch(ifd, dir.c_str(), IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_MOVED_FROM | IN_CLOSE_WRITE);
        if (wd < 0) { close(ifd); reg_u.end(); delete reg; return NTE_FAIL__; }
        int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (efd < 0) { close(ifd); reg_u.end(); delete reg; return NTE_FAIL__; }
        reg->stop_efd = efd;
    }

    tt_object *ev_raw = tt_object_new(TT_OBJ_EVENT);
    if (!ev_raw) {
        { tt::NoStop ns; reg_u.end(); nc_notify_retire_at_end(reg); }
        nc_notify_drain_retired();
        return NTE_NO_MEMORY__;
    }
    tt_evs(ev_raw)->manual = false;
    tt_evs(ev_raw)->signaled = false;
    HANDLE h = nullptr;
    {
        tt::NoStop ns;
        tt::Ref ev(tt_object_try_ref(ev_raw) ? ev_raw : nullptr);
        h = tt_handle_alloc_access(ev_raw, 0x001F0003u /* EVENT_ALL_ACCESS */);
        if (!h) {
            tt_object_release(ev_raw);
            reg_u.end();
            nc_notify_retire_at_end(reg);
        } else {
            reg->ev_handle = h;
            reg->ev_obj = std::move(ev);
        }
    }
    if (!h) {
        nc_notify_drain_retired();
        return NTE_NO_MEMORY__;
    }

    bool thr_ok = false;
    {
        tt::NoStop ns;
        if (pthread_create(&reg->thr, nullptr, nc_notify_thread, reg) == 0) {
            reg->started = true;
            thr_ok = true;
        }
    }
    if (!thr_ok) {
        { tt::NoStop ns; reg_u.end(); nc_notify_retire_at_end(reg); }
        nc_notify_drain_retired();
        return NTE_NO_MEMORY__;
    }
    bool map_ok = false;
    {
        tt::SysvScopedLock lk(nc_notify_lock);
        if (nc_notify_map && tt::try_hash_insert_probe(*nc_notify_map)) {
            __atomic_add_fetch(&reg->refs, 1, __ATOMIC_ACQ_REL);
            __atomic_store_n(&reg->in_map, true, __ATOMIC_RELEASE);
            (*nc_notify_map)[h] = reg;
            map_ok = true;
        }
    }
    if (!map_ok) {
        { tt::NoStop ns; reg_u.end(); nc_notify_retire_at_end(reg); }
        nc_notify_drain_retired();
        return NTE_NO_MEMORY__;
    }
    if (!tt_poke_copy(event, &h, sizeof h)) {
        { tt::NoStop ns; reg_u.end(); nc_notify_retire_at_end(reg); }
        nc_notify_drain_retired();
        return NTE_INVALID_PARAMETER__;
    }
    bool need_drain = false;
    {
        tt::NoStop ns;
        reg_u.end();
        if (__atomic_sub_fetch(&reg->refs, 1, __ATOMIC_ACQ_REL) == 0) {
            /* Concurrent UNREGISTER already erased reg and dropped the map's ref while we poked. */
            reg->refs = 1;
            nc_notify_retire_at_end(reg);
            need_drain = true;
        }
    }
    if (need_drain) nc_notify_drain_retired();
    return 0;
}
namespace {
struct NC_ALG_NAME { WCHAR *pszName; DWORD dwClass, dwAlgOperations, dwFlags; };
struct NC_KEY_NAME { WCHAR *pszName, *pszAlgid; DWORD dwLegacyKeySpec, dwFlags; };
struct NC_PROV_NAME { WCHAR *pszName, *pszComment; };
}
static WINAPI LONG tt_NCryptEnumAlgorithms(ULONG_PTR prov, DWORD ops, DWORD *count, NC_ALG_NAME **list, DWORD flags)
{
    nc_ref<nc_prov> p(as_ncprov(prov));
    if (!p) return NTE_INVALID_HANDLE__;
    if (!count || !list) return RPC_NULL_REF;
    if (!tt_mem_writable(count, sizeof *count) || !tt_mem_writable(list, sizeof *list)) return NTE_INVALID_PARAMETER__;
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    if (ops & ~(0x1Fu | 0x80u)) return NTE_BAD_FLAGS__;
    std::vector<const nc_alg *> pick;
    for (const nc_alg &a : nc_algs) if (!ops || (a.ops & ops)) pick.push_back(&a);
    if (pick.empty()) return NTE_NOT_SUPPORTED__;   /* cipher/hash operations: no symmetric keys */
    size_t sz = pick.size() * sizeof(NC_ALG_NAME);
    for (const nc_alg *a : pick) sz += (strlen(a->name) + 1) * 2;
    BYTE *b = (BYTE *)tt_local_alloc(sz, true);
    if (!b) return NTE_NO_MEMORY__;
    NC_ALG_NAME *an = (NC_ALG_NAME *)b; WCHAR *w = (WCHAR *)(b + pick.size() * sizeof(NC_ALG_NAME));
    for (size_t j = 0; j < pick.size(); j++) {
        const char *n = pick[j]->name;
        an[j].pszName = w; an[j].dwClass = pick[j]->cls; an[j].dwAlgOperations = pick[j]->ops; an[j].dwFlags = 0;
        while (*n) *w++ = (WCHAR)*n++;
        *w++ = 0;
    }
    *count = (DWORD)pick.size(); *list = an;
    return 0;
}
namespace {
/* the keys of a scope: name and algorithm, sorted by name */
std::vector<std::pair<std::string, std::string>> list_keys(bool machine)
{
    tt::KeepErrno keep_errno;
    std::vector<std::pair<std::string, std::string>> v;
    std::string dir = cr::key_dir("cng", machine);
    if (DIR *d = opendir(dir.c_str())) {
        while (dirent *e = readdir(d)) {
            std::string f = e->d_name;
            if (f.size() <= 4 || f.compare(f.size() - 4, 4, ".key")) continue;
            tt::TryBuf raw;
            nc_file nf;
            if (!read_file(dir + "/" + f, raw)) continue;
            if (raw.size() >= 4 && !memcmp(raw.data(), NC_FILE_MAGIC, 4)) {
                if (nc_parse(raw, &nf, false) && !nf.name.empty() && nc_path(nf.name, machine) == dir + "/" + f) v.emplace_back(nf.name, nf.alg);
                continue;
            }
            std::string name = cr::unhex_name(f.substr(0, f.size() - 4));   /* the old format */
            DWORD hdr = 0;
            EVP_PKEY *pk = cr::pkey_load_file(dir + "/" + f, &hdr);
            if (!pk) continue;
            std::string alg = alg_for(pk, (int)((hdr >> 16) & 0xF), false);
            EVP_PKEY_free(pk);
            if (!alg.empty()) v.emplace_back(name, alg);
        }
        closedir(d);
    }
    std::sort(v.begin(), v.end());
    return v;
}
}
static WINAPI LONG tt_NCryptEnumKeys(ULONG_PTR prov, const WCHAR *scope, NC_KEY_NAME **out, void **state, DWORD flags)
{
    nc_ref<nc_prov> p(as_ncprov(prov));
    if (!p) return NTE_INVALID_HANDLE__;
    if (!out || !state) return RPC_NULL_REF;
    if (!tt_mem_writable(out, sizeof *out) || !tt_mem_writable(state, sizeof *state)) return NTE_INVALID_PARAMETER__;
    if (scope && !tt_peek_len(scope, nullptr)) return NTE_INVALID_PARAMETER__;
    if (*state && !tt_mem_writable(*state, sizeof(size_t))) return NTE_INVALID_PARAMETER__;
    if (flags & ~(NCRYPT_SILENT | NCRYPT_MACHINE_KEY)) return NTE_BAD_FLAGS__;
    if (p->is_pcp) return NTE_NO_MORE_ITEMS__;   /* PCP stub: no hardware TPM keys */
    /* the state is a buffer of ours (freed with NCryptFreeBuffer) holding the position */
    size_t pos = *state ? *(size_t *)*state : 0;
    std::vector<std::pair<std::string, std::string>> keys = list_keys(flags & NCRYPT_MACHINE_KEY);
    if (pos >= keys.size()) return NTE_NO_MORE_ITEMS__;
    std::vector<WCHAR> wn = cr::u2w(keys[pos].first), wa = cr::u2w(keys[pos].second);
    BYTE *b = (BYTE *)tt_local_alloc(sizeof(NC_KEY_NAME) + (wn.size() + wa.size()) * 2, true);
    if (!b) return NTE_NO_MEMORY__;
    if (!*state && !(*state = tt_local_alloc(sizeof(size_t), true))) { tt_heap_free(b); return NTE_NO_MEMORY__; }
    NC_KEY_NAME *kn = (NC_KEY_NAME *)b;
    kn->pszName = (WCHAR *)(b + sizeof(NC_KEY_NAME)); memcpy(kn->pszName, wn.data(), wn.size() * 2);
    kn->pszAlgid = kn->pszName + wn.size(); memcpy(kn->pszAlgid, wa.data(), wa.size() * 2);
    kn->dwLegacyKeySpec = 0; kn->dwFlags = flags & NCRYPT_MACHINE_KEY;
    *out = kn;
    *(size_t *)*state = pos + 1;
    return 0;
}
static WINAPI LONG tt_NCryptEnumStorageProviders(DWORD *count, NC_PROV_NAME **list, DWORD flags)
{
    if (!count || !list) return RPC_NULL_REF;
    if (!tt_mem_writable(count, sizeof *count) || !tt_mem_writable(list, sizeof *list)) return NTE_INVALID_PARAMETER__;
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    std::vector<WCHAR> n0 = cr::u2w(KSP), n1 = cr::u2w(PCP);
    BYTE *b = (BYTE *)tt_local_alloc(2 * sizeof(NC_PROV_NAME) + (n0.size() * 2 + n1.size() * 2) * 2, true);
    if (!b) return NTE_NO_MEMORY__;
    NC_PROV_NAME *pn_ = (NC_PROV_NAME *)b;
    WCHAR *w = (WCHAR *)(b + 2 * sizeof(NC_PROV_NAME));
    auto put = [&](NC_PROV_NAME &dst, const std::vector<WCHAR> &s) {
        dst.pszName = w; memcpy(w, s.data(), s.size() * 2); w += s.size();
        dst.pszComment = w; memcpy(w, s.data(), s.size() * 2); w += s.size();
    };
    put(pn_[0], n0);
    put(pn_[1], n1);
    *count = 2; *list = pn_;
    return 0;
}
/* NCryptTranslateHandle: a CSP key (or the container's key of a spec) as an NCrypt key */
static WINAPI LONG tt_NCryptTranslateHandle(ULONG_PTR *prov, ULONG_PTR *key, ULONG_PTR legacy_prov, ULONG_PTR legacy_key, DWORD spec, DWORD flags)
{
    if (!key) return RPC_NULL_REF;
    if (!tt_mem_writable(key, sizeof *key)) return NTE_INVALID_PARAMETER__;
    if (prov && !tt_mem_writable(prov, sizeof *prov)) return NTE_INVALID_PARAMETER__;
    ULONG_PTR z = 0;
    if (!tt_poke_copy(key, &z, sizeof z)) return NTE_INVALID_PARAMETER__;
    if (prov && !tt_poke_copy(prov, &z, sizeof z)) return NTE_INVALID_PARAMETER__;
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    bool exportable = false;
    EVP_PKEY *pk = legacy_key ? cr::capi_key_pkey(legacy_key, &exportable) : cr::capi_prov_key(legacy_prov, spec, &exportable);
    if (!pk) return legacy_key || cr::capi_is_prov(legacy_prov) ? NTE_BAD_KEYSET___ : NTE_INVALID_HANDLE__;
    if (!EVP_PKEY_is_a(pk, "RSA")) { EVP_PKEY_free(pk); return NTE_NOT_SUPPORTED__; }   /* the CSPs here hold RSA keys only */
    nc_prov *p = nc_prov_new();
    nc_key *k = p ? new (std::nothrow) nc_key() : nullptr;
    if (!k) { if (p) nc_close((ULONG_PTR)p); EVP_PKEY_free(pk); return NTE_NO_MEMORY__; }
    k->prov = nc_prov_ref(p);
    k->alg = "RSA"; k->finalized = true; k->keyspec = spec; k->k = akey_of(pk, "RSA");
    /* the CSP key's own exportability (CRYPT_EXPORTABLE) carries over (bug: every translated key was
     * plaintext-exportable, so a non-exportable CSP key left through NCryptExportKey) */
    k->export_policy = exportable ? NC_ALLOW_EXPORT | NC_ALLOW_PLAINTEXT_EXPORT : 0;
    EVP_PKEY_free(pk);
    if (!k->k) { nc_put(k); nc_close((ULONG_PTR)p); return NTE_NO_MEMORY__; }
    k->refs.fetch_add(1, std::memory_order_relaxed);
    nc_ref<nc_key> kpin(k);
    if (!nc_register(k)) { nc_put(k); nc_close((ULONG_PTR)p); return NTE_NO_MEMORY__; }
    ULONG_PTR kh = (ULONG_PTR)k, ph = (ULONG_PTR)p;
    if (prov) {
        if (!tt_poke_copy(prov, &ph, sizeof ph)) {
            nc_close(kh);
            nc_close(ph);
            return NTE_INVALID_PARAMETER__;
        }
        if (!tt_poke_copy(key, &kh, sizeof kh)) {
            tt_poke_copy(prov, &z, sizeof z);
            nc_close(kh);
            nc_close(ph);
            return NTE_INVALID_PARAMETER__;
        }
    } else {
        if (!tt_poke_copy(key, &kh, sizeof kh)) {
            nc_close(kh);
            nc_close(ph);
            return NTE_INVALID_PARAMETER__;
        }
        nc_close(ph);
    }
    return 0;
}

/* ---- CNG Configuration Functions (bcrypt / ncrypt) ---- */
namespace {
struct BCRYPT_PROVIDER_NAME_ {
    WCHAR *pszProviderName;
};
struct CRYPT_INTERFACE_REG_ {
    ULONG  dwInterface;
    ULONG  dwFlags;
    ULONG  cFunctions;
    WCHAR **rgpszFunctions;
};
struct CRYPT_IMAGE_REG_ {
    WCHAR *pszImage;
    ULONG  cInterfaces;
    CRYPT_INTERFACE_REG_ **rgpInterfaces;
};
struct CRYPT_PROVIDER_REG_ {
    ULONG            cAliases;
    WCHAR          **rgpszAliases;
    CRYPT_IMAGE_REG_ *pUM;
    CRYPT_IMAGE_REG_ *pKM;
};
struct CRYPT_PROVIDERS_ {
    ULONG  cProviders;
    WCHAR **rgpszProviders;
};
struct CRYPT_CONTEXT_CONFIG_ {
    ULONG dwFlags;
    ULONG dwReserved;
};
struct CRYPT_CONTEXT_FUNCTION_CONFIG_ {
    ULONG dwFlags;
    ULONG dwReserved;
};
struct CRYPT_CONTEXTS_ {
    ULONG  cContexts;
    WCHAR **rgpszContexts;
};
struct CRYPT_CONTEXT_FUNCTIONS_ {
    ULONG  cFunctions;
    WCHAR **rgpszFunctions;
};
struct CRYPT_CONTEXT_FUNCTION_PROVIDERS_ {
    ULONG  cProviders;
    WCHAR **rgpszProviders;
};
struct CRYPT_PROPERTY_REF_ {
    WCHAR *pszProperty;
    ULONG  cbValue;
    BYTE  *pbValue;
};
struct CRYPT_IMAGE_REF_ {
    WCHAR *pszImage;
    ULONG  dwFlags;
};
struct CRYPT_PROVIDER_REF_ {
    ULONG               dwInterface;
    WCHAR              *pszFunction;
    WCHAR              *pszProvider;
    ULONG               cProperties;
    CRYPT_PROPERTY_REF_ **rgpProperties;
    CRYPT_IMAGE_REF_   *pUM;
    CRYPT_IMAGE_REF_   *pKM;
};
struct CRYPT_PROVIDER_REFS_ {
    ULONG               cProviders;
    CRYPT_PROVIDER_REF_ **rgpProviders;
};
struct CngCfgKey {
    ULONG table;
    std::string ctx;
    ULONG iface;
    bool operator==(const CngCfgKey &o) const { return table == o.table && iface == o.iface && ctx == o.ctx; }
};
struct CngCfgKeyHash {
    size_t operator()(const CngCfgKey &k) const {
        return std::hash<std::string>()(k.ctx) ^ (size_t(k.table) * 1315423911u) ^ (size_t(k.iface) * 2654435761u);
    }
};
struct CngProvInfo {
    std::string display_name;
    std::string image_um;
    std::vector<std::string> aliases;
};
struct CngCtxInfo {
    std::string display_name;
    ULONG flags = 0;
};
struct CngCfgState {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    bool initialized = false;
    std::unordered_map<CngCfgKey, std::vector<std::string>, CngCfgKeyHash> ctx_funcs;
    std::unordered_map<std::string, std::vector<std::string>> func_provs;
    std::unordered_map<std::string, CngProvInfo> providers;
    std::unordered_map<std::string, CngCtxInfo> contexts;        /* key: "<table>:<CTX_UPPER>" */
    std::unordered_map<std::string, ULONG> func_configs;         /* key: cng_fp_key */
    std::unordered_map<std::string, std::shared_ptr<tt::TryBuf>> func_props; /* key: cng_fp_key + "|" + PROP_UPPER */
    std::unordered_map<HANDLE, tt::Ref> notify_events;
};
pthread_once_t g_cng_cfg_once = PTHREAD_ONCE_INIT;
CngCfgState *g_cng_cfg = nullptr;
alignas(CngCfgState) unsigned char g_cng_cfg_buf[sizeof(CngCfgState)];
void cng_cfg_construct(void)
{
    CngCfgState *s = new (g_cng_cfg_buf) CngCfgState();
    __atomic_store_n(&g_cng_cfg, s, __ATOMIC_RELEASE);
}
WINAPI __attribute__((noinline, cold)) CngCfgState *cng_cfg_init()
{
    pthread_once(&g_cng_cfg_once, cng_cfg_construct);
    return __atomic_load_n(&g_cng_cfg, __ATOMIC_ACQUIRE);
}
inline CngCfgState &cng_cfg()
{
    CngCfgState *s = __atomic_load_n(&g_cng_cfg, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *cng_cfg_init();
}

std::string cng_upper(const std::string &s)
{
    std::string r = s;
    for (char &c : r) if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    return r;
}

bool cng_read_wstr(const WCHAR *w, std::string &out, size_t = 0)
{
    out.clear();
    std::u16string tmp;
    if (!tt_peek_guest_wstr(w, tmp) || tmp.empty()) return false;
    out = cr::w2u((const WCHAR *)tmp.c_str());
    return !out.empty();
}

std::string cng_ctx_key(ULONG table, const std::string &ctx_u)
{
    char hdr[32];
    snprintf(hdr, sizeof(hdr), "%u:", (unsigned)table);
    return std::string(hdr) + ctx_u;
}

std::string cng_fp_key(ULONG table, const std::string &ctx_u, ULONG iface, const std::string &fn_u)
{
    char hdr[48];
    snprintf(hdr, sizeof(hdr), "%u:%u:", (unsigned)table, (unsigned)iface);
    return std::string(hdr) + ctx_u + "|" + fn_u;
}

void cng_notify_unlock(CngCfgState &st, tt::SysvScopedLock &lk)
{
    if (st.notify_events.empty()) { lk.unlock(); return; }
    std::vector<tt::Ref> evs;
    if (tt::try_vec_grow(evs, st.notify_events.size())) {
        for (const auto &kv : st.notify_events) {
            if (tt_object_try_ref(kv.second.get())) evs.emplace_back(kv.second.get());
        }
    }
    lk.unlock();
    for (auto &ev : evs) tt_event_set(ev.get());
}

bool cng_try_assign_cstr(std::string &dst, const char *s) noexcept
{
    size_t n = strlen(s);
    if (!tt::try_str_reserve(dst, n)) return false;
    dst.assign(s, n);
    return true;
}

bool cng_try_copy_str(std::string &dst, const std::string &src) noexcept
{
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst = src;
    return true;
}

bool cng_try_upper_str(std::string &dst, const std::string &src) noexcept
{
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst.assign(src.data(), src.size());
    for (char &c : dst) if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    return true;
}

bool cng_try_fp_key(std::string &dst, ULONG table, const std::string &ctx_u, ULONG iface, const std::string &fn) noexcept
{
    char hdr[48];
    int hlen = snprintf(hdr, sizeof(hdr), "%u:%u:", (unsigned)table, (unsigned)iface);
    if (hlen < 0) return false;
    size_t need = 0;
    if (!tt::checked_add((size_t)hlen, ctx_u.size(), &need) ||
        !tt::checked_add(need, (size_t)1u, &need) ||
        !tt::checked_add(need, fn.size(), &need) ||
        !tt::try_str_reserve(dst, need))
        return false;
    dst.assign(hdr, (size_t)hlen);
    dst.append(ctx_u);
    dst.push_back('|');
    size_t fstart = dst.size();
    dst.append(fn);
    for (size_t i = fstart; i < dst.size(); i++) {
        if (dst[i] >= 'a' && dst[i] <= 'z') dst[i] = (char)(dst[i] - 'a' + 'A');
    }
    return true;
}

bool cng_try_copy_str_vec(std::vector<std::string> &dst, const std::vector<std::string> &src) noexcept
{
    if (!tt::try_vec_grow(dst, src.size())) return false;
    for (const auto &s : src) {
        std::string c;
        if (!cng_try_copy_str(c, s)) return false;
        dst.push_back(std::move(c));
    }
    return true;
}

bool cng_cfg_init_locked(CngCfgState &st)
{
    if (st.initialized) return true;
    constexpr ULONG CRYPT_LOCAL_ = 1u;
    constexpr ULONG BCRYPT_CIPHER_IF_ = 1u, BCRYPT_HASH_IF_ = 2u, BCRYPT_ASYM_IF_ = 3u,
                    BCRYPT_SECRET_IF_ = 4u, BCRYPT_SIGN_IF_ = 5u, BCRYPT_RNG_IF_ = 6u,
                    NCRYPT_KSP_IF_ = 0x00010001u, NCRYPT_SCHANNEL_IF_ = 0x00010002u;
    auto add_prov = [&](const char *k, const char *dn, const char *img) -> bool {
        std::string ks;
        CngProvInfo pi;
        if (!cng_try_assign_cstr(ks, k) || !cng_try_assign_cstr(pi.display_name, dn) ||
            !cng_try_assign_cstr(pi.image_um, img) || !tt::try_hash_insert_probe(st.providers))
            return false;
        st.providers.emplace(std::move(ks), std::move(pi));
        return true;
    };
    auto add_ctx = [&](const char *k, const char *dn) -> bool {
        std::string ks;
        CngCtxInfo ci;
        if (!cng_try_assign_cstr(ks, k) || !cng_try_assign_cstr(ci.display_name, dn) ||
            !tt::try_hash_insert_probe(st.contexts))
            return false;
        st.contexts.emplace(std::move(ks), std::move(ci));
        return true;
    };
    auto add_funcs = [&](const char *ctx_name, ULONG iface, const char *const *arr, size_t cnt) -> bool {
        CngCfgKey k{ CRYPT_LOCAL_, {}, iface };
        std::vector<std::string> v;
        if (!cng_try_assign_cstr(k.ctx, ctx_name) || !tt::try_vec_grow(v, cnt)) return false;
        for (size_t i = 0; i < cnt; i++) {
            std::string fs;
            if (!cng_try_assign_cstr(fs, arr[i])) return false;
            v.push_back(std::move(fs));
        }
        if (!tt::try_hash_insert_probe(st.ctx_funcs)) return false;
        st.ctx_funcs.emplace(std::move(k), std::move(v));
        return true;
    };
    static const char *const f_cipher[] = { "AES", "3DES", "DES", "RC4", "RC2" };
    static const char *const f_hash[]   = { "SHA256", "SHA384", "SHA512", "SHA1", "MD5" };
    static const char *const f_asym[]   = { "RSA" };
    static const char *const f_secret[] = { "ECDH_P256", "ECDH_P384", "ECDH_P521", "DH" };
    static const char *const f_sign[]   = { "RSA", "ECDSA_P256", "ECDSA_P384", "ECDSA_P521", "DSA" };
    static const char *const f_rng[]    = { "RNG" };
    static const char *const f_ksp[]    = { "RSA", "ECDSA_P256", "ECDSA_P384", "ECDH_P256", "ECDH_P384" };
    static const char *const f_ssl[]    = {
        "TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        "TLS_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_128_GCM_SHA256"
    };
    if (!add_prov("MICROSOFT PRIMITIVE PROVIDER", "Microsoft Primitive Provider", "bcryptprimitives.dll") ||
        !add_prov("MICROSOFT SOFTWARE KEY STORAGE PROVIDER", "Microsoft Software Key Storage Provider", "ncryptprov.dll") ||
        !add_prov("MICROSOFT SSL PROTOCOL PROVIDER", "Microsoft SSL Protocol Provider", "ncryptsslp.dll") ||
        !add_ctx("1:DEFAULT", "Default") ||
        !add_ctx("1:SSL", "SSL") ||
        !add_funcs("DEFAULT", BCRYPT_CIPHER_IF_, f_cipher, sizeof(f_cipher) / sizeof(f_cipher[0])) ||
        !add_funcs("DEFAULT", BCRYPT_HASH_IF_, f_hash, sizeof(f_hash) / sizeof(f_hash[0])) ||
        !add_funcs("DEFAULT", BCRYPT_ASYM_IF_, f_asym, sizeof(f_asym) / sizeof(f_asym[0])) ||
        !add_funcs("DEFAULT", BCRYPT_SECRET_IF_, f_secret, sizeof(f_secret) / sizeof(f_secret[0])) ||
        !add_funcs("DEFAULT", BCRYPT_SIGN_IF_, f_sign, sizeof(f_sign) / sizeof(f_sign[0])) ||
        !add_funcs("DEFAULT", BCRYPT_RNG_IF_, f_rng, sizeof(f_rng) / sizeof(f_rng[0])) ||
        !add_funcs("DEFAULT", NCRYPT_KSP_IF_, f_ksp, sizeof(f_ksp) / sizeof(f_ksp[0])) ||
        !add_funcs("SSL", NCRYPT_SCHANNEL_IF_, f_ssl, sizeof(f_ssl) / sizeof(f_ssl[0]))) {
        st.providers.clear();
        st.contexts.clear();
        st.ctx_funcs.clear();
        return false;
    }
    st.initialized = true;
    return true;
}

template <class ListStruct>
NTSTATUS_ cng_pack_str_list(const std::vector<std::string> &items, ULONG *buflen, ListStruct **buffer)
{
    std::vector<std::vector<WCHAR>> names;
    names.reserve(items.size());
    for (const auto &s : items) names.push_back(cr::u2w(s));
    size_t ptr_bytes = 0, total = 0;
    if (!tt::checked_mul(names.size(), sizeof(WCHAR *), &ptr_bytes) ||
        !tt::checked_add(sizeof(ListStruct), ptr_bytes, &total))
        return ST_NO_MEMORY;
    for (const auto &w : names) {
        size_t wb = 0;
        if (!tt::checked_mul(w.size(), sizeof(WCHAR), &wb) || !tt::checked_add(total, wb, &total))
            return ST_NO_MEMORY;
    }
    if (total > 0x7FFFFFFFu) return ST_NO_MEMORY;
    ListStruct *dst = *buffer;
    bool allocated = !dst;
    if (dst) {
        if (*buflen < (ULONG)total) { *buflen = (ULONG)total; return ST_BUFFER_TOO_SMALL; }
        if (!tt_mem_writable(dst, total)) return ST_INVALID_PARAMETER;
    } else {
        dst = (ListStruct *)tt_heap_alloc(total, true);
        if (!dst) return ST_NO_MEMORY;
    }
    WCHAR **ptrs = names.empty() ? nullptr : (WCHAR **)((BYTE *)dst + sizeof(ListStruct));
    WCHAR *strp = (WCHAR *)((BYTE *)dst + sizeof(ListStruct) + ptr_bytes);
    for (size_t i = 0; i < names.size(); i++) {
        ptrs[i] = strp;
        memcpy(strp, names[i].data(), names[i].size() * sizeof(WCHAR));
        strp += names[i].size();
    }
    *(ULONG *)dst = (ULONG)names.size();
    *(WCHAR ***)((BYTE *)dst + offsetof(CRYPT_CONTEXTS_, rgpszContexts)) = ptrs;
    ULONG total_u = (ULONG)total;
    if (!tt_poke(buflen, total_u) || !tt_poke(buffer, dst)) {
        if (allocated) tt_heap_free(dst);
        return ST_INVALID_PARAMETER;
    }
    return ST_OK;
}
}

static WINAPI NTSTATUS_ tt_BCryptAddContextFunction(ULONG table, const WCHAR *ctx, ULONG iface, const WCHAR *func, ULONG pos)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    constexpr ULONG CRYPT_PRIORITY_BOTTOM_ = 0xFFFFFFFFu;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    std::string ctx_s, func_s;
    if (!cng_read_wstr(ctx, ctx_s) || !cng_read_wstr(func, func_s)) return ST_INVALID_PARAMETER;
    std::string cu = cng_upper(ctx_s);
    std::string ck = cng_ctx_key(table, cu);
    CngCfgKey cfg_k{ table, std::move(cu), iface };
    auto &st = cng_cfg();
    tt::SysvScopedLock lk(st.lock);
    if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
    if (st.contexts.find(ck) == st.contexts.end())
        return (NTSTATUS_)0xC0000225u /* STATUS_NOT_FOUND */;
    auto fit = st.ctx_funcs.find(cfg_k);
    if (fit == st.ctx_funcs.end()) {
        std::vector<std::string> nv;
        if (!tt::try_vec_grow(nv, 1u)) return ST_NO_MEMORY;
        nv.push_back(std::move(func_s));
        if (!tt::try_hash_insert_probe(st.ctx_funcs)) return ST_NO_MEMORY;
        st.ctx_funcs.emplace(std::move(cfg_k), std::move(nv));
    } else {
        auto &vec = fit->second;
        auto existing = vec.end();
        for (auto it = vec.begin(); it != vec.end(); ++it) {
            if (strcasecmp(it->c_str(), func_s.c_str()) == 0) { existing = it; break; }
        }
        if (existing != vec.end()) {
            vec.erase(existing);
        } else if (!tt::try_vec_grow(vec, vec.size() + 1u)) {
            return ST_NO_MEMORY;
        }
        if (pos == CRYPT_PRIORITY_BOTTOM_) vec.push_back(std::move(func_s));
        else vec.insert(vec.begin() + (ptrdiff_t)std::min<size_t>(pos, vec.size()), std::move(func_s));
    }
    cng_notify_unlock(st, lk);
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptRemoveContextFunction(ULONG table, const WCHAR *ctx, ULONG iface, const WCHAR *func)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    constexpr NTSTATUS_ ST_NOT_FOUND_ = (NTSTATUS_)0xC0000225u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    std::string ctx_s, func_s;
    if (!cng_read_wstr(ctx, ctx_s) || !cng_read_wstr(func, func_s)) return ST_INVALID_PARAMETER;
    CngCfgKey cfg_k{ table, cng_upper(ctx_s), iface };
    auto &st = cng_cfg();
    tt::SysvScopedLock lk(st.lock);
    if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
    auto it = st.ctx_funcs.find(cfg_k);
    if (it == st.ctx_funcs.end()) return ST_NOT_FOUND_;
    for (auto vit = it->second.begin(); vit != it->second.end(); ++vit) {
        if (strcasecmp(vit->c_str(), func_s.c_str()) == 0) {
            it->second.erase(vit);
            cng_notify_unlock(st, lk);
            return ST_OK;
        }
    }
    return ST_NOT_FOUND_;
}

static WINAPI NTSTATUS_ tt_BCryptAddContextFunctionProvider(ULONG table, const WCHAR *ctx, ULONG iface, const WCHAR *func,
                                                            const WCHAR *provider, ULONG pos)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    constexpr ULONG CRYPT_PRIORITY_BOTTOM_ = 0xFFFFFFFFu;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    std::string ctx_s, func_s, prov_s;
    if (!cng_read_wstr(ctx, ctx_s) || !cng_read_wstr(func, func_s) || !cng_read_wstr(provider, prov_s))
        return ST_INVALID_PARAMETER;
    std::string cu = cng_upper(ctx_s);
    std::string ck = cng_ctx_key(table, cu);
    std::string fpk = cng_fp_key(table, cu, iface, cng_upper(func_s));
    auto &st = cng_cfg();
    tt::SysvScopedLock lk(st.lock);
    if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
    if (st.contexts.find(ck) == st.contexts.end())
        return (NTSTATUS_)0xC0000225u /* STATUS_NOT_FOUND */;
    auto fit = st.func_provs.find(fpk);
    if (fit == st.func_provs.end()) {
        std::vector<std::string> nv;
        if (!tt::try_vec_grow(nv, 1u)) return ST_NO_MEMORY;
        nv.push_back(std::move(prov_s));
        if (!tt::try_hash_insert_probe(st.func_provs)) return ST_NO_MEMORY;
        st.func_provs.emplace(std::move(fpk), std::move(nv));
    } else {
        auto &vec = fit->second;
        auto existing = vec.end();
        for (auto it = vec.begin(); it != vec.end(); ++it) {
            if (strcasecmp(it->c_str(), prov_s.c_str()) == 0) { existing = it; break; }
        }
        if (existing != vec.end()) {
            vec.erase(existing);
        } else if (!tt::try_vec_grow(vec, vec.size() + 1u)) {
            return ST_NO_MEMORY;
        }
        if (pos == CRYPT_PRIORITY_BOTTOM_) vec.push_back(std::move(prov_s));
        else vec.insert(vec.begin() + (ptrdiff_t)std::min<size_t>(pos, vec.size()), std::move(prov_s));
    }
    cng_notify_unlock(st, lk);
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptRemoveContextFunctionProvider(ULONG table, const WCHAR *ctx, ULONG iface, const WCHAR *func,
                                                               const WCHAR *provider)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    constexpr NTSTATUS_ ST_NOT_FOUND_ = (NTSTATUS_)0xC0000225u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    std::string ctx_s, func_s, prov_s;
    if (!cng_read_wstr(ctx, ctx_s) || !cng_read_wstr(func, func_s) || !cng_read_wstr(provider, prov_s))
        return ST_INVALID_PARAMETER;
    std::string fpk = cng_fp_key(table, cng_upper(ctx_s), iface, cng_upper(func_s));
    auto &st = cng_cfg();
    tt::SysvScopedLock lk(st.lock);
    if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
    auto it = st.func_provs.find(fpk);
    if (it == st.func_provs.end()) return ST_NOT_FOUND_;
    for (auto vit = it->second.begin(); vit != it->second.end(); ++vit) {
        if (strcasecmp(vit->c_str(), prov_s.c_str()) == 0) {
            it->second.erase(vit);
            cng_notify_unlock(st, lk);
            return ST_OK;
        }
    }
    return ST_NOT_FOUND_;
}

static WINAPI NTSTATUS_ tt_BCryptEnumContextFunctions(ULONG table, const WCHAR *ctx, ULONG iface, ULONG *buflen,
                                                      CRYPT_CONTEXT_FUNCTIONS_ **buffer)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    constexpr NTSTATUS_ ST_NOT_FOUND_ = (NTSTATUS_)0xC0000225u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    if (!buflen || !buffer || !tt_mem_writable(buflen, sizeof(*buflen)) || !tt_mem_writable(buffer, sizeof(*buffer)))
        return ST_INVALID_PARAMETER;
    std::string ctx_s;
    if (!cng_read_wstr(ctx, ctx_s)) return ST_INVALID_PARAMETER;
    CngCfgKey cfg_k{ table, cng_upper(ctx_s), iface };
    std::vector<std::string> items;
    {
        auto &st = cng_cfg();
        tt::SysvScopedLock lk(st.lock);
        if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
        auto it = st.ctx_funcs.find(cfg_k);
        if (it == st.ctx_funcs.end()) return ST_NOT_FOUND_;
        if (!cng_try_copy_str_vec(items, it->second)) return ST_NO_MEMORY;
    }
    return cng_pack_str_list(items, buflen, buffer);
}

static WINAPI NTSTATUS_ tt_BCryptRegisterProvider(const WCHAR *provider, ULONG flags, CRYPT_PROVIDER_REG_ *reg)
{
    constexpr ULONG CRYPT_OVERWRITE_ = 1u;
    constexpr NTSTATUS_ ST_OBJECT_NAME_COLLISION_ = (NTSTATUS_)0xC0000035u;
    if (flags & ~CRYPT_OVERWRITE_) return ST_INVALID_PARAMETER;
    std::string prov_s;
    CRYPT_PROVIDER_REG_ reg_snap{};
    if (!cng_read_wstr(provider, prov_s) || !reg || !tt_peek_copy(&reg_snap, reg, sizeof(reg_snap)))
        return ST_INVALID_PARAMETER;
    std::vector<std::string> aliases;
    if (reg_snap.cAliases > 0) {
        size_t abytes = 0;
        if (!reg_snap.rgpszAliases ||
            !tt::checked_mul((size_t)reg_snap.cAliases, sizeof(WCHAR *), &abytes) ||
            !tt_mem_readable(reg_snap.rgpszAliases, abytes))
            return ST_INVALID_PARAMETER;
        if (!tt::try_vec_grow(aliases, (size_t)reg_snap.cAliases)) return ST_NO_MEMORY;
        for (ULONG i = 0; i < reg_snap.cAliases; i++) {
            WCHAR *alias_ptr = nullptr;
            if (!tt_peek_copy(&alias_ptr, reg_snap.rgpszAliases + i, sizeof(alias_ptr)))
                return ST_INVALID_PARAMETER;
            std::string a;
            if (!cng_read_wstr(alias_ptr, a)) return ST_INVALID_PARAMETER;
            aliases.push_back(std::move(a));
        }
    }
    std::string img_um = "bcryptprimitives.dll";
    if (reg_snap.pUM) {
        CRYPT_IMAGE_REG_ img_snap{};
        if (tt_peek_copy(&img_snap, reg_snap.pUM, sizeof(img_snap)) && img_snap.pszImage) {
            std::string tmp;
            if (cng_read_wstr(img_snap.pszImage, tmp)) img_um = std::move(tmp);
        }
    }
    std::string key = cng_upper(prov_s);
    auto &st = cng_cfg();
    tt::SysvScopedLock lk(st.lock);
    if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
    auto it = st.providers.find(key);
    if (it != st.providers.end()) {
        if (!(flags & CRYPT_OVERWRITE_)) return ST_OBJECT_NAME_COLLISION_;
        it->second = { std::move(prov_s), std::move(img_um), std::move(aliases) };
    } else {
        if (!tt::try_hash_insert_probe(st.providers)) return ST_NO_MEMORY;
        st.providers.emplace(std::move(key), CngProvInfo{ std::move(prov_s), std::move(img_um), std::move(aliases) });
    }
    cng_notify_unlock(st, lk);
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptUnregisterProvider(const WCHAR *provider)
{
    constexpr NTSTATUS_ ST_NOT_FOUND_ = (NTSTATUS_)0xC0000225u;
    std::string prov_s;
    if (!cng_read_wstr(provider, prov_s)) return ST_INVALID_PARAMETER;
    std::string key = cng_upper(prov_s);
    auto &st = cng_cfg();
    tt::SysvScopedLock lk(st.lock);
    if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
    auto it = st.providers.find(key);
    if (it == st.providers.end()) return ST_NOT_FOUND_;
    st.providers.erase(it);
    cng_notify_unlock(st, lk);
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptEnumProviders(const WCHAR *alg_id, ULONG *impl_count, BCRYPT_PROVIDER_NAME_ **impl_list, ULONG flags)
{
    if (flags != 0) return ST_INVALID_PARAMETER;
    if (!impl_count || !impl_list || !tt_mem_writable(impl_count, sizeof(*impl_count)) ||
        !tt_mem_writable(impl_list, sizeof(*impl_list)))
        return ST_INVALID_PARAMETER;
    std::string alg_s;
    if (!cng_read_wstr(alg_id, alg_s)) return ST_INVALID_PARAMETER;
    const alg_desc *d = alg_find(alg_s);
    if (!d) d = alg_find(cng_upper(alg_s));
    if (!d) { *impl_count = 0; *impl_list = nullptr; return ST_NOT_FOUND; }
    std::vector<WCHAR> wprov = cr::u2w("Microsoft Primitive Provider");
    size_t total = sizeof(BCRYPT_PROVIDER_NAME_) + wprov.size() * sizeof(WCHAR);
    BYTE *buf = (BYTE *)tt_heap_alloc(total, true);
    if (!buf) return ST_NO_MEMORY;
    BCRYPT_PROVIDER_NAME_ *arr = (BCRYPT_PROVIDER_NAME_ *)buf;
    WCHAR *strp = (WCHAR *)(buf + sizeof(BCRYPT_PROVIDER_NAME_));
    memcpy(strp, wprov.data(), wprov.size() * sizeof(WCHAR));
    arr[0].pszProviderName = strp;
    *impl_count = 1;
    *impl_list = arr;
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptEnumRegisteredProviders(ULONG *buflen, CRYPT_PROVIDERS_ **buffer)
{
    if (!buflen || !buffer || !tt_mem_writable(buflen, sizeof(*buflen)) || !tt_mem_writable(buffer, sizeof(*buffer)))
        return ST_INVALID_PARAMETER;
    std::vector<std::string> names;
    {
        auto &st = cng_cfg();
        tt::SysvScopedLock lk(st.lock);
        if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
        if (!tt::try_vec_grow(names, st.providers.size())) return ST_NO_MEMORY;
        for (const auto &kv : st.providers) {
            std::string dn;
            if (!cng_try_copy_str(dn, kv.second.display_name)) return ST_NO_MEMORY;
            names.push_back(std::move(dn));
        }
    }
    return cng_pack_str_list(names, buflen, buffer);
}

static WINAPI NTSTATUS_ tt_BCryptQueryProviderRegistration(const WCHAR *provider, ULONG mode, ULONG iface,
                                                          ULONG *buflen, CRYPT_PROVIDER_REG_ **buffer)
{
    constexpr ULONG CRYPT_UM_ = 1u, CRYPT_KM_ = 2u, CRYPT_MM_ = 3u, CRYPT_ANY_ = 4u;
    if (mode != CRYPT_UM_ && mode != CRYPT_KM_ && mode != CRYPT_MM_ && mode != CRYPT_ANY_)
        return ST_INVALID_PARAMETER;
    if (!buflen || !buffer || !tt_mem_writable(buflen, sizeof(*buflen)) || !tt_mem_writable(buffer, sizeof(*buffer)))
        return ST_INVALID_PARAMETER;
    std::string prov_s;
    if (!cng_read_wstr(provider, prov_s)) return ST_INVALID_PARAMETER;
    std::string prov_u = cng_upper(prov_s);
    CngProvInfo info;
    std::vector<std::pair<ULONG, std::vector<std::string>>> ifaces;
    {
        auto &st = cng_cfg();
        tt::SysvScopedLock lk(st.lock);
        if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
        auto it = st.providers.find(prov_u);
        if (it == st.providers.end()) return ST_NOT_FOUND;
        if (!cng_try_copy_str(info.display_name, it->second.display_name) ||
            !cng_try_copy_str(info.image_um, it->second.image_um) ||
            !cng_try_copy_str_vec(info.aliases, it->second.aliases))
            return ST_NO_MEMORY;
        bool is_prim = strcasecmp(info.display_name.c_str(), "Microsoft Primitive Provider") == 0;
        bool is_ksp  = strcasecmp(info.display_name.c_str(), "Microsoft Software Key Storage Provider") == 0;
        bool is_ssl  = strcasecmp(info.display_name.c_str(), "Microsoft SSL Protocol Provider") == 0;
        for (const auto &kv : st.ctx_funcs) {
            if (iface != 0 && kv.first.iface != iface) continue;
            if (kv.first.table != 1u) continue;
            bool match = (is_prim && kv.first.iface <= 6u) ||
                         (is_ksp && kv.first.iface == 0x00010001u) ||
                         (is_ssl && kv.first.iface == 0x00010002u);
            if (match) {
                std::vector<std::string> fns;
                if (!cng_try_copy_str_vec(fns, kv.second) ||
                    !tt::try_vec_grow(ifaces, ifaces.size() + 1u))
                    return ST_NO_MEMORY;
                ifaces.push_back({ kv.first.iface, std::move(fns) });
            }
        }
    }
    std::vector<std::vector<WCHAR>> w_aliases;
    for (const auto &a : info.aliases) w_aliases.push_back(cr::u2w(a));
    std::vector<WCHAR> w_img = cr::u2w(info.image_um.empty() ? "bcryptprimitives.dll" : info.image_um);
    std::vector<std::pair<ULONG, std::vector<std::vector<WCHAR>>>> w_ifaces;
    for (const auto &pr : ifaces) {
        std::vector<std::vector<WCHAR>> wf;
        for (const auto &fn : pr.second) wf.push_back(cr::u2w(fn));
        w_ifaces.push_back({ pr.first, std::move(wf) });
    }
    auto align_checked = [](size_t v, size_t *out_v) -> bool {
        size_t tmp = 0;
        if (!tt::checked_add(v, sizeof(void *) - 1, &tmp)) return false;
        *out_v = tmp & ~(sizeof(void *) - 1);
        return true;
    };
    auto add_arr = [&](size_t cur, size_t cnt, size_t elem, size_t *out_v) -> bool {
        size_t prod = 0, sum = 0;
        return tt::checked_mul(cnt, elem, &prod) && tt::checked_add(cur, prod, &sum) && align_checked(sum, out_v);
    };
    size_t total = 0;
    if (!align_checked(sizeof(CRYPT_PROVIDER_REG_), &total)) return ST_NO_MEMORY;
    size_t off_aliases_ptrs = total;
    if (!add_arr(total, w_aliases.size(), sizeof(WCHAR *), &total)) return ST_NO_MEMORY;
    size_t off_um = total;
    bool emit_um = (mode == CRYPT_UM_ || mode == CRYPT_MM_ || mode == CRYPT_ANY_);
    size_t off_iface_ptrs = 0, off_iface_structs = 0, off_fn_ptrs_start = 0;
    if (emit_um) {
        size_t tmp = 0;
        if (!tt::checked_add(total, sizeof(CRYPT_IMAGE_REG_), &tmp) || !align_checked(tmp, &total)) return ST_NO_MEMORY;
        off_iface_ptrs = total;
        if (!add_arr(total, w_ifaces.size(), sizeof(CRYPT_INTERFACE_REG_ *), &total)) return ST_NO_MEMORY;
        off_iface_structs = total;
        if (!add_arr(total, w_ifaces.size(), sizeof(CRYPT_INTERFACE_REG_), &total)) return ST_NO_MEMORY;
        off_fn_ptrs_start = total;
        for (const auto &wi : w_ifaces)
            if (!add_arr(total, wi.second.size(), sizeof(WCHAR *), &total)) return ST_NO_MEMORY;
    }
    size_t off_strings = total;
    auto add_wstr_bytes = [&](size_t wlen) -> bool {
        size_t wb = 0;
        return tt::checked_mul(wlen, sizeof(WCHAR), &wb) && tt::checked_add(total, wb, &total);
    };
    for (const auto &wa : w_aliases) if (!add_wstr_bytes(wa.size())) return ST_NO_MEMORY;
    if (emit_um) {
        if (!add_wstr_bytes(w_img.size())) return ST_NO_MEMORY;
        for (const auto &wi : w_ifaces)
            for (const auto &wf : wi.second) if (!add_wstr_bytes(wf.size())) return ST_NO_MEMORY;
    }
    if (total > 0x7FFFFFFFu) return ST_NO_MEMORY;
    CRYPT_PROVIDER_REG_ *dst = *buffer;
    if (dst) {
        if (*buflen < (ULONG)total) { *buflen = (ULONG)total; return ST_BUFFER_TOO_SMALL; }
        if (!tt_mem_writable(dst, total)) return ST_INVALID_PARAMETER;
        memset(dst, 0, total);
    } else {
        dst = (CRYPT_PROVIDER_REG_ *)tt_heap_alloc(total, true);
        if (!dst) return ST_NO_MEMORY;
    }
    BYTE *base = (BYTE *)dst;
    WCHAR *strp = (WCHAR *)(base + off_strings);
    dst->cAliases = (ULONG)w_aliases.size();
    if (!w_aliases.empty()) {
        WCHAR **ap = (WCHAR **)(base + off_aliases_ptrs);
        dst->rgpszAliases = ap;
        for (size_t i = 0; i < w_aliases.size(); i++) {
            ap[i] = strp;
            memcpy(strp, w_aliases[i].data(), w_aliases[i].size() * sizeof(WCHAR));
            strp += w_aliases[i].size();
        }
    }
    if (emit_um) {
        CRYPT_IMAGE_REG_ *um = (CRYPT_IMAGE_REG_ *)(base + off_um);
        dst->pUM = um;
        um->pszImage = strp;
        memcpy(strp, w_img.data(), w_img.size() * sizeof(WCHAR));
        strp += w_img.size();
        um->cInterfaces = (ULONG)w_ifaces.size();
        if (!w_ifaces.empty()) {
            CRYPT_INTERFACE_REG_ **ip = (CRYPT_INTERFACE_REG_ **)(base + off_iface_ptrs);
            CRYPT_INTERFACE_REG_ *is = (CRYPT_INTERFACE_REG_ *)(base + off_iface_structs);
            um->rgpInterfaces = ip;
            size_t fn_ptr_off = off_fn_ptrs_start;
            for (size_t i = 0; i < w_ifaces.size(); i++) {
                ip[i] = &is[i];
                is[i].dwInterface = w_ifaces[i].first;
                is[i].dwFlags = 0;
                is[i].cFunctions = (ULONG)w_ifaces[i].second.size();
                if (!w_ifaces[i].second.empty()) {
                    WCHAR **fp = (WCHAR **)(base + fn_ptr_off);
                    is[i].rgpszFunctions = fp;
                    for (size_t j = 0; j < w_ifaces[i].second.size(); j++) {
                        fp[j] = strp;
                        memcpy(strp, w_ifaces[i].second[j].data(), w_ifaces[i].second[j].size() * sizeof(WCHAR));
                        strp += w_ifaces[i].second[j].size();
                    }
                    add_arr(fn_ptr_off, w_ifaces[i].second.size(), sizeof(WCHAR *), &fn_ptr_off);
                }
            }
        }
    }
    *buflen = (ULONG)total;
    *buffer = dst;
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptCreateContext(ULONG table, const WCHAR *ctx, CRYPT_CONTEXT_CONFIG_ *cfg)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    constexpr NTSTATUS_ ST_OBJECT_NAME_COLLISION_ = (NTSTATUS_)0xC0000035u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    std::string ctx_s;
    if (!cng_read_wstr(ctx, ctx_s)) return ST_INVALID_PARAMETER;
    ULONG flags = 0;
    if (cfg) {
        if (!tt_mem_readable(cfg, sizeof(*cfg))) return ST_INVALID_PARAMETER;
        flags = cfg->dwFlags;
    }
    std::string k = cng_ctx_key(table, cng_upper(ctx_s));
    auto &st = cng_cfg();
    tt::SysvScopedLock lk(st.lock);
    if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
    if (st.contexts.find(k) != st.contexts.end()) return ST_OBJECT_NAME_COLLISION_;
    if (!tt::try_hash_insert_probe(st.contexts)) return ST_NO_MEMORY;
    st.contexts.emplace(std::move(k), CngCtxInfo{ std::move(ctx_s), flags });
    cng_notify_unlock(st, lk);
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptDeleteContext(ULONG table, const WCHAR *ctx)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    std::string ctx_s;
    if (!cng_read_wstr(ctx, ctx_s)) return ST_INVALID_PARAMETER;
    std::string cu = cng_upper(ctx_s);
    std::string ck = cng_ctx_key(table, cu);
    auto &st = cng_cfg();
    tt::SysvScopedLock lk(st.lock);
    if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
    auto it = st.contexts.find(ck);
    if (it == st.contexts.end()) return ST_NOT_FOUND;
    st.contexts.erase(it);
    for (auto fit = st.ctx_funcs.begin(); fit != st.ctx_funcs.end();) {
        if (fit->first.table == table && fit->first.ctx == cu) fit = st.ctx_funcs.erase(fit);
        else ++fit;
    }
    cng_notify_unlock(st, lk);
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptEnumContexts(ULONG table, ULONG *buflen, CRYPT_CONTEXTS_ **buffer)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    if (!buflen || !buffer || !tt_mem_writable(buflen, sizeof(*buflen)) || !tt_mem_writable(buffer, sizeof(*buffer)))
        return ST_INVALID_PARAMETER;
    char prefix[32];
    snprintf(prefix, sizeof(prefix), "%u:", (unsigned)table);
    size_t plen = strlen(prefix);
    std::vector<std::string> items;
    {
        auto &st = cng_cfg();
        tt::SysvScopedLock lk(st.lock);
        if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
        for (const auto &kv : st.contexts) {
            if (kv.first.compare(0, plen, prefix) == 0) {
                std::string dn;
                if (!cng_try_copy_str(dn, kv.second.display_name) ||
                    !tt::try_vec_grow(items, items.size() + 1u))
                    return ST_NO_MEMORY;
                items.push_back(std::move(dn));
            }
        }
    }
    return cng_pack_str_list(items, buflen, buffer);
}

static WINAPI NTSTATUS_ tt_BCryptConfigureContext(ULONG table, const WCHAR *ctx, CRYPT_CONTEXT_CONFIG_ *cfg)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    std::string ctx_s;
    if (!cng_read_wstr(ctx, ctx_s) || !cfg || !tt_mem_readable(cfg, sizeof(*cfg)))
        return ST_INVALID_PARAMETER;
    ULONG cfg_flags = cfg->dwFlags;
    std::string ck = cng_ctx_key(table, cng_upper(ctx_s));
    auto &st = cng_cfg();
    tt::SysvScopedLock lk(st.lock);
    if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
    auto it = st.contexts.find(ck);
    if (it == st.contexts.end()) return ST_NOT_FOUND;
    it->second.flags = cfg_flags;
    cng_notify_unlock(st, lk);
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptQueryContextConfiguration(ULONG table, const WCHAR *ctx, ULONG *buflen, CRYPT_CONTEXT_CONFIG_ **buffer)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    if (!buflen || !buffer || !tt_mem_writable(buflen, sizeof(*buflen)) || !tt_mem_writable(buffer, sizeof(*buffer)))
        return ST_INVALID_PARAMETER;
    std::string ctx_s;
    if (!cng_read_wstr(ctx, ctx_s)) return ST_INVALID_PARAMETER;
    std::string ck = cng_ctx_key(table, cng_upper(ctx_s));
    ULONG flags = 0;
    {
        auto &st = cng_cfg();
        tt::SysvScopedLock lk(st.lock);
        if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
        auto it = st.contexts.find(ck);
        if (it == st.contexts.end()) return ST_NOT_FOUND;
        flags = it->second.flags;
    }
    ULONG need = (ULONG)sizeof(CRYPT_CONTEXT_CONFIG_);
    CRYPT_CONTEXT_CONFIG_ *dst = *buffer;
    bool own = false;
    if (dst) {
        if (*buflen < need) { *buflen = need; return ST_BUFFER_TOO_SMALL; }
        if (!tt_mem_writable(dst, need)) return ST_INVALID_PARAMETER;
    } else {
        dst = (CRYPT_CONTEXT_CONFIG_ *)tt_heap_alloc(need, true);
        if (!dst) return ST_NO_MEMORY;
        own = true;
    }
    dst->dwFlags = flags;
    dst->dwReserved = 0;
    if (!tt_poke_copy(buflen, &need, sizeof(need)) ||
        !tt_poke_copy(buffer, &dst, sizeof(dst))) {
        if (own) tt_heap_free(dst);
        return ST_INVALID_PARAMETER;
    }
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptConfigureContextFunction(ULONG table, const WCHAR *ctx, ULONG iface, const WCHAR *func,
                                                          CRYPT_CONTEXT_FUNCTION_CONFIG_ *cfg)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    std::string ctx_s, func_s;
    if (!cng_read_wstr(ctx, ctx_s) || !cng_read_wstr(func, func_s) || !cfg || !tt_mem_readable(cfg, sizeof(*cfg)))
        return ST_INVALID_PARAMETER;
    ULONG cfg_flags = cfg->dwFlags;
    std::string cu = cng_upper(ctx_s);
    std::string ck = cng_ctx_key(table, cu);
    std::string fpk = cng_fp_key(table, cu, iface, cng_upper(func_s));
    auto &st = cng_cfg();
    tt::SysvScopedLock lk(st.lock);
    if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
    if (st.contexts.find(ck) == st.contexts.end()) return ST_NOT_FOUND;
    auto it = st.func_configs.find(fpk);
    if (it != st.func_configs.end()) it->second = cfg_flags;
    else {
        if (!tt::try_hash_insert_probe(st.func_configs)) return ST_NO_MEMORY;
        st.func_configs.emplace(std::move(fpk), cfg_flags);
    }
    cng_notify_unlock(st, lk);
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptQueryContextFunctionConfiguration(ULONG table, const WCHAR *ctx, ULONG iface, const WCHAR *func,
                                                                   ULONG *buflen, CRYPT_CONTEXT_FUNCTION_CONFIG_ **buffer)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    if (!buflen || !buffer || !tt_mem_writable(buflen, sizeof(*buflen)) || !tt_mem_writable(buffer, sizeof(*buffer)))
        return ST_INVALID_PARAMETER;
    std::string ctx_s, func_s;
    if (!cng_read_wstr(ctx, ctx_s) || !cng_read_wstr(func, func_s)) return ST_INVALID_PARAMETER;
    std::string cu = cng_upper(ctx_s);
    std::string ck = cng_ctx_key(table, cu);
    std::string fpk = cng_fp_key(table, cu, iface, cng_upper(func_s));
    CngCfgKey cfg_k{ table, std::move(cu), iface };
    ULONG flags = 0;
    {
        auto &st = cng_cfg();
        tt::SysvScopedLock lk(st.lock);
        if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
        if (st.contexts.find(ck) == st.contexts.end()) return ST_NOT_FOUND;
        auto cit = st.func_configs.find(fpk);
        if (cit != st.func_configs.end()) {
            flags = cit->second;
        } else {
            auto fit = st.ctx_funcs.find(cfg_k);
            bool found = false;
            if (fit != st.ctx_funcs.end())
                for (const auto &x : fit->second) if (strcasecmp(x.c_str(), func_s.c_str()) == 0) { found = true; break; }
            if (!found) return ST_NOT_FOUND;
        }
    }
    ULONG need = (ULONG)sizeof(CRYPT_CONTEXT_FUNCTION_CONFIG_);
    CRYPT_CONTEXT_FUNCTION_CONFIG_ *dst = *buffer;
    bool own = false;
    if (dst) {
        if (*buflen < need) { *buflen = need; return ST_BUFFER_TOO_SMALL; }
        if (!tt_mem_writable(dst, need)) return ST_INVALID_PARAMETER;
    } else {
        dst = (CRYPT_CONTEXT_FUNCTION_CONFIG_ *)tt_heap_alloc(need, true);
        if (!dst) return ST_NO_MEMORY;
        own = true;
    }
    dst->dwFlags = flags;
    dst->dwReserved = 0;
    if (!tt_poke_copy(buflen, &need, sizeof(need)) ||
        !tt_poke_copy(buffer, &dst, sizeof(dst))) {
        if (own) tt_heap_free(dst);
        return ST_INVALID_PARAMETER;
    }
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptEnumContextFunctionProviders(ULONG table, const WCHAR *ctx, ULONG iface, const WCHAR *func,
                                                              ULONG *buflen, CRYPT_CONTEXT_FUNCTION_PROVIDERS_ **buffer)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    if (!buflen || !buffer || !tt_mem_writable(buflen, sizeof(*buflen)) || !tt_mem_writable(buffer, sizeof(*buffer)))
        return ST_INVALID_PARAMETER;
    std::string ctx_s, func_s;
    if (!cng_read_wstr(ctx, ctx_s) || !cng_read_wstr(func, func_s)) return ST_INVALID_PARAMETER;
    std::string cu = cng_upper(ctx_s);
    std::string fpk = cng_fp_key(table, cu, iface, cng_upper(func_s));
    CngCfgKey cfg_k{ table, std::move(cu), iface };
    std::vector<std::string> provs;
    bool use_default = false;
    {
        auto &st = cng_cfg();
        tt::SysvScopedLock lk(st.lock);
        if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
        auto it = st.func_provs.find(fpk);
        if (it != st.func_provs.end() && !it->second.empty()) {
            if (!cng_try_copy_str_vec(provs, it->second)) return ST_NO_MEMORY;
        } else {
            auto fit = st.ctx_funcs.find(cfg_k);
            bool found = false;
            if (fit != st.ctx_funcs.end())
                for (const auto &x : fit->second) if (strcasecmp(x.c_str(), func_s.c_str()) == 0) { found = true; break; }
            if (!found) return ST_NOT_FOUND;
            use_default = true;
        }
    }
    if (use_default) {
        if (iface == 0x00010001u) provs = { "Microsoft Software Key Storage Provider" };
        else if (iface == 0x00010002u) provs = { "Microsoft SSL Protocol Provider" };
        else provs = { "Microsoft Primitive Provider" };
    }
    return cng_pack_str_list(provs, buflen, buffer);
}

static WINAPI NTSTATUS_ tt_BCryptSetContextFunctionProperty(ULONG table, const WCHAR *ctx, ULONG iface, const WCHAR *func,
                                                            const WCHAR *prop, ULONG cbval, BYTE *pbval)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    std::string ctx_s, func_s, prop_s;
    if (!cng_read_wstr(ctx, ctx_s) || !cng_read_wstr(func, func_s) || !cng_read_wstr(prop, prop_s))
        return ST_INVALID_PARAMETER;
    if (cbval > 0 && (!pbval || !tt_mem_readable(pbval, cbval))) return ST_INVALID_PARAMETER;
    std::shared_ptr<tt::TryBuf> staged;
    if (cbval > 0 || pbval) {
        staged = tt::try_make_shared<tt::TryBuf>();
        if (!staged) return ST_NO_MEMORY;
        BYTE chunk[2048];
        for (size_t off = 0; off < cbval; ) {
            size_t take = cbval - off < sizeof(chunk) ? cbval - off : sizeof(chunk);
            if (!tt_peek_copy(chunk, pbval + off, take)) return ST_INVALID_PARAMETER;
            if (!staged->append(chunk, take)) return ST_NO_MEMORY;
            off += take;
        }
    }
    std::string cu = cng_upper(ctx_s);
    std::string ck = cng_ctx_key(table, cu);
    std::string pk = cng_fp_key(table, cu, iface, cng_upper(func_s)) + "|" + cng_upper(prop_s);
    auto &st = cng_cfg();
    tt::SysvScopedLock lk(st.lock);
    if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
    if (st.contexts.find(ck) == st.contexts.end()) return ST_NOT_FOUND;
    if (cbval == 0 && !pbval) {
        st.func_props.erase(pk);
    } else {
        auto it = st.func_props.find(pk);
        if (it != st.func_props.end()) it->second = std::move(staged);
        else {
            if (!tt::try_hash_insert_probe(st.func_props)) return ST_NO_MEMORY;
            st.func_props.emplace(std::move(pk), std::move(staged));
        }
    }
    cng_notify_unlock(st, lk);
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptQueryContextFunctionProperty(ULONG table, const WCHAR *ctx, ULONG iface, const WCHAR *func,
                                                              const WCHAR *prop, ULONG *pcbval, BYTE **ppbval)
{
    constexpr ULONG CRYPT_LOCAL_ = 1u, CRYPT_DOMAIN_ = 2u;
    if (table != CRYPT_LOCAL_ && table != CRYPT_DOMAIN_) return ST_INVALID_PARAMETER;
    if (!pcbval || !ppbval || !tt_mem_writable(pcbval, sizeof(*pcbval)) || !tt_mem_writable(ppbval, sizeof(*ppbval)))
        return ST_INVALID_PARAMETER;
    std::string ctx_s, func_s, prop_s;
    if (!cng_read_wstr(ctx, ctx_s) || !cng_read_wstr(func, func_s) || !cng_read_wstr(prop, prop_s))
        return ST_INVALID_PARAMETER;
    std::string pk = cng_fp_key(table, cng_upper(ctx_s), iface, cng_upper(func_s)) + "|" + cng_upper(prop_s);
    std::shared_ptr<tt::TryBuf> val;
    {
        auto &st = cng_cfg();
        tt::SysvScopedLock lk(st.lock);
        if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
        auto it = st.func_props.find(pk);
        if (it == st.func_props.end()) return ST_NOT_FOUND;
        val = it->second;
    }
    ULONG need = val ? (ULONG)val->size() : 0;
    BYTE *dst = nullptr;
    if (!tt_peek_copy(&dst, ppbval, sizeof dst)) return ST_INVALID_PARAMETER;
    bool alloced = false;
    if (dst) {
        ULONG cap = 0;
        if (!tt_peek_copy(&cap, pcbval, sizeof cap)) return ST_INVALID_PARAMETER;
        if (cap < need) { (void)tt_poke_copy(pcbval, &need, sizeof need); return ST_BUFFER_TOO_SMALL; }
        if (need && !tt_poke_copy(dst, val->data(), need)) return ST_INVALID_PARAMETER;
    } else {
        dst = (BYTE *)tt_heap_alloc(need ? need : 1, true);
        if (!dst) return ST_NO_MEMORY;
        alloced = true;
        if (need) memcpy(dst, val->data(), need);
    }
    if (!tt_poke_copy(pcbval, &need, sizeof need)) {
        if (alloced) tt_heap_free(dst);
        return ST_INVALID_PARAMETER;
    }
    if (!tt_poke_copy(ppbval, &dst, sizeof dst)) {
        if (alloced) {
            ULONG z = 0;
            (void)tt_poke_copy(pcbval, &z, sizeof z);
            tt_heap_free(dst);
        }
        return ST_INVALID_PARAMETER;
    }
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptResolveProviders(const WCHAR *ctx, ULONG iface, const WCHAR *func, const WCHAR *provider,
                                                  ULONG mode, ULONG flags, ULONG *buflen, CRYPT_PROVIDER_REFS_ **buffer)
{
    constexpr ULONG CRYPT_UM_ = 1u, CRYPT_KM_ = 2u, CRYPT_MM_ = 3u, CRYPT_ANY_ = 4u;
    constexpr ULONG CRYPT_ALL_FUNCTIONS_ = 1u, CRYPT_ALL_PROVIDERS_ = 2u;
    if (mode != 0 && mode != CRYPT_UM_ && mode != CRYPT_KM_ && mode != CRYPT_MM_ && mode != CRYPT_ANY_)
        return ST_INVALID_PARAMETER;
    if (flags & ~(CRYPT_ALL_FUNCTIONS_ | CRYPT_ALL_PROVIDERS_)) return ST_INVALID_PARAMETER;
    if (!buflen || !buffer || !tt_mem_writable(buflen, sizeof(*buflen)) || !tt_mem_writable(buffer, sizeof(*buffer)))
        return ST_INVALID_PARAMETER;
    std::string ctx_u = "DEFAULT", func_u, prov_u;
    if (ctx) { if (!cng_read_wstr(ctx, ctx_u)) return ST_INVALID_PARAMETER; ctx_u = cng_upper(ctx_u); }
    if (func) { if (!cng_read_wstr(func, func_u)) return ST_INVALID_PARAMETER; func_u = cng_upper(func_u); }
    if (provider) { if (!cng_read_wstr(provider, prov_u)) return ST_INVALID_PARAMETER; prov_u = cng_upper(prov_u); }

    struct Resolved { ULONG iface; std::string func; std::string prov; std::string img; };
    std::vector<Resolved> out;
    {
        auto &st = cng_cfg();
        tt::SysvScopedLock lk(st.lock);
        if (!cng_cfg_init_locked(st)) return ST_NO_MEMORY;
        std::string fpk, pr_u;
        for (const auto &kv : st.ctx_funcs) {
            if (kv.first.table != 1u || kv.first.ctx != ctx_u) continue;
            if (iface != 0 && kv.first.iface != iface) continue;
            for (const auto &fn : kv.second) {
                if (!func_u.empty() && strcasecmp(fn.c_str(), func_u.c_str()) != 0) continue;
                if (!cng_try_fp_key(fpk, 1u, ctx_u, kv.first.iface, fn)) return ST_NO_MEMORY;
                auto pit = st.func_provs.find(fpk);
                const char *def_prov = (kv.first.iface == 0x00010001u) ? "Microsoft Software Key Storage Provider"
                                     : (kv.first.iface == 0x00010002u) ? "Microsoft SSL Protocol Provider"
                                                                       : "Microsoft Primitive Provider";
                const std::vector<std::string> *plist = (pit != st.func_provs.end() && !pit->second.empty()) ? &pit->second : nullptr;
                size_t pcnt = plist ? plist->size() : 1u;
                for (size_t idx = 0; idx < pcnt; idx++) {
                    const char *pr_cstr = plist ? (*plist)[idx].c_str() : def_prov;
                    size_t pr_len = plist ? (*plist)[idx].size() : strlen(def_prov);
                    if (!prov_u.empty() && strcasecmp(pr_cstr, prov_u.c_str()) != 0) continue;
                    std::string pr_tmp;
                    if (!tt::try_str_reserve(pr_tmp, pr_len)) return ST_NO_MEMORY;
                    pr_tmp.assign(pr_cstr, pr_len);
                    if (!cng_try_upper_str(pr_u, pr_tmp)) return ST_NO_MEMORY;
                    auto pi = st.providers.find(pr_u);
                    const char *img_cstr = (pi != st.providers.end() && !pi->second.image_um.empty()) ? pi->second.image_um.c_str() : "bcryptprimitives.dll";
                    std::string fn_c, img_c;
                    if (!cng_try_copy_str(fn_c, fn) ||
                        !cng_try_assign_cstr(img_c, img_cstr) ||
                        !tt::try_vec_grow(out, out.size() + 1u))
                        return ST_NO_MEMORY;
                    out.push_back({ kv.first.iface, std::move(fn_c), std::move(pr_tmp), std::move(img_c) });
                    if (!(flags & CRYPT_ALL_PROVIDERS_)) break;
                }
                if (!(flags & CRYPT_ALL_FUNCTIONS_) && !out.empty()) break;
            }
            if (!(flags & CRYPT_ALL_FUNCTIONS_) && !out.empty()) break;
        }
    }
    if (out.empty()) return ST_NOT_FOUND;
    auto align_checked = [](size_t v, size_t *out_v) -> bool {
        size_t tmp = 0;
        if (!tt::checked_add(v, sizeof(void *) - 1, &tmp)) return false;
        *out_v = tmp & ~(sizeof(void *) - 1);
        return true;
    };
    auto add_arr = [&](size_t cur, size_t cnt, size_t elem, size_t *out_v) -> bool {
        size_t prod = 0, sum = 0;
        return tt::checked_mul(cnt, elem, &prod) && tt::checked_add(cur, prod, &sum) && align_checked(sum, out_v);
    };
    size_t n = out.size();
    size_t off_ptrs = 0, off_refs = 0, off_imgs = 0, off_strs = 0;
    if (!align_checked(sizeof(CRYPT_PROVIDER_REFS_), &off_ptrs) ||
        !add_arr(off_ptrs, n, sizeof(CRYPT_PROVIDER_REF_ *), &off_refs) ||
        !add_arr(off_refs, n, sizeof(CRYPT_PROVIDER_REF_), &off_imgs) ||
        !add_arr(off_imgs, n, sizeof(CRYPT_IMAGE_REF_), &off_strs))
        return ST_NO_MEMORY;
    size_t total = off_strs;
    std::vector<std::vector<WCHAR>> w_fn(n), w_pr(n), w_im(n);
    for (size_t i = 0; i < n; i++) {
        w_fn[i] = cr::u2w(out[i].func);
        w_pr[i] = cr::u2w(out[i].prov);
        w_im[i] = cr::u2w(out[i].img);
        size_t chars = 0, bytes = 0;
        if (!tt::checked_add(w_fn[i].size(), w_pr[i].size(), &chars) ||
            !tt::checked_add(chars, w_im[i].size(), &chars) ||
            !tt::checked_mul(chars, sizeof(WCHAR), &bytes) ||
            !tt::checked_add(total, bytes, &total))
            return ST_NO_MEMORY;
    }
    if (total > 0x7FFFFFFFu) return ST_NO_MEMORY;
    CRYPT_PROVIDER_REFS_ *dst = *buffer;
    bool own = false;
    if (dst) {
        if (*buflen < (ULONG)total) { *buflen = (ULONG)total; return ST_BUFFER_TOO_SMALL; }
        if (!tt_mem_writable(dst, total)) return ST_INVALID_PARAMETER;
        memset(dst, 0, total);
    } else {
        dst = (CRYPT_PROVIDER_REFS_ *)tt_heap_alloc(total, true);
        if (!dst) return ST_NO_MEMORY;
        own = true;
    }
    BYTE *base = (BYTE *)dst;
    CRYPT_PROVIDER_REF_ **ptrs = (CRYPT_PROVIDER_REF_ **)(base + off_ptrs);
    CRYPT_PROVIDER_REF_ *refs  = (CRYPT_PROVIDER_REF_ *)(base + off_refs);
    CRYPT_IMAGE_REF_ *imgs     = (CRYPT_IMAGE_REF_ *)(base + off_imgs);
    WCHAR *strp                = (WCHAR *)(base + off_strs);
    dst->cProviders = (ULONG)n;
    dst->rgpProviders = ptrs;
    for (size_t i = 0; i < n; i++) {
        ptrs[i] = &refs[i];
        refs[i].dwInterface = out[i].iface;
        refs[i].pszFunction = strp;
        memcpy(strp, w_fn[i].data(), w_fn[i].size() * sizeof(WCHAR)); strp += w_fn[i].size();
        refs[i].pszProvider = strp;
        memcpy(strp, w_pr[i].data(), w_pr[i].size() * sizeof(WCHAR)); strp += w_pr[i].size();
        refs[i].cProperties = 0;
        refs[i].rgpProperties = nullptr;
        refs[i].pUM = &imgs[i];
        refs[i].pKM = nullptr;
        imgs[i].pszImage = strp;
        memcpy(strp, w_im[i].data(), w_im[i].size() * sizeof(WCHAR)); strp += w_im[i].size();
        imgs[i].dwFlags = 0;
    }
    ULONG out_len = (ULONG)total;
    if (!tt_poke_copy(buflen, &out_len, sizeof(out_len)) ||
        !tt_poke_copy(buffer, &dst, sizeof(dst))) {
        if (own) tt_heap_free(dst);
        return ST_INVALID_PARAMETER;
    }
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptRegisterConfigChangeNotify(HANDLE *phEvent)
{
    if (!phEvent || !tt_mem_writable(phEvent, sizeof(*phEvent))) return ST_INVALID_PARAMETER;
    tt_object *ev_raw = tt_object_new(TT_OBJ_EVENT);
    if (!ev_raw) return ST_NO_MEMORY;
    tt_evs(ev_raw)->manual = true;
    tt_evs(ev_raw)->signaled = false;
    tt::Ref ev(tt_object_try_ref(ev_raw) ? ev_raw : nullptr);
    tt::Ref hold(tt_object_try_ref(ev_raw) ? ev_raw : nullptr);
    HANDLE h = tt_handle_alloc_access(ev_raw, 0x001F0003u /* EVENT_ALL_ACCESS */);
    if (!h) { tt_object_release(ev_raw); return ST_NO_MEMORY; }
    tt::Ref stale;
    {
        auto &st = cng_cfg();
        tt::SysvScopedLock lk(st.lock);
        auto it = st.notify_events.find(h);
        if (it != st.notify_events.end()) {
            stale = std::move(it->second);
            it->second = std::move(ev);
        } else {
            if (!tt::try_hash_insert_probe(st.notify_events)) {
                lk.unlock();
                tt_handle_close_if(h, hold.get());
                return ST_NO_MEMORY;
            }
            st.notify_events.emplace(h, std::move(ev));
        }
    }
    if (!tt_poke(phEvent, h)) {
        tt::Ref dropped;
        {
            auto &st = cng_cfg();
            tt::SysvScopedLock lk(st.lock);
            auto it = st.notify_events.find(h);
            if (it != st.notify_events.end() && it->second.get() == hold.get()) {
                dropped = std::move(it->second);
                st.notify_events.erase(it);
            }
        }
        tt_handle_close_if(h, hold.get());
        return ST_INVALID_PARAMETER;
    }
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptUnregisterConfigChangeNotify(HANDLE hEvent)
{
    if (!hEvent) return ST_INVALID_HANDLE;
    tt::Ref removed;
    {
        auto &st = cng_cfg();
        tt::SysvScopedLock lk(st.lock);
        auto it = st.notify_events.find(hEvent);
        if (it == st.notify_events.end()) return ST_INVALID_HANDLE;
        removed = std::move(it->second);
        st.notify_events.erase(it);
    }
    tt_handle_close_if(hEvent, removed.get());
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_BCryptSetAuditingInterface(void *auditing_iface)
{
    if (!auditing_iface || !tt_mem_readable(auditing_iface, sizeof(void *))) return ST_INVALID_PARAMETER;
    return ST_NOT_SUPPORTED;
}

/* bcrypt.dll's primitive provider interface getters: the bcryptprimitives tables (crypto.cpp) */
extern "C" WINAPI NTSTATUS tt_bcp_get_interface(int kind, const WCHAR *alg, void **out);
static WINAPI NTSTATUS_ tt_GetCipherInterface(const WCHAR *, const WCHAR *alg, void **tbl, ULONG) { return tt_bcp_get_interface(1, alg, tbl); }
static WINAPI NTSTATUS_ tt_GetHashInterface(const WCHAR *, const WCHAR *alg, void **tbl, ULONG) { return tt_bcp_get_interface(2, alg, tbl); }
static WINAPI NTSTATUS_ tt_GetAsymmetricEncryptionInterface(const WCHAR *, const WCHAR *alg, void **tbl, ULONG) { return tt_bcp_get_interface(3, alg, tbl); }
static WINAPI NTSTATUS_ tt_GetSecretAgreementInterface(const WCHAR *, const WCHAR *alg, void **tbl, ULONG) { return tt_bcp_get_interface(4, alg, tbl); }
static WINAPI NTSTATUS_ tt_GetSignatureInterface(const WCHAR *, const WCHAR *alg, void **tbl, ULONG) { return tt_bcp_get_interface(5, alg, tbl); }
static WINAPI TT_NOSP NTSTATUS_ tt_GetRngInterface(const WCHAR *, void **tbl, ULONG) { return tt_bcp_get_interface(6, nullptr, tbl); }

/* ---- NCrypt Provider Interface Getters & Auditing ---- */
namespace {
/* KSP provider table thunks (matching exact WDK ncrypt_provider.h calling conventions & arg counts) */
static WINAPI LONG ksp_get_prov_prop(ULONG_PTR prov, const WCHAR *prop, BYTE *out, DWORD cb, DWORD *res, DWORD flags) { return tt_NCryptGetProperty(prov, prop, out, cb, res, flags); }
static WINAPI LONG ksp_get_key_prop(ULONG_PTR, ULONG_PTR key, const WCHAR *prop, BYTE *out, DWORD cb, DWORD *res, DWORD flags) { return tt_NCryptGetProperty(key, prop, out, cb, res, flags); }
static WINAPI LONG ksp_set_prov_prop(ULONG_PTR prov, const WCHAR *prop, BYTE *in, DWORD cb, DWORD flags) { return tt_NCryptSetProperty(prov, prop, in, cb, flags); }
static WINAPI LONG ksp_set_key_prop(ULONG_PTR, ULONG_PTR key, const WCHAR *prop, BYTE *in, DWORD cb, DWORD flags) { return tt_NCryptSetProperty(key, prop, in, cb, flags); }
static WINAPI LONG ksp_finalize_key(ULONG_PTR, ULONG_PTR key, DWORD flags) { return tt_NCryptFinalizeKey(key, flags); }
static WINAPI LONG ksp_delete_key(ULONG_PTR, ULONG_PTR key, DWORD flags) { return tt_NCryptDeleteKey(key, flags); }
static WINAPI LONG ksp_free_prov(ULONG_PTR prov) { return tt_NCryptFreeObject(prov); }
static WINAPI LONG ksp_free_key(ULONG_PTR, ULONG_PTR key) { return tt_NCryptFreeObject(key); }
static WINAPI LONG ksp_encrypt(ULONG_PTR, ULONG_PTR key, BYTE *in, DWORD cbin, void *pad, BYTE *out, DWORD cbout, DWORD *res, DWORD flags) { return tt_NCryptEncrypt(key, in, cbin, pad, out, cbout, res, flags); }
static WINAPI LONG ksp_decrypt(ULONG_PTR, ULONG_PTR key, BYTE *in, DWORD cbin, void *pad, BYTE *out, DWORD cbout, DWORD *res, DWORD flags) { return tt_NCryptDecrypt(key, in, cbin, pad, out, cbout, res, flags); }
static WINAPI LONG ksp_export_key(ULONG_PTR, ULONG_PTR key, ULONG_PTR expkey, const WCHAR *type, nc_buffer_desc *params, BYTE *out, DWORD cb, DWORD *res, DWORD flags) { return tt_NCryptExportKey(key, expkey, type, params, out, cb, res, flags); }
static WINAPI LONG ksp_sign_hash(ULONG_PTR, ULONG_PTR key, void *pad, BYTE *hash, DWORD cbhash, BYTE *sig, DWORD cbsig, DWORD *res, DWORD flags) { return tt_NCryptSignHash(key, pad, hash, cbhash, sig, cbsig, res, flags); }
static WINAPI LONG ksp_verify_sig(ULONG_PTR, ULONG_PTR key, void *pad, BYTE *hash, DWORD cbhash, BYTE *sig, DWORD cbsig, DWORD flags) { return tt_NCryptVerifySignature(key, pad, hash, cbhash, sig, cbsig, flags); }
static WINAPI LONG ksp_prompt_user(ULONG_PTR, ULONG_PTR, const WCHAR *, DWORD) { return 0; }
static WINAPI LONG ksp_secret_agree(ULONG_PTR, ULONG_PTR priv, ULONG_PTR pub, ULONG_PTR *out, DWORD flags) { return tt_NCryptSecretAgreement(priv, pub, out, flags); }
static WINAPI LONG ksp_derive_key(ULONG_PTR, ULONG_PTR secret, const WCHAR *kdf, nc_buffer_desc *params, BYTE *out, DWORD cb, DWORD *res, DWORD flags) { return tt_NCryptDeriveKey(secret, kdf, params, out, cb, res, flags); }
static WINAPI LONG ksp_free_secret(ULONG_PTR, ULONG_PTR secret) { return tt_NCryptFreeObject(secret); }
static WINAPI LONG ksp_key_deriv(ULONG_PTR, ULONG_PTR key, nc_buffer_desc *params, BYTE *out, DWORD cb, DWORD *res, DWORD flags) { return tt_NCryptKeyDerivation(key, params, out, cb, res, flags); }
static WINAPI LONG ksp_create_claim(ULONG_PTR, ULONG_PTR subj, ULONG_PTR auth, DWORD type, void *params, BYTE *out, DWORD cb, DWORD *res, DWORD flags) { return tt_NCryptCreateClaim(subj, auth, type, params, out, cb, res, flags); }
static WINAPI LONG ksp_verify_claim(ULONG_PTR, ULONG_PTR subj, ULONG_PTR auth, DWORD type, void *params, BYTE *claim, DWORD cbclaim, void *out, DWORD flags) { return tt_NCryptVerifyClaim(subj, auth, type, params, claim, cbclaim, out, flags); }

struct NC_KSP_FUNC_TABLE {
    USHORT MajorVersion, MinorVersion;
    void *fn[30];
};
const NC_KSP_FUNC_TABLE ksp_func_table = {
    2, 0, {
        (void *)tt_NCryptOpenStorageProvider,
        (void *)tt_NCryptOpenKey,
        (void *)tt_NCryptCreatePersistedKey,
        (void *)ksp_get_prov_prop,
        (void *)ksp_get_key_prop,
        (void *)ksp_set_prov_prop,
        (void *)ksp_set_key_prop,
        (void *)ksp_finalize_key,
        (void *)ksp_delete_key,
        (void *)ksp_free_prov,
        (void *)ksp_free_key,
        (void *)tt_NCryptFreeBuffer,
        (void *)ksp_encrypt,
        (void *)ksp_decrypt,
        (void *)tt_NCryptIsAlgSupported,
        (void *)tt_NCryptEnumAlgorithms,
        (void *)tt_NCryptEnumKeys,
        (void *)tt_NCryptImportKey,
        (void *)ksp_export_key,
        (void *)ksp_sign_hash,
        (void *)ksp_verify_sig,
        (void *)ksp_prompt_user,
        (void *)tt_NCryptNotifyChangeKey,
        (void *)ksp_secret_agree,
        (void *)ksp_derive_key,
        (void *)ksp_free_secret,
        (void *)ksp_key_deriv,
        (void *)ksp_create_claim,
        (void *)ksp_verify_claim,
        nullptr,
    }
};
} // namespace

static LONG nc_get_schannel_iface(const WCHAR *prov, void **tbl, ULONG flags);

static LONG nc_get_iface(const WCHAR *prov, void **tbl, ULONG flags)
{
    (void)flags;
    if (!tbl || !tt_mem_writable(tbl, sizeof(*tbl))) return NTE_INVALID_PARAMETER__;
    *tbl = nullptr;
    if (prov) {
        std::string ps;
        if (!cng_read_wstr(prov, ps)) return NTE_INVALID_PARAMETER__;
    }
    return NTE_NOT_SUPPORTED__;
}
static WINAPI LONG tt_GetIsolationServerInterface(const WCHAR *prov, void **tbl, ULONG flags) { return nc_get_iface(prov, tbl, flags); }
static WINAPI LONG tt_GetKeyStorageInterface(const WCHAR *prov, void **tbl, ULONG flags)
{
    (void)prov; (void)flags; (void)&ksp_func_table;
    if (tbl && tt_mem_writable(tbl, sizeof(*tbl))) *tbl = nullptr;
    return (LONG)0x8007007Fu; /* HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND): provider-DLL export, not ncrypt.dll */
}
static WINAPI LONG tt_GetSChannelInterface(const WCHAR *prov, void **tbl, ULONG flags)
{
    (void)prov; (void)flags; (void)&nc_get_schannel_iface;
    if (tbl && tt_mem_writable(tbl, sizeof(*tbl))) *tbl = nullptr;
    return (LONG)0x8007007Fu; /* HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND): provider-DLL export, not ncrypt.dll */
}
static WINAPI LONG tt_NCryptSetAuditingInterface(void *iface)
{
    if (!iface || !tt_mem_readable(iface, sizeof(void *))) return NTE_INVALID_PARAMETER__;
    return NTE_NOT_SUPPORTED__;
}

/* ---- DPAPI-NG Protection Descriptor, Secret, Stream, and Key Protector APIs ---- */
namespace {
constexpr DWORD NC_DESC_MAGIC   = 0x43444E43u; /* 'CNDC' */
constexpr DWORD NC_STREAM_MAGIC = 0x54534E43u; /* 'CNST' */
constexpr DWORD NC_KP_MAGIC     = 0x504B4E43u; /* 'CNKP' */

struct NCRYPT_ALLOC_PARA_ {
    DWORD cbSize;
    void *(WINAPI *pfnAlloc)(SIZE_T cbSize);
    void  (WINAPI *pfnFree)(void *pv);
};
typedef LONG (WINAPI *PFN_NCRYPT_STREAM_OUT_)(void *ctx, const BYTE *data, SIZE_T cb, BOOL is_final);
struct NCRYPT_PROTECT_STREAM_INFO_ {
    PFN_NCRYPT_STREAM_OUT_ pfnStreamOutput;
    void *pvCallbackCtxt;
};

struct nc_prot_desc {
    DWORD magic = NC_DESC_MAGIC;
    std::atomic<LONG> refs { 1 };
    std::string rule;
    DWORD flags = 0;
};
struct nc_stream {
    DWORD magic = NC_STREAM_MAGIC;
    std::atomic<LONG> refs { 1 };
    tt::CallMutex lock;   /* obj_lock */
    bool protect = false;
    bool finalized = false;
    std::string rule;
    PFN_NCRYPT_STREAM_OUT_ cb = nullptr;
    void *cb_ctx = nullptr;
    tt::TryBuf accum;
    ~nc_stream() {
        if (accum.size()) OPENSSL_cleanse(const_cast<char *>(accum.data()), accum.size());
    }
};
struct nc_key_prot {
    DWORD magic = NC_KP_MAGIC;
    std::atomic<LONG> refs { 1 };
    std::string desc;
    DWORD flags = 0;
};

struct DpapiNgState {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::set<void *> handles;
    std::unordered_map<std::string, std::string> named_descs; /* key: "u:<UPPER>" or "m:<UPPER>" */
};
pthread_once_t g_dpapi_ng_once = PTHREAD_ONCE_INIT;
DpapiNgState *g_dpapi_ng = nullptr;
alignas(DpapiNgState) unsigned char g_dpapi_ng_buf[sizeof(DpapiNgState)];
void dpapi_ng_construct(void)
{
    DpapiNgState *s = new (g_dpapi_ng_buf) DpapiNgState();
    __atomic_store_n(&g_dpapi_ng, s, __ATOMIC_RELEASE);
}
WINAPI __attribute__((noinline, cold)) DpapiNgState *dpapi_ng_init()
{
    pthread_once(&g_dpapi_ng_once, dpapi_ng_construct);
    return __atomic_load_n(&g_dpapi_ng, __ATOMIC_ACQUIRE);
}
inline DpapiNgState &dpapi_ng()
{
    DpapiNgState *s = __atomic_load_n(&g_dpapi_ng, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *dpapi_ng_init();
}

template <class T> T *dng_get(void *h, DWORD magic)
{
    auto &st = dpapi_ng();
    tt::SysvScopedLock lk(st.lock);
    if (!h || !st.handles.count(h)) return nullptr;
    T *t = (T *)h;
    if (t->magic != magic) return nullptr;
    t->refs.fetch_add(1, std::memory_order_relaxed);
    return t;
}
template <class T> void dng_put(T *o)
{
    if (!o || o->refs.fetch_sub(1, std::memory_order_acq_rel) != 1) return;
    tt::kill_magic(o->magic);
    delete o;
}
void obj_put(nc_stream *s) { dng_put(s); }
template <class T> bool dng_close(void *h, DWORD magic)
{
    T *o = nullptr;
    {
        auto &st = dpapi_ng();
        tt::SysvScopedLock lk(st.lock);
        if (!h || !st.handles.count(h)) return false;
        T *t = (T *)h;
        if (t->magic != magic) return false;
        st.handles.erase(h);
        o = t;
    }
    dng_put(o);
    return true;
}

bool dng_insert_handle(void *h)
{
    auto &st = dpapi_ng();
    tt::SysvScopedLock lk(st.lock);
    if (!tt::try_alloc_probe(64u)) return false;
    st.handles.insert(h);
    return true;
}

struct DngSnapBuf {
    tt::TryBuf buf;
    void reset() { if (buf.size()) OPENSSL_cleanse(buf.data(), buf.size()); buf.reset(); }
    ~DngSnapBuf() { reset(); }
};

LONG dng_peek_buf(const BYTE *src, size_t n, tt::TryBuf &out)
{
    out.clear();
    if (!n) return 0;
    if (!src) return NTE_INVALID_PARAMETER__;
    if (!tt::can_alloc_hw(n) || !out.resize(n)) return NTE_NO_MEMORY__;
    if (!tt_peek_copy(out.data(), src, n)) {
        OPENSSL_cleanse(out.data(), n);
        out.reset();
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

bool dng_validate_alloc_para(const NCRYPT_ALLOC_PARA_ *mp, NCRYPT_ALLOC_PARA_ &snap)
{
    snap = {};
    if (!mp) return true;
    if (!tt_peek_copy(&snap, mp, sizeof(snap))) return false;
    if (snap.cbSize < sizeof(snap)) return false;
    if (snap.pfnAlloc && !tt_code_callable((const void *)snap.pfnAlloc)) return false;
    if (snap.pfnFree && !tt_code_callable((const void *)snap.pfnFree)) return false;
    return true;
}

void *dng_alloc(const NCRYPT_ALLOC_PARA_ &mp, size_t n)
{
    if (mp.pfnAlloc) {
        void *p = nullptr;
        { tt::AppCall app; p = mp.pfnAlloc(n); }
        if (!p || (n > 0 && !tt_mem_writable(p, n))) return nullptr;
        return p;
    }
    return tt_local_alloc(n, true);
}

void dng_free(const NCRYPT_ALLOC_PARA_ &mp, void *p)
{
    if (!p) return;
    if (mp.pfnAlloc) {
        if (mp.pfnFree) { tt::AppCall app; mp.pfnFree(p); }
    } else {
        tt_heap_free(p);
    }
}

struct DngGuestBuf {
    BYTE *data;
    size_t len;
};
void dng_drop_guest_buf(void *p)
{
    auto *g = static_cast<DngGuestBuf *>(p);
    if (g->data) {
        if (g->len) { size_t w = 0; tt_poke_zero(g->data, g->len, &w); }
        tt_heap_free(g->data);
    }
    delete g;
}

void dng_wipe_secret_vec(void *p)
{
    auto *v = static_cast<std::vector<BYTE> *>(p);
    if (!v->empty()) OPENSSL_cleanse(v->data(), v->size());
}

void dng_drop_secret_vec(void *p)
{
    auto *v = static_cast<std::vector<BYTE> *>(p);
    if (!v->empty()) OPENSSL_cleanse(v->data(), v->size());
    if (!tt_unwind_ending && !tt_nosuspend) delete v;
}

LONG dng_parse_header(const BYTE *blob, size_t nblob, std::string &rule_out, size_t *hdr_len_out)
{
    if (!blob || nblob < 12 || memcmp(blob, "TDNG1\0\0\0", 8) != 0) return NTE_BAD_DATA___;
    uint32_t rlen = 0;
    memcpy(&rlen, blob + 8, 4);
    if (rlen > nblob - 12u) return NTE_BAD_DATA___;
    if (rlen && !tt::try_alloc_probe((size_t)rlen + 1)) return NTE_NO_MEMORY__;
    rule_out.assign((const char *)(blob + 12), rlen);
    if (hdr_len_out) *hdr_len_out = 12u + rlen;
    return 0;
}

/* Wire format: "TDNG1\0\0\0" (8) + u32(rule_len) (4) + rule_utf8 (rule_len) + nonce[12] + tag[16] + AES-256-GCM(plain, aad=header) */
LONG dng_seal(const std::string &rule, const BYTE *plain, size_t nplain, std::vector<BYTE> &out, bool limit_u32)
{
    tt::KeepErrno keep_errno;
    if (rule.size() > 0xFFFFFFFFu) return NTE_INVALID_PARAMETER__;
    size_t hdr_len = 0, pre_len = 0, total = 0;
    if (!tt::checked_add((size_t)12u, rule.size(), &hdr_len) ||
        !tt::checked_add(hdr_len, (size_t)28u, &pre_len) ||
        !tt::checked_add(pre_len, nplain, &total) ||
        (limit_u32 && total > 0xFFFFFFFFu))
        return NTE_INVALID_PARAMETER__;
    if (!tt::try_alloc_probe(total)) return NTE_NO_MEMORY__;
    unsigned char key[32];
    if (!tt_dpapi_key(key, false)) return NTE_FAIL__;
    out.clear();
    out.resize(total);
    memcpy(out.data(), "TDNG1\0\0\0", 8);
    uint32_t rlen = (uint32_t)rule.size();
    memcpy(out.data() + 8, &rlen, 4);
    if (rlen) memcpy(out.data() + 12, rule.data(), rlen);
    BYTE *nonce = out.data() + hdr_len;
    BYTE *tag = nonce + 12u;
    BYTE *ct = nonce + 28u;
    if (RAND_bytes(nonce, 12) != 1) {
        OPENSSL_cleanse(key, sizeof key);
        out.clear();
        return NTE_FAIL__;
    }
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (!c) {
        OPENSSL_cleanse(key, sizeof key);
        out.clear();
        return NTE_NO_MEMORY__;
    }
    constexpr size_t kChunk = 0x40000000u;
    bool ok = EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), nullptr, key, nonce) == 1;
    for (size_t off = 0; ok && off < hdr_len;) {
        size_t step = (hdr_len - off > kChunk) ? kChunk : (hdr_len - off);
        int la = 0;
        ok = EVP_EncryptUpdate(c, nullptr, &la, out.data() + off, (int)step) == 1;
        off += step;
    }
    size_t out_total = 0;
    for (size_t off = 0; ok && off < nplain;) {
        size_t step = (nplain - off > kChunk) ? kChunk : (nplain - off);
        int l = 0;
        ok = EVP_EncryptUpdate(c, ct + out_total, &l, plain + off, (int)step) == 1 && l >= 0;
        if (ok) out_total += (size_t)l;
        off += step;
    }
    int l2 = 0;
    if (ok) {
        ok = EVP_EncryptFinal_ex(c, ct + out_total, &l2) == 1 && l2 >= 0;
        if (ok) out_total += (size_t)l2;
    }
    if (ok) ok = (out_total == nplain) && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(c);
    OPENSSL_cleanse(key, sizeof key);
    if (!ok) {
        if (!out.empty()) OPENSSL_cleanse(out.data(), out.size());
        out.clear();
        return NTE_FAIL__;
    }
    return 0;
}

LONG dng_unseal(const BYTE *blob, size_t nblob, std::string &rule_out, std::vector<BYTE> &plain_out)
{
    tt::KeepErrno keep_errno;
    size_t hdr_len = 0;
    LONG hrc = dng_parse_header(blob, nblob, rule_out, &hdr_len);
    if (hrc != 0) return hrc;
    if (nblob - hdr_len < 28u) return NTE_BAD_DATA___;
    size_t ct_len = nblob - hdr_len - 28u;
    if (ct_len && !tt::try_alloc_probe(ct_len)) return NTE_NO_MEMORY__;
    unsigned char key[32];
    if (!tt_dpapi_key(key, false)) return NTE_BAD_DATA___;
    plain_out.clear();
    plain_out.resize(ct_len);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (!c) {
        OPENSSL_cleanse(key, sizeof key);
        plain_out.clear();
        return NTE_NO_MEMORY__;
    }
    const BYTE *nonce = blob + hdr_len;
    BYTE tag[16];
    memcpy(tag, nonce + 12u, 16u);
    const BYTE *ct = nonce + 28u;
    constexpr size_t kChunk = 0x40000000u;
    bool ok = EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), nullptr, key, nonce) == 1;
    for (size_t off = 0; ok && off < hdr_len;) {
        size_t step = (hdr_len - off > kChunk) ? kChunk : (hdr_len - off);
        int la = 0;
        ok = EVP_DecryptUpdate(c, nullptr, &la, blob + off, (int)step) == 1;
        off += step;
    }
    size_t out_total = 0;
    for (size_t off = 0; ok && off < ct_len;) {
        size_t step = (ct_len - off > kChunk) ? kChunk : (ct_len - off);
        int l = 0;
        ok = EVP_DecryptUpdate(c, plain_out.data() + out_total, &l, ct + off, (int)step) == 1 && l >= 0;
        if (ok) out_total += (size_t)l;
        off += step;
    }
    int l2 = 0;
    if (ok) {
        ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1 &&
             EVP_DecryptFinal_ex(c, plain_out.data() + out_total, &l2) == 1 && l2 >= 0;
        if (ok) out_total += (size_t)l2;
    }
    EVP_CIPHER_CTX_free(c);
    OPENSSL_cleanse(key, sizeof key);
    if (!ok || out_total != ct_len) {
        if (!plain_out.empty()) OPENSSL_cleanse(plain_out.data(), plain_out.size());
        plain_out.clear();
        return NTE_BAD_DATA___;
    }
    return 0;
}
}

static WINAPI LONG tt_NCryptRegisterProtectionDescriptorName(const WCHAR *name, const WCHAR *desc, DWORD flags)
{
    constexpr DWORD NCRYPT_MACHINE_KEY_ = 0x20u;
    if (flags & ~NCRYPT_MACHINE_KEY_) return NTE_BAD_FLAGS__;
    std::string name_s, desc_s;
    if (!cng_read_wstr(name, name_s)) return NTE_INVALID_PARAMETER__;
    if (desc && !cng_read_wstr(desc, desc_s, 4096)) return NTE_INVALID_PARAMETER__;
    std::string key = std::string((flags & NCRYPT_MACHINE_KEY_) ? "m:" : "u:") + cng_upper(name_s);
    auto &st = dpapi_ng();
    tt::SysvScopedLock lk(st.lock);
    if (!desc) {
        st.named_descs.erase(key);
        return 0;
    }
    auto it = st.named_descs.find(key);
    if (it != st.named_descs.end()) {
        it->second = std::move(desc_s);
        return 0;
    }
    if (!tt::try_hash_insert_probe(st.named_descs))
        return NTE_NO_MEMORY__;
    st.named_descs.emplace(std::move(key), std::move(desc_s));
    return 0;
}

static WINAPI LONG tt_NCryptQueryProtectionDescriptorName(const WCHAR *name, WCHAR *desc_out, SIZE_T *pcch_desc, DWORD flags)
{
    constexpr DWORD NCRYPT_MACHINE_KEY_ = 0x20u;
    if (flags & ~NCRYPT_MACHINE_KEY_) return NTE_BAD_FLAGS__;
    SIZE_T caller_cch = 0;
    if (!pcch_desc || !tt_mem_writable(pcch_desc, sizeof(*pcch_desc)) ||
        (desc_out && !tt_peek_copy(&caller_cch, pcch_desc, sizeof(caller_cch))))
        return NTE_INVALID_PARAMETER__;
    std::string name_s;
    if (!cng_read_wstr(name, name_s)) return NTE_INVALID_PARAMETER__;
    std::string key = std::string((flags & NCRYPT_MACHINE_KEY_) ? "m:" : "u:") + cng_upper(name_s);
    std::string found;
    {
        auto &st = dpapi_ng();
        tt::SysvScopedLock lk(st.lock);
        auto it = st.named_descs.find(key);
        if (it == st.named_descs.end()) return NTE_NOT_FOUND__;
        if (!cng_try_copy_str(found, it->second)) return NTE_NO_MEMORY__;
    }
    std::vector<WCHAR> w = cr::u2w(found);
    SIZE_T need = (SIZE_T)w.size();
    if (!desc_out) {
        return tt_poke_copy(pcch_desc, &need, sizeof(need)) ? 0 : NTE_INVALID_PARAMETER__;
    }
    if (caller_cch < need) {
        if (!tt_poke_copy(pcch_desc, &need, sizeof(need))) return NTE_INVALID_PARAMETER__;
        return NTE_BUFFER_TOO_SMALL__;
    }
    size_t nbytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &nbytes) ||
        !tt_mem_writable(desc_out, nbytes) || !tt_mem_writable(pcch_desc, sizeof(*pcch_desc)))
        return NTE_INVALID_PARAMETER__;
    if (!tt_poke_copy(desc_out, w.data(), nbytes) || !tt_poke_copy(pcch_desc, &need, sizeof(need)))
        return NTE_INVALID_PARAMETER__;
    return 0;
}

static WINAPI LONG tt_NCryptCreateProtectionDescriptor(const WCHAR *desc_str, DWORD flags, void **ph_desc)
{
    constexpr DWORD NCRYPT_NAMED_DESC_ = 0x1u, NCRYPT_MACHINE_KEY_ = 0x20u;
    if (flags & ~(NCRYPT_NAMED_DESC_ | NCRYPT_MACHINE_KEY_)) return NTE_BAD_FLAGS__;
    if (!ph_desc || !tt_mem_writable(ph_desc, sizeof(*ph_desc)) || !tt_poke(ph_desc, (void *)nullptr))
        return NTE_INVALID_PARAMETER__;
    std::string s;
    if (!cng_read_wstr(desc_str, s, 4096)) return NTE_INVALID_PARAMETER__;
    std::string rule = s;
    if (flags & NCRYPT_NAMED_DESC_) {
        std::string key = std::string((flags & NCRYPT_MACHINE_KEY_) ? "m:" : "u:") + cng_upper(s);
        auto &st = dpapi_ng();
        tt::SysvScopedLock lk(st.lock);
        auto it = st.named_descs.find(key);
        if (it == st.named_descs.end()) return NTE_NOT_FOUND__;
        if (!cng_try_copy_str(rule, it->second)) return NTE_NO_MEMORY__;
    }
    auto *d = new (std::nothrow) nc_prot_desc();
    if (!d) return NTE_NO_MEMORY__;
    d->rule = std::move(rule);
    d->flags = flags;
    if (!dng_insert_handle(d)) { dng_put(d); return NTE_NO_MEMORY__; }
    if (!tt_poke(ph_desc, (void *)d)) {
        dng_close<nc_prot_desc>(d, NC_DESC_MAGIC);
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

static WINAPI LONG tt_NCryptCloseProtectionDescriptor(void *h_desc)
{
    return dng_close<nc_prot_desc>(h_desc, NC_DESC_MAGIC) ? 0 : NTE_INVALID_HANDLE__;
}

static WINAPI LONG tt_NCryptGetProtectionDescriptorInfo(void *h_desc, const NCRYPT_ALLOC_PARA_ *mem_para, DWORD info_type, void **ppv_info)
{
    constexpr DWORD NCRYPT_PROTECTION_INFO_TYPE_DESCRIPTOR_STRING_ = 1u;
    if (!ppv_info || !tt_mem_writable(ppv_info, sizeof(*ppv_info)) || !tt_poke(ppv_info, (void *)nullptr))
        return NTE_INVALID_PARAMETER__;
    NCRYPT_ALLOC_PARA_ mp{};
    if (!dng_validate_alloc_para(mem_para, mp)) return NTE_INVALID_PARAMETER__;
    if (info_type != NCRYPT_PROTECTION_INFO_TYPE_DESCRIPTOR_STRING_) return NTE_NOT_SUPPORTED__;
    nc_prot_desc *d = dng_get<nc_prot_desc>(h_desc, NC_DESC_MAGIC);
    if (!d) return NTE_INVALID_HANDLE__;
    auto *w = new (std::nothrow) std::vector<WCHAR>(cr::u2w(d->rule));
    dng_put(d);
    if (!w) return NTE_NO_MEMORY__;
    size_t nbytes = w->size() * sizeof(WCHAR);
    void *buf = nullptr;
    {
        tt::UnwindUndo w_undo(w, [](void *p) { delete static_cast<std::vector<WCHAR> *>(p); });
        buf = dng_alloc(mp, nbytes);
        w_undo.end();
    }
    if (!buf) { delete w; return NTE_NO_MEMORY__; }
    bool ok = tt_poke_copy(buf, w->data(), nbytes);
    delete w;
    if (!ok || !tt_poke(ppv_info, buf)) {
        dng_free(mp, buf);
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

static WINAPI LONG tt_NCryptProtectSecret(void *h_desc, DWORD flags, const BYTE *data, ULONG cb_data,
                                         const NCRYPT_ALLOC_PARA_ *mem_para, void *hwnd,
                                         BYTE **ppb_blob, ULONG *pcb_blob)
{
    (void)hwnd;
    constexpr DWORD ALLOWED = NCRYPT_SILENT | NCRYPT_MACHINE_KEY | 0x10u /* NCRYPT_PROTECT_NO_ENCRYPTION / audit */;
    if (flags & ~ALLOWED) return NTE_BAD_FLAGS__;
    if (!ppb_blob || !pcb_blob || !tt_mem_writable(ppb_blob, sizeof(*ppb_blob)) || !tt_mem_writable(pcb_blob, sizeof(*pcb_blob)))
        return NTE_INVALID_PARAMETER__;
    if (!tt_poke(ppb_blob, (BYTE *)nullptr) || !tt_poke(pcb_blob, (ULONG)0))
        return NTE_INVALID_PARAMETER__;
    NCRYPT_ALLOC_PARA_ mp{};
    if (!dng_validate_alloc_para(mem_para, mp)) return NTE_INVALID_PARAMETER__;
    if (cb_data > 0 && (!data || !tt_mem_readable(data, cb_data)))
        return NTE_INVALID_PARAMETER__;
    nc_prot_desc *d = dng_get<nc_prot_desc>(h_desc, NC_DESC_MAGIC);
    if (!d) return NTE_INVALID_HANDLE__;
    DngSnapBuf in_snap;
    LONG prc = dng_peek_buf(data, cb_data, in_snap.buf);
    if (prc != 0) { dng_put(d); return prc; }
    auto *blob = new (std::nothrow) std::vector<BYTE>();
    if (!blob) { dng_put(d); return NTE_NO_MEMORY__; }
    {
        std::string rule = d->rule;
        dng_put(d);
        static const BYTE empty = 0;
        LONG src = dng_seal(rule, cb_data ? in_snap.buf.bytes() : &empty, cb_data, *blob, true);
        in_snap.reset();
        if (src != 0) {
            dng_drop_secret_vec(blob);
            return src;
        }
    }
    BYTE *out = nullptr;
    {
        tt::UnwindUndo blob_del(blob, dng_drop_secret_vec);
        tt::UnwindUndo blob_wipe(blob, dng_wipe_secret_vec, true);
        out = (BYTE *)dng_alloc(mp, blob->size());
        blob_wipe.end();
        blob_del.end();
    }
    if (!out) {
        dng_drop_secret_vec(blob);
        return NTE_NO_MEMORY__;
    }
    ULONG out_sz = (ULONG)blob->size();
    bool ok = tt_poke_copy(out, blob->data(), out_sz);
    dng_drop_secret_vec(blob);
    if (!ok || !tt_mem_writable(pcb_blob, sizeof(*pcb_blob)) || !tt_mem_writable(ppb_blob, sizeof(*ppb_blob)) ||
        !tt_poke(pcb_blob, out_sz) || !tt_poke(ppb_blob, out)) {
        ULONG zero = 0;
        tt_poke(pcb_blob, zero);
        dng_free(mp, out);
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

static WINAPI LONG tt_NCryptUnprotectSecret(void **ph_desc, DWORD flags, const BYTE *blob, ULONG cb_blob,
                                           const NCRYPT_ALLOC_PARA_ *mem_para, void *hwnd,
                                           BYTE **ppb_data, ULONG *pcb_data)
{
    (void)hwnd;
    constexpr DWORD NCRYPT_UNPROTECT_NO_DECRYPT_ = 0x1u;
    constexpr DWORD ALLOWED = NCRYPT_SILENT | NCRYPT_MACHINE_KEY | NCRYPT_UNPROTECT_NO_DECRYPT_;
    if (flags & ~ALLOWED) return NTE_BAD_FLAGS__;
    bool no_decrypt = (flags & NCRYPT_UNPROTECT_NO_DECRYPT_) != 0;
    if (!no_decrypt) {
        if (!ppb_data || !pcb_data || !tt_mem_writable(ppb_data, sizeof(*ppb_data)) || !tt_mem_writable(pcb_data, sizeof(*pcb_data)))
            return NTE_INVALID_PARAMETER__;
    } else {
        if (ppb_data && !tt_mem_writable(ppb_data, sizeof(*ppb_data))) return NTE_INVALID_PARAMETER__;
        if (pcb_data && !tt_mem_writable(pcb_data, sizeof(*pcb_data))) return NTE_INVALID_PARAMETER__;
    }
    if (ph_desc && !tt_mem_writable(ph_desc, sizeof(*ph_desc))) return NTE_INVALID_PARAMETER__;
    if ((ppb_data && !tt_poke(ppb_data, (BYTE *)nullptr)) ||
        (pcb_data && !tt_poke(pcb_data, (ULONG)0)) ||
        (ph_desc && !tt_poke(ph_desc, (void *)nullptr)))
        return NTE_INVALID_PARAMETER__;
    NCRYPT_ALLOC_PARA_ mp{};
    if (!dng_validate_alloc_para(mem_para, mp)) return NTE_INVALID_PARAMETER__;
    if (!blob || cb_blob == 0 || !tt_mem_readable(blob, cb_blob))
        return NTE_INVALID_PARAMETER__;
    DngSnapBuf blob_snap;
    LONG prc = dng_peek_buf(blob, cb_blob, blob_snap.buf);
    if (prc != 0) return prc;
    if (no_decrypt) {
        std::string rule;
        LONG hrc = dng_parse_header(blob_snap.buf.bytes(), cb_blob, rule, nullptr);
        if (hrc != 0) return hrc;
        if (ph_desc) {
            auto *d = new (std::nothrow) nc_prot_desc();
            if (!d) return NTE_NO_MEMORY__;
            d->rule = std::move(rule);
            if (!dng_insert_handle(d)) { dng_put(d); return NTE_NO_MEMORY__; }
            if (!tt_poke(ph_desc, (void *)d)) {
                dng_close<nc_prot_desc>(d, NC_DESC_MAGIC);
                return NTE_INVALID_PARAMETER__;
            }
        }
        return 0;
    }
    auto *plain = new (std::nothrow) std::vector<BYTE>();
    if (!plain) return NTE_NO_MEMORY__;
    nc_prot_desc *desc_out = nullptr;
    if (ph_desc) {
        desc_out = new (std::nothrow) nc_prot_desc();
        if (!desc_out) {
            dng_drop_secret_vec(plain);
            return NTE_NO_MEMORY__;
        }
    }
    {
        std::string rule;
        LONG urc = dng_unseal(blob_snap.buf.bytes(), cb_blob, rule, *plain);
        blob_snap.reset();
        if (urc != 0) {
            delete desc_out;
            dng_drop_secret_vec(plain);
            return urc;
        }
        if (desc_out) desc_out->rule = std::move(rule);
    }
    size_t plain_sz = plain->size();
    size_t alloc_sz = plain_sz ? plain_sz : 1;
    BYTE *out = nullptr;
    {
        tt::UnwindUndo desc_undo(desc_out, [](void *p) { delete static_cast<nc_prot_desc *>(p); });
        tt::UnwindUndo plain_del(plain, dng_drop_secret_vec);
        tt::UnwindUndo plain_wipe(plain, dng_wipe_secret_vec, true);
        out = (BYTE *)dng_alloc(mp, alloc_sz);
        plain_wipe.end();
        plain_del.end();
        desc_undo.end();
    }
    if (!out) {
        delete desc_out;
        dng_drop_secret_vec(plain);
        return NTE_NO_MEMORY__;
    }
    bool ok = !plain_sz || tt_poke_copy(out, plain->data(), plain_sz);
    dng_drop_secret_vec(plain);
    if (!ok) {
        delete desc_out;
        dng_free(mp, out);
        return NTE_INVALID_PARAMETER__;
    }
    if (!tt_mem_writable(pcb_data, sizeof(*pcb_data)) || !tt_mem_writable(ppb_data, sizeof(*ppb_data)) ||
        (desc_out && !tt_mem_writable(ph_desc, sizeof(*ph_desc)))) {
        if (plain_sz) { size_t w = 0; tt_poke_zero(out, plain_sz, &w); }
        delete desc_out;
        dng_free(mp, out);
        return NTE_INVALID_PARAMETER__;
    }
    if (desc_out && !dng_insert_handle(desc_out)) {
        if (plain_sz) { size_t w = 0; tt_poke_zero(out, plain_sz, &w); }
        delete desc_out;
        dng_free(mp, out);
        return NTE_NO_MEMORY__;
    }
    ULONG out_sz = (ULONG)plain_sz;
    if (!tt_poke(pcb_data, out_sz) || !tt_poke(ppb_data, out) ||
        (desc_out && !tt_poke(ph_desc, (void *)desc_out))) {
        BYTE *nul_b = nullptr;
        ULONG zero = 0;
        if (desc_out) dng_close<nc_prot_desc>(desc_out, NC_DESC_MAGIC);
        tt_poke(ppb_data, nul_b);
        tt_poke(pcb_data, zero);
        if (plain_sz) { size_t w = 0; tt_poke_zero(out, plain_sz, &w); }
        dng_free(mp, out);
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

static WINAPI LONG tt_NCryptStreamOpenToProtect(void *h_desc, DWORD flags, void *hwnd,
                                                NCRYPT_PROTECT_STREAM_INFO_ *info, void **ph_stream)
{
    (void)hwnd;
    if (flags & ~(NCRYPT_SILENT | NCRYPT_MACHINE_KEY)) return NTE_BAD_FLAGS__;
    NCRYPT_PROTECT_STREAM_INFO_ si{};
    if (!info || !tt_peek_copy(&si, info, sizeof(si))) return NTE_INVALID_PARAMETER__;
    if (!si.pfnStreamOutput || !tt_code_callable((const void *)si.pfnStreamOutput)) return NTE_INVALID_PARAMETER__;
    if (!ph_stream || !tt_mem_writable(ph_stream, sizeof(*ph_stream)) || !tt_poke(ph_stream, (void *)nullptr))
        return NTE_INVALID_PARAMETER__;
    nc_prot_desc *d = dng_get<nc_prot_desc>(h_desc, NC_DESC_MAGIC);
    if (!d) return NTE_INVALID_HANDLE__;
    auto *s = new (std::nothrow) nc_stream();
    if (!s) { dng_put(d); return NTE_NO_MEMORY__; }
    s->protect = true;
    s->rule = d->rule;
    s->cb = si.pfnStreamOutput;
    s->cb_ctx = si.pvCallbackCtxt;
    dng_put(d);
    if (!dng_insert_handle(s)) { dng_put(s); return NTE_NO_MEMORY__; }
    if (!tt_poke(ph_stream, (void *)s)) {
        dng_close<nc_stream>(s, NC_STREAM_MAGIC);
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

static WINAPI LONG tt_NCryptStreamOpenToUnprotect(NCRYPT_PROTECT_STREAM_INFO_ *info, DWORD flags, void *hwnd, void **ph_stream)
{
    (void)hwnd;
    if (flags & ~(NCRYPT_SILENT | NCRYPT_MACHINE_KEY | 0x1u)) return NTE_BAD_FLAGS__;
    NCRYPT_PROTECT_STREAM_INFO_ si{};
    if (!info || !tt_peek_copy(&si, info, sizeof(si))) return NTE_INVALID_PARAMETER__;
    if (!si.pfnStreamOutput || !tt_code_callable((const void *)si.pfnStreamOutput)) return NTE_INVALID_PARAMETER__;
    if (!ph_stream || !tt_mem_writable(ph_stream, sizeof(*ph_stream)) || !tt_poke(ph_stream, (void *)nullptr))
        return NTE_INVALID_PARAMETER__;
    auto *s = new (std::nothrow) nc_stream();
    if (!s) return NTE_NO_MEMORY__;
    s->protect = false;
    s->cb = si.pfnStreamOutput;
    s->cb_ctx = si.pvCallbackCtxt;
    if (!dng_insert_handle(s)) { dng_put(s); return NTE_NO_MEMORY__; }
    if (!tt_poke(ph_stream, (void *)s)) {
        dng_close<nc_stream>(s, NC_STREAM_MAGIC);
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

static WINAPI LONG tt_NCryptStreamOpenToUnprotectEx(NCRYPT_PROTECT_STREAM_INFO_ *info, DWORD flags, void *hwnd, void **ph_stream)
{
    return tt_NCryptStreamOpenToUnprotect(info, flags, hwnd, ph_stream);
}

static WINAPI LONG tt_NCryptStreamUpdate(void *h_stream, const BYTE *data, SIZE_T cb_data, BOOL is_final)
{
    if (cb_data > 0 && (!data || !tt_mem_readable(data, cb_data))) return NTE_INVALID_PARAMETER__;
    nc_stream *s = dng_get<nc_stream>(h_stream, NC_STREAM_MAGIC);
    if (!s) return NTE_INVALID_HANDLE__;
    /* Stage guest data off-lock with direct memcpy so mid-call PAGE_NOACCESS dispatches AV cleanly
     * while UnwindUndo releases s and cleanses/frees staged memory (leaving s->accum intact). */
    struct nc_stage_buf {
        size_t n;
        BYTE *p;
    };
    auto drop_stage = [](void *x) {
        auto *b = static_cast<nc_stage_buf *>(x);
        if (b->p) { OPENSSL_cleanse(b->p, b->n); free(b->p); }
        delete b;
    };
    nc_stage_buf *staged = nullptr;
    if (cb_data > 0) {
        BYTE *raw = tt::can_alloc_hw(cb_data) ? static_cast<BYTE *>(malloc(cb_data)) : nullptr;
        staged = raw ? new (std::nothrow) nc_stage_buf{ cb_data, raw } : nullptr;
        if (!staged) {
            free(raw);
            dng_put(s);
            return NTE_NO_MEMORY__;
        }
        {
            tt::UnwindUndo s_u(s, [](void *x) { dng_put(static_cast<nc_stream *>(x)); });
            tt::UnwindUndo b_u(staged, drop_stage);
            memcpy(staged->p, data, cb_data);
        }
    }
    LONG rc = 0;
    std::vector<BYTE> *out_buf = nullptr;
    PFN_NCRYPT_STREAM_OUT_ cb = nullptr;
    void *cb_ctx = nullptr;
    bool invoke = false;
    {
        obj_lock lk(s);
        if (s->finalized) {
            rc = NTE_BAD_KEY_STATE___;
        } else {
            if (staged && !s->accum.append(staged->p, staged->n)) {
                rc = NTE_NO_MEMORY__;
            }
            if (rc == 0 && is_final) {
                out_buf = new (std::nothrow) std::vector<BYTE>();
                if (!out_buf) {
                    rc = NTE_NO_MEMORY__;
                } else {
                    s->finalized = true;
                    static const BYTE empty = 0;
                    const BYTE *ap = s->accum.size() ? reinterpret_cast<const BYTE *>(s->accum.data()) : &empty;
                    if (s->protect) {
                        rc = dng_seal(s->rule, ap, s->accum.size(), *out_buf, false);
                    } else {
                        std::string rule;
                        rc = dng_unseal(reinterpret_cast<const BYTE *>(s->accum.data()), s->accum.size(), rule, *out_buf);
                    }
                    if (s->accum.size()) OPENSSL_cleanse(const_cast<char *>(s->accum.data()), s->accum.size());
                    s->accum = tt::TryBuf{};
                    if (rc == 0) {
                        cb = s->cb;
                        cb_ctx = s->cb_ctx;
                        invoke = true;
                    }
                }
            }
        }
    }
    if (staged) drop_stage(staged);
    dng_put(s);
    if (invoke && cb) {
        if (!tt_code_callable((const void *)cb)) {
            rc = NTE_INVALID_PARAMETER__;
        } else {
            size_t out_len = out_buf->size();
            BYTE *gdata = static_cast<BYTE *>(tt_heap_alloc(out_len ? out_len : 1, true));
            auto *gb = gdata ? new (std::nothrow) DngGuestBuf{ gdata, out_len } : nullptr;
            if (!gb) {
                if (gdata) tt_heap_free(gdata);
                rc = NTE_NO_MEMORY__;
            } else {
                if (out_len) memcpy(gdata, out_buf->data(), out_len);
                dng_drop_secret_vec(out_buf);
                out_buf = nullptr;
                tt::UnwindUndo gb_undo(gb, dng_drop_guest_buf);
                { tt::AppCall app; rc = cb(cb_ctx, gdata, (SIZE_T)out_len, TRUE); }
                gb_undo.end();
                dng_drop_guest_buf(gb);
            }
        }
    }
    if (out_buf) dng_drop_secret_vec(out_buf);
    return rc;
}

static WINAPI LONG tt_NCryptStreamClose(void *h_stream)
{
    return dng_close<nc_stream>(h_stream, NC_STREAM_MAGIC) ? 0 : NTE_INVALID_HANDLE__;
}

static WINAPI LONG tt_NCryptOpenKeyProtector(const WCHAR *desc, DWORD flags, void **ph_kp)
{
    (void)flags;
    if (!ph_kp || !tt_mem_writable(ph_kp, sizeof(*ph_kp)) || !tt_poke(ph_kp, (void *)nullptr))
        return NTE_INVALID_PARAMETER__;
    std::string s = "LOCAL=user";
    if (desc) {
        if (!cng_read_wstr(desc, s, 4096)) return NTE_INVALID_PARAMETER__;
    }
    auto *kp = new (std::nothrow) nc_key_prot();
    if (!kp) return NTE_NO_MEMORY__;
    kp->desc = std::move(s);
    kp->flags = flags;
    if (!dng_insert_handle(kp)) { dng_put(kp); return NTE_NO_MEMORY__; }
    if (!tt_poke(ph_kp, (void *)kp)) {
        dng_close<nc_key_prot>(kp, NC_KP_MAGIC);
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

static WINAPI LONG tt_NCryptCloseKeyProtector(void *h_kp)
{
    return dng_close<nc_key_prot>(h_kp, NC_KP_MAGIC) ? 0 : NTE_INVALID_HANDLE__;
}

static WINAPI LONG tt_NCryptDuplicateKeyProtectorHandle(void *h_kp, void **ph_dup, DWORD flags)
{
    (void)flags;
    if (!ph_dup || !tt_mem_writable(ph_dup, sizeof(*ph_dup)) || !tt_poke(ph_dup, (void *)nullptr))
        return NTE_INVALID_PARAMETER__;
    nc_key_prot *kp = dng_get<nc_key_prot>(h_kp, NC_KP_MAGIC);
    if (!kp) return NTE_INVALID_HANDLE__;
    auto *dup = new (std::nothrow) nc_key_prot();
    if (!dup) { dng_put(kp); return NTE_NO_MEMORY__; }
    dup->desc = kp->desc;
    dup->flags = kp->flags;
    dng_put(kp);
    if (!dng_insert_handle(dup)) { dng_put(dup); return NTE_NO_MEMORY__; }
    if (!tt_poke(ph_dup, (void *)dup)) {
        dng_close<nc_key_prot>(dup, NC_KP_MAGIC);
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

static WINAPI LONG tt_NCryptProtectKey(void *h_kp, const BYTE *pb_key, ULONG cb_key, DWORD flags,
                                      BYTE *pb_out, ULONG cb_out, ULONG *pcb_res, void *reserved)
{
    (void)flags; (void)reserved;
    if (!pcb_res || !tt_mem_writable(pcb_res, sizeof(*pcb_res))) return NTE_INVALID_PARAMETER__;
    if (!pb_key || cb_key == 0 || !tt_mem_readable(pb_key, cb_key)) return NTE_INVALID_PARAMETER__;
    nc_key_prot *kp = dng_get<nc_key_prot>(h_kp, NC_KP_MAGIC);
    if (!kp) return NTE_INVALID_HANDLE__;
    std::string desc = kp->desc;
    dng_put(kp);
    DngSnapBuf key_snap;
    LONG prc = dng_peek_buf(pb_key, cb_key, key_snap.buf);
    if (prc != 0) return prc;
    std::vector<BYTE> sealed;
    LONG src = dng_seal(desc, key_snap.buf.bytes(), cb_key, sealed, true);
    if (src != 0) return src;
    ULONG need = (ULONG)sealed.size();
    if (!pb_out) return tt_poke(pcb_res, need) ? 0 : NTE_INVALID_PARAMETER__;
    if (cb_out < sealed.size()) {
        if (!tt_poke(pcb_res, need)) return NTE_INVALID_PARAMETER__;
        return NTE_BUFFER_TOO_SMALL__;
    }
    if (!tt_mem_writable(pb_out, sealed.size()) || !tt_mem_writable(pcb_res, sizeof(*pcb_res)))
        return NTE_INVALID_PARAMETER__;
    if (!tt_poke_copy(pb_out, sealed.data(), sealed.size()) || !tt_poke(pcb_res, need))
        return NTE_INVALID_PARAMETER__;
    return 0;
}

static WINAPI LONG tt_NCryptUnprotectKey(void *h_kp, const BYTE *pb_in, ULONG cb_in, DWORD flags,
                                        BYTE *pb_out, ULONG cb_out, ULONG *pcb_res)
{
    (void)flags;
    if (!pcb_res || !tt_mem_writable(pcb_res, sizeof(*pcb_res))) return NTE_INVALID_PARAMETER__;
    if (!pb_in || cb_in == 0 || !tt_mem_readable(pb_in, cb_in)) return NTE_INVALID_PARAMETER__;
    nc_key_prot *kp = dng_get<nc_key_prot>(h_kp, NC_KP_MAGIC);
    if (!kp) return NTE_INVALID_HANDLE__;
    dng_put(kp);
    DngSnapBuf in_snap;
    LONG prc = dng_peek_buf(pb_in, cb_in, in_snap.buf);
    if (prc != 0) return prc;
    std::string rule;
    std::vector<BYTE> plain;
    LONG urc = dng_unseal(in_snap.buf.bytes(), cb_in, rule, plain);
    if (urc != 0) return urc;
    ULONG need = (ULONG)plain.size();
    LONG rc = 0;
    if (!pb_out) {
        if (!tt_poke(pcb_res, need)) rc = NTE_INVALID_PARAMETER__;
    } else if (cb_out < plain.size()) {
        if (!tt_poke(pcb_res, need)) rc = NTE_INVALID_PARAMETER__;
        else rc = NTE_BUFFER_TOO_SMALL__;
    } else if ((!plain.empty() && !tt_mem_writable(pb_out, plain.size())) ||
               !tt_mem_writable(pcb_res, sizeof(*pcb_res))) {
        rc = NTE_INVALID_PARAMETER__;
    } else if ((!plain.empty() && !tt_poke_copy(pb_out, plain.data(), plain.size())) ||
               !tt_poke(pcb_res, need)) {
        rc = NTE_INVALID_PARAMETER__;
    }
    if (!plain.empty()) OPENSSL_cleanse(plain.data(), plain.size());
    return rc;
}
