/* bcrypt (CNG), included by crypto.cpp: objects, algorithm providers, hashes and properties.
 *
 * Every handle is a reference-counted object (cng_obj). An API call takes a reference for as long as
 * it uses the object, so BCryptDestroyKey/DestroyHash/CloseAlgorithmProvider on another thread
 * never frees an object under a running call; keys hold a reference on their algorithm provider,
 * which therefore outlives BCryptCloseAlgorithmProvider until its last key is gone (Windows keeps the
 * provider alive the same way: BCRYPT_PROVIDER_HANDLE of a key stays valid). Object memory comes from
 * per-type free lists and is never returned to the allocator, so a stale or doubly destroyed handle
 * reads a cleared magic (STATUS_INVALID_HANDLE) instead of freed memory.
 *
 * The algorithm table (cng_algs) describes what Windows' primitive provider offers; the symmetric
 * ciphers live in crypto_cng_sym.inc, the asymmetric keys and KDFs in crypto_cng_asym.inc. RC2, single
 * DES, DESX and MD4 come from OpenSSL's legacy provider in a private library context
 * (cr::legacy_libctx), MD2 and RC4 are implemented here. */
#include <atomic>
#include <unordered_set>
#include "util/guest_raise.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {

constexpr NTSTATUS_ ST_UNSUCCESSFUL = (NTSTATUS_)0xC0000001, ST_NOT_IMPLEMENTED = (NTSTATUS_)0xC0000002,
    ST_ACCESS_DENIED = (NTSTATUS_)0xC0000022, ST_INTERNAL_ERROR = (NTSTATUS_)0xC00000E5, ST_DATA_ERROR = (NTSTATUS_)0xC000003E,
    ST_INVALID_SIGNATURE = (NTSTATUS_)0xC000A000;

/* ---- objects */
enum : DWORD { MAGIC_ALG = 0x414c4748, MAGIC_HASH = 0x48415348, MAGIC_KEY = 0x4b455920, MAGIC_AKEY = 0x414b4559, MAGIC_SECRET = 0x53435254 };
struct cng_obj {
    std::atomic<DWORD> magic { 0 };            /* set once the object is complete, cleared when it is destroyed */
    std::atomic<LONG> refs { 1 };              /* the handle's reference + one per call using the object */
    bool immortal = false;                     /* pseudo-handle objects: no reference counting */
};
/* type-stable memory: a destroyed object's memory goes back to its type's free lists, never to malloc. One list for each
 * processor (16 at most), so threads that open and close objects do not wait for each other. A block goes back to the list
 * it was made for: objects made on one thread and destroyed on another do not pile up. */
struct alignas(64) cng_list { pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER; void *head = nullptr; };
struct cng_tail { void *next; cng_list *home; };   /* behind the object: the magic at its start stays cleared */
template <class T> struct pooled {
    static inline cng_list lists[16];
    static cng_tail *tail(void *p, size_t n) { return (cng_tail *)((char *)p + n); }
    static void *operator new(size_t n, const std::nothrow_t &) noexcept
    {
        cng_list &l = lists[(unsigned)sched_getcpu() % 16];
        {
            tt::SysvScopedLock lk(l.lock);
            if (void *p = l.head) { l.head = tail(p, n)->next; return p; }
        }
        void *p = ::operator new(n + sizeof(cng_tail), std::nothrow);
        if (!p) return nullptr;
        tail(p, n)->home = &l;
        return p;
    }
    static void *operator new(size_t n) = delete;
    static void operator delete(void *p, size_t n) noexcept
    {
        if (!p) return;
        cng_tail *t = tail(p, n);
        tt::SysvScopedLock lk(t->home->lock);
        t->next = t->home->head;
        t->home->head = p;
    }
    static void operator delete(void *p, const std::nothrow_t &) noexcept
    {
        if (p) operator delete(p, sizeof(T));
    }
};
/* handles below 64 KiB are never objects: the pseudo-handles (BCRYPT_*_ALG_HANDLE, small values
 * ending in 1) or garbage (bug: BCRYPT_SHA256_ALG_HANDLE and friends crashed every function) */
bool small_handle(const void *h) { return (uintptr_t)h < 0x10000; }
struct alignas(64) CngShard {
    pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    std::unordered_set<void *> *set = nullptr;
    alignas(std::unordered_set<void *>) unsigned char set_buf[sizeof(std::unordered_set<void *>)];
};
CngShard cng_shards[64];
static inline CngShard &cng_shard(const void *p)
{
    uintptr_t h = (uintptr_t)p >> 4;
    h ^= h >> 6;
    return cng_shards[h & 63];
}
bool publish(cng_obj *o, DWORD magic)
{
    CngShard &sh = cng_shard(o);
    tt::SysvScopedWrLock l(sh.lock);
    if (!sh.set) sh.set = new (sh.set_buf) std::unordered_set<void *>();
    if (!tt::try_hash_insert_probe(*sh.set)) return false;
    o->magic.store(magic, std::memory_order_release);
    sh.set->insert(o);
    return true;
}
/* a counted reference to the object behind h if it is a live object of that type */
template <class T, bool Sysv = true> T *obj_get(void *h, DWORD magic)
{
    if (small_handle(h) || ((uintptr_t)h & 3)) return nullptr;
    CngShard &sh = cng_shard(h);
    std::conditional_t<Sysv, tt::SysvScopedRdLock, CryptoRdLock> l(sh.lock);
    if (!sh.set || !sh.set->count(h)) return nullptr;
    T *o = (T *)h;
    if (o->magic.load(std::memory_order_acquire) != magic) return nullptr;
    if (!o->immortal) o->refs.fetch_add(1, std::memory_order_relaxed);
    return o;
}
template <DWORD M1, DWORD M2 = 0, DWORD M3 = 0, DWORD M4 = 0, bool Sysv = true>
cng_obj *obj_get_any(void *h, DWORD *magic_out)
{
    if (small_handle(h) || ((uintptr_t)h & 3)) return nullptr;
    CngShard &sh = cng_shard(h);
    std::conditional_t<Sysv, tt::SysvScopedRdLock, CryptoRdLock> l(sh.lock);
    if (!sh.set || !sh.set->count(h)) return nullptr;
    cng_obj *o = (cng_obj *)h;
    DWORD m = o->magic.load(std::memory_order_acquire);
    if (m != M1 && (!M2 || m != M2) && (!M3 || m != M3) && (!M4 || m != M4)) return nullptr;
    if (!o->immortal) o->refs.fetch_add(1, std::memory_order_relaxed);
    *magic_out = m;
    return o;
}
template <class T> static WINAPI __attribute__((noinline, cold)) void obj_put_destroy_ms(T *o) { delete o; }
template <class T> static inline __attribute__((always_inline)) void obj_put(T *o)
{
    if (o && !o->immortal && o->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) obj_put_destroy_ms(o);
}
template <class T> void obj_ref(T *o) { if (!o->immortal) o->refs.fetch_add(1, std::memory_order_relaxed); }
/* destroys the handle: only the first destroy of a live object succeeds */
template <class T> bool obj_destroy(void *h, DWORD magic)
{
    if (small_handle(h) || ((uintptr_t)h & 3)) return false;
    T *o;
    {
        CngShard &sh = cng_shard(h);
        tt::SysvScopedWrLock l(sh.lock);
        if (!sh.set) return false;
        auto it = sh.set->find(h);
        if (it == sh.set->end()) return false;
        o = (T *)h;
        if (o->immortal || o->magic.load(std::memory_order_acquire) != magic) return false;
        o->magic.store(0, std::memory_order_release);
        sh.set->erase(it);
    }
    obj_put(o);
    return true;
}
/* a reference released at scope exit */
template <class T> struct ref {
    T *p;
    explicit ref(T *o = nullptr) : p(o) {}
    ref(const ref &) = delete;
    ~ref() { obj_put(p); }
    T *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
    T *get() const { return p; }
};
/* publishes o into cng_shards and writes *out via tt_poke; pins a ref across publish+poke for ABA-safe rollback */
template <class T> NTSTATUS_ publish_out(T *o, DWORD magic, void **out)
{
    obj_ref(o);
    ref<T> pin(o);
    if (!publish(o, magic)) { obj_put(o); return ST_NO_MEMORY; }
    if (!tt_poke(out, (void *)o)) { obj_destroy<T>(o, magic); return ST_INVALID_PARAMETER; }
    return ST_OK;
}
/* The lock of one key, hash or stream (NULL: none), held while the program's memory is read and written: a tt::CallMutex
 * is no no-suspend region, so a buffer that goes away under a call is the program's access violation, and leaving the call
 * that way gives back the lock and the caller's reference. A thread that is ended in a call finishes it (tt::CallEntry).
 * Order when a call needs both: the key, then the hash. */
template <class T> struct obj_lock {
    tt::CallMutex *m;
    tt::CallEntry entry;
    __attribute__((always_inline)) explicit obj_lock(T *p)
        : m(p ? &p->lock : nullptr), entry([](void *v) { if (T *o = (T *)v) { tt::unlock_held(&o->lock); if (!tt_unwind_ending) obj_put(o); } }) { entry.lock(m, p); }
    __attribute__((always_inline)) ~obj_lock() { entry.unlock(m); }
    obj_lock(const obj_lock &) = delete;
};

/* ---- property helpers: a NULL buffer asks for the size; a short one fails and leaves it untouched */
NTSTATUS_ put_bytes(const void *v, ULONG n, BYTE *out, ULONG cb, ULONG *res)
{
    if (!res || !tt_mem_writable(res, sizeof *res)) return ST_INVALID_PARAMETER;
    if (!out) return tt_poke(res, n) ? ST_OK : ST_INVALID_PARAMETER;
    if (cb < n) return tt_poke(res, n) ? ST_BUFFER_TOO_SMALL : ST_INVALID_PARAMETER;
    if (n && !tt_mem_writable(out, n)) return ST_INVALID_PARAMETER;
    if (n && !tt_poke_copy(out, v, n)) return ST_INVALID_PARAMETER;
    if (!tt_poke(res, n)) return ST_INVALID_PARAMETER;
    return ST_OK;
}
NTSTATUS_ put_dword(DWORD v, BYTE *out, ULONG cb, ULONG *res) { return put_bytes(&v, 4, out, cb, res); }
NTSTATUS_ put_wstr(const char *s, BYTE *out, ULONG cb, ULONG *res)
{
    ULONG n = (ULONG)(strlen(s) + 1) * 2;
    if (!res || !tt_mem_writable(res, sizeof *res)) return ST_INVALID_PARAMETER;
    if (!out) return tt_poke(res, n) ? ST_OK : ST_INVALID_PARAMETER;
    if (cb < n) return tt_poke(res, n) ? ST_BUFFER_TOO_SMALL : ST_INVALID_PARAMETER;
    if (n && !tt_mem_writable(out, n)) return ST_INVALID_PARAMETER;
    WCHAR tmp[128];
    size_t chars = n / 2;
    if (chars <= 128) {
        for (size_t i = 0; i < chars; i++) tmp[i] = (WCHAR)(unsigned char)s[i];
        if (!tt_poke_copy(out, tmp, n) || !tt_poke(res, n)) return ST_INVALID_PARAMETER;
        return ST_OK;
    }
    for (ULONG i = 0; i < n / 2; i++) {
        WCHAR ch = (WCHAR)(unsigned char)s[i];
        if (!tt_poke_copy(out + i * 2, &ch, 2)) return ST_INVALID_PARAMETER;
    }
    if (!tt_poke(res, n)) return ST_INVALID_PARAMETER;
    return ST_OK;
}
NTSTATUS_ put_lengths(DWORD lo, DWORD hi, DWORD inc, BYTE *out, ULONG cb, ULONG *res) { DWORD v[3] = { lo, hi, inc }; return put_bytes(v, 12, out, cb, res); }
/* a NUL-terminated UTF-16 property value of at most cb bytes */
std::string prop_str(const BYTE *in, ULONG cb)
{
    std::string s;
    if (!in) return s;
    const WCHAR *w = (const WCHAR *)in;
    for (ULONG i = 0; (cb == 0 || i < cb / 2) && w[i] && i < 256; i++) s += w[i] < 128 ? (char)w[i] : '?';
    return s;
}

/* ---- the algorithm table */
enum { CLS_CIPHER = 1, CLS_HASH, CLS_ASYM_ENC, CLS_AGREEMENT, CLS_SIGNATURE, CLS_RNG, CLS_KDF };
enum { AK_NONE, AK_ECDH, AK_ECDSA, AK_RSA, AK_DH, AK_DSA };
enum { MODE_NA = 0, MODE_CBC, MODE_ECB, MODE_CFB, MODE_CCM, MODE_GCM };
enum { C_NONE, C_AES, C_DES, C_DESX, C_3DES, C_3DES_112, C_RC2, C_RC4, C_XTS, C_CHACHA };
enum { H_NONE, H_MD2, H_MD4, H_MD5, H_SHA1, H_SHA256, H_SHA384, H_SHA512, H_SHA3_256, H_SHA3_384, H_SHA3_512, H_AES_CMAC, H_AES_GMAC };
enum { K_NONE, K_PBKDF2, K_CAPI, K_SP800108, K_SP80056A, K_TLS11, K_TLS12, K_HKDF };
#define MB(m) (1u << (m))
struct alg_desc {
    const char *name; BYTE cls;
    BYTE hash, cipher, kdf, asym;              /* the family within the class */
    WORD object_len;
    BYTE hash_len, hash_block;                 /* hashes */
    BYTE block; BYTE modes, def_mode;          /* ciphers: block length, supported chaining modes, default */
    WORD key_min, key_max, key_inc;            /* BCRYPT_KEY_LENGTHS (bits) */
    WORD curve;                                /* named-curve ECDH/ECDSA: 256/384/521 */
};
const alg_desc cng_algs[] = {
    { "MD2", CLS_HASH, H_MD2, 0, 0, 0, 270, 16, 16 },
    { "MD4", CLS_HASH, H_MD4, 0, 0, 0, 270, 16, 64 },
    { "MD5", CLS_HASH, H_MD5, 0, 0, 0, 274, 16, 64 },
    { "SHA1", CLS_HASH, H_SHA1, 0, 0, 0, 278, 20, 64 },
    { "SHA256", CLS_HASH, H_SHA256, 0, 0, 0, 286, 32, 64 },
    { "SHA384", CLS_HASH, H_SHA384, 0, 0, 0, 382, 48, 128 },
    { "SHA512", CLS_HASH, H_SHA512, 0, 0, 0, 382, 64, 128 },
    { "SHA3-256", CLS_HASH, H_SHA3_256, 0, 0, 0, 286, 32, 136 },
    { "SHA3-384", CLS_HASH, H_SHA3_384, 0, 0, 0, 382, 48, 104 },
    { "SHA3-512", CLS_HASH, H_SHA3_512, 0, 0, 0, 382, 64, 72 },
    { "AES-CMAC", CLS_HASH, H_AES_CMAC, 0, 0, 0, 654, 16, 16, 0, 0, 0, 128, 256, 64 },
    { "AES-GMAC", CLS_HASH, H_AES_GMAC, 0, 0, 0, 654, 16, 16, 0, 0, 0, 128, 256, 64 },
    { "AES", CLS_CIPHER, 0, C_AES, 0, 0, 654, 0, 0, 16, MB(MODE_CBC) | MB(MODE_ECB) | MB(MODE_CFB) | MB(MODE_CCM) | MB(MODE_GCM), MODE_CBC, 128, 256, 64 },
    { "DES", CLS_CIPHER, 0, C_DES, 0, 0, 522, 0, 0, 8, MB(MODE_CBC) | MB(MODE_ECB) | MB(MODE_CFB), MODE_CBC, 64, 64, 0 },
    { "DESX", CLS_CIPHER, 0, C_DESX, 0, 0, 522, 0, 0, 8, MB(MODE_CBC) | MB(MODE_ECB) | MB(MODE_CFB), MODE_CBC, 192, 192, 0 },
    { "3DES", CLS_CIPHER, 0, C_3DES, 0, 0, 522, 0, 0, 8, MB(MODE_CBC) | MB(MODE_ECB) | MB(MODE_CFB), MODE_CBC, 192, 192, 0 },
    { "3DES_112", CLS_CIPHER, 0, C_3DES_112, 0, 0, 522, 0, 0, 8, MB(MODE_CBC) | MB(MODE_ECB) | MB(MODE_CFB), MODE_CBC, 128, 128, 0 },
    { "RC2", CLS_CIPHER, 0, C_RC2, 0, 0, 266, 0, 0, 8, MB(MODE_CBC) | MB(MODE_ECB) | MB(MODE_CFB), MODE_CBC, 16, 128, 8 },
    { "RC4", CLS_CIPHER, 0, C_RC4, 0, 0, 654, 0, 0, 1, MB(MODE_NA), MODE_NA, 8, 512, 8 },
    { "XTS-AES", CLS_CIPHER, 0, C_XTS, 0, 0, 654, 0, 0, 16, MB(MODE_NA), MODE_NA, 256, 512, 256 },
    { "CHACHA20_POLY1305", CLS_CIPHER, 0, C_CHACHA, 0, 0, 166, 0, 0, 1, MB(MODE_NA), MODE_NA, 256, 256, 0 },
    { "RSA", CLS_ASYM_ENC, 0, 0, 0, AK_RSA, 0, 0, 0, 0, 0, 0, 512, 16384, 64 },
    { "DH", CLS_AGREEMENT, 0, 0, 0, AK_DH, 0, 0, 0, 0, 0, 0, 512, 4096, 64 },
    { "ECDH", CLS_AGREEMENT, 0, 0, 0, AK_ECDH },
    { "ECDH_P256", CLS_AGREEMENT, 0, 0, 0, AK_ECDH, 0, 0, 0, 0, 0, 0, 256, 256, 0, 256 },
    { "ECDH_P384", CLS_AGREEMENT, 0, 0, 0, AK_ECDH, 0, 0, 0, 0, 0, 0, 384, 384, 0, 384 },
    { "ECDH_P521", CLS_AGREEMENT, 0, 0, 0, AK_ECDH, 0, 0, 0, 0, 0, 0, 521, 521, 0, 521 },
    { "RSA_SIGN", CLS_SIGNATURE, 0, 0, 0, AK_RSA, 0, 0, 0, 0, 0, 0, 512, 16384, 64 },
    { "ECDSA", CLS_SIGNATURE, 0, 0, 0, AK_ECDSA },
    { "ECDSA_P256", CLS_SIGNATURE, 0, 0, 0, AK_ECDSA, 0, 0, 0, 0, 0, 0, 256, 256, 0, 256 },
    { "ECDSA_P384", CLS_SIGNATURE, 0, 0, 0, AK_ECDSA, 0, 0, 0, 0, 0, 0, 384, 384, 0, 384 },
    { "ECDSA_P521", CLS_SIGNATURE, 0, 0, 0, AK_ECDSA, 0, 0, 0, 0, 0, 0, 521, 521, 0, 521 },
    { "DSA", CLS_SIGNATURE, 0, 0, 0, AK_DSA, 0, 0, 0, 0, 0, 0, 512, 3072, 64 },
    { "RNG", CLS_RNG },
    { "FIPS186DSARNG", CLS_RNG },
    { "DUALECRNG", CLS_RNG },
    { "PBKDF2", CLS_KDF, 0, 0, K_PBKDF2, 0, 618, 0, 0, 0, 0, 0, 0, 16384, 8 },
    { "CAPI_KDF", CLS_KDF, 0, 0, K_CAPI, 0, 618, 0, 0, 0, 0, 0, 0, 16384, 8 },
    { "SP800_108_CTR_HMAC", CLS_KDF, 0, 0, K_SP800108, 0, 618, 0, 0, 0, 0, 0, 0, 16384, 8 },
    { "SP800_56A_CONCAT", CLS_KDF, 0, 0, K_SP80056A, 0, 618, 0, 0, 0, 0, 0, 0, 16384, 8 },
    { "TLS1_1_KDF", CLS_KDF, 0, 0, K_TLS11, 0, 702, 0, 0, 0, 0, 0, 0, 16384, 8 },
    { "TLS1_2_KDF", CLS_KDF, 0, 0, K_TLS12, 0, 702, 0, 0, 0, 0, 0, 0, 16384, 8 },
    { "HKDF", CLS_KDF, 0, 0, K_HKDF, 0, 702, 0, 0, 0, 0, 0, 0, 16384, 8 },
};
constexpr size_t N_ALGS = sizeof cng_algs / sizeof cng_algs[0];
const alg_desc *alg_find(const std::string &n)
{
    for (auto &d : cng_algs) if (n == d.name) return &d;
    return nullptr;
}
const alg_desc *alg_by_hash(int h) { for (auto &d : cng_algs) if (d.cls == CLS_HASH && d.hash == h) return &d; return nullptr; }
const char *mode_name(int m)
{
    switch (m) {
    case MODE_CBC: return "ChainingModeCBC"; case MODE_ECB: return "ChainingModeECB"; case MODE_CFB: return "ChainingModeCFB";
    case MODE_CCM: return "ChainingModeCCM"; case MODE_GCM: return "ChainingModeGCM"; default: return "ChainingModeN/A";
    }
}
int mode_from(const std::string &s)
{
    for (int m = MODE_NA; m <= MODE_GCM; m++) if (s == mode_name(m)) return m;
    return -1;
}

/* an algorithm provider handle */
struct cng_alg : cng_obj, pooled<cng_alg> {
    const alg_desc *d = nullptr;
    bool hmac = false, reusable = false;       /* BCRYPT_ALG_HANDLE_HMAC_FLAG, BCRYPT_HASH_REUSABLE_FLAG */
    std::atomic<int> mode { MODE_NA };          /* ciphers: the chaining mode new keys get */
    std::atomic<int> curve { 0 };               /* generic ECDH/ECDSA: the curve id set by BCRYPT_ECC_CURVE_NAME */
    std::atomic<ULONG> msg_block { 0 };         /* BCRYPT_MESSAGE_BLOCK_LENGTH new keys get (0: the mode's default) */
    std::atomic<ULONG> eff_bits { 0 };          /* RC2: BCRYPT_EFFECTIVE_KEY_LENGTH new keys get (0: the key length) */
    ~cng_alg() = default;
};
cng_alg *alg_new(const alg_desc *d, ULONG flags)
{
    cng_alg *a = new (std::nothrow) cng_alg();
    if (!a) return nullptr;
    a->d = d; a->hmac = flags & 0x8; a->reusable = flags & 0x20;
    a->mode.store(d->def_mode);
    a->curve.store(0);
    return a;
}

/* the pseudo-handles (bcrypt.h, Windows 10): algorithm providers that need no opening */
struct pseudo_def { uintptr_t v; const char *name; bool hmac; int mode; };
const pseudo_def pseudo_defs[] = {
    { 0x01, "MD2", false, 0 }, { 0x11, "MD4", false, 0 }, { 0x21, "MD5", false, 0 }, { 0x31, "SHA1", false, 0 },
    { 0x41, "SHA256", false, 0 }, { 0x51, "SHA384", false, 0 }, { 0x61, "SHA512", false, 0 }, { 0x71, "RC4", false, 0 },
    { 0x81, "RNG", false, 0 }, { 0x91, "MD5", true, 0 }, { 0xa1, "SHA1", true, 0 }, { 0xb1, "SHA256", true, 0 },
    { 0xc1, "SHA384", true, 0 }, { 0xd1, "SHA512", true, 0 }, { 0xe1, "RSA", false, 0 }, { 0xf1, "ECDSA", false, 0 },
    /* bug: AES-CMAC and AES-GMAC had no pseudo-handles (0x101, 0x111) */
    { 0x101, "AES-CMAC", false, 0 }, { 0x111, "AES-GMAC", false, 0 },
    { 0x121, "MD2", true, 0 }, { 0x131, "MD4", true, 0 },
    { 0x141, "3DES", false, MODE_CBC }, { 0x151, "3DES", false, MODE_ECB }, { 0x161, "3DES", false, MODE_CFB },
    { 0x171, "3DES_112", false, MODE_CBC }, { 0x181, "3DES_112", false, MODE_ECB }, { 0x191, "3DES_112", false, MODE_CFB },
    { 0x1a1, "AES", false, MODE_CBC }, { 0x1b1, "AES", false, MODE_ECB }, { 0x1c1, "AES", false, MODE_CFB },
    { 0x1d1, "AES", false, MODE_CCM }, { 0x1e1, "AES", false, MODE_GCM },
    { 0x1f1, "DES", false, MODE_CBC }, { 0x201, "DES", false, MODE_ECB }, { 0x211, "DES", false, MODE_CFB },
    { 0x221, "DESX", false, MODE_CBC }, { 0x231, "DESX", false, MODE_ECB }, { 0x241, "DESX", false, MODE_CFB },
    { 0x251, "RC2", false, MODE_CBC }, { 0x261, "RC2", false, MODE_ECB }, { 0x271, "RC2", false, MODE_CFB },
    { 0x281, "DH", false, 0 }, { 0x291, "ECDH", false, 0 }, { 0x2a1, "ECDH_P256", false, 0 }, { 0x2b1, "ECDH_P384", false, 0 },
    { 0x2c1, "ECDH_P521", false, 0 }, { 0x2d1, "DSA", false, 0 }, { 0x2e1, "ECDSA_P256", false, 0 }, { 0x2f1, "ECDSA_P384", false, 0 },
    { 0x301, "ECDSA_P521", false, 0 }, { 0x311, "RSA_SIGN", false, 0 }, { 0x321, "CAPI_KDF", false, 0 }, { 0x331, "PBKDF2", false, 0 },
    { 0x341, "SP800_108_CTR_HMAC", false, 0 }, { 0x351, "SP800_56A_CONCAT", false, 0 }, { 0x361, "TLS1_1_KDF", false, 0 },
    { 0x371, "TLS1_2_KDF", false, 0 }, { 0x381, "XTS-AES", false, 0 }, { 0x391, "HKDF", false, 0 }, { 0x3a1, "CHACHA20_POLY1305", false, 0 },
};
constexpr size_t N_PSEUDO = sizeof pseudo_defs / sizeof pseudo_defs[0];
cng_alg *pseudo_algs[N_PSEUDO];
pthread_once_t pseudo_once = PTHREAD_ONCE_INIT;
void pseudo_init()
{
    for (size_t i = 0; i < N_PSEUDO; i++) {
        const alg_desc *d = alg_find(pseudo_defs[i].name);
        if (!d) continue;
        cng_alg *a = alg_new(d, pseudo_defs[i].hmac ? 0x8 : 0);
        if (!a) continue;
        a->immortal = true;
        if (pseudo_defs[i].mode) a->mode.store(pseudo_defs[i].mode);
        if (!publish(a, MAGIC_ALG)) { a->immortal = false; obj_put(a); continue; }
        pseudo_algs[i] = a;
    }
}
bool is_pseudo(const void *h) { return small_handle(h) && ((uintptr_t)h & 0xF) == 1; }
cng_alg *pseudo_alg(uintptr_t v)
{
    if ((v & 0xF) != 1 || (v >> 4) >= N_PSEUDO) return nullptr;
    pthread_once(&pseudo_once, pseudo_init);
    return pseudo_defs[v >> 4].v == v ? pseudo_algs[v >> 4] : nullptr;
}
/* an algorithm handle: an opened provider or a pseudo-handle (no reference needed for those) */
static WINAPI TT_NOSP __attribute__((noinline)) cng_alg *alg_get(void *h) { return small_handle(h) ? pseudo_alg((uintptr_t)h) : obj_get<cng_alg, false>(h, MAGIC_ALG); }

/* ---- legacy algorithms: OpenSSL's legacy provider in a private library context, loaded on first need */
const EVP_MD *md_of(int h)
{
    switch (h) {
    case H_MD5: return EVP_md5();
    case H_SHA1: return EVP_sha1();
    case H_SHA256: return EVP_sha256();
    case H_SHA384: return EVP_sha384();
    case H_SHA512: return EVP_sha512();
    case H_SHA3_256: return EVP_sha3_256();
    case H_SHA3_384: return EVP_sha3_384();
    case H_SHA3_512: return EVP_sha3_512();
    case H_MD4: {
        static std::atomic<EVP_MD *> md4 { nullptr };
        EVP_MD *m = md4.load(std::memory_order_acquire);
        if (!m && (m = cr::md_fetch("MD4"))) {
            EVP_MD *exp = nullptr;
            if (!md4.compare_exchange_strong(exp, m)) { EVP_MD_free(m); m = exp; }
        }
        return m;
    }
    default: return nullptr;
    }
}
int hash_from_name(const std::string &n)
{
    if (const alg_desc *d = alg_find(n)) if (d->cls == CLS_HASH && d->hash < H_AES_CMAC) return d->hash;
    return H_NONE;
}
/* cb: the buffer's size in bytes (the name need not be NUL-terminated within it); 0: NUL-terminated */
int hash_from_wname(const WCHAR *w, ULONG cb = 0)
{
    std::string n = cb ? prop_str((const BYTE *)w, cb) : wstr8(w);
    for (auto &c : n) c = (char)toupper((unsigned char)c);
    return hash_from_name(n);
}

/* MD2 (RFC 1319): OpenSSL no longer has it */
struct md2_ctx { unsigned char x[48], c[16], buf[16]; unsigned n; };
const unsigned char md2_s[256] = {
    41, 46, 67, 201, 162, 216, 124, 1, 61, 54, 84, 161, 236, 240, 6, 19, 98, 167, 5, 243, 192, 199, 115, 140, 152, 147, 43, 217, 188, 76, 130, 202,
    30, 155, 87, 60, 253, 212, 224, 22, 103, 66, 111, 24, 138, 23, 229, 18, 190, 78, 196, 214, 218, 158, 222, 73, 160, 251, 245, 142, 187, 47, 238, 122,
    169, 104, 121, 145, 21, 178, 7, 63, 148, 194, 16, 137, 11, 34, 95, 33, 128, 127, 93, 154, 90, 144, 50, 39, 53, 62, 204, 231, 191, 247, 151, 3,
    255, 25, 48, 179, 72, 165, 181, 209, 215, 94, 146, 42, 172, 86, 170, 198, 79, 184, 56, 210, 150, 164, 125, 182, 118, 252, 107, 226, 156, 116, 4, 241,
    69, 157, 112, 89, 100, 113, 135, 32, 134, 91, 207, 101, 230, 45, 168, 2, 27, 96, 37, 173, 174, 176, 185, 246, 28, 70, 97, 105, 52, 64, 126, 15,
    85, 71, 163, 35, 221, 81, 175, 58, 195, 92, 249, 206, 186, 197, 234, 38, 44, 83, 13, 110, 133, 40, 132, 9, 211, 223, 205, 244, 65, 129, 77, 82,
    106, 220, 55, 200, 108, 193, 171, 250, 36, 225, 123, 8, 12, 189, 177, 74, 120, 136, 149, 139, 227, 99, 232, 109, 233, 203, 213, 254, 59, 0, 29, 57,
    242, 239, 183, 14, 102, 88, 208, 228, 166, 119, 114, 248, 235, 117, 75, 10, 49, 68, 80, 180, 143, 237, 31, 26, 219, 153, 141, 51, 159, 17, 131, 20 };
void md2_block(md2_ctx *m, const unsigned char *b)
{
    for (int i = 0; i < 16; i++) { m->x[16 + i] = b[i]; m->x[32 + i] = (unsigned char)(b[i] ^ m->x[i]); }
    unsigned t = 0;
    for (int j = 0; j < 18; j++) { for (int k = 0; k < 48; k++) t = m->x[k] ^= md2_s[t]; t = (t + j) & 255; }
    unsigned char l = m->c[15];
    for (int i = 0; i < 16; i++) l = m->c[i] ^= md2_s[b[i] ^ l];
}
void md2_update(md2_ctx *m, const unsigned char *p, size_t n)
{
    while (n) {
        size_t k = std::min(n, (size_t)(16 - m->n));
        memcpy(m->buf + m->n, p, k); m->n += (unsigned)k; p += k; n -= k;
        if (m->n == 16) { md2_block(m, m->buf); m->n = 0; }
    }
}
void md2_final(md2_ctx *m, unsigned char *out)
{
    unsigned char pad = (unsigned char)(16 - m->n), p[16];
    memset(p, pad, pad);
    md2_update(m, p, pad);
    unsigned char c[16]; memcpy(c, m->c, 16);
    md2_update(m, c, 16);
    memcpy(out, m->x, 16);
}

/* a running digest: OpenSSL's, or MD2 */
struct digest {
    int h = H_NONE; EVP_MD_CTX *c = nullptr; md2_ctx m2;
    digest() = default;
    digest(const digest &) = delete;
    ~digest() { if (c) EVP_MD_CTX_free(c); OPENSSL_cleanse(&m2, sizeof m2); }
    bool init(int hash)
    {
        h = hash;
        if (h == H_MD2) { memset(&m2, 0, sizeof m2); return true; }
        const EVP_MD *md = md_of(h);
        if (!md) return false;
        if (!c && !(c = EVP_MD_CTX_new())) { ERR_clear_error(); return false; }
        if (!EVP_DigestInit_ex(c, md, NULL)) { ERR_clear_error(); return false; }
        return true;
    }
    bool update(const void *p, size_t n)
    {
        if (h == H_MD2) { md2_update(&m2, (const unsigned char *)p, n); return true; }
        if (!EVP_DigestUpdate(c, p, n)) { ERR_clear_error(); return false; }
        return true;
    }
    bool final(unsigned char *out)
    {
        if (h == H_MD2) { md2_final(&m2, out); return true; }
        unsigned l;
        if (!EVP_DigestFinal_ex(c, out, &l)) { ERR_clear_error(); return false; }
        return true;
    }
    bool copy_from(const digest &o)
    {
        h = o.h; m2 = o.m2;
        if (!o.c) return true;
        if (!c && !(c = EVP_MD_CTX_new())) { ERR_clear_error(); return false; }
        if (!EVP_MD_CTX_copy_ex(c, o.c)) { ERR_clear_error(); return false; }
        return true;
    }
};
const alg_desc *hdesc(int h) { return alg_by_hash(h); }
unsigned hash_size(int h) { const alg_desc *d = hdesc(h); return d ? d->hash_len : 0; }
unsigned hash_block(int h) { const alg_desc *d = hdesc(h); return d ? d->hash_block : 0; }
/* one-shot digest / HMAC of a buffer list, for the KDFs */
bool hmac_once(int h, const void *key, size_t klen, const std::initializer_list<std::pair<const void *, size_t>> &parts, unsigned char *out);
bool digest_once(int h, const std::initializer_list<std::pair<const void *, size_t>> &parts, unsigned char *out)
{
    digest d;
    if (!d.init(h)) return false;
    for (auto &p : parts) if (!d.update(p.first, p.second)) return false;
    return d.final(out);
}

/* ---- hash objects: digests, HMAC on top of them (RFC 2104, also for MD2/MD4), AES-CMAC and AES-GMAC */
struct cng_hash : cng_obj, pooled<cng_hash> {
    const alg_desc *d = nullptr;
    bool hmac = false, reusable = false, done = false;
    digest dg;                                 /* the digest; the inner hash of an HMAC */
    digest outer_dg;                           /* reusable outer digest for HMAC */
    std::vector<unsigned char> k0;             /* HMAC: the key padded to the block size; CMAC/GMAC: the AES key */
    EVP_MAC_CTX *mac = nullptr;                /* AES-CMAC / AES-GMAC */
    unsigned char iv[16]; ULONG ivlen = 0;     /* AES-GMAC nonce (BCRYPT_INITIALIZATION_VECTOR) */
    bool mac_started = false;
    tt::CallMutex lock;   /* obj_lock: everything that changes */
    std::atomic<bool> spent { false };         /* BCryptDeriveKeyCapi used it up: only BCryptDestroyHash works */
    ~cng_hash() { if (mac) EVP_MAC_CTX_free(mac); OPENSSL_cleanse(k0.data(), k0.size()); OPENSSL_cleanse(iv, sizeof iv); }
    unsigned size() const { return d->hash_len; }
    bool start();
};
std::atomic<EVP_MAC *> cng_mac_cache[2];
EVP_MAC *cng_mac_get(bool gmac)
{
    int idx = gmac ? 1 : 0;
    EVP_MAC *m = cng_mac_cache[idx].load(std::memory_order_acquire);
    if (m) return m;
    m = EVP_MAC_fetch(NULL, gmac ? "GMAC" : "CMAC", NULL);
    if (!m) { ERR_clear_error(); return nullptr; }
    EVP_MAC *exp = nullptr;
    if (!cng_mac_cache[idx].compare_exchange_strong(exp, m)) { EVP_MAC_free(m); m = exp; }
    return m;
}
struct HashTlsCache { digest inner, outer; };
__thread HashTlsCache *g_hash_tls = nullptr;
pthread_key_t g_hash_tls_key;
pthread_once_t g_hash_tls_once = PTHREAD_ONCE_INIT;
bool g_hash_tls_ok = false;
void hash_tls_dtor(void *p) { if (g_hash_tls == p) g_hash_tls = nullptr; delete (HashTlsCache *)p; }
void hash_tls_init() { g_hash_tls_ok = (pthread_key_create(&g_hash_tls_key, hash_tls_dtor) == 0); }
HashTlsCache *hash_tls_get()
{
    HashTlsCache *c = g_hash_tls;
    if (c) return c;
    pthread_once(&g_hash_tls_once, hash_tls_init);
    if (!g_hash_tls_ok) return nullptr;
    c = new (std::nothrow) HashTlsCache();
    if (!c) return nullptr;
    if (pthread_setspecific(g_hash_tls_key, c) != 0) { delete c; return nullptr; }
    g_hash_tls = c;
    return c;
}
bool hmac_prepare(int h, const void *key, size_t klen, std::vector<unsigned char> &k0)
{
    unsigned bl = hash_block(h);
    if (!bl || !tt::try_vec_grow(k0, bl)) return false;
    k0.assign(bl, 0);
    if (klen > bl) {
        digest d;
        if (!d.init(h) || !d.update(key, klen) || !d.final(k0.data())) return false;
    } else if (klen) memcpy(k0.data(), key, klen);
    return true;
}
NTSTATUS_ hmac_prepare_guest(int h, const BYTE *key, size_t klen, std::vector<unsigned char> &k0)
{
    unsigned bl = hash_block(h);
    if (!bl || !tt::try_vec_grow(k0, bl)) return ST_NO_MEMORY;
    k0.assign(bl, 0);
    if (klen > bl) {
        digest d;
        if (!d.init(h)) return ST_NOT_SUPPORTED;
        unsigned char chunk[4096];
        size_t off = 0, touched = 0;
        while (off < klen) {
            size_t take = klen - off < sizeof chunk ? klen - off : sizeof chunk;
            if (take > touched) touched = take;
            if (!tt_peek_copy(chunk, key + off, take)) {
                OPENSSL_cleanse(chunk, touched);
                return ST_INVALID_PARAMETER;
            }
            if (!d.update(chunk, take)) {
                OPENSSL_cleanse(chunk, touched);
                return ST_NOT_SUPPORTED;
            }
            off += take;
        }
        if (touched) OPENSSL_cleanse(chunk, touched);
        if (!d.final(k0.data())) return ST_NOT_SUPPORTED;
    } else if (klen) {
        if (!tt_peek_copy(k0.data(), key, klen)) {
            OPENSSL_cleanse(k0.data(), k0.size());
            return ST_INVALID_PARAMETER;
        }
    }
    return ST_OK;
}
bool hmac_inner_start_raw(digest &dg, int h, const unsigned char *k0, size_t klen)
{
    unsigned char pad[256];
    if (klen > sizeof pad) return false;
    for (size_t i = 0; i < klen; i++) pad[i] = k0[i] ^ 0x36;
    bool ok = dg.init(h) && dg.update(pad, klen);
    if (klen) OPENSSL_cleanse(pad, klen);
    return ok;
}
bool hmac_inner_start(digest &dg, int h, const std::vector<unsigned char> &k0)
{
    return hmac_inner_start_raw(dg, h, k0.data(), k0.size());
}
bool hmac_outer_raw(digest &o, int h, const unsigned char *k0, size_t klen, const unsigned char *inner, unsigned char *out)
{
    unsigned char pad[256];
    if (klen > sizeof pad) return false;
    for (size_t i = 0; i < klen; i++) pad[i] = k0[i] ^ 0x5c;
    bool ok = o.init(h) && o.update(pad, klen) && o.update(inner, hash_size(h)) && o.final(out);
    if (klen) OPENSSL_cleanse(pad, klen);
    return ok;
}
bool hmac_outer(int h, const std::vector<unsigned char> &k0, const unsigned char *inner, unsigned char *out)
{
    digest o;
    return hmac_outer_raw(o, h, k0.data(), k0.size(), inner, out);
}
bool hmac_once(int h, const void *key, size_t klen, const std::initializer_list<std::pair<const void *, size_t>> &parts, unsigned char *out)
{
    std::vector<unsigned char> k0;
    digest dg;
    unsigned char inner[64];
    bool ok = hmac_prepare(h, key, klen, k0) && hmac_inner_start(dg, h, k0);
    for (auto &p : parts) if (ok && !dg.update(p.first, p.second)) ok = false;
    if (ok) ok = dg.final(inner) && hmac_outer(h, k0, inner, out);
    OPENSSL_cleanse(inner, sizeof inner); OPENSSL_cleanse(k0.data(), k0.size());
    return ok;
}
const char *aes_name(size_t keylen, const char *mode)
{
    static const char *const t[3][2] = { { "AES-128-CBC", "AES-128-GCM" }, { "AES-192-CBC", "AES-192-GCM" }, { "AES-256-CBC", "AES-256-GCM" } };
    int i = keylen == 16 ? 0 : keylen == 24 ? 1 : keylen == 32 ? 2 : -1;
    return i < 0 ? nullptr : t[i][!strcmp(mode, "GCM")];
}
bool cng_hash::start()
{
    done = false;
    if (d->hash == H_AES_CMAC || d->hash == H_AES_GMAC) {
        bool gmac = d->hash == H_AES_GMAC;
        if (gmac && !ivlen) { mac_started = false; return true; }   /* waits for the nonce */
        if (!mac) {
            EVP_MAC *m = cng_mac_get(gmac);
            if (!m) return false;
            mac = EVP_MAC_CTX_new(m);
            if (!mac) { ERR_clear_error(); return false; }
        }
        OSSL_PARAM p[3] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, (char *)aes_name(k0.size(), gmac ? "GCM" : "CBC"), 0),
                            gmac ? OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_IV, iv, ivlen) : OSSL_PARAM_construct_end(), OSSL_PARAM_construct_end() };
        mac_started = EVP_MAC_init(mac, k0.data(), k0.size(), p) != 0;
        if (!mac_started) ERR_clear_error();
        return mac_started;
    }
    return hmac ? hmac_inner_start(dg, d->hash, k0) : dg.init(d->hash);
}
cng_hash *hash_get(void *h)
{
    cng_hash *x = obj_get<cng_hash>(h, MAGIC_HASH);
    if (x && x->spent) { obj_put(x); return nullptr; }
    return x;
}

} // namespace

/* ================================================================== provider and hash entry points */

static NTSTATUS_ open_alg(void **out, const WCHAR *id, const WCHAR *impl, ULONG flags)
{
    if (!out || !tt_mem_writable(out, sizeof(void *)) || !tt_poke(out, (void *)nullptr)) return ST_INVALID_PARAMETER;
    std::u16string id_w;
    bool oom = false;
    if (!id || !tt_peek_guest_wstr(id, id_w, false, &oom) || id_w.empty())
        return oom ? ST_NO_MEMORY : ST_INVALID_PARAMETER;
    /* the primitive provider is the only one: "Microsoft Primitive Provider" (or NULL) */
    if (impl) {
        std::u16string impl_w;
        if (!tt_peek_guest_wstr(impl, impl_w, false, &oom))
            return oom ? ST_NO_MEMORY : ST_INVALID_PARAMETER;
        if (!impl_w.empty() && !wieq((const WCHAR *)impl_w.c_str(), "Microsoft Primitive Provider")) return ST_NOT_FOUND;
    }
    /* other supported flags (BCRYPT_PROV_DISPATCH, BCRYPT_MULTI_FLAG) have no effect here */
    std::string n = wstr8((const WCHAR *)id_w.c_str());
    /* names are matched exactly as Windows does (case-insensitive is not documented, but apps rely on
     * the canonical spelling; the old code upper-cased) */
    const alg_desc *d = alg_find(n);
    if (!d) { for (auto &c : n) c = (char)toupper((unsigned char)c); d = alg_find(n); }
    if (!d) return ST_NOT_FOUND;
    if (flags & ~(0x8u | 0x20u | 0x40u)) return ST_INVALID_PARAMETER;   /* after the name: Win11 ECDSA_P999 + bad flags -> NOT_FOUND */
    if ((flags & 0x8) && d->cls == CLS_KDF) return ST_INVALID_PARAMETER;   /* Win11 26100: HMAC flag on a KDF (HKDF) */
    if ((flags & 0x8) && d->cls != CLS_HASH && strcmp(d->name, "AES")) return ST_NOT_SUPPORTED;   /* HMAC flag on a non-hash (Windows takes it for AES, where it means nothing) */
    if ((flags & 0x20) && d->cls != CLS_HASH) return ST_INVALID_PARAMETER;  /* Win11 26100: BCRYPT_HASH_REUSABLE_FLAG on a non-hash (AES, RNG) */
    if ((flags & 0x8) && (d->hash == H_AES_CMAC || d->hash == H_AES_GMAC)) return ST_NOT_SUPPORTED;
    cng_alg *a = alg_new(d, flags);
    if (!a) return ST_NO_MEMORY;
    return publish_out(a, MAGIC_ALG, out);
}
static WINAPI NTSTATUS_ tt_BCryptOpenAlgorithmProvider(void **out, const WCHAR *id, const WCHAR *impl, ULONG flags)
{
    NTSTATUS_ st = open_alg(out, id, impl, flags);
    if (tt_debug) {
        extern bool tt_trace_budget(unsigned *n, const char *what);
        static unsigned bc_open_n[64];
        if (tt_trace_budget(&bc_open_n[(unsigned)st % 64], "BCryptOpenAlgorithmProvider")) {
            std::u16string id_w;
            TT_TRACE("BCryptOpenAlgorithmProvider(%s, flags %#x) -> %#x\n",
                     (id && tt_peek_guest_wstr(id, id_w)) ? wstr8((const WCHAR *)id_w.c_str()).c_str() : "<bad>", flags, (unsigned)st);
        }
    }
    return st;
}
/* closing drops the handle's reference: keys made from the provider keep it alive */
static WINAPI NTSTATUS_ tt_BCryptCloseAlgorithmProvider(void *h, ULONG flags)
{
    (void)flags;
    if (small_handle(h)) return ST_INVALID_HANDLE;   /* NULL, pseudo-handles */
    return obj_destroy<cng_alg>(h, MAGIC_ALG) ? ST_OK : ST_INVALID_HANDLE;
}
/* BCryptGenRandom: the system RNG; an algorithm handle must be an RNG provider (or the pseudo-handle)
 * unless BCRYPT_USE_SYSTEM_PREFERRED_RNG */
static WINAPI __attribute__((noinline)) NTSTATUS_ bcrypt_gen_random_ms(void *alg, BYTE *buf, ULONG n, ULONG flags)
{
    /* BCRYPT_RNG_USE_ENTROPY_IN_BUFFER is ignored, as on Windows 8+ */
    if (flags & 0x2) {
        if (alg != nullptr || (flags & ~0x3u)) return ST_INVALID_PARAMETER;
    } else {
        ref<cng_alg> a(small_handle(alg) ? nullptr : alg_get(alg));
        cng_alg *pa = small_handle(alg) ? pseudo_alg((uintptr_t)alg) : a.get();
        if (!pa || pa->d->cls != CLS_RNG) return ST_INVALID_HANDLE;
        if (flags & ~0x3u) return ST_INVALID_PARAMETER;
    }
    if (!buf || (n && !tt_mem_writable(buf, n))) return ST_INVALID_PARAMETER;   /* even for 0 bytes (Wine's tests record it) */
    if (!tt_getrandom_full(buf, n)) return ST_UNSUCCESSFUL;
    return ST_OK;
}
static WINAPI TT_NOSP NTSTATUS_ tt_BCryptGenRandom(void *alg, BYTE *buf, ULONG n, ULONG flags)
{
    if (flags & 0x2u) {
        if (alg != nullptr || (flags & ~0x3u) || !buf) return ST_INVALID_PARAMETER;
    } else if (!alg) {
        return ST_INVALID_HANDLE;
    }
    return bcrypt_gen_random_ms(alg, buf, n, flags);
}
static WINAPI TT_NOSP NTSTATUS_ tt_BCryptGetFipsAlgorithmMode(BOOLEAN *on) { BYTE z = FALSE; if (!on || !tt_mem_writable(on, sizeof *on) || !tt_poke_copy(on, &z, sizeof z)) return ST_INVALID_PARAMETER; return ST_OK; }

static WINAPI __attribute__((noinline)) NTSTATUS_ create_hash(cng_alg *a, void **out, ULONG cbobj, BYTE *obj, BYTE *secret, ULONG cbsecret, ULONG flags)
{
    if (a->d->cls != CLS_HASH) return ST_NOT_SUPPORTED;
    if (!out || !tt_mem_writable(out, sizeof(void *)) || !tt_poke(out, (void *)nullptr)) return ST_INVALID_PARAMETER;
    if (flags & ~0x20u /* BCRYPT_HASH_REUSABLE_FLAG */) return ST_INVALID_PARAMETER;
    if (cbsecret && (!secret || !tt_mem_readable(secret, cbsecret))) return ST_INVALID_PARAMETER;
    if (obj && cbobj < a->d->object_len) return ST_BUFFER_TOO_SMALL;   /* the caller's object buffer must hold the object */
    bool mac = a->d->hash == H_AES_CMAC || a->d->hash == H_AES_GMAC;
    if (mac && cbsecret != 16 && cbsecret != 24 && cbsecret != 32) return ST_INVALID_PARAMETER;
    if (secret && !a->hmac && !mac) return ST_INVALID_PARAMETER;   /* a key for a plain hash (Windows 11; as BCryptHash) */
    cng_hash *h = new (std::nothrow) cng_hash();
    if (!h) return ST_NO_MEMORY;
    h->d = a->d; h->hmac = a->hmac; h->reusable = (flags & 0x20) || a->reusable;
    if (h->hmac) {
        NTSTATUS_ pst = hmac_prepare_guest(a->d->hash, secret, cbsecret, h->k0);
        if (pst != ST_OK) { obj_put(h); return pst; }
    } else if (mac) {
        if (!tt::try_vec_grow(h->k0, cbsecret)) { obj_put(h); return ST_NO_MEMORY; }
        h->k0.resize(cbsecret);
        if (cbsecret && !tt_peek_copy(h->k0.data(), secret, cbsecret)) { obj_put(h); return ST_INVALID_PARAMETER; }
    }
    if (!h->start()) { obj_put(h); return ST_NOT_SUPPORTED; }   /* never delete directly: a stale handle may hold a reference */
    return publish_out(h, MAGIC_HASH, out);
}
static WINAPI TT_NOSP __attribute__((noinline)) NTSTATUS_ bcrypt_create_hash_ms(void *alg, void **out, BYTE *obj, ULONG cbobj, BYTE *secret, ULONG cbsecret, ULONG flags)
{
    if (out && tt_mem_writable(out, sizeof(void *))) tt_poke(out, (void *)nullptr);
    cng_alg *a = alg_get(alg);
    if (!a) return ST_INVALID_HANDLE;
    NTSTATUS_ st = create_hash(a, out, cbobj, obj, secret, cbsecret, flags);
    obj_put(a);
    return st;
}
static WINAPI TT_NOSP NTSTATUS_ tt_BCryptCreateHash(void *alg, void **out, BYTE *obj, ULONG cbobj, BYTE *secret, ULONG cbsecret, ULONG flags)
{
    return bcrypt_create_hash_ms(alg, out, obj, cbobj, secret, cbsecret, flags);
}
static NTSTATUS_ hash_update(cng_hash *x, const BYTE *in, ULONG n, bool raise_av = false)
{
    if (x->done) return ST_INVALID_HANDLE;   /* Win11 26100: a finished single-use hash, before the arguments */
    if (n && (!in || !tt_mem_readable(in, n))) return ST_INVALID_PARAMETER;
    if (!n) return ST_OK;
    if (x->mac && !x->mac_started) return ST_INVALID_PARAMETER;
    if (!x->mac && x->d->hash == H_AES_GMAC) return ST_INVALID_PARAMETER;   /* no nonce yet */
    unsigned char chunk[4096];
    ULONG off = 0;
    size_t touched = 0;
    NTSTATUS_ st = ST_OK;
    while (off < n) {
        size_t take = (size_t)(n - off) < sizeof chunk ? (size_t)(n - off) : sizeof chunk;
        if (take > touched) touched = take;
        while (!tt_peek_copy(chunk, in + off, take)) {
            OPENSSL_cleanse(chunk, touched);
            if (!raise_av) return ST_INVALID_PARAMETER;
            tt_raise_guest_fault(false);
        }
        bool ok = x->mac ? (EVP_MAC_update(x->mac, chunk, take) != 0) : x->dg.update(chunk, take);
        if (!ok) { ERR_clear_error(); st = ST_INVALID_PARAMETER; break; }
        off += (ULONG)take;
    }
    if (touched) OPENSSL_cleanse(chunk, touched);
    return st;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ bcrypt_hash_data_ms(void *h, BYTE *in, ULONG n, ULONG flags)
{
    ref<cng_hash> x(hash_get(h));
    if (!x) return ST_INVALID_HANDLE;
    if (flags) return ST_INVALID_PARAMETER;
    obj_lock l(x.get());
    return hash_update(x.get(), in, n, true);
}
static WINAPI TT_NOSP NTSTATUS_ tt_BCryptHashData(void *h, BYTE *in, ULONG n, ULONG flags)
{
    if (small_handle(h) || ((uintptr_t)h & 3)) return ST_INVALID_HANDLE;
    return bcrypt_hash_data_ms(h, in, n, flags);
}
static NTSTATUS_ hash_finish(cng_hash *x, BYTE *out, ULONG cb)
{
    if (x->done) return ST_INVALID_HANDLE;
    if (!out || cb != x->size() || cb > 64 || (cb && !tt_mem_writable(out, cb))) return ST_INVALID_PARAMETER;
    unsigned char dig[64];
    bool ok;
    if (x->mac) { size_t l = 0; ok = x->mac_started && EVP_MAC_final(x->mac, dig, &l, cb) != 0; }
    else if (x->d->hash == H_AES_GMAC) ok = false;
    else if (x->hmac) { unsigned char inner[64]; ok = x->dg.final(inner) && hmac_outer_raw(x->outer_dg, x->d->hash, x->k0.data(), x->k0.size(), inner, dig); OPENSSL_cleanse(inner, cb); }
    else ok = x->dg.final(dig);
    if (!ok) { ERR_clear_error(); OPENSSL_cleanse(dig, sizeof dig); return ST_INVALID_PARAMETER; }
    x->done = true;
    bool poked = !cb || (tt_mem_writable(out, cb) && tt_poke_copy(out, dig, cb));
    OPENSSL_cleanse(dig, sizeof dig);
    if (!poked) {
        if (x->reusable) x->start();
        return ST_INVALID_PARAMETER;
    }
    /* BCRYPT_HASH_REUSABLE_FLAG: ready for the next message, with the same key */
    if (x->reusable && !x->start()) return ST_NO_MEMORY;
    return ST_OK;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ bcrypt_finish_hash_ms(void *h, BYTE *out, ULONG cb, ULONG flags)
{
    ref<cng_hash> x(hash_get(h));
    if (!x) return ST_INVALID_HANDLE;
    if (flags) return ST_INVALID_PARAMETER;
    obj_lock l(x.get());
    return hash_finish(x.get(), out, cb);
}
static WINAPI TT_NOSP NTSTATUS_ tt_BCryptFinishHash(void *h, BYTE *out, ULONG cb, ULONG flags)
{
    if (small_handle(h) || ((uintptr_t)h & 3)) return ST_INVALID_HANDLE;
    return bcrypt_finish_hash_ms(h, out, cb, flags);
}
/* Windows: STATUS_INVALID_PARAMETER for a handle that is not a hash (NULL, destroyed) */
static WINAPI NTSTATUS_ tt_BCryptDestroyHash(void *h) { return obj_destroy<cng_hash>(h, MAGIC_HASH) ? ST_OK : ST_INVALID_PARAMETER; }
static WINAPI NTSTATUS_ tt_BCryptDuplicateHash(void *h, void **out, BYTE *obj, ULONG cbobj, ULONG flags)
{
    ref<cng_hash> x(hash_get(h));
    if (!x) return ST_INVALID_HANDLE;
    if (flags) return ST_INVALID_PARAMETER;
    if (!out || !tt_mem_writable(out, sizeof(void *))) return ST_INVALID_PARAMETER;
    if (obj && cbobj < x->d->object_len) return ST_BUFFER_TOO_SMALL;
    obj_lock l(x.get());
    if (x->spent) return ST_INVALID_HANDLE;
    cng_hash *n = new (std::nothrow) cng_hash();
    if (!n) return ST_NO_MEMORY;
    n->d = x->d; n->hmac = x->hmac; n->reusable = x->reusable; n->done = x->done;
    if (!tt::try_vec_grow(n->k0, x->k0.size())) { obj_put(n); return ST_NO_MEMORY; }
    n->k0 = x->k0;
    memcpy(n->iv, x->iv, sizeof n->iv); n->ivlen = x->ivlen; n->mac_started = x->mac_started;
    bool ok = n->dg.copy_from(x->dg);
    if (ok && x->mac && !(n->mac = EVP_MAC_CTX_dup(x->mac))) { ERR_clear_error(); ok = false; }
    if (!ok) { obj_put(n); return ST_NO_MEMORY; }
    return publish_out(n, MAGIC_HASH, out);
}
/* BCryptHash: one call; plain digests skip the hash object */
static WINAPI __attribute__((noinline)) NTSTATUS_ bcrypt_hash_ms(void *alg, BYTE *secret, ULONG cbsecret, BYTE *in, ULONG cbin, BYTE *out, ULONG cbout)
{
    ref<cng_alg> held(small_handle(alg) ? nullptr : alg_get(alg));
    cng_alg *a = small_handle(alg) ? pseudo_alg((uintptr_t)alg) : held.get();
    if (!a || a->d->cls != CLS_HASH) return ST_INVALID_HANDLE;
    if ((cbin && (!in || !tt_mem_readable(in, cbin))) || (cbsecret && (!secret || !tt_mem_readable(secret, cbsecret)))) return ST_INVALID_PARAMETER;
    if (!out || cbout != a->d->hash_len || !tt_mem_writable(out, cbout)) return ST_INVALID_PARAMETER;
    if (secret && !a->hmac && a->d->hash != H_AES_CMAC && a->d->hash != H_AES_GMAC) return ST_INVALID_PARAMETER;   /* a key for a plain hash */
    if (a->d->hash < H_AES_CMAC) {
        HashTlsCache *tc = hash_tls_get();
        digest fallback_in, fallback_out;
        digest &dg = tc ? tc->inner : fallback_in;
        unsigned char chunk[4096];
        size_t touched = 0;
        unsigned char k0[256];
        unsigned bl = 0;
        if (a->hmac) {
            bl = hash_block(a->d->hash);
            if (!bl || bl > sizeof k0) return ST_NOT_SUPPORTED;
            memset(k0, 0, bl);
            if (cbsecret > bl) {
                if (!dg.init(a->d->hash)) return ST_NOT_SUPPORTED;
                ULONG koff = 0;
                while (koff < cbsecret) {
                    size_t take = (size_t)(cbsecret - koff) < sizeof chunk ? (size_t)(cbsecret - koff) : sizeof chunk;
                    if (take > touched) touched = take;
                    if (!tt_peek_copy(chunk, secret + koff, take)) { OPENSSL_cleanse(chunk, touched); OPENSSL_cleanse(k0, bl); return ST_INVALID_PARAMETER; }
                    if (!dg.update(chunk, take)) { OPENSSL_cleanse(chunk, touched); OPENSSL_cleanse(k0, bl); return ST_NOT_SUPPORTED; }
                    koff += (ULONG)take;
                }
                if (!dg.final(k0)) { if (touched) OPENSSL_cleanse(chunk, touched); OPENSSL_cleanse(k0, bl); return ST_NOT_SUPPORTED; }
            } else if (cbsecret) {
                if (!tt_peek_copy(k0, secret, cbsecret)) { OPENSSL_cleanse(k0, bl); return ST_INVALID_PARAMETER; }
            }
            if (!hmac_inner_start_raw(dg, a->d->hash, k0, bl)) {
                if (touched) OPENSSL_cleanse(chunk, touched);
                OPENSSL_cleanse(k0, bl);
                return ST_NOT_SUPPORTED;
            }
        } else {
            if (!dg.init(a->d->hash)) return ST_INVALID_PARAMETER;
        }
        ULONG off = 0;
        while (off < cbin) {
            size_t take = (size_t)(cbin - off) < sizeof chunk ? (size_t)(cbin - off) : sizeof chunk;
            if (take > touched) touched = take;
            if (!tt_peek_copy(chunk, in + off, take)) {
                OPENSSL_cleanse(chunk, touched);
                if (bl) OPENSSL_cleanse(k0, bl);
                return ST_INVALID_PARAMETER;
            }
            if (!dg.update(chunk, take)) {
                OPENSSL_cleanse(chunk, touched);
                if (bl) OPENSSL_cleanse(k0, bl);
                return ST_INVALID_PARAMETER;
            }
            off += (ULONG)take;
        }
        if (touched) OPENSSL_cleanse(chunk, touched);
        unsigned char dig[64];
        bool ok = cbout <= sizeof dig;
        if (ok && a->hmac) {
            unsigned char inner[64];
            digest &odg = tc ? tc->outer : fallback_out;
            ok = dg.final(inner) && hmac_outer_raw(odg, a->d->hash, k0, bl, inner, dig);
            OPENSSL_cleanse(inner, cbout);
            OPENSSL_cleanse(k0, bl);
        } else if (ok) {
            ok = dg.final(dig);
        } else if (bl) {
            OPENSSL_cleanse(k0, bl);
        }
        if (!ok) { OPENSSL_cleanse(dig, cbout <= sizeof dig ? cbout : sizeof dig); return ST_INVALID_PARAMETER; }
        bool poked = !cbout || (tt_mem_writable(out, cbout) && tt_poke_copy(out, dig, cbout));
        OPENSSL_cleanse(dig, cbout);
        return poked ? ST_OK : ST_INVALID_PARAMETER;
    }
    void *h;
    NTSTATUS_ s = create_hash(a, &h, 0, nullptr, secret, cbsecret, 0);
    if (s) return s;
    cng_hash *x = (cng_hash *)h;
    if (!(s = hash_update(x, in, cbin))) s = hash_finish(x, out, cbout);
    obj_destroy<cng_hash>(h, MAGIC_HASH);
    return s;
}
static WINAPI TT_NOSP NTSTATUS_ tt_BCryptHash(void *alg, BYTE *secret, ULONG cbsecret, BYTE *in, ULONG cbin, BYTE *out, ULONG cbout)
{
    return bcrypt_hash_ms(alg, secret, cbsecret, in, cbin, out, cbout);
}
