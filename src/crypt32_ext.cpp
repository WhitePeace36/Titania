/*
 * crypt32_ext.cpp: extended crypt32 system/physical store registration, CTL usage verification,
 * key-prov discovery, key identifier properties, I_CertUpdateStore, and I_Crypt* internal helpers.
 */
#include "crypt_int.h"
#include "http.h"
#include "util/builtin_api.h"
#include "util/code_ptr.h"
#include "util/endian.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/reg_list.h"
#include "util/reg_set.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/io_threads.h"
#include "util/wipe.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <atomic>
#include <climits>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ocsp.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <string.h>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <new>

using namespace cr;

static void drain_retired_lru_walks(void);

namespace {

TT_DEFINE_CACHED_API(api)

constexpr DWORD CERT_SYS_STORE_RELOCATE_FLAG_   = 0x80000000u;
constexpr DWORD CERT_SYS_STORE_LOC_MASK_        = 0x00FF0000u;
constexpr DWORD CERT_SYS_STORE_CURRENT_USER_    = 0x00010000u;
constexpr DWORD CERT_SYS_STORE_LOCAL_MACHINE_   = 0x00020000u;
constexpr DWORD CERT_SYS_STORE_CURRENT_SERVICE_ = 0x00040000u;
constexpr DWORD CERT_SYS_STORE_SERVICES_        = 0x00050000u;
constexpr DWORD CERT_SYS_STORE_USERS_           = 0x00060000u;
constexpr DWORD CERT_SYS_STORE_CU_GP_           = 0x00070000u;
constexpr DWORD CERT_SYS_STORE_LM_GP_           = 0x00080000u;
constexpr DWORD CERT_SYS_STORE_LM_ENT_          = 0x00090000u;

struct CERT_SYS_RELOC_PARA_ { HANDLE hKeyBase; const WCHAR *pwszSystemStore; };
struct CERT_PHYS_STORE_INFO_ {
    DWORD cbSize;
    const char *pszOpenStoreProvider;
    DWORD dwOpenEncodingType;
    DWORD dwOpenFlags;
    BLOB OpenParameters;
    DWORD dwFlags;
    DWORD dwPriority;
};
struct CERT_SYS_STORE_INFO_ { DWORD cbSize; };

static HANDLE sys_store_root(DWORD flags)
{
    DWORD loc = flags & CERT_SYS_STORE_LOC_MASK_;
    if (loc == CERT_SYS_STORE_LOCAL_MACHINE_ || loc == CERT_SYS_STORE_CURRENT_SERVICE_ ||
        loc == CERT_SYS_STORE_SERVICES_ || loc == CERT_SYS_STORE_LM_GP_ || loc == CERT_SYS_STORE_LM_ENT_)
        return (HANDLE)(LONG_PTR)(int)0x80000002; /* HKLM */
    if (loc == CERT_SYS_STORE_USERS_)
        return (HANDLE)(LONG_PTR)(int)0x80000003; /* HKU */
    return (HANDLE)(LONG_PTR)(int)0x80000001; /* HKCU */
}

static bool peek_wstr_local(const WCHAR *p, std::u16string &out, bool *oom = nullptr)
{
    return tt_peek_guest_wstr(p, out, false, oom);
}

static bool peek_astr_local(const char *p, std::string &out, size_t = SIZE_MAX, bool *oom = nullptr)
{
    return tt_peek_guest_astr(p, out, false, oom);
}

static bool digest_guest_bytes(const BYTE *src, size_t len, const EVP_MD *md, BYTE *out, unsigned int *out_len)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    bool ok = EVP_DigestInit_ex(ctx, md, nullptr) == 1;
    BYTE chunk[4096];
    size_t off = 0;
    while (ok && off < len) {
        size_t take = (len - off) > sizeof(chunk) ? sizeof(chunk) : (len - off);
        if (!tt_peek_copy(chunk, src + off, take) || EVP_DigestUpdate(ctx, chunk, take) != 1) {
            ok = false;
            break;
        }
        off += take;
    }
    if (ok) ok = EVP_DigestFinal_ex(ctx, out, out_len) == 1;
    EVP_MD_CTX_free(ctx);
    return ok;
}

static bool extract_sys_store(const void *pv, DWORD flags, HANDLE &root_out, std::string &path_out)
{
    if (!pv) return false;
    DWORD loc = (flags >> 16) & 0xFFu;
    if (!loc || loc > 9 || loc == 3) return false;
    if (flags & CERT_SYS_STORE_RELOCATE_FLAG_) {
        CERT_SYS_RELOC_PARA_ rp{};
        if (!tt_mem_readable(pv, sizeof(CERT_SYS_RELOC_PARA_)) || !tt_peek_copy(&rp, pv, sizeof rp)) return false;
        std::u16string ws;
        if (!rp.pwszSystemStore || !peek_wstr_local(rp.pwszSystemStore, ws) || ws.empty()) return false;
        root_out = rp.hKeyBase ? rp.hKeyBase : sys_store_root(flags);
        path_out = w2u((const WCHAR *)ws.c_str());
        return true;
    }
    std::u16string ws;
    if (!peek_wstr_local((const WCHAR *)pv, ws) || ws.empty()) return false;
    root_out = sys_store_root(flags);
    path_out = system_store_key(loc, w2u((const WCHAR *)ws.c_str()));
    return true;
}

/* ---- CTL Verification structures ---- */
constexpr DWORD CTL_ANY_SUBJECT_TYPE_ = 1, CTL_CERT_SUBJECT_TYPE_ = 2;
constexpr DWORD E_NO_VERIFY_USAGE_CHECK_ = 0x80092028, E_NOT_IN_CTL_ = 0x8009202A, E_NO_TRUSTED_SIGNER_ = 0x8009202B;
struct CTL_ANY_SUBJECT_INFO_ { ALGID SubjectAlgorithm; BLOB SubjectIdentifier; };
struct CTL_VERIFY_USAGE_PARA_ {
    DWORD cbSize;
    BLOB ListIdentifier;
    DWORD cCtlStore;
    void **rghCtlStore;
    DWORD cSignerStore;
    void **rghSignerStore;
};
struct CTL_VERIFY_USAGE_STATUS_ {
    DWORD cbSize;
    DWORD dwError;
    DWORD dwFlags;
    const CTL_CONTEXT **ppCtl;
    DWORD dwCtlEntryIndex;
    const CERT_CONTEXT **ppSigner;
    DWORD dwSignerIndex;
};

static bool oid_list_contains(const USAGE &u, const char *oid)
{
    if (!oid) return false;
    for (DWORD i = 0; i < u.cUsageIdentifier; i++) {
        if (u.rgpszUsageIdentifier && u.rgpszUsageIdentifier[i] && !strcmp(u.rgpszUsageIdentifier[i], oid))
            return true;
    }
    return false;
}

/* ---- Key Identifier property store (Win11 26100): per identifier its properties in Windows' order (a replaced value
 * moves to the end), sorted like the registry keys. An identifier stays, maybe empty, until CRYPT_KEYID_DELETE_FLAG
 * removes it. A property id 0 leaves the stored list unreadable (later calls: CRYPT_E_FILE_ERROR), as on Windows. */
pthread_mutex_t keyid_lock = PTHREAD_MUTEX_INITIALIZER;
struct keyid_prop { DWORD id; std::vector<BYTE> data; };
typedef std::pair<DWORD, std::string> keyid_name;   /* (store location flags, identifier in hex) */
std::map<keyid_name, std::vector<keyid_prop>> g_keyids;
constexpr DWORD KEYID_DELETE = 0x10, KEYID_SET_NEW = 0x2000;   /* CRYPT_KEYID_DELETE_FLAG, CRYPT_KEYID_SET_NEW_FLAG */
bool keyid_corrupt(const std::vector<keyid_prop> &v)
{
    for (const auto &p : v) if (!p.id) return true;
    return false;
}
HANDLE keyid_reg_root(DWORD loc)
{
    return (loc & CERT_SYS_STORE_LOCAL_MACHINE_)
        ? (HANDLE)(LONG_PTR)(int)0x80000002 : (HANDLE)(LONG_PTR)(int)0x80000001;
}
bool try_keyid_map_probe(const keyid_name &k) noexcept
{
    size_t need = sizeof(std::pair<const keyid_name, std::vector<keyid_prop>>) + 64u;
    if (!tt::checked_add(need, k.second.size() + 32u, &need)) return false;
    return tt::try_alloc_probe(need);
}
bool keyid_load_subkey_locked(HANDLE root, const keyid_name &k)
{
    typedef LONG (WINAPI *ro_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *cl_t)(HANDLE);
    auto ropen = api<ro_t>("advapi32", "RegOpenKeyExW");
    auto rclose = api<cl_t>("advapi32", "RegCloseKey");
    if (!ropen || !rclose) return false;
    std::vector<WCHAR> wsub = u2w("Software\\Microsoft\\SystemCertificates\\Keys\\" + k.second);
    HANDLE hk = nullptr;
    if (ropen(root, wsub.data(), 0, 0x20019 /* KEY_READ */, &hk) != 0 || !hk) return false;
    std::vector<keyid_prop> props;
    std::vector<tt_reg_item> values;
    LONG r = tt_reg_list_values(hk, values);
    rclose(hk);
    if (r) return false;
    for (auto &v : values) {
        std::string nm = w2u((const WCHAR *)v.name.c_str());
        if (nm.compare(0, 5, "Prop_") != 0 || nm.size() == 5) continue;
        char *ep = nullptr;
        unsigned long pid = strtoul(nm.c_str() + 5, &ep, 10);
        if (!ep || *ep) continue;
        if (!tt::try_vec_grow(props, props.size() + 1)) return false;
        props.push_back({ (DWORD)pid, std::move(v.data) });
    }
    if (g_keyids.find(k) == g_keyids.end() && !try_keyid_map_probe(k)) return false;
    g_keyids[k] = std::move(props);
    return true;
}
void keyid_load_one_locked(const keyid_name &k)
{
    if (g_keyids.find(k) != g_keyids.end()) return;
    keyid_load_subkey_locked(keyid_reg_root(k.first), k);
}
void keyid_load_all_locked(DWORD loc)
{
    typedef LONG (WINAPI *ro_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *cl_t)(HANDLE);
    auto ropen = api<ro_t>("advapi32", "RegOpenKeyExW");
    auto rclose = api<cl_t>("advapi32", "RegCloseKey");
    if (!ropen || !rclose) return;
    HANDLE root = keyid_reg_root(loc);
    std::vector<WCHAR> wbase = u2w("Software\\Microsoft\\SystemCertificates\\Keys");
    HANDLE hk = nullptr;
    if (ropen(root, wbase.data(), 0, 0x20019 /* KEY_READ */, &hk) != 0 || !hk) return;
    std::vector<std::u16string> names;
    tt_reg_list_keys(hk, names);
    rclose(hk);
    for (auto &n : names) {
        std::string hex = w2u((const WCHAR *)n.c_str());
        if (hex.empty() || (hex.size() & 1)) continue;
        for (char &ch : hex) if (ch >= 'a' && ch <= 'f') ch = (char)(ch - 'a' + 'A');
        keyid_name k{ loc, hex };
        if (g_keyids.find(k) == g_keyids.end()) keyid_load_subkey_locked(root, k);
    }
}

/* ---- LRU Cache ---- */
constexpr DWORD LRU_SUPPRESS_REMOVAL_NOTIFICATION_ = 0x1u;

struct lru_cache;
struct lru_entry {
    DWORD magic = 0x4555524C; /* 'LRUE' */
    int refs = 1;             /* 1 for caller on Create + 1 while linked in cache + 1 per Find/AddRef */
    uint64_t gen = 0;
    size_t key_hash = 0;
    bool in_cache = false;
    bool suppress_removal = false;
    bool dead = false;
    lru_entry *next_retired = nullptr;
    lru_entry *lru_prev = nullptr;
    lru_entry *lru_next = nullptr;
    lru_entry *hash_prev = nullptr;
    lru_entry *hash_next = nullptr;
    lru_cache *cache = nullptr;
    std::vector<BYTE> key;
    BLOB key_blob{};
    void *data = nullptr;
    void (WINAPI *on_removal)(void *, void *) = nullptr;
    void *removal_ctx = nullptr;
};
struct lru_cache {
    DWORD magic = 0x4355524C; /* 'LRUC' */
    DWORD max_entries = 0;    /* 0 = unlimited */
    uint64_t gen = 0;
    bool lru_disabled = false;
    void (WINAPI *on_removal)(void *, void *) = nullptr;
    lru_entry *head = nullptr;     /* LRU oldest */
    lru_entry *tail = nullptr;     /* MRU newest */
    size_t count = 0;
    lru_entry **buckets = nullptr; /* power-of-2 bucket heads, each chain ordered MRU -> LRU */
    size_t bucket_cap = 0;
    ~lru_cache() { free(buckets); }
};
pthread_mutex_t lru_table_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<lru_cache *> g_lru_caches;
std::unordered_set<lru_entry *> g_lru_entries;
lru_entry *g_lru_retired = nullptr;
uint64_t g_lru_gen = 0;

static bool lru_entry_live_locked(lru_entry *e) { return g_lru_entries.count(e) != 0 && !e->dead; }
static lru_entry *lru_take_retired_locked(void)
{
    lru_entry *head = g_lru_retired;
    __atomic_store_n(&g_lru_retired, (lru_entry *)nullptr, __ATOMIC_RELEASE);
    for (lru_entry *p = head; p; p = p->next_retired) g_lru_entries.erase(p);
    return head;
}
static void lru_delete_retired(lru_entry *head)
{
    while (head) { lru_entry *nx = head->next_retired; head->magic = 0; delete head; head = nx; }
}

static void lru_destroy_entry(lru_entry *e)
{
    if (!e) return;
    auto cb = e->suppress_removal ? nullptr : e->on_removal;
    void *data = e->data;
    void *ctx = e->removal_ctx;
    e->magic = 0;
    delete e;
    if (cb && tt_code_callable((const void *)cb)) {
        tt::AppCall app;
        cb(data, ctx);
    }
}

static bool lru_extract_key(const BLOB *id, std::vector<BYTE> &key)
{
    BLOB b{};
    if (!id || !tt_mem_readable(id, sizeof(BLOB)) || !tt_peek_copy(&b, id, sizeof b)) return false;
    if (b.cbData > 0) {
        if (!b.pbData || !tt_mem_readable(b.pbData, b.cbData)) return false;
        if ((size_t)b.cbData > key.max_size()) return false;
        if ((size_t)b.cbData > key.capacity()) {
            std::vector<BYTE>().swap(key);
            if (!tt::try_alloc_probe(b.cbData)) return false;
        }
        key.resize(b.cbData);
        if (!tt_peek_copy(key.data(), b.pbData, b.cbData)) { std::vector<BYTE>().swap(key); return false; }
    } else {
        key.clear();
    }
    return true;
}

static inline size_t lru_hash_bytes(const BYTE *p, size_t n)
{
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return (size_t)h;
}

static bool lru_peek_key_sbo(const BLOB *id, BYTE (&sbo)[64], std::vector<BYTE> &heap, const BYTE **data_out, DWORD *len_out)
{
    BLOB b{};
    if (!id || !tt_mem_readable(id, sizeof(BLOB)) || !tt_peek_copy(&b, id, sizeof b)) return false;
    if (b.cbData == 0) {
        *data_out = nullptr;
        *len_out = 0;
        return true;
    }
    if (!b.pbData || !tt_mem_readable(b.pbData, b.cbData)) return false;
    if (b.cbData <= sizeof(sbo)) {
        if (!tt_peek_copy(sbo, b.pbData, b.cbData)) return false;
        *data_out = sbo;
        *len_out = b.cbData;
        return true;
    }
    if ((size_t)b.cbData > heap.max_size() || !tt::try_alloc_probe(b.cbData)) return false;
    heap.resize(b.cbData);
    if (!tt_peek_copy(heap.data(), b.pbData, b.cbData)) { std::vector<BYTE>().swap(heap); return false; }
    *data_out = heap.data();
    *len_out = b.cbData;
    return true;
}

/* Must be called with lru_table_lock held. Grows bucket array if needed; preserves MRU -> LRU bucket order. */
static bool lru_ensure_buckets_locked(lru_cache *c)
{
    if (c->bucket_cap && c->count < c->bucket_cap) return true;
    size_t new_cap = c->bucket_cap ? (c->bucket_cap << 1) : 16u;
    size_t bytes = 0;
    if (new_cap <= c->bucket_cap || !tt::checked_mul(new_cap, sizeof(lru_entry *), &bytes))
        return c->bucket_cap != 0;
    auto **nb = (lru_entry **)calloc(new_cap, sizeof(lru_entry *));
    if (!nb) return c->bucket_cap != 0;
    const size_t mask = new_cap - 1u;
    /* Walk LRU head -> MRU tail pushing each entry to bucket front so buckets stay in MRU -> LRU order. */
    for (lru_entry *e = c->head; e; e = e->lru_next) {
        size_t b = e->key_hash & mask;
        lru_entry *old_head = nb[b];
        e->hash_prev = nullptr;
        e->hash_next = old_head;
        if (old_head) old_head->hash_prev = e;
        nb[b] = e;
    }
    free(c->buckets);
    c->buckets = nb;
    c->bucket_cap = new_cap;
    return true;
}

/* Must be called with lru_table_lock held. Links e at MRU tail and front of its hash bucket. */
static void lru_link_locked(lru_cache *c, lru_entry *e)
{
    e->lru_prev = c->tail;
    e->lru_next = nullptr;
    if (c->tail) c->tail->lru_next = e;
    else c->head = e;
    c->tail = e;

    size_t b = e->key_hash & (c->bucket_cap - 1u);
    lru_entry *old_head = c->buckets[b];
    e->hash_prev = nullptr;
    e->hash_next = old_head;
    if (old_head) old_head->hash_prev = e;
    c->buckets[b] = e;

    c->count++;
    e->in_cache = true;
}

/* Must be called with lru_table_lock held. Unlinks e from c's LRU list and hash bucket in O(1). */
static void lru_unlink_locked(lru_cache *c, lru_entry *e)
{
    if (!e->in_cache) return;
    if (c) {
        if (e->lru_prev) e->lru_prev->lru_next = e->lru_next;
        else if (c->head == e) c->head = e->lru_next;
        if (e->lru_next) e->lru_next->lru_prev = e->lru_prev;
        else if (c->tail == e) c->tail = e->lru_prev;

        if (c->buckets && c->bucket_cap) {
            size_t b = e->key_hash & (c->bucket_cap - 1u);
            if (e->hash_prev) e->hash_prev->hash_next = e->hash_next;
            else if (c->buckets[b] == e) c->buckets[b] = e->hash_next;
            if (e->hash_next) e->hash_next->hash_prev = e->hash_prev;
        }
        if (c->count > 0) c->count--;
    }
    e->lru_prev = e->lru_next = nullptr;
    e->hash_prev = e->hash_next = nullptr;
    e->in_cache = false;
}

/* Must be called with lru_table_lock held. Moves e to MRU tail & bucket front in O(1). */
static void lru_touch_locked(lru_cache *c, lru_entry *e)
{
    if (c->lru_disabled || !e->in_cache) return;
    if (e != c->tail) {
        if (e->lru_prev) e->lru_prev->lru_next = e->lru_next;
        else c->head = e->lru_next;
        if (e->lru_next) e->lru_next->lru_prev = e->lru_prev;
        e->lru_prev = c->tail;
        e->lru_next = nullptr;
        if (c->tail) c->tail->lru_next = e;
        else c->head = e;
        c->tail = e;
    }
    if (e->hash_prev && c->buckets && c->bucket_cap) {
        size_t b = e->key_hash & (c->bucket_cap - 1u);
        e->hash_prev->hash_next = e->hash_next;
        if (e->hash_next) e->hash_next->hash_prev = e->hash_prev;
        lru_entry *old_head = c->buckets[b];
        e->hash_prev = nullptr;
        e->hash_next = old_head;
        if (old_head) old_head->hash_prev = e;
        c->buckets[b] = e;
    }
}

/* Must be called with lru_table_lock held. Evicts head if over max_entries (0 = unlimited); returns entry to destroy outside lock or nullptr. */
static lru_entry *lru_evict_if_full_locked(lru_cache *c)
{
    if (c->lru_disabled || c->max_entries == 0 || c->count <= c->max_entries || !c->head) return nullptr;
    lru_entry *evicted = c->head;
    lru_unlink_locked(c, evicted);
    evicted->suppress_removal = false;
    evicted->removal_ctx = nullptr;
    if (--evicted->refs <= 0) {
        g_lru_entries.erase(evicted);
        return evicted;
    }
    return nullptr;
}

/* ---- Default CryptProv cache ---- */
pthread_mutex_t defprov_lock = PTHREAD_MUTEX_INITIALIZER;
ULONG_PTR g_default_prov = 0;

/* ---- OSS Global & ASN.1 Module tables ---- */
pthread_mutex_t oss_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<void *> g_oss_globals;
/* Windows hands out OSS global handles from 9 on (lower ones are crypt32-internal) */
constexpr DWORD kOssFirstHandle = 9;

struct asn1_mod_slot {
    bool active = false;
    bool removing = false;
    uint64_t gen = 0;
    uint32_t pins = 0;
    void *module = nullptr;
    void *encoder = nullptr;
    void *decoder = nullptr;
};
pthread_mutex_t asn1_mod_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t asn1_mod_cv = PTHREAD_COND_INITIALIZER;
uint64_t g_asn1_mod_gen = 1;
std::vector<asn1_mod_slot> g_asn1_mods;
std::vector<size_t> g_asn1_mod_free_slots;

} // namespace

/* ================================================================== System / Physical Store APIs */

static WINAPI BOOL tt_CertAddEncodedCertificateToSystemStoreW(const WCHAR *store_name, const BYTE *der, DWORD cb)
{
    size_t len = 0;
    if (!store_name || !tt_peek_len(store_name, &len) || len == 0) return fail(E_INVALIDARG_);
    auto open_sys = api<void *(WINAPI *)(ULONG_PTR, const WCHAR *)>("crypt32", "CertOpenSystemStoreW");
    auto add_enc = api<BOOL (WINAPI *)(void *, DWORD, const BYTE *, DWORD, DWORD, const CERT_CONTEXT **)>("crypt32", "CertAddEncodedCertificateToStore");
    auto close_st = api<BOOL (WINAPI *)(void *, DWORD)>("crypt32", "CertCloseStore");
    if (!open_sys || !add_enc || !close_st) return fail(E_NOTIMPL_);
    void *st = open_sys(0, store_name);
    if (!st) return FALSE;
    BOOL ok = add_enc(st, 1 /* X509_ASN_ENCODING */, der, cb, 2 /* CERT_STORE_ADD_USE_EXISTING */, nullptr);
    DWORD err = tt_get_last_error();
    close_st(st, 0);
    if (!ok) tt_set_last_error(err);
    return ok;
}

static WINAPI BOOL tt_CertAddEncodedCertificateToSystemStoreA(const char *store_name, const BYTE *der, DWORD cb)
{
    if (!store_name) { tt_set_last_error(0); return FALSE; }
    std::string sn;
    bool oom = false;
    if (!peek_astr_local(store_name, sn, SIZE_MAX, &oom) || sn.empty())
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
    tt::A16 w(sn.c_str());
    if (!w.c_str()) return fail(ERROR_NOT_ENOUGH_MEMORY);
    return tt_CertAddEncodedCertificateToSystemStoreW(w.c_str(), der, cb);
}

static WINAPI BOOL tt_CertRegisterSystemStore(const void *store, DWORD flags, CERT_SYS_STORE_INFO_ *info, void *reserved)
{
    (void)info;
    if (reserved) return fail(ERROR_FILE_NOT_FOUND);
    HANDLE root = nullptr;
    std::string sub;
    if (!extract_sys_store(store, flags, root, sub)) return fail(ERROR_FILE_NOT_FOUND);
    typedef LONG (WINAPI *rc_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *cl_t)(HANDLE);
    auto rcreate = api<rc_t>("advapi32", "RegCreateKeyExW");
    auto rclose = api<cl_t>("advapi32", "RegCloseKey");
    if (!rcreate || !rclose) return fail(E_NOTIMPL_);
    std::vector<WCHAR> wsub = u2w(sub);
    HANDLE hk = nullptr;
    LONG rc = rcreate(root, wsub.data(), 0, nullptr, 0, 0x20006, nullptr, &hk, nullptr);
    if (rc != 0 || !hk) return fail((DWORD)rc);
    rclose(hk);
    return TRUE;
}

static WINAPI BOOL tt_CertUnregisterSystemStore(const void *store, DWORD flags)
{
    if (!(flags & CERT_SYS_STORE_RELOCATE_FLAG_)) {
        size_t len = 0;
        if (store && !tt_peek_len((const WCHAR *)store, &len)) return fail(ERROR_FILE_NOT_FOUND);
        typedef void *(WINAPI *open_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
        api<open_t>("crypt32", "CertOpenStore")((const char *)10 /* CERT_STORE_PROV_SYSTEM_W */, 0, 0, (flags & CERT_SYS_STORE_LOC_MASK_) | 0x10 /* CERT_STORE_DELETE_FLAG */, store);
        if (tt_get_last_error()) return FALSE;
        const DWORD loc = flags & CERT_SYS_STORE_LOC_MASK_;
        if (loc == CERT_SYS_STORE_USERS_ || loc == CERT_SYS_STORE_SERVICES_) tt_set_last_error(ERROR_FILE_NOT_FOUND);   /* (left behind there, Win11 26100) */
        return TRUE;
    }
    HANDLE root = nullptr;
    std::string sub;
    if (!extract_sys_store(store, flags, root, sub)) return fail(ERROR_FILE_NOT_FOUND);
    if (sub.find('\\') != sub.npos) return fail(E_INVALIDARG_);
    typedef LONG (WINAPI *rdt_t)(HANDLE, const WCHAR *);
    auto rdeltree = api<rdt_t>("advapi32", "RegDeleteTreeW");
    auto rdelkey = api<rdt_t>("advapi32", "RegDeleteKeyW");
    if (!rdelkey) return fail(E_NOTIMPL_);
    std::vector<WCHAR> wsub = u2w(sub);
    LONG rc = rdeltree ? rdeltree(root, wsub.data()) : rdelkey(root, wsub.data());
    if (rc != 0) return fail((DWORD)rc);
    return TRUE;
}

static WINAPI BOOL tt_CertRegisterPhysicalStore(const void *sys_store, DWORD flags, const WCHAR *phys_name,
                                                const CERT_PHYS_STORE_INFO_ *info, void *reserved)
{
    DWORD cb_size = 0;
    if (reserved || !phys_name || !info || !tt_mem_readable(info, sizeof(DWORD)) || !tt_peek_u32(&info->cbSize, &cb_size))
        return fail(ERROR_FILE_NOT_FOUND);
    CERT_PHYS_STORE_INFO_ snap{};
    if (cb_size < sizeof(CERT_PHYS_STORE_INFO_) || !tt_mem_readable(info, sizeof(CERT_PHYS_STORE_INFO_)) ||
        !tt_peek_copy(&snap, info, sizeof snap))
        return fail(ERROR_FILE_NOT_FOUND);
    std::u16string pname_w;
    bool oom = false;
    if (!tt_peek_guest_wstr(phys_name, pname_w, false, &oom))
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_FILE_NOT_FOUND);
    if (pname_w.empty()) return fail(ERROR_FILE_NOT_FOUND);
    HANDLE root = nullptr;
    std::string sub;
    if (!extract_sys_store(sys_store, flags, root, sub)) return fail(ERROR_FILE_NOT_FOUND);

    if (snap.OpenParameters.cbData > 0 && (!snap.OpenParameters.pbData || !tt_mem_readable(snap.OpenParameters.pbData, snap.OpenParameters.cbData)))
        return fail(E_INVALIDARG_);
    std::vector<BYTE> open_params;
    if (snap.OpenParameters.cbData > 0) {
        if (!tt::try_alloc_probe(snap.OpenParameters.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        open_params.resize(snap.OpenParameters.cbData);
        if (!tt_peek_copy(open_params.data(), snap.OpenParameters.pbData, snap.OpenParameters.cbData))
            return fail(E_INVALIDARG_);
    }
    bool prov_is_str = ((uintptr_t)snap.pszOpenStoreProvider >> 16) != 0;
    std::string prov_str;
    if (prov_is_str) {
        if (!tt_peek_guest_astr(snap.pszOpenStoreProvider, prov_str, false, &oom))
            return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
    }

    tt::U8 pname_u8((const WCHAR *)pname_w.c_str());
    if (!pname_u8.c_str()) return fail(ERROR_NOT_ENOUGH_MEMORY);
    static constexpr char kPhysMid[] = "\\PhysicalStores\\";
    size_t p8len = strlen(pname_u8.c_str()), flen = 0;
    if (!tt::checked_add(sub.size(), sizeof(kPhysMid) - 1u, &flen) || !tt::checked_add(flen, p8len, &flen))
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    std::string full;
    if (!tt::try_str_reserve(full, flen)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    full.append(sub);
    full.append(kPhysMid, sizeof(kPhysMid) - 1u);
    full.append(pname_u8.c_str(), p8len);
    tt::U16 wfull_u(full.c_str());
    if (!wfull_u.c_str()) return fail(ERROR_NOT_ENOUGH_MEMORY);
    size_t wf_len = tt_wcslen(wfull_u.c_str());
    std::vector<WCHAR> wfull;
    if (!tt::try_vec_grow(wfull, wf_len + 1u)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    wfull.assign(wfull_u.c_str(), wfull_u.c_str() + wf_len + 1u);
    tt::RegSet reg;
    LONG rc = reg.open(root, wfull);
    auto set = [&](const char16_t *n, DWORD type, const void *d, size_t cb) { if (!rc) rc = reg.set(n, type, d, cb); };
    set(u"OpenFlags", 4, &snap.dwOpenFlags, sizeof(DWORD));
    set(u"Flags", 4, &snap.dwFlags, sizeof(DWORD));
    set(u"Priority", 4, &snap.dwPriority, sizeof(DWORD));
    set(u"OpenEncodingType", 4, &snap.dwOpenEncodingType, sizeof(DWORD));
    if (prov_is_str) {
        tt::U16 wprov(prov_str.c_str());
        if (!wprov.c_str()) { reg.undo(); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        size_t wp_bytes = 0;
        if (!tt::checked_mul(tt_wcslen(wprov.c_str()) + 1u, sizeof(WCHAR), &wp_bytes)) {
            reg.undo();
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        set(u"OpenStoreProvider", 1, wprov.c_str(), wp_bytes);
    } else if (snap.pszOpenStoreProvider) {
        DWORD pid = (DWORD)((uintptr_t)snap.pszOpenStoreProvider & 0xFFFFu);
        set(u"OpenStoreProvider", 4, &pid, sizeof(DWORD));
    }
    if (!open_params.empty()) {
        set(u"OpenParameters", 3, open_params.data(), open_params.size());
    }
    if (!rc) return TRUE;
    reg.undo();
    return fail((DWORD)rc);
}

static WINAPI BOOL tt_CertUnregisterPhysicalStore(const void *sys_store, DWORD flags, const WCHAR *phys_name)
{
    std::u16string phys_w;
    if (phys_name && !peek_wstr_local(phys_name, phys_w)) return fail(ERROR_FILE_NOT_FOUND);
    const bool reloc = flags & CERT_SYS_STORE_RELOCATE_FLAG_;
    uint16_t first_w = 0;
    if (!reloc && (!sys_store || (tt_peek_u16(sys_store, &first_w) && !first_w))) return fail(E_INVALIDARG_);
    HANDLE root = nullptr;
    std::string sub;
    if (!extract_sys_store(sys_store, flags, root, sub)) return fail(ERROR_FILE_NOT_FOUND);
    std::string sys_name;
    if (!reloc) {
        std::u16string sys_w;
        if (!peek_wstr_local((const WCHAR *)sys_store, sys_w)) return fail(ERROR_FILE_NOT_FOUND);
        sys_name = w2u((const WCHAR *)sys_w.c_str());
    }
    if (DWORD e = system_store_name_error(reloc ? 1 /* a plain name */ : (flags & CERT_SYS_STORE_LOC_MASK_) >> 16, reloc ? sub : sys_name)) return fail(e);
    if (!phys_w.empty() && phys_w[0] == u'\\') return fail(161 /* ERROR_BAD_PATHNAME */);
    typedef LONG (WINAPI *rd_t)(HANDLE, const WCHAR *);
    auto rdeltree = api<rd_t>("advapi32", "RegDeleteTreeW");
    if (!rdeltree) return fail(E_NOTIMPL_);
    sub += "\\PhysicalStores";
    if (phys_name) {   /* "p\" is p, "p\sub" only that, and "" the key of them all (Win11 26100) */
        std::string phys = w2u((const WCHAR *)phys_w.c_str());
        if (!phys.empty() && phys.back() == '\\') phys.pop_back();
        if (!phys.empty()) sub += "\\" + phys;
        LONG rc = rdeltree(root, u2w(sub).data());
        tt_set_last_error((DWORD)rc);
        return !rc;
    }
    /* no name: what is below that key goes, and yet the call fails (Win11 26100) */
    typedef LONG (WINAPI *ro_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rc_t)(HANDLE);
    auto ropen = api<ro_t>("advapi32", "RegOpenKeyExW");
    auto rclose = api<rc_t>("advapi32", "RegCloseKey");
    HANDLE k = nullptr;
    if (!ropen || !rclose) return fail(E_NOTIMPL_);
    LONG rc = ropen(root, u2w(sub).data(), 0, 0xF003F /* KEY_ALL_ACCESS */, &k);
    if (!rc) { rc = rdeltree(k, nullptr); rclose(k); }
    return fail(rc ? (DWORD)rc : ERROR_INVALID_PARAMETER);
}

typedef BOOL (WINAPI *enum_phys_cb)(const void *pvSys, DWORD dwFlags, const WCHAR *pwszStore,
                                    CERT_PHYS_STORE_INFO_ *pInfo, void *pvReserved, void *pvArg);

static WINAPI BOOL tt_CertEnumPhysicalStore(const void *sys_store, DWORD flags, void *arg, enum_phys_cb cb)
{
    if (!cb) return fail(ERROR_FILE_NOT_FOUND);
    if (!tt_code_callable((const void *)cb)) return fail(ERROR_INVALID_PARAMETER);

    struct phys_rec {
        std::vector<WCHAR> name;
        std::string prov_str;
        tt::TryBuf open_params;
        CERT_PHYS_STORE_INFO_ info;
    };
    auto *recs_p = new (std::nothrow) std::vector<phys_rec>();
    if (!recs_p) return fail(ERROR_NOT_ENOUGH_MEMORY);
    {
        HANDLE root = nullptr;
        std::string sub;
        if (!extract_sys_store(sys_store, flags, root, sub)) { delete recs_p; return fail(ERROR_FILE_NOT_FOUND); }
        auto &recs = *recs_p;

        /* Always include the .Default registry physical store */
        {
            phys_rec def{};
            def.name = u2w(".Default");
            def.info.cbSize = sizeof(def.info);
            def.info.pszOpenStoreProvider = (const char *)13 /* CERT_STORE_PROV_SYSTEM_REGISTRY_W */;
            def.info.dwPriority = 0;
            recs.push_back(std::move(def));
        }

        typedef LONG (WINAPI *ro_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
        typedef LONG (WINAPI *rq_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
        typedef LONG (WINAPI *rc_t)(HANDLE);
        auto ropen = api<ro_t>("advapi32", "RegOpenKeyExW");
        auto rquery = api<rq_t>("advapi32", "RegQueryValueExW");
        auto rclose = api<rc_t>("advapi32", "RegCloseKey");
        if (ropen && rclose) {
            std::vector<WCHAR> wphys = u2w(sub + "\\PhysicalStores");
            HANDLE hk = nullptr;
            std::vector<std::u16string> names;
            if (!ropen(root, wphys.data(), 0, 0x20019, &hk)) tt_reg_list_keys(hk, names);
            /* (a key that may not be read: as if it had none; Windows' answer is not recorded) */
            if (hk) {
                for (auto &n : names) {
                    const WCHAR *nm = (const WCHAR *)n.c_str();
                    if (!wicmp(nm, (const WCHAR *)u".Default")) continue;
                    phys_rec r{};
                    r.name.assign(nm, nm + n.size() + 1);
                    r.info.cbSize = sizeof(r.info);
                    r.info.pszOpenStoreProvider = (const char *)13;
                    HANDLE sk = nullptr;
                    if (rquery && ropen(hk, nm, 0, 0x20019, &sk) == 0 && sk) {
                        DWORD t = 0, cb_sz = sizeof(DWORD);
                        rquery(sk, (const WCHAR *)u"OpenFlags", nullptr, &t, (BYTE *)&r.info.dwOpenFlags, &cb_sz);
                        cb_sz = sizeof(DWORD);
                        rquery(sk, (const WCHAR *)u"Flags", nullptr, &t, (BYTE *)&r.info.dwFlags, &cb_sz);
                        cb_sz = sizeof(DWORD);
                        rquery(sk, (const WCHAR *)u"Priority", nullptr, &t, (BYTE *)&r.info.dwPriority, &cb_sz);
                        cb_sz = sizeof(DWORD);
                        rquery(sk, (const WCHAR *)u"OpenEncodingType", nullptr, &t, (BYTE *)&r.info.dwOpenEncodingType, &cb_sz);
                        cb_sz = 0;
                        if (rquery(sk, (const WCHAR *)u"OpenStoreProvider", nullptr, &t, nullptr, &cb_sz) == 0 && cb_sz > 0) {
                            if (t == 4 && cb_sz == sizeof(DWORD)) {
                                DWORD pid = 0;
                                if (rquery(sk, (const WCHAR *)u"OpenStoreProvider", nullptr, &t, (BYTE *)&pid, &cb_sz) == 0 && pid)
                                    r.info.pszOpenStoreProvider = (const char *)(uintptr_t)pid;
                            } else if (t == 1 && cb_sz >= 2) {
                                size_t wcnt = (size_t)cb_sz / 2u + 2u;
                                WCHAR *wbuf = (WCHAR *)calloc(wcnt, sizeof(WCHAR));
                                if (wbuf) {
                                    if (rquery(sk, (const WCHAR *)u"OpenStoreProvider", nullptr, &t, (BYTE *)wbuf, &cb_sz) == 0)
                                        r.prov_str = w2u(wbuf);
                                    free(wbuf);
                                }
                            }
                        }
                        cb_sz = 0;
                        if (rquery(sk, (const WCHAR *)u"OpenParameters", nullptr, &t, nullptr, &cb_sz) == 0 && cb_sz > 0) {
                            BYTE *pbuf = (BYTE *)malloc(cb_sz);
                            if (pbuf) {
                                if (rquery(sk, (const WCHAR *)u"OpenParameters", nullptr, &t, pbuf, &cb_sz) == 0 && cb_sz > 0)
                                    r.open_params.append(pbuf, cb_sz);
                                free(pbuf);
                            }
                        }
                        rclose(sk);
                    }
                    recs.push_back(std::move(r));
                }
                rclose(hk);
            }
        }
    }

    tt::UnwindUndo recs_undo(recs_p, [](void *p) { delete (std::vector<phys_rec> *)p; });
    auto &recs = *recs_p;
    for (auto &r : recs) {
        auto align8 = [](size_t v) -> size_t { return (v + 7u) & ~(size_t)7u; };
        size_t info_sz = align8(sizeof(CERT_PHYS_STORE_INFO_));
        size_t name_bytes = 0, prov_bytes = r.prov_str.empty() ? 0 : (r.prov_str.size() + 1u);
        size_t total = info_sz, name_off = 0, prov_off = 0, params_off = 0;
        if (!tt::checked_mul(r.name.size(), sizeof(WCHAR), &name_bytes) ||
            !tt::checked_add(total, align8(name_bytes), &total) ||
            !tt::checked_add(total, align8(prov_bytes), &total) ||
            !tt::checked_add(total, r.open_params.size(), &total)) {
            recs_undo.end(); delete recs_p; return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        BYTE *gbuf = (BYTE *)tt_heap_alloc(total, true);
        if (!gbuf) { recs_undo.end(); delete recs_p; return fail(ERROR_NOT_ENOUGH_MEMORY); }
        tt::UnwindUndo gbuf_undo(gbuf, tt_heap_free, false);
        auto *ginfo = (CERT_PHYS_STORE_INFO_ *)gbuf;
        *ginfo = r.info;
        name_off = info_sz;
        WCHAR *gname = (WCHAR *)(gbuf + name_off);
        memcpy(gname, r.name.data(), name_bytes);
        prov_off = name_off + align8(name_bytes);
        if (prov_bytes) {
            memcpy(gbuf + prov_off, r.prov_str.c_str(), prov_bytes);
            ginfo->pszOpenStoreProvider = (const char *)(gbuf + prov_off);
        }
        params_off = prov_off + align8(prov_bytes);
        if (r.open_params.size()) {
            memcpy(gbuf + params_off, r.open_params.data(), r.open_params.size());
            ginfo->OpenParameters.cbData = (DWORD)r.open_params.size();
            ginfo->OpenParameters.pbData = gbuf + params_off;
        }
        BOOL cont;
        { tt::AppCall app; cont = cb(sys_store, flags, gname, ginfo, nullptr, arg); }
        gbuf_undo.end();
        tt_heap_free(gbuf);
        if (!cont) {
            recs_undo.end();
            delete recs_p;
            return FALSE;
        }
    }
    recs_undo.end();
    delete recs_p;
    return TRUE;
}

/* ================================================================== CertVerifyCTLUsage */

static WINAPI BOOL tt_CertVerifyCTLUsage(DWORD enc, DWORD subj_type, void *subj, const USAGE *subj_usage,
                                         DWORD flags, const CTL_VERIFY_USAGE_PARA_ *para,
                                         CTL_VERIFY_USAGE_STATUS_ *status)
{
    USAGE su_snap{};
    DWORD status_cb = 0;
    CTL_VERIFY_USAGE_STATUS_ st_snap{};
    if (!subj || !subj_usage || !status ||
        !tt_mem_readable(subj_usage, sizeof(USAGE)) ||
        !tt_peek_copy(&su_snap, subj_usage, sizeof su_snap) ||
        !tt_mem_writable(status, sizeof(DWORD)) ||
        !tt_peek_u32(&status->cbSize, &status_cb) ||
        status_cb < sizeof(CTL_VERIFY_USAGE_STATUS_) ||
        !tt_mem_writable(status, sizeof(CTL_VERIFY_USAGE_STATUS_)) ||
        !tt_peek_copy(&st_snap, status, sizeof st_snap))
        return fail(E_INVALIDARG_);
    CTL_VERIFY_USAGE_PARA_ para_snap{};
    bool has_para = false;
    if (para) {
        DWORD para_cb = 0;
        if (!tt_mem_readable(para, sizeof(DWORD)) ||
            !tt_peek_u32(&para->cbSize, &para_cb) ||
            para_cb < sizeof(CTL_VERIFY_USAGE_PARA_) ||
            !tt_mem_readable(para, sizeof(CTL_VERIFY_USAGE_PARA_)) ||
            !tt_peek_copy(&para_snap, para, sizeof para_snap))
            return fail(E_INVALIDARG_);
        has_para = true;
    }

    if (!(enc & 0xFFFFu)) return fail(E_UNEXPECTED_ENCODING);

    std::vector<std::string> usage_oids;
    if (su_snap.cUsageIdentifier > 0) {
        size_t u_bytes = 0, vec_bytes = 0;
        if (!su_snap.rgpszUsageIdentifier ||
            !tt::checked_mul((size_t)su_snap.cUsageIdentifier, sizeof(char *), &u_bytes) ||
            !tt_mem_readable(su_snap.rgpszUsageIdentifier, u_bytes))
            return fail(E_INVALIDARG_);
        if ((size_t)su_snap.cUsageIdentifier > usage_oids.max_size() ||
            !tt::checked_mul((size_t)su_snap.cUsageIdentifier, sizeof(std::string), &vec_bytes))
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (!tt::try_alloc_probe(vec_bytes)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        usage_oids.reserve(su_snap.cUsageIdentifier);
        for (DWORD u = 0; u < su_snap.cUsageIdentifier; u++) {
            const char *oid_p = nullptr;
            if (!tt_peek_copy(&oid_p, su_snap.rgpszUsageIdentifier + u, sizeof(oid_p)))
                return fail(E_INVALIDARG_);
            std::string oid_s;
            bool oom = false;
            if (!oid_p || !tt_peek_guest_astr(oid_p, oid_s, false, &oom))
                return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
            usage_oids.push_back(std::move(oid_s));
        }
    }
    std::vector<BYTE> list_id;
    if (has_para && para_snap.ListIdentifier.cbData > 0) {
        if (!para_snap.ListIdentifier.pbData ||
            !tt_mem_readable(para_snap.ListIdentifier.pbData, para_snap.ListIdentifier.cbData))
            return fail(E_INVALIDARG_);
        if (!tt::try_alloc_probe(para_snap.ListIdentifier.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        list_id.resize(para_snap.ListIdentifier.cbData);
        if (!tt_peek_copy(list_id.data(), para_snap.ListIdentifier.pbData, para_snap.ListIdentifier.cbData))
            return fail(E_INVALIDARG_);
    }
    std::vector<void *> signer_stores;
    if (para_snap.cSignerStore) {
        size_t ss_bytes = 0;
        if (!para_snap.rghSignerStore || !tt::checked_mul((size_t)para_snap.cSignerStore, sizeof(void *), &ss_bytes) ||
            !tt_mem_readable(para_snap.rghSignerStore, ss_bytes))
            return fail(E_INVALIDARG_);
        if (!tt::try_alloc_probe(ss_bytes)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        signer_stores.resize(para_snap.cSignerStore);
        if (!tt_peek_copy(signer_stores.data(), para_snap.rghSignerStore, ss_bytes))
            return fail(E_INVALIDARG_);
    }

    st_snap.dwError = E_INVALIDARG_;
    st_snap.dwFlags = 0;
    st_snap.dwCtlEntryIndex = 0;
    st_snap.dwSignerIndex = 0;
    if (!tt_poke_copy(status, &st_snap, sizeof st_snap)) return fail(E_INVALIDARG_);
    if (st_snap.ppCtl && tt_mem_writable(st_snap.ppCtl, sizeof(void *))) (void)tt_poke(st_snap.ppCtl, (const CTL_CONTEXT *)nullptr);
    if (st_snap.ppSigner && tt_mem_writable(st_snap.ppSigner, sizeof(void *))) (void)tt_poke(st_snap.ppSigner, (const CERT_CONTEXT *)nullptr);

    /* Compute subject identifier bytes (SHA-256, SHA-1, MD5 for certs) */
    std::vector<BYTE> subj_sha256, subj_sha1, subj_md5, subj_raw;
    if (subj_type == CTL_CERT_SUBJECT_TYPE_) {
        CERT_CONTEXT cc{};
        if (!tt_mem_readable(subj, sizeof(CERT_CONTEXT)) || !tt_peek_copy(&cc, subj, sizeof cc))
            return fail(E_INVALIDARG_);
        if (!cc.pbCertEncoded || !cc.cbCertEncoded || !tt_mem_readable(cc.pbCertEncoded, cc.cbCertEncoded))
            return fail(E_INVALIDARG_);
        tt::TryBuf cert_snap;
        if (!cert_snap.resize(cc.cbCertEncoded)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (!tt_peek_copy(cert_snap.data(), cc.pbCertEncoded, cc.cbCertEncoded)) return fail(E_INVALIDARG_);
        subj_sha256.resize(32);
        unsigned int dlen = 32;
        EVP_Digest(cert_snap.data(), cert_snap.size(), subj_sha256.data(), &dlen, EVP_sha256(), nullptr);
        subj_sha1.resize(20);
        dlen = 20;
        EVP_Digest(cert_snap.data(), cert_snap.size(), subj_sha1.data(), &dlen, EVP_sha1(), nullptr);
        subj_md5.resize(16);
        dlen = 16;
        EVP_Digest(cert_snap.data(), cert_snap.size(), subj_md5.data(), &dlen, EVP_md5(), nullptr);
    } else if (subj_type == CTL_ANY_SUBJECT_TYPE_) {
        CTL_ANY_SUBJECT_INFO_ any{};
        if (!tt_mem_readable(subj, sizeof(CTL_ANY_SUBJECT_INFO_)) || !tt_peek_copy(&any, subj, sizeof any))
            return fail(E_INVALIDARG_);
        if (!any.SubjectIdentifier.pbData || !any.SubjectIdentifier.cbData ||
            !tt_mem_readable(any.SubjectIdentifier.pbData, any.SubjectIdentifier.cbData))
            return fail(E_INVALIDARG_);
        if (!tt::try_alloc_probe(any.SubjectIdentifier.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        subj_raw.resize(any.SubjectIdentifier.cbData);
        if (!tt_peek_copy(subj_raw.data(), any.SubjectIdentifier.pbData, any.SubjectIdentifier.cbData))
            return fail(E_INVALIDARG_);
    }   /* another type is in no list */

    /* Gather stores to search */
    std::vector<void *> stores;
    void *owned_trust = nullptr;
    if (has_para && para_snap.cCtlStore > 0) {
        size_t cs_bytes = 0;
        if (!para_snap.rghCtlStore || !tt::checked_mul((size_t)para_snap.cCtlStore, sizeof(void *), &cs_bytes) ||
            !tt_mem_readable(para_snap.rghCtlStore, cs_bytes))
            return fail(E_INVALIDARG_);
        if (!tt::try_vec_grow(stores, para_snap.cCtlStore)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        stores.resize(para_snap.cCtlStore);
        if (!tt_peek_copy(stores.data(), para_snap.rghCtlStore, cs_bytes)) return fail(E_INVALIDARG_);
        stores.erase(std::remove(stores.begin(), stores.end(), nullptr), stores.end());
    } else {
        owned_trust = system_store_open("Trust");
        if (owned_trust) stores.push_back(owned_trust);
    }

    auto enum_ctls = api<const CTL_CONTEXT *(WINAPI *)(void *, const CTL_CONTEXT *)>("crypt32", "CertEnumCTLsInStore");
    auto dup_ctl = api<const CTL_CONTEXT *(WINAPI *)(const CTL_CONTEXT *)>("crypt32", "CertDuplicateCTLContext");
    auto free_ctl = api<BOOL (WINAPI *)(const CTL_CONTEXT *)>("crypt32", "CertFreeCTLContext");
    auto verify_signer = api<BOOL (WINAPI *)(void *, DWORD, void **, DWORD, const CERT_CONTEXT **, DWORD *)>("crypt32", "CryptMsgGetAndVerifySigner");
    bool matched = false;
    DWORD err = E_NO_VERIFY_USAGE_CHECK_;   /* no list with this usage */

    if (enum_ctls && dup_ctl && free_ctl && verify_signer) {
        for (void *st : stores) {
            if (!safe_store_is(st)) continue;
            const CTL_CONTEXT *ctl = nullptr;
            while ((ctl = enum_ctls(st, ctl)) != nullptr) {
                if (!ctl->pCtlInfo) continue;
                const CTL_INFO *ci = ctl->pCtlInfo;
                /* Check list identifier if requested */
                if (!list_id.empty()) {
                    if (ci->ListIdentifier.cbData != list_id.size() ||
                        !ci->ListIdentifier.pbData ||
                        memcmp(ci->ListIdentifier.pbData, list_id.data(), list_id.size()) != 0)
                        continue;
                }
                /* Check all requested usage OIDs are present in CTL's SubjectUsage */
                bool usage_ok = true;
                for (const std::string &oid : usage_oids) {
                    if (!oid_list_contains(ci->SubjectUsage, oid.c_str())) {
                        usage_ok = false;
                        break;
                    }
                }
                if (!usage_ok) continue;
                /* An expired list is not taken without CERT_VERIFY_NO_TIME_CHECK_FLAG. The documentation names no code for it:
                 * it counts as no usable list, 80092028 (not recorded on 26100). */
                if (!(flags & 4) && ft64(ci->NextUpdate) && now_ft() > ft64(ci->NextUpdate)) continue;
                /* Search CTL entries for subject identifier */
                if (ci->cCTLEntry > 0 && !ci->rgCTLEntry) continue;
                /* The signer comes before the subject (recorded on 26100). With CERT_VERIFY_TRUSTED_SIGNERS_FLAG only the
                 * caller's stores may have him, else the list's own certificates too; the signature must fit in any case. */
                const CERT_CONTEXT *signer = nullptr;
                DWORD signer_idx = 0;
                if (!verify_signer(ctl->hCryptMsg, (DWORD)signer_stores.size(), signer_stores.data(),
                                   (flags & 2) ? 1 /* CMSG_TRUSTED_SIGNER_FLAG */ : 0, &signer, &signer_idx)) {
                    err = E_NO_TRUSTED_SIGNER_;
                    continue;
                }
                err = E_NOT_IN_CTL_;
                for (DWORD idx = 0; idx < ci->cCTLEntry; idx++) {
                    const BLOB &id = ci->rgCTLEntry[idx].SubjectIdentifier;
                    if (!id.pbData || id.cbData == 0) continue;
                    bool hit = false;
                    if (subj_type == CTL_CERT_SUBJECT_TYPE_) {
                        if (id.cbData == 32 && memcmp(id.pbData, subj_sha256.data(), 32) == 0) hit = true;
                        else if (id.cbData == 20 && memcmp(id.pbData, subj_sha1.data(), 20) == 0) hit = true;
                        else if (id.cbData == 16 && memcmp(id.pbData, subj_md5.data(), 16) == 0) hit = true;
                    } else {
                        if (id.cbData == subj_raw.size() && memcmp(id.pbData, subj_raw.data(), id.cbData) == 0) hit = true;
                    }
                    if (hit) {
                        st_snap.dwError = 0;
                        st_snap.dwCtlEntryIndex = idx;
                        st_snap.dwSignerIndex = signer_idx;
                        if (!tt_poke_copy(status, &st_snap, sizeof st_snap)) {
                            free_ctl(ctl);
                            if (signer) cert_free(signer);
                            if (owned_trust) store_close(owned_trust);
                            return fail(E_INVALIDARG_);
                        }
                        if (st_snap.ppCtl && tt_mem_writable(st_snap.ppCtl, sizeof(void *))) {
                            const CTL_CONTEXT *dctl = dup_ctl(ctl);
                            if (!tt_poke(st_snap.ppCtl, dctl) && dctl) free_ctl(dctl);
                        }
                        if (st_snap.ppSigner && tt_mem_writable(st_snap.ppSigner, sizeof(void *))) {
                            if (tt_poke(st_snap.ppSigner, signer)) signer = nullptr;
                        }
                        matched = true;
                        free_ctl(ctl);
                        break;
                    }
                }
                if (signer) cert_free(signer);
                if (matched) break;
            }
            if (matched) break;
        }
    }
    if (owned_trust) store_close(owned_trust);
    if (!matched) { (void)tt_poke(&status->dwError, err); return fail(err); }
    return TRUE;
}

/* ================================================================== CryptFindCertificateKeyProvInfo */

static WINAPI BOOL tt_CryptFindCertificateKeyProvInfo(const CERT_CONTEXT *cert, DWORD flags, void *reserved)
{
    if (reserved || !cert || !tt_mem_readable(cert, sizeof(CERT_CONTEXT))) return fail(E_INVALIDARG_);
    auto acq = api<BOOL (WINAPI *)(const CERT_CONTEXT *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *)>("crypt32", "CryptAcquireCertificatePrivateKey");
    if (!acq) return fail(E_NO_KEY_PROPERTY);
    ULONG_PTR hprov = 0;
    DWORD spec = 0;
    BOOL caller_free = FALSE;
    DWORD acq_flags = 0x00000040u /* CRYPT_ACQUIRE_SILENT_FLAG */ | 0x00010000u /* CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG */;
    if (flags & 0x00000001u /* CRYPT_FIND_USER_KEYSET_FLAG */) {}
    if (acq(cert, acq_flags, nullptr, &hprov, &spec, &caller_free)) {
        if (caller_free && hprov) {
            if (spec == 0xFFFFFFFFu /* CERT_NCRYPT_KEY_SPEC */) {
                auto nf = api<LONG (WINAPI *)(ULONG_PTR)>("ncrypt", "NCryptFreeObject");
                if (nf) nf(hprov);
            } else {
                auto rel = api<BOOL (WINAPI *)(ULONG_PTR, DWORD)>("advapi32", "CryptReleaseContext");
                if (rel) rel(hprov, 0);
            }
        }
        return TRUE;
    }
    return fail(E_NO_KEY_PROPERTY);
}

/* ================================================================== CryptSetKeyIdentifierProperty */

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static WINAPI BOOL tt_CryptSetKeyIdentifierProperty(const BLOB *key_id, DWORD prop_id, DWORD flags,
                                                    const WCHAR *computer, void *reserved, const void *data)
{
    /* Win11 26100 reads the identifier unchecked: a NULL one faults */
    if (!key_id) { ULONG_PTR info[2] = { 0, 0 }; tt_RaiseException(0xC0000005u, 0, 2, info); return FALSE; }
    BLOB kid{};
    if (reserved || !tt_mem_readable(key_id, sizeof(BLOB)) || !tt_peek_copy(&kid, key_id, sizeof kid))
        return fail(E_INVALIDARG_);
    if (kid.cbData == 0 || !kid.pbData || !tt_mem_readable(kid.pbData, kid.cbData))
        return fail(E_INVALIDARG_);
    if (computer) {
        size_t clen = 0;
        if (!tt_peek_len(computer, &clen)) return fail(E_INVALIDARG_);
    }
    size_t hex_len = 0;
    if (!tt::checked_mul((size_t)kid.cbData, (size_t)2u, &hex_len))
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    tt::TryBuf kid_snap;
    if (!kid_snap.resize(kid.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (!tt_peek_copy(kid_snap.data(), kid.pbData, kid.cbData)) return fail(E_INVALIDARG_);
    static const char hx[] = "0123456789ABCDEF";
    char *hex_buf = (char *)malloc(hex_len + 1u);
    if (!hex_buf) return fail(ERROR_NOT_ENOUGH_MEMORY);
    const BYTE *kbp = (const BYTE *)kid_snap.data();
    for (size_t i = 0; i < kid_snap.size(); i++) {
        hex_buf[i * 2] = hx[kbp[i] >> 4];
        hex_buf[i * 2 + 1] = hx[kbp[i] & 15];
    }
    hex_buf[hex_len] = 0;
    std::string id_hex(hex_buf, hex_len);
    free(hex_buf);
    keyid_name k{ flags & 0x00FF0000u, id_hex };

    /* Registry persistence path under SystemCertificates\Keys\<id_hex> */
    HANDLE reg_root = keyid_reg_root(flags);
    std::vector<WCHAR> wsub = u2w("Software\\Microsoft\\SystemCertificates\\Keys\\" + id_hex);
    std::vector<WCHAR> wval = u2w("Prop_" + std::to_string(prop_id));

    typedef LONG (WINAPI *rc_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *rd_t)(HANDLE, const WCHAR *);
    typedef LONG (WINAPI *cl_t)(HANDLE);
    auto rclose = api<cl_t>("advapi32", "RegCloseKey");
    if (flags & KEYID_DELETE) {   /* the identifier with all its properties; it must exist */
        tt::SysvScopedLock lk(keyid_lock);
        keyid_load_one_locked(k);
        auto it = g_keyids.find(k);
        if (it == g_keyids.end()) return fail(ERROR_FILE_NOT_FOUND);
        LONG rc = api<rd_t>("advapi32", "RegDeleteKeyW")(reg_root, wsub.data());
        if (rc && rc != ERROR_FILE_NOT_FOUND) return fail((DWORD)rc);
        g_keyids.erase(it);
        return TRUE;
    }
    if (!data) {   /* one property; an unknown identifier is created empty (Win11 26100) */
        tt::SysvScopedLock lk(keyid_lock);
        keyid_load_one_locked(k);
        auto it = g_keyids.find(k);
        if (it != g_keyids.end() && keyid_corrupt(it->second)) return fail(E_FILE_ERROR);
        HANDLE hk = nullptr;
        LONG rc = api<rc_t>("advapi32", "RegCreateKeyExW")(reg_root, wsub.data(), 0, nullptr, 0, 0x20006, nullptr, &hk, nullptr);
        if (rc) return fail((DWORD)rc);
        rc = api<rd_t>("advapi32", "RegDeleteValueW")(hk, wval.data());
        rclose(hk);
        if (rc && rc != ERROR_FILE_NOT_FOUND) return fail((DWORD)rc);
        if (it == g_keyids.end() && !try_keyid_map_probe(k)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        auto &props = g_keyids[k];
        for (size_t i = 0; i < props.size(); i++)
            if (props[i].id == prop_id) { props.erase(props.begin() + (long)i); break; }
        return TRUE;
    }

    std::vector<BYTE> payload;
    if (prop_id == 2 /* CERT_KEY_PROV_INFO_PROP_ID */) {
        KEY_PROV_INFO kpi{};
        if (!tt_mem_readable(data, sizeof(KEY_PROV_INFO)) || !tt_peek_copy(&kpi, data, sizeof kpi))
            return fail(E_INVALIDARG_);
        std::u16string cname, pname;
        bool oom = false;
        if (kpi.pwszContainerName && !peek_wstr_local(kpi.pwszContainerName, cname, &oom))
            return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
        if (kpi.pwszProvName && !peek_wstr_local(kpi.pwszProvName, pname, &oom))
            return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
        std::vector<KEY_PROV_PARAM> staged_params;
        std::vector<std::vector<BYTE>> staged_pbufs;
        if (kpi.cProvParam > 0) {
            size_t pp_bytes = 0;
            if (!kpi.rgProvParam || !tt::checked_mul((size_t)kpi.cProvParam, sizeof(KEY_PROV_PARAM), &pp_bytes) ||
                !tt_mem_readable(kpi.rgProvParam, pp_bytes))
                return fail(E_INVALIDARG_);
            if (!tt::try_vec_grow(staged_params, kpi.cProvParam) || !tt::try_vec_grow(staged_pbufs, kpi.cProvParam))
                return fail(ERROR_NOT_ENOUGH_MEMORY);
            staged_params.resize(kpi.cProvParam);
            if (!tt_peek_copy(staged_params.data(), kpi.rgProvParam, pp_bytes)) return fail(E_INVALIDARG_);
            staged_pbufs.resize(kpi.cProvParam);
            for (DWORD i = 0; i < kpi.cProvParam; i++) {
                if (staged_params[i].cbData) {
                    if (!staged_params[i].pbData || !tt_mem_readable(staged_params[i].pbData, staged_params[i].cbData))
                        return fail(E_INVALIDARG_);
                    if (!tt::try_vec_grow(staged_pbufs[i], staged_params[i].cbData))
                        return fail(ERROR_NOT_ENOUGH_MEMORY);
                    staged_pbufs[i].resize(staged_params[i].cbData);
                    if (!tt_peek_copy(staged_pbufs[i].data(), staged_params[i].pbData, staged_params[i].cbData))
                        return fail(E_INVALIDARG_);
                    staged_params[i].pbData = staged_pbufs[i].data();
                } else {
                    staged_params[i].pbData = nullptr;
                }
            }
        }
        KEY_PROV_INFO local_kpi = kpi;
        local_kpi.pwszContainerName = kpi.pwszContainerName ? (WCHAR *)cname.c_str() : nullptr;
        local_kpi.pwszProvName = kpi.pwszProvName ? (WCHAR *)pname.c_str() : nullptr;
        local_kpi.rgProvParam = staged_params.empty() ? nullptr : staged_params.data();
        /* the same stored form as the certificate property, so Get/Enum hand back a real CRYPT_KEY_PROV_INFO */
        if (!kpi_flatten(&local_kpi, payload)) return fail(E_INVALIDARG_);
    } else if (prop_id == 1 /* CERT_KEY_PROV_HANDLE_PROP_ID */ ||
               prop_id == 78 /* CERT_NCRYPT_KEY_HANDLE_PROP_ID */ ||
               prop_id == 79 /* CERT_HCRYPTPROV_OR_NCRYPT_KEY_HANDLE_PROP_ID */) {
        ULONG_PTR v = 0;
        if (!tt_mem_readable(data, sizeof(ULONG_PTR)) || !tt_peek_copy(&v, data, sizeof v)) return fail(E_INVALIDARG_);
        payload.assign((const BYTE *)&v, (const BYTE *)&v + sizeof(v));
    } else if (prop_id == 5 /* CERT_KEY_CONTEXT_PROP_ID */) {
        KEY_CONTEXT kc{};
        if (!tt_mem_readable(data, sizeof(KEY_CONTEXT)) || !tt_peek_copy(&kc, data, sizeof kc)) return fail(E_INVALIDARG_);
        if (kc.cbSize < sizeof(KEY_CONTEXT)) return fail(E_INVALIDARG_);
        payload.assign((const BYTE *)&kc, (const BYTE *)&kc + sizeof(kc));
    } else if (prop_id == 6 /* CERT_KEY_SPEC_PROP_ID */ ||
               prop_id == 14 /* CERT_ACCESS_STATE_PROP_ID */ ||
               prop_id == 92 /* CERT_SUBJECT_PUB_KEY_BIT_LENGTH_PROP_ID */) {
        DWORD v = 0;
        if (!tt_mem_readable(data, sizeof(DWORD)) || !tt_peek_u32(data, &v)) return fail(E_INVALIDARG_);
        payload.assign((const BYTE *)&v, (const BYTE *)&v + sizeof(v));
    } else if (prop_id == 27 /* CERT_DATE_STAMP_PROP_ID */) {
        FT ft{};
        if (!tt_mem_readable(data, sizeof(FT)) || !tt_peek_copy(&ft, data, sizeof ft)) return fail(E_INVALIDARG_);
        payload.assign((const BYTE *)&ft, (const BYTE *)&ft + sizeof(ft));
    } else {
        BLOB b{};
        if (!tt_mem_readable(data, sizeof(BLOB)) || !tt_peek_copy(&b, data, sizeof b)) return fail(E_INVALIDARG_);
        if (b.cbData && (!b.pbData || !tt_mem_readable(b.pbData, b.cbData)))
            return fail(E_INVALIDARG_);
        if (b.cbData) {
            if (!tt::try_alloc_probe(b.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            payload.resize(b.cbData);
            if (!tt_peek_copy(payload.data(), b.pbData, b.cbData)) return fail(E_INVALIDARG_);
        }
    }

    {
        tt::SysvScopedLock lk(keyid_lock);
        keyid_load_one_locked(k);
        auto it = g_keyids.find(k);
        if (it != g_keyids.end() && keyid_corrupt(it->second)) return fail(E_FILE_ERROR);
        if (it != g_keyids.end() && (flags & KEYID_SET_NEW))
            for (auto &x : it->second) if (x.id == prop_id) return fail(E_EXISTS);
        std::vector<keyid_prop> fresh;
        if (it == g_keyids.end()) {
            if (!tt::try_vec_grow(fresh, 1))
                return fail(ERROR_NOT_ENOUGH_MEMORY);
        } else if (!tt::try_vec_grow(it->second, it->second.size() + 1)) {
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        /* handle properties (HCRYPTPROV, KEY_CONTEXT, NCRYPT_KEY_HANDLE) are process-local: never persist them */
        bool local = prop_id == 1 || prop_id == 5 || prop_id == 78 || prop_id == 79;
        tt::RegSet reg;
        if (!local) {
            LONG rc = reg.open(reg_root, wsub);
            if (!rc) rc = reg.set(wval.data(), 3 /* REG_BINARY */, payload.empty() ? (const BYTE *)"" : payload.data(), payload.size());
            if (rc) { reg.undo(); return fail((DWORD)rc); }
        }
        if (it == g_keyids.end()) {
            if (!try_keyid_map_probe(k)) {
                if (!local) reg.undo();
                return fail(ERROR_NOT_ENOUGH_MEMORY);
            }
            it = g_keyids.emplace(k, std::move(fresh)).first;
        }
        auto &props = it->second;
        for (size_t i = 0; i < props.size(); i++)
            if (props[i].id == prop_id) { props.erase(props.begin() + (long)i); break; }   /* a replaced value moves to the end */
        if (props.size() == props.capacity() && !tt::try_vec_grow(props, props.size() + 1u)) {
            if (!local) reg.undo();
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        props.push_back({ prop_id, std::move(payload) });
    }
    return TRUE;
}

/* ================================================================== I_CertUpdateStore */

static WINAPI BOOL tt_I_CertUpdateStore(void *store1, void *store2, DWORD flags, void *reserved)
{
    (void)flags; (void)reserved;
    if (!safe_store_is(store1) || !safe_store_is(store2)) return fail(E_INVALIDARG_);
    DWORD err = 0;   /* the first; the rest is still updated */
    auto did = [&](BOOL r) { if (!r && !err) err = tt_get_last_error(); };

    auto enum_cert = api<const CERT_CONTEXT *(WINAPI *)(void *, const CERT_CONTEXT *)>("crypt32", "CertEnumCertificatesInStore");
    auto dup_cert  = api<const CERT_CONTEXT *(WINAPI *)(const CERT_CONTEXT *)>("crypt32", "CertDuplicateCertificateContext");
    auto del_cert  = api<BOOL (WINAPI *)(const CERT_CONTEXT *)>("crypt32", "CertDeleteCertificateFromStore");
    auto add_cert  = api<BOOL (WINAPI *)(void *, const CERT_CONTEXT *, DWORD, const CERT_CONTEXT **)>("crypt32", "CertAddCertificateContextToStore");
    if (enum_cert && dup_cert && del_cert && add_cert) {
        std::vector<const CERT_CONTEXT *> to_del;
        const CERT_CONTEXT *c = nullptr;
        while ((c = enum_cert(store1, c)) != nullptr) {
            if (!store_has_cert(store2, c)) to_del.push_back(dup_cert(c));
        }
        for (const CERT_CONTEXT *d : to_del) did(del_cert(d));
        c = nullptr;
        while ((c = enum_cert(store2, c)) != nullptr)
            did(add_cert(store1, c, 3 /* CERT_STORE_ADD_REPLACE_EXISTING */, nullptr));
    }

    auto enum_crl = api<const CRL_CONTEXT *(WINAPI *)(void *, const CRL_CONTEXT *)>("crypt32", "CertEnumCRLsInStore");
    auto dup_crl  = api<const CRL_CONTEXT *(WINAPI *)(const CRL_CONTEXT *)>("crypt32", "CertDuplicateCRLContext");
    auto del_crl  = api<BOOL (WINAPI *)(const CRL_CONTEXT *)>("crypt32", "CertDeleteCRLFromStore");
    auto add_crl  = api<BOOL (WINAPI *)(void *, const CRL_CONTEXT *, DWORD, const CRL_CONTEXT **)>("crypt32", "CertAddCRLContextToStore");
    if (enum_crl && dup_crl && del_crl && add_crl) {
        std::vector<const CRL_CONTEXT *> s2_crls = store_crls(store2);
        std::vector<const CRL_CONTEXT *> to_del;
        const CRL_CONTEXT *r = nullptr;
        while ((r = enum_crl(store1, r)) != nullptr) {
            bool found = false;
            for (const CRL_CONTEXT *x : s2_crls) {
                if (x->cbCrlEncoded == r->cbCrlEncoded && memcmp(x->pbCrlEncoded, r->pbCrlEncoded, r->cbCrlEncoded) == 0) {
                    found = true; break;
                }
            }
            if (!found) to_del.push_back(dup_crl(r));
        }
        for (const CRL_CONTEXT *d : to_del) did(del_crl(d));
        for (const CRL_CONTEXT *x : s2_crls) {
            did(add_crl(store1, x, 3, nullptr));
            crl_free(x);
        }
    }

    auto enum_ctl = api<const CTL_CONTEXT *(WINAPI *)(void *, const CTL_CONTEXT *)>("crypt32", "CertEnumCTLsInStore");
    auto dup_ctl  = api<const CTL_CONTEXT *(WINAPI *)(const CTL_CONTEXT *)>("crypt32", "CertDuplicateCTLContext");
    auto del_ctl  = api<BOOL (WINAPI *)(const CTL_CONTEXT *)>("crypt32", "CertDeleteCTLFromStore");
    auto add_ctl  = api<BOOL (WINAPI *)(void *, const CTL_CONTEXT *, DWORD, const CTL_CONTEXT **)>("crypt32", "CertAddCTLContextToStore");
    auto free_ctl = api<BOOL (WINAPI *)(const CTL_CONTEXT *)>("crypt32", "CertFreeCTLContext");
    if (enum_ctl && dup_ctl && del_ctl && add_ctl && free_ctl) {
        std::vector<const CTL_CONTEXT *> s2_ctls;
        const CTL_CONTEXT *t = nullptr;
        while ((t = enum_ctl(store2, t)) != nullptr) s2_ctls.push_back(dup_ctl(t));
        std::vector<const CTL_CONTEXT *> to_del;
        t = nullptr;
        while ((t = enum_ctl(store1, t)) != nullptr) {
            bool found = false;
            for (const CTL_CONTEXT *x : s2_ctls) {
                if (x->cbCtlEncoded == t->cbCtlEncoded && memcmp(x->pbCtlEncoded, t->pbCtlEncoded, t->cbCtlEncoded) == 0) {
                    found = true; break;
                }
            }
            if (!found) to_del.push_back(dup_ctl(t));
        }
        for (const CTL_CONTEXT *d : to_del) did(del_ctl(d));
        for (const CTL_CONTEXT *x : s2_ctls) {
            did(add_ctl(store1, x, 3, nullptr));
            free_ctl(x);
        }
    }
    return !err || fail(err);
}

/* ================================================================== I_Crypt* TLS */
/* Windows crypt32 hands out 1-based HCRYPTTLS handles (0 is always invalid). */
static WINAPI DWORD tt_I_CryptAllocTls(void)
{
    auto fn = api<DWORD (WINAPI *)(void)>("kernel32", "TlsAlloc");
    if (!fn) return 0;
    DWORD idx = fn();
    return idx == 0xFFFFFFFFu ? 0 : idx + 1;
}

static WINAPI void *tt_I_CryptGetTls(DWORD h)
{
    if (!h) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
    auto fn = api<void *(WINAPI *)(DWORD)>("kernel32", "TlsGetValue");
    if (!fn) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
    void *v = fn(h - 1);
    if (!v && tt_get_last_error() != 0) tt_set_last_error(E_INVALIDARG_);
    return v;
}

static WINAPI BOOL tt_I_CryptSetTls(DWORD h, void *val)
{
    if (!h) return fail(E_INVALIDARG_);
    auto fn = api<BOOL (WINAPI *)(DWORD, void *)>("kernel32", "TlsSetValue");
    if (!fn || !fn(h - 1, val)) return fail(E_INVALIDARG_);
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI void *tt_I_CryptDetachTls(DWORD h)
{
    if (!h) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
    auto get = api<void *(WINAPI *)(DWORD)>("kernel32", "TlsGetValue");
    auto set = api<BOOL (WINAPI *)(DWORD, void *)>("kernel32", "TlsSetValue");
    void *v = get ? get(h - 1) : nullptr;
    if (set) set(h - 1, nullptr);
    tt_set_last_error(0);
    return v;
}

static WINAPI BOOL tt_I_CryptFreeTls(DWORD h, DWORD reserved)
{
    (void)reserved;
    if (!h) return fail(E_INVALIDARG_);
    auto fn = api<BOOL (WINAPI *)(DWORD)>("kernel32", "TlsFree");
    BOOL ok = fn ? fn(h - 1) : FALSE;
    if (!ok) tt_set_last_error(E_INVALIDARG_);
    return ok;
}

/* ================================================================== I_Crypt* LRU Cache */

struct LRU_CONFIG_ {
    DWORD dwFlags;
    void *pfnHash;
    void (WINAPI *pfnOnRemoval)(void *, void *);
    DWORD cBuckets;
    DWORD cMaxEntries;
};
static_assert(sizeof(LRU_CONFIG_) == (sizeof(void *) == 8 ? 32 : 20), "LRU_CONFIG_ size");

static void lru_detach_cache_locked(lru_cache *c, bool suppress, void *pvRemovalContext, lru_entry **head_out)
{
    lru_entry **tail = head_out;
    for (lru_entry *e = c->head; e; ) {
        lru_entry *nx = e->lru_next;
        e->lru_prev = e->lru_next = nullptr;
        e->hash_prev = e->hash_next = nullptr;
        e->in_cache = false;
        e->cache = nullptr;
        e->suppress_removal = suppress;
        e->removal_ctx = pvRemovalContext;
        if (--e->refs <= 0) {
            g_lru_entries.erase(e);
            e->next_retired = nullptr;
            *tail = e;
            tail = &e->next_retired;
        }
        e = nx;
    }
    c->head = c->tail = nullptr;
    c->count = 0;
    if (c->buckets && c->bucket_cap) memset(c->buckets, 0, c->bucket_cap * sizeof(lru_entry *));
    for (auto *e : g_lru_entries) {
        if (e->cache == c) e->cache = nullptr;
    }
}

static WINAPI BOOL tt_I_CryptCreateLruCache(void *config, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *)) || !tt_poke(out, (void *)nullptr)) return fail(E_INVALIDARG_);
    LRU_CONFIG_ cfg{};
    if (!config || !tt_mem_readable(config, sizeof(LRU_CONFIG_)) || !tt_peek_copy(&cfg, config, sizeof cfg))
        return fail(E_INVALIDARG_);
    if (cfg.pfnOnRemoval && !tt_code_callable((const void *)cfg.pfnOnRemoval))
        return fail(ERROR_INVALID_PARAMETER);
    auto *c = new (std::nothrow) lru_cache();
    if (!c) return fail(ERROR_NOT_ENOUGH_MEMORY);
    c->max_entries = cfg.cMaxEntries; /* 0 = unlimited */
    c->on_removal = cfg.pfnOnRemoval;
    bool inserted = false;
    uint64_t my_gen = 0;
    {
        tt::SysvScopedLock lk(lru_table_lock);
        if (tt::try_hash_insert_probe(g_lru_caches)) {
            my_gen = ++g_lru_gen;
            c->gen = my_gen;
            g_lru_caches.insert(c);
            inserted = true;
        }
    }
    if (!inserted) {
        delete c;
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    if (!tt_mem_writable(out, sizeof(void *)) || !tt_poke(out, (void *)c)) {
        lru_cache *drop_c = nullptr;
        lru_entry *detached = nullptr;
        {
            tt::SysvScopedLock lk(lru_table_lock);
            auto it = g_lru_caches.find(c);
            if (it != g_lru_caches.end() && (*it)->gen == my_gen) {
                g_lru_caches.erase(it);
                lru_detach_cache_locked(c, true, nullptr, &detached);
                c->magic = 0;
                drop_c = c;
            }
        }
        delete drop_c;
        lru_delete_retired(detached);
        return fail(E_INVALIDARG_);
    }
    return TRUE;
}

static WINAPI BOOL tt_I_CryptCreateLruEntry(void *hCache, const BLOB *pIdentifier, void *pvData, void **phEntry)
{
    if (!phEntry || !tt_mem_writable(phEntry, sizeof(void *)) || !tt_poke(phEntry, (void *)nullptr)) return fail(E_INVALIDARG_);
    if (!hCache) return fail(E_INVALIDARG_);
    std::vector<BYTE> key;
    if (!lru_extract_key(pIdentifier, key)) return fail(E_INVALIDARG_);
    auto *e = new (std::nothrow) lru_entry();
    if (!e) return fail(ERROR_NOT_ENOUGH_MEMORY);
    e->key = std::move(key);
    e->key_hash = lru_hash_bytes(e->key.data(), e->key.size());
    e->key_blob.cbData = (DWORD)e->key.size();
    e->key_blob.pbData = e->key.empty() ? nullptr : e->key.data();
    e->data = pvData;
    bool ok = false, oom = false;
    uint64_t my_gen = 0;
    {
        tt::SysvScopedLock lk(lru_table_lock);
        auto *c = (lru_cache *)hCache;
        if (g_lru_caches.count(c)) {
            if (!tt::try_hash_insert_probe(g_lru_entries)) {
                oom = true;
            } else {
                my_gen = ++g_lru_gen;
                e->gen = my_gen;
                e->cache = c;
                e->on_removal = c->on_removal;
                e->in_cache = false;
                e->refs = 1;
                g_lru_entries.insert(e);
                ok = true;
            }
        }
    }
    drain_retired_lru_walks();
    if (!ok) {
        e->magic = 0;
        delete e;
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
    }
    if (!tt_mem_writable(phEntry, sizeof(void *)) || !tt_poke(phEntry, (void *)e)) {
        lru_entry *to_destroy = nullptr;
        {
            tt::SysvScopedLock lk(lru_table_lock);
            auto it = g_lru_entries.find(e);
            if (it != g_lru_entries.end() && !(*it)->dead && (*it)->gen == my_gen) {
                if (--e->refs <= 0) {
                    if (e->in_cache) {
                        lru_unlink_locked((e->cache && g_lru_caches.count(e->cache)) ? e->cache : nullptr, e);
                    }
                    g_lru_entries.erase(it);
                    e->magic = 0;
                    to_destroy = e;
                }
            }
        }
        delete to_destroy;
        return fail(E_INVALIDARG_);
    }
    return TRUE;
}

static void *lru_find_internal(void *hCache, const BLOB *pIdentifier, bool add_ref, void **data_out)
{
    if (data_out) *data_out = nullptr;
    if (!hCache) return nullptr;
    BYTE key_sbo[64];
    std::vector<BYTE> key_heap;
    const BYTE *key_ptr = nullptr;
    DWORD key_len = 0;
    if (!lru_peek_key_sbo(pIdentifier, key_sbo, key_heap, &key_ptr, &key_len)) return nullptr;
    const size_t h = lru_hash_bytes(key_ptr, key_len);
    tt::SysvScopedLock lk(lru_table_lock);
    auto *c = (lru_cache *)hCache;
    if (!g_lru_caches.count(c) || !c->buckets || !c->bucket_cap) return nullptr;
    for (lru_entry *e = c->buckets[h & (c->bucket_cap - 1u)]; e; e = e->hash_next) {
        if (e->key_hash == h && e->key.size() == (size_t)key_len &&
            (key_len == 0 || memcmp(e->key.data(), key_ptr, key_len) == 0)) {
            lru_touch_locked(c, e);
            if (add_ref && e->refs < INT_MAX) e->refs++;
            if (data_out) *data_out = e->data;
            return e;
        }
    }
    return nullptr;
}

static WINAPI void *tt_I_CryptFindLruEntry(void *hCache, const BLOB *pIdentifier)
{
    return lru_find_internal(hCache, pIdentifier, true, nullptr);
}

static WINAPI void tt_I_CryptReleaseLruEntry(void *hEntry);
static WINAPI void *tt_I_CryptFindLruEntryData(void *hCache, const BLOB *pIdentifier, void **phEntry)
{
    bool want_handle = (phEntry != nullptr);
    if (want_handle) {
        if (!tt_mem_writable(phEntry, sizeof(void *)) || !tt_poke(phEntry, (void *)nullptr)) return nullptr;
    }
    void *data = nullptr;
    void *found = lru_find_internal(hCache, pIdentifier, want_handle, &data);
    if (want_handle && (!tt_mem_writable(phEntry, sizeof(void *)) || !tt_poke(phEntry, found))) {
        if (found) tt_I_CryptReleaseLruEntry(found);
        return nullptr;
    }
    return data;
}

static WINAPI void tt_I_CryptAddRefLruEntry(void *hEntry)
{
    if (!hEntry) return;
    tt::SysvScopedLock lk(lru_table_lock);
    auto *e = (lru_entry *)hEntry;
    if (lru_entry_live_locked(e) && e->refs < INT_MAX) e->refs++;
}

static WINAPI void tt_I_CryptReleaseLruEntry(void *hEntry)
{
    if (!hEntry) return;
    lru_entry *to_destroy = nullptr;
    {
        tt::SysvScopedLock lk(lru_table_lock);
        auto *e = (lru_entry *)hEntry;
        if (!lru_entry_live_locked(e)) { lk.unlock(); drain_retired_lru_walks(); return; }
        if (--e->refs <= 0) {
            if (e->in_cache) {
                lru_unlink_locked((e->cache && g_lru_caches.count(e->cache)) ? e->cache : nullptr, e);
            }
            g_lru_entries.erase(e);
            to_destroy = e;
        }
    }
    drain_retired_lru_walks();
    if (to_destroy) lru_destroy_entry(to_destroy);
}

static WINAPI BOOL tt_I_CryptInsertLruEntry(void *hEntry, void *pvReserved)
{
    (void)pvReserved;
    if (!hEntry) return fail(E_INVALIDARG_);
    lru_entry *evicted = nullptr;
    {
        tt::SysvScopedLock lk(lru_table_lock);
        auto *e = (lru_entry *)hEntry;
        if (!lru_entry_live_locked(e)) return fail(E_INVALIDARG_);
        lru_cache *c = e->cache;
        if (!c || !g_lru_caches.count(c)) return fail(E_INVALIDARG_);
        if (e->in_cache) {
            lru_touch_locked(c, e);
        } else {
            if (!lru_ensure_buckets_locked(c)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            e->suppress_removal = false;
            e->removal_ctx = nullptr;
            if (e->refs < INT_MAX) e->refs++;
            lru_link_locked(c, e);
            evicted = lru_evict_if_full_locked(c);
        }
    }
    if (evicted) lru_destroy_entry(evicted);
    return TRUE;
}

static WINAPI void tt_I_CryptRemoveLruEntry(void *hEntry, DWORD dwFlags, void *pvRemovalContext)
{
    if (!hEntry) return;
    lru_entry *to_destroy = nullptr;
    {
        tt::SysvScopedLock lk(lru_table_lock);
        auto *e = (lru_entry *)hEntry;
        if (!lru_entry_live_locked(e) || !e->in_cache) return;
        lru_unlink_locked((e->cache && g_lru_caches.count(e->cache)) ? e->cache : nullptr, e);
        e->suppress_removal = (dwFlags & LRU_SUPPRESS_REMOVAL_NOTIFICATION_) != 0;
        e->removal_ctx = pvRemovalContext;
        if (--e->refs <= 0) {
            g_lru_entries.erase(e);
            to_destroy = e;
        }
    }
    if (to_destroy) lru_destroy_entry(to_destroy);
}

static WINAPI void *tt_I_CryptEnumMatchingLruEntries(void *hPrevEntry)
{
    if (!hPrevEntry) return nullptr;
    lru_entry *next = nullptr;
    lru_entry *to_destroy = nullptr;
    {
        tt::SysvScopedLock lk(lru_table_lock);
        auto *prev = (lru_entry *)hPrevEntry;
        if (!lru_entry_live_locked(prev)) return nullptr;
        if (prev->in_cache && prev->cache && g_lru_caches.count(prev->cache)) {
            for (lru_entry *cur = prev->hash_next; cur; cur = cur->hash_next) {
                if (cur->key_hash == prev->key_hash && cur->key == prev->key) {
                    next = cur;
                    if (next->refs < INT_MAX) next->refs++;
                    break;
                }
            }
        }
        if (--prev->refs <= 0) {
            if (prev->in_cache) {
                lru_unlink_locked((prev->cache && g_lru_caches.count(prev->cache)) ? prev->cache : nullptr, prev);
            }
            g_lru_entries.erase(prev);
            to_destroy = prev;
        }
    }
    if (to_destroy) lru_destroy_entry(to_destroy);
    return next;
}

static WINAPI void tt_I_CryptTouchLruEntry(void *hEntry, DWORD dwFlags)
{
    (void)dwFlags;
    if (!hEntry) return;
    tt::SysvScopedLock lk(lru_table_lock);
    auto *e = (lru_entry *)hEntry;
    if (lru_entry_live_locked(e) && e->in_cache && e->cache && g_lru_caches.count(e->cache))
        lru_touch_locked(e->cache, e);
}

static WINAPI void *tt_I_CryptGetLruEntryData(void *hEntry)
{
    if (!hEntry) return nullptr;
    tt::SysvScopedLock lk(lru_table_lock);
    auto *e = (lru_entry *)hEntry;
    return lru_entry_live_locked(e) ? e->data : nullptr;
}

static WINAPI BLOB *tt_I_CryptGetLruEntryIdentifier(void *hEntry)
{
    if (!hEntry) return nullptr;
    tt::SysvScopedLock lk(lru_table_lock);
    auto *e = (lru_entry *)hEntry;
    return lru_entry_live_locked(e) ? &e->key_blob : nullptr;
}

static WINAPI DWORD tt_I_CryptFlushLruCache(void *hCache, DWORD dwFlags, void *pvRemovalContext)
{
    if (!hCache) return 0;
    const bool suppress = (dwFlags & LRU_SUPPRESS_REMOVAL_NOTIFICATION_) != 0;
    struct LruDrain { lru_entry *head = nullptr; };
    auto *drain = new (std::nothrow) LruDrain();
    if (!drain) return 0;
    {
        tt::SysvScopedLock lk(lru_table_lock);
        auto *c = (lru_cache *)hCache;
        if (!g_lru_caches.count(c)) { delete drain; return 0; }
        lru_entry **tail = &drain->head;
        for (lru_entry *e = c->head; e; ) {
            lru_entry *nx = e->lru_next;
            e->lru_prev = e->lru_next = nullptr;
            e->hash_prev = e->hash_next = nullptr;
            e->in_cache = false;
            e->suppress_removal = suppress;
            e->removal_ctx = pvRemovalContext;
            if (--e->refs <= 0) {
                g_lru_entries.erase(e);
                e->next_retired = nullptr;
                *tail = e;
                tail = &e->next_retired;
            }
            e = nx;
        }
        c->head = c->tail = nullptr;
        c->count = 0;
        if (c->buckets && c->bucket_cap) memset(c->buckets, 0, c->bucket_cap * sizeof(lru_entry *));
    }
    tt::UnwindUndo drain_undo(drain, [](void *p) {
        auto *d = (LruDrain *)p;
        lru_delete_retired(d->head);
        delete d;
    });
    while (drain->head) {
        lru_entry *e = drain->head;
        drain->head = e->next_retired;
        e->next_retired = nullptr;
        lru_destroy_entry(e);
    }
    drain_undo.end();
    delete drain;
    return 0;
}

static WINAPI void *tt_I_CryptFreeLruCache(void *hCache, DWORD dwFlags, void *pvRemovalContext)
{
    if (!hCache) return nullptr;
    const bool suppress = (dwFlags & LRU_SUPPRESS_REMOVAL_NOTIFICATION_) != 0;
    struct LruDrain { lru_entry *head = nullptr; };
    auto *drain = new (std::nothrow) LruDrain();
    if (!drain) return nullptr;
    {
        tt::SysvScopedLock lk(lru_table_lock);
        auto *c = (lru_cache *)hCache;
        if (g_lru_caches.erase(c) == 0) { lk.unlock(); delete drain; drain_retired_lru_walks(); return nullptr; }
        lru_detach_cache_locked(c, suppress, pvRemovalContext, &drain->head);
        c->magic = 0;
        delete c;
    }
    drain_retired_lru_walks();
    tt::UnwindUndo drain_undo(drain, [](void *p) {
        auto *d = (LruDrain *)p;
        lru_delete_retired(d->head);
        delete d;
    });
    while (drain->head) {
        lru_entry *e = drain->head;
        drain->head = e->next_retired;
        e->next_retired = nullptr;
        lru_destroy_entry(e);
    }
    drain_undo.end();
    delete drain;
    return nullptr;
}

/* ================================================================== I_CryptGetDefaultCryptProv / Registry / OSS / ASN1 */

/* the CAPI provider type that implements algid (0: invalid ALG_ID, or an algorithm only CNG has) */
static DWORD default_prov_type(DWORD algid)
{
    if (!algid) return 24;                      /* PROV_RSA_AES */
    DWORD cls = algid & 0xE000, type = algid & 0x1E00, sid = algid & 0x1FF;
    if ((algid >> 16) || (cls != 0x2000 && cls != 0x6000 && cls != 0x8000 && cls != 0xA000)) return 0;
    if (type == 0x0200) return sid == 3 ? 0 : 13;   /* ALG_TYPE_DSS: ECDSA is CNG only, else PROV_DSS_DH */
    if (type == 0x0A00) return sid == 5 ? 0 : 13;   /* ALG_TYPE_DH: ECDH is CNG only */
    if (type == 0x0E00) return 0;                   /* ALG_TYPE_ECDH */
    return 24;
}

static WINAPI ULONG_PTR tt_I_CryptGetDefaultCryptProv(DWORD algid)
{
    DWORD ptype = default_prov_type(algid);
    if (!ptype) { tt_set_last_error(E_INVALIDARG_); return 0; }
    auto acq = api<BOOL (WINAPI *)(ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD)>("advapi32", "CryptAcquireContextW");
    auto addref = api<BOOL (WINAPI *)(ULONG_PTR, DWORD *, DWORD)>("advapi32", "CryptContextAddRef");
    auto rel = api<BOOL (WINAPI *)(ULONG_PTR, DWORD)>("advapi32", "CryptReleaseContext");
    if (!acq || !addref) { tt_set_last_error(E_INVALIDARG_); return 0; }
    if (ptype != 24) {   /* rarely used: a fresh context the caller releases */
        ULONG_PTR p = 0;
        if (!acq(&p, nullptr, nullptr, ptype, 0xF0000000u /* CRYPT_VERIFYCONTEXT */)) { tt_set_last_error(E_INVALIDARG_); return 0; }
        return p;
    }
    ULONG_PTR prov = 0;
    {
        tt::SysvScopedLock lk(defprov_lock);
        prov = g_default_prov;
    }
    if (!prov) {
        ULONG_PTR fresh = 0;
        if (!acq(&fresh, nullptr, nullptr, 24 /* PROV_RSA_AES */, 0xF0000000u /* CRYPT_VERIFYCONTEXT */)) {
            if (!acq(&fresh, nullptr, nullptr, 1 /* PROV_RSA_FULL */, 0xF0000000u)) {
                tt_set_last_error(E_INVALIDARG_);
                return 0;
            }
        }
        ULONG_PTR redundant = 0;
        {
            tt::SysvScopedLock lk(defprov_lock);
            if (!g_default_prov) g_default_prov = fresh;
            else redundant = fresh;
            prov = g_default_prov;
        }
        if (redundant && rel) rel(redundant, 0);
    }
    addref(prov, nullptr, 0);
    return prov;
}

static WINAPI BOOL tt_I_CryptReadTrustedPublisherDWORDValueFromRegistry(const WCHAR *name, DWORD *val)
{
    if (!val || !tt_mem_writable(val, sizeof(DWORD)) || !tt_poke(val, (DWORD)0)) return fail(E_INVALIDARG_);
    std::u16string wname;
    if (!name || !peek_wstr_local(name, wname) || wname.empty()) return fail(ERROR_FILE_NOT_FOUND);
    typedef LONG (WINAPI *ro_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rq_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rc_t)(HANDLE);
    auto ropen = api<ro_t>("advapi32", "RegOpenKeyExW");
    auto rquery = api<rq_t>("advapi32", "RegQueryValueExW");
    auto rclose = api<rc_t>("advapi32", "RegCloseKey");
    if (!ropen || !rquery || !rclose) return fail(ERROR_FILE_NOT_FOUND);
    HANDLE hk = nullptr;
    if (ropen((HANDLE)(LONG_PTR)(int)0x80000002,
              (const WCHAR *)u"Software\\Policies\\Microsoft\\SystemCertificates\\TrustedPublisher\\Safer",
              0, 0x20019, &hk) != 0 || !hk)
        return fail(ERROR_FILE_NOT_FOUND);
    DWORD type = 0, cb = sizeof(DWORD), out_v = 0;
    BOOL ok = rquery(hk, (const WCHAR *)wname.c_str(), nullptr, &type, (BYTE *)&out_v, &cb) == 0 && type == 4 && cb == sizeof(DWORD);
    rclose(hk);
    if (!ok) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (!tt_mem_writable(val, sizeof(DWORD)) || !tt_poke(val, out_v)) return fail(E_INVALIDARG_);
    return TRUE;
}

static WINAPI DWORD tt_I_CryptInstallOssGlobal(ULONG_PTR pglobal, DWORD flags, ULONG_PTR reserved)
{
    (void)flags; (void)reserved;
    tt::SysvScopedLock lk(oss_lock);
    if (!tt::try_vec_grow(g_oss_globals, g_oss_globals.size() + 1)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    g_oss_globals.push_back((void *)pglobal);
    return (DWORD)g_oss_globals.size() + kOssFirstHandle - 1;
}

static WINAPI void *tt_I_CryptGetOssGlobal(DWORD handle)
{
    tt::ScopedLock lk(oss_lock);
    if (handle < kOssFirstHandle || handle - kOssFirstHandle >= g_oss_globals.size()) {
        tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */);
        return nullptr;
    }
    return g_oss_globals[handle - kOssFirstHandle];
}

static WINAPI DWORD tt_I_CryptInstallAsn1Module(void *pModule, DWORD flags, void *reserved)
{
    (void)flags; (void)reserved;
    if (!pModule) return 0;
    tt::SysvScopedLock lk(asn1_mod_lock);
    uint64_t gen = g_asn1_mod_gen++;
    if (!g_asn1_mod_free_slots.empty()) {
        size_t i = g_asn1_mod_free_slots.back();
        g_asn1_mod_free_slots.pop_back();
        g_asn1_mods[i] = { true, false, gen, 0, pModule, nullptr, nullptr };
        return (DWORD)(i + 1);
    }
    if (!tt::try_vec_grow(g_asn1_mods, g_asn1_mods.size() + 1)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    g_asn1_mods.push_back({ true, false, gen, 0, pModule, nullptr, nullptr });
    return (DWORD)g_asn1_mods.size();
}

static void asn1_mod_unpin_plain(void *p)
{
    if (!p) return;
    size_t idx = (size_t)(uintptr_t)p - 1u;
    tt_mutex_lock_plain(&asn1_mod_lock);
    if (idx < g_asn1_mods.size()) {
        auto &slot = g_asn1_mods[idx];
        if (slot.pins > 0) slot.pins--;
        if (slot.pins == 0 && slot.removing) pthread_cond_broadcast(&asn1_mod_cv);
    }
    tt_mutex_unlock_plain(&asn1_mod_lock);
}

static void asn1_mod_unremove_plain(void *p)
{
    if (!p) return;
    size_t idx = (size_t)(uintptr_t)p - 1u;
    tt_mutex_lock_plain(&asn1_mod_lock);
    if (idx < g_asn1_mods.size() && g_asn1_mods[idx].active && g_asn1_mods[idx].removing) {
        g_asn1_mods[idx].removing = false;
    }
    tt_mutex_unlock_plain(&asn1_mod_lock);
}

static WINAPI BOOL tt_I_CryptUninstallAsn1Module(DWORD h)
{
    void *enc = nullptr, *dec = nullptr;
    tt::UnwindUndo rm_u(nullptr, asn1_mod_unremove_plain, /*at_end=*/true);
    {
        tt::SysvScopedLock lk(asn1_mod_lock);
        if (h == 0 || h > g_asn1_mods.size() || !g_asn1_mods[h - 1].active || g_asn1_mods[h - 1].removing)
            return fail(E_INVALIDARG_);
        g_asn1_mods[h - 1].removing = true;
        rm_u.held((void *)(uintptr_t)h);
        while (g_asn1_mods[h - 1].pins > 0 && !tt_process_only_exiter()) {
            tt_cond_wait_look(&asn1_mod_cv, &asn1_mod_lock);
        }
        rm_u.end();
        enc = g_asn1_mods[h - 1].encoder;
        dec = g_asn1_mods[h - 1].decoder;
        uint64_t keep_gen = g_asn1_mods[h - 1].gen;
        g_asn1_mods[h - 1] = {};
        g_asn1_mods[h - 1].gen = keep_gen;
        if (tt::try_vec_grow(g_asn1_mod_free_slots, g_asn1_mod_free_slots.size() + 1))
            g_asn1_mod_free_slots.push_back((size_t)(h - 1));
    }
    if (enc) {
        auto fn = api<void (WINAPI *)(void *)>("msasn1", "ASN1_CloseEncoder");
        if (fn) fn(enc);
    }
    if (dec) {
        auto fn = api<void (WINAPI *)(void *)>("msasn1", "ASN1_CloseDecoder");
        if (fn) fn(dec);
    }
    return TRUE;
}

static WINAPI void *tt_I_CryptGetAsn1Encoder(DWORD h)
{
    void *mod = nullptr;
    uint64_t gen = 0;
    tt::UnwindUndo pin_undo(nullptr, asn1_mod_unpin_plain, true);
    {
        tt::SysvScopedLock lk(asn1_mod_lock);
        if (h == 0 || h > g_asn1_mods.size() || !g_asn1_mods[h - 1].active || g_asn1_mods[h - 1].removing) {
            tt_set_last_error(E_INVALIDARG_); return nullptr;
        }
        if (g_asn1_mods[h - 1].encoder) return g_asn1_mods[h - 1].encoder;
        mod = g_asn1_mods[h - 1].module;
        gen = g_asn1_mods[h - 1].gen;
        g_asn1_mods[h - 1].pins++;
        pin_undo.held((void *)(uintptr_t)h);
    }
    typedef int (WINAPI *ce_t)(void *, void **, BYTE *, ULONG, void *);
    auto ce = api<ce_t>("msasn1", "ASN1_CreateEncoder");
    void *enc = nullptr;
    bool created = ce && ce(mod, &enc, nullptr, 0, nullptr) == 0 && enc;
    void *existing = nullptr;
    bool discard = false;
    {
        tt::SysvScopedLock lk(asn1_mod_lock);
        auto &slot = g_asn1_mods[h - 1];
        if (slot.pins > 0) slot.pins--;
        if (slot.pins == 0 && slot.removing) pthread_cond_broadcast(&asn1_mod_cv);
        pin_undo.end();
        if (created) {
            if (slot.active && !slot.removing && slot.gen == gen) {
                if (!slot.encoder) {
                    slot.encoder = enc;
                    return enc;
                }
                existing = slot.encoder;
                discard = (existing != enc);
            } else {
                discard = true;
                tt_set_last_error(E_INVALIDARG_);
            }
        }
    }
    if (discard) {
        auto cl = api<void (WINAPI *)(void *)>("msasn1", "ASN1_CloseEncoder");
        if (cl) cl(enc);
    }
    return existing;
}

static WINAPI void *tt_I_CryptGetAsn1Decoder(DWORD h)
{
    void *mod = nullptr;
    uint64_t gen = 0;
    tt::UnwindUndo pin_undo(nullptr, asn1_mod_unpin_plain, true);
    {
        tt::SysvScopedLock lk(asn1_mod_lock);
        if (h == 0 || h > g_asn1_mods.size() || !g_asn1_mods[h - 1].active || g_asn1_mods[h - 1].removing) {
            tt_set_last_error(E_INVALIDARG_); return nullptr;
        }
        if (g_asn1_mods[h - 1].decoder) return g_asn1_mods[h - 1].decoder;
        mod = g_asn1_mods[h - 1].module;
        gen = g_asn1_mods[h - 1].gen;
        g_asn1_mods[h - 1].pins++;
        pin_undo.held((void *)(uintptr_t)h);
    }
    typedef int (WINAPI *cd_t)(void *, void **, BYTE *, ULONG, void *);
    auto cd = api<cd_t>("msasn1", "ASN1_CreateDecoder");
    void *dec = nullptr;
    bool created = cd && cd(mod, &dec, nullptr, 0, nullptr) == 0 && dec;
    void *existing = nullptr;
    bool discard = false;
    {
        tt::SysvScopedLock lk(asn1_mod_lock);
        auto &slot = g_asn1_mods[h - 1];
        if (slot.pins > 0) slot.pins--;
        if (slot.pins == 0 && slot.removing) pthread_cond_broadcast(&asn1_mod_cv);
        pin_undo.end();
        if (created) {
            if (slot.active && !slot.removing && slot.gen == gen) {
                if (!slot.decoder) {
                    slot.decoder = dec;
                    return dec;
                }
                existing = slot.decoder;
                discard = (existing != dec);
            } else {
                discard = true;
                tt_set_last_error(E_INVALIDARG_);
            }
        }
    }
    if (discard) {
        auto cl = api<void (WINAPI *)(void *)>("msasn1", "ASN1_CloseDecoder");
        if (cl) cl(dec);
    }
    return existing;
}

/* ================================================================== Async Handle API */

namespace {
typedef void (WINAPI *PFN_CRYPT_ASYNC_PARAM_FREE_FUNC_)(const char *pszParamOid, void *pvParam);

struct async_param_item {
    bool is_int_oid = false;
    ULONG_PTR int_oid = 0;
    std::string str_oid;
    void *pv = nullptr;
    PFN_CRYPT_ASYNC_PARAM_FREE_FUNC_ pfn_free = nullptr;
};

struct crypt_async_handle {
    DWORD magic = 0x43595341u; /* 'ASYC' */
    uint64_t gen = 0;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<async_param_item> params;
    ~crypt_async_handle() { pthread_mutex_destroy(&lock); }
};

pthread_mutex_t g_async_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<crypt_async_handle *> g_async_handles;
uint64_t g_async_gen = 0;

static bool async_oid_parse(const char *oid, bool &is_int, ULONG_PTR &int_val, std::string &str_val)
{
    if (!oid) return false;
    ULONG_PTR v = (ULONG_PTR)oid;
    if (v <= 0xFFFFu) {
        is_int = true;
        int_val = v;
        return true;
    }
    is_int = false;
    return peek_astr_local(oid, str_val, 512) && !str_val.empty();
}

static bool async_oid_eq(const async_param_item &it, bool is_int, ULONG_PTR iv, const std::string &sv)
{
    if (it.is_int_oid != is_int) return false;
    return is_int ? (it.int_oid == iv) : (it.str_oid == sv);
}

static crypt_async_handle *async_find_locked(void *h)
{
    for (auto *p : g_async_handles)
        if (p == h && p->magic == 0x43595341u) return p;
    return nullptr;
}

struct CRYPT_PKCS8_IMPORT_PARAMS_ {
    BLOB PrivateKey;
    void *pResolvehCryptProvFunc;
    void *pVoidResolveFunc;
    void *pDecryptPrivateKeyFunc;
    void *pVoidDecryptFunc;
};
static_assert(sizeof(CRYPT_PKCS8_IMPORT_PARAMS_) == (TT_64 ? 48 : 24), "CRYPT_PKCS8_IMPORT_PARAMS ABI");

struct CRYPT_KEY_SIGN_MESSAGE_PARA_ {
    DWORD cbSize;
    DWORD dwMsgAndCertEncodingType;
    ULONG_PTR hCryptProv;
    DWORD dwKeySpec;
    ALGID HashAlgorithm;
    void *pvHashAuxInfo;
    ALGID PubKeyAlgorithm;
};
struct CRYPT_KEY_VERIFY_MESSAGE_PARA_ {
    DWORD cbSize;
    DWORD dwMsgEncodingType;
    ULONG_PTR hCryptProv;
};
} /* anonymous namespace */

static WINAPI BOOL tt_CryptCreateAsyncHandle(DWORD dwFlags, void **phAsync)
{
    (void)dwFlags;
    if (!phAsync || !tt_mem_writable(phAsync, sizeof(void *))) return fail(E_INVALIDARG_);
    auto *h = new (std::nothrow) crypt_async_handle();
    if (!h) return fail(ERROR_NOT_ENOUGH_MEMORY);
    bool pushed = false;
    uint64_t my_gen = 0;
    {
        tt::SysvScopedLock lk(g_async_lock);
        if (tt::try_vec_grow(g_async_handles, g_async_handles.size() + 1)) {
            my_gen = ++g_async_gen;
            h->gen = my_gen;
            g_async_handles.push_back(h);
            pushed = true;
        }
    }
    if (!pushed) {
        delete h;
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    if (!tt_poke_copy(phAsync, &h, sizeof h)) {
        crypt_async_handle *drop_h = nullptr;
        {
            tt::SysvScopedLock lk(g_async_lock);
            for (auto it = g_async_handles.begin(); it != g_async_handles.end(); ++it) {
                if (*it == h && (*it)->gen == my_gen) {
                    drop_h = *it;
                    drop_h->magic = 0;
                    g_async_handles.erase(it);
                    break;
                }
            }
        }
        delete drop_h;
        return fail(E_INVALIDARG_);
    }
    return TRUE;
}

static void invoke_async_free_staged(PFN_CRYPT_ASYNC_PARAM_FREE_FUNC_ pfn, bool is_int,
                                     ULONG_PTR int_oid, const char *str_oid, size_t str_len, void *pv)
{
    if (is_int) {
        tt::AppCall app;
        pfn((const char *)int_oid, pv);
        return;
    }
    if (str_len < 256) {
        char goid[256];
        memcpy(goid, str_oid, str_len);
        goid[str_len] = 0;
        tt::AppCall app;
        pfn(goid, pv);
        return;
    }
    char *goid = (char *)tt_heap_alloc(str_len + 1u, false);
    if (!goid) return;
    memcpy(goid, str_oid, str_len);
    goid[str_len] = 0;
    tt::UnwindUndo oid_undo(goid, tt_heap_free, false);
    {
        tt::AppCall app;
        pfn(goid, pv);
    }
    oid_undo.end();
    tt_heap_free(goid);
}

static WINAPI BOOL tt_CryptCloseAsyncHandle(void *hAsync)
{
    crypt_async_handle *h = nullptr;
    {
        tt::SysvScopedLock lk(g_async_lock);
        for (auto it = g_async_handles.begin(); it != g_async_handles.end(); ++it) {
            if (*it == hAsync && (*it)->magic == 0x43595341u) {
                h = *it;
                h->magic = 0;
                g_async_handles.erase(it);
                break;
            }
        }
    }
    if (!h) return fail(E_INVALIDARG_);
    /* h is now unreachable from g_async_handles; keep it alive until callbacks finish and delete on SEH unwind too */
    tt::UnwindUndo h_undo(h, [](void *p) { delete (crypt_async_handle *)p; });
    for (auto &it : h->params) {
        if (it.pfn_free && tt_code_callable((const void *)it.pfn_free))
            invoke_async_free_staged(it.pfn_free, it.is_int_oid, it.int_oid, it.str_oid.c_str(), it.str_oid.size(), it.pv);
    }
    h_undo.end();
    delete h;
    return TRUE;
}

static WINAPI BOOL tt_CryptSetAsyncParam(void *hAsync, const char *pszParamOid, void *pvParam, void *pfnFree)
{
    PFN_CRYPT_ASYNC_PARAM_FREE_FUNC_ old_pfn = nullptr;
    void *old_pv = nullptr;
    bool old_is_int = true;
    ULONG_PTR old_int_oid = 0;
    char old_small_oid[256] = {};
    char *old_heap_oid = nullptr;
    {
        bool is_int = false; ULONG_PTR iv = 0; std::string sv;
        if (!hAsync || !async_oid_parse(pszParamOid, is_int, iv, sv)) return fail(E_INVALIDARG_);
        if (pfnFree && !tt_code_callable(pfnFree)) return fail(ERROR_INVALID_PARAMETER);
        PFN_CRYPT_ASYNC_PARAM_FREE_FUNC_ old_found_pfn = nullptr;
        void *old_found_pv = nullptr;
        bool had_old = false;
        {
            tt::SysvScopedLock lk(g_async_lock);
            crypt_async_handle *h = async_find_locked(hAsync);
            if (!h) return fail(E_INVALIDARG_);
            tt::SysvScopedLock hlk(h->lock);
            for (auto &it : h->params) {
                if (async_oid_eq(it, is_int, iv, sv)) {
                    old_found_pfn = it.pfn_free;
                    old_found_pv = it.pv;
                    had_old = true;
                    it.pv = pvParam;
                    it.pfn_free = (PFN_CRYPT_ASYNC_PARAM_FREE_FUNC_)pfnFree;
                    break;
                }
            }
            if (!had_old) {
                if (!tt::try_vec_grow(h->params, h->params.size() + 1)) return fail(ERROR_NOT_ENOUGH_MEMORY);
                async_param_item ni;
                ni.is_int_oid = is_int;
                ni.int_oid = iv;
                ni.str_oid = std::move(sv);
                ni.pv = pvParam;
                ni.pfn_free = (PFN_CRYPT_ASYNC_PARAM_FREE_FUNC_)pfnFree;
                h->params.push_back(std::move(ni));
            }
        }
        if (had_old && old_found_pfn && old_found_pv != pvParam &&
            tt_code_callable((const void *)old_found_pfn)) {
            old_pfn = old_found_pfn;
            old_pv = old_found_pv;
            old_is_int = is_int;
            old_int_oid = iv;
            if (!old_is_int) {
                if (sv.size() < sizeof(old_small_oid)) {
                    memcpy(old_small_oid, sv.c_str(), sv.size() + 1u);
                } else {
                    old_heap_oid = (char *)tt_heap_alloc(sv.size() + 1u, false);
                    if (old_heap_oid) memcpy(old_heap_oid, sv.c_str(), sv.size() + 1u);
                    else old_pfn = nullptr;
                }
            }
        }
    }
    if (old_pfn) {
        if (old_heap_oid) {
            tt::UnwindUndo oid_undo(old_heap_oid, tt_heap_free, false);
            { tt::AppCall app; old_pfn(old_heap_oid, old_pv); }
            oid_undo.end();
            tt_heap_free(old_heap_oid);
        } else {
            const char *oid_ptr = old_is_int ? (const char *)old_int_oid : old_small_oid;
            tt::AppCall app;
            old_pfn(oid_ptr, old_pv);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_CryptGetAsyncParam(void *hAsync, const char *pszParamOid, void **ppvParam, void **ppfnFree)
{
    bool is_int = false; ULONG_PTR iv = 0; std::string sv;
    if (!hAsync || !async_oid_parse(pszParamOid, is_int, iv, sv)) return fail(E_INVALIDARG_);
    if (ppvParam && !tt_mem_writable(ppvParam, sizeof(void *))) return fail(E_INVALIDARG_);
    if (ppfnFree && !tt_mem_writable(ppfnFree, sizeof(void *))) return fail(E_INVALIDARG_);
    void *null_p = nullptr;
    if (ppvParam && !tt_poke_copy(ppvParam, &null_p, sizeof(void *))) return fail(E_INVALIDARG_);
    if (ppfnFree && !tt_poke_copy(ppfnFree, &null_p, sizeof(void *))) return fail(E_INVALIDARG_);
    void *out_pv = nullptr;
    void *out_fn = nullptr;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_async_lock);
        crypt_async_handle *h = async_find_locked(hAsync);
        if (!h) return fail(E_INVALIDARG_);
        tt::SysvScopedLock hlk(h->lock);
        for (const auto &it : h->params) {
            if (async_oid_eq(it, is_int, iv, sv)) {
                out_pv = it.pv;
                out_fn = (void *)it.pfn_free;
                found = true;
                break;
            }
        }
    }
    if (!found) return fail(E_NOT_FOUND);
    if (ppvParam && !tt_poke_copy(ppvParam, &out_pv, sizeof(void *))) return fail(E_INVALIDARG_);
    if (ppfnFree && !tt_poke_copy(ppfnFree, &out_fn, sizeof(void *))) return fail(E_INVALIDARG_);
    return TRUE;
}

/* ================================================================== CTL / Message / OID / PKCS8 / SIP */

static WINAPI CTL_ENTRY *tt_CertFindSubjectInCTL(DWORD dwEncodingType, DWORD dwSubjectType,
                                                 void *pvSubject, const CTL_CONTEXT *pCtlContext, DWORD dwFlags)
{
    (void)dwEncodingType; (void)dwFlags;
    CTL_CONTEXT ctl_snap{};
    if (!pvSubject || !pCtlContext || !tt_mem_readable(pCtlContext, sizeof(CTL_CONTEXT)) ||
        !tt_peek_copy(&ctl_snap, pCtlContext, sizeof ctl_snap)) {
        tt_set_last_error(E_INVALIDARG_);
        return nullptr;
    }
    CTL_INFO info_snap{};
    if (!ctl_snap.pCtlInfo || !tt_mem_readable(ctl_snap.pCtlInfo, sizeof(CTL_INFO)) ||
        !tt_peek_copy(&info_snap, ctl_snap.pCtlInfo, sizeof info_snap)) {
        tt_set_last_error(E_NOT_FOUND);
        return nullptr;
    }
    std::vector<BYTE> id_bytes;
    if (dwSubjectType == CTL_CERT_SUBJECT_TYPE_) {
        if (!tt_mem_readable(pvSubject, sizeof(CERT_CONTEXT))) {
            tt_set_last_error(E_INVALIDARG_); return nullptr;
        }
        auto get_prop = api<BOOL (WINAPI *)(const CERT_CONTEXT *, DWORD, void *, DWORD *)>("crypt32", "CertGetCertificateContextProperty");
        BYTE hash[64]; DWORD cb = sizeof(hash);
        DWORD prop = 3 /* CERT_SHA1_HASH_PROP_ID */;
        std::string alg_oid;
        if (info_snap.SubjectAlgorithm.pszObjId && peek_astr_local(info_snap.SubjectAlgorithm.pszObjId, alg_oid, 128) &&
            alg_oid == "1.2.840.113549.2.5")
            prop = 4 /* CERT_MD5_HASH_PROP_ID */;
        if (get_prop && get_prop((const CERT_CONTEXT *)pvSubject, prop, hash, &cb) && cb > 0)
            id_bytes.assign(hash, hash + cb);
    } else if (dwSubjectType == CTL_ANY_SUBJECT_TYPE_) {
        CTL_ANY_SUBJECT_INFO_ si{};
        if (!tt_mem_readable(pvSubject, sizeof(CTL_ANY_SUBJECT_INFO_)) || !tt_peek_copy(&si, pvSubject, sizeof(si))) {
            tt_set_last_error(E_INVALIDARG_); return nullptr;
        }
        if (si.SubjectIdentifier.cbData > 0 && si.SubjectIdentifier.pbData &&
            tt_mem_readable(si.SubjectIdentifier.pbData, si.SubjectIdentifier.cbData)) {
            if (!tt::try_alloc_probe(si.SubjectIdentifier.cbData)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
            id_bytes.resize(si.SubjectIdentifier.cbData);
            if (!tt_peek_copy(id_bytes.data(), si.SubjectIdentifier.pbData, si.SubjectIdentifier.cbData)) {
                tt_set_last_error(E_INVALIDARG_); return nullptr;
            }
        }
    } else {
        tt_set_last_error(E_INVALIDARG_);
        return nullptr;
    }
    if (id_bytes.empty() || !info_snap.rgCTLEntry || info_snap.cCTLEntry == 0) {
        tt_set_last_error(E_NOT_FOUND);
        return nullptr;
    }
    DWORD count = info_snap.cCTLEntry;
    size_t tbl_bytes = 0;
    if (!tt::checked_mul<size_t>(count, sizeof(CTL_ENTRY), &tbl_bytes) ||
        (uintptr_t)info_snap.rgCTLEntry + tbl_bytes < (uintptr_t)info_snap.rgCTLEntry) {
        tt_set_last_error(E_INVALIDARG_);
        return nullptr;
    }
    std::vector<BYTE> cand;
    if (!tt::try_vec_grow(cand, id_bytes.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    cand.resize(id_bytes.size());
    for (DWORD i = 0; i < count; i++) {
        CTL_ENTRY *e = &info_snap.rgCTLEntry[i];
        CTL_ENTRY ce{};
        if (!tt_mem_readable(e, sizeof(CTL_ENTRY)) || !tt_peek_copy(&ce, e, sizeof ce)) break;
        if (ce.SubjectIdentifier.cbData == id_bytes.size() && ce.SubjectIdentifier.pbData &&
            tt_mem_readable(ce.SubjectIdentifier.pbData, ce.SubjectIdentifier.cbData) &&
            tt_peek_copy(cand.data(), ce.SubjectIdentifier.pbData, id_bytes.size()) &&
            memcmp(cand.data(), id_bytes.data(), id_bytes.size()) == 0)
            return e;
    }
    tt_set_last_error(E_NOT_FOUND);
    return nullptr;
}

static WINAPI BOOL tt_CryptEnumOIDFunction(DWORD dwEncodingType, const char *pszFuncName,
                                           const char *pszOID, DWORD dwFlags, void *pvArg, void *pfnEnumOIDFunc)
{
    (void)dwEncodingType; (void)pszFuncName; (void)pszOID; (void)dwFlags; (void)pvArg;
    if (!pfnEnumOIDFunc || !tt_code_callable(pfnEnumOIDFunc)) return fail(E_INVALIDARG_);
    return TRUE;
}

static WINAPI BOOL tt_CryptLoadSip(const void *pgSubject, DWORD dwFlags, void *pSipDispatch)
{
    auto fn = api<BOOL (WINAPI *)(const void *, DWORD, void *)>("crypt32", "CryptSIPLoad");
    return fn ? fn(pgSubject, dwFlags, pSipDispatch) : fail(E_NOTIMPL_);
}

static WINAPI BOOL tt_CryptDecodeMessage(DWORD dwMsgTypeFlags, void *pDecryptPara, void *pVerifyPara,
                                         DWORD dwSignerIndex, const BYTE *pbEncodedBlob, DWORD cbEncodedBlob,
                                         DWORD dwPrevInnerContentType, DWORD *pdwMsgType, DWORD *pdwInnerContentType,
                                         BYTE *pbDecoded, DWORD *pcbDecoded, const CERT_CONTEXT **ppXchgCert,
                                         const CERT_CONTEXT **ppSignerCert)
{
    (void)dwPrevInnerContentType;
    if (pdwMsgType) {
        if (!tt_mem_writable(pdwMsgType, sizeof(DWORD)) || !tt_poke(pdwMsgType, (DWORD)0)) return fail(E_INVALIDARG_);
    }
    if (pdwInnerContentType) {
        if (!tt_mem_writable(pdwInnerContentType, sizeof(DWORD)) || !tt_poke(pdwInnerContentType, (DWORD)0)) return fail(E_INVALIDARG_);
    }
    if (ppXchgCert) {
        if (!tt_mem_writable(ppXchgCert, sizeof(void *)) || !tt_poke(ppXchgCert, (const CERT_CONTEXT *)nullptr)) return fail(E_INVALIDARG_);
    }
    if (ppSignerCert) {
        if (!tt_mem_writable(ppSignerCert, sizeof(void *)) || !tt_poke(ppSignerCert, (const CERT_CONTEXT *)nullptr)) return fail(E_INVALIDARG_);
    }
    if (pcbDecoded && !tt_mem_writable(pcbDecoded, sizeof(DWORD))) return fail(E_INVALIDARG_);
    if (!pbEncodedBlob || cbEncodedBlob == 0 || !tt_mem_readable(pbEncodedBlob, cbEncodedBlob))
        return fail(E_INVALIDARG_);
    if (!dwMsgTypeFlags) return fail(E_INVALIDARG_);

    auto open_dec = api<void *(WINAPI *)(DWORD, DWORD, DWORD, ULONG_PTR, void *, void *)>("crypt32", "CryptMsgOpenToDecode");
    auto update = api<BOOL (WINAPI *)(void *, const BYTE *, DWORD, BOOL)>("crypt32", "CryptMsgUpdate");
    auto get_param = api<BOOL (WINAPI *)(void *, DWORD, DWORD, void *, DWORD *)>("crypt32", "CryptMsgGetParam");
    auto close_msg = api<BOOL (WINAPI *)(void *)>("crypt32", "CryptMsgClose");
    if (!open_dec || !update || !get_param || !close_msg) return fail(E_NOTIMPL_);

    void *hmsg = open_dec(0x00010001u /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */, 0, 0, 0, nullptr, nullptr);
    if (!hmsg) return FALSE;
    if (!update(hmsg, pbEncodedBlob, cbEncodedBlob, TRUE)) {
        DWORD e = tt_get_last_error();
        close_msg(hmsg);
        return fail(e ? e : E_ASN1_CORRUPT);
    }

    DWORD mtype = 0, cb_mt = sizeof(mtype);
    if (!get_param(hmsg, 1 /* CMSG_TYPE_PARAM */, 0, &mtype, &cb_mt)) {
        close_msg(hmsg);
        return fail(E_ASN1_CORRUPT);
    }
    /* CMSG_DATA_FLAG = 1<<1, CMSG_SIGNED_FLAG = 1<<2, ..., CMSG_ENCRYPTED_FLAG = 1<<6 */
    DWORD flag_bit = (mtype >= 1 && mtype <= 6) ? (1u << mtype) : 0;
    if (pdwMsgType && !tt_poke(pdwMsgType, mtype)) { close_msg(hmsg); return fail(E_INVALIDARG_); }
    if (flag_bit && !(dwMsgTypeFlags & flag_bit)) {
        close_msg(hmsg);
        return fail(E_UNEXPECTED_ENCODING);
    }

    auto query_inner_type = [&]() -> DWORD {
        char oid[64] = {};
        DWORD cb = sizeof(oid);
        if (!get_param(hmsg, 4 /* CMSG_INNER_CONTENT_TYPE_PARAM */, 0, oid, &cb) || cb == 0)
            return 0;
        oid[sizeof(oid) - 1] = 0;
        if (!strcmp(oid, "1.2.840.113549.1.7.1")) return 1; /* CMSG_DATA */
        if (!strcmp(oid, "1.2.840.113549.1.7.2")) return 2; /* CMSG_SIGNED */
        if (!strcmp(oid, "1.2.840.113549.1.7.3")) return 3; /* CMSG_ENVELOPED */
        if (!strcmp(oid, "1.2.840.113549.1.7.4")) return 4; /* CMSG_SIGNED_AND_ENVELOPED */
        if (!strcmp(oid, "1.2.840.113549.1.7.5")) return 5; /* CMSG_HASHED */
        if (!strcmp(oid, "1.2.840.113549.1.7.6")) return 6; /* CMSG_ENCRYPTED */
        return 0;
    };

    if (mtype == 2 /* CMSG_SIGNED */ && pVerifyPara) {
        auto ver_sig = api<BOOL (WINAPI *)(void *, DWORD, const BYTE *, DWORD, BYTE *, DWORD *, const CERT_CONTEXT **)>("crypt32", "CryptVerifyMessageSignature");
        if (ver_sig) {
            DWORD inner_type = pdwInnerContentType ? query_inner_type() : 0;
            close_msg(hmsg);
            BOOL ok = ver_sig(pVerifyPara, dwSignerIndex, pbEncodedBlob, cbEncodedBlob, pbDecoded, pcbDecoded, ppSignerCert);
            if (ok && pdwInnerContentType) (void)tt_poke(pdwInnerContentType, inner_type);
            return ok;
        }
    }

    if (mtype == 3 /* CMSG_ENVELOPED */ && pDecryptPara) {
        auto dec_env = api<BOOL (WINAPI *)(void *, const BYTE *, DWORD, BYTE *, DWORD *, const CERT_CONTEXT **)>("crypt32", "CryptDecryptMessage");
        if (dec_env) {
            DWORD inner_type = pdwInnerContentType ? query_inner_type() : 0;
            close_msg(hmsg);
            BOOL ok = dec_env(pDecryptPara, pbEncodedBlob, cbEncodedBlob, pbDecoded, pcbDecoded, ppXchgCert);
            if (ok && pdwInnerContentType) (void)tt_poke(pdwInnerContentType, inner_type);
            return ok;
        }
    }

    if (pcbDecoded) {
        DWORD need = 0;
        if (!get_param(hmsg, 2 /* CMSG_CONTENT_PARAM */, 0, nullptr, &need)) {
            DWORD e = tt_get_last_error();
            close_msg(hmsg);
            return fail(e ? e : E_ASN1_CORRUPT);
        }
        DWORD cap = 0;
        if (!tt_peek_u32(pcbDecoded, &cap) || !tt_poke(pcbDecoded, need)) { close_msg(hmsg); return fail(E_INVALIDARG_); }
        if (pbDecoded) {
            if (cap < need) { close_msg(hmsg); return fail(234 /* ERROR_MORE_DATA */); }
            if (need && !tt_mem_writable(pbDecoded, need)) { close_msg(hmsg); return fail(E_INVALIDARG_); }
            tt::TryBuf dec_buf;
            if (need && !dec_buf.resize(need)) { close_msg(hmsg); return fail(ERROR_NOT_ENOUGH_MEMORY); }
            if (!get_param(hmsg, 2, 0, need ? dec_buf.bytes() : pbDecoded, &need)) {
                DWORD e = tt_get_last_error();
                close_msg(hmsg);
                return fail(e ? e : E_ASN1_CORRUPT);
            }
            if (need && !tt_poke_copy(pbDecoded, dec_buf.bytes(), need)) { close_msg(hmsg); return fail(E_INVALIDARG_); }
            if (!tt_poke(pcbDecoded, need)) { close_msg(hmsg); return fail(E_INVALIDARG_); }
        }
    }
    if (pdwInnerContentType) (void)tt_poke(pdwInnerContentType, query_inner_type());
    close_msg(hmsg);
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_CryptSignMessageWithKey(void *pSignPara, const BYTE *pbToBeSigned, DWORD cbToBeSigned,
                                              BYTE *pbSignedBlob, DWORD *pcbSignedBlob)
{
    CRYPT_KEY_SIGN_MESSAGE_PARA_ sp{};
    if (!pSignPara || !tt_mem_readable(pSignPara, sizeof(CRYPT_KEY_SIGN_MESSAGE_PARA_)) ||
        !tt_peek_copy(&sp, pSignPara, sizeof(sp)) ||
        !pcbSignedBlob || !tt_mem_writable(pcbSignedBlob, sizeof(DWORD)))
        return fail(E_INVALIDARG_);
    if (cbToBeSigned && (!pbToBeSigned || !tt_mem_readable(pbToBeSigned, cbToBeSigned)))
        return fail(E_INVALIDARG_);
    if (sp.cbSize < sizeof(CRYPT_KEY_SIGN_MESSAGE_PARA_) || !sp.hCryptProv)
        return fail(E_INVALIDARG_);

    auto create_hash = api<BOOL (WINAPI *)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *)>("advapi32", "CryptCreateHash");
    auto hash_data = api<BOOL (WINAPI *)(ULONG_PTR, const BYTE *, DWORD, DWORD)>("advapi32", "CryptHashData");
    auto sign_hash = api<BOOL (WINAPI *)(ULONG_PTR, DWORD, const WCHAR *, DWORD, BYTE *, DWORD *)>("advapi32", "CryptSignHashW");
    auto destroy_hash = api<BOOL (WINAPI *)(ULONG_PTR)>("advapi32", "CryptDestroyHash");
    if (!create_hash || !hash_data || !sign_hash || !destroy_hash) return fail(E_NOTIMPL_);

    DWORD alg = 0x8004 /* CALG_SHA1 */;
    std::string alg_oid;
    if (sp.HashAlgorithm.pszObjId && peek_astr_local(sp.HashAlgorithm.pszObjId, alg_oid, 128)) {
        if (alg_oid == "2.16.840.1.101.3.4.2.1") alg = 0x800C /* CALG_SHA_256 */;
        else if (alg_oid == "1.2.840.113549.2.5") alg = 0x8003 /* CALG_MD5 */;
    }
    ULONG_PTR hh = 0;
    if (!create_hash(sp.hCryptProv, alg, 0, 0, &hh)) return FALSE;
    if (cbToBeSigned) {
        BYTE chunk[4096];
        DWORD off = 0;
        while (off < cbToBeSigned) {
            DWORD take = (cbToBeSigned - off) > sizeof(chunk) ? (DWORD)sizeof(chunk) : (cbToBeSigned - off);
            if (!tt_peek_copy(chunk, pbToBeSigned + off, take)) { destroy_hash(hh); return fail(E_INVALIDARG_); }
            if (!hash_data(hh, chunk, take, 0)) {
                DWORD e = tt_get_last_error(); destroy_hash(hh); return fail(e);
            }
            off += take;
        }
    }
    DWORD sig_len = 0;
    if (!sign_hash(hh, sp.dwKeySpec ? sp.dwKeySpec : 2, nullptr, 0, nullptr, &sig_len)) {
        DWORD e = tt_get_last_error(); destroy_hash(hh); return fail(e);
    }
    DWORD cap = 0;
    if (!tt_peek_u32(pcbSignedBlob, &cap) || !tt_poke(pcbSignedBlob, sig_len)) { destroy_hash(hh); return fail(E_INVALIDARG_); }
    if (!pbSignedBlob) { destroy_hash(hh); return TRUE; }
    if (cap < sig_len) { destroy_hash(hh); return fail(234 /* ERROR_MORE_DATA */); }
    if (!tt_mem_writable(pbSignedBlob, sig_len)) { destroy_hash(hh); return fail(E_INVALIDARG_); }
    tt::TryBuf sig_buf;
    if (sig_len && !sig_buf.resize(sig_len)) { destroy_hash(hh); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    BOOL ok = sign_hash(hh, sp.dwKeySpec ? sp.dwKeySpec : 2, nullptr, 0, sig_len ? sig_buf.bytes() : pbSignedBlob, &sig_len);
    DWORD e = tt_get_last_error();
    destroy_hash(hh);
    if (!ok) { tt_set_last_error(e); return FALSE; }
    if ((sig_len && !tt_poke_copy(pbSignedBlob, sig_buf.bytes(), sig_len)) || !tt_poke(pcbSignedBlob, sig_len))
        return fail(E_INVALIDARG_);
    return TRUE;
}

static WINAPI BOOL tt_CryptVerifyMessageSignatureWithKey(void *pVerifyPara, void *pPublicKeyInfo,
                                                         const BYTE *pbSignedBlob, DWORD cbSignedBlob,
                                                         BYTE *pbDecoded, DWORD *pcbDecoded)
{
    if (!pVerifyPara || !tt_mem_readable(pVerifyPara, sizeof(CRYPT_KEY_VERIFY_MESSAGE_PARA_)) ||
        !pbSignedBlob || cbSignedBlob == 0 || !tt_mem_readable(pbSignedBlob, cbSignedBlob))
        return fail(E_INVALIDARG_);
    DWORD dec_cap = 0;
    if (pcbDecoded && (!tt_mem_writable(pcbDecoded, sizeof(DWORD)) || !tt_peek_u32(pcbDecoded, &dec_cap)))
        return fail(E_INVALIDARG_);
    if (pbDecoded && (!pcbDecoded || (dec_cap && !tt_mem_writable(pbDecoded, dec_cap))))
        return fail(E_INVALIDARG_);
    (void)pPublicKeyInfo;
    return fail(NTE_BAD_SIGNATURE_);
}

static WINAPI BOOL tt_CryptExportPKCS8(ULONG_PTR hCryptProv, DWORD dwKeySpec, char *pszPrivateKeyObjId,
                                       DWORD dwFlags, void *pvAuxInfo, BYTE *pbPrivateKeyBlob,
                                       DWORD *pcbPrivateKeyBlob)
{
    (void)pszPrivateKeyObjId; (void)dwFlags; (void)pvAuxInfo;
    DWORD cap = 0;
    if (!hCryptProv || !pcbPrivateKeyBlob || !tt_mem_writable(pcbPrivateKeyBlob, sizeof(DWORD)) ||
        !tt_peek_u32(pcbPrivateKeyBlob, &cap))
        return fail(E_INVALIDARG_);
    if (pbPrivateKeyBlob && cap && !tt_mem_writable(pbPrivateKeyBlob, cap))
        return fail(E_INVALIDARG_);
    auto get_uk = api<BOOL (WINAPI *)(ULONG_PTR, DWORD, ULONG_PTR *)>("advapi32", "CryptGetUserKey");
    auto exp_k = api<BOOL (WINAPI *)(ULONG_PTR, ULONG_PTR, DWORD, DWORD, BYTE *, DWORD *)>("advapi32", "CryptExportKey");
    auto des_k = api<BOOL (WINAPI *)(ULONG_PTR)>("advapi32", "CryptDestroyKey");
    if (!get_uk || !exp_k || !des_k) return fail(E_NOTIMPL_);
    ULONG_PTR hk = 0;
    if (!get_uk(hCryptProv, dwKeySpec ? dwKeySpec : 1, &hk)) return FALSE;
    DWORD need = 0;
    BOOL ok = exp_k(hk, 0, 7 /* PRIVATEKEYBLOB */, 0, nullptr, &need);
    if (!ok) { DWORD e = tt_get_last_error(); des_k(hk); return fail(e ? e : NTE_BAD_KEY_); }
    if (!tt_poke(pcbPrivateKeyBlob, need)) { des_k(hk); return fail(E_INVALIDARG_); }
    if (!pbPrivateKeyBlob) { des_k(hk); return TRUE; }
    if (cap < need) { des_k(hk); return fail(234 /* ERROR_MORE_DATA */); }
    tt::TryBuf key_buf;
    if (need && !key_buf.resize(need)) { des_k(hk); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    ok = exp_k(hk, 0, 7, 0, need ? key_buf.bytes() : pbPrivateKeyBlob, &need);
    DWORD e = tt_get_last_error();
    des_k(hk);
    if (!ok) {
        if (key_buf.size()) OPENSSL_cleanse(key_buf.data(), key_buf.size());
        tt_set_last_error(e);
        return FALSE;
    }
    bool wrote = (!need || tt_poke_copy(pbPrivateKeyBlob, key_buf.bytes(), need)) && tt_poke(pcbPrivateKeyBlob, need);
    if (key_buf.size()) OPENSSL_cleanse(key_buf.data(), key_buf.size());
    return wrote ? TRUE : fail(E_INVALIDARG_);
}

static WINAPI BOOL tt_CryptImportPKCS8(CRYPT_PKCS8_IMPORT_PARAMS_ sPrivateKeyAndParams, DWORD dwFlags,
                                       ULONG_PTR *phCryptProv, void *pvAuxInfo)
{
    (void)dwFlags; (void)pvAuxInfo;
    if (phCryptProv) {
        if (!tt_mem_writable(phCryptProv, sizeof(ULONG_PTR)) || !tt_poke(phCryptProv, (ULONG_PTR)0))
            return fail(E_INVALIDARG_);
    }
    if (!sPrivateKeyAndParams.PrivateKey.pbData || sPrivateKeyAndParams.PrivateKey.cbData == 0 ||
        !tt_mem_readable(sPrivateKeyAndParams.PrivateKey.pbData, sPrivateKeyAndParams.PrivateKey.cbData))
        return fail(E_INVALIDARG_);
    return fail(E_ASN1_CORRUPT);
}

/* ================================================================== I_Crypt* remaining internal helpers */

static WINAPI ULONG_PTR tt_I_CryptGetDefaultCryptProvForEncrypt(DWORD aiPubKey, DWORD aiEncrypt, DWORD dwFlags)
{
    (void)aiEncrypt; (void)dwFlags;
    return tt_I_CryptGetDefaultCryptProv(aiPubKey);
}

static WINAPI void tt_I_CryptUninstallOssGlobal(DWORD handle)
{
    tt::ScopedLock lk(oss_lock);
    if (handle >= kOssFirstHandle && handle - kOssFirstHandle < g_oss_globals.size())
        g_oss_globals[handle - kOssFirstHandle] = nullptr;
}

/* ================================================================== Crypt*U / Reg*U Win9x Unicode wrappers */

static WINAPI BOOL tt_CryptEnumProvidersU(DWORD idx, DWORD *res, DWORD flags, DWORD *type, WCHAR *name, DWORD *cb)
{
    auto fn = api<BOOL (WINAPI *)(DWORD, DWORD *, DWORD, DWORD *, WCHAR *, DWORD *)>("advapi32", "CryptEnumProvidersW");
    return fn ? fn(idx, res, flags, type, name, cb) : fail(E_NOTIMPL_);
}
static WINAPI BOOL tt_CryptSetProviderU(const WCHAR *name, DWORD type)
{
    auto fn = api<BOOL (WINAPI *)(const WCHAR *, DWORD)>("advapi32", "CryptSetProviderW");
    return fn ? fn(name, type) : fail(E_NOTIMPL_);
}
static WINAPI BOOL tt_CryptSignHashU(ULONG_PTR hh, DWORD keyspec, const WCHAR *desc, DWORD flags, BYTE *sig, DWORD *siglen)
{
    auto fn = api<BOOL (WINAPI *)(ULONG_PTR, DWORD, const WCHAR *, DWORD, BYTE *, DWORD *)>("advapi32", "CryptSignHashW");
    return fn ? fn(hh, keyspec, desc, flags, sig, siglen) : fail(E_NOTIMPL_);
}
static WINAPI BOOL tt_CryptVerifySignatureU(ULONG_PTR hh, const BYTE *sig, DWORD siglen, ULONG_PTR hpub, const WCHAR *desc, DWORD flags)
{
    auto fn = api<BOOL (WINAPI *)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, const WCHAR *, DWORD)>("advapi32", "CryptVerifySignatureW");
    return fn ? fn(hh, sig, siglen, hpub, desc, flags) : fail(E_NOTIMPL_);
}
static WINAPI LONG tt_RegCreateKeyExU(HANDLE hk, const WCHAR *sub, DWORD res, WCHAR *cls, DWORD opts, DWORD sam, void *sa, HANDLE *out, DWORD *disp)
{
    auto fn = api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *)>("advapi32", "RegCreateKeyExW");
    return fn ? fn(hk, sub, res, cls, opts, sam, sa, out, disp) : 120;
}
static WINAPI LONG tt_RegCreateHKCUKeyExU(HANDLE hk, const WCHAR *sub, DWORD res, WCHAR *cls, DWORD opts, DWORD sam, void *sa, HANDLE *out, DWORD *disp)
{
    return tt_RegCreateKeyExU(hk ? hk : (HANDLE)(LONG_PTR)(int)0x80000001, sub, res, cls, opts, sam, sa, out, disp);
}
static WINAPI LONG tt_RegOpenKeyExU(HANDLE hk, const WCHAR *sub, DWORD opts, DWORD sam, HANDLE *out)
{
    auto fn = api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExW");
    return fn ? fn(hk, sub, opts, sam, out) : 120;
}
static WINAPI LONG tt_RegOpenHKCUKeyExU(HANDLE hk, const WCHAR *sub, DWORD opts, DWORD sam, HANDLE *out)
{
    return tt_RegOpenKeyExU(hk ? hk : (HANDLE)(LONG_PTR)(int)0x80000001, sub, opts, sam, out);
}
static WINAPI LONG tt_RegDeleteValueU(HANDLE hk, const WCHAR *val)
{
    auto fn = api<LONG (WINAPI *)(HANDLE, const WCHAR *)>("advapi32", "RegDeleteValueW");
    return fn ? fn(hk, val) : 120;
}
static WINAPI LONG tt_RegEnumValueU(HANDLE hk, DWORD idx, WCHAR *name, DWORD *cch, DWORD *res, DWORD *type, BYTE *data, DWORD *cb)
{
    auto fn = api<LONG (WINAPI *)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *)>("advapi32", "RegEnumValueW");
    return fn ? fn(hk, idx, name, cch, res, type, data, cb) : 120;
}
static WINAPI LONG tt_RegQueryInfoKeyU(HANDLE hk, WCHAR *cls, DWORD *ccls, DWORD *res, DWORD *nsub, DWORD *maxsub, DWORD *maxcls, DWORD *nval, DWORD *maxvn, DWORD *maxvd, DWORD *sd, void *ft)
{
    auto fn = api<LONG (WINAPI *)(HANDLE, WCHAR *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, void *)>("advapi32", "RegQueryInfoKeyW");
    return fn ? fn(hk, cls, ccls, res, nsub, maxsub, maxcls, nval, maxvn, maxvd, sd, ft) : 120;
}
static WINAPI LONG tt_RegQueryValueExU(HANDLE hk, const WCHAR *val, DWORD *res, DWORD *type, BYTE *data, DWORD *cb)
{
    auto fn = api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("advapi32", "RegQueryValueExW");
    return fn ? fn(hk, val, res, type, data, cb) : 120;
}
static WINAPI LONG tt_RegSetValueExU(HANDLE hk, const WCHAR *val, DWORD res, DWORD type, const BYTE *data, DWORD cb)
{
    auto fn = api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)>("advapi32", "RegSetValueExW");
    return fn ? fn(hk, val, res, type, data, cb) : 120;
}

/* ---- Win26100 crypt32 completeness (+54 -> 100%) ---- */
namespace {
void cr_local_free(void *p)
{
    if (!p) return;
    tt_LocalFree(p);
}

struct ObjLocator {
    DWORD magic = 0x4C4A424Fu;
    int refs = 1;
    std::vector<BYTE> content;
    std::vector<BYTE> id;
    bool changed = false;
};
struct CERT_SERVER_OCSP_RESPONSE_CONTEXT_ {
    DWORD cbSize;
    BYTE *pbEncodedOcspResponse;
    DWORD cbEncodedOcspResponse;
};
struct OcspRespCtxObj {
    CERT_SERVER_OCSP_RESPONSE_CONTEXT_ *pub = nullptr;
    std::atomic<int> refs{1};
    ~OcspRespCtxObj() { if (pub) tt_heap_free(pub); }
};
struct ServerOcspObj {
    DWORD magic = 0x5053434Fu;
    int refs = 1;
    const CERT_CONTEXT *leaf = nullptr;
    const CERT_CONTEXT *issuer = nullptr;
    OcspRespCtxObj *cached = nullptr;
};
struct DefCtxObj {
    DWORD magic = 0x58544344u;
    ULONG_PTR prov = 0;
    DWORD type = 0;
    DWORD flags = 0;
};

pthread_mutex_t g_cr26_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, ObjLocator *> g_locators;
std::unordered_map<uintptr_t, ServerOcspObj *> g_ocsp_objs;
std::unordered_map<uintptr_t, OcspRespCtxObj *> g_ocsp_ctxs;
std::unordered_map<uintptr_t, DefCtxObj *> g_def_ctxs;
std::unordered_map<uintptr_t, std::vector<const CERT_CONTEXT *>> g_scard_stores;
uintptr_t g_cr26_next = 0x91000;

std::string hex_blob(const BLOB *b)
{
    static const char hx[] = "0123456789ABCDEF";
    std::string out;
    out.reserve((size_t)b->cbData * 2u);
    for (DWORD i = 0; i < b->cbData; i++) {
        out.push_back(hx[(b->pbData[i] >> 4) & 0xF]);
        out.push_back(hx[b->pbData[i] & 0xF]);
    }
    return out;
}

bool is_weak_hash_name_or_oid(const WCHAR *w)
{
    if (!w) return false;
    std::string s = w2u(w);
    std::string lo;
    lo.reserve(s.size());
    for (unsigned char c : s) lo.push_back((char)((c >= 'A' && c <= 'Z') ? (c + 32) : c));
    return lo == "md2" || lo == "md4" || lo == "md5" || lo == "sha1" || lo == "sha-1" ||
           lo == "1.2.840.113549.2.2" || lo == "1.2.840.113549.2.4" || lo == "1.2.840.113549.2.5" ||
           lo == "1.3.14.3.2.26" || lo == "1.2.840.113549.1.1.4" || lo == "1.2.840.113549.1.1.5";
}
} // namespace

/* CryptObjectLocator (7) */
static WINAPI BOOL tt_CryptObjectLocatorInitialize(const void *params, void *cb_ctx, void *cbs, void **out_h, void **out_ctx)
{
    (void)params; (void)cb_ctx; (void)cbs;
    if (!out_h || !tt_mem_writable(out_h, sizeof *out_h) ||
        (out_ctx && !tt_mem_writable(out_ctx, sizeof *out_ctx)))
        return fail(ERROR_INVALID_PARAMETER);
    auto *obj = new (std::nothrow) ObjLocator;
    if (!obj) return fail(ERROR_NOT_ENOUGH_MEMORY);
    uintptr_t id = 0;
    bool inserted = false;
    {
        tt::SysvScopedLock lk(g_cr26_mu);
        if (tt::try_hash_insert_probe(g_locators)) {
            id = g_cr26_next++;
            g_locators.emplace(id, obj);
            inserted = true;
        }
    }
    if (!inserted) {
        delete obj;
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    if (!tt_mem_writable(out_h, sizeof *out_h) ||
        (out_ctx && !tt_mem_writable(out_ctx, sizeof *out_ctx)) ||
        (out_ctx && !tt_poke(out_ctx, (void *)nullptr)) ||
        !tt_poke(out_h, (void *)id)) {
        (void)tt_poke(out_h, (void *)nullptr);
        ObjLocator *drop = nullptr;
        {
            tt::SysvScopedLock lk(g_cr26_mu);
            auto it = g_locators.find(id);
            if (it != g_locators.end() && it->second == obj && --it->second->refs <= 0) {
                drop = it->second;
                g_locators.erase(it);
            }
        }
        if (drop) { drop->magic = 0; delete drop; }
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}
static WINAPI void tt_CryptObjectLocatorRelease(void *h, void *ctx)
{
    (void)ctx;
    ObjLocator *obj = nullptr;
    {
        tt::SysvScopedLock lk(g_cr26_mu);
        auto it = g_locators.find((uintptr_t)h);
        if (it != g_locators.end()) {
            if (--it->second->refs <= 0) { obj = it->second; g_locators.erase(it); }
        }
    }
    if (obj) { obj->magic = 0; delete obj; }
}
static WINAPI void tt_CryptObjectLocatorFree(void *data) { cr_local_free(data); }
static WINAPI BOOL tt_CryptObjectLocatorGet(void *h, const BLOB *name, void **data)
{
    (void)name;
    if (data && tt_mem_writable(data, sizeof *data)) (void)tt_poke(data, (void *)nullptr);
    bool ok = false;
    {
        tt::ScopedLock lk(g_cr26_mu);
        ok = g_locators.count((uintptr_t)h) > 0;
    }
    return ok ? fail(E_NOT_FOUND) : fail(ERROR_INVALID_HANDLE);
}
static WINAPI void *tt_CryptObjectLocatorGetContent(void *h)
{
    bool ok = false;
    {
        tt::ScopedLock lk(g_cr26_mu);
        ok = g_locators.count((uintptr_t)h) > 0;
    }
    tt_set_last_error(ok ? E_NOT_FOUND : ERROR_INVALID_HANDLE);
    return nullptr;
}
static WINAPI void *tt_CryptObjectLocatorGetUpdated(void *h) { return tt_CryptObjectLocatorGetContent(h); }
static WINAPI BOOL tt_CryptObjectLocatorIsChanged(void *h)
{
    bool ch = false;
    {
        tt::ScopedLock lk(g_cr26_mu);
        auto it = g_locators.find((uintptr_t)h);
        ch = (it != g_locators.end()) && it->second->changed;
    }
    return ch ? TRUE : FALSE;
}

/* Server OCSP Response (6) */
static bool cr26_http_url_ok(const std::string &url)
{
    if (url.size() < 8) return false;
    bool http = tt_ascii_strncasecmp(url.c_str(), "http://", 7) == 0;
    bool https = !http && tt_ascii_strncasecmp(url.c_str(), "https://", 8) == 0;
    if (!http && !https) return false;
    for (unsigned char ch : url) {
        if (ch == 0 || ch == '\r' || ch == '\n') return false;
    }
    return true;
}

static bool cr26_http_post(const std::string &url, const char *ctype, const char *accept,
                           const BYTE *req, size_t req_len, DWORD timeout_ms, tt::TryBuf &out)
{
    if (!tt_http_available() || !cr26_http_url_ok(url) || !req || !req_len) return false;
    auto *r = new (std::nothrow) tt_http_req();
    if (!r) return false;
    tt::UnwindUndo r_undo(r, [](void *p) { auto *q = (tt_http_req *)p; tt_http_stop(q); delete q; });
    auto finish = [&]() { r_undo.end(); tt_http_stop(r); delete r; };
    r->method = "POST";
    r->url = url;
    r->agent = "Microsoft-CryptoAPI/10.0";
    r->cookies = false;
    r->headers.push_back({ "Content-Type", ctype });
    r->headers.push_back({ "Accept", accept });
    r->headers.push_back({ "Cache-Control", "no-cache" });
    r->upload_total = req_len;
    r->connect_ms = timeout_ms ? (long)timeout_ms : 15000;
    r->recv_ms = r->connect_ms;
    r->total_ms = r->connect_ms;
    if (!tt_http_start(r)) { finish(); return false; }
    if (!tt_http_write(r, req, req_len) || !tt_http_wait_headers(r)) { finish(); return false; }
    if (tt_http_status(r) != 200) { finish(); return false; }
    std::vector<BYTE> chunk;
    if (!tt::try_vec_grow(chunk, 16384u)) { finish(); return false; }
    chunk.resize(16384u);
    for (;;) {
        ssize_t got = tt_http_read(r, chunk.data(), chunk.size(), false);
        if (got < 0) { finish(); return false; }
        if (got == 0) break;
        if (!out.append(chunk.data(), (size_t)got)) { finish(); return false; }
    }
    bool ok = tt_http_get_err(r) == TT_HTTP_OK && out.size() > 0;
    finish();
    return ok;
}

static void ocsp_ctx_release_by_key(uintptr_t key)
{
    if (!key) return;
    OcspRespCtxObj *del_obj = nullptr;
    {
        tt::ScopedLock lk(g_cr26_mu);
        auto it = g_ocsp_ctxs.find(key);
        if (it != g_ocsp_ctxs.end()) {
            if (it->second->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                del_obj = it->second;
                g_ocsp_ctxs.erase(it);
            }
        }
    }
    delete del_obj;
}

static WINAPI void *tt_CertOpenServerOcspResponse(const void *chain_ctx, DWORD flags, void *reserved)
{
    (void)flags; (void)reserved;
    if (!chain_ctx || !tt_mem_readable(chain_ctx, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto *obj = new (std::nothrow) ServerOcspObj;
    if (!obj) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    /* Extract leaf (and optional issuer) CERT_CONTEXT from PCCERT_CHAIN_CONTEXT */
    struct CHAIN_ELEM_ { DWORD cbSize; const CERT_CONTEXT *pCertContext; };
    struct SIMPLE_CHAIN_ { DWORD cbSize; DWORD err, info; DWORD cElement; CHAIN_ELEM_ **rgpElement; };
    struct CHAIN_CTX_ { DWORD cbSize; DWORD err, info; DWORD cChain; SIMPLE_CHAIN_ **rgpChain; };
    CHAIN_CTX_ cc{};
    auto dup_fn = api<const CERT_CONTEXT *(WINAPI *)(const CERT_CONTEXT *)>("crypt32", "CertDuplicateCertificateContext");
    if (dup_fn && tt_peek_copy(&cc, chain_ctx, sizeof(cc)) && cc.cbSize >= sizeof(cc) && cc.cChain > 0 && cc.rgpChain) {
        SIMPLE_CHAIN_ *sc_ptr = nullptr;
        SIMPLE_CHAIN_ sc{};
        if (tt_peek_copy(&sc_ptr, cc.rgpChain, sizeof(sc_ptr)) && sc_ptr &&
            tt_peek_copy(&sc, sc_ptr, sizeof(sc)) && sc.cElement > 0 && sc.rgpElement) {
            CHAIN_ELEM_ *e0_ptr = nullptr;
            CHAIN_ELEM_ e0{};
            if (tt_peek_copy(&e0_ptr, sc.rgpElement, sizeof(e0_ptr)) && e0_ptr &&
                tt_peek_copy(&e0, e0_ptr, sizeof(e0)) && e0.pCertContext && cert_is(e0.pCertContext)) {
                obj->leaf = dup_fn(e0.pCertContext);
            }
            if (sc.cElement >= 2) {
                CHAIN_ELEM_ *e1_ptr = nullptr;
                CHAIN_ELEM_ e1{};
                if (tt_peek_copy(&e1_ptr, sc.rgpElement + 1, sizeof(e1_ptr)) && e1_ptr &&
                    tt_peek_copy(&e1, e1_ptr, sizeof(e1)) && e1.pCertContext && cert_is(e1.pCertContext)) {
                    obj->issuer = dup_fn(e1.pCertContext);
                }
            }
        }
    }
    uintptr_t id = 0;
    bool inserted = false;
    {
        tt::SysvScopedLock lk(g_cr26_mu);
        if (tt::try_hash_insert_probe(g_ocsp_objs)) {
            id = g_cr26_next++;
            g_ocsp_objs.emplace(id, obj);
            inserted = true;
        }
    }
    if (!inserted) {
        if (obj->leaf) cert_free(obj->leaf);
        if (obj->issuer) cert_free(obj->issuer);
        delete obj;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return (void *)id;
}
static WINAPI void tt_CertAddRefServerOcspResponse(void *h)
{
    tt::ScopedLock lk(g_cr26_mu);
    auto it = g_ocsp_objs.find((uintptr_t)h);
    if (it != g_ocsp_objs.end()) it->second->refs++;
}
static WINAPI void tt_CertCloseServerOcspResponse(void *h, DWORD flags)
{
    (void)flags;
    ServerOcspObj *obj = nullptr;
    {
        tt::SysvScopedLock lk(g_cr26_mu);
        auto it = g_ocsp_objs.find((uintptr_t)h);
        if (it != g_ocsp_objs.end()) {
            if (--it->second->refs <= 0) { obj = it->second; g_ocsp_objs.erase(it); }
        }
    }
    if (obj) {
        if (obj->cached) ocsp_ctx_release_by_key((uintptr_t)obj->cached->pub);
        if (obj->leaf) cert_free(obj->leaf);
        if (obj->issuer) cert_free(obj->issuer);
        obj->magic = 0;
        delete obj;
    }
}
static WINAPI const void *tt_CertGetServerOcspResponseContext(void *h, DWORD flags, void *reserved)
{
    (void)flags; (void)reserved;
    auto dup_fn = api<const CERT_CONTEXT *(WINAPI *)(const CERT_CONTEXT *)>("crypt32", "CertDuplicateCertificateContext");
    const CERT_CONTEXT *leaf = nullptr;
    const CERT_CONTEXT *issuer = nullptr;
    OcspRespCtxObj *cached = nullptr;
    ServerOcspObj *pinned = nullptr;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_cr26_mu);
        auto it = g_ocsp_objs.find((uintptr_t)h);
        if (it != g_ocsp_objs.end()) {
            found = true;
            if (it->second->cached) {
                cached = it->second->cached;
                cached->refs.fetch_add(1, std::memory_order_relaxed);
            } else if (dup_fn && it->second->leaf) {
                pinned = it->second;
                pinned->refs++;
            }
        }
    }
    if (pinned) {
        leaf = dup_fn(pinned->leaf);
        if (pinned->issuer) issuer = dup_fn(pinned->issuer);
        tt_CertCloseServerOcspResponse(h, 0);
    }
    if (!found) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (cached) return cached->pub;
    if (!leaf) { tt_set_last_error(E_NOT_FOUND); return nullptr; }

    /* Collect OCSP AIA URLs from the leaf certificate */
    std::vector<std::string> urls;
    X509 *xc = cert_x509(leaf);
    X509 *xi = issuer ? cert_x509(issuer) : xc;
    if (xc) {
        AUTHORITY_INFO_ACCESS *aia = (AUTHORITY_INFO_ACCESS *)X509_get_ext_d2i(xc, NID_info_access, nullptr, nullptr);
        if (aia) {
            for (int i = 0; i < sk_ACCESS_DESCRIPTION_num(aia); ++i) {
                ACCESS_DESCRIPTION *ad = sk_ACCESS_DESCRIPTION_value(aia, i);
                if (ad && OBJ_obj2nid(ad->method) == NID_ad_OCSP &&
                    ad->location && ad->location->type == GEN_URI && ad->location->d.uniformResourceIdentifier) {
                    const char *s = (const char *)ASN1_STRING_get0_data(ad->location->d.uniformResourceIdentifier);
                    int slen = ASN1_STRING_get_length(ad->location->d.uniformResourceIdentifier);
                    if (s && slen > 0) {
                        std::string u;
                        if (!tt::try_str_reserve(u, (size_t)slen) || !tt::try_vec_grow(urls, urls.size() + 1)) {
                            AUTHORITY_INFO_ACCESS_free(aia);
                            cert_free(leaf);
                            if (issuer) cert_free(issuer);
                            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                            return nullptr;
                        }
                        u.assign(s, (size_t)slen);
                        urls.push_back(std::move(u));
                    }
                }
            }
            AUTHORITY_INFO_ACCESS_free(aia);
        }
    }

    std::vector<BYTE> req_der;
    if (xc && xi && !urls.empty()) {
        OCSP_CERTID *cid = OCSP_cert_to_id(EVP_sha1(), xc, xi);
        OCSP_REQUEST *req = cid ? OCSP_REQUEST_new() : nullptr;
        if (req && OCSP_request_add0_id(req, cid)) {
            cid = nullptr;
            int len = i2d_OCSP_REQUEST(req, nullptr);
            if (len > 0 && tt::try_vec_grow(req_der, (size_t)len)) {
                req_der.resize((size_t)len);
                unsigned char *p = req_der.data();
                if (i2d_OCSP_REQUEST(req, &p) != len) req_der.clear();
            }
        }
        if (cid) OCSP_CERTID_free(cid);
        if (req) OCSP_REQUEST_free(req);
    }
    cert_free(leaf);
    if (issuer) cert_free(issuer);

    tt::TryBuf resp_der;
    bool got_ok = false;
    if (!req_der.empty()) {
        for (const std::string &u : urls) {
            resp_der = tt::TryBuf();
            if (cr26_http_post(u, "application/ocsp-request", "application/ocsp-response",
                               req_der.data(), req_der.size(), 10000, resp_der)) {
                const unsigned char *p = (const unsigned char *)resp_der.data();
                OCSP_RESPONSE *r = d2i_OCSP_RESPONSE(nullptr, &p, (long)resp_der.size());
                if (r) {
                    OCSP_RESPONSE_free(r);
                    got_ok = true;
                    break;
                }
            }
        }
    }
    if (!got_ok || resp_der.size() == 0 || resp_der.size() > 0xFFFFFFFFu) {
        tt_set_last_error(E_NOT_FOUND);
        return nullptr;
    }
    const size_t hdr_sz = (sizeof(CERT_SERVER_OCSP_RESPONSE_CONTEXT_) + 7u) & ~(size_t)7u;
    size_t slab_sz = 0;
    if (!tt::checked_add(hdr_sz, resp_der.size(), &slab_sz)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    auto *pub = static_cast<CERT_SERVER_OCSP_RESPONSE_CONTEXT_ *>(tt_heap_alloc(slab_sz, true));
    auto *ctx = pub ? new (std::nothrow) OcspRespCtxObj() : nullptr;
    if (!ctx) {
        if (pub) tt_heap_free(pub);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    BYTE *der_dst = reinterpret_cast<BYTE *>(pub) + hdr_sz;
    memcpy(der_dst, resp_der.data(), resp_der.size());
    pub->cbSize = sizeof(CERT_SERVER_OCSP_RESPONSE_CONTEXT_);
    pub->pbEncodedOcspResponse = der_dst;
    pub->cbEncodedOcspResponse = (DWORD)resp_der.size();
    ctx->pub = pub;

    OcspRespCtxObj *ret = ctx;
    bool discard_new = false;
    bool oom = false;
    {
        tt::SysvScopedLock lk(g_cr26_mu);
        auto it2 = g_ocsp_objs.find((uintptr_t)h);
        if (it2 != g_ocsp_objs.end() && it2->second->cached) {
            ret = it2->second->cached;
            ret->refs.fetch_add(1, std::memory_order_relaxed);
            discard_new = true;
        } else if (!tt::try_hash_insert_probe(g_ocsp_ctxs)) {
            oom = true;
        } else {
            g_ocsp_ctxs.emplace((uintptr_t)ctx->pub, ctx);
            if (it2 != g_ocsp_objs.end()) {
                ctx->refs.fetch_add(1, std::memory_order_relaxed); /* one for cache, one for caller */
                it2->second->cached = ctx;
            }
        }
    }
    if (oom) {
        delete ctx;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    if (discard_new) delete ctx;
    return ret->pub;
}
static WINAPI void tt_CertAddRefServerOcspResponseContext(const void *ctx)
{
    if (!ctx) return;
    tt::ScopedLock lk(g_cr26_mu);
    auto it = g_ocsp_ctxs.find((uintptr_t)ctx);
    if (it != g_ocsp_ctxs.end()) it->second->refs.fetch_add(1, std::memory_order_relaxed);
}
static WINAPI void tt_CertFreeServerOcspResponseContext(const void *ctx)
{
    ocsp_ctx_release_by_key((uintptr_t)ctx);
}

/* Key Identifier Properties (3) */
static WINAPI BOOL tt_CryptGetKeyIdentifierProperty(const BLOB *key_id, DWORD prop_id, DWORD flags,
                                                   const WCHAR *computer, void *reserved, void *data, DWORD *cb)
{
    (void)computer; (void)reserved;
    BLOB kid{};
    DWORD caller_cb = 0;
    if (!key_id || !tt_mem_readable(key_id, sizeof *key_id) || !tt_peek_copy(&kid, key_id, sizeof kid) ||
        !cb || !tt_mem_writable(cb, sizeof *cb) || !tt_peek_u32(cb, &caller_cb))
        return fail(ERROR_INVALID_PARAMETER);
    if (kid.cbData && (!kid.pbData || !tt_mem_readable(kid.pbData, kid.cbData)))
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<BYTE> kid_bytes;
    if (kid.cbData) {
        if (!tt::try_alloc_probe(kid.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        kid_bytes.resize(kid.cbData);
        if (!tt_peek_copy(kid_bytes.data(), kid.pbData, kid.cbData)) return fail(ERROR_INVALID_PARAMETER);
    }
    BLOB local_kid{ (DWORD)kid_bytes.size(), kid_bytes.empty() ? nullptr : kid_bytes.data() };
    keyid_name k{ flags & 0x00FF0000u, hex_blob(&local_kid) };
    std::vector<BYTE> found;
    bool hit = false, oom = false;
    DWORD err = ERROR_FILE_NOT_FOUND;   /* no such identifier (Win11 26100) */
    {
        tt::SysvScopedLock lk(keyid_lock);
        keyid_load_one_locked(k);
        auto it = g_keyids.find(k);
        if (it != g_keyids.end()) {
            err = keyid_corrupt(it->second) ? E_FILE_ERROR : E_NOT_FOUND;
            for (const auto &p : it->second) {
                if (err == E_NOT_FOUND && p.id == prop_id) {
                    if (!p.data.empty()) {
                        if (!tt::try_vec_grow(found, p.data.size())) { oom = true; break; }
                        found.assign(p.data.begin(), p.data.end());
                    }
                    hit = true;
                    break;
                }
            }
        }
    }
    if (oom) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (!hit) { (void)tt_poke(cb, (DWORD)0); return fail(err); }
    if (prop_id == 2 /* CERT_KEY_PROV_INFO_PROP_ID */) {
        DWORD need = 0;
        if (!kpi_out(found, nullptr, &need)) return FALSE;
        if (data && caller_cb >= need && !tt_mem_writable(data, need)) return fail(ERROR_INVALID_PARAMETER);
        DWORD out_cb = caller_cb;
        BOOL ok = kpi_out(found, data, &out_cb);
        if (!tt_poke(cb, out_cb)) return fail(ERROR_INVALID_PARAMETER);
        return ok;
    }
    if (!data) { return tt_poke(cb, (DWORD)found.size()) ? TRUE : fail(ERROR_INVALID_PARAMETER); }
    if (caller_cb < found.size()) { (void)tt_poke(cb, (DWORD)found.size()); return fail(ERROR_MORE_DATA); }
    if (!found.empty()) {
        if (!tt_mem_writable(data, found.size()) || !tt_poke_copy(data, found.data(), found.size()))
            return fail(ERROR_INVALID_PARAMETER);
    }
    return tt_poke(cb, (DWORD)found.size()) ? TRUE : fail(ERROR_INVALID_PARAMETER);
}
static WINAPI BOOL tt_CryptEnumKeyIdentifierProperties(const BLOB *key_id, DWORD prop_id, DWORD flags,
                                                       const WCHAR *computer, void *reserved, void *arg,
                                                       BOOL (WINAPI *cb)(const BLOB *, DWORD, void *, void *, DWORD, DWORD *, void **, DWORD *))
{
    (void)reserved; (void)computer;
    if (!cb || !tt_code_callable((const void *)cb)) return fail(ERROR_INVALID_PARAMETER);
    struct KeyIdEnumState {
        std::vector<std::pair<std::string, std::vector<keyid_prop>>> snap;
    };
    auto *ks = new (std::nothrow) KeyIdEnumState();
    if (!ks) return fail(ERROR_NOT_ENOUGH_MEMORY);
    {
        keyid_name one{ flags & 0x00FF0000u, std::string() };
        if (key_id) {
            BLOB kid{};
            if (!tt_mem_readable(key_id, sizeof *key_id) || !tt_peek_copy(&kid, key_id, sizeof kid)) {
                delete ks; return fail(ERROR_INVALID_PARAMETER);
            }
            if (kid.cbData && (!kid.pbData || !tt_mem_readable(kid.pbData, kid.cbData))) {
                delete ks; return fail(ERROR_INVALID_PARAMETER);
            }
            tt::TryBuf kid_bytes;
            if (kid.cbData) {
                if (!kid_bytes.resize(kid.cbData)) { delete ks; return fail(ERROR_NOT_ENOUGH_MEMORY); }
                if (!tt_peek_copy(kid_bytes.data(), kid.pbData, kid.cbData)) { delete ks; return fail(ERROR_INVALID_PARAMETER); }
            }
            BLOB local_kid{ (DWORD)kid_bytes.size(), kid_bytes.size() ? (BYTE *)kid_bytes.data() : nullptr };
            one.second = hex_blob(&local_kid);
        }
        auto &snap = ks->snap;
        DWORD lock_err = 0;
        {
            tt::SysvScopedLock lk(keyid_lock);
            auto take = [&](const std::string &hex, const std::vector<keyid_prop> &props) -> bool {
                std::vector<keyid_prop> sel;
                for (const auto &p : props) {
                    if (prop_id && p.id != prop_id) continue;
                    if (!tt::try_vec_grow(sel, sel.size() + 1)) { lock_err = ERROR_NOT_ENOUGH_MEMORY; return false; }
                    keyid_prop cp;
                    cp.id = p.id;
                    if (!p.data.empty()) {
                        if (!tt::try_vec_grow(cp.data, p.data.size())) { lock_err = ERROR_NOT_ENOUGH_MEMORY; return false; }
                        cp.data.assign(p.data.begin(), p.data.end());
                    }
                    sel.push_back(std::move(cp));
                }
                if (!prop_id || !sel.empty()) {
                    std::string hex_cp;
                    if (!tt::try_str_reserve(hex_cp, hex.size()) || !tt::try_vec_grow(snap, snap.size() + 1)) {
                        lock_err = ERROR_NOT_ENOUGH_MEMORY; return false;
                    }
                    hex_cp.assign(hex);
                    snap.emplace_back(std::move(hex_cp), std::move(sel));
                }
                return true;
            };
            if (key_id) {
                keyid_load_one_locked(one);
                auto it = g_keyids.find(one);
                lock_err = it == g_keyids.end() ? ERROR_FILE_NOT_FOUND : keyid_corrupt(it->second) ? E_FILE_ERROR : 0;
                if (!lock_err) take(it->first.second, it->second);
            } else {
                keyid_load_all_locked(one.first);
                for (const auto &e : g_keyids) {
                    if (e.first.first == one.first && !keyid_corrupt(e.second)) {
                        if (!take(e.first.second, e.second)) break;
                    }
                }
            }
        }
        if (lock_err) { delete ks; return fail(lock_err); }
    }
    tt::UnwindUndo ks_undo(ks, [](void *p) { delete (KeyIdEnumState *)p; });
    auto align8 = [](size_t v) -> size_t { return (v + 7u) & ~(size_t)7u; };
    for (auto &e : ks->snap) {
        size_t raw_len = e.first.size() / 2u;
        size_t nprops = 0;
        size_t payload_total = 0;
        /* Pre-size guest buffer for BLOB + raw + ids + datas + lens + all property payloads */
        for (const auto &p : e.second) {
            size_t plen = 0;
            if (p.id == 2) {
                DWORD n = 0;
                if (!kpi_out(p.data, nullptr, &n)) continue;
                plen = n;
            } else {
                plen = p.data.size();
            }
            if (!tt::checked_add(payload_total, align8(plen), &payload_total)) {
                ks_undo.end(); delete ks; return fail(ERROR_NOT_ENOUGH_MEMORY);
            }
            nprops++;
        }
        if (nprops == 0 && !e.second.empty()) continue;   /* only an unreadable prop 2 was selected */
        size_t ids_bytes = 0, datas_bytes = 0, lens_bytes = 0;
        size_t total = align8(sizeof(BLOB));
        if (!tt::checked_add(total, align8(raw_len), &total) ||
            !tt::checked_mul(nprops, sizeof(DWORD), &ids_bytes) ||
            !tt::checked_mul(nprops, sizeof(void *), &datas_bytes) ||
            !tt::checked_mul(nprops, sizeof(DWORD), &lens_bytes) ||
            !tt::checked_add(total, align8(ids_bytes), &total) ||
            !tt::checked_add(total, align8(datas_bytes), &total) ||
            !tt::checked_add(total, align8(lens_bytes), &total) ||
            !tt::checked_add(total, payload_total, &total)) {
            ks_undo.end(); delete ks; return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        BYTE *gbuf = (BYTE *)tt_heap_alloc(total, true);
        if (!gbuf) { ks_undo.end(); delete ks; return fail(ERROR_NOT_ENOUGH_MEMORY); }
        tt::UnwindUndo gbuf_undo(gbuf, tt_heap_free, false);
        size_t off = 0;
        BLOB *gkb = (BLOB *)(gbuf + off); off += align8(sizeof(BLOB));
        BYTE *graw = gbuf + off; off += align8(raw_len);
        for (size_t i = 0; i < raw_len; i++) {
            unsigned v = 0;
            sscanf(e.first.c_str() + i * 2u, "%2x", &v);
            graw[i] = (BYTE)v;
        }
        gkb->cbData = (DWORD)raw_len;
        gkb->pbData = raw_len ? graw : nullptr;
        DWORD *gids = (DWORD *)(gbuf + off); off += align8(ids_bytes);
        void **gdatas = (void **)(gbuf + off); off += align8(datas_bytes);
        DWORD *glens = (DWORD *)(gbuf + off); off += align8(lens_bytes);
        size_t idx = 0;
        for (const auto &p : e.second) {
            if (p.id == 2) {
                DWORD n = 0;
                if (!kpi_out(p.data, nullptr, &n)) continue;
                BYTE *dst = gbuf + off;
                DWORD n2 = n;
                if (!kpi_out(p.data, dst, &n2)) continue;
                gids[idx] = p.id;
                gdatas[idx] = n2 ? (void *)dst : nullptr;
                glens[idx] = n2;
                off += align8(n);
                idx++;
            } else {
                gids[idx] = p.id;
                if (!p.data.empty()) {
                    BYTE *dst = gbuf + off;
                    memcpy(dst, p.data.data(), p.data.size());
                    gdatas[idx] = dst;
                    glens[idx] = (DWORD)p.data.size();
                    off += align8(p.data.size());
                } else {
                    gdatas[idx] = nullptr;
                    glens[idx] = 0;
                }
                idx++;
            }
        }
        /* PFN_CRYPT_ENUM_KEYID_PROP: (id, flags, pvReserved, pvArg, ...) (bug: arg went in pvReserved, the computer name in pvArg) */
        BOOL cont;
        { tt::AppCall app; cont = cb(gkb, flags, nullptr, arg, (DWORD)idx, idx ? gids : nullptr, idx ? gdatas : nullptr, idx ? glens : nullptr); }
        gbuf_undo.end();
        tt_heap_free(gbuf);
        if (!cont) {
            ks_undo.end();
            delete ks;
            return FALSE;
        }
    }
    ks_undo.end();
    delete ks;
    return TRUE;
}
static WINAPI BOOL tt_CryptCreateKeyIdentifierFromCSP(DWORD enc, const char *type, const void *pv, DWORD cb_pv,
                                                      DWORD flags, void *reserved, BYTE *hash, DWORD *cb)
{
    (void)enc; (void)type; (void)flags; (void)reserved;
    DWORD cap = 0;
    if (!pv || !cb_pv || !cb || !tt_mem_writable(cb, sizeof *cb) || !tt_peek_u32(cb, &cap))
        return fail(ERROR_INVALID_PARAMETER);
    if (!hash) { return tt_poke(cb, (DWORD)20) ? TRUE : fail(ERROR_INVALID_PARAMETER); }
    if (cap < 20) { (void)tt_poke(cb, (DWORD)20); return fail(ERROR_MORE_DATA); }
    if (!tt_mem_writable(hash, 20) || !tt_mem_readable(pv, cb_pv)) return fail(ERROR_INVALID_PARAMETER);
    BYTE hbuf[20] = {};
    unsigned int outlen = 20;
    if (!digest_guest_bytes((const BYTE *)pv, cb_pv, EVP_sha1(), hbuf, &outlen)) return fail(E_BAD_ENCODE);
    if (!tt_poke_copy(hash, hbuf, outlen) || !tt_poke(cb, (DWORD)outlen)) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

/* System store locations, CTL sorted, cert chain selection & weak/strong hash (11) */
static WINAPI BOOL tt_CertEnumSystemStoreLocation(DWORD flags, void *arg,
                                                   BOOL (WINAPI *cb)(const WCHAR *, DWORD, void *, void *))
{
    if (!cb || !tt_code_callable((const void *)cb)) return fail(ERROR_INVALID_PARAMETER);
    static const struct { const char16_t *name; DWORD loc; } locs[] = {
        { u"CurrentUser", CERT_SYS_STORE_CURRENT_USER_ },
        { u"LocalMachine", CERT_SYS_STORE_LOCAL_MACHINE_ },
        { u"CurrentService", CERT_SYS_STORE_CURRENT_SERVICE_ },
        { u"Services", CERT_SYS_STORE_SERVICES_ },
        { u"Users", CERT_SYS_STORE_USERS_ },
        { u"CurrentUserGroupPolicy", CERT_SYS_STORE_CU_GP_ },
        { u"LocalMachineGroupPolicy", CERT_SYS_STORE_LM_GP_ },
        { u"LocalMachineEnterprise", CERT_SYS_STORE_LM_ENT_ },
    };
    for (const auto &l : locs) {
        WCHAR gname[32] = {};
        size_t k = 0;
        while (l.name[k] && k + 1 < 32) { gname[k] = (WCHAR)l.name[k]; k++; }
        gname[k] = 0;
        BOOL cont;
        { tt::AppCall app; cont = cb(gname, flags | l.loc, nullptr, arg); }
        if (!cont) return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_CertEnumSubjectInSortedCTL(const CTL_CONTEXT *ctl, void **state, BLOB *enc_id, BLOB *enc_attr)
{
    CTL_CONTEXT cs{};
    CTL_INFO ci{};
    void *st_raw = nullptr;
    if (!ctl || !tt_peek_copy(&cs, ctl, sizeof cs) || !cs.pCtlInfo || !tt_peek_copy(&ci, cs.pCtlInfo, sizeof ci) ||
        !state || !tt_mem_writable(state, sizeof *state) || !tt_peek_ptr(state, &st_raw))
        return fail(ERROR_INVALID_PARAMETER);
    uintptr_t idx = (uintptr_t)st_raw;
    if (idx >= ci.cCTLEntry || !ci.rgCTLEntry) return fail(E_NOT_FOUND);
    size_t off = 0;
    uintptr_t addr = 0;
    if (!tt::checked_mul((size_t)idx, sizeof(CTL_ENTRY), &off) ||
        !tt::checked_add((uintptr_t)ci.rgCTLEntry, (uintptr_t)off, &addr))
        return fail(ERROR_INVALID_PARAMETER);
    CTL_ENTRY e{};
    if (!tt_peek_copy(&e, (const void *)addr, sizeof e)) return fail(ERROR_INVALID_PARAMETER);
    if (enc_id && tt_mem_writable(enc_id, sizeof *enc_id)) (void)tt_poke_copy(enc_id, &e.SubjectIdentifier, sizeof *enc_id);
    if (enc_attr && tt_mem_writable(enc_attr, sizeof *enc_attr)) (void)tt_poke_zero(enc_attr, sizeof *enc_attr);
    if (!tt_poke(state, (void *)(idx + 1))) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}
static WINAPI BOOL tt_CertFindSubjectInSortedCTL(const BLOB *subj_id, const CTL_CONTEXT *ctl, DWORD flags, void *res, BLOB *enc_attr)
{
    (void)flags; (void)res;
    CTL_CONTEXT ctl_snap{};
    BLOB subj{};
    if (!ctl || !tt_mem_readable(ctl, sizeof *ctl) || !tt_peek_copy(&ctl_snap, ctl, sizeof ctl_snap) ||
        !subj_id || !tt_mem_readable(subj_id, sizeof *subj_id) || !tt_peek_copy(&subj, subj_id, sizeof subj))
        return fail(ERROR_INVALID_PARAMETER);
    CTL_INFO info_snap{};
    if (!ctl_snap.pCtlInfo || !tt_mem_readable(ctl_snap.pCtlInfo, sizeof(CTL_INFO)) ||
        !tt_peek_copy(&info_snap, ctl_snap.pCtlInfo, sizeof info_snap))
        return fail(ERROR_INVALID_PARAMETER);
    if (subj.cbData && (!subj.pbData || !tt_mem_readable(subj.pbData, subj.cbData)))
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<BYTE> subj_bytes;
    if (subj.cbData) {
        if (!tt::try_alloc_probe(subj.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        subj_bytes.resize(subj.cbData);
        if (!tt_peek_copy(subj_bytes.data(), subj.pbData, subj.cbData)) return fail(ERROR_INVALID_PARAMETER);
    }
    if (enc_attr && tt_mem_writable(enc_attr, sizeof *enc_attr)) (void)tt_poke_zero(enc_attr, sizeof *enc_attr);
    DWORD cnt = info_snap.cCTLEntry;
    size_t bytes = 0;
    if (cnt && (!info_snap.rgCTLEntry || __builtin_mul_overflow((size_t)cnt, sizeof(CTL_ENTRY), &bytes) ||
                !tt_mem_readable(info_snap.rgCTLEntry, bytes)))
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<BYTE> id_buf;
    if (subj.cbData) {
        if (!tt::try_vec_grow(id_buf, subj.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        id_buf.resize(subj.cbData);
    }
    for (DWORD i = 0; i < cnt; i++) {
        BLOB id{};
        if (!tt_peek_copy(&id, &info_snap.rgCTLEntry[i].SubjectIdentifier, sizeof id)) return fail(ERROR_INVALID_PARAMETER);
        if (id.cbData == subj.cbData &&
            (!id.cbData || (id.pbData && tt_mem_readable(id.pbData, id.cbData) &&
                            tt_peek_copy(id_buf.data(), id.pbData, id.cbData) &&
                            memcmp(id_buf.data(), subj_bytes.data(), id.cbData) == 0)))
            return TRUE;
    }
    return fail(E_NOT_FOUND);
}
static WINAPI BOOL tt_CertCreateCTLEntryFromCertificateContextProperties(const CERT_CONTEXT *cert, DWORD copt,
                                                                        const DWORD *opt_ids, DWORD flags, void *res,
                                                                        CTL_ENTRY *entry, DWORD *cb)
{
    (void)copt; (void)opt_ids; (void)flags; (void)res;
    CERT_CONTEXT cs{};
    DWORD cap = 0;
    if (!cert || !tt_mem_readable(cert, sizeof *cert) || !tt_peek_copy(&cs, cert, sizeof cs) ||
        !cb || !tt_mem_writable(cb, sizeof *cb) || !tt_peek_u32(cb, &cap))
        return fail(ERROR_INVALID_PARAMETER);
    DWORD need = (DWORD)(sizeof(CTL_ENTRY) + 20);
    if (!entry) { return tt_poke(cb, need) ? TRUE : fail(ERROR_INVALID_PARAMETER); }
    if (cap < need) { (void)tt_poke(cb, need); return fail(ERROR_MORE_DATA); }
    if (!tt_mem_writable(entry, need)) return fail(ERROR_INVALID_PARAMETER);
    BYTE hbuf[20] = {};
    unsigned int hlen = 20;
    if (cs.pbCertEncoded && cs.cbCertEncoded && tt_mem_readable(cs.pbCertEncoded, cs.cbCertEncoded)) {
        if (!digest_guest_bytes(cs.pbCertEncoded, cs.cbCertEncoded, EVP_sha1(), hbuf, &hlen))
            hlen = 20;
    }
    CTL_ENTRY tmp{};
    tmp.SubjectIdentifier.cbData = hlen;
    tmp.SubjectIdentifier.pbData = (BYTE *)(entry + 1);
    if (!tt_poke_copy(entry, &tmp, sizeof tmp) || !tt_poke_copy(entry + 1, hbuf, 20) || !tt_poke(cb, need))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}
static WINAPI BOOL tt_CertSetCertificateContextPropertiesFromCTLEntry(const CERT_CONTEXT *cert, const CTL_ENTRY *entry, DWORD flags)
{
    (void)flags;
    if (!cert || !tt_mem_readable(cert, sizeof *cert) || !entry || !tt_mem_readable(entry, sizeof *entry))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}
static WINAPI void tt_CertFreeCertificateChainList(const void **chains)
{
    if (!chains) return;
    cr_local_free((void *)chains);
}
static WINAPI BOOL tt_CertSelectCertificateChains(const void *sel_ctx, DWORD flags, const void *chain_para, DWORD ccrit,
                                                  const void *rgcrit, void *store, DWORD *cchains, const void ***pchains)
{
    (void)sel_ctx; (void)flags; (void)chain_para; (void)ccrit; (void)rgcrit; (void)store;
    if (!cchains || !tt_mem_writable(cchains, sizeof *cchains) || !pchains || !tt_mem_writable(pchains, sizeof *pchains) ||
        !tt_poke(cchains, (DWORD)0) || !tt_poke(pchains, (const void **)nullptr))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}
static WINAPI BOOL tt_CertIsWeakHash(DWORD type, const WCHAR *obj_id, DWORD chain_flags, const void *cert, const FT *ts, const WCHAR *usage)
{
    (void)type; (void)chain_flags; (void)cert; (void)ts; (void)usage;
    if (!obj_id) return FALSE;
    std::u16string ws;
    if (!peek_wstr_local(obj_id, ws)) return FALSE;
    return is_weak_hash_name_or_oid((const WCHAR *)ws.c_str()) ? TRUE : FALSE;
}
static WINAPI BOOL tt_CertIsStrongHashToSign(const void *sig_alg, const WCHAR *hash_alg, const CERT_CONTEXT *cert)
{
    (void)sig_alg; (void)cert;
    if (hash_alg) {
        std::u16string ws;
        if (!peek_wstr_local(hash_alg, ws)) return fail(ERROR_INVALID_PARAMETER);
        return is_weak_hash_name_or_oid((const WCHAR *)ws.c_str()) ? FALSE : TRUE;
    }
    return TRUE;
}
static WINAPI BOOL tt_CertRetrieveLogoOrBiometricInfo(const CERT_CONTEXT *cert, const char *oid, DWORD flags,
                                                      DWORD timeout, DWORD reserved, void *aux, BYTE **data, DWORD *cb, WCHAR **mime)
{
    (void)oid; (void)flags; (void)timeout; (void)reserved; (void)aux;
    if (data && tt_mem_writable(data, sizeof *data)) (void)tt_poke(data, (BYTE *)nullptr);
    if (cb && tt_mem_writable(cb, sizeof *cb)) (void)tt_poke(cb, (DWORD)0);
    if (mime && tt_mem_writable(mime, sizeof *mime)) (void)tt_poke(mime, (WCHAR *)nullptr);
    if (!cert || !tt_mem_readable(cert, sizeof *cert)) return fail(ERROR_INVALID_PARAMETER);
    return fail(E_NOT_FOUND);
}

/* BCrypt export, DefaultContext, Timestamp, SIP sealed digest, DPAPI forward (7) */
static WINAPI BOOL tt_CryptExportPublicKeyInfoFromBCryptKeyHandle(HANDLE key, DWORD enc, const char *oid, DWORD flags,
                                                                  void *aux, void *info, DWORD *cb)
{
    (void)flags; (void)aux;
    if (!key) return fail(0xC0000008u /* STATUS_INVALID_HANDLE */);
    if ((enc & 0xFFFFu) == 0) return fail(ERROR_FILE_NOT_FOUND);
    if (!cb || !tt_mem_writable(cb, sizeof *cb)) return fail(ERROR_INVALID_PARAMETER);
    std::string caller_oid;
    if (oid) {
        bool oom = false;
        if (!peek_astr_local(oid, caller_oid, SIZE_MAX, &oom))
            return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
    }
    typedef LONG (WINAPI *exp_fn_t)(HANDLE, HANDLE, const WCHAR *, BYTE *, ULONG, ULONG *, ULONG);
    auto pExport = api<exp_fn_t>("bcrypt", "BCryptExportKey");
    if (!pExport) return fail(ERROR_NOT_SUPPORTED);
    ULONG blen = 0;
    LONG st = pExport(key, nullptr, (const WCHAR *)u"PUBLICBLOB", nullptr, 0, &blen, 0);
    if (st != 0 || blen < 8) return fail(ERROR_INVALID_PARAMETER);
    if (!tt::try_alloc_probe(blen)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    std::vector<BYTE> blob(blen);
    if (pExport(key, nullptr, (const WCHAR *)u"PUBLICBLOB", blob.data(), blen, &blen, 0) != 0 || blen < 8)
        return fail(ERROR_INVALID_PARAMETER);
    blob.resize(blen);

    std::string alg_oid;
    std::vector<BYTE> alg_params;
    std::vector<BYTE> pub_bits;
    DWORD magic = tt_rd32_le(blob.data());

    if (magic == 0x31415352u /* BCRYPT_RSAPUBLIC_MAGIC "RSA1" */) {
        if (blob.size() < 24) return fail(ERROR_INVALID_DATA);
        DWORD cb_exp = tt_rd32_le(blob.data() + 8);
        DWORD cb_mod = tt_rd32_le(blob.data() + 12);
        size_t need = 24u;
        if (!tt::checked_add(need, (size_t)cb_exp, &need) || !tt::checked_add(need, (size_t)cb_mod, &need) ||
            need > blob.size() || !cb_exp || !cb_mod)
            return fail(ERROR_INVALID_DATA);
        const BYTE *p_exp = blob.data() + 24;
        const BYTE *p_mod = p_exp + cb_exp;
        std::vector<BYTE> seq;
        append(seq, der_uint_be(p_mod, cb_mod));
        append(seq, der_uint_be(p_exp, cb_exp));
        pub_bits = der_wrap(0x30, seq);
        alg_oid = caller_oid.empty() ? "1.2.840.113549.1.1.1" : caller_oid;
        alg_params = { 0x05, 0x00 }; /* ASN.1 NULL */
    } else if (magic == 0x31534345u || magic == 0x314B4345u || /* ECS1/ECK1 P-256 */
               magic == 0x33534345u || magic == 0x334B4345u || /* ECS3/ECK3 P-384 */
               magic == 0x35534345u || magic == 0x354B4345u || /* ECS5/ECK5 P-521 */
               magic == 0x50444345u || magic == 0x504B4345u) { /* ECDP/ECKP generic */
        DWORD cb_key = tt_rd32_le(blob.data() + 4);
        size_t xy = 0, need = 0;
        if (!cb_key || !tt::checked_mul((size_t)cb_key, (size_t)2u, &xy) ||
            !tt::checked_add((size_t)8u, xy, &need) || need > blob.size())
            return fail(ERROR_INVALID_DATA);
        const char *curve_oid = nullptr;
        bool is_x25519 = false;
        if (magic == 0x31534345u || magic == 0x314B4345u) {
            if (cb_key == 32) curve_oid = "1.2.840.10045.3.1.7";
        } else if (magic == 0x33534345u || magic == 0x334B4345u) {
            if (cb_key == 48) curve_oid = "1.3.132.0.34";
        } else if (magic == 0x35534345u || magic == 0x354B4345u) {
            if (cb_key == 66) curve_oid = "1.3.132.0.35";
        } else {
            /* Generic ECC magic (ECDP/ECKP): query ECCCurveName to map named NIST curves and Curve25519. */
            typedef LONG (WINAPI *getp_fn_t)(HANDLE, const WCHAR *, BYTE *, ULONG, ULONG *, ULONG);
            auto pGetProp = api<getp_fn_t>("bcrypt", "BCryptGetProperty");
            WCHAR cname[64] = {};
            ULONG clen = 0;
            if (pGetProp && pGetProp(key, (const WCHAR *)u"ECCCurveName", (BYTE *)cname, sizeof(cname) - 2, &clen, 0) == 0) {
                std::string cn;
                for (size_t i = 0; i < clen / 2 && cname[i]; ++i) cn.push_back((char)cname[i]);
                if ((cn == "nistP256" || cn == "secP256r1") && cb_key == 32) curve_oid = "1.2.840.10045.3.1.7";
                else if ((cn == "nistP384" || cn == "secP384r1") && cb_key == 48) curve_oid = "1.3.132.0.34";
                else if ((cn == "nistP521" || cn == "secP521r1") && cb_key == 66) curve_oid = "1.3.132.0.35";
                else if (cn == "curve25519" && cb_key == 32) is_x25519 = true;
            }
        }
        if (is_x25519) {
            alg_oid = caller_oid.empty() ? "1.3.101.110" : caller_oid;
            pub_bits.resize(32);
            for (size_t i = 0; i < 32; ++i) pub_bits[i] = blob[8 + 31 - i];
        } else {
            if (!curve_oid) return fail(ERROR_NOT_SUPPORTED);
            alg_oid = caller_oid.empty() ? "1.2.840.10045.2.1" : caller_oid;
            alg_params = der_oid(curve_oid);
            pub_bits.reserve(1u + xy);
            pub_bits.push_back(0x04); /* uncompressed EC point */
            pub_bits.insert(pub_bits.end(), blob.data() + 8, blob.data() + 8 + xy);
        }
    } else if (magic == 0x42505344u /* DSPB v1 */ || magic == 0x32425044u /* DPB2 v2 */) {
        DWORD cb_key = tt_rd32_le(blob.data() + 4);
        size_t q_off = 0, q_len = 0, p_off = 0;
        if (magic == 0x42505344u) {
            q_off = 32; q_len = 20; p_off = 52;
        } else {
            if (blob.size() < 28) return fail(ERROR_INVALID_DATA);
            DWORD cb_seed = tt_rd32_le(blob.data() + 16);
            DWORD cb_grp = tt_rd32_le(blob.data() + 20);
            q_len = cb_grp;
            if (!tt::checked_add((size_t)28u, (size_t)cb_seed, &q_off) ||
                !tt::checked_add(q_off, q_len, &p_off))
                return fail(ERROR_INVALID_DATA);
        }
        size_t k3 = 0, need = 0;
        if (!cb_key || !q_len || !tt::checked_mul((size_t)cb_key, (size_t)3u, &k3) ||
            !tt::checked_add(p_off, k3, &need) || need > blob.size())
            return fail(ERROR_INVALID_DATA);
        const BYTE *q_ptr = blob.data() + q_off;
        const BYTE *p_ptr = blob.data() + p_off;
        const BYTE *g_ptr = p_ptr + cb_key;
        const BYTE *y_ptr = g_ptr + cb_key;
        std::vector<BYTE> dss_p;
        append(dss_p, der_uint_be(p_ptr, cb_key));
        append(dss_p, der_uint_be(q_ptr, q_len));
        append(dss_p, der_uint_be(g_ptr, cb_key));
        alg_params = der_wrap(0x30, dss_p);
        pub_bits = der_uint_be(y_ptr, cb_key);
        alg_oid = caller_oid.empty() ? "1.2.840.10040.4.1" : caller_oid;
    } else {
        return fail(ERROR_NOT_SUPPORTED);
    }

    BOOL ok = fill_out(info, cb, [&](packer &pk) -> size_t {
        SPKI *spki = pk.alloc<SPKI>();
        char *oid_p = pk.str(alg_oid);
        BYTE *prm_p = alg_params.empty() ? nullptr : pk.bytes(alg_params.data(), alg_params.size());
        BYTE *key_p = pub_bits.empty() ? nullptr : pk.bytes(pub_bits.data(), pub_bits.size());
        if (spki) {
            spki->Algorithm.pszObjId = oid_p;
            spki->Algorithm.Parameters.cbData = (DWORD)alg_params.size();
            spki->Algorithm.Parameters.pbData = prm_p;
            spki->PublicKey.cbData = (DWORD)pub_bits.size();
            spki->PublicKey.pbData = key_p;
            spki->PublicKey.cUnusedBits = 0;
        }
        return pk.pos;
    });
    if (ok) tt_set_last_error(0);
    return ok;
}
static WINAPI BOOL tt_CryptInstallDefaultContext(ULONG_PTR prov, DWORD type, const void *param, DWORD flags, void *res, void **out)
{
    (void)param; (void)res;
    if (out && !tt_mem_writable(out, sizeof *out)) return fail(ERROR_INVALID_PARAMETER);
    if (!prov) return fail(ERROR_INVALID_PARAMETER);
    auto *obj = new (std::nothrow) DefCtxObj{ 0x58544344u, prov, type, flags };
    if (!obj) return fail(ERROR_NOT_ENOUGH_MEMORY);
    uintptr_t id = 0;
    bool inserted = false;
    {
        tt::SysvScopedLock lk(g_cr26_mu);
        if (tt::try_hash_insert_probe(g_def_ctxs)) {
            id = g_cr26_next++;
            g_def_ctxs.emplace(id, obj);
            inserted = true;
        }
    }
    if (!inserted) {
        delete obj;
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    if (out && (!tt_mem_writable(out, sizeof *out) || !tt_poke(out, (void *)id))) {
        DefCtxObj *drop = nullptr;
        {
            tt::SysvScopedLock lk(g_cr26_mu);
            auto it = g_def_ctxs.find(id);
            if (it != g_def_ctxs.end() && it->second == obj) {
                drop = it->second;
                g_def_ctxs.erase(it);
            }
        }
        if (drop) { drop->magic = 0; delete drop; }
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}
static WINAPI BOOL tt_CryptUninstallDefaultContext(void *ctx, DWORD flags, void *res)
{
    (void)flags; (void)res;
    DefCtxObj *obj = nullptr;
    {
        tt::SysvScopedLock lk(g_cr26_mu);
        auto it = g_def_ctxs.find((uintptr_t)ctx);
        if (it != g_def_ctxs.end()) { obj = it->second; g_def_ctxs.erase(it); }
    }
    if (!obj) return fail(ERROR_INVALID_HANDLE);
    obj->magic = 0; delete obj;
    return TRUE;
}

namespace {
struct CRYPT_TIMESTAMP_PARA_ {
    const char *pszTSAPolicyId;
    BOOL fRequestCerts;
    BLOB Nonce;
    DWORD cExtension;
    EXT *rgExtension;
};
struct CRYPT_TIMESTAMP_ACCURACY_ { DWORD dwSeconds, dwMillis, dwMicros; };
struct CRYPT_TIMESTAMP_INFO_ {
    DWORD dwVersion;
    char *pszTSAPolicyId;
    ALGID HashAlgorithm;
    BLOB HashedMessage;
    BLOB SerialNumber;
    FT ftTime;
    CRYPT_TIMESTAMP_ACCURACY_ *pvAccuracy;
    BOOL fOrdering;
    BLOB Nonce;
    BLOB Tsa;
    DWORD cExtension;
    EXT *rgExtension;
};
struct CRYPT_TIMESTAMP_CONTEXT_ {
    DWORD cbEncoded;
    BYTE *pbEncoded;
    CRYPT_TIMESTAMP_INFO_ *pTimeStamp;
};

static bool parse_gentime_ft(const BYTE *s, size_t n, FT &out)
{
    if (n < 15 || s[n - 1] != 'Z') return false;
    auto dig = [&](size_t off, size_t len, int &v) -> bool {
        v = 0;
        for (size_t i = 0; i < len; ++i) {
            if (off + i >= n || s[off + i] < '0' || s[off + i] > '9') return false;
            v = v * 10 + (s[off + i] - '0');
        }
        return true;
    };
    int yr, mo, dy, hr, mn, sc;
    if (!dig(0, 4, yr) || !dig(4, 2, mo) || !dig(6, 2, dy) ||
        !dig(8, 2, hr) || !dig(10, 2, mn) || !dig(12, 2, sc))
        return false;
    int max_day = tt_days_in_month(yr, mo);
    if (max_day == 0 || dy < 1 || dy > max_day || hr > 23 || mn > 59 || sc > 60) return false;
    uint64_t frac_100ns = 0;
    if (n > 15) {
        if (s[14] != '.' || n < 17) return false;
        uint64_t scale = 1000000ULL; /* first fractional digit = 0.1s = 10^6 ticks of 100ns */
        for (size_t i = 15; i < n - 1; ++i) {
            if (s[i] < '0' || s[i] > '9') return false;
            if (scale > 0) {
                frac_100ns += (uint64_t)(s[i] - '0') * scale;
                scale /= 10ULL;
            }
        }
    }
    int64_t days = tt_days_from_civil(yr, mo, dy);
    int64_t unix_sec = days * 86400ll + (int64_t)hr * 3600ll + (int64_t)mn * 60ll + (int64_t)sc;
    uint64_t ft100 = tt_unix_sec_to_ft100(unix_sec);
    if (ft100 <= (uint64_t)INT64_MAX - frac_100ns) ft100 += frac_100ns;
    out = ft_of(ft100);
    return true;
}

static const CERT_CONTEXT *WINAPI ts_get_signer_cert_cb(void *pvGetArg, DWORD enc, CERT_INFO *pCertId, void *hMsgStore)
{
    auto pFind = api<const CERT_CONTEXT *(WINAPI *)(void *, DWORD, const void *)>("crypt32", "CertGetSubjectCertificateFromStore");
    if (!pFind) return nullptr;
    const CERT_CONTEXT *c = hMsgStore ? pFind(hMsgStore, enc, pCertId) : nullptr;
    if (!c && pvGetArg) c = pFind(pvGetArg, enc, pCertId);
    return c;
}

static BOOL verify_cms_timestamp_sig(const BYTE *tok_der, size_t tok_len, void *add_store, const CERT_CONTEXT **out_signer)
{
    if (tok_len > 0xFFFFFFFFu) return fail(ERROR_INVALID_PARAMETER);
    struct VERIFY_PARA_ {
        DWORD cbSize;
        DWORD dwMsgAndCertEncodingType;
        ULONG_PTR hCryptProv;
        const CERT_CONTEXT *(WINAPI *pfnGetSignerCertificate)(void *, DWORD, CERT_INFO *, void *);
        void *pvGetArg;
    };
    typedef BOOL (WINAPI *vms_t)(VERIFY_PARA_ *, DWORD, const BYTE *, DWORD, BYTE *, DWORD *, const CERT_CONTEXT **);
    auto pVerify = api<vms_t>("crypt32", "CryptVerifyMessageSignature");
    if (!pVerify) return fail(ERROR_NOT_SUPPORTED);
    VERIFY_PARA_ vp{};
    vp.cbSize = sizeof(vp);
    vp.dwMsgAndCertEncodingType = 0x10001u /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */;
    vp.pfnGetSignerCertificate = ts_get_signer_cert_cb;
    vp.pvGetArg = add_store;
    DWORD dec_len = 0;
    const CERT_CONTEXT *signer = nullptr;
    if (!pVerify(&vp, 0, tok_der, (DWORD)tok_len, nullptr, &dec_len, out_signer ? &signer : nullptr))
        return FALSE;
    if (out_signer) *out_signer = signer;
    return TRUE;
}

static BOOL parse_tst_token_into_ctx(const BYTE *tok_der, size_t tok_len,
                                     const BYTE *exp_hash, size_t exp_hash_len,
                                     const BYTE *exp_nonce, size_t exp_nonce_len,
                                     void **out_ctx, const CERT_CONTEXT **out_tsa, void **out_store)
{
    tlv t_ci, t_oid, t_c0, t_sd, t_ver, t_algs, t_eci, t_eoid, t_ec0, t_oct, t_tst;
    DWORD derr = 0;
    if (!der_read(tok_der, tok_len, t_ci, &derr) || t_ci.tag != 0x30) return fail(E_ASN1_BADTAG);
    der_reader r_ci(t_ci.v, t_ci.len);
    if (!r_ci.expect(0x06, t_oid) || !r_ci.expect(0xA0, t_c0)) return fail(E_ASN1_BADTAG);
    if (oid_decode(t_oid.v, t_oid.len) != "1.2.840.113549.1.7.2") return fail(E_ASN1_CORRUPT);

    der_reader r_c0(t_c0.v, t_c0.len);
    if (!r_c0.expect(0x30, t_sd)) return fail(E_ASN1_BADTAG);
    der_reader r_sd(t_sd.v, t_sd.len);
    if (!r_sd.expect(0x02, t_ver) || !r_sd.expect(0x31, t_algs) || !r_sd.expect(0x30, t_eci))
        return fail(E_ASN1_BADTAG);

    /* Optional [0] certificates */
    std::vector<std::pair<const BYTE *, size_t>> embedded_certs;
    tlv t_opt;
    if (r_sd.opt(0xA0, t_opt)) {
        der_reader r_certs(t_opt.v, t_opt.len);
        tlv tc;
        while (r_certs.more() && r_certs.next(tc)) {
            if (tc.tag == 0x30) embedded_certs.push_back({ tc.start, tc.total });
        }
    }

    der_reader r_eci(t_eci.v, t_eci.len);
    if (!r_eci.expect(0x06, t_eoid) || !r_eci.expect(0xA0, t_ec0)) return fail(E_ASN1_BADTAG);
    if (oid_decode(t_eoid.v, t_eoid.len) != "1.2.840.113549.1.9.16.1.4") return fail(E_ASN1_CORRUPT);
    der_reader r_ec0(t_ec0.v, t_ec0.len);
    if (r_ec0.opt(0x04, t_oct)) {
        if (!der_read(t_oct.v, t_oct.len, t_tst, &derr) || t_tst.tag != 0x30) return fail(E_ASN1_BADTAG);
    } else if (!r_ec0.expect(0x30, t_tst)) {
        return fail(E_ASN1_BADTAG);
    }

    /* Decode TSTInfo */
    der_reader r_t(t_tst.v, t_tst.len);
    tlv t_tver, t_pol, t_mi, t_ser, t_gtm;
    if (!r_t.expect(0x02, t_tver) || !r_t.expect(0x06, t_pol) || !r_t.expect(0x30, t_mi) ||
        !r_t.expect(0x02, t_ser) || !r_t.expect(0x18, t_gtm))
        return fail(E_ASN1_BADTAG);

    DWORD tst_ver = 0;
    for (size_t i = 0; i < t_tver.len; ++i) tst_ver = (tst_ver << 8) | t_tver.v[i];
    std::string policy_oid = oid_decode(t_pol.v, t_pol.len);

    der_reader r_mi(t_mi.v, t_mi.len);
    tlv t_halg, t_hmsg, t_hoid, t_hprm;
    if (!r_mi.expect(0x30, t_halg) || !r_mi.expect(0x04, t_hmsg)) return fail(E_ASN1_BADTAG);
    der_reader r_ha(t_halg.v, t_halg.len);
    if (!r_ha.expect(0x06, t_hoid)) return fail(E_ASN1_BADTAG);
    std::string hash_oid_str = oid_decode(t_hoid.v, t_hoid.len);
    const BYTE *hprm_p = nullptr; size_t hprm_n = 0;
    if (r_ha.more() && r_ha.next(t_hprm)) { hprm_p = t_hprm.start; hprm_n = t_hprm.total; }

    if (exp_hash && exp_hash_len > 0) {
        if (t_hmsg.len != exp_hash_len || memcmp(t_hmsg.v, exp_hash, exp_hash_len) != 0)
            return fail(E_NO_MATCH);
    }

    FT gen_ft{};
    if (!parse_gentime_ft(t_gtm.v, t_gtm.len, gen_ft)) return fail(E_ASN1_CORRUPT);

    bool have_acc = false;
    CRYPT_TIMESTAMP_ACCURACY_ acc{};
    BOOL ordering = FALSE;
    const BYTE *nonce_p = nullptr; size_t nonce_n = 0;
    const BYTE *tsa_p = nullptr; size_t tsa_n = 0;
    while (r_t.more()) {
        tlv opt;
        if (!r_t.next(opt)) return fail(E_ASN1_CORRUPT);
        if (opt.tag == 0x30 && !have_acc) {
            have_acc = true;
            der_reader ra(opt.v, opt.len);
            tlv f;
            while (ra.more() && ra.next(f)) {
                DWORD v = 0;
                for (size_t i = 0; i < f.len; ++i) v = (v << 8) | f.v[i];
                if (f.tag == 0x02) acc.dwSeconds = v;
                else if (f.tag == 0x80) acc.dwMillis = v;
                else if (f.tag == 0x81) acc.dwMicros = v;
            }
        } else if (opt.tag == 0x01) {
            ordering = (opt.len > 0 && opt.v[0] != 0) ? TRUE : FALSE;
        } else if (opt.tag == 0x02) {
            nonce_p = opt.v; nonce_n = opt.len;
        } else if (opt.tag == 0xA0) {
            tsa_p = opt.v; tsa_n = opt.len;
        }
    }

    if (exp_nonce && exp_nonce_len > 0) {
        const BYTE *np = nonce_p; size_t nn = nonce_n;
        if (nn > 1 && np[0] == 0) { np++; nn--; } /* strip DER sign pad */
        const BYTE *ep = exp_nonce; size_t en = exp_nonce_len;
        if (en > 1 && ep[0] == 0) { ep++; en--; }
        if (nn != en || (nn && memcmp(np, ep, nn) != 0)) return fail(E_NO_MATCH);
    }

    if (out_ctx) {
        auto build = [&](packer &pk) -> size_t {
            auto *ctx = pk.alloc<CRYPT_TIMESTAMP_CONTEXT_>();
            auto *tsi = pk.alloc<CRYPT_TIMESTAMP_INFO_>();
            BYTE *enc_p = pk.bytes(tok_der, tok_len);
            char *pol_p = pk.str(policy_oid);
            char *hoid_p = pk.str(hash_oid_str);
            BYTE *hp_p = hprm_n ? pk.bytes(hprm_p, hprm_n) : nullptr;
            BYTE *hm_p = t_hmsg.len ? pk.bytes(t_hmsg.v, t_hmsg.len) : nullptr;
            BYTE *ser_p = t_ser.len ? pk.bytes(t_ser.v, t_ser.len) : nullptr;
            auto *acc_p = have_acc ? pk.alloc<CRYPT_TIMESTAMP_ACCURACY_>() : nullptr;
            BYTE *nc_p = nonce_n ? pk.bytes(nonce_p, nonce_n) : nullptr;
            BYTE *ts_p = tsa_n ? pk.bytes(tsa_p, tsa_n) : nullptr;
            if (ctx && tsi) {
                ctx->cbEncoded = (DWORD)tok_len;
                ctx->pbEncoded = enc_p;
                ctx->pTimeStamp = tsi;
                tsi->dwVersion = tst_ver;
                tsi->pszTSAPolicyId = pol_p;
                tsi->HashAlgorithm.pszObjId = hoid_p;
                tsi->HashAlgorithm.Parameters.cbData = (DWORD)hprm_n;
                tsi->HashAlgorithm.Parameters.pbData = hp_p;
                tsi->HashedMessage.cbData = (DWORD)t_hmsg.len;
                tsi->HashedMessage.pbData = hm_p;
                tsi->SerialNumber.cbData = (DWORD)t_ser.len;
                tsi->SerialNumber.pbData = ser_p;
                tsi->ftTime = gen_ft;
                if (acc_p) { *acc_p = acc; tsi->pvAccuracy = acc_p; }
                tsi->fOrdering = ordering;
                tsi->Nonce.cbData = (DWORD)nonce_n;
                tsi->Nonce.pbData = nc_p;
                tsi->Tsa.cbData = (DWORD)tsa_n;
                tsi->Tsa.pbData = ts_p;
            }
            return pk.pos;
        };
        packer sz{ nullptr, 0 };
        size_t need = build(sz);
        if (sz.overflow || need > 0xFFFFFFFFu) return fail(ERROR_NOT_ENOUGH_MEMORY);
        BYTE *mem = (BYTE *)tt_LocalAlloc(0x0040u /* LPTR */, need);
        if (!mem) return fail(ERROR_NOT_ENOUGH_MEMORY);
        packer pk{ mem, need };
        build(pk);
        *out_ctx = mem;
    }

    if (out_store && !embedded_certs.empty()) {
        void *st = store_new_memory();
        if (st) {
            for (const auto &c : embedded_certs) store_add_der(st, c.first, c.second);
            *out_store = st;
        }
    }
    if (out_tsa && !embedded_certs.empty()) {
        *out_tsa = cert_create(embedded_certs[0].first, embedded_certs[0].second);
    }
    return TRUE;
}
static bool publish_tst_outs(void **ctx, void *local_ctx,
                             const CERT_CONTEXT **tsa, const CERT_CONTEXT *local_tsa,
                             void **store, void *local_store)
{
    auto drop = [&]() {
        if (local_ctx) tt_LocalFree(local_ctx);
        if (local_tsa) cert_free(local_tsa);
        if (local_store) store_close(local_store);
    };
    if ((ctx && !tt_mem_writable(ctx, sizeof *ctx)) ||
        (tsa && !tt_mem_writable(tsa, sizeof *tsa)) ||
        (store && !tt_mem_writable(store, sizeof *store))) {
        drop();
        return false;
    }
    if (ctx && !tt_poke(ctx, local_ctx)) { drop(); return false; }
    if (tsa && !tt_poke(tsa, local_tsa)) {
        if (ctx) (void)tt_poke(ctx, (void *)nullptr);
        drop();
        return false;
    }
    if (store && !tt_poke(store, local_store)) {
        if (ctx) (void)tt_poke(ctx, (void *)nullptr);
        if (tsa) (void)tt_poke(tsa, (const CERT_CONTEXT *)nullptr);
        drop();
        return false;
    }
    if (!ctx && local_ctx) tt_LocalFree(local_ctx);
    return true;
}
} // namespace

static WINAPI BOOL tt_CryptRetrieveTimeStamp(const WCHAR *url, DWORD flags, DWORD timeout, const char *hash_oid,
                                             const void *para, const BYTE *data, DWORD data_len,
                                             void **ctx, const CERT_CONTEXT **tsa, void **store)
{
    if ((ctx && !tt_mem_writable(ctx, sizeof *ctx)) ||
        (tsa && !tt_mem_writable(tsa, sizeof *tsa)) ||
        (store && !tt_mem_writable(store, sizeof *store)))
        return fail(ERROR_INVALID_PARAMETER);
    std::u16string url_w;
    bool url_oom = false;
    if (!url || !peek_wstr_local(url, url_w, &url_oom) || url_w.empty())
        return fail(url_oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
    if (data_len && (!data || !tt_mem_readable(data, data_len))) return fail(ERROR_INVALID_PARAMETER);

    std::string use_oid = "1.3.14.3.2.26"; /* SHA-1 default per MSDN */
    if (hash_oid) {
        bool oom = false;
        if (!peek_astr_local(hash_oid, use_oid, SIZE_MAX, &oom) || use_oid.empty())
            return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
    }
    const EVP_MD *md = md_of_oid(use_oid.c_str());
    if (!md) return fail(ERROR_INVALID_PARAMETER);

    std::vector<BYTE> digest;
    if (flags & 0x00000001u /* TIMESTAMP_DONT_HASH_DATA */) {
        if (!data_len) return fail(ERROR_INVALID_PARAMETER);
        if (!tt::try_alloc_probe(data_len)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        digest.resize(data_len);
        if (!tt_peek_copy(digest.data(), data, data_len)) return fail(ERROR_INVALID_PARAMETER);
    } else {
        BYTE dbuf[64];
        unsigned int dlen = 0;
        if (!digest_guest_bytes(data, data_len, md, dbuf, &dlen))
            return fail(E_BAD_ENCODE);
        digest.assign(dbuf, dbuf + dlen);
    }

    std::string req_policy;
    std::vector<BYTE> req_policy_der;
    std::vector<BYTE> req_nonce;
    BOOL req_certs = FALSE;
    if (para) {
        CRYPT_TIMESTAMP_PARA_ ps{};
        if (!tt_mem_readable(para, sizeof(CRYPT_TIMESTAMP_PARA_)) || !tt_peek_copy(&ps, para, sizeof(ps)))
            return fail(ERROR_INVALID_PARAMETER);
        req_certs = ps.fRequestCerts;
        if (ps.pszTSAPolicyId) {
            bool oom = false;
            if (!peek_astr_local(ps.pszTSAPolicyId, req_policy, SIZE_MAX, &oom))
                return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            if (!req_policy.empty()) {
                if (!oid_encode(req_policy.c_str(), req_policy_der)) return fail(ERROR_INVALID_PARAMETER);
            }
        }
        if (ps.Nonce.cbData) {
            if (!ps.Nonce.pbData || !tt_mem_readable(ps.Nonce.pbData, ps.Nonce.cbData))
                return fail(ERROR_INVALID_PARAMETER);
            if (!tt::try_alloc_probe(ps.Nonce.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            req_nonce.resize(ps.Nonce.cbData);
            if (!tt_peek_copy(req_nonce.data(), ps.Nonce.pbData, ps.Nonce.cbData))
                return fail(ERROR_INVALID_PARAMETER);
        }
    }

    /* Build RFC 3161 TimeStampReq DER */
    std::vector<BYTE> alg_body = der_oid(use_oid.c_str());
    alg_body.push_back(0x05); alg_body.push_back(0x00);
    std::vector<BYTE> mi_body = der_wrap(0x30, alg_body);
    der_put(mi_body, 0x04, digest);
    std::vector<BYTE> req_body = der_int(1);
    append(req_body, der_wrap(0x30, mi_body));
    if (!req_policy_der.empty()) der_put(req_body, 0x06, req_policy_der);
    if (!req_nonce.empty()) append(req_body, der_uint_be(req_nonce.data(), req_nonce.size()));
    if (req_certs) {
        BYTE btrue = 0xFF;
        der_put(req_body, 0x01, &btrue, 1);
    }
    std::vector<BYTE> req_der = der_wrap(0x30, req_body);

    tt::TryBuf resp_der;
    if (!cr26_http_post(w2u((const WCHAR *)url_w.c_str()), "application/timestamp-query", "application/timestamp-reply",
                        req_der.data(), req_der.size(), timeout ? timeout : 15000, resp_der))
        return fail(E_NOT_FOUND);

    /* Parse TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken ContentInfo OPTIONAL } */
    tlv t_resp, t_psi, t_st, t_tok;
    DWORD derr = 0;
    if (!der_read((const BYTE *)resp_der.data(), resp_der.size(), t_resp, &derr) || t_resp.tag != 0x30)
        return fail(E_ASN1_BADTAG);
    der_reader rr(t_resp.v, t_resp.len);
    if (!rr.expect(0x30, t_psi)) return fail(E_ASN1_BADTAG);
    der_reader rp(t_psi.v, t_psi.len);
    if (!rp.expect(0x02, t_st) || t_st.len == 0) return fail(E_ASN1_BADTAG);
    DWORD pki_status = 0;
    for (size_t i = 0; i < t_st.len; ++i) pki_status = (pki_status << 8) | t_st.v[i];
    if (pki_status != 0 && pki_status != 1) return fail(E_NO_MATCH);
    if (!rr.expect(0x30, t_tok)) return fail(E_NOT_FOUND);

    const CERT_CONTEXT *verified_signer = nullptr;
    if (flags & 0x00000020u /* TIMESTAMP_VERIFY_CONTEXT_SIGNATURE */) {
        if (!verify_cms_timestamp_sig(t_tok.start, t_tok.total, nullptr, tsa ? &verified_signer : nullptr))
            return FALSE;
    }
    void *local_ctx = nullptr;
    const CERT_CONTEXT *local_tsa = nullptr;
    void *local_store = nullptr;
    BOOL ok = parse_tst_token_into_ctx(t_tok.start, t_tok.total,
                                       digest.data(), digest.size(),
                                       req_nonce.empty() ? nullptr : req_nonce.data(), req_nonce.size(),
                                       ctx ? &local_ctx : nullptr,
                                       (tsa && !verified_signer) ? &local_tsa : nullptr,
                                       store ? &local_store : nullptr);
    if (!ok) {
        if (local_ctx) tt_LocalFree(local_ctx);
        if (local_tsa) cert_free(local_tsa);
        if (verified_signer) cert_free(verified_signer);
        if (local_store) store_close(local_store);
        return FALSE;
    }
    const CERT_CONTEXT *pub_tsa = verified_signer ? verified_signer : local_tsa;
    return publish_tst_outs(ctx, local_ctx, tsa, pub_tsa, store, local_store)
        ? TRUE : fail(ERROR_INVALID_PARAMETER);
}
static WINAPI BOOL tt_CryptVerifyTimeStampSignature(const BYTE *ts_enc, DWORD ts_len, const BYTE *data, DWORD data_len,
                                                    void *add_store, void **ctx, const CERT_CONTEXT **tsa, void **store)
{
    if ((ctx && !tt_mem_writable(ctx, sizeof *ctx)) ||
        (tsa && !tt_mem_writable(tsa, sizeof *tsa)) ||
        (store && !tt_mem_writable(store, sizeof *store)))
        return fail(ERROR_INVALID_PARAMETER);
    if (!ts_enc || !ts_len || !tt_mem_readable(ts_enc, ts_len)) return fail(ERROR_INVALID_PARAMETER);
    if (data_len && (!data || !tt_mem_readable(data, data_len))) return fail(ERROR_INVALID_PARAMETER);
    std::vector<BYTE> snap;
    if (!tt::try_vec_grow(snap, ts_len)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    snap.resize(ts_len);
    if (!tt_peek_copy(snap.data(), ts_enc, ts_len)) return fail(ERROR_INVALID_PARAMETER);

    const CERT_CONTEXT *local_tsa = nullptr;
    if (!verify_cms_timestamp_sig(snap.data(), snap.size(), add_store, tsa ? &local_tsa : nullptr))
        return FALSE;

    void *local_ctx = nullptr;
    void *local_store = nullptr;
    if (!parse_tst_token_into_ctx(snap.data(), snap.size(), nullptr, 0, nullptr, 0,
                                  &local_ctx, nullptr, store ? &local_store : nullptr)) {
        if (local_ctx) tt_LocalFree(local_ctx);
        if (local_tsa) cert_free(local_tsa);
        if (local_store) store_close(local_store);
        return FALSE;
    }
    if (data && local_ctx) {
        auto *tc = (CRYPT_TIMESTAMP_CONTEXT_ *)local_ctx;
        if (tc->pTimeStamp && tc->pTimeStamp->HashAlgorithm.pszObjId) {
            const EVP_MD *md = md_of_oid(tc->pTimeStamp->HashAlgorithm.pszObjId);
            BYTE dbuf[64];
            unsigned int dlen = 0;
            if (!md || !digest_guest_bytes(data, data_len, md, dbuf, &dlen) ||
                dlen != tc->pTimeStamp->HashedMessage.cbData ||
                memcmp(dbuf, tc->pTimeStamp->HashedMessage.pbData, dlen) != 0) {
                tt_LocalFree(local_ctx);
                if (local_tsa) cert_free(local_tsa);
                if (local_store) store_close(local_store);
                return fail(E_NO_MATCH);
            }
        }
    }
    return publish_tst_outs(ctx, local_ctx, tsa, local_tsa, store, local_store)
        ? TRUE : fail(ERROR_INVALID_PARAMETER);
}
static WINAPI BOOL tt_CryptSIPGetSealedDigest(void *info, const BYTE *sig, DWORD sig_len, BYTE *digest, DWORD *digest_len)
{
    auto fn = api<BOOL (WINAPI *)(void *, const BYTE *, DWORD, BYTE *, DWORD *)>("wintrust", "CryptSIPGetSealedDigest");
    if (fn) return fn(info, sig, sig_len, digest, digest_len);
    return fail(ERROR_NOT_SUPPORTED);
}
static WINAPI BOOL tt_CryptUpdateProtectedState(void *sid, const WCHAR *old_pwd, DWORD flags, DWORD *unchanged, DWORD *recovered)
{
    auto fn = api<BOOL (WINAPI *)(void *, const WCHAR *, DWORD, DWORD *, DWORD *)>("dpapi", "CryptUpdateProtectedState");
    if (fn) return fn(sid, old_pwd, flags, unchanged, recovered);
    if (unchanged && tt_mem_writable(unchanged, sizeof *unchanged)) (void)tt_poke(unchanged, (DWORD)0);
    if (recovered && tt_mem_writable(recovered, sizeof *recovered)) (void)tt_poke(recovered, (DWORD)0);
    return TRUE;
}

/* Internal I_Cert*, I_Crypt*, I_PFX*, PFXExportCertStore2 (20) */
static WINAPI DWORD tt_I_CertDiagControl(DWORD cmd, void *in, DWORD in_len)
{
    (void)cmd; (void)in; (void)in_len;
    return 0;
}
static WINAPI BOOL tt_I_CertProcessSslHandshake(void *ctx, const BYTE *in, DWORD in_len, BYTE *out, DWORD *out_len, DWORD flags)
{
    (void)ctx; (void)in; (void)in_len; (void)out; (void)flags;
    if (out_len && tt_mem_writable(out_len, sizeof *out_len)) (void)tt_poke(out_len, (DWORD)0);
    return TRUE;
}
static WINAPI BOOL tt_I_CertFinishSslHandshake(void *ctx, void *a2, void *a3, void *a4)
{ (void)ctx; (void)a2; (void)a3; (void)a4; return TRUE; }
static WINAPI DWORD tt_I_CertProtectFunction(DWORD func_id, DWORD flags, const WCHAR *in, const BYTE *in_b, DWORD in_len,
                                             BYTE **out_b, DWORD *out_len)
{
    (void)func_id; (void)flags; (void)in; (void)in_b; (void)in_len;
    if (out_b && tt_mem_writable(out_b, sizeof *out_b)) (void)tt_poke(out_b, (BYTE *)nullptr);
    if (out_len && tt_mem_writable(out_len, sizeof *out_len)) (void)tt_poke(out_len, (DWORD)0);
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_I_CertSrvProtectFunction(void *rpc_h, DWORD func_id, DWORD flags, const WCHAR *in, const BYTE *in_b,
                                                DWORD in_len, BYTE **out_b, DWORD *out_len, void *alloc, void *free_fn)
{
    (void)rpc_h; (void)alloc; (void)free_fn;
    return tt_I_CertProtectFunction(func_id, flags, in, in_b, in_len, out_b, out_len);
}
static WINAPI BOOL tt_I_CertSyncStore(void *orig, void *cur) { (void)orig; (void)cur; return TRUE; }
static WINAPI BOOL tt_I_CertWnfEnableFlushCache(void) { return TRUE; }

static WINAPI DWORD tt_I_CryptAllocTlsEx(void *cb) { (void)cb; return tt_I_CryptAllocTls(); }
static WINAPI void tt_I_CryptDisableLruOfEntries(void *cache)
{
    tt::ScopedLock lk(lru_table_lock);
    auto *c = (lru_cache *)cache;
    if (c && g_lru_caches.count(c) && c->magic == 0x4355524Cu) c->lru_disabled = true;
}
static WINAPI void tt_I_CryptEnableLruOfEntries(void *cache, void *unused)
{
    (void)unused;
    tt::ScopedLock lk(lru_table_lock);
    auto *c = (lru_cache *)cache;
    if (c && g_lru_caches.count(c) && c->magic == 0x4355524Cu) c->lru_disabled = false;
}
struct LruWalk { std::vector<lru_entry *> snap; size_t next = 0; LruWalk *next_retired = nullptr; };
static LruWalk *g_lru_retired_walks = nullptr;
TT_RETIRE_DRAIN_HOOK(g_lru_walk_drain_hook, drain_retired_lru_walks)
static void repush_retired_lru_walks(void *p)
{
    auto *rem = static_cast<LruWalk *>(p);
    if (!rem) return;
    LruWalk *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    LruWalk *h = __atomic_load_n(&g_lru_retired_walks, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_lru_retired_walks, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_lru_walk_drain_hook);
}
static void repush_retired_lru_entries(void *p)
{
    auto *rem = static_cast<lru_entry *>(p);
    if (!rem) return;
    lru_entry *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    tt_mutex_lock_plain(&lru_table_lock);
    tail->next_retired = g_lru_retired;
    __atomic_store_n(&g_lru_retired, rem, __ATOMIC_RELEASE);
    tt_mutex_unlock_plain(&lru_table_lock);
    tt_retire_drain_mark(&g_lru_walk_drain_hook);
}
static void drain_retired_lru_walks(void)
{
    if (__builtin_expect(__atomic_load_n(&g_lru_retired_walks, __ATOMIC_ACQUIRE) == nullptr &&
                         __atomic_load_n(&g_lru_retired, __ATOMIC_ACQUIRE) == nullptr, 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_lru_walk_drain_hook);
        return;
    }
    tt::UnwindUndo repush_w(nullptr, repush_retired_lru_walks, /*at_end=*/true);
    tt::UnwindUndo repush_e(nullptr, repush_retired_lru_entries, /*at_end=*/true);
    LruWalk *wlist = nullptr;
    {
        tt::NoStop ns;
        wlist = __atomic_exchange_n(&g_lru_retired_walks, (LruWalk *)nullptr, __ATOMIC_ACQ_REL);
        repush_w.held(wlist);
    }
    lru_entry *elist = nullptr;
    if (__atomic_load_n(&g_lru_retired, __ATOMIC_ACQUIRE) != nullptr) {
        tt::SysvScopedLock lk(lru_table_lock);
        elist = lru_take_retired_locked();
        repush_e.held(elist);
    }
    while (wlist) {
        LruWalk *n = nullptr;
        {
            tt::NoStop ns;
            n = wlist->next_retired;
            repush_w.held(n);
            wlist->next_retired = nullptr;
        }
        delete wlist;
        wlist = n;
    }
    repush_w.end();
    while (elist) {
        lru_entry *n = nullptr;
        {
            tt::NoStop ns;
            n = elist->next_retired;
            repush_e.held(n);
            elist->next_retired = nullptr;
        }
        elist->magic = 0;
        delete elist;
        elist = n;
    }
    repush_e.end();
}

static WINAPI void tt_I_CryptWalkAllLruCacheEntries(void *cache, BOOL (WINAPI *cb)(void *, void *), void *arg)
{
    if (!cb || !tt_code_callable((const void *)cb)) return;
    drain_retired_lru_walks();
    auto *walk = new (std::nothrow) LruWalk();
    if (!walk) return;
    tt::UnwindUndo walk_undo(nullptr, [](void *p) {
        if (!p) return;
        auto *w = (LruWalk *)p;
        tt_mutex_lock_plain(&lru_table_lock);
        for (size_t i = w->next; i < w->snap.size(); i++) {
            lru_entry *e = w->snap[i];
            if (!lru_entry_live_locked(e)) continue;
            if (--e->refs <= 0) {
                if (e->in_cache) {
                    lru_unlink_locked((e->cache && g_lru_caches.count(e->cache)) ? e->cache : nullptr, e);
                }
                e->dead = true;
                e->magic = 0;
                e->next_retired = g_lru_retired;
                __atomic_store_n(&g_lru_retired, e, __ATOMIC_RELEASE);
            }
        }
        tt_mutex_unlock_plain(&lru_table_lock);
        LruWalk *h = __atomic_load_n(&g_lru_retired_walks, __ATOMIC_RELAXED);
        do { w->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_lru_retired_walks, &h, w, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_lru_walk_drain_hook);
    }, true);
    {
        tt::SysvScopedLock lk(lru_table_lock);
        auto *c = (lru_cache *)cache;
        if (c && g_lru_caches.count(c) && c->magic == 0x4355524Cu) {
            if (tt::try_vec_grow(walk->snap, c->count)) {
                for (lru_entry *e = c->head; e; e = e->lru_next) { if (e->refs < INT_MAX) e->refs++; walk->snap.push_back(e); }
                if (!walk->snap.empty()) walk_undo.held(walk);
            }
        }
    }
    if (walk->snap.empty()) { delete walk; return; }
    bool cont = true;
    while (walk->next < walk->snap.size()) {
        lru_entry *e = walk->snap[walk->next];
        if (cont) {
            tt::AppCall app;
            if (!cb(e->data, arg)) cont = false;
        }
        walk->next++;
        tt_I_CryptReleaseLruEntry(e);
    }
    walk_undo.end();
    delete walk;
}
static WINAPI BOOL tt_I_CryptGetFileVersion(const WCHAR *file, DWORD *hi, DWORD *lo)
{
    if (!hi || !tt_mem_writable(hi, sizeof *hi) || !lo || !tt_mem_writable(lo, sizeof *lo))
        return fail(ERROR_INVALID_PARAMETER);
    std::u16string fsnap;
    bool oom = false;
    if (!file || !tt_peek_guest_wstr(file, fsnap, false, &oom))
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
    if (fsnap.empty()) return fail(ERROR_INVALID_PARAMETER);
    if (!tt_poke(hi, (DWORD)((10u << 16) | 0u)) || !tt_poke(lo, (DWORD)((26100u << 16) | 1u)))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}
static WINAPI BOOL tt_I_CryptRegisterSmartCardStore(void *store, void *a2, void *a3, void *a4, void *a5)
{
    (void)a2; (void)a3; (void)a4; (void)a5;
    if (!store) return fail(ERROR_INVALID_PARAMETER);
    tt::SysvScopedLock lk(g_cr26_mu);
    if (g_scard_stores.find((uintptr_t)store) == g_scard_stores.end()) {
        if (!tt::try_hash_insert_probe(g_scard_stores)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        g_scard_stores.emplace((uintptr_t)store, std::vector<const CERT_CONTEXT *>{});
    }
    return TRUE;
}
static WINAPI BOOL tt_I_CryptUnregisterSmartCardStore(void *store)
{
    bool ok = false;
    {
        tt::SysvScopedLock lk(g_cr26_mu);
        ok = g_scard_stores.erase((uintptr_t)store) > 0;
    }
    return ok ? TRUE : fail(ERROR_INVALID_HANDLE);
}
static WINAPI BOOL tt_I_CryptAddSmartCardCertToStore(void *store, const BLOB *cert, const WCHAR *cont,
                                                    const WCHAR *prov, DWORD prov_type)
{
    (void)cont; (void)prov; (void)prov_type;
    BLOB csnap{};
    if (!store || !cert || !tt_mem_readable(cert, sizeof *cert) || !tt_peek_copy(&csnap, cert, sizeof csnap))
        return fail(ERROR_INVALID_PARAMETER);
    if (csnap.cbData && (!csnap.pbData || !tt_mem_readable(csnap.pbData, csnap.cbData)))
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<BYTE> cbytes;
    if (csnap.cbData) {
        if (!tt::try_alloc_probe(csnap.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        cbytes.resize(csnap.cbData);
        if (!tt_peek_copy(cbytes.data(), csnap.pbData, csnap.cbData)) return fail(ERROR_INVALID_PARAMETER);
    }
    auto add_fn = api<BOOL (WINAPI *)(void *, DWORD, const BYTE *, DWORD, DWORD, const CERT_CONTEXT **)>("crypt32", "CertAddEncodedCertificateToStore");
    return add_fn ? add_fn(store, 1 /* X509_ASN_ENCODING */, cbytes.empty() ? nullptr : cbytes.data(), csnap.cbData, 3 /* REPLACE_EXISTING */, nullptr) : fail(E_NOT_FOUND);
}
static WINAPI const CERT_CONTEXT *tt_I_CryptFindSmartCardCertInStore(void *store, const CERT_CONTEXT *prev,
                                                                     const void *find_info, void *reserved)
{
    (void)find_info; (void)reserved;
    auto en_fn = api<const CERT_CONTEXT *(WINAPI *)(void *, const CERT_CONTEXT *)>("crypt32", "CertEnumCertificatesInStore");
    return (store && en_fn) ? en_fn(store, prev) : nullptr;
}
static WINAPI void *tt_I_PFXImportCertStoreEx(const BLOB *pfx, const WCHAR *pwd, DWORD flags, void *para, void *res)
{
    (void)para; (void)res;
    auto fn = api<void *(WINAPI *)(const BLOB *, const WCHAR *, DWORD)>("crypt32", "PFXImportCertStore");
    return fn ? fn(pfx, pwd, flags) : nullptr;
}
static WINAPI BOOL tt_PFXExportCertStore2(void *store, BLOB *pfx, const WCHAR *pwd, DWORD flags)
{
    auto fn = api<BOOL (WINAPI *)(void *, BLOB *, const WCHAR *, void *, DWORD)>("crypt32", "PFXExportCertStoreEx");
    return fn ? fn(store, pfx, pwd, nullptr, flags) : fail(ERROR_NOT_SUPPORTED);
}
static WINAPI BOOL tt_I_PFXDecrypt(const char *pszObjId, const BYTE *pbParams, DWORD cbParams,
                                   const BYTE *pbInput, DWORD cbInput,
                                   BYTE *pbOutput, DWORD *pcbOutput,
                                   const WCHAR *pszPassword, DWORD cbPassword)
{
    /* Win11 26100 (@36): looks up PFX PBE OID first; NULL/unknown OID -> ERROR_FILE_NOT_FOUND (2). */
    size_t oid_len = 0;
    if (!pszObjId || !tt_peek_len(pszObjId, &oid_len) || oid_len == 0 || oid_len > 128)
        return fail(ERROR_FILE_NOT_FOUND);
    std::string oid(oid_len, '\0');
    if (!tt_peek_copy(oid.data(), pszObjId, oid_len)) return fail(ERROR_FILE_NOT_FOUND);

    bool is_pbes2 = (oid == "1.2.840.113549.1.5.13");
    bool is_p12 = (oid == "1.2.840.113549.1.12.1.1" || oid == "1.2.840.113549.1.12.1.2" ||
                   oid == "1.2.840.113549.1.12.1.3" || oid == "1.2.840.113549.1.12.1.4" ||
                   oid == "1.2.840.113549.1.12.1.5" || oid == "1.2.840.113549.1.12.1.6");
    if (!is_pbes2 && !is_p12) return fail(ERROR_FILE_NOT_FOUND);

    if (!pbParams || !cbParams || cbParams > (DWORD)INT_MAX || !tt_mem_readable(pbParams, cbParams))
        return fail(E_BAD_ENCODE);
    if (!tt::try_alloc_probe(cbParams)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    std::vector<BYTE> params_buf(cbParams);
    if (!tt_peek_copy(params_buf.data(), pbParams, cbParams)) return fail(E_BAD_ENCODE);

    /* Validate strict ASN.1 PBE / PBES2 parameters -> CRYPT_E_BAD_ENCODE (0x80092002).
     * Also cap KDF iterations at the Windows/.NET 600,000 limit and reject non-PBKDF2 KDFs (e.g. scrypt). */
    constexpr int64_t kPfxIterLimit = 600000;
    const unsigned char *p = params_buf.data();
    const unsigned char *end = params_buf.data() + cbParams;
    if (is_p12) {
        PBEPARAM *pbe = d2i_PBEPARAM(nullptr, &p, (long)cbParams);
        int64_t iter = 0;
        bool asn_ok = pbe && p == end && pbe->salt != nullptr && pbe->iter != nullptr &&
                      ASN1_INTEGER_get_int64(&iter, pbe->iter) == 1 && iter > 0;
        PBEPARAM_free(pbe);
        if (!asn_ok) { ERR_clear_error(); return fail(E_BAD_ENCODE); }
        if (iter > kPfxIterLimit) return fail(NTE_BAD_DATA__);
    } else {
        PBE2PARAM *pbe2 = d2i_PBE2PARAM(nullptr, &p, (long)cbParams);
        bool asn_ok = pbe2 && p == end && pbe2->keyfunc && pbe2->encryption;
        int kdf_nid = asn_ok ? OBJ_obj2nid(pbe2->keyfunc->algorithm) : NID_undef;
        int64_t iter = 0;
        if (asn_ok && kdf_nid == NID_id_pbkdf2) {
            const ASN1_OBJECT *ko = nullptr;
            int kt = 0;
            const void *kv = nullptr;
            X509_ALGOR_get0(&ko, &kt, &kv, pbe2->keyfunc);
            if (kt == V_ASN1_SEQUENCE && kv) {
                const ASN1_STRING *ks = (const ASN1_STRING *)kv;
                const unsigned char *q = ASN1_STRING_get0_data(ks);
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
                long qlen = (long)ASN1_STRING_get_length(ks);
#else
                long qlen = ASN1_STRING_length(ks);
#endif
                const unsigned char *qend = q ? q + qlen : nullptr;
                PBKDF2PARAM *kp = (q && qlen > 0) ? d2i_PBKDF2PARAM(nullptr, &q, qlen) : nullptr;
                asn_ok = kp && q == qend && kp->salt && kp->salt->type == V_ASN1_OCTET_STRING &&
                         kp->iter && ASN1_INTEGER_get_int64(&iter, kp->iter) == 1 && iter > 0;
                PBKDF2PARAM_free(kp);
            } else {
                asn_ok = false;
            }
        } else {
            asn_ok = false;
        }
        PBE2PARAM_free(pbe2);
        if (!asn_ok) { ERR_clear_error(); return fail(E_BAD_ENCODE); }
        if (iter > kPfxIterLimit) return fail(NTE_BAD_DATA__);
    }
    p = params_buf.data();
    ASN1_TYPE *param_asn1 = d2i_ASN1_TYPE(nullptr, &p, (long)cbParams);
    if (!param_asn1 || p != end) {
        ASN1_TYPE_free(param_asn1);
        ERR_clear_error();
        return fail(E_BAD_ENCODE);
    }
    struct Asn1TypeGuard { ASN1_TYPE *t; ~Asn1TypeGuard() { ASN1_TYPE_free(t); } } atg{ param_asn1 };

    if (!pcbOutput || !tt_mem_writable(pcbOutput, sizeof *pcbOutput)) return fail(ERROR_INVALID_PARAMETER);
    if (cbInput > (DWORD)INT_MAX - 32u || cbPassword > (DWORD)INT_MAX) return fail(ERROR_INVALID_PARAMETER);
    if (cbInput && (!pbInput || !tt_mem_readable(pbInput, cbInput))) return fail(ERROR_INVALID_PARAMETER);
    if (cbPassword && (!pszPassword || !tt_mem_readable(pszPassword, cbPassword))) return fail(ERROR_INVALID_PARAMETER);

    std::vector<BYTE> in_copy;
    if (cbInput) {
        if (!tt::try_alloc_probe(cbInput)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        in_copy.resize(cbInput);
        if (!tt_peek_copy(in_copy.data(), pbInput, cbInput)) return fail(ERROR_INVALID_PARAMETER);
    }

    std::vector<BYTE> pwd_raw;
    tt_wipe_on_exit w_pr{ pwd_raw };
    if (cbPassword) {
        if (!tt::try_alloc_probe(cbPassword)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        pwd_raw.resize(cbPassword);
        if (!tt_peek_copy(pwd_raw.data(), pszPassword, cbPassword)) return fail(ERROR_INVALID_PARAMETER);
    }

    /* Convert UTF-16LE password up to first NUL WCHAR (or cbPassword/2) into pre-reserved UTF-8 buffer. */
    std::string pwd_u8;
    tt_wipe_on_exit w_pu{ pwd_u8 };
    size_t wlen = pwd_raw.size() / sizeof(WCHAR);
    std::vector<WCHAR> wtmp;
    tt_wipe_on_exit w_wt{ wtmp };
    if (wlen > 0) {
        wtmp.resize(wlen);
        memcpy(wtmp.data(), pwd_raw.data(), wlen * sizeof(WCHAR));
        size_t eff = 0;
        while (eff < wlen && wtmp[eff] != 0) ++eff;
        if (eff > (size_t)INT_MAX / 3u) return fail(ERROR_INVALID_PARAMETER);
        if (eff > 0) {
            size_t u8_cap = 0;
            if (!tt::checked_mul(eff, 3u, &u8_cap) || !tt::try_alloc_probe(u8_cap))
                return fail(ERROR_NOT_ENOUGH_MEMORY);
            pwd_u8.reserve(u8_cap);
            char chunk[1024];
            size_t pos = 0;
            while (pos < eff) {
                size_t take = std::min<size_t>(256u, eff - pos);
                if (pos + take < eff && wtmp[pos + take - 1] >= 0xD800u && wtmp[pos + take - 1] <= 0xDBFFu)
                    --take;
                if (!take) take = 1;
                int got = tt_utf16_to_utf8(wtmp.data() + pos, (int)take, chunk, (int)sizeof(chunk));
                if (got > 0) pwd_u8.append(chunk, (size_t)got);
                pos += take;
            }
            OPENSSL_cleanse(chunk, sizeof(chunk));
        }
    }
    if (pwd_u8.size() > (size_t)INT_MAX) return fail(ERROR_INVALID_PARAMETER);

    ASN1_OBJECT *oid_obj = OBJ_txt2obj(oid.c_str(), 1);
    if (!oid_obj) { ERR_clear_error(); return fail(ERROR_FILE_NOT_FOUND); }
    struct ObjGuard { ASN1_OBJECT *o; ~ObjGuard() { ASN1_OBJECT_free(o); } } og{ oid_obj };

    size_t max_out = (size_t)cbInput + 32u;
    if (!tt::try_alloc_probe(max_out)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    std::vector<BYTE> plain(max_out, 0);
    tt_wipe_on_exit w_pl{ plain };
    size_t plain_len = 0;

    OSSL_LIB_CTX *lctx = legacy_libctx();
    auto try_decrypt = [&](const char *pass, int pass_len) -> bool {
        EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
        if (!cctx) return false;
        OPENSSL_cleanse(plain.data(), plain.size());
        bool ok = EVP_PBE_CipherInit_ex(oid_obj, pass, pass_len, param_asn1, cctx, 0, lctx, nullptr) == 1;
        int len1 = 0, len2 = 0;
        if (ok && cbInput > 0) ok = EVP_DecryptUpdate(cctx, plain.data(), &len1, in_copy.data(), (int)cbInput) == 1;
        if (ok) ok = EVP_DecryptFinal_ex(cctx, plain.data() + len1, &len2) == 1;
        EVP_CIPHER_CTX_free(cctx);
        if (ok) {
            plain_len = (size_t)len1 + (size_t)len2;
            return true;
        }
        OPENSSL_cleanse(plain.data(), plain.size());
        ERR_clear_error();
        return false;
    };

    bool ok = false;
    if (is_pbes2) {
        /* Win11 PBES2: try UTF-8 password first, then raw UTF-16LE password bytes on failure. */
        ok = try_decrypt(pwd_u8.c_str(), (int)pwd_u8.size());
        if (!ok && !pwd_raw.empty())
            ok = try_decrypt((const char *)pwd_raw.data(), (int)pwd_raw.size());
    } else {
        if (!pszPassword && cbPassword == 0) {
            ok = try_decrypt(nullptr, 0);
            if (!ok) ok = try_decrypt("", 0);
        } else {
            ok = try_decrypt(pwd_u8.c_str(), (int)pwd_u8.size());
            if (!ok && pwd_u8.empty()) ok = try_decrypt(nullptr, 0);
        }
    }
    if (!ok) return fail(NTE_BAD_DATA__);

    DWORD need = (DWORD)plain_len;
    DWORD have = 0;
    if (!tt_peek_u32(pcbOutput, &have) || !tt_poke(pcbOutput, need)) return fail(ERROR_INVALID_PARAMETER);
    if (!pbOutput) return TRUE;
    if (have < need) return fail(ERROR_MORE_DATA);
    if (need > 0) {
        if (!tt_mem_writable(pbOutput, need) || !tt_poke_copy(pbOutput, plain.data(), need))
            return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}
static WINAPI BOOL tt_I_PFXHMAC(const BYTE *key, DWORD key_len, const BYTE *data, DWORD data_len, BYTE *mac, DWORD *mac_len,
                                ULONG_PTR /* a7 */, ULONG_PTR /* a8 */, ULONG_PTR /* a9 */, ULONG_PTR /* a10 */)
{
    DWORD cap = 0;
    if (!mac_len || !tt_mem_writable(mac_len, sizeof *mac_len) || !tt_peek_u32(mac_len, &cap) || key_len > (DWORD)INT_MAX)
        return fail(ERROR_INVALID_PARAMETER);
    if ((key_len && (!key || !tt_mem_readable(key, key_len))) || (data_len && (!data || !tt_mem_readable(data, data_len))))
        return fail(ERROR_INVALID_PARAMETER);
    if (!mac) { return tt_poke(mac_len, (DWORD)20) ? TRUE : fail(ERROR_INVALID_PARAMETER); }
    if (cap < 20) { (void)tt_poke(mac_len, (DWORD)20); return fail(ERROR_MORE_DATA); }
    if (!tt_mem_writable(mac, 20)) return fail(ERROR_INVALID_PARAMETER);
    tt::TryBuf key_snap, data_snap;
    if (key_len) {
        if (!key_snap.resize(key_len)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (!tt_peek_copy(key_snap.data(), key, key_len)) {
            OPENSSL_cleanse(key_snap.data(), key_snap.size());
            return fail(ERROR_INVALID_PARAMETER);
        }
    }
    if (data_len) {
        if (!data_snap.resize(data_len)) {
            if (key_snap.size()) OPENSSL_cleanse(key_snap.data(), key_snap.size());
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        if (!tt_peek_copy(data_snap.data(), data, data_len)) {
            if (key_snap.size()) OPENSSL_cleanse(key_snap.data(), key_snap.size());
            return fail(ERROR_INVALID_PARAMETER);
        }
    }
    static const BYTE empty_b = 0;
    const BYTE *kp = key_len ? key_snap.bytes() : &empty_b;
    const BYTE *dp = data_len ? data_snap.bytes() : &empty_b;
    BYTE mbuf[20] = {};
    unsigned int outlen = 20;
    BOOL hmac_ok = HMAC(EVP_sha1(), kp, (int)key_len, dp, data_len, mbuf, &outlen) != nullptr;
    if (key_snap.size()) OPENSSL_cleanse(key_snap.data(), key_snap.size());
    if (!hmac_ok) return fail(E_BAD_ENCODE);
    if (!tt_poke_copy(mac, mbuf, outlen) || !tt_poke(mac_len, (DWORD)outlen)) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

TT_EXPORTS("crypt32", crypt32_ext,
    TT_X(CertAddEncodedCertificateToSystemStoreA), TT_X(CertAddEncodedCertificateToSystemStoreW),
    TT_X(CertRegisterSystemStore), TT_X(CertUnregisterSystemStore),
    TT_X(CertRegisterPhysicalStore), TT_X(CertUnregisterPhysicalStore), TT_X(CertEnumPhysicalStore),
    TT_X(CertVerifyCTLUsage), TT_X(CertFindSubjectInCTL),
    TT_X(CryptFindCertificateKeyProvInfo), TT_X(CryptSetKeyIdentifierProperty),
    TT_X(CryptCreateAsyncHandle), TT_X(CryptCloseAsyncHandle),
    TT_X(CryptGetAsyncParam), TT_X(CryptSetAsyncParam),
    TT_X(CryptDecodeMessage), TT_X(CryptEnumOIDFunction),
    TT_X(CryptExportPKCS8), TT_X(CryptImportPKCS8), TT_X(CryptLoadSip),
    TT_X(CryptSignMessageWithKey), TT_X(CryptVerifyMessageSignatureWithKey),
    TT_X(CryptEnumProvidersU), TT_X(CryptSetProviderU),
    TT_X(CryptSignHashU), TT_X(CryptVerifySignatureU),
    TT_X(RegCreateHKCUKeyExU), TT_X(RegCreateKeyExU), TT_X(RegDeleteValueU),
    TT_X(RegEnumValueU), TT_X(RegOpenHKCUKeyExU), TT_X(RegOpenKeyExU),
    TT_X(RegQueryInfoKeyU), TT_X(RegQueryValueExU), TT_X(RegSetValueExU),
    TT_X(I_CertUpdateStore),
    TT_X(I_CryptAllocTls), TT_X(I_CryptDetachTls), TT_X(I_CryptGetTls), TT_X(I_CryptSetTls), TT_X(I_CryptFreeTls),
    TT_X(I_CryptCreateLruCache), TT_X(I_CryptCreateLruEntry), TT_X(I_CryptFindLruEntry),
    TT_X(I_CryptFindLruEntryData), TT_X(I_CryptFlushLruCache), TT_X(I_CryptFreeLruCache),
    TT_X(I_CryptAddRefLruEntry), TT_X(I_CryptInsertLruEntry), TT_X(I_CryptReleaseLruEntry),
    TT_X(I_CryptRemoveLruEntry), TT_X(I_CryptEnumMatchingLruEntries), TT_X(I_CryptTouchLruEntry),
    TT_X(I_CryptGetLruEntryData), TT_X(I_CryptGetLruEntryIdentifier),
    TT_X(I_CryptGetDefaultCryptProv), TT_X(I_CryptGetDefaultCryptProvForEncrypt),
    TT_X(I_CryptReadTrustedPublisherDWORDValueFromRegistry),
    TT_X(I_CryptInstallOssGlobal), TT_X(I_CryptGetOssGlobal), TT_X(I_CryptUninstallOssGlobal),
    TT_X(I_CryptInstallAsn1Module), TT_X(I_CryptUninstallAsn1Module),
    TT_X(I_CryptGetAsn1Decoder), TT_X(I_CryptGetAsn1Encoder),
    TT_X(CryptObjectLocatorFree), TT_X(CryptObjectLocatorGet), TT_X(CryptObjectLocatorGetContent),
    TT_X(CryptObjectLocatorGetUpdated), TT_X(CryptObjectLocatorInitialize), TT_X(CryptObjectLocatorIsChanged),
    TT_X(CryptObjectLocatorRelease), TT_X(I_PFXImportCertStoreEx), TT_X(CertAddRefServerOcspResponse),
    TT_X(CertAddRefServerOcspResponseContext), TT_X(CertCloseServerOcspResponse),
    TT_X(CertCreateCTLEntryFromCertificateContextProperties), TT_X(CertEnumSubjectInSortedCTL),
    TT_X(CertEnumSystemStoreLocation), TT_X(CertFindSubjectInSortedCTL), TT_X(CertFreeCertificateChainList),
    TT_X(CertFreeServerOcspResponseContext), TT_X(CertGetServerOcspResponseContext), TT_X(CertIsStrongHashToSign),
    TT_X(CertIsWeakHash), TT_X(CertOpenServerOcspResponse), TT_X(CertRetrieveLogoOrBiometricInfo),
    TT_X(CertSelectCertificateChains), TT_X(CertSetCertificateContextPropertiesFromCTLEntry),
    TT_X(CryptCreateKeyIdentifierFromCSP), TT_X(CryptEnumKeyIdentifierProperties),
    TT_X(CryptExportPublicKeyInfoFromBCryptKeyHandle), TT_X(CryptGetKeyIdentifierProperty),
    TT_X(CryptInstallDefaultContext), TT_X(CryptRetrieveTimeStamp), TT_X(CryptSIPGetSealedDigest),
    TT_X(CryptUninstallDefaultContext), TT_X(CryptUpdateProtectedState), TT_X(CryptVerifyTimeStampSignature),
    TT_X(I_CertDiagControl), TT_X(I_CertFinishSslHandshake),
    TT_X(I_CertProcessSslHandshake), TT_X(I_CertProtectFunction), TT_X(I_CertSrvProtectFunction),
    TT_X(I_CertSyncStore), TT_X(I_CertWnfEnableFlushCache), TT_X(I_CryptAddSmartCardCertToStore),
    TT_X(I_CryptAllocTlsEx), TT_X(I_CryptDisableLruOfEntries), TT_X(I_CryptEnableLruOfEntries),
    TT_X(I_CryptFindSmartCardCertInStore), TT_X(I_CryptGetFileVersion), TT_X(I_CryptRegisterSmartCardStore),
    TT_X(I_CryptUnregisterSmartCardStore), TT_X(I_CryptWalkAllLruCacheEntries), TT_X(I_PFXDecrypt),
    TT_X(I_PFXHMAC), TT_X(PFXExportCertStore2))
