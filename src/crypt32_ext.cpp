/*
 * crypt32_ext.cpp: extended crypt32 system/physical store registration, CTL usage verification,
 * key-prov discovery, key identifier properties, I_CertUpdateStore, and I_Crypt* internal helpers.
 */
#include "crypt_int.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/reg_list.h"
#include "util/reg_set.h"
#include "util/unwind_undo.h"
#include "util/io_threads.h"
extern bool tt_process_only_exiter(void);   /* process_thread.cpp */
#include <algorithm>
#include <climits>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <pthread.h>
#include <string.h>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <new>

using namespace cr;

namespace {

template <class F> inline F api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }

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

static bool extract_sys_store(const void *pv, DWORD flags, HANDLE &root_out, std::string &path_out)
{
    if (!pv) return false;
    DWORD loc = (flags >> 16) & 0xFFu;
    if (!loc || loc > 9 || loc == 3) return false;
    if (flags & CERT_SYS_STORE_RELOCATE_FLAG_) {
        if (!tt_mem_readable(pv, sizeof(CERT_SYS_RELOC_PARA_))) return false;
        CERT_SYS_RELOC_PARA_ rp{};
        memcpy(&rp, pv, sizeof rp);
        size_t len = 0;
        if (!rp.pwszSystemStore || !tt_peek_len(rp.pwszSystemStore, &len) || len == 0) return false;
        root_out = rp.hKeyBase ? rp.hKeyBase : sys_store_root(flags);
        path_out = w2u(rp.pwszSystemStore);
        return true;
    }
    size_t len = 0;
    if (!tt_peek_len((const WCHAR *)pv, &len) || len == 0) return false;
    root_out = sys_store_root(flags);
    path_out = system_store_key(loc, w2u((const WCHAR *)pv));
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
        props.push_back({ (DWORD)pid, std::move(v.data) });
    }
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
    bool in_cache = false;
    bool suppress_removal = false;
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
    bool lru_disabled = false;
    void (WINAPI *on_removal)(void *, void *) = nullptr;
    std::vector<lru_entry *> entries; /* LRU at front(), MRU at back() */
};
pthread_mutex_t lru_table_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<lru_cache *> g_lru_caches;
std::unordered_set<lru_entry *> g_lru_entries;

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
    if (!id || !tt_mem_readable(id, sizeof(BLOB))) return false;
    BLOB b;
    memcpy(&b, id, sizeof b);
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

/* Must be called with lru_table_lock held. Moves e to MRU back of c->entries if present. */
static void lru_touch_locked(lru_cache *c, lru_entry *e)
{
    if (c->lru_disabled) return;
    auto it = std::find(c->entries.begin(), c->entries.end(), e);
    if (it != c->entries.end() && std::next(it) != c->entries.end()) {
        c->entries.erase(it);
        c->entries.push_back(e);
    }
}

/* Must be called with lru_table_lock held. Evicts front() if over max_entries (0 = unlimited); returns entry to destroy outside lock or nullptr. */
static lru_entry *lru_evict_if_full_locked(lru_cache *c)
{
    if (c->lru_disabled || c->max_entries == 0 || c->entries.size() <= c->max_entries) return nullptr;
    lru_entry *evicted = c->entries.front();
    c->entries.erase(c->entries.begin());
    evicted->in_cache = false;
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
    size_t len = 0;
    if (!tt_peek_len(store_name, &len) || len == 0) return fail(E_INVALIDARG_);
    tt::A16 w(store_name);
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
    if (reserved || !phys_name || !info || !tt_mem_readable(info, sizeof(DWORD)))
        return fail(ERROR_FILE_NOT_FOUND);
    DWORD cb_size = 0;
    memcpy(&cb_size, &info->cbSize, sizeof cb_size);
    if (cb_size < sizeof(CERT_PHYS_STORE_INFO_) || !tt_mem_readable(info, sizeof(CERT_PHYS_STORE_INFO_)))
        return fail(ERROR_FILE_NOT_FOUND);
    CERT_PHYS_STORE_INFO_ snap{};
    memcpy(&snap, info, sizeof snap);
    std::u16string pname_w;
    if (!tt_read_guest_wstr(phys_name, pname_w, 256) || pname_w.empty()) return fail(ERROR_FILE_NOT_FOUND);
    HANDLE root = nullptr;
    std::string sub;
    if (!extract_sys_store(sys_store, flags, root, sub)) return fail(ERROR_FILE_NOT_FOUND);

    if (snap.OpenParameters.cbData > 0 && (!snap.OpenParameters.pbData || !tt_mem_readable(snap.OpenParameters.pbData, snap.OpenParameters.cbData)))
        return fail(E_INVALIDARG_);
    std::vector<BYTE> open_params;
    if (snap.OpenParameters.cbData > 0) {
        if (!tt::try_alloc_probe(snap.OpenParameters.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        open_params.resize(snap.OpenParameters.cbData);
        memcpy(open_params.data(), snap.OpenParameters.pbData, snap.OpenParameters.cbData);
    }
    size_t prov_slen = 0;
    bool prov_is_str = ((uintptr_t)snap.pszOpenStoreProvider >> 16) != 0;
    std::string prov_str;
    if (prov_is_str) {
        if (!tt_safe_strnlen(snap.pszOpenStoreProvider, 1, 512, &prov_slen))
            return fail(E_INVALIDARG_);
        prov_str.assign(snap.pszOpenStoreProvider, prov_slen);
    }

    std::string full = sub + "\\PhysicalStores\\" + w2u((const WCHAR *)pname_w.c_str());
    tt::RegSet reg;
    LONG rc = reg.open(root, u2w(full));
    auto set = [&](const char16_t *n, DWORD type, const void *d, size_t cb) { if (!rc) rc = reg.set(n, type, d, cb); };
    set(u"OpenFlags", 4, &snap.dwOpenFlags, sizeof(DWORD));
    set(u"Flags", 4, &snap.dwFlags, sizeof(DWORD));
    set(u"Priority", 4, &snap.dwPriority, sizeof(DWORD));
    set(u"OpenEncodingType", 4, &snap.dwOpenEncodingType, sizeof(DWORD));
    if (prov_is_str) {
        std::vector<WCHAR> wprov = u2w(prov_str);
        set(u"OpenStoreProvider", 1, wprov.data(), wprov.size() * 2);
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
    size_t plen = 0;
    if (phys_name && !tt_peek_len(phys_name, &plen)) return fail(ERROR_FILE_NOT_FOUND);
    const bool reloc = flags & CERT_SYS_STORE_RELOCATE_FLAG_;
    if (!reloc && (!sys_store || (tt_mem_readable(sys_store, 2) && !*(const WCHAR *)sys_store))) return fail(E_INVALIDARG_);
    HANDLE root = nullptr;
    std::string sub;
    if (!extract_sys_store(sys_store, flags, root, sub)) return fail(ERROR_FILE_NOT_FOUND);
    if (DWORD e = system_store_name_error(reloc ? 1 /* a plain name */ : (flags & CERT_SYS_STORE_LOC_MASK_) >> 16, reloc ? sub : w2u((const WCHAR *)sys_store))) return fail(e);
    if (plen && phys_name[0] == '\\') return fail(161 /* ERROR_BAD_PATHNAME */);
    typedef LONG (WINAPI *rd_t)(HANDLE, const WCHAR *);
    auto rdeltree = api<rd_t>("advapi32", "RegDeleteTreeW");
    if (!rdeltree) return fail(E_NOTIMPL_);
    sub += "\\PhysicalStores";
    if (phys_name) {   /* "p\" is p, "p\sub" only that, and "" the key of them all (Win11 26100) */
        std::string phys = w2u(phys_name);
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

    tt::UnwindUndo recs_undo(recs_p, [](void *p) { delete (std::vector<phys_rec> *)p; }, true);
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
    if (!subj || !subj_usage || !status ||
        !tt_mem_readable(subj_usage, sizeof(USAGE)) ||
        !tt_mem_writable(status, sizeof(DWORD)) ||
        __atomic_load_n(&status->cbSize, __ATOMIC_RELAXED) < sizeof(CTL_VERIFY_USAGE_STATUS_) ||
        !tt_mem_writable(status, sizeof(CTL_VERIFY_USAGE_STATUS_)))
        return fail(E_INVALIDARG_);
    CTL_VERIFY_USAGE_PARA_ para_snap{};
    bool has_para = false;
    if (para) {
        if (!tt_mem_readable(para, sizeof(DWORD)) ||
            __atomic_load_n(&para->cbSize, __ATOMIC_RELAXED) < sizeof(CTL_VERIFY_USAGE_PARA_) ||
            !tt_mem_readable(para, sizeof(CTL_VERIFY_USAGE_PARA_)))
            return fail(E_INVALIDARG_);
        memcpy(&para_snap, para, sizeof para_snap);
        has_para = true;
    }

    if (!(enc & 0xFFFFu)) return fail(E_UNEXPECTED_ENCODING);

    USAGE su_snap;
    memcpy(&su_snap, subj_usage, sizeof su_snap);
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
            size_t ulen = 0;
            if (!oid_p || !tt_safe_cstrnlen(oid_p, 512, &ulen))
                return fail(E_INVALIDARG_);
            std::string oid_s;
            if (ulen > oid_s.max_size()) return fail(ERROR_NOT_ENOUGH_MEMORY);
            if (ulen > oid_s.capacity()) {
                size_t sprobe = 0;
                if (!tt::checked_add(ulen, (size_t)65u, &sprobe) || !tt::try_alloc_probe(sprobe))
                    return fail(ERROR_NOT_ENOUGH_MEMORY);
            }
            oid_s.resize(ulen);
            if (ulen && !tt_peek_copy(oid_s.data(), oid_p, ulen))
                return fail(E_INVALIDARG_);
            usage_oids.push_back(std::move(oid_s));
        }
    }
    std::vector<BYTE> list_id;
    if (has_para && para_snap.ListIdentifier.cbData > 0) {
        if (!para_snap.ListIdentifier.pbData ||
            !tt_mem_readable(para_snap.ListIdentifier.pbData, para_snap.ListIdentifier.cbData))
            return fail(E_INVALIDARG_);
        if (!tt::try_alloc_probe(para_snap.ListIdentifier.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        list_id.assign(para_snap.ListIdentifier.pbData, para_snap.ListIdentifier.pbData + para_snap.ListIdentifier.cbData);
    }
    std::vector<void *> signer_stores;
    if (para_snap.cSignerStore) {
        size_t ss_bytes = 0;
        if (!para_snap.rghSignerStore || !tt::checked_mul((size_t)para_snap.cSignerStore, sizeof(void *), &ss_bytes) ||
            !tt_mem_readable(para_snap.rghSignerStore, ss_bytes))
            return fail(E_INVALIDARG_);
        if (!tt::try_alloc_probe(ss_bytes)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        signer_stores.assign(para_snap.rghSignerStore, para_snap.rghSignerStore + para_snap.cSignerStore);
    }

    status->dwError = E_INVALIDARG_;
    status->dwFlags = 0;
    status->dwCtlEntryIndex = 0;
    status->dwSignerIndex = 0;
    if (status->ppCtl && tt_mem_writable(status->ppCtl, sizeof(void *))) *status->ppCtl = nullptr;
    if (status->ppSigner && tt_mem_writable(status->ppSigner, sizeof(void *))) *status->ppSigner = nullptr;

    /* Compute subject identifier bytes (SHA-256, SHA-1, MD5 for certs) */
    std::vector<BYTE> subj_sha256, subj_sha1, subj_md5, subj_raw;
    if (subj_type == CTL_CERT_SUBJECT_TYPE_) {
        if (!tt_mem_readable(subj, sizeof(CERT_CONTEXT))) return fail(E_INVALIDARG_);
        CERT_CONTEXT cc;
        memcpy(&cc, subj, sizeof cc);
        if (!cc.pbCertEncoded || !cc.cbCertEncoded || !tt_mem_readable(cc.pbCertEncoded, cc.cbCertEncoded))
            return fail(E_INVALIDARG_);
        subj_sha256.resize(32);
        unsigned int dlen = 32;
        EVP_Digest(cc.pbCertEncoded, cc.cbCertEncoded, subj_sha256.data(), &dlen, EVP_sha256(), nullptr);
        subj_sha1.resize(20);
        dlen = 20;
        EVP_Digest(cc.pbCertEncoded, cc.cbCertEncoded, subj_sha1.data(), &dlen, EVP_sha1(), nullptr);
        subj_md5.resize(16);
        dlen = 16;
        EVP_Digest(cc.pbCertEncoded, cc.cbCertEncoded, subj_md5.data(), &dlen, EVP_md5(), nullptr);
    } else if (subj_type == CTL_ANY_SUBJECT_TYPE_) {
        if (!tt_mem_readable(subj, sizeof(CTL_ANY_SUBJECT_INFO_))) return fail(E_INVALIDARG_);
        CTL_ANY_SUBJECT_INFO_ any;
        memcpy(&any, subj, sizeof any);
        if (!any.SubjectIdentifier.pbData || !any.SubjectIdentifier.cbData ||
            !tt_mem_readable(any.SubjectIdentifier.pbData, any.SubjectIdentifier.cbData))
            return fail(E_INVALIDARG_);
        if (!tt::try_alloc_probe(any.SubjectIdentifier.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        subj_raw.assign(any.SubjectIdentifier.pbData, any.SubjectIdentifier.pbData + any.SubjectIdentifier.cbData);
    }   /* another type is in no list */

    /* Gather stores to search */
    std::vector<void *> stores;
    void *owned_trust = nullptr;
    if (has_para && para_snap.cCtlStore > 0) {
        size_t cs_bytes = 0;
        if (!para_snap.rghCtlStore || !tt::checked_mul((size_t)para_snap.cCtlStore, sizeof(void *), &cs_bytes) ||
            !tt_mem_readable(para_snap.rghCtlStore, cs_bytes))
            return fail(E_INVALIDARG_);
        if (!tt::try_alloc_probe(cs_bytes)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        stores.reserve(para_snap.cCtlStore);
        for (DWORD i = 0; i < para_snap.cCtlStore; i++) if (para_snap.rghCtlStore[i]) stores.push_back(para_snap.rghCtlStore[i]);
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
                        status->dwError = 0;
                        status->dwCtlEntryIndex = idx;
                        if (status->ppCtl && tt_mem_writable(status->ppCtl, sizeof(void *)))
                            *status->ppCtl = dup_ctl(ctl);
                        status->dwSignerIndex = signer_idx;
                        if (status->ppSigner && tt_mem_writable(status->ppSigner, sizeof(void *))) {
                            *status->ppSigner = signer;
                            signer = nullptr;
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
    if (!matched) { status->dwError = err; return fail(err); }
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
    if (reserved || !tt_mem_readable(key_id, sizeof(BLOB)))
        return fail(E_INVALIDARG_);
    BLOB kid;
    memcpy(&kid, key_id, sizeof kid);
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
    if (!kid_snap.append(kid.pbData, kid.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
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
        tt::ScopedLock lk(keyid_lock);
        keyid_load_one_locked(k);
        auto it = g_keyids.find(k);
        if (it == g_keyids.end()) return fail(ERROR_FILE_NOT_FOUND);
        LONG rc = api<rd_t>("advapi32", "RegDeleteKeyW")(reg_root, wsub.data());
        if (rc && rc != ERROR_FILE_NOT_FOUND) return fail((DWORD)rc);
        g_keyids.erase(it);
        return TRUE;
    }
    if (!data) {   /* one property; an unknown identifier is created empty (Win11 26100) */
        tt::ScopedLock lk(keyid_lock);
        keyid_load_one_locked(k);
        auto it = g_keyids.find(k);
        if (it != g_keyids.end() && keyid_corrupt(it->second)) return fail(E_FILE_ERROR);
        HANDLE hk = nullptr;
        LONG rc = api<rc_t>("advapi32", "RegCreateKeyExW")(reg_root, wsub.data(), 0, nullptr, 0, 0x20006, nullptr, &hk, nullptr);
        if (rc) return fail((DWORD)rc);
        rc = api<rd_t>("advapi32", "RegDeleteValueW")(hk, wval.data());
        rclose(hk);
        if (rc && rc != ERROR_FILE_NOT_FOUND) return fail((DWORD)rc);
        auto &props = g_keyids[k];
        for (size_t i = 0; i < props.size(); i++)
            if (props[i].id == prop_id) { props.erase(props.begin() + (long)i); break; }
        return TRUE;
    }

    std::vector<BYTE> payload;
    if (prop_id == 2 /* CERT_KEY_PROV_INFO_PROP_ID */) {
        if (!tt_mem_readable(data, sizeof(KEY_PROV_INFO))) return fail(E_INVALIDARG_);
        KEY_PROV_INFO kpi{};
        memcpy(&kpi, data, sizeof kpi);
        size_t clen = 0, plen = 0;
        if (kpi.pwszContainerName && !tt_peek_len(kpi.pwszContainerName, &clen)) return fail(E_INVALIDARG_);
        if (kpi.pwszProvName && !tt_peek_len(kpi.pwszProvName, &plen)) return fail(E_INVALIDARG_);
        size_t pp_bytes = 0;
        if (kpi.cProvParam > 0 && (!kpi.rgProvParam || !tt::checked_mul((size_t)kpi.cProvParam, sizeof(KEY_PROV_PARAM), &pp_bytes) ||
                                   !tt_mem_readable(kpi.rgProvParam, pp_bytes)))
            return fail(E_INVALIDARG_);
        for (DWORD i = 0; i < kpi.cProvParam; i++)
            if (kpi.rgProvParam[i].cbData && (!kpi.rgProvParam[i].pbData || !tt_mem_readable(kpi.rgProvParam[i].pbData, kpi.rgProvParam[i].cbData)))
                return fail(E_INVALIDARG_);
        /* the same stored form as the certificate property, so Get/Enum hand back a real CRYPT_KEY_PROV_INFO */
        if (!kpi_flatten(&kpi, payload)) return fail(E_INVALIDARG_);
    } else if (prop_id == 1 /* CERT_KEY_PROV_HANDLE_PROP_ID */ ||
               prop_id == 78 /* CERT_NCRYPT_KEY_HANDLE_PROP_ID */ ||
               prop_id == 79 /* CERT_HCRYPTPROV_OR_NCRYPT_KEY_HANDLE_PROP_ID */) {
        if (!tt_mem_readable(data, sizeof(ULONG_PTR))) return fail(E_INVALIDARG_);
        payload.assign((const BYTE *)data, (const BYTE *)data + sizeof(ULONG_PTR));
    } else if (prop_id == 5 /* CERT_KEY_CONTEXT_PROP_ID */) {
        if (!tt_mem_readable(data, sizeof(KEY_CONTEXT))) return fail(E_INVALIDARG_);
        KEY_CONTEXT kc{};
        memcpy(&kc, data, sizeof kc);
        if (kc.cbSize < sizeof(KEY_CONTEXT)) return fail(E_INVALIDARG_);
        payload.assign((const BYTE *)&kc, (const BYTE *)&kc + sizeof(kc));
    } else if (prop_id == 6 /* CERT_KEY_SPEC_PROP_ID */ ||
               prop_id == 14 /* CERT_ACCESS_STATE_PROP_ID */ ||
               prop_id == 92 /* CERT_SUBJECT_PUB_KEY_BIT_LENGTH_PROP_ID */) {
        if (!tt_mem_readable(data, sizeof(DWORD))) return fail(E_INVALIDARG_);
        payload.assign((const BYTE *)data, (const BYTE *)data + sizeof(DWORD));
    } else if (prop_id == 27 /* CERT_DATE_STAMP_PROP_ID */) {
        if (!tt_mem_readable(data, sizeof(FT))) return fail(E_INVALIDARG_);
        payload.assign((const BYTE *)data, (const BYTE *)data + sizeof(FT));
    } else {
        if (!tt_mem_readable(data, sizeof(BLOB))) return fail(E_INVALIDARG_);
        BLOB b{};
        memcpy(&b, data, sizeof b);
        if (b.cbData && (!b.pbData || !tt_mem_readable(b.pbData, b.cbData)))
            return fail(E_INVALIDARG_);
        if (b.cbData) {
            if (!tt::try_alloc_probe(b.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            payload.assign(b.pbData, b.pbData + b.cbData);
        }
    }

    {
        tt::ScopedLock lk(keyid_lock);
        keyid_load_one_locked(k);
        auto it = g_keyids.find(k);
        if (it != g_keyids.end() && keyid_corrupt(it->second)) return fail(E_FILE_ERROR);
        if (it != g_keyids.end() && (flags & KEYID_SET_NEW))
            for (auto &x : it->second) if (x.id == prop_id) return fail(E_EXISTS);
        /* handle properties (HCRYPTPROV, KEY_CONTEXT, NCRYPT_KEY_HANDLE) are process-local: never persist them */
        bool local = prop_id == 1 || prop_id == 5 || prop_id == 78 || prop_id == 79;
        if (!local) {
            tt::RegSet reg;
            LONG rc = reg.open(reg_root, wsub);
            if (!rc) rc = reg.set(wval.data(), 3 /* REG_BINARY */, payload.empty() ? (const BYTE *)"" : payload.data(), payload.size());
            if (rc) { reg.undo(); return fail((DWORD)rc); }
        }
        auto &props = g_keyids[k];
        for (size_t i = 0; i < props.size(); i++)
            if (props[i].id == prop_id) { props.erase(props.begin() + (long)i); break; }   /* a replaced value moves to the end */
        props.push_back({ prop_id, payload });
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

static WINAPI BOOL tt_I_CryptCreateLruCache(void *config, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return fail(E_INVALIDARG_);
    *out = nullptr;
    if (!config || !tt_mem_readable(config, sizeof(LRU_CONFIG_))) return fail(E_INVALIDARG_);
    LRU_CONFIG_ cfg{};
    memcpy(&cfg, config, sizeof cfg);
    if (cfg.pfnOnRemoval && !tt_code_callable((const void *)cfg.pfnOnRemoval))
        return fail(ERROR_INVALID_PARAMETER);
    auto *c = new (std::nothrow) lru_cache();
    if (!c) return fail(ERROR_NOT_ENOUGH_MEMORY);
    c->max_entries = cfg.cMaxEntries; /* 0 = unlimited */
    c->on_removal = cfg.pfnOnRemoval;
    {
        tt::ScopedLock lk(lru_table_lock);
        g_lru_caches.insert(c);
    }
    *out = c;
    return TRUE;
}

static WINAPI BOOL tt_I_CryptCreateLruEntry(void *hCache, const BLOB *pIdentifier, void *pvData, void **phEntry)
{
    if (!phEntry || !tt_mem_writable(phEntry, sizeof(void *))) return fail(E_INVALIDARG_);
    *phEntry = nullptr;
    if (!hCache) return fail(E_INVALIDARG_);
    std::vector<BYTE> key;
    if (!lru_extract_key(pIdentifier, key)) return fail(E_INVALIDARG_);
    auto *e = new (std::nothrow) lru_entry();
    if (!e) return fail(ERROR_NOT_ENOUGH_MEMORY);
    e->key = std::move(key);
    e->key_blob.cbData = (DWORD)e->key.size();
    e->key_blob.pbData = e->key.empty() ? nullptr : e->key.data();
    e->data = pvData;
    bool ok = false;
    {
        tt::ScopedLock lk(lru_table_lock);
        auto *c = (lru_cache *)hCache;
        if (g_lru_caches.count(c)) {
            e->cache = c;
            e->on_removal = c->on_removal;
            e->in_cache = false;
            e->refs = 1;
            g_lru_entries.insert(e);
            ok = true;
        }
    }
    if (!ok) {
        e->magic = 0;
        delete e;
        return fail(E_INVALIDARG_);
    }
    *phEntry = e;
    return TRUE;
}

static void *lru_find_internal(void *hCache, const BLOB *pIdentifier, bool add_ref, void **data_out)
{
    if (data_out) *data_out = nullptr;
    if (!hCache) return nullptr;
    std::vector<BYTE> key;
    if (!lru_extract_key(pIdentifier, key)) return nullptr;
    tt::ScopedLock lk(lru_table_lock);
    auto *c = (lru_cache *)hCache;
    if (!g_lru_caches.count(c)) return nullptr;
    for (auto it = c->entries.rbegin(); it != c->entries.rend(); ++it) {
        lru_entry *e = *it;
        if (e->key == key) {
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

static WINAPI void *tt_I_CryptFindLruEntryData(void *hCache, const BLOB *pIdentifier, void **phEntry)
{
    bool want_handle = (phEntry != nullptr);
    if (want_handle) {
        if (!tt_mem_writable(phEntry, sizeof(void *))) return nullptr;
        *phEntry = nullptr;
    }
    void *data = nullptr;
    void *found = lru_find_internal(hCache, pIdentifier, want_handle, &data);
    if (want_handle) *phEntry = found;
    return data;
}

static WINAPI void tt_I_CryptAddRefLruEntry(void *hEntry)
{
    if (!hEntry) return;
    tt::ScopedLock lk(lru_table_lock);
    auto *e = (lru_entry *)hEntry;
    if (g_lru_entries.count(e) && e->refs < INT_MAX) e->refs++;
}

static WINAPI void tt_I_CryptReleaseLruEntry(void *hEntry)
{
    if (!hEntry) return;
    lru_entry *to_destroy = nullptr;
    {
        tt::ScopedLock lk(lru_table_lock);
        auto *e = (lru_entry *)hEntry;
        if (!g_lru_entries.count(e)) return;
        if (--e->refs <= 0) {
            if (e->in_cache) {
                if (e->cache && g_lru_caches.count(e->cache)) {
                    auto &vec = e->cache->entries;
                    auto it = std::find(vec.begin(), vec.end(), e);
                    if (it != vec.end()) vec.erase(it);
                }
                e->in_cache = false;
            }
            g_lru_entries.erase(e);
            to_destroy = e;
        }
    }
    if (to_destroy) lru_destroy_entry(to_destroy);
}

static WINAPI BOOL tt_I_CryptInsertLruEntry(void *hEntry, void *pvReserved)
{
    (void)pvReserved;
    if (!hEntry) return fail(E_INVALIDARG_);
    lru_entry *evicted = nullptr;
    {
        tt::ScopedLock lk(lru_table_lock);
        auto *e = (lru_entry *)hEntry;
        if (!g_lru_entries.count(e)) return fail(E_INVALIDARG_);
        lru_cache *c = e->cache;
        if (!c || !g_lru_caches.count(c)) return fail(E_INVALIDARG_);
        if (e->in_cache) {
            lru_touch_locked(c, e);
        } else {
            e->in_cache = true;
            e->suppress_removal = false;
            e->removal_ctx = nullptr;
            if (e->refs < INT_MAX) e->refs++;
            c->entries.push_back(e);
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
        tt::ScopedLock lk(lru_table_lock);
        auto *e = (lru_entry *)hEntry;
        if (!g_lru_entries.count(e) || !e->in_cache) return;
        if (e->cache && g_lru_caches.count(e->cache)) {
            auto &vec = e->cache->entries;
            auto it = std::find(vec.begin(), vec.end(), e);
            if (it != vec.end()) vec.erase(it);
        }
        e->in_cache = false;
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
        tt::ScopedLock lk(lru_table_lock);
        auto *prev = (lru_entry *)hPrevEntry;
        if (!g_lru_entries.count(prev)) return nullptr;
        if (prev->in_cache && prev->cache && g_lru_caches.count(prev->cache)) {
            auto &vec = prev->cache->entries;
            auto it = std::find(vec.begin(), vec.end(), prev);
            if (it != vec.end()) {
                while (it != vec.begin()) {
                    --it;
                    if ((*it)->key == prev->key) {
                        next = *it;
                        if (next->refs < INT_MAX) next->refs++;
                        break;
                    }
                }
            }
        }
        if (--prev->refs <= 0) {
            if (prev->in_cache) {
                if (prev->cache && g_lru_caches.count(prev->cache)) {
                    auto &vec = prev->cache->entries;
                    auto it = std::find(vec.begin(), vec.end(), prev);
                    if (it != vec.end()) vec.erase(it);
                }
                prev->in_cache = false;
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
    tt::ScopedLock lk(lru_table_lock);
    auto *e = (lru_entry *)hEntry;
    if (g_lru_entries.count(e) && e->in_cache && e->cache && g_lru_caches.count(e->cache))
        lru_touch_locked(e->cache, e);
}

static WINAPI void *tt_I_CryptGetLruEntryData(void *hEntry)
{
    if (!hEntry) return nullptr;
    tt::ScopedLock lk(lru_table_lock);
    auto *e = (lru_entry *)hEntry;
    return g_lru_entries.count(e) ? e->data : nullptr;
}

static WINAPI BLOB *tt_I_CryptGetLruEntryIdentifier(void *hEntry)
{
    if (!hEntry) return nullptr;
    tt::ScopedLock lk(lru_table_lock);
    auto *e = (lru_entry *)hEntry;
    return g_lru_entries.count(e) ? &e->key_blob : nullptr;
}

static WINAPI DWORD tt_I_CryptFlushLruCache(void *hCache, DWORD dwFlags, void *pvRemovalContext)
{
    if (!hCache) return 0;
    const bool suppress = (dwFlags & LRU_SUPPRESS_REMOVAL_NOTIFICATION_) != 0;
    struct LruDrain { std::vector<lru_entry *> list; size_t next = 0; };
    auto *drain = new (std::nothrow) LruDrain();
    if (!drain) return 0;
    {
        tt::ScopedLock lk(lru_table_lock);
        auto *c = (lru_cache *)hCache;
        if (!g_lru_caches.count(c)) { delete drain; return 0; }
        for (auto *e : c->entries) {
            e->in_cache = false;
            e->suppress_removal = suppress;
            e->removal_ctx = pvRemovalContext;
            if (--e->refs <= 0) {
                g_lru_entries.erase(e);
                drain->list.push_back(e);
            }
        }
        c->entries.clear();
    }
    tt::UnwindUndo drain_undo(drain, [](void *p) {
        auto *d = (LruDrain *)p;
        for (size_t i = d->next; i < d->list.size(); i++) {
            if (d->list[i]) { d->list[i]->magic = 0; delete d->list[i]; }
        }
        delete d;
    }, true);
    while (drain->next < drain->list.size()) {
        lru_entry *e = drain->list[drain->next++];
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
    struct LruDrain { std::vector<lru_entry *> list; size_t next = 0; };
    auto *drain = new (std::nothrow) LruDrain();
    if (!drain) return nullptr;
    {
        tt::ScopedLock lk(lru_table_lock);
        auto *c = (lru_cache *)hCache;
        if (g_lru_caches.erase(c) == 0) { delete drain; return nullptr; }
        for (auto *e : c->entries) {
            e->in_cache = false;
            e->cache = nullptr;
            e->suppress_removal = suppress;
            e->removal_ctx = pvRemovalContext;
            if (--e->refs <= 0) {
                g_lru_entries.erase(e);
                drain->list.push_back(e);
            }
        }
        c->entries.clear();
        for (auto *e : g_lru_entries) {
            if (e->cache == c) e->cache = nullptr;
        }
        c->magic = 0;
        delete c;
    }
    tt::UnwindUndo drain_undo(drain, [](void *p) {
        auto *d = (LruDrain *)p;
        for (size_t i = d->next; i < d->list.size(); i++) {
            if (d->list[i]) { d->list[i]->magic = 0; delete d->list[i]; }
        }
        delete d;
    }, true);
    while (drain->next < drain->list.size()) {
        lru_entry *e = drain->list[drain->next++];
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
        tt::ScopedLock lk(defprov_lock);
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
            tt::ScopedLock lk(defprov_lock);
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
    if (!val || !tt_mem_writable(val, sizeof(DWORD))) return fail(E_INVALIDARG_);
    *val = 0;
    size_t nlen = 0;
    if (!name || !tt_peek_len(name, &nlen) || nlen == 0) return fail(ERROR_FILE_NOT_FOUND);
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
    DWORD type = 0, cb = sizeof(DWORD);
    BOOL ok = rquery(hk, name, nullptr, &type, (BYTE *)val, &cb) == 0 && type == 4 && cb == sizeof(DWORD);
    rclose(hk);
    if (!ok) tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return ok;
}

static WINAPI DWORD tt_I_CryptInstallOssGlobal(ULONG_PTR pglobal, DWORD flags, ULONG_PTR reserved)
{
    (void)flags; (void)reserved;
    tt::ScopedLock lk(oss_lock);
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
    tt::ScopedLock lk(asn1_mod_lock);
    uint64_t gen = g_asn1_mod_gen++;
    if (!g_asn1_mod_free_slots.empty()) {
        size_t i = g_asn1_mod_free_slots.back();
        g_asn1_mod_free_slots.pop_back();
        g_asn1_mods[i] = { true, false, gen, 0, pModule, nullptr, nullptr };
        return (DWORD)(i + 1);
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

static WINAPI BOOL tt_I_CryptUninstallAsn1Module(DWORD h)
{
    void *enc = nullptr, *dec = nullptr;
    {
        tt::ScopedLock lk(asn1_mod_lock);
        if (h == 0 || h > g_asn1_mods.size() || !g_asn1_mods[h - 1].active || g_asn1_mods[h - 1].removing)
            return fail(E_INVALIDARG_);
        g_asn1_mods[h - 1].removing = true;
        while (g_asn1_mods[h - 1].pins > 0 && !tt_process_only_exiter()) {
            tt_cond_wait_look(&asn1_mod_cv, &asn1_mod_lock);
        }
        enc = g_asn1_mods[h - 1].encoder;
        dec = g_asn1_mods[h - 1].decoder;
        uint64_t keep_gen = g_asn1_mods[h - 1].gen;
        g_asn1_mods[h - 1] = {};
        g_asn1_mods[h - 1].gen = keep_gen;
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
        tt::ScopedLock lk(asn1_mod_lock);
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
        tt::ScopedLock lk(asn1_mod_lock);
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
        tt::ScopedLock lk(asn1_mod_lock);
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
        tt::ScopedLock lk(asn1_mod_lock);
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
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<async_param_item> params;
    ~crypt_async_handle() { pthread_mutex_destroy(&lock); }
};

pthread_mutex_t g_async_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<crypt_async_handle *> g_async_handles;

static bool async_oid_parse(const char *oid, bool &is_int, ULONG_PTR &int_val, std::string &str_val)
{
    if (!oid) return false;
    ULONG_PTR v = (ULONG_PTR)oid;
    if (v <= 0xFFFFu) {
        is_int = true;
        int_val = v;
        return true;
    }
    size_t len = 0;
    if (!tt_safe_strnlen(oid, 1, 512, &len) || len == 0) return false;
    is_int = false;
    str_val.assign(oid, len);
    return true;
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
    {
        tt::ScopedLock lk(g_async_lock);
        g_async_handles.push_back(h);
    }
    if (!tt_poke_copy(phAsync, &h, sizeof h)) {
        tt::ScopedLock lk(g_async_lock);
        for (auto it = g_async_handles.begin(); it != g_async_handles.end(); ++it)
            if (*it == h) { g_async_handles.erase(it); break; }
        delete h;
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
        tt::ScopedLock lk(g_async_lock);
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
    tt::UnwindUndo h_undo(h, [](void *p) { delete (crypt_async_handle *)p; }, true);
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
        async_param_item old_item{};
        bool had_old = false;
        {
            tt::ScopedLock lk(g_async_lock);
            crypt_async_handle *h = async_find_locked(hAsync);
            if (!h) return fail(E_INVALIDARG_);
            tt::ScopedLock hlk(h->lock);
            for (auto &it : h->params) {
                if (async_oid_eq(it, is_int, iv, sv)) {
                    old_item = it;
                    had_old = true;
                    it.pv = pvParam;
                    it.pfn_free = (PFN_CRYPT_ASYNC_PARAM_FREE_FUNC_)pfnFree;
                    break;
                }
            }
            if (!had_old) {
                async_param_item ni;
                ni.is_int_oid = is_int;
                ni.int_oid = iv;
                ni.str_oid = std::move(sv);
                ni.pv = pvParam;
                ni.pfn_free = (PFN_CRYPT_ASYNC_PARAM_FREE_FUNC_)pfnFree;
                h->params.push_back(std::move(ni));
            }
        }
        if (had_old && old_item.pfn_free && old_item.pv != pvParam &&
            tt_code_callable((const void *)old_item.pfn_free)) {
            old_pfn = old_item.pfn_free;
            old_pv = old_item.pv;
            old_is_int = old_item.is_int_oid;
            old_int_oid = old_item.int_oid;
            if (!old_is_int) {
                if (old_item.str_oid.size() < sizeof(old_small_oid)) {
                    memcpy(old_small_oid, old_item.str_oid.c_str(), old_item.str_oid.size() + 1u);
                } else {
                    old_heap_oid = (char *)tt_heap_alloc(old_item.str_oid.size() + 1u, false);
                    if (old_heap_oid) memcpy(old_heap_oid, old_item.str_oid.c_str(), old_item.str_oid.size() + 1u);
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
        tt::ScopedLock lk(g_async_lock);
        crypt_async_handle *h = async_find_locked(hAsync);
        if (!h) return fail(E_INVALIDARG_);
        tt::ScopedLock hlk(h->lock);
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
    if (!pvSubject || !pCtlContext || !tt_mem_readable(pCtlContext, sizeof(CTL_CONTEXT))) {
        tt_set_last_error(E_INVALIDARG_);
        return nullptr;
    }
    CTL_INFO *info = pCtlContext->pCtlInfo;
    if (!info || !tt_mem_readable(info, sizeof(CTL_INFO))) {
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
        size_t oid_len = 0;
        if (info->SubjectAlgorithm.pszObjId &&
            tt_safe_strnlen(info->SubjectAlgorithm.pszObjId, 1, 128, &oid_len) &&
            oid_len == 18 && memcmp(info->SubjectAlgorithm.pszObjId, "1.2.840.113549.2.5", 18) == 0)
            prop = 4 /* CERT_MD5_HASH_PROP_ID */;
        if (get_prop && get_prop((const CERT_CONTEXT *)pvSubject, prop, hash, &cb) && cb > 0)
            id_bytes.assign(hash, hash + cb);
    } else if (dwSubjectType == CTL_ANY_SUBJECT_TYPE_) {
        if (!tt_mem_readable(pvSubject, sizeof(CTL_ANY_SUBJECT_INFO_))) {
            tt_set_last_error(E_INVALIDARG_); return nullptr;
        }
        CTL_ANY_SUBJECT_INFO_ si{};
        memcpy(&si, pvSubject, sizeof(si));
        if (si.SubjectIdentifier.cbData > 0 && si.SubjectIdentifier.pbData &&
            tt_mem_readable(si.SubjectIdentifier.pbData, si.SubjectIdentifier.cbData)) {
            if (!tt::try_alloc_probe(si.SubjectIdentifier.cbData)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
            id_bytes.assign(si.SubjectIdentifier.pbData, si.SubjectIdentifier.pbData + si.SubjectIdentifier.cbData);
        }
    } else {
        tt_set_last_error(E_INVALIDARG_);
        return nullptr;
    }
    if (id_bytes.empty() || !info->rgCTLEntry || info->cCTLEntry == 0) {
        tt_set_last_error(E_NOT_FOUND);
        return nullptr;
    }
    DWORD count = info->cCTLEntry;
    size_t tbl_bytes = 0;
    if (!tt::checked_mul<size_t>(count, sizeof(CTL_ENTRY), &tbl_bytes) ||
        (uintptr_t)info->rgCTLEntry + tbl_bytes < (uintptr_t)info->rgCTLEntry) {
        tt_set_last_error(E_INVALIDARG_);
        return nullptr;
    }
    for (DWORD i = 0; i < count; i++) {
        CTL_ENTRY *e = &info->rgCTLEntry[i];
        if (!tt_mem_readable(e, sizeof(CTL_ENTRY))) break;
        if (e->SubjectIdentifier.cbData == id_bytes.size() && e->SubjectIdentifier.pbData &&
            tt_mem_readable(e->SubjectIdentifier.pbData, e->SubjectIdentifier.cbData) &&
            memcmp(e->SubjectIdentifier.pbData, id_bytes.data(), id_bytes.size()) == 0)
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
        if (!tt_mem_writable(pdwMsgType, sizeof(DWORD))) return fail(E_INVALIDARG_);
        *pdwMsgType = 0;
    }
    if (pdwInnerContentType) {
        if (!tt_mem_writable(pdwInnerContentType, sizeof(DWORD))) return fail(E_INVALIDARG_);
        *pdwInnerContentType = 0;
    }
    if (ppXchgCert) {
        if (!tt_mem_writable(ppXchgCert, sizeof(void *))) return fail(E_INVALIDARG_);
        *ppXchgCert = nullptr;
    }
    if (ppSignerCert) {
        if (!tt_mem_writable(ppSignerCert, sizeof(void *))) return fail(E_INVALIDARG_);
        *ppSignerCert = nullptr;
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
    if (pdwMsgType) *pdwMsgType = mtype;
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
            if (ok && pdwInnerContentType) *pdwInnerContentType = inner_type;
            return ok;
        }
    }

    if (mtype == 3 /* CMSG_ENVELOPED */ && pDecryptPara) {
        auto dec_env = api<BOOL (WINAPI *)(void *, const BYTE *, DWORD, BYTE *, DWORD *, const CERT_CONTEXT **)>("crypt32", "CryptDecryptMessage");
        if (dec_env) {
            DWORD inner_type = pdwInnerContentType ? query_inner_type() : 0;
            close_msg(hmsg);
            BOOL ok = dec_env(pDecryptPara, pbEncodedBlob, cbEncodedBlob, pbDecoded, pcbDecoded, ppXchgCert);
            if (ok && pdwInnerContentType) *pdwInnerContentType = inner_type;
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
        DWORD cap = *pcbDecoded;
        *pcbDecoded = need;
        if (pbDecoded) {
            if (cap < need) { close_msg(hmsg); return fail(234 /* ERROR_MORE_DATA */); }
            if (need && !tt_mem_writable(pbDecoded, need)) { close_msg(hmsg); return fail(E_INVALIDARG_); }
            if (!get_param(hmsg, 2, 0, pbDecoded, &need)) {
                DWORD e = tt_get_last_error();
                close_msg(hmsg);
                return fail(e ? e : E_ASN1_CORRUPT);
            }
            *pcbDecoded = need;
        }
    }
    if (pdwInnerContentType) *pdwInnerContentType = query_inner_type();
    close_msg(hmsg);
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_CryptSignMessageWithKey(void *pSignPara, const BYTE *pbToBeSigned, DWORD cbToBeSigned,
                                              BYTE *pbSignedBlob, DWORD *pcbSignedBlob)
{
    if (!pSignPara || !tt_mem_readable(pSignPara, sizeof(CRYPT_KEY_SIGN_MESSAGE_PARA_)) ||
        !pcbSignedBlob || !tt_mem_writable(pcbSignedBlob, sizeof(DWORD)))
        return fail(E_INVALIDARG_);
    if (cbToBeSigned && (!pbToBeSigned || !tt_mem_readable(pbToBeSigned, cbToBeSigned)))
        return fail(E_INVALIDARG_);
    CRYPT_KEY_SIGN_MESSAGE_PARA_ sp{};
    memcpy(&sp, pSignPara, sizeof(sp));
    if (sp.cbSize < sizeof(CRYPT_KEY_SIGN_MESSAGE_PARA_) || !sp.hCryptProv)
        return fail(E_INVALIDARG_);

    auto create_hash = api<BOOL (WINAPI *)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *)>("advapi32", "CryptCreateHash");
    auto hash_data = api<BOOL (WINAPI *)(ULONG_PTR, const BYTE *, DWORD, DWORD)>("advapi32", "CryptHashData");
    auto sign_hash = api<BOOL (WINAPI *)(ULONG_PTR, DWORD, const WCHAR *, DWORD, BYTE *, DWORD *)>("advapi32", "CryptSignHashW");
    auto destroy_hash = api<BOOL (WINAPI *)(ULONG_PTR)>("advapi32", "CryptDestroyHash");
    if (!create_hash || !hash_data || !sign_hash || !destroy_hash) return fail(E_NOTIMPL_);

    DWORD alg = 0x8004 /* CALG_SHA1 */;
    size_t oid_len = 0;
    if (sp.HashAlgorithm.pszObjId && tt_safe_strnlen(sp.HashAlgorithm.pszObjId, 1, 128, &oid_len)) {
        if (oid_len == 22 && memcmp(sp.HashAlgorithm.pszObjId, "2.16.840.1.101.3.4.2.1", 22) == 0) alg = 0x800C /* CALG_SHA_256 */;
        else if (oid_len == 18 && memcmp(sp.HashAlgorithm.pszObjId, "1.2.840.113549.2.5", 18) == 0) alg = 0x8003 /* CALG_MD5 */;
    }
    ULONG_PTR hh = 0;
    if (!create_hash(sp.hCryptProv, alg, 0, 0, &hh)) return FALSE;
    if (cbToBeSigned && !hash_data(hh, pbToBeSigned, cbToBeSigned, 0)) {
        DWORD e = tt_get_last_error(); destroy_hash(hh); return fail(e);
    }
    DWORD sig_len = 0;
    if (!sign_hash(hh, sp.dwKeySpec ? sp.dwKeySpec : 2, nullptr, 0, nullptr, &sig_len)) {
        DWORD e = tt_get_last_error(); destroy_hash(hh); return fail(e);
    }
    DWORD cap = *pcbSignedBlob;
    *pcbSignedBlob = sig_len;
    if (!pbSignedBlob) { destroy_hash(hh); return TRUE; }
    if (cap < sig_len) { destroy_hash(hh); return fail(234 /* ERROR_MORE_DATA */); }
    if (!tt_mem_writable(pbSignedBlob, sig_len)) { destroy_hash(hh); return fail(E_INVALIDARG_); }
    BOOL ok = sign_hash(hh, sp.dwKeySpec ? sp.dwKeySpec : 2, nullptr, 0, pbSignedBlob, &sig_len);
    DWORD e = tt_get_last_error();
    destroy_hash(hh);
    if (!ok) tt_set_last_error(e);
    else *pcbSignedBlob = sig_len;
    return ok;
}

static WINAPI BOOL tt_CryptVerifyMessageSignatureWithKey(void *pVerifyPara, void *pPublicKeyInfo,
                                                         const BYTE *pbSignedBlob, DWORD cbSignedBlob,
                                                         BYTE *pbDecoded, DWORD *pcbDecoded)
{
    if (!pVerifyPara || !tt_mem_readable(pVerifyPara, sizeof(CRYPT_KEY_VERIFY_MESSAGE_PARA_)) ||
        !pbSignedBlob || cbSignedBlob == 0 || !tt_mem_readable(pbSignedBlob, cbSignedBlob))
        return fail(E_INVALIDARG_);
    if (pcbDecoded && !tt_mem_writable(pcbDecoded, sizeof(DWORD))) return fail(E_INVALIDARG_);
    if (pbDecoded && (!pcbDecoded || (*pcbDecoded && !tt_mem_writable(pbDecoded, *pcbDecoded))))
        return fail(E_INVALIDARG_);
    (void)pPublicKeyInfo;
    return fail(NTE_BAD_SIGNATURE_);
}

static WINAPI BOOL tt_CryptExportPKCS8(ULONG_PTR hCryptProv, DWORD dwKeySpec, char *pszPrivateKeyObjId,
                                       DWORD dwFlags, void *pvAuxInfo, BYTE *pbPrivateKeyBlob,
                                       DWORD *pcbPrivateKeyBlob)
{
    (void)pszPrivateKeyObjId; (void)dwFlags; (void)pvAuxInfo;
    if (!hCryptProv || !pcbPrivateKeyBlob || !tt_mem_writable(pcbPrivateKeyBlob, sizeof(DWORD)))
        return fail(E_INVALIDARG_);
    if (pbPrivateKeyBlob && *pcbPrivateKeyBlob && !tt_mem_writable(pbPrivateKeyBlob, *pcbPrivateKeyBlob))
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
    DWORD cap = *pcbPrivateKeyBlob;
    *pcbPrivateKeyBlob = need;
    if (!pbPrivateKeyBlob) { des_k(hk); return TRUE; }
    if (cap < need) { des_k(hk); return fail(234 /* ERROR_MORE_DATA */); }
    ok = exp_k(hk, 0, 7, 0, pbPrivateKeyBlob, &need);
    DWORD e = tt_get_last_error();
    des_k(hk);
    if (!ok) tt_set_last_error(e);
    else *pcbPrivateKeyBlob = need;
    return ok;
}

static WINAPI BOOL tt_CryptImportPKCS8(CRYPT_PKCS8_IMPORT_PARAMS_ sPrivateKeyAndParams, DWORD dwFlags,
                                       ULONG_PTR *phCryptProv, void *pvAuxInfo)
{
    (void)dwFlags; (void)pvAuxInfo;
    if (phCryptProv) {
        if (!tt_mem_writable(phCryptProv, sizeof(ULONG_PTR))) return fail(E_INVALIDARG_);
        *phCryptProv = 0;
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
struct ServerOcspObj {
    DWORD magic = 0x5053434Fu;
    int refs = 1;
    const CERT_CONTEXT *cert = nullptr;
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
    if (out_h) { if (!tt_mem_writable(out_h, sizeof *out_h)) return fail(ERROR_INVALID_PARAMETER); *out_h = nullptr; }
    if (out_ctx) { if (!tt_mem_writable(out_ctx, sizeof *out_ctx)) return fail(ERROR_INVALID_PARAMETER); *out_ctx = nullptr; }
    if (!out_h) return fail(ERROR_INVALID_PARAMETER);
    auto *obj = new (std::nothrow) ObjLocator;
    if (!obj) return fail(ERROR_NOT_ENOUGH_MEMORY);
    pthread_mutex_lock(&g_cr26_mu);
    uintptr_t id = g_cr26_next++;
    g_locators[id] = obj;
    pthread_mutex_unlock(&g_cr26_mu);
    *out_h = (void *)id;
    return TRUE;
}
static WINAPI void tt_CryptObjectLocatorRelease(void *h, void *ctx)
{
    (void)ctx;
    ObjLocator *obj = nullptr;
    pthread_mutex_lock(&g_cr26_mu);
    auto it = g_locators.find((uintptr_t)h);
    if (it != g_locators.end()) {
        if (--it->second->refs <= 0) { obj = it->second; g_locators.erase(it); }
    }
    pthread_mutex_unlock(&g_cr26_mu);
    if (obj) { obj->magic = 0; delete obj; }
}
static WINAPI void tt_CryptObjectLocatorFree(void *data) { cr_local_free(data); }
static WINAPI BOOL tt_CryptObjectLocatorGet(void *h, const BLOB *name, void **data)
{
    (void)name;
    if (data && tt_mem_writable(data, sizeof *data)) *data = nullptr;
    pthread_mutex_lock(&g_cr26_mu);
    bool ok = g_locators.count((uintptr_t)h) > 0;
    pthread_mutex_unlock(&g_cr26_mu);
    return ok ? fail(E_NOT_FOUND) : fail(ERROR_INVALID_HANDLE);
}
static WINAPI void *tt_CryptObjectLocatorGetContent(void *h)
{
    pthread_mutex_lock(&g_cr26_mu);
    bool ok = g_locators.count((uintptr_t)h) > 0;
    pthread_mutex_unlock(&g_cr26_mu);
    tt_set_last_error(ok ? E_NOT_FOUND : ERROR_INVALID_HANDLE);
    return nullptr;
}
static WINAPI void *tt_CryptObjectLocatorGetUpdated(void *h) { return tt_CryptObjectLocatorGetContent(h); }
static WINAPI BOOL tt_CryptObjectLocatorIsChanged(void *h)
{
    pthread_mutex_lock(&g_cr26_mu);
    auto it = g_locators.find((uintptr_t)h);
    bool ch = (it != g_locators.end()) && it->second->changed;
    pthread_mutex_unlock(&g_cr26_mu);
    return ch ? TRUE : FALSE;
}

/* Server OCSP Response (6) */
static WINAPI void *tt_CertOpenServerOcspResponse(const void *chain_ctx, DWORD flags, void *reserved)
{
    (void)flags; (void)reserved;
    if (!chain_ctx || !tt_mem_readable(chain_ctx, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto *obj = new (std::nothrow) ServerOcspObj;
    if (!obj) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    pthread_mutex_lock(&g_cr26_mu);
    uintptr_t id = g_cr26_next++;
    g_ocsp_objs[id] = obj;
    pthread_mutex_unlock(&g_cr26_mu);
    return (void *)id;
}
static WINAPI void tt_CertAddRefServerOcspResponse(void *h)
{
    pthread_mutex_lock(&g_cr26_mu);
    auto it = g_ocsp_objs.find((uintptr_t)h);
    if (it != g_ocsp_objs.end()) it->second->refs++;
    pthread_mutex_unlock(&g_cr26_mu);
}
static WINAPI void tt_CertCloseServerOcspResponse(void *h, DWORD flags)
{
    (void)flags;
    ServerOcspObj *obj = nullptr;
    pthread_mutex_lock(&g_cr26_mu);
    auto it = g_ocsp_objs.find((uintptr_t)h);
    if (it != g_ocsp_objs.end()) {
        if (--it->second->refs <= 0) { obj = it->second; g_ocsp_objs.erase(it); }
    }
    pthread_mutex_unlock(&g_cr26_mu);
    if (obj) { obj->magic = 0; delete obj; }
}
static WINAPI const void *tt_CertGetServerOcspResponseContext(void *h, DWORD flags, void *reserved)
{
    (void)flags; (void)reserved;
    pthread_mutex_lock(&g_cr26_mu);
    bool ok = g_ocsp_objs.count((uintptr_t)h) > 0;
    pthread_mutex_unlock(&g_cr26_mu);
    tt_set_last_error(ok ? E_NOT_FOUND : ERROR_INVALID_HANDLE);
    return nullptr;
}
static WINAPI void tt_CertAddRefServerOcspResponseContext(const void *ctx) { (void)ctx; }
static WINAPI void tt_CertFreeServerOcspResponseContext(const void *ctx) { (void)ctx; }

/* Key Identifier Properties (3) */
static WINAPI BOOL tt_CryptGetKeyIdentifierProperty(const BLOB *key_id, DWORD prop_id, DWORD flags,
                                                   const WCHAR *computer, void *reserved, void *data, DWORD *cb)
{
    (void)computer; (void)reserved;
    if (!key_id || !tt_mem_readable(key_id, sizeof *key_id) || !cb || !tt_mem_writable(cb, sizeof *cb))
        return fail(ERROR_INVALID_PARAMETER);
    BLOB kid{};
    memcpy(&kid, key_id, sizeof kid);
    if (kid.cbData && (!kid.pbData || !tt_mem_readable(kid.pbData, kid.cbData)))
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<BYTE> kid_bytes;
    if (kid.cbData) {
        if (!tt::try_alloc_probe(kid.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        kid_bytes.resize(kid.cbData);
        memcpy(kid_bytes.data(), kid.pbData, kid.cbData);
    }
    BLOB local_kid{ (DWORD)kid_bytes.size(), kid_bytes.empty() ? nullptr : kid_bytes.data() };
    DWORD caller_cb = 0;
    memcpy(&caller_cb, cb, sizeof caller_cb);
    keyid_name k{ flags & 0x00FF0000u, hex_blob(&local_kid) };
    std::vector<BYTE> found;
    bool hit = false;
    DWORD err = ERROR_FILE_NOT_FOUND;   /* no such identifier (Win11 26100) */
    pthread_mutex_lock(&keyid_lock);
    keyid_load_one_locked(k);
    auto it = g_keyids.find(k);
    if (it != g_keyids.end()) {
        err = keyid_corrupt(it->second) ? E_FILE_ERROR : E_NOT_FOUND;
        for (const auto &p : it->second) if (err == E_NOT_FOUND && p.id == prop_id) { found = p.data; hit = true; break; }
    }
    pthread_mutex_unlock(&keyid_lock);
    if (!hit) { *cb = 0; return fail(err); }
    if (prop_id == 2 /* CERT_KEY_PROV_INFO_PROP_ID */) {
        DWORD need = 0;
        if (!kpi_out(found, nullptr, &need)) return FALSE;
        if (data && caller_cb >= need && !tt_mem_writable(data, need)) return fail(ERROR_INVALID_PARAMETER);
        DWORD out_cb = caller_cb;
        BOOL ok = kpi_out(found, data, &out_cb);
        *cb = out_cb;
        return ok;
    }
    if (!data) { *cb = (DWORD)found.size(); return TRUE; }
    if (caller_cb < found.size()) { *cb = (DWORD)found.size(); return fail(ERROR_MORE_DATA); }
    if (!found.empty()) {
        if (!tt_mem_writable(data, found.size())) return fail(ERROR_INVALID_PARAMETER);
        memcpy(data, found.data(), found.size());
    }
    *cb = (DWORD)found.size();
    return TRUE;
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
            if (!tt_mem_readable(key_id, sizeof *key_id)) { delete ks; return fail(ERROR_INVALID_PARAMETER); }
            BLOB kid{};
            memcpy(&kid, key_id, sizeof kid);
            if (kid.cbData && (!kid.pbData || !tt_mem_readable(kid.pbData, kid.cbData))) {
                delete ks; return fail(ERROR_INVALID_PARAMETER);
            }
            tt::TryBuf kid_bytes;
            if (kid.cbData && !kid_bytes.append(kid.pbData, kid.cbData)) {
                delete ks; return fail(ERROR_NOT_ENOUGH_MEMORY);
            }
            BLOB local_kid{ (DWORD)kid_bytes.size(), kid_bytes.size() ? (BYTE *)kid_bytes.data() : nullptr };
            one.second = hex_blob(&local_kid);
        }
        auto &snap = ks->snap;
        pthread_mutex_lock(&keyid_lock);
        auto take = [&](const std::string &hex, const std::vector<keyid_prop> &props) {
            std::vector<keyid_prop> sel;
            for (const auto &p : props) if (!prop_id || p.id == prop_id) sel.push_back(p);
            if (!prop_id || !sel.empty()) snap.emplace_back(hex, std::move(sel));
        };
        if (key_id) {
            keyid_load_one_locked(one);
            auto it = g_keyids.find(one);
            DWORD err = it == g_keyids.end() ? ERROR_FILE_NOT_FOUND : keyid_corrupt(it->second) ? E_FILE_ERROR : 0;
            if (err) { pthread_mutex_unlock(&keyid_lock); delete ks; return fail(err); }
            take(it->first.second, it->second);
        } else {
            keyid_load_all_locked(one.first);
            for (const auto &e : g_keyids)
                if (e.first.first == one.first && !keyid_corrupt(e.second)) take(e.first.second, e.second);
        }
        pthread_mutex_unlock(&keyid_lock);
    }
    tt::UnwindUndo ks_undo(ks, [](void *p) { delete (KeyIdEnumState *)p; }, true);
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
    if (!pv || !cb_pv || !cb || !tt_mem_writable(cb, sizeof *cb)) return fail(ERROR_INVALID_PARAMETER);
    if (!hash) { *cb = 20; return TRUE; }
    if (*cb < 20) { *cb = 20; return fail(ERROR_MORE_DATA); }
    if (!tt_mem_writable(hash, 20) || !tt_mem_readable(pv, cb_pv)) return fail(ERROR_INVALID_PARAMETER);
    unsigned int outlen = 20;
    if (!EVP_Digest(pv, cb_pv, hash, &outlen, EVP_sha1(), nullptr)) return fail(E_BAD_ENCODE);
    *cb = outlen;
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
    if (!ctl || !tt_peek_copy(&cs, ctl, sizeof cs) || !cs.pCtlInfo || !tt_peek_copy(&ci, cs.pCtlInfo, sizeof ci) ||
        !state || !tt_mem_writable(state, sizeof *state))
        return fail(ERROR_INVALID_PARAMETER);
    uintptr_t idx = (uintptr_t)*state;
    if (idx >= ci.cCTLEntry || !ci.rgCTLEntry) return fail(E_NOT_FOUND);
    size_t off = 0;
    uintptr_t addr = 0;
    if (!tt::checked_mul((size_t)idx, sizeof(CTL_ENTRY), &off) ||
        !tt::checked_add((uintptr_t)ci.rgCTLEntry, (uintptr_t)off, &addr))
        return fail(ERROR_INVALID_PARAMETER);
    CTL_ENTRY e{};
    if (!tt_peek_copy(&e, (const void *)addr, sizeof e)) return fail(ERROR_INVALID_PARAMETER);
    if (enc_id && tt_mem_writable(enc_id, sizeof *enc_id)) *enc_id = e.SubjectIdentifier;
    if (enc_attr && tt_mem_writable(enc_attr, sizeof *enc_attr)) { enc_attr->cbData = 0; enc_attr->pbData = nullptr; }
    *state = (void *)(idx + 1);
    return TRUE;
}
static WINAPI BOOL tt_CertFindSubjectInSortedCTL(const BLOB *subj_id, const CTL_CONTEXT *ctl, DWORD flags, void *res, BLOB *enc_attr)
{
    (void)flags; (void)res;
    if (!ctl || !tt_mem_readable(ctl, sizeof *ctl) || !subj_id || !tt_mem_readable(subj_id, sizeof *subj_id))
        return fail(ERROR_INVALID_PARAMETER);
    CTL_CONTEXT ctl_snap{};
    memcpy(&ctl_snap, ctl, sizeof ctl_snap);
    if (!ctl_snap.pCtlInfo || !tt_mem_readable(ctl_snap.pCtlInfo, sizeof(CTL_INFO)))
        return fail(ERROR_INVALID_PARAMETER);
    CTL_INFO info_snap{};
    memcpy(&info_snap, ctl_snap.pCtlInfo, sizeof info_snap);
    BLOB subj{};
    memcpy(&subj, subj_id, sizeof subj);
    if (subj.cbData && (!subj.pbData || !tt_mem_readable(subj.pbData, subj.cbData)))
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<BYTE> subj_bytes;
    if (subj.cbData) {
        if (!tt::try_alloc_probe(subj.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        subj_bytes.resize(subj.cbData);
        memcpy(subj_bytes.data(), subj.pbData, subj.cbData);
    }
    if (enc_attr && tt_mem_writable(enc_attr, sizeof *enc_attr)) { enc_attr->cbData = 0; enc_attr->pbData = nullptr; }
    DWORD cnt = info_snap.cCTLEntry;
    size_t bytes = 0;
    if (cnt && (!info_snap.rgCTLEntry || __builtin_mul_overflow((size_t)cnt, sizeof(CTL_ENTRY), &bytes) ||
                !tt_mem_readable(info_snap.rgCTLEntry, bytes)))
        return fail(ERROR_INVALID_PARAMETER);
    for (DWORD i = 0; i < cnt; i++) {
        BLOB id{};
        memcpy(&id, &info_snap.rgCTLEntry[i].SubjectIdentifier, sizeof id);
        if (id.cbData == subj.cbData &&
            (!id.cbData || (id.pbData && tt_mem_readable(id.pbData, id.cbData) && memcmp(id.pbData, subj_bytes.data(), id.cbData) == 0)))
            return TRUE;
    }
    return fail(E_NOT_FOUND);
}
static WINAPI BOOL tt_CertCreateCTLEntryFromCertificateContextProperties(const CERT_CONTEXT *cert, DWORD copt,
                                                                        const DWORD *opt_ids, DWORD flags, void *res,
                                                                        CTL_ENTRY *entry, DWORD *cb)
{
    (void)copt; (void)opt_ids; (void)flags; (void)res;
    if (!cert || !tt_mem_readable(cert, sizeof *cert) || !cb || !tt_mem_writable(cb, sizeof *cb))
        return fail(ERROR_INVALID_PARAMETER);
    DWORD need = (DWORD)(sizeof(CTL_ENTRY) + 20);
    if (!entry) { *cb = need; return TRUE; }
    if (*cb < need) { *cb = need; return fail(ERROR_MORE_DATA); }
    if (!tt_mem_writable(entry, need)) return fail(ERROR_INVALID_PARAMETER);
    memset(entry, 0, need);
    BYTE *hash = (BYTE *)(entry + 1);
    CERT_CONTEXT cs;
    memcpy(&cs, cert, sizeof cs);
    unsigned int hlen = 20;
    if (cs.pbCertEncoded && cs.cbCertEncoded && tt_mem_readable(cs.pbCertEncoded, cs.cbCertEncoded))
        EVP_Digest(cs.pbCertEncoded, cs.cbCertEncoded, hash, &hlen, EVP_sha1(), nullptr);
    entry->SubjectIdentifier.cbData = hlen;
    entry->SubjectIdentifier.pbData = hash;
    *cb = need;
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
    if (!cchains || !tt_mem_writable(cchains, sizeof *cchains) || !pchains || !tt_mem_writable(pchains, sizeof *pchains))
        return fail(ERROR_INVALID_PARAMETER);
    *cchains = 0; *pchains = nullptr;
    return TRUE;
}
static WINAPI BOOL tt_CertIsWeakHash(DWORD type, const WCHAR *obj_id, DWORD chain_flags, const void *cert, const FT *ts, const WCHAR *usage)
{
    (void)type; (void)chain_flags; (void)cert; (void)ts; (void)usage;
    if (!obj_id) return FALSE;
    size_t n = 0;
    if (!tt_peek_len(obj_id, &n)) return FALSE;
    return is_weak_hash_name_or_oid(obj_id) ? TRUE : FALSE;
}
static WINAPI BOOL tt_CertIsStrongHashToSign(const void *sig_alg, const WCHAR *hash_alg, const CERT_CONTEXT *cert)
{
    (void)sig_alg; (void)cert;
    if (hash_alg) {
        size_t n = 0;
        if (!tt_peek_len(hash_alg, &n)) return fail(ERROR_INVALID_PARAMETER);
        return is_weak_hash_name_or_oid(hash_alg) ? FALSE : TRUE;
    }
    return TRUE;
}
static WINAPI BOOL tt_CertRetrieveLogoOrBiometricInfo(const CERT_CONTEXT *cert, const char *oid, DWORD flags,
                                                      DWORD timeout, DWORD reserved, void *aux, BYTE **data, DWORD *cb, WCHAR **mime)
{
    (void)oid; (void)flags; (void)timeout; (void)reserved; (void)aux;
    if (data && tt_mem_writable(data, sizeof *data)) *data = nullptr;
    if (cb && tt_mem_writable(cb, sizeof *cb)) *cb = 0;
    if (mime && tt_mem_writable(mime, sizeof *mime)) *mime = nullptr;
    if (!cert || !tt_mem_readable(cert, sizeof *cert)) return fail(ERROR_INVALID_PARAMETER);
    return fail(E_NOT_FOUND);
}

/* BCrypt export, DefaultContext, Timestamp, SIP sealed digest, DPAPI forward (7) */
static WINAPI BOOL tt_CryptExportPublicKeyInfoFromBCryptKeyHandle(HANDLE key, DWORD enc, const char *oid, DWORD flags,
                                                                  void *aux, void *info, DWORD *cb)
{
    (void)enc; (void)oid; (void)flags; (void)aux; (void)info;
    if (!key || !cb || !tt_mem_writable(cb, sizeof *cb)) return fail(ERROR_INVALID_PARAMETER);
    return fail(ERROR_NOT_SUPPORTED);
}
static WINAPI BOOL tt_CryptInstallDefaultContext(ULONG_PTR prov, DWORD type, const void *param, DWORD flags, void *res, void **out)
{
    (void)param; (void)res;
    if (out) { if (!tt_mem_writable(out, sizeof *out)) return fail(ERROR_INVALID_PARAMETER); *out = nullptr; }
    if (!prov) return fail(ERROR_INVALID_PARAMETER);
    auto *obj = new (std::nothrow) DefCtxObj{ 0x58544344u, prov, type, flags };
    if (!obj) return fail(ERROR_NOT_ENOUGH_MEMORY);
    pthread_mutex_lock(&g_cr26_mu);
    uintptr_t id = g_cr26_next++;
    g_def_ctxs[id] = obj;
    pthread_mutex_unlock(&g_cr26_mu);
    if (out) *out = (void *)id;
    return TRUE;
}
static WINAPI BOOL tt_CryptUninstallDefaultContext(void *ctx, DWORD flags, void *res)
{
    (void)flags; (void)res;
    DefCtxObj *obj = nullptr;
    pthread_mutex_lock(&g_cr26_mu);
    auto it = g_def_ctxs.find((uintptr_t)ctx);
    if (it != g_def_ctxs.end()) { obj = it->second; g_def_ctxs.erase(it); }
    pthread_mutex_unlock(&g_cr26_mu);
    if (!obj) return fail(ERROR_INVALID_HANDLE);
    obj->magic = 0; delete obj;
    return TRUE;
}
static WINAPI BOOL tt_CryptRetrieveTimeStamp(const WCHAR *url, DWORD flags, DWORD timeout, const char *hash_oid,
                                             const void *para, const BYTE *data, DWORD data_len,
                                             void **ctx, const CERT_CONTEXT **tsa, void **store)
{
    (void)flags; (void)timeout; (void)hash_oid; (void)para;
    if (ctx && tt_mem_writable(ctx, sizeof *ctx)) *ctx = nullptr;
    if (tsa && tt_mem_writable(tsa, sizeof *tsa)) *tsa = nullptr;
    if (store && tt_mem_writable(store, sizeof *store)) *store = nullptr;
    size_t ulen = 0;
    if (!url || !tt_peek_len(url, &ulen) || !ulen) return fail(ERROR_INVALID_PARAMETER);
    if (data_len && (!data || !tt_mem_readable(data, data_len))) return fail(ERROR_INVALID_PARAMETER);
    return fail(E_NOT_FOUND);
}
static WINAPI BOOL tt_CryptVerifyTimeStampSignature(const BYTE *ts_enc, DWORD ts_len, const BYTE *data, DWORD data_len,
                                                    void *add_store, void **ctx, const CERT_CONTEXT **tsa, void **store)
{
    (void)add_store;
    if (ctx && tt_mem_writable(ctx, sizeof *ctx)) *ctx = nullptr;
    if (tsa && tt_mem_writable(tsa, sizeof *tsa)) *tsa = nullptr;
    if (store && tt_mem_writable(store, sizeof *store)) *store = nullptr;
    if (!ts_enc || !ts_len || !tt_mem_readable(ts_enc, ts_len)) return fail(ERROR_INVALID_PARAMETER);
    if (data_len && (!data || !tt_mem_readable(data, data_len))) return fail(ERROR_INVALID_PARAMETER);
    return fail(E_ASN1_BADTAG);
}
static WINAPI BOOL tt_CryptSIPGetSealedDigest(void *info, const BYTE *sig, DWORD sig_len, BYTE *digest, DWORD *digest_len)
{
    (void)info;
    if (!digest_len || !tt_mem_writable(digest_len, sizeof *digest_len)) return fail(ERROR_INVALID_PARAMETER);
    if (!sig || !sig_len || !tt_mem_readable(sig, sig_len)) return fail(ERROR_INVALID_PARAMETER);
    if (!digest) { *digest_len = 32; return TRUE; }
    if (*digest_len < 32) { *digest_len = 32; return fail(ERROR_MORE_DATA); }
    if (!tt_mem_writable(digest, 32)) return fail(ERROR_INVALID_PARAMETER);
    unsigned int outlen = 32;
    if (!EVP_Digest(sig, sig_len, digest, &outlen, EVP_sha256(), nullptr)) return fail(E_BAD_ENCODE);
    *digest_len = outlen;
    return TRUE;
}
static WINAPI BOOL tt_CryptUpdateProtectedState(void *sid, const WCHAR *old_pwd, DWORD flags, DWORD *unchanged, DWORD *recovered)
{
    auto fn = api<BOOL (WINAPI *)(void *, const WCHAR *, DWORD, DWORD *, DWORD *)>("dpapi", "CryptUpdateProtectedState");
    if (fn) return fn(sid, old_pwd, flags, unchanged, recovered);
    if (unchanged && tt_mem_writable(unchanged, sizeof *unchanged)) *unchanged = 0;
    if (recovered && tt_mem_writable(recovered, sizeof *recovered)) *recovered = 0;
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
    if (out_len && tt_mem_writable(out_len, sizeof *out_len)) *out_len = 0;
    return TRUE;
}
static WINAPI BOOL tt_I_CertFinishSslHandshake(void *ctx, void *a2, void *a3, void *a4)
{ (void)ctx; (void)a2; (void)a3; (void)a4; return TRUE; }
static WINAPI DWORD tt_I_CertProtectFunction(DWORD func_id, DWORD flags, const WCHAR *in, const BYTE *in_b, DWORD in_len,
                                             BYTE **out_b, DWORD *out_len)
{
    (void)func_id; (void)flags; (void)in; (void)in_b; (void)in_len;
    if (out_b && tt_mem_writable(out_b, sizeof *out_b)) *out_b = nullptr;
    if (out_len && tt_mem_writable(out_len, sizeof *out_len)) *out_len = 0;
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
    pthread_mutex_lock(&lru_table_lock);
    auto *c = (lru_cache *)cache;
    if (c && g_lru_caches.count(c) && c->magic == 0x4355524Cu) c->lru_disabled = true;
    pthread_mutex_unlock(&lru_table_lock);
}
static WINAPI void tt_I_CryptEnableLruOfEntries(void *cache, void *unused)
{
    (void)unused;
    pthread_mutex_lock(&lru_table_lock);
    auto *c = (lru_cache *)cache;
    if (c && g_lru_caches.count(c) && c->magic == 0x4355524Cu) c->lru_disabled = false;
    pthread_mutex_unlock(&lru_table_lock);
}
static WINAPI void tt_I_CryptWalkAllLruCacheEntries(void *cache, BOOL (WINAPI *cb)(void *, void *), void *arg)
{
    if (!cb || !tt_code_callable((const void *)cb)) return;
    struct LruWalk { std::vector<lru_entry *> snap; size_t next = 0; };
    auto *walk = new (std::nothrow) LruWalk();
    if (!walk) return;
    tt::UnwindUndo walk_undo(nullptr, [](void *p) {
        if (!p) return;
        auto *w = (LruWalk *)p;
        size_t n_dead = 0;
        tt_mutex_lock_plain(&lru_table_lock);
        for (size_t i = w->next; i < w->snap.size(); i++) {
            lru_entry *e = w->snap[i];
            if (!g_lru_entries.count(e)) continue;
            if (--e->refs <= 0) {
                if (e->in_cache && e->cache && g_lru_caches.count(e->cache)) {
                    auto &vec = e->cache->entries;
                    auto it = std::find(vec.begin(), vec.end(), e);
                    if (it != vec.end()) vec.erase(it);
                    e->in_cache = false;
                }
                g_lru_entries.erase(e);
                w->snap[n_dead++] = e;
            }
        }
        tt_mutex_unlock_plain(&lru_table_lock);
        for (size_t i = 0; i < n_dead; i++) { w->snap[i]->magic = 0; delete w->snap[i]; }
        delete w;
    }, true);
    {
        tt::ScopedLock lk(lru_table_lock);
        auto *c = (lru_cache *)cache;
        if (c && g_lru_caches.count(c) && c->magic == 0x4355524Cu) {
            walk->snap.reserve(c->entries.size());
            for (lru_entry *e : c->entries) { e->refs++; walk->snap.push_back(e); }
            if (!walk->snap.empty()) walk_undo.held(walk);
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
    size_t n = 0;
    if (!file || !tt_safe_cwcsnlen(file, 32768, &n) || !n) return fail(ERROR_INVALID_PARAMETER);
    *hi = (10u << 16) | 0u;
    *lo = (26100u << 16) | 1u;
    return TRUE;
}
static WINAPI BOOL tt_I_CryptRegisterSmartCardStore(void *store, void *a2, void *a3, void *a4, void *a5)
{
    (void)a2; (void)a3; (void)a4; (void)a5;
    if (!store) return fail(ERROR_INVALID_PARAMETER);
    pthread_mutex_lock(&g_cr26_mu);
    g_scard_stores[(uintptr_t)store];
    pthread_mutex_unlock(&g_cr26_mu);
    return TRUE;
}
static WINAPI BOOL tt_I_CryptUnregisterSmartCardStore(void *store)
{
    pthread_mutex_lock(&g_cr26_mu);
    bool ok = g_scard_stores.erase((uintptr_t)store) > 0;
    pthread_mutex_unlock(&g_cr26_mu);
    return ok ? TRUE : fail(ERROR_INVALID_HANDLE);
}
static WINAPI BOOL tt_I_CryptAddSmartCardCertToStore(void *store, const BLOB *cert, const WCHAR *cont,
                                                    const WCHAR *prov, DWORD prov_type)
{
    (void)cont; (void)prov; (void)prov_type;
    if (!store || !cert || !tt_mem_readable(cert, sizeof *cert)) return fail(ERROR_INVALID_PARAMETER);
    BLOB csnap{};
    memcpy(&csnap, cert, sizeof csnap);
    if (csnap.cbData && (!csnap.pbData || !tt_mem_readable(csnap.pbData, csnap.cbData)))
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<BYTE> cbytes;
    if (csnap.cbData) {
        if (!tt::try_alloc_probe(csnap.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        cbytes.resize(csnap.cbData);
        memcpy(cbytes.data(), csnap.pbData, csnap.cbData);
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
static WINAPI BOOL tt_I_PFXDecrypt(const BYTE *key, DWORD key_len, const BYTE *iv, DWORD iv_len,
                                   const BYTE *in, DWORD in_len, BYTE *out, DWORD *out_len)
{
    (void)key; (void)key_len; (void)iv; (void)iv_len; (void)in; (void)in_len; (void)out;
    if (out_len && tt_mem_writable(out_len, sizeof *out_len)) *out_len = 0;
    return fail(ERROR_NOT_SUPPORTED);
}
static WINAPI BOOL tt_I_PFXHMAC(const BYTE *key, DWORD key_len, const BYTE *data, DWORD data_len, BYTE *mac, DWORD *mac_len)
{
    if (!mac_len || !tt_mem_writable(mac_len, sizeof *mac_len) || key_len > (DWORD)INT_MAX) return fail(ERROR_INVALID_PARAMETER);
    if ((key_len && (!key || !tt_mem_readable(key, key_len))) || (data_len && (!data || !tt_mem_readable(data, data_len))))
        return fail(ERROR_INVALID_PARAMETER);
    if (!mac) { *mac_len = 20; return TRUE; }
    if (*mac_len < 20) { *mac_len = 20; return fail(ERROR_MORE_DATA); }
    if (!tt_mem_writable(mac, 20)) return fail(ERROR_INVALID_PARAMETER);
    static const BYTE empty_b = 0;
    const BYTE *kp = (key_len && key) ? key : &empty_b;
    const BYTE *dp = (data_len && data) ? data : &empty_b;
    unsigned int outlen = 20;
    if (!HMAC(EVP_sha1(), kp, (int)key_len, dp, data_len, mac, &outlen)) return fail(E_BAD_ENCODE);
    *mac_len = outlen;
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
