/* ncrypt: the Microsoft Software Key Storage Provider (included by crypto.cpp).
 *
 * Keys are bcrypt key objects (cng_akey) with a name, export policy and usage; persisted keys live in
 * $PREFIX/crypto/cng/{user,machine}/<hex(name)>.key (PKCS#8 sealed with the prefix's DPAPI key; the
 * 32-bit header holds the export policy, the algorithm kind and the legacy key spec). Operations run
 * on the bcrypt implementation, with NTSTATUS mapped to the NTE_* codes NCrypt returns. The Platform
 * (TPM) and smart card providers do not exist here: opening them fails as without the device. */
#include <set>

namespace {
constexpr LONG NTE_OK = 0;
constexpr DWORD NC_PROV_MAGIC = 0x56504E43, NC_KEY_MAGIC = 0x594B4E43;
constexpr DWORD NCRYPT_SILENT = 0x40, NCRYPT_MACHINE_KEY = 0x20, NCRYPT_OVERWRITE = 0x80, NCRYPT_DO_NOT_FINALIZE = 0x400, NCRYPT_PERSIST_ONLY = 0x40000000,
                NCRYPT_PERSIST = 0x80000000;
constexpr DWORD NC_ALLOW_EXPORT = 1, NC_ALLOW_PLAINTEXT_EXPORT = 2, NC_ALLOW_ARCHIVING = 4, NC_ALLOW_PLAINTEXT_ARCHIVING = 8;
constexpr DWORD NC_USAGE_DECRYPT = 1, NC_USAGE_SIGNING = 2, NC_USAGE_AGREEMENT = 4, NC_USAGE_ALL = 0x00FFFFFF;
constexpr LONG NTE_INVALID_HANDLE__ = (LONG)0x80090026, NTE_INVALID_PARAMETER__ = (LONG)0x80090027, NTE_BUFFER_TOO_SMALL__ = (LONG)0x80090028,
               NTE_NOT_SUPPORTED__ = (LONG)0x80090029, NTE_BAD_FLAGS__ = (LONG)0x80090009, NTE_BAD_DATA___ = (LONG)0x80090005, NTE_EXISTS___ = (LONG)0x8009000F,
               NTE_BAD_KEYSET___ = (LONG)0x80090016, NTE_NO_MORE_ITEMS__ = (LONG)0x8009002A, NTE_PERM___ = (LONG)0x80090010, NTE_FAIL__ = (LONG)0x80090020,
               NTE_BAD_SIGNATURE___ = (LONG)0x80090006, NTE_NOT_FOUND__ = (LONG)0x80090011, NTE_DEVICE_NOT_FOUND__ = (LONG)0x80090035,
               NTE_BAD_KEY_STATE___ = (LONG)0x8009000B, RPC_NULL_REF = (LONG)0x800706F4, NTE_NO_MEMORY__ = (LONG)0x8009000E;
const char *const KSP = "Microsoft Software Key Storage Provider";
struct nc_prov { DWORD magic = NC_PROV_MAGIC; };
struct nc_key {
    DWORD magic = NC_KEY_MAGIC;
    std::string alg;                 /* "RSA", "ECDSA_P256", "ECDH_P384", "ECDSA" (curve from a property) ... */
    std::string name;                /* empty: ephemeral */
    bool machine = false, finalized = false, deleted = false;
    DWORD length = 0, export_policy = 0, usage = NC_USAGE_ALL, keyspec = 0;
    cng_akey *k = nullptr;
    std::vector<WCHAR> curve;        /* ECCCurveName set before finalizing generic ECDH/ECDSA */
    ~nc_key() { akey_put(k); }
};
pthread_mutex_t nc_lock = PTHREAD_MUTEX_INITIALIZER;
std::set<void *> *nc_handles;
void nc_register(void *h) { tt::ScopedLock l(nc_lock); if (!nc_handles) nc_handles = new std::set<void *>(); nc_handles->insert(h); }
bool nc_unregister(void *h) { tt::ScopedLock l(nc_lock); return nc_handles && nc_handles->erase(h); }
template <class T> T *nc_get(ULONG_PTR h, DWORD magic)
{
    tt::ScopedLock l(nc_lock);
    if (!h || !nc_handles || !nc_handles->count((void *)h)) return nullptr;
    T *t = (T *)h;
    return t->magic == magic ? t : nullptr;
}
nc_prov *as_ncprov(ULONG_PTR h) { return nc_get<nc_prov>(h, NC_PROV_MAGIC); }
nc_key *as_nckey(ULONG_PTR h) { return nc_get<nc_key>(h, NC_KEY_MAGIC); }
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
    default: return NTE_FAIL__;
    }
}
int alg_kind(const std::string &a, int *bits)
{
    *bits = 0;
    if (a == "RSA") return AK_RSA;
    int kind = !a.compare(0, 5, "ECDSA") ? AK_ECDSA : !a.compare(0, 4, "ECDH") ? AK_ECDH : AK_NONE;
    if (kind) { size_t u = a.find("_P"); if (u != std::string::npos) *bits = atoi(a.c_str() + u + 2); }
    return kind;
}
std::string nc_path(const std::string &name, bool machine) { return cr::key_dir("cng", machine) + "/" + cr::hex_name(name) + ".key"; }
/* the bcrypt key object for an EVP key */
cng_akey *akey_of(EVP_PKEY *pk, const std::string &alg)
{
    cng_akey *a = akey_new();
    EVP_PKEY_up_ref(pk);
    a->pk = pk; a->finalized = true;
    int bits;
    a->kind = alg_kind(alg, &bits);
    a->bits = EVP_PKEY_get_bits(pk);
    a->alg = alg;
    BIGNUM *d = nullptr;
    a->priv = EVP_PKEY_get_bn_param(pk, a->kind == AK_RSA ? OSSL_PKEY_PARAM_RSA_D : OSSL_PKEY_PARAM_PRIV_KEY, &d);
    BN_clear_free(d);
    akey_publish(a);   /* the bcrypt functions take it as a key handle */
    return a;
}
std::string alg_for(EVP_PKEY *pk, int kind_hint)
{
    if (EVP_PKEY_is_a(pk, "RSA") || EVP_PKEY_is_a(pk, "RSA-PSS")) return "RSA";
    int bits = EVP_PKEY_get_bits(pk);
    char b[24]; snprintf(b, sizeof b, "%s_P%d", kind_hint == AK_ECDH ? "ECDH" : "ECDSA", bits);
    return b;
}
bool nc_persist(nc_key *k)
{
    if (k->name.empty()) return true;
    DWORD hdr = (k->export_policy & 0xFFFF) | ((DWORD)k->k->kind << 16) | ((k->keyspec & 0xF) << 20);
    return cr::pkey_store_file(nc_path(k->name, k->machine), k->k->pk, hdr);
}
nc_key *nc_load(const std::string &name, bool machine)
{
    DWORD hdr = 0;
    EVP_PKEY *pk = cr::pkey_load_file(nc_path(name, machine), &hdr);
    if (!pk) return nullptr;
    nc_key *k = new nc_key();
    k->name = name; k->machine = machine; k->finalized = true;
    k->export_policy = hdr & 0xFFFF; k->keyspec = (hdr >> 20) & 0xF;
    k->alg = alg_for(pk, (int)((hdr >> 16) & 0xF));
    k->k = akey_of(pk, k->alg);
    k->length = (DWORD)EVP_PKEY_get_bits(pk);
    EVP_PKEY_free(pk);
    return k;
}
LONG put_prop(const void *v, DWORD n, BYTE *out, DWORD cb, DWORD *res)
{
    if (res) *res = n;
    if (!out) return res ? 0 : RPC_NULL_REF;
    if (cb < n) return NTE_BUFFER_TOO_SMALL__;
    memcpy(out, v, n);
    return 0;
}
LONG put_wprop(const std::string &s, BYTE *out, DWORD cb, DWORD *res) { std::vector<WCHAR> w = cr::u2w(s); return put_prop(w.data(), (DWORD)w.size() * 2, out, cb, res); }
bool asym_name(const std::string &a) { int b; return alg_kind(a, &b) != AK_NONE; }
} // namespace

namespace cr {
bool ncrypt_is_key(ULONG_PTR h) { return as_nckey(h) != nullptr; }
EVP_PKEY *ncrypt_key_pkey(ULONG_PTR h)
{
    nc_key *k = as_nckey(h);
    if (!k || !k->k || !k->k->pk) return nullptr;
    EVP_PKEY_up_ref(k->k->pk);
    return k->k->pk;
}
ULONG_PTR ncrypt_open_key(const WCHAR *provider, const WCHAR *name, DWORD keyspec, DWORD flags, DWORD *err)
{
    (void)keyspec;
    if (provider && *provider && cr::w2u(provider) != KSP) { *err = (DWORD)NTE_DEVICE_NOT_FOUND__; return 0; }
    nc_key *k = name ? nc_load(cr::w2u(name), flags & NCRYPT_MACHINE_KEY) : nullptr;
    if (!k) { *err = (DWORD)NTE_BAD_KEYSET___; return 0; }
    nc_register(k);
    return (ULONG_PTR)k;
}
bool ncrypt_store_pkey(const WCHAR *provider, const WCHAR *name, EVP_PKEY *pk, bool machine, bool exportable, DWORD *err)
{
    if (provider && *provider && cr::w2u(provider) != KSP) { *err = (DWORD)NTE_DEVICE_NOT_FOUND__; return false; }
    nc_key k;
    k.name = cr::w2u(name); k.machine = machine; k.alg = alg_for(pk, AK_ECDSA);
    k.export_policy = exportable ? NC_ALLOW_EXPORT | NC_ALLOW_PLAINTEXT_EXPORT : 0;
    k.k = akey_of(pk, k.alg);
    if (!nc_persist(&k)) { *err = (DWORD)NTE_PERM___; return false; }
    return true;
}
}

static WINAPI LONG tt_NCryptOpenStorageProvider(ULONG_PTR *out, const WCHAR *name, DWORD flags)
{
    if (!out) return RPC_NULL_REF;
    *out = 0;
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    std::string n = name ? cr::w2u(name) : KSP;
    if (n != KSP) {
        if (tt_debug) TT_TRACE("NCryptOpenStorageProvider(%s): no such device\n", n.c_str());
        return NTE_DEVICE_NOT_FOUND__;   /* Microsoft Platform Crypto Provider (TPM), smart cards */
    }
    nc_prov *p = new nc_prov();
    nc_register(p);
    *out = (ULONG_PTR)p;
    return 0;
}
static WINAPI LONG tt_NCryptFreeObject(ULONG_PTR h)
{
    if (nc_prov *p = as_ncprov(h)) { nc_unregister(p); p->magic = 0; delete p; return 0; }
    if (nc_key *k = as_nckey(h)) { nc_unregister(k); k->magic = 0; delete k; return 0; }
    return NTE_INVALID_HANDLE__;
}
static WINAPI LONG tt_NCryptIsKeyHandle(ULONG_PTR h) { return as_nckey(h) ? TRUE : FALSE; }
static WINAPI LONG tt_NCryptFreeBuffer(void *p) { if (p) tt_heap_free(p); return 0; }
static WINAPI LONG tt_NCryptIsAlgSupported(ULONG_PTR prov, const WCHAR *alg, DWORD flags)
{
    if (!as_ncprov(prov)) return NTE_INVALID_HANDLE__;
    if (!alg) return RPC_NULL_REF;
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    std::string a = cr::w2u(alg);
    if (asym_name(a) || a == "DSA") return 0;
    return NTE_NOT_SUPPORTED__;
}
static WINAPI LONG tt_NCryptCreatePersistedKey(ULONG_PTR prov, ULONG_PTR *out, const WCHAR *alg, const WCHAR *name, DWORD keyspec, DWORD flags)
{
    if (!as_ncprov(prov)) return NTE_INVALID_HANDLE__;
    if (!out || !alg) return RPC_NULL_REF;
    *out = 0;
    if (flags & ~(NCRYPT_SILENT | NCRYPT_MACHINE_KEY | NCRYPT_OVERWRITE)) return NTE_BAD_FLAGS__;
    std::string a = cr::w2u(alg);
    int bits;
    int kind = alg_kind(a, &bits);
    if (!kind) return NTE_NOT_SUPPORTED__;
    nc_key *k = new nc_key();
    k->alg = a; k->machine = flags & NCRYPT_MACHINE_KEY; k->keyspec = keyspec;
    k->length = kind == AK_RSA ? 2048 : (DWORD)bits;
    if (name) {
        k->name = cr::w2u(name);
        struct stat st;
        if (!(flags & NCRYPT_OVERWRITE) && !stat(nc_path(k->name, k->machine).c_str(), &st)) { delete k; return NTE_EXISTS___; }
    }
    nc_register(k);
    *out = (ULONG_PTR)k;
    return 0;
}
static WINAPI LONG tt_NCryptFinalizeKey(ULONG_PTR h, DWORD flags)
{
    nc_key *k = as_nckey(h);
    if (!k || k->finalized) return NTE_INVALID_HANDLE__;
    if (flags & ~(NCRYPT_SILENT | 0x8 /* NCRYPT_NO_KEY_VALIDATION */ | 0x10000 /* NCRYPT_WRITE_KEY_TO_LEGACY_STORE_FLAG */)) return NTE_BAD_FLAGS__;
    if (k->k) {   /* imported with NCRYPT_DO_NOT_FINALIZE: the key exists, its properties are set now */
        k->finalized = true;
        if (k->k->priv && !nc_persist(k)) return NTE_PERM___;
        return 0;
    }
    int bits;
    int kind = alg_kind(k->alg, &bits);
    if (!bits && kind != AK_RSA) {
        if (k->curve.empty()) return NTE_INVALID_PARAMETER__;
        std::string c = cr::w2u(k->curve.data());
        bits = c == "nistP256" ? 256 : c == "nistP384" ? 384 : c == "nistP521" ? 521 : 0;
        if (!bits) return NTE_NOT_SUPPORTED__;
    }
    if (kind == AK_RSA) bits = (int)k->length;
    if (kind == AK_RSA && (bits < 512 || bits > 16384 || bits % 64)) return NTE_INVALID_PARAMETER__;
    EVP_PKEY *pk = kind == AK_RSA ? EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)bits) : EVP_PKEY_Q_keygen(NULL, NULL, "EC", ec_group(bits));
    if (!pk) return NTE_FAIL__;
    k->k = akey_of(pk, k->alg);
    EVP_PKEY_free(pk);
    k->length = (DWORD)bits;
    k->finalized = true;
    if (!nc_persist(k)) return NTE_PERM___;
    return 0;
}
static WINAPI LONG tt_NCryptOpenKey(ULONG_PTR prov, ULONG_PTR *out, const WCHAR *name, DWORD keyspec, DWORD flags)
{
    (void)keyspec;
    if (!as_ncprov(prov)) return NTE_INVALID_HANDLE__;
    if (!out || !name) return RPC_NULL_REF;
    *out = 0;
    if (flags & ~(NCRYPT_SILENT | NCRYPT_MACHINE_KEY)) return NTE_BAD_FLAGS__;
    nc_key *k = nc_load(cr::w2u(name), flags & NCRYPT_MACHINE_KEY);
    if (!k) return NTE_BAD_KEYSET___;
    nc_register(k);
    *out = (ULONG_PTR)k;
    return 0;
}
static WINAPI LONG tt_NCryptDeleteKey(ULONG_PTR h, DWORD flags)
{
    nc_key *k = as_nckey(h);
    if (!k) return NTE_INVALID_HANDLE__;
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    if (!k->name.empty()) unlink(nc_path(k->name, k->machine).c_str());
    nc_unregister(k); k->magic = 0; delete k;   /* the handle goes away too */
    return 0;
}
/* ---- properties ---- */
static WINAPI LONG tt_NCryptGetProperty(ULONG_PTR h, const WCHAR *prop, BYTE *out, DWORD cb, DWORD *res, DWORD flags)
{
    if (!prop) return RPC_NULL_REF;
    if (flags & ~(NCRYPT_SILENT | 0x80000000 | 0x40000000 | 0x4 /* OWNER/DACL... security info */)) return NTE_BAD_FLAGS__;
    std::string p = cr::w2u(prop);
    if (as_ncprov(h)) {
        if (p == "Name") return put_wprop(KSP, out, cb, res);
        if (p == "Impl Type") { DWORD v = 2 /* NCRYPT_IMPL_SOFTWARE_FLAG */; return put_prop(&v, 4, out, cb, res); }
        if (p == "Max Name Length") { DWORD v = 260; return put_prop(&v, 4, out, cb, res); }
        if (p == "Version") { DWORD v = 0x00010000; return put_prop(&v, 4, out, cb, res); }
        return NTE_NOT_SUPPORTED__;
    }
    nc_key *k = as_nckey(h);
    if (!k) return NTE_INVALID_HANDLE__;
    int bits; int kind = alg_kind(k->alg, &bits);
    DWORD v;
    if (p == "Algorithm Name") return put_wprop(k->finalized && kind != AK_RSA ? alg_for(k->k->pk, kind) : k->alg, out, cb, res);
    if (p == "Algorithm Group") return put_wprop(kind == AK_RSA ? "RSA" : kind == AK_ECDSA ? "ECDSA" : "ECDH", out, cb, res);
    if (p == "Length") { v = k->finalized ? (DWORD)k->k->bits : k->length; return put_prop(&v, 4, out, cb, res); }
    if (p == "Lengths") {
        DWORD l[4] = { 512, 16384, 64, 2048 };
        if (kind != AK_RSA) { l[0] = l[1] = l[3] = bits ? (DWORD)bits : 256; l[2] = 0; if (!bits) { l[1] = 521; } }
        return put_prop(l, 16, out, cb, res);
    }
    if (p == "Block Length") { if (!k->finalized) return NTE_NOT_SUPPORTED__; v = kind == AK_RSA ? (DWORD)(k->k->bits + 7) / 8 : 0; if (kind != AK_RSA) return NTE_NOT_SUPPORTED__; return put_prop(&v, 4, out, cb, res); }
    if (p == "Export Policy") return put_prop(&k->export_policy, 4, out, cb, res);
    if (p == "Key Usage") return put_prop(&k->usage, 4, out, cb, res);
    if (p == "Key Type") { v = k->machine ? NCRYPT_MACHINE_KEY : 0; return put_prop(&v, 4, out, cb, res); }
    if (p == "Impl Type") { v = 2; return put_prop(&v, 4, out, cb, res); }
    if (p == "Name") { if (k->name.empty()) return NTE_NOT_FOUND__; return put_wprop(k->name, out, cb, res); }
    if (p == "Unique Name") { if (k->name.empty()) return NTE_NOT_FOUND__; return put_wprop(cr::hex_name(k->name) + ".key", out, cb, res); }
    if (p == "Legacy KeySpec") { v = k->keyspec; return put_prop(&v, 4, out, cb, res); }
    if (p == "Provider Handle") { ULONG_PTR ph = 0; tt_NCryptOpenStorageProvider(&ph, nullptr, 0); return put_prop(&ph, sizeof ph, out, cb, res); }
    if (p == "ECCCurveName" && kind != AK_RSA) {
        int b = k->finalized ? k->k->bits : bits;
        if (!b) { if (k->curve.empty()) return NTE_NOT_FOUND__; return put_prop(k->curve.data(), (DWORD)k->curve.size() * 2, out, cb, res); }
        return put_wprop(ec_curve_name(b), out, cb, res);
    }
    if (p == "Security Descr Support") { v = 1; return put_prop(&v, 4, out, cb, res); }
    return NTE_NOT_SUPPORTED__;
}
static WINAPI LONG tt_NCryptSetProperty(ULONG_PTR h, const WCHAR *prop, BYTE *in, DWORD cb, DWORD flags)
{
    if (!prop) return RPC_NULL_REF;
    if (as_ncprov(h)) return NTE_NOT_SUPPORTED__;
    nc_key *k = as_nckey(h);
    if (!k) return NTE_INVALID_HANDLE__;
    if (flags & ~(NCRYPT_SILENT | NCRYPT_PERSIST | NCRYPT_PERSIST_ONLY)) return NTE_BAD_FLAGS__;
    std::string p = cr::w2u(prop);
    if (p == "Length" || p == "Export Policy" || p == "Key Usage") {
        if (!in || cb != 4) return NTE_INVALID_PARAMETER__;
        DWORD v; memcpy(&v, in, 4);
        if (p == "Length") { if (k->finalized) return 0; k->length = v; return 0; }   /* Windows accepts it after the fact and changes nothing */
        if (p == "Export Policy") { if (k->finalized && !k->name.empty()) return NTE_PERM___; k->export_policy = v; return 0; }
        k->usage = v; return 0;
    }
    if (p == "ECCCurveName") {
        if (k->finalized) return NTE_PERM___;
        if (!in || cb < 2) return NTE_INVALID_PARAMETER__;
        k->curve.assign((const WCHAR *)in, (const WCHAR *)(in + cb)); if (k->curve.empty() || k->curve.back()) k->curve.push_back(0);
        return 0;
    }
    if (p == "HWND Handle" || p == "Use Context" || p == "Security Descr" || p == "UI Policy" || p == "Pin Property") return 0;   /* no UI, no PINs */
    return NTE_NOT_SUPPORTED__;
}
/* ---- import / export ---- */
namespace {
struct nc_buffer { DWORD cbBuffer, BufferType; void *pvBuffer; };
struct nc_buffer_desc { DWORD ulVersion, cBuffers; nc_buffer *pBuffers; };
std::string param_name(const nc_buffer_desc *d)
{
    for (DWORD i = 0; d && i < d->cBuffers; i++) if (d->pBuffers[i].BufferType == 45 /* NCRYPTBUFFER_PKCS_KEY_NAME */ && d->pBuffers[i].pvBuffer)
        return cr::w2u((const WCHAR *)d->pBuffers[i].pvBuffer);
    return "";
}
}
static WINAPI LONG tt_NCryptImportKey(ULONG_PTR prov, ULONG_PTR impkey, const WCHAR *type, nc_buffer_desc *params, ULONG_PTR *out, BYTE *data, DWORD n, DWORD flags)
{
    if (!as_ncprov(prov)) return NTE_INVALID_HANDLE__;
    if (!out || !type) return RPC_NULL_REF;
    if (flags & ~(NCRYPT_SILENT | NCRYPT_MACHINE_KEY | NCRYPT_OVERWRITE | NCRYPT_DO_NOT_FINALIZE | 0x1 /* NCRYPT_NO_PADDING... legacy */)) return NTE_BAD_FLAGS__;
    if (impkey) return NTE_NOT_SUPPORTED__;   /* encrypted (wrapped) import */
    if (!data || !n) return NTE_INVALID_PARAMETER__;
    std::string t = cr::w2u(type);
    EVP_PKEY *pk = nullptr;
    std::string alg;
    if (t == "PKCS8_PRIVATEKEY") {
        const unsigned char *p = data;
        PKCS8_PRIV_KEY_INFO *p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)n);
        pk = p8 ? EVP_PKCS82PKEY(p8) : nullptr;
        PKCS8_PRIV_KEY_INFO_free(p8);
        if (!pk) return NTE_BAD_DATA___;
        alg = alg_for(pk, AK_ECDSA);
    } else if (t == "CAPIPUBLICBLOB" || t == "CAPIPRIVATEBLOB" || t == "LEGACY_RSAPUBLIC_BLOB" || t == "LEGACY_RSAPRIVATE_BLOB") {
        DWORD err = 0;
        pk = data[0] == 7 ? from_private_blob(data, n, &err) : cr::rsa_from_pubkeyblob(data, n);
        if (!pk) return NTE_BAD_DATA___;
        alg = "RSA";
    } else {
        /* the BCRYPT_* blobs: the algorithm from the magic */
        if (n < 8) return NTE_BAD_DATA___;
        DWORD magic; memcpy(&magic, data, 4);
        const char *a = nullptr;
        switch (magic) {
        case 0x31415352: case 0x32415352: case 0x33415352: a = "RSA"; break;
        case 0x314B4345: case 0x324B4345: a = "ECDH_P256"; break; case 0x334B4345: case 0x344B4345: a = "ECDH_P384"; break; case 0x354B4345: case 0x364B4345: a = "ECDH_P521"; break;
        case 0x31534345: case 0x32534345: a = "ECDSA_P256"; break; case 0x33534345: case 0x34534345: a = "ECDSA_P384"; break; case 0x35534345: case 0x36534345: a = "ECDSA_P521"; break;
        default: return NTE_INVALID_PARAMETER__;
        }
        cng_alg ca; asym_alg_init(&ca, a);
        cng_akey *ak = nullptr;
        NTSTATUS_ st = import_pair(&ca, type, &ak, data, n, 0);
        if (st) return (DWORD)st == 0xC000000D && magic == 0x31415352 ? NTE_BAD_DATA___ : nt2nte(st);
        pk = ak->pk; EVP_PKEY_up_ref(pk); akey_put(ak);
        alg = a;
    }
    nc_key *k = new nc_key();
    /* NCRYPT_DO_NOT_FINALIZE: properties (Export Policy) may follow until NCryptFinalizeKey persists it
     * (bug: the flag was ignored, so the policy could not be set and finalizing failed) */
    k->alg = alg; k->machine = flags & NCRYPT_MACHINE_KEY; k->finalized = !(flags & NCRYPT_DO_NOT_FINALIZE);
    k->export_policy = 0;
    k->k = akey_of(pk, alg);
    k->length = (DWORD)EVP_PKEY_get_bits(pk);
    EVP_PKEY_free(pk);
    k->name = param_name(params);
    if (!k->name.empty()) {
        struct stat st;
        if (!(flags & NCRYPT_OVERWRITE) && !stat(nc_path(k->name, k->machine).c_str(), &st)) { delete k; return NTE_EXISTS___; }
        if (k->finalized && k->k->priv && !nc_persist(k)) { delete k; return NTE_PERM___; }
    }
    nc_register(k);
    *out = (ULONG_PTR)k;
    return 0;
}
static WINAPI LONG tt_NCryptExportKey(ULONG_PTR h, ULONG_PTR expkey, const WCHAR *type, nc_buffer_desc *params, BYTE *out, DWORD cb, DWORD *res, DWORD flags)
{
    (void)params;
    nc_key *k = as_nckey(h);
    if (!k || !k->finalized) return NTE_INVALID_HANDLE__;
    if (!type || !res) return RPC_NULL_REF;
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    if (expkey) return NTE_NOT_SUPPORTED__;
    std::string t = cr::w2u(type);
    bool priv = t.find("PRIVATE") != std::string::npos || t == "PKCS8_PRIVATEKEY";
    if (priv && !(k->export_policy & NC_ALLOW_PLAINTEXT_EXPORT)) return NTE_NOT_SUPPORTED__;   /* Windows: plaintext export needs the policy */
    std::vector<BYTE> b;
    if (t == "PKCS8_PRIVATEKEY") {
        PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(k->k->pk);
        unsigned char *der = NULL; int l = p8 ? i2d_PKCS8_PRIV_KEY_INFO(p8, &der) : 0;
        PKCS8_PRIV_KEY_INFO_free(p8);
        if (l <= 0) return NTE_BAD_KEY_STATE___;
        b.assign(der, der + l); OPENSSL_cleanse(der, (size_t)l); OPENSSL_free(der);
    } else if (t == "CAPIPUBLICBLOB" || t == "LEGACY_RSAPUBLIC_BLOB") {
        if (k->k->kind != AK_RSA) return NTE_NOT_SUPPORTED__;
        b = cr::rsa_pubkeyblob(k->k->pk, CALG_RSA_KEYX_);
    } else if (t == "CAPIPRIVATEBLOB" || t == "LEGACY_RSAPRIVATE_BLOB") {
        if (k->k->kind != AK_RSA || !k->k->priv) return NTE_NOT_SUPPORTED__;
        b = private_blob(k->k->pk, CALG_RSA_KEYX_);
    } else {
        ULONG n = 0;
        NTSTATUS_ st = tt_BCryptExportKey(k->k, nullptr, type, nullptr, 0, &n, 0);
        if (st) return nt2nte(st);
        b.resize(n);
        st = tt_BCryptExportKey(k->k, nullptr, type, b.data(), n, &n, 0);
        if (st) return nt2nte(st);
        b.resize(n);
    }
    *res = (DWORD)b.size();
    LONG r = 0;
    if (out) { if (cb < b.size()) r = NTE_BUFFER_TOO_SMALL__; else memcpy(out, b.data(), b.size()); }
    OPENSSL_cleanse(b.data(), b.size());
    return r;
}
/* ---- operations ---- */
static WINAPI LONG tt_NCryptSignHash(ULONG_PTR h, void *pad, BYTE *hash, DWORD cbhash, BYTE *sig, DWORD cbsig, DWORD *res, DWORD flags)
{
    nc_key *k = as_nckey(h);
    if (!k || !k->finalized) return NTE_INVALID_HANDLE__;
    if (!res) return RPC_NULL_REF;
    if (!(k->usage & NC_USAGE_SIGNING)) return NTE_PERM___;
    ULONG r = 0;
    NTSTATUS_ st = tt_BCryptSignHash(k->k, pad, hash, cbhash, sig, cbsig, &r, flags & ~NCRYPT_SILENT);
    *res = r;
    return nt2nte(st);
}
static WINAPI LONG tt_NCryptVerifySignature(ULONG_PTR h, void *pad, BYTE *hash, DWORD cbhash, BYTE *sig, DWORD cbsig, DWORD flags)
{
    nc_key *k = as_nckey(h);
    if (!k || !k->finalized) return NTE_INVALID_HANDLE__;
    if (!hash || !sig) return RPC_NULL_REF;
    return nt2nte(tt_BCryptVerifySignature(k->k, pad, hash, cbhash, sig, cbsig, flags & ~NCRYPT_SILENT));
}
static WINAPI LONG tt_NCryptEncrypt(ULONG_PTR h, BYTE *in, DWORD cbin, void *pad, BYTE *out, DWORD cbout, DWORD *res, DWORD flags)
{
    nc_key *k = as_nckey(h);
    if (!k || !k->finalized) return NTE_INVALID_HANDLE__;
    if (!res) return RPC_NULL_REF;
    ULONG r = 0;
    NTSTATUS_ st = tt_BCryptEncrypt(k->k, in, cbin, pad, nullptr, 0, out, cbout, &r, flags & ~NCRYPT_SILENT);
    *res = r;
    return nt2nte(st);
}
static WINAPI LONG tt_NCryptDecrypt(ULONG_PTR h, BYTE *in, DWORD cbin, void *pad, BYTE *out, DWORD cbout, DWORD *res, DWORD flags)
{
    nc_key *k = as_nckey(h);
    if (!k || !k->finalized) return NTE_INVALID_HANDLE__;
    if (!res) return RPC_NULL_REF;
    if (!(k->usage & NC_USAGE_DECRYPT)) return NTE_PERM___;
    ULONG r = 0;
    NTSTATUS_ st = tt_BCryptDecrypt(k->k, in, cbin, pad, nullptr, 0, out, cbout, &r, flags & ~NCRYPT_SILENT);
    *res = r;
    return nt2nte(st);
}
static WINAPI LONG tt_NCryptCreateClaim(ULONG_PTR subj, ULONG_PTR auth, DWORD type, void *params, BYTE *out, DWORD cb, DWORD *res, DWORD flags)
{
    (void)type; (void)params; (void)out; (void)cb; (void)flags;
    if (res) *res = 0;
    if (!as_nckey(subj) || (auth && !as_nckey(auth))) return NTE_INVALID_HANDLE__;
    return NTE_NOT_SUPPORTED__;   /* claims are TPM attestations: no TPM */
}
namespace {
struct NC_ALG_NAME { WCHAR *pszName; DWORD dwClass, dwAlgOperations, dwFlags; };
struct NC_KEY_NAME { WCHAR *pszName, *pszAlgid; DWORD dwLegacyKeySpec, dwFlags; };
}
static WINAPI LONG tt_NCryptEnumAlgorithms(ULONG_PTR prov, DWORD ops, DWORD *count, NC_ALG_NAME **list, DWORD flags)
{
    if (!as_ncprov(prov)) return NTE_INVALID_HANDLE__;
    if (!count || !list) return RPC_NULL_REF;
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    static const struct { const char *n; DWORD cls, op; } algs[] = {
        { "RSA", 3 /* NCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE */, 0x4 | 0x10 }, { "ECDH_P256", 4, 0x8 }, { "ECDH_P384", 4, 0x8 }, { "ECDH_P521", 4, 0x8 },
        { "ECDSA_P256", 5, 0x10 }, { "ECDSA_P384", 5, 0x10 }, { "ECDSA_P521", 5, 0x10 } };
    std::vector<int> pick;
    for (int i = 0; i < 7; i++) if (!ops || (algs[i].op & ops)) pick.push_back(i);
    size_t sz = pick.size() * sizeof(NC_ALG_NAME);
    for (int i : pick) sz += (strlen(algs[i].n) + 1) * 2;
    BYTE *b = (BYTE *)tt_local_alloc(sz ? sz : 1, true);
    NC_ALG_NAME *a = (NC_ALG_NAME *)b; WCHAR *w = (WCHAR *)(b + pick.size() * sizeof(NC_ALG_NAME));
    for (size_t j = 0; j < pick.size(); j++) {
        const char *n = algs[pick[j]].n;
        a[j].pszName = w; a[j].dwClass = algs[pick[j]].cls; a[j].dwAlgOperations = algs[pick[j]].op; a[j].dwFlags = 0;
        while (*n) *w++ = (WCHAR)*n++; *w++ = 0;
    }
    *count = (DWORD)pick.size(); *list = a;
    return 0;
}
static WINAPI LONG tt_NCryptEnumKeys(ULONG_PTR prov, const WCHAR *scope, NC_KEY_NAME **out, void **state, DWORD flags)
{
    (void)scope;
    if (!as_ncprov(prov)) return NTE_INVALID_HANDLE__;
    if (!out || !state) return RPC_NULL_REF;
    if (flags & ~(NCRYPT_SILENT | NCRYPT_MACHINE_KEY)) return NTE_BAD_FLAGS__;
    /* the state is a buffer of ours (freed with NCryptFreeBuffer) holding the position */
    size_t pos = *state ? *(size_t *)*state : 0;
    std::vector<std::string> names;
    if (DIR *d = opendir(cr::key_dir("cng", flags & NCRYPT_MACHINE_KEY).c_str())) {
        while (dirent *e = readdir(d)) { std::string f = e->d_name; if (f.size() > 4 && !f.compare(f.size() - 4, 4, ".key")) names.push_back(cr::unhex_name(f.substr(0, f.size() - 4))); }
        closedir(d);
    }
    std::sort(names.begin(), names.end());
    if (pos >= names.size()) return NTE_NO_MORE_ITEMS__;
    nc_key *k = nc_load(names[pos], flags & NCRYPT_MACHINE_KEY);
    std::string alg = k ? alg_for(k->k->pk, k->k->kind) : "RSA";
    DWORD spec = k ? k->keyspec : 0;
    delete k;
    std::vector<WCHAR> wn = cr::u2w(names[pos]), wa = cr::u2w(alg);
    BYTE *b = (BYTE *)tt_local_alloc(sizeof(NC_KEY_NAME) + (wn.size() + wa.size()) * 2, true);
    NC_KEY_NAME *kn = (NC_KEY_NAME *)b;
    kn->pszName = (WCHAR *)(b + sizeof(NC_KEY_NAME)); memcpy(kn->pszName, wn.data(), wn.size() * 2);
    kn->pszAlgid = kn->pszName + wn.size(); memcpy(kn->pszAlgid, wa.data(), wa.size() * 2);
    kn->dwLegacyKeySpec = spec; kn->dwFlags = flags & NCRYPT_MACHINE_KEY;
    *out = kn;
    if (!*state) *state = tt_local_alloc(sizeof(size_t), true);
    *(size_t *)*state = pos + 1;
    return 0;
}
/* NCryptTranslateHandle: a CSP key (or the container's key of a spec) as an NCrypt key */
static WINAPI LONG tt_NCryptTranslateHandle(ULONG_PTR *prov, ULONG_PTR *key, ULONG_PTR legacy_prov, ULONG_PTR legacy_key, DWORD spec, DWORD flags)
{
    if (!key) return RPC_NULL_REF;
    if (flags & ~NCRYPT_SILENT) return NTE_BAD_FLAGS__;
    EVP_PKEY *pk = legacy_key ? cr::capi_key_pkey(legacy_key) : cr::capi_prov_key(legacy_prov, spec);
    if (!pk) return legacy_key || cr::capi_is_prov(legacy_prov) ? NTE_BAD_KEYSET___ : NTE_INVALID_HANDLE__;
    nc_key *k = new nc_key();
    k->alg = "RSA"; k->finalized = true; k->keyspec = spec; k->k = akey_of(pk, "RSA"); k->length = (DWORD)EVP_PKEY_get_bits(pk);
    EVP_PKEY_free(pk);
    nc_register(k);
    *key = (ULONG_PTR)k;
    if (prov) tt_NCryptOpenStorageProvider(prov, nullptr, 0);
    return 0;
}
