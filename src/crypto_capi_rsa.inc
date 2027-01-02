/* CryptoAPI providers, key containers and RSA keys (included by crypto.cpp).
 *
 * A provider handle without CRYPT_VERIFYCONTEXT opens a key container: its AT_KEYEXCHANGE and
 * AT_SIGNATURE RSA key pairs persist in $PREFIX/crypto/capi/{user,machine}/<hex(name)>/<spec>.key
 * (PKCS#8, sealed with the prefix's DPAPI key). RSA keys export and import as PUBLICKEYBLOB and
 * PRIVATEKEYBLOB (little-endian, as rsaenh writes them), wrap session keys as SIMPLEBLOB
 * (PKCS#1 v1.5), encrypt/decrypt (PKCS#1 v1.5 or OAEP) and sign hashes (PKCS#1 v1.5 with the
 * DigestInfo, or without it for CRYPT_NOHASHOID). Signatures and ciphertext are little-endian. */
#include "util/guest_probe.h"
#include "util/host_move.h"
#include <dirent.h>
#include <sys/stat.h>

namespace {
constexpr DWORD CALG_RSA_KEYX_ = 0xA400, CALG_RSA_SIGN_ = 0x2400, CALG_DSS_SIGN_ = 0x2200,
                CALG_DH_SF_ = 0xAA01, CALG_DH_EPHEM_ = 0xAA02, CALG_AGREEDKEY_ANY_ = 0xAA03,
                AT_KEYEXCHANGE_ = 1, AT_SIGNATURE_ = 2;
constexpr DWORD CRYPT_PREGEN_ = 0x40;
constexpr DWORD MAGIC_DSS1_ = 0x31535344, MAGIC_DSS2_ = 0x32535344, MAGIC_DH1_ = 0x31484400, MAGIC_DH2_ = 0x32484400, MAGIC_DH3_ = 0x33484400;
constexpr DWORD CRYPT_VERIFYCONTEXT_ = 0xF0000000, CRYPT_NEWKEYSET_ = 8, CRYPT_DELETEKEYSET_ = 0x10, CRYPT_MACHINE_KEYSET_ = 0x20, CRYPT_SILENT_ = 0x40,
                CRYPT_DEFAULT_CONTAINER_OPTIONAL_ = 0x80;
constexpr DWORD NTE_BAD_KEYSET__ = 0x80090016, NTE_EXISTS__ = 0x8009000F, NTE_KEYSET_NOT_DEF__ = 0x80090019, NTE_BAD_PROV_TYPE__ = 0x80090014,
                NTE_PROV_TYPE_NO_MATCH__ = 0x8009001B, NTE_NO_KEY__ = 0x8009000D, NTE_BAD_SIGNATURE__ = 0x80090006, NTE_BAD_KEYSET_PARAM__ = 0x8009001F,
                NTE_PERM__ = 0x80090010, NTE_BAD_PUBLIC_KEY__ = 0x80090015, NTE_BAD_VER__ = 0x80090007;
const struct { const char *name; DWORD type; } prov_names[] = {
    { "Microsoft Base Cryptographic Provider v1.0", 1 },
    { "Microsoft Enhanced Cryptographic Provider v1.0", 1 },
    { "Microsoft Strong Cryptographic Provider", 1 },
    { "Microsoft Base DSS Cryptographic Provider", 3 },
    { "Microsoft RSA SChannel Cryptographic Provider", 12 },
    { "Microsoft Base DSS and Diffie-Hellman Cryptographic Provider", 13 },
    { "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider", 13 },
    { "Microsoft DH SChannel Cryptographic Provider", 18 },
    { "Microsoft Enhanced RSA and AES Cryptographic Provider", 24 },
    { "Microsoft Enhanced RSA and AES Cryptographic Provider (Prototype)", 24 },
};
#ifndef CRYPTO_CACHED_BUILTIN
#define CRYPTO_CACHED_BUILTIN(dll, name) ({ static void *tt_cached_slot_ = nullptr; tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })
#endif

std::string user_container()
{
    char name[256]; DWORD n = sizeof name;
    typedef BOOL (WINAPI *gun_t)(char *, DWORD *);
    gun_t f = (gun_t)CRYPTO_CACHED_BUILTIN("advapi32", "GetUserNameA");
    if (f && f(name, &n)) return name;
    return "user";
}
bool is_long_container(const std::string &name) { return name.size() > 100; }
std::string container_dir_leaf(const std::string &name)
{
    if (!is_long_container(name)) return cr::hex_name(name);
    unsigned char d[32] = {}; unsigned dl = 0;
    EVP_Digest(name.data(), name.size(), d, &dl, EVP_sha256(), NULL);
    static const char hx[] = "0123456789abcdef";
    std::string o = "h_";
    o.reserve(66);
    for (unsigned i = 0; i < 32; i++) { o += hx[d[i] >> 4]; o += hx[d[i] & 15]; }
    return o;
}
std::string container_dir(const std::string &name, bool machine) { return cr::key_dir("capi", machine) + "/" + container_dir_leaf(name); }
std::string key_file(capi_prov *p, DWORD spec) { return container_dir(p->container, p->machine) + "/" + (spec == AT_KEYEXCHANGE_ ? "1.key" : "2.key"); }
bool dir_exists(const std::string &d) { struct stat st; return !stat(d.c_str(), &st) && S_ISDIR(st.st_mode); }
void rm_tree(const std::string &d)
{
    if (DIR *dd = opendir(d.c_str())) {
        while (dirent *e = readdir(dd)) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) unlink((d + "/" + e->d_name).c_str());
        closedir(dd);
    }
    rmdir(d.c_str());
}
void load_keys(capi_prov *p)
{
    for (DWORD spec : { AT_KEYEXCHANGE_, AT_SIGNATURE_ }) {
        DWORD fl = 0;
        if (EVP_PKEY *k = cr::pkey_load_file(key_file(p, spec), &fl)) { p->keys[spec] = k; p->exportable[spec] = fl & 1; }
    }
}
/* little-endian <-> big-endian */
std::vector<BYTE> rev(const BYTE *d, size_t n) { return std::vector<BYTE>(std::reverse_iterator<const BYTE *>(d + n), std::reverse_iterator<const BYTE *>(d)); }
std::vector<BYTE> bn_le(EVP_PKEY *k, const char *name, size_t width)
{
    BIGNUM *b = nullptr;
    std::vector<BYTE> v(width, 0);
    if (!EVP_PKEY_get_bn_param(k, name, &b)) return v;
    BN_bn2lebinpad(b, v.data(), (int)width);
    BN_clear_free(b);
    return v;
}
DWORD rsa_bits(EVP_PKEY *k) { return k ? (((DWORD)EVP_PKEY_get_bits(k) + 7u) & ~7u) : 0; }
TT_NOSP DWORD rsa_pubexp(EVP_PKEY *k) { BIGNUM *e = nullptr; DWORD v = 0; if (EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_E, &e)) { v = (DWORD)BN_get_word(e); BN_free(e); } return v; }
std::vector<BYTE> blob_header(BYTE type, DWORD algid, DWORD magic, DWORD bits, DWORD exp)
{
    std::vector<BYTE> b(20);
    b[0] = type; b[1] = 2; b[2] = b[3] = 0;
    memcpy(&b[4], &algid, 4); memcpy(&b[8], &magic, 4); memcpy(&b[12], &bits, 4); memcpy(&b[16], &exp, 4);
    return b;
}
std::vector<BYTE> private_blob(EVP_PKEY *k, DWORD algid)
{
    DWORD bits = rsa_bits(k); size_t ml = (bits + 7) / 8, hl = (ml + 1) / 2;
    std::vector<BYTE> b = blob_header(7 /* PRIVATEKEYBLOB */, algid, 0x32415352, bits, rsa_pubexp(k));
    for (auto &x : { std::make_pair(OSSL_PKEY_PARAM_RSA_N, ml), std::make_pair(OSSL_PKEY_PARAM_RSA_FACTOR1, hl), std::make_pair(OSSL_PKEY_PARAM_RSA_FACTOR2, hl),
                     std::make_pair(OSSL_PKEY_PARAM_RSA_EXPONENT1, hl), std::make_pair(OSSL_PKEY_PARAM_RSA_EXPONENT2, hl),
                     std::make_pair(OSSL_PKEY_PARAM_RSA_COEFFICIENT1, hl), std::make_pair(OSSL_PKEY_PARAM_RSA_D, ml) }) {
        std::vector<BYTE> v = bn_le(k, x.first, x.second);
        b.insert(b.end(), v.begin(), v.end());
        if (!v.empty()) OPENSSL_cleanse(v.data(), v.size());
    }
    return b;
}
/* PRIVATEKEYBLOB -> key pair (the primes give the rest) */
EVP_PKEY *from_private_blob(const BYTE *d, size_t n, DWORD *err)
{
    if (n < 20) { *err = NTE_BAD_DATA_; return nullptr; }
    DWORD magic, bits, exp; memcpy(&magic, d + 8, 4); memcpy(&bits, d + 12, 4); memcpy(&exp, d + 16, 4);
    if (magic != 0x32415352 || bits < 8 || bits > 16384 || (bits % 8) != 0) { *err = NTE_BAD_DATA_; return nullptr; }
    size_t ml = (size_t)bits / 8, hl = (ml + 1) / 2;
    if (20 + ml + 5 * hl > n) { *err = NTE_BAD_DATA_; return nullptr; }
    std::vector<BYTE> N = rev(d + 20, ml), P = rev(d + 20 + ml, hl), Q = rev(d + 20 + ml + hl, hl);
    BYTE E[4] = { (BYTE)(exp >> 24), (BYTE)(exp >> 16), (BYTE)(exp >> 8), (BYTE)exp };
    EVP_PKEY *k = rsa_from(E, 4, N.data(), (ULONG)ml, P.data(), (ULONG)hl, Q.data(), (ULONG)hl);
    if (!P.empty()) OPENSSL_cleanse(P.data(), P.size());
    if (!Q.empty()) OPENSSL_cleanse(Q.data(), Q.size());
    if (!k) *err = NTE_BAD_DATA_;
    return k;
}
capi_key *rsa_key(EVP_PKEY *pk, DWORD algid, DWORD flags, capi_prov *p)
{
    capi_key *k = new (std::nothrow) capi_key();
    if (!k) return nullptr;
    if (pk) EVP_PKEY_up_ref(pk);
    k->pk = pk; k->algid = algid; k->flags = flags; k->prov_id = p ? p->id : 0;
    k->is_dss = p && p->is_dss;
    return k;
}
TT_NOSP bool has_private(EVP_PKEY *k)
{
    BIGNUM *d = nullptr;
    bool r = EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_D, &d) == 1 ||
             EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_PRIV_KEY, &d) == 1;
    BN_clear_free(d);
    return r;
}
DWORD spec_of_alg(DWORD a) { return a == CALG_RSA_SIGN_ || a == CALG_DSS_SIGN_ || a == AT_SIGNATURE_ ? AT_SIGNATURE_ : AT_KEYEXCHANGE_; }

/* ---- DSS / DH keygen, blobs and DER <-> raw LE signature conversion ---- */
pthread_mutex_t dss_param_lock = PTHREAD_MUTEX_INITIALIZER;
struct dsa_dom { std::vector<BYTE> p, q, g; };
std::unordered_map<DWORD, EVP_PKEY *> dsa_param_cache;
std::unordered_map<DWORD, std::vector<BYTE>> dh_prime_cache;
std::unordered_map<DWORD, dsa_dom> dsa_small_cache;

EVP_PKEY *gen_dsa_key(DWORD bitlen)
{
    if (bitlen < 1024) {
        /* OpenSSL 4.1.1 ossl_ffc_params_FIPS186_2_generate rejects L < 1024 even with ffc_type="fips186_2";
         * construct cached FIPS 186-2 (p, q, g) directly via BIGNUM for 512..960-bit keys (dssenh.c). */
        dsa_dom dom;
        {
            tt::SysvScopedLock l(dss_param_lock);
            auto it = dsa_small_cache.find(bitlen);
            if (it != dsa_small_cache.end() &&
                tt::try_vec_grow(dom.p, it->second.p.size()) &&
                tt::try_vec_grow(dom.q, it->second.q.size()) &&
                tt::try_vec_grow(dom.g, it->second.g.size())) {
                dom = it->second;
            }
        }
        BN_CTX *bctx = BN_CTX_new();
        if (!bctx) return nullptr;
        BIGNUM *p = nullptr, *q = nullptr, *g = nullptr;
        if (!dom.p.empty()) {
            p = BN_bin2bn(dom.p.data(), (int)dom.p.size(), nullptr);
            q = BN_bin2bn(dom.q.data(), (int)dom.q.size(), nullptr);
            g = BN_bin2bn(dom.g.data(), (int)dom.g.size(), nullptr);
        } else {
            q = BN_new(); p = BN_new(); g = BN_new();
            BIGNUM *k = BN_new(), *h = BN_new(), *rem = BN_new();
            bool ok = q && p && g && k && h && rem && BN_generate_prime_ex2(q, 160, 0, nullptr, nullptr, nullptr, bctx) == 1;
            for (int tries = 0; ok && tries < 4096; tries++) {
                if (BN_rand(p, (int)bitlen, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ODD) != 1 ||
                    BN_div(k, rem, p, q, bctx) != 1 || BN_sub(p, p, rem) != 1 || BN_add_word(p, 1) != 1) { ok = false; break; }
                if ((DWORD)BN_num_bits(p) == bitlen && BN_check_prime(p, bctx, nullptr) == 1) {
                    for (BN_ULONG hv = 2; hv < 256; hv++) {
                        BN_set_word(h, hv);
                        if (BN_mod_exp(g, h, k, p, bctx) == 1 && !BN_is_one(g)) goto found_dom;
                    }
                }
            }
            ok = false;
        found_dom:
            BN_free(k); BN_free(h); BN_free(rem);
            if (!ok) { BN_free(p); BN_free(q); BN_free(g); BN_CTX_free(bctx); ERR_clear_error(); return nullptr; }
            size_t np = (size_t)BN_num_bytes(p), nq = (size_t)BN_num_bytes(q), ng = (size_t)BN_num_bytes(g);
            if (tt::try_vec_grow(dom.p, np) && tt::try_vec_grow(dom.q, nq) && tt::try_vec_grow(dom.g, ng)) {
                dom.p.resize(np); BN_bn2bin(p, dom.p.data());
                dom.q.resize(nq); BN_bn2bin(q, dom.q.data());
                dom.g.resize(ng); BN_bn2bin(g, dom.g.data());
                tt::SysvScopedLock l(dss_param_lock);
                if (dsa_small_cache.find(bitlen) == dsa_small_cache.end() &&
                    tt::try_hash_insert_probe(dsa_small_cache)) {
                    dsa_small_cache.emplace(bitlen, std::move(dom));
                }
            }
        }
        BIGNUM *x = BN_new(), *y = BN_new(), *lim = q ? BN_dup(q) : nullptr;
        EVP_PKEY *pkey = nullptr;
        if (p && q && g && x && y && lim &&
            BN_sub_word(lim, 3) == 1 && BN_rand_range(x, lim) == 1 && BN_add_word(x, 2) == 1 &&
            BN_mod_exp(y, g, x, p, bctx) == 1) {
            OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
            EVP_PKEY_CTX *fctx = EVP_PKEY_CTX_new_from_name(nullptr, "DSA", nullptr);
            if (bld && fctx && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_P, p) &&
                OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_Q, q) &&
                OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_G, g) &&
                OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PUB_KEY, y) &&
                OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, x)) {
                if (OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld)) {
                    if (EVP_PKEY_fromdata_init(fctx) <= 0 || EVP_PKEY_fromdata(fctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0) {
                        pkey = nullptr; ERR_clear_error();
                    }
                    OSSL_PARAM_free(params);
                }
            }
            EVP_PKEY_CTX_free(fctx); OSSL_PARAM_BLD_free(bld);
        }
        BN_free(p); BN_free(q); BN_free(g); BN_free(y); BN_free(lim); BN_clear_free(x); BN_CTX_free(bctx);
        return pkey;
    }
    EVP_PKEY *params = nullptr;
    {
        tt::SysvScopedLock l(dss_param_lock);
        auto it = dsa_param_cache.find(bitlen);
        if (it != dsa_param_cache.end()) { params = it->second; EVP_PKEY_up_ref(params); }
    }
    if (!params) {
        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(nullptr, "DSA", nullptr);
        if (!pctx) return nullptr;
        unsigned int pbits = bitlen, qbits = 160;
        OSSL_PARAM pp[] = {
            OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_FFC_PBITS, &pbits),
            OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_FFC_QBITS, &qbits),
            OSSL_PARAM_construct_end()
        };
        if (EVP_PKEY_paramgen_init(pctx) <= 0 || EVP_PKEY_CTX_set_params(pctx, pp) <= 0 ||
            EVP_PKEY_paramgen(pctx, &params) <= 0) {
            EVP_PKEY_CTX_free(pctx); ERR_clear_error(); return nullptr;
        }
        EVP_PKEY_CTX_free(pctx);
        tt::SysvScopedLock l(dss_param_lock);
        if (dsa_param_cache.find(bitlen) == dsa_param_cache.end() &&
            tt::try_hash_insert_probe(dsa_param_cache)) {
            EVP_PKEY_up_ref(params);
            dsa_param_cache.emplace(bitlen, params);
        }
    }
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_pkey(nullptr, params, nullptr);
    EVP_PKEY_free(params);
    if (!kctx) return nullptr;
    EVP_PKEY *pkey = nullptr;
    if (EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        pkey = nullptr; ERR_clear_error();
    }
    EVP_PKEY_CTX_free(kctx);
    return pkey;
}

EVP_PKEY *gen_dh_key(DWORD bitlen)
{
    std::vector<BYTE> p_be;
    {
        tt::SysvScopedLock l(dss_param_lock);
        auto it = dh_prime_cache.find(bitlen);
        if (it != dh_prime_cache.end() && tt::try_vec_grow(p_be, it->second.size()))
            p_be = it->second;
    }
    BIGNUM *p_bn = nullptr;
    BN_CTX *bctx = BN_CTX_new();
    if (!bctx) return nullptr;
    if (!p_be.empty()) {
        p_bn = BN_bin2bn(p_be.data(), (int)p_be.size(), nullptr);
    } else {
        p_bn = BN_new();
        if (!p_bn || BN_generate_prime_ex2(p_bn, (int)bitlen, 0, nullptr, nullptr, nullptr, bctx) != 1) {
            BN_free(p_bn); BN_CTX_free(bctx); ERR_clear_error(); return nullptr;
        }
        size_t np = (size_t)BN_num_bytes(p_bn);
        if (tt::try_vec_grow(p_be, np)) {
            p_be.resize(np);
            BN_bn2bin(p_bn, p_be.data());
            tt::SysvScopedLock l(dss_param_lock);
            if (dh_prime_cache.find(bitlen) == dh_prime_cache.end() &&
                tt::try_hash_insert_probe(dh_prime_cache)) {
                dh_prime_cache.emplace(bitlen, std::move(p_be));
            }
        }
    }
    BIGNUM *g_bn = BN_new(), *x_bn = BN_new(), *y_bn = BN_new(), *lim = p_bn ? BN_dup(p_bn) : nullptr;
    EVP_PKEY *pkey = nullptr;
    if (p_bn && g_bn && x_bn && y_bn && lim &&
        BN_set_word(g_bn, 2) == 1 && BN_sub_word(lim, 3) == 1 &&
        BN_rand_range(x_bn, lim) == 1 && BN_add_word(x_bn, 2) == 1 &&
        BN_mod_exp(y_bn, g_bn, x_bn, p_bn, bctx) == 1) {
        OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
        EVP_PKEY_CTX *fctx = EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr);
        if (bld && fctx &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_P, p_bn) &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_G, g_bn) &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, x_bn) &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PUB_KEY, y_bn)) {
            OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
            if (params) {
                if (EVP_PKEY_fromdata_init(fctx) <= 0 || EVP_PKEY_fromdata(fctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0) {
                    pkey = nullptr; ERR_clear_error();
                }
                OSSL_PARAM_free(params);
            }
        }
        EVP_PKEY_CTX_free(fctx); OSSL_PARAM_BLD_free(bld);
    }
    BN_free(p_bn); BN_free(g_bn); BN_free(y_bn); BN_free(lim); BN_clear_free(x_bn); BN_CTX_free(bctx);
    return pkey;
}

EVP_PKEY *dss_from_blob(const BYTE *d, size_t n, bool priv_blob, DWORD *out_bits, BYTE out_seed[24])
{
    if (n < 16) return nullptr;
    DWORD magic = 0, bitlen = 0;
    memcpy(&magic, d + 8, 4); memcpy(&bitlen, d + 12, 4);
    if (magic != (priv_blob ? MAGIC_DSS2_ : MAGIC_DSS1_)) return nullptr;
    if (bitlen < 512 || bitlen > 2048 || (bitlen & 63u)) return nullptr;
    size_t ks = bitlen / 8u;
    size_t need = 16 + ks * 2 + 20 + (priv_blob ? 20 : ks) + 24;
    if (n < need) return nullptr;
    size_t off = 16;
    BIGNUM *p = BN_lebin2bn(d + off, (int)ks, nullptr); off += ks;
    BIGNUM *q = BN_lebin2bn(d + off, 20, nullptr); off += 20;
    BIGNUM *g = BN_lebin2bn(d + off, (int)ks, nullptr); off += ks;
    BIGNUM *x = nullptr, *y = nullptr;
    if (priv_blob) {
        x = BN_lebin2bn(d + off, 20, nullptr); off += 20;
        BN_CTX *bctx = BN_CTX_new();
        y = BN_new();
        if (!bctx || !y || !p || !g || !x || BN_mod_exp(y, g, x, p, bctx) != 1) {
            BN_CTX_free(bctx); BN_free(p); BN_free(q); BN_free(g); BN_free(y); BN_clear_free(x);
            return nullptr;
        }
        BN_CTX_free(bctx);
    } else {
        y = BN_lebin2bn(d + off, (int)ks, nullptr); off += ks;
    }
    if (out_seed) memcpy(out_seed, d + off, 24);
    if (out_bits) *out_bits = bitlen;
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, "DSA", nullptr);
    EVP_PKEY *pkey = nullptr;
    if (bld && ctx && p && q && g && y &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_P, p) &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_Q, q) &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_G, g) &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PUB_KEY, y) &&
        (!x || OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, x))) {
        OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
        if (params) {
            int sel = x ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;
            if (EVP_PKEY_fromdata_init(ctx) <= 0 || EVP_PKEY_fromdata(ctx, &pkey, sel, params) <= 0) {
                pkey = nullptr; ERR_clear_error();
            }
            OSSL_PARAM_free(params);
        }
    }
    EVP_PKEY_CTX_free(ctx); OSSL_PARAM_BLD_free(bld);
    BN_free(p); BN_free(q); BN_free(g); BN_free(y); BN_clear_free(x);
    return pkey;
}

bool dss_export_blob(const capi_key *k, EVP_PKEY *pk, DWORD blob_type, std::vector<BYTE> &out)
{
    if (!pk) return false;
    DWORD bits = k->dss_bits ? k->dss_bits : (((DWORD)EVP_PKEY_get_bits(pk) + 63u) & ~63u);
    size_t ks = bits / 8u;
    if (k->algid == CALG_DSS_SIGN_) {
        bool priv = (blob_type == 7);
        BIGNUM *p = nullptr, *q = nullptr, *g = nullptr, *pub = nullptr, *x = nullptr;
        bool ok = EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_FFC_P, &p) == 1 &&
                  EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_FFC_Q, &q) == 1 &&
                  EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_FFC_G, &g) == 1 &&
                  (priv ? EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_PRIV_KEY, &x) == 1
                        : EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_PUB_KEY, &pub) == 1);
        if (ok) {
            out.assign(16 + ks * 2 + 20 + (priv ? 20 : ks) + 24, 0);
            out[0] = (BYTE)blob_type; out[1] = 2;
            DWORD alg = CALG_DSS_SIGN_, magic = priv ? MAGIC_DSS2_ : MAGIC_DSS1_;
            memcpy(&out[4], &alg, 4); memcpy(&out[8], &magic, 4); memcpy(&out[12], &bits, 4);
            size_t off = 16;
            ok = BN_bn2lebinpad(p, &out[off], (int)ks) == (int)ks; off += ks;
            ok = ok && BN_bn2lebinpad(q, &out[off], 20) == 20; off += 20;
            ok = ok && BN_bn2lebinpad(g, &out[off], (int)ks) == (int)ks; off += ks;
            if (priv) { ok = ok && BN_bn2lebinpad(x, &out[off], 20) == 20; off += 20; }
            else { ok = ok && BN_bn2lebinpad(pub, &out[off], (int)ks) == (int)ks; off += ks; }
            if (k->has_dss_seed) memcpy(&out[off], k->dss_seed, 24);
            else memset(&out[off], 0xFF, 4);
        }
        BN_free(p); BN_free(q); BN_free(g); BN_free(pub); BN_clear_free(x);
        if (!ok && !out.empty()) { OPENSSL_cleanse(out.data(), out.size()); out.clear(); }
        return ok;
    }
    if (k->algid == CALG_DH_SF_ || k->algid == CALG_DH_EPHEM_) {
        bool priv = (blob_type == 7);
        BIGNUM *p = nullptr, *g = nullptr, *pub = nullptr, *x = nullptr;
        bool ok = false;
        if (!priv) {
            ok = EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_PUB_KEY, &pub) == 1;
            if (ok) {
                out.assign(16 + ks, 0);
                out[0] = 6; out[1] = 2;
                DWORD magic = MAGIC_DH1_;
                memcpy(&out[4], &k->algid, 4); memcpy(&out[8], &magic, 4); memcpy(&out[12], &bits, 4);
                ok = BN_bn2lebinpad(pub, &out[16], (int)ks) == (int)ks;
            }
        } else {
            ok = EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_FFC_P, &p) == 1 &&
                 EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_FFC_G, &g) == 1 &&
                 EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_PRIV_KEY, &x) == 1;
            if (ok) {
                out.assign(16 + ks * 3, 0);
                out[0] = 7; out[1] = 2;
                DWORD magic = MAGIC_DH2_;
                memcpy(&out[4], &k->algid, 4); memcpy(&out[8], &magic, 4); memcpy(&out[12], &bits, 4);
                size_t off = 16;
                ok = BN_bn2lebinpad(p, &out[off], (int)ks) == (int)ks; off += ks;
                ok = ok && BN_bn2lebinpad(g, &out[off], (int)ks) == (int)ks; off += ks;
                ok = ok && BN_bn2lebinpad(x, &out[off], (int)ks) == (int)ks;
            }
        }
        BN_free(p); BN_free(g); BN_free(pub); BN_clear_free(x);
        if (!ok && !out.empty()) { OPENSSL_cleanse(out.data(), out.size()); out.clear(); }
        return ok;
    }
    return false;
}

bool dss_der_to_sig40(const BYTE *der, size_t der_len, BYTE out40[40])
{
    if (!der || der_len < 8 || der[0] != 0x30) return false;
    size_t pos = 1, slen = der[pos++];
    if (slen & 0x80) {
        size_t nb = slen & 0x7F;
        if (!nb || nb > 2 || pos + nb > der_len) return false;
        slen = 0;
        for (size_t i = 0; i < nb; i++) slen = (slen << 8) | der[pos++];
    }
    if (pos + slen > der_len) return false;
    size_t end = pos + slen;
    auto rd = [&](BYTE dst[20]) -> bool {
        if (pos + 2 > end || der[pos++] != 0x02) return false;
        size_t il = der[pos++];
        if ((il & 0x80) || pos + il > end) return false;
        const BYTE *p = der + pos; pos += il;
        while (il > 0 && *p == 0) { p++; il--; }
        if (il > 20) return false;
        memset(dst, 0, 20);
        for (size_t i = 0; i < il; i++) dst[i] = p[il - 1 - i];
        return true;
    };
    return rd(out40) && rd(out40 + 20) && pos == end;
}

size_t dss_sig40_to_der(const BYTE in40[40], BYTE out[72])
{
    auto enc = [](const BYTE le[20], BYTE *dst, size_t &n) {
        BYTE be[20];
        for (size_t i = 0; i < 20; i++) be[i] = le[19 - i];
        size_t off = 0;
        while (off < 19 && be[off] == 0) off++;
        size_t len = 20 - off;
        bool pad = (be[off] & 0x80u) != 0;
        dst[n++] = 0x02; dst[n++] = (BYTE)(len + (pad ? 1u : 0u));
        if (pad) dst[n++] = 0;
        memcpy(dst + n, be + off, len);
        n += len;
    };
    BYTE body[68];
    size_t bn = 0;
    enc(in40, body, bn); enc(in40 + 20, body, bn);
    out[0] = 0x30; out[1] = (BYTE)bn;
    memcpy(out + 2, body, bn);
    return bn + 2;
}
bool pkey_seal_for_file(EVP_PKEY *k, DWORD flags, tt::TryBuf &out)
{
    out.clear();
    PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(k);
    if (!p8) return false;
    unsigned char *der = NULL; int l = i2d_PKCS8_PRIV_KEY_INFO(p8, &der);
    PKCS8_PRIV_KEY_INFO_free(p8);
    if (l <= 0) return false;
    std::vector<BYTE> sealed;
    bool ok = cr::dpapi_seal(der, (size_t)l, sealed);
    OPENSSL_cleanse(der, (size_t)l); OPENSSL_free(der);
    if (!ok) return false;
    if (!out.append(&flags, 4) || !out.append(sealed.data(), sealed.size())) {
        out.clear();
        return false;
    }
    return true;
}
bool store_pair(capi_prov *p, DWORD spec, EVP_PKEY *k, bool exportable, DWORD *err)
{
    std::string path, parent;
    tt::TryBuf sealed;
    if (!p->verify) {
        path = key_file(p, spec);
        size_t slash = path.rfind('/');
        if (slash != std::string::npos) parent = path.substr(0, slash);
        if (!pkey_seal_for_file(k, exportable ? 1 : 0, sealed)) {
            *err = NTE_PERM__;
            return false;
        }
    }
    EVP_PKEY *old_k = nullptr;
    bool wrote = true;
    {
        tt::SysvScopedLock l(p->lock);
        old_k = p->keys[spec];
        EVP_PKEY_up_ref(k);
        p->keys[spec] = k; p->exportable[spec] = exportable;
        if (!p->verify) {
            if (!parent.empty()) mkdir(parent.c_str(), 0700);
            wrote = tt_write_file_atomic(path.c_str(), sealed.data(), sealed.size(), 0600, true);
        }
    }
    if (old_k) EVP_PKEY_free(old_k);
    if (!wrote) { *err = NTE_PERM__; return false; }
    return true;
}
/* PKCS#1 v1.5 / OAEP with the RSA key; in and out big-endian */
bool rsa_op(EVP_PKEY *k, bool enc, bool oaep, const BYTE *in, size_t n, std::vector<BYTE> &out)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
    size_t ol = 0;
    bool ok = c && (enc ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c)) > 0 &&
              EVP_PKEY_CTX_set_rsa_padding(c, oaep ? RSA_PKCS1_OAEP_PADDING : RSA_PKCS1_PADDING) > 0 &&
              (enc ? EVP_PKEY_encrypt(c, NULL, &ol, in, n) : EVP_PKEY_decrypt(c, NULL, &ol, in, n)) > 0;
    if (ok) {
        if (!tt::try_vec_grow(out, ol)) ok = false;
        else { out.resize(ol); ok = (enc ? EVP_PKEY_encrypt(c, out.data(), &ol, in, n) : EVP_PKEY_decrypt(c, out.data(), &ol, in, n)) > 0; out.resize(ol); }
    }
    EVP_PKEY_CTX_free(c);
    return ok;
}
} // namespace

/* ---- the internal interface for crypt32/ncrypt ---- */
namespace cr {
std::string key_dir(const char *kind, bool machine)
{
    std::string d = std::string(tt_prefix) + "/crypto";
    mkdir(d.c_str(), 0700);
    d += std::string("/") + kind; mkdir(d.c_str(), 0700);
    d += machine ? "/machine" : "/user"; mkdir(d.c_str(), 0700);
    return d;
}
std::string hex_name(const std::string &s) { static const char hx[] = "0123456789abcdef"; std::string o; for (unsigned char c : s) { o += hx[c >> 4]; o += hx[c & 15]; } return o; }
static std::string unhex_name(const std::string &h)
{
    std::string o;
    for (size_t i = 0; i + 1 < h.size(); i += 2) { auto v = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }; o += (char)(v(h[i]) << 4 | v(h[i + 1])); }
    return o;
}
bool pkey_store_file(const std::string &path, EVP_PKEY *k, DWORD flags)
{
    tt::TryBuf sealed;
    if (!pkey_seal_for_file(k, flags, sealed)) return false;
    size_t slash = path.rfind('/');
    if (slash != std::string::npos) {
        tt::TryBuf dir;
        if (!dir.append(path.data(), slash) || !dir.append("", 1)) return false;
        mkdir(dir.data(), 0700);
    }
    return tt_write_file_atomic(path.c_str(), sealed.data(), sealed.size(), 0600, true);
}
EVP_PKEY *pkey_load_file(const std::string &path, DWORD *flags)
{
    int fd = tt_open_regular_ro(path.c_str());
    if (fd < 0) return nullptr;
    tt::TryBuf f; BYTE buf[1024]; ssize_t r = 0;
    while ((r = tt_read_some_fd(fd, buf, sizeof buf)) > 0) {
        if (!f.append(buf, (size_t)r)) { close(fd); return nullptr; }
    }
    close(fd);
    if (r < 0 || f.size() < 4) return nullptr;
    if (flags) memcpy(flags, f.data(), 4);
    std::vector<BYTE> der;
    if (!dpapi_open(reinterpret_cast<const BYTE *>(f.data()) + 4, f.size() - 4, der)) return nullptr;
    const unsigned char *p = der.data();
    PKCS8_PRIV_KEY_INFO *p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)der.size());
    OPENSSL_cleanse(der.data(), der.size());
    EVP_PKEY *k = p8 ? EVP_PKCS82PKEY(p8) : nullptr;
    PKCS8_PRIV_KEY_INFO_free(p8);
    return k;
}
std::vector<BYTE> rsa_pubkeyblob(EVP_PKEY *k, DWORD algid)
{
    DWORD bits = rsa_bits(k);
    std::vector<BYTE> b = blob_header(6 /* PUBLICKEYBLOB */, algid, 0x31415352, bits, rsa_pubexp(k));
    std::vector<BYTE> n = bn_le(k, OSSL_PKEY_PARAM_RSA_N, (bits + 7) / 8);
    b.insert(b.end(), n.begin(), n.end());
    return b;
}
EVP_PKEY *rsa_from_pubkeyblob(const BYTE *d, size_t n)
{
    if (n < 20) return nullptr;
    DWORD magic, bits, exp; memcpy(&magic, d + 8, 4); memcpy(&bits, d + 12, 4); memcpy(&exp, d + 16, 4);
    if ((magic != 0x31415352 && magic != 0x32415352) || bits < 8 || bits > 16384) return nullptr;
    size_t ml = ((size_t)bits + 7) / 8;
    if (20 + ml > n) return nullptr;
    std::vector<BYTE> N = rev(d + 20, ml);
    BYTE E[4] = { (BYTE)(exp >> 24), (BYTE)(exp >> 16), (BYTE)(exp >> 8), (BYTE)exp };
    return rsa_from(E, 4, N.data(), (ULONG)ml, nullptr, 0, nullptr, 0);
}
TT_NOSP bool capi_is_prov(ULONG_PTR h) { return (bool)as_prov(h); }
TT_NOSP EVP_PKEY *capi_prov_key(ULONG_PTR h, DWORD spec, bool *exportable)
{
    auto p = as_prov(h);
    if (!p || (spec != 1 && spec != 2)) return nullptr;
    tt::SysvScopedLock l(p->lock);
    if (p->keys[spec]) EVP_PKEY_up_ref(p->keys[spec]);
    if (exportable) *exportable = p->keys[spec] && p->exportable[spec];
    return p->keys[spec];
}
TT_NOSP EVP_PKEY *capi_key_pkey(ULONG_PTR h, bool *exportable)
{
    auto k = as_ckey(h);
    if (!k) return nullptr;
    tt::CallLock l(&k->lock);
    if (!k->pk) return nullptr;
    EVP_PKEY_up_ref(k->pk);
    if (exportable) *exportable = k->flags & CRYPT_EXPORTABLE_;
    return k->pk;
}
TT_NOSP bool capi_import_pkey(ULONG_PTR h, EVP_PKEY *k, DWORD spec, bool exportable, DWORD *err)
{
    auto p = as_prov(h);
    if (!p) { *err = ERROR_INVALID_HANDLE; return false; }
    return store_pair(p.get(), spec == 2 ? 2 : 1, k, exportable, err);
}
EVP_PKEY *capi_container_key(const std::string &container, DWORD spec, bool machine, DWORD *err)
{
    capi_prov p; p.container = container; p.machine = machine;
    std::string f = key_file(&p, spec == 2 ? 2 : 1);
    DWORD fl;
    EVP_PKEY *k = pkey_load_file(f, &fl);
    if (!k) *err = dir_exists(container_dir(container, machine)) ? NTE_NO_KEY__ : NTE_BAD_KEYSET__;
    return k;
}
}

/* ---- providers ---- */
static BOOL acquire(ULONG_PTR *out, const std::string *cont, const std::string *provname, DWORD type, DWORD flags)
{
    if (!type || type >= 1000) return fail(NTE_BAD_PROV_TYPE__);
    bool del = (flags & CRYPT_DELETEKEYSET_) != 0;
    if (!del) {
        if (!out || !tt_mem_writable(out, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    } else if (out) {
        if (!tt_mem_writable(out, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    }
    if (flags & ~(CRYPT_VERIFYCONTEXT_ | CRYPT_NEWKEYSET_ | CRYPT_DELETEKEYSET_ | CRYPT_MACHINE_KEYSET_ | CRYPT_SILENT_ | CRYPT_DEFAULT_CONTAINER_OPTIONAL_)) return fail(NTE_BAD_FLAGS);
    DWORD vc = flags & CRYPT_VERIFYCONTEXT_;
    if (vc && vc != CRYPT_VERIFYCONTEXT_) return fail(NTE_BAD_FLAGS);
    if ((flags & CRYPT_NEWKEYSET_) && del) return fail(NTE_BAD_FLAGS);
    std::string name;
    if (provname && !provname->empty()) {
        bool known = false;
        for (auto &pn : prov_names) if (!strcasecmp(pn.name, provname->c_str())) {
            known = true; name = pn.name;
            if (pn.type != type && !(pn.type == 1 && (type == 1 || type == 24)) && !(pn.type == 24 && type == 1)) return fail(NTE_PROV_TYPE_NO_MATCH__);
            break;
        }
        if (!known) return fail(NTE_KEYSET_NOT_DEF__);
    } else {
        /* Win11 26100 (S120-NSC-45): honor HKCU/HKLM default provider overrides before built-in table */
        std::vector<WCHAR> reg_w;
        if ((!(flags & CRYPT_MACHINE_KEYSET_) &&
             read_reg_default_provider((HANDLE)(ULONG_PTR)0x80000001 /* HKCU */, type, true, reg_w)) ||
            read_reg_default_provider((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, type, false, reg_w)) {
            std::string rname = wstr8(reg_w.data());
            for (auto &pn : prov_names) {
                if (!strcasecmp(pn.name, rname.c_str()) &&
                    (pn.type == type || (pn.type == 1 && (type == 1 || type == 24)) || (pn.type == 24 && type == 1))) {
                    name = pn.name;
                    break;
                }
            }
        }
        /* Win11 has no default for PROV_RSA_SIG (no Defaults\Provider Types\Type 002) */
        if (name.empty() && type != 2) for (auto &pt : prov_types) if (pt.type == type) { name = pt.def_prov; break; }
        if (name.empty()) return fail(0x80090017 /* NTE_PROV_TYPE_NOT_DEF */);
    }
    if (out) { ULONG_PTR z = 0; if (!tt_probe_poke_copy(out, &z, sizeof z)) return fail(ERROR_INVALID_PARAMETER); }   /* the provider and its type resolved: cleared from here on */
    /* for smart card providers only: refused by these, after the name and the type (Win11 26100) */
    if (flags & CRYPT_DEFAULT_CONTAINER_OPTIONAL_) return fail(NTE_BAD_FLAGS);
    bool machine = flags & CRYPT_MACHINE_KEYSET_;
    if ((flags & CRYPT_VERIFYCONTEXT_) == CRYPT_VERIFYCONTEXT_) {   /* the common case: no container, no file system */
        if (flags & CRYPT_DELETEKEYSET_) return fail(NTE_BAD_FLAGS);
        if (cont && !cont->empty()) return fail(NTE_BAD_FLAGS);
        capi_prov *p = new (std::nothrow) capi_prov();
        if (!p) return fail(ERROR_NOT_ENOUGH_MEMORY);
        p->base = name == "Microsoft Base Cryptographic Provider v1.0";
        p->enhanced = name == "Microsoft Enhanced Cryptographic Provider v1.0";
        p->is_dss = (type == 3 || type == 13 || type == 18);
        p->name = name; p->type = type; p->machine = machine; p->vc = true;
        if (!capi_publish_out(p, out)) return FALSE;
        tt_set_last_error(0);
        return TRUE;
    }
    std::string container = !cont || cont->empty() ? user_container() : *cont;
    std::string dir = container_dir(container, machine);
    if (del) {
        if (!dir_exists(dir)) return fail(NTE_BAD_KEYSET__);
        rm_tree(dir);
        tt_set_last_error(0);
        return TRUE;
    }
    if (flags & CRYPT_NEWKEYSET_) {
        if (!is_long_container(container)) {
            if (mkdir(dir.c_str(), 0700)) return fail(errno == EEXIST ? NTE_EXISTS__ : NTE_PERM__);
        } else {
            if (dir_exists(dir)) return fail(NTE_EXISTS__);
            std::string base = cr::key_dir("capi", machine), leaf = container_dir_leaf(container);
            int bfd;
            do { bfd = open(base.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (bfd < 0 && errno == EINTR);
            if (bfd < 0) return fail(NTE_PERM__);
            static uint64_t tmp_seq = 0;
            std::string tleaf;
            int merr = 0;
            for (int tries = 0; tries < 64; tries++) {
                uint64_t seq = __atomic_add_fetch(&tmp_seq, 1u, __ATOMIC_RELAXED);
                char tb[128];
                snprintf(tb, sizeof tb, ".tmp.%s.%u.%llu", leaf.c_str(), (unsigned)getpid(), (unsigned long long)seq);
                tleaf = tb;
                if (mkdirat(bfd, tleaf.c_str(), 0700) == 0) { merr = 0; break; }
                merr = errno;
                if (merr != EEXIST) break;
            }
            if (merr) { close(bfd); return fail(NTE_PERM__); }
            int tfd;
            do { tfd = openat(bfd, tleaf.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (tfd < 0 && errno == EINTR);
            if (tfd < 0) { (void)unlinkat(bfd, tleaf.c_str(), AT_REMOVEDIR); close(bfd); return fail(NTE_PERM__); }
            int nfd;
            do { nfd = openat(tfd, "name", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600); } while (nfd < 0 && errno == EINTR);
            bool ok = nfd >= 0;
            if (ok) {
                bool wok = tt_write_all_fd(nfd, container.data(), container.size());
                int cr = close(nfd);
                if (!wok || cr != 0) ok = false;
            }
            if (!ok) {
                (void)unlinkat(tfd, "name", 0);
                close(tfd);
                (void)unlinkat(bfd, tleaf.c_str(), AT_REMOVEDIR);
                close(bfd);
                return fail(NTE_PERM__);
            }
            close(tfd);
            if (tt_move_noreplace(bfd, tleaf.c_str(), bfd, leaf.c_str()) != 0) {
                int e = errno;
                int cfd;
                do { cfd = openat(bfd, tleaf.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (cfd < 0 && errno == EINTR);
                if (cfd >= 0) { (void)unlinkat(cfd, "name", 0); close(cfd); }
                (void)unlinkat(bfd, tleaf.c_str(), AT_REMOVEDIR);
                close(bfd);
                return fail((e == EEXIST || e == ENOTEMPTY) ? NTE_EXISTS__ : NTE_PERM__);
            }
            close(bfd);
        }
    } else if (!dir_exists(dir)) return fail(NTE_BAD_KEYSET__);
    capi_prov *p = new (std::nothrow) capi_prov();
    if (!p) return fail(ERROR_NOT_ENOUGH_MEMORY);
    p->verify = false; p->machine = machine; p->container = container; p->name = name; p->type = type;
    p->base = name == "Microsoft Base Cryptographic Provider v1.0";
    p->enhanced = name == "Microsoft Enhanced Cryptographic Provider v1.0";
    p->is_dss = (type == 3 || type == 13 || type == 18);
    load_keys(p);
    if (!capi_publish_out(p, out)) return FALSE;
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL crypt_acquire_context_w_ms(ULONG_PTR *out, const WCHAR *cont, const WCHAR *prov, DWORD type, DWORD flags)
{
    std::string c, pn;
    if (cont) {
        std::u16string tmp;
        tt_probe_str_status st = tt_peek_cstr_u16(cont, tmp, SIZE_MAX, false);
        if (st != TT_PROBE_STR_OK) return fail(st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        c = cr::w2u((const WCHAR *)tmp.c_str());
    }
    if (prov) {
        std::u16string tmp;
        tt_probe_str_status st = tt_peek_cstr_u16(prov, tmp, SIZE_MAX, false);
        if (st != TT_PROBE_STR_OK) return fail(st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        pn = cr::w2u((const WCHAR *)tmp.c_str());
    }
    return acquire(out, cont ? &c : nullptr, prov ? &pn : nullptr, type, flags);
}
static WINAPI TT_NOSP BOOL tt_CryptAcquireContextW(ULONG_PTR *out, const WCHAR *cont, const WCHAR *prov, DWORD type, DWORD flags)
{
    return crypt_acquire_context_w_ms(out, cont, prov, type, flags);
}
static WINAPI __attribute__((noinline)) BOOL crypt_acquire_context_a_ms(ULONG_PTR *out, const char *cont, const char *prov, DWORD type, DWORD flags)
{
    std::string c, pn;
    if (cont) {
        std::string raw;
        tt_probe_str_status st = tt_peek_cstr_u8(cont, raw, SIZE_MAX, false);
        if (st != TT_PROBE_STR_OK) return fail(st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        if (raw.size() > (size_t)INT_MAX) return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (!raw.empty()) {
            std::vector<WCHAR> w = acp_to_w(raw.data(), raw.size());
            c = cr::w2u(w.data());
        }
    }
    if (prov) {
        std::string raw;
        tt_probe_str_status st = tt_peek_cstr_u8(prov, raw, SIZE_MAX, false);
        if (st != TT_PROBE_STR_OK) return fail(st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        if (raw.size() > (size_t)INT_MAX) return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (!raw.empty()) {
            std::vector<WCHAR> w = acp_to_w(raw.data(), raw.size());
            pn = cr::w2u(w.data());
        }
    }
    return acquire(out, cont ? &c : nullptr, prov ? &pn : nullptr, type, flags);
}
static WINAPI TT_NOSP BOOL tt_CryptAcquireContextA(ULONG_PTR *out, const char *cont, const char *prov, DWORD type, DWORD flags)
{
    return crypt_acquire_context_a_ms(out, cont, prov, type, flags);
}
static WINAPI TT_NOSP BOOL tt_CryptReleaseContext(ULONG_PTR h, DWORD flags)
{
    /* flags are an error, but the context is released all the same (Windows) */
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    if (!capi_release_prov(h, ERROR_INVALID_PARAMETER)) return FALSE;
    return flags ? fail(NTE_BAD_FLAGS) : TRUE;
}
namespace {
/* names fit PROV_ENUMALGS(_EX): szName[20], szLongName[40] with the NUL (bug: long names up to 43
 * bytes overran szLongName and came back without a NUL) */
struct alg_row { DWORD algid, def, min, max, protocols; const char *name, *longname; };
const alg_row algs[] = {
    { 0x6602, 128, 40, 128, 0, "RC2", "RSA Data Security's RC2" }, { 0x6801, 128, 40, 128, 0, "RC4", "RSA Data Security's RC4" },
    { 0x6601, 56, 56, 56, 0, "DES", "Data Encryption Standard (DES)" }, { 0x6609, 112, 112, 112, 0, "3DES TWO KEY", "Two Key Triple DES" },
    { 0x6603, 168, 168, 168, 0, "3DES", "Three Key Triple DES" }, { 0x8004, 160, 160, 160, 0, "SHA-1", "Secure Hash Algorithm (SHA-1)" },
    { 0x8003, 128, 128, 128, 0, "MD5", "Message Digest 5 (MD5)" }, { 0x800c, 256, 256, 256, 0, "SHA-256", "Secure Hash Algorithm (SHA-256)" },
    { 0x800d, 384, 384, 384, 0, "SHA-384", "Secure Hash Algorithm (SHA-384)" }, { 0x800e, 512, 512, 512, 0, "SHA-512", "Secure Hash Algorithm (SHA-512)" },
    { 0x8009, 0, 0, 0, 0, "HMAC", "Hugo's MAC (HMAC)" }, { 0x2400, 1024, 384, 16384, 0x30, "RSA_SIGN", "RSA Signature" },
    { 0xA400, 1024, 384, 16384, 0x30, "RSA_KEYX", "RSA Key Exchange" }, { 0x660e, 128, 128, 128, 0, "AES 128", "Advanced Encryption Standard (AES-128)" },
    { 0x660f, 192, 192, 192, 0, "AES 192", "Advanced Encryption Standard (AES-192)" }, { 0x6610, 256, 256, 256, 0, "AES 256", "Advanced Encryption Standard (AES-256)" },
};
thread_local size_t enum_alg_pos, enum_cont_pos;
}
static WINAPI __attribute__((noinline)) BOOL crypt_get_prov_param_ms(ULONG_PTR h, DWORD param, BYTE *out, DWORD *len, DWORD flags)
{
    auto p = as_prov(h);
    if (!p) return fail(ERROR_INVALID_PARAMETER);
    if (!capi_probe_writable_ptr(len, sizeof *len)) return fail(ERROR_INVALID_PARAMETER);
    auto put = [&](const void *v, DWORD n) { return put_param(v, n, out, len); };
    switch (param) {
    case 4: return put(p->name.c_str(), (DWORD)p->name.size() + 1);                               /* PP_NAME */
    case 6: {                                                                                       /* PP_CONTAINER */
        if (p->verify) return fail(p->vc ? NTE_BAD_TYPE : NTE_BAD_KEYSET__);
        return put(p->container.c_str(), (DWORD)p->container.size() + 1);
    }
    case 36: {                                                                                      /* PP_UNIQUE_CONTAINER */
        if (p->vc) return put("", 1);   /* a verify context's is empty (Win11) */
        if (p->verify) return fail(NTE_BAD_KEYSET__);
        std::string lc = p->container;
        for (char &ch : lc) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
        unsigned char dig[16] = {}; unsigned dl = 0;
        EVP_Digest(lc.c_str(), lc.size() + 1, dig, &dl, EVP_md5(), NULL);
        uint32_t w[4]; memcpy(w, dig, 16);
        char uniq[256];
        snprintf(uniq, sizeof uniq, "%08x%08x%08x%08x", w[0], w[1], w[2], w[3]);
        typedef LONG (WINAPI *ro_t)(HANDLE, const char *, DWORD, DWORD, HANDLE *);
        typedef LONG (WINAPI *rq_t)(HANDLE, const char *, DWORD *, DWORD *, BYTE *, DWORD *);
        typedef LONG (WINAPI *rc_t)(HANDLE);
        auto ropen = (ro_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegOpenKeyExA");
        auto rquery = (rq_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegQueryValueExA");
        auto rclose = (rc_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegCloseKey");
        HANDLE hk = nullptr;
        char guid[128] = {}; DWORD gsz = sizeof guid;
        if (ropen && rquery && rclose &&
            ropen((HANDLE)(LONG_PTR)(int)0x80000002, "Software\\Microsoft\\Cryptography", 0, 0x20119, &hk) == 0 && hk) {
            if (rquery(hk, "MachineGuid", nullptr, nullptr, (BYTE *)guid, &gsz) == 0 && guid[0]) {
                guid[sizeof(guid) - 1] = 0;
                std::string full = std::string(uniq) + "_" + guid;
                rclose(hk);
                return put(full.c_str(), (DWORD)full.size() + 1);
            }
            rclose(hk);
        }
        return put(p->container.c_str(), (DWORD)p->container.size() + 1);
    }
    case 16: return put(&p->type, 4);                                                               /* PP_PROVTYPE */
    case 17: { DWORD v = 1 /* CRYPT_SEC_DESCR */; return put(&v, 4); }                              /* PP_KEYSTORAGE */
    case 39: { DWORD v = (p->type == 2 || p->type == 3) ? AT_SIGNATURE_ : (AT_KEYEXCHANGE_ | AT_SIGNATURE_); return put(&v, 4); } /* PP_KEYSPEC */
    case 27: { DWORD v = p->machine ? CRYPT_MACHINE_KEYSET_ : 0; return put(&v, 4); }               /* PP_KEYSET_TYPE */
    case 40: *len = 0; return TRUE;                                                                 /* PP_ENUMEX_SIGNING_PROT: none */
    case 1: case 22: {                                                                              /* PP_ENUMALGS, PP_ENUMALGS_EX */
        if (flags & 1 /* CRYPT_FIRST */) enum_alg_pos = 0;
        if (enum_alg_pos >= sizeof algs / sizeof algs[0]) return fail(ERROR_NO_MORE_ITEMS);
        const alg_row &a = algs[enum_alg_pos];
        BYTE b[96] = {}; DWORD n;
        if (param == 1) {
            memcpy(b, &a.algid, 4); memcpy(b + 4, &a.def, 4); DWORD nl = (DWORD)strlen(a.name) + 1; memcpy(b + 8, &nl, 4); memcpy(b + 12, a.name, nl);
            n = 12 + 20;
        } else {
            DWORD v[5] = { a.algid, a.def, a.min, a.max, a.protocols }, nl = (DWORD)strlen(a.name) + 1, ll = (DWORD)strlen(a.longname) + 1;
            memcpy(b, v, 20); memcpy(b + 20, &nl, 4); memcpy(b + 24, a.name, nl); memcpy(b + 44, &ll, 4); memcpy(b + 48, a.longname, ll);
            n = 48 + 40;
        }
        BOOL r = put(b, n);
        if (r && out) enum_alg_pos++;
        return r;
    }
    case 2: {                                                                                       /* PP_ENUMCONTAINERS */
        if (flags & 1) enum_cont_pos = 0;
        std::vector<std::string> names;
        std::string base = cr::key_dir("capi", p->machine);
        if (DIR *d = opendir(base.c_str())) {
            while (dirent *e = readdir(d)) {
                if (e->d_name[0] == '.') continue;
                if (!strncmp(e->d_name, "h_", 2)) {
                    int nfd = tt_open_regular_ro((base + "/" + e->d_name + "/name").c_str());
                    if (nfd >= 0) {
                        std::string nm; char buf[512];
                        for (;;) {
                            ssize_t r = read(nfd, buf, sizeof buf);
                            if (r < 0) { if (errno == EINTR) continue; break; }
                            if (r == 0) break;
                            nm.append(buf, (size_t)r);
                        }
                        close(nfd);
                        if (!nm.empty()) names.push_back(std::move(nm));
                    }
                } else {
                    names.push_back(cr::unhex_name(e->d_name));
                }
            }
            closedir(d);
        }
        std::sort(names.begin(), names.end());
        DWORD maxl = 1; for (auto &x : names) maxl = std::max(maxl, (DWORD)x.size() + 1);
        if (enum_cont_pos >= names.size()) return fail(ERROR_NO_MORE_ITEMS);
        if (!out) { *len = std::max<DWORD>(maxl, 261 /* MAX_PATH + 1 */); return TRUE; }
        const std::string &nm = names[enum_cont_pos];
        if (*len < nm.size() + 1) { *len = std::max<DWORD>(maxl, 261); return fail(ERROR_MORE_DATA); }
        if (!tt_mem_writable(out, nm.size() + 1)) return fail(ERROR_INVALID_PARAMETER);
        memcpy(out, nm.c_str(), nm.size() + 1);
        enum_cont_pos++;
        return TRUE;
    }
    case 8: {   /* PP_KEYSET_SEC_DESCR: minimal self-relative SD with Builtin Administrators owner (S-1-5-32-544) */
        if (!(flags & 0xF /* OWNER|GROUP|DACL|SACL_SECURITY_INFORMATION */)) return fail(NTE_BAD_FLAGS);
        static const BYTE sd[36] = {
            0x01, 0x00, 0x00, 0x80,                         /* Revision=1, Control=SE_SELF_RELATIVE (0x8000) */
            0x14, 0x00, 0x00, 0x00,                         /* Owner offset = 20 */
            0x00, 0x00, 0x00, 0x00,                         /* Group = 0 */
            0x00, 0x00, 0x00, 0x00,                         /* Sacl = 0 */
            0x00, 0x00, 0x00, 0x00,                         /* Dacl = 0 */
            0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, /* SID S-1-5-32-544 (16 bytes) */
            0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
        };
        /* Win11 26100 rsaenh sets ERROR_INVALID_PARAMETER on PP_KEYSET_SEC_DESCR size query (advapi32:crypt:1306) */
        if (!out) { *len = sizeof sd; tt_set_last_error(ERROR_INVALID_PARAMETER); return TRUE; }
        if (*len < sizeof sd) { *len = sizeof sd; return fail(ERROR_INSUFFICIENT_BUFFER); }
        if (!tt_mem_writable(out, sizeof sd)) return fail(ERROR_INVALID_PARAMETER);
        memcpy(out, sd, sizeof sd);
        *len = sizeof sd;
        return TRUE;
    }
    case 34: case 35: { DWORD v = 8; return put(&v, 4); }                                          /* PP_SIG_KEYSIZE_INC / PP_KEYX_KEYSIZE_INC */
    default: return sym_CryptGetProvParam(h, param, out, len, flags);
    }
}
static WINAPI TT_NOSP BOOL tt_CryptGetProvParam(ULONG_PTR h, DWORD param, BYTE *out, DWORD *len, DWORD flags)
{
    if (!h || !len) return fail(ERROR_INVALID_PARAMETER);
    return crypt_get_prov_param_ms(h, param, out, len, flags);
}
/* CryptSetProvParam: PP_CLIENT_HWND works without a handle; PINs, security descriptors and UI
 * prompts are accepted (no smart cards, no UI); PP_DELETEKEY removes the container's key pairs */
static WINAPI __attribute__((noinline)) BOOL crypt_set_prov_param_ms(ULONG_PTR h, DWORD param, const BYTE *data, DWORD flags)
{
    auto p = as_prov(h);
    if (!p) return fail(ERROR_INVALID_PARAMETER);
    switch (param) {
    case 8:  /* PP_KEYSET_SEC_DESCR */ if (!data) return fail(ERROR_INVALID_PARAMETER); return TRUE;
    case 32: case 33: case 21: case 44:   /* PP_KEYEXCHANGE_PIN, PP_SIGNATURE_PIN, PP_UI_PROMPT, PP_PIN_PROMPT_STRING */
        if (flags) return fail(NTE_BAD_FLAGS);
        return TRUE;
    case 24: {   /* PP_DELETEKEY */
        if (p->verify) return fail(NTE_BAD_KEYSET__);
        std::string kf_ex = key_file(p.get(), AT_KEYEXCHANGE_);
        std::string kf_sig = key_file(p.get(), AT_SIGNATURE_);
        EVP_PKEY *old_ex = nullptr, *old_sig = nullptr;
        {
            tt::SysvScopedLock l(p->lock);
            old_ex = p->keys[AT_KEYEXCHANGE_]; p->keys[AT_KEYEXCHANGE_] = nullptr;
            old_sig = p->keys[AT_SIGNATURE_]; p->keys[AT_SIGNATURE_] = nullptr;
            unlink(kf_ex.c_str());
            unlink(kf_sig.c_str());
        }
        if (old_ex) EVP_PKEY_free(old_ex);
        if (old_sig) EVP_PKEY_free(old_sig);
        return TRUE;
    }
    case 38: /* PP_USE_HARDWARE_RNG */ return fail(NTE_BAD_TYPE);
    default: return fail(NTE_BAD_TYPE);
    }
}
static WINAPI TT_NOSP BOOL tt_CryptSetProvParam(ULONG_PTR h, DWORD param, const BYTE *data, DWORD flags)
{
    if (param == 1 /* PP_CLIENT_HWND */) return TRUE;
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    return crypt_set_prov_param_ms(h, param, data, flags);
}

/* ---- keys ---- */
static WINAPI __attribute__((noinline)) BOOL crypt_gen_key_ms(ULONG_PTR h, DWORD a, DWORD f, ULONG_PTR *out)
{
    auto p = as_prov(h);
    if (!p) return fail(ERROR_INVALID_PARAMETER);
    if (!capi_probe_writable_ptr(out, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    if (p->is_dss) {
        if (a == AT_SIGNATURE_ || a == CALG_DSS_SIGN_) {
            ULONG_PTR z = 0; if (!tt_probe_poke_copy(out, &z, sizeof z)) return fail(ERROR_INVALID_PARAMETER);
            unsigned bits = f >> 16;
            if (!bits) bits = 1024;
            if (bits < 512 || bits > 1024) return fail(NTE_BAD_FLAGS);
            if (bits & 63u) return fail(0xC000000Du /* STATUS_INVALID_PARAMETER */);
            if (f & CRYPT_PREGEN_) {
                capi_key *ck = rsa_key(nullptr, CALG_DSS_SIGN_, f & 0xFFFF, p.get());
                if (!ck) return fail(ERROR_NOT_ENOUGH_MEMORY);
                ck->dss_bits = bits;
                return capi_publish_out(ck, out);
            }
            EVP_PKEY *k = gen_dsa_key(bits);
            if (!k) return fail(NTE_FAIL_);
            DWORD err = 0;
            if (!store_pair(p.get(), AT_SIGNATURE_, k, f & CRYPT_EXPORTABLE_, &err)) { EVP_PKEY_free(k); return fail(err); }
            capi_key *ck = rsa_key(k, CALG_DSS_SIGN_, f & 0xFFFF, p.get());
            EVP_PKEY_free(k);
            if (!ck) return fail(ERROR_NOT_ENOUGH_MEMORY);
            ck->dss_bits = bits;
            return capi_publish_out(ck, out);
        }
        if (a == AT_KEYEXCHANGE_ || a == CALG_DH_SF_ || a == CALG_DH_EPHEM_) {
            if (p->type == 3 /* PROV_DSS */) return fail(NTE_BAD_ALGID);
            ULONG_PTR z = 0; if (!tt_probe_poke_copy(out, &z, sizeof z)) return fail(ERROR_INVALID_PARAMETER);
            bool base_dh = !strcasecmp(p->name.c_str(), "Microsoft Base DSS and Diffie-Hellman Cryptographic Provider");
            unsigned max_bits = base_dh ? 1024u : 4096u;
            unsigned bits = f >> 16;
            if (!bits) bits = 1024;
            if (bits < 512 || bits > max_bits || (bits & 63u)) return fail(NTE_BAD_FLAGS);
            DWORD alg = (a == AT_KEYEXCHANGE_) ? CALG_DH_SF_ : a;
            if (f & CRYPT_PREGEN_) {
                capi_key *ck = rsa_key(nullptr, alg, f & 0xFFFF, p.get());
                if (!ck) return fail(ERROR_NOT_ENOUGH_MEMORY);
                ck->dss_bits = bits;
                return capi_publish_out(ck, out);
            }
            EVP_PKEY *k = gen_dh_key(bits);
            if (!k) return fail(NTE_FAIL_);
            if (alg == CALG_DH_SF_) {
                DWORD err = 0;
                if (!store_pair(p.get(), AT_KEYEXCHANGE_, k, f & CRYPT_EXPORTABLE_, &err)) { EVP_PKEY_free(k); return fail(err); }
            }
            capi_key *ck = rsa_key(k, alg, f & 0xFFFF, p.get());
            EVP_PKEY_free(k);
            if (!ck) return fail(ERROR_NOT_ENOUGH_MEMORY);
            ck->dss_bits = bits;
            return capi_publish_out(ck, out);
        }
        return sym_CryptGenKey(h, a, f, out);
    }
    if (a != AT_KEYEXCHANGE_ && a != AT_SIGNATURE_ && a != CALG_RSA_KEYX_ && a != CALG_RSA_SIGN_) return sym_CryptGenKey(h, a, f, out);
    ULONG_PTR z = 0; if (!tt_probe_poke_copy(out, &z, sizeof z)) return fail(ERROR_INVALID_PARAMETER);
    if ((f & 0xFFFFu) & ~0xC05Fu) return fail(NTE_BAD_FLAGS);
    unsigned bits = f >> 16;
    if (!bits) bits = p->base ? 512 : 1024;
    if (bits < 384 || bits > 16384 || bits % 8) return fail(NTE_BAD_FLAGS);
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)bits);
    if (!k) return fail(NTE_FAIL_);
    DWORD spec = spec_of_alg(a), err = 0;
    if (!store_pair(p.get(), spec, k, f & CRYPT_EXPORTABLE_, &err)) { EVP_PKEY_free(k); return fail(err); }
    capi_key *ck = rsa_key(k, spec == AT_SIGNATURE_ ? CALG_RSA_SIGN_ : CALG_RSA_KEYX_, f & 0xFFFF, p.get());
    EVP_PKEY_free(k);
    return capi_publish_out(ck, out);
}
static WINAPI TT_NOSP BOOL tt_CryptGenKey(ULONG_PTR h, DWORD a, DWORD f, ULONG_PTR *out)
{
    if (!h || !out) return fail(ERROR_INVALID_PARAMETER);
    return crypt_gen_key_ms(h, a, f, out);
}
static WINAPI __attribute__((noinline)) BOOL crypt_get_user_key_ms(ULONG_PTR h, DWORD spec, ULONG_PTR *out)
{
    auto p = as_prov(h);
    if (!p) return fail(ERROR_INVALID_PARAMETER);
    if (spec != AT_KEYEXCHANGE_ && spec != AT_SIGNATURE_) return fail(NTE_BAD_KEY);
    EVP_PKEY *pk = nullptr;
    bool exp = false;
    {
        tt::SysvScopedLock l(p->lock);
        if (!p->keys[spec]) return fail(NTE_NO_KEY__);
        pk = p->keys[spec];
        EVP_PKEY_up_ref(pk);
        exp = p->exportable[spec];
    }
    DWORD alg = p->is_dss ? (spec == AT_SIGNATURE_ ? CALG_DSS_SIGN_ : CALG_DH_SF_)
                          : (spec == AT_SIGNATURE_ ? CALG_RSA_SIGN_ : CALG_RSA_KEYX_);
    capi_key *ck = rsa_key(pk, alg, exp ? CRYPT_EXPORTABLE_ : 0, p.get());
    if (!ck) { EVP_PKEY_free(pk); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    if (p->is_dss) ck->dss_bits = (((DWORD)EVP_PKEY_get_bits(pk) + 63u) & ~63u);
    EVP_PKEY_free(pk);
    return capi_publish_out(ck, out);
}
static WINAPI TT_NOSP BOOL tt_CryptGetUserKey(ULONG_PTR h, DWORD spec, ULONG_PTR *out)
{
    if (out) {
        ULONG_PTR z = 0;
        if (!tt_probe_poke_copy(out, &z, sizeof z)) return fail(ERROR_INVALID_PARAMETER);
    }
    if (!h || !out) return fail(ERROR_INVALID_PARAMETER);
    return crypt_get_user_key_ms(h, spec, out);
}
static WINAPI __attribute__((noinline)) BOOL crypt_duplicate_key_ms(ULONG_PTR kk, ULONG_PTR *out)
{
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    capi_key *n = k->clone();
    return capi_publish_out(n, out);
}
static WINAPI TT_NOSP BOOL tt_CryptDuplicateKey(ULONG_PTR kk, DWORD *res, DWORD flags, ULONG_PTR *out)
{
    ULONG_PTR z = 0;
    bool out_ok = out && tt_probe_poke_copy(out, &z, sizeof z);
    if (!kk || res || flags || !out_ok) return fail(ERROR_INVALID_PARAMETER);
    return crypt_duplicate_key_ms(kk, out);
}
static WINAPI TT_NOSP BOOL tt_CryptDestroyKey(ULONG_PTR k)
{
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    return sym_CryptDestroyKey(k);
}
static WINAPI __attribute__((noinline)) BOOL crypt_import_key_ms(ULONG_PTR h, const BYTE *data, DWORD len, ULONG_PTR pub, DWORD flags, ULONG_PTR *out)
{
    auto p = as_prov(h);
    if (!p) return fail(ERROR_INVALID_PARAMETER);
    if (len < 8) return fail(NTE_BAD_DATA_);
    if (!tt_mem_readable(data, len)) return fail(ERROR_INVALID_PARAMETER);
    if (data[1] != 2 && data[1] != 3) return fail(NTE_BAD_VER__);
    DWORD algid; memcpy(&algid, data + 4, 4);
    switch (data[0]) {
    case 6: {   /* PUBLICKEYBLOB */
        if (algid == CALG_DSS_SIGN_) {
            DWORD bits = 0; BYTE seed[24] = {};
            EVP_PKEY *k = dss_from_blob(data, len, false, &bits, seed);
            if (!k) return fail(NTE_BAD_DATA_);
            capi_key *ck = rsa_key(k, algid, flags, p.get());
            EVP_PKEY_free(k);
            if (!ck) return fail(ERROR_NOT_ENOUGH_MEMORY);
            ck->dss_bits = bits; memcpy(ck->dss_seed, seed, 24); ck->has_dss_seed = true;
            return capi_publish_out(ck, out);
        }
        if ((algid == CALG_DH_SF_ || algid == CALG_DH_EPHEM_) && pub) {
            auto local = as_ckey(pub);
            capi_pk_pin lpk(local.get());
            if (!local || !lpk || EVP_PKEY_get_base_id(lpk) != EVP_PKEY_DH || !has_private(lpk)) return fail(NTE_BAD_KEY);
            if (len < 16) return fail(NTE_BAD_DATA_);
            DWORD magic = 0, bitlen = 0;
            memcpy(&magic, data + 8, 4); memcpy(&bitlen, data + 12, 4);
            if (magic != MAGIC_DH1_ || bitlen < 512 || bitlen > 4096 || (bitlen & 63u))
                return fail(NTE_BAD_DATA_);
            size_t ks = bitlen / 8u;
            if (len < 16 + ks) return fail(NTE_BAD_DATA_);
            BIGNUM *p_bn = nullptr, *x_bn = nullptr;
            BIGNUM *peer_y = BN_lebin2bn(data + 16, (int)ks, nullptr);
            BIGNUM *sec = BN_new();
            BN_CTX *bctx = BN_CTX_new();
            std::vector<BYTE> secret(ks, 0);
            bool ok = peer_y && sec && bctx &&
                      EVP_PKEY_get_bn_param(lpk, OSSL_PKEY_PARAM_FFC_P, &p_bn) == 1 &&
                      EVP_PKEY_get_bn_param(lpk, OSSL_PKEY_PARAM_PRIV_KEY, &x_bn) == 1 &&
                      (size_t)BN_num_bytes(p_bn) == ks &&
                      BN_mod_exp(sec, peer_y, x_bn, p_bn, bctx) == 1 &&
                      BN_bn2lebinpad(sec, secret.data(), (int)ks) == (int)ks;
            BN_CTX_free(bctx); BN_free(p_bn); BN_clear_free(x_bn); BN_free(peer_y); BN_clear_free(sec);
            if (!ok) { OPENSSL_cleanse(secret.data(), secret.size()); return fail(NTE_BAD_DATA_); }
            capi_key *sk = new (std::nothrow) capi_key();
            if (!sk) { OPENSSL_cleanse(secret.data(), secret.size()); return fail(ERROR_NOT_ENOUGH_MEMORY); }
            sk->algid = CALG_AGREEDKEY_ANY_; sk->flags = flags; sk->prov_id = p->id;
            sk->is_dss = true; sk->dh_agreed = true;
            sk->key = std::move(secret);
            return capi_publish_out(sk, out);
        }
        if (algid != CALG_RSA_KEYX_ && algid != CALG_RSA_SIGN_) return fail(NTE_BAD_ALGID);
        EVP_PKEY *k = cr::rsa_from_pubkeyblob(data, len);
        if (!k) return fail(NTE_BAD_DATA_);
        capi_key *ck = rsa_key(k, algid, flags, p.get());
        EVP_PKEY_free(k);
        return capi_publish_out(ck, out);
    }
    case 7: {   /* PRIVATEKEYBLOB: into the container */
        if (pub) return fail(as_ckey(pub) ? NTE_BAD_KEY : (HRESULT)ERROR_INVALID_PARAMETER);   /* encrypted private blobs: not supported */
        if (algid == CALG_DSS_SIGN_) {
            DWORD bits = 0, err = 0; BYTE seed[24] = {};
            EVP_PKEY *k = dss_from_blob(data, len, true, &bits, seed);
            if (!k) return fail(NTE_BAD_DATA_);
            if (!store_pair(p.get(), AT_SIGNATURE_, k, flags & CRYPT_EXPORTABLE_, &err)) { EVP_PKEY_free(k); return fail(err); }
            capi_key *ck = rsa_key(k, algid, flags, p.get());
            EVP_PKEY_free(k);
            if (!ck) return fail(ERROR_NOT_ENOUGH_MEMORY);
            ck->dss_bits = bits; memcpy(ck->dss_seed, seed, 24); ck->has_dss_seed = true;
            return capi_publish_out(ck, out);
        }
        if (algid != CALG_RSA_KEYX_ && algid != CALG_RSA_SIGN_) return fail(NTE_BAD_ALGID);
        DWORD err = 0;
        EVP_PKEY *k = from_private_blob(data, len, &err);
        if (!k) {
            /* Windows rsaenh accepts RSA keys with pubexp == 1, which OpenSSL rejects. */
            if (len >= 20) {
                DWORD magic = 0, bits = 0, exp = 0;
                memcpy(&magic, data + 8, 4); memcpy(&bits, data + 12, 4); memcpy(&exp, data + 16, 4);
                if (magic == 0x32415352 && bits >= 8 && bits <= 16384 && (bits % 8) == 0 && exp == 1) {
                    size_t ml = (size_t)bits / 8, hl = (ml + 1) / 2;
                    if (20 + 2 * ml + 5 * hl <= len) {
                        capi_key *rk = new (std::nothrow) capi_key();
                        if (!rk) return fail(ERROR_NOT_ENOUGH_MEMORY);
                        rk->algid = algid; rk->flags = flags; rk->orig_bitlen = bits; rk->prov_id = p->id;
                        rk->raw_rsa_priv_blob.assign(data, data + 20 + 2 * ml + 5 * hl);
                        return capi_publish_out(rk, out);
                    }
                }
            }
            return fail(err);
        }
        DWORD spec = spec_of_alg(algid);
        if (!store_pair(p.get(), spec, k, flags & CRYPT_EXPORTABLE_, &err)) { EVP_PKEY_free(k); return fail(err); }
        capi_key *ck = rsa_key(k, algid, flags, p.get());
        EVP_PKEY_free(k);
        return capi_publish_out(ck, out);
    }
    case 1: {   /* SIMPLEBLOB: a session key encrypted with an exchange key */
        if (len < 12) return fail(NTE_BAD_DATA_);
        auto x = pub ? as_ckey(pub) : capi_ref<capi_key>();
        if (pub && !x) return fail(ERROR_INVALID_PARAMETER);
        EVP_PKEY *kx = nullptr;
        if (x) {
            tt::CallLock xl(&x->lock);
            kx = x->pk;
            if (kx) EVP_PKEY_up_ref(kx);
        } else {
            tt::SysvScopedLock l(p->lock);
            kx = p->keys[AT_KEYEXCHANGE_];
            if (kx) EVP_PKEY_up_ref(kx);
        }
        if (!kx || !has_private(kx)) { if (kx) EVP_PKEY_free(kx); return fail(NTE_NO_KEY__); }
        DWORD ml = (rsa_bits(kx) + 7) / 8;
        if (len < 12 + ml) { EVP_PKEY_free(kx); return fail(NTE_BAD_DATA_); }
        std::vector<BYTE> enc = rev(data + 12, ml), key;
        bool ok = rsa_op(kx, false, flags & 0x40 /* CRYPT_OAEP */, enc.data(), enc.size(), key);
        EVP_PKEY_free(kx);
        if (!ok) return fail(NTE_BAD_DATA_);
        if (algid == 0x4C06 /* CALG_TLS1_MASTER */ || algid == 0x4C01 /* CALG_SSL3_MASTER */) {
            capi_key *mk = new (std::nothrow) capi_key();
            if (!mk) { OPENSSL_cleanse(key.data(), key.size()); return fail(ERROR_NOT_ENOUGH_MEMORY); }
            mk->algid = algid; mk->flags = flags; mk->prov_id = p->id;
            mk->key.assign(key.begin(), key.end());
            OPENSSL_cleanse(key.data(), key.size());
            return capi_publish_out(mk, out);
        }
        if (algid == CALG_AES_) algid = key.size() == 16 ? CALG_AES_128_ : key.size() == 24 ? CALG_AES_192_ : CALG_AES_256_;
        if (!sym_alg(algid)) { OPENSSL_cleanse(key.data(), key.size()); return fail(NTE_BAD_ALGID); }
        capi_key *sk = sym_new(algid, key.data(), (unsigned)key.size(), flags, nullptr, p.get());
        OPENSSL_cleanse(key.data(), key.size());
        return capi_publish_out(sk, out);
    }
    default: return sym_CryptImportKey(h, data, len, pub, flags, out);
    }
}
static WINAPI TT_NOSP BOOL tt_CryptImportKey(ULONG_PTR h, const BYTE *data, DWORD len, ULONG_PTR pub, DWORD flags, ULONG_PTR *out)
{
    ULONG_PTR z = 0;
    if (!out || !tt_probe_poke_copy(out, &z, sizeof z)) return fail(ERROR_INVALID_PARAMETER);
    if (!h || !data) return fail(ERROR_INVALID_PARAMETER);
    return crypt_import_key_ms(h, data, len, pub, flags, out);
}
static WINAPI __attribute__((noinline)) BOOL crypt_export_key_ms(ULONG_PTR kk, ULONG_PTR e, DWORD type, DWORD flags, BYTE *d, DWORD *l)
{
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    if (!capi_probe_writable_ptr(l, sizeof *l)) return fail(ERROR_INVALID_PARAMETER);
    if (e && !as_ckey(e)) return fail(ERROR_INVALID_PARAMETER);
    if (!k->raw_rsa_priv_blob.empty()) {
        if (type == 6 /* PUBLICKEYBLOB */) {
            if (e) return fail(NTE_BAD_KEY);
            size_t ml = (size_t)k->orig_bitlen / 8;
            if (20 + ml > k->raw_rsa_priv_blob.size()) return fail(NTE_BAD_KEY);
            std::vector<BYTE> pb(k->raw_rsa_priv_blob.begin(), k->raw_rsa_priv_blob.begin() + 20 + ml);
            pb[0] = 6;
            DWORD pub_magic = 0x31415352;
            memcpy(&pb[8], &pub_magic, 4);
            return put_param(pb.data(), (DWORD)pb.size(), d, l);
        }
        if (type == 7 /* PRIVATEKEYBLOB */) {
            if (e) return fail(NTE_BAD_KEY);
            if (!(k->flags & CRYPT_EXPORTABLE_)) return fail(NTE_BAD_KEY_STATE_);
            return put_param(k->raw_rsa_priv_blob.data(), (DWORD)k->raw_rsa_priv_blob.size(), d, l);
        }
        return fail(NTE_BAD_TYPE);
    }
    if (capi_pk_pin pk(k.get()); pk) {
        std::vector<BYTE> b;
        if (k->algid == CALG_DSS_SIGN_ || k->algid == CALG_DH_SF_ || k->algid == CALG_DH_EPHEM_) {
            if (type != 6 && type != 7) return fail(NTE_BAD_TYPE);
            if (e) return fail(NTE_BAD_KEY);
            if (type == 7) {
                if (!has_private(pk)) return fail(NTE_BAD_KEY_STATE_);
                if (!(k->flags & CRYPT_EXPORTABLE_)) return fail(NTE_BAD_KEY_STATE_);
            }
            if (!dss_export_blob(k.get(), pk, type, b)) return fail(NTE_BAD_KEY);
        } else if (type == 6 /* PUBLICKEYBLOB */) { if (e) return fail(NTE_BAD_KEY); b = cr::rsa_pubkeyblob(pk, k->algid); }
        else if (type == 7 /* PRIVATEKEYBLOB */) {
            if (e) return fail(NTE_BAD_KEY);
            if (!has_private(pk)) return fail(NTE_BAD_KEY_STATE_);
            if (!(k->flags & CRYPT_EXPORTABLE_)) return fail(NTE_BAD_KEY_STATE_);
            b = private_blob(pk, k->algid);
        } else return fail(NTE_BAD_TYPE);
        BOOL r = put_param(b.data(), (DWORD)b.size(), d, l);
        OPENSSL_cleanse(b.data(), b.size());
        return r;
    }
    if (type == 1 /* SIMPLEBLOB */) {
        if (!e) return fail(NTE_NO_KEY__);   /* no exchange key named (rsaenh) */
        auto x = as_ckey(e);
        capi_pk_pin xpk(x.get());
        if (!x || !xpk) return fail(NTE_BAD_KEY);
        DWORD in_len = 0;
        if (!tt_peek_copy(&in_len, l, sizeof in_len)) return fail(ERROR_INVALID_PARAMETER);
        DWORD ml = (rsa_bits(xpk) + 7) / 8, need = 12 + ml;
        DWORD sym_algid = 0;
        std::vector<BYTE> enc;
        {
            obj_lock kl(k.get());   /* after x is pinned: never two keys at once */
            if (!sym_alg(k->algid)) return fail(NTE_BAD_KEY);
            sym_algid = k->algid;
            if (d && in_len >= need) {
                if (!rsa_op(xpk, true, flags & 0x40, k->key.data(), k->key.size(), enc) || enc.size() != ml)
                    return fail(NTE_BAD_KEY);
            }
        }
        if (!d) return tt_poke_copy(l, &need, sizeof need) ? TRUE : fail(ERROR_INVALID_PARAMETER);
        if (in_len < need) { (void)tt_poke_copy(l, &need, sizeof need); return fail(ERROR_MORE_DATA); }
        std::vector<BYTE> blob;
        if (!tt::try_vec_grow(blob, need)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        blob.resize(need);
        blob[0] = 1; blob[1] = 2; blob[2] = blob[3] = 0;
        memcpy(blob.data() + 4, &sym_algid, 4); DWORD xa = CALG_RSA_KEYX_; memcpy(blob.data() + 8, &xa, 4);
        std::reverse(enc.begin(), enc.end()); memcpy(blob.data() + 12, enc.data(), ml);
        if (!tt_poke_copy(d, blob.data(), need) || !tt_poke_copy(l, &need, sizeof need))
            return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    return sym_CryptExportKey(kk, e, type, flags, d, l);
}
static WINAPI TT_NOSP BOOL tt_CryptExportKey(ULONG_PTR kk, ULONG_PTR e, DWORD type, DWORD flags, BYTE *d, DWORD *l)
{
    if (!kk || !l) return fail(ERROR_INVALID_PARAMETER);
    return crypt_export_key_ms(kk, e, type, flags, d, l);
}
static WINAPI __attribute__((noinline)) BOOL crypt_get_key_param_ms(ULONG_PTR kk, DWORD param, BYTE *d, DWORD *l, DWORD f)
{
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    if (!capi_probe_writable_ptr(l, sizeof *l)) return fail(ERROR_INVALID_PARAMETER);
    if (f) return fail(NTE_BAD_FLAGS);
    capi_pk_pin pk(k.get());
    if (!pk && k->raw_rsa_priv_blob.empty()) return sym_CryptGetKeyParam(kk, param, d, l, f);
    DWORD v;
    switch (param) {
    case 7: v = k->algid; break;                                          /* KP_ALGID */
    case 8: case 9: v = pk ? rsa_bits(pk) : k->orig_bitlen; break;        /* KP_BLOCKLEN, KP_KEYLEN */
    case 3: case 4: v = 0; break;                                         /* KP_PADDING, KP_MODE: 0 on RSA keys (Win11 26100) */
    case 6: v = 0x3B | ((k->flags & CRYPT_EXPORTABLE_) ? 4 : 0); break;   /* KP_PERMISSIONS */
    case 11: case 12: case 13: {                                          /* KP_P, KP_G, KP_Q (DSS/DH) */
        if (!pk || (EVP_PKEY_get_base_id(pk) != EVP_PKEY_DSA && EVP_PKEY_get_base_id(pk) != EVP_PKEY_DH))
            return fail(NTE_BAD_TYPE);
        const char *pn = param == 11 ? OSSL_PKEY_PARAM_FFC_P : param == 12 ? OSSL_PKEY_PARAM_FFC_G : OSSL_PKEY_PARAM_FFC_Q;
        BIGNUM *bn = nullptr;
        if (!EVP_PKEY_get_bn_param(pk, pn, &bn) || !bn) return fail(NTE_BAD_TYPE);
        size_t width = (param == 13) ? 20u : (size_t)((rsa_bits(pk) + 7u) / 8u);
        if (width < (size_t)BN_num_bytes(bn)) width = (size_t)BN_num_bytes(bn);
        std::vector<BYTE> out(width, 0);
        BN_bn2lebinpad(bn, out.data(), (int)width);
        BN_clear_free(bn);
        return put_param(out.data(), out.size(), d, l);
    }
    case 2: return fail(NTE_BAD_KEY);                                     /* KP_SALT: unsupported on RSA */
    default: return fail(NTE_BAD_TYPE);
    }
    return put_param(&v, 4, d, l);
}
static WINAPI TT_NOSP BOOL tt_CryptGetKeyParam(ULONG_PTR kk, DWORD param, BYTE *d, DWORD *l, DWORD f)
{
    if (!kk || !l) return fail(ERROR_INVALID_PARAMETER);
    return crypt_get_key_param_ms(kk, param, d, l, f);
}
static WINAPI __attribute__((noinline)) BOOL crypt_encrypt_ms(ULONG_PTR kk, ULONG_PTR hh, BOOL fin, DWORD f, BYTE *d, DWORD *l, DWORD bl)
{
    auto k = as_ckey(kk);
    capi_pk_pin pk(k.get());
    if (!k || !pk) { k = capi_ref<capi_key>(); return sym_CryptEncrypt(kk, hh, fin, f, d, l, bl); }   /* (its own reference: an access violation would leak this one) */
    if (!capi_probe_writable_ptr(l, sizeof *l)) return fail(ERROR_INVALID_PARAMETER);
    if (f & ~0x40u /* CRYPT_OAEP */) return fail(NTE_BAD_FLAGS);
    if (k->algid != CALG_RSA_KEYX_) return fail(NTE_BAD_KEY);
    if (!fin) return fail(NTE_BAD_DATA_);
    DWORD ml = (rsa_bits(pk) + 7) / 8;
    bool oaep = (f & 0x40) != 0;
    DWORD pad = oaep ? 42u : 11u;
    DWORD n = 0;
    if (!tt_peek_copy(&n, l, sizeof n)) return fail(ERROR_INVALID_PARAMETER);
    if (ml <= pad || n > ml - pad) return fail(NTE_BAD_LEN_);
    if (!d) return tt_poke_copy(l, &ml, sizeof ml) ? TRUE : fail(ERROR_INVALID_PARAMETER);
    if (bl < ml) { (void)tt_poke_copy(l, &ml, sizeof ml); return fail(ERROR_MORE_DATA); }
    if (ml && !tt_mem_writable(d, ml)) return fail(ERROR_INVALID_PARAMETER);
    std::vector<BYTE> in;
    if (n) {
        if (!tt::try_vec_grow(in, n)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        in.resize(n);
        if (!tt_peek_copy(in.data(), d, n)) return fail(ERROR_INVALID_PARAMETER);
    }
    auto h = hh ? as_chash(hh) : capi_ref<capi_hash>();
    if (hh && !h) return fail(ERROR_INVALID_PARAMETER);
    std::vector<BYTE> out;
    {
        obj_lock hl(h.get());
        if (hh) {
            if (!capi_start(h.get())) return fail(NTE_BAD_HASH);
            if (h->h.done) return fail(0x8009000C /* NTE_BAD_HASH_STATE */);
            if (!capi_hash_update(h.get(), in.data(), n)) return fail(NTE_BAD_HASH);
        }
        if (!rsa_op(pk, true, oaep, in.data(), n, out)) return fail(NTE_BAD_DATA_);
    }
    std::reverse(out.begin(), out.end());
    DWORD out_len = (DWORD)out.size();
    if ((out_len && !tt_poke_copy(d, out.data(), out_len)) || !tt_poke_copy(l, &out_len, sizeof out_len))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_CryptEncrypt(ULONG_PTR kk, ULONG_PTR hh, BOOL fin, DWORD f, BYTE *d, DWORD *l, DWORD bl)
{
    if (!kk) return fail(ERROR_INVALID_PARAMETER);
    return crypt_encrypt_ms(kk, hh, fin, f, d, l, bl);
}
static WINAPI __attribute__((noinline)) BOOL crypt_decrypt_ms(ULONG_PTR kk, ULONG_PTR hh, BOOL fin, DWORD f, BYTE *d, DWORD *l)
{
    auto k = as_ckey(kk);
    capi_pk_pin pk(k.get());
    if (!k || !pk) { k = capi_ref<capi_key>(); return sym_CryptDecrypt(kk, hh, fin, f, d, l); }   /* (its own reference: an access violation would leak this one) */
    if (!d || !capi_probe_writable_ptr(l, sizeof *l)) return fail(ERROR_INVALID_PARAMETER);
    if (f & ~0x40u /* CRYPT_OAEP */) return fail(NTE_BAD_FLAGS);
    DWORD in_len = 0;
    if (!tt_peek_copy(&in_len, l, sizeof in_len)) return fail(ERROR_INVALID_PARAMETER);
    auto h = hh ? as_chash(hh) : capi_ref<capi_hash>();
    if (hh && !h) return fail(ERROR_INVALID_PARAMETER);
    const DWORD n = (k->algid == CALG_RSA_KEYX_ && has_private(pk)) ? (rsa_bits(pk) + 7) / 8 : 0;
    std::vector<BYTE> in, out;
    bool d_ok = true;
    if (k->algid == CALG_RSA_KEYX_ && has_private(pk) && fin && in_len == n) {
        if (n) {
            if (!tt::try_vec_grow(in, n)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            in.resize(n);
            d_ok = tt_peek_copy(in.data(), d, n) && tt_mem_writable(d, n);
            if (d_ok) std::reverse(in.begin(), in.end());
        }
    }
    bool oaep_fail = false;
    {
        obj_lock hl(h.get());
        if (hh) {
            if (!capi_start(h.get())) return fail(NTE_BAD_HASH);
            if (h->h.done) return fail(0x8009000C /* NTE_BAD_HASH_STATE */);
        }
        if (k->algid != CALG_RSA_KEYX_ || !has_private(pk)) return fail(NTE_BAD_KEY);
        if (!fin) return fail(NTE_BAD_DATA_);
        if (in_len != n) return fail(NTE_BAD_DATA_);
        if (!d_ok) return fail(ERROR_INVALID_PARAMETER);
        if (!rsa_op(pk, false, f & 0x40, in.data(), in.size(), out)) {
            if (f & 0x40) oaep_fail = true;
            else return fail(NTE_BAD_DATA_);
        } else if (hh && (!capi_start(h.get()) || !capi_hash_update(h.get(), out.data(), out.size()))) {
            return fail(NTE_BAD_HASH);
        }
    }
    if (oaep_fail) {
        DWORD zero = 0;
        (void)tt_poke_copy(l, &zero, sizeof zero);
        return fail(31 /* ERROR_GEN_FAILURE */);
    }
    DWORD out_len = (DWORD)out.size();
    if ((out_len && !tt_poke_copy(d, out.data(), out_len)) || !tt_poke_copy(l, &out_len, sizeof out_len))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_CryptDecrypt(ULONG_PTR kk, ULONG_PTR hh, BOOL fin, DWORD f, BYTE *d, DWORD *l)
{
    if (!kk) return fail(ERROR_INVALID_PARAMETER);
    return crypt_decrypt_ms(kk, hh, fin, f, d, l);
}

/* ---- signatures ---- */
static WINAPI __attribute__((noinline)) BOOL sign_hash(ULONG_PTR hh, DWORD spec, DWORD flags, BYTE *sig, DWORD *l)
{
    auto h = as_chash(hh);
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    if (!capi_probe_writable_ptr(l, sizeof *l)) return fail(ERROR_INVALID_PARAMETER);
    if (flags & ~(0x1 /* CRYPT_NOHASHOID */ | 0x4 /* CRYPT_X931_FORMAT */)) return fail(NTE_BAD_FLAGS);
    if (spec != AT_KEYEXCHANGE_ && spec != AT_SIGNATURE_) return fail(NTE_BAD_ALGID);
    capi_prov *p = h->prov;
    EVP_PKEY *k = nullptr;
    if (p) { tt::SysvScopedLock lk(p->lock); k = p->keys[spec]; if (k) EVP_PKEY_up_ref(k); }
    if (!k) return fail(NTE_NO_KEY__);
    DWORD in_len = 0;
    if (!tt_peek_copy(&in_len, l, sizeof in_len)) { EVP_PKEY_free(k); return fail(ERROR_INVALID_PARAMETER); }
    if (EVP_PKEY_base_id(k) == EVP_PKEY_DSA) {
        constexpr DWORD dss_len = 40;
        if (!sig) { EVP_PKEY_free(k); return tt_poke_copy(l, &dss_len, sizeof dss_len) ? TRUE : fail(ERROR_INVALID_PARAMETER); }
        if (in_len < dss_len) { EVP_PKEY_free(k); (void)tt_poke_copy(l, &dss_len, sizeof dss_len); return fail(ERROR_MORE_DATA); }
        if (!tt_mem_writable(sig, dss_len)) { EVP_PKEY_free(k); return fail(ERROR_INVALID_PARAMETER); }
        BYTE sig40[40];
        {
            obj_lock hl(h.get());
            if (h->algid == 0x8005 || !capi_start(h.get()) || !capi_hash_finish(h.get())) { EVP_PKEY_free(k); return fail(NTE_BAD_HASH); }
            EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
            size_t dl = 0; BYTE der[128];
            bool ok = c && EVP_PKEY_sign_init(c) > 0 && EVP_PKEY_sign(c, NULL, &dl, h->h.value, h->h.vlen) > 0 && dl > 0 && dl <= sizeof der;
            if (ok) ok = EVP_PKEY_sign(c, der, &dl, h->h.value, h->h.vlen) > 0 && dl <= sizeof der;
            EVP_PKEY_CTX_free(c); EVP_PKEY_free(k);
            if (!ok || !dss_der_to_sig40(der, dl, sig40)) return fail(NTE_FAIL_);
        }
        if (!tt_poke_copy(sig, sig40, dss_len) || !tt_poke_copy(l, &dss_len, sizeof dss_len))
            return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    DWORD ml = (rsa_bits(k) + 7) / 8;
    if (!sig) { EVP_PKEY_free(k); return tt_poke_copy(l, &ml, sizeof ml) ? TRUE : fail(ERROR_INVALID_PARAMETER); }
    if (in_len < ml) { EVP_PKEY_free(k); (void)tt_poke_copy(l, &ml, sizeof ml); return fail(ERROR_MORE_DATA); }
    if (ml && !tt_mem_writable(sig, ml)) { EVP_PKEY_free(k); return fail(ERROR_INVALID_PARAMETER); }
    std::vector<BYTE> out;
    size_t sl = ml;
    {
        obj_lock hl(h.get());
        if (h->algid == 0x8005 || !capi_start(h.get()) || !capi_hash_finish(h.get())) { EVP_PKEY_free(k); return fail(NTE_BAD_HASH); }
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
        const unsigned char *dig_p = h->h.value; size_t dig_n = h->h.vlen;
        unsigned char md_di[34];
        bool manual_di = false;
        if ((h->h.is_md2 || h->algid == 0x8002 /* CALG_MD4 */) && !(flags & (1 | 4))) {
            static constexpr unsigned char pfx_md2[18] = { 0x30,0x20,0x30,0x0c,0x06,0x08,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x02,0x02,0x05,0x00,0x04,0x10 };
            static constexpr unsigned char pfx_md4[18] = { 0x30,0x20,0x30,0x0c,0x06,0x08,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x02,0x04,0x05,0x00,0x04,0x10 };
            memcpy(md_di, h->h.is_md2 ? pfx_md2 : pfx_md4, 18); memcpy(md_di + 18, h->h.value, 16);
            dig_p = md_di; dig_n = sizeof md_di;
            manual_di = true;
        }
        bool ok = c && EVP_PKEY_sign_init(c) > 0 && EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING) > 0;
        if (ok && !(flags & 1) && !manual_di && h->algid != 0x8008 /* CALG_SSL3_SHAMD5 */)
            ok = h->h.type && EVP_PKEY_CTX_set_signature_md(c, h->h.type) > 0;
        if (flags & 4) ok = ok && EVP_PKEY_CTX_set_rsa_padding(c, RSA_X931_PADDING) > 0;   /* after the hash, whose number is part of X9.31 */
        if (!tt::try_vec_grow(out, ml)) { EVP_PKEY_CTX_free(c); EVP_PKEY_free(k); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        out.resize(ml);
        ok = ok && EVP_PKEY_sign(c, out.data(), &sl, dig_p, dig_n) > 0;
        EVP_PKEY_CTX_free(c); EVP_PKEY_free(k);
        if (!ok) return fail(NTE_BAD_HASH);
    }
    std::reverse(out.begin(), out.begin() + (ptrdiff_t)sl);
    DWORD out_len = (DWORD)sl;
    if ((sl && !tt_poke_copy(sig, out.data(), sl)) || !tt_poke_copy(l, &out_len, sizeof out_len))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_CryptSignHashW(ULONG_PTR h, DWORD spec, const WCHAR *desc, DWORD flags, BYTE *sig, DWORD *l) { (void)desc; return sign_hash(h, spec, flags, sig, l); }
static WINAPI TT_NOSP BOOL tt_CryptSignHashA(ULONG_PTR h, DWORD spec, const char *desc, DWORD flags, BYTE *sig, DWORD *l) { (void)desc; return sign_hash(h, spec, flags, sig, l); }
static WINAPI __attribute__((noinline)) BOOL verify_sig(ULONG_PTR hh, const BYTE *sig, DWORD n, ULONG_PTR kk, DWORD flags)
{
    auto h = as_chash(hh);
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    capi_pk_pin pk(k.get());
    if (!pk) return fail(NTE_BAD_KEY);
    if (!sig) return fail(ERROR_INVALID_PARAMETER);
    if (flags & ~(0x1 | 0x4 /* CRYPT_X931_FORMAT */)) return fail(NTE_BAD_FLAGS);
    if (EVP_PKEY_base_id(pk) == EVP_PKEY_DSA) {
        if (n != 40) return fail(NTE_BAD_SIGNATURE__);
        BYTE sig40[40], der[72];
        if (!tt_peek_copy(sig40, sig, 40)) return fail(ERROR_INVALID_PARAMETER);
        size_t der_len = dss_sig40_to_der(sig40, der);
        obj_lock hl(h.get());
        if (h->algid == 0x8005 || !capi_start(h.get()) || !capi_hash_finish(h.get())) return fail(NTE_BAD_HASH);
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(pk, NULL);
        bool ok = c && EVP_PKEY_verify_init(c) > 0 && EVP_PKEY_verify(c, der, der_len, h->h.value, h->h.vlen) == 1;
        EVP_PKEY_CTX_free(c);
        return ok ? TRUE : fail(NTE_BAD_SIGNATURE__);
    }
    if (n != (rsa_bits(pk) + 7) / 8) return fail(NTE_BAD_SIGNATURE__);
    std::vector<BYTE> s;
    if (n) {
        if (!tt::try_vec_grow(s, n)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        s.resize(n);
        if (!tt_peek_copy(s.data(), sig, n)) return fail(ERROR_INVALID_PARAMETER);
        std::reverse(s.begin(), s.end());
    }
    obj_lock hl(h.get());
    if (h->algid == 0x8005 || !capi_start(h.get()) || !capi_hash_finish(h.get())) return fail(NTE_BAD_HASH);
    auto try_verify = [&](const EVP_MD *md, const unsigned char *dp, size_t dn) -> bool {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(pk, NULL);
        bool ok = c && EVP_PKEY_verify_init(c) > 0 && EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING) > 0;
        if (ok && md) ok = EVP_PKEY_CTX_set_signature_md(c, md) > 0;
        if (flags & 4) ok = ok && EVP_PKEY_CTX_set_rsa_padding(c, RSA_X931_PADDING) > 0;
        ok = ok && EVP_PKEY_verify(c, s.data(), s.size(), dp, dn) == 1;
        EVP_PKEY_CTX_free(c);
        return ok;
    };
    bool ok = false;
    if (!(flags & 1) && h->algid != 0x8008) {
        if (h->h.is_md2 || h->algid == 0x8002 /* CALG_MD4 */) {
            static constexpr unsigned char pfx_md2[18] = { 0x30,0x20,0x30,0x0c,0x06,0x08,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x02,0x02,0x05,0x00,0x04,0x10 };
            static constexpr unsigned char pfx_md4[18] = { 0x30,0x20,0x30,0x0c,0x06,0x08,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x02,0x04,0x05,0x00,0x04,0x10 };
            unsigned char md_di[34];
            memcpy(md_di, h->h.is_md2 ? pfx_md2 : pfx_md4, 18); memcpy(md_di + 18, h->h.value, 16);
            ok = try_verify(NULL, md_di, sizeof md_di);
        } else if (h->h.type) {
            ok = try_verify(h->h.type, h->h.value, h->h.vlen);
        }
    }
    /* Windows CPVerifySignature accepts raw (no-OID) signatures even when CRYPT_NOHASHOID is not set. */
    if (!ok) ok = try_verify(NULL, h->h.value, h->h.vlen);
    return ok ? TRUE : fail(NTE_BAD_SIGNATURE__);
}
static WINAPI TT_NOSP BOOL tt_CryptVerifySignatureW(ULONG_PTR h, const BYTE *sig, DWORD n, ULONG_PTR k, const WCHAR *desc, DWORD flags) { (void)desc; return verify_sig(h, sig, n, k, flags); }
static WINAPI TT_NOSP BOOL tt_CryptVerifySignatureA(ULONG_PTR h, const BYTE *sig, DWORD n, ULONG_PTR k, const char *desc, DWORD flags) { (void)desc; return verify_sig(h, sig, n, k, flags); }
