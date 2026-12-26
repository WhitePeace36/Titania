/* bcrypt asymmetric keys and key derivation (included by crypto.cpp after crypto_cng_sym.inc):
 *   RSA (PKCS#1, OAEP, PSS, raw; RSA and CAPI blobs), ECDH/ECDSA on every curve OpenSSL shares with
 *   Windows' BCRYPT_ECC_CURVE_* list (named P-256/384/521 providers and the generic ones with
 *   BCRYPT_ECC_CURVE_NAME, curve25519 for ECDH), DH (BCRYPT_DH_PARAMETERS, default groups), DSA
 *   (FIPS 186-2 and 186-3 blobs, legacy CAPI blobs), secret agreement, BCryptDeriveKey (HASH, HMAC,
 *   TLS_PRF, SP800_56A_CONCAT, SP800_108_CTR_HMAC, HKDF, TRUNCATE), BCryptKeyDerivation (PBKDF2,
 *   CAPI_KDF, SP800_108_CTR_HMAC, SP800_56A_CONCAT, HKDF, TLS1_1/1_2_KDF), BCryptDeriveKeyPBKDF2,
 *   BCryptDeriveKeyCapi. ECC blobs carry big-endian coordinates; curve25519's X is the u-coordinate
 *   big-endian (Y zero), its private value the clamped scalar big-endian (as SymCrypt exports it). */
namespace {
std::vector<BYTE> private_blob(EVP_PKEY *k, DWORD algid);
EVP_PKEY *from_private_blob(const BYTE *d, size_t n, DWORD *err);
}
namespace cr { std::vector<BYTE> rsa_pubkeyblob(EVP_PKEY *k, DWORD algid); EVP_PKEY *rsa_from_pubkeyblob(const BYTE *d, size_t n); }

namespace {
constexpr ULONG ECDH_PUB_GENERIC = 0x504B4345, ECDH_PRIV_GENERIC = 0x564B4345, ECDSA_PUB_GENERIC = 0x50444345, ECDSA_PRIV_GENERIC = 0x56444345;
constexpr ULONG RSA_PUB_MAGIC = 0x31415352, RSA_PRIV_MAGIC = 0x32415352, RSA_FULL_MAGIC = 0x33415352;
constexpr ULONG DH_PUB_MAGIC = 0x42504844, DH_PRIV_MAGIC = 0x56504844, DH_PARAMS_MAGIC = 0x4d504844;
constexpr ULONG DSA_PUB_MAGIC = 0x42505344, DSA_PRIV_MAGIC = 0x56505344, DSA_PUB_V2 = 0x32425044, DSA_PRIV_V2 = 0x32565044, DSA_PARAMS_MAGIC = 0x4d505344, DSA_PARAMS_V2 = 0x324d5044;

/* the curves of BCRYPT_ECC_CURVE_NAME_LIST that OpenSSL implements */
struct curve_def { const char *win, *ossl; WORD strength; };
const curve_def curves[] = {
    { "nistP256", "prime256v1", 256 }, { "nistP384", "secp384r1", 384 }, { "nistP521", "secp521r1", 521 },   /* 0..2: the named providers */
    { "nistP192", "prime192v1", 192 }, { "nistP224", "secp224r1", 224 },
    { "secP256r1", "prime256v1", 256 }, { "secP384r1", "secp384r1", 384 }, { "secP521r1", "secp521r1", 521 },
    { "secP160k1", "secp160k1", 160 }, { "secP160r1", "secp160r1", 160 }, { "secP160r2", "secp160r2", 160 },
    { "secP192k1", "secp192k1", 192 }, { "secP192r1", "prime192v1", 192 }, { "secP224k1", "secp224k1", 224 },
    { "secP224r1", "secp224r1", 224 }, { "secP256k1", "secp256k1", 256 },
    { "brainpoolP160r1", "brainpoolP160r1", 160 }, { "brainpoolP160t1", "brainpoolP160t1", 160 },
    { "brainpoolP192r1", "brainpoolP192r1", 192 }, { "brainpoolP192t1", "brainpoolP192t1", 192 },
    { "brainpoolP224r1", "brainpoolP224r1", 224 }, { "brainpoolP224t1", "brainpoolP224t1", 224 },
    { "brainpoolP256r1", "brainpoolP256r1", 256 }, { "brainpoolP256t1", "brainpoolP256t1", 256 },
    { "brainpoolP320r1", "brainpoolP320r1", 320 }, { "brainpoolP320t1", "brainpoolP320t1", 320 },
    { "brainpoolP384r1", "brainpoolP384r1", 384 }, { "brainpoolP384t1", "brainpoolP384t1", 384 },
    { "brainpoolP512r1", "brainpoolP512r1", 512 }, { "brainpoolP512t1", "brainpoolP512t1", 512 },
    { "x962P192v1", "prime192v1", 192 }, { "x962P192v2", "prime192v2", 192 }, { "x962P192v3", "prime192v3", 192 },
    { "x962P239v1", "prime239v1", 239 }, { "x962P239v2", "prime239v2", 239 }, { "x962P239v3", "prime239v3", 239 },
    { "x962P256v1", "prime256v1", 256 },
    { "wtls7", "wap-wsg-idm-ecid-wtls7", 160 }, { "wtls9", "wap-wsg-idm-ecid-wtls9", 160 }, { "wtls12", "wap-wsg-idm-ecid-wtls12", 224 },
    { "curve25519", "X25519", 253 },
};
constexpr int N_CURVES = sizeof curves / sizeof curves[0], CURVE_25519 = N_CURVES - 1;
int curve_by_win(const WCHAR *w, ULONG cb)
{
    if (!w) return -1;
    std::string n = prop_str((const BYTE *)w, cb);
    for (int i = 0; i < N_CURVES; i++) if (!strcasecmp(n.c_str(), curves[i].win)) return i;
    return -1;
}
int curve_of_bits(int bits) { return bits == 256 ? 0 : bits == 384 ? 1 : bits == 521 ? 2 : -1; }
/* the field size in bits (curve25519: 255) */
std::atomic<int> curve_bits_cache[N_CURVES];
int curve_bits(int c)
{
    if (c < 0 || c >= N_CURVES) return 0;
    if (c == CURVE_25519) return 255;
    if (int b = curve_bits_cache[c].load(std::memory_order_relaxed)) return b;
    EC_GROUP *g = EC_GROUP_new_by_curve_name(OBJ_sn2nid(curves[c].ossl));
    int b = g ? EC_GROUP_get_degree(g) : 0;
    EC_GROUP_free(g);
    curve_bits_cache[c].store(b, std::memory_order_relaxed);
    return b;
}
unsigned ec_bytes(int bits) { return (unsigned)(bits + 7) / 8; }
int curve_from_pkey(EVP_PKEY *pk)
{
    if (EVP_PKEY_is_a(pk, "X25519")) return CURVE_25519;
    char g[64] = ""; size_t l = 0;
    if (!EVP_PKEY_get_utf8_string_param(pk, OSSL_PKEY_PARAM_GROUP_NAME, g, sizeof g, &l)) return -1;
    int nid = OBJ_txt2nid(g);
    for (int i = 0; i < N_CURVES; i++) if (OBJ_sn2nid(curves[i].ossl) == nid) return i;
    return -1;
}

struct cng_akey : cng_obj, pooled<cng_akey> {
    cng_alg *prov = nullptr;                   /* a reference (nullptr for NCrypt's keys) */
    std::string alg;                           /* the provider's name (AlgorithmName) */
    int kind = AK_NONE, bits = 0;              /* bits: RSA/DH/DSA modulus, ECC field size */
    int curve = -1;                            /* ECC: index into curves */
    bool generic = false, priv = false;
    std::atomic<bool> finalized { false };     /* set last: the readers of pk take no lock */
    EVP_PKEY *pk = nullptr;
    EVP_PKEY *params = nullptr;                /* DH/DSA domain parameters set before BCryptFinalizeKeyPair */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* finalizing and the properties set before it */
    ~cng_akey() { if (pk) EVP_PKEY_free(pk); if (params) EVP_PKEY_free(params); pthread_mutex_destroy(&lock); obj_put(prov); }
};
struct cng_secret : cng_obj, pooled<cng_secret> { std::vector<unsigned char> z; ~cng_secret() { OPENSSL_cleanse(z.data(), z.size()); } };
cng_akey *akey_get(void *h) { return obj_get<cng_akey>(h, MAGIC_AKEY); }
cng_akey *akey_new() { return new (std::nothrow) cng_akey(); }   /* NCrypt: published by akey_publish */
void akey_publish(cng_akey *k) { publish(k, MAGIC_AKEY); }
void akey_put(cng_akey *k) { if (k && k->magic.load() == MAGIC_AKEY) obj_destroy<cng_akey>(k, MAGIC_AKEY); else if (k) obj_put(k); }
/* the key strength Windows reports: the size, except curve25519 (253) */
int akey_strength(const cng_akey *k) { return k->curve >= 0 ? curves[k->curve].strength : k->bits; }
bool asym_alg_init(cng_alg *a, const std::string &n) { const alg_desc *d = alg_find(n); if (!d || !d->asym) return false; a->d = d; return true; }

struct bn_guard { BIGNUM *b = nullptr; ~bn_guard() { BN_clear_free(b); } };
OSSL_PARAM *build(OSSL_PARAM_BLD *b) { OSSL_PARAM *p = OSSL_PARAM_BLD_to_param(b); OSSL_PARAM_BLD_free(b); return p; }
EVP_PKEY *pkey_fromdata(const char *type, int sel, OSSL_PARAM *prm)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    EVP_PKEY *pk = NULL;
    if (c && prm && EVP_PKEY_fromdata_init(c) > 0) EVP_PKEY_fromdata(c, &pk, sel, prm);
    EVP_PKEY_CTX_free(c); OSSL_PARAM_free(prm);
    return pk;
}
bool pkey_check(EVP_PKEY *pk, bool priv)
{
    EVP_PKEY_CTX *v = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
    bool ok = v && (priv ? EVP_PKEY_pairwise_check(v) : EVP_PKEY_public_check(v)) == 1;
    EVP_PKEY_CTX_free(v);
    ERR_clear_error();
    return ok;
}
/* curve25519 from big-endian X (and d) */
EVP_PKEY *x25519_from(const BYTE *x, const BYTE *d)
{
    unsigned char le[32];
    EVP_PKEY *pk;
    if (d) { for (int i = 0; i < 32; i++) le[i] = d[31 - i]; pk = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, le, 32); }
    else { for (int i = 0; i < 32; i++) le[i] = x[31 - i]; pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, le, 32); }
    OPENSSL_cleanse(le, sizeof le);
    return pk;
}
/* an EC key from big-endian coordinates (and the private scalar); the public point of a private
 * key comes from the scalar, and must match the given one unless validation is off */
EVP_PKEY *ec_from(int curve, const BYTE *x, const BYTE *y, const BYTE *d, bool validate)
{
    if (curve == CURVE_25519) return x25519_from(x, d);
    unsigned cb = ec_bytes(curve_bits(curve));
    int nid = OBJ_sn2nid(curves[curve].ossl);
    std::vector<unsigned char> pub(1 + 2 * cb); pub[0] = 4;
    memcpy(&pub[1], x, cb); memcpy(&pub[1 + cb], y, cb);
    bn_guard bd;
    if (d) {
        bd.b = BN_bin2bn(d, (int)cb, NULL);
        EC_GROUP *g = EC_GROUP_new_by_curve_name(nid);
        EC_POINT *p = g ? EC_POINT_new(g) : NULL;
        std::vector<unsigned char> calc(pub.size());
        bool ok = p && !BN_is_zero(bd.b) && BN_cmp(bd.b, EC_GROUP_get0_order(g)) < 0 && EC_POINT_mul(g, p, bd.b, NULL, NULL, NULL) &&
                  EC_POINT_point2oct(g, p, POINT_CONVERSION_UNCOMPRESSED, calc.data(), calc.size(), NULL) == calc.size();
        EC_POINT_free(p); EC_GROUP_free(g);
        if (!ok) return nullptr;
        if (validate && memcmp(calc.data(), pub.data(), pub.size())) return nullptr;
        pub = calc;
    }
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    if (!b) return nullptr;
    OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, curves[curve].ossl, 0);
    OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, pub.data(), pub.size());
    if (d) OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, bd.b);
    EVP_PKEY *pk = pkey_fromdata("EC", d ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, build(b));
    if (pk && !d && !pkey_check(pk, false)) { EVP_PKEY_free(pk); pk = nullptr; }   /* the point must be on the curve */
    return pk;
}
bool bn_out(EVP_PKEY *pk, const char *name, BYTE *out, unsigned cb)
{
    BIGNUM *b = NULL;
    if (!EVP_PKEY_get_bn_param(pk, name, &b)) { ERR_clear_error(); return false; }
    bool ok = BN_bn2binpad(b, out, (int)cb) == (int)cb;
    BN_clear_free(b);
    return ok;
}
unsigned bn_size(EVP_PKEY *pk, const char *name)
{
    BIGNUM *b = NULL;
    if (!EVP_PKEY_get_bn_param(pk, name, &b)) { ERR_clear_error(); return 0; }
    unsigned n = (unsigned)BN_num_bytes(b);
    BN_clear_free(b);
    return n;
}
/* RSA: n, e and optionally the primes (the private exponent and CRT values follow from them) */
EVP_PKEY *rsa_from(const BYTE *e, ULONG ce, const BYTE *n, ULONG cn, const BYTE *p, ULONG cp, const BYTE *q, ULONG cq)
{
    bn_guard N, E, P, Q, D, DP, DQ, QI;
    N.b = BN_bin2bn(n, (int)cn, NULL); E.b = BN_bin2bn(e, (int)ce, NULL);
    if (!N.b || !E.b || BN_is_zero(N.b) || BN_is_zero(E.b) || BN_is_one(E.b)) return nullptr;   /* e = 1 is no key */
    BN_CTX *ctx = BN_CTX_new();
    if (p) {
        P.b = BN_bin2bn(p, (int)cp, NULL); Q.b = BN_bin2bn(q, (int)cq, NULL);
        BIGNUM *p1 = BN_new(), *q1 = BN_new(), *phi = BN_new(), *t = BN_new();
        D.b = BN_new(); DP.b = BN_new(); DQ.b = BN_new(); QI.b = BN_new();
        bool ok = BN_mul(t, P.b, Q.b, ctx) && !BN_cmp(t, N.b) &&
                  BN_sub(p1, P.b, BN_value_one()) && BN_sub(q1, Q.b, BN_value_one()) && BN_mul(phi, p1, q1, ctx) &&
                  BN_mod_inverse(D.b, E.b, phi, ctx) && BN_mod(DP.b, D.b, p1, ctx) && BN_mod(DQ.b, D.b, q1, ctx) &&
                  BN_mod_inverse(QI.b, Q.b, P.b, ctx);
        BN_free(p1); BN_free(q1); BN_clear_free(phi); BN_free(t);
        if (!ok) { BN_CTX_free(ctx); ERR_clear_error(); return nullptr; }
    }
    BN_CTX_free(ctx);
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    if (!b) return nullptr;
    OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_N, N.b);
    OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_E, E.b);
    if (p) {
        OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_D, D.b);
        OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_FACTOR1, P.b); OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_FACTOR2, Q.b);
        OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_EXPONENT1, DP.b); OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_EXPONENT2, DQ.b);
        OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, QI.b);
    }
    return pkey_fromdata("RSA", p ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, build(b));
}
/* DH / DSA (FFC) keys from big-endian values; any of q, y, x may be missing */
struct ffc_vals { const BYTE *p = nullptr, *q = nullptr, *g = nullptr, *y = nullptr, *x = nullptr; ULONG cp = 0, cq = 0, cg = 0, cy = 0, cx = 0;
                  const BYTE *seed = nullptr; ULONG cseed = 0; int counter = -1; };
EVP_PKEY *ffc_from(const char *type, const ffc_vals &v)
{
    bn_guard P, Q, G, Y, X;
    P.b = BN_bin2bn(v.p, (int)v.cp, NULL); G.b = BN_bin2bn(v.g, (int)v.cg, NULL);
    if (v.q) Q.b = BN_bin2bn(v.q, (int)v.cq, NULL);
    if (v.y) Y.b = BN_bin2bn(v.y, (int)v.cy, NULL);
    if (v.x) X.b = BN_bin2bn(v.x, (int)v.cx, NULL);
    if (!P.b || !G.b || BN_is_zero(P.b) || BN_is_zero(G.b) || (X.b && BN_is_zero(X.b))) return nullptr;
    if (X.b && !Y.b) {   /* y = g^x mod p */
        BN_CTX *c = BN_CTX_new();
        Y.b = BN_new();
        bool ok = c && Y.b && BN_mod_exp(Y.b, G.b, X.b, P.b, c);
        BN_CTX_free(c);
        if (!ok) return nullptr;
    }
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    if (!b) return nullptr;
    OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_FFC_P, P.b);
    OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_FFC_G, G.b);
    if (Q.b) OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_FFC_Q, Q.b);
    if (v.seed && v.cseed) OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_FFC_SEED, v.seed, v.cseed);
    if (v.counter >= 0) OSSL_PARAM_BLD_push_int(b, OSSL_PKEY_PARAM_FFC_PCOUNTER, v.counter);
    if (Y.b) OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PUB_KEY, Y.b);
    if (X.b) OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, X.b);
    int sel = X.b ? EVP_PKEY_KEYPAIR : Y.b ? EVP_PKEY_PUBLIC_KEY : EVP_PKEY_KEY_PARAMETERS;
    return pkey_fromdata(type, sel, build(b));
}
/* the default DH groups for BCryptFinalizeKeyPair without BCRYPT_DH_PARAMETERS: the standard
 * groups where one has the size, generated FIPS 186-4 parameters otherwise */
EVP_PKEY *dh_default_params(int bits)
{
    const char *named = bits == 1024 ? "dh_1024_160" : bits == 1536 ? "modp_1536" : bits == 2048 ? "ffdhe2048" : bits == 3072 ? "ffdhe3072" :
                        bits == 4096 ? "ffdhe4096" : nullptr;
    EVP_PKEY *pk = nullptr;
    if (named) {
        OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
        OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, named, 0);
        if ((pk = pkey_fromdata("DH", EVP_PKEY_KEY_PARAMETERS, build(b)))) return pk;
    }
    /* FIPS 186-4 style parameters; Windows' DH blobs carry p and g only, so q is dropped */
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "DHX", NULL);
    EVP_PKEY *gen = nullptr;
    if (c && EVP_PKEY_paramgen_init(c) > 0 && EVP_PKEY_CTX_set_dh_paramgen_prime_len(c, bits) > 0 &&
        EVP_PKEY_CTX_set_dh_paramgen_subprime_len(c, bits >= 2048 ? 256 : 160) > 0)
        EVP_PKEY_paramgen(c, &gen);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    if (!gen) return nullptr;
    std::vector<unsigned char> p(ec_bytes(bits)), g(p.size());
    ffc_vals v; v.p = p.data(); v.g = g.data(); v.cp = v.cg = (ULONG)p.size();
    if (bn_out(gen, OSSL_PKEY_PARAM_FFC_P, p.data(), (unsigned)p.size()) && bn_out(gen, OSSL_PKEY_PARAM_FFC_G, g.data(), (unsigned)g.size())) pk = ffc_from("DH", v);
    EVP_PKEY_free(gen);
    return pk;
}
/* DSA domain parameters of a size: FIPS 186-2 (160-bit q) up to 1024 bits, 186-3 (256-bit q) above */
EVP_PKEY *dsa_gen_params(int bits)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "DSA", NULL);
    EVP_PKEY *pk = nullptr;
    OSSL_PARAM p[2] = { OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_FFC_TYPE, (char *)(bits > 1024 ? "fips186_4" : "fips186_2"), 0),
                        OSSL_PARAM_construct_end() };
    if (c && EVP_PKEY_paramgen_init(c) > 0 && EVP_PKEY_CTX_set_params(c, p) > 0 && EVP_PKEY_CTX_set_dsa_paramgen_bits(c, bits) > 0 &&
        EVP_PKEY_CTX_set_dsa_paramgen_q_bits(c, bits > 1024 ? 256 : 160) > 0)
        EVP_PKEY_paramgen(c, &pk);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return pk;
}
EVP_PKEY *keygen_from(EVP_PKEY *params)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, params, NULL);
    EVP_PKEY *pk = nullptr;
    if (c && EVP_PKEY_keygen_init(c) > 0) EVP_PKEY_keygen(c, &pk);
    EVP_PKEY_CTX_free(c);
    return pk;
}
/* a DSA key pair on given parameters: x in [1, q-1], y = g^x mod p (OpenSSL's key generation refuses
 * the 512..1023-bit sizes Windows still makes) */
EVP_PKEY *dsa_keygen(EVP_PKEY *params)
{
    bn_guard P, Q, G, X, Y;
    unsigned char seed[64]; size_t cs = 0; int counter = -1;
    if (!EVP_PKEY_get_bn_param(params, OSSL_PKEY_PARAM_FFC_P, &P.b) || !EVP_PKEY_get_bn_param(params, OSSL_PKEY_PARAM_FFC_Q, &Q.b) ||
        !EVP_PKEY_get_bn_param(params, OSSL_PKEY_PARAM_FFC_G, &G.b)) { ERR_clear_error(); return nullptr; }
    if (!EVP_PKEY_get_octet_string_param(params, OSSL_PKEY_PARAM_FFC_SEED, seed, sizeof seed, &cs)) cs = 0;
    if (!cs || !EVP_PKEY_get_int_param(params, OSSL_PKEY_PARAM_FFC_PCOUNTER, &counter)) counter = -1;
    ERR_clear_error();
    BN_CTX *c = BN_CTX_new();
    X.b = BN_new(); Y.b = BN_new();
    bool ok = c && X.b && Y.b;
    do ok = ok && BN_priv_rand_range(X.b, Q.b); while (ok && BN_is_zero(X.b));
    ok = ok && BN_mod_exp(Y.b, G.b, X.b, P.b, c);
    BN_CTX_free(c);
    if (!ok) return nullptr;
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    if (!b) return nullptr;
    OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_FFC_P, P.b); OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_FFC_Q, Q.b);
    OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_FFC_G, G.b);
    if (counter >= 0) { OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_FFC_SEED, seed, cs); OSSL_PARAM_BLD_push_int(b, OSSL_PKEY_PARAM_FFC_PCOUNTER, counter); }
    OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PUB_KEY, Y.b); OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, X.b);
    return pkey_fromdata("DSA", EVP_PKEY_KEYPAIR, build(b));
}
unsigned q_bytes(EVP_PKEY *pk) { return bn_size(pk, OSSL_PKEY_PARAM_FFC_Q); }

/* BCryptBufferDesc / BCryptBuffer and the KDF parameters */
struct bc_buffer { ULONG cbBuffer, BufferType; void *pvBuffer; };
struct bc_buffer_desc { ULONG ulVersion, cBuffers; bc_buffer *pBuffers; };
enum { KDF_HASH_ALGORITHM = 0, KDF_SECRET_PREPEND, KDF_SECRET_APPEND, KDF_HMAC_KEY, KDF_TLS_PRF_LABEL, KDF_TLS_PRF_SEED, KDF_SECRET_HANDLE,
       KDF_TLS_PRF_PROTOCOL, KDF_ALGORITHMID, KDF_PARTYUINFO, KDF_PARTYVINFO, KDF_SUPPPUBINFO, KDF_SUPPPRIVINFO, KDF_LABEL, KDF_CONTEXT,
       KDF_SALT, KDF_ITERATION_COUNT, KDF_GENERIC_PARAMETER, KDF_KEYBITLENGTH, KDF_HKDF_SALT, KDF_HKDF_INFO };
struct kdf_bytes {
    unsigned char *p = nullptr;
    size_t n = 0;
    kdf_bytes() = default;
    kdf_bytes(const kdf_bytes &) = delete;
    kdf_bytes &operator=(const kdf_bytes &) = delete;
    ~kdf_bytes() { if (p) { OPENSSL_cleanse(p, n); free(p); } }
    const unsigned char *data() const { return p; }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
    int append_guest(const void *src, size_t cb)
    {
        if (!cb) return 1;
        size_t need = 0;
        if (__builtin_add_overflow(n, cb, &need)) return -1;
        auto *q = (unsigned char *)realloc(p, need);
        if (!q) return -2;
        p = q;
        if (!tt_peek_copy(p + n, src, cb)) return -1;
        n = need;
        return 1;
    }
    bool append_mem(const unsigned char *src, size_t cb)
    {
        if (!cb) return true;
        size_t need = 0;
        if (__builtin_add_overflow(n, cb, &need)) return false;
        auto *q = (unsigned char *)realloc(p, need);
        if (!q) return false;
        p = q;
        memcpy(p + n, src, cb);
        n = need;
        return true;
    }
};
struct kdf_params {
    int hash = H_NONE; bool hash_set = false, hmac_key_set = false, iter_set = false, salt_set = false; ULONG proto = 0x0301; ULONGLONG iter = 0;
    kdf_bytes prepend, append, hmac_key, label, seed, other, context, salt, info;
    bool seen[21] = {};
};
NTSTATUS_ kdf_parse(const bc_buffer_desc *d, kdf_params *k)
{
    if (!d) return ST_OK;
    bc_buffer_desc desc{};
    if (!tt_peek_copy(&desc, d, sizeof desc)) return ST_INVALID_PARAMETER;
    if (desc.cBuffers && !desc.pBuffers) return ST_INVALID_PARAMETER;   /* ulVersion is not checked (Windows) */
    bc_buffer *bufs = nullptr;
    struct FreeBufs { bc_buffer *&p; ~FreeBufs() { free(p); } } fb{ bufs };
    if (desc.cBuffers) {
        size_t arr_bytes = 0;
        if (__builtin_mul_overflow((size_t)desc.cBuffers, sizeof(bc_buffer), &arr_bytes) ||
            !tt_mem_readable(desc.pBuffers, arr_bytes))
            return ST_INVALID_PARAMETER;
        bufs = (bc_buffer *)malloc(arr_bytes);
        if (!bufs) return ST_NO_MEMORY;
        if (!tt_peek_copy(bufs, desc.pBuffers, arr_bytes))
            return ST_INVALID_PARAMETER;
    }
    kdf_bytes ids[5];   /* SP 800-56A OtherInfo: AlgorithmID, PartyUInfo, PartyVInfo, SuppPubInfo, SuppPrivInfo */
    for (ULONG i = 0; i < desc.cBuffers; i++) {
        const bc_buffer &b = bufs[i];
        const unsigned char *p = (const unsigned char *)b.pvBuffer;
        const ULONG cb = b.cbBuffer;
        if (cb && (!p || !tt_mem_readable(p, cb))) return ST_INVALID_PARAMETER;
        auto add = [&](kdf_bytes &v) -> NTSTATUS_ {
            int rc = v.append_guest(p, cb);
            return rc > 0 ? ST_OK : (rc == -2 ? ST_NO_MEMORY : ST_INVALID_PARAMETER);
        };
        if (b.BufferType < 21) k->seen[b.BufferType] = true;
        switch (b.BufferType) {
        case KDF_HASH_ALGORITHM: {
            /* read within cbBuffer (bug: up to a NUL past it); cbBuffer 0: a NUL-terminated name of at most
             * 64 characters, as main and Wine took it from sloppy callers */
            if (!p || cb == 1) return ST_INVALID_PARAMETER;
            WCHAR wbuf[65] = {};
            ULONG used = 0;
            if (cb) {
                used = cb < 128 ? cb : 128;
                if (!tt_peek_copy(wbuf, p, used)) return ST_INVALID_PARAMETER;
            } else {
                size_t len = 0;
                if (!tt_safe_cwcsnlen((const WCHAR *)p, 64, &len)) return ST_INVALID_PARAMETER;
                used = (ULONG)(len * sizeof(WCHAR));
                if (used && !tt_peek_copy(wbuf, p, used)) return ST_INVALID_PARAMETER;
                wbuf[len] = 0;
            }
            k->hash = hash_from_wname(wbuf, used ? used : 2); k->hash_set = true;
            if (!k->hash) return ST_NOT_SUPPORTED;
            break;
        }
        case KDF_SECRET_PREPEND: if (NTSTATUS_ st = add(k->prepend)) return st; break;
        case KDF_SECRET_APPEND: if (NTSTATUS_ st = add(k->append)) return st; break;
        case KDF_HMAC_KEY: if (NTSTATUS_ st = add(k->hmac_key)) return st; k->hmac_key_set = true; break;
        case KDF_TLS_PRF_LABEL: if (NTSTATUS_ st = add(k->label)) return st; break;
        case KDF_LABEL: if (NTSTATUS_ st = add(k->label)) return st; break;
        case KDF_TLS_PRF_SEED: if (NTSTATUS_ st = add(k->seed)) return st; break;
        case KDF_CONTEXT: if (NTSTATUS_ st = add(k->context)) return st; break;
        case KDF_SALT: case KDF_HKDF_SALT: if (NTSTATUS_ st = add(k->salt)) return st; k->salt_set = true; break;
        case KDF_HKDF_INFO: if (NTSTATUS_ st = add(k->info)) return st; break;
        case KDF_ITERATION_COUNT: if (cb != 8 || !tt_peek_copy(&k->iter, p, 8)) return ST_INVALID_PARAMETER; k->iter_set = true; break;
        case KDF_TLS_PRF_PROTOCOL: if (cb != 4 || !tt_peek_copy(&k->proto, p, 4)) return ST_INVALID_PARAMETER; break;
        case KDF_ALGORITHMID: case KDF_PARTYUINFO: case KDF_PARTYVINFO: case KDF_SUPPPUBINFO: case KDF_SUPPPRIVINFO:
            if (NTSTATUS_ st = add(ids[b.BufferType - KDF_ALGORITHMID])) return st;
            break;
        default: break;   /* other KDFs' parameters */
        }
    }
    for (auto &v : ids) if (!k->other.append_mem(v.data(), v.size())) return ST_NO_MEMORY;
    return ST_OK;
}
bool kdf_run(const char *name, const OSSL_PARAM *prm, unsigned char *out, size_t n)
{
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, name, NULL);
    EVP_KDF_CTX *c = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    bool ok = c && EVP_KDF_derive(c, out, n, prm) > 0;
    EVP_KDF_CTX_free(c); EVP_KDF_free(kdf);
    ERR_clear_error();
    return ok;
}
const char *ossl_md_name(int h) { const EVP_MD *m = md_of(h); return m ? EVP_MD_get0_name(m) : nullptr; }
/* PBKDF2 on our HMAC (MD2/MD4 included) */
bool pbkdf2(int h, const BYTE *pw, size_t cpw, const BYTE *salt, size_t csalt, ULONGLONG iter, BYTE *out, size_t n)
{
    if (h != H_MD2 && h != H_MD4 && iter <= 0x7fffffff && cpw <= 0x7fffffff && csalt <= 0x7fffffff && n <= 0x7fffffff)
        return PKCS5_PBKDF2_HMAC((const char *)pw, (int)cpw, salt, (int)csalt, (int)iter, md_of(h), (int)n, out);
    unsigned hl = hash_size(h);
    unsigned char u[64], t[64];
    for (uint32_t blk = 1; n; blk++) {
        unsigned char be[4] = { (unsigned char)(blk >> 24), (unsigned char)(blk >> 16), (unsigned char)(blk >> 8), (unsigned char)blk };
        if (!hmac_once(h, pw, cpw, { { salt, csalt }, { be, 4 } }, u)) return false;
        memcpy(t, u, hl);
        for (ULONGLONG i = 1; i < iter; i++) {
            if (!hmac_once(h, pw, cpw, { { u, hl } }, u)) return false;
            for (unsigned j = 0; j < hl; j++) t[j] ^= u[j];
        }
        size_t m = std::min((size_t)hl, n);
        memcpy(out, t, m); out += m; n -= m;
    }
    OPENSSL_cleanse(u, sizeof u); OPENSSL_cleanse(t, sizeof t);
    return true;
}
/* SP 800-108 counter mode with HMAC: K(i) = HMAC(Ki, [i]32 || Label || 0x00 || Context || [L]32) */
bool sp800108(int h, const BYTE *key, size_t ck, const kdf_bytes &label, const kdf_bytes &ctx, BYTE *out, size_t n)
{
    unsigned hl = hash_size(h);
    uint32_t L = (uint32_t)(n * 8);
    unsigned char lb[4] = { (unsigned char)(L >> 24), (unsigned char)(L >> 16), (unsigned char)(L >> 8), (unsigned char)L }, zero = 0, k[64];
    for (uint32_t i = 1; n; i++) {
        unsigned char ib[4] = { (unsigned char)(i >> 24), (unsigned char)(i >> 16), (unsigned char)(i >> 8), (unsigned char)i };
        if (!hmac_once(h, key, ck, { { ib, 4 }, { label.data(), label.size() }, { &zero, 1 }, { ctx.data(), ctx.size() }, { lb, 4 } }, k)) return false;
        size_t m = std::min((size_t)hl, n);
        memcpy(out, k, m); out += m; n -= m;
    }
    OPENSSL_cleanse(k, sizeof k);
    return true;
}
/* SP 800-56A concatenation KDF: H([i]32 || Z || OtherInfo) */
bool sp80056a(int h, const BYTE *z, size_t cz, const kdf_bytes &other, BYTE *out, size_t n)
{
    unsigned hl = hash_size(h);
    unsigned char k[64];
    for (uint32_t i = 1; n; i++) {
        unsigned char ib[4] = { (unsigned char)(i >> 24), (unsigned char)(i >> 16), (unsigned char)(i >> 8), (unsigned char)i };
        if (!digest_once(h, { { ib, 4 }, { z, cz }, { other.data(), other.size() } }, k)) return false;
        size_t m = std::min((size_t)hl, n);
        memcpy(out, k, m); out += m; n -= m;
    }
    OPENSSL_cleanse(k, sizeof k);
    return true;
}
/* HKDF (RFC 5869) */
template <class B>
bool hkdf_extract(int h, const B &salt, const BYTE *ikm, size_t n, std::vector<unsigned char> &prk)
{
    prk.resize(hash_size(h));
    unsigned char zeros[64] = {};
    const unsigned char *sp = salt.empty() ? zeros : salt.data();
    size_t sn = salt.empty() ? hash_size(h) : salt.size();
    return hmac_once(h, sp, sn, { { ikm, n } }, prk.data());
}
bool hkdf_expand(int h, const std::vector<unsigned char> &prk, const kdf_bytes &info, BYTE *out, size_t n)
{
    unsigned hl = hash_size(h);
    if (n > 255 * (size_t)hl) return false;
    unsigned char t[64]; size_t tl = 0;
    for (unsigned char i = 1; n; i++) {
        if (!hmac_once(h, prk.data(), prk.size(), { { t, tl }, { info.data(), info.size() }, { &i, 1 } }, t)) return false;
        tl = hl;
        size_t m = std::min((size_t)hl, n);
        memcpy(out, t, m); out += m; n -= m;
    }
    OPENSSL_cleanse(t, sizeof t);
    return true;
}
/* the TLS PRF: TLS 1.0/1.1 (MD5 + SHA-1) or TLS 1.2 with a hash */
bool tls_prf(const char *dig, const BYTE *secret, size_t cs, const kdf_bytes &label, const kdf_bytes &seed, BYTE *out, size_t n)
{
    kdf_bytes s;
    if (!s.append_mem(label.data(), label.size()) || !s.append_mem(seed.data(), seed.size())) return false;
    OSSL_PARAM p[4] = { OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)dig, 0),
                        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SECRET, (void *)secret, cs),
                        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED, (void *)s.data(), s.size()), OSSL_PARAM_construct_end() };
    return kdf_run("TLS1-PRF", p, out, n);
}
/* CryptDeriveKey's expansion (CAPI_KDF): a hash value longer keys stretch with the ipad/opad hashes */
bool capi_kdf(int h, const BYTE *hv, size_t hl, BYTE *out, size_t n)
{
    if (n <= hl) { memcpy(out, hv, n); return true; }
    unsigned char b1[64], b2[64], d1[64], d2[64];
    memset(b1, 0x36, 64); memset(b2, 0x5c, 64);
    for (size_t i = 0; i < hl && i < 64; i++) { b1[i] ^= hv[i]; b2[i] ^= hv[i]; }
    if (!digest_once(h, { { b1, 64 } }, d1) || !digest_once(h, { { b2, 64 } }, d2)) return false;
    if (n > 2 * hash_size(h)) return false;
    unsigned dl = hash_size(h);
    memcpy(out, d1, std::min((size_t)dl, n));
    if (n > dl) memcpy(out + dl, d2, n - dl);
    return true;
}
} // namespace

/* ================================================================== asymmetric keys */
static bool blob_is(const WCHAR *t, const char *n) { return t && wieq(t, n); }
static WINAPI NTSTATUS_ tt_BCryptGenerateKeyPair(void *alg, void **out, ULONG bits, ULONG flags)
{
    cng_alg *a = alg_get(alg);
    NTSTATUS_ st = ST_OK;
    int kind = a ? (int)a->d->asym : (int)AK_NONE;
    int curve = -1;
    if (!a || !kind) st = ST_INVALID_HANDLE;
    else if (!out || !tt_mem_writable(out, sizeof *out)) st = ST_INVALID_PARAMETER;
    else if (kind == AK_RSA && (bits < 512 || bits > 16384 || bits % 64)) st = ST_INVALID_PARAMETER;
    else if (kind == AK_DH && (bits < 512 || bits > 4096 || bits % 64)) st = ST_INVALID_PARAMETER;
    else if (kind == AK_DSA && (bits < 512 || bits > 3072 || bits % 64 || (bits > 1024 && bits != 2048 && bits != 3072))) st = ST_INVALID_PARAMETER;
    else if (kind == AK_ECDH || kind == AK_ECDSA) {
        curve = a->d->curve ? curve_of_bits(a->d->curve) : a->curve.load() - 1;
        if (curve >= 0 && bits && bits != (ULONG)curve_bits(curve)) st = ST_INVALID_PARAMETER;
        else if (curve < 0 && bits && bits != 256 && bits != 384 && bits != 521) st = ST_INVALID_PARAMETER;   /* the curve may follow on the key */
        if (curve < 0 && bits) curve = curve_of_bits((int)bits);
    }
    if (!st) {
        cng_akey *k = new (std::nothrow) cng_akey();
        if (!k) { st = ST_NO_MEMORY; }
        else {
            obj_ref(a);
            k->prov = a; k->alg = a->d->name; k->kind = kind; k->generic = (kind == AK_ECDH || kind == AK_ECDSA) && !a->d->curve;
            k->curve = curve; k->bits = curve >= 0 ? curve_bits(curve) : (int)bits;
            publish(k, MAGIC_AKEY);
            *out = k;
        }
    }
    if (tt_debug) {
        extern bool tt_trace_budget(unsigned *n, const char *what);
        static unsigned bc_gkp_n[64];
        if (tt_trace_budget(&bc_gkp_n[(unsigned)st % 64], "BCryptGenerateKeyPair"))
            TT_TRACE("BCryptGenerateKeyPair(%s, %u) -> %#x\n", a ? a->d->name : "?", bits, (unsigned)st);
    }
    obj_put(a);
    return st;
}
static NTSTATUS_ finalize_pair(cng_akey *k)
{
    switch (k->kind) {
    case AK_RSA: k->pk = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)k->bits); break;
    case AK_ECDH: case AK_ECDSA:
        if (k->curve < 0) return ST_INVALID_PARAMETER;   /* generic ECDH/ECDSA without a curve */
        k->pk = k->curve == CURVE_25519 ? EVP_PKEY_Q_keygen(NULL, NULL, "X25519") : EVP_PKEY_Q_keygen(NULL, NULL, "EC", curves[k->curve].ossl);
        break;
    case AK_DH:
        if (!k->params && !(k->params = dh_default_params(k->bits))) return ST_INTERNAL_ERROR;
        k->pk = keygen_from(k->params);
        break;
    case AK_DSA:
        if (!k->params && !(k->params = dsa_gen_params(k->bits))) return ST_INTERNAL_ERROR;
        k->pk = dsa_keygen(k->params);
        break;
    default: return ST_NOT_SUPPORTED;
    }
    ERR_clear_error();
    if (!k->pk) return ST_INTERNAL_ERROR;
    k->priv = true; k->finalized = true;
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptFinalizeKeyPair(void *key, ULONG flags)
{
    ref<cng_akey> k(akey_get(key));
    NTSTATUS_ st;
    if (!k) st = ST_INVALID_HANDLE;
    else {
        tt::ScopedLock l(k->lock);   /* two threads finalizing one key: one wins, the other sees a finished key */
        if (k->finalized) st = ST_INVALID_HANDLE;
        else if (flags) st = ST_INVALID_PARAMETER;
        else st = finalize_pair(k.get());
    }
    if (tt_debug) {
        extern bool tt_trace_budget(unsigned *n, const char *what);
        static unsigned bc_fkp_n[64];
        if (tt_trace_budget(&bc_fkp_n[(unsigned)st % 64], "BCryptFinalizeKeyPair"))
            TT_TRACE("BCryptFinalizeKeyPair(%s %d) -> %#x\n", k ? k->alg.c_str() : "?", k ? k->bits : 0, (unsigned)st);
    }
    return st;
}

/* ---- key blobs */
namespace {
/* the BCRYPT_ECCKEY_BLOB magic for a key kind, curve and part */
ULONG ecc_magic(int kind, int curve, bool priv, bool generic)
{
    if (generic || curve > 2) return kind == AK_ECDH ? (priv ? ECDH_PRIV_GENERIC : ECDH_PUB_GENERIC) : (priv ? ECDSA_PRIV_GENERIC : ECDSA_PUB_GENERIC);
    ULONG n = (ULONG)curve * 2 + 1 + (priv ? 1 : 0);
    return (kind == AK_ECDH ? 0x004B4345u : 0x00534345u) | ((ULONG)('0' + n) << 24);   /* "ECK1".."ECK6", "ECS1".."ECS6" */
}
/* the next n bytes of a blob; a failed take poisons the cursor, so every later take fails and p != e
 * (bug: a smaller take after a failed one succeeded, and a truncated CAPI DSS blob passed NULL P/G on) */
const BYTE *take(const BYTE *&p, const BYTE *e, size_t n)
{
    if (!p || (size_t)(e - p) < n) { p = nullptr; return nullptr; }
    const BYTE *r = p; p += n; return r;
}
/* CAPI's little-endian numbers */
std::vector<BYTE> le_rev(const BYTE *d, size_t n) { return std::vector<BYTE>(std::reverse_iterator<const BYTE *>(d + n), std::reverse_iterator<const BYTE *>(d)); }

NTSTATUS_ import_rsa(cng_akey *k, const WCHAR *type, const BYTE *in, ULONG cbin)
{
    if (blob_is(type, "CAPIPUBLICBLOB") || blob_is(type, "CAPIPRIVATEBLOB")) {   /* LEGACY_RSAPUBLIC/PRIVATE_BLOB */
        bool priv = blob_is(type, "CAPIPRIVATEBLOB");
        if (cbin < 8 || in[0] != (priv ? 7 : 6)) return ST_INVALID_PARAMETER;
        if (priv) { DWORD err; k->pk = from_private_blob(in, cbin, &err); }
        else k->pk = cr::rsa_from_pubkeyblob(in, cbin);
        if (!k->pk) return ST_INVALID_PARAMETER;
        k->priv = priv; k->bits = (EVP_PKEY_get_bits(k->pk) + 7) & ~7;
        return ST_OK;
    }
    struct { ULONG magic, bits, cbexp, cbmod, cbp1, cbp2; } h;
    if (cbin < sizeof h) return ST_INVALID_PARAMETER;
    memcpy(&h, in, sizeof h);
    bool ok_magic;
    if (blob_is(type, "RSAPUBLICBLOB")) ok_magic = h.magic == RSA_PUB_MAGIC;
    else if (blob_is(type, "PUBLICBLOB")) ok_magic = h.magic == RSA_PUB_MAGIC;
    else if (blob_is(type, "RSAPRIVATEBLOB")) ok_magic = h.magic == RSA_PRIV_MAGIC;
    else if (blob_is(type, "RSAFULLPRIVATEBLOB")) ok_magic = h.magic == RSA_FULL_MAGIC;
    else if (blob_is(type, "PRIVATEBLOB")) ok_magic = h.magic == RSA_PRIV_MAGIC || h.magic == RSA_FULL_MAGIC;
    else return ST_NOT_SUPPORTED;
    if (!ok_magic) return ST_INVALID_PARAMETER;
    bool primes = h.magic != RSA_PUB_MAGIC;
    uint64_t need = sizeof h + (uint64_t)h.cbexp + h.cbmod;
    if (primes) need += (uint64_t)h.cbp1 + h.cbp2;
    if (h.magic == RSA_FULL_MAGIC) need += 2 * (uint64_t)h.cbp1 + h.cbp2 + h.cbmod;
    if (h.cbexp > 8) return (NTSTATUS_)0x80090005;   /* NTE_BAD_DATA, as Windows returns it */
    if (!h.cbexp || !h.cbmod || need > cbin || (primes && (!h.cbp1 || !h.cbp2))) return ST_INVALID_PARAMETER;
    const BYTE *e = in + sizeof h, *n = e + h.cbexp, *p = n + h.cbmod, *q = p + h.cbp1;
    k->pk = rsa_from(e, h.cbexp, n, h.cbmod, primes ? p : nullptr, h.cbp1, primes ? q : nullptr, h.cbp2);
    if (!k->pk) return ST_INVALID_PARAMETER;
    k->priv = primes;
    k->bits = (EVP_PKEY_get_bits(k->pk) + 7) & ~7;
    return ST_OK;
}
NTSTATUS_ import_ecc(cng_alg *a, cng_akey *k, const WCHAR *type, const BYTE *in, ULONG cbin, bool validate)
{
    bool priv;
    if (blob_is(type, "ECCPUBLICBLOB") || blob_is(type, "PUBLICBLOB")) priv = false;
    else if (blob_is(type, "ECCPRIVATEBLOB") || blob_is(type, "PRIVATEBLOB")) priv = true;
    else return ST_NOT_SUPPORTED;
    struct { ULONG magic, cbkey; } h;
    if (cbin < sizeof h) return ST_INVALID_PARAMETER;
    memcpy(&h, in, sizeof h);
    int kind = a->d->asym;
    /* the magic decides public or private (a private blob imports as ECCPUBLICBLOB too, as on
     * Windows); named providers take their own magic, generic ones the generic magic with the
     * provider's curve, or a P-256/384/521 magic */
    int curve = -1;
    if (h.magic == ecc_magic(kind, 3, false, true) || h.magic == ecc_magic(kind, 3, true, true)) {
        priv = h.magic == ecc_magic(kind, 3, true, true);
        if (a->d->curve) return ST_INVALID_PARAMETER;
        curve = a->curve.load() - 1;
        if (curve < 0) return ST_INVALID_PARAMETER;
    } else {
        for (int c = 0; c < 3 && curve < 0; c++)
            for (int pv = 0; pv < 2; pv++)
                if (h.magic == ecc_magic(kind, c, pv, false)) { curve = c; priv = pv; }
        if (curve < 0) return ST_INVALID_PARAMETER;
        if (a->d->curve && curve != curve_of_bits(a->d->curve)) return ST_INVALID_PARAMETER;
    }
    unsigned cb = ec_bytes(curve_bits(curve));
    if (h.cbkey != cb || cbin != sizeof h + (priv ? 3u : 2u) * cb) return ST_INVALID_PARAMETER;
    const BYTE *x = in + sizeof h;
    k->pk = ec_from(curve, x, x + cb, priv ? x + 2 * cb : nullptr, validate);
    if (!k->pk) return ST_INVALID_PARAMETER;
    k->curve = curve; k->bits = curve_bits(curve); k->priv = priv;
    k->generic = !a->d->curve;
    return ST_OK;
}
/* BCRYPT_ECCFULLKEY_BLOB: explicit prime-curve parameters, then the key (big-endian):
 * P, A, B, Gx, Gy [cbFieldLength], order [cbSubgroupOrder], cofactor, seed, Qx, Qy [cbFieldLength], d [cbSubgroupOrder] */
struct eccfull_hdr { ULONG magic, version, curve_type, gen_alg, cbfield, cborder, cbcofactor, cbseed; };
constexpr ULONG ECC_PRIME_SHORT_WEIERSTRASS = 1, ECC_FULLKEY_V1 = 1;
NTSTATUS_ import_ecc_full(cng_alg *a, cng_akey *k, bool priv_type, const BYTE *in, ULONG cbin, bool validate)
{
    eccfull_hdr h;
    if (!in || cbin < sizeof h) return ST_INVALID_PARAMETER;
    memcpy(&h, in, sizeof h);
    int kind = a->d->asym;
    ULONG pub_magic = kind == AK_ECDH ? ECDH_PUB_GENERIC : ECDSA_PUB_GENERIC, priv_magic = kind == AK_ECDH ? ECDH_PRIV_GENERIC : ECDSA_PRIV_GENERIC;
    /* a private blob imports as a public one too, as with ECCPUBLICBLOB */
    if (h.magic != priv_magic && (h.magic != pub_magic || priv_type)) return ST_INVALID_PARAMETER;
    bool priv = priv_type;
    if (h.version != ECC_FULLKEY_V1) return ST_INVALID_PARAMETER;
    if (h.curve_type != ECC_PRIME_SHORT_WEIERSTRASS) return ST_NOT_SUPPORTED;   /* twisted Edwards / Montgomery: not in OpenSSL's EC */
    /* sizes are bounded before any arithmetic (bug class: a huge cbFieldLength wrapping the size sum on i386) */
    if (!h.cbfield || h.cbfield > 128 || !h.cborder || h.cborder > h.cbfield + 1 || !h.cbcofactor || h.cbcofactor > h.cbfield || h.cbseed > 1024)
        return ST_INVALID_PARAMETER;
    uint64_t need = sizeof h + 7ull * h.cbfield + h.cborder + h.cbcofactor + h.cbseed;
    uint64_t need_priv = need + h.cborder;
    if (h.magic == priv_magic ? cbin != need_priv : cbin != need) return ST_INVALID_PARAMETER;
    const BYTE *P = in + sizeof h, *A = P + h.cbfield, *B = A + h.cbfield, *G = B + h.cbfield, *N = G + 2 * h.cbfield, *H = N + h.cborder,
               *S = H + h.cbcofactor, *Q = S + h.cbseed, *D = Q + 2 * h.cbfield;
    bn_guard bp, ba, bb, bn, bh, bd;
    bp.b = BN_bin2bn(P, (int)h.cbfield, NULL); ba.b = BN_bin2bn(A, (int)h.cbfield, NULL); bb.b = BN_bin2bn(B, (int)h.cbfield, NULL);
    bn.b = BN_bin2bn(N, (int)h.cborder, NULL); bh.b = BN_bin2bn(H, (int)h.cbcofactor, NULL);
    if (priv) bd.b = BN_bin2bn(D, (int)h.cborder, NULL);
    if (!bp.b || !ba.b || !bb.b || !bn.b || !bh.b || (priv && !bd.b)) return ST_NO_MEMORY;
    if (BN_is_zero(bn.b) || BN_is_zero(bh.b) || !BN_is_odd(bp.b) || BN_num_bits(bp.b) < 64 || BN_cmp(ba.b, bp.b) >= 0 || BN_cmp(bb.b, bp.b) >= 0) return ST_INVALID_PARAMETER;
    if (priv && (BN_is_zero(bd.b) || BN_cmp(bd.b, bn.b) >= 0)) return ST_INVALID_PARAMETER;
    std::vector<unsigned char> gen(1 + 2 * h.cbfield), pub(1 + 2 * h.cbfield);
    gen[0] = pub[0] = 4;
    memcpy(&gen[1], G, 2 * h.cbfield); memcpy(&pub[1], Q, 2 * h.cbfield);
    if (priv) {
        /* a private key's public point is d*G, as ECCPRIVATEBLOB's (ec_from): with validation a blob
         * whose Q differs is refused, without it Q is replaced (bug: BCRYPT_NO_KEY_VALIDATION kept the
         * blob's Q, so the key's own signatures failed to verify and the public blob was wrong) */
        EC_GROUP *g = EC_GROUP_new_curve_GFp(bp.b, ba.b, bb.b, NULL);
        EC_POINT *pg = g ? EC_POINT_new(g) : nullptr, *pd = g ? EC_POINT_new(g) : nullptr;
        std::vector<unsigned char> calc(pub.size());
        bool ok = pg && pd && EC_POINT_oct2point(g, pg, gen.data(), gen.size(), NULL) && EC_GROUP_set_generator(g, pg, bn.b, bh.b) == 1 &&
                  EC_POINT_mul(g, pd, bd.b, NULL, NULL, NULL) == 1 && !EC_POINT_is_at_infinity(g, pd) &&
                  EC_POINT_point2oct(g, pd, POINT_CONVERSION_UNCOMPRESSED, calc.data(), calc.size(), NULL) == calc.size();
        EC_POINT_free(pg); EC_POINT_free(pd); EC_GROUP_free(g);
        ERR_clear_error();
        if (!ok) return ST_INVALID_PARAMETER;   /* the generator is not on the curve */
        if (validate && memcmp(calc.data(), pub.data(), pub.size())) return ST_INVALID_PARAMETER;
        pub = calc;
    }
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    if (!b) return ST_NO_MEMORY;
    OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_EC_FIELD_TYPE, SN_X9_62_prime_field, 0);
    OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_EC_P, bp.b); OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_EC_A, ba.b); OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_EC_B, bb.b);
    OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_EC_GENERATOR, gen.data(), gen.size());
    OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_EC_ORDER, bn.b); OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_EC_COFACTOR, bh.b);
    if (h.cbseed) OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_EC_SEED, S, h.cbseed);
    OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, pub.data(), pub.size());
    if (priv) OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, bd.b);
    EVP_PKEY *pk = pkey_fromdata("EC", priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, build(b));
    /* the point must be on the curve; a private key's point must be d*G (unless validation is off) */
    if (pk && (priv ? validate && !pkey_check(pk, true) : !pkey_check(pk, false))) { EVP_PKEY_free(pk); pk = nullptr; }
    ERR_clear_error();
    if (!pk) {
        /* OpenSSL 4 takes explicit parameters only when they name a known curve: valid parameters of
         * another curve are STATUS_NOT_SUPPORTED here (Windows takes them), invalid ones INVALID_PARAMETER */
        EC_GROUP *g = EC_GROUP_new_curve_GFp(bp.b, ba.b, bb.b, NULL);
        EC_POINT *pg = g ? EC_POINT_new(g) : nullptr, *pq = g ? EC_POINT_new(g) : nullptr;
        bool valid = pg && pq && EC_POINT_oct2point(g, pg, gen.data(), gen.size(), NULL) && EC_POINT_oct2point(g, pq, pub.data(), pub.size(), NULL) &&
                     EC_POINT_is_on_curve(g, pg, NULL) == 1 && EC_POINT_is_on_curve(g, pq, NULL) == 1 &&
                     EC_GROUP_set_generator(g, pg, bn.b, bh.b) == 1 && EC_GROUP_check_named_curve(g, 0, NULL) <= 0;   /* a named curve failed on its key */
        EC_POINT_free(pg); EC_POINT_free(pq); EC_GROUP_free(g);
        ERR_clear_error();
        return valid ? ST_NOT_SUPPORTED : ST_INVALID_PARAMETER;
    }
    int curve = curve_from_pkey(pk);   /* explicit parameters of a known curve name it */
    if (a->d->curve && curve != curve_of_bits(a->d->curve)) { EVP_PKEY_free(pk); return ST_INVALID_PARAMETER; }
    k->pk = pk; k->curve = curve; k->bits = curve >= 0 ? curve_bits(curve) : BN_num_bits(bp.b); k->priv = priv;
    k->generic = !a->d->curve;
    return ST_OK;
}
NTSTATUS_ import_dh(cng_akey *k, const WCHAR *type, const BYTE *in, ULONG cbin)
{
    bool priv;
    if (blob_is(type, "DHPUBLICBLOB") || blob_is(type, "PUBLICBLOB")) priv = false;
    else if (blob_is(type, "DHPRIVATEBLOB") || blob_is(type, "PRIVATEBLOB")) priv = true;
    else return ST_NOT_SUPPORTED;
    struct { ULONG magic, cbkey; } h;
    if (cbin < sizeof h) return ST_INVALID_PARAMETER;
    memcpy(&h, in, sizeof h);
    if (blob_is(type, "PUBLICBLOB") || blob_is(type, "PRIVATEBLOB")) priv = h.magic == DH_PRIV_MAGIC;
    if (h.magic != (priv ? DH_PRIV_MAGIC : DH_PUB_MAGIC) || !h.cbkey || h.cbkey > 512 || cbin != sizeof h + (uint64_t)h.cbkey * (priv ? 4 : 3))
        return ST_INVALID_PARAMETER;
    ffc_vals v;
    const BYTE *p = in + sizeof h;
    v.p = p; v.g = p + h.cbkey; v.y = p + 2 * h.cbkey; v.cp = v.cg = v.cy = h.cbkey;
    if (priv) { v.x = p + 3 * h.cbkey; v.cx = h.cbkey; }
    if (!(k->pk = ffc_from("DH", v))) return ST_INVALID_PARAMETER;
    k->priv = priv; k->bits = (int)h.cbkey * 8;
    return ST_OK;
}
/* DSA: BCRYPT_DSA_KEY_BLOB (V1, FIPS 186-2), BCRYPT_DSA_KEY_BLOB_V2 (186-3), and CAPI's DSS blobs */
NTSTATUS_ import_dsa(cng_akey *k, const WCHAR *type, const BYTE *in, ULONG cbin)
{
    ffc_vals v;
    const BYTE *p = in, *e = in + cbin;
    bool priv;
    if (blob_is(type, "V2CAPIDSAPUBLICBLOB") || blob_is(type, "V2CAPIDSAPRIVATEBLOB") || blob_is(type, "CAPIDSAPUBLICBLOB") || blob_is(type, "CAPIDSAPRIVATEBLOB")) {
        priv = blob_is(type, "V2CAPIDSAPRIVATEBLOB") || blob_is(type, "CAPIDSAPRIVATEBLOB");
        struct { BYTE type, ver; WORD res; DWORD algid, magic, bits; } h;
        if (cbin < sizeof h) return ST_INVALID_PARAMETER;
        memcpy(&h, in, sizeof h);
        if (h.type != (priv ? 7 : 6) || h.magic != (priv ? 0x32535344u : 0x31535344u) || !h.bits || h.bits > 1024 || h.bits % 64) return ST_INVALID_PARAMETER;
        ULONG cb = h.bits / 8;
        p += sizeof h;
        const BYTE *P = take(p, e, cb), *Q = take(p, e, 20), *G = take(p, e, cb), *YX = take(p, e, priv ? 20 : cb);
        const BYTE *seed = take(p, e, 24);
        if (!P || !Q || !G || !YX || !seed || p != e) return ST_INVALID_PARAMETER;
        std::vector<BYTE> pb = le_rev(P, cb), qb = le_rev(Q, 20), gb = le_rev(G, cb), yx = le_rev(YX, priv ? 20 : cb), sd = le_rev(seed + 4, 20);
        v.p = pb.data(); v.cp = cb; v.q = qb.data(); v.cq = 20; v.g = gb.data(); v.cg = cb;
        if (priv) { v.x = yx.data(); v.cx = 20; } else { v.y = yx.data(); v.cy = cb; }
        DWORD counter; memcpy(&counter, seed, 4);
        if (counter != 0xFFFFFFFF) { v.counter = (int)counter; v.seed = sd.data(); v.cseed = 20; }
        k->pk = ffc_from("DSA", v);
        OPENSSL_cleanse(yx.data(), yx.size());
        if (!k->pk) return ST_INVALID_PARAMETER;
        k->priv = priv; k->bits = (int)h.bits;
        return ST_OK;
    }
    if (blob_is(type, "DSAPUBLICBLOB") || blob_is(type, "PUBLICBLOB")) priv = false;
    else if (blob_is(type, "DSAPRIVATEBLOB") || blob_is(type, "PRIVATEBLOB")) priv = true;
    else return ST_NOT_SUPPORTED;
    if (cbin < 8) return ST_INVALID_PARAMETER;
    ULONG magic, cbkey; memcpy(&magic, in, 4); memcpy(&cbkey, in + 4, 4);
    bool generic = blob_is(type, "PUBLICBLOB") || blob_is(type, "PRIVATEBLOB");
    if (generic) priv = magic == DSA_PRIV_MAGIC || magic == DSA_PRIV_V2;
    unsigned char counter_be[4];
    if (magic == (priv ? DSA_PRIV_MAGIC : DSA_PUB_MAGIC)) {
        if (cbkey > 128 || cbkey < 64 || cbkey % 8) return ST_INVALID_PARAMETER;
        p += 8;
        const BYTE *cnt = take(p, e, 4), *seed = take(p, e, 20), *q = take(p, e, 20);
        v.p = take(p, e, cbkey); v.g = take(p, e, cbkey); v.y = take(p, e, cbkey);
        if (priv) v.x = take(p, e, 20);
        if (!cnt || !seed || !q || !v.p || !v.g || !v.y || (priv && !v.x) || p != e) return ST_INVALID_PARAMETER;
        memcpy(counter_be, cnt, 4);
        v.q = q; v.cq = 20; v.cp = v.cg = v.cy = cbkey; v.cx = 20; v.seed = seed; v.cseed = 20;
    } else if (magic == (priv ? DSA_PRIV_V2 : DSA_PUB_V2)) {
        struct { ULONG magic, cbkey, hash, ver, cbseed, cbgroup; BYTE count[4]; } h;
        if (cbin < sizeof h) return ST_INVALID_PARAMETER;
        memcpy(&h, in, sizeof h);
        if (h.cbkey > 384 || h.cbkey < 64 || !h.cbgroup || h.cbgroup > 32 || h.cbseed > 64 || h.hash > 2 || h.ver > 1) return ST_INVALID_PARAMETER;
        p += sizeof h;
        v.seed = take(p, e, h.cbseed); v.q = take(p, e, h.cbgroup); v.p = take(p, e, h.cbkey); v.g = take(p, e, h.cbkey); v.y = take(p, e, h.cbkey);
        if (priv) v.x = take(p, e, h.cbgroup);
        if (!v.seed || !v.q || !v.p || !v.g || !v.y || (priv && !v.x) || p != e) return ST_INVALID_PARAMETER;
        memcpy(counter_be, h.count, 4);
        cbkey = h.cbkey; v.cseed = h.cbseed; v.cq = h.cbgroup; v.cp = v.cg = v.cy = h.cbkey; v.cx = h.cbgroup;
    } else return ST_INVALID_PARAMETER;
    uint32_t counter = (uint32_t)counter_be[0] << 24 | counter_be[1] << 16 | counter_be[2] << 8 | counter_be[3];
    if (counter != 0xFFFFFFFF && counter < 0x7fffffff) v.counter = (int)counter; else { v.seed = nullptr; v.cseed = 0; }
    if (!(k->pk = ffc_from("DSA", v))) return ST_INVALID_PARAMETER;
    k->priv = priv; k->bits = (int)cbkey * 8;
    return ST_OK;
}
} // namespace

static NTSTATUS_ import_pair(cng_alg *a, const WCHAR *type, cng_akey **out, const BYTE *in, ULONG cbin, ULONG flags)
{
    bool validate = !(flags & 8);   /* BCRYPT_NO_KEY_VALIDATION */
    struct put_unpublished { void operator()(cng_akey *k) const { obj_put(k); } };   /* never delete: a stale handle may hold a reference */
    std::unique_ptr<cng_akey, put_unpublished> k(new (std::nothrow) cng_akey());
    if (!k) return ST_NO_MEMORY;
    k->alg = a->d->name; k->kind = a->d->asym; k->generic = (k->kind == AK_ECDH || k->kind == AK_ECDSA) && !a->d->curve; k->finalized = true;
    NTSTATUS_ st;
    switch (k->kind) {
    case AK_RSA: st = import_rsa(k.get(), type, in, cbin); break;
    case AK_ECDH: case AK_ECDSA:
        if (blob_is(type, "ECCFULLPUBLICBLOB") || blob_is(type, "ECCFULLPRIVATEBLOB")) st = import_ecc_full(a, k.get(), blob_is(type, "ECCFULLPRIVATEBLOB"), in, cbin, validate);
        else st = import_ecc(a, k.get(), type, in, cbin, validate);
        if (st) break;
        if (k->curve == CURVE_25519 && k->kind != AK_ECDH) st = ST_NOT_SUPPORTED;
        break;
    case AK_DH: st = import_dh(k.get(), type, in, cbin); break;
    case AK_DSA: st = import_dsa(k.get(), type, in, cbin); break;
    default: st = ST_NOT_SUPPORTED;
    }
    ERR_clear_error();
    if (st) return st;
    *out = k.release();
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptImportKeyPair(void *alg, void *import_key, const WCHAR *type, void **out, BYTE *in, ULONG cbin, ULONG flags)
{
    cng_alg *a = alg_get(alg);
    NTSTATUS_ st;
    cng_akey *k = nullptr;
    if (!a || !a->d->asym) st = ST_INVALID_HANDLE;
    else if (import_key) st = ST_NOT_SUPPORTED;   /* encrypted key blobs */
    else if (!out || !in || !type || !tt_mem_writable(out, sizeof *out) ||
             !tt_safe_cwcsnlen(type, 128, nullptr) || (cbin && !tt_mem_readable(in, cbin))) st = ST_INVALID_PARAMETER;
    else if (!(st = import_pair(a, type, &k, in, cbin, flags))) {
        obj_ref(a); k->prov = a;
        publish(k, MAGIC_AKEY);
        *out = k;
    }
    if (__builtin_expect(tt_debug, 0)) {
        extern bool tt_trace_budget(unsigned *n, const char *what);
        static unsigned bc_imp_n[64];
        if (tt_trace_budget(&bc_imp_n[(unsigned)st % 64], "BCryptImportKeyPair"))
            TT_TRACE("BCryptImportKeyPair(%s, %s, %u bytes) -> %#x\n", a ? a->d->name : "?",
                     (type && tt_safe_cwcsnlen(type, 128, nullptr)) ? wstr8(type).c_str() : "?", cbin, (unsigned)st);
    }
    obj_put(a);
    return st;
}
static NTSTATUS_ export_blob(std::vector<unsigned char> &v, ULONG cb, BYTE *out, ULONG *res)
{
    *res = (ULONG)v.size();
    if (!out) return ST_OK;
    if (cb < v.size()) return ST_BUFFER_TOO_SMALL;
    memcpy(out, v.data(), v.size());
    return ST_OK;
}
/* BCRYPT_ECCFULLPUBLIC_BLOB / ECCFULLPRIVATE_BLOB of an EC key (named or explicit curve) */
static NTSTATUS_ export_ecc_full(cng_akey *k, bool priv, std::vector<unsigned char> &v)
{
    OSSL_PARAM *prm = nullptr;
    if (EVP_PKEY_todata(k->pk, EVP_PKEY_KEY_PARAMETERS, &prm) != 1) { ERR_clear_error(); return ST_INTERNAL_ERROR; }
    EC_GROUP *g = EC_GROUP_new_from_params(prm, NULL, NULL);
    OSSL_PARAM_free(prm);
    if (!g) { ERR_clear_error(); return ST_INTERNAL_ERROR; }
    bn_guard p, a, b;
    p.b = BN_new(); a.b = BN_new(); b.b = BN_new();
    const BIGNUM *n = EC_GROUP_get0_order(g), *h = EC_GROUP_get0_cofactor(g);
    NTSTATUS_ st = ST_OK;
    if (!p.b || !a.b || !b.b || !n || !h || !EC_GROUP_get_curve(g, p.b, a.b, b.b, NULL) || EC_GROUP_get_field_type(g) != NID_X9_62_prime_field) st = ST_NOT_SUPPORTED;
    eccfull_hdr hd = { (k->kind == AK_ECDH ? (priv ? ECDH_PRIV_GENERIC : ECDH_PUB_GENERIC) : (priv ? ECDSA_PRIV_GENERIC : ECDSA_PUB_GENERIC)),
                       ECC_FULLKEY_V1, ECC_PRIME_SHORT_WEIERSTRASS, 0, 0, 0, 0, 0 };
    if (!st) {
        hd.cbfield = (ULONG)BN_num_bytes(p.b); hd.cborder = (ULONG)BN_num_bytes(n);
        hd.cbcofactor = std::max(1u, (unsigned)BN_num_bytes(h)); hd.cbseed = (ULONG)EC_GROUP_get_seed_len(g);
        const unsigned F = hd.cbfield;
        v.resize(sizeof hd);
        memcpy(v.data(), &hd, sizeof hd);
        auto put = [&](const BIGNUM *x, unsigned cb) { size_t o = v.size(); v.resize(o + cb); return BN_bn2binpad(x, v.data() + o, (int)cb) == (int)cb; };
        std::vector<unsigned char> gen(1 + 2 * F);
        bool ok = put(p.b, F) && put(a.b, F) && put(b.b, F) &&
                  EC_POINT_point2oct(g, EC_GROUP_get0_generator(g), POINT_CONVERSION_UNCOMPRESSED, gen.data(), gen.size(), NULL) == gen.size();
        if (ok) { v.insert(v.end(), gen.begin() + 1, gen.end()); ok = put(n, hd.cborder) && put(h, hd.cbcofactor); }
        if (ok && hd.cbseed) { const unsigned char *s = EC_GROUP_get0_seed(g); v.insert(v.end(), s, s + hd.cbseed); }
        if (ok) {
            size_t o = v.size(); v.resize(o + 2 * F);
            ok = bn_out(k->pk, OSSL_PKEY_PARAM_EC_PUB_X, v.data() + o, F) && bn_out(k->pk, OSSL_PKEY_PARAM_EC_PUB_Y, v.data() + o + F, F);
        }
        if (ok && priv) { size_t o = v.size(); v.resize(o + hd.cborder); ok = bn_out(k->pk, OSSL_PKEY_PARAM_PRIV_KEY, v.data() + o, hd.cborder); }
        if (!ok) { OPENSSL_cleanse(v.data(), v.size()); v.clear(); st = ST_INTERNAL_ERROR; }
    }
    EC_GROUP_free(g);
    ERR_clear_error();
    return st;
}
static NTSTATUS_ export_akey(cng_akey *k, const WCHAR *type, std::vector<unsigned char> &v)
{
    auto put32 = [&](ULONG x) { v.insert(v.end(), (unsigned char *)&x, (unsigned char *)&x + 4); };
    auto putbn = [&](const char *name, unsigned cb) { size_t o = v.size(); v.resize(o + cb); return bn_out(k->pk, name, v.data() + o, cb); };
    auto putle = [&](const char *name, unsigned cb) { size_t o = v.size(); v.resize(o + cb); if (!bn_out(k->pk, name, v.data() + o, cb)) return false; std::reverse(v.begin() + o, v.end()); return true; };
    bool generic_pub = blob_is(type, "PUBLICBLOB"), generic_priv = blob_is(type, "PRIVATEBLOB");
    switch (k->kind) {
    case AK_RSA: {
        if (blob_is(type, "CAPIPUBLICBLOB")) { v = cr::rsa_pubkeyblob(k->pk, 0xa400); return ST_OK; }
        if (blob_is(type, "CAPIPRIVATEBLOB")) { if (!k->priv) return ST_INVALID_PARAMETER; v = private_blob(k->pk, 0xa400); return v.empty() ? ST_INTERNAL_ERROR : ST_OK; }
        bool pub = blob_is(type, "RSAPUBLICBLOB") || generic_pub;
        bool priv = blob_is(type, "RSAPRIVATEBLOB") || generic_priv, full = blob_is(type, "RSAFULLPRIVATEBLOB");
        if (!pub && !priv && !full) return ST_NOT_SUPPORTED;
        if (!pub && !k->priv) return ST_INVALID_PARAMETER;
        unsigned cbe = bn_size(k->pk, OSSL_PKEY_PARAM_RSA_E), cbn = ec_bytes(k->bits);
        unsigned cbp = pub ? 0 : bn_size(k->pk, OSSL_PKEY_PARAM_RSA_FACTOR1), cbq = pub ? 0 : bn_size(k->pk, OSSL_PKEY_PARAM_RSA_FACTOR2);
        cbp = cbq = std::max(cbp, cbq);
        put32(pub ? RSA_PUB_MAGIC : priv ? RSA_PRIV_MAGIC : RSA_FULL_MAGIC); put32((ULONG)k->bits); put32(cbe); put32(cbn); put32(cbp); put32(cbq);
        bool ok = putbn(OSSL_PKEY_PARAM_RSA_E, cbe) && putbn(OSSL_PKEY_PARAM_RSA_N, cbn);
        if (!pub) ok = ok && putbn(OSSL_PKEY_PARAM_RSA_FACTOR1, cbp) && putbn(OSSL_PKEY_PARAM_RSA_FACTOR2, cbq);
        if (full) ok = ok && putbn(OSSL_PKEY_PARAM_RSA_EXPONENT1, cbp) && putbn(OSSL_PKEY_PARAM_RSA_EXPONENT2, cbq) &&
                       putbn(OSSL_PKEY_PARAM_RSA_COEFFICIENT1, cbp) && putbn(OSSL_PKEY_PARAM_RSA_D, cbn);
        return ok ? ST_OK : ST_INVALID_PARAMETER;
    }
    case AK_ECDH: case AK_ECDSA: {
        bool full_pub = blob_is(type, "ECCFULLPUBLICBLOB"), full_priv = blob_is(type, "ECCFULLPRIVATEBLOB");
        bool pub = blob_is(type, "ECCPUBLICBLOB") || generic_pub, priv = blob_is(type, "ECCPRIVATEBLOB") || generic_priv;
        if (!pub && !priv && !full_pub && !full_priv) return ST_NOT_SUPPORTED;
        if ((priv || full_priv) && !k->priv) return ST_INVALID_PARAMETER;
        int curve = k->curve >= 0 ? k->curve : curve_from_pkey(k->pk);   /* read-only: no write without the key lock */
        if (full_pub || full_priv) return curve == CURVE_25519 ? ST_NOT_SUPPORTED : export_ecc_full(k, full_priv, v);
        /* a key on explicit parameters of no named curve: the generic magic with the field size */
        if (curve < 0 && !EVP_PKEY_is_a(k->pk, "EC")) return ST_NOT_SUPPORTED;
        unsigned cb = curve >= 0 ? ec_bytes(curve_bits(curve)) : ec_bytes(k->bits);
        put32(ecc_magic(k->kind, curve >= 0 ? curve : 3, priv, k->generic || curve < 0)); put32(cb);
        if (curve == CURVE_25519) {
            unsigned char raw[32]; size_t l = 32;
            if (!EVP_PKEY_get_raw_public_key(k->pk, raw, &l) || l != 32) return ST_INTERNAL_ERROR;
            for (int i = 31; i >= 0; i--) v.push_back(raw[i]);
            v.insert(v.end(), 32, 0);
            if (priv) {
                l = 32;
                if (!EVP_PKEY_get_raw_private_key(k->pk, raw, &l) || l != 32) return ST_INTERNAL_ERROR;
                raw[0] &= 248; raw[31] &= 127; raw[31] |= 64;   /* the clamped scalar */
                for (int i = 31; i >= 0; i--) v.push_back(raw[i]);
                OPENSSL_cleanse(raw, sizeof raw);
            }
            return ST_OK;
        }
        bool ok = putbn(OSSL_PKEY_PARAM_EC_PUB_X, cb) && putbn(OSSL_PKEY_PARAM_EC_PUB_Y, cb);
        if (priv) ok = ok && putbn(OSSL_PKEY_PARAM_PRIV_KEY, cb);
        return ok ? ST_OK : ST_INVALID_PARAMETER;
    }
    case AK_DH: {
        bool pub = blob_is(type, "DHPUBLICBLOB") || generic_pub, priv = blob_is(type, "DHPRIVATEBLOB") || generic_priv;
        if (!pub && !priv) return ST_NOT_SUPPORTED;
        if (priv && !k->priv) return ST_INVALID_PARAMETER;
        unsigned cb = ec_bytes(k->bits);
        put32(priv ? DH_PRIV_MAGIC : DH_PUB_MAGIC); put32(cb);
        bool ok = putbn(OSSL_PKEY_PARAM_FFC_P, cb) && putbn(OSSL_PKEY_PARAM_FFC_G, cb) && putbn(OSSL_PKEY_PARAM_PUB_KEY, cb);
        if (priv) ok = ok && putbn(OSSL_PKEY_PARAM_PRIV_KEY, cb);
        return ok ? ST_OK : ST_INVALID_PARAMETER;
    }
    case AK_DSA: {
        unsigned cb = ec_bytes(k->bits), cq = q_bytes(k->pk);
        unsigned char seed[64]; size_t cseed = 0; int counter = -1;
        if (!EVP_PKEY_get_octet_string_param(k->pk, OSSL_PKEY_PARAM_FFC_SEED, seed, sizeof seed, &cseed)) cseed = 0;
        if (!cseed || !EVP_PKEY_get_int_param(k->pk, OSSL_PKEY_PARAM_FFC_PCOUNTER, &counter)) counter = -1;
        ERR_clear_error();
        if (blob_is(type, "V2CAPIDSAPUBLICBLOB") || blob_is(type, "V2CAPIDSAPRIVATEBLOB") || blob_is(type, "CAPIDSAPUBLICBLOB") || blob_is(type, "CAPIDSAPRIVATEBLOB")) {
            bool priv = blob_is(type, "V2CAPIDSAPRIVATEBLOB") || blob_is(type, "CAPIDSAPRIVATEBLOB");
            if (priv && !k->priv) return ST_INVALID_PARAMETER;
            if (k->bits > 1024 || cq != 20) return ST_NOT_SUPPORTED;
            v.push_back(priv ? 7 : 6); v.push_back(2); v.push_back(0); v.push_back(0);
            put32(0x2200 /* CALG_DSS_SIGN */); put32(priv ? 0x32535344 : 0x31535344); put32((ULONG)k->bits);
            bool ok = putle(OSSL_PKEY_PARAM_FFC_P, cb) && putle(OSSL_PKEY_PARAM_FFC_Q, 20) && putle(OSSL_PKEY_PARAM_FFC_G, cb) &&
                      (priv ? putle(OSSL_PKEY_PARAM_PRIV_KEY, 20) : putle(OSSL_PKEY_PARAM_PUB_KEY, cb));
            if (counter >= 0 && cseed == 20) { put32((ULONG)counter); for (int i = 19; i >= 0; i--) v.push_back(seed[i]); }
            else { put32(0xFFFFFFFF); v.insert(v.end(), 20, 0xFF); }
            return ok ? ST_OK : ST_INVALID_PARAMETER;
        }
        bool pub = blob_is(type, "DSAPUBLICBLOB") || generic_pub, priv = blob_is(type, "DSAPRIVATEBLOB") || generic_priv;
        if (!pub && !priv) return ST_NOT_SUPPORTED;
        if (priv && !k->priv) return ST_INVALID_PARAMETER;
        unsigned char cnt[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
        if (counter >= 0) { cnt[0] = (unsigned char)(counter >> 24); cnt[1] = (unsigned char)(counter >> 16); cnt[2] = (unsigned char)(counter >> 8); cnt[3] = (unsigned char)counter; }
        bool ok;
        if (k->bits <= 1024 && cq == 20) {
            put32(priv ? DSA_PRIV_MAGIC : DSA_PUB_MAGIC); put32(cb);
            v.insert(v.end(), cnt, cnt + 4);
            if (cseed == 20 && counter >= 0) v.insert(v.end(), seed, seed + 20); else v.insert(v.end(), 20, 0xFF);
            ok = putbn(OSSL_PKEY_PARAM_FFC_Q, 20);
        } else {
            put32(priv ? DSA_PRIV_V2 : DSA_PUB_V2); put32(cb); put32(cq >= 32 ? 1 /* SHA256 */ : 0); put32(1 /* DSA_FIPS186_3 */);
            if (!(cseed && counter >= 0)) cseed = cq;
            put32((ULONG)cseed); put32(cq);
            v.insert(v.end(), cnt, cnt + 4);
            if (counter >= 0) v.insert(v.end(), seed, seed + cseed); else v.insert(v.end(), cseed, 0xFF);
            ok = putbn(OSSL_PKEY_PARAM_FFC_Q, cq);
        }
        ok = ok && putbn(OSSL_PKEY_PARAM_FFC_P, cb) && putbn(OSSL_PKEY_PARAM_FFC_G, cb) && putbn(OSSL_PKEY_PARAM_PUB_KEY, cb);
        if (priv) ok = ok && putbn(OSSL_PKEY_PARAM_PRIV_KEY, cq);
        return ok ? ST_OK : ST_INVALID_PARAMETER;
    }
    }
    return ST_NOT_SUPPORTED;
}
/* AES key wrap (RFC 3394) for BCRYPT_AES_WRAP_KEY_BLOB */
static bool aes_wrap(cng_key *kek, bool wrap, const BYTE *in, size_t n, std::vector<unsigned char> &out)
{
    if (n > 0x7FFFFFFF) return false;   /* EVP takes int lengths */
    const char *name = kek->key.size() == 16 ? "AES-128-WRAP" : kek->key.size() == 24 ? "AES-192-WRAP" : "AES-256-WRAP";
    EVP_CIPHER *ci = cr::cipher_fetch(name);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    out.assign(n + 16, 0);
    int l = 0, l2 = 0;
    bool ok = ci && c && EVP_CipherInit_ex(c, ci, NULL, kek->key.data(), NULL, wrap) && EVP_CipherUpdate(c, out.data(), &l, in, (int)n) &&
              EVP_CipherFinal_ex(c, out.data() + l, &l2);
    EVP_CIPHER_CTX_free(c); EVP_CIPHER_free(ci);
    ERR_clear_error();
    out.resize(ok ? (size_t)(l + l2) : 0);
    return ok;
}
static WINAPI NTSTATUS_ tt_BCryptExportKey(void *key, void *export_key, const WCHAR *type, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    if (!type || !res || !tt_safe_cwcsnlen(type, 128, nullptr) || !tt_mem_writable(res, sizeof *res) ||
        (out && cb && !tt_mem_writable(out, cb)))
        return ST_INVALID_PARAMETER;
    std::vector<unsigned char> v;
    NTSTATUS_ st;
    ref<cng_akey> ak(akey_get(key));
    ref<cng_key> sk(ak ? nullptr : key_get(key));
    ref<cng_key> wk(export_key ? key_get(export_key) : nullptr);
    if (!ak && !sk) st = ST_INVALID_HANDLE;
    else if (export_key && !wk) st = ST_INVALID_HANDLE;
    else if (ak) st = !ak->finalized ? ST_INVALID_HANDLE : export_key ? ST_NOT_SUPPORTED : export_akey(ak.get(), type, v);
    else if (sk->d->cls != CLS_CIPHER) st = ST_NOT_SUPPORTED;
    else if (blob_is(type, "KeyDataBlob")) {   /* BCRYPT_KEY_DATA_BLOB_HEADER: 'KDBM', version 1, key length */
        if (export_key) st = ST_NOT_SUPPORTED;
        else {
            ULONG hdr[3] = { 0x4d42444b, 1, (ULONG)sk->key.size() };
            v.assign((unsigned char *)hdr, (unsigned char *)hdr + 12); v.insert(v.end(), sk->key.begin(), sk->key.end());
            st = ST_OK;
        }
    } else if (blob_is(type, "OpaqueKeyBlob")) {   /* only this implementation reads it back: magic, version, algorithm, mode, key */
        if (export_key) st = ST_NOT_SUPPORTED;
        else {
            ULONG hdr[5] = { 0x4b505454 /* "TTPK" */, 1, (ULONG)(sk->d - cng_algs), (ULONG)sk->mode, (ULONG)sk->key.size() };
            v.assign((unsigned char *)hdr, (unsigned char *)hdr + 20); v.insert(v.end(), sk->key.begin(), sk->key.end());
            st = ST_OK;
        }
    } else if (blob_is(type, "Rfc3565KeyWrapBlob")) {   /* BCRYPT_AES_WRAP_KEY_BLOB: the key wrapped with an AES key */
        if (!wk) st = ST_INVALID_PARAMETER;
        else if (wk->d->cipher != C_AES) st = ST_NOT_SUPPORTED;
        else if (sk->key.size() % 8 || sk->key.size() < 16) st = ST_INVALID_PARAMETER;
        else st = aes_wrap(wk.get(), true, sk->key.data(), sk->key.size(), v) ? ST_OK : ST_INTERNAL_ERROR;
    } else st = ST_NOT_SUPPORTED;
    if (!st) st = export_blob(v, cb, out, res);
    OPENSSL_cleanse(v.data(), v.size());
    if (tt_debug) {
        extern bool tt_trace_budget(unsigned *n, const char *what);
        static unsigned bc_exp_n[64];
        if (tt_trace_budget(&bc_exp_n[(unsigned)st % 64], "BCryptExportKey"))
            TT_TRACE("BCryptExportKey(%s, %s, %u) -> %#x (%u bytes)\n", ak ? ak->alg.c_str() : sk ? sk->d->name : "?", wstr8(type).c_str(), cb, (unsigned)st, res ? *res : 0);
    }
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptImportKey(void *alg, void *import_key, const WCHAR *type, void **out, BYTE *obj, ULONG cbobj, BYTE *in, ULONG cbin, ULONG flags)
{
    ref<cng_alg> held(small_handle(alg) ? nullptr : alg_get(alg));
    cng_alg *a = small_handle(alg) ? pseudo_alg((uintptr_t)alg) : held.get();
    if (!a) return ST_INVALID_HANDLE;
    /* Win11 26100: a provider without symmetric keys (a hash); shortcut: RSA/ECC handles assumed the same (unprobed), probe them in a Win11 sweep */
    if (a->d->cls != CLS_CIPHER) return ST_NOT_SUPPORTED;
    ref<cng_key> wk(import_key ? key_get(import_key) : nullptr);
    if (import_key && !wk) return ST_INVALID_HANDLE;
    if (!out || !in || !type || !tt_mem_writable(out, sizeof *out) ||
        !tt_safe_cwcsnlen(type, 128, nullptr) || (cbin && !tt_mem_readable(in, cbin)))
        return ST_INVALID_PARAMETER;
    std::vector<unsigned char> secret;
    if (blob_is(type, "KeyDataBlob")) {
        if (wk) return ST_NOT_SUPPORTED;
        ULONG hdr[3];
        if (cbin < 12) return ST_INVALID_PARAMETER;
        memcpy(hdr, in, 12);
        if (hdr[0] != 0x4d42444b) return ST_INVALID_PARAMETER;
        if (hdr[1] != 1) return ST_NOT_SUPPORTED;
        if (hdr[2] > cbin - 12) return ST_INVALID_PARAMETER;
        return generate_sym(a, out, obj, cbobj, in + 12, hdr[2], flags);
    }
    if (blob_is(type, "OpaqueKeyBlob")) {
        if (wk) return ST_NOT_SUPPORTED;
        ULONG hdr[5];
        if (cbin < 20) return ST_INVALID_PARAMETER;
        memcpy(hdr, in, 20);
        if (hdr[0] != 0x4b505454 || hdr[1] != 1 || hdr[2] >= N_ALGS || &cng_algs[hdr[2]] != a->d || hdr[4] != cbin - 20) return ST_INVALID_PARAMETER;
        return generate_sym(a, out, obj, cbobj, in + 20, hdr[4], flags, hdr[3] <= MODE_GCM && (a->d->modes & MB(hdr[3])) ? (int)hdr[3] : -1);
    }
    if (blob_is(type, "Rfc3565KeyWrapBlob")) {
        if (!wk) return ST_INVALID_PARAMETER;
        if (wk->d->cipher != C_AES) return ST_NOT_SUPPORTED;
        if (cbin < 24 || cbin % 8) return ST_INVALID_PARAMETER;
        if (!aes_wrap(wk.get(), false, in, cbin, secret)) return ST_INVALID_PARAMETER;
        NTSTATUS_ st = generate_sym(a, out, obj, cbobj, secret.data(), (ULONG)secret.size(), flags);
        OPENSSL_cleanse(secret.data(), secret.size());
        return st;
    }
    return ST_NOT_SUPPORTED;
}
static WINAPI NTSTATUS_ tt_BCryptDuplicateKey(void *key, void **out, BYTE *obj, ULONG cbobj, ULONG flags)
{
    if (ref<cng_key> k{ key_get(key) }) {
        if (!out || !tt_mem_writable(out, sizeof *out)) return ST_INVALID_PARAMETER;   /* dwFlags is reserved */
        if (obj && cbobj < k->d->object_len) return ST_BUFFER_TOO_SMALL;
        obj_lock l(k.get());
        cng_key *n = sym_key_new(k->alg, k->key.data(), (ULONG)k->key.size());
        if (!n) return ST_NO_MEMORY;
        n->mode = k->mode; n->msg_block = k->msg_block; n->eff_bits = k->eff_bits; memcpy(n->vec, k->vec, sizeof n->vec);
        n->hkdf_hash = k->hkdf_hash; n->hkdf_final = k->hkdf_final; n->prk = k->prk;
        memcpy(n->S, k->S, sizeof n->S); n->si = k->si; n->sj = k->sj; n->rc4_ready = k->rc4_ready;
        /* chained authenticated messages go on in the copy too (bug: the duplicate dropped them) */
        for (auto *c : k->chains) {
            auth_chain *d = chain_clone(c);
            if (!d) { obj_put(n); return ST_NO_MEMORY; }
            n->chains.push_back(d);
        }
        publish(n, MAGIC_KEY);
        *out = n;
        return ST_OK;
    }
    ref<cng_akey> a(akey_get(key));
    if (!a) return ST_INVALID_HANDLE;
    return ST_NOT_SUPPORTED;   /* Win11 26100 BCryptDuplicateKey supports symmetric keys only */
}
/* BCryptDestroyKey: drops the handle; calls running on the key finish first */
static WINAPI NTSTATUS_ tt_BCryptDestroyKey(void *k)
{
    if (obj_destroy<cng_key>(k, MAGIC_KEY) || obj_destroy<cng_akey>(k, MAGIC_AKEY)) return ST_OK;
    return ST_INVALID_HANDLE;
}

/* ---- secret agreement and BCryptDeriveKey */
static WINAPI NTSTATUS_ tt_BCryptSecretAgreement(void *priv, void *pub, void **out, ULONG flags)
{
    ref<cng_akey> a(akey_get(priv)), b(akey_get(pub));
    NTSTATUS_ st = ST_OK;
    if (!a || !b || !a->finalized || !b->finalized) st = ST_INVALID_HANDLE;
    else if (!out || flags || !tt_mem_writable(out, sizeof *out)) st = ST_INVALID_PARAMETER;
    else if ((a->kind != AK_ECDH && a->kind != AK_DH) || a->kind != b->kind || !a->priv) st = ST_INVALID_PARAMETER;
    else if (a->kind == AK_ECDH && a->curve != b->curve && curve_from_pkey(a->pk) != curve_from_pkey(b->pk)) st = ST_INVALID_PARAMETER;
    else if (a->kind == AK_DH && a->bits != b->bits) st = ST_INVALID_PARAMETER;
    else {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, a->pk, NULL);
        size_t n = 0;
        cng_secret *s = new (std::nothrow) cng_secret();
        if (!s) {
            EVP_PKEY_CTX_free(c);
            st = ST_NO_MEMORY;
        } else {
            bool ok = c && EVP_PKEY_derive_init(c) > 0;
            if (ok && a->kind == AK_DH) {   /* the same group: p and g (a named group's q is not in Windows' blobs) */
                BIGNUM *p1 = NULL, *p2 = NULL, *g1 = NULL, *g2 = NULL;
                ok = EVP_PKEY_get_bn_param(a->pk, OSSL_PKEY_PARAM_FFC_P, &p1) && EVP_PKEY_get_bn_param(b->pk, OSSL_PKEY_PARAM_FFC_P, &p2) &&
                     EVP_PKEY_get_bn_param(a->pk, OSSL_PKEY_PARAM_FFC_G, &g1) && EVP_PKEY_get_bn_param(b->pk, OSSL_PKEY_PARAM_FFC_G, &g2) &&
                     !BN_cmp(p1, p2) && !BN_cmp(g1, g2);
                BN_free(p1); BN_free(p2); BN_free(g1); BN_free(g2);
                ok = ok && EVP_PKEY_derive_set_peer_ex(c, b->pk, 0) > 0;
            } else ok = ok && EVP_PKEY_derive_set_peer(c, b->pk) > 0;
            if (ok && a->kind == AK_DH) EVP_PKEY_CTX_set_dh_pad(c, 1);   /* Z keeps the length of p */
            ok = ok && EVP_PKEY_derive(c, NULL, &n) > 0;
            if (ok) { s->z.resize(n); ok = EVP_PKEY_derive(c, s->z.data(), &n) > 0; s->z.resize(n); }
            EVP_PKEY_CTX_free(c);
            ERR_clear_error();
            /* curve25519's shared secret is little-endian; the KDFs take Z big-endian as for the other curves */
            if (ok && a->curve == CURVE_25519) std::reverse(s->z.begin(), s->z.end());
            if (!ok) { obj_put(s); st = ST_INVALID_PARAMETER; }
            else { publish(s, MAGIC_SECRET); *out = s; }
        }
    }
    if (tt_debug) {
        extern bool tt_trace_budget(unsigned *n, const char *what);
        static unsigned bc_sec_n[64];
        if (tt_trace_budget(&bc_sec_n[(unsigned)st % 64], "BCryptSecretAgreement"))
            TT_TRACE("BCryptSecretAgreement(%s, %s) -> %#x\n", a ? a->alg.c_str() : "?", b ? b->alg.c_str() : "?", (unsigned)st);
    }
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptDestroySecret(void *h) { return obj_destroy<cng_secret>(h, MAGIC_SECRET) ? ST_OK : ST_INVALID_HANDLE; }
/* BCryptDeriveKey: Z is the big-endian shared value for the hash KDFs; TRUNCATE (BCRYPT_KDF_RAW_SECRET)
 * returns it little-endian, as Windows does */
static NTSTATUS_ derive(cng_secret *s, const WCHAR *kdf, const bc_buffer_desc *params, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    if (!res) return ST_INVALID_PARAMETER;   /* flags: KDF_USE_SECRET_AS_HMAC_KEY_FLAG, others have no meaning */
    kdf_params k;
    if (wieq(kdf, "TRUNCATE")) {   /* parameters are ignored */
        std::vector<unsigned char> r(s->z.rbegin(), s->z.rend());
        if (!out) { *res = (ULONG)r.size(); return ST_OK; }
        ULONG n = std::min(cb, (ULONG)r.size());
        memcpy(out, r.data(), n); *res = n;
        OPENSSL_cleanse(r.data(), r.size());
        return ST_OK;
    }
    if (NTSTATUS_ st = kdf_parse(params, &k)) return st;
    const BYTE *z = s->z.data(); size_t cz = s->z.size();
    if (wieq(kdf, "HASH") || wieq(kdf, "HMAC")) {
        bool hmac = wieq(kdf, "HMAC");
        int h = k.hash_set ? k.hash : H_SHA1;
        ULONG dl = hash_size(h);
        if (!out) { *res = dl; return ST_OK; }
        unsigned char v[64];
        /* KDF_USE_SECRET_AS_HMAC_KEY_FLAG: the secret is the HMAC key as well */
        if (hmac && (flags & 1) && k.hmac_key_set) return ST_INVALID_PARAMETER;
        bool ok = hmac ? hmac_once(h, (flags & 1) ? z : k.hmac_key.data(), (flags & 1) ? cz : k.hmac_key.size(),
                                   { { k.prepend.data(), k.prepend.size() }, { z, cz }, { k.append.data(), k.append.size() } }, v)
                       : digest_once(h, { { k.prepend.data(), k.prepend.size() }, { z, cz }, { k.append.data(), k.append.size() } }, v);
        if (!ok) return ST_INTERNAL_ERROR;
        ULONG n = std::min(cb, dl);
        memcpy(out, v, n); *res = n;
        OPENSSL_cleanse(v, sizeof v);
        return ST_OK;
    }
    if (wieq(kdf, "TLS_PRF")) {
        if (k.seed.size() != 64 || k.label.empty()) return ST_INVALID_PARAMETER;
        const char *dig;
        switch (k.proto) {
        case 0x0301: case 0x0302: case 0xFEFF: dig = "MD5-SHA1"; break;   /* TLS 1.0, 1.1, DTLS 1.0 */
        case 0x0303: case 0xFEFD: { int h = k.hash_set ? k.hash : H_SHA256; if (h != H_SHA256 && h != H_SHA384 && h != H_SHA512) return ST_NOT_SUPPORTED; dig = ossl_md_name(h); break; }
        default: return ST_NOT_SUPPORTED;
        }
        if (!out) return ST_INVALID_PARAMETER;   /* the caller chooses the length */
        if (!tls_prf(dig, z, cz, k.label, k.seed, out, cb)) return ST_INTERNAL_ERROR;
        *res = cb;
        return ST_OK;
    }
    if (wieq(kdf, "SP800_56A_CONCAT")) {
        int h = k.hash_set ? k.hash : H_SHA1;
        if (!out) return ST_INVALID_PARAMETER;   /* the caller chooses the length */
        if (!k.seen[KDF_ALGORITHMID] || !k.seen[KDF_PARTYUINFO] || !k.seen[KDF_PARTYVINFO]) return ST_INVALID_PARAMETER;
        if (!sp80056a(h, z, cz, k.other, out, cb)) return ST_INTERNAL_ERROR;
        *res = cb;
        return ST_OK;
    }
    if (wieq(kdf, "SP800_108_CTR_HMAC")) {
        int h = k.hash_set ? k.hash : H_SHA256;
        if (!out) return ST_INVALID_PARAMETER;
        if (!sp800108(h, z, cz, k.label, k.context, out, cb)) return ST_INTERNAL_ERROR;
        *res = cb;
        return ST_OK;
    }
    if (wieq(kdf, "HKDF")) {
        int h = k.hash_set ? k.hash : H_SHA256;
        if (!out) return ST_INVALID_PARAMETER;
        std::vector<unsigned char> prk;
        bool ok = hkdf_extract(h, k.salt, z, cz, prk) && hkdf_expand(h, prk, k.info, out, cb);
        OPENSSL_cleanse(prk.data(), prk.size());
        if (!ok) return ST_INVALID_PARAMETER;
        *res = cb;
        return ST_OK;
    }
    return ST_NOT_SUPPORTED;
}
static WINAPI NTSTATUS_ tt_BCryptDeriveKey(void *secret, const WCHAR *kdf, void *params, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    if (!kdf || !res || !tt_safe_cwcsnlen(kdf, 128, nullptr) || !tt_mem_writable(res, sizeof *res) ||
        (out && cb && !tt_mem_writable(out, cb)))
        return ST_INVALID_PARAMETER;
    ref<cng_secret> s(obj_get<cng_secret>(secret, MAGIC_SECRET));
    NTSTATUS_ st = !s ? ST_INVALID_HANDLE : derive(s.get(), kdf, (const bc_buffer_desc *)params, out, cb, res, flags);
    if (__builtin_expect(tt_debug, 0)) {   /* the parameter list: buffer types and sizes, the hash name; no key material */
        std::string pl;
        const bc_buffer_desc *d = (const bc_buffer_desc *)params;
        bc_buffer_desc ds{};
        if (d && tt_peek_copy(&ds, d, sizeof ds) && ds.pBuffers && ds.cBuffers) {
            ULONG cnt = ds.cBuffers < 16u ? ds.cBuffers : 16u;
            bc_buffer xb[16];
            if (tt_peek_copy(xb, ds.pBuffers, (size_t)cnt * sizeof(bc_buffer))) {
                for (ULONG i = 0; i < cnt; i++) {
                    char b[96];
                    const bc_buffer &x = xb[i];
                    size_t wlen = 0;
                    WCHAR wtmp[65] = {};
                    if (x.BufferType == KDF_HASH_ALGORITHM && x.pvBuffer &&
                        tt_safe_cwcsnlen((const WCHAR *)x.pvBuffer, 64, &wlen) &&
                        tt_peek_copy(wtmp, x.pvBuffer, wlen * sizeof(WCHAR)))
                        snprintf(b, sizeof b, " [hash %s]", wstr8(wtmp).c_str());
                    else
                        snprintf(b, sizeof b, " [type %u, %u bytes]", x.BufferType, x.cbBuffer);
                    pl += b;
                }
            }
        }
        TT_TRACE("BCryptDeriveKey(%s,%s flags %#x, %u) -> %#x (%u bytes)\n", wstr8(kdf).c_str(), pl.c_str(), flags, cb, (unsigned)st, *res);
    }
    return st;
}

/* ---- BCryptKeyDerivation on a key of a KDF provider */
static NTSTATUS_ key_derivation(cng_key *k, const kdf_params &p, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    if (!res) return ST_INVALID_PARAMETER;
    (void)flags;   /* reserved */
    if (!out || !cb) return ST_INVALID_PARAMETER;   /* the caller chooses the length */
    std::vector<BYTE> key_snap, prk_snap;
    int kdf_kind = 0, hkdf_hash = 0;
    bool hkdf_final = false;
    {
        obj_lock l(k);
        kdf_kind = k->d->kdf;
        key_snap = k->key;
        hkdf_final = k->hkdf_final;
        hkdf_hash = k->hkdf_hash;
        if (kdf_kind == K_HKDF) prk_snap = k->prk;
    }
    struct KeyCleanse {
        std::vector<BYTE> &a, &b;
        ~KeyCleanse() {
            if (!a.empty()) OPENSSL_cleanse(a.data(), a.size());
            if (!b.empty()) OPENSSL_cleanse(b.data(), b.size());
        }
    } cleanse{ key_snap, prk_snap };
    const BYTE *key = key_snap.data(); size_t ck = key_snap.size();
    bool ok;
    switch (kdf_kind) {
    case K_PBKDF2:
        if (!p.hash_set || !p.iter_set || !p.iter) return ST_INVALID_PARAMETER;
        ok = pbkdf2(p.hash, key, ck, p.salt.data(), p.salt.size(), p.iter, out, cb);
        break;
    case K_CAPI: {
        if (!p.hash_set) return ST_INVALID_PARAMETER;
        unsigned char hv[64];
        ok = digest_once(p.hash, { { key, ck } }, hv) && capi_kdf(p.hash, hv, hash_size(p.hash), out, cb);
        if (!ok && cb > 2 * hash_size(p.hash)) return ST_INVALID_PARAMETER;
        OPENSSL_cleanse(hv, sizeof hv);
        break;
    }
    case K_SP800108:
        if (!p.hash_set) return ST_INVALID_PARAMETER;
        ok = sp800108(p.hash, key, ck, p.label, p.context, out, cb);
        break;
    case K_SP80056A:
        if (!p.hash_set || !p.seen[KDF_ALGORITHMID] || !p.seen[KDF_PARTYUINFO] || !p.seen[KDF_PARTYVINFO]) return ST_INVALID_PARAMETER;
        ok = sp80056a(p.hash, key, ck, p.other, out, cb);
        break;
    case K_TLS11: case K_TLS12: {
        if (p.seed.empty()) return ST_INVALID_PARAMETER;   /* the label is optional */
        const char *dig = "MD5-SHA1";
        if (kdf_kind == K_TLS12) {
            if (!p.hash_set) return ST_INVALID_PARAMETER;
            if (!(dig = ossl_md_name(p.hash))) return ST_NOT_SUPPORTED;
        }
        ok = tls_prf(dig, key, ck, p.label, p.seed, out, cb);
        break;
    }
    case K_HKDF:
        if (!hkdf_final || !hkdf_hash) return ST_INVALID_PARAMETER;   /* BCRYPT_HKDF_SALT_AND_FINALIZE / PRK_AND_FINALIZE first */
        ok = hkdf_expand(hkdf_hash, prk_snap, p.info, out, cb);
        if (!ok) return ST_INVALID_PARAMETER;
        break;
    default: return ST_INVALID_HANDLE;
    }
    if (!ok) return ST_INTERNAL_ERROR;
    *res = cb;
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptKeyDerivation(void *key, void *params, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    if (!out || !cb || !res || !tt_mem_writable(out, cb) || !tt_mem_writable(res, sizeof *res)) return ST_INVALID_PARAMETER;
    ref<cng_key> k(key_get(key));
    NTSTATUS_ st;
    if (!k || k->d->cls != CLS_KDF) st = ST_INVALID_HANDLE;
    else {
        kdf_params p;
        st = kdf_parse((const bc_buffer_desc *)params, &p);
        if (!st) st = key_derivation(k.get(), p, out, cb, res, flags);
    }
    if (__builtin_expect(tt_debug, 0)) TT_TRACE("BCryptKeyDerivation(%s, %u) -> %#x\n", k ? k->d->name : "?", cb, (unsigned)st);
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptDeriveKeyPBKDF2(void *prf, BYTE *pw, ULONG cbpw, BYTE *salt, ULONG cbsalt, ULONGLONG iter, BYTE *out, ULONG cbout, ULONG flags)
{
    /* dwFlags is reserved (must be 0); an empty output is invalid too */
    if (!out || !cbout || !iter || flags || (cbpw && !pw) || (cbsalt && !salt) ||
        !tt_mem_writable(out, cbout) || (cbpw && !tt_mem_readable(pw, cbpw)) ||
        (cbsalt && !tt_mem_readable(salt, cbsalt)))
        return ST_INVALID_PARAMETER;
    ref<cng_alg> held(small_handle(prf) ? nullptr : alg_get(prf));
    cng_alg *a = small_handle(prf) ? pseudo_alg((uintptr_t)prf) : held.get();
    if (!a || a->d->cls != CLS_HASH || !a->hmac) return ST_INVALID_HANDLE;
    return pbkdf2(a->d->hash, pw, cbpw, salt, cbsalt, iter, out, cbout) ? ST_OK : ST_INVALID_PARAMETER;
}
/* BCryptDeriveKeyCapi: CryptDeriveKey's key from a finished hash value */
static WINAPI NTSTATUS_ tt_BCryptDeriveKeyCapi(void *hash, void *target, BYTE *out, ULONG cb, ULONG flags)
{
    if (!out || !cb || flags || !tt_mem_writable(out, cb)) return ST_INVALID_PARAMETER;   /* dwFlags is reserved */
    ref<cng_hash> h(hash_get(hash));
    if (!h) return ST_INVALID_HANDLE;
    if (h->hmac || h->d->hash > H_SHA512) return ST_INVALID_PARAMETER;
    ref<cng_alg> held(target && !small_handle(target) ? alg_get(target) : nullptr);
    cng_alg *t = !target ? nullptr : small_handle(target) ? pseudo_alg((uintptr_t)target) : held.get();
    if (target && (!t || t->d->cls != CLS_CIPHER)) return ST_INVALID_HANDLE;
    unsigned hl = h->size();
    if (cb > 2 * hl) return ST_INVALID_PARAMETER;
    unsigned char hv[64];
    obj_lock l(h.get());
    if (h->done) return ST_INVALID_HANDLE;   /* a finished single-use hash has no value left */
    if (!h->dg.final(hv)) return ST_INTERNAL_ERROR;
    h->done = h->spent = true;   /* Windows: the handle is good for nothing but BCryptDestroyHash now */
    bool ok = capi_kdf(h->d->hash, hv, hl, out, cb);
    OPENSSL_cleanse(hv, sizeof hv);
    if (ok && t && (t->d->cipher == C_DES || t->d->cipher == C_3DES || t->d->cipher == C_3DES_112 || t->d->cipher == C_DESX))
        for (ULONG i = 0; i < cb; i++) { unsigned char v = out[i] & 0xFE; out[i] = v | !(__builtin_popcount(v) & 1); }   /* odd parity */
    return ok ? ST_OK : ST_INTERNAL_ERROR;
}

/* ---- signatures */
struct pkcs1_info { const WCHAR *alg; };
struct pss_info { const WCHAR *alg; ULONG salt; };
struct oaep_info { const WCHAR *alg; BYTE *label; ULONG cblabel; };
enum { PAD_NONE = 1, PAD_PKCS1 = 2, PAD_OAEP = 4, PAD_PSS = 8 };
/* an EVP_PKEY_CTX set up for an RSA signature (ECDSA and DSA take the hash as it is) */
static NTSTATUS_ sig_ctx(cng_akey *k, void *pad, ULONG cbhash, ULONG flags, EVP_PKEY_CTX *c)
{
    if (k->kind != AK_RSA) {   /* ECDSA/DSA ignore padding, but a given hash algorithm must fit the hash */
        if (pad && (flags & (PAD_PKCS1 | PAD_PSS))) {
            if (!tt_mem_readable(pad, sizeof(pkcs1_info))) return ST_INVALID_PARAMETER;
            const WCHAR *alg = ((pkcs1_info *)pad)->alg;
            if (alg) {
                if (!tt_safe_cwcsnlen(alg, 128, nullptr)) return ST_INVALID_PARAMETER;
                const EVP_MD *md = md_of(hash_from_wname(alg));
                if (md && cbhash != (ULONG)EVP_MD_get_size(md)) return ST_INVALID_PARAMETER;
            }
        }
        return ST_OK;
    }
    if (flags & PAD_PSS) {
        pss_info *pi = (pss_info *)pad;
        if (!pi || !tt_mem_readable(pi, sizeof(pss_info)) || !pi->alg || !tt_safe_cwcsnlen(pi->alg, 128, nullptr)) return ST_INVALID_PARAMETER;
        int h = hash_from_wname(pi->alg);
        const EVP_MD *md = md_of(h);
        if (!md) return ST_NOT_SUPPORTED;
        if (cbhash != (ULONG)EVP_MD_get_size(md)) return ST_INVALID_PARAMETER;
        if (pi->salt > (ULONG)ec_bytes(k->bits)) return ST_INVALID_PARAMETER;
        return EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PSS_PADDING) > 0 && EVP_PKEY_CTX_set_signature_md(c, md) > 0 &&
               EVP_PKEY_CTX_set_rsa_mgf1_md(c, md) > 0 && EVP_PKEY_CTX_set_rsa_pss_saltlen(c, (int)pi->salt) > 0 ? ST_OK : ST_INVALID_PARAMETER;
    }
    if (flags & PAD_PKCS1) {
        pkcs1_info *pi = (pkcs1_info *)pad;
        if (!pi || !tt_mem_readable(pi, sizeof(pkcs1_info))) return ST_INVALID_PARAMETER;
        if (EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING) <= 0) return ST_INVALID_PARAMETER;
        if (pi->alg) {   /* without an algorithm the hash is padded as it is, with no DigestInfo */
            if (!tt_safe_cwcsnlen(pi->alg, 128, nullptr)) return ST_INVALID_PARAMETER;
            const EVP_MD *md = md_of(hash_from_wname(pi->alg));
            if (!md) return ST_NOT_SUPPORTED;
            if (cbhash != (ULONG)EVP_MD_get_size(md)) return ST_INVALID_PARAMETER;
            if (EVP_PKEY_CTX_set_signature_md(c, md) <= 0) return ST_INVALID_PARAMETER;
        }
        return ST_OK;
    }
    return ST_INVALID_PARAMETER;
}
static ULONG sig_len(cng_akey *k)
{
    switch (k->kind) {
    case AK_RSA: return ec_bytes(k->bits);
    case AK_ECDSA: { int c = k->curve >= 0 ? k->curve : curve_from_pkey(k->pk); return 2 * ec_bytes(c >= 0 ? curve_bits(c) : k->bits); }
    case AK_DSA: return 2 * q_bytes(k->pk);
    }
    return 0;
}
static WINAPI NTSTATUS_ tt_BCryptSignHash(void *key, void *pad, BYTE *in, ULONG cbin, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    if (!res || !tt_mem_writable(res, sizeof *res)) return ST_INVALID_PARAMETER;
    ref<cng_akey> k(akey_get(key));
    NTSTATUS_ st = ST_OK;
    if (!k) st = ST_INVALID_HANDLE;
    else if (k->kind == AK_ECDH || k->kind == AK_DH) st = ST_NOT_SUPPORTED;
    else if (!k->finalized) st = ST_INVALID_PARAMETER;   /* signing with a key pair not finalized yet (Windows 11) */
    else if (k->kind == AK_ECDSA && !cbin) st = ST_INVALID_PARAMETER;   /* an empty hash, even for the size query (Win11) */
    else {
        ULONG need = sig_len(k.get());
        *res = need;
        if (!out) return ST_OK;
        if (!in || !k->priv || (cbin && !tt_mem_readable(in, cbin))) return ST_INVALID_PARAMETER;
        if (cb < need) return ST_BUFFER_TOO_SMALL;
        if (need && !tt_mem_writable(out, need)) return ST_INVALID_PARAMETER;
        if (k->kind == AK_DSA && cbin > q_bytes(k->pk) && q_bytes(k->pk) == 20) return ST_INVALID_PARAMETER;   /* FIPS 186-2: a SHA-1 hash */
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k->pk, NULL);
        if (!c || EVP_PKEY_sign_init(c) <= 0) st = ST_INVALID_PARAMETER;
        else st = sig_ctx(k.get(), pad, cbin, flags, c);
        std::vector<unsigned char> sig;
        size_t sl = 0;
        if (!st && (EVP_PKEY_sign(c, NULL, &sl, in, cbin) <= 0 || (sig.resize(sl), EVP_PKEY_sign(c, sig.data(), &sl, in, cbin) <= 0))) st = ST_INVALID_PARAMETER;
        EVP_PKEY_CTX_free(c);
        ERR_clear_error();
        if (!st && k->kind == AK_RSA) { memset(out, 0, need); memcpy(out + need - sl, sig.data(), sl); }
        else if (!st) {   /* DER (ECDSA-Sig-Value / Dss-Sig-Value: the same SEQUENCE of two INTEGERs) to r || s */
            const unsigned char *p = sig.data();
            ECDSA_SIG *es = d2i_ECDSA_SIG(NULL, &p, (long)sl);
            unsigned h = need / 2;
            if (!es || BN_bn2binpad(ECDSA_SIG_get0_r(es), out, (int)h) != (int)h || BN_bn2binpad(ECDSA_SIG_get0_s(es), out + h, (int)h) != (int)h) st = ST_INVALID_PARAMETER;
            ECDSA_SIG_free(es);
        }
    }
    if (tt_debug) TT_TRACE("BCryptSignHash(%s, %u bytes, flags %#x) -> %#x\n", k ? k->alg.c_str() : "?", cbin, flags, (unsigned)st);
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptVerifySignature(void *key, void *pad, BYTE *hash, ULONG cbhash, BYTE *sig, ULONG cbsig, ULONG flags)
{
    ref<cng_akey> k(akey_get(key));
    NTSTATUS_ st = ST_OK;
    if (!k) st = ST_INVALID_HANDLE;
    else if (k->kind == AK_ECDH || k->kind == AK_DH) st = ST_NOT_SUPPORTED;
    else if (!k->finalized) st = ST_INVALID_HANDLE;
    else if (!hash || !sig || (cbhash && !tt_mem_readable(hash, cbhash))) st = ST_INVALID_PARAMETER;
    else {
        std::vector<unsigned char> der;
        if (k->kind == AK_ECDSA || k->kind == AK_DSA) {
            unsigned h = sig_len(k.get()) / 2;
            if (cbsig != 2 * h) st = ST_INVALID_SIGNATURE;
            else if (cbsig && !tt_mem_readable(sig, cbsig)) st = ST_INVALID_PARAMETER;
            else {
                ECDSA_SIG *es = ECDSA_SIG_new();
                BIGNUM *r = BN_bin2bn(sig, (int)h, NULL), *s = BN_bin2bn(sig + h, (int)h, NULL);
                if (!es || !r || !s || !ECDSA_SIG_set0(es, r, s)) { BN_free(r); BN_free(s); st = ST_NO_MEMORY; }
                else { int l = i2d_ECDSA_SIG(es, NULL); der.resize(l > 0 ? l : 0); unsigned char *p = der.data(); i2d_ECDSA_SIG(es, &p); }
                ECDSA_SIG_free(es);
            }
        } else {
            if (cbsig > 16384) st = ST_INVALID_SIGNATURE;
            else if (cbsig && !tt_mem_readable(sig, cbsig)) st = ST_INVALID_PARAMETER;
            else der.assign(sig, sig + cbsig);
        }
        EVP_PKEY_CTX *c = st ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, k->pk, NULL);
        if (!st && (!c || EVP_PKEY_verify_init(c) <= 0)) st = ST_INVALID_PARAMETER;
        if (!st) st = sig_ctx(k.get(), pad, cbhash, flags, c);
        if (!st && EVP_PKEY_verify(c, der.data(), der.size(), hash, cbhash) != 1) st = ST_INVALID_SIGNATURE;
        EVP_PKEY_CTX_free(c);
        ERR_clear_error();
    }
    if (tt_debug) TT_TRACE("BCryptVerifySignature(%s, %u-byte hash, %u-byte signature) -> %#x\n", k ? k->alg.c_str() : "?", cbhash, cbsig, (unsigned)st);
    return st;
}
/* RSA encryption: the size first (a short buffer reports it); OAEP requires BCRYPT_OAEP_PADDING_INFO
 * when encrypting/decrypting into a buffer (Windows 10+: size query with NULL padding info still succeeds) */
static NTSTATUS_ rsa_crypt(cng_akey *k, bool enc, BYTE *in, ULONG cbin, void *pad, BYTE *out, ULONG cbout, ULONG *res, ULONG flags)
{
    if (k->kind != AK_RSA || k->alg == "RSA_SIGN") return ST_NOT_SUPPORTED;
    if (!k->finalized) return ST_INVALID_HANDLE;
    if (!res || !tt_mem_writable(res, sizeof *res)) return ST_INVALID_PARAMETER;
    ULONG mod = ec_bytes(k->bits);
    int padding = !flags || flags == PAD_NONE ? RSA_NO_PADDING : flags == PAD_PKCS1 ? RSA_PKCS1_PADDING : flags == PAD_OAEP ? RSA_PKCS1_OAEP_PADDING : -1;
    if (padding < 0) return ST_INVALID_PARAMETER;
    oaep_info *oi = (oaep_info *)pad;
    if (enc) {
        if (padding == RSA_NO_PADDING && cbin != mod) return ST_INVALID_PARAMETER;
        if (cbin && (!in || !tt_mem_readable(in, cbin))) return ST_INVALID_PARAMETER;
        *res = mod;
        if (!out) return ST_OK;
        if (cbout < mod) return ST_BUFFER_TOO_SMALL;
        if (!tt_mem_writable(out, mod)) return ST_INVALID_PARAMETER;
    } else {
        if (!k->priv || cbin < mod || !in || !tt_mem_readable(in, mod)) return ST_INVALID_PARAMETER;
        cbin = mod;   /* Windows reads the modulus size */
        if (padding == RSA_PKCS1_OAEP_PADDING && !oi) return ST_INVALID_PARAMETER;
        if (padding == RSA_NO_PADDING) {
            *res = mod;
            if (!out) return ST_OK;
            if (cbout < mod) return ST_BUFFER_TOO_SMALL;
            if (!tt_mem_writable(out, mod)) return ST_INVALID_PARAMETER;
        }
    }
    if (padding == RSA_PKCS1_OAEP_PADDING && oi) {
        if (!tt_mem_readable(oi, sizeof(oaep_info))) return ST_INVALID_PARAMETER;
        if (oi->alg && !tt_safe_cwcsnlen(oi->alg, 128, nullptr)) return ST_INVALID_PARAMETER;
        if (oi->cblabel && (!oi->label || !tt_mem_readable(oi->label, oi->cblabel))) return ST_INVALID_PARAMETER;
    }
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k->pk, NULL);
    NTSTATUS_ st = c && (enc ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c)) > 0 && EVP_PKEY_CTX_set_rsa_padding(c, padding) > 0 ? ST_OK : ST_INVALID_PARAMETER;
    if (!st && padding == RSA_PKCS1_PADDING && !enc) EVP_PKEY_CTX_ctrl_str(c, "rsa_pkcs1_implicit_rejection", "0");   /* report failures, as Windows */
    if (!st && padding == RSA_PKCS1_OAEP_PADDING) {
        const EVP_MD *md = (oi && oi->alg) ? md_of(hash_from_wname(oi->alg)) : nullptr;
        if (!md) st = ST_INVALID_PARAMETER;
        else if (EVP_PKEY_CTX_set_rsa_oaep_md(c, md) <= 0 || EVP_PKEY_CTX_set_rsa_mgf1_md(c, md) <= 0) st = ST_INVALID_PARAMETER;
        else if (oi && oi->label && oi->cblabel) {
            void *l = OPENSSL_memdup(oi->label, oi->cblabel);
            if (EVP_PKEY_CTX_set0_rsa_oaep_label(c, l, (int)oi->cblabel) <= 0) { OPENSSL_free(l); st = ST_INVALID_PARAMETER; }
        }
    }
    std::vector<unsigned char> tmp(mod);
    size_t n = tmp.size();
    if (!st && (enc ? EVP_PKEY_encrypt(c, tmp.data(), &n, in, cbin) : EVP_PKEY_decrypt(c, tmp.data(), &n, in, cbin)) <= 0) st = ST_INVALID_PARAMETER;
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    if (!st) {
        *res = (ULONG)n;
        if (out && cbout < n) st = ST_BUFFER_TOO_SMALL;
        else if (out && n && !tt_mem_writable(out, n)) st = ST_INVALID_PARAMETER;
        else if (out) memcpy(out, tmp.data(), n);
    }
    OPENSSL_cleanse(tmp.data(), tmp.size());
    return st;
}
