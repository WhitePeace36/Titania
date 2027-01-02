/*
 * dssenh.dll: Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider
 *
 * Implements all 27 dssenh.spec CSP entry points backed by OpenSSL EVP:
 *   - DSA key generation, export/import (DSS1/DSS2 PUBLICKEYBLOB/PRIVATEKEYBLOB),
 *     and raw 40-byte little-endian r||s signing & verification
 *   - Diffie-Hellman key generation, export/import (DH1/DH2), and secret agreement
 *   - Symmetric session keys (RC4, RC2, DES, 3DES-112, 3DES): generation,
 *     CryptoAPI hash-based derivation (CPDeriveKey), PLAINTEXTKEYBLOB/OPAQUEKEYBLOB
 *     import/export, and streaming CPEncrypt/CPDecrypt (CBC/ECB/CFB + PKCS#5)
 *   - Hashing (SHA-1, MD5, SHA-256, HMAC) with duplication and session-key hashing
 *   - CSPRNG (CPGenRandom), provider/key/hash parameter queries, and explicit_bzero
 *     key-material wiping on every destructor and temporary buffer
 */
#include "titania.h"
#include "com.h"
#include "crypt_int.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <algorithm>
#include <cstring>
#include <memory>
#include <new>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

/* ---- CryptoAPI Constants ---- */

constexpr DWORD PROV_DSS_          = 3u;
constexpr DWORD PROV_DSS_DH_       = 13u;
constexpr DWORD PROV_DH_SCHANNEL_  = 18u;

constexpr DWORD AT_KEYEXCHANGE_    = 1u;
constexpr DWORD AT_SIGNATURE_      = 2u;

constexpr DWORD CALG_MD5_          = 0x00008003u;
constexpr DWORD CALG_SHA1_         = 0x00008004u;
constexpr DWORD CALG_HMAC_         = 0x00008009u;
constexpr DWORD CALG_SHA_256_      = 0x0000800Cu;
constexpr DWORD CALG_DSS_SIGN_     = 0x00002200u;
constexpr DWORD CALG_DH_SF_        = 0x0000AA01u;
constexpr DWORD CALG_DH_EPHEM_     = 0x0000AA02u;
constexpr DWORD CALG_DES_          = 0x00006601u;
constexpr DWORD CALG_RC2_          = 0x00006602u;
constexpr DWORD CALG_3DES_         = 0x00006603u;
constexpr DWORD CALG_3DES_112_     = 0x00006609u;
constexpr DWORD CALG_RC4_          = 0x00006801u;

constexpr DWORD CRYPT_VERIFYCONTEXT_   = 0xF0000000u;
constexpr DWORD CRYPT_NEWKEYSET_       = 0x00000008u;
constexpr DWORD CRYPT_DELETEKEYSET_    = 0x00000010u;
constexpr DWORD CRYPT_MACHINE_KEYSET_  = 0x00000020u;
constexpr DWORD CRYPT_SILENT_          = 0x00000040u;
constexpr DWORD CRYPT_EXPORTABLE_      = 0x00000001u;
constexpr DWORD CRYPT_FIRST_           = 1u;

constexpr DWORD PUBLICKEYBLOB_     = 0x06u;
constexpr DWORD PRIVATEKEYBLOB_    = 0x07u;
constexpr DWORD PLAINTEXTKEYBLOB_  = 0x08u;
constexpr DWORD OPAQUEKEYBLOB_     = 0x09u;

constexpr DWORD MAGIC_DSS1_        = 0x31535344u; /* 'DSS1' */
constexpr DWORD MAGIC_DSS2_        = 0x32535344u; /* 'DSS2' */
constexpr DWORD MAGIC_DH1_         = 0x31484400u; /* '\0DH1' */
constexpr DWORD MAGIC_DH2_         = 0x32484400u; /* '\0DH2' */
constexpr DWORD MAGIC_DH3_         = 0x33484400u; /* '\0DH3' */
constexpr DWORD MAGIC_DH4_         = 0x34484400u; /* '\0DH4' */

constexpr DWORD KP_IV_                 = 1u;
constexpr DWORD KP_SALT_               = 2u;
constexpr DWORD KP_PADDING_            = 3u;
constexpr DWORD KP_MODE_               = 4u;
constexpr DWORD KP_PERMISSIONS_        = 6u;
constexpr DWORD KP_ALGID_              = 7u;
constexpr DWORD KP_BLOCKLEN_           = 8u;
constexpr DWORD KP_KEYLEN_             = 9u;
constexpr DWORD KP_P_                  = 11u;
constexpr DWORD KP_G_                  = 12u;
constexpr DWORD KP_Q_                  = 13u;
constexpr DWORD KP_X_                  = 14u;
constexpr DWORD KP_EFFECTIVE_KEYLEN_   = 19u;

constexpr DWORD CRYPT_MODE_CBC_        = 1u;
constexpr DWORD CRYPT_MODE_ECB_        = 2u;
constexpr DWORD CRYPT_MODE_CFB_        = 4u;
constexpr DWORD PKCS5_PADDING_         = 1u;

constexpr DWORD HP_ALGID_              = 1u;
constexpr DWORD HP_HASHVAL_            = 2u;
constexpr DWORD HP_HASHSIZE_           = 4u;
constexpr DWORD HP_HMAC_INFO_          = 5u;

constexpr DWORD PP_ENUMALGS_           = 1u;
constexpr DWORD PP_ENUMCONTAINERS_     = 2u;
constexpr DWORD PP_IMPTYPE_            = 3u;
constexpr DWORD PP_NAME_               = 4u;
constexpr DWORD PP_VERSION_            = 5u;
constexpr DWORD PP_CONTAINER_          = 6u;
constexpr DWORD PP_PROVTYPE_           = 16u;
constexpr DWORD PP_KEYSET_TYPE_        = 27u;
constexpr DWORD PP_ENUMALGS_EX_        = 22u;
constexpr DWORD PP_UNIQUE_CONTAINER_   = 36u;
constexpr DWORD PP_CLIENT_HWND_        = 1u; /* SetProvParam */

constexpr DWORD NTE_BAD_UID_           = 0x80090001u;
constexpr DWORD NTE_BAD_HASH_          = 0x80090002u;
constexpr DWORD NTE_BAD_KEY_           = 0x80090003u;
constexpr DWORD NTE_BAD_LEN_           = 0x80090004u;
constexpr DWORD NTE_BAD_DATA_          = 0x80090005u;
constexpr DWORD NTE_BAD_SIGNATURE_     = 0x80090006u;
constexpr DWORD NTE_BAD_VER_           = 0x80090007u;
constexpr DWORD NTE_BAD_ALGID_         = 0x80090008u;
constexpr DWORD NTE_BAD_FLAGS_         = 0x80090009u;
constexpr DWORD NTE_BAD_TYPE_          = 0x8009000Au;
constexpr DWORD NTE_BAD_KEY_STATE_     = 0x8009000Bu;
constexpr DWORD NTE_BAD_HASH_STATE_    = 0x8009000Cu;
constexpr DWORD NTE_NO_KEY_            = 0x8009000Du;
constexpr DWORD NTE_NO_MEMORY_         = 0x8009000Eu;
constexpr DWORD NTE_EXISTS_            = 0x8009000Fu;
constexpr DWORD NTE_BAD_KEYSET_        = 0x80090016u;
constexpr DWORD NTE_FAIL_              = 0x80090020u;
constexpr DWORD NTE_NOT_SUPPORTED_     = 0x80090029u;
constexpr DWORD ERR_MORE_DATA_         = 234u;
constexpr DWORD ERR_NO_MORE_ITEMS_     = 259u;

struct cp_vtable_a {
    DWORD Version;
    void *FuncVerifyImage;
    void *FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    const char *pszProvName;
};
static_assert(sizeof(cp_vtable_a) == (TT_64 ? 56 : 28), "VTableProvStruc ABI size");

struct BLOBHEADER_ {
    BYTE  bType;
    BYTE  bVersion;
    WORD  reserved;
    DWORD aiKeyAlg;
};
static_assert(sizeof(BLOBHEADER_) == 8, "BLOBHEADER ABI size");

struct DSSPUBKEY_ {
    DWORD magic;
    DWORD bitlen;
};
static_assert(sizeof(DSSPUBKEY_) == 8, "DSSPUBKEY ABI size");

struct DSSSEED_ {
    DWORD counter;
    BYTE  seed[20];
};
static_assert(sizeof(DSSSEED_) == 24, "DSSSEED ABI size");

struct PROV_ENUMALGS_ {
    DWORD aiAlgid;
    DWORD dwBitLen;
    DWORD dwNameLen;
    char  szName[20];
};
static_assert(sizeof(PROV_ENUMALGS_) == 32, "PROV_ENUMALGS ABI size");

struct PROV_ENUMALGS_EX_ {
    DWORD aiAlgid;
    DWORD dwDefaultLen;
    DWORD dwMinLen;
    DWORD dwMaxLen;
    DWORD dwProtocols;
    DWORD dwNameLen;
    char  szName[20];
    DWORD dwLongNameLen;
    char  szLongName[40];
};
static_assert(sizeof(PROV_ENUMALGS_EX_) == 88, "PROV_ENUMALGS_EX ABI size");

struct HMAC_INFO_ {
    DWORD HashAlgid;
    BYTE *pbInnerString;
    DWORD cbInnerString;
    BYTE *pbOuterString;
    DWORD cbOuterString;
};
static_assert(sizeof(HMAC_INFO_) == (TT_64 ? 40 : 20), "HMAC_INFO ABI size");

#define S_(x) (DWORD)sizeof(x), x
static const PROV_ENUMALGS_EX_ kDssAlgs[] = {
    { CALG_RC4_,      128,   40,  128, 0, S_("RC4"),      S_("RSA Data Security's RC4") },
    { CALG_RC2_,      128,   40,  128, 0, S_("RC2"),      S_("RSA Data Security's RC2") },
    { CALG_DES_,       56,   56,   56, 0, S_("DES"),      S_("Data Encryption Standard (DES)") },
    { CALG_3DES_112_, 112,  112,  112, 0, S_("3DES TWO KEY"), S_("Two Key Triple DES") },
    { CALG_3DES_,     168,  168,  168, 0, S_("3DES"),     S_("Three Key Triple DES") },
    { CALG_MD5_,      128,  128,  128, 0, S_("MD5"),      S_("Message Digest 5 (MD5)") },
    { CALG_SHA1_,     160,  160,  160, 0x20, S_("SHA-1"), S_("Secure Hash Algorithm (SHA-1)") },
    { CALG_HMAC_,       0,    0,    0, 0, S_("HMAC"),     S_("HMAC") },
    { CALG_DSS_SIGN_, 1024, 512, 1024, 0x20, S_("DSA_SIGN"), S_("Digital Signature Algorithm") },
    { CALG_DH_SF_,    1024, 512, 1024, 0, S_("DH_SF"),    S_("Diffie-Hellman Store and Forward") },
    { CALG_DH_EPHEM_, 1024, 512, 1024, 0, S_("DH_EPHEM"), S_("Diffie-Hellman Ephemeral") },
};
#undef S_

BOOL fail(DWORD err) { tt_set_last_error(err); return FALSE; }
BOOL fail_ossl(DWORD err) { ERR_clear_error(); tt_set_last_error(err); return FALSE; }

bool copy_out_param(BYTE *pbData, DWORD *pdwDataLen, const void *src, DWORD src_len)
{
    if (!pdwDataLen || !tt_mem_writable(pdwDataLen, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);
    DWORD cap = 0;
    memcpy(&cap, pdwDataLen, sizeof(DWORD));
    memcpy(pdwDataLen, &src_len, sizeof(DWORD));
    if (!pbData) return TRUE;
    if (cap < src_len) return fail(ERR_MORE_DATA_);
    if (src_len > 0) {
        if (!tt_mem_writable(pbData, src_len)) return fail(ERROR_INVALID_PARAMETER);
        memcpy(pbData, src, src_len);
    }
    return TRUE;
}

/* ---- Symmetric Cipher Helpers ---- */

bool is_sym_alg(DWORD alg)
{
    return alg == CALG_RC4_ || alg == CALG_RC2_ || alg == CALG_DES_ ||
           alg == CALG_3DES_112_ || alg == CALG_3DES_;
}

DWORD sym_default_bits(DWORD alg)
{
    switch (alg) {
    case CALG_RC4_:      return 128;
    case CALG_RC2_:      return 128;
    case CALG_DES_:      return 56;
    case CALG_3DES_112_: return 112;
    case CALG_3DES_:     return 168;
    default: return 0;
    }
}

DWORD sym_key_bytes(DWORD alg, DWORD bitlen)
{
    switch (alg) {
    case CALG_DES_:      return 8;
    case CALG_3DES_112_: return 16;
    case CALG_3DES_:     return 24;
    case CALG_RC4_:
    case CALG_RC2_:      return (bitlen + 7u) / 8u;
    default: return 0;
    }
}

DWORD sym_block_bytes(DWORD alg)
{
    switch (alg) {
    case CALG_RC4_:      return 0;
    case CALG_RC2_:
    case CALG_DES_:
    case CALG_3DES_112_:
    case CALG_3DES_:     return 8;
    default: return 0;
    }
}

static const char *const kDssCipherNames[] = {
    "RC4",
    "RC2-ECB", "RC2-CFB", "RC2-CBC",
    "DES-ECB", "DES-CFB", "DES-CBC",
    "DES-EDE-ECB", "DES-EDE-CFB", "DES-EDE-CBC",
    "DES-EDE3-ECB", "DES-EDE3-CFB", "DES-EDE3-CBC",
};
static constexpr int kDssCipherCount = (int)(sizeof(kDssCipherNames) / sizeof(kDssCipherNames[0]));
static std::atomic<EVP_CIPHER *> g_dss_cipher_cache[kDssCipherCount];
static std::atomic<EVP_MAC *> g_dss_hmac_cache { nullptr };

const EVP_CIPHER *fetch_sym_cipher(DWORD alg, DWORD mode)
{
    int base = -1;
    if (alg == CALG_RC4_) base = 0;
    else {
        int m = (mode == CRYPT_MODE_ECB_) ? 0 : (mode == CRYPT_MODE_CFB_) ? 1 : 2;
        switch (alg) {
        case CALG_RC2_:      base = 1 + m; break;
        case CALG_DES_:      base = 4 + m; break;
        case CALG_3DES_112_: base = 7 + m; break;
        case CALG_3DES_:     base = 10 + m; break;
        default: return nullptr;
        }
    }
    EVP_CIPHER *c = g_dss_cipher_cache[base].load(std::memory_order_acquire);
    if (c) return c;
    c = cr::cipher_fetch(kDssCipherNames[base]);
    if (!c) return nullptr;
    EVP_CIPHER *exp = nullptr;
    if (!g_dss_cipher_cache[base].compare_exchange_strong(exp, c)) { EVP_CIPHER_free(c); c = exp; }
    return c;
}

const EVP_MAC *fetch_hmac_mac()
{
    EVP_MAC *m = g_dss_hmac_cache.load(std::memory_order_acquire);
    if (m) return m;
    m = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
    if (!m) return nullptr;
    EVP_MAC *exp = nullptr;
    if (!g_dss_hmac_cache.compare_exchange_strong(exp, m)) { EVP_MAC_free(m); m = exp; }
    return m;
}

const EVP_MD *get_evp_md(DWORD alg)
{
    switch (alg) {
    case CALG_MD5_:     return EVP_md5();
    case CALG_SHA1_:    return EVP_sha1();
    case CALG_SHA_256_: return EVP_sha256();
    default:            return nullptr;
    }
}

/* ---- BIGNUM Little-Endian Helpers ---- */

bool bn_to_le_padded(const BIGNUM *bn, BYTE *out, size_t len)
{
    if (!bn || !out) return false;
    int r = BN_bn2lebinpad(bn, out, (int)len);
    return r == (int)len;
}

BIGNUM *le_to_bn(const BYTE *in, size_t len)
{
    return BN_lebin2bn(in, (int)len, nullptr);
}

/* ---- ASN.1 DER <-> Raw Little-Endian r||s (40 bytes) for DSA Signatures ---- */

bool der_to_dss_sig_le(const BYTE *der, size_t der_len, BYTE out40[40])
{
    /* SEQUENCE { INTEGER r, INTEGER s } */
    if (!der || der_len < 8 || der[0] != 0x30) return false;
    size_t pos = 1;
    size_t seq_len = der[pos++];
    if (seq_len & 0x80) {
        size_t n = seq_len & 0x7F;
        if (n == 0 || n > 2 || pos + n > der_len) return false;
        seq_len = 0;
        for (size_t i = 0; i < n; i++) seq_len = (seq_len << 8) | der[pos++];
    }
    if (pos + seq_len > der_len) return false;
    size_t end = pos + seq_len;

    auto read_int20_le = [&](BYTE dst[20]) -> bool {
        if (pos + 2 > end || der[pos++] != 0x02) return false;
        size_t ilen = der[pos++];
        if (ilen & 0x80) return false;
        if (pos + ilen > end) return false;
        const BYTE *p = der + pos;
        pos += ilen;
        while (ilen > 0 && *p == 0) { p++; ilen--; }
        if (ilen > 20) return false;
        memset(dst, 0, 20);
        /* Big-endian p[0..ilen-1] -> Little-endian dst[0..19] */
        for (size_t i = 0; i < ilen; i++) dst[i] = p[ilen - 1 - i];
        return true;
    };
    return read_int20_le(out40) && read_int20_le(out40 + 20) && pos == end;
}

std::vector<BYTE> dss_sig_le_to_der(const BYTE in40[40])
{
    auto enc_int = [](const BYTE le[20], std::vector<BYTE> &out) {
        BYTE be[20];
        for (size_t i = 0; i < 20; i++) be[i] = le[19 - i];
        size_t off = 0;
        while (off < 19 && be[off] == 0) off++;
        size_t len = 20 - off;
        bool pad_zero = (be[off] & 0x80u) != 0;
        out.push_back(0x02);
        out.push_back((BYTE)(len + (pad_zero ? 1u : 0u)));
        if (pad_zero) out.push_back(0x00);
        out.insert(out.end(), be + off, be + 20);
    };
    std::vector<BYTE> body;
    body.reserve(48);
    enc_int(in40, body);
    enc_int(in40 + 20, body);
    std::vector<BYTE> der;
    der.reserve(2 + body.size());
    der.push_back(0x30);
    der.push_back((BYTE)body.size());
    der.insert(der.end(), body.begin(), body.end());
    return der;
}

/* ---- Internal CSP Object Types ---- */

struct DssKey {
    tt::CallMutex mtx;   /* tt::CallLock */
    uint64_t prov_id = 0;
    DWORD algid = 0;
    DWORD flags = 0;
    DWORD bitlen = 0;
    DWORD eff_bitlen = 0;
    DWORD mode = CRYPT_MODE_CBC_;
    DWORD padding = PKCS5_PADDING_;
    DWORD permissions = 0xFFFFFFFFu;
    /* Asymmetric (DSA or DH) */
    EVP_PKEY *pkey = nullptr;
    bool has_private = false;
    DSSSEED_ seed{};
    /* Symmetric */
    std::vector<BYTE> raw_key;
    std::vector<BYTE> iv;
    std::vector<BYTE> salt;
    EVP_CIPHER_CTX *enc_ctx = nullptr;
    EVP_CIPHER_CTX *dec_ctx = nullptr;
    const EVP_CIPHER *enc_cipher = nullptr;
    const EVP_CIPHER *dec_cipher = nullptr;
    DWORD enc_eff_bits = 0;
    DWORD dec_eff_bits = 0;
    bool enc_active = false;
    bool dec_active = false;
    size_t enc_buffered = 0;

    DssKey() { seed.counter = 0xFFFFFFFFu; }
    ~DssKey()
    {
        if (enc_ctx) EVP_CIPHER_CTX_free(enc_ctx);
        if (dec_ctx) EVP_CIPHER_CTX_free(dec_ctx);
        if (pkey) EVP_PKEY_free(pkey);
        if (!raw_key.empty()) explicit_bzero(raw_key.data(), raw_key.size());
        if (!iv.empty()) explicit_bzero(iv.data(), iv.size());
        if (!salt.empty()) explicit_bzero(salt.data(), salt.size());
    }
};

struct DssHash {
    tt::CallMutex mtx;   /* tt::CallLock */
    uint64_t prov_id = 0;
    DWORD algid = 0;
    DWORD hmac_algid = CALG_SHA1_;
    bool is_hmac = false;
    bool finished = false;
    std::vector<BYTE> hmac_key;
    EVP_MAC_CTX *mac_ctx = nullptr;
    EVP_MD_CTX *md_ctx = nullptr;
    std::vector<BYTE> digest;

    ~DssHash()
    {
        if (mac_ctx) EVP_MAC_CTX_free(mac_ctx);
        if (md_ctx) EVP_MD_CTX_free(md_ctx);
        if (!hmac_key.empty()) explicit_bzero(hmac_key.data(), hmac_key.size());
        if (!digest.empty()) explicit_bzero(digest.data(), digest.size());
    }
};

struct DssProv {
    uint64_t id = 0;
    DWORD prov_type = PROV_DSS_DH_;
    DWORD flags = 0;
    bool no_container = false;
    std::string container_name;
    std::string prov_name;
    DWORD enum_alg_idx = 0;
    DWORD enum_cont_idx = 0;
    std::shared_ptr<DssKey> sign_key;
    std::shared_ptr<DssKey> exch_key;
};

struct PersistedContainer {
    std::vector<BYTE> sign_blob;
    DWORD sign_flags = 0;
    std::vector<BYTE> exch_blob;
    DWORD exch_flags = 0;
    ~PersistedContainer()
    {
        if (!sign_blob.empty()) explicit_bzero(sign_blob.data(), sign_blob.size());
        if (!exch_blob.empty()) explicit_bzero(exch_blob.data(), exch_blob.size());
    }
};

pthread_rwlock_t g_dss_lock = PTHREAD_RWLOCK_INITIALIZER;
uint64_t g_dss_next_id = 1;
std::unordered_map<ULONG_PTR, std::shared_ptr<DssProv>> g_provs;
std::unordered_map<ULONG_PTR, std::shared_ptr<DssKey>>  g_keys;
std::unordered_map<ULONG_PTR, std::shared_ptr<DssHash>> g_hashes;
std::unordered_map<std::string, PersistedContainer>     g_containers;

ULONG_PTR alloc_handle_locked(uint32_t tag)
{
    for (uint32_t tries = 0; tries < 0x100000u; tries++) {
        uint64_t id = g_dss_next_id++;
        if (id == 0) id = g_dss_next_id++;
        ULONG_PTR cand = (ULONG_PTR)((((uint64_t)tag << 20) ^ (id & 0xFFFFFu)) | 0x40000000u);
        if (cand && cand != ~(ULONG_PTR)0 &&
            g_provs.find(cand) == g_provs.end() &&
            g_keys.find(cand) == g_keys.end() && g_hashes.find(cand) == g_hashes.end()) {
            return cand;
        }
    }
    return 0;
}

std::shared_ptr<DssProv> lookup_prov(ULONG_PTR h)
{
    std::shared_ptr<DssProv> res;
    {
        tt::SysvScopedRdLock lk(g_dss_lock);
        auto it = g_provs.find(h);
        if (it != g_provs.end()) res = it->second;
    }
    if (!res) tt_set_last_error(NTE_BAD_UID_);
    return res;
}

std::shared_ptr<DssKey> lookup_key(uint64_t prov_id, ULONG_PTR hk)
{
    std::shared_ptr<DssKey> res;
    {
        tt::SysvScopedRdLock lk(g_dss_lock);
        auto it = g_keys.find(hk);
        if (it != g_keys.end() && it->second->prov_id == prov_id) res = it->second;
    }
    if (!res) tt_set_last_error(NTE_BAD_KEY_);
    return res;
}

std::shared_ptr<DssHash> lookup_hash(uint64_t prov_id, ULONG_PTR hh)
{
    std::shared_ptr<DssHash> res;
    {
        tt::SysvScopedRdLock lk(g_dss_lock);
        auto it = g_hashes.find(hh);
        if (it != g_hashes.end() && it->second->prov_id == prov_id) res = it->second;
    }
    if (!res) tt_set_last_error(NTE_BAD_HASH_);
    return res;
}

/* ---- Asymmetric Key Generation & Blob Serialization ---- */

EVP_PKEY *gen_dsa_pkey(DWORD bitlen)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(nullptr, "DSA", nullptr);
    if (!pctx) return nullptr;
    EVP_PKEY *params = nullptr;
    unsigned int pbits = bitlen;
    unsigned int qbits = 160;
    const char *ffc_type = (bitlen < 1024) ? "fips186_2" : "fips186_4";
    OSSL_PARAM pparams[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_FFC_TYPE, const_cast<char *>(ffc_type), 0),
        OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_FFC_PBITS, &pbits),
        OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_FFC_QBITS, &qbits),
        OSSL_PARAM_construct_end()
    };
    if (EVP_PKEY_paramgen_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_params(pctx, pparams) <= 0 ||
        EVP_PKEY_paramgen(pctx, &params) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        ERR_clear_error();
        return nullptr;
    }
    EVP_PKEY_CTX_free(pctx);

    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_pkey(nullptr, params, nullptr);
    EVP_PKEY_free(params);
    if (!kctx) return nullptr;
    EVP_PKEY *pkey = nullptr;
    if (EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(kctx);
        ERR_clear_error();
        return nullptr;
    }
    EVP_PKEY_CTX_free(kctx);
    return pkey;
}

EVP_PKEY *gen_dh_pkey(DWORD bitlen)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr);
    if (!pctx) return nullptr;
    EVP_PKEY *params = nullptr;
    unsigned int pbits = bitlen;
    OSSL_PARAM pparams[] = {
        OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_FFC_PBITS, &pbits),
        OSSL_PARAM_construct_end()
    };
    if (EVP_PKEY_paramgen_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_params(pctx, pparams) <= 0 ||
        EVP_PKEY_paramgen(pctx, &params) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        ERR_clear_error();
        return nullptr;
    }
    EVP_PKEY_CTX_free(pctx);

    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_pkey(nullptr, params, nullptr);
    EVP_PKEY_free(params);
    if (!kctx) return nullptr;
    EVP_PKEY *pkey = nullptr;
    if (EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(kctx);
        ERR_clear_error();
        return nullptr;
    }
    EVP_PKEY_CTX_free(kctx);
    return pkey;
}

bool export_dsa_blob(const DssKey &k, DWORD blob_type, std::vector<BYTE> &out)
{
    if (!k.pkey || k.algid != CALG_DSS_SIGN_) return false;
    if (blob_type == PRIVATEKEYBLOB_ && !k.has_private) return false;
    size_t key_size = k.bitlen / 8u;
    size_t total = sizeof(BLOBHEADER_) + sizeof(DSSPUBKEY_) + key_size * 2 + 20 +
                   (blob_type == PRIVATEKEYBLOB_ ? 20 : key_size) + sizeof(DSSSEED_);

    BIGNUM *p = nullptr, *q = nullptr, *g = nullptr, *pub = nullptr, *priv = nullptr;
    bool ok = EVP_PKEY_get_bn_param(k.pkey, OSSL_PKEY_PARAM_FFC_P, &p) == 1 &&
              EVP_PKEY_get_bn_param(k.pkey, OSSL_PKEY_PARAM_FFC_Q, &q) == 1 &&
              EVP_PKEY_get_bn_param(k.pkey, OSSL_PKEY_PARAM_FFC_G, &g) == 1 &&
              (blob_type == PRIVATEKEYBLOB_
                   ? EVP_PKEY_get_bn_param(k.pkey, OSSL_PKEY_PARAM_PRIV_KEY, &priv) == 1
                   : EVP_PKEY_get_bn_param(k.pkey, OSSL_PKEY_PARAM_PUB_KEY, &pub) == 1);
    if (ok) {
        out.assign(total, 0);
        BLOBHEADER_ hdr{};
        hdr.bType = (BYTE)blob_type;
        hdr.bVersion = 2;
        hdr.aiKeyAlg = CALG_DSS_SIGN_;
        DSSPUBKEY_ dp{};
        dp.magic = (blob_type == PRIVATEKEYBLOB_) ? MAGIC_DSS2_ : MAGIC_DSS1_;
        dp.bitlen = k.bitlen;
        size_t off = 0;
        memcpy(out.data() + off, &hdr, sizeof(hdr)); off += sizeof(hdr);
        memcpy(out.data() + off, &dp, sizeof(dp)); off += sizeof(dp);
        ok = bn_to_le_padded(p, out.data() + off, key_size); off += key_size;
        ok = ok && bn_to_le_padded(q, out.data() + off, 20); off += 20;
        ok = ok && bn_to_le_padded(g, out.data() + off, key_size); off += key_size;
        if (blob_type == PRIVATEKEYBLOB_) {
            ok = ok && bn_to_le_padded(priv, out.data() + off, 20); off += 20;
        } else {
            ok = ok && bn_to_le_padded(pub, out.data() + off, key_size); off += key_size;
        }
        memcpy(out.data() + off, &k.seed, sizeof(DSSSEED_));
    }
    BN_free(p); BN_free(q); BN_free(g); BN_free(pub); BN_clear_free(priv);
    if (!ok) {
        ERR_clear_error();
        if (!out.empty()) { explicit_bzero(out.data(), out.size()); out.clear(); }
    }
    return ok;
}

std::shared_ptr<DssKey> import_dsa_blob(uint64_t prov_id, const BYTE *data, DWORD len, DWORD flags)
{
    if (len < sizeof(BLOBHEADER_) + sizeof(DSSPUBKEY_)) return nullptr;
    BLOBHEADER_ hdr{};
    DSSPUBKEY_ dp{};
    memcpy(&hdr, data, sizeof(hdr));
    memcpy(&dp, data + sizeof(hdr), sizeof(dp));
    if (hdr.bVersion != 2 || hdr.aiKeyAlg != CALG_DSS_SIGN_) return nullptr;
    if (hdr.bType != PUBLICKEYBLOB_ && hdr.bType != PRIVATEKEYBLOB_) return nullptr;
    if (dp.magic != (hdr.bType == PRIVATEKEYBLOB_ ? MAGIC_DSS2_ : MAGIC_DSS1_)) return nullptr;
    if (dp.bitlen < 512 || dp.bitlen > 2048 || (dp.bitlen & 63u)) return nullptr;
    size_t key_size = dp.bitlen / 8u;
    size_t need = sizeof(BLOBHEADER_) + sizeof(DSSPUBKEY_) + key_size * 2 + 20 +
                  (hdr.bType == PRIVATEKEYBLOB_ ? 20 : key_size) + sizeof(DSSSEED_);
    if (len < need) return nullptr;

    size_t off = sizeof(BLOBHEADER_) + sizeof(DSSPUBKEY_);
    BIGNUM *p = le_to_bn(data + off, key_size); off += key_size;
    BIGNUM *q = le_to_bn(data + off, 20); off += 20;
    BIGNUM *g = le_to_bn(data + off, key_size); off += key_size;
    BIGNUM *priv = nullptr, *pub = nullptr;
    if (hdr.bType == PRIVATEKEYBLOB_) {
        priv = le_to_bn(data + off, 20); off += 20;
        /* Compute pub = g^x mod p */
        BN_CTX *bnctx = BN_CTX_new();
        pub = BN_new();
        if (!bnctx || !pub || !p || !g || !priv || BN_mod_exp(pub, g, priv, p, bnctx) != 1) {
            BN_CTX_free(bnctx); BN_free(p); BN_free(q); BN_free(g); BN_free(pub); BN_clear_free(priv);
            return nullptr;
        }
        BN_CTX_free(bnctx);
    } else {
        pub = le_to_bn(data + off, key_size); off += key_size;
    }
    DSSSEED_ seed{};
    memcpy(&seed, data + off, sizeof(DSSSEED_));

    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, "DSA", nullptr);
    EVP_PKEY *pkey = nullptr;
    if (bld && ctx && p && q && g && pub &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_P, p) &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_Q, q) &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_G, g) &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PUB_KEY, pub) &&
        (!priv || OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv))) {
        OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
        if (params) {
            int sel = priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;
            if (EVP_PKEY_fromdata_init(ctx) <= 0 || EVP_PKEY_fromdata(ctx, &pkey, sel, params) <= 0) {
                pkey = nullptr;
                ERR_clear_error();
            }
            OSSL_PARAM_free(params);
        }
    }
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_BLD_free(bld);
    BN_free(p); BN_free(q); BN_free(g); BN_free(pub); BN_clear_free(priv);
    if (!pkey) return nullptr;

    auto k = tt::try_make_shared<DssKey>();
    if (!k) { EVP_PKEY_free(pkey); return nullptr; }
    k->prov_id = prov_id;
    k->algid = CALG_DSS_SIGN_;
    k->flags = flags;
    k->bitlen = dp.bitlen;
    k->pkey = pkey;
    k->has_private = (hdr.bType == PRIVATEKEYBLOB_);
    k->seed = seed;
    return k;
}

bool export_dh_blob(const DssKey &k, DWORD blob_type, std::vector<BYTE> &out)
{
    if (!k.pkey || (k.algid != CALG_DH_SF_ && k.algid != CALG_DH_EPHEM_)) return false;
    if (blob_type == PRIVATEKEYBLOB_ && !k.has_private) return false;
    size_t key_size = k.bitlen / 8u;
    /* DH v2 PUBLICKEYBLOB: BLOBHEADER + DHPUBKEY('DH1', bitlen) + y[key_size]
     * DH v2 PRIVATEKEYBLOB: BLOBHEADER + DHPUBKEY('DH2', bitlen) + p[key_size] + g[key_size] + x[key_size] */
    BIGNUM *p = nullptr, *g = nullptr, *pub = nullptr, *priv = nullptr;
    bool ok = false;
    if (blob_type == PUBLICKEYBLOB_) {
        ok = EVP_PKEY_get_bn_param(k.pkey, OSSL_PKEY_PARAM_PUB_KEY, &pub) == 1;
        if (ok) {
            out.assign(sizeof(BLOBHEADER_) + sizeof(DSSPUBKEY_) + key_size, 0);
            BLOBHEADER_ hdr{ (BYTE)PUBLICKEYBLOB_, 2, 0, k.algid };
            DSSPUBKEY_ dp{ MAGIC_DH1_, k.bitlen };
            memcpy(out.data(), &hdr, sizeof(hdr));
            memcpy(out.data() + sizeof(hdr), &dp, sizeof(dp));
            ok = bn_to_le_padded(pub, out.data() + sizeof(hdr) + sizeof(dp), key_size);
        }
    } else {
        ok = EVP_PKEY_get_bn_param(k.pkey, OSSL_PKEY_PARAM_FFC_P, &p) == 1 &&
             EVP_PKEY_get_bn_param(k.pkey, OSSL_PKEY_PARAM_FFC_G, &g) == 1 &&
             EVP_PKEY_get_bn_param(k.pkey, OSSL_PKEY_PARAM_PRIV_KEY, &priv) == 1;
        if (ok) {
            out.assign(sizeof(BLOBHEADER_) + sizeof(DSSPUBKEY_) + key_size * 3, 0);
            BLOBHEADER_ hdr{ (BYTE)PRIVATEKEYBLOB_, 2, 0, k.algid };
            DSSPUBKEY_ dp{ MAGIC_DH2_, k.bitlen };
            size_t off = 0;
            memcpy(out.data() + off, &hdr, sizeof(hdr)); off += sizeof(hdr);
            memcpy(out.data() + off, &dp, sizeof(dp)); off += sizeof(dp);
            ok = bn_to_le_padded(p, out.data() + off, key_size); off += key_size;
            ok = ok && bn_to_le_padded(g, out.data() + off, key_size); off += key_size;
            ok = ok && bn_to_le_padded(priv, out.data() + off, key_size);
        }
    }
    BN_free(p); BN_free(g); BN_free(pub); BN_clear_free(priv);
    if (!ok) {
        ERR_clear_error();
        if (!out.empty()) { explicit_bzero(out.data(), out.size()); out.clear(); }
    }
    return ok;
}

std::shared_ptr<DssKey> import_dh_priv_blob(uint64_t prov_id, const BYTE *data, DWORD len, DWORD flags)
{
    if (len < sizeof(BLOBHEADER_) + sizeof(DSSPUBKEY_)) return nullptr;
    BLOBHEADER_ hdr{};
    DSSPUBKEY_ dp{};
    memcpy(&hdr, data, sizeof(hdr));
    memcpy(&dp, data + sizeof(hdr), sizeof(dp));
    if (hdr.bVersion != 2 || hdr.bType != PRIVATEKEYBLOB_) return nullptr;
    if (hdr.aiKeyAlg != CALG_DH_SF_ && hdr.aiKeyAlg != CALG_DH_EPHEM_) return nullptr;
    if (dp.magic != MAGIC_DH2_ || dp.bitlen < 512 || dp.bitlen > 4096 || (dp.bitlen & 63u)) return nullptr;
    size_t key_size = dp.bitlen / 8u;
    size_t need = sizeof(BLOBHEADER_) + sizeof(DSSPUBKEY_) + key_size * 3;
    if (len < need) return nullptr;

    size_t off = sizeof(BLOBHEADER_) + sizeof(DSSPUBKEY_);
    BIGNUM *p = le_to_bn(data + off, key_size); off += key_size;
    BIGNUM *g = le_to_bn(data + off, key_size); off += key_size;
    BIGNUM *priv = le_to_bn(data + off, key_size);
    BIGNUM *pub = BN_new();
    BN_CTX *bnctx = BN_CTX_new();
    if (!p || !g || !priv || !pub || !bnctx || BN_is_zero(p) || BN_mod_exp(pub, g, priv, p, bnctx) != 1) {
        BN_CTX_free(bnctx); BN_free(p); BN_free(g); BN_free(pub); BN_clear_free(priv);
        ERR_clear_error();
        return nullptr;
    }
    BN_CTX_free(bnctx);

    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr);
    EVP_PKEY *pkey = nullptr;
    if (bld && ctx &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_P, p) &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_G, g) &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PUB_KEY, pub) &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv)) {
        OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
        if (params) {
            if (EVP_PKEY_fromdata_init(ctx) <= 0 ||
                EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0) {
                pkey = nullptr;
                ERR_clear_error();
            }
            OSSL_PARAM_free(params);
        }
    }
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_BLD_free(bld);
    BN_free(p); BN_free(g); BN_free(pub); BN_clear_free(priv);
    if (!pkey) return nullptr;

    auto k = tt::try_make_shared<DssKey>();
    if (!k) { EVP_PKEY_free(pkey); return nullptr; }
    k->prov_id = prov_id;
    k->algid = hdr.aiKeyAlg;
    k->flags = flags;
    k->bitlen = dp.bitlen;
    k->pkey = pkey;
    k->has_private = true;
    return k;
}

std::shared_ptr<DssKey> duplicate_key_obj(const DssKey &src)
{
    auto dst = tt::try_make_shared<DssKey>();
    if (!dst) return nullptr;
    dst->prov_id = src.prov_id;
    dst->algid = src.algid;
    dst->flags = src.flags;
    dst->bitlen = src.bitlen;
    dst->eff_bitlen = src.eff_bitlen;
    dst->mode = src.mode;
    dst->padding = src.padding;
    dst->permissions = src.permissions;
    dst->has_private = src.has_private;
    dst->seed = src.seed;
    dst->raw_key = src.raw_key;
    dst->iv = src.iv;
    dst->salt = src.salt;
    if (src.pkey) {
        if (EVP_PKEY_up_ref(src.pkey) == 1) dst->pkey = src.pkey;
        else return nullptr;
    }
    return dst;
}

bool ensure_hmac_ctx(DssHash &h)
{
    if (h.mac_ctx) return true;
    const EVP_MD *md = get_evp_md(h.hmac_algid);
    if (!md) return false;
    const EVP_MAC *mac = fetch_hmac_mac();
    if (!mac) return false;
    h.mac_ctx = EVP_MAC_CTX_new(const_cast<EVP_MAC *>(mac));
    if (!h.mac_ctx) return false;
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)EVP_MD_get0_name(md), 0),
        OSSL_PARAM_construct_end()
    };
    static const unsigned char empty = 0;
    const unsigned char *kp = h.hmac_key.empty() ? &empty : h.hmac_key.data();
    if (EVP_MAC_init(h.mac_ctx, kp, h.hmac_key.size(), params) != 1) {
        EVP_MAC_CTX_free(h.mac_ctx);
        h.mac_ctx = nullptr;
        ERR_clear_error();
        return false;
    }
    return true;
}

bool hash_update(DssHash &h, const BYTE *data, size_t len)
{
    if (h.is_hmac) {
        if (!ensure_hmac_ctx(h)) return false;
        return len == 0 || EVP_MAC_update(h.mac_ctx, data, len) == 1;
    }
    return h.md_ctx && (len == 0 || EVP_DigestUpdate(h.md_ctx, data, len) == 1);
}

bool finalize_hash(DssHash &h)
{
    if (h.finished) return true;
    if (h.is_hmac) {
        if (!ensure_hmac_ctx(h)) return false;
        size_t out_len = 0;
        h.digest.resize(EVP_MAX_MD_SIZE);
        if (EVP_MAC_final(h.mac_ctx, h.digest.data(), &out_len, h.digest.size()) != 1) {
            ERR_clear_error();
            h.digest.clear();
            return false;
        }
        h.digest.resize(out_len);
        h.finished = true;
        return true;
    }
    if (!h.md_ctx) return false;
    unsigned int out_len = 0;
    h.digest.resize(EVP_MAX_MD_SIZE);
    if (EVP_DigestFinal_ex(h.md_ctx, h.digest.data(), &out_len) != 1) {
        ERR_clear_error();
        h.digest.clear();
        return false;
    }
    h.digest.resize(out_len);
    h.finished = true;
    return true;
}

} /* anonymous namespace */

/* ==================================================================
 *  DSS/DH CSP Exports
 * ================================================================== */

static std::string dss_acp_to_u8(const char *s, size_t len)
{
    if (!len) return "";
    typedef int (WINAPI *mb2wc_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    static void *mb2wc_slot_ = nullptr;
    auto mb2wc = (mb2wc_t)tt_cached_builtin(&mb2wc_slot_, "kernel32", "MultiByteToWideChar");
    if (mb2wc && len <= (size_t)INT_MAX) {
        int n = mb2wc(0 /* CP_ACP */, 0, s, (int)len, nullptr, 0);
        if (n > 0) {
            std::vector<WCHAR> w;
            if (tt::try_vec_grow(w, (size_t)n + 1)) {
                w.assign((size_t)n + 1, 0);
                int got = mb2wc(0 /* CP_ACP */, 0, s, (int)len, w.data(), n);
                if (got > 0) { w.resize((size_t)got + 1); w[got] = 0; return cr::w2u(w.data()); }
            }
        }
    }
    std::string out;
    if (tt::try_str_reserve(out, len)) out.assign(s, len);
    return out;
}

/* a call that fails leaves *phProv as it was, and CRYPT_DEFAULT_CONTAINER_OPTIONAL is no flag here (win26100 RUN17 D) */
static WINAPI BOOL tt_CPAcquireContext(ULONG_PTR *phProv, const char *pszContainer, DWORD dwFlags, const cp_vtable_a *pVTable)
{
    bool del = (dwFlags & CRYPT_DELETEKEYSET_) != 0;
    if (!phProv || !tt_mem_writable(phProv, sizeof(ULONG_PTR)))   /* (recorded: also with CRYPT_DELETEKEYSET) */
        return fail(ERROR_INVALID_PARAMETER);

    if (dwFlags & ~(CRYPT_VERIFYCONTEXT_ | CRYPT_NEWKEYSET_ | CRYPT_DELETEKEYSET_ | CRYPT_MACHINE_KEYSET_ | CRYPT_SILENT_))
        return fail(NTE_BAD_FLAGS_);
    DWORD vc = dwFlags & CRYPT_VERIFYCONTEXT_;
    if (vc && vc != CRYPT_VERIFYCONTEXT_)
        return fail(NTE_BAD_FLAGS_);
    bool verify_ctx = vc == CRYPT_VERIFYCONTEXT_;
    bool new_keyset = (dwFlags & CRYPT_NEWKEYSET_) != 0;
    if ((new_keyset && del) || (verify_ctx && del))
        return fail(NTE_BAD_FLAGS_);

    std::string cname;
    if (pszContainer) {
        std::string raw;
        if (!tt_peek_guest_astr(pszContainer, raw))
            return fail(ERROR_INVALID_PARAMETER);
        cname = dss_acp_to_u8(raw.c_str(), raw.size());
    }
    if (verify_ctx && !cname.empty())
        return fail(NTE_BAD_FLAGS_);

    DWORD prov_type = PROV_DSS_DH_;
    std::string pname;
    if (pVTable) {
        if (!tt_mem_readable(pVTable, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
        DWORD ver = 0;
        memcpy(&ver, pVTable, sizeof(DWORD));
        if (ver >= 3) {
            if (!tt_mem_readable(pVTable, sizeof(cp_vtable_a))) return fail(ERROR_INVALID_PARAMETER);
            cp_vtable_a vt{};
            memcpy(&vt, pVTable, sizeof(vt));
            if (vt.dwProvType) prov_type = vt.dwProvType;
            if (vt.pszProvName) {
                std::string raw;
                if (!tt_peek_guest_astr(vt.pszProvName, raw))
                    return fail(ERROR_INVALID_PARAMETER);
                pname = dss_acp_to_u8(raw.c_str(), raw.size());
            }
        }
    }
    if (pname.empty()) {
        if (prov_type == PROV_DSS_) pname = "Microsoft Base DSS Cryptographic Provider";
        else if (prov_type == PROV_DH_SCHANNEL_) pname = "Microsoft DH SChannel Cryptographic Provider";
        else pname = "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider";
    }

    std::string store_key = ((dwFlags & CRYPT_MACHINE_KEYSET_) ? "M:" : "U:") + (cname.empty() ? std::string("Default") : cname);

    if (del) {
        bool existed = false;
        {
            tt::SysvScopedWrLock lk(g_dss_lock);
            existed = g_containers.erase(store_key) > 0;
        }
        if (!existed) return fail(NTE_BAD_KEYSET_);
        return TRUE;
    }

    auto prov = tt::try_make_shared<DssProv>();
    if (!prov) return fail(NTE_NO_MEMORY_);
    prov->prov_type = prov_type;
    prov->flags = dwFlags;
    prov->no_container = verify_ctx;
    prov->container_name = verify_ctx ? "" : (cname.empty() ? "Default" : cname);
    prov->prov_name = pname;

    ULONG_PTR h = 0;
    {
        tt::SysvScopedWrLock lk(g_dss_lock);
        h = alloc_handle_locked(0x50u);
        if (!h) return fail(NTE_NO_MEMORY_);
        bool add_container = false;
        if (!verify_ctx) {
            auto cit = g_containers.find(store_key);
            if (new_keyset) {
                if (cit != g_containers.end()) return fail(NTE_EXISTS_);
                add_container = true;
            } else if (cit != g_containers.end()) {
                /* Reload persisted keys with their original exportability flags */
                if (!cit->second.sign_blob.empty())
                    prov->sign_key = import_dsa_blob(0, cit->second.sign_blob.data(), (DWORD)cit->second.sign_blob.size(), cit->second.sign_flags);
            } else {
                return fail(NTE_BAD_KEYSET_);
            }
        }
        if (add_container) {
            size_t b1 = 0, b2 = 0, total = 0;
            if (!tt::hash_insert_probe_bytes(g_provs, &b1) ||
                !tt::hash_insert_probe_bytes(g_containers, &b2, store_key.size() + 1) ||
                !tt::checked_add(b1, b2, &total) ||
                !tt::try_alloc_probe(total))
                return fail(NTE_NO_MEMORY_);
            g_containers.emplace(store_key, PersistedContainer{});
        } else {
            if (!tt::try_hash_insert_probe(g_provs))
                return fail(NTE_NO_MEMORY_);
        }
        prov->id = g_dss_next_id++;
        if (prov->id == 0) prov->id = g_dss_next_id++;
        if (prov->sign_key) prov->sign_key->prov_id = prov->id;
        g_provs.emplace(h, prov);
    }

    if (!tt_probe_poke_copy(phProv, &h, sizeof(h))) {
        tt::SysvScopedWrLock lk(g_dss_lock);
        g_provs.erase(h);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI BOOL tt_CPReleaseContext(ULONG_PTR hProv, DWORD dwFlags)
{
    if (dwFlags) return fail(NTE_BAD_FLAGS_);
    tt::SysvScopedWrLock lk(g_dss_lock);
    auto it = g_provs.find(hProv);
    if (it == g_provs.end()) return fail(NTE_BAD_UID_);
    uint64_t pid = it->second->id;
    g_provs.erase(it);
    for (auto kit = g_keys.begin(); kit != g_keys.end(); ) {
        if (kit->second->prov_id == pid) kit = g_keys.erase(kit);
        else ++kit;
    }
    for (auto hit = g_hashes.begin(); hit != g_hashes.end(); ) {
        if (hit->second->prov_id == pid) hit = g_hashes.erase(hit);
        else ++hit;
    }
    return TRUE;
}

static WINAPI BOOL tt_CPGetProvParam(ULONG_PTR hProv, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    if (!pdwDataLen || !tt_mem_writable(pdwDataLen, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);

    switch (dwParam) {
    case PP_NAME_:
        return copy_out_param(pbData, pdwDataLen, p->prov_name.c_str(), (DWORD)p->prov_name.size() + 1);
    case PP_CONTAINER_:
    case PP_UNIQUE_CONTAINER_:
        if (p->no_container) return fail(NTE_BAD_KEYSET_);
        return copy_out_param(pbData, pdwDataLen, p->container_name.c_str(), (DWORD)p->container_name.size() + 1);
    case PP_PROVTYPE_:
        return copy_out_param(pbData, pdwDataLen, &p->prov_type, sizeof(DWORD));
    case PP_IMPTYPE_: {
        DWORD imp = 2u /* CRYPT_IMPL_SOFTWARE */;
        return copy_out_param(pbData, pdwDataLen, &imp, sizeof(DWORD));
    }
    case PP_VERSION_: {
        DWORD ver = 0x00000200u;
        return copy_out_param(pbData, pdwDataLen, &ver, sizeof(DWORD));
    }
    case PP_KEYSET_TYPE_: {
        DWORD kt = (p->flags & CRYPT_MACHINE_KEYSET_) ? CRYPT_MACHINE_KEYSET_ : 0u;
        return copy_out_param(pbData, pdwDataLen, &kt, sizeof(DWORD));
    }
    case PP_ENUMALGS_:
    case PP_ENUMALGS_EX_: {
        size_t total = sizeof(kDssAlgs) / sizeof(kDssAlgs[0]);
        DWORD idx = 0;
        {
            tt::SysvScopedWrLock lk(g_dss_lock);
            if (dwFlags & CRYPT_FIRST_) p->enum_alg_idx = 0;
            idx = p->enum_alg_idx;
            if (idx >= total) return fail(ERR_NO_MORE_ITEMS_);
        }
        BOOL ok = FALSE;
        if (dwParam == PP_ENUMALGS_) {
            PROV_ENUMALGS_ ea{};
            ea.aiAlgid = kDssAlgs[idx].aiAlgid;
            ea.dwBitLen = kDssAlgs[idx].dwDefaultLen;
            ea.dwNameLen = kDssAlgs[idx].dwNameLen;
            memcpy(ea.szName, kDssAlgs[idx].szName, sizeof(ea.szName));
            ok = copy_out_param(pbData, pdwDataLen, &ea, sizeof(ea));
        } else {
            ok = copy_out_param(pbData, pdwDataLen, &kDssAlgs[idx], sizeof(PROV_ENUMALGS_EX_));
        }
        if (ok && pbData) {
            tt::SysvScopedWrLock lk(g_dss_lock);
            if (p->enum_alg_idx == idx) p->enum_alg_idx++;
        }
        return ok;
    }
    case PP_ENUMCONTAINERS_: {
        std::vector<std::string> names;
        const char *pfx = (p->flags & CRYPT_MACHINE_KEYSET_) ? "M:" : "U:";
        DWORD idx = 0;
        {
            tt::SysvScopedWrLock lk(g_dss_lock);
            if (dwFlags & CRYPT_FIRST_) p->enum_cont_idx = 0;
            for (const auto &kv : g_containers) {
                if (kv.first.compare(0, 2, pfx) == 0) {
                    if (!tt::try_vec_grow(names, names.size() + 1u)) return fail(NTE_NO_MEMORY_);
                    std::string sub;
                    if (!tt::try_str_reserve(sub, kv.first.size() - 2)) return fail(NTE_NO_MEMORY_);
                    sub.assign(kv.first, 2, std::string::npos);
                    names.push_back(std::move(sub));
                }
            }
            idx = p->enum_cont_idx;
        }
        if (idx >= names.size()) return fail(ERR_NO_MORE_ITEMS_);
        DWORD maxl = 1;
        for (const auto &nm : names) maxl = std::max<DWORD>(maxl, (DWORD)nm.size() + 1);
        if (!pbData) { *pdwDataLen = maxl; return TRUE; }
        DWORD need = (DWORD)names[idx].size() + 1;
        if (*pdwDataLen < need) { *pdwDataLen = maxl; return fail(ERR_MORE_DATA_); }
        BOOL ok = copy_out_param(pbData, pdwDataLen, names[idx].c_str(), need);
        if (ok) {
            tt::SysvScopedWrLock lk(g_dss_lock);
            if (p->enum_cont_idx == idx) p->enum_cont_idx++;
        }
        return ok;
    }
    default:
        return fail(NTE_BAD_TYPE_);
    }
}

static WINAPI BOOL tt_CPSetProvParam(ULONG_PTR hProv, DWORD dwParam, const BYTE *pbData, DWORD dwFlags)
{
    (void)dwFlags;
    if (dwParam == PP_CLIENT_HWND_) {
        if (pbData && !tt_mem_readable(pbData, sizeof(void *))) return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    return fail(NTE_BAD_TYPE_);
}

static WINAPI BOOL tt_CPGenRandom(ULONG_PTR hProv, DWORD dwLen, BYTE *pbBuffer)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    if (dwLen == 0) return TRUE;
    if (!pbBuffer || !tt_mem_writable(pbBuffer, dwLen)) return fail(ERROR_INVALID_PARAMETER);
    size_t off = 0;
    while (off < (size_t)dwLen) {
        size_t chunk = std::min<size_t>((size_t)dwLen - off, (size_t)0x40000000u);
        if (RAND_bytes(pbBuffer + off, (int)chunk) != 1) return fail_ossl(NTE_FAIL_);
        off += chunk;
    }
    return TRUE;
}

static WINAPI BOOL tt_CPGenKey(ULONG_PTR hProv, DWORD Algid, DWORD dwFlags, ULONG_PTR *phKey)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    if (!phKey || !tt_mem_writable(phKey, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);

    DWORD alg = Algid;
    if (alg == AT_SIGNATURE_) alg = CALG_DSS_SIGN_;
    else if (alg == AT_KEYEXCHANGE_) alg = CALG_DH_SF_;

    DWORD req_bits = (dwFlags >> 16) & 0xFFFFu;
    auto k = tt::try_make_shared<DssKey>();
    if (!k) return fail(NTE_NO_MEMORY_);
    k->prov_id = p->id;
    k->algid = alg;
    k->flags = dwFlags & 0xFFFFu;

    if (alg == CALG_DSS_SIGN_) {
        DWORD bits = req_bits ? req_bits : 1024u;
        if (bits < 512 || bits > 1024) return fail(NTE_BAD_FLAGS_);
        if (bits & 63u) return fail(0xC000000Du /* STATUS_INVALID_PARAMETER */);
        k->bitlen = bits;
        k->pkey = gen_dsa_pkey(bits);
        if (!k->pkey) return fail(NTE_FAIL_);
        k->has_private = true;
    } else if (alg == CALG_DH_SF_ || alg == CALG_DH_EPHEM_) {
        if (p->prov_type == PROV_DSS_) return fail(NTE_BAD_ALGID_);
        bool base_dh = !strcasecmp(p->prov_name.c_str(), "Microsoft Base DSS and Diffie-Hellman Cryptographic Provider");
        DWORD max_bits = base_dh ? 1024u : 4096u;
        DWORD bits = req_bits ? req_bits : 1024u;
        if (bits < 512 || bits > max_bits || (bits & 63u)) return fail(NTE_BAD_FLAGS_);
        k->bitlen = bits;
        k->pkey = gen_dh_pkey(bits);
        if (!k->pkey) return fail(NTE_FAIL_);
        k->has_private = true;
    } else if (is_sym_alg(alg)) {
        DWORD bits = req_bits ? req_bits : sym_default_bits(alg);
        DWORD nbytes = sym_key_bytes(alg, bits);
        if (nbytes == 0 || nbytes > 64) return fail(NTE_BAD_FLAGS_);
        k->bitlen = bits;
        k->eff_bitlen = bits;
        k->raw_key.resize(nbytes);
        if (RAND_bytes(k->raw_key.data(), (int)nbytes) != 1) return fail_ossl(NTE_FAIL_);
        DWORD blk = sym_block_bytes(alg);
        if (blk) k->iv.assign(blk, 0);
    } else {
        return fail(NTE_BAD_ALGID_);
    }

    ULONG_PTR hk = 0;
    {
        tt::SysvScopedWrLock lk(g_dss_lock);
        hk = alloc_handle_locked(0x4Bu);
        if (!hk) return fail(NTE_NO_MEMORY_);
        std::shared_ptr<DssKey> dup;
        std::string sk;
        std::vector<BYTE> blob;
        bool save_container = false;
        if (alg == CALG_DSS_SIGN_) {
            dup = duplicate_key_obj(*k);
            if (!dup) return fail(NTE_NO_MEMORY_);
            if (!p->container_name.empty()) {
                sk = ((p->flags & CRYPT_MACHINE_KEYSET_) ? "M:" : "U:") + p->container_name;
                save_container = export_dsa_blob(*k, PRIVATEKEYBLOB_, blob);
            }
        } else if (alg == CALG_DH_SF_) {
            dup = duplicate_key_obj(*k);
            if (!dup) return fail(NTE_NO_MEMORY_);
        }
        auto cit = save_container ? g_containers.find(sk) : g_containers.end();
        bool add_container = save_container && cit == g_containers.end();
        if (add_container) {
            size_t b1 = 0, b2 = 0, total = 0;
            if (!tt::hash_insert_probe_bytes(g_keys, &b1) ||
                !tt::hash_insert_probe_bytes(g_containers, &b2, sk.size() + 1) ||
                !tt::checked_add(b1, b2, &total) ||
                !tt::try_alloc_probe(total)) {
                if (!blob.empty()) explicit_bzero(blob.data(), blob.size());
                return fail(NTE_NO_MEMORY_);
            }
            cit = g_containers.emplace(std::move(sk), PersistedContainer{}).first;
        } else {
            if (!tt::try_hash_insert_probe(g_keys)) {
                if (!blob.empty()) explicit_bzero(blob.data(), blob.size());
                return fail(NTE_NO_MEMORY_);
            }
        }
        if (save_container) {
            auto &cont = cit->second;
            if (!cont.sign_blob.empty()) explicit_bzero(cont.sign_blob.data(), cont.sign_blob.size());
            cont.sign_blob = std::move(blob);
            cont.sign_flags = k->flags;
        }
        if (alg == CALG_DSS_SIGN_) p->sign_key = std::move(dup);
        else if (alg == CALG_DH_SF_) p->exch_key = std::move(dup);
        g_keys.emplace(hk, k);
    }

    if (!tt_probe_poke_copy(phKey, &hk, sizeof(hk))) {
        tt::SysvScopedWrLock lk(g_dss_lock);
        g_keys.erase(hk);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI BOOL tt_CPDeriveKey(ULONG_PTR hProv, DWORD Algid, ULONG_PTR hBaseData, DWORD dwFlags, ULONG_PTR *phKey)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    auto h = lookup_hash(p->id, hBaseData);
    if (!h) return FALSE;
    if (!phKey || !tt_mem_writable(phKey, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    if (!is_sym_alg(Algid)) return fail(NTE_BAD_ALGID_);
    std::vector<BYTE> hdig;
    const EVP_MD *md = nullptr;
    {
        tt::CallLock hlk(&h->mtx);
        if (!finalize_hash(*h)) return fail_ossl(NTE_BAD_HASH_);
        hdig = h->digest;
        md = get_evp_md(h->is_hmac ? h->hmac_algid : h->algid);
    }

    DWORD req_bits = (dwFlags >> 16) & 0xFFFFu;
    DWORD bits = req_bits ? req_bits : sym_default_bits(Algid);
    DWORD nbytes = sym_key_bytes(Algid, bits);
    if (nbytes == 0 || nbytes > 64) {
        if (!hdig.empty()) explicit_bzero(hdig.data(), hdig.size());
        return fail(NTE_BAD_FLAGS_);
    }

    /* Microsoft CryptoAPI CryptDeriveKey standard expansion */
    if (!md) md = EVP_sha1();
    BYTE buf1[64], buf2[64];
    memset(buf1, 0x36, sizeof(buf1));
    memset(buf2, 0x5C, sizeof(buf2));
    for (size_t i = 0; i < hdig.size() && i < 64; i++) {
        buf1[i] ^= hdig[i];
        buf2[i] ^= hdig[i];
    }
    if (!hdig.empty()) explicit_bzero(hdig.data(), hdig.size());
    BYTE d1[EVP_MAX_MD_SIZE], d2[EVP_MAX_MD_SIZE];
    unsigned int l1 = 0, l2 = 0;
    bool ok = EVP_Digest(buf1, 64, d1, &l1, md, nullptr) == 1 &&
              EVP_Digest(buf2, 64, d2, &l2, md, nullptr) == 1;
    explicit_bzero(buf1, sizeof(buf1));
    explicit_bzero(buf2, sizeof(buf2));
    if (!ok) {
        explicit_bzero(d1, sizeof(d1));
        explicit_bzero(d2, sizeof(d2));
        return fail_ossl(NTE_FAIL_);
    }

    std::vector<BYTE> derived;
    derived.reserve(l1 + l2);
    derived.insert(derived.end(), d1, d1 + l1);
    derived.insert(derived.end(), d2, d2 + l2);
    explicit_bzero(d1, sizeof(d1));
    explicit_bzero(d2, sizeof(d2));

    auto k = tt::try_make_shared<DssKey>();
    if (!k) {
        if (!derived.empty()) explicit_bzero(derived.data(), derived.size());
        return fail(NTE_NO_MEMORY_);
    }
    k->prov_id = p->id;
    k->algid = Algid;
    k->flags = dwFlags & 0xFFFFu;
    k->bitlen = bits;
    k->eff_bitlen = bits;
    k->raw_key.assign(derived.begin(), derived.begin() + std::min<size_t>(nbytes, derived.size()));
    if (k->raw_key.size() < nbytes) k->raw_key.resize(nbytes, 0);
    explicit_bzero(derived.data(), derived.size());
    DWORD blk = sym_block_bytes(Algid);
    if (blk) k->iv.assign(blk, 0);

    ULONG_PTR hk = 0;
    {
        tt::SysvScopedWrLock lk(g_dss_lock);
        hk = alloc_handle_locked(0x4Bu);
        if (!hk || !tt::try_hash_insert_probe(g_keys)) return fail(NTE_NO_MEMORY_);
        g_keys.emplace(hk, k);
    }

    if (!tt_probe_poke_copy(phKey, &hk, sizeof(hk))) {
        tt::SysvScopedWrLock lk(g_dss_lock);
        g_keys.erase(hk);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI BOOL tt_CPDestroyKey(ULONG_PTR hProv, ULONG_PTR hKey)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    tt::SysvScopedWrLock lk(g_dss_lock);
    auto it = g_keys.find(hKey);
    if (it == g_keys.end() || it->second->prov_id != p->id) return fail(NTE_BAD_KEY_);
    g_keys.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_CPDuplicateKey(ULONG_PTR hProv, ULONG_PTR hKey, DWORD *pdwReserved, DWORD dwFlags, ULONG_PTR *phKey)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    if (pdwReserved || dwFlags) return fail(ERROR_INVALID_PARAMETER);
    if (!phKey || !tt_mem_writable(phKey, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    auto src = lookup_key(p->id, hKey);
    if (!src) return FALSE;
    std::shared_ptr<DssKey> dst;
    {
        tt::CallLock klk(&src->mtx);
        dst = duplicate_key_obj(*src);
    }
    if (!dst) return fail_ossl(NTE_FAIL_);
    ULONG_PTR hk = 0;
    {
        tt::SysvScopedWrLock lk(g_dss_lock);
        hk = alloc_handle_locked(0x4Bu);
        if (!hk || !tt::try_hash_insert_probe(g_keys)) return fail(NTE_NO_MEMORY_);
        g_keys.emplace(hk, dst);
    }
    if (!tt_probe_poke_copy(phKey, &hk, sizeof(hk))) {
        tt::SysvScopedWrLock lk(g_dss_lock);
        g_keys.erase(hk);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI BOOL tt_CPGetUserKey(ULONG_PTR hProv, DWORD dwKeySpec, ULONG_PTR *phUserKey)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    if (!phUserKey || !tt_mem_writable(phUserKey, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    std::shared_ptr<DssKey> src;
    {
        tt::SysvScopedRdLock lk(g_dss_lock);
        if (dwKeySpec == AT_SIGNATURE_) src = p->sign_key;
        else if (dwKeySpec == AT_KEYEXCHANGE_) src = p->exch_key;
    }
    if (!src) return fail(NTE_NO_KEY_);
    auto dst = duplicate_key_obj(*src);
    if (!dst) return fail(NTE_FAIL_);
    ULONG_PTR hk = 0;
    {
        tt::SysvScopedWrLock lk(g_dss_lock);
        hk = alloc_handle_locked(0x4Bu);
        if (!hk || !tt::try_hash_insert_probe(g_keys)) return fail(NTE_NO_MEMORY_);
        g_keys.emplace(hk, dst);
    }
    if (!tt_probe_poke_copy(phUserKey, &hk, sizeof(hk))) {
        tt::SysvScopedWrLock lk(g_dss_lock);
        g_keys.erase(hk);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI BOOL tt_CPGetKeyParam(ULONG_PTR hProv, ULONG_PTR hKey, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags)
{
    (void)dwFlags;
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    auto k = lookup_key(p->id, hKey);
    if (!k) return FALSE;
    if (!pdwDataLen || !tt_mem_writable(pdwDataLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);

    std::vector<BYTE> out;
    {
        tt::CallLock klk(&k->mtx);
        auto put_dw = [&](DWORD v) -> bool {
            if (!tt::try_vec_grow(out, sizeof(DWORD))) return false;
            out.resize(sizeof(DWORD));
            memcpy(out.data(), &v, sizeof(DWORD));
            return true;
        };
        switch (dwParam) {
        case KP_ALGID_:             if (!put_dw(k->algid)) return fail(NTE_NO_MEMORY_); break;
        case KP_KEYLEN_:            if (!put_dw(k->bitlen)) return fail(NTE_NO_MEMORY_); break;
        case KP_EFFECTIVE_KEYLEN_:  if (!put_dw(k->eff_bitlen ? k->eff_bitlen : k->bitlen)) return fail(NTE_NO_MEMORY_); break;
        case KP_BLOCKLEN_:          if (!put_dw(sym_block_bytes(k->algid) * 8u)) return fail(NTE_NO_MEMORY_); break;
        case KP_MODE_:              if (!put_dw(k->mode)) return fail(NTE_NO_MEMORY_); break;
        case KP_PADDING_:           if (!put_dw(k->padding)) return fail(NTE_NO_MEMORY_); break;
        case KP_PERMISSIONS_:       if (!put_dw(k->permissions)) return fail(NTE_NO_MEMORY_); break;
        case KP_IV_: {
            DWORD blk = sym_block_bytes(k->algid);
            if (blk == 0) return fail(NTE_BAD_TYPE_);
            if (!tt::try_vec_grow(out, blk)) return fail(NTE_NO_MEMORY_);
            if (k->iv.size() == blk) out.assign(k->iv.begin(), k->iv.end());
            else out.assign(blk, 0);
            break;
        }
        case KP_P_:
        case KP_Q_:
        case KP_G_: {
            if (!k->pkey) return fail(NTE_BAD_TYPE_);
            const char *pname = (dwParam == KP_P_) ? OSSL_PKEY_PARAM_FFC_P :
                                (dwParam == KP_Q_) ? OSSL_PKEY_PARAM_FFC_Q : OSSL_PKEY_PARAM_FFC_G;
            BIGNUM *bn = nullptr;
            if (EVP_PKEY_get_bn_param(k->pkey, pname, &bn) != 1 || !bn) return fail_ossl(NTE_BAD_TYPE_);
            size_t sz = (dwParam == KP_Q_) ? 20u : (size_t)(k->bitlen / 8u);
            if (!tt::try_vec_grow(out, sz)) { BN_free(bn); return fail(NTE_NO_MEMORY_); }
            out.assign(sz, 0);
            bool ok = bn_to_le_padded(bn, out.data(), sz);
            BN_free(bn);
            if (!ok) return fail_ossl(NTE_FAIL_);
            break;
        }
        default:
            return fail(NTE_BAD_TYPE_);
        }
    }
    return copy_out_param(pbData, pdwDataLen, out.data(), (DWORD)out.size());
}

static WINAPI BOOL tt_CPSetKeyParam(ULONG_PTR hProv, ULONG_PTR hKey, DWORD dwParam, const BYTE *pbData, DWORD dwFlags)
{
    (void)dwFlags;
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    auto k = lookup_key(p->id, hKey);
    if (!k) return FALSE;
    if (!pbData) return fail(ERROR_INVALID_PARAMETER);

    switch (dwParam) {
    case KP_IV_: {
        DWORD blk = 0;
        {
            tt::CallLock klk(&k->mtx);
            blk = sym_block_bytes(k->algid);
        }
        if (blk == 0) return fail(NTE_BAD_TYPE_);
        std::vector<BYTE> iv;
        if (!tt::try_vec_grow(iv, blk)) return fail(NTE_NO_MEMORY_);
        iv.resize(blk);
        if (!tt_peek_copy(iv.data(), pbData, blk)) return fail(ERROR_INVALID_PARAMETER);
        tt::CallLock klk(&k->mtx);
        if (sym_block_bytes(k->algid) != blk) return fail(NTE_BAD_TYPE_);
        k->iv = std::move(iv);
        k->enc_active = k->dec_active = false;
        k->enc_buffered = 0;
        return TRUE;
    }
    case KP_MODE_: {
        DWORD m = 0;
        if (!tt_peek_copy(&m, pbData, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
        if (m != CRYPT_MODE_CBC_ && m != CRYPT_MODE_ECB_ && m != CRYPT_MODE_CFB_)
            return fail(NTE_BAD_DATA_);
        tt::CallLock klk(&k->mtx);
        k->mode = m;
        k->enc_active = k->dec_active = false;
        k->enc_buffered = 0;
        return TRUE;
    }
    case KP_PADDING_: {
        DWORD v = 0;
        if (!tt_peek_copy(&v, pbData, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
        tt::CallLock klk(&k->mtx);
        k->padding = v;
        k->enc_active = k->dec_active = false;
        k->enc_buffered = 0;
        return TRUE;
    }
    case KP_PERMISSIONS_: {
        DWORD v = 0;
        if (!tt_peek_copy(&v, pbData, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
        tt::CallLock klk(&k->mtx);
        k->permissions = v;
        return TRUE;
    }
    case KP_EFFECTIVE_KEYLEN_: {
        DWORD v = 0;
        if (!tt_peek_copy(&v, pbData, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
        tt::CallLock klk(&k->mtx);
        k->eff_bitlen = v;
        k->enc_active = k->dec_active = false;
        k->enc_buffered = 0;
        return TRUE;
    }
    case KP_ALGID_: {
        DWORD new_alg = 0;
        if (!tt_peek_copy(&new_alg, pbData, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
        if (!is_sym_alg(new_alg)) return fail(NTE_BAD_ALGID_);
        DWORD def_bits = sym_default_bits(new_alg);
        DWORD need_bytes = sym_key_bytes(new_alg, def_bits);
        tt::CallLock klk(&k->mtx);
        if (need_bytes == 0 || k->raw_key.size() < need_bytes) return fail(NTE_BAD_LEN_);
        DWORD blk = sym_block_bytes(new_alg);
        if (blk && !tt::try_vec_grow(k->iv, blk)) return fail(NTE_NO_MEMORY_);
        k->algid = new_alg;
        k->bitlen = def_bits;
        k->eff_bitlen = def_bits;
        if (k->raw_key.size() > need_bytes) {
            explicit_bzero(k->raw_key.data() + need_bytes, k->raw_key.size() - need_bytes);
            k->raw_key.resize(need_bytes);
        }
        k->iv.assign(blk, 0);
        k->enc_cipher = nullptr;
        k->dec_cipher = nullptr;
        k->enc_active = k->dec_active = false;
        k->enc_buffered = 0;
        return TRUE;
    }
    default:
        return fail(NTE_BAD_TYPE_);
    }
}

static WINAPI BOOL tt_CPExportKey(ULONG_PTR hProv, ULONG_PTR hKey, ULONG_PTR hPubKey, DWORD dwBlobType,
                                  DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen)
{
    (void)hPubKey; (void)dwFlags;
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    auto k = lookup_key(p->id, hKey);
    if (!k) return FALSE;
    if (!pdwDataLen || !tt_mem_writable(pdwDataLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);

    std::vector<BYTE> blob;
    {
        tt::CallLock klk(&k->mtx);
        if (dwBlobType == PUBLICKEYBLOB_ || dwBlobType == PRIVATEKEYBLOB_) {
            if (dwBlobType == PRIVATEKEYBLOB_ && !(k->flags & CRYPT_EXPORTABLE_))
                return fail(NTE_BAD_KEY_STATE_);
            bool ok = false;
            if (k->algid == CALG_DSS_SIGN_) ok = export_dsa_blob(*k, dwBlobType, blob);
            else if (k->algid == CALG_DH_SF_ || k->algid == CALG_DH_EPHEM_) ok = export_dh_blob(*k, dwBlobType, blob);
            if (!ok) return fail_ossl(NTE_BAD_KEY_);
        } else if (dwBlobType == PLAINTEXTKEYBLOB_ || dwBlobType == OPAQUEKEYBLOB_) {
            if (dwBlobType == PLAINTEXTKEYBLOB_ && !(k->flags & CRYPT_EXPORTABLE_))
                return fail(NTE_BAD_KEY_STATE_);
            if (!is_sym_alg(k->algid) || k->raw_key.empty()) return fail(NTE_BAD_KEY_);
            DWORD want_len = sym_key_bytes(k->algid, k->bitlen);
            DWORD klen = (want_len > 0 && want_len <= k->raw_key.size()) ? want_len : (DWORD)k->raw_key.size();
            size_t bsz = sizeof(BLOBHEADER_) + sizeof(DWORD) + (size_t)klen;
            if (!tt::try_vec_grow(blob, bsz)) return fail(NTE_NO_MEMORY_);
            blob.resize(bsz);
            BLOBHEADER_ hdr{ (BYTE)dwBlobType, 2, 0, k->algid };
            memcpy(blob.data(), &hdr, sizeof(hdr));
            memcpy(blob.data() + sizeof(hdr), &klen, sizeof(DWORD));
            memcpy(blob.data() + sizeof(hdr) + sizeof(DWORD), k->raw_key.data(), klen);
        } else {
            return fail(NTE_BAD_TYPE_);
        }
    }

    BOOL ok = copy_out_param(pbData, pdwDataLen, blob.data(), (DWORD)blob.size());
    if (!blob.empty()) explicit_bzero(blob.data(), blob.size());
    return ok;
}

static WINAPI BOOL tt_CPImportKey(ULONG_PTR hProv, const BYTE *pbData, DWORD dwDataLen, ULONG_PTR hPubKey,
                                  DWORD dwFlags, ULONG_PTR *phKey)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    if (!pbData || dwDataLen < sizeof(BLOBHEADER_) || !phKey) return fail(ERROR_INVALID_PARAMETER);
    if (!tt_mem_readable(pbData, dwDataLen) || !tt_mem_writable(phKey, sizeof(ULONG_PTR)))
        return fail(ERROR_INVALID_PARAMETER);

    BLOBHEADER_ hdr{};
    memcpy(&hdr, pbData, sizeof(hdr));
    std::shared_ptr<DssKey> k;

    if ((hdr.bType == PUBLICKEYBLOB_ || hdr.bType == PRIVATEKEYBLOB_) && hdr.aiKeyAlg == CALG_DSS_SIGN_) {
        k = import_dsa_blob(p->id, pbData, dwDataLen, dwFlags & 0xFFFFu);
        if (!k) return fail(NTE_BAD_DATA_);
        if (k->has_private) {
            auto dup = duplicate_key_obj(*k);
            if (!dup) return fail(NTE_NO_MEMORY_);
            tt::SysvScopedWrLock lk(g_dss_lock);
            p->sign_key = std::move(dup);
        }
    } else if (hdr.bType == PRIVATEKEYBLOB_ && (hdr.aiKeyAlg == CALG_DH_SF_ || hdr.aiKeyAlg == CALG_DH_EPHEM_)) {
        if (hdr.bVersion != 2) return fail(NTE_BAD_VER_);
        k = import_dh_priv_blob(p->id, pbData, dwDataLen, dwFlags & 0xFFFFu);
        if (!k) return fail(NTE_BAD_DATA_);
        if (hdr.aiKeyAlg == CALG_DH_SF_) {
            auto dup = duplicate_key_obj(*k);
            if (!dup) return fail(NTE_NO_MEMORY_);
            tt::SysvScopedWrLock lk(g_dss_lock);
            p->exch_key = std::move(dup);
        }
    } else if (hdr.bType == PUBLICKEYBLOB_ && (hdr.aiKeyAlg == CALG_DH_SF_ || hdr.aiKeyAlg == CALG_DH_EPHEM_) && hPubKey) {
        /* DH key agreement: combine peer public key blob with local DH private key hPubKey */
        if (hdr.bVersion != 2) return fail(NTE_BAD_VER_);
        auto local = lookup_key(p->id, hPubKey);
        if (!local) return fail(NTE_BAD_KEY_);
        if (dwDataLen < sizeof(BLOBHEADER_) + sizeof(DSSPUBKEY_)) return fail(NTE_BAD_DATA_);
        DSSPUBKEY_ dp{};
        memcpy(&dp, pbData + sizeof(BLOBHEADER_), sizeof(dp));
        if ((dp.magic != MAGIC_DH1_ && dp.magic != MAGIC_DH3_) ||
            dp.bitlen < 512 || dp.bitlen > 4096 || (dp.bitlen & 63u))
            return fail(NTE_BAD_DATA_);
        size_t key_size = dp.bitlen / 8u;
        if (dwDataLen < sizeof(BLOBHEADER_) + sizeof(DSSPUBKEY_) + key_size)
            return fail(NTE_BAD_DATA_);
        EVP_PKEY *local_pkey = nullptr;
        {
            tt::CallLock klk(&local->mtx);
            if (!local->pkey || !local->has_private || EVP_PKEY_up_ref(local->pkey) != 1)
                return fail(NTE_BAD_KEY_);
            local_pkey = local->pkey;
        }
        BIGNUM *p_bn = nullptr, *g_bn = nullptr;
        BIGNUM *peer_y = le_to_bn(pbData + sizeof(BLOBHEADER_) + sizeof(DSSPUBKEY_), key_size);
        EVP_PKEY *peer_pkey = nullptr;
        if (peer_y &&
            EVP_PKEY_get_bn_param(local_pkey, OSSL_PKEY_PARAM_FFC_P, &p_bn) == 1 &&
            EVP_PKEY_get_bn_param(local_pkey, OSSL_PKEY_PARAM_FFC_G, &g_bn) == 1) {
            OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
            EVP_PKEY_CTX *fctx = EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr);
            if (bld && fctx &&
                OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_P, p_bn) &&
                OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_G, g_bn) &&
                OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PUB_KEY, peer_y)) {
                OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
                if (params) {
                    if (EVP_PKEY_fromdata_init(fctx) <= 0 || EVP_PKEY_fromdata(fctx, &peer_pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
                        peer_pkey = nullptr;
                        ERR_clear_error();
                    }
                    OSSL_PARAM_free(params);
                }
            }
            EVP_PKEY_CTX_free(fctx);
            OSSL_PARAM_BLD_free(bld);
        }
        BN_free(p_bn); BN_free(g_bn); BN_free(peer_y);
        if (!peer_pkey) { EVP_PKEY_free(local_pkey); return fail(NTE_BAD_DATA_); }

        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(local_pkey, nullptr);
        EVP_PKEY_free(local_pkey);
        size_t slen = 0;
        std::vector<BYTE> secret;
        bool dok = dctx &&
                   EVP_PKEY_derive_init(dctx) == 1 &&
                   EVP_PKEY_derive_set_peer(dctx, peer_pkey) == 1 &&
                   EVP_PKEY_derive(dctx, nullptr, &slen) == 1 && slen > 0;
        if (dok) {
            secret.resize(slen);
            dok = EVP_PKEY_derive(dctx, secret.data(), &slen) == 1;
            secret.resize(slen);
        }
        EVP_PKEY_CTX_free(dctx);
        EVP_PKEY_free(peer_pkey);
        if (!dok || secret.empty()) {
            if (!secret.empty()) explicit_bzero(secret.data(), secret.size());
            return fail_ossl(NTE_FAIL_);
        }
        /* Keep full DH agreed secret so KP_ALGID can select RC4/DES/3DES_112/3DES without over-reading */
        k = tt::try_make_shared<DssKey>();
        if (!k) {
            if (!secret.empty()) explicit_bzero(secret.data(), secret.size());
            return fail(NTE_NO_MEMORY_);
        }
        k->prov_id = p->id;
        k->algid = CALG_RC4_;
        k->flags = dwFlags & 0xFFFFu;
        k->raw_key = std::move(secret);
        k->bitlen = (DWORD)(std::min<size_t>(k->raw_key.size(), 16u) * 8u);
        k->eff_bitlen = k->bitlen;
    } else if (hdr.bType == PLAINTEXTKEYBLOB_ || hdr.bType == OPAQUEKEYBLOB_) {
        if (hdr.bVersion != 2 || !is_sym_alg(hdr.aiKeyAlg) || dwDataLen < sizeof(BLOBHEADER_) + sizeof(DWORD))
            return fail(NTE_BAD_DATA_);
        DWORD klen = 0;
        memcpy(&klen, pbData + sizeof(BLOBHEADER_), sizeof(DWORD));
        size_t need = 0;
        if (klen == 0 || klen > 64 || !tt::checked_add((size_t)(sizeof(BLOBHEADER_) + sizeof(DWORD)), (size_t)klen, &need) || need > dwDataLen)
            return fail(NTE_BAD_DATA_);
        if ((hdr.aiKeyAlg == CALG_DES_ && klen != 8) ||
            (hdr.aiKeyAlg == CALG_3DES_112_ && klen != 16) ||
            (hdr.aiKeyAlg == CALG_3DES_ && klen != 24))
            return fail(NTE_BAD_DATA_);
        k = tt::try_make_shared<DssKey>();
        if (!k) return fail(NTE_NO_MEMORY_);
        k->prov_id = p->id;
        k->algid = hdr.aiKeyAlg;
        k->flags = dwFlags & 0xFFFFu;
        k->raw_key.assign(pbData + sizeof(BLOBHEADER_) + sizeof(DWORD), pbData + need);
        k->bitlen = klen * 8u;
        k->eff_bitlen = k->bitlen;
        DWORD blk = sym_block_bytes(hdr.aiKeyAlg);
        if (blk) k->iv.assign(blk, 0);
    } else {
        return fail(NTE_BAD_TYPE_);
    }

    ULONG_PTR hk = 0;
    {
        tt::SysvScopedWrLock lk(g_dss_lock);
        hk = alloc_handle_locked(0x4Bu);
        if (!hk || !tt::try_hash_insert_probe(g_keys)) return fail(NTE_NO_MEMORY_);
        g_keys.emplace(hk, k);
    }
    if (!tt_probe_poke_copy(phKey, &hk, sizeof(hk))) {
        tt::SysvScopedWrLock lk(g_dss_lock);
        g_keys.erase(hk);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

struct WipedBuf {
    BYTE *p = nullptr;
    size_t n = 0;
    BYTE inline_buf[4096];
    bool alloc(size_t sz)
    {
        reset();
        if (!sz) return true;
        if (sz <= sizeof(inline_buf)) {
            p = inline_buf;
            n = sz;
            return true;
        }
        p = (BYTE *)malloc(sz);
        if (!p) return false;
        n = sz;
        return true;
    }
    void reset()
    {
        if (p) {
            explicit_bzero(p, n);
            if (p != inline_buf) free(p);
            p = nullptr;
            n = 0;
        }
    }
    ~WipedBuf() { reset(); }
    WipedBuf() = default;
    WipedBuf(const WipedBuf &) = delete;
    WipedBuf &operator=(const WipedBuf &) = delete;
};

static bool evp_cipher_update_chunked(EVP_CIPHER_CTX *ctx, bool encrypt, BYTE *out, size_t out_cap,
                                      size_t *out_len, const BYTE *in, size_t in_len)
{
    /* Chunk <= INT_MAX (multiple of all block sizes) so single calls >2 GiB never truncate int length. */
    constexpr size_t kChunk = 16u * 1024u * 1024u;
    size_t pos = 0, out_pos = 0;
    while (pos < in_len) {
        int step = (int)std::min<size_t>(in_len - pos, kChunk);
        int wrote = 0;
        int ok = encrypt ? EVP_EncryptUpdate(ctx, out + out_pos, &wrote, in + pos, step)
                         : EVP_DecryptUpdate(ctx, out + out_pos, &wrote, in + pos, step);
        if (ok != 1 || wrote < 0 || (size_t)wrote > out_cap - out_pos) return false;
        out_pos += (size_t)wrote;
        pos += (size_t)step;
    }
    *out_len = out_pos;
    return true;
}

static WINAPI BOOL tt_CPEncrypt(ULONG_PTR hProv, ULONG_PTR hKey, ULONG_PTR hHash, BOOL Final, DWORD dwFlags,
                                BYTE *pbData, DWORD *pdwDataLen, DWORD dwBufLen)
{
    (void)dwFlags;
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    auto k = lookup_key(p->id, hKey);
    if (!k) return FALSE;
    std::shared_ptr<DssHash> h;
    if (hHash) {
        h = lookup_hash(p->id, hHash);
        if (!h) return FALSE;
    }
    if (!pdwDataLen || !tt_mem_writable(pdwDataLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);

    DWORD in_len = 0;
    if (!tt_peek_copy(&in_len, pdwDataLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);

    auto calc_need = [&](DWORD *out_sz) -> bool {
        if (!is_sym_alg(k->algid) || k->raw_key.empty()) { fail(NTE_BAD_KEY_); return false; }
        DWORD blk = sym_block_bytes(k->algid);
        uint64_t total_in = (uint64_t)k->enc_buffered + (uint64_t)in_len;
        uint64_t out_need_sz = (uint64_t)in_len;
        if (blk > 0) {
            if (Final) {
                if (k->padding == 0) {
                    if ((total_in % blk) != 0) { fail(NTE_BAD_DATA_); return false; }
                    out_need_sz = total_in;
                } else {
                    out_need_sz = ((total_in / blk) + 1ull) * (uint64_t)blk;
                }
            } else {
                out_need_sz = (total_in / blk) * (uint64_t)blk;
            }
        }
        if (out_need_sz > (uint64_t)UINT32_MAX) { fail(NTE_BAD_LEN_); return false; }
        *out_sz = (DWORD)out_need_sz;
        return true;
    };

    DWORD out_need = 0;
    {
        tt::CallLock klk(&k->mtx);
        if (!calc_need(&out_need)) return FALSE;
    }

    if (!pbData) {
        if (!tt_poke_copy(pdwDataLen, &out_need, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    if (dwBufLen < out_need) {
        if (!tt_poke_copy(pdwDataLen, &out_need, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
        return fail(ERR_MORE_DATA_);
    }
    if (in_len > 0 && !tt_mem_readable(pbData, in_len)) return fail(ERROR_INVALID_PARAMETER);
    if (out_need > 0 && !tt_mem_writable(pbData, out_need)) return fail(ERROR_INVALID_PARAMETER);

    WipedBuf in_buf;
    if (in_len > 0) {
        if (!in_buf.alloc(in_len)) return fail(NTE_NO_MEMORY_);
        if (!tt_peek_copy(in_buf.p, pbData, in_len)) return fail(ERROR_INVALID_PARAMETER);
    }

    WipedBuf out;
    DWORD total = 0;
    bool more_data = false;
    {
        /* Lock order: h->mtx (if present) before k->mtx */
        tt::CallLock hlk(h ? &h->mtx : nullptr);
        tt::CallLock klk(&k->mtx);

        if (!calc_need(&out_need)) return FALSE;
        if (dwBufLen < out_need) {
            total = out_need;
            more_data = true;
        } else {
            DWORD blk = sym_block_bytes(k->algid);
            uint64_t total_in = (uint64_t)k->enc_buffered + (uint64_t)in_len;
            size_t buf_sz = 0;
            if (!tt::checked_add((size_t)out_need, (size_t)blk + 16u, &buf_sz)) return fail(NTE_BAD_LEN_);
            if (!out.alloc(buf_sz)) return fail(NTE_NO_MEMORY_);

            if (h && h->finished) return fail(NTE_BAD_HASH_STATE_);

            if (!k->enc_active) {
                const EVP_CIPHER *ciph = fetch_sym_cipher(k->algid, k->mode);
                if (!ciph) return fail_ossl(NTE_FAIL_);
                DWORD eff_bits = (k->algid == CALG_RC2_) ? (k->eff_bitlen ? k->eff_bitlen : k->bitlen) : 0u;
                if (blk && k->iv.size() < blk) {
                    if (!tt::try_vec_grow(k->iv, blk)) return fail(NTE_NO_MEMORY_);
                    k->iv.assign(blk, 0);
                }
                const BYTE *ivp = (blk && !k->iv.empty()) ? k->iv.data() : nullptr;
                if (k->enc_ctx && k->enc_cipher == ciph && k->enc_eff_bits == eff_bits) {
                    const BYTE *kp = (k->algid == CALG_RC4_) ? k->raw_key.data() : nullptr;
                    if (EVP_EncryptInit_ex(k->enc_ctx, nullptr, nullptr, kp, ivp) != 1) {
                        EVP_CIPHER_CTX_free(k->enc_ctx);
                        k->enc_ctx = nullptr;
                        k->enc_cipher = nullptr;
                        return fail_ossl(NTE_FAIL_);
                    }
                } else {
                    if (!k->enc_ctx) k->enc_ctx = EVP_CIPHER_CTX_new();
                    else EVP_CIPHER_CTX_reset(k->enc_ctx);
                    k->enc_cipher = nullptr;
                    if (!k->enc_ctx) return fail_ossl(NTE_FAIL_);
                    if (EVP_EncryptInit_ex(k->enc_ctx, ciph, nullptr, nullptr, nullptr) != 1)
                        return fail_ossl(NTE_FAIL_);
                    if (k->algid == CALG_RC4_ || k->algid == CALG_RC2_) {
                        int klen = (int)std::min<size_t>(k->raw_key.size(), (size_t)((k->bitlen + 7u) / 8u));
                        if (klen <= 0 || (size_t)klen > k->raw_key.size() ||
                            EVP_CIPHER_CTX_set_key_length(k->enc_ctx, klen) != 1)
                            return fail_ossl(NTE_BAD_KEY_);
                        if (k->algid == CALG_RC2_) {
                            if (EVP_CIPHER_CTX_ctrl(k->enc_ctx, EVP_CTRL_SET_RC2_KEY_BITS, (int)eff_bits, nullptr) != 1)
                                return fail_ossl(NTE_BAD_KEY_);
                        }
                    } else {
                        int req_kl = EVP_CIPHER_get_key_length(ciph);
                        if (req_kl <= 0 || k->raw_key.size() < (size_t)req_kl) return fail(NTE_BAD_KEY_);
                    }
                    if (EVP_EncryptInit_ex(k->enc_ctx, nullptr, nullptr, k->raw_key.data(), ivp) != 1)
                        return fail_ossl(NTE_FAIL_);
                    k->enc_cipher = ciph;
                    k->enc_eff_bits = eff_bits;
                }
                if (blk) EVP_CIPHER_CTX_set_padding(k->enc_ctx, k->padding ? 1 : 0);
                k->enc_active = true;
                k->enc_buffered = 0;
            }

            /* Optional hash before encryption (only after cipher init succeeds so hHash stays clean on error) */
            if (h && in_len > 0 && !hash_update(*h, in_buf.p, in_len)) return fail_ossl(NTE_FAIL_);

            size_t len1 = 0;
            int len2 = 0;
            bool ok = true;
            if (in_len > 0) ok = evp_cipher_update_chunked(k->enc_ctx, true, out.p, buf_sz, &len1, in_buf.p, in_len);
            if (ok && Final) {
                ok = EVP_EncryptFinal_ex(k->enc_ctx, out.p + len1, &len2) == 1 &&
                     len2 >= 0 && (size_t)len2 <= buf_sz - len1;
                k->enc_active = false;
                k->enc_buffered = 0;
            } else if (ok) {
                k->enc_buffered = blk ? (size_t)(total_in % blk) : 0;
            }
            if (!ok) {
                EVP_CIPHER_CTX_free(k->enc_ctx);
                k->enc_ctx = nullptr;
                k->enc_cipher = nullptr;
                k->enc_active = false;
                k->enc_buffered = 0;
                return fail_ossl(NTE_FAIL_);
            }
            size_t total_sz = len1 + (size_t)len2;
            if (total_sz > (size_t)UINT32_MAX) return fail(NTE_BAD_LEN_);
            total = (DWORD)total_sz;
            if (total > dwBufLen) more_data = true;
        }
    }
    if (more_data) {
        if (!tt_poke_copy(pdwDataLen, &total, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
        return fail(ERR_MORE_DATA_);
    }
    if (total > 0 && (!tt_mem_writable(pbData, total) || !tt_poke_copy(pbData, out.p, total)))
        return fail(ERROR_INVALID_PARAMETER);
    if (!tt_poke_copy(pdwDataLen, &total, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_CPDecrypt(ULONG_PTR hProv, ULONG_PTR hKey, ULONG_PTR hHash, BOOL Final, DWORD dwFlags,
                                BYTE *pbData, DWORD *pdwDataLen)
{
    (void)dwFlags;
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    auto k = lookup_key(p->id, hKey);
    if (!k) return FALSE;
    std::shared_ptr<DssHash> h;
    if (hHash) {
        h = lookup_hash(p->id, hHash);
        if (!h) return FALSE;
    }
    if (!pbData || !pdwDataLen || !tt_mem_writable(pdwDataLen, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);

    DWORD in_len = 0;
    if (!tt_peek_copy(&in_len, pdwDataLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (in_len > 0 && !tt_mem_writable(pbData, in_len)) return fail(ERROR_INVALID_PARAMETER);

    WipedBuf in_buf;
    if (in_len > 0) {
        if (!in_buf.alloc(in_len)) return fail(NTE_NO_MEMORY_);
        if (!tt_peek_copy(in_buf.p, pbData, in_len)) return fail(ERROR_INVALID_PARAMETER);
    }

    WipedBuf out;
    DWORD total = 0;
    {
        /* Lock order: h->mtx (if present) before k->mtx */
        tt::CallLock hlk(h ? &h->mtx : nullptr);
        tt::CallLock klk(&k->mtx);

        if (!is_sym_alg(k->algid) || k->raw_key.empty()) return fail(NTE_BAD_KEY_);
        DWORD blk = sym_block_bytes(k->algid);
        if (blk > 0 && (in_len % blk) != 0) return fail(NTE_BAD_DATA_);

        size_t buf_sz = 0;
        if (!tt::checked_add((size_t)in_len, (size_t)blk + 16u, &buf_sz)) return fail(NTE_BAD_LEN_);
        if (!out.alloc(buf_sz)) return fail(NTE_NO_MEMORY_);

        if (!k->dec_active) {
            const EVP_CIPHER *ciph = fetch_sym_cipher(k->algid, k->mode);
            if (!ciph) return fail_ossl(NTE_FAIL_);
            DWORD eff_bits = (k->algid == CALG_RC2_) ? (k->eff_bitlen ? k->eff_bitlen : k->bitlen) : 0u;
            if (blk && k->iv.size() < blk) {
                if (!tt::try_vec_grow(k->iv, blk)) return fail(NTE_NO_MEMORY_);
                k->iv.assign(blk, 0);
            }
            const BYTE *ivp = (blk && !k->iv.empty()) ? k->iv.data() : nullptr;
            if (k->dec_ctx && k->dec_cipher == ciph && k->dec_eff_bits == eff_bits) {
                const BYTE *kp = (k->algid == CALG_RC4_) ? k->raw_key.data() : nullptr;
                if (EVP_DecryptInit_ex(k->dec_ctx, nullptr, nullptr, kp, ivp) != 1) {
                    EVP_CIPHER_CTX_free(k->dec_ctx);
                    k->dec_ctx = nullptr;
                    k->dec_cipher = nullptr;
                    return fail_ossl(NTE_FAIL_);
                }
            } else {
                if (!k->dec_ctx) k->dec_ctx = EVP_CIPHER_CTX_new();
                else EVP_CIPHER_CTX_reset(k->dec_ctx);
                k->dec_cipher = nullptr;
                if (!k->dec_ctx) return fail_ossl(NTE_FAIL_);
                if (EVP_DecryptInit_ex(k->dec_ctx, ciph, nullptr, nullptr, nullptr) != 1)
                    return fail_ossl(NTE_FAIL_);
                if (k->algid == CALG_RC4_ || k->algid == CALG_RC2_) {
                    int klen = (int)std::min<size_t>(k->raw_key.size(), (size_t)((k->bitlen + 7u) / 8u));
                    if (klen <= 0 || (size_t)klen > k->raw_key.size() ||
                        EVP_CIPHER_CTX_set_key_length(k->dec_ctx, klen) != 1)
                        return fail_ossl(NTE_BAD_KEY_);
                    if (k->algid == CALG_RC2_) {
                        if (EVP_CIPHER_CTX_ctrl(k->dec_ctx, EVP_CTRL_SET_RC2_KEY_BITS, (int)eff_bits, nullptr) != 1)
                            return fail_ossl(NTE_BAD_KEY_);
                    }
                } else {
                    int req_kl = EVP_CIPHER_get_key_length(ciph);
                    if (req_kl <= 0 || k->raw_key.size() < (size_t)req_kl) return fail(NTE_BAD_KEY_);
                }
                if (EVP_DecryptInit_ex(k->dec_ctx, nullptr, nullptr, k->raw_key.data(), ivp) != 1)
                    return fail_ossl(NTE_FAIL_);
                k->dec_cipher = ciph;
                k->dec_eff_bits = eff_bits;
            }
            /* Disable OpenSSL's internal block holdback so non-final CAPI streaming chunks decrypt in-place immediately;
             * validate and strip PKCS#5 padding explicitly on Final=TRUE. */
            if (blk) EVP_CIPHER_CTX_set_padding(k->dec_ctx, 0);
            k->dec_active = true;
        }

        size_t len1 = 0;
        int len2 = 0;
        bool ok = true;
        if (in_len > 0) ok = evp_cipher_update_chunked(k->dec_ctx, false, out.p, buf_sz, &len1, in_buf.p, in_len);
        if (ok && Final) {
            ok = EVP_DecryptFinal_ex(k->dec_ctx, out.p + len1, &len2) == 1 &&
                 len2 >= 0 && (size_t)len2 <= buf_sz - len1;
            k->dec_active = false;
        }
        if (!ok || len1 + (size_t)len2 > (size_t)in_len) {
            EVP_CIPHER_CTX_free(k->dec_ctx);
            k->dec_ctx = nullptr;
            k->dec_cipher = nullptr;
            k->dec_active = false;
            return fail_ossl(NTE_BAD_DATA_);
        }
        total = (DWORD)(len1 + (size_t)len2);
        if (Final && blk > 0 && k->padding != 0) {
            if (total < blk) return fail(NTE_BAD_DATA_);
            BYTE pad = out.p[total - 1];
            unsigned bad_pad = (pad == 0 || pad > blk) ? 1u : 0u;
            size_t check_len = bad_pad ? 0u : (size_t)pad;
            for (size_t i = 0; i < check_len; i++) {
                bad_pad |= (unsigned)(out.p[total - 1 - i] ^ pad);
            }
            if (bad_pad != 0) return fail(NTE_BAD_DATA_);
            total -= (DWORD)pad;
        }
        /* Optional hash after decryption (hash host buffer before wiping) */
        if (h && total > 0) {
            if (h->finished) return fail(NTE_BAD_HASH_STATE_);
            if (!hash_update(*h, out.p, total)) return fail_ossl(NTE_FAIL_);
        }
    }
    if (total > 0 && (!tt_mem_writable(pbData, total) || !tt_poke_copy(pbData, out.p, total)))
        return fail(ERROR_INVALID_PARAMETER);
    if (!tt_poke_copy(pdwDataLen, &total, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_CPCreateHash(ULONG_PTR hProv, DWORD Algid, ULONG_PTR hKey, DWORD dwFlags, ULONG_PTR *phHash)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    if (dwFlags) return fail(NTE_BAD_FLAGS_);
    if (!phHash || !tt_mem_writable(phHash, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);

    auto h = tt::try_make_shared<DssHash>();
    if (!h) return fail(NTE_NO_MEMORY_);
    h->prov_id = p->id;
    h->algid = Algid;

    if (Algid == CALG_HMAC_) {
        auto k = lookup_key(p->id, hKey);
        if (!k) return FALSE;
        tt::CallLock klk(&k->mtx);
        if (k->raw_key.empty()) return fail(NTE_BAD_KEY_);
        h->is_hmac = true;
        h->hmac_algid = CALG_SHA1_;
        DWORD want_len = sym_key_bytes(k->algid, k->bitlen);
        size_t eff_len = (want_len > 0 && want_len <= k->raw_key.size()) ? (size_t)want_len : k->raw_key.size();
        if (!tt::try_vec_grow(h->hmac_key, eff_len)) return fail(NTE_NO_MEMORY_);
        h->hmac_key.assign(k->raw_key.begin(), k->raw_key.begin() + eff_len);
    } else {
        if (hKey) return fail(NTE_BAD_KEY_);
        const EVP_MD *md = get_evp_md(Algid);
        if (!md) return fail(NTE_BAD_ALGID_);
        h->md_ctx = EVP_MD_CTX_new();
        if (!h->md_ctx || EVP_DigestInit_ex(h->md_ctx, md, nullptr) != 1)
            return fail_ossl(NTE_FAIL_);
    }

    ULONG_PTR hh = 0;
    {
        tt::SysvScopedWrLock lk(g_dss_lock);
        hh = alloc_handle_locked(0x48u);
        if (!hh || !tt::try_hash_insert_probe(g_hashes)) return fail(NTE_NO_MEMORY_);
        g_hashes.emplace(hh, h);
    }
    if (!tt_probe_poke_copy(phHash, &hh, sizeof(hh))) {
        tt::SysvScopedWrLock lk(g_dss_lock);
        g_hashes.erase(hh);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI BOOL tt_CPDestroyHash(ULONG_PTR hProv, ULONG_PTR hHash)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    tt::SysvScopedWrLock lk(g_dss_lock);
    auto it = g_hashes.find(hHash);
    if (it == g_hashes.end() || it->second->prov_id != p->id) return fail(NTE_BAD_HASH_);
    g_hashes.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_CPDuplicateHash(ULONG_PTR hProv, ULONG_PTR hHash, DWORD *pdwReserved, DWORD dwFlags, ULONG_PTR *phHash)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    if (pdwReserved || dwFlags) return fail(ERROR_INVALID_PARAMETER);
    if (!phHash || !tt_mem_writable(phHash, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    auto src = lookup_hash(p->id, hHash);
    if (!src) return FALSE;

    auto dst = tt::try_make_shared<DssHash>();
    if (!dst) return fail(NTE_NO_MEMORY_);
    {
        tt::CallLock hlk(&src->mtx);
        dst->prov_id = src->prov_id;
        dst->algid = src->algid;
        dst->hmac_algid = src->hmac_algid;
        dst->is_hmac = src->is_hmac;
        dst->finished = src->finished;
        dst->hmac_key = src->hmac_key;
        dst->digest = src->digest;
        if (src->mac_ctx) {
            dst->mac_ctx = EVP_MAC_CTX_dup(src->mac_ctx);
            if (!dst->mac_ctx) return fail_ossl(NTE_FAIL_);
        }
        if (src->md_ctx) {
            dst->md_ctx = EVP_MD_CTX_new();
            if (!dst->md_ctx || EVP_MD_CTX_copy_ex(dst->md_ctx, src->md_ctx) != 1)
                return fail_ossl(NTE_FAIL_);
        }
    }

    ULONG_PTR hh = 0;
    {
        tt::SysvScopedWrLock lk(g_dss_lock);
        hh = alloc_handle_locked(0x48u);
        if (!hh || !tt::try_hash_insert_probe(g_hashes)) return fail(NTE_NO_MEMORY_);
        g_hashes.emplace(hh, dst);
    }
    if (!tt_probe_poke_copy(phHash, &hh, sizeof(hh))) {
        tt::SysvScopedWrLock lk(g_dss_lock);
        g_hashes.erase(hh);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI BOOL tt_CPHashData(ULONG_PTR hProv, ULONG_PTR hHash, const BYTE *pbData, DWORD dwDataLen, DWORD dwFlags)
{
    (void)dwFlags;
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    auto h = lookup_hash(p->id, hHash);
    if (!h) return FALSE;
    if (dwDataLen > 0 && (!pbData || !tt_mem_readable(pbData, dwDataLen))) return fail(ERROR_INVALID_PARAMETER);
    tt::CallLock hlk(&h->mtx);
    if (h->finished) return fail(NTE_BAD_HASH_STATE_);
    if (dwDataLen == 0) return TRUE;
    return hash_update(*h, pbData, dwDataLen) ? TRUE : fail_ossl(NTE_FAIL_);
}

static WINAPI BOOL tt_CPHashSessionKey(ULONG_PTR hProv, ULONG_PTR hHash, ULONG_PTR hKey, DWORD dwFlags)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    auto h = lookup_hash(p->id, hHash);
    if (!h) return FALSE;
    auto k = lookup_key(p->id, hKey);
    if (!k) return FALSE;
    /* Lock order: h->mtx before k->mtx */
    tt::CallLock hlk(&h->mtx);
    tt::CallLock klk(&k->mtx);
    if (h->finished) return fail(NTE_BAD_HASH_STATE_);
    if (k->raw_key.empty()) return fail(NTE_BAD_KEY_);
    DWORD want_len = sym_key_bytes(k->algid, k->bitlen);
    size_t eff_len = (want_len > 0 && want_len <= k->raw_key.size()) ? (size_t)want_len : k->raw_key.size();
    std::vector<BYTE> data(k->raw_key.begin(), k->raw_key.begin() + eff_len);
    if (!(dwFlags & 1u /* CRYPT_LITTLE_ENDIAN */))
        std::reverse(data.begin(), data.end());
    BOOL ok = hash_update(*h, data.data(), data.size()) ? TRUE : fail_ossl(NTE_FAIL_);
    explicit_bzero(data.data(), data.size());
    return ok;
}

static WINAPI BOOL tt_CPGetHashParam(ULONG_PTR hProv, ULONG_PTR hHash, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags)
{
    (void)dwFlags;
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    auto h = lookup_hash(p->id, hHash);
    if (!h) return FALSE;
    if (!pdwDataLen || !tt_mem_writable(pdwDataLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);

    switch (dwParam) {
    case HP_ALGID_: {
        DWORD alg = 0;
        { tt::CallLock hlk(&h->mtx); alg = h->algid; }
        return copy_out_param(pbData, pdwDataLen, &alg, sizeof(DWORD));
    }
    case HP_HASHSIZE_: {
        DWORD sz = 0;
        {
            tt::CallLock hlk(&h->mtx);
            const EVP_MD *md = get_evp_md(h->is_hmac ? h->hmac_algid : h->algid);
            sz = md ? (DWORD)EVP_MD_size(md) : 20u;
        }
        return copy_out_param(pbData, pdwDataLen, &sz, sizeof(DWORD));
    }
    case HP_HASHVAL_: {
        DWORD cap = 0;
        memcpy(&cap, pdwDataLen, sizeof(DWORD));
        DWORD sz = 0;
        {
            tt::CallLock hlk(&h->mtx);
            const EVP_MD *md = get_evp_md(h->is_hmac ? h->hmac_algid : h->algid);
            sz = h->finished ? (DWORD)h->digest.size() : (md ? (DWORD)EVP_MD_size(md) : 20u);
        }
        if (!pbData) { *pdwDataLen = sz; return TRUE; }
        if (cap < sz) { *pdwDataLen = sz; return fail(ERR_MORE_DATA_); }
        if (!tt_mem_writable(pbData, sz)) return fail(ERROR_INVALID_PARAMETER);
        std::vector<BYTE> dig;
        {
            tt::CallLock hlk(&h->mtx);
            if (!finalize_hash(*h)) return fail_ossl(NTE_BAD_HASH_);
            dig = h->digest;
        }
        return copy_out_param(pbData, pdwDataLen, dig.data(), (DWORD)dig.size());
    }
    default:
        return fail(NTE_BAD_TYPE_);
    }
}

static WINAPI BOOL tt_CPSetHashParam(ULONG_PTR hProv, ULONG_PTR hHash, DWORD dwParam, const BYTE *pbData, DWORD dwFlags)
{
    (void)dwFlags;
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    auto h = lookup_hash(p->id, hHash);
    if (!h) return FALSE;
    if (!pbData) return fail(ERROR_INVALID_PARAMETER);

    switch (dwParam) {
    case HP_HASHVAL_: {
        DWORD sz = 0;
        {
            tt::CallLock hlk(&h->mtx);
            const EVP_MD *md = get_evp_md(h->is_hmac ? h->hmac_algid : h->algid);
            sz = md ? (DWORD)EVP_MD_size(md) : 20u;
        }
        std::vector<BYTE> dig;
        if (!tt::try_vec_grow(dig, sz)) return fail(NTE_NO_MEMORY_);
        dig.resize(sz);
        if (!tt_peek_copy(dig.data(), pbData, sz)) return fail(ERROR_INVALID_PARAMETER);
        tt::CallLock hlk(&h->mtx);
        h->digest = std::move(dig);
        h->finished = true;
        return TRUE;
    }
    case HP_HMAC_INFO_: {
        bool is_hmac = false;
        { tt::CallLock hlk(&h->mtx); is_hmac = h->is_hmac; }
        if (!is_hmac) return fail(NTE_BAD_TYPE_);
        HMAC_INFO_ hi{};
        if (!tt_peek_copy(&hi, pbData, sizeof(hi))) return fail(ERROR_INVALID_PARAMETER);
        if (!get_evp_md(hi.HashAlgid)) return fail(NTE_BAD_ALGID_);
        tt::CallLock hlk(&h->mtx);
        if (h->mac_ctx || h->finished) return fail(NTE_BAD_HASH_STATE_);
        h->hmac_algid = hi.HashAlgid;
        return TRUE;
    }
    default:
        return fail(NTE_BAD_TYPE_);
    }
}

static WINAPI BOOL tt_CPSignHash(ULONG_PTR hProv, ULONG_PTR hHash, DWORD dwKeySpec, const WCHAR *sDescription,
                                 DWORD dwFlags, BYTE *pbSignature, DWORD *pdwSigLen)
{
    (void)dwFlags;
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    auto h = lookup_hash(p->id, hHash);
    if (!h) return FALSE;
    if (sDescription) {
        size_t dlen = 0;
        if (!tt_peek_len(sDescription, &dlen))
            return fail(ERROR_INVALID_PARAMETER);
    }
    if (!pdwSigLen || !tt_mem_writable(pdwSigLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (dwKeySpec != AT_SIGNATURE_ && dwKeySpec != CALG_DSS_SIGN_) return fail(NTE_NO_KEY_);

    std::shared_ptr<DssKey> sk;
    {
        tt::SysvScopedRdLock lk(g_dss_lock);
        sk = p->sign_key;
    }
    if (!sk || !sk->pkey || !sk->has_private) return fail(NTE_NO_KEY_);

    constexpr DWORD DSS_SIG_LEN = 40u;
    DWORD cap = 0;
    memcpy(&cap, pdwSigLen, sizeof(DWORD));
    memcpy(pdwSigLen, &DSS_SIG_LEN, sizeof(DWORD));
    if (!pbSignature) return TRUE;
    if (cap < DSS_SIG_LEN) return fail(ERR_MORE_DATA_);
    if (!tt_mem_writable(pbSignature, DSS_SIG_LEN)) return fail(ERROR_INVALID_PARAMETER);

    std::vector<BYTE> hdig;
    {
        tt::CallLock hlk(&h->mtx);
        if (!finalize_hash(*h)) return fail_ossl(NTE_BAD_HASH_);
        hdig = h->digest;
    }

    EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new(sk->pkey, nullptr);
    size_t der_len = 0;
    std::vector<BYTE> der;
    bool ok = sctx &&
              EVP_PKEY_sign_init(sctx) == 1 &&
              EVP_PKEY_sign(sctx, nullptr, &der_len, hdig.data(), hdig.size()) == 1 &&
              der_len > 0 && der_len <= 128;
    if (ok) {
        der.resize(der_len);
        ok = EVP_PKEY_sign(sctx, der.data(), &der_len, hdig.data(), hdig.size()) == 1;
        der.resize(der_len);
    }
    EVP_PKEY_CTX_free(sctx);
    if (!ok) return fail_ossl(NTE_FAIL_);

    BYTE sig40[40];
    if (!der_to_dss_sig_le(der.data(), der.size(), sig40)) return fail(NTE_FAIL_);
    memcpy(pbSignature, sig40, 40);
    return TRUE;
}

static WINAPI BOOL tt_CPVerifySignature(ULONG_PTR hProv, ULONG_PTR hHash, const BYTE *pbSignature, DWORD dwSigLen,
                                        ULONG_PTR hPubKey, const WCHAR *sDescription, DWORD dwFlags)
{
    auto p = lookup_prov(hProv);
    if (!p) return FALSE;
    auto h = lookup_hash(p->id, hHash);
    if (!h) return FALSE;
    auto k = lookup_key(p->id, hPubKey);
    if (!k) return fail(NTE_BAD_KEY_);
    if (sDescription) {
        size_t dlen = 0;
        if (!tt_peek_len(sDescription, &dlen))
            return fail(ERROR_INVALID_PARAMETER);
    }
    if (dwFlags) return fail(NTE_BAD_FLAGS_);
    if (!pbSignature || dwSigLen != 40u || !tt_mem_readable(pbSignature, 40u))
        return fail(ERROR_INVALID_PARAMETER);

    EVP_PKEY *vkey = nullptr;
    {
        tt::CallLock klk(&k->mtx);
        if (!k->pkey || k->algid != CALG_DSS_SIGN_ || EVP_PKEY_up_ref(k->pkey) != 1)
            return fail(NTE_BAD_KEY_);
        vkey = k->pkey;
    }

    std::vector<BYTE> hdig;
    {
        tt::CallLock hlk(&h->mtx);
        if (!finalize_hash(*h)) { EVP_PKEY_free(vkey); return fail_ossl(NTE_BAD_HASH_); }
        hdig = h->digest;
    }

    BYTE sig40[40];
    memcpy(sig40, pbSignature, 40);
    std::vector<BYTE> der = dss_sig_le_to_der(sig40);

    EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new(vkey, nullptr);
    EVP_PKEY_free(vkey);
    int rc = 0;
    if (vctx && EVP_PKEY_verify_init(vctx) == 1)
        rc = EVP_PKEY_verify(vctx, der.data(), der.size(), hdig.data(), hdig.size());
    EVP_PKEY_CTX_free(vctx);
    if (rc != 1) return fail_ossl(NTE_BAD_SIGNATURE_);
    return TRUE;
}

static WINAPI HRESULT tt_dssenh_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_dssenh_DllUnregisterServer(void) { return S_OK; }

TT_EXPORTS("dssenh", dssenh_csp,
    TT_X(CPAcquireContext),
    TT_X(CPCreateHash),
    TT_X(CPDecrypt),
    TT_X(CPDeriveKey),
    TT_X(CPDestroyHash),
    TT_X(CPDestroyKey),
    TT_X(CPDuplicateHash),
    TT_X(CPDuplicateKey),
    TT_X(CPEncrypt),
    TT_X(CPExportKey),
    TT_X(CPGenKey),
    TT_X(CPGenRandom),
    TT_X(CPGetHashParam),
    TT_X(CPGetKeyParam),
    TT_X(CPGetProvParam),
    TT_X(CPGetUserKey),
    TT_X(CPHashData),
    TT_X(CPHashSessionKey),
    TT_X(CPImportKey),
    TT_X(CPReleaseContext),
    TT_X(CPSetHashParam),
    TT_X(CPSetKeyParam),
    TT_X(CPSetProvParam),
    TT_X(CPSignHash),
    TT_X(CPVerifySignature),
    { "DllRegisterServer", (void *)tt_dssenh_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dssenh_DllUnregisterServer })
