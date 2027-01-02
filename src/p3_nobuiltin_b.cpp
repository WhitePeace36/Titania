/*
 * P3 no-builtin Batch 2 (11 isolated Windows DLLs, 124 exports + 3 COM classes):
 *   1. slbcsp.dll      (25 CSP + 2 plumbing): Schlumberger Smart Card CSP
 *   2. sccbase.dll     (24 CSP + 2 plumbing): Infineon SICRYPT Base Smart Card CSP
 *   3. gpkcsp.dll      (23 CSP + 3 plumbing): Gemplus GemSAFE Card CSP
 *      (all 3 share ONE stateful OpenSSL-backed CryptoAPI CSP core)
 *   4. netcfgx.dll     (12 + 4 plumbing + CLSID_CNetCfg / INetCfg / INetCfgLock / INetCfgComponent)
 *   5. pwrshplugin.dll (12): PowerShell WSMan plugin lifecycle (Startup/Shutdown/Shell/Command/Send/Receive/Signal/Connect)
 *   6. wuaueng.dll     (11 + 4 plumbing): Windows Update Agent service & engine APIs
 *   7. dxtrans.dll     (7 + 4 plumbing): DirectX Transforms pixel array math & class enumeration
 *   8. wlanui.dll      (5 + 1 plumbing): WLAN profile UI validation & profile/XML free helpers
 *   9. dsquery.dll     (3 + 5 plumbing + CLSID_CommonQuery / ICommonQuery)
 *  10. sas.dll         (1): SendSAS caller/policy validation & state tracking
 *  11. wpc.dll         (1 + 4 plumbing + CLSID_WindowsParentalControls / IWindowsParentalControls / IWPC*Settings)
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/com_alloc.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "nls.h"
#include "com.h"
#include "util/com_publish.h"
#include "com_server.h"
#include "crypt_int.h"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "util/random.h"
#include <time.h>
#include <algorithm>
#include <atomic>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

extern WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

/* Named namespace for all COM interfaces/classes (prevents GCC IPA devirtualization on guest pointers). */
namespace tt_p3_nobuiltin_b {

static __attribute__((noinline, cold)) void raise_av(ULONG_PTR is_write, ULONG_PTR addr)
{
    ULONG_PTR info[2] = { is_write, addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}

using tt::IUnknown;

/* ================================================================== Common Helpers & Constants */

static constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111;
static constexpr HRESULT NETCFG_E_ALREADY_INIT_     = (HRESULT)0x8004A020;
static constexpr HRESULT NETCFG_E_NOT_INIT_         = (HRESULT)0x8004A021;
static constexpr HRESULT NETCFG_E_NO_WRITE_LOCK_    = (HRESULT)0x8004A024;
static constexpr DWORD   ERROR_INVALID_PARAM_       = 87u;
static constexpr DWORD   ERROR_INSUFFICIENT_BUF_    = 122u;
static constexpr DWORD   ERROR_MORE_DATA_           = 234u;
static constexpr DWORD   ERROR_NOT_FOUND_           = 1168u;
static constexpr DWORD   ERROR_CANCELLED_           = 1223u;
static constexpr DWORD   ERROR_NO_MORE_ITEMS_       = 259u;
static constexpr DWORD   ERROR_OUTOFMEMORY_         = 14u;
static constexpr DWORD   ERROR_FILE_NOT_FOUND_      = 2u;
static constexpr DWORD   ERROR_DI_DO_DEFAULT_       = 0xE000020Eu;

static bool read_guest_wstr(const WCHAR *ws, std::u16string *out, size_t /*max_chars*/ = 0)
{
    return out && ws && tt_peek_guest_wstr(ws, *out);
}

static bool read_guest_astr(const char *s, std::string *out, size_t /*max_chars*/ = 0)
{
    return out && s && tt_peek_guest_astr(s, *out);
}

static WCHAR *alloc_co_u16(const std::u16string &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(bytes);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

static bool ieq_u16(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++)
        if (tt_downcase16_hot((WCHAR)a[i]) != tt_downcase16_hot((WCHAR)b[i])) return false;
    return true;
}

static bool fill_random_bytes(BYTE *dst, size_t n)
{
    if (!n) return true;
    if (RAND_bytes(dst, (int)std::min(n, (size_t)INT32_MAX)) == 1 && n <= (size_t)INT32_MAX)
        return true;
    return tt_getrandom_full(dst, n, 0);
}

static HRESULT dll_get_class_object_list(const GUID *const *allowed, size_t n,
                                         const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID c{}, i{};
    if (!tt_probe_read_guid(clsid, &c) || !tt_probe_read_guid(iid, &i))
        return E_INVALIDARG;
    for (size_t k = 0; k < n; k++) {
        if (c == *allowed[k])
            return tt_com_builtin_class_object(c, i, out);
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

/* ==================================================================
 * 1-3. Shared Smart Card CryptoAPI CSP Core
 *      slbcsp.dll (25), sccbase.dll (24), gpkcsp.dll (23)
 * ================================================================== */

static constexpr DWORD SC_PROV_RSA_FULL      = 1u;
static constexpr DWORD SC_CRYPT_IMPL_HW      = 1u;
static constexpr DWORD SC_CRYPT_VERIFYCTX    = 0xF0000000u;
static constexpr DWORD SC_CRYPT_NEWKEYSET    = 0x00000008u;
static constexpr DWORD SC_CRYPT_DELETEKEYSET = 0x00000010u;
static constexpr DWORD SC_CRYPT_MACHINE      = 0x00000020u;
static constexpr DWORD SC_CRYPT_SILENT       = 0x00000040u;
static constexpr DWORD SC_CRYPT_EXPORTABLE   = 0x00000001u;
static constexpr DWORD SC_CRYPT_FIRST        = 1u;
static constexpr DWORD SC_CRYPT_NEXT         = 2u;

static constexpr DWORD SC_AT_KEYEXCHANGE     = 1u;
static constexpr DWORD SC_AT_SIGNATURE       = 2u;

static constexpr DWORD SC_CALG_MD5           = 0x00008003u;
static constexpr DWORD SC_CALG_SHA1          = 0x00008004u;
static constexpr DWORD SC_CALG_SSL3_SHAMD5   = 0x00008008u;
static constexpr DWORD SC_CALG_HMAC          = 0x00008009u;
static constexpr DWORD SC_CALG_SHA_256       = 0x0000800Cu;
static constexpr DWORD SC_CALG_SHA_384       = 0x0000800Du;
static constexpr DWORD SC_CALG_SHA_512       = 0x0000800Eu;
static constexpr DWORD SC_CALG_RSA_SIGN      = 0x00002400u;
static constexpr DWORD SC_CALG_RSA_KEYX      = 0x0000A400u;
static constexpr DWORD SC_CALG_DES           = 0x00006601u;
static constexpr DWORD SC_CALG_RC2           = 0x00006602u;
static constexpr DWORD SC_CALG_3DES          = 0x00006603u;
static constexpr DWORD SC_CALG_3DES_112      = 0x00006609u;
static constexpr DWORD SC_CALG_AES_128       = 0x0000660Eu;
static constexpr DWORD SC_CALG_AES_192       = 0x0000660Fu;
static constexpr DWORD SC_CALG_AES_256       = 0x00006610u;
static constexpr DWORD SC_CALG_RC4           = 0x00006801u;

static constexpr DWORD SC_NTE_BAD_UID        = 0x80090001u;
static constexpr DWORD SC_NTE_BAD_HASH       = 0x80090002u;
static constexpr DWORD SC_NTE_BAD_KEY        = 0x80090003u;
static constexpr DWORD SC_NTE_BAD_LEN        = 0x80090004u;
static constexpr DWORD SC_NTE_BAD_DATA       = 0x80090005u;
static constexpr DWORD SC_NTE_BAD_SIGNATURE  = 0x80090006u;
static constexpr DWORD SC_NTE_BAD_ALGID      = 0x80090008u;
static constexpr DWORD SC_NTE_BAD_FLAGS      = 0x80090009u;
static constexpr DWORD SC_NTE_BAD_TYPE       = 0x8009000Au;
static constexpr DWORD SC_NTE_BAD_KEY_STATE  = 0x8009000Bu;
static constexpr DWORD SC_NTE_BAD_HASH_STATE = 0x8009000Cu;
static constexpr DWORD SC_NTE_NO_KEY         = 0x8009000Du;
static constexpr DWORD SC_NTE_NO_MEMORY      = 0x8009000Eu;
static constexpr DWORD SC_NTE_EXISTS         = 0x8009000Fu;
static constexpr DWORD SC_NTE_NOT_FOUND_     = 0x80090011u;
static constexpr DWORD SC_NTE_BAD_KEYSET     = 0x80090016u;
static constexpr DWORD SC_NTE_FAIL           = 0x80090020u;

static constexpr BYTE  SC_BLOB_SIMPLE        = 0x01u;
static constexpr BYTE  SC_BLOB_PUBLICKEY     = 0x06u;
static constexpr BYTE  SC_BLOB_PRIVATEKEY    = 0x07u;
static constexpr BYTE  SC_BLOB_PLAINTEXTKEY  = 0x08u;
static constexpr BYTE  SC_BLOB_OPAQUEKEY     = 0x09u;
static constexpr BYTE  SC_CUR_BLOB_VER       = 0x02u;

static constexpr DWORD SC_PP_ENUMALGS        = 1u;
static constexpr DWORD SC_PP_ENUMCONTAINERS  = 2u;
static constexpr DWORD SC_PP_IMPTYPE         = 3u;
static constexpr DWORD SC_PP_NAME            = 4u;
static constexpr DWORD SC_PP_VERSION         = 5u;
static constexpr DWORD SC_PP_CONTAINER       = 6u;
static constexpr DWORD SC_PP_PROVTYPE        = 16u;
static constexpr DWORD SC_PP_ENUMALGS_EX     = 22u;
static constexpr DWORD SC_PP_KEYSET_TYPE     = 27u;
static constexpr DWORD SC_PP_KEYEXCHANGE_PIN = 32u;
static constexpr DWORD SC_PP_SIGNATURE_PIN   = 33u;
static constexpr DWORD SC_PP_UNIQUE_CONT     = 36u;
static constexpr DWORD SC_PP_KEYSPEC         = 39u;
static constexpr DWORD SC_PP_SMARTCARD_READER = 43u;
static constexpr DWORD SC_PP_SMARTCARD_GUID  = 45u;

static constexpr DWORD SC_KP_IV              = 1u;
static constexpr DWORD SC_KP_SALT            = 2u;
static constexpr DWORD SC_KP_PADDING         = 3u;
static constexpr DWORD SC_KP_MODE            = 4u;
static constexpr DWORD SC_KP_PERMISSIONS     = 6u;
static constexpr DWORD SC_KP_ALGID           = 7u;
static constexpr DWORD SC_KP_BLOCKLEN        = 8u;
static constexpr DWORD SC_KP_KEYLEN          = 9u;
static constexpr DWORD SC_KP_EFF_KEYLEN      = 19u;
static constexpr DWORD SC_KP_CERTIFICATE     = 26u;

static constexpr DWORD SC_HP_ALGID           = 1u;
static constexpr DWORD SC_HP_HASHVAL         = 2u;
static constexpr DWORD SC_HP_HASHSIZE        = 4u;
static constexpr DWORD SC_HP_HMAC_INFO       = 5u;

struct ScProvSpec {
    uint32_t    id;
    const char *name;
    DWORD       version;
    DWORD       prov_type;
    DWORD       impl_type;
    GUID        card_guid;
};

static const ScProvSpec kSlbProv = {
    1u, "Schlumberger Cryptographic Service Provider", 0x00000200u, SC_PROV_RSA_FULL, SC_CRYPT_IMPL_HW,
    { 0x51B4C501, 0x2001, 0x4A10, { 0x90, 0x11, 0x53, 0x4C, 0x42, 0x43, 0x53, 0x50 } }
};
static const ScProvSpec kSccProv = {
    2u, "Infineon SICRYPT Base Smart Card CSP", 0x00000200u, SC_PROV_RSA_FULL, SC_CRYPT_IMPL_HW,
    { 0x5CCBA5E2, 0x2002, 0x4A20, { 0x90, 0x22, 0x53, 0x43, 0x43, 0x42, 0x41, 0x53 } }
};
static const ScProvSpec kGpkProv = {
    3u, "Gemplus GemSAFE Card CSP v1.0", 0x00000100u, SC_PROV_RSA_FULL, SC_CRYPT_IMPL_HW,
    { 0x694C5303, 0x2003, 0x4A30, { 0x90, 0x33, 0x47, 0x50, 0x4B, 0x43, 0x53, 0x50 } }
};

struct ScAlgEntry {
    DWORD       algid;
    DWORD       def_bits;
    DWORD       min_bits;
    DWORD       max_bits;
    const char *name;
    const char *long_name;
};

static const ScAlgEntry kScAlgs[] = {
    { SC_CALG_RSA_KEYX, 1024, 512, 4096, "RSA_KEYX", "RSA Key Exchange" },
    { SC_CALG_RSA_SIGN, 1024, 512, 4096, "RSA_SIGN", "RSA Signature" },
    { SC_CALG_RC4,       128,  40,  128, "RC4",      "RSA Data Security's RC4" },
    { SC_CALG_RC2,       128,  40,  128, "RC2",      "RSA Data Security's RC2" },
    { SC_CALG_DES,        56,  56,   56, "DES",      "Data Encryption Standard (DES)" },
    { SC_CALG_3DES_112,  112, 112,  112, "3DES TWO KEY", "Two-key Triple DES" },
    { SC_CALG_3DES,      168, 168,  168, "3DES",     "Triple DES" },
    { SC_CALG_AES_128,   128, 128,  128, "AES-128",  "Advanced Encryption Standard (AES-128)" },
    { SC_CALG_AES_192,   192, 192,  192, "AES-192",  "Advanced Encryption Standard (AES-192)" },
    { SC_CALG_AES_256,   256, 256,  256, "AES-256",  "Advanced Encryption Standard (AES-256)" },
    { SC_CALG_MD5,       128, 128,  128, "MD5",      "Message Digest 5 (MD5)" },
    { SC_CALG_SHA1,      160, 160,  160, "SHA-1",    "Secure Hash Algorithm (SHA-1)" },
    { SC_CALG_SHA_256,   256, 256,  256, "SHA-256",  "Secure Hash Algorithm (SHA-256)" },
    { SC_CALG_SHA_384,   384, 384,  384, "SHA-384",  "Secure Hash Algorithm (SHA-384)" },
    { SC_CALG_SHA_512,   512, 512,  512, "SHA-512",  "Secure Hash Algorithm (SHA-512)" },
    { SC_CALG_HMAC,        0,   0,    0, "HMAC",     "Keyed Hash (HMAC)" },
};

struct ScPublicKeyStruc {
    BYTE  bType;
    BYTE  bVersion;
    WORD  reserved;
    DWORD aiKeyAlg;
};
struct ScRsaPubKey {
    DWORD magic;
    DWORD bitlen;
    DWORD pubexp;
};
struct ScProvEnumAlgs {
    DWORD aiAlgid;
    DWORD dwBitLen;
    DWORD dwNameLen;
    char  szName[20];
};
struct ScProvEnumAlgsEx {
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
struct ScHmacInfo {
    DWORD HashAlgid;
    BYTE *pbInnerString;
    DWORD cbInnerString;
    BYTE *pbOuterString;
    DWORD cbOuterString;
};

struct ScKeyObj {
    ULONG_PTR prov_handle = 0;
    DWORD     algid = 0;
    DWORD     key_spec = 0;
    DWORD     flags = 0;
    DWORD     mode = 1u;        /* CRYPT_MODE_CBC */
    DWORD     padding = 1u;     /* PKCS5_PADDING */
    DWORD     permissions = 0x3Fu;
    DWORD     eff_keylen = 0;
    std::vector<BYTE> key_bytes;
    std::vector<BYTE> iv;
    std::vector<BYTE> cbc_iv;
    bool      cbc_active = false;
    std::vector<BYTE> salt;
    std::vector<BYTE> cert;
    EVP_PKEY *pkey = nullptr;
    /* RC4 stream state across non-final Encrypt/Decrypt calls */
    BYTE      rc4_s[256] = {};
    unsigned  rc4_i = 0, rc4_j = 0;
    bool      rc4_init = false;
    /* Cached pre-keyed symmetric cipher contexts (guarded by ctx_mtx) */
    pthread_mutex_t ctx_mtx = PTHREAD_MUTEX_INITIALIZER;
    EVP_CIPHER_CTX *enc_ctx = nullptr;
    EVP_CIPHER_CTX *dec_ctx = nullptr;
    const EVP_CIPHER *enc_cipher = nullptr;
    const EVP_CIPHER *dec_cipher = nullptr;
    bool      is_rsa() const { return algid == SC_CALG_RSA_KEYX || algid == SC_CALG_RSA_SIGN; }

    ScKeyObj() = default;
    ~ScKeyObj()
    {
        if (enc_ctx) EVP_CIPHER_CTX_free(enc_ctx);
        if (dec_ctx) EVP_CIPHER_CTX_free(dec_ctx);
        if (!key_bytes.empty()) explicit_bzero(key_bytes.data(), key_bytes.size());
        if (!iv.empty()) explicit_bzero(iv.data(), iv.size());
        if (!cbc_iv.empty()) explicit_bzero(cbc_iv.data(), cbc_iv.size());
        if (!salt.empty()) explicit_bzero(salt.data(), salt.size());
        explicit_bzero(rc4_s, sizeof(rc4_s));
        if (pkey) EVP_PKEY_free(pkey);
        pthread_mutex_destroy(&ctx_mtx);
    }
    ScKeyObj(const ScKeyObj &) = delete;
    ScKeyObj &operator=(const ScKeyObj &) = delete;

    std::shared_ptr<ScKeyObj> clone() const
    {
        auto c = tt::try_make_shared<ScKeyObj>();
        if (!c) return nullptr;
        c->prov_handle = prov_handle;
        c->algid = algid;
        c->key_spec = key_spec;
        c->flags = flags;
        c->mode = mode;
        c->padding = padding;
        c->permissions = permissions;
        c->eff_keylen = eff_keylen;
        c->key_bytes = key_bytes;
        c->iv = iv;
        c->cbc_iv = cbc_iv;
        c->cbc_active = cbc_active;
        c->salt = salt;
        c->cert = cert;
        memcpy(c->rc4_s, rc4_s, sizeof(rc4_s));
        c->rc4_i = rc4_i;
        c->rc4_j = rc4_j;
        c->rc4_init = rc4_init;
        if (pkey) {
            EVP_PKEY_up_ref(pkey);
            c->pkey = pkey;
        }
        return c;
    }
};

struct ScContainer {
    std::shared_ptr<ScKeyObj> keyx;
    std::shared_ptr<ScKeyObj> sign;
};

struct ScProvObj {
    const ScProvSpec *spec = &kSlbProv;
    std::string container;
    DWORD flags = 0;
    std::string keyx_pin;
    std::string sign_pin;
    std::string reader = "Titania Virtual Smart Card Reader 0";
    ULONG_PTR client_hwnd = 0;
    size_t enum_alg_idx = 0;
    size_t enum_cont_idx = 0;
    std::shared_ptr<ScContainer> ephemeral_cont;
};

struct ScHashObj {
    ULONG_PTR prov_handle = 0;
    DWORD algid = 0;
    DWORD hmac_algid = SC_CALG_SHA1;
    std::vector<BYTE> hmac_key;
    tt::TryBuf hmac_data;
    EVP_MD_CTX *ctx = nullptr;
    bool finalized = false;
    std::vector<BYTE> digest;

    ScHashObj() = default;
    ~ScHashObj()
    {
        if (ctx) EVP_MD_CTX_free(ctx);
        if (!hmac_key.empty()) explicit_bzero(hmac_key.data(), hmac_key.size());
        if (hmac_data.data() && hmac_data.size()) explicit_bzero(const_cast<char *>(hmac_data.data()), hmac_data.size());
    }
    ScHashObj(const ScHashObj &) = delete;
    ScHashObj &operator=(const ScHashObj &) = delete;
};

static pthread_mutex_t g_sc_lock = PTHREAD_MUTEX_INITIALIZER;
static ULONG_PTR g_sc_next_handle = 0x5C000100u;
static std::unordered_map<ULONG_PTR, std::shared_ptr<ScProvObj>> g_sc_provs;
static std::unordered_map<ULONG_PTR, std::shared_ptr<ScKeyObj>> g_sc_keys;
static std::unordered_map<ULONG_PTR, std::shared_ptr<ScHashObj>> g_sc_hashes;
static std::map<std::string, std::shared_ptr<ScContainer>> g_sc_containers;
static std::atomic<uint32_t> g_sc_reg_mask{ 0 };

static BOOL sc_fail(DWORD err) { tt_set_last_error(err); return FALSE; }

static std::string sc_cont_key(uint32_t prov_id, bool machine, const std::string &name)
{
    return std::to_string(prov_id) + (machine ? ":M:" : ":U:") + name;
}

static const EVP_MD *sc_evp_md(DWORD algid)
{
    switch (algid) {
    case SC_CALG_MD5:     return EVP_md5();
    case SC_CALG_SHA1:    return EVP_sha1();
    case SC_CALG_SHA_256: return EVP_sha256();
    case SC_CALG_SHA_384: return EVP_sha384();
    case SC_CALG_SHA_512: return EVP_sha512();
    default:              return nullptr;
    }
}

static DWORD sc_hash_size(DWORD algid)
{
    switch (algid) {
    case SC_CALG_MD5:         return 16u;
    case SC_CALG_SHA1:        return 20u;
    case SC_CALG_SHA_256:     return 32u;
    case SC_CALG_SHA_384:     return 48u;
    case SC_CALG_SHA_512:     return 64u;
    case SC_CALG_SSL3_SHAMD5: return 36u;
    default:                  return 0u;
    }
}

static DWORD sc_sym_default_bytes(DWORD algid)
{
    switch (algid) {
    case SC_CALG_RC4:      return 16u;
    case SC_CALG_RC2:      return 16u;
    case SC_CALG_DES:      return 8u;
    case SC_CALG_3DES_112: return 16u;
    case SC_CALG_3DES:     return 24u;
    case SC_CALG_AES_128:  return 16u;
    case SC_CALG_AES_192:  return 24u;
    case SC_CALG_AES_256:  return 32u;
    default:               return 0u;
    }
}

static bool sc_sym_key_len_valid(DWORD algid, size_t len)
{
    DWORD need = sc_sym_default_bytes(algid);
    if (!need) return false;
    if (algid == SC_CALG_RC2 || algid == SC_CALG_RC4)
        return len >= 5u && len <= 16u;
    return len == need;
}

struct ScWipedBuf {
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
        p = static_cast<BYTE *>(malloc(sz));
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
    ~ScWipedBuf() { reset(); }
    ScWipedBuf() = default;
    ScWipedBuf(const ScWipedBuf &) = delete;
    ScWipedBuf &operator=(const ScWipedBuf &) = delete;
};

static DWORD sc_block_bytes(DWORD algid)
{
    switch (algid) {
    case SC_CALG_RC4:      return 0u;
    case SC_CALG_RC2:
    case SC_CALG_DES:
    case SC_CALG_3DES_112:
    case SC_CALG_3DES:     return 8u;
    case SC_CALG_AES_128:
    case SC_CALG_AES_192:
    case SC_CALG_AES_256:  return 16u;
    default:               return 0u;
    }
}

static void sc_rc4_reset(ScKeyObj &k)
{
    for (unsigned i = 0; i < 256; i++) k.rc4_s[i] = (BYTE)i;
    unsigned j = 0;
    size_t kl = k.key_bytes.size();
    if (kl) {
        for (unsigned i = 0; i < 256; i++) {
            j = (j + k.rc4_s[i] + k.key_bytes[i % kl]) & 0xFFu;
            std::swap(k.rc4_s[i], k.rc4_s[j]);
        }
    }
    k.rc4_i = 0;
    k.rc4_j = 0;
    k.rc4_init = true;
}

static void sc_rc4_crypt(ScKeyObj &k, BYTE *buf, size_t n, bool final_block)
{
    if (!k.rc4_init) sc_rc4_reset(k);
    unsigned i = k.rc4_i, j = k.rc4_j;
    for (size_t p = 0; p < n; p++) {
        i = (i + 1u) & 0xFFu;
        j = (j + k.rc4_s[i]) & 0xFFu;
        std::swap(k.rc4_s[i], k.rc4_s[j]);
        buf[p] ^= k.rc4_s[(k.rc4_s[i] + k.rc4_s[j]) & 0xFFu];
    }
    k.rc4_i = i;
    k.rc4_j = j;
    if (final_block) k.rc4_init = false;
}

static const char *const kScCipherNames[] = {
    "AES-128-CBC", "AES-128-ECB",
    "AES-192-CBC", "AES-192-ECB",
    "AES-256-CBC", "AES-256-ECB",
    "DES-EDE3-CBC", "DES-EDE3-ECB",
    "DES-EDE-CBC", "DES-EDE-ECB",
    "DES-CBC", "DES-ECB",
    "RC2-CBC", "RC2-ECB",
};
static constexpr int kScCipherCount = (int)(sizeof(kScCipherNames) / sizeof(kScCipherNames[0]));
static std::atomic<EVP_CIPHER *> g_sc_cipher_cache[kScCipherCount];
static std::atomic<EVP_MAC *> g_sc_hmac_cache { nullptr };

static const EVP_CIPHER *sc_fetch_cipher(DWORD algid, DWORD mode)
{
    int idx = -1;
    switch (algid) {
    case SC_CALG_AES_128:  idx = 0; break;
    case SC_CALG_AES_192:  idx = 2; break;
    case SC_CALG_AES_256:  idx = 4; break;
    case SC_CALG_3DES:     idx = 6; break;
    case SC_CALG_3DES_112: idx = 8; break;
    case SC_CALG_DES:      idx = 10; break;
    case SC_CALG_RC2:      idx = 12; break;
    default:               return nullptr;
    }
    if (mode == 2u) idx++;
    EVP_CIPHER *c = g_sc_cipher_cache[idx].load(std::memory_order_acquire);
    if (c) return c;
    c = cr::cipher_fetch(kScCipherNames[idx]);
    if (!c) return nullptr;
    EVP_CIPHER *exp = nullptr;
    if (!g_sc_cipher_cache[idx].compare_exchange_strong(exp, c)) { EVP_CIPHER_free(c); c = exp; }
    return c;
}

static const EVP_MAC *sc_hmac_mac()
{
    EVP_MAC *m = g_sc_hmac_cache.load(std::memory_order_acquire);
    if (m) return m;
    m = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
    if (!m) return nullptr;
    EVP_MAC *exp = nullptr;
    if (!g_sc_hmac_cache.compare_exchange_strong(exp, m)) { EVP_MAC_free(m); m = exp; }
    return m;
}

static EVP_CIPHER_CTX *sc_key_ctx_locked(ScKeyObj &k, const EVP_CIPHER *ciph, bool enc, const BYTE *iv)
{
    EVP_CIPHER_CTX *&slot = enc ? k.enc_ctx : k.dec_ctx;
    const EVP_CIPHER *&cached = enc ? k.enc_cipher : k.dec_cipher;
    if (slot && cached == ciph) {
        if ((enc ? EVP_EncryptInit_ex(slot, nullptr, nullptr, nullptr, iv)
                 : EVP_DecryptInit_ex(slot, nullptr, nullptr, nullptr, iv)) == 1)
            return slot;
        EVP_CIPHER_CTX_free(slot);
        slot = nullptr;
        cached = nullptr;
    }
    if (!slot) slot = EVP_CIPHER_CTX_new();
    else EVP_CIPHER_CTX_reset(slot);
    cached = nullptr;
    if (!slot) return nullptr;
    bool ok = (enc ? EVP_EncryptInit_ex(slot, ciph, nullptr, nullptr, nullptr)
                   : EVP_DecryptInit_ex(slot, ciph, nullptr, nullptr, nullptr)) == 1;
    if (ok && k.algid == SC_CALG_RC2)
        ok = EVP_CIPHER_CTX_set_key_length(slot, (int)k.key_bytes.size()) == 1;
    if (ok) ok = (enc ? EVP_EncryptInit_ex(slot, nullptr, nullptr, k.key_bytes.data(), iv)
                      : EVP_DecryptInit_ex(slot, nullptr, nullptr, k.key_bytes.data(), iv)) == 1;
    if (!ok) {
        EVP_CIPHER_CTX_free(slot);
        slot = nullptr;
        return nullptr;
    }
    cached = ciph;
    return slot;
}

static EVP_PKEY *sc_gen_rsa(unsigned bits)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!pctx) return nullptr;
    EVP_PKEY *pkey = nullptr;
    if (EVP_PKEY_keygen_init(pctx) > 0 &&
        EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, (int)bits) > 0) {
        EVP_PKEY_keygen(pctx, &pkey);
    }
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}

static bool sc_bn_to_le(const BIGNUM *bn, BYTE *out, size_t len)
{
    if (!bn) return false;
    return BN_bn2lebinpad(bn, out, (int)len) == (int)len;
}

static bool sc_finalize_hash_locked(ScHashObj &h)
{
    if (h.finalized) return true;
    if (h.algid == SC_CALG_HMAC) {
        const EVP_MD *md = sc_evp_md(h.hmac_algid);
        const EVP_MAC *mac = md ? sc_hmac_mac() : nullptr;
        if (!mac) return false;
        EVP_MAC_CTX *mctx = EVP_MAC_CTX_new(const_cast<EVP_MAC *>(mac));
        if (!mctx) return false;
        OSSL_PARAM params[2] = {
            OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)EVP_MD_get0_name(md), 0),
            OSSL_PARAM_construct_end()
        };
        static const BYTE empty = 0;
        const BYTE *kp = h.hmac_key.empty() ? &empty : h.hmac_key.data();
        size_t out_len = 0;
        BYTE buf[EVP_MAX_MD_SIZE];
        bool ok = EVP_MAC_init(mctx, kp, h.hmac_key.size(), params) == 1 &&
                  (!h.hmac_data.size() || EVP_MAC_update(mctx, reinterpret_cast<const unsigned char *>(h.hmac_data.data()), h.hmac_data.size()) == 1) &&
                  EVP_MAC_final(mctx, buf, &out_len, sizeof(buf)) == 1;
        EVP_MAC_CTX_free(mctx);
        if (!ok) { ERR_clear_error(); return false; }
        if (!tt::try_vec_grow(h.digest, out_len)) {
            explicit_bzero(buf, out_len);
            return false;
        }
        h.digest.assign(buf, buf + out_len);
        explicit_bzero(buf, out_len);
        h.finalized = true;
        return true;
    }
    if (h.algid == SC_CALG_SSL3_SHAMD5) {
        if (h.digest.size() != 36u) {
            if (!tt::try_vec_grow(h.digest, 36u)) return false;
            h.digest.assign(36u, 0);
        }
        h.finalized = true;
        return true;
    }
    if (!h.ctx) return false;
    BYTE buf[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;
    EVP_MD_CTX *tmp = EVP_MD_CTX_new();
    if (!tmp) return false;
    bool ok = EVP_MD_CTX_copy_ex(tmp, h.ctx) == 1 &&
              EVP_DigestFinal_ex(tmp, buf, &out_len) == 1;
    EVP_MD_CTX_free(tmp);
    if (!ok) return false;
    if (!tt::try_vec_grow(h.digest, out_len)) return false;
    h.digest.assign(buf, buf + out_len);
    h.finalized = true;
    return true;
}

static std::shared_ptr<ScProvObj> sc_get_prov(ULONG_PTR h)
{
    tt::SysvScopedLock lk(g_sc_lock);
    auto it = g_sc_provs.find(h);
    return it == g_sc_provs.end() ? nullptr : it->second;
}

static std::shared_ptr<ScKeyObj> sc_get_key(ULONG_PTR hProv, ULONG_PTR hKey)
{
    tt::SysvScopedLock lk(g_sc_lock);
    if (g_sc_provs.find(hProv) == g_sc_provs.end()) return nullptr;
    auto it = g_sc_keys.find(hKey);
    if (it == g_sc_keys.end() || it->second->prov_handle != hProv) return nullptr;
    return it->second;
}

static std::shared_ptr<ScHashObj> sc_get_hash(ULONG_PTR hProv, ULONG_PTR hHash)
{
    tt::SysvScopedLock lk(g_sc_lock);
    if (g_sc_provs.find(hProv) == g_sc_provs.end()) return nullptr;
    auto it = g_sc_hashes.find(hHash);
    if (it == g_sc_hashes.end() || it->second->prov_handle != hProv) return nullptr;
    return it->second;
}

static BOOL sc_acquire_common(const ScProvSpec *spec, ULONG_PTR *phProv,
                              const std::string *cont_opt, DWORD dwFlags, const void *pVTable)
{
    if (pVTable && !tt_mem_readable(pVTable, sizeof(DWORD)))
        return sc_fail(ERROR_INVALID_PARAM_);
    const DWORD kAllowed = SC_CRYPT_VERIFYCTX | SC_CRYPT_NEWKEYSET | SC_CRYPT_DELETEKEYSET |
                           SC_CRYPT_MACHINE | SC_CRYPT_SILENT;
    if (dwFlags & ~kAllowed) return sc_fail(SC_NTE_BAD_FLAGS);
    bool is_delete = (dwFlags & SC_CRYPT_DELETEKEYSET) != 0;
    bool is_new = (dwFlags & SC_CRYPT_NEWKEYSET) != 0;
    bool is_verify = (dwFlags & SC_CRYPT_VERIFYCTX) != 0;
    bool is_machine = (dwFlags & SC_CRYPT_MACHINE) != 0;
    if (is_delete && is_new) return sc_fail(SC_NTE_BAD_FLAGS);
    if (!is_delete) {
        if (!phProv || !tt_mem_writable(phProv, sizeof(ULONG_PTR)))
            return sc_fail(ERROR_INVALID_PARAM_);
    } else if (phProv) {
        ULONG_PTR z = 0;
        tt_probe_poke_copy(phProv, &z, sizeof z);
    }

    std::string cname = cont_opt ? *cont_opt : "DefaultSmartCardContainer";
    std::string key = sc_cont_key(spec->id, is_machine, cname);

    if (is_delete) {
        tt::SysvScopedLock lk(g_sc_lock);
        auto it = g_sc_containers.find(key);
        if (it == g_sc_containers.end()) return sc_fail(SC_NTE_BAD_KEYSET);
        g_sc_containers.erase(it);
        return TRUE;
    }

    auto prov = tt::try_make_shared<ScProvObj>();
    if (!prov) return sc_fail(ERROR_OUTOFMEMORY_);
    prov->spec = spec;
    prov->container = is_verify && !cont_opt ? std::string() : cname;
    prov->flags = dwFlags;

    ULONG_PTR out_h = 0;
    std::shared_ptr<ScContainer> created_cont;
    {
        tt::SysvScopedLock lk(g_sc_lock);
        std::shared_ptr<ScContainer> new_cont;
        std::string kcopy;
        if (is_verify) {
            prov->ephemeral_cont = tt::try_make_shared<ScContainer>();
            if (!prov->ephemeral_cont) return sc_fail(ERROR_OUTOFMEMORY_);
        } else {
            auto it = g_sc_containers.find(key);
            if (is_new) {
                if (it != g_sc_containers.end()) return sc_fail(SC_NTE_EXISTS);
                new_cont = tt::try_make_shared<ScContainer>();
            } else if (it == g_sc_containers.end()) {
                if (cont_opt && !cont_opt->empty())
                    return sc_fail(SC_NTE_BAD_KEYSET);
                new_cont = tt::try_make_shared<ScContainer>();
            }
            if (is_new || it == g_sc_containers.end()) {
                if (!new_cont || !tt::try_str_reserve(kcopy, key.size()))
                    return sc_fail(ERROR_OUTOFMEMORY_);
                kcopy = key;
            }
        }
        size_t total = 0;
        const size_t cont_node = new_cont
            ? (sizeof(decltype(g_sc_containers)::value_type) + sizeof(void *) * 4u + 64u) : 0u;
        if (!tt::hash_insert_probe_bytes(g_sc_provs, &total, cont_node) ||
            !tt::try_alloc_probe(total))
            return sc_fail(ERROR_OUTOFMEMORY_);
        if (new_cont) {
            g_sc_containers.emplace(std::move(kcopy), new_cont);
            created_cont = new_cont;
        }
        out_h = g_sc_next_handle++;
        g_sc_provs[out_h] = prov;
    }
    if (!tt_probe_poke_copy(phProv, &out_h, sizeof(ULONG_PTR))) {
        tt::SysvScopedLock lk(g_sc_lock);
        auto pit = g_sc_provs.find(out_h);
        if (pit != g_sc_provs.end() && pit->second == prov) g_sc_provs.erase(pit);
        if (created_cont) {
            auto cit = g_sc_containers.find(key);
            if (cit != g_sc_containers.end() && cit->second == created_cont)
                g_sc_containers.erase(cit);
        }
        return sc_fail(ERROR_INVALID_PARAM_);
    }
    return TRUE;
}

static BOOL sc_acquire_a(const ScProvSpec *spec, ULONG_PTR *phProv, const char *pszContainer,
                         DWORD dwFlags, const void *pVTable)
{
    std::string cont;
    bool has_cont = false;
    if (pszContainer) {
        if (!read_guest_astr(pszContainer, &cont, 512u)) return sc_fail(ERROR_INVALID_PARAM_);
        has_cont = !cont.empty();
    }
    return sc_acquire_common(spec, phProv, has_cont ? &cont : nullptr, dwFlags, pVTable);
}

static BOOL sc_acquire_w(const ScProvSpec *spec, ULONG_PTR *phProv, const WCHAR *pszContainer,
                         DWORD dwFlags, const void *pVTable)
{
    std::string cont;
    bool has_cont = false;
    if (pszContainer) {
        std::u16string w;
        if (!read_guest_wstr(pszContainer, &w, 512u)) return sc_fail(ERROR_INVALID_PARAM_);
        cont = tt_u16_to_ascii(w);
        has_cont = !cont.empty();
    }
    return sc_acquire_common(spec, phProv, has_cont ? &cont : nullptr, dwFlags, pVTable);
}

static WINAPI BOOL tt_slbcsp_CPAcquireContext(ULONG_PTR *phProv, const char *pszContainer, DWORD dwFlags, const void *pVTable)
{
    return sc_acquire_a(&kSlbProv, phProv, pszContainer, dwFlags, pVTable);
}
static WINAPI BOOL tt_sccbase_CPAcquireContext(ULONG_PTR *phProv, const char *pszContainer, DWORD dwFlags, const void *pVTable)
{
    return sc_acquire_a(&kSccProv, phProv, pszContainer, dwFlags, pVTable);
}
static WINAPI BOOL tt_sccbase_CPAcquireContextW(ULONG_PTR *phProv, const WCHAR *pszContainer, DWORD dwFlags, const void *pVTable)
{
    return sc_acquire_w(&kSccProv, phProv, pszContainer, dwFlags, pVTable);
}
static WINAPI BOOL tt_gpkcsp_CPAcquireContext(ULONG_PTR *phProv, const char *pszContainer, DWORD dwFlags, const void *pVTable)
{
    return sc_acquire_a(&kGpkProv, phProv, pszContainer, dwFlags, pVTable);
}

static WINAPI BOOL tt_sc_CPReleaseContext(ULONG_PTR hProv, DWORD dwFlags)
{
    if (dwFlags) {
        if (!sc_get_prov(hProv)) return sc_fail(SC_NTE_BAD_UID);
        return sc_fail(SC_NTE_BAD_FLAGS);
    }
    tt::SysvScopedLock lk(g_sc_lock);
    auto it = g_sc_provs.find(hProv);
    if (it == g_sc_provs.end()) return sc_fail(SC_NTE_BAD_UID);
    g_sc_provs.erase(it);
    for (auto kit = g_sc_keys.begin(); kit != g_sc_keys.end(); )
        kit = (kit->second->prov_handle == hProv) ? g_sc_keys.erase(kit) : std::next(kit);
    for (auto hit = g_sc_hashes.begin(); hit != g_sc_hashes.end(); )
        hit = (hit->second->prov_handle == hProv) ? g_sc_hashes.erase(hit) : std::next(hit);
    return TRUE;
}

static BOOL sc_copy_param_out(const void *src, DWORD src_len, BYTE *pbData, DWORD *pdwDataLen)
{
    DWORD cap = 0;
    if (!pdwDataLen || !tt_peek_u32(pdwDataLen, &cap))
        return sc_fail(ERROR_INVALID_PARAM_);
    if (!pbData)
        return tt::com_poke_u32_ms(pdwDataLen, src_len) ? TRUE : sc_fail(ERROR_INVALID_PARAM_);
    if (cap < src_len) {
        if (!tt::com_poke_u32_ms(pdwDataLen, src_len)) return sc_fail(ERROR_INVALID_PARAM_);
        return sc_fail(ERROR_MORE_DATA_);
    }
    if (src_len && !tt_mem_writable(pbData, src_len))
        return sc_fail(ERROR_INVALID_PARAM_);
    if (!tt::com_poke_u32_ms(pdwDataLen, src_len))
        return sc_fail(ERROR_INVALID_PARAM_);
    if (src_len && !tt_poke_copy(pbData, src, src_len)) {
        (void)tt::com_poke_u32_ms(pdwDataLen, cap);
        return sc_fail(ERROR_INVALID_PARAM_);
    }
    return TRUE;
}

static WINAPI BOOL tt_sc_CPGetProvParam(ULONG_PTR hProv, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags)
{
    auto p = sc_get_prov(hProv);
    if (!p) return sc_fail(SC_NTE_BAD_UID);
    if (!pdwDataLen || !tt_mem_writable(pdwDataLen, sizeof(DWORD)))
        return sc_fail(ERROR_INVALID_PARAM_);

    switch (dwParam) {
    case SC_PP_NAME: {
        DWORD n = (DWORD)strlen(p->spec->name) + 1u;
        return sc_copy_param_out(p->spec->name, n, pbData, pdwDataLen);
    }
    case SC_PP_CONTAINER:
    case SC_PP_UNIQUE_CONT: {
        std::string c;
        { tt::SysvScopedLock lk(g_sc_lock); c = p->container; }
        return sc_copy_param_out(c.c_str(), (DWORD)c.size() + 1u, pbData, pdwDataLen);
    }
    case SC_PP_PROVTYPE:
        return sc_copy_param_out(&p->spec->prov_type, sizeof(DWORD), pbData, pdwDataLen);
    case SC_PP_IMPTYPE:
        return sc_copy_param_out(&p->spec->impl_type, sizeof(DWORD), pbData, pdwDataLen);
    case SC_PP_VERSION:
        return sc_copy_param_out(&p->spec->version, sizeof(DWORD), pbData, pdwDataLen);
    case SC_PP_KEYSET_TYPE: {
        DWORD v = (p->flags & SC_CRYPT_MACHINE) ? SC_CRYPT_MACHINE : 0u;
        return sc_copy_param_out(&v, sizeof(DWORD), pbData, pdwDataLen);
    }
    case SC_PP_KEYSPEC: {
        DWORD v = SC_AT_KEYEXCHANGE | SC_AT_SIGNATURE;
        return sc_copy_param_out(&v, sizeof(DWORD), pbData, pdwDataLen);
    }
    case SC_PP_SMARTCARD_GUID:
        return sc_copy_param_out(&p->spec->card_guid, sizeof(GUID), pbData, pdwDataLen);
    case SC_PP_SMARTCARD_READER: {
        std::string r;
        { tt::SysvScopedLock lk(g_sc_lock); r = p->reader; }
        return sc_copy_param_out(r.c_str(), (DWORD)r.size() + 1u, pbData, pdwDataLen);
    }
    case SC_PP_ENUMALGS: {
        size_t idx = 0;
        {
            tt::SysvScopedLock lk(g_sc_lock);
            if (dwFlags & SC_CRYPT_FIRST) p->enum_alg_idx = 0;
            idx = p->enum_alg_idx;
            if (idx >= sizeof(kScAlgs) / sizeof(kScAlgs[0]))
                return sc_fail(ERROR_NO_MORE_ITEMS_);
        }
        const ScAlgEntry &e = kScAlgs[idx];
        ScProvEnumAlgs out{};
        out.aiAlgid = e.algid;
        out.dwBitLen = e.def_bits;
        size_t nl = std::min<size_t>(strlen(e.name), sizeof(out.szName) - 1u);
        memcpy(out.szName, e.name, nl);
        out.dwNameLen = (DWORD)(nl + 1u);
        BOOL ok = sc_copy_param_out(&out, sizeof(out), pbData, pdwDataLen);
        if (ok && pbData) {
            tt::SysvScopedLock lk(g_sc_lock);
            p->enum_alg_idx = idx + 1u;
        }
        return ok;
    }
    case SC_PP_ENUMALGS_EX: {
        size_t idx = 0;
        {
            tt::SysvScopedLock lk(g_sc_lock);
            if (dwFlags & SC_CRYPT_FIRST) p->enum_alg_idx = 0;
            idx = p->enum_alg_idx;
            if (idx >= sizeof(kScAlgs) / sizeof(kScAlgs[0]))
                return sc_fail(ERROR_NO_MORE_ITEMS_);
        }
        const ScAlgEntry &e = kScAlgs[idx];
        ScProvEnumAlgsEx out{};
        out.aiAlgid = e.algid;
        out.dwDefaultLen = e.def_bits;
        out.dwMinLen = e.min_bits;
        out.dwMaxLen = e.max_bits;
        out.dwProtocols = 0;
        size_t nl = std::min<size_t>(strlen(e.name), sizeof(out.szName) - 1u);
        memcpy(out.szName, e.name, nl);
        out.dwNameLen = (DWORD)(nl + 1u);
        size_t ll = std::min<size_t>(strlen(e.long_name), sizeof(out.szLongName) - 1u);
        memcpy(out.szLongName, e.long_name, ll);
        out.dwLongNameLen = (DWORD)(ll + 1u);
        BOOL ok = sc_copy_param_out(&out, sizeof(out), pbData, pdwDataLen);
        if (ok && pbData) {
            tt::SysvScopedLock lk(g_sc_lock);
            p->enum_alg_idx = idx + 1u;
        }
        return ok;
    }
    case SC_PP_ENUMCONTAINERS: {
        std::string name;
        size_t idx = 0;
        std::string prefix = std::to_string(p->spec->id) + ((dwFlags & SC_CRYPT_MACHINE) ? ":M:" : ":U:");
        {
            tt::SysvScopedLock lk(g_sc_lock);
            if (dwFlags & SC_CRYPT_FIRST) p->enum_cont_idx = 0;
            idx = p->enum_cont_idx;
            size_t seen = 0;
            for (const auto &kv : g_sc_containers) {
                if (kv.first.compare(0, prefix.size(), prefix) != 0) continue;
                if (seen == idx) {
                    name = kv.first.substr(prefix.size());
                    break;
                }
                seen++;
            }
            if (name.empty()) return sc_fail(ERROR_NO_MORE_ITEMS_);
        }
        BOOL ok = sc_copy_param_out(name.c_str(), (DWORD)name.size() + 1u, pbData, pdwDataLen);
        if (ok && pbData) {
            tt::SysvScopedLock lk(g_sc_lock);
            p->enum_cont_idx = idx + 1u;
        }
        return ok;
    }
    default:
        return sc_fail(SC_NTE_BAD_TYPE);
    }
}

static WINAPI BOOL tt_sc_CPSetProvParam(ULONG_PTR hProv, DWORD dwParam, const BYTE *pbData, DWORD dwFlags)
{
    auto p = sc_get_prov(hProv);
    if (!p) return sc_fail(SC_NTE_BAD_UID);
    if (dwFlags) return sc_fail(SC_NTE_BAD_FLAGS);

    switch (dwParam) {
    case 1u: { /* PP_CLIENT_HWND */
        ULONG_PTR hwnd = 0;
        if (pbData && !tt_peek_copy(&hwnd, pbData, sizeof(ULONG_PTR)))
            return sc_fail(ERROR_INVALID_PARAM_);
        tt::SysvScopedLock lk(g_sc_lock);
        p->client_hwnd = hwnd;
        return TRUE;
    }
    case SC_PP_KEYEXCHANGE_PIN:
    case SC_PP_SIGNATURE_PIN:
    case SC_PP_SMARTCARD_READER: {
        std::string s;
        if (pbData) {
            if (!read_guest_astr((const char *)pbData, &s, 256u))
                return sc_fail(ERROR_INVALID_PARAM_);
        }
        tt::SysvScopedLock lk(g_sc_lock);
        if (dwParam == SC_PP_KEYEXCHANGE_PIN) p->keyx_pin = s;
        else if (dwParam == SC_PP_SIGNATURE_PIN) p->sign_pin = s;
        else p->reader = s;
        return TRUE;
    }
    default:
        return sc_fail(SC_NTE_BAD_TYPE);
    }
}

static WINAPI BOOL tt_sc_CPGenRandom(ULONG_PTR hProv, DWORD dwLen, BYTE *pbBuffer)
{
    if (!sc_get_prov(hProv)) return sc_fail(SC_NTE_BAD_UID);
    if (dwLen == 0) return TRUE;
    if (!pbBuffer || !tt_mem_writable(pbBuffer, dwLen))
        return sc_fail(ERROR_INVALID_PARAM_);
    ScWipedBuf chunk;
    DWORD chunk_sz = std::min<DWORD>(dwLen, 4096u);
    if (!chunk.alloc(chunk_sz)) return sc_fail(ERROR_OUTOFMEMORY_);
    for (DWORD off = 0; off < dwLen; ) {
        DWORD step = std::min<DWORD>(dwLen - off, chunk_sz);
        if (!fill_random_bytes(chunk.p, step))
            return sc_fail(SC_NTE_FAIL);
        if (!tt_poke_copy(pbBuffer + off, chunk.p, step))
            return sc_fail(ERROR_INVALID_PARAM_);
        off += step;
    }
    return TRUE;
}

static BOOL sc_publish_key(ULONG_PTR *phKey, const std::shared_ptr<ScKeyObj> &k)
{
    ULONG_PTR kh = 0;
    {
        tt::SysvScopedLock lk(g_sc_lock);
        if (!tt::try_hash_insert_probe(g_sc_keys)) return sc_fail(ERROR_OUTOFMEMORY_);
        kh = g_sc_next_handle++;
        g_sc_keys[kh] = k;
    }
    if (!tt_poke_copy(phKey, &kh, sizeof(ULONG_PTR))) {
        tt::SysvScopedLock lk(g_sc_lock);
        auto it = g_sc_keys.find(kh);
        if (it != g_sc_keys.end() && it->second == k) g_sc_keys.erase(it);
        return sc_fail(ERROR_INVALID_PARAM_);
    }
    return TRUE;
}

static WINAPI BOOL tt_sc_CPGenKey(ULONG_PTR hProv, DWORD Algid, DWORD dwFlags, ULONG_PTR *phKey)
{
    auto p = sc_get_prov(hProv);
    if (!p) return sc_fail(SC_NTE_BAD_UID);
    if (!phKey || !tt_mem_writable(phKey, sizeof(ULONG_PTR)))
        return sc_fail(ERROR_INVALID_PARAM_);

    auto k = tt::try_make_shared<ScKeyObj>();
    if (!k) return sc_fail(ERROR_OUTOFMEMORY_);
    k->prov_handle = hProv;
    k->flags = dwFlags;

    unsigned bits = (dwFlags >> 16) & 0xFFFFu;
    if (Algid == SC_AT_KEYEXCHANGE || Algid == SC_CALG_RSA_KEYX ||
        Algid == SC_AT_SIGNATURE   || Algid == SC_CALG_RSA_SIGN) {
        bool is_sign = (Algid == SC_AT_SIGNATURE || Algid == SC_CALG_RSA_SIGN);
        k->algid = is_sign ? SC_CALG_RSA_SIGN : SC_CALG_RSA_KEYX;
        k->key_spec = is_sign ? SC_AT_SIGNATURE : SC_AT_KEYEXCHANGE;
        if (bits == 0) bits = 1024u;
        if (bits < 512u || bits > 4096u || (bits & 7u) != 0)
            return sc_fail(SC_NTE_BAD_FLAGS);
        k->pkey = sc_gen_rsa(bits);
        if (!k->pkey) return sc_fail(SC_NTE_FAIL);
        k->eff_keylen = bits;
        ULONG_PTR kh = 0;
        std::shared_ptr<ScContainer> cont;
        std::shared_ptr<ScKeyObj> prev_key, cloned_key;
        {
            tt::SysvScopedLock lk(g_sc_lock);
            if (!tt::try_hash_insert_probe(g_sc_keys)) return sc_fail(ERROR_OUTOFMEMORY_);
            cont = p->ephemeral_cont;
            if (!cont) {
                std::string ck = sc_cont_key(p->spec->id, (p->flags & SC_CRYPT_MACHINE) != 0, p->container);
                auto it = g_sc_containers.find(ck);
                if (it != g_sc_containers.end()) cont = it->second;
            }
            if (cont) {
                cloned_key = k->clone();
                if (!cloned_key) return sc_fail(ERROR_OUTOFMEMORY_);
                prev_key = is_sign ? cont->sign : cont->keyx;
                if (is_sign) cont->sign = cloned_key;
                else cont->keyx = cloned_key;
            }
            kh = g_sc_next_handle++;
            g_sc_keys[kh] = k;
        }
        if (!tt_poke_copy(phKey, &kh, sizeof(ULONG_PTR))) {
            tt::SysvScopedLock lk(g_sc_lock);
            auto it = g_sc_keys.find(kh);
            if (it != g_sc_keys.end() && it->second == k) g_sc_keys.erase(it);
            if (cont) {
                if (is_sign && cont->sign == cloned_key) cont->sign = std::move(prev_key);
                else if (!is_sign && cont->keyx == cloned_key) cont->keyx = std::move(prev_key);
            }
            return sc_fail(ERROR_INVALID_PARAM_);
        }
        return TRUE;
    }

    DWORD def_bytes = sc_sym_default_bytes(Algid);
    if (!def_bytes) return sc_fail(SC_NTE_BAD_ALGID);
    DWORD nbytes = def_bytes;
    if (bits != 0) {
        if (Algid == SC_CALG_RC4 || Algid == SC_CALG_RC2) {
            if (bits < 40u || bits > 128u || (bits & 7u) != 0) return sc_fail(SC_NTE_BAD_FLAGS);
            nbytes = bits / 8u;
        } else if (bits != def_bytes * 8u && !(Algid == SC_CALG_DES && bits == 56u) &&
                   !(Algid == SC_CALG_3DES_112 && bits == 112u) && !(Algid == SC_CALG_3DES && bits == 168u)) {
            return sc_fail(SC_NTE_BAD_FLAGS);
        }
    }
    k->algid = Algid;
    k->key_bytes.resize(nbytes);
    if (!fill_random_bytes(k->key_bytes.data(), nbytes)) return sc_fail(SC_NTE_FAIL);
    k->eff_keylen = nbytes * 8u;
    DWORD bl = sc_block_bytes(Algid);
    if (bl) k->iv.assign(bl, 0);

    return sc_publish_key(phKey, k);
}

static WINAPI BOOL tt_sc_CPGetUserKey(ULONG_PTR hProv, DWORD dwKeySpec, ULONG_PTR *phUserKey)
{
    auto p = sc_get_prov(hProv);
    if (!p) return sc_fail(SC_NTE_BAD_UID);
    if (!phUserKey || !tt_mem_writable(phUserKey, sizeof(ULONG_PTR)))
        return sc_fail(ERROR_INVALID_PARAM_);
    if (dwKeySpec != SC_AT_KEYEXCHANGE && dwKeySpec != SC_AT_SIGNATURE)
        return sc_fail(SC_NTE_BAD_KEY);

    std::shared_ptr<ScKeyObj> dup;
    {
        tt::SysvScopedLock lk(g_sc_lock);
        std::shared_ptr<ScContainer> cont = p->ephemeral_cont;
        if (!cont) {
            std::string ck = sc_cont_key(p->spec->id, (p->flags & SC_CRYPT_MACHINE) != 0, p->container);
            auto it = g_sc_containers.find(ck);
            if (it != g_sc_containers.end()) cont = it->second;
        }
        std::shared_ptr<ScKeyObj> src;
        if (cont) src = (dwKeySpec == SC_AT_SIGNATURE) ? cont->sign : cont->keyx;
        if (!src) return sc_fail(SC_NTE_NO_KEY);
        dup = src->clone();
        if (!dup) return sc_fail(ERROR_OUTOFMEMORY_);
        dup->prov_handle = hProv;
    }
    return sc_publish_key(phUserKey, dup);
}

static WINAPI BOOL tt_sc_CPDeriveKey(ULONG_PTR hProv, DWORD Algid, ULONG_PTR hHash, DWORD dwFlags, ULONG_PTR *phKey)
{
    auto p = sc_get_prov(hProv);
    if (!p) return sc_fail(SC_NTE_BAD_UID);
    if (!phKey || !tt_mem_writable(phKey, sizeof(ULONG_PTR)))
        return sc_fail(ERROR_INVALID_PARAM_);
    auto h = sc_get_hash(hProv, hHash);
    if (!h) return sc_fail(SC_NTE_BAD_HASH);

    DWORD def_bytes = sc_sym_default_bytes(Algid);
    if (!def_bytes) return sc_fail(SC_NTE_BAD_ALGID);
    unsigned bits = (dwFlags >> 16) & 0xFFFFu;
    DWORD nbytes = def_bytes;
    if (bits != 0 && (Algid == SC_CALG_RC4 || Algid == SC_CALG_RC2)) {
        if (bits < 40u || bits > 128u || (bits & 7u) != 0) return sc_fail(SC_NTE_BAD_FLAGS);
        nbytes = bits / 8u;
    }

    struct CleanseVec {
        std::vector<BYTE> &v;
        ~CleanseVec() { if (!v.empty()) OPENSSL_cleanse(v.data(), v.size()); }
    };
    std::vector<BYTE> digest_copy;
    CleanseVec cleanse_digest{ digest_copy };
    DWORD hash_algid = 0;
    {
        tt::SysvScopedLock lk(g_sc_lock);
        if (!sc_finalize_hash_locked(*h)) return sc_fail(SC_NTE_FAIL);
        digest_copy = h->digest;
        hash_algid = h->algid;
    }
    std::vector<BYTE> derived;
    CleanseVec cleanse_derived{ derived };
    if (digest_copy.size() >= nbytes) {
        derived.assign(digest_copy.begin(), digest_copy.begin() + nbytes);
    } else {
        /* Microsoft CryptDeriveKey XOR-0x36/0x5C expansion */
        const EVP_MD *md = sc_evp_md(hash_algid);
        if (!md) md = EVP_sha1();
        BYTE b1[64], b2[64], d1[EVP_MAX_MD_SIZE], d2[EVP_MAX_MD_SIZE];
        memset(b1, 0x36, sizeof(b1));
        memset(b2, 0x5C, sizeof(b2));
        for (size_t i = 0; i < std::min<size_t>(digest_copy.size(), 64u); i++) {
            b1[i] ^= digest_copy[i];
            b2[i] ^= digest_copy[i];
        }
        unsigned int l1 = 0, l2 = 0;
        bool ok = EVP_Digest(b1, 64, d1, &l1, md, nullptr) &&
                  EVP_Digest(b2, 64, d2, &l2, md, nullptr);
        if (ok) {
            derived.reserve(l1 + l2);
            derived.insert(derived.end(), d1, d1 + l1);
            derived.insert(derived.end(), d2, d2 + l2);
            if (derived.size() < nbytes) derived.resize(nbytes, 0);
            derived.resize(nbytes);
        }
        OPENSSL_cleanse(b1, sizeof(b1));
        OPENSSL_cleanse(b2, sizeof(b2));
        OPENSSL_cleanse(d1, sizeof(d1));
        OPENSSL_cleanse(d2, sizeof(d2));
        if (!ok) return sc_fail(SC_NTE_FAIL);
    }

    auto k = tt::try_make_shared<ScKeyObj>();
    if (!k) return sc_fail(ERROR_OUTOFMEMORY_);
    k->prov_handle = hProv;
    k->algid = Algid;
    k->flags = dwFlags;
    k->key_bytes = std::move(derived);
    k->eff_keylen = nbytes * 8u;
    DWORD bl = sc_block_bytes(Algid);
    if (bl) k->iv.assign(bl, 0);

    return sc_publish_key(phKey, k);
}

static WINAPI BOOL tt_sc_CPDestroyKey(ULONG_PTR hProv, ULONG_PTR hKey)
{
    tt::SysvScopedLock lk(g_sc_lock);
    if (g_sc_provs.find(hProv) == g_sc_provs.end()) return sc_fail(SC_NTE_BAD_UID);
    auto it = g_sc_keys.find(hKey);
    if (it == g_sc_keys.end() || it->second->prov_handle != hProv) return sc_fail(SC_NTE_BAD_KEY);
    g_sc_keys.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_sc_CPDuplicateKey(ULONG_PTR hProv, ULONG_PTR hKey, DWORD *pdwReserved, DWORD dwFlags, ULONG_PTR *phKey)
{
    if (pdwReserved || dwFlags) return sc_fail(ERROR_INVALID_PARAM_);
    if (!phKey || !tt_mem_writable(phKey, sizeof(ULONG_PTR)))
        return sc_fail(ERROR_INVALID_PARAM_);
    std::shared_ptr<ScKeyObj> dup;
    {
        tt::SysvScopedLock lk(g_sc_lock);
        if (g_sc_provs.find(hProv) == g_sc_provs.end()) return sc_fail(SC_NTE_BAD_KEY);
        auto it = g_sc_keys.find(hKey);
        if (it == g_sc_keys.end() || it->second->prov_handle != hProv) return sc_fail(SC_NTE_BAD_KEY);
        dup = it->second->clone();
        if (!dup) return sc_fail(ERROR_OUTOFMEMORY_);
    }
    return sc_publish_key(phKey, dup);
}

static WINAPI BOOL tt_sc_CPGetKeyParam(ULONG_PTR hProv, ULONG_PTR hKey, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags)
{
    if (dwFlags) return sc_fail(SC_NTE_BAD_FLAGS);
    auto k = sc_get_key(hProv, hKey);
    if (!k) return sc_fail(SC_NTE_BAD_KEY);

    DWORD v = 0;
    std::vector<BYTE> vec;
    switch (dwParam) {
    case SC_KP_ALGID:
        v = k->algid;
        return sc_copy_param_out(&v, sizeof(DWORD), pbData, pdwDataLen);
    case SC_KP_BLOCKLEN:
        v = k->is_rsa() ? (DWORD)EVP_PKEY_get_bits(k->pkey) : (sc_block_bytes(k->algid) * 8u);
        return sc_copy_param_out(&v, sizeof(DWORD), pbData, pdwDataLen);
    case SC_KP_KEYLEN:
        v = k->is_rsa() ? (DWORD)EVP_PKEY_get_bits(k->pkey) : ((DWORD)k->key_bytes.size() * 8u);
        return sc_copy_param_out(&v, sizeof(DWORD), pbData, pdwDataLen);
    case SC_KP_EFF_KEYLEN:
        { tt::SysvScopedLock lk(g_sc_lock); v = k->eff_keylen; }
        return sc_copy_param_out(&v, sizeof(DWORD), pbData, pdwDataLen);
    case SC_KP_MODE:
        { tt::SysvScopedLock lk(g_sc_lock); v = k->mode; }
        return sc_copy_param_out(&v, sizeof(DWORD), pbData, pdwDataLen);
    case SC_KP_PADDING:
        { tt::SysvScopedLock lk(g_sc_lock); v = k->padding; }
        return sc_copy_param_out(&v, sizeof(DWORD), pbData, pdwDataLen);
    case SC_KP_PERMISSIONS:
        { tt::SysvScopedLock lk(g_sc_lock); v = k->permissions; }
        return sc_copy_param_out(&v, sizeof(DWORD), pbData, pdwDataLen);
    case SC_KP_IV:
        {
            tt::SysvScopedLock lk(g_sc_lock);
            if (!tt::try_vec_grow(vec, k->iv.size())) return sc_fail(ERROR_OUTOFMEMORY_);
            vec = k->iv;
        }
        return sc_copy_param_out(vec.data(), (DWORD)vec.size(), pbData, pdwDataLen);
    case SC_KP_SALT:
        {
            tt::SysvScopedLock lk(g_sc_lock);
            if (!tt::try_vec_grow(vec, k->salt.size())) return sc_fail(ERROR_OUTOFMEMORY_);
            vec = k->salt;
        }
        return sc_copy_param_out(vec.data(), (DWORD)vec.size(), pbData, pdwDataLen);
    case SC_KP_CERTIFICATE:
        {
            tt::SysvScopedLock lk(g_sc_lock);
            if (!tt::try_vec_grow(vec, k->cert.size())) return sc_fail(ERROR_OUTOFMEMORY_);
            vec = k->cert;
        }
        if (vec.empty()) return sc_fail(SC_NTE_NOT_FOUND_);
        return sc_copy_param_out(vec.data(), (DWORD)vec.size(), pbData, pdwDataLen);
    default:
        return sc_fail(SC_NTE_BAD_TYPE);
    }
}

static WINAPI BOOL tt_sc_CPSetKeyParam(ULONG_PTR hProv, ULONG_PTR hKey, DWORD dwParam, const BYTE *pbData, DWORD dwFlags)
{
    if (dwFlags) return sc_fail(SC_NTE_BAD_FLAGS);
    auto k = sc_get_key(hProv, hKey);
    if (!k) return sc_fail(SC_NTE_BAD_KEY);
    if (!pbData) return sc_fail(ERROR_INVALID_PARAM_);

    switch (dwParam) {
    case SC_KP_MODE:
    case SC_KP_PADDING:
    case SC_KP_PERMISSIONS:
    case SC_KP_EFF_KEYLEN: {
        DWORD v = 0;
        if (!tt_peek_u32(pbData, &v)) return sc_fail(ERROR_INVALID_PARAM_);
        tt::SysvScopedLock lk(g_sc_lock);
        if (dwParam == SC_KP_MODE) {
            k->mode = v;
            if (!k->cbc_iv.empty()) explicit_bzero(k->cbc_iv.data(), k->cbc_iv.size());
            k->cbc_iv.clear();
            k->cbc_active = false;
        }
        else if (dwParam == SC_KP_PADDING) k->padding = v;
        else if (dwParam == SC_KP_PERMISSIONS) k->permissions = v;
        else k->eff_keylen = v;
        return TRUE;
    }
    case SC_KP_IV: {
        DWORD bl = sc_block_bytes(k->algid);
        if (!bl) return sc_fail(SC_NTE_BAD_TYPE);
        std::vector<BYTE> iv_in(bl);
        if (!tt_peek_copy(iv_in.data(), pbData, bl)) return sc_fail(ERROR_INVALID_PARAM_);
        tt::SysvScopedLock lk(g_sc_lock);
        k->iv = std::move(iv_in);
        if (!k->cbc_iv.empty()) explicit_bzero(k->cbc_iv.data(), k->cbc_iv.size());
        k->cbc_iv.clear();
        k->cbc_active = false;
        return TRUE;
    }
    case SC_KP_SALT: {
        std::vector<BYTE> s_in(11u);
        if (!tt_peek_copy(s_in.data(), pbData, 11u)) return sc_fail(ERROR_INVALID_PARAM_);
        tt::SysvScopedLock lk(g_sc_lock);
        k->salt = std::move(s_in);
        return TRUE;
    }
    case SC_KP_CERTIFICATE: {
        /* DER ASN.1 SEQUENCE: read tag + length (supports 1..4-byte long-form lengths) */
        BYTE hdr[6]{};
        if (!tt_peek_copy(hdr, pbData, 2u)) return sc_fail(ERROR_INVALID_PARAM_);
        if (hdr[0] != 0x30u) return sc_fail(SC_NTE_BAD_DATA);
        size_t clen = 0;
        if (hdr[1] < 0x80u) {
            clen = 2u + hdr[1];
        } else if (hdr[1] >= 0x81u && hdr[1] <= 0x84u) {
            size_t nlen = (size_t)(hdr[1] - 0x80u);
            if (!tt_peek_copy(hdr + 2u, pbData + 2u, nlen)) return sc_fail(ERROR_INVALID_PARAM_);
            size_t body = 0;
            for (size_t i = 0; i < nlen; i++) body = (body << 8) | hdr[2u + i];
            if (!tt::checked_add(2u + nlen, body, &clen)) return sc_fail(SC_NTE_BAD_DATA);
        } else {
            return sc_fail(SC_NTE_BAD_DATA);
        }
        size_t probe = 0;
        std::vector<BYTE> c_in;
        if (clen > c_in.max_size() || !tt::checked_add(clen, (size_t)64u, &probe) || !tt::try_alloc_probe(probe))
            return sc_fail(ERROR_OUTOFMEMORY_);
        c_in.resize(clen);
        if (!tt_peek_copy(c_in.data(), pbData, clen)) return sc_fail(ERROR_INVALID_PARAM_);
        tt::SysvScopedLock lk(g_sc_lock);
        k->cert = std::move(c_in);
        return TRUE;
    }
    default:
        return sc_fail(SC_NTE_BAD_TYPE);
    }
}

static WINAPI BOOL tt_sc_CPExportKey(ULONG_PTR hProv, ULONG_PTR hKey, ULONG_PTR hPubKey, DWORD dwBlobType,
                                     DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen)
{
    if (dwFlags) return sc_fail(SC_NTE_BAD_FLAGS);
    if (!pdwDataLen || !tt_mem_writable(pdwDataLen, sizeof(DWORD)))
        return sc_fail(ERROR_INVALID_PARAM_);
    auto k = sc_get_key(hProv, hKey);
    if (!k) return sc_fail(SC_NTE_BAD_KEY);

    std::vector<BYTE> blob;
    if (dwBlobType == SC_BLOB_PLAINTEXTKEY || dwBlobType == SC_BLOB_OPAQUEKEY) {
        if (k->is_rsa()) return sc_fail(SC_NTE_BAD_TYPE);
        if (!(k->flags & SC_CRYPT_EXPORTABLE) && dwBlobType == SC_BLOB_PLAINTEXTKEY)
            return sc_fail(SC_NTE_BAD_KEY_STATE);
        DWORD klen = (DWORD)k->key_bytes.size();
        size_t total = sizeof(ScPublicKeyStruc) + sizeof(DWORD) + (size_t)klen;
        if (!tt::try_vec_grow(blob, total)) return sc_fail(SC_NTE_NO_MEMORY);
        blob.resize(total);
        ScPublicKeyStruc hdr{ (BYTE)dwBlobType, SC_CUR_BLOB_VER, 0, k->algid };
        memcpy(blob.data(), &hdr, sizeof(hdr));
        memcpy(blob.data() + sizeof(hdr), &klen, sizeof(DWORD));
        if (klen) memcpy(blob.data() + sizeof(hdr) + sizeof(DWORD), k->key_bytes.data(), klen);
        return sc_copy_param_out(blob.data(), (DWORD)blob.size(), pbData, pdwDataLen);
    }

    if (dwBlobType == SC_BLOB_SIMPLE) {
        if (k->is_rsa()) return sc_fail(SC_NTE_BAD_TYPE);
        auto pub = sc_get_key(hProv, hPubKey);
        if (!pub || !pub->is_rsa() || !pub->pkey) return sc_fail(SC_NTE_BAD_KEY);
        EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new(pub->pkey, nullptr);
        if (!ectx) return sc_fail(SC_NTE_FAIL);
        size_t out_len = 0;
        bool ok = EVP_PKEY_encrypt_init(ectx) > 0 &&
                  EVP_PKEY_CTX_set_rsa_padding(ectx, RSA_PKCS1_PADDING) > 0 &&
                  EVP_PKEY_encrypt(ectx, nullptr, &out_len, k->key_bytes.data(), k->key_bytes.size()) > 0;
        std::vector<BYTE> enc;
        if (ok) {
            if (!tt::try_vec_grow(enc, out_len)) { EVP_PKEY_CTX_free(ectx); return sc_fail(SC_NTE_NO_MEMORY); }
            enc.resize(out_len);
            ok = EVP_PKEY_encrypt(ectx, enc.data(), &out_len, k->key_bytes.data(), k->key_bytes.size()) > 0;
        }
        EVP_PKEY_CTX_free(ectx);
        if (!ok) return sc_fail(SC_NTE_FAIL);
        if (out_len > enc.size() && !tt::try_vec_grow(enc, out_len)) return sc_fail(SC_NTE_NO_MEMORY);
        enc.resize(out_len);
        std::reverse(enc.begin(), enc.end());
        size_t total = sizeof(ScPublicKeyStruc) + sizeof(DWORD) + enc.size();
        if (!tt::try_vec_grow(blob, total)) return sc_fail(SC_NTE_NO_MEMORY);
        blob.resize(total);
        ScPublicKeyStruc hdr{ SC_BLOB_SIMPLE, SC_CUR_BLOB_VER, 0, k->algid };
        memcpy(blob.data(), &hdr, sizeof(hdr));
        DWORD wrap_alg = pub->algid;
        memcpy(blob.data() + sizeof(hdr), &wrap_alg, sizeof(DWORD));
        memcpy(blob.data() + sizeof(hdr) + sizeof(DWORD), enc.data(), enc.size());
        return sc_copy_param_out(blob.data(), (DWORD)blob.size(), pbData, pdwDataLen);
    }

    if (dwBlobType == SC_BLOB_PUBLICKEY || dwBlobType == SC_BLOB_PRIVATEKEY) {
        if (!k->is_rsa() || !k->pkey) return sc_fail(SC_NTE_BAD_TYPE);
        if (dwBlobType == SC_BLOB_PRIVATEKEY && !(k->flags & SC_CRYPT_EXPORTABLE))
            return sc_fail(SC_NTE_BAD_KEY_STATE);
        BIGNUM *n = nullptr, *e = nullptr;
        if (!EVP_PKEY_get_bn_param(k->pkey, OSSL_PKEY_PARAM_RSA_N, &n) ||
            !EVP_PKEY_get_bn_param(k->pkey, OSSL_PKEY_PARAM_RSA_E, &e)) {
            BN_free(n); BN_free(e);
            return sc_fail(SC_NTE_FAIL);
        }
        DWORD bitlen = (DWORD)EVP_PKEY_get_bits(k->pkey);
        size_t mod_bytes = (bitlen + 7u) / 8u;
        DWORD pubexp = (DWORD)BN_get_word(e);
        if (dwBlobType == SC_BLOB_PUBLICKEY) {
            size_t total = sizeof(ScPublicKeyStruc) + sizeof(ScRsaPubKey) + mod_bytes;
            if (!tt::try_vec_grow(blob, total)) { BN_free(n); BN_free(e); return sc_fail(SC_NTE_NO_MEMORY); }
            blob.resize(total);
            ScPublicKeyStruc hdr{ SC_BLOB_PUBLICKEY, SC_CUR_BLOB_VER, 0, k->algid };
            ScRsaPubKey rpk{ 0x31415352u /* "RSA1" */, bitlen, pubexp };
            memcpy(blob.data(), &hdr, sizeof(hdr));
            memcpy(blob.data() + sizeof(hdr), &rpk, sizeof(rpk));
            bool ok = sc_bn_to_le(n, blob.data() + sizeof(hdr) + sizeof(rpk), mod_bytes);
            BN_free(n); BN_free(e);
            if (!ok) return sc_fail(SC_NTE_FAIL);
            return sc_copy_param_out(blob.data(), (DWORD)blob.size(), pbData, pdwDataLen);
        }
        BIGNUM *d = nullptr, *p = nullptr, *q = nullptr, *dp = nullptr, *dq = nullptr, *iq = nullptr;
        bool ok = EVP_PKEY_get_bn_param(k->pkey, OSSL_PKEY_PARAM_RSA_D, &d) &&
                  EVP_PKEY_get_bn_param(k->pkey, OSSL_PKEY_PARAM_RSA_FACTOR1, &p) &&
                  EVP_PKEY_get_bn_param(k->pkey, OSSL_PKEY_PARAM_RSA_FACTOR2, &q) &&
                  EVP_PKEY_get_bn_param(k->pkey, OSSL_PKEY_PARAM_RSA_EXPONENT1, &dp) &&
                  EVP_PKEY_get_bn_param(k->pkey, OSSL_PKEY_PARAM_RSA_EXPONENT2, &dq) &&
                  EVP_PKEY_get_bn_param(k->pkey, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, &iq);
        size_t half = mod_bytes / 2u;
        size_t total = sizeof(ScPublicKeyStruc) + sizeof(ScRsaPubKey) + mod_bytes * 2u + half * 5u;
        bool oom = false;
        if (ok && !tt::try_vec_grow(blob, total)) { ok = false; oom = true; }
        if (ok) {
            blob.resize(total);
            ScPublicKeyStruc hdr{ SC_BLOB_PRIVATEKEY, SC_CUR_BLOB_VER, 0, k->algid };
            ScRsaPubKey rpk{ 0x32415352u /* "RSA2" */, bitlen, pubexp };
            size_t off = 0;
            memcpy(blob.data() + off, &hdr, sizeof(hdr)); off += sizeof(hdr);
            memcpy(blob.data() + off, &rpk, sizeof(rpk)); off += sizeof(rpk);
            ok = sc_bn_to_le(n, blob.data() + off, mod_bytes); off += mod_bytes;
            ok = ok && sc_bn_to_le(p, blob.data() + off, half); off += half;
            ok = ok && sc_bn_to_le(q, blob.data() + off, half); off += half;
            ok = ok && sc_bn_to_le(dp, blob.data() + off, half); off += half;
            ok = ok && sc_bn_to_le(dq, blob.data() + off, half); off += half;
            ok = ok && sc_bn_to_le(iq, blob.data() + off, half); off += half;
            ok = ok && sc_bn_to_le(d, blob.data() + off, mod_bytes);
        }
        BN_free(n); BN_free(e); BN_clear_free(d); BN_clear_free(p); BN_clear_free(q);
        BN_clear_free(dp); BN_clear_free(dq); BN_clear_free(iq);
        if (!ok) {
            if (!blob.empty()) explicit_bzero(blob.data(), blob.size());
            return sc_fail(oom ? SC_NTE_NO_MEMORY : SC_NTE_FAIL);
        }
        BOOL r = sc_copy_param_out(blob.data(), (DWORD)blob.size(), pbData, pdwDataLen);
        explicit_bzero(blob.data(), blob.size());
        return r;
    }

    return sc_fail(SC_NTE_BAD_TYPE);
}

static WINAPI BOOL tt_sc_CPImportKey(ULONG_PTR hProv, const BYTE *pbData, DWORD dwDataLen,
                                     ULONG_PTR hPubKey, DWORD dwFlags, ULONG_PTR *phKey)
{
    auto p = sc_get_prov(hProv);
    if (!p) return sc_fail(SC_NTE_BAD_UID);
    if (!phKey || !tt_mem_writable(phKey, sizeof(ULONG_PTR)))
        return sc_fail(ERROR_INVALID_PARAM_);
    if (!pbData || dwDataLen < sizeof(ScPublicKeyStruc) ||
        !tt_mem_readable(pbData, dwDataLen))
        return sc_fail(SC_NTE_BAD_DATA);

    ScWipedBuf buf;
    if (!buf.alloc(dwDataLen)) return sc_fail(ERROR_OUTOFMEMORY_);
    if (!tt_peek_copy(buf.p, pbData, dwDataLen)) return sc_fail(SC_NTE_BAD_DATA);
    ScPublicKeyStruc hdr{};
    memcpy(&hdr, buf.p, sizeof(hdr));
    if (hdr.bVersion != SC_CUR_BLOB_VER) return sc_fail(SC_NTE_BAD_DATA);

    auto k = tt::try_make_shared<ScKeyObj>();
    if (!k) return sc_fail(ERROR_OUTOFMEMORY_);
    k->prov_handle = hProv;
    k->algid = hdr.aiKeyAlg;
    k->flags = dwFlags;

    if (hdr.bType == SC_BLOB_PLAINTEXTKEY || hdr.bType == SC_BLOB_OPAQUEKEY) {
        if (!sc_sym_default_bytes(hdr.aiKeyAlg)) return sc_fail(SC_NTE_BAD_ALGID);
        if (dwDataLen < sizeof(hdr) + sizeof(DWORD)) return sc_fail(SC_NTE_BAD_DATA);
        DWORD klen = 0;
        memcpy(&klen, buf.p + sizeof(hdr), sizeof(DWORD));
        if (klen == 0 || klen > dwDataLen - (sizeof(hdr) + sizeof(DWORD)) ||
            !sc_sym_key_len_valid(hdr.aiKeyAlg, klen))
            return sc_fail(SC_NTE_BAD_DATA);
        k->key_bytes.assign(buf.p + sizeof(hdr) + sizeof(DWORD),
                            buf.p + sizeof(hdr) + sizeof(DWORD) + klen);
        k->eff_keylen = klen * 8u;
        DWORD bl = sc_block_bytes(k->algid);
        if (bl) k->iv.assign(bl, 0);
    } else if (hdr.bType == SC_BLOB_SIMPLE) {
        if (!sc_sym_default_bytes(hdr.aiKeyAlg)) return sc_fail(SC_NTE_BAD_ALGID);
        if (dwDataLen <= sizeof(hdr) + sizeof(DWORD)) return sc_fail(SC_NTE_BAD_DATA);
        auto priv = sc_get_key(hProv, hPubKey);
        if (!priv || !priv->is_rsa() || !priv->pkey) return sc_fail(SC_NTE_BAD_KEY);
        size_t enc_len = dwDataLen - (sizeof(hdr) + sizeof(DWORD));
        ScWipedBuf enc;
        if (!enc.alloc(enc_len)) return sc_fail(ERROR_OUTOFMEMORY_);
        memcpy(enc.p, buf.p + sizeof(hdr) + sizeof(DWORD), enc_len);
        std::reverse(enc.p, enc.p + enc_len);
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(priv->pkey, nullptr);
        if (!dctx) return sc_fail(SC_NTE_FAIL);
        size_t out_len = 0;
        bool ok = EVP_PKEY_decrypt_init(dctx) > 0 &&
                  EVP_PKEY_CTX_set_rsa_padding(dctx, RSA_PKCS1_PADDING) > 0 &&
                  EVP_PKEY_decrypt(dctx, nullptr, &out_len, enc.p, enc_len) > 0;
        ScWipedBuf raw;
        if (ok && (!out_len || !raw.alloc(out_len))) { EVP_PKEY_CTX_free(dctx); return sc_fail(out_len ? ERROR_OUTOFMEMORY_ : SC_NTE_BAD_DATA); }
        if (ok) ok = EVP_PKEY_decrypt(dctx, raw.p, &out_len, enc.p, enc_len) > 0;
        EVP_PKEY_CTX_free(dctx);
        if (!ok || !sc_sym_key_len_valid(hdr.aiKeyAlg, out_len)) return sc_fail(SC_NTE_BAD_DATA);
        k->key_bytes.assign(raw.p, raw.p + out_len);
        k->eff_keylen = (DWORD)k->key_bytes.size() * 8u;
        DWORD bl = sc_block_bytes(k->algid);
        if (bl) k->iv.assign(bl, 0);
    } else if (hdr.bType == SC_BLOB_PUBLICKEY || hdr.bType == SC_BLOB_PRIVATEKEY) {
        if (dwDataLen < sizeof(hdr) + sizeof(ScRsaPubKey)) return sc_fail(SC_NTE_BAD_DATA);
        ScRsaPubKey rpk{};
        memcpy(&rpk, buf.p + sizeof(hdr), sizeof(rpk));
        if ((hdr.bType == SC_BLOB_PUBLICKEY && rpk.magic != 0x31415352u) ||
            (hdr.bType == SC_BLOB_PRIVATEKEY && rpk.magic != 0x32415352u))
            return sc_fail(SC_NTE_BAD_DATA);
        if (rpk.bitlen < 512u || rpk.bitlen > 4096u || (rpk.bitlen & 7u) != 0)
            return sc_fail(SC_NTE_BAD_DATA);
        size_t mod_bytes = rpk.bitlen / 8u;
        size_t half = mod_bytes / 2u;
        size_t need = sizeof(hdr) + sizeof(rpk) + mod_bytes +
                      (hdr.bType == SC_BLOB_PRIVATEKEY ? (mod_bytes + half * 5u) : 0u);
        if (dwDataLen < need) return sc_fail(SC_NTE_BAD_DATA);
        size_t off = sizeof(hdr) + sizeof(rpk);
        BIGNUM *n = BN_lebin2bn(buf.p + off, (int)mod_bytes, nullptr); off += mod_bytes;
        BIGNUM *e = BN_new();
        if (e) BN_set_word(e, rpk.pubexp);
        OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
        BIGNUM *p1 = nullptr, *q1 = nullptr, *dp1 = nullptr, *dq1 = nullptr, *iq1 = nullptr, *d1 = nullptr;
        bool ok = n && e && bld &&
                  OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) &&
                  OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e);
        if (ok && hdr.bType == SC_BLOB_PRIVATEKEY) {
            p1  = BN_lebin2bn(buf.p + off, (int)half, nullptr); off += half;
            q1  = BN_lebin2bn(buf.p + off, (int)half, nullptr); off += half;
            dp1 = BN_lebin2bn(buf.p + off, (int)half, nullptr); off += half;
            dq1 = BN_lebin2bn(buf.p + off, (int)half, nullptr); off += half;
            iq1 = BN_lebin2bn(buf.p + off, (int)half, nullptr); off += half;
            d1  = BN_lebin2bn(buf.p + off, (int)mod_bytes, nullptr);
            ok = p1 && q1 && dp1 && dq1 && iq1 && d1 &&
                 OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_D, d1) &&
                 OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR1, p1) &&
                 OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR2, q1) &&
                 OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_EXPONENT1, dp1) &&
                 OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_EXPONENT2, dq1) &&
                 OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, iq1);
        }
        OSSL_PARAM *params = ok ? OSSL_PARAM_BLD_to_param(bld) : nullptr;
        EVP_PKEY_CTX *fctx = params ? EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr) : nullptr;
        EVP_PKEY *pkey = nullptr;
        int sel = (hdr.bType == SC_BLOB_PRIVATEKEY) ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;
        if (fctx && EVP_PKEY_fromdata_init(fctx) > 0)
            EVP_PKEY_fromdata(fctx, &pkey, sel, params);
        EVP_PKEY_CTX_free(fctx);
        OSSL_PARAM_free(params);
        OSSL_PARAM_BLD_free(bld);
        BN_free(n); BN_free(e);
        BN_clear_free(p1); BN_clear_free(q1); BN_clear_free(dp1);
        BN_clear_free(dq1); BN_clear_free(iq1); BN_clear_free(d1);
        if (!pkey) return sc_fail(SC_NTE_BAD_DATA);
        k->pkey = pkey;
        k->eff_keylen = rpk.bitlen;
        k->key_spec = (hdr.aiKeyAlg == SC_CALG_RSA_SIGN) ? SC_AT_SIGNATURE : SC_AT_KEYEXCHANGE;
    } else {
        return sc_fail(SC_NTE_BAD_TYPE);
    }

    return sc_publish_key(phKey, k);
}

static BOOL sc_hash_data_locked(ScHashObj &h, const BYTE *data, DWORD len)
{
    if (h.finalized) return sc_fail(SC_NTE_BAD_HASH_STATE);
    if (!len) return TRUE;
    if (h.algid == SC_CALG_HMAC) {
        if (!h.hmac_data.append(data, len)) return sc_fail(ERROR_OUTOFMEMORY_);
        return TRUE;
    }
    if (h.algid == SC_CALG_SSL3_SHAMD5) {
        DWORD n = std::min<DWORD>(len, 36u);
        if (!tt::try_vec_grow(h.digest, n)) return sc_fail(ERROR_OUTOFMEMORY_);
        h.digest.assign(data, data + n);
        return TRUE;
    }
    if (!h.ctx || EVP_DigestUpdate(h.ctx, data, len) != 1)
        return sc_fail(SC_NTE_FAIL);
    return TRUE;
}

static BOOL sc_hash_data_sync(ScHashObj &h, const BYTE *data, DWORD len)
{
    tt::SysvScopedLock lk(g_sc_lock);
    return sc_hash_data_locked(h, data, len);
}

static WINAPI BOOL tt_sc_CPEncrypt(ULONG_PTR hProv, ULONG_PTR hKey, ULONG_PTR hHash, BOOL Final,
                                   DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen, DWORD dwBufLen)
{
    if (dwFlags) return sc_fail(SC_NTE_BAD_FLAGS);
    if (!pdwDataLen || !tt_mem_writable(pdwDataLen, sizeof(DWORD)))
        return sc_fail(ERROR_INVALID_PARAM_);
    auto k = sc_get_key(hProv, hKey);
    if (!k) return sc_fail(SC_NTE_BAD_KEY);
    std::shared_ptr<ScHashObj> h;
    if (hHash) {
        h = sc_get_hash(hProv, hHash);
        if (!h) return sc_fail(SC_NTE_BAD_HASH);
    }

    DWORD in_len = 0;
    if (!tt_peek_u32(pdwDataLen, &in_len)) return sc_fail(ERROR_INVALID_PARAM_);

    if (k->is_rsa()) {
        if (!k->pkey) return sc_fail(SC_NTE_BAD_KEY);
        DWORD mod_bytes = (DWORD)EVP_PKEY_get_size(k->pkey);
        if (!pbData) {
            return tt::com_poke_u32_ms(pdwDataLen, mod_bytes) ? TRUE : sc_fail(ERROR_INVALID_PARAM_);
        }
        if (in_len && !tt_mem_readable(pbData, in_len)) return sc_fail(ERROR_INVALID_PARAM_);
        if (dwBufLen < mod_bytes) {
            if (!tt::com_poke_u32_ms(pdwDataLen, mod_bytes)) return sc_fail(ERROR_INVALID_PARAM_);
            return sc_fail(ERROR_MORE_DATA_);
        }
        if (!tt_mem_writable(pbData, mod_bytes)) return sc_fail(ERROR_INVALID_PARAM_);
        ScWipedBuf plain, out;
        if (!plain.alloc(in_len) || !out.alloc(mod_bytes)) return sc_fail(ERROR_OUTOFMEMORY_);
        if (in_len && !tt_peek_copy(plain.p, pbData, in_len)) return sc_fail(ERROR_INVALID_PARAM_);
        if (h && !sc_hash_data_sync(*h, plain.p, in_len)) return FALSE;
        EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new(k->pkey, nullptr);
        if (!ectx) return sc_fail(SC_NTE_FAIL);
        size_t out_len = mod_bytes;
        bool ok = EVP_PKEY_encrypt_init(ectx) > 0 &&
                  EVP_PKEY_CTX_set_rsa_padding(ectx, RSA_PKCS1_PADDING) > 0 &&
                  EVP_PKEY_encrypt(ectx, out.p, &out_len, plain.p, in_len) > 0;
        EVP_PKEY_CTX_free(ectx);
        if (!ok || out_len > mod_bytes) return sc_fail(SC_NTE_BAD_LEN);
        std::reverse(out.p, out.p + out_len);
        DWORD dl = (DWORD)out_len;
        if ((dl && !tt_poke_copy(pbData, out.p, dl)) || !tt::com_poke_u32_ms(pdwDataLen, dl))
            return sc_fail(ERROR_INVALID_PARAM_);
        return TRUE;
    }

    if (k->algid == SC_CALG_RC4) {
        if (!sc_sym_key_len_valid(k->algid, k->key_bytes.size())) return sc_fail(SC_NTE_BAD_KEY);
        if (!pbData) return TRUE;
        if (in_len) {
            if (dwBufLen < in_len) return sc_fail(ERROR_MORE_DATA_);
            if (!tt_mem_readable(pbData, in_len) || !tt_mem_writable(pbData, in_len))
                return sc_fail(ERROR_INVALID_PARAM_);
            ScWipedBuf tmp;
            if (!tmp.alloc(in_len)) return sc_fail(ERROR_OUTOFMEMORY_);
            if (!tt_peek_copy(tmp.p, pbData, in_len)) return sc_fail(ERROR_INVALID_PARAM_);
            if (h && !sc_hash_data_sync(*h, tmp.p, in_len)) return FALSE;
            {
                tt::SysvScopedLock lk(g_sc_lock);
                sc_rc4_crypt(*k, tmp.p, in_len, Final != FALSE);
            }
            if (!tt_poke_copy(pbData, tmp.p, in_len)) return sc_fail(ERROR_INVALID_PARAM_);
        }
        return TRUE;
    }

    DWORD bl = sc_block_bytes(k->algid);
    if (!bl) return sc_fail(SC_NTE_BAD_ALGID);
    if (!sc_sym_key_len_valid(k->algid, k->key_bytes.size())) return sc_fail(SC_NTE_BAD_KEY);
    if (Final && in_len > UINT32_MAX - bl) return sc_fail(SC_NTE_BAD_LEN);
    DWORD req = Final ? ((in_len / bl) + 1u) * bl : in_len;
    if (!Final && (in_len % bl) != 0) return sc_fail(SC_NTE_BAD_LEN);
    if (!pbData) {
        return tt::com_poke_u32_ms(pdwDataLen, req) ? TRUE : sc_fail(ERROR_INVALID_PARAM_);
    }
    if (dwBufLen < req) {
        if (!tt::com_poke_u32_ms(pdwDataLen, req)) return sc_fail(ERROR_INVALID_PARAM_);
        return sc_fail(ERROR_MORE_DATA_);
    }
    if (in_len && !tt_mem_readable(pbData, in_len)) return sc_fail(ERROR_INVALID_PARAM_);
    if (req && !tt_mem_writable(pbData, req)) return sc_fail(ERROR_INVALID_PARAM_);

    size_t out_alloc = 0;
    if (!tt::checked_add((size_t)req, (size_t)bl, &out_alloc)) return sc_fail(ERROR_OUTOFMEMORY_);
    ScWipedBuf plain, out;
    if (!plain.alloc(in_len) || !out.alloc(out_alloc)) return sc_fail(ERROR_OUTOFMEMORY_);
    if (in_len && !tt_peek_copy(plain.p, pbData, in_len)) return sc_fail(ERROR_INVALID_PARAM_);
    if (h && !sc_hash_data_sync(*h, plain.p, in_len)) return FALSE;

    DWORD mode_local = 1u;
    std::vector<BYTE> iv_local;
    {
        tt::SysvScopedLock lk(g_sc_lock);
        mode_local = k->mode;
        const auto &src_iv = (mode_local != 2u && k->cbc_active && k->cbc_iv.size() == bl) ? k->cbc_iv : k->iv;
        if (!tt::try_vec_grow(iv_local, src_iv.size())) return sc_fail(ERROR_OUTOFMEMORY_);
        iv_local = src_iv;
    }
    if (iv_local.size() < bl) iv_local.resize(bl, 0);

    const EVP_CIPHER *ciph = sc_fetch_cipher(k->algid, mode_local);
    if (!ciph) return sc_fail(SC_NTE_BAD_ALGID);

    size_t out_total = 0;
    int out2 = 0;
    bool ok = false;
    {
        tt::SysvScopedLock clk(k->ctx_mtx);
        EVP_CIPHER_CTX *cctx = sc_key_ctx_locked(*k, ciph, true, iv_local.data());
        ok = cctx != nullptr;
        if (ok) ok = EVP_CIPHER_CTX_set_padding(cctx, Final ? 1 : 0) == 1;
        for (DWORD off = 0; ok && off < in_len; ) {
            DWORD step = std::min<DWORD>(in_len - off, 0x40000000u);
            int out1 = 0;
            ok = EVP_EncryptUpdate(cctx, out.p + out_total, &out1, plain.p + off, (int)step) == 1;
            if (ok) out_total += (size_t)out1;
            off += step;
        }
        if (ok && Final) {
            ok = EVP_EncryptFinal_ex(cctx, out.p + out_total, &out2) == 1;
            if (ok) out_total += (size_t)out2;
        }
        if (!ok && k->enc_ctx) {
            EVP_CIPHER_CTX_free(k->enc_ctx);
            k->enc_ctx = nullptr;
            k->enc_cipher = nullptr;
        }
    }
    if (!ok) return sc_fail(SC_NTE_FAIL);

    DWORD total = (DWORD)out_total;
    if (total > dwBufLen) {
        if (!tt::com_poke_u32_ms(pdwDataLen, total)) return sc_fail(ERROR_INVALID_PARAM_);
        return sc_fail(ERROR_MORE_DATA_);
    }
    if ((total && !tt_poke_copy(pbData, out.p, total)) || !tt::com_poke_u32_ms(pdwDataLen, total))
        return sc_fail(ERROR_INVALID_PARAM_);
    {
        tt::SysvScopedLock lk(g_sc_lock);
        if (Final) {
            if (!k->cbc_iv.empty()) explicit_bzero(k->cbc_iv.data(), k->cbc_iv.size());
            k->cbc_iv.clear();
            k->cbc_active = false;
        } else if (mode_local != 2u && total >= bl) {
            if (!tt::try_vec_grow(k->cbc_iv, bl)) return sc_fail(ERROR_OUTOFMEMORY_);
            k->cbc_iv.assign(out.p + total - bl, out.p + total);
            k->cbc_active = true;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_sc_CPDecrypt(ULONG_PTR hProv, ULONG_PTR hKey, ULONG_PTR hHash, BOOL Final,
                                   DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen)
{
    if (dwFlags) return sc_fail(SC_NTE_BAD_FLAGS);
    if (!pdwDataLen || !tt_mem_writable(pdwDataLen, sizeof(DWORD)))
        return sc_fail(ERROR_INVALID_PARAM_);
    auto k = sc_get_key(hProv, hKey);
    if (!k) return sc_fail(SC_NTE_BAD_KEY);
    std::shared_ptr<ScHashObj> h;
    if (hHash) {
        h = sc_get_hash(hProv, hHash);
        if (!h) return sc_fail(SC_NTE_BAD_HASH);
    }

    DWORD in_len = 0;
    if (!tt_peek_u32(pdwDataLen, &in_len)) return sc_fail(ERROR_INVALID_PARAM_);
    if (in_len && (!pbData || !tt_mem_readable(pbData, in_len) || !tt_mem_writable(pbData, in_len)))
        return sc_fail(ERROR_INVALID_PARAM_);

    if (k->is_rsa()) {
        if (!k->pkey || !in_len) return sc_fail(SC_NTE_BAD_DATA);
        ScWipedBuf enc, out;
        if (!enc.alloc(in_len) || !out.alloc(in_len)) return sc_fail(ERROR_OUTOFMEMORY_);
        if (!tt_peek_copy(enc.p, pbData, in_len)) return sc_fail(ERROR_INVALID_PARAM_);
        std::reverse(enc.p, enc.p + in_len);
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(k->pkey, nullptr);
        if (!dctx) return sc_fail(SC_NTE_FAIL);
        size_t out_len = in_len;
        bool ok = EVP_PKEY_decrypt_init(dctx) > 0 &&
                  EVP_PKEY_CTX_set_rsa_padding(dctx, RSA_PKCS1_PADDING) > 0 &&
                  EVP_PKEY_decrypt(dctx, out.p, &out_len, enc.p, in_len) > 0;
        EVP_PKEY_CTX_free(dctx);
        if (!ok) return sc_fail(SC_NTE_BAD_DATA);
        DWORD dl = (DWORD)out_len;
        if ((dl && !tt_poke_copy(pbData, out.p, dl)) || !tt::com_poke_u32_ms(pdwDataLen, dl))
            return sc_fail(ERROR_INVALID_PARAM_);
        if (h && !sc_hash_data_sync(*h, out.p, dl)) return FALSE;
        return TRUE;
    }

    if (k->algid == SC_CALG_RC4) {
        if (!sc_sym_key_len_valid(k->algid, k->key_bytes.size())) return sc_fail(SC_NTE_BAD_KEY);
        if (in_len) {
            ScWipedBuf tmp;
            if (!tmp.alloc(in_len)) return sc_fail(ERROR_OUTOFMEMORY_);
            if (!tt_peek_copy(tmp.p, pbData, in_len)) return sc_fail(ERROR_INVALID_PARAM_);
            {
                tt::SysvScopedLock lk(g_sc_lock);
                sc_rc4_crypt(*k, tmp.p, in_len, Final != FALSE);
            }
            if (!tt_poke_copy(pbData, tmp.p, in_len)) return sc_fail(ERROR_INVALID_PARAM_);
            if (h && !sc_hash_data_sync(*h, tmp.p, in_len)) return FALSE;
        }
        return TRUE;
    }

    DWORD bl = sc_block_bytes(k->algid);
    if (!bl) return sc_fail(SC_NTE_BAD_ALGID);
    if (!sc_sym_key_len_valid(k->algid, k->key_bytes.size())) return sc_fail(SC_NTE_BAD_KEY);
    if (in_len == 0 || (in_len % bl) != 0) return sc_fail(SC_NTE_BAD_LEN);

    size_t out_alloc = 0;
    if (!tt::checked_add((size_t)in_len, (size_t)bl, &out_alloc)) return sc_fail(ERROR_OUTOFMEMORY_);
    ScWipedBuf enc, out;
    if (!enc.alloc(in_len) || !out.alloc(out_alloc)) return sc_fail(ERROR_OUTOFMEMORY_);
    if (!tt_peek_copy(enc.p, pbData, in_len)) return sc_fail(ERROR_INVALID_PARAM_);

    DWORD mode_local = 1u;
    std::vector<BYTE> iv_local;
    {
        tt::SysvScopedLock lk(g_sc_lock);
        mode_local = k->mode;
        const auto &src_iv = (mode_local != 2u && k->cbc_active && k->cbc_iv.size() == bl) ? k->cbc_iv : k->iv;
        if (!tt::try_vec_grow(iv_local, src_iv.size())) return sc_fail(ERROR_OUTOFMEMORY_);
        iv_local = src_iv;
    }
    if (iv_local.size() < bl) iv_local.resize(bl, 0);

    const EVP_CIPHER *ciph = sc_fetch_cipher(k->algid, mode_local);
    if (!ciph) return sc_fail(SC_NTE_BAD_ALGID);

    size_t out_total = 0;
    int out2 = 0;
    bool ok = false;
    {
        tt::SysvScopedLock clk(k->ctx_mtx);
        EVP_CIPHER_CTX *cctx = sc_key_ctx_locked(*k, ciph, false, iv_local.data());
        ok = cctx != nullptr;
        if (ok) ok = EVP_CIPHER_CTX_set_padding(cctx, Final ? 1 : 0) == 1;
        for (DWORD off = 0; ok && off < in_len; ) {
            DWORD step = std::min<DWORD>(in_len - off, 0x40000000u);
            int out1 = 0;
            ok = EVP_DecryptUpdate(cctx, out.p + out_total, &out1, enc.p + off, (int)step) == 1;
            if (ok) out_total += (size_t)out1;
            off += step;
        }
        if (ok && Final) {
            ok = EVP_DecryptFinal_ex(cctx, out.p + out_total, &out2) == 1;
            if (ok) out_total += (size_t)out2;
        }
        if (!ok && k->dec_ctx) {
            EVP_CIPHER_CTX_free(k->dec_ctx);
            k->dec_ctx = nullptr;
            k->dec_cipher = nullptr;
        }
    }
    if (!ok) return sc_fail(SC_NTE_BAD_DATA);

    DWORD total = (DWORD)out_total;
    if ((total && !tt_poke_copy(pbData, out.p, total)) || !tt::com_poke_u32_ms(pdwDataLen, total))
        return sc_fail(ERROR_INVALID_PARAM_);
    {
        tt::SysvScopedLock lk(g_sc_lock);
        if (Final) {
            if (!k->cbc_iv.empty()) explicit_bzero(k->cbc_iv.data(), k->cbc_iv.size());
            k->cbc_iv.clear();
            k->cbc_active = false;
        } else if (mode_local != 2u && in_len >= bl) {
            if (!tt::try_vec_grow(k->cbc_iv, bl)) return sc_fail(ERROR_OUTOFMEMORY_);
            k->cbc_iv.assign(enc.p + in_len - bl, enc.p + in_len);
            k->cbc_active = true;
        }
    }
    if (h && !sc_hash_data_sync(*h, out.p, total)) return FALSE;
    return TRUE;
}

static WINAPI BOOL tt_sc_CPCreateHash(ULONG_PTR hProv, DWORD Algid, ULONG_PTR hKey, DWORD dwFlags, ULONG_PTR *phHash)
{
    if (!sc_get_prov(hProv)) return sc_fail(SC_NTE_BAD_UID);
    if (dwFlags) return sc_fail(SC_NTE_BAD_FLAGS);
    if (!phHash || !tt_mem_writable(phHash, sizeof(ULONG_PTR)))
        return sc_fail(ERROR_INVALID_PARAM_);

    auto h = tt::try_make_shared<ScHashObj>();
    if (!h) return sc_fail(ERROR_OUTOFMEMORY_);
    h->prov_handle = hProv;
    h->algid = Algid;

    if (Algid == SC_CALG_HMAC) {
        auto k = sc_get_key(hProv, hKey);
        if (!k || k->is_rsa()) return sc_fail(SC_NTE_BAD_KEY);
        if (!tt::try_vec_grow(h->hmac_key, k->key_bytes.size()))
            return sc_fail(ERROR_OUTOFMEMORY_);
        h->hmac_key = k->key_bytes;
    } else if (Algid == SC_CALG_SSL3_SHAMD5) {
        if (hKey) return sc_fail(SC_NTE_BAD_KEY);
    } else {
        if (hKey) return sc_fail(SC_NTE_BAD_KEY);
        const EVP_MD *md = sc_evp_md(Algid);
        if (!md) return sc_fail(SC_NTE_BAD_ALGID);
        h->ctx = EVP_MD_CTX_new();
        if (!h->ctx || EVP_DigestInit_ex(h->ctx, md, nullptr) != 1)
            return sc_fail(SC_NTE_FAIL);
    }

    ULONG_PTR hh = 0;
    {
        tt::SysvScopedLock lk(g_sc_lock);
        if (!tt::try_hash_insert_probe(g_sc_hashes))
            return sc_fail(ERROR_OUTOFMEMORY_);
        do {
            hh = g_sc_next_handle++;
            if (!hh) hh = g_sc_next_handle++;
        } while (g_sc_hashes.find(hh) != g_sc_hashes.end());
        g_sc_hashes.emplace(hh, h);
    }
    if (!tt_poke_copy(phHash, &hh, sizeof(ULONG_PTR))) {
        std::shared_ptr<ScHashObj> drop;
        {
            tt::SysvScopedLock lk(g_sc_lock);
            auto it = g_sc_hashes.find(hh);
            if (it != g_sc_hashes.end() && it->second.get() == h.get()) {
                drop = std::move(it->second);
                g_sc_hashes.erase(it);
            }
        }
        return sc_fail(ERROR_INVALID_PARAM_);
    }
    return TRUE;
}

static WINAPI BOOL tt_sc_CPHashData(ULONG_PTR hProv, ULONG_PTR hHash, const BYTE *pbData, DWORD dwDataLen, DWORD dwFlags)
{
    if (dwFlags) return sc_fail(SC_NTE_BAD_FLAGS);
    auto h = sc_get_hash(hProv, hHash);
    if (!h) return sc_fail(SC_NTE_BAD_HASH);
    if (dwDataLen == 0) return sc_hash_data_sync(*h, nullptr, 0);
    if (!pbData || !tt_mem_readable(pbData, dwDataLen))
        return sc_fail(ERROR_INVALID_PARAM_);
    ScWipedBuf tmp;
    if (!tmp.alloc(dwDataLen)) return sc_fail(ERROR_OUTOFMEMORY_);
    if (!tt_peek_copy(tmp.p, pbData, dwDataLen))
        return sc_fail(ERROR_INVALID_PARAM_);
    return sc_hash_data_sync(*h, tmp.p, dwDataLen);
}

static WINAPI BOOL tt_sc_CPHashSessionKey(ULONG_PTR hProv, ULONG_PTR hHash, ULONG_PTR hKey, DWORD dwFlags)
{
    if (dwFlags) return sc_fail(SC_NTE_BAD_FLAGS);
    auto h = sc_get_hash(hProv, hHash);
    if (!h) return sc_fail(SC_NTE_BAD_HASH);
    auto k = sc_get_key(hProv, hKey);
    if (!k || k->is_rsa()) return sc_fail(SC_NTE_BAD_KEY);
    return sc_hash_data_sync(*h, k->key_bytes.data(), (DWORD)k->key_bytes.size());
}

static WINAPI BOOL tt_sc_CPGetHashParam(ULONG_PTR hProv, ULONG_PTR hHash, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags)
{
    if (dwFlags) return sc_fail(SC_NTE_BAD_FLAGS);
    auto h = sc_get_hash(hProv, hHash);
    if (!h) return sc_fail(SC_NTE_BAD_HASH);

    switch (dwParam) {
    case SC_HP_ALGID: {
        DWORD aid = h->algid;
        return sc_copy_param_out(&aid, sizeof(DWORD), pbData, pdwDataLen);
    }
    case SC_HP_HASHSIZE: {
        DWORD sz = 0;
        {
            tt::SysvScopedLock lk(g_sc_lock);
            sz = (h->algid == SC_CALG_HMAC) ? sc_hash_size(h->hmac_algid) : sc_hash_size(h->algid);
        }
        return sc_copy_param_out(&sz, sizeof(DWORD), pbData, pdwDataLen);
    }
    case SC_HP_HASHVAL: {
        std::vector<BYTE> dig;
        {
            tt::SysvScopedLock lk(g_sc_lock);
            if (!sc_finalize_hash_locked(*h)) return sc_fail(SC_NTE_FAIL);
            dig = h->digest;
        }
        return sc_copy_param_out(dig.data(), (DWORD)dig.size(), pbData, pdwDataLen);
    }
    default:
        return sc_fail(SC_NTE_BAD_TYPE);
    }
}

static WINAPI BOOL tt_sc_CPSetHashParam(ULONG_PTR hProv, ULONG_PTR hHash, DWORD dwParam, const BYTE *pbData, DWORD dwFlags)
{
    if (dwFlags) return sc_fail(SC_NTE_BAD_FLAGS);
    auto h = sc_get_hash(hProv, hHash);
    if (!h) return sc_fail(SC_NTE_BAD_HASH);
    if (!pbData) return sc_fail(ERROR_INVALID_PARAM_);

    if (dwParam == SC_HP_HASHVAL) {
        DWORD sz = 0;
        {
            tt::SysvScopedLock lk(g_sc_lock);
            sz = (h->algid == SC_CALG_HMAC) ? sc_hash_size(h->hmac_algid) : sc_hash_size(h->algid);
        }
        if (!sz) return sc_fail(ERROR_INVALID_PARAM_);
        std::vector<BYTE> d_in(sz);
        if (!tt_peek_copy(d_in.data(), pbData, sz)) return sc_fail(ERROR_INVALID_PARAM_);
        tt::SysvScopedLock lk(g_sc_lock);
        h->digest = std::move(d_in);
        h->finalized = true;
        return TRUE;
    }
    if (dwParam == SC_HP_HMAC_INFO) {
        if (h->algid != SC_CALG_HMAC) return sc_fail(SC_NTE_BAD_TYPE);
        ScHmacInfo info{};
        if (!tt_peek_copy(&info, pbData, sizeof(info))) return sc_fail(ERROR_INVALID_PARAM_);
        if (!sc_evp_md(info.HashAlgid)) return sc_fail(SC_NTE_BAD_ALGID);
        tt::SysvScopedLock lk(g_sc_lock);
        h->hmac_algid = info.HashAlgid;
        return TRUE;
    }
    return sc_fail(SC_NTE_BAD_TYPE);
}

static WINAPI BOOL tt_sc_CPDestroyHash(ULONG_PTR hProv, ULONG_PTR hHash)
{
    tt::SysvScopedLock lk(g_sc_lock);
    if (g_sc_provs.find(hProv) == g_sc_provs.end()) return sc_fail(SC_NTE_BAD_UID);
    auto it = g_sc_hashes.find(hHash);
    if (it == g_sc_hashes.end() || it->second->prov_handle != hProv) return sc_fail(SC_NTE_BAD_HASH);
    g_sc_hashes.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_sc_CPDuplicateHash(ULONG_PTR hProv, ULONG_PTR hHash, DWORD *pdwReserved, DWORD dwFlags, ULONG_PTR *phHash)
{
    if (pdwReserved || dwFlags) return sc_fail(ERROR_INVALID_PARAM_);
    if (!phHash || !tt_mem_writable(phHash, sizeof(ULONG_PTR)))
        return sc_fail(ERROR_INVALID_PARAM_);

    ULONG_PTR hh = 0;
    std::shared_ptr<ScHashObj> dup;
    {
        tt::SysvScopedLock lk(g_sc_lock);
        if (g_sc_provs.find(hProv) == g_sc_provs.end()) return sc_fail(SC_NTE_BAD_HASH);
        auto it = g_sc_hashes.find(hHash);
        if (it == g_sc_hashes.end() || it->second->prov_handle != hProv) return sc_fail(SC_NTE_BAD_HASH);
        auto &h = it->second;
        dup = tt::try_make_shared<ScHashObj>();
        if (!dup ||
            !tt::try_vec_grow(dup->hmac_key, h->hmac_key.size()) ||
            !tt::try_vec_grow(dup->digest, h->digest.size()))
            return sc_fail(ERROR_OUTOFMEMORY_);
        dup->prov_handle = hProv;
        dup->algid = h->algid;
        dup->hmac_algid = h->hmac_algid;
        dup->hmac_key = h->hmac_key;
        if (h->hmac_data.size() && !dup->hmac_data.append(h->hmac_data.data(), h->hmac_data.size()))
            return sc_fail(ERROR_OUTOFMEMORY_);
        dup->finalized = h->finalized;
        dup->digest = h->digest;
        if (h->ctx) {
            dup->ctx = EVP_MD_CTX_new();
            if (!dup->ctx || EVP_MD_CTX_copy_ex(dup->ctx, h->ctx) != 1)
                return sc_fail(SC_NTE_FAIL);
        }
        do {
            hh = g_sc_next_handle++;
            if (!hh) hh = g_sc_next_handle++;
        } while (g_sc_hashes.find(hh) != g_sc_hashes.end());
        if (!tt::try_hash_insert_probe(g_sc_hashes))
            return sc_fail(ERROR_OUTOFMEMORY_);
        g_sc_hashes.emplace(hh, dup);
    }
    if (!tt_poke_copy(phHash, &hh, sizeof(ULONG_PTR))) {
        std::shared_ptr<ScHashObj> drop;
        {
            tt::SysvScopedLock lk(g_sc_lock);
            auto it = g_sc_hashes.find(hh);
            if (it != g_sc_hashes.end() && it->second.get() == dup.get()) {
                drop = std::move(it->second);
                g_sc_hashes.erase(it);
            }
        }
        return sc_fail(ERROR_INVALID_PARAM_);
    }
    return TRUE;
}

static WINAPI BOOL tt_sc_CPSignHash(ULONG_PTR hProv, ULONG_PTR hHash, DWORD dwKeySpec,
                                    const WCHAR *sDescription, DWORD dwFlags, BYTE *pbSignature, DWORD *pdwSigLen)
{
    (void)sDescription;
    if (dwFlags & ~0x00000003u) return sc_fail(SC_NTE_BAD_FLAGS);
    if (!pdwSigLen || !tt_mem_writable(pdwSigLen, sizeof(DWORD)))
        return sc_fail(ERROR_INVALID_PARAM_);
    auto p = sc_get_prov(hProv);
    if (!p) return sc_fail(SC_NTE_BAD_UID);
    auto h = sc_get_hash(hProv, hHash);
    if (!h) return sc_fail(SC_NTE_BAD_HASH);
    if (dwKeySpec != SC_AT_KEYEXCHANGE && dwKeySpec != SC_AT_SIGNATURE)
        return sc_fail(SC_NTE_BAD_KEY);

    std::shared_ptr<ScKeyObj> k;
    std::vector<BYTE> digest_copy;
    DWORD hash_algid = 0;
    {
        tt::SysvScopedLock lk(g_sc_lock);
        std::shared_ptr<ScContainer> cont = p->ephemeral_cont;
        if (!cont) {
            std::string ck = sc_cont_key(p->spec->id, (p->flags & SC_CRYPT_MACHINE) != 0, p->container);
            auto it = g_sc_containers.find(ck);
            if (it != g_sc_containers.end()) cont = it->second;
        }
        if (cont) k = (dwKeySpec == SC_AT_SIGNATURE) ? cont->sign : cont->keyx;
        if (!k || !k->pkey) return sc_fail(SC_NTE_NO_KEY);
        if (!sc_finalize_hash_locked(*h)) return sc_fail(SC_NTE_FAIL);
        digest_copy = h->digest;
        hash_algid = h->algid;
    }

    const EVP_MD *md = sc_evp_md(hash_algid);
    if (!md) return sc_fail(SC_NTE_BAD_ALGID);

    DWORD mod_bytes = (DWORD)EVP_PKEY_get_size(k->pkey);
    if (!pbSignature) {
        return tt::com_poke_u32_ms(pdwSigLen, mod_bytes) ? TRUE : sc_fail(ERROR_INVALID_PARAM_);
    }
    DWORD cap = 0;
    if (!tt_peek_u32(pdwSigLen, &cap)) return sc_fail(ERROR_INVALID_PARAM_);
    if (cap < mod_bytes) {
        if (!tt::com_poke_u32_ms(pdwSigLen, mod_bytes)) return sc_fail(ERROR_INVALID_PARAM_);
        return sc_fail(ERROR_MORE_DATA_);
    }
    if (!tt_mem_writable(pbSignature, mod_bytes)) return sc_fail(ERROR_INVALID_PARAM_);

    EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new(k->pkey, nullptr);
    if (!sctx) return sc_fail(SC_NTE_FAIL);
    size_t sig_len = mod_bytes;
    std::vector<BYTE> sig(mod_bytes);
    bool ok = EVP_PKEY_sign_init(sctx) > 0 &&
              EVP_PKEY_CTX_set_rsa_padding(sctx, RSA_PKCS1_PADDING) > 0 &&
              EVP_PKEY_CTX_set_signature_md(sctx, md) > 0 &&
              EVP_PKEY_sign(sctx, sig.data(), &sig_len, digest_copy.data(), digest_copy.size()) > 0;
    EVP_PKEY_CTX_free(sctx);
    if (!ok) return sc_fail(SC_NTE_FAIL);
    sig.resize(sig_len);
    std::reverse(sig.begin(), sig.end());
    DWORD dl = (DWORD)sig.size();
    if ((dl && !tt_poke_copy(pbSignature, sig.data(), dl)) || !tt::com_poke_u32_ms(pdwSigLen, dl))
        return sc_fail(ERROR_INVALID_PARAM_);
    return TRUE;
}

static WINAPI BOOL tt_sc_CPVerifySignature(ULONG_PTR hProv, ULONG_PTR hHash, const BYTE *pbSignature,
                                           DWORD dwSigLen, ULONG_PTR hPubKey, const WCHAR *sDescription, DWORD dwFlags)
{
    (void)sDescription;
    if (dwFlags & ~0x00000003u) return sc_fail(SC_NTE_BAD_FLAGS);
    auto h = sc_get_hash(hProv, hHash);
    if (!h) return sc_fail(SC_NTE_BAD_HASH);
    auto k = sc_get_key(hProv, hPubKey);
    if (!k || !k->is_rsa() || !k->pkey) return sc_fail(SC_NTE_BAD_KEY);
    if (!pbSignature || !dwSigLen || !tt_mem_readable(pbSignature, dwSigLen))
        return sc_fail(ERROR_INVALID_PARAM_);
    std::vector<BYTE> digest_copy;
    DWORD hash_algid = 0;
    {
        tt::SysvScopedLock lk(g_sc_lock);
        if (!sc_finalize_hash_locked(*h)) return sc_fail(SC_NTE_FAIL);
        digest_copy = h->digest;
        hash_algid = h->algid;
    }
    const EVP_MD *md = sc_evp_md(hash_algid);
    if (!md) return sc_fail(SC_NTE_BAD_ALGID);

    ScWipedBuf sig;
    if (!sig.alloc(dwSigLen)) return sc_fail(ERROR_OUTOFMEMORY_);
    if (!tt_peek_copy(sig.p, pbSignature, dwSigLen)) return sc_fail(ERROR_INVALID_PARAM_);
    std::reverse(sig.p, sig.p + dwSigLen);

    EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new(k->pkey, nullptr);
    if (!vctx) return sc_fail(SC_NTE_FAIL);
    bool ok = EVP_PKEY_verify_init(vctx) > 0 &&
              EVP_PKEY_CTX_set_rsa_padding(vctx, RSA_PKCS1_PADDING) > 0 &&
              EVP_PKEY_CTX_set_signature_md(vctx, md) > 0 &&
              EVP_PKEY_verify(vctx, sig.p, dwSigLen, digest_copy.data(), digest_copy.size()) == 1;
    EVP_PKEY_CTX_free(vctx);
    return ok ? TRUE : sc_fail(SC_NTE_BAD_SIGNATURE);
}

static WINAPI HRESULT tt_slbcsp_DllRegisterServer(void)   { g_sc_reg_mask.fetch_or(1u); return S_OK; }
static WINAPI HRESULT tt_slbcsp_DllUnregisterServer(void) { g_sc_reg_mask.fetch_and(~1u); return S_OK; }
static WINAPI HRESULT tt_sccbase_DllRegisterServer(void)  { g_sc_reg_mask.fetch_or(2u); return S_OK; }
static WINAPI HRESULT tt_sccbase_DllUnregisterServer(void){ g_sc_reg_mask.fetch_and(~2u); return S_OK; }
static WINAPI HRESULT tt_gpkcsp_DllRegisterServer(void)   { g_sc_reg_mask.fetch_or(4u); return S_OK; }
static WINAPI HRESULT tt_gpkcsp_DllUnregisterServer(void) { g_sc_reg_mask.fetch_and(~4u); return S_OK; }
static WINAPI BOOL tt_gpkcsp_DllMain(HMODULE hMod, DWORD reason, void *reserved)
{
    (void)hMod; (void)reason; (void)reserved;
    return TRUE;
}

/* ==================================================================
 * 4. netcfgx.dll (12 exports + 4 plumbing + CLSID_CNetCfg)
 * ================================================================== */

TT_GUID(CLSID_CNetCfg_,             0x5B035261, 0x40F9, 0x11D1, 0xAA, 0xEC, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E);
TT_GUID(IID_INetCfg_,               0xC0E8AE93, 0x306E, 0x11D1, 0xAA, 0xCF, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E);
TT_GUID(IID_INetCfgLock_,           0xC0E8AE9F, 0x306E, 0x11D1, 0xAA, 0xCF, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E);
TT_GUID(IID_INetCfgComponent_,      0xC0E8AE99, 0x306E, 0x11D1, 0xAA, 0xCF, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E);
TT_GUID(IID_IEnumNetCfgComponent_,  0xC0E8AE92, 0x306E, 0x11D1, 0xAA, 0xCF, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E);
TT_GUID(GUID_DEVCLASS_NET_,         0x4D36E972, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18);
TT_GUID(GUID_DEVCLASS_NETTRANS_,    0x4D36E975, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18);
TT_GUID(GUID_DEVCLASS_NETCLIENT_,   0x4D36E973, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18);

struct INetCfgComponent_ : IUnknown {
    virtual HRESULT WINAPI GetDisplayName(WCHAR **ppszwDisplayName) = 0;
    virtual HRESULT WINAPI SetDisplayName(const WCHAR *pszwDisplayName) = 0;
    virtual HRESULT WINAPI GetHelpText(WCHAR **ppszwHelpText) = 0;
    virtual HRESULT WINAPI GetId(WCHAR **ppszwId) = 0;
    virtual HRESULT WINAPI GetCharacteristics(DWORD *pdwCharacteristics) = 0;
    virtual HRESULT WINAPI GetInstanceGuid(GUID *pGuid) = 0;
    virtual HRESULT WINAPI GetPnpDevNodeId(WCHAR **ppszwDevNodeId) = 0;
    virtual HRESULT WINAPI GetClassGuid(GUID *pGuid) = 0;
    virtual HRESULT WINAPI GetBindName(WCHAR **ppszwBindName) = 0;
    virtual HRESULT WINAPI GetDeviceStatus(ULONG *pulStatus) = 0;
    virtual HRESULT WINAPI OpenParamKey(HANDLE *phkey) = 0;
    virtual HRESULT WINAPI RaisePropertyUi(HWND hwndParent, DWORD dwFlags, IUnknown *punkContext) = 0;
};

struct IEnumNetCfgComponent_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, INetCfgComponent_ **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumNetCfgComponent_ **ppenum) = 0;
};

struct INetCfgLock_ : IUnknown {
    virtual HRESULT WINAPI AcquireWriteLock(DWORD cmsTimeout, const WCHAR *pszwClientDescription, WCHAR **ppszwClientDescription) = 0;
    virtual HRESULT WINAPI ReleaseWriteLock() = 0;
    virtual HRESULT WINAPI IsWriteLocked(WCHAR **ppszwClientDescription) = 0;
};

struct INetCfg_ : IUnknown {
    virtual HRESULT WINAPI Initialize(void *pvReserved) = 0;
    virtual HRESULT WINAPI Uninitialize() = 0;
    virtual HRESULT WINAPI Apply() = 0;
    virtual HRESULT WINAPI Cancel() = 0;
    virtual HRESULT WINAPI EnumComponents(const GUID *pguidClass, IEnumNetCfgComponent_ **ppenumComponent) = 0;
    virtual HRESULT WINAPI FindComponent(const WCHAR *pszwInfId, INetCfgComponent_ **pComponent) = 0;
    virtual HRESULT WINAPI QueryNetCfgClass(const GUID *pguidClass, const GUID &riid, void **ppvObject) = 0;
};

struct NetCfgCompData {
    std::u16string id;
    std::u16string display_name;
    std::u16string help_text;
    std::u16string bind_name;
    GUID class_guid{};
    GUID instance_guid{};
    DWORD characteristics = 0x80u; /* NCF_HAS_UI */
};

static pthread_mutex_t g_netcfg_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<NetCfgCompData> g_netcfg_comps;
static bool g_netcfg_comps_init = false;
static uint32_t g_netcfg_ras_bindings = 1u;
static std::map<DWORD, std::string> g_lana_map;
static uint32_t g_netcfg_repair_count = 0;

static bool try_copy_netcfg_comp(const NetCfgCompData &src, NetCfgCompData &dst) noexcept
{
    if (!tt::try_str_reserve(dst.id, src.id.size()) ||
        !tt::try_str_reserve(dst.display_name, src.display_name.size()) ||
        !tt::try_str_reserve(dst.help_text, src.help_text.size()) ||
        !tt::try_str_reserve(dst.bind_name, src.bind_name.size()))
        return false;
    dst.id = src.id;
    dst.display_name = src.display_name;
    dst.help_text = src.help_text;
    dst.bind_name = src.bind_name;
    dst.class_guid = src.class_guid;
    dst.instance_guid = src.instance_guid;
    dst.characteristics = src.characteristics;
    return true;
}

static bool netcfg_ensure_defaults_locked()
{
    if (g_netcfg_comps_init) return true;
    auto init_comp = [](NetCfgCompData &d, const char16_t *id, const char16_t *dn,
                        const char16_t *ht, const char16_t *bn, const GUID &cg, const GUID &ig) -> bool {
        size_t l1 = std::char_traits<char16_t>::length(id);
        size_t l2 = std::char_traits<char16_t>::length(dn);
        size_t l3 = std::char_traits<char16_t>::length(ht);
        size_t l4 = std::char_traits<char16_t>::length(bn);
        if (!tt::try_str_reserve(d.id, l1) || !tt::try_str_reserve(d.display_name, l2) ||
            !tt::try_str_reserve(d.help_text, l3) || !tt::try_str_reserve(d.bind_name, l4))
            return false;
        d.id.assign(id, l1);
        d.display_name.assign(dn, l2);
        d.help_text.assign(ht, l3);
        d.bind_name.assign(bn, l4);
        d.class_guid = cg;
        d.instance_guid = ig;
        return true;
    };
    NetCfgCompData tcpip{}, tcpip6{}, client{};
    if (!init_comp(tcpip, u"ms_tcpip", u"Internet Protocol Version 4 (TCP/IPv4)",
                   u"Transmission Control Protocol/Internet Protocol.", u"Tcpip",
                   GUID_DEVCLASS_NETTRANS_,
                   { 0x10000001, 0x0001, 0x4000, { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } }) ||
        !init_comp(tcpip6, u"ms_tcpip6", u"Internet Protocol Version 6 (TCP/IPv6)",
                   u"Internet Protocol Version 6.", u"Tcpip6",
                   GUID_DEVCLASS_NETTRANS_,
                   { 0x10000002, 0x0001, 0x4000, { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02 } }) ||
        !init_comp(client, u"ms_msclient", u"Client for Microsoft Networks",
                   u"Allows your computer to access resources on a Microsoft network.", u"LanmanWorkstation",
                   GUID_DEVCLASS_NETCLIENT_,
                   { 0x10000003, 0x0001, 0x4000, { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 } }))
        return false;
    size_t want = 0;
    if (__builtin_add_overflow(g_netcfg_comps.size(), (size_t)3u, &want) ||
        !tt::try_vec_grow(g_netcfg_comps, want))
        return false;
    g_netcfg_comps.push_back(std::move(tcpip));
    g_netcfg_comps.push_back(std::move(tcpip6));
    g_netcfg_comps.push_back(std::move(client));
    g_netcfg_comps_init = true;
    return true;
}

class NetCfgComponentImpl final : public tt::Com<NetCfgComponentImpl, INetCfgComponent_> {
    NetCfgCompData data_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
public:
    explicit NetCfgComponentImpl(const NetCfgCompData &d) : data_(d) {}
    ~NetCfgComponentImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_INetCfgComponent_ });
    }
    HRESULT WINAPI GetDisplayName(WCHAR **pp) override
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        std::u16string s;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_str_reserve(s, data_.display_name.size())) return E_OUTOFMEMORY;
            s = data_.display_name;
        }
        WCHAR *r = alloc_co_u16(s);
        if (!r) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), r)) {
            tt_CoTaskMemFree(r);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetDisplayName(const WCHAR *name) override
    {
        std::u16string s;
        if (!read_guest_wstr(name, &s, 1024u)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        data_.display_name = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI GetHelpText(WCHAR **pp) override
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        std::u16string s;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_str_reserve(s, data_.help_text.size())) return E_OUTOFMEMORY;
            s = data_.help_text;
        }
        WCHAR *r = alloc_co_u16(s);
        if (!r) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), r)) {
            tt_CoTaskMemFree(r);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetId(WCHAR **pp) override
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        std::u16string s;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_str_reserve(s, data_.id.size())) return E_OUTOFMEMORY;
            s = data_.id;
        }
        WCHAR *r = alloc_co_u16(s);
        if (!r) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), r)) {
            tt_CoTaskMemFree(r);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetCharacteristics(DWORD *pdw) override
    {
        return tt::com_poke_u32_ms(pdw, data_.characteristics) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetInstanceGuid(GUID *pg) override
    {
        return (pg && tt_poke_copy(pg, &data_.instance_guid, sizeof(GUID))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetPnpDevNodeId(WCHAR **pp) override
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        constexpr size_t kPfxLen = 9u; /* "ROOT\\NET\\" */
        std::u16string s;
        size_t need = 0;
        if (!tt::checked_add(kPfxLen, data_.bind_name.size(), &need) || !tt::try_str_reserve(s, need))
            return E_OUTOFMEMORY;
        s.assign(u"ROOT\\NET\\", kPfxLen);
        s.append(data_.bind_name);
        WCHAR *r = alloc_co_u16(s);
        if (!r) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), r)) {
            tt_CoTaskMemFree(r);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetClassGuid(GUID *pg) override
    {
        return (pg && tt_poke_copy(pg, &data_.class_guid, sizeof(GUID))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetBindName(WCHAR **pp) override
    {
        if (!pp) return E_POINTER;
        if (!tt_poke_zero(pp, sizeof(*pp))) return E_POINTER;
        WCHAR *r = alloc_co_u16(data_.bind_name);
        if (!r) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), r)) {
            tt_CoTaskMemFree(r);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetDeviceStatus(ULONG *pul) override
    {
        return tt::com_poke_u32_ms(pul, 0u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI OpenParamKey(HANDLE *phkey) override
    {
        if (!tt::com_clear(phkey)) return E_POINTER;
        return E_NOTFOUND;
    }
    HRESULT WINAPI RaisePropertyUi(HWND hwndParent, DWORD dwFlags, IUnknown *punkContext) override
    {
        (void)hwndParent; (void)punkContext;
        if (dwFlags == 1u /* NCRP_QUERY_PROPERTY_UI */) return S_FALSE;
        return E_INVALIDARG;
    }
};

class EnumNetCfgComponentImpl final : public tt::Com<EnumNetCfgComponentImpl, IEnumNetCfgComponent_> {
    std::vector<NetCfgCompData> items_;
    size_t pos_ = 0;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
public:
    EnumNetCfgComponentImpl(std::vector<NetCfgCompData> items, size_t pos = 0)
        : items_(std::move(items)), pos_(pos) {}
    ~EnumNetCfgComponentImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IEnumNetCfgComponent_ });
    }
    HRESULT WINAPI Next(ULONG celt, INetCfgComponent_ **rgelt, ULONG *pceltFetched) override
    {
        if (celt > 1u && !pceltFetched) return E_INVALIDARG;
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(ULONG))) return E_POINTER;
        size_t bytes = 0;
        if (celt > 0 && (!rgelt || !tt::checked_mul((size_t)celt, sizeof(INetCfgComponent_ *), &bytes) ||
            !tt_mem_writable(rgelt, bytes)))
            return E_POINTER;
        if (pceltFetched && !tt::com_poke_u32_ms(pceltFetched, 0u)) return E_POINTER;
        if (celt == 0) return S_OK;

        std::vector<NetCfgCompData> slice;
        size_t start_pos = 0;
        {
            tt::SysvScopedLock lk(mu_);
            start_pos = pos_;
            size_t avail = pos_ < items_.size() ? (items_.size() - pos_) : 0;
            size_t take = std::min<size_t>(celt, avail);
            if (take > 0 && !tt::try_vec_grow(slice, take)) return E_OUTOFMEMORY;
            for (size_t i = 0; i < take; i++) {
                NetCfgCompData c{};
                if (!try_copy_netcfg_comp(items_[pos_ + i], c)) return E_OUTOFMEMORY;
                slice.push_back(std::move(c));
            }
            pos_ += take;
        }
        auto restore_pos = [&]() {
            tt::SysvScopedLock lk(mu_);
            if (pos_ == start_pos + slice.size()) pos_ = start_pos;
        };
        std::vector<INetCfgComponent_ *> objs;
        if (!slice.empty() && !tt::try_vec_grow(objs, slice.size())) {
            restore_pos();
            return E_OUTOFMEMORY;
        }
        for (size_t i = 0; i < slice.size(); i++) {
            auto *obj = new (std::nothrow) NetCfgComponentImpl(slice[i]);
            if (!obj) {
                for (auto *o : objs) o->Release();
                restore_pos();
                return E_OUTOFMEMORY;
            }
            objs.push_back(obj);
        }
        if (pceltFetched && !tt::com_poke_u32_ms(pceltFetched, (ULONG)objs.size())) {
            for (auto *o : objs) o->Release();
            restore_pos();
            return E_POINTER;
        }
        for (size_t i = 0; i < objs.size(); i++) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(rgelt + i), objs[i])) {
                for (size_t j = 0; j < i; j++) (void)tt::com_clear(rgelt + j);
                if (pceltFetched) (void)tt::com_poke_u32_ms(pceltFetched, 0u);
                for (auto *o : objs) o->Release();
                restore_pos();
                return E_POINTER;
            }
        }
        return objs.size() == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        tt::ScopedLock lk(mu_);
        if (celt > items_.size() - pos_) {
            pos_ = items_.size();
            return S_FALSE;
        }
        pos_ += celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock lk(mu_);
        pos_ = 0;
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumNetCfgComponent_ **ppenum) override
    {
        if (!tt::com_clear(ppenum)) return E_POINTER;
        std::vector<NetCfgCompData> copy;
        size_t p = 0;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_vec_grow(copy, items_.size())) return E_OUTOFMEMORY;
            for (const auto &it : items_) {
                NetCfgCompData c{};
                if (!try_copy_netcfg_comp(it, c)) return E_OUTOFMEMORY;
                copy.push_back(std::move(c));
            }
            p = pos_;
        }
        return tt::com_publish_owned(ppenum, new (std::nothrow) EnumNetCfgComponentImpl(std::move(copy), p));
    }
};

class NetCfgImpl final : public tt::Com<NetCfgImpl, INetCfg_> {
    struct LockTearOff final : INetCfgLock_ {
        NetCfgImpl *owner_;
        explicit LockTearOff(NetCfgImpl *o) : owner_(o) {}
        HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI AcquireWriteLock(DWORD cmsTimeout, const WCHAR *desc, WCHAR **ppHolder) override
        {
            (void)cmsTimeout;
            if (ppHolder && !tt::com_clear(ppHolder)) return E_POINTER;
            std::u16string d;
            if (desc && !read_guest_wstr(desc, &d, 512u)) return E_INVALIDARG;
            if (d.empty()) d = u"TitaniaNetCfgClient";
            bool already = false;
            std::u16string holder_copy;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                if (owner_->initialized_) return NETCFG_E_ALREADY_INIT_;
                if (owner_->write_locked_) {
                    if (!tt::try_str_reserve(holder_copy, owner_->lock_desc_.size())) return E_OUTOFMEMORY;
                    already = true;
                    holder_copy = owner_->lock_desc_;
                } else {
                    owner_->write_locked_ = true;
                    owner_->lock_desc_ = std::move(d);
                }
            }
            if (already) {
                if (ppHolder) {
                    WCHAR *h = alloc_co_u16(holder_copy);
                    if (!h) return E_OUTOFMEMORY;
                    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppHolder), h)) {
                        tt_CoTaskMemFree(h);
                        return E_POINTER;
                    }
                }
                return S_FALSE;
            }
            return S_OK;
        }
        HRESULT WINAPI ReleaseWriteLock() override
        {
            tt::ScopedLock lk(owner_->mu_);
            if (!owner_->write_locked_) return NETCFG_E_NO_WRITE_LOCK_;
            owner_->write_locked_ = false;
            owner_->lock_desc_.clear();
            return S_OK;
        }
        HRESULT WINAPI IsWriteLocked(WCHAR **ppHolder) override
        {
            if (ppHolder && !tt::com_clear(ppHolder)) return E_POINTER;
            std::u16string d;
            bool locked = false;
            {
                tt::SysvScopedLock lk(owner_->mu_);
                locked = owner_->write_locked_;
                if (locked && ppHolder) {
                    if (!tt::try_str_reserve(d, owner_->lock_desc_.size())) return E_OUTOFMEMORY;
                    d = owner_->lock_desc_;
                }
            }
            if (locked && ppHolder) {
                WCHAR *h = alloc_co_u16(d);
                if (!h) return E_OUTOFMEMORY;
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppHolder), h)) {
                    tt_CoTaskMemFree(h);
                    return E_POINTER;
                }
            }
            return locked ? S_OK : S_FALSE;
        }
    };
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool initialized_ = false;
    bool write_locked_ = false;
    std::u16string lock_desc_;
    LockTearOff lock_iface_{ this };
public:
    ~NetCfgImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_INetCfg_)
            return tt::com_publish(out, static_cast<INetCfg_ *>(this), this);
        if (g == IID_INetCfgLock_)
            return tt::com_publish(out, static_cast<INetCfgLock_ *>(&lock_iface_), this);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Initialize(void *pvReserved) override
    {
        if (pvReserved) return E_INVALIDARG;
        tt::ScopedLock lk(mu_);
        if (initialized_) return NETCFG_E_ALREADY_INIT_;
        initialized_ = true;
        return S_OK;
    }
    HRESULT WINAPI Uninitialize() override
    {
        tt::ScopedLock lk(mu_);
        if (!initialized_) return NETCFG_E_NOT_INIT_;
        initialized_ = false;
        return S_OK;
    }
    HRESULT WINAPI Apply() override
    {
        tt::ScopedLock lk(mu_);
        if (!initialized_) return NETCFG_E_NOT_INIT_;
        if (!write_locked_) return NETCFG_E_NO_WRITE_LOCK_;
        return S_OK;
    }
    HRESULT WINAPI Cancel() override
    {
        tt::ScopedLock lk(mu_);
        if (!initialized_) return NETCFG_E_NOT_INIT_;
        if (!write_locked_) return NETCFG_E_NO_WRITE_LOCK_;
        return S_OK;
    }
    HRESULT WINAPI EnumComponents(const GUID *pguidClass, IEnumNetCfgComponent_ **ppenum) override
    {
        if (!tt::com_clear(ppenum)) return E_POINTER;
        GUID filter{};
        bool has_filter = false;
        if (pguidClass) {
            if (!tt_probe_read_guid(pguidClass, &filter)) return E_INVALIDARG;
            has_filter = true;
        }
        {
            tt::SysvScopedLock lk(mu_);
            if (!initialized_) return NETCFG_E_NOT_INIT_;
        }
        std::vector<NetCfgCompData> items;
        {
            tt::SysvScopedLock lk(g_netcfg_lock);
            if (!netcfg_ensure_defaults_locked()) return E_OUTOFMEMORY;
            for (const auto &c : g_netcfg_comps) {
                if (!has_filter || c.class_guid == filter) {
                    NetCfgCompData copy{};
                    if (!try_copy_netcfg_comp(c, copy) ||
                        !tt::try_vec_grow(items, items.size() + 1u))
                        return E_OUTOFMEMORY;
                    items.push_back(std::move(copy));
                }
            }
        }
        return tt::com_publish_owned(ppenum, new (std::nothrow) EnumNetCfgComponentImpl(std::move(items)));
    }
    HRESULT WINAPI FindComponent(const WCHAR *pszwInfId, INetCfgComponent_ **pComponent) override
    {
        if (!tt::com_clear(pComponent)) return E_POINTER;
        std::u16string inf_id;
        if (!read_guest_wstr(pszwInfId, &inf_id, 512u) || inf_id.empty()) return E_INVALIDARG;
        {
            tt::SysvScopedLock lk(mu_);
            if (!initialized_) return NETCFG_E_NOT_INIT_;
        }
        NetCfgCompData found{};
        bool ok = false;
        {
            tt::SysvScopedLock lk(g_netcfg_lock);
            if (!netcfg_ensure_defaults_locked()) return E_OUTOFMEMORY;
            for (const auto &c : g_netcfg_comps) {
                if (ieq_u16(c.id, inf_id)) {
                    if (!try_copy_netcfg_comp(c, found)) return E_OUTOFMEMORY;
                    ok = true;
                    break;
                }
            }
        }
        if (!ok) return S_FALSE;
        return tt::com_publish_owned(pComponent, new (std::nothrow) NetCfgComponentImpl(found));
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) QueryNetCfgClass(const GUID *pguidClass, const GUID &riid, void **ppvObject) override
    {
        if (!tt::com_clear(ppvObject)) return E_POINTER;
        if (!tt_probe_read_guid(pguidClass) || !tt_probe_guid_ref(riid))
            return E_INVALIDARG;
        {
            tt::ScopedLock lk(mu_);
            if (!initialized_) return NETCFG_E_NOT_INIT_;
        }
        return E_NOINTERFACE;
    }
};

static HRESULT create_netcfg(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *obj = new (std::nothrow) NetCfgImpl();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

TT_COM_CLASS(CNetCfg, CLSID_CNetCfg_, create_netcfg)

static WINAPI HRESULT tt_netcfgx_DllCanUnloadNow(void) { return S_OK; }
static WINAPI HRESULT tt_netcfgx_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_netcfgx_DllUnregisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_netcfgx_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    /* Win11 26100: netcfgx!DllGetClassObject returns CLASS_E_CLASSNOTAVAILABLE for CLSID_CNetCfg
     * (while CoCreateInstance(CLSID_CNetCfg) still succeeds via TT_COM_CLASS). */
    return dll_get_class_object_list(nullptr, 0, c, i, o);
}

static WINAPI HRESULT tt_HrDiAddComponentToINetCfg(INetCfg_ *pnc, INetCfgComponent_ **ppncc,
                                                   const GUID *pguidClass, const WCHAR *pszInfId,
                                                   const WCHAR *pszInfFile)
{
    if (ppncc && !tt::com_clear(ppncc)) return E_POINTER;
    if (!pnc || !tt_mem_readable(pnc, sizeof(void *))) return E_INVALIDARG;
    std::u16string inf_id, inf_file;
    if (!read_guest_wstr(pszInfId, &inf_id, 512u) || inf_id.empty()) return E_INVALIDARG;
    if (pszInfFile && !read_guest_wstr(pszInfFile, &inf_file, 1024u)) return E_INVALIDARG;
    GUID cls = GUID_DEVCLASS_NET_;
    if (pguidClass && !tt_probe_read_guid(pguidClass, &cls)) return E_INVALIDARG;

    NetCfgCompData entry{};
    NetCfgCompData cand{};
    cand.id = inf_id;
    cand.display_name = inf_id;
    cand.help_text = inf_file.empty() ? inf_id : inf_file;
    cand.bind_name = inf_id;
    cand.class_guid = cls;
    fill_random_bytes((BYTE *)&cand.instance_guid, sizeof(GUID));
    bool inserted = false;
    {
        tt::SysvScopedLock lk(g_netcfg_lock);
        if (!netcfg_ensure_defaults_locked()) return E_OUTOFMEMORY;
        bool found = false;
        for (const auto &c : g_netcfg_comps) {
            if (ieq_u16(c.id, inf_id)) {
                if (!try_copy_netcfg_comp(c, entry)) return E_OUTOFMEMORY;
                found = true;
                break;
            }
        }
        if (!found) {
            if (!try_copy_netcfg_comp(cand, entry)) return E_OUTOFMEMORY;
            size_t want = 0;
            if (!tt::checked_add(g_netcfg_comps.size(), (size_t)1u, &want) ||
                !tt::try_vec_grow(g_netcfg_comps, want))
                return E_OUTOFMEMORY;
            g_netcfg_comps.push_back(std::move(cand));
            inserted = true;
        }
    }
    auto rollback_entry = [&]() {
        if (!inserted) return;
        tt::SysvScopedLock lk(g_netcfg_lock);
        for (size_t i = g_netcfg_comps.size(); i > 0; i--) {
            if (memcmp(&g_netcfg_comps[i - 1u].instance_guid, &entry.instance_guid, sizeof(GUID)) == 0) {
                g_netcfg_comps.erase(g_netcfg_comps.begin() + (ptrdiff_t)(i - 1u));
                break;
            }
        }
    };
    if (ppncc) {
        auto *comp = new (std::nothrow) NetCfgComponentImpl(entry);
        if (!comp) { rollback_entry(); return E_OUTOFMEMORY; }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppncc), static_cast<INetCfgComponent_ *>(comp))) {
            comp->Release();
            rollback_entry();
            return E_POINTER;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_LanaCfgFromCommandArgs(const WCHAR *pszCmdArgs)
{
    std::u16string args;
    if (pszCmdArgs && !read_guest_wstr(pszCmdArgs, &args, 4096u)) return E_INVALIDARG;
    std::string def_val = "Tcpip";
    std::string arg_val = args.empty() ? std::string() : tt_u16_to_ascii(args);
    tt::SysvScopedLock lk(g_netcfg_lock);
    bool add_def = g_lana_map.empty();
    DWORD next_key = add_def ? 1u : (DWORD)g_lana_map.size();
    bool add_arg = !arg_val.empty();
    size_t new_nodes = (add_def ? 1u : 0u) +
                       (add_arg && (add_def || g_lana_map.find(next_key) == g_lana_map.end()) ? 1u : 0u);
    if (new_nodes > 0 &&
        !tt::try_alloc_probe(new_nodes * (sizeof(decltype(g_lana_map)::value_type) + sizeof(void *) * 4u + 64u)))
        return E_OUTOFMEMORY;
    if (add_def) g_lana_map.emplace((DWORD)0u, std::move(def_val));
    if (add_arg) {
        auto it = g_lana_map.find(next_key);
        if (it != g_lana_map.end()) it->second = std::move(arg_val);
        else g_lana_map.emplace(next_key, std::move(arg_val));
    }
    return S_OK;
}

static WINAPI DWORD tt_ModemClassCoInstaller(DWORD InstallFunction, HANDLE DeviceInfoSet,
                                             void *DeviceInfoData, void *Context)
{
    if (!DeviceInfoSet || DeviceInfoSet == (HANDLE)(intptr_t)-1) return ERROR_INVALID_PARAM_;
    if (DeviceInfoData && !tt_mem_readable(DeviceInfoData, sizeof(DWORD))) return ERROR_INVALID_PARAM_;
    if (Context && !tt_mem_readable(Context, sizeof(DWORD))) return ERROR_INVALID_PARAM_;
    (void)InstallFunction;
    return 0; /* NO_ERROR */
}

static WINAPI HRESULT tt_NetCfgDiagFromCommandArgs(const WCHAR *pszCmdArgs)
{
    std::u16string args;
    if (pszCmdArgs && !read_guest_wstr(pszCmdArgs, &args, 4096u)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_netcfg_lock);
    return netcfg_ensure_defaults_locked() ? S_OK : E_OUTOFMEMORY;
}

static WINAPI HRESULT tt_NetCfgDiagRepairRegistryBindings(const WCHAR *pszLogFile)
{
    std::u16string path;
    if (pszLogFile && !read_guest_wstr(pszLogFile, &path, 1024u)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_netcfg_lock);
    if (!netcfg_ensure_defaults_locked()) return E_OUTOFMEMORY;
    g_netcfg_repair_count++;
    return S_OK;
}

static WINAPI DWORD tt_NetClassInstaller(DWORD InstallFunction, HANDLE DeviceInfoSet, void *DeviceInfoData)
{
    if (!DeviceInfoSet || DeviceInfoSet == (HANDLE)(intptr_t)-1) return ERROR_INVALID_PARAM_;
    if (DeviceInfoData && !tt_mem_readable(DeviceInfoData, sizeof(DWORD))) return ERROR_INVALID_PARAM_;
    (void)InstallFunction;
    return ERROR_DI_DO_DEFAULT_;
}

static WINAPI BOOL tt_NetPropPageProvider(void *lpPropSheetPageRequest, void *lpfnAddPropSheetPageProc, LPARAM lParam)
{
    (void)lParam;
    if (!lpPropSheetPageRequest || !tt_mem_readable(lpPropSheetPageRequest, sizeof(DWORD))) {
        raise_av(0, (ULONG_PTR)lpPropSheetPageRequest);
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return FALSE;
    }
    if (!lpfnAddPropSheetPageProc) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI HRESULT tt_RasAddBindings(INetCfg_ *pnc)
{
    if (pnc && !tt_mem_readable(pnc, sizeof(void *))) return E_INVALIDARG;
    tt::ScopedLock lk(g_netcfg_lock);
    if (g_netcfg_ras_bindings < UINT32_MAX) g_netcfg_ras_bindings++;
    return S_OK;
}

static WINAPI HRESULT tt_RasCountBindings(INetCfg_ *pnc, DWORD *pcBindings)
{
    if (pnc && !tt_mem_readable(pnc, sizeof(void *))) return E_INVALIDARG;
    if (!pcBindings || !tt_mem_writable(pcBindings, sizeof(DWORD))) return E_POINTER;
    DWORD cnt = 0;
    { tt::ScopedLock lk(g_netcfg_lock); cnt = g_netcfg_ras_bindings; }
    return tt::com_poke_u32_ms(pcBindings, cnt) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_RasRemoveBindings(INetCfg_ *pnc)
{
    if (pnc && !tt_mem_readable(pnc, sizeof(void *))) return E_INVALIDARG;
    tt::ScopedLock lk(g_netcfg_lock);
    if (g_netcfg_ras_bindings > 0) g_netcfg_ras_bindings--;
    return S_OK;
}

static WINAPI HRESULT tt_SvchostChangeSvchostGroup(const WCHAR *pszService, const WCHAR *pszNewGroup)
{
    std::u16string svc, grp;
    if (!read_guest_wstr(pszService, &svc, 512u) || svc.empty()) return E_INVALIDARG;
    if (!read_guest_wstr(pszNewGroup, &grp, 512u) || grp.empty()) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_UpdateLanaConfigUsingAnswerfile(const WCHAR *pszAnswerFile, const WCHAR *pszSection)
{
    std::u16string file, sec;
    if (!read_guest_wstr(pszAnswerFile, &file, 1024u) || file.empty()) return E_INVALIDARG;
    if (pszSection && !read_guest_wstr(pszSection, &sec, 512u)) return E_INVALIDARG;
    std::string val = tt_u16_to_ascii(file);
    tt::SysvScopedLock lk(g_netcfg_lock);
    auto it = g_lana_map.find(0u);
    if (it != g_lana_map.end()) {
        it->second = std::move(val);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(g_lana_map)::value_type) + sizeof(void *) * 4u + 64u))
            return E_OUTOFMEMORY;
        g_lana_map.emplace((DWORD)0u, std::move(val));
    }
    return S_OK;
}

/* ==================================================================
 * 5. pwrshplugin.dll (12 exports): PowerShell WSMan Plugin
 * ================================================================== */

struct PsPluginCtx {
    DWORD flags = 0;
    std::u16string app_id;
    std::u16string extra_info;
    bool active = true;
};

struct PsShellCtx {
    PsPluginCtx *plugin = nullptr;
    std::u16string resource_uri;
    std::vector<BYTE> data_buf;
    bool connected = true;
    DWORD signal_count = 0;
};

struct PsCmdCtx {
    PsShellCtx *shell = nullptr;
    std::u16string cmd_line;
    std::vector<BYTE> stdin_buf;
    std::vector<BYTE> stdout_buf;
    bool terminated = false;
};

static pthread_mutex_t g_ps_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<void *, std::unique_ptr<PsPluginCtx>> g_ps_plugins;
static std::unordered_map<void *, std::unique_ptr<PsShellCtx>>  g_ps_shells;
static std::unordered_map<void *, std::unique_ptr<PsCmdCtx>>    g_ps_cmds;
static std::atomic<DWORD> g_ps_last_completion_err{ 0 };

static WINAPI DWORD tt_GetCLRVersionForPSVersion(const WCHAR *psVersion, WCHAR *clrVersion, DWORD *cchClrVersion)
{
    if (!psVersion || !cchClrVersion) {
#if TT_64
        return 0xFFFA0000u;
#else
        raise_av(0, (ULONG_PTR)(psVersion ? (const void *)cchClrVersion : (const void *)psVersion));
        return ERROR_INVALID_PARAM_;
#endif
    }
    std::u16string ver;
    if (!read_guest_wstr(psVersion, &ver, 64u) || ver.empty())
        return ERROR_INVALID_PARAM_;
    if (!tt_mem_writable(cchClrVersion, sizeof(DWORD)))
        return ERROR_INVALID_PARAM_;

    const char16_t *out = u"v4.0.30319";
    if (ver[0] == u'1' || ver[0] == u'2') out = u"v2.0.50727";
    DWORD need = (DWORD)std::char_traits<char16_t>::length(out) + 1u;
    DWORD cap = 0;
    if (!tt_peek_u32(cchClrVersion, &cap)) return ERROR_INVALID_PARAM_;
    if (!clrVersion || cap < need) {
        if (!tt::com_poke_u32_ms(cchClrVersion, need)) return ERROR_INVALID_PARAM_;
        return ERROR_INSUFFICIENT_BUF_;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(clrVersion, bytes))
        return ERROR_INVALID_PARAM_;
    if (!tt_poke_copy(clrVersion, out, bytes) || !tt::com_poke_u32_ms(cchClrVersion, need))
        return ERROR_INVALID_PARAM_;
    return 0;
}

static WINAPI DWORD tt_PerformWSManPluginReportCompletion(void *requestDetails, DWORD flags, DWORD errorCode,
                                                          const WCHAR *extendedInformation)
{
    if (!requestDetails || !tt_mem_readable(requestDetails, sizeof(void *))) {
#if TT_64
        return 1u; /* ERROR_INVALID_FUNCTION on Win11 26100 x64 */
#else
        raise_av(0, (ULONG_PTR)requestDetails);
        return 1u;
#endif
    }
    std::u16string ext;
    if (extendedInformation && !read_guest_wstr(extendedInformation, &ext, 4096u))
        return ERROR_INVALID_PARAM_;
    (void)flags;
    g_ps_last_completion_err.store(errorCode, std::memory_order_release);
    return 0;
}

static WINAPI DWORD tt_WSManPluginStartup(DWORD flags, const WCHAR *applicationIdentification,
                                          const WCHAR *extraInfo, void **pluginContext)
{
    if (!tt_probe_out_ptr(pluginContext)) {
        raise_av(1, (ULONG_PTR)pluginContext);
        return ERROR_INVALID_PARAM_;
    }
    std::u16string app_id, extra;
    if (applicationIdentification && !read_guest_wstr(applicationIdentification, &app_id, 1024u))
        return ERROR_INVALID_PARAM_;
    if (extraInfo && !read_guest_wstr(extraInfo, &extra, 4096u))
        return ERROR_INVALID_PARAM_;

    auto ctx = std::unique_ptr<PsPluginCtx>(new (std::nothrow) PsPluginCtx());
    if (!ctx) return ERROR_OUTOFMEMORY_;
    ctx->flags = flags;
    ctx->app_id = std::move(app_id);
    ctx->extra_info = std::move(extra);
    void *raw = ctx.get();
    {
        tt::SysvScopedLock lk(g_ps_lock);
        if (!g_ps_plugins.count(raw) && !tt::try_hash_insert_probe(g_ps_plugins))
            return ERROR_OUTOFMEMORY_;
        g_ps_plugins[raw] = std::move(ctx);
    }
    if (!tt_probe_poke_copy(pluginContext, &raw, sizeof(raw))) {
        {
            tt::SysvScopedLock lk(g_ps_lock);
            g_ps_plugins.erase(raw);
        }
        raise_av(1, (ULONG_PTR)pluginContext);
        return ERROR_INVALID_PARAM_;
    }
    return 0;
}

static WINAPI DWORD tt_WSManPluginShutdown(void *pluginContext, DWORD flags, DWORD reason)
{
    (void)flags; (void)reason;
    if (!pluginContext) return ERROR_INVALID_PARAM_;
    tt::SysvScopedLock lk(g_ps_lock);
    auto it = g_ps_plugins.find(pluginContext);
    if (it == g_ps_plugins.end()) return ERROR_INVALID_PARAM_;
    for (auto sit = g_ps_shells.begin(); sit != g_ps_shells.end(); ) {
        if (sit->second->plugin == it->second.get()) {
            PsShellCtx *sp = sit->second.get();
            for (auto cit = g_ps_cmds.begin(); cit != g_ps_cmds.end(); )
                cit = (cit->second->shell == sp) ? g_ps_cmds.erase(cit) : std::next(cit);
            sit = g_ps_shells.erase(sit);
        } else {
            ++sit;
        }
    }
    g_ps_plugins.erase(it);
    return 0;
}

static WINAPI void tt_WSManPluginShell(void *pluginContext, void *requestDetails, DWORD flags,
                                       void *startupInfo, void *inboundShellInformation)
{
    (void)flags; (void)startupInfo; (void)inboundShellInformation;
    if (!pluginContext || !requestDetails) return;
    if (!tt_mem_readable(requestDetails, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    auto sh = std::unique_ptr<PsShellCtx>(new (std::nothrow) PsShellCtx());
    if (!sh) { tt_set_last_error(ERROR_OUTOFMEMORY_); return; }
    tt::SysvScopedLock lk(g_ps_lock);
    auto pit = g_ps_plugins.find(pluginContext);
    if (pit == g_ps_plugins.end()) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    if (!g_ps_shells.count(sh.get()) && !tt::try_hash_insert_probe(g_ps_shells)) {
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return;
    }
    sh->plugin = pit->second.get();
    void *sh_raw = sh.get();
    g_ps_shells[sh_raw] = std::move(sh);
    tt_set_last_error(0);
}

static WINAPI void tt_WSManPluginReleaseShellContext(void *shellContext)
{
    if (!shellContext) return;
    tt::SysvScopedLock lk(g_ps_lock);
    auto sit = g_ps_shells.find(shellContext);
    if (sit == g_ps_shells.end()) return;
    PsShellCtx *sp = sit->second.get();
    for (auto cit = g_ps_cmds.begin(); cit != g_ps_cmds.end(); )
        cit = (cit->second->shell == sp) ? g_ps_cmds.erase(cit) : std::next(cit);
    g_ps_shells.erase(sit);
}

static WINAPI void tt_WSManPluginCommand(void *requestDetails, DWORD flags, void *shellContext,
                                         const WCHAR *commandLine, void *arguments)
{
    (void)flags; (void)arguments;
    if (!requestDetails || !shellContext) return;
    if (!tt_mem_readable(requestDetails, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    std::u16string cmd;
    if (commandLine && !read_guest_wstr(commandLine, &cmd, 4096u)) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    auto cc = std::unique_ptr<PsCmdCtx>(new (std::nothrow) PsCmdCtx());
    if (!cc) { tt_set_last_error(ERROR_OUTOFMEMORY_); return; }
    tt::SysvScopedLock lk(g_ps_lock);
    auto sit = g_ps_shells.find(shellContext);
    if (sit == g_ps_shells.end()) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    if (!g_ps_cmds.count(cc.get()) && !tt::try_hash_insert_probe(g_ps_cmds)) {
        tt_set_last_error(ERROR_OUTOFMEMORY_);
        return;
    }
    cc->shell = sit->second.get();
    cc->cmd_line = std::move(cmd);
    void *cc_raw = cc.get();
    g_ps_cmds[cc_raw] = std::move(cc);
    tt_set_last_error(0);
}

static WINAPI void tt_WSManPluginReleaseCommandContext(void *shellContext, void *commandContext)
{
    (void)shellContext;
    if (!commandContext) return;
    tt::SysvScopedLock lk(g_ps_lock);
    g_ps_cmds.erase(commandContext);
}

static WINAPI void tt_WSManPluginSend(void *requestDetails, DWORD flags, void *shellContext,
                                      void *commandContext, const WCHAR *stream, void *inboundData)
{
    (void)flags; (void)inboundData;
    if (!requestDetails || !shellContext) return;
    if (!tt_mem_readable(requestDetails, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    std::u16string st;
    if (stream && !read_guest_wstr(stream, &st, 256u)) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    tt::SysvScopedLock lk(g_ps_lock);
    auto sit = g_ps_shells.find(shellContext);
    if (sit == g_ps_shells.end()) { tt_set_last_error(ERROR_INVALID_PARAM_); return; }
    if (commandContext && g_ps_cmds.find(commandContext) == g_ps_cmds.end()) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    tt_set_last_error(0);
}

static WINAPI void tt_WSManPluginReceive(void *requestDetails, DWORD flags, void *shellContext,
                                         void *commandContext, void *streamSet)
{
    (void)flags; (void)streamSet;
    if (!requestDetails || !shellContext) return;
    if (!tt_mem_readable(requestDetails, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    tt::ScopedLock lk(g_ps_lock);
    if (g_ps_shells.find(shellContext) == g_ps_shells.end()) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    if (commandContext && g_ps_cmds.find(commandContext) == g_ps_cmds.end()) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    tt_set_last_error(0);
}

static WINAPI void tt_WSManPluginSignal(void *requestDetails, DWORD flags, void *shellContext,
                                        void *commandContext, const WCHAR *code)
{
    (void)flags;
    if (!requestDetails || !shellContext) return;
    if (!tt_mem_readable(requestDetails, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    std::u16string sig;
    if (code && !read_guest_wstr(code, &sig, 512u)) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    tt::SysvScopedLock lk(g_ps_lock);
    auto sit = g_ps_shells.find(shellContext);
    if (sit == g_ps_shells.end()) { tt_set_last_error(ERROR_INVALID_PARAM_); return; }
    sit->second->signal_count++;
    if (commandContext) {
        auto cit = g_ps_cmds.find(commandContext);
        if (cit != g_ps_cmds.end()) cit->second->terminated = true;
    }
    tt_set_last_error(0);
}

static WINAPI void tt_WSManPluginConnect(void *requestDetails, DWORD flags, void *shellContext,
                                         void *commandContext, void *inboundConnectInformation)
{
    (void)flags; (void)inboundConnectInformation;
    if (!requestDetails || !shellContext) return;
    if (!tt_mem_readable(requestDetails, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    tt::ScopedLock lk(g_ps_lock);
    auto sit = g_ps_shells.find(shellContext);
    if (sit == g_ps_shells.end()) { tt_set_last_error(ERROR_INVALID_PARAM_); return; }
    sit->second->connected = true;
    if (commandContext && g_ps_cmds.find(commandContext) == g_ps_cmds.end()) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    tt_set_last_error(0);
}

/* ==================================================================
 * 6. wuaueng.dll (11 exports + 4 plumbing): Windows Update Agent Engine
 * ================================================================== */

struct WuEngineState {
    DWORD au_options = 4u; /* AU_SCHEDULED_INSTALLATION */
    DWORD service_state = 1u; /* SERVICE_STOPPED */
    DWORD registered_ver_major = 10u;
    DWORD registered_ver_minor = 0u;
    DWORD last_control = 0u;
    bool  generalized = false;
    bool  pending_shutdown_updates = false;
};

static pthread_mutex_t g_wu_lock = PTHREAD_MUTEX_INITIALIZER;
static WuEngineState g_wu_state;

static WINAPI HRESULT tt_GetAUOptionsEx(DWORD *pdwOptions, DWORD *pdwScheduledDay, DWORD *pdwScheduledTime)
{
    if (!pdwOptions || !tt_mem_writable(pdwOptions, sizeof(DWORD))) return E_POINTER;
    if (pdwScheduledDay && !tt_mem_writable(pdwScheduledDay, sizeof(DWORD))) return E_POINTER;
    if (pdwScheduledTime && !tt_mem_writable(pdwScheduledTime, sizeof(DWORD))) return E_POINTER;
    DWORD opts = 0;
    { tt::ScopedLock lk(g_wu_lock); opts = g_wu_state.au_options; }
    if (!tt::com_poke_u32_ms(pdwOptions, opts)) return E_POINTER;
    if (pdwScheduledDay && !tt::com_poke_u32_ms(pdwScheduledDay, 0u)) return E_POINTER;
    if (pdwScheduledTime && !tt::com_poke_u32_ms(pdwScheduledTime, 3u)) return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_DSRunStoreAsComServer(DWORD dwFlags)
{
    if (dwFlags & ~0xFFFFu) return E_INVALIDARG;
    tt::ScopedLock lk(g_wu_lock);
    g_wu_state.service_state = 4u; /* SERVICE_RUNNING */
    return S_OK;
}

static WINAPI HRESULT tt_UHRunRemoteHandlerServer(const WCHAR *pszCmdLine)
{
    std::u16string cmd;
    if (pszCmdLine) {
        bool oom = false;
        if (!tt_peek_guest_wstr(pszCmdLine, cmd, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    }
    tt::SysvScopedLock lk(g_wu_lock);
    g_wu_state.service_state = 4u;
    return S_OK;
}

static WINAPI HRESULT tt_WUCheckForUpdatesAtShutdown(BOOL *pfUpdatesAvailable)
{
    if (!pfUpdatesAvailable || !tt_mem_writable(pfUpdatesAvailable, sizeof(BOOL))) return E_POINTER;
    bool avail = false;
    { tt::ScopedLock lk(g_wu_lock); avail = g_wu_state.pending_shutdown_updates; }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfUpdatesAvailable), avail ? (uint32_t)TRUE : (uint32_t)FALSE) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_WUAutoUpdateAtShutdown(HWND hwndParent, DWORD dwFlags)
{
    (void)hwndParent;
    if (dwFlags & ~0xFFFFu) return E_INVALIDARG;
    tt::ScopedLock lk(g_wu_lock);
    g_wu_state.pending_shutdown_updates = false;
    return S_OK;
}

static WINAPI DWORD tt_GeneralizeForImaging(void)
{
    tt::ScopedLock lk(g_wu_lock);
    g_wu_state.generalized = true;
    g_wu_state.pending_shutdown_updates = false;
    return 0; /* ERROR_SUCCESS */
}

static WINAPI HRESULT tt_GetEngineStatusInfo(DWORD *pdwStatusInfo)
{
    if (!pdwStatusInfo || !tt_mem_writable(pdwStatusInfo, sizeof(DWORD))) return E_POINTER;
    DWORD st = 0;
    { tt::ScopedLock lk(g_wu_lock); st = g_wu_state.service_state; }
    return tt::com_poke_u32_ms(pdwStatusInfo, st) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_RegisterServiceVersion(DWORD dwMajor, DWORD dwMinor)
{
    if (dwMajor == 0) return E_INVALIDARG;
    tt::ScopedLock lk(g_wu_lock);
    g_wu_state.registered_ver_major = dwMajor;
    g_wu_state.registered_ver_minor = dwMinor;
    return S_OK;
}

static WINAPI DWORD tt_wuaueng_ServiceHandler(DWORD dwControl, DWORD dwEventType, void *lpEventData, void *lpContext)
{
    (void)dwEventType; (void)lpEventData; (void)lpContext;
    tt::ScopedLock lk(g_wu_lock);
    g_wu_state.last_control = dwControl;
    if (dwControl == 1u /* SERVICE_CONTROL_STOP */ || dwControl == 5u /* SERVICE_CONTROL_SHUTDOWN */)
        g_wu_state.service_state = 1u;
    else if (dwControl == 2u /* SERVICE_CONTROL_PAUSE */)
        g_wu_state.service_state = 7u;
    else if (dwControl == 3u /* SERVICE_CONTROL_CONTINUE */)
        g_wu_state.service_state = 4u;
    return 0;
}

static WINAPI void tt_wuaueng_ServiceMain(DWORD dwArgc, WCHAR **lpszArgv)
{
    if (dwArgc && (!lpszArgv || !tt_mem_readable(lpszArgv, sizeof(WCHAR *)))) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    tt::ScopedLock lk(g_wu_lock);
    g_wu_state.service_state = 4u;
    tt_set_last_error(0);
}

static WINAPI void tt_WUServiceMain(DWORD dwArgc, WCHAR **lpszArgv)
{
    tt_wuaueng_ServiceMain(dwArgc, lpszArgv);
}

static WINAPI HRESULT tt_wuaueng_DllInstall(BOOL bInstall, const WCHAR *pszCmdLine)
{
    std::u16string cmd;
    if (pszCmdLine && !read_guest_wstr(pszCmdLine, &cmd, 1024u)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wu_lock);
    g_wu_state.service_state = bInstall ? 4u : 1u;
    return S_OK;
}
static WINAPI BOOL tt_wuaueng_DllMain(HMODULE h, DWORD r, void *res) { (void)h; (void)r; (void)res; return TRUE; }
static WINAPI HRESULT tt_wuaueng_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_wuaueng_DllUnregisterServer(void) { return S_OK; }

/* ==================================================================
 * 7. dxtrans.dll (7 exports + 4 plumbing): DirectX Transforms
 * ================================================================== */

struct DXSample {
    BYTE Blue;
    BYTE Green;
    BYTE Red;
    BYTE Alpha;
};
static_assert(sizeof(DXSample) == 4);

struct DXDitherDesc {
    DXSample *pSamples;
    ULONG     cSamples;
    ULONG     x;
    ULONG     y;
    DWORD     DestSurfaceFmt;
};

struct DXLiMapInfo {
    float          IndexFrac;
    unsigned short Index;
    BYTE           Weight;
    BYTE           Pad;
};

static inline BYTE dx_over_chan(BYTE src, BYTE dst, unsigned inv_a)
{
    unsigned v = (unsigned)src + ((unsigned)dst * inv_a + 127u) / 255u;
    return v > 255u ? 255u : (BYTE)v;
}

static inline DXSample dx_over_px(DXSample s, DXSample d)
{
    if (s.Alpha == 255u) return s;
    if (s.Alpha == 0u) return d;
    unsigned inv = 255u - s.Alpha;
    return {
        dx_over_chan(s.Blue,  d.Blue,  inv),
        dx_over_chan(s.Green, d.Green, inv),
        dx_over_chan(s.Red,   d.Red,   inv),
        dx_over_chan(s.Alpha, d.Alpha, inv)
    };
}

static inline DXSample dx_u32_to_px(uint32_t v)
{
    DXSample s;
    memcpy(&s, &v, sizeof(s));
    return s;
}

static inline uint32_t dx_px_to_u32(DXSample s)
{
    uint32_t v = 0;
    memcpy(&v, &s, sizeof(v));
    return v;
}

static WINAPI void tt_DXConstOverArray(DXSample *pDest, const DXSample *pVal, ULONG nCount)
{
    if (!pDest || !pVal || !nCount) return;
    uint32_t val_raw = 0;
    if (!tt_peek_u32(pVal, &val_raw)) return;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)nCount, sizeof(DXSample), &bytes) ||
        !tt_mem_readable(pDest, bytes) || !tt_mem_writable(pDest, bytes))
        return;
    DXSample val = dx_u32_to_px(val_raw);
    if (val.Alpha == 0u) return;
    for (ULONG i = 0; i < nCount; i++) {
        uint32_t d_raw = 0;
        if (!tt_peek_u32(pDest + i, &d_raw)) return;
        DXSample r = dx_over_px(val, dx_u32_to_px(d_raw));
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pDest + i), dx_px_to_u32(r))) return;
    }
}

static WINAPI void tt_DXConstUnderArray(DXSample *pDest, const DXSample *pVal, ULONG nCount)
{
    if (!pDest || !pVal || !nCount) return;
    uint32_t val_raw = 0;
    if (!tt_peek_u32(pVal, &val_raw)) return;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)nCount, sizeof(DXSample), &bytes) ||
        !tt_mem_readable(pDest, bytes) || !tt_mem_writable(pDest, bytes))
        return;
    DXSample val = dx_u32_to_px(val_raw);
    for (ULONG i = 0; i < nCount; i++) {
        uint32_t d_raw = 0;
        if (!tt_peek_u32(pDest + i, &d_raw)) return;
        DXSample r = dx_over_px(dx_u32_to_px(d_raw), val);
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pDest + i), dx_px_to_u32(r))) return;
    }
}

static WINAPI void tt_DXOverArray(DXSample *pDest, const DXSample *pSrc, ULONG nCount)
{
    if (!pDest || !pSrc || !nCount) return;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)nCount, sizeof(DXSample), &bytes) ||
        !tt_mem_readable(pSrc, bytes) || !tt_mem_readable(pDest, bytes) || !tt_mem_writable(pDest, bytes))
        return;
    for (ULONG i = 0; i < nCount; i++) {
        uint32_t s_raw = 0, d_raw = 0;
        if (!tt_peek_u32(pSrc + i, &s_raw) || !tt_peek_u32(pDest + i, &d_raw)) return;
        DXSample r = dx_over_px(dx_u32_to_px(s_raw), dx_u32_to_px(d_raw));
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pDest + i), dx_px_to_u32(r))) return;
    }
}

static WINAPI void tt_DXOverArrayMMX(DXSample *pDest, const DXSample *pSrc, ULONG nCount)
{
    tt_DXOverArray(pDest, pSrc, nCount);
}

static WINAPI void tt_DXDitherArray(const DXDitherDesc *pDesc)
{
    DXDitherDesc desc{};
    if (!pDesc || !tt_peek_copy(&desc, pDesc, sizeof(desc))) return;
    if (!desc.pSamples || !desc.cSamples) return;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)desc.cSamples, sizeof(DXSample), &bytes) ||
        !tt_mem_readable(desc.pSamples, bytes) || !tt_mem_writable(desc.pSamples, bytes))
        return;

    DWORD fmt_id = desc.DestSurfaceFmt & 0xFFu;
    /* Win11 26100: DXDitherArray only dithers lower-bit-depth target formats (RGB555/RGB565/RGB8/ARGB4444/ARGB1555). */
    if (fmt_id < 5u || fmt_id > 9u) return;

    /* 4x4 Bayer ordered dither matrix (0..15) */
    static const BYTE kBayer[4][4] = {
        {  0,  8,  2, 10 },
        { 12,  4, 14,  6 },
        {  3, 11,  1,  9 },
        { 15,  7, 13,  5 }
    };
    const BYTE *row = kBayer[desc.y & 3u];
    int rb_shift = (fmt_id == 8u) ? 4 : 3;
    int g_shift  = (fmt_id == 6u) ? 2 : rb_shift;
    auto clamp_q = [](int v, int shift) -> BYTE {
        if (v < 0) v = 0;
        if (v > 255) v = 255;
        return (BYTE)(v & ~((1 << shift) - 1));
    };
    for (ULONG i = 0; i < desc.cSamples; i++) {
        uint32_t s_raw = 0;
        if (!tt_peek_u32(desc.pSamples + i, &s_raw)) return;
        DXSample s = dx_u32_to_px(s_raw);
        int t = (int)row[(desc.x + i) & 3u] - 8;
        s.Red   = clamp_q((int)s.Red   + (t >> 1), rb_shift);
        s.Green = clamp_q((int)s.Green + (t >> (g_shift == 2 ? 2 : 1)), g_shift);
        s.Blue  = clamp_q((int)s.Blue  + (t >> 1), rb_shift);
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(desc.pSamples + i), dx_px_to_u32(s))) return;
    }
}

static WINAPI void tt_DXLinearInterpolateArray(const DXSample *pSrc, DXLiMapInfo *pInfo, DXSample *pDest, ULONG nCount)
{
    if (!pSrc || !pInfo || !pDest || !nCount) return;
    size_t dst_bytes = 0, info_bytes = 0;
    if (!tt::checked_mul((size_t)nCount, sizeof(DXSample), &dst_bytes) ||
        !tt::checked_mul((size_t)nCount, sizeof(DXLiMapInfo), &info_bytes) ||
        !tt_mem_writable(pDest, dst_bytes) || !tt_mem_readable(pInfo, info_bytes))
        return;

    /* Snapshot pInfo once to eliminate TOCTOU between bounds check and interpolation */
    std::unique_ptr<DXLiMapInfo[]> info_copy(new (std::nothrow) DXLiMapInfo[nCount]);
    if (!info_copy || !tt_peek_copy(info_copy.get(), pInfo, info_bytes)) return;

    ULONG max_idx = 0;
    for (ULONG i = 0; i < nCount; i++) {
        ULONG base_idx = (ULONG)info_copy[i].Index;
        if (i + 1u < nCount && base_idx == UINT32_MAX) return;
        ULONG idx = base_idx + (i + 1u < nCount ? 1u : 0u);
        if (idx > max_idx) max_idx = idx;
    }
    if (max_idx == UINT32_MAX) return;
    size_t src_bytes = 0;
    if (!tt::checked_mul((size_t)max_idx + 1u, sizeof(DXSample), &src_bytes) ||
        !tt_mem_readable(pSrc, src_bytes))
        return;

    for (ULONG i = 0; i + 1u < nCount; i++) {
        const DXLiMapInfo &mi = info_copy[i];
        uint32_t a_raw = 0, b_raw = 0;
        if (!tt_peek_u32(pSrc + mi.Index, &a_raw) || !tt_peek_u32(pSrc + mi.Index + 1u, &b_raw)) return;
        DXSample a = dx_u32_to_px(a_raw);
        DXSample b = dx_u32_to_px(b_raw);
        unsigned w = mi.Weight;
        unsigned iw = 255u - w;
        DXSample r{
            (BYTE)(((unsigned)a.Blue  * w + (unsigned)b.Blue  * iw + 127u) / 255u),
            (BYTE)(((unsigned)a.Green * w + (unsigned)b.Green * iw + 127u) / 255u),
            (BYTE)(((unsigned)a.Red   * w + (unsigned)b.Red   * iw + 127u) / 255u),
            (BYTE)(((unsigned)a.Alpha * w + (unsigned)b.Alpha * iw + 127u) / 255u)
        };
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pDest + i), dx_px_to_u32(r))) return;
    }
    /* Final sample copies pSrc[Index] directly without reading pSrc[Index + 1] (matches Win11 26100). */
    uint32_t last_raw = 0;
    if (!tt_peek_u32(pSrc + info_copy[nCount - 1u].Index, &last_raw)) return;
    (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pDest + nCount - 1u), last_raw);
}

TT_GUID(CLSID_DXTransformFactory_, 0xD1FE6762, 0xFC48, 0x11D0, 0x88, 0x3A, 0x3C, 0x8B, 0x00, 0xC1, 0x00, 0x00);

static std::atomic<int32_t> g_dxt_objects{ 0 };
static std::atomic<int32_t> g_dxt_locks{ 0 };

struct IDXTransClassFactory_ : IUnknown {
    virtual HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

class DXTransClassFactory final : public tt::Com<DXTransClassFactory, IDXTransClassFactory_> {
public:
    DXTransClassFactory() { g_dxt_objects.fetch_add(1, std::memory_order_relaxed); }
    ~DXTransClassFactory() { g_dxt_objects.fetch_sub(1, std::memory_order_relaxed); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IClassFactory });
    }
    HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        (void)iid;
        if (outer) return CLASS_E_NOAGGREGATION;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI LockServer(BOOL lock) override
    {
        if (lock) {
            g_dxt_locks.fetch_add(1, std::memory_order_relaxed);
        } else {
            int32_t c = g_dxt_locks.load(std::memory_order_relaxed);
            while (c > 0 && !g_dxt_locks.compare_exchange_weak(c, c - 1, std::memory_order_relaxed)) {}
        }
        return S_OK;
    }
};

static WINAPI HRESULT tt_dxtrans_DllEnumClassObjects(ULONG i, GUID *pclsid, IUnknown **ppUnk)
{
    if (!pclsid || !tt_mem_writable(pclsid, sizeof(GUID)) ||
        !ppUnk || !tt_mem_writable(ppUnk, sizeof(void *)))
        return E_POINTER;
    if (!tt_poke_zero(pclsid, sizeof(GUID)) || !tt::com_clear(ppUnk))
        return E_POINTER;
    if (i == 0u) {
        auto *cf = new (std::nothrow) DXTransClassFactory();
        if (!cf) return E_OUTOFMEMORY;
        if (!tt_poke_copy(pclsid, &CLSID_DXTransformFactory_, sizeof(GUID)) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppUnk), static_cast<IUnknown *>(cf))) {
            (void)tt_poke_zero(pclsid, sizeof(GUID));
            cf->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    return S_FALSE;
}

static WINAPI HRESULT tt_dxtrans_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    if (!tt::com_clear(o)) return E_POINTER;
    GUID cg{}, ig{};
    if (!tt_probe_read_guid(c, &cg) || !tt_probe_read_guid(i, &ig))
        return E_INVALIDARG;
    if (cg == CLSID_DXTransformFactory_) {
        auto *cf = new (std::nothrow) DXTransClassFactory();
        if (!cf) return E_OUTOFMEMORY;
        HRESULT hr = cf->QueryInterface(ig, o);
        cf->Release();
        return hr;
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}
static WINAPI HRESULT tt_dxtrans_DllCanUnloadNow(void)
{
    return g_dxt_objects.load(std::memory_order_relaxed) == 0 &&
           g_dxt_locks.load(std::memory_order_relaxed) == 0 ? S_OK : S_FALSE;
}
static WINAPI HRESULT tt_dxtrans_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_dxtrans_DllUnregisterServer(void) { return S_OK; }

/* ==================================================================
 * 8. wlanui.dll (5 exports + 1 plumbing): WLAN Profile UI Helpers
 * ================================================================== */

static pthread_mutex_t g_wlanui_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<void *, size_t> g_wlanui_allocs;

static WINAPI DWORD tt_WlanUIEditProfile(DWORD dwClientVersion, const WCHAR *wstrProfileName,
                                         const GUID *pInterfaceGuid, HWND hWnd, DWORD wlStartPage,
                                         void *pReserved, DWORD *pWlanReasonCode)
{
    (void)hWnd;
    if (pWlanReasonCode && !tt::com_poke_u32_ms(pWlanReasonCode, 0u)) return ERROR_INVALID_PARAM_;
    if (dwClientVersion == 0 || pReserved != nullptr) return ERROR_INVALID_PARAM_;
    if (wlStartPage > 2u) return ERROR_INVALID_PARAM_;
    std::u16string pname;
    if (!read_guest_wstr(wstrProfileName, &pname, 256u) || pname.empty())
        return ERROR_INVALID_PARAM_;
    if (!pInterfaceGuid || !tt_mem_readable(pInterfaceGuid, sizeof(GUID)))
        return ERROR_INVALID_PARAM_;
    /* Non-blocking: no wireless interface matches in headless/virtual environment */
    return ERROR_NOT_FOUND_;
}

static WINAPI void tt_WLFreeProfile(void *pProfile)
{
    if (!pProfile) return;
    bool owned = false;
    {
        tt::SysvScopedLock lk(g_wlanui_lock);
        auto it = g_wlanui_allocs.find(pProfile);
        if (it != g_wlanui_allocs.end()) {
            g_wlanui_allocs.erase(it);
            owned = true;
        }
    }
    if (owned) tt_CoTaskMemFree(pProfile);
}

static WINAPI void tt_WLFreeProfileXml(WCHAR *pwszProfileXml)
{
    tt_WLFreeProfile(pwszProfileXml);
}

/* Matches Windows wlanui.dll stdcall @32 (8 DWORDs/ptrs on i386) */
static WINAPI HRESULT tt_WLInvokeProfileUI(HWND hwndParent, const GUID *pInterfaceGuid,
                                           const WCHAR *pwszProfileName, DWORD dwStartPage,
                                           DWORD dwFlags, void *pReserved1, void *pReserved2,
                                           DWORD *pdwReasonCode)
{
    (void)hwndParent; (void)dwFlags; (void)pReserved1; (void)pReserved2;
    if (!pInterfaceGuid || !tt_mem_readable(pInterfaceGuid, sizeof(GUID))) {
        raise_av(0, (ULONG_PTR)pInterfaceGuid);
        return E_INVALIDARG;
    }
    if (pdwReasonCode && !tt::com_poke_u32_ms(pdwReasonCode, 0u)) return E_POINTER;
    if (dwStartPage > 2u) return E_INVALIDARG;
    std::u16string pname;
    if (!read_guest_wstr(pwszProfileName, &pname, 256u) || pname.empty()) return E_INVALIDARG;
    return (HRESULT)(0x80070000u | ERROR_CANCELLED_);
}

/* Matches Windows wlanui.dll stdcall @40 (10 DWORDs/ptrs on i386) */
static WINAPI HRESULT tt_WLInvokeProfileUIFromXMLFile(HWND hwndParent, const WCHAR *pwszXmlFile,
                                                      DWORD dwStartPage, DWORD dwFlags,
                                                      const GUID *pInterfaceGuid, void *pReserved1,
                                                      void *pReserved2, void *pReserved3,
                                                      WCHAR **ppwszOutXml, DWORD *pdwReasonCode)
{
    (void)hwndParent; (void)dwStartPage; (void)dwFlags;
    (void)pReserved1; (void)pReserved2; (void)pReserved3;
    if (pdwReasonCode && !tt_mem_writable(pdwReasonCode, sizeof(DWORD))) return E_POINTER;
    if (ppwszOutXml && !tt_mem_writable(ppwszOutXml, sizeof(WCHAR *))) return E_POINTER;
    if (pdwReasonCode && !tt::com_poke_u32_ms(pdwReasonCode, 0u)) return E_POINTER;
    if (ppwszOutXml && !tt::com_clear(ppwszOutXml)) return E_POINTER;
    std::u16string file;
    if (!read_guest_wstr(pwszXmlFile, &file, 1024u) || file.empty()) return (HRESULT)ERROR_OUTOFMEMORY_;
    if (pInterfaceGuid && !tt_mem_readable(pInterfaceGuid, sizeof(GUID))) return (HRESULT)ERROR_OUTOFMEMORY_;
    if (ppwszOutXml) {
        std::u16string xml = u"<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>" +
                             file + u"</name></WLANProfile>";
        WCHAR *buf = alloc_co_u16(xml);
        if (!buf) return E_OUTOFMEMORY;
        bool tracked = false;
        {
            tt::SysvScopedLock lk(g_wlanui_lock);
            if (tt::try_hash_insert_probe(g_wlanui_allocs)) {
                g_wlanui_allocs.emplace(buf, (xml.size() + 1u) * sizeof(WCHAR));
                tracked = true;
            }
        }
        if (!tracked) {
            tt_CoTaskMemFree(buf);
            return E_OUTOFMEMORY;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppwszOutXml), buf)) {
            bool owned = false;
            {
                tt::SysvScopedLock lk(g_wlanui_lock);
                owned = g_wlanui_allocs.erase(buf) != 0;
            }
            if (owned) tt_CoTaskMemFree(buf);
            return E_POINTER;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_wlanui_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    return dll_get_class_object_list(nullptr, 0, c, i, o);
}

/* ==================================================================
 * 9. dsquery.dll (3 exports + 5 plumbing + CLSID_CommonQuery)
 * ================================================================== */

TT_GUID(CLSID_CommonQuery_, 0x83BC5EC0, 0x6F2A, 0x11D0, 0xA1, 0xC4, 0x00, 0xAA, 0x00, 0xC1, 0x6E, 0x65);
TT_GUID(IID_ICommonQuery_,  0xAB50DEC0, 0x6F1D, 0x11D0, 0xA1, 0xC4, 0x00, 0xAA, 0x00, 0xC1, 0x6E, 0x65);

struct OpenQueryWindowStruct {
    DWORD cbStruct;
    DWORD dwFlags;
    GUID  clsidHandler;
    void *pHandlerParameters;
    GUID  clsidDefaultForm;
    void *pPersistQuery;
    void *pFormParameters;
};

struct ICommonQuery_ : IUnknown {
    virtual HRESULT WINAPI OpenQueryWindow(HWND hwndParent, OpenQueryWindowStruct *pQueryWnd, void **ppDataObject) = 0;
};

class CommonQueryImpl final : public tt::Com<CommonQueryImpl, ICommonQuery_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ICommonQuery_ });
    }
    HRESULT WINAPI OpenQueryWindow(HWND hwndParent, OpenQueryWindowStruct *pQueryWnd, void **ppDataObject) override
    {
        (void)hwndParent;
        if (ppDataObject && !tt::com_clear(ppDataObject)) return E_POINTER;
        OpenQueryWindowStruct oqw{};
        if (!pQueryWnd || !tt_peek_copy(&oqw, pQueryWnd, sizeof(oqw)))
            return E_INVALIDARG;
        if (oqw.cbStruct < sizeof(OpenQueryWindowStruct)) return S_OK; /* Win11 26100 dsquery */
        /* Non-blocking dialog dismissal: S_FALSE indicates user cancelled / no selection */
        return S_FALSE;
    }
};

static HRESULT create_common_query(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *obj = new (std::nothrow) CommonQueryImpl();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

TT_COM_CLASS(CommonQuery, CLSID_CommonQuery_, create_common_query)

static std::atomic<uint32_t> g_dsq_opened_count{ 0 };

static WINAPI void tt_OpenQueryWindow(HWND hwnd, HINSTANCE hinst, const char *lpszCmdLine, int nCmdShow)
{
    (void)hwnd; (void)hinst; (void)nCmdShow;
    std::string cmd;
    if (lpszCmdLine && !read_guest_astr(lpszCmdLine, &cmd, 4096u)) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    g_dsq_opened_count.fetch_add(1u, std::memory_order_relaxed);
    tt_set_last_error(0);
}

static WINAPI void tt_OpenSavedDsQuery(HWND hwnd, HINSTANCE hinst, const char *lpszCmdLine, int nCmdShow)
{
    (void)hwnd; (void)hinst; (void)nCmdShow;
    std::string path;
    if (!lpszCmdLine || !read_guest_astr(lpszCmdLine, &path, 1024u) || path.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    g_dsq_opened_count.fetch_add(1u, std::memory_order_relaxed);
    tt_set_last_error(ERROR_FILE_NOT_FOUND_);
}

static WINAPI void tt_OpenSavedDsQueryW(HWND hwnd, HINSTANCE hinst, const WCHAR *lpszCmdLine, int nCmdShow)
{
    (void)hwnd; (void)hinst; (void)nCmdShow;
    std::u16string path;
    if (!lpszCmdLine || !read_guest_wstr(lpszCmdLine, &path, 1024u) || path.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAM_);
        return;
    }
    g_dsq_opened_count.fetch_add(1u, std::memory_order_relaxed);
    tt_set_last_error(ERROR_FILE_NOT_FOUND_);
}

static WINAPI HRESULT tt_dsquery_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    if (!tt::com_clear(o)) return E_POINTER;
    GUID cg{}, ig{};
    if (!tt_probe_read_guid(c, &cg) || !tt_probe_read_guid(i, &ig))
        return E_INVALIDARG;
    if (cg == CLSID_CommonQuery_ && (ig == IID_IClassFactory || ig == IID_IUnknown))
        return tt_com_builtin_class_object(cg, ig, o);
    return CLASS_E_CLASSNOTAVAILABLE_;
}
static WINAPI HRESULT tt_dsquery_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_dsquery_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_dsquery_DllUnregisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_dsquery_DllInstall(BOOL bInstall, const WCHAR *pszCmdLine)
{
    (void)bInstall;
    std::u16string cmd;
    if (pszCmdLine && !read_guest_wstr(pszCmdLine, &cmd, 1024u)) return E_INVALIDARG;
    return S_OK;
}

/* ==================================================================
 * 10. sas.dll (1 export): SendSAS
 * ================================================================== */

static std::atomic<uint64_t> g_sas_user_count{ 0 };
static std::atomic<uint64_t> g_sas_service_count{ 0 };

static WINAPI void tt_SendSAS(BOOL AsUser)
{
    /* Record the SAS request and set last error cleanly per SoftwareSASGeneration semantics. */
    if (AsUser) {
        g_sas_user_count.fetch_add(1u, std::memory_order_relaxed);
    } else {
        g_sas_service_count.fetch_add(1u, std::memory_order_relaxed);
    }
    tt_set_last_error(0);
}

/* ==================================================================
 * 11. wpc.dll (1 export + 4 plumbing + CLSID_WindowsParentalControls)
 * ================================================================== */

TT_GUID(CLSID_WindowsParentalControls_,   0xE77CC89B, 0x7401, 0x4C04, 0x8C, 0xED, 0x14, 0x9D, 0xB3, 0x5A, 0xDD, 0x04);
TT_GUID(IID_IWindowsParentalControlsCore_,0x4FF40A0F, 0x3F3B, 0x4D7C, 0xA4, 0x1B, 0x4F, 0x39, 0xD7, 0xB4, 0x4D, 0x05);
TT_GUID(IID_IWindowsParentalControls_,    0x28B4D88B, 0xE072, 0x49E6, 0x80, 0x4D, 0x26, 0xED, 0xBE, 0x21, 0xA7, 0xB9);
TT_GUID(IID_IWPCSettings_,                0x8FDF6CA1, 0x0189, 0x47E4, 0xB6, 0x70, 0x1A, 0x8A, 0x46, 0x36, 0xE3, 0x40);
TT_GUID(IID_IWPCGamesSettings_,           0x95E87780, 0xE158, 0x489E, 0xB4, 0x52, 0xBB, 0xB8, 0x50, 0x79, 0x07, 0x15);
TT_GUID(IID_IWPCWebSettings_,             0xFFCCBDB8, 0x0992, 0x4C30, 0xB0, 0xF1, 0x1C, 0xBB, 0x09, 0xC2, 0x40, 0xAA);

struct WpcSystemTime {
    WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
};

struct IWPCSettings_ : IUnknown {
    virtual HRESULT WINAPI IsLoggingRequired(BOOL *pfRequired) = 0;
    virtual HRESULT WINAPI GetLastSettingsChangeTime(WpcSystemTime *pTime) = 0;
    virtual HRESULT WINAPI GetRestrictions(DWORD *pdwRestrictions) = 0;
};

struct IWPCGamesSettings_ : IWPCSettings_ {
    virtual HRESULT WINAPI IsBlocked(GUID guidAppID, DWORD *pdwReasons) = 0;
};

struct IWPCWebSettings_ : IWPCSettings_ {
    virtual HRESULT WINAPI GetSettings(DWORD *pdwSettings) = 0;
    virtual HRESULT WINAPI RequestURLOverride(HWND hWnd, const WCHAR *pcszURL, DWORD cURLs,
                                              const WCHAR **ppcszSubURLs, BOOL *pfChanged) = 0;
};

struct IWindowsParentalControlsCore_ : IUnknown {
    virtual HRESULT WINAPI GetVisibility(DWORD *peVisibility) = 0;
    virtual HRESULT WINAPI GetUserSettings(const WCHAR *pcszSID, IWPCSettings_ **ppSettings) = 0;
    virtual HRESULT WINAPI GetWebSettings(const WCHAR *pcszSID, IWPCWebSettings_ **ppSettings) = 0;
    virtual HRESULT WINAPI GetWebFilterInfo(GUID *pguidID, WCHAR **ppszName) = 0;
};

struct IWindowsParentalControls_ : IWindowsParentalControlsCore_ {
    virtual HRESULT WINAPI GetGamesSettings(const WCHAR *pcszSID, IWPCGamesSettings_ **ppSettings) = 0;
};

static pthread_mutex_t g_wpc_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<std::string, DWORD> g_wpc_user_restrictions;

static void wpc_fill_utc_time(WpcSystemTime *st)
{
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_utc{};
    gmtime_r(&ts.tv_sec, &tm_utc);
    st->wYear = (WORD)(tm_utc.tm_year + 1900);
    st->wMonth = (WORD)(tm_utc.tm_mon + 1);
    st->wDayOfWeek = (WORD)tm_utc.tm_wday;
    st->wDay = (WORD)tm_utc.tm_mday;
    st->wHour = (WORD)tm_utc.tm_hour;
    st->wMinute = (WORD)tm_utc.tm_min;
    st->wSecond = (WORD)tm_utc.tm_sec;
    st->wMilliseconds = (WORD)(ts.tv_nsec / 1000000L);
}

class WpcSettingsImpl final : public tt::Com<WpcSettingsImpl, IWPCSettings_> {
    std::string sid_;
public:
    explicit WpcSettingsImpl(std::string sid) : sid_(std::move(sid)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IWPCSettings_ });
    }
    HRESULT WINAPI IsLoggingRequired(BOOL *pfRequired) override
    {
        if (!pfRequired || !tt_mem_writable(pfRequired, sizeof(BOOL))) return E_POINTER;
        DWORD r = 0;
        {
            tt::SysvScopedLock lk(g_wpc_lock);
            auto it = g_wpc_user_restrictions.find(sid_);
            if (it != g_wpc_user_restrictions.end()) r = it->second;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfRequired), (r & 1u) ? (uint32_t)TRUE : (uint32_t)FALSE) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetLastSettingsChangeTime(WpcSystemTime *pTime) override
    {
        if (!pTime || !tt_mem_writable(pTime, sizeof(WpcSystemTime))) return E_POINTER;
        WpcSystemTime st{};
        wpc_fill_utc_time(&st);
        return tt_poke_copy(pTime, &st, sizeof(st)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetRestrictions(DWORD *pdwRestrictions) override
    {
        if (!pdwRestrictions || !tt_mem_writable(pdwRestrictions, sizeof(DWORD))) return E_POINTER;
        DWORD r = 0;
        {
            tt::SysvScopedLock lk(g_wpc_lock);
            auto it = g_wpc_user_restrictions.find(sid_);
            if (it != g_wpc_user_restrictions.end()) r = it->second;
        }
        return tt::com_poke_u32_ms(pdwRestrictions, r) ? S_OK : E_POINTER;
    }
};

class WpcGamesSettingsImpl final : public tt::Com<WpcGamesSettingsImpl, IWPCGamesSettings_> {
    std::string sid_;
public:
    explicit WpcGamesSettingsImpl(std::string sid) : sid_(std::move(sid)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IWPCSettings_, &IID_IWPCGamesSettings_ });
    }
    HRESULT WINAPI IsLoggingRequired(BOOL *pfRequired) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfRequired), (uint32_t)FALSE) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetLastSettingsChangeTime(WpcSystemTime *pTime) override
    {
        if (!pTime || !tt_mem_writable(pTime, sizeof(WpcSystemTime))) return E_POINTER;
        WpcSystemTime st{};
        wpc_fill_utc_time(&st);
        return tt_poke_copy(pTime, &st, sizeof(st)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetRestrictions(DWORD *pdwRestrictions) override
    {
        if (!pdwRestrictions || !tt_mem_writable(pdwRestrictions, sizeof(DWORD))) return E_POINTER;
        DWORD r = 0;
        {
            tt::SysvScopedLock lk(g_wpc_lock);
            auto it = g_wpc_user_restrictions.find(sid_);
            if (it != g_wpc_user_restrictions.end()) r = it->second;
        }
        return tt::com_poke_u32_ms(pdwRestrictions, r) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsBlocked(GUID guidAppID, DWORD *pdwReasons) override
    {
        (void)guidAppID;
        if (!pdwReasons || !tt_mem_writable(pdwReasons, sizeof(DWORD))) return E_POINTER;
        DWORD r = 0;
        {
            tt::SysvScopedLock lk(g_wpc_lock);
            auto it = g_wpc_user_restrictions.find(sid_);
            if (it != g_wpc_user_restrictions.end()) r = it->second;
        }
        return tt::com_poke_u32_ms(pdwReasons, (r & 0x08u) ? 1u : 0u) ? S_OK : E_POINTER;
    }
};

class WpcWebSettingsImpl final : public tt::Com<WpcWebSettingsImpl, IWPCWebSettings_> {
    std::string sid_;
public:
    explicit WpcWebSettingsImpl(std::string sid) : sid_(std::move(sid)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IWPCSettings_, &IID_IWPCWebSettings_ });
    }
    HRESULT WINAPI IsLoggingRequired(BOOL *pfRequired) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfRequired), (uint32_t)FALSE) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetLastSettingsChangeTime(WpcSystemTime *pTime) override
    {
        if (!pTime || !tt_mem_writable(pTime, sizeof(WpcSystemTime))) return E_POINTER;
        WpcSystemTime st{};
        wpc_fill_utc_time(&st);
        return tt_poke_copy(pTime, &st, sizeof(st)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetRestrictions(DWORD *pdwRestrictions) override
    {
        if (!pdwRestrictions || !tt_mem_writable(pdwRestrictions, sizeof(DWORD))) return E_POINTER;
        DWORD r = 0;
        {
            tt::SysvScopedLock lk(g_wpc_lock);
            auto it = g_wpc_user_restrictions.find(sid_);
            if (it != g_wpc_user_restrictions.end()) r = it->second;
        }
        return tt::com_poke_u32_ms(pdwRestrictions, r) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetSettings(DWORD *pdwSettings) override
    {
        return tt::com_poke_u32_ms(pdwSettings, 0u /* WPCFLAG_WEB_SETTING_NOTBLOCKED */) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI RequestURLOverride(HWND hWnd, const WCHAR *pcszURL, DWORD cURLs,
                                      const WCHAR **ppcszSubURLs, BOOL *pfChanged) override
    {
        (void)hWnd;
        if (pfChanged && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfChanged), (uint32_t)FALSE))
            return E_POINTER;
        std::u16string url;
        if (!read_guest_wstr(pcszURL, &url, 2048u) || url.empty()) return E_INVALIDARG;
        if (cURLs) {
            size_t bytes = 0;
            if (!ppcszSubURLs || !tt::checked_mul((size_t)cURLs, sizeof(WCHAR *), &bytes) ||
                !tt_mem_readable(ppcszSubURLs, bytes))
                return E_INVALIDARG;
        }
        return S_OK;
    }
};

class WindowsParentalControlsImpl final : public tt::Com<WindowsParentalControlsImpl, IWindowsParentalControls_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IWindowsParentalControlsCore_, &IID_IWindowsParentalControls_ });
    }
    HRESULT WINAPI GetVisibility(DWORD *peVisibility) override
    {
        return tt::com_poke_u32_ms(peVisibility, 0u /* WPCFLAG_WPC_VISIBLE */) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetUserSettings(const WCHAR *pcszSID, IWPCSettings_ **ppSettings) override
    {
        if (!tt::com_clear(ppSettings)) return E_POINTER;
        std::string sid;
        if (pcszSID) {
            std::u16string w;
            if (!read_guest_wstr(pcszSID, &w, 256u)) return E_INVALIDARG;
            sid = tt_u16_to_ascii(w);
        }
        return tt::com_publish_owned(ppSettings, new (std::nothrow) WpcSettingsImpl(std::move(sid)));
    }
    HRESULT WINAPI GetWebSettings(const WCHAR *pcszSID, IWPCWebSettings_ **ppSettings) override
    {
        if (!tt::com_clear(ppSettings)) return E_POINTER;
        std::string sid;
        if (pcszSID) {
            std::u16string w;
            if (!read_guest_wstr(pcszSID, &w, 256u)) return E_INVALIDARG;
            sid = tt_u16_to_ascii(w);
        }
        return tt::com_publish_owned(ppSettings, new (std::nothrow) WpcWebSettingsImpl(std::move(sid)));
    }
    HRESULT WINAPI GetWebFilterInfo(GUID *pguidID, WCHAR **ppszName) override
    {
        if (!pguidID || !tt_mem_writable(pguidID, sizeof(GUID))) return E_POINTER;
        if (ppszName && !tt_mem_writable(ppszName, sizeof(WCHAR *))) return E_POINTER;
        if (ppszName && !tt_poke_zero(ppszName, sizeof(*ppszName))) return E_POINTER;
        if (!tt_poke_zero(pguidID, sizeof(GUID))) return E_POINTER;
        if (ppszName) {
            WCHAR *nm = alloc_co_u16(u"Windows Parental Controls");
            if (!nm) return E_OUTOFMEMORY;
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszName), nm)) {
                tt_CoTaskMemFree(nm);
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetGamesSettings(const WCHAR *pcszSID, IWPCGamesSettings_ **ppSettings) override
    {
        if (!tt::com_clear(ppSettings)) return E_POINTER;
        std::string sid;
        if (pcszSID) {
            std::u16string w;
            if (!read_guest_wstr(pcszSID, &w, 256u)) return E_INVALIDARG;
            sid = tt_u16_to_ascii(w);
        }
        return tt::com_publish_owned(ppSettings, new (std::nothrow) WpcGamesSettingsImpl(std::move(sid)));
    }
};

static HRESULT create_wpc(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *obj = new (std::nothrow) WindowsParentalControlsImpl();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

TT_COM_CLASS(WindowsParentalControls, CLSID_WindowsParentalControls_, create_wpc)

static WINAPI HRESULT tt_ApplyParentalControlsW(const WCHAR *pcszUserSid, DWORD dwFlags)
{
    std::u16string sid;
    if (pcszUserSid && !read_guest_wstr(pcszUserSid, &sid, 256u)) return E_INVALIDARG;
    std::string key = tt_u16_to_ascii(sid);
    tt::SysvScopedLock lk(g_wpc_lock);
    auto it = g_wpc_user_restrictions.find(key);
    if (it != g_wpc_user_restrictions.end()) {
        it->second = dwFlags;
    } else {
        if (!tt::try_hash_insert_probe(g_wpc_user_restrictions)) return E_OUTOFMEMORY;
        g_wpc_user_restrictions.emplace(std::move(key), dwFlags);
    }
    return S_OK;
}

static WINAPI HRESULT tt_wpc_DllGetClassObject(const GUID *c, const GUID *i, void **o)
{
    static const GUID *const kList[] = { &CLSID_WindowsParentalControls_ };
    return dll_get_class_object_list(kList, 1, c, i, o);
}
static WINAPI HRESULT tt_wpc_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_wpc_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_wpc_DllUnregisterServer(void) { return S_OK; }

} // namespace tt_p3_nobuiltin_b

/* ================================================================== Export Tables */

using namespace tt_p3_nobuiltin_b;

#define SC_COMMON_EXPORTS \
    { "CPCreateHash",      (void *)tt_sc_CPCreateHash }, \
    { "CPDecrypt",         (void *)tt_sc_CPDecrypt }, \
    { "CPDeriveKey",       (void *)tt_sc_CPDeriveKey }, \
    { "CPDestroyHash",     (void *)tt_sc_CPDestroyHash }, \
    { "CPDestroyKey",      (void *)tt_sc_CPDestroyKey }, \
    { "CPEncrypt",         (void *)tt_sc_CPEncrypt }, \
    { "CPExportKey",       (void *)tt_sc_CPExportKey }, \
    { "CPGenKey",          (void *)tt_sc_CPGenKey }, \
    { "CPGenRandom",       (void *)tt_sc_CPGenRandom }, \
    { "CPGetHashParam",    (void *)tt_sc_CPGetHashParam }, \
    { "CPGetKeyParam",     (void *)tt_sc_CPGetKeyParam }, \
    { "CPGetProvParam",    (void *)tt_sc_CPGetProvParam }, \
    { "CPGetUserKey",      (void *)tt_sc_CPGetUserKey }, \
    { "CPHashData",        (void *)tt_sc_CPHashData }, \
    { "CPHashSessionKey",  (void *)tt_sc_CPHashSessionKey }, \
    { "CPImportKey",       (void *)tt_sc_CPImportKey }, \
    { "CPReleaseContext",  (void *)tt_sc_CPReleaseContext }, \
    { "CPSetHashParam",    (void *)tt_sc_CPSetHashParam }, \
    { "CPSetKeyParam",     (void *)tt_sc_CPSetKeyParam }, \
    { "CPSetProvParam",    (void *)tt_sc_CPSetProvParam }, \
    { "CPSignHash",        (void *)tt_sc_CPSignHash }, \
    { "CPVerifySignature", (void *)tt_sc_CPVerifySignature }

TT_EXPORTS("slbcsp", slbcsp_p3b,
    { "CPAcquireContext",    (void *)tt_slbcsp_CPAcquireContext },
    { "CPDuplicateHash",     (void *)tt_sc_CPDuplicateHash },
    { "CPDuplicateKey",      (void *)tt_sc_CPDuplicateKey },
    SC_COMMON_EXPORTS,
    { "DllRegisterServer",   (void *)tt_slbcsp_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_slbcsp_DllUnregisterServer })

TT_EXPORTS("sccbase", sccbase_p3b,
    { "CPAcquireContext",    (void *)tt_sccbase_CPAcquireContext },
    { "CPAcquireContextW",   (void *)tt_sccbase_CPAcquireContextW },
    SC_COMMON_EXPORTS,
    { "DllRegisterServer",   (void *)tt_sccbase_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_sccbase_DllUnregisterServer })

TT_EXPORTS("gpkcsp", gpkcsp_p3b,
    { "CPAcquireContext",    (void *)tt_gpkcsp_CPAcquireContext },
    SC_COMMON_EXPORTS,
    { "DllMain",             (void *)tt_gpkcsp_DllMain },
    { "DllRegisterServer",   (void *)tt_gpkcsp_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_gpkcsp_DllUnregisterServer })

TT_EXPORTS("netcfgx", netcfgx_p3b,
    { "DllCanUnloadNow",                   (void *)tt_netcfgx_DllCanUnloadNow },
    { "DllGetClassObject",                 (void *)tt_netcfgx_DllGetClassObject },
    { "DllRegisterServer",                 (void *)tt_netcfgx_DllRegisterServer },
    { "DllUnregisterServer",               (void *)tt_netcfgx_DllUnregisterServer },
    { "HrDiAddComponentToINetCfg",         (void *)tt_HrDiAddComponentToINetCfg },
    { "LanaCfgFromCommandArgs",            (void *)tt_LanaCfgFromCommandArgs },
    { "ModemClassCoInstaller",             (void *)tt_ModemClassCoInstaller },
    { "NetCfgDiagFromCommandArgs",         (void *)tt_NetCfgDiagFromCommandArgs },
    { "NetCfgDiagRepairRegistryBindings",  (void *)tt_NetCfgDiagRepairRegistryBindings },
    { "NetClassInstaller",                 (void *)tt_NetClassInstaller },
    { "NetPropPageProvider",               (void *)tt_NetPropPageProvider },
    { "RasAddBindings",                    (void *)tt_RasAddBindings },
    { "RasCountBindings",                  (void *)tt_RasCountBindings },
    { "RasRemoveBindings",                 (void *)tt_RasRemoveBindings },
    { "SvchostChangeSvchostGroup",         (void *)tt_SvchostChangeSvchostGroup },
    { "UpdateLanaConfigUsingAnswerfile",   (void *)tt_UpdateLanaConfigUsingAnswerfile })

TT_EXPORTS("pwrshplugin", pwrshplugin_p3b,
    { "GetCLRVersionForPSVersion",          (void *)tt_GetCLRVersionForPSVersion },
    { "PerformWSManPluginReportCompletion", (void *)tt_PerformWSManPluginReportCompletion },
    { "WSManPluginCommand",                 (void *)tt_WSManPluginCommand },
    { "WSManPluginConnect",                 (void *)tt_WSManPluginConnect },
    { "WSManPluginReceive",                 (void *)tt_WSManPluginReceive },
    { "WSManPluginReleaseCommandContext",   (void *)tt_WSManPluginReleaseCommandContext },
    { "WSManPluginReleaseShellContext",     (void *)tt_WSManPluginReleaseShellContext },
    { "WSManPluginSend",                    (void *)tt_WSManPluginSend },
    { "WSManPluginShell",                   (void *)tt_WSManPluginShell },
    { "WSManPluginShutdown",                (void *)tt_WSManPluginShutdown },
    { "WSManPluginSignal",                  (void *)tt_WSManPluginSignal },
    { "WSManPluginStartup",                 (void *)tt_WSManPluginStartup })

TT_EXPORTS("wuaueng", wuaueng_p3b,
    { "GetAUOptionsEx",               (void *)tt_GetAUOptionsEx },
    { "DSRunStoreAsComServer",        (void *)tt_DSRunStoreAsComServer },
    { "UHRunRemoteHandlerServer",     (void *)tt_UHRunRemoteHandlerServer },
    { "WUCheckForUpdatesAtShutdown",  (void *)tt_WUCheckForUpdatesAtShutdown },
    { "WUAutoUpdateAtShutdown",       (void *)tt_WUAutoUpdateAtShutdown },
    { "GeneralizeForImaging",         (void *)tt_GeneralizeForImaging },
    { "GetEngineStatusInfo",          (void *)tt_GetEngineStatusInfo },
    { "RegisterServiceVersion",       (void *)tt_RegisterServiceVersion },
    { "ServiceHandler",               (void *)tt_wuaueng_ServiceHandler },
    { "ServiceMain",                  (void *)tt_wuaueng_ServiceMain },
    { "WUServiceMain",                (void *)tt_WUServiceMain },
    { "DllInstall",                   (void *)tt_wuaueng_DllInstall },
    { "DllMain",                      (void *)tt_wuaueng_DllMain },
    { "DllRegisterServer",            (void *)tt_wuaueng_DllRegisterServer },
    { "DllUnregisterServer",          (void *)tt_wuaueng_DllUnregisterServer })

TT_EXPORTS("dxtrans", dxtrans_p3b,
#if TT_64
    { "?DXConstOverArray@@YAXPEAVDXPMSAMPLE@@AEBV1@K@Z",                      (void *)tt_DXConstOverArray },
    { "?DXConstUnderArray@@YAXPEAVDXPMSAMPLE@@AEBV1@K@Z",                     (void *)tt_DXConstUnderArray },
    { "?DXDitherArray@@YAXPEBUDXDITHERDESC@@@Z",                              (void *)tt_DXDitherArray },
    { "?DXLinearInterpolateArray@@YAXPEBVDXBASESAMPLE@@PEAUDXLIMAPINFO@@PEAV1@K@Z", (void *)tt_DXLinearInterpolateArray },
    { "?DXOverArray@@YAXPEAVDXPMSAMPLE@@PEBV1@K@Z",                           (void *)tt_DXOverArray },
    { "?DXOverArrayMMX@@YAXPEAVDXPMSAMPLE@@PEBV1@K@Z",                        (void *)tt_DXOverArrayMMX },
#else
    { "?DXConstOverArray@@YGXPAVDXPMSAMPLE@@ABV1@K@Z",                        (void *)tt_DXConstOverArray },
    { "?DXConstUnderArray@@YGXPAVDXPMSAMPLE@@ABV1@K@Z",                       (void *)tt_DXConstUnderArray },
    { "?DXDitherArray@@YGXPBUDXDITHERDESC@@@Z",                               (void *)tt_DXDitherArray },
    { "?DXLinearInterpolateArray@@YGXPBVDXBASESAMPLE@@PAUDXLIMAPINFO@@PAV1@K@Z", (void *)tt_DXLinearInterpolateArray },
    { "?DXOverArray@@YGXPAVDXPMSAMPLE@@PBV1@K@Z",                             (void *)tt_DXOverArray },
    { "?DXOverArrayMMX@@YGXPAVDXPMSAMPLE@@PBV1@K@Z",                          (void *)tt_DXOverArrayMMX },
#endif
    { "DllCanUnloadNow",     (void *)tt_dxtrans_DllCanUnloadNow },
    { "DllEnumClassObjects", (void *)tt_dxtrans_DllEnumClassObjects },
    { "DllGetClassObject",   (void *)tt_dxtrans_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_dxtrans_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dxtrans_DllUnregisterServer })

TT_EXPORTS("wlanui", wlanui_p3b,
    { "DllGetClassObject",            (void *)tt_wlanui_DllGetClassObject },
    { "WLFreeProfile",                (void *)tt_WLFreeProfile },
    { "WLFreeProfileXml",             (void *)tt_WLFreeProfileXml },
    { "WLInvokeProfileUI",            (void *)tt_WLInvokeProfileUI },
    { "WLInvokeProfileUIFromXMLFile", (void *)tt_WLInvokeProfileUIFromXMLFile },
    { "WlanUIEditProfile",            (void *)tt_WlanUIEditProfile })

TT_EXPORTS("dsquery", dsquery_p3b,
    { "DllCanUnloadNow",     (void *)tt_dsquery_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_dsquery_DllGetClassObject },
    { "DllInstall",          (void *)tt_dsquery_DllInstall },
    { "DllRegisterServer",   (void *)tt_dsquery_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dsquery_DllUnregisterServer },
    { "OpenQueryWindow",     (void *)tt_OpenQueryWindow },
    { "OpenSavedDsQuery",    (void *)tt_OpenSavedDsQuery },
    { "OpenSavedDsQueryW",   (void *)tt_OpenSavedDsQueryW })

TT_EXPORTS("sas", sas_p3b,
    { "SendSAS", (void *)tt_SendSAS })

TT_EXPORTS("wpc", wpc_p3b,
    { "ApplyParentalControlsW", (void *)tt_ApplyParentalControlsW },
    { "DllCanUnloadNow",        (void *)tt_wpc_DllCanUnloadNow },
    { "DllGetClassObject",      (void *)tt_wpc_DllGetClassObject },
    { "DllRegisterServer",      (void *)tt_wpc_DllRegisterServer },
    { "DllUnregisterServer",    (void *)tt_wpc_DllUnregisterServer })
