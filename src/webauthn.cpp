/*
 * webauthn.dll: Windows 11 (10.0.26100, API v7) WebAuthn / FIDO2 / Passkey API.
 *
 * Supports:
 *   - Full Win11 struct-version validation & fault-safe guest-pointer probing (x86_64 & i386).
 *   - Real CTAP2 authenticatorData, canonical CBOR COSE_Key (ES256 / ECDSA P-256) and
 *     attestationObject encoding, SHA-256/384/512 clientDataJSON hashing, and OpenSSL
 *     ECDSA P-256 key generation & DER signing.
 *   - Opt-in software platform authenticator (TITANIA_WEBAUTHN_PLATFORM=1) with DPAPI-encrypted
 *     0600 atomic prefix vault ($PREFIX/webauthn.dat) supporting MakeCredential, GetAssertion,
 *     GetPlatformCredentialList, and DeletePlatformCredential across processes.
 *   - Optional hardware USB FIDO2 pass-through via dlopen("libfido2.so.1") when a physical FIDO2
 *     security key is attached (never blocks/hangs when headless or in bwrap).
 */
#include "titania.h"
#include "com.h"
#include "util/ascii.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/flock_ns.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/random.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

extern bool tt_dpapi_seal(const BYTE *in, size_t n, std::vector<BYTE> &out, const BYTE *aad, size_t naad);
extern bool tt_dpapi_open(const BYTE *in, size_t n, std::vector<BYTE> &out, const BYTE *aad, size_t naad);

namespace {

/* ---- Win11 webauthn.h constants & HRESULTs ---- */
constexpr DWORD WA_API_VERSION_7 = 7;

constexpr HRESULT HR_OK_ = 0;
constexpr HRESULT HR_E_FAIL_ = (HRESULT)0x80004005u;
constexpr HRESULT HR_E_ACCESSDENIED_ = (HRESULT)0x80070005u;
constexpr HRESULT HR_E_OUTOFMEMORY_ = (HRESULT)0x8007000Eu;
constexpr HRESULT HR_E_INVALIDARG_ = (HRESULT)0x80070057u;
constexpr HRESULT HR_NOACCESS_ = (HRESULT)0x800703E6u; /* HRESULT_FROM_WIN32(ERROR_NOACCESS) */
constexpr HRESULT HR_NOT_SUPPORTED_W32_ = (HRESULT)0x80070032u;
constexpr HRESULT HR_CANCELLED_W32_ = (HRESULT)0x800704C7u;
constexpr HRESULT HR_TIMEOUT_W32_ = (HRESULT)0x800705B4u;

constexpr HRESULT HR_NTE_EXISTS_ = (HRESULT)0x8009000Fu;
constexpr HRESULT HR_NTE_PERM_ = (HRESULT)0x80090010u;
constexpr HRESULT HR_NTE_NOT_FOUND_ = (HRESULT)0x80090011u;
constexpr HRESULT HR_NTE_TOKEN_FULL_ = (HRESULT)0x80090023u;
constexpr HRESULT HR_NTE_INVALID_PARAMETER_ = (HRESULT)0x80090027u;
constexpr HRESULT HR_NTE_NOT_SUPPORTED_ = (HRESULT)0x80090029u;
constexpr HRESULT HR_NTE_NO_MORE_ITEMS_ = (HRESULT)0x8009002Au;
constexpr HRESULT HR_NTE_DEVICE_NOT_FOUND_ = (HRESULT)0x80090035u;
constexpr HRESULT HR_NTE_USER_CANCELLED_ = (HRESULT)0x80090036u;

/* Win11 W3C DOMException HRESULTs (FACILITY_HTML = 0x70) returned by WebAuthNGetW3CExceptionDOMError */
constexpr HRESULT HR_DOM_UNKNOWN_ERR_ = (HRESULT)0x80700000u;
constexpr HRESULT HR_DOM_NOT_SUPPORTED_ERR_ = (HRESULT)0x80700009u;
constexpr HRESULT HR_DOM_INVALID_STATE_ERR_ = (HRESULT)0x8070000Bu;
constexpr HRESULT HR_DOM_SECURITY_ERR_ = (HRESULT)0x80700012u;
constexpr HRESULT HR_DOM_CONSTRAINT_ERR_ = (HRESULT)0x8070001Au;
constexpr HRESULT HR_DOM_NOT_ALLOWED_ERR_ = (HRESULT)0x80700023u;

bool is_valid_hwnd(HWND h)
{
    if (!h) return false;
    static void *s_is_win = nullptr;
    auto fn = (BOOL (WINAPI *)(HWND))tt_cached_builtin(&s_is_win, "user32", "IsWindow");
    return fn && fn(h) != FALSE;
}

constexpr DWORD WA_MAX_USER_ID_LEN = 64;
constexpr DWORD WA_MAX_CRED_ID_LEN = 1024;
constexpr DWORD WA_MAX_LIST_ITEMS = 64;

constexpr LONG WA_COSE_ES256 = -7;
constexpr LONG WA_COSE_EDDSA = -8;
constexpr LONG WA_COSE_ES384 = -35;
constexpr LONG WA_COSE_ES512 = -36;
constexpr LONG WA_COSE_RS256 = -257;

constexpr bool is_supported_cose_alg(LONG alg)
{
    return alg == WA_COSE_ES256 || alg == WA_COSE_ES384 || alg == WA_COSE_ES512 ||
           alg == WA_COSE_RS256 || alg == WA_COSE_EDDSA;
}

constexpr DWORD WA_TRANSPORT_USB = 0x00000001u;
constexpr DWORD WA_TRANSPORT_INTERNAL = 0x00000010u;

constexpr DWORD WA_ATTACH_PLATFORM = 1;
constexpr DWORD WA_ATTACH_CROSS_PLATFORM = 2;

/* ---- Exact Win11 webauthn.h struct layouts (x86_64 & i386) ---- */
struct WA_RP_INFO {
    DWORD dwVersion;
    const WCHAR *pwszId;
    const WCHAR *pwszName;
    const WCHAR *pwszIcon;
};

struct WA_USER_INFO {
    DWORD dwVersion;
    DWORD cbId;
    BYTE *pbId;
    const WCHAR *pwszName;
    const WCHAR *pwszIcon;
    const WCHAR *pwszDisplayName;
};

struct WA_CLIENT_DATA {
    DWORD dwVersion;
    DWORD cbClientDataJSON;
    BYTE *pbClientDataJSON;
    const WCHAR *pwszHashAlgId;
};

struct WA_COSE_PARAM {
    DWORD dwVersion;
    const WCHAR *pwszCredentialType;
    LONG lAlg;
};

struct WA_COSE_PARAMS {
    DWORD cCredentialParameters;
    WA_COSE_PARAM *pCredentialParameters;
};

struct WA_CREDENTIAL {
    DWORD dwVersion;
    DWORD cbId;
    BYTE *pbId;
    const WCHAR *pwszCredentialType;
};

struct WA_CREDENTIALS {
    DWORD cCredentials;
    WA_CREDENTIAL *pCredentials;
};

struct WA_CREDENTIAL_EX {
    DWORD dwVersion;
    DWORD cbId;
    BYTE *pbId;
    const WCHAR *pwszCredentialType;
    DWORD dwTransports;
};

struct WA_CREDENTIAL_LIST {
    DWORD cCredentials;
    WA_CREDENTIAL_EX **ppCredentials;
};

struct WA_EXTENSION {
    const WCHAR *pwszExtensionIdentifier;
    DWORD cbExtension;
    void *pvExtension;
};

struct WA_EXTENSIONS {
    DWORD cExtensions;
    WA_EXTENSION *pExtensions;
};

struct WA_MAKE_CRED_OPTS {
    DWORD dwVersion;
    DWORD dwTimeoutMilliseconds;
    WA_CREDENTIALS CredentialList;
    WA_EXTENSIONS Extensions;
    DWORD dwAuthenticatorAttachment;
    BOOL bRequireResidentKey;
    DWORD dwUserVerificationRequirement;
    DWORD dwAttestationConveyancePreference;
    DWORD dwFlags;                      /* end of v1 */
    GUID *pCancellationId;              /* end of v2 */
    WA_CREDENTIAL_LIST *pExcludeCredentialList; /* end of v3 */
    DWORD dwEnterpriseAttestation;
    DWORD dwLargeBlobSupport;
    BOOL bPreferResidentKey;            /* end of v4 */
};

struct WA_GET_ASSERT_OPTS {
    DWORD dwVersion;
    DWORD dwTimeoutMilliseconds;
    WA_CREDENTIALS CredentialList;
    WA_EXTENSIONS Extensions;
    DWORD dwAuthenticatorAttachment;
    DWORD dwUserVerificationRequirement;
    DWORD dwFlags;                      /* end of v1 */
    const WCHAR *pwszU2fAppId;
    BOOL *pbU2fAppId;                   /* end of v2 */
    GUID *pCancellationId;              /* end of v3 */
    WA_CREDENTIAL_LIST *pAllowCredentialList; /* end of v4 */
    DWORD dwCredLargeBlobOperation;
    DWORD cbCredLargeBlob;
    BYTE *pbCredLargeBlob;              /* end of v5 */
};

struct WA_CRED_ATTESTATION {
    DWORD dwVersion;
    const WCHAR *pwszFormatType;
    DWORD cbAuthenticatorData;
    BYTE *pbAuthenticatorData;
    DWORD cbAttestation;
    BYTE *pbAttestation;
    DWORD dwAttestationDecodeType;
    void *pvAttestationDecode;
    DWORD cbAttestationObject;
    BYTE *pbAttestationObject;
    DWORD cbCredentialId;
    BYTE *pbCredentialId;
    WA_EXTENSIONS Extensions;
    DWORD dwUsedTransport;
    BOOL bEpAtt;
    BOOL bLargeBlobSupported;
    BOOL bResidentKey;
};

struct WA_ASSERTION {
    DWORD dwVersion;
    DWORD cbAuthenticatorData;
    BYTE *pbAuthenticatorData;
    DWORD cbSignature;
    BYTE *pbSignature;
    WA_CREDENTIAL Credential;
    DWORD cbUserId;
    BYTE *pbUserId;
    WA_EXTENSIONS Extensions;
    DWORD cbCredLargeBlob;
    BYTE *pbCredLargeBlob;
    DWORD dwCredLargeBlobStatus;
};

struct WA_GET_CREDS_OPTS {
    DWORD dwVersion;
    const WCHAR *pwszRpId;
    BOOL bBrowserInPrivateMode;
};

struct WA_CRED_DETAILS {
    DWORD dwVersion;
    DWORD cbCredentialID;
    BYTE *pbCredentialID;
    WA_RP_INFO *pRpInformation;
    WA_USER_INFO *pUserInformation;
    BOOL bRemovable;
    BOOL bBackedUp;
};

struct WA_CRED_DETAILS_LIST {
    DWORD cCredentialDetails;
    WA_CRED_DETAILS **ppCredentialDetails;
};

#ifdef __x86_64__
static_assert(sizeof(WA_RP_INFO) == 32, "WA_RP_INFO x64");
static_assert(sizeof(WA_USER_INFO) == 40, "WA_USER_INFO x64");
static_assert(sizeof(WA_CLIENT_DATA) == 24, "WA_CLIENT_DATA x64");
static_assert(sizeof(WA_COSE_PARAM) == 24, "WA_COSE_PARAM x64");
static_assert(sizeof(WA_CREDENTIAL) == 24, "WA_CREDENTIAL x64");
static_assert(sizeof(WA_CREDENTIAL_EX) == 32, "WA_CREDENTIAL_EX x64");
static_assert(sizeof(WA_MAKE_CRED_OPTS) == 96, "WA_MAKE_CRED_OPTS v4 x64");
static_assert(sizeof(WA_GET_ASSERT_OPTS) == 104, "WA_GET_ASSERT_OPTS v5 x64");
static_assert(sizeof(WA_CRED_ATTESTATION) == 128, "WA_CRED_ATTESTATION v4 x64");
static_assert(sizeof(WA_ASSERTION) == 112, "WA_ASSERTION v2 x64");
static_assert(sizeof(WA_CRED_DETAILS) == 40, "WA_CRED_DETAILS v2 x64");
#else
static_assert(sizeof(WA_RP_INFO) == 16, "WA_RP_INFO i386");
static_assert(sizeof(WA_USER_INFO) == 24, "WA_USER_INFO i386");
static_assert(sizeof(WA_CLIENT_DATA) == 16, "WA_CLIENT_DATA i386");
static_assert(sizeof(WA_COSE_PARAM) == 12, "WA_COSE_PARAM i386");
static_assert(sizeof(WA_CREDENTIAL) == 16, "WA_CREDENTIAL i386");
static_assert(sizeof(WA_CREDENTIAL_EX) == 20, "WA_CREDENTIAL_EX i386");
static_assert(sizeof(WA_MAKE_CRED_OPTS) == 64, "WA_MAKE_CRED_OPTS v4 i386");
static_assert(sizeof(WA_GET_ASSERT_OPTS) == 64, "WA_GET_ASSERT_OPTS v5 i386");
static_assert(sizeof(WA_CRED_ATTESTATION) == 72, "WA_CRED_ATTESTATION v4 i386");
static_assert(sizeof(WA_ASSERTION) == 64, "WA_ASSERTION v2 i386");
static_assert(sizeof(WA_CRED_DETAILS) == 28, "WA_CRED_DETAILS v2 i386");
#endif

constexpr size_t make_opts_size(DWORD v)
{
    if (v == 1) return offsetof(WA_MAKE_CRED_OPTS, dwFlags) + sizeof(DWORD);
    if (v == 2) return offsetof(WA_MAKE_CRED_OPTS, pCancellationId) + sizeof(GUID *);
    if (v == 3) return offsetof(WA_MAKE_CRED_OPTS, pExcludeCredentialList) + sizeof(WA_CREDENTIAL_LIST *);
    return sizeof(WA_MAKE_CRED_OPTS);
}

constexpr size_t assert_opts_size(DWORD v)
{
    if (v == 1) return offsetof(WA_GET_ASSERT_OPTS, dwFlags) + sizeof(DWORD);
    if (v == 2) return offsetof(WA_GET_ASSERT_OPTS, pbU2fAppId) + sizeof(BOOL *);
    if (v == 3) return offsetof(WA_GET_ASSERT_OPTS, pCancellationId) + sizeof(GUID *);
    if (v == 4) return offsetof(WA_GET_ASSERT_OPTS, pAllowCredentialList) + sizeof(WA_CREDENTIAL_LIST *);
    return sizeof(WA_GET_ASSERT_OPTS);
}

/* ---- Helpers: cancellation registry, live allocation tracker, string probing ---- */

struct WaGuidKey {
    uint64_t lo, hi;
    bool operator==(const WaGuidKey &o) const { return lo == o.lo && hi == o.hi; }
};
struct WaGuidKeyHash {
    size_t operator()(const WaGuidKey &k) const noexcept
    {
        uint64_t h = k.lo ^ (k.hi * 0x9E3779B97F4A7C15ULL + 0x9E3779B9u + (k.lo << 6) + (k.lo >> 2));
        return (size_t)(h ^ (h >> 32));
    }
};
WaGuidKey make_guid_key(const GUID &g)
{
    WaGuidKey k;
    memcpy(&k.lo, (const BYTE *)&g, 8);
    memcpy(&k.hi, (const BYTE *)&g + 8, 8);
    return k;
}

pthread_mutex_t g_wa_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<WaGuidKey, WaGuidKeyHash> g_cancelled_ids;
std::unordered_set<void *> g_live_attest;
std::unordered_set<void *> g_live_assert;
std::unordered_set<void *> g_live_credlist;

template <typename S>
bool set_insert_oom_ok(const S &s)
{
    size_t next_sz = 0, need = 0;
    if (!tt::checked_add(s.size(), (size_t)1u, &next_sz) ||
        !tt::checked_add(sizeof(typename S::value_type), (size_t)64u, &need))
        return false;
    const size_t cur_bc = s.bucket_count();
    if (s.empty() || next_sz >= cur_bc) {
        const size_t bc = cur_bc < 16u ? 16u : cur_bc;
        size_t rehash_bytes = 0;
        if (!tt::checked_mul(bc, 3u * sizeof(void *), &rehash_bytes) ||
            !tt::checked_add(need, rehash_bytes, &need))
            return false;
    }
    return tt::try_alloc_probe(need);
}

bool is_cancelled(const GUID &id)
{
    WaGuidKey k = make_guid_key(id);
    tt::ScopedLock l(g_wa_lock);
    return g_cancelled_ids.find(k) != g_cancelled_ids.end();
}

bool record_cancelled(const GUID &id)
{
    WaGuidKey k = make_guid_key(id);
    tt::ScopedLock l(g_wa_lock);
    if (g_cancelled_ids.find(k) != g_cancelled_ids.end()) return true;
    if (!set_insert_oom_ok(g_cancelled_ids)) return false;
    g_cancelled_ids.insert(k);
    return true;
}

bool copy_guest_bytes(const BYTE *src, size_t n, std::vector<BYTE> &out, HRESULT *err_out)
{
    out.clear();
    if (!n) return true;
    if (!tt::try_vec_grow(out, n)) { *err_out = HR_E_OUTOFMEMORY_; return false; }
    out.resize(n);
    if (!tt_probe_peek_copy(out.data(), src, n)) {
        out.clear();
        *err_out = HR_NOACCESS_;
        return false;
    }
    return true;
}

bool platform_auth_enabled()
{
    const char *e = getenv("TITANIA_WEBAUTHN_PLATFORM");
    if (e && strcmp(e, "1") == 0) return true;
    char *we = tt_env_get("TITANIA_WEBAUTHN_PLATFORM");
    bool ok = we && strcmp(we, "1") == 0;
    free(we);
    return ok;
}

bool probe_wstr(const WCHAR *p, size_t max_chars, std::u16string &out, bool required, HRESULT *err_out,
                HRESULT inv_hr = HR_E_INVALIDARG_)
{
    out.clear();
    if (!p) {
        if (required) { *err_out = inv_hr; return false; }
        return true;
    }
    size_t limit = max_chars < SIZE_MAX ? max_chars + 1 : SIZE_MAX;
    tt_probe_str_status st = tt_peek_cstr_u16(p, out, limit, false);
    if (st == TT_PROBE_STR_OK) {
        if (required && out.empty()) { *err_out = inv_hr; return false; }
        return true;
    }
    if (st == TT_PROBE_STR_TOO_LONG) *err_out = inv_hr;
    else if (st == TT_PROBE_STR_OOM) *err_out = HR_E_OUTOFMEMORY_;
    else *err_out = HR_NOACCESS_;
    return false;
}

bool probe_cred_ids(const WA_CREDENTIALS &creds, const WA_CREDENTIAL_LIST *ext_list,
                    std::vector<std::vector<BYTE>> &out_ids, HRESULT *err_out,
                    HRESULT inv_hr = HR_E_INVALIDARG_)
{
    if (creds.cCredentials > WA_MAX_LIST_ITEMS || (creds.cCredentials && !creds.pCredentials)) {
        *err_out = inv_hr;
        return false;
    }
    if (creds.cCredentials) {
        if (!tt_mem_readable(creds.pCredentials, (size_t)creds.cCredentials * sizeof(WA_CREDENTIAL))) {
            *err_out = HR_NOACCESS_;
            return false;
        }
        for (DWORD i = 0; i < creds.cCredentials; i++) {
            WA_CREDENTIAL c = {};
            memcpy(&c, &creds.pCredentials[i], sizeof c);
            asm volatile("" : "+m"(c));
            if (c.dwVersion != 1 || c.cbId == 0 || c.cbId > WA_MAX_CRED_ID_LEN || !c.pbId) {
                *err_out = inv_hr;
                return false;
            }
            if (!tt_mem_readable(c.pbId, c.cbId)) { *err_out = HR_NOACCESS_; return false; }
            std::u16string ctype;
            if (!probe_wstr(c.pwszCredentialType, 64, ctype, true, err_out, inv_hr)) return false;
            std::vector<BYTE> cid;
            if (!copy_guest_bytes(c.pbId, c.cbId, cid, err_out)) return false;
            if (!tt::try_vec_grow(out_ids, out_ids.size() + 1u)) { *err_out = HR_E_OUTOFMEMORY_; return false; }
            out_ids.push_back(std::move(cid));
        }
    }
    if (ext_list) {
        if (!tt_mem_readable(ext_list, sizeof(*ext_list))) { *err_out = HR_NOACCESS_; return false; }
        WA_CREDENTIAL_LIST lst = {};
        memcpy(&lst, ext_list, sizeof lst);
        asm volatile("" : "+m"(lst));
        if (lst.cCredentials > WA_MAX_LIST_ITEMS || (lst.cCredentials && !lst.ppCredentials)) {
            *err_out = inv_hr;
            return false;
        }
        if (lst.cCredentials) {
            if (!tt_mem_readable(lst.ppCredentials, (size_t)lst.cCredentials * sizeof(WA_CREDENTIAL_EX *))) {
                *err_out = HR_NOACCESS_;
                return false;
            }
            for (DWORD i = 0; i < lst.cCredentials; i++) {
                WA_CREDENTIAL_EX *ep = nullptr;
                memcpy(&ep, &lst.ppCredentials[i], sizeof ep);
                if (!ep) { *err_out = inv_hr; return false; }
                if (!tt_mem_readable(ep, sizeof(WA_CREDENTIAL_EX))) { *err_out = HR_NOACCESS_; return false; }
                WA_CREDENTIAL_EX ex = {};
                memcpy(&ex, ep, sizeof ex);
                asm volatile("" : "+m"(ex));
                if (ex.dwVersion != 1 || ex.cbId == 0 || ex.cbId > WA_MAX_CRED_ID_LEN || !ex.pbId) {
                    *err_out = inv_hr;
                    return false;
                }
                if (!tt_mem_readable(ex.pbId, ex.cbId)) { *err_out = HR_NOACCESS_; return false; }
                std::u16string ctype;
                if (!probe_wstr(ex.pwszCredentialType, 64, ctype, true, err_out, inv_hr)) return false;
                std::vector<BYTE> cid;
                if (!copy_guest_bytes(ex.pbId, ex.cbId, cid, err_out)) return false;
                if (!tt::try_vec_grow(out_ids, out_ids.size() + 1u)) { *err_out = HR_E_OUTOFMEMORY_; return false; }
                out_ids.push_back(std::move(cid));
            }
        }
    }
    return true;
}

bool compute_client_hash_guest(const BYTE *src, DWORD cb, const std::u16string &alg, std::vector<BYTE> &hash_out, HRESULT *err_out)
{
    const EVP_MD *md = nullptr;
    if (tt_u16_ascii_ieq(alg, "SHA-256")) md = EVP_sha256();
    else if (tt_u16_ascii_ieq(alg, "SHA-384")) md = EVP_sha384();
    else if (tt_u16_ascii_ieq(alg, "SHA-512")) md = EVP_sha512();
    else { *err_out = HR_NTE_INVALID_PARAMETER_; return false; }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) { *err_out = HR_E_OUTOFMEMORY_; return false; }
    bool ok = (EVP_DigestInit_ex(ctx, md, nullptr) == 1);
    BYTE chunk[4096];
    DWORD off = 0;
    while (ok && off < cb) {
        DWORD take = cb - off;
        if (take > sizeof chunk) take = sizeof chunk;
        if (!tt_probe_peek_copy(chunk, src + off, take)) {
            EVP_MD_CTX_free(ctx);
            *err_out = HR_NOACCESS_;
            return false;
        }
        if (EVP_DigestUpdate(ctx, chunk, take) != 1) ok = false;
        off += take;
    }
    unsigned int hlen = 0;
    hash_out.resize(EVP_MAX_MD_SIZE);
    if (ok && EVP_DigestFinal_ex(ctx, hash_out.data(), &hlen) == 1) {
        hash_out.resize(hlen);
        EVP_MD_CTX_free(ctx);
        return true;
    }
    EVP_MD_CTX_free(ctx);
    hash_out.clear();
    *err_out = HR_NTE_INVALID_PARAMETER_;
    return false;
}

/* ---- Minimal canonical CBOR encoder (RFC 8949 / CTAP2) ---- */

void cbor_head(std::vector<BYTE> &o, uint8_t major, uint64_t v)
{
    uint8_t m = (uint8_t)(major << 5);
    if (v < 24) {
        o.push_back((BYTE)(m | v));
    } else if (v <= 0xFFu) {
        o.push_back((BYTE)(m | 24));
        o.push_back((BYTE)v);
    } else if (v <= 0xFFFFu) {
        o.push_back((BYTE)(m | 25));
        BYTE b[2]; tt_wr16_be(b, (uint16_t)v);
        o.insert(o.end(), b, b + 2);
    } else {
        o.push_back((BYTE)(m | 26));
        BYTE b[4]; tt_wr32_be(b, (uint32_t)v);
        o.insert(o.end(), b, b + 4);
    }
}

void cbor_uint(std::vector<BYTE> &o, uint64_t v) { cbor_head(o, 0, v); }
void cbor_nint(std::vector<BYTE> &o, int64_t v) { cbor_head(o, 1, (uint64_t)(-1 - v)); }
void cbor_bstr(std::vector<BYTE> &o, const BYTE *p, size_t n) { cbor_head(o, 2, n); o.insert(o.end(), p, p + n); }
void cbor_tstr(std::vector<BYTE> &o, const char *s)
{
    size_t n = strlen(s);
    cbor_head(o, 3, n);
    o.insert(o.end(), (const BYTE *)s, (const BYTE *)s + n);
}

/* Canonical CTAP2 COSE_Key encoders (keys sorted in CTAP2 canonical order: 1, 3, -1, -2, -3) */
std::vector<BYTE> encode_cose_ec(LONG alg, uint64_t crv, const BYTE *x, const BYTE *y, size_t coord_len)
{
    std::vector<BYTE> o;
    o.reserve(16 + coord_len * 2);
    cbor_head(o, 5, 5);   /* map(5) */
    cbor_uint(o, 1);  cbor_uint(o, 2);              /* kty: EC2 */
    cbor_uint(o, 3);  cbor_nint(o, alg);            /* alg */
    cbor_nint(o, -1); cbor_uint(o, crv);            /* crv */
    cbor_nint(o, -2); cbor_bstr(o, x, coord_len);   /* x */
    cbor_nint(o, -3); cbor_bstr(o, y, coord_len);   /* y */
    return o;
}

std::vector<BYTE> encode_cose_rsa(LONG alg, const std::vector<BYTE> &n, const std::vector<BYTE> &e)
{
    std::vector<BYTE> o;
    o.reserve(16 + n.size() + e.size());
    cbor_head(o, 5, 4);   /* map(4) */
    cbor_uint(o, 1);  cbor_uint(o, 3);                          /* kty: RSA */
    cbor_uint(o, 3);  cbor_nint(o, alg);                        /* alg */
    cbor_nint(o, -1); cbor_bstr(o, n.data(), n.size());         /* n */
    cbor_nint(o, -2); cbor_bstr(o, e.data(), e.size());         /* e */
    return o;
}

std::vector<BYTE> encode_cose_okp(LONG alg, uint64_t crv, const BYTE *x, size_t x_len)
{
    std::vector<BYTE> o;
    o.reserve(16 + x_len);
    cbor_head(o, 5, 4);   /* map(4) */
    cbor_uint(o, 1);  cbor_uint(o, 1);          /* kty: OKP */
    cbor_uint(o, 3);  cbor_nint(o, alg);        /* alg */
    cbor_nint(o, -1); cbor_uint(o, crv);        /* crv */
    cbor_nint(o, -2); cbor_bstr(o, x, x_len);   /* x */
    return o;
}

bool keygen_and_cose(LONG alg, std::vector<BYTE> &cose_out, std::vector<BYTE> &pkcs8_out)
{
    cose_out.clear();
    pkcs8_out.clear();
    EVP_PKEY *pkey = nullptr;
    switch (alg) {
    case WA_COSE_ES256: pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"); break;
    case WA_COSE_ES384: pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-384"); break;
    case WA_COSE_ES512: pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-521"); break;
    case WA_COSE_RS256: pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", (size_t)2048); break;
    case WA_COSE_EDDSA: pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"); break;
    default: return false;
    }
    if (!pkey) return false;

    bool ok = false;
    if (alg == WA_COSE_ES256 || alg == WA_COSE_ES384 || alg == WA_COSE_ES512) {
        size_t coord = (alg == WA_COSE_ES256) ? 32 : (alg == WA_COSE_ES384) ? 48 : 66;
        uint64_t crv = (alg == WA_COSE_ES256) ? 1 : (alg == WA_COSE_ES384) ? 2 : 3;
        BYTE pub[133] = {};
        size_t pub_len = sizeof pub;
        if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof pub, &pub_len) == 1 &&
            pub_len == 1 + coord * 2 && pub[0] == 0x04) {
            cose_out = encode_cose_ec(alg, crv, pub + 1, pub + 1 + coord, coord);
            ok = true;
        }
    } else if (alg == WA_COSE_RS256) {
        BIGNUM *bn_n = nullptr, *bn_e = nullptr;
        if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &bn_n) == 1 &&
            EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &bn_e) == 1 && bn_n && bn_e) {
            int nl = BN_num_bytes(bn_n), el = BN_num_bytes(bn_e);
            if (nl > 0 && el > 0) {
                std::vector<BYTE> n_b((size_t)nl), e_b((size_t)el);
                BN_bn2bin(bn_n, n_b.data());
                BN_bn2bin(bn_e, e_b.data());
                cose_out = encode_cose_rsa(alg, n_b, e_b);
                ok = true;
            }
        }
        BN_free(bn_n);
        BN_free(bn_e);
    } else if (alg == WA_COSE_EDDSA) {
        BYTE pub[32] = {};
        size_t pub_len = sizeof pub;
        if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof pub, &pub_len) == 1 &&
            pub_len == 32) {
            cose_out = encode_cose_okp(alg, 6 /* Ed25519 */, pub, 32);
            ok = true;
        }
    }

    if (ok) {
        PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(pkey);
        if (p8) {
            int dlen = i2d_PKCS8_PRIV_KEY_INFO(p8, nullptr);
            if (dlen > 0) {
                pkcs8_out.resize((size_t)dlen);
                unsigned char *dp = pkcs8_out.data();
                if (i2d_PKCS8_PRIV_KEY_INFO(p8, &dp) != dlen) ok = false;
            } else {
                ok = false;
            }
            PKCS8_PRIV_KEY_INFO_free(p8);
        } else {
            ok = false;
        }
    }
    EVP_PKEY_free(pkey);
    if (!ok) {
        if (!pkcs8_out.empty()) OPENSSL_cleanse(pkcs8_out.data(), pkcs8_out.size());
        pkcs8_out.clear();
        cose_out.clear();
    }
    return ok;
}

/* Canonical CBOR attestationObject: {"fmt": "none", "attStmt": {}, "authData": bstr(authData)} */
std::vector<BYTE> encode_attestation_none(const std::vector<BYTE> &auth_data)
{
    std::vector<BYTE> o;
    o.reserve(auth_data.size() + 32);
    cbor_head(o, 5, 3);
    cbor_tstr(o, "fmt");      cbor_tstr(o, "none");
    cbor_tstr(o, "attStmt");  cbor_head(o, 5, 0);
    cbor_tstr(o, "authData"); cbor_bstr(o, auth_data.data(), auth_data.size());
    return o;
}

/* ---- DPAPI-encrypted prefix platform credential store ($PREFIX/webauthn.dat) ---- */

struct stored_cred {
    std::vector<BYTE> cred_id;
    std::string rp_id_lower;
    std::u16string rp_id;
    std::u16string rp_name;
    std::vector<BYTE> user_id;
    std::u16string user_name;
    std::u16string user_display;
    uint32_t sign_count = 0;
    std::vector<BYTE> pkcs8_der;
};

void cleanse_cred(stored_cred &c)
{
    if (!c.pkcs8_der.empty()) OPENSSL_cleanse(c.pkcs8_der.data(), c.pkcs8_der.size());
    c.pkcs8_der.clear();
}

void put_u32(std::vector<BYTE> &o, uint32_t v) { BYTE b[4]; tt_wr32_le(b, v); o.insert(o.end(), b, b + 4); }
void put_bytes(std::vector<BYTE> &o, const BYTE *p, size_t n) { put_u32(o, (uint32_t)n); o.insert(o.end(), p, p + n); }
void put_u16s(std::vector<BYTE> &o, const std::u16string &s)
{
    put_u32(o, (uint32_t)s.size());
    o.insert(o.end(), (const BYTE *)s.data(), (const BYTE *)s.data() + s.size() * 2);
}

struct buf_rd {
    const BYTE *p;
    size_t n;
    bool ok = true;
    bool need(size_t k) { if (!ok || n < k) { ok = false; return false; } return true; }
    uint32_t u32() { uint32_t v = 0; if (need(4)) { v = tt_rd32_le(p); p += 4; n -= 4; } return v; }
    std::vector<BYTE> bytes(size_t cap = 65536)
    {
        uint32_t len = u32();
        std::vector<BYTE> r;
        if (len > cap || !need(len)) { ok = false; return r; }
        r.assign(p, p + len);
        p += len; n -= len;
        return r;
    }
    std::u16string u16s(size_t cap = 4096)
    {
        uint32_t len = u32();
        std::u16string r;
        if (len > cap || !need((size_t)len * 2)) { ok = false; return r; }
        r.resize(len);
        memcpy(r.data(), p, (size_t)len * 2);
        p += (size_t)len * 2; n -= (size_t)len * 2;
        return r;
    }
};

std::string vault_path() { return std::string(tt_prefix ? tt_prefix : "/tmp") + "/webauthn.dat"; }

struct vault_lock {
    int fd = -1;
    bool locked = false;
    explicit vault_lock(const std::string &path)
    {
        do { fd = open((path + ".lock").c_str(), O_RDWR | O_CREAT | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW, 0600); }
        while (fd < 0 && errno == EINTR);
        if (fd >= 0) {
            struct stat st = {};
            if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
                close(fd);
                fd = -1;
            } else if (tt_flock_lock_ns_for(fd, LOCK_EX, 1000) == 0) {
                locked = true;
            }
        }
    }
    ~vault_lock()
    {
        if (fd >= 0) {
            if (locked) tt_flock_close_ns(fd);
            else close(fd);
        }
    }
};

static const BYTE kVaultMagic[4] = { 'T', 'T', 'W', 'A' };

bool vault_load(const std::string &path, std::vector<stored_cred> &out)
{
    out.clear();
    std::vector<BYTE> enc;
    if (!tt_read_regular_file(path.c_str(), enc, 16u << 20, /*nofollow=*/true))
        return errno == ENOENT;
    if (enc.empty()) return true;
    if (enc.size() < 32 || memcmp(enc.data(), kVaultMagic, 4) != 0) return false;
    std::vector<BYTE> plain;
    if (!tt_dpapi_open(enc.data() + 4, enc.size() - 4, plain, kVaultMagic, 4)) return false;
    buf_rd rd{ plain.data(), plain.size() };
    uint32_t cnt = rd.u32();
    for (uint32_t i = 0; i < cnt && rd.ok; i++) {
        stored_cred c;
        c.cred_id = rd.bytes(WA_MAX_CRED_ID_LEN);
        c.rp_id = rd.u16s(512);
        c.rp_name = rd.u16s(512);
        c.user_id = rd.bytes(WA_MAX_USER_ID_LEN);
        c.user_name = rd.u16s(512);
        c.user_display = rd.u16s(512);
        c.sign_count = rd.u32();
        c.pkcs8_der = rd.bytes(65536);
        c.rp_id_lower = tt_ascii_lower_str(tt_u16_to_utf8(c.rp_id.data(), c.rp_id.size()));
        if (rd.ok) out.push_back(std::move(c));
        else cleanse_cred(c);
    }
    OPENSSL_cleanse(plain.data(), plain.size());
    return rd.ok;
}

bool vault_save(const std::string &path, const std::vector<stored_cred> &recs)
{
    std::vector<BYTE> plain;
    put_u32(plain, (uint32_t)recs.size());
    for (const stored_cred &c : recs) {
        put_bytes(plain, c.cred_id.data(), c.cred_id.size());
        put_u16s(plain, c.rp_id);
        put_u16s(plain, c.rp_name);
        put_bytes(plain, c.user_id.data(), c.user_id.size());
        put_u16s(plain, c.user_name);
        put_u16s(plain, c.user_display);
        put_u32(plain, c.sign_count);
        put_bytes(plain, c.pkcs8_der.data(), c.pkcs8_der.size());
    }
    std::vector<BYTE> sealed;
    bool ok = tt_dpapi_seal(plain.data(), plain.size(), sealed, kVaultMagic, 4);
    OPENSSL_cleanse(plain.data(), plain.size());
    if (!ok) return false;
    std::vector<BYTE> out;
    out.reserve(4 + sealed.size());
    out.insert(out.end(), kVaultMagic, kVaultMagic + 4);
    out.insert(out.end(), sealed.begin(), sealed.end());
    return tt_write_file_atomic(path.c_str(), out.data(), out.size(), 0600, true);
}

/* ---- Heap allocation builders for returned WebAuthN structs ---- */

WA_CRED_ATTESTATION *build_attestation(const std::vector<BYTE> &auth_data,
                                       const std::vector<BYTE> &att_stmt,
                                       const std::vector<BYTE> &att_obj,
                                       const std::vector<BYTE> &cred_id,
                                       DWORD transport, BOOL resident)
{
    /* Pack everything into a single heap allocation so Free is atomic and leak-free */
    auto align8 = [](size_t n) { return (n + 7u) & ~(size_t)7u; };
    const std::u16string fmt = u"none";
    size_t sz = align8(sizeof(WA_CRED_ATTESTATION));
    size_t off_fmt = sz;  sz += align8((fmt.size() + 1) * 2);
    size_t off_ad = sz;   sz += align8(auth_data.size());
    size_t off_att = sz;  sz += align8(att_stmt.size());
    size_t off_obj = sz;  sz += align8(att_obj.size());
    size_t off_cid = sz;  sz += align8(cred_id.size());

    BYTE *mem = (BYTE *)tt_heap_alloc(sz, true);
    if (!mem) return nullptr;
    auto *a = (WA_CRED_ATTESTATION *)mem;
    a->dwVersion = 4; /* WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_4 */
    memcpy(mem + off_fmt, fmt.data(), (fmt.size() + 1) * 2);
    a->pwszFormatType = (const WCHAR *)(mem + off_fmt);
    if (!auth_data.empty()) {
        memcpy(mem + off_ad, auth_data.data(), auth_data.size());
        a->cbAuthenticatorData = (DWORD)auth_data.size();
        a->pbAuthenticatorData = mem + off_ad;
    }
    if (!att_stmt.empty()) {
        memcpy(mem + off_att, att_stmt.data(), att_stmt.size());
        a->cbAttestation = (DWORD)att_stmt.size();
        a->pbAttestation = mem + off_att;
    }
    if (!att_obj.empty()) {
        memcpy(mem + off_obj, att_obj.data(), att_obj.size());
        a->cbAttestationObject = (DWORD)att_obj.size();
        a->pbAttestationObject = mem + off_obj;
    }
    if (!cred_id.empty()) {
        memcpy(mem + off_cid, cred_id.data(), cred_id.size());
        a->cbCredentialId = (DWORD)cred_id.size();
        a->pbCredentialId = mem + off_cid;
    }
    a->dwUsedTransport = transport;
    a->bResidentKey = resident;

    tt::ScopedLock l(g_wa_lock);
    if (!set_insert_oom_ok(g_live_attest)) { l.unlock(); tt_heap_free(mem); return nullptr; }
    g_live_attest.insert(a);
    return a;
}

WA_ASSERTION *build_assertion(const std::vector<BYTE> &auth_data,
                              const std::vector<BYTE> &sig,
                              const std::vector<BYTE> &cred_id,
                              const std::vector<BYTE> &user_id)
{
    auto align8 = [](size_t n) { return (n + 7u) & ~(size_t)7u; };
    const std::u16string pk = u"public-key";
    size_t sz = align8(sizeof(WA_ASSERTION));
    size_t off_ad = sz;  sz += align8(auth_data.size());
    size_t off_sig = sz; sz += align8(sig.size());
    size_t off_cid = sz; sz += align8(cred_id.size());
    size_t off_pk = sz;  sz += align8((pk.size() + 1) * 2);
    size_t off_uid = sz; sz += align8(user_id.size());

    BYTE *mem = (BYTE *)tt_heap_alloc(sz, true);
    if (!mem) return nullptr;
    auto *a = (WA_ASSERTION *)mem;
    a->dwVersion = 2; /* WEBAUTHN_ASSERTION_VERSION_2 */
    if (!auth_data.empty()) {
        memcpy(mem + off_ad, auth_data.data(), auth_data.size());
        a->cbAuthenticatorData = (DWORD)auth_data.size();
        a->pbAuthenticatorData = mem + off_ad;
    }
    if (!sig.empty()) {
        memcpy(mem + off_sig, sig.data(), sig.size());
        a->cbSignature = (DWORD)sig.size();
        a->pbSignature = mem + off_sig;
    }
    a->Credential.dwVersion = 1;
    if (!cred_id.empty()) {
        memcpy(mem + off_cid, cred_id.data(), cred_id.size());
        a->Credential.cbId = (DWORD)cred_id.size();
        a->Credential.pbId = mem + off_cid;
    }
    memcpy(mem + off_pk, pk.data(), (pk.size() + 1) * 2);
    a->Credential.pwszCredentialType = (const WCHAR *)(mem + off_pk);
    if (!user_id.empty()) {
        memcpy(mem + off_uid, user_id.data(), user_id.size());
        a->cbUserId = (DWORD)user_id.size();
        a->pbUserId = mem + off_uid;
    }

    tt::ScopedLock l(g_wa_lock);
    if (!set_insert_oom_ok(g_live_assert)) { l.unlock(); tt_heap_free(mem); return nullptr; }
    g_live_assert.insert(a);
    return a;
}

/* ---- Optional physical USB FIDO2 pass-through via dlopen("libfido2.so.1") ---- */

struct fido2_api {
    bool tried = false;
    bool ok = false;
    void (*init)(int);
    void *(*dev_info_new)(size_t);
    void (*dev_info_free)(void **, size_t);
    int (*dev_info_manifest)(void *, size_t, size_t *);
    const void *(*dev_info_ptr)(const void *, size_t);
    const char *(*dev_info_path)(const void *);
    void *(*dev_new)(void);
    void (*dev_free)(void **);
    int (*dev_open)(void *, const char *);
    int (*dev_close)(void *);
    void *(*cred_new)(void);
    void (*cred_free)(void **);
    int (*cred_set_type)(void *, int);
    int (*cred_set_clientdata_hash)(void *, const unsigned char *, size_t);
    int (*cred_set_rp)(void *, const char *, const char *);
    int (*cred_set_user)(void *, const unsigned char *, size_t, const char *, const char *, const char *);
    int (*cred_exclude)(void *, const unsigned char *, size_t);
    int (*dev_make_cred)(void *, void *, const char *);
    const unsigned char *(*cred_authdata_raw_ptr)(const void *);
    size_t (*cred_authdata_raw_len)(const void *);
    const unsigned char *(*cred_id_ptr)(const void *);
    size_t (*cred_id_len)(const void *);
    void *(*assert_new)(void);
    void (*assert_free)(void **);
    int (*assert_set_rp)(void *, const char *);
    int (*assert_set_clientdata_hash)(void *, const unsigned char *, size_t);
    int (*assert_allow_cred)(void *, const unsigned char *, size_t);
    int (*dev_get_assert)(void *, void *, const char *);
    const unsigned char *(*assert_authdata_raw_ptr)(const void *, size_t);
    size_t (*assert_authdata_raw_len)(const void *, size_t);
    const unsigned char *(*assert_sig_ptr)(const void *, size_t);
    size_t (*assert_sig_len)(const void *, size_t);
    const unsigned char *(*assert_id_ptr)(const void *, size_t);
    size_t (*assert_id_len)(const void *, size_t);
    const unsigned char *(*assert_user_id_ptr)(const void *, size_t);
    size_t (*assert_user_id_len)(const void *, size_t);
};

fido2_api g_fido;

bool load_fido2()
{
    tt::ScopedLock l(g_wa_lock);
    if (g_fido.tried) return g_fido.ok;
    g_fido.tried = true;
    void *h = dlopen("libfido2.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!h) return false;
#define FSYM(f, n) if (!(*(void **)&g_fido.f = dlsym(h, n))) { dlclose(h); g_fido = {}; g_fido.tried = true; return false; }
    FSYM(init, "fido_init");
    FSYM(dev_info_new, "fido_dev_info_new");
    FSYM(dev_info_free, "fido_dev_info_free");
    FSYM(dev_info_manifest, "fido_dev_info_manifest");
    FSYM(dev_info_ptr, "fido_dev_info_ptr");
    FSYM(dev_info_path, "fido_dev_info_path");
    FSYM(dev_new, "fido_dev_new");
    FSYM(dev_free, "fido_dev_free");
    FSYM(dev_open, "fido_dev_open");
    FSYM(dev_close, "fido_dev_close");
    FSYM(cred_new, "fido_cred_new");
    FSYM(cred_free, "fido_cred_free");
    FSYM(cred_set_type, "fido_cred_set_type");
    FSYM(cred_set_clientdata_hash, "fido_cred_set_clientdata_hash");
    FSYM(cred_set_rp, "fido_cred_set_rp");
    FSYM(cred_set_user, "fido_cred_set_user");
    FSYM(cred_exclude, "fido_cred_exclude");
    FSYM(dev_make_cred, "fido_dev_make_cred");
    FSYM(cred_authdata_raw_ptr, "fido_cred_authdata_raw_ptr");
    FSYM(cred_authdata_raw_len, "fido_cred_authdata_raw_len");
    FSYM(cred_id_ptr, "fido_cred_id_ptr");
    FSYM(cred_id_len, "fido_cred_id_len");
    FSYM(assert_new, "fido_assert_new");
    FSYM(assert_free, "fido_assert_free");
    FSYM(assert_set_rp, "fido_assert_set_rp");
    FSYM(assert_set_clientdata_hash, "fido_assert_set_clientdata_hash");
    FSYM(assert_allow_cred, "fido_assert_allow_cred");
    FSYM(dev_get_assert, "fido_dev_get_assert");
    FSYM(assert_authdata_raw_ptr, "fido_assert_authdata_raw_ptr");
    FSYM(assert_authdata_raw_len, "fido_assert_authdata_raw_len");
    FSYM(assert_sig_ptr, "fido_assert_sig_ptr");
    FSYM(assert_sig_len, "fido_assert_sig_len");
    FSYM(assert_id_ptr, "fido_assert_id_ptr");
    FSYM(assert_id_len, "fido_assert_id_len");
    FSYM(assert_user_id_ptr, "fido_assert_user_id_ptr");
    FSYM(assert_user_id_len, "fido_assert_user_id_len");
#undef FSYM
    g_fido.init(0);
    g_fido.ok = true;
    return true;
}

bool find_first_fido2_device(std::string &path_out)
{
    path_out.clear();
    if (!load_fido2()) return false;
    void *list = g_fido.dev_info_new(8);
    if (!list) return false;
    size_t found = 0;
    int r = g_fido.dev_info_manifest(list, 8, &found);
    if (r == 0 && found > 0) {
        const void *di = g_fido.dev_info_ptr(list, 0);
        const char *p = di ? g_fido.dev_info_path(di) : nullptr;
        if (p && *p) path_out = p;
    }
    g_fido.dev_info_free(&list, 8);
    return !path_out.empty();
}

} // namespace

/* ================================================================== Win11 webauthn.dll exports */

static WINAPI DWORD tt_WebAuthNGetApiVersionNumber(void)
{
    return WA_API_VERSION_7;
}

static WINAPI HRESULT tt_WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(BOOL *pbAvailable)
{
    if (!pbAvailable) return HR_OK_; /* Win11 26100 (S144-OPEN-3 / S144-RP-18): NULL returns S_OK */
    if (!tt_mem_writable(pbAvailable, sizeof(BOOL))) return HR_NOACCESS_;
    *pbAvailable = platform_auth_enabled() ? TRUE : FALSE;
    return HR_OK_;
}

static WINAPI const WCHAR *tt_WebAuthNGetErrorName(HRESULT hr)
{
    static const char16_t kSuccess[] = u"Success";
    static const char16_t kInvalidState[] = u"InvalidStateError";
    static const char16_t kNotSupported[] = u"NotSupportedError";
    static const char16_t kNotAllowed[] = u"NotAllowedError";
    static const char16_t kConstraint[] = u"ConstraintError";
    static const char16_t kSecurity[] = u"SecurityError";
    static const char16_t kUnknown[] = u"UnknownError";
    switch (hr) {
    case HR_OK_:
        return (const WCHAR *)kSuccess;
    case HR_NTE_EXISTS_:
        return (const WCHAR *)kInvalidState;
    case HR_NTE_NOT_SUPPORTED_:
    case HR_NOT_SUPPORTED_W32_:
    case HR_NTE_TOKEN_FULL_:
        return (const WCHAR *)kConstraint;
    case HR_NTE_INVALID_PARAMETER_:
        return (const WCHAR *)kNotSupported;
    case HR_NTE_USER_CANCELLED_:
    case HR_CANCELLED_W32_:
    case HR_NTE_NOT_FOUND_:
    case HR_NTE_DEVICE_NOT_FOUND_:
    case HR_NTE_NO_MORE_ITEMS_:
    case HR_TIMEOUT_W32_:
        return (const WCHAR *)kNotAllowed;
    case HR_E_ACCESSDENIED_:
    case HR_NTE_PERM_:
        return (const WCHAR *)kSecurity;
    default:
        return (const WCHAR *)kUnknown;
    }
}

static WINAPI HRESULT tt_WebAuthNGetW3CExceptionDOMError(HRESULT hr)
{
    switch (hr) {
    case HR_OK_:
        return HR_OK_;
    case HR_NTE_EXISTS_:
        return HR_DOM_INVALID_STATE_ERR_;
    case HR_NTE_NOT_SUPPORTED_:
    case HR_NOT_SUPPORTED_W32_:
    case HR_NTE_TOKEN_FULL_:
        return HR_DOM_CONSTRAINT_ERR_;
    case HR_NTE_INVALID_PARAMETER_:
        return HR_DOM_NOT_SUPPORTED_ERR_;
    case HR_NTE_USER_CANCELLED_:
    case HR_CANCELLED_W32_:
    case HR_NTE_NOT_FOUND_:
    case HR_NTE_DEVICE_NOT_FOUND_:
    case HR_NTE_NO_MORE_ITEMS_:
    case HR_TIMEOUT_W32_:
        return HR_DOM_NOT_ALLOWED_ERR_;
    case HR_E_ACCESSDENIED_:
    case HR_NTE_PERM_:
        return HR_DOM_SECURITY_ERR_;
    default:
        return HR_DOM_UNKNOWN_ERR_;
    }
}

static WINAPI HRESULT tt_WebAuthNGetCancellationId(GUID *pCancellationId)
{
    if (!pCancellationId) return HR_E_INVALIDARG_;
    if (!tt_mem_writable(pCancellationId, sizeof(GUID))) return HR_NOACCESS_;
    BYTE raw[16];
    if (!tt_getrandom_full(raw, sizeof raw)) return HR_E_FAIL_;
    raw[6] = (BYTE)((raw[6] & 0x0Fu) | 0x40u); /* UUID v4 */
    raw[8] = (BYTE)((raw[8] & 0x3Fu) | 0x80u); /* RFC 4122 variant */
    memcpy(pCancellationId, raw, sizeof raw);
    return HR_OK_;
}

static WINAPI HRESULT tt_WebAuthNCancelCurrentOperation(const GUID *pCancellationId)
{
    if (!pCancellationId) return HR_E_INVALIDARG_;
    if (!tt_mem_readable(pCancellationId, sizeof(GUID))) return HR_NOACCESS_;
    GUID id = {};
    memcpy(&id, pCancellationId, sizeof id);
    asm volatile("" : "+m"(id));
    if (!record_cancelled(id)) return HR_E_OUTOFMEMORY_;
    return HR_OK_;
}

static WINAPI HRESULT tt_WebAuthNAuthenticatorMakeCredential(
    HWND hWnd,
    const WA_RP_INFO *pRpInformation,
    const WA_USER_INFO *pUserInformation,
    const WA_COSE_PARAMS *pPubKeyCredParams,
    const WA_CLIENT_DATA *pWebAuthNClientData,
    const WA_MAKE_CRED_OPTS *pWebAuthNMakeCredentialOptions,
    WA_CRED_ATTESTATION **ppWebAuthNCredentialAttestation)
{
    /* Win11 26100 (S150-RP-29): invalid MakeCredential parameters return NTE_INVALID_PARAMETER (0x80090027). */
    if (!ppWebAuthNCredentialAttestation) return HR_NTE_INVALID_PARAMETER_;
    if (!tt_mem_writable(ppWebAuthNCredentialAttestation, sizeof(*ppWebAuthNCredentialAttestation)))
        return HR_NOACCESS_;
    *ppWebAuthNCredentialAttestation = nullptr;

    if (!pRpInformation || !pUserInformation || !pPubKeyCredParams || !pWebAuthNClientData)
        return HR_NTE_INVALID_PARAMETER_;
    if (!tt_mem_readable(pRpInformation, sizeof(*pRpInformation)) ||
        !tt_mem_readable(pUserInformation, sizeof(*pUserInformation)) ||
        !tt_mem_readable(pPubKeyCredParams, sizeof(*pPubKeyCredParams)) ||
        !tt_mem_readable(pWebAuthNClientData, sizeof(*pWebAuthNClientData)))
        return HR_NOACCESS_;
    if (!is_valid_hwnd(hWnd)) return HR_NTE_INVALID_PARAMETER_;

    WA_RP_INFO rp = {};
    WA_USER_INFO user = {};
    WA_COSE_PARAMS params = {};
    WA_CLIENT_DATA cd = {};
    memcpy(&rp, pRpInformation, sizeof rp);
    memcpy(&user, pUserInformation, sizeof user);
    memcpy(&params, pPubKeyCredParams, sizeof params);
    memcpy(&cd, pWebAuthNClientData, sizeof cd);
    asm volatile("" : "+m"(rp), "+m"(user), "+m"(params), "+m"(cd));

    if (rp.dwVersion != 1 || user.dwVersion != 1 || cd.dwVersion != 1)
        return HR_NTE_INVALID_PARAMETER_;

    HRESULT err = HR_OK_;
    std::u16string rp_id, rp_name, rp_icon, user_name, user_icon, user_display, hash_alg;
    if (!probe_wstr(rp.pwszId, 255, rp_id, true, &err, HR_NTE_INVALID_PARAMETER_) ||
        !probe_wstr(rp.pwszName, 255, rp_name, false, &err, HR_NTE_INVALID_PARAMETER_) ||
        !probe_wstr(rp.pwszIcon, 2048, rp_icon, false, &err, HR_NTE_INVALID_PARAMETER_) ||
        !probe_wstr(user.pwszName, 255, user_name, false, &err, HR_NTE_INVALID_PARAMETER_) ||
        !probe_wstr(user.pwszIcon, 2048, user_icon, false, &err, HR_NTE_INVALID_PARAMETER_) ||
        !probe_wstr(user.pwszDisplayName, 255, user_display, false, &err, HR_NTE_INVALID_PARAMETER_) ||
        !probe_wstr(cd.pwszHashAlgId, 32, hash_alg, true, &err, HR_NTE_INVALID_PARAMETER_))
        return err;

    if (user.cbId == 0 || user.cbId > WA_MAX_USER_ID_LEN || !user.pbId)
        return HR_NTE_INVALID_PARAMETER_;
    if (!tt_mem_readable(user.pbId, user.cbId)) return HR_NOACCESS_;
    std::vector<BYTE> user_id;
    if (!copy_guest_bytes(user.pbId, user.cbId, user_id, &err)) return err;

    if (cd.cbClientDataJSON == 0 || !cd.pbClientDataJSON)
        return HR_NTE_INVALID_PARAMETER_;
    if (!tt_mem_readable(cd.pbClientDataJSON, cd.cbClientDataJSON)) return HR_NOACCESS_;

    std::vector<BYTE> client_hash;
    if (!compute_client_hash_guest(cd.pbClientDataJSON, cd.cbClientDataJSON, hash_alg, client_hash, &err))
        return err;

    if (params.cCredentialParameters == 0 || params.cCredentialParameters > WA_MAX_LIST_ITEMS || !params.pCredentialParameters)
        return HR_NTE_INVALID_PARAMETER_;
    if (!tt_mem_readable(params.pCredentialParameters, (size_t)params.cCredentialParameters * sizeof(WA_COSE_PARAM)))
        return HR_NOACCESS_;
    LONG chosen_alg = 0;
    for (DWORD i = 0; i < params.cCredentialParameters; i++) {
        WA_COSE_PARAM cp = {};
        memcpy(&cp, &params.pCredentialParameters[i], sizeof cp);
        asm volatile("" : "+m"(cp));
        if (cp.dwVersion != 1) return HR_NTE_INVALID_PARAMETER_;
        std::u16string ctype;
        if (!probe_wstr(cp.pwszCredentialType, 64, ctype, true, &err, HR_NTE_INVALID_PARAMETER_)) return err;
        if (!chosen_alg && tt_u16_ascii_ieq(ctype, "public-key") && is_supported_cose_alg(cp.lAlg))
            chosen_alg = cp.lAlg;
    }

    DWORD attachment = 0;
    BOOL resident = FALSE;
    std::vector<std::vector<BYTE>> exclude_ids;
    if (pWebAuthNMakeCredentialOptions) {
        if (!tt_mem_readable(pWebAuthNMakeCredentialOptions, sizeof(DWORD))) return HR_NOACCESS_;
        DWORD ver = 0;
        memcpy(&ver, pWebAuthNMakeCredentialOptions, sizeof ver);
        if (ver < 1 || ver > 7) return HR_NTE_INVALID_PARAMETER_;
        size_t need_sz = make_opts_size(ver);
        if (!tt_mem_readable(pWebAuthNMakeCredentialOptions, need_sz)) return HR_NOACCESS_;
        WA_MAKE_CRED_OPTS opts = {};
        memcpy(&opts, pWebAuthNMakeCredentialOptions, std::min(need_sz, sizeof opts));
        asm volatile("" : "+m"(opts));
        attachment = opts.dwAuthenticatorAttachment;
        resident = opts.bRequireResidentKey || (ver >= 4 && opts.bPreferResidentKey);
        if (ver >= 2 && opts.pCancellationId) {
            if (!tt_mem_readable(opts.pCancellationId, sizeof(GUID))) return HR_NOACCESS_;
            GUID cid = {};
            memcpy(&cid, opts.pCancellationId, sizeof cid);
            if (is_cancelled(cid)) return HR_NTE_USER_CANCELLED_;
        }
        const WA_CREDENTIAL_LIST *ex_list = (ver >= 3) ? opts.pExcludeCredentialList : nullptr;
        if (!probe_cred_ids(opts.CredentialList, ex_list, exclude_ids, &err, HR_NTE_INVALID_PARAMETER_)) return err;
    }

    if (!chosen_alg) return HR_NTE_NOT_SUPPORTED_;

    std::string rp_id_u8 = tt_u16_to_utf8(rp_id.data(), rp_id.size());
    std::string rp_id_low = tt_ascii_lower_str(rp_id_u8);

    /* Path 1: Opt-in software platform authenticator (DPAPI-persisted ES256/ES384/ES512/RS256/EdDSA passkeys) */
    if (platform_auth_enabled() && attachment != WA_ATTACH_CROSS_PLATFORM) {
        std::string vp = vault_path();
        vault_lock vl(vp);
        std::vector<stored_cred> recs;
        if (!vl.locked || !vault_load(vp, recs)) {
            for (auto &r : recs) cleanse_cred(r);
            return HR_E_FAIL_;
        }
        for (const auto &ex : exclude_ids) {
            for (const auto &r : recs) {
                if (r.rp_id_lower == rp_id_low && r.cred_id == ex) {
                    for (auto &x : recs) cleanse_cred(x);
                    return HR_NTE_EXISTS_;
                }
            }
        }

        std::vector<BYTE> cose_key, pkcs8_der;
        std::vector<BYTE> cred_id(32);
        if (!keygen_and_cose(chosen_alg, cose_key, pkcs8_der) || !tt_getrandom_full(cred_id.data(), cred_id.size())) {
            if (!pkcs8_der.empty()) OPENSSL_cleanse(pkcs8_der.data(), pkcs8_der.size());
            for (auto &r : recs) cleanse_cred(r);
            return HR_E_FAIL_;
        }

        BYTE rp_hash[32];
        SHA256((const unsigned char *)rp_id_u8.data(), rp_id_u8.size(), rp_hash);

        /* CTAP2 authenticatorData: rpIdHash(32) | flags(1) | signCount(4) | aaguid(16) | credIdLen(2) | credId | coseKey */
        static const BYTE kTitaniaAaguid[16] = {
            0x54, 0x49, 0x54, 0x41, 0x4E, 0x49, 0x41, 0x2D,
            0x50, 0x41, 0x53, 0x53, 0x4B, 0x45, 0x59, 0x01
        };
        std::vector<BYTE> auth_data;
        auth_data.reserve(32 + 1 + 4 + 16 + 2 + cred_id.size() + cose_key.size());
        auth_data.insert(auth_data.end(), rp_hash, rp_hash + 32);
        auth_data.push_back(0x45u); /* UP (0x01) | UV (0x04) | AT (0x40) */
        BYTE zero4[4] = { 0, 0, 0, 0 };
        auth_data.insert(auth_data.end(), zero4, zero4 + 4);
        auth_data.insert(auth_data.end(), kTitaniaAaguid, kTitaniaAaguid + 16);
        BYTE cid_len_be[2];
        tt_wr16_be(cid_len_be, (uint16_t)cred_id.size());
        auth_data.insert(auth_data.end(), cid_len_be, cid_len_be + 2);
        auth_data.insert(auth_data.end(), cred_id.begin(), cred_id.end());
        auth_data.insert(auth_data.end(), cose_key.begin(), cose_key.end());

        std::vector<BYTE> att_stmt = { 0xA0u }; /* empty CBOR map {} */
        std::vector<BYTE> att_obj = encode_attestation_none(auth_data);

        stored_cred rec;
        rec.cred_id = cred_id;
        rec.rp_id_lower = rp_id_low;
        rec.rp_id = rp_id;
        rec.rp_name = rp_name;
        rec.user_id = user_id;
        rec.user_name = user_name;
        rec.user_display = user_display;
        rec.sign_count = 0;
        rec.pkcs8_der = std::move(pkcs8_der);
        recs.push_back(std::move(rec));

        bool saved = vault_save(vp, recs);
        for (auto &r : recs) cleanse_cred(r);
        if (!saved) return HR_E_FAIL_;

        WA_CRED_ATTESTATION *att = build_attestation(auth_data, att_stmt, att_obj, cred_id,
                                                     WA_TRANSPORT_INTERNAL, resident);
        if (!att) return HR_E_OUTOFMEMORY_;
        *ppWebAuthNCredentialAttestation = att;
        return HR_OK_;
    }

    /* Path 2: Physical USB FIDO2 authenticator via optional libfido2.so.1 */
    std::string dev_path;
    if (attachment != WA_ATTACH_PLATFORM && find_first_fido2_device(dev_path)) {
        void *dev = g_fido.dev_new();
        void *cred = g_fido.cred_new();
        HRESULT hr = HR_NTE_NOT_SUPPORTED_;
        if (dev && cred && g_fido.dev_open(dev, dev_path.c_str()) == 0) {
            std::string rp_name_u8 = tt_u16_to_utf8(rp_name.data(), rp_name.size());
            std::string u_name_u8 = tt_u16_to_utf8(user_name.data(), user_name.size());
            std::string u_disp_u8 = tt_u16_to_utf8(user_display.data(), user_display.size());
            g_fido.cred_set_type(cred, chosen_alg);
            g_fido.cred_set_clientdata_hash(cred, client_hash.data(), client_hash.size());
            g_fido.cred_set_rp(cred, rp_id_u8.c_str(), rp_name_u8.empty() ? nullptr : rp_name_u8.c_str());
            g_fido.cred_set_user(cred, user_id.data(), user_id.size(),
                                 u_name_u8.empty() ? nullptr : u_name_u8.c_str(),
                                 u_disp_u8.empty() ? nullptr : u_disp_u8.c_str(), nullptr);
            for (const auto &ex : exclude_ids) g_fido.cred_exclude(cred, ex.data(), ex.size());
            int r = g_fido.dev_make_cred(dev, cred, nullptr);
            if (r == 0) {
                const unsigned char *adp = g_fido.cred_authdata_raw_ptr(cred);
                size_t adl = g_fido.cred_authdata_raw_len(cred);
                const unsigned char *cip = g_fido.cred_id_ptr(cred);
                size_t cil = g_fido.cred_id_len(cred);
                if (adp && adl && cip && cil) {
                    std::vector<BYTE> ad(adp, adp + adl);
                    std::vector<BYTE> cid(cip, cip + cil);
                    std::vector<BYTE> att_stmt = { 0xA0u };
                    std::vector<BYTE> att_obj = encode_attestation_none(ad);
                    WA_CRED_ATTESTATION *att = build_attestation(ad, att_stmt, att_obj, cid,
                                                                 WA_TRANSPORT_USB, resident);
                    if (att) { *ppWebAuthNCredentialAttestation = att; hr = HR_OK_; }
                    else hr = HR_E_OUTOFMEMORY_;
                }
            } else {
                hr = HR_NTE_USER_CANCELLED_;
            }
            g_fido.dev_close(dev);
        }
        if (cred) g_fido.cred_free(&cred);
        if (dev) g_fido.dev_free(&dev);
        return hr;
    }

    return HR_NTE_NOT_SUPPORTED_;
}

static WINAPI HRESULT tt_WebAuthNAuthenticatorGetAssertion(
    HWND hWnd,
    const WCHAR *pwszRpId,
    const WA_CLIENT_DATA *pWebAuthNClientData,
    const WA_GET_ASSERT_OPTS *pWebAuthNGetAssertionOptions,
    WA_ASSERTION **ppWebAuthNAssertion)
{
    if (!ppWebAuthNAssertion) return HR_NTE_INVALID_PARAMETER_;
    if (!tt_mem_writable(ppWebAuthNAssertion, sizeof(*ppWebAuthNAssertion))) return HR_NOACCESS_;
    *ppWebAuthNAssertion = nullptr;

    HRESULT err = HR_OK_;
    std::u16string rp_id;
    if (!probe_wstr(pwszRpId, 255, rp_id, true, &err, HR_NTE_INVALID_PARAMETER_)) return err;

    if (!pWebAuthNClientData) return HR_NTE_INVALID_PARAMETER_;
    if (!tt_mem_readable(pWebAuthNClientData, sizeof(*pWebAuthNClientData))) return HR_NOACCESS_;
    if (!is_valid_hwnd(hWnd)) return HR_NTE_INVALID_PARAMETER_;
    WA_CLIENT_DATA cd = {};
    memcpy(&cd, pWebAuthNClientData, sizeof cd);
    asm volatile("" : "+m"(cd));
    if (cd.dwVersion != 1 || cd.cbClientDataJSON == 0 || !cd.pbClientDataJSON)
        return HR_NTE_INVALID_PARAMETER_;
    if (!tt_mem_readable(cd.pbClientDataJSON, cd.cbClientDataJSON)) return HR_NOACCESS_;
    std::u16string hash_alg;
    if (!probe_wstr(cd.pwszHashAlgId, 32, hash_alg, true, &err, HR_NTE_INVALID_PARAMETER_)) return err;
    std::vector<BYTE> client_hash;
    if (!compute_client_hash_guest(cd.pbClientDataJSON, cd.cbClientDataJSON, hash_alg, client_hash, &err)) return err;

    DWORD attachment = 0;
    std::vector<std::vector<BYTE>> allow_ids;
    if (pWebAuthNGetAssertionOptions) {
        if (!tt_mem_readable(pWebAuthNGetAssertionOptions, sizeof(DWORD))) return HR_NOACCESS_;
        DWORD ver = 0;
        memcpy(&ver, pWebAuthNGetAssertionOptions, sizeof ver);
        if (ver < 1 || ver > 7) return HR_NTE_INVALID_PARAMETER_;
        size_t need_sz = assert_opts_size(ver);
        if (!tt_mem_readable(pWebAuthNGetAssertionOptions, need_sz)) return HR_NOACCESS_;
        WA_GET_ASSERT_OPTS opts = {};
        memcpy(&opts, pWebAuthNGetAssertionOptions, std::min(need_sz, sizeof opts));
        asm volatile("" : "+m"(opts));
        attachment = opts.dwAuthenticatorAttachment;
        if (ver >= 3 && opts.pCancellationId) {
            if (!tt_mem_readable(opts.pCancellationId, sizeof(GUID))) return HR_NOACCESS_;
            GUID cid = {};
            memcpy(&cid, opts.pCancellationId, sizeof cid);
            if (is_cancelled(cid)) return HR_NTE_USER_CANCELLED_;
        }
        const WA_CREDENTIAL_LIST *al = (ver >= 4) ? opts.pAllowCredentialList : nullptr;
        if (!probe_cred_ids(opts.CredentialList, al, allow_ids, &err, HR_NTE_INVALID_PARAMETER_)) return err;
    }

    std::string rp_id_u8 = tt_u16_to_utf8(rp_id.data(), rp_id.size());
    std::string rp_id_low = tt_ascii_lower_str(rp_id_u8);

    /* Path 1: Software platform authenticator */
    if (platform_auth_enabled() && attachment != WA_ATTACH_CROSS_PLATFORM) {
        std::string vp = vault_path();
        uint32_t new_cnt = 0;
        std::vector<BYTE> cred_id, user_id, der;
        {
            vault_lock vl(vp);
            std::vector<stored_cred> recs;
            if (!vl.locked || !vault_load(vp, recs)) {
                for (auto &r : recs) cleanse_cred(r);
                return HR_E_FAIL_;
            }
            size_t match_idx = (size_t)-1;
            for (size_t i = 0; i < recs.size(); i++) {
                if (recs[i].rp_id_lower != rp_id_low) continue;
                if (!allow_ids.empty()) {
                    bool ok = false;
                    for (const auto &aid : allow_ids) if (aid == recs[i].cred_id) { ok = true; break; }
                    if (!ok) continue;
                }
                match_idx = i;
                break;
            }
            if (match_idx == (size_t)-1) {
                for (auto &r : recs) cleanse_cred(r);
                return HR_NTE_NOT_FOUND_;
            }

            recs[match_idx].sign_count++;
            new_cnt = recs[match_idx].sign_count;
            cred_id = recs[match_idx].cred_id;
            user_id = recs[match_idx].user_id;
            der = recs[match_idx].pkcs8_der;
            bool saved = vault_save(vp, recs);
            for (auto &r : recs) cleanse_cred(r);
            if (!saved) {
                if (!der.empty()) OPENSSL_cleanse(der.data(), der.size());
                return HR_E_FAIL_;
            }
        }

        const unsigned char *dp = der.data();
        PKCS8_PRIV_KEY_INFO *p8 = d2i_PKCS8_PRIV_KEY_INFO(nullptr, &dp, (long)der.size());
        if (!der.empty()) OPENSSL_cleanse(der.data(), der.size());
        EVP_PKEY *pkey = p8 ? EVP_PKCS82PKEY(p8) : nullptr;
        if (p8) PKCS8_PRIV_KEY_INFO_free(p8);
        if (!pkey) return HR_E_FAIL_;

        /* CTAP2 assertion authenticatorData: rpIdHash(32) | flags(1) | signCount_BE(4) = 37 bytes */
        BYTE rp_hash[32];
        SHA256((const unsigned char *)rp_id_u8.data(), rp_id_u8.size(), rp_hash);
        std::vector<BYTE> auth_data(37);
        memcpy(auth_data.data(), rp_hash, 32);
        auth_data[32] = 0x05u; /* UP (0x01) | UV (0x04) */
        tt_wr32_be(auth_data.data() + 33, new_cnt);

        std::vector<BYTE> tbs;
        tbs.reserve(auth_data.size() + client_hash.size());
        tbs.insert(tbs.end(), auth_data.begin(), auth_data.end());
        tbs.insert(tbs.end(), client_hash.begin(), client_hash.end());

        const EVP_MD *sign_md = nullptr;
        bool alg_ok = false;
        if (EVP_PKEY_is_a(pkey, "ED25519")) {
            sign_md = nullptr;
            alg_ok = true;
        } else if (EVP_PKEY_is_a(pkey, "RSA")) {
            sign_md = EVP_sha256();
            alg_ok = true;
        } else if (EVP_PKEY_is_a(pkey, "EC")) {
            int bits = EVP_PKEY_get_bits(pkey);
            sign_md = (bits > 384) ? EVP_sha512() : (bits > 256) ? EVP_sha384() : EVP_sha256();
            alg_ok = true;
        }

        EVP_MD_CTX *mctx = alg_ok ? EVP_MD_CTX_new() : nullptr;
        size_t sig_len = 0;
        std::vector<BYTE> sig;
        bool sig_ok = mctx &&
                      EVP_DigestSignInit(mctx, nullptr, sign_md, nullptr, pkey) == 1 &&
                      EVP_DigestSign(mctx, nullptr, &sig_len, tbs.data(), tbs.size()) == 1 &&
                      sig_len > 0;
        if (sig_ok) {
            sig.resize(sig_len);
            sig_ok = EVP_DigestSign(mctx, sig.data(), &sig_len, tbs.data(), tbs.size()) == 1;
            if (sig_ok) sig.resize(sig_len);
        }
        if (mctx) EVP_MD_CTX_free(mctx);
        EVP_PKEY_free(pkey);
        if (!sig_ok) return HR_E_FAIL_;

        WA_ASSERTION *as = build_assertion(auth_data, sig, cred_id, user_id);
        if (!as) return HR_E_OUTOFMEMORY_;
        *ppWebAuthNAssertion = as;
        return HR_OK_;
    }

    /* Path 2: Physical USB FIDO2 authenticator via optional libfido2.so.1 */
    std::string dev_path;
    if (attachment != WA_ATTACH_PLATFORM && find_first_fido2_device(dev_path)) {
        void *dev = g_fido.dev_new();
        void *fa = g_fido.assert_new();
        HRESULT hr = HR_NTE_NOT_SUPPORTED_;
        if (dev && fa && g_fido.dev_open(dev, dev_path.c_str()) == 0) {
            g_fido.assert_set_rp(fa, rp_id_u8.c_str());
            g_fido.assert_set_clientdata_hash(fa, client_hash.data(), client_hash.size());
            for (const auto &aid : allow_ids) g_fido.assert_allow_cred(fa, aid.data(), aid.size());
            int r = g_fido.dev_get_assert(dev, fa, nullptr);
            if (r == 0) {
                const unsigned char *adp = g_fido.assert_authdata_raw_ptr(fa, 0);
                size_t adl = g_fido.assert_authdata_raw_len(fa, 0);
                const unsigned char *sp = g_fido.assert_sig_ptr(fa, 0);
                size_t sl = g_fido.assert_sig_len(fa, 0);
                const unsigned char *cip = g_fido.assert_id_ptr(fa, 0);
                size_t cil = g_fido.assert_id_len(fa, 0);
                const unsigned char *uip = g_fido.assert_user_id_ptr(fa, 0);
                size_t uil = g_fido.assert_user_id_len(fa, 0);
                if (adp && adl && sp && sl) {
                    std::vector<BYTE> ad(adp, adp + adl), sig(sp, sp + sl);
                    std::vector<BYTE> cid = (cip && cil) ? std::vector<BYTE>(cip, cip + cil) : std::vector<BYTE>();
                    std::vector<BYTE> uid = (uip && uil) ? std::vector<BYTE>(uip, uip + uil) : std::vector<BYTE>();
                    WA_ASSERTION *as = build_assertion(ad, sig, cid, uid);
                    if (as) { *ppWebAuthNAssertion = as; hr = HR_OK_; }
                    else hr = HR_E_OUTOFMEMORY_;
                }
            } else {
                hr = HR_NTE_USER_CANCELLED_;
            }
            g_fido.dev_close(dev);
        }
        if (fa) g_fido.assert_free(&fa);
        if (dev) g_fido.dev_free(&dev);
        return hr;
    }

    return HR_NTE_NOT_SUPPORTED_;
}

static WINAPI void tt_WebAuthNFreeCredentialAttestation(WA_CRED_ATTESTATION *pAttestation)
{
    if (!pAttestation) return;
    {
        tt::ScopedLock l(g_wa_lock);
        auto it = g_live_attest.find(pAttestation);
        if (it == g_live_attest.end()) return;
        g_live_attest.erase(it);
    }
    size_t sz = tt_heap_size(pAttestation);
    if (sz != (size_t)-1) {
        OPENSSL_cleanse(pAttestation, sz);
        tt_heap_free(pAttestation);
    }
}

static WINAPI void tt_WebAuthNFreeAssertion(WA_ASSERTION *pAssertion)
{
    if (!pAssertion) return;
    {
        tt::ScopedLock l(g_wa_lock);
        auto it = g_live_assert.find(pAssertion);
        if (it == g_live_assert.end()) return;
        g_live_assert.erase(it);
    }
    size_t sz = tt_heap_size(pAssertion);
    if (sz != (size_t)-1) {
        OPENSSL_cleanse(pAssertion, sz);
        tt_heap_free(pAssertion);
    }
}

static WINAPI HRESULT tt_WebAuthNGetPlatformCredentialList(
    const WA_GET_CREDS_OPTS *pGetCredentialsOptions,
    WA_CRED_DETAILS_LIST **ppCredentialDetailsList)
{
    if (!ppCredentialDetailsList) return HR_E_INVALIDARG_;
    if (!tt_mem_writable(ppCredentialDetailsList, sizeof(*ppCredentialDetailsList))) return HR_NOACCESS_;
    *ppCredentialDetailsList = nullptr;

    std::string filter_rp_low;
    if (pGetCredentialsOptions) {
        if (!tt_mem_readable(pGetCredentialsOptions, sizeof(*pGetCredentialsOptions))) return HR_NOACCESS_;
        WA_GET_CREDS_OPTS opts = {};
        memcpy(&opts, pGetCredentialsOptions, sizeof opts);
        asm volatile("" : "+m"(opts));
        if (opts.dwVersion != 1) return HR_E_INVALIDARG_;
        HRESULT err = HR_OK_;
        std::u16string rp;
        if (!probe_wstr(opts.pwszRpId, 255, rp, false, &err)) return err;
        if (!rp.empty()) filter_rp_low = tt_ascii_lower_str(tt_u16_to_utf8(rp.data(), rp.size()));
    }

    if (!platform_auth_enabled()) return HR_NTE_NOT_FOUND_;

    std::string vp = vault_path();
    std::vector<stored_cred> recs;
    {
        vault_lock vl(vp);
        if (!vl.locked || !vault_load(vp, recs)) {
            for (auto &r : recs) cleanse_cred(r);
            return HR_E_FAIL_;
        }
    }

    std::vector<stored_cred> matched;
    for (auto &r : recs) {
        if (filter_rp_low.empty() || r.rp_id_lower == filter_rp_low)
            matched.push_back(std::move(r));
        else
            cleanse_cred(r);
    }
    if (matched.empty()) return HR_NTE_NOT_FOUND_;

    /* Single packed allocation so WebAuthNFreePlatformCredentialList frees everything cleanly */
    auto align8 = [](size_t n) { return (n + 7u) & ~(size_t)7u; };
    size_t sz = align8(sizeof(WA_CRED_DETAILS_LIST)) +
                align8(matched.size() * sizeof(WA_CRED_DETAILS *));
    for (const auto &c : matched) {
        sz += align8(sizeof(WA_CRED_DETAILS));
        sz += align8(sizeof(WA_RP_INFO));
        sz += align8(sizeof(WA_USER_INFO));
        sz += align8(c.cred_id.size());
        sz += align8((c.rp_id.size() + 1) * 2);
        sz += align8((c.rp_name.size() + 1) * 2);
        sz += align8(c.user_id.size());
        sz += align8((c.user_name.size() + 1) * 2);
        sz += align8((c.user_display.size() + 1) * 2);
    }

    BYTE *mem = (BYTE *)tt_heap_alloc(sz, true);
    if (!mem) {
        for (auto &c : matched) cleanse_cred(c);
        return HR_E_OUTOFMEMORY_;
    }
    BYTE *cur = mem;
    auto take = [&](size_t n) -> BYTE * {
        BYTE *p = cur;
        cur += align8(n);
        return p;
    };
    auto copy_u16 = [&](const std::u16string &s) -> const WCHAR * {
        BYTE *p = take((s.size() + 1) * 2);
        memcpy(p, s.data(), s.size() * 2);
        memset(p + s.size() * 2, 0, 2);
        return (const WCHAR *)p;
    };

    auto *list = (WA_CRED_DETAILS_LIST *)take(sizeof(WA_CRED_DETAILS_LIST));
    list->cCredentialDetails = (DWORD)matched.size();
    list->ppCredentialDetails = (WA_CRED_DETAILS **)take(matched.size() * sizeof(WA_CRED_DETAILS *));

    for (size_t i = 0; i < matched.size(); i++) {
        const stored_cred &c = matched[i];
        auto *det = (WA_CRED_DETAILS *)take(sizeof(WA_CRED_DETAILS));
        auto *rp = (WA_RP_INFO *)take(sizeof(WA_RP_INFO));
        auto *us = (WA_USER_INFO *)take(sizeof(WA_USER_INFO));

        det->dwVersion = 2; /* WEBAUTHN_CREDENTIAL_DETAILS_VERSION_2 */
        det->cbCredentialID = (DWORD)c.cred_id.size();
        if (!c.cred_id.empty()) {
            det->pbCredentialID = take(c.cred_id.size());
            memcpy(det->pbCredentialID, c.cred_id.data(), c.cred_id.size());
        }
        rp->dwVersion = 1;
        rp->pwszId = copy_u16(c.rp_id);
        rp->pwszName = c.rp_name.empty() ? nullptr : copy_u16(c.rp_name);
        det->pRpInformation = rp;

        us->dwVersion = 1;
        us->cbId = (DWORD)c.user_id.size();
        if (!c.user_id.empty()) {
            us->pbId = take(c.user_id.size());
            memcpy(us->pbId, c.user_id.data(), c.user_id.size());
        }
        us->pwszName = c.user_name.empty() ? nullptr : copy_u16(c.user_name);
        us->pwszDisplayName = c.user_display.empty() ? nullptr : copy_u16(c.user_display);
        det->pUserInformation = us;
        det->bRemovable = FALSE;
        det->bBackedUp = FALSE;
        list->ppCredentialDetails[i] = det;
    }

    for (auto &c : matched) cleanse_cred(c);
    {
        tt::ScopedLock l(g_wa_lock);
        if (!set_insert_oom_ok(g_live_credlist)) { l.unlock(); tt_heap_free(mem); return HR_E_OUTOFMEMORY_; }
        g_live_credlist.insert(list);
    }
    *ppCredentialDetailsList = list;
    return HR_OK_;
}

static WINAPI void tt_WebAuthNFreePlatformCredentialList(WA_CRED_DETAILS_LIST *pList)
{
    if (!pList) return;
    {
        tt::ScopedLock l(g_wa_lock);
        auto it = g_live_credlist.find(pList);
        if (it == g_live_credlist.end()) return;
        g_live_credlist.erase(it);
    }
    size_t sz = tt_heap_size(pList);
    if (sz != (size_t)-1) {
        OPENSSL_cleanse(pList, sz);
        tt_heap_free(pList);
    }
}

static WINAPI HRESULT tt_WebAuthNDeletePlatformCredential(DWORD cbCredentialId, const BYTE *pbCredentialId)
{
    if (cbCredentialId == 0 || cbCredentialId > WA_MAX_CRED_ID_LEN || !pbCredentialId)
        return HR_E_INVALIDARG_;
    if (!tt_mem_readable(pbCredentialId, cbCredentialId)) return HR_NOACCESS_;
    HRESULT err = HR_OK_;
    std::vector<BYTE> target;
    if (!copy_guest_bytes(pbCredentialId, cbCredentialId, target, &err)) return err;

    if (!platform_auth_enabled()) return HR_NTE_NOT_FOUND_;

    std::string vp = vault_path();
    vault_lock vl(vp);
    std::vector<stored_cred> recs;
    if (!vl.locked || !vault_load(vp, recs)) {
        for (auto &r : recs) cleanse_cred(r);
        return HR_E_FAIL_;
    }
    size_t before = recs.size();
    for (size_t i = recs.size(); i-- > 0;) {
        if (recs[i].cred_id == target) {
            cleanse_cred(recs[i]);
            recs.erase(recs.begin() + (long)i);
        }
    }
    if (recs.size() == before) {
        for (auto &r : recs) cleanse_cred(r);
        return HR_NTE_NOT_FOUND_;
    }
    bool saved = vault_save(vp, recs);
    for (auto &r : recs) cleanse_cred(r);
    return saved ? HR_OK_ : HR_E_FAIL_;
}

TT_EXPORTS("webauthn", webauthn_api,
    TT_X(WebAuthNGetApiVersionNumber),
    TT_X(WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable),
    TT_X(WebAuthNGetErrorName),
    TT_X(WebAuthNGetW3CExceptionDOMError),
    TT_X(WebAuthNGetCancellationId),
    TT_X(WebAuthNCancelCurrentOperation),
    TT_X(WebAuthNAuthenticatorMakeCredential),
    TT_X(WebAuthNAuthenticatorGetAssertion),
    TT_X(WebAuthNFreeCredentialAttestation),
    TT_X(WebAuthNFreeAssertion),
    TT_X(WebAuthNGetPlatformCredentialList),
    TT_X(WebAuthNFreePlatformCredentialList),
    TT_X(WebAuthNDeletePlatformCredential))
