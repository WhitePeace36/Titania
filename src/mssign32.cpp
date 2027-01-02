/*
 * mssign32.dll: Authenticode signing, MS-PVK private key load/save/context,
 * certificate-provider helpers, and timestamp request/response APIs.
 *
 * Implements all 28 mssign32 exports (+ DllRegisterServer / DllUnregisterServer):
 *   - Real MS-PVK binary format (magic 0xB0B5F11E, unencrypted & RC4/SHA1-PBKDF1
 *     encrypted 128-bit/40-bit) round-tripped with CryptoAPI PRIVATEKEYBLOB,
 *     wiping key/password buffers with explicit_bzero().
 *   - Real PE Authenticode signing (SignerSign / SignerSignEx / SignerFreeSignerContext)
 *     building SpcIndirectDataContent + PKCS#7 SignedData via crypt32/OpenSSL and
 *     embedding into PE files via imagehlp!ImageAddCertificate.
 *   - Certificate/provider & timestamp helpers (GetCryptProvFromCert, FreeCryptProvFromCert,
 *     SpcGetCertFromKey, SignerCreateTimeStampRequest, SignerAddTimeStampResponse(Ex),
 *     SignerTimeStamp(Ex), SignError).
 */
#include "crypt_int.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/host_io.h"
#include "util/k32_alloc.h"
#include "util/str_conv.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <atomic>
#include <cstddef>

#define TT_CACHED_BUILTIN(dll, name) \
    ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/pkcs7.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_set>
#include <vector>

using namespace cr;

namespace {

constexpr DWORD PVK_MAGIC_                = 0xB0B5F11Eu;
constexpr DWORD PVK_NO_ENCRYPT_           = 0u;
constexpr DWORD PVK_RC4_PASSWORD_ENCRYPT_ = 1u;
constexpr DWORD PVK_SALT_LEN_             = 16u;
constexpr size_t PVK_HDR_SIZE_            = 24u;

constexpr DWORD PRIVATEKEYBLOB_           = 7u;
constexpr DWORD CUR_BLOB_VERSION_         = 2u;
constexpr DWORD CRYPT_EXPORTABLE_         = 0x00000001u;
constexpr DWORD CRYPT_NEWKEYSET_          = 0x00000008u;
constexpr DWORD CRYPT_DELETEKEYSET_       = 0x00000010u;
constexpr DWORD PROV_RSA_FULL_            = 1u;
constexpr DWORD PROV_RSA_AES_             = 24u;
constexpr DWORD AT_KEYEXCHANGE_           = 1u;
constexpr DWORD AT_SIGNATURE_             = 2u;

using HRESULT = LONG;
constexpr HRESULT S_OK_                   = 0;
constexpr DWORD ERROR_OUTOFMEMORY_        = 14u;
constexpr DWORD ERROR_WRITE_FAULT_        = 29u;
constexpr DWORD ERROR_READ_FAULT_         = 30u;
constexpr DWORD ERROR_INVALID_PASSWORD_   = 86u;
constexpr DWORD ERROR_FILE_NOT_FOUND_     = 2u;
constexpr DWORD ERROR_INSUFFICIENT_BUF_   = 122u;
constexpr DWORD ERROR_MORE_DATA_          = 234u;
constexpr HRESULT E_UNEXPECTED_           = (HRESULT)0x8000FFFFu;
constexpr HRESULT E_FAIL_                 = (HRESULT)0x80004005u;
constexpr HRESULT E_OUTOFMEMORY_          = (HRESULT)0x8007000Eu;
constexpr HRESULT TRUST_E_NOSIGNATURE_HR  = (HRESULT)0x800B0100u;

constexpr DWORD SIGNER_SUBJECT_FILE_      = 1u;
constexpr DWORD SIGNER_SUBJECT_BLOB_      = 2u;
constexpr DWORD SIGNER_CERT_SPC_FILE_     = 1u;
constexpr DWORD SIGNER_CERT_STORE_        = 2u;
constexpr DWORD SIGNER_CERT_SPC_CHAIN_    = 3u;
constexpr DWORD SIGNER_CERT_POLICY_STORE_ = 0x1u;
constexpr DWORD SIGNER_CERT_POLICY_CHAIN_ = 0x2u;
constexpr DWORD PVK_TYPE_FILE_NAME_       = 1u;
constexpr DWORD PVK_TYPE_KEYCONTAINER_    = 2u;

constexpr DWORD CALG_SHA1_                = 0x00008004u;
constexpr DWORD CALG_SHA_256_             = 0x0000800Cu;
constexpr DWORD CALG_SHA_384_             = 0x0000800Du;
constexpr DWORD CALG_SHA_512_             = 0x0000800Eu;

#pragma pack(push, 8)
struct SIGNER_CONTEXT_ {
    DWORD cbSize;
    DWORD cbBlob;
    BYTE *pbBlob;
};

struct SIGNER_FILE_INFO_ {
    DWORD cbSize;
    const WCHAR *pwszFileName;
    HANDLE hFile;
};

struct SIGNER_BLOB_INFO_ {
    DWORD cbSize;
    GUID_ *pGuidSubject;
    DWORD cbBlob;
    BYTE *pbBlob;
    const WCHAR *pwszDisplayName;
};

struct SIGNER_SUBJECT_INFO_ {
    DWORD cbSize;
    DWORD *pdwIndex;
    DWORD dwSubjectChoice;
    union {
        SIGNER_FILE_INFO_ *pSignerFileInfo;
        SIGNER_BLOB_INFO_ *pSignerBlobInfo;
    };
};

struct SIGNER_CERT_STORE_INFO_ {
    DWORD cbSize;
    const CERT_CONTEXT *pSigningCert;
    DWORD dwCertPolicy;
    void *hCertStore;
};

struct SIGNER_SPC_CHAIN_INFO_ {
    DWORD cbSize;
    const WCHAR *pwszSpcFile;
    DWORD dwCertPolicy;
    void *hCertStore;
};

struct SIGNER_CERT_ {
    DWORD cbSize;
    DWORD dwCertChoice;
    union {
        const WCHAR *pwszSpcFile;
        SIGNER_CERT_STORE_INFO_ *pCertStoreInfo;
        SIGNER_SPC_CHAIN_INFO_ *pSpcChainInfo;
    };
    HWND hwnd;
};

struct SIGNER_ATTR_AUTHCODE_ {
    DWORD cbSize;
    BOOL fCommercial;
    BOOL fIndividual;
    const WCHAR *pwszName;
    const WCHAR *pwszInfo;
};

struct SIGNER_SIGNATURE_INFO_ {
    DWORD cbSize;
    DWORD algidHash;
    DWORD dwAttrChoice;
    union {
        SIGNER_ATTR_AUTHCODE_ *pAttrAuthcode;
    };
    ATTRS *psAuthenticated;
    ATTRS *psUnauthenticated;
};

struct SIGNER_PROVIDER_INFO_ {
    DWORD cbSize;
    const WCHAR *pwszProviderName;
    DWORD dwProviderType;
    DWORD dwKeySpec;
    DWORD dwPvkChoice;
    union {
        WCHAR *pwszPvkFileName;
        WCHAR *pwszKeyContainer;
    };
};

struct WIN_CERTIFICATE_HDR_ {
    DWORD dwLength;
    WORD wRevision;
    WORD wCertificateType;
    BYTE bCertificate[1];
};
#pragma pack(pop)

static_assert(sizeof(SIGNER_CONTEXT_) == (TT_64 ? 16 : 12), "SIGNER_CONTEXT ABI size");
static_assert(sizeof(SIGNER_FILE_INFO_) == (TT_64 ? 24 : 12), "SIGNER_FILE_INFO ABI size");
static_assert(sizeof(SIGNER_SUBJECT_INFO_) == (TT_64 ? 32 : 16), "SIGNER_SUBJECT_INFO ABI size");
static_assert(sizeof(SIGNER_CERT_) == (TT_64 ? 24 : 16), "SIGNER_CERT ABI size");
static_assert(sizeof(SIGNER_SIGNATURE_INFO_) == (TT_64 ? 40 : 24), "SIGNER_SIGNATURE_INFO ABI size");
static_assert(sizeof(SIGNER_PROVIDER_INFO_) == (TT_64 ? 40 : 24), "SIGNER_PROVIDER_INFO ABI size");

/* Tracked allocations (temporary container names, provider names, SIGNER_CONTEXTs) */
pthread_mutex_t g_sign_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<void *> g_owned_local_ptrs;
std::unordered_set<SIGNER_CONTEXT_ *> g_signer_contexts;
std::atomic<uint64_t> g_tmp_seq{ 1 };

void *alloc_tracked_local(size_t n)
{
    void *p = tt_LocalAlloc(0x0040 /* LPTR */, n ? n : 1u);
    if (!p) return nullptr;
    bool tracked = false;
    {
        tt::SysvScopedLock l(g_sign_lock);
        if (tt::try_hash_insert_probe(g_owned_local_ptrs)) {
            g_owned_local_ptrs.insert(p);
            tracked = true;
        }
    }
    if (!tracked) {
        tt_LocalFree(p);
        return nullptr;
    }
    return p;
}

void free_tracked_local(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_sign_lock);
        auto it = g_owned_local_ptrs.find(p);
        if (it != g_owned_local_ptrs.end()) {
            g_owned_local_ptrs.erase(it);
            owned = true;
        }
    }
    if (!owned) return;
    tt_LocalFree(p);
}

/* Safe LE readers/writers */
inline uint32_t rd32_le(const uint8_t *p) { return tt_rd32_le(p); }
inline void wr32_le(uint8_t *p, uint32_t v) { tt_wr32_le(p, v); }

bool read_safe_wstr(const WCHAR *ws, std::vector<WCHAR> &out)
{
    out.clear();
    if (!ws) return true;
    std::u16string tmp;
    if (!tt_peek_guest_wstr(ws, tmp, false)) return false;
    size_t want = 0;
    if (!tt::checked_add(tmp.size(), (size_t)1, &want) || !tt::try_vec_grow(out, want)) return false;
    out.assign(reinterpret_cast<const WCHAR *>(tmp.data()),
               reinterpret_cast<const WCHAR *>(tmp.data()) + tmp.size());
    out.push_back(0);
    return true;
}

bool read_safe_astr(const char *s, std::string &out)
{
    return tt_peek_guest_astr(s, out, true);
}

HRESULT hresult_from_err(DWORD err)
{
    if (err == 0) return E_UNEXPECTED_;
    if (err & 0x80000000u) return (HRESULT)err;
    return (HRESULT)(0x80070000u | (err & 0xFFFFu));
}

/* Safe file open + read via tt_win_to_unix + O_NOFOLLOW + EINTR */
bool read_win_file_nofollow(const WCHAR *win_path, std::vector<uint8_t> &out)
{
    out.clear();
    if (!win_path) return false;
    std::vector<WCHAR> wcopy;
    if (!read_safe_wstr(win_path, wcopy) || wcopy.size() <= 1) return false;
    std::string u8 = w2u(wcopy.data());
    char *unix_path = tt_win_to_unix(u8.c_str());
    if (!unix_path) return false;
    bool ok = tt_read_regular_file(unix_path, out, SIZE_MAX, true);
    free(unix_path);
    return ok;
}

/* Read bytes from a Windows HANDLE using ReadFile, wiping temporary stack chunks */
bool read_win_handle(HANDLE hFile, std::vector<uint8_t> &out)
{
    out.clear();
    if (!hFile || hFile == (HANDLE)(intptr_t)-1) return false;
    uint8_t chunk[2048];
    for (;;) {
        DWORD got = 0;
        if (!tt_file_read_host(hFile, chunk, sizeof chunk, &got, nullptr)) {
            explicit_bzero(chunk, sizeof chunk);
            if (!out.empty()) explicit_bzero(out.data(), out.size());
            out.clear();
            return false;
        }
        if (got == 0) break;
        size_t next_sz = 0;
        if (!tt::checked_add(out.size(), (size_t)got, &next_sz) ||
            !tt::try_vec_grow(out, next_sz)) {
            explicit_bzero(chunk, sizeof chunk);
            if (!out.empty()) explicit_bzero(out.data(), out.size());
            out.clear();
            return false;
        }
        out.insert(out.end(), chunk, chunk + got);
    }
    explicit_bzero(chunk, sizeof chunk);
    return true;
}

bool check_win_path_regular_nofollow(const WCHAR *win_path)
{
    std::vector<WCHAR> wcopy;
    if (!win_path || !read_safe_wstr(win_path, wcopy) || wcopy.size() <= 1) return false;
    std::string u8 = w2u(wcopy.data());
    char *unix_path = tt_win_to_unix(u8.c_str());
    if (!unix_path) return false;
    struct stat st{};
    bool ok = (lstat(unix_path, &st) == 0 && S_ISREG(st.st_mode));
    free(unix_path);
    return ok;
}

bool write_win_handle(HANDLE hFile, const uint8_t *data, size_t len)
{
    if (!hFile || hFile == (HANDLE)(intptr_t)-1) return false;
    size_t off = 0;
    while (off < len) {
        DWORD step = (len - off > 0x100000u) ? 0x100000u : (DWORD)(len - off);
        DWORD written = 0;
        if (!tt_file_write_host(hFile, data + off, step, &written, nullptr) || written == 0) return false;
        off += written;
    }
    return true;
}

/* ---- MS-PVK RC4 / SHA-1 PBKDF1 ---- */
bool pvk_derive_sha1(const uint8_t *salt, size_t salt_len, const char *pw, size_t pw_len, uint8_t digest[20])
{
    EVP_MD *md = md_fetch("SHA1");
    if (!md) return false;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int dlen = 0;
    bool ok = ctx &&
              EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
              EVP_DigestUpdate(ctx, salt, salt_len) == 1 &&
              (pw_len == 0 || EVP_DigestUpdate(ctx, pw, pw_len) == 1) &&
              EVP_DigestFinal_ex(ctx, digest, &dlen) == 1 && dlen == 20;
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    return ok;
}

bool pvk_rc4_crypt(const uint8_t key[16], const uint8_t *in, size_t len, uint8_t *out)
{
    EVP_CIPHER *rc4 = cipher_fetch("RC4");
    if (!rc4) return false;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    bool ok = ctx &&
              EVP_EncryptInit_ex(ctx, rc4, nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_set_key_length(ctx, 16) == 1 &&
              EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, nullptr) == 1;
    size_t in_off = 0, out_off = 0;
    while (ok && in_off < len) {
        constexpr size_t kChunk = 0x40000000u; /* 1 GiB <= INT_MAX */
        int step = (int)((len - in_off) > kChunk ? kChunk : (len - in_off));
        int outl = 0;
        ok = EVP_EncryptUpdate(ctx, out + out_off, &outl, in + in_off, step) == 1 && outl >= 0;
        if (ok) {
            in_off += (size_t)step;
            out_off += (size_t)outl;
        }
    }
    if (ok) {
        int outl2 = 0;
        ok = EVP_EncryptFinal_ex(ctx, out + out_off, &outl2) == 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(rc4);
    return ok;
}

bool valid_decrypted_pvk_body(const uint8_t *body, size_t body_len)
{
    if (body_len < 12) return false;
    uint32_t magic = rd32_le(body);
    if (magic != 0x32415352u /* "RSA2" */ && magic != 0x32535344u /* "DSS2" */) return false;
    uint32_t bitlen = rd32_le(body + 4);
    return bitlen >= 256u && bitlen <= 16384u && (bitlen & 7u) == 0;
}

bool pvk_build_memory(ULONG_PTR hCryptProv, DWORD dwKeySpec, const std::string &password,
                      bool encrypt, std::vector<uint8_t> &out)
{
    out.clear();
    if (!hCryptProv || !capi_is_prov(hCryptProv)) return fail(NTE_BAD_UID_), false;

    typedef BOOL (WINAPI *getkey_t)(ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *export_t)(ULONG_PTR, ULONG_PTR, DWORD, DWORD, BYTE *, DWORD *);
    typedef BOOL (WINAPI *destroy_t)(ULONG_PTR);
    auto getkey = (getkey_t)TT_CACHED_BUILTIN("advapi32", "CryptGetUserKey");
    auto expkey = (export_t)TT_CACHED_BUILTIN("advapi32", "CryptExportKey");
    auto dstkey = (destroy_t)TT_CACHED_BUILTIN("advapi32", "CryptDestroyKey");
    if (!getkey || !expkey || !dstkey) return fail(NTE_FAIL_), false;

    DWORD spec = dwKeySpec ? dwKeySpec : AT_SIGNATURE_;
    ULONG_PTR hKey = 0;
    if (!getkey(hCryptProv, spec, &hKey)) return false;

    DWORD blob_len = 0;
    if (!expkey(hKey, 0, PRIVATEKEYBLOB_, 0, nullptr, &blob_len) || blob_len < 20u) {
        dstkey(hKey);
        if (!tt_get_last_error()) tt_set_last_error(NTE_BAD_KEY_);
        return false;
    }
    std::vector<uint8_t> blob;
    if (!tt::try_vec_grow(blob, blob_len)) {
        dstkey(hKey);
        return fail(ERROR_OUTOFMEMORY_), false;
    }
    blob.resize(blob_len);
    if (!expkey(hKey, 0, PRIVATEKEYBLOB_, 0, blob.data(), &blob_len) || blob_len < 20u || blob_len > blob.size()) {
        explicit_bzero(blob.data(), blob.size());
        dstkey(hKey);
        if (!tt_get_last_error()) tt_set_last_error(NTE_BAD_DATA__);
        return false;
    }
    dstkey(hKey);
    blob.resize(blob_len);

    uint8_t salt[PVK_SALT_LEN_] = {};
    DWORD enc_type = PVK_NO_ENCRYPT_;
    DWORD cb_salt = 0;
    std::vector<uint8_t> body_out;
    if (!tt::try_vec_grow(body_out, blob.size() - 8u)) {
        explicit_bzero(blob.data(), blob.size());
        return fail(ERROR_OUTOFMEMORY_), false;
    }
    body_out.assign(blob.begin() + 8, blob.end());

    if (encrypt && !password.empty()) {
        if (RAND_bytes(salt, (int)PVK_SALT_LEN_) != 1) {
            explicit_bzero(blob.data(), blob.size());
            explicit_bzero(body_out.data(), body_out.size());
            return fail(NTE_FAIL_), false;
        }
        uint8_t digest[20] = {};
        bool ok = pvk_derive_sha1(salt, PVK_SALT_LEN_, password.data(), password.size(), digest);
        if (ok) ok = pvk_rc4_crypt(digest, blob.data() + 8, blob.size() - 8, body_out.data());
        explicit_bzero(digest, sizeof digest);
        if (!ok) {
            explicit_bzero(blob.data(), blob.size());
            explicit_bzero(body_out.data(), body_out.size());
            return fail(NTE_FAIL_), false;
        }
        enc_type = PVK_RC4_PASSWORD_ENCRYPT_;
        cb_salt = PVK_SALT_LEN_;
    }

    size_t total = 0;
    if (!tt::checked_add<size_t>(PVK_HDR_SIZE_, cb_salt, &total) ||
        !tt::checked_add(total, blob.size(), &total) ||
        !tt::try_vec_grow(out, total)) {
        explicit_bzero(blob.data(), blob.size());
        explicit_bzero(body_out.data(), body_out.size());
        return fail(ERROR_OUTOFMEMORY_), false;
    }
    out.resize(total, 0);
    wr32_le(out.data() + 0,  PVK_MAGIC_);
    wr32_le(out.data() + 4,  0u);
    wr32_le(out.data() + 8,  spec);
    wr32_le(out.data() + 12, enc_type);
    wr32_le(out.data() + 16, cb_salt);
    wr32_le(out.data() + 20, (uint32_t)blob.size());
    if (cb_salt) memcpy(out.data() + PVK_HDR_SIZE_, salt, cb_salt);
    memcpy(out.data() + PVK_HDR_SIZE_ + cb_salt, blob.data(), 8);
    memcpy(out.data() + PVK_HDR_SIZE_ + cb_salt + 8, body_out.data(), body_out.size());

    explicit_bzero(blob.data(), blob.size());
    explicit_bzero(body_out.data(), body_out.size());
    return true;
}

bool pvk_load_memory(ULONG_PTR hCryptProv, const uint8_t *data, size_t len,
                     const std::string &password, DWORD *pdwKeySpec)
{
    if (!hCryptProv || !capi_is_prov(hCryptProv)) return fail(NTE_BAD_UID_), false;
    if (!data || len < PVK_HDR_SIZE_) return fail(ERROR_INVALID_DATA), false;

    uint32_t magic    = rd32_le(data + 0);
    uint32_t reserved = rd32_le(data + 4);
    uint32_t keyspec  = rd32_le(data + 8);
    uint32_t enctype  = rd32_le(data + 12);
    uint32_t cbsalt   = rd32_le(data + 16);
    uint32_t cbpvk    = rd32_le(data + 20);

    if (magic != PVK_MAGIC_ || reserved != 0 || cbpvk < 20u)
        return fail(ERROR_INVALID_DATA), false;
    if (enctype != PVK_NO_ENCRYPT_ && enctype != PVK_RC4_PASSWORD_ENCRYPT_)
        return fail(NTE_BAD_ALGID_), false;
    if (enctype == PVK_RC4_PASSWORD_ENCRYPT_ && cbsalt == 0)
        return fail(ERROR_INVALID_DATA), false;

    size_t blob_off = 0, total = 0;
    if (!tt::checked_add<size_t>(PVK_HDR_SIZE_, cbsalt, &blob_off) ||
        !tt::checked_add<size_t>(blob_off, cbpvk, &total) || total > len)
        return fail(ERROR_INVALID_DATA), false;

    const uint8_t *salt = data + PVK_HDR_SIZE_;
    const uint8_t *raw_blob = data + blob_off;
    if (raw_blob[0] != PRIVATEKEYBLOB_ || raw_blob[1] != CUR_BLOB_VERSION_)
        return fail(NTE_BAD_DATA__), false;

    std::vector<uint8_t> plain;
    if (!tt::try_vec_grow(plain, cbpvk)) return fail(ERROR_OUTOFMEMORY_), false;
    plain.assign(raw_blob, raw_blob + cbpvk);
    if (enctype == PVK_RC4_PASSWORD_ENCRYPT_) {
        uint8_t digest[20] = {};
        if (!pvk_derive_sha1(salt, cbsalt, password.data(), password.size(), digest)) {
            explicit_bzero(plain.data(), plain.size());
            return fail(NTE_FAIL_), false;
        }
        /* Try 128-bit strong key first */
        bool dec_ok = pvk_rc4_crypt(digest, raw_blob + 8, cbpvk - 8, plain.data() + 8) &&
                      valid_decrypted_pvk_body(plain.data() + 8, cbpvk - 8);
        if (!dec_ok) {
            /* Fall back to weak 40-bit export key (digest[0..4] || 11 zeros) */
            uint8_t weak_key[16] = {};
            memcpy(weak_key, digest, 5);
            dec_ok = pvk_rc4_crypt(weak_key, raw_blob + 8, cbpvk - 8, plain.data() + 8) &&
                     valid_decrypted_pvk_body(plain.data() + 8, cbpvk - 8);
            explicit_bzero(weak_key, sizeof weak_key);
        }
        explicit_bzero(digest, sizeof digest);
        if (!dec_ok) {
            explicit_bzero(plain.data(), plain.size());
            return fail(ERROR_INVALID_PASSWORD_), false;
        }
    } else {
        if (!valid_decrypted_pvk_body(plain.data() + 8, cbpvk - 8)) {
            explicit_bzero(plain.data(), plain.size());
            return fail(NTE_BAD_DATA__), false;
        }
    }

    typedef BOOL (WINAPI *import_t)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *destroy_t)(ULONG_PTR);
    auto impkey = (import_t)TT_CACHED_BUILTIN("advapi32", "CryptImportKey");
    auto dstkey = (destroy_t)TT_CACHED_BUILTIN("advapi32", "CryptDestroyKey");
    if (!impkey || !dstkey) {
        explicit_bzero(plain.data(), plain.size());
        return fail(NTE_FAIL_), false;
    }

    ULONG_PTR hKey = 0;
    BOOL ok = impkey(hCryptProv, plain.data(), (DWORD)plain.size(), 0, CRYPT_EXPORTABLE_, &hKey);
    explicit_bzero(plain.data(), plain.size());
    if (!ok) return false;
    dstkey(hKey);

    if (pdwKeySpec) *pdwKeySpec = keyspec ? keyspec : AT_SIGNATURE_;
    return true;
}

std::string make_tmp_container_name()
{
    uint64_t seq = g_tmp_seq.fetch_add(1, std::memory_order_relaxed);
    char buf[64];
    snprintf(buf, sizeof buf, "tt_pvk_%u_%llu", (unsigned)getpid(), (unsigned long long)seq);
    return buf;
}

bool acquire_tmp_pvk_context(const WCHAR *prov_name, DWORD prov_type,
                             const uint8_t *pvk_data, size_t pvk_len,
                             const std::string &password,
                             DWORD *pdwKeySpec, ULONG_PTR *phCryptProv,
                             std::string &tmp_name_out)
{
    typedef BOOL (WINAPI *acq_t)(ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
    typedef BOOL (WINAPI *rel_t)(ULONG_PTR, DWORD);
    auto acq = (acq_t)TT_CACHED_BUILTIN("advapi32", "CryptAcquireContextW");
    auto rel = (rel_t)TT_CACHED_BUILTIN("advapi32", "CryptReleaseContext");
    if (!acq || !rel) return fail(NTE_FAIL_), false;

    DWORD pt = prov_type ? prov_type : PROV_RSA_FULL_;
    tmp_name_out = make_tmp_container_name();
    std::vector<WCHAR> wtmp = u2w(tmp_name_out);

    ULONG_PTR hProv = 0;
    if (!acq(&hProv, wtmp.data(), prov_name, pt, CRYPT_NEWKEYSET_)) return false;
    if (!pvk_load_memory(hProv, pvk_data, pvk_len, password, pdwKeySpec)) {
        DWORD err = tt_get_last_error();
        rel(hProv, 0);
        ULONG_PTR dummy = 0;
        acq(&dummy, wtmp.data(), prov_name, pt, CRYPT_DELETEKEYSET_);
        tt_set_last_error(err);
        return false;
    }
    *phCryptProv = hProv;
    return true;
}

void release_tmp_pvk_context(ULONG_PTR hCryptProv, const WCHAR *prov_name, DWORD prov_type, const WCHAR *tmp_name)
{
    typedef BOOL (WINAPI *acq_t)(ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
    typedef BOOL (WINAPI *rel_t)(ULONG_PTR, DWORD);
    auto acq = (acq_t)TT_CACHED_BUILTIN("advapi32", "CryptAcquireContextW");
    auto rel = (rel_t)TT_CACHED_BUILTIN("advapi32", "CryptReleaseContext");
    if (hCryptProv && rel) rel(hCryptProv, 0);
    if (tmp_name && acq) {
        std::vector<WCHAR> wtmp, wprov;
        if (read_safe_wstr(tmp_name, wtmp) && wtmp.size() > 1) {
            const WCHAR *pn = nullptr;
            if (prov_name && read_safe_wstr(prov_name, wprov) && wprov.size() > 1) pn = wprov.data();
            DWORD pt = prov_type ? prov_type : PROV_RSA_FULL_;
            ULONG_PTR dummy = 0;
            acq(&dummy, wtmp.data(), pn, pt, CRYPT_DELETEKEYSET_);
        }
    }
}

/* ---- Authenticode DER builders ---- */
const char *hash_oid_from_algid(DWORD algid)
{
    switch (algid) {
    case CALG_SHA1_:    return "1.3.14.3.2.26";
    case CALG_SHA_384_: return "2.16.840.1.101.3.4.2.2";
    case CALG_SHA_512_: return "2.16.840.1.101.3.4.2.3";
    case CALG_SHA_256_:
    default:            return "2.16.840.1.101.3.4.2.1";
    }
}

std::vector<uint8_t> build_spc_indirect_data_content(const char *hash_oid, const std::vector<uint8_t> &digest, bool is_pe)
{
    /* SpcPeImageData: SEQUENCE { flags BIT STRING (0), file [0] EXPLICIT { [2] EXPLICIT { [0] IMPLICIT "" } } } */
    std::vector<uint8_t> data_seq;
    if (is_pe) {
        append(data_seq, der_oid("1.3.6.1.4.1.311.2.1.15")); /* SPC_PE_IMAGE_DATA_OBJID */
        std::vector<uint8_t> pe_val;
        const uint8_t zero_bit[1] = { 0x00u };
        der_put(pe_val, 0x03u, zero_bit, 1); /* BIT STRING (0 bits) */
        std::vector<uint8_t> empty_str;
        der_put(empty_str, 0x80u, nullptr, 0); /* [0] IMPLICIT BMPString "" */
        std::vector<uint8_t> link_file = der_wrap(0xA2u, empty_str);
        std::vector<uint8_t> link_opt  = der_wrap(0xA0u, link_file);
        append(pe_val, link_opt);
        append(data_seq, der_wrap(0x30u, pe_val));
    } else {
        append(data_seq, der_oid("1.3.6.1.4.1.311.2.1.25")); /* SPC_CAB_DATA / generic */
        der_put(data_seq, 0x05u, nullptr, 0);
    }

    /* DigestInfo: SEQUENCE { AlgorithmIdentifier { OID, NULL }, OCTET STRING digest } */
    std::vector<uint8_t> alg_seq;
    append(alg_seq, der_oid(hash_oid));
    der_put(alg_seq, 0x05u, nullptr, 0);
    std::vector<uint8_t> dig_info;
    append(dig_info, der_wrap(0x30u, alg_seq));
    der_put(dig_info, 0x04u, digest.data(), digest.size());

    std::vector<uint8_t> spc;
    append(spc, der_wrap(0x30u, data_seq));
    append(spc, der_wrap(0x30u, dig_info));
    return der_wrap(0x30u, spc);
}

struct SafeAttrSet {
    std::vector<std::string> oids;
    std::vector<std::vector<tt::TryBuf>> vals;
    std::vector<std::vector<BLOB>> val_blobs;
    std::vector<ATTR> attrs;
};

bool probe_and_copy_attrs(const ATTRS *src, SafeAttrSet &dst)
{
    if (!src) return true;
    ATTRS attrs_s{};
    if (!tt_peek_copy(&attrs_s, src, sizeof attrs_s)) return false;
    if (attrs_s.cAttr == 0) return true;
    if (!attrs_s.rgAttr) return false;
    size_t attr_bytes = 0;
    if (!tt::checked_mul<size_t>(attrs_s.cAttr, sizeof(ATTR), &attr_bytes) ||
        !tt_mem_readable(attrs_s.rgAttr, attr_bytes))
        return false;
    if (!tt::try_vec_grow(dst.oids, attrs_s.cAttr) ||
        !tt::try_vec_grow(dst.vals, attrs_s.cAttr))
        return false;
    BYTE chunk[2048];
    for (DWORD i = 0; i < attrs_s.cAttr; i++) {
        ATTR a{};
        if (!tt_peek_copy(&a, attrs_s.rgAttr + i, sizeof a)) return false;
        std::string oid;
        if (!a.pszObjId || !read_safe_astr(a.pszObjId, oid) || oid.empty()) return false;
        if (a.cValue && !a.rgValue) return false;
        size_t vb_bytes = 0;
        if (a.cValue && (!tt::checked_mul<size_t>(a.cValue, sizeof(BLOB), &vb_bytes) ||
                         !tt_mem_readable(a.rgValue, vb_bytes)))
            return false;
        dst.oids.push_back(std::move(oid));
        dst.vals.emplace_back();
        if (a.cValue && !tt::try_vec_grow(dst.vals.back(), a.cValue))
            return false;
        for (DWORD j = 0; j < a.cValue; j++) {
            BLOB b{};
            if (!tt_peek_copy(&b, a.rgValue + j, sizeof b)) return false;
            if (b.cbData && (!b.pbData || !tt_mem_readable(b.pbData, b.cbData) || !tt::can_alloc_hw(b.cbData)))
                return false;
            tt::TryBuf tb;
            size_t off = 0;
            while (off < b.cbData) {
                size_t n = std::min<size_t>(sizeof chunk, (size_t)b.cbData - off);
                if (!tt_peek_copy(chunk, b.pbData + off, n) || !tb.append(chunk, n))
                    return false;
                off += n;
            }
            dst.vals.back().push_back(std::move(tb));
        }
    }
    return true;
}

bool finalize_safe_attrs(SafeAttrSet &s)
{
    s.val_blobs.clear();
    s.attrs.clear();
    if (!tt::try_vec_grow(s.val_blobs, s.oids.size()) ||
        !tt::try_vec_grow(s.attrs, s.oids.size()))
        return false;
    s.val_blobs.resize(s.oids.size());
    s.attrs.resize(s.oids.size());
    for (size_t i = 0; i < s.oids.size(); i++) {
        auto &bl = s.val_blobs[i];
        if (!tt::try_vec_grow(bl, s.vals[i].size())) return false;
        bl.resize(s.vals[i].size());
        for (size_t j = 0; j < s.vals[i].size(); j++) {
            bl[j].cbData = (DWORD)s.vals[i][j].size();
            bl[j].pbData = s.vals[i][j].size() ? (BYTE *)const_cast<char *>(s.vals[i][j].data()) : nullptr;
        }
        s.attrs[i].pszObjId = s.oids[i].data();
        s.attrs[i].cValue = (DWORD)bl.size();
        s.attrs[i].rgValue = bl.empty() ? nullptr : bl.data();
    }
    return true;
}

struct SafeCertSnap {
    CERT_CONTEXT ctx{};
    CERT_INFO ci{};
    tt::TryBuf der, issuer, serial, spki_params, spki_pub;
    std::string spki_oid;
};

bool snapshot_cert_context(const CERT_CONTEXT *c, SafeCertSnap &out)
{
    if (!c || !tt_peek_copy(&out.ctx, c, sizeof out.ctx)) return false;
    if (out.ctx.cbCertEncoded == 0 || !out.ctx.pbCertEncoded ||
        !out.der.resize(out.ctx.cbCertEncoded) ||
        !tt_probe_peek_copy(out.der.bytes(), out.ctx.pbCertEncoded, out.ctx.cbCertEncoded))
        return false;
    out.ctx.pbCertEncoded = out.der.bytes();
    if (!out.ctx.pCertInfo || !tt_peek_copy(&out.ci, out.ctx.pCertInfo, sizeof out.ci)) return false;
    if (out.ci.Issuer.cbData) {
        if (!out.ci.Issuer.pbData || !out.issuer.resize(out.ci.Issuer.cbData) ||
            !tt_probe_peek_copy(out.issuer.bytes(), out.ci.Issuer.pbData, out.ci.Issuer.cbData))
            return false;
        out.ci.Issuer.pbData = out.issuer.bytes();
    }
    if (out.ci.SerialNumber.cbData) {
        if (!out.ci.SerialNumber.pbData || !out.serial.resize(out.ci.SerialNumber.cbData) ||
            !tt_probe_peek_copy(out.serial.bytes(), out.ci.SerialNumber.pbData, out.ci.SerialNumber.cbData))
            return false;
        out.ci.SerialNumber.pbData = out.serial.bytes();
    }
    ALGID &spki_alg = out.ci.SubjectPublicKeyInfo.Algorithm;
    if (spki_alg.pszObjId) {
        if (!tt_peek_guest_astr(spki_alg.pszObjId, out.spki_oid))
            return false;
        spki_alg.pszObjId = const_cast<char *>(out.spki_oid.c_str());
    }
    if (spki_alg.Parameters.cbData) {
        if (!spki_alg.Parameters.pbData || !out.spki_params.resize(spki_alg.Parameters.cbData) ||
            !tt_probe_peek_copy(out.spki_params.bytes(), spki_alg.Parameters.pbData, spki_alg.Parameters.cbData))
            return false;
        spki_alg.Parameters.pbData = out.spki_params.bytes();
    }
    if (out.ci.SubjectPublicKeyInfo.PublicKey.cbData) {
        if (!out.ci.SubjectPublicKeyInfo.PublicKey.pbData ||
            !out.spki_pub.resize(out.ci.SubjectPublicKeyInfo.PublicKey.cbData) ||
            !tt_probe_peek_copy(out.spki_pub.bytes(), out.ci.SubjectPublicKeyInfo.PublicKey.pbData,
                                out.ci.SubjectPublicKeyInfo.PublicKey.cbData))
            return false;
        out.ci.SubjectPublicKeyInfo.PublicKey.pbData = out.spki_pub.bytes();
    }
    out.ctx.pCertInfo = &out.ci;
    return true;
}

std::vector<uint8_t> build_spc_opus_info(const SIGNER_SIGNATURE_INFO_ *sig_info)
{
    /* SpcSpOpusInfo ::= SEQUENCE { programName [0] EXPLICIT SpcString OPTIONAL, moreInfo [1] EXPLICIT SpcLink OPTIONAL } */
    std::vector<uint8_t> body;
    SIGNER_ATTR_AUTHCODE_ ac{};
    if (sig_info && sig_info->dwAttrChoice == 1 /* SIGNER_AUTHCODE_ATTR */ &&
        sig_info->pAttrAuthcode && tt_peek_copy(&ac, sig_info->pAttrAuthcode, sizeof(ac))) {
        std::vector<WCHAR> wname;
        if (ac.pwszName && read_safe_wstr(ac.pwszName, wname) && wname.size() > 1) {
            size_t nchars = wname.size() - 1;
            std::vector<uint8_t> bmp(nchars * 2u);
            for (size_t i = 0; i < nchars; i++) {
                bmp[2u * i]     = (uint8_t)(wname[i] >> 8);
                bmp[2u * i + 1] = (uint8_t)(wname[i] & 0xFFu);
            }
            std::vector<uint8_t> spc_str;
            der_put(spc_str, 0x80u, bmp.data(), bmp.size()); /* [0] IMPLICIT BMPString */
            append(body, der_wrap(0xA0u, spc_str));
        }
        std::vector<WCHAR> wurl;
        if (ac.pwszInfo && read_safe_wstr(ac.pwszInfo, wurl) && wurl.size() > 1) {
            std::string url8 = w2u(wurl.data());
            std::vector<uint8_t> link;
            der_put(link, 0x80u, (const BYTE *)url8.data(), url8.size()); /* [0] IMPLICIT IA5String url */
            append(body, der_wrap(0xA1u, link));
        }
    }
    return der_wrap(0x30u, body);
}

/* Sign SpcIndirectDataContent into a real PKCS#7 SignedData blob */
bool sign_authenticode_pkcs7(const std::vector<uint8_t> &spc_der,
                             const CERT_CONTEXT *signing_cert,
                             ULONG_PTR hCryptProv, DWORD dwKeySpec,
                             const char *hash_oid,
                             const std::vector<const CERT_CONTEXT *> &extra_certs,
                             const SIGNER_SIGNATURE_INFO_ *sig_info,
                             std::vector<uint8_t> &pkcs7_out)
{
    pkcs7_out.clear();
    SafeCertSnap sign_snap;
    if (!snapshot_cert_context(signing_cert, sign_snap) || !hCryptProv) return false;

    SafeAttrSet auth_set, unauth_set;
    if (!probe_and_copy_attrs(sig_info ? sig_info->psAuthenticated : nullptr, auth_set) ||
        !probe_and_copy_attrs(sig_info ? sig_info->psUnauthenticated : nullptr, unauth_set))
        return fail(ERROR_INVALID_PARAMETER), false;

    /* Always include SPC_SP_OPUS_INFO_OBJID so crypt_cmsg_encode emits RFC 5652
     * contentType + messageDigest authenticated attributes required by WinVerifyTrust */
    bool has_opus = false;
    for (const auto &o : auth_set.oids) {
        if (o == "1.3.6.1.4.1.311.2.1.12") { has_opus = true; break; }
    }
    if (!has_opus) {
        std::vector<uint8_t> opus = build_spc_opus_info(sig_info);
        tt::TryBuf tb;
        if (!opus.empty() && !tb.append(opus.data(), opus.size()))
            return fail(ERROR_NOT_ENOUGH_MEMORY), false;
        auth_set.oids.emplace_back("1.3.6.1.4.1.311.2.1.12");
        auth_set.vals.emplace_back();
        auth_set.vals.back().push_back(std::move(tb));
    }
    if (!finalize_safe_attrs(auth_set) || !finalize_safe_attrs(unauth_set))
        return fail(ERROR_NOT_ENOUGH_MEMORY), false;

    struct SIGNER_ENCODE_INFO_ {
        DWORD cbSize;
        CERT_INFO *pCertInfo;
        ULONG_PTR hCryptProv;
        DWORD dwKeySpec;
        ALGID HashAlgorithm;
        void *pvHashAuxInfo;
        DWORD cAuthAttr;
        ATTR *rgAuthAttr;
        DWORD cUnauthAttr;
        ATTR *rgUnauthAttr;
    };
    struct SIGNED_ENCODE_INFO_ {
        DWORD cbSize;
        DWORD cSigners;
        SIGNER_ENCODE_INFO_ *rgSigners;
        DWORD cCertEncoded;
        BLOB *rgCertEncoded;
        DWORD cCrlEncoded;
        BLOB *rgCrlEncoded;
    };

    SIGNER_ENCODE_INFO_ se{};
    se.cbSize = sizeof se;
    se.pCertInfo = &sign_snap.ci;
    se.hCryptProv = hCryptProv;
    se.dwKeySpec = dwKeySpec;
    se.HashAlgorithm.pszObjId = (char *)hash_oid;
    if (!auth_set.attrs.empty()) {
        se.cAuthAttr = (DWORD)auth_set.attrs.size();
        se.rgAuthAttr = auth_set.attrs.data();
    }
    if (!unauth_set.attrs.empty()) {
        se.cUnauthAttr = (DWORD)unauth_set.attrs.size();
        se.rgUnauthAttr = unauth_set.attrs.data();
    }

    std::vector<SafeCertSnap> extra_snaps;
    std::vector<BLOB> cert_blobs;
    if (!tt::try_vec_grow(cert_blobs, 1)) return fail(ERROR_NOT_ENOUGH_MEMORY), false;
    cert_blobs.push_back(BLOB{ (DWORD)sign_snap.der.size(), sign_snap.der.bytes() });
    for (const CERT_CONTEXT *c : extra_certs) {
        SafeCertSnap es;
        if (!c || !snapshot_cert_context(c, es)) continue;
        if (es.der.size() == sign_snap.der.size() &&
            !memcmp(es.der.bytes(), sign_snap.der.bytes(), es.der.size()))
            continue;
        if (!tt::try_vec_grow(extra_snaps, extra_snaps.size() + 1))
            return fail(ERROR_NOT_ENOUGH_MEMORY), false;
        extra_snaps.push_back(std::move(es));
    }
    if (!tt::try_vec_grow(cert_blobs, 1 + extra_snaps.size()))
        return fail(ERROR_NOT_ENOUGH_MEMORY), false;
    for (auto &es : extra_snaps)
        cert_blobs.push_back(BLOB{ (DWORD)es.der.size(), es.der.bytes() });

    SIGNED_ENCODE_INFO_ si{};
    si.cbSize = sizeof si;
    si.cSigners = 1;
    si.rgSigners = &se;
    si.cCertEncoded = (DWORD)cert_blobs.size();
    si.rgCertEncoded = cert_blobs.data();

    void *hMsg = msg_open_encode(0x00010001u /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */,
                                 0, 2 /* CMSG_SIGNED */, &si, "1.3.6.1.4.1.311.2.1.4", false);
    if (!hMsg) return false;

    typedef BOOL (WINAPI *upd_t)(void *, const BYTE *, DWORD, BOOL);
    auto upd = (upd_t)TT_CACHED_BUILTIN("crypt32", "CryptMsgUpdate");
    bool ok = upd && upd(hMsg, spc_der.data(), (DWORD)spc_der.size(), TRUE);
    if (ok) {
        DWORD out_len = 0;
        ok = msg_get_param(hMsg, 2 /* CMSG_CONTENT_PARAM */, 0, nullptr, &out_len) && out_len > 0;
        if (ok) {
            pkcs7_out.resize(out_len);
            ok = msg_get_param(hMsg, 2 /* CMSG_CONTENT_PARAM */, 0, pkcs7_out.data(), &out_len) && out_len > 0;
            if (ok) pkcs7_out.resize(out_len);
        }
    }
    msg_close(hMsg);
    return ok;
}

} // namespace

/* ============================================================================
 * Exported mssign32 APIs (all 28 + DllRegisterServer / DllUnregisterServer)
 * ============================================================================ */

static WINAPI HRESULT tt_SignError(void)
{
    return hresult_from_err(tt_get_last_error());
}

#pragma pack(push, 2)
struct PvkPromptDlgTpl_ {
    DWORD style;
    DWORD dwExtendedStyle;
    WORD cdit;
    short x, y, cx, cy;
    WORD menu;
    WORD wndClass;
    WORD title;
};
#pragma pack(pop)

static WINAPI INT_PTR pvk_prompt_dlgproc(HWND hDlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == 0x0110u /* WM_INITDIALOG */) {
        typedef BOOL (WINAPI *end_t)(HWND, INT_PTR);
        auto fn = (end_t)TT_CACHED_BUILTIN("user32", "EndDialog");
        if (fn) fn(hDlg, 1);
        return TRUE;
    }
    return FALSE;
}
TT_IMAGE_PROCS("user32", dlgproc_pvk_prompt_u32, (void *)pvk_prompt_dlgproc)
TT_IMAGE_PROCS("mssign32", dlgproc_pvk_prompt, (void *)pvk_prompt_dlgproc)

static bool pvk_prompt_blocked(HWND hwndOwner)
{
    typedef HANDLE (WINAPI *gmh_t)(const WCHAR *);
    auto gmh = (gmh_t)TT_CACHED_BUILTIN("kernel32", "GetModuleHandleW");
    if (!gmh || !gmh((const WCHAR *)u"user32.dll")) return false;
    typedef INT_PTR (WINAPI *dlg_t)(HANDLE, const void *, HWND, void *, LPARAM);
    auto dlg = (dlg_t)TT_CACHED_BUILTIN("user32", "DialogBoxIndirectParamW");
    if (!dlg) return false;
    HWND valid_owner = nullptr;
    if (hwndOwner) {
        typedef BOOL (WINAPI *iswin_t)(HWND);
        auto iswin = (iswin_t)TT_CACHED_BUILTIN("user32", "IsWindow");
        if (iswin && iswin(hwndOwner)) valid_owner = hwndOwner;
    }
    DWORD saved_le = tt_get_last_error();
    PvkPromptDlgTpl_ tpl{};
    tpl.style = 0x80000000u; /* WS_POPUP (hidden) */
    bool blocked = dlg(nullptr, &tpl, valid_owner, (void *)pvk_prompt_dlgproc, 0) != 1;
    if (!blocked) tt_set_last_error(saved_le);
    return blocked;
}

static BOOL pvk_save_to_memory_impl(
    ULONG_PTR hCryptProv, DWORD dwKeySpec, HWND hwndOwner,
    const WCHAR *pwszKeyName, DWORD dwFlags, BYTE *pbData, DWORD *pcbData, bool check_prompt)
{
    DWORD init_cb = 0;
    if (!pcbData || !tt_mem_writable(pcbData, sizeof *pcbData) || !tt_peek_u32(pcbData, &init_cb))
        return fail(ERROR_INVALID_PARAMETER);
    if (pbData && init_cb && !tt_mem_writable(pbData, init_cb))
        return fail(ERROR_INVALID_PARAMETER);
    /* Win11 26100: PvkPrivateKeySaveToMemory prompts via modal dialog; WH_CBT HCBT_CREATEWND
     * rejection cancels the dialog, zeroes *pcbData, and fails with ERROR_CANCELLED. */
    if (check_prompt && pvk_prompt_blocked(hwndOwner)) {
        (void)tt_poke(pcbData, (DWORD)0);
        return fail(1223u /* ERROR_CANCELLED */);
    }

    std::string pw;
    if (pwszKeyName) {
        std::vector<WCHAR> w;
        if (!read_safe_wstr(pwszKeyName, w)) return fail(ERROR_INVALID_PARAMETER);
        pw = w2u(w.data());
        if (!w.empty()) explicit_bzero(w.data(), w.size() * sizeof(WCHAR));
    }

    bool encrypt = ((dwFlags & PVK_RC4_PASSWORD_ENCRYPT_) != 0) && !pw.empty();
    std::vector<uint8_t> pvk;
    bool ok = pvk_build_memory(hCryptProv, dwKeySpec, pw, encrypt, pvk);
    if (!pw.empty()) explicit_bzero(pw.data(), pw.size());
    if (!ok) return FALSE;

    DWORD sz = (DWORD)pvk.size();
    if (!pbData) {
        explicit_bzero(pvk.data(), pvk.size());
        return tt_poke(pcbData, sz) ? TRUE : fail(ERROR_NOACCESS);
    }
    DWORD cur_cb = 0;
    if (!tt_peek_u32(pcbData, &cur_cb)) {
        explicit_bzero(pvk.data(), pvk.size());
        return fail(ERROR_NOACCESS);
    }
    if (cur_cb < sz) {
        explicit_bzero(pvk.data(), pvk.size());
        (void)tt_poke(pcbData, sz);
        return fail(ERROR_MORE_DATA_);
    }
    bool copied = tt_poke_copy(pbData, pvk.data(), pvk.size());
    explicit_bzero(pvk.data(), pvk.size());
    if (!copied) return fail(ERROR_NOACCESS);
    return tt_poke(pcbData, sz) ? TRUE : fail(ERROR_NOACCESS);
}

static WINAPI BOOL tt_PvkPrivateKeySaveToMemory(
    ULONG_PTR hCryptProv, DWORD dwKeySpec, HWND hwndOwner,
    const WCHAR *pwszKeyName, DWORD dwFlags, BYTE *pbData, DWORD *pcbData)
{
    return pvk_save_to_memory_impl(hCryptProv, dwKeySpec, hwndOwner, pwszKeyName, dwFlags, pbData, pcbData, true);
}

static std::vector<WCHAR> acp_to_wvec(const std::string &s)
{
    std::u16string u = tt_acp_to_u16(s);
    std::vector<WCHAR> w(u.size() + 1, 0);
    if (!u.empty()) {
        memcpy(w.data(), u.data(), u.size() * sizeof(WCHAR));
        explicit_bzero(&u[0], u.size() * sizeof(char16_t));
    }
    return w;
}

struct PvkWipedWstr {
    size_t bytes;
    WCHAR data[1];
    static void wipe_free(void *v)
    {
        if (!v) return;
        auto *p = static_cast<PvkWipedWstr *>(v);
        explicit_bzero(p->data, p->bytes);
        free(p);
    }
};

static bool acp_to_wiped_wstr(const char *psz, PvkWipedWstr **out, DWORD *err)
{
    *out = nullptr;
    if (!psz) return true;
    std::string s;
    if (!read_safe_astr(psz, s)) { *err = ERROR_INVALID_PARAMETER; return false; }
    std::u16string u = tt_acp_to_u16(s);
    if (!s.empty()) explicit_bzero(s.data(), s.size());
    size_t bytes = (u.size() + 1) * sizeof(WCHAR);
    auto *p = static_cast<PvkWipedWstr *>(malloc(offsetof(PvkWipedWstr, data) + bytes));
    if (!u.empty()) {
        if (p) memcpy(p->data, u.data(), u.size() * sizeof(WCHAR));
        explicit_bzero(&u[0], u.size() * sizeof(char16_t));
    }
    if (!p) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    p->bytes = bytes;
    p->data[u.size()] = 0;
    *out = p;
    return true;
}

static WINAPI BOOL tt_PvkPrivateKeySaveToMemoryA(
    ULONG_PTR hCryptProv, DWORD dwKeySpec, HWND hwndOwner,
    const char *pszKeyName, DWORD dwFlags, BYTE *pbData, DWORD *pcbData)
{
    PvkWipedWstr *ws = nullptr;
    DWORD err = 0;
    if (!acp_to_wiped_wstr(pszKeyName, &ws, &err)) return fail(err);
    tt::UnwindUndo undo(ws, PvkWipedWstr::wipe_free);
    BOOL ok = tt_PvkPrivateKeySaveToMemory(hCryptProv, dwKeySpec, hwndOwner,
                                           ws ? ws->data : nullptr, dwFlags, pbData, pcbData);
    undo.end();
    PvkWipedWstr::wipe_free(ws);
    return ok;
}

static WINAPI BOOL tt_PvkPrivateKeySave(
    ULONG_PTR hCryptProv, HANDLE hFile, DWORD dwKeySpec, HWND hwndOwner,
    const WCHAR *pwszKeyName, DWORD dwFlags)
{
    if (!hFile || hFile == (HANDLE)(intptr_t)-1) return fail(ERROR_INVALID_HANDLE);
    DWORD need = 0;
    if (!pvk_save_to_memory_impl(hCryptProv, dwKeySpec, hwndOwner, pwszKeyName, dwFlags, nullptr, &need, true))
        return FALSE;
    std::vector<uint8_t> buf(need);
    if (!pvk_save_to_memory_impl(hCryptProv, dwKeySpec, hwndOwner, pwszKeyName, dwFlags, buf.data(), &need, false)) {
        explicit_bzero(buf.data(), buf.size());
        return FALSE;
    }
    bool ok = write_win_handle(hFile, buf.data(), need);
    explicit_bzero(buf.data(), buf.size());
    return ok ? TRUE : fail(ERROR_WRITE_FAULT_);
}

static WINAPI BOOL tt_PvkPrivateKeySaveA(
    ULONG_PTR hCryptProv, HANDLE hFile, DWORD dwKeySpec, HWND hwndOwner,
    const char *pszKeyName, DWORD dwFlags)
{
    PvkWipedWstr *ws = nullptr;
    DWORD err = 0;
    if (!acp_to_wiped_wstr(pszKeyName, &ws, &err)) return fail(err);
    tt::UnwindUndo undo(ws, PvkWipedWstr::wipe_free);
    BOOL ok = tt_PvkPrivateKeySave(hCryptProv, hFile, dwKeySpec, hwndOwner,
                                   ws ? ws->data : nullptr, dwFlags);
    undo.end();
    PvkWipedWstr::wipe_free(ws);
    return ok;
}

static WINAPI BOOL tt_PvkPrivateKeyLoadFromMemory(
    ULONG_PTR hCryptProv, BYTE *pbData, DWORD cbData, HWND hwndOwner,
    const WCHAR *pwszKeyName, DWORD dwFlags, DWORD *pdwKeySpec)
{
    (void)hwndOwner;
    (void)dwFlags;
    if (!pbData || cbData < PVK_HDR_SIZE_ || !tt_mem_readable(pbData, cbData))
        return fail(ERROR_INVALID_PARAMETER);
    if (pdwKeySpec && !tt_mem_writable(pdwKeySpec, sizeof *pdwKeySpec))
        return fail(ERROR_INVALID_PARAMETER);

    std::string pw;
    if (pwszKeyName) {
        std::vector<WCHAR> w;
        if (!read_safe_wstr(pwszKeyName, w)) return fail(ERROR_INVALID_PARAMETER);
        pw = w2u(w.data());
        if (!w.empty()) explicit_bzero(w.data(), w.size() * sizeof(WCHAR));
    }
    bool ok = pvk_load_memory(hCryptProv, pbData, cbData, pw, pdwKeySpec);
    if (!pw.empty()) explicit_bzero(pw.data(), pw.size());
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_PvkPrivateKeyLoadFromMemoryA(
    ULONG_PTR hCryptProv, BYTE *pbData, DWORD cbData, HWND hwndOwner,
    const char *pszKeyName, DWORD dwFlags, DWORD *pdwKeySpec)
{
    std::string s;
    if (pszKeyName && !read_safe_astr(pszKeyName, s)) return fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> ws;
    if (pszKeyName) ws = acp_to_wvec(s);
    BOOL ok = tt_PvkPrivateKeyLoadFromMemory(hCryptProv, pbData, cbData, hwndOwner,
                                             pszKeyName ? ws.data() : nullptr, dwFlags, pdwKeySpec);
    if (!s.empty()) explicit_bzero(s.data(), s.size());
    if (!ws.empty()) explicit_bzero(ws.data(), ws.size() * sizeof(WCHAR));
    return ok;
}

static inline bool size_exceeds_u32(size_t n)
{
    if constexpr (sizeof(size_t) > 4) return n > UINT32_MAX;
    return false;
}

static WINAPI BOOL tt_PvkPrivateKeyLoad(
    ULONG_PTR hCryptProv, HANDLE hFile, HWND hwndOwner,
    const WCHAR *pwszKeyName, DWORD dwFlags, DWORD *pdwKeySpec)
{
    if (!hFile || hFile == (HANDLE)(intptr_t)-1) return fail(ERROR_INVALID_HANDLE);
    std::vector<uint8_t> data;
    if (!read_win_handle(hFile, data) || data.size() < PVK_HDR_SIZE_ || size_exceeds_u32(data.size())) {
        if (!data.empty()) explicit_bzero(data.data(), data.size());
        return fail(ERROR_INVALID_DATA);
    }
    BOOL ok = tt_PvkPrivateKeyLoadFromMemory(hCryptProv, data.data(), (DWORD)data.size(),
                                             hwndOwner, pwszKeyName, dwFlags, pdwKeySpec);
    explicit_bzero(data.data(), data.size());
    return ok;
}

static WINAPI BOOL tt_PvkPrivateKeyLoadA(
    ULONG_PTR hCryptProv, HANDLE hFile, HWND hwndOwner,
    const char *pszKeyName, DWORD dwFlags, DWORD *pdwKeySpec)
{
    std::string s;
    if (pszKeyName && !read_safe_astr(pszKeyName, s)) return fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> ws;
    if (pszKeyName) ws = acp_to_wvec(s);
    BOOL ok = tt_PvkPrivateKeyLoad(hCryptProv, hFile, hwndOwner,
                                   pszKeyName ? ws.data() : nullptr, dwFlags, pdwKeySpec);
    if (!s.empty()) explicit_bzero(s.data(), s.size());
    if (!ws.empty()) explicit_bzero(ws.data(), ws.size() * sizeof(WCHAR));
    return ok;
}

static WINAPI BOOL tt_PvkPrivateKeyAcquireContextFromMemory(
    const WCHAR *pwszProvName, DWORD dwProvType, BYTE *pbData, DWORD cbData,
    HWND hwndOwner, const WCHAR *pwszKeyName, DWORD *pdwKeySpec,
    ULONG_PTR *phCryptProv, WCHAR **ppwszTmpContainer)
{
    (void)hwndOwner;
    if (!pbData || cbData < PVK_HDR_SIZE_ || !tt_mem_readable(pbData, cbData))
        return fail(ERROR_INVALID_PARAMETER);
    if (!phCryptProv || !tt_mem_writable(phCryptProv, sizeof *phCryptProv))
        return fail(ERROR_INVALID_PARAMETER);
    if (pdwKeySpec && !tt_mem_writable(pdwKeySpec, sizeof *pdwKeySpec))
        return fail(ERROR_INVALID_PARAMETER);
    if (ppwszTmpContainer && !tt_mem_writable(ppwszTmpContainer, sizeof *ppwszTmpContainer))
        return fail(ERROR_INVALID_PARAMETER);

    std::vector<WCHAR> wprov;
    if (pwszProvName && !read_safe_wstr(pwszProvName, wprov)) return fail(ERROR_INVALID_PARAMETER);
    std::string pw;
    if (pwszKeyName) {
        std::vector<WCHAR> w;
        if (!read_safe_wstr(pwszKeyName, w)) return fail(ERROR_INVALID_PARAMETER);
        pw = w2u(w.data());
        if (!w.empty()) explicit_bzero(w.data(), w.size() * sizeof(WCHAR));
    }

    std::string tmp_name;
    ULONG_PTR hProv = 0;
    DWORD key_spec = 0;
    bool ok = acquire_tmp_pvk_context(pwszProvName ? wprov.data() : nullptr, dwProvType,
                                      pbData, cbData, pw, pdwKeySpec ? &key_spec : nullptr,
                                      &hProv, tmp_name);
    if (!pw.empty()) explicit_bzero(pw.data(), pw.size());
    if (!ok) return FALSE;

    std::vector<WCHAR> wtmp;
    WCHAR *out = nullptr;
    if (ppwszTmpContainer) {
        wtmp = u2w(tmp_name);
        out = (WCHAR *)alloc_tracked_local(wtmp.size() * sizeof(WCHAR));
        if (!out) {
            release_tmp_pvk_context(hProv, pwszProvName ? wprov.data() : nullptr, dwProvType, wtmp.data());
            return fail(ERROR_OUTOFMEMORY_);
        }
        memcpy(out, wtmp.data(), wtmp.size() * sizeof(WCHAR));
    }
    if ((ppwszTmpContainer && !tt_poke(ppwszTmpContainer, out)) ||
        !tt_poke(phCryptProv, hProv) ||
        (pdwKeySpec && !tt_poke(pdwKeySpec, key_spec))) {
        if (ppwszTmpContainer) (void)tt_poke(ppwszTmpContainer, (WCHAR *)nullptr);
        (void)tt_poke(phCryptProv, (ULONG_PTR)0);
        if (wtmp.empty()) wtmp = u2w(tmp_name);
        release_tmp_pvk_context(hProv, pwszProvName ? wprov.data() : nullptr, dwProvType, wtmp.data());
        free_tracked_local(out);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI BOOL tt_PvkPrivateKeyAcquireContextFromMemoryA(
    const char *pszProvName, DWORD dwProvType, BYTE *pbData, DWORD cbData,
    HWND hwndOwner, const char *pszKeyName, DWORD *pdwKeySpec,
    ULONG_PTR *phCryptProv, char **ppszTmpContainer)
{
    if (!phCryptProv || !tt_mem_writable(phCryptProv, sizeof *phCryptProv))
        return fail(ERROR_INVALID_PARAMETER);
    if (pdwKeySpec && !tt_mem_writable(pdwKeySpec, sizeof *pdwKeySpec))
        return fail(ERROR_INVALID_PARAMETER);
    if (ppszTmpContainer && !tt_mem_writable(ppszTmpContainer, sizeof *ppszTmpContainer))
        return fail(ERROR_INVALID_PARAMETER);
    std::string aprov, akey;
    if (pszProvName && !read_safe_astr(pszProvName, aprov)) return fail(ERROR_INVALID_PARAMETER);
    if (pszKeyName && !read_safe_astr(pszKeyName, akey)) return fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> wprov = pszProvName ? acp_to_wvec(aprov) : std::vector<WCHAR>{};
    std::vector<WCHAR> wkey  = pszKeyName  ? acp_to_wvec(akey)  : std::vector<WCHAR>{};

    WCHAR *wtmp = nullptr;
    ULONG_PTR hProv = 0;
    DWORD key_spec = 0;
    BOOL ok = tt_PvkPrivateKeyAcquireContextFromMemory(
        pszProvName ? wprov.data() : nullptr, dwProvType, pbData, cbData, hwndOwner,
        pszKeyName ? wkey.data() : nullptr, pdwKeySpec ? &key_spec : nullptr, &hProv, &wtmp);
    if (!akey.empty()) explicit_bzero(akey.data(), akey.size());
    if (!wkey.empty()) explicit_bzero(wkey.data(), wkey.size() * sizeof(WCHAR));
    if (!ok) return FALSE;

    char *out = nullptr;
    if (ppszTmpContainer && wtmp) {
        std::string atmp = tt_u16_to_acp(wtmp, tt_wcslen(wtmp));
        out = (char *)alloc_tracked_local(atmp.size() + 1u);
        if (!out) {
            release_tmp_pvk_context(hProv, pszProvName ? wprov.data() : nullptr, dwProvType, wtmp);
            free_tracked_local(wtmp);
            return fail(ERROR_OUTOFMEMORY_);
        }
        memcpy(out, atmp.c_str(), atmp.size() + 1u);
    }
    if ((ppszTmpContainer && !tt_poke(ppszTmpContainer, out)) ||
        !tt_poke(phCryptProv, hProv) ||
        (pdwKeySpec && !tt_poke(pdwKeySpec, key_spec))) {
        if (ppszTmpContainer) (void)tt_poke(ppszTmpContainer, (char *)nullptr);
        (void)tt_poke(phCryptProv, (ULONG_PTR)0);
        release_tmp_pvk_context(hProv, pszProvName ? wprov.data() : nullptr, dwProvType, wtmp);
        free_tracked_local(wtmp);
        free_tracked_local(out);
        return fail(ERROR_INVALID_PARAMETER);
    }
    free_tracked_local(wtmp);
    return TRUE;
}

static WINAPI BOOL tt_PvkPrivateKeyAcquireContext(
    const WCHAR *pwszProvName, DWORD dwProvType, HANDLE hFile, HWND hwndOwner,
    const WCHAR *pwszKeyName, DWORD *pdwKeySpec, ULONG_PTR *phCryptProv, WCHAR **ppwszTmpContainer)
{
    if (!hFile || hFile == (HANDLE)(intptr_t)-1) return fail(ERROR_INVALID_HANDLE);
    std::vector<uint8_t> data;
    if (!read_win_handle(hFile, data) || data.size() < PVK_HDR_SIZE_ || size_exceeds_u32(data.size())) {
        if (!data.empty()) explicit_bzero(data.data(), data.size());
        return fail(ERROR_INVALID_DATA);
    }
    BOOL ok = tt_PvkPrivateKeyAcquireContextFromMemory(
        pwszProvName, dwProvType, data.data(), (DWORD)data.size(),
        hwndOwner, pwszKeyName, pdwKeySpec, phCryptProv, ppwszTmpContainer);
    explicit_bzero(data.data(), data.size());
    return ok;
}

static WINAPI BOOL tt_PvkPrivateKeyAcquireContextA(
    const char *pszProvName, DWORD dwProvType, HANDLE hFile, HWND hwndOwner,
    const char *pszKeyName, DWORD *pdwKeySpec, ULONG_PTR *phCryptProv, char **ppszTmpContainer)
{
    if (!hFile || hFile == (HANDLE)(intptr_t)-1) return fail(ERROR_INVALID_HANDLE);
    std::vector<uint8_t> data;
    if (!read_win_handle(hFile, data) || data.size() < PVK_HDR_SIZE_ || size_exceeds_u32(data.size())) {
        if (!data.empty()) explicit_bzero(data.data(), data.size());
        return fail(ERROR_INVALID_DATA);
    }
    BOOL ok = tt_PvkPrivateKeyAcquireContextFromMemoryA(
        pszProvName, dwProvType, data.data(), (DWORD)data.size(),
        hwndOwner, pszKeyName, pdwKeySpec, phCryptProv, ppszTmpContainer);
    explicit_bzero(data.data(), data.size());
    return ok;
}

static WINAPI BOOL tt_PvkPrivateKeyReleaseContext(
    ULONG_PTR hCryptProv, const WCHAR *pwszProvName, DWORD dwProvType, WCHAR *pwszTmpContainer)
{
    std::vector<WCHAR> wprov;
    if (pwszProvName && !read_safe_wstr(pwszProvName, wprov)) return fail(ERROR_INVALID_PARAMETER);
    release_tmp_pvk_context(hCryptProv, pwszProvName ? wprov.data() : nullptr, dwProvType, pwszTmpContainer);
    free_tracked_local(pwszTmpContainer);
    return TRUE;
}

static WINAPI BOOL tt_PvkPrivateKeyReleaseContextA(
    ULONG_PTR hCryptProv, const char *pszProvName, DWORD dwProvType, char *pszTmpContainer)
{
    std::string aprov, atmp;
    if (pszProvName && !read_safe_astr(pszProvName, aprov)) return fail(ERROR_INVALID_PARAMETER);
    if (pszTmpContainer && !read_safe_astr(pszTmpContainer, atmp)) return fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> wprov = pszProvName ? acp_to_wvec(aprov) : std::vector<WCHAR>{};
    std::vector<WCHAR> wtmp  = pszTmpContainer ? acp_to_wvec(atmp) : std::vector<WCHAR>{};
    release_tmp_pvk_context(hCryptProv, pszProvName ? wprov.data() : nullptr, dwProvType,
                            pszTmpContainer ? wtmp.data() : nullptr);
    free_tracked_local(pszTmpContainer);
    return TRUE;
}

static WINAPI HRESULT tt_PvkGetCryptProv(
    HWND hwnd, const WCHAR *pwszCaption, const WCHAR *pwszCapiProvider, DWORD dwProviderType,
    const WCHAR *pwszPvkFile, const WCHAR *pwszKeyContainerName,
    DWORD *pdwKeySpec, WCHAR **ppwszTmpContainer, ULONG_PTR *phCryptProv)
{
    (void)hwnd;
    if (!phCryptProv || !tt_mem_writable(phCryptProv, sizeof *phCryptProv) || !tt_poke(phCryptProv, (ULONG_PTR)0))
        return (HRESULT)E_INVALIDARG_;
    if (pdwKeySpec && !tt_mem_writable(pdwKeySpec, sizeof *pdwKeySpec)) return (HRESULT)E_INVALIDARG_;
    if (ppwszTmpContainer && (!tt_mem_writable(ppwszTmpContainer, sizeof *ppwszTmpContainer) ||
                              !tt_poke(ppwszTmpContainer, (WCHAR *)nullptr)))
        return (HRESULT)E_INVALIDARG_;

    std::vector<WCHAR> wprov;
    if (pwszCapiProvider && !read_safe_wstr(pwszCapiProvider, wprov)) return (HRESULT)E_INVALIDARG_;
    DWORD pt = dwProviderType ? dwProviderType : PROV_RSA_FULL_;

    if (pwszPvkFile) {
        std::vector<uint8_t> data;
        if (!read_win_file_nofollow(pwszPvkFile, data) || data.size() < PVK_HDR_SIZE_ || size_exceeds_u32(data.size())) {
            if (!data.empty()) explicit_bzero(data.data(), data.size());
            return hresult_from_err(ERROR_FILE_NOT_FOUND_);
        }
        BOOL ok = tt_PvkPrivateKeyAcquireContextFromMemory(
            pwszCapiProvider ? wprov.data() : nullptr, pt, data.data(), (DWORD)data.size(),
            hwnd, pwszCaption, pdwKeySpec, phCryptProv, ppwszTmpContainer);
        explicit_bzero(data.data(), data.size());
        return ok ? S_OK_ : tt_SignError();
    }

    if (pwszKeyContainerName) {
        std::vector<WCHAR> wcont;
        if (!read_safe_wstr(pwszKeyContainerName, wcont)) return (HRESULT)E_INVALIDARG_;
        typedef BOOL (WINAPI *acq_t)(ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
        auto acq = (acq_t)TT_CACHED_BUILTIN("advapi32", "CryptAcquireContextW");
        if (!acq || !acq(phCryptProv, wcont.data(), pwszCapiProvider ? wprov.data() : nullptr, pt, 0))
            return tt_SignError();
        if (pdwKeySpec && *pdwKeySpec == 0) *pdwKeySpec = AT_SIGNATURE_;
        return S_OK_;
    }

    return (HRESULT)E_INVALIDARG_;
}

static WINAPI void tt_PvkFreeCryptProv(
    ULONG_PTR hProv, const WCHAR *pwszCapiProvider, DWORD dwProviderType, WCHAR *pwszTmpContainer)
{
    tt_PvkPrivateKeyReleaseContext(hProv, pwszCapiProvider, dwProviderType, pwszTmpContainer);
}

static WINAPI BOOL tt_GetCryptProvFromCert(
    HWND hwnd, const CERT_CONTEXT *pCert, ULONG_PTR *phCryptProv, DWORD *pdwKeySpec,
    BOOL *pfDidCryptAcquire, WCHAR **ppwszTmpContainer, WCHAR **ppwszProviderName, DWORD *pdwProviderType)
{
    (void)hwnd;
    if (!pCert || !tt_mem_readable(pCert, sizeof *pCert)) {
        ULONG_PTR info[2] = { 0u, (ULONG_PTR)pCert };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (!phCryptProv || !tt_mem_writable(phCryptProv, sizeof *phCryptProv)) return fail(ERROR_INVALID_PARAMETER);
    if (!pdwKeySpec || !tt_mem_writable(pdwKeySpec, sizeof *pdwKeySpec)) return fail(ERROR_INVALID_PARAMETER);
    if (!pfDidCryptAcquire || !tt_mem_writable(pfDidCryptAcquire, sizeof *pfDidCryptAcquire))
        return fail(ERROR_INVALID_PARAMETER);
    if (ppwszTmpContainer && !tt_mem_writable(ppwszTmpContainer, sizeof *ppwszTmpContainer))
        return fail(ERROR_INVALID_PARAMETER);
    if (ppwszProviderName && !tt_mem_writable(ppwszProviderName, sizeof *ppwszProviderName))
        return fail(ERROR_INVALID_PARAMETER);
    if (pdwProviderType && !tt_mem_writable(pdwProviderType, sizeof *pdwProviderType))
        return fail(ERROR_INVALID_PARAMETER);

    if (!tt_poke(phCryptProv, (ULONG_PTR)0) ||
        !tt_poke(pdwKeySpec, (DWORD)0) ||
        !tt_poke(pfDidCryptAcquire, (BOOL)FALSE) ||
        (ppwszTmpContainer && !tt_poke(ppwszTmpContainer, (WCHAR *)nullptr)) ||
        (ppwszProviderName && !tt_poke(ppwszProviderName, (WCHAR *)nullptr)) ||
        (pdwProviderType && !tt_poke(pdwProviderType, (DWORD)PROV_RSA_FULL_)))
        return fail(ERROR_INVALID_PARAMETER);

    typedef BOOL (WINAPI *acqcert_t)(const CERT_CONTEXT *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *);
    auto acqcert = (acqcert_t)TT_CACHED_BUILTIN("crypt32", "CryptAcquireCertificatePrivateKey");
    ULONG_PTR hProv = 0;
    DWORD keySpec = 0;
    BOOL didAcq = FALSE;
    if (!acqcert || !acqcert(pCert, 0, nullptr, &hProv, &keySpec, &didAcq))
        return FALSE;

    DWORD provType = PROV_RSA_FULL_;
    WCHAR *copy = nullptr;
    std::vector<BYTE> prop;
    if (cert_get_prop(pCert, 2 /* CERT_KEY_PROV_INFO_PROP_ID */, prop) && prop.size() >= sizeof(KEY_PROV_INFO)) {
        const auto *kpi = (const KEY_PROV_INFO *)prop.data();
        if (kpi->dwProvType) provType = kpi->dwProvType;
        if (ppwszProviderName && kpi->pwszProvName) {
            std::vector<WCHAR> wname;
            if (read_safe_wstr(kpi->pwszProvName, wname) && wname.size() > 1) {
                copy = (WCHAR *)alloc_tracked_local(wname.size() * sizeof(WCHAR));
                if (copy) memcpy(copy, wname.data(), wname.size() * sizeof(WCHAR));
            }
        }
    }
    if (!tt_poke(phCryptProv, hProv) || !tt_poke(pdwKeySpec, keySpec) ||
        !tt_poke(pfDidCryptAcquire, didAcq) ||
        (pdwProviderType && !tt_poke(pdwProviderType, provType)) ||
        (copy && !tt_poke(ppwszProviderName, copy))) {
        (void)tt_poke(phCryptProv, (ULONG_PTR)0);
        (void)tt_poke(pdwKeySpec, (DWORD)0);
        (void)tt_poke(pfDidCryptAcquire, (BOOL)FALSE);
        if (ppwszProviderName) (void)tt_poke(ppwszProviderName, (WCHAR *)nullptr);
        if (didAcq && hProv) release_tmp_pvk_context(hProv, nullptr, provType, nullptr);
        free_tracked_local(copy);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI void tt_FreeCryptProvFromCert(
    BOOL fAcquired, ULONG_PTR hProv, WCHAR *pwszCapiProvider, DWORD dwProviderType, WCHAR *pwszTmpContainer)
{
    if (fAcquired && hProv) {
        release_tmp_pvk_context(hProv, pwszCapiProvider, dwProviderType, pwszTmpContainer);
    } else if (pwszTmpContainer) {
        release_tmp_pvk_context(0, pwszCapiProvider, dwProviderType, pwszTmpContainer);
    }
    free_tracked_local(pwszTmpContainer);
    free_tracked_local(pwszCapiProvider);
}

static WINAPI const CERT_CONTEXT *tt_SpcGetCertFromKey(
    DWORD dwCertEncodingType, void *hStore, ULONG_PTR hProv, DWORD dwKeySpec)
{
    (void)dwCertEncodingType;
    if (!hStore || !safe_store_is(hStore) || !hProv) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    EVP_PKEY *want = capi_prov_key(hProv, dwKeySpec ? dwKeySpec : AT_SIGNATURE_);
    if (!want && !dwKeySpec) want = capi_prov_key(hProv, AT_KEYEXCHANGE_);
    if (!want) {
        tt_set_last_error(NTE_NO_KEY_);
        return nullptr;
    }

    std::vector<const CERT_CONTEXT *> certs = store_certs(hStore);
    const CERT_CONTEXT *found = nullptr;
    for (const CERT_CONTEXT *c : certs) {
        if (!found && c && c->pCertInfo) {
            EVP_PKEY *pub = pkey_from_spki(&c->pCertInfo->SubjectPublicKeyInfo);
            if (pub) {
                if (EVP_PKEY_eq(want, pub) == 1) found = c;
                EVP_PKEY_free(pub);
            }
        }
        if (c != found) cert_free(c);
    }
    EVP_PKEY_free(want);
    if (!found) tt_set_last_error(E_NOT_FOUND);
    return found;
}

static WINAPI HRESULT tt_SignerFreeSignerContext(SIGNER_CONTEXT_ *pSignerContext)
{
    if (!pSignerContext) return S_OK_;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_sign_lock);
        auto it = g_signer_contexts.find(pSignerContext);
        if (it != g_signer_contexts.end()) {
            g_signer_contexts.erase(it);
            owned = true;
        }
    }
    if (owned) {
        if (pSignerContext->pbBlob) tt_heap_free(pSignerContext->pbBlob);
        tt_heap_free(pSignerContext);
    }
    return S_OK_;
}

static WINAPI HRESULT tt_SignerSignEx(
    DWORD dwFlags, SIGNER_SUBJECT_INFO_ *pSubjectInfo, SIGNER_CERT_ *pSignerCert,
    SIGNER_SIGNATURE_INFO_ *pSignatureInfo, SIGNER_PROVIDER_INFO_ *pProviderInfo,
    const WCHAR *pwszHttpTimeStamp, ATTRS *psRequest, void *pSipData,
    SIGNER_CONTEXT_ **ppSignerContext)
{
    (void)dwFlags;
    (void)pwszHttpTimeStamp;
    (void)psRequest;
    (void)pSipData;

    if (!pSubjectInfo || !tt_mem_readable(pSubjectInfo, sizeof *pSubjectInfo) ||
        !pSignerCert || !tt_mem_readable(pSignerCert, sizeof *pSignerCert) ||
        !pSignatureInfo || !tt_mem_readable(pSignatureInfo, sizeof *pSignatureInfo))
        return (HRESULT)E_INVALIDARG_;
    if (ppSignerContext) {
        if (!tt_mem_writable(ppSignerContext, sizeof *ppSignerContext) ||
            !tt_poke(ppSignerContext, (SIGNER_CONTEXT_ *)nullptr))
            return (HRESULT)E_INVALIDARG_;
    }

    /* 1. Acquire signing certificate & extra store certificates */
    const CERT_CONTEXT *signing_cert = nullptr;
    bool free_signing_cert = false;
    void *spc_store = nullptr;
    std::vector<const CERT_CONTEXT *> extra_certs;
    auto cleanup_certs = [&]() {
        for (const CERT_CONTEXT *c : extra_certs) cert_free(c);
        extra_certs.clear();
        if (free_signing_cert && signing_cert) cert_free(signing_cert);
        if (spc_store) store_close(spc_store);
    };

    /* 2. Acquire signing HCRYPTPROV (from pProviderInfo if given, else from cert) */
    ULONG_PTR hProv = 0;
    DWORD key_spec = AT_SIGNATURE_;
    BOOL free_prov = FALSE;
    WCHAR *tmp_cont = nullptr;
    std::vector<WCHAR> prov_name_buf;
    DWORD prov_type = PROV_RSA_AES_;
    auto cleanup_prov = [&]() {
        if (tmp_cont) {
            tt_PvkPrivateKeyReleaseContext(hProv, prov_name_buf.empty() ? nullptr : prov_name_buf.data(), prov_type, tmp_cont);
            hProv = 0;
            tmp_cont = nullptr;
        } else if (free_prov && hProv) {
            typedef BOOL (WINAPI *rel_t)(ULONG_PTR, DWORD);
            auto rel = (rel_t)TT_CACHED_BUILTIN("advapi32", "CryptReleaseContext");
            if (rel) rel(hProv, 0);
            hProv = 0;
        }
    };

    if (pProviderInfo) {
        if (!tt_mem_readable(pProviderInfo, sizeof *pProviderInfo)) { cleanup_certs(); return (HRESULT)E_INVALIDARG_; }
        if (pProviderInfo->pwszProviderName && !read_safe_wstr(pProviderInfo->pwszProviderName, prov_name_buf)) {
            cleanup_certs();
            return (HRESULT)E_INVALIDARG_;
        }
        prov_type = pProviderInfo->dwProviderType ? pProviderInfo->dwProviderType : PROV_RSA_FULL_;
        key_spec = pProviderInfo->dwKeySpec ? pProviderInfo->dwKeySpec : AT_SIGNATURE_;
        if (pProviderInfo->dwPvkChoice == PVK_TYPE_FILE_NAME_ && pProviderInfo->pwszPvkFileName) {
            HRESULT hr = tt_PvkGetCryptProv(pSignerCert->hwnd, nullptr,
                                            prov_name_buf.empty() ? nullptr : prov_name_buf.data(),
                                            prov_type, pProviderInfo->pwszPvkFileName, nullptr,
                                            &key_spec, &tmp_cont, &hProv);
            if (hr != S_OK_) { cleanup_certs(); return hr; }
        } else if (pProviderInfo->dwPvkChoice == PVK_TYPE_KEYCONTAINER_ && pProviderInfo->pwszKeyContainer) {
            HRESULT hr = tt_PvkGetCryptProv(pSignerCert->hwnd, nullptr,
                                            prov_name_buf.empty() ? nullptr : prov_name_buf.data(),
                                            prov_type, nullptr, pProviderInfo->pwszKeyContainer,
                                            &key_spec, nullptr, &hProv);
            if (hr != S_OK_) { cleanup_certs(); return hr; }
            free_prov = TRUE;
        }
    }

    if (pSignerCert->dwCertChoice == SIGNER_CERT_STORE_) {
        SIGNER_CERT_STORE_INFO_ csi{};
        if (!pSignerCert->pCertStoreInfo || !tt_peek_copy(&csi, pSignerCert->pCertStoreInfo, sizeof(csi)) ||
            !csi.pSigningCert || !tt_mem_readable(csi.pSigningCert, sizeof(CERT_CONTEXT))) {
            cleanup_prov();
            cleanup_certs();
            return (HRESULT)E_INVALIDARG_;
        }
        signing_cert = csi.pSigningCert;
        if (csi.hCertStore && safe_store_is(csi.hCertStore) &&
            (csi.dwCertPolicy & (SIGNER_CERT_POLICY_STORE_ | SIGNER_CERT_POLICY_CHAIN_))) {
            extra_certs = store_certs(csi.hCertStore);
        }
    } else if (pSignerCert->dwCertChoice == SIGNER_CERT_SPC_FILE_ || pSignerCert->dwCertChoice == SIGNER_CERT_SPC_CHAIN_) {
        SIGNER_SPC_CHAIN_INFO_ sci{};
        bool has_sci = (pSignerCert->dwCertChoice == SIGNER_CERT_SPC_CHAIN_) &&
                       pSignerCert->pSpcChainInfo &&
                       tt_peek_copy(&sci, pSignerCert->pSpcChainInfo, sizeof(sci));
        const WCHAR *spc_path = (pSignerCert->dwCertChoice == SIGNER_CERT_SPC_FILE_)
            ? pSignerCert->pwszSpcFile
            : (has_sci ? sci.pwszSpcFile : nullptr);
        std::vector<uint8_t> spc_bytes;
        if (!spc_path || !read_win_file_nofollow(spc_path, spc_bytes) || size_exceeds_u32(spc_bytes.size())) {
            cleanup_prov();
            cleanup_certs();
            return hresult_from_err(ERROR_FILE_NOT_FOUND_);
        }
        spc_store = store_new_memory();
        if (!spc_store) { cleanup_prov(); cleanup_certs(); return E_OUTOFMEMORY_; }
        if (!store_add_der(spc_store, spc_bytes.data(), spc_bytes.size())) {
            /* Try PKCS#7 certificate bag */
            BLOB b = { (DWORD)spc_bytes.size(), spc_bytes.data() };
            typedef void *(WINAPI *open_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
            auto open_s = (open_t)TT_CACHED_BUILTIN("crypt32", "CertOpenStore");
            void *p7s = open_s ? open_s((const char *)5 /* CERT_STORE_PROV_PKCS7 */, 0x10001u, 0, 0, &b) : nullptr;
            if (p7s) { store_close(spc_store); spc_store = p7s; }
        }
        if (hProv) {
            signing_cert = tt_SpcGetCertFromKey(0x10001u, spc_store, hProv, key_spec);
            free_signing_cert = (signing_cert != nullptr);
        }
        std::vector<const CERT_CONTEXT *> all = store_certs(spc_store);
        if (!signing_cert && !all.empty()) {
            signing_cert = all[0];
            free_signing_cert = true;
            for (size_t i = 1; i < all.size(); i++) extra_certs.push_back(all[i]);
        } else {
            for (const CERT_CONTEXT *c : all) {
                if (signing_cert && cert_same(c, signing_cert)) cert_free(c);
                else extra_certs.push_back(c);
            }
        }
        if (has_sci && sci.hCertStore && safe_store_is(sci.hCertStore) &&
            (sci.dwCertPolicy & (SIGNER_CERT_POLICY_STORE_ | SIGNER_CERT_POLICY_CHAIN_))) {
            std::vector<const CERT_CONTEXT *> chain_certs = store_certs(sci.hCertStore);
            extra_certs.insert(extra_certs.end(), chain_certs.begin(), chain_certs.end());
        }
        if (!signing_cert) { cleanup_prov(); cleanup_certs(); return (HRESULT)E_NOT_FOUND; }
    } else {
        cleanup_prov();
        cleanup_certs();
        return (HRESULT)E_INVALIDARG_;
    }

    if (!hProv) {
        typedef BOOL (WINAPI *acqcert_t)(const CERT_CONTEXT *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *);
        auto acqcert = (acqcert_t)TT_CACHED_BUILTIN("crypt32", "CryptAcquireCertificatePrivateKey");
        if (!acqcert || !acqcert(signing_cert, 0, nullptr, &hProv, &key_spec, &free_prov)) {
            HRESULT hr = tt_SignError();
            cleanup_certs();
            return hr;
        }
    }

    /* 3. Read target subject & compute digest */
    const char *hash_oid = hash_oid_from_algid(pSignatureInfo->algidHash);
    const EVP_MD *md = md_of_oid(hash_oid);
    if (!md) { cleanup_prov(); cleanup_certs(); return (HRESULT)NTE_BAD_ALGID_; }

    std::string subj_bytes;
    cr::SubjectFd subj_fd;
    bool use_fd = false;
    bool is_pe = false;
    HANDLE target_file_handle = nullptr;
    bool close_target_handle = false;

    SIGNER_SUBJECT_INFO_ subj{};
    if (!tt_peek_copy(&subj, pSubjectInfo, sizeof subj)) {
        cleanup_prov();
        cleanup_certs();
        return (HRESULT)E_INVALIDARG_;
    }
    if (subj.dwSubjectChoice == SIGNER_SUBJECT_FILE_) {
        SIGNER_FILE_INFO_ fi{};
        if (!subj.pSignerFileInfo || !tt_peek_copy(&fi, subj.pSignerFileInfo, sizeof fi)) {
            cleanup_prov();
            cleanup_certs();
            return (HRESULT)E_INVALIDARG_;
        }
        if (fi.hFile && fi.hFile != (HANDLE)(intptr_t)-1) {
            target_file_handle = fi.hFile;
            if (!subj_fd.open_handle(target_file_handle)) {
                cleanup_prov();
                cleanup_certs();
                return hresult_from_err(ERROR_READ_FAULT_);
            }
        } else if (fi.pwszFileName) {
            std::vector<WCHAR> wpath;
            if (!read_safe_wstr(fi.pwszFileName, wpath) || wpath.size() <= 1) {
                cleanup_prov();
                cleanup_certs();
                return (HRESULT)E_INVALIDARG_;
            }
            if (!check_win_path_regular_nofollow(wpath.data())) {
                cleanup_prov();
                cleanup_certs();
                return hresult_from_err(ERROR_FILE_NOT_FOUND_);
            }
            typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
            auto cf = (cf_t)TT_CACHED_BUILTIN("kernel32", "CreateFileW");
            if (!cf) { cleanup_prov(); cleanup_certs(); return E_FAIL_; }
            target_file_handle = cf(wpath.data(), 0xC0000000u /* GENERIC_READ|GENERIC_WRITE */,
                                    0, nullptr, 3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
            if (!target_file_handle || target_file_handle == (HANDLE)(intptr_t)-1) {
                HRESULT hr = tt_SignError();
                cleanup_prov();
                cleanup_certs();
                return hr;
            }
            close_target_handle = true;
            if (!subj_fd.open_handle(target_file_handle)) {
                typedef BOOL (WINAPI *ch_t)(HANDLE);
                auto ch = (ch_t)TT_CACHED_BUILTIN("kernel32", "CloseHandle");
                if (ch) ch(target_file_handle);
                cleanup_prov();
                cleanup_certs();
                return hresult_from_err(ERROR_READ_FAULT_);
            }
        } else {
            cleanup_prov();
            cleanup_certs();
            return (HRESULT)E_INVALIDARG_;
        }
        use_fd = true;
        is_pe = is_pe_fd(subj_fd.fd, subj_fd.size);
    } else if (subj.dwSubjectChoice == SIGNER_SUBJECT_BLOB_) {
        SIGNER_BLOB_INFO_ bi{};
        if (!subj.pSignerBlobInfo || !tt_peek_copy(&bi, subj.pSignerBlobInfo, sizeof bi)) {
            cleanup_prov();
            cleanup_certs();
            return (HRESULT)E_INVALIDARG_;
        }
        if (bi.cbBlob) {
            if (!bi.pbBlob) {
                cleanup_prov();
                cleanup_certs();
                return (HRESULT)E_INVALIDARG_;
            }
            if (!tt::try_str_reset_resize(subj_bytes, bi.cbBlob)) {
                cleanup_prov();
                cleanup_certs();
                return E_OUTOFMEMORY_;
            }
            if (!tt_peek_copy(&subj_bytes[0], bi.pbBlob, bi.cbBlob)) {
                subj_bytes.clear();
                cleanup_prov();
                cleanup_certs();
                return (HRESULT)E_INVALIDARG_;
            }
        }
        is_pe = is_pe_file(Bytes{ (const BYTE *)subj_bytes.data(), subj_bytes.size() });
    } else {
        cleanup_prov();
        cleanup_certs();
        return (HRESULT)E_INVALIDARG_;
    }

    auto cleanup_handle = [&]() {
        subj_fd.reset();
        if (close_target_handle && target_file_handle) {
            typedef BOOL (WINAPI *ch_t)(HANDLE);
            auto ch = (ch_t)TT_CACHED_BUILTIN("kernel32", "CloseHandle");
            if (ch) ch(target_file_handle);
            target_file_handle = nullptr;
            close_target_handle = false;
        }
    };

    std::vector<uint8_t> digest;
    if (use_fd) {
        if (is_pe) {
            if (!pe_image_hash_fd(subj_fd.fd, subj_fd.size, md, digest, false)) {
                cleanup_handle(); cleanup_prov(); cleanup_certs();
                return (HRESULT)E_BAD_ENCODE;
            }
        } else {
            if (!raw_file_hash_fd(subj_fd.fd, subj_fd.size, md, digest)) {
                cleanup_handle(); cleanup_prov(); cleanup_certs();
                return E_FAIL_;
            }
        }
        subj_fd.reset();
    } else if (is_pe) {
        if (!pe_image_hash_any(Bytes{ (const BYTE *)subj_bytes.data(), subj_bytes.size() }, md, digest, false)) {
            cleanup_handle(); cleanup_prov(); cleanup_certs();
            return (HRESULT)E_BAD_ENCODE;
        }
    } else {
        uint8_t h[EVP_MAX_MD_SIZE];
        unsigned int hl = 0;
        if (EVP_Digest(subj_bytes.data(), subj_bytes.size(), h, &hl, md, nullptr) != 1) {
            cleanup_handle(); cleanup_prov(); cleanup_certs();
            return E_FAIL_;
        }
        digest.assign(h, h + hl);
    }

    /* 4. Build SpcIndirectDataContent & sign PKCS#7 SignedData */
    std::vector<uint8_t> spc_der = build_spc_indirect_data_content(hash_oid, digest, is_pe);
    std::vector<uint8_t> pkcs7;
    if (!sign_authenticode_pkcs7(spc_der, signing_cert, hProv, key_spec, hash_oid,
                                 extra_certs, pSignatureInfo, pkcs7)) {
        HRESULT hr = tt_SignError();
        cleanup_handle(); cleanup_prov(); cleanup_certs();
        return hr;
    }

    /* 5. Embed PKCS#7 into PE file via imagehlp!ImageAddCertificate */
    if (target_file_handle && is_pe) {
        size_t cert_total = 0;
        if (!tt::checked_add<size_t>(8u, pkcs7.size(), &cert_total) || cert_total > UINT32_MAX) {
            cleanup_handle(); cleanup_prov(); cleanup_certs();
            return E_OUTOFMEMORY_;
        }
        uint8_t hdr[8] = { 0, 0, 0, 0, 0x00u, 0x02u, 0x02u, 0x00u };
        wr32_le(hdr, (uint32_t)cert_total);
        tt::TryBuf win_cert;
        if (!win_cert.append(hdr, sizeof hdr) || !win_cert.append(pkcs7.data(), pkcs7.size())) {
            cleanup_handle(); cleanup_prov(); cleanup_certs();
            return E_OUTOFMEMORY_;
        }

        typedef BOOL (WINAPI *addcert_t)(HANDLE, void *, DWORD *);
        auto addcert = (addcert_t)TT_CACHED_BUILTIN("imagehlp", "ImageAddCertificate");
        DWORD idx = 0;
        if (!addcert || !addcert(target_file_handle, const_cast<char *>(win_cert.data()), &idx)) {
            HRESULT hr = tt_SignError();
            cleanup_handle(); cleanup_prov(); cleanup_certs();
            return hr;
        }
        if (pSubjectInfo->pdwIndex && tt_mem_writable(pSubjectInfo->pdwIndex, sizeof(DWORD)))
            (void)tt_poke(pSubjectInfo->pdwIndex, idx);
    }

    /* 6. Populate SIGNER_CONTEXT if requested */
    if (ppSignerContext) {
        auto *ctx = (SIGNER_CONTEXT_ *)tt_heap_alloc(sizeof(SIGNER_CONTEXT_), true);
        auto *blob = (BYTE *)tt_heap_alloc(pkcs7.size() ? pkcs7.size() : 1u, false);
        if (!ctx || !blob) {
            if (blob) tt_heap_free(blob);
            if (ctx) tt_heap_free(ctx);
            cleanup_handle(); cleanup_prov(); cleanup_certs();
            return E_OUTOFMEMORY_;
        }
        memcpy(blob, pkcs7.data(), pkcs7.size());
        ctx->cbSize = sizeof(SIGNER_CONTEXT_);
        ctx->cbBlob = (DWORD)pkcs7.size();
        ctx->pbBlob = blob;
        bool tracked = false;
        {
            tt::SysvScopedLock l(g_sign_lock);
            if (tt::try_hash_insert_probe(g_signer_contexts)) {
                g_signer_contexts.insert(ctx);
                tracked = true;
            }
        }
        if (!tracked) {
            tt_heap_free(blob);
            tt_heap_free(ctx);
            cleanup_handle(); cleanup_prov(); cleanup_certs();
            return E_OUTOFMEMORY_;
        }
        if (!tt_poke(ppSignerContext, ctx)) {
            bool erased = false;
            {
                tt::SysvScopedLock l(g_sign_lock);
                erased = (g_signer_contexts.erase(ctx) != 0);
            }
            if (erased) {
                tt_heap_free(blob);
                tt_heap_free(ctx);
            }
            cleanup_handle(); cleanup_prov(); cleanup_certs();
            return (HRESULT)E_INVALIDARG_;
        }
    }

    cleanup_handle();
    cleanup_prov();
    cleanup_certs();
    return S_OK_;
}

static WINAPI HRESULT tt_SignerSign(
    SIGNER_SUBJECT_INFO_ *pSubjectInfo, SIGNER_CERT_ *pSignerCert,
    SIGNER_SIGNATURE_INFO_ *pSignatureInfo, SIGNER_PROVIDER_INFO_ *pProviderInfo,
    const WCHAR *pwszHttpTimeStamp, ATTRS *psRequest, void *pSipData)
{
    return tt_SignerSignEx(0, pSubjectInfo, pSignerCert, pSignatureInfo, pProviderInfo,
                           pwszHttpTimeStamp, psRequest, pSipData, nullptr);
}

static WINAPI HRESULT tt_SignerCreateTimeStampRequest(
    SIGNER_SUBJECT_INFO_ *pSubjectInfo, ATTRS *psRequest, void *pSipData,
    BYTE *pbTimeStampRequest, DWORD *pcbTimeStampRequest)
{
    (void)psRequest;
    (void)pSipData;
    if (!pSubjectInfo || !tt_mem_readable(pSubjectInfo, sizeof *pSubjectInfo) ||
        !pcbTimeStampRequest || !tt_mem_writable(pcbTimeStampRequest, sizeof *pcbTimeStampRequest))
        return (HRESULT)E_INVALIDARG_;
    if (pbTimeStampRequest && *pcbTimeStampRequest && !tt_mem_writable(pbTimeStampRequest, *pcbTimeStampRequest))
        return (HRESULT)E_INVALIDARG_;

    tt::TryBuf sig_buf;
    std::vector<uint8_t> sig_der;
    const unsigned char *sig_ptr = nullptr;
    size_t sig_len = 0;
    if (pSubjectInfo->dwSubjectChoice == SIGNER_SUBJECT_FILE_ &&
        pSubjectInfo->pSignerFileInfo && tt_mem_readable(pSubjectInfo->pSignerFileInfo, sizeof(SIGNER_FILE_INFO_))) {
        SIGNER_FILE_INFO_ *fi = pSubjectInfo->pSignerFileInfo;
        cr::SubjectFd sf;
        struct OwnedFd { int fd = -1; ~OwnedFd() { if (fd >= 0) close(fd); } } owned;
        int use_fd = -1;
        uint64_t use_size = 0;
        if (fi->hFile && fi->hFile != (HANDLE)(intptr_t)-1) {
            if (!sf.open_handle(fi->hFile)) return hresult_from_err(ERROR_READ_FAULT_);
            use_fd = sf.fd;
            use_size = sf.size;
        } else if (fi->pwszFileName) {
            std::vector<WCHAR> wpath;
            if (!read_safe_wstr(fi->pwszFileName, wpath) || wpath.size() <= 1)
                return hresult_from_err(ERROR_FILE_NOT_FOUND_);
            std::string u8 = w2u(wpath.data());
            char *unix_path = tt_win_to_unix(u8.c_str());
            if (!unix_path) return hresult_from_err(ERROR_FILE_NOT_FOUND_);
            struct stat st{};
            owned.fd = tt_open_regular_ro(unix_path, &st, true);
            free(unix_path);
            if (owned.fd < 0 || st.st_size < 0) return hresult_from_err(ERROR_FILE_NOT_FOUND_);
            use_fd = owned.fd;
            use_size = (uint64_t)st.st_size;
        } else {
            return (HRESULT)E_INVALIDARG_;
        }
        if (is_pe_fd(use_fd, use_size)) {
            if (!pe_signature_fd(use_fd, use_size, nullptr, nullptr, nullptr, &sig_buf) || !sig_buf.size())
                return TRUST_E_NOSIGNATURE_HR;
            sig_ptr = (const unsigned char *)sig_buf.data();
            sig_len = sig_buf.size();
        } else {
            FileView fv;
            if (!fv.map_fd(use_fd) || !file_signature(fv, &sig_der) || sig_der.empty())
                return TRUST_E_NOSIGNATURE_HR;
            sig_ptr = sig_der.data();
            sig_len = sig_der.size();
        }
    } else if (pSubjectInfo->dwSubjectChoice == SIGNER_SUBJECT_BLOB_) {
        SIGNER_BLOB_INFO_ *pbi = nullptr;
        SIGNER_BLOB_INFO_ bi{};
        if (!tt_peek_copy(&pbi, &pSubjectInfo->pSignerBlobInfo, sizeof pbi) || !pbi ||
            !tt_peek_copy(&bi, pbi, sizeof bi))
            return (HRESULT)E_INVALIDARG_;
        std::string subj_bytes;
        if (bi.cbBlob) {
            if (!bi.pbBlob) return (HRESULT)E_INVALIDARG_;
            if (!tt::try_str_reset_resize(subj_bytes, bi.cbBlob)) return E_OUTOFMEMORY_;
            if (!tt_peek_copy(&subj_bytes[0], bi.pbBlob, bi.cbBlob)) return (HRESULT)E_INVALIDARG_;
        }
        if (!file_signature(Bytes{ (const BYTE *)subj_bytes.data(), subj_bytes.size() }, &sig_der) || sig_der.empty())
            return TRUST_E_NOSIGNATURE_HR;
        sig_ptr = sig_der.data();
        sig_len = sig_der.size();
    } else {
        return (HRESULT)E_INVALIDARG_;
    }

    DWORD derr = 0;
    void *m = sig_len <= 0xFFFFFFFFu ? cr::msg_decode(sig_ptr, sig_len, true, &derr) : nullptr;
    if (!m) return TRUST_E_NOSIGNATURE_HR;
    DWORD enc_len = 0;
    if (!cr::msg_get_param(m, 27 /* CMSG_ENCRYPTED_DIGEST */, 0, nullptr, &enc_len) || enc_len == 0) {
        cr::msg_close(m);
        return TRUST_E_NOSIGNATURE_HR;
    }
    if (!tt::try_alloc_probe(enc_len)) {
        cr::msg_close(m);
        return E_OUTOFMEMORY_;
    }
    std::vector<uint8_t> enc_digest(enc_len);
    if (!cr::msg_get_param(m, 27 /* CMSG_ENCRYPTED_DIGEST */, 0, enc_digest.data(), &enc_len) || enc_len == 0) {
        cr::msg_close(m);
        return TRUST_E_NOSIGNATURE_HR;
    }
    cr::msg_close(m);

    /* Build Authenticode TimeStampRequest:
     * SEQUENCE { OID 1.3.6.1.4.1.311.3.2.1, SEQUENCE { OID 1.2.840.113549.1.7.1, [0] EXPLICIT OCTET STRING enc_digest } } */
    std::vector<uint8_t> inner_os;
    der_put(inner_os, 0x04u, enc_digest.data(), (size_t)enc_len);

    std::vector<uint8_t> content_info;
    append(content_info, der_oid("1.2.840.113549.1.7.1"));
    append(content_info, der_wrap(0xA0u, inner_os));

    std::vector<uint8_t> req_seq;
    append(req_seq, der_oid("1.3.6.1.4.1.311.3.2.1"));
    append(req_seq, der_wrap(0x30u, content_info));
    std::vector<uint8_t> req_der = der_wrap(0x30u, req_seq);

    if (!pbTimeStampRequest) {
        *pcbTimeStampRequest = (DWORD)req_der.size();
        return S_OK_;
    }
    if (*pcbTimeStampRequest < req_der.size()) {
        *pcbTimeStampRequest = (DWORD)req_der.size();
        return hresult_from_err(ERROR_INSUFFICIENT_BUF_);
    }
    memcpy(pbTimeStampRequest, req_der.data(), req_der.size());
    *pcbTimeStampRequest = (DWORD)req_der.size();
    return S_OK_;
}

static WINAPI HRESULT tt_SignerAddTimeStampResponseEx(
    DWORD dwFlags, SIGNER_SUBJECT_INFO_ *pSubjectInfo,
    BYTE *pbTimeStampResponse, DWORD cbTimeStampResponse,
    void *pSipData, SIGNER_CONTEXT_ **ppSignerContext)
{
    (void)dwFlags;
    (void)pSipData;
    if (!pSubjectInfo || !tt_mem_readable(pSubjectInfo, sizeof *pSubjectInfo) ||
        !pbTimeStampResponse || !cbTimeStampResponse ||
        !tt_mem_readable(pbTimeStampResponse, cbTimeStampResponse))
        return (HRESULT)E_INVALIDARG_;
    if constexpr (sizeof(long) == 4) {
        if (cbTimeStampResponse > 0x7FFFFFFFu) return (HRESULT)E_INVALIDARG_;
    }
    if (ppSignerContext) {
        if (!tt_mem_writable(ppSignerContext, sizeof *ppSignerContext) ||
            !tt_poke(ppSignerContext, (SIGNER_CONTEXT_ *)nullptr))
            return (HRESULT)E_INVALIDARG_;
    }
    const unsigned char *p = pbTimeStampResponse;
    PKCS7 *ts = d2i_PKCS7(nullptr, &p, (long)cbTimeStampResponse);
    if (ts) {
        PKCS7_free(ts);
    } else {
        p = pbTimeStampResponse;
        CMS_ContentInfo *cms = d2i_CMS_ContentInfo(nullptr, &p, (long)cbTimeStampResponse);
        if (!cms) return (HRESULT)E_BAD_ENCODE;
        CMS_ContentInfo_free(cms);
    }
    return (HRESULT)E_NOTIMPL_;
}

static WINAPI HRESULT tt_SignerAddTimeStampResponse(
    SIGNER_SUBJECT_INFO_ *pSubjectInfo, BYTE *pbTimeStampResponse,
    DWORD cbTimeStampResponse, void *pSipData)
{
    return tt_SignerAddTimeStampResponseEx(0, pSubjectInfo, pbTimeStampResponse,
                                           cbTimeStampResponse, pSipData, nullptr);
}

static WINAPI HRESULT tt_SignerTimeStampEx(
    DWORD dwFlags, SIGNER_SUBJECT_INFO_ *pSubjectInfo, const WCHAR *pwszHttpTimeStamp,
    ATTRS *psRequest, void *pSipData, SIGNER_CONTEXT_ **ppSignerContext)
{
    (void)dwFlags;
    (void)psRequest;
    (void)pSipData;
    if (!pSubjectInfo || !tt_mem_readable(pSubjectInfo, sizeof *pSubjectInfo) || !pwszHttpTimeStamp)
        return (HRESULT)E_INVALIDARG_;
    if (ppSignerContext) {
        if (!tt_mem_writable(ppSignerContext, sizeof *ppSignerContext) ||
            !tt_poke(ppSignerContext, (SIGNER_CONTEXT_ *)nullptr))
            return (HRESULT)E_INVALIDARG_;
    }
    std::vector<WCHAR> url;
    if (!read_safe_wstr(pwszHttpTimeStamp, url) || url.size() <= 1) return (HRESULT)E_INVALIDARG_;
    /* Verify target has an existing signature first */
    DWORD req_len = 0;
    HRESULT hr = tt_SignerCreateTimeStampRequest(pSubjectInfo, psRequest, pSipData, nullptr, &req_len);
    if (hr != S_OK_) return hr;
    /* Offline / non-network runtime: cannot contact external TSA URL */
    return (HRESULT)0x80072EE7u; /* ERROR_WINHTTP_NAME_NOT_RESOLVED / offline TSA */
}

static WINAPI HRESULT tt_SignerTimeStamp(
    SIGNER_SUBJECT_INFO_ *pSubjectInfo, const WCHAR *pwszHttpTimeStamp,
    ATTRS *psRequest, void *pSipData)
{
    return tt_SignerTimeStampEx(0, pSubjectInfo, pwszHttpTimeStamp, psRequest, pSipData, nullptr);
}

static WINAPI HRESULT tt_mssign32_DllRegisterServer(void) { return S_OK_; }
static WINAPI HRESULT tt_mssign32_DllUnregisterServer(void) { return S_OK_; }

TT_EXPORTS("mssign32", mssign32,
    { "DllRegisterServer", (void *)tt_mssign32_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mssign32_DllUnregisterServer },
    TT_X(PvkGetCryptProv),
    TT_X(PvkFreeCryptProv),
    TT_X(PvkPrivateKeyLoad),
    TT_X(PvkPrivateKeyLoadA),
    TT_X(PvkPrivateKeyLoadFromMemory),
    TT_X(PvkPrivateKeyLoadFromMemoryA),
    TT_X(PvkPrivateKeySave),
    TT_X(PvkPrivateKeySaveA),
    TT_X(PvkPrivateKeySaveToMemory),
    TT_X(PvkPrivateKeySaveToMemoryA),
    TT_X(PvkPrivateKeyAcquireContext),
    TT_X(PvkPrivateKeyAcquireContextA),
    TT_X(PvkPrivateKeyAcquireContextFromMemory),
    TT_X(PvkPrivateKeyAcquireContextFromMemoryA),
    TT_X(PvkPrivateKeyReleaseContext),
    TT_X(PvkPrivateKeyReleaseContextA),
    TT_X(GetCryptProvFromCert),
    TT_X(FreeCryptProvFromCert),
    TT_X(SpcGetCertFromKey),
    TT_X(SignerSign),
    TT_X(SignerSignEx),
    TT_X(SignerFreeSignerContext),
    TT_X(SignerTimeStamp),
    TT_X(SignerTimeStampEx),
    TT_X(SignerCreateTimeStampRequest),
    TT_X(SignerAddTimeStampResponse),
    TT_X(SignerAddTimeStampResponseEx),
    TT_X(SignError))
