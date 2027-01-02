/*
 * cryptxml.dll: XML Digital Signature (XMLDSig) encoding, signing, decoding and verification.
 *
 * Exports all 19 Windows / Wine cryptxml.spec entry points:
 *   CryptXmlAddObject, CryptXmlClose, CryptXmlCreateReference, CryptXmlDigestReference,
 *   CryptXmlEncode, CryptXmlEnumAlgorithmInfo, CryptXmlFindAlgorithmInfo,
 *   CryptXmlGetAlgorithmInfo, CryptXmlGetDocContext, CryptXmlGetReference,
 *   CryptXmlGetSignature, CryptXmlGetStatus, CryptXmlGetTransforms,
 *   CryptXmlImportPublicKey, CryptXmlOpenToDecode, CryptXmlOpenToEncode,
 *   CryptXmlSetHMACSecret, CryptXmlSign, CryptXmlVerifySignature
 *
 * Backed by libxml2 (hostlib dlopen, safe parsing with DTD/XXE prohibited,
 * C14N 1.0 / C14N 1.1 / Exclusive C14N) and OpenSSL (EVP_Digest / EVP_DigestVerify /
 * HMAC for SHA-1/256/384/512, RSA, ECDSA, DSA, and X.509 certificate public keys),
 * interoperating cleanly with bcrypt BCRYPT_KEY_HANDLE, ncrypt NCRYPT_KEY_HANDLE,
 * and CryptoAPI HCRYPTPROV keys.
 */
#include "titania.h"
#define TT_CACHED_FN(dll, name) ({ \
    static void *slot_ = nullptr; \
    tt_cached_builtin(&slot_, "" dll, "" name); \
})
#include "com.h"
#include "util/base64.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/k32_alloc.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "util/xml_esc.h"
#include "util/code_ptr.h"
#include "util/sysv_lock.h"

#include <libxml/c14n.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlIO.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/param_build.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <memory>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

/* ---- HRESULTs & constants (Windows SDK / Wine cryptxml.h) ---- */

constexpr HRESULT HR_S_OK                            = (HRESULT)0x00000000;
constexpr HRESULT HR_S_FALSE                         = (HRESULT)0x00000001;
constexpr HRESULT HR_E_INVALIDARG                    = (HRESULT)0x80070057;
constexpr HRESULT HR_E_OUTOFMEMORY                   = (HRESULT)0x8007000E;
constexpr HRESULT HR_WS_E_INVALID_FORMAT             = (HRESULT)0x803D0000;

constexpr HRESULT HR_NTE_BAD_KEY                     = (HRESULT)0x80090003;
constexpr HRESULT HR_NTE_BAD_SIGNATURE               = (HRESULT)0x80090006;
constexpr HRESULT HR_NTE_NO_KEY                      = (HRESULT)0x8009000D;

constexpr HRESULT HR_CRYPT_XML_E_LARGE               = (HRESULT)0x80092101;
constexpr HRESULT HR_CRYPT_XML_E_TOO_MANY_TRANSFORMS = (HRESULT)0x80092102;
constexpr HRESULT HR_CRYPT_XML_E_ENCODING            = (HRESULT)0x80092103;
constexpr HRESULT HR_CRYPT_XML_E_ALGORITHM           = (HRESULT)0x80092104;
constexpr HRESULT HR_CRYPT_XML_E_TRANSFORM           = (HRESULT)0x80092105;
constexpr HRESULT HR_CRYPT_XML_E_HANDLE              = (HRESULT)0x80092106;
constexpr HRESULT HR_CRYPT_XML_E_UNRESOLVED_REF      = (HRESULT)0x80092108;
constexpr HRESULT HR_CRYPT_XML_E_INVALID_DIGEST      = (HRESULT)0x80092109;
constexpr HRESULT HR_CRYPT_XML_E_INVALID_SIGNATURE   = (HRESULT)0x8009210A;
constexpr HRESULT HR_CRYPT_XML_E_HASH_FAILED         = (HRESULT)0x8009210B;
constexpr HRESULT HR_CRYPT_XML_E_VERIFY_FAILED       = (HRESULT)0x8009210D;
constexpr HRESULT HR_CRYPT_XML_E_TOO_MANY_SIGNATURES = (HRESULT)0x8009210E;
constexpr HRESULT HR_CRYPT_XML_E_INVALID_KEYVALUE    = (HRESULT)0x8009210F;
constexpr HRESULT HR_CRYPT_XML_E_UNEXPECTED_XML      = (HRESULT)0x80092110;
constexpr HRESULT HR_CRYPT_XML_E_NON_UNIQUE_ID       = (HRESULT)0x80092112;

constexpr DWORD STATUS_NO_ERROR                      = 0x00000000;
constexpr DWORD STATUS_ERROR_NOT_RESOLVED            = 0x00000001;
constexpr DWORD STATUS_ERROR_DIGEST_INVALID          = 0x00000002;
constexpr DWORD STATUS_ERROR_NOT_SUPPORTED_ALGORITHM = 0x00000004;
constexpr DWORD STATUS_ERROR_NOT_SUPPORTED_TRANSFORM = 0x00000008;
constexpr DWORD STATUS_ERROR_SIGNATURE_INVALID       = 0x00010000;
constexpr DWORD STATUS_ERROR_KEYINFO_NOT_PARSED      = 0x00020000;

constexpr DWORD STATUS_INTERNAL_REFERENCE            = 0x00000001;
constexpr DWORD STATUS_DIGESTING                     = 0x00000004;
constexpr DWORD STATUS_DIGEST_VALID                  = 0x00000008;
constexpr DWORD STATUS_SIGNATURE_VALID               = 0x00010000;
constexpr DWORD STATUS_OPENED_TO_ENCODE              = 0x80000000;

constexpr DWORD CRYPT_XML_GROUP_ID_HASH_             = 1;
constexpr DWORD CRYPT_XML_GROUP_ID_SIGN_             = 2;
constexpr DWORD CRYPT_XML_FIND_BY_URI_               = 1;
constexpr DWORD CRYPT_XML_FIND_BY_NAME_              = 2;
constexpr DWORD CRYPT_XML_FIND_BY_CNG_ALGID_         = 3;
constexpr DWORD CRYPT_XML_KEYINFO_SPEC_NONE_         = 0;
constexpr DWORD CRYPT_XML_KEYINFO_SPEC_ENCODED_      = 1;
constexpr DWORD CRYPT_XML_KEYINFO_SPEC_PARAM_        = 2;
constexpr DWORD CRYPT_XML_SIGN_ADD_KEYVALUE_         = 0x00000001;
constexpr DWORD CRYPT_XML_TRANSFORM_ON_STREAM_       = 0x00000001;
constexpr DWORD CRYPT_XML_TRANSFORM_ON_NODESET_      = 0x00000002;
constexpr DWORD CERT_NCRYPT_KEY_SPEC_                = 0xFFFFFFFFu;

/* ---- Windows SDK ABI structures ---- */

using HCRYPTXML_ = void *;
using BCRYPT_KEY_HANDLE_ = void *;

enum CRYPT_XML_CHARSET_ : DWORD {
    CHARSET_AUTO    = 0,
    CHARSET_UTF8    = 1,
    CHARSET_UTF16LE = 2,
    CHARSET_UTF16BE = 3,
};

enum CRYPT_XML_PROPERTY_ID_ : DWORD {
    PROP_MAX_HEAP_SIZE      = 1,
    PROP_SIGNATURE_LOCATION = 2,
    PROP_MAX_SIGNATURES     = 3,
    PROP_DOC_DECLARATION    = 4,
    PROP_XML_OUTPUT_CHARSET = 5,
    PROP_HMAC_OUTPUT_LENGTH = 6,
};

struct CRYPT_XML_BLOB_ {
    CRYPT_XML_CHARSET_ dwCharset;
    ULONG              cbData;
    BYTE              *pbData;
};

struct CRYPT_XML_DATA_BLOB_ {
    ULONG  cbData;
    BYTE  *pbData;
};

struct CRYPT_XML_ALGORITHM_ {
    ULONG           cbSize;
    const WCHAR    *wszAlgorithm;
    CRYPT_XML_BLOB_ Encoded;
};

struct CRYPT_XML_TRANSFORM_INFO_ {
    ULONG        cbSize;
    const WCHAR *wszAlgorithm;
    ULONG        cbBufferSize;
    DWORD        dwFlags;
    void        *pfnCreateTransform;
};

struct CRYPT_XML_TRANSFORM_CHAIN_CONFIG_ {
    ULONG                      cbSize;
    ULONG                      cTransformInfo;
    CRYPT_XML_TRANSFORM_INFO_ **rgpTransformInfo;
};

struct CRYPT_XML_PROPERTY_ {
    CRYPT_XML_PROPERTY_ID_ dwPropId;
    const void            *pvValue;
    ULONG                  cbValue;
};

struct CRYPT_XML_ISSUER_SERIAL_ {
    const WCHAR *wszIssuer;
    const WCHAR *wszSerial;
};

struct CRYPT_XML_X509DATA_ITEM_ {
    DWORD dwType;
    union {
        CRYPT_XML_ISSUER_SERIAL_ IssuerSerial;
        CRYPT_XML_DATA_BLOB_     SKI;
        const WCHAR             *wszSubjectName;
        CRYPT_XML_DATA_BLOB_     Certificate;
        CRYPT_XML_DATA_BLOB_     CRL;
        CRYPT_XML_BLOB_          Custom;
    };
};

constexpr DWORD X509DATA_TYPE_ISSUER_SERIAL = 1;
constexpr DWORD X509DATA_TYPE_SKI           = 2;
constexpr DWORD X509DATA_TYPE_SUBJECT_NAME  = 3;
constexpr DWORD X509DATA_TYPE_CERTIFICATE   = 4;
constexpr DWORD X509DATA_TYPE_CRL           = 5;
constexpr DWORD X509DATA_TYPE_CUSTOM        = 6;

struct CRYPT_XML_X509DATA_ {
    UINT                      cX509Data;
    CRYPT_XML_X509DATA_ITEM_ *rgX509Data;
};

struct CRYPT_XML_KEY_DSA_KEY_VALUE_ {
    CRYPT_XML_DATA_BLOB_ P;
    CRYPT_XML_DATA_BLOB_ Q;
    CRYPT_XML_DATA_BLOB_ G;
    CRYPT_XML_DATA_BLOB_ Y;
    CRYPT_XML_DATA_BLOB_ J;
    CRYPT_XML_DATA_BLOB_ Seed;
    CRYPT_XML_DATA_BLOB_ Counter;
};

struct CRYPT_XML_KEY_RSA_KEY_VALUE_ {
    CRYPT_XML_DATA_BLOB_ Modulus;
    CRYPT_XML_DATA_BLOB_ Exponent;
};

struct CRYPT_XML_KEY_ECDSA_KEY_VALUE_ {
    const WCHAR         *wszNamedCurve;
    CRYPT_XML_DATA_BLOB_ X;
    CRYPT_XML_DATA_BLOB_ Y;
    CRYPT_XML_BLOB_      ExplicitPara;
};

struct CRYPT_XML_KEY_VALUE_ {
    DWORD dwType;
    union {
        CRYPT_XML_KEY_DSA_KEY_VALUE_   DSAKeyValue;
        CRYPT_XML_KEY_RSA_KEY_VALUE_   RSAKeyValue;
        CRYPT_XML_KEY_ECDSA_KEY_VALUE_ ECDSAKeyValue;
        CRYPT_XML_BLOB_                Custom;
    };
};

constexpr DWORD KEY_VALUE_TYPE_DSA    = 1;
constexpr DWORD KEY_VALUE_TYPE_RSA    = 2;
constexpr DWORD KEY_VALUE_TYPE_ECDSA  = 3;
constexpr DWORD KEY_VALUE_TYPE_CUSTOM = 4;

struct CRYPT_XML_KEY_INFO_ITEM_ {
    DWORD dwType;
    union {
        const WCHAR         *wszKeyName;
        CRYPT_XML_KEY_VALUE_ KeyValue;
        CRYPT_XML_BLOB_      RetrievalMethod;
        CRYPT_XML_X509DATA_  X509Data;
        CRYPT_XML_BLOB_      Custom;
    };
};

constexpr DWORD KEYINFO_TYPE_KEYNAME   = 1;
constexpr DWORD KEYINFO_TYPE_KEYVALUE  = 2;
constexpr DWORD KEYINFO_TYPE_RETRIEVAL = 3;
constexpr DWORD KEYINFO_TYPE_X509DATA  = 4;
constexpr DWORD KEYINFO_TYPE_CUSTOM    = 5;

struct CRYPT_XML_KEY_INFO_ {
    ULONG                    cbSize;
    const WCHAR             *wszId;
    UINT                     cKeyInfo;
    CRYPT_XML_KEY_INFO_ITEM_ *rgKeyInfo;
    BCRYPT_KEY_HANDLE_       hVerifyKey;
};

struct CRYPT_XML_REFERENCE_ {
    ULONG                cbSize;
    HCRYPTXML_           hReference;
    const WCHAR         *wszId;
    const WCHAR         *wszUri;
    const WCHAR         *wszType;
    CRYPT_XML_ALGORITHM_ DigestMethod;
    CRYPT_XML_DATA_BLOB_ DigestValue; /* ABI-identical to CRYPT_DATA_BLOB */
    ULONG                cTransform;
    CRYPT_XML_ALGORITHM_ *rgTransform;
};

struct CRYPT_XML_REFERENCES_ {
    ULONG                 cReference;
    CRYPT_XML_REFERENCE_ **rgpReference;
};

struct CRYPT_XML_OBJECT_ {
    ULONG                 cbSize;
    HCRYPTXML_            hObject;
    const WCHAR          *wszId;
    const WCHAR          *wszMimeType;
    const WCHAR          *wszEncoding;
    CRYPT_XML_REFERENCES_ Manifest;
    CRYPT_XML_BLOB_       Encoded;
};

struct CRYPT_XML_SIGNED_INFO_ {
    ULONG                 cbSize;
    const WCHAR          *wszId;
    CRYPT_XML_ALGORITHM_  Canonicalization;
    CRYPT_XML_ALGORITHM_  SignatureMethod;
    ULONG                 cReference;
    CRYPT_XML_REFERENCE_ **rgpReference;
    CRYPT_XML_BLOB_       Encoded;
};

struct CRYPT_XML_SIGNATURE_ {
    ULONG                  cbSize;
    HCRYPTXML_             hSignature;
    const WCHAR           *wszId;
    CRYPT_XML_SIGNED_INFO_ SignedInfo;
    CRYPT_XML_DATA_BLOB_   SignatureValue; /* ABI-identical to CRYPT_DATA_BLOB */
    CRYPT_XML_KEY_INFO_   *pKeyInfo;
    ULONG                  cObject;
    CRYPT_XML_OBJECT_    **rgpObject;
};

struct CRYPT_XML_DOC_CTXT_ {
    ULONG                              cbSize;
    HCRYPTXML_                         hDocCtxt;
    CRYPT_XML_TRANSFORM_CHAIN_CONFIG_ *pTransformsConfig;
    ULONG                              cSignature;
    CRYPT_XML_SIGNATURE_             **rgpSignature;
};

struct CRYPT_XML_STATUS_ {
    ULONG cbSize;
    DWORD dwErrorStatus;
    DWORD dwInfoStatus;
};

struct CRYPT_XML_ALGORITHM_INFO_ {
    DWORD        cbSize;
    const WCHAR *wszAlgorithmURI;
    const WCHAR *wszName;
    DWORD        dwGroupId;
    const WCHAR *wszCNGAlgid;
    const WCHAR *wszCNGExtraAlgid;
    DWORD        dwSignFlags;
    DWORD        dwVerifyFlags;
    void        *pvPaddingInfo;
    void        *pvExtraInfo;
};
static_assert(sizeof(CRYPT_XML_ALGORITHM_INFO_) == (TT_64 ? 72 : 40), "CRYPT_XML_ALGORITHM_INFO ABI size");

typedef HRESULT (WINAPI *PFN_CRYPT_XML_WRITE_CALLBACK_)(void *pvCallbackState, const BYTE *pbData, ULONG cbData);
typedef BOOL    (WINAPI *PFN_CRYPT_XML_ENUM_ALGORITHM_INFO_)(const CRYPT_XML_ALGORITHM_INFO_ *pInfo, void *pvArg);
typedef HRESULT (WINAPI *PFN_CRYPT_XML_DATA_PROVIDER_READ_)(void *pvCallbackState, BYTE *pbData, ULONG cbData, ULONG *pcbRead);
typedef HRESULT (WINAPI *PFN_CRYPT_XML_DATA_PROVIDER_CLOSE_)(void *pvCallbackState);

struct CRYPT_XML_DATA_PROVIDER_ {
    void                              *pvCallbackState;
    ULONG                              cbBufferSize;
    PFN_CRYPT_XML_DATA_PROVIDER_READ_  pfnRead;
    PFN_CRYPT_XML_DATA_PROVIDER_CLOSE_ pfnClose;
};
static_assert(sizeof(CRYPT_XML_DATA_PROVIDER_) == (TT_64 ? 32 : 16), "CRYPT_XML_DATA_PROVIDER ABI size");

struct CRYPT_XML_KEYINFO_PARAM_ {
    const WCHAR          *wszId;
    const WCHAR          *wszKeyName;
    CRYPT_XML_DATA_BLOB_  SKI;
    const WCHAR          *wszSubjectName;
    ULONG                 cCertificate;
    CRYPT_XML_DATA_BLOB_ *rgCertificate;
    ULONG                 cCRL;
    CRYPT_XML_DATA_BLOB_ *rgCRL;
};
static_assert(sizeof(CRYPT_XML_KEYINFO_PARAM_) == (TT_64 ? 72 : 36), "CRYPT_XML_KEYINFO_PARAM ABI size");

/* Exact Windows x64 / i386 ABI size verification (matches Windows SDK & MinGW/Wine cryptxml.h) */
static_assert(sizeof(CRYPT_XML_BLOB_)                  == (TT_64 ?  16 :  12), "CRYPT_XML_BLOB ABI size");
static_assert(sizeof(CRYPT_XML_DATA_BLOB_)             == (TT_64 ?  16 :   8), "CRYPT_XML_DATA_BLOB ABI size");
static_assert(sizeof(CRYPT_XML_ALGORITHM_)             == (TT_64 ?  32 :  20), "CRYPT_XML_ALGORITHM ABI size");
static_assert(sizeof(CRYPT_XML_ISSUER_SERIAL_)         == (TT_64 ?  16 :   8), "CRYPT_XML_ISSUER_SERIAL ABI size");
static_assert(sizeof(CRYPT_XML_X509DATA_ITEM_)         == (TT_64 ?  24 :  16), "CRYPT_XML_X509DATA_ITEM ABI size");
static_assert(sizeof(CRYPT_XML_X509DATA_)              == (TT_64 ?  16 :   8), "CRYPT_XML_X509DATA ABI size");
static_assert(sizeof(CRYPT_XML_KEY_DSA_KEY_VALUE_)     == (TT_64 ? 112 :  56), "CRYPT_XML_KEY_DSA_KEY_VALUE ABI size");
static_assert(sizeof(CRYPT_XML_KEY_RSA_KEY_VALUE_)     == (TT_64 ?  32 :  16), "CRYPT_XML_KEY_RSA_KEY_VALUE ABI size");
static_assert(sizeof(CRYPT_XML_KEY_ECDSA_KEY_VALUE_)   == (TT_64 ?  56 :  32), "CRYPT_XML_KEY_ECDSA_KEY_VALUE ABI size");
static_assert(sizeof(CRYPT_XML_KEY_VALUE_)             == (TT_64 ? 120 :  60), "CRYPT_XML_KEY_VALUE ABI size");
static_assert(sizeof(CRYPT_XML_KEY_INFO_ITEM_)         == (TT_64 ? 128 :  64), "CRYPT_XML_KEY_INFO_ITEM ABI size");
static_assert(sizeof(CRYPT_XML_KEY_INFO_)              == (TT_64 ?  40 :  20), "CRYPT_XML_KEY_INFO ABI size");
static_assert(sizeof(CRYPT_XML_REFERENCE_)             == (TT_64 ? 104 :  56), "CRYPT_XML_REFERENCE ABI size");
static_assert(sizeof(CRYPT_XML_REFERENCES_)            == (TT_64 ?  16 :   8), "CRYPT_XML_REFERENCES ABI size");
static_assert(sizeof(CRYPT_XML_OBJECT_)                == (TT_64 ?  72 :  40), "CRYPT_XML_OBJECT ABI size");
static_assert(sizeof(CRYPT_XML_SIGNED_INFO_)           == (TT_64 ? 112 :  68), "CRYPT_XML_SIGNED_INFO ABI size");
static_assert(sizeof(CRYPT_XML_SIGNATURE_)             == (TT_64 ? 176 : 100), "CRYPT_XML_SIGNATURE ABI size");
static_assert(sizeof(CRYPT_XML_DOC_CTXT_)              == (TT_64 ?  40 :  20), "CRYPT_XML_DOC_CTXT ABI size");
static_assert(sizeof(CRYPT_XML_STATUS_)                == (TT_64 ?  12 :  12), "CRYPT_XML_STATUS ABI size");
static_assert(sizeof(CRYPT_XML_PROPERTY_)              == (TT_64 ?  24 :  12), "CRYPT_XML_PROPERTY ABI size");
static_assert(sizeof(CRYPT_XML_TRANSFORM_CHAIN_CONFIG_)== (TT_64 ?  16 :  12), "CRYPT_XML_TRANSFORM_CHAIN_CONFIG ABI size");

/* ---- XMLDSig namespace & algorithm URI constants ---- */

const char NS_XMLDSIG[]   = "http://www.w3.org/2000/09/xmldsig#";
const char NS_XMLDSIG11[] = "http://www.w3.org/2009/xmldsig11#";
const char NS_EXC_C14N[]  = "http://www.w3.org/2001/10/xml-exc-c14n#";

/* ---- Guest-heap (<2 GiB on non-LAA i386) helpers for public CRYPT_XML_* object graphs ---- */

struct GuestDeleter {
    void operator()(void *p) const noexcept { if (p) tt_heap_free(p); }
};
template <typename T>
using GuestPtr = std::unique_ptr<T, GuestDeleter>;

template <typename T>
GuestPtr<T> guest_new_zero() noexcept
{
    return GuestPtr<T>((T *)tt_heap_alloc(sizeof(T), true));
}

template <typename T>
struct GuestArray {
    T *p_ = nullptr;
    size_t n_ = 0;
    size_t cap_ = 0;

    GuestArray() = default;
    GuestArray(const GuestArray &) = delete;
    GuestArray &operator=(const GuestArray &) = delete;
    GuestArray(GuestArray &&o) noexcept : p_(o.p_), n_(o.n_), cap_(o.cap_) { o.p_ = nullptr; o.n_ = o.cap_ = 0; }
    GuestArray &operator=(GuestArray &&o) noexcept {
        if (this != &o) { reset(); p_ = o.p_; n_ = o.n_; cap_ = o.cap_; o.p_ = nullptr; o.n_ = o.cap_ = 0; }
        return *this;
    }
    ~GuestArray() { reset(); }

    void reset() noexcept { if (p_) { tt_heap_free(p_); p_ = nullptr; } n_ = cap_ = 0; }
    T *data() const noexcept { return p_; }
    size_t size() const noexcept { return n_; }
    bool empty() const noexcept { return n_ == 0; }
    T *begin() noexcept { return p_; }
    T *end() noexcept { return p_ + n_; }
    const T *begin() const noexcept { return p_; }
    const T *end() const noexcept { return p_ + n_; }

    bool reserve(size_t want) noexcept {
        if (want <= cap_) return true;
        size_t grow = want;
        if (cap_ && cap_ <= SIZE_MAX / 2u && cap_ * 2u > grow) grow = cap_ * 2u;
        size_t bytes = 0;
        if (!tt::checked_mul(grow, sizeof(T), &bytes)) {
            grow = want;
            if (!tt::checked_mul(grow, sizeof(T), &bytes)) return false;
        }
        void *nb = p_ ? tt_heap_realloc(p_, bytes, false) : tt_heap_alloc(bytes ? bytes : 1u, false);
        if (!nb && grow > want) {
            grow = want;
            if (!tt::checked_mul(grow, sizeof(T), &bytes)) return false;
            nb = p_ ? tt_heap_realloc(p_, bytes, false) : tt_heap_alloc(bytes ? bytes : 1u, false);
        }
        if (!nb) return false;
        p_ = (T *)nb;
        cap_ = grow;
        return true;
    }

    bool push_back(const T &v) noexcept {
        size_t next = 0;
        if (!tt::checked_add(n_, (size_t)1u, &next) || !reserve(next)) return false;
        p_[n_++] = v;
        return true;
    }

    void pop_back() noexcept { if (n_) n_--; }

    void erase_at(size_t idx) noexcept {
        if (idx >= n_) return;
        if (idx + 1u < n_) memmove(p_ + idx, p_ + idx + 1u, (n_ - idx - 1u) * sizeof(T));
        n_--;
    }
};

/* ---- Stable guest-heap arena owned by DocState so returned pointers remain valid until CryptXmlClose ---- */

struct Arena {
    std::vector<void *> blocks;
    bool oom = false;

    Arena() = default;
    Arena(const Arena &) = delete;
    Arena &operator=(const Arena &) = delete;
    ~Arena() { for (void *p : blocks) tt_heap_free(p); }

    const WCHAR *dup_u8(const char *s)
    {
        if (!s) return nullptr;
        size_t slen = strlen(s);
        if (slen > (size_t)INT_MAX) { oom = true; return nullptr; }
        int need = slen ? tt_utf8_to_utf16(s, (int)slen, nullptr, 0) : 0;
        if (need < 0) { oom = true; return nullptr; }
        size_t chars = 0, bytes = 0;
        if (!tt::checked_add((size_t)need, (size_t)1u, &chars) ||
            !tt::checked_mul(chars, sizeof(WCHAR), &bytes) ||
            !tt::try_vec_grow(blocks, blocks.size() + 1u)) {
            oom = true;
            return nullptr;
        }
        WCHAR *buf = (WCHAR *)tt_heap_alloc(bytes, false);
        if (!buf) { oom = true; return nullptr; }
        int got = 0;
        if (need > 0) {
            got = tt_utf8_to_utf16(s, (int)slen, buf, need);
            if (got < 0 || got > need) { tt_heap_free(buf); oom = true; return nullptr; }
        }
        buf[got] = 0;
        blocks.push_back(buf);
        return buf;
    }

    BYTE *dup_bytes(const void *src, size_t len)
    {
        if (!len || !src) return nullptr;
        if (!tt::try_vec_grow(blocks, blocks.size() + 1u)) { oom = true; return nullptr; }
        BYTE *buf = (BYTE *)tt_heap_alloc(len, false);
        if (!buf) { oom = true; return nullptr; }
        memcpy(buf, src, len);
        blocks.push_back(buf);
        return buf;
    }
};

/* ---- Strict base64 decoder (binary-safe with explicit length; ignores ASCII whitespace) ---- */

bool decode_base64(const char *s, size_t len, std::vector<BYTE> &out)
{
    return tt_base64_decode(s, len, out, TT_B64_SKIP_WS | TT_B64_REQUIRE_PAD);
}

bool decode_base64(const std::string &s, std::vector<BYTE> &out)
{
    return decode_base64(s.data(), s.size(), out);
}

/* ---- XML node helpers ---- */

bool is_elem(xmlNodePtr n, const char *ns_uri, const char *local)
{
    if (!n || n->type != XML_ELEMENT_NODE || !n->name) return false;
    if (strcmp((const char *)n->name, local) != 0) return false;
    if (!ns_uri) return true;
    return n->ns && n->ns->href && strcmp((const char *)n->ns->href, ns_uri) == 0;
}

xmlNodePtr first_child_elem(xmlNodePtr parent, const char *ns_uri, const char *local)
{
    if (!parent) return nullptr;
    for (xmlNodePtr c = parent->children; c; c = c->next)
        if (is_elem(c, ns_uri, local)) return c;
    return nullptr;
}

std::string get_prop_str(xmlNodePtr n, const char *name)
{
    if (!n) return {};
    xmlChar *v = xmlGetNoNsProp(n, (const xmlChar *)name);
    if (!v) return {};
    std::string r((const char *)v);
    xmlFree(v);
    return r;
}

bool has_prop(xmlNodePtr n, const char *name, std::string &out)
{
    if (!n) return false;
    xmlChar *v = xmlGetNoNsProp(n, (const xmlChar *)name);
    if (!v) return false;
    out.assign((const char *)v);
    xmlFree(v);
    return true;
}

std::string node_text(xmlNodePtr n)
{
    if (!n) return {};
    xmlChar *c = xmlNodeGetContent(n);
    if (!c) return {};
    std::string r((const char *)c);
    xmlFree(c);
    return r;
}

void collect_text_excluding(xmlNodePtr node, xmlNodePtr exclude, std::string &out)
{
    if (!node || node == exclude) return;
    if (node->type == XML_TEXT_NODE || node->type == XML_CDATA_SECTION_NODE) {
        if (node->content) out.append((const char *)node->content);
        return;
    }
    for (xmlNodePtr c = node->children; c; c = c->next)
        collect_text_excluding(c, exclude, out);
}

std::string trim_ascii(const std::string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) b--;
    return s.substr(a, b - a);
}

std::vector<std::string> parse_inclusive_prefixes(xmlNodePtr alg_node)
{
    std::vector<std::string> out;
    xmlNodePtr inc = first_child_elem(alg_node, NS_EXC_C14N, "InclusiveNamespaces");
    if (!inc) return out;
    std::string list = get_prop_str(inc, "PrefixList");
    size_t i = 0;
    while (i < list.size()) {
        while (i < list.size() && (list[i] == ' ' || list[i] == '\t' || list[i] == '\r' || list[i] == '\n')) i++;
        size_t j = i;
        while (j < list.size() && list[j] != ' ' && list[j] != '\t' && list[j] != '\r' && list[j] != '\n') j++;
        if (j > i) out.push_back(list.substr(i, j - i));
        i = j;
    }
    return out;
}

/* ---- C14N helpers (libxml2 xmlC14NExecute / xmlC14NDocDumpMemory) ---- */

struct C14nSpec {
    int  mode = XML_C14N_1_0;
    bool with_comments = false;
};

bool parse_c14n_uri(const std::string &uri, C14nSpec &spec)
{
    if (uri == "http://www.w3.org/TR/2001/REC-xml-c14n-20010315") {
        spec = { XML_C14N_1_0, false }; return true;
    }
    if (uri == "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments") {
        spec = { XML_C14N_1_0, true }; return true;
    }
    if (uri == "http://www.w3.org/2006/12/xml-c14n11") {
        spec = { XML_C14N_1_1, false }; return true;
    }
    if (uri == "http://www.w3.org/2006/12/xml-c14n11#WithComments") {
        spec = { XML_C14N_1_1, true }; return true;
    }
    if (uri == "http://www.w3.org/2001/10/xml-exc-c14n#") {
        spec = { XML_C14N_EXCLUSIVE_1_0, false }; return true;
    }
    if (uri == "http://www.w3.org/2001/10/xml-exc-c14n#WithComments") {
        spec = { XML_C14N_EXCLUSIVE_1_0, true }; return true;
    }
    return false;
}

struct C14nFilter {
    xmlNodePtr include_root = nullptr;     /* NULL: whole document */
    xmlNodePtr exclude_subtree = nullptr;  /* non-NULL: omit this subtree (enveloped-signature) */
};

int c14n_is_visible(void *user_data, xmlNode *node, xmlNode *parent)
{
    const auto *f = (const C14nFilter *)user_data;
    if (!node) return 0;
    /* For namespace decls, libxml2 passes the owning element in `parent`. */
    xmlNodePtr anchor = (node->type == XML_NAMESPACE_DECL) ? parent : node;
    if (f->exclude_subtree) {
        for (xmlNodePtr p = anchor; p; p = p->parent)
            if (p == f->exclude_subtree) return 0;
    }
    if (!f->include_root) return 1;
    for (xmlNodePtr p = anchor; p; p = p->parent)
        if (p == f->include_root) return 1;
    return 0;
}

bool canonicalize_xml(xmlDocPtr doc, xmlNodePtr include_root, xmlNodePtr exclude_subtree,
                      const C14nSpec &spec, const std::vector<std::string> &inc_ns,
                      std::vector<BYTE> &out)
{
    out.clear();
    if (!doc) return false;

    std::vector<xmlChar *> prefixes;
    if (spec.mode == XML_C14N_EXCLUSIVE_1_0 && !inc_ns.empty()) {
        prefixes.reserve(inc_ns.size() + 1);
        for (const auto &p : inc_ns) prefixes.push_back((xmlChar *)p.c_str());
        prefixes.push_back(nullptr);
    }
    xmlChar **inc_ptr = prefixes.empty() ? nullptr : prefixes.data();

    if (!include_root && !exclude_subtree) {
        xmlChar *mem = nullptr;
        int len = xmlC14NDocDumpMemory(doc, nullptr, spec.mode, inc_ptr, spec.with_comments ? 1 : 0, &mem);
        if (len < 0 || !mem) { if (mem) xmlFree(mem); return false; }
        if (len > 0) out.assign((const BYTE *)mem, (const BYTE *)mem + len);
        xmlFree(mem);
        return true;
    }

    xmlOutputBufferPtr obuf = xmlAllocOutputBuffer(nullptr);
    if (!obuf) return false;
    C14nFilter filter{ include_root, exclude_subtree };
    int rc = xmlC14NExecute(doc, c14n_is_visible, &filter, spec.mode, inc_ptr, spec.with_comments ? 1 : 0, obuf);
    bool ok = rc >= 0;
    if (ok) {
        const xmlChar *ptr = xmlOutputBufferGetContent(obuf);
        size_t sz = xmlOutputBufferGetSize(obuf);
        if (sz > 0 && ptr) out.assign((const BYTE *)ptr, (const BYTE *)ptr + sz);
    }
    xmlOutputBufferClose(obuf);
    return ok;
}

/* ---- OpenSSL key construction, BCrypt interop, and signature verification ---- */

struct BnGuard { BIGNUM *b = nullptr; ~BnGuard() { BN_clear_free(b); } };

EVP_PKEY *pkey_fromdata(const char *type, OSSL_PARAM_BLD *bld)
{
    if (!bld) return nullptr;
    OSSL_PARAM *prm = OSSL_PARAM_BLD_to_param(bld);
    OSSL_PARAM_BLD_free(bld);
    if (!prm) return nullptr;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr);
    EVP_PKEY *pk = nullptr;
    if (ctx && EVP_PKEY_fromdata_init(ctx) > 0)
        EVP_PKEY_fromdata(ctx, &pk, EVP_PKEY_PUBLIC_KEY, prm);
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(prm);
    ERR_clear_error();
    return pk;
}

EVP_PKEY *make_rsa_pubkey(const BYTE *mod, size_t mod_len, const BYTE *exp, size_t exp_len)
{
    if (!mod || !mod_len || !exp || !exp_len || mod_len > (size_t)INT_MAX || exp_len > (size_t)INT_MAX) return nullptr;
    BnGuard n, e;
    n.b = BN_bin2bn(mod, (int)mod_len, nullptr);
    e.b = BN_bin2bn(exp, (int)exp_len, nullptr);
    if (!n.b || !e.b || BN_is_zero(n.b) || BN_is_zero(e.b) || BN_is_one(e.b)) { ERR_clear_error(); return nullptr; }
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    if (!bld) { ERR_clear_error(); return nullptr; }
    if (!OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n.b) ||
        !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e.b)) {
        OSSL_PARAM_BLD_free(bld);
        ERR_clear_error();
        return nullptr;
    }
    return pkey_fromdata("RSA", bld);
}

EVP_PKEY *make_dsa_pubkey(const BYTE *p, size_t cp, const BYTE *q, size_t cq,
                          const BYTE *g, size_t cg, const BYTE *y, size_t cy)
{
    if (!p || !cp || !q || !cq || !g || !cg || !y || !cy) return nullptr;
    if (cp > (size_t)INT_MAX || cq > (size_t)INT_MAX || cg > (size_t)INT_MAX || cy > (size_t)INT_MAX) return nullptr;
    BnGuard bp, bq, bg, by;
    bp.b = BN_bin2bn(p, (int)cp, nullptr);
    bq.b = BN_bin2bn(q, (int)cq, nullptr);
    bg.b = BN_bin2bn(g, (int)cg, nullptr);
    by.b = BN_bin2bn(y, (int)cy, nullptr);
    if (!bp.b || !bq.b || !bg.b || !by.b || BN_is_zero(bp.b) || BN_is_zero(bq.b)) { ERR_clear_error(); return nullptr; }
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    if (!bld) { ERR_clear_error(); return nullptr; }
    if (!OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_P, bp.b) ||
        !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_Q, bq.b) ||
        !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_G, bg.b) ||
        !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PUB_KEY, by.b)) {
        OSSL_PARAM_BLD_free(bld);
        ERR_clear_error();
        return nullptr;
    }
    return pkey_fromdata("DSA", bld);
}

struct CurveMap { const char *oid_uri; const char *ossl; const WCHAR *bcrypt_alg; DWORD bcrypt_pub_magic; size_t coord_bytes; };
const CurveMap kCurves[] = {
    { "urn:oid:1.2.840.10045.3.1.7", "prime256v1", (const WCHAR *)u"ECDSA_P256", 0x31534345u, 32 },
    { "urn:oid:1.3.132.0.34",        "secp384r1",  (const WCHAR *)u"ECDSA_P384", 0x33534345u, 48 },
    { "urn:oid:1.3.132.0.35",        "secp521r1",  (const WCHAR *)u"ECDSA_P521", 0x35534345u, 66 },
};

EVP_PKEY *make_ec_pubkey(const char *ossl_group, const BYTE *x, size_t cx, const BYTE *y, size_t cy, size_t coord_bytes)
{
    if (!ossl_group || !x || !y || !cx || !cy || cx > coord_bytes || cy > coord_bytes) return nullptr;
    std::vector<BYTE> pt(1 + 2 * coord_bytes, 0);
    pt[0] = 0x04;
    memcpy(pt.data() + 1 + (coord_bytes - cx), x, cx);
    memcpy(pt.data() + 1 + coord_bytes + (coord_bytes - cy), y, cy);
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    if (!bld) { ERR_clear_error(); return nullptr; }
    if (!OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, ossl_group, 0) ||
        !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pt.data(), pt.size())) {
        OSSL_PARAM_BLD_free(bld);
        ERR_clear_error();
        return nullptr;
    }
    EVP_PKEY *pk = pkey_fromdata("EC", bld);
    if (pk) {
        EVP_PKEY_CTX *v = EVP_PKEY_CTX_new_from_pkey(nullptr, pk, nullptr);
        bool ok = v && EVP_PKEY_public_check(v) == 1;
        EVP_PKEY_CTX_free(v);
        ERR_clear_error();
        if (!ok) { EVP_PKEY_free(pk); return nullptr; }
    }
    return pk;
}

/* BCrypt dynamic lookups (no private header dependency on crypto.cpp) */
using pfn_BCryptOpenAlg_t   = NTSTATUS (WINAPI *)(void **, const WCHAR *, const WCHAR *, ULONG);
using pfn_BCryptCloseAlg_t  = NTSTATUS (WINAPI *)(void *, ULONG);
using pfn_BCryptImportKey_t = NTSTATUS (WINAPI *)(void *, void *, const WCHAR *, void **, BYTE *, ULONG, ULONG);
using pfn_BCryptExportKey_t = NTSTATUS (WINAPI *)(void *, void *, const WCHAR *, BYTE *, ULONG, ULONG *, ULONG);
using pfn_BCryptDestroyKey_t= NTSTATUS (WINAPI *)(void *);
using pfn_BCryptGetProp_t   = NTSTATUS (WINAPI *)(void *, const WCHAR *, BYTE *, ULONG, ULONG *, ULONG);

struct BcryptFns {
    pfn_BCryptOpenAlg_t    open_alg;
    pfn_BCryptCloseAlg_t   close_alg;
    pfn_BCryptImportKey_t  import_key;
    pfn_BCryptExportKey_t  export_key;
    pfn_BCryptDestroyKey_t destroy_key;
    pfn_BCryptGetProp_t    get_prop;
};

BcryptFns get_bcrypt()
{
    return {
        (pfn_BCryptOpenAlg_t)TT_CACHED_FN("bcrypt", "BCryptOpenAlgorithmProvider"),
        (pfn_BCryptCloseAlg_t)TT_CACHED_FN("bcrypt", "BCryptCloseAlgorithmProvider"),
        (pfn_BCryptImportKey_t)TT_CACHED_FN("bcrypt", "BCryptImportKeyPair"),
        (pfn_BCryptExportKey_t)TT_CACHED_FN("bcrypt", "BCryptExportKey"),
        (pfn_BCryptDestroyKey_t)TT_CACHED_FN("bcrypt", "BCryptDestroyKey"),
        (pfn_BCryptGetProp_t)TT_CACHED_FN("bcrypt", "BCryptGetProperty"),
    };
}

/* Import an OpenSSL EVP_PKEY into a real BCRYPT_KEY_HANDLE for CRYPT_XML_KEY_INFO.hVerifyKey */
bool pkey_to_bcrypt_handle(EVP_PKEY *pk, void *&out_alg, void *&out_key)
{
    out_alg = nullptr;
    out_key = nullptr;
    if (!pk) return false;
    BcryptFns bc = get_bcrypt();
    if (!bc.open_alg || !bc.close_alg || !bc.import_key || !bc.destroy_key) return false;

    if (EVP_PKEY_is_a(pk, "RSA") || EVP_PKEY_is_a(pk, "RSA-PSS")) {
        BnGuard n, e;
        if (!EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_RSA_N, &n.b) ||
            !EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_RSA_E, &e.b)) {
            ERR_clear_error();
            return false;
        }
        ULONG ce = (ULONG)BN_num_bytes(e.b), cn = (ULONG)BN_num_bytes(n.b);
        if (!ce || !cn) return false;
        std::vector<BYTE> blob(24 + ce + cn, 0);
        ULONG hdr[6] = { 0x31415352u /* BCRYPT_RSAPUBLIC_MAGIC */, (ULONG)EVP_PKEY_get_bits(pk), ce, cn, 0, 0 };
        memcpy(blob.data(), hdr, sizeof hdr);
        BN_bn2bin(e.b, blob.data() + 24);
        BN_bn2bin(n.b, blob.data() + 24 + ce);

        void *alg = nullptr, *key = nullptr;
        if (bc.open_alg(&alg, (const WCHAR *)u"RSA", nullptr, 0) != 0) return false;
        if (bc.import_key(alg, nullptr, (const WCHAR *)u"RSAPUBLICBLOB", &key, blob.data(), (ULONG)blob.size(), 0) != 0) {
            bc.close_alg(alg, 0);
            return false;
        }
        out_alg = alg;
        out_key = key;
        return true;
    }

    if (EVP_PKEY_is_a(pk, "EC")) {
        char grp[64] = {};
        size_t gl = 0;
        if (!EVP_PKEY_get_utf8_string_param(pk, OSSL_PKEY_PARAM_GROUP_NAME, grp, sizeof grp, &gl)) {
            ERR_clear_error();
            return false;
        }
        int nid = OBJ_txt2nid(grp);
        const CurveMap *cm = nullptr;
        for (const auto &c : kCurves) {
            if (OBJ_sn2nid(c.ossl) == nid) { cm = &c; break; }
        }
        if (!cm) return false;
        size_t pl = 0;
        if (!EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &pl) || pl != 1 + 2 * cm->coord_bytes) {
            ERR_clear_error();
            return false;
        }
        std::vector<BYTE> pt(pl);
        if (!EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, pt.data(), pl, &pl) || pt[0] != 0x04) {
            ERR_clear_error();
            return false;
        }
        std::vector<BYTE> blob(8 + 2 * cm->coord_bytes, 0);
        ULONG hdr[2] = { cm->bcrypt_pub_magic, (ULONG)cm->coord_bytes };
        memcpy(blob.data(), hdr, sizeof hdr);
        memcpy(blob.data() + 8, pt.data() + 1, 2 * cm->coord_bytes);

        void *alg = nullptr, *key = nullptr;
        if (bc.open_alg(&alg, cm->bcrypt_alg, nullptr, 0) != 0) return false;
        if (bc.import_key(alg, nullptr, (const WCHAR *)u"ECCPUBLICBLOB", &key, blob.data(), (ULONG)blob.size(), 0) != 0) {
            bc.close_alg(alg, 0);
            return false;
        }
        out_alg = alg;
        out_key = key;
        return true;
    }

    if (EVP_PKEY_is_a(pk, "DSA")) {
        BnGuard bp, bq, bg, by;
        if (!EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_FFC_P, &bp.b) ||
            !EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_FFC_Q, &bq.b) ||
            !EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_FFC_G, &bg.b) ||
            !EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_PUB_KEY, &by.b)) {
            ERR_clear_error();
            return false;
        }
        ULONG cb_p = (ULONG)BN_num_bytes(bp.b), cb_q = (ULONG)BN_num_bytes(bq.b);
        ULONG cb_g = (ULONG)BN_num_bytes(bg.b), cb_y = (ULONG)BN_num_bytes(by.b);
        ULONG cb_key = ((cb_p + 7u) / 8u) * 8u;
        if (cb_key < 64 || cb_key > 384 || cb_q == 0 || cb_q > 32 || cb_g > cb_key || cb_y > cb_key)
            return false;

        std::vector<BYTE> blob;
        if (cb_key <= 128 && cb_q <= 20) {
            /* FIPS 186-2 BCRYPT_DSA_KEY_BLOB */
            blob.assign(52 + 3 * (size_t)cb_key, 0);
            ULONG hdr[2] = { 0x42505344u /* DSPB */, cb_key };
            memcpy(blob.data(), hdr, 8);
            memset(blob.data() + 8, 0xFF, 24); /* Count + Seed unknown */
            BN_bn2binpad(bq.b, blob.data() + 32, 20);
            BN_bn2binpad(bp.b, blob.data() + 52, (int)cb_key);
            BN_bn2binpad(bg.b, blob.data() + 52 + cb_key, (int)cb_key);
            BN_bn2binpad(by.b, blob.data() + 52 + 2 * (size_t)cb_key, (int)cb_key);
        } else {
            /* FIPS 186-3 BCRYPT_DSA_KEY_BLOB_V2 */
            ULONG cb_grp = cb_q <= 20 ? 20u : (cb_q <= 28 ? 28u : 32u);
            ULONG hash_alg = cb_grp <= 20 ? 0u : 1u; /* SHA1 or SHA256 */
            blob.assign(28 + cb_grp + cb_grp + 3 * (size_t)cb_key, 0);
            ULONG hdr[6] = { 0x32425044u /* DPB2 */, cb_key, hash_alg, 1u, cb_grp, cb_grp };
            memcpy(blob.data(), hdr, 24);
            memset(blob.data() + 24, 0xFF, 4 + cb_grp); /* Count + Seed unknown */
            size_t off = 28 + cb_grp;
            BN_bn2binpad(bq.b, blob.data() + off, (int)cb_grp); off += cb_grp;
            BN_bn2binpad(bp.b, blob.data() + off, (int)cb_key); off += cb_key;
            BN_bn2binpad(bg.b, blob.data() + off, (int)cb_key); off += cb_key;
            BN_bn2binpad(by.b, blob.data() + off, (int)cb_key);
        }

        void *alg = nullptr, *key = nullptr;
        if (bc.open_alg(&alg, (const WCHAR *)u"DSA", nullptr, 0) != 0) return false;
        if (bc.import_key(alg, nullptr, (const WCHAR *)u"DSAPUBLICBLOB", &key, blob.data(), (ULONG)blob.size(), 0) != 0) {
            bc.close_alg(alg, 0);
            return false;
        }
        out_alg = alg;
        out_key = key;
        return true;
    }

    return false;
}

/* Reconstruct an OpenSSL EVP_PKEY from any caller-supplied BCRYPT_KEY_HANDLE */
EVP_PKEY *pkey_from_bcrypt_handle(BCRYPT_KEY_HANDLE_ hKey)
{
    if (!hKey || ((uintptr_t)hKey < 0x10000u) || (((uintptr_t)hKey & 3u) != 0)) return nullptr;
    BcryptFns bc = get_bcrypt();
    if (!bc.export_key) return nullptr;

    auto try_export = [&](const WCHAR *blob_type, std::vector<BYTE> &buf) -> bool {
        ULONG need = 0;
        if (bc.export_key(hKey, nullptr, blob_type, nullptr, 0, &need, 0) != 0 || need < 8)
            return false;
        buf.resize(need);
        ULONG got = 0;
        if (bc.export_key(hKey, nullptr, blob_type, buf.data(), need, &got, 0) != 0 || got < 8)
            return false;
        buf.resize(got);
        return true;
    };

    std::vector<BYTE> buf;
    if (try_export((const WCHAR *)u"RSAPUBLICBLOB", buf) && buf.size() >= 24) {
        ULONG hdr[6];
        memcpy(hdr, buf.data(), 24);
        if (hdr[0] == 0x31415352u /* RSA1 */ && hdr[2] > 0 && hdr[3] > 0 &&
            (uint64_t)24 + hdr[2] + hdr[3] <= buf.size()) {
            return make_rsa_pubkey(buf.data() + 24 + hdr[2], hdr[3], buf.data() + 24, hdr[2]);
        }
    }

    if (try_export((const WCHAR *)u"ECCPUBLICBLOB", buf) && buf.size() >= 8) {
        ULONG hdr[2];
        memcpy(hdr, buf.data(), 8);
        ULONG magic = hdr[0], cb = hdr[1];
        if (cb > 0 && cb <= 128 && (uint64_t)8 + 2ull * cb <= buf.size()) {
            const char *ossl = nullptr;
            if (magic == 0x31534345u || magic == 0x314B4345u) ossl = "prime256v1";
            else if (magic == 0x33534345u || magic == 0x334B4345u) ossl = "secp384r1";
            else if (magic == 0x35534345u || magic == 0x354B4345u) ossl = "secp521r1";
            else if ((magic == 0x50444345u || magic == 0x504B4345u) && bc.get_prop) {
                WCHAR cname[64] = {};
                ULONG clen = 0;
                if (bc.get_prop(hKey, (const WCHAR *)u"ECCCurveName", (BYTE *)cname, sizeof cname - 2, &clen, 0) == 0) {
                    std::string cn;
                    for (size_t i = 0; i < clen / 2 && cname[i]; i++) cn.push_back((char)cname[i]);
                    if (cn == "nistP256" || cn == "secP256r1") ossl = "prime256v1";
                    else if (cn == "nistP384" || cn == "secP384r1") ossl = "secp384r1";
                    else if (cn == "nistP521" || cn == "secP521r1") ossl = "secp521r1";
                }
            }
            if (ossl)
                return make_ec_pubkey(ossl, buf.data() + 8, cb, buf.data() + 8 + cb, cb, cb);
        }
    }

    if (try_export((const WCHAR *)u"DSAPUBLICBLOB", buf) && buf.size() >= 52) {
        ULONG magic = 0, cbKey = 0;
        memcpy(&magic, buf.data(), 4);
        memcpy(&cbKey, buf.data() + 4, 4);
        if (magic == 0x42505344u /* DSPB */ && cbKey > 0 && cbKey <= 512 &&
            (uint64_t)52 + 3ull * cbKey <= buf.size()) {
            /* BCRYPT_DSA_KEY_BLOB: dwMagic(4), cbKey(4), Count(4), Seed(20), q(20), then p(cbKey), g(cbKey), y(cbKey) */
            const BYTE *q = buf.data() + 32;
            const BYTE *p = buf.data() + 52;
            const BYTE *g = p + cbKey;
            const BYTE *y = g + cbKey;
            return make_dsa_pubkey(p, cbKey, q, 20, g, cbKey, y, cbKey);
        }
        if (magic == 0x32425044u /* DPB2 */ && buf.size() >= 32) {
            ULONG cbKey2 = 0, cbGroup = 0, cbSeed = 0;
            memcpy(&cbKey2, buf.data() + 4, 4);
            /* hashAlg(4), standardVersion(4), cbSeedLength(4), cbGroupSize(4), Count(4) */
            memcpy(&cbSeed, buf.data() + 16, 4);
            memcpy(&cbGroup, buf.data() + 20, 4);
            if (cbKey2 > 0 && cbKey2 <= 512 && cbGroup > 0 && cbGroup <= 64 && cbSeed <= 128 &&
                (uint64_t)28 + cbSeed + cbGroup + 3ull * cbKey2 <= buf.size()) {
                size_t off = (size_t)28 + cbSeed;
                const BYTE *q = buf.data() + off;
                const BYTE *p = q + cbGroup;
                const BYTE *g = p + cbKey2;
                const BYTE *y = g + cbKey2;
                return make_dsa_pubkey(p, cbKey2, q, cbGroup, g, cbKey2, y, cbKey2);
            }
        }
    }

    return nullptr;
}

/* Convert raw XMLDSig big-endian r || s (IEEE P1363) into ASN.1 DER SEQUENCE { INTEGER r, INTEGER s } */
bool push_der_len(std::vector<BYTE> &out, size_t len)
{
    if (len < 0x80) {
        if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
        out.push_back((BYTE)len);
        return true;
    }
    BYTE tmp[sizeof(size_t)];
    size_t n = 0;
    for (size_t v = len; v; v >>= 8) tmp[n++] = (BYTE)(v & 0xFFu);
    size_t need = 0;
    if (!tt::checked_add(out.size(), n + 1u, &need) || !tt::try_vec_grow(out, need)) return false;
    out.push_back((BYTE)(0x80u | n));
    while (n--) out.push_back(tmp[n]);
    return true;
}

bool raw_rs_to_der(const BYTE *sig, size_t len, std::vector<BYTE> &der)
{
    der.clear();
    if (!sig || len < 2 || (len & 1) != 0) return false;
    size_t half = len / 2;
    auto push_int = [&](const BYTE *p, size_t n, std::vector<BYTE> &dst) -> bool {
        bool all_zero = true;
        for (size_t i = 0; i < n; i++) if (p[i] != 0) { all_zero = false; break; }
        if (all_zero) return false;
        while (n > 1 && *p == 0) { p++; n--; }
        bool pad = (*p & 0x80) != 0;
        size_t val_len = 0;
        if (!tt::checked_add(n, pad ? (size_t)1u : (size_t)0u, &val_len)) return false;
        if (!tt::try_vec_grow(dst, dst.size() + 1u)) return false;
        dst.push_back(0x02);
        if (!push_der_len(dst, val_len)) return false;
        size_t need = 0;
        if (!tt::checked_add(dst.size(), val_len, &need) || !tt::try_vec_grow(dst, need)) return false;
        if (pad) dst.push_back(0x00);
        dst.insert(dst.end(), p, p + n);
        return true;
    };
    std::vector<BYTE> body;
    if (!push_int(sig, half, body) || !push_int(sig + half, half, body)) return false;
    if (!tt::try_vec_grow(der, der.size() + 1u)) return false;
    der.push_back(0x30);
    if (!push_der_len(der, body.size())) return false;
    size_t need = 0;
    if (!tt::checked_add(der.size(), body.size(), &need) || !tt::try_vec_grow(der, need)) return false;
    der.insert(der.end(), body.begin(), body.end());
    return true;
}

enum class SigFamily { Unknown, RSA, ECDSA, DSA, HMAC };

struct SigAlgSpec {
    SigFamily     family = SigFamily::Unknown;
    const EVP_MD *md     = nullptr;
};

bool parse_sig_alg_uri(const std::string &uri, SigAlgSpec &out)
{
    if (uri == "http://www.w3.org/2000/09/xmldsig#rsa-sha1")             { out = { SigFamily::RSA,   EVP_sha1()   }; return true; }
    if (uri == "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")    { out = { SigFamily::RSA,   EVP_sha256() }; return true; }
    if (uri == "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384")    { out = { SigFamily::RSA,   EVP_sha384() }; return true; }
    if (uri == "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512")    { out = { SigFamily::RSA,   EVP_sha512() }; return true; }
    if (uri == "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1")    { out = { SigFamily::ECDSA, EVP_sha1()   }; return true; }
    if (uri == "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256")  { out = { SigFamily::ECDSA, EVP_sha256() }; return true; }
    if (uri == "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384")  { out = { SigFamily::ECDSA, EVP_sha384() }; return true; }
    if (uri == "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512")  { out = { SigFamily::ECDSA, EVP_sha512() }; return true; }
    if (uri == "http://www.w3.org/2000/09/xmldsig#dsa-sha1")           { out = { SigFamily::DSA,   EVP_sha1()   }; return true; }
    if (uri == "http://www.w3.org/2009/xmldsig11#dsa-sha256")          { out = { SigFamily::DSA,   EVP_sha256() }; return true; }
    if (uri == "http://www.w3.org/2000/09/xmldsig#hmac-sha1")          { out = { SigFamily::HMAC,  EVP_sha1()   }; return true; }
    if (uri == "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256")   { out = { SigFamily::HMAC,  EVP_sha256() }; return true; }
    if (uri == "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384")   { out = { SigFamily::HMAC,  EVP_sha384() }; return true; }
    if (uri == "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512")   { out = { SigFamily::HMAC,  EVP_sha512() }; return true; }
    return false;
}

const EVP_MD *parse_digest_uri(const std::string &uri)
{
    if (uri == "http://www.w3.org/2000/09/xmldsig#sha1")          return EVP_sha1();
    if (uri == "http://www.w3.org/2001/04/xmlenc#sha256")         return EVP_sha256();
    if (uri == "http://www.w3.org/2001/04/xmldsig-more#sha384")   return EVP_sha384();
    if (uri == "http://www.w3.org/2001/04/xmlenc#sha512")         return EVP_sha512();
    return nullptr;
}

bool compute_digest(const EVP_MD *md, const BYTE *data, size_t len, std::vector<BYTE> &out)
{
    out.clear();
    if (!md) return false;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    BYTE buf[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;
    bool ok = EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
              (len == 0 || EVP_DigestUpdate(ctx, data, len) == 1) &&
              EVP_DigestFinal_ex(ctx, buf, &out_len) == 1;
    EVP_MD_CTX_free(ctx);
    ERR_clear_error();
    if (ok) out.assign(buf, buf + out_len);
    return ok;
}

bool verify_evp_signature(EVP_PKEY *key, const SigAlgSpec &alg,
                          const BYTE *msg, size_t msg_len,
                          const BYTE *sig, size_t sig_len)
{
    if (!key || !alg.md || !sig || !sig_len) return false;
    int base_id = EVP_PKEY_get_base_id(key);
    if (alg.family == SigFamily::RSA && base_id != EVP_PKEY_RSA) return false;
    if (alg.family == SigFamily::ECDSA && base_id != EVP_PKEY_EC) return false;
    if (alg.family == SigFamily::DSA && base_id != EVP_PKEY_DSA) return false;

    const BYTE *v_sig = sig;
    size_t v_len = sig_len;
    std::vector<BYTE> der_sig;
    if (alg.family == SigFamily::ECDSA) {
        /* W3C XMLDSig 1.1 §6.4.2 / RFC 4050: exact 2 * ceil(order_bits / 8) raw r||s bytes */
        int bits = EVP_PKEY_get_bits(key);
        size_t expected = bits > 0 ? 2u * (((size_t)bits + 7u) / 8u) : 0u;
        if (expected == 0 || sig_len != expected) return false;
        if (!raw_rs_to_der(sig, sig_len, der_sig)) return false;
        v_sig = der_sig.data();
        v_len = der_sig.size();
    } else if (alg.family == SigFamily::DSA) {
        /* W3C XMLDSig 1.1 §6.4.1: exact 2 * q_bytes raw r||s bytes */
        BnGuard bq;
        if (!EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_FFC_Q, &bq.b) || !bq.b) {
            ERR_clear_error();
            return false;
        }
        size_t expected = 2u * (size_t)BN_num_bytes(bq.b);
        if (expected == 0 || sig_len != expected) return false;
        if (!raw_rs_to_der(sig, sig_len, der_sig)) return false;
        v_sig = der_sig.data();
        v_len = der_sig.size();
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    EVP_PKEY_CTX *pctx = nullptr;
    bool ok = EVP_DigestVerifyInit(ctx, &pctx, alg.md, nullptr, key) == 1;
    if (ok && alg.family == SigFamily::RSA && pctx)
        ok = EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) == 1;
    if (ok && msg_len > 0)
        ok = EVP_DigestVerifyUpdate(ctx, msg, msg_len) == 1;
    if (ok)
        ok = EVP_DigestVerifyFinal(ctx, v_sig, v_len) == 1;
    EVP_MD_CTX_free(ctx);
    ERR_clear_error();
    return ok;
}

/* ---- Internal parsed document / signature / reference state ---- */

struct TransformState {
    std::string              uri;
    std::vector<std::string> inc_ns;
};

struct RefState {
    HCRYPTXML_                       handle = nullptr;
    GuestPtr<CRYPT_XML_REFERENCE_>   pub;
    CRYPT_XML_STATUS_                status{ sizeof(CRYPT_XML_STATUS_), STATUS_ERROR_NOT_RESOLVED, 0 };
    bool                             has_uri = false;
    std::string                      uri;
    std::string                      digest_uri;
    std::vector<BYTE>                digest_value;
    std::vector<TransformState>      transforms;
    GuestArray<CRYPT_XML_ALGORITHM_> pub_transforms;
};

struct SigState {
    HCRYPTXML_                     handle = nullptr;
    GuestPtr<CRYPT_XML_SIGNATURE_> pub;
    CRYPT_XML_STATUS_              status{ sizeof(CRYPT_XML_STATUS_), STATUS_ERROR_NOT_RESOLVED, 0 };
    xmlNodePtr                     sig_node = nullptr;
    xmlNodePtr                     signed_info_node = nullptr;
    std::string                    c14n_uri;
    std::vector<std::string>       c14n_inc_ns;
    std::string                    sig_alg_uri;
    std::vector<BYTE>              sig_value;

    std::vector<std::unique_ptr<RefState>> refs;
    GuestArray<CRYPT_XML_REFERENCE_ *>     pub_ref_ptrs;

    bool                                            has_key_info = false;
    GuestPtr<CRYPT_XML_KEY_INFO_>                   pub_key_info;
    GuestArray<CRYPT_XML_KEY_INFO_ITEM_>            pub_key_items;
    std::vector<GuestArray<CRYPT_XML_X509DATA_ITEM_>> pub_x509_lists;

    struct ObjectEntry {
        GuestPtr<CRYPT_XML_OBJECT_> pub;
        std::string                 xml_utf8;
    };
    std::vector<ObjectEntry>        pub_objects;
    GuestArray<CRYPT_XML_OBJECT_ *> pub_obj_ptrs;

    /* Fixed-size single-allocation secret buffer (never realloc-relocates unwiped key bytes). */
    struct SecretBuf {
        BYTE *p = nullptr;
        size_t n = 0;
        SecretBuf() = default;
        SecretBuf(SecretBuf &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
        SecretBuf &operator=(SecretBuf &&o) noexcept {
            if (this != &o) { reset(); p = o.p; n = o.n; o.p = nullptr; o.n = 0; }
            return *this;
        }
        ~SecretBuf() { reset(); }
        void reset() { if (p) { if (n) explicit_bzero(p, n); free(p); p = nullptr; n = 0; } }
        bool alloc(size_t sz) { reset(); if (!sz) return true; p = (BYTE *)malloc(sz); if (!p) return false; n = sz; return true; }
        const BYTE *data() const { return p; }
        size_t size() const { return n; }
    };

    std::string       sig_id_utf8;
    SecretBuf         hmac_secret;
    ULONG             hmac_output_bits = 0;
    std::string       encoded_xml_utf8;

    EVP_PKEY *embedded_pkey = nullptr;
    void     *bcrypt_alg    = nullptr;
    void     *bcrypt_key    = nullptr;

    ~SigState()
    {
        hmac_secret.reset();
        if (embedded_pkey) EVP_PKEY_free(embedded_pkey);
        BcryptFns bc = get_bcrypt();
        if (bcrypt_key && bc.destroy_key) bc.destroy_key(bcrypt_key);
        if (bcrypt_alg && bc.close_alg) bc.close_alg(bcrypt_alg, 0);
    }
};

struct DocState {
    pthread_mutex_t                    mtx = PTHREAD_MUTEX_INITIALIZER;
    HCRYPTXML_                         handle = nullptr;
    xmlDocPtr                          doc = nullptr;
    Arena                              arena;
    GuestPtr<CRYPT_XML_DOC_CTXT_>      pub;
    CRYPT_XML_STATUS_                  status{ sizeof(CRYPT_XML_STATUS_), STATUS_ERROR_NOT_RESOLVED, 0 };
    std::vector<std::unique_ptr<SigState>> sigs;
    GuestArray<CRYPT_XML_SIGNATURE_ *> pub_sig_ptrs;
    bool                               opened_to_encode = false;
    bool                               emit_doc_decl = false;
    bool                               closed = false;
    CRYPT_XML_CHARSET_                 output_charset = CHARSET_UTF8;

    ~DocState()
    {
        sigs.clear();
        if (doc) xmlFreeDoc(doc);
        pthread_mutex_destroy(&mtx);
    }
};

/* ---- Handle table (opaque monotonic IDs, UAF/double-close safe) ---- */

enum class HandleKind { Doc, Sig, Ref };

struct HandleEntry {
    HandleKind                kind;
    std::shared_ptr<DocState> doc;
    size_t                    sig_idx = 0;
    size_t                    ref_idx = 0;
};

pthread_mutex_t g_handle_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, HandleEntry> g_handles;
uintptr_t g_next_handle = 0x43580004u;

HCRYPTXML_ alloc_handle_locked(const HandleEntry &entry)
{
    if (!tt::try_hash_insert_probe(g_handles)) return nullptr;

    uintptr_t id = 0;
    const size_t max_tries = g_handles.size() + 2u;
    for (size_t tries = 0; tries < max_tries; tries++) {
        uintptr_t cand = g_next_handle;
        g_next_handle += 4u;
        if (g_next_handle < 0x43580004u) g_next_handle = 0x43580004u;
        if (cand == 0 || cand == (uintptr_t)-1) continue;
        if (g_handles.find(cand) == g_handles.end()) {
            id = cand;
            break;
        }
    }
    if (!id) return nullptr;
    g_handles.emplace(id, entry);
    return (HCRYPTXML_)id;
}

bool lookup_handle(HCRYPTXML_ h, HandleEntry &out)
{
    if (!h) return false;
    tt::SysvScopedLock lk(g_handle_lock);
    auto it = g_handles.find((uintptr_t)h);
    if (it == g_handles.end()) return false;
    out = it->second;
    return true;
}

/* ---- Find element by Id/ID/id/xml:id (detecting duplicate IDs) ---- */

void find_id_nodes(xmlNodePtr cur, const std::string &id, std::vector<xmlNodePtr> &matches)
{
    for (xmlNodePtr n = cur; n; n = n->next) {
        if (n->type == XML_ELEMENT_NODE) {
            bool hit = false;
            for (xmlAttrPtr a = n->properties; a; a = a->next) {
                if (!a->name) continue;
                const char *an = (const char *)a->name;
                bool is_id_attr = false;
                if (!a->ns && (strcmp(an, "Id") == 0 || strcmp(an, "ID") == 0 || strcmp(an, "id") == 0))
                    is_id_attr = true;
                else if (a->ns && a->ns->prefix && strcmp((const char *)a->ns->prefix, "xml") == 0 && strcmp(an, "id") == 0)
                    is_id_attr = true;
                if (is_id_attr) {
                    xmlChar *v = xmlNodeListGetString(n->doc, a->children, 1);
                    if (v) {
                        if (strcmp((const char *)v, id.c_str()) == 0) hit = true;
                        xmlFree(v);
                    }
                    if (hit) break;
                }
            }
            if (hit) matches.push_back(n);
            if (n->children) find_id_nodes(n->children, id, matches);
        }
    }
}

/* ---- Parse <KeyInfo> ---- */

void parse_key_info(xmlNodePtr ki_node, SigState &ss, Arena &arena)
{
    ss.pub_key_info = guest_new_zero<CRYPT_XML_KEY_INFO_>();
    if (!ss.pub_key_info) { arena.oom = true; return; }
    ss.has_key_info = true;
    ss.pub_key_info->cbSize = sizeof(CRYPT_XML_KEY_INFO_);
    std::string ki_id = get_prop_str(ki_node, "Id");
    if (!ki_id.empty()) ss.pub_key_info->wszId = arena.dup_u8(ki_id.c_str());

    for (xmlNodePtr child = ki_node->children; child; child = child->next) {
        if (child->type != XML_ELEMENT_NODE) continue;

        if (is_elem(child, NS_XMLDSIG, "KeyName")) {
            CRYPT_XML_KEY_INFO_ITEM_ item{};
            item.dwType = KEYINFO_TYPE_KEYNAME;
            std::string kn = trim_ascii(node_text(child));
            item.wszKeyName = arena.dup_u8(kn.c_str());
            if (!ss.pub_key_items.push_back(item)) { arena.oom = true; return; }
        } else if (is_elem(child, NS_XMLDSIG, "X509Data")) {
            GuestArray<CRYPT_XML_X509DATA_ITEM_> xitems;
            for (xmlNodePtr xc = child->children; xc; xc = xc->next) {
                if (xc->type != XML_ELEMENT_NODE) continue;
                if (is_elem(xc, NS_XMLDSIG, "X509Certificate")) {
                    std::vector<BYTE> der;
                    if (decode_base64(node_text(xc), der) && !der.empty()) {
                        CRYPT_XML_X509DATA_ITEM_ xi{};
                        xi.dwType = X509DATA_TYPE_CERTIFICATE;
                        xi.Certificate.cbData = (ULONG)der.size();
                        xi.Certificate.pbData = arena.dup_bytes(der.data(), der.size());
                        if (!xitems.push_back(xi)) { arena.oom = true; return; }
                        if (!ss.embedded_pkey) {
                            const unsigned char *p = der.data();
                            X509 *x = d2i_X509(nullptr, &p, (long)der.size());
                            if (x) {
                                ss.embedded_pkey = X509_get_pubkey(x);
                                X509_free(x);
                            }
                            ERR_clear_error();
                        }
                    }
                } else if (is_elem(xc, NS_XMLDSIG, "X509SubjectName")) {
                    CRYPT_XML_X509DATA_ITEM_ xi{};
                    xi.dwType = X509DATA_TYPE_SUBJECT_NAME;
                    std::string sn = trim_ascii(node_text(xc));
                    xi.wszSubjectName = arena.dup_u8(sn.c_str());
                    if (!xitems.push_back(xi)) { arena.oom = true; return; }
                } else if (is_elem(xc, NS_XMLDSIG, "X509SKI")) {
                    std::vector<BYTE> ski;
                    if (decode_base64(node_text(xc), ski) && !ski.empty()) {
                        CRYPT_XML_X509DATA_ITEM_ xi{};
                        xi.dwType = X509DATA_TYPE_SKI;
                        xi.SKI.cbData = (ULONG)ski.size();
                        xi.SKI.pbData = arena.dup_bytes(ski.data(), ski.size());
                        if (!xitems.push_back(xi)) { arena.oom = true; return; }
                    }
                } else if (is_elem(xc, NS_XMLDSIG, "X509IssuerSerial")) {
                    xmlNodePtr in = first_child_elem(xc, NS_XMLDSIG, "X509IssuerName");
                    xmlNodePtr sn = first_child_elem(xc, NS_XMLDSIG, "X509SerialNumber");
                    if (in && sn) {
                        CRYPT_XML_X509DATA_ITEM_ xi{};
                        xi.dwType = X509DATA_TYPE_ISSUER_SERIAL;
                        xi.IssuerSerial.wszIssuer = arena.dup_u8(trim_ascii(node_text(in)).c_str());
                        xi.IssuerSerial.wszSerial = arena.dup_u8(trim_ascii(node_text(sn)).c_str());
                        if (!xitems.push_back(xi)) { arena.oom = true; return; }
                    }
                } else if (is_elem(xc, NS_XMLDSIG, "X509CRL")) {
                    std::vector<BYTE> crl;
                    if (decode_base64(node_text(xc), crl) && !crl.empty()) {
                        CRYPT_XML_X509DATA_ITEM_ xi{};
                        xi.dwType = X509DATA_TYPE_CRL;
                        xi.CRL.cbData = (ULONG)crl.size();
                        xi.CRL.pbData = arena.dup_bytes(crl.data(), crl.size());
                        if (!xitems.push_back(xi)) { arena.oom = true; return; }
                    }
                }
            }
            if (!xitems.empty()) {
                if (!tt::try_vec_grow(ss.pub_x509_lists, ss.pub_x509_lists.size() + 1u)) { arena.oom = true; return; }
                ss.pub_x509_lists.push_back(std::move(xitems));
                CRYPT_XML_KEY_INFO_ITEM_ item{};
                item.dwType = KEYINFO_TYPE_X509DATA;
                /* rgX509Data pointers fixed up after loop so vector growth cannot invalidate them */
                item.X509Data.cX509Data = (UINT)ss.pub_x509_lists.size() - 1u; /* temp index */
                if (!ss.pub_key_items.push_back(item)) { arena.oom = true; return; }
            }
        } else if (is_elem(child, NS_XMLDSIG, "KeyValue")) {
            xmlNodePtr rsa_n = first_child_elem(child, NS_XMLDSIG, "RSAKeyValue");
            xmlNodePtr dsa_n = first_child_elem(child, NS_XMLDSIG, "DSAKeyValue");
            xmlNodePtr ec_n  = first_child_elem(child, NS_XMLDSIG11, "ECKeyValue");
            if (!ec_n) ec_n  = first_child_elem(child, nullptr, "ECDSAKeyValue");

            if (rsa_n) {
                xmlNodePtr mn = first_child_elem(rsa_n, NS_XMLDSIG, "Modulus");
                xmlNodePtr en = first_child_elem(rsa_n, NS_XMLDSIG, "Exponent");
                std::vector<BYTE> mod, exp;
                if (mn && en && decode_base64(node_text(mn), mod) &&
                    decode_base64(node_text(en), exp) && !mod.empty() && !exp.empty()) {
                    CRYPT_XML_KEY_INFO_ITEM_ item{};
                    item.dwType = KEYINFO_TYPE_KEYVALUE;
                    item.KeyValue.dwType = KEY_VALUE_TYPE_RSA;
                    item.KeyValue.RSAKeyValue.Modulus.cbData  = (ULONG)mod.size();
                    item.KeyValue.RSAKeyValue.Modulus.pbData  = arena.dup_bytes(mod.data(), mod.size());
                    item.KeyValue.RSAKeyValue.Exponent.cbData = (ULONG)exp.size();
                    item.KeyValue.RSAKeyValue.Exponent.pbData = arena.dup_bytes(exp.data(), exp.size());
                    if (!ss.pub_key_items.push_back(item)) { arena.oom = true; return; }
                    if (!ss.embedded_pkey)
                        ss.embedded_pkey = make_rsa_pubkey(mod.data(), mod.size(), exp.data(), exp.size());
                }
            } else if (dsa_n) {
                auto get_b64 = [&](const char *name, std::vector<BYTE> &dst) -> bool {
                    xmlNodePtr n = first_child_elem(dsa_n, NS_XMLDSIG, name);
                    return n && decode_base64(node_text(n), dst) && !dst.empty();
                };
                std::vector<BYTE> p, q, g, y, j, seed, cnt;
                if (get_b64("P", p) && get_b64("Q", q) && get_b64("G", g) && get_b64("Y", y)) {
                    CRYPT_XML_KEY_INFO_ITEM_ item{};
                    item.dwType = KEYINFO_TYPE_KEYVALUE;
                    item.KeyValue.dwType = KEY_VALUE_TYPE_DSA;
                    auto fill = [&](CRYPT_XML_DATA_BLOB_ &b, const std::vector<BYTE> &v) {
                        if (!v.empty()) { b.cbData = (ULONG)v.size(); b.pbData = arena.dup_bytes(v.data(), v.size()); }
                    };
                    fill(item.KeyValue.DSAKeyValue.P, p);
                    fill(item.KeyValue.DSAKeyValue.Q, q);
                    fill(item.KeyValue.DSAKeyValue.G, g);
                    fill(item.KeyValue.DSAKeyValue.Y, y);
                    if (get_b64("J", j)) fill(item.KeyValue.DSAKeyValue.J, j);
                    if (get_b64("Seed", seed)) fill(item.KeyValue.DSAKeyValue.Seed, seed);
                    if (get_b64("PgenCounter", cnt)) fill(item.KeyValue.DSAKeyValue.Counter, cnt);
                    if (!ss.pub_key_items.push_back(item)) { arena.oom = true; return; }
                    if (!ss.embedded_pkey)
                        ss.embedded_pkey = make_dsa_pubkey(p.data(), p.size(), q.data(), q.size(),
                                                           g.data(), g.size(), y.data(), y.size());
                }
            } else if (ec_n) {
                xmlNodePtr nc = first_child_elem(ec_n, NS_XMLDSIG11, "NamedCurve");
                if (!nc) nc = first_child_elem(ec_n, nullptr, "NamedCurve");
                xmlNodePtr pk_n = first_child_elem(ec_n, NS_XMLDSIG11, "PublicKey");
                if (!pk_n) pk_n = first_child_elem(ec_n, nullptr, "PublicKey");
                std::string uri = nc ? get_prop_str(nc, "URI") : std::string();
                const CurveMap *cm = nullptr;
                for (const auto &c : kCurves) if (uri == c.oid_uri) { cm = &c; break; }
                std::vector<BYTE> raw;
                if (cm && pk_n && decode_base64(node_text(pk_n), raw) &&
                    raw.size() == 1 + 2 * cm->coord_bytes && raw[0] == 0x04) {
                    const BYTE *x = raw.data() + 1;
                    const BYTE *y = raw.data() + 1 + cm->coord_bytes;
                    CRYPT_XML_KEY_INFO_ITEM_ item{};
                    item.dwType = KEYINFO_TYPE_KEYVALUE;
                    item.KeyValue.dwType = KEY_VALUE_TYPE_ECDSA;
                    item.KeyValue.ECDSAKeyValue.wszNamedCurve = arena.dup_u8(uri.c_str());
                    item.KeyValue.ECDSAKeyValue.X.cbData = (ULONG)cm->coord_bytes;
                    item.KeyValue.ECDSAKeyValue.X.pbData = arena.dup_bytes(x, cm->coord_bytes);
                    item.KeyValue.ECDSAKeyValue.Y.cbData = (ULONG)cm->coord_bytes;
                    item.KeyValue.ECDSAKeyValue.Y.pbData = arena.dup_bytes(y, cm->coord_bytes);
                    if (!ss.pub_key_items.push_back(item)) { arena.oom = true; return; }
                    if (!ss.embedded_pkey)
                        ss.embedded_pkey = make_ec_pubkey(cm->ossl, x, cm->coord_bytes, y, cm->coord_bytes, cm->coord_bytes);
                }
            }
        }
    }

    /* Fix up X509Data pointers now that pub_x509_lists will not reallocate */
    for (auto &item : ss.pub_key_items) {
        if (item.dwType == KEYINFO_TYPE_X509DATA) {
            size_t idx = item.X509Data.cX509Data;
            item.X509Data.cX509Data  = (UINT)ss.pub_x509_lists[idx].size();
            item.X509Data.rgX509Data = ss.pub_x509_lists[idx].data();
        }
    }

    ss.pub_key_info->cKeyInfo  = (UINT)ss.pub_key_items.size();
    ss.pub_key_info->rgKeyInfo = ss.pub_key_items.empty() ? nullptr : ss.pub_key_items.data();

    if (ss.embedded_pkey) {
        if (pkey_to_bcrypt_handle(ss.embedded_pkey, ss.bcrypt_alg, ss.bcrypt_key))
            ss.pub_key_info->hVerifyKey = ss.bcrypt_key;
    }
}

/* ---- Parse a <Signature> element (strict singleton & child enforcement against XSW) ---- */

HRESULT parse_signature_node(xmlNodePtr sig_node, SigState &ss, Arena &arena)
{
    ss.sig_node = sig_node;
    ss.pub = guest_new_zero<CRYPT_XML_SIGNATURE_>();
    if (!ss.pub) return HR_E_OUTOFMEMORY;
    ss.pub->cbSize = sizeof(CRYPT_XML_SIGNATURE_);

    std::string sig_id = get_prop_str(sig_node, "Id");
    if (!sig_id.empty()) ss.pub->wszId = arena.dup_u8(sig_id.c_str());

    /* Single-pass strict validation of <Signature> children:
     * SignedInfo (1), SignatureValue (1), KeyInfo (0..1), Object (0..N); reject duplicates & unexpected elements. */
    xmlNodePtr si_node = nullptr, sv_node = nullptr, ki_node = nullptr;
    std::vector<xmlNodePtr> obj_nodes;
    for (xmlNodePtr c = sig_node->children; c; c = c->next) {
        if (c->type != XML_ELEMENT_NODE) continue;
        if (is_elem(c, NS_XMLDSIG, "SignedInfo")) {
            if (si_node) return HR_CRYPT_XML_E_UNEXPECTED_XML;
            si_node = c;
        } else if (is_elem(c, NS_XMLDSIG, "SignatureValue")) {
            if (sv_node) return HR_CRYPT_XML_E_UNEXPECTED_XML;
            sv_node = c;
        } else if (is_elem(c, NS_XMLDSIG, "KeyInfo")) {
            if (ki_node) return HR_CRYPT_XML_E_UNEXPECTED_XML;
            ki_node = c;
        } else if (is_elem(c, NS_XMLDSIG, "Object")) {
            if (!tt::try_vec_grow(obj_nodes, obj_nodes.size() + 1u)) return HR_E_OUTOFMEMORY;
            obj_nodes.push_back(c);
        } else {
            return HR_CRYPT_XML_E_UNEXPECTED_XML;
        }
    }
    if (!si_node || !sv_node) return HR_CRYPT_XML_E_UNEXPECTED_XML;

    ss.signed_info_node = si_node;
    ss.pub->SignedInfo.cbSize = sizeof(CRYPT_XML_SIGNED_INFO_);
    std::string si_id = get_prop_str(si_node, "Id");
    if (!si_id.empty()) ss.pub->SignedInfo.wszId = arena.dup_u8(si_id.c_str());

    /* Single-pass strict validation of <SignedInfo> children:
     * CanonicalizationMethod (1), SignatureMethod (1), Reference (1..N). */
    xmlNodePtr c14n_node = nullptr, sm_node = nullptr;
    std::vector<xmlNodePtr> ref_nodes;
    for (xmlNodePtr c = si_node->children; c; c = c->next) {
        if (c->type != XML_ELEMENT_NODE) continue;
        if (is_elem(c, NS_XMLDSIG, "CanonicalizationMethod")) {
            if (c14n_node) return HR_CRYPT_XML_E_UNEXPECTED_XML;
            c14n_node = c;
        } else if (is_elem(c, NS_XMLDSIG, "SignatureMethod")) {
            if (sm_node) return HR_CRYPT_XML_E_UNEXPECTED_XML;
            sm_node = c;
        } else if (is_elem(c, NS_XMLDSIG, "Reference")) {
            if (!tt::try_vec_grow(ref_nodes, ref_nodes.size() + 1u)) return HR_E_OUTOFMEMORY;
            ref_nodes.push_back(c);
        } else {
            return HR_CRYPT_XML_E_UNEXPECTED_XML;
        }
    }
    if (!c14n_node || !sm_node || ref_nodes.empty()) return HR_CRYPT_XML_E_UNEXPECTED_XML;

    ss.c14n_uri = get_prop_str(c14n_node, "Algorithm");
    ss.sig_alg_uri = get_prop_str(sm_node, "Algorithm");
    if (ss.c14n_uri.empty() || ss.sig_alg_uri.empty()) return HR_CRYPT_XML_E_UNEXPECTED_XML;
    ss.c14n_inc_ns = parse_inclusive_prefixes(c14n_node);

    ss.pub->SignedInfo.Canonicalization.cbSize       = sizeof(CRYPT_XML_ALGORITHM_);
    ss.pub->SignedInfo.Canonicalization.wszAlgorithm = arena.dup_u8(ss.c14n_uri.c_str());
    ss.pub->SignedInfo.SignatureMethod.cbSize        = sizeof(CRYPT_XML_ALGORITHM_);
    ss.pub->SignedInfo.SignatureMethod.wszAlgorithm  = arena.dup_u8(ss.sig_alg_uri.c_str());

    /* Parse all <Reference> children of <SignedInfo> with strict child validation */
    if (!ss.pub_ref_ptrs.reserve(ref_nodes.size()) || !tt::try_vec_grow(ss.refs, ref_nodes.size()))
        return HR_E_OUTOFMEMORY;
    for (xmlNodePtr rc : ref_nodes) {
        auto rs = tt::try_make_unique<RefState>();
        if (!rs || !(rs->pub = guest_new_zero<CRYPT_XML_REFERENCE_>())) return HR_E_OUTOFMEMORY;
        rs->pub->cbSize = sizeof(CRYPT_XML_REFERENCE_);

        std::string rid = get_prop_str(rc, "Id");
        if (!rid.empty()) rs->pub->wszId = arena.dup_u8(rid.c_str());
        std::string ruri;
        if (has_prop(rc, "URI", ruri)) {
            rs->has_uri = true;
            rs->uri = ruri;
            rs->pub->wszUri = arena.dup_u8(ruri.c_str());
        }
        std::string rtype = get_prop_str(rc, "Type");
        if (!rtype.empty()) rs->pub->wszType = arena.dup_u8(rtype.c_str());

        xmlNodePtr tfs_node = nullptr, dm_node = nullptr, dv_node = nullptr;
        for (xmlNodePtr c = rc->children; c; c = c->next) {
            if (c->type != XML_ELEMENT_NODE) continue;
            if (is_elem(c, NS_XMLDSIG, "Transforms")) {
                if (tfs_node) return HR_CRYPT_XML_E_UNEXPECTED_XML;
                tfs_node = c;
            } else if (is_elem(c, NS_XMLDSIG, "DigestMethod")) {
                if (dm_node) return HR_CRYPT_XML_E_UNEXPECTED_XML;
                dm_node = c;
            } else if (is_elem(c, NS_XMLDSIG, "DigestValue")) {
                if (dv_node) return HR_CRYPT_XML_E_UNEXPECTED_XML;
                dv_node = c;
            } else {
                return HR_CRYPT_XML_E_UNEXPECTED_XML;
            }
        }
        if (!dm_node || !dv_node) return HR_CRYPT_XML_E_UNEXPECTED_XML;

        if (tfs_node) {
            for (xmlNodePtr tf = tfs_node->children; tf; tf = tf->next) {
                if (tf->type != XML_ELEMENT_NODE) continue;
                if (!is_elem(tf, NS_XMLDSIG, "Transform"))
                    return HR_CRYPT_XML_E_UNEXPECTED_XML;
                std::string turi = get_prop_str(tf, "Algorithm");
                if (turi.empty()) return HR_CRYPT_XML_E_UNEXPECTED_XML;
                CRYPT_XML_ALGORITHM_ alg{};
                alg.cbSize = sizeof(CRYPT_XML_ALGORITHM_);
                alg.wszAlgorithm = arena.dup_u8(turi.c_str());
                if (!alg.wszAlgorithm || !rs->pub_transforms.push_back(alg) ||
                    !tt::try_vec_grow(rs->transforms, rs->transforms.size() + 1u))
                    return HR_E_OUTOFMEMORY;
                rs->transforms.push_back({ std::move(turi), parse_inclusive_prefixes(tf) });
            }
            if (rs->transforms.empty()) return HR_CRYPT_XML_E_UNEXPECTED_XML;
        }
        rs->pub->cTransform  = (ULONG)rs->pub_transforms.size();
        rs->pub->rgTransform = rs->pub_transforms.empty() ? nullptr : rs->pub_transforms.data();

        rs->digest_uri = get_prop_str(dm_node, "Algorithm");
        if (rs->digest_uri.empty()) return HR_CRYPT_XML_E_UNEXPECTED_XML;
        rs->pub->DigestMethod.cbSize       = sizeof(CRYPT_XML_ALGORITHM_);
        rs->pub->DigestMethod.wszAlgorithm = arena.dup_u8(rs->digest_uri.c_str());

        if (!decode_base64(node_text(dv_node), rs->digest_value) || rs->digest_value.empty())
            return HR_CRYPT_XML_E_UNEXPECTED_XML;
        rs->pub->DigestValue.cbData = (ULONG)rs->digest_value.size();
        rs->pub->DigestValue.pbData = arena.dup_bytes(rs->digest_value.data(), rs->digest_value.size());

        ss.pub_ref_ptrs.push_back(rs->pub.get());
        ss.refs.push_back(std::move(rs));
    }

    ss.pub->SignedInfo.cReference   = (ULONG)ss.pub_ref_ptrs.size();
    ss.pub->SignedInfo.rgpReference = ss.pub_ref_ptrs.data();

    /* SignatureValue */
    if (!decode_base64(node_text(sv_node), ss.sig_value) || ss.sig_value.empty())
        return HR_CRYPT_XML_E_UNEXPECTED_XML;
    ss.pub->SignatureValue.cbData = (ULONG)ss.sig_value.size();
    ss.pub->SignatureValue.pbData = arena.dup_bytes(ss.sig_value.data(), ss.sig_value.size());

    /* Optional KeyInfo */
    if (ki_node) {
        parse_key_info(ki_node, ss, arena);
        if (arena.oom) return HR_E_OUTOFMEMORY;
        ss.pub->pKeyInfo = ss.pub_key_info.get();
    }

    /* Optional Object elements */
    if (!obj_nodes.empty() &&
        (!ss.pub_obj_ptrs.reserve(obj_nodes.size()) || !tt::try_vec_grow(ss.pub_objects, obj_nodes.size())))
        return HR_E_OUTOFMEMORY;
    for (xmlNodePtr oc : obj_nodes) {
        auto ob = guest_new_zero<CRYPT_XML_OBJECT_>();
        if (!ob) return HR_E_OUTOFMEMORY;
        ob->cbSize = sizeof(CRYPT_XML_OBJECT_);
        std::string oid = get_prop_str(oc, "Id");
        std::string omt = get_prop_str(oc, "MimeType");
        std::string oen = get_prop_str(oc, "Encoding");
        if (!oid.empty()) ob->wszId       = arena.dup_u8(oid.c_str());
        if (!omt.empty()) ob->wszMimeType = arena.dup_u8(omt.c_str());
        if (!oen.empty()) ob->wszEncoding = arena.dup_u8(oen.c_str());
        ss.pub_obj_ptrs.push_back(ob.get());
        ss.pub_objects.push_back({ std::move(ob), {} });
    }
    ss.pub->cObject   = (ULONG)ss.pub_obj_ptrs.size();
    ss.pub->rgpObject = ss.pub_obj_ptrs.empty() ? nullptr : ss.pub_obj_ptrs.data();

    return arena.oom ? HR_E_OUTOFMEMORY : HR_S_OK;
}

void collect_signatures(xmlNodePtr cur, std::vector<xmlNodePtr> &out, ULONG max_sigs, bool &overflow)
{
    for (xmlNodePtr n = cur; n; n = n->next) {
        if (n->type == XML_ELEMENT_NODE) {
            if (is_elem(n, NS_XMLDSIG, "Signature")) {
                if (max_sigs && out.size() >= max_sigs) { overflow = true; return; }
                out.push_back(n);
                /* Do not recurse into a Signature looking for nested Signature unless inside Object */
                for (xmlNodePtr c = n->children; c; c = c->next)
                    if (is_elem(c, NS_XMLDSIG, "Object"))
                        collect_signatures(c->children, out, max_sigs, overflow);
            } else if (n->children) {
                collect_signatures(n->children, out, max_sigs, overflow);
            }
            if (overflow) return;
        }
    }
}

/* Check for prohibited DTD / entity nodes (prevents XXE and Billion Laughs) */
bool has_dtd_node(xmlDocPtr doc)
{
    if (!doc) return false;
    if (doc->intSubset || doc->extSubset) return true;
    for (xmlNodePtr n = doc->children; n; n = n->next) {
        if (n->type == XML_DTD_NODE || n->type == XML_ENTITY_DECL) return true;
    }
    return false;
}

/* ---- Verify a single <Reference> digest ---- */

HRESULT apply_reference_transforms(xmlDocPtr doc, xmlNodePtr target, xmlNodePtr sig_node,
                                   const std::vector<TransformState> &transforms,
                                   std::vector<BYTE> &out_octets, DWORD &out_err_status)
{
    xmlNodePtr exclude = nullptr;
    bool octet_mode = false;
    out_octets.clear();
    out_err_status = STATUS_NO_ERROR;

    for (const auto &tf : transforms) {
        if (tf.uri == "http://www.w3.org/2000/09/xmldsig#enveloped-signature") {
            if (octet_mode) {
                out_err_status = STATUS_ERROR_NOT_SUPPORTED_TRANSFORM;
                return HR_CRYPT_XML_E_TRANSFORM;
            }
            exclude = sig_node;
        } else if (tf.uri == "http://www.w3.org/2000/09/xmldsig#base64") {
            std::vector<BYTE> dec;
            if (octet_mode) {
                if (!decode_base64(out_octets.empty() ? "" : (const char *)out_octets.data(), out_octets.size(), dec)) {
                    out_err_status = STATUS_ERROR_DIGEST_INVALID;
                    return HR_CRYPT_XML_E_INVALID_DIGEST;
                }
            } else {
                xmlNodePtr n = target ? target : xmlDocGetRootElement(doc);
                std::string txt;
                collect_text_excluding(n, exclude, txt);
                if (!decode_base64(txt, dec)) {
                    out_err_status = STATUS_ERROR_DIGEST_INVALID;
                    return HR_CRYPT_XML_E_INVALID_DIGEST;
                }
            }
            out_octets = std::move(dec);
            octet_mode = true;
        } else {
            C14nSpec next_spec;
            if (!parse_c14n_uri(tf.uri, next_spec)) {
                out_err_status = STATUS_ERROR_NOT_SUPPORTED_TRANSFORM;
                return HR_CRYPT_XML_E_TRANSFORM;
            }
            if (!octet_mode) {
                if (!canonicalize_xml(doc, target, exclude, next_spec, tf.inc_ns, out_octets)) {
                    out_err_status = STATUS_ERROR_DIGEST_INVALID;
                    return HR_CRYPT_XML_E_HASH_FAILED;
                }
                octet_mode = true;
            } else {
                /* Octet-stream fed into a subsequent C14N transform: safely re-parse without DTDs and re-canonicalize */
                if (out_octets.empty() || out_octets.size() > (size_t)INT_MAX) {
                    out_err_status = STATUS_ERROR_DIGEST_INVALID;
                    return HR_CRYPT_XML_E_HASH_FAILED;
                }
                xmlDocPtr tmp = xmlReadMemory((const char *)out_octets.data(), (int)out_octets.size(), nullptr, nullptr,
                                              XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_HUGE);
                if (!tmp || has_dtd_node(tmp)) {
                    if (tmp) xmlFreeDoc(tmp);
                    out_err_status = STATUS_ERROR_DIGEST_INVALID;
                    return HR_CRYPT_XML_E_HASH_FAILED;
                }
                std::vector<BYTE> next_octets;
                bool ok = canonicalize_xml(tmp, nullptr, nullptr, next_spec, tf.inc_ns, next_octets);
                xmlFreeDoc(tmp);
                if (!ok) {
                    out_err_status = STATUS_ERROR_DIGEST_INVALID;
                    return HR_CRYPT_XML_E_HASH_FAILED;
                }
                out_octets = std::move(next_octets);
            }
        }
    }

    if (!octet_mode) {
        C14nSpec def_c14n{ XML_C14N_1_0, false };
        if (!canonicalize_xml(doc, target, exclude, def_c14n, {}, out_octets)) {
            out_err_status = STATUS_ERROR_DIGEST_INVALID;
            return HR_CRYPT_XML_E_HASH_FAILED;
        }
    }
    return HR_S_OK;
}

HRESULT verify_reference(xmlDocPtr doc, xmlNodePtr sig_node, RefState &rs)
{
    rs.status.dwErrorStatus = STATUS_NO_ERROR;
    rs.status.dwInfoStatus  = 0;

    const EVP_MD *md = parse_digest_uri(rs.digest_uri);
    if (!md) {
        rs.status.dwErrorStatus = STATUS_ERROR_NOT_SUPPORTED_ALGORITHM;
        return HR_CRYPT_XML_E_ALGORITHM;
    }

    /* Resolve target node(s): empty URI = whole doc; #id = element with matching ID; omitted URI = external */
    xmlNodePtr target = nullptr;
    if (!rs.has_uri) {
        rs.status.dwErrorStatus = STATUS_ERROR_NOT_RESOLVED;
        return HR_CRYPT_XML_E_UNRESOLVED_REF;
    } else if (rs.uri.empty()) {
        target = nullptr; /* whole document */
        rs.status.dwInfoStatus |= STATUS_INTERNAL_REFERENCE;
    } else if (rs.uri[0] == '#') {
        std::string id = rs.uri.substr(1);
        if (id.empty()) {
            rs.status.dwErrorStatus = STATUS_ERROR_NOT_RESOLVED;
            return HR_CRYPT_XML_E_UNRESOLVED_REF;
        }
        std::vector<xmlNodePtr> matches;
        find_id_nodes(xmlDocGetRootElement(doc), id, matches);
        if (matches.empty()) {
            rs.status.dwErrorStatus = STATUS_ERROR_NOT_RESOLVED;
            return HR_CRYPT_XML_E_UNRESOLVED_REF;
        }
        if (matches.size() > 1) {
            rs.status.dwErrorStatus = STATUS_ERROR_NOT_RESOLVED;
            return HR_CRYPT_XML_E_NON_UNIQUE_ID;
        }
        target = matches[0];
        rs.status.dwInfoStatus |= STATUS_INTERNAL_REFERENCE;
    } else {
        /* External URIs are never fetched over network/filesystem */
        rs.status.dwErrorStatus = STATUS_ERROR_NOT_RESOLVED;
        return HR_CRYPT_XML_E_UNRESOLVED_REF;
    }

    /* Evaluate transform chain strictly in pipeline order (node-set -> octet-stream transitions) */
    std::vector<BYTE> octets;
    DWORD tf_err = STATUS_NO_ERROR;
    HRESULT tf_hr = apply_reference_transforms(doc, target, sig_node, rs.transforms, octets, tf_err);
    if (tf_hr < 0) {
        rs.status.dwErrorStatus = tf_err;
        return tf_hr;
    }

    std::vector<BYTE> digest;
    if (!compute_digest(md, octets.empty() ? nullptr : octets.data(), octets.size(), digest)) {
        rs.status.dwErrorStatus = STATUS_ERROR_DIGEST_INVALID;
        return HR_CRYPT_XML_E_HASH_FAILED;
    }

    if (digest.size() != rs.digest_value.size() ||
        CRYPTO_memcmp(digest.data(), rs.digest_value.data(), digest.size()) != 0) {
        rs.status.dwErrorStatus = STATUS_ERROR_DIGEST_INVALID;
        return HR_CRYPT_XML_E_INVALID_DIGEST;
    }

    rs.status.dwErrorStatus = STATUS_NO_ERROR;
    rs.status.dwInfoStatus |= STATUS_DIGEST_VALID;
    return HR_S_OK;
}

/* ---- Detect XML encoding for libxml2 ---- */

bool select_xml_encoding(const CRYPT_XML_BLOB_ &blob, const char *&out_enc)
{
    out_enc = nullptr;
    switch (blob.dwCharset) {
    case CHARSET_UTF8:
        out_enc = "UTF-8";
        return true;
    case CHARSET_UTF16LE:
        if (blob.cbData & 1u) return false;
        out_enc = "UTF-16LE";
        return true;
    case CHARSET_UTF16BE:
        if (blob.cbData & 1u) return false;
        out_enc = "UTF-16BE";
        return true;
    case CHARSET_AUTO: {
        if (blob.cbData >= 2) {
            BYTE b0 = blob.pbData[0], b1 = blob.pbData[1];
            if (b0 == 0xFF && b1 == 0xFE) {
                if (blob.cbData & 1u) return false;
                out_enc = "UTF-16LE";
                return true;
            }
            if (b0 == 0xFE && b1 == 0xFF) {
                if (blob.cbData & 1u) return false;
                out_enc = "UTF-16BE";
                return true;
            }
            /* BOM-less UTF-16 heuristic (ASCII '<' = 0x3C) */
            if (b0 == '<' && b1 == 0x00 && !(blob.cbData & 1u)) {
                out_enc = "UTF-16LE";
                return true;
            }
            if (b0 == 0x00 && b1 == '<' && !(blob.cbData & 1u)) {
                out_enc = "UTF-16BE";
                return true;
            }
        }
        /* Let libxml2 auto-detect UTF-8 BOM and honor <?xml encoding="..."?> (e.g. ISO-8859-1) */
        out_enc = nullptr;
        return true;
    }
    default:
        return false;
    }
}

/* ---- UTF-16 <-> UTF-8, Base64 encode, XML escaping ---- */

bool read_wstr_u8(const WCHAR *ws, std::string &out)
{
    out.clear();
    std::u16string tmp;
    if (!tt_peek_guest_wstr(ws, tmp)) return false;
    if (!tmp.empty()) out = tt_u16_to_utf8(tmp);
    return true;
}

std::string encode_base64(const BYTE *data, size_t len)
{
    return tt_base64_encode(data, len);
}

bool wieq_u16(const WCHAR *a, const WCHAR *b)
{
    if (!a || !b) return false;
    for (size_t i = 0; ; i++) {
        WCHAR ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = (WCHAR)(ca + 32);
        if (cb >= u'A' && cb <= u'Z') cb = (WCHAR)(cb + 32);
        if (ca != cb) return false;
        if (ca == 0) return true;
    }
}

/* ---- Static Algorithm Info & Transform Tables ---- */

static const CRYPT_XML_ALGORITHM_INFO_ kAlgorithmInfoTable[] = {
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2000/09/xmldsig#sha1",          (const WCHAR *)u"SHA1",         CRYPT_XML_GROUP_ID_HASH_, (const WCHAR *)u"SHA1",   nullptr, 0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmlenc#sha256",         (const WCHAR *)u"SHA256",       CRYPT_XML_GROUP_ID_HASH_, (const WCHAR *)u"SHA256", nullptr, 0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmldsig-more#sha384",   (const WCHAR *)u"SHA384",       CRYPT_XML_GROUP_ID_HASH_, (const WCHAR *)u"SHA384", nullptr, 0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmlenc#sha512",         (const WCHAR *)u"SHA512",       CRYPT_XML_GROUP_ID_HASH_, (const WCHAR *)u"SHA512", nullptr, 0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2000/09/xmldsig#rsa-sha1",      (const WCHAR *)u"RSA-SHA1",     CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA1",   (const WCHAR *)u"RSA",        2 /* BCRYPT_PAD_PKCS1 */, 2, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",(const WCHAR *)u"RSA-SHA256",  CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA256", (const WCHAR *)u"RSA",        2, 2, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",(const WCHAR *)u"RSA-SHA384",  CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA384", (const WCHAR *)u"RSA",        2, 2, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",(const WCHAR *)u"RSA-SHA512",  CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA512", (const WCHAR *)u"RSA",        2, 2, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1",(const WCHAR *)u"ECDSA-SHA1",  CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA1",   (const WCHAR *)u"ECDSA_P256", 0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",(const WCHAR *)u"ECDSA-SHA256",CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA256", (const WCHAR *)u"ECDSA_P256", 0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",(const WCHAR *)u"ECDSA-SHA384",CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA384", (const WCHAR *)u"ECDSA_P384", 0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",(const WCHAR *)u"ECDSA-SHA512",CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA512", (const WCHAR *)u"ECDSA_P521", 0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2000/09/xmldsig#dsa-sha1",      (const WCHAR *)u"DSA-SHA1",     CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA1",   (const WCHAR *)u"DSA",        0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2009/xmldsig11#dsa-sha256",     (const WCHAR *)u"DSA-SHA256",   CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA256", (const WCHAR *)u"DSA",        0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2000/09/xmldsig#hmac-sha1",     (const WCHAR *)u"HMAC-SHA1",    CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA1",   nullptr, 0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",(const WCHAR *)u"HMAC-SHA256",CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA256", nullptr, 0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmldsig-more#hmac-sha384",(const WCHAR *)u"HMAC-SHA384",CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA384", nullptr, 0, 0, nullptr, nullptr },
    { sizeof(CRYPT_XML_ALGORITHM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/04/xmldsig-more#hmac-sha512",(const WCHAR *)u"HMAC-SHA512",CRYPT_XML_GROUP_ID_SIGN_, (const WCHAR *)u"SHA512", nullptr, 0, 0, nullptr, nullptr },
};

static CRYPT_XML_TRANSFORM_INFO_ kTransformInfos[] = {
    { sizeof(CRYPT_XML_TRANSFORM_INFO_), (const WCHAR *)u"http://www.w3.org/TR/2001/REC-xml-c14n-20010315",               4096, CRYPT_XML_TRANSFORM_ON_NODESET_, nullptr },
    { sizeof(CRYPT_XML_TRANSFORM_INFO_), (const WCHAR *)u"http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",  4096, CRYPT_XML_TRANSFORM_ON_NODESET_, nullptr },
    { sizeof(CRYPT_XML_TRANSFORM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/10/xml-exc-c14n#",                       4096, CRYPT_XML_TRANSFORM_ON_NODESET_, nullptr },
    { sizeof(CRYPT_XML_TRANSFORM_INFO_), (const WCHAR *)u"http://www.w3.org/2001/10/xml-exc-c14n#WithComments",           4096, CRYPT_XML_TRANSFORM_ON_NODESET_, nullptr },
    { sizeof(CRYPT_XML_TRANSFORM_INFO_), (const WCHAR *)u"http://www.w3.org/2006/12/xml-c14n11",                          4096, CRYPT_XML_TRANSFORM_ON_NODESET_, nullptr },
    { sizeof(CRYPT_XML_TRANSFORM_INFO_), (const WCHAR *)u"http://www.w3.org/2006/12/xml-c14n11#WithComments",             4096, CRYPT_XML_TRANSFORM_ON_NODESET_, nullptr },
    { sizeof(CRYPT_XML_TRANSFORM_INFO_), (const WCHAR *)u"http://www.w3.org/2000/09/xmldsig#enveloped-signature",         4096, CRYPT_XML_TRANSFORM_ON_NODESET_, nullptr },
    { sizeof(CRYPT_XML_TRANSFORM_INFO_), (const WCHAR *)u"http://www.w3.org/2000/09/xmldsig#base64",                      4096, CRYPT_XML_TRANSFORM_ON_STREAM_,  nullptr },
};

static pthread_mutex_t g_static_guest_lock = PTHREAD_MUTEX_INITIALIZER;
static CRYPT_XML_ALGORITHM_INFO_ *g_guest_alg_tbl = nullptr;
static CRYPT_XML_TRANSFORM_CHAIN_CONFIG_ *g_guest_xform_cfg = nullptr;

static const CRYPT_XML_ALGORITHM_INFO_ *guest_alg_info_table()
{
    if (auto *p = __atomic_load_n(&g_guest_alg_tbl, __ATOMIC_ACQUIRE)) return p;
    tt::SysvScopedLock lk(g_static_guest_lock);
    if (g_guest_alg_tbl) return g_guest_alg_tbl;
    constexpr size_t count = sizeof(kAlgorithmInfoTable) / sizeof(kAlgorithmInfoTable[0]);
    auto wbytes = [](const WCHAR *s) -> size_t { return s ? (tt_wcslen(s) + 1) * sizeof(WCHAR) : 0; };
    size_t total = (count * sizeof(CRYPT_XML_ALGORITHM_INFO_) + 15u) & ~(size_t)15u;
    for (size_t i = 0; i < count; i++) {
        total += wbytes(kAlgorithmInfoTable[i].wszAlgorithmURI) + wbytes(kAlgorithmInfoTable[i].wszName) +
                 wbytes(kAlgorithmInfoTable[i].wszCNGAlgid) + wbytes(kAlgorithmInfoTable[i].wszCNGExtraAlgid);
    }
    BYTE *mem = (BYTE *)tt_heap_alloc(total, true);
    if (!mem) return nullptr;
    auto *tbl = (CRYPT_XML_ALGORITHM_INFO_ *)mem;
    BYTE *cur = mem + ((count * sizeof(CRYPT_XML_ALGORITHM_INFO_) + 15u) & ~(size_t)15u);
    auto dupw = [&](const WCHAR *s) -> const WCHAR * {
        if (!s) return nullptr;
        size_t nb = (tt_wcslen(s) + 1) * sizeof(WCHAR);
        memcpy(cur, s, nb);
        const WCHAR *res = (const WCHAR *)cur;
        cur += nb;
        return res;
    };
    for (size_t i = 0; i < count; i++) {
        tbl[i] = kAlgorithmInfoTable[i];
        tbl[i].wszAlgorithmURI  = dupw(kAlgorithmInfoTable[i].wszAlgorithmURI);
        tbl[i].wszName          = dupw(kAlgorithmInfoTable[i].wszName);
        tbl[i].wszCNGAlgid      = dupw(kAlgorithmInfoTable[i].wszCNGAlgid);
        tbl[i].wszCNGExtraAlgid = dupw(kAlgorithmInfoTable[i].wszCNGExtraAlgid);
    }
    __atomic_store_n(&g_guest_alg_tbl, tbl, __ATOMIC_RELEASE);
    return tbl;
}

static const CRYPT_XML_TRANSFORM_CHAIN_CONFIG_ *guest_transforms_config()
{
    if (auto *p = __atomic_load_n(&g_guest_xform_cfg, __ATOMIC_ACQUIRE)) return p;
    tt::SysvScopedLock lk(g_static_guest_lock);
    if (g_guest_xform_cfg) return g_guest_xform_cfg;
    constexpr size_t count = sizeof(kTransformInfos) / sizeof(kTransformInfos[0]);
    size_t cfg_sz  = (sizeof(CRYPT_XML_TRANSFORM_CHAIN_CONFIG_) + 15u) & ~(size_t)15u;
    size_t ptrs_sz = (count * sizeof(CRYPT_XML_TRANSFORM_INFO_ *) + 15u) & ~(size_t)15u;
    size_t arr_sz  = (count * sizeof(CRYPT_XML_TRANSFORM_INFO_) + 15u) & ~(size_t)15u;
    size_t total   = cfg_sz + ptrs_sz + arr_sz;
    for (size_t i = 0; i < count; i++)
        total += (tt_wcslen(kTransformInfos[i].wszAlgorithm) + 1) * sizeof(WCHAR);
    BYTE *mem = (BYTE *)tt_heap_alloc(total, true);
    if (!mem) return nullptr;
    auto *cfg  = (CRYPT_XML_TRANSFORM_CHAIN_CONFIG_ *)mem;
    auto **ptrs = (CRYPT_XML_TRANSFORM_INFO_ **)(mem + cfg_sz);
    auto *arr  = (CRYPT_XML_TRANSFORM_INFO_ *)(mem + cfg_sz + ptrs_sz);
    BYTE *cur  = mem + cfg_sz + ptrs_sz + arr_sz;
    for (size_t i = 0; i < count; i++) {
        arr[i] = kTransformInfos[i];
        size_t nb = (tt_wcslen(kTransformInfos[i].wszAlgorithm) + 1) * sizeof(WCHAR);
        memcpy(cur, kTransformInfos[i].wszAlgorithm, nb);
        arr[i].wszAlgorithm = (const WCHAR *)cur;
        cur += nb;
        ptrs[i] = &arr[i];
    }
    cfg->cbSize = sizeof(CRYPT_XML_TRANSFORM_CHAIN_CONFIG_);
    cfg->cTransformInfo = (ULONG)count;
    cfg->rgpTransformInfo = ptrs;
    __atomic_store_n(&g_guest_xform_cfg, cfg, __ATOMIC_RELEASE);
    return cfg;
}

/* ---- NCrypt / CAPI Signing Bridge for CryptXmlSign ---- */

bool sign_with_ncrypt_or_capi(ULONG_PTR hKey, DWORD dwKeySpec, const SigAlgSpec &alg,
                              const BYTE *msg, size_t msg_len,
                              std::vector<BYTE> &out_sig,
                              std::string *out_keyvalue_xml)
{
    out_sig.clear();
    if (out_keyvalue_xml) out_keyvalue_xml->clear();
    if (!hKey || !alg.md) return false;

    std::vector<BYTE> digest;
    if (!compute_digest(alg.md, msg, msg_len, digest)) return false;

    const WCHAR *cng_hash_alg = nullptr;
    DWORD capi_hash_alg = 0;
    if (alg.md == EVP_sha1())        { cng_hash_alg = (const WCHAR *)u"SHA1";   capi_hash_alg = 0x8004u; }
    else if (alg.md == EVP_sha256()) { cng_hash_alg = (const WCHAR *)u"SHA256"; capi_hash_alg = 0x800Cu; }
    else if (alg.md == EVP_sha384()) { cng_hash_alg = (const WCHAR *)u"SHA384"; capi_hash_alg = 0x800Du; }
    else if (alg.md == EVP_sha512()) { cng_hash_alg = (const WCHAR *)u"SHA512"; capi_hash_alg = 0x800Eu; }
    else return false;

    if (dwKeySpec == CERT_NCRYPT_KEY_SPEC_ || dwKeySpec == 0) {
        typedef LONG (WINAPI *ncrypt_sign_t)(ULONG_PTR, void *, BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
        typedef LONG (WINAPI *ncrypt_export_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, void *, BYTE *, DWORD, DWORD *, DWORD);
        auto fn_sign = (ncrypt_sign_t)TT_CACHED_FN("ncrypt", "NCryptSignHash");
        auto fn_exp  = (ncrypt_export_t)TT_CACHED_FN("ncrypt", "NCryptExportKey");
        if (fn_sign) {
            struct { const WCHAR *pszAlgId; } pkcs1{ cng_hash_alg };
            void *pad = (alg.family == SigFamily::RSA) ? (void *)&pkcs1 : nullptr;
            DWORD fl  = (alg.family == SigFamily::RSA) ? 2u /* BCRYPT_PAD_PKCS1 */ : 0u;
            DWORD need = 0;
            if (fn_sign(hKey, pad, digest.data(), (DWORD)digest.size(), nullptr, 0, &need, fl) == 0 && need > 0) {
                out_sig.resize(need);
                DWORD got = 0;
                if (fn_sign(hKey, pad, digest.data(), (DWORD)digest.size(), out_sig.data(), need, &got, fl) == 0) {
                    out_sig.resize(got);
                    if (out_keyvalue_xml && fn_exp && alg.family == SigFamily::RSA) {
                        DWORD ksz = 0;
                        if (fn_exp(hKey, 0, (const WCHAR *)u"RSAPUBLICBLOB", nullptr, nullptr, 0, &ksz, 0) == 0 && ksz >= 24) {
                            std::vector<BYTE> kb(ksz);
                            if (fn_exp(hKey, 0, (const WCHAR *)u"RSAPUBLICBLOB", nullptr, kb.data(), ksz, &ksz, 0) == 0 && ksz >= 24) {
                                ULONG hdr[6];
                                memcpy(hdr, kb.data(), 24);
                                if (hdr[0] == 0x31415352u && (uint64_t)24 + hdr[2] + hdr[3] <= ksz) {
                                    std::string exp_b64 = encode_base64(kb.data() + 24, hdr[2]);
                                    std::string mod_b64 = encode_base64(kb.data() + 24 + hdr[2], hdr[3]);
                                    *out_keyvalue_xml = "<KeyValue><RSAKeyValue><Modulus>" + mod_b64 +
                                                        "</Modulus><Exponent>" + exp_b64 + "</Exponent></RSAKeyValue></KeyValue>";
                                }
                            }
                        }
                    }
                    return true;
                }
                out_sig.clear();
            }
        }
    }

    /* Fallback: CryptoAPI HCRYPTPROV */
    if (dwKeySpec == 1 /* AT_KEYEXCHANGE */ || dwKeySpec == 2 /* AT_SIGNATURE */) {
        typedef BOOL (WINAPI *create_hash_t)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
        typedef BOOL (WINAPI *hash_data_t)(ULONG_PTR, const BYTE *, DWORD, DWORD);
        typedef BOOL (WINAPI *sign_hash_t)(ULONG_PTR, DWORD, const WCHAR *, DWORD, BYTE *, DWORD *);
        typedef BOOL (WINAPI *destroy_hash_t)(ULONG_PTR);
        typedef BOOL (WINAPI *get_ukey_t)(ULONG_PTR, DWORD, ULONG_PTR *);
        typedef BOOL (WINAPI *export_key_t)(ULONG_PTR, ULONG_PTR, DWORD, DWORD, BYTE *, DWORD *);
        typedef BOOL (WINAPI *destroy_key_t)(ULONG_PTR);
        auto fn_ch = (create_hash_t)TT_CACHED_FN("advapi32", "CryptCreateHash");
        auto fn_hd = (hash_data_t)TT_CACHED_FN("advapi32", "CryptHashData");
        auto fn_sh = (sign_hash_t)TT_CACHED_FN("advapi32", "CryptSignHashW");
        auto fn_dh = (destroy_hash_t)TT_CACHED_FN("advapi32", "CryptDestroyHash");
        auto fn_uk = (get_ukey_t)TT_CACHED_FN("advapi32", "CryptGetUserKey");
        auto fn_ek = (export_key_t)TT_CACHED_FN("advapi32", "CryptExportKey");
        auto fn_dk = (destroy_key_t)TT_CACHED_FN("advapi32", "CryptDestroyKey");
        if (fn_ch && fn_hd && fn_sh && fn_dh) {
            ULONG_PTR hh = 0;
            if (fn_ch(hKey, capi_hash_alg, 0, 0, &hh)) {
                DWORD slen = 0;
                bool ok = (msg_len == 0 || fn_hd(hh, msg, (DWORD)msg_len, 0)) &&
                          fn_sh(hh, dwKeySpec, nullptr, 0, nullptr, &slen) && slen > 0;
                if (ok) {
                    out_sig.resize(slen);
                    ok = fn_sh(hh, dwKeySpec, nullptr, 0, out_sig.data(), &slen) != FALSE;
                    out_sig.resize(slen);
                    if (ok && alg.family == SigFamily::RSA) {
                        std::reverse(out_sig.begin(), out_sig.end()); /* CAPI LE -> XMLDSig BE */
                    } else if (ok && alg.family == SigFamily::DSA && out_sig.size() == 40) {
                        /* CAPI DSA signature is r[20] LE || s[20] LE; XMLDSig RFC 3275 §6.4.1 requires BE */
                        std::reverse(out_sig.begin(), out_sig.begin() + 20);
                        std::reverse(out_sig.begin() + 20, out_sig.end());
                    }
                }
                fn_dh(hh);
                if (ok) {
                    if (out_keyvalue_xml && fn_uk && fn_ek && fn_dk && alg.family == SigFamily::RSA) {
                        ULONG_PTR hk = 0;
                        if (fn_uk(hKey, dwKeySpec, &hk)) {
                            DWORD blen = 0;
                            std::vector<BYTE> kb;
                            if (fn_ek(hk, 0, 6 /* PUBLICKEYBLOB */, 0, nullptr, &blen) && blen >= 20 &&
                                tt::try_vec_grow(kb, blen)) {
                                kb.resize(blen);
                                if (fn_ek(hk, 0, 6, 0, kb.data(), &blen) && blen >= 20 && blen <= kb.size()) {
                                    DWORD magic = 0, bitlen = 0, pubexp = 0;
                                    memcpy(&magic, kb.data() + 8, 4);
                                    memcpy(&bitlen, kb.data() + 12, 4);
                                    memcpy(&pubexp, kb.data() + 16, 4);
                                    size_t mbytes = bitlen / 8u;
                                    std::vector<BYTE> mod;
                                    if (magic == 0x31415352u && mbytes > 0 && mbytes <= blen - 20u &&
                                        tt::try_vec_grow(mod, mbytes)) {
                                        mod.assign(kb.data() + 20, kb.data() + 20 + mbytes);
                                        std::reverse(mod.begin(), mod.end());
                                        BYTE exp_buf[4];
                                        size_t exp_len = 0;
                                        DWORD e = pubexp;
                                        while (e) { exp_buf[exp_len++] = (BYTE)(e & 0xFFu); e >>= 8; }
                                        if (!exp_len) exp_buf[exp_len++] = 0;
                                        std::reverse(exp_buf, exp_buf + exp_len);
                                        *out_keyvalue_xml = "<KeyValue><RSAKeyValue><Modulus>" +
                                                            encode_base64(mod.data(), mod.size()) +
                                                            "</Modulus><Exponent>" +
                                                            encode_base64(exp_buf, exp_len) +
                                                            "</Exponent></RSAKeyValue></KeyValue>";
                                    }
                                }
                            }
                            fn_dk(hk);
                        }
                    }
                    return true;
                }
                out_sig.clear();
            }
        }
    }
    return false;
}

} // namespace

/* Snapshot raw guest bytes into a host buffer via tt_peek_copy (zero live guest TOCTOU into libxml2/OpenSSL). */
static HRESULT snapshot_guest_bytes(const BYTE *src, ULONG len, std::vector<BYTE> &out)
{
    out.clear();
    if (!len) return HR_S_OK;
    if (!src) return HR_E_INVALIDARG;
    if (!tt::try_alloc_probe((size_t)len)) return HR_E_OUTOFMEMORY;
    out.resize((size_t)len);
    for (size_t off = 0; off < (size_t)len; ) {
        size_t take = (size_t)len - off < 65536u ? (size_t)len - off : 65536u;
        if (!tt_peek_copy(out.data() + off, src + off, take)) {
            out.clear();
            return HR_E_INVALIDARG;
        }
        off += take;
    }
    return HR_S_OK;
}

/* ================================================================== exports */

static WINAPI HRESULT tt_CryptXmlClose(HCRYPTXML_ hCryptXml);

static WINAPI HRESULT tt_CryptXmlOpenToDecode(
    const CRYPT_XML_TRANSFORM_CHAIN_CONFIG_ *pConfig,
    DWORD dwFlags,
    const CRYPT_XML_PROPERTY_ *rgProperty,
    ULONG cProperty,
    const CRYPT_XML_BLOB_ *pEncoded,
    HCRYPTXML_ *phCryptXml)
{
    (void)pConfig;
    (void)dwFlags;

    if (!pEncoded || !phCryptXml) return HR_E_INVALIDARG;
    if (cProperty > 0 && !rgProperty) return HR_E_INVALIDARG;

    NTSTATUS pst = 0;
    if (!tt_probe_read_range(pEncoded, sizeof(*pEncoded), &pst)) return HR_E_INVALIDARG;
    if (!tt_probe_write_range(phCryptXml, sizeof(*phCryptXml), &pst)) return HR_E_INVALIDARG;

    CRYPT_XML_BLOB_ blob{};
    if (!tt_peek_copy(&blob, pEncoded, sizeof(blob))) return HR_E_INVALIDARG;
    if (!blob.pbData || blob.cbData == 0) {
        tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
        return HR_E_INVALIDARG;
    }

    ULONG max_bytes = 0;
    ULONG max_sigs  = 0;
    if (cProperty > 0) {
        size_t prop_bytes = 0;
        if (!tt::checked_mul((size_t)cProperty, sizeof(*rgProperty), &prop_bytes) ||
            !tt_probe_read_range(rgProperty, prop_bytes, &pst))
            return HR_E_INVALIDARG;
        for (ULONG i = 0; i < cProperty; i++) {
            CRYPT_XML_PROPERTY_ p{};
            if (!tt_peek_copy(&p, rgProperty + i, sizeof(p))) return HR_E_INVALIDARG;
            if (p.dwPropId == PROP_MAX_HEAP_SIZE && p.pvValue && p.cbValue == sizeof(ULONG)) {
                ULONG v = 0;
                if (tt_probe_read_range(p.pvValue, sizeof(ULONG), &pst) && tt_peek_copy(&v, p.pvValue, sizeof(ULONG))) {
                    if (v > 0 && (!max_bytes || v < max_bytes)) max_bytes = v;
                }
            } else if (p.dwPropId == PROP_MAX_SIGNATURES && p.pvValue && p.cbValue == sizeof(ULONG)) {
                ULONG v = 0;
                if (tt_probe_read_range(p.pvValue, sizeof(ULONG), &pst) && tt_peek_copy(&v, p.pvValue, sizeof(ULONG))) {
                    if (v > 0 && (!max_sigs || v < max_sigs)) max_sigs = v;
                }
            }
        }
    }

    if ((max_bytes && blob.cbData > max_bytes) || blob.cbData > (ULONG)INT_MAX) {
        tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
        return HR_CRYPT_XML_E_LARGE;
    }
    if (!tt_probe_read_range(blob.pbData, blob.cbData, &pst)) {
        tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
        return HR_E_INVALIDARG;
    }

    std::vector<BYTE> xml_snap;
    HRESULT sh = snapshot_guest_bytes(blob.pbData, blob.cbData, xml_snap);
    if (sh != HR_S_OK) {
        tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
        return sh;
    }
    CRYPT_XML_BLOB_ host_blob = { blob.dwCharset, blob.cbData, xml_snap.data() };

    const char *enc = nullptr;
    if (!select_xml_encoding(host_blob, enc)) {
        tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
        return HR_CRYPT_XML_E_ENCODING;
    }

    /* Strictly prohibit network access, external entities, DTD loading, and entity expansion! */
    int parse_opts = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_HUGE;
    xmlDocPtr doc = xmlReadMemory((const char *)xml_snap.data(), (int)xml_snap.size(), nullptr, enc, parse_opts);
    if (!doc) {
        tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
        return HR_WS_E_INVALID_FORMAT;
    }
    if (has_dtd_node(doc)) {
        xmlFreeDoc(doc);
        tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
        return HR_WS_E_INVALID_FORMAT;
    }

    std::vector<xmlNodePtr> sig_nodes;
    bool sig_overflow = false;
    collect_signatures(xmlDocGetRootElement(doc), sig_nodes, max_sigs, sig_overflow);
    if (sig_overflow) {
        xmlFreeDoc(doc);
        tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
        return HR_CRYPT_XML_E_TOO_MANY_SIGNATURES;
    }

    auto state = tt::try_make_shared<DocState>();
    if (!state || !(state->pub = guest_new_zero<CRYPT_XML_DOC_CTXT_>())) {
        xmlFreeDoc(doc);
        tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
        return HR_E_OUTOFMEMORY;
    }
    state->doc = doc;
    state->pub->cbSize = sizeof(CRYPT_XML_DOC_CTXT_);

    if (!sig_nodes.empty() &&
        (!state->pub_sig_ptrs.reserve(sig_nodes.size()) || !tt::try_vec_grow(state->sigs, sig_nodes.size()))) {
        tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
        return HR_E_OUTOFMEMORY;
    }
    for (xmlNodePtr sn : sig_nodes) {
        auto ss = tt::try_make_unique<SigState>();
        if (!ss) {
            tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
            return HR_E_OUTOFMEMORY;
        }
        HRESULT hr = parse_signature_node(sn, *ss, state->arena);
        if (hr != HR_S_OK) {
            tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
            return hr;
        }
        state->pub_sig_ptrs.push_back(ss->pub.get());
        state->sigs.push_back(std::move(ss));
    }

    state->pub->cSignature   = (ULONG)state->pub_sig_ptrs.size();
    state->pub->rgpSignature = state->pub_sig_ptrs.empty() ? nullptr : state->pub_sig_ptrs.data();

    /* Register document handle and child signature/reference handles atomically */
    bool reg_ok = true;
    {
        tt::SysvScopedLock lk(g_handle_lock);
        auto rollback_handles = [&]() {
            if (state->handle) { g_handles.erase((uintptr_t)state->handle); state->handle = nullptr; state->pub->hDocCtxt = nullptr; }
            for (auto &sp : state->sigs) {
                if (sp->handle) { g_handles.erase((uintptr_t)sp->handle); sp->handle = nullptr; sp->pub->hSignature = nullptr; }
                for (auto &rp : sp->refs) {
                    if (rp->handle) { g_handles.erase((uintptr_t)rp->handle); rp->handle = nullptr; rp->pub->hReference = nullptr; }
                }
            }
        };
        state->handle = alloc_handle_locked({ HandleKind::Doc, state, 0, 0 });
        if (!state->handle) {
            reg_ok = false;
        } else {
            state->pub->hDocCtxt = state->handle;
            for (size_t si = 0; reg_ok && si < state->sigs.size(); si++) {
                SigState &ss = *state->sigs[si];
                ss.handle = alloc_handle_locked({ HandleKind::Sig, state, si, 0 });
                if (!ss.handle) { reg_ok = false; break; }
                ss.pub->hSignature = ss.handle;
                for (size_t ri = 0; ri < ss.refs.size(); ri++) {
                    RefState &rs = *ss.refs[ri];
                    rs.handle = alloc_handle_locked({ HandleKind::Ref, state, si, ri });
                    if (!rs.handle) { reg_ok = false; break; }
                    rs.pub->hReference = rs.handle;
                }
            }
            if (!reg_ok) rollback_handles();
        }
    }
    if (!reg_ok) {
        tt_poke(phCryptXml, (HCRYPTXML_)nullptr);
        return HR_E_OUTOFMEMORY;
    }

    if (!tt_poke(phCryptXml, state->handle)) {
        tt_CryptXmlClose(state->handle);
        return HR_E_INVALIDARG;
    }
    return HR_S_OK;
}

static WINAPI HRESULT tt_CryptXmlGetDocContext(HCRYPTXML_ hCryptXml, const CRYPT_XML_DOC_CTXT_ **ppStruct)
{
    if (!hCryptXml || !ppStruct) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(ppStruct, sizeof(*ppStruct), &pst)) return HR_E_INVALIDARG;

    HandleEntry e;
    if (!lookup_handle(hCryptXml, e) || e.kind != HandleKind::Doc) {
        tt_poke(ppStruct, (const CRYPT_XML_DOC_CTXT_ *)nullptr);
        return HR_CRYPT_XML_E_HANDLE;
    }

    return tt_poke(ppStruct, (const CRYPT_XML_DOC_CTXT_ *)e.doc->pub.get()) ? HR_S_OK : HR_E_INVALIDARG;
}

static WINAPI HRESULT tt_CryptXmlGetSignature(HCRYPTXML_ hCryptXml, const CRYPT_XML_SIGNATURE_ **ppStruct)
{
    if (!hCryptXml || !ppStruct) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(ppStruct, sizeof(*ppStruct), &pst)) return HR_E_INVALIDARG;

    HandleEntry e;
    if (!lookup_handle(hCryptXml, e) || e.kind != HandleKind::Sig) {
        tt_poke(ppStruct, (const CRYPT_XML_SIGNATURE_ *)nullptr);
        return HR_CRYPT_XML_E_HANDLE;
    }
    const CRYPT_XML_SIGNATURE_ *pub = nullptr;
    {
        tt::SysvScopedLock dlk(e.doc->mtx);
        if (e.sig_idx < e.doc->sigs.size())
            pub = e.doc->sigs[e.sig_idx]->pub.get();
    }
    if (!tt_poke(ppStruct, pub)) return HR_E_INVALIDARG;
    return pub ? HR_S_OK : HR_CRYPT_XML_E_HANDLE;
}

static WINAPI HRESULT tt_CryptXmlGetStatus(HCRYPTXML_ hCryptXml, CRYPT_XML_STATUS_ *pStatus)
{
    if (!hCryptXml || !pStatus) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(pStatus, sizeof(*pStatus), &pst)) return HR_E_INVALIDARG;

    HandleEntry e;
    if (!lookup_handle(hCryptXml, e)) return HR_CRYPT_XML_E_HANDLE;

    CRYPT_XML_STATUS_ st{};
    bool ok = false;
    {
        tt::SysvScopedLock dlk(e.doc->mtx);
        if (e.kind == HandleKind::Doc) {
            st = e.doc->status;
            ok = true;
        } else if (e.kind == HandleKind::Sig && e.sig_idx < e.doc->sigs.size()) {
            st = e.doc->sigs[e.sig_idx]->status;
            ok = true;
        } else if (e.kind == HandleKind::Ref && e.sig_idx < e.doc->sigs.size() &&
                   e.ref_idx < e.doc->sigs[e.sig_idx]->refs.size()) {
            st = e.doc->sigs[e.sig_idx]->refs[e.ref_idx]->status;
            ok = true;
        }
    }
    if (!ok) return HR_CRYPT_XML_E_HANDLE;
    st.cbSize = sizeof(CRYPT_XML_STATUS_);
    return tt_poke_copy(pStatus, &st, sizeof(st)) ? HR_S_OK : HR_E_INVALIDARG;
}

static WINAPI HRESULT tt_CryptXmlVerifySignature(HCRYPTXML_ hSignature, BCRYPT_KEY_HANDLE_ hKey, DWORD dwFlags)
{
    (void)dwFlags;
    if (!hSignature) return HR_E_INVALIDARG;

    HandleEntry e;
    if (!lookup_handle(hSignature, e) || e.kind != HandleKind::Sig)
        return HR_CRYPT_XML_E_HANDLE;

    tt::SysvScopedLock dlk(e.doc->mtx);
    if (e.doc->closed || e.sig_idx >= e.doc->sigs.size())
        return HR_CRYPT_XML_E_HANDLE;
    SigState &ss = *e.doc->sigs[e.sig_idx];

    auto sync_doc_status = [&]() {
        DWORD agg_err = 0, agg_info = 0;
        for (const auto &sp : e.doc->sigs) {
            agg_err  |= sp->status.dwErrorStatus;
            agg_info |= sp->status.dwInfoStatus;
        }
        e.doc->status.cbSize        = sizeof(CRYPT_XML_STATUS_);
        e.doc->status.dwErrorStatus = agg_err;
        e.doc->status.dwInfoStatus  = agg_info;
    };

    const DWORD base_info = 0u;

    /* 1. Validate CanonicalizationMethod and SignatureMethod algorithms */
    C14nSpec c14n_spec;
    if (!parse_c14n_uri(ss.c14n_uri, c14n_spec)) {
        ss.status.dwErrorStatus = STATUS_ERROR_NOT_SUPPORTED_ALGORITHM;
        ss.status.dwInfoStatus  = base_info;
        sync_doc_status();
        return HR_CRYPT_XML_E_ALGORITHM;
    }

    SigAlgSpec sig_alg;
    if (!parse_sig_alg_uri(ss.sig_alg_uri, sig_alg)) {
        ss.status.dwErrorStatus = STATUS_ERROR_NOT_SUPPORTED_ALGORITHM;
        ss.status.dwInfoStatus  = base_info;
        sync_doc_status();
        return HR_CRYPT_XML_E_ALGORITHM;
    }

    /* 2. Canonicalize <SignedInfo> subtree */
    std::vector<BYTE> c14n_signed_info;
    if (!canonicalize_xml(e.doc->doc, ss.signed_info_node, nullptr, c14n_spec, ss.c14n_inc_ns, c14n_signed_info) ||
        c14n_signed_info.empty()) {
        ss.status.dwErrorStatus = STATUS_ERROR_SIGNATURE_INVALID;
        ss.status.dwInfoStatus  = base_info;
        sync_doc_status();
        return HR_CRYPT_XML_E_VERIFY_FAILED;
    }

    /* 3. Verify signature (HMAC or Asymmetric) */
    if (sig_alg.family == SigFamily::HMAC) {
        if (!ss.hmac_secret.size()) {
            ss.status.dwErrorStatus = STATUS_ERROR_KEYINFO_NOT_PARSED;
            ss.status.dwInfoStatus  = base_info;
            sync_doc_status();
            return HR_NTE_NO_KEY;
        }
        BYTE mac[EVP_MAX_MD_SIZE];
        unsigned int mac_len = 0;
        if (!HMAC(sig_alg.md, ss.hmac_secret.data(), (int)ss.hmac_secret.size(),
                  c14n_signed_info.data(), c14n_signed_info.size(), mac, &mac_len) ||
            ss.sig_value.size() != mac_len ||
            CRYPTO_memcmp(mac, ss.sig_value.data(), mac_len) != 0) {
            ERR_clear_error();
            explicit_bzero(mac, sizeof(mac));
            ss.status.dwErrorStatus = STATUS_ERROR_SIGNATURE_INVALID;
            ss.status.dwInfoStatus  = base_info;
            sync_doc_status();
            return HR_NTE_BAD_SIGNATURE;
        }
        explicit_bzero(mac, sizeof(mac));
    } else {
        EVP_PKEY *verify_key = nullptr;
        bool owned_key = false;
        if (hKey) {
            if (hKey == ss.bcrypt_key && ss.embedded_pkey) {
                verify_key = ss.embedded_pkey;
            } else {
                verify_key = pkey_from_bcrypt_handle(hKey);
                owned_key = true;
                if (!verify_key) {
                    ss.status.dwErrorStatus = STATUS_ERROR_SIGNATURE_INVALID;
                    ss.status.dwInfoStatus  = base_info;
                    sync_doc_status();
                    return HR_NTE_BAD_KEY;
                }
            }
        } else if (ss.embedded_pkey) {
            verify_key = ss.embedded_pkey;
        } else {
            ss.status.dwErrorStatus = STATUS_ERROR_KEYINFO_NOT_PARSED;
            ss.status.dwInfoStatus  = base_info;
            sync_doc_status();
            return HR_NTE_NO_KEY;
        }

        struct KeyGuard {
            EVP_PKEY *k; bool own;
            ~KeyGuard() { if (own && k) EVP_PKEY_free(k); }
        } kg{ verify_key, owned_key };

        if (!verify_evp_signature(verify_key, sig_alg,
                                  c14n_signed_info.data(), c14n_signed_info.size(),
                                  ss.sig_value.data(), ss.sig_value.size())) {
            ss.status.dwErrorStatus = STATUS_ERROR_SIGNATURE_INVALID;
            ss.status.dwInfoStatus  = base_info;
            sync_doc_status();
            return HR_NTE_BAD_SIGNATURE;
        }
    }

    /* Signature over <SignedInfo> is cryptographically valid! */
    ss.status.dwInfoStatus  = base_info | STATUS_SIGNATURE_VALID;
    ss.status.dwErrorStatus = STATUS_NO_ERROR;

    /* 5. Verify all <Reference> digests */
    HRESULT first_ref_err = HR_S_OK;
    bool all_refs_valid = true;
    for (auto &rp : ss.refs) {
        HRESULT rhr = verify_reference(e.doc->doc, ss.sig_node, *rp);
        if (rhr != HR_S_OK) {
            all_refs_valid = false;
            ss.status.dwErrorStatus |= rp->status.dwErrorStatus;
            if (rhr != HR_CRYPT_XML_E_INVALID_DIGEST && first_ref_err == HR_S_OK) first_ref_err = rhr;
        }
    }

    if (all_refs_valid) {
        ss.status.dwErrorStatus = STATUS_NO_ERROR;
        ss.status.dwInfoStatus |= STATUS_DIGEST_VALID;
    }
    sync_doc_status();
    /* Windows CryptXmlVerifySignature returns S_OK when <SignedInfo> signature verifies
     * and only digest mismatch occurs (surfaced via dwErrorStatus, cryptxml.c:149-152);
     * structural/transform/algorithm errors still fail. */
    return first_ref_err;
}

static WINAPI HRESULT tt_CryptXmlClose(HCRYPTXML_ hCryptXml)
{
    if (!hCryptXml) return HR_E_INVALIDARG;

    std::shared_ptr<DocState> to_free;
    {
        tt::SysvScopedLock lk(g_handle_lock);
        auto it = g_handles.find((uintptr_t)hCryptXml);
        if (it == g_handles.end()) return HR_CRYPT_XML_E_HANDLE;
        bool is_encode_root = (it->second.kind == HandleKind::Sig && it->second.doc && it->second.doc->opened_to_encode);
        if (it->second.kind != HandleKind::Doc && !is_encode_root)
            return HR_S_FALSE; /* Child handles (signature / reference) are owned by their doc context */

        to_free = std::move(it->second.doc);
        g_handles.erase(it);
    }
    if (to_free) {
        /* Preserve lock order doc->mtx -> g_handle_lock: mark closed and erase child handles directly with zero allocations. */
        tt::SysvScopedLock dlk(to_free->mtx);
        if (to_free->closed) return HR_CRYPT_XML_E_HANDLE;
        to_free->closed = true;
        tt::SysvScopedLock lk(g_handle_lock);
        if (to_free->handle) g_handles.erase((uintptr_t)to_free->handle);
        for (const auto &sp : to_free->sigs) {
            if (sp->handle) g_handles.erase((uintptr_t)sp->handle);
            for (const auto &rp : sp->refs) {
                if (rp->handle) g_handles.erase((uintptr_t)rp->handle);
            }
        }
    }
    return HR_S_OK;
}

static WINAPI HRESULT tt_CryptXmlGetReference(HCRYPTXML_ hCryptXml, const CRYPT_XML_REFERENCE_ **ppStruct)
{
    if (!hCryptXml || !ppStruct) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(ppStruct, sizeof(*ppStruct), &pst)) return HR_E_INVALIDARG;

    HandleEntry e;
    if (!lookup_handle(hCryptXml, e) || e.kind != HandleKind::Ref) {
        tt_poke(ppStruct, (const CRYPT_XML_REFERENCE_ *)nullptr);
        return HR_CRYPT_XML_E_HANDLE;
    }
    const CRYPT_XML_REFERENCE_ *pub = nullptr;
    {
        tt::SysvScopedLock dlk(e.doc->mtx);
        if (e.sig_idx < e.doc->sigs.size() && e.ref_idx < e.doc->sigs[e.sig_idx]->refs.size())
            pub = e.doc->sigs[e.sig_idx]->refs[e.ref_idx]->pub.get();
    }
    if (!tt_poke(ppStruct, pub)) return HR_E_INVALIDARG;
    return pub ? HR_S_OK : HR_CRYPT_XML_E_HANDLE;
}

static WINAPI HRESULT tt_CryptXmlGetTransforms(const CRYPT_XML_TRANSFORM_CHAIN_CONFIG_ **ppConfig)
{
    if (!ppConfig) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(ppConfig, sizeof(*ppConfig), &pst)) return HR_E_INVALIDARG;
    const CRYPT_XML_TRANSFORM_CHAIN_CONFIG_ *cfg = guest_transforms_config();
    if (!cfg) return HR_E_OUTOFMEMORY;
    return tt_poke(ppConfig, cfg) ? HR_S_OK : HR_E_INVALIDARG;
}

static WINAPI HRESULT tt_CryptXmlEnumAlgorithmInfo(DWORD dwGroupId, DWORD dwFlags, void *pvArg,
                                                   PFN_CRYPT_XML_ENUM_ALGORITHM_INFO_ pfnEnumAlgInfo)
{
    (void)dwFlags;
    if (!pfnEnumAlgInfo || !tt_code_callable((const void *)pfnEnumAlgInfo)) return HR_E_INVALIDARG;
    const CRYPT_XML_ALGORITHM_INFO_ *tbl = guest_alg_info_table();
    if (!tbl) return HR_E_OUTOFMEMORY;
    size_t count = sizeof(kAlgorithmInfoTable) / sizeof(kAlgorithmInfoTable[0]);
    for (size_t i = 0; i < count; i++) {
        if (dwGroupId != 0 && tbl[i].dwGroupId != dwGroupId) continue;
        BOOL cont = FALSE;
        { tt::AppCall app; cont = pfnEnumAlgInfo(&tbl[i], pvArg); }
        if (!cont) break;
    }
    return HR_S_OK;
}

static WINAPI const CRYPT_XML_ALGORITHM_INFO_ *tt_CryptXmlFindAlgorithmInfo(DWORD dwFindByType, const void *pvFindBy,
                                                                            DWORD dwGroupId, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pvFindBy) return nullptr;
    std::u16string needle;
    if (!tt_peek_guest_wstr((const WCHAR *)pvFindBy, needle)) return nullptr;
    const CRYPT_XML_ALGORITHM_INFO_ *tbl = guest_alg_info_table();
    if (!tbl) return nullptr;
    size_t count = sizeof(kAlgorithmInfoTable) / sizeof(kAlgorithmInfoTable[0]);
    for (size_t i = 0; i < count; i++) {
        const auto &a = tbl[i];
        if (dwGroupId != 0 && a.dwGroupId != dwGroupId) continue;
        const WCHAR *field = nullptr;
        if (dwFindByType == CRYPT_XML_FIND_BY_URI_) field = a.wszAlgorithmURI;
        else if (dwFindByType == CRYPT_XML_FIND_BY_NAME_) field = a.wszName;
        else if (dwFindByType == CRYPT_XML_FIND_BY_CNG_ALGID_) field = a.wszCNGAlgid;
        else return nullptr;
        if (field && wieq_u16(field, (const WCHAR *)needle.c_str())) return &a;
    }
    return nullptr;
}

static WINAPI HRESULT tt_CryptXmlGetAlgorithmInfo(const CRYPT_XML_ALGORITHM_ *pXmlAlgorithm, DWORD dwFlags,
                                                  CRYPT_XML_ALGORITHM_INFO_ **ppAlgInfo)
{
    if (!pXmlAlgorithm || !ppAlgInfo) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(pXmlAlgorithm, sizeof(*pXmlAlgorithm), &pst) ||
        !tt_probe_write_range(ppAlgInfo, sizeof(*ppAlgInfo), &pst)) {
        return HR_E_INVALIDARG;
    }
    if (!tt_poke(ppAlgInfo, (CRYPT_XML_ALGORITHM_INFO_ *)nullptr)) return HR_E_INVALIDARG;
    CRYPT_XML_ALGORITHM_ alg{};
    if (!tt_peek_copy(&alg, pXmlAlgorithm, sizeof(alg)) || !alg.wszAlgorithm) return HR_E_INVALIDARG;

    const CRYPT_XML_ALGORITHM_INFO_ *found = tt_CryptXmlFindAlgorithmInfo(CRYPT_XML_FIND_BY_URI_, alg.wszAlgorithm, 0, dwFlags);
    if (!found) return HR_CRYPT_XML_E_ALGORITHM;

    CRYPT_XML_ALGORITHM_INFO_ *copy = (CRYPT_XML_ALGORITHM_INFO_ *)tt_LocalAlloc(0x40 /* LPTR */, sizeof(CRYPT_XML_ALGORITHM_INFO_));
    if (!copy) return HR_E_OUTOFMEMORY;
    memcpy(copy, found, sizeof(CRYPT_XML_ALGORITHM_INFO_));
    if (!tt_poke(ppAlgInfo, copy)) {
        tt_LocalFree(copy);
        return HR_E_INVALIDARG;
    }
    return HR_S_OK;
}

static WINAPI HRESULT tt_CryptXmlImportPublicKey(DWORD dwFlags, const CRYPT_XML_KEY_VALUE_ *pKeyValue,
                                                 BCRYPT_KEY_HANDLE_ *phKey)
{
    (void)dwFlags;
    if (!pKeyValue || !phKey) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(pKeyValue, sizeof(*pKeyValue), &pst) ||
        !tt_probe_write_range(phKey, sizeof(*phKey), &pst)) {
        return HR_E_INVALIDARG;
    }
    if (!tt_poke(phKey, (BCRYPT_KEY_HANDLE_)nullptr)) return HR_E_INVALIDARG;
    CRYPT_XML_KEY_VALUE_ kv{};
    if (!tt_peek_copy(&kv, pKeyValue, sizeof(kv))) return HR_E_INVALIDARG;

    EVP_PKEY *pk = nullptr;
    if (kv.dwType == KEY_VALUE_TYPE_RSA) {
        const auto &r = kv.RSAKeyValue;
        std::vector<BYTE> mod, exp;
        if (!r.Modulus.pbData || !r.Modulus.cbData || r.Modulus.cbData > 2048 ||
            !r.Exponent.pbData || !r.Exponent.cbData || r.Exponent.cbData > 256 ||
            !tt_probe_read_range(r.Modulus.pbData, r.Modulus.cbData, &pst) ||
            !tt_probe_read_range(r.Exponent.pbData, r.Exponent.cbData, &pst) ||
            snapshot_guest_bytes(r.Modulus.pbData, r.Modulus.cbData, mod) != HR_S_OK ||
            snapshot_guest_bytes(r.Exponent.pbData, r.Exponent.cbData, exp) != HR_S_OK) {
            return HR_CRYPT_XML_E_INVALID_KEYVALUE;
        }
        pk = make_rsa_pubkey(mod.data(), mod.size(), exp.data(), exp.size());
    } else if (kv.dwType == KEY_VALUE_TYPE_DSA) {
        const auto &d = kv.DSAKeyValue;
        std::vector<BYTE> bp, bq, bg, by;
        if (!d.P.pbData || !d.P.cbData || d.P.cbData > 2048 ||
            !d.Q.pbData || !d.Q.cbData || d.Q.cbData > 256 ||
            !d.G.pbData || !d.G.cbData || d.G.cbData > 2048 ||
            !d.Y.pbData || !d.Y.cbData || d.Y.cbData > 2048 ||
            !tt_probe_read_range(d.P.pbData, d.P.cbData, &pst) ||
            !tt_probe_read_range(d.Q.pbData, d.Q.cbData, &pst) ||
            !tt_probe_read_range(d.G.pbData, d.G.cbData, &pst) ||
            !tt_probe_read_range(d.Y.pbData, d.Y.cbData, &pst) ||
            snapshot_guest_bytes(d.P.pbData, d.P.cbData, bp) != HR_S_OK ||
            snapshot_guest_bytes(d.Q.pbData, d.Q.cbData, bq) != HR_S_OK ||
            snapshot_guest_bytes(d.G.pbData, d.G.cbData, bg) != HR_S_OK ||
            snapshot_guest_bytes(d.Y.pbData, d.Y.cbData, by) != HR_S_OK) {
            return HR_CRYPT_XML_E_INVALID_KEYVALUE;
        }
        pk = make_dsa_pubkey(bp.data(), bp.size(), bq.data(), bq.size(),
                             bg.data(), bg.size(), by.data(), by.size());
    } else if (kv.dwType == KEY_VALUE_TYPE_ECDSA) {
        const auto &ec = kv.ECDSAKeyValue;
        std::string uri;
        std::vector<BYTE> bx, by;
        if (!ec.wszNamedCurve || !read_wstr_u8(ec.wszNamedCurve, uri) ||
            !ec.X.pbData || !ec.X.cbData || ec.X.cbData > 128 ||
            !ec.Y.pbData || !ec.Y.cbData || ec.Y.cbData > 128 ||
            !tt_probe_read_range(ec.X.pbData, ec.X.cbData, &pst) ||
            !tt_probe_read_range(ec.Y.pbData, ec.Y.cbData, &pst) ||
            snapshot_guest_bytes(ec.X.pbData, ec.X.cbData, bx) != HR_S_OK ||
            snapshot_guest_bytes(ec.Y.pbData, ec.Y.cbData, by) != HR_S_OK) {
            return HR_CRYPT_XML_E_INVALID_KEYVALUE;
        }
        const CurveMap *cm = nullptr;
        for (const auto &c : kCurves) if (uri == c.oid_uri) { cm = &c; break; }
        if (!cm) return HR_CRYPT_XML_E_ALGORITHM;
        pk = make_ec_pubkey(cm->ossl, bx.data(), bx.size(), by.data(), by.size(), cm->coord_bytes);
    } else {
        return HR_CRYPT_XML_E_INVALID_KEYVALUE;
    }

    if (!pk) return HR_CRYPT_XML_E_INVALID_KEYVALUE;
    void *alg = nullptr, *bkey = nullptr;
    bool ok = pkey_to_bcrypt_handle(pk, alg, bkey);
    EVP_PKEY_free(pk);
    BcryptFns bc = get_bcrypt();
    /* BCryptImportKeyPair holds its own reference on alg, so close temporary alg handle now */
    if (alg && bc.close_alg) bc.close_alg(alg, 0);
    if (!ok || !bkey) return HR_CRYPT_XML_E_INVALID_KEYVALUE;
    if (!tt_poke(phKey, bkey)) {
        if (bc.destroy_key) bc.destroy_key(bkey);
        return HR_E_INVALIDARG;
    }
    return HR_S_OK;
}

static WINAPI HRESULT tt_CryptXmlOpenToEncode(const CRYPT_XML_TRANSFORM_CHAIN_CONFIG_ *pConfig, DWORD dwFlags,
                                              const WCHAR *wszId, const CRYPT_XML_PROPERTY_ *rgProperty,
                                              ULONG cProperty, const CRYPT_XML_BLOB_ *pEncoded,
                                              HCRYPTXML_ *phSignature)
{
    (void)pConfig; (void)dwFlags;
    if (!phSignature) return HR_E_INVALIDARG;
    if (cProperty > 0 && !rgProperty) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(phSignature, sizeof(*phSignature), &pst)) return HR_E_INVALIDARG;
    if (!tt_poke(phSignature, (HCRYPTXML_)nullptr)) return HR_E_INVALIDARG;

    if (pEncoded) {
        if (!tt_probe_read_range(pEncoded, sizeof(*pEncoded), &pst)) return HR_E_INVALIDARG;
        CRYPT_XML_BLOB_ eb{};
        if (!tt_peek_copy(&eb, pEncoded, sizeof(eb))) return HR_E_INVALIDARG;
        if (eb.cbData > 0 && (!eb.pbData || !tt_probe_read_range(eb.pbData, eb.cbData, &pst)))
            return HR_E_INVALIDARG;
    }

    std::string sig_id;
    if (wszId && !read_wstr_u8(wszId, sig_id)) return HR_E_INVALIDARG;

    auto state = tt::try_make_shared<DocState>();
    if (!state || !(state->pub = guest_new_zero<CRYPT_XML_DOC_CTXT_>())) return HR_E_OUTOFMEMORY;
    state->opened_to_encode = true;
    state->pub->cbSize = sizeof(CRYPT_XML_DOC_CTXT_);
    state->status = { sizeof(CRYPT_XML_STATUS_), STATUS_NO_ERROR, STATUS_OPENED_TO_ENCODE };

    if (cProperty > 0) {
        size_t prop_bytes = 0;
        if (!tt::checked_mul((size_t)cProperty, sizeof(*rgProperty), &prop_bytes) ||
            !tt_probe_read_range(rgProperty, prop_bytes, &pst))
            return HR_E_INVALIDARG;
        for (ULONG i = 0; i < cProperty; i++) {
            CRYPT_XML_PROPERTY_ p{};
            if (!tt_peek_copy(&p, rgProperty + i, sizeof(p))) return HR_E_INVALIDARG;
            if (p.cbValue > 0 && (!p.pvValue || !tt_probe_read_range(p.pvValue, p.cbValue, &pst)))
                return HR_E_INVALIDARG;
            if (p.dwPropId == PROP_DOC_DECLARATION && p.pvValue && p.cbValue == sizeof(BOOL)) {
                BOOL v = FALSE;
                if (!tt_peek_copy(&v, p.pvValue, sizeof(BOOL))) return HR_E_INVALIDARG;
                state->emit_doc_decl = (v != FALSE);
            } else if (p.dwPropId == PROP_XML_OUTPUT_CHARSET && p.pvValue && p.cbValue == sizeof(DWORD)) {
                DWORD cs = 0;
                if (!tt_peek_copy(&cs, p.pvValue, sizeof(DWORD))) return HR_E_INVALIDARG;
                if (cs > CHARSET_UTF16BE) return HR_CRYPT_XML_E_ENCODING;
                state->output_charset = (CRYPT_XML_CHARSET_)cs;
            }
        }
    }

    auto ss = tt::try_make_unique<SigState>();
    if (!ss || !(ss->pub = guest_new_zero<CRYPT_XML_SIGNATURE_>())) return HR_E_OUTOFMEMORY;
    ss->pub->cbSize = sizeof(CRYPT_XML_SIGNATURE_);
    ss->pub->SignedInfo.cbSize = sizeof(CRYPT_XML_SIGNED_INFO_);
    ss->status = { sizeof(CRYPT_XML_STATUS_), STATUS_NO_ERROR, STATUS_OPENED_TO_ENCODE };
    if (!sig_id.empty()) {
        ss->pub->wszId = state->arena.dup_u8(sig_id.c_str());
        if (!ss->pub->wszId) return HR_E_OUTOFMEMORY;
        ss->sig_id_utf8 = std::move(sig_id);
    }
    if (!state->pub_sig_ptrs.reserve(state->pub_sig_ptrs.size() + 1u) ||
        !tt::try_vec_grow(state->sigs, state->sigs.size() + 1u))
        return HR_E_OUTOFMEMORY;
    state->pub_sig_ptrs.push_back(ss->pub.get());
    state->sigs.push_back(std::move(ss));
    state->pub->cSignature = 1;
    state->pub->rgpSignature = state->pub_sig_ptrs.data();

    HCRYPTXML_ hsig = nullptr;
    {
        tt::SysvScopedLock lk(g_handle_lock);
        state->handle = alloc_handle_locked({ HandleKind::Doc, state, 0, 0 });
        if (state->handle) {
            state->pub->hDocCtxt = state->handle;
            hsig = alloc_handle_locked({ HandleKind::Sig, state, 0, 0 });
            if (!hsig) {
                g_handles.erase((uintptr_t)state->handle);
                state->handle = nullptr;
                state->pub->hDocCtxt = nullptr;
            } else {
                state->sigs[0]->handle = hsig;
                state->sigs[0]->pub->hSignature = hsig;
            }
        }
    }
    if (!hsig) return HR_E_OUTOFMEMORY;
    if (!tt_poke(phSignature, hsig)) {
        tt_CryptXmlClose(hsig);
        return HR_E_INVALIDARG;
    }
    return HR_S_OK;
}

static WINAPI HRESULT tt_CryptXmlAddObject(HCRYPTXML_ hSignatureOrObject, DWORD dwFlags,
                                           const CRYPT_XML_PROPERTY_ *rgProperty, ULONG cProperty,
                                           const CRYPT_XML_BLOB_ *pEncoded, const CRYPT_XML_OBJECT_ **ppObject)
{
    (void)dwFlags;
    if (!hSignatureOrObject || !pEncoded) return HR_E_INVALIDARG;
    if (cProperty > 0 && !rgProperty) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (cProperty > 0) {
        size_t prop_bytes = 0;
        if (!tt::checked_mul((size_t)cProperty, sizeof(*rgProperty), &prop_bytes) ||
            !tt_probe_read_range(rgProperty, prop_bytes, &pst))
            return HR_E_INVALIDARG;
        for (ULONG i = 0; i < cProperty; i++) {
            CRYPT_XML_PROPERTY_ p{};
            if (!tt_peek_copy(&p, rgProperty + i, sizeof(p))) return HR_E_INVALIDARG;
            if (p.cbValue > 0 && (!p.pvValue || !tt_probe_read_range(p.pvValue, p.cbValue, &pst)))
                return HR_E_INVALIDARG;
        }
    }
    if (!tt_probe_read_range(pEncoded, sizeof(*pEncoded), &pst)) return HR_E_INVALIDARG;
    if (ppObject && !tt_probe_write_range(ppObject, sizeof(*ppObject), &pst)) return HR_E_INVALIDARG;

    CRYPT_XML_BLOB_ blob{};
    if (!tt_peek_copy(&blob, pEncoded, sizeof(blob))) return HR_E_INVALIDARG;
    if (!blob.pbData || blob.cbData == 0 || blob.cbData > (ULONG)INT_MAX) return HR_E_INVALIDARG;
    if (!tt_probe_read_range(blob.pbData, blob.cbData, &pst)) return HR_E_INVALIDARG;

    HandleEntry e;
    if (!lookup_handle(hSignatureOrObject, e) || e.kind != HandleKind::Sig)
        return HR_CRYPT_XML_E_HANDLE;

    std::vector<BYTE> obj_snap;
    HRESULT sh = snapshot_guest_bytes(blob.pbData, blob.cbData, obj_snap);
    if (sh != HR_S_OK) return sh;
    CRYPT_XML_BLOB_ host_blob = { blob.dwCharset, blob.cbData, obj_snap.data() };

    const char *enc = nullptr;
    if (!select_xml_encoding(host_blob, enc)) return HR_CRYPT_XML_E_ENCODING;
    int parse_opts = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_HUGE;
    xmlDocPtr odoc = xmlReadMemory((const char *)obj_snap.data(), (int)obj_snap.size(), nullptr, enc, parse_opts);
    if (!odoc || has_dtd_node(odoc)) {
        if (odoc) xmlFreeDoc(odoc);
        return HR_WS_E_INVALID_FORMAT;
    }
    xmlNodePtr root = xmlDocGetRootElement(odoc);
    if (!root || !is_elem(root, nullptr, "Object")) {
        xmlFreeDoc(odoc);
        return HR_CRYPT_XML_E_UNEXPECTED_XML;
    }
    std::string oid = get_prop_str(root, "Id");
    std::string omt = get_prop_str(root, "MimeType");
    std::string oen = get_prop_str(root, "Encoding");
    xmlBufferPtr xbuf = xmlBufferCreate();
    std::string obj_utf8;
    if (xbuf) {
        if (xmlNodeDump(xbuf, odoc, root, 0, 0) > 0)
            obj_utf8.assign((const char *)xmlBufferContent(xbuf), (size_t)xmlBufferLength(xbuf));
        xmlBufferFree(xbuf);
    }
    xmlFreeDoc(odoc);
    if (obj_utf8.empty()) return HR_WS_E_INVALID_FORMAT;

    const CRYPT_XML_OBJECT_ *ret_ptr = nullptr;
    {
        tt::SysvScopedLock dlk(e.doc->mtx);
        if (e.doc->closed || e.sig_idx >= e.doc->sigs.size()) return HR_CRYPT_XML_E_HANDLE;
        SigState &ss = *e.doc->sigs[e.sig_idx];
        auto ob = guest_new_zero<CRYPT_XML_OBJECT_>();
        if (!ob) return HR_E_OUTOFMEMORY;
        ob->cbSize = sizeof(CRYPT_XML_OBJECT_);
        if (!oid.empty() && !(ob->wszId       = e.doc->arena.dup_u8(oid.c_str()))) return HR_E_OUTOFMEMORY;
        if (!omt.empty() && !(ob->wszMimeType = e.doc->arena.dup_u8(omt.c_str()))) return HR_E_OUTOFMEMORY;
        if (!oen.empty() && !(ob->wszEncoding = e.doc->arena.dup_u8(oen.c_str()))) return HR_E_OUTOFMEMORY;
        ob->Encoded.dwCharset = CHARSET_UTF8;
        ob->Encoded.cbData = (ULONG)obj_utf8.size();
        ob->Encoded.pbData = e.doc->arena.dup_bytes(obj_utf8.data(), obj_utf8.size());
        if (!ob->Encoded.pbData) return HR_E_OUTOFMEMORY;
        if (!tt::try_vec_grow(ss.pub_objects, ss.pub_objects.size() + 1u) ||
            !ss.pub_obj_ptrs.reserve(ss.pub_obj_ptrs.size() + 1u))
            return HR_E_OUTOFMEMORY;
        if (!ss.pub_obj_ptrs.empty()) ss.pub->rgpObject = ss.pub_obj_ptrs.data();
        ret_ptr = ob.get();
        ss.pub_obj_ptrs.push_back(ob.get());
        ss.pub_objects.push_back({ std::move(ob), std::move(obj_utf8) });
        ss.pub->cObject = (ULONG)ss.pub_obj_ptrs.size();
        ss.pub->rgpObject = ss.pub_obj_ptrs.data();
    }
    if (ppObject && !tt_poke(ppObject, ret_ptr)) {
        tt::SysvScopedLock dlk(e.doc->mtx);
        if (!e.doc->closed && e.sig_idx < e.doc->sigs.size()) {
            SigState &ss = *e.doc->sigs[e.sig_idx];
            for (size_t i = ss.pub_objects.size(); i > 0; i--) {
                if (ss.pub_objects[i - 1u].pub.get() == ret_ptr) {
                    ss.pub_objects.erase(ss.pub_objects.begin() + (ptrdiff_t)(i - 1u));
                    ss.pub_obj_ptrs.erase_at(i - 1u);
                    ss.pub->cObject = (ULONG)ss.pub_obj_ptrs.size();
                    ss.pub->rgpObject = ss.pub_obj_ptrs.empty() ? nullptr : ss.pub_obj_ptrs.data();
                    break;
                }
            }
        }
        return HR_E_INVALIDARG;
    }
    return HR_S_OK;
}

static WINAPI HRESULT tt_CryptXmlCreateReference(HCRYPTXML_ hCryptXml, DWORD dwFlags, const WCHAR *wszId,
                                                 const WCHAR *wszURI, const WCHAR *wszType,
                                                 const CRYPT_XML_ALGORITHM_ *pDigestMethod, ULONG cTransform,
                                                 const CRYPT_XML_ALGORITHM_ *rgTransform, HCRYPTXML_ *phReference)
{
    (void)dwFlags;
    if (!hCryptXml || !pDigestMethod || !phReference) return HR_E_INVALIDARG;
    if (cTransform > 0 && !rgTransform) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(pDigestMethod, sizeof(*pDigestMethod), &pst) ||
        !tt_probe_write_range(phReference, sizeof(*phReference), &pst)) {
        return HR_E_INVALIDARG;
    }
    if (!tt_poke(phReference, (HCRYPTXML_)nullptr)) return HR_E_INVALIDARG;

    CRYPT_XML_ALGORITHM_ dm{};
    if (!tt_peek_copy(&dm, pDigestMethod, sizeof(dm))) return HR_E_INVALIDARG;
    std::string digest_uri;
    if (!dm.wszAlgorithm || !read_wstr_u8(dm.wszAlgorithm, digest_uri) || !parse_digest_uri(digest_uri))
        return HR_CRYPT_XML_E_ALGORITHM;

    std::string sid, suri, stype;
    if (wszId && !read_wstr_u8(wszId, sid)) return HR_E_INVALIDARG;
    if (wszURI && !read_wstr_u8(wszURI, suri)) return HR_E_INVALIDARG;
    if (wszType && !read_wstr_u8(wszType, stype)) return HR_E_INVALIDARG;

    std::vector<std::string> tf_uris;
    if (cTransform > 0) {
        size_t tf_bytes = 0;
        if (!rgTransform || !tt::checked_mul((size_t)cTransform, sizeof(*rgTransform), &tf_bytes) ||
            !tt_probe_read_range(rgTransform, tf_bytes, &pst))
            return HR_E_INVALIDARG;
        for (ULONG i = 0; i < cTransform; i++) {
            CRYPT_XML_ALGORITHM_ ta{};
            if (!tt_peek_copy(&ta, rgTransform + i, sizeof(ta))) return HR_E_INVALIDARG;
            std::string tu;
            if (!ta.wszAlgorithm || !read_wstr_u8(ta.wszAlgorithm, tu) || tu.empty())
                return HR_CRYPT_XML_E_TRANSFORM;
            if (!tt::try_vec_grow(tf_uris, tf_uris.size() + 1u)) return HR_E_OUTOFMEMORY;
            tf_uris.push_back(std::move(tu));
        }
    }

    HandleEntry e;
    if (!lookup_handle(hCryptXml, e) || e.kind != HandleKind::Sig)
        return HR_CRYPT_XML_E_HANDLE;

    HCRYPTXML_ href = nullptr;
    {
        tt::SysvScopedLock dlk(e.doc->mtx);
        if (e.doc->closed || e.sig_idx >= e.doc->sigs.size())
            return HR_CRYPT_XML_E_HANDLE;
        SigState &ss = *e.doc->sigs[e.sig_idx];
        auto rs = tt::try_make_unique<RefState>();
        if (!rs || !(rs->pub = guest_new_zero<CRYPT_XML_REFERENCE_>())) return HR_E_OUTOFMEMORY;
        rs->pub->cbSize = sizeof(CRYPT_XML_REFERENCE_);
        if (!sid.empty() && !(rs->pub->wszId = e.doc->arena.dup_u8(sid.c_str()))) return HR_E_OUTOFMEMORY;
        if (wszURI) {
            rs->has_uri = true;
            rs->pub->wszUri = e.doc->arena.dup_u8(suri.c_str());
            if (!rs->pub->wszUri) return HR_E_OUTOFMEMORY;
            rs->uri = std::move(suri);
        }
        if (!stype.empty() && !(rs->pub->wszType = e.doc->arena.dup_u8(stype.c_str()))) return HR_E_OUTOFMEMORY;
        rs->pub->DigestMethod.cbSize = sizeof(CRYPT_XML_ALGORITHM_);
        rs->pub->DigestMethod.wszAlgorithm = e.doc->arena.dup_u8(digest_uri.c_str());
        if (!rs->pub->DigestMethod.wszAlgorithm) return HR_E_OUTOFMEMORY;
        rs->digest_uri = std::move(digest_uri);
        if (!tf_uris.empty() &&
            (!tt::try_vec_grow(rs->transforms, tf_uris.size()) || !rs->pub_transforms.reserve(tf_uris.size())))
            return HR_E_OUTOFMEMORY;
        for (auto &tu : tf_uris) {
            CRYPT_XML_ALGORITHM_ pa{};
            pa.cbSize = sizeof(CRYPT_XML_ALGORITHM_);
            pa.wszAlgorithm = e.doc->arena.dup_u8(tu.c_str());
            if (!pa.wszAlgorithm) return HR_E_OUTOFMEMORY;
            rs->pub_transforms.push_back(pa);
            rs->transforms.push_back({ std::move(tu), {} });
        }
        rs->pub->cTransform = (ULONG)rs->pub_transforms.size();
        rs->pub->rgTransform = rs->pub_transforms.empty() ? nullptr : rs->pub_transforms.data();
        rs->status = { sizeof(CRYPT_XML_STATUS_), STATUS_NO_ERROR, STATUS_OPENED_TO_ENCODE };

        if (!tt::try_vec_grow(ss.refs, ss.refs.size() + 1u) ||
            !ss.pub_ref_ptrs.reserve(ss.pub_ref_ptrs.size() + 1u))
            return HR_E_OUTOFMEMORY;
        if (!ss.pub_ref_ptrs.empty()) ss.pub->SignedInfo.rgpReference = ss.pub_ref_ptrs.data();
        size_t ref_idx = ss.refs.size();
        {
            tt::SysvScopedLock hlk(g_handle_lock);
            href = alloc_handle_locked({ HandleKind::Ref, e.doc, e.sig_idx, ref_idx });
        }
        if (!href) return HR_E_OUTOFMEMORY;
        rs->handle = href;
        rs->pub->hReference = href;
        ss.pub_ref_ptrs.push_back(rs->pub.get());
        ss.refs.push_back(std::move(rs));
        ss.pub->SignedInfo.cReference = (ULONG)ss.pub_ref_ptrs.size();
        ss.pub->SignedInfo.rgpReference = ss.pub_ref_ptrs.data();
    }

    if (!tt_poke(phReference, href)) {
        tt::SysvScopedLock dlk(e.doc->mtx);
        tt::SysvScopedLock hlk(g_handle_lock);
        g_handles.erase((uintptr_t)href);
        if (!e.doc->closed && e.sig_idx < e.doc->sigs.size()) {
            SigState &ss = *e.doc->sigs[e.sig_idx];
            for (size_t i = ss.refs.size(); i-- > 0; ) {
                if (ss.refs[i]->handle == href) {
                    ss.refs.erase(ss.refs.begin() + (ptrdiff_t)i);
                    for (size_t j = i; j + 1 < ss.pub_ref_ptrs.size(); ++j)
                        ss.pub_ref_ptrs.data()[j] = ss.pub_ref_ptrs.data()[j + 1];
                    ss.pub_ref_ptrs.pop_back();
                    for (size_t j = i; j < ss.refs.size(); ++j) {
                        auto hit = g_handles.find((uintptr_t)ss.refs[j]->handle);
                        if (hit != g_handles.end()) hit->second.ref_idx = j;
                    }
                    ss.pub->SignedInfo.cReference = (ULONG)ss.pub_ref_ptrs.size();
                    ss.pub->SignedInfo.rgpReference = ss.pub_ref_ptrs.empty() ? nullptr : ss.pub_ref_ptrs.data();
                    break;
                }
            }
        }
        return HR_E_INVALIDARG;
    }
    return HR_S_OK;
}

static WINAPI HRESULT tt_CryptXmlDigestReference(HCRYPTXML_ hReference, DWORD dwFlags,
                                                 CRYPT_XML_DATA_PROVIDER_ *pDataProviderIn)
{
    constexpr DWORD CRYPT_XML_DIGEST_REFERENCE_DATA_TRANSFORMED_ = 0x00000001u;
    if (!hReference || !pDataProviderIn) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(pDataProviderIn, sizeof(*pDataProviderIn), &pst)) return HR_E_INVALIDARG;
    CRYPT_XML_DATA_PROVIDER_ dp{};
    if (!tt_peek_copy(&dp, pDataProviderIn, sizeof(dp))) return HR_E_INVALIDARG;
    if (!dp.pfnRead || !tt_code_callable((const void *)dp.pfnRead)) return HR_E_INVALIDARG;
    if (dp.pfnClose && !tt_code_callable((const void *)dp.pfnClose)) return HR_E_INVALIDARG;

    /* Resolve digest algorithm and drop HandleEntry/std::string before AppCall so SEH unwind leaks nothing */
    const EVP_MD *md = nullptr;
    bool need_xml = false;
    {
        HandleEntry e;
        if (!lookup_handle(hReference, e) || e.kind != HandleKind::Ref)
            return HR_CRYPT_XML_E_HANDLE;
        std::string digest_uri;
        {
            tt::SysvScopedLock dlk(e.doc->mtx);
            if (e.doc->closed || e.sig_idx >= e.doc->sigs.size() || e.ref_idx >= e.doc->sigs[e.sig_idx]->refs.size())
                return HR_CRYPT_XML_E_HANDLE;
            const RefState &rs = *e.doc->sigs[e.sig_idx]->refs[e.ref_idx];
            if (!tt::try_str_reserve(digest_uri, rs.digest_uri.size())) return HR_E_OUTOFMEMORY;
            digest_uri = rs.digest_uri;
            /* Same-document XML references (#... or "") or XML transforms expect XML input unless DATA_TRANSFORMED */
            need_xml = !(dwFlags & CRYPT_XML_DIGEST_REFERENCE_DATA_TRANSFORMED_) &&
                       ((rs.has_uri && (rs.uri.empty() || rs.uri[0] == '#')) || !rs.transforms.empty());
        }
        md = parse_digest_uri(digest_uri);
    }
    if (!md) return HR_CRYPT_XML_E_ALGORITHM;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, md, nullptr) != 1) {
        ERR_clear_error();
        EVP_MD_CTX_free(ctx);
        return HR_CRYPT_XML_E_HASH_FAILED;
    }
    /* Thread-private ctx/acc have no cross-thread waiter: at_end=false avoids free/EVP_MD_CTX_free under TerminateThread while stopped inside realloc/xmlReadMemory/EVP. */
    tt::UnwindUndo ctx_undo(ctx, [](void *p) { EVP_MD_CTX_free((EVP_MD_CTX *)p); });

    struct XmlAcc {
        BYTE *data = nullptr;
        size_t len = 0, cap = 0;
    };
    auto free_acc = [](void *p) {
        auto *a = (XmlAcc *)p;
        if (a) { free(a->data); delete a; }
    };
    XmlAcc *acc = nullptr;
    if (need_xml) {
        acc = new (std::nothrow) XmlAcc{};
        if (!acc) {
            ctx_undo.end();
            EVP_MD_CTX_free(ctx);
            return HR_E_OUTOFMEMORY;
        }
    }
    tt::UnwindUndo acc_undo(acc, free_acc);

    ULONG chunk_sz = dp.cbBufferSize ? std::min<ULONG>(dp.cbBufferSize, 65536u) : 4096u;
    size_t got_off = ((size_t)chunk_sz + 15u) & ~(size_t)15u;
    BYTE *buf = (BYTE *)tt_heap_alloc(got_off + sizeof(ULONG), true);
    if (!buf) {
        acc_undo.end();
        free_acc(acc);
        ctx_undo.end();
        EVP_MD_CTX_free(ctx);
        return HR_E_OUTOFMEMORY;
    }
    tt::UnwindUndo buf_undo(buf, tt_heap_free);
    ULONG *got_p = (ULONG *)(buf + got_off);

    HRESULT read_hr = HR_S_OK;
    for (;;) {
        *got_p = 0;
        { tt::AppCall app; read_hr = dp.pfnRead(dp.pvCallbackState, buf, chunk_sz, got_p); }
        ULONG got = *got_p;
        if (read_hr < 0) break;
        if (got > chunk_sz) { read_hr = HR_E_INVALIDARG; break; }
        if (got > 0) {
            if (acc) {
                size_t need = 0;
                if (!tt::checked_add(acc->len, (size_t)got, &need)) {
                    read_hr = HR_E_OUTOFMEMORY;
                    break;
                }
                if (need > acc->cap) {
                    size_t ncap = acc->cap ? acc->cap : 4096u;
                    while (ncap < need) {
                        if (ncap > SIZE_MAX / 2u) { ncap = need; break; }
                        ncap *= 2u;
                    }
                    BYTE *nb = (BYTE *)realloc(acc->data, ncap);
                    if (!nb) { read_hr = HR_E_OUTOFMEMORY; break; }
                    acc->data = nb;
                    acc->cap = ncap;
                }
                memcpy(acc->data + acc->len, buf, got);
                acc->len = need;
            } else if (EVP_DigestUpdate(ctx, buf, got) != 1) {
                ERR_clear_error();
                read_hr = HR_CRYPT_XML_E_HASH_FAILED;
                break;
            }
        }
        if (read_hr == HR_S_FALSE || got == 0) { read_hr = HR_S_OK; break; }
    }
    buf_undo.end();
    tt_heap_free(buf);
    if (dp.pfnClose) { tt::AppCall app; dp.pfnClose(dp.pvCallbackState); }

    if (read_hr < 0) {
        acc_undo.end();
        free_acc(acc);
        ctx_undo.end();
        EVP_MD_CTX_free(ctx);
        return read_hr;
    }

    if (acc) {
        xmlDocPtr xdoc = nullptr;
        if (acc->len > 0 && acc->len <= (size_t)INT_MAX) {
            xdoc = xmlReadMemory((const char *)acc->data, (int)acc->len, nullptr, nullptr,
                                 XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_HUGE);
        }
        acc_undo.end();
        free_acc(acc);
        acc = nullptr;
        if (!xdoc || has_dtd_node(xdoc)) {
            if (xdoc) xmlFreeDoc(xdoc);
            ctx_undo.end();
            EVP_MD_CTX_free(ctx);
            return HR_WS_E_INVALID_FORMAT;
        }
        std::vector<TransformState> tfs;
        {
            HandleEntry e2;
            if (!lookup_handle(hReference, e2) || e2.kind != HandleKind::Ref) {
                xmlFreeDoc(xdoc);
                ctx_undo.end();
                EVP_MD_CTX_free(ctx);
                return HR_CRYPT_XML_E_HANDLE;
            }
            tt::SysvScopedLock dlk(e2.doc->mtx);
            if (e2.doc->closed || e2.sig_idx >= e2.doc->sigs.size() || e2.ref_idx >= e2.doc->sigs[e2.sig_idx]->refs.size()) {
                xmlFreeDoc(xdoc);
                ctx_undo.end();
                EVP_MD_CTX_free(ctx);
                return HR_CRYPT_XML_E_HANDLE;
            }
            const auto &src_tfs = e2.doc->sigs[e2.sig_idx]->refs[e2.ref_idx]->transforms;
            bool copy_ok = tt::try_vec_grow(tfs, src_tfs.size());
            for (size_t i = 0; copy_ok && i < src_tfs.size(); i++) {
                TransformState ts;
                if (!tt::try_str_reserve(ts.uri, src_tfs[i].uri.size()) ||
                    !tt::try_vec_grow(ts.inc_ns, src_tfs[i].inc_ns.size())) {
                    copy_ok = false;
                    break;
                }
                ts.uri = src_tfs[i].uri;
                for (const auto &ns : src_tfs[i].inc_ns) {
                    std::string ns_copy;
                    if (!tt::try_str_reserve(ns_copy, ns.size())) { copy_ok = false; break; }
                    ns_copy = ns;
                    ts.inc_ns.push_back(std::move(ns_copy));
                }
                if (copy_ok) tfs.push_back(std::move(ts));
            }
            if (!copy_ok) {
                xmlFreeDoc(xdoc);
                ctx_undo.end();
                EVP_MD_CTX_free(ctx);
                return HR_E_OUTOFMEMORY;
            }
        }
        std::vector<BYTE> octets;
        DWORD tf_err = STATUS_NO_ERROR;
        HRESULT tf_hr = apply_reference_transforms(xdoc, nullptr, nullptr, tfs, octets, tf_err);
        xmlFreeDoc(xdoc);
        if (tf_hr < 0) {
            ctx_undo.end();
            EVP_MD_CTX_free(ctx);
            return tf_hr;
        }
        if (!octets.empty() && EVP_DigestUpdate(ctx, octets.data(), octets.size()) != 1) {
            ERR_clear_error();
            ctx_undo.end();
            EVP_MD_CTX_free(ctx);
            return HR_CRYPT_XML_E_HASH_FAILED;
        }
    } else {
        acc_undo.end();
    }

    BYTE digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    bool ok = EVP_DigestFinal_ex(ctx, digest, &dlen) == 1;
    ctx_undo.end();
    EVP_MD_CTX_free(ctx);
    if (!ok) {
        ERR_clear_error();
        return HR_CRYPT_XML_E_HASH_FAILED;
    }

    HandleEntry e;
    if (!lookup_handle(hReference, e) || e.kind != HandleKind::Ref)
        return HR_CRYPT_XML_E_HANDLE;
    tt::SysvScopedLock dlk(e.doc->mtx);
    if (e.doc->closed || e.sig_idx >= e.doc->sigs.size() || e.ref_idx >= e.doc->sigs[e.sig_idx]->refs.size())
        return HR_CRYPT_XML_E_HANDLE;
    RefState &rs = *e.doc->sigs[e.sig_idx]->refs[e.ref_idx];
    if (e.doc->opened_to_encode) {
        if (!tt::try_vec_grow(rs.digest_value, dlen)) return HR_E_OUTOFMEMORY;
        BYTE *dp = e.doc->arena.dup_bytes(digest, dlen);
        if (!dp) return HR_E_OUTOFMEMORY;
        rs.digest_value.assign(digest, digest + dlen);
        rs.pub->DigestValue.cbData = dlen;
        rs.pub->DigestValue.pbData = dp;
        rs.status.dwErrorStatus = STATUS_NO_ERROR;
        rs.status.dwInfoStatus |= STATUS_DIGEST_VALID;
        return HR_S_OK;
    }
    /* Decode mode: compare computed digest against parsed <DigestValue> */
    if (rs.digest_value.size() != dlen || CRYPTO_memcmp(digest, rs.digest_value.data(), dlen) != 0) {
        rs.status.dwErrorStatus = STATUS_ERROR_DIGEST_INVALID;
        return HR_CRYPT_XML_E_INVALID_DIGEST;
    }
    rs.status.dwErrorStatus = STATUS_NO_ERROR;
    rs.status.dwInfoStatus |= STATUS_DIGEST_VALID;
    return HR_S_OK;
}

static WINAPI HRESULT tt_CryptXmlSetHMACSecret(HCRYPTXML_ hSignature, const BYTE *pbSecret, ULONG cbSecret)
{
    if (!hSignature || !pbSecret || cbSecret == 0 || cbSecret > (ULONG)INT_MAX) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(pbSecret, cbSecret, &pst)) return HR_E_INVALIDARG;

    HandleEntry e;
    if (!lookup_handle(hSignature, e) || e.kind != HandleKind::Sig)
        return HR_CRYPT_XML_E_HANDLE;

    SigState::SecretBuf secret;
    if (!secret.alloc(cbSecret)) return HR_E_OUTOFMEMORY;
    for (size_t off = 0; off < cbSecret; ) {
        size_t take = cbSecret - off < 65536u ? cbSecret - off : 65536u;
        if (!tt_peek_copy(secret.p + off, pbSecret + off, take)) {
            secret.reset();
            return HR_E_INVALIDARG;
        }
        off += take;
    }
    bool stored = false;
    {
        tt::SysvScopedLock dlk(e.doc->mtx);
        if (!e.doc->closed && e.sig_idx < e.doc->sigs.size()) {
            SigState &ss = *e.doc->sigs[e.sig_idx];
            ss.hmac_secret = std::move(secret);
            stored = true;
        }
    }
    if (!stored) {
        secret.reset();
        return HR_CRYPT_XML_E_HANDLE;
    }
    return HR_S_OK;
}

static WINAPI HRESULT tt_CryptXmlSign(HCRYPTXML_ hSignature, ULONG_PTR hKey, DWORD dwKeySpec, DWORD dwFlags,
                                      DWORD dwKeyInfoSpec, const void *pvKeyInfoSpec,
                                      const CRYPT_XML_ALGORITHM_ *pSignatureMethod,
                                      const CRYPT_XML_ALGORITHM_ *pCanonicalization)
{
    if (!hSignature || !pSignatureMethod || !pCanonicalization) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(pSignatureMethod, sizeof(*pSignatureMethod), &pst) ||
        !tt_probe_read_range(pCanonicalization, sizeof(*pCanonicalization), &pst)) {
        return HR_E_INVALIDARG;
    }

    CRYPT_XML_ALGORITHM_ sm{}, cm{};
    if (!tt_peek_copy(&sm, pSignatureMethod, sizeof(sm)) ||
        !tt_peek_copy(&cm, pCanonicalization, sizeof(cm))) {
        return HR_E_INVALIDARG;
    }
    std::string sig_uri, c14n_uri;
    if (!sm.wszAlgorithm || !read_wstr_u8(sm.wszAlgorithm, sig_uri)) return HR_E_INVALIDARG;
    if (!cm.wszAlgorithm || !read_wstr_u8(cm.wszAlgorithm, c14n_uri)) return HR_E_INVALIDARG;

    SigAlgSpec sig_alg;
    if (!parse_sig_alg_uri(sig_uri, sig_alg)) return HR_CRYPT_XML_E_ALGORITHM;
    C14nSpec c14n_spec;
    if (!parse_c14n_uri(c14n_uri, c14n_spec)) return HR_CRYPT_XML_E_ALGORITHM;

    std::string keyinfo_xml;
    if (dwKeyInfoSpec == CRYPT_XML_KEYINFO_SPEC_ENCODED_ && pvKeyInfoSpec) {
        if (!tt_probe_read_range(pvKeyInfoSpec, sizeof(CRYPT_XML_BLOB_), &pst)) return HR_E_INVALIDARG;
        CRYPT_XML_BLOB_ kb{};
        if (!tt_peek_copy(&kb, pvKeyInfoSpec, sizeof(kb))) return HR_E_INVALIDARG;
        if (!kb.pbData || kb.cbData == 0 || kb.cbData > (ULONG)INT_MAX) return HR_E_INVALIDARG;
        if (!tt_probe_read_range(kb.pbData, kb.cbData, &pst)) return HR_E_INVALIDARG;
        std::vector<BYTE> ksnap;
        HRESULT kh = snapshot_guest_bytes(kb.pbData, kb.cbData, ksnap);
        if (kh != HR_S_OK) return kh;
        CRYPT_XML_BLOB_ host_kb = { kb.dwCharset, kb.cbData, ksnap.data() };
        const char *kenc = nullptr;
        if (!select_xml_encoding(host_kb, kenc)) return HR_CRYPT_XML_E_ENCODING;
        xmlDocPtr kdoc = xmlReadMemory((const char *)ksnap.data(), (int)ksnap.size(), nullptr, kenc,
                                       XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_HUGE);
        if (!kdoc || has_dtd_node(kdoc)) {
            if (kdoc) xmlFreeDoc(kdoc);
            return HR_WS_E_INVALID_FORMAT;
        }
        xmlNodePtr kroot = xmlDocGetRootElement(kdoc);
        if (!kroot || !is_elem(kroot, nullptr, "KeyInfo")) {
            xmlFreeDoc(kdoc);
            return HR_CRYPT_XML_E_UNEXPECTED_XML;
        }
        xmlBufferPtr kbuf = xmlBufferCreate();
        if (kbuf && xmlNodeDump(kbuf, kdoc, kroot, 0, 0) > 0)
            keyinfo_xml.assign((const char *)xmlBufferContent(kbuf), (size_t)xmlBufferLength(kbuf));
        if (kbuf) xmlBufferFree(kbuf);
        xmlFreeDoc(kdoc);
        if (keyinfo_xml.empty()) return HR_WS_E_INVALID_FORMAT;
    } else if (dwKeyInfoSpec == CRYPT_XML_KEYINFO_SPEC_PARAM_ && pvKeyInfoSpec) {
        if (!tt_probe_read_range(pvKeyInfoSpec, sizeof(CRYPT_XML_KEYINFO_PARAM_), &pst)) return HR_E_INVALIDARG;
        CRYPT_XML_KEYINFO_PARAM_ kp{};
        if (!tt_peek_copy(&kp, pvKeyInfoSpec, sizeof(kp))) return HR_E_INVALIDARG;
        std::string inner;
        if (kp.wszKeyName) {
            std::string kn;
            if (!read_wstr_u8(kp.wszKeyName, kn)) return HR_E_INVALIDARG;
            inner += "<KeyName>" + tt_xml_escape_u8(kn, TT_XML_ESC_ATTR) + "</KeyName>";
        }
        if (kp.cCertificate > 0) {
            size_t certs_bytes = 0;
            if (!kp.rgCertificate || !tt::checked_mul((size_t)kp.cCertificate, sizeof(CRYPT_XML_DATA_BLOB_), &certs_bytes) ||
                !tt_probe_read_range(kp.rgCertificate, certs_bytes, &pst)) {
                return HR_E_INVALIDARG;
            }
            tt::TryBuf x509_tb;
            if (!x509_tb.append("<X509Data>", 10)) return HR_E_OUTOFMEMORY;
            for (ULONG i = 0; i < kp.cCertificate; i++) {
                CRYPT_XML_DATA_BLOB_ cb{};
                if (!tt_peek_copy(&cb, kp.rgCertificate + i, sizeof(cb)) ||
                    !cb.pbData || cb.cbData == 0 ||
                    !tt_probe_read_range(cb.pbData, cb.cbData, &pst)) {
                    return HR_E_INVALIDARG;
                }
                if (!x509_tb.append("<X509Certificate>", 17)) return HR_E_OUTOFMEMORY;
                /* Stream base64 in multiples of 3 bytes (1536 B -> 2048 B b64) keeping frame < 4 KiB. */
                BYTE raw_chunk[1536];
                for (size_t off = 0; off < cb.cbData; ) {
                    size_t take = cb.cbData - off < sizeof(raw_chunk) ? cb.cbData - off : sizeof(raw_chunk);
                    if (!tt_peek_copy(raw_chunk, cb.pbData + off, take)) return HR_E_INVALIDARG;
                    std::string b64 = encode_base64(raw_chunk, take);
                    if (!x509_tb.append(b64.data(), b64.size())) return HR_E_OUTOFMEMORY;
                    off += take;
                }
                if (!x509_tb.append("</X509Certificate>", 18)) return HR_E_OUTOFMEMORY;
            }
            if (!x509_tb.append("</X509Data>", 11)) return HR_E_OUTOFMEMORY;
            inner.append(x509_tb.data(), x509_tb.size());
        }
        if (!inner.empty()) keyinfo_xml = "<KeyInfo>" + inner + "</KeyInfo>";
    }

    HandleEntry e;
    if (!lookup_handle(hSignature, e) || e.kind != HandleKind::Sig)
        return HR_CRYPT_XML_E_HANDLE;

    tt::SysvScopedLock dlk(e.doc->mtx);
    if (e.doc->closed || e.sig_idx >= e.doc->sigs.size())
        return HR_CRYPT_XML_E_HANDLE;
    SigState &ss = *e.doc->sigs[e.sig_idx];

    auto try_app_mem = [](std::string &dst, const char *p, size_t n) noexcept -> bool {
        if (!n) return true;
        size_t need = 0;
        if (!tt::checked_add(dst.size(), n, &need) || !tt::try_str_reserve(dst, need)) return false;
        dst.append(p, n);
        return true;
    };
    auto try_app_lit = [&](std::string &dst, const char *s) noexcept -> bool {
        return try_app_mem(dst, s, strlen(s));
    };
    auto try_app_b64 = [&](std::string &dst, const BYTE *data, size_t len) noexcept -> bool {
        static const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        if (!len) return true;
        size_t out_n = ((len + 2u) / 3u) * 4u, need = 0;
        if (len > (SIZE_MAX / 4u) * 3u || !tt::checked_add(dst.size(), out_n, &need) ||
            !tt::try_str_reserve(dst, need))
            return false;
        for (size_t i = 0; i < len; i += 3) {
            uint32_t v = ((uint32_t)data[i] << 16) |
                         (i + 1 < len ? ((uint32_t)data[i + 1] << 8) : 0u) |
                         (i + 2 < len ? (uint32_t)data[i + 2] : 0u);
            dst.push_back(kB64[(v >> 18) & 63u]);
            dst.push_back(kB64[(v >> 12) & 63u]);
            dst.push_back(i + 1 < len ? kB64[(v >> 6) & 63u] : '=');
            dst.push_back(i + 2 < len ? kB64[v & 63u] : '=');
        }
        return true;
    };
    auto try_build_obj_doc = [&](const std::string &objs, std::string &out_xml) noexcept -> bool {
        out_xml.clear();
        return try_app_lit(out_xml, "<Signature xmlns=\"") &&
               try_app_lit(out_xml, NS_XMLDSIG) &&
               try_app_lit(out_xml, "\">") &&
               try_app_mem(out_xml, objs.data(), objs.size()) &&
               try_app_lit(out_xml, "</Signature>");
    };

    /* Build temporary XML with <Object> elements so internal #id references can be digested if needed;
     * also strip redundant default xmlns="http://www.w3.org/2000/09/xmldsig#" on <Object> children
     * since <Signature> already declares it (matching Windows cryptxml.dll output). */
    std::string obj_concat;
    for (const auto &oe : ss.pub_objects) {
        if (!oe.xml_utf8.empty() && !try_app_mem(obj_concat, oe.xml_utf8.data(), oe.xml_utf8.size()))
            return HR_E_OUTOFMEMORY;
    }
    std::string obj_embed;
    if (!try_app_mem(obj_embed, obj_concat.data(), obj_concat.size())) return HR_E_OUTOFMEMORY;
    if (!obj_concat.empty()) {
        std::string tmp_xml;
        if (!try_build_obj_doc(obj_concat, tmp_xml)) return HR_E_OUTOFMEMORY;
        xmlDocPtr edoc = xmlReadMemory(tmp_xml.data(), (int)tmp_xml.size(), nullptr, "UTF-8",
                                       XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
        if (edoc) {
            xmlNodePtr eroot = xmlDocGetRootElement(edoc);
            if (eroot && eroot->ns) {
                std::string stripped;
                auto retarget_ns = [](auto &&self, xmlNodePtr node, xmlNsPtr old_ns, xmlNsPtr new_ns) -> void {
                    if (node->ns == old_ns) node->ns = new_ns;
                    for (xmlNodePtr ch = node->children; ch; ch = ch->next) self(self, ch, old_ns, new_ns);
                };
                for (xmlNodePtr obj = eroot->children; obj; obj = obj->next) {
                    if (obj->type == XML_ELEMENT_NODE) {
                        for (xmlNsPtr *pns = &obj->nsDef; *pns; ) {
                            xmlNsPtr ns = *pns;
                            if (!ns->prefix && ns->href && strcmp((const char *)ns->href, NS_XMLDSIG) == 0) {
                                *pns = ns->next;
                                ns->next = nullptr;
                                retarget_ns(retarget_ns, obj, ns, eroot->ns);
                                xmlFreeNs(ns);
                            } else {
                                pns = &ns->next;
                            }
                        }
                    }
                    xmlBufferPtr xbuf = xmlBufferCreate();
                    if (xbuf) {
                        if (xmlNodeDump(xbuf, edoc, obj, 0, 0) > 0 &&
                            !try_app_mem(stripped, (const char *)xmlBufferContent(xbuf), (size_t)xmlBufferLength(xbuf))) {
                            xmlBufferFree(xbuf);
                            xmlFreeDoc(edoc);
                            return HR_E_OUTOFMEMORY;
                        }
                        xmlBufferFree(xbuf);
                    }
                }
                if (!stripped.empty()) obj_embed = std::move(stripped);
            }
            xmlFreeDoc(edoc);
        }
    }

    for (auto &rp : ss.refs) {
        if (rp->digest_value.empty() && rp->has_uri && !rp->uri.empty() && rp->uri[0] == '#' && !obj_concat.empty()) {
            std::string tmp_xml;
            if (!try_build_obj_doc(obj_concat, tmp_xml)) return HR_E_OUTOFMEMORY;
            xmlDocPtr tdoc = xmlReadMemory(tmp_xml.data(), (int)tmp_xml.size(), nullptr, "UTF-8",
                                           XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
            if (tdoc) {
                std::vector<xmlNodePtr> matches;
                xmlNodePtr troot = xmlDocGetRootElement(tdoc);
                std::string id_target;
                if (!tt::try_str_reserve(id_target, rp->uri.size() - 1u)) {
                    xmlFreeDoc(tdoc);
                    return HR_E_OUTOFMEMORY;
                }
                id_target.assign(rp->uri.data() + 1, rp->uri.size() - 1u);
                find_id_nodes(troot, id_target, matches);
                if (matches.size() == 1) {
                    std::vector<BYTE> octets;
                    DWORD tf_err = STATUS_NO_ERROR;
                    HRESULT tf_hr = apply_reference_transforms(tdoc, matches[0], troot, rp->transforms, octets, tf_err);
                    if (tf_hr < 0) {
                        xmlFreeDoc(tdoc);
                        return tf_hr;
                    }
                    const EVP_MD *md = parse_digest_uri(rp->digest_uri);
                    if (md && compute_digest(md, octets.empty() ? nullptr : octets.data(), octets.size(), rp->digest_value)) {
                        BYTE *dp = e.doc->arena.dup_bytes(rp->digest_value.data(), rp->digest_value.size());
                        if (!dp) {
                            xmlFreeDoc(tdoc);
                            return HR_E_OUTOFMEMORY;
                        }
                        rp->pub->DigestValue.cbData = (ULONG)rp->digest_value.size();
                        rp->pub->DigestValue.pbData = dp;
                    }
                }
                xmlFreeDoc(tdoc);
            }
        }
        if (rp->digest_value.empty()) return HR_CRYPT_XML_E_UNRESOLVED_REF;
    }

    /* Build <SignedInfo> XML inside <Signature xmlns="..."> and canonicalize it */
    std::string si_xml;
    bool ok = try_app_lit(si_xml, "<SignedInfo><CanonicalizationMethod Algorithm=\"") &&
              tt_xml_escape_append_u8(si_xml, c14n_uri, TT_XML_ESC_ATTR) &&
              try_app_lit(si_xml, "\"/><SignatureMethod Algorithm=\"") &&
              tt_xml_escape_append_u8(si_xml, sig_uri, TT_XML_ESC_ATTR) &&
              try_app_lit(si_xml, "\"/>");
    for (const auto &rp : ss.refs) {
        if (!ok) break;
        ok = try_app_lit(si_xml, "<Reference");
        if (ok && rp->pub->wszId) {
            std::string id8;
            if (read_wstr_u8(rp->pub->wszId, id8))
                ok = try_app_lit(si_xml, " Id=\"") && tt_xml_escape_append_u8(si_xml, id8, TT_XML_ESC_ATTR) && try_app_lit(si_xml, "\"");
        }
        if (ok && rp->has_uri)
            ok = try_app_lit(si_xml, " URI=\"") && tt_xml_escape_append_u8(si_xml, rp->uri, TT_XML_ESC_ATTR) && try_app_lit(si_xml, "\"");
        if (ok && rp->pub->wszType) {
            std::string ty8;
            if (read_wstr_u8(rp->pub->wszType, ty8))
                ok = try_app_lit(si_xml, " Type=\"") && tt_xml_escape_append_u8(si_xml, ty8, TT_XML_ESC_ATTR) && try_app_lit(si_xml, "\"");
        }
        if (ok) ok = try_app_lit(si_xml, ">");
        if (ok && !rp->transforms.empty()) {
            ok = try_app_lit(si_xml, "<Transforms>");
            for (const auto &tf : rp->transforms) {
                if (!ok) break;
                ok = try_app_lit(si_xml, "<Transform Algorithm=\"") &&
                     tt_xml_escape_append_u8(si_xml, tf.uri, TT_XML_ESC_ATTR) &&
                     try_app_lit(si_xml, "\"/>");
            }
            if (ok) ok = try_app_lit(si_xml, "</Transforms>");
        }
        if (ok)
            ok = try_app_lit(si_xml, "<DigestMethod Algorithm=\"") &&
                 tt_xml_escape_append_u8(si_xml, rp->digest_uri, TT_XML_ESC_ATTR) &&
                 try_app_lit(si_xml, "\"/><DigestValue>") &&
                 try_app_b64(si_xml, rp->digest_value.data(), rp->digest_value.size()) &&
                 try_app_lit(si_xml, "</DigestValue></Reference>");
    }
    if (ok) ok = try_app_lit(si_xml, "</SignedInfo>");

    std::string sig_open;
    if (ok) {
        ok = try_app_lit(sig_open, "<Signature xmlns=\"") &&
             try_app_lit(sig_open, NS_XMLDSIG) &&
             try_app_lit(sig_open, "\"");
        if (ok && !ss.sig_id_utf8.empty())
            ok = try_app_lit(sig_open, " Id=\"") && tt_xml_escape_append_u8(sig_open, ss.sig_id_utf8, TT_XML_ESC_ATTR) && try_app_lit(sig_open, "\"");
        if (ok) ok = try_app_lit(sig_open, ">");
    }
    std::string pre_xml;
    if (ok) {
        ok = try_app_mem(pre_xml, sig_open.data(), sig_open.size()) &&
             try_app_mem(pre_xml, si_xml.data(), si_xml.size()) &&
             try_app_lit(pre_xml, "</Signature>");
    }
    if (!ok) return HR_E_OUTOFMEMORY;
    xmlDocPtr pdoc = xmlReadMemory(pre_xml.data(), (int)pre_xml.size(), nullptr, "UTF-8",
                                   XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
    if (!pdoc) return HR_WS_E_INVALID_FORMAT;
    xmlNodePtr proot = xmlDocGetRootElement(pdoc);
    xmlNodePtr psi = first_child_elem(proot, NS_XMLDSIG, "SignedInfo");
    std::vector<BYTE> c14n_si;
    bool c14n_ok = psi && canonicalize_xml(pdoc, psi, nullptr, c14n_spec, {}, c14n_si) && !c14n_si.empty();
    xmlFreeDoc(pdoc);
    if (!c14n_ok) return HR_CRYPT_XML_E_HASH_FAILED;

    /* Sign canonicalized <SignedInfo> */
    std::vector<BYTE> sig_bytes;
    std::string auto_kv_xml;
    if (sig_alg.family == SigFamily::HMAC) {
        if (!ss.hmac_secret.size()) return HR_NTE_NO_KEY;
        BYTE mac[EVP_MAX_MD_SIZE];
        unsigned int mlen = 0;
        if (!HMAC(sig_alg.md, ss.hmac_secret.data(), (int)ss.hmac_secret.size(),
                  c14n_si.data(), c14n_si.size(), mac, &mlen)) {
            ERR_clear_error();
            explicit_bzero(mac, sizeof(mac));
            return HR_CRYPT_XML_E_HASH_FAILED;
        }
        if (!tt::try_vec_grow(sig_bytes, mlen)) {
            explicit_bzero(mac, sizeof(mac));
            return HR_E_OUTOFMEMORY;
        }
        sig_bytes.assign(mac, mac + mlen);
        explicit_bzero(mac, sizeof(mac));
    } else {
        if (!hKey) return HR_NTE_NO_KEY;
        std::string *kv_out = (keyinfo_xml.empty() && (dwFlags & CRYPT_XML_SIGN_ADD_KEYVALUE_)) ? &auto_kv_xml : nullptr;
        if (!sign_with_ncrypt_or_capi(hKey, dwKeySpec, sig_alg, c14n_si.data(), c14n_si.size(), sig_bytes, kv_out))
            return HR_NTE_BAD_KEY;
        if (keyinfo_xml.empty() && !auto_kv_xml.empty()) {
            if (!try_app_lit(keyinfo_xml, "<KeyInfo>") ||
                !try_app_mem(keyinfo_xml, auto_kv_xml.data(), auto_kv_xml.size()) ||
                !try_app_lit(keyinfo_xml, "</KeyInfo>"))
                return HR_E_OUTOFMEMORY;
        }
    }

    std::string full_xml;
    if (!try_app_mem(full_xml, sig_open.data(), sig_open.size()) ||
        !try_app_mem(full_xml, si_xml.data(), si_xml.size()) ||
        !try_app_lit(full_xml, "<SignatureValue>") ||
        !try_app_b64(full_xml, sig_bytes.data(), sig_bytes.size()) ||
        !try_app_lit(full_xml, "</SignatureValue>") ||
        !try_app_mem(full_xml, keyinfo_xml.data(), keyinfo_xml.size()) ||
        !try_app_mem(full_xml, obj_embed.data(), obj_embed.size()) ||
        !try_app_lit(full_xml, "</Signature>"))
        return HR_E_OUTOFMEMORY;

    const WCHAR *c14n_w = e.doc->arena.dup_u8(c14n_uri.c_str());
    const WCHAR *sig_w  = e.doc->arena.dup_u8(sig_uri.c_str());
    BYTE *sig_pb = sig_bytes.empty() ? nullptr : e.doc->arena.dup_bytes(sig_bytes.data(), sig_bytes.size());
    if (!c14n_w || !sig_w || (!sig_bytes.empty() && !sig_pb)) return HR_E_OUTOFMEMORY;

    ss.c14n_uri = std::move(c14n_uri);
    ss.sig_alg_uri = std::move(sig_uri);
    ss.sig_value = std::move(sig_bytes);
    ss.encoded_xml_utf8 = std::move(full_xml);
    ss.pub->SignedInfo.Canonicalization.cbSize = sizeof(CRYPT_XML_ALGORITHM_);
    ss.pub->SignedInfo.Canonicalization.wszAlgorithm = c14n_w;
    ss.pub->SignedInfo.SignatureMethod.cbSize = sizeof(CRYPT_XML_ALGORITHM_);
    ss.pub->SignedInfo.SignatureMethod.wszAlgorithm = sig_w;
    ss.pub->SignatureValue.cbData = (ULONG)ss.sig_value.size();
    ss.pub->SignatureValue.pbData = sig_pb;
    ss.status.dwErrorStatus = STATUS_NO_ERROR;
    ss.status.dwInfoStatus |= STATUS_SIGNATURE_VALID | STATUS_DIGEST_VALID;
    return HR_S_OK;
}

static WINAPI HRESULT tt_CryptXmlEncode(HCRYPTXML_ hCryptXml, CRYPT_XML_CHARSET_ dwCharset,
                                        const CRYPT_XML_PROPERTY_ *rgProperty, ULONG cProperty,
                                        void *pvCallbackState, PFN_CRYPT_XML_WRITE_CALLBACK_ pfnWrite)
{
    if (!hCryptXml || !pfnWrite || !tt_code_callable((const void *)pfnWrite)) return HR_E_INVALIDARG;
    if (cProperty > 0 && !rgProperty) return HR_E_INVALIDARG;
    NTSTATUS pst = 0;
    if (cProperty > 0) {
        size_t prop_bytes = 0;
        if (!tt::checked_mul((size_t)cProperty, sizeof(*rgProperty), &prop_bytes) ||
            !tt_probe_read_range(rgProperty, prop_bytes, &pst))
            return HR_E_INVALIDARG;
        for (ULONG i = 0; i < cProperty; i++) {
            CRYPT_XML_PROPERTY_ p{};
            if (!tt_peek_copy(&p, rgProperty + i, sizeof(p))) return HR_E_INVALIDARG;
            if (p.cbValue > 0 && (!p.pvValue || !tt_probe_read_range(p.pvValue, p.cbValue, &pst)))
                return HR_E_INVALIDARG;
        }
    }

    BYTE *out_buf = nullptr;
    ULONG out_len = 0;
    {
        HandleEntry e;
        if (!lookup_handle(hCryptXml, e)) return HR_CRYPT_XML_E_HANDLE;

        std::string xml_utf8;
        bool decl = false;
        CRYPT_XML_CHARSET_ cs = dwCharset;
        {
            auto try_app_mem = [](std::string &dst, const char *p, size_t n) noexcept -> bool {
                if (!n) return true;
                size_t need = 0;
                if (!tt::checked_add(dst.size(), n, &need) || !tt::try_str_reserve(dst, need)) return false;
                dst.append(p, n);
                return true;
            };
            auto try_app_lit = [&](std::string &dst, const char *s) noexcept -> bool {
                return try_app_mem(dst, s, strlen(s));
            };
            auto try_app_b64 = [&](std::string &dst, const BYTE *data, size_t len) noexcept -> bool {
                static const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                if (!len) return true;
                size_t out_n = ((len + 2u) / 3u) * 4u, need = 0;
                if (len > (SIZE_MAX / 4u) * 3u || !tt::checked_add(dst.size(), out_n, &need) ||
                    !tt::try_str_reserve(dst, need))
                    return false;
                for (size_t i = 0; i < len; i += 3) {
                    uint32_t v = ((uint32_t)data[i] << 16) |
                                 (i + 1 < len ? ((uint32_t)data[i + 1] << 8) : 0u) |
                                 (i + 2 < len ? (uint32_t)data[i + 2] : 0u);
                    dst.push_back(kB64[(v >> 18) & 63u]);
                    dst.push_back(kB64[(v >> 12) & 63u]);
                    dst.push_back(i + 1 < len ? kB64[(v >> 6) & 63u] : '=');
                    dst.push_back(i + 2 < len ? kB64[v & 63u] : '=');
                }
                return true;
            };
            tt::SysvScopedLock dlk(e.doc->mtx);
            decl = e.doc->emit_doc_decl;
            if (cs == CHARSET_AUTO) cs = e.doc->output_charset != CHARSET_AUTO ? e.doc->output_charset : CHARSET_UTF8;
            if (e.kind == HandleKind::Sig && e.sig_idx < e.doc->sigs.size()) {
                SigState &ss = *e.doc->sigs[e.sig_idx];
                if (!ss.encoded_xml_utf8.empty()) {
                    if (!try_app_mem(xml_utf8, ss.encoded_xml_utf8.data(), ss.encoded_xml_utf8.size()))
                        return HR_E_OUTOFMEMORY;
                } else if (e.doc->opened_to_encode) {
                    /* Win11 CryptXmlEncode serializes an unsigned OpenToEncode signature handle cleanly. */
                    bool ok = try_app_lit(xml_utf8, "<Signature xmlns=\"") &&
                              try_app_lit(xml_utf8, NS_XMLDSIG) &&
                              try_app_lit(xml_utf8, "\"");
                    if (ok && !ss.sig_id_utf8.empty())
                        ok = try_app_lit(xml_utf8, " Id=\"") && tt_xml_escape_append_u8(xml_utf8, ss.sig_id_utf8, TT_XML_ESC_ATTR) && try_app_lit(xml_utf8, "\"");
                    if (ok) ok = try_app_lit(xml_utf8, "><SignedInfo>");
                    if (ok && !ss.c14n_uri.empty())
                        ok = try_app_lit(xml_utf8, "<CanonicalizationMethod Algorithm=\"") &&
                             tt_xml_escape_append_u8(xml_utf8, ss.c14n_uri, TT_XML_ESC_ATTR) &&
                             try_app_lit(xml_utf8, "\"/>");
                    if (ok && !ss.sig_alg_uri.empty())
                        ok = try_app_lit(xml_utf8, "<SignatureMethod Algorithm=\"") &&
                             tt_xml_escape_append_u8(xml_utf8, ss.sig_alg_uri, TT_XML_ESC_ATTR) &&
                             try_app_lit(xml_utf8, "\"/>");
                    for (const auto &rp : ss.refs) {
                        if (!ok) break;
                        ok = try_app_lit(xml_utf8, "<Reference");
                        if (ok && rp->pub->wszId) {
                            std::string id8;
                            if (read_wstr_u8(rp->pub->wszId, id8))
                                ok = try_app_lit(xml_utf8, " Id=\"") && tt_xml_escape_append_u8(xml_utf8, id8, TT_XML_ESC_ATTR) && try_app_lit(xml_utf8, "\"");
                        }
                        if (ok && rp->has_uri)
                            ok = try_app_lit(xml_utf8, " URI=\"") && tt_xml_escape_append_u8(xml_utf8, rp->uri, TT_XML_ESC_ATTR) && try_app_lit(xml_utf8, "\"");
                        if (ok && rp->pub->wszType) {
                            std::string ty8;
                            if (read_wstr_u8(rp->pub->wszType, ty8))
                                ok = try_app_lit(xml_utf8, " Type=\"") && tt_xml_escape_append_u8(xml_utf8, ty8, TT_XML_ESC_ATTR) && try_app_lit(xml_utf8, "\"");
                        }
                        if (ok) ok = try_app_lit(xml_utf8, ">");
                        if (ok && !rp->transforms.empty()) {
                            ok = try_app_lit(xml_utf8, "<Transforms>");
                            for (const auto &tf : rp->transforms) {
                                if (!ok) break;
                                ok = try_app_lit(xml_utf8, "<Transform Algorithm=\"") &&
                                     tt_xml_escape_append_u8(xml_utf8, tf.uri, TT_XML_ESC_ATTR) &&
                                     try_app_lit(xml_utf8, "\"/>");
                            }
                            if (ok) ok = try_app_lit(xml_utf8, "</Transforms>");
                        }
                        if (ok)
                            ok = try_app_lit(xml_utf8, "<DigestMethod Algorithm=\"") &&
                                 tt_xml_escape_append_u8(xml_utf8, rp->digest_uri, TT_XML_ESC_ATTR) &&
                                 try_app_lit(xml_utf8, "\"/>");
                        if (ok && !rp->digest_value.empty())
                            ok = try_app_lit(xml_utf8, "<DigestValue>") &&
                                 try_app_b64(xml_utf8, rp->digest_value.data(), rp->digest_value.size()) &&
                                 try_app_lit(xml_utf8, "</DigestValue>");
                        if (ok) ok = try_app_lit(xml_utf8, "</Reference>");
                    }
                    if (ok) ok = try_app_lit(xml_utf8, "</SignedInfo>");
                    for (const auto &oe : ss.pub_objects) {
                        if (!ok) break;
                        if (!oe.xml_utf8.empty()) ok = try_app_mem(xml_utf8, oe.xml_utf8.data(), oe.xml_utf8.size());
                    }
                    if (ok) ok = try_app_lit(xml_utf8, "</Signature>");
                    if (!ok) return HR_E_OUTOFMEMORY;
                } else if (e.doc->doc && ss.sig_node) {
                    xmlBufferPtr xbuf = xmlBufferCreate();
                    if (xbuf) {
                        if (xmlNodeDump(xbuf, e.doc->doc, ss.sig_node, 0, 0) > 0) {
                            size_t blen = (size_t)xmlBufferLength(xbuf);
                            if (!tt::try_str_reserve(xml_utf8, blen)) {
                                xmlBufferFree(xbuf);
                                return HR_E_OUTOFMEMORY;
                            }
                            xml_utf8.assign((const char *)xmlBufferContent(xbuf), blen);
                        }
                        xmlBufferFree(xbuf);
                    }
                }
            } else if (e.kind == HandleKind::Doc && e.doc->doc) {
                xmlChar *mem = nullptr;
                int len = 0;
                xmlDocDumpFormatMemoryEnc(e.doc->doc, &mem, &len, "UTF-8", 0);
                if (mem && len > 0) {
                    if (!tt::try_str_reserve(xml_utf8, (size_t)len)) {
                        xmlFree(mem);
                        return HR_E_OUTOFMEMORY;
                    }
                    xml_utf8.assign((const char *)mem, (size_t)len);
                }
                if (mem) xmlFree(mem);
            }
        }

        if (xml_utf8.empty()) return HR_CRYPT_XML_E_HANDLE;
        if (decl && xml_utf8.compare(0, 5, "<?xml") != 0) {
            const char *enc_attr = (cs == CHARSET_UTF16LE || cs == CHARSET_UTF16BE) ? "UTF-16" : "UTF-8";
            xml_utf8 = std::string("<?xml version=\"1.0\" encoding=\"") + enc_attr + "\"?>" + xml_utf8;
        }

        std::vector<BYTE> out;
        if (cs == CHARSET_UTF8 || cs == CHARSET_AUTO) {
            out.assign(xml_utf8.begin(), xml_utf8.end());
        } else if (cs == CHARSET_UTF16LE || cs == CHARSET_UTF16BE) {
            std::u16string u16 = tt_utf8_to_u16(xml_utf8);
            out.reserve(u16.size() * 2);
            for (char16_t w : u16) {
                if (cs == CHARSET_UTF16LE) {
                    out.push_back((BYTE)(w & 0xFFu));
                    out.push_back((BYTE)(w >> 8));
                } else {
                    out.push_back((BYTE)(w >> 8));
                    out.push_back((BYTE)(w & 0xFFu));
                }
            }
        } else {
            return HR_CRYPT_XML_E_ENCODING;
        }
        out_len = (ULONG)out.size();
        out_buf = (BYTE *)tt_heap_alloc(out_len ? out_len : 1, true);
        if (!out_buf) return HR_E_OUTOFMEMORY;
        if (out_len) memcpy(out_buf, out.data(), out_len);
    }

    /* Invoke guest write callback with NO locks and NO C++ containers live on the stack */
    tt::UnwindUndo out_undo(out_buf, tt_heap_free);
    HRESULT hr;
    { tt::AppCall app; hr = pfnWrite(pvCallbackState, out_buf, out_len); }
    out_undo.end();
    tt_heap_free(out_buf);
    return hr;
}

TT_EXPORTS("cryptxml", cryptxml,
    TT_X(CryptXmlAddObject),
    TT_X(CryptXmlClose),
    TT_X(CryptXmlCreateReference),
    TT_X(CryptXmlDigestReference),
    TT_X(CryptXmlEncode),
    TT_X(CryptXmlEnumAlgorithmInfo),
    TT_X(CryptXmlFindAlgorithmInfo),
    TT_X(CryptXmlGetAlgorithmInfo),
    TT_X(CryptXmlGetDocContext),
    TT_X(CryptXmlGetReference),
    TT_X(CryptXmlGetSignature),
    TT_X(CryptXmlGetStatus),
    TT_X(CryptXmlGetTransforms),
    TT_X(CryptXmlImportPublicKey),
    TT_X(CryptXmlOpenToDecode),
    TT_X(CryptXmlOpenToEncode),
    TT_X(CryptXmlSetHMACSecret),
    TT_X(CryptXmlSign),
    TT_X(CryptXmlVerifySignature))
