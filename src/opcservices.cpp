/*
 * opcservices.dll: Windows Open Packaging Conventions (MSOPC) COM API.
 *
 * Implements CLSID_OpcFactory (IOpcFactory), IOpcUri / IOpcPartUri (RFC 3986 + ECMA-376 A.3
 * normalization and relationship/relative URI resolution), IOpcPackage / IOpcPartSet / IOpcPart /
 * IOpcRelationshipSet / IOpcRelationship + generation-checked enumerators, file streams, and
 * zlib-backed ZIP32 package serialization/deserialization ([Content_Types].xml + *.rels).
 */
#include "titania.h"
#define TT_CACHED_FN(dll, name) ({ \
    static void *slot_ = nullptr; \
    tt_cached_builtin(&slot_, "" dll, "" name); \
})
#include "com.h"
#include "istream.h"
#include "util/ascii.h"
#include "util/base64.h"
#include "util/box_vec.h"
#include "util/com_alloc.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/crc32.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/host_io.h"
#include "util/io_threads.h"
#include "util/istream_read.h"
#include "util/live_com.h"
#include "util/oleaut_decl.h"
#include "util/str_conv.h"
#include "util/stream_copy.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/xml_esc.h"
#include "util/sysv_lock.h"
#include <zlib.h>
#include <algorithm>
#include <atomic>
#include <new>
#include <pthread.h>
#include <string>
#include <vector>

extern WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);

/* Named namespace for all COM interfaces that may be invoked on guest objects (GCC IPA). */
namespace tt_opc {

using BSTR_ = WCHAR *;
template <class T> __attribute__((always_inline)) static inline bool probe_out(T **p) { return tt::com_clear(p); }
template <class T> __attribute__((always_inline)) static inline bool probe_out_ptr(T **p) { return tt::com_clear(p); }
template <class T> __attribute__((always_inline)) static inline bool opc_poke_ptr(T **dst, T *v)
{
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), const_cast<void *>(static_cast<const void *>(v)));
}
template <class T> __attribute__((always_inline)) static inline bool opc_poke_u32(T *dst, T v)
{
    static_assert(sizeof(T) == sizeof(uint32_t));
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), static_cast<uint32_t>(v));
}
__attribute__((always_inline)) static inline bool opc_poke_u64(void *dst, uint64_t v)
{
    uintptr_t a = (uintptr_t)dst;
    return a != 0u && a + sizeof(uint64_t) - 1u >= a && tt_probe_poke_u64(dst, v);
}

TT_GUID(CLSID_OpcFactory,                0x6B2D6BA0, 0x9F3E, 0x4F27, 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E);
TT_GUID(IID_IUri,                        0xA39EE748, 0x6A27, 0x4817, 0xA6, 0xF2, 0x13, 0x91, 0x4B, 0xEF, 0x58, 0x90);
TT_GUID(IID_IOpcFactory,                 0x6D0B4446, 0xCD73, 0x4AB3, 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54);
TT_GUID(IID_IOpcUri,                     0xBC9C1B9B, 0xD62C, 0x49EB, 0xAE, 0xF0, 0x3B, 0x4E, 0x0B, 0x28, 0xEB, 0xED);
TT_GUID(IID_IOpcPartUri,                 0x7D3BABE7, 0x88B2, 0x46BA, 0x85, 0xCB, 0x42, 0x03, 0xCB, 0x01, 0x6C, 0x87);
TT_GUID(IID_IOpcPackage,                 0x42195949, 0x3B79, 0x4FC8, 0x89, 0xC6, 0xFC, 0x7F, 0xB9, 0x79, 0xEE, 0x70);
TT_GUID(IID_IOpcPart,                    0x42195949, 0x3B79, 0x4FC8, 0x89, 0xC6, 0xFC, 0x7F, 0xB9, 0x79, 0xEE, 0x71);
TT_GUID(IID_IOpcRelationship,            0x42195949, 0x3B79, 0x4FC8, 0x89, 0xC6, 0xFC, 0x7F, 0xB9, 0x79, 0xEE, 0x72);
TT_GUID(IID_IOpcPartSet,                 0x42195949, 0x3B79, 0x4FC8, 0x89, 0xC6, 0xFC, 0x7F, 0xB9, 0x79, 0xEE, 0x73);
TT_GUID(IID_IOpcRelationshipSet,         0x42195949, 0x3B79, 0x4FC8, 0x89, 0xC6, 0xFC, 0x7F, 0xB9, 0x79, 0xEE, 0x74);
TT_GUID(IID_IOpcPartEnumerator,          0x42195949, 0x3B79, 0x4FC8, 0x89, 0xC6, 0xFC, 0x7F, 0xB9, 0x79, 0xEE, 0x75);
TT_GUID(IID_IOpcRelationshipEnumerator,  0x42195949, 0x3B79, 0x4FC8, 0x89, 0xC6, 0xFC, 0x7F, 0xB9, 0x79, 0xEE, 0x76);
TT_GUID(IID_IOpcDigitalSignatureEnumerator, 0x967B6882, 0x0BA3, 0x4358, 0xB9, 0xE7, 0xB6, 0x4C, 0x75, 0x06, 0x3C, 0x5E);
TT_GUID(IID_IOpcDigitalSignatureManager,    0xD5E62A0B, 0x696D, 0x462F, 0x94, 0xDF, 0x72, 0xE3, 0x3C, 0xEF, 0x26, 0x59);
TT_GUID(IID_IOpcDigitalSignature,           0x52AB21DD, 0x1CD0, 0x4949, 0xBC, 0x80, 0x0C, 0x12, 0x32, 0xD0, 0x0C, 0xB4);
TT_GUID(IID_IOpcSigningOptions,             0x50D2D6A5, 0x7AEB, 0x46C0, 0xB2, 0x41, 0x43, 0xAB, 0x0E, 0x9B, 0x40, 0x7E);

static constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_       = (HRESULT)0x80040111;
static constexpr HRESULT STG_E_INVALIDFUNCTION_           = (HRESULT)0x80030001;
static constexpr HRESULT OPC_E_NONCONFORMING_URI_         = (HRESULT)0x80510001;
static constexpr HRESULT OPC_E_RELATIONSHIP_URI_REQUIRED_ = (HRESULT)0x80510003;
static constexpr HRESULT OPC_E_DUPLICATE_PART_            = (HRESULT)0x8051000B;
static constexpr HRESULT OPC_E_INVALID_REL_TARGET_        = (HRESULT)0x80510012;
static constexpr HRESULT OPC_E_DUPLICATE_RELATIONSHIP_    = (HRESULT)0x80510013;
static constexpr HRESULT OPC_E_NO_SUCH_PART_              = (HRESULT)0x80510018;
static constexpr HRESULT OPC_E_MISSING_CONTENT_TYPES_     = (HRESULT)0x80510019;
static constexpr HRESULT OPC_E_NO_SUCH_RELATIONSHIP_      = (HRESULT)0x80510048;
static constexpr HRESULT OPC_E_ENUM_COLLECTION_CHANGED_   = (HRESULT)0x80510050;
static constexpr HRESULT OPC_E_ENUM_CANNOT_MOVE_NEXT_     = (HRESULT)0x80510051;
static constexpr HRESULT OPC_E_ENUM_CANNOT_MOVE_PREVIOUS_ = (HRESULT)0x80510052;
static constexpr HRESULT OPC_E_ENUM_INVALID_POSITION_     = (HRESULT)0x80510053;
static constexpr HRESULT OPC_E_DS_SIGNATURE_METHOD_NOT_SET_       = (HRESULT)0x80510046;
static constexpr HRESULT OPC_E_DS_DEFAULT_DIGEST_METHOD_NOT_SET_  = (HRESULT)0x80510047;
static constexpr HRESULT OPC_E_DS_SIGNATURE_ORIGIN_EXISTS_        = (HRESULT)0x80510054;
static constexpr HRESULT OPC_E_DS_UNSIGNED_PACKAGE_               = (HRESULT)0x80510055;
static constexpr HRESULT OPC_E_ZIP_CORRUPTED_ARCHIVE_     = (HRESULT)0x80511002;
static constexpr HRESULT OPC_E_ZIP_COMPRESSION_FAILED_    = (HRESULT)0x80511003;
static constexpr HRESULT OPC_E_ZIP_MISSING_EOCD_          = (HRESULT)0x80511005;

enum : DWORD {
    OPC_STREAM_IO_READ_  = 1,
    OPC_STREAM_IO_WRITE_ = 2,
};

enum : DWORD {
    OPC_READ_DEFAULT_     = 0x00000000u,
    OPC_VALIDATE_ON_LOAD_ = 0x00000001u,
    OPC_CACHE_ON_ACCESS_  = 0x00000002u,
};

enum : int32_t {
    OPC_COMPRESSION_NONE_      = -1,
    OPC_COMPRESSION_NORMAL_    = 0,
    OPC_COMPRESSION_MAXIMUM_   = 1,
    OPC_COMPRESSION_FAST_      = 2,
    OPC_COMPRESSION_SUPERFAST_ = 3,
};

enum : DWORD {
    OPC_URI_TARGET_MODE_INTERNAL_ = 0,
    OPC_URI_TARGET_MODE_EXTERNAL_ = 1,
};

static constexpr DWORD URI_CREATE_ALLOW_RELATIVE_ = 0x00000001u;
static constexpr DWORD URI_PROPERTY_SCHEME_NAME_  = 12u;

struct IOpcPartUri;
struct IOpcUri;
struct IOpcPart;
struct IOpcPartSet;
struct IOpcPartEnumerator;
struct IOpcRelationship;
struct IOpcRelationshipSet;
struct IOpcRelationshipEnumerator;
struct IOpcPackage;

struct IUri : tt::IUnknown {
    virtual HRESULT WINAPI GetPropertyBSTR(DWORD uriProp, BSTR_ *pbstrProperty, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetPropertyLength(DWORD uriProp, DWORD *pcchProperty, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetPropertyDWORD(DWORD uriProp, DWORD *pdwProperty, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI HasProperty(DWORD uriProp, BOOL *pfHasProperty) = 0;
    virtual HRESULT WINAPI GetAbsoluteUri(BSTR_ *pbstrAbsoluteUri) = 0;
    virtual HRESULT WINAPI GetAuthority(BSTR_ *pbstrAuthority) = 0;
    virtual HRESULT WINAPI GetDisplayUri(BSTR_ *pbstrDisplayString) = 0;
    virtual HRESULT WINAPI GetDomain(BSTR_ *pbstrDomain) = 0;
    virtual HRESULT WINAPI GetExtension(BSTR_ *pbstrExtension) = 0;
    virtual HRESULT WINAPI GetFragment(BSTR_ *pbstrFragment) = 0;
    virtual HRESULT WINAPI GetHost(BSTR_ *pbstrHost) = 0;
    virtual HRESULT WINAPI GetPassword(BSTR_ *pbstrPassword) = 0;
    virtual HRESULT WINAPI GetPath(BSTR_ *pbstrPath) = 0;
    virtual HRESULT WINAPI GetPathAndQuery(BSTR_ *pbstrPathAndQuery) = 0;
    virtual HRESULT WINAPI GetQuery(BSTR_ *pbstrQuery) = 0;
    virtual HRESULT WINAPI GetRawUri(BSTR_ *pbstrRawUri) = 0;
    virtual HRESULT WINAPI GetSchemeName(BSTR_ *pbstrSchemeName) = 0;
    virtual HRESULT WINAPI GetUserInfo(BSTR_ *pbstrUserInfo) = 0;
    virtual HRESULT WINAPI GetUserName(BSTR_ *pbstrUserName) = 0;
    virtual HRESULT WINAPI GetHostType(DWORD *pdwHostType) = 0;
    virtual HRESULT WINAPI GetPort(DWORD *pdwPort) = 0;
    virtual HRESULT WINAPI GetScheme(DWORD *pdwScheme) = 0;
    virtual HRESULT WINAPI GetZone(DWORD *pdwZone) = 0;
    virtual HRESULT WINAPI GetProperties(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI IsEqual(IUri *pUri, BOOL *pfEqual) = 0;
};

struct IOpcUri : IUri {
    virtual HRESULT WINAPI GetRelationshipsPartUri(IOpcPartUri **part_uri) = 0;
    virtual HRESULT WINAPI GetRelativeUri(IOpcPartUri *part_uri, IUri **relative_uri) = 0;
    virtual HRESULT WINAPI CombinePartUri(IUri *relative_uri, IOpcPartUri **combined) = 0;
};

struct IOpcPartUri : IOpcUri {
    virtual HRESULT WINAPI ComparePartUri(IOpcPartUri *part_uri, int32_t *result) = 0;
    virtual HRESULT WINAPI GetSourceUri(IOpcUri **source_uri) = 0;
    virtual HRESULT WINAPI IsRelationshipsPartUri(BOOL *result) = 0;
};

struct IOpcPart : tt::IUnknown {
    virtual HRESULT WINAPI GetRelationshipSet(IOpcRelationshipSet **relationship_set) = 0;
    virtual HRESULT WINAPI GetContentStream(IStream_ **stream) = 0;
    virtual HRESULT WINAPI GetName(IOpcPartUri **name) = 0;
    virtual HRESULT WINAPI GetContentType(WCHAR **type) = 0;
    virtual HRESULT WINAPI GetCompressionOptions(int32_t *options) = 0;
};

struct IOpcPartEnumerator : tt::IUnknown {
    virtual HRESULT WINAPI MoveNext(BOOL *has_next) = 0;
    virtual HRESULT WINAPI MovePrevious(BOOL *has_previous) = 0;
    virtual HRESULT WINAPI GetCurrent(IOpcPart **part) = 0;
    virtual HRESULT WINAPI Clone(IOpcPartEnumerator **enumerator) = 0;
};

struct IOpcRelationship : tt::IUnknown {
    virtual HRESULT WINAPI GetId(WCHAR **id) = 0;
    virtual HRESULT WINAPI GetRelationshipType(WCHAR **type) = 0;
    virtual HRESULT WINAPI GetSourceUri(IOpcUri **uri) = 0;
    virtual HRESULT WINAPI GetTargetUri(IUri **target) = 0;
    virtual HRESULT WINAPI GetTargetMode(DWORD *target_mode) = 0;
};

struct IOpcRelationshipEnumerator : tt::IUnknown {
    virtual HRESULT WINAPI MoveNext(BOOL *has_next) = 0;
    virtual HRESULT WINAPI MovePrevious(BOOL *has_previous) = 0;
    virtual HRESULT WINAPI GetCurrent(IOpcRelationship **relationship) = 0;
    virtual HRESULT WINAPI Clone(IOpcRelationshipEnumerator **enumerator) = 0;
};

struct IOpcPartSet : tt::IUnknown {
    virtual HRESULT WINAPI GetPart(IOpcPartUri *name, IOpcPart **part) = 0;
    virtual HRESULT WINAPI CreatePart(IOpcPartUri *name, const WCHAR *content_type, int32_t compression_options, IOpcPart **part) = 0;
    virtual HRESULT WINAPI DeletePart(IOpcPartUri *name) = 0;
    virtual HRESULT WINAPI PartExists(IOpcPartUri *name, BOOL *exists) = 0;
    virtual HRESULT WINAPI GetEnumerator(IOpcPartEnumerator **enumerator) = 0;
};

struct IOpcRelationshipSet : tt::IUnknown {
    virtual HRESULT WINAPI GetRelationship(const WCHAR *id, IOpcRelationship **relationship) = 0;
    virtual HRESULT WINAPI CreateRelationship(const WCHAR *id, const WCHAR *type, IUri *target_uri, DWORD target_mode, IOpcRelationship **relationship) = 0;
    virtual HRESULT WINAPI DeleteRelationship(const WCHAR *id) = 0;
    virtual HRESULT WINAPI RelationshipExists(const WCHAR *id, BOOL *exists) = 0;
    virtual HRESULT WINAPI GetEnumerator(IOpcRelationshipEnumerator **enumerator) = 0;
    virtual HRESULT WINAPI GetEnumeratorForType(const WCHAR *type, IOpcRelationshipEnumerator **enumerator) = 0;
    virtual HRESULT WINAPI GetRelationshipsContentStream(IStream_ **stream) = 0;
};

struct IOpcPackage : tt::IUnknown {
    virtual HRESULT WINAPI GetPartSet(IOpcPartSet **part_set) = 0;
    virtual HRESULT WINAPI GetRelationshipSet(IOpcRelationshipSet **relationship_set) = 0;
};

struct IOpcDigitalSignature : tt::IUnknown {
    virtual HRESULT WINAPI GetNamespaces(WCHAR ***prefixes, WCHAR ***namespaces, uint32_t *count) = 0;
    virtual HRESULT WINAPI GetSignatureId(WCHAR **signatureId) = 0;
    virtual HRESULT WINAPI GetSignaturePartName(IOpcPartUri **signaturePartName) = 0;
    virtual HRESULT WINAPI GetSignatureMethod(WCHAR **signatureMethod) = 0;
    virtual HRESULT WINAPI GetCanonicalizationMethod(DWORD *canonicalizationMethod) = 0;
    virtual HRESULT WINAPI GetSignatureValue(uint8_t **signatureValue, uint32_t *count) = 0;
    virtual HRESULT WINAPI GetSignaturePartReferenceEnumerator(void **partReferenceEnumerator) = 0;
    virtual HRESULT WINAPI GetSignatureRelationshipReferenceEnumerator(void **relationshipReferenceEnumerator) = 0;
    virtual HRESULT WINAPI GetSigningTime(WCHAR **signingTime) = 0;
    virtual HRESULT WINAPI GetTimeFormat(DWORD *timeFormat) = 0;
    virtual HRESULT WINAPI GetPackageObjectReference(void **packageObjectReference) = 0;
    virtual HRESULT WINAPI GetCertificateEnumerator(void **certificateEnumerator) = 0;
    virtual HRESULT WINAPI GetCustomReferenceEnumerator(void **customReferenceEnumerator) = 0;
    virtual HRESULT WINAPI GetCustomObjectEnumerator(void **customObjectEnumerator) = 0;
    virtual HRESULT WINAPI GetSignatureXml(uint8_t **signatureXml, uint32_t *count) = 0;
};

struct IOpcDigitalSignatureEnumerator : tt::IUnknown {
    virtual HRESULT WINAPI MoveNext(BOOL *has_next) = 0;
    virtual HRESULT WINAPI MovePrevious(BOOL *has_previous) = 0;
    virtual HRESULT WINAPI GetCurrent(IOpcDigitalSignature **signature) = 0;
    virtual HRESULT WINAPI Clone(IOpcDigitalSignatureEnumerator **copy) = 0;
};

struct IOpcSigningOptions : tt::IUnknown {
    virtual HRESULT WINAPI GetSignatureId(WCHAR **signatureId) = 0;
    virtual HRESULT WINAPI SetSignatureId(const WCHAR *signatureId) = 0;
    virtual HRESULT WINAPI GetSignatureMethod(WCHAR **signatureMethod) = 0;
    virtual HRESULT WINAPI SetSignatureMethod(const WCHAR *signatureMethod) = 0;
    virtual HRESULT WINAPI GetDefaultDigestMethod(WCHAR **digestMethod) = 0;
    virtual HRESULT WINAPI SetDefaultDigestMethod(const WCHAR *digestMethod) = 0;
    virtual HRESULT WINAPI GetCertificateEmbeddingOption(DWORD *embeddingOption) = 0;
    virtual HRESULT WINAPI SetCertificateEmbeddingOption(DWORD embeddingOption) = 0;
    virtual HRESULT WINAPI GetTimeFormat(DWORD *timeFormat) = 0;
    virtual HRESULT WINAPI SetTimeFormat(DWORD timeFormat) = 0;
    virtual HRESULT WINAPI GetSignaturePartReferenceSet(void **partReferenceSet) = 0;
    virtual HRESULT WINAPI GetSignatureRelationshipReferenceSet(void **relationshipReferenceSet) = 0;
    virtual HRESULT WINAPI GetCustomObjectSet(void **customObjectSet) = 0;
    virtual HRESULT WINAPI GetCustomReferenceSet(void **customReferenceSet) = 0;
    virtual HRESULT WINAPI GetCertificateSet(void **certificateSet) = 0;
    virtual HRESULT WINAPI GetSignaturePartName(IOpcPartUri **signaturePartName) = 0;
    virtual HRESULT WINAPI SetSignaturePartName(IOpcPartUri *signaturePartName) = 0;
};

struct IOpcDigitalSignatureManager : tt::IUnknown {
    virtual HRESULT WINAPI GetSignatureOriginPartName(IOpcPartUri **signatureOriginPartName) = 0;
    virtual HRESULT WINAPI SetSignatureOriginPartName(IOpcPartUri *signatureOriginPartName) = 0;
    virtual HRESULT WINAPI GetSignatureEnumerator(IOpcDigitalSignatureEnumerator **signatureEnumerator) = 0;
    virtual HRESULT WINAPI RemoveSignature(IOpcPartUri *signaturePartName) = 0;
    virtual HRESULT WINAPI CreateSigningOptions(IOpcSigningOptions **signingOptions) = 0;
    virtual HRESULT WINAPI Validate(IOpcDigitalSignature *signature, const void *certificate, DWORD *validationResult) = 0;
    virtual HRESULT WINAPI Sign(const void *certificate, IOpcSigningOptions *signingOptions, IOpcDigitalSignature **digitalSignature) = 0;
    virtual HRESULT WINAPI ReplaceSignatureXml(IOpcPartUri *signaturePartName, const uint8_t *newSignatureXml, uint32_t count, IOpcDigitalSignature **digitalSignature) = 0;
};

struct IOpcFactory : tt::IUnknown {
    virtual HRESULT WINAPI CreatePackageRootUri(IOpcUri **uri) = 0;
    virtual HRESULT WINAPI CreatePartUri(const WCHAR *uri, IOpcPartUri **part_uri) = 0;
    virtual HRESULT WINAPI CreateStreamOnFile(const WCHAR *filename, DWORD io_mode, void *sa, DWORD flags, IStream_ **stream) = 0;
    virtual HRESULT WINAPI CreatePackage(IOpcPackage **package) = 0;
    virtual HRESULT WINAPI ReadPackageFromStream(IStream_ *stream, DWORD flags, IOpcPackage **package) = 0;
    virtual HRESULT WINAPI WritePackageToStream(IOpcPackage *package, DWORD flags, IStream_ *stream) = 0;
    virtual HRESULT WINAPI CreateDigitalSignatureManager(IOpcPackage *package, void **signature_manager) = 0;
};

/* ================================================================== Helpers */

static HRESULT urlmon_create_uri(const WCHAR *s, DWORD flags, IUri **out)
{
    auto fn = (HRESULT (WINAPI *)(const WCHAR *, DWORD, ULONG_PTR, IUri **))TT_CACHED_FN("urlmon", "CreateUri");
    if (!fn) return E_FAIL;
    return fn(s, flags, 0, out);
}

static HRESULT hr_from_win32(DWORD err)
{
    return err ? (HRESULT)(0x80070000u | (err & 0xFFFFu)) : S_OK;
}

static bool get_uri_raw_u16(IUri *uri, std::u16string &out)
{
    out.clear();
    if (!tt_probe_com_iface(uri, 19, true)) return false;
    BSTR_ b = nullptr;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = uri->GetRawUri(&b); }
    if (hr != S_OK || !b) {
        if (b && (uintptr_t)b >= 4 && tt_mem_readable((const uint8_t *)b - 4, 4))
            tt_SysFreeString(b);
        return false;
    }
    if ((uintptr_t)b < 4 || !tt_mem_readable((const uint8_t *)b - 4, 4))
        return false;
    UINT byte_len = 0;
    if (!tt_probe_peek_copy(&byte_len, (const uint8_t *)b - 4, sizeof(byte_len)))
        return false;
    size_t len = (size_t)(byte_len / sizeof(WCHAR));
    size_t payload = 0;
    if (!tt::checked_mul(len, sizeof(WCHAR), &payload) || (payload && !tt_mem_readable(b, payload)))
        return false;
    if (len > out.max_size()) {
        tt_SysFreeString(b);
        return false;
    }
    if (len > out.capacity()) {
        std::u16string().swap(out);
        size_t sso2 = out.capacity() * 2, cap = len < sso2 ? sso2 : len, ac = 0, ab = 0;
        if (!tt::checked_add(cap, (size_t)1, &ac) || !tt::checked_mul(ac, sizeof(char16_t), &ab) ||
            !tt::try_alloc_probe(ab)) {
            tt_SysFreeString(b);
            return false;
        }
    }
    out.resize(len);
    if (payload && !tt_probe_peek_copy(out.data(), b, payload)) {
        out.clear();
        tt_SysFreeString(b);
        return false;
    }
    tt_SysFreeString(b);
    return true;
}

/* Normalize an OPC part path per RFC 3986 dot-segment removal + ECMA-376 A.3.
 * Returns false if the input cannot form a conforming part URI (empty, root "/",
 * trailing '/', empty segment, query/fragment, or scheme). */
static bool normalize_part_uri(const std::u16string &in, std::u16string &out)
{
    if (in.empty()) return false;
    for (char16_t c : in) {
        if (c == u'?' || c == u'#' || c == u'\\' || c == u':') return false;
    }
    if (in.back() == u'/') return false;

    std::vector<std::u16string> segs;
    size_t i = 0;
    if (in[0] == u'/') i = 1;
    while (i <= in.size()) {
        size_t slash = in.find(u'/', i);
        std::u16string seg = (slash == std::u16string::npos) ? in.substr(i) : in.substr(i, slash - i);
        if (seg.empty()) return false;
        if (seg == u".") {
            /* skip */
        } else if (seg == u"..") {
            if (!segs.empty()) segs.pop_back();
        } else {
            segs.push_back(std::move(seg));
        }
        if (slash == std::u16string::npos) break;
        i = slash + 1;
    }
    if (segs.empty()) return false;
    /* ECMA-376 A.3: segment cannot end with '.' */
    for (const auto &s : segs) {
        if (s.back() == u'.') return false;
    }
    out.clear();
    for (const auto &s : segs) {
        out.push_back(u'/');
        out.append(s);
    }
    return true;
}

/* Check whether normalized part URI is a relationships part:
 *   "/_rels/.rels" or "<prefix>/_rels/<name>.rels" (case-insensitive for _rels and .rels). */
static bool is_rels_part_path(const std::u16string &path)
{
    if (path.empty() || path[0] != u'/') return false;
    size_t last_slash = path.rfind(u'/');
    if (last_slash == std::u16string::npos || last_slash == 0) return false;
    std::u16string file = path.substr(last_slash + 1);
    if (file.size() < 5) return false;
    std::u16string ext = tt_u16_ascii_lower(file.substr(file.size() - 5));
    if (ext != u".rels") return false;

    size_t prev_slash = path.rfind(u'/', last_slash - 1);
    if (prev_slash == std::u16string::npos) return false;
    std::u16string parent = tt_u16_ascii_lower(path.substr(prev_slash + 1, last_slash - prev_slash - 1));
    if (parent != u"_rels") return false;

    /* "/_rels/.rels" is valid for root; "<prefix>/_rels/.rels" with non-empty prefix is not. */
    if (file.size() == 5 && prev_slash != 0) return false;
    /* Nested _rels inside _rels is invalid. */
    if (prev_slash > 0) {
        size_t p2 = path.rfind(u'/', prev_slash - 1);
        std::u16string gp = tt_u16_ascii_lower(path.substr(p2 + 1, prev_slash - p2 - 1));
        if (gp == u"_rels") return false;
    }
    return true;
}

static bool compute_rels_part_path(const std::u16string &src, bool is_root, std::u16string &out)
{
    if (is_root) {
        out = u"/_rels/.rels";
        return true;
    }
    if (is_rels_part_path(src)) return false;
    size_t last_slash = src.rfind(u'/');
    if (last_slash == std::u16string::npos) return false;
    std::u16string dir = src.substr(0, last_slash);
    std::u16string file = src.substr(last_slash + 1);
    out = dir + u"/_rels/" + file + u".rels";
    return true;
}

static bool compute_source_path(const std::u16string &rels, std::u16string &out, bool &out_is_root)
{
    if (!is_rels_part_path(rels)) return false;
    size_t last_slash = rels.rfind(u'/');
    size_t prev_slash = rels.rfind(u'/', last_slash - 1);
    std::u16string file = rels.substr(last_slash + 1);
    std::u16string base = file.substr(0, file.size() - 5);
    if (prev_slash == 0 && base.empty()) {
        out = u"/";
        out_is_root = true;
        return true;
    }
    out_is_root = false;
    out = rels.substr(0, prev_slash) + u"/" + base;
    return true;
}

static std::vector<std::u16string> split_segments(const std::u16string &p)
{
    std::vector<std::u16string> segs;
    size_t i = (!p.empty() && p[0] == u'/') ? 1 : 0;
    while (i < p.size()) {
        size_t s = p.find(u'/', i);
        if (s == std::u16string::npos) {
            segs.push_back(p.substr(i));
            break;
        }
        segs.push_back(p.substr(i, s - i));
        i = s + 1;
    }
    return segs;
}

/* Compute relative URI from base_path (root "/" or part "/a/b") to target_path ("/a/b/c"). */
static std::u16string compute_relative_uri(const std::u16string &base_path, bool base_is_root,
                                           const std::u16string &target_path)
{
    if (base_is_root) {
        return (!target_path.empty() && target_path[0] == u'/') ? target_path.substr(1) : target_path;
    }
    if (tt_u16_ascii_lower(base_path) == tt_u16_ascii_lower(target_path))
        return std::u16string();

    auto bsegs = split_segments(base_path);
    auto tsegs = split_segments(target_path);
    /* Base directory is all segments of base_path except the filename. */
    if (!bsegs.empty()) bsegs.pop_back();

    size_t common = 0;
    while (common < bsegs.size() && common < tsegs.size() &&
           tt_u16_ascii_lower(bsegs[common]) == tt_u16_ascii_lower(tsegs[common])) {
        common++;
    }
    std::u16string rel;
    for (size_t i = common; i < bsegs.size(); i++) {
        if (!rel.empty()) rel.push_back(u'/');
        rel.append(u"..");
    }
    for (size_t i = common; i < tsegs.size(); i++) {
        if (!rel.empty()) rel.push_back(u'/');
        rel.append(tsegs[i]);
    }
    return rel;
}

/* ================================================================== IOpcUri / IOpcPartUri */

class OpcUriObj final : public tt::Com<OpcUriObj, IOpcPartUri> {
    std::u16string raw_;
    std::u16string lower_;
    IUri *inner_ = nullptr;
    bool is_part_ = false;

public:
    OpcUriObj(std::u16string raw, IUri *inner, bool is_part)
        : raw_(std::move(raw)), lower_(tt_u16_ascii_lower(raw_)), inner_(inner), is_part_(is_part) {}
    ~OpcUriObj() { if (inner_) inner_->Release(); }

    const std::u16string &raw() const { return raw_; }
    const std::u16string &lower() const { return lower_; }
    bool is_part() const { return is_part_; }

    static HRESULT create_root(IOpcUri **out)
    {
        if (!probe_out(out)) return E_POINTER;
        IUri *inner = nullptr;
        HRESULT hr = urlmon_create_uri((const WCHAR *)u"/", URI_CREATE_ALLOW_RELATIVE_, &inner);
        if (hr < 0) return hr;
        auto *u = new (std::nothrow) OpcUriObj(u"/", inner, false);
        if (!u) { inner->Release(); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(out, static_cast<IOpcUri *>(u), u);
    }

    static HRESULT create_part_u16(const std::u16string &input, IOpcPartUri **out)
    {
        if (!probe_out(out)) return E_POINTER;
        std::u16string norm;
        if (!normalize_part_uri(input, norm)) return OPC_E_NONCONFORMING_URI_;
        IUri *inner = nullptr;
        HRESULT hr = urlmon_create_uri((const WCHAR *)norm.c_str(), URI_CREATE_ALLOW_RELATIVE_, &inner);
        if (hr < 0) return hr;
        auto *u = new (std::nothrow) OpcUriObj(std::move(norm), inner, true);
        if (!u) { inner->Release(); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(out, static_cast<IOpcPartUri *>(u), u);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        GUID id;
        if (!tt_probe_guid_ref(iid, &id)) return E_POINTER;
        if (id == IID_IUnknown || id == IID_IUri || id == IID_IOpcUri ||
            (is_part_ && id == IID_IOpcPartUri))
            return tt::com_publish(out, static_cast<IOpcPartUri *>(this), this);
        return E_NOINTERFACE;
    }

    /* IUri delegations */
    HRESULT WINAPI GetPropertyBSTR(DWORD p, BSTR_ *s, DWORD f) override { return inner_->GetPropertyBSTR(p, s, f); }
    HRESULT WINAPI GetPropertyLength(DWORD p, DWORD *l, DWORD f) override { return inner_->GetPropertyLength(p, l, f); }
    HRESULT WINAPI GetPropertyDWORD(DWORD p, DWORD *v, DWORD f) override { return inner_->GetPropertyDWORD(p, v, f); }
    HRESULT WINAPI HasProperty(DWORD p, BOOL *h) override { return inner_->HasProperty(p, h); }
    HRESULT WINAPI GetAbsoluteUri(BSTR_ *s) override { return inner_->GetAbsoluteUri(s); }
    HRESULT WINAPI GetAuthority(BSTR_ *s) override { return inner_->GetAuthority(s); }
    HRESULT WINAPI GetDisplayUri(BSTR_ *s) override { return inner_->GetDisplayUri(s); }
    HRESULT WINAPI GetDomain(BSTR_ *s) override { return inner_->GetDomain(s); }
    HRESULT WINAPI GetExtension(BSTR_ *s) override { return inner_->GetExtension(s); }
    HRESULT WINAPI GetFragment(BSTR_ *s) override { return inner_->GetFragment(s); }
    HRESULT WINAPI GetHost(BSTR_ *s) override { return inner_->GetHost(s); }
    HRESULT WINAPI GetPassword(BSTR_ *s) override { return inner_->GetPassword(s); }
    HRESULT WINAPI GetPath(BSTR_ *s) override { return inner_->GetPath(s); }
    HRESULT WINAPI GetPathAndQuery(BSTR_ *s) override { return inner_->GetPathAndQuery(s); }
    HRESULT WINAPI GetQuery(BSTR_ *s) override { return inner_->GetQuery(s); }
    HRESULT WINAPI GetRawUri(BSTR_ *s) override
    {
        if (!probe_out(s)) return E_POINTER;
        BSTR_ b = tt_alloc_bstr(raw_);
        if (!b) return E_OUTOFMEMORY;
        if (!opc_poke_ptr(s, b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetSchemeName(BSTR_ *s) override { return inner_->GetSchemeName(s); }
    HRESULT WINAPI GetUserInfo(BSTR_ *s) override { return inner_->GetUserInfo(s); }
    HRESULT WINAPI GetUserName(BSTR_ *s) override { return inner_->GetUserName(s); }
    HRESULT WINAPI GetHostType(DWORD *v) override { return inner_->GetHostType(v); }
    HRESULT WINAPI GetPort(DWORD *v) override { return inner_->GetPort(v); }
    HRESULT WINAPI GetScheme(DWORD *v) override { return inner_->GetScheme(v); }
    HRESULT WINAPI GetZone(DWORD *v) override { return inner_->GetZone(v); }
    HRESULT WINAPI GetProperties(DWORD *v) override { return inner_->GetProperties(v); }

    HRESULT WINAPI IsEqual(IUri *other, BOOL *pfEqual) override
    {
        if (!pfEqual || !tt_mem_writable(pfEqual, sizeof *pfEqual)) return E_POINTER;
        if (!other) {
            /* Win11: package root URI rejects NULL other with E_POINTER (leaving *pfEqual untouched);
             * part URI returns S_OK with *pfEqual = FALSE. */
            if (!is_part_) return E_POINTER;
            return opc_poke_u32(pfEqual, (BOOL)FALSE) ? S_OK : E_POINTER;
        }
        if (other == static_cast<IUri *>(this)) return opc_poke_u32(pfEqual, (BOOL)TRUE) ? S_OK : E_POINTER;
        std::u16string oraw;
        if (!get_uri_raw_u16(other, oraw)) return opc_poke_u32(pfEqual, (BOOL)FALSE) ? S_OK : E_POINTER;
        BOOL eq = is_part_ ? ((tt_u16_ascii_lower(oraw) == lower_) ? TRUE : FALSE)
                           : ((oraw == raw_) ? TRUE : FALSE);
        return opc_poke_u32(pfEqual, eq) ? S_OK : E_POINTER;
    }

    /* IOpcUri */
    HRESULT WINAPI GetRelationshipsPartUri(IOpcPartUri **part_uri) override
    {
        if (!probe_out(part_uri)) return E_POINTER;
        std::u16string rels;
        if (!compute_rels_part_path(raw_, !is_part_, rels)) return OPC_E_NONCONFORMING_URI_;
        return create_part_u16(rels, part_uri);
    }

    HRESULT WINAPI GetRelativeUri(IOpcPartUri *part_uri, IUri **relative_uri) override
    {
        if (!probe_out(relative_uri)) return E_POINTER;
        if (!part_uri) return E_POINTER;
        std::u16string target;
        if (!get_uri_raw_u16(part_uri, target)) return E_INVALIDARG;
        std::u16string rel = compute_relative_uri(raw_, !is_part_, target);
        return urlmon_create_uri((const WCHAR *)rel.c_str(), URI_CREATE_ALLOW_RELATIVE_, relative_uri);
    }

    HRESULT WINAPI CombinePartUri(IUri *relative_uri, IOpcPartUri **combined) override
    {
        if (!probe_out(combined)) return E_POINTER;
        if (!relative_uri) return E_POINTER;
        std::u16string rel;
        if (!get_uri_raw_u16(relative_uri, rel)) return E_INVALIDARG;
        if (rel.empty()) return OPC_E_NONCONFORMING_URI_;
        std::u16string joined;
        if (rel[0] == u'/') {
            joined = rel;
        } else if (!is_part_) {
            joined = u"/" + rel;
        } else {
            size_t slash = raw_.rfind(u'/');
            joined = (slash == std::u16string::npos ? std::u16string(u"/") : raw_.substr(0, slash + 1)) + rel;
        }
        return create_part_u16(joined, combined);
    }

    /* IOpcPartUri */
    HRESULT WINAPI ComparePartUri(IOpcPartUri *part_uri, int32_t *result) override
    {
        if (!result || !tt_mem_writable(result, sizeof *result)) return E_POINTER;
        if (!part_uri) return E_POINTER;
        std::u16string oraw;
        if (!get_uri_raw_u16(part_uri, oraw)) return E_INVALIDARG;
        std::u16string olow = tt_u16_ascii_lower(oraw);
        int cmp = lower_.compare(olow);
        int32_t r = cmp < 0 ? -1 : (cmp > 0 ? 1 : 0);
        return opc_poke_u32(result, r) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI GetSourceUri(IOpcUri **source_uri) override
    {
        if (!probe_out(source_uri)) return E_POINTER;
        std::u16string src;
        bool src_root = false;
        if (!compute_source_path(raw_, src, src_root)) return OPC_E_RELATIONSHIP_URI_REQUIRED_;
        if (src_root) return create_root(source_uri);
        IOpcPartUri *pu = nullptr;
        HRESULT hr = create_part_u16(src, &pu);
        if (hr < 0) return hr;
        return tt::com_publish_owned(source_uri, static_cast<IOpcUri *>(pu), pu);
    }

    HRESULT WINAPI IsRelationshipsPartUri(BOOL *result) override
    {
        if (!result) return E_POINTER;
        BOOL v = is_rels_part_path(raw_) ? TRUE : FALSE;
        return opc_poke_u32(result, v) ? S_OK : E_POINTER;
    }
};

/* ================================================================== Streams (shared memory & file) */

struct SharedBuf {
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    uint8_t *ptr = nullptr;
    size_t sz = 0;
    size_t cap = 0;

    SharedBuf() = default;
    ~SharedBuf()
    {
        free(ptr);
        pthread_mutex_destroy(&lock);
    }
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) delete this;
    }
    bool resize_locked(size_t nsz)
    {
        if (nsz == sz) return true;
        if (nsz < sz) {
            sz = nsz;
            if (nsz == 0) {
                free(ptr); ptr = nullptr; cap = 0;
            } else if (cap > nsz * 2 && cap > 65536u) {
                uint8_t *q = (uint8_t *)realloc(ptr, nsz);
                if (q) { ptr = q; cap = nsz; }
            }
            return true;
        }
        bool zeroed = false;
        if (nsz > cap) {
            size_t ncap = nsz;
            if (cap && cap <= SIZE_MAX - cap / 2u && nsz < cap + cap / 2u) ncap = cap + cap / 2u;
            uint8_t *q = nullptr;
            if (!ptr) {
                q = (uint8_t *)calloc(1, ncap);
                if (!q && ncap > nsz) q = (uint8_t *)calloc(1, ncap = nsz);
                zeroed = (q != nullptr);
            } else {
                q = (uint8_t *)realloc(ptr, ncap);
                if (!q && ncap > nsz) q = (uint8_t *)realloc(ptr, ncap = nsz);
            }
            if (!q) return false;
            ptr = q;
            cap = ncap;
        }
        if (!zeroed) memset(ptr + sz, 0, nsz - sz);
        sz = nsz;
        return true;
    }
};

class PartContentStream final : public tt::LiveCom<PartContentStream, IStream_> {
    SharedBuf *buf_;
    uint64_t pos_ = 0;

public:
    explicit PartContentStream(SharedBuf *b) : buf_(b) { buf_->addref(); }
    ~PartContentStream() { unreg(); buf_->release(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IStream_)
            return tt::com_publish(out, static_cast<IStream_ *>(this), this);
        return E_NOINTERFACE;
    }

    __attribute__((no_stack_protector)) HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof *pcbRead)) return E_POINTER;
        if (cb && (!pv || !tt_mem_writable(pv, cb))) return E_POINTER;
        ULONG total = 0;
        uint8_t chunk[2048];
        while (total < cb) {
            ULONG want = cb - total;
            if (want > sizeof chunk) want = sizeof chunk;
            ULONG got = 0;
            {
                tt::ScopedLock l(buf_->lock);
                if (pos_ < buf_->sz) {
                    uint64_t avail = buf_->sz - pos_;
                    got = (ULONG)(want < avail ? want : avail);
                    if (got) tt_peek_copy_ms(chunk, buf_->ptr + pos_, got, nullptr);
                    pos_ += got;
                }
            }
            if (!got) break;
            if (!tt_poke_copy((uint8_t *)pv + total, chunk, got)) return E_POINTER;
            total += got;
        }
        if (pcbRead && !opc_poke_u32(pcbRead, total)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override
    {
        if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof *pcbWritten)) return E_POINTER;
        if (cb && (!pv || !tt_mem_readable(pv, cb))) return E_POINTER;
        if (cb) {
            uint8_t sbuf[2048];
            tt::TryBuf bounce;
            const uint8_t *src = sbuf;
            if (cb <= sizeof sbuf) {
                if (!tt_peek_copy(sbuf, pv, cb)) return E_POINTER;
            } else {
                if (!bounce.resize(cb)) return E_OUTOFMEMORY;
                if (!tt_peek_copy(bounce.bytes(), pv, cb)) return E_POINTER;
                src = (const uint8_t *)bounce.data();
            }
            tt::SysvScopedLock l(buf_->lock);
            uint64_t end = 0;
            if (!tt::checked_add(pos_, (uint64_t)cb, &end) || end > (uint64_t)SIZE_MAX) return E_OUTOFMEMORY;
            if (end > buf_->sz && !buf_->resize_locked((size_t)end)) return E_OUTOFMEMORY;
            memcpy(buf_->ptr + pos_, src, cb);
            pos_ = end;
        }
        if (pcbWritten && !opc_poke_u32(pcbWritten, cb)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI Seek(int64_t move, DWORD origin, uint64_t *new_pos) override
    {
        if (new_pos && !tt_mem_writable(new_pos, sizeof *new_pos)) return E_POINTER;
        uint64_t out_pos = 0;
        {
            tt::ScopedLock l(buf_->lock);
            int64_t base = 0;
            if (origin == 0 /* STREAM_SEEK_SET */) base = 0;
            else if (origin == 1 /* STREAM_SEEK_CUR */) {
                if (pos_ > (uint64_t)INT64_MAX) return STG_E_INVALIDFUNCTION_;
                base = (int64_t)pos_;
            } else if (origin == 2 /* STREAM_SEEK_END */) {
                base = (int64_t)buf_->sz;
            } else {
                return STG_E_INVALIDFUNCTION_;
            }
            int64_t np = 0;
            if (!tt::checked_add(base, move, &np) || np < 0) return STG_E_INVALIDFUNCTION_;
            pos_ = (uint64_t)np;
            out_pos = pos_;
        }
        if (new_pos && !opc_poke_u64(new_pos, out_pos)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI SetSize(uint64_t sz) override
    {
        if (sz > (uint64_t)SIZE_MAX) return E_OUTOFMEMORY;
        tt::SysvScopedLock l(buf_->lock);
        if (!buf_->resize_locked((size_t)sz)) return E_OUTOFMEMORY;
        return S_OK;
    }

    HRESULT WINAPI CopyTo(IStream_ *dst, uint64_t cb, uint64_t *pcbRead, uint64_t *pcbWritten) override
    {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof *pcbRead)) return E_POINTER;
        if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof *pcbWritten)) return E_POINTER;
        if (!dst) return E_POINTER;
        if (!tt_probe_com_iface(dst, 5, true)) return E_INVALIDARG;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        uint64_t rd64 = 0, wr64 = 0;
        HRESULT hr = S_OK;
        bool same = (dst == this);
        PartContentStream *peer_raw = nullptr;
        if (!same) {
            PartContentStream *raw = nullptr;
            {
                auto &ls = PartContentStream::live();
                tt::SysvScopedLock l(ls.lock);
                auto it = ls.map.find(dst);
                if (it != ls.map.end() && it->second->try_addref()) raw = it->second;
            }
            tt::ComPtr<PartContentStream> peer(raw);
            if (peer && peer->buf_ == buf_) {
                same = true;
                peer_raw = peer.get();
                peer_raw->AddRef();
                self.hold(peer_raw);
            }
        }
        if (same) {
            hr = tt_copy_in_stream<IStream_>(this, peer_raw ? peer_raw : this, cb, &rd64, &wr64);
        }
        if (!same && cb > 0) {
            uint8_t chunk[2048];
            while (rd64 < cb) {
                uint64_t rem = cb - rd64;
                ULONG want = rem > sizeof chunk ? (ULONG)sizeof chunk : (ULONG)rem;
                ULONG got = 0;
                {
                    tt::SysvScopedLock l(buf_->lock);
                    if (pos_ < buf_->sz) {
                        uint64_t avail = buf_->sz - pos_;
                        got = (ULONG)(want < avail ? want : avail);
                        if (got) memcpy(chunk, buf_->ptr + pos_, got);
                        pos_ += got;
                    }
                }
                if (!got) break;
                rd64 += got;
                size_t wr = 0;
                hr = tt_istream_write_exact(dst, chunk, got, &wr);
                wr64 += wr;
                if (hr < 0 || wr < got) break;
            }
        }
        if (pcbRead && !opc_poke_u64(pcbRead, rd64)) return E_POINTER;
        if (pcbWritten && !opc_poke_u64(pcbWritten, wr64)) return E_POINTER;
        return hr;
    }

    HRESULT WINAPI Commit(DWORD) override { return S_OK; }
    HRESULT WINAPI Revert() override { return S_OK; }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return STG_E_INVALIDFUNCTION_; }

    HRESULT WINAPI Stat(STATSTG_ *st, DWORD) override
    {
        if (!st || !tt_mem_writable(st, sizeof *st)) return E_POINTER;
        STATSTG_ tmp = {};
        tmp.type = 2; /* STGTY_STREAM */
        {
            tt::SysvScopedLock l(buf_->lock);
            tmp.cbSize = buf_->sz;
        }
        return tt_probe_poke_copy(st, &tmp, sizeof tmp) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI Clone(IStream_ **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        auto *c = new (std::nothrow) PartContentStream(buf_);
        if (!c) return E_OUTOFMEMORY;
        c->pos_ = pos_;
        c->publish();
        return tt::com_publish_owned(out, static_cast<IStream_ *>(c), c);
    }
};

class OpcFileStream final : public tt::Com<OpcFileStream, IStream_> {
    struct HandleBox {
        std::atomic<LONG> refs{1};
        pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
        HANDLE h = nullptr;
        explicit HandleBox(HANDLE fh) : h(fh) {}
        ~HandleBox()
        {
            if (h && h != (HANDLE)(LONG_PTR)-1)
                ((BOOL (WINAPI *)(HANDLE))TT_CACHED_FN("kernel32", "CloseHandle"))(h);
            pthread_mutex_destroy(&lock);
        }
        void add() { refs.fetch_add(1, std::memory_order_relaxed); }
        void drop() { if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete this; }
    };
    HandleBox *box_ = nullptr;
    DWORD mode_; /* OPC_STREAM_IO_READ_ or OPC_STREAM_IO_WRITE_ */
    uint64_t pos_ = 0;

    static DWORD last_err() { return ((DWORD (WINAPI *)(void))TT_CACHED_FN("kernel32", "GetLastError"))(); }

    OpcFileStream(HandleBox *box, DWORD mode, uint64_t pos) : box_(box), mode_(mode), pos_(pos) {}

public:
    OpcFileStream(HANDLE h, DWORD mode) : box_(new (std::nothrow) HandleBox(h)), mode_(mode)
    {
        if (!box_ && h && h != (HANDLE)(LONG_PTR)-1)
            ((BOOL (WINAPI *)(HANDLE))TT_CACHED_FN("kernel32", "CloseHandle"))(h);
    }
    ~OpcFileStream()
    {
        if (box_) box_->drop();
    }
    bool ok() const { return box_ != nullptr; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IStream_ }); }

    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (pcbRead && !opc_poke_u32(pcbRead, (ULONG)0)) return E_POINTER;
        if (cb && (!pv || !tt_mem_writable(pv, cb))) return E_POINTER;
        if (mode_ != OPC_STREAM_IO_READ_) return hr_from_win32(5 /* ERROR_ACCESS_DENIED */);
        if (!box_) return E_FAIL;
        if (!cb) return S_OK;
        auto sfpe = (BOOL (WINAPI *)(HANDLE, int64_t, int64_t *, DWORD))TT_CACHED_FN("kernel32", "SetFilePointerEx");
        std::vector<uint8_t> chunk(cb < 65536u ? (size_t)cb : 65536u);
        ULONG total = 0;
        while (total < cb) {
            DWORD want = (DWORD)((cb - total) < chunk.size() ? (cb - total) : chunk.size());
            DWORD got = 0;
            BOOL ok = FALSE;
            DWORD err = 0;
            {
                tt::SysvScopedLock l(box_->lock);
                if (!sfpe(box_->h, (int64_t)pos_, nullptr, 0)) {
                    err = last_err();
                } else {
                    ok = tt_file_read_host(box_->h, chunk.data(), want, &got);
                    if (!ok) err = last_err();
                    else pos_ += got;
                }
            }
            if (!ok) return hr_from_win32(err);
            if (!got) break;
            if (!tt_probe_poke_copy((uint8_t *)pv + total, chunk.data(), got)) return E_POINTER;
            total += got;
            if (got < want) break;
        }
        if (pcbRead && !opc_poke_u32(pcbRead, total)) return E_POINTER;
        return total < cb ? S_FALSE : S_OK;
    }

    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override
    {
        if (pcbWritten && !opc_poke_u32(pcbWritten, (ULONG)0)) return E_POINTER;
        if (cb && (!pv || !tt_mem_readable(pv, cb))) return E_POINTER;
        if (mode_ != OPC_STREAM_IO_WRITE_) return hr_from_win32(5 /* ERROR_ACCESS_DENIED */);
        if (!box_) return E_FAIL;
        if (!cb) return S_OK;
        auto sfpe = (BOOL (WINAPI *)(HANDLE, int64_t, int64_t *, DWORD))TT_CACHED_FN("kernel32", "SetFilePointerEx");
        std::vector<uint8_t> chunk(cb < 65536u ? (size_t)cb : 65536u);
        ULONG total = 0;
        while (total < cb) {
            DWORD want = (DWORD)((cb - total) < chunk.size() ? (cb - total) : chunk.size());
            if (!tt_probe_peek_copy(chunk.data(), (const uint8_t *)pv + total, want)) return E_POINTER;
            DWORD wr = 0;
            BOOL ok = FALSE;
            DWORD err = 0;
            {
                tt::SysvScopedLock l(box_->lock);
                if (!sfpe(box_->h, (int64_t)pos_, nullptr, 0)) {
                    err = last_err();
                } else {
                    ok = tt_file_write_host(box_->h, chunk.data(), want, &wr);
                    if (!ok) err = last_err();
                    else pos_ += wr;
                }
            }
            if (!ok) return hr_from_win32(err);
            total += wr;
            if (wr < want) break;
        }
        if (pcbWritten && !opc_poke_u32(pcbWritten, total)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI Seek(int64_t move, DWORD origin, uint64_t *new_pos) override
    {
        if (new_pos && !tt_mem_writable(new_pos, sizeof *new_pos)) return E_POINTER;
        if (origin > 2) return STG_E_INVALIDFUNCTION_;
        if (!box_) return E_FAIL;
        uint64_t u = 0;
        {
            tt::SysvScopedLock l(box_->lock);
            int64_t base = 0;
            if (origin == 1) {
                base = (int64_t)pos_;
            } else if (origin == 2) {
                int64_t sz = 0;
                if (!((BOOL (WINAPI *)(HANDLE, int64_t *))TT_CACHED_FN("kernel32", "GetFileSizeEx"))(box_->h, &sz))
                    return hr_from_win32(last_err());
                base = sz;
            }
            int64_t np = 0;
            if (__builtin_add_overflow(base, move, &np) || np < 0)
                return hr_from_win32(131 /* ERROR_NEGATIVE_SEEK */);
            pos_ = (uint64_t)np;
            u = pos_;
        }
        if (new_pos && !opc_poke_u64(new_pos, u)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI SetSize(uint64_t sz) override
    {
        if (mode_ != OPC_STREAM_IO_WRITE_) return hr_from_win32(5 /* ERROR_ACCESS_DENIED */);
        if (!box_) return E_FAIL;
        auto sfpe = (BOOL (WINAPI *)(HANDLE, int64_t, int64_t *, DWORD))TT_CACHED_FN("kernel32", "SetFilePointerEx");
        auto seof = (BOOL (WINAPI *)(HANDLE))TT_CACHED_FN("kernel32", "SetEndOfFile");
        tt::ScopedLock l(box_->lock);
        if (!sfpe(box_->h, (int64_t)sz, nullptr, 0)) return hr_from_win32(last_err());
        BOOL ok = seof(box_->h);
        DWORD err = ok ? 0 : last_err();
        return ok ? S_OK : hr_from_win32(err);
    }

    HRESULT WINAPI CopyTo(IStream_ *dst, uint64_t cb, uint64_t *pcbRead, uint64_t *pcbWritten) override
    {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof *pcbRead)) return E_POINTER;
        if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof *pcbWritten)) return E_POINTER;
        if (!dst) return E_POINTER;
        if (!tt_probe_com_iface(dst, 5, true)) return E_INVALIDARG;
        if (mode_ != OPC_STREAM_IO_READ_) return hr_from_win32(5);
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        uint64_t tot_r = 0, tot_w = 0;
        HRESULT hr = S_OK;
        if (cb > 0) {
            const size_t cap = cb < 8192u ? (size_t)cb : 8192u;
            uint8_t *gbuf = (uint8_t *)tt_heap_alloc(cap, false);
            if (!gbuf) return E_OUTOFMEMORY;
            tt::UnwindUndo gbuf_undo(gbuf, [](void *q) { tt_heap_free(q); });
            while (tot_r < cb) {
                ULONG chunk = (ULONG)((cb - tot_r) < cap ? (cb - tot_r) : cap);
                ULONG got = 0;
                hr = Read(gbuf, chunk, &got);
                if (hr < 0) break;
                if (!got) break;
                tot_r += got;
                size_t wr = 0;
                hr = tt_istream_write_exact(dst, gbuf, got, &wr);
                tot_w += wr;
                if (hr < 0) break;
            }
            gbuf_undo.end();
            tt_heap_free(gbuf);
            if (hr < 0) return hr;
        }
        if (pcbRead && !opc_poke_u64(pcbRead, tot_r)) return E_POINTER;
        if (pcbWritten && !opc_poke_u64(pcbWritten, tot_w)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI Commit(DWORD) override { return S_OK; }
    HRESULT WINAPI Revert() override { return S_OK; }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return STG_E_INVALIDFUNCTION_; }

    HRESULT WINAPI Stat(STATSTG_ *st, DWORD) override
    {
        if (!st || !tt_mem_writable(st, sizeof *st)) return E_POINTER;
        if (!box_) return E_FAIL;
        STATSTG_ tmp = {};
        tmp.type = 2; /* STGTY_STREAM */
        tmp.grfMode = 0; /* STGM_READ (Win11 reports 0 for OPC file streams regardless of mode) */
        int64_t sz = 0;
        {
            tt::SysvScopedLock l(box_->lock);
            if (!((BOOL (WINAPI *)(HANDLE, int64_t *))TT_CACHED_FN("kernel32", "GetFileSizeEx"))(box_->h, &sz))
                return hr_from_win32(last_err());
        }
        tmp.cbSize = (uint64_t)sz;
        return tt_poke_copy(st, &tmp, sizeof tmp) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI Clone(IStream_ **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        if (!box_) return E_FAIL;
        uint64_t p = 0;
        {
            tt::SysvScopedLock l(box_->lock);
            p = pos_;
        }
        box_->add();
        auto *c = new (std::nothrow) OpcFileStream(box_, mode_, p);
        if (!c) { box_->drop(); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(out, static_cast<IStream_ *>(c), c);
    }
};

/* ================================================================== XML escaping helpers */

static void append_xml_escaped(std::string &out, const std::string &s)
{
    (void)tt_xml_escape_append_u8(out, s, TT_XML_ESC_ATTR | TT_XML_ESC_STRIP_CTRL);
}

static std::string xml_unescape(const std::string &s)
{
    return tt_xml_unescape_u8(s);
}

/* ================================================================== Relationships */

class OpcRelationshipObj final : public tt::Com<OpcRelationshipObj, IOpcRelationship> {
    std::u16string id_;
    std::u16string type_;
    IOpcUri *source_;
    LONG own_refs_ = 1;
    IUri *target_;
    DWORD mode_;

public:
    OpcRelationshipObj(const std::u16string &id, const std::u16string &type, IOpcUri *src, IUri *tgt_owned, DWORD mode)
        : id_(id), type_(type), source_(src), target_(tgt_owned), mode_(mode)
    {
        if (source_) source_->AddRef();
    }
    static OpcRelationshipObj *create(const std::u16string &id, const std::u16string &type, IOpcUri *src, IUri *tgt, DWORD mode)
    {
        if (tgt && !tt::com_addref_safe(tgt)) return nullptr;
        auto *obj = new (std::nothrow) OpcRelationshipObj(id, type, src, tgt, mode);
        if (!obj) {
            if (tgt) tt::com_release_safe(tgt);
            return nullptr;
        }
        return obj;
    }
    ~OpcRelationshipObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<OpcRelationshipObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->source_ || self->target_) {
            tt::UnwindUndo retry(self, destroy);
            if (IOpcUri *s = self->source_) {
                self->source_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(s);
            }
            if (IUri *t = self->target_) {
                self->target_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(t);
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    const std::u16string &id() const { return id_; }
    const std::u16string &type() const { return type_; }
    IUri *target() const { return target_; }
    DWORD mode() const { return mode_; }
    void retain() { OpcRelationshipObj::AddRef(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOpcRelationship }); }

    HRESULT WINAPI GetId(WCHAR **id) override
    {
        if (!probe_out(id)) return E_POINTER;
        WCHAR *s = tt_co_wcsdup((const WCHAR *)id_.c_str());
        if (!s) return E_OUTOFMEMORY;
        if (!opc_poke_ptr(id, s)) { tt_CoTaskMemFree(s); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI GetRelationshipType(WCHAR **type) override
    {
        if (!probe_out(type)) return E_POINTER;
        WCHAR *s = tt_co_wcsdup((const WCHAR *)type_.c_str());
        if (!s) return E_OUTOFMEMORY;
        if (!opc_poke_ptr(type, s)) { tt_CoTaskMemFree(s); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI GetSourceUri(IOpcUri **uri) override
    {
        if (!probe_out(uri)) return E_POINTER;
        IOpcUri *s = source_;
        if (!s || !tt::com_addref_safe(s)) return E_INVALIDARG;
        return tt::com_publish_guest_owned(uri, s);
    }

    HRESULT WINAPI GetTargetUri(IUri **target) override
    {
        if (!probe_out(target)) return E_POINTER;
        IUri *t = target_;
        if (!t || !tt::com_addref_safe(t)) return E_INVALIDARG;
        return tt::com_publish_guest_owned(target, t);
    }

    HRESULT WINAPI GetTargetMode(DWORD *target_mode) override
    {
        return opc_poke_u32(target_mode, mode_) ? S_OK : E_POINTER;
    }
};

class OpcRelationshipSetObj;

class OpcRelationshipEnumObj final : public tt::Com<OpcRelationshipEnumObj, IOpcRelationshipEnumerator> {
    LONG own_refs_ = 1;
    OpcRelationshipSetObj *set_;
    uint64_t gen_;
    std::vector<OpcRelationshipObj *> items_;
    int64_t pos_ = -1; /* -1 = before start, items_.size() = after end */

public:
    OpcRelationshipEnumObj(OpcRelationshipSetObj *set, uint64_t gen,
                           std::vector<OpcRelationshipObj *> items, int64_t pos = -1);
    ~OpcRelationshipEnumObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IOpcRelationshipEnumerator });
    }
    HRESULT WINAPI MoveNext(BOOL *has_next) override;
    HRESULT WINAPI MovePrevious(BOOL *has_previous) override;
    HRESULT WINAPI GetCurrent(IOpcRelationship **relationship) override;
    HRESULT WINAPI Clone(IOpcRelationshipEnumerator **enumerator) override;
};

class OpcRelationshipSetObj final : public tt::Com<OpcRelationshipSetObj, IOpcRelationshipSet> {
    LONG own_refs_ = 1;
    IOpcUri *source_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<OpcRelationshipObj *> rels_;
    uint64_t gen_ = 0;
    uint32_t next_id_ = 1;

public:
    explicit OpcRelationshipSetObj(IOpcUri *source) : source_(source) { if (source_) source_->AddRef(); }
    ~OpcRelationshipSetObj()
    {
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<OpcRelationshipSetObj *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->rels_.empty()) {
                OpcRelationshipObj *r = self->rels_.back();
                self->rels_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (r) r->Release();
            }
            if (IOpcUri *s = self->source_) {
                self->source_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(s);
            }
            retry.end();
        } else {
            self->rels_.clear();
            self->source_ = nullptr;
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    uint64_t generation()
    {
        tt::ScopedLock l(lock_);
        return gen_;
    }

    uint64_t generation_sysv()
    {
        tt::SysvScopedLock l(lock_);
        return gen_;
    }

    bool empty()
    {
        tt::SysvScopedLock l(lock_);
        return rels_.empty();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IOpcRelationshipSet });
    }

    HRESULT WINAPI GetRelationship(const WCHAR *id, IOpcRelationship **relationship) override
    {
        if (!probe_out(relationship)) return E_POINTER;
        if (!id) return E_POINTER;
        std::u16string sid;
        if (!tt_read_guest_wstr(id, sid)) return E_INVALIDARG;
        OpcRelationshipObj *found = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            for (auto *r : rels_) {
                if (r->id() == sid) {
                    r->retain();
                    found = r;
                    break;
                }
            }
        }
        if (!found) return OPC_E_NO_SUCH_RELATIONSHIP_;
        return tt::com_publish_owned(relationship, static_cast<IOpcRelationship *>(found), found);
    }

    HRESULT WINAPI CreateRelationship(const WCHAR *id, const WCHAR *type, IUri *target_uri,
                                      DWORD target_mode, IOpcRelationship **relationship) override
    {
        if (relationship) {
            if (!probe_out(relationship)) return E_POINTER;
        }
        if (!type || !target_uri) return E_POINTER;
        if (!tt_probe_com_iface(target_uri, 7, true)) return E_INVALIDARG;
        if (target_mode != OPC_URI_TARGET_MODE_INTERNAL_ && target_mode != OPC_URI_TARGET_MODE_EXTERNAL_)
            return E_INVALIDARG;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        struct RelStrings { std::u16string stype, sid, cand_id; };
        tt::Box<RelStrings> rs;
        if (!rs) return E_OUTOFMEMORY;
        std::u16string &stype = rs->stype, &sid = rs->sid, &cand_id = rs->cand_id;
        if (!tt_read_guest_wstr(type, stype)) return E_INVALIDARG;
        bool has_id = (id != nullptr);
        if (has_id) {
            if (!tt_read_guest_wstr(id, sid)) return E_INVALIDARG;
            if (sid.empty()) return E_INVALIDARG;
            /* Check duplicate ID before target validation (Win11 precedence). */
            tt::SysvScopedLock l(lock_);
            for (auto *r : rels_) {
                if (r->id() == sid) return OPC_E_DUPLICATE_RELATIONSHIP_;
            }
        }
        if (target_mode == OPC_URI_TARGET_MODE_INTERNAL_) {
            BOOL has_scheme = FALSE;
            HRESULT hhr = E_FAIL;
            { tt::AppCall app; hhr = target_uri->HasProperty(URI_PROPERTY_SCHEME_NAME_, &has_scheme); }
            if (hhr == S_OK && has_scheme) return OPC_E_INVALID_REL_TARGET_;
        }

        /* Allocate and AddRef target_uri outside lock_ to avoid guest re-entrancy deadlocks. */
        for (;;) {
            cand_id = sid;
            if (!has_id) {
                tt::SysvScopedLock l(lock_);
                for (;;) {
                    char buf[16];
                    snprintf(buf, sizeof buf, "R%08X", (unsigned)next_id_++);
                    cand_id = tt_ascii_to_u16(buf);
                    bool dup = false;
                    for (auto *r : rels_) if (r->id() == cand_id) { dup = true; break; }
                    if (!dup) break;
                }
            }
            auto *obj = OpcRelationshipObj::create(cand_id, stype, source_, target_uri, target_mode);
            if (!obj) return E_OUTOFMEMORY;
            bool dup = false;
            {
                tt::SysvScopedLock l(lock_);
                for (auto *r : rels_) {
                    if (r->id() == cand_id) { dup = true; break; }
                }
                if (!dup) {
                    if (!tt::try_vec_grow(rels_, rels_.size() + 1)) {
                        l.unlock();
                        obj->Release();
                        return E_OUTOFMEMORY;
                    }
                    rels_.push_back(obj);
                    gen_++;
                    if (relationship) obj->retain();
                }
            }
            if (dup) {
                obj->Release();
                if (has_id) return OPC_E_DUPLICATE_RELATIONSHIP_;
                continue;
            }
            if (relationship) {
                if (!opc_poke_ptr(relationship, static_cast<IOpcRelationship *>(obj))) {
                    bool erased = false;
                    {
                        tt::SysvScopedLock l(lock_);
                        for (size_t i = 0; i < rels_.size(); i++) {
                            if (rels_[i] == obj) { rels_.erase(rels_.begin() + (ptrdiff_t)i); gen_++; erased = true; break; }
                        }
                    }
                    if (erased) obj->Release();
                    obj->Release();
                    return E_POINTER;
                }
            }
            return S_OK;
        }
    }

    HRESULT WINAPI DeleteRelationship(const WCHAR *id) override
    {
        if (!id) return E_POINTER;
        std::u16string sid;
        if (!tt_read_guest_wstr(id, sid)) return E_INVALIDARG;
        OpcRelationshipObj *victim = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            for (size_t i = 0; i < rels_.size(); i++) {
                if (rels_[i]->id() == sid) {
                    victim = rels_[i];
                    rels_.erase(rels_.begin() + (ptrdiff_t)i);
                    gen_++;
                    break;
                }
            }
        }
        if (!victim) return OPC_E_NO_SUCH_RELATIONSHIP_;
        victim->Release();
        return S_OK;
    }

    HRESULT WINAPI RelationshipExists(const WCHAR *id, BOOL *exists) override
    {
        if (!exists || !tt_mem_writable(exists, sizeof *exists)) return E_POINTER;
        if (!id) return E_POINTER;
        std::u16string sid;
        if (!tt_read_guest_wstr(id, sid)) return E_INVALIDARG;
        BOOL found = FALSE;
        {
            tt::SysvScopedLock l(lock_);
            for (auto *r : rels_) {
                if (r->id() == sid) { found = TRUE; break; }
            }
        }
        return opc_poke_u32(exists, found) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI GetEnumerator(IOpcRelationshipEnumerator **enumerator) override
    {
        if (!probe_out(enumerator)) return E_POINTER;
        std::vector<OpcRelationshipObj *> snap;
        uint64_t g = 0;
        {
            tt::SysvScopedLock l(lock_);
            g = gen_;
            snap = rels_;
            for (auto *r : snap) r->retain();
        }
        auto *e = new (std::nothrow) OpcRelationshipEnumObj(this, g, snap);
        if (!e) {
            for (auto *r : snap) r->Release();
            return E_OUTOFMEMORY;
        }
        return tt::com_publish_owned(enumerator, static_cast<IOpcRelationshipEnumerator *>(e), e);
    }

    HRESULT WINAPI GetEnumeratorForType(const WCHAR *type, IOpcRelationshipEnumerator **enumerator) override
    {
        if (!probe_out(enumerator)) return E_POINTER;
        if (!type) return E_POINTER;
        std::u16string stype;
        if (!tt_read_guest_wstr(type, stype)) return E_INVALIDARG;
        std::vector<OpcRelationshipObj *> snap;
        uint64_t g = 0;
        {
            tt::SysvScopedLock l(lock_);
            g = gen_;
            size_t match_n = 0;
            for (auto *r : rels_) if (r->type() == stype) match_n++;
            if (!tt::try_vec_grow(snap, match_n)) return E_OUTOFMEMORY;
            for (auto *r : rels_) {
                if (r->type() == stype) {
                    r->retain();
                    snap.push_back(r);
                }
            }
        }
        auto *e = new (std::nothrow) OpcRelationshipEnumObj(this, g, snap);
        if (!e) {
            for (auto *r : snap) r->Release();
            return E_OUTOFMEMORY;
        }
        return tt::com_publish_owned(enumerator, static_cast<IOpcRelationshipEnumerator *>(e), e);
    }

    HRESULT WINAPI GetRelationshipsContentStream(IStream_ **stream) override
    {
        if (!probe_out(stream)) return E_POINTER;
        tt::CallRefs refs;
        std::vector<OpcRelationshipObj *> snap;
        {
            tt::SysvScopedLock l(lock_);
            snap = rels_;
            for (auto *r : snap) r->retain();
        }
        for (auto *r : snap) refs.hold(r);
        std::string xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                          "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">";
        for (auto *r : snap) {
            std::u16string tgt;
            get_uri_raw_u16(r->target(), tgt);
            xml.append("<Relationship Id=\"");
            append_xml_escaped(xml, tt_u16_to_utf8(r->id()));
            xml.append("\" Type=\"");
            append_xml_escaped(xml, tt_u16_to_utf8(r->type()));
            xml.append("\" Target=\"");
            append_xml_escaped(xml, tt_u16_to_utf8(tgt));
            if (r->mode() == OPC_URI_TARGET_MODE_EXTERNAL_) xml.append("\" TargetMode=\"External\"/>");
            else xml.append("\"/>");
        }
        xml.append("</Relationships>");
        auto *sb = new (std::nothrow) SharedBuf();
        if (!sb) return E_OUTOFMEMORY;
        if (!sb->resize_locked(xml.size())) { sb->release(); return E_OUTOFMEMORY; }
        if (!xml.empty()) memcpy(sb->ptr, xml.data(), xml.size());
        auto *st = new (std::nothrow) PartContentStream(sb);
        sb->release();
        if (!st) return E_OUTOFMEMORY;
        st->publish();
        return tt::com_publish_owned(stream, static_cast<IStream_ *>(st), st);
    }
};

OpcRelationshipEnumObj::OpcRelationshipEnumObj(OpcRelationshipSetObj *set, uint64_t gen,
                                               std::vector<OpcRelationshipObj *> items, int64_t pos)
    : set_(set), gen_(gen), items_(std::move(items)), pos_(pos)
{
    set_->AddRef();
}

[[gnu::noinline, gnu::cold]] void OpcRelationshipEnumObj::destroy(void *p)
{
    auto *self = static_cast<OpcRelationshipEnumObj *>(p);
    if (!self || tt_unwind_ending) return;
    if (!self->items_.empty() || self->set_) {
        tt::UnwindUndo retry(self, destroy);
        while (!self->items_.empty()) {
            OpcRelationshipObj *r = self->items_.back();
            self->items_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (r) r->Release();
        }
        if (OpcRelationshipSetObj *s = self->set_) {
            self->set_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            s->Release();
        }
        retry.end();
    }
    delete self;
}

HRESULT WINAPI OpcRelationshipEnumObj::MoveNext(BOOL *has_next)
{
    if (!has_next || !tt_mem_writable(has_next, sizeof *has_next)) return E_POINTER;
    if (set_->generation() != gen_) return OPC_E_ENUM_COLLECTION_CHANGED_;
    int64_t n = (int64_t)items_.size();
    if (pos_ >= n) return OPC_E_ENUM_CANNOT_MOVE_NEXT_;
    BOOL v = (pos_ + 1 < n) ? TRUE : FALSE;
    if (!opc_poke_u32(has_next, v)) return E_POINTER;
    pos_++;
    return S_OK;
}

HRESULT WINAPI OpcRelationshipEnumObj::MovePrevious(BOOL *has_previous)
{
    if (!has_previous || !tt_mem_writable(has_previous, sizeof *has_previous)) return E_POINTER;
    if (set_->generation() != gen_) return OPC_E_ENUM_COLLECTION_CHANGED_;
    if (pos_ < 0) return OPC_E_ENUM_CANNOT_MOVE_PREVIOUS_;
    BOOL v = (pos_ - 1 >= 0) ? TRUE : FALSE;
    if (!opc_poke_u32(has_previous, v)) return E_POINTER;
    pos_--;
    return S_OK;
}

HRESULT WINAPI OpcRelationshipEnumObj::GetCurrent(IOpcRelationship **relationship)
{
    if (!probe_out(relationship)) return E_POINTER;
    if (set_->generation_sysv() != gen_) return OPC_E_ENUM_COLLECTION_CHANGED_;
    if (pos_ < 0 || pos_ >= (int64_t)items_.size()) return OPC_E_ENUM_INVALID_POSITION_;
    auto *item = items_[(size_t)pos_];
    return tt::com_publish(relationship, static_cast<IOpcRelationship *>(item), item);
}

HRESULT WINAPI OpcRelationshipEnumObj::Clone(IOpcRelationshipEnumerator **enumerator)
{
    if (!probe_out(enumerator)) return E_POINTER;
    if (set_->generation_sysv() != gen_) return OPC_E_ENUM_COLLECTION_CHANGED_;
    std::vector<OpcRelationshipObj *> copy = items_;
    for (auto *r : copy) r->AddRef();
    auto *c = new (std::nothrow) OpcRelationshipEnumObj(set_, gen_, std::move(copy), pos_);
    if (!c) {
        for (auto *r : copy) r->Release();
        return E_OUTOFMEMORY;
    }
    return tt::com_publish_owned(enumerator, static_cast<IOpcRelationshipEnumerator *>(c), c);
}

/* ================================================================== Parts & Package */

class OpcPartObj final : public tt::Com<OpcPartObj, IOpcPart> {
    LONG own_refs_ = 1;
    IOpcPartUri *name_;
    std::u16string name_lower_;
    std::u16string content_type_;
    int32_t compression_;
    SharedBuf *buf_;
    OpcRelationshipSetObj *rels_;

public:
    OpcPartObj(IOpcPartUri *name, std::u16string name_lower, std::u16string content_type,
               int32_t compression, SharedBuf *buf, OpcRelationshipSetObj *rels)
        : name_(name), name_lower_(std::move(name_lower)), content_type_(std::move(content_type)),
          compression_(compression), buf_(buf), rels_(rels)
    {
        name_->AddRef();
    }
    ~OpcPartObj()
    {
        if (SharedBuf *b = buf_) { buf_ = nullptr; b->release(); }
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<OpcPartObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->rels_ || self->name_) {
            tt::UnwindUndo retry(self, destroy);
            if (OpcRelationshipSetObj *r = self->rels_) {
                self->rels_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                r->Release();
            }
            if (IOpcPartUri *n = self->name_) {
                self->name_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(n);
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    const std::u16string &name_lower() const { return name_lower_; }
    SharedBuf *shared_buf() const { return buf_; }
    OpcRelationshipSetObj *relset() const { return rels_; }
    void retain() { OpcPartObj::AddRef(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOpcPart }); }

    HRESULT WINAPI GetRelationshipSet(IOpcRelationshipSet **relationship_set) override
    {
        if (!probe_out(relationship_set)) return E_POINTER;
        return tt::com_publish(relationship_set, static_cast<IOpcRelationshipSet *>(rels_), rels_);
    }

    HRESULT WINAPI GetContentStream(IStream_ **stream) override
    {
        if (!probe_out(stream)) return E_POINTER;
        auto *s = new (std::nothrow) PartContentStream(buf_);
        if (!s) return E_OUTOFMEMORY;
        s->publish();
        return tt::com_publish_owned(stream, static_cast<IStream_ *>(s), s);
    }

    HRESULT WINAPI GetName(IOpcPartUri **name) override
    {
        if (!probe_out(name)) return E_POINTER;
        IOpcPartUri *n = name_;
        if (!n || !tt::com_addref_safe(n)) return E_INVALIDARG;
        return tt::com_publish_guest_owned(name, n);
    }

    HRESULT WINAPI GetContentType(WCHAR **type) override
    {
        if (!probe_out(type)) return E_POINTER;
        WCHAR *s = tt_co_wcsdup((const WCHAR *)content_type_.c_str());
        if (!s) return E_OUTOFMEMORY;
        if (!opc_poke_ptr(type, s)) { tt_CoTaskMemFree(s); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI GetCompressionOptions(int32_t *options) override
    {
        return opc_poke_u32(options, compression_) ? S_OK : E_POINTER;
    }
};

class OpcPartSetObj;

class OpcPartEnumObj final : public tt::Com<OpcPartEnumObj, IOpcPartEnumerator> {
    LONG own_refs_ = 1;
    OpcPartSetObj *set_;
    uint64_t gen_;
    std::vector<OpcPartObj *> items_;
    int64_t pos_ = -1;

public:
    OpcPartEnumObj(OpcPartSetObj *set, uint64_t gen, std::vector<OpcPartObj *> items, int64_t pos = -1);
    ~OpcPartEnumObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOpcPartEnumerator }); }
    HRESULT WINAPI MoveNext(BOOL *has_next) override;
    HRESULT WINAPI MovePrevious(BOOL *has_previous) override;
    HRESULT WINAPI GetCurrent(IOpcPart **part) override;
    HRESULT WINAPI Clone(IOpcPartEnumerator **enumerator) override;
};

class OpcPartSetObj final : public tt::Com<OpcPartSetObj, IOpcPartSet> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<OpcPartObj *> parts_;
    uint64_t gen_ = 0;

    static bool uri_lower(IOpcPartUri *u, std::u16string &out)
    {
        std::u16string raw;
        if (!get_uri_raw_u16(u, raw)) return false;
        out = tt_u16_ascii_lower(raw);
        return true;
    }

public:
    ~OpcPartSetObj()
    {
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<OpcPartSetObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->parts_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->parts_.empty()) {
                OpcPartObj *part = self->parts_.back();
                self->parts_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (part) part->Release();
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    uint64_t generation()
    {
        tt::ScopedLock l(lock_);
        return gen_;
    }

    uint64_t generation_sysv()
    {
        tt::SysvScopedLock l(lock_);
        return gen_;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOpcPartSet }); }

    HRESULT WINAPI GetPart(IOpcPartUri *name, IOpcPart **part) override
    {
        if (!probe_out(part)) return E_POINTER;
        if (!name) return E_POINTER;
        std::u16string key;
        if (!uri_lower(name, key)) return E_INVALIDARG;
        OpcPartObj *found = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            for (auto *p : parts_) {
                if (p->name_lower() == key) {
                    p->retain();
                    found = p;
                    break;
                }
            }
        }
        if (!found) return OPC_E_NO_SUCH_PART_;
        return tt::com_publish_owned(part, static_cast<IOpcPart *>(found), found);
    }

    HRESULT WINAPI CreatePart(IOpcPartUri *name, const WCHAR *content_type, int32_t compression_options,
                              IOpcPart **part) override
    {
        if (!probe_out(part)) return E_POINTER;
        if (!name || !content_type) return E_POINTER;
        std::u16string key, ctype;
        if (!uri_lower(name, key) || !tt_read_guest_wstr(content_type, ctype)) return E_INVALIDARG;

        auto *buf = new (std::nothrow) SharedBuf();
        auto *rels = new (std::nothrow) OpcRelationshipSetObj(name);
        if (!buf || !rels) {
            if (buf) buf->release();
            if (rels) rels->Release();
            return E_OUTOFMEMORY;
        }
        auto *p = new (std::nothrow) OpcPartObj(name, std::move(key), std::move(ctype), compression_options, buf, rels);
        if (!p) {
            rels->Release();
            buf->release();
            return E_OUTOFMEMORY;
        }
        bool dup = false;
        {
            tt::SysvScopedLock l(lock_);
            for (auto *ex : parts_) {
                if (ex->name_lower() == p->name_lower()) { dup = true; break; }
            }
            if (!dup) {
                if (!tt::try_vec_grow(parts_, parts_.size() + 1)) {
                    l.unlock();
                    p->Release();
                    return E_OUTOFMEMORY;
                }
                parts_.push_back(p);
                gen_++;
                p->retain();
            }
        }
        if (dup) {
            p->Release();
            return OPC_E_DUPLICATE_PART_;
        }
        if (!opc_poke_ptr(part, static_cast<IOpcPart *>(p))) {
            bool erased = false;
            {
                tt::SysvScopedLock l(lock_);
                for (size_t i = 0; i < parts_.size(); i++) {
                    if (parts_[i] == p) { parts_.erase(parts_.begin() + (ptrdiff_t)i); gen_++; erased = true; break; }
                }
            }
            if (erased) p->Release();
            p->Release();
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI DeletePart(IOpcPartUri *name) override
    {
        if (!name) return E_POINTER;
        std::u16string key;
        if (!uri_lower(name, key)) return E_INVALIDARG;
        OpcPartObj *victim = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            for (size_t i = 0; i < parts_.size(); i++) {
                if (parts_[i]->name_lower() == key) {
                    victim = parts_[i];
                    parts_.erase(parts_.begin() + (ptrdiff_t)i);
                    gen_++;
                    break;
                }
            }
        }
        if (!victim) return OPC_E_NO_SUCH_PART_;
        victim->Release();
        return S_OK;
    }

    HRESULT WINAPI PartExists(IOpcPartUri *name, BOOL *exists) override
    {
        if (!exists || !tt_mem_writable(exists, sizeof *exists)) return E_POINTER;
        if (!name) return E_POINTER;
        std::u16string key;
        if (!uri_lower(name, key)) return E_INVALIDARG;
        BOOL found = FALSE;
        {
            tt::SysvScopedLock l(lock_);
            for (auto *p : parts_) {
                if (p->name_lower() == key) { found = TRUE; break; }
            }
        }
        return opc_poke_u32(exists, found) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI GetEnumerator(IOpcPartEnumerator **enumerator) override
    {
        if (!probe_out(enumerator)) return E_POINTER;
        std::vector<OpcPartObj *> snap;
        uint64_t g = 0;
        {
            tt::SysvScopedLock l(lock_);
            g = gen_;
            snap = parts_;
            for (auto *p : snap) p->retain();
        }
        auto *e = new (std::nothrow) OpcPartEnumObj(this, g, snap);
        if (!e) {
            for (auto *p : snap) p->Release();
            return E_OUTOFMEMORY;
        }
        return tt::com_publish_owned(enumerator, static_cast<IOpcPartEnumerator *>(e), e);
    }
};

OpcPartEnumObj::OpcPartEnumObj(OpcPartSetObj *set, uint64_t gen, std::vector<OpcPartObj *> items, int64_t pos)
    : set_(set), gen_(gen), items_(std::move(items)), pos_(pos)
{
    set_->AddRef();
}

[[gnu::noinline, gnu::cold]] void OpcPartEnumObj::destroy(void *p)
{
    auto *self = static_cast<OpcPartEnumObj *>(p);
    if (!self || tt_unwind_ending) return;
    if (!self->items_.empty() || self->set_) {
        tt::UnwindUndo retry(self, destroy);
        while (!self->items_.empty()) {
            OpcPartObj *part = self->items_.back();
            self->items_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (part) part->Release();
        }
        if (OpcPartSetObj *s = self->set_) {
            self->set_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            s->Release();
        }
        retry.end();
    }
    delete self;
}

HRESULT WINAPI OpcPartEnumObj::MoveNext(BOOL *has_next)
{
    if (!has_next || !tt_mem_writable(has_next, sizeof *has_next)) return E_POINTER;
    if (set_->generation() != gen_) return OPC_E_ENUM_COLLECTION_CHANGED_;
    int64_t n = (int64_t)items_.size();
    if (pos_ >= n) return OPC_E_ENUM_CANNOT_MOVE_NEXT_;
    BOOL v = (pos_ + 1 < n) ? TRUE : FALSE;
    if (!opc_poke_u32(has_next, v)) return E_POINTER;
    pos_++;
    return S_OK;
}

HRESULT WINAPI OpcPartEnumObj::MovePrevious(BOOL *has_previous)
{
    if (!has_previous || !tt_mem_writable(has_previous, sizeof *has_previous)) return E_POINTER;
    if (set_->generation() != gen_) return OPC_E_ENUM_COLLECTION_CHANGED_;
    if (pos_ < 0) return OPC_E_ENUM_CANNOT_MOVE_PREVIOUS_;
    BOOL v = (pos_ - 1 >= 0) ? TRUE : FALSE;
    if (!opc_poke_u32(has_previous, v)) return E_POINTER;
    pos_--;
    return S_OK;
}

HRESULT WINAPI OpcPartEnumObj::GetCurrent(IOpcPart **part)
{
    if (!probe_out(part)) return E_POINTER;
    if (set_->generation_sysv() != gen_) return OPC_E_ENUM_COLLECTION_CHANGED_;
    if (pos_ < 0 || pos_ >= (int64_t)items_.size()) return OPC_E_ENUM_INVALID_POSITION_;
    auto *item = items_[(size_t)pos_];
    return tt::com_publish(part, static_cast<IOpcPart *>(item), item);
}

HRESULT WINAPI OpcPartEnumObj::Clone(IOpcPartEnumerator **enumerator)
{
    if (!probe_out(enumerator)) return E_POINTER;
    if (set_->generation_sysv() != gen_) return OPC_E_ENUM_COLLECTION_CHANGED_;
    std::vector<OpcPartObj *> copy = items_;
    for (auto *p : copy) p->AddRef();
    auto *c = new (std::nothrow) OpcPartEnumObj(set_, gen_, std::move(copy), pos_);
    if (!c) {
        for (auto *p : copy) p->Release();
        return E_OUTOFMEMORY;
    }
    return tt::com_publish_owned(enumerator, static_cast<IOpcPartEnumerator *>(c), c);
}

static HRESULT populate_package_from_stream(IStream_ *stream, OpcPartSetObj *parts, OpcRelationshipSetObj *rels);

class OpcPackageObj final : public tt::Com<OpcPackageObj, IOpcPackage> {
    OpcPartSetObj *parts_;
    OpcRelationshipSetObj *rels_;
    pthread_mutex_t load_lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t load_cv_ = PTHREAD_COND_INITIALIZER;
    enum LoadState : int { LOADED = 0, PENDING = 1, LOADING = 2 };
    int load_state_ = LOADED;
    bool loader_pinned_ = false;
    pthread_t loader_thr_{};
    HRESULT load_hr_ = S_OK;
    LONG own_refs_ = 1;
    tt::ComBoxNode<IStream_> *pending_stream_ = nullptr;

    HRESULT ensure_loaded()
    {
        tt::ComBoxNode<IStream_> *stm = nullptr;
        pthread_t self = pthread_self();
        /* Register load_undo (at_end=true) before load_lock_ so held()/end() are atomic with load_state_ under load_lock_. */
        tt::UnwindUndo load_undo((void *)nullptr, [](void *p) {
            if (!p) return;
            auto *o = static_cast<OpcPackageObj *>(p);
            tt_mutex_lock_plain(&o->load_lock_);
            if (o->loader_pinned_) { tt_pin_drop(&o->load_cv_); o->loader_pinned_ = false; }
            o->load_hr_ = E_FAIL;
            o->load_state_ = LOADED;
            pthread_cond_broadcast(&o->load_cv_);
            tt_mutex_unlock_plain(&o->load_lock_);
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock l(load_lock_);
            while (load_state_ == LOADING) {
                if (pthread_equal(loader_thr_, self) || (loader_pinned_ && tt_pin_count(&load_cv_) != 0)) return E_FAIL;
                if (tt_process_only_exiter()) return E_FAIL;
                tt_cond_wait_look(&load_cv_, &load_lock_);
            }
            if (load_state_ == LOADED) return load_hr_;
            bool pinned = tt_pin_add(&load_cv_);
            stm = pending_stream_;
            pending_stream_ = nullptr;
            load_state_ = LOADING;
            loader_pinned_ = pinned;
            loader_thr_ = self;
            load_undo.held(this);
        }
        /* Drop load_lock_ across guest IStream::Read AppCalls; stm_undo releases stm on SEH unwind. */
        tt::UnwindUndo stm_undo(stm, [](void *p) {
            if (p) static_cast<tt::ComBoxNode<IStream_> *>(p)->release();
        });
        HRESULT hr = stm ? populate_package_from_stream(stm->ptr, parts_, rels_) : E_FAIL;
        {
            tt::SysvScopedLock l(load_lock_);
            if (loader_pinned_) { tt_pin_drop(&load_cv_); loader_pinned_ = false; }
            load_hr_ = hr;
            load_state_ = LOADED;
            pthread_cond_broadcast(&load_cv_);
            load_undo.end();
        }
        stm_undo.end();
        if (stm) stm->release();
        return hr;
    }

public:
    OpcPackageObj(OpcPartSetObj *p, OpcRelationshipSetObj *r, tt::ComBoxNode<IStream_> *lazy_stm = nullptr)
        : parts_(p), rels_(r), load_state_(lazy_stm ? PENDING : LOADED), pending_stream_(lazy_stm)
    {}
    ~OpcPackageObj()
    {
        pthread_cond_destroy(&load_cv_);
        pthread_mutex_destroy(&load_lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<OpcPackageObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->pending_stream_ || self->rels_ || self->parts_) {
            tt::UnwindUndo retry(self, destroy);
            if (tt::ComBoxNode<IStream_> *stm = self->pending_stream_) {
                self->pending_stream_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                stm->release();
            }
            if (OpcRelationshipSetObj *rels = self->rels_) {
                self->rels_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                rels->Release();
            }
            if (OpcPartSetObj *parts = self->parts_) {
                self->parts_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                parts->Release();
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    static HRESULT create(OpcPackageObj **out, tt::ComBoxNode<IStream_> *lazy_stm = nullptr)
    {
        IOpcUri *root = nullptr;
        HRESULT hr = OpcUriObj::create_root(&root);
        if (hr < 0) { if (lazy_stm) lazy_stm->release(); return hr; }
        auto *parts = new (std::nothrow) OpcPartSetObj();
        auto *rels = new (std::nothrow) OpcRelationshipSetObj(root);
        root->Release();
        if (!parts || !rels) {
            if (parts) parts->Release();
            if (rels) rels->Release();
            if (lazy_stm) lazy_stm->release();
            return E_OUTOFMEMORY;
        }
        auto *pkg = new (std::nothrow) OpcPackageObj(parts, rels, lazy_stm);
        if (!pkg) { rels->Release(); parts->Release(); if (lazy_stm) lazy_stm->release(); return E_OUTOFMEMORY; }
        *out = pkg;
        return S_OK;
    }

    HRESULT load_eager(IStream_ *stream)
    {
        return populate_package_from_stream(stream, parts_, rels_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOpcPackage }); }

    HRESULT WINAPI GetPartSet(IOpcPartSet **part_set) override
    {
        if (!probe_out(part_set)) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        HRESULT hr = ensure_loaded();
        if (hr < 0) return hr;
        return tt::com_publish(part_set, static_cast<IOpcPartSet *>(parts_), parts_);
    }

    HRESULT WINAPI GetRelationshipSet(IOpcRelationshipSet **relationship_set) override
    {
        if (!probe_out(relationship_set)) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        HRESULT hr = ensure_loaded();
        if (hr < 0) return hr;
        return tt::com_publish(relationship_set, static_cast<IOpcRelationshipSet *>(rels_), rels_);
    }
};

/* ================================================================== ZIP32 package I/O */

struct ZipEntry {
    std::string name;
    tt::TryBuf raw;
    int32_t compression = OPC_COMPRESSION_NORMAL_;
};

static HRESULT read_stream_all(IStream_ *st, tt::TryBuf &out)
{
    if (!st || !tt_probe_com_slots(st, { 3 })) return E_INVALIDARG;
    return tt_istream_read_all(st, out);
}

static bool deflate_raw(const uint8_t *in, size_t in_len, int level, tt::TryBuf &out)
{
    out = tt::TryBuf();
    z_stream zs = {};
    if (deflateInit2(&zs, level, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) return false;
    uint8_t dummy_in = 0;
    uint8_t chunk[2048];
    size_t off = 0;
    int r = Z_OK;
    do {
        size_t rem = in_len - off;
        uInt step = (uInt)(rem > 0x40000000u ? 0x40000000u : rem);
        int flush = (off + step == in_len) ? Z_FINISH : Z_NO_FLUSH;
        zs.next_in = step ? const_cast<Bytef *>(in + off) : &dummy_in;
        zs.avail_in = step;
        off += step;
        do {
            zs.next_out = chunk;
            zs.avail_out = sizeof chunk;
            r = deflate(&zs, flush);
            if (r == Z_BUF_ERROR && flush == Z_NO_FLUSH && zs.avail_in == 0 && zs.avail_out == sizeof chunk) break;
            if (r != Z_OK && r != Z_STREAM_END) { deflateEnd(&zs); return false; }
            size_t have = sizeof chunk - zs.avail_out;
            if (have && !out.append(chunk, have)) { deflateEnd(&zs); return false; }
        } while (flush == Z_FINISH ? (r != Z_STREAM_END) : (zs.avail_in > 0 || zs.avail_out == 0));
    } while (r != Z_STREAM_END);
    deflateEnd(&zs);
    return true;
}

static bool inflate_raw(const uint8_t *in, size_t in_len, size_t expected_out, tt::TryBuf &out)
{
    out = tt::TryBuf();
    z_stream zs = {};
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) return false;
    uint8_t dummy = 0;
    uint8_t chunk[2048];
    size_t off = 0;
    int r = Z_OK;
    for (;;) {
        if (zs.avail_in == 0) {
            size_t rem = in_len - off;
            uInt step = (uInt)(rem > 0x40000000u ? 0x40000000u : rem);
            zs.next_in = step ? const_cast<Bytef *>(in + off) : &dummy;
            zs.avail_in = step;
            off += step;
        }
        zs.next_out = chunk;
        zs.avail_out = sizeof chunk;
        r = inflate(&zs, Z_NO_FLUSH);
        if (r != Z_OK && r != Z_STREAM_END) { inflateEnd(&zs); return false; }
        size_t have = sizeof chunk - zs.avail_out;
        if (have) {
            if (have > expected_out - out.size() || !out.append(chunk, have)) { inflateEnd(&zs); return false; }
        }
        if (r == Z_STREAM_END) break;
        if (zs.avail_in == 0 && off == in_len && have == 0) { inflateEnd(&zs); return false; }
    }
    inflateEnd(&zs);
    return out.size() == expected_out;
}

static HRESULT stream_write_all(IStream_ *dst, const void *ptr, size_t len, uint64_t &written_off)
{
    if (len > 0xFFFFFFFFu || written_off > 0xFFFFFFFFu - len) return E_FAIL;
    return tt_istream_write_all(dst, ptr, len, &written_off);
}

static HRESULT write_zip_entries(IStream_ *dst, const std::vector<ZipEntry> &entries)
{
    if (!tt_probe_com_iface(dst, 5, true)) return E_INVALIDARG;
    if (entries.size() > 0xFFFFu) return E_FAIL;
    struct CdRec {
        std::string name;
        uint16_t flags, method;
        uint32_t crc, comp_sz, uncomp_sz, lfh_off;
    };
    struct ZipWriteBufs {
        std::vector<CdRec> cd;
        tt::TryBuf comp;
    };
    tt::Box<ZipWriteBufs> zb;
    if (!zb) return E_OUTOFMEMORY;
    std::vector<CdRec> &cd = zb->cd;
    cd.reserve(entries.size());
    uint64_t off = 0;

    for (const auto &e : entries) {
        if (e.name.size() > 0xFFFFu || e.raw.size() > 0xFFFFFFFFu) return E_INVALIDARG;
        const uint8_t *raw_p = (const uint8_t *)e.raw.data();
        uint32_t crc = tt_crc32(raw_p, e.raw.size());
        uint16_t method = 0, flags = 0;
        const uint8_t *payload = raw_p;
        size_t payload_sz = e.raw.size();
        tt::TryBuf &comp = zb->comp;
        comp = tt::TryBuf();

        if (e.compression != OPC_COMPRESSION_NONE_) {
            int zlvl = Z_DEFAULT_COMPRESSION;
            uint16_t gpbf = 0;
            if (e.compression == OPC_COMPRESSION_MAXIMUM_) { zlvl = Z_BEST_COMPRESSION; gpbf = 0x0002; }
            else if (e.compression == OPC_COMPRESSION_FAST_) { zlvl = 3; gpbf = 0x0004; }
            else if (e.compression == OPC_COMPRESSION_SUPERFAST_) { zlvl = 1; gpbf = 0x0006; }
            if (!deflate_raw(raw_p, e.raw.size(), zlvl, comp)) return OPC_E_ZIP_COMPRESSION_FAILED_;
            method = 8;
            flags = gpbf;
            payload = (const uint8_t *)comp.data();
            payload_sz = comp.size();
        }
        uint64_t next_sz = off + 30u + e.name.size() + payload_sz;
        if (off > 0xFFFFFFFFu || payload_sz > 0xFFFFFFFFu || next_sz > 0xFFFFFFFFu) return E_FAIL;
        uint32_t lfh_off = (uint32_t)off;
        uint8_t lfh[30];
        tt_wr32_le(lfh + 0,  0x04034B50u);
        tt_wr16_le(lfh + 4,  20);
        tt_wr16_le(lfh + 6,  flags);
        tt_wr16_le(lfh + 8,  method);
        tt_wr16_le(lfh + 10, 0);
        tt_wr16_le(lfh + 12, 0);
        tt_wr32_le(lfh + 14, crc);
        tt_wr32_le(lfh + 18, (uint32_t)payload_sz);
        tt_wr32_le(lfh + 22, (uint32_t)e.raw.size());
        tt_wr16_le(lfh + 26, (uint16_t)e.name.size());
        tt_wr16_le(lfh + 28, 0);
        HRESULT hr = stream_write_all(dst, lfh, sizeof lfh, off);
        if (hr >= 0 && !e.name.empty()) hr = stream_write_all(dst, e.name.data(), e.name.size(), off);
        if (hr >= 0 && payload_sz) hr = stream_write_all(dst, payload, payload_sz, off);
        if (hr < 0) return hr;
        cd.push_back({ e.name, flags, method, crc, (uint32_t)payload_sz, (uint32_t)e.raw.size(), lfh_off });
    }

    if (off > 0xFFFFFFFFu) return E_FAIL;
    uint32_t cd_off = (uint32_t)off;
    for (const auto &c : cd) {
        if (off + 46u + c.name.size() + 22u > 0xFFFFFFFFu) return E_FAIL;
        uint8_t ch[46];
        tt_wr32_le(ch + 0,  0x02014B50u);
        tt_wr16_le(ch + 4,  20);
        tt_wr16_le(ch + 6,  20);
        tt_wr16_le(ch + 8,  c.flags);
        tt_wr16_le(ch + 10, c.method);
        tt_wr16_le(ch + 12, 0);
        tt_wr16_le(ch + 14, 0);
        tt_wr32_le(ch + 16, c.crc);
        tt_wr32_le(ch + 20, c.comp_sz);
        tt_wr32_le(ch + 24, c.uncomp_sz);
        tt_wr16_le(ch + 28, (uint16_t)c.name.size());
        tt_wr16_le(ch + 30, 0);
        tt_wr16_le(ch + 32, 0);
        tt_wr16_le(ch + 34, 0);
        tt_wr16_le(ch + 36, 0);
        tt_wr32_le(ch + 38, 0);
        tt_wr32_le(ch + 42, c.lfh_off);
        HRESULT hr = stream_write_all(dst, ch, sizeof ch, off);
        if (hr >= 0 && !c.name.empty()) hr = stream_write_all(dst, c.name.data(), c.name.size(), off);
        if (hr < 0) return hr;
    }
    if (off - cd_off > 0xFFFFFFFFu || off + 22u > 0xFFFFFFFFu) return E_FAIL;
    uint32_t cd_sz = (uint32_t)(off - cd_off);
    uint8_t eocd[22];
    tt_wr32_le(eocd + 0,  0x06054B50u);
    tt_wr16_le(eocd + 4,  0);
    tt_wr16_le(eocd + 6,  0);
    tt_wr16_le(eocd + 8,  (uint16_t)cd.size());
    tt_wr16_le(eocd + 10, (uint16_t)cd.size());
    tt_wr32_le(eocd + 12, cd_sz);
    tt_wr32_le(eocd + 16, cd_off);
    tt_wr16_le(eocd + 20, 0);
    return stream_write_all(dst, eocd, sizeof eocd, off);
}

/* Advance sequentially through XML tags, skipping <!-- ... --> comments and quoted attribute values. */
static bool next_xml_element(const std::string &xml, size_t &pos, std::string &elem_name,
                             std::vector<std::pair<std::string, std::string>> &attrs)
{
    attrs.clear();
    elem_name.clear();
    const size_t n = xml.size();
    while (pos < n) {
        size_t lt = xml.find('<', pos);
        if (lt == std::string::npos) { pos = n; return false; }
        if (lt + 3 < n && xml.compare(lt, 4, "<!--") == 0) {
            size_t ce = xml.find("-->", lt + 4);
            pos = (ce == std::string::npos) ? n : ce + 3;
            continue;
        }
        if (lt + 1 < n && (xml[lt + 1] == '?' || xml[lt + 1] == '!' || xml[lt + 1] == '/')) {
            size_t gt = xml.find('>', lt + 2);
            pos = (gt == std::string::npos) ? n : gt + 1;
            continue;
        }
        size_t i = lt + 1;
        while (i < n && !isspace((unsigned char)xml[i]) && xml[i] != '>' && xml[i] != '/') i++;
        elem_name = xml.substr(lt + 1, i - (lt + 1));
        while (i < n) {
            while (i < n && isspace((unsigned char)xml[i])) i++;
            if (i >= n) break;
            if (xml[i] == '>') { i++; break; }
            if (xml[i] == '/') {
                if (i + 1 < n && xml[i + 1] == '>') { i += 2; break; }
                i++;
                continue;
            }
            size_t ks = i;
            while (i < n && !isspace((unsigned char)xml[i]) && xml[i] != '=' && xml[i] != '>' && xml[i] != '/') i++;
            std::string key = xml.substr(ks, i - ks);
            while (i < n && isspace((unsigned char)xml[i])) i++;
            if (i >= n || xml[i] != '=') {
                if (i < n && xml[i] != '>' && xml[i] != '/') i++;
                continue;
            }
            i++; /* '=' */
            while (i < n && isspace((unsigned char)xml[i])) i++;
            if (i < n && (xml[i] == '"' || xml[i] == '\'')) {
                char q = xml[i++];
                size_t vs = i;
                while (i < n && xml[i] != q) i++;
                std::string val = xml_unescape(xml.substr(vs, i - vs));
                if (i < n) i++; /* closing quote */
                attrs.push_back({ std::move(key), std::move(val) });
            } else {
                size_t vs = i;
                while (i < n && !isspace((unsigned char)xml[i]) && xml[i] != '>' && xml[i] != '/') i++;
                attrs.push_back({ std::move(key), xml_unescape(xml.substr(vs, i - vs)) });
            }
        }
        pos = i;
        if (!elem_name.empty()) return true;
    }
    return false;
}

static bool find_xml_attr(const std::vector<std::pair<std::string, std::string>> &attrs,
                          const char *name, std::string &out)
{
    for (const auto &kv : attrs) {
        if (tt_ascii_ieq(kv.first.c_str(), name)) { out = kv.second; return true; }
    }
    return false;
}

static void parse_rels_xml(const std::string &xml, IOpcRelationshipSet *relset)
{
    size_t pos = 0;
    std::string elem;
    std::vector<std::pair<std::string, std::string>> attrs;
    while (next_xml_element(xml, pos, elem, attrs)) {
        if (!tt_ascii_ieq(elem.c_str(), "Relationship")) continue;
        std::string id, type, target, mode;
        if (!find_xml_attr(attrs, "Id", id) || !find_xml_attr(attrs, "Type", type) ||
            !find_xml_attr(attrs, "Target", target))
            continue;
        find_xml_attr(attrs, "TargetMode", mode);
        DWORD tmode = (tt_ascii_ieq(mode.c_str(), "External"))
                      ? OPC_URI_TARGET_MODE_EXTERNAL_ : OPC_URI_TARGET_MODE_INTERNAL_;
        std::u16string uid = tt_utf8_to_u16(id), utype = tt_utf8_to_u16(type), utgt = tt_utf8_to_u16(target);
        IUri *turi = nullptr;
        if (urlmon_create_uri((const WCHAR *)utgt.c_str(), URI_CREATE_ALLOW_RELATIVE_, &turi) == S_OK && turi) {
            IOpcRelationship *rel = nullptr;
            if (relset->CreateRelationship((const WCHAR *)uid.c_str(), (const WCHAR *)utype.c_str(), turi, tmode, &rel) == S_OK && rel)
                rel->Release();
            turi->Release();
        }
    }
}

/* ================================================================== IOpcFactory */

class OpcFactoryObj final : public tt::Com<OpcFactoryObj, IOpcFactory> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOpcFactory }); }

    HRESULT WINAPI CreatePackageRootUri(IOpcUri **uri) override
    {
        return OpcUriObj::create_root(uri);
    }

    HRESULT WINAPI CreatePartUri(const WCHAR *uri, IOpcPartUri **part_uri) override
    {
        if (!probe_out(part_uri)) return E_POINTER;
        if (!uri) return E_POINTER;
        std::u16string s;
        if (!tt_read_guest_wstr(uri, s)) return E_INVALIDARG;
        return OpcUriObj::create_part_u16(s, part_uri);
    }

    HRESULT WINAPI CreateStreamOnFile(const WCHAR *filename, DWORD io_mode, void *sa, DWORD flags, IStream_ **stream) override
    {
        if (!probe_out(stream)) return E_POINTER;
        if (!filename) return E_POINTER;
        if (io_mode != OPC_STREAM_IO_READ_ && io_mode != OPC_STREAM_IO_WRITE_) return E_INVALIDARG;
        std::u16string path;
        if (!tt_read_guest_wstr(filename, path)) return E_INVALIDARG;

        DWORD access = (io_mode == OPC_STREAM_IO_READ_) ? 0x80000000u /* GENERIC_READ */ : 0x40000000u /* GENERIC_WRITE */;
        DWORD share  = 0x00000001u /* FILE_SHARE_READ */;
        DWORD disp   = (io_mode == OPC_STREAM_IO_READ_) ? 3u /* OPEN_EXISTING */ : 2u /* CREATE_ALWAYS */;
        auto cf = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))TT_CACHED_FN("kernel32", "CreateFileW");
        HANDLE h = cf((const WCHAR *)path.c_str(), access, share, sa, disp, flags, nullptr);
        if (h == (HANDLE)(LONG_PTR)-1) {
            DWORD err = ((DWORD (WINAPI *)(void))TT_CACHED_FN("kernel32", "GetLastError"))();
            return hr_from_win32(err);
        }
        auto *st = new (std::nothrow) OpcFileStream(h, io_mode);
        if (!st || !st->ok()) {
            if (st) st->Release();
            else ((BOOL (WINAPI *)(HANDLE))TT_CACHED_FN("kernel32", "CloseHandle"))(h);
            return E_OUTOFMEMORY;
        }
        return tt::com_publish_owned(stream, static_cast<IStream_ *>(st), st);
    }

    HRESULT WINAPI CreatePackage(IOpcPackage **package) override
    {
        if (!probe_out(package)) return E_POINTER;
        OpcPackageObj *pkg = nullptr;
        HRESULT hr = OpcPackageObj::create(&pkg);
        if (hr < 0) return hr;
        return tt::com_publish_owned(package, static_cast<IOpcPackage *>(pkg), pkg);
    }

    HRESULT WINAPI WritePackageToStream(IOpcPackage *package, DWORD, IStream_ *stream) override
    {
        if (!package || !stream) return E_POINTER;
        if (!tt_probe_com_iface(package, 5, true) || !tt_probe_com_iface(stream, 5, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        auto hold_com = [&](auto *p) {
            using T = std::remove_pointer_t<decltype(p)>;
            refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<T *>(x)); });
        };

        IOpcPartSet *partset = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = package->GetPartSet(&partset); }
        if (hr < 0) return hr;
        if (partset) hold_com(partset);
        if (!tt_probe_com_iface(partset, 8, true)) return E_FAIL;
        IOpcRelationshipSet *pkg_rels = nullptr;
        { tt::AppCall app; hr = package->GetRelationshipSet(&pkg_rels); }
        if (hr < 0) return hr;
        if (pkg_rels) hold_com(pkg_rels);
        if (!tt_probe_com_iface(pkg_rels, 10, true)) return E_FAIL;

        struct WriteState {
            std::vector<ZipEntry> entries;
            std::string ct_xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                                 "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">";
            std::u16string raw_u16, rraw;
            std::string uri_u8, rname;
            ZipEntry ze;
        };
        tt::Box<WriteState> ws;
        if (!ws) return E_OUTOFMEMORY;
        std::vector<ZipEntry> &entries = ws->entries;
        std::string &ct_xml = ws->ct_xml;
        bool has_rels = false;

        auto collect_rels = [&](IOpcRelationshipSet *rs, std::string_view zip_path) -> HRESULT {
            if (!tt_probe_com_iface(rs, 10, true)) return E_FAIL;
            IOpcRelationshipEnumerator *re = nullptr;
            HRESULT rhr = E_FAIL;
            { tt::AppCall app; rhr = rs->GetEnumerator(&re); }
            if (rhr < 0) return rhr;
            if (re) hold_com(re);
            if (!tt_probe_com_iface(re, 7, true)) { if (re) refs.undo(re); return E_FAIL; }
            BOOL any = FALSE;
            { tt::AppCall app; rhr = re->MoveNext(&any); }
            refs.undo(re);
            if (rhr < 0 || !any) return rhr;
            IStream_ *rst = nullptr;
            { tt::AppCall app; rhr = rs->GetRelationshipsContentStream(&rst); }
            if (rhr < 0) return rhr;
            if (rst) hold_com(rst);
            ws->ze = ZipEntry{};
            ws->ze.name.assign(zip_path.data(), zip_path.size());
            ws->ze.compression = OPC_COMPRESSION_NORMAL_;
            rhr = read_stream_all(rst, ws->ze.raw);
            if (rst) refs.undo(rst);
            if (rhr < 0) return rhr;
            has_rels = true;
            entries.push_back(std::move(ws->ze));
            return S_OK;
        };

        hr = collect_rels(pkg_rels, "_rels/.rels");
        refs.undo(pkg_rels);
        if (hr < 0) return hr;

        IOpcPartEnumerator *pe = nullptr;
        { tt::AppCall app; hr = partset->GetEnumerator(&pe); }
        if (hr >= 0 && pe) hold_com(pe);
        refs.undo(partset);
        if (hr < 0) return hr;
        if (!tt_probe_com_iface(pe, 7, true)) return E_FAIL;

        for (;;) {
            BOOL has_next = FALSE;
            { tt::AppCall app; hr = pe->MoveNext(&has_next); }
            if (hr < 0 || !has_next) break;
            IOpcPart *part = nullptr;
            { tt::AppCall app; hr = pe->GetCurrent(&part); }
            if (hr < 0) break;
            if (part) hold_com(part);
            if (!tt_probe_com_iface(part, 8, true)) { hr = E_FAIL; if (part) refs.undo(part); break; }

            IOpcPartUri *puri = nullptr;
            WCHAR *ctype_w = nullptr;
            int32_t comp = OPC_COMPRESSION_NORMAL_;
            IStream_ *cst = nullptr;
            IOpcRelationshipSet *prels = nullptr;

            { tt::AppCall app; hr = part->GetName(&puri); }
            if (puri) hold_com(puri);
            if (hr >= 0) { tt::AppCall app; hr = part->GetContentType(&ctype_w); }
            if (ctype_w) refs.hold(ctype_w, [](void *x) { tt_CoTaskMemFree(x); });
            if (hr >= 0) { tt::AppCall app; hr = part->GetCompressionOptions(&comp); }
            if (hr >= 0) { tt::AppCall app; hr = part->GetContentStream(&cst); }
            if (cst) hold_com(cst);

            if (hr >= 0) {
                ws->raw_u16.clear();
                if (get_uri_raw_u16(puri, ws->raw_u16) && !ws->raw_u16.empty()) {
                    ws->uri_u8 = tt_u16_to_utf8(ws->raw_u16);
                    ws->ze = ZipEntry{};
                    ws->ze.name = (ws->uri_u8[0] == '/') ? ws->uri_u8.substr(1) : ws->uri_u8;
                    ws->ze.compression = comp;
                    hr = read_stream_all(cst, ws->ze.raw);
                    if (hr >= 0) {
                        std::u16string ctype_u16;
                        if (ctype_w) tt_read_guest_wstr(ctype_w, ctype_u16);
                        entries.push_back(std::move(ws->ze));
                        ct_xml.append("<Override PartName=\"");
                        append_xml_escaped(ct_xml, ws->uri_u8);
                        ct_xml.append("\" ContentType=\"");
                        append_xml_escaped(ct_xml, tt_u16_to_utf8(ctype_u16));
                        ct_xml.append("\"/>");
                    }
                    HRESULT rhr = E_FAIL;
                    if (hr >= 0) { tt::AppCall app; rhr = part->GetRelationshipSet(&prels); }
                    if (prels) hold_com(prels);
                    if (hr >= 0 && rhr == S_OK && prels) {
                        IOpcPartUri *ruri = nullptr;
                        HRESULT uhr = E_FAIL;
                        if (tt_probe_com_iface(puri, 29, true)) { tt::AppCall app; uhr = puri->GetRelationshipsPartUri(&ruri); }
                        if (ruri) hold_com(ruri);
                        if (uhr == S_OK && ruri) {
                            ws->rraw.clear();
                            if (get_uri_raw_u16(ruri, ws->rraw) && !ws->rraw.empty()) {
                                ws->rname = tt_u16_to_utf8(ws->rraw);
                                if (!ws->rname.empty() && ws->rname[0] == '/') ws->rname.erase(0, 1);
                                hr = collect_rels(prels, ws->rname);
                            }
                        }
                        if (ruri) refs.undo(ruri);
                    }
                    if (prels) refs.undo(prels);
                }
            }
            if (cst) refs.undo(cst);
            if (ctype_w) refs.undo(ctype_w);
            if (puri) refs.undo(puri);
            refs.undo(part);
            if (hr < 0) break;
        }
        refs.undo(pe);
        if (hr < 0) return hr;

        if (has_rels) {
            ct_xml.append("<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>");
        }
        ct_xml.append("</Types>");
        ws->ze = ZipEntry{};
        ws->ze.name = "[Content_Types].xml";
        ws->ze.compression = OPC_COMPRESSION_NORMAL_;
        if (!ws->ze.raw.append(ct_xml.data(), ct_xml.size())) return E_OUTOFMEMORY;
        entries.insert(entries.begin(), std::move(ws->ze));

        return write_zip_entries(stream, entries);
    }

    HRESULT WINAPI ReadPackageFromStream(IStream_ *stream, DWORD flags, IOpcPackage **package) override
    {
        if (!probe_out(package)) return E_POINTER;
        if (!stream) return E_POINTER;
        if (!tt_probe_com_iface(stream, 4, true)) return E_INVALIDARG;

        if (flags & OPC_VALIDATE_ON_LOAD_) {
            OpcPackageObj *pkg = nullptr;
            HRESULT hr = OpcPackageObj::create(&pkg);
            if (hr < 0) return hr;
            tt::CallRefs refs;
            refs.hold(pkg);
            hr = pkg->load_eager(stream);
            if (hr < 0) return hr;
            if (!opc_poke_ptr(package, static_cast<IOpcPackage *>(pkg))) return E_POINTER;
            refs.give(pkg);
            return S_OK;
        }

        /* Win11 26100 (OPC_READ_DEFAULT): defer ZIP/EOCD/part parsing until first package access. */
        auto *snode = tt::ComBoxNode<IStream_>::retain(stream);
        if (!snode) return E_OUTOFMEMORY;
        OpcPackageObj *pkg = nullptr;
        HRESULT hr = OpcPackageObj::create(&pkg, snode);
        if (hr < 0) return hr;
        return tt::com_publish_owned(package, static_cast<IOpcPackage *>(pkg), pkg);
    }

    HRESULT WINAPI CreateDigitalSignatureManager(IOpcPackage *package, void **signature_manager) override;
};

static HRESULT populate_package_from_stream(IStream_ *stream, OpcPartSetObj *partset, OpcRelationshipSetObj *pkg_rels)
{
        tt::Box<tt::TryBuf> data_box;
        if (!data_box) return E_OUTOFMEMORY;
        tt::TryBuf &data = *data_box;
        HRESULT hr = read_stream_all(stream, data);
        if (hr < 0) return hr;
        if (data.size() < 22) return OPC_E_ZIP_MISSING_EOCD_;
        const uint8_t *dp = (const uint8_t *)data.data();

        /* Scan backward for End of Central Directory signature 0x06054b50 */
        size_t min_off = data.size() > 65557 ? data.size() - 65557 : 0;
        size_t eocd = SIZE_MAX;
        for (size_t i = data.size() - 22; ; i--) {
            if (tt_rd32_le(dp + i) == 0x06054B50u) {
                uint16_t clen = tt_rd16_le(dp + i + 20);
                if (i + 22 + clen == data.size()) { eocd = i; break; }
            }
            if (i == min_off) break;
        }
        if (eocd == SIZE_MAX) return OPC_E_ZIP_MISSING_EOCD_;

        uint16_t cd_count = tt_rd16_le(dp + eocd + 10);
        uint32_t cd_size  = tt_rd32_le(dp + eocd + 12);
        uint32_t cd_off   = tt_rd32_le(dp + eocd + 16);
        if ((uint64_t)cd_off + cd_size > eocd) return OPC_E_ZIP_CORRUPTED_ARCHIVE_;
        if ((uint64_t)cd_count * 46u > cd_size) return OPC_E_ZIP_CORRUPTED_ARCHIVE_;

        std::vector<ZipEntry> entries;
        if (!tt::try_vec_grow(entries, cd_count)) return E_OUTOFMEMORY;
        size_t off = cd_off;
        for (uint16_t i = 0; i < cd_count; i++) {
            if (off + 46 > (size_t)cd_off + cd_size) return OPC_E_ZIP_CORRUPTED_ARCHIVE_;
            const uint8_t *h = dp + off;
            if (tt_rd32_le(h) != 0x02014B50u) return OPC_E_ZIP_CORRUPTED_ARCHIVE_;
            uint16_t flags     = tt_rd16_le(h + 8);
            uint16_t method    = tt_rd16_le(h + 10);
            uint32_t crc       = tt_rd32_le(h + 16);
            uint32_t comp_sz   = tt_rd32_le(h + 20);
            uint32_t uncomp_sz = tt_rd32_le(h + 24);
            uint16_t nlen      = tt_rd16_le(h + 28);
            uint16_t elen      = tt_rd16_le(h + 30);
            uint16_t clen      = tt_rd16_le(h + 32);
            uint32_t lfh_off   = tt_rd32_le(h + 42);
            if (off + 46 + nlen + elen + clen > (size_t)cd_off + cd_size) return OPC_E_ZIP_CORRUPTED_ARCHIVE_;
            std::string name;
            if (!tt::try_str_reserve(name, nlen)) return E_OUTOFMEMORY;
            name.assign((const char *)h + 46, nlen);
            off += 46 + nlen + elen + clen;

            if ((uint64_t)lfh_off + 30 > data.size()) return OPC_E_ZIP_CORRUPTED_ARCHIVE_;
            const uint8_t *lh = dp + lfh_off;
            if (tt_rd32_le(lh) != 0x04034B50u) return OPC_E_ZIP_CORRUPTED_ARCHIVE_;
            uint16_t lnlen = tt_rd16_le(lh + 26);
            uint16_t lelen = tt_rd16_le(lh + 28);
            uint64_t pay_off = (uint64_t)lfh_off + 30 + lnlen + lelen;
            if (pay_off + comp_sz > data.size()) return OPC_E_ZIP_CORRUPTED_ARCHIVE_;

            ZipEntry ze;
            ze.name = std::move(name);
            if (method == 0) {
                if (comp_sz != uncomp_sz) return OPC_E_ZIP_CORRUPTED_ARCHIVE_;
                ze.compression = OPC_COMPRESSION_NONE_;
                if (!ze.raw.append(dp + pay_off, comp_sz)) return E_OUTOFMEMORY;
            } else if (method == 8) {
                uint16_t bits = (flags >> 1) & 3u;
                ze.compression = (bits == 0) ? OPC_COMPRESSION_NORMAL_
                               : (bits == 1) ? OPC_COMPRESSION_MAXIMUM_
                               : (bits == 2) ? OPC_COMPRESSION_FAST_
                                             : OPC_COMPRESSION_SUPERFAST_;
                if (!inflate_raw(dp + pay_off, comp_sz, uncomp_sz, ze.raw))
                    return OPC_E_ZIP_CORRUPTED_ARCHIVE_;
            } else {
                return OPC_E_ZIP_CORRUPTED_ARCHIVE_;
            }
            if (tt_crc32((const uint8_t *)ze.raw.data(), ze.raw.size()) != crc) return OPC_E_ZIP_CORRUPTED_ARCHIVE_;
            entries.push_back(std::move(ze));
        }

        /* Find and parse [Content_Types].xml */
        std::vector<std::pair<std::string, std::string>> defaults;
        std::vector<std::pair<std::string, std::string>> overrides;
        bool found_ct = false;
        for (const auto &e : entries) {
            if (tt_ascii_ieq(e.name.c_str(), "[Content_Types].xml")) {
                found_ct = true;
                std::string xml((const char *)e.raw.data(), e.raw.size());
                size_t pos = 0;
                std::string elem;
                std::vector<std::pair<std::string, std::string>> attrs;
                while (next_xml_element(xml, pos, elem, attrs)) {
                    if (tt_ascii_ieq(elem.c_str(), "Default")) {
                        std::string ext, ct;
                        if (find_xml_attr(attrs, "Extension", ext) && find_xml_attr(attrs, "ContentType", ct))
                            defaults.push_back({ tt_ascii_lower_str(ext), ct });
                    } else if (tt_ascii_ieq(elem.c_str(), "Override")) {
                        std::string pn, ct;
                        if (find_xml_attr(attrs, "PartName", pn) && find_xml_attr(attrs, "ContentType", ct))
                            overrides.push_back({ tt_ascii_lower_str(pn), ct });
                    }
                }
                break;
            }
        }
        if (!found_ct) return OPC_E_MISSING_CONTENT_TYPES_;

        auto resolve_ct = [&](const std::string &part_uri_slash) -> std::string {
            std::string low = tt_ascii_lower_str(part_uri_slash);
            for (const auto &kv : overrides) if (kv.first == low) return kv.second;
            size_t dot = low.rfind('.');
            size_t sl  = low.rfind('/');
            if (dot != std::string::npos && (sl == std::string::npos || dot > sl)) {
                std::string ext = low.substr(dot + 1);
                for (const auto &kv : defaults) if (kv.first == ext) return kv.second;
            }
            return std::string();
        };

        std::vector<const ZipEntry *> rels_entries;
        for (const auto &e : entries) {
            if (tt_ascii_ieq(e.name.c_str(), "[Content_Types].xml")) continue;
            std::u16string uname = tt_utf8_to_u16(e.name);
            IOpcPartUri *puri = nullptr;
            hr = OpcUriObj::create_part_u16(uname, &puri);
            if (hr < 0) return hr;

            BOOL is_rel = FALSE;
            puri->IsRelationshipsPartUri(&is_rel);
            if (is_rel) {
                rels_entries.push_back(&e);
                puri->Release();
                continue;
            }

            std::u16string norm;
            get_uri_raw_u16(puri, norm);
            std::string ctype = resolve_ct(tt_u16_to_utf8(norm));
            std::u16string ctype_u16 = tt_utf8_to_u16(ctype);

            IOpcPart *part = nullptr;
            hr = partset->CreatePart(puri, (const WCHAR *)ctype_u16.c_str(), e.compression, &part);
            puri->Release();
            if (hr < 0) return hr;

            if (e.raw.size() > 0) {
                IStream_ *cst = nullptr;
                hr = part->GetContentStream(&cst);
                if (hr >= 0 && cst) {
                    hr = tt_istream_write_all(cst, e.raw.data(), e.raw.size());
                    cst->Release();
                }
            }
            part->Release();
            if (hr < 0) return hr;
        }

        /* Populate relationship sets from any .rels entries in the archive. */
        for (const ZipEntry *re : rels_entries) {
            IOpcPartUri *ruri = nullptr;
            if (OpcUriObj::create_part_u16(tt_utf8_to_u16(re->name), &ruri) != S_OK) continue;
            IOpcUri *src = nullptr;
            if (ruri->GetSourceUri(&src) == S_OK && src) {
                IOpcPartUri *src_part = nullptr;
                IOpcRelationshipSet *rs = nullptr;
                if (src->QueryInterface(IID_IOpcPartUri, (void **)&src_part) == S_OK && src_part) {
                    IOpcPart *p = nullptr;
                    if (partset->GetPart(src_part, &p) == S_OK && p) {
                        p->GetRelationshipSet(&rs);
                        p->Release();
                    }
                    src_part->Release();
                } else {
                    pkg_rels->AddRef();
                    rs = pkg_rels;
                }
                if (rs) {
                    std::string xml((const char *)re->raw.data(), re->raw.size());
                    parse_rels_xml(xml, rs);
                    rs->Release();
                }
                src->Release();
            }
            ruri->Release();
        }
        return S_OK;
}

/* ================================================================== Digital Signature Manager */

static constexpr char16_t kSigOriginRelType[] = u"http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin";
static constexpr char16_t kSigRelType[] = u"http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/signature";
static constexpr char16_t kSigOriginContentType[] = u"application/vnd.openxmlformats-package.digital-signature-origin";
static constexpr char16_t kSigXmlContentType[] = u"application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml";
static constexpr char16_t kDefaultSigOriginUri[] = u"/package/services/digital-signature/origin.psdsor";

static std::string extract_xml_attr(const std::string &xml, const char *tag_prefix, const char *attr)
{
    size_t pos = xml.find(tag_prefix);
    if (pos == std::string::npos) return {};
    size_t gt = xml.find('>', pos);
    if (gt == std::string::npos) return {};
    std::string head = xml.substr(pos, gt - pos);
    std::string pat = std::string(attr) + "=\"";
    size_t ap = head.find(pat);
    if (ap == std::string::npos) return {};
    ap += pat.size();
    size_t end = head.find('"', ap);
    if (end == std::string::npos) return {};
    return xml_unescape(head.substr(ap, end - ap));
}

static std::string extract_xml_elem_text(const std::string &xml, const char *tag)
{
    std::string open = std::string("<") + tag;
    size_t p = xml.find(open);
    if (p == std::string::npos) return {};
    size_t gt = xml.find('>', p + open.size());
    if (gt == std::string::npos) return {};
    std::string close = std::string("</") + tag + ">";
    size_t end = xml.find(close, gt + 1);
    if (end == std::string::npos) return {};
    return xml_unescape(xml.substr(gt + 1, end - (gt + 1)));
}

static WCHAR *opc_co_dup_u8(const std::string &s)
{
    std::u16string u = tt_utf8_to_u16(s);
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc((u.size() + 1) * sizeof(WCHAR));
    if (!p) return nullptr;
    if (!u.empty()) memcpy(p, u.data(), u.size() * sizeof(WCHAR));
    p[u.size()] = 0;
    return p;
}

class OpcDigitalSignatureObj final : public tt::Com<OpcDigitalSignatureObj, IOpcDigitalSignature> {
    LONG own_refs_ = 1;
    tt::ComBox<IOpcPartUri> uri_;
    std::string xml_;

    OpcDigitalSignatureObj(tt::ComBoxNode<IOpcPartUri> *uri_node, std::string &&xml)
        : uri_(uri_node), xml_(std::move(xml)) {}

public:
    ~OpcDigitalSignatureObj() { (void)uri_.detach(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<OpcDigitalSignatureObj *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *n = self->uri_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            retry.end();
        } else {
            (void)self->uri_.detach();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    static OpcDigitalSignatureObj *create(IOpcPartUri *uri, std::string &xml)
    {
        tt::ComBoxNode<IOpcPartUri> *node = nullptr;
        if (uri) {
            node = tt::ComBoxNode<IOpcPartUri>::retain(uri);
            if (!node) return nullptr;
        }
        auto *obj = new (std::nothrow) OpcDigitalSignatureObj(node, std::move(xml));
        if (!obj && node) node->release();
        return obj;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOpcDigitalSignature }); }

    HRESULT WINAPI GetNamespaces(WCHAR ***prefixes, WCHAR ***namespaces, uint32_t *count) override
    {
        if (!prefixes || !namespaces || !count ||
            !tt_mem_writable(prefixes, sizeof *prefixes) ||
            !tt_mem_writable(namespaces, sizeof *namespaces) ||
            !tt_mem_writable(count, sizeof *count))
            return E_POINTER;
        if (!tt::com_clear(prefixes) || !tt::com_clear(namespaces) || !opc_poke_u32(count, 0u))
            return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI GetSignatureId(WCHAR **signatureId) override
    {
        if (!probe_out(signatureId)) return E_POINTER;
        std::string id = extract_xml_attr(xml_, "<Signature", "Id");
        WCHAR *s = opc_co_dup_u8(id);
        if (!s) return E_OUTOFMEMORY;
        if (!opc_poke_ptr(signatureId, s)) { tt_CoTaskMemFree(s); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI GetSignaturePartName(IOpcPartUri **signaturePartName) override
    {
        if (!probe_out(signaturePartName)) return E_POINTER;
        IOpcPartUri *u = uri_.get();
        if (!u) return E_FAIL;
        tt::CallRefs out_ref;
        {
            tt::SelfPin<OpcDigitalSignatureObj> self_pin(this);
            if (!tt::com_addref_safe(u)) return E_FAIL;
            out_ref.hold(u, [](void *p) { tt::com_release_safe(static_cast<IOpcPartUri *>(p)); });
        }
        if (!opc_poke_ptr(signaturePartName, u)) return E_POINTER;
        out_ref.give(u);
        return S_OK;
    }

    HRESULT WINAPI GetSignatureMethod(WCHAR **signatureMethod) override
    {
        if (!probe_out(signatureMethod)) return E_POINTER;
        std::string m = extract_xml_attr(xml_, "<SignatureMethod", "Algorithm");
        WCHAR *s = opc_co_dup_u8(m);
        if (!s) return E_OUTOFMEMORY;
        if (!opc_poke_ptr(signatureMethod, s)) { tt_CoTaskMemFree(s); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI GetCanonicalizationMethod(DWORD *canonicalizationMethod) override
    {
        return opc_poke_u32(canonicalizationMethod, (DWORD)1) ? S_OK : E_POINTER; /* OPC_CANONICALIZATION_C14N */
    }

    HRESULT WINAPI GetSignatureValue(uint8_t **signatureValue, uint32_t *count) override
    {
        if (!signatureValue || !count ||
            !tt_mem_writable(signatureValue, sizeof *signatureValue) ||
            !tt_mem_writable(count, sizeof *count))
            return E_POINTER;
        if (!probe_out_ptr(signatureValue) || !opc_poke_u32(count, 0u)) return E_POINTER;
        std::string b64 = extract_xml_elem_text(xml_, "SignatureValue");
        std::vector<uint8_t> dec;
        if (!b64.empty()) tt_base64_decode(b64.c_str(), b64.size(), dec, TT_B64_SKIP_WS | TT_B64_IGNORE_BAD);
        uint8_t *buf = (uint8_t *)tt_CoTaskMemAlloc(dec.size() ? dec.size() : 1);
        if (!buf) return E_OUTOFMEMORY;
        if (!dec.empty()) memcpy(buf, dec.data(), dec.size());
        if (!opc_poke_ptr(signatureValue, buf)) { tt_CoTaskMemFree(buf); return E_POINTER; }
        if (!opc_poke_u32(count, (uint32_t)dec.size())) {
            (void)tt::com_clear(signatureValue);
            tt_CoTaskMemFree(buf);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI GetSignaturePartReferenceEnumerator(void **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetSignatureRelationshipReferenceEnumerator(void **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        return E_NOTIMPL;
    }

    HRESULT WINAPI GetSigningTime(WCHAR **signingTime) override
    {
        if (!probe_out(signingTime)) return E_POINTER;
        std::string t = extract_xml_elem_text(xml_, "Value");
        WCHAR *s = opc_co_dup_u8(t);
        if (!s) return E_OUTOFMEMORY;
        if (!opc_poke_ptr(signingTime, s)) { tt_CoTaskMemFree(s); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI GetTimeFormat(DWORD *timeFormat) override
    {
        return opc_poke_u32(timeFormat, (DWORD)0) ? S_OK : E_POINTER; /* OPC_SIGNATURE_TIME_FORMAT_MILLISECONDS */
    }

    HRESULT WINAPI GetPackageObjectReference(void **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetCertificateEnumerator(void **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetCustomReferenceEnumerator(void **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetCustomObjectEnumerator(void **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        return E_NOTIMPL;
    }

    HRESULT WINAPI GetSignatureXml(uint8_t **signatureXml, uint32_t *count) override
    {
        if (!signatureXml || !count ||
            !tt_mem_writable(signatureXml, sizeof *signatureXml) ||
            !tt_mem_writable(count, sizeof *count))
            return E_POINTER;
        if (!probe_out_ptr(signatureXml) || !opc_poke_u32(count, 0u)) return E_POINTER;
        uint8_t *buf = (uint8_t *)tt_CoTaskMemAlloc(xml_.size() ? xml_.size() : 1);
        if (!buf) return E_OUTOFMEMORY;
        if (!xml_.empty()) memcpy(buf, xml_.data(), xml_.size());
        if (!opc_poke_ptr(signatureXml, buf)) { tt_CoTaskMemFree(buf); return E_POINTER; }
        if (!opc_poke_u32(count, (uint32_t)xml_.size())) {
            (void)tt::com_clear(signatureXml);
            tt_CoTaskMemFree(buf);
            return E_POINTER;
        }
        return S_OK;
    }
};

class OpcDigitalSignatureEnumeratorObj final : public tt::Com<OpcDigitalSignatureEnumeratorObj, IOpcDigitalSignatureEnumerator> {
    LONG own_refs_ = 1;
    std::vector<tt::ComBox<IOpcDigitalSignature>> items_;
    int64_t idx_ = -1;

public:
    explicit OpcDigitalSignatureEnumeratorObj(std::vector<tt::ComBox<IOpcDigitalSignature>> items, int64_t idx = -1)
        : items_(std::move(items)), idx_(idx) {}
    ~OpcDigitalSignatureEnumeratorObj()
    {
        for (auto &b : items_) (void)b.detach();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<OpcDigitalSignatureEnumeratorObj *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->items_.empty()) {
                auto *n = self->items_.back().detach();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            retry.end();
        } else {
            for (auto &b : self->items_) (void)b.detach();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOpcDigitalSignatureEnumerator }); }

    HRESULT WINAPI MoveNext(BOOL *has_next) override
    {
        if (!has_next || !tt_mem_writable(has_next, sizeof *has_next)) return E_POINTER;
        if (idx_ >= (int64_t)items_.size()) {
            return opc_poke_u32(has_next, (BOOL)FALSE) ? OPC_E_ENUM_CANNOT_MOVE_NEXT_ : E_POINTER;
        }
        BOOL v = (idx_ + 1 < (int64_t)items_.size()) ? TRUE : FALSE;
        if (!opc_poke_u32(has_next, v)) return E_POINTER;
        idx_++;
        return S_OK;
    }

    HRESULT WINAPI MovePrevious(BOOL *has_previous) override
    {
        if (!has_previous || !tt_mem_writable(has_previous, sizeof *has_previous)) return E_POINTER;
        if (idx_ < 0) {
            return opc_poke_u32(has_previous, (BOOL)FALSE) ? OPC_E_ENUM_CANNOT_MOVE_PREVIOUS_ : E_POINTER;
        }
        BOOL v = (idx_ - 1 >= 0) ? TRUE : FALSE;
        if (!opc_poke_u32(has_previous, v)) return E_POINTER;
        idx_--;
        return S_OK;
    }

    HRESULT WINAPI GetCurrent(IOpcDigitalSignature **signature) override
    {
        if (!probe_out(signature)) return E_POINTER;
        if (idx_ < 0 || idx_ >= (int64_t)items_.size()) return OPC_E_ENUM_INVALID_POSITION_;
        IOpcDigitalSignature *s = items_[(size_t)idx_].get();
        if (!s || !tt::com_addref_safe(s)) return E_FAIL;
        return tt::com_publish_guest_owned(signature, s);
    }

    HRESULT WINAPI Clone(IOpcDigitalSignatureEnumerator **copy) override
    {
        if (!probe_out(copy)) return E_POINTER;
        auto *c = new (std::nothrow) OpcDigitalSignatureEnumeratorObj(items_, idx_);
        if (!c) return E_OUTOFMEMORY;
        return tt::com_publish_owned(copy, static_cast<IOpcDigitalSignatureEnumerator *>(c), c);
    }
};

class OpcSigningOptionsObj final : public tt::Com<OpcSigningOptionsObj, IOpcSigningOptions> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string sig_id_;
    std::u16string sig_method_;
    std::u16string digest_method_;
    DWORD cert_embed_ = 0;
    DWORD time_fmt_ = 0;
    tt::ComBox<IOpcPartUri> sig_part_name_;

    static HRESULT dup_u16_out(const std::u16string &s, WCHAR **out)
    {
        size_t bytes = 0;
        if (!tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &bytes)) return E_OUTOFMEMORY;
        WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(bytes);
        if (!p) return E_OUTOFMEMORY;
        if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
        p[s.size()] = 0;
        if (!opc_poke_ptr(out, p)) {
            tt_CoTaskMemFree(p);
            return E_POINTER;
        }
        return S_OK;
    }

public:
    ~OpcSigningOptionsObj()
    {
        (void)sig_part_name_.detach();
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<OpcSigningOptionsObj *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *n = self->sig_part_name_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            retry.end();
        } else {
            (void)self->sig_part_name_.detach();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOpcSigningOptions }); }

    HRESULT WINAPI GetSignatureId(WCHAR **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        std::u16string copy;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_str_reserve(copy, sig_id_.size())) return E_OUTOFMEMORY;
            copy.assign(sig_id_);
        }
        return dup_u16_out(copy, out);
    }
    HRESULT WINAPI SetSignatureId(const WCHAR *s) override
    {
        std::u16string v;
        if (s && !tt_read_guest_wstr(s, v)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        sig_id_ = std::move(v);
        return S_OK;
    }
    HRESULT WINAPI GetSignatureMethod(WCHAR **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        std::u16string copy;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_str_reserve(copy, sig_method_.size())) return E_OUTOFMEMORY;
            copy.assign(sig_method_);
        }
        return dup_u16_out(copy, out);
    }
    HRESULT WINAPI SetSignatureMethod(const WCHAR *s) override
    {
        std::u16string v;
        if (!s || !tt_read_guest_wstr(s, v) || v.empty()) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        sig_method_ = std::move(v);
        return S_OK;
    }
    HRESULT WINAPI GetDefaultDigestMethod(WCHAR **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        std::u16string copy;
        {
            tt::SysvScopedLock l(lock_);
            if (!tt::try_str_reserve(copy, digest_method_.size())) return E_OUTOFMEMORY;
            copy.assign(digest_method_);
        }
        return dup_u16_out(copy, out);
    }
    HRESULT WINAPI SetDefaultDigestMethod(const WCHAR *s) override
    {
        std::u16string v;
        if (!s || !tt_read_guest_wstr(s, v) || v.empty()) return E_INVALIDARG;
        tt::SysvScopedLock l(lock_);
        digest_method_ = std::move(v);
        return S_OK;
    }
    HRESULT WINAPI GetCertificateEmbeddingOption(DWORD *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        DWORD v;
        {
            tt::SysvScopedLock l(lock_);
            v = cert_embed_;
        }
        return opc_poke_u32(out, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetCertificateEmbeddingOption(DWORD v) override
    {
        tt::ScopedLock l(lock_);
        cert_embed_ = v;
        return S_OK;
    }
    HRESULT WINAPI GetTimeFormat(DWORD *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        DWORD v;
        {
            tt::SysvScopedLock l(lock_);
            v = time_fmt_;
        }
        return opc_poke_u32(out, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetTimeFormat(DWORD v) override
    {
        tt::ScopedLock l(lock_);
        time_fmt_ = v;
        return S_OK;
    }
    HRESULT WINAPI GetSignaturePartReferenceSet(void **out) override { if (!probe_out(out)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI GetSignatureRelationshipReferenceSet(void **out) override { if (!probe_out(out)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI GetCustomObjectSet(void **out) override { if (!probe_out(out)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI GetCustomReferenceSet(void **out) override { if (!probe_out(out)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI GetCertificateSet(void **out) override { if (!probe_out(out)) return E_POINTER; return E_NOTIMPL; }
    HRESULT WINAPI GetSignaturePartName(IOpcPartUri **out) override
    {
        if (!probe_out(out)) return E_POINTER;
        tt::ComBoxNode<IOpcPartUri> *n = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            n = sig_part_name_.node();
            if (n) n->pin();
        }
        if (!n) return S_OK;
        tt::CallRefs out_ref;
        IOpcPartUri *p = nullptr;
        {
            tt::ComBoxPin<IOpcPartUri> snap(n);
            p = snap.get();
            if (!tt::com_addref_safe(p)) return E_FAIL;
            out_ref.hold(p, [](void *x) { tt::com_release_safe(static_cast<IOpcPartUri *>(x)); });
        }
        if (!opc_poke_ptr(out, p)) return E_POINTER;
        out_ref.give(p);
        return S_OK;
    }
    HRESULT WINAPI SetSignaturePartName(IOpcPartUri *name) override
    {
        if (name && !tt_probe_com_iface(name, 34, true)) return E_INVALIDARG;
        tt::ComBox<IOpcPartUri> next;
        if (name) next = tt::ComBox<IOpcPartUri>(tt::ComBoxNode<IOpcPartUri>::retain(name));
        tt::ComBox<IOpcPartUri> old;
        {
            tt::SysvScopedLock l(lock_);
            old = std::move(sig_part_name_);
            sig_part_name_ = std::move(next);
        }
        return S_OK;
    }
};

class OpcDigitalSignatureManagerObj final : public tt::Com<OpcDigitalSignatureManagerObj, IOpcDigitalSignatureManager> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBox<IOpcPackage> pkg_;
    tt::ComBox<IOpcPartUri> origin_override_;

    template <class T> static inline void hold_safe(tt::CallRefs &refs, T *p)
    {
        if (p) refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<T *>(x)); });
    }
    static WCHAR *stage_wstr(tt::CallRefs &refs, const char16_t *s, size_t n)
    {
        size_t bytes = 0;
        if (!tt::checked_mul(n + 1u, sizeof(WCHAR), &bytes)) return nullptr;
        WCHAR *g = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
        if (!g) return nullptr;
        if (n) memcpy(g, s, n * sizeof(WCHAR));
        g[n] = 0;
        refs.hold(g, tt_heap_free);
        return g;
    }
    template <size_t N> static WCHAR *stage_lit(tt::CallRefs &refs, const char16_t (&lit)[N])
    {
        return stage_wstr(refs, lit, N - 1u);
    }

    HRESULT find_origin_uri(IOpcPartUri **out)
    {
        *out = nullptr;
        tt::CallRefs out_ref;
        IOpcPartUri *combined = nullptr;
        HRESULT hr;
        {
            IOpcRelationshipSet *rels = nullptr;
            { tt::AppCall app; hr = pkg_->GetRelationshipSet(&rels); }
            if (hr < 0 || !rels) return hr;
            tt::CallRefs refs;
            hold_safe(refs, rels);
            if (!tt_probe_com_slots(rels, { 8 })) return E_FAIL;
            WCHAR *g_origin_rel = stage_lit(refs, kSigOriginRelType);
            if (!g_origin_rel) return E_OUTOFMEMORY;
            IOpcRelationshipEnumerator *en = nullptr;
            { tt::AppCall app; hr = rels->GetEnumeratorForType(g_origin_rel, &en); }
            if (hr < 0 || !en) return hr;
            hold_safe(refs, en);
            if (!tt_probe_com_slots(en, { 3, 5 })) return E_FAIL;
            BOOL has = FALSE;
            { tt::AppCall app; hr = en->MoveNext(&has); }
            if (hr < 0 || !has) return S_FALSE;
            IOpcRelationship *rel = nullptr;
            { tt::AppCall app; hr = en->GetCurrent(&rel); }
            if (hr < 0 || !rel) return hr;
            hold_safe(refs, rel);
            if (!tt_probe_com_slots(rel, { 5, 6 })) return E_FAIL;
            IOpcUri *src = nullptr;
            IUri *tgt = nullptr;
            { tt::AppCall app; hr = rel->GetSourceUri(&src); }
            hold_safe(refs, src);
            if (hr >= 0) { tt::AppCall app; hr = rel->GetTargetUri(&tgt); }
            hold_safe(refs, tgt);
            if (hr < 0 || !src || !tgt) return hr < 0 ? hr : E_FAIL;
            if (!tt_probe_com_slots(src, { 30 })) return E_FAIL;
            { tt::AppCall app; hr = src->CombinePartUri(tgt, &combined); }
            if (hr < 0 || !combined) return hr;
            hold_safe(out_ref, combined);
        }
        if (!opc_poke_ptr(out, combined)) return E_POINTER;
        out_ref.give(combined);
        return S_OK;
    }

    static HRESULT read_part_xml(IOpcPart *part, std::string &xml_out)
    {
        if (!part || !tt_probe_com_slots(part, { 4 })) return E_FAIL;
        IStream_ *st = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = part->GetContentStream(&st); }
        if (hr < 0 || !st) return hr;
        tt::CallRefs refs;
        hold_safe(refs, st);
        if (!tt_probe_com_slots(st, { 3, 5 })) return E_FAIL;
        (void)tt_istream_seek(st, 0, 0);
        tt::Box<tt::TryBuf> raw;
        if (!raw) return E_OUTOFMEMORY;
        hr = read_stream_all(st, *raw);
        if (hr < 0) return hr;
        xml_out.assign((const char *)raw->data(), raw->size());
        return S_OK;
    }

public:
    explicit OpcDigitalSignatureManagerObj(IOpcPackage *pkg)
        : pkg_(tt::ComBoxNode<IOpcPackage>::retain(pkg)) {}
    bool ok() const { return (bool)pkg_; }

    ~OpcDigitalSignatureManagerObj()
    {
        (void)origin_override_.detach();
        (void)pkg_.detach();
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<OpcDigitalSignatureManagerObj *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *n = self->origin_override_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            if (auto *n = self->pkg_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            retry.end();
        } else {
            (void)self->origin_override_.detach();
            (void)self->pkg_.detach();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOpcDigitalSignatureManager }); }

    HRESULT WINAPI GetSignatureOriginPartName(IOpcPartUri **signatureOriginPartName) override
    {
        if (!probe_out(signatureOriginPartName)) return E_POINTER;
        tt::CallRefs out_ref;
        IOpcPartUri *res = nullptr;
        HRESULT hr = S_OK;
        {
            tt::CallRefs refs;
            AddRef();
            refs.hold(this);
            IOpcPartUri *found = nullptr;
            hr = find_origin_uri(&found);
            if (hr == S_OK && found) {
                res = found;
                hold_safe(out_ref, res);
            } else if (hr >= 0) {
                tt::Box<tt::ComBox<IOpcPartUri>> ov;
                if (!ov) return E_OUTOFMEMORY;
                {
                    tt::SysvScopedLock l(lock_);
                    *ov = origin_override_;
                }
                if (*ov) {
                    IOpcPartUri *p = ov->get();
                    if (!tt::com_addref_safe(p)) return E_FAIL;
                    res = p;
                    hold_safe(out_ref, res);
                }
            }
        }
        if (hr < 0) return hr;
        if (res) {
            if (!opc_poke_ptr(signatureOriginPartName, res)) return E_POINTER;
            out_ref.give(res);
        }
        return S_OK;
    }

    HRESULT WINAPI SetSignatureOriginPartName(IOpcPartUri *signatureOriginPartName) override
    {
        if (signatureOriginPartName && !tt_probe_com_iface(signatureOriginPartName, 34, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IOpcPartUri *existing = nullptr;
        HRESULT hr = find_origin_uri(&existing);
        if (existing) tt::com_release_safe(existing);
        if (hr == S_OK) return OPC_E_DS_SIGNATURE_ORIGIN_EXISTS_;
        /* Win11 26100 (S150-RP-18): NULL resets to default signature origin part name and returns S_OK. */
        tt::ComBox<IOpcPartUri> next;
        if (signatureOriginPartName)
            next = tt::ComBox<IOpcPartUri>(tt::ComBoxNode<IOpcPartUri>::retain(signatureOriginPartName));
        tt::ComBox<IOpcPartUri> old;
        {
            tt::SysvScopedLock l(lock_);
            old = std::move(origin_override_);
            origin_override_ = std::move(next);
        }
        return S_OK;
    }

    HRESULT WINAPI GetSignatureEnumerator(IOpcDigitalSignatureEnumerator **signatureEnumerator) override
    {
        if (!probe_out(signatureEnumerator)) return E_POINTER;
        tt::CallRefs out_ref;
        OpcDigitalSignatureEnumeratorObj *en_obj = nullptr;
        {
            tt::CallRefs refs;
            AddRef();
            refs.hold(this);
            struct EnumBufs {
                std::vector<tt::ComBox<IOpcDigitalSignature>> sigs;
                std::string xml;
                ~EnumBufs() { for (auto &s : sigs) (void)s.detach(); }
                static void drain(EnumBufs *e)
                {
                    while (!e->sigs.empty()) {
                        auto *n = e->sigs.back().detach();
                        e->sigs.pop_back();
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        if (n) n->release();
                    }
                }
            };
            tt::Box<EnumBufs, EnumBufs::drain> eb;
            if (!eb) return E_OUTOFMEMORY;
            IOpcPartUri *origin_uri = nullptr;
            HRESULT hr = find_origin_uri(&origin_uri);
            if (hr < 0) return hr;
            if (hr == S_OK && origin_uri) {
                hold_safe(refs, origin_uri);
                if (!tt_probe_com_slots(origin_uri, { 30 })) return E_FAIL;
                IOpcPartSet *ps = nullptr;
                { tt::AppCall app; hr = pkg_->GetPartSet(&ps); }
                if (hr < 0 || !ps) return hr;
                hold_safe(refs, ps);
                if (!tt_probe_com_slots(ps, { 3 })) return E_FAIL;
                IOpcPart *origin_part = nullptr;
                { tt::AppCall app; hr = ps->GetPart(origin_uri, &origin_part); }
                if (hr == S_OK && origin_part) {
                    hold_safe(refs, origin_part);
                    if (!tt_probe_com_slots(origin_part, { 3 })) return E_FAIL;
                    IOpcRelationshipSet *orels = nullptr;
                    { tt::AppCall app; hr = origin_part->GetRelationshipSet(&orels); }
                    if (hr == S_OK && orels) {
                        hold_safe(refs, orels);
                        if (!tt_probe_com_slots(orels, { 8 })) return E_FAIL;
                        WCHAR *g_sig_rel = stage_lit(refs, kSigRelType);
                        if (!g_sig_rel) return E_OUTOFMEMORY;
                        IOpcRelationshipEnumerator *en = nullptr;
                        { tt::AppCall app; hr = orels->GetEnumeratorForType(g_sig_rel, &en); }
                        if (hr == S_OK && en) {
                            hold_safe(refs, en);
                            if (!tt_probe_com_slots(en, { 3, 5 })) return E_FAIL;
                            for (;;) {
                                BOOL has = FALSE;
                                { tt::AppCall app; hr = en->MoveNext(&has); }
                                if (hr < 0 || !has) break;
                                IOpcRelationship *rel = nullptr;
                                { tt::AppCall app; hr = en->GetCurrent(&rel); }
                                if (hr < 0 || !rel) continue;
                                tt::CallRefs rref;
                                hold_safe(rref, rel);
                                if (!tt_probe_com_slots(rel, { 6 })) return E_FAIL;
                                IUri *tgt = nullptr;
                                { tt::AppCall app; hr = rel->GetTargetUri(&tgt); }
                                if (hr < 0 || !tgt) continue;
                                hold_safe(rref, tgt);
                                IOpcPartUri *sig_uri = nullptr;
                                { tt::AppCall app; hr = origin_uri->CombinePartUri(tgt, &sig_uri); }
                                if (hr < 0 || !sig_uri) continue;
                                hold_safe(rref, sig_uri);
                                IOpcPart *sig_part = nullptr;
                                { tt::AppCall app; hr = ps->GetPart(sig_uri, &sig_part); }
                                if (hr < 0 || !sig_part) continue;
                                hold_safe(rref, sig_part);
                                eb->xml.clear();
                                if (read_part_xml(sig_part, eb->xml) == S_OK) {
                                    auto *so = OpcDigitalSignatureObj::create(sig_uri, eb->xml);
                                    if (!so) return E_OUTOFMEMORY;
                                    auto box = tt::ComBox<IOpcDigitalSignature>::adopt(so);
                                    if (!box || !tt::try_vec_grow(eb->sigs, eb->sigs.size() + 1u)) return E_OUTOFMEMORY;
                                    eb->sigs.emplace_back(std::move(box));
                                }
                            }
                        }
                    }
                }
            }
            en_obj = new (std::nothrow) OpcDigitalSignatureEnumeratorObj(std::move(eb->sigs));
            if (!en_obj) return E_OUTOFMEMORY;
            hold_safe(out_ref, en_obj);
        }
        if (!opc_poke_ptr(signatureEnumerator, static_cast<IOpcDigitalSignatureEnumerator *>(en_obj))) return E_POINTER;
        out_ref.give(en_obj);
        return S_OK;
    }

    HRESULT WINAPI RemoveSignature(IOpcPartUri *signaturePartName) override
    {
        if (!signaturePartName) return E_POINTER;
        if (!tt_probe_com_iface(signaturePartName, 34, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IOpcPartUri *origin_uri = nullptr;
        HRESULT hr = find_origin_uri(&origin_uri);
        if (hr < 0) return hr;
        if (hr != S_OK || !origin_uri) return OPC_E_DS_UNSIGNED_PACKAGE_;
        hold_safe(refs, origin_uri);
        if (!tt_probe_com_slots(origin_uri, { 30 })) return E_FAIL;
        IOpcPartSet *ps = nullptr;
        { tt::AppCall app; hr = pkg_->GetPartSet(&ps); }
        if (hr < 0 || !ps) return hr;
        hold_safe(refs, ps);
        if (!tt_probe_com_slots(ps, { 3, 5, 6 })) return E_FAIL;
        IOpcPart *origin_part = nullptr;
        { tt::AppCall app; hr = ps->GetPart(origin_uri, &origin_part); }
        if (hr < 0 || !origin_part) return hr;
        hold_safe(refs, origin_part);
        if (!tt_probe_com_slots(origin_part, { 3 })) return E_FAIL;
        IOpcRelationshipSet *orels = nullptr;
        { tt::AppCall app; hr = origin_part->GetRelationshipSet(&orels); }
        if (hr < 0 || !orels) return hr;
        hold_safe(refs, orels);
        if (!tt_probe_com_slots(orels, { 5, 8 })) return E_FAIL;
        WCHAR *g_sig_rel = stage_lit(refs, kSigRelType);
        if (!g_sig_rel) return E_OUTOFMEMORY;
        IOpcRelationshipEnumerator *en = nullptr;
        { tt::AppCall app; hr = orels->GetEnumeratorForType(g_sig_rel, &en); }
        if (hr < 0 || !en) return hr;
        hold_safe(refs, en);
        if (!tt_probe_com_slots(en, { 3, 5 })) return E_FAIL;
        tt::Box<std::u16string> match_id;
        if (!match_id) return E_OUTOFMEMORY;
        for (;;) {
            BOOL has = FALSE;
            { tt::AppCall app; hr = en->MoveNext(&has); }
            if (hr < 0 || !has) break;
            IOpcRelationship *rel = nullptr;
            { tt::AppCall app; hr = en->GetCurrent(&rel); }
            if (hr < 0 || !rel) continue;
            tt::CallRefs rref;
            hold_safe(rref, rel);
            if (!tt_probe_com_slots(rel, { 3, 6 })) return E_FAIL;
            IUri *tgt = nullptr;
            { tt::AppCall app; hr = rel->GetTargetUri(&tgt); }
            if (hr < 0 || !tgt) continue;
            hold_safe(rref, tgt);
            IOpcPartUri *sig_uri = nullptr;
            { tt::AppCall app; hr = origin_uri->CombinePartUri(tgt, &sig_uri); }
            if (hr < 0 || !sig_uri) continue;
            hold_safe(rref, sig_uri);
            if (!tt_probe_com_slots(sig_uri, { 31 })) return E_FAIL;
            int32_t cmp = -1;
            { tt::AppCall app; hr = sig_uri->ComparePartUri(signaturePartName, &cmp); }
            if (hr == S_OK && cmp == 0) {
                WCHAR *rid = nullptr;
                { tt::AppCall app; hr = rel->GetId(&rid); }
                if (hr == S_OK && rid) {
                    tt_read_guest_wstr(rid, *match_id);
                    tt_CoTaskMemFree(rid);
                }
                break;
            }
        }
        if (!match_id->empty()) {
            WCHAR *g_match = stage_wstr(refs, match_id->data(), match_id->size());
            if (!g_match) return E_OUTOFMEMORY;
            tt::AppCall app;
            orels->DeleteRelationship(g_match);
        }
        BOOL exists = FALSE;
        { tt::AppCall app; hr = ps->PartExists(signaturePartName, &exists); }
        if (hr < 0) return hr;
        if (!exists && match_id->empty()) return OPC_E_NO_SUCH_PART_;
        if (exists) { tt::AppCall app; hr = ps->DeletePart(signaturePartName); }
        return hr;
    }

    HRESULT WINAPI CreateSigningOptions(IOpcSigningOptions **signingOptions) override
    {
        if (!probe_out(signingOptions)) return E_POINTER;
        auto *o = new (std::nothrow) OpcSigningOptionsObj();
        if (!o) return E_OUTOFMEMORY;
        return tt::com_publish_owned(signingOptions, static_cast<IOpcSigningOptions *>(o), o);
    }

    HRESULT WINAPI Validate(IOpcDigitalSignature *signature, const void *, DWORD *validationResult) override
    {
        if (!signature || !validationResult || !tt_mem_writable(validationResult, sizeof *validationResult))
            return E_POINTER;
        if (!tt_probe_com_slots(signature, { 17 })) return E_INVALIDARG;
        uint8_t *xml = nullptr;
        uint32_t count = 0;
        HRESULT hr;
        { tt::AppCall app; hr = signature->GetSignatureXml(&xml, &count); }
        if (hr < 0) return hr;
        if (count && (!xml || !tt_mem_readable(xml, count))) {
            if (xml) tt_CoTaskMemFree(xml);
            return E_FAIL;
        }
        std::string s;
        if (count) {
            if (!tt::try_str_reset_resize(s, count)) {
                tt_CoTaskMemFree(xml);
                return E_OUTOFMEMORY;
            }
            memcpy(&s[0], xml, count);
        }
        if (xml) tt_CoTaskMemFree(xml);
        bool ok = s.find("<Signature") != std::string::npos && s.find("<SignatureValue") != std::string::npos;
        return opc_poke_u32(validationResult, ok ? (DWORD)0u : (DWORD)1u) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI Sign(const void *certificate, IOpcSigningOptions *signingOptions, IOpcDigitalSignature **digitalSignature) override
    {
        if (digitalSignature && !probe_out(digitalSignature)) return E_POINTER;
        /* Win11 26100 (S150-RP-18): NULL certificate returns E_POINTER. */
        if (!certificate || !signingOptions) return E_POINTER;
        if (!tt_mem_readable(certificate, sizeof(DWORD))) return E_POINTER;
        if (!tt_probe_com_slots(signingOptions, { 3, 5, 7, 18 })) return E_INVALIDARG;
        tt::CallRefs out_ref;
        OpcDigitalSignatureObj *so_out = nullptr;
        {
            tt::CallRefs refs;
            AddRef();
            refs.hold(this);
            struct SignBufs {
                std::u16string sm, dm, id;
                std::string xml;
                tt::ComBox<IOpcPartUri> ov;
                ~SignBufs() { (void)ov.detach(); }
                static void drain(SignBufs *b)
                {
                    if (auto *n = b->ov.detach()) {
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        n->release();
                    }
                }
            };
            tt::Box<SignBufs, SignBufs::drain> bufs;
        if (!bufs) return E_OUTOFMEMORY;
        WCHAR *sm_w = nullptr, *dm_w = nullptr, *id_w = nullptr;
        IOpcPartUri *sig_uri = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = signingOptions->GetSignatureMethod(&sm_w); }
        if (sm_w) { tt_read_guest_wstr(sm_w, bufs->sm); tt_CoTaskMemFree(sm_w); }
        if (hr < 0 || bufs->sm.empty()) return OPC_E_DS_SIGNATURE_METHOD_NOT_SET_;
        { tt::AppCall app; hr = signingOptions->GetDefaultDigestMethod(&dm_w); }
        if (dm_w) { tt_read_guest_wstr(dm_w, bufs->dm); tt_CoTaskMemFree(dm_w); }
        if (hr < 0 || bufs->dm.empty()) return OPC_E_DS_DEFAULT_DIGEST_METHOD_NOT_SET_;
        { tt::AppCall app; signingOptions->GetSignatureId(&id_w); }
        if (id_w) { tt_read_guest_wstr(id_w, bufs->id); tt_CoTaskMemFree(id_w); }
        if (bufs->id.empty()) bufs->id = u"idPackageSignature";
        { tt::AppCall app; signingOptions->GetSignaturePartName(&sig_uri); }
        hold_safe(refs, sig_uri);

        IOpcPartSet *ps = nullptr;
        { tt::AppCall app; hr = pkg_->GetPartSet(&ps); }
        if (hr < 0 || !ps) return hr;
        hold_safe(refs, ps);
        if (!tt_probe_com_slots(ps, { 3, 4, 5, 6 })) return E_FAIL;

        if (!sig_uri) {
            for (uint32_t seq = 1; ; seq++) {
                char cand_buf[96];
                snprintf(cand_buf, sizeof cand_buf, "/package/services/digital-signature/xml-signature/sig%u.xml", seq);
                IOpcPartUri *cand = nullptr;
                hr = OpcUriObj::create_part_u16(tt_ascii_to_u16(cand_buf), &cand);
                if (hr < 0) return hr;
                tt::CallRefs cref;
                cref.hold(cand);
                BOOL ex = FALSE;
                { tt::AppCall app; hr = ps->PartExists(cand, &ex); }
                if (hr < 0) return hr;
                if (!ex) {
                    cref.give(cand);
                    sig_uri = cand;
                    hold_safe(refs, sig_uri);
                    break;
                }
                if (seq == UINT32_MAX) return E_FAIL;
            }
        }

        IOpcPartUri *origin_uri = nullptr;
        hr = find_origin_uri(&origin_uri);
        if (hr < 0) return hr;
        if (hr != S_OK || !origin_uri) {
            {
                tt::SysvScopedLock l(lock_);
                bufs->ov = origin_override_;
            }
            if (bufs->ov) {
                if (!tt::com_addref_safe(bufs->ov.get())) return E_FAIL;
                origin_uri = bufs->ov.get();
            }
            if (!origin_uri) {
                hr = OpcUriObj::create_part_u16(kDefaultSigOriginUri, &origin_uri);
                if (hr < 0) return hr;
            }
            hold_safe(refs, origin_uri);
            if (!tt_probe_com_slots(origin_uri, { 30 })) return E_FAIL;
            BOOL oex = FALSE;
            { tt::AppCall app; hr = ps->PartExists(origin_uri, &oex); }
            if (hr >= 0 && !oex) {
                WCHAR *g_origin_ct = stage_lit(refs, kSigOriginContentType);
                if (!g_origin_ct) return E_OUTOFMEMORY;
                IOpcPart *op = nullptr;
                { tt::AppCall app; hr = ps->CreatePart(origin_uri, g_origin_ct, OPC_COMPRESSION_NORMAL_, &op); }
                if (op) tt::com_release_safe(op);
                if (hr < 0) return hr;
            }
            IOpcRelationshipSet *prels = nullptr;
            { tt::AppCall app; hr = pkg_->GetRelationshipSet(&prels); }
            if (hr < 0 || !prels) return hr;
            hold_safe(refs, prels);
            if (!tt_probe_com_slots(prels, { 4 })) return E_FAIL;
            WCHAR *g_origin_rel = stage_lit(refs, kSigOriginRelType);
            if (!g_origin_rel) return E_OUTOFMEMORY;
            IOpcRelationship *orel = nullptr;
            { tt::AppCall app; hr = prels->CreateRelationship(nullptr, g_origin_rel, origin_uri, OPC_URI_TARGET_MODE_INTERNAL_, &orel); }
            if (orel) tt::com_release_safe(orel);
            if (hr < 0) return hr;
        } else {
            hold_safe(refs, origin_uri);
            if (!tt_probe_com_slots(origin_uri, { 30 })) return E_FAIL;
        }

        IOpcPart *origin_part = nullptr;
        { tt::AppCall app; hr = ps->GetPart(origin_uri, &origin_part); }
        if (hr < 0 || !origin_part) return hr;
        hold_safe(refs, origin_part);
        if (!tt_probe_com_slots(origin_part, { 3 })) return E_FAIL;

        bufs->xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                    "<Signature Id=\"";
        append_xml_escaped(bufs->xml, tt_u16_to_utf8(bufs->id));
        bufs->xml += "\" xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
                     "<SignedInfo><CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>"
                     "<SignatureMethod Algorithm=\"";
        append_xml_escaped(bufs->xml, tt_u16_to_utf8(bufs->sm));
        bufs->xml += "\"/></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature>";

        BOOL sex = FALSE;
        { tt::AppCall app; ps->PartExists(sig_uri, &sex); }
        if (sex) { tt::AppCall app; ps->DeletePart(sig_uri); }
        WCHAR *g_sig_xml_ct = stage_lit(refs, kSigXmlContentType);
        if (!g_sig_xml_ct) return E_OUTOFMEMORY;
        IOpcPart *sig_part = nullptr;
        { tt::AppCall app; hr = ps->CreatePart(sig_uri, g_sig_xml_ct, OPC_COMPRESSION_NORMAL_, &sig_part); }
        if (hr < 0 || !sig_part) return hr;
        hold_safe(refs, sig_part);
        if (!tt_probe_com_slots(sig_part, { 4 })) return E_FAIL;
        IStream_ *cst = nullptr;
        { tt::AppCall app; hr = sig_part->GetContentStream(&cst); }
        if (hr < 0 || !cst) return hr;
        hold_safe(refs, cst);
        if (!tt_probe_com_slots(cst, { 4 })) return E_FAIL;
        hr = tt_istream_write_all(cst, bufs->xml.data(), bufs->xml.size());
        if (hr < 0) return hr;

        IOpcRelationshipSet *orels = nullptr;
        { tt::AppCall app; hr = origin_part->GetRelationshipSet(&orels); }
        if (hr < 0 || !orels) return hr;
        hold_safe(refs, orels);
        if (!tt_probe_com_slots(orels, { 4, 8 })) return E_FAIL;
        WCHAR *g_sig_rel = stage_lit(refs, kSigRelType);
        if (!g_sig_rel) return E_OUTOFMEMORY;
        bool has_sig_rel = false;
        IOpcRelationshipEnumerator *ren = nullptr;
        if (({ tt::AppCall app; hr = orels->GetEnumeratorForType(g_sig_rel, &ren); }), hr == S_OK && ren) {
            tt::CallRefs erefs;
            hold_safe(erefs, ren);
            if (!tt_probe_com_slots(ren, { 3, 5 })) return E_FAIL;
            for (;;) {
                BOOL more = FALSE;
                { tt::AppCall app; hr = ren->MoveNext(&more); }
                if (hr < 0 || !more) break;
                IOpcRelationship *rel = nullptr;
                { tt::AppCall app; hr = ren->GetCurrent(&rel); }
                if (hr < 0 || !rel) continue;
                tt::CallRefs rref;
                hold_safe(rref, rel);
                if (!tt_probe_com_slots(rel, { 6 })) return E_FAIL;
                IUri *tgt = nullptr;
                { tt::AppCall app; hr = rel->GetTargetUri(&tgt); }
                if (hr < 0 || !tgt) continue;
                hold_safe(rref, tgt);
                IOpcPartUri *comb = nullptr;
                { tt::AppCall app; hr = origin_uri->CombinePartUri(tgt, &comb); }
                if (hr < 0 || !comb) continue;
                hold_safe(rref, comb);
                if (!tt_probe_com_slots(comb, { 31 })) return E_FAIL;
                int32_t cmp = 1;
                { tt::AppCall app; hr = comb->ComparePartUri(sig_uri, &cmp); }
                if (hr == S_OK && cmp == 0) { has_sig_rel = true; break; }
            }
        }
        if (!has_sig_rel) {
            IOpcRelationship *srel = nullptr;
            { tt::AppCall app; hr = orels->CreateRelationship(nullptr, g_sig_rel, sig_uri, OPC_URI_TARGET_MODE_INTERNAL_, &srel); }
            if (srel) tt::com_release_safe(srel);
            if (hr < 0) return hr;
        }

            if (digitalSignature) {
                so_out = OpcDigitalSignatureObj::create(sig_uri, bufs->xml);
                if (!so_out) return E_OUTOFMEMORY;
                hold_safe(out_ref, so_out);
            }
        }
        if (digitalSignature) {
            if (!opc_poke_ptr(digitalSignature, static_cast<IOpcDigitalSignature *>(so_out))) return E_POINTER;
            out_ref.give(so_out);
        }
        return S_OK;
    }

    HRESULT WINAPI ReplaceSignatureXml(IOpcPartUri *signaturePartName, const uint8_t *newSignatureXml,
                                       uint32_t count, IOpcDigitalSignature **digitalSignature) override
    {
        if (digitalSignature && !probe_out(digitalSignature)) return E_POINTER;
        if (!signaturePartName || (count && !newSignatureXml)) return E_POINTER;
        if (!tt_probe_com_iface(signaturePartName, 34, true)) return E_INVALIDARG;
        if (count && !tt_mem_readable(newSignatureXml, count)) return E_POINTER;
        tt::CallRefs out_ref;
        OpcDigitalSignatureObj *so_out = nullptr;
        {
            tt::CallRefs refs;
            AddRef();
            refs.hold(this);
            /* Win11 26100: check signature origin before part lookup (unsigned package -> OPC_E_DS_UNSIGNED_PACKAGE). */
            IOpcPartUri *origin_uri = nullptr;
            HRESULT hr = find_origin_uri(&origin_uri);
            if (hr < 0) return hr;
            if (hr != S_OK || !origin_uri) return OPC_E_DS_UNSIGNED_PACKAGE_;
            hold_safe(refs, origin_uri);
            tt::Box<std::string> xml;
            if (!xml) return E_OUTOFMEMORY;
            if (count) {
                if (!tt::try_str_reset_resize(*xml, count)) return E_OUTOFMEMORY;
                if (!tt_probe_peek_copy(&(*xml)[0], newSignatureXml, count)) return E_POINTER;
            }
            IOpcPartSet *ps = nullptr;
            { tt::AppCall app; hr = pkg_->GetPartSet(&ps); }
            if (hr < 0 || !ps) return hr;
            hold_safe(refs, ps);
            if (!tt_probe_com_slots(ps, { 3 })) return E_FAIL;
            IOpcPart *part = nullptr;
            { tt::AppCall app; hr = ps->GetPart(signaturePartName, &part); }
            if (hr < 0 || !part) return hr;
            hold_safe(refs, part);
            if (!tt_probe_com_slots(part, { 4 })) return E_FAIL;
            IStream_ *cst = nullptr;
            { tt::AppCall app; hr = part->GetContentStream(&cst); }
            if (hr < 0 || !cst) return hr;
            hold_safe(refs, cst);
            if (!tt_probe_com_slots(cst, { 4, 5, 6 })) return E_FAIL;
            { tt::AppCall app; hr = cst->SetSize(0); }
            if (hr >= 0) hr = tt_istream_seek(cst, 0, 0);
            if (hr >= 0 && count) hr = tt_istream_write_all(cst, xml->data(), count);
            if (hr < 0) return hr;
            if (digitalSignature) {
                so_out = OpcDigitalSignatureObj::create(signaturePartName, *xml);
                if (!so_out) return E_OUTOFMEMORY;
                hold_safe(out_ref, so_out);
            }
        }
        if (digitalSignature) {
            if (!opc_poke_ptr(digitalSignature, static_cast<IOpcDigitalSignature *>(so_out))) return E_POINTER;
            out_ref.give(so_out);
        }
        return S_OK;
    }
};

HRESULT WINAPI OpcFactoryObj::CreateDigitalSignatureManager(IOpcPackage *package, void **signature_manager)
{
    if (!tt::com_clear(signature_manager)) return E_POINTER;
    if (!package) return E_POINTER;
    if (!tt_probe_com_iface(package, 5, true)) return E_INVALIDARG;
    auto *mgr = new (std::nothrow) OpcDigitalSignatureManagerObj(package);
    if (!mgr || !mgr->ok()) {
        if (mgr) mgr->Release();
        return E_OUTOFMEMORY;
    }
    return tt::com_publish_owned(signature_manager, static_cast<IOpcDigitalSignatureManager *>(mgr), mgr);
}

static HRESULT create_opc_factory(const GUID &iid, void **out)
{
    auto *f = new (std::nothrow) OpcFactoryObj();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}

} // namespace tt_opc

TT_COM_CLASS(OpcFactory, tt_opc::CLSID_OpcFactory, tt_opc::create_opc_factory)

static WINAPI HRESULT tt_opc_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_opc_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_opc_DllUnregisterServer(void) { return S_OK; }

static WINAPI HRESULT tt_opc_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    if (*rclsid == tt_opc::CLSID_OpcFactory)
        return tt_com_builtin_class_object(*rclsid, *riid, ppv);
    return tt_opc::CLASS_E_CLASSNOTAVAILABLE_;
}

TT_EXPORTS("opcservices", opcservices,
    { "DllCanUnloadNow",     (void *)tt_opc_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_opc_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_opc_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_opc_DllUnregisterServer })
