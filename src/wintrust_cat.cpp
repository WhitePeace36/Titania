/*
 * Wintrust catalog administration (CryptCATAdmin*), Security Catalog file parsing & construction
 * (CryptCAT*, IsCatalogFile), WinTrust policy registration & helpers (Wintrust*, WTHelper*),
 * and softpub.dll Authenticode policy provider entry points.
 */
#include "crypt_int.h"
#include <algorithm>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <memory>
#include <openssl/pkcs7.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace cr;

namespace {

constexpr DWORD MAX_PATH_ = 260;
constexpr DWORD ERROR_INSUFFICIENT_BUFFER_ = 122;
constexpr DWORD ERROR_NOT_FOUND_ = 1168;
constexpr DWORD ERROR_FILE_NOT_FOUND_ = 2;
constexpr DWORD ERROR_WRITE_FAULT_ = 29;
constexpr DWORD ERROR_FILENAME_EXCED_RANGE_ = 206;
constexpr DWORD ERROR_CANCELLED_ = 1223;
constexpr DWORD TRUST_E_NOSIGNATURE_ = 0x800B0100;
constexpr DWORD TRUST_E_SUBJECT_FORM_UNKNOWN_ = 0x800B0003;
constexpr DWORD TRUST_E_BAD_DIGEST_ = 0x80096010;
constexpr DWORD WTPF_DEFAULT_STATE = 0x00023C00;

constexpr char OID_CTL[] = "1.3.6.1.4.1.311.10.1";
constexpr char OID_CAT_LIST[] = "1.3.6.1.4.1.311.12.1.1";
constexpr char OID_CAT_LIST_MEMBER[] = "1.3.6.1.4.1.311.12.1.2";
constexpr char OID_CAT_LIST_MEMBER2[] = "1.3.6.1.4.1.311.12.1.3";
constexpr char OID_CAT_NAMEVALUE[] = "1.3.6.1.4.1.311.12.2.1";
constexpr char OID_CAT_MEMBERINFO[] = "1.3.6.1.4.1.311.12.2.2";
constexpr char OID_SPC_INDIRECT_DATA[] = "1.3.6.1.4.1.311.2.1.4";
constexpr char OID_PKCS7_SIGNED[] = "1.2.840.113549.1.7.2";

const GUID_ GUID_DRIVER_ACTION_VERIFY = { 0xf750e6c3, 0x38ee, 0x11d1, { 0x85, 0xe5, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
const GUID_ GUID_GENERIC_VERIFY_V2    = { 0x00aac56b, 0xcd44, 0x11d0, { 0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
const GUID_ GUID_TRUSTPROVIDER_TEST   = { 0x573e31f8, 0xddba, 0x11d0, { 0x8c, 0xcb, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
const GUID_ GUID_GENERIC_CERT_VERIFY  = { 0x189a3842, 0x3041, 0x11d1, { 0x85, 0xe1, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
const GUID_ GUID_GENERIC_CHAIN_VERIFY = { 0xfc451c16, 0xac75, 0x11d1, { 0xb4, 0xb8, 0x00, 0xc0, 0x4f, 0xb6, 0x6e, 0xa0 } };
const GUID_ GUID_HTTPSPROV_ACTION     = { 0x573e31f8, 0xaaba, 0x11d0, { 0x8c, 0xcb, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };

#pragma pack(push, 8)
struct CATALOG_INFO_ {
    DWORD cbStruct;
    WCHAR wszCatalogFile[MAX_PATH_];
};
struct SIP_INDIRECT_DATA_ {
    struct { char *pszObjId; BLOB Value; } Data;
    ALGID DigestAlgorithm;
    BLOB Digest;
};
struct CRYPTCATATTRIBUTE_ {
    DWORD cbStruct;
    WCHAR *pwszReferenceTag;
    DWORD dwAttrTypeAndAction;
    DWORD cbValue;
    BYTE *pbValue;
    DWORD dwReserved;
};
struct CRYPTCATMEMBER_ {
    DWORD cbStruct;
    WCHAR *pwszReferenceTag;
    WCHAR *pwszFileName;
    GUID_ gSubjectType;
    DWORD fdwMemberFlags;
    SIP_INDIRECT_DATA_ *pIndirectData;
    DWORD dwCertVersion;
    DWORD dwReserved;
    HANDLE hReserved;
    BLOB sEncodedIndirectData;
    BLOB sEncodedMemberInfo;
};
struct CRYPTCATCDF_ {
    DWORD cbStruct;
    HANDLE hFile;
    DWORD dwCurFilePos;
    DWORD dwLastMemberOffset;
    BOOL fEOF;
    WCHAR *pwszResultDir;
    HANDLE hCATStore;
};
struct CRYPT_TRUST_REG_ENTRY_ {
    DWORD cbStruct;
    WCHAR *pwszDLLName;
    WCHAR *pwszFunctionName;
};
struct CRYPT_REGISTER_ACTIONID_ {
    DWORD cbStruct;
    CRYPT_TRUST_REG_ENTRY_ sInitProvider;
    CRYPT_TRUST_REG_ENTRY_ sObjectProvider;
    CRYPT_TRUST_REG_ENTRY_ sSignatureProvider;
    CRYPT_TRUST_REG_ENTRY_ sCertificateProvider;
    CRYPT_TRUST_REG_ENTRY_ sCertificatePolicyProvider;
    CRYPT_TRUST_REG_ENTRY_ sFinalPolicyProvider;
    CRYPT_TRUST_REG_ENTRY_ sTestPolicyProvider;
    CRYPT_TRUST_REG_ENTRY_ sCleanupProvider;
};
struct CRYPT_PROVIDER_REGDEFUSAGE_ {
    DWORD cbStruct;
    GUID_ *pgActionID;
    WCHAR *pwszDllName;
    char *pwszLoadCallbackDataFunctionName;
    char *pwszFreeCallbackDataFunctionName;
};
struct CRYPT_PROVIDER_FUNCTIONS_ {
    DWORD cbStruct;
    void *(WINAPI *pfnAlloc)(DWORD);
    void (WINAPI *pfnFree)(void *);
    BOOL (WINAPI *pfnAddStore2Chain)(PROV_DATA *, void *);
    BOOL (WINAPI *pfnAddSgnr2Chain)(PROV_DATA *, BOOL, DWORD, PROV_SGNR *);
    BOOL (WINAPI *pfnAddCert2Chain)(PROV_DATA *, DWORD, BOOL, DWORD, const CERT_CONTEXT *);
    BOOL (WINAPI *pfnAddPrivData2Chain)(PROV_DATA *, PROV_PRIVDATA *);
    LONG (WINAPI *pfnInitialize)(PROV_DATA *);
    LONG (WINAPI *pfnObjectTrust)(PROV_DATA *);
    LONG (WINAPI *pfnSignatureTrust)(PROV_DATA *);
    LONG (WINAPI *pfnCertificateTrust)(PROV_DATA *);
    LONG (WINAPI *pfnFinalPolicy)(PROV_DATA *);
    BOOL (WINAPI *pfnCertCheckPolicy)(PROV_DATA *, DWORD, BOOL, DWORD);
    LONG (WINAPI *pfnTestFinalPolicy)(PROV_DATA *);
    void *psUIpfns;
    LONG (WINAPI *pfnCleanupPolicy)(PROV_DATA *);
};
#pragma pack(pop)

static_assert(sizeof(CATALOG_INFO_) == 4 + MAX_PATH_ * 2, "CATALOG_INFO size");
static_assert(sizeof(CRYPTCATCDF_) == (TT_64 ? 48 : 28), "CRYPTCATCDF size");
static_assert(offsetof(CRYPTCATCDF_, cbStruct) == 0);
static_assert(offsetof(CRYPTCATCDF_, hFile) == (TT_64 ? 8 : 4));
static_assert(offsetof(CRYPTCATCDF_, dwCurFilePos) == (TT_64 ? 16 : 8));
static_assert(offsetof(CRYPTCATCDF_, dwLastMemberOffset) == (TT_64 ? 20 : 12));
static_assert(offsetof(CRYPTCATCDF_, fEOF) == (TT_64 ? 24 : 16));
static_assert(offsetof(CRYPTCATCDF_, pwszResultDir) == (TT_64 ? 32 : 20));
static_assert(offsetof(CRYPTCATCDF_, hCATStore) == (TT_64 ? 40 : 24));

typedef void (WINAPI *PFN_CDF_PARSE_ERROR_CALLBACK_)(DWORD dwErrorArea, DWORD dwLocalError, WCHAR *pwszLine);

constexpr DWORD CRYPTCAT_E_AREA_HEADER_           = 0x00000000;
constexpr DWORD CRYPTCAT_E_AREA_MEMBER_           = 0x00010000;
constexpr DWORD CRYPTCAT_E_AREA_ATTRIBUTE_        = 0x00020000;
constexpr DWORD CRYPTCAT_E_CDF_UNSUPPORTED_       = 0x00000001;
constexpr DWORD CRYPTCAT_E_CDF_DUPLICATE_         = 0x00000002;
constexpr DWORD CRYPTCAT_E_CDF_TAGNOTFOUND_       = 0x00000004;
constexpr DWORD CRYPTCAT_E_CDF_MEMBER_FILE_PATH_  = 0x00010001;
constexpr DWORD CRYPTCAT_E_CDF_ATTR_TOOFEWVALUES_ = 0x00020002;
constexpr DWORD CRYPTCAT_E_CDF_ATTR_TYPECOMBO_    = 0x00020004;

constexpr DWORD CRYPTCAT_ATTR_NAMEASCII_          = 0x00000001;
constexpr DWORD CRYPTCAT_ATTR_NAMEOBJID_          = 0x00000002;
constexpr DWORD CRYPTCAT_ATTR_DATAASCII_          = 0x00010000;
constexpr DWORD CRYPTCAT_ATTR_DATAOBJID_          = 0x00020000;
constexpr DWORD CRYPTCAT_ATTR_DATAREPLACE_        = 0x00040000;
constexpr DWORD CRYPTCAT_ATTR_NO_AUTO_COMPAT_     = 0x01000000;
constexpr DWORD CRYPTCAT_ATTR_AUTHENTICATED_      = 0x10000000;
constexpr DWORD CRYPTCAT_ATTR_UNAUTHENTICATED_    = 0x20000000;
constexpr DWORD CRYPTCAT_ATTR_KNOWN_MASK_         =
    CRYPTCAT_ATTR_NAMEASCII_ | CRYPTCAT_ATTR_NAMEOBJID_ |
    CRYPTCAT_ATTR_DATAASCII_ | CRYPTCAT_ATTR_DATAOBJID_ |
    CRYPTCAT_ATTR_DATAREPLACE_ | CRYPTCAT_ATTR_NO_AUTO_COMPAT_ |
    CRYPTCAT_ATTR_AUTHENTICATED_ | CRYPTCAT_ATTR_UNAUTHENTICATED_;

constexpr DWORD CATCDF_MAGIC       = 0x46444343;
constexpr size_t MAX_CDF_FILE_BYTES = 4 * 1024 * 1024;
constexpr size_t MAX_CDF_LINES      = 65536;
constexpr size_t MAX_CDF_CAT_ATTRS  = 4096;

struct CdfRawAttr {
    std::string value;
    std::string full_line;
};
struct CdfMemberEntry {
    std::string tag;
    std::string file_path;
    DWORD offset = 0;
};
struct CatCdf {
    CRYPTCATCDF_ pub{};
    DWORD magic = CATCDF_MAGIC;
    uint64_t id = 0;
    uint64_t owned_hcat_id = 0;
    HANDLE owned_hfile = (HANDLE)(intptr_t)-1;
    HANDLE owned_hcat = (HANDLE)(intptr_t)-1;
    std::vector<WCHAR> result_dir_w;
    std::vector<CdfRawAttr> raw_cat_attrs;
    std::vector<CRYPTCATATTRIBUTE_ *> emitted_attrs;
    size_t next_raw_attr = 0;
    std::vector<CdfMemberEntry> members;
};

pthread_mutex_t catcdf_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t g_next_cat_cdf_id = 1;
std::vector<CatCdf *> *g_cat_cdfs;

CatCdf *find_cat_cdf_locked(CRYPTCATCDF_ *p)
{
    if (!p || !g_cat_cdfs) return nullptr;
    for (CatCdf *c : *g_cat_cdfs) if (&c->pub == p) return c;
    return nullptr;
}

std::string cdf_trim(const std::string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r')) b--;
    return s.substr(a, b - a);
}

void invoke_cdf_error(PFN_CDF_PARSE_ERROR_CALLBACK_ cb, DWORD area, DWORD code, const std::string &line)
{
    if (!cb || !tt_mem_readable((const void *)cb, 1)) return;
    std::vector<WCHAR> w = u2w(line);
    cb(area, code, w.data());
}

bool cdf_parse_u32(const std::string &s, DWORD &out)
{
    if (s.empty() || s[0] == '-' || s[0] == '+' || isspace((unsigned char)s[0])) return false;
    errno = 0;
    char *end = nullptr;
    unsigned long v = strtoul(s.c_str(), &end, 0);
    if (errno == ERANGE || !end || *end != '\0' || v > 0xFFFFFFFFul) return false;
    out = (DWORD)v;
    return true;
}

bool cdf_is_abs_path(const std::string &p)
{
    if (p.empty()) return false;
    if (p[0] == '\\' || p[0] == '/') return true;
    return p.size() >= 2 && isalpha((unsigned char)p[0]) && p[1] == ':';
}

std::string cdf_join_path(const std::string &dir, const std::string &name)
{
    if (dir.empty()) return name;
    char last = dir.back();
    if (last == '\\' || last == '/') return dir + name;
    return dir + "\\" + name;
}

int asn1_len(const ASN1_STRING *a)
{
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    return (int)ASN1_STRING_get_length(a);
#else
    return ASN1_STRING_length(a);
#endif
}

bool parse_braced_guid(const std::string &s, GUID_ &g)
{
    unsigned int a = 0, b = 0, c = 0, d[8] = {};
    if (sscanf(s.c_str(), "{%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x}",
               &a, &b, &c, &d[0], &d[1], &d[2], &d[3], &d[4], &d[5], &d[6], &d[7]) != 11 &&
        sscanf(s.c_str(), "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
               &a, &b, &c, &d[0], &d[1], &d[2], &d[3], &d[4], &d[5], &d[6], &d[7]) != 11)
        return false;
    g.a = a; g.b = (WORD)b; g.c = (WORD)c;
    for (int i = 0; i < 8; i++) g.d[i] = (BYTE)d[i];
    return true;
}

/* ---- DER helpers for BMPString (UTF-16BE), CatNameValue, CatMemberInfo, SpcIndirectDataContent ---- */
std::vector<BYTE> der_bmpstring(const std::vector<WCHAR> &w)
{
    /* w is NUL-terminated; encode characters without trailing NUL as BMPString (0x1E, big-endian) */
    size_t n = w.empty() ? 0 : (w.back() == 0 ? w.size() - 1 : w.size());
    std::vector<BYTE> be(n * 2);
    for (size_t i = 0; i < n; i++) { be[i * 2] = (BYTE)(w[i] >> 8); be[i * 2 + 1] = (BYTE)(w[i] & 0xFF); }
    return der_wrap(0x1E, be);
}

bool decode_bmpstring(const tlv &t, std::vector<WCHAR> &out)
{
    if (t.tag != 0x1E || (t.len & 1)) return false;
    size_t n = t.len / 2;
    out.resize(n + 1);
    for (size_t i = 0; i < n; i++) out[i] = (WCHAR)((t.v[i * 2] << 8) | t.v[i * 2 + 1]);
    out[n] = 0;
    return true;
}

std::vector<BYTE> der_uint32(DWORD v)
{
    BYTE be[4] = { (BYTE)(v >> 24), (BYTE)(v >> 16), (BYTE)(v >> 8), (BYTE)(v & 0xFF) };
    size_t i = 0;
    while (i < 3 && be[i] == 0) i++;
    return der_uint_be(be + i, 4 - i);
}

std::vector<BYTE> encode_cat_namevalue(const std::vector<WCHAR> &tag, DWORD flags, const std::vector<BYTE> &val)
{
    std::vector<BYTE> body;
    append(body, der_bmpstring(tag));
    append(body, der_uint32(flags));
    der_put(body, 0x04, val);
    return der_wrap(0x30, body);
}

bool decode_cat_namevalue(const BYTE *d, size_t n, std::vector<WCHAR> &tag, DWORD &flags, std::vector<BYTE> &val)
{
    tlv seq, t_tag, t_flags, t_val;
    DWORD err = 0;
    if (!der_read(d, n, seq, &err) || seq.tag != 0x30) return false;
    der_reader r(seq.v, seq.len);
    if (!r.expect(0x1E, t_tag) || !r.expect(0x02, t_flags) || !r.expect(0x04, t_val)) return false;
    if (!decode_bmpstring(t_tag, tag)) return false;
    DWORD fl = 0;
    for (size_t i = 0; i < t_flags.len; i++) fl = (fl << 8) | t_flags.v[i];
    flags = fl;
    val.assign(t_val.v, t_val.v + t_val.len);
    return true;
}

std::vector<BYTE> encode_cat_memberinfo(const GUID_ &subj, DWORD cert_ver)
{
    std::vector<BYTE> body;
    std::vector<WCHAR> gw = u2w(guid_to_braced_upper(subj));
    append(body, der_bmpstring(gw));
    append(body, der_uint32(cert_ver));
    return der_wrap(0x30, body);
}

bool decode_cat_memberinfo(const BYTE *d, size_t n, GUID_ &subj, DWORD &cert_ver)
{
    tlv seq, t_guid, t_ver;
    DWORD err = 0;
    if (!der_read(d, n, seq, &err) || seq.tag != 0x30) return false;
    der_reader r(seq.v, seq.len);
    if (!r.expect(0x1E, t_guid) || !r.expect(0x02, t_ver)) return false;
    std::vector<WCHAR> gw;
    if (!decode_bmpstring(t_guid, gw)) return false;
    if (!parse_braced_guid(w2u(gw.data()), subj)) return false;
    DWORD v = 0;
    for (size_t i = 0; i < t_ver.len; i++) v = (v << 8) | t_ver.v[i];
    cert_ver = v;
    return true;
}

struct OwnedIndirectData {
    SIP_INDIRECT_DATA_ pub{};
    std::string data_oid, alg_oid;
    std::vector<BYTE> data_val, alg_params, digest;
    void bind()
    {
        pub.Data.pszObjId = data_oid.empty() ? nullptr : &data_oid[0];
        pub.Data.Value.cbData = (DWORD)data_val.size();
        pub.Data.Value.pbData = data_val.empty() ? nullptr : data_val.data();
        pub.DigestAlgorithm.pszObjId = alg_oid.empty() ? nullptr : &alg_oid[0];
        pub.DigestAlgorithm.Parameters.cbData = (DWORD)alg_params.size();
        pub.DigestAlgorithm.Parameters.pbData = alg_params.empty() ? nullptr : alg_params.data();
        pub.Digest.cbData = (DWORD)digest.size();
        pub.Digest.pbData = digest.empty() ? nullptr : digest.data();
    }
};

std::vector<BYTE> encode_spc_indirect(const OwnedIndirectData &id)
{
    std::vector<BYTE> data_body;
    append(data_body, der_oid(id.data_oid.empty() ? "1.3.6.1.4.1.311.2.1.18" : id.data_oid.c_str()));
    if (!id.data_val.empty()) append(data_body, id.data_val);
    std::vector<BYTE> alg_body;
    append(alg_body, der_oid(id.alg_oid.empty() ? "1.3.14.3.2.26" : id.alg_oid.c_str()));
    if (!id.alg_params.empty()) append(alg_body, id.alg_params);
    else { static const BYTE der_null[2] = { 0x05, 0x00 }; alg_body.insert(alg_body.end(), der_null, der_null + 2); }
    std::vector<BYTE> di_body;
    append(di_body, der_wrap(0x30, alg_body));
    der_put(di_body, 0x04, id.digest);
    std::vector<BYTE> outer;
    append(outer, der_wrap(0x30, data_body));
    append(outer, der_wrap(0x30, di_body));
    return der_wrap(0x30, outer);
}

bool decode_spc_indirect(const BYTE *d, size_t n, OwnedIndirectData &out)
{
    tlv seq, t_data, t_di;
    DWORD err = 0;
    if (!der_read(d, n, seq, &err) || seq.tag != 0x30) return false;
    der_reader r(seq.v, seq.len);
    if (!r.expect(0x30, t_data) || !r.expect(0x30, t_di)) return false;
    der_reader rd(t_data.v, t_data.len);
    tlv t_doid, t_dval;
    if (!rd.expect(0x06, t_doid)) return false;
    out.data_oid = oid_decode(t_doid.v, t_doid.len);
    out.data_val.clear();
    if (rd.more() && rd.next(t_dval)) out.data_val.assign(t_dval.start, t_dval.start + t_dval.total);
    der_reader rdi(t_di.v, t_di.len);
    tlv t_alg, t_dig;
    if (!rdi.expect(0x30, t_alg) || !rdi.expect(0x04, t_dig)) return false;
    der_reader ra(t_alg.v, t_alg.len);
    tlv t_aoid, t_aparam;
    if (!ra.expect(0x06, t_aoid)) return false;
    out.alg_oid = oid_decode(t_aoid.v, t_aoid.len);
    out.alg_params.clear();
    if (ra.more() && ra.next(t_aparam)) out.alg_params.assign(t_aparam.start, t_aparam.start + t_aparam.total);
    out.digest.assign(t_dig.v, t_dig.v + t_dig.len);
    out.bind();
    return true;
}

/* Extract and decode the CertificateTrustList (CTL_INFO) from a DER PKCS#7 SignedData (.cat).
 * Caller frees the returned block with tt_heap_free(). */
CTL_INFO *decode_ctl_from_cat(const std::vector<unsigned char> &f)
{
    if (f.size() < 16 || f[0] != 0x30) return nullptr;
    const unsigned char *p = f.data();
    PKCS7 *p7 = d2i_PKCS7(nullptr, &p, (long)f.size());
    if (!p7) return nullptr;
    std::vector<unsigned char> ctl_der;
    bool ok = false;
    if (PKCS7_type_is_signed(p7) && p7->d.sign && p7->d.sign->contents && p7->d.sign->contents->type) {
        char oid[64] = {};
        OBJ_obj2txt(oid, sizeof oid, p7->d.sign->contents->type, 1);
        if (!strcmp(oid, OID_CTL)) {
            ASN1_TYPE *other = p7->d.sign->contents->d.other;
            if (other && other->type == V_ASN1_SEQUENCE && other->value.sequence) {
                const unsigned char *s = ASN1_STRING_get0_data(other->value.sequence);
                int sl = asn1_len(other->value.sequence);
                if (s && sl > 0) { ctl_der.assign(s, s + sl); ok = true; }
            } else if (other && other->type == V_ASN1_OCTET_STRING && other->value.octet_string) {
                const unsigned char *s = ASN1_STRING_get0_data(other->value.octet_string);
                int sl = asn1_len(other->value.octet_string);
                if (s && sl > 0) { ctl_der.assign(s, s + sl); ok = true; }
            }
        }
    }
    PKCS7_free(p7);
    if (!ok) return nullptr;
    DWORD err = 0;
    return (CTL_INFO *)decode_alloc(x509_type(PKCS_CTL_ID), ctl_der.data(), ctl_der.size(), &err);
}

std::vector<BYTE> wrap_ctl_in_pkcs7(const std::vector<BYTE> &ctl_der)
{
    /* encapContentInfo: SEQUENCE { OID szOID_CTL, [0] EXPLICIT ctl_der } */
    std::vector<BYTE> eci;
    append(eci, der_oid(OID_CTL));
    append(eci, der_wrap(0xA0, ctl_der));
    /* SignedData: SEQUENCE { version 1, digestAlgorithms SET{}, encapContentInfo, signerInfos SET{} } */
    std::vector<BYTE> sd;
    append(sd, der_int(1));
    der_put(sd, 0x31, nullptr, 0);
    append(sd, der_wrap(0x30, eci));
    der_put(sd, 0x31, nullptr, 0);
    /* ContentInfo: SEQUENCE { OID signedData, [0] EXPLICIT SignedData } */
    std::vector<BYTE> ci;
    append(ci, der_oid(OID_PKCS7_SIGNED));
    append(ci, der_wrap(0xA0, der_wrap(0x30, sd)));
    return der_wrap(0x30, ci);
}

bool hex_match_bytes(const BYTE *buf, size_t n, const BYTE *hash, DWORD hash_len)
{
    if (!buf || !n || !hash || !hash_len) return false;
    auto to_hex = [](const BYTE *h, DWORD l) {
        static const char hx[] = "0123456789abcdef";
        std::string s; s.reserve(l * 2);
        for (DWORD i = 0; i < l; i++) { s += hx[h[i] >> 4]; s += hx[h[i] & 0xF]; }
        return s;
    };
    std::string want = to_hex(hash, hash_len);
    /* Check UTF-16LE hex string (with or without trailing NUL) */
    if ((n & 1) == 0) {
        size_t chars = n / 2;
        while (chars && buf[(chars - 1) * 2] == 0 && buf[(chars - 1) * 2 + 1] == 0) chars--;
        if (chars == want.size()) {
            bool match = true;
            for (size_t i = 0; i < chars; i++) {
                if (buf[i * 2 + 1] != 0 || tolower(buf[i * 2]) != want[i]) { match = false; break; }
            }
            if (match) return true;
        }
    }
    /* Check ASCII hex string (with or without trailing NUL) */
    size_t an = n;
    while (an && buf[an - 1] == 0) an--;
    if (an == want.size()) {
        bool match = true;
        for (size_t i = 0; i < an; i++) if (tolower(buf[i]) != want[i]) { match = false; break; }
        if (match) return true;
    }
    return false;
}

bool is_safe_cat_filename(const WCHAR *name)
{
    if (!name || !*name || name[0] == '.') return false;
    size_t len = 0;
    while (name[len]) {
        WCHAR c = name[len];
        if (c < 0x20 || c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|') return false;
        len++;
        if (len > 200) return false;
    }
    for (size_t i = 0; i + 1 < len; i++) if (name[i] == '.' && name[i + 1] == '.') return false;
    return true;
}

std::string find_ci_entry_in_dir(const std::string &dir, const std::string &name)
{
    DIR *d = opendir(dir.c_str());
    if (!d) return name;
    std::string matched = name;
    while (struct dirent *de = readdir(d)) {
        if (!strcasecmp(de->d_name, name.c_str())) { matched = de->d_name; break; }
    }
    closedir(d);
    return matched;
}

bool catroot_paths(const GUID_ &sub, std::string &unix_dir, std::string &win_dir)
{
    std::string g = guid_to_braced_upper(sub);
    win_dir = "C:\\Windows\\System32\\CatRoot\\" + g;
    char base[4096];
    std::string rel = "drive_c/windows/system32/CatRoot/" + g;
    const char *dir = tt_prefix_path(base, sizeof base, nullptr, rel.c_str());
    if (!dir || !*dir) return false;
    unix_dir = dir;
    return true;
}

/* ---- Catalog Admin handles & HCATINFO contexts (thread-safe, ABA-safe) ---- */
constexpr DWORD CATADMIN_MAGIC = 0x54414343;
constexpr DWORD CATINFO_MAGIC  = 0x49544143;
constexpr size_t MAX_CAT_FILE_BYTES = 16 * 1024 * 1024;

struct cat_admin {
    DWORD magic = CATADMIN_MAGIC;
    uint64_t id = 0;
    GUID_ subsystem = GUID_DRIVER_ACTION_VERIFY;
    const EVP_MD *md = EVP_sha1();
};

struct cat_info {
    DWORD magic = CATINFO_MAGIC;
    uint64_t owner_id = 0;
    std::vector<WCHAR> win_path;
    std::vector<std::vector<WCHAR>> matches;
    size_t next_idx = 0;
};

pthread_mutex_t cat_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t g_next_cat_admin_id = 1;
std::vector<cat_admin *> *g_cat_admins;
std::vector<cat_info *> *g_cat_infos;

cat_admin *find_cat_admin_locked(void *h)
{
    if (!h || !g_cat_admins) return nullptr;
    for (cat_admin *c : *g_cat_admins) if (c == h) return c;
    return nullptr;
}

cat_info *find_cat_info_locked(void *h)
{
    if (!h || !g_cat_infos) return nullptr;
    for (cat_info *ci : *g_cat_infos) if (ci == h) return ci;
    return nullptr;
}

BOOL calc_hash(const EVP_MD *md, HANDLE file, DWORD *len, BYTE *out, DWORD flags)
{
    if (!file || file == (HANDLE)(intptr_t)-1 || !len || flags) return fail(ERROR_INVALID_PARAMETER);
    if (!tt_mem_readable(len, sizeof *len)) return fail(ERROR_INVALID_PARAMETER);
    DWORD need = (DWORD)EVP_MD_get_size(md);
    if (!out || *len < need) { *len = need; return fail(ERROR_INSUFFICIENT_BUFFER_); }
    std::vector<unsigned char> f;
    if (!read_handle_all(file, f)) return fail(ERROR_INVALID_HANDLE);
    std::vector<unsigned char> h = file_hash_auth(f, md);
    memcpy(out, h.data(), need);
    *len = need;
    return TRUE;
}

/* ---- CryptCATOpen / catalog store handle (thread-safe, stable element addresses) ---- */
constexpr DWORD CATSTORE_MAGIC = 0x53544143;

struct CatAttrEntry {
    CRYPTCATATTRIBUTE_ pub{};
    std::vector<WCHAR> tag;
    std::vector<BYTE> val;
    void bind()
    {
        pub.cbStruct = sizeof pub;
        pub.pwszReferenceTag = tag.empty() ? nullptr : tag.data();
        pub.cbValue = (DWORD)val.size();
        pub.pbValue = val.empty() ? nullptr : val.data();
    }
};

struct CatMemberEntry {
    CRYPTCATMEMBER_ pub{};
    std::vector<WCHAR> tag;
    std::vector<WCHAR> filename;
    std::unique_ptr<OwnedIndirectData> indirect;
    std::vector<BYTE> enc_indirect;
    std::vector<BYTE> enc_memberinfo;
    std::vector<std::unique_ptr<CatAttrEntry>> attrs;
    void bind()
    {
        pub.cbStruct = sizeof pub;
        pub.pwszReferenceTag = tag.empty() ? nullptr : tag.data();
        pub.pwszFileName = filename.empty() ? nullptr : filename.data();
        pub.pIndirectData = indirect ? &indirect->pub : nullptr;
        pub.sEncodedIndirectData.cbData = (DWORD)enc_indirect.size();
        pub.sEncodedIndirectData.pbData = enc_indirect.empty() ? nullptr : enc_indirect.data();
        pub.sEncodedMemberInfo.cbData = (DWORD)enc_memberinfo.size();
        pub.sEncodedMemberInfo.pbData = enc_memberinfo.empty() ? nullptr : enc_memberinfo.data();
    }
};

struct CatStore {
    uint64_t id = 0;
    DWORD magic = CATSTORE_MAGIC;
    std::vector<WCHAR> path_w;
    std::string unix_path;
    DWORD version = 0x100;
    DWORD encoding = 0x10001;
    std::vector<std::unique_ptr<CatMemberEntry>> members;
    std::vector<std::unique_ptr<CatAttrEntry>> cat_attrs;
};

pthread_mutex_t catstore_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t g_next_cat_store_id = 1;
std::vector<CatStore *> *g_cat_stores;

CatStore *find_cat_store_locked(HANDLE h)
{
    if (!h || h == (HANDLE)(intptr_t)-1 || !g_cat_stores) return nullptr;
    for (CatStore *s : *g_cat_stores) if (s == h) return s;
    return nullptr;
}

CatMemberEntry *find_member_in_store(CatStore *s, const CRYPTCATMEMBER_ *m)
{
    for (auto &up : s->members) if (&up->pub == m) return up.get();
    return nullptr;
}

std::vector<WCHAR> ctl_entry_tag_w(const CTL_ENTRY &e)
{
    const BYTE *sb = e.SubjectIdentifier.pbData;
    DWORD sl = e.SubjectIdentifier.cbData;
    std::vector<WCHAR> tag;
    if (sb && sl >= 2 && (sl & 1) == 0 && sb[sl - 1] == 0 && sb[sl - 2] == 0) {
        size_t cnt = sl / 2;
        tag.resize(cnt);
        for (size_t k = 0; k < cnt; k++) tag[k] = (WCHAR)(sb[k * 2] | (sb[k * 2 + 1] << 8));
    } else if (sb && sl > 0) {
        static const char hx[] = "0123456789ABCDEF";
        std::string hs; hs.reserve(sl * 2);
        for (DWORD k = 0; k < sl; k++) { hs += hx[sb[k] >> 4]; hs += hx[sb[k] & 0xF]; }
        tag = u2w(hs);
    }
    return tag;
}

bool load_catalog_into_store(CatStore *s, const std::vector<unsigned char> &bytes)
{
    CTL_INFO *ci = decode_ctl_from_cat(bytes);
    if (!ci) return false;
    if (ci->SubjectAlgorithm.pszObjId && !strcmp(ci->SubjectAlgorithm.pszObjId, OID_CAT_LIST_MEMBER2))
        s->version = 0x200;
    else
        s->version = 0x100;

    for (DWORD i = 0; i < ci->cCTLEntry; i++) {
        const CTL_ENTRY &e = ci->rgCTLEntry[i];
        auto m = std::make_unique<CatMemberEntry>();
        m->tag = ctl_entry_tag_w(e);
        m->pub.dwCertVersion = 0x200;
        for (DWORD a = 0; a < e.cAttribute; a++) {
            const ATTR &at = e.rgAttribute[a];
            if (!at.pszObjId || !at.cValue || !at.rgValue) continue;
            for (DWORD v = 0; v < at.cValue; v++) {
                const BLOB &b = at.rgValue[v];
                if (!b.pbData || !b.cbData) continue;
                if (!strcmp(at.pszObjId, OID_SPC_INDIRECT_DATA)) {
                    m->enc_indirect.assign(b.pbData, b.pbData + b.cbData);
                    auto oid_data = std::make_unique<OwnedIndirectData>();
                    if (decode_spc_indirect(b.pbData, b.cbData, *oid_data)) m->indirect = std::move(oid_data);
                } else if (!strcmp(at.pszObjId, OID_CAT_MEMBERINFO)) {
                    m->enc_memberinfo.assign(b.pbData, b.pbData + b.cbData);
                    GUID_ g{}; DWORD cv = 0;
                    if (decode_cat_memberinfo(b.pbData, b.cbData, g, cv)) {
                        m->pub.gSubjectType = g;
                        m->pub.dwCertVersion = cv;
                    }
                } else if (!strcmp(at.pszObjId, OID_CAT_NAMEVALUE)) {
                    auto ae = std::make_unique<CatAttrEntry>();
                    DWORD fl = 0;
                    if (decode_cat_namevalue(b.pbData, b.cbData, ae->tag, fl, ae->val)) {
                        ae->pub.dwAttrTypeAndAction = fl;
                        ae->bind();
                        m->attrs.push_back(std::move(ae));
                    }
                }
            }
        }
        m->bind();
        s->members.push_back(std::move(m));
    }

    for (DWORD i = 0; i < ci->cExtension; i++) {
        const EXT &ex = ci->rgExtension[i];
        if (!ex.pszObjId || strcmp(ex.pszObjId, OID_CAT_NAMEVALUE) != 0) continue;
        auto ae = std::make_unique<CatAttrEntry>();
        DWORD fl = 0;
        if (decode_cat_namevalue(ex.Value.pbData, ex.Value.cbData, ae->tag, fl, ae->val)) {
            ae->pub.dwAttrTypeAndAction = fl;
            ae->bind();
            s->cat_attrs.push_back(std::move(ae));
        }
    }

    tt_heap_free(ci);
    return true;
}

/* ---- Wintrust policy registration & cache ---- */
const char16_t REG_SW_PUBLISHING[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\WinTrust\\Trust Providers\\Software Publishing";
const char16_t REG_STATE[] = u"State";

struct ActionCacheEntry {
    GUID_ guid;
    CRYPT_PROVIDER_FUNCTIONS_ pfns;
};
pthread_mutex_t action_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<ActionCacheEntry> *g_action_cache;

void invalidate_action_cache(const GUID_ &g)
{
    tt::ScopedLock l(action_lock);
    if (!g_action_cache) return;
    for (auto it = g_action_cache->begin(); it != g_action_cache->end(); ++it) {
        if (guid_eq(it->guid, g)) { g_action_cache->erase(it); return; }
    }
}

/* Helper callbacks returned inside CRYPT_PROVIDER_FUNCTIONS */
static WINAPI void *wt_alloc(DWORD cb) { return calloc(1, cb ? cb : 1); }
static WINAPI void wt_free(void *p) { free(p); }
static WINAPI BOOL wt_add_store(PROV_DATA *pd, void *store)
{
    if (!pd || !tt_mem_readable(pd, sizeof *pd) || !safe_store_is(store)) return fail(ERROR_INVALID_PARAMETER);
    if (pd->chStores >= 0x100000) return fail(ERROR_NOT_ENOUGH_MEMORY);
    void *dup = store_dup(store);
    if (!dup) return fail(ERROR_NOT_ENOUGH_MEMORY);
    void **n = (void **)realloc(pd->pahStores, (size_t)(pd->chStores + 1) * sizeof(void *));
    if (!n) { store_close(dup); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    pd->pahStores = n;
    pd->pahStores[pd->chStores++] = dup;
    return TRUE;
}
static WINAPI BOOL wt_add_sgnr(PROV_DATA *pd, BOOL counter, DWORD idx, PROV_SGNR *sgnr)
{
    if (!pd || !tt_mem_readable(pd, sizeof *pd) || !sgnr || !tt_mem_readable(sgnr, sizeof *sgnr))
        return fail(ERROR_INVALID_PARAMETER);
    PROV_SGNR copy = *sgnr;
    if (!copy.cbStruct) copy.cbStruct = sizeof copy;
    if (!counter) {
        if (pd->csSigners >= 0x100000) return fail(ERROR_NOT_ENOUGH_MEMORY);
        PROV_SGNR *n = (PROV_SGNR *)realloc(pd->pasSigners, (size_t)(pd->csSigners + 1) * sizeof(PROV_SGNR));
        if (!n) return fail(ERROR_NOT_ENOUGH_MEMORY);
        pd->pasSigners = n;
        pd->pasSigners[pd->csSigners++] = copy;
        return TRUE;
    }
    if (idx >= pd->csSigners || !pd->pasSigners) return fail(ERROR_INVALID_PARAMETER);
    PROV_SGNR *p = &pd->pasSigners[idx];
    if (p->csCounterSigners >= 0x100000) return fail(ERROR_NOT_ENOUGH_MEMORY);
    PROV_SGNR *n = (PROV_SGNR *)realloc(p->pasCounterSigners, (size_t)(p->csCounterSigners + 1) * sizeof(PROV_SGNR));
    if (!n) return fail(ERROR_NOT_ENOUGH_MEMORY);
    p->pasCounterSigners = n;
    p->pasCounterSigners[p->csCounterSigners++] = copy;
    return TRUE;
}
static WINAPI BOOL wt_add_cert(PROV_DATA *pd, DWORD idx, BOOL counter, DWORD cidx, const CERT_CONTEXT *cert)
{
    if (!pd || !tt_mem_readable(pd, sizeof *pd) || !cert || !tt_mem_readable(cert, sizeof *cert) ||
        idx >= pd->csSigners || !pd->pasSigners)
        return fail(ERROR_INVALID_PARAMETER);
    PROV_SGNR *s = &pd->pasSigners[idx];
    if (counter) {
        if (cidx >= s->csCounterSigners || !s->pasCounterSigners) return fail(ERROR_INVALID_PARAMETER);
        s = &s->pasCounterSigners[cidx];
    }
    if (s->csCertChain >= 0x100000) return fail(ERROR_NOT_ENOUGH_MEMORY);
    typedef const CERT_CONTEXT *(WINAPI *dup_t)(const CERT_CONTEXT *);
    const CERT_CONTEXT *dup = ((dup_t)tt_builtin_lookup("crypt32", "CertDuplicateCertificateContext"))(cert);
    if (!dup) return fail(ERROR_INVALID_PARAMETER);
    PROV_CERT *n = (PROV_CERT *)realloc(s->pasCertChain, (size_t)(s->csCertChain + 1) * sizeof(PROV_CERT));
    if (!n) { cert_free(dup); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    s->pasCertChain = n;
    PROV_CERT pc{};
    pc.cbStruct = sizeof pc;
    pc.pCert = dup;
    s->pasCertChain[s->csCertChain++] = pc;
    return TRUE;
}
static WINAPI BOOL wt_add_privdata(PROV_DATA *pd, PROV_PRIVDATA *priv)
{
    if (!pd || !tt_mem_readable(pd, sizeof *pd) || !priv || !tt_mem_readable(priv, sizeof *priv))
        return fail(ERROR_INVALID_PARAMETER);
    if (pd->csProvPrivData >= 0x100000) return fail(ERROR_NOT_ENOUGH_MEMORY);
    PROV_PRIVDATA *n = (PROV_PRIVDATA *)realloc(pd->pasProvPrivData, (size_t)(pd->csProvPrivData + 1) * sizeof(PROV_PRIVDATA));
    if (!n) return fail(ERROR_NOT_ENOUGH_MEMORY);
    pd->pasProvPrivData = n;
    pd->pasProvPrivData[pd->csProvPrivData++] = *priv;
    return TRUE;
}

typedef LONG (WINAPI *reg_create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *reg_open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *reg_set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *reg_query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *reg_close_t)(HANDLE);
typedef LONG (WINAPI *reg_delete_t)(HANDLE, const WCHAR *);

void *load_provider_from_reg(const std::string &guid_str, const char *stage,
                             std::vector<std::pair<std::string, HANDLE>> &loaded_mods)
{
    std::vector<WCHAR> path = u2w(std::string("Software\\Microsoft\\Cryptography\\Providers\\Trust\\") + stage + "\\" + guid_str);
    auto ropen = (reg_open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto rclose = (reg_close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    HANDLE k = nullptr;
    if (ropen((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, path.data(), 0, 0x20019 /* KEY_READ */, &k) != 0) return nullptr;
    WCHAR dll[MAX_PATH_] = {}, fn[MAX_PATH_] = {};
    bool ok1 = read_reg_wstr(k, (const WCHAR *)u"$DLL", dll, MAX_PATH_);
    bool ok2 = read_reg_wstr(k, (const WCHAR *)u"$Function", fn, MAX_PATH_);
    rclose(k);
    if (!ok1 || !ok2) return nullptr;

    std::string dll8 = w2u(dll);
    HANDLE mod = nullptr;
    bool fresh = false;
    for (const auto &entry : loaded_mods) {
        if (!strcasecmp(entry.first.c_str(), dll8.c_str())) { mod = entry.second; break; }
    }
    if (!mod) {
        typedef HANDLE (WINAPI *loadlib_t)(const WCHAR *);
        mod = ((loadlib_t)tt_builtin_lookup("kernel32", "LoadLibraryW"))(dll);
        if (!mod) return nullptr;
        fresh = true;
    }
    typedef void *(WINAPI *getproc_t)(HANDLE, const char *);
    std::string fn8 = w2u(fn);
    void *p = ((getproc_t)tt_builtin_lookup("kernel32", "GetProcAddress"))(mod, fn8.c_str());
    if (!p) {
        if (fresh) ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "FreeLibrary"))(mod);
        return nullptr;
    }
    if (fresh) loaded_mods.emplace_back(std::move(dll8), mod);
    return p;
}

bool write_provider_reg(const std::string &guid_str, const char *stage, const CRYPT_TRUST_REG_ENTRY_ &e)
{
    if (!e.pwszDLLName || !e.pwszFunctionName) return true;
    std::vector<WCHAR> path = u2w(std::string("Software\\Microsoft\\Cryptography\\Providers\\Trust\\") + stage + "\\" + guid_str);
    auto rcreate = (reg_create_t)tt_builtin_lookup("advapi32", "RegCreateKeyExW");
    auto rset = (reg_set_t)tt_builtin_lookup("advapi32", "RegSetValueExW");
    auto rclose = (reg_close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    HANDLE k = nullptr;
    if (rcreate((HANDLE)(ULONG_PTR)0x80000002, path.data(), 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &k, nullptr) != 0) return false;
    size_t dl = 0; while (e.pwszDLLName[dl]) dl++;
    size_t fl = 0; while (e.pwszFunctionName[fl]) fl++;
    LONG r1 = rset(k, (const WCHAR *)u"$DLL", 0, 1 /* REG_SZ */, (const BYTE *)e.pwszDLLName, (DWORD)(dl + 1) * 2);
    LONG r2 = rset(k, (const WCHAR *)u"$Function", 0, 1 /* REG_SZ */, (const BYTE *)e.pwszFunctionName, (DWORD)(fl + 1) * 2);
    rclose(k);
    return r1 == 0 && r2 == 0;
}

void delete_provider_reg(const std::string &guid_str, const char *stage)
{
    std::vector<WCHAR> path = u2w(std::string("Software\\Microsoft\\Cryptography\\Providers\\Trust\\") + stage + "\\" + guid_str);
    auto rdel = (reg_delete_t)tt_builtin_lookup("advapi32", "RegDeleteKeyW");
    rdel((HANDLE)(ULONG_PTR)0x80000002, path.data());
}

} // namespace

/* ---- Shared cr:: helpers used by crypt_msg.cpp & crypt_sip.cpp ---- */
namespace cr {

bool is_catalog_bytes(const std::vector<unsigned char> &f)
{
    CTL_INFO *ci = decode_ctl_from_cat(f);
    if (!ci) return false;
    tt_heap_free(ci);
    return true;
}

bool catalog_match_member(const std::vector<unsigned char> &cat_bytes, const WCHAR *member_tag,
                          const BYTE *calc_hash, DWORD calc_hash_len,
                          const std::vector<unsigned char> *member_file)
{
    if ((!calc_hash || !calc_hash_len) && !member_file) return false;
    CTL_INFO *ci = decode_ctl_from_cat(cat_bytes);
    if (!ci) return false;

    const EVP_MD *default_md = (ci->SubjectAlgorithm.pszObjId && !strcmp(ci->SubjectAlgorithm.pszObjId, OID_CAT_LIST_MEMBER2))
                                   ? EVP_sha256() : EVP_sha1();
    std::vector<std::pair<const EVP_MD *, std::vector<unsigned char>>> hash_cache;
    auto get_file_hash = [&](const EVP_MD *md) -> const std::vector<unsigned char> & {
        for (const auto &kv : hash_cache) if (kv.first == md) return kv.second;
        hash_cache.emplace_back(md, file_hash_auth(*member_file, md));
        return hash_cache.back().second;
    };

    auto match_entry_hash = [&](const CTL_ENTRY &e, const BYTE *h, DWORD hl) -> bool {
        if (e.SubjectIdentifier.cbData == hl && e.SubjectIdentifier.pbData &&
            memcmp(e.SubjectIdentifier.pbData, h, hl) == 0)
            return true;
        if (hex_match_bytes(e.SubjectIdentifier.pbData, e.SubjectIdentifier.cbData, h, hl))
            return true;
        for (DWORD a = 0; a < e.cAttribute; a++) {
            const ATTR &at = e.rgAttribute[a];
            if (!at.pszObjId || strcmp(at.pszObjId, OID_SPC_INDIRECT_DATA) != 0) continue;
            for (DWORD v = 0; v < at.cValue; v++) {
                const BLOB &b = at.rgValue[v];
                if (!b.pbData || !b.cbData) continue;
                std::vector<unsigned char> dv(b.pbData, b.pbData + b.cbData), dig;
                const EVP_MD *md = nullptr;
                if (indirect_digest_der(dv, &md, dig) && dig.size() == hl && memcmp(dig.data(), h, hl) == 0)
                    return true;
            }
        }
        return false;
    };

    bool found = false;
    for (DWORD i = 0; i < ci->cCTLEntry && !found; i++) {
        const CTL_ENTRY &e = ci->rgCTLEntry[i];
        if (member_tag && *member_tag) {
            std::vector<WCHAR> etag = ctl_entry_tag_w(e);
            if (etag.empty() || wicmp(etag.data(), member_tag) != 0) continue;
        }
        if (calc_hash && calc_hash_len) {
            if (match_entry_hash(e, calc_hash, calc_hash_len)) { found = true; break; }
            continue;
        }
        /* Match against member_file using the entry's own SpcIndirectData digest algorithm(s) first */
        bool saw_indirect = false;
        for (DWORD a = 0; a < e.cAttribute && !found; a++) {
            const ATTR &at = e.rgAttribute[a];
            if (!at.pszObjId || strcmp(at.pszObjId, OID_SPC_INDIRECT_DATA) != 0) continue;
            for (DWORD v = 0; v < at.cValue && !found; v++) {
                const BLOB &b = at.rgValue[v];
                if (!b.pbData || !b.cbData) continue;
                std::vector<unsigned char> dv(b.pbData, b.pbData + b.cbData), dig;
                const EVP_MD *md = nullptr;
                if (indirect_digest_der(dv, &md, dig) && md && !dig.empty()) {
                    saw_indirect = true;
                    const auto &fh = get_file_hash(md);
                    if (fh.size() == dig.size() && memcmp(fh.data(), dig.data(), dig.size()) == 0)
                        found = true;
                }
            }
        }
        if (found) break;
        /* Fallback when entry carries only SubjectIdentifier hash (no SpcIndirectData) */
        if (!saw_indirect) {
            const EVP_MD *cands[2] = { default_md, default_md == EVP_sha256() ? EVP_sha1() : EVP_sha256() };
            for (const EVP_MD *md : cands) {
                const auto &fh = get_file_hash(md);
                if (!fh.empty() && ((e.SubjectIdentifier.cbData == fh.size() && e.SubjectIdentifier.pbData &&
                                     memcmp(e.SubjectIdentifier.pbData, fh.data(), fh.size()) == 0) ||
                                    hex_match_bytes(e.SubjectIdentifier.pbData, e.SubjectIdentifier.cbData, fh.data(), (DWORD)fh.size()))) {
                    found = true;
                    break;
                }
            }
        }
    }
    tt_heap_free(ci);
    return found;
}

bool catalog_has_hash(const std::vector<unsigned char> &cat_bytes, const BYTE *hash, DWORD hash_len)
{
    return catalog_match_member(cat_bytes, nullptr, hash, hash_len, nullptr);
}

} // namespace cr

/* ---- Softpub policy provider entry points (exported from both wintrust.dll and softpub.dll) ---- */
static WINAPI LONG tt_SoftpubInitialize(PROV_DATA *pd)
{
    if (!pd) return (LONG)E_INVALIDARG_;
    return 0; /* S_OK */
}
static WINAPI LONG tt_SoftpubLoadMessage(PROV_DATA *pd)
{
    if (!pd) return (LONG)E_INVALIDARG_;
    return 0;
}
static WINAPI LONG tt_SoftpubLoadSignature(PROV_DATA *pd)
{
    if (!pd) return (LONG)E_INVALIDARG_;
    return 0;
}
static WINAPI LONG tt_WintrustCertificateTrust(PROV_DATA *pd)
{
    if (!pd) return (LONG)E_INVALIDARG_;
    if (pd->csSigners == 0 || !pd->pasSigners) return (LONG)TRUST_E_NOSIGNATURE_;
    return (LONG)pd->dwFinalError;
}
static WINAPI BOOL tt_SoftpubCheckCert(PROV_DATA *pd, DWORD idx, BOOL counter, DWORD cidx)
{
    if (!pd || !tt_mem_readable(pd, sizeof *pd) || idx >= pd->csSigners || !pd->pasSigners)
        return fail(ERROR_INVALID_PARAMETER);
    if (counter) {
        const PROV_SGNR &s = pd->pasSigners[idx];
        if (cidx >= s.csCounterSigners || !s.pasCounterSigners) return fail(ERROR_INVALID_PARAMETER);
        return s.pasCounterSigners[cidx].dwError == 0;
    }
    return pd->pasSigners[idx].dwError == 0;
}
static WINAPI LONG tt_SoftpubDefCertInit(PROV_DATA *pd)
{
    if (!pd) return (LONG)E_INVALIDARG_;
    return 0;
}
static WINAPI LONG tt_SoftpubCleanup(PROV_DATA *pd)
{
    if (!pd) return (LONG)E_INVALIDARG_;
    return 0;
}
static WINAPI LONG tt_SoftpubAuthenticode(PROV_DATA *pd)
{
    if (!pd) return (LONG)E_INVALIDARG_;
    return (LONG)pd->dwFinalError;
}
static WINAPI LONG tt_SoftpubDumpStructure(PROV_DATA *pd)
{
    if (!pd) return (LONG)E_INVALIDARG_;
    return 0;
}
static WINAPI LONG tt_HTTPSCertificateTrust(PROV_DATA *pd) { return tt_WintrustCertificateTrust(pd); }
static WINAPI LONG tt_HTTPSFinalProv(PROV_DATA *pd) { return tt_SoftpubAuthenticode(pd); }
static WINAPI LONG tt_GenericChainCertificateTrust(PROV_DATA *pd) { return tt_WintrustCertificateTrust(pd); }
static WINAPI LONG tt_GenericChainFinalProv(PROV_DATA *pd) { return tt_SoftpubAuthenticode(pd); }
static WINAPI LONG tt_DriverInitializePolicy(PROV_DATA *pd) { return tt_SoftpubInitialize(pd); }
static WINAPI LONG tt_DriverFinalPolicy(PROV_DATA *pd) { return tt_SoftpubAuthenticode(pd); }
static WINAPI LONG tt_DriverCleanupPolicy(PROV_DATA *pd) { return tt_SoftpubCleanup(pd); }
static WINAPI BOOL tt_OpenPersonalTrustDBDialog(HWND hwnd)
{
    (void)hwnd;
    TT_FIXME("OpenPersonalTrustDBDialog(%p): non-interactive runtime\n", hwnd);
    tt_set_last_error(ERROR_CANCELLED_);
    return FALSE;
}

/* ---- Wintrust policy flags, action registration & WTHelper* ---- */
static WINAPI BOOL tt_WintrustSetRegPolicyFlags(DWORD flags)
{
    auto rcreate = (reg_create_t)tt_builtin_lookup("advapi32", "RegCreateKeyExW");
    auto rset = (reg_set_t)tt_builtin_lookup("advapi32", "RegSetValueExW");
    auto rclose = (reg_close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    HANDLE k = nullptr;
    LONG r = rcreate((HANDLE)(ULONG_PTR)0x80000001 /* HKCU */, (const WCHAR *)REG_SW_PUBLISHING, 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &k, nullptr);
    if (r == 0) {
        r = rset(k, (const WCHAR *)REG_STATE, 0, 4 /* REG_DWORD */, (const BYTE *)&flags, sizeof flags);
        rclose(k);
    }
    if (r != 0) return fail((DWORD)r);
    return TRUE;
}

static WINAPI void tt_WintrustGetRegPolicyFlags(DWORD *pdwPolicyFlags)
{
    if (!pdwPolicyFlags || !tt_mem_readable(pdwPolicyFlags, sizeof *pdwPolicyFlags)) return;
    *pdwPolicyFlags = WTPF_DEFAULT_STATE;
    auto ropen = (reg_open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto rquery = (reg_query_t)tt_builtin_lookup("advapi32", "RegQueryValueExW");
    auto rclose = (reg_close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    HANDLE k = nullptr;
    LONG r = ropen((HANDLE)(ULONG_PTR)0x80000001 /* HKCU */, (const WCHAR *)REG_SW_PUBLISHING, 0, 0x20019 /* KEY_READ */, &k);
    if (r == 0) {
        DWORD val = 0, sz = sizeof val, type = 0;
        r = rquery(k, (const WCHAR *)REG_STATE, nullptr, &type, (BYTE *)&val, &sz);
        rclose(k);
        if (r == 0 && sz == sizeof val) {
            *pdwPolicyFlags = val;
            return;
        }
    }
    tt_WintrustSetRegPolicyFlags(WTPF_DEFAULT_STATE);
}

static WINAPI BOOL tt_WintrustAddActionID(GUID_ *pgActionID, DWORD fdwFlags, CRYPT_REGISTER_ACTIONID_ *psProvInfo)
{
    if (!pgActionID || !psProvInfo || !tt_mem_readable(pgActionID, sizeof *pgActionID) ||
        !tt_mem_readable(psProvInfo, sizeof *psProvInfo) || psProvInfo->cbStruct != sizeof *psProvInfo)
        return fail(ERROR_INVALID_PARAMETER);
    (void)fdwFlags;
    std::string g = guid_to_braced_upper(*pgActionID);
    bool ok = true;
    ok = ok && write_provider_reg(g, "Initialization", psProvInfo->sInitProvider);
    ok = ok && write_provider_reg(g, "Message", psProvInfo->sObjectProvider);
    ok = ok && write_provider_reg(g, "Signature", psProvInfo->sSignatureProvider);
    ok = ok && write_provider_reg(g, "Certificate", psProvInfo->sCertificateProvider);
    ok = ok && write_provider_reg(g, "CertCheck", psProvInfo->sCertificatePolicyProvider);
    ok = ok && write_provider_reg(g, "FinalPolicy", psProvInfo->sFinalPolicyProvider);
    ok = ok && write_provider_reg(g, "DiagnosticPolicy", psProvInfo->sTestPolicyProvider);
    ok = ok && write_provider_reg(g, "Cleanup", psProvInfo->sCleanupProvider);
    invalidate_action_cache(*pgActionID);
    return ok ? TRUE : fail(ERROR_ACCESS_DENIED);
}

static WINAPI BOOL tt_WintrustRemoveActionID(GUID_ *pgActionID)
{
    if (!pgActionID || !tt_mem_readable(pgActionID, sizeof *pgActionID)) return fail(ERROR_INVALID_PARAMETER);
    std::string g = guid_to_braced_upper(*pgActionID);
    static const char *const stages[] = { "Initialization", "Message", "Signature", "Certificate", "CertCheck", "FinalPolicy", "DiagnosticPolicy", "Cleanup" };
    for (const char *s : stages) delete_provider_reg(g, s);
    invalidate_action_cache(*pgActionID);
    return TRUE;
}

static WINAPI BOOL tt_WintrustAddDefaultForUsage(const char *pszUsageOID, CRYPT_PROVIDER_REGDEFUSAGE_ *psDefUsage)
{
    if (!pszUsageOID || !*pszUsageOID || !psDefUsage || !tt_mem_readable(psDefUsage, sizeof *psDefUsage) ||
        psDefUsage->cbStruct != sizeof *psDefUsage || !psDefUsage->pgActionID || !psDefUsage->pwszDllName)
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> path = u2w(std::string("Software\\Microsoft\\Cryptography\\Providers\\Trust\\Usages\\") + pszUsageOID);
    auto rcreate = (reg_create_t)tt_builtin_lookup("advapi32", "RegCreateKeyExW");
    auto rset = (reg_set_t)tt_builtin_lookup("advapi32", "RegSetValueExW");
    auto rclose = (reg_close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    HANDLE k = nullptr;
    LONG r = rcreate((HANDLE)(ULONG_PTR)0x80000002, path.data(), 0, nullptr, 0, 0x20006, nullptr, &k, nullptr);
    if (r != 0) return fail((DWORD)r);
    std::vector<WCHAR> gw = u2w(guid_to_braced_upper(*psDefUsage->pgActionID));
    rset(k, (const WCHAR *)u"DefaultId", 0, 1, (const BYTE *)gw.data(), (DWORD)gw.size() * 2);
    size_t dl = 0; while (psDefUsage->pwszDllName[dl]) dl++;
    rset(k, (const WCHAR *)u"CallbackDll", 0, 1, (const BYTE *)psDefUsage->pwszDllName, (DWORD)(dl + 1) * 2);
    if (psDefUsage->pwszLoadCallbackDataFunctionName) {
        std::vector<WCHAR> lw = u2w(psDefUsage->pwszLoadCallbackDataFunctionName);
        rset(k, (const WCHAR *)u"CallbackAllocFunction", 0, 1, (const BYTE *)lw.data(), (DWORD)lw.size() * 2);
    }
    if (psDefUsage->pwszFreeCallbackDataFunctionName) {
        std::vector<WCHAR> fw = u2w(psDefUsage->pwszFreeCallbackDataFunctionName);
        rset(k, (const WCHAR *)u"CallbackFreeFunction", 0, 1, (const BYTE *)fw.data(), (DWORD)fw.size() * 2);
    }
    rclose(k);
    return TRUE;
}

static WINAPI BOOL tt_WintrustLoadFunctionPointers(GUID_ *pgActionID, CRYPT_PROVIDER_FUNCTIONS_ *pPfns)
{
    if (!pPfns || !tt_mem_readable(pPfns, sizeof(DWORD))) return FALSE;
    if (!pgActionID || !tt_mem_readable(pgActionID, sizeof *pgActionID)) return fail(ERROR_INVALID_PARAMETER);
    constexpr DWORD min_cb = (DWORD)offsetof(CRYPT_PROVIDER_FUNCTIONS_, pfnCleanupPolicy);
    DWORD cb = pPfns->cbStruct;
    if (cb < min_cb) return FALSE;
    size_t copy_sz = std::min<size_t>(cb, sizeof *pPfns);
    if (!tt_mem_writable(pPfns, copy_sz)) return FALSE;

    {
        tt::ScopedLock l(action_lock);
        if (g_action_cache) {
            for (const auto &e : *g_action_cache) {
                if (guid_eq(e.guid, *pgActionID)) {
                    memcpy(pPfns, &e.pfns, copy_sz);
                    pPfns->cbStruct = cb;
                    return TRUE;
                }
            }
        }
    }

    CRYPT_PROVIDER_FUNCTIONS_ f{};
    f.cbStruct = sizeof f;
    f.pfnAlloc = wt_alloc;
    f.pfnFree = wt_free;
    f.pfnAddStore2Chain = wt_add_store;
    f.pfnAddSgnr2Chain = wt_add_sgnr;
    f.pfnAddCert2Chain = wt_add_cert;
    f.pfnAddPrivData2Chain = wt_add_privdata;

    std::string g = guid_to_braced_upper(*pgActionID);
    std::vector<std::pair<std::string, HANDLE>> loaded_mods;
    f.pfnInitialize       = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "Initialization", loaded_mods);
    f.pfnObjectTrust      = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "Message", loaded_mods);
    f.pfnSignatureTrust   = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "Signature", loaded_mods);
    f.pfnCertificateTrust = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "Certificate", loaded_mods);
    f.pfnCertCheckPolicy  = (BOOL (WINAPI *)(PROV_DATA *, DWORD, BOOL, DWORD))load_provider_from_reg(g, "CertCheck", loaded_mods);
    f.pfnFinalPolicy      = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "FinalPolicy", loaded_mods);
    f.pfnTestFinalPolicy  = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "DiagnosticPolicy", loaded_mods);
    f.pfnCleanupPolicy    = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "Cleanup", loaded_mods);

    bool any_reg = f.pfnInitialize || f.pfnObjectTrust || f.pfnSignatureTrust || f.pfnCertificateTrust ||
                   f.pfnCertCheckPolicy || f.pfnFinalPolicy || f.pfnTestFinalPolicy || f.pfnCleanupPolicy;
    if (!any_reg) {
        if (guid_eq(*pgActionID, GUID_GENERIC_VERIFY_V2)) {
            f.pfnInitialize = tt_SoftpubInitialize;
            f.pfnObjectTrust = tt_SoftpubLoadMessage;
            f.pfnSignatureTrust = tt_SoftpubLoadSignature;
            f.pfnCertificateTrust = tt_WintrustCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_SoftpubAuthenticode;
            f.pfnCleanupPolicy = tt_SoftpubCleanup;
        } else if (guid_eq(*pgActionID, GUID_TRUSTPROVIDER_TEST)) {
            f.pfnInitialize = tt_SoftpubInitialize;
            f.pfnObjectTrust = tt_SoftpubLoadMessage;
            f.pfnSignatureTrust = tt_SoftpubLoadSignature;
            f.pfnCertificateTrust = tt_WintrustCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_SoftpubAuthenticode;
            f.pfnTestFinalPolicy = tt_SoftpubDumpStructure;
            f.pfnCleanupPolicy = tt_SoftpubCleanup;
        } else if (guid_eq(*pgActionID, GUID_GENERIC_CERT_VERIFY)) {
            f.pfnInitialize = tt_SoftpubDefCertInit;
            f.pfnCertificateTrust = tt_WintrustCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_SoftpubAuthenticode;
            f.pfnCleanupPolicy = tt_SoftpubCleanup;
        } else if (guid_eq(*pgActionID, GUID_HTTPSPROV_ACTION)) {
            f.pfnInitialize = tt_SoftpubInitialize;
            f.pfnObjectTrust = tt_SoftpubLoadMessage;
            f.pfnSignatureTrust = tt_SoftpubLoadSignature;
            f.pfnCertificateTrust = tt_HTTPSCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_HTTPSFinalProv;
            f.pfnCleanupPolicy = tt_SoftpubCleanup;
        } else if (guid_eq(*pgActionID, GUID_GENERIC_CHAIN_VERIFY)) {
            f.pfnInitialize = tt_SoftpubInitialize;
            f.pfnObjectTrust = tt_SoftpubLoadMessage;
            f.pfnSignatureTrust = tt_SoftpubLoadSignature;
            f.pfnCertificateTrust = tt_GenericChainCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_GenericChainFinalProv;
            f.pfnCleanupPolicy = tt_SoftpubCleanup;
        } else if (guid_eq(*pgActionID, GUID_DRIVER_ACTION_VERIFY)) {
            f.pfnInitialize = tt_DriverInitializePolicy;
            f.pfnObjectTrust = tt_SoftpubLoadMessage;
            f.pfnSignatureTrust = tt_SoftpubLoadSignature;
            f.pfnCertificateTrust = tt_WintrustCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_DriverFinalPolicy;
            f.pfnCleanupPolicy = tt_DriverCleanupPolicy;
        }
    }

    memcpy(pPfns, &f, copy_sz);
    pPfns->cbStruct = cb;
    {
        tt::ScopedLock l(action_lock);
        if (!g_action_cache) g_action_cache = new std::vector<ActionCacheEntry>();
        bool exists = false;
        for (auto &e : *g_action_cache) if (guid_eq(e.guid, *pgActionID)) { e.pfns = f; exists = true; break; }
        if (!exists) g_action_cache->push_back(ActionCacheEntry{ *pgActionID, f });
    }
    return TRUE;
}

static WINAPI LONG tt_WTHelperCertCheckValidSignature(PROV_DATA *pProvData)
{
    if (!pProvData || !tt_mem_readable(pProvData, sizeof *pProvData)) return (LONG)E_INVALIDARG_;
    if (pProvData->dwFinalError != 0) return (LONG)pProvData->dwFinalError;
    if (pProvData->csSigners == 0 || !pProvData->pasSigners) return (LONG)TRUST_E_NOSIGNATURE_;
    for (DWORD i = 0; i < pProvData->csSigners; i++) {
        if (pProvData->pasSigners[i].dwError != 0) return (LONG)pProvData->pasSigners[i].dwError;
        if (pProvData->pasSigners[i].csCertChain > 0 && pProvData->pasSigners[i].pasCertChain) {
            if (pProvData->pasSigners[i].pasCertChain[0].dwError != 0)
                return (LONG)pProvData->pasSigners[i].pasCertChain[0].dwError;
        }
    }
    return 0; /* S_OK */
}

static WINAPI PROV_PRIVDATA *tt_WTHelperGetProvPrivateDataFromChain(PROV_DATA *pProvData, GUID_ *pgProviderID)
{
    if (!pProvData || !pgProviderID || !tt_mem_readable(pProvData, sizeof *pProvData) ||
        !tt_mem_readable(pgProviderID, sizeof *pgProviderID) || !pProvData->pasProvPrivData)
        return nullptr;
    for (DWORD i = 0; i < pProvData->csProvPrivData; i++) {
        if (guid_eq(pProvData->pasProvPrivData[i].gProviderID, *pgProviderID))
            return &pProvData->pasProvPrivData[i];
    }
    return nullptr;
}

static WINAPI BOOL tt_WTHelperCertIsSelfSigned(DWORD dwEncoding, CERT_INFO *pCert)
{
    if (!pCert || !tt_mem_readable(pCert, sizeof *pCert)) return fail(ERROR_INVALID_PARAMETER);
    if (pCert->Issuer.cbData == 0 || pCert->Subject.cbData == 0) return FALSE;
    typedef BOOL (WINAPI *cmp_t)(DWORD, const BLOB *, const BLOB *);
    auto pcmp = (cmp_t)tt_builtin_lookup("crypt32", "CertCompareCertificateName");
    if (!pcmp || !pcmp(dwEncoding ? dwEncoding : 1, &pCert->Issuer, &pCert->Subject)) return FALSE;

    /* Check AKI against SKI / SerialNumber when present so reissued/cross-signed certs aren't misclassified */
    const EXT *aki2_ext = nullptr, *aki1_ext = nullptr, *ski_ext = nullptr;
    for (DWORD i = 0; i < pCert->cExtension; i++) {
        const EXT &ex = pCert->rgExtension[i];
        if (!ex.pszObjId) continue;
        if (!strcmp(ex.pszObjId, "2.5.29.35")) aki2_ext = &ex;
        else if (!strcmp(ex.pszObjId, "2.5.29.1")) aki1_ext = &ex;
        else if (!strcmp(ex.pszObjId, "2.5.29.14")) ski_ext = &ex;
    }
    DWORD err = 0;
    if (aki2_ext) {
        AKI2 *a = (AKI2 *)decode_alloc(x509_type(X509_AUTHORITY_KEY_ID2_ID), aki2_ext->Value.pbData, aki2_ext->Value.cbData, &err);
        if (a) {
            bool ok = true;
            if (a->AuthorityCertSerialNumber.cbData && !int_eq_blob(a->AuthorityCertSerialNumber, pCert->SerialNumber))
                ok = false;
            if (ok && a->KeyId.cbData && ski_ext) {
                BLOB *ski = (BLOB *)decode_alloc(x509_type(X509_OCTET_STRING_ID), ski_ext->Value.pbData, ski_ext->Value.cbData, &err);
                if (ski) {
                    if (ski->cbData != a->KeyId.cbData || (ski->cbData && memcmp(ski->pbData, a->KeyId.pbData, ski->cbData) != 0))
                        ok = false;
                    tt_heap_free(ski);
                }
            }
            tt_heap_free(a);
            if (!ok) return FALSE;
        }
    } else if (aki1_ext) {
        AKI *a = (AKI *)decode_alloc(x509_type(X509_AUTHORITY_KEY_ID_ID), aki1_ext->Value.pbData, aki1_ext->Value.cbData, &err);
        if (a) {
            bool ok = true;
            if (a->CertSerialNumber.cbData && !int_eq_blob(a->CertSerialNumber, pCert->SerialNumber))
                ok = false;
            tt_heap_free(a);
            if (!ok) return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_TrustIsCertificateSelfSigned(const CERT_CONTEXT *c)
{
    if (!c || !tt_mem_readable(c, sizeof *c) || !c->pCertInfo) return FALSE;
    if (!tt_WTHelperCertIsSelfSigned(c->dwCertEncodingType, c->pCertInfo)) return FALSE;
    if (c->pbCertEncoded && c->cbCertEncoded) {
        DWORD verr = 0;
        if (!verify_signed_blob(c->pbCertEncoded, c->cbCertEncoded, &c->pCertInfo->SubjectPublicKeyInfo, &verr))
            return FALSE;
    }
    return TRUE;
}

static WINAPI const WCHAR *tt_WTHelperGetFileName(WINTRUST_DATA_ *d)
{
    if (!d || !tt_mem_readable(d, offsetof(WINTRUST_DATA_, pChoice) + sizeof(void *)) || !d->pChoice) return nullptr;
    if (d->dwUnionChoice == 1 /* WTD_CHOICE_FILE */) {
        if (!tt_mem_readable(d->pChoice, offsetof(WINTRUST_FILE_INFO_, hFile))) return nullptr;
        return ((WINTRUST_FILE_INFO_ *)d->pChoice)->pcwszFilePath;
    }
    if (d->dwUnionChoice == 2 /* WTD_CHOICE_CATALOG */) {
        if (!tt_mem_readable(d->pChoice, offsetof(WINTRUST_CATALOG_INFO_, hMemberFile))) return nullptr;
        return ((WINTRUST_CATALOG_INFO_ *)d->pChoice)->pcwszMemberFilePath;
    }
    return nullptr;
}

static WINAPI HANDLE tt_WTHelperGetFileHandle(WINTRUST_DATA_ *d)
{
    if (!d || !tt_mem_readable(d, offsetof(WINTRUST_DATA_, pChoice) + sizeof(void *)) || !d->pChoice)
        return (HANDLE)(intptr_t)-1;
    HANDLE h = nullptr;
    if (d->dwUnionChoice == 1 /* WTD_CHOICE_FILE */) {
        if (!tt_mem_readable(d->pChoice, offsetof(WINTRUST_FILE_INFO_, pgKnownSubject))) return (HANDLE)(intptr_t)-1;
        h = ((WINTRUST_FILE_INFO_ *)d->pChoice)->hFile;
    } else if (d->dwUnionChoice == 2 /* WTD_CHOICE_CATALOG */) {
        if (!tt_mem_readable(d->pChoice, offsetof(WINTRUST_CATALOG_INFO_, pbCalculatedFileHash))) return (HANDLE)(intptr_t)-1;
        h = ((WINTRUST_CATALOG_INFO_ *)d->pChoice)->hMemberFile;
    } else {
        return (HANDLE)(intptr_t)-1;
    }
    return h ? h : (HANDLE)(intptr_t)-1;
}

/* ---- CryptCATAdmin* ---- */
static WINAPI BOOL tt_CryptCATAdminAcquireContext(void **out, const GUID_ *subsystem, DWORD flags)
{
    if (!out || !tt_mem_readable(out, sizeof *out)) return fail(ERROR_INVALID_PARAMETER);
    if (flags) return fail(NTE_BAD_FLAGS_);
    cat_admin *c = new cat_admin();
    if (subsystem && tt_mem_readable(subsystem, sizeof *subsystem)) c->subsystem = *subsystem;
    {
        tt::ScopedLock l(cat_lock);
        c->id = g_next_cat_admin_id++;
        if (!g_cat_admins) g_cat_admins = new std::vector<cat_admin *>();
        g_cat_admins->push_back(c);
    }
    *out = c;
    return TRUE;
}

static WINAPI BOOL tt_CryptCATAdminAcquireContext2(void **out, const GUID_ *subsystem, const WCHAR *alg, const void *policy, DWORD flags)
{
    (void)policy;
    if (!out || !tt_mem_readable(out, sizeof *out)) return fail(ERROR_INVALID_PARAMETER);
    if (flags) return fail(NTE_BAD_FLAGS_);
    const EVP_MD *md = EVP_sha1();
    if (alg) {
        std::string a = w2u(alg);
        if (!strcasecmp(a.c_str(), "SHA256")) md = EVP_sha256();
        else if (!strcasecmp(a.c_str(), "SHA384")) md = EVP_sha384();
        else if (!strcasecmp(a.c_str(), "SHA512")) md = EVP_sha512();
        else if (!strcasecmp(a.c_str(), "MD5")) md = EVP_md5();
        else if (strcasecmp(a.c_str(), "SHA1") != 0) return fail(NTE_BAD_ALGID_);
    }
    cat_admin *c = new cat_admin();
    c->md = md;
    if (subsystem && tt_mem_readable(subsystem, sizeof *subsystem)) c->subsystem = *subsystem;
    {
        tt::ScopedLock l(cat_lock);
        c->id = g_next_cat_admin_id++;
        if (!g_cat_admins) g_cat_admins = new std::vector<cat_admin *>();
        g_cat_admins->push_back(c);
    }
    *out = c;
    return TRUE;
}

static WINAPI BOOL tt_CryptCATAdminReleaseContext(void *h, DWORD flags)
{
    if (flags) return fail(ERROR_INVALID_PARAMETER);
    cat_admin *c = nullptr;
    std::vector<cat_info *> orphans;
    {
        tt::ScopedLock l(cat_lock);
        if (g_cat_admins) {
            for (auto it = g_cat_admins->begin(); it != g_cat_admins->end(); ++it) {
                if (*it == h) { c = *it; g_cat_admins->erase(it); break; }
            }
        }
        if (c && g_cat_infos) {
            for (auto it = g_cat_infos->begin(); it != g_cat_infos->end(); ) {
                if ((*it)->owner_id == c->id) { orphans.push_back(*it); it = g_cat_infos->erase(it); }
                else ++it;
            }
        }
    }
    if (!c) return fail(ERROR_INVALID_PARAMETER);
    for (cat_info *ci : orphans) { tt::kill_magic(ci->magic); delete ci; }
    tt::kill_magic(c->magic);
    delete c;
    return TRUE;
}

static WINAPI BOOL tt_CryptCATAdminCalcHashFromFileHandle(HANDLE file, DWORD *len, BYTE *out, DWORD flags)
{
    BOOL r = calc_hash(EVP_sha1(), file, len, out, flags);
    TT_TRACE("CryptCATAdminCalcHashFromFileHandle(%p) -> %d\n", file, r);
    return r;
}

static WINAPI BOOL tt_CryptCATAdminCalcHashFromFileHandle2(void *h, HANDLE file, DWORD *len, BYTE *out, DWORD flags)
{
    const EVP_MD *md = nullptr;
    {
        tt::ScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (c) md = c->md;
    }
    if (!md) return fail(ERROR_INVALID_PARAMETER);
    BOOL r = calc_hash(md, file, len, out, flags);
    TT_TRACE("CryptCATAdminCalcHashFromFileHandle2(%p) -> %d\n", file, r);
    return r;
}

static WINAPI void *tt_CryptCATAdminAddCatalog(void *h, WCHAR *catalogFile, WCHAR *selectBaseName, DWORD flags)
{
    if (!catalogFile || flags) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
    GUID_ sub{};
    uint64_t admin_id = 0;
    {
        tt::ScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
        sub = c->subsystem;
        admin_id = c->id;
    }
    std::string base8;
    if (selectBaseName) {
        if (!is_safe_cat_filename(selectBaseName)) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
        base8 = w2u(selectBaseName);
    } else {
        BYTE rnd[8] = {};
        RAND_bytes(rnd, sizeof rnd);
        char b[32];
        snprintf(b, sizeof b, "cat_%02x%02x%02x%02x%02x%02x%02x%02x.cat",
                 rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7]);
        base8 = b;
    }

    std::vector<unsigned char> data;
    if (!read_file_w(catalogFile, data)) return (void *)(intptr_t)fail(ERROR_FILE_NOT_FOUND_);
    if (data.empty() || data.size() > MAX_CAT_FILE_BYTES) return (void *)(intptr_t)fail(ERROR_INVALID_DATA);

    std::string unix_dir, win_dir;
    if (!catroot_paths(sub, unix_dir, win_dir)) return (void *)(intptr_t)fail(ERROR_PATH_NOT_FOUND);
    if (!ensure_dir_unix_nofollow(unix_dir, 0755)) return (void *)(intptr_t)fail(ERROR_ACCESS_DENIED);

    std::string target_name = find_ci_entry_in_dir(unix_dir, base8);
    std::string win_full = win_dir + "\\" + target_name;
    std::vector<WCHAR> win_full_w = u2w(win_full);
    if (win_full_w.size() > MAX_PATH_) return (void *)(intptr_t)fail(ERROR_FILENAME_EXCED_RANGE_);

    std::string dst = unix_dir + "/" + target_name;
    if (!write_file_atomic(dst, data.data(), data.size(), 0644))
        return (void *)(intptr_t)fail(ERROR_WRITE_FAULT_);

    cat_info *ci = new cat_info();
    ci->owner_id = admin_id;
    ci->win_path = std::move(win_full_w);
    {
        tt::ScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c || c->id != admin_id) { delete ci; return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER); }
        if (!g_cat_infos) g_cat_infos = new std::vector<cat_info *>();
        g_cat_infos->push_back(ci);
    }
    TT_TRACE("CryptCATAdminAddCatalog -> %s\n", win_full.c_str());
    return ci;
}

static WINAPI BOOL tt_CryptCATAdminRemoveCatalog(void *h, const WCHAR *catalogFile, DWORD flags)
{
    if (!catalogFile || flags || !is_safe_cat_filename(catalogFile)) return fail(ERROR_INVALID_PARAMETER);
    GUID_ sub{};
    {
        tt::ScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c) return fail(ERROR_INVALID_PARAMETER);
        sub = c->subsystem;
    }
    std::string unix_dir, win_dir;
    if (!catroot_paths(sub, unix_dir, win_dir)) return fail(ERROR_PATH_NOT_FOUND);
    std::string target_name = find_ci_entry_in_dir(unix_dir, w2u(catalogFile));
    std::string dst = unix_dir + "/" + target_name;
    struct stat st;
    if (lstat(dst.c_str(), &st) != 0) return fail(errno == ENOENT ? ERROR_FILE_NOT_FOUND_ : ERROR_ACCESS_DENIED);
    if (!S_ISREG(st.st_mode)) return fail(ERROR_ACCESS_DENIED);
    if (unlink(dst.c_str()) != 0) return fail(errno == ENOENT ? ERROR_FILE_NOT_FOUND_ : ERROR_ACCESS_DENIED);
    return TRUE;
}

static WINAPI BOOL tt_CryptCATAdminResolveCatalogPath(void *h, WCHAR *catalogFile, CATALOG_INFO_ *info, DWORD flags)
{
    if (!catalogFile || !info || flags || !tt_mem_readable(info, sizeof *info) ||
        info->cbStruct != sizeof *info || !is_safe_cat_filename(catalogFile))
        return fail(ERROR_INVALID_PARAMETER);
    GUID_ sub{};
    {
        tt::ScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c) return fail(ERROR_INVALID_PARAMETER);
        sub = c->subsystem;
    }
    std::string unix_dir, win_dir;
    if (!catroot_paths(sub, unix_dir, win_dir)) return fail(ERROR_PATH_NOT_FOUND);
    std::vector<WCHAR> full = u2w(win_dir + "\\" + w2u(catalogFile));
    if (full.size() > MAX_PATH_) return fail(ERROR_INSUFFICIENT_BUFFER_);
    memcpy(info->wszCatalogFile, full.data(), full.size() * sizeof(WCHAR));
    return TRUE;
}

static WINAPI void *tt_CryptCATAdminEnumCatalogFromHash(void *h, BYTE *hash, DWORD len, DWORD flags, void **prev)
{
    if (!hash || !len || flags || !tt_mem_readable(hash, len)) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
    if (prev && !tt_mem_readable(prev, sizeof *prev)) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);

    GUID_ sub{};
    uint64_t admin_id = 0;
    {
        tt::ScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
        sub = c->subsystem;
        admin_id = c->id;

        if (prev && *prev) {
            cat_info *old_ci = find_cat_info_locked(*prev);
            if (!old_ci || old_ci->owner_id != admin_id) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
            /* Remove old_ci from live list (Windows releases *prev automatically) */
            for (auto it = g_cat_infos->begin(); it != g_cat_infos->end(); ++it) {
                if (*it == old_ci) { g_cat_infos->erase(it); break; }
            }
            if (old_ci->next_idx < old_ci->matches.size()) {
                cat_info *next_ci = new cat_info();
                next_ci->owner_id = admin_id;
                next_ci->win_path = old_ci->matches[old_ci->next_idx];
                next_ci->matches = std::move(old_ci->matches);
                next_ci->next_idx = old_ci->next_idx + 1;
                g_cat_infos->push_back(next_ci);
                tt::kill_magic(old_ci->magic);
                delete old_ci;
                *prev = next_ci;
                return next_ci;
            }
            tt::kill_magic(old_ci->magic);
            delete old_ci;
            *prev = nullptr;
            tt_set_last_error(ERROR_NOT_FOUND_);
            return nullptr;
        }
    }

    std::string unix_dir, win_dir;
    std::vector<std::vector<WCHAR>> matches;
    if (catroot_paths(sub, unix_dir, win_dir)) {
        DIR *d = opendir(unix_dir.c_str());
        if (d) {
            std::vector<std::string> names;
            while (struct dirent *de = readdir(d)) {
                if (de->d_name[0] == '.') continue;
                std::string nm = de->d_name;
                if (nm.size() > 4 && !strcasecmp(nm.c_str() + nm.size() - 4, ".cat")) names.push_back(nm);
            }
            closedir(d);
            std::sort(names.begin(), names.end());
            for (const std::string &nm : names) {
                std::string p = unix_dir + "/" + nm;
                int fd = open(p.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
                if (fd < 0) continue;
                std::vector<unsigned char> buf;
                bool rok = read_all_fd(fd, buf, MAX_CAT_FILE_BYTES);
                close(fd);
                if (!rok || buf.empty()) continue;
                if (catalog_has_hash(buf, hash, len)) {
                    std::vector<WCHAR> wf = u2w(win_dir + "\\" + nm);
                    if (wf.size() <= MAX_PATH_) matches.push_back(std::move(wf));
                }
            }
        }
    }

    if (matches.empty()) {
        if (prev) *prev = nullptr;
        TT_TRACE("CryptCATAdminEnumCatalogFromHash(%u-byte hash): not found\n", len);
        tt_set_last_error(ERROR_NOT_FOUND_);
        return nullptr;
    }

    cat_info *ci = new cat_info();
    ci->owner_id = admin_id;
    ci->win_path = matches[0];
    if (prev) {
        ci->matches = std::move(matches);
        ci->next_idx = 1;
    }
    {
        tt::ScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c || c->id != admin_id) { delete ci; return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER); }
        if (!g_cat_infos) g_cat_infos = new std::vector<cat_info *>();
        g_cat_infos->push_back(ci);
    }
    if (prev) *prev = ci;
    return ci;
}

static WINAPI BOOL tt_CryptCATAdminReleaseCatalogContext(void *h, void *ctx, DWORD flags)
{
    if (flags || !ctx) return fail(ERROR_INVALID_PARAMETER);
    cat_info *ci = nullptr;
    {
        tt::ScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c || !g_cat_infos) return fail(ERROR_INVALID_PARAMETER);
        for (auto it = g_cat_infos->begin(); it != g_cat_infos->end(); ++it) {
            if (*it == ctx && (*it)->owner_id == c->id) { ci = *it; g_cat_infos->erase(it); break; }
        }
    }
    if (!ci) return fail(ERROR_INVALID_PARAMETER);
    tt::kill_magic(ci->magic);
    delete ci;
    return TRUE;
}

static WINAPI BOOL tt_CryptCATCatalogInfoFromContext(void *ctx, CATALOG_INFO_ *info, DWORD flags)
{
    if (!ctx || !info || flags || !tt_mem_readable(info, sizeof *info) || info->cbStruct != sizeof *info)
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> path;
    {
        tt::ScopedLock l(cat_lock);
        cat_info *ci = find_cat_info_locked(ctx);
        if (!ci) return fail(ERROR_INVALID_PARAMETER);
        path = ci->win_path;
    }
    if (path.size() > MAX_PATH_) return fail(ERROR_INSUFFICIENT_BUFFER_);
    memcpy(info->wszCatalogFile, path.data(), path.size() * sizeof(WCHAR));
    return TRUE;
}

/* ---- IsCatalogFile & CryptCAT* catalog store APIs ---- */
static WINAPI BOOL tt_IsCatalogFile(HANDLE hFile, WCHAR *pwszFileName)
{
    std::vector<unsigned char> data;
    bool ok = false;
    if (hFile && hFile != (HANDLE)(intptr_t)-1) ok = read_handle_all(hFile, data);
    else if (pwszFileName) ok = read_file_w(pwszFileName, data);
    else return fail(ERROR_INVALID_PARAMETER);
    if (!ok) return FALSE;
    return is_catalog_bytes(data) ? TRUE : FALSE;
}

static WINAPI HANDLE tt_CryptCATOpen(WCHAR *pwszFileName, DWORD fdwOpenFlags, ULONG_PTR hProv, DWORD dwPublicVersion, DWORD dwEncodingType)
{
    (void)hProv;
    if (!pwszFileName || !*pwszFileName) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return (HANDLE)(intptr_t)-1;
    }
    DWORD mode = fdwOpenFlags & 0xFFFF;
    if (mode == 0) mode = 4; /* CRYPTCAT_OPEN_EXISTING */
    std::string w8 = w2u(pwszFileName);
    char *u = tt_win_to_unix(w8.c_str());
    if (!u) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return (HANDLE)(intptr_t)-1;
    }
    std::string upath = u;
    free(u);

    std::vector<unsigned char> existing;
    bool file_exists = false;
    {
        struct stat st;
        if (stat(upath.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
            file_exists = true;
            if (mode != 1 /* CRYPTCAT_OPEN_CREATENEW */ && st.st_size > 0) read_file_w(pwszFileName, existing);
        }
    }
    if (mode == 4 /* CRYPTCAT_OPEN_EXISTING */ && !file_exists) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND_);
        return (HANDLE)(intptr_t)-1;
    }
    if (mode == 1 /* CRYPTCAT_OPEN_CREATENEW */) {
        int fd = open(upath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd < 0) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return (HANDLE)(intptr_t)-1;
        }
        close(fd);
    }

    CatStore *s = new CatStore();
    size_t wl = 0; while (pwszFileName[wl]) wl++;
    s->path_w.assign(pwszFileName, pwszFileName + wl + 1);
    s->unix_path = std::move(upath);
    s->version = dwPublicVersion ? dwPublicVersion : 0x100;
    s->encoding = dwEncodingType ? dwEncodingType : 0x10001;
    if (mode == 4 /* CRYPTCAT_OPEN_EXISTING */) {
        if (existing.empty() || !load_catalog_into_store(s, existing)) {
            delete s;
            tt_set_last_error(ERROR_INVALID_DATA);
            return (HANDLE)(intptr_t)-1;
        }
    } else if (mode != 1 /* CRYPTCAT_OPEN_CREATENEW */ && !existing.empty()) {
        if (!load_catalog_into_store(s, existing)) {
            delete s;
            tt_set_last_error(ERROR_INVALID_DATA);
            return (HANDLE)(intptr_t)-1;
        }
    }

    {
        tt::ScopedLock l(catstore_lock);
        s->id = g_next_cat_store_id++;
        if (!g_cat_stores) g_cat_stores = new std::vector<CatStore *>();
        g_cat_stores->push_back(s);
    }
    tt_set_last_error(0);
    return (HANDLE)s;
}

static WINAPI BOOL tt_CryptCATClose(HANDLE hCatalog)
{
    CatStore *s = nullptr;
    {
        tt::ScopedLock l(catstore_lock);
        if (g_cat_stores) {
            for (auto it = g_cat_stores->begin(); it != g_cat_stores->end(); ++it) {
                if (*it == hCatalog) { s = *it; g_cat_stores->erase(it); break; }
            }
        }
    }
    if (!s) return fail(ERROR_INVALID_PARAMETER);
    tt::kill_magic(s->magic);
    delete s;
    return TRUE;
}

static WINAPI CRYPTCATMEMBER_ *tt_CryptCATEnumerateMember(HANDLE hCatalog, CRYPTCATMEMBER_ *pPrevMember)
{
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!pPrevMember) return s->members.empty() ? nullptr : &s->members[0]->pub;
    for (size_t i = 0; i < s->members.size(); i++) {
        if (&s->members[i]->pub == pPrevMember)
            return (i + 1 < s->members.size()) ? &s->members[i + 1]->pub : nullptr;
    }
    return nullptr;
}

static WINAPI CRYPTCATMEMBER_ *tt_CryptCATGetMemberInfo(HANDLE hCatalog, WCHAR *pwszReferenceTag)
{
    if (!pwszReferenceTag) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    for (auto &m : s->members) {
        if (m->pub.pwszReferenceTag && wicmp(m->pub.pwszReferenceTag, pwszReferenceTag) == 0)
            return &m->pub;
    }
    tt_set_last_error(ERROR_NOT_FOUND_);
    return nullptr;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATEnumerateAttr(HANDLE hCatalog, CRYPTCATMEMBER_ *pCatMember, CRYPTCATATTRIBUTE_ *pPrevAttr)
{
    if (!pCatMember) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    CatMemberEntry *m = find_member_in_store(s, pCatMember);
    if (!m) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!pPrevAttr) return m->attrs.empty() ? nullptr : &m->attrs[0]->pub;
    for (size_t i = 0; i < m->attrs.size(); i++) {
        if (&m->attrs[i]->pub == pPrevAttr)
            return (i + 1 < m->attrs.size()) ? &m->attrs[i + 1]->pub : nullptr;
    }
    return nullptr;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATGetAttrInfo(HANDLE hCatalog, CRYPTCATMEMBER_ *pCatMember, WCHAR *pwszReferenceTag)
{
    if (!pCatMember || !pwszReferenceTag) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    CatMemberEntry *m = find_member_in_store(s, pCatMember);
    if (!m) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    for (auto &a : m->attrs) {
        if (a->pub.pwszReferenceTag && wicmp(a->pub.pwszReferenceTag, pwszReferenceTag) == 0)
            return &a->pub;
    }
    tt_set_last_error(ERROR_NOT_FOUND_);
    return nullptr;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATEnumerateCatAttr(HANDLE hCatalog, CRYPTCATATTRIBUTE_ *pPrevAttr)
{
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!pPrevAttr) return s->cat_attrs.empty() ? nullptr : &s->cat_attrs[0]->pub;
    for (size_t i = 0; i < s->cat_attrs.size(); i++) {
        if (&s->cat_attrs[i]->pub == pPrevAttr)
            return (i + 1 < s->cat_attrs.size()) ? &s->cat_attrs[i + 1]->pub : nullptr;
    }
    return nullptr;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATGetCatAttrInfo(HANDLE hCatalog, WCHAR *pwszReferenceTag)
{
    if (!pwszReferenceTag) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    for (auto &a : s->cat_attrs) {
        if (a->pub.pwszReferenceTag && wicmp(a->pub.pwszReferenceTag, pwszReferenceTag) == 0)
            return &a->pub;
    }
    tt_set_last_error(ERROR_NOT_FOUND_);
    return nullptr;
}

static WINAPI CRYPTCATMEMBER_ *tt_CryptCATPutMemberInfo(HANDLE hCatalog, WCHAR *pwszFileName, WCHAR *pwszReferenceTag,
                                                        GUID_ *pgSubjectType, DWORD dwCertVersion, DWORD cbSIPIndirectData, BYTE *pbSIPIndirectData)
{
    if (!pwszReferenceTag || !*pwszReferenceTag) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (cbSIPIndirectData > 0 && (!pbSIPIndirectData || !tt_mem_readable(pbSIPIndirectData, cbSIPIndirectData))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }

    auto m = std::make_unique<CatMemberEntry>();
    size_t tl = 0; while (pwszReferenceTag[tl]) tl++;
    m->tag.assign(pwszReferenceTag, pwszReferenceTag + tl + 1);
    if (pwszFileName && *pwszFileName) {
        size_t fl = 0; while (pwszFileName[fl]) fl++;
        m->filename.assign(pwszFileName, pwszFileName + fl + 1);
    }
    if (pgSubjectType && tt_mem_readable(pgSubjectType, sizeof *pgSubjectType)) m->pub.gSubjectType = *pgSubjectType;
    m->pub.dwCertVersion = dwCertVersion ? dwCertVersion : 0x200;
    m->enc_memberinfo = encode_cat_memberinfo(m->pub.gSubjectType, m->pub.dwCertVersion);

    if (pbSIPIndirectData && cbSIPIndirectData > 0) {
        /* Accept either DER-encoded SpcIndirectDataContent or a SIP_INDIRECT_DATA struct */
        auto oid_data = std::make_unique<OwnedIndirectData>();
        if (pbSIPIndirectData[0] == 0x30 && decode_spc_indirect(pbSIPIndirectData, cbSIPIndirectData, *oid_data)) {
            m->enc_indirect.assign(pbSIPIndirectData, pbSIPIndirectData + cbSIPIndirectData);
            m->indirect = std::move(oid_data);
        } else if (cbSIPIndirectData >= sizeof(SIP_INDIRECT_DATA_)) {
            SIP_INDIRECT_DATA_ tmp{};
            memcpy(&tmp, pbSIPIndirectData, sizeof tmp);
            if (tmp.Data.pszObjId && tt_mem_readable(tmp.Data.pszObjId, 1)) oid_data->data_oid = tmp.Data.pszObjId;
            if (tmp.Data.Value.cbData && tmp.Data.Value.pbData && tt_mem_readable(tmp.Data.Value.pbData, tmp.Data.Value.cbData))
                oid_data->data_val.assign(tmp.Data.Value.pbData, tmp.Data.Value.pbData + tmp.Data.Value.cbData);
            if (tmp.DigestAlgorithm.pszObjId && tt_mem_readable(tmp.DigestAlgorithm.pszObjId, 1)) oid_data->alg_oid = tmp.DigestAlgorithm.pszObjId;
            if (tmp.DigestAlgorithm.Parameters.cbData && tmp.DigestAlgorithm.Parameters.pbData &&
                tt_mem_readable(tmp.DigestAlgorithm.Parameters.pbData, tmp.DigestAlgorithm.Parameters.cbData))
                oid_data->alg_params.assign(tmp.DigestAlgorithm.Parameters.pbData, tmp.DigestAlgorithm.Parameters.pbData + tmp.DigestAlgorithm.Parameters.cbData);
            if (tmp.Digest.cbData && tmp.Digest.pbData && tt_mem_readable(tmp.Digest.pbData, tmp.Digest.cbData))
                oid_data->digest.assign(tmp.Digest.pbData, tmp.Digest.pbData + tmp.Digest.cbData);
            oid_data->bind();
            m->enc_indirect = encode_spc_indirect(*oid_data);
            m->indirect = std::move(oid_data);
        }
    }

    m->bind();
    CRYPTCATMEMBER_ *ret = &m->pub;
    s->members.push_back(std::move(m));
    return ret;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATPutAttrInfo(HANDLE hCatalog, CRYPTCATMEMBER_ *pCatMember, WCHAR *pwszReferenceTag,
                                                         DWORD dwAttrTypeAndAction, DWORD cbData, BYTE *pbData)
{
    if (!pCatMember || !pwszReferenceTag || !*pwszReferenceTag) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (cbData > 0 && (!pbData || !tt_mem_readable(pbData, cbData))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    CatMemberEntry *m = find_member_in_store(s, pCatMember);
    if (!m) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }

    auto ae = std::make_unique<CatAttrEntry>();
    size_t tl = 0; while (pwszReferenceTag[tl]) tl++;
    ae->tag.assign(pwszReferenceTag, pwszReferenceTag + tl + 1);
    ae->pub.dwAttrTypeAndAction = dwAttrTypeAndAction;
    if (cbData && pbData) ae->val.assign(pbData, pbData + cbData);
    ae->bind();
    CRYPTCATATTRIBUTE_ *ret = &ae->pub;
    m->attrs.push_back(std::move(ae));
    return ret;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATPutCatAttrInfo(HANDLE hCatalog, WCHAR *pwszReferenceTag,
                                                            DWORD dwAttrTypeAndAction, DWORD cbData, BYTE *pbData)
{
    if (!pwszReferenceTag || !*pwszReferenceTag) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (cbData > 0 && (!pbData || !tt_mem_readable(pbData, cbData))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }

    auto ae = std::make_unique<CatAttrEntry>();
    size_t tl = 0; while (pwszReferenceTag[tl]) tl++;
    ae->tag.assign(pwszReferenceTag, pwszReferenceTag + tl + 1);
    ae->pub.dwAttrTypeAndAction = dwAttrTypeAndAction;
    if (cbData && pbData) ae->val.assign(pbData, pbData + cbData);
    ae->bind();
    CRYPTCATATTRIBUTE_ *ret = &ae->pub;
    s->cat_attrs.push_back(std::move(ae));
    return ret;
}

static WINAPI BOOL tt_CryptCATPersistStore(HANDLE hCatalog)
{
    std::string unix_path;
    std::vector<BYTE> pkcs7_der;
    {
        tt::ScopedLock l(catstore_lock);
        CatStore *s = find_cat_store_locked(hCatalog);
        if (!s) return fail(ERROR_INVALID_PARAMETER);
        unix_path = s->unix_path;

        /* Build CTL_INFO and DER-encode via cr::encode(PKCS_CTL) */
        CTL_INFO ci{};
        ci.dwVersion = 0; /* CTL_V1 */
        char *usage_oid = (char *)OID_CAT_LIST;
        ci.SubjectUsage.cUsageIdentifier = 1;
        ci.SubjectUsage.rgpszUsageIdentifier = &usage_oid;
        BYTE list_id[16]; RAND_bytes(list_id, sizeof list_id);
        ci.ListIdentifier = { sizeof list_id, list_id };
        ci.ThisUpdate = ft_of(now_ft());
        ci.SubjectAlgorithm.pszObjId = (char *)(s->version >= 0x200 ? OID_CAT_LIST_MEMBER2 : OID_CAT_LIST_MEMBER);

        struct BuiltEntry {
            std::vector<BYTE> subj_id;
            std::vector<std::vector<BYTE>> attr_vals;
            std::vector<BLOB> blobs;
            std::vector<ATTR> attrs;
        };
        std::vector<BuiltEntry> built(s->members.size());
        std::vector<CTL_ENTRY> entries(s->members.size());

        for (size_t i = 0; i < s->members.size(); i++) {
            const CatMemberEntry &m = *s->members[i];
            BuiltEntry &be = built[i];
            /* UTF-16LE bytes of pwszReferenceTag including NUL */
            be.subj_id.resize(m.tag.size() * 2);
            for (size_t k = 0; k < m.tag.size(); k++) {
                be.subj_id[k * 2] = (BYTE)(m.tag[k] & 0xFF);
                be.subj_id[k * 2 + 1] = (BYTE)(m.tag[k] >> 8);
            }
            std::vector<const char *> oids;
            if (!m.enc_memberinfo.empty()) {
                be.attr_vals.push_back(m.enc_memberinfo);
                oids.push_back(OID_CAT_MEMBERINFO);
            }
            if (!m.enc_indirect.empty()) {
                be.attr_vals.push_back(m.enc_indirect);
                oids.push_back(OID_SPC_INDIRECT_DATA);
            }
            for (const auto &a : m.attrs) {
                be.attr_vals.push_back(encode_cat_namevalue(a->tag, a->pub.dwAttrTypeAndAction, a->val));
                oids.push_back(OID_CAT_NAMEVALUE);
            }
            be.blobs.resize(be.attr_vals.size());
            be.attrs.resize(be.attr_vals.size());
            for (size_t k = 0; k < be.attr_vals.size(); k++) {
                be.blobs[k] = { (DWORD)be.attr_vals[k].size(), be.attr_vals[k].data() };
                be.attrs[k] = { (char *)oids[k], 1, &be.blobs[k] };
            }
            entries[i].SubjectIdentifier = { (DWORD)be.subj_id.size(), be.subj_id.data() };
            entries[i].cAttribute = (DWORD)be.attrs.size();
            entries[i].rgAttribute = be.attrs.empty() ? nullptr : be.attrs.data();
        }
        ci.cCTLEntry = (DWORD)entries.size();
        ci.rgCTLEntry = entries.empty() ? nullptr : entries.data();

        std::vector<std::vector<BYTE>> ext_vals;
        std::vector<EXT> exts;
        ext_vals.reserve(s->cat_attrs.size());
        exts.reserve(s->cat_attrs.size());
        for (const auto &a : s->cat_attrs) {
            ext_vals.push_back(encode_cat_namevalue(a->tag, a->pub.dwAttrTypeAndAction, a->val));
        }
        for (size_t i = 0; i < ext_vals.size(); i++) {
            exts.push_back(EXT{ (char *)OID_CAT_NAMEVALUE, FALSE, { (DWORD)ext_vals[i].size(), ext_vals[i].data() } });
        }
        ci.cExtension = (DWORD)exts.size();
        ci.rgExtension = exts.empty() ? nullptr : exts.data();

        std::vector<BYTE> ctl_der;
        DWORD err = 0;
        if (!encode(x509_type(PKCS_CTL_ID), &ci, ctl_der, &err)) return fail(err ? err : E_BAD_ENCODE);
        pkcs7_der = wrap_ctl_in_pkcs7(ctl_der);
    }

    if (!write_file_atomic(unix_path, pkcs7_der.data(), pkcs7_der.size(), 0644))
        return fail(ERROR_WRITE_FAULT_);
    return TRUE;
}

/* ---- Catalog Definition File (.cdf) APIs ---- */
static WINAPI CRYPTCATCDF_ *tt_CryptCATCDFOpen(WCHAR *pwszFilePath, PFN_CDF_PARSE_ERROR_CALLBACK_ pfnParseError)
{
    if (!pwszFilePath) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    size_t path_len = 0;
    if (!tt_safe_wcsnlen(pwszFilePath, 32768, &path_len) || path_len == 0 || path_len >= 32768) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::vector<WCHAR> path_copy(path_len + 1, 0);
    memcpy(path_copy.data(), pwszFilePath, path_len * sizeof(WCHAR));

    typedef HANDLE (WINAPI *create_file_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *get_size_ex_t)(HANDLE, int64_t *);
    typedef BOOL (WINAPI *read_file_t)(HANDLE, void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *close_handle_t)(HANDLE);
    auto fn_create = (create_file_t)tt_builtin_lookup("kernel32", "CreateFileW");
    auto fn_size = (get_size_ex_t)tt_builtin_lookup("kernel32", "GetFileSizeEx");
    auto fn_read = (read_file_t)tt_builtin_lookup("kernel32", "ReadFile");
    auto fn_close = (close_handle_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!fn_create || !fn_size || !fn_read || !fn_close) {
        tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
        return nullptr;
    }

    HANDLE hf = fn_create(path_copy.data(), 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */,
                          nullptr, 3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (!hf || hf == (HANDLE)(intptr_t)-1) return nullptr;

    int64_t fsz = 0;
    if (!fn_size(hf, &fsz) || fsz < 0 || (uint64_t)fsz > MAX_CDF_FILE_BYTES) {
        fn_close(hf);
        tt_set_last_error(ERROR_INVALID_DATA);
        return nullptr;
    }

    std::vector<BYTE> raw((size_t)fsz);
    size_t total_read = 0;
    while (total_read < raw.size()) {
        DWORD chunk = (DWORD)std::min<size_t>(raw.size() - total_read, 65536u);
        DWORD got = 0;
        if (!fn_read(hf, raw.data() + total_read, chunk, &got, nullptr)) {
            fn_close(hf);
            tt_set_last_error(ERROR_INVALID_DATA);
            return nullptr;
        }
        if (got == 0) break;
        total_read += got;
    }
    raw.resize(total_read);

    /* Decode lines with exact raw-file byte offsets (UTF-16LE BOM, UTF-8 BOM, or plain UTF-8/ASCII) */
    std::vector<std::pair<DWORD, std::string>> cdf_lines;
    if (raw.size() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        size_t wcnt = (raw.size() - 2) / 2;
        size_t i = 0;
        while (i < wcnt && cdf_lines.size() < MAX_CDF_LINES) {
            DWORD line_off = (DWORD)(2 + i * 2);
            std::vector<WCHAR> wline;
            while (i < wcnt) {
                WCHAR ch = (WCHAR)(raw[2 + i * 2] | (raw[2 + i * 2 + 1] << 8));
                i++;
                if (ch == '\n') break;
                wline.push_back(ch ? ch : (WCHAR)' ');
            }
            wline.push_back(0);
            cdf_lines.emplace_back(line_off, cdf_trim(w2u(wline.data())));
        }
    } else {
        size_t start = (raw.size() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) ? 3 : 0;
        size_t pos = start;
        while (pos < raw.size() && cdf_lines.size() < MAX_CDF_LINES) {
            DWORD line_off = (DWORD)pos;
            size_t end = pos;
            while (end < raw.size() && raw[end] != '\n') end++;
            std::string s;
            s.reserve(end - pos);
            for (size_t k = pos; k < end; k++) s.push_back(raw[k] ? (char)raw[k] : ' ');
            pos = (end < raw.size()) ? end + 1 : raw.size();
            cdf_lines.emplace_back(line_off, cdf_trim(s));
        }
    }

    enum CdfSection { SEC_NONE, SEC_HEADER, SEC_FILES, SEC_OTHER };
    CdfSection sec = SEC_NONE;
    std::string cat_name, result_dir;
    DWORD pub_ver = 0x100, enc_type = 0x10001, open_flags = 1 /* CRYPTCAT_OPEN_CREATENEW */;
    DWORD last_member_offset = 0;
    std::vector<CdfRawAttr> raw_cat_attrs;
    std::vector<CdfMemberEntry> members;

    for (const auto &entry : cdf_lines) {
        DWORD line_off = entry.first;
        const std::string &line = entry.second;

        if (line.empty() || line[0] == ';' || line[0] == '#') continue;
        if (line.front() == '[' && line.back() == ']') {
            std::string sname = cdf_trim(line.substr(1, line.size() - 2));
            if (!strcasecmp(sname.c_str(), "CatalogHeader")) sec = SEC_HEADER;
            else if (!strcasecmp(sname.c_str(), "CatalogFiles")) sec = SEC_FILES;
            else sec = SEC_OTHER;
            continue;
        }

        if (sec == SEC_HEADER) {
            size_t eq = line.find('=');
            if (eq == std::string::npos) {
                invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
                continue;
            }
            std::string key = cdf_trim(line.substr(0, eq));
            std::string val = cdf_trim(line.substr(eq + 1));
            if (key.empty()) {
                invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
                continue;
            }
            if (!strcasecmp(key.c_str(), "Name")) {
                if (!cat_name.empty())
                    invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_DUPLICATE_, line);
                else if (val.empty())
                    invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_TAGNOTFOUND_, line);
                else
                    cat_name = val;
            } else if (!strcasecmp(key.c_str(), "ResultDir")) {
                result_dir = val;
            } else if (!strcasecmp(key.c_str(), "PublicVersion")) {
                DWORD v = 0;
                if (cdf_parse_u32(val, v) && v != 0) {
                    if (v == 1) pub_ver = 0x100;
                    else if (v == 2) pub_ver = 0x200;
                    else pub_ver = v;
                } else {
                    invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
                }
            } else if (!strcasecmp(key.c_str(), "CatalogVersion")) {
                DWORD v = 0;
                if (cdf_parse_u32(val, v) && (v == 1 || v == 2))
                    pub_ver = (v == 2) ? 0x200 : 0x100;
                else
                    invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
            } else if (!strcasecmp(key.c_str(), "EncodingType")) {
                DWORD v = 0;
                if (cdf_parse_u32(val, v) && v != 0) enc_type = v;
                else invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
            } else if (!strcasecmp(key.c_str(), "PageHashes")) {
                if (!strcasecmp(val.c_str(), "true") || val == "1")
                    open_flags = (open_flags & ~0x00010000u) | 0x00020000u;
                else if (!strcasecmp(val.c_str(), "false") || val == "0")
                    open_flags = (open_flags & ~0x00020000u) | 0x00010000u;
                else
                    invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
            } else if (!strcasecmp(key.c_str(), "HashAlgorithms")) {
                if (strcasecmp(val.c_str(), "SHA1") && strcasecmp(val.c_str(), "SHA256") &&
                    strcasecmp(val.c_str(), "SHA384") && strcasecmp(val.c_str(), "SHA512"))
                    invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
            } else if (!strncasecmp(key.c_str(), "CATATTR", 7) && key.size() > 7) {
                if (raw_cat_attrs.size() < MAX_CDF_CAT_ATTRS)
                    raw_cat_attrs.push_back(CdfRawAttr{ val, line });
            }
        } else if (sec == SEC_FILES) {
            size_t eq = line.find('=');
            if (eq == std::string::npos) {
                invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_MEMBER_, CRYPTCAT_E_CDF_MEMBER_FILE_PATH_, line);
                continue;
            }
            std::string tag = cdf_trim(line.substr(0, eq));
            std::string fpath = cdf_trim(line.substr(eq + 1));
            if (tag.empty() || fpath.empty()) {
                invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_MEMBER_, CRYPTCAT_E_CDF_MEMBER_FILE_PATH_, line);
                continue;
            }
            last_member_offset = line_off;
            members.push_back(CdfMemberEntry{ std::move(tag), std::move(fpath), line_off });
        }
    }

    if (cat_name.empty()) {
        invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_TAGNOTFOUND_, "Name");
        fn_close(hf);
        tt_set_last_error(ERROR_INVALID_DATA);
        return nullptr;
    }

    std::string full_cat;
    if (cdf_is_abs_path(cat_name)) {
        full_cat = cat_name;
    } else if (!result_dir.empty()) {
        full_cat = cdf_join_path(result_dir, cat_name);
    } else {
        std::string cdf8 = w2u(path_copy.data());
        size_t sep = cdf8.find_last_of("\\/");
        full_cat = (sep == std::string::npos) ? cat_name : cdf_join_path(cdf8.substr(0, sep), cat_name);
    }

    std::vector<WCHAR> full_cat_w = u2w(full_cat);
    HANDLE hcat = tt_CryptCATOpen(full_cat_w.data(), open_flags, 0, pub_ver, enc_type);
    if (!hcat || hcat == (HANDLE)(intptr_t)-1) {
        DWORD saved = tt_get_last_error();
        fn_close(hf);
        tt_set_last_error(saved ? saved : 110 /* ERROR_OPEN_FAILED */);
        return nullptr;
    }

    uint64_t hcat_id = 0;
    {
        tt::ScopedLock l(catstore_lock);
        CatStore *s = find_cat_store_locked(hcat);
        if (s) hcat_id = s->id;
    }

    CatCdf *cdf = new CatCdf();
    if (!result_dir.empty()) cdf->result_dir_w = u2w(result_dir);
    cdf->raw_cat_attrs = std::move(raw_cat_attrs);
    cdf->members = std::move(members);
    cdf->owned_hfile = hf;
    cdf->owned_hcat = hcat;
    cdf->owned_hcat_id = hcat_id;
    cdf->pub.cbStruct = sizeof(CRYPTCATCDF_);
    cdf->pub.hFile = hf;
    cdf->pub.dwCurFilePos = (DWORD)raw.size();
    cdf->pub.dwLastMemberOffset = last_member_offset;
    cdf->pub.fEOF = cdf->members.empty() ? TRUE : FALSE;
    cdf->pub.pwszResultDir = cdf->result_dir_w.empty() ? nullptr : cdf->result_dir_w.data();
    cdf->pub.hCATStore = hcat;

    {
        tt::ScopedLock l(catcdf_lock);
        cdf->id = g_next_cat_cdf_id++;
        if (!g_cat_cdfs) g_cat_cdfs = new std::vector<CatCdf *>();
        g_cat_cdfs->push_back(cdf);
    }
    TT_TRACE("CryptCATCDFOpen(%s) -> %p (cat=%s, attrs=%zu, members=%zu)\n",
             w2u(path_copy.data()).c_str(), &cdf->pub, full_cat.c_str(),
             cdf->raw_cat_attrs.size(), cdf->members.size());
    return &cdf->pub;
}

static WINAPI BOOL tt_CryptCATCDFClose(CRYPTCATCDF_ *pCDF)
{
    if (!pCDF) return fail(ERROR_INVALID_PARAMETER);
    CatCdf *cdf = nullptr;
    {
        tt::ScopedLock l(catcdf_lock);
        if (g_cat_cdfs) {
            for (auto it = g_cat_cdfs->begin(); it != g_cat_cdfs->end(); ++it) {
                if (&(*it)->pub == pCDF) { cdf = *it; g_cat_cdfs->erase(it); break; }
            }
        }
    }
    if (!cdf) return fail(ERROR_INVALID_PARAMETER);

    /* Close owned handles only (never trust caller-mutable fields in CRYPTCATCDF) */
    if (cdf->owned_hcat && cdf->owned_hcat != (HANDLE)(intptr_t)-1) {
        CatStore *s = nullptr;
        {
            tt::ScopedLock l(catstore_lock);
            if (g_cat_stores) {
                for (auto it = g_cat_stores->begin(); it != g_cat_stores->end(); ++it) {
                    if (*it == cdf->owned_hcat && (*it)->id == cdf->owned_hcat_id) {
                        s = *it;
                        g_cat_stores->erase(it);
                        break;
                    }
                }
            }
        }
        if (s) {
            tt::kill_magic(s->magic);
            delete s;
        }
    }
    if (cdf->owned_hfile && cdf->owned_hfile != (HANDLE)(intptr_t)-1) {
        typedef BOOL (WINAPI *close_handle_t)(HANDLE);
        auto fn_close = (close_handle_t)tt_builtin_lookup("kernel32", "CloseHandle");
        if (fn_close) fn_close(cdf->owned_hfile);
    }
    tt::kill_magic(cdf->magic);
    delete cdf;
    return TRUE;
}

static CRYPTCATATTRIBUTE_ *cat_put_attr_checked(HANDLE hCatalog, uint64_t expected_id, WCHAR *tag,
                                                DWORD attr_type, DWORD cb, const BYTE *pb)
{
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s || s->id != expected_id) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    auto ae = std::make_unique<CatAttrEntry>();
    size_t tl = 0;
    while (tag[tl]) tl++;
    ae->tag.assign(tag, tag + tl + 1);
    ae->pub.dwAttrTypeAndAction = attr_type;
    if (cb && pb) ae->val.assign(pb, pb + cb);
    ae->bind();
    CRYPTCATATTRIBUTE_ *ret = &ae->pub;
    s->cat_attrs.push_back(std::move(ae));
    return ret;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATCDFEnumCatAttributes(CRYPTCATCDF_ *pCDF, CRYPTCATATTRIBUTE_ *pPrevAttr,
                                                                  PFN_CDF_PARSE_ERROR_CALLBACK_ pfnParseError)
{
    if (!pCDF) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }

    uint64_t cdf_id = 0;
    for (;;) {
        CdfRawAttr raw_entry;
        HANDLE hcat = nullptr;
        uint64_t hcat_id = 0;
        {
            tt::ScopedLock l(catcdf_lock);
            CatCdf *cdf = find_cat_cdf_locked(pCDF);
            if (!cdf || (cdf_id && cdf->id != cdf_id)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return nullptr;
            }
            if (!cdf_id) cdf_id = cdf->id;
            if (!pPrevAttr) {
                if (!cdf->emitted_attrs.empty()) return cdf->emitted_attrs[0];
            } else {
                bool found = false;
                for (size_t i = 0; i < cdf->emitted_attrs.size(); i++) {
                    if (cdf->emitted_attrs[i] == pPrevAttr) {
                        found = true;
                        if (i + 1 < cdf->emitted_attrs.size()) return cdf->emitted_attrs[i + 1];
                        break;
                    }
                }
                if (!found) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
            }
            if (cdf->next_raw_attr >= cdf->raw_cat_attrs.size()) return nullptr;
            raw_entry = cdf->raw_cat_attrs[cdf->next_raw_attr++];
            hcat = cdf->owned_hcat;
            hcat_id = cdf->owned_hcat_id;
        }

        const std::string &s = raw_entry.value;
        size_t c1 = s.find(':');
        size_t c2 = (c1 == std::string::npos) ? std::string::npos : s.find(':', c1 + 1);
        if (c1 == std::string::npos || c2 == std::string::npos) {
            invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_ATTRIBUTE_, CRYPTCAT_E_CDF_ATTR_TOOFEWVALUES_, raw_entry.full_line);
            continue;
        }
        std::string type_str = cdf_trim(s.substr(0, c1));
        std::string tag_str = cdf_trim(s.substr(c1 + 1, c2 - c1 - 1));
        std::string val_str = s.substr(c2 + 1);
        if (type_str.empty() || tag_str.empty()) {
            invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_ATTRIBUTE_, CRYPTCAT_E_CDF_ATTR_TOOFEWVALUES_, raw_entry.full_line);
            continue;
        }

        DWORD attr_type = 0;
        bool type_ok = cdf_parse_u32(type_str, attr_type) && (attr_type & ~CRYPTCAT_ATTR_KNOWN_MASK_) == 0;
        if (type_ok) {
            DWORD auth = attr_type & (CRYPTCAT_ATTR_AUTHENTICATED_ | CRYPTCAT_ATTR_UNAUTHENTICATED_);
            DWORD nm = attr_type & (CRYPTCAT_ATTR_NAMEASCII_ | CRYPTCAT_ATTR_NAMEOBJID_);
            DWORD dt = attr_type & (CRYPTCAT_ATTR_DATAASCII_ | CRYPTCAT_ATTR_DATAOBJID_);
            if ((auth != CRYPTCAT_ATTR_AUTHENTICATED_ && auth != CRYPTCAT_ATTR_UNAUTHENTICATED_) ||
                (nm != CRYPTCAT_ATTR_NAMEASCII_ && nm != CRYPTCAT_ATTR_NAMEOBJID_) ||
                (dt != CRYPTCAT_ATTR_DATAASCII_ && dt != CRYPTCAT_ATTR_DATAOBJID_))
                type_ok = false;
        }
        if (!type_ok) {
            invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_ATTRIBUTE_, CRYPTCAT_E_CDF_ATTR_TYPECOMBO_, raw_entry.full_line);
            continue;
        }

        std::vector<WCHAR> tag_w = u2w(tag_str);
        std::vector<BYTE> val_bytes;
        if (attr_type & CRYPTCAT_ATTR_DATAOBJID_) {
            val_bytes.assign(val_str.begin(), val_str.end());
            val_bytes.push_back(0);
        } else {
            std::vector<WCHAR> val_w = u2w(val_str);
            val_bytes.resize(val_w.size() * sizeof(WCHAR));
            memcpy(val_bytes.data(), val_w.data(), val_bytes.size());
        }

        CRYPTCATATTRIBUTE_ *attr = cat_put_attr_checked(
            hcat, hcat_id, tag_w.data(), attr_type, (DWORD)val_bytes.size(), val_bytes.empty() ? nullptr : val_bytes.data());
        if (!attr) return nullptr;

        tt::ScopedLock l(catcdf_lock);
        CatCdf *cdf = find_cat_cdf_locked(pCDF);
        if (!cdf || cdf->id != cdf_id) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        cdf->emitted_attrs.push_back(attr);
        return attr;
    }
}

TT_EXPORTS("wintrust", wintrust_cat,
    TT_X(CryptCATAdminAcquireContext), TT_X(CryptCATAdminAcquireContext2), TT_X(CryptCATAdminReleaseContext),
    TT_X(CryptCATAdminCalcHashFromFileHandle), TT_X(CryptCATAdminCalcHashFromFileHandle2),
    TT_X(CryptCATAdminAddCatalog), TT_X(CryptCATAdminRemoveCatalog), TT_X(CryptCATAdminResolveCatalogPath),
    TT_X(CryptCATAdminEnumCatalogFromHash), TT_X(CryptCATAdminReleaseCatalogContext), TT_X(CryptCATCatalogInfoFromContext),
    TT_X(IsCatalogFile), TT_X(CryptCATOpen), TT_X(CryptCATClose),
    TT_X(CryptCATCDFOpen), TT_X(CryptCATCDFClose), TT_X(CryptCATCDFEnumCatAttributes),
    TT_X(CryptCATEnumerateMember), TT_X(CryptCATGetMemberInfo),
    TT_X(CryptCATEnumerateAttr), TT_X(CryptCATGetAttrInfo),
    TT_X(CryptCATEnumerateCatAttr), TT_X(CryptCATGetCatAttrInfo),
    TT_X(CryptCATPutMemberInfo), TT_X(CryptCATPutAttrInfo), TT_X(CryptCATPutCatAttrInfo),
    TT_X(CryptCATPersistStore),
    TT_X(WintrustGetRegPolicyFlags), TT_X(WintrustSetRegPolicyFlags),
    TT_X(WintrustAddActionID), TT_X(WintrustRemoveActionID), TT_X(WintrustAddDefaultForUsage),
    TT_X(WintrustLoadFunctionPointers), TT_X(WintrustCertificateTrust),
    TT_X(WTHelperCertCheckValidSignature), TT_X(WTHelperGetProvPrivateDataFromChain),
    TT_X(WTHelperCertIsSelfSigned), TT_X(TrustIsCertificateSelfSigned),
    TT_X(WTHelperGetFileHandle), TT_X(WTHelperGetFileName),
    TT_X(OpenPersonalTrustDBDialog),
    TT_X(SoftpubInitialize), TT_X(SoftpubLoadMessage), TT_X(SoftpubLoadSignature),
    TT_X(SoftpubCheckCert), TT_X(SoftpubDefCertInit), TT_X(SoftpubCleanup),
    TT_X(SoftpubAuthenticode), TT_X(SoftpubDumpStructure),
    TT_X(HTTPSCertificateTrust), TT_X(HTTPSFinalProv),
    TT_X(GenericChainCertificateTrust), TT_X(GenericChainFinalProv),
    TT_X(DriverInitializePolicy), TT_X(DriverFinalPolicy), TT_X(DriverCleanupPolicy))

TT_EXPORTS("softpub", softpub,
    TT_X(SoftpubInitialize), TT_X(SoftpubLoadMessage), TT_X(SoftpubLoadSignature),
    TT_X(SoftpubCheckCert), TT_X(SoftpubDefCertInit), TT_X(SoftpubCleanup),
    TT_X(SoftpubAuthenticode), TT_X(SoftpubDumpStructure),
    TT_X(HTTPSCertificateTrust), TT_X(HTTPSFinalProv),
    TT_X(GenericChainCertificateTrust), TT_X(GenericChainFinalProv),
    TT_X(DriverInitializePolicy), TT_X(DriverFinalPolicy), TT_X(DriverCleanupPolicy),
    TT_X(OpenPersonalTrustDBDialog))
