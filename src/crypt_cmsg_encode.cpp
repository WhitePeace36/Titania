/* crypt_cmsg_encode.cpp: encoding, CryptMsgOpenToEncode, CryptMsgUpdate, CryptMsgOpenToDecode (split from crypt_cmsg.cpp) */
#include "crypt_cmsg_internal.h"
#include "util/guest_array.h"
#include <new>

namespace tt_cmsg {

constexpr size_t MAX_CMSG_BYTES = 64u << 20;
constexpr size_t MAX_CMSG_BLOB  = 16u << 20;

static bool bytes_reserve_checked(bytes &v, size_t need, bool grow)
{
    if (need > MAX_CMSG_BYTES) return false;
    if (need <= v.capacity()) return true;
    size_t want = need;
    if (grow && v.capacity()) {
        size_t g = v.capacity() + v.capacity() / 2;
        if (g > want) want = g < MAX_CMSG_BYTES ? g : MAX_CMSG_BYTES;
    }
    void *probe = malloc(want);
    if (!probe && want > need) { want = need; probe = malloc(want); }
    if (!probe) return false;
    free(probe);
    v.reserve(want);
    return true;
}
static bool bytes_assign_checked(bytes &v, const BYTE *d, size_t n)
{
    if (!bytes_reserve_checked(v, n, false)) return false;
    v.assign(d, d + n);
    return true;
}
static bool bytes_append_checked(bytes &v, const BYTE *d, size_t n)
{
    size_t need = 0;
    if (!tt::checked_add(v.size(), n, &need) || !bytes_reserve_checked(v, need, true)) return false;
    v.insert(v.end(), d, d + n);
    return true;
}
static bool copy_guest_blob(const BYTE *pb, DWORD cb, bytes &out, size_t cap, DWORD *err, DWORD bad_err = E_INVALIDARG_)
{
    out.clear();
    if (!cb) return true;
    if (!pb) { *err = bad_err; return false; }
    if (cb > cap) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    if (!tt_mem_readable(pb, cb)) { *err = bad_err; return false; }
    tt::guest_array<BYTE, 512> tmp(cb);
    if (!tmp.p) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    if (!tmp.read(pb, cb)) { *err = bad_err; return false; }
    if (!bytes_assign_checked(out, tmp.p, cb)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    return true;
}

/* ---- encoding ---- */
bytes data_bare(msg_t *m) { return octets_der(m->content.data(), m->content.size()); }
bytes content_info(const char *oid, const bytes &bare)
{
    bytes v = der_oid(oid);
    der_put(v, 0xA0, bare);
    return der_wrap(0x30, v);
}
bytes hashed_bare(msg_t *m)
{
    bytes v = der_int(0);
    append(v, algid_der(m->hash_alg));
    bytes ci = oid_der(m->st != S_INIT ? OID_DATA : "");   /* Windows: the OID only after an update */
    if (!(m->flags & F_DETACHED) && !m->content.empty()) der_put(ci, 0xA0, octets_der(m->content.data(), m->content.size()));
    der_put(v, 0x30, ci);
    der_put(v, 0x04, m->st == S_FINAL ? m->hash.final() : bytes());
    return der_wrap(0x30, v);
}
bool inner_is_data(msg_t *m) { return m->inner.empty() || m->inner == OID_DATA; }
DWORD signed_version(msg_t *m)
{
    for (auto &s : m->signers) if (s.id_choice == 2) return 3;
    if (!inner_is_data(m) && (m->flags & F_CMS_ENCAP)) return 3;
    return 1;
}
bytes signed_bare(msg_t *m, bool decoded)
{
    bytes v = der_int(decoded ? m->version : signed_version(m));
    std::vector<bytes> algs;
    if (decoded) for (auto &a : m->digest_algs) algs.push_back(algid_der(a));
    for (auto &s : m->signers) {
        bytes a = algid_der(s.hash);
        if (!decoded || std::find(algs.begin(), algs.end(), a) == algs.end()) algs.push_back(a);
    }
    append(v, set_of(algs));
    if (decoded) append(v, m->encap);
    else {
        bytes e;
        if (inner_is_data(m)) {
            append(e, oid_der(m->st != S_INIT ? OID_DATA : ""));
            if (!(m->flags & F_DETACHED) && !m->content.empty()) der_put(e, 0xA0, octets_der(m->content.data(), m->content.size()));
        } else {
            append(e, oid_der(m->inner));
            if (!(m->flags & F_DETACHED) && !m->content.empty())
                der_put(e, 0xA0, (m->flags & F_CMS_ENCAP) ? octets_der(m->content.data(), m->content.size()) : m->content);
        }
        append(v, der_wrap(0x30, e));
    }
    if (!m->certs.empty()) append(v, set_of(m->certs, 0xA0));
    if (!m->crls.empty()) append(v, set_of(m->crls, 0xA1));
    std::vector<bytes> sis;
    for (auto &s : m->signers) sis.push_back(signer_der(s));
    append(v, set_of(sis));
    return der_wrap(0x30, v);
}
DWORD enveloped_version(msg_t *m)
{
    if (!m->certs.empty() || !m->crls.empty() || !m->unprotected.empty()) return 2;
    for (auto &r : m->recipients) if (r.version) return 2;
    return 0;
}
bytes originator_der(msg_t *m)
{
    if (m->certs.empty() && m->crls.empty()) return {};
    bytes v;
    if (!m->certs.empty()) append(v, set_of(m->certs, 0xA0));
    if (!m->crls.empty()) append(v, set_of(m->crls, 0xA1));
    return der_wrap(0xA0, v);
}
bytes enveloped_head(msg_t *m)   /* version, originatorInfo, recipientInfos */
{
    bytes v = der_int(enveloped_version(m));
    append(v, originator_der(m));
    std::vector<bytes> rs;
    for (auto &r : m->recipients) rs.push_back(recipient_der(r));
    append(v, set_of(rs));
    return v;
}
bytes enveloped_bare(msg_t *m)
{
    bytes v = enveloped_head(m);
    bytes eci = der_oid(m->inner.empty() ? OID_DATA : m->inner.c_str());
    append(eci, algid_der(m->ce_alg));
    if (!(m->flags & F_DETACHED)) der_put(eci, 0x80, m->encrypted);
    der_put(v, 0x30, eci);
    if (!m->unprotected.empty()) append(v, attrs_der(m->unprotected, 0xA1));
    return der_wrap(0x30, v);
}
const char *type_oid(DWORD t) { return t == M_DATA ? OID_DATA : t == M_SIGNED ? OID_SIGNED : t == M_ENVELOPED ? OID_ENVELOPED : OID_DIGESTED; }

/* a signer's signature at the final update: contentType and messageDigest join authenticated attributes */
/* counter: a countersignature (over another signer's EncryptedHash): always with a messageDigest
 * attribute (RFC 5652 11.4), never a contentType */
bool sign_signer(msg_t *m, signer_t &s, bool counter)
{
    const EVP_MD *md = hash_md(s.hash.oid);
    const bytes &dig = s.h->final();
    bytes tbs_digest = dig;
    if (!s.auth.empty() || counter) {
        attr_t md_attr; md_attr.oid = OID_MESSAGE_DIGEST; md_attr.vals.push_back(octets_der(dig.data(), dig.size()));
        if (!counter) { attr_t ct; ct.oid = OID_CONTENT_TYPE; ct.vals.push_back(der_oid(inner_is_data(m) ? OID_DATA : m->inner.c_str())); s.auth.push_back(ct); }
        s.auth.push_back(md_attr);
        bytes a = attrs_der(s.auth, 0x31);
        BYTE h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
        EVP_Digest(a.data(), a.size(), h, &hl, md, NULL);
        tbs_digest.assign(h, h + hl);
    }
    EVP_PKEY *k = private_key(s.prov, s.spec, 2 /* AT_SIGNATURE */);
    if (!k) return fail(NTE_NO_KEY_);
    if (m->length_only) {   /* sizing only: the longest signature the key can make (DER ECDSA varies), unsigned */
        int n = EVP_PKEY_get_size(k);
        EVP_PKEY_free(k);
        if (n <= 0) return fail(NTE_BAD_KEY_);
        s.sig.assign((size_t)n, 0);
        return true;
    }
    bool ok = pkey_sign(k, md, tbs_digest, s.sig);
    EVP_PKEY_free(k);
    return ok || fail(NTE_BAD_KEY_);
}
/* the content of a signed message being encoded: hashed, kept or written out */
void signed_hash(msg_t *m, const BYTE *d, size_t n)
{
    if (!m->inner_hdr_done) {   /* non-data content: its value only (the header is not part of the digest) */
        while (n && !m->inner_hdr_done) {
            m->inner_hdr.push_back(*d++); n--;
            BYTE tag; size_t hl, len; bool indef; DWORD e;
            int r = ber_header(m->inner_hdr.data(), m->inner_hdr.size(), &tag, &hl, &len, &indef, &e);
            if (r) m->inner_hdr_done = true;
        }
    }
    for (auto &s : m->signers) s.h->update(d, n);
}
bytes len_hdr(BYTE tag, size_t n) { bytes o{ tag }; der_len(o, n); return o; }
const bytes EOC2 = { 0, 0 };
/* the SignedData elements after encapContentInfo */
bytes signed_tail(msg_t *m)
{
    bytes t;
    if (!m->certs.empty()) append(t, set_of(m->certs, 0xA0));
    if (!m->crls.empty()) append(t, set_of(m->crls, 0xA1));
    std::vector<bytes> sis;
    for (auto &s : m->signers) sis.push_back(signer_der(s));
    append(t, set_of(sis));
    return t;
}
/* streamed signed with cbContent known: DER throughout, its lengths from cbContent (as Win11 writes it).
 * shortcut: only without signers (their signatures are sized at the final update); signers keep the
 * indefinite form until the signature length is computed up front. */
bytes signed_definite_header(msg_t *m)
{
    bool det = m->flags & F_DETACHED;
    size_t c = det ? 0 : m->si.cbContent;
    bytes oid = oid_der(inner_is_data(m) ? OID_DATA : m->inner), x;
    if (!det) {
        bool octs = inner_is_data(m) || (m->flags & F_CMS_ENCAP);
        bytes os = octs ? len_hdr(0x04, c) : bytes();
        x = len_hdr(0xA0, os.size() + c); append(x, os);
    }
    bytes encap = len_hdr(0x30, oid.size() + x.size() + c); append(encap, oid); append(encap, x);
    bytes pre = der_int(signed_version(m)); append(pre, set_of(std::vector<bytes>()));
    size_t sd_len = pre.size() + encap.size() + c + signed_tail(m).size();
    bytes h = len_hdr(0x30, sd_len); append(h, pre); append(h, encap);
    if (m->flags & F_BARE) return h;
    size_t sd_total = h.size() - pre.size() - encap.size() + sd_len;
    bytes a0 = len_hdr(0xA0, sd_total), toid = der_oid(type_oid(m->type));
    bytes ci = len_hdr(0x30, toid.size() + a0.size() + sd_total); append(ci, toid); append(ci, a0); append(ci, h);
    return ci;
}
/* streamed signed / enveloped encoding: everything up to the content */
bool stream_header(msg_t *m)
{
    m->header_out = true;
    bool bare = m->flags & F_BARE, det = m->flags & F_DETACHED;
    bool definite = m->si.cbContent != INDEFINITE;
    if (m->type == M_SIGNED && definite && m->signers.empty() && m->si.cbContent <= 0x7FFFFFFF) {
        m->definite_out = true;
        return emit(m, signed_definite_header(m));
    }
    bytes h;
    if (!bare) { h = { 0x30, 0x80 }; append(h, der_oid(type_oid(m->type))); h.push_back(0xA0); h.push_back(0x80); }
    if (m->type == M_SIGNED) {
        h.push_back(0x30); h.push_back(0x80);
        append(h, der_int(signed_version(m)));
        std::vector<bytes> algs;
        for (auto &s : m->signers) algs.push_back(algid_der(s.hash));
        append(h, set_of(algs));
        bytes oid = oid_der(inner_is_data(m) ? OID_DATA : m->inner);
        if (det) { h.push_back(0x30); h.push_back(0x80); append(h, oid); }   /* indefinite too (Win11) */
        else {
            h.push_back(0x30); h.push_back(0x80); append(h, oid);
            h.push_back(0xA0); h.push_back(0x80);
            bool octs = inner_is_data(m) || (m->flags & F_CMS_ENCAP);
            if (octs) { if (definite) append(h, len_hdr(0x04, m->si.cbContent)); else { h.push_back(0x24); h.push_back(0x80); } }
        }
    } else {   /* enveloped */
        h.push_back(0x30); h.push_back(0x80);
        append(h, enveloped_head(m));
        h.push_back(0x30); h.push_back(0x80);
        append(h, der_oid(m->inner.empty() ? OID_DATA : m->inner.c_str()));
        append(h, algid_der(m->ce_alg));
        if (!det) { h.push_back(0xA0); h.push_back(0x80); }
    }
    return emit(m, h);
}
/* streamed: one piece of content (signed: as is or in an OCTET STRING chunk; enveloped: encrypted) */
bool stream_piece(msg_t *m, const BYTE *d, size_t n)
{
    if (m->flags & F_DETACHED) return true;
    if (m->type == M_SIGNED) {
        bool octs = inner_is_data(m) || (m->flags & F_CMS_ENCAP);
        if (!n) return true;
        if (octs && m->si.cbContent == INDEFINITE) { if (!emit(m, len_hdr(0x04, n))) return false; }
        return emit(m, d, n, false);
    }
    bytes out;
    if (!cipher_run(m->cx, d, n, out)) return fail(NTE_BAD_DATA__);
    if (out.empty()) return true;
    bytes h = len_hdr(0x04, out.size());
    return emit(m, h) && emit(m, out);
}
bool stream_trailer(msg_t *m)
{
    bool bare = m->flags & F_BARE, det = m->flags & F_DETACHED;
    bytes t;
    if (m->type == M_SIGNED && m->definite_out) return emit(m, signed_tail(m), true);
    if (m->type == M_SIGNED) {
        if (!det) {
            bool octs = inner_is_data(m) || (m->flags & F_CMS_ENCAP);
            if (octs && m->si.cbContent == INDEFINITE) append(t, EOC2);   /* 24 80 */
            append(t, EOC2);                                               /* A0 80 */
        }
        append(t, EOC2);                                                   /* encapContentInfo */
        append(t, signed_tail(m));
        append(t, EOC2);   /* SignedData */
    } else {
        bytes out;
        if (!cipher_end(m->cx, out)) return fail(NTE_BAD_DATA__);
        if (!det) {
            if (!out.empty()) { append(t, len_hdr(0x04, out.size())); append(t, out); }
            append(t, EOC2);   /* [0] */
        }
        append(t, EOC2);   /* EncryptedContentInfo */
        if (!m->unprotected.empty()) append(t, attrs_der(m->unprotected, 0xA1));
        append(t, EOC2);   /* EnvelopedData */
    }
    if (!bare) { append(t, EOC2); append(t, EOC2); }
    return emit(m, t, true);
}
/* streamed data messages: as Windows writes them (definite when cbContent is known) */
bool data_stream_update(msg_t *m, const BYTE *d, DWORD n, BOOL final)
{
    bool indef = m->si.cbContent == INDEFINITE;
    if (m->st != S_UPDATED) {
        bytes h;
        if (indef) h = { 0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x80, 0x24, 0x80 };
        else {
            size_t c = m->si.cbContent;
            bytes os = len_hdr(0x04, c);
            bytes x = len_hdr(0xA0, os.size() + c); append(x, os);
            bytes v = der_oid(OID_DATA); append(v, x);
            h = len_hdr(0x30, v.size() + c); append(h, v);
        }
        if (!emit(m, h)) return false;
    }
    if (indef) {   /* every piece is its own OCTET STRING; its header without the heap: programs feed small pieces */
        BYTE h[6] = { 0x04 };
        size_t hl = 1;
        if (n < 0x80) h[hl++] = (BYTE)n;
        else {
            int b = (39 - __builtin_clz(n)) / 8;
            h[hl++] = (BYTE)(0x80 | b);
            while (b--) h[hl++] = (BYTE)(n >> (8 * b));
        }
        if (!emit(m, h, hl, false)) return false;
    }
    if (!final) { m->st = S_UPDATED; return emit(m, d, n, false); }
    m->st = S_FINAL;
    if (indef) { static const BYTE trailer[6] = { 0 }; return emit(m, d, n, false) && emit(m, trailer, 6, true); }
    return emit(m, d, n, true);
}
/* a signer of CMSG_SIGNER_ENCODE_INFO, checked as Windows checks it (the order of the errors included) */
bool make_signer(const SIGNER_ENCODE_INFO_ &e_raw, signer_t &s, DWORD *err)
{
    SIGNER_ENCODE_INFO_ e = {};
    if (!tt_peek_copy(&e, &e_raw, sizeof e)) { *err = E_INVALIDARG_; return false; }
    bool cms = e.cbSize == sizeof e;
    if (e.cbSize != SIGNER_V1_SIZE && !cms) { *err = E_INVALIDARG_; return false; }
    CERT_INFO cis = {};
    bool have_ci = false;
    if (e.pCertInfo) {
        if (!tt_mem_readable(e.pCertInfo, sizeof cis) || !tt_peek_copy(&cis, e.pCertInfo, sizeof cis)) { *err = E_INVALIDARG_; return false; }
        have_ci = true;
    }
    DWORD idc = cms ? e.SignerId.dwIdChoice : 0;
    if (idc == 0) {
        if (!have_ci || !cis.SerialNumber.cbData || !cis.Issuer.cbData) { *err = E_INVALIDARG_; return false; }
        if (!copy_guest_blob(cis.Issuer.pbData, cis.Issuer.cbData, s.issuer, MAX_CMSG_BLOB, err) ||
            !copy_guest_blob(cis.SerialNumber.pbData, cis.SerialNumber.cbData, s.serial, MAX_CMSG_BLOB, err)) return false;
    } else if (idc == 1) {
        const BLOB &is = e.SignerId.IssuerSerialNumber.Issuer, &sn = e.SignerId.IssuerSerialNumber.SerialNumber;
        if (!is.cbData || !sn.cbData) { *err = E_INVALIDARG_; return false; }
        if (!copy_guest_blob(is.pbData, is.cbData, s.issuer, MAX_CMSG_BLOB, err) ||
            !copy_guest_blob(sn.pbData, sn.cbData, s.serial, MAX_CMSG_BLOB, err)) return false;
    } else if (idc == 2) {
        if (!e.SignerId.KeyId.cbData) { *err = E_INVALIDARG_; return false; }
        s.id_choice = 2; s.version = 3;
        if (!copy_guest_blob(e.SignerId.KeyId.pbData, e.SignerId.KeyId.cbData, s.keyid, MAX_CMSG_BLOB, err)) return false;
    } else { *err = E_INVALIDARG_; return false; }
    if (!e.hCryptProv) { *err = E_INVALIDARG_; return false; }
    const char *ho = e.HashAlgorithm.pszObjId;
    size_t ho_len = 0;
    if (!ho || !tt_safe_cstrnlen(ho, 256, &ho_len) || ho_len >= 256) { *err = E_UNKNOWN_ALGO; return false; }
    std::string ho_s(ho, ho_len);
    const EVP_MD *md = algid_from_oid(ho_s.c_str()) ? hash_md(ho_s) : nullptr;
    if (!md) { *err = E_UNKNOWN_ALGO; return false; }
    if (!capi_is_prov(e.hCryptProv) && !ncrypt_is_key(e.hCryptProv)) { *err = ERROR_INVALID_PARAMETER; return false; }
    if ((e.cAuthAttr && !e.rgAuthAttr) || (e.cUnauthAttr && !e.rgUnauthAttr)) { *err = E_INVALIDARG_; return false; }
    s.hash.oid = std::move(ho_s);
    if (!copy_guest_blob(e.HashAlgorithm.Parameters.pbData, e.HashAlgorithm.Parameters.cbData, s.hash.par, MAX_CMSG_BLOB, err)) return false;
    const ALGID *ea = cms && e.HashEncryptionAlgorithm.pszObjId ? &e.HashEncryptionAlgorithm : have_ci ? &cis.SubjectPublicKeyInfo.Algorithm : nullptr;
    if (ea && ea->pszObjId) {
        size_t ea_len = 0;
        if (!tt_safe_cstrnlen(ea->pszObjId, 256, &ea_len) || ea_len >= 256) { *err = E_INVALIDARG_; return false; }
        s.enc.oid.assign(ea->pszObjId, ea_len);
        if (!copy_guest_blob(ea->Parameters.pbData, ea->Parameters.cbData, s.enc.par, MAX_CMSG_BLOB, err)) return false;
    }
    auto copy_attrs = [&](DWORD n, const ATTR *a, std::vector<attr_t> &to) -> bool {
        if (n > 65536u) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
        size_t tot = 0;
        if (n && (!tt::checked_mul((size_t)n, sizeof(ATTR), &tot) || !tt_mem_readable(a, tot))) { *err = E_INVALIDARG_; return false; }
        for (DWORD k = 0; k < n; k++) {
            ATTR ak = {};
            if (!tt_peek_copy(&ak, &a[k], sizeof ak)) { *err = E_INVALIDARG_; return false; }
            size_t alen = 0;
            if (!ak.pszObjId || !tt_safe_cstrnlen(ak.pszObjId, 256, &alen) || alen >= 256 || (ak.cValue && !ak.rgValue)) { *err = E_INVALIDARG_; return false; }
            attr_t at; at.oid.assign(ak.pszObjId, alen);
            if (!oid_ok(at.oid.c_str())) { *err = E_INVALIDARG_; return false; }
            if (ak.cValue > 65536u) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
            size_t vtot = 0;
            if (ak.cValue && (!tt::checked_mul((size_t)ak.cValue, sizeof(BLOB), &vtot) || !tt_mem_readable(ak.rgValue, vtot))) { *err = E_INVALIDARG_; return false; }
            for (DWORD j = 0; j < ak.cValue; j++) {
                BLOB v = {};
                if (!tt_peek_copy(&v, &ak.rgValue[j], sizeof v) || !v.pbData) { *err = E_INVALIDARG_; return false; }
                bytes vcopy;
                if (!copy_guest_blob(v.pbData, v.cbData, vcopy, MAX_CMSG_BLOB, err)) return false;
                tlv t; DWORD derr;
                if (!der_read(vcopy.data(), vcopy.size(), t, &derr) || t.total != vcopy.size()) { *err = E_INVALIDARG_; return false; }   /* each value must be one DER element */
                at.vals.push_back(std::move(vcopy));
            }
            to.push_back(std::move(at));
        }
        return true;
    };
    if (!copy_attrs(e.cAuthAttr, e.rgAuthAttr, s.auth) || !copy_attrs(e.cUnauthAttr, e.rgUnauthAttr, s.unauth)) return false;
    s.prov = e.hCryptProv; s.spec = e.dwKeySpec;
    s.h = new (std::nothrow) hasher;
    if (!s.h) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    if (!s.h->init(md)) { delete s.h; s.h = nullptr; *err = NTE_BAD_ALGID_; return false; }
    return true;
}
} // namespace

namespace cr {
/* a decoded copy of the message (CryptQueryObject, WinVerifyTrust): signed only when want_signed */
void *msg_decode(const BYTE *d, size_t n, bool want_signed, DWORD *err);
}

/* ================================================================== CryptMsgOpenToEncode */
WINAPI void *tt_cmsg::tt_CryptMsgOpenToEncode(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, void *stream)
{
    return open_encode(enc, flags, type, info, inner, stream, false);
}
/* length_only: for sizes (CryptMsgCalculateEncodedLength, CryptSignMessage's size query): signers
 * put a placeholder of the key's longest signature, nothing is signed */
void *tt_cmsg::open_encode(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, void *stream, bool length_only)
{
    if ((enc & 0xFFFF0000) != 0x10000) { tt_set_last_error(E_INVALIDARG_); return nullptr; }   /* PKCS_7_ASN_ENCODING */
    if (type != M_DATA && type != M_SIGNED && type != M_ENVELOPED && type != M_HASHED) { tt_set_last_error(E_INVALID_MSG_TYPE); return nullptr; }
    std::unique_ptr<msg_t> m(new (std::nothrow) msg_t);
    if (!m) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    m->encode = true; m->flags = flags; m->type = type; m->length_only = length_only;
    if (stream) {
        if (!tt_mem_readable(stream, sizeof(STREAM_INFO_)) || !tt_peek_copy(&m->si, stream, sizeof(STREAM_INFO_))) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        m->streamed = true;
    }
    if (inner && type != M_DATA) {
        size_t in_len = 0;
        if (!tt_safe_cstrnlen(inner, 256, &in_len) || in_len >= 256) { tt_set_last_error(0x80091003 /* CRYPT_E_OID_FORMAT */); return nullptr; }
        std::string in_s(inner, in_len);
        if (!oid_ok(in_s.c_str())) { tt_set_last_error(0x80091003 /* CRYPT_E_OID_FORMAT */); return nullptr; }
        m->inner = std::move(in_s);
    }
    switch (type) {
    case M_DATA:
        if (info) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        break;
    case M_HASHED: {
        const HASHED_ENCODE_INFO_ *hi = (const HASHED_ENCODE_INFO_ *)info;
        HASHED_ENCODE_INFO_ his = {};
        if (!hi || !tt_mem_readable(hi, sizeof his) || !tt_peek_copy(&his, hi, sizeof his) || his.cbSize != sizeof his) {
            tt_set_last_error(E_INVALIDARG_);
            return nullptr;
        }
        const char *oid = his.HashAlgorithm.pszObjId;
        size_t oid_len = 0;
        if (!oid || !tt_safe_cstrnlen(oid, 256, &oid_len) || oid_len >= 256) { tt_set_last_error(E_UNKNOWN_ALGO); return nullptr; }
        std::string oid_s(oid, oid_len);
        const EVP_MD *md = algid_from_oid(oid_s.c_str()) ? hash_md(oid_s) : nullptr;
        if (!md) { tt_set_last_error(E_UNKNOWN_ALGO); return nullptr; }
        m->hash_alg.oid = std::move(oid_s);
        if (his.HashAlgorithm.Parameters.cbData) {
            DWORD berr = 0;
            if (!copy_guest_blob(his.HashAlgorithm.Parameters.pbData, his.HashAlgorithm.Parameters.cbData, m->hash_alg.par, MAX_CMSG_BLOB, &berr)) {
                tt_set_last_error(berr);
                return nullptr;
            }
        }
        if (!m->hash.init(md)) { tt_set_last_error(NTE_BAD_ALGID_); return nullptr; }
        if (flags & F_RELEASE) m->release_prov = his.hCryptProv;
        break;
    }
    case M_SIGNED: {
        const SIGNED_ENCODE_INFO_ *si = (const SIGNED_ENCODE_INFO_ *)info;
        DWORD si_cb = 0;
        if (!si || !tt_mem_readable(si, sizeof(DWORD))) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        memcpy(&si_cb, si, sizeof si_cb);
        if ((si_cb != SIGNED_V1_SIZE && si_cb != sizeof *si) || !tt_mem_readable(si, si_cb)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        SIGNED_ENCODE_INFO_ sis = {};
        memcpy(&sis, si, si_cb);
        sis.cbSize = si_cb;
        if ((sis.cSigners && !sis.rgSigners) || (sis.cCertEncoded && !sis.rgCertEncoded) || (sis.cCrlEncoded && !sis.rgCrlEncoded) ||
            (sis.cbSize == sizeof sis && sis.cAttrCertEncoded && !sis.rgAttrCertEncoded)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        auto arr_ok = [](const void *p, DWORD cnt, size_t esz) {
            if (!cnt) return true;
            size_t tot = 0;
            return p && cnt <= 65536u && tt::checked_mul((size_t)cnt, esz, &tot) && tt_mem_readable(p, tot);
        };
        if (!arr_ok(sis.rgSigners, sis.cSigners, sizeof(sis.rgSigners[0])) ||
            !arr_ok(sis.rgCertEncoded, sis.cCertEncoded, sizeof(BLOB)) ||
            !arr_ok(sis.rgCrlEncoded, sis.cCrlEncoded, sizeof(BLOB)) ||
            (sis.cbSize == sizeof sis && !arr_ok(sis.rgAttrCertEncoded, sis.cAttrCertEncoded, sizeof(BLOB)))) {
            tt_set_last_error(E_INVALIDARG_); return nullptr;
        }
        for (DWORD i = 0; i < sis.cSigners; i++) {
            signer_t s; DWORD err = 0;
            if (!make_signer(sis.rgSigners[i], s, &err)) { tt_set_last_error(err); return nullptr; }
            m->signers.push_back(std::move(s));
        }
        for (DWORD i = 0; i < sis.cCertEncoded; i++) {
            BLOB b = {};
            if (!tt_peek_copy(&b, &sis.rgCertEncoded[i], sizeof b) || !b.pbData) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
            bytes raw; DWORD berr = 0;
            if (!copy_guest_blob(b.pbData, b.cbData, raw, MAX_CMSG_BLOB, &berr, E_ASN1_BADTAG)) { tt_set_last_error(berr); return nullptr; }
            tlv t; DWORD err;
            if (!der_read(raw.data(), raw.size(), t, &err) || t.tag != 0x30) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
            m->certs.emplace_back(t.start, t.start + t.total);   /* the element, without trailing bytes */
        }
        for (DWORD i = 0; i < sis.cCrlEncoded; i++) {
            BLOB b = {};
            if (!tt_peek_copy(&b, &sis.rgCrlEncoded[i], sizeof b) || !b.pbData) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
            bytes raw; DWORD berr = 0;
            if (!copy_guest_blob(b.pbData, b.cbData, raw, MAX_CMSG_BLOB, &berr, E_ASN1_BADTAG)) { tt_set_last_error(berr); return nullptr; }
            tlv t; DWORD err;
            if (!der_read(raw.data(), raw.size(), t, &err) || t.tag != 0x30) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
            m->crls.emplace_back(t.start, t.start + t.total);
        }
        if (sis.cbSize == sizeof sis)   /* attribute certificates: [1] IMPLICIT in the certificates SET */
            for (DWORD i = 0; i < sis.cAttrCertEncoded; i++) {
                BLOB b = {};
                if (!tt_peek_copy(&b, &sis.rgAttrCertEncoded[i], sizeof b) || !b.pbData || b.cbData < 2) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
                bytes c; DWORD berr = 0;
                if (!copy_guest_blob(b.pbData, b.cbData, c, MAX_CMSG_BLOB, &berr, E_ASN1_BADTAG)) { tt_set_last_error(berr); return nullptr; }
                c[0] = 0xA1;
                m->certs.push_back(std::move(c));
            }
        if (flags & F_RELEASE) for (auto &s : m->signers) m->release_provs.push_back(s.prov);
        if (!inner_is_data(m.get())) m->inner_hdr_done = (flags & F_CMS_ENCAP) != 0;
        break;
    }
    case M_ENVELOPED: {
        const ENVELOPED_ENCODE_INFO_ *ei = (const ENVELOPED_ENCODE_INFO_ *)info;
        DWORD ei_cb = 0;
        if (!ei || !tt_mem_readable(ei, sizeof(DWORD))) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        memcpy(&ei_cb, ei, sizeof ei_cb);
        if ((ei_cb != ENVELOPED_V1_SIZE && ei_cb != sizeof *ei) || !tt_mem_readable(ei, ei_cb)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        ENVELOPED_ENCODE_INFO_ eis = {};
        memcpy(&eis, ei, ei_cb);
        eis.cbSize = ei_cb;
        bool cms = eis.cbSize == sizeof eis;
        DWORD err = 0;
        size_t ca_len = 0;
        if (eis.ContentEncryptionAlgorithm.pszObjId &&
            (!tt_safe_cstrnlen(eis.ContentEncryptionAlgorithm.pszObjId, 256, &ca_len) || ca_len >= 256)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        algid_t ca; ca.oid = eis.ContentEncryptionAlgorithm.pszObjId ? std::string(eis.ContentEncryptionAlgorithm.pszObjId, ca_len) : "";
        if (!cipher_of(ca, m->cc, nullptr, &err)) { tt_set_last_error(err); return nullptr; }
        bool cms_rec = cms && eis.rgCmsRecipients;
        if (eis.cRecipients && !eis.rgpRecipients && !cms_rec) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        if (cms && ((eis.cCertEncoded && !eis.rgCertEncoded) || (eis.cCrlEncoded && !eis.rgCrlEncoded) || (eis.cUnprotectedAttr && !eis.rgUnprotectedAttr))) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        auto arr_ok = [](const void *p, DWORD cnt, size_t esz) {
            if (!cnt) return true;
            size_t tot = 0;
            return p && cnt <= 65536u && tt::checked_mul((size_t)cnt, esz, &tot) && tt_mem_readable(p, tot);
        };
        if ((cms_rec ? !arr_ok(eis.rgCmsRecipients, eis.cRecipients, sizeof(RECIPIENT_ENCODE_INFO_))
                     : !arr_ok(eis.rgpRecipients, eis.cRecipients, sizeof(CERT_INFO *))) ||
            (cms && (!arr_ok(eis.rgCertEncoded, eis.cCertEncoded, sizeof(BLOB)) ||
                     !arr_ok(eis.rgCrlEncoded, eis.cCrlEncoded, sizeof(BLOB)) ||
                     !arr_ok(eis.rgUnprotectedAttr, eis.cUnprotectedAttr, sizeof(ATTR))))) {
            tt_set_last_error(E_INVALIDARG_); return nullptr;
        }
        /* the content-encryption key, its size from the aux info (RC2 / RC4 bit length) */
        if (eis.pvEncryptionAuxInfo && (m->cc.rc2_bits || ca.oid == "1.2.840.113549.3.4")) {
            const AUX_BITLEN_ *aux = (const AUX_BITLEN_ *)eis.pvEncryptionAuxInfo;
            if (!tt_mem_readable(aux, sizeof(DWORD))) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
            DWORD aux_cb = 0;
            memcpy(&aux_cb, aux, sizeof aux_cb);
            DWORD bits = 0;
            if (aux_cb >= sizeof *aux) {
                if (!tt_mem_readable(aux, sizeof *aux)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                AUX_BITLEN_ auxs = {};
                memcpy(&auxs, aux, sizeof auxs);
                bits = auxs.dwBitLen & 0xFFFF;
            }
            if (bits) {
                if (bits < 40 || bits > 128 || bits % 8) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                m->cc.keylen = bits / 8;
                if (m->cc.rc2_bits) m->cc.rc2_bits = (int)bits;
            }
        }
        m->ce_key.resize(m->cc.keylen); m->ce_iv.resize(m->cc.ivlen);
        RAND_bytes(m->ce_key.data(), (int)m->ce_key.size());
        if (!m->ce_iv.empty()) RAND_bytes(m->ce_iv.data(), (int)m->ce_iv.size());
        if (ca.oid == "1.3.14.3.2.7" || ca.oid == "1.2.840.113549.3.7")   /* DES keys have odd parity */
            for (auto &b : m->ce_key) { int c = __builtin_popcount(b & 0xFE); b = (BYTE)((b & 0xFE) | (c % 2 ? 0 : 1)); }
        m->ce_alg.oid = ca.oid;
        if (m->cc.rc2_bits) {
            int bits = m->cc.rc2_bits;
            long ver = bits == 40 ? 160 : bits == 64 ? 120 : bits == 128 ? 58 : bits;
            bytes p = der_int(ver); der_put(p, 0x04, m->ce_iv);
            m->ce_alg.par = der_wrap(0x30, p);
        } else if (m->cc.ivlen) m->ce_alg.par = octets_der(m->ce_iv.data(), m->ce_iv.size());
        else if (eis.ContentEncryptionAlgorithm.Parameters.cbData) {
            DWORD berr = 0;
            if (!copy_guest_blob(eis.ContentEncryptionAlgorithm.Parameters.pbData, eis.ContentEncryptionAlgorithm.Parameters.cbData, m->ce_alg.par, MAX_CMSG_BLOB, &berr)) {
                tt_set_last_error(berr); return nullptr;
            }
        }
        m->cx = cipher_start(m->cc, m->ce_key, m->ce_iv, true, &err);
        if (!m->cx) { tt_set_last_error(err); return nullptr; }
        for (DWORD i = 0; i < eis.cRecipients; i++) {
            recipient_t r; algid_t ka; BITBLOB pub;
            if (cms_rec) {
                RECIPIENT_ENCODE_INFO_ re = {};
                if (!tt_peek_copy(&re, &eis.rgCmsRecipients[i], sizeof re)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                if (re.dwRecipientChoice != 1 /* CMSG_KEY_TRANS_RECIPIENT */) { tt_set_last_error(E_INVALIDARG_); return nullptr; }   /* key agreement / mail list: not supported */
                const KEY_TRANS_ENCODE_INFO_ *kt = (const KEY_TRANS_ENCODE_INFO_ *)re.pRecipient;
                KEY_TRANS_ENCODE_INFO_ kts = {};
                if (!kt || !tt_mem_readable(kt, sizeof kts) || !tt_peek_copy(&kts, kt, sizeof kts)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                size_t ka_len = 0;
                if (kts.cbSize < sizeof kts || !kts.KeyEncryptionAlgorithm.pszObjId ||
                    !tt_safe_cstrnlen(kts.KeyEncryptionAlgorithm.pszObjId, 256, &ka_len) || ka_len >= 256) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                ka.oid.assign(kts.KeyEncryptionAlgorithm.pszObjId, ka_len);
                DWORD berr = 0;
                if (!copy_guest_blob(kts.KeyEncryptionAlgorithm.Parameters.pbData, kts.KeyEncryptionAlgorithm.Parameters.cbData, ka.par, MAX_CMSG_BLOB, &berr)) { tt_set_last_error(berr); return nullptr; }
                pub = kts.RecipientPublicKey;
                if (kts.RecipientId.dwIdChoice == 1) {
                    const BLOB &is = kts.RecipientId.IssuerSerialNumber.Issuer, &sn = kts.RecipientId.IssuerSerialNumber.SerialNumber;
                    if (!is.cbData || !sn.cbData) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                    if (!copy_guest_blob(is.pbData, is.cbData, r.issuer, MAX_CMSG_BLOB, &berr) ||
                        !copy_guest_blob(sn.pbData, sn.cbData, r.serial, MAX_CMSG_BLOB, &berr)) { tt_set_last_error(berr); return nullptr; }
                } else if (kts.RecipientId.dwIdChoice == 2) {
                    if (!kts.RecipientId.KeyId.cbData) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                    r.id_choice = 2; r.version = 2;
                    if (!copy_guest_blob(kts.RecipientId.KeyId.pbData, kts.RecipientId.KeyId.cbData, r.keyid, MAX_CMSG_BLOB, &berr)) { tt_set_last_error(berr); return nullptr; }
                } else { tt_set_last_error(E_INVALIDARG_); return nullptr; }
            } else {
                const CERT_INFO *ci = nullptr;
                if (!tt_peek_copy(&ci, &eis.rgpRecipients[i], sizeof ci)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                CERT_INFO cis = {};
                if (!ci || !tt_mem_readable(ci, sizeof cis) || !tt_peek_copy(&cis, ci, sizeof cis)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                size_t ka_len = 0;
                if (cis.SubjectPublicKeyInfo.Algorithm.pszObjId &&
                    (!tt_safe_cstrnlen(cis.SubjectPublicKeyInfo.Algorithm.pszObjId, 256, &ka_len) || ka_len >= 256)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                ka.oid = cis.SubjectPublicKeyInfo.Algorithm.pszObjId ? std::string(cis.SubjectPublicKeyInfo.Algorithm.pszObjId, ka_len) : "";
                DWORD berr = 0;
                if (!copy_guest_blob(cis.SubjectPublicKeyInfo.Algorithm.Parameters.pbData, cis.SubjectPublicKeyInfo.Algorithm.Parameters.cbData, ka.par, MAX_CMSG_BLOB, &berr)) {
                    tt_set_last_error(berr); return nullptr;
                }
                pub = cis.SubjectPublicKeyInfo.PublicKey;
                if (!copy_guest_blob(cis.Issuer.pbData, cis.Issuer.cbData, r.issuer, MAX_CMSG_BLOB, &berr) ||
                    !copy_guest_blob(cis.SerialNumber.pbData, cis.SerialNumber.cbData, r.serial, MAX_CMSG_BLOB, &berr)) {
                    tt_set_last_error(berr); return nullptr;
                }
            }
            bytes pub_snap;
            if (pub.cbData) {
                DWORD berr = 0;
                if (!copy_guest_blob(pub.pbData, pub.cbData, pub_snap, MAX_CMSG_BLOB, &berr)) {
                    tt_set_last_error(berr); return nullptr;
                }
                pub.pbData = pub_snap.data();
            }
            /* the recipient's RSA key; the key is encrypted with rsaEncryption unless OAEP is asked for */
            SPKI spki{}; spki.Algorithm.pszObjId = (char *)OID_RSA; spki.PublicKey = pub;
            BYTE nul[2] = { 0x05, 0x00 }; spki.Algorithm.Parameters.cbData = 2; spki.Algorithm.Parameters.pbData = nul;
            EVP_PKEY *k = pkey_from_spki(&spki);
            if (!k || EVP_PKEY_get_base_id(k) != EVP_PKEY_RSA) { if (k) EVP_PKEY_free(k); tt_set_last_error(NTE_BAD_ALGID_); return nullptr; }   /* key agreement keys need CMSG_KEY_AGREE */
            r.alg = ka.oid == OID_RSA_OAEP ? ka : algid_t{ OID_RSA, {} };
            if (ka.oid == OID_RSA_OAEP && r.alg.par.empty()) r.alg.par = { 0x30, 0x00 };   /* RFC 4055: the defaults are an empty SEQUENCE, not NULL */
            bool ok = key_transport(k, r.alg, true, m->ce_key, r.key, &err);
            EVP_PKEY_free(k);
            if (!ok) { tt_set_last_error(err); return nullptr; }
            m->recipients.push_back(std::move(r));
        }
        if (cms) {
            /* each certificate / CRL / attribute value one DER element, as for signed messages */
            auto copy_one = [](const BLOB &b, bytes &dst, DWORD *berr, DWORD bad_err) {
                if (!b.pbData) { *berr = bad_err; return false; }
                if (!copy_guest_blob(b.pbData, b.cbData, dst, MAX_CMSG_BLOB, berr, bad_err)) return false;
                tlv t; DWORD e;
                if (!der_read(dst.data(), dst.size(), t, &e) || t.total != dst.size()) { *berr = bad_err; return false; }
                return true;
            };
            for (DWORD i = 0; i < eis.cCertEncoded; i++) {
                BLOB b = {}; bytes dst; DWORD berr = 0;
                if (!tt_peek_copy(&b, &eis.rgCertEncoded[i], sizeof b) || !copy_one(b, dst, &berr, E_ASN1_BADTAG)) { tt_set_last_error(berr ? berr : E_ASN1_BADTAG); return nullptr; }
                m->certs.push_back(std::move(dst));
            }
            for (DWORD i = 0; i < eis.cCrlEncoded; i++) {
                BLOB b = {}; bytes dst; DWORD berr = 0;
                if (!tt_peek_copy(&b, &eis.rgCrlEncoded[i], sizeof b) || !copy_one(b, dst, &berr, E_ASN1_BADTAG)) { tt_set_last_error(berr ? berr : E_ASN1_BADTAG); return nullptr; }
                m->crls.push_back(std::move(dst));
            }
            for (DWORD i = 0; i < eis.cUnprotectedAttr; i++) {
                ATTR a = {};
                if (!tt_peek_copy(&a, &eis.rgUnprotectedAttr[i], sizeof a)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                size_t alen = 0;
                if (!a.pszObjId || !tt_safe_cstrnlen(a.pszObjId, 256, &alen) || alen >= 256 ||
                    (a.cValue && (!a.rgValue || !arr_ok(a.rgValue, a.cValue, sizeof(BLOB))))) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                attr_t at; at.oid.assign(a.pszObjId, alen);
                if (!oid_ok(at.oid.c_str())) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                for (DWORD j = 0; j < a.cValue; j++) {
                    BLOB vb = {}; bytes dst; DWORD berr = 0;
                    if (!tt_peek_copy(&vb, &a.rgValue[j], sizeof vb) || !copy_one(vb, dst, &berr, E_INVALIDARG_)) { tt_set_last_error(berr ? berr : E_INVALIDARG_); return nullptr; }
                    at.vals.push_back(std::move(dst));
                }
                m->unprotected.push_back(std::move(at));
            }
        }
        if (flags & F_RELEASE) m->release_prov = eis.hCryptProv;
        break;
    }
    }
    msg_t *r = m.release();
    msg_register(r);
    return r;
}

/* ================================================================== CryptMsgUpdate */
namespace tt_cmsg {
bool encode_update(msg_t *m, const BYTE *d, DWORD n, BOOL final)
{
    if (m->st == S_FINAL) return fail(E_MSG_ERROR);
    bool det = m->flags & F_DETACHED;
    switch (m->type) {
    case M_DATA:
        if (m->streamed) return data_stream_update(m, d, n, final);
        if (!final) return fail(det ? E_INVALIDARG_ : E_MSG_ERROR);
        if (!bytes_assign_checked(m->content, d, n)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        m->st = S_FINAL;
        return TRUE;
    case M_HASHED:
        if (m->hash.done) { if (final) m->st = S_FINAL; return fail(E_MSG_ERROR); }   /* CMSG_COMPUTED_HASH_PARAM finished the hash */
        if (!m->streamed && !det && !final) return fail(E_MSG_ERROR);
        if (!m->streamed && !det && !bytes_append_checked(m->content, d, n)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        m->hash.update(d, n);
        m->st = final ? S_FINAL : S_UPDATED;   /* streamed digested messages write nothing (as on Windows) */
        return TRUE;
    case M_SIGNED: {
        if (!m->streamed && !det && !final) return fail(E_MSG_ERROR);
        /* Win11: content of an explicitly named inner type (szOID_RSA_data too) must be one encoded element */
        if (!m->streamed && !det && !m->inner.empty() && !(m->flags & F_CMS_ENCAP)) {
            tlv t; DWORD e = 0;
            if (!der_read(d, n, t, &e) || t.total != n) { m->st = S_FINAL; return fail(E_UNEXPECTED_ENCODING); }
        }
        if (!m->streamed && !det && !bytes_append_checked(m->content, d, n)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (m->streamed && !m->header_out && !stream_header(m)) { m->st = S_FINAL; return FALSE; }
        signed_hash(m, d, n);
        if (m->streamed) { if (!stream_piece(m, d, n)) { m->st = S_FINAL; return FALSE; } }
        if (!final) { m->st = S_UPDATED; return TRUE; }
        m->st = S_FINAL;   /* a failed final update ends the message too */
        for (auto &s : m->signers) if (!sign_signer(m, s)) return FALSE;
        if (m->streamed) return stream_trailer(m);
        return TRUE;
    }
    case M_ENVELOPED:
        if (m->streamed) {
            if (!m->header_out && !stream_header(m)) { m->st = S_FINAL; return FALSE; }
            if (!stream_piece(m, d, n)) { m->st = S_FINAL; return FALSE; }
            if (!final) { m->st = S_UPDATED; return TRUE; }
            m->st = S_FINAL;
            return stream_trailer(m);
        }
        if (!final) return fail(det ? E_INVALIDARG_ : E_MSG_ERROR);
        {
            size_t need = 0;
            if (!tt::checked_add(m->encrypted.size(), (size_t)n + 32u, &need) || !bytes_reserve_checked(m->encrypted, need, true))
                return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        m->st = S_FINAL;
        if (!cipher_run(m->cx, d, n, m->encrypted) || !cipher_end(m->cx, m->encrypted)) return fail(NTE_BAD_DATA__);
        EVP_CIPHER_CTX_free(m->cx); m->cx = nullptr;
        return TRUE;
    }
    return fail(E_INVALIDARG_);
}
/* after the message: the hashes of a decoded signed / digested message over the content */
void decode_finish(msg_t *m)
{
    if (m->type == M_SIGNED || m->type == M_HASHED) content_end(m);
}
/* Reset mutable decoder fields after a failed final update without touching magic, refs, or open options.
 * The type the failed update read stays: Win11 reports it (CMSG_TYPE_PARAM) until another update reads one. */
void reset_decoder_state(msg_t *m)
{
    m->st = S_INIT; m->bad_oid = false;
    m->inner.clear(); m->content.clear(); m->header_out = false;
    m->hash_alg = {};
    if (m->hash.c) { EVP_MD_CTX_free(m->hash.c); m->hash.c = nullptr; }
    m->hash.md = nullptr; m->hash.value.clear(); m->hash.done = false;
    m->digest.clear(); m->version = 0;
    for (auto &s : m->signers) delete s.h;
    m->signers.clear(); m->certs.clear(); m->crls.clear(); m->attr_certs.clear(); m->digest_algs.clear();
    for (auto &d : m->digests) delete d.second;
    m->digests.clear();
    m->encap.clear(); m->modified = false; m->content_tlv = false;
    m->ce_alg = {}; m->recipients.clear(); m->unprotected.clear(); m->cc = {};
    OPENSSL_cleanse(m->ce_key.data(), m->ce_key.size()); m->ce_key.clear(); m->ce_iv.clear();
    if (m->cx) { EVP_CIPHER_CTX_free(m->cx); m->cx = nullptr; }
    m->encrypted.clear();
    OPENSSL_cleanse(m->pending_key.data(), m->pending_key.size()); m->pending_key.clear();
    m->decrypted = m->have_ce = m->have_recipients = false; m->recipient_index = 0;
    m->inner_hdr.clear(); m->inner_hdr_done = true;
    m->raw.clear(); m->in.clear(); m->pos = 0;
    m->abs = m->encap_start = 0; m->had_ci = false;
    m->stack.clear(); m->started = m->done = m->content_seen = m->content_ended = m->has_content = false;
}
bool decode_update(msg_t *m, const BYTE *d, DWORD n, BOOL final)
{
    if (n && !d) return fail(E_INVALIDARG_);
    bool det = m->flags & F_DETACHED;
    if (m->st == S_FINAL) return fail(E_MSG_ERROR);
    if (m->st == S_DATA_FINAL) {   /* detached content, in as many updates as the caller likes */
        bool finished = m->type == M_HASHED ? m->hash.done : false;
        for (auto &h : m->digests) finished |= h.second->done;
        if (finished) return fail(E_MSG_ERROR);   /* verified before the content came: the hashes are final */
        if (m->type == M_SIGNED) for (auto &h : m->digests) h.second->update(d, n);
        else if (m->type == M_HASHED) m->hash.update(d, n);
        else if (m->type == M_ENVELOPED) {
            size_t need = 0;
            if (!m->cx) {
                if (!tt::checked_add(m->encrypted.size(), (size_t)n, &need) || !bytes_reserve_checked(m->encrypted, need, true))
                    return fail(ERROR_NOT_ENOUGH_MEMORY);
            } else if (!m->streamed) {
                if (!tt::checked_add(m->content.size(), (size_t)n + 32u, &need) || !bytes_reserve_checked(m->content, need, true))
                    return fail(ERROR_NOT_ENOUGH_MEMORY);
            }
            if (!content_in(m, d, n)) return FALSE;
        }
        if (final) { m->st = S_FINAL; if (m->type == M_ENVELOPED) return content_end(m); }
        return TRUE;
    }
    if (m->streamed) {
        if (!m->si.pfnStreamOutput) return fail(STATUS_ACCESS_VIOLATION_);
        if (!bytes_append_checked(m->in, d, n)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        m->st = S_UPDATED;
        if (!walk(m, final)) { m->st = S_FINAL; return FALSE; }
        if (final) m->st = det ? S_DATA_FINAL : S_FINAL;
        return TRUE;
    }
    if (!final) return fail(E_MSG_ERROR);
    if (!bytes_assign_checked(m->raw, d, n)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (!walk(m, true)) {
        /* a failed final update leaves the message as it was opened (a later one may succeed) */
        DWORD e = tt_get_last_error();
        reset_decoder_state(m);
        tt_set_last_error(e);
        return FALSE;
    }
    m->st = det ? S_DATA_FINAL : S_FINAL;
    if (!det) decode_finish(m);
    return TRUE;
}
}
WINAPI BOOL tt_cmsg::tt_CryptMsgUpdate(void *h, const BYTE *d, DWORD n, BOOL final)
{
    msg_ref m(msg_get(h));
    if (!m) return fail(E_INVALIDARG_);
    if (n && (!d || !tt_mem_readable(d, n))) return fail(E_INVALIDARG_);
    if (n > MAX_CMSG_BYTES) return fail(ERROR_NOT_ENOUGH_MEMORY);
    tt::guest_array<BYTE, 4096> snap(n);
    if (n && !snap.p) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (n && !snap.read(d, n)) return fail(E_INVALIDARG_);
    const BYTE *src = n ? snap.p : snap.fixed;
    tt::UnwindLock l(m->lock);
    if (m->updating) return fail(E_MSG_ERROR);   /* from pfnStreamOutput */
    tt_unwind_entry left(m.get(), [](void *p) { ((msg_t *)p)->updating = false; });
    m->updating = true; m->raised = false;
    BOOL ok = m->encode ? encode_update(m.get(), src, n, final) : decode_update(m.get(), src, n, final);
    m->updating = false;
    if (m->raised && !final && m->st == S_FINAL) m->st = S_UPDATED;   /* an exception does not end the message */
    return ok;
}

/* ================================================================== CryptMsgOpenToDecode */
WINAPI void *tt_cmsg::tt_CryptMsgOpenToDecode(DWORD enc, DWORD flags, DWORD type, ULONG_PTR prov, void *recipient, void *stream)
{
    (void)recipient;
    if ((enc & 0xFFFF0000) != 0x10000) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
    STREAM_INFO_ si = {};
    if (stream && (!tt_mem_readable(stream, sizeof(STREAM_INFO_)) || !tt_peek_copy(&si, stream, sizeof(STREAM_INFO_)))) {
        tt_set_last_error(E_INVALIDARG_);
        return nullptr;
    }
    msg_t *m = new (std::nothrow) msg_t;
    if (!m) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    m->flags = flags; m->type = m->open_type = type;
    if (stream) { m->streamed = true; m->si = si; }
    if (flags & F_RELEASE) m->release_prov = prov;
    msg_register(m);
    return m;
}
WINAPI void *tt_cmsg::tt_CryptMsgDuplicate(void *h)
{
    return msg_dup(h);
}
WINAPI BOOL tt_cmsg::tt_CryptMsgClose(void *h)
{
    msg_close_handle(h);
    return TRUE;
}

TT_EXPORTS("crypt32", crypt32_cmsg_encode, TT_X(CryptMsgOpenToEncode), TT_X(CryptMsgOpenToDecode), TT_X(CryptMsgUpdate), TT_X(CryptMsgClose),
    TT_X(CryptMsgDuplicate))
