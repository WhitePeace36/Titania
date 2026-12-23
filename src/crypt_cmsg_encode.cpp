/* crypt_cmsg_encode.cpp: encoding, CryptMsgOpenToEncode, CryptMsgUpdate, CryptMsgOpenToDecode (split from crypt_cmsg.cpp) */
#include "crypt_cmsg_internal.h"
#include <new>

namespace tt_cmsg {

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
    if (indef && !emit(m, len_hdr(0x04, n))) return false;   /* every piece is its own OCTET STRING */
    if (!final) { m->st = S_UPDATED; return emit(m, d, n, false); }
    m->st = S_FINAL;
    if (indef) { static const BYTE trailer[6] = { 0 }; return emit(m, d, n, false) && emit(m, trailer, 6, true); }
    return emit(m, d, n, true);
}
/* a signer of CMSG_SIGNER_ENCODE_INFO, checked as Windows checks it (the order of the errors included) */
bool make_signer(const SIGNER_ENCODE_INFO_ &e, signer_t &s, DWORD *err)
{
    bool cms = e.cbSize == sizeof e;
    if (e.cbSize != SIGNER_V1_SIZE && !cms) { *err = E_INVALIDARG_; return false; }
    DWORD idc = cms ? e.SignerId.dwIdChoice : 0;
    if (idc == 0) {
        if (!e.pCertInfo || !e.pCertInfo->SerialNumber.cbData || !e.pCertInfo->Issuer.cbData) { *err = E_INVALIDARG_; return false; }
        s.issuer.assign(e.pCertInfo->Issuer.pbData, e.pCertInfo->Issuer.pbData + e.pCertInfo->Issuer.cbData);
        s.serial.assign(e.pCertInfo->SerialNumber.pbData, e.pCertInfo->SerialNumber.pbData + e.pCertInfo->SerialNumber.cbData);
    } else if (idc == 1) {
        const BLOB &is = e.SignerId.IssuerSerialNumber.Issuer, &sn = e.SignerId.IssuerSerialNumber.SerialNumber;
        if (!is.cbData || !sn.cbData) { *err = E_INVALIDARG_; return false; }
        s.issuer.assign(is.pbData, is.pbData + is.cbData); s.serial.assign(sn.pbData, sn.pbData + sn.cbData);
    } else if (idc == 2) {
        if (!e.SignerId.KeyId.cbData) { *err = E_INVALIDARG_; return false; }
        s.id_choice = 2; s.version = 3; s.keyid.assign(e.SignerId.KeyId.pbData, e.SignerId.KeyId.pbData + e.SignerId.KeyId.cbData);
    } else { *err = E_INVALIDARG_; return false; }
    if (!e.hCryptProv) { *err = E_INVALIDARG_; return false; }
    const char *ho = e.HashAlgorithm.pszObjId;
    const EVP_MD *md = ho && algid_from_oid(ho) ? hash_md(ho) : nullptr;
    if (!md) { *err = E_UNKNOWN_ALGO; return false; }
    if (!capi_is_prov(e.hCryptProv) && !ncrypt_is_key(e.hCryptProv)) { *err = ERROR_INVALID_PARAMETER; return false; }
    if ((e.cAuthAttr && !e.rgAuthAttr) || (e.cUnauthAttr && !e.rgUnauthAttr)) { *err = E_INVALIDARG_; return false; }
    s.hash.oid = ho; s.hash.par.assign(e.HashAlgorithm.Parameters.pbData, e.HashAlgorithm.Parameters.pbData + e.HashAlgorithm.Parameters.cbData);
    const ALGID *ea = cms && e.HashEncryptionAlgorithm.pszObjId ? &e.HashEncryptionAlgorithm : e.pCertInfo ? &e.pCertInfo->SubjectPublicKeyInfo.Algorithm : nullptr;
    if (ea && ea->pszObjId) { s.enc.oid = ea->pszObjId; s.enc.par.assign(ea->Parameters.pbData, ea->Parameters.pbData + ea->Parameters.cbData); }
    auto copy_attrs = [](DWORD n, const ATTR *a, std::vector<attr_t> &to) {
        for (DWORD k = 0; k < n; k++) {
            if (!a[k].pszObjId || (a[k].cValue && !a[k].rgValue)) return false;
            attr_t at; at.oid = a[k].pszObjId;
            if (!oid_ok(a[k].pszObjId)) return false;
            for (DWORD j = 0; j < a[k].cValue; j++) {
                const BLOB &v = a[k].rgValue[j];
                tlv t; DWORD err;
                if (!v.pbData || !der_read(v.pbData, v.cbData, t, &err) || t.total != v.cbData) return false;   /* each value must be one DER element */
                at.vals.emplace_back(v.pbData, v.pbData + v.cbData);
            }
            to.push_back(std::move(at));
        }
        return true;
    };
    if (!copy_attrs(e.cAuthAttr, e.rgAuthAttr, s.auth) || !copy_attrs(e.cUnauthAttr, e.rgUnauthAttr, s.unauth)) { *err = E_INVALIDARG_; return false; }
    s.prov = e.hCryptProv; s.spec = e.dwKeySpec;
    s.h = new hasher;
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
    std::unique_ptr<msg_t> m(new msg_t);
    m->encode = true; m->flags = flags; m->type = type; m->length_only = length_only;
    if (stream) {
        if (!tt_mem_readable(stream, sizeof(STREAM_INFO_))) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        m->streamed = true; m->si = *(const STREAM_INFO_ *)stream;
    }
    if (inner && type != M_DATA) {
        if (!oid_ok(inner)) { tt_set_last_error(0x80091003 /* CRYPT_E_OID_FORMAT */); return nullptr; }
        m->inner = inner;
    }
    switch (type) {
    case M_DATA:
        if (info) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        break;
    case M_HASHED: {
        const HASHED_ENCODE_INFO_ *hi = (const HASHED_ENCODE_INFO_ *)info;
        if (!hi || !tt_mem_readable(hi, sizeof *hi) || hi->cbSize != sizeof *hi) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        const char *oid = hi->HashAlgorithm.pszObjId;
        const EVP_MD *md = (oid && tt_safe_cstrnlen(oid, 256, nullptr)) ? hash_md(oid) : nullptr;
        if (!md || !algid_from_oid(oid)) { tt_set_last_error(E_UNKNOWN_ALGO); return nullptr; }
        m->hash_alg.oid = oid;
        if (hi->HashAlgorithm.Parameters.cbData) {
            if (!hi->HashAlgorithm.Parameters.pbData ||
                !tt_mem_readable(hi->HashAlgorithm.Parameters.pbData, hi->HashAlgorithm.Parameters.cbData)) {
                tt_set_last_error(E_INVALIDARG_);
                return nullptr;
            }
            m->hash_alg.par.assign(hi->HashAlgorithm.Parameters.pbData, hi->HashAlgorithm.Parameters.pbData + hi->HashAlgorithm.Parameters.cbData);
        }
        if (!m->hash.init(md)) { tt_set_last_error(NTE_BAD_ALGID_); return nullptr; }
        if (flags & F_RELEASE) m->release_prov = hi->hCryptProv;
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
            BLOB b = {}; memcpy(&b, &sis.rgCertEncoded[i], sizeof b);
            tlv t; DWORD err;
            if (!b.pbData || (b.cbData && !tt_mem_readable(b.pbData, b.cbData)) || !der_read(b.pbData, b.cbData, t, &err) || t.tag != 0x30) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
            m->certs.emplace_back(t.start, t.start + t.total);   /* the element, without trailing bytes */
        }
        for (DWORD i = 0; i < sis.cCrlEncoded; i++) {
            BLOB b = {}; memcpy(&b, &sis.rgCrlEncoded[i], sizeof b);
            tlv t; DWORD err;
            if (!b.pbData || (b.cbData && !tt_mem_readable(b.pbData, b.cbData)) || !der_read(b.pbData, b.cbData, t, &err) || t.tag != 0x30) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
            m->crls.emplace_back(t.start, t.start + t.total);
        }
        if (sis.cbSize == sizeof sis)   /* attribute certificates: [1] IMPLICIT in the certificates SET */
            for (DWORD i = 0; i < sis.cAttrCertEncoded; i++) {
                BLOB b = {}; memcpy(&b, &sis.rgAttrCertEncoded[i], sizeof b);
                if (!b.pbData || b.cbData < 2 || !tt_mem_readable(b.pbData, b.cbData)) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
                bytes c(b.pbData, b.pbData + b.cbData); c[0] = 0xA1;
                m->certs.push_back(c);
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
        if (eis.ContentEncryptionAlgorithm.pszObjId && !tt_safe_cstrnlen(eis.ContentEncryptionAlgorithm.pszObjId, 256, nullptr)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        algid_t ca; ca.oid = eis.ContentEncryptionAlgorithm.pszObjId ? eis.ContentEncryptionAlgorithm.pszObjId : "";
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
            if (!eis.ContentEncryptionAlgorithm.Parameters.pbData ||
                !tt_mem_readable(eis.ContentEncryptionAlgorithm.Parameters.pbData, eis.ContentEncryptionAlgorithm.Parameters.cbData)) {
                tt_set_last_error(E_INVALIDARG_); return nullptr;
            }
            m->ce_alg.par.assign(eis.ContentEncryptionAlgorithm.Parameters.pbData, eis.ContentEncryptionAlgorithm.Parameters.pbData + eis.ContentEncryptionAlgorithm.Parameters.cbData);
        }
        m->cx = cipher_start(m->cc, m->ce_key, m->ce_iv, true, &err);
        if (!m->cx) { tt_set_last_error(err); return nullptr; }
        for (DWORD i = 0; i < eis.cRecipients; i++) {
            recipient_t r; algid_t ka; BITBLOB pub;
            if (cms_rec) {
                RECIPIENT_ENCODE_INFO_ re = {};
                memcpy(&re, &eis.rgCmsRecipients[i], sizeof re);
                if (re.dwRecipientChoice != 1 /* CMSG_KEY_TRANS_RECIPIENT */) { tt_set_last_error(E_INVALIDARG_); return nullptr; }   /* key agreement / mail list: not supported */
                const KEY_TRANS_ENCODE_INFO_ *kt = (const KEY_TRANS_ENCODE_INFO_ *)re.pRecipient;
                if (!kt || !tt_mem_readable(kt, sizeof *kt)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                KEY_TRANS_ENCODE_INFO_ kts = {};
                memcpy(&kts, kt, sizeof kts);
                if (kts.cbSize < sizeof kts || !kts.KeyEncryptionAlgorithm.pszObjId ||
                    !tt_safe_cstrnlen(kts.KeyEncryptionAlgorithm.pszObjId, 256, nullptr)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                ka.oid = kts.KeyEncryptionAlgorithm.pszObjId;
                if (kts.KeyEncryptionAlgorithm.Parameters.cbData) {
                    if (!kts.KeyEncryptionAlgorithm.Parameters.pbData ||
                        !tt_mem_readable(kts.KeyEncryptionAlgorithm.Parameters.pbData, kts.KeyEncryptionAlgorithm.Parameters.cbData)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                    ka.par.assign(kts.KeyEncryptionAlgorithm.Parameters.pbData, kts.KeyEncryptionAlgorithm.Parameters.pbData + kts.KeyEncryptionAlgorithm.Parameters.cbData);
                }
                pub = kts.RecipientPublicKey;
                if (kts.RecipientId.dwIdChoice == 1) {
                    const BLOB &is = kts.RecipientId.IssuerSerialNumber.Issuer, &sn = kts.RecipientId.IssuerSerialNumber.SerialNumber;
                    if (!is.cbData || !is.pbData || !sn.cbData || !sn.pbData ||
                        !tt_mem_readable(is.pbData, is.cbData) || !tt_mem_readable(sn.pbData, sn.cbData)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                    r.issuer.assign(is.pbData, is.pbData + is.cbData); r.serial.assign(sn.pbData, sn.pbData + sn.cbData);
                } else if (kts.RecipientId.dwIdChoice == 2) {
                    if (!kts.RecipientId.KeyId.cbData || !kts.RecipientId.KeyId.pbData ||
                        !tt_mem_readable(kts.RecipientId.KeyId.pbData, kts.RecipientId.KeyId.cbData)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                    r.id_choice = 2; r.version = 2; r.keyid.assign(kts.RecipientId.KeyId.pbData, kts.RecipientId.KeyId.pbData + kts.RecipientId.KeyId.cbData);
                } else { tt_set_last_error(E_INVALIDARG_); return nullptr; }
            } else {
                const CERT_INFO *ci = eis.rgpRecipients[i];
                if (!ci || !tt_mem_readable(ci, sizeof *ci)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                CERT_INFO cis = {};
                memcpy(&cis, ci, sizeof cis);
                if (cis.SubjectPublicKeyInfo.Algorithm.pszObjId &&
                    !tt_safe_cstrnlen(cis.SubjectPublicKeyInfo.Algorithm.pszObjId, 256, nullptr)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                ka.oid = cis.SubjectPublicKeyInfo.Algorithm.pszObjId ? cis.SubjectPublicKeyInfo.Algorithm.pszObjId : "";
                if (cis.SubjectPublicKeyInfo.Algorithm.Parameters.cbData) {
                    if (!cis.SubjectPublicKeyInfo.Algorithm.Parameters.pbData ||
                        !tt_mem_readable(cis.SubjectPublicKeyInfo.Algorithm.Parameters.pbData, cis.SubjectPublicKeyInfo.Algorithm.Parameters.cbData)) {
                        tt_set_last_error(E_INVALIDARG_); return nullptr;
                    }
                    ka.par.assign(cis.SubjectPublicKeyInfo.Algorithm.Parameters.pbData,
                                  cis.SubjectPublicKeyInfo.Algorithm.Parameters.pbData + cis.SubjectPublicKeyInfo.Algorithm.Parameters.cbData);
                }
                pub = cis.SubjectPublicKeyInfo.PublicKey;
                if (cis.Issuer.cbData) {
                    if (!cis.Issuer.pbData || !tt_mem_readable(cis.Issuer.pbData, cis.Issuer.cbData)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                    r.issuer.assign(cis.Issuer.pbData, cis.Issuer.pbData + cis.Issuer.cbData);
                }
                if (cis.SerialNumber.cbData) {
                    if (!cis.SerialNumber.pbData || !tt_mem_readable(cis.SerialNumber.pbData, cis.SerialNumber.cbData)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                    r.serial.assign(cis.SerialNumber.pbData, cis.SerialNumber.pbData + cis.SerialNumber.cbData);
                }
            }
            if (pub.cbData && (!pub.pbData || !tt_mem_readable(pub.pbData, pub.cbData))) {
                tt_set_last_error(E_INVALIDARG_); return nullptr;
            }
            bytes pub_snap;
            if (pub.cbData) {
                pub_snap.assign(pub.pbData, pub.pbData + pub.cbData);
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
            auto one = [](const BLOB &b) { tlv t; DWORD e; return b.pbData && (!b.cbData || tt_mem_readable(b.pbData, b.cbData)) && der_read(b.pbData, b.cbData, t, &e) && t.total == b.cbData; };
            for (DWORD i = 0; i < eis.cCertEncoded; i++) {
                BLOB b = {}; memcpy(&b, &eis.rgCertEncoded[i], sizeof b);
                if (!one(b)) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
                m->certs.emplace_back(b.pbData, b.pbData + b.cbData);
            }
            for (DWORD i = 0; i < eis.cCrlEncoded; i++) {
                BLOB b = {}; memcpy(&b, &eis.rgCrlEncoded[i], sizeof b);
                if (!one(b)) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
                m->crls.emplace_back(b.pbData, b.pbData + b.cbData);
            }
            for (DWORD i = 0; i < eis.cUnprotectedAttr; i++) {
                ATTR a = {}; memcpy(&a, &eis.rgUnprotectedAttr[i], sizeof a);
                if (!a.pszObjId || !tt_safe_cstrnlen(a.pszObjId, 256, nullptr) || !oid_ok(a.pszObjId) ||
                    (a.cValue && (!a.rgValue || !arr_ok(a.rgValue, a.cValue, sizeof(BLOB))))) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                attr_t at; at.oid = a.pszObjId;
                for (DWORD j = 0; j < a.cValue; j++) {
                    BLOB vb = {}; memcpy(&vb, &a.rgValue[j], sizeof vb);
                    if (!one(vb)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                    at.vals.emplace_back(vb.pbData, vb.pbData + vb.cbData);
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
        m->st = S_FINAL;
        m->content.assign(d, d + n);
        return TRUE;
    case M_HASHED:
        if (m->hash.done) { if (final) m->st = S_FINAL; return fail(E_MSG_ERROR); }   /* CMSG_COMPUTED_HASH_PARAM finished the hash */
        if (!m->streamed && !det && !final) return fail(E_MSG_ERROR);
        m->hash.update(d, n);
        if (!m->streamed && !det) m->content.insert(m->content.end(), d, d + n);
        m->st = final ? S_FINAL : S_UPDATED;   /* streamed digested messages write nothing (as on Windows) */
        return TRUE;
    case M_SIGNED: {
        if (!m->streamed && !det && !final) return fail(E_MSG_ERROR);
        /* Win11: content of an explicitly named inner type (szOID_RSA_data too) must be one encoded element */
        if (!m->streamed && !det && !m->inner.empty() && !(m->flags & F_CMS_ENCAP)) {
            tlv t; DWORD e = 0;
            if (!der_read(d, n, t, &e) || t.total != n) { m->st = S_FINAL; return fail(E_UNEXPECTED_ENCODING); }
        }
        if (m->streamed && !m->header_out && !stream_header(m)) { m->st = S_FINAL; return FALSE; }
        signed_hash(m, d, n);
        if (m->streamed) { if (!stream_piece(m, d, n)) { m->st = S_FINAL; return FALSE; } }
        else if (!det) m->content.insert(m->content.end(), d, d + n);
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
        else if (m->type == M_ENVELOPED) { if (!content_in(m, d, n)) return FALSE; }
        if (final) { m->st = S_FINAL; if (m->type == M_ENVELOPED) return content_end(m); }
        return TRUE;
    }
    if (m->streamed) {
        if (!m->si.pfnStreamOutput) return fail(STATUS_ACCESS_VIOLATION_);
        if (m->walking) return fail(E_MSG_ERROR);   /* from the stream callback: it would move the input being walked */
        m->in.insert(m->in.end(), d, d + n);
        m->st = S_UPDATED;
        tt_unwind_entry left(m, [](void *p) { ((msg_t *)p)->walking = false; });
        m->walking = true;
        bool ok = walk(m, final);
        m->walking = false;
        if (!ok) { m->st = S_FINAL; return FALSE; }
        if (final) m->st = det ? S_DATA_FINAL : S_FINAL;
        return TRUE;
    }
    if (!final) return fail(E_MSG_ERROR);
    m->raw.assign(d, d + n);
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
    tt::UnwindLock l(m->lock);
    return m->encode ? encode_update(m.get(), d, n, final) : decode_update(m.get(), d, n, final);
}

/* ================================================================== CryptMsgOpenToDecode */
WINAPI void *tt_cmsg::tt_CryptMsgOpenToDecode(DWORD enc, DWORD flags, DWORD type, ULONG_PTR prov, void *recipient, void *stream)
{
    (void)recipient;
    if ((enc & 0xFFFF0000) != 0x10000) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
    if (stream && !tt_mem_readable(stream, sizeof(STREAM_INFO_))) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
    msg_t *m = new (std::nothrow) msg_t;
    if (!m) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    m->flags = flags; m->type = m->open_type = type;
    if (stream) { m->streamed = true; m->si = *(const STREAM_INFO_ *)stream; }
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

#if TT_64
/* the export: an exception from pfnStreamOutput goes on into the program's frame that called (TT_SEH_PASS_API, WINAPI) */
extern "C" WINAPI BOOL tt_CryptMsgUpdate_pass_body(void *h, const BYTE *d, DWORD n, BOOL final);
extern "C" WINAPI BOOL tt_CryptMsgUpdate_pass(void *h, const BYTE *d, DWORD n, BOOL final);
extern "C" WINAPI BOOL tt_CryptMsgUpdate_pass_body(void *h, const BYTE *d, DWORD n, BOOL final) { return tt_CryptMsgUpdate(h, d, n, final); }
#else
constexpr auto tt_CryptMsgUpdate_pass = tt_CryptMsgUpdate;
#endif
TT_EXPORTS("crypt32", crypt32_cmsg_encode, TT_X(CryptMsgOpenToEncode), TT_X(CryptMsgOpenToDecode), { "CryptMsgUpdate", (void *)tt_CryptMsgUpdate_pass }, TT_X(CryptMsgClose),
    TT_X(CryptMsgDuplicate))
