/* crypt_cmsg_param.cpp: CryptMsgGetParam, CryptMsgControl, signers, lengths, CTLs and the exports (split from crypt_cmsg.cpp) */
#include "crypt_cmsg_internal.h"
#include "util/guest_copy.h"
#include "util/read_once.h"

/* ================================================================== CryptMsgGetParam */
namespace tt_cmsg {
constexpr DWORD P_TYPE = 1, P_CONTENT = 2, P_BARE = 3, P_INNER = 4, P_SIGNER_COUNT = 5, P_SIGNER_INFO = 6, P_SIGNER_CERT_INFO = 7,
                P_SIGNER_HASH_ALG = 8, P_SIGNER_AUTH = 9, P_SIGNER_UNAUTH = 10, P_CERT_COUNT = 11, P_CERT = 12, P_CRL_COUNT = 13, P_CRL = 14,
                P_ENVELOPE_ALG = 15, P_RECIPIENT_COUNT = 17, P_RECIPIENT_INDEX = 18, P_RECIPIENT_INFO = 19, P_HASH_ALG = 20, P_HASH_DATA = 21,
                P_COMPUTED_HASH = 22, P_ENCRYPTED_DIGEST = 27, P_ENCODED_SIGNER = 28, P_ENCODED_MESSAGE = 29, P_VERSION = 30,
                P_ATTR_CERT_COUNT = 31, P_ATTR_CERT = 32, P_CMS_RECIPIENT_COUNT = 33, P_CMS_RECIPIENT_INDEX = 34, P_CMS_RECIPIENT_EKI = 35,
                P_CMS_RECIPIENT_INFO = 36, P_UNPROTECTED_ATTR = 37, P_SIGNER_CERT_ID = 38, P_CMS_SIGNER_INFO = 39;
BOOL dword_out(DWORD v, void *buf, DWORD *len) { return put_bytes(&v, 4, buf, len); }
typedef BOOL (WINAPI *decode_t)(DWORD, const char *, const BYTE *, DWORD, DWORD, void *, void *, DWORD *);
/* a structure by decoding its DER into the caller's buffer (the (pv, pcb) protocol of CryptDecodeObjectEx) */
BOOL decode_out(const char *type, const bytes &der, void *buf, DWORD *len)
{
    if (!len) return fail(ERROR_INVALID_PARAMETER);
    return api<decode_t>("crypt32", "CryptDecodeObjectEx")(0x10001, type, der.data(), (DWORD)der.size(), 0, nullptr, buf, len);
}
/* CMSG_SIGNER_INFO: a key identifier shows as an issuer name of szOID_KEYID_RDN and serial number 0 */
bytes signer_v1_der(const signer_t &s)
{
    if (s.id_choice == 1) return signer_der(s);
    signer_t c = s; c.id_choice = 1; c.issuer = keyid_name(s.keyid); c.serial = { 0 };
    return signer_der(c);
}
BOOL cert_id_out(DWORD choice, const bytes &issuer, const bytes &serial, const bytes &keyid, void *buf, DWORD *len)
{
    return fill_out(buf, len, [&](packer &p) {
        CERT_ID *id = p.alloc<CERT_ID>();
        if (id) id->dwIdChoice = choice;
        if (choice == 1) { p.blob(id ? &id->IssuerSerialNumber.Issuer : nullptr, issuer.data(), issuer.size()); p.blob(id ? &id->IssuerSerialNumber.SerialNumber : nullptr, serial.data(), serial.size()); }
        else p.blob(id ? &id->KeyId : nullptr, keyid.data(), keyid.size());
        return p.pos;
    });
}
/* CERT_INFO with the issuer and serial number (signer / recipient); key identifiers as above */
BOOL cert_info_out(DWORD choice, const bytes &issuer, const bytes &serial, const bytes &keyid, void *buf, DWORD *len)
{
    bytes is = choice == 1 ? issuer : keyid_name(keyid), sn = choice == 1 ? serial : bytes{ 0 };
    return fill_out(buf, len, [&](packer &p) {
        CERT_INFO *ci = p.alloc<CERT_INFO>();
        p.blob(ci ? &ci->SerialNumber : nullptr, sn.data(), sn.size());
        p.blob(ci ? &ci->Issuer : nullptr, is.data(), is.size());
        return p.pos;
    });
}
BOOL algid_out(const algid_t &a, bool omit_null, void *buf, DWORD *len)
{
    bool nul = omit_null && a.par.size() == 2 && a.par[0] == 0x05 && !a.par[1];
    return fill_out(buf, len, [&](packer &p) {
        ALGID *al = p.alloc<ALGID>();
        char *o = p.str(a.oid);
        if (al) al->pszObjId = o;
        if (!nul) p.blob(al ? &al->Parameters : nullptr, a.par.data(), a.par.size());
        return p.pos;
    });
}
/* CRYPT_ATTRIBUTES; raw: the attributes as received ([0] / [1] element), in their order */
BOOL attrs_out(const std::vector<attr_t> &a, void *buf, DWORD *len, const bytes &raw = bytes())
{
    if (a.empty()) return fail(E_ATTRIBUTES_MISSING);
    if (raw.empty()) return decode_out(x509_type(48 /* PKCS_ATTRIBUTES */), attrs_der(a, 0x31), buf, len);
    bytes b = raw; b[0] = 0x31;
    DWORD probe = 0;
    if (!decode_out(x509_type(48), b, nullptr, &probe)) return decode_out(x509_type(48), attrs_der(a, 0x31), buf, len);   /* BER the decoder refuses */
    return decode_out(x509_type(48), b, buf, len);
}
/* a GeneralizedTime (DER as it came) as a FILETIME; zero when absent or bad */
FT gtime_ft(const bytes &der)
{
    FT ft{};
    if (der.empty()) return ft;
    DWORD l = sizeof ft;
    if (!api<decode_t>("crypt32", "CryptDecodeObjectEx")(0x10001, x509_type(30 /* X509_CHOICE_OF_TIME */), der.data(), (DWORD)der.size(), 0, nullptr, &ft, &l)) ft = FT{};
    return ft;
}
void cert_id_pack(packer &p, CERT_ID *id, DWORD choice, const bytes &issuer, const bytes &serial, const bytes &keyid)
{
    if (id) id->dwIdChoice = choice;
    if (choice == 1) { p.blob(id ? &id->IssuerSerialNumber.Issuer : nullptr, issuer.data(), issuer.size()); p.blob(id ? &id->IssuerSerialNumber.SerialNumber : nullptr, serial.data(), serial.size()); }
    else p.blob(id ? &id->KeyId : nullptr, keyid.data(), keyid.size());
}
void algid_pack(packer &p, ALGID *a, const algid_t &al)
{
    char *o = p.str(al.oid);
    if (a) a->pszObjId = o;
    p.blob(a ? &a->Parameters : nullptr, al.par.data(), al.par.size());
}
/* CMSG_CMS_RECIPIENT_INFO: key transport, key agreement or mail list (KEK) */
BOOL recipient_out(const recipient_t &r, void *buf, DWORD *len)
{
    if (r.choice > RC_MAIL_LIST) return fail(E_UNKNOWN_ALGO);   /* password / other recipients: no Windows structure */
    return fill_out(buf, len, [&](packer &p) {
        CMS_RECIPIENT_INFO_ *ri = p.alloc<CMS_RECIPIENT_INFO_>();
        if (ri) ri->dwRecipientChoice = r.choice;
        if (r.choice == RC_KEY_TRANS) {
            KEY_TRANS_RECIPIENT_INFO_ *kt = p.alloc<KEY_TRANS_RECIPIENT_INFO_>();
            if (ri) ri->pKeyTrans = kt;
            if (kt) kt->dwVersion = r.version;
            cert_id_pack(p, kt ? &kt->RecipientId : nullptr, r.id_choice, r.issuer, r.serial, r.keyid);
            algid_pack(p, kt ? &kt->KeyEncryptionAlgorithm : nullptr, r.alg);
            p.blob(kt ? &kt->EncryptedKey : nullptr, r.key.data(), r.key.size());
        } else if (r.choice == RC_MAIL_LIST) {
            MAIL_LIST_RECIPIENT_INFO_ *ml = p.alloc<MAIL_LIST_RECIPIENT_INFO_>();
            if (ri) ri->pKeyTrans = (KEY_TRANS_RECIPIENT_INFO_ *)ml;
            if (ml) { ml->dwVersion = r.version; ml->Date = gtime_ft(r.date); }
            p.blob(ml ? &ml->KeyId : nullptr, r.keyid.data(), r.keyid.size());
            algid_pack(p, ml ? &ml->KeyEncryptionAlgorithm : nullptr, r.alg);
            p.blob(ml ? &ml->EncryptedKey : nullptr, r.key.data(), r.key.size());
        } else {
            KEY_AGREE_RECIPIENT_INFO_ *ka = p.alloc<KEY_AGREE_RECIPIENT_INFO_>();
            if (ri) ri->pKeyTrans = (KEY_TRANS_RECIPIENT_INFO_ *)ka;
            if (ka) { ka->dwVersion = r.version; ka->dwOriginatorChoice = r.orig_choice; ka->cRecipientEncryptedKeys = (DWORD)r.reks.size(); }
            if (r.orig_choice == 1) cert_id_pack(p, ka ? &ka->OriginatorCertId : nullptr, r.orig_id, r.orig_issuer, r.orig_serial, r.orig_keyid);
            else {
                algid_pack(p, ka ? &ka->OriginatorPublicKeyInfo.Algorithm : nullptr, r.orig_alg);
                BYTE *pk = p.bytes(r.orig_pub.data(), r.orig_pub.size());
                if (ka) { ka->OriginatorPublicKeyInfo.PublicKey.cbData = (DWORD)r.orig_pub.size(); ka->OriginatorPublicKeyInfo.PublicKey.pbData = pk; }
            }
            p.blob(ka ? &ka->UserKeyingMaterial : nullptr, r.ukm.data(), r.ukm.size());
            algid_pack(p, ka ? &ka->KeyEncryptionAlgorithm : nullptr, r.alg);
            RECIPIENT_ENCRYPTED_KEY_INFO_ **arr = p.alloc<RECIPIENT_ENCRYPTED_KEY_INFO_ *>(r.reks.size());
            if (ka) ka->rgpRecipientEncryptedKeys = arr;
            for (size_t i = 0; i < r.reks.size(); i++) {
                const rek_t &k = r.reks[i];
                RECIPIENT_ENCRYPTED_KEY_INFO_ *e = p.alloc<RECIPIENT_ENCRYPTED_KEY_INFO_>();
                if (arr) arr[i] = e;
                if (e) e->Date = gtime_ft(k.date);
                cert_id_pack(p, e ? &e->RecipientId : nullptr, k.id_choice, k.issuer, k.serial, k.keyid);
                p.blob(e ? &e->EncryptedKey : nullptr, k.key.data(), k.key.size());
            }
        }
        return p.pos;
    });
}
/* the PKCS #7 recipient parameters and CMSG_CTRL_DECRYPT count key transport recipients only:
 * the message index of the i-th of them, -1 when there is none */
int key_trans_at(const msg_t *m, DWORD i)
{
    for (size_t k = 0; k < m->recipients.size(); k++) if (m->recipients[k].choice == RC_KEY_TRANS && !i--) return (int)k;
    return -1;
}
DWORD key_trans_count(const msg_t *m, size_t below = SIZE_MAX)
{
    DWORD c = 0;
    for (size_t k = 0; k < m->recipients.size() && k < below; k++) if (m->recipients[k].choice == RC_KEY_TRANS) c++;
    return c;
}
const bytes *signer_digest(msg_t *m, DWORD i)
{
    if (i >= m->signers.size()) return nullptr;
    const std::string &oid = m->signers[i].hash.oid;
    auto it = m->digests.find(oid);
    if (it != m->digests.end()) return &it->second->final();
    /* a hash the digestAlgorithms set did not name: over the content, when the message holds it */
    const EVP_MD *md = hash_md(oid);
    if (!md || m->streamed || (m->flags & F_DETACHED)) return nullptr;
    hasher *h = new (std::nothrow) hasher;
    if (!h || !h->init(md)) { delete h; return nullptr; }
    if (!m->content_tlv) h->update(m->content.data(), m->content.size());
    else { tlv t; DWORD e; if (der_read(m->content.data(), m->content.size(), t, &e)) h->update(t.v, t.len); }
    m->digests[oid] = h;
    return &h->final();
}

BOOL encode_get_param(msg_t *m, DWORD type, DWORD index, void *buf, DWORD *len)
{
    switch (m->type) {
    case M_DATA:
        if (type != P_CONTENT && type != P_BARE) break;
        if (m->streamed) return fail(E_INVALIDARG_);
        { bytes b = data_bare(m); if (type == P_BARE) return put_bytes(b.data(), b.size(), buf, len); bytes c = content_info(OID_DATA, b); return put_bytes(c.data(), c.size(), buf, len); }
    case M_HASHED:
        if (type == P_CONTENT || type == P_BARE) {
            if (m->streamed) return fail(E_INVALIDARG_);
            bytes b = hashed_bare(m);
            if (type == P_BARE) return put_bytes(b.data(), b.size(), buf, len);
            bytes c = content_info(OID_DIGESTED, b); return put_bytes(c.data(), c.size(), buf, len);
        }
        if (type == P_COMPUTED_HASH) { const bytes &h = m->hash.final(); return put_bytes(h.data(), h.size(), buf, len); }
        if (type == P_VERSION) { if (m->st != S_FINAL) return fail(E_MSG_ERROR); return dword_out(0, buf, len); }
        break;
    case M_SIGNED:
        if (type == P_CONTENT || type == P_BARE) {
            if (m->streamed) return fail(E_INVALIDARG_);
            bytes b = signed_bare(m, false);
            if (type == P_BARE) return put_bytes(b.data(), b.size(), buf, len);
            bytes c = content_info(OID_SIGNED, b); return put_bytes(c.data(), c.size(), buf, len);
        }
        if (type == P_COMPUTED_HASH) {
            if (index >= m->signers.size()) return fail(E_INVALID_INDEX);
            hasher &h = *m->signers[index].h;
            if (h.done) return put_bytes(h.value.data(), h.value.size(), buf, len);
            if (!h.c) return fail(NTE_BAD_ALGID_);
            /* the hash so far, without finishing it */
            EVP_MD_CTX *c = EVP_MD_CTX_new();
            BYTE v[EVP_MAX_MD_SIZE]; unsigned l = 0;
            bool ok = c && EVP_MD_CTX_copy_ex(c, h.c) == 1 && EVP_DigestFinal_ex(c, v, &l) == 1;
            EVP_MD_CTX_free(c);
            if (!ok) { ERR_clear_error(); return fail(ERROR_NOT_ENOUGH_MEMORY); }
            return put_bytes(v, l, buf, len);
        }
        if (type == P_ENCODED_SIGNER) {
            if (index >= m->signers.size()) return fail(E_INVALID_INDEX);
            bytes s = signer_der(m->signers[index]);
            return put_bytes(s.data(), s.size(), buf, len);
        }
        if (type == P_VERSION) return dword_out(signed_version(m), buf, len);
        break;
    case M_ENVELOPED:
        if (type == P_CONTENT || type == P_BARE) {
            if (m->streamed) return fail(E_INVALIDARG_);
            bytes b = enveloped_bare(m);
            if (type == P_BARE) return put_bytes(b.data(), b.size(), buf, len);
            bytes c = content_info(OID_ENVELOPED, b); return put_bytes(c.data(), c.size(), buf, len);
        }
        break;
    }
    return fail(E_INVALID_MSG_TYPE);
}

BOOL decode_get_param(msg_t *m, DWORD type, DWORD index, void *buf, DWORD *len)
{
    if (type == P_TYPE) return dword_out(m->type, buf, len);
    if (!m->started || (!m->done && !m->streamed)) {   /* nothing decoded yet */
        /* Win11 faults reading the missing content of a data or digested message; a signed one has none */
        if (type == P_CONTENT && (m->type == M_DATA || m->type == M_HASHED)) return fail(STATUS_ACCESS_VIOLATION_);
        if (type == P_CONTENT && m->type == M_SIGNED) return fail(ERROR_INVALID_DATA_);
        return fail(E_INVALID_MSG_TYPE);
    }
    if (!m->done) {   /* streamed and not complete: what has been decoded so far */
        bool ready = m->type == M_ENVELOPED ? m->have_recipients && type != P_UNPROTECTED_ATTR && (type != P_ENVELOPE_ALG || m->have_ce) : false;
        if (!ready && type != P_INNER) return fail(E_STREAM_NOT_READY);
    }
    if (type == P_ENCODED_MESSAGE) {
        if (m->type == M_SIGNED && m->modified) {
            if (m->streamed) return fail(E_INVALID_MSG_TYPE);   /* the content was not kept */
            bytes b = signed_bare(m, true);
            bytes c = m->had_ci ? content_info(OID_SIGNED, b) : b;
            return put_bytes(c.data(), c.size(), buf, len);
        }
        if (m->raw.empty()) return fail(E_INVALID_MSG_TYPE);
        return put_bytes(m->raw.data(), m->raw.size(), buf, len);
    }
    switch (m->type) {
    case M_DATA:
        if (type == P_CONTENT) return put_bytes(m->content.data(), m->content.size(), buf, len);
        break;
    case M_HASHED:
        switch (type) {
        case P_VERSION: return dword_out(m->version, buf, len);
        case P_HASH_ALG: return algid_out(m->hash_alg, true, buf, len);
        case P_INNER: return put_bytes(m->inner.c_str(), m->inner.empty() ? 0 : m->inner.size() + 1, buf, len);
        case P_CONTENT: if (m->flags & F_DETACHED) break; return put_bytes(m->content.data(), m->content.size(), buf, len);
        case P_HASH_DATA: return put_bytes(m->digest.data(), m->digest.size(), buf, len);
        case P_COMPUTED_HASH: if (!m->hash.c) return fail(NTE_BAD_ALGID_); { const bytes &h = m->hash.final(); return put_bytes(h.data(), h.size(), buf, len); }
        }
        break;
    case M_SIGNED:
        switch (type) {
        case P_CONTENT:
            if (m->streamed && m->content.empty()) return fail(E_INVALID_MSG_TYPE);
            return put_bytes(m->content.data(), m->content.size(), buf, len);
        case P_INNER: return put_bytes(m->inner.c_str(), m->inner.size() + 1, buf, len);
        case P_SIGNER_COUNT: return dword_out((DWORD)m->signers.size(), buf, len);
        case P_CERT_COUNT: { DWORD c = 0; for (auto &x : m->certs) if (x[0] == 0x30) c++; return dword_out(c, buf, len); }
        case P_CRL_COUNT: return dword_out((DWORD)m->crls.size(), buf, len);
        case P_ATTR_CERT_COUNT: { DWORD c = 0; for (auto &x : m->certs) if (x[0] != 0x30) c++; return dword_out(c, buf, len); }
        case P_VERSION: return dword_out(m->version, buf, len);
        case P_CERT: case P_ATTR_CERT: {
            DWORD k = 0;
            for (auto &x : m->certs) if ((x[0] == 0x30) == (type == P_CERT) && k++ == index) {
                if (type == P_CERT) return put_bytes(x.data(), x.size(), buf, len);
                bytes c = x; c[0] = 0x30; return put_bytes(c.data(), c.size(), buf, len);
            }
            return fail(E_INVALID_INDEX);
        }
        case P_CRL: if (index >= m->crls.size()) return fail(E_INVALID_INDEX); return put_bytes(m->crls[index].data(), m->crls[index].size(), buf, len);
        }
        if (type == P_SIGNER_INFO || type == P_SIGNER_CERT_INFO || type == P_SIGNER_HASH_ALG || type == P_SIGNER_AUTH || type == P_SIGNER_UNAUTH ||
            type == P_COMPUTED_HASH || type == P_ENCRYPTED_DIGEST || type == P_ENCODED_SIGNER || type == P_SIGNER_CERT_ID || type == P_CMS_SIGNER_INFO) {
            if (index >= m->signers.size()) return fail(E_INVALID_INDEX);
            const signer_t &s = m->signers[index];
            switch (type) {
            case P_SIGNER_INFO: return decode_out(x509_type(500), signer_v1_der(s), buf, len);
            case P_CMS_SIGNER_INFO: return decode_out(x509_type(501), signer_der(s), buf, len);
            case P_ENCODED_SIGNER: { bytes d = signer_der(s); return put_bytes(d.data(), d.size(), buf, len); }
            case P_SIGNER_CERT_INFO: return cert_info_out(s.id_choice, s.issuer, s.serial, s.keyid, buf, len);
            case P_SIGNER_CERT_ID: return cert_id_out(s.id_choice, s.issuer, s.serial, s.keyid, buf, len);
            case P_SIGNER_HASH_ALG: return algid_out(s.hash, false, buf, len);
            case P_SIGNER_AUTH: return attrs_out(s.auth, buf, len, s.auth_raw);
            case P_SIGNER_UNAUTH:
                if (s.unauth_raw.empty()) { if (len) *len = 0; return fail(E_ATTRIBUTES_MISSING); }
                return attrs_out(s.unauth, buf, len, s.unauth_raw);
            case P_ENCRYPTED_DIGEST: return put_bytes(s.sig.data(), s.sig.size(), buf, len);
            case P_COMPUTED_HASH: {
                const bytes *d = signer_digest(m, index);
                if (!d) return fail(NTE_BAD_ALGID_);
                return put_bytes(d->data(), d->size(), buf, len);
            }
            }
        }
        break;
    case M_ENVELOPED:
        switch (type) {
        case P_CONTENT:
            if (m->decrypted) return put_bytes(m->content.data(), m->content.size(), buf, len);
            if (m->streamed) return fail(E_NOT_DECRYPTED);
            return put_bytes(m->encrypted.data(), m->encrypted.size(), buf, len);   /* Windows: the ciphertext until CMSG_CTRL_DECRYPT */
        case P_INNER: return put_bytes(m->inner.c_str(), m->inner.size() + 1, buf, len);
        case P_VERSION: return dword_out(m->version, buf, len);
        case P_ENVELOPE_ALG: if (!m->have_ce) return fail(E_INVALID_MSG_TYPE); return algid_out(m->ce_alg, false, buf, len);
        case P_RECIPIENT_COUNT: return dword_out(key_trans_count(m), buf, len);   /* key transport only (the CMS count has all) */
        case P_CMS_RECIPIENT_COUNT: return dword_out((DWORD)m->recipients.size(), buf, len);
        case P_CMS_RECIPIENT_INDEX: if (!m->decrypted) return fail(E_NOT_DECRYPTED); return dword_out(m->recipient_index, buf, len);
        case P_RECIPIENT_INDEX: if (!m->decrypted) return fail(E_NOT_DECRYPTED); return dword_out(key_trans_count(m, m->recipient_index), buf, len);
        case P_CMS_RECIPIENT_EKI: if (!m->decrypted) return fail(E_NOT_DECRYPTED); return dword_out(0, buf, len);
        case P_RECIPIENT_INFO: {   /* the index-th key transport recipient */
            int k = key_trans_at(m, index);
            if (k < 0) return fail(E_INVALID_INDEX);
            const recipient_t &r = m->recipients[k];
            return cert_info_out(r.id_choice, r.issuer, r.serial, r.keyid, buf, len);
        }
        case P_CMS_RECIPIENT_INFO:
            if (index >= m->recipients.size()) return fail(E_INVALID_INDEX);
            return recipient_out(m->recipients[index], buf, len);
        case P_UNPROTECTED_ATTR: return attrs_out(m->unprotected, buf, len);
        case P_CERT_COUNT: return dword_out((DWORD)m->certs.size(), buf, len);
        case P_CRL_COUNT: return dword_out((DWORD)m->crls.size(), buf, len);
        case P_CERT: if (index >= m->certs.size()) return fail(E_INVALID_INDEX); return put_bytes(m->certs[index].data(), m->certs[index].size(), buf, len);
        case P_CRL: if (index >= m->crls.size()) return fail(E_INVALID_INDEX); return put_bytes(m->crls[index].data(), m->crls[index].size(), buf, len);
        }
        break;
    }
    return fail(E_INVALID_MSG_TYPE);
}
}
static WINAPI BOOL tt_CryptMsgGetParam(void *h, DWORD type, DWORD index, void *buf, DWORD *len)
{
    msg_ref m(msg_get(h));
    if (!m) return fail(E_INVALIDARG_);
    if (!len || !tt_mem_writable(len, sizeof *len)) return fail(ERROR_INVALID_PARAMETER);
    tt::UnwindLock l(m->lock);
    BOOL ok = m->encode ? encode_get_param(m.get(), type, index, buf, len) : decode_get_param(m.get(), type, index, buf, len);
    if (ok) tt_set_last_error(0);
    else if (tt_get_last_error() != ERROR_MORE_DATA) *len = 0;
    return ok;
}

/* ================================================================== CryptMsgControl */
namespace tt_cmsg {
/* verifies signer i with a public key: messageDigest against the content's digest, the signature
 * over the authenticated attributes (or over the content's digest without them) */
DWORD verify_signer_key(msg_t *m, DWORD i, EVP_PKEY *key)
{
    const signer_t &s = m->signers[i];
    const bytes *dig = signer_digest(m, i);
    const EVP_MD *md = hash_md(s.hash.oid);
    if (!dig || !md) return NTE_BAD_ALGID_;
    bytes tbs = *dig;
    if (!s.auth.empty()) {
        const attr_t *md_attr = nullptr;
        for (auto &a : s.auth) if (a.oid == OID_MESSAGE_DIGEST) md_attr = &a;
        if (!md_attr || md_attr->vals.size() != 1) return E_AUTH_ATTR_MISSING;
        tlv t; DWORD err;
        const bytes &v = md_attr->vals[0];
        if (!der_read(v.data(), v.size(), t, &err) || t.tag != 0x04 || t.len != dig->size() || memcmp(t.v, dig->data(), t.len)) return E_HASH_VALUE;
        tbs = auth_attrs_hash(s, md);
    }
    return pkey_verify(key, md, tbs, s.sig) ? 0 : NTE_BAD_SIGNATURE_;
}
/* the key of a CERT_PUBLIC_KEY_INFO; RSA keys (or no algorithm) must hold an encoded RSAPublicKey */
EVP_PKEY *spki_key(const SPKI *spki, DWORD *err)
{
    const char *o = spki->Algorithm.pszObjId;
    if (o && !*o) { *err = E_NOT_FOUND; return nullptr; }   /* no algorithm to look up (Windows: CRYPT_E_NOT_FOUND) */
    if (!o || !strncmp(o, "1.2.840.113549.1.1.", 19)) {
        tlv t;
        if (!spki->PublicKey.cbData || !spki->PublicKey.pbData) { *err = E_ASN1_EOD; return nullptr; }
        if (!der_read(spki->PublicKey.pbData, spki->PublicKey.cbData, t, err)) return nullptr;
        if (t.tag != 0x30) { *err = E_ASN1_BADTAG; return nullptr; }
        der_reader r(t.v, t.len); tlv n, e;
        if (!r.expect(0x02, n) || !r.expect(0x02, e)) { *err = r.err; return nullptr; }
        SPKI rsa = *spki; rsa.Algorithm.pszObjId = (char *)OID_RSA;
        BYTE nul[2] = { 0x05, 0x00 }; rsa.Algorithm.Parameters.cbData = 2; rsa.Algorithm.Parameters.pbData = nul;
        EVP_PKEY *k = pkey_from_spki(&rsa);
        if (!k) *err = NTE_BAD_KEY_;
        return k;
    }
    EVP_PKEY *k = pkey_from_spki(spki);
    if (!k) *err = NTE_BAD_ALGID_;
    return k;
}
DWORD verify_signer_spki(msg_t *m, DWORD i, const SPKI *spki)
{
    DWORD err = 0;
    EVP_PKEY *k = spki_key(spki, &err);
    if (!k) return err;
    DWORD e = verify_signer_key(m, i, k);
    EVP_PKEY_free(k);
    return e;
}
int signer_index_of(msg_t *m, const CERT_INFO *ci)
{
    CERT_INFO cis{};
    if (!ci || !tt_mem_readable(ci, sizeof cis) || !tt_peek_copy(&cis, ci, sizeof cis)) return -1;
    for (size_t i = 0; i < m->signers.size(); i++) {
        const signer_t &s = m->signers[i];
        if (s.id_choice == 1) {
            if (s.issuer.size() == cis.Issuer.cbData &&
                (!cis.Issuer.cbData || (cis.Issuer.pbData && tt_mem_readable(cis.Issuer.pbData, cis.Issuer.cbData) &&
                                        !memcmp(s.issuer.data(), cis.Issuer.pbData, cis.Issuer.cbData))) &&
                (!cis.SerialNumber.cbData || (cis.SerialNumber.pbData && tt_mem_readable(cis.SerialNumber.pbData, cis.SerialNumber.cbData))) &&
                same_serial(s.serial.data(), (DWORD)s.serial.size(), cis.SerialNumber.pbData, cis.SerialNumber.cbData)) return (int)i;
        } else {   /* key identifier: the certificate's subject key identifier */
            size_t ext_bytes = 0;
            if (!cis.cExtension || !cis.rgExtension ||
                !tt::checked_mul((size_t)cis.cExtension, sizeof(EXT), &ext_bytes) ||
                !tt_mem_readable(cis.rgExtension, ext_bytes)) continue;
            for (DWORD e = 0; e < cis.cExtension; e++) {
                EXT ext{};
                if (!tt_peek_copy(&ext, &cis.rgExtension[e], sizeof ext)) break;
                size_t oid_len = 0;
                if (!ext.pszObjId || !tt_safe_cstrnlen(ext.pszObjId, 64, &oid_len) || oid_len != 9 ||
                    memcmp(ext.pszObjId, "2.5.29.14", 9) != 0) continue;
                if (!ext.Value.cbData || !ext.Value.pbData || !tt_mem_readable(ext.Value.pbData, ext.Value.cbData)) continue;
                tlv t; DWORD err;
                if (der_read(ext.Value.pbData, ext.Value.cbData, t, &err) && t.tag == 0x04 &&
                    t.len == s.keyid.size() && !memcmp(t.v, s.keyid.data(), t.len)) return (int)i;
            }
        }
    }
    return -1;
}
/* the content key from a recipient's encrypted key; then the content (or what comes of it) is decrypted */
bool decrypt_with(msg_t *m, ULONG_PTR prov, DWORD spec, const algid_t &kalg, const bytes &ekey, DWORD index)
{
    DWORD err = 0;
    EVP_PKEY *k = private_key(prov, spec, 1 /* AT_KEYEXCHANGE */);
    if (!k) return fail(capi_is_prov(prov) || ncrypt_is_key(prov) ? NTE_NO_KEY_ : NTE_BAD_KEYSET_);
    bytes key;
    bool ok = key_transport(k, kalg, false, ekey, key, &err);
    EVP_PKEY_free(k);
    if (!ok) return fail(err);
    if (!m->have_ce) {   /* streamed: the algorithm is still to come */
        m->pending_key = key; OPENSSL_cleanse(key.data(), key.size());
        m->decrypted = true; m->recipient_index = index;
        return TRUE;
    }
    content_cipher cc; bytes iv;
    if (!cipher_of(m->ce_alg, cc, &iv, &err) || (cc.rc2_bits == 0 && cc.ivlen && key.size() != cc.keylen)) {
        OPENSSL_cleanse(key.data(), key.size());   /* the content key does not stay in freed memory */
        return fail(err ? err : NTE_BAD_KEY_);
    }
    EVP_CIPHER_CTX *x = cipher_start(cc, key, iv, false, &err);
    OPENSSL_cleanse(key.data(), key.size());
    if (!x) return fail(err);
    m->cx = x; m->cc = cc;
    m->decrypted = true; m->recipient_index = index;
    m->content.clear();
    bool was_ended = m->content_ended, ended = was_ended || (!m->streamed && m->done && !(m->flags & F_DETACHED));
    bool okc = m->encrypted.empty() || content_in(m, m->encrypted.data(), m->encrypted.size());
    if (okc && ended) { m->content_ended = false; okc = content_end(m); }
    if (!okc) {   /* a wrong key (bad padding): the message stays as it was, the right key can still come */
        DWORD e = tt_get_last_error();
        if (m->cx) { EVP_CIPHER_CTX_free(m->cx); m->cx = nullptr; }
        OPENSSL_cleanse(m->content.data(), m->content.size()); m->content.clear();
        m->decrypted = false; m->content_ended = was_ended;
        tt_set_last_error(e);
        return FALSE;
    }
    m->encrypted.clear();
    return TRUE;
}
/* CMSG_CTRL_ADD_SIGNER: a new signer over the decoded content */
bool add_signer(msg_t *m, const SIGNER_ENCODE_INFO_ *e)
{
    if (!e) return fail(E_INVALIDARG_);
    if (m->streamed || (m->flags & F_DETACHED) || !m->has_content) return fail(E_INVALIDARG_);   /* the content is not at hand */
    signer_t s; DWORD err = 0;
    if (!make_signer(*e, s, &err)) return fail(err);
    if (s.id_choice == 2 && m->version < 3) m->version = 3;
    if (!m->content_tlv) s.h->update(m->content.data(), m->content.size());
    else {   /* the inner content's value */
        tlv t;
        if (!der_read(m->content.data(), m->content.size(), t, &err)) { delete s.h; return fail(err); }
        s.h->update(t.v, t.len);
    }
    bool ok = sign_signer(m, s);
    DWORD e2 = tt_get_last_error();
    bool known = m->digests.count(s.hash.oid) != 0;
    if (ok && !known) {   /* its digest for CMSG_COMPUTED_HASH_PARAM and verification */
        if (hasher *h = new (std::nothrow) hasher) {
            m->digest_algs.push_back(s.hash);
            h->init(hash_md(s.hash.oid)); h->value = s.h->value; h->done = true;
            m->digests[s.hash.oid] = h;
        }
    }
    delete s.h; s.h = nullptr;
    if (!ok) return fail(e2);
    m->signers.push_back(std::move(s));
    m->modified = true;
    return true;
}
}
static WINAPI BOOL tt_CryptMsgControl(void *h, DWORD flags, DWORD ctrl, const void *para)
{
    msg_ref mh(msg_get(h));
    msg_t *m = mh.get();
    if (!m) return fail(E_INVALIDARG_);
    tt::UnwindLock l(m->lock);
    if (m->encode) return fail(E_INVALIDARG_);   /* encoded messages take no controls */
    switch (ctrl) {
    case 1: {   /* CMSG_CTRL_VERIFY_SIGNATURE: the signer's CERT_INFO */
        if (m->type != M_SIGNED) return fail(E_INVALID_MSG_TYPE);
        if (!m->done) return fail(E_INVALID_MSG_TYPE);
        const CERT_INFO *ci = (const CERT_INFO *)para;
        if (!ci || !tt_mem_readable(ci, sizeof *ci)) return fail(E_INVALIDARG_);
        if (m->signers.empty()) return fail(NTE_BAD_SIGNATURE_);
        int i = signer_index_of(m, ci);
        if (i < 0) return fail(E_SIGNER_NOT_FOUND);
        DWORD e = verify_signer_spki(m, (DWORD)i, &ci->SubjectPublicKeyInfo);
        return e ? fail(e) : TRUE;
    }
    case 19: {  /* CMSG_CTRL_VERIFY_SIGNATURE_EX */
        if (m->type != M_SIGNED) return fail(E_INVALID_MSG_TYPE);
        const VERIFY_EX_PARA_ *v = (const VERIFY_EX_PARA_ *)para;
        if (!v || v->cbSize != sizeof *v) return fail(ERROR_INVALID_PARAMETER);
        VERIFY_EX_PARA_ own; tt_read_once(own, v); v = &own;   /* the index that was checked is the one used */
        if (!m->done) return fail(E_INVALID_MSG_TYPE);
        if (v->dwSignerIndex >= m->signers.size()) return fail(E_SIGNER_NOT_FOUND);
        DWORD e;
        switch (v->dwSignerType) {
        case 1: if (!v->pvSigner) return fail(E_INVALIDARG_); e = verify_signer_spki(m, v->dwSignerIndex, (const SPKI *)v->pvSigner); break;   /* PUBKEY */
        case 2: if (!v->pvSigner) return fail(E_INVALIDARG_); e = verify_signer_spki(m, v->dwSignerIndex, &((const CERT_CONTEXT *)v->pvSigner)->pCertInfo->SubjectPublicKeyInfo); break;
        case 3: {   /* CHAIN: its end certificate */
            const CHAIN_CONTEXT_ *ch = (const CHAIN_CONTEXT_ *)v->pvSigner;
            if (!ch || !ch->cChain || !ch->rgpChain[0]->cElement) return fail(E_INVALIDARG_);
            e = verify_signer_spki(m, v->dwSignerIndex, &ch->rgpChain[0]->rgpElement[0]->pCertContext->pCertInfo->SubjectPublicKeyInfo);
            break;
        }
        default: return fail(E_INVALIDARG_);   /* CMSG_VERIFY_SIGNER_NULL: unsigned signers are not supported */
        }
        return e ? fail(e) : TRUE;
    }
    case 5:     /* CMSG_CTRL_VERIFY_HASH */
        if (m->type != M_HASHED) return fail(E_INVALID_MSG_TYPE);
        if (!m->done) return fail(STATUS_ACCESS_VIOLATION_);   /* Windows faults on an empty message */
        if (!m->hash.c) return fail(NTE_BAD_ALGID_);
        if (m->hash.final().size() != m->digest.size()) return FALSE;   /* Win11 sets no error for a digest of another size */
        if (m->hash.final() != m->digest) return fail(E_HASH_VALUE);
        return TRUE;
    case 2: {   /* CMSG_CTRL_DECRYPT */
        const DECRYPT_PARA_ *d = (const DECRYPT_PARA_ *)para;
        if (!d || d->cbSize != sizeof *d) return fail(E_INVALIDARG_);
        if (m->type != M_ENVELOPED || !m->started) return fail(E_INVALID_MSG_TYPE);
        if (!m->done && !m->have_recipients) return fail(E_STREAM_NOT_READY);
        int k = key_trans_at(m, d->dwRecipientIndex);   /* the index of CMSG_RECIPIENT_INFO_PARAM: key transport only */
        if (k < 0) return fail(E_INVALID_INDEX);
        if (m->decrypted) return fail(E_ALREADY_DECRYPTED);
        if (!d->hCryptProv) return fail(ERROR_INVALID_PARAMETER);
        const recipient_t &r = m->recipients[k];
        if (!decrypt_with(m, d->hCryptProv, d->dwKeySpec, r.alg, r.key, (DWORD)k)) return FALSE;
        if (flags & F_RELEASE) m->release_provs.push_back(d->hCryptProv);
        return TRUE;
    }
    case 16: {  /* CMSG_CTRL_KEY_TRANS_DECRYPT */
        const KEY_TRANS_DECRYPT_PARA_ *d = (const KEY_TRANS_DECRYPT_PARA_ *)para;
        if (!d || !tt_mem_readable(d, sizeof *d)) return fail(E_INVALIDARG_);
        KEY_TRANS_DECRYPT_PARA_ own; tt_read_once(own, d); d = &own;
        if (d->cbSize != sizeof *d || !d->pKeyTrans || !tt_mem_readable(d->pKeyTrans, sizeof *d->pKeyTrans)) return fail(E_INVALIDARG_);
        KEY_TRANS_RECIPIENT_INFO_ kt; tt_read_once(kt, d->pKeyTrans);   /* the sizes that were checked are the ones used */
        if (m->type != M_ENVELOPED || !m->started) return fail(E_INVALID_MSG_TYPE);
        if (!m->done && !m->have_recipients) return fail(E_STREAM_NOT_READY);
        if (d->dwRecipientIndex >= m->recipients.size()) return fail(E_INVALID_INDEX);
        if (m->decrypted) return fail(E_ALREADY_DECRYPTED);
        if (!d->hCryptProv) return fail(ERROR_INVALID_PARAMETER);
        algid_t ka; ka.oid = kt.KeyEncryptionAlgorithm.pszObjId ? kt.KeyEncryptionAlgorithm.pszObjId : "";
        const BLOB &kp = kt.KeyEncryptionAlgorithm.Parameters;   /* the OAEP parameters */
        if (kp.cbData) {
            if (!kp.pbData || !tt_mem_readable(kp.pbData, kp.cbData)) return fail(E_INVALIDARG_);
            ka.par.assign(kp.pbData, kp.pbData + kp.cbData);
        }
        const BLOB &ekb = kt.EncryptedKey;
        if (ekb.cbData && (!ekb.pbData || !tt_mem_readable(ekb.pbData, ekb.cbData))) return fail(E_INVALIDARG_);
        bytes ek;
        if (ekb.cbData) ek.assign(ekb.pbData, ekb.pbData + ekb.cbData);
        if (!decrypt_with(m, d->hCryptProv, d->dwKeySpec, ka, ek, d->dwRecipientIndex)) return FALSE;
        if (flags & F_RELEASE) m->release_provs.push_back(d->hCryptProv);
        return TRUE;
    }
    case 10: case 12: {   /* CMSG_CTRL_ADD_CERT / ADD_CRL: an encoded certificate / CRL */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        const BLOB *b = (const BLOB *)para;
        tlv t; DWORD err;
        if (!b || !b->pbData || !der_read(b->pbData, b->cbData, t, &err) || t.tag != 0x30) return fail(E_ASN1_BADTAG);
        (ctrl == 10 ? m->certs : m->crls).emplace_back(t.start, t.start + t.total);   /* the element (bug: trailing bytes went into the message) */
        m->modified = true;
        return TRUE;
    }
    case 11: case 13: {   /* CMSG_CTRL_DEL_CERT / DEL_CRL: its index */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        if (!para) return fail(E_INVALIDARG_);
        DWORD i; tt_read_once(i, para);
        auto &v = ctrl == 11 ? m->certs : m->crls;
        if (ctrl == 11) {   /* counted among the certificates proper */
            DWORD k = 0;
            for (size_t j = 0; j < v.size(); j++) if (v[j][0] == 0x30 && k++ == i) { v.erase(v.begin() + (long)j); m->modified = true; return TRUE; }
            return fail(E_INVALID_INDEX);
        }
        if (i >= v.size()) return fail(E_INVALID_INDEX);
        v.erase(v.begin() + i); m->modified = true;
        return TRUE;
    }
    case 7: {   /* CMSG_CTRL_DEL_SIGNER: its index */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        if (!para) return fail(E_INVALIDARG_);
        DWORD i; tt_read_once(i, para);
        if (i >= m->signers.size()) return fail(E_INVALID_INDEX);
        m->signers.erase(m->signers.begin() + i); m->modified = true;
        return TRUE;
    }
    case 8: {   /* CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR: an encoded Attribute */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        const ADD_UNAUTH_PARA_ *a = (const ADD_UNAUTH_PARA_ *)para;
        if (!a || a->cbSize != sizeof *a) return fail(E_INVALIDARG_);
        ADD_UNAUTH_PARA_ own; tt_read_once(own, a); a = &own;   /* the index that was checked is the one used */
        if (a->dwSignerIndex >= m->signers.size()) return fail(E_INVALID_INDEX);
        tlv t; DWORD err;
        if (!a->blob.pbData || !der_read(a->blob.pbData, a->blob.cbData, t, &err)) return fail(err ? err : E_ASN1_EOD);
        bytes wrap = der_wrap(0x31, bytes(t.start, t.start + t.total));
        tlv w; der_read(wrap.data(), wrap.size(), w, &err);
        std::vector<attr_t> at;
        if (!read_attrs(w, at, &err)) return fail(err);
        m->signers[a->dwSignerIndex].unauth.push_back(at[0]);
        m->signers[a->dwSignerIndex].unauth_dirty = true;
        m->modified = true;
        return TRUE;
    }
    case 9: {   /* CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        const DEL_UNAUTH_PARA_ *a = (const DEL_UNAUTH_PARA_ *)para;
        if (!a || a->cbSize != sizeof *a) return fail(E_INVALIDARG_);
        DEL_UNAUTH_PARA_ own; tt_read_once(own, a); a = &own;   /* the index that was checked is the one used */
        if (a->dwSignerIndex >= m->signers.size()) return fail(E_INVALID_INDEX);
        auto &u = m->signers[a->dwSignerIndex].unauth;
        if (a->dwUnauthAttrIndex >= u.size()) return fail(E_INVALID_INDEX);
        u.erase(u.begin() + a->dwUnauthAttrIndex); m->modified = true;
        m->signers[a->dwSignerIndex].unauth_dirty = true;
        m->signers[a->dwSignerIndex].unauth_raw = u.empty() ? bytes() : attrs_der(u, 0xA1);
        return TRUE;
    }
    case 20: {  /* CMSG_CTRL_ADD_CMS_SIGNER_INFO: a CMSG_CMS_SIGNER_INFO as is */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        if (!para) return fail(E_INVALIDARG_);
        bytes der; DWORD err;
        if (!encode(x509_type(501), para, der, &err)) return fail(err);
        tlv t; signer_t s;
        if (!der_read(der.data(), der.size(), t, &err) || !read_signer(t, s, &err)) return fail(err);
        algid_t ha = s.hash;
        bool known = false;
        for (auto &a : m->digest_algs) if (a.oid == ha.oid) known = true;
        if (!known) m->digest_algs.push_back(ha);
        m->signers.push_back(std::move(s)); m->modified = true;
        return TRUE;
    }
    case 6:     /* CMSG_CTRL_ADD_SIGNER */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        return add_signer(m, (const SIGNER_ENCODE_INFO_ *)para);
    case 14: case 15: case 17: case 18: case 21:   /* attribute certificates, key agreement / mail list, strong signatures */
        if (m->type == 0 || !m->started) return fail(E_INVALID_MSG_TYPE);
        return fail(E_CONTROL_TYPE);
    }
    return fail(E_CONTROL_TYPE);
}

/* ================================================================== signers, lengths, CTLs */
namespace tt_cmsg {
void *msg_store(void *h)   /* CERT_STORE_PROV_MSG over the message's certificates */
{
    typedef void *(WINAPI *open_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
    return api<open_t>("crypt32", "CertOpenStore")((const char *)1, 0x10001, 0, 0, h);
}
const CERT_CONTEXT *subject_in(void *store, const CERT_INFO *ci)
{
    return api<const CERT_CONTEXT *(WINAPI *)(void *, DWORD, const void *)>("crypt32", "CertGetSubjectCertificateFromStore")(store, 0x10001, ci);
}
bool signer_cert_info(void *h, DWORD index, bytes &ci)
{
    DWORD l = 0;
    if (!tt_CryptMsgGetParam(h, P_SIGNER_CERT_INFO, index, nullptr, &l)) return false;
    ci.resize(l);
    return tt_CryptMsgGetParam(h, P_SIGNER_CERT_INFO, index, ci.data(), &l);
}
}
/* CryptMsgGetAndVerifySigner: the first signer (or the one at *index) whose certificate is in the
 * given stores, or among the message's certificates without CMSG_TRUSTED_SIGNER_FLAG, and whose
 * signature verifies (not checked with CMSG_SIGNER_ONLY_FLAG) */
static WINAPI BOOL tt_CryptMsgGetAndVerifySigner(void *h, DWORD nstores, void **stores, DWORD flags, const CERT_CONTEXT **signer, DWORD *index)
{
    if (signer) *signer = nullptr;
    msg_ref mh(msg_get(h));
    msg_t *m = mh.get();
    if (!m || (nstores && !stores) || ((flags & 4) && !index)) return fail(E_INVALIDARG_);
    tt::UnwindLock l(m->lock);
    if (index && !(flags & 4)) *index = 0;
    if (m->encode || m->type != M_SIGNED || !m->done) return fail((flags & 4) ? E_INVALID_MSG_TYPE : E_NO_TRUSTED_SIGNER);
    DWORD first = 0, last = (DWORD)m->signers.size();
    if (flags & 4 /* CMSG_USE_SIGNER_INDEX_FLAG */) {
        if (*index >= last) return fail(E_INVALID_INDEX);
        first = *index; last = first + 1;
    }
    void *coll = store_collection();
    for (DWORD i = 0; i < nstores; i++) store_coll_add(coll, stores[i]);
    void *own = nullptr;
    if (!(flags & 1 /* CMSG_TRUSTED_SIGNER_FLAG */)) { own = msg_store(h); if (own) store_coll_add(coll, own); }
    DWORD err = E_NO_TRUSTED_SIGNER;
    const CERT_CONTEXT *found = nullptr; DWORD at = 0;
    for (DWORD i = first; i < last && !found; i++) {
        bytes ci;
        if (!signer_cert_info(h, i, ci)) continue;
        const CERT_CONTEXT *c = subject_in(coll, (const CERT_INFO *)ci.data());
        if (!c) continue;
        DWORD e = (flags & 2 /* CMSG_SIGNER_ONLY_FLAG */) ? 0 : verify_signer_spki(m, i, &c->pCertInfo->SubjectPublicKeyInfo);
        if (e) { err = e; cert_free(c); continue; }
        found = c; at = i;
    }
    if (own) store_close(own);
    store_close(coll);
    if (!found) return fail(err);
    if (index) *index = at;
    if (signer) *signer = found; else cert_free(found);
    return TRUE;
}
/* CryptMsgCalculateEncodedLength: exact DER size for cbData bytes of content computed analytically
 * (no n-byte allocation). Signatures are placeholders of the key's longest signature. */
static uint64_t der_tlv_size(uint64_t body)
{
    uint64_t hl = 2;
    if (body >= 0x80) for (uint64_t t = body; t; t >>= 8) hl++;
    return hl + body;
}
static uint64_t der_body_len(const bytes &b)
{
    tlv t; DWORD err = 0;
    return der_read(b.data(), b.size(), t, &err) ? (uint64_t)t.len : 0;
}
static WINAPI DWORD tt_CryptMsgCalculateEncodedLength(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, DWORD n)
{
    void *h = open_encode(enc, flags & ~(F_BARE | 2 /* LENGTH_ONLY */), type, info, inner, nullptr, true);
    if (!h) return 0;
    DWORD len = 0;
    bool ok = false;
    {
        msg_ref m(msg_get(h));
        if (m) {
            bool det = (m->flags & F_DETACHED) != 0;
            uint64_t bare = 0;
            ok = true;
            switch (m->type) {
            case M_DATA:
                bare = der_tlv_size(n);
                break;
            case M_HASHED: {
                m->st = S_FINAL;
                bytes b0 = hashed_bare(m.get());
                if (!det && n > 0) {
                    uint64_t ci0 = oid_der(OID_DATA).size();
                    uint64_t v = der_body_len(b0) - der_tlv_size(ci0) + der_tlv_size(ci0 + der_tlv_size(der_tlv_size(n)));
                    bare = der_tlv_size(v);
                } else {
                    bare = b0.size();
                }
                break;
            }
            case M_SIGNED: {
                m->st = S_FINAL;
                for (auto &s : m->signers) if (!sign_signer(m.get(), s)) { ok = false; break; }
                if (ok) {
                    bytes b0 = signed_bare(m.get(), false);
                    if (!det && n > 0) {
                        bool is_data = m->inner.empty() || m->inner == OID_DATA;
                        uint64_t e0 = oid_der(is_data ? OID_DATA : m->inner).size();
                        uint64_t add = (is_data || (m->flags & F_CMS_ENCAP)) ? der_tlv_size(der_tlv_size(n)) : der_tlv_size(n);
                        uint64_t v = der_body_len(b0) - der_tlv_size(e0) + der_tlv_size(e0 + add);
                        bare = der_tlv_size(v);
                    } else {
                        bare = b0.size();
                    }
                }
                break;
            }
            case M_ENVELOPED: {
                m->st = S_FINAL;
                DWORD saved_flags = m->flags;
                m->flags |= F_DETACHED;
                bytes b0 = enveloped_bare(m.get());
                m->flags = saved_flags;
                if (!det) {
                    int blk = m->cx ? EVP_CIPHER_CTX_get_block_size(m->cx) : 0;
                    uint64_t enc_len = blk > 1 ? ((uint64_t)n / (uint64_t)blk + 1u) * (uint64_t)blk : (uint64_t)n;
                    uint64_t eci0 = der_oid(m->inner.empty() ? OID_DATA : m->inner.c_str()).size() + algid_der(m->ce_alg).size();
                    uint64_t v = der_body_len(b0) - der_tlv_size(eci0) + der_tlv_size(eci0 + der_tlv_size(enc_len));
                    bare = der_tlv_size(v);
                } else {
                    bare = b0.size();
                }
                break;
            }
            default:
                ok = fail(E_INVALID_MSG_TYPE);
                break;
            }
            if (ok) {
                const char *oid = m->type == M_DATA ? OID_DATA : m->type == M_SIGNED ? OID_SIGNED : m->type == M_ENVELOPED ? OID_ENVELOPED : OID_DIGESTED;
                uint64_t total = (flags & F_BARE) ? bare : der_tlv_size(der_oid(oid).size() + der_tlv_size(bare));
                if (total > 0xFFFFFFFFULL) ok = fail(ERROR_NOT_ENOUGH_MEMORY);
                else len = (DWORD)total;
            }
        }
    }
    DWORD err = ok ? 0 : tt_get_last_error();
    tt_CryptMsgClose(h);
    if (!ok) { tt_set_last_error(err); return 0; }
    return len;
}
/* countersignatures: a SignerInfo whose messageDigest is the digest of another signer's
 * EncryptedHash (Authenticode timestamps) */
static WINAPI BOOL tt_CryptMsgVerifyCountersignatureEncodedEx(ULONG_PTR prov, DWORD enc, const BYTE *si, DWORD sil, const BYTE *csi, DWORD csil,
                                                             DWORD signer_type, void *signer, DWORD flags, void *reserved)
{
    (void)prov; (void)flags; (void)reserved;
    if (!(enc & 0x10000) || !si || !csi || !signer) return fail(E_INVALIDARG_);
    tlv t; DWORD err = 0;
    signer_t s, cs;
    if (!der_read(si, sil, t, &err) || !read_signer(t, s, &err)) return fail(err);
    if (!der_read(csi, csil, t, &err) || !read_signer(t, cs, &err)) return fail(err);
    const SPKI *spki = nullptr;
    switch (signer_type) {
    case 1: spki = (const SPKI *)signer; break;                                                     /* CMSG_VERIFY_SIGNER_PUBKEY */
    case 2: spki = &((const CERT_CONTEXT *)signer)->pCertInfo->SubjectPublicKeyInfo; break;          /* CERT */
    case 3: { const CHAIN_CONTEXT_ *ch = (const CHAIN_CONTEXT_ *)signer;                            /* CHAIN */
              if (!ch->cChain || !ch->rgpChain[0]->cElement) return fail(E_INVALIDARG_);
              spki = &ch->rgpChain[0]->rgpElement[0]->pCertContext->pCertInfo->SubjectPublicKeyInfo; break; }
    default: return fail(E_INVALIDARG_);
    }
    const EVP_MD *md = hash_md(cs.hash.oid);
    if (!md) return fail(NTE_BAD_ALGID_);
    BYTE h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    if (EVP_Digest(s.sig.data(), s.sig.size(), h, &hl, md, NULL) != 1) {
        ERR_clear_error();
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    bytes tbs(h, h + hl);
    if (!cs.auth.empty()) {
        const attr_t *a = nullptr;
        for (auto &x : cs.auth) if (x.oid == OID_MESSAGE_DIGEST) a = &x;
        if (!a || a->vals.size() != 1) return fail(E_AUTH_ATTR_MISSING);
        tlv v;
        if (!der_read(a->vals[0].data(), a->vals[0].size(), v, &err) || v.tag != 0x04 || v.len != hl || memcmp(v.v, h, hl)) return fail(E_HASH_VALUE);
        tbs = auth_attrs_hash(cs, md);
    }
    EVP_PKEY *k = pkey_from_spki(spki);
    if (!k) return fail(NTE_BAD_ALGID_);
    bool ok = pkey_verify(k, md, tbs, cs.sig);
    EVP_PKEY_free(k);
    return ok || fail(NTE_BAD_SIGNATURE_);
}
static WINAPI BOOL tt_CryptMsgVerifyCountersignatureEncoded(ULONG_PTR prov, DWORD enc, const BYTE *si, DWORD sil, const BYTE *csi, DWORD csil, CERT_INFO *ci)
{
    if (!(enc & 0x10000) || !si || !csi || !ci) return fail(E_INVALIDARG_);
    /* the countersigner named by the certificate info */
    tlv t; DWORD err = 0; signer_t cs;
    if (!der_read(csi, csil, t, &err) || !read_signer(t, cs, &err)) return fail(err ? err : E_INVALIDARG_);
    if (cs.id_choice == 1 && (cs.issuer.size() != ci->Issuer.cbData || memcmp(cs.issuer.data(), ci->Issuer.pbData, ci->Issuer.cbData) ||
                              !same_serial(cs.serial.data(), (DWORD)cs.serial.size(), ci->SerialNumber.pbData, ci->SerialNumber.cbData)))
        return fail(E_SIGNER_NOT_FOUND);
    return tt_CryptMsgVerifyCountersignatureEncodedEx(prov, enc, si, sil, csi, csil, 1, &ci->SubjectPublicKeyInfo, 0, nullptr);
}
/* CryptMsgCountersignEncoded / CryptMsgCountersign: SignerInfos over a signer's EncryptedHash */
namespace tt_cmsg {
bool countersigners(const signer_t &target, DWORD n, const SIGNER_ENCODE_INFO_ *infos, std::vector<bytes> &out, DWORD *err)
{
    if (!n || !infos) { *err = E_INVALIDARG_; return false; }
    msg_t dummy;
    for (DWORD i = 0; i < n; i++) {
        signer_t s;
        if (!make_signer(infos[i], s, err)) return false;
        s.h->update(target.sig.data(), target.sig.size());
        bool ok = sign_signer(&dummy, s, true);
        if (!ok) *err = tt_get_last_error();
        delete s.h;
        if (!ok) return false;
        out.push_back(signer_der(s));
    }
    return true;
}
}
static WINAPI BOOL tt_CryptMsgCountersignEncoded(DWORD enc, const BYTE *si, DWORD sil, DWORD n, const SIGNER_ENCODE_INFO_ *infos, BYTE *out, DWORD *len)
{
    if (!(enc & 0x10000) || !si || !len) return fail(E_INVALIDARG_);
    tlv t; DWORD err = 0; signer_t target;
    if (!der_read(si, sil, t, &err) || !read_signer(t, target, &err)) return fail(err);
    std::vector<bytes> cs;
    if (!countersigners(target, n, infos, cs, &err)) return fail(err);
    bytes o = cs.size() == 1 ? cs[0] : set_of(cs);   /* one countersigner: its SignerInfo */
    return put_bytes(o.data(), o.size(), out, len);
}
static WINAPI BOOL tt_CryptMsgCountersign(void *h, DWORD index, DWORD n, const SIGNER_ENCODE_INFO_ *infos)
{
    msg_ref mh(msg_get(h));
    msg_t *m = mh.get();
    if (!m) return fail(E_INVALIDARG_);
    tt::UnwindLock l(m->lock);
    if (m->encode || m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
    if (index >= m->signers.size()) return fail(E_INVALID_INDEX);
    std::vector<bytes> cs; DWORD err = 0;
    if (!countersigners(m->signers[index], n, infos, cs, &err)) return fail(err);
    attr_t a; a.oid = "1.2.840.113549.1.9.6";   /* szOID_RSA_counterSign */
    a.vals = cs;
    m->signers[index].unauth.push_back(std::move(a));
    m->signers[index].unauth_dirty = true;
    m->signers[index].unauth_raw = attrs_der(m->signers[index].unauth, 0xA1);
    m->modified = true;
    return TRUE;
}
/* CTLs: a signed message with szOID_CTL content */
static WINAPI BOOL tt_CryptMsgSignCTL(DWORD enc, const BYTE *ctl, DWORD n, const void *sign_info, DWORD flags, BYTE *out, DWORD *len)
{
    /* CMSG_CMS_ENCAPSULATED_CTL_FLAG (0x8000): the CTL inside an OCTET STRING (CMS, version 3) */
    if (flags & ~0x8000u) return fail(E_INVALIDARG_);
    void *h = tt_CryptMsgOpenToEncode(enc, (flags & 0x8000) ? F_CMS_ENCAP : 0, M_SIGNED, sign_info, "1.3.6.1.4.1.311.10.1", nullptr);
    if (!h) return FALSE;
    BOOL r = tt_CryptMsgUpdate(h, ctl, n, TRUE) && tt_CryptMsgGetParam(h, P_CONTENT, 0, out, len);
    DWORD e = tt_get_last_error();
    tt_CryptMsgClose(h);
    tt_set_last_error(e);
    return r;
}
static WINAPI BOOL tt_CryptMsgEncodeAndSignCTL(DWORD enc, const void *ctl_info, const void *sign_info, DWORD flags, BYTE *out, DWORD *len)
{
    /* CMSG_ENCODE_SORTED_CTL_FLAG / CMSG_ENCODE_HASHED_SUBJECT_IDENTIFIER_FLAG need the sorted CTL
     * encoding, which does not exist: refused; CMSG_CMS_ENCAPSULATED_CTL_FLAG as above */
    if (flags & ~0x8000u) return fail(E_INVALIDARG_);
    bytes der; DWORD err = 0;
    if (!encode(x509_type(37 /* PKCS_CTL */), ctl_info, der, &err)) return fail(err);
    return tt_CryptMsgSignCTL(enc, der.data(), (DWORD)der.size(), sign_info, flags, out, len);
}

namespace cr {
void *msg_decode(const BYTE *d, size_t n, bool want_signed, DWORD *err)
{
    void *h = tt_CryptMsgOpenToDecode(0x10001, 0, 0, 0, nullptr, nullptr);
    if (!tt_CryptMsgUpdate(h, d, (DWORD)n, TRUE)) { *err = tt_get_last_error(); tt_CryptMsgClose(h); return nullptr; }
    bool bad = false;
    {
        msg_ref m(msg_get(h));
        bad = want_signed && (!m || m->type != M_SIGNED);
    }
    if (bad) { *err = E_INVALID_MSG_TYPE; tt_CryptMsgClose(h); return nullptr; }
    return h;
}
BOOL msg_get_param(void *h, DWORD type, DWORD index, void *buf, DWORD *len) { return tt_CryptMsgGetParam(h, type, index, buf, len); }
void msg_close(void *h) { tt_CryptMsgClose(h); }
bool msg_has_content(void *h) { msg_ref m(msg_get(h)); return m && m->has_content; }
void *msg_open_encode(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, bool length_only)
{
    return open_encode(enc, flags, type, info, inner, nullptr, length_only);
}
}

TT_EXPORTS("crypt32", crypt32_cmsg, TT_X(CryptMsgGetParam), TT_X(CryptMsgControl), TT_X(CryptMsgGetAndVerifySigner),
    TT_X(CryptMsgCalculateEncodedLength), TT_X(CryptMsgVerifyCountersignatureEncoded), TT_X(CryptMsgVerifyCountersignatureEncodedEx),
    TT_X(CryptMsgCountersign), TT_X(CryptMsgCountersignEncoded), TT_X(CryptMsgSignCTL), TT_X(CryptMsgEncodeAndSignCTL))
