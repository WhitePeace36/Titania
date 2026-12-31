/*
 * CryptMsg*: PKCS #7 / CMS messages, the low-level message API of crypt32.
 *
 * Types: data, digested (CMSG_HASHED), signed and enveloped, each encoded (CryptMsgOpenToEncode)
 * and decoded (CryptMsgOpenToDecode), whole or streamed (CMSG_STREAM_INFO).
 *
 * Encoding builds DER the way Windows lays it out (sorted SET OFs, NULL algorithm parameters,
 * an empty OID before the first update). Streamed encoding writes BER through the callback:
 * data messages definite-length when the content length is known, everything else with
 * indefinite lengths around the content, which arrives in OCTET STRING chunks.
 *
 * Decoding runs one incremental BER walker over the input for both modes: a non-streamed message
 * is fed to it whole at the final update, a streamed one as the pieces come. Content octets go to
 * the stream callback (streamed) or into the message (whole); the rest (certificates, CRLs,
 * signer and recipient infos) is kept for CryptMsgGetParam and CryptMsgControl.
 *
 * Keys: signing and decrypting use the private key of a CSP container (hCryptProv + dwKeySpec)
 * or an NCrypt key (CERT_NCRYPT_KEY_SPEC); key transport is RSA (PKCS #1 v1.5 or OAEP), content
 * encryption RC2, RC4, DES, 3DES or AES in CBC mode. Signatures are RSA PKCS #1 v1.5 or ECDSA.
 */
#include "crypt_cmsg_internal.h"
#include "util/code_ptr.h"
#include "util/guest_probe.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include <new>
#include <unordered_set>

namespace tt_cmsg {
/* ---- DER building ---- */

bytes oid_der(const std::string &oid)   /* an empty OID encodes as 06 00 (as Windows does before the first update) */
{
    if (oid.empty()) return bytes{ 0x06, 0x00 };
    return der_oid(oid.c_str());
}
bytes algid_der(const algid_t &a)   /* AlgorithmIdentifier, NULL parameters when there are none */
{
    bytes v = oid_der(a.oid);
    if (a.par.empty()) { v.push_back(0x05); v.push_back(0x00); } else append(v, a.par);
    return der_wrap(0x30, v);
}
/* INTEGER of a little-endian two's complement blob, minimal (CRYPT_INTEGER_BLOB) */
bytes int_le_der(const BYTE *le, size_t n)
{
    bytes be(le, le + n);
    std::reverse(be.begin(), be.end());
    size_t s = 0;
    while (s + 1 < be.size() && ((be[s] == 0 && !(be[s + 1] & 0x80)) || (be[s] == 0xFF && (be[s + 1] & 0x80)))) s++;
    bytes v(be.begin() + (long)s, be.end());
    if (v.empty()) v.push_back(0);
    return der_wrap(0x02, v);
}
bytes set_of(std::vector<bytes> items, BYTE tag)   /* DER SET OF: the encodings in ascending order */
{
    std::sort(items.begin(), items.end(), [](const bytes &a, const bytes &b) {
        int c = memcmp(a.data(), b.data(), std::min(a.size(), b.size()));
        return c ? c < 0 : a.size() < b.size();
    });
    bytes v;
    for (auto &i : items) append(v, i);
    return der_wrap(tag, v);
}
bytes attrs_der(const std::vector<attr_t> &attrs, BYTE tag)
{
    std::vector<bytes> items;
    for (auto &a : attrs) { bytes v = oid_der(a.oid); append(v, set_of(a.vals)); items.push_back(der_wrap(0x30, v)); }
    return set_of(items, tag);
}
bytes octets_der(const BYTE *d, size_t n) { bytes o; der_put(o, 0x04, d, n); return o; }
bool oid_ok(const char *oid) { std::string s; bytes c; return oid && tt_peek_guest_astr(oid, s) && oid_encode(s.c_str(), c); }

/* reading */
bool read_algid(const tlv &t, algid_t &a, DWORD *err)
{
    if (t.tag != 0x30) { *err = E_ASN1_BADTAG; return false; }
    der_reader r(t.v, t.len); tlv o, p;
    if (!r.expect(0x06, o)) { *err = r.err; return false; }
    a.oid = oid_decode(o.v, o.len);
    a.par.clear();
    if (r.more()) { if (!r.next(p)) { *err = r.err; return false; } a.par.assign(p.start, p.start + p.total); }
    return true;
}
bool read_attrs(const tlv &t, std::vector<attr_t> &out, DWORD *err)   /* SET OF Attribute (any tag) */
{
    der_reader r(t.v, t.len); tlv a;
    while (r.more()) {
        if (!r.expect(0x30, a)) { *err = r.err; return false; }
        der_reader ra(a.v, a.len); tlv o, s, v;
        if (!ra.expect(0x06, o) || !ra.expect(0x31, s)) { *err = ra.err; return false; }
        attr_t at; at.oid = oid_decode(o.v, o.len);
        der_reader rv(s.v, s.len);
        while (rv.more()) { if (!rv.next(v)) { *err = rv.err; return false; } at.vals.emplace_back(v.start, v.start + v.total); }
        out.push_back(std::move(at));
    }
    return true;
}
/* the value of an OCTET STRING, primitive or constructed (BER) */
bool octets_value(const tlv &t, bytes &out)
{
    if (t.tag == 0x04 || t.tag == 0x80) {
        size_t need = 0;
        if (__builtin_add_overflow(out.size(), t.len, &need) || !tt::try_vec_grow(out, need)) return false;
        out.insert(out.end(), t.v, t.v + t.len);
        return true;
    }
    if ((t.tag != 0x24 && t.tag != 0xA0) || tt_stack_ends(32768)) return false;
    der_reader r(t.v, t.len); tlv c;
    while (r.more()) { if (!r.next(c) || !octets_value(c, out)) return false; }
    return true;
}
bool same_serial(const BYTE *a, DWORD na, const BYTE *b, DWORD nb)   /* little-endian, ignoring high zero bytes */
{
    while (na > 1 && !a[na - 1]) na--;
    while (nb > 1 && !b[nb - 1]) nb--;
    return na == nb && !memcmp(a, b, na);
}
/* a name holding just szOID_KEYID_RDN = keyId: how CMSG_SIGNER_INFO and CERT_INFO show a key identifier */
bytes keyid_name(const bytes &keyid)
{
    bytes atv = der_oid(OID_KEYID_RDN);
    der_put(atv, 0x04, keyid);
    bytes rdn = der_wrap(0x31, der_wrap(0x30, atv));
    return der_wrap(0x30, rdn);
}

/* ---- hashing and keys ---- */
/* RC2, RC4 and single DES: OpenSSL's legacy provider in a private library context (cr::cipher_fetch) */
EVP_CIPHER *cipher_fetch(const char *name) { return cr::cipher_fetch(name); }
const EVP_MD *hash_md(const std::string &oid)   /* MD5 and the SHA family: OpenSSL's default provider */
{
    return oid.empty() ? nullptr : md_of_oid(oid.c_str());
}
/* the private key behind a CSP handle and key spec, or an NCrypt key handle (referenced) */
EVP_PKEY *private_key(ULONG_PTR h, DWORD spec, DWORD def_spec)
{
    if (spec == NCRYPT_SPEC || ncrypt_is_key(h)) return ncrypt_key_pkey(h);
    if (!capi_is_prov(h)) return nullptr;
    if (spec) return capi_prov_key(h, spec);
    EVP_PKEY *k = capi_prov_key(h, def_spec);
    return k ? k : capi_prov_key(h, def_spec == 2 ? 1 : 2);
}
bool pkey_sign(EVP_PKEY *k, const EVP_MD *md, const bytes &digest, bytes &sig)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
    size_t l = 0;
    bool ok = c && EVP_PKEY_sign_init(c) == 1 && (EVP_PKEY_get_base_id(k) != EVP_PKEY_RSA || EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING) == 1) &&
              EVP_PKEY_CTX_set_signature_md(c, md) == 1 && EVP_PKEY_sign(c, NULL, &l, digest.data(), digest.size()) == 1;
    if (ok) { sig.resize(l); ok = EVP_PKEY_sign(c, sig.data(), &l, digest.data(), digest.size()) == 1; sig.resize(l); }
    EVP_PKEY_CTX_free(c);
    return ok;
}
bool pkey_verify(EVP_PKEY *k, const EVP_MD *md, const bytes &digest, const bytes &sig)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
    bool is_rsa = EVP_PKEY_get_base_id(k) == EVP_PKEY_RSA;
    bool ok = c && EVP_PKEY_verify_init(c) == 1 && (!is_rsa || EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING) == 1) &&
              EVP_PKEY_CTX_set_signature_md(c, md) == 1 && EVP_PKEY_verify(c, sig.data(), sig.size(), digest.data(), digest.size()) == 1;
    EVP_PKEY_CTX_free(c);
    if (!ok && is_rsa && !digest.empty()) {
        /* Raw PKCS#1 v1.5 without DigestInfo (legacy VeriSign/Symantec Authenticode countersignatures). */
        EVP_PKEY_CTX *rc = EVP_PKEY_CTX_new(k, NULL);
        ok = rc && EVP_PKEY_verify_init(rc) == 1 &&
             EVP_PKEY_CTX_set_rsa_padding(rc, RSA_PKCS1_PADDING) == 1 &&
             EVP_PKEY_verify(rc, sig.data(), sig.size(), digest.data(), digest.size()) == 1;
        EVP_PKEY_CTX_free(rc);
    }
    if (!ok && is_rsa) {
        EVP_PKEY_CTX *pc = EVP_PKEY_CTX_new(k, NULL);
        ok = pc && EVP_PKEY_verify_init(pc) == 1 &&
             EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING) > 0 &&
             EVP_PKEY_CTX_set_signature_md(pc, md) > 0 &&
             EVP_PKEY_CTX_set_rsa_mgf1_md(pc, md) > 0 &&
             EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, RSA_PSS_SALTLEN_AUTO) > 0 &&
             EVP_PKEY_verify(pc, sig.data(), sig.size(), digest.data(), digest.size()) == 1;
        EVP_PKEY_CTX_free(pc);
    }
    return ok;
}
/* ---- content encryption ---- */
/* the cipher of a content-encryption algorithm OID; with params (decoding) the IV and RC2 key bits */
bool cipher_of(const algid_t &a, content_cipher &c, bytes *iv, DWORD *err)
{
    c.oid = a.oid;
    if (a.oid == "1.2.840.113549.3.4") { c.name = "RC4"; c.keylen = 16; }
    else if (a.oid == "1.2.840.113549.3.2") { c.name = "RC2-CBC"; c.keylen = 16; c.ivlen = 8; c.rc2_bits = 128; }
    else if (a.oid == "1.3.14.3.2.7") { c.name = "DES-CBC"; c.keylen = 8; c.ivlen = 8; }
    else if (a.oid == "1.2.840.113549.3.7") { c.name = "DES-EDE3-CBC"; c.keylen = 24; c.ivlen = 8; }
    else if (a.oid == "2.16.840.1.101.3.4.1.2") { c.name = "AES-128-CBC"; c.keylen = 16; c.ivlen = 16; }
    else if (a.oid == "2.16.840.1.101.3.4.1.22") { c.name = "AES-192-CBC"; c.keylen = 24; c.ivlen = 16; }
    else if (a.oid == "2.16.840.1.101.3.4.1.42") { c.name = "AES-256-CBC"; c.keylen = 32; c.ivlen = 16; }
    else { *err = E_UNKNOWN_ALGO; return false; }
    if (!iv) return true;
    iv->clear();
    tlv t;
    if (c.rc2_bits) {   /* RC2CBCParameter ::= SEQUENCE { version INTEGER OPTIONAL, iv OCTET STRING } */
        if (a.par.empty() || !der_read(a.par.data(), a.par.size(), t, err) || t.tag != 0x30) { *err = E_ASN1_BADTAG; return false; }
        der_reader r(t.v, t.len); tlv v, o;
        if (r.peek() == 0x02) {
            if (!r.next(v) || v.len > 4) { *err = E_ASN1_CORRUPT; return false; }
            long ver = 0; for (size_t i = 0; i < v.len; i++) ver = ver << 8 | v.v[i];
            c.rc2_bits = ver == 160 ? 40 : ver == 120 ? 64 : ver == 58 ? 128 : ver >= 256 ? (int)ver : 32;
        }
        if (!r.expect(0x04, o) || o.len != 8) { *err = r.err ? r.err : E_ASN1_CORRUPT; return false; }
        iv->assign(o.v, o.v + o.len);
    } else if (c.ivlen) {
        if (a.par.empty() || !der_read(a.par.data(), a.par.size(), t, err) || t.tag != 0x04 || t.len != c.ivlen) { *err = E_ASN1_BADTAG; return false; }
        iv->assign(t.v, t.v + t.len);
    }
    return true;
}
EVP_CIPHER_CTX *cipher_start(const content_cipher &c, const bytes &key, const bytes &iv, bool enc, DWORD *err)
{
    EVP_CIPHER *ci = cipher_fetch(c.name);
    EVP_CIPHER_CTX *x = ci ? EVP_CIPHER_CTX_new() : nullptr;
    bool ok = x && EVP_CipherInit_ex(x, ci, NULL, NULL, NULL, enc) == 1 && EVP_CIPHER_CTX_set_key_length(x, (int)key.size()) == 1;
    if (ok && c.rc2_bits) ok = EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_SET_RC2_KEY_BITS, c.rc2_bits, NULL) > 0;
    if (ok) ok = EVP_CipherInit_ex(x, NULL, NULL, key.data(), iv.empty() ? NULL : iv.data(), enc) == 1;
    EVP_CIPHER_free(ci);
    if (!ok) { EVP_CIPHER_CTX_free(x); *err = NTE_BAD_KEY_; return nullptr; }
    return x;
}
bool cipher_run(EVP_CIPHER_CTX *x, const BYTE *d, size_t n, bytes &out)
{
    while (n) {   /* in pieces: EVP takes int lengths, and out grows by what each piece gives */
        size_t k = std::min(n, (size_t)1 << 20), at = out.size();
        out.resize(at + k + 32);
        int l = 0;
        if (EVP_CipherUpdate(x, out.data() + at, &l, d, (int)k) != 1) { out.resize(at); return false; }
        out.resize(at + (size_t)l);
        d += k; n -= k;
    }
    return true;
}
bool cipher_end(EVP_CIPHER_CTX *x, bytes &out)
{
    size_t at = out.size();
    out.resize(at + 32);
    int l = 0;
    bool ok = EVP_CipherFinal_ex(x, out.data() + at, &l) == 1;
    out.resize(at + (ok ? (size_t)l : 0));
    return ok;
}
/* RSAES-OAEP-params (RFC 4055): hashAlgorithm [0] (SHA-1), maskGenAlgorithm [1] (MGF1 with SHA-1),
 * pSourceAlgorithm [2] (pSpecified, empty label); absent or NULL parameters are all defaults */
bool oaep_params(const bytes &par, const EVP_MD **md, const EVP_MD **mgf, bytes &label, DWORD *err)
{
    *md = *mgf = EVP_sha1(); label.clear();
    if (par.empty()) return true;
    tlv t;
    if (!der_read(par.data(), par.size(), t, err)) return false;
    if (t.tag == 0x05 && !t.len) return true;
    if (t.tag != 0x30) { *err = E_ASN1_BADTAG; return false; }
    der_reader r(t.v, t.len); tlv x, a;
    int last = -1;
    while (r.more()) {
        if (!r.next(x)) { *err = r.err; return false; }
        int n = x.tag - 0xA0;
        if (n < 0 || n > 2 || n <= last) { *err = E_ASN1_BADTAG; return false; }
        last = n;
        algid_t al;
        if (!der_read(x.v, x.len, a, err) || !read_algid(a, al, err)) return false;
        if (n == 0) { if (!(*md = hash_md(al.oid))) { *err = NTE_BAD_ALGID_; return false; } continue; }
        if (n == 1) {   /* id-mgf1, its hash as the parameter */
            algid_t h; tlv ht;
            if (al.oid != "1.2.840.113549.1.1.8" || !der_read(al.par.data(), al.par.size(), ht, err) || !read_algid(ht, h, err) || !(*mgf = hash_md(h.oid))) {
                if (!*err || al.oid != "1.2.840.113549.1.1.8") *err = NTE_BAD_ALGID_;
                return false;
            }
            continue;
        }
        tlv lt;   /* id-pSpecified, the label as an OCTET STRING */
        if (al.oid != "1.2.840.113549.1.1.9" || !der_read(al.par.data(), al.par.size(), lt, err) || lt.tag != 0x04) { *err = NTE_BAD_ALGID_; return false; }
        label.assign(lt.v, lt.v + lt.len);
    }
    return true;
}
/* key transport: RSA PKCS #1 v1.5 (rsaEncryption) or OAEP with the algorithm's parameters */
bool key_transport(EVP_PKEY *k, const algid_t &alg, bool enc, const bytes &in, bytes &out, DWORD *err)
{
    bool oaep = alg.oid == OID_RSA_OAEP;
    const EVP_MD *omd = nullptr, *mgf = nullptr; bytes label;
    if (oaep && !oaep_params(alg.par, &omd, &mgf, label, err)) return false;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
    size_t l = 0;
    bool ok = c && (enc ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c)) == 1 &&
              EVP_PKEY_CTX_set_rsa_padding(c, oaep ? RSA_PKCS1_OAEP_PADDING : RSA_PKCS1_PADDING) == 1;
    if (ok && oaep) {
        ok = EVP_PKEY_CTX_set_rsa_oaep_md(c, omd) == 1 && EVP_PKEY_CTX_set_rsa_mgf1_md(c, mgf) == 1;
        if (ok && !label.empty()) {   /* the context takes the label over */
            void *lb = OPENSSL_memdup(label.data(), label.size());
            ok = lb && EVP_PKEY_CTX_set0_rsa_oaep_label(c, lb, (int)label.size()) == 1;
            if (!ok) OPENSSL_free(lb);
        }
    }
    if (ok) ok = (enc ? EVP_PKEY_encrypt(c, NULL, &l, in.data(), in.size()) : EVP_PKEY_decrypt(c, NULL, &l, in.data(), in.size())) == 1;
    if (ok) {
        out.resize(l);
        ok = (enc ? EVP_PKEY_encrypt(c, out.data(), &l, in.data(), in.size()) : EVP_PKEY_decrypt(c, out.data(), &l, in.data(), in.size())) == 1;
        out.resize(ok ? l : 0);
    }
    EVP_PKEY_CTX_free(c);
    if (!ok) *err = enc ? NTE_BAD_KEY_ : NTE_BAD_DATA__;
    return ok;
}

/* ---- the parts of messages ---- */
bytes signer_der(const signer_t &s)
{
    bytes v = der_int(s.version);
    if (s.id_choice == 2) der_put(v, 0x80, s.keyid);
    else { bytes is = s.issuer; append(is, int_le_der(s.serial.data(), s.serial.size())); der_put(v, 0x30, is); }
    append(v, algid_der(s.hash));
    if (!s.auth_raw.empty()) append(v, s.auth_raw);   /* re-encoding a decoded signer: the signed bytes stay */
    else if (!s.auth.empty()) append(v, attrs_der(s.auth, 0xA0));
    append(v, algid_der(s.enc));
    der_put(v, 0x04, s.sig);
    if (!s.unauth_dirty && !s.unauth_raw.empty()) append(v, s.unauth_raw);   /* as received (order and encoding) */
    else if (!s.unauth.empty()) append(v, attrs_der(s.unauth, 0xA1));
    return der_wrap(0x30, v);
}
bool read_signer(const tlv &t, signer_t &s, DWORD *err)
{
    if (t.tag != 0x30) { *err = E_ASN1_BADTAG; return false; }
    der_reader r(t.v, t.len); tlv x;
    if (!r.expect(0x02, x) || x.len > 4) { *err = r.err ? r.err : E_ASN1_LARGE; return false; }
    s.version = 0; for (size_t i = 0; i < x.len; i++) s.version = s.version << 8 | x.v[i];
    if (!r.next(x)) { *err = r.err; return false; }
    if (x.tag == 0x30) {
        der_reader ri(x.v, x.len); tlv is, sn;
        if (!ri.expect(0x30, is) || !ri.expect(0x02, sn)) { *err = ri.err; return false; }
        s.id_choice = 1; s.issuer.assign(is.start, is.start + is.total);
        s.serial.assign(sn.v, sn.v + sn.len); std::reverse(s.serial.begin(), s.serial.end());
    } else if (x.tag == 0x80) { s.id_choice = 2; s.keyid.assign(x.v, x.v + x.len); }
    else { *err = E_ASN1_BADTAG; return false; }
    if (!r.next(x) || !read_algid(x, s.hash, err)) { if (r.err) *err = r.err; return false; }
    if (r.peek() == 0xA0) {
        if (!r.next(x) || !read_attrs(x, s.auth, err)) { if (r.err) *err = r.err; return false; }
        s.auth_raw.assign(x.start, x.start + x.total);
    }
    if (!r.next(x) || !read_algid(x, s.enc, err)) { if (r.err) *err = r.err; return false; }
    if (!r.expect(0x04, x)) { *err = r.err; return false; }
    s.sig.assign(x.v, x.v + x.len);
    if (r.peek() == 0xA1) {
        if (!r.next(x) || !read_attrs(x, s.unauth, err)) { if (r.err) *err = r.err; return false; }
        s.unauth_raw.assign(x.start, x.start + x.total);
    }
    return true;
}
/* the hash of what a signer signed: its authenticated attributes as they came, the [0] tag replaced by
 * SET OF (RFC 5652 5.4; Windows hashes the received bytes, it does not re-encode them) */
bytes auth_attrs_hash(const signer_t &s, const EVP_MD *md)
{
    bytes a = s.auth_raw.empty() ? attrs_der(s.auth, 0x31) : s.auth_raw;
    a[0] = 0x31;
    BYTE h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    if (EVP_Digest(a.data(), a.size(), h, &hl, md, NULL) != 1) hl = 0;
    return bytes(h, h + hl);
}
bytes recipient_der(const recipient_t &r)   /* key transport (the encoder makes no others) */
{
    bytes v = der_int(r.version);
    if (r.id_choice == 2) der_put(v, 0x80, r.keyid);
    else { bytes is = r.issuer; append(is, int_le_der(r.serial.data(), r.serial.size())); der_put(v, 0x30, is); }
    append(v, algid_der(r.alg));
    der_put(v, 0x04, r.key);
    return der_wrap(0x30, v);
}
bool read_version(der_reader &r, DWORD &v, DWORD *err)
{
    tlv x;
    if (!r.expect(0x02, x) || x.len > 4) { *err = r.err ? r.err : E_ASN1_LARGE; return false; }
    v = 0; for (size_t i = 0; i < x.len; i++) v = v << 8 | x.v[i];
    return true;
}
bool read_issuer_serial(const tlv &x, bytes &issuer, bytes &serial, DWORD *err)   /* IssuerAndSerialNumber; serial little-endian */
{
    der_reader ri(x.v, x.len); tlv is, sn;
    if (!ri.expect(0x30, is) || !ri.expect(0x02, sn)) { *err = ri.err; return false; }
    issuer.assign(is.start, is.start + is.total);
    serial.assign(sn.v, sn.v + sn.len); std::reverse(serial.begin(), serial.end());
    return true;
}
bool read_kari(const tlv &t, recipient_t &rc, DWORD *err)
{
    der_reader r(t.v, t.len); tlv x, o;
    if (!read_version(r, rc.version, err)) return false;
    if (!r.expect(0xA0, x)) { *err = r.err; return false; }   /* originator [0] EXPLICIT */
    der_reader ro(x.v, x.len);
    if (!ro.next(o)) { *err = ro.err; return false; }
    if (o.tag == 0x30) { rc.orig_choice = 1; rc.orig_id = 1; if (!read_issuer_serial(o, rc.orig_issuer, rc.orig_serial, err)) return false; }
    else if (o.tag == 0x80) { rc.orig_choice = 1; rc.orig_id = 2; rc.orig_keyid.assign(o.v, o.v + o.len); }
    else if (o.tag == 0xA1) {   /* OriginatorPublicKey: algorithm, BIT STRING */
        der_reader rk(o.v, o.len); tlv a, b;
        if (!rk.next(a) || !read_algid(a, rc.orig_alg, err) || !rk.expect(0x03, b) || !b.len) { if (rk.err) *err = rk.err; else if (!*err) *err = E_ASN1_CORRUPT; return false; }
        rc.orig_choice = 2; rc.orig_pub.assign(b.v + 1, b.v + b.len);
    } else { *err = E_ASN1_BADTAG; return false; }
    if (r.peek() == 0xA1) {   /* ukm [1] EXPLICIT OCTET STRING */
        tlv u, uo;
        if (!r.next(u)) { *err = r.err; return false; }
        der_reader ru(u.v, u.len);
        if (!ru.expect(0x04, uo)) { *err = ru.err; return false; }
        rc.ukm.assign(uo.v, uo.v + uo.len);
    }
    if (!r.next(x) || !read_algid(x, rc.alg, err)) { if (r.err) *err = r.err; return false; }
    if (!r.expect(0x30, x)) { *err = r.err; return false; }
    der_reader rs(x.v, x.len); tlv e;
    while (rs.more()) {
        if (!rs.expect(0x30, e)) { *err = rs.err; return false; }
        der_reader re(e.v, e.len); tlv id, k; rek_t rk;
        if (!re.next(id)) { *err = re.err; return false; }
        if (id.tag == 0x30) { if (!read_issuer_serial(id, rk.issuer, rk.serial, err)) return false; }
        else if (id.tag == 0xA0) {   /* rKeyId: subjectKeyIdentifier, date OPTIONAL, other OPTIONAL */
            der_reader rr(id.v, id.len); tlv ki, d;
            if (!rr.expect(0x04, ki)) { *err = rr.err; return false; }
            rk.id_choice = 2; rk.keyid.assign(ki.v, ki.v + ki.len);
            if (rr.peek() == 0x18) { if (!rr.next(d)) { *err = rr.err; return false; } rk.date.assign(d.start, d.start + d.total); }
        } else { *err = E_ASN1_BADTAG; return false; }
        if (!re.expect(0x04, k)) { *err = re.err; return false; }
        rk.key.assign(k.v, k.v + k.len);
        rc.reks.push_back(std::move(rk));
    }
    return true;
}
bool read_kekri(const tlv &t, recipient_t &rc, DWORD *err)
{
    der_reader r(t.v, t.len); tlv x, ki, d;
    if (!read_version(r, rc.version, err)) return false;
    if (!r.expect(0x30, x)) { *err = r.err; return false; }   /* KEKIdentifier: keyIdentifier, date OPTIONAL, other OPTIONAL */
    der_reader rk(x.v, x.len);
    if (!rk.expect(0x04, ki)) { *err = rk.err; return false; }
    rc.keyid.assign(ki.v, ki.v + ki.len);
    if (rk.peek() == 0x18) { if (!rk.next(d)) { *err = rk.err; return false; } rc.date.assign(d.start, d.start + d.total); }
    if (!r.next(x) || !read_algid(x, rc.alg, err)) { if (r.err) *err = r.err; return false; }
    if (!r.expect(0x04, x)) { *err = r.err; return false; }
    rc.key.assign(x.v, x.v + x.len);
    return true;
}
bool read_recipient(const tlv &t, recipient_t &rc, DWORD *err)
{
    switch (t.tag) {
    case 0xA1: rc.choice = RC_KEY_AGREE; return read_kari(t, rc, err);
    case 0xA2: rc.choice = RC_MAIL_LIST; return read_kekri(t, rc, err);
    case 0xA3: rc.choice = RC_PASSWORD; return true;   /* kept as a count only (Windows has no structure for it) */
    case 0xA4: rc.choice = RC_OTHER; return true;
    case 0x30: break;
    default: *err = E_ASN1_BADTAG; return false;
    }
    der_reader r(t.v, t.len); tlv x;
    if (!read_version(r, rc.version, err)) return false;
    if (!r.next(x)) { *err = r.err; return false; }
    if (x.tag == 0x30) { rc.id_choice = 1; if (!read_issuer_serial(x, rc.issuer, rc.serial, err)) return false; }
    else if (x.tag == 0x80) { rc.id_choice = 2; rc.keyid.assign(x.v, x.v + x.len); }
    else { *err = E_ASN1_BADTAG; return false; }
    if (!r.next(x) || !read_algid(x, rc.alg, err)) { if (r.err) *err = r.err; return false; }
    if (!r.expect(0x04, x)) { *err = r.err; return false; }
    rc.key.assign(x.v, x.v + x.len);
    return true;
}

/* ---- live message handle table (prevents bogus-handle deref, double-free, and concurrent-close UAF) ---- */
static pthread_mutex_t msg_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> *msg_handles;

bool msg_register(msg_t *m)
{
    tt::ScopedLock l(msg_lock);
    alignas(std::unordered_set<void *>) static unsigned char buf[sizeof(std::unordered_set<void *>)];
    if (!msg_handles) msg_handles = new (buf) std::unordered_set<void *>();
    if (!tt::try_hash_insert_probe(*msg_handles)) return false;
    msg_handles->insert(m);
    return true;
}
msg_t *msg_get(void *h)
{
    if (!h) return nullptr;
    tt::ScopedLock l(msg_lock);
    if (!msg_handles || !msg_handles->count(h)) return nullptr;
    msg_t *m = (msg_t *)h;
    __atomic_add_fetch(&m->refs, 1, __ATOMIC_ACQ_REL);
    return m;
}
void msg_put(msg_t *m)
{
    if (!m || __atomic_sub_fetch(&m->refs, 1, __ATOMIC_ACQ_REL) > 0) return;
    typedef BOOL (WINAPI *rel_t)(ULONG_PTR, DWORD);
    auto release = [](ULONG_PTR p) {
        if (!p) return;
        if (ncrypt_is_key(p)) api<LONG (WINAPI *)(ULONG_PTR)>("ncrypt", "NCryptFreeObject")(p);
        else if (capi_is_prov(p)) api<rel_t>("advapi32", "CryptReleaseContext")(p, 0);
    };
    /* each handle once (bug guard: signers sharing a provider would release it twice) */
    std::vector<ULONG_PTR> rel(m->release_provs);
    if (m->release_prov) rel.push_back(m->release_prov);
    std::sort(rel.begin(), rel.end());
    rel.erase(std::unique(rel.begin(), rel.end()), rel.end());
    for (ULONG_PTR p : rel) release(p);
    tt::kill_magic(m->magic);
    delete m;
}
void *msg_dup(void *h)
{
    if (!h) return nullptr;
    tt::ScopedLock l(msg_lock);
    if (msg_handles && msg_handles->count(h)) ((msg_t *)h)->handles++;
    return h;
}
void msg_close_handle(void *h)
{
    if (!h) return;
    msg_t *drop = nullptr;
    {
        tt::ScopedLock l(msg_lock);
        if (!msg_handles) return;
        auto it = msg_handles->find(h);
        if (it == msg_handles->end()) return;
        msg_t *m = (msg_t *)h;
        if (--m->handles == 0) {
            msg_handles->erase(it);
            drop = m;
        }
    }
    if (drop) msg_put(drop);
}

/* ---- the decoder: an incremental BER walker ---- */

/* the stream callback; STATUS_ACCESS_VIOLATION without one (Windows faults on it) */
bool emit(msg_t *m, const BYTE *d, size_t n, bool final)
{
    if (!m->si.pfnStreamOutput) return fail(STATUS_ACCESS_VIOLATION_);
    if (!tt_code_callable((const void *)m->si.pfnStreamOutput)) { m->raised = true; return fail(STATUS_ACCESS_VIOLATION_); }
    struct call { const STREAM_INFO_ *si; const BYTE *d; DWORD n; BOOL final, ok; } c = { &m->si, d, (DWORD)n, final, FALSE };
    DWORD code = 0;
    if (tt_seh_guard([](void *p) { call *a = (call *)p; tt::AppCall app; a->ok = a->si->pfnStreamOutput(a->si->pvArg, (BYTE *)a->d, a->n, a->final); },
                     &c, nullptr, nullptr, &code)) return c.ok;
    m->raised = true;   /* as on Windows: the update fails with the exception's code (an access violation's is C0000005) */
    return fail(code);
}
bool emit(msg_t *m, const bytes &b, bool final) { return emit(m, b.data(), b.size(), final); }

/* the content of a decoded message as it arrives */
bool content_in(msg_t *m, const BYTE *d, size_t n)
{
    m->content_seen = true;
    switch (m->type) {
    case M_SIGNED: for (auto &h : m->digests) h.second->update(d, n); break;
    case M_HASHED: m->hash.update(d, n); break;
    case M_ENVELOPED:
        if (m->cx) {
            bytes out;
            if (!cipher_run(m->cx, d, n, out)) return fail(NTE_BAD_DATA__);
            if (m->streamed) return out.empty() || emit(m, out);
            append(m->content, out);
            return true;
        }
        m->encrypted.insert(m->encrypted.end(), d, d + n);
        return true;
    }
    if (m->streamed) return !n || emit(m, d, n, false);
    m->content.insert(m->content.end(), d, d + n);
    return true;
}
/* the end of the content */
bool content_end(msg_t *m)
{
    if (m->content_ended) return true;
    m->content_ended = true;
    if (m->type == M_ENVELOPED) {
        if (!m->cx) return true;   /* decrypted later */
        bytes out;
        if (!cipher_end(m->cx, out)) return fail(NTE_BAD_DATA__);
        EVP_CIPHER_CTX_free(m->cx); m->cx = nullptr;
        if (m->streamed) return emit(m, out, true);
        append(m->content, out);
        return true;
    }
    if (m->streamed) return emit(m, nullptr, 0, true);
    return true;
}

/* BER header at p: 1 read, 0 more data needed, -1 bad */
int ber_header(const BYTE *p, size_t n, BYTE *tag, size_t *hl, size_t *len, bool *indef, DWORD *err)
{
    if (n < 2) return 0;
    *tag = p[0];
    if ((p[0] & 0x1F) == 0x1F) { *err = E_ASN1_BADTAG; return -1; }
    *indef = false;
    if (p[1] < 0x80) { *len = p[1]; *hl = 2; return 1; }
    if (p[1] == 0x80) { if (!(p[0] & 0x20)) { *err = E_ASN1_CORRUPT; return -1; } *indef = true; *len = 0; *hl = 2; return 1; }
    unsigned nl = p[1] & 0x7F;
    if (nl > 4) { *err = E_ASN1_CORRUPT; return -1; }   /* as crypt_asn1.cpp der_read */
    if (n < 2 + nl) return 0;
    size_t l = 0;
    for (unsigned i = 0; i < nl; i++) l = l << 8 | p[2 + i];
    *len = l; *hl = 2 + nl;
    return 1;
}

bool set_type_from_oid(msg_t *m, const std::string &oid)
{
    if (oid == OID_DATA) m->type = M_DATA;
    else if (oid == OID_SIGNED) m->type = M_SIGNED;
    else if (oid == OID_ENVELOPED) m->type = M_ENVELOPED;
    else if (oid == OID_DIGESTED) m->type = M_HASHED;
    else return fail(E_INVALID_MSG_TYPE);
    return true;
}
bool start_digests(msg_t *m)
{
    for (auto &a : m->digest_algs) {
        if (m->digests.count(a.oid)) continue;
        const EVP_MD *md = hash_md(a.oid);
        if (!md) continue;   /* a signer with it cannot be verified */
        hasher *h = new (std::nothrow) hasher;
        if (!h || !h->init(md)) { delete h; continue; }
        m->digests[a.oid] = h;
    }
    return true;
}
/* a complete element of the message (anything but content): keep what it says */
bool element(msg_t *m, role parent, unsigned index, const tlv &t)
{
    DWORD err = 0;
    switch (parent) {
    case R_CI:
        if (index != 0 || t.tag != 0x06) return fail(E_ASN1_BADTAG);
        if (!set_type_from_oid(m, oid_decode(t.v, t.len))) m->bad_oid = true;   /* reported after the [0] is checked */
        return true;
    case R_SD:
        if (index == 0) {
            if (t.tag != 0x02 || t.len > 4) return fail(E_ASN1_BADTAG);
            m->version = 0; for (size_t i = 0; i < t.len; i++) m->version = m->version << 8 | t.v[i];
            return true;
        }
        if (index == 1) {
            if (t.tag != 0x31) return fail(E_ASN1_BADTAG);
            der_reader r(t.v, t.len); tlv a;
            while (r.more()) { algid_t al; if (!r.next(a) || !read_algid(a, al, &err)) return fail(r.err ? r.err : err); m->digest_algs.push_back(al); }
            return start_digests(m);
        }
        if (t.tag == 0xA0 || t.tag == 0xA1) {   /* certificates / CRLs (any of the choices, kept as they are) */
            der_reader r(t.v, t.len); tlv c;
            while (r.more()) { if (!r.next(c)) return fail(r.err); (t.tag == 0xA0 ? m->certs : m->crls).emplace_back(c.start, c.start + c.total); }
            return true;
        }
        if (t.tag == 0x31) {
            der_reader r(t.v, t.len); tlv s;
            while (r.more()) { signer_t si; if (!r.next(s) || !read_signer(s, si, &err)) return fail(r.err ? r.err : err); m->signers.push_back(std::move(si)); }
            return true;
        }
        return fail(E_ASN1_BADTAG);
    case R_ENCAP:
        if (index != 0 || t.tag != 0x06) return fail(E_ASN1_BADTAG);
        m->inner = oid_decode(t.v, t.len);
        return true;
    case R_ENCAP_X: {   /* non-data inner content: its value is what is signed */
        m->has_content = true;
        const BYTE *v = t.v; size_t n = t.len;
        for (auto &h : m->digests) h.second->update(v, n);
        m->content_seen = true;
        m->content_tlv = true;
        if (m->streamed) return emit(m, t.start, t.total, false);
        m->content.assign(t.start, t.start + t.total);
        return true;
    }
    case R_ED:
        if (index == 0) {
            if (t.tag != 0x02 || t.len > 4) return fail(E_ASN1_BADTAG);
            m->version = 0; for (size_t i = 0; i < t.len; i++) m->version = m->version << 8 | t.v[i];
            return true;
        }
        if (t.tag == 0xA0) {   /* OriginatorInfo ::= SEQUENCE { [0] certs OPTIONAL, [1] crls OPTIONAL } (IMPLICIT) */
            der_reader r(t.v, t.len); tlv x, c;
            while (r.more()) {
                if (!r.next(x)) return fail(r.err);
                if (x.tag != 0xA0 && x.tag != 0xA1) return fail(E_ASN1_BADTAG);
                der_reader rc(x.v, x.len);
                while (rc.more()) { if (!rc.next(c)) return fail(rc.err); (x.tag == 0xA0 ? m->certs : m->crls).emplace_back(c.start, c.start + c.total); }
            }
            return true;
        }
        if (t.tag == 0x31) {
            der_reader r(t.v, t.len); tlv x;
            while (r.more()) { recipient_t rc; if (!r.next(x) || !read_recipient(x, rc, &err)) return fail(r.err ? r.err : err); m->recipients.push_back(std::move(rc)); }
            m->have_recipients = true;
            return true;
        }
        if (t.tag == 0xA1) return read_attrs(t, m->unprotected, &err) || fail(err);
        return fail(E_ASN1_BADTAG);
    case R_ECI:
        if (index == 0) { if (t.tag != 0x06) return fail(E_ASN1_BADTAG); m->inner = oid_decode(t.v, t.len); return true; }
        if (index == 1) {
            if (!read_algid(t, m->ce_alg, &err)) return fail(err);
            m->have_ce = true;
            if (!m->pending_key.empty()) {   /* CMSG_CTRL_DECRYPT came first: the cipher starts now */
                bytes iv;
                if (!cipher_of(m->ce_alg, m->cc, &iv, &err)) return fail(err);
                m->cx = cipher_start(m->cc, m->pending_key, iv, false, &err);
                OPENSSL_cleanse(m->pending_key.data(), m->pending_key.size()); m->pending_key.clear();
                if (!m->cx) return fail(err);
            }
            return true;
        }
        return fail(E_ASN1_BADTAG);
    case R_DD:
        if (index == 0) {
            if (t.tag != 0x02 || t.len > 4) return fail(E_ASN1_BADTAG);
            m->version = 0; for (size_t i = 0; i < t.len; i++) m->version = m->version << 8 | t.v[i];
            return true;
        }
        if (index == 1) {
            if (!read_algid(t, m->hash_alg, &err)) return fail(err);
            const EVP_MD *md = hash_md(m->hash_alg.oid);
            if (md) m->hash.init(md);
            return true;
        }
        if (index == 3) { if (t.tag != 0x04) return fail(E_ASN1_BADTAG); m->digest.assign(t.v, t.v + t.len); return true; }
        return fail(E_ASN1_BADTAG);
    case R_DCI:
        if (index != 0 || t.tag != 0x06) return fail(E_ASN1_BADTAG);
        m->inner = oid_decode(t.v, t.len);
        return true;
    default:
        return fail(E_ASN1_BADTAG);
    }
}
/* what a child of a frame is: 'd' descend, 'c' capture whole, 'p' primitive content, 'x' bad */
char child_kind(msg_t *m, role parent, unsigned index, BYTE tag, role *r)
{
    auto content_kind = [&](role prim) -> char {
        if (tag == 0x04) { *r = prim; return 'p'; }
        if (tag == 0x24) { *r = R_OCTETS; return 'd'; }
        return 'x';
    };
    switch (parent) {
    case R_TOP:
        if (index) return 'x';
        if (!m->open_type) { if (tag != 0x30) return 'x'; *r = R_CI; return 'd'; }   /* (a failed update may have left a type) */
        [[fallthrough]];   /* a typed message is its bare content */
    case R_CI_X:
        if (parent == R_CI_X && index) return 'x';
        switch (m->type) {
        case M_DATA: m->has_content = true; return content_kind(R_PRIM);
        case M_SIGNED: if (tag != 0x30) return 'x'; *r = R_SD; return 'd';
        case M_ENVELOPED: if (tag != 0x30) return 'x'; *r = R_ED; return 'd';
        case M_HASHED: if (tag != 0x30) return 'x'; *r = R_DD; return 'd';
        }
        return 'x';
    case R_CI:
        if (index == 0) return 'c';
        if (index == 1 && tag == 0xA0) { *r = R_CI_X; return 'd'; }
        return 'x';
    case R_OCTETS: return content_kind(m->type == M_ENVELOPED ? R_EPRIM : R_PRIM);
    case R_SD:
        if (index == 2) { if (tag != 0x30) return 'x'; *r = R_ENCAP; return 'd'; }
        return 'c';
    case R_ENCAP:
        if (index == 0) return 'c';
        if (index == 1 && tag == 0xA0) { *r = R_ENCAP_X; return 'd'; }
        return 'x';
    case R_ENCAP_X:
        if (index) return 'x';
        if (tag == 0x04 || tag == 0x24) { m->has_content = true; return content_kind(R_PRIM); }   /* data, or CMS-encapsulated octets */
        return 'c';
    case R_ED:
        if (tag == 0x30 && index > 0) { *r = R_ECI; return 'd'; }
        return 'c';
    case R_ECI:
        if (index < 2) return 'c';
        if (index == 2 && tag == 0x80) { m->has_content = true; *r = R_EPRIM; return 'p'; }
        if (index == 2 && tag == 0xA0) { m->has_content = true; *r = R_ECONT; return 'd'; }
        return 'x';
    case R_ECONT:
        if (tag == 0x04) { *r = R_EPRIM; return 'p'; }
        if (tag == 0x24) { *r = R_ECONT; return 'd'; }
        return 'x';
    case R_DD:
        if (index == 2) { if (tag != 0x30) return 'x'; *r = R_DCI; return 'd'; }
        return 'c';
    case R_DCI:
        if (index == 0) return 'c';
        if (index == 1 && tag == 0xA0) { *r = R_DCI_X; return 'd'; }
        return 'x';
    case R_DCI_X:
        if (index) return 'x';
        m->has_content = true;
        return content_kind(R_PRIM);
    default: return 'x';
    }
}
void consume(msg_t *m, size_t k)
{
    m->pos += k; m->abs += k;
    if (!m->stack.empty()) {
        frame &f = m->stack.back();
        if (f.indef) f.left += k;
        else f.left -= std::min(f.left, k);
    }
}
/* the end of an element (definite length reached or end-of-contents) */
bool frame_end(msg_t *m, const frame &f)
{
    /* the elements a SEQUENCE cannot do without (f.index: how many children came) */
    unsigned need = 0;
    switch (f.r) {
    case R_CI: case R_SD:   /* contentType + content; version, digestAlgorithms, encapContentInfo */
        if (f.r == R_CI && m->bad_oid) return fail(E_INVALID_MSG_TYPE);
        need = f.r == R_CI ? 2 : 3;
        break;
    case R_CI_X: case R_ENCAP_X: case R_DCI_X: case R_ENCAP: case R_DCI: need = 1; break;
    case R_ECI: need = 2; break;
    case R_DD: need = 4; break;
    case R_ED: if (!m->have_recipients || !m->have_ce) return fail(E_ASN1_EOD); break;
    default: break;
    }
    if (f.index < need) return fail(E_ASN1_EOD);
    switch (f.r) {
    case R_ENCAP:
        if (!m->streamed && m->abs <= m->raw.size()) m->encap.assign(m->raw.begin() + (long)m->encap_start, m->raw.begin() + (long)m->abs);
        return content_end(m);
    case R_DCI: return content_end(m);
    case R_ECI: return content_end(m);
    case R_CI_X:
        if (m->type == M_DATA) return content_end(m);
        return true;
    case R_TOP: return true;
    default: return true;
    }
}
/* runs the walker over the input; final: no more input will come */
bool walk(msg_t *m, bool final)
{
    DWORD err = 0;
    if (!m->started) { m->stack.push_back(frame{ R_TOP, true, 0, 0 }); m->started = true; }
    for (;;) {
        if (m->done) break;
        frame &f = m->stack.back();
        const bytes &in = m->streamed ? m->in : m->raw;   /* non-streamed: the whole message, walked in place */
        const BYTE *p = in.data() + m->pos; size_t avail = in.size() - m->pos;
        if (f.r == R_PRIM || f.r == R_EPRIM) {   /* content octets of a primitive OCTET STRING */
            size_t k = std::min(f.left, avail);
            if (k) {
                if (f.r == R_PRIM ? !content_in(m, p, k) : !content_in(m, p, k)) return false;
                consume(m, k);
            }
            if (f.left) break;   /* more to come */
            m->stack.pop_back();
            continue;
        }
        if (f.r == R_TOP) {
            if (f.index == 1) {   /* the message is complete; trailing bytes are ignored */
                m->done = true;
                if (m->type == M_DATA && !content_end(m)) return false;
                break;
            }
        } else if (f.indef) {
            if (avail < 2) break;
            if (!p[0] && !p[1]) {
                consume(m, 2);
                frame done = f; m->stack.pop_back();
                if (!m->stack.empty()) {
                    frame &par = m->stack.back();
                    if (par.indef) par.left += done.left;
                    else {
                        if (done.left > par.left) return fail(E_ASN1_CORRUPT);
                        par.left -= done.left;
                    }
                }
                if (!frame_end(m, done)) return false;
                continue;
            }
        } else if (!f.left) {
            frame done = f; m->stack.pop_back();
            if (!frame_end(m, done)) return false;
            continue;
        }
        BYTE tag; size_t hl, len; bool indef;
        int h = ber_header(p, avail, &tag, &hl, &len, &indef, &err);
        if (h < 0) {
            role rr;   /* Windows checks the tag before the length */
            if (err == E_ASN1_CORRUPT && child_kind(m, f.r, f.index, p[0], &rr) == 'x') err = E_ASN1_BADTAG;
            return fail(err);
        }
        if (!h) break;
        /* lengths up to 2^32 - 1: compared without adding (32-bit size_t) */
        if (!f.indef && f.r != R_TOP && (hl > f.left || (!indef && len > f.left - hl))) return fail(E_ASN1_CORRUPT);
        role r = R_TOP;
        char kind = child_kind(m, f.r, f.index, tag, &r);
        if (kind == 'x') {
            if (f.r == R_CI && f.index == 0) return fail(E_ASN1_BADTAG);
            return fail(E_ASN1_BADTAG);
        }
        if (kind == 'c') {
            tlv t;
            if (indef) {   /* children up to the end-of-contents, from where the last update got */
                size_t at = f.scan ? f.scan : hl;
                bool more = false;
                for (;;) {
                    if (avail - at < 2) { more = true; break; }
                    if (!p[at]) { if (p[at + 1]) return fail(E_ASN1_CORRUPT); break; }   /* 00 xx: a broken end-of-contents */
                    /* ber_header, not der_read: a long-form header split across updates (30 82 | 01 ..) waits for more */
                    BYTE ct; size_t chl, clen; bool cind;
                    int ch = ber_header(p + at, avail - at, &ct, &chl, &clen, &cind, &err);
                    if (ch < 0) return fail(err);
                    if (!ch) { more = true; break; }
                    if (!cind) {
                        if (clen > avail - at - chl) { more = true; break; }
                        at += chl + clen;
                        continue;
                    }
                    /* shortcut: a header split inside a nested indefinite child still fails CORRUPT through der_read;
                     * resume per nesting level if real streams ever do that */
                    tlv c;
                    if (!der_read(p + at, avail - at, c, &err)) { if (err == E_ASN1_EOD) { more = true; break; } return fail(err); }
                    at += c.total;
                }
                if (more) { f.scan = at; break; }
                f.scan = 0;
                t.start = p; t.tag = tag; t.v = p + hl; t.len = at - hl; t.total = at + 2;
            } else {
                if (len > avail - hl) break;
                t.start = p; t.tag = tag; t.v = p + hl; t.len = len; t.total = hl + len;
            }
            if (!f.indef && f.r != R_TOP && t.total > f.left) return fail(E_ASN1_CORRUPT);
            unsigned idx = f.index;
            role pr = f.r;
            f.index++;
            consume(m, t.total);
            if (!element(m, pr, idx, t)) return false;
            continue;
        }
        f.index++;
        consume(m, hl);
        if (kind == 'p') {   /* primitive content: streamed below */
            if (r == R_EPRIM && !len) { continue; }
            if (!len) { if (!content_in(m, nullptr, 0)) return false; continue; }
            if (!tt::try_vec_grow(m->stack, m->stack.size() + 1)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            if (m->stack.back().indef) m->stack.back().left += len;
            else m->stack.back().left -= len;
            m->stack.push_back(frame{ r, false, len, 0 });
            continue;
        }
        if (r == R_ENCAP) m->encap_start = m->abs - hl;
        if (r == R_CI) m->had_ci = true;
        if (r == R_CI_X && !indef && !len) return fail(E_ASN1_CORRUPT);   /* an empty [0] EXPLICIT */
        if (r == R_CI_X && m->bad_oid) return fail(E_INVALID_MSG_TYPE);
        if (!tt::try_vec_grow(m->stack, m->stack.size() + 1)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (!indef) {
            if (m->stack.back().indef) m->stack.back().left += len;
            else m->stack.back().left -= len;
        }
        m->stack.push_back(frame{ r, indef, indef ? 0 : len, 0 });
    }
    /* drop what was consumed (streamed messages need not stay in memory) */
    if (m->streamed && m->pos) { m->in.erase(m->in.begin(), m->in.begin() + (long)m->pos); m->pos = 0; }
    if (final && !m->done) {
        /* everything but the top frame closed means the message ended exactly */
        bool complete = m->stack.size() == 1 && m->stack[0].index == 1;
        if (!complete && m->stack.size() == 2 && m->stack[1].r != R_TOP && !m->stack[1].indef && !m->stack[1].left) complete = true;
        if (!complete) return fail(m->streamed ? E_STREAM_INSUFFICIENT : E_ASN1_EOD);
        m->done = true;
    }
    return true;
}

} // namespace tt_cmsg
